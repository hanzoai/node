// Copyright (C) 2026, Hanzo AI, Inc. All rights reserved.
// SPDX-License-Identifier: BSD-3-Clause-Eco

//! HTTP / ZAP subsystem and on-chain settlement relay queue for SI @ Home Mainnet nodes.
//!
//! Resident `hanzod` subsystem mounted at `/v1/si-at-home`:
//! - `GET /v1/si-at-home/status`: Auto-tuned `SiAtHomeNodeProfile`, live `IdleGpuGuard`
//!   snapshot, bound wallet, slash status, cumulative PoUI totals, pending on-chain settlements,
//!   and per-work-class breakdown.
//! - `POST /v1/si-at-home/bind`: Validate `node_id` + public `wallet_address`, persist
//!   atomically to `<state_dir>/si-at-home/binding.json` (mode `0600`), and emit a Hanzo L1
//!   (`36963`) QR bind URI.
//! - `POST /v1/si-at-home/guard/step`: Advance `IdleGpuGuard` with host telemetry, enforcing
//!   the `< 1000 ms` game-launch VRAM preemption SLA.
//! - `POST /v1/si-at-home/receipts`: Validate/seal a `PouiWorkReceipt`, enforce fail-closed
//!   checks (slash `403`, replay `409`, spot-check/wallet/zero reward `400`), append immutable
//!   JSONL ledger + queue a `PouiSettlement.settleReceipt` record for chain `36963`.
//! - `POST /v1/si-at-home/slash`: Mark a node slashed locally (`MugenEvolutionGuard`
//!   reason hash), block future receipts/binds, and queue a `PouiSettlement.slashNode` record
//!   for chain `36963`.

use crate::si_at_home::{
    validate_wallet_address, GpuBackend, GuardAction, GuardTelemetry, HardwareClass, HardwareProbe,
    IdleGpuGuard, IdleGpuState, PouiWorkReceipt, SiAtHomeNodeProfile, WorkClass,
    BC250_GDDR6_BANDWIDTH_GBPS, MAINNET_RELAY_ENDPOINT, POUI_SETTLEMENT_MAINNET_CHAIN_ID,
};
use crate::table::{Fut, Reply, Subsystem};
use crate::zap::{Request, Response};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, HashSet};
use std::fs::OpenOptions;
use std::io::{self, BufRead, BufReader, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};
use subtle::ConstantTimeEq;

/// Canonical Hanzo L1 Mainnet chain ID targeted by `PouiSettlement.sol`.
pub const HANZO_L1_CHAIN_ID: u64 = POUI_SETTLEMENT_MAINNET_CHAIN_ID;

/// Exact wei per `$AI` micro-unit matching `PouiSettlement.sol::WEI_PER_MICRO_UNIT`
/// (`1 AI = 1_000_000 micro-units = 1e18 wei`).
pub const WEI_PER_MICRO_UNIT: u128 = 1_000_000_000_000u128;

/// Target settlement contract name on Hanzo L1.
pub const POUI_SETTLEMENT_CONTRACT: &str = "PouiSettlement";

const MICRO_UNITS_PER_AI: f64 = 1_000_000.0;
const ZERO_BYTES32_HEX: &str =
    "0x0000000000000000000000000000000000000000000000000000000000000000";
const PROMOTE_MANIFEST_DOMAIN: &[u8] = b"hanzo:si-at-home:promote-manifest:v1\0";
const PROMOTE_OVERLAY_DOMAIN: &[u8] = b"hanzo:si-at-home:promote-overlay:v1\0";

/// Marketplace asset class promoted via pure binary ZAP (`0x5A -> 0x5B`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MarketAssetKind {
    Hmem,
    Agent,
    Expert,
    Dataset,
    Skill,
    Nft,
    Compute,
}

impl MarketAssetKind {
    /// Convert to canonical binary ZAP wire byte (`0..=6`).
    pub const fn to_wire(self) -> u8 {
        match self {
            Self::Hmem => 0,
            Self::Agent => 1,
            Self::Expert => 2,
            Self::Dataset => 3,
            Self::Skill => 4,
            Self::Nft => 5,
            Self::Compute => 6,
        }
    }

    /// Decode from canonical binary ZAP wire byte (`0..=6`).
    pub const fn from_wire(code: u8) -> Option<Self> {
        match code {
            0 => Some(Self::Hmem),
            1 => Some(Self::Agent),
            2 => Some(Self::Expert),
            3 => Some(Self::Dataset),
            4 => Some(Self::Skill),
            5 => Some(Self::Nft),
            6 => Some(Self::Compute),
            _ => None,
        }
    }
}

/// Typed error category returned by direct native Rust [`SiAtHomeService`] methods.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SiAtHomeErrorKind {
    InvalidInput,
    Slashed,
    DuplicateReplay,
    SpotCheckFailed,
    WalletMismatch,
    ZeroReward,
    Unavailable,
}

/// Typed error returned by direct native Rust [`SiAtHomeService`] methods.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SiAtHomeError {
    pub kind: SiAtHomeErrorKind,
    pub message: String,
}

impl SiAtHomeError {
    pub fn new(kind: SiAtHomeErrorKind, message: impl Into<String>) -> Self {
        Self {
            kind,
            message: message.into(),
        }
    }

    fn http_status(&self) -> u16 {
        match self.kind {
            SiAtHomeErrorKind::InvalidInput
            | SiAtHomeErrorKind::SpotCheckFailed
            | SiAtHomeErrorKind::WalletMismatch
            | SiAtHomeErrorKind::ZeroReward => 400,
            SiAtHomeErrorKind::Slashed => 403,
            SiAtHomeErrorKind::DuplicateReplay => 409,
            SiAtHomeErrorKind::Unavailable => 500,
        }
    }
}

/// Direct native Rust result for [`SiAtHomeService::bind_wallet_direct`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DirectBindResult {
    pub node_id: String,
    pub wallet_address: String,
    pub chain_id: u64,
    pub qr_uri: String,
}

/// Direct native Rust input for [`SiAtHomeService::step_guard_direct`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DirectGuardStepInput {
    pub game_foreground: bool,
    pub ac_power_connected: bool,
    pub gpu_temp_c: u8,
    pub now_ms: u64,
    pub preemption_elapsed_ms: Option<u64>,
}

/// Direct native Rust result for [`SiAtHomeService::step_guard_direct`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DirectGuardStepResult {
    pub action: GuardAction,
    pub resumed_from_non_mining: bool,
    pub state: IdleGpuState,
    pub can_mine: bool,
    pub last_preemption_ms: Option<u64>,
    pub preemption_within_sla: bool,
}

/// Direct native Rust input for [`SiAtHomeService::submit_receipt_direct`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DirectReceiptInput {
    pub node_id: String,
    pub wallet_address: String,
    pub work_class: WorkClass,
    pub model_sha256: [u8; 32],
    pub input_digest: [u8; 32],
    pub output_digest: [u8; 32],
    pub verified_tokens: u64,
    pub verified_rollouts_passed: u32,
    pub spot_check_seed: [u8; 32],
    pub spot_check_passed: bool,
    pub pq_attestation_hash: [u8; 32],
    /// All-zero means compute; non-zero is verified in constant time against the canonical digest.
    pub expected_digest: [u8; 32],
}

/// Direct native Rust result for [`SiAtHomeService::submit_receipt_direct`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DirectReceiptResult {
    pub receipt_digest: [u8; 32],
    pub reward_micro_units: u64,
    pub reward_wei: u128,
}

/// Direct native Rust result for [`SiAtHomeService::slash_node_direct`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DirectSlashResult {
    pub node_id: String,
    pub reason_hash: [u8; 32],
    pub chain_id: u64,
}

/// Direct native Rust input for [`SiAtHomeService::promote_direct`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DirectPromoteInput {
    pub asset_kind: MarketAssetKind,
    pub content_sha256: [u8; 32],
    pub parent_sha256: [u8; 32],
    pub base_expert_bank_sha256: [u8; 32],
    pub max_overlay_bytes: u64,
    pub rollback_on_canary_fail: bool,
    pub sku_id: String,
    pub namespace: String,
}

/// Direct native Rust result for [`SiAtHomeService::promote_direct`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DirectPromoteResult {
    pub manifest_digest: [u8; 32],
    pub overlay_digest: [u8; 32],
}

/// Persisted promotion entry appended to `<state_dir>/si-at-home/promotions.jsonl`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PromotionLedgerEntry {
    pub asset_kind: MarketAssetKind,
    pub content_sha256: String,
    pub parent_sha256: String,
    pub base_expert_bank_sha256: String,
    pub max_overlay_bytes: u64,
    pub rollback_on_canary_fail: bool,
    pub sku_id: String,
    pub namespace: String,
    pub manifest_digest: String,
    pub overlay_digest: String,
    pub promoted_at_unix: u64,
}

static TMP_SEQ: AtomicU64 = AtomicU64::new(0);
static QUEUE_SEQ: AtomicU64 = AtomicU64::new(0);

/// Live snapshot of [`IdleGpuGuard`] returned by status and step endpoints.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct IdleGpuGuardSnapshot {
    pub state: IdleGpuState,
    pub can_mine: bool,
    pub last_preemption_ms: Option<u64>,
    pub preemption_within_sla: bool,
}

impl From<&IdleGpuGuard> for IdleGpuGuardSnapshot {
    fn from(guard: &IdleGpuGuard) -> Self {
        Self {
            state: guard.state(),
            can_mine: guard.can_mine(),
            last_preemption_ms: guard.last_preemption_ms(),
            preemption_within_sla: guard.preemption_within_sla(),
        }
    }
}

/// Cumulative PoUI accounting metrics for a single [`WorkClass`].
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct WorkClassStats {
    pub receipts: u64,
    pub micro_units: u64,
    pub verified_tokens: u64,
    pub verified_rollouts: u64,
}

/// Per-work-class cumulative breakdown reported by `GET /v1/si-at-home/status`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct WorkClassBreakdown {
    pub open_inference: WorkClassStats,
    pub rlvr_rollout_verify: WorkClassStats,
    pub blind_eval: WorkClassStats,
    pub nullspace_delta_step: WorkClassStats,
}

impl WorkClassBreakdown {
    fn record(&mut self, class: WorkClass, micro_units: u64, tokens: u64, rollouts: u32) {
        let slot = match class {
            WorkClass::OpenInference => &mut self.open_inference,
            WorkClass::RlvrRolloutVerify => &mut self.rlvr_rollout_verify,
            WorkClass::BlindEval => &mut self.blind_eval,
            WorkClass::NullspaceDeltaStep => &mut self.nullspace_delta_step,
        };
        slot.receipts = slot.receipts.saturating_add(1);
        slot.micro_units = slot.micro_units.saturating_add(micro_units);
        slot.verified_tokens = slot.verified_tokens.saturating_add(tokens);
        slot.verified_rollouts = slot.verified_rollouts.saturating_add(u64::from(rollouts));
    }
}

/// Persisted node-to-wallet binding stored in `<state_dir>/si-at-home/binding.json` (`0600`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NodeWalletBinding {
    pub node_id: String,
    pub wallet_address: String,
    pub chain_id: u64,
    pub bound_at_unix: u64,
}

/// Persisted local slash record stored in `<state_dir>/si-at-home/slashed.json` (`0600`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SlashRecord {
    pub node_id: String,
    pub reason_hash: String,
    pub slashed_at_unix: u64,
}

/// Immutable JSONL ledger entry appended to `<state_dir>/si-at-home/receipts.jsonl`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReceiptLedgerEntry {
    pub receipt: PouiWorkReceipt,
    pub reward_micro_units: u64,
    pub reward_wei: String,
    pub pq_attestation_hash: String,
    pub recorded_at_unix: u64,
}

/// Arguments for `PouiSettlement.settleReceipt` on Hanzo L1 (`chain_id = 36963`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SettleReceiptCall {
    #[serde(rename = "nodeId")]
    pub node_id: String,
    /// EVM payout address when the wallet is a `0x...` address (`None` for Bech32 wallets
    /// settled via on-chain `bindNodeWallet` lookup).
    pub recipient: Option<String>,
    #[serde(rename = "walletAddressStr")]
    pub wallet_address_str: String,
    #[serde(rename = "workClass")]
    pub work_class: WorkClass,
    /// Solidity `PouiSettlement.WorkClass` enum ordinal (`0..=3`).
    #[serde(rename = "workClassIndex")]
    pub work_class_index: u8,
    #[serde(rename = "modelSha256")]
    pub model_sha256: String,
    #[serde(rename = "inputDigest")]
    pub input_digest: String,
    #[serde(rename = "outputDigest")]
    pub output_digest: String,
    #[serde(rename = "verifiedTokens")]
    pub verified_tokens: u64,
    #[serde(rename = "verifiedRolloutsPassed")]
    pub verified_rollouts_passed: u32,
    #[serde(rename = "spotCheckSeed")]
    pub spot_check_seed: String,
    #[serde(rename = "spotCheckPassed")]
    pub spot_check_passed: bool,
    #[serde(rename = "pqAttestationHash")]
    pub pq_attestation_hash: String,
    #[serde(rename = "expectedDigest")]
    pub expected_digest: String,
    #[serde(rename = "rewardMicroUnits")]
    pub reward_micro_units: u64,
    #[serde(rename = "rewardWei")]
    pub reward_wei: String,
}

/// On-chain call payload matching `PouiSettlement.sol` (`settleReceipt` / `slashNode`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "method", rename_all = "camelCase")]
pub enum PouiSettlementCall {
    SettleReceipt(Box<SettleReceiptCall>),
    SlashNode {
        #[serde(rename = "nodeId")]
        node_id: String,
        #[serde(rename = "reasonHash")]
        reason_hash: String,
    },
}

/// Queued Mainnet relay entry targeting `PouiSettlement.sol` on Hanzo L1 (`chain_id = 36963`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PouiSettlementQueueEntry {
    pub queue_id: String,
    pub contract: String,
    pub chain_id: u64,
    pub relay_endpoint: String,
    pub queued_at_unix: u64,
    pub call: PouiSettlementCall,
}

/// Response body for `GET /v1/si-at-home/status`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SiAtHomeStatusResponse {
    pub chain_id: u64,
    pub profile: SiAtHomeNodeProfile,
    pub guard: IdleGpuGuardSnapshot,
    pub node_id: Option<String>,
    pub bound_wallet: Option<String>,
    pub slashed: bool,
    pub slashed_nodes: Vec<String>,
    pub total_receipts: u64,
    pub total_micro_units: u64,
    pub total_ai: f64,
    pub pending_settlements: usize,
    pub work_class_breakdown: WorkClassBreakdown,
}

/// Request body for `POST /v1/si-at-home/bind`.
#[derive(Debug, Clone, Deserialize)]
pub struct BindWalletRequest {
    pub node_id: String,
    pub wallet_address: String,
}

/// Response body for `POST /v1/si-at-home/bind`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BindWalletResponse {
    pub node_id: String,
    pub wallet_address: String,
    pub qr_uri: String,
    pub bound: bool,
}

/// Response body for `POST /v1/si-at-home/guard/step`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct GuardStepResponse {
    pub action: GuardAction,
    pub state: IdleGpuState,
    pub can_mine: bool,
    pub last_preemption_ms: Option<u64>,
    pub preemption_within_sla: bool,
}

/// Request body for `POST /v1/si-at-home/receipts`.
///
/// Accepts either an unsealed receipt (`receipt_digest` omitted or empty, sealed on receipt)
/// or a pre-sealed [`PouiWorkReceipt`] whose digest is verified in constant time.
#[derive(Debug, Clone, Deserialize)]
pub struct SubmitReceiptRequest {
    pub node_id: String,
    pub wallet_address: String,
    pub work_class: WorkClass,
    pub model_sha256: String,
    pub input_digest: String,
    pub output_digest: String,
    pub verified_tokens: u64,
    #[serde(default)]
    pub verified_rollouts_passed: u32,
    pub spot_check_seed: String,
    pub spot_check_passed: bool,
    #[serde(default)]
    pub receipt_digest: Option<String>,
    #[serde(default)]
    pub pq_attestation_hash: Option<String>,
}

/// Response body for `POST /v1/si-at-home/receipts`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SubmitReceiptResponse {
    pub receipt_digest: String,
    pub reward_micro_units: u64,
    pub reward_wei: String,
    pub queued: bool,
}

/// Request body for `POST /v1/si-at-home/slash`.
#[derive(Debug, Clone, Deserialize)]
pub struct SlashNodeRequest {
    pub node_id: String,
    pub reason_hash: String,
}

/// Response body for `POST /v1/si-at-home/slash`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SlashNodeResponse {
    pub node_id: String,
    pub reason_hash: String,
    pub slashed: bool,
    pub queued: bool,
    pub chain_id: u64,
}

struct SiAtHomeState {
    guard: IdleGpuGuard,
    binding: Option<NodeWalletBinding>,
    slashed_nodes: BTreeMap<String, SlashRecord>,
    spent_digests: HashSet<String>,
    total_receipts: u64,
    total_micro_units: u64,
    pending_settlements: usize,
    work_class_breakdown: WorkClassBreakdown,
}

/// Thread-safe SI @ Home node service and resident `hanzod` HTTP/ZAP subsystem.
pub struct SiAtHomeService {
    state_dir: PathBuf,
    profile: SiAtHomeNodeProfile,
    inner: Arc<Mutex<SiAtHomeState>>,
}

impl SiAtHomeService {
    /// Open a service backed by `<state_dir>/si-at-home/` using a CPU-only native hardware probe.
    pub fn open_default(state_dir: PathBuf) -> Self {
        Self::new(state_dir, detect_default_hardware_probe())
    }

    /// Open a service backed by `<state_dir>/si-at-home/` with an explicit [`HardwareProbe`].
    pub fn new(state_dir: PathBuf, probe: HardwareProbe) -> Self {
        Self::with_profile(state_dir, SiAtHomeNodeProfile::auto_tune(&probe))
    }

    /// Open a service backed by `<state_dir>/si-at-home/` with an explicit [`SiAtHomeNodeProfile`].
    pub fn with_profile(state_dir: PathBuf, profile: SiAtHomeNodeProfile) -> Self {
        let guard = profile.idle_gpu_guard();
        let root = state_dir.join("si-at-home");

        let binding = load_json_file::<NodeWalletBinding>(&root.join("binding.json"));
        let slashed_nodes =
            load_json_file::<BTreeMap<String, SlashRecord>>(&root.join("slashed.json"))
                .unwrap_or_default();

        let mut spent_digests = HashSet::new();
        let mut total_receipts = 0u64;
        let mut total_micro_units = 0u64;
        let mut work_class_breakdown = WorkClassBreakdown::default();

        for entry in load_jsonl_file::<ReceiptLedgerEntry>(&root.join("receipts.jsonl")) {
            if spent_digests.insert(entry.receipt.receipt_digest.clone()) {
                total_receipts = total_receipts.saturating_add(1);
                total_micro_units = total_micro_units.saturating_add(entry.reward_micro_units);
                work_class_breakdown.record(
                    entry.receipt.work_class,
                    entry.reward_micro_units,
                    entry.receipt.verified_tokens,
                    entry.receipt.verified_rollouts_passed,
                );
            }
        }

        let pending_settlements =
            load_jsonl_file::<PouiSettlementQueueEntry>(&root.join("settlement_queue.jsonl")).len();

        Self {
            state_dir,
            profile,
            inner: Arc::new(Mutex::new(SiAtHomeState {
                guard,
                binding,
                slashed_nodes,
                spent_digests,
                total_receipts,
                total_micro_units,
                pending_settlements,
                work_class_breakdown,
            })),
        }
    }

    /// Root persistence directory (`<state_dir>/si-at-home`).
    pub fn storage_dir(&self) -> PathBuf {
        self.state_dir.join("si-at-home")
    }

    /// Path to the persisted wallet binding (`<state_dir>/si-at-home/binding.json`).
    pub fn binding_path(&self) -> PathBuf {
        self.storage_dir().join("binding.json")
    }

    /// Path to the immutable PoUI receipt ledger (`<state_dir>/si-at-home/receipts.jsonl`).
    pub fn receipts_ledger_path(&self) -> PathBuf {
        self.storage_dir().join("receipts.jsonl")
    }

    /// Path to the on-chain settlement relay queue (`<state_dir>/si-at-home/settlement_queue.jsonl`).
    pub fn settlement_queue_path(&self) -> PathBuf {
        self.storage_dir().join("settlement_queue.jsonl")
    }

    /// Path to the local slash registry (`<state_dir>/si-at-home/slashed.json`).
    pub fn slashed_path(&self) -> PathBuf {
        self.storage_dir().join("slashed.json")
    }

    /// Path to the immutable promotion ledger (`<state_dir>/si-at-home/promotions.jsonl`).
    pub fn promotions_path(&self) -> PathBuf {
        self.storage_dir().join("promotions.jsonl")
    }

    /// Read all queued on-chain `PouiSettlement.sol` entries persisted on disk.
    pub fn pending_settlement_entries(&self) -> Vec<PouiSettlementQueueEntry> {
        load_jsonl_file(&self.settlement_queue_path())
    }

    /// Read all immutable PoUI receipt ledger entries persisted on disk.
    pub fn ledger_entries(&self) -> Vec<ReceiptLedgerEntry> {
        load_jsonl_file(&self.receipts_ledger_path())
    }

    /// Read all persisted asset promotion records.
    pub fn promotion_entries(&self) -> Vec<PromotionLedgerEntry> {
        load_jsonl_file(&self.promotions_path())
    }

    /// Direct native Rust status snapshot (zero JSON).
    pub fn status_snapshot(&self) -> SiAtHomeStatusResponse {
        self.status()
    }

    /// Direct native Rust wallet binding (zero JSON on wire).
    pub fn bind_wallet_direct(
        &self,
        node_id: &str,
        wallet_address: &str,
    ) -> Result<DirectBindResult, SiAtHomeError> {
        if !is_valid_node_id(node_id) {
            return Err(SiAtHomeError::new(
                SiAtHomeErrorKind::InvalidInput,
                "node_id must be 1-128 chars of [A-Za-z0-9._-]",
            ));
        }
        if let Err(e) = validate_wallet_address(wallet_address) {
            return Err(SiAtHomeError::new(
                SiAtHomeErrorKind::InvalidInput,
                e.to_string(),
            ));
        }

        let mut st = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        if st.slashed_nodes.contains_key(node_id) {
            return Err(SiAtHomeError::new(
                SiAtHomeErrorKind::Slashed,
                "node is slashed and cannot bind a wallet",
            ));
        }

        let binding = NodeWalletBinding {
            node_id: node_id.to_string(),
            wallet_address: wallet_address.to_string(),
            chain_id: HANZO_L1_CHAIN_ID,
            bound_at_unix: unix_now_secs(),
        };
        if let Err(e) = write_json_atomic_0600(&self.binding_path(), &binding) {
            return Err(SiAtHomeError::new(
                SiAtHomeErrorKind::Unavailable,
                format!("failed to persist wallet binding: {e}"),
            ));
        }
        st.binding = Some(binding);

        let qr_uri = format!(
            "hanzo://si-at-home/bind?node={node_id}&wallet={wallet_address}&chain={HANZO_L1_CHAIN_ID}"
        );
        Ok(DirectBindResult {
            node_id: node_id.to_string(),
            wallet_address: wallet_address.to_string(),
            chain_id: HANZO_L1_CHAIN_ID,
            qr_uri,
        })
    }

    /// Direct native Rust `IdleGpuGuard` step (zero JSON on wire).
    pub fn step_guard_direct(&self, input: DirectGuardStepInput) -> DirectGuardStepResult {
        let mut st = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        let prev_state = st.guard.state();
        let eviction_complete = if input.game_foreground {
            input.preemption_elapsed_ms.is_some()
        } else {
            true
        };
        let action = st.guard.step(GuardTelemetry {
            now_ms: input.now_ms,
            game_active: input.game_foreground,
            eviction_complete,
            on_ac_power: input.ac_power_connected,
            gpu_temp_c: input.gpu_temp_c,
        });
        if let Some(elapsed) = input.preemption_elapsed_ms {
            st.guard.set_last_preemption_ms(elapsed);
        }
        DirectGuardStepResult {
            action,
            resumed_from_non_mining: action == GuardAction::AllowMining
                && prev_state != IdleGpuState::IdleMining,
            state: st.guard.state(),
            can_mine: st.guard.can_mine(),
            last_preemption_ms: st.guard.last_preemption_ms(),
            preemption_within_sla: st.guard.preemption_within_sla(),
        }
    }

    /// Direct native Rust PoUI work receipt sealing, verification, and settlement queueing.
    pub fn submit_receipt_direct(
        &self,
        input: DirectReceiptInput,
    ) -> Result<DirectReceiptResult, SiAtHomeError> {
        let sealed = PouiWorkReceipt::new_sealed(
            input.node_id,
            input.wallet_address,
            input.work_class,
            hex::encode(input.model_sha256),
            hex::encode(input.input_digest),
            hex::encode(input.output_digest),
            input.verified_tokens,
            input.verified_rollouts_passed,
            hex::encode(input.spot_check_seed),
            input.spot_check_passed,
        )
        .map_err(|e| SiAtHomeError::new(SiAtHomeErrorKind::InvalidInput, e.to_string()))?;

        let mut digest_bytes = [0u8; 32];
        hex::decode_to_slice(&sealed.receipt_digest, &mut digest_bytes).map_err(|e| {
            SiAtHomeError::new(
                SiAtHomeErrorKind::Unavailable,
                format!("internal digest decode error: {e}"),
            )
        })?;

        if input.expected_digest != [0u8; 32]
            && !bool::from(input.expected_digest.ct_eq(&digest_bytes))
        {
            return Err(SiAtHomeError::new(
                SiAtHomeErrorKind::InvalidInput,
                "provided expected_digest does not match canonical receipt digest",
            ));
        }

        let pq_attestation_hash = format!("0x{}", hex::encode(input.pq_attestation_hash));
        let mut st = self.inner.lock().unwrap_or_else(|e| e.into_inner());

        if st.slashed_nodes.contains_key(&sealed.node_id) {
            return Err(SiAtHomeError::new(
                SiAtHomeErrorKind::Slashed,
                "node is slashed and cannot submit PoUI receipts",
            ));
        }

        if let Some(bound) = &st.binding {
            if bound.node_id == sealed.node_id
                && !wallets_match(&bound.wallet_address, &sealed.wallet_address)
            {
                return Err(SiAtHomeError::new(
                    SiAtHomeErrorKind::WalletMismatch,
                    "receipt wallet_address does not match bound wallet for node",
                ));
            }
        }

        if !sealed.spot_check_passed {
            return Err(SiAtHomeError::new(
                SiAtHomeErrorKind::SpotCheckFailed,
                "spot_check_passed is false; receipt rejected fail-closed",
            ));
        }

        let reward_micro_units = sealed.compute_ai_coin_micro_units();
        if reward_micro_units == 0 {
            return Err(SiAtHomeError::new(
                SiAtHomeErrorKind::ZeroReward,
                "receipt yields zero reward; rejected fail-closed",
            ));
        }

        if st.spent_digests.contains(&sealed.receipt_digest) {
            return Err(SiAtHomeError::new(
                SiAtHomeErrorKind::DuplicateReplay,
                "duplicate receipt_digest already recorded",
            ));
        }

        let reward_wei_u128 = u128::from(reward_micro_units).saturating_mul(WEI_PER_MICRO_UNIT);
        let reward_wei = reward_wei_u128.to_string();
        let now = unix_now_secs();

        let ledger_entry = ReceiptLedgerEntry {
            receipt: sealed.clone(),
            reward_micro_units,
            reward_wei: reward_wei.clone(),
            pq_attestation_hash: pq_attestation_hash.clone(),
            recorded_at_unix: now,
        };

        let recipient = extract_evm_recipient(&sealed.wallet_address);
        let queue_entry = PouiSettlementQueueEntry {
            queue_id: next_queue_id("settle", now),
            contract: POUI_SETTLEMENT_CONTRACT.to_string(),
            chain_id: HANZO_L1_CHAIN_ID,
            relay_endpoint: self.profile.transport.relay_endpoint.clone(),
            queued_at_unix: now,
            call: PouiSettlementCall::SettleReceipt(Box::new(SettleReceiptCall {
                node_id: sealed.node_id.clone(),
                recipient,
                wallet_address_str: sealed.wallet_address.clone(),
                work_class: sealed.work_class,
                work_class_index: work_class_index(sealed.work_class),
                model_sha256: format!("0x{}", sealed.model_sha256),
                input_digest: format!("0x{}", sealed.input_digest),
                output_digest: format!("0x{}", sealed.output_digest),
                verified_tokens: sealed.verified_tokens,
                verified_rollouts_passed: sealed.verified_rollouts_passed,
                spot_check_seed: format!("0x{}", sealed.spot_check_seed),
                spot_check_passed: sealed.spot_check_passed,
                pq_attestation_hash,
                expected_digest: format!("0x{}", sealed.receipt_digest),
                reward_micro_units,
                reward_wei,
            })),
        };

        if let Err(e) = append_jsonl_0600(&self.receipts_ledger_path(), &ledger_entry) {
            return Err(SiAtHomeError::new(
                SiAtHomeErrorKind::Unavailable,
                format!("failed to append receipt ledger: {e}"),
            ));
        }
        if let Err(e) = append_jsonl_0600(&self.settlement_queue_path(), &queue_entry) {
            return Err(SiAtHomeError::new(
                SiAtHomeErrorKind::Unavailable,
                format!("failed to queue on-chain settlement: {e}"),
            ));
        }

        st.spent_digests.insert(sealed.receipt_digest);
        st.total_receipts = st.total_receipts.saturating_add(1);
        st.total_micro_units = st.total_micro_units.saturating_add(reward_micro_units);
        st.pending_settlements = st.pending_settlements.saturating_add(1);
        st.work_class_breakdown.record(
            sealed.work_class,
            reward_micro_units,
            sealed.verified_tokens,
            sealed.verified_rollouts_passed,
        );

        Ok(DirectReceiptResult {
            receipt_digest: digest_bytes,
            reward_micro_units,
            reward_wei: reward_wei_u128,
        })
    }

    /// Direct native Rust Mugen node slashing (zero JSON on wire).
    pub fn slash_node_direct(
        &self,
        node_id: &str,
        reason_hash: [u8; 32],
    ) -> Result<DirectSlashResult, SiAtHomeError> {
        if !is_valid_node_id(node_id) {
            return Err(SiAtHomeError::new(
                SiAtHomeErrorKind::InvalidInput,
                "node_id must be 1-128 chars of [A-Za-z0-9._-]",
            ));
        }
        let reason_hex = format!("0x{}", hex::encode(reason_hash));

        let mut st = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        let now = unix_now_secs();
        let record = SlashRecord {
            node_id: node_id.to_string(),
            reason_hash: reason_hex.clone(),
            slashed_at_unix: now,
        };

        let mut next_slashed = st.slashed_nodes.clone();
        next_slashed.insert(node_id.to_string(), record);
        if let Err(e) = write_json_atomic_0600(&self.slashed_path(), &next_slashed) {
            return Err(SiAtHomeError::new(
                SiAtHomeErrorKind::Unavailable,
                format!("failed to persist slash state: {e}"),
            ));
        }

        let queue_entry = PouiSettlementQueueEntry {
            queue_id: next_queue_id("slash", now),
            contract: POUI_SETTLEMENT_CONTRACT.to_string(),
            chain_id: HANZO_L1_CHAIN_ID,
            relay_endpoint: self.profile.transport.relay_endpoint.clone(),
            queued_at_unix: now,
            call: PouiSettlementCall::SlashNode {
                node_id: node_id.to_string(),
                reason_hash: reason_hex,
            },
        };
        if let Err(e) = append_jsonl_0600(&self.settlement_queue_path(), &queue_entry) {
            return Err(SiAtHomeError::new(
                SiAtHomeErrorKind::Unavailable,
                format!("failed to queue on-chain slash: {e}"),
            ));
        }

        st.slashed_nodes = next_slashed;
        st.pending_settlements = st.pending_settlements.saturating_add(1);

        Ok(DirectSlashResult {
            node_id: node_id.to_string(),
            reason_hash,
            chain_id: HANZO_L1_CHAIN_ID,
        })
    }

    /// Direct native Rust marketplace asset/overlay promotion (`0x5A -> 0x5B`, zero JSON on wire).
    ///
    /// Fail-closed: rejects zero `content_sha256`, rejects zero `parent_sha256` for
    /// `MarketAssetKind::Hmem` and `MarketAssetKind::Expert`, and validates `sku_id`/`namespace`.
    pub fn promote_direct(
        &self,
        input: DirectPromoteInput,
    ) -> Result<DirectPromoteResult, SiAtHomeError> {
        if input.content_sha256 == [0u8; 32] {
            return Err(SiAtHomeError::new(
                SiAtHomeErrorKind::InvalidInput,
                "content_sha256 must not be all zeros",
            ));
        }
        if matches!(
            input.asset_kind,
            MarketAssetKind::Hmem | MarketAssetKind::Expert
        ) && input.parent_sha256 == [0u8; 32]
        {
            return Err(SiAtHomeError::new(
                SiAtHomeErrorKind::InvalidInput,
                "parent_sha256 must be non-zero for Hmem and Expert promotions",
            ));
        }
        if !is_valid_promote_ident(&input.sku_id) {
            return Err(SiAtHomeError::new(
                SiAtHomeErrorKind::InvalidInput,
                "sku_id must be 1-128 safe identifier characters",
            ));
        }
        if !is_valid_promote_ident(&input.namespace) {
            return Err(SiAtHomeError::new(
                SiAtHomeErrorKind::InvalidInput,
                "namespace must be 1-128 safe identifier characters",
            ));
        }

        let mut mh = Sha256::new();
        mh.update(PROMOTE_MANIFEST_DOMAIN);
        mh.update([input.asset_kind.to_wire()]);
        mh.update(input.content_sha256);
        mh.update(input.parent_sha256);
        mh.update(input.base_expert_bank_sha256);
        mh.update(input.max_overlay_bytes.to_be_bytes());
        mh.update([u8::from(input.rollback_on_canary_fail)]);
        mh.update((input.sku_id.len() as u32).to_be_bytes());
        mh.update(input.sku_id.as_bytes());
        mh.update((input.namespace.len() as u32).to_be_bytes());
        mh.update(input.namespace.as_bytes());
        let manifest_digest: [u8; 32] = mh.finalize().into();

        let overlay_digest: [u8; 32] = if matches!(
            input.asset_kind,
            MarketAssetKind::Hmem | MarketAssetKind::Expert
        ) || input.base_expert_bank_sha256 != [0u8; 32]
        {
            let mut oh = Sha256::new();
            oh.update(PROMOTE_OVERLAY_DOMAIN);
            oh.update(manifest_digest);
            oh.update(input.parent_sha256);
            oh.update(input.base_expert_bank_sha256);
            oh.update(input.max_overlay_bytes.to_be_bytes());
            oh.update([u8::from(input.rollback_on_canary_fail)]);
            oh.finalize().into()
        } else {
            [0u8; 32]
        };

        let _st = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        let entry = PromotionLedgerEntry {
            asset_kind: input.asset_kind,
            content_sha256: format!("0x{}", hex::encode(input.content_sha256)),
            parent_sha256: format!("0x{}", hex::encode(input.parent_sha256)),
            base_expert_bank_sha256: format!("0x{}", hex::encode(input.base_expert_bank_sha256)),
            max_overlay_bytes: input.max_overlay_bytes,
            rollback_on_canary_fail: input.rollback_on_canary_fail,
            sku_id: input.sku_id,
            namespace: input.namespace,
            manifest_digest: format!("0x{}", hex::encode(manifest_digest)),
            overlay_digest: format!("0x{}", hex::encode(overlay_digest)),
            promoted_at_unix: unix_now_secs(),
        };
        if let Err(e) = append_jsonl_0600(&self.promotions_path(), &entry) {
            return Err(SiAtHomeError::new(
                SiAtHomeErrorKind::Unavailable,
                format!("failed to persist promotion record: {e}"),
            ));
        }

        Ok(DirectPromoteResult {
            manifest_digest,
            overlay_digest,
        })
    }

    /// Build the live status response snapshot.
    pub fn status(&self) -> SiAtHomeStatusResponse {
        let st = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        let node_id = st.binding.as_ref().map(|b| b.node_id.clone());
        let bound_wallet = st.binding.as_ref().map(|b| b.wallet_address.clone());
        let slashed = match node_id.as_deref() {
            Some(id) => st.slashed_nodes.contains_key(id),
            None => !st.slashed_nodes.is_empty(),
        };
        let slashed_nodes = st.slashed_nodes.keys().cloned().collect();
        SiAtHomeStatusResponse {
            chain_id: HANZO_L1_CHAIN_ID,
            profile: self.profile.clone(),
            guard: IdleGpuGuardSnapshot::from(&st.guard),
            node_id,
            bound_wallet,
            slashed,
            slashed_nodes,
            total_receipts: st.total_receipts,
            total_micro_units: st.total_micro_units,
            total_ai: (st.total_micro_units as f64) / MICRO_UNITS_PER_AI,
            pending_settlements: st.pending_settlements,
            work_class_breakdown: st.work_class_breakdown,
        }
    }

    /// Dispatch a single HTTP/ZAP request for `/v1/si-at-home/*`.
    pub fn handle_request(&self, req: &Request) -> Response {
        let path = req.path();
        match (req.method.as_str(), path) {
            ("GET", "/v1/si-at-home" | "/v1/si-at-home/status") => {
                json_response(200, &self.status())
            }
            (_, "/v1/si-at-home" | "/v1/si-at-home/status") => {
                Response::error(405, "GET /v1/si-at-home/status")
            }
            ("POST", "/v1/si-at-home/bind") => self.handle_bind(&req.body),
            (_, "/v1/si-at-home/bind") => Response::error(405, "POST /v1/si-at-home/bind"),
            ("POST", "/v1/si-at-home/guard/step") => self.handle_guard_step(&req.body),
            (_, "/v1/si-at-home/guard/step") => {
                Response::error(405, "POST /v1/si-at-home/guard/step")
            }
            ("POST", "/v1/si-at-home/receipts") => self.handle_receipt(&req.body),
            (_, "/v1/si-at-home/receipts") => Response::error(405, "POST /v1/si-at-home/receipts"),
            ("POST", "/v1/si-at-home/slash") => self.handle_slash(&req.body),
            (_, "/v1/si-at-home/slash") => Response::error(405, "POST /v1/si-at-home/slash"),
            _ => Response::error(404, "no such si-at-home route"),
        }
    }

    fn handle_bind(&self, body: &[u8]) -> Response {
        let req: BindWalletRequest = match serde_json::from_slice(body) {
            Ok(v) => v,
            Err(e) => return Response::error(400, &format!("invalid bind payload: {e}")),
        };
        match self.bind_wallet_direct(&req.node_id, &req.wallet_address) {
            Ok(res) => json_response(
                200,
                &BindWalletResponse {
                    node_id: res.node_id,
                    wallet_address: res.wallet_address,
                    qr_uri: res.qr_uri,
                    bound: true,
                },
            ),
            Err(err) => Response::error(err.http_status(), &err.message),
        }
    }

    fn handle_guard_step(&self, body: &[u8]) -> Response {
        let telemetry: GuardTelemetry = match serde_json::from_slice(body) {
            Ok(v) => v,
            Err(e) => return Response::error(400, &format!("invalid guard telemetry: {e}")),
        };
        let mut st = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        let action = st.guard.step(telemetry);
        json_response(
            200,
            &GuardStepResponse {
                action,
                state: st.guard.state(),
                can_mine: st.guard.can_mine(),
                last_preemption_ms: st.guard.last_preemption_ms(),
                preemption_within_sla: st.guard.preemption_within_sla(),
            },
        )
    }

    fn handle_receipt(&self, body: &[u8]) -> Response {
        let req: SubmitReceiptRequest = match serde_json::from_slice(body) {
            Ok(v) => v,
            Err(e) => return Response::error(400, &format!("invalid receipt payload: {e}")),
        };

        let sealed = match PouiWorkReceipt::new_sealed(
            req.node_id,
            req.wallet_address,
            req.work_class,
            req.model_sha256,
            req.input_digest,
            req.output_digest,
            req.verified_tokens,
            req.verified_rollouts_passed,
            req.spot_check_seed,
            req.spot_check_passed,
        ) {
            Ok(r) => r,
            Err(e) => return Response::error(400, &e.to_string()),
        };

        if let Some(provided) = req.receipt_digest.as_deref().filter(|s| !s.is_empty()) {
            let mut candidate = sealed.clone();
            candidate.receipt_digest = provided.to_string();
            if !candidate.verify_digest() {
                return Response::error(400, "provided receipt_digest does not verify");
            }
        }

        let pq_attestation_hash = match req
            .pq_attestation_hash
            .as_deref()
            .filter(|s| !s.is_empty())
        {
            Some(raw) => match normalize_bytes32_hex(raw) {
                Ok(h) => h,
                Err(msg) => return Response::error(400, msg),
            },
            None => ZERO_BYTES32_HEX.to_string(),
        };

        let mut st = self.inner.lock().unwrap_or_else(|e| e.into_inner());

        // Fail-closed: slashed nodes are blocked immediately.
        if st.slashed_nodes.contains_key(&sealed.node_id) {
            return Response::error(403, "node is slashed and cannot submit PoUI receipts");
        }

        // Fail-closed: if this node has an active wallet binding, the receipt wallet must match.
        if let Some(bound) = &st.binding {
            if bound.node_id == sealed.node_id
                && !wallets_match(&bound.wallet_address, &sealed.wallet_address)
            {
                return Response::error(
                    400,
                    "receipt wallet_address does not match bound wallet for node",
                );
            }
        }

        // Fail-closed: spot-check failure and zero-reward receipts are rejected.
        if !sealed.spot_check_passed {
            return Response::error(400, "spot_check_passed is false; receipt rejected fail-closed");
        }
        let reward_micro_units = sealed.compute_ai_coin_micro_units();
        if reward_micro_units == 0 {
            return Response::error(400, "receipt yields zero reward; rejected fail-closed");
        }

        // Replay protection: duplicate canonical digest returns 409 Conflict.
        if st.spent_digests.contains(&sealed.receipt_digest) {
            return Response::error(409, "duplicate receipt_digest already recorded");
        }

        let reward_wei_u128 = u128::from(reward_micro_units).saturating_mul(WEI_PER_MICRO_UNIT);
        let reward_wei = reward_wei_u128.to_string();
        let now = unix_now_secs();

        let ledger_entry = ReceiptLedgerEntry {
            receipt: sealed.clone(),
            reward_micro_units,
            reward_wei: reward_wei.clone(),
            pq_attestation_hash: pq_attestation_hash.clone(),
            recorded_at_unix: now,
        };

        let recipient = extract_evm_recipient(&sealed.wallet_address);
        let queue_entry = PouiSettlementQueueEntry {
            queue_id: next_queue_id("settle", now),
            contract: POUI_SETTLEMENT_CONTRACT.to_string(),
            chain_id: HANZO_L1_CHAIN_ID,
            relay_endpoint: self.profile.transport.relay_endpoint.clone(),
            queued_at_unix: now,
            call: PouiSettlementCall::SettleReceipt(Box::new(SettleReceiptCall {
                node_id: sealed.node_id.clone(),
                recipient,
                wallet_address_str: sealed.wallet_address.clone(),
                work_class: sealed.work_class,
                work_class_index: work_class_index(sealed.work_class),
                model_sha256: format!("0x{}", sealed.model_sha256),
                input_digest: format!("0x{}", sealed.input_digest),
                output_digest: format!("0x{}", sealed.output_digest),
                verified_tokens: sealed.verified_tokens,
                verified_rollouts_passed: sealed.verified_rollouts_passed,
                spot_check_seed: format!("0x{}", sealed.spot_check_seed),
                spot_check_passed: sealed.spot_check_passed,
                pq_attestation_hash,
                expected_digest: format!("0x{}", sealed.receipt_digest),
                reward_micro_units,
                reward_wei: reward_wei.clone(),
            })),
        };

        if let Err(e) = append_jsonl_0600(&self.receipts_ledger_path(), &ledger_entry) {
            return Response::error(500, &format!("failed to append receipt ledger: {e}"));
        }
        if let Err(e) = append_jsonl_0600(&self.settlement_queue_path(), &queue_entry) {
            return Response::error(500, &format!("failed to queue on-chain settlement: {e}"));
        }

        st.spent_digests.insert(sealed.receipt_digest.clone());
        st.total_receipts = st.total_receipts.saturating_add(1);
        st.total_micro_units = st.total_micro_units.saturating_add(reward_micro_units);
        st.pending_settlements = st.pending_settlements.saturating_add(1);
        st.work_class_breakdown.record(
            sealed.work_class,
            reward_micro_units,
            sealed.verified_tokens,
            sealed.verified_rollouts_passed,
        );

        json_response(
            200,
            &SubmitReceiptResponse {
                receipt_digest: sealed.receipt_digest,
                reward_micro_units,
                reward_wei,
                queued: true,
            },
        )
    }

    fn handle_slash(&self, body: &[u8]) -> Response {
        let req: SlashNodeRequest = match serde_json::from_slice(body) {
            Ok(v) => v,
            Err(e) => return Response::error(400, &format!("invalid slash payload: {e}")),
        };
        let reason_hex = match normalize_bytes32_hex(&req.reason_hash) {
            Ok(h) => h,
            Err(msg) => return Response::error(400, msg),
        };
        let mut reason_hash = [0u8; 32];
        if hex::decode_to_slice(reason_hex.trim_start_matches("0x"), &mut reason_hash).is_err() {
            return Response::error(400, "invalid reason_hash bytes");
        }
        match self.slash_node_direct(&req.node_id, reason_hash) {
            Ok(res) => json_response(
                200,
                &SlashNodeResponse {
                    node_id: res.node_id,
                    reason_hash: format!("0x{}", hex::encode(res.reason_hash)),
                    slashed: true,
                    queued: true,
                    chain_id: res.chain_id,
                },
            ),
            Err(err) => Response::error(err.http_status(), &err.message),
        }
    }
}

impl Subsystem for SiAtHomeService {
    fn name(&self) -> &'static str {
        "si-at-home"
    }

    fn prefix(&self) -> &'static str {
        "/v1/si-at-home"
    }

    fn resident(&self) -> bool {
        true
    }

    fn start(&self) -> Fut<'_, io::Result<()>> {
        Box::pin(async { Ok(()) })
    }

    fn frame<'a>(&'a self, _who: &'a str, req: Request) -> Fut<'a, io::Result<Reply>> {
        Box::pin(async move { Ok(Reply::Whole(self.handle_request(&req))) })
    }

    fn stop(&self) -> Fut<'_, ()> {
        Box::pin(async {})
    }
}

/// CPU-only, zero-env-var host hardware probe used by default when starting `SiAtHomeService`.
pub fn detect_default_hardware_probe() -> HardwareProbe {
    let cpu_cores = std::thread::available_parallelism()
        .map(|n| n.get().min(usize::from(u16::MAX)) as u16)
        .unwrap_or(4);
    let total_memory_mib = detect_total_memory_mib().unwrap_or(16 * 1024);
    let dmi_product = std::fs::read_to_string("/sys/class/dmi/id/product_name").ok();
    detect_hardware_probe_from_dmi(dmi_product.as_deref(), total_memory_mib, cpu_cores)
}

fn detect_hardware_probe_from_dmi(
    dmi_product: Option<&str>,
    total_memory_mib: u64,
    cpu_cores: u16,
) -> HardwareProbe {
    if let Some(product) = dmi_product {
        let lower = product.to_ascii_lowercase();
        if lower.contains("bc-250") || lower.contains("bc250") || lower.contains("oberon") {
            return HardwareProbe {
                hardware_class: HardwareClass::Bc250Ps5Apu,
                gpu_backend: GpuBackend::Vulkan,
                total_memory_mib: total_memory_mib.max(16 * 1024),
                vram_mib: 0,
                sandbox_memory_cap_mib: None,
                memory_bandwidth_gbps: BC250_GDDR6_BANDWIDTH_GBPS,
                nvme_mmap_supported: true,
                cpu_cores,
                has_battery: false,
            };
        }
    }

    #[cfg(all(target_os = "macos", target_arch = "aarch64"))]
    {
        HardwareProbe {
            hardware_class: HardwareClass::AppleSiliconUnified,
            gpu_backend: GpuBackend::Metal,
            total_memory_mib,
            vram_mib: 0,
            sandbox_memory_cap_mib: None,
            memory_bandwidth_gbps: 200,
            nvme_mmap_supported: true,
            cpu_cores,
            has_battery: false,
        }
    }

    #[cfg(not(all(target_os = "macos", target_arch = "aarch64")))]
    {
        HardwareProbe {
            hardware_class: HardwareClass::GenericLinux,
            gpu_backend: GpuBackend::Cpu,
            total_memory_mib,
            vram_mib: 0,
            sandbox_memory_cap_mib: None,
            memory_bandwidth_gbps: 64,
            nvme_mmap_supported: true,
            cpu_cores,
            has_battery: false,
        }
    }
}

fn detect_total_memory_mib() -> Option<u64> {
    #[cfg(target_os = "macos")]
    {
        let mut mem_bytes: u64 = 0;
        let mut size = std::mem::size_of::<u64>();
        let mut mib = [libc::CTL_HW, libc::HW_MEMSIZE];
        // SAFETY: `sysctl` writes a `u64` into `mem_bytes` bounded by `size`.
        let rc = unsafe {
            libc::sysctl(
                mib.as_mut_ptr(),
                2,
                (&mut mem_bytes as *mut u64).cast::<libc::c_void>(),
                &mut size,
                std::ptr::null_mut(),
                0,
            )
        };
        if rc == 0 && mem_bytes > 0 {
            return Some(mem_bytes / (1024 * 1024));
        }
        None
    }

    #[cfg(target_os = "linux")]
    {
        let text = std::fs::read_to_string("/proc/meminfo").ok()?;
        for line in text.lines() {
            if let Some(rest) = line.strip_prefix("MemTotal:") {
                let kb: u64 = rest.split_whitespace().next()?.parse().ok()?;
                return Some(kb / 1024);
            }
        }
        None
    }

    #[cfg(not(any(target_os = "macos", target_os = "linux")))]
    {
        None
    }
}

fn is_valid_node_id(node_id: &str) -> bool {
    !node_id.is_empty()
        && node_id.len() <= 128
        && node_id
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))
}

fn is_valid_promote_ident(ident: &str) -> bool {
    !ident.is_empty()
        && ident.len() <= 128
        && !ident.contains("..")
        && ident
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.' | ':' | '/'))
}

fn normalize_bytes32_hex(raw: &str) -> Result<String, &'static str> {
    if raw.is_empty() || raw.trim() != raw {
        return Err("hash must be 64 hex characters (optionally 0x-prefixed)");
    }
    let hex_part = raw
        .strip_prefix("0x")
        .or_else(|| raw.strip_prefix("0X"))
        .unwrap_or(raw);
    if hex_part.len() != 64 || !hex_part.chars().all(|c| c.is_ascii_hexdigit()) {
        return Err("hash must be 64 hex characters (optionally 0x-prefixed)");
    }
    Ok(format!("0x{}", hex_part.to_ascii_lowercase()))
}

fn extract_evm_recipient(wallet: &str) -> Option<String> {
    if let Some(hex_part) = wallet
        .strip_prefix("0x")
        .or_else(|| wallet.strip_prefix("0X"))
    {
        if hex_part.len() == 40 && hex_part.chars().all(|c| c.is_ascii_hexdigit()) {
            return Some(format!("0x{}", hex_part.to_ascii_lowercase()));
        }
    }
    None
}

fn wallets_match(a: &str, b: &str) -> bool {
    match (extract_evm_recipient(a), extract_evm_recipient(b)) {
        (Some(ea), Some(eb)) => ea == eb,
        _ => a == b,
    }
}

fn work_class_index(class: WorkClass) -> u8 {
    match class {
        WorkClass::OpenInference => 0,
        WorkClass::RlvrRolloutVerify => 1,
        WorkClass::BlindEval => 2,
        WorkClass::NullspaceDeltaStep => 3,
    }
}

fn unix_now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn next_queue_id(kind: &str, now: u64) -> String {
    let seq = QUEUE_SEQ.fetch_add(1, Ordering::Relaxed);
    format!("{kind}-{now}-{seq}")
}

fn json_response<T: Serialize>(status: u16, payload: &T) -> Response {
    match serde_json::to_value(payload) {
        Ok(v) => Response::json(status, &v),
        Err(e) => Response::error(500, &format!("serialization error: {e}")),
    }
}

fn ensure_private_dir(dir: &Path) -> io::Result<()> {
    std::fs::create_dir_all(dir)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700));
    }
    Ok(())
}

fn write_json_atomic_0600<T: Serialize>(path: &Path, value: &T) -> io::Result<()> {
    if let Some(dir) = path.parent() {
        ensure_private_dir(dir)?;
    }
    let bytes = serde_json::to_vec_pretty(value)
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
    let seq = TMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let file_name = path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("state");
    let tmp = path.with_file_name(format!(".{file_name}.{}.{seq}.tmp", std::process::id()));
    let mut opts = OpenOptions::new();
    opts.create(true).write(true).truncate(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let mut f = opts.open(&tmp)?;
    f.write_all(&bytes)?;
    f.sync_all()?;
    drop(f);
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(&tmp, std::fs::Permissions::from_mode(0o600));
    }
    std::fs::rename(&tmp, path)
}

fn append_jsonl_0600<T: Serialize>(path: &Path, value: &T) -> io::Result<()> {
    if let Some(dir) = path.parent() {
        ensure_private_dir(dir)?;
    }
    let mut line = serde_json::to_string(value)
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
    line.push('\n');

    let mut opts = OpenOptions::new();
    opts.create(true).append(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let mut f = opts.open(path)?;
    f.write_all(line.as_bytes())?;
    f.sync_data()?;
    Ok(())
}

fn load_json_file<T: for<'de> Deserialize<'de>>(path: &Path) -> Option<T> {
    let raw = std::fs::read_to_string(path).ok()?;
    serde_json::from_str(&raw).ok()
}

fn load_jsonl_file<T: for<'de> Deserialize<'de>>(path: &Path) -> Vec<T> {
    let Ok(file) = std::fs::File::open(path) else {
        return Vec::new();
    };
    let reader = BufReader::new(file);
    let mut out = Vec::new();
    for line in reader.lines().map_while(Result::ok) {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        if let Ok(item) = serde_json::from_str::<T>(trimmed) {
            out.push(item);
        }
    }
    out
}

/// Convenience helper returning the canonical Mainnet relay endpoint used by queued records.
pub fn mainnet_relay_endpoint() -> &'static str {
    MAINNET_RELAY_ENDPOINT
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::si_at_home::{MAX_RECEIPT_REWARD_MICRO_UNITS, ModelTier};
    use serde_json::{json, Value};
    use sha2::{Digest, Sha256};

    const EVM_WALLET: &str = "0x71C7656EC7ab88b098defB751B7401B5f6d8976F";
    const EVM_WALLET_OTHER: &str = "0x1111111111111111111111111111111111111111";
    const BECH32_WALLET: &str = "hanzo1qxy2kgdygjrsqtzq2n0yrf2493p83kkfjhx0wlh";

    fn sha(tag: u8) -> String {
        hex::encode(Sha256::digest([tag]))
    }

    fn bc250_probe() -> HardwareProbe {
        HardwareProbe {
            hardware_class: HardwareClass::Bc250Ps5Apu,
            gpu_backend: GpuBackend::Vulkan,
            total_memory_mib: 16 * 1024,
            vram_mib: 0,
            sandbox_memory_cap_mib: None,
            memory_bandwidth_gbps: BC250_GDDR6_BANDWIDTH_GBPS,
            nvme_mmap_supported: true,
            cpu_cores: 12,
            has_battery: false,
        }
    }

    fn mk_req(method: &str, target: &str, body: Option<Value>) -> Request {
        Request {
            method: method.into(),
            target: target.into(),
            headers: vec![("Content-Type".into(), "application/json".into())],
            body: body
                .map(|v| serde_json::to_vec(&v).unwrap())
                .unwrap_or_default(),
        }
    }

    fn body_json(resp: &Response) -> Value {
        serde_json::from_slice(&resp.body).expect("response body must be valid JSON")
    }

    #[test]
    fn status_returns_autotuned_profile_and_initial_guard_and_zero_totals() {
        let tmp = tempfile::tempdir().unwrap();
        let svc = SiAtHomeService::new(tmp.path().to_path_buf(), bc250_probe());

        let resp = svc.handle_request(&mk_req("GET", "/v1/si-at-home/status", None));
        assert_eq!(resp.status, 200);
        let status: SiAtHomeStatusResponse = serde_json::from_slice(&resp.body).unwrap();
        assert_eq!(status.chain_id, HANZO_L1_CHAIN_ID);
        assert_eq!(status.profile.hardware_class, HardwareClass::Bc250Ps5Apu);
        assert_eq!(status.profile.model_tier, ModelTier::Zen7Mini);
        assert!(status.profile.transport.outbound_only);
        assert!(!status.profile.transport.requires_inbound_ports);
        assert_eq!(status.guard.state, IdleGpuState::IdleMining);
        assert!(status.guard.can_mine);
        assert_eq!(status.guard.last_preemption_ms, None);
        assert!(status.guard.preemption_within_sla);
        assert_eq!(status.bound_wallet, None);
        assert!(!status.slashed);
        assert_eq!(status.total_receipts, 0);
        assert_eq!(status.total_micro_units, 0);
        assert_eq!(status.total_ai, 0.0);
        assert_eq!(status.pending_settlements, 0);
        assert_eq!(status.work_class_breakdown, WorkClassBreakdown::default());
    }

    #[test]
    fn bind_persists_0600_binding_emits_qr_uri_and_rejects_bad_wallets_and_secrets() {
        let tmp = tempfile::tempdir().unwrap();
        let svc = SiAtHomeService::new(tmp.path().to_path_buf(), bc250_probe());

        // Reject invalid wallets, paths, and secret prefixes with 400.
        for bad_wallet in [
            "",
            "0x1234",
            "/Users/alice/.hanzo/wallet.key",
            "../secrets/wallet",
            "sk-live-1234567890abcdef1234567890",
            "ghp_1234567890abcdef1234567890abcdef",
            "nsec1qqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqq",
        ] {
            let r = svc.handle_request(&mk_req(
                "POST",
                "/v1/si-at-home/bind",
                Some(json!({ "node_id": "bc250-01", "wallet_address": bad_wallet })),
            ));
            assert_eq!(r.status, 400, "expected 400 for bad wallet {bad_wallet:?}");
        }

        // Reject invalid node_id with 400.
        let bad_node = svc.handle_request(&mk_req(
            "POST",
            "/v1/si-at-home/bind",
            Some(json!({ "node_id": "../escape", "wallet_address": EVM_WALLET })),
        ));
        assert_eq!(bad_node.status, 400);

        // Valid bind persists binding.json (0600) and returns exact Hanzo L1 QR URI.
        let ok = svc.handle_request(&mk_req(
            "POST",
            "/v1/si-at-home/bind",
            Some(json!({ "node_id": "bc250-01", "wallet_address": EVM_WALLET })),
        ));
        assert_eq!(ok.status, 200);
        let parsed: BindWalletResponse = serde_json::from_slice(&ok.body).unwrap();
        assert_eq!(parsed.node_id, "bc250-01");
        assert_eq!(parsed.wallet_address, EVM_WALLET);
        assert_eq!(
            parsed.qr_uri,
            format!("hanzo://si-at-home/bind?node=bc250-01&wallet={EVM_WALLET}&chain=36963")
        );
        assert!(parsed.bound);

        let bind_path = svc.binding_path();
        assert!(bind_path.exists());
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&bind_path).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600, "binding.json must have 0600 permissions");
        }

        let status = svc.status();
        assert_eq!(status.bound_wallet.as_deref(), Some(EVM_WALLET));
        assert_eq!(status.node_id.as_deref(), Some("bc250-01"));
    }

    #[test]
    fn guard_step_proves_sub_second_game_preemption_sla_and_updates_status() {
        let tmp = tempfile::tempdir().unwrap();
        let svc = SiAtHomeService::new(tmp.path().to_path_buf(), bc250_probe());

        // Game launches at t = 10_000 ms -> EvictImmediately.
        let r1 = svc.handle_request(&mk_req(
            "POST",
            "/v1/si-at-home/guard/step",
            Some(json!({
                "now_ms": 10_000,
                "game_active": true,
                "eviction_complete": false,
                "on_ac_power": true,
                "gpu_temp_c": 60
            })),
        ));
        assert_eq!(r1.status, 200);
        let s1: GuardStepResponse = serde_json::from_slice(&r1.body).unwrap();
        assert_eq!(s1.action, GuardAction::EvictImmediately);
        assert_eq!(s1.state, IdleGpuState::EvictingForGame);
        assert!(!s1.can_mine);

        // VRAM evicted 280 ms later (< 1000 ms SLA).
        let r2 = svc.handle_request(&mk_req(
            "POST",
            "/v1/si-at-home/guard/step",
            Some(json!({
                "now_ms": 10_280,
                "game_active": true,
                "eviction_complete": true,
                "on_ac_power": true,
                "gpu_temp_c": 63
            })),
        ));
        assert_eq!(r2.status, 200);
        let s2: GuardStepResponse = serde_json::from_slice(&r2.body).unwrap();
        assert_eq!(s2.action, GuardAction::HoldPaused);
        assert_eq!(s2.state, IdleGpuState::PausedForGame);
        assert!(!s2.can_mine);
        assert_eq!(s2.last_preemption_ms, Some(280));
        assert!(s2.preemption_within_sla);

        // Status reflects live guard snapshot.
        let status = svc.status();
        assert_eq!(status.guard.state, IdleGpuState::PausedForGame);
        assert!(!status.guard.can_mine);
        assert_eq!(status.guard.last_preemption_ms, Some(280));
        assert!(status.guard.preemption_within_sla);

        // Invalid telemetry returns 400.
        let bad = svc.handle_request(&mk_req(
            "POST",
            "/v1/si-at-home/guard/step",
            Some(json!({ "game_active": true })),
        ));
        assert_eq!(bad.status, 400);
    }

    #[test]
    fn receipts_enforce_fail_closed_checks_replay_409_and_queue_poui_settlement() {
        let tmp = tempfile::tempdir().unwrap();
        let svc = SiAtHomeService::new(tmp.path().to_path_buf(), bc250_probe());

        // Bind bc250-01 to EVM_WALLET.
        let bind = svc.handle_request(&mk_req(
            "POST",
            "/v1/si-at-home/bind",
            Some(json!({ "node_id": "bc250-01", "wallet_address": EVM_WALLET })),
        ));
        assert_eq!(bind.status, 200);

        // 1. Bound wallet mismatch -> 400.
        let wrong_wallet = svc.handle_request(&mk_req(
            "POST",
            "/v1/si-at-home/receipts",
            Some(json!({
                "node_id": "bc250-01",
                "wallet_address": EVM_WALLET_OTHER,
                "work_class": "open_inference",
                "model_sha256": sha(1),
                "input_digest": sha(2),
                "output_digest": sha(3),
                "verified_tokens": 10_000,
                "verified_rollouts_passed": 0,
                "spot_check_seed": sha(4),
                "spot_check_passed": true
            })),
        ));
        assert_eq!(wrong_wallet.status, 400);

        // 2. Failed spot-check -> 400.
        let failed_spot = svc.handle_request(&mk_req(
            "POST",
            "/v1/si-at-home/receipts",
            Some(json!({
                "node_id": "bc250-01",
                "wallet_address": EVM_WALLET,
                "work_class": "open_inference",
                "model_sha256": sha(1),
                "input_digest": sha(2),
                "output_digest": sha(3),
                "verified_tokens": 10_000,
                "verified_rollouts_passed": 0,
                "spot_check_seed": sha(4),
                "spot_check_passed": false
            })),
        ));
        assert_eq!(failed_spot.status, 400);

        // 3. Zero reward -> 400.
        let zero_work = svc.handle_request(&mk_req(
            "POST",
            "/v1/si-at-home/receipts",
            Some(json!({
                "node_id": "bc250-01",
                "wallet_address": EVM_WALLET,
                "work_class": "open_inference",
                "model_sha256": sha(1),
                "input_digest": sha(2),
                "output_digest": sha(3),
                "verified_tokens": 0,
                "verified_rollouts_passed": 0,
                "spot_check_seed": sha(4),
                "spot_check_passed": true
            })),
        ));
        assert_eq!(zero_work.status, 400);

        // 4. Tampered pre-sealed receipt_digest -> 400.
        let tampered = svc.handle_request(&mk_req(
            "POST",
            "/v1/si-at-home/receipts",
            Some(json!({
                "node_id": "bc250-01",
                "wallet_address": EVM_WALLET,
                "work_class": "open_inference",
                "model_sha256": sha(1),
                "input_digest": sha(2),
                "output_digest": sha(3),
                "verified_tokens": 10_000,
                "verified_rollouts_passed": 0,
                "spot_check_seed": sha(4),
                "spot_check_passed": true,
                "receipt_digest": sha(99)
            })),
        ));
        assert_eq!(tampered.status, 400);

        // 5. Valid unsealed OpenInference receipt -> 200 (20_000 micro-units = 2e16 wei).
        let payload = json!({
            "node_id": "bc250-01",
            "wallet_address": EVM_WALLET,
            "work_class": "open_inference",
            "model_sha256": sha(1),
            "input_digest": sha(2),
            "output_digest": sha(3),
            "verified_tokens": 10_000,
            "verified_rollouts_passed": 0,
            "spot_check_seed": sha(4),
            "spot_check_passed": true,
            "pq_attestation_hash": sha(55)
        });
        let r_ok = svc.handle_request(&mk_req("POST", "/v1/si-at-home/receipts", Some(payload.clone())));
        assert_eq!(r_ok.status, 200);
        let res: SubmitReceiptResponse = serde_json::from_slice(&r_ok.body).unwrap();
        assert_eq!(res.reward_micro_units, 20_000);
        assert_eq!(res.reward_wei, (20_000u128 * WEI_PER_MICRO_UNIT).to_string());
        assert!(res.queued);

        // 6. Duplicate replay -> 409 Conflict.
        let dup = svc.handle_request(&mk_req("POST", "/v1/si-at-home/receipts", Some(payload)));
        assert_eq!(dup.status, 409);

        // 7. Valid pre-sealed max-cap NullspaceDeltaStep receipt (100 AI = 1e20 wei > u64::MAX).
        let pre_sealed = PouiWorkReceipt::new_sealed(
            "bc250-01",
            EVM_WALLET,
            WorkClass::NullspaceDeltaStep,
            sha(11),
            sha(12),
            sha(13),
            50_000_000,
            100,
            sha(14),
            true,
        )
        .unwrap();
        let r_cap = svc.handle_request(&mk_req(
            "POST",
            "/v1/si-at-home/receipts",
            Some(serde_json::to_value(&pre_sealed).unwrap()),
        ));
        assert_eq!(r_cap.status, 200);
        let res_cap: SubmitReceiptResponse = serde_json::from_slice(&r_cap.body).unwrap();
        assert_eq!(res_cap.receipt_digest, pre_sealed.receipt_digest);
        assert_eq!(res_cap.reward_micro_units, MAX_RECEIPT_REWARD_MICRO_UNITS);
        assert_eq!(res_cap.reward_wei, "100000000000000000000");

        // Verify settlement queue entries match PouiSettlement.sol on chain 36963.
        let queued = svc.pending_settlement_entries();
        assert_eq!(queued.len(), 2);
        assert_eq!(queued[0].contract, POUI_SETTLEMENT_CONTRACT);
        assert_eq!(queued[0].chain_id, HANZO_L1_CHAIN_ID);
        assert_eq!(queued[0].relay_endpoint, mainnet_relay_endpoint());
        match &queued[0].call {
            PouiSettlementCall::SettleReceipt(call) => {
                assert_eq!(call.node_id, "bc250-01");
                assert_eq!(
                    call.recipient.as_deref(),
                    Some("0x71c7656ec7ab88b098defb751b7401b5f6d8976f")
                );
                assert_eq!(call.wallet_address_str, EVM_WALLET);
                assert_eq!(call.work_class, WorkClass::OpenInference);
                assert_eq!(call.work_class_index, 0);
                assert_eq!(call.expected_digest, format!("0x{}", res.receipt_digest));
                assert_eq!(call.pq_attestation_hash, format!("0x{}", sha(55)));
                assert_eq!(call.reward_micro_units, 20_000);
                assert_eq!(call.reward_wei, "20000000000000000");
            }
            other => panic!("expected SettleReceipt, got {other:?}"),
        }

        // Verify status totals & work_class_breakdown.
        let st = svc.status();
        assert_eq!(st.total_receipts, 2);
        assert_eq!(st.total_micro_units, 20_000 + MAX_RECEIPT_REWARD_MICRO_UNITS);
        assert!((st.total_ai - 100.02).abs() < 1e-9);
        assert_eq!(st.pending_settlements, 2);
        assert_eq!(st.work_class_breakdown.open_inference.receipts, 1);
        assert_eq!(st.work_class_breakdown.open_inference.micro_units, 20_000);
        assert_eq!(st.work_class_breakdown.nullspace_delta_step.receipts, 1);
        assert_eq!(
            st.work_class_breakdown.nullspace_delta_step.micro_units,
            MAX_RECEIPT_REWARD_MICRO_UNITS
        );
    }

    #[test]
    fn slash_blocks_future_receipts_and_binds_and_queues_onchain_slash() {
        let tmp = tempfile::tempdir().unwrap();
        let svc = SiAtHomeService::new(tmp.path().to_path_buf(), bc250_probe());

        // Bind first.
        let bind = svc.handle_request(&mk_req(
            "POST",
            "/v1/si-at-home/bind",
            Some(json!({ "node_id": "rogue-node-7", "wallet_address": BECH32_WALLET })),
        ));
        assert_eq!(bind.status, 200);

        // Invalid reason_hash -> 400.
        let bad_hash = svc.handle_request(&mk_req(
            "POST",
            "/v1/si-at-home/slash",
            Some(json!({ "node_id": "rogue-node-7", "reason_hash": "0xnothex" })),
        ));
        assert_eq!(bad_hash.status, 400);

        // Valid slash with raw 64-char hex from MugenEvolutionGuard.
        let reason_raw = sha(77);
        let slash = svc.handle_request(&mk_req(
            "POST",
            "/v1/si-at-home/slash",
            Some(json!({ "node_id": "rogue-node-7", "reason_hash": reason_raw })),
        ));
        assert_eq!(slash.status, 200);
        let slash_res: SlashNodeResponse = serde_json::from_slice(&slash.body).unwrap();
        assert_eq!(slash_res.node_id, "rogue-node-7");
        assert_eq!(slash_res.reason_hash, format!("0x{reason_raw}"));
        assert!(slash_res.slashed);
        assert!(slash_res.queued);
        assert_eq!(slash_res.chain_id, HANZO_L1_CHAIN_ID);

        // Status reflects slashed = true.
        let st = svc.status();
        assert!(st.slashed);
        assert_eq!(st.slashed_nodes, vec!["rogue-node-7".to_string()]);
        assert_eq!(st.pending_settlements, 1);

        // Subsequent bind for slashed node -> 403.
        let rebind = svc.handle_request(&mk_req(
            "POST",
            "/v1/si-at-home/bind",
            Some(json!({ "node_id": "rogue-node-7", "wallet_address": EVM_WALLET })),
        ));
        assert_eq!(rebind.status, 403);

        // Subsequent receipt for slashed node -> 403.
        let receipt = svc.handle_request(&mk_req(
            "POST",
            "/v1/si-at-home/receipts",
            Some(json!({
                "node_id": "rogue-node-7",
                "wallet_address": BECH32_WALLET,
                "work_class": "rlvr_rollout_verify",
                "model_sha256": sha(1),
                "input_digest": sha(2),
                "output_digest": sha(3),
                "verified_tokens": 500,
                "verified_rollouts_passed": 2,
                "spot_check_seed": sha(4),
                "spot_check_passed": true
            })),
        ));
        assert_eq!(receipt.status, 403);

        // Verify queued SlashNode payload matches PouiSettlement.slashNode.
        let queued = svc.pending_settlement_entries();
        assert_eq!(queued.len(), 1);
        assert_eq!(queued[0].chain_id, HANZO_L1_CHAIN_ID);
        assert_eq!(
            queued[0].call,
            PouiSettlementCall::SlashNode {
                node_id: "rogue-node-7".to_string(),
                reason_hash: format!("0x{reason_raw}"),
            }
        );
    }

    #[test]
    fn state_persists_across_service_reload() {
        let tmp = tempfile::tempdir().unwrap();
        let state_dir = tmp.path().to_path_buf();

        let receipt_payload = json!({
            "node_id": "allyx-01",
            "wallet_address": EVM_WALLET,
            "work_class": "blind_eval",
            "model_sha256": sha(31),
            "input_digest": sha(32),
            "output_digest": sha(33),
            "verified_tokens": 1_000,
            "verified_rollouts_passed": 2,
            "spot_check_seed": sha(34),
            "spot_check_passed": true
        });

        {
            let svc = SiAtHomeService::new(state_dir.clone(), bc250_probe());
            assert_eq!(
                svc.handle_request(&mk_req(
                    "POST",
                    "/v1/si-at-home/bind",
                    Some(json!({ "node_id": "allyx-01", "wallet_address": EVM_WALLET })),
                ))
                .status,
                200
            );
            assert_eq!(
                svc.handle_request(&mk_req(
                    "POST",
                    "/v1/si-at-home/receipts",
                    Some(receipt_payload.clone()),
                ))
                .status,
                200
            );
            assert_eq!(
                svc.handle_request(&mk_req(
                    "POST",
                    "/v1/si-at-home/slash",
                    Some(json!({
                        "node_id": "bad-node-9",
                        "reason_hash": format!("0x{}", sha(88))
                    })),
                ))
                .status,
                200
            );
        }

        // Reload fresh service from disk.
        let reloaded = SiAtHomeService::new(state_dir, bc250_probe());
        let st = reloaded.status();
        assert_eq!(st.node_id.as_deref(), Some("allyx-01"));
        assert_eq!(st.bound_wallet.as_deref(), Some(EVM_WALLET));
        assert!(!st.slashed);
        assert_eq!(st.slashed_nodes, vec!["bad-node-9".to_string()]);
        assert_eq!(st.total_receipts, 1);
        assert_eq!(st.total_micro_units, 8_000);
        assert!((st.total_ai - 0.008).abs() < 1e-12);
        assert_eq!(st.pending_settlements, 2);
        assert_eq!(st.work_class_breakdown.blind_eval.receipts, 1);
        assert_eq!(st.work_class_breakdown.blind_eval.micro_units, 8_000);
        assert_eq!(reloaded.ledger_entries().len(), 1);
        assert_eq!(reloaded.pending_settlement_entries().len(), 2);

        // Replay of previously persisted receipt still returns 409 after reload.
        let replay = reloaded.handle_request(&mk_req(
            "POST",
            "/v1/si-at-home/receipts",
            Some(receipt_payload),
        ));
        assert_eq!(replay.status, 409);

        // Previously slashed node still blocked with 403 after reload.
        let slashed_bind = reloaded.handle_request(&mk_req(
            "POST",
            "/v1/si-at-home/bind",
            Some(json!({ "node_id": "bad-node-9", "wallet_address": EVM_WALLET })),
        ));
        assert_eq!(slashed_bind.status, 403);
    }

    #[tokio::test]
    async fn daemon_router_and_live_http_serve_wire_all_si_at_home_endpoints() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::{TcpListener, TcpStream};

        let tmp = tempfile::tempdir().unwrap();
        let svc = Arc::new(SiAtHomeService::new(tmp.path().to_path_buf(), bc250_probe()));
        let table = Arc::new(crate::table::Table::new(vec![svc.clone()]));
        assert!(table.validate_canonical_prefixes().is_ok());

        let daemon = Arc::new(crate::daemon::Daemon {
            table,
            verifier: Arc::new(crate::auth::Verifier::new("https://hanzo.ai".into())),
            engine: Arc::new(crate::engine::Engine::new(Arc::new(crate::pins::Pins::of(
                "{}", "{}",
            )))),
            apps: Arc::new(crate::app_services::AppServices::new()),
            events: crate::events::StateBus::detached(),
            si_at_home: Some(svc.clone()),
        });

        // 1. Live loopback HTTP/1.1 GET /v1/si-at-home/status succeeds without bearer (local_probe).
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let srv = tokio::spawn(crate::http::serve(listener, daemon.clone()));

        let mut stream = TcpStream::connect(addr).await.unwrap();
        let raw_req = format!(
            "GET /v1/si-at-home/status HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nConnection: close\r\n\r\n",
            addr.port()
        );
        stream.write_all(raw_req.as_bytes()).await.unwrap();
        let mut raw_resp = Vec::new();
        stream.read_to_end(&mut raw_resp).await.unwrap();
        let text = String::from_utf8_lossy(&raw_resp);
        assert!(
            text.starts_with("HTTP/1.1 200 OK\r\n"),
            "expected 200 OK over live HTTP, got: {text}"
        );
        let (_, json_body) = text.split_once("\r\n\r\n").unwrap();
        let parsed: Value = serde_json::from_str(json_body).unwrap();
        assert_eq!(parsed["chain_id"], HANZO_L1_CHAIN_ID);
        assert_eq!(parsed["profile"]["hardware_class"], "bc250_ps5_apu");

        // 2. Unauthenticated mutating POST over loopback HTTP is fail-closed with 401.
        let (Reply::Whole(unauth), _) = daemon
            .handle(
                crate::daemon::Via::Http,
                mk_req(
                    "POST",
                    "/v1/si-at-home/bind",
                    Some(json!({ "node_id": "bc250-01", "wallet_address": EVM_WALLET })),
                ),
            )
            .await
        else {
            panic!("expected Reply::Whole");
        };
        assert_eq!(unauth.status, 401);

        // 3. Socket requests route all 5 endpoints cleanly through Daemon::handle -> Table.
        let (Reply::Whole(bind_r), _) = daemon
            .handle(
                crate::daemon::Via::Socket,
                mk_req(
                    "POST",
                    "/v1/si-at-home/bind",
                    Some(json!({ "node_id": "bc250-01", "wallet_address": EVM_WALLET })),
                ),
            )
            .await
        else {
            panic!();
        };
        assert_eq!(bind_r.status, 200);
        assert_eq!(body_json(&bind_r)["bound"], true);

        let (Reply::Whole(step_r), _) = daemon
            .handle(
                crate::daemon::Via::Socket,
                mk_req(
                    "POST",
                    "/v1/si-at-home/guard/step",
                    Some(json!({
                        "now_ms": 500,
                        "game_active": false,
                        "eviction_complete": true,
                        "on_ac_power": true,
                        "gpu_temp_c": 52
                    })),
                ),
            )
            .await
        else {
            panic!();
        };
        assert_eq!(step_r.status, 200);
        assert_eq!(body_json(&step_r)["action"], "allow_mining");

        let (Reply::Whole(rcpt_r), _) = daemon
            .handle(
                crate::daemon::Via::Socket,
                mk_req(
                    "POST",
                    "/v1/si-at-home/receipts",
                    Some(json!({
                        "node_id": "bc250-01",
                        "wallet_address": EVM_WALLET,
                        "work_class": "rlvr_rollout_verify",
                        "model_sha256": sha(41),
                        "input_digest": sha(42),
                        "output_digest": sha(43),
                        "verified_tokens": 2_000,
                        "verified_rollouts_passed": 4,
                        "spot_check_seed": sha(44),
                        "spot_check_passed": true
                    })),
                ),
            )
            .await
        else {
            panic!();
        };
        assert_eq!(rcpt_r.status, 200);
        assert_eq!(body_json(&rcpt_r)["reward_micro_units"], 22_000);

        let (Reply::Whole(slash_r), _) = daemon
            .handle(
                crate::daemon::Via::Socket,
                mk_req(
                    "POST",
                    "/v1/si-at-home/slash",
                    Some(json!({ "node_id": "bc250-01", "reason_hash": sha(45) })),
                ),
            )
            .await
        else {
            panic!();
        };
        assert_eq!(slash_r.status, 200);
        assert_eq!(body_json(&slash_r)["slashed"], true);

        // Method-not-allowed and unknown subpath checks.
        let (Reply::Whole(m405), _) = daemon
            .handle(
                crate::daemon::Via::Socket,
                mk_req("DELETE", "/v1/si-at-home/bind", None),
            )
            .await
        else {
            panic!();
        };
        assert_eq!(m405.status, 405);

        let (Reply::Whole(n404), _) = daemon
            .handle(
                crate::daemon::Via::Socket,
                mk_req("GET", "/v1/si-at-home/unknown", None),
            )
            .await
        else {
            panic!();
        };
        assert_eq!(n404.status, 404);

        srv.abort();
    }
}
