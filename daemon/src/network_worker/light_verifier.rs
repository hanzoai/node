// Copyright (C) 2026, Hanzo AI, Inc. All rights reserved.
// SPDX-License-Identifier: BSD-3-Clause-Eco

//! HIP-1502 §5 Light-Verifier Mode for Raspberry Pi / ARM SBC (`<= 256 MiB` RAM)
//! and Foreground Mobile (`Tier0Edge`) nodes.
//!
//! Design invariants:
//! - **Zero full chain state required**: stateless verification of Quasar finality
//!   checkpoints (`lux_consensus::cert::QuorumCert::verify_weighted` and canonical
//!   FIPS 204 ML-DSA-65 weighted stake quorums) and PoAI `hanzo-receipt-v1:` compute
//!   receipt Merkle inclusion proofs (Keccak-256 / SHA-256).
//! - **Zero-capital participation**: Tier 0 light verifiers require no validator bond
//!   (`stake_amount == 0` / `None`); they perform read-only stateless verification
//!   and emit compact ML-DSA-65 `LightVerificationAttestation`s eligible for
//!   `Karma` / `AIVault` OSS pool rewards.
//! - **Strict resource & mobile compliance (`HIP-1473 §3` / `HIP-1502 §5`)**:
//!   enforces a hard `256 MiB` RSS budget (`LIGHT_VERIFIER_MAX_RAM_BYTES`) and
//!   foreground-only, battery-floor, thermal-state, and metered-cellular circuit
//!   breakers on mobile hosts.

use super::poai_receipt::{
    decode_b64_any, derive_mldsa65_node_id, mldsa65_verify, normalize_hash32, PoAIComputeReceipt,
    MLDSA65_PUBKEY_BYTES, POAI_RECEIPT_VERSION, POAI_SIG_ALG_MLDSA65,
};
use super::policy::{hex_decode, hex_lower, NodeKeypair};
use super::protocol::{CommunityHardwareProfile, ComputeBackend, DeviceTier};
use crate::tasks_worker::HardwareInventory;
use lux_consensus::cert::{QuorumCert, StakeSource, ValidatorSet};
use lux_consensus::finality::{Finality, Id, QC_FINALITY, QUORUM_CERT_VERSION};
use serde::{Deserialize, Serialize};
use sha2::{Digest as Sha2Digest, Sha256};
use sha3::Keccak256;
use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use subtle::ConstantTimeEq;

/// Explicit hard resident memory budget for Tier 0 light verifiers (`256 MiB`, HIP-1502 §5).
pub const LIGHT_VERIFIER_MAX_RAM_BYTES: u64 = 256 * 1024 * 1024;

/// Maximum host RAM (`8 GiB`) for automatic `Tier0Edge` light-verifier eligibility.
pub const LIGHT_VERIFIER_TIER0_MAX_HOST_RAM_BYTES: u64 = 8 * 1024 * 1024 * 1024;

/// Workload classes advertised on registration (`0x0200`) and heartbeat (`0x0201`)
/// when Light-Verifier Mode is active (HIP-1502 §5).
pub const LIGHT_VERIFIER_WORKLOAD_CLASSES: &[&str] = &["light_verify", "qos_sample", "oss_relay"];

/// Environment override for Light-Verifier Mode (`1`/`true`/`yes`/`on` or `0`/`false`/`no`/`off`).
pub const LIGHT_VERIFIER_ENV: &str = "HANZO_LIGHT_VERIFIER";

/// Domain separation prefix for ML-DSA-65 Quasar checkpoint quorum signatures.
pub const LIGHT_VERIFIER_CHECKPOINT_DOMAIN: &str = "hanzo-quasar-checkpoint-v1:";

/// Domain separation prefix for ML-DSA-65 light-verification attestations.
pub const LIGHT_VERIFIER_ATTESTATION_DOMAIN: &str = "hanzo-light-attest-v1:";

/// Canonical reward pool identifier for zero-capital Tier 0 light verification.
pub const LIGHT_VERIFIER_REWARD_POOL: &str = "karma_aivault_oss";

/// Default minimum mobile battery percentage when not charging (HIP-1473 §3).
pub const DEFAULT_MIN_BATTERY_PCT: u8 = 20;

/// Maximum Merkle proof depth permitted on a `<= 256 MiB` light verifier (DoS guard).
pub const MAX_MERKLE_PROOF_DEPTH: usize = 64;

// ---------------------------------------------------------------------------
// Hardware Eligibility, Activation & Mobile / Thermal / RAM Gating
// ---------------------------------------------------------------------------

/// Parses `HANZO_LIGHT_VERIFIER` values into an explicit override (`Some(true/false)` or `None`).
pub fn parse_light_verifier_env(raw: Option<&str>) -> Option<bool> {
    match raw.map(|s| s.trim().to_ascii_lowercase()).as_deref() {
        Some("1" | "true" | "yes" | "on") => Some(true),
        Some("0" | "false" | "no" | "off") => Some(false),
        _ => None,
    }
}

/// Reads `HANZO_LIGHT_VERIFIER` from the current process environment.
pub fn light_verifier_env_override() -> Option<bool> {
    parse_light_verifier_env(std::env::var(LIGHT_VERIFIER_ENV).ok().as_deref())
}

/// Returns `true` when the host is a mobile OS (`ios` / `android`) or `ios-metal` backend.
pub fn is_mobile_host(hw: &HardwareInventory, backend: ComputeBackend) -> bool {
    backend == ComputeBackend::IosMetal
        || hw.os.eq_ignore_ascii_case("ios")
        || hw.os.eq_ignore_ascii_case("android")
}

/// Returns `true` for Raspberry Pi and comparable ARM Linux single-board computers (`<= 8 GiB` RAM).
pub fn is_arm_sbc(hw: &HardwareInventory) -> bool {
    if !hw.os.eq_ignore_ascii_case("linux") {
        return false;
    }
    let arch = hw.arch.trim().to_ascii_lowercase();
    let is_arm_arch = arch == "aarch64"
        || arch == "arm64"
        || arch == "arm"
        || arch.starts_with("armv7")
        || arch.starts_with("armv8");
    if !is_arm_arch {
        return false;
    }
    let model = hw.cpu_model.to_ascii_lowercase();
    let known_sbc_model = model.contains("raspberry")
        || model.contains("bcm27")
        || model.contains("bcm28")
        || model.contains("cortex-a")
        || model.contains("rk35")
        || model.contains("allwinner")
        || model.contains("sunxi")
        || model.contains("orangepi")
        || model.contains("rockpi")
        || model.contains("odroid");
    let ram_le_8gb = hw.memory_bytes > 0 && hw.memory_bytes <= LIGHT_VERIFIER_TIER0_MAX_HOST_RAM_BYTES;
    ram_le_8gb || known_sbc_model
}

/// Returns `true` when hardware is auto-eligible for Tier 0 Light-Verifier Mode:
/// `Tier0Edge` (`<= 8 GiB` RAM), `ios-metal`/mobile, or Raspberry Pi / ARM SBC.
pub fn is_tier0_auto_eligible(
    hw: &HardwareInventory,
    profile: &CommunityHardwareProfile,
) -> bool {
    profile.tier == DeviceTier::Tier0Edge
        || is_mobile_host(hw, profile.backend)
        || is_arm_sbc(hw)
        || (hw.memory_bytes > 0 && hw.memory_bytes <= LIGHT_VERIFIER_TIER0_MAX_HOST_RAM_BYTES)
}

/// Resolves whether Light-Verifier Mode is active and why.
///
/// Precedence:
/// 1. Explicit `HANZO_LIGHT_VERIFIER` override (`1`/`0`).
/// 2. Explicit `ContributionPolicy.light_verifier == true`.
/// 3. Auto-eligibility for `Tier0Edge` (`<= 8 GiB` RAM / `ios-metal` / ARM SBC Raspberry Pi).
pub fn resolve_light_verifier_activation(
    hw: &HardwareInventory,
    profile: &CommunityHardwareProfile,
    policy_light_verifier: bool,
    env_override: Option<bool>,
) -> (bool, &'static str) {
    if let Some(forced) = env_override {
        return if forced {
            (true, "env:HANZO_LIGHT_VERIFIER=1")
        } else {
            (false, "env:HANZO_LIGHT_VERIFIER=0")
        };
    }
    if policy_light_verifier {
        return (true, "policy:light_verifier=true");
    }
    if profile.tier == DeviceTier::Tier0Edge {
        return (true, "auto:tier0_edge");
    }
    if is_mobile_host(hw, profile.backend) {
        return (true, "auto:mobile_edge");
    }
    if is_arm_sbc(hw) {
        return (true, "auto:arm_sbc");
    }
    if hw.memory_bytes > 0 && hw.memory_bytes <= LIGHT_VERIFIER_TIER0_MAX_HOST_RAM_BYTES {
        return (true, "auto:ram_le_8gb");
    }
    (false, "inactive")
}

/// Merges base TEE workload classes with Light-Verifier workload classes
/// (`"light_verify"`, `"qos_sample"`, `"oss_relay"`) when active, preserving order
/// and eliminating duplicates.
pub fn merge_workload_classes(
    tee_classes: &[&'static str],
    light_verifier_active: bool,
) -> Vec<&'static str> {
    let mut out: Vec<&'static str> = Vec::with_capacity(
        tee_classes.len()
            + if light_verifier_active {
                LIGHT_VERIFIER_WORKLOAD_CLASSES.len()
            } else {
                0
            },
    );
    for &wc in tee_classes {
        if !out.contains(&wc) {
            out.push(wc);
        }
    }
    if light_verifier_active {
        for &wc in LIGHT_VERIFIER_WORKLOAD_CLASSES {
            if !out.contains(&wc) {
                out.push(wc);
            }
        }
    }
    out
}

/// Platform thermal state mapped to iOS `ProcessInfo.ThermalState` / Android thermal APIs.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ThermalState {
    Nominal,
    Fair,
    Serious,
    Critical,
}

impl ThermalState {
    pub fn is_acceptable(self) -> bool {
        matches!(self, Self::Nominal | Self::Fair)
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Nominal => "nominal",
            Self::Fair => "fair",
            Self::Serious => "serious",
            Self::Critical => "critical",
        }
    }
}

/// Mobile foreground-only, battery, thermal, and RAM budget policy (`HIP-1473 §3` / `HIP-1502 §5`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MobileGateConfig {
    pub is_mobile: bool,
    pub foreground_only: bool,
    pub min_battery_pct: u8,
    pub allow_metered_cellular: bool,
    pub max_ram_bytes: u64,
}

impl MobileGateConfig {
    pub fn for_host(is_mobile: bool) -> Self {
        Self {
            is_mobile,
            foreground_only: is_mobile,
            min_battery_pct: DEFAULT_MIN_BATTERY_PCT,
            allow_metered_cellular: false,
            max_ram_bytes: LIGHT_VERIFIER_MAX_RAM_BYTES,
        }
    }

    /// Effective hard RAM ceiling clamped to `LIGHT_VERIFIER_MAX_RAM_BYTES` (`256 MiB`).
    pub fn effective_max_ram_bytes(&self) -> u64 {
        if self.max_ram_bytes == 0 {
            LIGHT_VERIFIER_MAX_RAM_BYTES
        } else {
            self.max_ram_bytes.min(LIGHT_VERIFIER_MAX_RAM_BYTES)
        }
    }
}

/// Live host telemetry snapshot evaluated before executing any light-verifier task.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RuntimeGateSnapshot {
    pub in_foreground: bool,
    pub battery_pct: Option<u8>,
    pub charging: bool,
    pub thermal_state: ThermalState,
    pub metered_cellular: bool,
    pub current_rss_bytes: u64,
}

impl Default for RuntimeGateSnapshot {
    fn default() -> Self {
        Self {
            in_foreground: true,
            battery_pct: None,
            charging: true,
            thermal_state: ThermalState::Nominal,
            metered_cellular: false,
            current_rss_bytes: 0,
        }
    }
}

/// Reason why light-verifier execution is paused by mobile/resource circuit breakers.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum LightGatePauseReason {
    MemoryBudgetExceeded {
        rss_bytes: u64,
        limit_bytes: u64,
    },
    ThermalThrottled {
        state: ThermalState,
    },
    MobileBackgrounded,
    LowBattery {
        battery_pct: u8,
        min_required_pct: u8,
    },
    MeteredCellularBlocked,
}

impl LightGatePauseReason {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::MemoryBudgetExceeded { .. } => "memory_budget_exceeded",
            Self::ThermalThrottled { .. } => "thermal_throttled",
            Self::MobileBackgrounded => "mobile_backgrounded",
            Self::LowBattery { .. } => "low_battery",
            Self::MeteredCellularBlocked => "metered_cellular_blocked",
        }
    }
}

/// Result of evaluating the light-verifier resource & mobile circuit breakers.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LightGateDecision {
    Allowed,
    Paused(LightGatePauseReason),
}

/// Evaluates hard `<= 256 MiB` RAM ceiling, thermal state, and mobile foreground /
/// low-battery / metered-cellular circuit breakers (`HIP-1473 §3` / `HIP-1502 §5`).
pub fn evaluate_light_gate(
    cfg: &MobileGateConfig,
    snap: &RuntimeGateSnapshot,
) -> LightGateDecision {
    let limit = cfg.effective_max_ram_bytes();
    if snap.current_rss_bytes > limit {
        return LightGateDecision::Paused(LightGatePauseReason::MemoryBudgetExceeded {
            rss_bytes: snap.current_rss_bytes,
            limit_bytes: limit,
        });
    }
    if !snap.thermal_state.is_acceptable() {
        return LightGateDecision::Paused(LightGatePauseReason::ThermalThrottled {
            state: snap.thermal_state,
        });
    }
    if cfg.is_mobile {
        if cfg.foreground_only && !snap.in_foreground {
            return LightGateDecision::Paused(LightGatePauseReason::MobileBackgrounded);
        }
        if !snap.charging {
            if let Some(pct) = snap.battery_pct {
                if pct < cfg.min_battery_pct {
                    return LightGateDecision::Paused(LightGatePauseReason::LowBattery {
                        battery_pct: pct,
                        min_required_pct: cfg.min_battery_pct,
                    });
                }
            }
        }
        if !cfg.allow_metered_cellular && snap.metered_cellular {
            return LightGateDecision::Paused(LightGatePauseReason::MeteredCellularBlocked);
        }
    }
    LightGateDecision::Allowed
}

/// Structured status reported in `NetworkWorker::summary_json()` and `status_json()`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LightVerifierStatus {
    pub active: bool,
    pub reason: String,
    pub zero_capital_eligible: bool,
    pub max_ram_bytes: u64,
    pub is_mobile: bool,
    pub is_arm_sbc: bool,
    pub workload_classes: Vec<String>,
    pub gate_paused: bool,
    pub gate_pause_reason: Option<String>,
}

// ---------------------------------------------------------------------------
// Error Type
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LightVerifierError {
    EmptyValidatorSet,
    InvalidValidator(String),
    DuplicateValidatorInSet(String),
    ValidatorSetRootMismatch {
        expected: String,
        got: String,
    },
    EmptySignatures,
    DuplicateValidatorSigner(String),
    UnknownValidatorSigner(String),
    InvalidCheckpointHash(String),
    InvalidCheckpointSignature {
        validator_id: String,
        reason: String,
    },
    InsufficientQuorumStake {
        signed_stake: u128,
        total_stake: u128,
        required_stake: u128,
    },
    QuorumCertRejected(String),
    InvalidReceipt(String),
    EpochMismatch {
        expected: u32,
        got: u32,
    },
    InvalidChallengeNonce(String),
    MerkleProofTooDeep {
        depth: usize,
        max_depth: usize,
    },
    MerkleLeafMismatch {
        expected: String,
        got: String,
    },
    MerkleRootMismatch {
        expected: String,
        got: String,
    },
    InvalidMerkleProof(String),
    InvalidAttestation(String),
}

impl fmt::Display for LightVerifierError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::EmptyValidatorSet => write!(f, "light_verifier: empty validator set"),
            Self::InvalidValidator(m) => write!(f, "light_verifier: invalid validator: {m}"),
            Self::DuplicateValidatorInSet(id) => {
                write!(f, "light_verifier: duplicate validator_id in set: {id}")
            }
            Self::ValidatorSetRootMismatch { expected, got } => write!(
                f,
                "light_verifier: validator_set_root mismatch (expected {expected}, got {got})"
            ),
            Self::EmptySignatures => write!(f, "light_verifier: checkpoint has zero signatures"),
            Self::DuplicateValidatorSigner(id) => {
                write!(f, "light_verifier: duplicate checkpoint signer: {id}")
            }
            Self::UnknownValidatorSigner(id) => {
                write!(f, "light_verifier: unknown checkpoint signer: {id}")
            }
            Self::InvalidCheckpointHash(m) => {
                write!(f, "light_verifier: invalid checkpoint hash: {m}")
            }
            Self::InvalidCheckpointSignature {
                validator_id,
                reason,
            } => write!(
                f,
                "light_verifier: invalid checkpoint signature from {validator_id}: {reason}"
            ),
            Self::InsufficientQuorumStake {
                signed_stake,
                total_stake,
                required_stake,
            } => write!(
                f,
                "light_verifier: insufficient quorum stake {signed_stake}/{total_stake} (need >= {required_stake})"
            ),
            Self::QuorumCertRejected(m) => {
                write!(f, "light_verifier: Quasar QuorumCert rejected: {m}")
            }
            Self::InvalidReceipt(m) => write!(f, "light_verifier: invalid PoAI receipt: {m}"),
            Self::EpochMismatch { expected, got } => {
                write!(
                    f,
                    "light_verifier: receipt epoch {got} does not match sample epoch {expected}"
                )
            }
            Self::InvalidChallengeNonce(m) => {
                write!(f, "light_verifier: invalid challenge_nonce: {m}")
            }
            Self::MerkleProofTooDeep { depth, max_depth } => write!(
                f,
                "light_verifier: merkle proof depth {depth} exceeds limit {max_depth}"
            ),
            Self::MerkleLeafMismatch { expected, got } => write!(
                f,
                "light_verifier: merkle leaf mismatch (expected {expected}, got {got})"
            ),
            Self::MerkleRootMismatch { expected, got } => write!(
                f,
                "light_verifier: merkle root mismatch (expected {expected}, got {got})"
            ),
            Self::InvalidMerkleProof(m) => write!(f, "light_verifier: invalid merkle proof: {m}"),
            Self::InvalidAttestation(m) => {
                write!(f, "light_verifier: invalid light attestation: {m}")
            }
        }
    }
}

impl std::error::Error for LightVerifierError {}

// ---------------------------------------------------------------------------
// Primitive 1: Stateless Quasar Checkpoint Verification
// (Canonical ML-DSA-65 weighted quorum + upstream lux_consensus::QuorumCert)
// ---------------------------------------------------------------------------

/// Public validator entry in a Quasar checkpoint committee (FIPS 204 ML-DSA-65).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CheckpointValidator {
    pub validator_id: String,
    pub mldsa65_public_key_b64: String,
    pub stake_weight: u64,
}

/// Individual validator ML-DSA-65 signature over a Quasar checkpoint.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CheckpointSignature {
    pub validator_id: String,
    pub signature_b64: String,
}

/// Compact stateless Quasar checkpoint header & weighted ML-DSA-65 quorum signatures.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct QuasarCheckpoint {
    pub chain_id: u64,
    pub epoch: u64,
    pub height: u64,
    pub checkpoint_hash: String,
    pub state_root: String,
    pub validator_set_root: String,
    pub signatures: Vec<CheckpointSignature>,
}

/// Compact verified checkpoint receipt emitted by stateless checkpoint verification.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VerifiedQuasarCheckpoint {
    pub chain_id_hex: String,
    pub epoch: u64,
    pub height: u64,
    pub checkpoint_hash: String,
    pub state_root: String,
    pub validator_set_root: String,
    pub signed_stake: u128,
    pub total_stake: u128,
    pub signer_count: usize,
}

/// Computes the deterministic SHA-256 commitment over a sorted ML-DSA-65 validator set.
pub fn compute_validator_set_root(
    validators: &[CheckpointValidator],
) -> Result<String, LightVerifierError> {
    if validators.is_empty() {
        return Err(LightVerifierError::EmptyValidatorSet);
    }
    let mut entries: Vec<(&str, Vec<u8>, u64)> = Vec::with_capacity(validators.len());
    let mut seen = BTreeSet::new();
    for v in validators {
        let id = v.validator_id.trim();
        if id.is_empty() || id.len() > 128 {
            return Err(LightVerifierError::InvalidValidator(
                "validator_id must be 1..=128 chars".to_string(),
            ));
        }
        if v.stake_weight == 0 {
            return Err(LightVerifierError::InvalidValidator(format!(
                "validator {id} has zero stake_weight"
            )));
        }
        if !seen.insert(id) {
            return Err(LightVerifierError::DuplicateValidatorInSet(id.to_string()));
        }
        let pk = decode_b64_any(&v.mldsa65_public_key_b64).map_err(|e| {
            LightVerifierError::InvalidValidator(format!("validator {id} bad pubkey base64: {e}"))
        })?;
        if pk.len() != MLDSA65_PUBKEY_BYTES {
            return Err(LightVerifierError::InvalidValidator(format!(
                "validator {id} pubkey must be {MLDSA65_PUBKEY_BYTES} bytes (got {})",
                pk.len()
            )));
        }
        entries.push((id, pk, v.stake_weight));
    }
    entries.sort_by(|a, b| a.0.cmp(b.0));

    let mut hasher = Sha256::new();
    hasher.update(b"hanzo-quasar-valset-v1:");
    hasher.update((entries.len() as u64).to_be_bytes());
    for (id, pk, weight) in entries {
        hasher.update((id.len() as u32).to_be_bytes());
        hasher.update(id.as_bytes());
        hasher.update(weight.to_be_bytes());
        hasher.update(&pk);
    }
    Ok(hex_lower(&hasher.finalize()))
}

/// Canonical domain-separated bytes signed by each validator over a [`QuasarCheckpoint`].
pub fn quasar_checkpoint_signing_message(
    checkpoint: &QuasarCheckpoint,
) -> Result<Vec<u8>, LightVerifierError> {
    let cp_hash = normalize_hash32(&checkpoint.checkpoint_hash)
        .map_err(|e| LightVerifierError::InvalidCheckpointHash(format!("checkpoint_hash: {e}")))?;
    let state_root = normalize_hash32(&checkpoint.state_root)
        .map_err(|e| LightVerifierError::InvalidCheckpointHash(format!("state_root: {e}")))?;
    let valset_root = normalize_hash32(&checkpoint.validator_set_root).map_err(|e| {
        LightVerifierError::InvalidCheckpointHash(format!("validator_set_root: {e}"))
    })?;
    Ok(format!(
        "{LIGHT_VERIFIER_CHECKPOINT_DOMAIN}{}:{}:{}:{cp_hash}:{state_root}:{valset_root}",
        checkpoint.chain_id, checkpoint.epoch, checkpoint.height
    )
    .into_bytes())
}

/// Signs `checkpoint` with a validator's FIPS 204 ML-DSA-65 [`NodeKeypair`].
pub fn sign_quasar_checkpoint(
    keypair: &NodeKeypair,
    validator_id: &str,
    checkpoint: &QuasarCheckpoint,
) -> Result<CheckpointSignature, LightVerifierError> {
    let msg = quasar_checkpoint_signing_message(checkpoint)?;
    Ok(CheckpointSignature {
        validator_id: validator_id.trim().to_string(),
        signature_b64: keypair.sign_b64(&msg),
    })
}

/// Statelessly verifies a Quasar checkpoint weighted ML-DSA-65 stake quorum (ZERO chain state).
///
/// Security invariants (fail-closed):
/// - Rejects empty or malformed validator sets, zero-weight validators, or duplicate validator IDs.
/// - Enforces `checkpoint.validator_set_root == compute_validator_set_root(validators)`.
/// - Rejects duplicate signers unconditionally (never double-counts stake).
/// - Rejects unknown signers and invalid/tampered ML-DSA-65 signatures.
/// - Enforces `signed_stake >= 2/3 * total_stake` using exact `u128` integer arithmetic
///   (`signed_stake * 3 >= total_stake * 2`).
pub fn verify_quasar_checkpoint(
    checkpoint: &QuasarCheckpoint,
    validators: &[CheckpointValidator],
) -> Result<VerifiedQuasarCheckpoint, LightVerifierError> {
    let expected_valset_root = compute_validator_set_root(validators)?;
    let got_valset_root = normalize_hash32(&checkpoint.validator_set_root).map_err(|e| {
        LightVerifierError::InvalidCheckpointHash(format!("validator_set_root: {e}"))
    })?;
    if !bool::from(
        expected_valset_root
            .as_bytes()
            .ct_eq(got_valset_root.as_bytes()),
    ) {
        return Err(LightVerifierError::ValidatorSetRootMismatch {
            expected: expected_valset_root,
            got: got_valset_root,
        });
    }
    if checkpoint.signatures.is_empty() {
        return Err(LightVerifierError::EmptySignatures);
    }

    let mut val_map: BTreeMap<&str, (Vec<u8>, u64)> = BTreeMap::new();
    let mut total_stake: u128 = 0;
    for v in validators {
        let id = v.validator_id.trim();
        let pk = decode_b64_any(&v.mldsa65_public_key_b64).map_err(|e| {
            LightVerifierError::InvalidValidator(format!("validator {id} bad pubkey: {e}"))
        })?;
        total_stake = total_stake
            .checked_add(u128::from(v.stake_weight))
            .ok_or_else(|| {
                LightVerifierError::InvalidValidator("total stake overflow".to_string())
            })?;
        val_map.insert(id, (pk, v.stake_weight));
    }

    let signing_msg = quasar_checkpoint_signing_message(checkpoint)?;
    let mut seen_signers: BTreeSet<&str> = BTreeSet::new();
    let mut signed_stake: u128 = 0;

    for sig in &checkpoint.signatures {
        let id = sig.validator_id.trim();
        if !seen_signers.insert(id) {
            return Err(LightVerifierError::DuplicateValidatorSigner(id.to_string()));
        }
        let Some((pk_bytes, weight)) = val_map.get(id) else {
            return Err(LightVerifierError::UnknownValidatorSigner(id.to_string()));
        };
        let sig_bytes = decode_b64_any(&sig.signature_b64).map_err(|e| {
            LightVerifierError::InvalidCheckpointSignature {
                validator_id: id.to_string(),
                reason: format!("invalid base64: {e}"),
            }
        })?;
        mldsa65_verify(pk_bytes, &signing_msg, &sig_bytes).map_err(|reason| {
            LightVerifierError::InvalidCheckpointSignature {
                validator_id: id.to_string(),
                reason,
            }
        })?;
        signed_stake = signed_stake.saturating_add(u128::from(*weight));
    }

    // Exact >= 2/3 supermajority check without floating-point rounding.
    let required_stake = total_stake.saturating_mul(2).div_ceil(3);
    if signed_stake.saturating_mul(3) < total_stake.saturating_mul(2) {
        return Err(LightVerifierError::InsufficientQuorumStake {
            signed_stake,
            total_stake,
            required_stake,
        });
    }

    Ok(VerifiedQuasarCheckpoint {
        chain_id_hex: format!("{:016x}", checkpoint.chain_id),
        epoch: checkpoint.epoch,
        height: checkpoint.height,
        checkpoint_hash: normalize_hash32(&checkpoint.checkpoint_hash).unwrap_or_default(),
        state_root: normalize_hash32(&checkpoint.state_root).unwrap_or_default(),
        validator_set_root: expected_valset_root,
        signed_stake,
        total_stake,
        signer_count: seen_signers.len(),
    })
}

/// Statelessly verifies an upstream `lux_consensus::cert::QuorumCert` checkpoint directly
/// via `QuorumCert::verify_weighted` (ZERO full chain state required).
pub fn verify_quasar_quorum_cert(
    cert: &QuorumCert,
    validators: &ValidatorSet,
    expected_chain_id: Option<Id>,
    expected_validator_set_root: Option<Id>,
    epoch_height: u64,
) -> Result<VerifiedQuasarCheckpoint, LightVerifierError> {
    if cert.tier != Finality::Quasar {
        return Err(LightVerifierError::QuorumCertRejected(format!(
            "expected Finality::Quasar, got {:?}",
            cert.tier
        )));
    }
    if cert.version != QUORUM_CERT_VERSION {
        return Err(LightVerifierError::QuorumCertRejected(format!(
            "unsupported QuorumCert version {} (want {QUORUM_CERT_VERSION})",
            cert.version
        )));
    }
    if cert.qc_type != QC_FINALITY {
        return Err(LightVerifierError::QuorumCertRejected(format!(
            "unsupported QuorumCert type {} (want {QC_FINALITY})",
            cert.qc_type
        )));
    }
    if let Some(chain_id) = expected_chain_id {
        if cert.position.chain_id != chain_id {
            return Err(LightVerifierError::QuorumCertRejected(
                "QuorumCert chain_id mismatch".to_string(),
            ));
        }
    }
    if let Some(root) = expected_validator_set_root {
        if cert.position.validator_set_root != root {
            return Err(LightVerifierError::ValidatorSetRootMismatch {
                expected: hex_lower(&root),
                got: hex_lower(&cert.position.validator_set_root),
            });
        }
    }

    // Defense-in-depth duplicate signer rejection before calling verify_weighted.
    let mut seen_nodes = BTreeSet::new();
    let mut signed_stake: u128 = 0;
    for v in &cert.votes {
        if !seen_nodes.insert(v.node_id) {
            return Err(LightVerifierError::DuplicateValidatorSigner(hex_lower(
                &v.node_id,
            )));
        }
        if v.accept {
            signed_stake = signed_stake
                .saturating_add(u128::from(validators.weight(&v.node_id, epoch_height)));
        }
    }

    cert.verify_weighted(validators, validators, epoch_height)
        .map_err(|e| LightVerifierError::QuorumCertRejected(e.to_string()))?;

    let total_stake = u128::from(validators.signer_stake(epoch_height));
    Ok(VerifiedQuasarCheckpoint {
        chain_id_hex: hex_lower(&cert.position.chain_id),
        epoch: epoch_height,
        height: cert.position.height,
        checkpoint_hash: hex_lower(&cert.position.signed_identity()),
        state_root: hex_lower(&cert.position.execution_state_root),
        validator_set_root: hex_lower(&cert.position.validator_set_root),
        signed_stake,
        total_stake,
        signer_count: cert.votes.iter().filter(|v| v.accept).count(),
    })
}

// ---------------------------------------------------------------------------
// Primitive 2: Stateless PoAI Receipt Sample + Merkle Inclusion Verification
// ---------------------------------------------------------------------------

/// Supported epoch Merkle tree digest algorithms (`HIP-1482` / `HIP-1502`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MerkleHashAlg {
    Keccak256,
    Sha256,
}

impl MerkleHashAlg {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Keccak256 => "keccak256",
            Self::Sha256 => "sha256",
        }
    }

    fn digest_parts(self, prefix: u8, parts: &[&[u8]]) -> [u8; 32] {
        match self {
            Self::Keccak256 => {
                let mut h = Keccak256::new();
                h.update([prefix]);
                for p in parts {
                    h.update(p);
                }
                let out = h.finalize();
                let mut arr = [0u8; 32];
                arr.copy_from_slice(&out);
                arr
            }
            Self::Sha256 => {
                let mut h = Sha256::new();
                h.update([prefix]);
                for p in parts {
                    h.update(p);
                }
                let out = h.finalize();
                let mut arr = [0u8; 32];
                arr.copy_from_slice(&out);
                arr
            }
        }
    }
}

/// Domain-separated Merkle leaf digest (`H(0x00 || payload)`).
pub fn hash_merkle_leaf(alg: MerkleHashAlg, payload: &[u8]) -> [u8; 32] {
    alg.digest_parts(0x00, &[payload])
}

/// Domain-separated Merkle internal node digest (`H(0x01 || left || right)`).
pub fn hash_merkle_node(alg: MerkleHashAlg, left: &[u8; 32], right: &[u8; 32]) -> [u8; 32] {
    alg.digest_parts(0x01, &[left, right])
}

/// Computes the canonical epoch Merkle leaf for a verified `hanzo-receipt-v1:` PoAI receipt.
pub fn poai_receipt_leaf_hash(
    receipt: &PoAIComputeReceipt,
    alg: MerkleHashAlg,
) -> Result<[u8; 32], LightVerifierError> {
    let payload_sha = normalize_hash32(&receipt.payload_sha256)
        .map_err(|e| LightVerifierError::InvalidReceipt(format!("payload_sha256: {e}")))?;
    let epoch_be = receipt.epoch.to_be_bytes();
    Ok(alg.digest_parts(
        0x00,
        &[
            b"hanzo-receipt-v1:",
            payload_sha.as_bytes(),
            b":",
            receipt.receipt_id.as_bytes(),
            b":",
            receipt.node_id.as_bytes(),
            b":",
            &epoch_be,
        ],
    ))
}

/// Position of a sibling digest relative to the current hash while walking a Merkle branch.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MerkleSide {
    Left,
    Right,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MerkleProofStep {
    pub sibling_hex: String,
    pub side: MerkleSide,
}

/// Compact stateless Merkle inclusion proof against an epoch `merkle_root`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MerkleInclusionProof {
    pub hash_alg: MerkleHashAlg,
    pub leaf_index: u64,
    pub leaf_hash_hex: String,
    pub epoch_merkle_root_hex: String,
    pub steps: Vec<MerkleProofStep>,
}

/// Builds a canonical binary Merkle inclusion proof for `leaves[leaf_index]`.
/// When a tree level has an odd number of nodes, the final node is duplicated.
pub fn build_merkle_proof(
    leaves: &[[u8; 32]],
    leaf_index: usize,
    alg: MerkleHashAlg,
) -> Result<MerkleInclusionProof, LightVerifierError> {
    if leaves.is_empty() || leaf_index >= leaves.len() {
        return Err(LightVerifierError::InvalidMerkleProof(
            "leaf_index out of bounds for empty or smaller leaf set".to_string(),
        ));
    }
    let mut level = leaves.to_vec();
    let mut idx = leaf_index;
    let mut steps = Vec::new();
    while level.len() > 1 {
        let is_right = idx % 2 == 1;
        let sibling_idx = if is_right {
            idx - 1
        } else if idx + 1 < level.len() {
            idx + 1
        } else {
            idx
        };
        steps.push(MerkleProofStep {
            sibling_hex: hex_lower(&level[sibling_idx]),
            side: if is_right {
                MerkleSide::Left
            } else {
                MerkleSide::Right
            },
        });
        let mut next = Vec::with_capacity(level.len().div_ceil(2));
        for pair in level.chunks(2) {
            let left = &pair[0];
            let right = pair.get(1).unwrap_or(&pair[0]);
            next.push(hash_merkle_node(alg, left, right));
        }
        level = next;
        idx /= 2;
    }
    Ok(MerkleInclusionProof {
        hash_alg: alg,
        leaf_index: leaf_index as u64,
        leaf_hash_hex: hex_lower(&leaves[leaf_index]),
        epoch_merkle_root_hex: hex_lower(&level[0]),
        steps,
    })
}

fn parse_hash32_bytes(raw: &str, label: &str) -> Result<[u8; 32], LightVerifierError> {
    let norm = normalize_hash32(raw)
        .map_err(|e| LightVerifierError::InvalidMerkleProof(format!("{label}: {e}")))?;
    let bytes = hex_decode(&norm)
        .map_err(|e| LightVerifierError::InvalidMerkleProof(format!("{label}: {e}")))?;
    let mut out = [0u8; 32];
    out.copy_from_slice(&bytes);
    Ok(out)
}

/// Verifies that `leaf_hash` is included in `proof.epoch_merkle_root_hex`.
pub fn verify_merkle_inclusion_proof(
    leaf_hash: &[u8; 32],
    proof: &MerkleInclusionProof,
) -> Result<[u8; 32], LightVerifierError> {
    if proof.steps.len() > MAX_MERKLE_PROOF_DEPTH {
        return Err(LightVerifierError::MerkleProofTooDeep {
            depth: proof.steps.len(),
            max_depth: MAX_MERKLE_PROOF_DEPTH,
        });
    }
    let claimed_leaf = parse_hash32_bytes(&proof.leaf_hash_hex, "leaf_hash_hex")?;
    if !bool::from(claimed_leaf.ct_eq(leaf_hash)) {
        return Err(LightVerifierError::MerkleLeafMismatch {
            expected: hex_lower(leaf_hash),
            got: hex_lower(&claimed_leaf),
        });
    }
    let expected_root = parse_hash32_bytes(&proof.epoch_merkle_root_hex, "epoch_merkle_root_hex")?;

    let mut acc = *leaf_hash;
    for (i, step) in proof.steps.iter().enumerate() {
        let sibling = parse_hash32_bytes(&step.sibling_hex, &format!("steps[{i}].sibling_hex"))?;
        acc = match step.side {
            MerkleSide::Left => hash_merkle_node(proof.hash_alg, &sibling, &acc),
            MerkleSide::Right => hash_merkle_node(proof.hash_alg, &acc, &sibling),
        };
    }

    if !bool::from(acc.ct_eq(&expected_root)) {
        return Err(LightVerifierError::MerkleRootMismatch {
            expected: hex_lower(&expected_root),
            got: hex_lower(&acc),
        });
    }
    Ok(acc)
}

/// Sampled PoAI compute receipt + Merkle inclusion proof sent to a Tier 0 light verifier.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PoAIReceiptSample {
    pub epoch: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expected_network: Option<String>,
    pub receipt: PoAIComputeReceipt,
    pub merkle_proof: MerkleInclusionProof,
    pub challenge_nonce: String,
}

/// Compact ML-DSA-65 signed attestation produced by a Tier 0 light verifier after
/// verifying a sampled PoAI receipt + epoch Merkle inclusion proof.
/// Eligible for zero-capital `Karma` / `AIVault` OSS pool rewards (`HIP-1502 §5`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LightVerificationAttestation {
    pub version: u32,
    pub sig_alg: String,
    pub attestation_id: String,
    pub verifier_node_id: String,
    pub verifier_public_key_b64: String,
    pub epoch: u32,
    pub receipt_id: String,
    pub receipt_leaf_hex: String,
    pub epoch_merkle_root_hex: String,
    pub hash_alg: MerkleHashAlg,
    pub challenge_nonce: String,
    pub verified: bool,
    pub reward_pool: String,
    pub attested_at_unix: i64,
    pub payload_sha256: String,
    pub signature_b64: String,
}

impl LightVerificationAttestation {
    pub fn canonical_preimage(&self) -> String {
        [
            "hanzo-light-attest-v1".to_string(),
            self.sig_alg.clone(),
            self.verifier_node_id.clone(),
            self.epoch.to_string(),
            self.receipt_id.clone(),
            self.receipt_leaf_hex.clone(),
            self.epoch_merkle_root_hex.clone(),
            self.hash_alg.as_str().to_string(),
            self.challenge_nonce.clone(),
            self.verified.to_string(),
            self.reward_pool.clone(),
            self.attested_at_unix.to_string(),
        ]
        .join("\n")
    }

    pub fn signing_message(&self) -> Vec<u8> {
        format!("{LIGHT_VERIFIER_ATTESTATION_DOMAIN}{}", self.payload_sha256).into_bytes()
    }

    /// Statelessly verifies this light verifier's ML-DSA-65 attestation signature and digest.
    pub fn verify(&self) -> Result<(), LightVerifierError> {
        if self.version != POAI_RECEIPT_VERSION || self.sig_alg != POAI_SIG_ALG_MLDSA65 {
            return Err(LightVerifierError::InvalidAttestation(format!(
                "require version={POAI_RECEIPT_VERSION} sig_alg=\"{POAI_SIG_ALG_MLDSA65}\""
            )));
        }
        if !self.verified {
            return Err(LightVerifierError::InvalidAttestation(
                "attestation.verified must be true".to_string(),
            ));
        }
        let pk_raw = decode_b64_any(&self.verifier_public_key_b64).map_err(|e| {
            LightVerifierError::InvalidAttestation(format!("bad verifier_public_key_b64: {e}"))
        })?;
        if pk_raw.len() != MLDSA65_PUBKEY_BYTES {
            return Err(LightVerifierError::InvalidAttestation(format!(
                "verifier pubkey must be {MLDSA65_PUBKEY_BYTES} bytes"
            )));
        }
        if derive_mldsa65_node_id(&pk_raw) != self.verifier_node_id {
            return Err(LightVerifierError::InvalidAttestation(
                "verifier_node_id does not match verifier_public_key_b64".to_string(),
            ));
        }
        let expected_sha = hex_lower(&Sha256::digest(self.canonical_preimage().as_bytes()));
        if !bool::from(expected_sha.as_bytes().ct_eq(self.payload_sha256.as_bytes()))
            || self.attestation_id != format!("lva-{}", &expected_sha[..16])
        {
            return Err(LightVerifierError::InvalidAttestation(
                "attestation payload_sha256 or attestation_id mismatch".to_string(),
            ));
        }
        let sig_raw = decode_b64_any(&self.signature_b64).map_err(|e| {
            LightVerifierError::InvalidAttestation(format!("bad signature_b64: {e}"))
        })?;
        mldsa65_verify(&pk_raw, &self.signing_message(), &sig_raw)
            .map_err(LightVerifierError::InvalidAttestation)
    }
}

/// Statelessly verifies a sampled `hanzo-receipt-v1:` ML-DSA-65 PoAI compute receipt
/// plus its Merkle inclusion proof against the epoch `merkle_root`, then signs and
/// returns a compact ML-DSA-65 [`LightVerificationAttestation`] eligible for `Karma`
/// / `AIVault` OSS pool rewards.
pub fn verify_poai_receipt_sample(
    sample: &PoAIReceiptSample,
    verifier_keypair: &NodeKeypair,
    now_unix: i64,
    max_age_sec: i64,
) -> Result<LightVerificationAttestation, LightVerifierError> {
    let nonce = sample.challenge_nonce.trim();
    if nonce.is_empty() || nonce.len() > 128 {
        return Err(LightVerifierError::InvalidChallengeNonce(
            "challenge_nonce must be 1..=128 chars".to_string(),
        ));
    }
    if sample.receipt.epoch != sample.epoch {
        return Err(LightVerifierError::EpochMismatch {
            expected: sample.epoch,
            got: sample.receipt.epoch,
        });
    }

    // 1. Verify the PoAI compute receipt's ML-DSA-65 signature & schema (`hanzo-receipt-v1:`).
    sample
        .receipt
        .verify(
            sample.expected_network.as_deref(),
            now_unix,
            max_age_sec,
            None,
            None,
        )
        .map_err(LightVerifierError::InvalidReceipt)?;

    // 2. Recompute the receipt leaf digest and verify its Merkle inclusion proof.
    let leaf_hash = poai_receipt_leaf_hash(&sample.receipt, sample.merkle_proof.hash_alg)?;
    let verified_root = verify_merkle_inclusion_proof(&leaf_hash, &sample.merkle_proof)?;

    // 3. Emit a compact ML-DSA-65 signed attestation from this light verifier.
    let mut attestation = LightVerificationAttestation {
        version: POAI_RECEIPT_VERSION,
        sig_alg: POAI_SIG_ALG_MLDSA65.to_string(),
        attestation_id: String::new(),
        verifier_node_id: verifier_keypair.node_id(),
        verifier_public_key_b64: verifier_keypair.public_key_b64(),
        epoch: sample.epoch,
        receipt_id: sample.receipt.receipt_id.clone(),
        receipt_leaf_hex: hex_lower(&leaf_hash),
        epoch_merkle_root_hex: hex_lower(&verified_root),
        hash_alg: sample.merkle_proof.hash_alg,
        challenge_nonce: nonce.to_string(),
        verified: true,
        reward_pool: LIGHT_VERIFIER_REWARD_POOL.to_string(),
        attested_at_unix: now_unix,
        payload_sha256: String::new(),
        signature_b64: String::new(),
    };
    let digest = hex_lower(&Sha256::digest(attestation.canonical_preimage().as_bytes()));
    attestation.attestation_id = format!("lva-{}", &digest[..16]);
    attestation.payload_sha256 = digest;
    attestation.signature_b64 = verifier_keypair.sign_b64(&attestation.signing_message());
    attestation.verify()?;
    Ok(attestation)
}

// ---------------------------------------------------------------------------
// Comprehensive Unit Tests (HIP-1502 §5 & HIP-1473 §3)
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use crate::dev::Dev;
    use crate::engine::Engine;
    use crate::ledger::Ledger;
    use crate::network_worker::policy::ContributionPolicy;
    use crate::network_worker::protocol::detect_community_profile;
    use crate::network_worker::{NetworkWorker, NetworkWorkerConfig};
    use crate::pins::Pins;
    use crate::research::Research;
    use crate::tasks_worker::GpuInventory;
    use base64::engine::general_purpose::STANDARD as B64_STD;
    use base64::Engine as _;
    use blst::min_pk::SecretKey;
    use lux_consensus::cert::{Registration, Vote, DST};
    use lux_consensus::finality::{canonical_vote_message, Position};
    use lux_consensus::pop;
    use std::io::{Read, Write};
    use std::net::TcpListener;
    use std::sync::{Arc, Mutex};
    use std::time::Duration;
    use tokio::sync::Notify;

    fn kp_from_byte(tag: u8) -> NodeKeypair {
        NodeKeypair::from_seed(&[tag; 32]).unwrap()
    }

    fn make_validator_committee(weights: &[u64]) -> (Vec<NodeKeypair>, Vec<CheckpointValidator>) {
        let mut kps = Vec::with_capacity(weights.len());
        let mut vals = Vec::with_capacity(weights.len());
        for (i, &w) in weights.iter().enumerate() {
            let kp = kp_from_byte((i as u8) + 11);
            vals.push(CheckpointValidator {
                validator_id: kp.node_id(),
                mldsa65_public_key_b64: kp.public_key_b64(),
                stake_weight: w,
            });
            kps.push(kp);
        }
        (kps, vals)
    }

    fn make_unsigned_checkpoint(vals: &[CheckpointValidator]) -> QuasarCheckpoint {
        QuasarCheckpoint {
            chain_id: 36963,
            epoch: 42,
            height: 100_042,
            checkpoint_hash: hex_lower(&Sha256::digest(b"quasar-cp-100042")),
            state_root: hex_lower(&Sha256::digest(b"quasar-state-100042")),
            validator_set_root: compute_validator_set_root(vals).unwrap(),
            signatures: Vec::new(),
        }
    }

    fn make_signed_poai_receipt(kp: &NodeKeypair, epoch: u32, workload: &str) -> PoAIComputeReceipt {
        let mut r = PoAIComputeReceipt {
            version: POAI_RECEIPT_VERSION,
            sig_alg: POAI_SIG_ALG_MLDSA65.to_string(),
            receipt_id: String::new(),
            node_id: String::new(),
            public_key_b64: String::new(),
            network: "mainnet".to_string(),
            workload_id: workload.to_string(),
            model: "zen7-35b-a3b".to_string(),
            model_hash: hex_lower(&Sha256::digest(b"zen7-35b-a3b-weights")),
            input_tokens: 512,
            output_tokens: 256,
            compute_ms: 840,
            epoch,
            issued_at_unix: 1_766_500_000,
            nonce: format!("nonce-{workload}"),
            payload_sha256: String::new(),
            signature_b64: String::new(),
        };
        r.sign(kp).unwrap();
        r
    }

    fn hw_raspberry_pi_5() -> HardwareInventory {
        HardwareInventory {
            hostname: "rpi5-verifier".into(),
            os: "linux".into(),
            arch: "aarch64".into(),
            cpus: 4,
            cpu_model: "Raspberry Pi 5 Model B Rev 1.0 (BCM2712 Cortex-A76)".into(),
            memory_bytes: 4 << 30,
            cuda: String::new(),
            driver: String::new(),
            rocm: String::new(),
            gpus: vec![],
            backends: vec!["CPU".into()],
        }
    }

    fn hw_ios_mobile() -> HardwareInventory {
        HardwareInventory {
            hostname: "iphone-16-pro".into(),
            os: "ios".into(),
            arch: "arm64".into(),
            cpus: 6,
            cpu_model: "Apple A18 Pro".into(),
            memory_bytes: 8 << 30,
            cuda: String::new(),
            driver: String::new(),
            rocm: String::new(),
            gpus: vec![GpuInventory {
                name: "Apple A18 Pro GPU".into(),
                memory_total: "8192 MiB".into(),
                arch: "ios-metal".into(),
                unified: true,
                uuid: String::new(),
            }],
            backends: vec!["CPU".into(), "IOS-METAL".into()],
        }
    }

    #[test]
    fn verify_quasar_checkpoint_accepts_supermajority_and_fails_closed_on_faults() {
        // Weighted committee: total stake = 300 -> >= 2/3 requires >= 200.
        let (kps, vals) = make_validator_committee(&[100, 100, 60, 40]);
        let mut cp = make_unsigned_checkpoint(&vals);

        // 1. Valid >= 2/3 weighted quorum (100 + 100 = 200 / 300) passes cleanly.
        cp.signatures = vec![
            sign_quasar_checkpoint(&kps[0], &vals[0].validator_id, &cp).unwrap(),
            sign_quasar_checkpoint(&kps[1], &vals[1].validator_id, &cp).unwrap(),
        ];
        let verified = verify_quasar_checkpoint(&cp, &vals).expect("200/300 >= 2/3 must pass");
        assert_eq!(verified.signed_stake, 200);
        assert_eq!(verified.total_stake, 300);
        assert_eq!(verified.signer_count, 2);

        // 2. < 2/3 stake weight (100 + 60 = 160 / 300) MUST fail closed.
        let mut cp_low = make_unsigned_checkpoint(&vals);
        cp_low.signatures = vec![
            sign_quasar_checkpoint(&kps[0], &vals[0].validator_id, &cp_low).unwrap(),
            sign_quasar_checkpoint(&kps[2], &vals[2].validator_id, &cp_low).unwrap(),
        ];
        let err = verify_quasar_checkpoint(&cp_low, &vals).unwrap_err();
        assert!(
            matches!(
                err,
                LightVerifierError::InsufficientQuorumStake {
                    signed_stake: 160,
                    total_stake: 300,
                    required_stake: 200
                }
            ),
            "expected InsufficientQuorumStake, got {err:?}"
        );

        // 3. Duplicate validator IDs MUST fail closed even if repeating stake would exceed 2/3.
        let mut cp_dup = make_unsigned_checkpoint(&vals);
        let sig0 = sign_quasar_checkpoint(&kps[0], &vals[0].validator_id, &cp_dup).unwrap();
        cp_dup.signatures = vec![sig0.clone(), sig0.clone(), sig0];
        let err = verify_quasar_checkpoint(&cp_dup, &vals).unwrap_err();
        assert!(
            matches!(err, LightVerifierError::DuplicateValidatorSigner(_)),
            "expected DuplicateValidatorSigner, got {err:?}"
        );

        // 4. Tampered ML-DSA-65 signature MUST fail closed.
        let mut cp_tampered = cp.clone();
        let mut sig_bytes = B64_STD.decode(&cp_tampered.signatures[1].signature_b64).unwrap();
        sig_bytes[17] ^= 0xff;
        cp_tampered.signatures[1].signature_b64 = B64_STD.encode(sig_bytes);
        let err = verify_quasar_checkpoint(&cp_tampered, &vals).unwrap_err();
        assert!(
            matches!(err, LightVerifierError::InvalidCheckpointSignature { .. }),
            "expected InvalidCheckpointSignature, got {err:?}"
        );

        // 5. Tampered checkpoint_hash after signing MUST fail closed.
        let mut cp_bad_hash = cp.clone();
        cp_bad_hash.checkpoint_hash = hex_lower(&Sha256::digest(b"forged-checkpoint"));
        let err = verify_quasar_checkpoint(&cp_bad_hash, &vals).unwrap_err();
        assert!(matches!(
            err,
            LightVerifierError::InvalidCheckpointSignature { .. }
        ));
    }

    #[test]
    fn verify_quasar_quorum_cert_stateless_bls_weighted_passes_and_fails_closed() {
        let mut sks = Vec::new();
        let mut regs = Vec::new();
        for i in 0u8..4 {
            let ikm = [i + 1; 32];
            let sk = SecretKey::key_gen(&ikm, &[]).unwrap();
            let pk = sk.sk_to_pk().compress().to_vec();
            let mut node = [0u8; 20];
            node[0] = i + 1;
            let proof = pop::sign(&sk, &node, &pk);
            regs.push(Registration {
                node,
                public_key: pk,
                proof,
                weight: 100,
            });
            sks.push((node, sk));
        }
        let set = ValidatorSet::register(regs).unwrap();
        let chain_id = [0x36; 32];
        let pos = Position {
            chain_id,
            height: 77,
            round: 1,
            block_id: [0x11; 32],
            parent_id: [0x10; 32],
            canonical_id: [0x22; 32],
            parent_canonical_id: [0x21; 32],
            execution_state_root: [0x33; 32],
            payload_root: [0x44; 32],
            validator_set_root: [0x55; 32],
        };
        let msg = canonical_vote_message(&pos, true);
        let make_vote = |idx: usize| Vote {
            node_id: sks[idx].0,
            accept: true,
            signature: sks[idx].1.sign(&msg, DST, &[]).compress().to_vec(),
        };

        // Valid 3-of-4 Quasar QuorumCert passes statelessly.
        let valid_qc = QuorumCert::assemble(
            Finality::Quasar,
            pos,
            3,
            &[make_vote(0), make_vote(1), make_vote(2)],
        )
        .unwrap();
        let summary =
            verify_quasar_quorum_cert(&valid_qc, &set, Some(chain_id), Some([0x55; 32]), 1)
                .expect("valid 3/4 QuorumCert must pass");
        assert_eq!(summary.height, 77);
        assert_eq!(summary.signer_count, 3);
        assert_eq!(summary.signed_stake, 300);
        assert_eq!(summary.total_stake, 400);

        // < 2/3 votes (2-of-4) fails closed.
        let mut under_qc = valid_qc.clone();
        under_qc.votes.pop();
        assert!(matches!(
            verify_quasar_quorum_cert(&under_qc, &set, Some(chain_id), Some([0x55; 32]), 1),
            Err(LightVerifierError::QuorumCertRejected(_))
        ));

        // Duplicate signer in QuorumCert fails closed.
        let mut dup_qc = valid_qc.clone();
        dup_qc.votes[2] = dup_qc.votes[0].clone();
        assert!(matches!(
            verify_quasar_quorum_cert(&dup_qc, &set, Some(chain_id), Some([0x55; 32]), 1),
            Err(LightVerifierError::DuplicateValidatorSigner(_))
        ));

        // Tampered BLS signature fails closed.
        let mut bad_sig_qc = valid_qc.clone();
        bad_sig_qc.votes[1].signature[5] ^= 0xaa;
        assert!(matches!(
            verify_quasar_quorum_cert(&bad_sig_qc, &set, Some(chain_id), Some([0x55; 32]), 1),
            Err(LightVerifierError::QuorumCertRejected(_))
        ));
    }

    #[test]
    fn verify_poai_receipt_sample_merkle_keccak_and_sha256_emits_signed_attestation() {
        let worker_kp = kp_from_byte(0x41);
        let verifier_kp = kp_from_byte(0x77);
        let r0 = make_signed_poai_receipt(&worker_kp, 19, "task-0");
        let r1 = make_signed_poai_receipt(&worker_kp, 19, "task-1");
        let r2 = make_signed_poai_receipt(&worker_kp, 19, "task-2");

        for alg in [MerkleHashAlg::Keccak256, MerkleHashAlg::Sha256] {
            let leaves = vec![
                poai_receipt_leaf_hash(&r0, alg).unwrap(),
                poai_receipt_leaf_hash(&r1, alg).unwrap(),
                poai_receipt_leaf_hash(&r2, alg).unwrap(),
            ];
            let proof = build_merkle_proof(&leaves, 1, alg).unwrap();
            let sample = PoAIReceiptSample {
                epoch: 19,
                expected_network: Some("mainnet".to_string()),
                receipt: r1.clone(),
                merkle_proof: proof.clone(),
                challenge_nonce: "challenge-epoch-19-slot-3".to_string(),
            };

            let att = verify_poai_receipt_sample(&sample, &verifier_kp, 1_766_500_050, 300)
                .expect("valid PoAI receipt + Merkle proof must pass");
            att.verify()
                .expect("emitted ML-DSA-65 LightVerificationAttestation must verify");
            assert!(att.verified);
            assert_eq!(att.verifier_node_id, verifier_kp.node_id());
            assert_eq!(att.receipt_id, r1.receipt_id);
            assert_eq!(att.reward_pool, LIGHT_VERIFIER_REWARD_POOL);
            assert_eq!(att.hash_alg, alg);

            // Tampered receipt leaf fails closed.
            let mut bad_leaf_sample = sample.clone();
            bad_leaf_sample.merkle_proof.leaf_hash_hex =
                hex_lower(&Sha256::digest(b"tampered-leaf"));
            assert!(matches!(
                verify_poai_receipt_sample(&bad_leaf_sample, &verifier_kp, 1_766_500_050, 300),
                Err(LightVerifierError::MerkleLeafMismatch { .. })
            ));

            // Tampered sibling proof step fails closed.
            let mut bad_proof_sample = sample.clone();
            bad_proof_sample.merkle_proof.steps[0].sibling_hex =
                hex_lower(&Sha256::digest(b"forged-sibling"));
            assert!(matches!(
                verify_poai_receipt_sample(&bad_proof_sample, &verifier_kp, 1_766_500_050, 300),
                Err(LightVerifierError::MerkleRootMismatch { .. })
            ));

            // Tampered receipt output_tokens fails receipt verification before Merkle check.
            let mut bad_rcpt_sample = sample.clone();
            bad_rcpt_sample.receipt.output_tokens += 1;
            assert!(matches!(
                verify_poai_receipt_sample(&bad_rcpt_sample, &verifier_kp, 1_766_500_050, 300),
                Err(LightVerifierError::InvalidReceipt(_))
            ));

            // Tampered attestation fails self-verification.
            let mut bad_att = att.clone();
            bad_att.challenge_nonce = "tampered-nonce".to_string();
            assert!(matches!(
                bad_att.verify(),
                Err(LightVerifierError::InvalidAttestation(_))
            ));
        }
    }

    #[test]
    fn mobile_and_ram_budget_circuit_breakers_enforce_256mib_and_hip1473_gating() {
        assert_eq!(LIGHT_VERIFIER_MAX_RAM_BYTES, 256 * 1024 * 1024);

        let mobile_cfg = MobileGateConfig::for_host(true);
        assert!(mobile_cfg.foreground_only);
        assert_eq!(
            mobile_cfg.effective_max_ram_bytes(),
            LIGHT_VERIFIER_MAX_RAM_BYTES
        );

        let nominal = RuntimeGateSnapshot {
            in_foreground: true,
            battery_pct: Some(75),
            charging: false,
            thermal_state: ThermalState::Nominal,
            metered_cellular: false,
            current_rss_bytes: 128 * 1024 * 1024,
        };
        assert_eq!(
            evaluate_light_gate(&mobile_cfg, &nominal),
            LightGateDecision::Allowed
        );

        // Exceeding 256 MiB RAM budget pauses immediately (even on Pi / non-mobile).
        let pi_cfg = MobileGateConfig::for_host(false);
        let over_ram = RuntimeGateSnapshot {
            current_rss_bytes: LIGHT_VERIFIER_MAX_RAM_BYTES + 1,
            ..nominal.clone()
        };
        assert_eq!(
            evaluate_light_gate(&pi_cfg, &over_ram),
            LightGateDecision::Paused(LightGatePauseReason::MemoryBudgetExceeded {
                rss_bytes: LIGHT_VERIFIER_MAX_RAM_BYTES + 1,
                limit_bytes: LIGHT_VERIFIER_MAX_RAM_BYTES,
            })
        );

        // Backgrounded mobile pauses (HIP-1473 §3 foreground-only).
        let bg = RuntimeGateSnapshot {
            in_foreground: false,
            ..nominal.clone()
        };
        assert_eq!(
            evaluate_light_gate(&mobile_cfg, &bg),
            LightGateDecision::Paused(LightGatePauseReason::MobileBackgrounded)
        );

        // Low battery while unplugged pauses; charging overrides low battery.
        let low_batt = RuntimeGateSnapshot {
            battery_pct: Some(15),
            charging: false,
            ..nominal.clone()
        };
        assert_eq!(
            evaluate_light_gate(&mobile_cfg, &low_batt),
            LightGateDecision::Paused(LightGatePauseReason::LowBattery {
                battery_pct: 15,
                min_required_pct: DEFAULT_MIN_BATTERY_PCT,
            })
        );
        let low_batt_charging = RuntimeGateSnapshot {
            charging: true,
            ..low_batt
        };
        assert_eq!(
            evaluate_light_gate(&mobile_cfg, &low_batt_charging),
            LightGateDecision::Allowed
        );

        // Serious/Critical thermal state pauses both mobile and SBC.
        let hot = RuntimeGateSnapshot {
            thermal_state: ThermalState::Serious,
            ..nominal.clone()
        };
        assert_eq!(
            evaluate_light_gate(&pi_cfg, &hot),
            LightGateDecision::Paused(LightGatePauseReason::ThermalThrottled {
                state: ThermalState::Serious
            })
        );

        // Metered cellular pauses on mobile when allow_metered_cellular == false.
        let cellular = RuntimeGateSnapshot {
            metered_cellular: true,
            ..nominal
        };
        assert_eq!(
            evaluate_light_gate(&mobile_cfg, &cellular),
            LightGateDecision::Paused(LightGatePauseReason::MeteredCellularBlocked)
        );
    }

    #[tokio::test]
    async fn tier0_edge_pi_and_mobile_advertise_light_verifier_workloads_and_enforce_gating() {
        // 1. Hardware auto-classification for Raspberry Pi 5 (4 GB ARM SBC) & iOS mobile.
        let pi_hw = hw_raspberry_pi_5();
        let pi_profile = detect_community_profile(&pi_hw, None, None);
        assert_eq!(pi_profile.tier, DeviceTier::Tier0Edge);
        assert!(is_arm_sbc(&pi_hw));
        assert!(is_tier0_auto_eligible(&pi_hw, &pi_profile));

        let ios_hw = hw_ios_mobile();
        let ios_profile = detect_community_profile(&ios_hw, None, None);
        assert_eq!(ios_profile.backend, ComputeBackend::IosMetal);
        assert_eq!(ios_profile.tier, DeviceTier::Tier0Edge);
        assert!(is_mobile_host(&ios_hw, ios_profile.backend));

        // 2. Capture registration + heartbeat over mock HTTP and verify advertised workload_classes
        //    include ["light_verify", "qos_sample", "oss_relay"] with zero-capital policy.
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = format!("http://{}", listener.local_addr().unwrap());
        let cap_reg: Arc<Mutex<Option<serde_json::Value>>> = Arc::new(Mutex::new(None));
        let cap_hb: Arc<Mutex<Option<serde_json::Value>>> = Arc::new(Mutex::new(None));
        let cap_reg_srv = Arc::clone(&cap_reg);
        let cap_hb_srv = Arc::clone(&cap_hb);

        std::thread::spawn(move || {
            for _ in 0..2 {
                let Ok((mut stream, _)) = listener.accept() else {
                    break;
                };
                let _ = stream.set_read_timeout(Some(Duration::from_secs(3)));
                let mut buf = Vec::new();
                let mut tmp = [0u8; 4096];
                let mut header_end = None;
                let mut content_len = 0usize;
                while let Ok(n) = stream.read(&mut tmp) {
                    if n == 0 {
                        break;
                    }
                    buf.extend_from_slice(&tmp[..n]);
                    if header_end.is_none() {
                        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                            header_end = Some(pos + 4);
                            let hdr = String::from_utf8_lossy(&buf[..pos]);
                            for line in hdr.lines() {
                                if let Some((k, v)) = line.split_once(':') {
                                    if k.eq_ignore_ascii_case("content-length") {
                                        content_len = v.trim().parse().unwrap_or(0);
                                    }
                                }
                            }
                        }
                    }
                    if let Some(he) = header_end {
                        if buf.len() >= he + content_len {
                            break;
                        }
                    }
                }
                let Some(he) = header_end else {
                    continue;
                };
                let first_line = String::from_utf8_lossy(&buf[..he])
                    .lines()
                    .next()
                    .unwrap_or("")
                    .to_string();
                let body: serde_json::Value =
                    serde_json::from_slice(&buf[he..he + content_len]).unwrap_or_default();
                if first_line.contains("/v1/network/nodes/register") {
                    *cap_reg_srv.lock().unwrap() = Some(body);
                } else if first_line.contains("/v1/network/nodes/heartbeat") {
                    *cap_hb_srv.lock().unwrap() = Some(body);
                }
                let resp = r#"{"ok":true}"#;
                let reply = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    resp.len(),
                    resp
                );
                let _ = stream.write_all(reply.as_bytes());
            }
        });

        let dir = tempfile::tempdir().unwrap();
        let ledger = Arc::new(Ledger::open(dir.path().join("ledger")));
        let pins = Arc::new(Pins::load(&dir.path().join("pins.json")));
        let engine = Arc::new(Engine::new(pins));
        let idle = Arc::new(Notify::new());
        let dev = Arc::new(Dev::with_notify(ledger.clone(), Some(engine), idle.clone()));
        let research = Arc::new(Research::with_db_path_and_notify(
            dir.path().join("research.sqlite"),
            ledger,
            idle.clone(),
        ));
        let cfg = NetworkWorkerConfig {
            cloud_api: addr,
            policy_path: dir.path().join("contribute").join("policy.json"),
            key_path: dir.path().join("contribute").join("node.ed25519"),
            heartbeat_interval: Duration::from_secs(30),
            max_gpu_util_pct: 5.0,
            probe_gpu_util: false,
            safe_memory_cap_gb: None,
            force_busy_reason: None,
        };
        let worker = NetworkWorker::for_test(
            cfg,
            ios_hw,
            dev,
            research,
            idle,
            Some("tok"),
            dir.path().join("gpu.lock"),
        );

        let kp = worker.ensure_keypair().unwrap();
        // Zero-capital Tier-0 light-verifier policy (stake_amount: None, zen8_beta_opt_in: false).
        let mut policy = ContributionPolicy {
            version: 1,
            node_id: kp.node_id(),
            public_key_b64: kp.public_key_b64(),
            network: "mainnet".to_string(),
            enabled: true,
            consent_granted: Some(true),
            share_scope: "network".to_string(),
            execution_classes: vec![],
            max_cpu_cores: Some(2),
            max_memory_gb: Some(1),
            max_gpu_percent: Some(0),
            hours_per_day: Some(24.0),
            schedule: None,
            zen8_beta_opt_in: false,
            light_verifier: true,
            min_availability_pct: None,
            qualification_hours: None,
            committed_epoch_hours: None,
            when_idle_only: Some(true),
            stake_amount: None,
            owner_subject: Some("hanzo/pi-user".to_string()),
            org_id: Some("hanzo".to_string()),
            issued_at_unix: 1_766_500_000,
            nonce: "nonce-tier0-zero-cap".to_string(),
            payload_sha256: String::new(),
            signature_b64: String::new(),
        };
        let pre = policy.canonical_preimage();
        policy.payload_sha256 = hex_lower(&Sha256::digest(pre.as_bytes()));
        policy.signature_b64 = B64_STD.encode(kp.sign(policy.payload_sha256.as_bytes()));
        policy
            .check_network_opt_in()
            .expect("zero-capital Tier-0 light_verifier policy must pass opt-in");

        let policy_path = dir.path().join("contribute").join("policy.json");
        std::fs::create_dir_all(policy_path.parent().unwrap()).unwrap();
        std::fs::write(&policy_path, serde_json::to_vec(&policy).unwrap()).unwrap();

        worker.register_node(&policy).await.unwrap();
        worker.send_heartbeat(&policy, true, None).await.unwrap();

        let reg = cap_reg.lock().unwrap().clone().expect("captured register");
        let reg_wcs: Vec<&str> = reg["workload_classes"]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(|v| v.as_str())
            .collect();
        for expected in LIGHT_VERIFIER_WORKLOAD_CLASSES {
            assert!(
                reg_wcs.contains(expected),
                "register workload_classes missing {expected}: {reg_wcs:?}"
            );
        }
        assert_eq!(reg["stake_amount"], 0.0);

        let hb = cap_hb.lock().unwrap().clone().expect("captured heartbeat");
        let hb_wcs: Vec<&str> = hb["heartbeats"][0]["workload_classes"]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(|v| v.as_str())
            .collect();
        for expected in LIGHT_VERIFIER_WORKLOAD_CLASSES {
            assert!(
                hb_wcs.contains(expected),
                "heartbeat workload_classes missing {expected}: {hb_wcs:?}"
            );
        }

        // Verify summary_json and status_json expose light_verifier status & <=256 MiB budget.
        let summary = worker.summary_json();
        assert_eq!(summary["light_verifier"]["active"], true);
        assert_eq!(summary["light_verifier"]["zero_capital_eligible"], true);
        assert_eq!(
            summary["light_verifier"]["max_ram_bytes"],
            LIGHT_VERIFIER_MAX_RAM_BYTES
        );
        let status = worker.status_json();
        assert_eq!(status["light_verifier"]["active"], true);
        assert_eq!(status["light_verifier"]["is_mobile"], true);

        // Verify mobile foreground gating pauses busy_status when backgrounded or over 256 MiB.
        worker.set_light_gate_snapshot(RuntimeGateSnapshot {
            in_foreground: false,
            ..RuntimeGateSnapshot::default()
        });
        let (busy_reason, _) = worker.busy_status(&policy).await;
        assert_eq!(
            busy_reason.as_deref(),
            Some("light_verifier_paused:mobile_backgrounded")
        );

        worker.set_light_gate_snapshot(RuntimeGateSnapshot {
            in_foreground: true,
            current_rss_bytes: LIGHT_VERIFIER_MAX_RAM_BYTES + 4096,
            ..RuntimeGateSnapshot::default()
        });
        let (busy_reason, _) = worker.busy_status(&policy).await;
        assert_eq!(
            busy_reason.as_deref(),
            Some("light_verifier_paused:memory_budget_exceeded")
        );

        // Verify ZAP 0x0200 & 0x0201 TLV framing preserves light_verifier workload_classes.
        let wcs = worker.advertised_workload_classes(Some(&policy));
        let attach_bin = crate::zap_ws::encode_net_attach_with_tee_bin(
            &kp.node_id(),
            "network",
            &kp.public_key_b64(),
            "ios-metal",
            1,
            36963,
            true,
            true,
            true,
            1_766_500_000_000_000_000,
            "public",
            false,
            &wcs,
        );
        let dec_attach = crate::zap_ws::decode_net_attach_tee_bin(&attach_bin)
            .unwrap()
            .expect("attach TLV");
        for expected in LIGHT_VERIFIER_WORKLOAD_CLASSES {
            assert!(dec_attach.workload_classes.iter().any(|s| s == expected));
        }
    }
}
