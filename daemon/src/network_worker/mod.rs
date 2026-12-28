// Copyright (C) 2026, Hanzo AI, Inc. All rights reserved.
// SPDX-License-Identifier: BSD-3-Clause-Eco

//! Opt-in Zen 8 Open Network community worker pull-loop and on-chain Stake-for-SI /
//! Byzantine slashing settlement relay client embedded inside `hanzod`.
//!
//! Security & isolation invariants (strictly fail-closed):
//! - Remains **completely dormant** unless `~/.hanzo/contribute/policy.json` exists,
//!   parses cleanly (and passes FIPS 204 ML-DSA-65 `hanzo-contribution-v1` verification when signed),
//!   and sets `enabled == true && zen8_beta_opt_in == true && share_scope == "network"`.
//! - Never reads, exposes, or forwards personal `provider_accounts` or `source_providers`.
//! - Local defense-in-depth validator (`validate_leased_task`) accepts ONLY allowlisted
//!   typed workload classes and unconditionally rejects `shell`/`exec`/`command`/
//!   `blind_holdout` workloads or models exceeding the node's safe memory tier.
//! - Signs work receipts with the node's persistent FIPS 204 ML-DSA-65 key
//!   (32-byte seed at `cfg.key_path`, mode `0600`) using unified `hanzo-receipt-v1:`
//!   domain separation matching Cloud `apps/o11y/poai_ingest.go` (`hanzo.ai/o11y/pkg/poaireceipt`).
//! - Respects `when_idle_only` and `max_gpu_util <= 5%` headroom checks before leasing.
//! - On-chain `SettlementClient` is strictly opt-in and fail-closed unless a chain RPC
//!   endpoint (e.g. Hanzo L1 `36963` / Lux `96369`), settlement contract, signer key,
//!   and trusted Cloud authority FIPS 204 ML-DSA-65 public key are explicitly configured.

#[allow(dead_code)]
pub mod light_verifier;
mod poai_receipt;
mod policy;
mod protocol;
#[allow(dead_code)]
pub mod receipt_envelope;
mod settlement;
mod settlement_pq;
mod settlement_state;
#[cfg(test)]
mod tests;
#[cfg(test)]
mod tests_hip1482;
#[cfg(test)]
mod tests_vm;
mod transport;

#[allow(unused_imports)]
pub use light_verifier::{
    build_merkle_proof, compute_validator_set_root, evaluate_light_gate, hash_merkle_leaf,
    hash_merkle_node, is_arm_sbc, is_mobile_host, is_tier0_auto_eligible,
    light_verifier_env_override, merge_workload_classes, parse_light_verifier_env,
    poai_receipt_leaf_hash, quasar_checkpoint_signing_message, resolve_light_verifier_activation,
    sign_quasar_checkpoint, verify_merkle_inclusion_proof, verify_poai_receipt_sample,
    verify_quasar_checkpoint, verify_quasar_quorum_cert, CheckpointSignature, CheckpointValidator,
    LightGateDecision, LightGatePauseReason, LightVerificationAttestation, LightVerifierError,
    LightVerifierStatus, MerkleHashAlg, MerkleInclusionProof, MerkleProofStep, MerkleSide,
    MobileGateConfig, PoAIReceiptSample, QuasarCheckpoint, RuntimeGateSnapshot, ThermalState,
    VerifiedQuasarCheckpoint, DEFAULT_MIN_BATTERY_PCT, LIGHT_VERIFIER_ATTESTATION_DOMAIN,
    LIGHT_VERIFIER_CHECKPOINT_DOMAIN, LIGHT_VERIFIER_ENV, LIGHT_VERIFIER_MAX_RAM_BYTES,
    LIGHT_VERIFIER_REWARD_POOL, LIGHT_VERIFIER_TIER0_MAX_HOST_RAM_BYTES,
    LIGHT_VERIFIER_WORKLOAD_CLASSES, MAX_MERKLE_PROOF_DEPTH,
};

#[allow(unused_imports)]
pub use poai_receipt::{
    build_signed_poai_receipt_for_task, derive_mldsa65_node_id, mldsa65_public_key_from_seed,
    mldsa65_sign_deterministic, mldsa65_verify, PoAIComputeReceipt, PoAIComputeReceiptRow,
    PoAIIngestFrame, MLDSA65_PUBKEY_BYTES, MLDSA65_SIG_BYTES, POAI_DOMAIN_RECEIPT_PREFIX,
    POAI_EVENT_DB, POAI_RECEIPT_VERSION, POAI_SIG_ALG_MLDSA65, POAI_TABLE_COMPUTE_RECEIPT,
};
#[allow(unused_imports)]
pub use policy::{
    format_rfc3339_nano_utc, hex_decode, hex_lower, load_contribution_policy,
    normalize_rfc3339_nano_utc, ContributionPolicy, NodeKeypair,
};
#[allow(unused_imports)]
pub use protocol::{
    canonical_receipt_payload, classify_device_tier, compute_receipt_id, detect_community_profile,
    detect_community_profile_with_vm, execution_classes_for, receipt_signing_message,
    sign_community_receipt, validate_leased_task, verify_community_receipt, AllowedTaskKind,
    CommunityHardwareProfile, CommunityNodeRegistration, ComputeBackend, DeviceTier,
    HeartbeatBatchRequest, LeaseRequest, ReceiptPayload, SubmitReceiptRequest,
    SubmitReceiptResponse, TaskExecutionOutput, TaskLease, TaskValidationError,
    Zen8ContributorDevice, Zen8Heartbeat,
};
#[allow(unused_imports)]
pub use receipt_envelope::{
    build_achain_attestation_params, flush_outbox_to_achain_vm, submit_envelope_to_achain_rpc,
    submit_envelope_to_achain_vm, AChainAttestationReceipt, EconomicSettlementRecord,
    OutboxEnqueueOutcome, OutboxError, ReceiptEnvelopeV1, ReceiptKind, ReceiptOutbox,
    RECEIPT_ENVELOPE_BIN_MAGIC, RECEIPT_ENVELOPE_FRAME_MAGIC, RECEIPT_ENVELOPE_SIGNING_DOMAIN,
    RECEIPT_ENVELOPE_VERSION, RECEIPT_OUTBOX_FILENAME, RECEIPT_OUTBOX_JOURNAL_MAGIC,
};
#[allow(unused_imports)]
pub use settlement::{
    encode_poai_calldata, encode_signed_pq_poai_tx, submit_pq_poai_tx_rpc,
    verify_pq_safe_payout_recipient_rpc, verify_settlement_tx_finality_rpc,
    verify_tx_finality_rpc, EncodedPqPoaiTx, ExpectedSettlementTx, PoaiPrecompileCall,
    SettlementClient, SettlementConfig, SettlementCycleReport, SettlementKind, SettlementRecord,
    SettlementRpcPayload, TxFinalityStatus, BARE_CLASSICAL_EOA_FROZEN_ERR,
    DEFAULT_PQ_MAX_FEE_PER_GAS, DEFAULT_PQ_MAX_PRIORITY_FEE_PER_GAS, DEFAULT_PQ_POAI_GAS_LIMIT,
    POAI_PRECOMPILE_ADDRESS, POAI_SELECTOR_APPLY_ANCHOR, POAI_SELECTOR_MINT, PQ_TX_CONTEXT,
    PQ_TX_TYPE,
};
#[allow(unused_imports)]
pub use settlement_state::{
    verify_fault_evidence, ChainFinalityEvent, FaultEvidence, FinalityTransition, OnChainTxReceipt,
    SettlementState,
};
use transport::{http_get_json, http_post_json};

use crate::dev::Dev;
use crate::me;
use crate::paths;
use crate::research::Research;
use crate::tasks_worker::{detect_hardware, HardwareInventory};
use crate::vm_manager::{detect_vm_gpu_profile, VmGpuProfile};
use policy::{now_secs, rfc3339_now_utc};
use protocol::execute_validated_typed_task;
use serde_json::{json, Value};
use settlement::load_settlement_config_from_hanzod_json;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tokio::sync::Notify;

pub const DEFAULT_CLOUD_API: &str = "https://api.hanzo.ai";
pub const COMMUNITY_SHARE_SCOPE: &str = "network";
pub const RECEIPT_SIG_DOMAIN: &str = "hanzo-community-receipt/1";
pub const SETTLEMENT_SIG_DOMAIN: &str = "hanzo-network-settlement/1";
pub const HANZO_L1_MAINNET_CHAIN_ID: u64 = 36963;
pub const LUX_MAINNET_CHAIN_ID: u64 = 96369;

pub const DEFAULT_NETWORK_HEARTBEAT_SECS: u64 = 30;
pub const DEFAULT_NETWORK_MAX_GPU_UTIL_PCT: f64 = 5.0;
pub const DEFAULT_TIER0_MAX_MODEL_PARAMS_B: f64 = 4.0;
pub const DEFAULT_TIER0_MAX_LORA_PARAMS_B: f64 = 2.0;
pub const DEFAULT_TIER1_CPU_MAX_MODEL_PARAMS_B: f64 = 8.0;
pub const DEFAULT_TIER2_GPU_MAX_MODEL_PARAMS_B: f64 = 35.0;

pub const ZEN8_SLASH_BPS_MIN: u16 = 1000; // 10% tampering
pub const ZEN8_SLASH_BPS_MAX: u16 = 2500; // 25% fraud

// ---------------------------------------------------------------------------
// NetworkWorker Pull-Loop
// ---------------------------------------------------------------------------

#[derive(Debug, Clone)]
pub struct NetworkWorkerConfig {
    pub cloud_api: String,
    pub policy_path: PathBuf,
    pub key_path: PathBuf,
    pub heartbeat_interval: Duration,
    pub max_gpu_util_pct: f64,
    pub probe_gpu_util: bool,
    pub safe_memory_cap_gb: Option<u32>,
    pub force_busy_reason: Option<String>,
}

impl Default for NetworkWorkerConfig {
    fn default() -> Self {
        let file_cfg: Value = std::fs::read(paths::data().join("hanzod.json"))
            .ok()
            .and_then(|b| serde_json::from_slice(&b).ok())
            .unwrap_or_default();
        let nw = file_cfg.get("network_worker").cloned().unwrap_or_default();
        let cloud_api = nw
            .get("cloud_api")
            .and_then(Value::as_str)
            .or_else(|| file_cfg.get("cloud_api").and_then(Value::as_str))
            .map(str::to_owned)
            .or_else(|| std::env::var("HANZO_API_URL").ok())
            .filter(|s| !s.trim().is_empty())
            .unwrap_or_else(|| DEFAULT_CLOUD_API.to_string())
            .trim_end_matches('/')
            .to_string();
        let max_gpu_util_pct = nw
            .get("max_gpu_util_pct")
            .and_then(Value::as_f64)
            .unwrap_or(DEFAULT_NETWORK_MAX_GPU_UTIL_PCT)
            .clamp(1.0, DEFAULT_NETWORK_MAX_GPU_UTIL_PCT);
        let safe_memory_cap_gb = nw
            .get("safe_memory_cap_gb")
            .and_then(Value::as_u64)
            .map(|v| v as u32);
        Self {
            cloud_api,
            policy_path: paths::contribute_policy(),
            key_path: paths::contribute_key(),
            heartbeat_interval: Duration::from_secs(DEFAULT_NETWORK_HEARTBEAT_SECS),
            max_gpu_util_pct,
            probe_gpu_util: true,
            safe_memory_cap_gb,
            force_busy_reason: None,
        }
    }
}

#[derive(Debug, Default)]
pub struct NetworkWorkerMetrics {
    pub ticks: AtomicU64,
    pub dormant_skips: AtomicU64,
    pub busy_skips: AtomicU64,
    pub registrations: AtomicU64,
    pub heartbeats: AtomicU64,
    pub tasks_leased: AtomicU64,
    pub tasks_rejected_local: AtomicU64,
    pub receipts_submitted: AtomicU64,
    pub receipts_accepted: AtomicU64,
}

#[derive(Debug, Default, Clone)]
pub(super) struct NetworkWorkerState {
    pub(super) dormant: bool,
    pub(super) dormant_reason: Option<String>,
    pub(super) registered: bool,
    pub(super) device_id: Option<String>,
    pub(super) public_key_hex: Option<String>,
    pub(super) public_key_b64: Option<String>,
    pub(super) backend: Option<ComputeBackend>,
    pub(super) tier: Option<DeviceTier>,
    pub(super) memory_gb: u32,
    pub(super) busy: bool,
    pub(super) busy_reason: Option<String>,
    pub(super) gpu_util_pct: Option<f64>,
    pub(super) last_heartbeat: Option<String>,
    pub(super) last_receipt_id: Option<String>,
    pub(super) last_error: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TickOutcome {
    Dormant(String),
    Busy(String),
    IdleNoTask,
    TaskCompleted {
        task_id: String,
        receipt_id: String,
        accepted: bool,
    },
    TaskRejectedLocally {
        task_id: String,
        reason: String,
    },
}

pub struct NetworkWorker {
    cfg: Mutex<NetworkWorkerConfig>,
    hw: HardwareInventory,
    vm_gpu: Mutex<VmGpuProfile>,
    started_at: Instant,
    pub(super) state: Mutex<NetworkWorkerState>,
    pub metrics: NetworkWorkerMetrics,
    dev: Arc<Dev>,
    research: Arc<Research>,
    pub(super) idle_notify: Arc<Notify>,
    pub(super) wake_notify: Arc<Notify>,
    pub(super) stopped: AtomicBool,
    token_override: Mutex<Option<String>>,
    gpu_lock_path: PathBuf,
    gpu_util_cache: Mutex<Option<(Instant, Option<f64>)>>,
    keypair: Mutex<Option<Arc<NodeKeypair>>>,
    tee_cache: Mutex<Option<(Instant, crate::tee::TeeMode, crate::tee::TeeReport)>>,
    tee_override: Mutex<Option<crate::tee::TeeReport>>,
    light_gate_snapshot: Mutex<Option<RuntimeGateSnapshot>>,
    light_verifier_env_override: Mutex<Option<bool>>,
    pub(super) settlement: Option<Arc<SettlementClient>>,
    pub(super) shared_zap: Mutex<Option<Arc<crate::zap_client::ZapClient>>>,
}

impl NetworkWorker {
    pub fn new(dev: Arc<Dev>, research: Arc<Research>, idle_notify: Arc<Notify>) -> Arc<Self> {
        let hw = detect_hardware();
        let vm_gpu = detect_vm_gpu_profile();
        let cfg = NetworkWorkerConfig::default();
        let settlement = load_settlement_config_from_hanzod_json()
            .filter(|sc| sc.enabled)
            .map(|sc| Arc::new(SettlementClient::new(sc)));
        let gpu_lock_path = dirs::home_dir()
            .unwrap_or_else(|| PathBuf::from("."))
            .join(".hanzo")
            .join("research")
            .join("controller")
            .join("gpu.lock");
        Arc::new(Self {
            cfg: Mutex::new(cfg),
            hw,
            vm_gpu: Mutex::new(vm_gpu),
            started_at: Instant::now(),
            state: Mutex::new(NetworkWorkerState {
                dormant: true,
                dormant_reason: Some("awaiting opt-in policy check".to_string()),
                ..Default::default()
            }),
            metrics: NetworkWorkerMetrics::default(),
            dev,
            research,
            idle_notify,
            wake_notify: Arc::new(Notify::new()),
            stopped: AtomicBool::new(false),
            token_override: Mutex::new(None),
            gpu_lock_path,
            gpu_util_cache: Mutex::new(None),
            keypair: Mutex::new(None),
            tee_cache: Mutex::new(None),
            tee_override: Mutex::new(None),
            light_gate_snapshot: Mutex::new(None),
            light_verifier_env_override: Mutex::new(None),
            settlement,
            shared_zap: Mutex::new(None),
        })
    }

    /// Attaches the daemon-wide shared multiplexed `/v1/zap` client so community
    /// network compute tasks, receipt ACKs, and settlement calls share one
    /// authenticated Pure-PQ ZAP connection with `tasks_worker` and other subsystems.
    pub fn set_shared_zap(&self, client: Arc<crate::zap_client::ZapClient>) {
        if let Some(ref sc) = self.settlement {
            sc.set_shared_zap(Arc::clone(&client));
        }
        *self.shared_zap.lock().unwrap() = Some(client);
    }

    #[cfg(test)]
    pub fn for_test(
        cfg: NetworkWorkerConfig,
        hw: HardwareInventory,
        dev: Arc<Dev>,
        research: Arc<Research>,
        idle_notify: Arc<Notify>,
        token: Option<&str>,
        gpu_lock_path: PathBuf,
    ) -> Arc<Self> {
        Arc::new(Self {
            cfg: Mutex::new(cfg),
            hw,
            vm_gpu: Mutex::new(detect_vm_gpu_profile()),
            started_at: Instant::now(),
            state: Mutex::new(NetworkWorkerState {
                dormant: true,
                dormant_reason: Some("uninitialized".to_string()),
                ..Default::default()
            }),
            metrics: NetworkWorkerMetrics::default(),
            dev,
            research,
            idle_notify,
            wake_notify: Arc::new(Notify::new()),
            stopped: AtomicBool::new(false),
            token_override: Mutex::new(token.map(str::to_owned)),
            gpu_lock_path,
            gpu_util_cache: Mutex::new(None),
            keypair: Mutex::new(None),
            tee_cache: Mutex::new(None),
            tee_override: Mutex::new(None),
            light_gate_snapshot: Mutex::new(None),
            light_verifier_env_override: Mutex::new(None),
            settlement: None,
            shared_zap: Mutex::new(None),
        })
    }

    /// Updates the live mobile/resource gating snapshot (foreground, battery, thermal, RSS)
    /// used by Tier 0 Light-Verifier Mode (`HIP-1473 §3` / `HIP-1502 §5`).
    pub fn set_light_gate_snapshot(&self, snapshot: RuntimeGateSnapshot) {
        *self.light_gate_snapshot.lock().unwrap() = Some(snapshot);
    }

    #[cfg(test)]
    #[allow(dead_code)]
    pub fn set_light_verifier_env_override(&self, enabled: Option<bool>) {
        *self.light_verifier_env_override.lock().unwrap() = enabled;
    }

    #[cfg(test)]
    pub fn set_vm_gpu_profile(&self, profile: VmGpuProfile) {
        *self.vm_gpu.lock().unwrap() = profile;
    }

    #[cfg(test)]
    pub fn set_tee_report(&self, report: crate::tee::TeeReport) {
        *self.tee_override.lock().unwrap() = Some(report);
    }

    /// Returns the active [`crate::tee::TeeReport`] via `crate::tee::detect()`
    /// (respecting `HANZO_TEE_MODE`, cached briefly per mode to avoid subprocess spam).
    pub fn active_tee_report(&self) -> crate::tee::TeeReport {
        if let Some(ref forced) = *self.tee_override.lock().unwrap() {
            return forced.clone();
        }
        let mode = crate::tee::TeeMode::from_env();
        {
            let guard = self.tee_cache.lock().unwrap();
            if let Some((at, cached_mode, ref rep)) = *guard {
                if cached_mode == mode && at.elapsed() < Duration::from_secs(30) {
                    return rep.clone();
                }
            }
        }
        let detected = crate::tee::detect();
        *self.tee_cache.lock().unwrap() = Some((Instant::now(), mode, detected.clone()));
        detected
    }

    pub fn wake(&self) {
        self.wake_notify.notify_one();
    }

    pub fn device_id(&self) -> Option<String> {
        if let Some(id) = self.state.lock().unwrap().device_id.clone() {
            if !id.trim().is_empty() {
                return Some(id);
            }
        }
        self.keypair
            .lock()
            .unwrap()
            .as_ref()
            .map(|kp| kp.node_id())
    }

    pub fn is_active(&self) -> bool {
        let st = self.state.lock().unwrap();
        !st.dormant && st.registered
    }

    pub fn shutdown(&self) {
        self.stopped.store(true, Ordering::SeqCst);
        self.wake_notify.notify_waiters();
        self.idle_notify.notify_waiters();
    }

    pub(super) fn active_token(&self) -> Option<String> {
        if let Some(ref tok) = *self.token_override.lock().unwrap() {
            let trimmed = tok.trim();
            return if trimmed.is_empty() {
                None
            } else {
                Some(trimmed.to_string())
            };
        }
        if let Ok(env_tok) = std::env::var("HANZOD_TASKS_TOKEN") {
            if !env_tok.trim().is_empty() {
                return Some(env_tok.trim().to_string());
            }
        }
        let now = now_secs() as i64;
        if let Some((_, t)) = me::tokens() {
            let tok = t.access_token.trim();
            if !tok.is_empty() && me::expiry(tok).map_or(true, |exp| exp > now + 30) {
                return Some(tok.to_string());
            }
        }
        None
    }

    pub(super) fn load_active_policy(&self) -> Result<ContributionPolicy, String> {
        let path = self.cfg.lock().unwrap().policy_path.clone();
        let Some(policy) = load_contribution_policy(&path)? else {
            return Err(format!("policy file absent: {}", path.display()));
        };
        policy.check_network_opt_in()?;
        Ok(policy)
    }

    /// Loads or creates the persistent FIPS 204 ML-DSA-65 node signing keypair at `cfg.key_path` (`chmod 600`).
    pub fn ensure_keypair(&self) -> Result<Arc<NodeKeypair>, String> {
        let mut guard = self.keypair.lock().unwrap();
        if let Some(ref kp) = *guard {
            return Ok(Arc::clone(kp));
        }
        let path = self.cfg.lock().unwrap().key_path.clone();
        let kp = Arc::new(NodeKeypair::load_or_create(&path)?);
        *guard = Some(Arc::clone(&kp));
        Ok(kp)
    }

    pub(super) fn resolve_device_identity(
        &self,
        policy: &ContributionPolicy,
        kp: &NodeKeypair,
    ) -> (String, String, String) {
        let device_id = if !policy.node_id.trim().is_empty() {
            policy.node_id.trim().to_string()
        } else {
            kp.node_id()
        };
        let active_id = me::active();
        let owner_subject = policy
            .owner_subject
            .as_deref()
            .filter(|s| !s.trim().is_empty())
            .map(str::to_owned)
            .or_else(|| active_id.as_ref().map(me::label))
            .unwrap_or_default();
        let org_id = policy
            .org_id
            .as_deref()
            .filter(|s| !s.trim().is_empty())
            .map(str::to_owned)
            .or_else(|| active_id.as_ref().map(|i| i.owner.clone()))
            .unwrap_or_default();
        (device_id, owner_subject, org_id)
    }

    fn gpu_lock_held_externally(&self) -> bool {
        #[cfg(unix)]
        {
            use std::os::unix::io::AsRawFd;
            if !self.gpu_lock_path.is_file() {
                return false;
            }
            let Ok(f) = std::fs::OpenOptions::new()
                .read(true)
                .write(true)
                .open(&self.gpu_lock_path)
            else {
                return false;
            };
            let rc = unsafe { libc::flock(f.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) };
            if rc == 0 {
                unsafe {
                    libc::flock(f.as_raw_fd(), libc::LOCK_UN);
                }
                false
            } else {
                true
            }
        }
        #[cfg(not(unix))]
        {
            false
        }
    }

    async fn sample_gpu_util(&self, enabled: bool) -> Option<f64> {
        if !enabled
            || !self
                .hw
                .backends
                .iter()
                .any(|b| b.eq_ignore_ascii_case("CUDA"))
        {
            return None;
        }
        if let Some((at, cached)) = *self.gpu_util_cache.lock().unwrap() {
            if at.elapsed() < Duration::from_secs(2) {
                return cached;
            }
        }
        let out = tokio::time::timeout(
            Duration::from_secs(2),
            tokio::process::Command::new("nvidia-smi")
                .args([
                    "--query-gpu=utilization.gpu",
                    "--format=csv,noheader,nounits",
                ])
                .kill_on_drop(true)
                .output(),
        )
        .await
        .ok()
        .and_then(|r| r.ok())
        .filter(|o| o.status.success());

        let parsed = out.and_then(|o| {
            String::from_utf8_lossy(&o.stdout)
                .lines()
                .filter_map(|l| l.trim().parse::<f64>().ok())
                .fold(None, |acc: Option<f64>, v| {
                    Some(acc.map_or(v, |m| m.max(v)))
                })
        });
        *self.gpu_util_cache.lock().unwrap() = Some((Instant::now(), parsed));
        parsed
    }

    pub async fn busy_status(&self, policy: &ContributionPolicy) -> (Option<String>, Option<f64>) {
        let cfg = self.cfg.lock().unwrap().clone();
        if let Some(forced) = cfg.force_busy_reason.filter(|s| !s.trim().is_empty()) {
            return (Some(forced), None);
        }
        let lv = self.light_verifier_status(Some(policy));
        if lv.active && lv.gate_paused {
            if let Some(reason) = lv.gate_pause_reason {
                return (Some(format!("light_verifier_paused:{reason}")), None);
            }
        }
        if !policy.effective_when_idle_only() {
            let util = self.sample_gpu_util(cfg.probe_gpu_util).await;
            return (None, util);
        }
        if self.dev.active_sessions_count() > 0 {
            return (Some("active_dev_session".to_string()), None);
        }
        if self.research.active_runs() > 0 {
            return (Some("active_research_run".to_string()), None);
        }
        if self.gpu_lock_held_externally() {
            return (Some("local_gpu_lock_held".to_string()), None);
        }
        let util = self.sample_gpu_util(cfg.probe_gpu_util).await;
        if let Some(u) = util {
            if u > cfg.max_gpu_util_pct {
                return (Some("gpu_utilization_high".to_string()), Some(u));
            }
        }
        (None, util)
    }

    pub(super) fn hardware_profile(&self, policy: &ContributionPolicy) -> CommunityHardwareProfile {
        let cap = self.cfg.lock().unwrap().safe_memory_cap_gb;
        let vm_gpu = self.vm_gpu.lock().unwrap().clone();
        detect_community_profile_with_vm(&self.hw, policy.max_memory_gb, cap, &vm_gpu)
    }

    fn effective_hardware_profile(
        &self,
        policy: Option<&ContributionPolicy>,
    ) -> CommunityHardwareProfile {
        let cap = self.cfg.lock().unwrap().safe_memory_cap_gb;
        let vm_gpu = self.vm_gpu.lock().unwrap().clone();
        detect_community_profile_with_vm(
            &self.hw,
            policy.and_then(|p| p.max_memory_gb),
            cap,
            &vm_gpu,
        )
    }

    /// Evaluates HIP-1502 §5 Light-Verifier Mode activation, `<= 256 MiB` RAM ceiling,
    /// and mobile foreground / battery / thermal circuit breakers.
    pub fn light_verifier_status(
        &self,
        policy: Option<&ContributionPolicy>,
    ) -> LightVerifierStatus {
        let profile = self.effective_hardware_profile(policy);
        let policy_flag = policy.is_some_and(|p| p.light_verifier);
        let env_override = (*self.light_verifier_env_override.lock().unwrap())
            .or_else(light_verifier_env_override);
        let (active, reason) =
            resolve_light_verifier_activation(&self.hw, &profile, policy_flag, env_override);
        let is_mobile = is_mobile_host(&self.hw, profile.backend);
        let arm_sbc = is_arm_sbc(&self.hw);
        let (gate_paused, gate_pause_reason) = if active {
            if let Some(snap) = self.light_gate_snapshot.lock().unwrap().clone() {
                let gate_cfg = MobileGateConfig::for_host(is_mobile);
                match evaluate_light_gate(&gate_cfg, &snap) {
                    LightGateDecision::Allowed => (false, None),
                    LightGateDecision::Paused(r) => (true, Some(r.as_str().to_string())),
                }
            } else {
                (false, None)
            }
        } else {
            (false, None)
        };
        LightVerifierStatus {
            active,
            reason: reason.to_string(),
            zero_capital_eligible: active,
            max_ram_bytes: LIGHT_VERIFIER_MAX_RAM_BYTES,
            is_mobile,
            is_arm_sbc: arm_sbc,
            workload_classes: if active {
                LIGHT_VERIFIER_WORKLOAD_CLASSES
                    .iter()
                    .map(|s| (*s).to_string())
                    .collect()
            } else {
                Vec::new()
            },
            gate_paused,
            gate_pause_reason,
        }
    }

    /// Computes combined TEE + Light-Verifier workload classes advertised on
    /// registration (`0x0200`) and heartbeat (`0x0201`).
    pub fn advertised_workload_classes(
        &self,
        policy: Option<&ContributionPolicy>,
    ) -> Vec<&'static str> {
        let tee = self.active_tee_report();
        let lv = self.light_verifier_status(policy);
        merge_workload_classes(&tee.workload_classes, lv.active)
    }

    fn advertised_execution_classes(&self, policy: Option<&ContributionPolicy>) -> Vec<String> {
        let vm_capable = self.vm_gpu.lock().unwrap().vm_capable;
        let base = policy
            .map(|p| p.execution_classes.as_slice())
            .unwrap_or(&[]);
        execution_classes_for(vm_capable, base)
    }

    fn base_compute_score(profile: &CommunityHardwareProfile) -> f64 {
        match profile.tier {
            DeviceTier::Tier0Edge => 5.0,
            DeviceTier::Tier1Cpu => 10.0,
            DeviceTier::Tier2Gpu => 50.0,
            DeviceTier::Tier3HighVram => 100.0,
        }
    }

    /// Registers this opted-in community node.
    /// Uses native binary ZAP (`METHOD_NET_ATTACH = 0x0200`) over the daemon's
    /// shared `Arc<ZapClient>` when attached (zero JSON on the wire); falls back
    /// to pooled HTTP JSON only when no `ZapClient` is attached (e.g. unit tests).
    pub async fn register_node(&self, policy: &ContributionPolicy) -> Result<Value, String> {
        policy.check_network_opt_in()?;
        let kp = self.ensure_keypair()?;
        let profile = self.hardware_profile(policy);
        let (device_id, owner_subject, org_id) = self.resolve_device_identity(policy, &kp);
        let pub_b64 = kp.public_key_b64();
        let pub_hex = kp.public_key_hex();

        let shared = self.shared_zap.lock().unwrap().clone();
        let tee = self.active_tee_report();
        let advertised_wcs = self.advertised_workload_classes(Some(policy));
        let tee_workloads: Vec<String> = advertised_wcs.iter().map(|s| (*s).to_string()).collect();
        if let Some(zap_client) = shared {
            use crate::zap_ws::{
                encode_net_attach_with_tee_bin, now_unix_nanos, METHOD_NET_ATTACH,
            };
            let attach_payload = encode_net_attach_with_tee_bin(
                &device_id,
                COMMUNITY_SHARE_SCOPE,
                &pub_b64,
                profile.backend.as_str(),
                profile.memory_gb,
                HANZO_L1_MAINNET_CHAIN_ID,
                true,
                true,
                true,
                now_unix_nanos(),
                tee.tier,
                tee.attestation_ready,
                &advertised_wcs,
            );
            let (status, body) = zap_client
                .call_unary(METHOD_NET_ATTACH, &attach_payload, Duration::from_secs(10))
                .await
                .map_err(|e| format!("network_worker zap register: {e}"))?;
            if status != 200 {
                return Err(format!(
                    "network_worker zap register refused ({status}): {}",
                    String::from_utf8_lossy(&body)
                ));
            }
            self.metrics.registrations.fetch_add(1, Ordering::Relaxed);
            {
                let mut st = self.state.lock().unwrap();
                st.dormant = false;
                st.dormant_reason = None;
                st.registered = true;
                st.device_id = Some(device_id.clone());
                st.public_key_hex = Some(pub_hex);
                st.public_key_b64 = Some(pub_b64);
                st.backend = Some(profile.backend);
                st.tier = Some(profile.tier);
                st.memory_gb = profile.memory_gb;
                st.last_error = None;
            }
            return Ok(json!({
                "ok": true,
                "transport": "zap",
                "device_id": device_id,
                "tee_tier": tee.tier,
                "attestation_ready": tee.attestation_ready,
                "workload_classes": tee_workloads,
            }));
        }

        let payload = CommunityNodeRegistration {
            device: Zen8ContributorDevice {
                device_id: device_id.clone(),
                owner_subject,
                org_id,
                opted_in: true,
                consent_signed: true,
                base_compute_score: Self::base_compute_score(&profile),
                stake_amount: policy.stake_amount.unwrap_or(0.0),
                previously_active: false,
                strikes: 0,
                slashed: false,
            },
            share_scope: COMMUNITY_SHARE_SCOPE.to_string(),
            sig_alg: POAI_SIG_ALG_MLDSA65.to_string(),
            public_key: pub_b64.clone(),
            backend: profile.backend,
            memory_gb: profile.memory_gb,
            tier: Some(profile.tier),
            vm_capable: profile.vm_capable,
            hypervisor: profile.hypervisor.clone(),
            gpu_backend: profile.gpu_backend.clone(),
            gpu_bridge: profile.gpu_bridge.clone(),
            execution_classes: execution_classes_for(profile.vm_capable, &policy.execution_classes),
            tee_tier: tee.tier.to_string(),
            attestation_ready: tee.attestation_ready,
            workload_classes: tee_workloads,
        };

        let api = self.cfg.lock().unwrap().cloud_api.clone();
        let token = self.active_token();
        let os = profile.os.clone();
        let arch = profile.arch.clone();
        let pub_hex_hdr = pub_hex.clone();
        let tee_tier_hdr = tee.tier;
        let tee_att_hdr = if tee.attestation_ready { "true" } else { "false" };

        let body_json = serde_json::to_value(&payload).map_err(|e| e.to_string())?;
        let resp = tokio::task::spawn_blocking(move || {
            let headers = [
                ("X-Hanzo-Sig-Alg", POAI_SIG_ALG_MLDSA65),
                ("X-Hanzo-MLDSA65-PubKey-Hex", pub_hex_hdr.as_str()),
                ("X-Hanzo-OS", os.as_str()),
                ("X-Hanzo-Arch", arch.as_str()),
                ("X-Hanzo-TEE-Tier", tee_tier_hdr),
                ("X-Hanzo-TEE-Attestation-Ready", tee_att_hdr),
            ];
            http_post_json(
                &api,
                token.as_deref(),
                "/v1/network/nodes/register",
                &body_json,
                &headers,
            )
        })
        .await
        .map_err(|e| e.to_string())??;

        self.metrics.registrations.fetch_add(1, Ordering::Relaxed);
        {
            let mut st = self.state.lock().unwrap();
            st.dormant = false;
            st.dormant_reason = None;
            st.registered = true;
            st.device_id = Some(device_id);
            st.public_key_hex = Some(pub_hex);
            st.public_key_b64 = Some(pub_b64);
            st.backend = Some(profile.backend);
            st.tier = Some(profile.tier);
            st.memory_gb = profile.memory_gb;
            st.last_error = None;
        }
        Ok(resp)
    }

    /// Sends an availability heartbeat.
    /// Uses compact ~28-byte binary ZAP (`METHOD_NET_STATE = 0x0201`) over the
    /// shared `Arc<ZapClient>` when attached; falls back to pooled HTTP JSON only
    /// when no `ZapClient` is attached.
    pub async fn send_heartbeat(
        &self,
        policy: &ContributionPolicy,
        idle: bool,
        gpu_util_pct: Option<f64>,
    ) -> Result<Value, String> {
        policy.check_network_opt_in()?;
        let kp = self.ensure_keypair()?;
        let profile = self.hardware_profile(policy);
        let (device_id, _, _) = self.resolve_device_identity(policy, &kp);
        let ts = rfc3339_now_utc();

        let shared = self.shared_zap.lock().unwrap().clone();
        let tee = self.active_tee_report();
        let advertised_wcs = self.advertised_workload_classes(Some(policy));
        let tee_workloads: Vec<String> = advertised_wcs.iter().map(|s| (*s).to_string()).collect();
        if let Some(zap_client) = shared {
            use crate::zap_ws::{
                encode_net_state_with_tee_bin, now_unix_nanos, METHOD_NET_STATE,
            };
            let state_payload = encode_net_state_with_tee_bin(
                &device_id,
                true,
                idle,
                true,
                now_unix_nanos(),
                tee.tier,
                tee.attestation_ready,
                &advertised_wcs,
            );
            let (status, body) = zap_client
                .call_unary(METHOD_NET_STATE, &state_payload, Duration::from_secs(10))
                .await
                .map_err(|e| format!("network_worker zap heartbeat: {e}"))?;
            if status != 200 {
                return Err(format!(
                    "network_worker zap heartbeat refused ({status}): {}",
                    String::from_utf8_lossy(&body)
                ));
            }
            self.metrics.heartbeats.fetch_add(1, Ordering::Relaxed);
            {
                let mut st = self.state.lock().unwrap();
                st.last_heartbeat = Some(ts.clone());
                st.last_error = None;
            }
            return Ok(json!({
                "ok": true,
                "transport": "zap",
                "device_id": device_id,
                "ts": ts,
                "tee_tier": tee.tier,
                "attestation_ready": tee.attestation_ready,
                "workload_classes": tee_workloads,
            }));
        }

        let hb_sig_msg = format!("hanzo-community-heartbeat/1\n{device_id}\n{ts}\ntrue\n{idle}\n");
        let hb_sig = kp.sign_base64url(hb_sig_msg.as_bytes());
        let uptime_secs = self.started_at.elapsed().as_secs().to_string();
        let mem_str = profile.memory_gb.to_string();
        let util_str = gpu_util_pct
            .map(|u| format!("{u:.2}"))
            .unwrap_or_else(|| "0.00".to_string());
        let tee_tier_hdr = tee.tier;
        let tee_att_hdr = if tee.attestation_ready { "true" } else { "false" };

        let batch = HeartbeatBatchRequest {
            heartbeats: vec![Zen8Heartbeat {
                device_id,
                timestamp: ts.clone(),
                opted_in: true,
                idle,
                signed: true,
                tee_tier: tee.tier.to_string(),
                attestation_ready: tee.attestation_ready,
                workload_classes: tee_workloads,
            }],
        };

        let api = self.cfg.lock().unwrap().cloud_api.clone();
        let token = self.active_token();
        let body_json = serde_json::to_value(&batch).map_err(|e| e.to_string())?;
        let resp = tokio::task::spawn_blocking(move || {
            let headers = [
                ("X-Hanzo-Heartbeat-Signature", hb_sig.as_str()),
                ("X-Hanzo-GPU-Util-Pct", util_str.as_str()),
                ("X-Hanzo-Memory-Cap-GB", mem_str.as_str()),
                ("X-Hanzo-Uptime-Secs", uptime_secs.as_str()),
                ("X-Hanzo-TEE-Tier", tee_tier_hdr),
                ("X-Hanzo-TEE-Attestation-Ready", tee_att_hdr),
            ];
            http_post_json(
                &api,
                token.as_deref(),
                "/v1/network/nodes/heartbeat",
                &body_json,
                &headers,
            )
        })
        .await
        .map_err(|e| e.to_string())??;

        self.metrics.heartbeats.fetch_add(1, Ordering::Relaxed);
        {
            let mut st = self.state.lock().unwrap();
            st.last_heartbeat = Some(ts);
            st.last_error = None;
        }
        Ok(resp)
    }

    /// Requests one typed task lease from `POST /v1/network/tasks/lease`.
    /// Returns `Ok(None)` when the queue has no matching task or the node is not yet in an open cohort.
    pub async fn lease_task(
        &self,
        policy: &ContributionPolicy,
    ) -> Result<Option<TaskLease>, String> {
        policy.check_network_opt_in()?;
        let kp = self.ensure_keypair()?;
        let profile = self.hardware_profile(policy);
        let (device_id, _, _) = self.resolve_device_identity(policy, &kp);

        let req = LeaseRequest {
            device_id,
            share_scope: Some(COMMUNITY_SHARE_SCOPE.to_string()),
            backend: Some(profile.backend),
        };
        let api = self.cfg.lock().unwrap().cloud_api.clone();
        let token = self.active_token();
        let body_json = serde_json::to_value(&req).map_err(|e| e.to_string())?;

        let result = tokio::task::spawn_blocking(move || -> Result<Option<TaskLease>, String> {
            let url = format!("{api}/v1/network/tasks/lease");
            let mut r = crate::zap_client::shared_http_agent()
                .post(&url)
                .timeout(Duration::from_secs(12))
                .set("Content-Type", "application/json");
            if let Some(tok) = token.as_deref() {
                r = r.set("Authorization", &format!("Bearer {tok}"));
            }
            match r.send_string(&body_json.to_string()) {
                Ok(resp) => {
                    if resp.status() == 204 {
                        return Ok(None);
                    }
                    let lease: TaskLease = serde_json::from_reader(resp.into_reader())
                        .map_err(|e| format!("decode TaskLease: {e}"))?;
                    Ok(Some(lease))
                }
                Err(ureq::Error::Status(404 | 403, _)) => Ok(None),
                Err(ureq::Error::Status(code, resp)) => {
                    let txt = resp.into_string().unwrap_or_default();
                    Err(format!("HTTP {code} on /v1/network/tasks/lease: {txt}"))
                }
                Err(e) => Err(format!("/v1/network/tasks/lease: {e}")),
            }
        })
        .await
        .map_err(|e| e.to_string())??;

        if result.is_some() {
            self.metrics.tasks_leased.fetch_add(1, Ordering::Relaxed);
        }
        Ok(result)
    }

    /// Submits a signed canonical `hanzo-community-receipt/1` receipt.
    /// Uses native binary ZAP (`METHOD_NET_SUBMIT = 0x0203`) over the daemon's
    /// shared `Arc<ZapClient>` when attached (zero JSON on the wire); falls back
    /// to pooled HTTP JSON only when no `ZapClient` is attached.
    pub async fn submit_receipt(
        &self,
        req: &SubmitReceiptRequest,
    ) -> Result<SubmitReceiptResponse, String> {
        let shared = self.shared_zap.lock().unwrap().clone();
        if let Some(zap_client) = shared {
            use crate::zap_ws::{
                decode_net_submit_ack_view, encode_net_submit_bin, now_unix_nanos,
                METHOD_NET_SUBMIT,
            };
            let submit_bytes = encode_net_submit_bin(
                &req.receipt_id,
                &req.payload.lease_id,
                &req.payload.task_id,
                &req.payload.task_kind,
                &req.payload.device_id,
                &req.payload.epoch_date,
                &req.payload.nonce,
                &req.payload.output_digest,
                req.payload.verifier_passed,
                req.payload.verifier_pass_rate,
                req.payload.frobenius_norm,
                req.payload.cosine_similarity,
                now_unix_nanos(),
                &req.signature,
                HANZO_L1_MAINNET_CHAIN_ID,
            );
            let (status, body) = zap_client
                .call_unary(METHOD_NET_SUBMIT, &submit_bytes, Duration::from_secs(15))
                .await
                .map_err(|e| format!("network_worker zap submit: {e}"))?;
            if status != 200 {
                return Err(format!(
                    "network_worker zap submit refused ({status}): {}",
                    String::from_utf8_lossy(&body)
                ));
            }
            let (accepted, slashed, zen8_beta_unlocked, receipt_id, _receipt_sha, _state) =
                decode_net_submit_ack_view(&body)
                    .map_err(|e| format!("decode zap submit ack: {e}"))?;
            let out = SubmitReceiptResponse {
                accepted,
                slashed,
                receipt_id: receipt_id.to_string(),
                zen8_beta_unlocked,
                si_weight: 0.0,
                credit_earned: 0.0,
            };
            self.metrics
                .receipts_submitted
                .fetch_add(1, Ordering::Relaxed);
            if out.accepted {
                self.metrics
                    .receipts_accepted
                    .fetch_add(1, Ordering::Relaxed);
            }
            {
                let mut st = self.state.lock().unwrap();
                st.last_receipt_id = Some(req.receipt_id.clone());
                st.last_error = None;
            }
            return Ok(out);
        }

        let api = self.cfg.lock().unwrap().cloud_api.clone();
        let token = self.active_token();
        let body_json = serde_json::to_value(req).map_err(|e| e.to_string())?;

        let val = tokio::task::spawn_blocking(move || {
            http_post_json(
                &api,
                token.as_deref(),
                "/v1/network/tasks/submit",
                &body_json,
                &[],
            )
        })
        .await
        .map_err(|e| e.to_string())??;

        let out: SubmitReceiptResponse = serde_json::from_value(val)
            .map_err(|e| format!("decode SubmitReceiptResponse: {e}"))?;
        self.metrics
            .receipts_submitted
            .fetch_add(1, Ordering::Relaxed);
        if out.accepted {
            self.metrics
                .receipts_accepted
                .fetch_add(1, Ordering::Relaxed);
        }
        {
            let mut st = self.state.lock().unwrap();
            st.last_receipt_id = Some(req.receipt_id.clone());
            st.last_error = None;
        }
        Ok(out)
    }

    /// Runs a single pull-loop tick:
    /// 1. Loads & validates `~/.hanzo/contribute/policy.json` (returns `Dormant` with 0 network calls if disabled).
    /// 2. Ensures node registration + sends signed heartbeat with live idle status.
    /// 3. If idle (`when_idle_only` & `gpu_util <= 5%`), leases one task.
    /// 4. Runs defense-in-depth `validate_leased_task` before executing.
    /// 5. Executes typed task, signs canonical FIPS 204 ML-DSA-65 v1 receipt, and submits to Cloud.
    pub async fn run_once(&self) -> Result<TickOutcome, String> {
        self.metrics.ticks.fetch_add(1, Ordering::Relaxed);
        let policy = match self.load_active_policy() {
            Ok(p) => p,
            Err(why) => {
                self.metrics.dormant_skips.fetch_add(1, Ordering::Relaxed);
                let mut st = self.state.lock().unwrap();
                st.dormant = true;
                st.dormant_reason = Some(why.clone());
                st.registered = false;
                return Ok(TickOutcome::Dormant(why));
            }
        };

        let (busy_reason, gpu_util) = self.busy_status(&policy).await;
        let is_idle = busy_reason.is_none();
        {
            let mut st = self.state.lock().unwrap();
            st.dormant = false;
            st.dormant_reason = None;
            st.busy = !is_idle;
            st.busy_reason = busy_reason.clone();
            st.gpu_util_pct = gpu_util;
        }

        let need_register = !self.state.lock().unwrap().registered;
        if need_register {
            if let Err(e) = self.register_node(&policy).await {
                self.state.lock().unwrap().last_error = Some(e.clone());
                return Err(e);
            }
        }

        if let Err(e) = self.send_heartbeat(&policy, is_idle, gpu_util).await {
            self.state.lock().unwrap().last_error = Some(e.clone());
            return Err(e);
        }

        if let Some(reason) = busy_reason {
            self.metrics.busy_skips.fetch_add(1, Ordering::Relaxed);
            return Ok(TickOutcome::Busy(reason));
        }

        let Some(lease) = self.lease_task(&policy).await? else {
            return Ok(TickOutcome::IdleNoTask);
        };

        let kp = self.ensure_keypair()?;
        let profile = self.hardware_profile(&policy);
        let (device_id, _, _) = self.resolve_device_identity(&policy, &kp);

        let kind = match validate_leased_task(&lease, &device_id, &profile) {
            Ok(k) => k,
            Err(err) => {
                self.metrics
                    .tasks_rejected_local
                    .fetch_add(1, Ordering::Relaxed);
                let reason = err.to_string();
                self.state.lock().unwrap().last_error = Some(reason.clone());
                return Ok(TickOutcome::TaskRejectedLocally {
                    task_id: lease.task_id,
                    reason,
                });
            }
        };

        let output = execute_validated_typed_task(&lease, kind, &profile);
        let poai_receipt = build_signed_poai_receipt_for_task(
            &kp,
            &policy.network,
            &lease,
            &output,
            now_secs() as i64,
        )?;
        poai_receipt.verify(Some(&poai_receipt.network), 0, 0, None, None)?;
        let receipt_payload = ReceiptPayload {
            lease_id: lease.lease_id.clone(),
            task_id: lease.task_id.clone(),
            task_kind: lease.task_kind.trim().to_ascii_lowercase(),
            device_id,
            epoch_date: lease.epoch_date.clone(),
            nonce: lease.nonce.clone(),
            output_digest: output.output_digest,
            verifier_passed: output.verifier_passed,
            verifier_pass_rate: output.verifier_pass_rate,
            frobenius_norm: output.frobenius_norm,
            cosine_similarity: output.cosine_similarity,
            issued_at: rfc3339_now_utc(),
        };

        let (receipt_id, signature) = sign_community_receipt(&kp, &receipt_payload)?;
        verify_community_receipt(
            &kp.public_key_b64(),
            &receipt_id,
            &receipt_payload,
            &signature,
        )?;
        let submit_req = SubmitReceiptRequest {
            version: POAI_RECEIPT_VERSION,
            receipt_id: receipt_id.clone(),
            sig_alg: POAI_SIG_ALG_MLDSA65.to_string(),
            payload: receipt_payload,
            signature,
            poai_receipt: Some(poai_receipt),
            observed_frobenius_norm: None,
        };
        let outcome = self.submit_receipt(&submit_req).await?;
        if let Some(ref sc) = self.settlement {
            let sc_clone = Arc::clone(sc);
            match tokio::task::spawn_blocking(move || sc_clone.poll_and_settle_once()).await {
                Ok(Ok(_report)) => {}
                Ok(Err(e)) => {
                    eprintln!("[network_worker] settlement cycle failed: {e}");
                    self.state.lock().unwrap().last_error = Some(format!("settlement: {e}"));
                }
                Err(join_err) => {
                    eprintln!("[network_worker] settlement task join error: {join_err}");
                    self.state.lock().unwrap().last_error =
                        Some(format!("settlement task error: {join_err}"));
                }
            }
        }
        Ok(TickOutcome::TaskCompleted {
            task_id: lease.task_id,
            receipt_id,
            accepted: outcome.accepted,
        })
    }

    /// Spawns the native bidirectional ZAP session manager (zero HTTP polling loops).
    pub fn spawn(self: &Arc<Self>) -> tokio::task::JoinHandle<()> {
        let me = Arc::clone(self);
        tokio::spawn(async move {
            let mut backoff = Duration::from_secs(1);
            while !me.stopped.load(Ordering::Relaxed) {
                if me.load_active_policy().is_err() {
                    me.metrics.dormant_skips.fetch_add(1, Ordering::Relaxed);
                    tokio::select! {
                        _ = me.wake_notify.notified() => {}
                        _ = tokio::time::sleep(Duration::from_secs(30)) => {}
                    }
                    continue;
                }
                match me.run_zap_session_once().await {
                    Ok(()) => backoff = Duration::from_secs(1),
                    Err(e) => {
                        me.state.lock().unwrap().last_error = Some(e);
                        tokio::select! {
                            _ = me.wake_notify.notified() => {}
                            _ = tokio::time::sleep(backoff) => {}
                        }
                        backoff = (backoff * 2).min(Duration::from_secs(30));
                    }
                }
            }
        })
    }

    pub fn summary_json(&self) -> Value {
        let st = self.state.lock().unwrap().clone();
        let vm_gpu = self.vm_gpu.lock().unwrap().clone();
        let tee = self.active_tee_report();
        let policy = self.load_active_policy().ok();
        let execution_classes = self.advertised_execution_classes(policy.as_ref());
        let light_verifier = self.light_verifier_status(policy.as_ref());
        let workload_classes = self.advertised_workload_classes(policy.as_ref());
        json!({
            "dormant": st.dormant,
            "dormant_reason": st.dormant_reason,
            "registered": st.registered,
            "device_id": st.device_id,
            "backend": st.backend.map(|b| b.as_str()),
            "tier": st.tier.map(|t| t.as_str()),
            "memory_gb": st.memory_gb,
            "vm_capable": vm_gpu.vm_capable,
            "hypervisor": vm_gpu.hypervisor,
            "gpu_backend": vm_gpu.gpu_backend,
            "gpu_bridge": vm_gpu.gpu_bridge,
            "execution_classes": execution_classes,
            "tee_tier": tee.tier,
            "attestation_ready": tee.attestation_ready,
            "workload_classes": workload_classes,
            "light_verifier": light_verifier,
            "busy": st.busy,
            "busy_reason": st.busy_reason,
        })
    }

    pub fn status_json(&self) -> Value {
        let cfg = self.cfg.lock().unwrap().clone();
        let st = self.state.lock().unwrap().clone();
        let vm_gpu = self.vm_gpu.lock().unwrap().clone();
        let tee = self.active_tee_report();
        let policy = self.load_active_policy().ok();
        let policy_active = policy.as_ref().is_some_and(|p| p.is_network_opted_in());
        let execution_classes = self.advertised_execution_classes(policy.as_ref());
        let light_verifier = self.light_verifier_status(policy.as_ref());
        let workload_classes = self.advertised_workload_classes(policy.as_ref());
        let metrics = json!({
            "ticks": self.metrics.ticks.load(Ordering::Relaxed),
            "dormant_skips": self.metrics.dormant_skips.load(Ordering::Relaxed),
            "busy_skips": self.metrics.busy_skips.load(Ordering::Relaxed),
            "registrations": self.metrics.registrations.load(Ordering::Relaxed),
            "heartbeats": self.metrics.heartbeats.load(Ordering::Relaxed),
            "tasks_leased": self.metrics.tasks_leased.load(Ordering::Relaxed),
            "tasks_rejected_local": self.metrics.tasks_rejected_local.load(Ordering::Relaxed),
            "receipts_submitted": self.metrics.receipts_submitted.load(Ordering::Relaxed),
            "receipts_accepted": self.metrics.receipts_accepted.load(Ordering::Relaxed),
        });
        let mut out = json!({
            "ok": true,
            "policy_opted_in": policy_active,
            "dormant": st.dormant,
            "dormant_reason": st.dormant_reason,
            "registered": st.registered,
            "settlement_enabled": self.settlement.is_some(),
            "cloud_api": cfg.cloud_api,
            "policy_path": cfg.policy_path.display().to_string(),
            "device_id": st.device_id,
            "receipt_version": POAI_RECEIPT_VERSION,
            "sig_alg": POAI_SIG_ALG_MLDSA65,
            "mldsa65_public_key": st.public_key_hex,
            "public_key_b64": st.public_key_b64,
            "backend": st.backend.map(|b| b.as_str()),
            "tier": st.tier.map(|t| t.as_str()),
            "memory_gb": st.memory_gb,
            "vm_capable": vm_gpu.vm_capable,
            "hypervisor": vm_gpu.hypervisor,
            "gpu_backend": vm_gpu.gpu_backend,
            "gpu_bridge": vm_gpu.gpu_bridge,
            "execution_classes": execution_classes,
            "tee_tier": tee.tier,
            "attestation_ready": tee.attestation_ready,
            "workload_classes": workload_classes,
            "max_gpu_util_pct": cfg.max_gpu_util_pct,
            "busy": st.busy,
            "busy_reason": st.busy_reason,
            "gpu_util_pct": st.gpu_util_pct,
            "last_heartbeat": st.last_heartbeat,
            "last_receipt_id": st.last_receipt_id,
            "last_error": st.last_error,
            "metrics": metrics,
        });
        out["light_verifier"] = serde_json::to_value(light_verifier).unwrap_or(Value::Null);
        out
    }
}
