// Copyright (C) 2026, Hanzo AI, Inc. All rights reserved.
// SPDX-License-Identifier: BSD-3-Clause-Eco

//! Opt-in Zen 8 Open Network community worker pull-loop and on-chain Stake-for-SI /
//! Byzantine slashing settlement relay client embedded inside `hanzod`.
//!
//! Security & isolation invariants (strictly fail-closed):
//! - Remains **completely dormant** unless `~/.hanzo/contribute/policy.json` exists,
//!   parses cleanly (and passes Ed25519 `hanzo-contribution-v1` verification when signed),
//!   and sets `enabled == true && zen8_beta_opt_in == true && share_scope == "network"`.
//! - Never reads, exposes, or forwards personal `provider_accounts` or `source_providers`.
//! - Local defense-in-depth validator (`validate_leased_task`) accepts ONLY allowlisted
//!   typed workload classes and unconditionally rejects `shell`/`exec`/`command`/
//!   `blind_holdout` workloads or models exceeding the node's safe memory tier.
//! - Signs work receipts with the node's persistent Ed25519 key (`~/.hanzo/contribute/node.ed25519`,
//!   mode `0600`) using the exact `hanzo-community-receipt/1` canonical payload and
//!   `rcpt-<sha256[:16]>` digest expected by Cloud `apps/entitlement/community_scheduler.go`.
//! - Respects `when_idle_only` and `max_gpu_util <= 5%` headroom checks before leasing.
//! - On-chain `SettlementClient` is strictly opt-in and fail-closed unless a chain RPC
//!   endpoint (e.g. Hanzo L1 `36963` / Lux `96369`), settlement contract, signer key,
//!   and trusted Cloud authority Ed25519 public key are explicitly configured.

mod policy;
mod protocol;
mod settlement;
#[cfg(test)]
mod tests;
#[cfg(test)]
mod tests_vm;

#[allow(unused_imports)]
pub use policy::{
    format_rfc3339_nano_utc, hex_decode, hex_lower, load_contribution_policy,
    normalize_rfc3339_nano_utc, ContributionPolicy, NodeKeypair,
};
#[allow(unused_imports)]
pub use protocol::{
    canonical_receipt_payload, classify_device_tier, compute_receipt_id, detect_community_profile,
    detect_community_profile_with_vm, execution_classes_for, sign_community_receipt,
    validate_leased_task, verify_community_receipt, AllowedTaskKind, CommunityHardwareProfile,
    CommunityNodeRegistration, ComputeBackend, DeviceTier, HeartbeatBatchRequest, LeaseRequest,
    ReceiptPayload, SubmitReceiptRequest, SubmitReceiptResponse, TaskExecutionOutput, TaskLease,
    TaskValidationError, Zen8ContributorDevice, Zen8Heartbeat,
};
#[allow(unused_imports)]
pub use settlement::{
    SettlementClient, SettlementConfig, SettlementCycleReport, SettlementKind, SettlementRecord,
    SettlementRpcPayload,
};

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
struct NetworkWorkerState {
    dormant: bool,
    dormant_reason: Option<String>,
    registered: bool,
    device_id: Option<String>,
    public_key_hex: Option<String>,
    public_key_b64url: Option<String>,
    backend: Option<ComputeBackend>,
    tier: Option<DeviceTier>,
    memory_gb: u32,
    busy: bool,
    busy_reason: Option<String>,
    gpu_util_pct: Option<f64>,
    last_heartbeat: Option<String>,
    last_receipt_id: Option<String>,
    last_error: Option<String>,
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
    state: Mutex<NetworkWorkerState>,
    pub metrics: NetworkWorkerMetrics,
    dev: Arc<Dev>,
    research: Arc<Research>,
    idle_notify: Arc<Notify>,
    wake_notify: Arc<Notify>,
    stopped: AtomicBool,
    token_override: Mutex<Option<String>>,
    gpu_lock_path: PathBuf,
    gpu_util_cache: Mutex<Option<(Instant, Option<f64>)>>,
    keypair: Mutex<Option<Arc<NodeKeypair>>>,
    settlement: Option<Arc<SettlementClient>>,
    shared_zap: Mutex<Option<Arc<crate::zap_client::ZapClient>>>,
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
            settlement,
            shared_zap: Mutex::new(None),
        })
    }

    /// Attaches the daemon-wide shared multiplexed `/v1/zap` client so community
    /// network compute tasks and receipt ACKs share one authenticated connection
    /// with `tasks_worker` and other subsystems.
    pub fn set_shared_zap(&self, client: Arc<crate::zap_client::ZapClient>) {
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
            settlement: None,
            shared_zap: Mutex::new(None),
        })
    }

    #[cfg(test)]
    pub fn set_vm_gpu_profile(&self, profile: VmGpuProfile) {
        *self.vm_gpu.lock().unwrap() = profile;
    }

    pub fn wake(&self) {
        self.wake_notify.notify_one();
    }

    pub fn shutdown(&self) {
        self.stopped.store(true, Ordering::SeqCst);
        self.wake_notify.notify_waiters();
        self.idle_notify.notify_waiters();
    }

    fn active_token(&self) -> Option<String> {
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

    fn load_active_policy(&self) -> Result<ContributionPolicy, String> {
        let path = self.cfg.lock().unwrap().policy_path.clone();
        let Some(policy) = load_contribution_policy(&path)? else {
            return Err(format!("policy file absent: {}", path.display()));
        };
        policy.check_network_opt_in()?;
        Ok(policy)
    }

    /// Loads or creates the persistent Ed25519 node signing keypair at `cfg.key_path` (`chmod 600`).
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

    fn resolve_device_identity(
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

    fn hardware_profile(&self, policy: &ContributionPolicy) -> CommunityHardwareProfile {
        let cap = self.cfg.lock().unwrap().safe_memory_cap_gb;
        let vm_gpu = self.vm_gpu.lock().unwrap().clone();
        detect_community_profile_with_vm(&self.hw, policy.max_memory_gb, cap, &vm_gpu)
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

    /// Registers this opted-in community node via `POST /v1/network/nodes/register`.
    pub async fn register_node(&self, policy: &ContributionPolicy) -> Result<Value, String> {
        policy.check_network_opt_in()?;
        let kp = self.ensure_keypair()?;
        let profile = self.hardware_profile(policy);
        let (device_id, owner_subject, org_id) = self.resolve_device_identity(policy, &kp);
        let pub_b64url = kp.public_key_base64url();
        let pub_hex = kp.public_key_hex();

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
            public_key: pub_b64url.clone(),
            backend: profile.backend,
            memory_gb: profile.memory_gb,
            tier: Some(profile.tier),
            vm_capable: profile.vm_capable,
            hypervisor: profile.hypervisor.clone(),
            gpu_backend: profile.gpu_backend.clone(),
            gpu_bridge: profile.gpu_bridge.clone(),
            execution_classes: execution_classes_for(profile.vm_capable, &policy.execution_classes),
        };

        let api = self.cfg.lock().unwrap().cloud_api.clone();
        let token = self.active_token();
        let os = profile.os.clone();
        let arch = profile.arch.clone();
        let pub_hex_hdr = pub_hex.clone();

        let body_json = serde_json::to_value(&payload).map_err(|e| e.to_string())?;
        let resp = tokio::task::spawn_blocking(move || {
            let headers = [
                ("X-Hanzo-Ed25519-PubKey-Hex", pub_hex_hdr.as_str()),
                ("X-Hanzo-OS", os.as_str()),
                ("X-Hanzo-Arch", arch.as_str()),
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
            st.public_key_b64url = Some(pub_b64url);
            st.backend = Some(profile.backend);
            st.tier = Some(profile.tier);
            st.memory_gb = profile.memory_gb;
            st.last_error = None;
        }
        Ok(resp)
    }

    /// Sends a signed availability heartbeat via `POST /v1/network/nodes/heartbeat`.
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
        let hb_sig_msg = format!("hanzo-community-heartbeat/1\n{device_id}\n{ts}\ntrue\n{idle}\n");
        let hb_sig = kp.sign_base64url(hb_sig_msg.as_bytes());
        let uptime_secs = self.started_at.elapsed().as_secs().to_string();
        let mem_str = profile.memory_gb.to_string();
        let util_str = gpu_util_pct
            .map(|u| format!("{u:.2}"))
            .unwrap_or_else(|| "0.00".to_string());

        let batch = HeartbeatBatchRequest {
            heartbeats: vec![Zen8Heartbeat {
                device_id,
                timestamp: ts.clone(),
                opted_in: true,
                idle,
                signed: true,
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
            let mut r = ureq::post(&url)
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

    /// Posts a signed canonical `hanzo-community-receipt/1` receipt to `POST /v1/network/tasks/submit`.
    pub async fn submit_receipt(
        &self,
        req: &SubmitReceiptRequest,
    ) -> Result<SubmitReceiptResponse, String> {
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
    /// 5. Executes typed task, signs canonical Ed25519 receipt, and submits to Cloud.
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
            &kp.public_key_base64url(),
            &receipt_id,
            &receipt_payload,
            &signature,
        )?;
        let submit_req = SubmitReceiptRequest {
            receipt_id: receipt_id.clone(),
            payload: receipt_payload,
            signature,
            observed_frobenius_norm: None,
        };
        let outcome = self.submit_receipt(&submit_req).await?;
        if let Some(ref sc) = self.settlement {
            let sc_clone = Arc::clone(sc);
            let _ = tokio::task::spawn_blocking(move || sc_clone.poll_and_settle_once()).await;
        }
        Ok(TickOutcome::TaskCompleted {
            task_id: lease.task_id,
            receipt_id,
            accepted: outcome.accepted,
        })
    }

    /// Runs one persistent zero-JSON native bidirectional ZAP session
    /// (`ZapTransport`: QUIC WebTransport ML-KEM-1024 primary -> binary ZAP WS fallback)
    /// to `/v1/network/zap/<device_id>`.
    /// Zero HTTP polling loops, zero JSON serialization on the wire.
    pub async fn run_zap_session_once(&self) -> Result<(), String> {
        use crate::zap_ws::{
            decode_net_submit_ack_view, decode_net_task_push_bin, encode_net_attach_bin,
            encode_net_state_bin, encode_net_submit_bin, format_unix_nanos_rfc3339, now_unix_nanos,
            ZapTransport, METHOD_NET_ATTACH, METHOD_NET_SETTLE_PUSH, METHOD_NET_STATE,
            METHOD_NET_SUBMIT, METHOD_NET_TASK_PUSH,
        };
        const ATTACH_PROMISE: u32 = 1;

        let policy = match self.load_active_policy() {
            Ok(p) => p,
            Err(why) => {
                self.metrics.dormant_skips.fetch_add(1, Ordering::Relaxed);
                let mut st = self.state.lock().unwrap();
                st.dormant = true;
                st.dormant_reason = Some(why.clone());
                st.registered = false;
                return Err(why);
            }
        };
        let Some(tok) = self.active_token() else {
            return Err("network_worker: no active IAM token".to_string());
        };
        let kp = self.ensure_keypair()?;
        let profile = self.hardware_profile(&policy);
        let (device_id, _, _) = self.resolve_device_identity(&policy, &kp);
        let (busy_reason, gpu_util) = self.busy_status(&policy).await;
        let is_idle = busy_reason.is_none();
        let attach_payload = encode_net_attach_bin(
            &device_id,
            COMMUNITY_SHARE_SCOPE,
            &kp.public_key_base64url(),
            profile.backend.as_str(),
            profile.memory_gb,
            HANZO_L1_MAINNET_CHAIN_ID,
            true,
            true,
            is_idle,
            now_unix_nanos(),
        );

        // Prefer the daemon-wide shared multiplexed `/v1/zap` client when attached.
        let shared = self.shared_zap.lock().unwrap().clone();
        if let Some(zap_client) = shared {
            let Some(epoch) = zap_client.wait_connected().await else {
                return Ok(());
            };
            let (status, body) = zap_client
                .call_ack(METHOD_NET_ATTACH, &attach_payload, Duration::from_secs(10))
                .await
                .map_err(|e| format!("network_worker shared zap attach: {e}"))?;
            if status != 200 {
                return Err(format!(
                    "network_worker shared zap attach refused ({status}): {}",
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
                st.public_key_hex = Some(kp.public_key_hex());
                st.public_key_b64url = Some(kp.public_key_base64url());
                st.backend = Some(profile.backend);
                st.tier = Some(profile.tier);
                st.memory_gb = profile.memory_gb;
                st.busy = !is_idle;
                st.busy_reason = busy_reason;
                st.gpu_util_pct = gpu_util;
                st.last_heartbeat = Some(rfc3339_now_utc());
                st.last_error = None;
            }
            let mut task_rx = zap_client.subscribe_opcode(METHOD_NET_TASK_PUSH);
            let mut settle_rx = zap_client.subscribe_opcode(METHOD_NET_SETTLE_PUSH);
            let state_notify = zap_client.state_notify();
            while !self.stopped.load(Ordering::Relaxed)
                && zap_client.is_connected()
                && zap_client.connect_epoch() == epoch
            {
                tokio::select! {
                    Some(payload_bytes) = task_rx.recv() => {
                        let Ok(dec) = decode_net_task_push_bin(&payload_bytes) else {
                            continue;
                        };
                        let parsed_tier = match dec.tier.as_str() {
                            "tier0_edge" => Some(DeviceTier::Tier0Edge),
                            "tier1_cpu" => Some(DeviceTier::Tier1Cpu),
                            "tier2_gpu" => Some(DeviceTier::Tier2Gpu),
                            "tier3_high_vram" => Some(DeviceTier::Tier3HighVram),
                            _ => None,
                        };
                        let parsed_backend = match dec.backend.as_str() {
                            "metal" => Some(ComputeBackend::Metal),
                            "cuda" => Some(ComputeBackend::Cuda),
                            "rocm" => Some(ComputeBackend::Rocm),
                            "wgpu" => Some(ComputeBackend::Wgpu),
                            "ios-metal" => Some(ComputeBackend::IosMetal),
                            "cpu" => Some(ComputeBackend::Cpu),
                            _ => None,
                        };
                        let lease = TaskLease {
                            lease_id: dec.lease_id,
                            task_id: dec.task_id,
                            task_kind: dec.task_kind,
                            device_id: dec.device_id,
                            epoch_date: dec.epoch_date,
                            tier: parsed_tier,
                            backend: parsed_backend,
                            model_id: dec.model_id,
                            model_params_b: dec.model_params_b,
                            required_memory_gb: None,
                            payload_hash: dec.payload_hash,
                            requires_full_precision: dec.requires_full_precision,
                            consolidation_shard: dec.consolidation_shard,
                            orthogonal_composition: dec.orthogonal_composition,
                            blind_holdout: false,
                            vm_image_digest: None,
                            vm_cpus: None,
                            vm_memory_mb: None,
                            vm_gpu_mode: None,
                            nonce: dec.nonce,
                            issued_at: dec.issued_at,
                            expires_at: dec.expires_at,
                            extra: std::collections::BTreeMap::new(),
                        };
                        self.metrics.tasks_leased.fetch_add(1, Ordering::Relaxed);
                        let kind = match validate_leased_task(&lease, &device_id, &profile) {
                            Ok(k) => k,
                            Err(err) => {
                                self.metrics.tasks_rejected_local.fetch_add(1, Ordering::Relaxed);
                                self.state.lock().unwrap().last_error = Some(err.to_string());
                                continue;
                            }
                        };
                        let output = execute_validated_typed_task(&lease, kind, &profile);
                        let issued_ns = now_unix_nanos();
                        let issued_at = format_unix_nanos_rfc3339(issued_ns);
                        let task_kind_norm = lease.task_kind.trim().to_ascii_lowercase();
                        let receipt_payload = ReceiptPayload {
                            lease_id: lease.lease_id.clone(),
                            task_id: lease.task_id.clone(),
                            task_kind: task_kind_norm.clone(),
                            device_id: device_id.clone(),
                            epoch_date: lease.epoch_date.clone(),
                            nonce: lease.nonce.clone(),
                            output_digest: output.output_digest.clone(),
                            verifier_passed: output.verifier_passed,
                            verifier_pass_rate: output.verifier_pass_rate,
                            frobenius_norm: output.frobenius_norm,
                            cosine_similarity: output.cosine_similarity,
                            issued_at,
                        };
                        let (receipt_id, signature) = sign_community_receipt(&kp, &receipt_payload)?;
                        verify_community_receipt(
                            &kp.public_key_base64url(),
                            &receipt_id,
                            &receipt_payload,
                            &signature,
                        )?;
                        let submit_bytes = encode_net_submit_bin(
                            &receipt_id,
                            &lease.lease_id,
                            &lease.task_id,
                            &task_kind_norm,
                            &device_id,
                            &lease.epoch_date,
                            &lease.nonce,
                            &output.output_digest,
                            output.verifier_passed,
                            output.verifier_pass_rate,
                            output.frobenius_norm,
                            output.cosine_similarity,
                            issued_ns,
                            &signature,
                            HANZO_L1_MAINNET_CHAIN_ID,
                        );
                        let (ack_st, ack_body) = zap_client
                            .call_ack(METHOD_NET_SUBMIT, &submit_bytes, Duration::from_secs(15))
                            .await
                            .map_err(|e| format!("network_worker shared zap submit ack: {e}"))?;
                        if ack_st == 200 {
                            if let Ok((accepted, _, _, _, _, _)) = decode_net_submit_ack_view(&ack_body) {
                                self.metrics.receipts_submitted.fetch_add(1, Ordering::Relaxed);
                                if accepted {
                                    self.metrics.receipts_accepted.fetch_add(1, Ordering::Relaxed);
                                }
                                self.state.lock().unwrap().last_receipt_id = Some(receipt_id);
                            }
                        }
                    }
                    Some(_) = settle_rx.recv() => {
                        if let Some(ref sc) = self.settlement {
                            let sc_clone = Arc::clone(sc);
                            let _ = tokio::task::spawn_blocking(move || sc_clone.poll_and_settle_once()).await;
                        }
                    }
                    _ = self.idle_notify.notified() => {
                        let (b_reason, util) = self.busy_status(&policy).await;
                        let idle_now = b_reason.is_none();
                        {
                            let mut st = self.state.lock().unwrap();
                            st.busy = !idle_now;
                            st.busy_reason = b_reason;
                            st.gpu_util_pct = util;
                            st.last_heartbeat = Some(rfc3339_now_utc());
                        }
                        let state_bytes = encode_net_state_bin(&device_id, true, idle_now, true, now_unix_nanos());
                        zap_client
                            .call_ack(METHOD_NET_STATE, &state_bytes, Duration::from_secs(10))
                            .await
                            .map_err(|e| format!("network_worker shared zap state: {e}"))?;
                        self.metrics.heartbeats.fetch_add(1, Ordering::Relaxed);
                    }
                    _ = self.wake_notify.notified() => {
                        if self.load_active_policy().is_err() {
                            return Ok(());
                        }
                    }
                    _ = state_notify.notified() => {}
                }
            }
            return Ok(());
        }

        let api = self.cfg.lock().unwrap().cloud_api.clone();
        let path = crate::zap_client::CANONICAL_ZAP_PATH;

        let mut zap = ZapTransport::connect_auto(&api, path)
            .await
            .map_err(|e| format!("network_worker zap connect {api}{path}: {e}"))?;

        zap.send_binary(&zaphttp::router_request(
            METHOD_NET_ATTACH,
            ATTACH_PROMISE,
            tok.as_bytes(),
            &attach_payload,
        ))
        .await
        .map_err(|e| format!("network_worker zap attach send: {e}"))?;

        let ack_raw = zap
            .recv_binary()
            .await
            .map_err(|e| format!("network_worker zap attach recv: {e}"))?
            .ok_or_else(|| "network_worker zap closed before attach ack".to_string())?;
        let (status, _, body) = zaphttp::router_response_parts(&ack_raw)
            .map_err(|e| format!("network_worker zap attach decode: {e}"))?;
        if status != 200 {
            return Err(format!(
                "network_worker zap attach refused ({status}): {}",
                String::from_utf8_lossy(body)
            ));
        }

        self.metrics.registrations.fetch_add(1, Ordering::Relaxed);
        {
            let mut st = self.state.lock().unwrap();
            st.dormant = false;
            st.dormant_reason = None;
            st.registered = true;
            st.device_id = Some(device_id.clone());
            st.public_key_hex = Some(kp.public_key_hex());
            st.public_key_b64url = Some(kp.public_key_base64url());
            st.backend = Some(profile.backend);
            st.tier = Some(profile.tier);
            st.memory_gb = profile.memory_gb;
            st.busy = !is_idle;
            st.busy_reason = busy_reason;
            st.gpu_util_pct = gpu_util;
            st.last_heartbeat = Some(rfc3339_now_utc());
            st.last_error = None;
        }

        let mut next_promise: u32 = ATTACH_PROMISE + 1;
        while !self.stopped.load(Ordering::Relaxed) {
            tokio::select! {
                incoming = zap.recv_binary() => {
                    let Some(raw) = incoming.map_err(|e| format!("network_worker zap recv: {e}"))? else {
                        return Ok(());
                    };
                    let Ok((resp_status, resp_promise, resp_body)) = zaphttp::router_response_parts(&raw) else {
                        continue;
                    };
                    if resp_promise != ATTACH_PROMISE || resp_status != 200 || resp_body.len() < 5 {
                        continue;
                    }
                    let op = u32::from_le_bytes(resp_body[0..4].try_into().unwrap());
                    let payload_bytes = &resp_body[4..];
                    match op {
                        METHOD_NET_TASK_PUSH => {
                            let Ok(dec) = decode_net_task_push_bin(payload_bytes) else {
                                continue;
                            };
                            let parsed_tier = match dec.tier.as_str() {
                                "tier0_edge" => Some(DeviceTier::Tier0Edge),
                                "tier1_cpu" => Some(DeviceTier::Tier1Cpu),
                                "tier2_gpu" => Some(DeviceTier::Tier2Gpu),
                                "tier3_high_vram" => Some(DeviceTier::Tier3HighVram),
                                _ => None,
                            };
                            let parsed_backend = match dec.backend.as_str() {
                                "metal" => Some(ComputeBackend::Metal),
                                "cuda" => Some(ComputeBackend::Cuda),
                                "rocm" => Some(ComputeBackend::Rocm),
                                "wgpu" => Some(ComputeBackend::Wgpu),
                                "ios-metal" => Some(ComputeBackend::IosMetal),
                                "cpu" => Some(ComputeBackend::Cpu),
                                _ => None,
                            };
                            let lease = TaskLease {
                                lease_id: dec.lease_id,
                                task_id: dec.task_id,
                                task_kind: dec.task_kind,
                                device_id: dec.device_id,
                                epoch_date: dec.epoch_date,
                                tier: parsed_tier,
                                backend: parsed_backend,
                                model_id: dec.model_id,
                                model_params_b: dec.model_params_b,
                                required_memory_gb: None,
                                payload_hash: dec.payload_hash,
                                requires_full_precision: dec.requires_full_precision,
                                consolidation_shard: dec.consolidation_shard,
                                orthogonal_composition: dec.orthogonal_composition,
                                blind_holdout: false,
                                vm_image_digest: None,
                                vm_cpus: None,
                                vm_memory_mb: None,
                                vm_gpu_mode: None,
                                nonce: dec.nonce,
                                issued_at: dec.issued_at,
                                expires_at: dec.expires_at,
                                extra: std::collections::BTreeMap::new(),
                            };
                            self.metrics.tasks_leased.fetch_add(1, Ordering::Relaxed);
                            let kind = match validate_leased_task(&lease, &device_id, &profile) {
                                Ok(k) => k,
                                Err(err) => {
                                    self.metrics.tasks_rejected_local.fetch_add(1, Ordering::Relaxed);
                                    self.state.lock().unwrap().last_error = Some(err.to_string());
                                    continue;
                                }
                            };
                            let output = execute_validated_typed_task(&lease, kind, &profile);
                            let issued_ns = now_unix_nanos();
                            let issued_at = format_unix_nanos_rfc3339(issued_ns);
                            let task_kind_norm = lease.task_kind.trim().to_ascii_lowercase();
                            let receipt_payload = ReceiptPayload {
                                lease_id: lease.lease_id.clone(),
                                task_id: lease.task_id.clone(),
                                task_kind: task_kind_norm.clone(),
                                device_id: device_id.clone(),
                                epoch_date: lease.epoch_date.clone(),
                                nonce: lease.nonce.clone(),
                                output_digest: output.output_digest.clone(),
                                verifier_passed: output.verifier_passed,
                                verifier_pass_rate: output.verifier_pass_rate,
                                frobenius_norm: output.frobenius_norm,
                                cosine_similarity: output.cosine_similarity,
                                issued_at,
                            };
                            let (receipt_id, signature) = sign_community_receipt(&kp, &receipt_payload)?;
                            verify_community_receipt(
                                &kp.public_key_base64url(),
                                &receipt_id,
                                &receipt_payload,
                                &signature,
                            )?;
                            let submit_bytes = encode_net_submit_bin(
                                &receipt_id,
                                &lease.lease_id,
                                &lease.task_id,
                                &task_kind_norm,
                                &device_id,
                                &lease.epoch_date,
                                &lease.nonce,
                                &output.output_digest,
                                output.verifier_passed,
                                output.verifier_pass_rate,
                                output.frobenius_norm,
                                output.cosine_similarity,
                                issued_ns,
                                &signature,
                                HANZO_L1_MAINNET_CHAIN_ID,
                            );
                            let p = next_promise;
                            next_promise = next_promise.wrapping_add(1).max(2);
                            zap.send_binary(&zaphttp::router_request(METHOD_NET_SUBMIT, p, &[], &submit_bytes))
                                .await
                                .map_err(|e| format!("network_worker zap submit send: {e}"))?;
                            // Require explicit server ACK correlated by promise `p` before
                            // counting submission/acceptance (guaranteed delivery).
                            let ack_env = tokio::time::timeout(Duration::from_secs(15), zap.recv_binary())
                                .await
                                .map_err(|_| "network_worker zap submit ack timed out".to_string())?
                                .map_err(|e| format!("network_worker zap submit ack recv: {e}"))?;
                            if let Some(ack_env) = ack_env {
                                if let Ok((200, ack_p, ack_body)) = zaphttp::router_response_parts(&ack_env) {
                                    if ack_p == p {
                                        if let Ok((accepted, _, _, _, _, _)) = decode_net_submit_ack_view(ack_body) {
                                            self.metrics.receipts_submitted.fetch_add(1, Ordering::Relaxed);
                                            if accepted {
                                                self.metrics.receipts_accepted.fetch_add(1, Ordering::Relaxed);
                                            }
                                            self.state.lock().unwrap().last_receipt_id = Some(receipt_id);
                                        }
                                    }
                                }
                            }
                        }
                        METHOD_NET_SETTLE_PUSH => {
                            if let Some(ref sc) = self.settlement {
                                let sc_clone = Arc::clone(sc);
                                let _ = tokio::task::spawn_blocking(move || sc_clone.poll_and_settle_once()).await;
                            }
                        }
                        _ => {}
                    }
                }
                _ = self.idle_notify.notified() => {
                    let (b_reason, util) = self.busy_status(&policy).await;
                    let idle_now = b_reason.is_none();
                    {
                        let mut st = self.state.lock().unwrap();
                        st.busy = !idle_now;
                        st.busy_reason = b_reason;
                        st.gpu_util_pct = util;
                        st.last_heartbeat = Some(rfc3339_now_utc());
                    }
                    let state_bytes = encode_net_state_bin(&device_id, true, idle_now, true, now_unix_nanos());
                    let p = next_promise;
                    next_promise = next_promise.wrapping_add(1).max(2);
                    zap.send_binary(&zaphttp::router_request(METHOD_NET_STATE, p, &[], &state_bytes))
                        .await
                        .map_err(|e| format!("network_worker zap state send: {e}"))?;
                    self.metrics.heartbeats.fetch_add(1, Ordering::Relaxed);
                }
                _ = self.wake_notify.notified() => {
                    if self.load_active_policy().is_err() {
                        return Ok(());
                    }
                }
            }
        }
        Ok(())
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
        let policy = self.load_active_policy().ok();
        let execution_classes = self.advertised_execution_classes(policy.as_ref());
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
            "busy": st.busy,
            "busy_reason": st.busy_reason,
        })
    }

    pub fn status_json(&self) -> Value {
        let cfg = self.cfg.lock().unwrap().clone();
        let st = self.state.lock().unwrap().clone();
        let vm_gpu = self.vm_gpu.lock().unwrap().clone();
        let policy = self.load_active_policy().ok();
        let policy_active = policy.as_ref().is_some_and(|p| p.is_network_opted_in());
        let execution_classes = self.advertised_execution_classes(policy.as_ref());
        json!({
            "ok": true,
            "policy_opted_in": policy_active,
            "dormant": st.dormant,
            "dormant_reason": st.dormant_reason,
            "registered": st.registered,
            "settlement_enabled": self.settlement.is_some(),
            "cloud_api": cfg.cloud_api,
            "policy_path": cfg.policy_path.display().to_string(),
            "device_id": st.device_id,
            "ed25519_public_key": st.public_key_hex,
            "public_key_b64url": st.public_key_b64url,
            "backend": st.backend.map(|b| b.as_str()),
            "tier": st.tier.map(|t| t.as_str()),
            "memory_gb": st.memory_gb,
            "vm_capable": vm_gpu.vm_capable,
            "hypervisor": vm_gpu.hypervisor,
            "gpu_backend": vm_gpu.gpu_backend,
            "gpu_bridge": vm_gpu.gpu_bridge,
            "execution_classes": execution_classes,
            "max_gpu_util_pct": cfg.max_gpu_util_pct,
            "busy": st.busy,
            "busy_reason": st.busy_reason,
            "gpu_util_pct": st.gpu_util_pct,
            "last_heartbeat": st.last_heartbeat,
            "last_receipt_id": st.last_receipt_id,
            "last_error": st.last_error,
            "metrics": {
                "ticks": self.metrics.ticks.load(Ordering::Relaxed),
                "dormant_skips": self.metrics.dormant_skips.load(Ordering::Relaxed),
                "busy_skips": self.metrics.busy_skips.load(Ordering::Relaxed),
                "registrations": self.metrics.registrations.load(Ordering::Relaxed),
                "heartbeats": self.metrics.heartbeats.load(Ordering::Relaxed),
                "tasks_leased": self.metrics.tasks_leased.load(Ordering::Relaxed),
                "tasks_rejected_local": self.metrics.tasks_rejected_local.load(Ordering::Relaxed),
                "receipts_submitted": self.metrics.receipts_submitted.load(Ordering::Relaxed),
                "receipts_accepted": self.metrics.receipts_accepted.load(Ordering::Relaxed),
            }
        })
    }
}

pub(super) fn http_get_json(api: &str, token: Option<&str>, path: &str) -> Result<Value, String> {
    let url = format!("{api}{path}");
    let mut req = ureq::get(&url).timeout(Duration::from_secs(12));
    if let Some(tok) = token {
        req = req.set("Authorization", &format!("Bearer {tok}"));
    }
    match req.call() {
        Ok(resp) => {
            if resp.status() == 204 {
                return Ok(Value::Null);
            }
            serde_json::from_reader(resp.into_reader()).map_err(|e| format!("decode {path}: {e}"))
        }
        Err(ureq::Error::Status(code, resp)) => {
            let txt = resp.into_string().unwrap_or_default();
            Err(format!("HTTP {code} on {path}: {txt}"))
        }
        Err(e) => Err(format!("{path}: {e}")),
    }
}

pub(super) fn http_post_json(
    api: &str,
    token: Option<&str>,
    path: &str,
    body: &Value,
    extra_headers: &[(&str, &str)],
) -> Result<Value, String> {
    let url = format!("{api}{path}");
    let mut req = ureq::post(&url)
        .timeout(Duration::from_secs(12))
        .set("Content-Type", "application/json");
    if let Some(tok) = token {
        req = req.set("Authorization", &format!("Bearer {tok}"));
    }
    for (k, v) in extra_headers {
        req = req.set(k, v);
    }
    match req.send_string(&body.to_string()) {
        Ok(resp) => {
            if resp.status() == 204 {
                return Ok(Value::Null);
            }
            Ok(serde_json::from_reader(resp.into_reader()).unwrap_or(Value::Null))
        }
        Err(ureq::Error::Status(code, resp)) => {
            let txt = resp.into_string().unwrap_or_default();
            Err(format!("HTTP {code} on {path}: {txt}"))
        }
        Err(e) => Err(format!("{path}: {e}")),
    }
}
