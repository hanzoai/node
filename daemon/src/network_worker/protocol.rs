// Copyright (C) 2026, Hanzo AI, Inc. All rights reserved.
// SPDX-License-Identifier: BSD-3-Clause-Eco

//! Hardware tier classification, strict Cloud wire types, defense-in-depth local task
//! validator (`validate_leased_task`), and unified FIPS 204 ML-DSA-65 v1 receipt signer
//! (`hanzo-receipt-v1:` domain separation) matching Cloud `apps/o11y/poai_ingest.go`
//! (`hanzo.ai/o11y/pkg/poaireceipt`) and HIP-1482 §4.

use super::poai_receipt::{
    decode_b64_any, mldsa65_verify, PoAIComputeReceipt, POAI_DOMAIN_RECEIPT_PREFIX,
    POAI_RECEIPT_VERSION, POAI_SIG_ALG_MLDSA65,
};
use super::policy::{format_float6, hex_lower, normalize_rfc3339_nano_utc, NodeKeypair};
use super::{
    DEFAULT_TIER0_MAX_LORA_PARAMS_B, DEFAULT_TIER0_MAX_MODEL_PARAMS_B,
    DEFAULT_TIER1_CPU_MAX_MODEL_PARAMS_B, DEFAULT_TIER2_GPU_MAX_MODEL_PARAMS_B, RECEIPT_SIG_DOMAIN,
};
use crate::tasks_worker::HardwareInventory;
use crate::vm_manager::{detect_vm_gpu_profile, resolve_vm_gpu_mode, VmGpuProfile};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::fmt;

// ---------------------------------------------------------------------------
// Hardware Backend, Safe Memory Cap & Tier Classification
// (Exact parity with Cloud `apps/entitlement/community_scheduler.go`)
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum ComputeBackend {
    #[serde(rename = "metal")]
    Metal,
    #[serde(rename = "cuda")]
    Cuda,
    #[serde(rename = "rocm")]
    Rocm,
    #[serde(rename = "wgpu")]
    Wgpu,
    #[serde(rename = "ios-metal")]
    IosMetal,
    #[serde(rename = "cpu")]
    Cpu,
}

impl ComputeBackend {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Metal => "metal",
            Self::Cuda => "cuda",
            Self::Rocm => "rocm",
            Self::Wgpu => "wgpu",
            Self::IosMetal => "ios-metal",
            Self::Cpu => "cpu",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub enum DeviceTier {
    #[serde(rename = "tier0_edge")]
    Tier0Edge,
    #[serde(rename = "tier1_cpu")]
    Tier1Cpu,
    #[serde(rename = "tier2_gpu")]
    Tier2Gpu,
    #[serde(rename = "tier3_high_vram")]
    Tier3HighVram,
}

impl DeviceTier {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Tier0Edge => "tier0_edge",
            Self::Tier1Cpu => "tier1_cpu",
            Self::Tier2Gpu => "tier2_gpu",
            Self::Tier3HighVram => "tier3_high_vram",
        }
    }
}

/// Deterministic tier classification matching Go `ClassifyDeviceTier(backend, memoryGB)`.
pub fn classify_device_tier(backend: ComputeBackend, memory_gb: u32) -> DeviceTier {
    match backend {
        ComputeBackend::IosMetal => DeviceTier::Tier0Edge,
        ComputeBackend::Wgpu => {
            if memory_gb >= 96 {
                DeviceTier::Tier3HighVram
            } else if memory_gb >= 24 {
                DeviceTier::Tier2Gpu
            } else {
                DeviceTier::Tier0Edge
            }
        }
        ComputeBackend::Cpu => DeviceTier::Tier1Cpu,
        ComputeBackend::Metal | ComputeBackend::Cuda | ComputeBackend::Rocm => {
            if memory_gb >= 96 {
                DeviceTier::Tier3HighVram
            } else if memory_gb >= 24 {
                DeviceTier::Tier2Gpu
            } else if memory_gb > 8 {
                DeviceTier::Tier1Cpu
            } else {
                DeviceTier::Tier0Edge
            }
        }
    }
}

pub const VM_WORKLOAD_MAX_CPUS: u32 = 4;
pub const VM_WORKLOAD_MIN_MEMORY_MB: u64 = 256;
pub const VM_WORKLOAD_MAX_MEMORY_MB: u64 = 8192;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CommunityHardwareProfile {
    pub os: String,
    pub arch: String,
    pub backend: ComputeBackend,
    pub memory_gb: u32,
    pub tier: DeviceTier,
    pub vm_capable: bool,
    pub hypervisor: String,
    pub gpu_backend: String,
    pub gpu_bridge: String,
    pub vfio_available: bool,
}

impl CommunityHardwareProfile {
    pub fn vm_gpu_profile(&self) -> VmGpuProfile {
        VmGpuProfile {
            hypervisor: self.hypervisor.clone(),
            vm_binary_present: self.vm_capable,
            vm_capable: self.vm_capable,
            gpu_backend: self.gpu_backend.clone(),
            gpu_bridge: self.gpu_bridge.clone(),
            vfio_available: self.vfio_available,
        }
    }
}

/// Computes advertised execution classes, including `"microvm"` iff `vm_capable == true`.
pub fn execution_classes_for(vm_capable: bool, policy_classes: &[String]) -> Vec<String> {
    let mut out = Vec::new();
    for raw in policy_classes {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            continue;
        }
        if trimmed.eq_ignore_ascii_case("microvm") && !vm_capable {
            continue;
        }
        if !out
            .iter()
            .any(|existing: &String| existing.eq_ignore_ascii_case(trimmed))
        {
            out.push(trimmed.to_string());
        }
    }
    if vm_capable && !out.iter().any(|c| c.eq_ignore_ascii_case("microvm")) {
        out.push("microvm".to_string());
    }
    out
}

fn parse_gpu_memory_gb(raw: &str) -> Option<u32> {
    let lower = raw.trim().to_ascii_lowercase();
    if lower.is_empty() {
        return None;
    }
    let num_str = lower.split_whitespace().next()?;
    let val: f64 = num_str.parse().ok()?;
    if !val.is_finite() || val <= 0.0 {
        return None;
    }
    if lower.contains("mib") || lower.contains("mb") {
        Some((val / 1024.0).floor() as u32)
    } else if lower.contains("gib") || lower.contains("gb") {
        Some(val.floor() as u32)
    } else {
        Some((val / 1024.0).floor() as u32)
    }
}

/// Derives safe community `(backend, memory_gb, tier)` from local hardware inventory.
///
/// Never advertises more than the safe local memory envelope:
/// - Discrete CUDA/ROCm: minimum of detected GPU VRAM and explicit caps (or 75% of unified RAM).
/// - Unified Apple Silicon / GB10: 75% of system RAM so host OS & local apps never OOM.
/// - CPU-only: 50% of system RAM (capped at 16 GiB for Tier-1 CPU safety).
/// - Always clamped by `policy_max_memory_gb` and `safe_memory_cap_gb`.
#[allow(dead_code)]
pub fn detect_community_profile(
    hw: &HardwareInventory,
    policy_max_memory_gb: Option<u32>,
    safe_memory_cap_gb: Option<u32>,
) -> CommunityHardwareProfile {
    let vm_gpu = detect_vm_gpu_profile();
    detect_community_profile_with_vm(hw, policy_max_memory_gb, safe_memory_cap_gb, &vm_gpu)
}

/// Deterministic community hardware profile combining host inventory and explicit VM/GPU profile.
pub fn detect_community_profile_with_vm(
    hw: &HardwareInventory,
    policy_max_memory_gb: Option<u32>,
    safe_memory_cap_gb: Option<u32>,
    vm_gpu: &VmGpuProfile,
) -> CommunityHardwareProfile {
    let has_backend = |needle: &str| hw.backends.iter().any(|b| b.eq_ignore_ascii_case(needle));
    let backend = if has_backend("CUDA") {
        ComputeBackend::Cuda
    } else if has_backend("ROCM") {
        ComputeBackend::Rocm
    } else if has_backend("IOS-METAL") || hw.os.eq_ignore_ascii_case("ios") {
        ComputeBackend::IosMetal
    } else if has_backend("METAL") {
        ComputeBackend::Metal
    } else if !hw.gpus.is_empty() && (has_backend("WGPU") || has_backend("VULKAN")) {
        ComputeBackend::Wgpu
    } else {
        ComputeBackend::Cpu
    };

    let host_ram_gb = (hw.memory_bytes >> 30) as u32;
    let detected_safe_gb = match backend {
        ComputeBackend::Cpu => {
            let half = host_ram_gb / 2;
            half.clamp(1, 16)
        }
        ComputeBackend::IosMetal => {
            let safe = (host_ram_gb * 3) / 4;
            safe.clamp(1, 8)
        }
        ComputeBackend::Cuda
        | ComputeBackend::Rocm
        | ComputeBackend::Metal
        | ComputeBackend::Wgpu => {
            let first_gpu = hw.gpus.first();
            let unified = first_gpu
                .map(|g| g.unified)
                .unwrap_or(backend == ComputeBackend::Metal);
            let gpu_mem = first_gpu.and_then(|g| parse_gpu_memory_gb(&g.memory_total));
            if unified {
                // Keep 25% headroom on unified-memory machines (Apple Silicon, GB10).
                let base = gpu_mem.unwrap_or(host_ram_gb);
                ((base as u64 * 3) / 4).max(1) as u32
            } else {
                let raw = gpu_mem.unwrap_or_else(|| host_ram_gb / 2);
                // Keep 10% VRAM safety buffer on discrete GPUs.
                ((raw as u64 * 9) / 10).max(1) as u32
            }
        }
    };

    let mut advertised = detected_safe_gb;
    if let Some(cap) = policy_max_memory_gb.filter(|&v| v > 0) {
        advertised = advertised.min(cap);
    }
    if let Some(cap) = safe_memory_cap_gb.filter(|&v| v > 0) {
        advertised = advertised.min(cap);
    }
    let mut tier = classify_device_tier(backend, advertised);
    if backend == ComputeBackend::Cpu && super::light_verifier::is_arm_sbc(hw) {
        tier = DeviceTier::Tier0Edge;
    }

    CommunityHardwareProfile {
        os: hw.os.clone(),
        arch: hw.arch.clone(),
        backend,
        memory_gb: advertised,
        tier,
        vm_capable: vm_gpu.vm_capable,
        hypervisor: vm_gpu.hypervisor.clone(),
        gpu_backend: vm_gpu.gpu_backend.clone(),
        gpu_bridge: vm_gpu.gpu_bridge.clone(),
        vfio_available: vm_gpu.vfio_available,
    }
}

// ---------------------------------------------------------------------------
// Wire Types Matching Cloud `apps/entitlement/community_scheduler.go`
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Zen8ContributorDevice {
    pub device_id: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub owner_subject: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub org_id: String,
    pub opted_in: bool,
    pub consent_signed: bool,
    pub base_compute_score: f64,
    pub stake_amount: f64,
    #[serde(default)]
    pub previously_active: bool,
    #[serde(default)]
    pub strikes: i32,
    #[serde(default)]
    pub slashed: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Zen8Heartbeat {
    pub device_id: String,
    pub timestamp: String,
    pub opted_in: bool,
    pub idle: bool,
    pub signed: bool,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub tee_tier: String,
    #[serde(default)]
    pub attestation_ready: bool,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub workload_classes: Vec<String>,
}

fn default_sig_alg_mldsa65() -> String {
    POAI_SIG_ALG_MLDSA65.to_string()
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CommunityNodeRegistration {
    #[serde(flatten)]
    pub device: Zen8ContributorDevice,
    pub share_scope: String,
    #[serde(default = "default_sig_alg_mldsa65")]
    pub sig_alg: String,
    pub public_key: String,
    pub backend: ComputeBackend,
    pub memory_gb: u32,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tier: Option<DeviceTier>,
    pub vm_capable: bool,
    pub hypervisor: String,
    pub gpu_backend: String,
    pub gpu_bridge: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub execution_classes: Vec<String>,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub tee_tier: String,
    #[serde(default)]
    pub attestation_ready: bool,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub workload_classes: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HeartbeatBatchRequest {
    pub heartbeats: Vec<Zen8Heartbeat>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LeaseRequest {
    pub device_id: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub share_scope: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub backend: Option<ComputeBackend>,
}

/// Time-bounded, nonce-bound task lease returned by `POST /v1/network/tasks/lease`.
///
/// Captures any unexpected fields in `extra` so defense-in-depth validation can
/// detect and reject smuggled `command`/`shell`/`script`/`blind_holdout` fields.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TaskLease {
    pub lease_id: String,
    pub task_id: String,
    pub task_kind: String,
    pub device_id: String,
    pub epoch_date: String,
    #[serde(default)]
    pub tier: Option<DeviceTier>,
    #[serde(default)]
    pub backend: Option<ComputeBackend>,
    #[serde(default)]
    pub model_id: String,
    #[serde(default)]
    pub model_params_b: f64,
    #[serde(default)]
    pub required_memory_gb: Option<u32>,
    #[serde(default)]
    pub payload_hash: String,
    #[serde(default)]
    pub requires_full_precision: bool,
    #[serde(default)]
    pub consolidation_shard: bool,
    #[serde(default)]
    pub orthogonal_composition: bool,
    #[serde(default)]
    pub blind_holdout: bool,
    #[serde(default, alias = "image_digest")]
    pub vm_image_digest: Option<String>,
    #[serde(default, alias = "cpus")]
    pub vm_cpus: Option<u32>,
    #[serde(default, alias = "memory_mb")]
    pub vm_memory_mb: Option<u64>,
    #[serde(default, alias = "gpu")]
    pub vm_gpu_mode: Option<String>,
    pub nonce: String,
    #[serde(default)]
    pub issued_at: String,
    #[serde(default)]
    pub expires_at: String,
    #[serde(flatten)]
    pub extra: BTreeMap<String, Value>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct ReceiptPayload {
    pub lease_id: String,
    pub task_id: String,
    pub task_kind: String,
    pub device_id: String,
    pub epoch_date: String,
    pub nonce: String,
    pub output_digest: String,
    pub verifier_passed: bool,
    pub verifier_pass_rate: f64,
    pub frobenius_norm: f64,
    pub cosine_similarity: f64,
    pub issued_at: String,
}

fn default_receipt_version() -> u32 {
    POAI_RECEIPT_VERSION
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SubmitReceiptRequest {
    #[serde(default = "default_receipt_version")]
    pub version: u32,
    pub receipt_id: String,
    #[serde(default = "default_sig_alg_mldsa65")]
    pub sig_alg: String,
    pub payload: ReceiptPayload,
    pub signature: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub poai_receipt: Option<PoAIComputeReceipt>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub observed_frobenius_norm: Option<f64>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SubmitReceiptResponse {
    #[serde(default)]
    pub accepted: bool,
    #[serde(default)]
    pub slashed: bool,
    #[serde(default)]
    pub receipt_id: String,
    #[serde(default)]
    pub zen8_beta_unlocked: bool,
    #[serde(default)]
    pub si_weight: f64,
    #[serde(default)]
    pub credit_earned: f64,
}

// ---------------------------------------------------------------------------
// Defense-in-Depth Local Task Validator (`validate_leased_task`)
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AllowedTaskKind {
    // Zen 8 typed workload names
    Zen8InferenceEval,
    Zen8DistillTrace,
    Zen8LoraMicroGrad,
    Zen8SyntheticVerify,
    // Cloud `community_scheduler.go` canonical workload names
    InferenceShard,
    VerifierEval,
    LoraStep,
    DataSynthesis,
    HmemEmbed,
    // HIP-1502 §5 Tier-0 light-verifier stateless workloads (zero-capital)
    LightVerify,
    QosSample,
    OssRelay,
    // Isolated microVM sandbox workload (gated on `vm_capable == true`)
    VmWorkload,
}

impl AllowedTaskKind {
    pub fn is_lora(&self) -> bool {
        matches!(self, Self::LoraStep | Self::Zen8LoraMicroGrad)
    }

    pub fn allowed_on_tier1_cpu(&self) -> bool {
        matches!(
            self,
            Self::VerifierEval
                | Self::DataSynthesis
                | Self::HmemEmbed
                | Self::Zen8InferenceEval
                | Self::Zen8DistillTrace
                | Self::Zen8SyntheticVerify
                | Self::LightVerify
                | Self::QosSample
                | Self::OssRelay
                | Self::VmWorkload
        )
    }

    pub fn allowed_on_tier2_gpu(&self) -> bool {
        matches!(
            self,
            Self::LoraStep
                | Self::InferenceShard
                | Self::VerifierEval
                | Self::Zen8InferenceEval
                | Self::Zen8DistillTrace
                | Self::Zen8LoraMicroGrad
                | Self::Zen8SyntheticVerify
                | Self::LightVerify
                | Self::QosSample
                | Self::OssRelay
                | Self::VmWorkload
        )
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TaskValidationError {
    InvalidLeaseMetadata(String),
    ShellTaskForbidden(String),
    BlindHoldoutForbidden(String),
    ForbiddenPayloadField(String),
    UnsupportedTaskKind(String),
    VmWorkloadUnavailable(String),
    InvalidVmWorkload(String),
    BackendMismatch {
        expected: ComputeBackend,
        got: ComputeBackend,
    },
    ModelTooLargeForTier(String),
}

impl fmt::Display for TaskValidationError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidLeaseMetadata(m) => write!(f, "invalid lease metadata: {m}"),
            Self::ShellTaskForbidden(k) => {
                write!(
                    f,
                    "shell/exec workload strictly forbidden on community nodes: {k:?}"
                )
            }
            Self::BlindHoldoutForbidden(m) => {
                write!(
                    f,
                    "blind_holdout workload strictly forbidden on community nodes: {m}"
                )
            }
            Self::ForbiddenPayloadField(k) => {
                write!(
                    f,
                    "forbidden executable/holdout field in leased task payload: {k:?}"
                )
            }
            Self::UnsupportedTaskKind(k) => {
                write!(f, "task kind not in typed community allowlist: {k:?}")
            }
            Self::VmWorkloadUnavailable(m) => {
                write!(
                    f,
                    "vm_workload rejected because host is not vm_capable: {m}"
                )
            }
            Self::InvalidVmWorkload(m) => {
                write!(f, "invalid vm_workload specification: {m}")
            }
            Self::BackendMismatch { expected, got } => {
                write!(
                    f,
                    "backend mismatch: local={}, leased={}",
                    expected.as_str(),
                    got.as_str()
                )
            }
            Self::ModelTooLargeForTier(m) => {
                write!(f, "task exceeds local memory tier safety limit: {m}")
            }
        }
    }
}

const FORBIDDEN_PAYLOAD_KEYS: &[&str] = &[
    "command",
    "cmd",
    "shell",
    "script",
    "exec",
    "argv",
    "bash",
    "sh",
    "zsh",
    "eval",
    "run_command",
    "provider_accounts",
    "source_providers",
];

/// Strictly validates a leased task locally before execution (defense-in-depth).
///
/// Accepts ONLY the typed community allowlist (`zen8_inference_eval`, `zen8_distill_trace`,
/// `zen8_lora_micro_grad`, `zen8_synthetic_verify`, plus Cloud canonical equivalents
/// `inference_shard`, `verifier_eval`, `lora_step`, `data_synthesis`, `hmem_embed`).
/// Unconditionally rejects any `shell`/`exec`/`command`/`blind_holdout` kind or field,
/// and rejects any model or precision flag exceeding the node's local memory tier.
pub fn validate_leased_task(
    lease: &TaskLease,
    local_device_id: &str,
    profile: &CommunityHardwareProfile,
) -> Result<AllowedTaskKind, TaskValidationError> {
    if lease.lease_id.trim().is_empty()
        || lease.task_id.trim().is_empty()
        || lease.nonce.trim().is_empty()
        || lease.epoch_date.trim().is_empty()
    {
        return Err(TaskValidationError::InvalidLeaseMetadata(
            "lease_id, task_id, epoch_date, and nonce are required".to_string(),
        ));
    }
    if lease.device_id.trim() != local_device_id.trim() {
        return Err(TaskValidationError::InvalidLeaseMetadata(format!(
            "lease device_id {:?} does not match local device {:?}",
            lease.device_id, local_device_id
        )));
    }

    // 1. Unconditionally reject blind_holdout by flag, kind, model_id, or extra fields.
    if lease.blind_holdout {
        return Err(TaskValidationError::BlindHoldoutForbidden(
            "blind_holdout=true".to_string(),
        ));
    }
    let norm_kind = lease.task_kind.trim().to_ascii_lowercase();
    if norm_kind.contains("blind_holdout") || norm_kind.contains("holdout") {
        return Err(TaskValidationError::BlindHoldoutForbidden(norm_kind));
    }
    if lease
        .model_id
        .to_ascii_lowercase()
        .contains("blind_holdout")
    {
        return Err(TaskValidationError::BlindHoldoutForbidden(
            lease.model_id.clone(),
        ));
    }

    // 2. Unconditionally reject any shell/exec/command kind.
    if matches!(
        norm_kind.as_str(),
        "shell"
            | "exec"
            | "command"
            | "cmd"
            | "bash"
            | "sh"
            | "zsh"
            | "script"
            | "eval_shell"
            | "run_command"
            | "arbitrary_shell"
    ) || norm_kind.starts_with("shell")
        || norm_kind.starts_with("exec")
        || norm_kind.starts_with("cmd")
    {
        return Err(TaskValidationError::ShellTaskForbidden(norm_kind));
    }

    // 3. Reject any smuggled shell/exec/holdout/provider_accounts keys in extra JSON payload.
    for (k, v) in &lease.extra {
        let kl = k.trim().to_ascii_lowercase();
        if kl.contains("holdout") {
            return Err(TaskValidationError::BlindHoldoutForbidden(kl));
        }
        if FORBIDDEN_PAYLOAD_KEYS.iter().any(|&f| kl == f)
            || kl.starts_with("shell_")
            || kl.starts_with("exec_")
            || kl.starts_with("cmd_")
        {
            return Err(TaskValidationError::ForbiddenPayloadField(k.clone()));
        }
        if let Some(s) = v.as_str() {
            let sl = s.to_ascii_lowercase();
            if sl.contains("blind_holdout") {
                return Err(TaskValidationError::BlindHoldoutForbidden(k.clone()));
            }
        }
    }

    // 4. Enforce strict typed allowlist.
    let kind = match norm_kind.as_str() {
        "zen8_inference_eval" => AllowedTaskKind::Zen8InferenceEval,
        "zen8_distill_trace" => AllowedTaskKind::Zen8DistillTrace,
        "zen8_lora_micro_grad" => AllowedTaskKind::Zen8LoraMicroGrad,
        "zen8_synthetic_verify" => AllowedTaskKind::Zen8SyntheticVerify,
        "inference_shard" => AllowedTaskKind::InferenceShard,
        "verifier_eval" => AllowedTaskKind::VerifierEval,
        "lora_step" => AllowedTaskKind::LoraStep,
        "data_synthesis" => AllowedTaskKind::DataSynthesis,
        "hmem_embed" => AllowedTaskKind::HmemEmbed,
        "light_verify" => AllowedTaskKind::LightVerify,
        "qos_sample" => AllowedTaskKind::QosSample,
        "oss_relay" => AllowedTaskKind::OssRelay,
        "vm_workload" => AllowedTaskKind::VmWorkload,
        _ => {
            return Err(TaskValidationError::UnsupportedTaskKind(
                lease.task_kind.clone(),
            ))
        }
    };

    if kind == AllowedTaskKind::VmWorkload {
        validate_vm_workload_lease(lease, profile)?;
    }

    // 5. Backend & memory tier enforcement.
    if let Some(leased_backend) = lease.backend {
        if leased_backend != profile.backend {
            return Err(TaskValidationError::BackendMismatch {
                expected: profile.backend,
                got: leased_backend,
            });
        }
    }
    if !lease.model_params_b.is_finite() || lease.model_params_b < 0.0 {
        return Err(TaskValidationError::ModelTooLargeForTier(
            "non-finite or negative model_params_b".to_string(),
        ));
    }
    if let Some(req_mem) = lease.required_memory_gb {
        if req_mem > profile.memory_gb {
            return Err(TaskValidationError::ModelTooLargeForTier(format!(
                "required_memory_gb={req_mem} > local safe memory_gb={}",
                profile.memory_gb
            )));
        }
    }
    if (lease.consolidation_shard || lease.requires_full_precision || lease.orthogonal_composition)
        && profile.tier != DeviceTier::Tier3HighVram
    {
        return Err(TaskValidationError::ModelTooLargeForTier(format!(
            "tier3-only full-precision/consolidation task rejected on {}",
            profile.tier.as_str()
        )));
    }

    match profile.tier {
        DeviceTier::Tier0Edge => {
            if lease.required_memory_gb.unwrap_or(0) > 8 {
                return Err(TaskValidationError::ModelTooLargeForTier(
                    "tier0_edge hard cap is 8 GB".to_string(),
                ));
            }
            let max_params = if kind.is_lora() {
                DEFAULT_TIER0_MAX_LORA_PARAMS_B
            } else {
                DEFAULT_TIER0_MAX_MODEL_PARAMS_B
            };
            if lease.model_params_b > max_params {
                return Err(TaskValidationError::ModelTooLargeForTier(format!(
                    "model_params_b={:.2} exceeds tier0_edge limit {:.2}B",
                    lease.model_params_b, max_params
                )));
            }
        }
        DeviceTier::Tier1Cpu => {
            if lease.required_memory_gb.unwrap_or(0) > 16
                || lease.model_params_b > DEFAULT_TIER1_CPU_MAX_MODEL_PARAMS_B
            {
                return Err(TaskValidationError::ModelTooLargeForTier(format!(
                    "model_params_b={:.2} or memory exceeds tier1_cpu limit (8B / 16GB)",
                    lease.model_params_b
                )));
            }
            if !kind.allowed_on_tier1_cpu() {
                return Err(TaskValidationError::ModelTooLargeForTier(format!(
                    "task_kind {:?} not permitted on tier1_cpu",
                    lease.task_kind
                )));
            }
        }
        DeviceTier::Tier2Gpu => {
            if lease.required_memory_gb.unwrap_or(0) > 64
                || lease.model_params_b > DEFAULT_TIER2_GPU_MAX_MODEL_PARAMS_B
            {
                return Err(TaskValidationError::ModelTooLargeForTier(format!(
                    "model_params_b={:.2} or memory exceeds tier2_gpu limit (35B / 64GB)",
                    lease.model_params_b
                )));
            }
            if !kind.allowed_on_tier2_gpu() {
                return Err(TaskValidationError::ModelTooLargeForTier(format!(
                    "task_kind {:?} not permitted on tier2_gpu",
                    lease.task_kind
                )));
            }
        }
        DeviceTier::Tier3HighVram => {}
    }

    Ok(kind)
}

pub(super) fn is_valid_sha256_digest(raw: &str) -> bool {
    let trimmed = raw.trim();
    let Some(hex_part) = trimmed.strip_prefix("sha256:") else {
        return false;
    };
    hex_part.len() == 64 && hex_part.bytes().all(|b| b.is_ascii_hexdigit())
}

fn validate_vm_workload_lease(
    lease: &TaskLease,
    profile: &CommunityHardwareProfile,
) -> Result<(), TaskValidationError> {
    if !profile.vm_capable {
        return Err(TaskValidationError::VmWorkloadUnavailable(format!(
            "hypervisor='{}', vm_capable=false",
            profile.hypervisor
        )));
    }
    let Some(digest) = lease.vm_image_digest.as_deref() else {
        return Err(TaskValidationError::InvalidVmWorkload(
            "vm_image_digest (sha256:<64 hex>) is required".to_string(),
        ));
    };
    if !is_valid_sha256_digest(digest) {
        return Err(TaskValidationError::InvalidVmWorkload(format!(
            "vm_image_digest must be sha256:<64 hex> (got {digest:?})"
        )));
    }
    let Some(cpus) = lease.vm_cpus else {
        return Err(TaskValidationError::InvalidVmWorkload(
            "vm_cpus resource cap is required".to_string(),
        ));
    };
    if !(1..=VM_WORKLOAD_MAX_CPUS).contains(&cpus) {
        return Err(TaskValidationError::InvalidVmWorkload(format!(
            "vm_cpus={cpus} must be 1..={VM_WORKLOAD_MAX_CPUS}"
        )));
    }
    let Some(mem_mb) = lease.vm_memory_mb else {
        return Err(TaskValidationError::InvalidVmWorkload(
            "vm_memory_mb resource cap is required".to_string(),
        ));
    };
    let host_cap_mb = (profile.memory_gb as u64).saturating_mul(1024);
    if !(VM_WORKLOAD_MIN_MEMORY_MB..=VM_WORKLOAD_MAX_MEMORY_MB).contains(&mem_mb)
        || mem_mb > host_cap_mb
    {
        return Err(TaskValidationError::InvalidVmWorkload(format!(
            "vm_memory_mb={mem_mb} exceeds allowed range {VM_WORKLOAD_MIN_MEMORY_MB}..={VM_WORKLOAD_MAX_MEMORY_MB} or host cap {host_cap_mb} MB"
        )));
    }
    resolve_vm_gpu_mode(lease.vm_gpu_mode.as_deref(), &profile.vm_gpu_profile())
        .map_err(TaskValidationError::InvalidVmWorkload)?;
    Ok(())
}

// ---------------------------------------------------------------------------
// Unified FIPS 204 ML-DSA-65 v1 Receipt Signer & Verifier (HIP-1482 §4)
// Uses `hanzo-receipt-v1:` domain separation matching `cloud/apps/o11y/poai_ingest.go`
// ---------------------------------------------------------------------------

/// Serializes `ReceiptPayload` into the canonical deterministic byte string.
pub fn canonical_receipt_payload(p: &ReceiptPayload) -> Result<Vec<u8>, String> {
    if !is_valid_sha256_digest(p.output_digest.trim()) {
        return Err(format!(
            "refusing to sign community receipt with non-compute/unexecuted output_digest {:?}: expected measured sha256:<64 hex> digest",
            p.output_digest
        ));
    }
    if !p.verifier_pass_rate.is_finite()
        || !p.frobenius_norm.is_finite()
        || !p.cosine_similarity.is_finite()
    {
        return Err("community: non-finite metric in receipt payload".to_string());
    }
    let issued = normalize_rfc3339_nano_utc(&p.issued_at)?;
    let mut s = String::with_capacity(256);
    s.push_str(RECEIPT_SIG_DOMAIN);
    s.push('\n');
    s.push_str("lease_id=");
    s.push_str(p.lease_id.trim());
    s.push('\n');
    s.push_str("task_id=");
    s.push_str(p.task_id.trim());
    s.push('\n');
    s.push_str("task_kind=");
    s.push_str(&p.task_kind.trim().to_ascii_lowercase());
    s.push('\n');
    s.push_str("device_id=");
    s.push_str(p.device_id.trim());
    s.push('\n');
    s.push_str("epoch_date=");
    s.push_str(p.epoch_date.trim());
    s.push('\n');
    s.push_str("nonce=");
    s.push_str(p.nonce.trim());
    s.push('\n');
    s.push_str("output_digest=");
    s.push_str(p.output_digest.trim());
    s.push('\n');
    s.push_str("verifier_passed=");
    s.push_str(if p.verifier_passed { "true" } else { "false" });
    s.push('\n');
    s.push_str("verifier_pass_rate=");
    s.push_str(&format_float6(p.verifier_pass_rate));
    s.push('\n');
    s.push_str("frobenius_norm=");
    s.push_str(&format_float6(p.frobenius_norm));
    s.push('\n');
    s.push_str("cosine_similarity=");
    s.push_str(&format_float6(p.cosine_similarity));
    s.push('\n');
    s.push_str("issued_at=");
    s.push_str(&issued);
    s.push('\n');
    Ok(s.into_bytes())
}

/// Computes `rcpt-<sha256[:16]>` matching Go `poaireceipt` & `ComputeReceiptID`.
pub fn compute_receipt_id(canonical: &[u8]) -> String {
    let digest = Sha256::digest(canonical);
    let hex_full = hex_lower(&digest);
    format!("rcpt-{}", &hex_full[..16])
}

/// Computes the domain-separated ML-DSA-65 signing message (`"hanzo-receipt-v1:" || sha256(canonical)`).
pub fn receipt_signing_message(canonical: &[u8]) -> Vec<u8> {
    let digest_hex = hex_lower(&Sha256::digest(canonical));
    format!("{POAI_DOMAIN_RECEIPT_PREFIX}{digest_hex}").into_bytes()
}

/// Signs `ReceiptPayload` with FIPS 204 ML-DSA-65, returning `(receipt_id, signature_b64)`.
pub fn sign_community_receipt(
    keypair: &NodeKeypair,
    payload: &ReceiptPayload,
) -> Result<(String, String), String> {
    let canonical = canonical_receipt_payload(payload)?;
    let receipt_id = compute_receipt_id(&canonical);
    let sig_msg = receipt_signing_message(&canonical);
    let sig_b64 = keypair.sign_b64(&sig_msg);
    Ok((receipt_id, sig_b64))
}

/// Verifies a signed receipt against a 1952-byte FIPS 204 ML-DSA-65 public key
/// (standard Base64 or Base64URL). Unconditionally rejects unsigned receipts,
/// legacy 32-byte Ed25519 keys, 64-byte Ed25519 signatures, wrong keys, and tampered payloads.
pub fn verify_community_receipt(
    public_key_b64: &str,
    receipt_id: &str,
    payload: &ReceiptPayload,
    signature_b64: &str,
) -> Result<(), String> {
    if signature_b64.trim().is_empty() {
        return Err("unsigned receipt rejected: FIPS 204 ML-DSA-65 signature required".to_string());
    }
    let pub_bytes =
        decode_b64_any(public_key_b64).map_err(|e| format!("invalid base64 public key: {e}"))?;
    let sig_bytes =
        decode_b64_any(signature_b64).map_err(|e| format!("invalid base64 signature: {e}"))?;
    let canonical = canonical_receipt_payload(payload)?;
    let expected_id = compute_receipt_id(&canonical);
    if receipt_id != expected_id {
        return Err(format!(
            "receipt_id mismatch: got {receipt_id}, expected {expected_id}"
        ));
    }
    let sig_msg = receipt_signing_message(&canonical);
    mldsa65_verify(&pub_bytes, &sig_msg, &sig_bytes)
}

// ---------------------------------------------------------------------------
// Deterministic Typed Workload Executor (Strictly Sandboxed, Zero Shell)
// ---------------------------------------------------------------------------

#[derive(Debug, Clone)]
pub struct TaskExecutionOutput {
    pub output_digest: String,
    pub verifier_passed: bool,
    pub verifier_pass_rate: f64,
    pub frobenius_norm: f64,
    pub cosine_similarity: f64,
}

/// Prefix marking `TaskExecutionOutput` that is a non-execution refusal record,
/// never a measured compute output digest.
pub const UNEXECUTED_OUTPUT_PREFIX: &str = "unexecuted:";

/// Typed task metadata stub: hashes request metadata ONLY — it performs NO
/// model inference, training, or VM workload and MUST NEVER be signed or
/// submitted as payable compute.
///
/// Signature stays compatible with `network_worker/mod.rs` and `transport.rs`
/// callers (which bind the non-`Result` output directly), but the returned
/// output carries an explicit `unexecuted:` marker, `verifier_passed: false`,
/// and zero metrics. Both signing seams those callers pass through next —
/// `build_signed_poai_receipt_for_task` (`?` in `mod.rs`) and
/// `sign_community_receipt` (`?` in both `mod.rs` and `transport.rs`) — refuse
/// it with `Err`, so no receipt or settlement is ever signed or submitted.
pub(super) fn execute_validated_typed_task(
    lease: &TaskLease,
    kind: AllowedTaskKind,
    profile: &CommunityHardwareProfile,
) -> TaskExecutionOutput {
    let mut hasher = Sha256::new();
    hasher.update(b"hanzo-typed-metadata-only-unexecuted/2\n");
    hasher.update(lease.lease_id.as_bytes());
    hasher.update(b"\n");
    hasher.update(lease.task_id.as_bytes());
    hasher.update(b"\n");
    hasher.update(lease.task_kind.trim().to_ascii_lowercase().as_bytes());
    hasher.update(b"\n");
    hasher.update(lease.model_id.as_bytes());
    hasher.update(b"\n");
    hasher.update(lease.payload_hash.as_bytes());
    hasher.update(b"\n");
    hasher.update(lease.nonce.as_bytes());
    hasher.update(b"\n");
    hasher.update(profile.backend.as_str().as_bytes());
    if kind == AllowedTaskKind::VmWorkload {
        hasher.update(b"\nvm=");
        hasher.update(lease.vm_image_digest.as_deref().unwrap_or("").as_bytes());
        hasher.update(b"\nhypervisor=");
        hasher.update(profile.hypervisor.as_bytes());
        hasher.update(b"\ngpu_bridge=");
        hasher.update(profile.gpu_bridge.as_bytes());
    }
    let digest_hex = hex_lower(&hasher.finalize());

    TaskExecutionOutput {
        output_digest: format!("{UNEXECUTED_OUTPUT_PREFIX}{digest_hex}"),
        verifier_passed: false,
        verifier_pass_rate: 0.0,
        frobenius_norm: 0.0,
        cosine_similarity: 0.0,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn simulated_typed_stub_produces_no_signable_receipt() {
        let seed = [7u8; 32];
        let kp = NodeKeypair::from_seed(&seed).unwrap();
        let profile = CommunityHardwareProfile {
            os: "linux".into(),
            arch: "x86_64".into(),
            backend: ComputeBackend::Cpu,
            memory_gb: 32,
            tier: DeviceTier::Tier1Cpu,
            vm_capable: false,
            hypervisor: "none".into(),
            gpu_backend: String::new(),
            gpu_bridge: String::new(),
            vfio_available: false,
        };
        let lease: TaskLease = serde_json::from_value(serde_json::json!({
            "lease_id": "clse_sim_1",
            "task_id": "task_sim_1",
            "task_kind": "zen8_synthetic_verify",
            "device_id": kp.node_id(),
            "epoch_date": "2026-12-27",
            "tier": "tier1_cpu",
            "backend": "cpu",
            "model_id": "zen-4b",
            "payload_hash": "cafebabe",
            "nonce": "nonce-sim-1",
            "issued_at": "2026-12-27T00:00:00Z",
            "expires_at": "2026-12-27T01:00:00Z"
        }))
        .expect("lease fixture");
        let kind = AllowedTaskKind::VerifierEval;
        let out = execute_validated_typed_task(&lease, kind, &profile);
        assert!(!out.verifier_passed);
        assert!(out.output_digest.starts_with(UNEXECUTED_OUTPUT_PREFIX));
        assert!(!is_valid_sha256_digest(&out.output_digest));

        let payload = ReceiptPayload {
            lease_id: lease.lease_id.clone(),
            task_id: lease.task_id.clone(),
            task_kind: lease.task_kind.clone(),
            device_id: kp.node_id(),
            epoch_date: lease.epoch_date.clone(),
            nonce: lease.nonce.clone(),
            output_digest: out.output_digest.clone(),
            verifier_passed: out.verifier_passed,
            verifier_pass_rate: out.verifier_pass_rate,
            frobenius_norm: out.frobenius_norm,
            cosine_similarity: out.cosine_similarity,
            issued_at: "2026-12-27T00:00:00Z".into(),
        };
        assert!(sign_community_receipt(&kp, &payload).is_err());
        assert!(verify_community_receipt(
            &kp.public_key_b64(),
            "rcpt-0000000000000000",
            &payload,
            "AAAA"
        )
        .is_err());
        assert!(crate::network_worker::poai_receipt::build_signed_poai_receipt_for_task(
            &kp,
            "mainnet",
            &lease,
            &out,
            1_797_500_000
        )
        .is_err());
    }
}
