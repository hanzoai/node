// Copyright (C) 2026, Hanzo AI, Inc. All rights reserved.
// SPDX-License-Identifier: BSD-3-Clause-Eco

//! Universal Node Capability & Role Discovery (`GET /v1/node/capabilities`)
//! and sanitized hardware qualification struct.
//!
//! Security & privacy invariants:
//! - Exposes stable `device_id`, canonical `supported_roles` / `active_roles`,
//!   normalized `os`/`arch`/`platform`, CPU/RAM/GPU inventory & backend,
//!   sandbox runtime (`hanzo-vm`), active chain count (`15`), and a deterministic
//!   SHA-256 `hardware_fingerprint`.
//! - NEVER emits private IP addresses (`10.*`, `172.16-31.*`, `192.168.*`,
//!   `127.*`, `169.254.*`), hostnames with internal DNS suffixes, raw serials,
//!   ports, filesystem paths, bearer tokens, or secret keys.

use crate::network_worker::{detect_community_profile_with_vm, DeviceTier};
use crate::tasks_worker::{canonical_arch, canonical_os, gpu_backend, parse_memory_gb, HardwareInventory};
use crate::vm_manager::VmGpuProfile;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

/// Canonical unified chain count embedded in `hanzod`:
/// 9 EVM chains (`{lux, hanzo, zoo} × {mainnet, testnet, devnet}`) +
/// 6 native chains (`Q`, `B`, `M`, `F`, `Z`, `A`) = 15 chains.
pub const CANONICAL_CHAIN_COUNT: usize = 15;

/// Canonical sandbox microVM runtime name.
pub const CANONICAL_SANDBOX_RUNTIME: &str = "hanzo-vm";

/// Canonical Pure-PQ crypto suite advertised by `GET /v1/node/capabilities`.
pub const CANONICAL_CRYPTO_SUITE: &str = "mlkem1024-mldsa65";
/// Canonical Pure-PQ key encapsulation mechanism.
pub const CANONICAL_KEM: &str = "ML-KEM-1024";
/// Canonical Pure-PQ signature algorithm.
pub const CANONICAL_SIG: &str = "ML-DSA-65";

/// Canonical list of all 15 unified chains embedded in `hanzod`.
pub const CANONICAL_CHAINS: &[&str] = &[
    "lux/mainnet",
    "lux/testnet",
    "lux/devnet",
    "hanzo/mainnet",
    "hanzo/testnet",
    "hanzo/devnet",
    "zoo/mainnet",
    "zoo/testnet",
    "zoo/devnet",
    "Q",
    "B",
    "M",
    "F",
    "Z",
    "A",
];

/// Canonical universal node roles exposed by `GET /v1/node/capabilities`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum NodeRole {
    Validator,
    Full,
    Light,
    Compute,
    Gpu,
    Storage,
    Inference,
    Training,
    Build,
    Relay,
    Gateway,
    Research,
    Private,
    Offline,
}

impl NodeRole {
    /// All 14 canonical universal node roles in deterministic order.
    pub const ALL: &'static [NodeRole] = &[
        NodeRole::Validator,
        NodeRole::Full,
        NodeRole::Light,
        NodeRole::Compute,
        NodeRole::Gpu,
        NodeRole::Storage,
        NodeRole::Inference,
        NodeRole::Training,
        NodeRole::Build,
        NodeRole::Relay,
        NodeRole::Gateway,
        NodeRole::Research,
        NodeRole::Private,
        NodeRole::Offline,
    ];

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Validator => "validator",
            Self::Full => "full",
            Self::Light => "light",
            Self::Compute => "compute",
            Self::Gpu => "gpu",
            Self::Storage => "storage",
            Self::Inference => "inference",
            Self::Training => "training",
            Self::Build => "build",
            Self::Relay => "relay",
            Self::Gateway => "gateway",
            Self::Research => "research",
            Self::Private => "private",
            Self::Offline => "offline",
        }
    }
}

/// Sanitized per-GPU descriptor (zero private PCI paths, IPs, or raw serial secrets).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct QualifiedGpu {
    pub index: usize,
    pub name: String,
    pub backend: String,
    pub vram_gb: u64,
    pub unified: bool,
}

/// Sanitized hardware qualification struct for universal node discovery and scheduling.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HardwareQualification {
    pub os: String,
    pub arch: String,
    pub platform: String,
    pub cpu_cores: usize,
    pub cpu_model: String,
    pub ram_bytes: u64,
    pub ram_gb: u64,
    pub gpu_backend: String,
    pub total_vram_gb: u64,
    pub gpus: Vec<QualifiedGpu>,
    pub tier: DeviceTier,
    pub runtime: String,
    pub runtime_available: bool,
    pub vm_capable: bool,
    pub fingerprint: String,
}

/// Live runtime signals used to compute `active_roles` and `active_chains`.
#[derive(Debug, Clone, Default)]
pub struct NodeRuntimeContext {
    pub device_id: Option<String>,
    pub air_gapped: bool,
    pub placement: String,
    pub embedded_chain_slots: Option<usize>,
    pub ha_active: bool,
    pub engine_running: bool,
    pub tasks_worker_enabled: bool,
    pub network_worker_active: bool,
    pub mesh_active: bool,
    pub storage_active: bool,
    pub research_active: bool,
    pub runtime_available: bool,
    pub vm_gpu: Option<VmGpuProfile>,
}

/// Universal Node Capability & Role Discovery payload returned by `GET /v1/node/capabilities`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NodeCapabilities {
    pub api_version: String,
    pub device_id: String,
    pub crypto_suite: String,
    pub kem: String,
    pub sig: String,
    pub supported_roles: Vec<NodeRole>,
    pub active_roles: Vec<NodeRole>,
    pub os: String,
    pub arch: String,
    pub platform: String,
    pub cpu_cores: usize,
    pub ram_bytes: u64,
    pub ram_gb: u64,
    pub gpu_backend: String,
    pub total_vram_gb: u64,
    pub gpus: Vec<QualifiedGpu>,
    pub runtime: String,
    pub active_chains: usize,
    pub supported_chains: usize,
    pub chain_names: Vec<String>,
    pub hardware_fingerprint: String,
    pub hardware: HardwareQualification,
}

/// Normalizes a GPU backend label into the canonical lowercase set:
/// `"cuda"`, `"rocm"`, `"metal"`, `"vulkan"`, or `"cpu"`.
pub fn canonical_gpu_backend(raw: &str) -> &'static str {
    match raw.trim().to_ascii_lowercase().as_str() {
        "cuda" => "cuda",
        "rocm" | "hip" => "rocm",
        "metal" | "ios-metal" => "metal",
        "vulkan" | "wgpu" => "vulkan",
        _ => "cpu",
    }
}

/// Strips control chars and limits length so hardware labels cannot smuggle
/// unexpected formatting or private tokens.
fn sanitize_label(raw: &str, max_len: usize) -> String {
    let cleaned: String = raw
        .trim()
        .chars()
        .filter(|c| !c.is_control())
        .take(max_len)
        .collect();
    cleaned.trim().to_string()
}

/// Sanitizes a `device_id` so it is non-empty, ASCII safe, and free of IPs or whitespace.
fn sanitize_device_id(candidate: Option<&str>, fallback_fingerprint: &str) -> String {
    if let Some(raw) = candidate.map(str::trim).filter(|s| !s.is_empty()) {
        let valid = raw.len() <= 128
            && raw
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
            && !looks_like_ipv4(raw);
        if valid {
            return raw.to_string();
        }
    }
    let hex_part = fallback_fingerprint
        .strip_prefix("sha256:")
        .unwrap_or(fallback_fingerprint);
    let short = &hex_part[..hex_part.len().min(16)];
    format!("node-{short}")
}

fn looks_like_ipv4(s: &str) -> bool {
    let parts: Vec<&str> = s.split('.').collect();
    parts.len() == 4 && parts.iter().all(|p| p.parse::<u8>().is_ok())
}

/// Computes a deterministic, privacy-safe SHA-256 hardware fingerprint strictly
/// over normalized non-sensitive hardware traits (ZERO IPs, MACs, serials, or secrets).
pub fn compute_sanitized_hardware_fingerprint(
    os: &str,
    arch: &str,
    cpu_cores: usize,
    cpu_model: &str,
    ram_gb: u64,
    primary_backend: &str,
    gpus: &[QualifiedGpu],
) -> String {
    let mut h = Sha256::new();
    h.update(b"hanzo-hw-fingerprint-v1\n");
    h.update(os.as_bytes());
    h.update(b"\n");
    h.update(arch.as_bytes());
    h.update(b"\n");
    h.update(cpu_cores.to_string().as_bytes());
    h.update(b"\n");
    h.update(cpu_model.to_ascii_lowercase().as_bytes());
    h.update(b"\n");
    h.update(ram_gb.to_string().as_bytes());
    h.update(b"\n");
    h.update(primary_backend.as_bytes());
    h.update(b"\n");
    for g in gpus {
        h.update(g.index.to_string().as_bytes());
        h.update(b":");
        h.update(g.name.to_ascii_lowercase().as_bytes());
        h.update(b":");
        h.update(g.backend.as_bytes());
        h.update(b":");
        h.update(g.vram_gb.to_string().as_bytes());
        h.update(b":");
        h.update(if g.unified { b"1" } else { b"0" });
        h.update(b"\n");
    }
    format!("sha256:{}", hex::encode(h.finalize()))
}

/// Builds a sanitized [`HardwareQualification`] from host [`HardwareInventory`].
pub fn qualify_hardware(
    hw: &HardwareInventory,
    vm_gpu: &VmGpuProfile,
    runtime_available: bool,
) -> HardwareQualification {
    let os = canonical_os(&hw.os);
    let arch = canonical_arch(&hw.arch);
    let platform = format!("{os}/{arch}");
    let cpu_cores = hw.cpus.max(1);
    let cpu_model = sanitize_label(&hw.cpu_model, 128);
    let ram_bytes = hw.memory_bytes;
    let ram_gb = ram_bytes >> 30;

    let gpus: Vec<QualifiedGpu> = hw
        .gpus
        .iter()
        .enumerate()
        .map(|(index, g)| {
            let backend = canonical_gpu_backend(gpu_backend(g, &hw.backends)).to_string();
            let vram_gb = parse_memory_gb(&g.memory_total, g.unified, hw.memory_bytes);
            QualifiedGpu {
                index,
                name: sanitize_label(&g.name, 128),
                backend,
                vram_gb,
                unified: g.unified,
            }
        })
        .collect();

    let primary_backend = gpus
        .first()
        .map(|g| canonical_gpu_backend(&g.backend))
        .unwrap_or_else(|| {
            for b in &hw.backends {
                let norm = canonical_gpu_backend(b);
                if norm != "cpu" {
                    return norm;
                }
            }
            "cpu"
        })
        .to_string();

    let total_vram_gb: u64 = if gpus.iter().any(|g| g.unified) {
        gpus.iter().map(|g| g.vram_gb).max().unwrap_or(0)
    } else {
        gpus.iter().map(|g| g.vram_gb).sum()
    };

    let profile = detect_community_profile_with_vm(hw, None, None, vm_gpu);
    let fingerprint = compute_sanitized_hardware_fingerprint(
        &os,
        &arch,
        cpu_cores,
        &cpu_model,
        ram_gb,
        &primary_backend,
        &gpus,
    );

    HardwareQualification {
        os,
        arch,
        platform,
        cpu_cores,
        cpu_model,
        ram_bytes,
        ram_gb,
        gpu_backend: primary_backend,
        total_vram_gb,
        gpus,
        tier: profile.tier,
        runtime: CANONICAL_SANDBOX_RUNTIME.to_string(),
        runtime_available,
        vm_capable: vm_gpu.vm_capable,
        fingerprint,
    }
}

/// Computes universal [`NodeCapabilities`] from hardware inventory and live daemon context.
pub fn build_node_capabilities(
    hw: &HardwareInventory,
    ctx: &NodeRuntimeContext,
) -> NodeCapabilities {
    let vm_gpu = ctx
        .vm_gpu
        .clone()
        .unwrap_or_else(crate::vm_manager::detect_vm_gpu_profile);
    let qual = qualify_hardware(hw, &vm_gpu, ctx.runtime_available);
    let device_id = sanitize_device_id(ctx.device_id.as_deref(), &qual.fingerprint);

    let has_gpu = qual.gpu_backend != "cpu" && !qual.gpus.is_empty();
    let training_capable = has_gpu && (qual.total_vram_gb >= 16 || qual.ram_gb >= 24);

    // Every universal Hanzo node advertises the full set of roles it is qualified for.
    let mut supported_roles = Vec::with_capacity(NodeRole::ALL.len());
    for &role in NodeRole::ALL {
        match role {
            NodeRole::Gpu if !has_gpu => continue,
            NodeRole::Training if !training_capable => continue,
            _ => supported_roles.push(role),
        }
    }

    let mut active_roles = Vec::new();
    let push_role = |roles: &mut Vec<NodeRole>, r: NodeRole| {
        if !roles.contains(&r) {
            roles.push(r);
        }
    };

    if ctx.embedded_chain_slots.is_some() || ctx.ha_active {
        push_role(&mut active_roles, NodeRole::Validator);
        push_role(&mut active_roles, NodeRole::Full);
    }
    push_role(&mut active_roles, NodeRole::Light);
    if ctx.tasks_worker_enabled || ctx.network_worker_active {
        push_role(&mut active_roles, NodeRole::Compute);
        push_role(&mut active_roles, NodeRole::Build);
    }
    if has_gpu && (ctx.engine_running || ctx.tasks_worker_enabled || ctx.network_worker_active) {
        push_role(&mut active_roles, NodeRole::Gpu);
    }
    if ctx.storage_active {
        push_role(&mut active_roles, NodeRole::Storage);
    }
    if ctx.engine_running {
        push_role(&mut active_roles, NodeRole::Inference);
    }
    if training_capable && (ctx.tasks_worker_enabled || ctx.network_worker_active) {
        push_role(&mut active_roles, NodeRole::Training);
    }
    if ctx.mesh_active {
        push_role(&mut active_roles, NodeRole::Relay);
    }
    push_role(&mut active_roles, NodeRole::Gateway);
    if ctx.research_active {
        push_role(&mut active_roles, NodeRole::Research);
    }
    let placement_norm = ctx.placement.trim().to_ascii_lowercase();
    if placement_norm.is_empty() || matches!(placement_norm.as_str(), "private" | "sovereign") {
        push_role(&mut active_roles, NodeRole::Private);
    }
    if ctx.air_gapped {
        push_role(&mut active_roles, NodeRole::Offline);
    }

    let active_chains = match ctx.embedded_chain_slots {
        Some(slots) => slots + 6, // EVM slots + 6 native chains (Q, B, M, F, Z, A)
        None => CANONICAL_CHAIN_COUNT,
    };

    NodeCapabilities {
        api_version: "1".to_string(),
        device_id,
        crypto_suite: CANONICAL_CRYPTO_SUITE.to_string(),
        kem: CANONICAL_KEM.to_string(),
        sig: CANONICAL_SIG.to_string(),
        supported_roles,
        active_roles,
        os: qual.os.clone(),
        arch: qual.arch.clone(),
        platform: qual.platform.clone(),
        cpu_cores: qual.cpu_cores,
        ram_bytes: qual.ram_bytes,
        ram_gb: qual.ram_gb,
        gpu_backend: qual.gpu_backend.clone(),
        total_vram_gb: qual.total_vram_gb,
        gpus: qual.gpus.clone(),
        runtime: qual.runtime.clone(),
        active_chains,
        supported_chains: CANONICAL_CHAIN_COUNT,
        chain_names: CANONICAL_CHAINS.iter().map(|s| (*s).to_string()).collect(),
        hardware_fingerprint: qual.fingerprint.clone(),
        hardware: qual,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tasks_worker::GpuInventory;

    fn sample_gpu_hw() -> HardwareInventory {
        HardwareInventory {
            hostname: "internal-node.corp.local".into(),
            os: "darwin".into(),
            arch: "arm64".into(),
            cpus: 16,
            cpu_model: "Apple M4 Max".into(),
            memory_bytes: 128u64 << 30,
            cuda: String::new(),
            driver: String::new(),
            rocm: String::new(),
            gpus: vec![GpuInventory {
                name: "Apple M4 Max".into(),
                memory_total: "128 GiB".into(),
                arch: "metal".into(),
                unified: true,
                uuid: "SECRET-SERIAL-192.168.1.50".into(),
            }],
            backends: vec!["METAL".into(), "CPU".into()],
        }
    }

    #[test]
    fn gpu_node_supports_all_14_roles_and_sanitizes_private_data() {
        let hw = sample_gpu_hw();
        let ctx = NodeRuntimeContext {
            device_id: Some("dev_0123456789abcdef0123456789abcdef".into()),
            air_gapped: false,
            placement: "private".into(),
            embedded_chain_slots: Some(9),
            ha_active: true,
            engine_running: true,
            tasks_worker_enabled: true,
            network_worker_active: true,
            mesh_active: true,
            storage_active: true,
            research_active: true,
            runtime_available: true,
            vm_gpu: Some(VmGpuProfile {
                hypervisor: "vfkit".into(),
                vm_binary_present: true,
                vm_capable: true,
                gpu_backend: "metal".into(),
                gpu_bridge: "metal-rpc".into(),
                vfio_available: false,
            }),
        };

        let caps = build_node_capabilities(&hw, &ctx);
        assert_eq!(caps.api_version, "1");
        assert_eq!(caps.device_id, "dev_0123456789abcdef0123456789abcdef");
        assert_eq!(caps.crypto_suite, CANONICAL_CRYPTO_SUITE);
        assert_eq!(caps.kem, CANONICAL_KEM);
        assert_eq!(caps.sig, CANONICAL_SIG);
        assert_eq!(caps.supported_roles.len(), 14);
        for role in NodeRole::ALL {
            assert!(caps.supported_roles.contains(role), "missing role {role:?}");
        }
        assert_eq!(caps.os, "darwin");
        assert_eq!(caps.arch, "arm64");
        assert_eq!(caps.platform, "darwin/arm64");
        assert_eq!(caps.cpu_cores, 16);
        assert_eq!(caps.ram_gb, 128);
        assert_eq!(caps.gpu_backend, "metal");
        assert_eq!(caps.total_vram_gb, 128);
        assert_eq!(caps.runtime, "hanzo-vm");
        assert_eq!(caps.active_chains, 15);
        assert_eq!(caps.supported_chains, 15);
        assert_eq!(caps.chain_names.len(), 15);
        assert!(caps.hardware_fingerprint.starts_with("sha256:"));
        assert_eq!(caps.hardware_fingerprint.len(), 7 + 64);

        // Zero private IPs, zero hostnames, zero raw UUIDs/secrets in JSON!
        let serialized = serde_json::to_string(&caps).unwrap();
        for forbidden in [
            "192.168.",
            "10.0.",
            "127.0.0.1",
            "SECRET-SERIAL",
            "internal-node.corp.local",
        ] {
            assert!(
                !serialized.contains(forbidden),
                "capabilities leaked forbidden token {forbidden}: {serialized}"
            );
        }
    }

    fn empty_vm_gpu() -> VmGpuProfile {
        VmGpuProfile {
            hypervisor: "none".into(),
            vm_binary_present: false,
            vm_capable: false,
            gpu_backend: "cpu".into(),
            gpu_bridge: "none".into(),
            vfio_available: false,
        }
    }

    #[test]
    fn cpu_only_airgapped_node_omits_gpu_roles_and_marks_offline() {
        let hw = HardwareInventory {
            hostname: "cpu-box".into(),
            os: "linux".into(),
            arch: "x86_64".into(),
            cpus: 8,
            cpu_model: "AMD EPYC 9654".into(),
            memory_bytes: 32u64 << 30,
            cuda: String::new(),
            driver: String::new(),
            rocm: String::new(),
            gpus: vec![],
            backends: vec!["CPU".into()],
        };
        let ctx = NodeRuntimeContext {
            device_id: Some("10.0.0.5".into()), // Private IP must be rejected and replaced!
            air_gapped: true,
            placement: "private".into(),
            embedded_chain_slots: None,
            ha_active: false,
            engine_running: false,
            tasks_worker_enabled: false,
            network_worker_active: false,
            mesh_active: false,
            storage_active: true,
            research_active: false,
            runtime_available: false,
            vm_gpu: Some(empty_vm_gpu()),
        };

        let caps = build_node_capabilities(&hw, &ctx);
        assert_eq!(caps.platform, "linux/amd64");
        assert_eq!(caps.gpu_backend, "cpu");
        assert_eq!(caps.active_chains, 15);
        assert!(!caps.supported_roles.contains(&NodeRole::Gpu));
        assert!(!caps.supported_roles.contains(&NodeRole::Training));
        assert!(caps.active_roles.contains(&NodeRole::Offline));
        assert!(caps.active_roles.contains(&NodeRole::Private));
        assert!(caps.device_id.starts_with("node-"));
        assert!(!caps.device_id.contains("10.0.0.5"));
    }

    #[test]
    fn hardware_fingerprint_is_deterministic() {
        let hw = sample_gpu_hw();
        let vm = empty_vm_gpu();
        let q1 = qualify_hardware(&hw, &vm, true);
        let q2 = qualify_hardware(&hw, &vm, true);
        assert_eq!(q1.fingerprint, q2.fingerprint);
    }
}
