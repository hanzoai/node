// Copyright (C) 2026, Hanzo AI, Inc. All rights reserved.
// SPDX-License-Identifier: BSD-3-Clause-Eco

//! SI @ Home Mainnet Node & Proof-of-Useful-Intelligence (PoUI) Console/Handheld Module.
//!
//! Pure-Rust, zero-env-var hardware auto-tuning, `<1s` game-preemptive [`IdleGpuGuard`]
//! scheduling, outbound-only Mainnet relay selection (no inbound ports required for home NAT
//! or console sandboxes), and content-addressed SHA-256 [`PouiWorkReceipt`] verification
//! with fail-closed deterministic AI Coin micro-unit accounting.

#![deny(warnings)]

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;

/// Canonical outbound-only SI @ Home Mainnet relay endpoint (zero inbound ports required).
pub const MAINNET_RELAY_ENDPOINT: &str = "https://relay.mainnet.hanzo.ai/v1/si-at-home";

/// Verified Hanzo Mainnet (`36963`) deterministic `PouiSettlement` CREATE2 contract address.
pub const POUI_SETTLEMENT_MAINNET_ADDRESS: &str = "0xc591B82e48bFeCC1c649925FCD11ae90018fd66F";

/// Canonical Hanzo L1 Mainnet chain ID for `PouiSettlement`.
pub const POUI_SETTLEMENT_MAINNET_CHAIN_ID: u64 = 36963;

/// Xbox Dev Mode UWP sandbox memory cap (5 GiB).
pub const XBOX_UWP_MEMORY_CAP_MIB: u64 = 5 * 1024;

/// Xbox Dev Mode GDK sandbox memory cap (13.5 GiB).
pub const XBOX_GDK_MEMORY_CAP_MIB: u64 = 13_824;

/// AMD BC-250 (PS5 Oberon APU) unified GDDR6 bandwidth in GB/s.
pub const BC250_GDDR6_BANDWIDTH_GBPS: u32 = 448;

/// Maximum permitted game-preemption latency before SLA breach (strictly `< 1000 ms`).
pub const PREEMPTION_SLA_MS: u64 = 1_000;

/// Default post-game cooldown before resuming idle GPU mining (30 seconds).
pub const DEFAULT_COOLDOWN_MS: u64 = 30_000;

/// Thermal hysteresis below `max_temp_c` required before resuming mining.
pub const THERMAL_HYSTERESIS_C: u8 = 5;

/// Domain separation prefix for PoUI work receipt digests.
const POUI_RECEIPT_DOMAIN: &[u8] = b"hanzo:si-at-home:poui-receipt:v1\0";

/// Maximum AI Coin micro-units (`1 AI = 1_000_000` micro-units) per single receipt.
pub const MAX_RECEIPT_REWARD_MICRO_UNITS: u64 = 100_000_000;

/// Supported consumer console, handheld, desktop, and Linux hardware classes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum HardwareClass {
    /// AMD BC-250 mining board (PS5 Oberon APU, 16 GiB unified GDDR6 @ 448 GB/s).
    Bc250Ps5Apu,
    /// Xbox Series X running in Developer Mode (5 GiB UWP or 13.5 GiB GDK sandbox cap).
    XboxSeriesXDevMode,
    /// Xbox Series S running in Developer Mode (8 GiB usable / 5 GiB UWP cap).
    XboxSeriesSDevMode,
    /// ASUS ROG Xbox Ally X handheld (24 GiB unified LPDDR5X, battery-powered).
    RogXboxAllyX,
    /// Discrete GPU desktop/laptop gaming PC.
    GamingPcDiscrete,
    /// Apple Silicon Mac with unified memory (Metal).
    AppleSiliconUnified,
    /// Generic Linux host (CPU or GPU).
    GenericLinux,
}

/// GPU compute backend selected for inference and verification workloads.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum GpuBackend {
    Cuda,
    Rocm,
    Vulkan,
    Metal,
    WgpuDx12,
    Cpu,
}

/// Model tier assigned by [`SiAtHomeNodeProfile::auto_tune`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ModelTier {
    /// Compact tier for 5–8 GiB footprints (Xbox UWP 5 GiB, Series S 8 GiB, small GPUs).
    Zen7Nano,
    /// Mid-weight tier for 12–24 GiB footprints (BC-250 16 GiB w/ NVMe-mmap PLE,
    /// Xbox Series X 13.5 GiB GDK, ROG Xbox Ally X 24 GiB).
    Zen7Mini,
    /// Sparse MoE tier (`35B` total / `3B` active) for `>= 24 GiB` discrete/unified hosts.
    #[serde(rename = "zen7_35b_a3b")]
    Zen7_35bA3b,
    /// Frontier tier for high-memory hosts (`>= 48 GiB` discrete VRAM or `>= 64 GiB` unified).
    Zen8,
}

/// Effective OS/console memory sandbox mode detected from the hardware probe.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MemorySandboxMode {
    Unrestricted,
    XboxUwp5GiB,
    XboxGdk13_5GiB,
    CustomCap,
}

/// Network transport mode for connecting to Hanzo Mainnet.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RelayTransportConfig {
    /// Outbound-only WebTransport/TLS relay so home NAT and console sandboxes need zero port forwarding.
    pub outbound_only: bool,
    /// Explicitly false: SI @ Home nodes never require inbound listening ports.
    pub requires_inbound_ports: bool,
    /// Target Mainnet relay endpoint.
    pub relay_endpoint: String,
}

impl Default for RelayTransportConfig {
    fn default() -> Self {
        Self {
            outbound_only: true,
            requires_inbound_ports: false,
            relay_endpoint: MAINNET_RELAY_ENDPOINT.to_string(),
        }
    }
}

/// Proof-of-Useful-Intelligence (PoUI) open work classes executed by SI @ Home nodes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum WorkClass {
    /// Open-weight inference serving and verification.
    OpenInference,
    /// Reinforcement Learning with Verifiable Rewards rollout verification.
    RlvrRolloutVerify,
    /// Blind pairwise or benchmark evaluation scoring.
    BlindEval,
    /// Nullspace delta optimization step for collaborative model improvement.
    NullspaceDeltaStep,
}

impl WorkClass {
    /// All default open PoUI work classes enabled for Mainnet SI @ Home nodes.
    pub fn default_open_classes() -> Vec<Self> {
        vec![
            Self::OpenInference,
            Self::RlvrRolloutVerify,
            Self::BlindEval,
            Self::NullspaceDeltaStep,
        ]
    }

    fn domain_tag(self) -> &'static [u8] {
        match self {
            Self::OpenInference => b"open_inference",
            Self::RlvrRolloutVerify => b"rlvr_rollout_verify",
            Self::BlindEval => b"blind_eval",
            Self::NullspaceDeltaStep => b"nullspace_delta_step",
        }
    }
}

/// Hardware telemetry snapshot produced by native platform probing (zero environment variables).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HardwareProbe {
    pub hardware_class: HardwareClass,
    pub gpu_backend: GpuBackend,
    /// Total system or unified memory in MiB.
    pub total_memory_mib: u64,
    /// Dedicated discrete GPU VRAM in MiB (`0` for unified memory architectures).
    pub vram_mib: u64,
    /// Optional OS/console sandbox memory cap in MiB (e.g., 5 GiB UWP vs 13.5 GiB GDK on Xbox).
    pub sandbox_memory_cap_mib: Option<u64>,
    /// Memory bandwidth in GB/s (e.g., 448 GB/s on BC-250 GDDR6).
    pub memory_bandwidth_gbps: u32,
    /// Whether fast NVMe storage supports memory-mapped Per-Layer Embeddings (PLE).
    pub nvme_mmap_supported: bool,
    /// Logical CPU cores available to the node.
    pub cpu_cores: u16,
    /// True when the device can run on battery power (handhelds, laptops).
    pub has_battery: bool,
}

impl HardwareProbe {
    /// Compute the effective memory budget in MiB available to the AI runtime,
    /// honoring discrete VRAM and OS/console sandbox ceilings.
    pub fn effective_memory_mib(&self) -> u64 {
        let base = match self.hardware_class {
            HardwareClass::GamingPcDiscrete => {
                if self.vram_mib > 0 {
                    self.vram_mib
                } else {
                    self.total_memory_mib
                }
            }
            HardwareClass::GenericLinux => {
                if self.vram_mib > 0 {
                    self.vram_mib
                } else {
                    self.total_memory_mib
                }
            }
            HardwareClass::Bc250Ps5Apu
            | HardwareClass::XboxSeriesXDevMode
            | HardwareClass::XboxSeriesSDevMode
            | HardwareClass::RogXboxAllyX
            | HardwareClass::AppleSiliconUnified => self.total_memory_mib,
        };
        match self.sandbox_memory_cap_mib {
            Some(cap) => base.min(cap),
            None => base,
        }
    }
}

/// Auto-tuned runtime profile for an SI @ Home Mainnet node.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SiAtHomeNodeProfile {
    pub hardware_class: HardwareClass,
    pub gpu_backend: GpuBackend,
    pub model_tier: ModelTier,
    pub effective_memory_mib: u64,
    pub sandbox_mode: MemorySandboxMode,
    /// Enables NVMe memory-mapped Per-Layer Embeddings (PLE) for tight unified memory pools.
    pub nvme_mmap_ple: bool,
    /// Requires AC wall power before mining (enabled for handhelds / battery-constrained devices).
    pub ac_power_required: bool,
    /// Thermal ceiling in Celsius above which mining throttles immediately.
    pub max_temp_c: u8,
    /// Preemption latency target in milliseconds (always `< 1000 ms`).
    pub preemption_target_ms: u64,
    /// Outbound-only Mainnet relay transport configuration.
    pub transport: RelayTransportConfig,
    /// Open PoUI work classes accepted by this node.
    pub work_classes: Vec<WorkClass>,
}

impl SiAtHomeNodeProfile {
    /// Deterministically derive an optimal SI @ Home node profile strictly from `probe`.
    ///
    /// Reads zero environment variables: every parameter is derived purely from probed
    /// hardware, memory budget, and OS/console sandbox limits.
    pub fn auto_tune(probe: &HardwareProbe) -> Self {
        let effective_memory_mib = probe.effective_memory_mib();
        let sandbox_mode = classify_sandbox_mode(probe);

        let (gpu_backend, model_tier, nvme_mmap_ple, ac_power_required, max_temp_c) = match probe
            .hardware_class
        {
            HardwareClass::Bc250Ps5Apu => {
                let backend = match probe.gpu_backend {
                    GpuBackend::Vulkan | GpuBackend::Rocm => probe.gpu_backend,
                    _ => GpuBackend::Vulkan,
                };
                // 16 GiB GDDR6 @ 448 GB/s runs Zen7Mini smoothly with NVMe-mmap PLE;
                // fallback to Zen7Nano only if artificially constrained below 12 GiB.
                let tier =
                    if effective_memory_mib >= 12 * 1024 && probe.memory_bandwidth_gbps >= 256 {
                        ModelTier::Zen7Mini
                    } else {
                        ModelTier::Zen7Nano
                    };
                (backend, tier, true, false, 82)
            }
            HardwareClass::XboxSeriesXDevMode => {
                let backend = GpuBackend::WgpuDx12;
                // Xbox Dev Mode UWP caps at 5 GiB -> Zen7Nano; GDK unlocks 13.5 GiB -> Zen7Mini.
                let (tier, ple) = if effective_memory_mib >= 12 * 1024 {
                    (ModelTier::Zen7Mini, probe.nvme_mmap_supported)
                } else {
                    (ModelTier::Zen7Nano, true)
                };
                (backend, tier, ple, false, 80)
            }
            HardwareClass::XboxSeriesSDevMode => {
                let backend = GpuBackend::WgpuDx12;
                // Series S has 8 GiB usable (or 5 GiB under UWP) -> Zen7Nano + NVMe PLE.
                (backend, ModelTier::Zen7Nano, true, false, 78)
            }
            HardwareClass::RogXboxAllyX => {
                let backend = match probe.gpu_backend {
                    GpuBackend::Vulkan | GpuBackend::WgpuDx12 | GpuBackend::Rocm => {
                        probe.gpu_backend
                    }
                    _ => GpuBackend::Vulkan,
                };
                let tier = if effective_memory_mib >= 16 * 1024 {
                    ModelTier::Zen7Mini
                } else {
                    ModelTier::Zen7Nano
                };
                // Handheld strictly gates mining on AC power with conservative thermal cap.
                (backend, tier, probe.nvme_mmap_supported, true, 75)
            }
            HardwareClass::GamingPcDiscrete => {
                let backend = probe.gpu_backend;
                let tier = if effective_memory_mib >= 48 * 1024 {
                    ModelTier::Zen8
                } else if effective_memory_mib >= 24 * 1024 {
                    ModelTier::Zen7_35bA3b
                } else if effective_memory_mib >= 12 * 1024 {
                    ModelTier::Zen7Mini
                } else {
                    ModelTier::Zen7Nano
                };
                let ple = matches!(tier, ModelTier::Zen7Mini | ModelTier::Zen7_35bA3b)
                    && probe.nvme_mmap_supported;
                (backend, tier, ple, probe.has_battery, 83)
            }
            HardwareClass::AppleSiliconUnified => {
                let backend = GpuBackend::Metal;
                let tier = if effective_memory_mib >= 64 * 1024 {
                    ModelTier::Zen8
                } else if effective_memory_mib >= 24 * 1024 {
                    ModelTier::Zen7_35bA3b
                } else if effective_memory_mib >= 12 * 1024 {
                    ModelTier::Zen7Mini
                } else {
                    ModelTier::Zen7Nano
                };
                (backend, tier, false, probe.has_battery, 85)
            }
            HardwareClass::GenericLinux => {
                let backend = probe.gpu_backend;
                let tier = if effective_memory_mib >= 48 * 1024 {
                    ModelTier::Zen8
                } else if effective_memory_mib >= 24 * 1024 {
                    ModelTier::Zen7_35bA3b
                } else if effective_memory_mib >= 12 * 1024 {
                    ModelTier::Zen7Mini
                } else {
                    ModelTier::Zen7Nano
                };
                (
                    backend,
                    tier,
                    probe.nvme_mmap_supported,
                    probe.has_battery,
                    82,
                )
            }
        };

        Self {
            hardware_class: probe.hardware_class,
            gpu_backend,
            model_tier,
            effective_memory_mib,
            sandbox_mode,
            nvme_mmap_ple,
            ac_power_required,
            max_temp_c,
            preemption_target_ms: 500,
            transport: RelayTransportConfig::default(),
            work_classes: WorkClass::default_open_classes(),
        }
    }

    /// Build a matching [`IdleGpuGuard`] initialized with this profile's thermal and AC-power rules.
    pub fn idle_gpu_guard(&self) -> IdleGpuGuard {
        IdleGpuGuard::new(self.ac_power_required, self.max_temp_c, DEFAULT_COOLDOWN_MS)
    }
}

fn classify_sandbox_mode(probe: &HardwareProbe) -> MemorySandboxMode {
    match (probe.hardware_class, probe.sandbox_memory_cap_mib) {
        (HardwareClass::XboxSeriesXDevMode | HardwareClass::XboxSeriesSDevMode, Some(cap))
            if cap <= XBOX_UWP_MEMORY_CAP_MIB =>
        {
            MemorySandboxMode::XboxUwp5GiB
        }
        (HardwareClass::XboxSeriesXDevMode, Some(cap)) if cap <= XBOX_GDK_MEMORY_CAP_MIB => {
            MemorySandboxMode::XboxGdk13_5GiB
        }
        (_, Some(_)) => MemorySandboxMode::CustomCap,
        (_, None) => MemorySandboxMode::Unrestricted,
    }
}

/// Lifecycle state of [`IdleGpuGuard`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum IdleGpuState {
    /// GPU is idle and available for PoUI workloads.
    IdleMining,
    /// A foreground game or fullscreen 3D app launched; weights/KV cache are being evicted (`<1s`).
    EvictingForGame,
    /// GPU resources are fully yielded to the active game.
    PausedForGame,
    /// Post-game cooldown before re-acquiring the GPU.
    Cooldown,
    /// Mining paused because AC power is required (e.g., ROG Xbox Ally X on battery).
    PausedForBattery,
    /// Mining paused because GPU temperature met or exceeded `max_temp_c`.
    ThermalThrottled,
}

/// Action returned by [`IdleGpuGuard::step`] for the node runtime.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum GuardAction {
    AllowMining,
    EvictImmediately,
    HoldPaused,
    WaitCooldown,
    PauseBattery,
    ThrottleThermal,
}

/// Point-in-time host telemetry fed into [`IdleGpuGuard::step`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct GuardTelemetry {
    /// Monotonic clock timestamp in milliseconds.
    pub now_ms: u64,
    /// True when a foreground game / fullscreen GPU client is active.
    pub game_active: bool,
    /// True once in-flight inference/KV tensors have been evicted from GPU memory.
    pub eviction_complete: bool,
    /// True when connected to external AC wall power.
    pub on_ac_power: bool,
    /// Current GPU die temperature in degrees Celsius.
    pub gpu_temp_c: u8,
}

/// Deterministic, `<1s` game-preemptive GPU resource guard with AC-power and thermal gating.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IdleGpuGuard {
    state: IdleGpuState,
    ac_power_required: bool,
    max_temp_c: u8,
    thermal_resume_temp_c: u8,
    cooldown_duration_ms: u64,
    eviction_started_ms: Option<u64>,
    cooldown_started_ms: Option<u64>,
    last_preemption_ms: Option<u64>,
}

impl IdleGpuGuard {
    /// Create a new guard starting in [`IdleGpuState::IdleMining`].
    pub fn new(ac_power_required: bool, max_temp_c: u8, cooldown_duration_ms: u64) -> Self {
        Self {
            state: IdleGpuState::IdleMining,
            ac_power_required,
            max_temp_c,
            thermal_resume_temp_c: max_temp_c.saturating_sub(THERMAL_HYSTERESIS_C),
            cooldown_duration_ms,
            eviction_started_ms: None,
            cooldown_started_ms: None,
            last_preemption_ms: None,
        }
    }

    /// Current guard state.
    pub fn state(&self) -> IdleGpuState {
        self.state
    }

    /// Whether the node is currently permitted to dispatch GPU PoUI workloads.
    pub fn can_mine(&self) -> bool {
        self.state == IdleGpuState::IdleMining
    }

    /// Measured latency of the most recent game-preemption eviction in milliseconds.
    pub fn last_preemption_ms(&self) -> Option<u64> {
        self.last_preemption_ms
    }

    /// Record an externally measured preemption duration (in milliseconds) reported by host
    /// telemetry (used by pure binary ZAP `0x54` guard steps when `preemption_elapsed_ms` is set).
    pub fn set_last_preemption_ms(&mut self, elapsed_ms: u64) {
        self.last_preemption_ms = Some(elapsed_ms);
    }

    /// True if no preemption has occurred yet or the most recent eviction completed in `< 1000 ms`.
    pub fn preemption_within_sla(&self) -> bool {
        self.last_preemption_ms
            .map(|ms| ms < PREEMPTION_SLA_MS)
            .unwrap_or(true)
    }

    /// Advance the state machine with fresh telemetry.
    pub fn step(&mut self, t: GuardTelemetry) -> GuardAction {
        // Priority 1: Immediate game preemption always wins over mining, cooldown, or throttling.
        if t.game_active {
            return match self.state {
                IdleGpuState::IdleMining
                | IdleGpuState::Cooldown
                | IdleGpuState::ThermalThrottled => {
                    self.cooldown_started_ms = None;
                    if t.eviction_complete {
                        self.eviction_started_ms = None;
                        self.last_preemption_ms = Some(0);
                        self.state = IdleGpuState::PausedForGame;
                        GuardAction::HoldPaused
                    } else {
                        self.eviction_started_ms = Some(t.now_ms);
                        self.state = IdleGpuState::EvictingForGame;
                        GuardAction::EvictImmediately
                    }
                }
                IdleGpuState::EvictingForGame => {
                    if t.eviction_complete {
                        let elapsed = self
                            .eviction_started_ms
                            .map(|start| t.now_ms.saturating_sub(start))
                            .unwrap_or(0);
                        self.eviction_started_ms = None;
                        self.last_preemption_ms = Some(elapsed);
                        self.state = IdleGpuState::PausedForGame;
                        GuardAction::HoldPaused
                    } else {
                        GuardAction::EvictImmediately
                    }
                }
                IdleGpuState::PausedForGame | IdleGpuState::PausedForBattery => {
                    self.eviction_started_ms = None;
                    self.cooldown_started_ms = None;
                    self.state = IdleGpuState::PausedForGame;
                    GuardAction::HoldPaused
                }
            };
        }

        // Game is no longer active.
        if self.state == IdleGpuState::EvictingForGame {
            if !t.eviction_complete {
                return GuardAction::EvictImmediately;
            }
            let elapsed = self
                .eviction_started_ms
                .map(|start| t.now_ms.saturating_sub(start))
                .unwrap_or(0);
            self.eviction_started_ms = None;
            self.last_preemption_ms = Some(elapsed);
            self.cooldown_started_ms = Some(t.now_ms);
            self.state = IdleGpuState::Cooldown;
            return GuardAction::WaitCooldown;
        }

        if self.state == IdleGpuState::PausedForGame {
            self.cooldown_started_ms = Some(t.now_ms);
            self.state = IdleGpuState::Cooldown;
            return GuardAction::WaitCooldown;
        }

        // Priority 2: AC-power gating for handhelds and battery devices.
        if self.ac_power_required && !t.on_ac_power {
            self.cooldown_started_ms = None;
            self.state = IdleGpuState::PausedForBattery;
            return GuardAction::PauseBattery;
        }

        // Priority 3: Thermal cap throttling with hysteresis.
        if t.gpu_temp_c >= self.max_temp_c {
            self.cooldown_started_ms = None;
            self.state = IdleGpuState::ThermalThrottled;
            return GuardAction::ThrottleThermal;
        }
        if self.state == IdleGpuState::ThermalThrottled {
            if t.gpu_temp_c > self.thermal_resume_temp_c {
                return GuardAction::ThrottleThermal;
            }
            self.state = IdleGpuState::IdleMining;
            return GuardAction::AllowMining;
        }

        // Priority 4: Cooldown completion -> IdleMining.
        if self.state == IdleGpuState::Cooldown {
            let started = self.cooldown_started_ms.unwrap_or(t.now_ms);
            if t.now_ms.saturating_sub(started) >= self.cooldown_duration_ms {
                self.cooldown_started_ms = None;
                self.state = IdleGpuState::IdleMining;
                return GuardAction::AllowMining;
            }
            return GuardAction::WaitCooldown;
        }

        // Battery restored or already IdleMining -> allow mining.
        self.state = IdleGpuState::IdleMining;
        GuardAction::AllowMining
    }
}

/// Validation errors for [`PouiWorkReceipt`] fields.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ReceiptValidationError {
    InvalidNodeId,
    InvalidWalletAddress,
    InvalidHexDigest(&'static str),
    ZeroDigest(&'static str),
}

impl std::fmt::Display for ReceiptValidationError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::InvalidNodeId => write!(f, "node_id must be 1-128 chars of [A-Za-z0-9._-]"),
            Self::InvalidWalletAddress => {
                write!(
                    f,
                    "wallet_address must be a valid public address without paths or secrets"
                )
            }
            Self::InvalidHexDigest(field) => {
                write!(f, "{field} must be a 64-character lowercase hex SHA-256")
            }
            Self::ZeroDigest(field) => write!(f, "{field} must not be all zeros"),
        }
    }
}

impl std::error::Error for ReceiptValidationError {}

/// Content-addressed Proof-of-Useful-Intelligence (PoUI) work receipt.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PouiWorkReceipt {
    pub node_id: String,
    pub wallet_address: String,
    pub work_class: WorkClass,
    pub model_sha256: String,
    pub input_digest: String,
    pub output_digest: String,
    pub verified_tokens: u64,
    pub verified_rollouts_passed: u32,
    pub spot_check_seed: String,
    pub spot_check_passed: bool,
    pub receipt_digest: String,
}

impl PouiWorkReceipt {
    /// Construct and seal a content-addressed PoUI receipt, validating every field.
    #[allow(clippy::too_many_arguments)]
    pub fn new_sealed(
        node_id: impl Into<String>,
        wallet_address: impl Into<String>,
        work_class: WorkClass,
        model_sha256: impl Into<String>,
        input_digest: impl Into<String>,
        output_digest: impl Into<String>,
        verified_tokens: u64,
        verified_rollouts_passed: u32,
        spot_check_seed: impl Into<String>,
        spot_check_passed: bool,
    ) -> Result<Self, ReceiptValidationError> {
        let mut receipt = Self {
            node_id: node_id.into(),
            wallet_address: wallet_address.into(),
            work_class,
            model_sha256: model_sha256.into(),
            input_digest: input_digest.into(),
            output_digest: output_digest.into(),
            verified_tokens,
            verified_rollouts_passed,
            spot_check_seed: spot_check_seed.into(),
            spot_check_passed,
            receipt_digest: String::new(),
        };
        receipt.validate_fields()?;
        receipt.receipt_digest = receipt.compute_digest();
        Ok(receipt)
    }

    /// Validate receipt fields (strict wallet hygiene, no private paths or secrets, valid SHA-256 hex).
    pub fn validate_fields(&self) -> Result<(), ReceiptValidationError> {
        validate_node_id(&self.node_id)?;
        validate_wallet_address(&self.wallet_address)?;
        validate_nonzero_sha256(&self.model_sha256, "model_sha256")?;
        validate_nonzero_sha256(&self.input_digest, "input_digest")?;
        validate_nonzero_sha256(&self.output_digest, "output_digest")?;
        validate_hex_sha256(&self.spot_check_seed, "spot_check_seed")?;
        Ok(())
    }

    /// Deterministically compute the canonical SHA-256 content digest over all receipt fields.
    pub fn compute_digest(&self) -> String {
        let mut hasher = Sha256::new();
        hasher.update(POUI_RECEIPT_DOMAIN);
        update_len_prefixed(&mut hasher, self.node_id.as_bytes());
        update_len_prefixed(&mut hasher, self.wallet_address.as_bytes());
        update_len_prefixed(&mut hasher, self.work_class.domain_tag());
        update_len_prefixed(&mut hasher, self.model_sha256.as_bytes());
        update_len_prefixed(&mut hasher, self.input_digest.as_bytes());
        update_len_prefixed(&mut hasher, self.output_digest.as_bytes());
        hasher.update(self.verified_tokens.to_be_bytes());
        hasher.update(self.verified_rollouts_passed.to_be_bytes());
        update_len_prefixed(&mut hasher, self.spot_check_seed.as_bytes());
        hasher.update([u8::from(self.spot_check_passed)]);
        hex::encode(hasher.finalize())
    }

    /// Verify field integrity and constant-time equality of `receipt_digest`.
    pub fn verify_digest(&self) -> bool {
        if self.validate_fields().is_err() {
            return false;
        }
        if validate_hex_sha256(&self.receipt_digest, "receipt_digest").is_err() {
            return false;
        }
        let expected = self.compute_digest();
        bool::from(self.receipt_digest.as_bytes().ct_eq(expected.as_bytes()))
    }

    /// Deterministically compute AI Coin reward micro-units (`1 AI = 1_000_000` micro-units).
    ///
    /// Fail-closed: returns `0` if digest verification fails, any field is invalid,
    /// `spot_check_passed` is `false`, or verified work is zero.
    pub fn compute_ai_coin_micro_units(&self) -> u64 {
        if !self.verify_digest() || !self.spot_check_passed {
            return 0;
        }
        let rollouts = u64::from(self.verified_rollouts_passed);
        let raw = match self.work_class {
            WorkClass::OpenInference => {
                if self.verified_tokens == 0 {
                    return 0;
                }
                self.verified_tokens.saturating_mul(2)
            }
            WorkClass::RlvrRolloutVerify => {
                if rollouts == 0 {
                    return 0;
                }
                self.verified_tokens
                    .saturating_add(rollouts.saturating_mul(5_000))
            }
            WorkClass::BlindEval => {
                if self.verified_tokens == 0 && rollouts == 0 {
                    return 0;
                }
                self.verified_tokens
                    .saturating_mul(3)
                    .saturating_add(rollouts.saturating_mul(2_500))
            }
            WorkClass::NullspaceDeltaStep => {
                if self.verified_tokens == 0 && rollouts == 0 {
                    return 0;
                }
                self.verified_tokens
                    .saturating_mul(4)
                    .saturating_add(rollouts.saturating_mul(10_000))
            }
        };
        raw.min(MAX_RECEIPT_REWARD_MICRO_UNITS)
    }
}

fn update_len_prefixed(hasher: &mut Sha256, bytes: &[u8]) {
    hasher.update((bytes.len() as u32).to_be_bytes());
    hasher.update(bytes);
}

fn validate_node_id(node_id: &str) -> Result<(), ReceiptValidationError> {
    if node_id.is_empty()
        || node_id.len() > 128
        || !node_id
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))
    {
        return Err(ReceiptValidationError::InvalidNodeId);
    }
    Ok(())
}

/// Strictly validate a public wallet address while rejecting empty strings, filesystem paths,
/// whitespace/control chars, and accidental secret/private-key material.
pub fn validate_wallet_address(addr: &str) -> Result<(), ReceiptValidationError> {
    if addr.is_empty() || addr.trim() != addr || !(16..=128).contains(&addr.len()) {
        return Err(ReceiptValidationError::InvalidWalletAddress);
    }
    if addr.chars().any(|c| c.is_whitespace() || c.is_control()) {
        return Err(ReceiptValidationError::InvalidWalletAddress);
    }
    // Reject filesystem paths, URLs, and obvious secret/private-key prefixes.
    let lower = addr.to_ascii_lowercase();
    for forbidden in [
        "/", "\\", "..", "~", "://", "sk-", "ghp_", "gho_", "nsec1", "xprv", "private", "secret",
        "bearer",
    ] {
        if lower.contains(forbidden) {
            return Err(ReceiptValidationError::InvalidWalletAddress);
        }
    }

    // Format 1: EVM 0x + 40 hex characters (42 chars total).
    if let Some(hex_part) = addr.strip_prefix("0x") {
        if hex_part.len() == 40 && hex_part.chars().all(|c| c.is_ascii_hexdigit()) {
            return Ok(());
        }
        return Err(ReceiptValidationError::InvalidWalletAddress);
    }

    // Format 2: Bech32 / Lux / Hanzo / AI Chain public address (e.g., hanzo1..., lux1..., ai1..., X-lux1...).
    let valid_chars = addr
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_'));
    let valid_prefix = ["hanzo1", "lux1", "ai1", "x-lux1", "p-lux1", "c-lux1"]
        .iter()
        .any(|p| lower.starts_with(p));
    if valid_chars && valid_prefix && addr.len() >= 20 {
        return Ok(());
    }

    Err(ReceiptValidationError::InvalidWalletAddress)
}

fn validate_hex_sha256(s: &str, field: &'static str) -> Result<(), ReceiptValidationError> {
    if s.len() != 64
        || !s
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    {
        return Err(ReceiptValidationError::InvalidHexDigest(field));
    }
    Ok(())
}

fn validate_nonzero_sha256(s: &str, field: &'static str) -> Result<(), ReceiptValidationError> {
    validate_hex_sha256(s, field)?;
    if s.bytes().all(|b| b == b'0') {
        return Err(ReceiptValidationError::ZeroDigest(field));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sha(byte: u8) -> String {
        hex::encode(Sha256::digest([byte]))
    }

    #[test]
    fn auto_tune_bc250_ps5_apu_16gib_gddr6_selects_zen7_mini_with_nvme_mmap_ple() {
        let probe = HardwareProbe {
            hardware_class: HardwareClass::Bc250Ps5Apu,
            gpu_backend: GpuBackend::Vulkan,
            total_memory_mib: 16 * 1024,
            vram_mib: 0,
            sandbox_memory_cap_mib: None,
            memory_bandwidth_gbps: BC250_GDDR6_BANDWIDTH_GBPS,
            nvme_mmap_supported: true,
            cpu_cores: 12,
            has_battery: false,
        };
        let profile = SiAtHomeNodeProfile::auto_tune(&probe);
        assert_eq!(profile.hardware_class, HardwareClass::Bc250Ps5Apu);
        assert_eq!(profile.gpu_backend, GpuBackend::Vulkan);
        assert_eq!(profile.model_tier, ModelTier::Zen7Mini);
        assert!(profile.nvme_mmap_ple);
        assert!(!profile.ac_power_required);
        assert_eq!(profile.effective_memory_mib, 16 * 1024);
        assert!(profile.transport.outbound_only);
        assert!(!profile.transport.requires_inbound_ports);
        assert_eq!(profile.work_classes, WorkClass::default_open_classes());
    }

    #[test]
    fn auto_tune_xbox_series_x_uwp_5gib_cap_selects_zen7_nano() {
        let probe = HardwareProbe {
            hardware_class: HardwareClass::XboxSeriesXDevMode,
            gpu_backend: GpuBackend::WgpuDx12,
            total_memory_mib: 16 * 1024,
            vram_mib: 0,
            sandbox_memory_cap_mib: Some(XBOX_UWP_MEMORY_CAP_MIB),
            memory_bandwidth_gbps: 560,
            nvme_mmap_supported: true,
            cpu_cores: 8,
            has_battery: false,
        };
        let profile = SiAtHomeNodeProfile::auto_tune(&probe);
        assert_eq!(profile.gpu_backend, GpuBackend::WgpuDx12);
        assert_eq!(profile.model_tier, ModelTier::Zen7Nano);
        assert_eq!(profile.sandbox_mode, MemorySandboxMode::XboxUwp5GiB);
        assert_eq!(profile.effective_memory_mib, XBOX_UWP_MEMORY_CAP_MIB);
        assert!(profile.nvme_mmap_ple);
        assert!(profile.transport.outbound_only);
        assert!(!profile.transport.requires_inbound_ports);
    }

    #[test]
    fn auto_tune_xbox_series_x_gdk_13_5gib_cap_selects_zen7_mini() {
        let probe = HardwareProbe {
            hardware_class: HardwareClass::XboxSeriesXDevMode,
            gpu_backend: GpuBackend::WgpuDx12,
            total_memory_mib: 16 * 1024,
            vram_mib: 0,
            sandbox_memory_cap_mib: Some(XBOX_GDK_MEMORY_CAP_MIB),
            memory_bandwidth_gbps: 560,
            nvme_mmap_supported: true,
            cpu_cores: 8,
            has_battery: false,
        };
        let profile = SiAtHomeNodeProfile::auto_tune(&probe);
        assert_eq!(profile.gpu_backend, GpuBackend::WgpuDx12);
        assert_eq!(profile.model_tier, ModelTier::Zen7Mini);
        assert_eq!(profile.sandbox_mode, MemorySandboxMode::XboxGdk13_5GiB);
        assert_eq!(profile.effective_memory_mib, XBOX_GDK_MEMORY_CAP_MIB);
        assert!(profile.nvme_mmap_ple);
    }

    #[test]
    fn auto_tune_xbox_series_s_8gib_selects_zen7_nano() {
        let probe = HardwareProbe {
            hardware_class: HardwareClass::XboxSeriesSDevMode,
            gpu_backend: GpuBackend::WgpuDx12,
            total_memory_mib: 8 * 1024,
            vram_mib: 0,
            sandbox_memory_cap_mib: None,
            memory_bandwidth_gbps: 224,
            nvme_mmap_supported: true,
            cpu_cores: 8,
            has_battery: false,
        };
        let profile = SiAtHomeNodeProfile::auto_tune(&probe);
        assert_eq!(profile.gpu_backend, GpuBackend::WgpuDx12);
        assert_eq!(profile.model_tier, ModelTier::Zen7Nano);
        assert_eq!(profile.effective_memory_mib, 8 * 1024);
        assert!(profile.nvme_mmap_ple);
        assert!(!profile.ac_power_required);
    }

    #[test]
    fn auto_tune_rog_xbox_ally_x_24gib_selects_zen7_mini_and_requires_ac_power() {
        let probe = HardwareProbe {
            hardware_class: HardwareClass::RogXboxAllyX,
            gpu_backend: GpuBackend::Vulkan,
            total_memory_mib: 24 * 1024,
            vram_mib: 0,
            sandbox_memory_cap_mib: None,
            memory_bandwidth_gbps: 120,
            nvme_mmap_supported: true,
            cpu_cores: 16,
            has_battery: true,
        };
        let profile = SiAtHomeNodeProfile::auto_tune(&probe);
        assert_eq!(profile.hardware_class, HardwareClass::RogXboxAllyX);
        assert_eq!(profile.gpu_backend, GpuBackend::Vulkan);
        assert_eq!(profile.model_tier, ModelTier::Zen7Mini);
        assert!(profile.ac_power_required);
        assert_eq!(profile.max_temp_c, 75);
        assert!(profile.transport.outbound_only);
    }

    #[test]
    fn auto_tune_gaming_pc_discrete_tiers_24gib_to_zen7_35b_and_48gib_to_zen8() {
        let pc_24g = HardwareProbe {
            hardware_class: HardwareClass::GamingPcDiscrete,
            gpu_backend: GpuBackend::Cuda,
            total_memory_mib: 64 * 1024,
            vram_mib: 24 * 1024,
            sandbox_memory_cap_mib: None,
            memory_bandwidth_gbps: 1008,
            nvme_mmap_supported: true,
            cpu_cores: 16,
            has_battery: false,
        };
        let p24 = SiAtHomeNodeProfile::auto_tune(&pc_24g);
        assert_eq!(p24.gpu_backend, GpuBackend::Cuda);
        assert_eq!(p24.model_tier, ModelTier::Zen7_35bA3b);
        assert!(!p24.ac_power_required);

        let pc_48g = HardwareProbe {
            vram_mib: 48 * 1024,
            ..pc_24g
        };
        let p48 = SiAtHomeNodeProfile::auto_tune(&pc_48g);
        assert_eq!(p48.model_tier, ModelTier::Zen8);
    }

    #[test]
    fn auto_tune_apple_silicon_unified_24gib_and_64gib_tiers() {
        let m4_pro_24 = HardwareProbe {
            hardware_class: HardwareClass::AppleSiliconUnified,
            gpu_backend: GpuBackend::Metal,
            total_memory_mib: 24 * 1024,
            vram_mib: 0,
            sandbox_memory_cap_mib: None,
            memory_bandwidth_gbps: 273,
            nvme_mmap_supported: true,
            cpu_cores: 12,
            has_battery: true,
        };
        let p24 = SiAtHomeNodeProfile::auto_tune(&m4_pro_24);
        assert_eq!(p24.gpu_backend, GpuBackend::Metal);
        assert_eq!(p24.model_tier, ModelTier::Zen7_35bA3b);
        assert!(p24.ac_power_required);

        let m4_max_64 = HardwareProbe {
            total_memory_mib: 64 * 1024,
            has_battery: false,
            ..m4_pro_24
        };
        let p64 = SiAtHomeNodeProfile::auto_tune(&m4_max_64);
        assert_eq!(p64.model_tier, ModelTier::Zen8);
        assert!(!p64.ac_power_required);
    }

    #[test]
    fn auto_tune_generic_linux_and_zero_env_determinism() {
        let probe = HardwareProbe {
            hardware_class: HardwareClass::GenericLinux,
            gpu_backend: GpuBackend::Cpu,
            total_memory_mib: 16 * 1024,
            vram_mib: 0,
            sandbox_memory_cap_mib: None,
            memory_bandwidth_gbps: 64,
            nvme_mmap_supported: false,
            cpu_cores: 8,
            has_battery: false,
        };
        let a = SiAtHomeNodeProfile::auto_tune(&probe);
        let b = SiAtHomeNodeProfile::auto_tune(&probe);
        assert_eq!(a, b);
        assert_eq!(a.gpu_backend, GpuBackend::Cpu);
        assert_eq!(a.model_tier, ModelTier::Zen7Mini);
        assert!(a.transport.outbound_only);
        assert!(!a.transport.requires_inbound_ports);
        assert_eq!(a.work_classes.len(), 4);
    }

    #[test]
    fn idle_gpu_guard_sub_second_game_preemption_and_cooldown_lifecycle() {
        let mut guard = IdleGpuGuard::new(false, 83, 15_000);
        assert_eq!(guard.state(), IdleGpuState::IdleMining);
        assert!(guard.can_mine());

        // Game launches at t = 1000 ms -> immediately start evicting.
        let a1 = guard.step(GuardTelemetry {
            now_ms: 1_000,
            game_active: true,
            eviction_complete: false,
            on_ac_power: true,
            gpu_temp_c: 62,
        });
        assert_eq!(a1, GuardAction::EvictImmediately);
        assert_eq!(guard.state(), IdleGpuState::EvictingForGame);
        assert!(!guard.can_mine());

        // GPU context/weights evicted 320 ms later (< 1000 ms SLA).
        let a2 = guard.step(GuardTelemetry {
            now_ms: 1_320,
            game_active: true,
            eviction_complete: true,
            on_ac_power: true,
            gpu_temp_c: 64,
        });
        assert_eq!(a2, GuardAction::HoldPaused);
        assert_eq!(guard.state(), IdleGpuState::PausedForGame);
        assert_eq!(guard.last_preemption_ms(), Some(320));
        assert!(guard.preemption_within_sla());

        // Game exits at t = 20_000 ms -> enters Cooldown.
        let a3 = guard.step(GuardTelemetry {
            now_ms: 20_000,
            game_active: false,
            eviction_complete: true,
            on_ac_power: true,
            gpu_temp_c: 68,
        });
        assert_eq!(a3, GuardAction::WaitCooldown);
        assert_eq!(guard.state(), IdleGpuState::Cooldown);

        // Still cooling down at t = 34_999 ms.
        let a4 = guard.step(GuardTelemetry {
            now_ms: 34_999,
            game_active: false,
            eviction_complete: true,
            on_ac_power: true,
            gpu_temp_c: 58,
        });
        assert_eq!(a4, GuardAction::WaitCooldown);
        assert_eq!(guard.state(), IdleGpuState::Cooldown);

        // Cooldown elapses at t = 35_000 ms -> resumes IdleMining.
        let a5 = guard.step(GuardTelemetry {
            now_ms: 35_000,
            game_active: false,
            eviction_complete: true,
            on_ac_power: true,
            gpu_temp_c: 55,
        });
        assert_eq!(a5, GuardAction::AllowMining);
        assert_eq!(guard.state(), IdleGpuState::IdleMining);
        assert!(guard.can_mine());
    }

    #[test]
    fn idle_gpu_guard_detects_sla_breach_when_eviction_exceeds_one_second() {
        let mut guard = IdleGpuGuard::new(false, 83, 10_000);
        guard.step(GuardTelemetry {
            now_ms: 5_000,
            game_active: true,
            eviction_complete: false,
            on_ac_power: true,
            gpu_temp_c: 60,
        });
        guard.step(GuardTelemetry {
            now_ms: 6_250,
            game_active: true,
            eviction_complete: true,
            on_ac_power: true,
            gpu_temp_c: 61,
        });
        assert_eq!(guard.last_preemption_ms(), Some(1_250));
        assert!(!guard.preemption_within_sla());
    }

    #[test]
    fn idle_gpu_guard_rog_ally_x_ac_power_and_thermal_gating() {
        let probe = HardwareProbe {
            hardware_class: HardwareClass::RogXboxAllyX,
            gpu_backend: GpuBackend::Vulkan,
            total_memory_mib: 24 * 1024,
            vram_mib: 0,
            sandbox_memory_cap_mib: None,
            memory_bandwidth_gbps: 120,
            nvme_mmap_supported: true,
            cpu_cores: 16,
            has_battery: true,
        };
        let profile = SiAtHomeNodeProfile::auto_tune(&probe);
        let mut guard = profile.idle_gpu_guard();

        // Unplugged -> pauses immediately for battery preservation.
        let act = guard.step(GuardTelemetry {
            now_ms: 1_000,
            game_active: false,
            eviction_complete: true,
            on_ac_power: false,
            gpu_temp_c: 55,
        });
        assert_eq!(act, GuardAction::PauseBattery);
        assert_eq!(guard.state(), IdleGpuState::PausedForBattery);
        assert!(!guard.can_mine());

        // Plugged back in at safe temp -> resumes mining.
        let act2 = guard.step(GuardTelemetry {
            now_ms: 2_000,
            game_active: false,
            eviction_complete: true,
            on_ac_power: true,
            gpu_temp_c: 58,
        });
        assert_eq!(act2, GuardAction::AllowMining);
        assert!(guard.can_mine());

        // Hits thermal ceiling (75°C) -> throttles.
        let act3 = guard.step(GuardTelemetry {
            now_ms: 3_000,
            game_active: false,
            eviction_complete: true,
            on_ac_power: true,
            gpu_temp_c: 75,
        });
        assert_eq!(act3, GuardAction::ThrottleThermal);
        assert_eq!(guard.state(), IdleGpuState::ThermalThrottled);

        // Hysteresis keeps it throttled at 72°C (needs <= 70°C).
        let act4 = guard.step(GuardTelemetry {
            now_ms: 4_000,
            game_active: false,
            eviction_complete: true,
            on_ac_power: true,
            gpu_temp_c: 72,
        });
        assert_eq!(act4, GuardAction::ThrottleThermal);
        assert_eq!(guard.state(), IdleGpuState::ThermalThrottled);

        // Cooled to 70°C -> resumes mining.
        let act5 = guard.step(GuardTelemetry {
            now_ms: 5_000,
            game_active: false,
            eviction_complete: true,
            on_ac_power: true,
            gpu_temp_c: 70,
        });
        assert_eq!(act5, GuardAction::AllowMining);
        assert_eq!(guard.state(), IdleGpuState::IdleMining);
    }

    #[test]
    fn poui_receipt_valid_sealed_digest_and_deterministic_payouts() {
        let evm_wallet = "0x71C7656EC7ab88b098defB751B7401B5f6d8976F";
        let bech32_wallet = "hanzo1qxy2kgdygjrsqtzq2n0yrf2493p83kkfjhx0wlh";

        let r_inf = PouiWorkReceipt::new_sealed(
            "bc250-livingroom-01",
            evm_wallet,
            WorkClass::OpenInference,
            sha(1),
            sha(2),
            sha(3),
            10_000,
            0,
            sha(4),
            true,
        )
        .unwrap();
        assert!(r_inf.verify_digest());
        assert_eq!(r_inf.compute_ai_coin_micro_units(), 20_000);

        let r_rlvr = PouiWorkReceipt::new_sealed(
            "allyx-handheld-02",
            bech32_wallet,
            WorkClass::RlvrRolloutVerify,
            sha(5),
            sha(6),
            sha(7),
            2_000,
            4,
            sha(8),
            true,
        )
        .unwrap();
        assert!(r_rlvr.verify_digest());
        assert_eq!(r_rlvr.compute_ai_coin_micro_units(), 22_000);

        let r_eval = PouiWorkReceipt::new_sealed(
            "xbox-xsx-gdk-01",
            bech32_wallet,
            WorkClass::BlindEval,
            sha(9),
            sha(10),
            sha(11),
            1_000,
            2,
            sha(12),
            true,
        )
        .unwrap();
        assert!(r_eval.verify_digest());
        assert_eq!(r_eval.compute_ai_coin_micro_units(), 8_000);

        let r_null = PouiWorkReceipt::new_sealed(
            "pc-4090-01",
            evm_wallet,
            WorkClass::NullspaceDeltaStep,
            sha(13),
            sha(14),
            sha(15),
            500,
            3,
            sha(16),
            true,
        )
        .unwrap();
        assert!(r_null.verify_digest());
        assert_eq!(r_null.compute_ai_coin_micro_units(), 32_000);
    }

    #[test]
    fn poui_receipt_rejects_tampering_failed_spot_check_and_zero_work_fail_closed() {
        let mut receipt = PouiWorkReceipt::new_sealed(
            "bc250-01",
            "0x71C7656EC7ab88b098defB751B7401B5f6d8976F",
            WorkClass::OpenInference,
            sha(21),
            sha(22),
            sha(23),
            5_000,
            0,
            sha(24),
            true,
        )
        .unwrap();
        assert_eq!(receipt.compute_ai_coin_micro_units(), 10_000);

        // Tampering verified_tokens invalidates digest and zeroes payout.
        receipt.verified_tokens = 9_999_999;
        assert!(!receipt.verify_digest());
        assert_eq!(receipt.compute_ai_coin_micro_units(), 0);

        // Failed spot check must pay 0 even with a valid sealed digest.
        let failed_spot = PouiWorkReceipt::new_sealed(
            "bc250-01",
            "0x71C7656EC7ab88b098defB751B7401B5f6d8976F",
            WorkClass::OpenInference,
            sha(21),
            sha(22),
            sha(23),
            5_000,
            0,
            sha(24),
            false,
        )
        .unwrap();
        assert!(failed_spot.verify_digest());
        assert_eq!(failed_spot.compute_ai_coin_micro_units(), 0);

        // Zero-work receipt must pay 0.
        let zero_work = PouiWorkReceipt::new_sealed(
            "bc250-01",
            "0x71C7656EC7ab88b098defB751B7401B5f6d8976F",
            WorkClass::OpenInference,
            sha(21),
            sha(22),
            sha(23),
            0,
            0,
            sha(24),
            true,
        )
        .unwrap();
        assert!(zero_work.verify_digest());
        assert_eq!(zero_work.compute_ai_coin_micro_units(), 0);
    }

    #[test]
    fn poui_receipt_rejects_empty_private_path_or_secret_wallet_addresses() {
        for bad_wallet in [
            "",
            "   ",
            "/Users/alice/.hanzo/wallet.key",
            "C:\\Users\\alice\\keys\\wallet",
            "../secrets/wallet",
            "sk-live-1234567890abcdef1234567890",
            "ghp_1234567890abcdef1234567890abcdef",
            "nsec1qqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqq",
            "0x1234", // truncated EVM address
        ] {
            let err = PouiWorkReceipt::new_sealed(
                "node-1",
                bad_wallet,
                WorkClass::OpenInference,
                sha(31),
                sha(32),
                sha(33),
                100,
                0,
                sha(34),
                true,
            )
            .unwrap_err();
            assert_eq!(
                err,
                ReceiptValidationError::InvalidWalletAddress,
                "wallet {bad_wallet:?} should be rejected"
            );
        }
    }
}
