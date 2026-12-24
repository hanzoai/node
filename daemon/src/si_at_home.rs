// Copyright (C) 2026, Hanzo AI, Inc. All rights reserved.
// SPDX-License-Identifier: BSD-3-Clause-Eco

//! SI @ Home Mainnet Node & Proof-of-Useful-Intelligence (PoUI) Console/Handheld Module.
//!
//! Pure-Rust, zero-env-var hardware auto-tuning, `<1s` game-preemptive [`IdleGpuGuard`]
//! scheduling, outbound-only Mainnet relay selection (no inbound ports required for home NAT
//! or console sandboxes), and content-addressed SHA-256 [`PouiWorkReceipt`] verification
//! with fail-closed deterministic AI Coin micro-unit accounting.

#![deny(warnings)]

use ring::digest as ring_digest;
use serde::{Deserialize, Serialize};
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
        let hex_bytes = self.compute_digest_hex_bytes();
        String::from_utf8(hex_bytes.to_vec()).expect("ASCII hex digest is valid UTF-8")
    }

    #[inline]
    fn write_receipt_payload(&self, dst: &mut [u8]) -> usize {
        let mut pos = 0usize;
        dst[pos..pos + POUI_RECEIPT_DOMAIN.len()].copy_from_slice(POUI_RECEIPT_DOMAIN);
        pos += POUI_RECEIPT_DOMAIN.len();
        write_len_prefixed(dst, &mut pos, self.node_id.as_bytes());
        write_len_prefixed(dst, &mut pos, self.wallet_address.as_bytes());
        write_len_prefixed(dst, &mut pos, self.work_class.domain_tag());
        write_len_prefixed(dst, &mut pos, self.model_sha256.as_bytes());
        write_len_prefixed(dst, &mut pos, self.input_digest.as_bytes());
        write_len_prefixed(dst, &mut pos, self.output_digest.as_bytes());
        dst[pos..pos + 8].copy_from_slice(&self.verified_tokens.to_be_bytes());
        pos += 8;
        dst[pos..pos + 4].copy_from_slice(&self.verified_rollouts_passed.to_be_bytes());
        pos += 4;
        write_len_prefixed(dst, &mut pos, self.spot_check_seed.as_bytes());
        dst[pos] = u8::from(self.spot_check_passed);
        pos + 1
    }

    /// Compute the 64-byte lowercase ASCII hex SHA-256 receipt digest entirely on the stack
    /// (heap fallback only when the serialized payload exceeds 512 bytes).
    #[inline]
    fn compute_digest_hex_bytes(&self) -> [u8; 64] {
        let domain_tag = self.work_class.domain_tag();
        let total_len = POUI_RECEIPT_DOMAIN.len()
            + (7 * 4)
            + 8
            + 4
            + 1
            + self.node_id.len()
            + self.wallet_address.len()
            + domain_tag.len()
            + self.model_sha256.len()
            + self.input_digest.len()
            + self.output_digest.len()
            + self.spot_check_seed.len();

        let digest = if total_len <= 512 {
            let mut stack_buf = [0u8; 512];
            let written = self.write_receipt_payload(&mut stack_buf[..total_len]);
            ring_digest::digest(&ring_digest::SHA256, &stack_buf[..written])
        } else {
            let mut heap_buf = vec![0u8; total_len];
            let written = self.write_receipt_payload(&mut heap_buf);
            ring_digest::digest(&ring_digest::SHA256, &heap_buf[..written])
        };

        encode_hex_32(digest.as_ref())
    }

    /// Verify field integrity and constant-time equality of `receipt_digest`.
    pub fn verify_digest(&self) -> bool {
        if self.validate_fields().is_err() {
            return false;
        }
        if validate_hex_sha256(&self.receipt_digest, "receipt_digest").is_err() {
            return false;
        }
        let expected = self.compute_digest_hex_bytes();
        bool::from(self.receipt_digest.as_bytes().ct_eq(&expected))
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

const HEX_LOWER: &[u8; 16] = b"0123456789abcdef";

const NODE_ID_LUT: [u8; 256] = {
    let mut lut = [0u8; 256];
    let mut i = 0usize;
    while i < 256 {
        let b = i as u8;
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.') {
            lut[i] = 1;
        }
        i += 1;
    }
    lut
};

const HEX_LOWER_LUT: [u8; 256] = {
    let mut lut = [0u8; 256];
    let mut i = 0usize;
    while i < 256 {
        let b = i as u8;
        if matches!(b, b'0'..=b'9' | b'a'..=b'f') {
            lut[i] = 1;
        }
        i += 1;
    }
    lut
};

const HEX_ANY_LUT: [u8; 256] = {
    let mut lut = [0u8; 256];
    let mut i = 0usize;
    while i < 256 {
        let b = i as u8;
        if b.is_ascii_hexdigit() {
            lut[i] = 1;
        }
        i += 1;
    }
    lut
};

const BECH32_CHAR_LUT: [u8; 256] = {
    let mut lut = [0u8; 256];
    let mut i = 0usize;
    while i < 256 {
        let b = i as u8;
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_') {
            lut[i] = 1;
        }
        i += 1;
    }
    lut
};

#[inline]
fn write_len_prefixed(dst: &mut [u8], pos: &mut usize, bytes: &[u8]) {
    dst[*pos..*pos + 4].copy_from_slice(&(bytes.len() as u32).to_be_bytes());
    *pos += 4;
    dst[*pos..*pos + bytes.len()].copy_from_slice(bytes);
    *pos += bytes.len();
}

#[inline]
fn encode_hex_32(raw: &[u8]) -> [u8; 64] {
    let mut out = [0u8; 64];
    let mut i = 0;
    while i < 32 {
        let b = raw[i];
        out[i * 2] = HEX_LOWER[(b >> 4) as usize];
        out[i * 2 + 1] = HEX_LOWER[(b & 0x0f) as usize];
        i += 1;
    }
    out
}

#[inline]
fn validate_node_id(node_id: &str) -> Result<(), ReceiptValidationError> {
    let bytes = node_id.as_bytes();
    if bytes.is_empty() || bytes.len() > 128 {
        return Err(ReceiptValidationError::InvalidNodeId);
    }
    let mut ok = 1u8;
    for &b in bytes {
        ok &= NODE_ID_LUT[b as usize];
    }
    if ok == 0 {
        return Err(ReceiptValidationError::InvalidNodeId);
    }
    Ok(())
}

/// Strictly validate a public wallet address while rejecting empty strings, filesystem paths,
/// whitespace/control chars, and accidental secret/private-key material.
pub fn validate_wallet_address(addr: &str) -> Result<(), ReceiptValidationError> {
    let bytes = addr.as_bytes();
    let len = bytes.len();

    // Fast path — Format 1: EVM `0x` + 40 ASCII hex characters (42 bytes total).
    // Valid `0x[0-9a-fA-F]{40}` cannot contain whitespace, control chars, filesystem paths,
    // or any forbidden secret/private-key token (`sk-`, `ghp_`, `nsec1`, `xprv`, etc.).
    if len == 42 && bytes[0] == b'0' && bytes[1] == b'x' {
        let mut ok = 1u8;
        for &b in &bytes[2..] {
            ok &= HEX_ANY_LUT[b as usize];
        }
        return if ok != 0 {
            Ok(())
        } else {
            Err(ReceiptValidationError::InvalidWalletAddress)
        };
    }

    // Format 2: Bech32 / Lux / Hanzo / AI Chain public address (20..=128 ASCII chars `[A-Za-z0-9_-]`).
    if !(20..=128).contains(&len) {
        return Err(ReceiptValidationError::InvalidWalletAddress);
    }

    // Single-pass charset check + ASCII lowercase into stack buffer (zero heap allocations).
    // Strict `[A-Za-z0-9_-]` automatically rejects whitespace, control chars, `/`, `\`, `..`,
    // `~`, and `://`.
    let mut lower = [0u8; 128];
    let mut ok = 1u8;
    for i in 0..len {
        let b = bytes[i];
        ok &= BECH32_CHAR_LUT[b as usize];
        lower[i] = b.to_ascii_lowercase();
    }
    if ok == 0 {
        return Err(ReceiptValidationError::InvalidWalletAddress);
    }
    let lower = &lower[..len];

    let valid_prefix = lower.starts_with(b"hanzo1")
        || lower.starts_with(b"lux1")
        || lower.starts_with(b"ai1")
        || lower.starts_with(b"x-lux1")
        || lower.starts_with(b"p-lux1")
        || lower.starts_with(b"c-lux1");
    if !valid_prefix {
        return Err(ReceiptValidationError::InvalidWalletAddress);
    }

    // Reject forbidden secret/private-key substrings representable in `[a-z0-9_-]`.
    for i in 0..len {
        let tail = &lower[i..];
        let forbidden = match tail[0] {
            b's' => tail.starts_with(b"sk-") || tail.starts_with(b"secret"),
            b'g' => tail.starts_with(b"ghp_") || tail.starts_with(b"gho_"),
            b'n' => tail.starts_with(b"nsec1"),
            b'x' => tail.starts_with(b"xprv"),
            b'p' => tail.starts_with(b"private"),
            b'b' => tail.starts_with(b"bearer"),
            _ => false,
        };
        if forbidden {
            return Err(ReceiptValidationError::InvalidWalletAddress);
        }
    }

    Ok(())
}

#[inline]
fn validate_hex_sha256(s: &str, field: &'static str) -> Result<(), ReceiptValidationError> {
    let bytes = s.as_bytes();
    if bytes.len() != 64 {
        return Err(ReceiptValidationError::InvalidHexDigest(field));
    }
    let mut ok = 1u8;
    for &b in bytes {
        ok &= HEX_LOWER_LUT[b as usize];
    }
    if ok == 0 {
        return Err(ReceiptValidationError::InvalidHexDigest(field));
    }
    Ok(())
}

#[inline]
fn validate_nonzero_sha256(s: &str, field: &'static str) -> Result<(), ReceiptValidationError> {
    let bytes = s.as_bytes();
    if bytes.len() != 64 {
        return Err(ReceiptValidationError::InvalidHexDigest(field));
    }
    let mut ok = 1u8;
    let mut any_nonzero = 0u8;
    for &b in bytes {
        ok &= HEX_LOWER_LUT[b as usize];
        any_nonzero |= b ^ b'0';
    }
    if ok == 0 {
        return Err(ReceiptValidationError::InvalidHexDigest(field));
    }
    if any_nonzero == 0 {
        return Err(ReceiptValidationError::ZeroDigest(field));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use sha2::{Digest, Sha256};

    fn sha(byte: u8) -> String {
        hex::encode(Sha256::digest([byte]))
    }

    fn reference_compute_digest_sha2(r: &PouiWorkReceipt) -> String {
        let mut h = Sha256::new();
        h.update(POUI_RECEIPT_DOMAIN);
        for slice in [
            r.node_id.as_bytes(),
            r.wallet_address.as_bytes(),
            r.work_class.domain_tag(),
            r.model_sha256.as_bytes(),
            r.input_digest.as_bytes(),
            r.output_digest.as_bytes(),
        ] {
            h.update((slice.len() as u32).to_be_bytes());
            h.update(slice);
        }
        h.update(r.verified_tokens.to_be_bytes());
        h.update(r.verified_rollouts_passed.to_be_bytes());
        h.update((r.spot_check_seed.len() as u32).to_be_bytes());
        h.update(r.spot_check_seed.as_bytes());
        h.update([u8::from(r.spot_check_passed)]);
        hex::encode(h.finalize())
    }

    #[test]
    fn poui_digest_ring_matches_sha2_reference_for_stack_and_heap_paths() {
        // Stack path (<= 512 bytes)
        let small = PouiWorkReceipt::new_sealed(
            "bc250-livingroom-01",
            "0x71C7656EC7ab88b098defB751B7401B5f6d8976F",
            WorkClass::NullspaceDeltaStep,
            sha(1),
            sha(2),
            sha(3),
            10_000,
            4,
            sha(4),
            true,
        )
        .unwrap();
        assert_eq!(small.compute_digest(), reference_compute_digest_sha2(&small));
        assert_eq!(
            small.receipt_digest,
            "63d2ebba113af90910954d3a57756d8e082c5530fc0213e10aa5e55307c7020f"
        );
        assert!(small.verify_digest());

        // Heap fallback path (> 512 bytes: max-length 128B node_id + 128B Bech32 wallet)
        let long_node = "n".repeat(128);
        let long_wallet = format!("hanzo1{}", "q".repeat(122));
        let large = PouiWorkReceipt::new_sealed(
            long_node,
            long_wallet,
            WorkClass::NullspaceDeltaStep,
            sha(5),
            sha(6),
            sha(7),
            u64::MAX,
            u32::MAX,
            sha(8),
            false,
        )
        .unwrap();
        assert_eq!(large.compute_digest(), reference_compute_digest_sha2(&large));
        assert!(large.verify_digest());

        // Verify wallet edge cases: embedded secret words inside Bech32 prefix, uppercase 0X, etc.
        assert!(validate_wallet_address("hanzo1qqqqqqqqqqqqqqsecretqqqqq").is_err());
        assert!(validate_wallet_address("hanzo1qqqqqqqqqqqqqqPRIVATEqqqq").is_err());
        assert!(validate_wallet_address("hanzo1qqqqqqqqqqqqqqxprvqqqqqqq").is_err());
        assert!(validate_wallet_address("hanzo1qqqqqqqqqqqqqqbearerqqqqq").is_err());
        assert!(validate_wallet_address("0X71C7656EC7ab88b098defB751B7401B5f6d8976F").is_err());
        assert!(validate_wallet_address("X-lux1qxy2kgdygjrsqtzq2n0yrf2493p83kkfjhx0wlh").is_ok());

        // Verify nonzero vs invalid hex error precedence.
        assert_eq!(
            validate_nonzero_sha256(&"0".repeat(64), "model_sha256"),
            Err(ReceiptValidationError::ZeroDigest("model_sha256"))
        );
        let mut bad_hex = "0".repeat(63);
        bad_hex.push('Z');
        assert_eq!(
            validate_nonzero_sha256(&bad_hex, "model_sha256"),
            Err(ReceiptValidationError::InvalidHexDigest("model_sha256"))
        );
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

    #[test]
    #[ignore]
    fn perf_bench_poui_receipt_digest() {
        use std::hint::black_box;
        use std::time::Instant;

        const ITERS: usize = 100_000;
        let receipt = PouiWorkReceipt::new_sealed(
            "bc250-livingroom-01",
            "0x71C7656EC7ab88b098defB751B7401B5f6d8976F",
            WorkClass::NullspaceDeltaStep,
            sha(1),
            sha(2),
            sha(3),
            10_000,
            4,
            sha(4),
            true,
        )
        .unwrap();
        let bech32_wallet = "hanzo1qxy2kgdygjrsqtzq2n0yrf2493p83kkfjhx0wlh";

        // Warmup
        let expected_digest = receipt.compute_digest();
        assert_eq!(expected_digest, receipt.receipt_digest);
        assert!(receipt.verify_digest());

        let t0 = Instant::now();
        for _ in 0..ITERS {
            let d = black_box(&receipt).compute_digest();
            black_box(d);
        }
        let dt_compute = t0.elapsed();
        let ns_compute = dt_compute.as_nanos() as f64 / ITERS as f64;
        let ops_compute = 1e9 / ns_compute;

        let t1 = Instant::now();
        for _ in 0..ITERS {
            let ok = black_box(&receipt).verify_digest();
            black_box(ok);
        }
        let dt_verify = t1.elapsed();
        let ns_verify = dt_verify.as_nanos() as f64 / ITERS as f64;
        let ops_verify = 1e9 / ns_verify;

        let t2 = Instant::now();
        for _ in 0..ITERS {
            let r = black_box(&receipt).validate_fields();
            let _ = black_box(r);
        }
        let dt_validate = t2.elapsed();
        let ns_validate = dt_validate.as_nanos() as f64 / ITERS as f64;
        let ops_validate = 1e9 / ns_validate;

        let t3 = Instant::now();
        for _ in 0..ITERS {
            let r1 = validate_wallet_address(black_box(&receipt.wallet_address));
            let r2 = validate_wallet_address(black_box(bech32_wallet));
            let _ = black_box((r1, r2));
        }
        let dt_wallet = t3.elapsed();
        let ns_wallet = dt_wallet.as_nanos() as f64 / (ITERS * 2) as f64;
        let ops_wallet = 1e9 / ns_wallet;

        println!(
            "BENCH si_at_home::compute_digest iters={ITERS}: {ns_compute:.1} ns/op ({ops_compute:.0} ops/s) digest={expected_digest}"
        );
        println!(
            "BENCH si_at_home::verify_digest  iters={ITERS}: {ns_verify:.1} ns/op ({ops_verify:.0} ops/s)"
        );
        println!(
            "BENCH si_at_home::validate_fields iters={ITERS}: {ns_validate:.1} ns/op ({ops_validate:.0} ops/s)"
        );
        println!(
            "BENCH si_at_home::validate_wallet iters={}: {ns_wallet:.1} ns/op ({ops_wallet:.0} ops/s)",
            ITERS * 2
        );
    }
}
