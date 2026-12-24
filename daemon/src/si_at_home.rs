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

// ---------------------------------------------------------------------------
// Autonomous Research & AI Coin Mining Scheduling (Config-File-First, Zero Env)
// ---------------------------------------------------------------------------

/// Micro-units per whole AI / SI token (`1 token = 1_000_000` micro-units).
pub const MICRO_UNITS_PER_TOKEN: u64 = 1_000_000;

/// Minimum permitted GPU VRAM ceiling percentage (`20%`).
pub const MIN_GPU_VRAM_PCT: u8 = 20;

/// Maximum permitted GPU VRAM ceiling percentage (`95%`).
pub const MAX_GPU_VRAM_PCT: u8 = 95;

/// Maximum configured schedule windows.
pub const MAX_SCHEDULE_WINDOWS: usize = 32;

/// Maximum graceful winddown duration in minutes.
pub const MAX_WINDDOWN_MINS: u16 = 180;

/// Maximum idle trigger threshold in minutes (24 hours).
pub const MAX_IDLE_TRIGGER_MINS: u32 = 1_440;

/// Maximum disk quota for opt-in OSS storage contribution in GiB (`16 TiB`).
pub const MAX_STORAGE_GB: u32 = 16_384;

/// Maximum number of configured OSS project allowlist entries.
pub const MAX_OSS_PROJECTS: usize = 64;

/// Minimum local differential privacy epsilon (`0.1`).
pub const MIN_DP_EPSILON: f32 = 0.1;

/// Maximum local differential privacy epsilon (`16.0`).
pub const MAX_DP_EPSILON: f32 = 16.0;

/// Maximum capped Free Plan quota multiplier from opt-in contributions (`4.0x`).
pub const MAX_FREE_TIER_MULTIPLIER: f32 = 4.0;

/// Default schedule configuration filename inside the daemon data directory.
pub const SCHEDULE_CONFIG_FILENAME: &str = "si-at-home-schedule.json";

/// Default runtime & PoUI accounting state filename inside the daemon data directory.
pub const SCHEDULE_STATE_FILENAME: &str = "si-at-home-state.json";

/// Default staking pool for auto-staked mined `AI` -> compound `SI`.
pub const DEFAULT_STAKING_POOL: &str = "si-at-home-mainnet";

/// Default market-rate oracle configuration filename inside the daemon data directory.
pub const MARKET_RATES_FILENAME: &str = "si-at-home-market-rates.json";

/// Hours per 30-day billing month used to convert monthly storage rates to hourly accrual.
pub const HOURS_PER_MONTH: f64 = 720.0;

const MINUTES_PER_DAY: u16 = 1_440;

/// Day of week used for deterministic schedule evaluation (`Mon = 0 .. Sun = 6`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Weekday {
    Mon = 0,
    Tue = 1,
    Wed = 2,
    Thu = 3,
    Fri = 4,
    Sat = 5,
    Sun = 6,
}

impl Weekday {
    pub const ALL: [Weekday; 7] = [
        Weekday::Mon,
        Weekday::Tue,
        Weekday::Wed,
        Weekday::Thu,
        Weekday::Fri,
        Weekday::Sat,
        Weekday::Sun,
    ];

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Mon => "mon",
            Self::Tue => "tue",
            Self::Wed => "wed",
            Self::Thu => "thu",
            Self::Fri => "fri",
            Self::Sat => "sat",
            Self::Sun => "sun",
        }
    }

    pub fn index(self) -> u8 {
        self as u8
    }

    pub fn from_index(idx: u8) -> Self {
        Self::ALL[(idx % 7) as usize]
    }

    pub fn prev(self) -> Self {
        Self::from_index((self.index() + 6) % 7)
    }

    pub fn next(self) -> Self {
        Self::from_index((self.index() + 1) % 7)
    }

    pub fn parse_name(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "mon" | "monday" => Some(Self::Mon),
            "tue" | "tuesday" => Some(Self::Tue),
            "wed" | "wednesday" => Some(Self::Wed),
            "thu" | "thursday" => Some(Self::Thu),
            "fri" | "friday" => Some(Self::Fri),
            "sat" | "saturday" => Some(Self::Sat),
            "sun" | "sunday" => Some(Self::Sun),
            _ => None,
        }
    }
}

/// Read the machine's current local weekday and minute-of-day (`0..1440`), falling back to UTC
/// if OS timezone resolution fails.
pub fn local_weekday_and_minute() -> (Weekday, u16) {
    let secs = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0) as libc::time_t;
    let mut tm: libc::tm = unsafe { std::mem::zeroed() };
    #[cfg(unix)]
    let ok = !unsafe { libc::localtime_r(&secs, &mut tm) }.is_null();
    #[cfg(windows)]
    let ok = unsafe { libc::localtime_s(&mut tm, &secs) } == 0;
    if !ok {
        let s = secs as u64;
        let day = ((s / 86_400 + 3) % 7) as u8;
        let minute = ((s % 86_400) / 60) as u16;
        return (Weekday::from_index(day), minute);
    }
    let day = ((tm.tm_wday + 6) % 7) as u8;
    let minute = (tm.tm_hour * 60 + tm.tm_min) as u16;
    (Weekday::from_index(day), minute.min(MINUTES_PER_DAY - 1))
}

/// Autonomous workload operating mode for the local node.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AutopilotMode {
    /// Strict local-only private inference; background research and mining are disabled.
    #[default]
    PrivateLocalOnly,
    /// Run autonomous local/federated research experiments (e.g., Zen7/Zen8 RLVR & nullspace steps).
    AutonomousResearch,
    /// Mine AI Coin via verified Proof-of-Useful-Intelligence (PoUI) workloads.
    MineAiCoin,
    /// Run autonomous research and PoUI AI Coin mining together.
    HybridResearchAndMine,
}

/// Scheduling trigger mode governing when autonomous workloads may run.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ScheduleTrigger {
    /// Run only inside configured [`TimeWindow`] intervals.
    #[default]
    TimeWindows,
    /// Run whenever the user has been idle for at least `idle_trigger_mins`.
    WhenIdle,
    /// Run 24/7 (subject to game preemption and optional user-activity pause).
    AlwaysOn,
}

/// Opt-in policy for sharing verified weight/nullspace deltas beyond the local machine.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SubspaceSharePolicy {
    /// Keep all adaptations strictly local to this user/device.
    #[default]
    LocalOnly,
    /// Share verified subspace deltas only within the user's organization/project.
    OrgProject,
    /// Opt in to public uniform-subspace collaborative model improvement.
    PublicUniformSubspace,
}

/// Reward settlement mode for contributed idle compute, OSS storage, or anonymous learnings.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RewardMode {
    /// Opt in to anonymous, PII-scrubbed learning sharing for higher Free Plan limits/quotas (zero mining or wallet required).
    FreePlanHigherLimits,
    /// Donate idle compute/storage to OSS projects to unlock Free Plan Hanzo/Zen cloud credits.
    FreePlanCredits,
    /// Mine `AI` Coin via verified PoUI work and optionally auto-stake into `SI`.
    #[default]
    MineAiAndAutoStakeSi,
    /// Split verified contributions between Free Plan cloud credits and `AI` -> `SI` mining.
    SplitCreditsAndAi,
}

/// One recurring time window (`HH:MM` start/end, weekday set, graceful drain period).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TimeWindow {
    /// Start time in 24-hour `HH:MM` format (e.g. `"03:00"` or `"23:00"`).
    pub start: String,
    /// End time in 24-hour `HH:MM` format (e.g. `"09:00"` or `"07:00"`).
    /// When `end < start`, the window wraps past midnight onto the following day.
    pub end: String,
    /// Days on which the window starts (`["mon", "tue", "wed", "thu", "fri", "sat", "sun"]`).
    pub days: Vec<String>,
    /// Minutes before `end` to stop admitting new work and gracefully drain in-flight tasks.
    #[serde(default = "default_winddown_mins")]
    pub winddown_mins: u16,
}

impl TimeWindow {
    /// Default overnight window: `03:00`–`09:00` daily with 15-minute graceful winddown.
    pub fn default_overnight() -> Self {
        Self {
            start: "03:00".to_string(),
            end: "09:00".to_string(),
            days: Weekday::ALL.iter().map(|d| d.as_str().to_string()).collect(),
            winddown_mins: default_winddown_mins(),
        }
    }

    fn parse_parsed(&self) -> Result<ParsedWindow, ScheduleValidationError> {
        let start_min = parse_hhmm(&self.start, "start")?;
        let end_min = parse_hhmm(&self.end, "end")?;
        if start_min == end_min {
            return Err(ScheduleValidationError::ZeroLengthWindow {
                start: self.start.clone(),
                end: self.end.clone(),
            });
        }
        if self.days.is_empty() {
            return Err(ScheduleValidationError::InvalidWindowDays(
                "window days must not be empty".to_string(),
            ));
        }
        let mut day_mask = 0u8;
        for raw in &self.days {
            let Some(wd) = Weekday::parse_name(raw) else {
                return Err(ScheduleValidationError::InvalidWindowDays(format!(
                    "unknown weekday {raw:?}"
                )));
            };
            day_mask |= 1 << wd.index();
        }
        let duration_mins = if start_min < end_min {
            end_min - start_min
        } else {
            (MINUTES_PER_DAY - start_min) + end_min
        };
        if self.winddown_mins > MAX_WINDDOWN_MINS || self.winddown_mins >= duration_mins {
            return Err(ScheduleValidationError::InvalidWinddownMins {
                winddown_mins: self.winddown_mins,
                duration_mins,
            });
        }
        Ok(ParsedWindow {
            start_min,
            end_min,
            day_mask,
            winddown_mins: self.winddown_mins,
        })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct ParsedWindow {
    start_min: u16,
    end_min: u16,
    day_mask: u8,
    winddown_mins: u16,
}

impl ParsedWindow {
    fn has_day(self, wd: Weekday) -> bool {
        (self.day_mask & (1 << wd.index())) != 0
    }

    /// If `(now_weekday, now_minute)` lies inside this window, returns `(remaining_mins, draining)`.
    fn active_remaining(self, now_weekday: Weekday, now_minute: u16) -> Option<(u16, bool)> {
        let remaining = if self.start_min < self.end_min {
            if self.has_day(now_weekday)
                && now_minute >= self.start_min
                && now_minute < self.end_min
            {
                Some(self.end_min - now_minute)
            } else {
                None
            }
        } else {
            // Overnight wrap-around (e.g., 23:00 -> 07:00).
            if self.has_day(now_weekday) && now_minute >= self.start_min {
                Some((MINUTES_PER_DAY - now_minute) + self.end_min)
            } else if self.has_day(now_weekday.prev()) && now_minute < self.end_min {
                Some(self.end_min - now_minute)
            } else {
                None
            }
        }?;
        let draining = self.winddown_mins > 0 && remaining <= self.winddown_mins;
        Some((remaining, draining))
    }

    /// Minutes until the next start of this window strictly after `(now_weekday, now_minute)`.
    fn mins_until_next_start(self, now_weekday: Weekday, now_minute: u16) -> Option<u32> {
        let mut best: Option<u32> = None;
        for day_offset in 0u32..=7 {
            let candidate_day = Weekday::from_index((now_weekday.index() + day_offset as u8) % 7);
            if !self.has_day(candidate_day) {
                continue;
            }
            let delta = if day_offset == 0 {
                if self.start_min > now_minute {
                    u32::from(self.start_min - now_minute)
                } else {
                    continue;
                }
            } else {
                day_offset * u32::from(MINUTES_PER_DAY) + u32::from(self.start_min)
                    - u32::from(now_minute)
            };
            if delta > 0 {
                best = Some(best.map_or(delta, |cur| cur.min(delta)));
            }
        }
        best
    }
}

fn default_winddown_mins() -> u16 {
    15
}

fn default_windows() -> Vec<TimeWindow> {
    vec![TimeWindow::default_overnight()]
}

fn default_timezone() -> String {
    "local".to_string()
}

fn default_idle_trigger_mins() -> u32 {
    15
}

fn default_true() -> bool {
    true
}

fn default_max_gpu_vram_pct() -> u8 {
    85
}

fn default_research_profile() -> String {
    "zen7".to_string()
}

fn default_auto_stake_pct() -> u8 {
    100
}

fn default_staking_pool() -> String {
    DEFAULT_STAKING_POOL.to_string()
}

fn default_max_storage_gb() -> u32 {
    50
}

fn default_oss_projects() -> Vec<String> {
    vec![
        "zenlm".to_string(),
        "zoo-labs".to_string(),
        "hanzo-oss".to_string(),
    ]
}

fn default_max_gpu_compute_pct() -> u8 {
    80
}

fn default_max_hours_per_day() -> f32 {
    6.0
}

fn default_anonymous_dp_epsilon() -> f32 {
    4.0
}

/// Granular per-system resource commitments and safety caps (zero environment variables).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ResourceCommitConfig {
    /// Maximum GPU VRAM utilization percentage (`0..=95`, default `85`; `0` disables GPU VRAM use).
    #[serde(default = "default_max_gpu_vram_pct")]
    pub max_gpu_vram_pct: u8,
    /// Maximum GPU compute utilization percentage (`0..=100`, default `80`).
    #[serde(default = "default_max_gpu_compute_pct")]
    pub max_gpu_compute_pct: u8,
    /// Maximum logical CPU cores (`0` = auto / unlimited).
    #[serde(default)]
    pub max_cpu_cores: u16,
    /// Maximum host RAM commitment in GiB (`0` = auto / unlimited).
    #[serde(default)]
    pub max_ram_gb: u32,
    /// Maximum local disk quota in GiB (`0..=16384`, default `50`).
    #[serde(default = "default_max_storage_gb")]
    pub max_storage_gb: u32,
    /// Maximum upstream network bandwidth in Mbps (`0` = unlimited).
    #[serde(default)]
    pub max_upload_mbps: u32,
    /// Maximum downstream network bandwidth in Mbps (`0` = unlimited).
    #[serde(default)]
    pub max_download_mbps: u32,
    /// Daily active runtime cap in hours (`0.0..=24.0`, default `6.0` matching `03:00-09:00`).
    #[serde(default = "default_max_hours_per_day")]
    pub max_hours_per_day: f32,
    /// Pause autonomous workloads automatically when running on battery power.
    #[serde(default = "default_true")]
    pub pause_on_battery: bool,
}

impl Default for ResourceCommitConfig {
    fn default() -> Self {
        Self {
            max_gpu_vram_pct: default_max_gpu_vram_pct(),
            max_gpu_compute_pct: default_max_gpu_compute_pct(),
            max_cpu_cores: 0,
            max_ram_gb: 0,
            max_storage_gb: default_max_storage_gb(),
            max_upload_mbps: 0,
            max_download_mbps: 0,
            max_hours_per_day: default_max_hours_per_day(),
            pause_on_battery: true,
        }
    }
}

impl ResourceCommitConfig {
    /// Validate every resource bound strictly.
    pub fn validate(&self) -> Result<(), ScheduleValidationError> {
        if self.max_gpu_vram_pct > MAX_GPU_VRAM_PCT {
            return Err(ScheduleValidationError::InvalidResourceGpuVramPct(
                self.max_gpu_vram_pct,
            ));
        }
        if self.max_gpu_compute_pct > 100 {
            return Err(ScheduleValidationError::InvalidResourceGpuComputePct(
                self.max_gpu_compute_pct,
            ));
        }
        if self.max_storage_gb > MAX_STORAGE_GB {
            return Err(ScheduleValidationError::InvalidMaxStorageGb(
                self.max_storage_gb,
            ));
        }
        if !self.max_hours_per_day.is_finite()
            || self.max_hours_per_day < 0.0
            || self.max_hours_per_day > 24.0
        {
            return Err(ScheduleValidationError::InvalidMaxHoursPerDay);
        }
        Ok(())
    }

    /// Concise human-readable badge summary for UI headers.
    pub fn summary_badge(&self) -> String {
        let hours = if (self.max_hours_per_day - self.max_hours_per_day.round()).abs() < 0.05 {
            format!("{}h/day", self.max_hours_per_day.round() as u32)
        } else {
            format!("{:.1}h/day", self.max_hours_per_day)
        };
        format!(
            "{}% VRAM · {}% GPU · {} GB storage · {} cap",
            self.max_gpu_vram_pct, self.max_gpu_compute_pct, self.max_storage_gb, hours
        )
    }
}

/// Declarative, config-file-first schedule configuration for Autonomous Research, AI Coin Mining,
/// Auto-Stake Mined `AI` -> Compound `SI` flywheel, and Opt-In OSS Compute/Storage Contribution.
/// Zero environment variables required.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct AutopilotScheduleConfig {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default)]
    pub mode: AutopilotMode,
    #[serde(default)]
    pub trigger: ScheduleTrigger,
    #[serde(default = "default_windows")]
    pub windows: Vec<TimeWindow>,
    #[serde(default = "default_timezone")]
    pub timezone: String,
    #[serde(default = "default_idle_trigger_mins")]
    pub idle_trigger_mins: u32,
    #[serde(default = "default_true")]
    pub pause_on_user_activity: bool,
    #[serde(default = "default_true")]
    pub pause_on_game_detected: bool,
    #[serde(default = "default_max_gpu_vram_pct")]
    pub max_gpu_vram_pct: u8,
    #[serde(default)]
    pub subspace_share_policy: SubspaceSharePolicy,
    #[serde(default = "default_research_profile")]
    pub research_profile: String,
    #[serde(default)]
    pub payout_address: Option<String>,
    /// Automatically stake mined `AI` Coin into the SI mining/compounding pool.
    #[serde(default = "default_true")]
    pub auto_stake_mined_ai: bool,
    /// Percentage of mined `AI` Coin automatically staked (`0..=100`, default `100`).
    #[serde(default = "default_auto_stake_pct")]
    pub auto_stake_pct: u8,
    /// Automatically restake/compound daily `SI` & PoUI rewards.
    #[serde(default = "default_true")]
    pub compound_si_rewards: bool,
    /// Target staking pool identifier (default `"si-at-home-mainnet"`).
    #[serde(default = "default_staking_pool")]
    pub staking_pool: String,
    /// Opt-in to contribute idle GPU/CPU compute cycles.
    #[serde(default = "default_true")]
    pub provide_compute: bool,
    /// Opt-in to pin content-addressed OSS model shards, verified datasets, and `.hmem` banks.
    #[serde(default)]
    pub provide_storage: bool,
    /// Disk quota in GiB (`0..=16384`, default `50`) for opt-in OSS storage contribution.
    #[serde(default = "default_max_storage_gb")]
    pub max_storage_gb: u32,
    /// Reward settlement preference (Free Plan cloud credits, AI -> SI mining, or split).
    #[serde(default)]
    pub reward_mode: RewardMode,
    /// OSS project slugs eligible for contributed idle compute and/or storage.
    #[serde(default = "default_oss_projects")]
    pub oss_projects: Vec<String>,
    /// Granular per-system resource commitments (GPU VRAM/compute, CPU cores, RAM, storage, bandwidth, daily hours, battery).
    #[serde(default)]
    pub resources: ResourceCommitConfig,
    /// Strict explicit opt-in to share locally PII/secret-scrubbed, DP-noised anonymous learnings (default `false`; no user ID or wallet attached).
    #[serde(default)]
    pub share_anonymous_learnings: bool,
    /// Local differential privacy budget epsilon (`0.1..=16.0`, default `4.0`) applied before any anonymous learning leaves the device.
    #[serde(default = "default_anonymous_dp_epsilon")]
    pub anonymous_dp_epsilon: f32,
}

impl Default for AutopilotScheduleConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            mode: AutopilotMode::PrivateLocalOnly,
            trigger: ScheduleTrigger::TimeWindows,
            windows: default_windows(),
            timezone: default_timezone(),
            idle_trigger_mins: default_idle_trigger_mins(),
            pause_on_user_activity: true,
            pause_on_game_detected: true,
            max_gpu_vram_pct: default_max_gpu_vram_pct(),
            subspace_share_policy: SubspaceSharePolicy::LocalOnly,
            research_profile: default_research_profile(),
            payout_address: None,
            auto_stake_mined_ai: true,
            auto_stake_pct: default_auto_stake_pct(),
            compound_si_rewards: true,
            staking_pool: default_staking_pool(),
            provide_compute: true,
            provide_storage: false,
            max_storage_gb: default_max_storage_gb(),
            reward_mode: RewardMode::MineAiAndAutoStakeSi,
            oss_projects: default_oss_projects(),
            resources: ResourceCommitConfig::default(),
            share_anonymous_learnings: false,
            anonymous_dp_epsilon: default_anonymous_dp_epsilon(),
        }
    }
}

/// Validation errors for [`AutopilotScheduleConfig`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ScheduleValidationError {
    InvalidGpuVramPct(u8),
    InvalidAutoStakePct(u8),
    InvalidIdleTriggerMins(u32),
    TooManyWindows(usize),
    EmptyWindows,
    InvalidTimeFormat {
        field: &'static str,
        value: String,
    },
    ZeroLengthWindow {
        start: String,
        end: String,
    },
    InvalidWindowDays(String),
    InvalidWinddownMins {
        winddown_mins: u16,
        duration_mins: u16,
    },
    InvalidTimezone,
    InvalidResearchProfile,
    InvalidStakingPool,
    InvalidPayoutAddress,
    InvalidMaxStorageGb(u32),
    InvalidOssProjects(String),
    InvalidResourceGpuVramPct(u8),
    InvalidResourceGpuComputePct(u8),
    InvalidMaxHoursPerDay,
    InvalidAnonymousDpEpsilon,
}

impl std::fmt::Display for ScheduleValidationError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::InvalidGpuVramPct(v) => write!(
                f,
                "max_gpu_vram_pct ({v}) must be within {MIN_GPU_VRAM_PCT}..={MAX_GPU_VRAM_PCT}"
            ),
            Self::InvalidAutoStakePct(v) => {
                write!(f, "auto_stake_pct ({v}) must be within 0..=100")
            }
            Self::InvalidIdleTriggerMins(v) => write!(
                f,
                "idle_trigger_mins ({v}) must be within 1..={MAX_IDLE_TRIGGER_MINS}"
            ),
            Self::TooManyWindows(n) => write!(
                f,
                "too many schedule windows ({n}); maximum is {MAX_SCHEDULE_WINDOWS}"
            ),
            Self::EmptyWindows => {
                write!(f, "at least one time window is required for time_windows trigger")
            }
            Self::InvalidTimeFormat { field, value } => {
                write!(f, "invalid {field} time {value:?}: expected HH:MM (00:00..23:59)")
            }
            Self::ZeroLengthWindow { start, end } => {
                write!(f, "window start ({start}) and end ({end}) must differ")
            }
            Self::InvalidWindowDays(why) => write!(f, "invalid window days: {why}"),
            Self::InvalidWinddownMins {
                winddown_mins,
                duration_mins,
            } => write!(
                f,
                "winddown_mins ({winddown_mins}) must be <= {MAX_WINDDOWN_MINS} and strictly less than window duration ({duration_mins} mins)"
            ),
            Self::InvalidTimezone => {
                write!(f, "timezone must be a non-empty identifier without whitespace")
            }
            Self::InvalidResearchProfile => {
                write!(f, "research_profile must be 1-64 chars of [A-Za-z0-9._-]")
            }
            Self::InvalidStakingPool => {
                write!(f, "staking_pool must be 1-128 chars of [A-Za-z0-9._-]")
            }
            Self::InvalidPayoutAddress => {
                write!(
                    f,
                    "payout_address must be a valid public AI Coin / Lux / Hanzo wallet address"
                )
            }
            Self::InvalidMaxStorageGb(v) => {
                write!(f, "max_storage_gb ({v}) must be within 0..={MAX_STORAGE_GB}")
            }
            Self::InvalidOssProjects(why) => write!(f, "invalid oss_projects: {why}"),
            Self::InvalidResourceGpuVramPct(v) => write!(
                f,
                "resources.max_gpu_vram_pct ({v}) must be within 0..={MAX_GPU_VRAM_PCT}"
            ),
            Self::InvalidResourceGpuComputePct(v) => {
                write!(f, "resources.max_gpu_compute_pct ({v}) must be within 0..=100")
            }
            Self::InvalidMaxHoursPerDay => {
                write!(f, "resources.max_hours_per_day must be finite and within 0.0..=24.0")
            }
            Self::InvalidAnonymousDpEpsilon => {
                write!(
                    f,
                    "anonymous_dp_epsilon must be finite and within {MIN_DP_EPSILON}..={MAX_DP_EPSILON}"
                )
            }
        }
    }
}

impl std::error::Error for ScheduleValidationError {}

impl AutopilotScheduleConfig {
    /// Validate every field and bound in this schedule configuration.
    pub fn validate(&self) -> Result<(), ScheduleValidationError> {
        if !(MIN_GPU_VRAM_PCT..=MAX_GPU_VRAM_PCT).contains(&self.max_gpu_vram_pct) {
            return Err(ScheduleValidationError::InvalidGpuVramPct(
                self.max_gpu_vram_pct,
            ));
        }
        if self.auto_stake_pct > 100 {
            return Err(ScheduleValidationError::InvalidAutoStakePct(
                self.auto_stake_pct,
            ));
        }
        if self.idle_trigger_mins == 0 || self.idle_trigger_mins > MAX_IDLE_TRIGGER_MINS {
            return Err(ScheduleValidationError::InvalidIdleTriggerMins(
                self.idle_trigger_mins,
            ));
        }
        if self.windows.len() > MAX_SCHEDULE_WINDOWS {
            return Err(ScheduleValidationError::TooManyWindows(self.windows.len()));
        }
        if self.enabled && self.trigger == ScheduleTrigger::TimeWindows && self.windows.is_empty() {
            return Err(ScheduleValidationError::EmptyWindows);
        }
        for w in &self.windows {
            w.parse_parsed()?;
        }
        if self.timezone.is_empty()
            || self.timezone.len() > 64
            || self
                .timezone
                .chars()
                .any(|c| c.is_whitespace() || c.is_control())
        {
            return Err(ScheduleValidationError::InvalidTimezone);
        }
        if self.research_profile.is_empty()
            || self.research_profile.len() > 64
            || !self
                .research_profile
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))
        {
            return Err(ScheduleValidationError::InvalidResearchProfile);
        }
        if self.staking_pool.is_empty()
            || self.staking_pool.len() > 128
            || !self
                .staking_pool
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))
        {
            return Err(ScheduleValidationError::InvalidStakingPool);
        }
        if let Some(ref addr) = self.payout_address {
            validate_wallet_address(addr)
                .map_err(|_| ScheduleValidationError::InvalidPayoutAddress)?;
        }
        if self.max_storage_gb > MAX_STORAGE_GB {
            return Err(ScheduleValidationError::InvalidMaxStorageGb(
                self.max_storage_gb,
            ));
        }
        if self.oss_projects.len() > MAX_OSS_PROJECTS {
            return Err(ScheduleValidationError::InvalidOssProjects(format!(
                "too many projects ({}); maximum is {MAX_OSS_PROJECTS}",
                self.oss_projects.len()
            )));
        }
        for slug in &self.oss_projects {
            if slug.is_empty()
                || slug.len() > 64
                || !slug
                    .chars()
                    .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))
            {
                return Err(ScheduleValidationError::InvalidOssProjects(format!(
                    "project slug {slug:?} must be 1-64 chars of [A-Za-z0-9._-]"
                )));
            }
        }
        self.resources.validate()?;
        if !self.anonymous_dp_epsilon.is_finite()
            || self.anonymous_dp_epsilon < MIN_DP_EPSILON
            || self.anonymous_dp_epsilon > MAX_DP_EPSILON
        {
            return Err(ScheduleValidationError::InvalidAnonymousDpEpsilon);
        }
        Ok(())
    }

    /// Deterministically compute the effective Free Plan quota/limit multiplier from opt-in
    /// anonymous learning sharing, committed idle compute, and committed OSS storage.
    ///
    /// - Base: `1.0x` (zero wallet or mining required)
    /// - Anonymous PII-scrubbed + DP-noised learning sharing: `+0.50x`
    /// - Committed idle compute: up to `+1.50x` scaled by GPU/CPU commitment & daily hours
    /// - Committed OSS storage: up to `+1.00x` scaled by disk quota (up to 200 GB = `+1.00x`)
    /// - Transparently capped at [`MAX_FREE_TIER_MULTIPLIER`] (`4.0x`).
    pub fn effective_free_tier_multiplier(&self) -> f32 {
        let mut mult = 1.0_f32;
        if self.share_anonymous_learnings {
            mult += 0.5;
        }
        if self.provide_compute
            && (self.resources.max_gpu_compute_pct > 0 || self.resources.max_cpu_cores > 0)
            && self.resources.max_hours_per_day > 0.0
        {
            let compute_factor = (f32::from(self.resources.max_gpu_compute_pct) / 100.0).max(0.25);
            let hours_factor = (self.resources.max_hours_per_day / 6.0).clamp(0.25, 1.5);
            let compute_bonus = (compute_factor * hours_factor).min(1.5);
            mult += compute_bonus;
        }
        let storage_gb = self.resources.max_storage_gb.max(self.max_storage_gb);
        if self.provide_storage && storage_gb > 0 {
            let storage_bonus = (storage_gb as f32 / 200.0).clamp(0.1, 1.0);
            mult += storage_bonus;
        }
        let capped = mult.min(MAX_FREE_TIER_MULTIPLIER);
        (capped * 100.0).round() / 100.0
    }

    /// Build the structured auto-stake summary for API/UI telemetry.
    pub fn auto_stake_summary(&self) -> AutoStakeSummary {
        AutoStakeSummary {
            auto_stake_mined_ai: self.auto_stake_mined_ai,
            auto_stake_pct: self.auto_stake_pct,
            compound_si_rewards: self.compound_si_rewards,
            staking_pool: self.staking_pool.clone(),
        }
    }
}

fn parse_hhmm(raw: &str, field: &'static str) -> Result<u16, ScheduleValidationError> {
    let err = || ScheduleValidationError::InvalidTimeFormat {
        field,
        value: raw.to_string(),
    };
    let (h, m) = raw.split_once(':').ok_or_else(err)?;
    if h.len() != 2 || m.len() != 2 {
        return Err(err());
    }
    let hours: u16 = h.parse().map_err(|_| err())?;
    let mins: u16 = m.parse().map_err(|_| err())?;
    if hours > 23 || mins > 59 {
        return Err(err());
    }
    Ok(hours * 60 + mins)
}

/// Deterministic outcome of evaluating [`AutopilotScheduleConfig`] at a specific instant.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScheduleEvaluation {
    /// Whether autonomous research / AI Coin mining should run right now.
    pub active: bool,
    /// True during the trailing `winddown_mins` graceful drain period before window end.
    pub draining: bool,
    /// Machine-readable reason describing the current state.
    pub reason: String,
    /// Minutes until the next state transition (`active`/`draining` flip), if determinable.
    pub next_transition_in_mins: Option<u32>,
}

/// Deterministically evaluate whether an autopilot schedule window is active, draining, or paused.
///
/// Handles same-day windows (e.g. `03:00 -> 09:00`), overnight wrap-around windows
/// (e.g. `23:00 -> 07:00`), trailing `winddown_mins` graceful drain, foreground game preemption,
/// and user-activity auto-pause cleanly without consulting system clocks or environment variables.
pub fn evaluate_schedule_window(
    cfg: &AutopilotScheduleConfig,
    now_weekday: Weekday,
    now_minute_of_day: u16,
    user_idle_mins: u32,
    game_active: bool,
) -> ScheduleEvaluation {
    if !cfg.enabled {
        return ScheduleEvaluation {
            active: false,
            draining: false,
            reason: "schedule_disabled".to_string(),
            next_transition_in_mins: None,
        };
    }

    if cfg.mode == AutopilotMode::PrivateLocalOnly {
        return ScheduleEvaluation {
            active: false,
            draining: false,
            reason: "private_local_only".to_string(),
            next_transition_in_mins: None,
        };
    }

    if cfg.pause_on_game_detected && game_active {
        return ScheduleEvaluation {
            active: false,
            draining: false,
            reason: "paused_for_game".to_string(),
            next_transition_in_mins: None,
        };
    }

    let now_min = now_minute_of_day.min(MINUTES_PER_DAY - 1);

    match cfg.trigger {
        ScheduleTrigger::AlwaysOn => {
            if cfg.pause_on_user_activity && user_idle_mins < cfg.idle_trigger_mins {
                return ScheduleEvaluation {
                    active: false,
                    draining: false,
                    reason: "paused_for_user_activity".to_string(),
                    next_transition_in_mins: Some(
                        cfg.idle_trigger_mins.saturating_sub(user_idle_mins),
                    ),
                };
            }
            ScheduleEvaluation {
                active: true,
                draining: false,
                reason: "always_on".to_string(),
                next_transition_in_mins: None,
            }
        }
        ScheduleTrigger::WhenIdle => {
            if user_idle_mins >= cfg.idle_trigger_mins {
                ScheduleEvaluation {
                    active: true,
                    draining: false,
                    reason: "idle_active".to_string(),
                    next_transition_in_mins: None,
                }
            } else {
                ScheduleEvaluation {
                    active: false,
                    draining: false,
                    reason: "waiting_for_idle".to_string(),
                    next_transition_in_mins: Some(
                        cfg.idle_trigger_mins.saturating_sub(user_idle_mins),
                    ),
                }
            }
        }
        ScheduleTrigger::TimeWindows => {
            let parsed: Vec<ParsedWindow> = cfg
                .windows
                .iter()
                .filter_map(|w| w.parse_parsed().ok())
                .collect();

            if parsed.is_empty() {
                return ScheduleEvaluation {
                    active: false,
                    draining: false,
                    reason: "no_schedule_windows".to_string(),
                    next_transition_in_mins: None,
                };
            }

            // Collect all currently active windows (prefer non-draining with longest remaining).
            let mut active_hits: Vec<(ParsedWindow, u16, bool)> = Vec::new();
            for pw in &parsed {
                if let Some((remaining, draining)) = pw.active_remaining(now_weekday, now_min) {
                    active_hits.push((*pw, remaining, draining));
                }
            }

            if !active_hits.is_empty() {
                if cfg.pause_on_user_activity && user_idle_mins < cfg.idle_trigger_mins {
                    return ScheduleEvaluation {
                        active: false,
                        draining: false,
                        reason: "paused_for_user_activity".to_string(),
                        next_transition_in_mins: Some(
                            cfg.idle_trigger_mins.saturating_sub(user_idle_mins),
                        ),
                    };
                }

                // If any overlapping active window is not yet draining, we remain non-draining.
                let any_non_draining = active_hits.iter().any(|(_, _, draining)| !draining);
                if any_non_draining {
                    let next_drain = active_hits
                        .iter()
                        .filter(|(_, _, draining)| !draining)
                        .map(|(pw, remaining, _)| {
                            u32::from(remaining.saturating_sub(pw.winddown_mins))
                        })
                        .max()
                        .unwrap_or(1);
                    return ScheduleEvaluation {
                        active: true,
                        draining: false,
                        reason: "window_active".to_string(),
                        next_transition_in_mins: Some(next_drain),
                    };
                }

                // All active windows are in graceful winddown.
                let remaining = active_hits
                    .iter()
                    .map(|(_, rem, _)| u32::from(*rem))
                    .max()
                    .unwrap_or(1);
                return ScheduleEvaluation {
                    active: true,
                    draining: true,
                    reason: "window_draining".to_string(),
                    next_transition_in_mins: Some(remaining),
                };
            }

            // Outside every configured window: compute exact minutes until next window opens.
            let next_start = parsed
                .iter()
                .filter_map(|pw| pw.mins_until_next_start(now_weekday, now_min))
                .min();
            ScheduleEvaluation {
                active: false,
                draining: false,
                reason: "outside_schedule_window".to_string(),
                next_transition_in_mins: next_start,
            }
        }
    }
}

/// Auto-stake policy summary exposed in schedule responses and UI telemetry.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AutoStakeSummary {
    pub auto_stake_mined_ai: bool,
    pub auto_stake_pct: u8,
    pub compound_si_rewards: bool,
    pub staking_pool: String,
}

/// Persisted PoUI & Auto-Stake accounting counters (defaults cleanly to `0` when no receipts exist).
///
/// Token amounts (`ai_mined_epoch`, `ai_auto_staked_total`, `si_mined_total`) are stored in
/// deterministic integer micro-units (`1 token = 1_000_000` micro-units).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SiAtHomeAccounting {
    #[serde(default)]
    pub ai_mined_epoch: u64,
    #[serde(default)]
    pub ai_auto_staked_total: u64,
    #[serde(default)]
    pub si_mined_total: u64,
    #[serde(default)]
    pub verified_deltas_accepted: u64,
}

impl SiAtHomeAccounting {
    /// Deterministically credit a verified [`PouiWorkReceipt`] according to `cfg`'s auto-stake policy.
    ///
    /// Fail-closed: returns `0` and leaves accounting unchanged if the receipt fails digest
    /// verification or spot-check validation.
    pub fn record_verified_receipt(
        &mut self,
        receipt: &PouiWorkReceipt,
        cfg: &AutopilotScheduleConfig,
    ) -> u64 {
        let reward = receipt.compute_ai_coin_micro_units();
        if reward == 0 {
            return 0;
        }
        self.ai_mined_epoch = self.ai_mined_epoch.saturating_add(reward);
        if cfg.auto_stake_mined_ai && cfg.auto_stake_pct > 0 {
            let pct = u64::from(cfg.auto_stake_pct.min(100));
            let staked = reward.saturating_mul(pct) / 100;
            self.ai_auto_staked_total = self.ai_auto_staked_total.saturating_add(staked);
        }
        if receipt.work_class == WorkClass::NullspaceDeltaStep {
            self.verified_deltas_accepted = self.verified_deltas_accepted.saturating_add(1);
        }
        reward
    }

    /// Deterministically credit a cryptographically verified [`FairPayoutBreakdown`]
    /// from the Open AI Protocol market-rate meter according to `cfg`'s auto-stake policy.
    ///
    /// Fail-closed: if `breakdown.poui_verified_ratio <= 0.0` or non-finite, leaves all
    /// counters unchanged and returns `0`.
    pub fn record_verified_market_settlement(
        &mut self,
        breakdown: &FairPayoutBreakdown,
        cfg: &AutopilotScheduleConfig,
        verified_delta: bool,
    ) -> u64 {
        if !breakdown.poui_verified_ratio.is_finite() || breakdown.poui_verified_ratio <= 0.0 {
            return 0;
        }
        if verified_delta {
            self.verified_deltas_accepted = self.verified_deltas_accepted.saturating_add(1);
        }
        let ai_micro = breakdown.total_ai_micro_units;
        if ai_micro == 0 {
            return 0;
        }
        self.ai_mined_epoch = self.ai_mined_epoch.saturating_add(ai_micro);
        if cfg.auto_stake_mined_ai && cfg.auto_stake_pct > 0 && breakdown.auto_staked_ai_coin > 0.0
        {
            let staked_micro = ((breakdown.auto_staked_ai_coin * (MICRO_UNITS_PER_TOKEN as f64))
                .round() as u64)
                .min(ai_micro);
            self.ai_auto_staked_total = self.ai_auto_staked_total.saturating_add(staked_micro);
            if cfg.compound_si_rewards {
                self.si_mined_total = self.si_mined_total.saturating_add(staked_micro);
            }
        }
        ai_micro
    }
}

/// Persisted runtime state alongside the schedule configuration (manual pause & PoUI accounting).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SiAtHomeRuntimeState {
    #[serde(default)]
    pub manual_paused: bool,
    #[serde(default)]
    pub manual_pause_reason: Option<String>,
    #[serde(default)]
    pub paused_at_unix: Option<u64>,
    #[serde(default)]
    pub accounting: SiAtHomeAccounting,
}

/// Canonical schedule + evaluation + auto-stake + accounting + market-rate payload returned by HTTP & ZAP APIs.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SiAtHomeScheduleResponse {
    pub config: AutopilotScheduleConfig,
    pub evaluation: ScheduleEvaluation,
    pub manual_paused: bool,
    pub manual_pause_reason: Option<String>,
    pub paused_at_unix: Option<u64>,
    pub auto_stake: AutoStakeSummary,
    pub accounting: SiAtHomeAccounting,
    pub micro_units_per_token: u64,
    pub free_tier_multiplier: f32,
    pub market_rates: MarketRateSchedule,
    pub estimated_earnings: MarketRateEstimate,
}

// ---------------------------------------------------------------------------
// Open AI Protocol Economics: MarketRateSchedule & OpenAiProtocolMeter
// ---------------------------------------------------------------------------

/// Configurable cloud-equivalent market rate oracle (USD-equivalent rates converted via
/// `ai_coin_usd_rate`). Persisted in config/oracle JSON with zero environment variables.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct MarketRateSchedule {
    /// USD per verified effective GPU TFLOPS-hour (effective throughput, not spoofable model strings).
    pub gpu_effective_tflops_hr_usd: f64,
    /// USD per verified GPU VRAM GB-hour.
    pub gpu_vram_gb_hr_usd: f64,
    /// USD per verified CPU vCore-hour.
    pub cpu_vcore_hr_usd: f64,
    /// USD per verified NPU TOPS-hour.
    pub npu_tops_hr_usd: f64,
    /// USD per verified host RAM GB-hour.
    pub ram_gb_hr_usd: f64,
    /// USD per verified GB-month of content-addressed storage (requires BLAKE3 Merkle storage proof).
    pub storage_gb_month_usd: f64,
    /// USD per verified GB of disk I/O throughput.
    pub disk_io_gb_usd: f64,
    /// USD per verified GB of network bandwidth egress.
    pub bandwidth_egress_gb_usd: f64,
    /// Configurable oracle spot rate (`USD per 1 AI Coin`, must be strictly `> 0.0`).
    pub ai_coin_usd_rate: f64,
    /// Transparent oracle label clarifying these rates come from a configurable market oracle.
    #[serde(default = "default_oracle_source")]
    pub oracle_source: String,
    /// Always true: payouts require verified PoUI / BLAKE3 Merkle proofs (never self-reported idle time).
    #[serde(default = "default_true")]
    pub requires_poui_and_merkle_proofs: bool,
}

fn default_oracle_source() -> String {
    "configurable-market-oracle".to_string()
}

impl Default for MarketRateSchedule {
    fn default() -> Self {
        Self {
            gpu_effective_tflops_hr_usd: 0.025,
            gpu_vram_gb_hr_usd: 0.008,
            cpu_vcore_hr_usd: 0.015,
            npu_tops_hr_usd: 0.004,
            ram_gb_hr_usd: 0.003,
            storage_gb_month_usd: 0.023,
            disk_io_gb_usd: 0.001,
            bandwidth_egress_gb_usd: 0.020,
            ai_coin_usd_rate: 1.0,
            oracle_source: default_oracle_source(),
            requires_poui_and_merkle_proofs: true,
        }
    }
}

impl MarketRateSchedule {
    /// Returns true iff every rate is finite, non-negative, and `ai_coin_usd_rate > 0.0`.
    pub fn is_valid(&self) -> bool {
        let non_neg = [
            self.gpu_effective_tflops_hr_usd,
            self.gpu_vram_gb_hr_usd,
            self.cpu_vcore_hr_usd,
            self.npu_tops_hr_usd,
            self.ram_gb_hr_usd,
            self.storage_gb_month_usd,
            self.disk_io_gb_usd,
            self.bandwidth_egress_gb_usd,
        ];
        non_neg.iter().all(|v| v.is_finite() && *v >= 0.0)
            && self.ai_coin_usd_rate.is_finite()
            && self.ai_coin_usd_rate > 0.0
    }
}

/// Verified resource usage measurements submitted for fair market-rate settlement.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct ResourceUsageReceipt {
    #[serde(default)]
    pub gpu_effective_tflops_hr: f64,
    #[serde(default)]
    pub gpu_vram_gb_hr: f64,
    #[serde(default)]
    pub cpu_vcore_hr: f64,
    #[serde(default)]
    pub npu_tops_hr: f64,
    #[serde(default)]
    pub ram_gb_hr: f64,
    #[serde(default)]
    pub storage_gb_month: f64,
    /// Must be `true` (verified BLAKE3 Merkle storage proof) for storage to earn non-zero payout.
    #[serde(default)]
    pub storage_merkle_proof_verified: bool,
    #[serde(default)]
    pub disk_io_gb: f64,
    #[serde(default)]
    pub bandwidth_egress_gb: f64,
}

/// Itemized fair market-rate payout breakdown in USD and `AI` Coin across all resource classes.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct FairPayoutBreakdown {
    pub gpu_usd: f64,
    pub cpu_usd: f64,
    pub npu_usd: f64,
    pub ram_usd: f64,
    pub storage_usd: f64,
    pub io_usd: f64,
    pub bandwidth_usd: f64,
    pub total_usd: f64,
    pub total_ai_coin: f64,
    pub total_ai_micro_units: u64,
    pub auto_staked_ai_coin: f64,
    pub liquid_ai_coin: f64,
    pub credit_offset_usd: f64,
    pub poui_verified_ratio: f64,
}

fn sanitize_non_neg(v: f64) -> f64 {
    if v.is_finite() && v > 0.0 {
        v
    } else {
        0.0
    }
}

fn round6(v: f64) -> f64 {
    if !v.is_finite() {
        return 0.0;
    }
    (v * 1_000_000.0).round() / 1_000_000.0
}

/// Deterministically calculate fair market-rate payout across all verified resource classes.
///
/// Fail-closed anti-spoofing:
/// - Returns all zeros if `poui_verified_ratio <= 0.0`, non-finite, or `rates` is invalid.
/// - Clamps `poui_verified_ratio` to `0.0..=1.0` so no caller can inflate rewards above 100%.
/// - Credits storage strictly when `usage.storage_merkle_proof_verified` is `true`.
pub fn calculate_fair_market_payout(
    usage: &ResourceUsageReceipt,
    rates: &MarketRateSchedule,
    poui_verified_ratio: f64,
) -> FairPayoutBreakdown {
    if !rates.is_valid() || !poui_verified_ratio.is_finite() || poui_verified_ratio <= 0.0 {
        return FairPayoutBreakdown::default();
    }
    let ratio = poui_verified_ratio.clamp(0.0, 1.0);

    let gpu_usd = round6(
        (sanitize_non_neg(usage.gpu_effective_tflops_hr) * rates.gpu_effective_tflops_hr_usd
            + sanitize_non_neg(usage.gpu_vram_gb_hr) * rates.gpu_vram_gb_hr_usd)
            * ratio,
    );
    let cpu_usd = round6(sanitize_non_neg(usage.cpu_vcore_hr) * rates.cpu_vcore_hr_usd * ratio);
    let npu_usd = round6(sanitize_non_neg(usage.npu_tops_hr) * rates.npu_tops_hr_usd * ratio);
    let ram_usd = round6(sanitize_non_neg(usage.ram_gb_hr) * rates.ram_gb_hr_usd * ratio);
    let storage_usd = if usage.storage_merkle_proof_verified {
        round6(sanitize_non_neg(usage.storage_gb_month) * rates.storage_gb_month_usd * ratio)
    } else {
        0.0
    };
    let io_usd = round6(sanitize_non_neg(usage.disk_io_gb) * rates.disk_io_gb_usd * ratio);
    let bandwidth_usd =
        round6(sanitize_non_neg(usage.bandwidth_egress_gb) * rates.bandwidth_egress_gb_usd * ratio);

    let total_usd =
        round6(gpu_usd + cpu_usd + npu_usd + ram_usd + storage_usd + io_usd + bandwidth_usd);
    let total_ai_coin = round6(total_usd / rates.ai_coin_usd_rate);
    let total_ai_micro_units = (total_ai_coin * (MICRO_UNITS_PER_TOKEN as f64)).round() as u64;

    FairPayoutBreakdown {
        gpu_usd,
        cpu_usd,
        npu_usd,
        ram_usd,
        storage_usd,
        io_usd,
        bandwidth_usd,
        total_usd,
        total_ai_coin,
        total_ai_micro_units,
        auto_staked_ai_coin: 0.0,
        liquid_ai_coin: total_ai_coin,
        credit_offset_usd: 0.0,
        poui_verified_ratio: ratio,
    }
}

/// Estimated hourly & daily market-rate earnings breakdown derived from a user's schedule config.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct MarketRateEstimate {
    pub hourly: FairPayoutBreakdown,
    pub daily: FairPayoutBreakdown,
    pub effective_hours_per_day: f64,
    pub proof_requirement_note: String,
}

/// Pure-Rust Open AI Protocol metering engine combining [`MarketRateSchedule`] with
/// [`AutopilotScheduleConfig`] reward & auto-staking settlement rules.
#[derive(Debug, Clone)]
pub struct OpenAiProtocolMeter {
    rates: MarketRateSchedule,
    config: AutopilotScheduleConfig,
}

impl OpenAiProtocolMeter {
    pub fn new(rates: MarketRateSchedule, config: AutopilotScheduleConfig) -> Self {
        Self { rates, config }
    }

    pub fn rates(&self) -> &MarketRateSchedule {
        &self.rates
    }

    /// Meter a verified [`ResourceUsageReceipt`] and split proceeds into auto-staked `AI`,
    /// liquid `AI`, and Free Plan cloud credit offset according to `config`.
    pub fn meter_receipt(
        &self,
        usage: &ResourceUsageReceipt,
        poui_verified_ratio: f64,
    ) -> FairPayoutBreakdown {
        let mut out = calculate_fair_market_payout(usage, &self.rates, poui_verified_ratio);
        if out.total_usd <= 0.0 {
            return out;
        }
        let (credit_share, ai_share) = match self.config.reward_mode {
            RewardMode::FreePlanHigherLimits | RewardMode::FreePlanCredits => (1.0_f64, 0.0_f64),
            RewardMode::MineAiAndAutoStakeSi => (0.0_f64, 1.0_f64),
            RewardMode::SplitCreditsAndAi => (0.5_f64, 0.5_f64),
        };
        out.credit_offset_usd = round6(out.total_usd * credit_share);
        let net_ai = round6(out.total_ai_coin * ai_share);
        out.total_ai_coin = net_ai;
        out.total_ai_micro_units = (net_ai * (MICRO_UNITS_PER_TOKEN as f64)).round() as u64;
        if self.config.auto_stake_mined_ai && self.config.auto_stake_pct > 0 {
            let stake_frac = f64::from(self.config.auto_stake_pct.min(100)) / 100.0;
            out.auto_staked_ai_coin = round6(net_ai * stake_frac);
            out.liquid_ai_coin = round6((net_ai - out.auto_staked_ai_coin).max(0.0));
        } else {
            out.auto_staked_ai_coin = 0.0;
            out.liquid_ai_coin = net_ai;
        }
        out
    }

    /// Estimate hourly and daily market-rate payouts for the current schedule commitment
    /// (clearly labeled as conditional on PoUI & BLAKE3 Merkle proof verification).
    pub fn estimate_from_schedule(&self) -> MarketRateEstimate {
        let hours_per_day = f64::from(self.config.resources.max_hours_per_day).clamp(0.0, 24.0);
        let compute_active = self.config.provide_compute && hours_per_day > 0.0;

        // Conservative reference envelope for a single consumer desktop/workstation hour scaled by configured % caps.
        let gpu_compute_frac = f64::from(self.config.resources.max_gpu_compute_pct) / 100.0;
        let gpu_vram_frac = f64::from(self.config.resources.max_gpu_vram_pct) / 100.0;
        let cpu_cores = if self.config.resources.max_cpu_cores > 0 {
            f64::from(self.config.resources.max_cpu_cores)
        } else {
            4.0
        };
        let ram_gb = if self.config.resources.max_ram_gb > 0 {
            f64::from(self.config.resources.max_ram_gb)
        } else {
            16.0
        };
        let storage_gb = f64::from(
            self.config
                .resources
                .max_storage_gb
                .max(self.config.max_storage_gb),
        );
        let egress_gb_hr = if self.config.resources.max_upload_mbps > 0 {
            (f64::from(self.config.resources.max_upload_mbps) * 0.45 * 0.1).min(5.0)
        } else {
            0.5
        };

        let hourly_usage = ResourceUsageReceipt {
            gpu_effective_tflops_hr: if compute_active { 20.0 * gpu_compute_frac } else { 0.0 },
            gpu_vram_gb_hr: if compute_active { 16.0 * gpu_vram_frac } else { 0.0 },
            cpu_vcore_hr: if compute_active { cpu_cores } else { 0.0 },
            npu_tops_hr: 0.0,
            ram_gb_hr: if compute_active { ram_gb } else { 0.0 },
            storage_gb_month: if self.config.provide_storage {
                storage_gb / HOURS_PER_MONTH
            } else {
                0.0
            },
            storage_merkle_proof_verified: self.config.provide_storage,
            disk_io_gb: if compute_active || self.config.provide_storage {
                1.0
            } else {
                0.0
            },
            bandwidth_egress_gb: if compute_active || self.config.provide_storage {
                egress_gb_hr
            } else {
                0.0
            },
        };

        let daily_usage = ResourceUsageReceipt {
            gpu_effective_tflops_hr: hourly_usage.gpu_effective_tflops_hr * hours_per_day,
            gpu_vram_gb_hr: hourly_usage.gpu_vram_gb_hr * hours_per_day,
            cpu_vcore_hr: hourly_usage.cpu_vcore_hr * hours_per_day,
            npu_tops_hr: hourly_usage.npu_tops_hr * hours_per_day,
            ram_gb_hr: hourly_usage.ram_gb_hr * hours_per_day,
            // Storage accrues 24h/day whenever BLAKE3 Merkle proofs pass.
            storage_gb_month: if self.config.provide_storage {
                storage_gb / 30.0
            } else {
                0.0
            },
            storage_merkle_proof_verified: self.config.provide_storage,
            disk_io_gb: hourly_usage.disk_io_gb * hours_per_day,
            bandwidth_egress_gb: hourly_usage.bandwidth_egress_gb * hours_per_day,
        };

        MarketRateEstimate {
            hourly: self.meter_receipt(&hourly_usage, 1.0),
            daily: self.meter_receipt(&daily_usage, 1.0),
            effective_hours_per_day: hours_per_day,
            proof_requirement_note:
                "Estimated at configurable market oracle rates; actual payouts require PoUI & BLAKE3 Merkle proofs."
                    .to_string(),
        }
    }
}

/// Response payload for `GET /v1/si-at-home/market-rates`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct MarketRatesResponse {
    pub rates: MarketRateSchedule,
    pub estimate: MarketRateEstimate,
}

/// Error returned when validating or persisting schedule state.
#[derive(Debug)]
pub enum ScheduleStoreError {
    Validation(ScheduleValidationError),
    Io(std::io::Error),
}

impl std::fmt::Display for ScheduleStoreError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Validation(e) => write!(f, "{e}"),
            Self::Io(e) => write!(f, "persistence error: {e}"),
        }
    }
}

impl std::error::Error for ScheduleStoreError {}

impl From<ScheduleValidationError> for ScheduleStoreError {
    fn from(e: ScheduleValidationError) -> Self {
        Self::Validation(e)
    }
}

impl From<std::io::Error> for ScheduleStoreError {
    fn from(e: std::io::Error) -> Self {
        Self::Io(e)
    }
}

/// Atomic, config-file-first persistence store for [`AutopilotScheduleConfig`] and runtime state.
#[derive(Debug, Clone)]
pub struct SiAtHomeScheduleStore {
    config_path: std::path::PathBuf,
    state_path: std::path::PathBuf,
    market_rates_path: std::path::PathBuf,
}

impl SiAtHomeScheduleStore {
    /// Store rooted in `<data>/si-at-home-schedule.json`, `si-at-home-state.json`, and `si-at-home-market-rates.json`.
    pub fn local() -> Self {
        Self::in_dir(crate::paths::data())
    }

    /// Store rooted in an explicit directory (ideal for isolated tests and embedded runtimes).
    pub fn in_dir(dir: impl AsRef<std::path::Path>) -> Self {
        let dir = dir.as_ref();
        Self {
            config_path: dir.join(SCHEDULE_CONFIG_FILENAME),
            state_path: dir.join(SCHEDULE_STATE_FILENAME),
            market_rates_path: dir.join(MARKET_RATES_FILENAME),
        }
    }

    pub fn config_path(&self) -> &std::path::Path {
        &self.config_path
    }

    pub fn state_path(&self) -> &std::path::Path {
        &self.state_path
    }

    pub fn market_rates_path(&self) -> &std::path::Path {
        &self.market_rates_path
    }

    /// Directory owning all SI @ Home persisted files (config, state, market rates, PQ identity).
    pub fn data_dir(&self) -> &std::path::Path {
        self.config_path
            .parent()
            .unwrap_or_else(|| std::path::Path::new("."))
    }

    /// Path for the node's mode-`0600` persisted post-quantum identity (`si-at-home-pq-identity.json`).
    pub fn pq_identity_path(&self) -> std::path::PathBuf {
        self.data_dir()
            .join(crate::si_at_home_pq::PQ_IDENTITY_FILENAME)
    }

    /// Persist a cryptographically verified Open AI Protocol market-rate payout settlement.
    pub fn record_verified_market_settlement(
        &self,
        breakdown: &FairPayoutBreakdown,
        verified_delta: bool,
    ) -> Result<SiAtHomeAccounting, ScheduleStoreError> {
        let cfg = self.load_config();
        let mut state = self.load_state();
        state
            .accounting
            .record_verified_market_settlement(breakdown, &cfg, verified_delta);
        self.save_state(&state)?;
        Ok(state.accounting)
    }

    /// Load the configurable market-rate oracle JSON, or return sensible cloud-equivalent defaults.
    pub fn load_market_rates(&self) -> MarketRateSchedule {
        std::fs::read_to_string(&self.market_rates_path)
            .ok()
            .and_then(|raw| serde_json::from_str::<MarketRateSchedule>(&raw).ok())
            .filter(MarketRateSchedule::is_valid)
            .unwrap_or_default()
    }

    /// Atomically persist a validated market-rate oracle JSON with mode `0600`.
    pub fn save_market_rates(&self, rates: &MarketRateSchedule) -> std::io::Result<()> {
        if !rates.is_valid() {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "invalid market rate schedule",
            ));
        }
        let bytes = serde_json::to_vec_pretty(rates)
            .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))?;
        atomic_write_private(&self.market_rates_path, &bytes)
    }

    /// Return the current market-rate oracle schedule and schedule-derived earnings estimate.
    pub fn market_rates_snapshot(&self) -> MarketRatesResponse {
        let rates = self.load_market_rates();
        let config = self.load_config();
        let estimate = OpenAiProtocolMeter::new(rates.clone(), config).estimate_from_schedule();
        MarketRatesResponse { rates, estimate }
    }

    /// Load the persisted schedule configuration, or return defaults if no config file exists yet.
    pub fn load_config(&self) -> AutopilotScheduleConfig {
        std::fs::read_to_string(&self.config_path)
            .ok()
            .and_then(|raw| serde_json::from_str::<AutopilotScheduleConfig>(&raw).ok())
            .unwrap_or_default()
    }

    /// Validate and atomically persist `cfg` with mode `0600`.
    pub fn save_config(&self, cfg: &AutopilotScheduleConfig) -> Result<(), ScheduleStoreError> {
        cfg.validate()?;
        let bytes = serde_json::to_vec_pretty(cfg)
            .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))?;
        atomic_write_private(&self.config_path, &bytes)?;
        Ok(())
    }

    /// Load persisted runtime pause & PoUI accounting state (defaults cleanly to zeros).
    pub fn load_state(&self) -> SiAtHomeRuntimeState {
        std::fs::read_to_string(&self.state_path)
            .ok()
            .and_then(|raw| serde_json::from_str::<SiAtHomeRuntimeState>(&raw).ok())
            .unwrap_or_default()
    }

    /// Atomically persist runtime pause & accounting state with mode `0600`.
    pub fn save_state(&self, state: &SiAtHomeRuntimeState) -> std::io::Result<()> {
        let bytes = serde_json::to_vec_pretty(state)
            .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))?;
        atomic_write_private(&self.state_path, &bytes)
    }

    /// Persist a manual pause override and return the updated snapshot.
    pub fn pause(&self, reason: Option<String>) -> std::io::Result<SiAtHomeScheduleResponse> {
        let mut state = self.load_state();
        let now_unix = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        state.manual_paused = true;
        state.manual_pause_reason = reason
            .map(|r| r.trim().to_string())
            .filter(|r| !r.is_empty());
        state.paused_at_unix = Some(now_unix);
        self.save_state(&state)?;
        Ok(self.snapshot_now())
    }

    /// Clear any manual pause override and return the updated snapshot.
    pub fn resume(&self) -> std::io::Result<SiAtHomeScheduleResponse> {
        let mut state = self.load_state();
        state.manual_paused = false;
        state.manual_pause_reason = None;
        state.paused_at_unix = None;
        self.save_state(&state)?;
        Ok(self.snapshot_now())
    }

    /// Record a verified PoUI work receipt into persisted accounting state.
    pub fn record_verified_receipt(
        &self,
        receipt: &PouiWorkReceipt,
    ) -> Result<SiAtHomeAccounting, ScheduleStoreError> {
        let cfg = self.load_config();
        let mut state = self.load_state();
        state.accounting.record_verified_receipt(receipt, &cfg);
        self.save_state(&state)?;
        Ok(state.accounting)
    }

    /// Build a deterministic snapshot at an explicit instant & telemetry input.
    pub fn snapshot_at(
        &self,
        now_weekday: Weekday,
        now_minute_of_day: u16,
        user_idle_mins: u32,
        game_active: bool,
    ) -> SiAtHomeScheduleResponse {
        let config = self.load_config();
        let state = self.load_state();
        let evaluation = if state.manual_paused {
            ScheduleEvaluation {
                active: false,
                draining: false,
                reason: "manually_paused".to_string(),
                next_transition_in_mins: None,
            }
        } else {
            evaluate_schedule_window(
                &config,
                now_weekday,
                now_minute_of_day,
                user_idle_mins,
                game_active,
            )
        };
        let auto_stake = config.auto_stake_summary();
        let free_tier_multiplier = config.effective_free_tier_multiplier();
        let market_rates = self.load_market_rates();
        let estimated_earnings =
            OpenAiProtocolMeter::new(market_rates.clone(), config.clone()).estimate_from_schedule();
        SiAtHomeScheduleResponse {
            config,
            evaluation,
            manual_paused: state.manual_paused,
            manual_pause_reason: state.manual_pause_reason,
            paused_at_unix: state.paused_at_unix,
            auto_stake,
            accounting: state.accounting,
            micro_units_per_token: MICRO_UNITS_PER_TOKEN,
            free_tier_multiplier,
            market_rates,
            estimated_earnings,
        }
    }

    /// Build a live snapshot evaluated against the local clock.
    pub fn snapshot_now(&self) -> SiAtHomeScheduleResponse {
        let cfg = self.load_config();
        let (weekday, minute) = local_weekday_and_minute();
        self.snapshot_at(weekday, minute, cfg.idle_trigger_mins, false)
    }
}

fn atomic_write_private(path: &std::path::Path, bytes: &[u8]) -> std::io::Result<()> {
    use std::io::Write;
    if let Some(dir) = path.parent() {
        std::fs::create_dir_all(dir)?;
    }
    let tmp = path.with_extension(format!("json.tmp.{}", std::process::id()));
    let mut opts = std::fs::OpenOptions::new();
    opts.create(true).write(true).truncate(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let mut f = opts.open(&tmp)?;
    f.write_all(bytes)?;
    f.sync_all()?;
    std::fs::rename(&tmp, path)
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

    #[test]
    fn autopilot_schedule_defaults_and_json_roundtrip() {
        let cfg = AutopilotScheduleConfig::default();
        assert!(!cfg.enabled);
        assert_eq!(cfg.mode, AutopilotMode::PrivateLocalOnly);
        assert_eq!(cfg.trigger, ScheduleTrigger::TimeWindows);
        assert_eq!(cfg.windows.len(), 1);
        assert_eq!(cfg.windows[0].start, "03:00");
        assert_eq!(cfg.windows[0].end, "09:00");
        assert_eq!(cfg.windows[0].days.len(), 7);
        assert_eq!(cfg.windows[0].winddown_mins, 15);
        assert_eq!(cfg.timezone, "local");
        assert_eq!(cfg.idle_trigger_mins, 15);
        assert!(cfg.pause_on_user_activity);
        assert!(cfg.pause_on_game_detected);
        assert_eq!(cfg.max_gpu_vram_pct, 85);
        assert_eq!(cfg.subspace_share_policy, SubspaceSharePolicy::LocalOnly);
        assert_eq!(cfg.research_profile, "zen7");
        assert!(cfg.payout_address.is_none());
        assert!(cfg.auto_stake_mined_ai);
        assert_eq!(cfg.auto_stake_pct, 100);
        assert!(cfg.compound_si_rewards);
        assert_eq!(cfg.staking_pool, "si-at-home-mainnet");
        assert!(cfg.provide_compute);
        assert!(!cfg.provide_storage);
        assert_eq!(cfg.max_storage_gb, 50);
        assert_eq!(cfg.reward_mode, RewardMode::MineAiAndAutoStakeSi);
        assert_eq!(cfg.oss_projects, vec!["zenlm", "zoo-labs", "hanzo-oss"]);
        assert!(cfg.validate().is_ok());

        let json = serde_json::to_string(&cfg).unwrap();
        let decoded: AutopilotScheduleConfig = serde_json::from_str(&json).unwrap();
        assert_eq!(decoded, cfg);

        // Minimal JSON `{}` deserializes cleanly using defaults (forward/backward compatible).
        let from_empty: AutopilotScheduleConfig = serde_json::from_str("{}").unwrap();
        assert_eq!(from_empty, cfg);
    }

    #[test]
    fn evaluate_same_day_window_active_draining_and_outside_transitions() {
        let cfg = AutopilotScheduleConfig {
            enabled: true,
            mode: AutopilotMode::HybridResearchAndMine,
            trigger: ScheduleTrigger::TimeWindows,
            ..AutopilotScheduleConfig::default()
        };

        // 02:30 -> 30 mins until 03:00 start.
        let before = evaluate_schedule_window(&cfg, Weekday::Wed, 2 * 60 + 30, 60, false);
        assert!(!before.active);
        assert!(!before.draining);
        assert_eq!(before.reason, "outside_schedule_window");
        assert_eq!(before.next_transition_in_mins, Some(30));

        // 03:00 -> active, 345 mins until 08:45 winddown starts.
        let start = evaluate_schedule_window(&cfg, Weekday::Wed, 3 * 60, 60, false);
        assert!(start.active);
        assert!(!start.draining);
        assert_eq!(start.reason, "window_active");
        assert_eq!(start.next_transition_in_mins, Some(345));

        // 08:44 -> still active (1 min before drain).
        let pre_drain = evaluate_schedule_window(&cfg, Weekday::Wed, 8 * 60 + 44, 60, false);
        assert!(pre_drain.active);
        assert!(!pre_drain.draining);
        assert_eq!(pre_drain.next_transition_in_mins, Some(1));

        // 08:45 -> enters graceful 15-minute drain.
        let drain_start = evaluate_schedule_window(&cfg, Weekday::Wed, 8 * 60 + 45, 60, false);
        assert!(drain_start.active);
        assert!(drain_start.draining);
        assert_eq!(drain_start.reason, "window_draining");
        assert_eq!(drain_start.next_transition_in_mins, Some(15));

        // 08:59 -> final minute of drain.
        let drain_end = evaluate_schedule_window(&cfg, Weekday::Wed, 8 * 60 + 59, 60, false);
        assert!(drain_end.active);
        assert!(drain_end.draining);
        assert_eq!(drain_end.next_transition_in_mins, Some(1));

        // 09:00 -> window closed, 18h (1080 mins) until next 03:00.
        let after = evaluate_schedule_window(&cfg, Weekday::Wed, 9 * 60, 60, false);
        assert!(!after.active);
        assert!(!after.draining);
        assert_eq!(after.reason, "outside_schedule_window");
        assert_eq!(after.next_transition_in_mins, Some(18 * 60));
    }

    #[test]
    fn evaluate_overnight_wrap_around_window_across_midnight_and_weekday_boundary() {
        let cfg = AutopilotScheduleConfig {
            enabled: true,
            mode: AutopilotMode::MineAiCoin,
            trigger: ScheduleTrigger::TimeWindows,
            windows: vec![TimeWindow {
                start: "23:00".into(),
                end: "07:00".into(),
                days: vec!["mon".into()], // Monday night -> Tuesday 07:00 only
                winddown_mins: 15,
            }],
            ..AutopilotScheduleConfig::default()
        };

        // Monday 22:40 -> 20 mins until Monday 23:00.
        let mon_pre = evaluate_schedule_window(&cfg, Weekday::Mon, 22 * 60 + 40, 30, false);
        assert!(!mon_pre.active);
        assert_eq!(mon_pre.next_transition_in_mins, Some(20));

        // Monday 23:30 -> active, remaining = 450 mins, winddown = 15 -> 435 mins until drain.
        let mon_late = evaluate_schedule_window(&cfg, Weekday::Mon, 23 * 60 + 30, 30, false);
        assert!(mon_late.active);
        assert!(!mon_late.draining);
        assert_eq!(mon_late.next_transition_in_mins, Some(435));

        // Tuesday 02:00 -> STILL active (post-midnight tail of Monday's overnight window!).
        let tue_early = evaluate_schedule_window(&cfg, Weekday::Tue, 2 * 60, 30, false);
        assert!(tue_early.active);
        assert!(!tue_early.draining);
        assert_eq!(tue_early.next_transition_in_mins, Some(5 * 60 - 15));

        // Tuesday 06:50 -> draining (10 mins left until 07:00).
        let tue_drain = evaluate_schedule_window(&cfg, Weekday::Tue, 6 * 60 + 50, 30, false);
        assert!(tue_drain.active);
        assert!(tue_drain.draining);
        assert_eq!(tue_drain.reason, "window_draining");
        assert_eq!(tue_drain.next_transition_in_mins, Some(10));

        // Tuesday 07:00 -> ended; next start is next Monday 23:00 (6d + 16h = 9600 mins).
        let tue_done = evaluate_schedule_window(&cfg, Weekday::Tue, 7 * 60, 30, false);
        assert!(!tue_done.active);
        assert!(!tue_done.draining);
        assert_eq!(tue_done.next_transition_in_mins, Some(6 * 1440 + 16 * 60));

        // Wednesday 02:00 -> NOT active because Tuesday is not enabled.
        let wed_early = evaluate_schedule_window(&cfg, Weekday::Wed, 2 * 60, 30, false);
        assert!(!wed_early.active);
    }

    #[test]
    fn evaluate_game_and_user_activity_auto_pause_and_trigger_modes() {
        let mut cfg = AutopilotScheduleConfig {
            enabled: true,
            mode: AutopilotMode::AutonomousResearch,
            trigger: ScheduleTrigger::TimeWindows,
            idle_trigger_mins: 15,
            pause_on_user_activity: true,
            pause_on_game_detected: true,
            ..AutopilotScheduleConfig::default()
        };

        // Game active inside window -> paused_for_game immediately.
        let game = evaluate_schedule_window(&cfg, Weekday::Thu, 4 * 60, 60, true);
        assert!(!game.active);
        assert_eq!(game.reason, "paused_for_game");

        // User typing inside window (idle 4 mins < 15 mins) -> paused_for_user_activity.
        let typing = evaluate_schedule_window(&cfg, Weekday::Thu, 4 * 60, 4, false);
        assert!(!typing.active);
        assert_eq!(typing.reason, "paused_for_user_activity");
        assert_eq!(typing.next_transition_in_mins, Some(11));

        // Disabling pause_on_user_activity keeps window active even at 0 idle mins.
        cfg.pause_on_user_activity = false;
        let ignore_activity = evaluate_schedule_window(&cfg, Weekday::Thu, 4 * 60, 0, false);
        assert!(ignore_activity.active);
        assert_eq!(ignore_activity.reason, "window_active");

        // WhenIdle trigger waits until idle_trigger_mins.
        cfg.trigger = ScheduleTrigger::WhenIdle;
        let waiting = evaluate_schedule_window(&cfg, Weekday::Thu, 14 * 60, 5, false);
        assert!(!waiting.active);
        assert_eq!(waiting.reason, "waiting_for_idle");
        assert_eq!(waiting.next_transition_in_mins, Some(10));

        let idle_go = evaluate_schedule_window(&cfg, Weekday::Thu, 14 * 60, 15, false);
        assert!(idle_go.active);
        assert_eq!(idle_go.reason, "idle_active");

        // AlwaysOn trigger runs 24/7 when no game/activity blocks it.
        cfg.trigger = ScheduleTrigger::AlwaysOn;
        let always = evaluate_schedule_window(&cfg, Weekday::Thu, 14 * 60, 0, false);
        assert!(always.active);
        assert_eq!(always.reason, "always_on");

        // PrivateLocalOnly mode never starts autonomous research/mining.
        cfg.mode = AutopilotMode::PrivateLocalOnly;
        let priv_only = evaluate_schedule_window(&cfg, Weekday::Thu, 4 * 60, 60, false);
        assert!(!priv_only.active);
        assert_eq!(priv_only.reason, "private_local_only");
    }

    #[test]
    fn schedule_validation_enforces_all_bounds_and_hygiene() {
        let base = AutopilotScheduleConfig::default();

        // GPU VRAM % bounds: 20..=95
        for ok_pct in [20u8, 50, 85, 95] {
            let c = AutopilotScheduleConfig {
                max_gpu_vram_pct: ok_pct,
                ..base.clone()
            };
            assert!(c.validate().is_ok(), "vram {ok_pct} should be valid");
        }
        for bad_pct in [0u8, 19, 96, 100] {
            let c = AutopilotScheduleConfig {
                max_gpu_vram_pct: bad_pct,
                ..base.clone()
            };
            assert_eq!(
                c.validate().unwrap_err(),
                ScheduleValidationError::InvalidGpuVramPct(bad_pct)
            );
        }

        // Auto-stake % bounds: 0..=100
        for ok_stake in [0u8, 50, 100] {
            let c = AutopilotScheduleConfig {
                auto_stake_pct: ok_stake,
                ..base.clone()
            };
            assert!(c.validate().is_ok(), "stake {ok_stake} should be valid");
        }
        for bad_stake in [101u8, 255] {
            let c = AutopilotScheduleConfig {
                auto_stake_pct: bad_stake,
                ..base.clone()
            };
            assert_eq!(
                c.validate().unwrap_err(),
                ScheduleValidationError::InvalidAutoStakePct(bad_stake)
            );
        }

        // Storage quota bounds: 0..=16384 GiB
        for ok_gb in [0u32, 50, 16_384] {
            let c = AutopilotScheduleConfig {
                max_storage_gb: ok_gb,
                ..base.clone()
            };
            assert!(c.validate().is_ok());
        }
        let bad_gb = AutopilotScheduleConfig {
            max_storage_gb: 16_385,
            ..base.clone()
        };
        assert_eq!(
            bad_gb.validate().unwrap_err(),
            ScheduleValidationError::InvalidMaxStorageGb(16_385)
        );

        // OSS projects validation
        let bad_proj = AutopilotScheduleConfig {
            oss_projects: vec!["valid-slug".into(), "../bad/path".into()],
            ..base.clone()
        };
        assert!(matches!(
            bad_proj.validate().unwrap_err(),
            ScheduleValidationError::InvalidOssProjects(_)
        ));

        // Payout wallet address validation
        let good_wallet = AutopilotScheduleConfig {
            payout_address: Some("hanzo1qxy2kgdygjrsqtzq2n0yrf2493p83kkfjhx0wlh".into()),
            ..base.clone()
        };
        assert!(good_wallet.validate().is_ok());

        let bad_wallet = AutopilotScheduleConfig {
            payout_address: Some("sk-secret-key-not-a-wallet".into()),
            ..base.clone()
        };
        assert_eq!(
            bad_wallet.validate().unwrap_err(),
            ScheduleValidationError::InvalidPayoutAddress
        );

        // Bad HH:MM and excessive winddown
        let bad_time = AutopilotScheduleConfig {
            windows: vec![TimeWindow {
                start: "25:00".into(),
                end: "09:00".into(),
                days: vec!["mon".into()],
                winddown_mins: 15,
            }],
            ..base.clone()
        };
        assert!(matches!(
            bad_time.validate().unwrap_err(),
            ScheduleValidationError::InvalidTimeFormat { .. }
        ));

        let bad_winddown = AutopilotScheduleConfig {
            windows: vec![TimeWindow {
                start: "03:00".into(),
                end: "03:10".into(),
                days: vec!["mon".into()],
                winddown_mins: 10,
            }],
            ..base
        };
        assert!(matches!(
            bad_winddown.validate().unwrap_err(),
            ScheduleValidationError::InvalidWinddownMins { .. }
        ));
    }

    #[test]
    fn schedule_store_atomic_persistence_pause_resume_and_receipt_accounting() {
        let dir = tempfile::tempdir().unwrap();
        let store = SiAtHomeScheduleStore::in_dir(dir.path());

        let cfg = AutopilotScheduleConfig {
            enabled: true,
            mode: AutopilotMode::HybridResearchAndMine,
            trigger: ScheduleTrigger::TimeWindows,
            max_gpu_vram_pct: 80,
            subspace_share_policy: SubspaceSharePolicy::PublicUniformSubspace,
            research_profile: "zen8".into(),
            payout_address: Some("0x71C7656EC7ab88b098defB751B7401B5f6d8976F".into()),
            auto_stake_mined_ai: true,
            auto_stake_pct: 80,
            compound_si_rewards: true,
            staking_pool: "si-at-home-mainnet".into(),
            provide_compute: true,
            provide_storage: true,
            max_storage_gb: 250,
            reward_mode: RewardMode::SplitCreditsAndAi,
            oss_projects: vec!["zenlm".into(), "zoo-labs".into()],
            ..AutopilotScheduleConfig::default()
        };
        store.save_config(&cfg).unwrap();

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(store.config_path())
                .unwrap()
                .permissions()
                .mode()
                & 0o777;
            assert_eq!(mode, 0o600);
        }

        // Fresh handle reads exact config and zeroed accounting (never fabricated).
        let fresh = SiAtHomeScheduleStore::in_dir(dir.path());
        assert_eq!(fresh.load_config(), cfg);
        let snap = fresh.snapshot_at(Weekday::Mon, 4 * 60, 30, false);
        assert!(snap.evaluation.active);
        assert_eq!(snap.accounting.ai_mined_epoch, 0);
        assert_eq!(snap.accounting.ai_auto_staked_total, 0);
        assert_eq!(snap.accounting.si_mined_total, 0);
        assert_eq!(snap.accounting.verified_deltas_accepted, 0);

        // Recording a real verified NullspaceDeltaStep receipt credits accounting deterministically.
        let receipt = PouiWorkReceipt::new_sealed(
            "node-desktop-01",
            "0x71C7656EC7ab88b098defB751B7401B5f6d8976F",
            WorkClass::NullspaceDeltaStep,
            sha(51),
            sha(52),
            sha(53),
            1_000,
            2,
            sha(54),
            true,
        )
        .unwrap();
        let expected_reward = receipt.compute_ai_coin_micro_units(); // 4_000 + 20_000 = 24_000
        assert_eq!(expected_reward, 24_000);
        let acct = fresh.record_verified_receipt(&receipt).unwrap();
        assert_eq!(acct.ai_mined_epoch, 24_000);
        assert_eq!(acct.ai_auto_staked_total, 19_200); // 80% auto-staked
        assert_eq!(acct.verified_deltas_accepted, 1);

        // Pause and resume persist across store handles.
        fresh.pause(Some("user override".into())).unwrap();
        let paused = SiAtHomeScheduleStore::in_dir(dir.path())
            .snapshot_at(Weekday::Mon, 4 * 60, 30, false);
        assert!(paused.manual_paused);
        assert!(!paused.evaluation.active);
        assert_eq!(paused.evaluation.reason, "manually_paused");

        fresh.resume().unwrap();
        let resumed = SiAtHomeScheduleStore::in_dir(dir.path())
            .snapshot_at(Weekday::Mon, 4 * 60, 30, false);
        assert!(!resumed.manual_paused);
        assert!(resumed.evaluation.active);
    }

    #[test]
    fn resource_commit_config_validation_bounds_and_summary_badge() {
        let def = ResourceCommitConfig::default();
        assert_eq!(def.max_gpu_vram_pct, 85);
        assert_eq!(def.max_gpu_compute_pct, 80);
        assert_eq!(def.max_cpu_cores, 0);
        assert_eq!(def.max_ram_gb, 0);
        assert_eq!(def.max_storage_gb, 50);
        assert_eq!(def.max_upload_mbps, 0);
        assert_eq!(def.max_download_mbps, 0);
        assert_eq!(def.max_hours_per_day, 6.0);
        assert!(def.pause_on_battery);
        assert!(def.validate().is_ok());
        assert_eq!(
            def.summary_badge(),
            "85% VRAM · 80% GPU · 50 GB storage · 6h/day cap"
        );

        // 0% VRAM is permitted in ResourceCommitConfig (CPU/storage-only contribution).
        let cpu_only = ResourceCommitConfig {
            max_gpu_vram_pct: 0,
            max_gpu_compute_pct: 0,
            max_cpu_cores: 4,
            max_ram_gb: 16,
            max_storage_gb: 100,
            max_upload_mbps: 50,
            max_download_mbps: 100,
            max_hours_per_day: 4.5,
            pause_on_battery: true,
        };
        assert!(cpu_only.validate().is_ok());
        assert_eq!(
            cpu_only.summary_badge(),
            "0% VRAM · 0% GPU · 100 GB storage · 4.5h/day cap"
        );

        // Out-of-bounds checks.
        let bad_vram = ResourceCommitConfig {
            max_gpu_vram_pct: 96,
            ..def.clone()
        };
        assert_eq!(
            bad_vram.validate().unwrap_err(),
            ScheduleValidationError::InvalidResourceGpuVramPct(96)
        );

        let bad_compute = ResourceCommitConfig {
            max_gpu_compute_pct: 101,
            ..def.clone()
        };
        assert_eq!(
            bad_compute.validate().unwrap_err(),
            ScheduleValidationError::InvalidResourceGpuComputePct(101)
        );

        let bad_storage = ResourceCommitConfig {
            max_storage_gb: 16_385,
            ..def.clone()
        };
        assert_eq!(
            bad_storage.validate().unwrap_err(),
            ScheduleValidationError::InvalidMaxStorageGb(16_385)
        );

        for bad_hours in [-0.5_f32, 24.5_f32, f32::NAN, f32::INFINITY] {
            let bad_h = ResourceCommitConfig {
                max_hours_per_day: bad_hours,
                ..def.clone()
            };
            assert_eq!(
                bad_h.validate().unwrap_err(),
                ScheduleValidationError::InvalidMaxHoursPerDay
            );
        }
    }

    #[test]
    fn anonymous_learning_booster_dp_epsilon_validation_and_free_tier_multiplier() {
        // Default: share_anonymous_learnings is strictly false, dp_epsilon is 4.0.
        let base = AutopilotScheduleConfig::default();
        assert!(!base.share_anonymous_learnings);
        assert_eq!(base.anonymous_dp_epsilon, 4.0);

        // Zero compute, zero storage, zero anonymous sharing -> 1.0x baseline.
        let zero_contrib = AutopilotScheduleConfig {
            provide_compute: false,
            provide_storage: false,
            share_anonymous_learnings: false,
            ..base.clone()
        };
        assert_eq!(zero_contrib.effective_free_tier_multiplier(), 1.0);

        // Non-mining / zero-wallet Free Plan user opts into anonymous PII-scrubbed learning sharing -> 1.5x.
        let anon_only = AutopilotScheduleConfig {
            reward_mode: RewardMode::FreePlanHigherLimits,
            provide_compute: false,
            provide_storage: false,
            payout_address: None,
            share_anonymous_learnings: true,
            anonymous_dp_epsilon: 2.0,
            ..base.clone()
        };
        assert!(anon_only.validate().is_ok());
        assert_eq!(anon_only.effective_free_tier_multiplier(), 1.5);

        // Combined anonymous + default compute (80% GPU, 6h -> +0.80) + 50 GB storage (+0.25) = 2.55x.
        let combined = AutopilotScheduleConfig {
            provide_compute: true,
            provide_storage: true,
            share_anonymous_learnings: true,
            ..base.clone()
        };
        assert_eq!(combined.effective_free_tier_multiplier(), 2.55);

        // Maxed out is capped transparently at 4.0x.
        let maxed = AutopilotScheduleConfig {
            provide_compute: true,
            provide_storage: true,
            max_storage_gb: 2_000,
            share_anonymous_learnings: true,
            resources: ResourceCommitConfig {
                max_gpu_compute_pct: 100,
                max_hours_per_day: 24.0,
                max_storage_gb: 2_000,
                ..ResourceCommitConfig::default()
            },
            ..base.clone()
        };
        assert_eq!(maxed.effective_free_tier_multiplier(), MAX_FREE_TIER_MULTIPLIER);

        // DP epsilon bounds validation: 0.1..=16.0.
        for ok_eps in [0.1_f32, 1.0, 4.0, 16.0] {
            let c = AutopilotScheduleConfig {
                anonymous_dp_epsilon: ok_eps,
                ..base.clone()
            };
            assert!(c.validate().is_ok(), "epsilon {ok_eps} should be valid");
        }
        for bad_eps in [0.0_f32, 0.05, 16.1, -1.0, f32::NAN, f32::INFINITY] {
            let c = AutopilotScheduleConfig {
                anonymous_dp_epsilon: bad_eps,
                ..base.clone()
            };
            assert_eq!(
                c.validate().unwrap_err(),
                ScheduleValidationError::InvalidAnonymousDpEpsilon
            );
        }
    }

    #[test]
    fn open_ai_protocol_meter_exact_itemized_math_and_fail_closed_anti_spoofing() {
        let rates = MarketRateSchedule {
            gpu_effective_tflops_hr_usd: 0.025,
            gpu_vram_gb_hr_usd: 0.008,
            cpu_vcore_hr_usd: 0.015,
            npu_tops_hr_usd: 0.004,
            ram_gb_hr_usd: 0.003,
            storage_gb_month_usd: 0.023,
            disk_io_gb_usd: 0.001,
            bandwidth_egress_gb_usd: 0.020,
            ai_coin_usd_rate: 2.0, // $2.00 per AI Coin
            ..MarketRateSchedule::default()
        };

        let usage = ResourceUsageReceipt {
            gpu_effective_tflops_hr: 40.0, // 40 * 0.025 = 1.000
            gpu_vram_gb_hr: 25.0,          // 25 * 0.008 = 0.200 -> gpu = 1.200
            cpu_vcore_hr: 8.0,             // 8 * 0.015 = 0.120
            npu_tops_hr: 50.0,             // 50 * 0.004 = 0.200
            ram_gb_hr: 32.0,               // 32 * 0.003 = 0.096
            storage_gb_month: 100.0,       // 100 * 0.023 = 2.300 (if Merkle verified)
            storage_merkle_proof_verified: true,
            disk_io_gb: 10.0,              // 10 * 0.001 = 0.010
            bandwidth_egress_gb: 5.0,      // 5 * 0.020 = 0.100
        };

        // 1. Fail-closed anti-spoofing: poui_verified_ratio == 0.0 MUST yield zero payout everywhere!
        let zero = calculate_fair_market_payout(&usage, &rates, 0.0);
        assert_eq!(zero.total_usd, 0.0);
        assert_eq!(zero.total_ai_coin, 0.0);
        assert_eq!(zero.total_ai_micro_units, 0);
        assert_eq!(zero.gpu_usd, 0.0);
        assert_eq!(zero.storage_usd, 0.0);

        // Negative or NaN verified ratio also fails closed to 0.
        assert_eq!(calculate_fair_market_payout(&usage, &rates, -0.5).total_usd, 0.0);
        assert_eq!(calculate_fair_market_payout(&usage, &rates, f64::NAN).total_usd, 0.0);

        // 2. Full PoUI verification (ratio = 1.0): exact itemized math.
        let full = calculate_fair_market_payout(&usage, &rates, 1.0);
        assert_eq!(full.gpu_usd, 1.2);
        assert_eq!(full.cpu_usd, 0.12);
        assert_eq!(full.npu_usd, 0.2);
        assert_eq!(full.ram_usd, 0.096);
        assert_eq!(full.storage_usd, 2.3);
        assert_eq!(full.io_usd, 0.01);
        assert_eq!(full.bandwidth_usd, 0.1);
        assert_eq!(full.total_usd, 4.026);
        assert_eq!(full.total_ai_coin, 2.013);
        assert_eq!(full.total_ai_micro_units, 2_013_000);

        // 3. Unverified storage Merkle proof zeroes ONLY storage_usd.
        let unverified_storage = ResourceUsageReceipt {
            storage_merkle_proof_verified: false,
            ..usage.clone()
        };
        let no_storage = calculate_fair_market_payout(&unverified_storage, &rates, 1.0);
        assert_eq!(no_storage.storage_usd, 0.0);
        assert_eq!(no_storage.total_usd, 1.726);

        // 4. OpenAiProtocolMeter splits auto-staked AI & credit offset cleanly.
        let split_cfg = AutopilotScheduleConfig {
            reward_mode: RewardMode::SplitCreditsAndAi,
            auto_stake_mined_ai: true,
            auto_stake_pct: 80,
            ..AutopilotScheduleConfig::default()
        };
        let meter = OpenAiProtocolMeter::new(rates, split_cfg);
        let split = meter.meter_receipt(&usage, 1.0);
        assert_eq!(split.credit_offset_usd, 2.013); // 50% of $4.026
        assert_eq!(split.total_ai_coin, 1.0065); // 50% of 2.013 AI
        assert_eq!(split.auto_staked_ai_coin, 0.8052); // 80% of 1.0065 AI
        assert_eq!(split.liquid_ai_coin, 0.2013); // 20% liquid
    }
}
