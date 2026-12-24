// Copyright (C) 2026, Hanzo AI, Inc. All rights reserved.
// SPDX-License-Identifier: BSD-3-Clause-Eco

//! HIP-0310 / ZIP-0095 Pillars IV & V: 7-Resource Fair Market-Rate Oracle Economics,
//! Symmetric 1:1 Scientific Discovery/Falsification Credit, Daily `AI -> Auto-Stake -> SI`
//! Compounding Split, and the 3-Axis Opt-In Free Plan Constitution with Follow-the-Sun
//! Multi-Timezone UTC Scheduling.
//!
//! Pure Rust with zero new crate dependencies: uses `sha2::Sha256`, `hex`, and `serde`
//! already pinned in `daemon/Cargo.toml`.

#![deny(warnings)]

use ring::digest as ring_digest;
use serde::{Deserialize, Serialize};

/// Canonical schema version for the HIP-0310 / ZIP-0095 7-resource oracle rate schedule.
pub const SCHEMA_VERSION: &str = "hanzo-open-ai-market-rates/v1";

/// Joint protocol standards identifier.
pub const PROTOCOL_ID: &str = "HIP-0310/ZIP-0095";

/// Integer micro-units per `1 $AI` (`1 AI = 1_000_000 micro-units`).
pub const MICRO_UNITS_PER_AI: u64 = 1_000_000;

/// Reference GPU throughput in tokens/sec for the baseline GPU VRAM-GB-hr rate.
pub const GPU_REF_TOK_S: f64 = 100.0;

/// Lower clamp bound for the GPU throughput multiplier (`0.25x`).
pub const GPU_THROUGHPUT_MULT_MIN: f64 = 0.25;

/// Upper clamp bound for the GPU throughput multiplier (`4.0x`).
pub const GPU_THROUGHPUT_MULT_MAX: f64 = 4.0;

/// Constitutional per-epoch oracle rate-of-change clamp (`±15%`).
pub const ORACLE_MAX_EPOCH_DELTA_FRAC: f64 = 0.15;

/// Floating-point boundary tolerance so exact `±15%` updates are not rejected by binary roundoff.
const ORACLE_DELTA_EPS: f64 = 1e-12;

/// Constitutionally fixed 1:1 parity ratio between verified falsifications and confirmed discoveries.
pub const FALSIFICATION_TO_DISCOVERY_RATIO: f64 = 1.0;

/// Default ecosystem commons OSS project allowlist for Axis 2 storage pinning.
pub const DEFAULT_OSS_PROJECTS: [&str; 3] = ["zenlm", "zoo-labs", "hanzo-oss"];

/// Default local overnight window start minute (`03:00` = `180`).
pub const DEFAULT_OVERNIGHT_START_MIN: u16 = 180;

/// Default local overnight window end minute (`09:00` = `540`).
pub const DEFAULT_OVERNIGHT_END_MIN: u16 = 540;

/// Default graceful checkpoint drain lead time before window end (`15` minutes).
pub const DEFAULT_WINDDOWN_MINS: u16 = 15;

/// Total minutes in one UTC day (`24 * 60`).
pub const MINUTES_PER_DAY: u16 = 1_440;

/// Minimum supported timezone UTC offset in minutes (`UTC-12:00`).
pub const MIN_UTC_OFFSET_MINS: i16 = -720;

/// Maximum supported timezone UTC offset in minutes (`UTC+14:00`).
pub const MAX_UTC_OFFSET_MINS: i16 = 840;

/// Domain separation prefix for Axis 1 ephemeral anonymous batch IDs.
const ANON_BATCH_DOMAIN: &[u8] = b"hanzo:hip0310:anon-batch:v1\0";

/// HIP-0310 §6.1 7-Resource Fair Market-Rate Oracle Schedule (`hanzo-open-ai-market-rates/v1`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct MarketRateSchedule {
    pub schema_version: String,
    /// GPU VRAM-GB-hr rate in USD at `100.0 tok/s` reference throughput.
    pub gpu_usd_per_vram_gb_hr: f64,
    /// Reference GPU throughput in tokens/sec (default `100.0`).
    pub gpu_ref_tok_s: f64,
    /// Committed logical CPU core-hr rate in USD.
    pub cpu_usd_per_core_hr: f64,
    /// Verified NPU / matrix-engine device-hr rate in USD.
    pub npu_usd_per_device_hr: f64,
    /// Committed system RAM GB-hr rate in USD.
    pub ram_usd_per_gb_hr: f64,
    /// Pinned OSS storage GB-day rate in USD (verified via BLAKE3 Merkle proofs).
    pub storage_usd_per_gb_day: f64,
    /// Verified checkpoint/dataset streaming disk I/O rate in USD per TB.
    pub disk_io_usd_per_tb: f64,
    /// Verified delta/shard egress bandwidth rate in USD per GB.
    pub bandwidth_usd_per_gb: f64,
    /// Constitutionally fixed 1:1 ratio (`1.0`) between verified falsifications and discoveries.
    pub falsification_to_discovery_ratio: f64,
}

impl Default for MarketRateSchedule {
    fn default() -> Self {
        Self {
            schema_version: SCHEMA_VERSION.to_string(),
            gpu_usd_per_vram_gb_hr: 0.025,
            gpu_ref_tok_s: GPU_REF_TOK_S,
            cpu_usd_per_core_hr: 0.012,
            npu_usd_per_device_hr: 0.080,
            ram_usd_per_gb_hr: 0.0025,
            storage_usd_per_gb_day: 0.0008,
            disk_io_usd_per_tb: 0.050,
            bandwidth_usd_per_gb: 0.015,
            falsification_to_discovery_ratio: FALSIFICATION_TO_DISCOVERY_RATIO,
        }
    }
}

/// Measured physical resource consumption over a settlement period across all 7 dimensions.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct ResourceUsage {
    /// Verified active compute hours in the settlement period (`h_act`).
    pub active_hours: f64,
    /// Committed GPU VRAM in GB (`V_commit`).
    pub committed_vram_gb: f64,
    /// Effective verified throughput in tokens/sec (`tau_eff`).
    pub effective_tok_s: f64,
    /// Committed logical CPU cores (`N_cores`).
    pub committed_cpu_cores: f64,
    /// Number of active NPU / tensor accelerator devices (`0.0`, `1.0`, ...).
    pub npu_devices: f64,
    /// Committed system RAM in GB (`M_ram`).
    pub committed_ram_gb: f64,
    /// Allocated OSS storage pinned in GB (`S_alloc`, verified via BLAKE3 challenges).
    pub allocated_storage_gb: f64,
    /// Verified disk streaming I/O in TB (`D_TB`).
    pub disk_io_tb: f64,
    /// Reported delta/shard egress in GB (`B_GB`).
    pub egress_gb: f64,
    /// Declared upload bandwidth cap in Mbps (`max_upload_mbps`).
    pub max_upload_mbps: f64,
}

/// Per-resource and total payout breakdown produced by [`MarketRateSchedule::compute_fair_payout`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct FairPayoutBreakdown {
    pub gpu_usd: f64,
    pub cpu_usd: f64,
    pub npu_usd: f64,
    pub ram_usd: f64,
    pub storage_usd: f64,
    pub disk_io_usd: f64,
    pub bandwidth_usd: f64,
    /// Effective GPU throughput multiplier clamped to `[0.25, 4.0]`.
    pub gpu_throughput_multiplier: f64,
    /// Egress GB actually credited after applying `max_upload_mbps * active_hours * 3600 / 8000`.
    pub capped_egress_gb: f64,
    /// Sum of the 7 resource USD terms prior to applying `w_PoUI`.
    pub raw_total_usd: f64,
    /// Binary Proof-of-Useful-Intelligence weight (`0` or `1`).
    pub poui_weight: u8,
    /// Final verified payout in USD (`raw_total_usd * poui_weight`).
    pub verified_total_usd: f64,
    /// Final verified payout converted to integer `$AI` micro-units (`1 AI = 1_000_000`).
    pub ai_micro_units: u64,
}

impl FairPayoutBreakdown {
    fn zero() -> Self {
        Self {
            gpu_usd: 0.0,
            cpu_usd: 0.0,
            npu_usd: 0.0,
            ram_usd: 0.0,
            storage_usd: 0.0,
            disk_io_usd: 0.0,
            bandwidth_usd: 0.0,
            gpu_throughput_multiplier: 0.0,
            capped_egress_gb: 0.0,
            raw_total_usd: 0.0,
            poui_weight: 0,
            verified_total_usd: 0.0,
            ai_micro_units: 0,
        }
    }
}

impl MarketRateSchedule {
    /// Validate a proposed epoch oracle update against `self`.
    ///
    /// Fail-closed invariants:
    /// - `proposed.schema_version` must equal [`SCHEMA_VERSION`].
    /// - All 7 resource rates (on both `self` and `proposed`) and `gpu_ref_tok_s` must be
    ///   strictly positive and finite (`> 0.0 && is_finite()`).
    /// - Each of the 7 resource rates must stay within `±15%` per epoch relative to `self`.
    /// - `falsification_to_discovery_ratio` is constitutionally fixed at `1.0` (exact 1:1 parity).
    pub fn validate_oracle_update(&self, proposed: &MarketRateSchedule) -> Result<(), String> {
        if proposed.schema_version != SCHEMA_VERSION {
            return Err(format!(
                "invalid schema_version '{}': expected '{SCHEMA_VERSION}'",
                proposed.schema_version
            ));
        }

        if !self.gpu_ref_tok_s.is_finite() || self.gpu_ref_tok_s <= 0.0 {
            return Err("current gpu_ref_tok_s must be positive and finite".into());
        }
        if !proposed.gpu_ref_tok_s.is_finite() || proposed.gpu_ref_tok_s <= 0.0 {
            return Err("proposed gpu_ref_tok_s must be positive and finite".into());
        }

        if !proposed.falsification_to_discovery_ratio.is_finite()
            || (proposed.falsification_to_discovery_ratio - FALSIFICATION_TO_DISCOVERY_RATIO).abs()
                > ORACLE_DELTA_EPS
        {
            return Err(format!(
                "falsification_to_discovery_ratio must remain fixed at 1.0 (got {})",
                proposed.falsification_to_discovery_ratio
            ));
        }

        let rate_pairs: [(&str, f64, f64); 7] = [
            (
                "gpu_usd_per_vram_gb_hr",
                self.gpu_usd_per_vram_gb_hr,
                proposed.gpu_usd_per_vram_gb_hr,
            ),
            (
                "cpu_usd_per_core_hr",
                self.cpu_usd_per_core_hr,
                proposed.cpu_usd_per_core_hr,
            ),
            (
                "npu_usd_per_device_hr",
                self.npu_usd_per_device_hr,
                proposed.npu_usd_per_device_hr,
            ),
            (
                "ram_usd_per_gb_hr",
                self.ram_usd_per_gb_hr,
                proposed.ram_usd_per_gb_hr,
            ),
            (
                "storage_usd_per_gb_day",
                self.storage_usd_per_gb_day,
                proposed.storage_usd_per_gb_day,
            ),
            (
                "disk_io_usd_per_tb",
                self.disk_io_usd_per_tb,
                proposed.disk_io_usd_per_tb,
            ),
            (
                "bandwidth_usd_per_gb",
                self.bandwidth_usd_per_gb,
                proposed.bandwidth_usd_per_gb,
            ),
        ];

        for (name, current, next) in rate_pairs {
            if !current.is_finite() || current <= 0.0 {
                return Err(format!(
                    "current rate {name} must be positive and finite (got {current})"
                ));
            }
            if !next.is_finite() || next <= 0.0 {
                return Err(format!(
                    "proposed rate {name} must be positive and finite (got {next})"
                ));
            }
            let rel_delta = (next - current).abs() / current;
            if !rel_delta.is_finite() || rel_delta > ORACLE_MAX_EPOCH_DELTA_FRAC + ORACLE_DELTA_EPS
            {
                return Err(format!(
                    "oracle update for {name} exceeds +/-15% per-epoch clamp (current={current}, proposed={next}, delta={:.4}%)",
                    rel_delta * 100.0
                ));
            }
        }

        Ok(())
    }

    /// Compute the 7-resource fair market-rate payout and convert to `$AI` micro-units.
    ///
    /// Fail-closed rules (HIP-0310 §6.2):
    /// - Any non-finite or negative usage field, non-positive rate, or non-positive/non-finite
    ///   `ai_usd_price` yields a zero breakdown (`poui_weight = 0`, `ai_micro_units = 0`).
    /// - Whenever `!poui_verified` OR `(active_hours == 0.0 && allocated_storage_gb == 0.0)`,
    ///   `w_PoUI = 0` so `verified_total_usd = 0.0` and `ai_micro_units = 0`.
    #[inline]
    pub fn compute_fair_payout(
        &self,
        usage: &ResourceUsage,
        poui_verified: bool,
        ai_usd_price: f64,
    ) -> FairPayoutBreakdown {
        const MBPS_HR_TO_GB: f64 = 3600.0 / 8000.0;

        #[inline(always)]
        fn pos_finite(x: f64) -> bool {
            x.is_finite() & (x > 0.0)
        }

        #[inline(always)]
        fn nonneg_finite(x: f64) -> bool {
            x.is_finite() & (x >= 0.0)
        }

        // Branchless single-check validation over all 8 rates, 10 usage dimensions, and price.
        let all_valid = pos_finite(self.gpu_usd_per_vram_gb_hr)
            & pos_finite(self.gpu_ref_tok_s)
            & pos_finite(self.cpu_usd_per_core_hr)
            & pos_finite(self.npu_usd_per_device_hr)
            & pos_finite(self.ram_usd_per_gb_hr)
            & pos_finite(self.storage_usd_per_gb_day)
            & pos_finite(self.disk_io_usd_per_tb)
            & pos_finite(self.bandwidth_usd_per_gb)
            & pos_finite(ai_usd_price)
            & nonneg_finite(usage.active_hours)
            & nonneg_finite(usage.committed_vram_gb)
            & nonneg_finite(usage.effective_tok_s)
            & nonneg_finite(usage.committed_cpu_cores)
            & nonneg_finite(usage.npu_devices)
            & nonneg_finite(usage.committed_ram_gb)
            & nonneg_finite(usage.allocated_storage_gb)
            & nonneg_finite(usage.disk_io_tb)
            & nonneg_finite(usage.egress_gb)
            & nonneg_finite(usage.max_upload_mbps);

        if !all_valid {
            return FairPayoutBreakdown::zero();
        }

        let h = usage.active_hours;
        let gpu_throughput_multiplier = (usage.effective_tok_s / self.gpu_ref_tok_s)
            .clamp(GPU_THROUGHPUT_MULT_MIN, GPU_THROUGHPUT_MULT_MAX);
        let gpu_usd =
            usage.committed_vram_gb * h * self.gpu_usd_per_vram_gb_hr * gpu_throughput_multiplier;
        let cpu_usd = usage.committed_cpu_cores * h * self.cpu_usd_per_core_hr;
        let npu_usd = usage.npu_devices * h * self.npu_usd_per_device_hr;
        let ram_usd = usage.committed_ram_gb * h * self.ram_usd_per_gb_hr;
        let storage_usd = usage.allocated_storage_gb * self.storage_usd_per_gb_day;
        let disk_io_usd = usage.disk_io_tb * self.disk_io_usd_per_tb;

        let max_egress_gb = usage.max_upload_mbps * h * MBPS_HR_TO_GB;
        let capped_egress_gb = usage.egress_gb.min(max_egress_gb);
        let bandwidth_usd = capped_egress_gb * self.bandwidth_usd_per_gb;

        let raw_total_usd =
            gpu_usd + cpu_usd + npu_usd + ram_usd + storage_usd + disk_io_usd + bandwidth_usd;
        if !raw_total_usd.is_finite() {
            return FairPayoutBreakdown::zero();
        }

        let is_idle = (h == 0.0) & (usage.allocated_storage_gb == 0.0);
        let poui_weight: u8 = u8::from(poui_verified & !is_idle);

        let verified_total_usd = if poui_weight == 0 { 0.0 } else { raw_total_usd };

        let ai_micro_units = if (poui_weight == 0) | (verified_total_usd <= 0.0) {
            0
        } else {
            let micros_f64 = (verified_total_usd / ai_usd_price) * (MICRO_UNITS_PER_AI as f64);
            if !micros_f64.is_finite() || micros_f64 <= 0.0 {
                0
            } else if micros_f64 >= u64::MAX as f64 {
                u64::MAX
            } else {
                micros_f64.round() as u64
            }
        };

        FairPayoutBreakdown {
            gpu_usd,
            cpu_usd,
            npu_usd,
            ram_usd,
            storage_usd,
            disk_io_usd,
            bandwidth_usd,
            gpu_throughput_multiplier,
            capped_egress_gb,
            raw_total_usd,
            poui_weight,
            verified_total_usd,
            ai_micro_units,
        }
    }
}

/// Verified empirical scientific outcome recorded at strict 1:1 credit parity (HIP-0310 §6.4).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ScientificOutcome {
    /// Reproducible blind-holdout / capability gain confirmed by execution receipt.
    ConfirmedImprovement,
    /// Reproducible negative result / falsification confirmed by execution receipt.
    VerifiedFalsification,
}

/// Symmetric 1:1 Scientific Discovery Credit ledger (`Credit(falsification) == Credit(discovery) == 1`).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct DiscoveryCreditLedger {
    pub discovery_credits: u64,
    pub falsification_credits: u64,
}

impl DiscoveryCreditLedger {
    /// Create an empty discovery credit ledger.
    pub fn new() -> Self {
        Self::default()
    }

    /// Record a verified scientific outcome, awarding exact `1` credit at 1:1 parity.
    #[inline]
    pub fn record(&mut self, kind: ScientificOutcome) -> u64 {
        match kind {
            ScientificOutcome::ConfirmedImprovement => {
                self.discovery_credits = self.discovery_credits.saturating_add(1);
            }
            ScientificOutcome::VerifiedFalsification => {
                self.falsification_credits = self.falsification_credits.saturating_add(1);
            }
        }
        1
    }

    /// Total symmetric scientific credits accrued across confirmed improvements and falsifications.
    #[inline]
    pub fn total_credits(&self) -> u64 {
        self.discovery_credits
            .saturating_add(self.falsification_credits)
    }

    /// Constitutional credit weight per verified outcome (strictly `1` for both kinds).
    pub const fn credit_weight(_kind: ScientificOutcome) -> u64 {
        1
    }
}

/// Exact zero-dust daily `AI -> Auto-Stake -> SI` compounding split (HIP-0310 §6.5).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct AutoStakeSplit {
    pub net_ai_micro_units: u64,
    pub auto_stake_pct: u8,
    pub staked_for_si_micro_units: u64,
    pub liquid_ai_micro_units: u64,
}

/// Split net daily earned `$AI` micro-units into `$SI` auto-stake vault and liquid `$AI`
/// with zero dust loss (`staked_for_si_micro_units + liquid_ai_micro_units == net_ai_micro_units`).
///
/// Fails closed if `auto_stake_pct > 100`.
#[inline]
pub fn split_daily_auto_stake(
    net_ai_micro_units: u64,
    auto_stake_pct: u8,
) -> Result<AutoStakeSplit, String> {
    if auto_stake_pct > 100 {
        return Err(format!(
            "invalid auto_stake_pct {auto_stake_pct}: must be within 0..=100"
        ));
    }
    let pct = u64::from(auto_stake_pct);
    // Exact 64-bit arithmetic matching `((u128::from(net) * u128::from(pct)) / 100) as u64`
    // for every `net: u64` and `pct: 0..=100` without invoking 128-bit `__udivti3`.
    let staked_for_si_micro_units = if net_ai_micro_units <= u64::MAX / 100 {
        (net_ai_micro_units * pct) / 100
    } else {
        let q = net_ai_micro_units / 100;
        let r = net_ai_micro_units % 100;
        q * pct + (r * pct) / 100
    };
    let liquid_ai_micro_units = net_ai_micro_units - staked_for_si_micro_units;
    Ok(AutoStakeSplit {
        net_ai_micro_units,
        auto_stake_pct,
        staked_for_si_micro_units,
        liquid_ai_micro_units,
    })
}

/// 3-Axis Explicit Opt-In Free Plan Constitution reward mode (HIP-0310 §7).
///
/// Defaults strictly to [`RewardMode::Off`] — participation is never silently enabled.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RewardMode {
    /// Strictly disabled (default: explicit opt-in required).
    #[default]
    Off,
    /// Axis 1: anonymous local PII-scrubbed DP learning for higher free-plan limits; zero wallet/mining.
    FreePlanHigherLimits,
    /// Axis 2: user-committed idle compute and/or OSS storage pinning for fair-market platform credits.
    FreePlanCredits,
    /// Axis 3: scheduled PoUI compute + storage earning `$AI` with daily `AI -> Auto-Stake -> SI`.
    MineAiAndAutoStakeSi,
    /// Axis 3 hybrid: split verified PoUI earnings between platform credits and `$AI -> $SI`.
    SplitCreditsAndAi,
}

impl RewardMode {
    /// Returns `true` iff this reward mode requires binding a Hanzo L1 (`36963`) payout wallet.
    ///
    /// Strictly `false` for `Off`, `FreePlanHigherLimits` (Axis 1), and `FreePlanCredits` (Axis 2);
    /// `true` for `MineAiAndAutoStakeSi` and `SplitCreditsAndAi` (Axis 3).
    pub const fn wallet_required(&self) -> bool {
        match self {
            Self::Off | Self::FreePlanHigherLimits | Self::FreePlanCredits => false,
            Self::MineAiAndAutoStakeSi | Self::SplitCreditsAndAi => true,
        }
    }

    /// Canonical snake_case identifier.
    pub const fn as_str(&self) -> &'static str {
        match self {
            Self::Off => "off",
            Self::FreePlanHigherLimits => "free_plan_higher_limits",
            Self::FreePlanCredits => "free_plan_credits",
            Self::MineAiAndAutoStakeSi => "mine_ai_and_auto_stake_si",
            Self::SplitCreditsAndAi => "split_credits_and_ai",
        }
    }
}

const HEX_LOWER: &[u8; 16] = b"0123456789abcdef";

/// Derive a one-way ephemeral Axis 1 anonymous batch identifier `"anon-<16-hex>"` using SHA-256,
/// stripping any persistent `node_id` / `owner_id` before upstream DP aggregation (HIP-0310 §7.1).
pub fn ephemeral_anon_batch_id(salt: &[u8], batch_sha256: &[u8; 32], nonce: u64) -> String {
    const FIXED_OVERHEAD: usize = ANON_BATCH_DOMAIN.len() + 8 + 32 + 8;
    let total_len = FIXED_OVERHEAD.saturating_add(salt.len());
    let digest = if total_len <= 256 {
        let mut buf = [0u8; 256];
        let mut pos = 0usize;
        buf[pos..pos + ANON_BATCH_DOMAIN.len()].copy_from_slice(ANON_BATCH_DOMAIN);
        pos += ANON_BATCH_DOMAIN.len();
        buf[pos..pos + 8].copy_from_slice(&(salt.len() as u64).to_be_bytes());
        pos += 8;
        buf[pos..pos + salt.len()].copy_from_slice(salt);
        pos += salt.len();
        buf[pos..pos + 32].copy_from_slice(batch_sha256);
        pos += 32;
        buf[pos..pos + 8].copy_from_slice(&nonce.to_be_bytes());
        pos += 8;
        ring_digest::digest(&ring_digest::SHA256, &buf[..pos])
    } else {
        let mut ctx = ring_digest::Context::new(&ring_digest::SHA256);
        ctx.update(ANON_BATCH_DOMAIN);
        ctx.update(&(salt.len() as u64).to_be_bytes());
        ctx.update(salt);
        ctx.update(batch_sha256);
        ctx.update(&nonce.to_be_bytes());
        ctx.finish()
    };

    let raw = digest.as_ref();
    let mut out = [0u8; 21];
    out[0..5].copy_from_slice(b"anon-");
    let mut i = 0;
    while i < 8 {
        let b = raw[i];
        out[5 + i * 2] = HEX_LOWER[(b >> 4) as usize];
        out[5 + i * 2 + 1] = HEX_LOWER[(b & 0x0f) as usize];
        i += 1;
    }
    String::from_utf8(out.to_vec()).expect("ASCII anon batch id is valid UTF-8")
}

/// User-declared hardware resource ceilings for Axis 2 & Axis 3 participation (HIP-0310 §7.2).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ResourceCommitConfig {
    /// Upper bound on committed GPU VRAM percentage (`0..=100`).
    pub max_gpu_vram_pct: u8,
    /// Upper bound on committed GPU compute utilization percentage (`0..=100`).
    pub max_gpu_compute_pct: u8,
    /// Maximum logical CPU cores committed.
    pub max_cpu_cores: u16,
    /// Maximum system RAM committed in GB.
    pub max_ram_gb: f64,
    /// Maximum pinned OSS storage quota in GB.
    pub max_storage_gb: f64,
    /// Maximum upload bandwidth cap in Mbps.
    pub max_upload_mbps: f64,
    /// Maximum active compute hours per 24-hour day (`0.0..=24.0`).
    pub max_hours_per_day: f64,
    /// Automatically pause compute whenever running on battery power (default `true`).
    pub pause_on_battery: bool,
    /// Explicit OSS project allowlist eligible for storage pinning.
    pub oss_projects: Vec<String>,
}

impl Default for ResourceCommitConfig {
    fn default() -> Self {
        Self {
            max_gpu_vram_pct: 50,
            max_gpu_compute_pct: 50,
            max_cpu_cores: 4,
            max_ram_gb: 8.0,
            max_storage_gb: 50.0,
            max_upload_mbps: 25.0,
            max_hours_per_day: 6.0,
            pause_on_battery: true,
            oss_projects: DEFAULT_OSS_PROJECTS.iter().map(|s| (*s).to_string()).collect(),
        }
    }
}

impl ResourceCommitConfig {
    /// Validate all user-declared resource commitment bounds (fail-closed).
    pub fn validate(&self) -> Result<(), String> {
        if self.max_gpu_vram_pct > 100 {
            return Err(format!(
                "invalid max_gpu_vram_pct {}: must be within 0..=100",
                self.max_gpu_vram_pct
            ));
        }
        if self.max_gpu_compute_pct > 100 {
            return Err(format!(
                "invalid max_gpu_compute_pct {}: must be within 0..=100",
                self.max_gpu_compute_pct
            ));
        }
        if !self.max_hours_per_day.is_finite() || !(0.0..=24.0).contains(&self.max_hours_per_day) {
            return Err(format!(
                "invalid max_hours_per_day {}: must be finite and within 0.0..=24.0",
                self.max_hours_per_day
            ));
        }
        if !self.max_ram_gb.is_finite() || self.max_ram_gb < 0.0 {
            return Err(format!(
                "invalid max_ram_gb {}: must be finite and >= 0.0",
                self.max_ram_gb
            ));
        }
        if !self.max_storage_gb.is_finite() || self.max_storage_gb < 0.0 {
            return Err(format!(
                "invalid max_storage_gb {}: must be finite and >= 0.0",
                self.max_storage_gb
            ));
        }
        if !self.max_upload_mbps.is_finite() || self.max_upload_mbps < 0.0 {
            return Err(format!(
                "invalid max_upload_mbps {}: must be finite and >= 0.0",
                self.max_upload_mbps
            ));
        }
        for project in &self.oss_projects {
            let trimmed = project.trim();
            if trimmed.is_empty() || trimmed != project || trimmed.chars().any(char::is_whitespace)
            {
                return Err(format!(
                    "invalid oss_projects entry '{project}': expected non-empty slug without whitespace"
                ));
            }
        }
        Ok(())
    }
}

/// Owner-declared local compute schedule window mapped to UTC intervals for follow-the-sun
/// global fleet scheduling (HIP-0310 §7.3).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeclaredWindow {
    /// Local start minute of day (`0..1440`, e.g. `180` = `03:00`).
    pub start_local_min: u16,
    /// Local end minute of day (`0..=1440`, e.g. `540` = `09:00`).
    /// When `end_local_min < start_local_min`, the window wraps across local midnight.
    pub end_local_min: u16,
    /// Local timezone offset from UTC in minutes (`local = utc + utc_offset_mins`, `-720..=840`).
    pub utc_offset_mins: i16,
    /// Mandatory graceful checkpoint-drain winddown minutes prior to `end_local_min`.
    pub winddown_mins: u16,
}

impl DeclaredWindow {
    /// Construct the canonical HIP-0310 overnight window (`03:00-09:00` local = `180..540`,
    /// `winddown_mins = 15`) for a node at `utc_offset_mins`.
    pub const fn default_overnight(utc_offset_mins: i16) -> Self {
        Self {
            start_local_min: DEFAULT_OVERNIGHT_START_MIN,
            end_local_min: DEFAULT_OVERNIGHT_END_MIN,
            utc_offset_mins,
            winddown_mins: DEFAULT_WINDDOWN_MINS,
        }
    }

    /// Stack-allocated UTC active interval helper (zero heap allocations per window).
    #[inline]
    fn utc_active_intervals_inline(&self) -> Result<([(u16, u16); 2], usize), String> {
        if self.start_local_min >= MINUTES_PER_DAY {
            return Err(format!(
                "invalid start_local_min {}: must be in 0..1440",
                self.start_local_min
            ));
        }
        if self.end_local_min > MINUTES_PER_DAY {
            return Err(format!(
                "invalid end_local_min {}: must be in 0..=1440",
                self.end_local_min
            ));
        }
        if self.start_local_min == self.end_local_min {
            return Err("declared window must be non-empty (start_local_min != end_local_min)".into());
        }
        if !(MIN_UTC_OFFSET_MINS..=MAX_UTC_OFFSET_MINS).contains(&self.utc_offset_mins) {
            return Err(format!(
                "invalid utc_offset_mins {}: must be within {MIN_UTC_OFFSET_MINS}..={MAX_UTC_OFFSET_MINS}",
                self.utc_offset_mins
            ));
        }

        let raw_duration = if self.end_local_min > self.start_local_min {
            self.end_local_min - self.start_local_min
        } else {
            (MINUTES_PER_DAY - self.start_local_min) + self.end_local_min
        };

        if self.winddown_mins >= raw_duration {
            return Err(format!(
                "winddown_mins ({}) must be strictly less than window duration ({raw_duration})",
                self.winddown_mins
            ));
        }

        let active_duration = raw_duration - self.winddown_mins;
        if active_duration == MINUTES_PER_DAY {
            return Ok(([(0, MINUTES_PER_DAY), (0, 0)], 1));
        }

        let utc_start = (i32::from(self.start_local_min) - i32::from(self.utc_offset_mins))
            .rem_euclid(i32::from(MINUTES_PER_DAY)) as u16;
        let utc_end = utc_start + active_duration;

        if utc_end <= MINUTES_PER_DAY {
            Ok(([(utc_start, utc_end), (0, 0)], 1))
        } else {
            let wrap_end = utc_end - MINUTES_PER_DAY;
            Ok(([(0, wrap_end), (utc_start, MINUTES_PER_DAY)], 2))
        }
    }

    /// Map this local schedule window (including local and UTC midnight wraps) into sorted,
    /// disjoint, non-empty UTC intervals within `0..=1440`, reserving `winddown_mins` at the
    /// end of the window for graceful checkpoint drain.
    pub fn utc_active_intervals(&self) -> Result<Vec<(u16, u16)>, String> {
        let (arr, len) = self.utc_active_intervals_inline()?;
        Ok(arr[..len].to_vec())
    }
}

/// Merge active UTC intervals across multiple timezone-distributed [`DeclaredWindow`]s into
/// canonical sorted disjoint intervals within `0..=1440` for follow-the-sun coverage analysis.
pub fn merge_follow_the_sun_utc_coverage(
    windows: &[DeclaredWindow],
) -> Result<Vec<(u16, u16)>, String> {
    if windows.is_empty() {
        return Ok(Vec::new());
    }
    let mut intervals: Vec<(u16, u16)> = Vec::with_capacity(windows.len() * 2);
    for w in windows {
        let (arr, len) = w.utc_active_intervals_inline()?;
        intervals.extend_from_slice(&arr[..len]);
    }
    if intervals.is_empty() {
        return Ok(intervals);
    }
    intervals.sort_unstable();
    // Merge overlapping/adjacent intervals in place (single heap allocation total).
    let mut write = 0usize;
    for read in 1..intervals.len() {
        let (start, end) = intervals[read];
        if start <= intervals[write].1 {
            if end > intervals[write].1 {
                intervals[write].1 = end;
            }
        } else {
            write += 1;
            intervals[write] = (start, end);
        }
    }
    intervals.truncate(write + 1);
    Ok(intervals)
}

#[cfg(test)]
mod tests {
    use super::*;
    use sha2::{Digest, Sha256};

    fn approx_eq(a: f64, b: f64, eps: f64) -> bool {
        (a - b).abs() <= eps
    }

    #[test]
    fn ephemeral_anon_batch_id_ring_matches_sha2_reference_small_and_large_salt() {
        let batch_sha = [0xab; 32];
        for salt in [b"ephemeral-salt-a".as_slice(), &[0x5au8; 512]] {
            let mut h = Sha256::new();
            h.update(ANON_BATCH_DOMAIN);
            h.update((salt.len() as u64).to_be_bytes());
            h.update(salt);
            h.update(batch_sha);
            h.update(42u64.to_be_bytes());
            let expected = format!("anon-{}", hex::encode(&h.finalize()[..8]));
            assert_eq!(ephemeral_anon_batch_id(salt, &batch_sha, 42), expected);
        }
    }

    #[test]
    fn split_daily_auto_stake_64bit_matches_u128_reference_across_boundaries() {
        for net in [
            0u64,
            1,
            99,
            100,
            1_000_003,
            u64::MAX / 100 - 1,
            u64::MAX / 100,
            u64::MAX / 100 + 1,
            u64::MAX - 99,
            u64::MAX - 1,
            u64::MAX,
        ] {
            for pct in 0u8..=100u8 {
                let got = split_daily_auto_stake(net, pct).unwrap();
                let ref_staked = ((u128::from(net) * u128::from(pct)) / 100u128) as u64;
                assert_eq!(got.staked_for_si_micro_units, ref_staked);
                assert_eq!(got.liquid_ai_micro_units, net - ref_staked);
            }
        }
    }

    #[test]
    fn default_market_rate_schedule_matches_hip0310_section_6_1() {
        let sched = MarketRateSchedule::default();
        assert_eq!(sched.schema_version, "hanzo-open-ai-market-rates/v1");
        assert_eq!(sched.gpu_usd_per_vram_gb_hr, 0.025);
        assert_eq!(sched.gpu_ref_tok_s, 100.0);
        assert_eq!(sched.cpu_usd_per_core_hr, 0.012);
        assert_eq!(sched.npu_usd_per_device_hr, 0.080);
        assert_eq!(sched.ram_usd_per_gb_hr, 0.0025);
        assert_eq!(sched.storage_usd_per_gb_day, 0.0008);
        assert_eq!(sched.disk_io_usd_per_tb, 0.050);
        assert_eq!(sched.bandwidth_usd_per_gb, 0.015);
        assert_eq!(sched.falsification_to_discovery_ratio, 1.0);
    }

    #[test]
    fn compute_fair_payout_prices_all_7_resources_and_converts_to_ai_micro_units() {
        let sched = MarketRateSchedule::default();
        let usage = ResourceUsage {
            active_hours: 4.0,
            committed_vram_gb: 24.0,
            effective_tok_s: 200.0, // 2.0x multiplier (within [0.25, 4.0])
            committed_cpu_cores: 8.0,
            npu_devices: 1.0,
            committed_ram_gb: 32.0,
            allocated_storage_gb: 500.0,
            disk_io_tb: 2.0,
            egress_gb: 10.0,
            max_upload_mbps: 100.0, // cap = 100 * 4 * 3600 / 8000 = 180.0 GB > 10.0 GB
        };

        // At $2.00 per $AI
        let out = sched.compute_fair_payout(&usage, true, 2.0);
        assert_eq!(out.poui_weight, 1);
        assert!(approx_eq(out.gpu_throughput_multiplier, 2.0, 1e-12));
        assert!(approx_eq(out.gpu_usd, 24.0 * 4.0 * 0.025 * 2.0, 1e-12)); // 4.80
        assert!(approx_eq(out.cpu_usd, 8.0 * 4.0 * 0.012, 1e-12)); // 0.384
        assert!(approx_eq(out.npu_usd, 1.0 * 4.0 * 0.080, 1e-12)); // 0.320
        assert!(approx_eq(out.ram_usd, 32.0 * 4.0 * 0.0025, 1e-12)); // 0.320
        assert!(approx_eq(out.storage_usd, 500.0 * 0.0008, 1e-12)); // 0.400
        assert!(approx_eq(out.disk_io_usd, 2.0 * 0.050, 1e-12)); // 0.100
        assert!(approx_eq(out.capped_egress_gb, 10.0, 1e-12));
        assert!(approx_eq(out.bandwidth_usd, 10.0 * 0.015, 1e-12)); // 0.150

        let expected_usd = 4.80 + 0.384 + 0.320 + 0.320 + 0.400 + 0.100 + 0.150; // 6.474
        assert!(approx_eq(out.raw_total_usd, expected_usd, 1e-12));
        assert!(approx_eq(out.verified_total_usd, expected_usd, 1e-12));
        // 6.474 USD / 2.0 USD/AI = 3.237 AI = 3_237_000 micro-units
        assert_eq!(out.ai_micro_units, 3_237_000);
    }

    #[test]
    fn compute_fair_payout_clamps_gpu_throughput_to_0_25_and_4_0() {
        let sched = MarketRateSchedule::default();

        // Very slow GPU (5 tok/s -> 0.05 -> clamped to 0.25)
        let slow = ResourceUsage {
            active_hours: 1.0,
            committed_vram_gb: 16.0,
            effective_tok_s: 5.0,
            ..Default::default()
        };
        let slow_out = sched.compute_fair_payout(&slow, true, 1.0);
        assert!(approx_eq(slow_out.gpu_throughput_multiplier, 0.25, 1e-12));
        assert!(approx_eq(slow_out.gpu_usd, 16.0 * 1.0 * 0.025 * 0.25, 1e-12)); // 0.10
        assert_eq!(slow_out.ai_micro_units, 100_000);

        // Very fast GPU (1200 tok/s -> 12.0 -> clamped to 4.0)
        let fast = ResourceUsage {
            active_hours: 1.0,
            committed_vram_gb: 16.0,
            effective_tok_s: 1200.0,
            ..Default::default()
        };
        let fast_out = sched.compute_fair_payout(&fast, true, 1.0);
        assert!(approx_eq(fast_out.gpu_throughput_multiplier, 4.0, 1e-12));
        assert!(approx_eq(fast_out.gpu_usd, 16.0 * 1.0 * 0.025 * 4.0, 1e-12)); // 1.60
        assert_eq!(fast_out.ai_micro_units, 1_600_000);
    }

    #[test]
    fn compute_fair_payout_caps_egress_bandwidth_by_upload_mbps_formula() {
        let sched = MarketRateSchedule::default();
        // max_upload_mbps = 20.0, active_hours = 2.0 => cap = 20 * 2 * 3600 / 8000 = 18.0 GB
        let usage = ResourceUsage {
            active_hours: 2.0,
            egress_gb: 250.0, // inflated claim far beyond physical cap
            max_upload_mbps: 20.0,
            ..Default::default()
        };
        let out = sched.compute_fair_payout(&usage, true, 1.0);
        assert_eq!(out.poui_weight, 1);
        assert!(approx_eq(out.capped_egress_gb, 18.0, 1e-12));
        assert!(approx_eq(out.bandwidth_usd, 18.0 * 0.015, 1e-12)); // 0.27 USD
        assert_eq!(out.ai_micro_units, 270_000);
    }

    #[test]
    fn compute_fair_payout_fails_closed_when_unverified_idle_or_invalid() {
        let sched = MarketRateSchedule::default();
        let active_usage = ResourceUsage {
            active_hours: 6.0,
            committed_vram_gb: 16.0,
            effective_tok_s: 100.0,
            allocated_storage_gb: 100.0,
            ..Default::default()
        };

        // Unverified PoUI -> w_PoUI = 0, zero payout.
        let unverified = sched.compute_fair_payout(&active_usage, false, 1.0);
        assert_eq!(unverified.poui_weight, 0);
        assert_eq!(unverified.verified_total_usd, 0.0);
        assert_eq!(unverified.ai_micro_units, 0);
        assert!(unverified.raw_total_usd > 0.0);

        // Idle node (active_hours == 0.0 && allocated_storage_gb == 0.0) even with spoofed disk_io -> w_PoUI = 0.
        let idle_spoof = ResourceUsage {
            active_hours: 0.0,
            allocated_storage_gb: 0.0,
            disk_io_tb: 10.0,
            egress_gb: 50.0,
            max_upload_mbps: 1000.0,
            ..Default::default()
        };
        let idle_out = sched.compute_fair_payout(&idle_spoof, true, 1.0);
        assert_eq!(idle_out.poui_weight, 0);
        assert_eq!(idle_out.verified_total_usd, 0.0);
        assert_eq!(idle_out.ai_micro_units, 0);

        // Storage-only verified pinning (active_hours == 0.0, allocated_storage_gb > 0.0) IS eligible.
        let storage_only = ResourceUsage {
            active_hours: 0.0,
            allocated_storage_gb: 1_000.0,
            ..Default::default()
        };
        let stor_out = sched.compute_fair_payout(&storage_only, true, 1.0);
        assert_eq!(stor_out.poui_weight, 1);
        assert!(approx_eq(stor_out.storage_usd, 0.80, 1e-12));
        assert_eq!(stor_out.ai_micro_units, 800_000);

        // Non-positive or NaN ai_usd_price / NaN usage -> fail closed to 0.
        assert_eq!(sched.compute_fair_payout(&active_usage, true, 0.0).ai_micro_units, 0);
        assert_eq!(sched.compute_fair_payout(&active_usage, true, -1.0).ai_micro_units, 0);
        assert_eq!(sched.compute_fair_payout(&active_usage, true, f64::NAN).ai_micro_units, 0);

        let mut nan_usage = active_usage.clone();
        nan_usage.committed_vram_gb = f64::NAN;
        assert_eq!(sched.compute_fair_payout(&nan_usage, true, 1.0).ai_micro_units, 0);
    }

    #[test]
    fn oracle_update_enforces_15_percent_clamp_positive_rates_and_1_to_1_parity() {
        let base = MarketRateSchedule::default();

        // Exact +15% on all 7 rates -> accepted.
        let up_15 = MarketRateSchedule {
            gpu_usd_per_vram_gb_hr: base.gpu_usd_per_vram_gb_hr * 1.15,
            cpu_usd_per_core_hr: base.cpu_usd_per_core_hr * 1.15,
            npu_usd_per_device_hr: base.npu_usd_per_device_hr * 1.15,
            ram_usd_per_gb_hr: base.ram_usd_per_gb_hr * 1.15,
            storage_usd_per_gb_day: base.storage_usd_per_gb_day * 1.15,
            disk_io_usd_per_tb: base.disk_io_usd_per_tb * 1.15,
            bandwidth_usd_per_gb: base.bandwidth_usd_per_gb * 1.15,
            ..base.clone()
        };
        assert!(base.validate_oracle_update(&up_15).is_ok());

        // Exact -15% on all 7 rates -> accepted.
        let down_15 = MarketRateSchedule {
            gpu_usd_per_vram_gb_hr: base.gpu_usd_per_vram_gb_hr * 0.85,
            cpu_usd_per_core_hr: base.cpu_usd_per_core_hr * 0.85,
            npu_usd_per_device_hr: base.npu_usd_per_device_hr * 0.85,
            ram_usd_per_gb_hr: base.ram_usd_per_gb_hr * 0.85,
            storage_usd_per_gb_day: base.storage_usd_per_gb_day * 0.85,
            disk_io_usd_per_tb: base.disk_io_usd_per_tb * 0.85,
            bandwidth_usd_per_gb: base.bandwidth_usd_per_gb * 0.85,
            ..base.clone()
        };
        assert!(base.validate_oracle_update(&down_15).is_ok());

        // +15.1% on any single rate -> rejected fail-closed.
        let mut gpu_spike = base.clone();
        gpu_spike.gpu_usd_per_vram_gb_hr = base.gpu_usd_per_vram_gb_hr * 1.151;
        assert!(base.validate_oracle_update(&gpu_spike).is_err());

        // -15.1% on bandwidth -> rejected fail-closed.
        let mut bw_drop = base.clone();
        bw_drop.bandwidth_usd_per_gb = base.bandwidth_usd_per_gb * 0.849;
        assert!(base.validate_oracle_update(&bw_drop).is_err());

        // Zero, negative, NaN, or Inf rate -> rejected.
        for bad_val in [0.0, -0.01, f64::NAN, f64::INFINITY] {
            let mut bad = base.clone();
            bad.cpu_usd_per_core_hr = bad_val;
            assert!(base.validate_oracle_update(&bad).is_err());
        }

        // Mutating falsification_to_discovery_ratio away from 1.0 -> rejected.
        let mut bad_ratio = base.clone();
        bad_ratio.falsification_to_discovery_ratio = 0.5;
        assert!(base.validate_oracle_update(&bad_ratio).is_err());

        // Schema version mismatch -> rejected.
        let mut bad_schema = base.clone();
        bad_schema.schema_version = "hanzo-open-ai-market-rates/v2".to_string();
        assert!(base.validate_oracle_update(&bad_schema).is_err());
    }

    #[test]
    fn symmetric_discovery_and_falsification_credit_ledger_is_strictly_1_to_1() {
        let mut ledger = DiscoveryCreditLedger::new();
        assert_eq!(ledger.discovery_credits, 0);
        assert_eq!(ledger.falsification_credits, 0);
        assert_eq!(ledger.total_credits(), 0);
        assert_eq!(
            DiscoveryCreditLedger::credit_weight(ScientificOutcome::ConfirmedImprovement),
            DiscoveryCreditLedger::credit_weight(ScientificOutcome::VerifiedFalsification)
        );

        assert_eq!(ledger.record(ScientificOutcome::ConfirmedImprovement), 1);
        assert_eq!(ledger.record(ScientificOutcome::VerifiedFalsification), 1);
        assert_eq!(ledger.record(ScientificOutcome::VerifiedFalsification), 1);
        assert_eq!(ledger.record(ScientificOutcome::ConfirmedImprovement), 1);

        assert_eq!(ledger.discovery_credits, 2);
        assert_eq!(ledger.falsification_credits, 2);
        assert_eq!(ledger.total_credits(), 4);
    }

    #[test]
    fn split_daily_auto_stake_is_exact_with_zero_dust_loss_and_validates_pct() {
        // Odd micro-unit balances across every percentage 0..=100 must conserve every micro-unit.
        for net in [0u64, 1, 7, 99, 1_000_003, 9_876_543_211, u64::MAX] {
            for pct in 0u8..=100u8 {
                let split = split_daily_auto_stake(net, pct).unwrap();
                assert_eq!(split.net_ai_micro_units, net);
                assert_eq!(split.auto_stake_pct, pct);
                assert_eq!(
                    split.staked_for_si_micro_units + split.liquid_ai_micro_units,
                    net,
                    "dust loss for net={net} pct={pct}"
                );
            }
        }

        let s33 = split_daily_auto_stake(1_000_000, 33).unwrap();
        assert_eq!(s33.staked_for_si_micro_units, 330_000);
        assert_eq!(s33.liquid_ai_micro_units, 670_000);

        let s100 = split_daily_auto_stake(1_234_567, 100).unwrap();
        assert_eq!(s100.staked_for_si_micro_units, 1_234_567);
        assert_eq!(s100.liquid_ai_micro_units, 0);

        let s0 = split_daily_auto_stake(1_234_567, 0).unwrap();
        assert_eq!(s0.staked_for_si_micro_units, 0);
        assert_eq!(s0.liquid_ai_micro_units, 1_234_567);

        // > 100% must fail closed.
        assert!(split_daily_auto_stake(1_000_000, 101).is_err());
        assert!(split_daily_auto_stake(1_000_000, 255).is_err());
    }

    #[test]
    fn three_axis_opt_in_reward_mode_wallet_rules_and_ephemeral_anon_batch_id() {
        // Explicit opt-in default must be Off.
        assert_eq!(RewardMode::default(), RewardMode::Off);

        // Axis 1 & Axis 2 + Off never require a wallet; Axis 3 modes require a wallet.
        assert!(!RewardMode::Off.wallet_required());
        assert!(!RewardMode::FreePlanHigherLimits.wallet_required());
        assert!(!RewardMode::FreePlanCredits.wallet_required());
        assert!(RewardMode::MineAiAndAutoStakeSi.wallet_required());
        assert!(RewardMode::SplitCreditsAndAi.wallet_required());

        // Ephemeral anonymous batch ID format: "anon-<16-hex>", deterministic, salt/nonce-sensitive.
        let batch_sha = [0xab; 32];
        let id1 = ephemeral_anon_batch_id(b"ephemeral-salt-a", &batch_sha, 42);
        let id2 = ephemeral_anon_batch_id(b"ephemeral-salt-a", &batch_sha, 42);
        let id_diff_nonce = ephemeral_anon_batch_id(b"ephemeral-salt-a", &batch_sha, 43);
        let id_diff_salt = ephemeral_anon_batch_id(b"ephemeral-salt-b", &batch_sha, 42);

        assert_eq!(id1, id2);
        assert_ne!(id1, id_diff_nonce);
        assert_ne!(id1, id_diff_salt);
        let hex_suffix = id1.strip_prefix("anon-").expect("must start with anon-");
        assert_eq!(hex_suffix.len(), 16);
        assert!(hex_suffix
            .chars()
            .all(|c| matches!(c, '0'..='9' | 'a'..='f')));
    }

    #[test]
    fn resource_commit_config_defaults_and_fail_closed_validation() {
        let cfg = ResourceCommitConfig::default();
        assert!(cfg.pause_on_battery);
        assert_eq!(cfg.oss_projects, vec!["zenlm", "zoo-labs", "hanzo-oss"]);
        assert!(cfg.validate().is_ok());

        let mut bad_vram = cfg.clone();
        bad_vram.max_gpu_vram_pct = 101;
        assert!(bad_vram.validate().is_err());

        let mut bad_compute = cfg.clone();
        bad_compute.max_gpu_compute_pct = 101;
        assert!(bad_compute.validate().is_err());

        for bad_hours in [-0.1, 24.1, f64::NAN, f64::INFINITY] {
            let mut bad_h = cfg.clone();
            bad_h.max_hours_per_day = bad_hours;
            assert!(bad_h.validate().is_err());
        }

        let mut boundary = cfg.clone();
        boundary.max_gpu_vram_pct = 100;
        boundary.max_gpu_compute_pct = 100;
        boundary.max_hours_per_day = 24.0;
        assert!(boundary.validate().is_ok());

        let mut bad_proj = cfg.clone();
        bad_proj.oss_projects.push("bad project".to_string());
        assert!(bad_proj.validate().is_err());
    }

    #[test]
    fn declared_window_maps_overnight_and_midnight_wraps_to_sorted_utc_intervals() {
        // Default overnight (03:00-09:00 local, 15m winddown => 345 active mins).
        let sf = DeclaredWindow::default_overnight(-480); // UTC-8: 11:00..16:45 UTC
        assert_eq!(sf.start_local_min, 180);
        assert_eq!(sf.end_local_min, 540);
        assert_eq!(sf.winddown_mins, 15);
        assert_eq!(sf.utc_active_intervals().unwrap(), vec![(660, 1005)]);

        let tokyo = DeclaredWindow::default_overnight(540); // UTC+9: 18:00..23:45 UTC
        assert_eq!(tokyo.utc_active_intervals().unwrap(), vec![(1080, 1425)]);

        // UTC+5:30 (IST) overnight wraps across UTC midnight: 21:30..24:00 & 00:00..03:15 UTC.
        let india = DeclaredWindow::default_overnight(330);
        assert_eq!(
            india.utc_active_intervals().unwrap(),
            vec![(0, 195), (1290, 1440)]
        );

        // Local midnight wrap (22:00..04:00 UTC+0, 15m winddown -> 22:00..24:00 & 00:00..03:45).
        let wrap_local = DeclaredWindow {
            start_local_min: 1320,
            end_local_min: 240,
            utc_offset_mins: 0,
            winddown_mins: 15,
        };
        assert_eq!(
            wrap_local.utc_active_intervals().unwrap(),
            vec![(0, 225), (1320, 1440)]
        );

        // Local midnight wrap that becomes contiguous in UTC (22:00..04:00 UTC+4 -> 18:00..23:45 UTC).
        let wrap_contiguous_utc = DeclaredWindow {
            start_local_min: 1320,
            end_local_min: 240,
            utc_offset_mins: 240,
            winddown_mins: 15,
        };
        assert_eq!(
            wrap_contiguous_utc.utc_active_intervals().unwrap(),
            vec![(1080, 1425)]
        );

        // Follow-the-sun 24h continuous global coverage across 5 timezones using only overnight hours.
        let global_fleet = [
            DeclaredWindow::default_overnight(-480), // UTC-8: 660..1005
            DeclaredWindow::default_overnight(-180), // UTC-3: 360..705
            DeclaredWindow::default_overnight(60),   // UTC+1: 120..465
            DeclaredWindow::default_overnight(330),  // UTC+5:30: 0..195 & 1290..1440
            DeclaredWindow::default_overnight(540),  // UTC+9: 1080..1425
            DeclaredWindow::default_overnight(-600), // UTC-10: 780..1125
        ];
        assert_eq!(
            merge_follow_the_sun_utc_coverage(&global_fleet).unwrap(),
            vec![(0, 1440)]
        );

        // Invalid windows fail closed.
        assert!(DeclaredWindow {
            start_local_min: 180,
            end_local_min: 180,
            utc_offset_mins: 0,
            winddown_mins: 15,
        }
        .utc_active_intervals()
        .is_err());

        assert!(DeclaredWindow {
            start_local_min: 180,
            end_local_min: 195,
            utc_offset_mins: 0,
            winddown_mins: 15, // consumes entire 15m window
        }
        .utc_active_intervals()
        .is_err());

        assert!(DeclaredWindow::default_overnight(900)
            .utc_active_intervals()
            .is_err());
    }

    #[test]
    #[ignore]
    fn perf_bench_hip0310_economics() {
        use std::hint::black_box;
        use std::time::Instant;

        const ITERS: usize = 100_000;
        let sched = MarketRateSchedule::default();
        let usage = ResourceUsage {
            active_hours: 4.0,
            committed_vram_gb: 24.0,
            effective_tok_s: 200.0,
            committed_cpu_cores: 8.0,
            npu_devices: 1.0,
            committed_ram_gb: 32.0,
            allocated_storage_gb: 500.0,
            disk_io_tb: 2.0,
            egress_gb: 10.0,
            max_upload_mbps: 100.0,
        };
        let batch_sha = [0xab; 32];
        let global_fleet = [
            DeclaredWindow::default_overnight(-480),
            DeclaredWindow::default_overnight(-180),
            DeclaredWindow::default_overnight(60),
            DeclaredWindow::default_overnight(330),
            DeclaredWindow::default_overnight(540),
            DeclaredWindow::default_overnight(-600),
        ];

        // Warmup
        let warm = sched.compute_fair_payout(&usage, true, 2.0);
        assert_eq!(warm.ai_micro_units, 3_237_000);

        let mut ledger = DiscoveryCreditLedger::new();
        let mut total_staked = 0u64;
        let t0 = Instant::now();
        for i in 0..ITERS {
            let payout = black_box(&sched).compute_fair_payout(
                black_box(&usage),
                black_box(true),
                black_box(2.0),
            );
            let split =
                split_daily_auto_stake(black_box(payout.ai_micro_units), black_box(33)).unwrap();
            let outcome = if i & 1 == 0 {
                ScientificOutcome::ConfirmedImprovement
            } else {
                ScientificOutcome::VerifiedFalsification
            };
            ledger.record(black_box(outcome));
            total_staked = total_staked.wrapping_add(split.staked_for_si_micro_units);
            black_box((payout.ai_micro_units, split.liquid_ai_micro_units));
        }
        let ns_combined = t0.elapsed().as_nanos() as f64 / ITERS as f64;
        let ops_combined = 1e9 / ns_combined;
        assert_eq!(ledger.total_credits(), ITERS as u64);

        let t1 = Instant::now();
        for i in 0..ITERS {
            let id = ephemeral_anon_batch_id(
                black_box(b"ephemeral-salt-a"),
                black_box(&batch_sha),
                black_box(i as u64),
            );
            black_box(id);
        }
        let ns_anon = t1.elapsed().as_nanos() as f64 / ITERS as f64;
        let ops_anon = 1e9 / ns_anon;

        let t2 = Instant::now();
        for _ in 0..ITERS {
            let cov = merge_follow_the_sun_utc_coverage(black_box(&global_fleet)).unwrap();
            black_box(cov);
        }
        let ns_fts = t2.elapsed().as_nanos() as f64 / ITERS as f64;
        let ops_fts = 1e9 / ns_fts;

        println!(
            "BENCH hip0310::payout+split+ledger iters={ITERS}: {ns_combined:.1} ns/op ({ops_combined:.0} ops/s) staked_acc={total_staked}"
        );
        println!(
            "BENCH hip0310::ephemeral_anon_id   iters={ITERS}: {ns_anon:.1} ns/op ({ops_anon:.0} ops/s)"
        );
        println!(
            "BENCH hip0310::merge_follow_sun    iters={ITERS}: {ns_fts:.1} ns/op ({ops_fts:.0} ops/s)"
        );
    }
}
