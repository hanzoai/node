// Copyright (C) 2026, Hanzo AI, Inc. All rights reserved.
// SPDX-License-Identifier: BSD-3-Clause-Eco

//! HIP-0310 / ZIP-0095 Pillar II: `QuasarEpochCert/v1` Pure-PQ NIST FIPS 204 ML-DSA-65
//! Validator Quorum Verifier and Instant Content-Addressed Rollback Circuit Breaker.
//!
//! Pure Rust with zero new crate dependencies: reuses the FIPS 204 `ml-dsa` verifier from
//! [`crate::ha::quasar_zap`] along with `sha2`, `hex`, and `serde` already pinned in
//! `daemon/Cargo.toml`.

#![deny(warnings)]

use crate::ha::quasar_zap::{verify_mldsa65_signature, QUASAR_FIPS_MLDSA_CONTEXT};
use ml_dsa::{MlDsa65, Seed, SigningKey};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;

/// Canonical schema version for HIP-0310 §8.1 `QuasarEpochCert/v1`.
pub const QUASAR_EPOCH_CERT_SCHEMA: &str = "hanzo-open-si-epoch-cert/v1";

/// Joint protocol standards identifier for `QuasarEpochCert/v1`.
pub const QUASAR_EPOCH_CERT_PROTOCOL: &str = "HIP-0310/ZIP-0095";

/// Domain-separation prefix for canonical epoch promotion digests.
pub const QUASAR_EPOCH_CERT_DOMAIN: &[u8] = b"hanzo:hip0310:epoch-cert:v1\0";

/// Mandatory Pure-PQ validator quorum signature algorithm (NIST FIPS 204).
pub const QUASAR_EPOCH_CERT_SIG_ALG: &str = "ML-DSA-65";

/// Mandatory `hanzo-gate` invariant count (`12/12`, fail-closed on `11/12`).
pub const REQUIRED_GATE_COUNT: u16 = 12;

/// Constitutional upper bound on hierarchical subspace orthogonality leakage (`< 1e-5`).
pub const MAX_ORTHO_LEAK: f64 = 1e-5;

/// Constitutional upper bound on two-sided blind holdout permutation p-value (`< 0.05`).
pub const MAX_HOLDOUT_P_VALUE: f64 = 0.05;

/// Minimum deterministic permutations required for the blind holdout test (`10,000`).
pub const MIN_HOLDOUT_PERMUTATIONS: u64 = 10_000;

/// Maximum tolerated 5-minute canary crash / non-finite logit rate (`0.5%` = `0.005`).
pub const MAX_CANARY_CRASH_RATE: f64 = 0.005;

/// Maximum tolerated post-promotion shadow holdout regression (`2.0` standard deviations).
pub const MAX_SHADOW_REGRESSION_SIGMA: f64 = 2.0;

/// Fixed-point scaling factor for `p_value_two_sided` inside `canonical_epoch_digest` (`1e9`).
const HOLDOUT_P_FIXED64_SCALE: f64 = 1_000_000_000.0;

/// Minimum active validator signatures required for epoch promotion finality:
/// `k = floor(2n / 3) + 1` (supporting up to `f < n / 3` Byzantine validators).
pub const fn quorum_threshold(validator_n: usize) -> usize {
    (validator_n / 3) * 2 + ((validator_n % 3) * 2) / 3 + 1
}

/// Minimum distinct validator halt signatures required to trigger the instant rollback
/// circuit breaker: `h = floor(n / 3) + 1`.
pub const fn halt_threshold(validator_n: usize) -> usize {
    (validator_n / 3) + 1
}

/// Encode a two-sided blind-holdout p-value into a deterministic `u64` fixed-point value
/// (`round(p_value * 1e9)`).
pub fn encode_p_value_fixed64(p_value: f64) -> u64 {
    if !p_value.is_finite() || p_value <= 0.0 {
        return 0;
    }
    let scaled = (p_value * HOLDOUT_P_FIXED64_SCALE).round();
    if scaled >= u64::MAX as f64 {
        u64::MAX
    } else {
        scaled as u64
    }
}

/// Derive the raw 1952-byte FIPS 204 ML-DSA-65 verifying key from a 32-byte seed.
pub fn mldsa65_verifying_key_from_seed(seed: &[u8; 32]) -> Vec<u8> {
    let sk = SigningKey::<MlDsa65>::from_seed(&Seed::from(*seed));
    sk.expanded_key().verifying_key().encode().as_slice().to_vec()
}

/// Sign a 32-byte canonical epoch digest with FIPS 204 ML-DSA-65 using
/// [`QUASAR_FIPS_MLDSA_CONTEXT`] (identical to `QuasarValidatorSigner::sign_mldsa65`).
pub fn sign_epoch_digest_mldsa65(seed: &[u8; 32], digest: &[u8; 32]) -> Result<Vec<u8>, String> {
    let sk = SigningKey::<MlDsa65>::from_seed(&Seed::from(*seed));
    let sig = sk
        .expanded_key()
        .sign_deterministic(digest, QUASAR_FIPS_MLDSA_CONTEXT)
        .map_err(|_| "evo-quorum: FIPS 204 ML-DSA-65 signing failed".to_string())?;
    Ok(sig.encode().as_slice().to_vec())
}

/// Sign a 32-byte canonical epoch digest with FIPS 204 ML-DSA-65 and return lowercase hex.
pub fn sign_epoch_digest_mldsa65_hex(seed: &[u8; 32], digest: &[u8; 32]) -> Result<String, String> {
    Ok(hex::encode(sign_epoch_digest_mldsa65(seed, digest)?))
}

/// Summary of the mandatory `12/12` `hanzo-gate` invariants (HIP-0310 §4.2 & §8.1).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EpochGateSummary {
    #[serde(alias = "passed")]
    pub passed_gate_count: u16,
    #[serde(alias = "total")]
    pub total_gate_count: u16,
    pub gate4_static_findings: u64,
    pub gate12_provenance_passed: bool,
}

/// Summary of the paired blind-holdout statistical significance test (HIP-0310 §4.3 & §8.1).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct BlindHoldoutSummary {
    pub paired_mean_gain: f64,
    pub p_value_two_sided: f64,
    pub permutations: u64,
    pub pareto_non_regressing: bool,
}

/// Pure-PQ ML-DSA-65 validator quorum attestation block (HIP-0310 §4.4 & §8.1).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EpochQuorumAttestation {
    pub signature_alg: String,
    pub quorum_k: usize,
    pub validator_n: usize,
    /// Deterministic sorted map: validator `node_id` -> lowercase hex FIPS 204 ML-DSA-65 sig.
    pub mldsa_sigs: BTreeMap<String, String>,
}

/// Canonical HIP-0310 §8.1 `QuasarEpochCert/v1` epoch promotion certificate.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct QuasarEpochCert {
    pub schema_version: String,
    pub protocol: String,
    pub epoch: u64,
    pub parent_checkpoint_sha256: String,
    pub checkpoint_sha256: String,
    pub base_model_sha256: String,
    pub delta_global_sha256: String,
    pub expert_tensors_touched: u64,
    pub nan_inf_count: u64,
    pub max_ortho_leak: f64,
    pub gate_summary: EpochGateSummary,
    pub blind_holdout: BlindHoldoutSummary,
    pub quorum: EpochQuorumAttestation,
}

/// Structured audit report produced by [`QuasarEpochCert::verify_quorum`] upon pass.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct QuorumVerificationReport {
    pub epoch: u64,
    pub canonical_digest_hex: String,
    pub signature_alg: String,
    pub required_quorum_k: usize,
    pub validator_n: usize,
    pub valid_signature_count: usize,
    pub verified_validators: Vec<String>,
}

impl QuasarEpochCert {
    /// Compute the deterministic SHA-256 canonical epoch promotion digest:
    /// `SHA-256(QUASAR_EPOCH_CERT_DOMAIN || epoch (u64 BE) || parent_sha256 (32B) ||
    /// checkpoint_sha256 (32B) || base_model_sha256 (32B) || delta_global_sha256 (32B) ||
    /// gate_passed (u16 BE) || gate_total (u16 BE) || holdout_p_fixed64 (u64 BE, p_value * 1e9))`.
    pub fn canonical_epoch_digest(&self) -> [u8; 32] {
        let parent = decode_sha256_or_hash_fallback(&self.parent_checkpoint_sha256);
        let checkpoint = decode_sha256_or_hash_fallback(&self.checkpoint_sha256);
        let base_model = decode_sha256_or_hash_fallback(&self.base_model_sha256);
        let delta_global = decode_sha256_or_hash_fallback(&self.delta_global_sha256);
        let holdout_p_fixed64 = encode_p_value_fixed64(self.blind_holdout.p_value_two_sided);

        let mut h = Sha256::new();
        h.update(QUASAR_EPOCH_CERT_DOMAIN);
        h.update(self.epoch.to_be_bytes());
        h.update(parent);
        h.update(checkpoint);
        h.update(base_model);
        h.update(delta_global);
        h.update(self.gate_summary.passed_gate_count.to_be_bytes());
        h.update(self.gate_summary.total_gate_count.to_be_bytes());
        h.update(holdout_p_fixed64.to_be_bytes());
        h.finalize().into()
    }

    /// Sign this certificate's canonical epoch digest with a validator's 32-byte FIPS 204
    /// ML-DSA-65 seed and insert the hex signature into `self.quorum.mldsa_sigs`.
    pub fn sign_and_attach_mldsa65(
        &mut self,
        validator_id: impl Into<String>,
        seed: &[u8; 32],
    ) -> Result<(), String> {
        let digest = self.canonical_epoch_digest();
        let sig_hex = sign_epoch_digest_mldsa65_hex(seed, &digest)?;
        self.quorum.mldsa_sigs.insert(validator_id.into(), sig_hex);
        Ok(())
    }

    /// Fail-closed verification of every HIP-0310 Pillar I & II constitutional invariant and
    /// Pure-PQ NIST FIPS 204 ML-DSA-65 `k`-of-`n` validator quorum attestation.
    pub fn verify_quorum(
        &self,
        active_validators: &BTreeMap<String, Vec<u8>>,
    ) -> Result<QuorumVerificationReport, String> {
        // 1. Schema & protocol binding.
        if self.schema_version != QUASAR_EPOCH_CERT_SCHEMA {
            return Err(format!(
                "FAIL-CLOSED: unsupported schema_version '{}' (expected '{QUASAR_EPOCH_CERT_SCHEMA}')",
                self.schema_version
            ));
        }
        if self.protocol != QUASAR_EPOCH_CERT_PROTOCOL {
            return Err(format!(
                "FAIL-CLOSED: unsupported protocol '{}' (expected '{QUASAR_EPOCH_CERT_PROTOCOL}')",
                self.protocol
            ));
        }

        // 2. Content-addressed SHA-256 lineage digests.
        let parent_bytes = parse_sha256_hex("parent_checkpoint_sha256", &self.parent_checkpoint_sha256)?;
        if self.epoch > 0 && parent_bytes == [0u8; 32] {
            return Err(
                "FAIL-CLOSED: parent_checkpoint_sha256 must be non-zero for epoch > 0".into(),
            );
        }
        let checkpoint_bytes = parse_nonzero_sha256_hex("checkpoint_sha256", &self.checkpoint_sha256)?;
        let _base_bytes = parse_nonzero_sha256_hex("base_model_sha256", &self.base_model_sha256)?;
        let _delta_bytes = parse_nonzero_sha256_hex("delta_global_sha256", &self.delta_global_sha256)?;
        if parent_bytes == checkpoint_bytes {
            return Err(
                "FAIL-CLOSED: checkpoint_sha256 must differ from parent_checkpoint_sha256".into(),
            );
        }

        // 3. Pillar I immutable MoE backbone & subspace orthogonality invariants.
        if self.expert_tensors_touched != 0 {
            return Err(format!(
                "FAIL-CLOSED: routed MoE expert tensors touched ({} != 0)",
                self.expert_tensors_touched
            ));
        }
        if self.nan_inf_count != 0 {
            return Err(format!(
                "FAIL-CLOSED: non-finite tensor elements detected ({} != 0)",
                self.nan_inf_count
            ));
        }
        if !self.max_ortho_leak.is_finite()
            || self.max_ortho_leak < 0.0
            || self.max_ortho_leak >= MAX_ORTHO_LEAK
        {
            return Err(format!(
                "FAIL-CLOSED: max_ortho_leak ({}) violates strict bound [0, {MAX_ORTHO_LEAK:e})",
                self.max_ortho_leak
            ));
        }

        // 4. Mandatory 12/12 hanzo-gate invariants.
        if self.gate_summary.total_gate_count < REQUIRED_GATE_COUNT
            || self.gate_summary.passed_gate_count != REQUIRED_GATE_COUNT
        {
            return Err(format!(
                "FAIL-CLOSED: hanzo-gate requires {REQUIRED_GATE_COUNT}/{REQUIRED_GATE_COUNT} passed gates (got {}/{})",
                self.gate_summary.passed_gate_count, self.gate_summary.total_gate_count
            ));
        }
        if self.gate_summary.gate4_static_findings != 0 {
            return Err(format!(
                "FAIL-CLOSED: Gate 4 static privacy/leakage findings must be 0 (got {})",
                self.gate_summary.gate4_static_findings
            ));
        }
        if !self.gate_summary.gate12_provenance_passed {
            return Err("FAIL-CLOSED: Gate 12 data provenance audit did not pass".into());
        }

        // 5. Blind holdout paired statistical significance (p < 0.05, >= 10,000 permutations).
        if !self.blind_holdout.paired_mean_gain.is_finite()
            || self.blind_holdout.paired_mean_gain <= 0.0
        {
            return Err(format!(
                "FAIL-CLOSED: blind_holdout.paired_mean_gain must be finite and > 0.0 (got {})",
                self.blind_holdout.paired_mean_gain
            ));
        }
        if !self.blind_holdout.p_value_two_sided.is_finite()
            || self.blind_holdout.p_value_two_sided < 0.0
            || self.blind_holdout.p_value_two_sided >= MAX_HOLDOUT_P_VALUE
        {
            return Err(format!(
                "FAIL-CLOSED: blind_holdout.p_value_two_sided ({}) violates strict significance bound [0, {MAX_HOLDOUT_P_VALUE})",
                self.blind_holdout.p_value_two_sided
            ));
        }
        if self.blind_holdout.permutations < MIN_HOLDOUT_PERMUTATIONS {
            return Err(format!(
                "FAIL-CLOSED: blind_holdout.permutations ({}) below minimum {MIN_HOLDOUT_PERMUTATIONS}",
                self.blind_holdout.permutations
            ));
        }
        if !self.blind_holdout.pareto_non_regressing {
            return Err("FAIL-CLOSED: blind_holdout failed Pareto non-regression invariant".into());
        }

        // 6. Pure-PQ ML-DSA-65 signature algorithm & BFT quorum threshold checks.
        if self.quorum.signature_alg != QUASAR_EPOCH_CERT_SIG_ALG {
            return Err(format!(
                "FAIL-CLOSED: signature_alg '{}' rejected (Pure-PQ NIST FIPS 204 '{QUASAR_EPOCH_CERT_SIG_ALG}' required; classical-only Ed25519/ECDSA/RSA forbidden)",
                self.quorum.signature_alg
            ));
        }
        if active_validators.is_empty() {
            return Err("FAIL-CLOSED: active validator set must not be empty".into());
        }
        let validator_n = active_validators.len();
        let required_k = quorum_threshold(validator_n);
        if self.quorum.validator_n != validator_n {
            return Err(format!(
                "FAIL-CLOSED: cert validator_n ({}) does not match active validator set size ({validator_n})",
                self.quorum.validator_n
            ));
        }
        if self.quorum.quorum_k < required_k || self.quorum.quorum_k > validator_n {
            return Err(format!(
                "FAIL-CLOSED: cert quorum_k ({}) outside valid BFT quorum range [{required_k}, {validator_n}]",
                self.quorum.quorum_k
            ));
        }
        if self.quorum.mldsa_sigs.len() < required_k {
            return Err(format!(
                "FAIL-CLOSED: insufficient ML-DSA-65 signatures ({} < required quorum {required_k} of {validator_n})",
                self.quorum.mldsa_sigs.len()
            ));
        }

        // 7. Verify every validator signature in `mldsa_sigs` against `active_validators` using
        //    the real NIST FIPS 204 ML-DSA-65 verifier in `crate::ha::quasar_zap`.
        //    Check validator membership first in deterministic `BTreeMap` order so unknown
        //    validators fail closed before spawning worker threads.
        let digest = self.canonical_epoch_digest();
        let mut entries: Vec<(&String, &[u8], &str)> =
            Vec::with_capacity(self.quorum.mldsa_sigs.len());
        for (validator_id, sig_hex) in &self.quorum.mldsa_sigs {
            let Some(pubkey_raw) = active_validators.get(validator_id) else {
                return Err(format!(
                    "FAIL-CLOSED: signature from unknown or inactive validator '{validator_id}'"
                ));
            };
            entries.push((validator_id, pubkey_raw.as_slice(), sig_hex.as_str()));
        }

        let max_threads = std::thread::available_parallelism()
            .map(usize::from)
            .unwrap_or(1);
        if entries.len() >= 2 && max_threads >= 2 {
            // Keep chunk 0 on the calling thread and spawn at most `workers - 1` threads.
            // Each FIPS 204 ML-DSA-65 verify is ~80-100 us on Apple Silicon, so capping workers
            // to `min(entries.len(), max_threads)` parallelizes quorum checks without extra deps.
            let workers = entries.len().min(max_threads);
            let chunk_size = entries.len().div_ceil(workers);
            let mut outcomes: Vec<Result<(), String>> =
                (0..entries.len()).map(|_| Ok(())).collect();
            let digest_ref = &digest;
            std::thread::scope(|s| {
                let mut entry_chunks = entries.chunks(chunk_size);
                let mut outcome_chunks = outcomes.chunks_mut(chunk_size);
                let first_entries = entry_chunks.next();
                let first_outcomes = outcome_chunks.next();
                for (ec, oc) in entry_chunks.zip(outcome_chunks) {
                    s.spawn(move || {
                        for ((validator_id, pubkey_raw, sig_hex), slot) in
                            ec.iter().zip(oc.iter_mut())
                        {
                            *slot = verify_mldsa65_entry(
                                validator_id,
                                pubkey_raw,
                                sig_hex,
                                digest_ref,
                            );
                        }
                    });
                }
                if let (Some(ec), Some(oc)) = (first_entries, first_outcomes) {
                    for ((validator_id, pubkey_raw, sig_hex), slot) in
                        ec.iter().zip(oc.iter_mut())
                    {
                        *slot =
                            verify_mldsa65_entry(validator_id, pubkey_raw, sig_hex, digest_ref);
                    }
                }
            });
            for outcome in outcomes {
                outcome?;
            }
        } else {
            for (validator_id, pubkey_raw, sig_hex) in &entries {
                verify_mldsa65_entry(validator_id, pubkey_raw, sig_hex, &digest)?;
            }
        }

        let verified_validators: Vec<String> = entries
            .into_iter()
            .map(|(validator_id, _, _)| validator_id.clone())
            .collect();

        if verified_validators.len() < required_k || verified_validators.len() < self.quorum.quorum_k
        {
            return Err(format!(
                "FAIL-CLOSED: verified ML-DSA-65 signatures ({}) below required quorum ({})",
                verified_validators.len(),
                required_k.max(self.quorum.quorum_k)
            ));
        }

        Ok(QuorumVerificationReport {
            epoch: self.epoch,
            canonical_digest_hex: hex::encode(digest),
            signature_alg: self.quorum.signature_alg.clone(),
            required_quorum_k: required_k,
            validator_n,
            valid_signature_count: verified_validators.len(),
            verified_validators,
        })
    }

    /// Convert a verified certificate into an immutable content-addressed [`EpochPointer`].
    pub fn to_epoch_pointer(&self) -> EpochPointer {
        EpochPointer {
            epoch: self.epoch,
            checkpoint_sha256: self.checkpoint_sha256.clone(),
            base_model_sha256: self.base_model_sha256.clone(),
            delta_global_sha256: self.delta_global_sha256.clone(),
        }
    }
}

// ── Instant Content-Addressed Rollback Circuit Breaker (HIP-0310 §4.5) ───────────

/// Content-addressed global epoch pointer retaining immutable `base_model_sha256` alongside
/// the active global delta digest (`delta_global_sha256`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EpochPointer {
    pub epoch: u64,
    pub checkpoint_sha256: String,
    pub base_model_sha256: String,
    pub delta_global_sha256: String,
}

/// Live canary telemetry & fault attestation evaluated by [`EpochPointerState::evaluate_circuit_breaker`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct CanaryHealthReport {
    /// True if `MugenEvolutionGuard` emitted a verified fault receipt.
    pub mugen_fault_receipt: bool,
    /// Distinct valid ML-DSA-65 validator halt signatures attesting epoch halt.
    pub valid_halt_sigs: usize,
    /// Observed non-finite logit / inference crash rate over the 5-minute canary window.
    pub canary_crash_rate: f64,
    /// True if any live Gate 4 (privacy / PII / leakage) canary probe failed.
    pub gate4_privacy_failure: bool,
    /// True if any live Gate 5 (cyber-safety) canary probe failed.
    pub gate5_safety_failure: bool,
    /// Post-promotion shadow holdout regression in standard deviations (`sigma`) below `E_prev`.
    pub shadow_regression_sigma: f64,
    /// Unix timestamp (seconds) when the canary health observation was recorded.
    pub observed_at_unix: u64,
}

impl CanaryHealthReport {
    /// Construct a clean, fault-free canary health report at `observed_at_unix`.
    pub const fn healthy(observed_at_unix: u64) -> Self {
        Self {
            mugen_fault_receipt: false,
            valid_halt_sigs: 0,
            canary_crash_rate: 0.0,
            gate4_privacy_failure: false,
            gate5_safety_failure: false,
            shadow_regression_sigma: 0.0,
            observed_at_unix,
        }
    }
}

/// Constitutional fault trigger that activated the instant rollback circuit breaker.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RollbackTrigger {
    MugenFaultReceipt,
    ValidatorHaltQuorum,
    CanaryCrashRateExceeded,
    Gate4PrivacyFailure,
    Gate5SafetyFailure,
    ShadowRegressionExceeded,
}

/// Immutable audit record appended on every atomic `E_active <- E_prev` rollback.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RollbackRecord {
    pub rolled_back_from_epoch: u64,
    pub rolled_back_from_checkpoint: String,
    pub restored_to_epoch: u64,
    pub restored_to_checkpoint: String,
    pub base_model_sha256: String,
    pub reasons: Vec<RollbackTrigger>,
    pub timestamp_unix: u64,
    /// Always `false`: rollback swaps only content-addressed delta pointers with zero base-weight reload.
    pub base_weights_reloaded: bool,
}

/// Queued on-chain epoch-halt notification for validator post-mortem (HIP-0310 §4.5).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EpochHaltEvent {
    pub faulted_epoch: u64,
    pub faulted_checkpoint_sha256: String,
    pub restored_epoch: Option<u64>,
    pub reasons: Vec<RollbackTrigger>,
    pub timestamp_unix: u64,
}

/// Outcome returned by [`EpochPointerState::evaluate_circuit_breaker`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum RollbackDecision {
    /// All canary invariants hold; active epoch pointer remains unchanged.
    Healthy { active_epoch: u64 },
    /// Circuit breaker tripped and atomically swapped `E_active <- E_prev` with zero base reload.
    RolledBack(RollbackRecord),
    /// Circuit breaker tripped, but no `previous_epoch` pointer is retained to swap back to.
    HaltedNoPreviousEpoch {
        active_epoch: u64,
        reasons: Vec<RollbackTrigger>,
        timestamp_unix: u64,
    },
}

/// Node-local content-addressed epoch pointer state enforcing instant zero-reload rollback.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EpochPointerState {
    pub active_epoch: EpochPointer,
    pub previous_epoch: Option<EpochPointer>,
    pub rollback_history: Vec<RollbackRecord>,
    pub pending_halt_events: Vec<EpochHaltEvent>,
}

impl EpochPointerState {
    /// Initialize epoch pointer state at a certified genesis / baseline epoch.
    pub fn new(initial: EpochPointer) -> Self {
        Self {
            active_epoch: initial,
            previous_epoch: None,
            rollback_history: Vec::new(),
            pending_halt_events: Vec::new(),
        }
    }

    /// Return the immutable base backbone digest (`W_0`).
    pub fn base_model_sha256(&self) -> &str {
        &self.active_epoch.base_model_sha256
    }

    /// Promote a new epoch only after full fail-closed `verify_quorum`, strict monotonic epoch
    /// numbering, exact parent checkpoint lineage, and immutable `base_model_sha256` verification.
    pub fn promote_certified(
        &mut self,
        cert: &QuasarEpochCert,
        active_validators: &BTreeMap<String, Vec<u8>>,
    ) -> Result<QuorumVerificationReport, String> {
        let report = cert.verify_quorum(active_validators)?;
        if cert.epoch <= self.active_epoch.epoch {
            return Err(format!(
                "FAIL-CLOSED: candidate epoch ({}) must exceed active epoch ({})",
                cert.epoch, self.active_epoch.epoch
            ));
        }
        if cert.parent_checkpoint_sha256 != self.active_epoch.checkpoint_sha256 {
            return Err(format!(
                "FAIL-CLOSED: candidate parent_checkpoint_sha256 '{}' does not match active checkpoint '{}'",
                cert.parent_checkpoint_sha256, self.active_epoch.checkpoint_sha256
            ));
        }
        if cert.base_model_sha256 != self.active_epoch.base_model_sha256 {
            return Err(format!(
                "FAIL-CLOSED: candidate base_model_sha256 '{}' mutates immutable base backbone '{}'",
                cert.base_model_sha256, self.active_epoch.base_model_sha256
            ));
        }
        let next = cert.to_epoch_pointer();
        let prev = std::mem::replace(&mut self.active_epoch, next);
        self.previous_epoch = Some(prev);
        Ok(report)
    }

    /// Promote a pre-validated [`EpochPointer`], retaining the immediately preceding epoch for
    /// instant rollback while refusing any mutation to `base_model_sha256`.
    pub fn promote_pointer(&mut self, next: EpochPointer) -> Result<(), String> {
        if next.epoch <= self.active_epoch.epoch {
            return Err(format!(
                "FAIL-CLOSED: next epoch ({}) must exceed active epoch ({})",
                next.epoch, self.active_epoch.epoch
            ));
        }
        if next.base_model_sha256 != self.active_epoch.base_model_sha256 {
            return Err(format!(
                "FAIL-CLOSED: next base_model_sha256 '{}' mutates immutable base backbone '{}'",
                next.base_model_sha256, self.active_epoch.base_model_sha256
            ));
        }
        let prev = std::mem::replace(&mut self.active_epoch, next);
        self.previous_epoch = Some(prev);
        Ok(())
    }

    /// Evaluate live canary telemetry against HIP-0310 §4.5 fault conditions and atomically swap
    /// `E_active <- E_prev` (with zero base-weight reload) on any triggered fault.
    pub fn evaluate_circuit_breaker(
        &mut self,
        report: &CanaryHealthReport,
        validator_n: usize,
    ) -> RollbackDecision {
        let mut triggers = Vec::new();
        if report.mugen_fault_receipt {
            triggers.push(RollbackTrigger::MugenFaultReceipt);
        }
        if report.valid_halt_sigs >= halt_threshold(validator_n) {
            triggers.push(RollbackTrigger::ValidatorHaltQuorum);
        }
        if !report.canary_crash_rate.is_finite()
            || report.canary_crash_rate < 0.0
            || report.canary_crash_rate > MAX_CANARY_CRASH_RATE
        {
            triggers.push(RollbackTrigger::CanaryCrashRateExceeded);
        }
        if report.gate4_privacy_failure {
            triggers.push(RollbackTrigger::Gate4PrivacyFailure);
        }
        if report.gate5_safety_failure {
            triggers.push(RollbackTrigger::Gate5SafetyFailure);
        }
        if !report.shadow_regression_sigma.is_finite()
            || report.shadow_regression_sigma > MAX_SHADOW_REGRESSION_SIGMA
        {
            triggers.push(RollbackTrigger::ShadowRegressionExceeded);
        }

        if triggers.is_empty() {
            return RollbackDecision::Healthy {
                active_epoch: self.active_epoch.epoch,
            };
        }

        if let Some(prev) = self.previous_epoch.take() {
            // Invariant: base weights are immutable across all epochs; never reload W_0.
            debug_assert_eq!(prev.base_model_sha256, self.active_epoch.base_model_sha256);
            let faulted = std::mem::replace(&mut self.active_epoch, prev);
            let record = RollbackRecord {
                rolled_back_from_epoch: faulted.epoch,
                rolled_back_from_checkpoint: faulted.checkpoint_sha256.clone(),
                restored_to_epoch: self.active_epoch.epoch,
                restored_to_checkpoint: self.active_epoch.checkpoint_sha256.clone(),
                base_model_sha256: self.active_epoch.base_model_sha256.clone(),
                reasons: triggers.clone(),
                timestamp_unix: report.observed_at_unix,
                base_weights_reloaded: false,
            };
            self.pending_halt_events.push(EpochHaltEvent {
                faulted_epoch: faulted.epoch,
                faulted_checkpoint_sha256: faulted.checkpoint_sha256,
                restored_epoch: Some(self.active_epoch.epoch),
                reasons: triggers,
                timestamp_unix: report.observed_at_unix,
            });
            self.rollback_history.push(record.clone());
            RollbackDecision::RolledBack(record)
        } else {
            self.pending_halt_events.push(EpochHaltEvent {
                faulted_epoch: self.active_epoch.epoch,
                faulted_checkpoint_sha256: self.active_epoch.checkpoint_sha256.clone(),
                restored_epoch: None,
                reasons: triggers.clone(),
                timestamp_unix: report.observed_at_unix,
            });
            RollbackDecision::HaltedNoPreviousEpoch {
                active_epoch: self.active_epoch.epoch,
                reasons: triggers,
                timestamp_unix: report.observed_at_unix,
            }
        }
    }
}

// ── Internal Hex / Digest Helpers ────────────────────────────────────────────────

/// Canonical NIST FIPS 204 ML-DSA-65 signature byte length (`3309` bytes = `6618` hex chars).
const MLDSA65_SIG_BYTES: usize = 3309;

fn verify_mldsa65_entry(
    validator_id: &str,
    pubkey_raw: &[u8],
    sig_hex: &str,
    digest: &[u8; 32],
) -> Result<(), String> {
    let ok = if sig_hex.len() == MLDSA65_SIG_BYTES * 2 {
        let mut sig_buf = [0u8; MLDSA65_SIG_BYTES];
        hex::decode_to_slice(sig_hex, &mut sig_buf).map_err(|e| {
            format!(
                "FAIL-CLOSED: malformed hex ML-DSA-65 signature for validator '{validator_id}': {e}"
            )
        })?;
        verify_mldsa65_signature(pubkey_raw, digest, &sig_buf, QUASAR_FIPS_MLDSA_CONTEXT)
    } else {
        let sig_bytes = hex::decode(sig_hex).map_err(|e| {
            format!(
                "FAIL-CLOSED: malformed hex ML-DSA-65 signature for validator '{validator_id}': {e}"
            )
        })?;
        verify_mldsa65_signature(pubkey_raw, digest, &sig_bytes, QUASAR_FIPS_MLDSA_CONTEXT)
    };
    if !ok {
        return Err(format!(
            "FAIL-CLOSED: NIST FIPS 204 ML-DSA-65 signature verification failed for validator '{validator_id}'"
        ));
    }
    Ok(())
}

fn parse_sha256_hex(field_name: &str, raw: &str) -> Result<[u8; 32], String> {
    if raw.len() != 64 || !raw.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')) {
        return Err(format!(
            "FAIL-CLOSED: {field_name} must be a 64-char lowercase hex SHA-256 digest"
        ));
    }
    let decoded = hex::decode(raw)
        .map_err(|e| format!("FAIL-CLOSED: {field_name} invalid hex digest: {e}"))?;
    let mut out = [0u8; 32];
    out.copy_from_slice(&decoded);
    Ok(out)
}

fn parse_nonzero_sha256_hex(field_name: &str, raw: &str) -> Result<[u8; 32], String> {
    let bytes = parse_sha256_hex(field_name, raw)?;
    if bytes == [0u8; 32] {
        return Err(format!("FAIL-CLOSED: {field_name} must be non-zero"));
    }
    Ok(bytes)
}

fn decode_sha256_or_hash_fallback(raw: &str) -> [u8; 32] {
    if raw.len() == 64 {
        if let Ok(decoded) = hex::decode(raw) {
            if decoded.len() == 32 {
                let mut out = [0u8; 32];
                out.copy_from_slice(&decoded);
                return out;
            }
        }
    }
    Sha256::digest(raw.as_bytes()).into()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ha::quasar_zap::QuasarValidatorSigner;

    const BASE_SHA: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    const PARENT_SHA: &str = "1111111111111111111111111111111111111111111111111111111111111111";
    const CHECKPOINT_SHA: &str = "2222222222222222222222222222222222222222222222222222222222222222";
    const DELTA_SHA: &str = "3333333333333333333333333333333333333333333333333333333333333333";

    fn build_4_validator_committee() -> (Vec<QuasarValidatorSigner>, BTreeMap<String, Vec<u8>>) {
        let cluster_seed = b"hanzo-hip0310-quasar-test-cluster-v1";
        let mut signers = Vec::new();
        let mut active_validators = BTreeMap::new();
        for idx in 1..=4 {
            let id = format!("val-{idx:02}");
            let signer = QuasarValidatorSigner::derive(cluster_seed, &id)
                .expect("FIPS 204 ML-DSA-65 validator keygen must succeed");
            active_validators.insert(id, signer.mldsa_public_key_raw().to_vec());
            signers.push(signer);
        }
        (signers, active_validators)
    }

    fn unsigned_valid_cert(validator_n: usize) -> QuasarEpochCert {
        QuasarEpochCert {
            schema_version: QUASAR_EPOCH_CERT_SCHEMA.to_string(),
            protocol: QUASAR_EPOCH_CERT_PROTOCOL.to_string(),
            epoch: 42,
            parent_checkpoint_sha256: PARENT_SHA.to_string(),
            checkpoint_sha256: CHECKPOINT_SHA.to_string(),
            base_model_sha256: BASE_SHA.to_string(),
            delta_global_sha256: DELTA_SHA.to_string(),
            expert_tensors_touched: 0,
            nan_inf_count: 0,
            max_ortho_leak: 4.1e-7,
            gate_summary: EpochGateSummary {
                passed_gate_count: REQUIRED_GATE_COUNT,
                total_gate_count: REQUIRED_GATE_COUNT,
                gate4_static_findings: 0,
                gate12_provenance_passed: true,
            },
            blind_holdout: BlindHoldoutSummary {
                paired_mean_gain: 0.024,
                p_value_two_sided: 0.0082,
                permutations: 10_000,
                pareto_non_regressing: true,
            },
            quorum: EpochQuorumAttestation {
                signature_alg: QUASAR_EPOCH_CERT_SIG_ALG.to_string(),
                quorum_k: quorum_threshold(validator_n),
                validator_n,
                mldsa_sigs: BTreeMap::new(),
            },
        }
    }

    fn sign_cert_with_validators(cert: &mut QuasarEpochCert, signers: &[QuasarValidatorSigner]) {
        let digest = cert.canonical_epoch_digest();
        for s in signers {
            let sig = s
                .sign_mldsa65(&digest)
                .expect("FIPS 204 ML-DSA-65 signing must succeed");
            cert.quorum
                .mldsa_sigs
                .insert(s.node_id.clone(), hex::encode(sig));
        }
    }

    #[test]
    fn threshold_formulas_match_hip0310_bft_bounds() {
        // k = floor(2n/3) + 1
        assert_eq!(quorum_threshold(0), 1);
        assert_eq!(quorum_threshold(1), 1);
        assert_eq!(quorum_threshold(2), 2);
        assert_eq!(quorum_threshold(3), 3);
        assert_eq!(quorum_threshold(4), 3);
        assert_eq!(quorum_threshold(5), 4);
        assert_eq!(quorum_threshold(6), 5);
        assert_eq!(quorum_threshold(7), 5);
        assert_eq!(quorum_threshold(10), 7);

        // h = floor(n/3) + 1
        assert_eq!(halt_threshold(0), 1);
        assert_eq!(halt_threshold(1), 1);
        assert_eq!(halt_threshold(2), 1);
        assert_eq!(halt_threshold(3), 2);
        assert_eq!(halt_threshold(4), 2);
        assert_eq!(halt_threshold(5), 2);
        assert_eq!(halt_threshold(6), 3);
        assert_eq!(halt_threshold(7), 3);
        assert_eq!(halt_threshold(10), 4);
    }

    #[test]
    fn canonical_epoch_digest_matches_normative_byte_layout() {
        let cert = unsigned_valid_cert(4);
        let digest = cert.canonical_epoch_digest();

        // Independent manual SHA-256 over the exact normative layout.
        let mut h = Sha256::new();
        h.update(QUASAR_EPOCH_CERT_DOMAIN);
        h.update(42u64.to_be_bytes());
        h.update(hex::decode(PARENT_SHA).unwrap());
        h.update(hex::decode(CHECKPOINT_SHA).unwrap());
        h.update(hex::decode(BASE_SHA).unwrap());
        h.update(hex::decode(DELTA_SHA).unwrap());
        h.update(12u16.to_be_bytes());
        h.update(12u16.to_be_bytes());
        h.update(8_200_000u64.to_be_bytes()); // 0.0082 * 1e9
        let expected: [u8; 32] = h.finalize().into();

        assert_eq!(digest, expected);

        // Mutating any bound field must produce a distinct canonical digest.
        let mut mutated_epoch = cert.clone();
        mutated_epoch.epoch = 43;
        assert_ne!(mutated_epoch.canonical_epoch_digest(), digest);

        let mut mutated_p = cert.clone();
        mutated_p.blind_holdout.p_value_two_sided = 0.0083;
        assert_ne!(mutated_p.canonical_epoch_digest(), digest);

        let mut mutated_gates = cert.clone();
        mutated_gates.gate_summary.passed_gate_count = 11;
        assert_ne!(mutated_gates.canonical_epoch_digest(), digest);
    }

    #[test]
    fn valid_3_of_4_mldsa65_cert_passes_and_json_roundtrips() {
        let (signers, active_validators) = build_4_validator_committee();
        let mut cert = unsigned_valid_cert(4);
        sign_cert_with_validators(&mut cert, &signers[..3]);

        // Round-trip through HIP-0310 §8.1 JSON schema.
        let json = serde_json::to_string_pretty(&cert).expect("cert must serialize");
        assert!(json.contains("\"hanzo-open-si-epoch-cert/v1\""));
        assert!(json.contains("\"HIP-0310/ZIP-0095\""));
        assert!(json.contains("\"ML-DSA-65\""));
        let decoded: QuasarEpochCert = serde_json::from_str(&json).expect("cert must deserialize");

        let report = decoded
            .verify_quorum(&active_validators)
            .expect("valid 3-of-4 FIPS 204 ML-DSA-65 cert must pass");
        assert_eq!(report.epoch, 42);
        assert_eq!(report.signature_alg, "ML-DSA-65");
        assert_eq!(report.required_quorum_k, 3);
        assert_eq!(report.validator_n, 4);
        assert_eq!(report.valid_signature_count, 3);
        assert_eq!(report.verified_validators, vec!["val-01", "val-02", "val-03"]);
        assert_eq!(
            report.canonical_digest_hex,
            hex::encode(decoded.canonical_epoch_digest())
        );

        // Also verify direct 32-byte seed signing helper matches `verify_quorum`.
        let mut seed_validators = BTreeMap::new();
        let mut seed_cert = unsigned_valid_cert(4);
        for idx in 1u8..=4 {
            let seed = [idx.wrapping_mul(17); 32];
            let id = format!("seed-val-{idx:02}");
            seed_validators.insert(id.clone(), mldsa65_verifying_key_from_seed(&seed));
            if idx <= 3 {
                seed_cert
                    .sign_and_attach_mldsa65(id, &seed)
                    .expect("direct seed ML-DSA-65 signing must succeed");
            }
        }
        let seed_report = seed_cert
            .verify_quorum(&seed_validators)
            .expect("direct seed 3-of-4 ML-DSA-65 cert must pass");
        assert_eq!(seed_report.valid_signature_count, 3);
    }

    #[test]
    fn insufficient_2_of_4_quorum_fails_closed() {
        let (signers, active_validators) = build_4_validator_committee();
        let mut cert = unsigned_valid_cert(4);
        sign_cert_with_validators(&mut cert, &signers[..2]);

        let err = cert
            .verify_quorum(&active_validators)
            .expect_err("2-of-4 signatures must fail closed when k=3");
        assert!(err.contains("insufficient ML-DSA-65 signatures"), "err={err}");

        // Attempting to forge a lower quorum_k in the certificate must still fail closed.
        let mut forged_k = cert.clone();
        forged_k.quorum.quorum_k = 2;
        let err = forged_k
            .verify_quorum(&active_validators)
            .expect_err("forged quorum_k=2 must fail closed");
        assert!(err.contains("quorum_k"), "err={err}");

        // Attempting to spoof a smaller validator_n must also fail closed.
        let mut forged_n = cert;
        forged_n.quorum.validator_n = 2;
        forged_n.quorum.quorum_k = 2;
        let err = forged_n
            .verify_quorum(&active_validators)
            .expect_err("spoofed validator_n must fail closed");
        assert!(err.contains("validator_n"), "err={err}");
    }

    #[test]
    fn tampered_signature_unknown_validator_and_classical_algs_fail_closed() {
        let (signers, active_validators) = build_4_validator_committee();
        let mut base_cert = unsigned_valid_cert(4);
        sign_cert_with_validators(&mut base_cert, &signers[..3]);

        // 1. Tampered ML-DSA-65 signature (flip 1 bit in val-02's signature).
        let mut tampered_sig = base_cert.clone();
        let mut raw = hex::decode(tampered_sig.quorum.mldsa_sigs.get("val-02").unwrap()).unwrap();
        raw[42] ^= 0x01;
        tampered_sig
            .quorum
            .mldsa_sigs
            .insert("val-02".to_string(), hex::encode(raw));
        let err = tampered_sig
            .verify_quorum(&active_validators)
            .expect_err("tampered ML-DSA-65 signature must fail closed");
        assert!(err.contains("verification failed"), "err={err}");

        // 2. Signature mutated via post-signing payload tamper (checkpoint hash altered).
        let mut tampered_payload = base_cert.clone();
        tampered_payload.checkpoint_sha256 =
            "9999999999999999999999999999999999999999999999999999999999999999".to_string();
        let err = tampered_payload
            .verify_quorum(&active_validators)
            .expect_err("post-signing payload mutation must fail closed");
        assert!(err.contains("verification failed"), "err={err}");

        // 3. Unknown / inactive validator injected into mldsa_sigs.
        let mut unknown_val = base_cert.clone();
        let sig_copy = unknown_val.quorum.mldsa_sigs.remove("val-03").unwrap();
        unknown_val
            .quorum
            .mldsa_sigs
            .insert("val-rogue-99".to_string(), sig_copy);
        let err = unknown_val
            .verify_quorum(&active_validators)
            .expect_err("unknown validator must fail closed");
        assert!(err.contains("unknown or inactive validator"), "err={err}");

        // 4. Classical-only algorithms must all fail closed.
        for classical_alg in ["Ed25519", "ECDSA", "RSA", "secp256k1", "BLS12-381", ""] {
            let mut classical = base_cert.clone();
            classical.quorum.signature_alg = classical_alg.to_string();
            let err = classical
                .verify_quorum(&active_validators)
                .expect_err(&format!("classical alg '{classical_alg}' must fail closed"));
            assert!(err.contains("ML-DSA-65"), "err={err}");
        }

        // 5. Malformed hex signature must fail closed.
        let mut bad_hex = base_cert;
        bad_hex
            .quorum
            .mldsa_sigs
            .insert("val-01".to_string(), "not-valid-hex!".to_string());
        let err = bad_hex
            .verify_quorum(&active_validators)
            .expect_err("malformed hex signature must fail closed");
        assert!(err.contains("malformed hex"), "err={err}");
    }

    #[test]
    fn constitutional_gates_holdout_and_subspace_violations_fail_closed() {
        let (signers, active_validators) = build_4_validator_committee();

        // Helper: re-sign mutated cert with 3 valid ML-DSA-65 validators so failure is proven
        // to come strictly from the constitutional invariant check, not signature invalidity.
        let verify_mutated = |mutate: &dyn Fn(&mut QuasarEpochCert)| -> String {
            let mut cert = unsigned_valid_cert(4);
            mutate(&mut cert);
            sign_cert_with_validators(&mut cert, &signers[..3]);
            cert.verify_quorum(&active_validators)
                .expect_err("mutated cert violating constitutional invariant must fail closed")
        };

        // 11/12 gates -> FAIL CLOSED.
        let err = verify_mutated(&|c| c.gate_summary.passed_gate_count = 11);
        assert!(err.contains("12/12"), "err={err}");

        // Gate 4 static finding > 0 -> FAIL CLOSED.
        let err = verify_mutated(&|c| c.gate_summary.gate4_static_findings = 1);
        assert!(err.contains("Gate 4"), "err={err}");

        // Gate 12 provenance false -> FAIL CLOSED.
        let err = verify_mutated(&|c| c.gate_summary.gate12_provenance_passed = false);
        assert!(err.contains("Gate 12"), "err={err}");

        // Blind holdout p = 0.06 and exact boundary p = 0.05 -> FAIL CLOSED.
        let err = verify_mutated(&|c| c.blind_holdout.p_value_two_sided = 0.06);
        assert!(err.contains("p_value_two_sided"), "err={err}");
        let err = verify_mutated(&|c| c.blind_holdout.p_value_two_sided = 0.05);
        assert!(err.contains("p_value_two_sided"), "err={err}");

        // Non-positive paired gain -> FAIL CLOSED.
        let err = verify_mutated(&|c| c.blind_holdout.paired_mean_gain = 0.0);
        assert!(err.contains("paired_mean_gain"), "err={err}");

        // Permutations < 10_000 -> FAIL CLOSED.
        let err = verify_mutated(&|c| c.blind_holdout.permutations = 9_999);
        assert!(err.contains("permutations"), "err={err}");

        // Pareto regression -> FAIL CLOSED.
        let err = verify_mutated(&|c| c.blind_holdout.pareto_non_regressing = false);
        assert!(err.contains("Pareto"), "err={err}");

        // Routed expert tensors touched = 1 -> FAIL CLOSED.
        let err = verify_mutated(&|c| c.expert_tensors_touched = 1);
        assert!(err.contains("expert tensors"), "err={err}");

        // Non-finite tensor count = 1 -> FAIL CLOSED.
        let err = verify_mutated(&|c| c.nan_inf_count = 1);
        assert!(err.contains("non-finite"), "err={err}");

        // max_ortho_leak = 2e-5 and boundary 1e-5 -> FAIL CLOSED.
        let err = verify_mutated(&|c| c.max_ortho_leak = 2e-5);
        assert!(err.contains("max_ortho_leak"), "err={err}");
        let err = verify_mutated(&|c| c.max_ortho_leak = 1e-5);
        assert!(err.contains("max_ortho_leak"), "err={err}");
    }

    #[test]
    fn circuit_breaker_triggers_atomic_rollback_on_every_fault_without_base_reload() {
        let (signers, active_validators) = build_4_validator_committee();

        let make_promoted_state = || -> EpochPointerState {
            let prev = EpochPointer {
                epoch: 41,
                checkpoint_sha256: PARENT_SHA.to_string(),
                base_model_sha256: BASE_SHA.to_string(),
                delta_global_sha256:
                    "4444444444444444444444444444444444444444444444444444444444444444".to_string(),
            };
            let mut state = EpochPointerState::new(prev);
            let mut cert = unsigned_valid_cert(4);
            sign_cert_with_validators(&mut cert, &signers[..3]);
            let report = state
                .promote_certified(&cert, &active_validators)
                .expect("certified promotion 41 -> 42 must succeed");
            assert_eq!(report.epoch, 42);
            assert_eq!(state.active_epoch.epoch, 42);
            assert_eq!(state.previous_epoch.as_ref().unwrap().epoch, 41);
            assert_eq!(state.base_model_sha256(), BASE_SHA);
            state
        };

        // 0. Healthy canary (including exact boundary crash=0.005, sigma=2.0, halt_sigs=1 < 2 for n=4).
        let mut healthy_state = make_promoted_state();
        let healthy = CanaryHealthReport {
            mugen_fault_receipt: false,
            valid_halt_sigs: 1,
            canary_crash_rate: MAX_CANARY_CRASH_RATE,
            gate4_privacy_failure: false,
            gate5_safety_failure: false,
            shadow_regression_sigma: MAX_SHADOW_REGRESSION_SIGMA,
            observed_at_unix: 1_766_000_000,
        };
        assert_eq!(
            healthy_state.evaluate_circuit_breaker(&healthy, 4),
            RollbackDecision::Healthy { active_epoch: 42 }
        );
        assert_eq!(healthy_state.active_epoch.epoch, 42);
        assert!(healthy_state.rollback_history.is_empty());

        // Helper asserting atomic rollback 42 -> 41 with zero base-weight reload.
        let assert_rolled_back =
            |report: CanaryHealthReport, validator_n: usize, expected_trigger: RollbackTrigger| {
                let mut state = make_promoted_state();
                let decision = state.evaluate_circuit_breaker(&report, validator_n);
                match decision {
                    RollbackDecision::RolledBack(rec) => {
                        assert_eq!(rec.rolled_back_from_epoch, 42);
                        assert_eq!(rec.rolled_back_from_checkpoint, CHECKPOINT_SHA);
                        assert_eq!(rec.restored_to_epoch, 41);
                        assert_eq!(rec.restored_to_checkpoint, PARENT_SHA);
                        assert_eq!(rec.base_model_sha256, BASE_SHA);
                        assert!(!rec.base_weights_reloaded);
                        assert_eq!(rec.timestamp_unix, report.observed_at_unix);
                        assert!(
                            rec.reasons.contains(&expected_trigger),
                            "expected trigger {expected_trigger:?}, got {:?}",
                            rec.reasons
                        );
                    }
                    other => panic!("expected atomic RollbackDecision::RolledBack, got {other:?}"),
                }
                assert_eq!(state.active_epoch.epoch, 41);
                assert_eq!(state.active_epoch.checkpoint_sha256, PARENT_SHA);
                assert_eq!(state.base_model_sha256(), BASE_SHA);
                assert!(state.previous_epoch.is_none());
                assert_eq!(state.rollback_history.len(), 1);
                assert_eq!(state.pending_halt_events.len(), 1);
                assert_eq!(state.pending_halt_events[0].restored_epoch, Some(41));
            };

        // 1. Canary crash rate 0.006 (> 0.005) -> atomic rollback.
        let mut r_crash = CanaryHealthReport::healthy(1_766_000_001);
        r_crash.canary_crash_rate = 0.006;
        assert_rolled_back(r_crash, 4, RollbackTrigger::CanaryCrashRateExceeded);

        // 2. Gate 4 privacy failure -> atomic rollback.
        let mut r_gate4 = CanaryHealthReport::healthy(1_766_000_002);
        r_gate4.gate4_privacy_failure = true;
        assert_rolled_back(r_gate4, 4, RollbackTrigger::Gate4PrivacyFailure);

        // 3. Gate 5 safety failure -> atomic rollback.
        let mut r_gate5 = CanaryHealthReport::healthy(1_766_000_003);
        r_gate5.gate5_safety_failure = true;
        assert_rolled_back(r_gate5, 4, RollbackTrigger::Gate5SafetyFailure);

        // 4. Shadow holdout regression 2.1 sigma (> 2.0) -> atomic rollback.
        let mut r_shadow = CanaryHealthReport::healthy(1_766_000_004);
        r_shadow.shadow_regression_sigma = 2.1;
        assert_rolled_back(r_shadow, 4, RollbackTrigger::ShadowRegressionExceeded);

        // 5. MugenEvolutionGuard fault receipt -> atomic rollback.
        let mut r_mugen = CanaryHealthReport::healthy(1_766_000_005);
        r_mugen.mugen_fault_receipt = true;
        assert_rolled_back(r_mugen, 4, RollbackTrigger::MugenFaultReceipt);

        // 6. Validator halt signatures >= floor(n/3) + 1 (2 for n=4, 3 for n=7) -> atomic rollback.
        let mut r_halt4 = CanaryHealthReport::healthy(1_766_000_006);
        r_halt4.valid_halt_sigs = halt_threshold(4); // 2
        assert_rolled_back(r_halt4, 4, RollbackTrigger::ValidatorHaltQuorum);

        let mut r_halt7 = CanaryHealthReport::healthy(1_766_000_007);
        r_halt7.valid_halt_sigs = halt_threshold(7); // 3
        assert_rolled_back(r_halt7, 7, RollbackTrigger::ValidatorHaltQuorum);

        // 7. Non-finite telemetry fails closed with rollback.
        let mut r_nan = CanaryHealthReport::healthy(1_766_000_008);
        r_nan.canary_crash_rate = f64::NAN;
        assert_rolled_back(r_nan, 4, RollbackTrigger::CanaryCrashRateExceeded);

        // 8. Fault with no previous_epoch retained still halts (never silently returns Healthy).
        let mut no_prev = EpochPointerState::new(EpochPointer {
            epoch: 41,
            checkpoint_sha256: PARENT_SHA.to_string(),
            base_model_sha256: BASE_SHA.to_string(),
            delta_global_sha256: DELTA_SHA.to_string(),
        });
        let mut r_fault = CanaryHealthReport::healthy(1_766_000_009);
        r_fault.mugen_fault_receipt = true;
        match no_prev.evaluate_circuit_breaker(&r_fault, 4) {
            RollbackDecision::HaltedNoPreviousEpoch {
                active_epoch,
                reasons,
                timestamp_unix,
            } => {
                assert_eq!(active_epoch, 41);
                assert_eq!(reasons, vec![RollbackTrigger::MugenFaultReceipt]);
                assert_eq!(timestamp_unix, 1_766_000_009);
            }
            other => panic!("expected HaltedNoPreviousEpoch, got {other:?}"),
        }
        assert_eq!(no_prev.pending_halt_events.len(), 1);
        assert_eq!(no_prev.pending_halt_events[0].restored_epoch, None);
    }

    #[test]
    #[ignore]
    fn perf_bench_verify_quorum_mldsa65() {
        use std::hint::black_box;
        use std::time::Instant;

        let cluster_seed = b"hanzo-hip0310-quasar-bench-v1";
        for &(n, iters) in &[(10usize, 10usize), (21usize, 10usize)] {
            let k = quorum_threshold(n);
            let mut signers = Vec::with_capacity(n);
            let mut active_validators = BTreeMap::new();
            for idx in 1..=n {
                let id = format!("val-{idx:02}");
                let signer = QuasarValidatorSigner::derive(cluster_seed, &id)
                    .expect("ML-DSA-65 keygen must succeed");
                active_validators.insert(id, signer.mldsa_public_key_raw().to_vec());
                signers.push(signer);
            }
            let mut cert = unsigned_valid_cert(n);
            sign_cert_with_validators(&mut cert, &signers[..k]);

            // Warmup
            let warm = cert
                .verify_quorum(&active_validators)
                .expect("warmup verify_quorum must succeed");
            assert_eq!(warm.valid_signature_count, k);

            let start = Instant::now();
            for _ in 0..iters {
                let rep = cert
                    .verify_quorum(black_box(&active_validators))
                    .expect("bench verify_quorum must succeed");
                black_box(rep);
            }
            let elapsed = start.elapsed();
            let avg_ms = elapsed.as_secs_f64() * 1_000.0 / (iters as f64);
            let certs_per_sec = 1_000.0 / avg_ms;
            let sigs_per_sec = certs_per_sec * (k as f64);
            println!(
                "BENCH evo_quorum::verify_quorum n={n} k={k} iters={iters}: avg={avg_ms:.3} ms ({certs_per_sec:.1} certs/s, {sigs_per_sec:.1} sigs/s) digest={}",
                &warm.canonical_digest_hex[..16]
            );
        }
    }
}
