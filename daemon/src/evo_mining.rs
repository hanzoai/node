// Copyright (C) 2026, Hanzo AI, Inc. All rights reserved.
// SPDX-License-Identifier: BSD-3-Clause-Eco

//! Hierarchical Uniform Subspace (`Base ⊕ Global ⊕ P_⊥(Project) ⊕ P_⊥(User)`) and
//! Byzantine-Robust Federated AI Mining for `hanzod`.
//!
//! Enforces the L24..35 dense subspace invariant (`57` tensors, `0` routed experts),
//! strict Gram-Schmidt orthogonal projection (`max_ortho_leak < 1e-5` / `10 ppm`),
//! fail-closed Tier-0 Byzantine filtering, L2 norm clipping, robust aggregation
//! (`TrimmedMean`, `Krum`, `TiesRobust`), optional deterministic Box-Muller Gaussian
//! differential privacy noise, and canonical [`PouiWorkReceipt`] (`NullspaceDeltaStep`)
//! issuance for `$AI` Coin settlement via `PouiSettlement`.

#![deny(warnings)]

use crate::si_at_home::{validate_wallet_address, PouiWorkReceipt, WorkClass};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

/// Canonical tensor count for the L24..35 dense subspace (`0` routed experts).
pub const EVO_SUBSPACE_TENSOR_COUNT: usize = 57;

/// Maximum permitted routed expert diffs (strictly zero: dense subspace only).
pub const EVO_EXPERT_DIFFS_ALLOWED: u32 = 0;

/// Maximum permitted orthogonality leakage (`1e-5`).
pub const MAX_ORTHO_LEAK: f64 = 1e-5;

/// Maximum permitted orthogonality leakage in parts-per-million (`10 ppm = 1e-5`).
pub const MAX_ORTHO_LEAK_PPM: u32 = 10;

/// Canonical 3-tier hierarchy identifier reported by mining status & CLI.
pub const EVO_SUBSPACE_HIERARCHY: &str = "base+global+ortho(project)+ortho(user)";

/// Domain separation prefix for canonical subspace contribution digests.
pub const EVO_CONTRIBUTION_DOMAIN: &[u8] = b"hanzo:evo:subspace-contribution:v1\0";

/// Domain separation prefix for canonical subspace delta digests.
const EVO_DELTA_DOMAIN: &[u8] = b"hanzo:evo:subspace-delta:v1\0";

/// Default minimum cosine similarity trust threshold in basis points (`2500 bps = 0.25`).
pub const DEFAULT_MIN_COSINE_TRUST_BPS: i16 = 2500;

/// Default maximum L2 norm applied to each accepted contribution before aggregation.
pub const DEFAULT_MAX_L2_NORM: f64 = 10.0;

/// Numerical zero tolerance for norms and linear dependence checks.
const NORM_EPS: f64 = 1e-12;

/// Dense uniform-subspace weight delta (`57` tensors in L24..35, `0` routed expert diffs).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SubspaceDelta {
    pub tensor_count: usize,
    pub expert_diff_count: u32,
    pub weights: Vec<f64>,
}

impl SubspaceDelta {
    /// Construct a new [`SubspaceDelta`].
    pub fn new(tensor_count: usize, expert_diff_count: u32, weights: Vec<f64>) -> Self {
        Self {
            tensor_count,
            expert_diff_count,
            weights,
        }
    }

    /// True if any element in `weights` is `NaN` or infinite.
    pub fn has_non_finite(&self) -> bool {
        self.weights.iter().any(|w| !w.is_finite())
    }

    /// Euclidean (L2) norm of `weights`.
    pub fn l2_norm(&self) -> f64 {
        l2_norm_slice(&self.weights)
    }

    /// Cosine similarity with another [`SubspaceDelta`].
    ///
    /// Returns `f64::NAN` if either delta contains non-finite values, or `0.0` if
    /// dimensions differ, are empty, or either delta has zero norm.
    pub fn cosine_similarity(&self, other: &Self) -> f64 {
        if self.has_non_finite() || other.has_non_finite() {
            return f64::NAN;
        }
        cosine_similarity_slice(&self.weights, &other.weights).unwrap_or(0.0)
    }

    /// Canonical domain-separated SHA-256 digest over `(tensor_count, expert_diff_count, weights)`.
    pub fn sha256(&self) -> [u8; 32] {
        let mut hasher = Sha256::new();
        hasher.update(EVO_DELTA_DOMAIN);
        hasher.update((self.tensor_count as u64).to_be_bytes());
        hasher.update(self.expert_diff_count.to_be_bytes());
        hasher.update((self.weights.len() as u64).to_be_bytes());
        for &w in &self.weights {
            let canonical_bits = if w == 0.0 {
                0.0f64.to_bits()
            } else {
                w.to_bits()
            };
            hasher.update(canonical_bits.to_be_bytes());
        }
        hasher.finalize().into()
    }
}

/// Composed 3-tier hierarchical uniform subspace delta:
/// `ΔW_eff = ΔW_global + P_⊥^{global}(ΔW_project) + P_⊥^{global ∪ project}(ΔW_user)`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ComposedSubspace {
    pub global_delta: Vec<f64>,
    pub project_ortho_delta: Option<Vec<f64>>,
    pub user_ortho_delta: Option<Vec<f64>>,
    pub effective_delta: Vec<f64>,
    pub max_ortho_leak: f64,
    pub ortho_leak_ppm: u32,
}

/// Project `delta` strictly orthogonal to `span(basis)` via two-pass Modified Gram-Schmidt.
///
/// Returns `(projected, max_ortho_leak)` and fails closed if any input/output value is
/// non-finite, dimensions mismatch, or `max_ortho_leak >= MAX_ORTHO_LEAK` (`1e-5`).
pub fn project_orthogonal(delta: &[f64], basis: &[Vec<f64>]) -> Result<(Vec<f64>, f64), String> {
    if delta.is_empty() {
        return Err("delta vector must not be empty".into());
    }
    if delta.iter().any(|x| !x.is_finite()) {
        return Err("delta vector contains NaN or Inf".into());
    }
    let dim = delta.len();

    let mut ortho_basis: Vec<Vec<f64>> = Vec::with_capacity(basis.len());
    for (idx, b) in basis.iter().enumerate() {
        if b.len() != dim {
            return Err(format!(
                "basis vector {idx} dimension {} does not match delta dimension {dim}",
                b.len()
            ));
        }
        if b.iter().any(|x| !x.is_finite()) {
            return Err(format!("basis vector {idx} contains NaN or Inf"));
        }

        let mut v = b.clone();
        // Two passes of Modified Gram-Schmidt for machine-epsilon orthogonality.
        for _ in 0..2 {
            for u in &ortho_basis {
                let coeff = dot_product(&v, u);
                if !coeff.is_finite() {
                    return Err("non-finite Gram-Schmidt projection coefficient".into());
                }
                for (vi, &ui) in v.iter_mut().zip(u.iter()) {
                    *vi -= coeff * ui;
                }
            }
        }
        let norm = l2_norm_slice(&v);
        if !norm.is_finite() {
            return Err("non-finite basis norm during Gram-Schmidt".into());
        }
        if norm > NORM_EPS {
            for vi in &mut v {
                *vi /= norm;
            }
            ortho_basis.push(v);
        }
    }

    let delta_norm = l2_norm_slice(delta);
    if !delta_norm.is_finite() {
        return Err("non-finite delta L2 norm".into());
    }

    let mut projected = delta.to_vec();
    for _ in 0..2 {
        for u in &ortho_basis {
            let coeff = dot_product(&projected, u);
            if !coeff.is_finite() {
                return Err("non-finite projection coefficient".into());
            }
            for (pi, &ui) in projected.iter_mut().zip(u.iter()) {
                *pi -= coeff * ui;
            }
        }
    }

    if projected.iter().any(|x| !x.is_finite()) {
        return Err("projected delta contains NaN or Inf".into());
    }

    let proj_norm = l2_norm_slice(&projected);
    if !proj_norm.is_finite() {
        return Err("non-finite projected delta norm".into());
    }

    // If `delta` lies completely within `span(basis)`, zero out floating-point roundoff dust.
    if delta_norm <= NORM_EPS || proj_norm <= NORM_EPS * delta_norm {
        projected.fill(0.0);
        return Ok((projected, 0.0));
    }

    let mut max_leak = 0.0f64;
    for u in &ortho_basis {
        let leak = dot_product(&projected, u).abs() / proj_norm;
        if !leak.is_finite() {
            return Err("non-finite orthogonality leak against orthonormal basis".into());
        }
        if leak > max_leak {
            max_leak = leak;
        }
    }
    for b in basis {
        let b_norm = l2_norm_slice(b);
        if b_norm > NORM_EPS {
            let leak = dot_product(&projected, b).abs() / (proj_norm * b_norm);
            if !leak.is_finite() {
                return Err("non-finite orthogonality leak against raw basis".into());
            }
            if leak > max_leak {
                max_leak = leak;
            }
        }
    }

    if !max_leak.is_finite() || max_leak >= MAX_ORTHO_LEAK {
        return Err(format!(
            "orthogonality leak {max_leak:.3e} >= MAX_ORTHO_LEAK ({MAX_ORTHO_LEAK:.1e})"
        ));
    }

    Ok((projected, max_leak))
}

/// Compose the 3-tier hierarchical uniform subspace:
/// `ΔW_eff = ΔW_global + P_⊥^{global}(ΔW_project) + P_⊥^{global ∪ project}(ΔW_user)`
/// and verify fail-closed that `max_ortho_leak < MAX_ORTHO_LEAK` (`1e-5`).
pub fn compose_hierarchy(
    global: &[f64],
    project: Option<&[f64]>,
    user: Option<&[f64]>,
) -> Result<ComposedSubspace, String> {
    if global.is_empty() {
        return Err("global delta must not be empty".into());
    }
    if global.iter().any(|x| !x.is_finite()) {
        return Err("global delta contains NaN or Inf".into());
    }

    let dim = global.len();
    let mut basis: Vec<Vec<f64>> = vec![global.to_vec()];
    let mut effective = global.to_vec();
    let mut max_ortho_leak = 0.0f64;

    let project_ortho_delta = if let Some(proj_raw) = project {
        if proj_raw.len() != dim {
            return Err(format!(
                "project delta dimension {} does not match global dimension {dim}",
                proj_raw.len()
            ));
        }
        let (p_ortho, leak_p) = project_orthogonal(proj_raw, &basis)?;
        max_ortho_leak = max_ortho_leak.max(leak_p);
        for (e, &p) in effective.iter_mut().zip(p_ortho.iter()) {
            *e += p;
        }
        basis.push(p_ortho.clone());
        Some(p_ortho)
    } else {
        None
    };

    let user_ortho_delta = if let Some(user_raw) = user {
        if user_raw.len() != dim {
            return Err(format!(
                "user delta dimension {} does not match global dimension {dim}",
                user_raw.len()
            ));
        }
        let (u_ortho, leak_u) = project_orthogonal(user_raw, &basis)?;
        max_ortho_leak = max_ortho_leak.max(leak_u);
        for (e, &u) in effective.iter_mut().zip(u_ortho.iter()) {
            *e += u;
        }
        Some(u_ortho)
    } else {
        None
    };

    if effective.iter().any(|x| !x.is_finite()) {
        return Err("composed effective delta contains NaN or Inf".into());
    }
    if !max_ortho_leak.is_finite() || max_ortho_leak >= MAX_ORTHO_LEAK {
        return Err(format!(
            "composed max_ortho_leak {max_ortho_leak:.3e} >= MAX_ORTHO_LEAK ({MAX_ORTHO_LEAK:.1e})"
        ));
    }

    let ortho_leak_ppm = (max_ortho_leak * 1_000_000.0)
        .round()
        .clamp(0.0, f64::from(u32::MAX)) as u32;

    Ok(ComposedSubspace {
        global_delta: global.to_vec(),
        project_ortho_delta,
        user_ortho_delta,
        effective_delta: effective,
        max_ortho_leak,
        ortho_leak_ppm,
    })
}

/// Byzantine-robust federated aggregation rule.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
#[repr(u8)]
pub enum AggregationMethod {
    TrimmedMean = 0,
    Krum = 1,
    TiesRobust = 2,
}

impl AggregationMethod {
    /// Encode to canonical binary ZAP wire byte (`0..=2`).
    pub const fn to_wire(self) -> u8 {
        self as u8
    }

    /// Decode from canonical binary ZAP wire byte (`0..=2`).
    pub const fn from_wire(code: u8) -> Option<Self> {
        match code {
            0 => Some(Self::TrimmedMean),
            1 => Some(Self::Krum),
            2 => Some(Self::TiesRobust),
            _ => None,
        }
    }
}

/// Single miner's uniform-subspace delta contribution for an evolutionary epoch.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct EvoContribution {
    pub node_id: String,
    pub wallet_address: String,
    pub parent_epoch_id: u64,
    pub base_backbone_sha256: [u8; 32],
    pub parent_delta_sha256: [u8; 32],
    pub delta: SubspaceDelta,
    pub ortho_leak_ppm: u32,
    pub verifier_receipt_hash: [u8; 32],
    pub pq_attestation_hash: [u8; 32],
}

impl EvoContribution {
    /// Canonical domain-separated SHA-256 digest matching [`EVO_CONTRIBUTION_DOMAIN`].
    pub fn canonical_digest(&self) -> [u8; 32] {
        canonical_commitment_digest(
            &self.node_id,
            &self.wallet_address,
            self.parent_epoch_id,
            &self.base_backbone_sha256,
            &self.parent_delta_sha256,
            &self.delta.sha256(),
            self.delta.tensor_count,
            self.delta.expert_diff_count,
            self.ortho_leak_ppm,
            &self.verifier_receipt_hash,
            &self.pq_attestation_hash,
        )
    }
}

/// Valid signed cosine similarity basis-point bounds (`[-1.0000, +1.0000]`) matching
/// `EvoEpochRegistry.sol::{MIN_COSINE_BPS, MAX_COSINE_BPS}`.
pub const MIN_COSINE_TRUST_BPS: i16 = -10_000;
pub const MAX_COSINE_TRUST_BPS: i16 = 10_000;

/// On-chain `EvoEpochRegistry.SubspaceContribution` payload mirroring `EvoEpochRegistry.sol` 1:1.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OnchainSubspaceContribution {
    pub node_id: String,
    pub recipient: [u8; 20],
    pub parent_epoch_id: u64,
    pub base_backbone_sha256: [u8; 32],
    pub parent_delta_sha256: [u8; 32],
    pub delta_sha256: [u8; 32],
    pub expert_diff_count: u32,
    pub l2_norm_micro: u32,
    pub cosine_trust_bps: i16,
    pub ortho_leak_ppm: u32,
    pub verifier_receipt_hash: [u8; 32],
    pub pq_attestation_hash: [u8; 32],
}

impl OnchainSubspaceContribution {
    /// Build the exact `241 + node_id.len()` byte preimage for `EvoEpochRegistry.sol`.
    pub fn preimage(&self) -> Vec<u8> {
        onchain_contribution_preimage(
            &self.node_id,
            &self.recipient,
            self.parent_epoch_id,
            &self.base_backbone_sha256,
            &self.parent_delta_sha256,
            &self.delta_sha256,
            self.expert_diff_count,
            self.l2_norm_micro,
            self.cosine_trust_bps,
            self.ortho_leak_ppm,
            &self.verifier_receipt_hash,
            &self.pq_attestation_hash,
        )
    }

    /// Compute the canonical SHA-256 digest matching `EvoEpochRegistry.sol::computeContributionDigest`.
    pub fn compute_digest(&self) -> [u8; 32] {
        compute_onchain_contribution_digest(
            &self.node_id,
            &self.recipient,
            self.parent_epoch_id,
            &self.base_backbone_sha256,
            &self.parent_delta_sha256,
            &self.delta_sha256,
            self.expert_diff_count,
            self.l2_norm_micro,
            self.cosine_trust_bps,
            self.ortho_leak_ppm,
            &self.verifier_receipt_hash,
            &self.pq_attestation_hash,
        )
    }
}

/// Build the exact `241 + node_id.len()` byte SHA-256 preimage matching
/// `EvoEpochRegistry.sol::computeContributionDigest` byte-for-byte:
///
/// 1. `EVO_CONTRIBUTION_DOMAIN` : 35 bytes ASCII `"hanzo:evo:subspace-contribution:v1\0"`
/// 2. `node_id.len()`           :  4 bytes `u32` big-endian
/// 3. `node_id`                 :  N bytes UTF-8/ASCII
/// 4. `recipient`               : 20 bytes raw EVM address
/// 5. `parent_epoch_id`         :  8 bytes `u64` big-endian
/// 6. `base_backbone_sha256`    : 32 bytes raw SHA-256
/// 7. `parent_delta_sha256`     : 32 bytes raw SHA-256
/// 8. `delta_sha256`            : 32 bytes raw SHA-256
/// 9. `expert_diff_count`       :  4 bytes `u32` big-endian
/// 10. `l2_norm_micro`          :  4 bytes `u32` big-endian
/// 11. `cosine_trust_bps`       :  2 bytes `i16` big-endian two's complement
/// 12. `ortho_leak_ppm`         :  4 bytes `u32` big-endian
/// 13. `verifier_receipt_hash`  : 32 bytes raw SHA-256
/// 14. `pq_attestation_hash`    : 32 bytes raw SHA-256
#[allow(clippy::too_many_arguments)]
pub fn onchain_contribution_preimage(
    node_id: &str,
    recipient: &[u8; 20],
    parent_epoch_id: u64,
    base_backbone_sha256: &[u8; 32],
    parent_delta_sha256: &[u8; 32],
    delta_sha256: &[u8; 32],
    expert_diff_count: u32,
    l2_norm_micro: u32,
    cosine_trust_bps: i16,
    ortho_leak_ppm: u32,
    verifier_receipt_hash: &[u8; 32],
    pq_attestation_hash: &[u8; 32],
) -> Vec<u8> {
    let node_bytes = node_id.as_bytes();
    let mut preimage = Vec::with_capacity(241 + node_bytes.len());
    preimage.extend_from_slice(EVO_CONTRIBUTION_DOMAIN);
    preimage.extend_from_slice(&(node_bytes.len() as u32).to_be_bytes());
    preimage.extend_from_slice(node_bytes);
    preimage.extend_from_slice(recipient);
    preimage.extend_from_slice(&parent_epoch_id.to_be_bytes());
    preimage.extend_from_slice(base_backbone_sha256);
    preimage.extend_from_slice(parent_delta_sha256);
    preimage.extend_from_slice(delta_sha256);
    preimage.extend_from_slice(&expert_diff_count.to_be_bytes());
    preimage.extend_from_slice(&l2_norm_micro.to_be_bytes());
    preimage.extend_from_slice(&cosine_trust_bps.to_be_bytes());
    preimage.extend_from_slice(&ortho_leak_ppm.to_be_bytes());
    preimage.extend_from_slice(verifier_receipt_hash);
    preimage.extend_from_slice(pq_attestation_hash);
    preimage
}

/// Compute the canonical SHA-256 digest matching `EvoEpochRegistry.sol::computeContributionDigest`
/// (EVM precompile `0x02`) byte-for-byte over the exact `241 + node_id.len()` byte preimage.
#[allow(clippy::too_many_arguments)]
pub fn compute_onchain_contribution_digest(
    node_id: &str,
    recipient: &[u8; 20],
    parent_epoch_id: u64,
    base_backbone_sha256: &[u8; 32],
    parent_delta_sha256: &[u8; 32],
    delta_sha256: &[u8; 32],
    expert_diff_count: u32,
    l2_norm_micro: u32,
    cosine_trust_bps: i16,
    ortho_leak_ppm: u32,
    verifier_receipt_hash: &[u8; 32],
    pq_attestation_hash: &[u8; 32],
) -> [u8; 32] {
    let preimage = onchain_contribution_preimage(
        node_id,
        recipient,
        parent_epoch_id,
        base_backbone_sha256,
        parent_delta_sha256,
        delta_sha256,
        expert_diff_count,
        l2_norm_micro,
        cosine_trust_bps,
        ortho_leak_ppm,
        verifier_receipt_hash,
        pq_attestation_hash,
    );
    Sha256::digest(&preimage).into()
}

/// Canonical domain-separated SHA-256 digest over a subspace contribution commitment.
///
/// Shared between in-memory [`EvoContribution::canonical_digest`] and pure-binary ZAP `0x5C`
/// (`OP_EVO_COMMIT_REQ`) wire commitments so client and daemon compute bit-identical digests.
#[allow(clippy::too_many_arguments)]
pub fn canonical_commitment_digest(
    node_id: &str,
    wallet_address: &str,
    parent_epoch_id: u64,
    base_backbone_sha256: &[u8; 32],
    parent_delta_sha256: &[u8; 32],
    delta_sha256: &[u8; 32],
    tensor_count: usize,
    expert_diff_count: u32,
    ortho_leak_ppm: u32,
    verifier_receipt_hash: &[u8; 32],
    pq_attestation_hash: &[u8; 32],
) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(EVO_CONTRIBUTION_DOMAIN);
    update_len_prefixed(&mut h, node_id.as_bytes());
    update_len_prefixed(&mut h, wallet_address.as_bytes());
    h.update(parent_epoch_id.to_be_bytes());
    h.update(base_backbone_sha256);
    h.update(parent_delta_sha256);
    h.update(delta_sha256);
    h.update((tensor_count as u64).to_be_bytes());
    h.update(expert_diff_count.to_be_bytes());
    h.update(ortho_leak_ppm.to_be_bytes());
    h.update(verifier_receipt_hash);
    h.update(pq_attestation_hash);
    h.finalize().into()
}

/// Audit record for a contribution rejected fail-closed at Tier-0.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RejectedContribution {
    pub node_id: String,
    pub contribution_digest: [u8; 32],
    pub reason: String,
}

/// Result of Byzantine-robust federated aggregation and PoUI receipt emission.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct EvoAggregationResult {
    pub method: AggregationMethod,
    pub aggregated_delta: SubspaceDelta,
    pub aggregated_delta_sha256: [u8; 32],
    pub accepted_node_ids: Vec<String>,
    pub rejected: Vec<RejectedContribution>,
    pub receipts: Vec<PouiWorkReceipt>,
}

/// Execute fail-closed Tier-0 filtering, L2 norm clipping, Byzantine-robust aggregation,
/// optional deterministic Box-Muller Gaussian DP noise, and canonical `NullspaceDeltaStep`
/// [`PouiWorkReceipt`] issuance for every accepted contributor.
#[allow(clippy::too_many_arguments)]
pub fn aggregate_contributions(
    reference: &[f64],
    contributions: &[EvoContribution],
    method: AggregationMethod,
    max_l2_norm: f64,
    min_cosine_trust_bps: i16,
    dp_sigma: f64,
    dp_seed: u64,
) -> Result<EvoAggregationResult, String> {
    if reference.is_empty() {
        return Err("reference delta must not be empty".into());
    }
    if reference.iter().any(|x| !x.is_finite()) {
        return Err("reference delta contains NaN or Inf".into());
    }
    let ref_norm = l2_norm_slice(reference);
    if !ref_norm.is_finite() || ref_norm <= NORM_EPS {
        return Err("reference delta must have non-zero L2 norm".into());
    }
    if !max_l2_norm.is_finite() || max_l2_norm <= 0.0 {
        return Err("max_l2_norm must be finite and > 0".into());
    }
    if !dp_sigma.is_finite() || dp_sigma < 0.0 {
        return Err("dp_sigma must be finite and >= 0".into());
    }
    if contributions.is_empty() {
        return Err("contributions must not be empty".into());
    }

    let min_cosine = f64::from(min_cosine_trust_bps) / 10_000.0;
    let dim = reference.len();

    let mut accepted: Vec<&EvoContribution> = Vec::new();
    let mut clipped_vecs: Vec<Vec<f64>> = Vec::new();
    let mut rejected: Vec<RejectedContribution> = Vec::new();

    for c in contributions {
        let digest = c.canonical_digest();
        if let Err(reason) = validate_tier0(c, reference, dim, min_cosine) {
            rejected.push(RejectedContribution {
                node_id: c.node_id.clone(),
                contribution_digest: digest,
                reason,
            });
            continue;
        }

        let norm = c.delta.l2_norm();
        let clipped = if norm > max_l2_norm {
            let scale = max_l2_norm / norm;
            c.delta.weights.iter().map(|&w| w * scale).collect()
        } else {
            c.delta.weights.clone()
        };
        accepted.push(c);
        clipped_vecs.push(clipped);
    }

    if accepted.is_empty() {
        return Err("no contributions passed Byzantine Tier-0 filter".into());
    }

    let mut agg_weights = match method {
        AggregationMethod::TrimmedMean => aggregate_trimmed_mean(&clipped_vecs, dim),
        AggregationMethod::Krum => aggregate_krum(&clipped_vecs),
        AggregationMethod::TiesRobust => aggregate_ties_robust(&clipped_vecs, dim),
    };

    if dp_sigma > 0.0 {
        add_deterministic_gaussian_noise(&mut agg_weights, dp_sigma, dp_seed);
    }

    if agg_weights.iter().any(|x| !x.is_finite()) {
        return Err("aggregated delta contains non-finite values".into());
    }

    let aggregated_delta = SubspaceDelta {
        tensor_count: EVO_SUBSPACE_TENSOR_COUNT,
        expert_diff_count: EVO_EXPERT_DIFFS_ALLOWED,
        weights: agg_weights,
    };
    let aggregated_delta_sha256 = aggregated_delta.sha256();
    let output_digest_hex = hex::encode(aggregated_delta_sha256);

    let mut receipts = Vec::with_capacity(accepted.len());
    let mut accepted_node_ids = Vec::with_capacity(accepted.len());

    for c in &accepted {
        let verified_tokens = (c.delta.tensor_count as u64).max(1);
        let receipt = PouiWorkReceipt::new_sealed(
            c.node_id.clone(),
            c.wallet_address.clone(),
            WorkClass::NullspaceDeltaStep,
            hex::encode(c.base_backbone_sha256),
            hex::encode(c.parent_delta_sha256),
            output_digest_hex.clone(),
            verified_tokens,
            1,
            hex::encode(c.verifier_receipt_hash),
            true,
        )
        .map_err(|e| format!("failed to seal PoUI receipt for {}: {e}", c.node_id))?;

        accepted_node_ids.push(c.node_id.clone());
        receipts.push(receipt);
    }

    Ok(EvoAggregationResult {
        method,
        aggregated_delta,
        aggregated_delta_sha256,
        accepted_node_ids,
        rejected,
        receipts,
    })
}

fn validate_tier0(
    c: &EvoContribution,
    reference: &[f64],
    dim: usize,
    min_cosine: f64,
) -> Result<(), String> {
    if !is_valid_node_id(&c.node_id) {
        return Err("invalid node_id".into());
    }
    if validate_wallet_address(&c.wallet_address).is_err() {
        return Err("invalid wallet_address".into());
    }
    if c.base_backbone_sha256 == [0u8; 32] {
        return Err("base_backbone_sha256 must not be all zeros".into());
    }
    if c.parent_delta_sha256 == [0u8; 32] {
        return Err("parent_delta_sha256 must not be all zeros".into());
    }
    if c.delta.expert_diff_count != EVO_EXPERT_DIFFS_ALLOWED {
        return Err(format!(
            "expert_diff_count={} violates zero routed expert diff invariant",
            c.delta.expert_diff_count
        ));
    }
    if c.delta.tensor_count == 0 || c.delta.tensor_count > EVO_SUBSPACE_TENSOR_COUNT {
        return Err(format!(
            "tensor_count={} outside valid dense subspace bounds 1..={EVO_SUBSPACE_TENSOR_COUNT}",
            c.delta.tensor_count
        ));
    }
    if c.delta.weights.len() != dim {
        return Err(format!(
            "delta dimension {} does not match reference dimension {dim}",
            c.delta.weights.len()
        ));
    }
    if c.delta.has_non_finite() {
        return Err("delta contains NaN or Inf".into());
    }
    if c.ortho_leak_ppm > MAX_ORTHO_LEAK_PPM {
        return Err(format!(
            "ortho_leak_ppm={} exceeds MAX_ORTHO_LEAK_PPM ({MAX_ORTHO_LEAK_PPM})",
            c.ortho_leak_ppm
        ));
    }
    let norm = c.delta.l2_norm();
    if !norm.is_finite() || norm <= NORM_EPS {
        return Err("zero L2 norm delta".into());
    }
    let cos = cosine_similarity_slice(&c.delta.weights, reference)
        .ok_or_else(|| "cannot compute cosine similarity against reference".to_string())?;
    if !cos.is_finite() || cos < min_cosine {
        return Err(format!(
            "cosine similarity {cos:.4} < trust threshold {min_cosine:.4} (Byzantine/sign-flip guard)"
        ));
    }
    Ok(())
}

fn aggregate_trimmed_mean(vecs: &[Vec<f64>], dim: usize) -> Vec<f64> {
    let n = vecs.len();
    let trim = if n >= 3 {
        (n / 5).max(1).min((n - 1) / 2)
    } else {
        0
    };
    let mut out = vec![0.0f64; dim];
    let mut col = Vec::with_capacity(n);
    for (j, slot) in out.iter_mut().enumerate() {
        col.clear();
        for v in vecs {
            col.push(v[j]);
        }
        col.sort_by(f64::total_cmp);
        let kept = &col[trim..(n - trim)];
        let sum: f64 = kept.iter().copied().sum();
        *slot = sum / (kept.len() as f64);
    }
    out
}

fn aggregate_krum(vecs: &[Vec<f64>]) -> Vec<f64> {
    let n = vecs.len();
    if n == 1 {
        return vecs[0].clone();
    }
    let f = if n >= 5 { (n - 3) / 2 } else { 0 };
    let neighbors = n.saturating_sub(f).saturating_sub(2).max(1);

    let mut best_idx = 0usize;
    let mut best_score = f64::INFINITY;
    let mut dists = Vec::with_capacity(n - 1);

    for i in 0..n {
        dists.clear();
        for j in 0..n {
            if i == j {
                continue;
            }
            dists.push(squared_distance(&vecs[i], &vecs[j]));
        }
        dists.sort_by(f64::total_cmp);
        let score: f64 = dists.iter().take(neighbors).copied().sum();
        if score < best_score {
            best_score = score;
            best_idx = i;
        }
    }

    vecs[best_idx].clone()
}

fn aggregate_ties_robust(vecs: &[Vec<f64>], dim: usize) -> Vec<f64> {
    let mut out = vec![0.0f64; dim];
    let mut agreeing = Vec::with_capacity(vecs.len());
    for (j, slot) in out.iter_mut().enumerate() {
        let mut pos_count = 0usize;
        let mut neg_count = 0usize;
        let mut sum_all = 0.0f64;
        for v in vecs {
            let val = v[j];
            sum_all += val;
            if val > 0.0 {
                pos_count += 1;
            } else if val < 0.0 {
                neg_count += 1;
            }
        }
        let elected_sign = if pos_count > neg_count {
            1.0
        } else if neg_count > pos_count {
            -1.0
        } else if sum_all > 0.0 {
            1.0
        } else if sum_all < 0.0 {
            -1.0
        } else {
            0.0
        };
        if elected_sign == 0.0 {
            *slot = 0.0;
            continue;
        }
        agreeing.clear();
        for v in vecs {
            let val = v[j];
            if val * elected_sign > 0.0 {
                agreeing.push(val);
            }
        }
        if agreeing.is_empty() {
            *slot = 0.0;
            continue;
        }
        let m = agreeing.len();
        let trim = if m >= 3 {
            (m / 5).max(1).min((m - 1) / 2)
        } else {
            0
        };
        agreeing.sort_by(f64::total_cmp);
        let kept = &agreeing[trim..(m - trim)];
        let agree_sum: f64 = kept.iter().copied().sum();
        *slot = agree_sum / (kept.len() as f64);
    }
    out
}

/// Deterministic seeded SplitMix64 + Box-Muller Gaussian noise (zero external crates).
fn add_deterministic_gaussian_noise(weights: &mut [f64], sigma: f64, seed: u64) {
    let mut rng = SplitMix64::new(seed);
    let mut i = 0usize;
    while i < weights.len() {
        let u1 = rng.next_open_unit_f64();
        let u2 = rng.next_open_unit_f64();
        let r = (-2.0 * u1.ln()).sqrt();
        let theta = 2.0 * std::f64::consts::PI * u2;
        let z0 = r * theta.cos();
        let z1 = r * theta.sin();
        weights[i] += sigma * z0;
        if i + 1 < weights.len() {
            weights[i + 1] += sigma * z1;
        }
        i += 2;
    }
}

struct SplitMix64 {
    state: u64,
}

impl SplitMix64 {
    const fn new(seed: u64) -> Self {
        Self { state: seed }
    }

    fn next_u64(&mut self) -> u64 {
        self.state = self.state.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.state;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }

    /// Uniform strictly in `(0, 1)` so `ln(u1)` is always finite.
    fn next_open_unit_f64(&mut self) -> f64 {
        let top53 = self.next_u64() >> 11;
        ((top53 as f64) + 0.5) / ((1u64 << 53) as f64)
    }
}

fn dot_product(a: &[f64], b: &[f64]) -> f64 {
    a.iter().zip(b.iter()).map(|(&x, &y)| x * y).sum()
}

fn l2_norm_slice(v: &[f64]) -> f64 {
    v.iter().map(|&x| x * x).sum::<f64>().sqrt()
}

fn squared_distance(a: &[f64], b: &[f64]) -> f64 {
    a.iter()
        .zip(b.iter())
        .map(|(&x, &y)| {
            let d = x - y;
            d * d
        })
        .sum()
}

fn cosine_similarity_slice(a: &[f64], b: &[f64]) -> Option<f64> {
    if a.is_empty() || a.len() != b.len() {
        return None;
    }
    let na = l2_norm_slice(a);
    let nb = l2_norm_slice(b);
    if !na.is_finite() || !nb.is_finite() || na <= NORM_EPS || nb <= NORM_EPS {
        return None;
    }
    let cos = dot_product(a, b) / (na * nb);
    if !cos.is_finite() {
        return None;
    }
    Some(cos.clamp(-1.0, 1.0))
}

fn update_len_prefixed(hasher: &mut Sha256, bytes: &[u8]) {
    hasher.update((bytes.len() as u32).to_be_bytes());
    hasher.update(bytes);
}

fn is_valid_node_id(node_id: &str) -> bool {
    !node_id.is_empty()
        && node_id.len() <= 128
        && node_id
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))
}

#[cfg(test)]
mod tests {
    use super::*;

    const WALLET_A: &str = "0x70997970c51812dc3a010c7d01b50e0d17dc79c8";
    const WALLET_B: &str = "0x3c44cdddb6a900fa2b585dd299e03d12fa4293bc";
    const WALLET_C: &str = "0x90f79bf6eb2c4f870365e785982e1f101e93b906";
    const WALLET_D: &str = "0x15d34aaf54267db7d7c367839aaf71a00a2c6a65";
    const WALLET_E: &str = "0x9965507d1a55bcc2695c58ba16fb37d819b0a4dc";

    fn mk_contrib(
        node_id: &str,
        wallet: &str,
        weights: Vec<f64>,
        expert_diff_count: u32,
        ortho_leak_ppm: u32,
    ) -> EvoContribution {
        EvoContribution {
            node_id: node_id.to_string(),
            wallet_address: wallet.to_string(),
            parent_epoch_id: 42,
            base_backbone_sha256: [0x11; 32],
            parent_delta_sha256: [0x22; 32],
            delta: SubspaceDelta::new(EVO_SUBSPACE_TENSOR_COUNT, expert_diff_count, weights),
            ortho_leak_ppm,
            verifier_receipt_hash: [0x44; 32],
            pq_attestation_hash: [0x55; 32],
        }
    }

    #[test]
    fn three_tier_hierarchy_enforces_strict_orthogonality_under_1e_5() {
        let global = vec![1.0, 2.0, -0.5, 0.75, 1.25, -1.5, 0.25, 0.5];
        let project = vec![0.8, 1.1, 0.9, -0.4, 0.3, -0.2, 1.7, -0.6];
        let user = vec![-0.5, 0.6, 1.4, 1.2, -0.9, 0.8, 0.4, 1.3];

        let composed = compose_hierarchy(&global, Some(&project), Some(&user))
            .expect("3-tier hierarchical composition must succeed");

        assert!(
            composed.max_ortho_leak < MAX_ORTHO_LEAK,
            "max_ortho_leak {} >= 1e-5",
            composed.max_ortho_leak
        );
        assert!(composed.ortho_leak_ppm <= MAX_ORTHO_LEAK_PPM);

        let p_ortho = composed.project_ortho_delta.as_ref().unwrap();
        let u_ortho = composed.user_ortho_delta.as_ref().unwrap();

        // Verify pairwise orthogonality: <G, P_⊥> = 0, <G, U_⊥> = 0, <P_⊥, U_⊥> = 0.
        let cos_gp = cosine_similarity_slice(&global, p_ortho).unwrap().abs();
        let cos_gu = cosine_similarity_slice(&global, u_ortho).unwrap().abs();
        let cos_pu = cosine_similarity_slice(p_ortho, u_ortho).unwrap().abs();
        assert!(cos_gp < MAX_ORTHO_LEAK, "cos(G, P_⊥)={cos_gp}");
        assert!(cos_gu < MAX_ORTHO_LEAK, "cos(G, U_⊥)={cos_gu}");
        assert!(cos_pu < MAX_ORTHO_LEAK, "cos(P_⊥, U_⊥)={cos_pu}");

        // Verify exact reconstruction: ΔW_eff = ΔW_global + P_⊥(project) + P_⊥(user).
        for i in 0..global.len() {
            let expected = global[i] + p_ortho[i] + u_ortho[i];
            assert!(
                (composed.effective_delta[i] - expected).abs() < 1e-12,
                "idx {i}: got {}, expected {expected}",
                composed.effective_delta[i]
            );
        }

        // Dependent vector lying fully in span(basis) projects cleanly to zero with 0 leak.
        let scaled_global: Vec<f64> = global.iter().map(|&x| x * 3.5).collect();
        let (proj_zero, leak_zero) = project_orthogonal(&scaled_global, &[global.clone()]).unwrap();
        assert!(proj_zero.iter().all(|&x| x == 0.0));
        assert_eq!(leak_zero, 0.0);

        // Non-finite input fails closed.
        assert!(project_orthogonal(&[1.0, f64::NAN], &[vec![1.0, 0.0]]).is_err());
        assert!(compose_hierarchy(&[1.0, f64::INFINITY], None, None).is_err());
    }

    #[test]
    fn tier0_rejects_nonzero_expert_diffs_nan_ortho_leak_zero_norm_and_sign_flip_fail_closed() {
        let reference = vec![1.0, 0.5, 0.25, 0.75];

        let contributions = vec![
            // Valid honest contributor
            mk_contrib("honest-1", WALLET_A, vec![1.0, 0.48, 0.26, 0.74], 0, 2),
            // Expert diff violation (routed expert touched)
            mk_contrib("bad-expert", WALLET_B, vec![1.0, 0.5, 0.25, 0.75], 1, 0),
            // NaN poison
            mk_contrib("bad-nan", WALLET_C, vec![1.0, f64::NAN, 0.25, 0.75], 0, 0),
            // Inf poison
            mk_contrib("bad-inf", WALLET_C, vec![1.0, f64::INFINITY, 0.25, 0.75], 0, 0),
            // Orthogonality leak > 10 ppm
            mk_contrib("bad-leak", WALLET_D, vec![1.0, 0.5, 0.25, 0.75], 0, 11),
            // Zero norm
            mk_contrib("bad-zero", WALLET_D, vec![0.0, 0.0, 0.0, 0.0], 0, 0),
            // Byzantine sign-flip attack (cosine = -1.0)
            mk_contrib("bad-signflip", WALLET_E, vec![-1.0, -0.5, -0.25, -0.75], 0, 0),
        ];

        let res = aggregate_contributions(
            &reference,
            &contributions,
            AggregationMethod::TrimmedMean,
            DEFAULT_MAX_L2_NORM,
            DEFAULT_MIN_COSINE_TRUST_BPS,
            0.0,
            0,
        )
        .expect("honest contributor should succeed while Byzantine inputs are rejected");

        assert_eq!(res.accepted_node_ids, vec!["honest-1"]);
        assert_eq!(res.rejected.len(), 6);
        assert!(res
            .rejected
            .iter()
            .any(|r| r.node_id == "bad-expert" && r.reason.contains("expert_diff_count")));
        assert!(res
            .rejected
            .iter()
            .any(|r| r.node_id == "bad-nan" && r.reason.contains("NaN")));
        assert!(res
            .rejected
            .iter()
            .any(|r| r.node_id == "bad-leak" && r.reason.contains("ortho_leak_ppm")));
        assert!(res
            .rejected
            .iter()
            .any(|r| r.node_id == "bad-zero" && r.reason.contains("zero L2 norm")));
        assert!(res
            .rejected
            .iter()
            .any(|r| r.node_id == "bad-signflip" && r.reason.contains("cosine")));

        // Verify NullspaceDeltaStep PoUI receipt generated for honest contributor only.
        assert_eq!(res.receipts.len(), 1);
        let rcpt = &res.receipts[0];
        assert_eq!(rcpt.node_id, "honest-1");
        assert_eq!(rcpt.work_class, WorkClass::NullspaceDeltaStep);
        assert_eq!(rcpt.model_sha256, hex::encode([0x11; 32]));
        assert_eq!(rcpt.input_digest, hex::encode([0x22; 32]));
        assert_eq!(rcpt.output_digest, hex::encode(res.aggregated_delta_sha256));
        assert!(rcpt.spot_check_passed);
        assert!(rcpt.verify_digest());
        assert!(rcpt.compute_ai_coin_micro_units() > 0);
    }

    #[test]
    fn byzantine_robust_aggregators_trimmed_mean_krum_and_ties_resist_poisoned_outliers() {
        let reference = vec![1.0, 1.0, 1.0, 1.0];

        // 4 honest nodes tightly clustered around [1.0, 1.0, 1.0, 1.0]
        // + 1 subtle outlier that passes cosine >= 0.25 but poisons coordinates 2 & 3 with huge magnitude
        // + 1 overt sign-flip Byzantine node rejected at Tier-0.
        let contributions = vec![
            mk_contrib("honest-1", WALLET_A, vec![1.00, 1.02, 0.98, 1.00], 0, 1),
            mk_contrib("honest-2", WALLET_B, vec![0.99, 1.00, 1.01, 0.99], 0, 1),
            mk_contrib("honest-3", WALLET_C, vec![1.01, 0.98, 1.00, 1.02], 0, 1),
            mk_contrib("honest-4", WALLET_D, vec![1.00, 1.01, 0.99, 1.01], 0, 1),
            mk_contrib("subtle-outlier", WALLET_E, vec![50.0, 50.0, -10.0, -10.0], 0, 2),
            mk_contrib("overt-flip", WALLET_E, vec![-5.0, -5.0, -5.0, -5.0], 0, 0),
        ];

        for method in [
            AggregationMethod::TrimmedMean,
            AggregationMethod::Krum,
            AggregationMethod::TiesRobust,
        ] {
            let res = aggregate_contributions(
                &reference,
                &contributions,
                method,
                DEFAULT_MAX_L2_NORM,
                DEFAULT_MIN_COSINE_TRUST_BPS,
                0.0,
                0,
            )
            .expect("aggregation must succeed");

            assert_eq!(res.method, method);
            assert_eq!(res.accepted_node_ids.len(), 5);
            assert_eq!(res.rejected.len(), 1);
            assert_eq!(res.rejected[0].node_id, "overt-flip");
            assert_eq!(res.receipts.len(), 5);

            // Every coordinate of the aggregated delta must stay close to the honest cluster (~1.0),
            // completely resisting the subtle-outlier's negative coordinates and 50.0 spike!
            for (i, &w) in res.aggregated_delta.weights.iter().enumerate() {
                assert!(
                    (w - 1.0).abs() < 0.75,
                    "{method:?}: coord {i} drifted to {w} under poisoned outlier"
                );
            }
            assert!(
                res.aggregated_delta.cosine_similarity(&SubspaceDelta::new(
                    EVO_SUBSPACE_TENSOR_COUNT,
                    0,
                    reference.clone()
                )) > 0.95,
                "{method:?}: aggregated direction corrupted"
            );
        }
    }

    #[test]
    fn l2_norm_clipping_and_deterministic_dp_noise_work_correctly() {
        let reference = vec![1.0, 0.0, 0.0, 0.0];
        let huge = mk_contrib("huge-miner", WALLET_A, vec![100.0, 0.0, 0.0, 0.0], 0, 0);

        let clipped = aggregate_contributions(
            &reference,
            &[huge.clone()],
            AggregationMethod::TrimmedMean,
            2.5,
            DEFAULT_MIN_COSINE_TRUST_BPS,
            0.0,
            0,
        )
        .unwrap();
        assert!((clipped.aggregated_delta.l2_norm() - 2.5).abs() < 1e-12);
        assert!((clipped.aggregated_delta.weights[0] - 2.5).abs() < 1e-12);

        // Deterministic seeded Box-Muller Gaussian DP noise: identical seed -> identical delta & digest.
        let dp1 = aggregate_contributions(
            &reference,
            &[huge.clone()],
            AggregationMethod::TrimmedMean,
            2.5,
            DEFAULT_MIN_COSINE_TRUST_BPS,
            0.05,
            1337,
        )
        .unwrap();
        let dp2 = aggregate_contributions(
            &reference,
            &[huge.clone()],
            AggregationMethod::TrimmedMean,
            2.5,
            DEFAULT_MIN_COSINE_TRUST_BPS,
            0.05,
            1337,
        )
        .unwrap();
        let dp_diff_seed = aggregate_contributions(
            &reference,
            &[huge],
            AggregationMethod::TrimmedMean,
            2.5,
            DEFAULT_MIN_COSINE_TRUST_BPS,
            0.05,
            4242,
        )
        .unwrap();

        assert_eq!(dp1.aggregated_delta.weights, dp2.aggregated_delta.weights);
        assert_eq!(dp1.aggregated_delta_sha256, dp2.aggregated_delta_sha256);
        assert_ne!(
            dp1.aggregated_delta.weights,
            clipped.aggregated_delta.weights
        );
        assert_ne!(
            dp1.aggregated_delta_sha256,
            dp_diff_seed.aggregated_delta_sha256
        );
    }

    #[test]
    fn canonical_digest_matches_domain_and_commitment_helper() {
        let c = mk_contrib("miner-01", WALLET_A, vec![0.25, -0.5, 0.75, 1.0], 0, 3);
        let d1 = c.canonical_digest();
        let d2 = canonical_commitment_digest(
            &c.node_id,
            &c.wallet_address,
            c.parent_epoch_id,
            &c.base_backbone_sha256,
            &c.parent_delta_sha256,
            &c.delta.sha256(),
            c.delta.tensor_count,
            c.delta.expert_diff_count,
            c.ortho_leak_ppm,
            &c.verifier_receipt_hash,
            &c.pq_attestation_hash,
        );
        assert_eq!(d1, d2);
        assert_ne!(d1, [0u8; 32]);

        // Mutating parent_epoch_id changes canonical digest.
        let mut c_other = c.clone();
        c_other.parent_epoch_id += 1;
        assert_ne!(c.canonical_digest(), c_other.canonical_digest());

        // AggregationMethod wire round-trip.
        for (i, m) in [
            AggregationMethod::TrimmedMean,
            AggregationMethod::Krum,
            AggregationMethod::TiesRobust,
        ]
        .into_iter()
        .enumerate()
        {
            assert_eq!(m.to_wire(), i as u8);
            assert_eq!(AggregationMethod::from_wire(i as u8), Some(m));
        }
        assert_eq!(AggregationMethod::from_wire(3), None);
    }

    #[test]
    fn onchain_contribution_digest_matches_evo_epoch_registry_sol_vectors() {
        // Exact cross-language test vectors from `hanzoai/contracts/test/EvoEpochRegistry.t.sol`.
        let wallet_1: [u8; 20] = hex::decode("70997970C51812dc3A010C7d01b50e0d17dc79C8")
            .unwrap()
            .try_into()
            .unwrap();
        let wallet_2: [u8; 20] = hex::decode("3C44CdDdB6a900fa2b585dd299e03d12FA4293BC")
            .unwrap()
            .try_into()
            .unwrap();

        let preimage_pos = onchain_contribution_preimage(
            "bc250-home-01",
            &wallet_1,
            0,
            &[0x11; 32],
            &[0x00; 32],
            &[0x22; 32],
            0,
            125_000,
            8420,
            3,
            &[0x33; 32],
            &[0x44; 32],
        );
        assert_eq!(preimage_pos.len(), 241 + "bc250-home-01".len());
        assert_eq!(EVO_CONTRIBUTION_DOMAIN.len(), 35);

        let digest_pos = compute_onchain_contribution_digest(
            "bc250-home-01",
            &wallet_1,
            0,
            &[0x11; 32],
            &[0x00; 32],
            &[0x22; 32],
            0,
            125_000,
            8420,
            3,
            &[0x33; 32],
            &[0x44; 32],
        );
        assert_eq!(
            hex::encode(digest_pos),
            "d8770d6efcaa5f66b84f1e06d65b1df1528f99f852ca968e53a5feb35d1b7b94"
        );

        let preimage_neg = onchain_contribution_preimage(
            "byzantine-node-99",
            &wallet_2,
            7,
            &[0x11; 32],
            &[0xaa; 32],
            &[0xbb; 32],
            0,
            250_000,
            -3500,
            10,
            &[0xcc; 32],
            &[0xdd; 32],
        );
        assert_eq!(preimage_neg.len(), 241 + "byzantine-node-99".len());

        let contrib_neg = OnchainSubspaceContribution {
            node_id: "byzantine-node-99".to_string(),
            recipient: wallet_2,
            parent_epoch_id: 7,
            base_backbone_sha256: [0x11; 32],
            parent_delta_sha256: [0xaa; 32],
            delta_sha256: [0xbb; 32],
            expert_diff_count: 0,
            l2_norm_micro: 250_000,
            cosine_trust_bps: -3500,
            ortho_leak_ppm: 10,
            verifier_receipt_hash: [0xcc; 32],
            pq_attestation_hash: [0xdd; 32],
        };
        let digest_neg = contrib_neg.compute_digest();
        assert_eq!(
            hex::encode(digest_neg),
            "78d0e2dcf633c1316fa5cb16172b31e1fcbd70e5203eac6cbe1390c6378d073a"
        );

        // Mutating any single field changes the digest.
        let digest_mutated = compute_onchain_contribution_digest(
            "bc250-home-01",
            &wallet_1,
            0,
            &[0x11; 32],
            &[0x00; 32],
            &[0x22; 32],
            0,
            125_000,
            8420,
            4,
            &[0x33; 32],
            &[0x44; 32],
        );
        assert_ne!(digest_mutated, digest_pos);
    }
}
