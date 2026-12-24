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
use ring::digest::{Context as Sha256Context, SHA256};
use serde::{Deserialize, Serialize};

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

/// Minimum FP64 element count to fan out across `std::thread::scope` workers.
const PARALLEL_ELEM_THRESHOLD: usize = 65_536;

/// Stack buffer size (bytes) for batched `SubspaceDelta::sha256` hashing (512 FP64s per update).
const SHA256_STACK_BUF_BYTES: usize = 4096;
const SHA256_STACK_CHUNK_ELEMS: usize = SHA256_STACK_BUF_BYTES / 8;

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
        let mut hasher = Sha256Context::new(&SHA256);
        hasher.update(EVO_DELTA_DOMAIN);
        hasher.update(&(self.tensor_count as u64).to_be_bytes());
        hasher.update(&self.expert_diff_count.to_be_bytes());
        hasher.update(&(self.weights.len() as u64).to_be_bytes());
        let mut buf = [0u8; SHA256_STACK_BUF_BYTES];
        for chunk in self.weights.chunks(SHA256_STACK_CHUNK_ELEMS) {
            for (slot, &w) in buf.as_chunks_mut::<8>().0.iter_mut().zip(chunk.iter()) {
                let canonical_bits = if w == 0.0 { 0u64 } else { w.to_bits() };
                *slot = canonical_bits.to_be_bytes();
            }
            hasher.update(&buf[..chunk.len() * 8]);
        }
        digest_to_array(hasher.finish())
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
    let dim = delta.len();
    for (idx, b) in basis.iter().enumerate() {
        if b.len() != dim {
            return Err(format!(
                "basis vector {idx} dimension {} does not match delta dimension {dim}",
                b.len()
            ));
        }
    }

    if basis.is_empty() {
        let delta_sum_sq = sum_sq_slice(delta);
        if !delta_sum_sq.is_finite() {
            if delta.iter().any(|x| !x.is_finite()) {
                return Err("delta vector contains NaN or Inf".into());
            }
            return Err("non-finite delta L2 norm".into());
        }
        let delta_norm = delta_sum_sq.sqrt();
        let mut projected = delta.to_vec();
        if delta_norm <= NORM_EPS {
            projected.fill(0.0);
        }
        return Ok((projected, 0.0));
    }

    let workers = parallel_worker_count(dim, PARALLEL_ELEM_THRESHOLD / 2);
    if dim >= PARALLEL_ELEM_THRESHOLD && workers >= 2 {
        return project_orthogonal_parallel(delta, basis, workers);
    }

    project_orthogonal_serial(delta, basis)
}

fn project_orthogonal_serial(delta: &[f64], basis: &[Vec<f64>]) -> Result<(Vec<f64>, f64), String> {
    let delta_sum_sq = sum_sq_serial(delta);
    if !delta_sum_sq.is_finite() {
        if delta.iter().any(|x| !x.is_finite()) {
            return Err("delta vector contains NaN or Inf".into());
        }
        return Err("non-finite delta L2 norm".into());
    }
    let delta_norm = delta_sum_sq.sqrt();

    let mut ortho_basis: Vec<Vec<f64>> = Vec::with_capacity(basis.len());
    let mut raw_basis_norms: Vec<f64> = Vec::with_capacity(basis.len());

    for (idx, b) in basis.iter().enumerate() {
        let b_sum_sq = sum_sq_serial(b);
        if !b_sum_sq.is_finite() {
            if b.iter().any(|x| !x.is_finite()) {
                return Err(format!("basis vector {idx} contains NaN or Inf"));
            }
            return Err("non-finite basis norm during Gram-Schmidt".into());
        }
        let b_norm = b_sum_sq.sqrt();
        raw_basis_norms.push(b_norm);

        let mut v = b.clone();
        let norm = if ortho_basis.is_empty() {
            b_norm
        } else {
            let mut sum_sq = 0.0f64;
            for pass in 0..2 {
                let m = ortho_basis.len();
                for (u_idx, u) in ortho_basis.iter().enumerate() {
                    let coeff = dot_product_serial(&v, u);
                    if !coeff.is_finite() {
                        return Err("non-finite Gram-Schmidt projection coefficient".into());
                    }
                    if pass == 1 && u_idx + 1 == m {
                        sum_sq = axpy_sub_and_sum_sq_serial(&mut v, coeff, u);
                    } else {
                        axpy_sub_serial(&mut v, coeff, u);
                    }
                }
            }
            if !sum_sq.is_finite() {
                return Err("non-finite basis norm during Gram-Schmidt".into());
            }
            sum_sq.sqrt()
        };
        if !norm.is_finite() {
            return Err("non-finite basis norm during Gram-Schmidt".into());
        }
        if norm > NORM_EPS {
            scale_in_place_serial(&mut v, 1.0 / norm);
            ortho_basis.push(v);
        }
    }

    let mut projected = delta.to_vec();
    let proj_sum_sq = if ortho_basis.is_empty() {
        delta_sum_sq
    } else {
        let m = ortho_basis.len();
        let mut coeff = dot_product_serial(&projected, &ortho_basis[0]);
        let mut final_sum_sq = 0.0f64;
        for pass in 0..2 {
            for u_idx in 0..m {
                if !coeff.is_finite() {
                    return Err("non-finite projection coefficient".into());
                }
                let next_u = if u_idx + 1 < m {
                    Some(ortho_basis[u_idx + 1].as_slice())
                } else if pass == 0 {
                    Some(ortho_basis[0].as_slice())
                } else {
                    None
                };
                if let Some(nu) = next_u {
                    coeff = axpy_sub_and_dot_serial(&mut projected, coeff, &ortho_basis[u_idx], nu);
                } else {
                    final_sum_sq =
                        axpy_sub_and_sum_sq_serial(&mut projected, coeff, &ortho_basis[u_idx]);
                }
            }
        }
        final_sum_sq
    };

    if !proj_sum_sq.is_finite() {
        if projected.iter().any(|x| !x.is_finite()) {
            return Err("projected delta contains NaN or Inf".into());
        }
        return Err("non-finite projected delta norm".into());
    }
    let proj_norm = proj_sum_sq.sqrt();

    // If `delta` lies completely within `span(basis)`, zero out floating-point roundoff dust.
    if delta_norm <= NORM_EPS || proj_norm <= NORM_EPS * delta_norm {
        projected.fill(0.0);
        return Ok((projected, 0.0));
    }

    let mut max_leak = 0.0f64;
    for u in &ortho_basis {
        let leak = dot_product_serial(&projected, u).abs() / proj_norm;
        if !leak.is_finite() {
            return Err("non-finite orthogonality leak against orthonormal basis".into());
        }
        if leak > max_leak {
            max_leak = leak;
        }
    }
    for (b, &b_norm) in basis.iter().zip(raw_basis_norms.iter()) {
        if b_norm > NORM_EPS {
            let leak = dot_product_serial(&projected, b).abs() / (proj_norm * b_norm);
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

fn project_orthogonal_parallel(
    delta: &[f64],
    basis: &[Vec<f64>],
    workers: usize,
) -> Result<(Vec<f64>, f64), String> {
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::sync::Barrier;

    let dim = delta.len();
    let k = basis.len();
    let chunk_size = dim.div_ceil(workers);
    let actual_workers = dim.div_ceil(chunk_size);
    if actual_workers < 2 {
        return project_orthogonal_serial(delta, basis);
    }

    let mut work_basis: Vec<Vec<f64>> = basis.to_vec();
    let mut projected: Vec<f64> = delta.to_vec();

    let mut per_worker_basis: Vec<Vec<&mut [f64]>> = (0..actual_workers)
        .map(|_| Vec::with_capacity(k))
        .collect();
    for v in &mut work_basis {
        for (w, chunk) in v.chunks_mut(chunk_size).enumerate() {
            per_worker_basis[w].push(chunk);
        }
    }
    let mut per_worker_raw: Vec<Vec<&[f64]>> = (0..actual_workers)
        .map(|_| Vec::with_capacity(k))
        .collect();
    for b in basis {
        for (w, chunk) in b.chunks(chunk_size).enumerate() {
            per_worker_raw[w].push(chunk);
        }
    }
    let proj_chunks: Vec<&mut [f64]> = projected.chunks_mut(chunk_size).collect();
    let delta_chunks: Vec<&[f64]> = delta.chunks(chunk_size).collect();

    // Double-buffered multi-slot atomic reduction table: flipping `buf ^= 1` across consecutive
    // barriers guarantees fast workers entering step `s + 1` never overwrite slots still being
    // read by slower workers completing step `s`.
    let max_slots = (2 * k).max(k + 1);
    let buf_stride = max_slots * actual_workers;
    let partials: Vec<AtomicU64> = (0..2 * buf_stride)
        .map(|_| AtomicU64::new(0))
        .collect();
    let barrier = Barrier::new(actual_workers);

    struct BarrierReducer<'a> {
        partials: &'a [AtomicU64],
        barrier: &'a Barrier,
        tid: usize,
        workers: usize,
        stride: usize,
        buf: usize,
    }

    impl<'a> BarrierReducer<'a> {
        #[inline]
        fn reduce_one(&mut self, val: f64) -> f64 {
            let offset = self.buf * self.stride;
            self.buf ^= 1;
            self.partials[offset + self.tid].store(val.to_bits(), Ordering::Release);
            self.barrier.wait();
            let mut total = 0.0f64;
            for w in 0..self.workers {
                total += f64::from_bits(self.partials[offset + w].load(Ordering::Acquire));
            }
            total
        }

        #[inline]
        fn reduce_many(&mut self, vals: &[f64], out: &mut [f64]) {
            let offset = self.buf * self.stride;
            self.buf ^= 1;
            for (slot, &v) in vals.iter().enumerate() {
                self.partials[offset + slot * self.workers + self.tid]
                    .store(v.to_bits(), Ordering::Release);
            }
            self.barrier.wait();
            for (slot, dst) in out.iter_mut().enumerate() {
                let base = offset + slot * self.workers;
                let mut total = 0.0f64;
                for w in 0..self.workers {
                    total += f64::from_bits(self.partials[base + w].load(Ordering::Acquire));
                }
                *dst = total;
            }
        }
    }

    // Every worker takes identical deterministic branches after summing `partials` in index order
    // `0..actual_workers`, guaranteeing lockstep barrier participation and zero deadlock risk.
    let worker_results: Vec<Result<f64, u8>> = std::thread::scope(|s| {
        let partials_ref = &partials;
        let barrier_ref = &barrier;
        let mut handles = Vec::with_capacity(actual_workers - 1);

        let run_worker = move |tid: usize,
                               delta_c: &[f64],
                               raw_c: Vec<&[f64]>,
                               mut wb_c: Vec<&mut [f64]>,
                               proj_c: &mut [f64]|
              -> Result<f64, u8> {
            let mut reducer = BarrierReducer {
                partials: partials_ref,
                barrier: barrier_ref,
                tid,
                workers: actual_workers,
                stride: buf_stride,
                buf: 0,
            };

            // Phase 0: Fused finiteness + L2 norm^2 for `delta` and every raw basis vector `b[0..k]`.
            let mut local_norms_sq = Vec::with_capacity(1 + k);
            local_norms_sq.push(sum_sq_serial(delta_c));
            for b in &raw_c {
                local_norms_sq.push(sum_sq_serial(b));
            }
            let mut global_norms_sq = vec![0.0f64; 1 + k];
            reducer.reduce_many(&local_norms_sq, &mut global_norms_sq);

            let delta_sum_sq = global_norms_sq[0];
            if !delta_sum_sq.is_finite() {
                return Err(1);
            }
            let delta_norm = delta_sum_sq.sqrt();
            let mut raw_basis_norms = Vec::with_capacity(k);
            for &b_sq in &global_norms_sq[1..] {
                if !b_sq.is_finite() {
                    return Err(2);
                }
                raw_basis_norms.push(b_sq.sqrt());
            }

            // Phase 1: Two-pass Modified Gram-Schmidt orthonormalization of `wb_c[0..k]`.
            let mut active: Vec<usize> = Vec::with_capacity(k);
            for idx in 0..k {
                let norm = if active.is_empty() {
                    raw_basis_norms[idx]
                } else {
                    let m = active.len();
                    let mut coeff =
                        reducer.reduce_one(dot_product_serial(wb_c[idx], wb_c[active[0]]));
                    let mut final_sq = 0.0f64;
                    for pass in 0..2 {
                        for pos in 0..m {
                            if !coeff.is_finite() {
                                return Err(3);
                            }
                            let u_i = active[pos];
                            let next_u = if pos + 1 < m {
                                Some(active[pos + 1])
                            } else if pass == 0 {
                                Some(active[0])
                            } else {
                                None
                            };
                            let (left, right) = wb_c.split_at_mut(idx);
                            let v_slice = &mut right[0];
                            let u_slice = &left[u_i];
                            if let Some(nu_i) = next_u {
                                let nu_slice = &left[nu_i];
                                let local_next =
                                    axpy_sub_and_dot_serial(v_slice, coeff, u_slice, nu_slice);
                                coeff = reducer.reduce_one(local_next);
                            } else {
                                let local_sq =
                                    axpy_sub_and_sum_sq_serial(v_slice, coeff, u_slice);
                                final_sq = reducer.reduce_one(local_sq);
                            }
                        }
                    }
                    if !final_sq.is_finite() {
                        return Err(4);
                    }
                    final_sq.sqrt()
                };
                if !norm.is_finite() {
                    return Err(4);
                }
                if norm > NORM_EPS {
                    scale_in_place_serial(wb_c[idx], 1.0 / norm);
                    active.push(idx);
                }
            }

            // Phase 2: Two-pass MGS projection of `proj_c` against active orthonormal basis.
            let proj_sum_sq = if active.is_empty() {
                delta_sum_sq
            } else {
                let m = active.len();
                let mut coeff = reducer.reduce_one(dot_product_serial(proj_c, wb_c[active[0]]));
                let mut final_sq = 0.0f64;
                for pass in 0..2 {
                    for pos in 0..m {
                        if !coeff.is_finite() {
                            return Err(5);
                        }
                        let u_slice = &wb_c[active[pos]];
                        let next_u = if pos + 1 < m {
                            Some(&wb_c[active[pos + 1]])
                        } else if pass == 0 {
                            Some(&wb_c[active[0]])
                        } else {
                            None
                        };
                        if let Some(nu_slice) = next_u {
                            let local_next =
                                axpy_sub_and_dot_serial(proj_c, coeff, u_slice, nu_slice);
                            coeff = reducer.reduce_one(local_next);
                        } else {
                            let local_sq = axpy_sub_and_sum_sq_serial(proj_c, coeff, u_slice);
                            final_sq = reducer.reduce_one(local_sq);
                        }
                    }
                }
                final_sq
            };

            if !proj_sum_sq.is_finite() {
                return Err(6);
            }
            let proj_norm = proj_sum_sq.sqrt();

            if delta_norm <= NORM_EPS || proj_norm <= NORM_EPS * delta_norm {
                proj_c.fill(0.0);
                return Ok(0.0);
            }

            // Phase 3: Compute all orthogonality leak inner products in one batched reduction.
            let total_dots = active.len() + k;
            let mut local_dots = Vec::with_capacity(total_dots);
            for &u_i in &active {
                local_dots.push(dot_product_serial(proj_c, wb_c[u_i]));
            }
            for (b_idx, &b_norm) in raw_basis_norms.iter().enumerate() {
                if b_norm > NORM_EPS {
                    local_dots.push(dot_product_serial(proj_c, raw_c[b_idx]));
                } else {
                    local_dots.push(0.0);
                }
            }
            let mut global_dots = vec![0.0f64; total_dots];
            reducer.reduce_many(&local_dots, &mut global_dots);

            let mut max_leak = 0.0f64;
            for &d in &global_dots[..active.len()] {
                let leak = d.abs() / proj_norm;
                if !leak.is_finite() {
                    return Err(7);
                }
                if leak > max_leak {
                    max_leak = leak;
                }
            }
            for (&d, &b_norm) in global_dots[active.len()..]
                .iter()
                .zip(raw_basis_norms.iter())
            {
                if b_norm > NORM_EPS {
                    let leak = d.abs() / (proj_norm * b_norm);
                    if !leak.is_finite() {
                        return Err(8);
                    }
                    if leak > max_leak {
                        max_leak = leak;
                    }
                }
            }
            Ok(max_leak)
        };

        let mut iter_delta = delta_chunks.into_iter();
        let mut iter_raw = per_worker_raw.into_iter();
        let mut iter_wb = per_worker_basis.into_iter();
        let mut iter_proj = proj_chunks.into_iter();

        let d0 = iter_delta.next().unwrap();
        let r0 = iter_raw.next().unwrap();
        let w0 = iter_wb.next().unwrap();
        let p0 = iter_proj.next().unwrap();

        for tid in 1..actual_workers {
            let dc = iter_delta.next().unwrap();
            let rc = iter_raw.next().unwrap();
            let wc = iter_wb.next().unwrap();
            let pc = iter_proj.next().unwrap();
            handles.push(s.spawn(move || run_worker(tid, dc, rc, wc, pc)));
        }

        let mut results = Vec::with_capacity(actual_workers);
        results.push(run_worker(0, d0, r0, w0, p0));
        for h in handles {
            results.push(h.join().expect("project_orthogonal worker panicked"));
        }
        results
    });

    match worker_results[0] {
        Ok(max_leak) => {
            if !max_leak.is_finite() || max_leak >= MAX_ORTHO_LEAK {
                return Err(format!(
                    "orthogonality leak {max_leak:.3e} >= MAX_ORTHO_LEAK ({MAX_ORTHO_LEAK:.1e})"
                ));
            }
            Ok((projected, max_leak))
        }
        Err(1) => {
            if delta.iter().any(|x| !x.is_finite()) {
                Err("delta vector contains NaN or Inf".into())
            } else {
                Err("non-finite delta L2 norm".into())
            }
        }
        Err(2) => {
            for (idx, b) in basis.iter().enumerate() {
                if b.iter().any(|x| !x.is_finite()) {
                    return Err(format!("basis vector {idx} contains NaN or Inf"));
                }
            }
            Err("non-finite basis norm during Gram-Schmidt".into())
        }
        Err(3) => Err("non-finite Gram-Schmidt projection coefficient".into()),
        Err(4) => Err("non-finite basis norm during Gram-Schmidt".into()),
        Err(5) => Err("non-finite projection coefficient".into()),
        Err(6) => {
            if projected.iter().any(|x| !x.is_finite()) {
                Err("projected delta contains NaN or Inf".into())
            } else {
                Err("non-finite projected delta norm".into())
            }
        }
        Err(7) => Err("non-finite orthogonality leak against orthonormal basis".into()),
        _ => Err("non-finite orthogonality leak against raw basis".into()),
    }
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
    digest_to_array(ring::digest::digest(&SHA256, &preimage))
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
    let node_bytes = node_id.as_bytes();
    let wallet_bytes = wallet_address.as_bytes();
    let total_len = EVO_CONTRIBUTION_DOMAIN.len() + 4 + node_bytes.len() + 4 + wallet_bytes.len() + 184;
    if total_len <= 512 {
        let mut buf = [0u8; 512];
        let mut pos = 0usize;
        let mut push = |bytes: &[u8]| {
            buf[pos..pos + bytes.len()].copy_from_slice(bytes);
            pos += bytes.len();
        };
        push(EVO_CONTRIBUTION_DOMAIN);
        push(&(node_bytes.len() as u32).to_be_bytes());
        push(node_bytes);
        push(&(wallet_bytes.len() as u32).to_be_bytes());
        push(wallet_bytes);
        push(&parent_epoch_id.to_be_bytes());
        push(base_backbone_sha256);
        push(parent_delta_sha256);
        push(delta_sha256);
        push(&(tensor_count as u64).to_be_bytes());
        push(&expert_diff_count.to_be_bytes());
        push(&ortho_leak_ppm.to_be_bytes());
        push(verifier_receipt_hash);
        push(pq_attestation_hash);
        return digest_to_array(ring::digest::digest(&SHA256, &buf[..pos]));
    }
    let mut h = Sha256Context::new(&SHA256);
    h.update(EVO_CONTRIBUTION_DOMAIN);
    update_len_prefixed(&mut h, node_bytes);
    update_len_prefixed(&mut h, wallet_bytes);
    h.update(&parent_epoch_id.to_be_bytes());
    h.update(base_backbone_sha256);
    h.update(parent_delta_sha256);
    h.update(delta_sha256);
    h.update(&(tensor_count as u64).to_be_bytes());
    h.update(&expert_diff_count.to_be_bytes());
    h.update(&ortho_leak_ppm.to_be_bytes());
    h.update(verifier_receipt_hash);
    h.update(pq_attestation_hash);
    digest_to_array(h.finish())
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
    let ref_sum_sq = sum_sq_slice(reference);
    if !ref_sum_sq.is_finite() {
        if reference.iter().any(|x| !x.is_finite()) {
            return Err("reference delta contains NaN or Inf".into());
        }
        return Err("reference delta must have non-zero L2 norm".into());
    }
    let ref_norm = ref_sum_sq.sqrt();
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

    // Parallelize per-contributor Tier-0 validation + optional L2 clipping across contributors
    // for large deltas. `canonical_digest()` is computed lazily ONLY for rejected contributors.
    fn eval_tier0<'a>(
        c: &'a EvoContribution,
        reference: &[f64],
        ref_norm: f64,
        dim: usize,
        min_cosine: f64,
        max_l2_norm: f64,
    ) -> Result<WeightSlice<'a>, RejectedContribution> {
        match validate_and_clip_tier0(c, reference, ref_norm, dim, min_cosine, max_l2_norm) {
            Ok(w) => Ok(w),
            Err(reason) => Err(RejectedContribution {
                node_id: c.node_id.clone(),
                contribution_digest: c.canonical_digest(),
                reason,
            }),
        }
    }

    let max_threads = std::thread::available_parallelism()
        .map(usize::from)
        .unwrap_or(1);
    let outcomes: Vec<Result<WeightSlice<'_>, RejectedContribution>> =
        if contributions.len() >= 2 && dim >= 4_096 && max_threads >= 2 {
            let workers = contributions.len().min(max_threads);
            let chunk_size = contributions.len().div_ceil(workers);
            std::thread::scope(|s| {
                let mut chunks = contributions.chunks(chunk_size);
                let first = chunks.next().unwrap();
                let mut handles = Vec::new();
                for chunk in chunks {
                    handles.push(s.spawn(move || {
                        let mut local = Vec::with_capacity(chunk.len());
                        for c in chunk {
                            local.push(eval_tier0(
                                c,
                                reference,
                                ref_norm,
                                dim,
                                min_cosine,
                                max_l2_norm,
                            ));
                        }
                        local
                    }));
                }
                let mut all = Vec::with_capacity(contributions.len());
                for c in first {
                    all.push(eval_tier0(
                        c,
                        reference,
                        ref_norm,
                        dim,
                        min_cosine,
                        max_l2_norm,
                    ));
                }
                for h in handles {
                    all.extend(h.join().expect("tier0 validation worker panicked"));
                }
                all
            })
        } else {
            contributions
                .iter()
                .map(|c| eval_tier0(c, reference, ref_norm, dim, min_cosine, max_l2_norm))
                .collect()
        };

    let mut accepted: Vec<&EvoContribution> = Vec::with_capacity(contributions.len());
    let mut clipped_refs: Vec<WeightSlice<'_>> = Vec::with_capacity(contributions.len());
    let mut rejected: Vec<RejectedContribution> = Vec::new();

    for (c, outcome) in contributions.iter().zip(outcomes) {
        match outcome {
            Ok(w) => {
                accepted.push(c);
                clipped_refs.push(w);
            }
            Err(rej) => rejected.push(rej),
        }
    }

    if accepted.is_empty() {
        return Err("no contributions passed Byzantine Tier-0 filter".into());
    }

    let slices: Vec<&[f64]> = clipped_refs.iter().map(WeightSlice::as_slice).collect();
    let mut agg_weights = match method {
        AggregationMethod::TrimmedMean => aggregate_trimmed_mean(&slices, dim),
        AggregationMethod::Krum => aggregate_krum(&slices),
        AggregationMethod::TiesRobust => aggregate_ties_robust(&slices, dim),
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

enum WeightSlice<'a> {
    Borrowed(&'a [f64]),
    Owned(Vec<f64>),
}

impl<'a> WeightSlice<'a> {
    #[inline]
    fn as_slice(&self) -> &[f64] {
        match self {
            Self::Borrowed(s) => s,
            Self::Owned(v) => v.as_slice(),
        }
    }
}

fn validate_and_clip_tier0<'a>(
    c: &'a EvoContribution,
    reference: &[f64],
    ref_norm: f64,
    dim: usize,
    min_cosine: f64,
    max_l2_norm: f64,
) -> Result<WeightSlice<'a>, String> {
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

    // Single fused 8-way unrolled pass computes both `dot(weights, reference)` and `sum_sq(weights)`.
    // If `sum_sq` is finite, every element of `weights` is mathematically guaranteed finite.
    let (dot, sum_sq) = dot_and_sum_sq_a_serial(&c.delta.weights, reference);
    if !sum_sq.is_finite() {
        if c.delta.has_non_finite() {
            return Err("delta contains NaN or Inf".into());
        }
        return Err("zero L2 norm delta".into());
    }
    if c.ortho_leak_ppm > MAX_ORTHO_LEAK_PPM {
        return Err(format!(
            "ortho_leak_ppm={} exceeds MAX_ORTHO_LEAK_PPM ({MAX_ORTHO_LEAK_PPM})",
            c.ortho_leak_ppm
        ));
    }
    let norm = sum_sq.sqrt();
    if !norm.is_finite() || norm <= NORM_EPS {
        return Err("zero L2 norm delta".into());
    }
    let cos = dot / (norm * ref_norm);
    if !cos.is_finite() {
        return Err("cannot compute cosine similarity against reference".into());
    }
    let cos = cos.clamp(-1.0, 1.0);
    if cos < min_cosine {
        return Err(format!(
            "cosine similarity {cos:.4} < trust threshold {min_cosine:.4} (Byzantine/sign-flip guard)"
        ));
    }
    if norm > max_l2_norm {
        let scale = max_l2_norm / norm;
        let scaled: Vec<f64> = c.delta.weights.iter().map(|&w| w * scale).collect();
        Ok(WeightSlice::Owned(scaled))
    } else {
        Ok(WeightSlice::Borrowed(&c.delta.weights))
    }
}

#[inline]
fn sort_f64_total(slice: &mut [f64]) {
    if slice.len() <= 32 {
        for i in 1..slice.len() {
            let key = slice[i];
            let mut j = i;
            while j > 0 && slice[j - 1].total_cmp(&key) == std::cmp::Ordering::Greater {
                slice[j] = slice[j - 1];
                j -= 1;
            }
            slice[j] = key;
        }
    } else {
        slice.sort_by(f64::total_cmp);
    }
}

fn aggregate_trimmed_mean_range(vecs: &[&[f64]], out: &mut [f64], start: usize, trim: usize) {
    let n = vecs.len();
    let kept_end = n - trim;
    let kept_len = (kept_end - trim) as f64;
    let mut col = vec![0.0f64; n];
    for (offset, slot) in out.iter_mut().enumerate() {
        let j = start + offset;
        for (dst, v) in col.iter_mut().zip(vecs.iter()) {
            *dst = v[j];
        }
        sort_f64_total(&mut col);
        let mut sum = 0.0f64;
        for &val in &col[trim..kept_end] {
            sum += val;
        }
        *slot = sum / kept_len;
    }
}

fn aggregate_trimmed_mean(vecs: &[&[f64]], dim: usize) -> Vec<f64> {
    let n = vecs.len();
    let trim = if n >= 3 {
        (n / 5).max(1).min((n - 1) / 2)
    } else {
        0
    };
    let mut out = vec![0.0f64; dim];
    let workers = parallel_worker_count(dim, 8_192);
    if workers >= 2 {
        let chunk_size = dim.div_ceil(workers);
        std::thread::scope(|s| {
            let mut chunks = out.chunks_mut(chunk_size).enumerate();
            let first = chunks.next();
            for (idx, chunk) in chunks {
                let start = idx * chunk_size;
                s.spawn(move || aggregate_trimmed_mean_range(vecs, chunk, start, trim));
            }
            if let Some((idx, chunk)) = first {
                aggregate_trimmed_mean_range(vecs, chunk, idx * chunk_size, trim);
            }
        });
    } else {
        aggregate_trimmed_mean_range(vecs, &mut out, 0, trim);
    }
    out
}

fn aggregate_krum(vecs: &[&[f64]]) -> Vec<f64> {
    let n = vecs.len();
    if n == 1 {
        return vecs[0].to_vec();
    }
    let f = if n >= 5 { (n - 3) / 2 } else { 0 };
    let neighbors = n.saturating_sub(f).saturating_sub(2).max(1);

    // Compute upper-triangle pairwise squared-L2 distances once (d(i, j) == d(j, i) bit-identically).
    let num_pairs = n * (n - 1) / 2;
    let mut pairs: Vec<(usize, usize)> = Vec::with_capacity(num_pairs);
    for i in 0..n {
        for j in (i + 1)..n {
            pairs.push((i, j));
        }
    }

    let dim = vecs[0].len();
    let max_threads = std::thread::available_parallelism()
        .map(usize::from)
        .unwrap_or(1);
    let mut pair_dists = vec![0.0f64; num_pairs];
    if num_pairs >= 2 && dim >= 4_096 && max_threads >= 2 {
        let workers = num_pairs.min(max_threads);
        let chunk_size = num_pairs.div_ceil(workers);
        std::thread::scope(|s| {
            let mut p_chunks = pairs.chunks(chunk_size);
            let mut d_chunks = pair_dists.chunks_mut(chunk_size);
            let first_p = p_chunks.next();
            let first_d = d_chunks.next();
            for (pc, dc) in p_chunks.zip(d_chunks) {
                s.spawn(move || {
                    for (&(i, j), dst) in pc.iter().zip(dc.iter_mut()) {
                        *dst = squared_distance_serial(vecs[i], vecs[j]);
                    }
                });
            }
            if let (Some(pc), Some(dc)) = (first_p, first_d) {
                for (&(i, j), dst) in pc.iter().zip(dc.iter_mut()) {
                    *dst = squared_distance_serial(vecs[i], vecs[j]);
                }
            }
        });
    } else {
        for (&(i, j), dst) in pairs.iter().zip(pair_dists.iter_mut()) {
            *dst = squared_distance(vecs[i], vecs[j]);
        }
    }

    let mut dist_matrix = vec![0.0f64; n * n];
    for (&(i, j), &d) in pairs.iter().zip(pair_dists.iter()) {
        dist_matrix[i * n + j] = d;
        dist_matrix[j * n + i] = d;
    }

    let mut best_idx = 0usize;
    let mut best_score = f64::INFINITY;
    let mut dists = Vec::with_capacity(n - 1);

    for i in 0..n {
        dists.clear();
        let row = &dist_matrix[i * n..(i + 1) * n];
        for (j, &d) in row.iter().enumerate() {
            if i != j {
                dists.push(d);
            }
        }
        sort_f64_total(&mut dists);
        let score: f64 = dists.iter().take(neighbors).copied().sum();
        if score < best_score {
            best_score = score;
            best_idx = i;
        }
    }

    vecs[best_idx].to_vec()
}

fn aggregate_ties_robust_range(vecs: &[&[f64]], out: &mut [f64], start: usize) {
    let n = vecs.len();
    let mut vals = vec![0.0f64; n];
    let mut agreeing = Vec::with_capacity(n);
    for (offset, slot) in out.iter_mut().enumerate() {
        let j = start + offset;
        let mut pos_count = 0usize;
        let mut neg_count = 0usize;
        let mut sum_all = 0.0f64;
        for (dst, v) in vals.iter_mut().zip(vecs.iter()) {
            let val = v[j];
            *dst = val;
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
        for &val in &vals {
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
        sort_f64_total(&mut agreeing);
        let kept = &agreeing[trim..(m - trim)];
        let mut agree_sum = 0.0f64;
        for &val in kept {
            agree_sum += val;
        }
        *slot = agree_sum / (kept.len() as f64);
    }
}

fn aggregate_ties_robust(vecs: &[&[f64]], dim: usize) -> Vec<f64> {
    let mut out = vec![0.0f64; dim];
    let workers = parallel_worker_count(dim, 8_192);
    if workers >= 2 {
        let chunk_size = dim.div_ceil(workers);
        std::thread::scope(|s| {
            let mut chunks = out.chunks_mut(chunk_size).enumerate();
            let first = chunks.next();
            for (idx, chunk) in chunks {
                let start = idx * chunk_size;
                s.spawn(move || aggregate_ties_robust_range(vecs, chunk, start));
            }
            if let Some((idx, chunk)) = first {
                aggregate_ties_robust_range(vecs, chunk, idx * chunk_size);
            }
        });
    } else {
        aggregate_ties_robust_range(vecs, &mut out, 0);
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

#[inline]
fn parallel_worker_count(work_items: usize, min_per_worker: usize) -> usize {
    let max_threads = std::thread::available_parallelism()
        .map(usize::from)
        .unwrap_or(1);
    if max_threads <= 1 || work_items < min_per_worker.saturating_mul(2) {
        return 1;
    }
    (work_items / min_per_worker.max(1))
        .min(max_threads)
        .max(1)
}

#[inline]
fn dot_product_serial(a: &[f64], b: &[f64]) -> f64 {
    let n = a.len().min(b.len());
    let a = &a[..n];
    let b = &b[..n];
    let (mut s0, mut s1, mut s2, mut s3) = (0.0f64, 0.0f64, 0.0f64, 0.0f64);
    let (mut s4, mut s5, mut s6, mut s7) = (0.0f64, 0.0f64, 0.0f64, 0.0f64);
    let (chunks_a, rem_a) = a.as_chunks::<8>();
    let (chunks_b, rem_b) = b.as_chunks::<8>();
    for (ca, cb) in chunks_a.iter().zip(chunks_b.iter()) {
        s0 += ca[0] * cb[0];
        s1 += ca[1] * cb[1];
        s2 += ca[2] * cb[2];
        s3 += ca[3] * cb[3];
        s4 += ca[4] * cb[4];
        s5 += ca[5] * cb[5];
        s6 += ca[6] * cb[6];
        s7 += ca[7] * cb[7];
    }
    for (&x, &y) in rem_a.iter().zip(rem_b.iter()) {
        s0 += x * y;
    }
    ((s0 + s1) + (s2 + s3)) + ((s4 + s5) + (s6 + s7))
}

#[allow(dead_code)]
fn dot_product(a: &[f64], b: &[f64]) -> f64 {
    let n = a.len().min(b.len());
    let workers = parallel_worker_count(n, PARALLEL_ELEM_THRESHOLD / 2);
    if n >= PARALLEL_ELEM_THRESHOLD && workers >= 2 {
        let a = &a[..n];
        let b = &b[..n];
        let chunk_size = n.div_ceil(workers);
        std::thread::scope(|s| {
            let mut ca = a.chunks(chunk_size);
            let mut cb = b.chunks(chunk_size);
            let first = ca.next().zip(cb.next());
            let mut handles = Vec::new();
            for (xa, xb) in ca.zip(cb) {
                handles.push(s.spawn(move || dot_product_serial(xa, xb)));
            }
            let mut total = first.map_or(0.0, |(xa, xb)| dot_product_serial(xa, xb));
            for h in handles {
                total += h.join().expect("dot_product worker panicked");
            }
            total
        })
    } else {
        dot_product_serial(a, b)
    }
}

#[inline]
fn sum_sq_serial(v: &[f64]) -> f64 {
    let (mut s0, mut s1, mut s2, mut s3) = (0.0f64, 0.0f64, 0.0f64, 0.0f64);
    let (mut s4, mut s5, mut s6, mut s7) = (0.0f64, 0.0f64, 0.0f64, 0.0f64);
    let (chunks, rem) = v.as_chunks::<8>();
    for c in chunks {
        s0 += c[0] * c[0];
        s1 += c[1] * c[1];
        s2 += c[2] * c[2];
        s3 += c[3] * c[3];
        s4 += c[4] * c[4];
        s5 += c[5] * c[5];
        s6 += c[6] * c[6];
        s7 += c[7] * c[7];
    }
    for &x in rem {
        s0 += x * x;
    }
    ((s0 + s1) + (s2 + s3)) + ((s4 + s5) + (s6 + s7))
}

fn sum_sq_slice(v: &[f64]) -> f64 {
    let n = v.len();
    let workers = parallel_worker_count(n, PARALLEL_ELEM_THRESHOLD / 2);
    if n >= PARALLEL_ELEM_THRESHOLD && workers >= 2 {
        let chunk_size = n.div_ceil(workers);
        std::thread::scope(|s| {
            let mut chunks = v.chunks(chunk_size);
            let first = chunks.next();
            let mut handles = Vec::new();
            for c in chunks {
                handles.push(s.spawn(move || sum_sq_serial(c)));
            }
            let mut total = first.map_or(0.0, sum_sq_serial);
            for h in handles {
                total += h.join().expect("sum_sq_slice worker panicked");
            }
            total
        })
    } else {
        sum_sq_serial(v)
    }
}

fn l2_norm_slice(v: &[f64]) -> f64 {
    sum_sq_slice(v).sqrt()
}

#[inline]
fn dot_and_sum_sq_a_serial(a: &[f64], b: &[f64]) -> (f64, f64) {
    let n = a.len().min(b.len());
    let a = &a[..n];
    let b = &b[..n];
    let (mut d0, mut d1, mut d2, mut d3) = (0.0f64, 0.0f64, 0.0f64, 0.0f64);
    let (mut d4, mut d5, mut d6, mut d7) = (0.0f64, 0.0f64, 0.0f64, 0.0f64);
    let (mut n0, mut n1, mut n2, mut n3) = (0.0f64, 0.0f64, 0.0f64, 0.0f64);
    let (mut n4, mut n5, mut n6, mut n7) = (0.0f64, 0.0f64, 0.0f64, 0.0f64);
    let (chunks_a, rem_a) = a.as_chunks::<8>();
    let (chunks_b, rem_b) = b.as_chunks::<8>();
    for (ca, cb) in chunks_a.iter().zip(chunks_b.iter()) {
        let (a0, a1, a2, a3) = (ca[0], ca[1], ca[2], ca[3]);
        let (a4, a5, a6, a7) = (ca[4], ca[5], ca[6], ca[7]);
        d0 += a0 * cb[0];
        d1 += a1 * cb[1];
        d2 += a2 * cb[2];
        d3 += a3 * cb[3];
        d4 += a4 * cb[4];
        d5 += a5 * cb[5];
        d6 += a6 * cb[6];
        d7 += a7 * cb[7];
        n0 += a0 * a0;
        n1 += a1 * a1;
        n2 += a2 * a2;
        n3 += a3 * a3;
        n4 += a4 * a4;
        n5 += a5 * a5;
        n6 += a6 * a6;
        n7 += a7 * a7;
    }
    for (&x, &y) in rem_a.iter().zip(rem_b.iter()) {
        d0 += x * y;
        n0 += x * x;
    }
    let dot = ((d0 + d1) + (d2 + d3)) + ((d4 + d5) + (d6 + d7));
    let norm_sq = ((n0 + n1) + (n2 + n3)) + ((n4 + n5) + (n6 + n7));
    (dot, norm_sq)
}

#[inline]
fn dot_and_norms_serial(a: &[f64], b: &[f64]) -> (f64, f64, f64) {
    let n = a.len().min(b.len());
    let a = &a[..n];
    let b = &b[..n];
    let (mut d0, mut d1, mut d2, mut d3) = (0.0f64, 0.0f64, 0.0f64, 0.0f64);
    let (mut a0, mut a1, mut a2, mut a3) = (0.0f64, 0.0f64, 0.0f64, 0.0f64);
    let (mut b0, mut b1, mut b2, mut b3) = (0.0f64, 0.0f64, 0.0f64, 0.0f64);
    let (chunks_a, rem_a) = a.as_chunks::<4>();
    let (chunks_b, rem_b) = b.as_chunks::<4>();
    for (ca, cb) in chunks_a.iter().zip(chunks_b.iter()) {
        let (x0, x1, x2, x3) = (ca[0], ca[1], ca[2], ca[3]);
        let (y0, y1, y2, y3) = (cb[0], cb[1], cb[2], cb[3]);
        d0 += x0 * y0;
        d1 += x1 * y1;
        d2 += x2 * y2;
        d3 += x3 * y3;
        a0 += x0 * x0;
        a1 += x1 * x1;
        a2 += x2 * x2;
        a3 += x3 * x3;
        b0 += y0 * y0;
        b1 += y1 * y1;
        b2 += y2 * y2;
        b3 += y3 * y3;
    }
    for (&x, &y) in rem_a.iter().zip(rem_b.iter()) {
        d0 += x * y;
        a0 += x * x;
        b0 += y * y;
    }
    (
        (d0 + d1) + (d2 + d3),
        (a0 + a1) + (a2 + a3),
        (b0 + b1) + (b2 + b3),
    )
}

#[inline]
fn axpy_sub_serial(dst: &mut [f64], coeff: f64, u: &[f64]) {
    let n = dst.len().min(u.len());
    let dst = &mut dst[..n];
    let u = &u[..n];
    let (chunks_d, rem_d) = dst.as_chunks_mut::<8>();
    let (chunks_u, rem_u) = u.as_chunks::<8>();
    for (cd, cu) in chunks_d.iter_mut().zip(chunks_u.iter()) {
        cd[0] -= coeff * cu[0];
        cd[1] -= coeff * cu[1];
        cd[2] -= coeff * cu[2];
        cd[3] -= coeff * cu[3];
        cd[4] -= coeff * cu[4];
        cd[5] -= coeff * cu[5];
        cd[6] -= coeff * cu[6];
        cd[7] -= coeff * cu[7];
    }
    for (di, &ui) in rem_d.iter_mut().zip(rem_u.iter()) {
        *di -= coeff * ui;
    }
}

#[inline]
fn axpy_sub_and_dot_serial(dst: &mut [f64], coeff: f64, u: &[f64], next_u: &[f64]) -> f64 {
    let n = dst.len().min(u.len()).min(next_u.len());
    let dst = &mut dst[..n];
    let u = &u[..n];
    let next_u = &next_u[..n];
    let (mut s0, mut s1, mut s2, mut s3) = (0.0f64, 0.0f64, 0.0f64, 0.0f64);
    let (mut s4, mut s5, mut s6, mut s7) = (0.0f64, 0.0f64, 0.0f64, 0.0f64);
    let (chunks_d, rem_d) = dst.as_chunks_mut::<8>();
    let (chunks_u, rem_u) = u.as_chunks::<8>();
    let (chunks_n, rem_n) = next_u.as_chunks::<8>();
    for ((cd, cu), cn) in chunks_d
        .iter_mut()
        .zip(chunks_u.iter())
        .zip(chunks_n.iter())
    {
        let v0 = cd[0] - coeff * cu[0];
        let v1 = cd[1] - coeff * cu[1];
        let v2 = cd[2] - coeff * cu[2];
        let v3 = cd[3] - coeff * cu[3];
        let v4 = cd[4] - coeff * cu[4];
        let v5 = cd[5] - coeff * cu[5];
        let v6 = cd[6] - coeff * cu[6];
        let v7 = cd[7] - coeff * cu[7];
        cd[0] = v0;
        cd[1] = v1;
        cd[2] = v2;
        cd[3] = v3;
        cd[4] = v4;
        cd[5] = v5;
        cd[6] = v6;
        cd[7] = v7;
        s0 += v0 * cn[0];
        s1 += v1 * cn[1];
        s2 += v2 * cn[2];
        s3 += v3 * cn[3];
        s4 += v4 * cn[4];
        s5 += v5 * cn[5];
        s6 += v6 * cn[6];
        s7 += v7 * cn[7];
    }
    for ((di, &ui), &ni) in rem_d.iter_mut().zip(rem_u.iter()).zip(rem_n.iter()) {
        let v = *di - coeff * ui;
        *di = v;
        s0 += v * ni;
    }
    ((s0 + s1) + (s2 + s3)) + ((s4 + s5) + (s6 + s7))
}

#[inline]
fn axpy_sub_and_sum_sq_serial(dst: &mut [f64], coeff: f64, u: &[f64]) -> f64 {
    let n = dst.len().min(u.len());
    let dst = &mut dst[..n];
    let u = &u[..n];
    let (mut s0, mut s1, mut s2, mut s3) = (0.0f64, 0.0f64, 0.0f64, 0.0f64);
    let (mut s4, mut s5, mut s6, mut s7) = (0.0f64, 0.0f64, 0.0f64, 0.0f64);
    let (chunks_d, rem_d) = dst.as_chunks_mut::<8>();
    let (chunks_u, rem_u) = u.as_chunks::<8>();
    for (cd, cu) in chunks_d.iter_mut().zip(chunks_u.iter()) {
        let v0 = cd[0] - coeff * cu[0];
        let v1 = cd[1] - coeff * cu[1];
        let v2 = cd[2] - coeff * cu[2];
        let v3 = cd[3] - coeff * cu[3];
        let v4 = cd[4] - coeff * cu[4];
        let v5 = cd[5] - coeff * cu[5];
        let v6 = cd[6] - coeff * cu[6];
        let v7 = cd[7] - coeff * cu[7];
        cd[0] = v0;
        cd[1] = v1;
        cd[2] = v2;
        cd[3] = v3;
        cd[4] = v4;
        cd[5] = v5;
        cd[6] = v6;
        cd[7] = v7;
        s0 += v0 * v0;
        s1 += v1 * v1;
        s2 += v2 * v2;
        s3 += v3 * v3;
        s4 += v4 * v4;
        s5 += v5 * v5;
        s6 += v6 * v6;
        s7 += v7 * v7;
    }
    for (di, &ui) in rem_d.iter_mut().zip(rem_u.iter()) {
        let v = *di - coeff * ui;
        *di = v;
        s0 += v * v;
    }
    ((s0 + s1) + (s2 + s3)) + ((s4 + s5) + (s6 + s7))
}

#[inline]
fn scale_in_place_serial(dst: &mut [f64], factor: f64) {
    let (chunks, rem) = dst.as_chunks_mut::<8>();
    for c in chunks {
        c[0] *= factor;
        c[1] *= factor;
        c[2] *= factor;
        c[3] *= factor;
        c[4] *= factor;
        c[5] *= factor;
        c[6] *= factor;
        c[7] *= factor;
    }
    for x in rem {
        *x *= factor;
    }
}

#[inline]
fn squared_distance_serial(a: &[f64], b: &[f64]) -> f64 {
    let n = a.len().min(b.len());
    let a = &a[..n];
    let b = &b[..n];
    let (mut s0, mut s1, mut s2, mut s3) = (0.0f64, 0.0f64, 0.0f64, 0.0f64);
    let (mut s4, mut s5, mut s6, mut s7) = (0.0f64, 0.0f64, 0.0f64, 0.0f64);
    let (chunks_a, rem_a) = a.as_chunks::<8>();
    let (chunks_b, rem_b) = b.as_chunks::<8>();
    for (ca, cb) in chunks_a.iter().zip(chunks_b.iter()) {
        let d0 = ca[0] - cb[0];
        let d1 = ca[1] - cb[1];
        let d2 = ca[2] - cb[2];
        let d3 = ca[3] - cb[3];
        let d4 = ca[4] - cb[4];
        let d5 = ca[5] - cb[5];
        let d6 = ca[6] - cb[6];
        let d7 = ca[7] - cb[7];
        s0 += d0 * d0;
        s1 += d1 * d1;
        s2 += d2 * d2;
        s3 += d3 * d3;
        s4 += d4 * d4;
        s5 += d5 * d5;
        s6 += d6 * d6;
        s7 += d7 * d7;
    }
    for (&x, &y) in rem_a.iter().zip(rem_b.iter()) {
        let d = x - y;
        s0 += d * d;
    }
    ((s0 + s1) + (s2 + s3)) + ((s4 + s5) + (s6 + s7))
}

fn squared_distance(a: &[f64], b: &[f64]) -> f64 {
    let n = a.len().min(b.len());
    let workers = parallel_worker_count(n, PARALLEL_ELEM_THRESHOLD / 2);
    if n >= PARALLEL_ELEM_THRESHOLD && workers >= 2 {
        let a = &a[..n];
        let b = &b[..n];
        let chunk_size = n.div_ceil(workers);
        std::thread::scope(|s| {
            let mut ca = a.chunks(chunk_size);
            let mut cb = b.chunks(chunk_size);
            let first = ca.next().zip(cb.next());
            let mut handles = Vec::new();
            for (xa, xb) in ca.zip(cb) {
                handles.push(s.spawn(move || squared_distance_serial(xa, xb)));
            }
            let mut total = first.map_or(0.0, |(xa, xb)| squared_distance_serial(xa, xb));
            for h in handles {
                total += h.join().expect("squared_distance worker panicked");
            }
            total
        })
    } else {
        squared_distance_serial(a, b)
    }
}

fn cosine_similarity_slice(a: &[f64], b: &[f64]) -> Option<f64> {
    if a.is_empty() || a.len() != b.len() {
        return None;
    }
    let n = a.len();
    let workers = parallel_worker_count(n, PARALLEL_ELEM_THRESHOLD / 2);
    let (dot, sa, sb) = if n >= PARALLEL_ELEM_THRESHOLD && workers >= 2 {
        let chunk_size = n.div_ceil(workers);
        std::thread::scope(|s| {
            let mut ca = a.chunks(chunk_size);
            let mut cb = b.chunks(chunk_size);
            let first = ca.next().zip(cb.next());
            let mut handles = Vec::new();
            for (xa, xb) in ca.zip(cb) {
                handles.push(s.spawn(move || dot_and_norms_serial(xa, xb)));
            }
            let (mut td, mut ta, mut tb) =
                first.map_or((0.0, 0.0, 0.0), |(xa, xb)| dot_and_norms_serial(xa, xb));
            for h in handles {
                let (d, na, nb) = h.join().expect("cosine_similarity worker panicked");
                td += d;
                ta += na;
                tb += nb;
            }
            (td, ta, tb)
        })
    } else {
        dot_and_norms_serial(a, b)
    };
    let na = sa.sqrt();
    let nb = sb.sqrt();
    if !na.is_finite() || !nb.is_finite() || na <= NORM_EPS || nb <= NORM_EPS {
        return None;
    }
    let cos = dot / (na * nb);
    if !cos.is_finite() {
        return None;
    }
    Some(cos.clamp(-1.0, 1.0))
}

#[inline]
fn digest_to_array(d: ring::digest::Digest) -> [u8; 32] {
    let mut out = [0u8; 32];
    out.copy_from_slice(d.as_ref());
    out
}

fn update_len_prefixed(hasher: &mut Sha256Context, bytes: &[u8]) {
    hasher.update(&(bytes.len() as u32).to_be_bytes());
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
        let (proj_zero, leak_zero) =
            project_orthogonal(&scaled_global, std::slice::from_ref(&global)).unwrap();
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
            std::slice::from_ref(&huge),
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
            std::slice::from_ref(&huge),
            AggregationMethod::TrimmedMean,
            2.5,
            DEFAULT_MIN_COSINE_TRUST_BPS,
            0.05,
            1337,
        )
        .unwrap();
        let dp2 = aggregate_contributions(
            &reference,
            std::slice::from_ref(&huge),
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

    #[test]
    fn batched_sha256_and_parallel_kernels_preserve_exact_parity() {
        // 1. Byte-exact SubspaceDelta::sha256() parity across chunk boundary sizes (512 f64s = 4096 B).
        let reference_sha256 = |d: &SubspaceDelta| -> [u8; 32] {
            use sha2::{Digest, Sha256};
            let mut h = Sha256::new();
            h.update(EVO_DELTA_DOMAIN);
            h.update((d.tensor_count as u64).to_be_bytes());
            h.update(d.expert_diff_count.to_be_bytes());
            h.update((d.weights.len() as u64).to_be_bytes());
            for &w in &d.weights {
                let bits = if w == 0.0 {
                    0.0f64.to_bits()
                } else {
                    w.to_bits()
                };
                h.update(bits.to_be_bytes());
            }
            h.finalize().into()
        };

        for &len in &[0usize, 1, 7, 8, 511, 512, 513, 1024, 2049] {
            let mut rng = SplitMix64::new(0x5A17_0000 + len as u64);
            let mut w: Vec<f64> = (0..len)
                .map(|i| match i % 11 {
                    0 => -0.0,
                    1 => 0.0,
                    2 => f64::MIN_POSITIVE / 2.0, // subnormal
                    _ => rng.next_open_unit_f64() * 2.0 - 1.0,
                })
                .collect();
            if len >= 5 {
                w[3] = f64::NAN;
                w[4] = f64::NEG_INFINITY;
            }
            let delta = SubspaceDelta::new(EVO_SUBSPACE_TENSOR_COUNT, 0, w);
            assert_eq!(
                delta.sha256(),
                reference_sha256(&delta),
                "SubspaceDelta::sha256 mismatch at len={len}"
            );
        }

        // 2. Parallel project_orthogonal (dim >= PARALLEL_ELEM_THRESHOLD) matches serial & fails closed.
        let dim = PARALLEL_ELEM_THRESHOLD + 137;
        let mut rng = SplitMix64::new(0x00BE_EF42);
        let mk_v = |r: &mut SplitMix64| -> Vec<f64> {
            (0..dim).map(|_| r.next_open_unit_f64() * 2.0 - 1.0).collect()
        };
        let d = mk_v(&mut rng);
        let b0 = mk_v(&mut rng);
        let b1 = mk_v(&mut rng);
        let basis = vec![b0, b1];
        let (p_par, leak_par) = project_orthogonal(&d, &basis).expect("parallel ortho must pass");
        let (p_ser, leak_ser) =
            project_orthogonal_serial(&d, &basis).expect("serial ortho must pass");
        assert!(leak_par < MAX_ORTHO_LEAK, "leak_par={leak_par:e}");
        assert!(leak_ser < MAX_ORTHO_LEAK, "leak_ser={leak_ser:e}");
        let max_diff = p_par
            .iter()
            .zip(p_ser.iter())
            .map(|(a, b)| (a - b).abs())
            .fold(0.0f64, f64::max);
        assert!(max_diff < 1e-12, "parallel vs serial max_diff={max_diff:e}");

        // Parallel NaN fail-closed check.
        let mut d_nan = d.clone();
        d_nan[dim - 3] = f64::NAN;
        assert!(project_orthogonal(&d_nan, &basis)
            .unwrap_err()
            .contains("NaN"));

        // Parallel linearly dependent vector projects to exact zeros.
        let dep: Vec<f64> = basis[0]
            .iter()
            .zip(basis[1].iter())
            .map(|(&x, &y)| 2.0 * x - 3.5 * y)
            .collect();
        let (p_zero, leak_zero) = project_orthogonal(&dep, &basis).expect("dep must project to 0");
        assert_eq!(leak_zero, 0.0);
        assert!(p_zero.iter().all(|&x| x == 0.0));
    }

    #[test]
    #[ignore]
    fn perf_bench_evo_mining_hot_paths() {
        use std::hint::black_box;
        use std::time::Instant;

        fn gen_vec(len: usize, seed: u64) -> Vec<f64> {
            let mut rng = SplitMix64::new(seed);
            let mut v = Vec::with_capacity(len);
            for _ in 0..len {
                // Values in (-1.0, 1.0)
                v.push(rng.next_open_unit_f64() * 2.0 - 1.0);
            }
            v
        }

        // 1. SubspaceDelta::sha256 — 1,048,576 FP64 elements (8 MiB), avg over 20 iters
        let sha_dim = 1_048_576usize;
        let sha_delta = SubspaceDelta::new(EVO_SUBSPACE_TENSOR_COUNT, 0, gen_vec(sha_dim, 0xA11CE));
        let ref_digest = sha_delta.sha256(); // warmup
        let sha_iters = 20usize;
        let t0 = Instant::now();
        for _ in 0..sha_iters {
            let d = black_box(&sha_delta).sha256();
            black_box(d);
        }
        let sha_avg_ms = t0.elapsed().as_secs_f64() * 1_000.0 / (sha_iters as f64);
        let sha_bytes = (sha_dim * 8) as f64;
        let sha_mb_s = (sha_bytes / 1_000_000.0) / (sha_avg_ms / 1_000.0);
        let sha_mib_s = (sha_bytes / (1024.0 * 1024.0)) / (sha_avg_ms / 1_000.0);
        println!(
            "BENCH evo_mining::SubspaceDelta::sha256 dim={sha_dim} (8 MiB) iters={sha_iters}: avg={sha_avg_ms:.3} ms ({sha_mb_s:.1} MB/s, {sha_mib_s:.1} MiB/s) digest={}",
            hex::encode(ref_digest)
        );

        // 2. project_orthogonal — 1,048,576 FP64 elements against 2 basis vectors, avg over 10 iters
        let ortho_dim = 1_048_576usize;
        let ortho_delta = gen_vec(ortho_dim, 0xB0B01);
        let basis = vec![gen_vec(ortho_dim, 0xB0B02), gen_vec(ortho_dim, 0xB0B03)];
        let (warm_proj, warm_leak) =
            project_orthogonal(&ortho_delta, &basis).expect("warmup project_orthogonal");
        assert!(warm_leak < MAX_ORTHO_LEAK);
        let ortho_iters = 10usize;
        let t0 = Instant::now();
        for _ in 0..ortho_iters {
            let out = project_orthogonal(black_box(&ortho_delta), black_box(&basis))
                .expect("bench project_orthogonal");
            black_box(out);
        }
        let ortho_avg_ms = t0.elapsed().as_secs_f64() * 1_000.0 / (ortho_iters as f64);
        let ortho_melems_s = (ortho_dim as f64 / 1_000_000.0) / (ortho_avg_ms / 1_000.0);
        println!(
            "BENCH evo_mining::project_orthogonal dim={ortho_dim} basis=2 iters={ortho_iters}: avg={ortho_avg_ms:.3} ms ({ortho_melems_s:.2} M elem/s) leak={warm_leak:.3e} norm={:.6}",
            l2_norm_slice(&warm_proj)
        );

        // 3. aggregate_contributions — 8 contributors x 262,144 FP64 elements, avg over 5 iters
        let agg_dim = 262_144usize;
        let reference = gen_vec(agg_dim, 0xC0FFE);
        let wallets = [WALLET_A, WALLET_B, WALLET_C, WALLET_D, WALLET_E];
        let mut contributions = Vec::with_capacity(8);
        for idx in 0..8usize {
            let noise = gen_vec(agg_dim, 0xD000 + idx as u64);
            let scale = 0.005 * (1.0 + 0.05 * idx as f64);
            let weights: Vec<f64> = reference
                .iter()
                .zip(noise.iter())
                .map(|(&r, &n)| (r + 0.25 * n) * scale)
                .collect();
            let node_id = format!("bench-miner-{idx:02}");
            contributions.push(mk_contrib(&node_id, wallets[idx % wallets.len()], weights, 0, 2));
        }

        let agg_iters = 5usize;
        for method in [
            AggregationMethod::TrimmedMean,
            AggregationMethod::TiesRobust,
            AggregationMethod::Krum,
        ] {
            let warm = aggregate_contributions(
                &reference,
                &contributions,
                method,
                DEFAULT_MAX_L2_NORM,
                DEFAULT_MIN_COSINE_TRUST_BPS,
                0.0,
                0,
            )
            .expect("warmup aggregate_contributions");
            assert_eq!(warm.accepted_node_ids.len(), 8);

            let t0 = Instant::now();
            for _ in 0..agg_iters {
                let res = aggregate_contributions(
                    black_box(&reference),
                    black_box(&contributions),
                    method,
                    DEFAULT_MAX_L2_NORM,
                    DEFAULT_MIN_COSINE_TRUST_BPS,
                    0.0,
                    0,
                )
                .expect("bench aggregate_contributions");
                black_box(res);
            }
            let avg_ms = t0.elapsed().as_secs_f64() * 1_000.0 / (agg_iters as f64);
            let total_elems = (8 * agg_dim) as f64;
            let melems_s = (total_elems / 1_000_000.0) / (avg_ms / 1_000.0);
            println!(
                "BENCH evo_mining::aggregate_contributions method={method:?} n=8 dim={agg_dim} iters={agg_iters}: avg={avg_ms:.3} ms ({melems_s:.2} M elem/s) norm={:.6} digest={}",
                warm.aggregated_delta.l2_norm(),
                &hex::encode(warm.aggregated_delta_sha256)[..16]
            );
        }
    }
}
