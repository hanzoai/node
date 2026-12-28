// Copyright (C) 2026, Hanzo AI, Inc. All rights reserved.
// SPDX-License-Identifier: BSD-3-Clause-Eco

//! Submitter authorization, scoped grant evaluation, GPU target resolution, and
//! sandbox selection for `TasksWorker`.

use super::{gpu_backend, parse_gpu_id, parse_rfc3339_utc_secs, HardwareInventory, TrustedGrant};
use serde_json::Value;

/// How long a job this machine will not run stays out of its reach, so another
/// machine's claim finds it.
pub(super) const FOREIGN_RETRY_SECS: u64 = 30;

/// The commands this machine can run for someone other than its owner: they go through
/// the research runtime, which keeps a job named `hanzo-vm` inside the VM or refuses it.
/// Every other type runs on the host (a coding turn's exec tool, a bot's or a team's
/// tools) or runs nothing and needs no isolation (`echo`).
const COMMANDS: [&str; 4] = ["hanzod.run", "research.bench", "research.tick", "fn.run"];

/// Explicit CPU jobs may require isolation. The research runtime will refuse
/// these jobs if the VM is unavailable. Never fall through to host execution.
/// GPU queues retain operator-controlled host admission and workspace paths.
fn execution_sandbox(input: &Value, queued: bool) -> Option<String> {
    let requested = input.get("sandbox").and_then(Value::as_str);
    if !queued {
        return requested.map(str::to_owned);
    }
    if input.get("gpu_count").and_then(Value::as_u64) == Some(0) && requested == Some("hanzo-vm") {
        return Some("hanzo-vm".into());
    }
    Some("workspace".into())
}

/// The lanes every machine of an owner serves: `queue:any.p1..p4`, `gpu:any`,
/// `gpu`, and legacy `gpu-jobs` (each with optional `.high` / `.low`).
fn is_shared_lane(queue: &str) -> bool {
    queue == "gpu"
        || queue.starts_with("gpu.")
        || queue == "gpu:any"
        || queue.starts_with("gpu:any.")
        || queue == "gpu-jobs"
        || queue.starts_with("gpu-jobs.")
        || queue.starts_with("queue:any.")
}

/// Resolves an optional targeted GPU index (`0..gpu_count`) from a claimed
/// activity's `taskQueue` (`gpu:<device_id>-gpu<index>[.high|.low]` or
/// `queue:<device_id>-gpu<index>.p1..p4`) or its input (`gpu_id` / `gpu_index`).
///
/// Returns `Err("device_mismatch")` if a `gpu_id` names another device, or
/// `Err("gpu_index_out_of_range")` if the requested index does not exist on
/// this host.
pub(super) fn resolve_target_gpu_index(
    task_queue: &str,
    input: &Value,
    device_id: Option<&str>,
    gpu_count: usize,
) -> Result<Option<usize>, &'static str> {
    fn strip_tier(q: &str) -> &str {
        for suffix in [".high", ".low", ".p1", ".p2", ".p3", ".p4"] {
            if let Some(base) = q.strip_suffix(suffix) {
                return base;
            }
        }
        q
    }

    let base = strip_tier(task_queue.trim());
    if let Some(target) = base
        .strip_prefix("gpu:")
        .or_else(|| base.strip_prefix("queue:"))
    {
        if let Some((dev, idx)) = parse_gpu_id(target) {
            if device_id.is_some_and(|d| d != dev) {
                return Err("device_mismatch");
            }
            if idx >= gpu_count {
                return Err("gpu_index_out_of_range");
            }
            return Ok(Some(idx));
        }
    }

    if let Some(gid) = input.get("gpu_id").and_then(Value::as_str).map(str::trim) {
        if let Some((dev, idx)) = parse_gpu_id(gid) {
            if device_id.is_some_and(|d| d != dev) {
                return Err("device_mismatch");
            }
            if idx >= gpu_count {
                return Err("gpu_index_out_of_range");
            }
            return Ok(Some(idx));
        }
    }

    if let Some(idx) = input.get("gpu_index").and_then(Value::as_u64) {
        let idx = idx as usize;
        if idx >= gpu_count {
            return Err("gpu_index_out_of_range");
        }
        return Ok(Some(idx));
    }

    Ok(None)
}

/// Environment variables that pin a subprocess to a single GPU index on a
/// multi-GPU host (`CUDA_VISIBLE_DEVICES` / `ROCR_VISIBLE_DEVICES`). Returns
/// empty on single-GPU hosts or when no specific GPU index is targeted.
pub(super) fn gpu_visibility_env(
    hw: &HardwareInventory,
    gpu_index: Option<usize>,
) -> Vec<(String, String)> {
    if hw.gpus.len() <= 1 {
        return Vec::new();
    }
    let Some(idx) = gpu_index else {
        return Vec::new();
    };
    let idx_str = idx.to_string();
    let mut env = Vec::new();
    match hw.gpus.get(idx).map(|g| gpu_backend(g, &hw.backends)) {
        Some("CUDA") => env.push(("CUDA_VISIBLE_DEVICES".to_string(), idx_str)),
        Some("ROCM") => env.push(("ROCR_VISIBLE_DEVICES".to_string(), idx_str)),
        _ => {
            if hw.backends.iter().any(|b| b == "CUDA" || b == "NVFP4") {
                env.push(("CUDA_VISIBLE_DEVICES".to_string(), idx_str.clone()));
            }
            if hw.backends.iter().any(|b| b == "ROCM") {
                env.push(("ROCR_VISIBLE_DEVICES".to_string(), idx_str));
            }
        }
    }
    env
}

/// Matches a claimed `task_queue` against a scoped grant queue pattern.
/// Supports exact match (e.g. `"gpu:dev_<id>"`) or suffix wildcard with a non-empty prefix
/// (e.g. `"queue:dev_<id>.*"`). A wildcard never reaches a shared lane (`gpu*` is not
/// `gpu-jobs`): a grant on one names it exactly. Empty patterns, bare `"*"`, or empty
/// queue names fail closed.
pub(super) fn queue_matches_pattern(pattern: &str, queue: &str) -> bool {
    let pat = pattern.trim();
    let q = queue.trim();
    if pat.is_empty() || q.is_empty() {
        return false;
    }
    if let Some(prefix) = pat.strip_suffix('*') {
        !prefix.is_empty() && q.starts_with(prefix) && q.len() > prefix.len() && !is_shared_lane(q)
    } else {
        pat == q
    }
}

/// Whether `grant` permits `act_type`. When `grant.act_types` is empty, defaults strictly
/// to safe compute `COMMANDS` (`hanzod.run`, `research.bench`, `research.tick`, `fn.run`),
/// never `gen.run`, `coding.run`, `bot.run`, or `team.task` unless explicitly listed.
pub(super) fn grant_allows_act_type(grant: &TrustedGrant, act_type: &str) -> bool {
    let has_explicit = grant.act_types.iter().any(|t| !t.trim().is_empty());
    if !has_explicit {
        COMMANDS.contains(&act_type)
    } else {
        grant.act_types.iter().any(|t| t.trim() == act_type)
    }
}

/// Whether `grant` is expired at `now_secs`. If `expires_at` is set and `now_secs >= expires_at`
/// (or if `expires_at` cannot be parsed as RFC3339 — fail-closed), returns `true`.
pub(super) fn grant_is_expired(grant: &TrustedGrant, now_secs: u64) -> bool {
    match grant
        .expires_at
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        None => false,
        Some(raw) => match parse_rfc3339_utc_secs(raw) {
            Some(exp) => now_secs >= exp,
            None => true,
        },
    }
}

/// Result of evaluating scoped `trusted_grants` for a cloud-vouched sender.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum GrantDecision {
    NoMatch,
    Authorized,
    Revoked,
    Expired,
    ScopeMismatch,
}

/// Evaluates `trusted_grants` for `(sender, task_queue, act_type, now_secs)`.
/// Unvouched/empty senders never match any grant (`NoMatch`).
pub(super) fn evaluate_trusted_grants(
    sender: Option<&str>,
    task_queue: &str,
    act_type: &str,
    trusted_grants: &[TrustedGrant],
    now_secs: u64,
) -> GrantDecision {
    let Some(sender) = sender.map(str::trim).filter(|s| !s.is_empty()) else {
        return GrantDecision::NoMatch;
    };
    let mut matched_any = false;
    let mut saw_active = false;
    let mut saw_revoked = false;
    for grant in trusted_grants {
        let gsub = grant.sub.trim();
        if gsub.is_empty() || gsub != sender {
            continue;
        }
        matched_any = true;
        if grant.revoked {
            saw_revoked = true;
            continue;
        }
        if grant_is_expired(grant, now_secs) {
            continue;
        }
        saw_active = true;
        let queue_ok = !grant.queues.is_empty()
            && grant
                .queues
                .iter()
                .any(|pat| queue_matches_pattern(pat, task_queue));
        if queue_ok && grant_allows_act_type(grant, act_type) {
            return GrantDecision::Authorized;
        }
    }
    if !matched_any {
        GrantDecision::NoMatch
    } else if saw_active {
        GrantDecision::ScopeMismatch
    } else if saw_revoked {
        GrantDecision::Revoked
    } else {
        GrantDecision::Expired
    }
}

/// Why a claimed job is not this machine to run, or None when it is. `sender` and
/// `sender_org` are what cloud cryptographically vouches for on the claim (`vouched.submitter`
/// and `vouched.org`, never read from job input); no voucher means nobody.
#[allow(clippy::too_many_arguments, dead_code)]
pub(super) fn foreign_refusal(
    act_type: &str,
    task_queue: &str,
    input: &Value,
    queued: bool,
    sender: Option<&str>,
    sender_org: Option<&str>,
    owner: Option<&str>,
    worker_org: Option<&str>,
    trusted_submitters: &[String],
    trusted_grants: &[TrustedGrant],
    accept_org_members: bool,
    accept_others: bool,
    now_secs: u64,
) -> Option<&'static str> {
    foreign_refusal_with_role(
        act_type,
        task_queue,
        input,
        queued,
        sender,
        sender_org,
        false,
        owner,
        worker_org,
        false,
        trusted_submitters,
        trusted_grants,
        accept_org_members,
        accept_others,
        now_secs,
    )
}

/// Full submitter authorization gate including verified same-org admin/owner
/// dispatch on org-shared fleet service workers (`is_fleet_worker == true`,
/// e.g. `app:admin/hanzo-grid` serving org `hanzo`).
///
/// Strict fail-closed invariants:
/// - Unvouched / empty `sender` is NEVER authorized (unless `accept_others` + VM).
/// - Cross-org submitters (including admins of another org) are STRICTLY rejected.
/// - Revoked / expired / out-of-scope explicit grants remain strictly enforced.
#[allow(clippy::too_many_arguments)]
pub(super) fn foreign_refusal_with_role(
    act_type: &str,
    task_queue: &str,
    input: &Value,
    queued: bool,
    sender: Option<&str>,
    sender_org: Option<&str>,
    sender_is_org_admin: bool,
    owner: Option<&str>,
    worker_org: Option<&str>,
    is_fleet_worker: bool,
    trusted_submitters: &[String],
    trusted_grants: &[TrustedGrant],
    accept_org_members: bool,
    accept_others: bool,
    now_secs: u64,
) -> Option<&'static str> {
    if act_type == "echo" || owner_submitted(sender, owner, trusted_submitters) {
        return None;
    }
    match evaluate_trusted_grants(sender, task_queue, act_type, trusted_grants, now_secs) {
        GrantDecision::Authorized => return None,
        GrantDecision::Revoked => return Some("grant_revoked"),
        GrantDecision::Expired => return Some("grant_expired"),
        GrantDecision::ScopeMismatch => return Some("grant_scope_mismatch"),
        GrantDecision::NoMatch => {}
    }
    if org_member_submitted(sender, sender_org, worker_org, accept_org_members)
        || org_admin_submitted(
            sender,
            sender_org,
            sender_is_org_admin,
            worker_org,
            is_fleet_worker,
        )
    {
        return None;
    }
    if !accept_others {
        return Some("submitter_not_owner");
    }
    let sandboxed = job_sandbox(input, queued, false, false).as_deref() == Some("hanzo-vm");
    if COMMANDS.contains(&act_type) && sandboxed {
        None
    } else {
        Some("foreign_job_needs_vm")
    }
}

/// The folder a coding turn or a research run works in: the one the job names when
/// the machine's owner sent it, and none otherwise.
pub(super) fn chosen_workspace(input: &Value, by_owner: bool) -> Option<String> {
    if !by_owner {
        return None;
    }
    input
        .get("workspace")
        .or_else(|| input.get("dir"))
        .and_then(Value::as_str)
        .map(str::to_owned)
}

/// The sandbox a job runs in.
pub(super) fn job_sandbox(
    input: &Value,
    queued: bool,
    by_owner: bool,
    owner_host: bool,
) -> Option<String> {
    if owner_host && input.get("sandbox").and_then(Value::as_str) != Some("hanzo-vm") {
        return Some("workspace".to_string());
    }
    if !queued && !by_owner {
        return Some("hanzo-vm".to_string());
    }
    execution_sandbox(input, queued)
}

/// Whether a claimed job uses the GPU. Only a job that says it does not
/// (`required_backend: "CPU"` or `cpu_only: true`) is CPU-only; anything else is
/// treated as GPU work and waits for the GPU as before.
pub(super) fn needs_gpu(input: &Value) -> bool {
    let cpu_backend = input
        .get("required_backend")
        .and_then(Value::as_str)
        .is_some_and(|b| b.trim().eq_ignore_ascii_case("CPU"));
    let cpu_only = input
        .get("cpu_only")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    !(cpu_backend || cpu_only)
}

/// Whether cloud vouches that `owner` (the vault's `sub`) or an explicitly configured
/// `trusted_submitters` entry sent this job.
pub(super) fn owner_submitted(
    sender: Option<&str>,
    owner: Option<&str>,
    trusted_submitters: &[String],
) -> bool {
    let Some(sender) = sender.map(str::trim).filter(|s| !s.is_empty()) else {
        return false;
    };
    if owner
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .is_some_and(|o| o == sender)
    {
        return true;
    }
    trusted_submitters
        .iter()
        .map(|s| s.trim())
        .filter(|s| !s.is_empty())
        .any(|trusted| trusted == sender)
}

/// Whether cloud cryptographically vouches that `sender` is a member of this worker's
/// org (`worker_org`) and org-member acceptance is enabled.
pub(super) fn org_member_submitted(
    sender: Option<&str>,
    sender_org: Option<&str>,
    worker_org: Option<&str>,
    accept_org_members: bool,
) -> bool {
    if !accept_org_members {
        return false;
    }
    let Some(_) = sender.map(str::trim).filter(|s| !s.is_empty()) else {
        return false;
    };
    let Some(sorg) = sender_org.map(str::trim).filter(|s| !s.is_empty()) else {
        return false;
    };
    let Some(worg) = worker_org.map(str::trim).filter(|s| !s.is_empty()) else {
        return false;
    };
    sorg.eq_ignore_ascii_case(worg)
}

/// Whether cloud cryptographically vouches that `sender` is an admin or owner of
/// this fleet worker's linked org (`worker_org`). Only applies on org-owned fleet
/// service workers (`is_fleet_worker == true`); personal user workstations require
/// explicit owner match, grant, or `accept_org_members`.
pub(super) fn org_admin_submitted(
    sender: Option<&str>,
    sender_org: Option<&str>,
    sender_is_org_admin: bool,
    worker_org: Option<&str>,
    is_fleet_worker: bool,
) -> bool {
    if !is_fleet_worker || !sender_is_org_admin {
        return false;
    }
    org_member_submitted(sender, sender_org, worker_org, true)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn cpu_queue_preserves_required_vm_isolation() {
        let cpu = json!({"gpu_count": 0, "sandbox": "hanzo-vm"});
        assert_eq!(execution_sandbox(&cpu, true).as_deref(), Some("hanzo-vm"));
        assert_eq!(execution_sandbox(&cpu, false).as_deref(), Some("hanzo-vm"));
        assert_eq!(execution_sandbox(&json!({}), false), None);
        for input in [
            json!({"gpu_count": 0, "sandbox": "workspace"}),
            json!({"gpu_count": 1}),
            json!({}),
        ] {
            assert_eq!(
                execution_sandbox(&input, true).as_deref(),
                Some("workspace")
            );
        }
    }
}
