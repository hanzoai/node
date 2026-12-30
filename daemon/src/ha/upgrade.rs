// Copyright (C) 2026, Hanzo AI, Inc. All rights reserved.
// SPDX-License-Identifier: BSD-3-Clause-Eco

//! Quasar-coordinated, quorum-gated rolling upgrade state machine for `hanzod`.
//!
//! Models `luxd`-style safe cluster rollouts using Quasar consensus as the single
//! coordination plane — 100% Pure-PQ ZAP native on the wire (all node-to-node
//! state replication and CAS locks travel exclusively over Quasar's Pure-PQ ZAP
//! peer transport, with zero inter-node HTTP/JSON RPCs and zero gRPC):
//! - `/hanzo/ha/upgrade/plan` — desired [`ClusterUpgradePlan`] with per-target
//!   (`<os>-<arch>`) URLs and mandatory SHA-256 digests.
//! - `/hanzo/ha/upgrade/lock` — distributed TTL-leased CAS lock (`create_revision == 0`)
//!   ensuring strictly ONE node at a time downloads, swaps, and reloads.
//! - `/hanzo/ha/upgrade/nodes/<node_id>` — per-node reported [`NodeUpgradeStatus`].
//!
//! Safety invariants:
//! 1. **Quorum gate**: refuses to upgrade when HA quorum is degraded or taking one
//!    node offline would risk quorum loss (`voters - 1 < quorum` for N >= 2).
//! 2. **Followers first, leader strictly last**: an ordered plan lists voters,
//!    platforms and a stop point. Legacy plans sort followers by `node_id`.
//!    Both place the Quasar writer last. See `upgrade/README.md`.
//!    The leader never takes its turn until every follower is alive, healthy, and
//!    reports `binary_sha256 == target_sha256`.
//! 3. **Fail-closed verification**: exact SHA-256 verification, executable +
//!    `--version` sanity check, and zero-gap atomic swap preserving a rollback
//!    copy inside hidden `.hanzo-rollback/` (never `.new`/`.old` clutter in `PATH`).
//! 4. **Clean leadership handoff**: before reloading, the leader releases the
//!    upgrade lock and invokes `backend.step_down()` so a healthy follower takes
//!    over seamlessly.

use crate::ha::backend::{BackendError, BackendStatus, StorageBackend};
use crate::ha::state_ledger::now_timestamp_ms;
use crate::pins;
use crate::sync::{
    atomic_swap_binary, download_and_verify_to_staging,
    sanity_check_executable, schedule_self_reload, ReleaseArtifact,
};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex as StdMutex};
use std::time::Duration;
use tokio::sync::Notify;
use tokio::task::JoinHandle;

mod ordered;
pub use ordered::{OrderedUpgrade, UpgradeVoter};

/// Canonical Quasar key storing the cluster-wide [`ClusterUpgradePlan`].
pub const UPGRADE_PLAN_KEY: &str = "/hanzo/ha/upgrade/plan";
/// Canonical Quasar key storing the single-flight TTL-leased [`UpgradeLock`].
pub const UPGRADE_LOCK_KEY: &str = "/hanzo/ha/upgrade/lock";
/// Canonical Quasar prefix for per-node [`NodeUpgradeStatus`] records.
pub const UPGRADE_NODES_PREFIX: &str = "/hanzo/ha/upgrade/nodes/";
/// Exclusive range end for listing `/hanzo/ha/upgrade/nodes/*`.
pub const UPGRADE_NODES_END: &str = "/hanzo/ha/upgrade/nodes0";

/// Default TTL (seconds) on `/hanzo/ha/upgrade/lock` so a crashed node never
/// deadlocks cluster rolling upgrades indefinitely.
pub const DEFAULT_UPGRADE_LOCK_TTL_SECS: i64 = 180;
/// Default polling cadence for the rolling upgrade coordinator.
pub const DEFAULT_UPGRADE_POLL_INTERVAL: Duration = Duration::from_secs(5);
/// Interval between periodic node status heartbeats while a plan is active.
const STATUS_HEARTBEAT_INTERVAL_MS: u64 = 15_000;
/// Settle pause after leader step-down before exiting to reload.
const LEADER_STEP_DOWN_SETTLE: Duration = Duration::from_millis(500);

/// Canonical Quasar key for a single node's reported upgrade status.
pub fn upgrade_node_key(node_id: &str) -> String {
    format!("{UPGRADE_NODES_PREFIX}{node_id}")
}

/// Validates a canonical `<os>-<arch>` platform key (e.g. `linux-amd64`, `linux-arm64`, `darwin-arm64`).
pub fn is_valid_target_key(target: &str) -> bool {
    let Some((os, arch)) = target.split_once('-') else {
        return false;
    };
    !os.is_empty()
        && !arch.is_empty()
        && !arch.contains('-')
        && os.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit())
        && arch.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit())
}

/// Validates a 64-character hexadecimal SHA-256 digest.
pub fn is_valid_sha256(raw: &str) -> bool {
    let s = raw.trim();
    s.len() == 64 && s.bytes().all(|b| b.is_ascii_hexdigit())
}

/// Target-specific downloadable artifact for a [`ClusterUpgradePlan`].
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct UpgradeArtifact {
    pub url: String,
    pub sha256: String,
}

impl UpgradeArtifact {
    pub fn validate(&self, target: &str) -> Result<(), String> {
        let url = self.url.trim();
        if !(url.starts_with("https://") || url.starts_with("http://")) {
            return Err(format!(
                "artifact for target {target:?} must have an http:// or https:// url"
            ));
        }
        if !is_valid_sha256(&self.sha256) {
            return Err(format!(
                "artifact for target {target:?} must specify a 64-hex-char sha256"
            ));
        }
        Ok(())
    }

    pub fn normalized(&self) -> Self {
        Self {
            url: self.url.trim().to_string(),
            sha256: self.sha256.trim().to_ascii_lowercase(),
        }
    }
}

/// Cluster-wide desired rolling upgrade plan stored at `/hanzo/ha/upgrade/plan`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ClusterUpgradePlan {
    #[serde(default)]
    pub id: String,
    pub version: String,
    /// Map keyed by `<os>-<arch>` (e.g. `linux-amd64`, `linux-arm64`, `darwin-arm64`).
    #[serde(default)]
    pub artifacts: BTreeMap<String, UpgradeArtifact>,
    /// Explicit order, target binding and canary stop. Mutually exclusive with
    /// top-level artifacts, which older coordinators would install on sight.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ordered: Option<OrderedUpgrade>,
    #[serde(default)]
    pub created_at_ms: u64,
    #[serde(default)]
    pub created_by: String,
    #[serde(default)]
    pub paused: bool,
    #[serde(default)]
    pub cancelled: bool,
}

impl ClusterUpgradePlan {
    pub fn targets(&self) -> &BTreeMap<String, UpgradeArtifact> {
        self.ordered.as_ref().map_or(&self.artifacts, |o| &o.artifacts)
    }

    fn order(&self, members: &[String], leader: &str) -> Vec<String> {
        self.ordered.as_ref().map_or_else(|| compute_roll_order(members, leader), OrderedUpgrade::ids)
    }

    /// Normalize fields (filling defaults for `id`, `created_at_ms`, `created_by`,
    /// lowercasing target keys and SHA-256 digests) and validate strictly.
    pub fn normalize_and_validate(mut self, actor: &str) -> Result<Self, String> {
        self.version = self.version.trim().to_string();
        if self.version.is_empty() {
            return Err("upgrade plan 'version' must not be empty".into());
        }
        if self.created_at_ms == 0 {
            self.created_at_ms = now_timestamp_ms();
        }
        if self.id.trim().is_empty() {
            self.id = format!("upg-{}", self.created_at_ms);
        } else {
            self.id = self.id.trim().to_string();
        }
        if self.id.len() > 128
            || !self
                .id
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
        {
            return Err("upgrade plan 'id' must be 1..=128 chars of [A-Za-z0-9._-]".into());
        }
        if self.created_by.trim().is_empty() {
            self.created_by = actor.to_string();
        } else {
            self.created_by = self.created_by.trim().to_string();
        }
        if self.ordered.is_some() {
            self.validate()?;
            return Ok(self);
        }
        if self.artifacts.is_empty() && !self.cancelled {
            return Err("upgrade plan 'artifacts' map must contain at least one <os>-<arch> entry".into());
        }
        let mut normalized = BTreeMap::new();
        for (raw_target, art) in self.artifacts {
            let target = raw_target.trim().to_ascii_lowercase();
            if !is_valid_target_key(&target) {
                return Err(format!(
                    "invalid artifact target key {raw_target:?}; expected <os>-<arch> (e.g. linux-amd64)"
                ));
            }
            art.validate(&target)?;
            normalized.insert(target, art.normalized());
        }
        self.artifacts = normalized;
        self.validate()?;
        Ok(self)
    }

    pub fn validate(&self) -> Result<(), String> {
        if self.id.trim().is_empty() {
            return Err("upgrade plan 'id' must not be empty".into());
        }
        if self.version.trim().is_empty() {
            return Err("upgrade plan 'version' must not be empty".into());
        }
        if let Some(order) = &self.ordered {
            if !self.artifacts.is_empty() {
                return Err("ordered plans cannot include legacy artifacts".into());
            }
            return order.validate();
        }
        if self.artifacts.is_empty() && !self.cancelled {
            return Err("upgrade plan 'artifacts' must not be empty".into());
        }
        for (target, art) in &self.artifacts {
            if !is_valid_target_key(target) {
                return Err(format!("invalid artifact target key {target:?}"));
            }
            art.validate(target)?;
        }
        Ok(())
    }
}

/// Distributed TTL-leased rolling lock stored at `/hanzo/ha/upgrade/lock`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct UpgradeLock {
    pub node_id: String,
    pub plan_id: String,
    pub acquired_at_ms: u64,
    pub lease_id: i64,
}

/// Per-node reported upgrade status stored at `/hanzo/ha/upgrade/nodes/<node_id>`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct NodeUpgradeStatus {
    pub node_id: String,
    pub version: String,
    pub binary_sha256: String,
    pub is_leader: bool,
    pub phase: String,
    pub updated_at_ms: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_error: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub plan_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub plan_revision: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub term: Option<u64>,
}

/// Pure decision returned by [`evaluate_upgrade_turn`].
#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
#[serde(tag = "action", rename_all = "snake_case")]
pub enum UpgradeTurnDecision {
    NoPlan,
    Paused,
    Cancelled,
    NoArtifactForTarget {
        target: String,
    },
    AlreadyUpToDate,
    QuorumDegraded {
        reason: String,
    },
    LockHeldByOther {
        holder: String,
        plan_id: String,
    },
    WaitingForPeer {
        waiting_on: Vec<String>,
        roll_order: Vec<String>,
    },
    WaitingForPeersBeforeLeader {
        pending_peers: Vec<String>,
        roll_order: Vec<String>,
    },
    Proceed {
        artifact: UpgradeArtifact,
        is_leader: bool,
        roll_order: Vec<String>,
    },
}

/// Computes deterministic rolling order: all non-leader followers first (sorted
/// lexicographically by `node_id`), followed strictly LAST by the Quasar leader.
pub fn compute_roll_order(members: &[String], leader_id: &str) -> Vec<String> {
    let unique: BTreeSet<String> = members
        .iter()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .collect();
    let mut order: Vec<String> = unique
        .iter()
        .filter(|id| id.as_str() != leader_id)
        .cloned()
        .collect();
    if !leader_id.is_empty() && unique.contains(leader_id) {
        order.push(leader_id.to_string());
    }
    order
}

// Quasar can change its membership and quorum at runtime. Liveness alone
// never adds a voter. Use startup membership only for backends without a list.
fn rollout_voters(
    status: &BackendStatus,
    configured: &[String],
    quorum: usize,
    local: &str,
) -> (Vec<String>, usize) {
    let (mut voters, threshold) = if status.members.is_empty() {
        let mut members = configured.to_vec();
        members.push(local.to_string());
        (members, quorum)
    } else {
        (status.members.clone(), status.quorum)
    };
    voters.sort();
    voters.dedup();
    let required = threshold.max(crate::ha::promoter::majority_quorum(voters.len()));
    (voters, required)
}

// All coordinators since the initial release report plan_id, target and phase.
// A report acknowledges participation only. It cannot attest a staged TLS mode.
fn peer_ready(
    st: &NodeUpgradeStatus,
    id: &str,
    plan: &ClusterUpgradePlan,
    must_complete: bool,
) -> bool {
    if st.node_id != id
        || st.plan_id.as_deref() != Some(plan.id.as_str())
        || st.last_error.is_some()
        || !is_valid_sha256(&st.binary_sha256)
    {
        return false;
    }
    let Some(artifact) = st
        .target
        .as_ref()
        .and_then(|t| plan.targets().get(&t.trim().to_ascii_lowercase()))
    else {
        return false;
    };
    match st.phase.as_str() {
        "complete" => artifact
            .sha256
            .eq_ignore_ascii_case(st.binary_sha256.trim()),
        "waiting" => !must_complete,
        _ => false,
    }
}

/// Pure, deterministic quorum-gated turn evaluator for Quasar rolling upgrades.
#[allow(clippy::too_many_arguments)]
pub fn evaluate_upgrade_turn(
    plan: &ClusterUpgradePlan,
    local_node_id: &str,
    local_target: &str,
    local_binary_sha256: &str,
    status: &BackendStatus,
    expected_members: &[String],
    quorum_size: usize,
    node_statuses: &BTreeMap<String, NodeUpgradeStatus>,
    active_lock: Option<&UpgradeLock>,
) -> UpgradeTurnDecision {
    if plan.cancelled {
        return UpgradeTurnDecision::Cancelled;
    }
    if plan.paused {
        return UpgradeTurnDecision::Paused;
    }
    let target_key = local_target.trim().to_ascii_lowercase();
    if plan.ordered.is_some() && plan.validate().is_err() {
        return UpgradeTurnDecision::QuorumDegraded { reason: "invalid ordered plan".into() };
    }
    let Some(artifact) = plan.targets().get(&target_key) else {
        return UpgradeTurnDecision::NoArtifactForTarget { target: target_key };
    };
    // A partial membership rollout may have a unanimous local view yet
    // disagree with every voter on restart. Neither an old binary nor a
    // matching artifact may claim readiness in a different cohort.
    if !expected_members.is_empty() && !status.members.is_empty() {
        let expected: BTreeSet<_> = expected_members.iter().map(String::as_str)
            .chain(std::iter::once(local_node_id)).collect();
        let actual: BTreeSet<_> = status.members.iter().map(String::as_str).collect();
        if actual != expected || actual.len() != status.members.len()
            || status.quorum < quorum_size.max(crate::ha::promoter::majority_quorum(actual.len()))
        {
            return UpgradeTurnDecision::QuorumDegraded {
                reason: "configured and serving Quasar membership or quorum disagree".into(),
            };
        }
    }
    let (all_members, effective_quorum) =
        rollout_voters(status, expected_members, quorum_size, local_node_id);
    let total_members = all_members.len();

    // 1. Quorum & cluster health gate — NEVER roll on a degraded cluster!
    if !status.has_quorum {
        return UpgradeTurnDecision::QuorumDegraded {
            reason: "Quasar reports has_quorum=false".into(),
        };
    }
    let alive_set: BTreeSet<&str> = status
        .alive_peers
        .iter()
        .map(|s| s.trim())
        .filter(|s| !s.is_empty())
        .collect();
    if alive_set.len() != total_members
        || !all_members.iter().any(|id| id == local_node_id)
        || all_members
            .iter()
            .any(|id| !alive_set.contains(id.as_str()))
        || (total_members > 1 && !all_members.contains(&status.writer_id))
    {
        return UpgradeTurnDecision::QuorumDegraded {
            reason: "waiting for all Quasar voters and an elected member writer".into(),
        };
    }
    if let Some(order) = &plan.ordered {
        if !order.matches(&all_members, status, local_node_id, &target_key) {
            return UpgradeTurnDecision::QuorumDegraded {
                reason: "ordered plan requires exact voters, platform and writer last".into(),
            };
        }
    }
    if !local_binary_sha256.trim().is_empty()
        && local_binary_sha256
            .trim()
            .eq_ignore_ascii_case(artifact.sha256.trim())
    {
        return UpgradeTurnDecision::AlreadyUpToDate;
    }

    if plan.ordered.as_ref().is_some_and(|order| !order.admitted(local_node_id)) {
        return UpgradeTurnDecision::Paused;
    }
    if total_members > 1 && total_members - 1 < effective_quorum {
        return UpgradeTurnDecision::QuorumDegraded {
            reason: format!(
                "taking {local_node_id} offline would risk quorum ({effective_quorum})"
            ),
        };
    }

    // 2. Active single-flight rolling lock check.
    if let Some(lock) = active_lock {
        if lock.node_id != local_node_id {
            return UpgradeTurnDecision::LockHeldByOther {
                holder: lock.node_id.clone(),
                plan_id: lock.plan_id.clone(),
            };
        }
    }

    // 3. Deterministic roll order: followers first (sorted), leader strictly last.
    let leader_id = status.writer_id.trim();
    let roll_order = plan.order(&all_members, leader_id);
    let now = now_timestamp_ms();
    let is_leader = !leader_id.is_empty() && local_node_id == leader_id;

    let mut preceding = true;
    let mut waiting_on = Vec::new();
    for id in &roll_order {
        if id == local_node_id {
            preceding = false;
        } else if !node_statuses
            .get(id)
            .is_some_and(|st| peer_ready(st, id, plan, preceding)
                && plan.ordered.as_ref().is_none_or(|o| o.confirms(id, st, status, now)))
        {
            waiting_on.push(id.clone());
        }
    }
    if !waiting_on.is_empty() {
        return if is_leader {
            UpgradeTurnDecision::WaitingForPeersBeforeLeader {
                pending_peers: waiting_on,
                roll_order,
            }
        } else {
            UpgradeTurnDecision::WaitingForPeer {
                waiting_on,
                roll_order,
            }
        };
    }
    UpgradeTurnDecision::Proceed {
        artifact: artifact.clone(),
        is_leader,
        roll_order,
    }
}

/// Snapshot returned by `GET /v1/ha/upgrade`.
#[derive(Debug, Clone, Serialize)]
pub struct UpgradeStatusSnapshot {
    pub ok: bool,
    pub node_id: String,
    pub target: String,
    pub local_version: String,
    pub local_binary_sha256: String,
    pub has_quorum: bool,
    pub writer_id: String,
    pub alive_peers: Vec<String>,
    pub required_quorum: usize,
    pub roll_order: Vec<String>,
    pub plan: Option<ClusterUpgradePlan>,
    pub lock: Option<UpgradeLock>,
    pub nodes: BTreeMap<String, NodeUpgradeStatus>,
    pub local_decision: UpgradeTurnDecision,
}

/// Pluggable local binary inspection, download/verify/swap, and reload hooks so
/// tests can verify the entire rolling upgrade workflow without terminating the
/// test runner process.
pub trait UpgradeInstallOps: Send + Sync {
    fn target(&self) -> String;
    fn current_version(&self) -> String;
    fn current_binary_sha256(&self) -> String;
    // An older one-shot installer cannot be used by an ordered plan.
    fn stage_ordered(
        &self,
        _plan: &ClusterUpgradePlan,
        _artifact: &UpgradeArtifact,
    ) -> Result<StagedUpgrade, String> {
        Err("installer cannot separate staging and activation".into())
    }
    fn download_verify_and_swap(
        &self,
        plan: &ClusterUpgradePlan,
        artifact: &UpgradeArtifact,
    ) -> Result<String, String>;
    fn schedule_self_reload(&self) -> bool;
}

/// Production [`UpgradeInstallOps`] using `sync.rs` atomic staging/SHA-256/sanity-check/swap.
pub struct DefaultUpgradeInstallOps;

impl UpgradeInstallOps for DefaultUpgradeInstallOps {
    fn target(&self) -> String {
        pins::target()
    }

    fn current_version(&self) -> String {
        env!("CARGO_PKG_VERSION").to_string()
    }

    fn current_binary_sha256(&self) -> String {
        std::env::current_exe()
            .ok()
            .and_then(|p| pins::sha256_file(&p).ok())
            .unwrap_or_default()
    }

    fn stage_ordered(
        &self,
        plan: &ClusterUpgradePlan,
        artifact: &UpgradeArtifact,
    ) -> Result<StagedUpgrade, String> {
        stage_daemon(plan, artifact)
    }

    fn download_verify_and_swap(
        &self,
        plan: &ClusterUpgradePlan,
        artifact: &UpgradeArtifact,
    ) -> Result<String, String> {
        if plan.ordered.is_some() {
            return Err("ordered plan requires post-stage admission".into());
        }
        stage_daemon(plan, artifact)?.install()
    }

    fn schedule_self_reload(&self) -> bool {
        schedule_self_reload()
    }
}

/// Downloads `artifact`, verifies exact SHA-256 (fail-closed), verifies the
/// staged binary is executable and passes `--version`, and atomically swaps it
/// into `dest` while preserving a rollback copy under `.hanzo-rollback/`.
pub fn download_verify_sanity_check_and_swap_path(
    plan: &ClusterUpgradePlan,
    artifact: &UpgradeArtifact,
    dest: &Path,
    bearer: Option<&str>,
) -> Result<String, String> {
    if plan.ordered.is_some() {
        return Err("ordered plan requires post-stage admission".into());
    }
    stage_upgrade(plan, artifact, dest, bearer)?.install()
}

pub struct StagedUpgrade {
    path: std::path::PathBuf,
    dest: std::path::PathBuf,
    sha: String,
    running_sha: Option<String>,
}

impl Drop for StagedUpgrade {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.path);
    }
}

impl StagedUpgrade {
    fn install(self) -> Result<String, String> {
        if pins::sha256_file(&self.path).ok().as_deref() != Some(self.sha.as_str()) {
            return Err("staged binary changed before installation".into());
        }
        if let Some(expected) = &self.running_sha {
            if std::env::current_exe().ok().as_ref() != Some(&self.dest)
                || pins::sha256_file(&self.dest).ok().as_ref() != Some(expected)
            {
                return Err("running daemon changed during staging".into());
            }
            crate::cluster::check_ha_reload()?;
        }
        atomic_swap_binary(&self.path, &self.dest, true)?;
        Ok(self.sha.clone())
    }
}

fn stage_daemon(
    plan: &ClusterUpgradePlan,
    artifact: &UpgradeArtifact,
) -> Result<StagedUpgrade, String> {
    crate::cluster::check_ha_reload()?;
    let exe = std::env::current_exe()
        .map_err(|e| format!("resolving current hanzod executable: {e}"))?;
    let running = pins::sha256_file(&exe)
        .map_err(|e| format!("checking current hanzod executable: {e}"))?;
    // An HA plan never authorizes the use of a desktop user's bearer token.
    let mut staged = stage_upgrade(plan, artifact, &exe, None)?;
    staged.running_sha = Some(running);
    Ok(staged)
}

fn stage_upgrade(
    plan: &ClusterUpgradePlan,
    artifact: &UpgradeArtifact,
    dest: &Path,
    bearer: Option<&str>,
) -> Result<StagedUpgrade, String> {
    let release_art = ReleaseArtifact {
        name: "hanzod".into(),
        version: plan.version.clone(),
        revision: plan.id.clone(),
        url: artifact.url.clone(),
        sha256: artifact.sha256.clone(),
        format: "raw".into(),
    };
    let (staged, verified_sha) = download_and_verify_to_staging(&release_art, dest, bearer)?;
    if let Err(e) = sanity_check_executable(&staged) {
        let _ = std::fs::remove_file(&staged);
        return Err(format!("sanity check failed for staged hanzod binary: {e}"));
    }
    Ok(StagedUpgrade {
        path: staged,
        dest: dest.to_path_buf(),
        sha: verified_sha,
        running_sha: None,
    })
}

/// Configuration for [`ClusterUpgradeCoordinator`].
#[derive(Debug, Clone)]
pub struct ClusterUpgradeConfig {
    pub node_id: String,
    pub expected_members: Vec<String>,
    pub quorum_size: usize,
    pub lock_ttl_secs: i64,
    pub poll_interval: Duration,
    pub leader_step_down_settle: Duration,
}

impl ClusterUpgradeConfig {
    pub fn from_ha(node_id: String, peers: &str, quorum: u32) -> Self {
        let expected_members: Vec<String> = peers
            .split(',')
            .filter_map(|p| p.split('@').next())
            .map(|id| id.trim().to_string())
            .filter(|id| !id.is_empty())
            .collect();
        Self {
            node_id,
            expected_members,
            quorum_size: quorum.max(1) as usize,
            lock_ttl_secs: DEFAULT_UPGRADE_LOCK_TTL_SECS,
            poll_interval: DEFAULT_UPGRADE_POLL_INTERVAL,
            leader_step_down_settle: LEADER_STEP_DOWN_SETTLE,
        }
    }
}

/// Core Quasar rolling-upgrade state machine & storage helpers.
pub struct ClusterUpgradeCoordinator {
    cfg: ClusterUpgradeConfig,
    backend: Arc<dyn StorageBackend>,
    ops: Arc<dyn UpgradeInstallOps>,
    holds_lock: Arc<AtomicBool>,
    last_reported: StdMutex<Option<NodeUpgradeStatus>>,
    failed_attempt: StdMutex<Option<(String, String, String)>>, // (plan_id, target_sha, err)
    reload_triggered: AtomicBool,
}

impl ClusterUpgradeCoordinator {
    pub fn new(
        cfg: ClusterUpgradeConfig,
        backend: Arc<dyn StorageBackend>,
        ops: Arc<dyn UpgradeInstallOps>,
    ) -> Arc<Self> {
        Arc::new(Self {
            cfg,
            backend,
            ops,
            holds_lock: Arc::new(AtomicBool::new(false)),
            last_reported: StdMutex::new(None),
            failed_attempt: StdMutex::new(None),
            reload_triggered: AtomicBool::new(false),
        })
    }

    pub fn holds_lock_locally(&self) -> bool {
        self.holds_lock.load(Ordering::Acquire)
    }

    pub async fn read_plan(
        backend: &Arc<dyn StorageBackend>,
    ) -> Result<Option<(i64, ClusterUpgradePlan)>, BackendError> {
        match backend.get(UPGRADE_PLAN_KEY, 0, false).await? {
            (_, Some(kv)) => {
                let plan = serde_json::from_slice::<ClusterUpgradePlan>(&kv.value)
                    .map_err(|e| BackendError::Internal(format!("corrupt upgrade plan: {e}")))?;
                Ok(Some((kv.mod_revision, plan)))
            }
            (_, None) => Ok(None),
        }
    }

    pub async fn write_plan(
        backend: &Arc<dyn StorageBackend>,
        plan: &ClusterUpgradePlan,
    ) -> Result<i64, BackendError> {
        plan.validate().map_err(BackendError::Internal)?;
        let payload = serde_json::to_vec(plan)
            .map_err(|e| BackendError::Internal(format!("marshal upgrade plan: {e}")))?;
        upsert_key(backend, UPGRADE_PLAN_KEY, payload).await
    }

    pub async fn cancel_plan(
        backend: &Arc<dyn StorageBackend>,
        who: &str,
    ) -> Result<Option<ClusterUpgradePlan>, BackendError> {
        let Some((rev, mut plan)) = Self::read_plan(backend).await? else {
            return Ok(None);
        };
        plan.cancelled = true;
        plan.paused = false;
        if plan.created_by.is_empty() {
            plan.created_by = who.to_string();
        }
        let payload = serde_json::to_vec(&plan)
            .map_err(|e| BackendError::Internal(format!("marshal cancelled plan: {e}")))?;
        let (_, _, ok) = backend.update(UPGRADE_PLAN_KEY, payload, rev, 0).await?;
        if !ok {
            // A concurrent plan superseded the one the operator cancelled.
            return Err(BackendError::Internal("upgrade plan changed before cancellation".into()));
        }
        Ok(Some(plan))
    }

    pub async fn read_lock(
        backend: &Arc<dyn StorageBackend>,
    ) -> Result<Option<(i64, UpgradeLock)>, BackendError> {
        match backend.get(UPGRADE_LOCK_KEY, 0, false).await? {
            (_, Some(kv)) => {
                let lock = serde_json::from_slice::<UpgradeLock>(&kv.value)
                    .map_err(|e| BackendError::Internal(format!("corrupt upgrade lock: {e}")))?;
                Ok(Some((kv.mod_revision, lock)))
            }
            (_, None) => Ok(None),
        }
    }

    pub async fn list_nodes(
        backend: &Arc<dyn StorageBackend>,
    ) -> Result<BTreeMap<String, NodeUpgradeStatus>, BackendError> {
        Self::nodes_since(backend, 0).await
    }

    // A plan ID may be reused. Compare committed revisions, not peer clocks.
    async fn nodes_since(
        backend: &Arc<dyn StorageBackend>,
        plan_revision: i64,
    ) -> Result<BTreeMap<String, NodeUpgradeStatus>, BackendError> {
        let (_, kvs) = backend
            .list(UPGRADE_NODES_PREFIX, UPGRADE_NODES_END, 0, 0, false)
            .await?;
        let mut nodes = BTreeMap::new();
        for kv in kvs {
            if let Ok(st) = serde_json::from_slice::<NodeUpgradeStatus>(&kv.value) {
                if kv.mod_revision > plan_revision && kv.key == upgrade_node_key(&st.node_id) {
                    nodes.insert(st.node_id.clone(), st);
                }
            }
        }
        Ok(nodes)
    }

    pub async fn write_node_status(
        backend: &Arc<dyn StorageBackend>,
        st: &NodeUpgradeStatus,
    ) -> Result<i64, BackendError> {
        let key = upgrade_node_key(&st.node_id);
        let payload = serde_json::to_vec(st)
            .map_err(|e| BackendError::Internal(format!("marshal node upgrade status: {e}")))?;
        upsert_key(backend, &key, payload).await
    }

    /// Build a complete cluster rolling upgrade snapshot for `GET /v1/ha/upgrade`.
    pub async fn status_snapshot(
        backend: &Arc<dyn StorageBackend>,
        local_node_id: &str,
        expected_members: &[String],
        quorum_size: usize,
        ops: &dyn UpgradeInstallOps,
    ) -> Result<UpgradeStatusSnapshot, BackendError> {
        let bstat = backend.status();
        let node_id = if bstat.node_id.is_empty() {
            local_node_id.to_string()
        } else {
            bstat.node_id.clone()
        };
        let target = ops.target();
        let local_version = ops.current_version();
        let local_sha = ops.current_binary_sha256();
        let (revision, plan) = Self::read_plan(backend).await?
            .map_or((0, None), |(revision, plan)| (revision, Some(plan)));
        let lock = Self::read_lock(backend).await?.map(|(_, l)| l);
        let mut nodes = Self::nodes_since(backend, revision).await?;
        if plan.as_ref().is_some_and(|p| p.ordered.is_some()) {
            nodes.retain(|_, s| s.plan_revision == Some(revision));
        }
        let (all_members, required_quorum) = rollout_voters(&bstat, expected_members, quorum_size, &node_id);
        let roll_order = plan.as_ref().map_or_else(
            || compute_roll_order(&all_members, bstat.writer_id.trim()),
            |p| p.order(&all_members, bstat.writer_id.trim()),
        );

        let local_decision = match &plan {
            Some(p) => evaluate_upgrade_turn(
                p,
                &node_id,
                &target,
                &local_sha,
                &bstat,
                expected_members,
                quorum_size,
                &nodes,
                lock.as_ref(),
            ),
            None => UpgradeTurnDecision::NoPlan,
        };

        Ok(UpgradeStatusSnapshot {
            ok: true,
            node_id,
            target,
            local_version,
            local_binary_sha256: local_sha,
            has_quorum: bstat.has_quorum,
            writer_id: bstat.writer_id,
            alive_peers: bstat.alive_peers,
            required_quorum,
            roll_order,
            plan,
            lock,
            nodes,
            local_decision,
        })
    }

    async fn report_node_status(
        &self,
        node_id: &str,
        is_leader: bool,
        phase: &str,
        observation: (&str, i64, u64),
        last_error: Option<String>,
        force: bool,
    ) {
        let now = now_timestamp_ms();
        let st = NodeUpgradeStatus {
            node_id: node_id.to_string(),
            version: self.ops.current_version(),
            binary_sha256: self.ops.current_binary_sha256(),
            is_leader,
            phase: phase.to_string(),
            updated_at_ms: now,
            last_error,
            target: Some(self.ops.target()),
            plan_id: Some(observation.0.to_owned()),
            plan_revision: Some(observation.1),
            term: Some(observation.2),
        };
        let should_write = force || {
            let prev = self.last_reported.lock().unwrap();
            match prev.as_ref() {
                None => true,
                Some(p) => {
                    p.phase != st.phase
                        || p.binary_sha256 != st.binary_sha256
                        || p.version != st.version
                        || p.is_leader != st.is_leader
                        || p.last_error != st.last_error
                        || p.plan_id != st.plan_id
                        || p.plan_revision != st.plan_revision
                        || p.term != st.term
                        || now.saturating_sub(p.updated_at_ms) >= STATUS_HEARTBEAT_INTERVAL_MS
                }
            }
        };
        if !should_write {
            return;
        }
        if Self::write_node_status(&self.backend, &st).await.is_ok() {
            *self.last_reported.lock().unwrap() = Some(st);
        }
    }

    /// Execute one evaluation + optional upgrade step. Callable directly in tests.
    pub async fn tick_once(&self) -> UpgradeTurnDecision {
        if self.reload_triggered.load(Ordering::Acquire) {
            return UpgradeTurnDecision::NoPlan;
        }
        let (revision, plan) = match Self::read_plan(&self.backend).await {
            Ok(Some(entry)) => entry,
            Ok(None) => return UpgradeTurnDecision::NoPlan,
            Err(_) => return UpgradeTurnDecision::NoPlan,
        };

        let bstat = self.backend.status();
        let node_id = if bstat.node_id.is_empty() {
            self.cfg.node_id.clone()
        } else {
            bstat.node_id.clone()
        };
        let is_leader = !bstat.writer_id.is_empty() && bstat.writer_id == node_id;
        let target = self.ops.target();
        let local_sha = self.ops.current_binary_sha256();

        let lock = Self::read_lock(&self.backend).await.ok().flatten();
        let mut nodes = Self::nodes_since(&self.backend, revision).await.unwrap_or_default();
        if plan.ordered.is_some() {
            nodes.retain(|_, s| s.plan_revision == Some(revision));
        }
        let observation = (plan.id.as_str(), revision, bstat.term);

        let decision = evaluate_upgrade_turn(
            &plan,
            &node_id,
            &target,
            &local_sha,
            &bstat,
            &self.cfg.expected_members,
            self.cfg.quorum_size,
            &nodes,
            lock.as_ref().map(|(_, l)| l),
        );

        match &decision {
            UpgradeTurnDecision::AlreadyUpToDate => {
                *self.failed_attempt.lock().unwrap() = None;
                self.report_node_status(&node_id, is_leader, "complete", observation, None, false)
                    .await;
                return decision;
            }
            UpgradeTurnDecision::Cancelled => {
                self.report_node_status(&node_id, is_leader, "idle", observation, None, false)
                    .await;
                return decision;
            }
            UpgradeTurnDecision::QuorumDegraded { reason } => {
                // 'waiting' is a peer readiness acknowledgement. A voter
                // refusing a turn must not accidentally unblock another.
                self.report_node_status(
                    &node_id, is_leader, "error", observation, Some(reason.clone()), false,
                ).await;
                return decision;
            }
            UpgradeTurnDecision::Paused
            | UpgradeTurnDecision::NoArtifactForTarget { .. }
            | UpgradeTurnDecision::LockHeldByOther { .. }
            | UpgradeTurnDecision::WaitingForPeer { .. }
            | UpgradeTurnDecision::WaitingForPeersBeforeLeader { .. } => {
                let prev_err = self.failed_attempt.lock().unwrap().as_ref().and_then(
                    |(pid, _, err)| {
                        if pid == &plan.id {
                            Some(err.clone())
                        } else {
                            None
                        }
                    },
                );
                let phase = if prev_err.is_some() { "error" } else { "waiting" };
                self.report_node_status(&node_id, is_leader, phase, observation, prev_err, false)
                    .await;
                return decision;
            }
            UpgradeTurnDecision::NoPlan => return decision,
            UpgradeTurnDecision::Proceed {
                artifact,
                is_leader: proceed_is_leader,
                ..
            } => {
                // If this exact (plan_id, artifact.sha256) already failed locally, do not
                // spin-loop hammering the download URL or lock; wait for operator to update
                // or cancel the plan.
                let already_failed = {
                    let g = self.failed_attempt.lock().unwrap();
                    g.as_ref()
                        .is_some_and(|(pid, sha, _)| pid == &plan.id && sha == &artifact.sha256)
                };
                if already_failed {
                    return decision;
                }

                // Acquire distributed TTL-leased rolling lock via CAS (create_revision == 0).
                let lock_ttl = self.cfg.lock_ttl_secs.max(10);
                let acquired = std::time::Instant::now();
                let acquired_at_ms = now_timestamp_ms();
                let lease_id = (acquired_at_ms as i64).max(1);
                let my_lock = UpgradeLock {
                    node_id: node_id.clone(),
                    plan_id: plan.id.clone(),
                    acquired_at_ms,
                    lease_id,
                };
                let lock_bytes = match serde_json::to_vec(&my_lock) {
                    Ok(b) => b,
                    Err(_) => return decision,
                };
                let lock_rev = match self
                    .backend
                    .create(UPGRADE_LOCK_KEY, lock_bytes, lock_ttl)
                    .await
                {
                    Ok(rev) => rev,
                    Err(BackendError::KeyExists) => {
                        self.report_node_status(
                            &node_id,
                            *proceed_is_leader,
                            "waiting",
                            observation,
                            None,
                            false,
                        )
                        .await;
                        return decision;
                    }
                    Err(e) => {
                        crate::proc::rate_limited_eprintln(
                            "ha.upgrade.lock",
                            &format!("hanzod ha upgrade[{node_id}]: acquire lock failed: {e}"),
                        );
                        return decision;
                    }
                };

                self.holds_lock.store(true, Ordering::Release);
                self.report_node_status(
                    &node_id,
                    *proceed_is_leader,
                    "downloading",
                    observation,
                    None,
                    true,
                )
                .await;

                // Perform blocking download + SHA-256 verification + executable --version
                // sanity check + zero-gap atomic swap (rollback stored under .hanzo-rollback/).
                let ops = Arc::clone(&self.ops);
                let plan_clone = plan.clone();
                let art_clone = artifact.clone();
                let install_res = if plan.ordered.is_some() {
                    let staged = tokio::task::spawn_blocking(move || {
                        ops.stage_ordered(&plan_clone, &art_clone)
                    }).await.map_err(|e| format!("stage task join: {e}")).and_then(|r| r);
                    match staged {
                        Ok(file) if file.sha == artifact.sha256 => {
                            let admission = self.confirm_ordered(
                                &plan, revision, &my_lock, lock_rev, bstat.term, &local_sha,
                            ).await;
                            let ttl = Duration::from_secs(lock_ttl as u64);
                            if !admission || acquired.elapsed() + Duration::from_secs(5) >= ttl {
                                Err("ordered upgrade lost admission while staging".into())
                            } else {
                                tokio::task::spawn_blocking(move || file.install())
                                    .await.map_err(|e| format!("activate task join: {e}"))
                                    .and_then(|r| r)
                            }
                        }
                        Ok(_) => Err("staged digest did not match the plan".into()),
                        Err(e) => Err(e),
                    }
                } else {
                    tokio::task::spawn_blocking(move || {
                        ops.download_verify_and_swap(&plan_clone, &art_clone)
                    })
                    .await
                    .map_err(|e| format!("upgrade install task join: {e}"))
                    .and_then(|r| r)
                };

                match install_res {
                    Ok(_verified_sha) => {
                        self.report_node_status(
                            &node_id,
                            *proceed_is_leader,
                            "reloading",
                            observation,
                            None,
                            true,
                        )
                        .await;
                        // Release rolling upgrade lock cleanly before reload.
                        let _ = self.backend.delete(UPGRADE_LOCK_KEY, lock_rev).await;
                        self.holds_lock.store(false, Ordering::Release);

                        // If leader, yield leadership cleanly before reloading so a healthy
                        // upgraded follower assumes writer duties immediately.
                        if *proceed_is_leader {
                            let _ = self.backend.step_down().await;
                            if !self.cfg.leader_step_down_settle.is_zero() {
                                tokio::time::sleep(self.cfg.leader_step_down_settle).await;
                            }
                        }

                        self.reload_triggered.store(true, Ordering::Release);
                        let _ = self.ops.schedule_self_reload();
                    }
                    Err(err) => {
                        crate::proc::rate_limited_eprintln(
                            "ha.upgrade.install",
                            &format!("hanzod ha upgrade[{node_id}]: failed closed: {err}"),
                        );
                        *self.failed_attempt.lock().unwrap() =
                            Some((plan.id.clone(), artifact.sha256.clone(), err.clone()));
                        self.report_node_status(
                            &node_id,
                            *proceed_is_leader,
                            "error",
                            observation,
                            Some(err),
                            true,
                        )
                        .await;
                        let _ = self.backend.delete(UPGRADE_LOCK_KEY, lock_rev).await;
                        self.holds_lock.store(false, Ordering::Release);
                    }
                }
                decision
            }
        }
    }
}

/// Handle owning the background [`ClusterUpgradeCoordinator`] loop.
pub struct ClusterUpgradeHandle {
    coordinator: Arc<ClusterUpgradeCoordinator>,
    stopped: Arc<AtomicBool>,
    wake: Arc<Notify>,
    task: StdMutex<Option<JoinHandle<()>>>,
}

impl ClusterUpgradeHandle {
    pub fn start(
        cfg: ClusterUpgradeConfig,
        backend: Arc<dyn StorageBackend>,
        rt_handle: &tokio::runtime::Handle,
    ) -> Self {
        Self::start_with_ops(cfg, backend, rt_handle, Arc::new(DefaultUpgradeInstallOps))
    }

    pub fn start_with_ops(
        cfg: ClusterUpgradeConfig,
        backend: Arc<dyn StorageBackend>,
        rt_handle: &tokio::runtime::Handle,
        ops: Arc<dyn UpgradeInstallOps>,
    ) -> Self {
        let poll = cfg.poll_interval.max(Duration::from_millis(50));
        let coordinator = ClusterUpgradeCoordinator::new(cfg, backend, ops);
        let stopped = Arc::new(AtomicBool::new(false));
        let wake = Arc::new(Notify::new());

        let coord_bg = Arc::clone(&coordinator);
        let stopped_bg = Arc::clone(&stopped);
        let wake_bg = Arc::clone(&wake);
        let task = rt_handle.spawn(async move {
            loop {
                if stopped_bg.load(Ordering::Acquire) {
                    return;
                }
                let _ = coord_bg.tick_once().await;
                if stopped_bg.load(Ordering::Acquire) {
                    return;
                }
                let notified = wake_bg.notified();
                tokio::pin!(notified);
                notified.as_mut().enable();
                if stopped_bg.load(Ordering::Acquire) {
                    return;
                }
                tokio::select! {
                    _ = notified => {}
                    _ = tokio::time::sleep(poll) => {}
                }
            }
        });

        Self {
            coordinator,
            stopped,
            wake,
            task: StdMutex::new(Some(task)),
        }
    }

    pub fn notify(&self) {
        self.wake.notify_waiters();
    }

    pub fn holds_lock_locally(&self) -> bool {
        self.coordinator.holds_lock_locally()
    }

    pub fn stop(&self) {
        self.stopped.store(true, Ordering::SeqCst);
        self.wake.notify_waiters();
        if let Some(t) = self.task.lock().unwrap().take() {
            t.abort();
        }
    }
}

impl Drop for ClusterUpgradeHandle {
    fn drop(&mut self) {
        self.stop();
    }
}

async fn upsert_key(
    backend: &Arc<dyn StorageBackend>,
    key: &str,
    payload: Vec<u8>,
) -> Result<i64, BackendError> {
    for _ in 0..4 {
        match backend.get(key, 0, false).await? {
            (_, None) => match backend.create(key, payload.clone(), 0).await {
                Ok(rev) => return Ok(rev),
                Err(BackendError::KeyExists) => continue,
                Err(e) => return Err(e),
            },
            (_, Some(kv)) => {
                let (rev, _, ok) = backend
                    .update(key, payload.clone(), kv.mod_revision, 0)
                    .await?;
                if ok {
                    return Ok(rev);
                }
            }
        }
    }
    Err(BackendError::Internal(format!(
        "concurrent contention updating {key}"
    )))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ha::cluster::{parse_quasar_dsn, QuasarBackend};
    use crate::ha::Ha;
    use crate::ledger::Ledger;
    use crate::table::{Standing, Subsystem};
    use crate::zap::Request;
    use sha2::{Digest, Sha256};
    use std::io::{Read, Write};
    use std::net::TcpListener;
    use std::path::PathBuf;
    use std::sync::atomic::AtomicUsize;

    #[tokio::test]
    async fn upgrade_lock_never_authorizes_direct_manifest_updates() {
        let (sync, dir) = crate::sync::tests::test_core();
        assert!(!sync.ha_blocks_direct_hanzod_reload());
        let ledger = Arc::new(Ledger::open(dir.path().join("ha-ledger")));
        let mut env = std::collections::HashMap::new();
        let standalone = crate::ha::HaConfig::from_sources(&serde_json::Value::Null, &env);
        sync.attach_ha(Ha::with_config(ledger.clone(), standalone));
        assert!(!sync.ha_blocks_direct_hanzod_reload());

        let peers = "a@192.0.2.1:2380,b@192.0.2.2:2380,c@192.0.2.3:2380";
        env.insert("HANZO_HA_NODE_ID".into(), "a".into());
        env.insert("HANZO_HA_PEERS".into(), peers.into());
        let cfg = crate::ha::HaConfig::from_sources(&serde_json::Value::Null, &env);
        let ha = Ha::with_config(ledger, cfg);
        sync.attach_ha(ha.clone());

        // Exercise the same local lock bit the coordinator sets during a swap.
        // No listener, download, swap, or background polling is needed here.
        let dsn = format!("quasar://{}?node-id=a&sync=false", dir.path().join("db").display());
        let backend = QuasarBackend::open_with_overrides(parse_quasar_dsn(&dsn).unwrap(), Default::default())
            .await
            .unwrap();
        let coordinator = ClusterUpgradeCoordinator::new(
            ClusterUpgradeConfig::from_ha("a".into(), peers, 2),
            Arc::new(backend),
            Arc::new(DefaultUpgradeInstallOps),
        );
        *ha.upgrade_ref.lock().unwrap() = Some(Arc::new(ClusterUpgradeHandle {
            coordinator: coordinator.clone(),
            stopped: Arc::new(AtomicBool::new(false)),
            wake: Arc::new(Notify::new()),
            task: StdMutex::new(None),
        }));
        for held in [false, true, false] {
            coordinator.holds_lock.store(held, Ordering::Release);
            assert_eq!(ha.holds_local_upgrade_lock(), held);
            assert!(sync.ha_blocks_direct_hanzod_reload());
        }
    }

    fn sha256_hex(bytes: &[u8]) -> String {
        let mut h = Sha256::new();
        h.update(bytes);
        h.finalize().iter().map(|b| format!("{b:02x}")).collect()
    }

    fn make_plan(id: &str, version: &str, amd64_sha: &str, arm64_sha: &str) -> ClusterUpgradePlan {
        let mut artifacts = BTreeMap::new();
        artifacts.insert(
            "linux-amd64".into(),
            UpgradeArtifact {
                url: "https://hanzo.sh/hanzod-linux-amd64".into(),
                sha256: amd64_sha.into(),
            },
        );
        artifacts.insert(
            "linux-arm64".into(),
            UpgradeArtifact {
                url: "https://hanzo.sh/hanzod-linux-arm64".into(),
                sha256: arm64_sha.into(),
            },
        );
        ClusterUpgradePlan {
            id: id.into(),
            version: version.into(),
            artifacts,
            ordered: None,
            created_at_ms: 1_700_000_000_000,
            created_by: "admin".into(),
            paused: false,
            cancelled: false,
        }
    }

    fn make_status(
        node_id: &str,
        writer_id: &str,
        has_quorum: bool,
        alive_peers: &[&str],
    ) -> BackendStatus {
        BackendStatus {
            backend: "quasar".into(),
            storage_engine: "zapdb-3".into(),
            node_id: node_id.into(),
            writer_id: writer_id.into(),
            has_quorum,
            term: 3,
            current_revision: 10,
            compact_revision: 0,
            alive_peers: alive_peers.iter().map(|s| s.to_string()).collect(),
            members: alive_peers.iter().map(|s| s.to_string()).collect(),
            quorum: crate::ha::promoter::majority_quorum(alive_peers.len().max(1)),
            db_size: 4096,
            last_sync_error: String::new(),
            sync_failures: 0,
        }
    }

    fn node_st(
        node_id: &str,
        sha: &str,
        target: &str,
        is_leader: bool,
        phase: &str,
        err: Option<&str>,
    ) -> NodeUpgradeStatus {
        NodeUpgradeStatus {
            node_id: node_id.into(),
            version: "0.6.21".into(),
            binary_sha256: sha.into(),
            is_leader,
            phase: phase.into(),
            updated_at_ms: 1_700_000_000_000,
            last_error: err.map(str::to_string),
            target: Some(target.into()),
            plan_id: Some("upg-1".into()),
            plan_revision: None,
            term: None,
        }
    }

    #[tokio::test]
    async fn ordered_stage_rechecks_lock_term_voters_and_writer_leases() {
        use crate::ha::lease_coordinator::{
            CANONICAL_KV_MASTER_KEY, CANONICAL_PG_WRITER_KEY, system_time_to_rfc3339,
        };
        use std::time::SystemTime;
        type C = ClusterUpgradeCoordinator;
        let dir = tempfile::tempdir().unwrap();
        let dsn = format!(
            "quasar://{}?node-id=shared&sync=false",
            dir.path().join("db").display()
        );
        let inner: Arc<dyn StorageBackend> = Arc::new(
            QuasarBackend::open(parse_quasar_dsn(&dsn).unwrap())
                .await
                .unwrap(),
        );
        inner.start().await.unwrap();
        let members: Vec<String> = ["van", "evo", "dgx"]
            .iter()
            .map(|s| s.to_string())
            .collect();
        let writer = Arc::new(StdMutex::new("dgx".to_string()));
        let view: Arc<dyn StorageBackend> = Arc::new(NodeBackendView {
            inner: inner.clone(),
            node_id: "van".into(),
            writer_id: writer.clone(),
            alive_peers: Arc::new(StdMutex::new(members.clone())),
            step_down_calls: Arc::new(AtomicUsize::new(0)),
        });
        let exe = dir.path().join("running");
        std::fs::write(&exe, b"original").unwrap();
        let ops = Arc::new(TempExeOps {
            target: "linux-amd64".into(),
            exe_path: exe.clone(),
            version: StdMutex::new("0.6.20".into()),
            reloads: Arc::new(AtomicUsize::new(0)),
        });
        let old = ops.current_binary_sha256();
        let c = C::new(
            ClusterUpgradeConfig {
                node_id: "van".into(),
                expected_members: members.clone(),
                quorum_size: 2,
                lock_ttl_secs: 60,
                poll_interval: Duration::from_secs(5),
                leader_step_down_settle: Duration::from_millis(5),
            },
            view.clone(),
            ops,
        );
        let mut p = make_plan("upg-1", "0.6.24", &"a".repeat(64), &"b".repeat(64));
        p.ordered = Some(OrderedUpgrade {
            voters: members
                .iter()
                .map(|id| UpgradeVoter {
                    node_id: id.clone(),
                    target: if id == "dgx" {
                        "linux-arm64".into()
                    } else {
                        "linux-amd64".into()
                    },
                })
                .collect(),
            through: "van".into(),
            artifacts: std::mem::take(&mut p.artifacts),
        });
        let rev = C::write_plan(&view, &p).await.unwrap();
        let lock = UpgradeLock {
            node_id: "van".into(),
            plan_id: p.id.clone(),
            acquired_at_ms: now_timestamp_ms(),
            lease_id: 123,
        };
        let lr = view
            .create(UPGRADE_LOCK_KEY, serde_json::to_vec(&lock).unwrap(), 60)
            .await
            .unwrap();
        let term = view.status().term;
        assert!(term > 0);
        for v in &p.ordered.as_ref().unwrap().voters {
            let mut obs = node_st(
                &v.node_id,
                &old,
                &v.target,
                v.node_id == "dgx",
                if v.node_id == "van" {
                    "downloading"
                } else {
                    "waiting"
                },
                None,
            );
            obs.term = Some(term);
            obs.updated_at_ms = now_timestamp_ms();
            obs.plan_revision = Some(rev);
            C::write_node_status(&view, &obs).await.unwrap();
        }
        let gate = || c.confirm_ordered(&p, rev, &lock, lr, term, &old);
        assert!(!gate().await);
        let lease = |k: &str, owner: &str, remaining: u64| {
            let now = SystemTime::now();
            serde_json::to_vec(&serde_json::json!({"key":k,"node":owner,"epoch":24,"addr":"test","ttl_seconds":30,"updated_at":system_time_to_rfc3339(now),"expires_at":system_time_to_rfc3339(now+Duration::from_secs(remaining))})).unwrap()
        };
        for k in [
            CANONICAL_PG_WRITER_KEY,
            CANONICAL_KV_MASTER_KEY,
            "/hanzo/ha/git/writer",
        ] {
            upsert_key(&view, k, lease(k, "dgx", 30)).await.unwrap();
        }
        assert!(gate().await);
        assert!(!c.confirm_ordered(&p, rev, &lock, lr + 1, term, &old).await);
        assert!(!c.confirm_ordered(&p, rev, &lock, lr, term + 1, &old).await);
        for (who, left) in [("van", 30), ("ra", 30), ("dgx", 2)] {
            upsert_key(
                &view,
                CANONICAL_PG_WRITER_KEY,
                lease(CANONICAL_PG_WRITER_KEY, who, left),
            )
            .await
            .unwrap();
            assert!(!gate().await);
        }
        upsert_key(
            &view,
            CANONICAL_PG_WRITER_KEY,
            lease(CANONICAL_PG_WRITER_KEY, "dgx", 30),
        )
        .await
        .unwrap();
        assert!(gate().await);
        *writer.lock().unwrap() = "evo".into();
        assert!(!gate().await);
        *writer.lock().unwrap() = "dgx".into();
        C::cancel_plan(&view, "test").await.unwrap();
        assert!(!gate().await);
        let stage_path = dir.path().join("stage");
        std::fs::write(&stage_path, b"changed").unwrap();
        let stage = StagedUpgrade {
            path: stage_path.clone(),
            dest: exe.clone(),
            sha: old,
            running_sha: None,
        };
        assert!(stage.install().is_err());
        assert!(!stage_path.exists());
        std::fs::write(&stage_path, b"candidate").unwrap();
        let stage = StagedUpgrade {
            path: stage_path.clone(),
            dest: exe.clone(),
            sha: pins::sha256_file(&stage_path).unwrap(),
            running_sha: Some(pins::sha256_file(&exe).unwrap()),
        };
        assert_eq!(stage.install().unwrap_err(), "running daemon changed during staging");
        assert!(!stage_path.exists());
        assert_eq!(std::fs::read(exe).unwrap(), b"original");
        inner.stop().await;
    }

    #[test]
    fn ordered_upgrade_pins_architecture_stops_and_voter_reports() {
        let new = "a".repeat(64);
        let arm = "c".repeat(64);
        let old = "b".repeat(64);
        let mut plan = make_plan("upg-1", "0.6.24", &new, &arm);
        let members = [
            ("van", "linux-amd64"),
            ("evo", "linux-amd64"),
            ("dgx", "linux-arm64"),
        ];
        let ordered = OrderedUpgrade {
            voters: members
                .iter()
                .map(|(name, os)| UpgradeVoter {
                    node_id: (*name).into(),
                    target: (*os).into(),
                })
                .collect(),
            through: "van".into(),
            artifacts: std::mem::take(&mut plan.artifacts),
        };
        plan.ordered = Some(ordered.clone());
        plan = plan.normalize_and_validate("test").unwrap();
        let data = serde_json::to_value(&plan).unwrap();
        assert_eq!(data["artifacts"], serde_json::json!({}));
        let mut legacy = data.clone();
        legacy.as_object_mut().unwrap().remove("ordered");
        let legacy = serde_json::from_value::<ClusterUpgradePlan>(legacy).unwrap();
        assert!(legacy.targets().is_empty());
        assert!(legacy.validate().is_err());
        let mut reports = BTreeMap::new();
        for (name, target) in members {
            let mut s = node_st(name, &old, target, name == "dgx", "waiting", None);
            s.updated_at_ms = now_timestamp_ms();
            s.plan_revision = Some(55);
            s.term = Some(3);
            reports.insert(name.to_string(), s);
        }
        let decide = |plan: &ClusterUpgradePlan,
                      me: &str,
                      writer: &str,
                      peers: &BTreeMap<String, NodeUpgradeStatus>| {
            let state = make_status(me, writer, true, &["evo", "dgx", "van"]);
            let target = if me == "dgx" {
                "linux-arm64"
            } else {
                "linux-amd64"
            };
            evaluate_upgrade_turn(
                plan,
                me,
                target,
                &old,
                &state,
                &state.members,
                2,
                peers,
                None,
            )
        };
        assert!(
            matches!(decide(&plan,"van","dgx",&reports), UpgradeTurnDecision::Proceed{ref roll_order,is_leader:false,..} if roll_order==&["van","evo","dgx"])
        );
        assert_eq!(
            decide(&plan, "evo", "dgx", &reports),
            UpgradeTurnDecision::Paused
        );
        assert!(matches!(
            decide(&plan, "van", "evo", &reports),
            UpgradeTurnDecision::QuorumDegraded { .. }
        ));
        for failure in 0..6 {
            let mut changed = reports.clone();
            let evo = changed.get_mut("evo").unwrap();
            match failure {
                0 => evo.term = Some(4),
                1 => evo.plan_revision = None,
                2 => evo.target = Some("linux-arm64".into()),
                3 => evo.updated_at_ms = 1,
                4 => evo.is_leader = true,
                _ => evo.updated_at_ms = u64::MAX,
            }
            assert!(matches!(
                decide(&plan, "van", "dgx", &changed),
                UpgradeTurnDecision::WaitingForPeer { .. }
            ));
        }
        plan.ordered.as_mut().unwrap().through = "evo".into();
        assert!(matches!(
            decide(&plan, "evo", "dgx", &reports),
            UpgradeTurnDecision::WaitingForPeer { .. }
        ));
        let complete = |reports: &mut BTreeMap<String, NodeUpgradeStatus>, name: &str| {
            let s = reports.get_mut(name).unwrap();
            s.phase = "complete".into();
            s.binary_sha256 = new.clone();
        };
        complete(&mut reports, "van");
        assert!(matches!(
            decide(&plan, "evo", "dgx", &reports),
            UpgradeTurnDecision::Proceed {
                is_leader: false,
                ..
            }
        ));
        assert_eq!(
            decide(&plan, "dgx", "dgx", &reports),
            UpgradeTurnDecision::Paused
        );
        plan.ordered.as_mut().unwrap().through = "dgx".into();
        assert!(matches!(
            decide(&plan, "dgx", "dgx", &reports),
            UpgradeTurnDecision::WaitingForPeersBeforeLeader { .. }
        ));
        complete(&mut reports, "evo");
        assert!(
            matches!(decide(&plan,"dgx","dgx",&reports),UpgradeTurnDecision::Proceed{is_leader:true,ref artifact,..} if artifact.sha256==arm)
        );
        for case in 0..6 {
            let mut invalid = plan.clone();
            let spec = invalid.ordered.as_mut().unwrap();
            match case {
                0 => spec.voters[1].node_id = "van".into(),
                1 => spec.voters[0].target = "linux-arm".into(),
                2 => spec.through = "unjoined".into(),
                3 => invalid.artifacts = ordered.artifacts.clone(),
                4 => {
                    spec.artifacts.get_mut("linux-amd64").unwrap().url = "http://invalid/unsafe".into()
                }
                _ => spec.voters.clear(),
            }
            assert!(invalid.validate().is_err());
            assert!(matches!(
                decide(&invalid, "dgx", "dgx", &reports),
                UpgradeTurnDecision::QuorumDegraded { .. }
            ));
        }
        let mut wrong = plan.clone();
        wrong.ordered.as_mut().unwrap().voters[1].node_id = "ra".into();
        assert!(matches!(
            decide(&wrong, "van", "dgx", &reports),
            UpgradeTurnDecision::QuorumDegraded { .. }
        ));
    }

    #[test]
    fn roll_order_places_followers_sorted_and_leader_strictly_last() {
        let members = vec!["van".into(), "dgx".into(), "evo".into()];
        assert_eq!(
            compute_roll_order(&members, "dgx"),
            vec!["evo", "van", "dgx"]
        );
        assert_eq!(
            compute_roll_order(&members, "evo"),
            vec!["dgx", "van", "evo"]
        );
        assert_eq!(
            compute_roll_order(&members, "van"),
            vec!["dgx", "evo", "van"]
        );
    }

    #[test]
    fn upgrade_requires_evidence_from_actual_voters() {
        let old = "0".repeat(64);
        let new = "1".repeat(64);
        let plan = make_plan("upg-1", "test", &new, &new);
        let mut status = make_status("a", "c", true, &["a", "b", "c"]);
        let peers = status.members.clone();
        let mut reports = BTreeMap::new();
        let turn = |s: &BackendStatus, nodes: &BTreeMap<String, NodeUpgradeStatus>| {
            evaluate_upgrade_turn(&plan, "a", "linux-amd64", &old, s, &peers, 2, nodes, None)
        };
        assert!(matches!(
            turn(&status, &reports),
            UpgradeTurnDecision::WaitingForPeer { .. }
        ));
        for id in ["b", "c"] {
            reports.insert(
                id.to_string(),
                node_st(id, &old, "linux-amd64", id == "c", "waiting", None),
            );
        }
        assert!(matches!(
            turn(&status, &reports),
            UpgradeTurnDecision::Proceed { .. }
        ));
        // A cached non-voter heartbeat cannot stand in for a missing voter.
        status.alive_peers[1] = "retired".into();
        assert!(matches!(
            turn(&status, &reports),
            UpgradeTurnDecision::QuorumDegraded { .. }
        ));
        status.alive_peers = peers.clone();
        status.quorum = 3;
        assert!(matches!(
            turn(&status, &reports),
            UpgradeTurnDecision::QuorumDegraded { .. }
        ));
        status = make_status("a", "c", true, &["a", "c"]);
        assert!(matches!(
            turn(&status, &reports),
            UpgradeTurnDecision::QuorumDegraded { .. }
        ));
        // The non-clustered backend can still update without remote acknowledgements.
        status = make_status("a", "a", true, &["a"]);
        status.members.clear();
        assert!(matches!(
            evaluate_upgrade_turn(
                &plan,
                "a",
                "linux-amd64",
                &old,
                &status,
                &[],
                1,
                &BTreeMap::new(),
                None
            ),
            UpgradeTurnDecision::Proceed { .. }
        ));
    }

    #[test]
    fn a_partial_voter_transition_neither_rolls_nor_reports_completion() {
        let old = "0".repeat(64);
        let new = "1".repeat(64);
        let plan = make_plan("upg-1", "test", &new, &new);
        let cohort = ["a", "b", "c", "d", "e"];
        let reports = cohort.iter().skip(1).map(|id| (
            id.to_string(), node_st(id, &old, "linux-amd64", *id == "c", "waiting", None),
        )).collect();
        for (local, intended) in [(3, 5), (4, 5), (5, 4), (5, 3), (5, 5)] {
            let status = make_status("a", "c", true, &cohort[..local]);
            let expected = cohort[..intended].iter().map(|id| id.to_string()).collect::<Vec<_>>();
            let turn = |sha| evaluate_upgrade_turn(
                &plan, "a", "linux-amd64", sha, &status, &expected, intended / 2 + 1, &reports, None,
            );
            if local == intended {
                assert!(matches!(turn(&old), UpgradeTurnDecision::Proceed { .. }));
                assert_eq!(turn(&new), UpgradeTurnDecision::AlreadyUpToDate);
            } else {
                for sha in [&old, &new] {
                    assert!(matches!(turn(sha), UpgradeTurnDecision::QuorumDegraded { .. }));
                }
            }
        }
    }

    #[test]
    fn completion_requires_the_correct_plan_phase_and_platform_digest() {
        let new = "a".repeat(64);
        let plan = make_plan("upg-1", "test", &new, &"b".repeat(64));
        let mut st = node_st("a", &new, "linux-amd64", false, "complete", None);
        assert!(peer_ready(&st, "a", &plan, true));
        assert!(!peer_ready(&st, "b", &plan, true));
        st.plan_id = Some("previous".into());
        assert!(!peer_ready(&st, "a", &plan, true));
        st.plan_id = Some(plan.id.clone());
        st.phase = "waiting".into();
        assert!(!peer_ready(&st, "a", &plan, true));
        st.phase = "complete".into();
        st.target = Some("linux-arm64".into());
        assert!(!peer_ready(&st, "a", &plan, true));
        st.target = None;
        assert!(!peer_ready(&st, "a", &plan, true));
    }

    #[tokio::test]
    async fn reused_plan_requires_a_new_committed_report() {
        let dir = tempfile::tempdir().unwrap();
        let dsn = format!(
            "quasar://{}?node-id=a&sync=false",
            dir.path().join("db").display()
        );
        let db =
            QuasarBackend::open_with_overrides(parse_quasar_dsn(&dsn).unwrap(), Default::default())
                .await
                .unwrap();
        let backend: Arc<dyn StorageBackend> = Arc::new(db);
        backend.start().await.unwrap();
        let new = "a".repeat(64);
        let plan = make_plan("upg-1", "test", &new, &new);
        let st = node_st("a", &new, "linux-amd64", false, "complete", None);
        type Coord = ClusterUpgradeCoordinator;
        Coord::write_plan(&backend, &plan).await.unwrap();
        Coord::write_node_status(&backend, &st).await.unwrap();
        let revision = Coord::write_plan(&backend, &plan).await.unwrap();
        assert!(Coord::nodes_since(&backend, revision)
            .await
            .unwrap()
            .is_empty());
        Coord::write_node_status(&backend, &st).await.unwrap();
        assert_eq!(
            Coord::nodes_since(&backend, revision)
                .await
                .unwrap()
                .get("a"),
            Some(&st)
        );
        backend.stop().await;
    }

    #[test]
    fn quorum_degraded_refuses_upgrade_when_cluster_lost_peer() {
        let new_sha = "a".repeat(64);
        let old_sha = "b".repeat(64);
        let plan = make_plan("upg-1", "0.6.21", &new_sha, &new_sha);
        let members = vec!["dgx".into(), "evo".into(), "van".into()];
        let nodes = BTreeMap::new();

        // 3-node cluster with quorum=2, only 2 alive -> taking 1 offline drops to 1 (< quorum 2)!
        let degraded = make_status("evo", "dgx", true, &["dgx", "evo"]);
        let dec = evaluate_upgrade_turn(
            &plan,
            "evo",
            "linux-amd64",
            &old_sha,
            &degraded,
            &members,
            2,
            &nodes,
            None,
        );
        assert!(
            matches!(dec, UpgradeTurnDecision::QuorumDegraded { .. }),
            "expected QuorumDegraded, got {dec:?}"
        );

        // has_quorum = false -> must refuse even with 3 listed peers.
        let no_q = make_status("evo", "dgx", false, &["dgx", "evo", "van"]);
        let dec2 = evaluate_upgrade_turn(
            &plan,
            "evo",
            "linux-amd64",
            &old_sha,
            &no_q,
            &members,
            2,
            &nodes,
            None,
        );
        assert!(matches!(dec2, UpgradeTurnDecision::QuorumDegraded { .. }));
    }

    #[test]
    fn followers_roll_strictly_one_at_a_time_and_leader_rolls_strictly_last() {
        let amd64_sha = "a".repeat(64);
        let arm64_sha = "c".repeat(64);
        let old_sha = "0".repeat(64);
        let plan = make_plan("upg-1", "0.6.21", &amd64_sha, &arm64_sha);
        let members = vec!["dgx".into(), "evo".into(), "van".into()];
        let mut nodes = BTreeMap::new();
        nodes.insert(
            "dgx".into(),
            node_st("dgx", &old_sha, "linux-arm64", true, "waiting", None),
        );
        nodes.insert(
            "evo".into(),
            node_st("evo", &old_sha, "linux-amd64", false, "waiting", None),
        );
        nodes.insert(
            "van".into(),
            node_st("van", &old_sha, "linux-amd64", false, "waiting", None),
        );

        // Step 1: evo goes first; van waits on evo; dgx (leader) waits on evo & van.
        let st_evo = make_status("evo", "dgx", true, &["dgx", "evo", "van"]);
        let st_van = make_status("van", "dgx", true, &["dgx", "evo", "van"]);
        let st_dgx = make_status("dgx", "dgx", true, &["dgx", "evo", "van"]);

        assert!(matches!(
            evaluate_upgrade_turn(&plan, "evo", "linux-amd64", &old_sha, &st_evo, &members, 2, &nodes, None),
            UpgradeTurnDecision::Proceed { is_leader: false, .. }
        ));
        assert_eq!(
            evaluate_upgrade_turn(&plan, "van", "linux-amd64", &old_sha, &st_van, &members, 2, &nodes, None),
            UpgradeTurnDecision::WaitingForPeer {
                waiting_on: vec!["evo".into()],
                roll_order: vec!["evo".into(), "van".into(), "dgx".into()],
            }
        );
        assert_eq!(
            evaluate_upgrade_turn(&plan, "dgx", "linux-arm64", &old_sha, &st_dgx, &members, 2, &nodes, None),
            UpgradeTurnDecision::WaitingForPeersBeforeLeader {
                pending_peers: vec!["evo".into(), "van".into()],
                roll_order: vec!["evo".into(), "van".into(), "dgx".into()],
            }
        );

        // Step 2: evo finishes and reports amd64_sha + complete -> van proceeds; dgx still waits on van.
        nodes.insert(
            "evo".into(),
            node_st("evo", &amd64_sha, "linux-amd64", false, "complete", None),
        );
        assert_eq!(
            evaluate_upgrade_turn(&plan, "evo", "linux-amd64", &amd64_sha, &st_evo, &members, 2, &nodes, None),
            UpgradeTurnDecision::AlreadyUpToDate
        );
        assert!(matches!(
            evaluate_upgrade_turn(&plan, "van", "linux-amd64", &old_sha, &st_van, &members, 2, &nodes, None),
            UpgradeTurnDecision::Proceed { is_leader: false, .. }
        ));
        assert_eq!(
            evaluate_upgrade_turn(&plan, "dgx", "linux-arm64", &old_sha, &st_dgx, &members, 2, &nodes, None),
            UpgradeTurnDecision::WaitingForPeersBeforeLeader {
                pending_peers: vec!["van".into()],
                roll_order: vec!["evo".into(), "van".into(), "dgx".into()],
            }
        );

        // Step 3: van finishes and reports amd64_sha + complete -> dgx (leader) finally proceeds!
        nodes.insert(
            "van".into(),
            node_st("van", &amd64_sha, "linux-amd64", false, "complete", None),
        );
        assert!(matches!(
            evaluate_upgrade_turn(&plan, "dgx", "linux-arm64", &old_sha, &st_dgx, &members, 2, &nodes, None),
            UpgradeTurnDecision::Proceed { is_leader: true, .. }
        ));
    }

    #[test]
    fn paused_cancelled_and_lock_held_block_upgrade() {
        let new_sha = "a".repeat(64);
        let old_sha = "b".repeat(64);
        let members = vec!["dgx".into(), "evo".into(), "van".into()];
        let st = make_status("evo", "dgx", true, &["dgx", "evo", "van"]);
        let nodes = BTreeMap::new();

        let mut paused = make_plan("upg-1", "0.6.21", &new_sha, &new_sha);
        paused.paused = true;
        assert_eq!(
            evaluate_upgrade_turn(&paused, "evo", "linux-amd64", &old_sha, &st, &members, 2, &nodes, None),
            UpgradeTurnDecision::Paused
        );

        let mut cancelled = make_plan("upg-1", "0.6.21", &new_sha, &new_sha);
        cancelled.cancelled = true;
        assert_eq!(
            evaluate_upgrade_turn(&cancelled, "evo", "linux-amd64", &old_sha, &st, &members, 2, &nodes, None),
            UpgradeTurnDecision::Cancelled
        );

        let active = make_plan("upg-1", "0.6.21", &new_sha, &new_sha);
        let lock = UpgradeLock {
            node_id: "van".into(),
            plan_id: "upg-1".into(),
            acquired_at_ms: 1,
            lease_id: 1,
        };
        assert_eq!(
            evaluate_upgrade_turn(&active, "evo", "linux-amd64", &old_sha, &st, &members, 2, &nodes, Some(&lock)),
            UpgradeTurnDecision::LockHeldByOther {
                holder: "van".into(),
                plan_id: "upg-1".into(),
            }
        );
    }

    /// Wrapper around a real QuasarBackend that presents per-node `status()` views
    /// and records `step_down()` calls for multi-node rolling upgrade simulation.
    struct NodeBackendView {
        inner: Arc<dyn StorageBackend>,
        node_id: String,
        writer_id: Arc<StdMutex<String>>,
        alive_peers: Arc<StdMutex<Vec<String>>>,
        step_down_calls: Arc<AtomicUsize>,
    }

    #[async_trait::async_trait]
    impl StorageBackend for NodeBackendView {
        async fn start(&self) -> Result<(), BackendError> {
            self.inner.start().await
        }
        async fn stop(&self) {
            self.inner.stop().await
        }
        async fn current_revision(&self) -> Result<i64, BackendError> {
            self.inner.current_revision().await
        }
        async fn get(
            &self,
            key: &str,
            revision: i64,
            keys_only: bool,
        ) -> Result<(i64, Option<crate::ha::backend::KeyValue>), BackendError> {
            self.inner.get(key, revision, keys_only).await
        }
        async fn list(
            &self,
            key: &str,
            end: &str,
            limit: i64,
            revision: i64,
            keys_only: bool,
        ) -> Result<(i64, Vec<crate::ha::backend::KeyValue>), BackendError> {
            self.inner.list(key, end, limit, revision, keys_only).await
        }
        async fn count(&self, key: &str, end: &str, revision: i64) -> Result<(i64, i64), BackendError> {
            self.inner.count(key, end, revision).await
        }
        async fn create(&self, key: &str, value: Vec<u8>, lease: i64) -> Result<i64, BackendError> {
            self.inner.create(key, value, lease).await
        }
        async fn update(
            &self,
            key: &str,
            value: Vec<u8>,
            revision: i64,
            lease: i64,
        ) -> Result<(i64, Option<crate::ha::backend::KeyValue>, bool), BackendError> {
            self.inner.update(key, value, revision, lease).await
        }
        async fn delete(
            &self,
            key: &str,
            revision: i64,
        ) -> Result<(i64, Option<crate::ha::backend::KeyValue>, bool), BackendError> {
            self.inner.delete(key, revision).await
        }
        async fn compact(&self, revision: i64) -> Result<i64, BackendError> {
            self.inner.compact(revision).await
        }
        async fn watch(&self, revision: i64) -> crate::ha::backend::WatchResult {
            self.inner.watch(revision).await
        }
        async fn db_size(&self) -> Result<i64, BackendError> {
            self.inner.db_size().await
        }
        async fn step_down(&self) -> Result<bool, BackendError> {
            self.step_down_calls.fetch_add(1, Ordering::SeqCst);
            let mut w = self.writer_id.lock().unwrap();
            if *w == self.node_id {
                *w = "evo".into();
            }
            Ok(true)
        }
        fn status(&self) -> BackendStatus {
            let mut s = self.inner.status();
            s.node_id = self.node_id.clone();
            s.writer_id = self.writer_id.lock().unwrap().clone();
            s.alive_peers = self.alive_peers.lock().unwrap().clone();
            s.members = vec!["dgx".into(), "evo".into(), "van".into()];
            s.quorum = 2;
            s.has_quorum = s.alive_peers.len() >= 2;
            s
        }
    }

    struct TempExeOps {
        target: String,
        exe_path: PathBuf,
        version: StdMutex<String>,
        reloads: Arc<AtomicUsize>,
    }

    impl UpgradeInstallOps for TempExeOps {
        fn target(&self) -> String {
            self.target.clone()
        }
        fn current_version(&self) -> String {
            self.version.lock().unwrap().clone()
        }
        fn current_binary_sha256(&self) -> String {
            pins::sha256_file(&self.exe_path).unwrap_or_default()
        }
        fn download_verify_and_swap(
            &self,
            plan: &ClusterUpgradePlan,
            artifact: &UpgradeArtifact,
        ) -> Result<String, String> {
            let sha = download_verify_sanity_check_and_swap_path(
                plan,
                artifact,
                &self.exe_path,
                None,
            )?;
            *self.version.lock().unwrap() = plan.version.clone();
            Ok(sha)
        }
        fn schedule_self_reload(&self) -> bool {
            self.reloads.fetch_add(1, Ordering::SeqCst);
            true
        }
    }

    fn spawn_artifact_server(payload: Vec<u8>, requests: usize) -> (String, std::thread::JoinHandle<()>) {
        let ln = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = ln.local_addr().unwrap();
        let handle = std::thread::spawn(move || {
            for _ in 0..requests {
                let Ok((mut stream, _)) = ln.accept() else {
                    break;
                };
                let mut buf = [0u8; 512];
                let _ = stream.read(&mut buf);
                let hdr = format!(
                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    payload.len()
                );
                let _ = stream.write_all(hdr.as_bytes());
                let _ = stream.write_all(&payload);
            }
        });
        (format!("http://{addr}/hanzod"), handle)
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn full_three_node_quasar_rolling_upgrade_followers_then_leader_with_step_down() {
        let dir = tempfile::tempdir().unwrap();
        let dsn = format!("quasar://{}?node-id=shared&sync=false", dir.path().join("db").display());
        let qcfg = parse_quasar_dsn(&dsn).unwrap();
        let shared_backend: Arc<dyn StorageBackend> = Arc::new(QuasarBackend::open(qcfg).await.unwrap());
        shared_backend.start().await.unwrap();

        let new_bin = b"#!/bin/sh\necho 'hanzod 0.6.21'\n".to_vec();
        let old_bin = b"#!/bin/sh\necho 'hanzod 0.6.20'\n".to_vec();
        let new_sha = sha256_hex(&new_bin);

        let (url, srv) = spawn_artifact_server(new_bin.clone(), 3);
        let mut artifacts = BTreeMap::new();
        artifacts.insert(
            "linux-amd64".into(),
            UpgradeArtifact {
                url: url.clone(),
                sha256: new_sha.clone(),
            },
        );
        artifacts.insert(
            "linux-arm64".into(),
            UpgradeArtifact {
                url,
                sha256: new_sha.clone(),
            },
        );
        let plan = ClusterUpgradePlan {
            id: "upg-roll-3".into(),
            version: "0.6.21".into(),
            artifacts,
            ordered: None,
            created_at_ms: now_timestamp_ms(),
            created_by: "admin".into(),
            paused: false,
            cancelled: false,
        };
        ClusterUpgradeCoordinator::write_plan(&shared_backend, &plan)
            .await
            .unwrap();

        let writer_id = Arc::new(StdMutex::new("dgx".to_string()));
        let alive_peers = Arc::new(StdMutex::new(vec![
            "dgx".to_string(),
            "evo".to_string(),
            "van".to_string(),
        ]));
        let step_down_calls = Arc::new(AtomicUsize::new(0));
        let members = vec!["dgx".into(), "evo".into(), "van".into()];

        let make_node = |id: &str, target: &str| {
            let exe = dir.path().join(format!("hanzod-{id}"));
            std::fs::write(&exe, &old_bin).unwrap();
            let reloads = Arc::new(AtomicUsize::new(0));
            let ops = Arc::new(TempExeOps {
                target: target.into(),
                exe_path: exe.clone(),
                version: StdMutex::new("0.6.20".into()),
                reloads: Arc::clone(&reloads),
            });
            let view: Arc<dyn StorageBackend> = Arc::new(NodeBackendView {
                inner: Arc::clone(&shared_backend),
                node_id: id.into(),
                writer_id: Arc::clone(&writer_id),
                alive_peers: Arc::clone(&alive_peers),
                step_down_calls: Arc::clone(&step_down_calls),
            });
            let cfg = ClusterUpgradeConfig {
                node_id: id.into(),
                expected_members: members.clone(),
                quorum_size: 2,
                lock_ttl_secs: 60,
                poll_interval: Duration::from_secs(5),
                leader_step_down_settle: Duration::from_millis(10),
            };
            (
                ClusterUpgradeCoordinator::new(cfg, view, ops),
                exe,
                reloads,
            )
        };

        let (dgx, dgx_exe, dgx_reloads) = make_node("dgx", "linux-arm64");
        let (evo, evo_exe, evo_reloads) = make_node("evo", "linux-amd64");
        let (van, van_exe, van_reloads) = make_node("van", "linux-amd64");

        // Round 1: dgx (leader) and van MUST wait while evo upgrades first.
        assert!(matches!(
            dgx.tick_once().await,
            UpgradeTurnDecision::WaitingForPeersBeforeLeader { .. }
        ));
        assert!(matches!(
            van.tick_once().await,
            UpgradeTurnDecision::WaitingForPeer { .. }
        ));
        assert_eq!(dgx_reloads.load(Ordering::SeqCst), 0);
        assert_eq!(van_reloads.load(Ordering::SeqCst), 0);

        // evo takes its turn: downloads, verifies SHA-256 + --version, swaps (preserving .old), reloads.
        assert!(matches!(
            evo.tick_once().await,
            UpgradeTurnDecision::Proceed { is_leader: false, .. }
        ));
        assert_eq!(evo_reloads.load(Ordering::SeqCst), 1);
        assert_eq!(std::fs::read(&evo_exe).unwrap(), new_bin);
        assert_eq!(
            std::fs::read(crate::sync::rollback_path_for(&evo_exe)).unwrap(),
            old_bin
        );
        assert!(!evo_exe.with_extension("old").exists());
        assert!(!evo_exe.with_extension("new").exists());
        assert!(ClusterUpgradeCoordinator::read_lock(&shared_backend)
            .await
            .unwrap()
            .is_none());

        // Simulate evo restarted cleanly on new binary (fresh coordinator instance).
        let evo_post = ClusterUpgradeCoordinator::new(
            ClusterUpgradeConfig {
                node_id: "evo".into(),
                expected_members: members.clone(),
                quorum_size: 2,
                lock_ttl_secs: 60,
                poll_interval: Duration::from_secs(5),
                leader_step_down_settle: Duration::from_millis(10),
            },
            Arc::new(NodeBackendView {
                inner: Arc::clone(&shared_backend),
                node_id: "evo".into(),
                writer_id: Arc::clone(&writer_id),
                alive_peers: Arc::clone(&alive_peers),
                step_down_calls: Arc::clone(&step_down_calls),
            }),
            Arc::new(TempExeOps {
                target: "linux-amd64".into(),
                exe_path: evo_exe.clone(),
                version: StdMutex::new("0.6.21".into()),
                reloads: Arc::new(AtomicUsize::new(0)),
            }),
        );
        assert_eq!(evo_post.tick_once().await, UpgradeTurnDecision::AlreadyUpToDate);

        // Round 2: dgx (leader) still waits for van; van now upgrades!
        assert!(matches!(
            dgx.tick_once().await,
            UpgradeTurnDecision::WaitingForPeersBeforeLeader { .. }
        ));
        assert!(matches!(
            van.tick_once().await,
            UpgradeTurnDecision::Proceed { is_leader: false, .. }
        ));
        assert_eq!(van_reloads.load(Ordering::SeqCst), 1);
        assert_eq!(std::fs::read(&van_exe).unwrap(), new_bin);
        assert_eq!(
            std::fs::read(crate::sync::rollback_path_for(&van_exe)).unwrap(),
            old_bin
        );
        assert!(!van_exe.with_extension("old").exists());
        assert!(!van_exe.with_extension("new").exists());

        // Simulate van restarted cleanly on new binary.
        let van_post = ClusterUpgradeCoordinator::new(
            ClusterUpgradeConfig {
                node_id: "van".into(),
                expected_members: members.clone(),
                quorum_size: 2,
                lock_ttl_secs: 60,
                poll_interval: Duration::from_secs(5),
                leader_step_down_settle: Duration::from_millis(10),
            },
            Arc::new(NodeBackendView {
                inner: Arc::clone(&shared_backend),
                node_id: "van".into(),
                writer_id: Arc::clone(&writer_id),
                alive_peers: Arc::clone(&alive_peers),
                step_down_calls: Arc::clone(&step_down_calls),
            }),
            Arc::new(TempExeOps {
                target: "linux-amd64".into(),
                exe_path: van_exe.clone(),
                version: StdMutex::new("0.6.21".into()),
                reloads: Arc::new(AtomicUsize::new(0)),
            }),
        );
        assert_eq!(van_post.tick_once().await, UpgradeTurnDecision::AlreadyUpToDate);

        // Round 3: all followers report new_sha + complete -> dgx (leader) upgrades LAST and calls step_down()!
        assert_eq!(step_down_calls.load(Ordering::SeqCst), 0);
        assert!(matches!(
            dgx.tick_once().await,
            UpgradeTurnDecision::Proceed { is_leader: true, .. }
        ));
        assert_eq!(dgx_reloads.load(Ordering::SeqCst), 1);
        assert_eq!(step_down_calls.load(Ordering::SeqCst), 1);
        assert_eq!(writer_id.lock().unwrap().as_str(), "evo");
        assert_eq!(std::fs::read(&dgx_exe).unwrap(), new_bin);
        assert_eq!(
            std::fs::read(crate::sync::rollback_path_for(&dgx_exe)).unwrap(),
            old_bin
        );
        assert!(!dgx_exe.with_extension("old").exists());
        assert!(!dgx_exe.with_extension("new").exists());

        let _ = srv.join();
        shared_backend.stop().await;
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn sha256_mismatch_and_bad_binary_fail_closed_and_release_lock() {
        let dir = tempfile::tempdir().unwrap();
        let dsn = format!("quasar://{}?node-id=evo&sync=false", dir.path().join("db").display());
        let qcfg = parse_quasar_dsn(&dsn).unwrap();
        let backend: Arc<dyn StorageBackend> = Arc::new(QuasarBackend::open(qcfg).await.unwrap());
        backend.start().await.unwrap();

        let bad_script = b"#!/bin/sh\nexit 1\n".to_vec();
        let bad_sha = sha256_hex(&bad_script);
        let (url, srv) = spawn_artifact_server(bad_script, 2);

        let exe = dir.path().join("hanzod-evo");
        std::fs::write(&exe, b"original-good-binary").unwrap();
        let reloads = Arc::new(AtomicUsize::new(0));
        let ops = Arc::new(TempExeOps {
            target: "linux-amd64".into(),
            exe_path: exe.clone(),
            version: StdMutex::new("0.6.20".into()),
            reloads: Arc::clone(&reloads),
        });
        let cfg = ClusterUpgradeConfig {
            node_id: "evo".into(),
            expected_members: vec!["evo".into()],
            quorum_size: 1,
            lock_ttl_secs: 60,
            poll_interval: Duration::from_secs(5),
            leader_step_down_settle: Duration::ZERO,
        };
        let coord = ClusterUpgradeCoordinator::new(cfg, Arc::clone(&backend), ops);

        // 1. SHA-256 mismatch fails closed, releases lock, leaves binary untouched.
        let mut arts1 = BTreeMap::new();
        arts1.insert(
            "linux-amd64".into(),
            UpgradeArtifact {
                url: url.clone(),
                sha256: "f".repeat(64),
            },
        );
        let plan1 = ClusterUpgradePlan {
            id: "upg-bad-sha".into(),
            version: "0.6.21".into(),
            artifacts: arts1,
            ordered: None,
            created_at_ms: now_timestamp_ms(),
            created_by: "admin".into(),
            paused: false,
            cancelled: false,
        };
        ClusterUpgradeCoordinator::write_plan(&backend, &plan1)
            .await
            .unwrap();
        let _ = coord.tick_once().await;
        assert_eq!(reloads.load(Ordering::SeqCst), 0);
        assert_eq!(std::fs::read(&exe).unwrap(), b"original-good-binary");
        assert!(ClusterUpgradeCoordinator::read_lock(&backend)
            .await
            .unwrap()
            .is_none());
        let nodes = ClusterUpgradeCoordinator::list_nodes(&backend).await.unwrap();
        assert_eq!(nodes["evo"].phase, "error");
        assert!(nodes["evo"]
            .last_error
            .as_deref()
            .unwrap_or("")
            .contains("sha256 mismatch"));

        // 2. Valid SHA-256 but failing `--version` sanity check ALSO fails closed and releases lock!
        let mut arts2 = BTreeMap::new();
        arts2.insert(
            "linux-amd64".into(),
            UpgradeArtifact {
                url,
                sha256: bad_sha,
            },
        );
        let plan2 = ClusterUpgradePlan {
            id: "upg-bad-bin".into(),
            version: "0.6.22".into(),
            artifacts: arts2,
            ordered: None,
            created_at_ms: now_timestamp_ms(),
            created_by: "admin".into(),
            paused: false,
            cancelled: false,
        };
        ClusterUpgradeCoordinator::write_plan(&backend, &plan2)
            .await
            .unwrap();
        let _ = coord.tick_once().await;
        assert_eq!(reloads.load(Ordering::SeqCst), 0);
        assert_eq!(std::fs::read(&exe).unwrap(), b"original-good-binary");
        assert!(ClusterUpgradeCoordinator::read_lock(&backend)
            .await
            .unwrap()
            .is_none());
        let nodes2 = ClusterUpgradeCoordinator::list_nodes(&backend).await.unwrap();
        assert_eq!(nodes2["evo"].phase, "error");
        assert!(nodes2["evo"]
            .last_error
            .as_deref()
            .unwrap_or("")
            .contains("sanity check failed"));

        let _ = srv.join();
        backend.stop().await;
    }

    #[tokio::test]
    async fn http_upgrade_endpoints_get_post_delete_and_admin_guard() {
        let dir = tempfile::tempdir().unwrap();
        let ledger = Arc::new(Ledger::open(dir.path().join("ledger")));
        let mut env = std::collections::HashMap::new();
        let grpc_port = crate::proc::free_port().unwrap();
        env.insert("HANZO_HA_NODE_ID".into(), "dgx".into());
        env.insert(
            "HANZO_HA_LISTEN_ADDRESS".into(),
            format!("127.0.0.1:{grpc_port}"),
        );
        env.insert("HANZO_HA_METRICS_BIND_ADDRESS".into(), "0".into());
        env.insert(
            "HANZO_HA_DATA_DIR".into(),
            dir.path().join("ha-data").display().to_string(),
        );
        let cfg = crate::ha::HaConfig::from_sources(&serde_json::Value::Null, &env);
        let ha = Ha::with_config(ledger, cfg);
        assert!(ha.ensure_running().await.unwrap());

        let mk_req = |method: &str, target: &str, body: Vec<u8>| Request {
            method: method.into(),
            target: target.into(),
            headers: Vec::new(),
            body,
        };

        // GET /v1/ha/upgrade before any plan
        let get_req = mk_req("GET", "/v1/ha/upgrade", Vec::new());
        let reply = ha.frame_for("test", Standing::Socket, get_req).await.unwrap();
        let resp = match reply {
            crate::table::Reply::Whole(r) => r,
            _ => panic!("expected whole reply"),
        };
        assert_eq!(resp.status, 200);
        let body: serde_json::Value = serde_json::from_slice(&resp.body).unwrap();
        assert_eq!(body["ok"], true);
        assert!(body["plan"].is_null());

        // Unauthenticated POST /v1/ha/upgrade must be rejected with 401.
        let unauth_post = mk_req("POST", "/v1/ha/upgrade", b"{}".to_vec());
        let unauth_reply = ha
            .frame_for("anon", Standing::Open, unauth_post)
            .await
            .unwrap();
        let unauth_resp = match unauth_reply {
            crate::table::Reply::Whole(r) => r,
            _ => panic!("expected whole reply"),
        };
        assert_eq!(unauth_resp.status, 401);

        // Authorized POST /v1/ha/upgrade (paused=true so background coordinator doesn't reload test runner)
        let post_req = mk_req(
            "POST",
            "/v1/ha/upgrade",
            serde_json::to_vec(&serde_json::json!({
                "id": "upg-test-1",
                "version": "0.6.21",
                "paused": true,
                "artifacts": {
                    "linux-amd64": {
                        "url": "https://hanzo.sh/hanzod-linux-amd64",
                        "sha256": "a".repeat(64)
                    }
                }
            }))
            .unwrap(),
        );
        let post_reply = ha
            .frame_for("admin", Standing::Socket, post_req)
            .await
            .unwrap();
        let post_resp = match post_reply {
            crate::table::Reply::Whole(r) => r,
            _ => panic!("expected whole reply"),
        };
        assert_eq!(post_resp.status, 200, "{}", String::from_utf8_lossy(&post_resp.body));
        let post_body: serde_json::Value = serde_json::from_slice(&post_resp.body).unwrap();
        assert_eq!(post_body["plan"]["id"], "upg-test-1");
        assert_eq!(post_body["plan"]["paused"], true);

        // DELETE /v1/ha/upgrade cancels the plan
        let del_req = mk_req("DELETE", "/v1/ha/upgrade", Vec::new());
        let del_reply = ha
            .frame_for("admin", Standing::Socket, del_req)
            .await
            .unwrap();
        let del_resp = match del_reply {
            crate::table::Reply::Whole(r) => r,
            _ => panic!("expected whole reply"),
        };
        assert_eq!(del_resp.status, 200);
        let del_body: serde_json::Value = serde_json::from_slice(&del_resp.body).unwrap();
        assert_eq!(del_body["cancelled"], true);
        assert_eq!(del_body["plan"]["cancelled"], true);

        ha.stop_embedded().await;
    }

    #[tokio::test]
    async fn cas_lock_exclusivity_and_ttl_expiration_on_quasar_backend() {
        let dir = tempfile::tempdir().unwrap();
        let dsn = format!(
            "quasar://{}?node-id=lock-test&sync=false",
            dir.path().join("db").display()
        );
        let qcfg = parse_quasar_dsn(&dsn).unwrap();
        let backend: Arc<dyn StorageBackend> = Arc::new(QuasarBackend::open(qcfg).await.unwrap());
        backend.start().await.unwrap();

        let lock_a = serde_json::to_vec(&UpgradeLock {
            node_id: "evo".into(),
            plan_id: "upg-lock-1".into(),
            acquired_at_ms: now_timestamp_ms(),
            lease_id: 1,
        })
        .unwrap();
        let lock_b = serde_json::to_vec(&UpgradeLock {
            node_id: "van".into(),
            plan_id: "upg-lock-1".into(),
            acquired_at_ms: now_timestamp_ms(),
            lease_id: 2,
        })
        .unwrap();

        // CAS create_revision==0 allows strictly ONE holder; second fails with KeyExists.
        let rev_a = backend.create(UPGRADE_LOCK_KEY, lock_a, 1).await.unwrap();
        assert!(rev_a > 0);
        assert_eq!(
            backend.create(UPGRADE_LOCK_KEY, lock_b.clone(), 1).await,
            Err(BackendError::KeyExists)
        );

        // Wait for 1s TTL lease expiration (simulating crashed lock holder).
        let mut expired = false;
        for _ in 0..40 {
            tokio::time::sleep(Duration::from_millis(100)).await;
            if ClusterUpgradeCoordinator::read_lock(&backend)
                .await
                .unwrap()
                .is_none()
            {
                expired = true;
                break;
            }
        }
        assert!(expired, "rolling upgrade lock TTL must expire if holder crashes");

        // After expiration, another node can cleanly acquire the lock.
        let rev_b = backend.create(UPGRADE_LOCK_KEY, lock_b, 30).await.unwrap();
        assert!(rev_b > rev_a);
        let (_, _, deleted) = backend.delete(UPGRADE_LOCK_KEY, rev_b).await.unwrap();
        assert!(deleted);

        backend.stop().await;
    }
}
