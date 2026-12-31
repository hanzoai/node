// Explicitly ordered upgrades use a separate artifact envelope. Old daemons
// see an empty target map, so they cannot apply the legacy alphabetical order.
use super::{BTreeMap, BTreeSet, BackendStatus, NodeUpgradeStatus, UpgradeArtifact};
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct UpgradeVoter {
    pub node_id: String,
    pub target: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct OrderedUpgrade {
    pub voters: Vec<UpgradeVoter>,
    // Advancing past a canary requires a fresh administrative plan revision.
    pub through: String,
    pub artifacts: BTreeMap<String, UpgradeArtifact>,
}

impl OrderedUpgrade {
    pub(super) fn validate(&self) -> Result<(), String> {
        let mut ids = BTreeSet::new();
        let mut targets = BTreeSet::new();
        for voter in &self.voters {
            let id = &voter.node_id;
            if id.is_empty()
                || id.len() > 128
                || !id
                    .bytes()
                    .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'.' | b'_' | b'-'))
                || !ids.insert(id.as_str())
                || !self.artifacts.contains_key(&voter.target)
            {
                return Err(
                    "ordered upgrade requires unique voter IDs and exact target coverage".into(),
                );
            }
            targets.insert(voter.target.as_str());
        }
        if !ids.contains(self.through.as_str()) || targets.len() != self.artifacts.len() {
            return Err(
                "ordered upgrade requires an explicit stop voter and no extra targets".into(),
            );
        }
        for (target, art) in &self.artifacts {
            if target != &target.to_ascii_lowercase()
                || !super::is_valid_target_key(target)
                || art != &art.normalized()
                || !art.url.starts_with("https://")
            {
                return Err(
                    "ordered upgrade requires canonical targets, digests and HTTPS artifacts"
                        .into(),
                );
            }
            art.validate(target)?;
        }
        Ok(())
    }

    pub(super) fn ids(&self) -> Vec<String> {
        self.voters.iter().map(|v| v.node_id.clone()).collect()
    }

    pub(super) fn matches(
        &self,
        members: &[String],
        status: &BackendStatus,
        id: &str,
        target: &str,
    ) -> bool {
        let mut expected = self.ids();
        expected.sort();
        expected == members
            && !status.members.is_empty()
            && status.term > 0
            && self
                .voters
                .last()
                .is_some_and(|v| v.node_id == status.writer_id)
            && self
                .voters
                .iter()
                .any(|v| v.node_id == id && v.target == target)
    }

    pub(super) fn admitted(&self, id: &str) -> bool {
        for voter in &self.voters {
            if voter.node_id == id {
                return true;
            }
            if voter.node_id == self.through {
                break;
            }
        }
        false
    }

    pub(super) fn confirms(
        &self,
        id: &str,
        st: &NodeUpgradeStatus,
        status: &BackendStatus,
        now: u64,
    ) -> bool {
        // Term and revision together distinguish a fresh acknowledgement
        // from a legacy "waiting" report or a late write about an older plan.
        st.plan_revision.is_some_and(|r| r > 0)
            && st.term == Some(status.term)
            && st.is_leader == (id == status.writer_id)
            && st.updated_at_ms <= now.saturating_add(2_000)
            && now.saturating_sub(st.updated_at_ms) < 3 * super::STATUS_HEARTBEAT_INTERVAL_MS
            && self
                .voters
                .iter()
                .any(|v| v.node_id == id && st.target.as_ref() == Some(&v.target))
    }
}

impl super::ClusterUpgradeCoordinator {
    // Read quorum state again after the download and before any binary change.
    // A slow or timed-out read has no authority to proceed.
    pub(super) async fn confirm_ordered(
        &self,
        plan: &super::ClusterUpgradePlan,
        revision: i64,
        lock: &super::UpgradeLock,
        lock_rev: i64,
        term: u64,
        local_sha: &str,
    ) -> bool {
        let Some(order) = &plan.ordered else {
            return false;
        };
        if self.ops.current_binary_sha256() != local_sha || !super::is_valid_sha256(local_sha) {
            return false;
        }

        let Ok(mut nodes) = Self::nodes_since(&self.backend, revision).await else {
            return false;
        };
        nodes.retain(|_, st| st.plan_revision == Some(revision));
        let Some(local) = nodes.get(&lock.node_id) else {
            return false;
        };
        if local.phase != "downloading"
            || local.term != Some(term)
            || local.plan_id.as_ref() != Some(&plan.id)
            || local.binary_sha256 != local_sha
            || local.last_error.is_some()
        {
            return false;
        }

        // Each protected writer has to be live on a different, enrolled node.
        // This controller has no authority to move or extend a writer lease.
        use crate::ha::lease_coordinator::{
            CANONICAL_KV_MASTER_KEY, CANONICAL_PG_WRITER_KEY, HaWriterLease,
        };
        let mut leases = Vec::new();
        for key in [
            CANONICAL_PG_WRITER_KEY,
            CANONICAL_KV_MASTER_KEY,
            "/hanzo/ha/git/writer",
        ] {
            let Ok((_, Some(entry))) = self.backend.get(key, 0, false).await else {
                return false;
            };
            let Ok(lease) = serde_json::from_slice::<HaWriterLease>(&entry.value) else {
                return false;
            };
            if lease.key != key
                || lease.node == lock.node_id
                || lease.epoch == 0
                || !order.voters.iter().any(|v| v.node_id == lease.node)
            {
                return false;
            }
            leases.push(lease);
        }

        let Ok(Some((current_rev, current))) = Self::read_plan(&self.backend).await else {
            return false;
        };
        let Ok(Some((current_lock_rev, current_lock))) = Self::read_lock(&self.backend).await
        else {
            return false;
        };
        if current_rev != revision
            || current != *plan
            || current_lock_rev != lock_rev
            || current_lock != *lock
        {
            return false;
        }

        let now = std::time::SystemTime::now();
        if leases
            .iter()
            .any(|l| l.is_expired(now + std::time::Duration::from_secs(10)))
        {
            return false;
        }
        let state = self.backend.status();
        state.term == term
            && state.node_id == lock.node_id
            && state.last_sync_error.is_empty()
            && matches!(
                super::evaluate_upgrade_turn(
                    plan,
                    &state.node_id,
                    &self.ops.target(),
                    local_sha,
                    &state,
                    &self.cfg.expected_members,
                    self.cfg.quorum_size,
                    &nodes,
                    Some(lock)
                ),
                super::UpgradeTurnDecision::Proceed { .. }
            )
    }
}
