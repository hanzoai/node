// Copyright (C) 2026, Hanzo AI, Inc. All rights reserved.
// SPDX-License-Identifier: BSD-3-Clause-Eco

//! A static cohort or an isolated genesis journal. A normal MVCC CAS
//! proves neither joint agreement nor that a joining voter has caught up.

use super::*;

pub(super) fn ordinary_key(key: &str) -> Result<(), BackendError> {
    if key == HA_CLUSTER_MEMBERS_KEY {
        return Err(BackendError::Unsupported(
            "membership is reserved to the HA controller".into(),
        ));
    }
    Ok(())
}

fn live_change(old: &Membership, next: &[PeerInfo]) -> BackendError {
    let union = old
        .peers
        .iter()
        .chain(next)
        .map(|p| &p.id)
        .collect::<HashSet<_>>();
    let why = if old.quorum + majority_quorum(next.len()) <= union.len() {
        "old and new quorums can be disjoint"
    } else if old.peers.len().abs_diff(next.len()) != 1
        || union.len() != old.peers.len().max(next.len())
        || old
            .peers
            .iter()
            .any(|p| next.iter().any(|q| q.id == p.id && q.addr != p.addr))
    {
        "requires a single voter change without replacing existing addresses"
    } else {
        "overlap alone cannot prove a caught-up learner and durable dual-quorum commit"
    };
    BackendError::Unsupported(format!("live membership change held: {why}"))
}

impl QuasarBackend {
    // The seal is set before starting the durable write. A caller that
    // loses the reply or cancels cannot resume standalone service.
    pub(super) async fn standalone_writer(
        &self,
    ) -> Result<tokio::sync::MutexGuard<'_, ()>, BackendError> {
        let guard = self.write_mu.lock().await;
        if self.membership_hold.load(Ordering::Acquire) || self.closed.load(Ordering::Acquire) {
            return Err(BackendError::NoLeader);
        }
        Ok(guard)
    }

    pub(super) async fn seed_members(
        &self,
        peers: Vec<PeerInfo>,
    ) -> Result<(Vec<String>, usize), BackendError> {
        if self.cfg.is_clustered() {
            let old = self.membership.read().unwrap();
            if old.peers != peers {
                return Err(live_change(&old, &peers));
            }
            drop(old);
            if !self.cluster_role().0 {
                return Err(BackendError::NoLeader);
            }
            return Ok((self.member_ids(), self.quorum()));
        }

        let _guard = self.standalone_writer().await?;
        if self.halted()
            || !self.cfg.sync_writes
            || self.store.current_revision() != 0
            || self.cfg.quorum != 1
            || self.bft.is_some()
            || self.cfg.peers.iter().any(|p| p.id != self.cfg.node_id)
            || peers.len() < 3
            || !peers.iter().any(|p| p.id == self.cfg.node_id)
            || peers.iter().map(|p| &p.addr).collect::<HashSet<_>>().len() != peers.len()
        {
            return Err(BackendError::Unsupported(
                "only a pristine durable isolated seed naming itself and distinct voters is supported".into(),
            ));
        }
        let payload = serde_json::to_vec(&peers)
            .map_err(|e| BackendError::Internal(format!("encode members: {e}")))?;
        let (rec, _, _) = self
            .store
            .prepare_create(
                self.store.meta().0.max(1),
                HA_CLUSTER_MEMBERS_KEY,
                payload,
                0,
            )
            .map_err(|(_, e)| e)?;
        let rev = rec.revision;
        self.membership_hold.store(true, Ordering::Release);
        self.store
            .commit_records_async(vec![rec])
            .await
            .map_err(|e| {
                BackendError::OutcomeUnknown(format!(
                    "seed sealed pending journal verification: {e}"
                ))
            })?;
        Ok(self.apply_membership_local(peers, rev))
    }

    // Never replace a running voter set, rotate a peer address, or lower an
    // explicit quorum from an ordinary replicated value. Historical journals
    // must be opened with their actual, pinned peer configuration.
    pub(super) fn verify_membership(&self) -> Result<(), BackendError> {
        let (_, stored) = self.store.get(HA_CLUSTER_MEMBERS_KEY, 0, false)?;
        let previous = self.membership_rev.load(Ordering::Acquire);
        let Some(kv) = stored else {
            if previous != 0 {
                return Err(BackendError::Unsupported(
                    "membership record missing".into(),
                ));
            }
            return Ok(());
        };
        if previous == kv.mod_revision && previous > 0 {
            return Ok(());
        }
        let mut peers: Vec<PeerInfo> = serde_json::from_slice(&kv.value)
            .map_err(|_| BackendError::Unsupported("invalid membership record".into()))?;
        peers.sort_by(|a, b| a.id.cmp(&b.id));
        if kv.mod_revision <= previous
            || peers.len() < 3
            || peers != self.membership.read().unwrap().peers
            || !self.peer_tls_enabled()
            || self.cfg.listen_addr.is_empty()
            || !self.is_member(&self.cfg.node_id)
            || self.quorum() < majority_quorum(peers.len())
            || peers.windows(2).any(|w| w[0].id == w[1].id)
            || peers.iter().any(|p| p.id.is_empty() || p.addr.is_empty())
            || peers.iter().map(|p| &p.addr).collect::<HashSet<_>>().len() != peers.len()
        {
            return Err(BackendError::Unsupported(
                "journal membership requires matching Pure-PQ voter configuration; live reconfiguration disabled".into(),
            ));
        }
        self.membership_rev
            .store(kv.mod_revision, Ordering::Release);
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ha::quasar_zap::tests::generate_ephemeral_pure_pq_pki;

    fn cohort(n: usize) -> Vec<PeerInfo> {
        (0..n)
            .map(|i| PeerInfo {
                id: format!("n{i}"),
                addr: format!("127.0.0.1:{}", 43210 + i),
            })
            .collect()
    }

    fn request(n: usize) -> Vec<(String, String)> {
        cohort(n).into_iter().map(|p| (p.id, p.addr)).collect()
    }

    fn config(dir: &std::path::Path, n: usize) -> QuasarConfig {
        let mut c =
            parse_quasar_dsn(&format!("quasar://{}?node-id=n0&sync=true", dir.display())).unwrap();
        c.peers = cohort(n);
        c.quorum = majority_quorum(n);
        c
    }

    #[tokio::test]
    async fn only_a_pristine_seed_can_change_membership_and_it_stops_serving_until_secure_reopen() {
        let dir = tempfile::tempdir().unwrap();
        let initial = config(dir.path(), 1);
        {
            let b = QuasarBackend::open_with_overrides(initial.clone(), Default::default())
                .await
                .unwrap();
            let mut duplicate = request(3);
            duplicate[2].1 = duplicate[1].1.clone();
            assert!(b.reconfigure_members(duplicate).await.is_err());
            let mut removed = request(3);
            removed[0].0 = "n4".into();
            assert!(b.reconfigure_members(removed).await.is_err());
            assert_eq!(b.store.current_revision(), 0);
            // A standalone mutation already queued behind the seed cannot write
            // after it transitions away from single-member operation.
            let guard = b.write_mu.lock().await;
            let seed = b.reconfigure_members(request(3));
            let write = b.create("/late", vec![1], 0);
            tokio::pin!(seed, write);
            assert!(futures_util::poll!(&mut seed).is_pending());
            assert!(futures_util::poll!(&mut write).is_pending());
            drop(guard);
            assert_eq!(seed.await.unwrap().1, 2);
            assert!(matches!(write.await, Err(BackendError::NoLeader)));
            assert!(!b.has_quorum());
            assert_eq!(b.status().members, ["n0", "n1", "n2"]);
            assert!(b.current_revision().await.is_err());
            assert!(b.update("/x", vec![1], 1, 0).await.is_err());
            assert!(b.delete("/x", 1).await.is_err());
            assert!(b.commit_batch(vec![]).await.is_err());
            assert!(b.compact(1).await.is_err());
            assert!(b.reconfigure_members(request(5)).await.is_err());
            assert_eq!(b.store.current_revision(), 1);
            StorageBackend::stop(&b).await;
        }
        // Corroborate the refusal on restart, without using a production
        // listener, PKI or actual advertised peer address.
        assert!(matches!(
            QuasarBackend::open_with_overrides(initial, Default::default()).await,
            Err(BackendError::Unsupported(_))
        ));
        let mut clustered = config(dir.path(), 3);
        clustered.listen_addr = "127.0.0.1:0".into();
        assert!(matches!(
            QuasarBackend::open_with_overrides(clustered.clone(), Default::default()).await,
            Err(BackendError::Unsupported(_))
        ));
        let pki = generate_ephemeral_pure_pq_pki("membership-seed");
        clustered.peer_tls = Some(QuasarPeerTlsConfig {
            tls: QuasarZapTlsConfig {
                enabled: true,
                require_client_cert: true,
                ca_pem: Some(pki.ca_cert_pem),
                cert_pem: Some(pki.server_cert_pem),
                key_pem: Some(pki.server_key_pem),
                ..Default::default()
            },
            server_name: Some("localhost".into()),
        });
        let mut mismatch = clustered.clone();
        mismatch.peers[2].addr = "127.0.0.1:1".into();
        assert!(matches!(
            QuasarBackend::open_with_overrides(mismatch, Default::default()).await,
            Err(BackendError::Unsupported(_))
        ));
        clustered.quorum = 3;
        let local = QuasarBackend::open_with_overrides(clustered, Default::default())
            .await
            .unwrap();
        for task in std::mem::take(&mut *local.bg_tasks.lock().unwrap()) {
            task.abort();
        }
        assert_eq!(local.membership_rev.load(Ordering::Acquire), 1);
        assert_eq!(local.quorum(), 3);
        assert!(!local.has_quorum());
        StorageBackend::stop(&local).await;
    }

    #[tokio::test]
    async fn neither_direct_nor_adjacent_voter_changes_can_be_an_ordinary_write() {
        let dir = tempfile::tempdir().unwrap();
        let b = QuasarBackend::open_with_overrides(config(dir.path(), 1), Default::default())
            .await
            .unwrap();
        let key = HA_CLUSTER_MEMBERS_KEY;
        assert!(b.create(key, vec![], 0).await.is_err());
        assert!(b.update(key, vec![], 1, 0).await.is_err());
        assert!(b.delete(key, 1).await.is_err());
        for op in [
            BatchOp::Create {
                key: key.into(),
                value: vec![],
                lease: 0,
            },
            BatchOp::PutOrUpdate {
                key: key.into(),
                value: vec![],
                lease: 0,
                expected_rev: None,
            },
            BatchOp::Delete {
                key: key.into(),
                expected_rev: None,
            },
        ] {
            assert!(b
                .commit_batch(vec![
                    BatchOp::Create {
                        key: "/ordinary".into(),
                        value: vec![1],
                        lease: 0
                    },
                    op
                ])
                .await
                .is_err());
            assert_eq!(b.store.current_revision(), 0);
        }
        assert_eq!(b.create("/ordinary", vec![1], 0).await.unwrap(), 1);
        assert!(b.reconfigure_members(request(3)).await.is_err());
        assert_eq!(b.store.current_revision(), 1);
        StorageBackend::stop(&b).await;

        let dir = tempfile::tempdir().unwrap();
        let live = QuasarBackend::open_with_overrides(config(dir.path(), 3), Default::default())
            .await
            .unwrap();
        for task in std::mem::take(&mut *live.bg_tasks.lock().unwrap()) {
            task.abort();
        }
        for (size, reason) in [(5, "disjoint"), (4, "dual-quorum"), (2, "dual-quorum")] {
            let error = live.reconfigure_members(request(size)).await.unwrap_err();
            assert!(
                matches!(error, BackendError::Unsupported(ref s) if s.contains(reason)),
                "{error}"
            );
        }
        assert_eq!(live.store.current_revision(), 0);
        assert_eq!(live.quorum(), 2);
        assert_eq!(live.members(), ["n0", "n1", "n2"]);
        StorageBackend::stop(&live).await;
    }
}
