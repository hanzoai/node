// Copyright (C) 2026, Hanzo AI, Inc. All rights reserved.
// SPDX-License-Identifier: BSD-3-Clause-Eco

use super::*;

// A large sync must not occupy a heartbeat worker while rebuilding records.
async fn decode<T: Send + 'static>(
    payload: Vec<u8>,
    parse: fn(&[u8]) -> io::Result<T>,
) -> io::Result<T> {
    if payload.len() <= 64 * 1024 {
        return parse(&payload);
    }
    tokio::task::spawn_blocking(move || parse(&payload))
        .await
        .map_err(io::Error::other)?
}

#[tokio::test]
async fn large_decodes_leave_the_heartbeat_worker() {
    fn worker(_: &[u8]) -> io::Result<std::thread::ThreadId> {
        Ok(std::thread::current().id())
    }

    let here = std::thread::current().id();
    assert_eq!(decode(vec![0; 29], worker).await.unwrap(), here);
    assert_ne!(decode(vec![0; 131_073], worker).await.unwrap(), here);
    assert!(decode(vec![], decode_snapshot_payload).await.is_err());
}

impl QuasarBackend {
    /// Send only the committed prefix. Only the waiting writer can retry the
    /// pending append, using the bytes returned here after confirmation.
    pub(super) async fn repair_prefix(
        &self,
        addr: &str,
        revision: i64,
        req: AppendReq,
    ) -> Result<Vec<u8>, PeerReply> {
        let stopped = self.stop_notify.notified();
        if self.closed.load(Ordering::Acquire) {
            return Err(PeerReply::Refused);
        }
        let repair = self
            .prepare_peer_repair(revision, req)
            .await
            .ok_or(PeerReply::Refused)?;
        if let Some(snapshot) = repair.snapshot {
            let reply = tokio::select! {
                biased;
                _ = stopped => return Err(PeerReply::Refused),
                reply = self.transport.call(addr, MSG_SNAPSHOT, snapshot, SNAPSHOT_TRANSFER_TIMEOUT) => reply,
            };
            let frame = match reply {
                Ok(frame) if frame.msg_type == MSG_APPEND_RESP => frame,
                _ => return Err(PeerReply::Refused),
            };
            let ack = decode_append_resp(&frame.payload).map_err(|_| PeerReply::Refused)?;
            if ack.stale_term {
                // Record the higher term even if the writer stopped waiting.
                let mut state = self.state.write().unwrap();
                if self.learn_locked(&mut state, ack.term) {
                    state.writer_synced_term = 0;
                }
                return Err(PeerReply::Stale(ack.term));
            }
            if !ack.ok {
                return Err(PeerReply::Refused);
            }
        }
        Ok(repair.append)
    }

    pub(super) async fn sync_rpc(
        &self,
        peer_addr: &str,
        from_rev: i64,
        force_snapshot: bool,
        timeout: Duration,
    ) -> Result<SyncResp, BackendError> {
        let resp_frame = self
            .transport
            .call(
                peer_addr,
                MSG_SYNC_REQ,
                encode_sync_req(&SyncReq {
                    from_rev,
                    force_snapshot,
                }),
                timeout,
            )
            .await
            .map_err(|e| {
                if e.kind() == io::ErrorKind::TimedOut {
                    BackendError::NoLeader
                } else {
                    BackendError::Internal(format!("quasar sync rpc: {e}"))
                }
            })?;
        if resp_frame.msg_type != MSG_SYNC_RESP {
            return Err(BackendError::Internal(
                "quasar: unexpected sync response frame type".into(),
            ));
        }
        decode(resp_frame.payload, decode_sync_resp)
            .await
            .map_err(|e| BackendError::Internal(format!("quasar decode sync resp: {e}")))
    }

    pub(super) async fn handle_sync(self: &Arc<Self>, payload: &[u8]) -> ZapFrame {
        let Ok(req) = decode_sync_req(payload) else {
            return refusal("quasar: invalid sync request");
        };
        let member = Arc::clone(self);
        let Ok(Ok(payload)) = tokio::task::spawn_blocking(move || {
            let mut resp = member.store.sync_payload(req.from_rev, req.force_snapshot)?;
            resp.term = resp.term.max(member.state.read().unwrap().term);
            Ok::<_, io::Error>(encode_sync_resp(&resp))
        })
        .await
        else {
            return refusal("quasar: synchronization data unavailable");
        };
        ZapFrame {
            msg_type: MSG_SYNC_RESP,
            flags: 0,
            req_id: 0,
            payload,
        }
    }

    pub(super) async fn handle_install_snapshot(&self, payload: Vec<u8>) -> ZapFrame {
        if self.bft.is_some() {
            return ZapFrame {
                msg_type: MSG_APPEND_RESP,
                flags: 0,
                req_id: 0,
                payload: encode_append_resp(&AppendResp {
                    err_msg: "quasar-bft: uncertified snapshot forbidden; QuorumCert required"
                        .into(),
                    ..Default::default()
                }),
            };
        }
        let snap = match decode(payload, decode_snapshot_payload).await {
            Ok(s) => s,
            Err(e) => {
                return ZapFrame {
                    msg_type: MSG_APPEND_RESP,
                    flags: 0,
                    req_id: 0,
                    payload: encode_append_resp(&AppendResp {
                        err_msg: e.to_string(),
                        ..Default::default()
                    }),
                };
            }
        };

        if !snapshot_within(&snap) {
            return refusal("quasar: snapshot carries a record from a later term than its own");
        }
        if !snapshot_fits(&snap) {
            return refusal("quasar: invalid snapshot key or log revision");
        }
        let local_term = match self.follow(snap.term, None).await {
            Ok(Grant::Granted(t)) => t,
            Ok(Grant::Stale(t)) => {
                return ZapFrame {
                    msg_type: MSG_APPEND_RESP,
                    flags: 0,
                    req_id: 0,
                    payload: encode_append_resp(&AppendResp {
                        stale_term: true,
                        term: t,
                        revision: self.store.current_revision(),
                        ..Default::default()
                    }),
                }
            }
            Err(e) => {
                return ZapFrame {
                    msg_type: MSG_APPEND_RESP,
                    flags: 0,
                    req_id: 0,
                    payload: encode_append_resp(&AppendResp {
                        term: self.state.read().unwrap().term,
                        revision: self.store.current_revision(),
                        err_msg: e.to_string(),
                        ..Default::default()
                    }),
                }
            }
        };

        let _sync_guard = self.sync_mu.lock().await;
        // A pushed snapshot may only move this replica forward. One that is
        // behind, or that forks at the same revision, comes from a writer that
        // lacks entries this replica holds; installing it would erase them.
        let (_, held_rev, held_term, _) = self.store.meta();
        if snap.current_revision < held_rev
            || (snap.current_revision == held_rev
                && held_rev > 0
                && snap.last_entry_term != held_term)
        {
            return ZapFrame {
                msg_type: MSG_APPEND_RESP,
                flags: 0,
                req_id: 0,
                payload: encode_append_resp(&AppendResp {
                    term: local_term,
                    revision: held_rev,
                    err_msg: "snapshot would erase committed entries".into(),
                    ..Default::default()
                }),
            };
        }
        match self.store.install_snapshot_async(snap).await {
            Ok(true) => {}
            // A commit landed between the check above and the install.
            Ok(false) => {
                return ZapFrame {
                    msg_type: MSG_APPEND_RESP,
                    flags: 0,
                    req_id: 0,
                    payload: encode_append_resp(&AppendResp {
                        term: local_term,
                        revision: self.store.current_revision(),
                        err_msg: "snapshot would erase committed entries".into(),
                        ..Default::default()
                    }),
                };
            }
            Err(e) => {
                return ZapFrame {
                    msg_type: MSG_APPEND_RESP,
                    flags: 0,
                    req_id: 0,
                    payload: encode_append_resp(&AppendResp {
                        err_msg: e.to_string(),
                        ..Default::default()
                    }),
                };
            }
        }

        ZapFrame {
            msg_type: MSG_APPEND_RESP,
            flags: 0,
            req_id: 0,
            payload: encode_append_resp(&AppendResp {
                ok: true,
                term: local_term,
                revision: self.store.current_revision(),
                ..Default::default()
            }),
        }
    }
}
