// Copyright (C) 2026, Hanzo AI, Inc. All rights reserved.
// SPDX-License-Identifier: BSD-3-Clause-Eco

//! Engine hooks for promotion and fencing.
//!
//! The quorum decides who the writer is and mints the fencing token: the lease
//! `epoch`, strictly above every epoch ever seen. The engine on each node
//! (Postgres, KV, ...) serves a loopback HTTP hook that this module calls:
//!
//! - `GET  /position`  -> `{role, position, timeline, fenced_epoch, ready, reseeded}`;
//!   `position` is a monotonic u64 (Postgres LSN, KV replication offset),
//!   `timeline` the engine's history (Postgres), and `reseeded` false while the
//!   engine holds writes a newer writer never saw.
//! - `POST /promote`   -> make the engine writable at `epoch`; 409 when `epoch`
//!   is below the engine's persisted fenced epoch.
//! - `POST /demote`    -> make the engine refuse writes at `epoch` and return
//!   only once it does.
//! - `POST /keepalive` -> `ttl_ms` more of writable life at `epoch`; an engine
//!   that has not heard one for that long fences itself, so a primary cut off
//!   from the quorum cannot outlive the lease it was granted.
//!
//! Every call is idempotent and carries `{service, epoch, holder, key}`. The
//! bearer token is read from a file on each call so it never sits in argv or
//! the environment.

use serde::{Deserialize, Serialize};
use std::path::PathBuf;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

const HOOK_TIMEOUT: Duration = Duration::from_secs(8);
const HOOK_TRANSITION_TIMEOUT: Duration = Duration::from_secs(90);

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Hook {
    /// Local hook endpoint: `zap+unix:///run/hanzo/{pg,kv}-ha-hook.sock` or
    /// legacy loopback `http://127.0.0.1:<port>`.
    pub base: String,
    pub token_file: PathBuf,
}

/// Hooks and members for the services that promote automatically.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Promotion {
    /// The quorum's member ids.
    pub members: Vec<String>,
    /// Hook per service name (`pg`, `kv`, ...).
    pub hooks: std::collections::BTreeMap<String, Hook>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Default)]
pub struct Position {
    pub role: String,
    pub position: u64,
    #[serde(default)]
    pub timeline: Option<u64>,
    #[serde(default)]
    pub fenced_epoch: u64,
    #[serde(default)]
    pub ready: bool,
    /// Absent from a hook that does not report it, which reads as unknown.
    #[serde(default)]
    pub reseeded: Option<bool>,
    /// Normalized CPU architecture of the engine host (`"arm64"` / `"amd64"`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub arch: Option<String>,
    /// Active replication mode (`physical` vs `logical`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub replication_mode: Option<super::hooks::ReplicationMode>,
    /// Aggregate logical replication lag in bytes when running in logical standby mode.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub logical_lag_bytes: Option<u64>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HookError {
    /// The engine holds a higher fenced epoch than the call carries.
    Stale,
    Failed(String),
}

impl std::fmt::Display for HookError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Stale => write!(f, "engine fenced at a higher epoch"),
            Self::Failed(m) => write!(f, "{m}"),
        }
    }
}

use super::hooks::Call;

/// A local hook is the only kind there is: a hook that names another host
/// would let a lease grant reach across the network. Accepts native
/// `zap+unix:///abs/path/to/hook.sock` and legacy loopback `http://127.0.0.1:<port>`.
pub fn loopback_base(url: &str) -> Result<String, String> {
    let raw = url.trim();
    if raw.starts_with("zap+unix://") {
        let rest = raw.strip_prefix("zap+unix://").unwrap();
        if !rest.starts_with('/') || rest.len() <= 1 || rest.ends_with('/') {
            return Err(format!("hook url {url:?} must name an absolute socket file path"));
        }
        if rest.chars().any(|c| c.is_whitespace() || c == '?' || c == '#') {
            return Err(format!("hook url {url:?} must not contain whitespace, query, or fragment"));
        }
        if std::path::Path::new(rest)
            .components()
            .any(|c| matches!(c, std::path::Component::ParentDir))
        {
            return Err(format!("hook url {url:?} must not contain '..'"));
        }
        return Ok(raw.to_string());
    }
    let u = raw.trim_end_matches('/');
    let rest = u
        .strip_prefix("http://")
        .ok_or_else(|| {
            format!("hook url {url:?} must be zap+unix:///path/to/hook.sock or http://127.0.0.1:<port>")
        })?;
    let host = rest.rsplit_once(':').map(|(h, _)| h).unwrap_or(rest);
    if host != "127.0.0.1" && host != "localhost" && host != "[::1]" {
        return Err(format!("hook url {url:?} must be loopback"));
    }
    if rest.contains('/') {
        return Err(format!("hook url {url:?} must carry no path"));
    }
    Ok(u.to_string())
}

impl Hook {
    #[cfg(unix)]
    async fn request_zap_unix(
        &self,
        sock_path: &str,
        method: &'static str,
        path: &'static str,
        call: Option<Call>,
        timeout: Duration,
    ) -> Result<Position, HookError> {
        use crate::ha::hooks::{encode_hook_zap_request, wire, HookOp, MAX_HOOK_ZAP_PAYLOAD};
        use crate::ha::zap::{
            read_frame_async_bounded, write_frame_async, ZapFrame, MSG_HOOK_REQ, MSG_HOOK_RESP,
        };
        use std::sync::atomic::{AtomicU32, Ordering};
        use tokio::io::AsyncWriteExt;

        static NEXT_REQ_ID: AtomicU32 = AtomicU32::new(1);

        let op = HookOp::from_method_path(method, path)
            .ok_or_else(|| HookError::Failed(format!("unsupported hook call {method} {path}")))?;
        // Credential loading shares the runtime blocking pool with storage.
        // Charge its queueing delay to the same deadline as the hook RPC.
        let fut = async move {
            let token = tokio::fs::read_to_string(&self.token_file)
                .await
                .map_err(|e| HookError::Failed(format!("hook token: {e}")))?;
            let body = match call {
                None if op == HookOp::Position => Vec::new(),
                Some(c) => wire::encode_call(op, &c).map_err(|e| HookError::Failed(e.to_string()))?,
                None => return Err(HookError::Failed("missing hook call".into())),
            };
            let payload = encode_hook_zap_request(op, &token, &body)
                .map_err(HookError::Failed)?;
            let req_id = NEXT_REQ_ID.fetch_add(1, Ordering::Relaxed);
            let mut stream = tokio::net::UnixStream::connect(sock_path)
                .await
                .map_err(|e| HookError::Failed(format!("hook {path}: zap+unix://{sock_path}: {e}")))?;
            write_frame_async(
                &mut stream,
                &ZapFrame {
                    msg_type: MSG_HOOK_REQ,
                    flags: wire::VERSION,
                    req_id,
                    payload,
                },
            )
            .await
            .map_err(|e| HookError::Failed(format!("hook {path}: write: {e}")))?;
            stream
                .flush()
                .await
                .map_err(|e| HookError::Failed(format!("hook {path}: flush: {e}")))?;
            let (resp, _) = read_frame_async_bounded(&mut stream, MAX_HOOK_ZAP_PAYLOAD)
                .await
                .map_err(|e| HookError::Failed(format!("hook {path}: read: {e}")))?
                .ok_or_else(|| HookError::Failed(format!("hook {path}: closed without response")))?;
            if resp.msg_type != MSG_HOOK_RESP || resp.req_id != req_id {
                return Err(HookError::Failed(format!("hook {path}: invalid ZAP response frame")));
            }
            match resp.flags {
                200 => wire::decode_position(&resp.payload)
                    .map_err(|e| HookError::Failed(format!("hook {path}: {e}"))),
                409 if resp.payload == [wire::VERSION as u8] => Err(HookError::Stale),
                c => Err(HookError::Failed(format!("hook {path} answered {c}"))),
            }
        };
        tokio::time::timeout(timeout, fut)
            .await
            .map_err(|_| HookError::Failed(format!("hook {path}: timed out")))?
    }

    async fn request(
        &self,
        method: &'static str,
        path: &'static str,
        body: Option<Call>,
        timeout: Duration,
    ) -> Result<Option<Position>, HookError> {
        if let Some(sock_path) = self.base.strip_prefix("zap+unix://") {
            #[cfg(unix)]
            {
                return self.request_zap_unix(sock_path, method, path, body, timeout).await.map(Some);
            }
            #[cfg(not(unix))]
            {
                let _ = (sock_path, method, path, body, timeout);
                return Err(HookError::Failed("zap+unix:// hooks require Unix".into()));
            }
        }
        // Only explicitly configured legacy loopback HTTP uses JSON.
        let body = body.as_ref().map(serde_json::to_string).transpose()
            .map_err(|e| HookError::Failed(e.to_string()))?;
        let url = format!("{}{}", self.base, path);
        let token_file = self.token_file.clone();
        tokio::task::spawn_blocking(move || {
            let token = std::fs::read_to_string(&token_file)
                .map_err(|e| HookError::Failed(format!("hook token: {e}")))?;
            let req = crate::zap_client::shared_http_agent()
                .request(method, &url)
                .timeout(timeout)
                .set("Authorization", &format!("Bearer {}", token.trim()))
                .set("Content-Type", "application/json");
            let res = match body {
                Some(b) => req.send_string(&b),
                None => req.call(),
            };
            match res {
                Ok(r) => {
                    let text = r.into_string().map_err(|e| HookError::Failed(e.to_string()))?;
                    if method == "GET" {
                        serde_json::from_str(&text).map(Some)
                            .map_err(|e| HookError::Failed(format!("hook {path}: {e}")))
                    } else {
                        Ok(None)
                    }
                }
                Err(ureq::Error::Status(409, _)) => Err(HookError::Stale),
                Err(ureq::Error::Status(c, _)) => Err(HookError::Failed(format!("hook {path} answered {c}"))),
                Err(e) => Err(HookError::Failed(format!("hook {path}: {e}"))),
            }
        })
        .await
        .map_err(|e| HookError::Failed(e.to_string()))?
    }

    pub async fn position(&self) -> Result<Position, HookError> {
        self.request("GET", "/position", None, HOOK_TIMEOUT).await?
            .ok_or_else(|| HookError::Failed("missing position".into()))
    }

    async fn call(
        &self,
        path: &'static str,
        service: &str,
        epoch: u64,
        holder: &str,
        key: &str,
        follow: Option<&str>,
        arch: Option<&str>,
        ttl_ms: Option<u64>,
        deadline_unix_ms: Option<u64>,
        timeout: Duration,
    ) -> Result<(), HookError> {
        let body = Call {
            service: service.into(),
            epoch,
            holder: holder.into(),
            key: key.into(),
            follow: follow.map(str::to_owned),
            ttl_ms,
            deadline_unix_ms,
            arch: arch.map(str::to_owned),
        };
        self.request("POST", path, Some(body), timeout).await.map(|_| ())
    }

    // Both hook transports carry the same JSON body. Older local hooks
    // ignore the deadline but still receive only the remaining TTL.
    pub(super) async fn notify_holder(
        &self,
        service: &str,
        lease: &super::lease_coordinator::HaWriterLease,
        key: &str,
        ttl: Duration,
        promote: bool,
    ) -> Result<(), HookError> {
        let now = SystemTime::now();
        let expires = lease.expiry().ok_or_else(|| HookError::Failed("invalid lease expiry".into()))?;
        let deadline = expires.min(now + ttl);
        let left = deadline.duration_since(now).unwrap_or_default();
        if left.as_millis() == 0 {
            return Err(HookError::Failed("lease expired before hook dispatch".into()));
        }
        let (path, timeout) = if promote {
            ("/promote", HOOK_TRANSITION_TIMEOUT)
        } else {
            ("/keepalive", HOOK_TIMEOUT)
        };
        let arch = (!lease.arch.is_empty()).then_some(lease.arch.as_str());
        self.call(
            path, service, lease.epoch, &lease.node, key, None, arch,
            Some(left.as_millis() as u64),
            Some(deadline.duration_since(UNIX_EPOCH).unwrap_or_default().as_millis() as u64),
            timeout.min(left),
        ).await
    }

    pub async fn promote(&self, service: &str, epoch: u64, holder: &str, key: &str) -> Result<(), HookError> {
        self.call("/promote", service, epoch, holder, key, None, None, None, None, HOOK_TRANSITION_TIMEOUT).await
    }

    pub async fn demote(
        &self,
        service: &str,
        epoch: u64,
        holder: &str,
        key: &str,
        follow: Option<&str>,
    ) -> Result<(), HookError> {
        self.demote_with_arch(service, epoch, holder, key, follow, None).await
    }

    pub async fn demote_with_arch(
        &self,
        service: &str,
        epoch: u64,
        holder: &str,
        key: &str,
        follow: Option<&str>,
        writer_arch: Option<&str>,
    ) -> Result<(), HookError> {
        self.call(
            "/demote",
            service,
            epoch,
            holder,
            key,
            follow,
            writer_arch,
            None,
            None,
            HOOK_TRANSITION_TIMEOUT,
        )
        .await
    }

    pub async fn keepalive(
        &self,
        service: &str,
        epoch: u64,
        holder: &str,
        key: &str,
        ttl: Duration,
    ) -> Result<(), HookError> {
        self.call(
            "/keepalive",
            service,
            epoch,
            holder,
            key,
            None,
            None,
            Some(ttl.as_millis() as u64),
            None,
            HOOK_TIMEOUT,
        )
        .await
    }
}

/// A member's last published position, stored in the quorum so every member
/// can compare before any of them promotes.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct PositionRecord {
    pub node: String,
    pub role: String,
    pub position: u64,
    #[serde(default)]
    pub timeline: Option<u64>,
    #[serde(default)]
    pub fenced_epoch: u64,
    pub ready: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub replication_mode: Option<super::hooks::ReplicationMode>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub logical_lag_bytes: Option<u64>,
    /// `None` is unknown, never "re-seeded".
    #[serde(default)]
    pub reseeded: Option<bool>,
    pub updated_at: String,
}

/// `/hanzo/ha/pg/writer` -> `/hanzo/ha/pg/position/`.
pub fn positions_prefix(lease_key: &str) -> String {
    let dir = lease_key.rsplit_once('/').map(|(d, _)| d).unwrap_or(lease_key);
    format!("{dir}/position/")
}

/// The exclusive range end for a prefix scan.
pub fn prefix_end(prefix: &str) -> String {
    let mut b = prefix.as_bytes().to_vec();
    if let Some(last) = b.last_mut() {
        *last += 1;
    }
    String::from_utf8(b).unwrap_or_default()
}

/// Why a member's engine holds writes the lease's writer never saw, if it does:
/// it was superseded and has not been re-seeded from the new writer, or it is a
/// primary fenced below the lease epoch (it never learned a newer writer exists).
fn unacknowledged(r: &PositionRecord, lease_epoch: u64) -> Option<String> {
    if r.reseeded == Some(false) {
        return Some("was superseded by a newer writer and has not been re-seeded from it".into());
    }
    if r.role == "primary" && r.fenced_epoch < lease_epoch {
        return Some(format!("is a primary fenced at epoch {}, below the lease epoch {lease_epoch}", r.fenced_epoch));
    }
    None
}

/// Strict >50% majority quorum (`floor(n/2) + 1`):
/// 1→1, 2→2, 3→2, 4→3, 5→3, 6→4, 7→4.
/// Every commit quorum of size `Q` intersects every promotion quorum of size `Q`
/// in at least `2Q - n >= 1` member, so the furthest acknowledged member in any
/// majority set holds every committed write.
pub fn majority_quorum(n: usize) -> usize {
    n / 2 + 1
}

/// May `me` promote? Yes when:
/// - `me` is a member with a fresh, ready, acknowledged position record,
/// - at least a strict >50% majority (`majority_quorum(members.len())`) of
///   configured members have fresh, ready position records (so 5-node clusters
///   keep moving down to 3/5 and 3-node clusters down to 2/3, including when a
///   self-fenced former holder reacquires with a surviving majority),
/// - every fresh member in `members` explicitly reports `reseeded` (unknown
///   state fails closed), and
/// - `me` holds the furthest position among all fresh, acknowledged members,
///   ordered by timeline then position, ties to the lowest id.
///
/// An engine that was superseded and not re-seeded, or is a primary below the
/// lease epoch, holds writes the writer never acknowledged: it never promotes,
/// and it does not count as ahead of those that can.
pub fn eligible(
    me: &str,
    _holder: &str,
    lease_epoch: u64,
    members: &[String],
    records: &[(PositionRecord, bool)],
) -> Result<(), String> {
    if members.is_empty() {
        return Err("no quorum members configured".into());
    }
    let mut unique = std::collections::BTreeSet::new();
    if members.iter().any(|id| id.trim().is_empty() || !unique.insert(id)) {
        return Err("quorum members must have unique nonempty identifiers".into());
    }
    if !members.iter().any(|m| m == me) {
        return Err(format!("node {me:?} is not a configured quorum member"));
    }
    let fresh = |id: &str| records.iter().find(|(r, f)| r.node == id && *f).map(|(r, _)| r);
    let Some(mine) = fresh(me) else {
        return Err("no fresh position of this node".into());
    };
    if !mine.ready {
        return Err("local engine is not ready".into());
    }
    // A subscriber can witness quorum while it catches up. Its receipt
    // position alone cannot justify taking the writer lease. The SQL hook
    // rechecks the engine before enabling writes.
    if mine.replication_mode == Some(super::hooks::ReplicationMode::Logical)
        && (mine.logical_lag_bytes != Some(0) || mine.position == 0)
    {
        return Err("logical replica has no position or has unknown or outstanding lag".into());
    }
    if mine.reseeded.is_none() {
        return Err("local engine does not report whether it was re-seeded".into());
    }
    if let Some(why) = unacknowledged(mine, lease_epoch) {
        return Err(format!("local engine {why}"));
    }
    let need = majority_quorum(members.len());
    let fresh_ready = members
        .iter()
        .filter(|m| fresh(m).is_some_and(|r| r.ready))
        .count();
    if fresh_ready < need {
        return Err(format!(
            "only {fresh_ready} of {} members fresh and ready; need majority quorum {need}",
            members.len()
        ));
    }
    let rank = |r: &PositionRecord| (r.timeline, r.position);
    for (r, f) in records {
        if !*f || r.node == me || !members.contains(&r.node) {
            continue;
        }
        if r.reseeded.is_none() {
            return Err(format!("member {} does not report whether it was re-seeded", r.node));
        }
        if unacknowledged(r, lease_epoch).is_some() {
            continue;
        }
        if rank(r) > rank(mine) || (rank(r) == rank(mine) && r.node.as_str() < me) {
            return Err(format!("member {} is ahead ({} >= {})", r.node, r.position, mine.position));
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(unix)]
    #[test]
    fn zap_hook_deadline_includes_waiting_for_file_io() {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .max_blocking_threads(1)
            .build()
            .unwrap();
        let dir = tempfile::tempdir().unwrap();
        let hook = Hook {
            base: format!("zap+unix://{}/unused.sock", dir.path().display()),
            token_file: dir.path().join("unused"),
        };
        rt.block_on(async {
            // Keep the sole blocking worker busy so the read cannot even start.
            let (busy, started) = tokio::sync::oneshot::channel();
            let (release, wait) = std::sync::mpsc::channel();
            let worker = tokio::task::spawn_blocking(move || {
                busy.send(()).unwrap();
                let _ = wait.recv_timeout(Duration::from_secs(3));
            });
            started.await.unwrap();
            let result = tokio::time::timeout(
                Duration::from_secs(1),
                hook.request("GET", "/position", None, Duration::from_millis(50)),
            ).await;
            release.send(()).unwrap();
            worker.await.unwrap();
            assert!(matches!(
                result,
                Ok(Err(HookError::Failed(ref msg))) if msg == "hook /position: timed out"
            ));
        });
    }

    fn rec(node: &str, position: u64, ready: bool) -> (PositionRecord, bool) {
        (
            PositionRecord {
                node: node.into(),
                role: "replica".into(),
                position,
                timeline: Some(2),
                fenced_epoch: LEASE_EPOCH,
                ready,
                replication_mode: None,
                logical_lag_bytes: None,
                reseeded: Some(true),
                updated_at: String::new(),
            },
            true,
        )
    }
    const LEASE_EPOCH: u64 = 5;
    fn ok(me: &str, recs: &[(PositionRecord, bool)]) -> Result<(), String> {
        eligible(me, "a", LEASE_EPOCH, &members(), recs)
    }
    fn members() -> Vec<String> {
        ["a", "b", "c"].iter().map(|s| s.to_string()).collect()
    }

    #[test]
    fn prefix_and_range() {
        assert_eq!(positions_prefix("/hanzo/ha/pg/writer"), "/hanzo/ha/pg/position/");
        assert_eq!(prefix_end("/hanzo/ha/pg/position/"), "/hanzo/ha/pg/position0");
    }

    #[test]
    fn hooks_are_loopback_only() {
        assert!(loopback_base("http://127.0.0.1:9731").is_ok());
        assert!(loopback_base("http://localhost:9732/").is_ok());
        assert_eq!(
            loopback_base("zap+unix:///run/hanzo/pg-ha-hook.sock").unwrap(),
            "zap+unix:///run/hanzo/pg-ha-hook.sock"
        );
        assert!(loopback_base("zap+unix://relative.sock").is_err());
        assert!(loopback_base("zap+unix:///run/hanzo/").is_err());
        assert!(loopback_base("zap+unix:///run/../etc/shadow").is_err());
        assert!(loopback_base("http://10.0.0.19:9731").is_err());
        assert!(loopback_base("https://127.0.0.1:9731").is_err());
        assert!(loopback_base("http://127.0.0.1:9731/x").is_err());
    }

    #[test]
    fn highest_position_wins_and_ties_go_to_the_lowest_id() {
        let recs = vec![rec("a", 10, true), rec("b", 12, true), rec("c", 12, true)];
        assert!(ok("b", &recs).is_ok());
        assert!(ok("c", &recs).is_err());
    }

    #[test]
    fn repeated_member_ids_cannot_turn_one_vote_into_a_majority() {
        let members = ["a".into(), "a".into(), "b".into()];
        let votes = [rec("a", 8, true)];
        assert!(eligible("a", "b", LEASE_EPOCH, &members, &votes).is_err());
    }

    #[test]
    fn a_lagging_logical_replica_can_witness_but_cannot_promote() {
        let mut votes = [rec("a", 110, true), rec("b", 100, true)];
        votes[0].0.replication_mode = Some(crate::ha::hooks::ReplicationMode::Logical);
        for lag in [None, Some(2048)] {
            votes[0].0.logical_lag_bytes = lag;
            assert!(ok("a", &votes).unwrap_err().contains("logical replica"));
            // An observed higher position is still evidence against b.
            assert!(ok("b", &votes).is_err());
            votes[1].0.position = 120;
            ok("b", &votes).unwrap();
            votes[1].0.position = 100;
        }
        votes[0].0.logical_lag_bytes = Some(0);
        ok("a", &votes).unwrap();
        votes[0].0.position = 0;
        votes[1].0.position = 0;
        assert!(ok("a", &votes).is_err());
    }

    #[test]
    fn a_member_ahead_blocks_promotion() {
        let recs = vec![rec("b", 10, true), rec("c", 11, true)];
        assert!(ok("b", &recs).is_err());
        assert!(ok("c", &recs).is_ok());
    }

    #[test]
    fn a_missing_or_stale_member_fails_closed() {
        let recs = vec![rec("b", 10, true)];
        assert!(ok("b", &recs).is_err());
        let mut recs = vec![rec("b", 10, true), rec("c", 10, true)];
        recs[1].1 = false;
        assert!(ok("b", &recs).is_err());
    }

    #[test]
    fn the_lapsed_holder_need_not_be_fresh_but_counts_when_it_is() {
        let recs = vec![rec("b", 10, true), rec("c", 10, true)];
        assert!(ok("b", &recs).is_ok());
        let recs = vec![rec("a", 11, true), rec("b", 10, true), rec("c", 10, true)];
        assert!(ok("b", &recs).is_err());
    }

    #[test]
    fn a_node_whose_engine_is_not_ready_never_promotes() {
        let recs = vec![rec("b", 10, false), rec("c", 9, true)];
        assert!(ok("b", &recs).is_err());
    }

    #[test]
    fn a_superseded_member_is_never_eligible_until_it_is_reseeded() {
        let mut recs = vec![rec("b", 12, true), rec("c", 10, true)];
        recs[0].0.reseeded = Some(false);
        let why = ok("b", &recs).unwrap_err();
        assert!(why.contains("re-seeded"), "{why}");
        recs[0].0.reseeded = Some(true);
        assert!(ok("b", &recs).is_ok());
    }

    #[test]
    fn a_superseded_member_does_not_block_those_that_can_promote() {
        let mut recs = vec![rec("b", 99, true), rec("c", 10, true)];
        recs[0].0.reseeded = Some(false);
        assert!(ok("c", &recs).is_ok(), "its tail was never acknowledged");
    }

    #[test]
    fn an_unknown_reseed_state_fails_closed() {
        let mut recs = vec![rec("b", 10, true), rec("c", 10, true)];
        recs[0].0.reseeded = None;
        assert!(ok("b", &recs).is_err(), "this node");
        assert!(ok("c", &recs).is_err(), "another member");
        // The lapsed holder, when it is fresh, is read the same way.
        let mut recs = vec![rec("a", 5, true), rec("b", 10, true), rec("c", 10, true)];
        recs[0].0.reseeded = None;
        assert!(ok("b", &recs).is_err());
    }

    #[test]
    fn a_primary_below_the_lease_epoch_never_promotes_and_never_blocks() {
        let mut recs = vec![rec("b", 12, true), rec("c", 10, true)];
        recs[0].0.role = "primary".into();
        recs[0].0.fenced_epoch = LEASE_EPOCH - 1;
        let why = ok("b", &recs).unwrap_err();
        assert!(why.contains("below the lease epoch"), "{why}");
        assert!(ok("c", &recs).is_ok());
        // The holder itself, promoted at the lease epoch, is a primary at that epoch.
        let mut recs = vec![rec("a", 12, true), rec("b", 10, true), rec("c", 10, true)];
        recs[0].0.role = "primary".into();
        assert!(eligible("a", "a", LEASE_EPOCH, &members(), &recs).is_ok());
    }

    #[test]
    fn a_later_timeline_outranks_a_higher_position() {
        let mut recs = vec![rec("b", 500, true), rec("c", 10, true)];
        recs[0].0.timeline = Some(2);
        recs[1].0.timeline = Some(3);
        assert!(ok("c", &recs).is_ok());
        assert!(ok("b", &recs).is_err());
        // A member that reports no timeline ranks below one that does.
        recs[1].0.timeline = None;
        assert!(ok("b", &recs).is_ok());
    }

    #[test]
    fn majority_quorum_is_strictly_over_half() {
        assert_eq!(majority_quorum(1), 1);
        assert_eq!(majority_quorum(2), 2);
        assert_eq!(majority_quorum(3), 2);
        assert_eq!(majority_quorum(4), 3);
        assert_eq!(majority_quorum(5), 3);
        assert_eq!(majority_quorum(6), 4);
        assert_eq!(majority_quorum(7), 4);
    }

    #[test]
    fn three_node_holder_self_promotes_at_2_of_3_and_refuses_at_1_of_3() {
        let m: Vec<String> = ["dgx", "evo", "van"].iter().map(|s| s.to_string()).collect();
        // dgx (lapsed holder, self-fenced primary at LEASE_EPOCH) + van (synced replica), evo offline -> 2/3 majority OK
        let mut dgx = rec("dgx", 718_601_715_712, true);
        dgx.0.role = "primary".into();
        let van = rec("van", 718_601_715_712, true);
        let mut evo = rec("evo", 717_858_552_600, true);
        evo.1 = false; // stale/offline
        assert!(eligible("dgx", "dgx", LEASE_EPOCH, &m, &[dgx.clone(), van.clone(), evo.clone()]).is_ok());
        // van loses tie-break to dgx ("dgx" < "van") while dgx is fresh
        assert!(eligible("van", "dgx", LEASE_EPOCH, &m, &[dgx.clone(), van.clone(), evo.clone()]).is_err());
        // Only 1 of 3 fresh -> minority refused
        assert!(eligible("dgx", "dgx", LEASE_EPOCH, &m, &[dgx, evo]).is_err());
    }

    #[test]
    fn five_node_majority_promotes_at_3_of_5_and_refuses_at_2_of_5() {
        let m: Vec<String> = ["dgx", "evo", "isis", "ra", "van"]
            .iter()
            .map(|s| s.to_string())
            .collect();
        let r_dgx = rec("dgx", 100, true);
        let r_van = rec("van", 100, true);
        let r_ra = rec("ra", 98, true);
        let mut r_evo = rec("evo", 90, true);
        r_evo.1 = false;
        let mut r_isis = rec("isis", 90, true);
        r_isis.1 = false;

        // 3/5 fresh & ready (60% > 51%) -> highest-LSN tie-breaker dgx promotes
        assert!(eligible("dgx", "evo", LEASE_EPOCH, &m, &[r_dgx.clone(), r_van.clone(), r_ra.clone(), r_evo.clone(), r_isis.clone()]).is_ok());
        // 2/5 fresh & ready (40% < 51%) -> refused
        assert!(eligible("dgx", "evo", LEASE_EPOCH, &m, &[r_dgx, r_van, r_evo, r_isis]).is_err());
    }

    #[tokio::test]
    async fn demote_forwards_follow_when_provided_and_omits_when_none() {
        use std::sync::{Arc, Mutex};
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let bodies: Arc<Mutex<Vec<serde_json::Value>>> = Arc::new(Mutex::new(Vec::new()));
        let recorded = Arc::clone(&bodies);
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = l.local_addr().unwrap();
        tokio::spawn(async move {
            loop {
                let Ok((mut s, _)) = l.accept().await else { return };
                let recorded = Arc::clone(&recorded);
                tokio::spawn(async move {
                    let mut buf = Vec::new();
                    let mut tmp = [0u8; 4096];
                    let (head_end, clen) = loop {
                        let n = s.read(&mut tmp).await.unwrap_or(0);
                        if n == 0 {
                            return;
                        }
                        buf.extend_from_slice(&tmp[..n]);
                        if let Some(i) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                            let head = String::from_utf8_lossy(&buf[..i]).to_ascii_lowercase();
                            let clen = head
                                .lines()
                                .find_map(|l| {
                                    l.strip_prefix("content-length:")
                                        .map(|v| v.trim().parse::<usize>().unwrap_or(0))
                                })
                                .unwrap_or(0);
                            break (i + 4, clen);
                        }
                    };
                    while buf.len() < head_end + clen {
                        let n = s.read(&mut tmp).await.unwrap_or(0);
                        if n == 0 {
                            break;
                        }
                        buf.extend_from_slice(&tmp[..n]);
                    }
                    if let Ok(v) = serde_json::from_slice::<serde_json::Value>(&buf[head_end..head_end + clen]) {
                        recorded.lock().unwrap().push(v);
                    }
                    let resp = "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}";
                    let _ = s.write_all(resp.as_bytes()).await;
                });
            }
        });

        let dir = tempfile::tempdir().unwrap();
        let tok = dir.path().join("tok");
        std::fs::write(&tok, "t\n").unwrap();
        let hook = Hook { base: format!("http://{addr}"), token_file: tok };

        hook.demote("pg", 7, "evo", "/hanzo/ha/pg/writer", Some("10.0.0.57:5432")).await.unwrap();
        hook.demote("pg", 8, "dgx", "/hanzo/ha/pg/writer", None).await.unwrap();

        let got = bodies.lock().unwrap();
        assert_eq!(got.len(), 2);
        assert_eq!(got[0]["follow"].as_str(), Some("10.0.0.57:5432"));
        assert!(got[1].get("follow").is_none(), "pure fence must omit follow");
    }
}
