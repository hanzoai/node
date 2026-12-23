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
//! - `POST /keepalive` -> writable at `epoch` until `until_ms` on the host's boot
//!   clock (promote carries one too, and a passed deadline opens nothing); an engine
//!   that has not heard one by then fences itself, so a primary cut off
//!   from the quorum cannot outlive the lease it was granted.
//!
//! Every call is idempotent and carries `{service, epoch, holder, key}`. The
//! bearer token is read from a file on each call so it never sits in argv or
//! the environment.

use serde::{Deserialize, Serialize};
use std::path::PathBuf;
use std::time::Duration;

const HOOK_TIMEOUT: Duration = Duration::from_secs(5);
const HOOK_TRANSITION_TIMEOUT: Duration = Duration::from_secs(90);

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Hook {
    /// `http://127.0.0.1:<port>`; loopback only.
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
    /// Whether the engine accepts writes now; unknown when the hook does not say.
    #[serde(default)]
    pub open: Option<bool>,
    /// The engine holds no data of its own.
    #[serde(default)]
    pub empty: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HookError {
    /// The engine holds a higher fenced epoch than the call carries.
    Stale,
    /// The deadline the call carried had passed when the hook read it: nothing was opened.
    Late,
    Failed(String),
}

impl std::fmt::Display for HookError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Stale => write!(f, "engine fenced at a higher epoch"),
            Self::Late => write!(f, "the deadline had passed"),
            Self::Failed(m) => write!(f, "{m}"),
        }
    }
}

#[derive(Serialize)]
struct Call<'a> {
    service: &'a str,
    epoch: u64,
    holder: &'a str,
    key: &'a str,
    #[serde(skip_serializing_if = "Option::is_none")]
    follow: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    until_ms: Option<u64>,
}

/// A loopback hook is the only kind there is: a hook that names another host
/// would let a lease grant reach across the network.
pub fn loopback_base(url: &str) -> Result<String, String> {
    let u = url.trim().trim_end_matches('/');
    let rest = u
        .strip_prefix("http://")
        .ok_or_else(|| format!("hook url {url:?} must be http://127.0.0.1:<port>"))?;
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
    async fn request(
        &self,
        method: &'static str,
        path: &'static str,
        body: Option<String>,
        timeout: Duration,
    ) -> Result<String, HookError> {
        let url = format!("{}{}", self.base, path);
        let token_file = self.token_file.clone();
        tokio::task::spawn_blocking(move || {
            let token = std::fs::read_to_string(&token_file)
                .map_err(|e| HookError::Failed(format!("hook token: {e}")))?;
            let agent = ureq::AgentBuilder::new().timeout(timeout).build();
            let req = agent
                .request(method, &url)
                .set("Authorization", &format!("Bearer {}", token.trim()))
                .set("Content-Type", "application/json");
            let res = match body {
                Some(b) => req.send_string(&b),
                None => req.call(),
            };
            match res {
                Ok(r) => r.into_string().map_err(|e| HookError::Failed(e.to_string())),
                Err(ureq::Error::Status(409, _)) => Err(HookError::Stale),
                Err(ureq::Error::Status(408, _)) => Err(HookError::Late),
                Err(ureq::Error::Status(c, _)) => Err(HookError::Failed(format!("hook {path} answered {c}"))),
                Err(e) => Err(HookError::Failed(format!("hook {path}: {e}"))),
            }
        })
        .await
        .map_err(|e| HookError::Failed(e.to_string()))?
    }

    pub async fn position(&self) -> Result<Position, HookError> {
        let s = self.request("GET", "/position", None, HOOK_TIMEOUT).await?;
        serde_json::from_str(&s).map_err(|e| HookError::Failed(format!("hook /position: {e}")))
    }

    async fn call(
        &self,
        path: &'static str,
        service: &str,
        epoch: u64,
        holder: &str,
        key: &str,
        follow: Option<&str>,
        until_ms: Option<u64>,
        timeout: Duration,
    ) -> Result<(), HookError> {
        let body = serde_json::to_string(&Call { service, epoch, holder, key, follow, until_ms })
            .map_err(|e| HookError::Failed(e.to_string()))?;
        self.request("POST", path, Some(body), timeout).await.map(|_| ())
    }

    /// `until_ms`: the boot-clock time (`hooks::boot_ms`) the engine must be read-only again by, read before
    /// the store write that earned the time.
    pub async fn promote(&self, service: &str, epoch: u64, holder: &str, key: &str, until_ms: u64) -> Result<(), HookError> {
        self.call("/promote", service, epoch, holder, key, None, Some(until_ms), HOOK_TRANSITION_TIMEOUT).await
    }

    pub async fn demote(
        &self,
        service: &str,
        epoch: u64,
        holder: &str,
        key: &str,
        follow: Option<&str>,
    ) -> Result<(), HookError> {
        self.call("/demote", service, epoch, holder, key, follow, None, HOOK_TRANSITION_TIMEOUT).await
    }

    pub async fn keepalive(
        &self,
        service: &str,
        epoch: u64,
        holder: &str,
        key: &str,
        until_ms: u64,
    ) -> Result<(), HookError> {
        self.call("/keepalive", service, epoch, holder, key, None, Some(until_ms), HOOK_TIMEOUT).await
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
    /// `None` is unknown, never "re-seeded".
    #[serde(default)]
    pub reseeded: Option<bool>,
    /// Whether the engine accepted writes when this was published; `None` is unknown, which reads as open.
    #[serde(default)]
    pub open: Option<bool>,
    /// The engine held no data of its own.
    #[serde(default)]
    pub empty: bool,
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
    if r.role == "primary" && r.open == Some(false) {
        return Some("is a primary that accepts no writes: an engine that restarted or was fenced says master, and its position is no writer's".into());
    }
    None
}

/// May `me` promote? Yes only when every member other than the lapsed holder
/// has a fresh, ready position record, and `me` holds the furthest position
/// among all fresh records (the lapsed holder's included), ordered by timeline
/// then position, ties to the lowest id. A missing or stale member fails
/// closed: it could hold a write the others never saw. So does a member that
/// does not say whether it was re-seeded.
///
/// An engine that was superseded and not re-seeded, or is a primary below the
/// lease epoch, holds writes the writer never acknowledged: it never promotes.
/// A primary of that kind does not count as ahead of those that can. A standby
/// of that kind does: it may be the one synchronous standby that acknowledged
/// the last commit, and promoting a member behind it would lose that commit.
pub fn eligible(
    me: &str,
    holder: &str,
    lease_epoch: u64,
    members: &[String],
    records: &[(PositionRecord, bool)],
) -> Result<(), String> {
    let fresh = |id: &str| records.iter().find(|(r, f)| r.node == id && *f).map(|(r, _)| r);
    let Some(mine) = fresh(me) else {
        return Err("no fresh position of this node".into());
    };
    if !mine.ready {
        return Err("local engine is not ready".into());
    }
    if mine.reseeded.is_none() {
        return Err("local engine does not report whether it was re-seeded".into());
    }
    if let Some(why) = unacknowledged(mine, lease_epoch) {
        return Err(format!("local engine {why}"));
    }
    if mine.empty {
        return Err("local engine holds no data; an operator grant opens it".into());
    }
    // The lapsed holder needs no fresh record when its last one says it was the primary at this epoch: what it
    // held beyond its standbys it never acknowledged. Any other holder, a standby or one that never opened, may
    // hold what a standby acknowledged, and is counted like the rest.
    let held = records.iter().any(|(r, _)| r.node == holder && r.role == "primary" && r.fenced_epoch == lease_epoch);
    for m in members {
        if m == me || (m == holder && held) {
            continue;
        }
        match fresh(m) {
            None => return Err(format!("no fresh position of member {m}")),
            Some(r) if !r.ready => return Err(format!("member {m} is not ready")),
            Some(_) => {}
        }
    }
    let rank = |r: &PositionRecord| (r.timeline, r.position);
    for (r, f) in records {
        if !*f || r.node == me || !members.contains(&r.node) {
            continue;
        }
        if r.reseeded.is_none() {
            return Err(format!("member {} does not report whether it was re-seeded", r.node));
        }
        let unfit = unacknowledged(r, lease_epoch);
        // A primary that was superseded, or never learned of the lease, holds a tail no one acknowledged: it is
        // never ahead. A standby that cannot promote itself holds what it acknowledged as the writer's synchronous
        // standby, so it is ahead when it is further on, and it never wins a tie it cannot take.
        if unfit.is_some() && r.role == "primary" {
            continue;
        }
        if rank(r) > rank(mine) || (unfit.is_none() && rank(r) == rank(mine) && r.node.as_str() < me) {
            let alone = if unfit.is_some() { "; it cannot promote itself, so an operator decides" } else { "" };
            return Err(format!("member {} is ahead ({} >= {}){alone}", r.node, r.position, mine.position));
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rec(node: &str, position: u64, ready: bool) -> (PositionRecord, bool) {
        (
            PositionRecord {
                node: node.into(),
                role: "replica".into(),
                position,
                timeline: Some(2),
                fenced_epoch: LEASE_EPOCH,
                ready,
                reseeded: Some(true),
                open: None,
                empty: false,
                updated_at: String::new(),
            },
            true,
        )
    }
    const LEASE_EPOCH: u64 = 5;
    /// The lapsed holder as it is when it is down: its last record says it was the primary at the lease's epoch,
    /// and is not fresh.
    fn holder_down() -> (PositionRecord, bool) {
        let mut r = rec("a", 0, true);
        r.0.role = "primary".into();
        r.1 = false;
        r
    }
    fn ok(me: &str, recs: &[(PositionRecord, bool)]) -> Result<(), String> {
        let mut recs = recs.to_vec();
        if !recs.iter().any(|(r, _)| r.node == "a") {
            recs.push(holder_down());
        }
        eligible(me, "a", LEASE_EPOCH, &members(), &recs)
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
    fn a_primary_that_accepts_no_writes_never_promotes_and_is_never_ahead() {
        // A Valkey that restarted says master at the refuse-all floor, and its offset starts again from 0.
        let mut fenced = rec("b", 99, true);
        fenced.0.role = "primary".into();
        fenced.0.open = Some(false);
        let recs = vec![fenced.clone(), rec("c", 10, true)];
        assert!(ok("c", &recs).is_ok(), "{:?}", ok("c", &recs));
        assert!(ok("b", &recs).is_err());
        // A record that does not say reads as open: that primary is ahead.
        let mut unknown = fenced;
        unknown.0.open = None;
        assert!(ok("c", &[unknown, rec("c", 10, true)]).is_err());
    }

    #[test]
    fn an_empty_member_is_never_elected() {
        let mut empty = rec("b", 10, true);
        empty.0.empty = true;
        assert!(ok("b", &[empty, rec("c", 9, true)]).is_err());
        assert!(ok("b", &[rec("b", 10, true), rec("c", 9, true)]).is_ok());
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
    fn a_holder_that_was_not_the_primary_at_the_lease_epoch_must_be_fresh() {
        let members = members();
        let others = [rec("b", 10, true), rec("c", 10, true)];
        let with = |holder: Option<(PositionRecord, bool)>| {
            let mut recs = others.to_vec();
            recs.extend(holder);
            eligible("b", "a", LEASE_EPOCH, &members, &recs)
        };
        assert!(with(Some(holder_down())).is_ok(), "the primary at the epoch needs no fresh record");
        let why = with(None).unwrap_err();
        assert!(why.contains("no fresh position of member a"), "a holder that never published: {why}");
        // A standby that held the lease and never opened may hold what a standby acknowledged.
        let mut standby = holder_down();
        standby.0.role = "replica".into();
        assert!(with(Some(standby.clone())).is_err(), "a stale standby");
        standby.1 = true;
        standby.0.position = 20;
        assert!(with(Some(standby)).is_err(), "and a fresh one that is further on blocks");
        // A primary fenced below the lease epoch never confirmed the lease it holds.
        let mut below = holder_down();
        below.0.fenced_epoch = LEASE_EPOCH - 1;
        assert!(with(Some(below)).is_err(), "a primary below the lease epoch");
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
    fn a_superseded_primary_does_not_block_those_that_can_promote() {
        let mut recs = vec![rec("b", 99, true), rec("c", 10, true)];
        recs[0].0.role = "primary".into();
        recs[0].0.reseeded = Some(false);
        assert!(ok("c", &recs).is_ok(), "its tail was never acknowledged");
    }

    #[test]
    fn a_standby_that_cannot_promote_blocks_one_that_is_behind_it() {
        // b alone acknowledged the last commit and has not been re-seeded; c is a promotable standby that lags.
        let mut recs = vec![rec("b", 99, true), rec("c", 90, true)];
        recs[0].0.reseeded = Some(false);
        let why = ok("c", &recs).unwrap_err();
        assert!(why.contains("member b is ahead") && why.contains("cannot promote itself"), "{why}");
        assert!(ok("b", &recs).is_err(), "and b cannot promote itself");
    }

    #[test]
    fn a_standby_that_cannot_promote_does_not_block_one_that_is_level_or_ahead() {
        let mut recs = vec![rec("b", 90, true), rec("c", 90, true)];
        recs[0].0.reseeded = Some(false);
        assert!(ok("c", &recs).is_ok(), "level: b cannot take the tie");
        recs[0].0.position = 80;
        assert!(ok("c", &recs).is_ok(), "behind");
    }

    #[test]
    fn a_standby_that_cannot_promote_is_ranked_by_timeline_first() {
        let mut recs = vec![rec("b", 500, true), rec("c", 10, true)];
        recs[0].0.reseeded = Some(false);
        recs[0].0.timeline = Some(2);
        recs[1].0.timeline = Some(3);
        assert!(ok("c", &recs).is_ok(), "a later timeline outranks a higher position");
        recs[1].0.timeline = Some(2);
        assert!(ok("c", &recs).is_err());
    }

    #[test]
    fn a_stale_member_still_fails_closed_beside_a_standby_that_cannot_promote() {
        // The sql-2 case: c is fresh, re-seeded and level; b has not reported, and the standby that cannot promote is stale.
        let mut recs = vec![rec("b", 90, true), rec("c", 90, true)];
        recs[0].0.reseeded = Some(false);
        recs[0].1 = false;
        let why = ok("c", &recs).unwrap_err();
        assert!(why.contains("no fresh position of member b"), "{why}");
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
