// Copyright (C) 2026, Hanzo AI, Inc. All rights reserved.
// SPDX-License-Identifier: BSD-3-Clause-Eco

//! Engine hooks for promotion and fencing.
//!
//! The quorum decides who the writer is and mints the fencing token: the lease
//! `epoch`, strictly above every epoch ever seen. The engine on each node
//! (Postgres, KV, ...) serves a loopback HTTP hook that this module calls:
//!
//! - `GET  /position`  -> `{role, position, fenced_epoch, ready}`; `position` is
//!   a monotonic u64 (Postgres LSN, KV replication offset).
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
    pub fenced_epoch: u64,
    #[serde(default)]
    pub ready: bool,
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

#[derive(Serialize)]
struct Call<'a> {
    service: &'a str,
    epoch: u64,
    holder: &'a str,
    key: &'a str,
    #[serde(skip_serializing_if = "Option::is_none")]
    follow: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    ttl_ms: Option<u64>,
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
        ttl_ms: Option<u64>,
        timeout: Duration,
    ) -> Result<(), HookError> {
        let body = serde_json::to_string(&Call { service, epoch, holder, key, follow, ttl_ms })
            .map_err(|e| HookError::Failed(e.to_string()))?;
        self.request("POST", path, Some(body), timeout).await.map(|_| ())
    }

    pub async fn promote(&self, service: &str, epoch: u64, holder: &str, key: &str) -> Result<(), HookError> {
        self.call("/promote", service, epoch, holder, key, None, None, HOOK_TRANSITION_TIMEOUT).await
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
        ttl: Duration,
    ) -> Result<(), HookError> {
        self.call(
            "/keepalive",
            service,
            epoch,
            holder,
            key,
            None,
            Some(ttl.as_millis() as u64),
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
    pub ready: bool,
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

/// May `me` promote? Yes when enough members have a fresh, ready position and
/// `me` holds the highest of them, ties to the lowest id. A missing or stale
/// member fails closed: it could hold a write the others never saw.
///
/// A write is acknowledged only once a replica holds it, so the replicas'
/// positions cover everything acknowledged. "Enough" is `members - quorum + 1`
/// fresh positions: the number that must meet every majority that could have
/// acknowledged a write. When that many replicas answer, `holder`, the member
/// whose lease lapsed, is left out of the comparison: its engine is fenced by
/// now, and whatever it holds beyond its replicas was never acknowledged, so it
/// cannot block a takeover. When fewer replicas answer, a fresh `holder` stands
/// in for the missing ones and `me` must match or exceed its position. With too
/// few positions even so, nobody promotes.
pub fn eligible(
    me: &str,
    holder: &str,
    members: &[String],
    records: &[(PositionRecord, bool)],
) -> Result<(), String> {
    let usable = |id: &str| {
        records
            .iter()
            .find(|(r, fresh)| *fresh && r.node == id)
            .map(|(r, _)| r)
    };
    if !members.iter().any(|m| m == me) {
        return Err("this node is not a quorum member".into());
    }
    let Some(mine) = usable(me) else {
        return Err("no fresh position of this node".into());
    };
    if !mine.ready {
        return Err("local engine is not ready".into());
    }

    let pool: Vec<&PositionRecord> = members
        .iter()
        .filter_map(|m| usable(m))
        .filter(|r| r.ready)
        .collect();
    let replicas: Vec<&PositionRecord> = pool
        .iter()
        .copied()
        .filter(|r| r.node != holder || r.node == me)
        .collect();
    let quorum = members.len() / 2 + 1;
    let need = members.len() - quorum + 1;

    let (compared, holder_stands_in) = if replicas.len() >= need {
        (replicas, false)
    } else if pool.len() >= need {
        (pool, true)
    } else {
        let missing = members
            .iter()
            .find(|m| *m != holder && *m != me && usable(m).is_none_or(|r| !r.ready));
        return Err(match missing {
            Some(m) => format!(
                "no fresh position of member {m}: {} of {need} needed",
                pool.len()
            ),
            None => format!("{} of {need} fresh positions needed", pool.len()),
        });
    };

    for r in compared {
        if r.node == me {
            continue;
        }
        let standing_in = holder_stands_in && r.node == holder;
        let ahead = r.position > mine.position
            || (!standing_in && r.position == mine.position && r.node.as_str() < me);
        if ahead {
            return Err(format!("member {} is ahead ({} >= {})", r.node, r.position, mine.position));
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rec(node: &str, position: u64, ready: bool) -> (PositionRecord, bool) {
        (
            PositionRecord { node: node.into(), role: "replica".into(), position, ready, updated_at: String::new() },
            true,
        )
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
        assert!(eligible("b", "a", &members(), &recs).is_ok());
        assert!(eligible("c", "a", &members(), &recs).is_err());
    }

    #[test]
    fn a_member_ahead_blocks_promotion() {
        let recs = vec![rec("b", 10, true), rec("c", 11, true)];
        assert!(eligible("b", "a", &members(), &recs).is_err());
        assert!(eligible("c", "a", &members(), &recs).is_ok());
    }

    #[test]
    fn a_missing_or_stale_member_fails_closed() {
        let recs = vec![rec("b", 10, true)];
        assert!(eligible("b", "a", &members(), &recs).is_err());
        let mut recs = vec![rec("b", 10, true), rec("c", 10, true)];
        recs[1].1 = false;
        assert!(eligible("b", "a", &members(), &recs).is_err());
    }

    #[test]
    fn a_fenced_holder_that_is_ahead_does_not_block_the_replicas() {
        // The old primary answers its hook with the highest position there is.
        let recs = vec![rec("a", 11, true), rec("b", 10, true), rec("c", 10, true)];
        assert!(eligible("b", "a", &members(), &recs).is_ok());
        assert!(eligible("c", "a", &members(), &recs).is_err(), "ties still go to the lowest id");
    }

    #[test]
    fn a_fresh_holder_stands_in_for_one_silent_replica() {
        // c is silent. a and b are two of three: a quorum of positions.
        let recs = vec![rec("a", 10, true), rec("b", 10, true)];
        assert!(eligible("b", "a", &members(), &recs).is_ok(), "b holds all a holds");
        let recs = vec![rec("a", 11, true), rec("b", 10, true)];
        let why = eligible("b", "a", &members(), &recs).unwrap_err();
        assert!(why.contains("ahead"), "{why}");
    }

    #[test]
    fn one_position_is_never_enough() {
        for recs in [
            vec![rec("b", 10, true)],
            vec![rec("a", 10, true), rec("b", 10, false)],
            vec![rec("b", 10, true), rec("c", 99, false)],
        ] {
            assert!(eligible("b", "a", &members(), &recs).is_err());
        }
        let five: Vec<String> = ["a", "b", "c", "d", "e"].iter().map(|s| s.to_string()).collect();
        // Three of five is the least that meets every majority.
        let recs = vec![rec("b", 10, true), rec("c", 9, true), rec("d", 10, true)];
        assert!(eligible("b", "a", &five, &recs).is_ok());
        let recs = vec![rec("b", 10, true), rec("c", 9, true)];
        assert!(eligible("b", "a", &five, &recs).is_err());
    }

    #[test]
    fn a_stranger_never_promotes() {
        let recs = vec![rec("x", 10, true), rec("b", 10, true), rec("c", 10, true)];
        assert!(eligible("x", "a", &members(), &recs).is_err());
    }

    #[test]
    fn a_node_whose_engine_is_not_ready_never_promotes() {
        let recs = vec![rec("b", 10, false), rec("c", 9, true)];
        assert!(eligible("b", "a", &members(), &recs).is_err());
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
