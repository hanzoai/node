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
//! Every call is idempotent and carries `{domain, epoch, holder, key}`. The
//! bearer token is read from a file on each call so it never sits in argv or
//! the environment.

use serde::{Deserialize, Serialize};
use std::path::PathBuf;
use std::time::Duration;

const HOOK_TIMEOUT: Duration = Duration::from_secs(5);

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Hook {
    /// `http://127.0.0.1:<port>`; loopback only.
    pub base: String,
    pub token_file: PathBuf,
}

/// Hooks and members for the domains that promote automatically.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Promotion {
    /// The quorum's member ids.
    pub members: Vec<String>,
    /// Hook per domain name (`pg`, `kv`, ...).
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
    domain: &'a str,
    epoch: u64,
    holder: &'a str,
    key: &'a str,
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
    ) -> Result<String, HookError> {
        let url = format!("{}{}", self.base, path);
        let token_file = self.token_file.clone();
        tokio::task::spawn_blocking(move || {
            let token = std::fs::read_to_string(&token_file)
                .map_err(|e| HookError::Failed(format!("hook token: {e}")))?;
            let agent = ureq::AgentBuilder::new().timeout(HOOK_TIMEOUT).build();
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
        let s = self.request("GET", "/position", None).await?;
        serde_json::from_str(&s).map_err(|e| HookError::Failed(format!("hook /position: {e}")))
    }

    async fn call(
        &self,
        path: &'static str,
        domain: &str,
        epoch: u64,
        holder: &str,
        key: &str,
        ttl_ms: Option<u64>,
    ) -> Result<(), HookError> {
        let body = serde_json::to_string(&Call { domain, epoch, holder, key, ttl_ms })
            .map_err(|e| HookError::Failed(e.to_string()))?;
        self.request("POST", path, Some(body)).await.map(|_| ())
    }

    pub async fn promote(&self, domain: &str, epoch: u64, holder: &str, key: &str) -> Result<(), HookError> {
        self.call("/promote", domain, epoch, holder, key, None).await
    }

    pub async fn demote(&self, domain: &str, epoch: u64, holder: &str, key: &str) -> Result<(), HookError> {
        self.call("/demote", domain, epoch, holder, key, None).await
    }

    pub async fn keepalive(
        &self,
        domain: &str,
        epoch: u64,
        holder: &str,
        key: &str,
        ttl: Duration,
    ) -> Result<(), HookError> {
        self.call("/keepalive", domain, epoch, holder, key, Some(ttl.as_millis() as u64)).await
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

/// May `me` promote? Yes only when every member other than the lapsed holder
/// has a fresh, ready position record, and `me` holds the highest position
/// among all fresh records (the lapsed holder's included), ties to the lowest
/// id. A missing or stale member fails closed: it could hold a write the
/// others never saw.
pub fn eligible(
    me: &str,
    holder: &str,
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
    for m in members {
        if m == holder || m == me {
            continue;
        }
        match fresh(m) {
            None => return Err(format!("no fresh position of member {m}")),
            Some(r) if !r.ready => return Err(format!("member {m} is not ready")),
            Some(_) => {}
        }
    }
    for (r, f) in records {
        if !*f || r.node == me || !members.contains(&r.node) {
            continue;
        }
        if r.position > mine.position || (r.position == mine.position && r.node.as_str() < me) {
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
    fn the_lapsed_holder_need_not_be_fresh_but_counts_when_it_is() {
        let recs = vec![rec("b", 10, true), rec("c", 10, true)];
        assert!(eligible("b", "a", &members(), &recs).is_ok());
        let recs = vec![rec("a", 11, true), rec("b", 10, true), rec("c", 10, true)];
        assert!(eligible("b", "a", &members(), &recs).is_err());
    }

    #[test]
    fn a_node_whose_engine_is_not_ready_never_promotes() {
        let recs = vec![rec("b", 10, false), rec("c", 9, true)];
        assert!(eligible("b", "a", &members(), &recs).is_err());
    }
}
