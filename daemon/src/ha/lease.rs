//! Writer transitions shared by the daemon, lease listener and native ZAP.
//! A storage revision orders updates. It does not extend the old writer's term.
use super::backend::{BackendError, KeyValue, StorageBackend};
use super::lease_coordinator::{parse_rfc3339_utc, HaWriterLease, COMMIT_MARGIN};
use super::state_ledger::{now_timestamp_ms, StateLedger, StateLedgerEntry};
use serde_json::{json, Value};
use std::sync::Arc;
use std::time::SystemTime;
use tokio::time::Instant;

pub(super) enum Write {
    Create,
    Compare,
}

pub(super) struct Commit {
    pub body: Value,
    pub recorded: bool,
}

type Error = (u16, Value);

pub(super) fn valid_key(key: &str) -> bool {
    key.starts_with("/hanzo/ha/")
        && key.len() > "/hanzo/ha/".len()
        && key.len() <= 256
        && !key.contains("..")
        && !key.bytes().any(|b| b.is_ascii_control() || b.is_ascii_whitespace())
}

fn normalize_service_name(service_hint: Option<&str>, key: &str) -> String {
    if let Some(s) = service_hint.map(str::trim).filter(|s| !s.is_empty()) {
        let stripped = s
            .strip_prefix("data.")
            .or_else(|| s.strip_prefix("service."))
            .unwrap_or(s);
        return stripped.to_ascii_lowercase();
    }
    key.strip_prefix("/hanzo/ha/")
        .and_then(|rest| rest.split('/').next())
        .unwrap_or("unknown")
        .to_ascii_lowercase()
}

fn invalid(why: &str) -> Error {
    (400, json!({"error": why}))
}

pub(super) fn validate_key(key: &str) -> Result<(), Error> {
    valid_key(key).then_some(()).ok_or_else(|| invalid("invalid HA lease key"))
}

pub(super) struct Proposal<'a> {
    pub key: &'a str,
    pub service: Option<&'a str>,
    pub revision: Option<i64>,
    pub bytes: Vec<u8>,
}

pub(super) enum Reject {
    Invalid(&'static str),
    Conflict(Option<KeyValue>),
    Epoch(Option<KeyValue>, &'static str),
    Store(BackendError),
    Unconfirmed(i64),
}

impl Reject {
    fn response(self, key: &str) -> Error {
        let (current, why) = match self {
            Self::Invalid(why) => return invalid(why),
            Self::Store(err) => return (503, json!({"error": err.to_string()})),
            Self::Unconfirmed(rev) => return (503, json!({
                "ok": false, "committed": true, "mod_rev": rev, "key": key,
                "error": "lease committed but ledger append unconfirmed",
            })),
            Self::Conflict(current) => (current, "revision changed"),
            Self::Epoch(current, why) => (current, why),
        };
        let value = current.as_ref().and_then(|kv| serde_json::from_slice::<Value>(&kv.value).ok());
        (409, json!({
            "ok": false, "key": key, "error": why, "exists": current.is_some(),
            "mod_rev": current.map_or(0, |kv| kv.mod_revision), "value": value,
        }))
    }
}

fn validate(key: &str, lease: &HaWriterLease) -> Result<(), &'static str> {
    if (!lease.key.is_empty() && lease.key != key)
        || lease.epoch == 0 || lease.node.trim().is_empty()
        || (lease.addr.trim().is_empty() && lease.ip.trim().is_empty())
    {
        return Err("invalid lease identity");
    }
    Ok(())
}

/// Last instant for admission. A release shortens the existing grant and
/// cannot change its identity. Only a new epoch may follow expiry.
fn deadline(
    key: &str,
    prev: Option<&HaWriterLease>,
    next: &HaWriterLease,
    now: SystemTime,
) -> Result<SystemTime, &'static str> {
    validate(key, next)?;
    let issued = parse_rfc3339_utc(&next.updated_at).ok_or("invalid lease timestamp")?;
    let end = next.expiry().ok_or("invalid lease expiry")?;
    if let Some(old) = prev {
        validate(key, old)?;
        let old_end = old.expiry().ok_or("invalid previous expiry")?;
        if next.epoch < old.epoch {
            return Err("stale or regressive epoch");
        }
        if next.epoch == old.epoch {
            if old.node != next.node || old.addr != next.addr
                || (old.addr.is_empty() && old.ip != next.ip)
            {
                return Err("holder or address change requires a new epoch");
            }
            if now >= old_end || issued >= old_end {
                return Err("expired epoch cannot renew");
            }
            let updated = parse_rfc3339_utc(&old.updated_at).ok_or("invalid previous timestamp")?;
            if issued < updated {
                return Err("stale lease timestamp");
            }
            if end <= now && parse_rfc3339_utc(&next.expires_at).is_some_and(|t| t <= issued) {
                return Ok(old_end);
            }
            let cutoff = old_end.checked_sub(COMMIT_MARGIN).ok_or("no renewal window")?;
            if now >= cutoff || end <= now || end <= issued {
                return Err("renewal window closed");
            }
            return Ok(cutoff.min(end));
        }
        // A peer may observe fractional seconds even though we stop
        // renewing conservatively at the preceding second.
        let precise_end = parse_rfc3339_utc(&old.expires_at).ok_or("invalid previous expiry")?;
        if now < precise_end || issued < precise_end {
            return Err("unexpired lease cannot be preempted");
        }
    }
    if end <= now || end <= issued {
        return Err("expired grant");
    }
    Ok(end)
}

pub(super) async fn write(
    backend: &Arc<dyn StorageBackend>,
    node: &str,
    who: &str,
    operation: Write,
    body: &[u8],
) -> Result<Commit, Error> {
    let req: Value = serde_json::from_slice(body).map_err(|_| invalid("invalid JSON body"))?;
    let key = req["key"].as_str().ok_or_else(|| invalid("missing lease key"))?;
    validate_key(key)?;
    let val = req.get("value").ok_or_else(|| invalid("missing value"))?;
    let bytes = serde_json::to_vec(val).map_err(|_| invalid("invalid value"))?;
    let revision = match operation {
        Write::Create => None,
        Write::Compare => Some(req["expected_mod_rev"].as_i64()
            .ok_or_else(|| invalid("expected_mod_rev must be an integer"))?),
    };
    let proposal = Proposal { key, service: req["service"].as_str(), revision, bytes };
    let (rev, recorded) = apply(backend, node, who, proposal).await.map_err(|e| e.response(key))?;
    Ok(Commit {
        body: json!({"ok": true, "exists": true, "mod_rev": rev, "key": key, "value": val}),
        recorded,
    })
}

/// Validate the exact revision we modify. Preserve the original payload bytes
/// across native requests and return the winning record on a contested CAS.
pub(super) async fn apply(
    backend: &Arc<dyn StorageBackend>,
    node: &str,
    who: &str,
    proposal: Proposal<'_>,
) -> Result<(i64, bool), Reject> {
    let Proposal { key, service, revision, bytes } = proposal;
    let current = if let Some(rev) = revision {
        if rev <= 0 {
            return Err(Reject::Invalid("expected_mod_rev must be positive"));
        }
        let (_, kv) = backend.get(key, 0, false).await.map_err(Reject::Store)?;
        if kv.as_ref().map(|v| v.mod_revision) != Some(rev) {
            return Err(Reject::Conflict(kv));
        }
        kv
    } else {
        None
    };
    let previous = current.as_ref().and_then(|kv| serde_json::from_slice::<HaWriterLease>(&kv.value).ok());
    let next = serde_json::from_slice::<HaWriterLease>(&bytes).ok();
    let writer = matches!(key.rsplit('/').next(), Some("writer" | "master" | "leader"))
        || (!key.ends_with("/state") && (previous.is_some() || next.is_some()));
    let committed = if writer {
        let lease = next.as_ref().ok_or(Reject::Invalid("invalid writer lease"))?;
        if current.is_some() && previous.is_none() {
            return Err(Reject::Epoch(current, "invalid existing grant"));
        }
        let start = Instant::now();
        let now = SystemTime::now();
        let end = match deadline(key, previous.as_ref(), lease, now) {
            Ok(end) => end,
            Err(why) => return Err(Reject::Epoch(current, why)),
        };
        let until = end.duration_since(now).ok().and_then(|left| start.checked_add(left))
            .ok_or(Reject::Invalid("invalid lease deadline"))?;
        backend.compare_before(key, bytes, revision, until).await.map_err(Reject::Store)?
    } else if let Some(rev) = revision {
        // Companion state is revisioned data, never a writer grant.
        let (n, current, updated) = backend.update(key, bytes, rev, 0).await.map_err(Reject::Store)?;
        if !updated {
            return Err(Reject::Conflict(current));
        }
        Some(n)
    } else {
        match backend.create(key, bytes, 0).await {
            Ok(n) => Some(n),
            Err(BackendError::KeyExists) => None,
            Err(e) => return Err(Reject::Store(e)),
        }
    };
    let Some(rev) = committed else {
        let (_, kv) = backend.get(key, 0, false).await.map_err(Reject::Store)?;
        return Err(Reject::Conflict(kv));
    };
    let mut recorded = false;
    if let Some(lease) = next.filter(|_| writer) {
        let action = match previous {
            None => Some("grant"),
            Some(old) if lease.epoch == old.epoch => None,
            Some(old) if old.node == lease.node => Some("reacquire"),
            Some(_) => Some("takeover"),
        };
        if let Some(action) = action {
            let status = backend.role_status();
            let entry = StateLedgerEntry {
                timestamp_ms: now_timestamp_ms(),
                node_id: if status.node_id.is_empty() { node.into() } else { status.node_id },
                service: normalize_service_name(service, key),
                key: key.into(),
                action: action.into(),
                epoch: lease.epoch,
                owner: lease.node,
                addr: lease.addr,
                quorum_term: status.term,
                quorum_revision: rev,
                detail: format!("via {who}"),
            };
            if StateLedger::append(backend, entry).await.is_err() {
                // The CAS is durable. Do not report success or ask the caller
                // to replay a grant when its audit record is unconfirmed.
                return Err(Reject::Unconfirmed(rev));
            }
            recorded = true;
        }
    }
    Ok((rev, recorded))
}

#[cfg(test)]
mod tests {
    use super::*;
    use super::super::lease_coordinator::{system_time_to_rfc3339 as stamp, CANONICAL_PG_WRITER_KEY as KEY};
    use std::time::{Duration, UNIX_EPOCH};

    #[test]
    fn a_late_renewal_cannot_bridge_a_gap_or_spend_the_margin() {
        let expiry = UNIX_EPOCH + Duration::from_secs(1_800_000_000);
        let tick = Duration::from_nanos(1);
        let old = HaWriterLease {
            key: KEY.into(),
            node: "a".into(),
            addr: "192.0.2.1:5432".into(),
            ip: String::new(),
            arch: String::new(),
            epoch: 588,
            ttl_seconds: 300,
            updated_at: stamp(expiry - Duration::from_secs(300)),
            expires_at: stamp(expiry + tick),
        };
        let cutoff = expiry - COMMIT_MARGIN;
        let mut next = old.clone();
        next.updated_at = stamp(cutoff - tick);
        next.expires_at = stamp(expiry + Duration::from_secs(297));
        let check = |lease: &HaWriterLease, now| deadline(KEY, Some(&old), lease, now);
        assert_eq!(check(&next, cutoff - tick), Ok(cutoff));
        for now in [cutoff, expiry, expiry + Duration::from_secs(32)] {
            assert!(check(&next, now).is_err());
        }
        next.updated_at = stamp(expiry + Duration::from_secs(32));
        assert!(check(&next, expiry + Duration::from_secs(32)).is_err());
        next.epoch += 1;
        // The early conservative stop on renewals cannot preempt a peer
        // which still recognizes the final fraction of the old second.
        next.updated_at = stamp(expiry);
        assert!(check(&next, expiry).is_err());
        next.updated_at = stamp(expiry + tick);
        assert!(check(&next, expiry + tick).is_ok());
        next.key = "/hanzo/ha/kv/master".into();
        assert!(check(&next, expiry + tick).is_err());
    }
}
