//! `hanzod ha-seed`: turn an existing, stopped store into the initial state of
//! a Raft member.
//!
//! The store already holds the cluster's data; Raft needs to know that data is
//! "everything up to log index 1 of term 1" under a given membership. Every
//! member must be seeded with identical arguments from stores that hold
//! identical data, or the members would disagree about history. The command
//! therefore reports a content digest and writes NOTHING unless `--apply` is
//! given. It refuses a store that is open elsewhere, one that already carries
//! Raft state, and `--apply` without `--expect-digest` matching the store.

use std::collections::BTreeSet;
use std::path::PathBuf;

use openraft::alias::{LogIdOf, StoredMembershipOf};
use openraft::{EmptyNode, LogId, Membership};

use super::keys;
use super::machine::Applied;
use super::types::TypeConfig;
use crate::ha::store::MvccStore;
use crate::ha::zapdb_store::RaftWrite;

/// Seed position: all existing data is "applied" at this log id. Term 0 so
/// the first election (term 1) is strictly above it; a seed at term 1 with no
/// stored vote panics the leader (found by the seeded-cluster test).
const SEED_TERM: u64 = 0;
const SEED_INDEX: u64 = 1;

pub struct Report {
    pub revision: i64,
    pub compact_revision: i64,
    pub keys: usize,
    pub digest: u64,
}

/// FNV-1a over every live key and its MVCC metadata, in key order.
fn digest(store: &MvccStore) -> Result<(usize, u64), String> {
    let (_, kvs) = store.list("", "", 0, 0, false).map_err(|e| e.to_string())?;
    let mut h: u64 = 0xcbf2_9ce4_8422_2325;
    let mut eat = |b: &[u8]| {
        for x in b {
            h ^= u64::from(*x);
            h = h.wrapping_mul(0x0000_0100_0000_01b3);
        }
    };
    for kv in &kvs {
        eat(&(kv.key.len() as u64).to_le_bytes());
        eat(kv.key.as_bytes());
        eat(&(kv.value.len() as u64).to_le_bytes());
        eat(&kv.value);
        for n in [kv.create_revision, kv.mod_revision, kv.version, kv.lease] {
            eat(&n.to_le_bytes());
        }
    }
    Ok((kvs.len(), h))
}

pub fn inspect(dir: &std::path::Path) -> Result<(std::sync::Arc<MvccStore>, Report), String> {
    let store = MvccStore::open(dir, true).map_err(|e| format!("{}: {e} (is hanzod still running?)", dir.display()))?;
    let (keys, digest) = digest(&store)?;
    let report = Report {
        revision: store.current_revision(),
        compact_revision: store.compact_revision(),
        keys,
        digest,
    };
    Ok((store, report))
}

pub fn plan(members: &[u64]) -> Result<RaftWrite, String> {
    let set: BTreeSet<u64> = members.iter().copied().collect();
    if set.len() < 3 || set.len() % 2 == 0 {
        return Err("members must be an odd number, at least three".into());
    }
    let log_id: LogIdOf<TypeConfig> = LogId::new_term_index(SEED_TERM, SEED_INDEX);
    let mem = Membership::<u64, EmptyNode>::new_with_defaults(
        vec![set.clone()],
        set.iter().copied(),
    );
    let applied = Applied {
        last_applied: Some(log_id),
        membership: StoredMembershipOf::<TypeConfig>::new(Some(log_id), mem),
    };
    let enc = |v: &dyn erased::Ser| v.to_json();
    Ok(RaftWrite {
        puts: vec![
            (keys::APPLIED.to_vec(), enc(&applied).map_err(|e| e.to_string())?),
            (keys::PURGED.to_vec(), enc(&log_id).map_err(|e| e.to_string())?),
            (keys::COMMITTED.to_vec(), enc(&log_id).map_err(|e| e.to_string())?),
        ],
        ..Default::default()
    })
}

mod erased {
    pub trait Ser {
        fn to_json(&self) -> Result<Vec<u8>, serde_json::Error>;
    }
    impl<T: serde::Serialize> Ser for T {
        fn to_json(&self) -> Result<Vec<u8>, serde_json::Error> {
            serde_json::to_vec(self)
        }
    }
}

fn usage() -> i32 {
    eprintln!("usage: hanzod ha-seed --dir <store dir> --members 1,2,3 [--expect-digest <hex>] [--apply]");
    2
}

pub fn run(args: &[String]) -> i32 {
    let (mut dir, mut members, mut expect, mut apply) = (None::<PathBuf>, None::<Vec<u64>>, None::<u64>, false);
    let mut it = args.iter();
    while let Some(a) = it.next() {
        match a.as_str() {
            "--dir" => dir = it.next().map(PathBuf::from),
            "--members" => {
                members = it
                    .next()
                    .map(|s| s.split(',').map(|p| p.trim().parse::<u64>()).collect::<Result<Vec<_>, _>>())
                    .and_then(Result::ok)
            }
            "--expect-digest" => expect = it.next().and_then(|s| u64::from_str_radix(s.trim_start_matches("0x"), 16).ok()),
            "--apply" => apply = true,
            _ => return usage(),
        }
    }
    let (Some(dir), Some(members)) = (dir, members) else { return usage() };
    let write = match plan(&members) {
        Ok(w) => w,
        Err(e) => {
            eprintln!("ha-seed: {e}");
            return 2;
        }
    };
    let (store, r) = match inspect(&dir) {
        Ok(x) => x,
        Err(e) => {
            eprintln!("ha-seed: {e}");
            return 1;
        }
    };
    println!(
        "store {}: revision {} compact {} keys {} digest {:016x}",
        dir.display(),
        r.revision,
        r.compact_revision,
        r.keys,
        r.digest
    );
    if store.wal().raft_get(keys::APPLIED).ok().flatten().is_some() {
        eprintln!("ha-seed: this store already carries Raft state; refusing to seed it again");
        return 1;
    }
    println!(
        "would seed: applied=(term {SEED_TERM}, index {SEED_INDEX}) members={members:?}; nothing written{}",
        if apply { "" } else { " (dry run; pass --apply)" }
    );
    if !apply {
        return 0;
    }
    match expect {
        Some(d) if d == r.digest => {}
        Some(d) => {
            eprintln!("ha-seed: digest {:016x} does not match --expect-digest {d:016x}; refusing", r.digest);
            return 1;
        }
        None => {
            eprintln!("ha-seed: --apply needs --expect-digest, the digest all three stores agreed on");
            return 2;
        }
    }
    if let Err(e) = store.wal().raft_commit_durable(&write) {
        eprintln!("ha-seed: write failed: {e}");
        return 1;
    }
    println!("seeded");
    0
}
