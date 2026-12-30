// Copyright (C) 2026, Hanzo AI, Inc. All rights reserved.
// SPDX-License-Identifier: BSD-3-Clause-Eco

//! Immutable, SHA-256 hash-chained Quasar state ledger persisted in `StorageBackend`.
//!
//! Every committed HA writer/leader state transition is appended as an immutable
//! block at `/hanzo/ha/ledger/blocks/<20-digit-zero-padded-height>` using
//! create-only semantics (`StorageBackend::create`), with the tip tracked at
//! `/hanzo/ha/ledger/head`.
//!
//! Block keys are never overwritten and never removed by MVCC compaction. Any
//! missing block, mutated field, broken parent link, or mismatched state root
//! fails verification closed.

use crate::ha::backend::{BackendError, StorageBackend};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

pub const LEDGER_PREFIX: &str = "/hanzo/ha/ledger/";
pub const LEDGER_BLOCKS_PREFIX: &str = "/hanzo/ha/ledger/blocks/";
pub const LEDGER_BLOCKS_END: &str = "/hanzo/ha/ledger/blocks0";
pub const LEDGER_HEAD_KEY: &str = "/hanzo/ha/ledger/head";
pub const GENESIS_PREV_HASH: &str =
    "0000000000000000000000000000000000000000000000000000000000000000";

const MAX_APPEND_RETRIES: usize = 16;

/// Canonical storage key for a ledger block at `height` (1-indexed, 20-digit zero-padded).
pub fn block_key(height: u64) -> String {
    format!("{LEDGER_BLOCKS_PREFIX}{height:020}")
}

fn parse_block_height_key(key: &str) -> Option<u64> {
    let suffix = key.strip_prefix(LEDGER_BLOCKS_PREFIX)?;
    if suffix.len() != 20 || !suffix.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    suffix.parse::<u64>().ok().filter(|&h| h > 0)
}

fn sha256_hex(bytes: &[u8]) -> String {
    Sha256::digest(bytes)
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

pub fn now_timestamp_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as u64
}

/// Active committed authority for a single HA lease key.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct CommittedServiceState {
    #[serde(alias = "domain")]
    pub service: String,
    pub epoch: u64,
    pub owner: String,
    pub addr: String,
}

/// Input entry appended to the immutable Quasar state ledger.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct StateLedgerEntry {
    pub timestamp_ms: u64,
    pub node_id: String,
    #[serde(alias = "domain")]
    pub service: String,
    pub key: String,
    pub action: String,
    pub epoch: u64,
    pub owner: String,
    pub addr: String,
    pub quorum_term: u64,
    pub quorum_revision: i64,
    pub detail: String,
}

/// One immutable, SHA-256 hash-chained ledger block.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct StateLedgerBlock {
    pub height: u64,
    pub prev_hash: String,
    pub timestamp_ms: u64,
    pub node_id: String,
    #[serde(alias = "domain")]
    pub service: String,
    pub key: String,
    pub action: String,
    pub epoch: u64,
    pub owner: String,
    pub addr: String,
    pub quorum_term: u64,
    pub quorum_revision: i64,
    pub detail: String,
    pub state_root: String,
    pub block_hash: String,
}

#[derive(Serialize)]
struct CanonicalBlockHeader<'a> {
    height: u64,
    prev_hash: &'a str,
    timestamp_ms: u64,
    node_id: &'a str,
    service: &'a str,
    key: &'a str,
    action: &'a str,
    epoch: u64,
    owner: &'a str,
    addr: &'a str,
    quorum_term: u64,
    quorum_revision: i64,
    detail: &'a str,
    state_root: &'a str,
}

#[derive(Serialize)]
struct LegacyCommittedDomainState<'a> {
    domain: &'a str,
    epoch: u64,
    owner: &'a str,
    addr: &'a str,
}

#[derive(Serialize)]
struct LegacyCanonicalBlockHeader<'a> {
    height: u64,
    prev_hash: &'a str,
    timestamp_ms: u64,
    node_id: &'a str,
    domain: &'a str,
    key: &'a str,
    action: &'a str,
    epoch: u64,
    owner: &'a str,
    addr: &'a str,
    quorum_term: u64,
    quorum_revision: i64,
    detail: &'a str,
    state_root: &'a str,
}

/// Persisted tip record at `/hanzo/ha/ledger/head`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct StateLedgerHead {
    pub height: u64,
    pub head_hash: String,
    pub state_root: String,
    pub timestamp_ms: u64,
    #[serde(alias = "domains")]
    pub services: BTreeMap<String, CommittedServiceState>,
}

/// Expiration receipts that conflicted with the immediately preceding
/// recorded owner. Expose only aggregate locations, never owner metadata.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct StaleExpirations {
    pub count: u64,
    pub first_height: u64,
    pub last_height: u64,
}

/// Result of verifying the complete state ledger chain from genesis to head.
/// Validity denotes integrity of the historical bytes and replayed roots.
/// A valid chain can still contain pre-upgrade ordering inconsistencies.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct LedgerVerifyReport {
    pub valid: bool,
    pub height: u64,
    pub head_hash: String,
    pub state_root: String,
    pub verified_blocks: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stale_expirations: Option<StaleExpirations>,
}

/// Current committed network HA state across all active services.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct LedgerStateSnapshot {
    pub height: u64,
    pub head_hash: String,
    pub state_root: String,
    #[serde(alias = "domains")]
    pub services: BTreeMap<String, CommittedServiceState>,
}

/// Canonical logical cloud services tracked for public on-chain visibility.
pub const CANONICAL_LOGICAL_SERVICES: &[&str] = &[
    "sql",
    "kv",
    "s3",
    "pubsub",
    "datastore",
    "mpc",
    "cloud",
    "ingress",
    "zt",
    "enso",
    "zen",
];

/// Reserved top-level metadata keys on [`PublicStateSnapshot`]. No service
/// entry may reuse any of these names when flattened onto `ha`.
pub const RESERVED_PUBLIC_STATE_KEYS: &[&str] = &[
    "height",
    "head_hash",
    "state_root",
    "public_state_hash",
    "quorum_term",
    "has_quorum",
    "committee_members_alive",
    "quorum_threshold",
];

/// Reports whether `name` collides with a reserved top-level `ha` metadata key.
pub fn is_reserved_ha_field(name: &str) -> bool {
    RESERVED_PUBLIC_STATE_KEYS.contains(&name)
}

/// Public, IP-free representation of one HA service's committed authority.
/// Never carries network addresses, private LAN IPs, or internal hostnames.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct PublicServiceState {
    pub service: String,
    pub epoch: u64,
    pub owner_id: String,
}

/// Public, sanitized Quasar HA state commitment safe for on-chain anchoring
/// and public blockchain/explorer RPC queries.
///
/// Active service leases are flattened directly onto this object (`ha.kv`,
/// `ha.sql`, `ha.pubsub`, `ha.s3`, `ha.datastore`, ...).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct PublicStateSnapshot {
    pub height: u64,
    pub head_hash: String,
    pub state_root: String,
    pub public_state_hash: String,
    pub quorum_term: u64,
    pub has_quorum: bool,
    pub committee_members_alive: usize,
    pub quorum_threshold: u32,
    #[serde(flatten)]
    pub services: BTreeMap<String, PublicServiceState>,
}

/// Map an internal HA node identifier to a public, non-identifying logical ID.
/// 20-byte hex ML-DSA-65 `NodeId`s are preserved in lowercase hex; internal
/// hostnames or IPs are one-way prefixed-SHA-256 hashed so private topology
/// never leaks onto public chains.
pub fn sanitize_public_node_id(raw: &str) -> String {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return "none".to_string();
    }
    let hex_candidate = trimmed.strip_prefix("0x").unwrap_or(trimmed);
    if hex_candidate.len() == 40 && hex_candidate.bytes().all(|b| b.is_ascii_hexdigit()) {
        return hex_candidate.to_ascii_lowercase();
    }
    let mut h = Sha256::new();
    h.update(b"hanzo-public-node-v1:");
    h.update(trimmed.as_bytes());
    let digest: String = h.finalize().iter().map(|b| format!("{b:02x}")).collect();
    format!("node-{}", &digest[..16])
}

/// Normalize an internal HA service name to its canonical public logical service name.
pub fn canonical_service_name(service: &str) -> String {
    let lowered = service.trim().to_ascii_lowercase();
    let base = lowered
        .strip_prefix("data.")
        .or_else(|| lowered.strip_prefix("service."))
        .unwrap_or(&lowered);
    match base {
        "pg" | "postgres" | "postgresql" => "sql".to_string(),
        "redis" | "valkey" => "kv".to_string(),
        "clickhouse" | "ch" => "datastore".to_string(),
        other => other.to_string(),
    }
}

/// Compute the deterministic SHA-256 state root over the sorted map of active
/// `key -> {service, epoch, owner, addr}`.
pub fn compute_state_root(services: &BTreeMap<String, CommittedServiceState>) -> String {
    let encoded = serde_json::to_vec(services)
        .expect("BTreeMap<String, CommittedServiceState> serialization cannot fail");
    sha256_hex(&encoded)
}

/// Compute the pre-#151 SHA-256 state root where each map value serialized
/// `domain` instead of `service`. Used read-only when verifying immutable
/// historical blocks persisted before the schema rename.
fn compute_legacy_state_root(services: &BTreeMap<String, CommittedServiceState>) -> String {
    let legacy: BTreeMap<&str, LegacyCommittedDomainState<'_>> = services
        .iter()
        .map(|(k, v)| {
            (
                k.as_str(),
                LegacyCommittedDomainState {
                    domain: &v.service,
                    epoch: v.epoch,
                    owner: &v.owner,
                    addr: &v.addr,
                },
            )
        })
        .collect();
    let encoded = serde_json::to_vec(&legacy)
        .expect("BTreeMap<&str, LegacyCommittedDomainState> serialization cannot fail");
    sha256_hex(&encoded)
}

/// Compute the canonical SHA-256 block hash over all header fields excluding `block_hash`.
pub fn compute_block_hash(block: &StateLedgerBlock) -> String {
    let header = CanonicalBlockHeader {
        height: block.height,
        prev_hash: &block.prev_hash,
        timestamp_ms: block.timestamp_ms,
        node_id: &block.node_id,
        service: &block.service,
        key: &block.key,
        action: &block.action,
        epoch: block.epoch,
        owner: &block.owner,
        addr: &block.addr,
        quorum_term: block.quorum_term,
        quorum_revision: block.quorum_revision,
        detail: &block.detail,
        state_root: &block.state_root,
    };
    let encoded = serde_json::to_vec(&header).expect("CanonicalBlockHeader serialization cannot fail");
    sha256_hex(&encoded)
}

/// Compute the pre-#151 SHA-256 block hash where the header field was named `domain`.
fn compute_legacy_block_hash(block: &StateLedgerBlock) -> String {
    let header = LegacyCanonicalBlockHeader {
        height: block.height,
        prev_hash: &block.prev_hash,
        timestamp_ms: block.timestamp_ms,
        node_id: &block.node_id,
        domain: &block.service,
        key: &block.key,
        action: &block.action,
        epoch: block.epoch,
        owner: &block.owner,
        addr: &block.addr,
        quorum_term: block.quorum_term,
        quorum_revision: block.quorum_revision,
        detail: &block.detail,
        state_root: &block.state_root,
    };
    let encoded = serde_json::to_vec(&header)
        .expect("LegacyCanonicalBlockHeader serialization cannot fail");
    sha256_hex(&encoded)
}

/// Verify a committed block's `state_root` and `block_hash` strictly fail-closed.
/// Accepts either canonical (`service`) or legacy pre-#151 (`domain`) encodings,
/// requiring both hashes on a block to belong to the same encoding.
fn verify_block_integrity(
    block: &StateLedgerBlock,
    services: &BTreeMap<String, CommittedServiceState>,
) -> Result<(), String> {
    let expected_root = compute_state_root(services);
    let expected_hash = compute_block_hash(block);
    if block.state_root == expected_root && block.block_hash == expected_hash {
        return Ok(());
    }
    let legacy_root = compute_legacy_state_root(services);
    let legacy_hash = compute_legacy_block_hash(block);
    if block.state_root == legacy_root && block.block_hash == legacy_hash {
        return Ok(());
    }
    if block.state_root != expected_root && block.state_root != legacy_root {
        return Err(format!(
            "state_root mismatch at height {}: expected {expected_root}, got {}",
            block.height, block.state_root
        ));
    }
    Err(format!(
        "block_hash mismatch at height {}: expected {expected_hash}, got {}",
        block.height, block.block_hash
    ))
}

fn conflicts_with_owner(
    services: &BTreeMap<String, CommittedServiceState>,
    key: &str,
    owner: &str,
    epoch: u64,
) -> bool {
    services.get(key).is_some_and(|s| s.epoch != epoch || s.owner != owner)
}

/// Deterministic state transition function applied identically during `append` and `verify`.
fn apply_transition(
    services: &mut BTreeMap<String, CommittedServiceState>,
    key: &str,
    service: &str,
    action: &str,
    epoch: u64,
    owner: &str,
    addr: &str,
) {
    if key.is_empty() {
        return;
    }
    match action {
        "grant" | "renew" | "reacquire" | "takeover" | "membership" => {
            services.insert(
                key.to_string(),
                CommittedServiceState {
                    service: service.to_string(),
                    epoch,
                    owner: owner.to_string(),
                    addr: addr.to_string(),
                },
            );
        }
        "expired" | "fence" => {
            services.remove(key);
        }
        // "withheld" keeps existing unexpired lease state intact until expiry or takeover.
        _ => {}
    }
}

/// Immutable Quasar blockchain state ledger backed by `StorageBackend`.
pub struct StateLedger;

pub(super) type LedgerHeadRead = (i64, Option<(i64, StateLedgerHead)>);

impl StateLedger {
    /// Write a pre-built block with strict create-only semantics.
    /// Existing heights can NEVER be overwritten.
    pub async fn write_block_immutable(
        backend: &Arc<dyn StorageBackend>,
        block: &StateLedgerBlock,
    ) -> Result<i64, String> {
        if block.height == 0 {
            return Err("ledger block height must be >= 1".into());
        }
        let key = block_key(block.height);
        let payload = serde_json::to_vec(block).map_err(|e| format!("marshal ledger block: {e}"))?;
        match backend.create(&key, payload, 0).await {
            Ok(rev) => Ok(rev),
            Err(BackendError::KeyExists) => Err(format!(
                "immutable ledger block at height {} already exists",
                block.height
            )),
            Err(e) => Err(format!("write ledger block {}: {e}", block.height)),
        }
    }

    pub(super) async fn read_head(
        backend: &Arc<dyn StorageBackend>,
    ) -> Result<LedgerHeadRead, String> {
        let (cur_rev, kv) = backend
            .get(LEDGER_HEAD_KEY, 0, false)
            .await
            .map_err(|e| format!("read ledger head: {e}"))?;
        match kv {
            None => Ok((cur_rev, None)),
            Some(kv) => {
                let head: StateLedgerHead = serde_json::from_slice(&kv.value)
                    .map_err(|e| format!("corrupt ledger head: {e}"))?;
                Ok((cur_rev, Some((kv.mod_revision, head))))
            }
        }
    }

    async fn persist_head(
        backend: &Arc<dyn StorageBackend>,
        head_rev: Option<i64>,
        new_head: &StateLedgerHead,
    ) -> Result<(), String> {
        let payload =
            serde_json::to_vec(new_head).map_err(|e| format!("marshal ledger head: {e}"))?;
        match head_rev {
            None => match backend.create(LEDGER_HEAD_KEY, payload, 0).await {
                Ok(_) => return Ok(()),
                Err(BackendError::KeyExists) => {}
                Err(e) => return Err(format!("create ledger head: {e}")),
            },
            Some(rev) => match backend.update(LEDGER_HEAD_KEY, payload, rev, 0).await {
                Ok((_, _, true)) => return Ok(()),
                Ok((_, _, false)) => {}
                Err(e) => return Err(format!("update ledger head: {e}")),
            },
        }

        // CAS retry so a concurrent append never regresses head to a lower height.
        for _ in 0..MAX_APPEND_RETRIES {
            let (_, current) = Self::read_head(backend).await?;
            match current {
                None => {
                    let payload = serde_json::to_vec(new_head)
                        .map_err(|e| format!("marshal ledger head: {e}"))?;
                    match backend.create(LEDGER_HEAD_KEY, payload, 0).await {
                        Ok(_) => return Ok(()),
                        Err(BackendError::KeyExists) => continue,
                        Err(e) => return Err(format!("create ledger head: {e}")),
                    }
                }
                Some((_, existing)) if existing.height >= new_head.height => return Ok(()),
                Some((rev, _)) => {
                    let payload = serde_json::to_vec(new_head)
                        .map_err(|e| format!("marshal ledger head: {e}"))?;
                    match backend.update(LEDGER_HEAD_KEY, payload, rev, 0).await {
                        Ok((_, _, true)) => return Ok(()),
                        Ok((_, _, false)) => continue,
                        Err(e) => return Err(format!("update ledger head: {e}")),
                    }
                }
            }
        }
        Err("failed to advance ledger head after retries".into())
    }

    /// Append a new state transition block to the immutable hash chain and
    /// atomically advance `/hanzo/ha/ledger/head`.
    pub async fn append(
        backend: &Arc<dyn StorageBackend>,
        entry: StateLedgerEntry,
    ) -> Result<StateLedgerBlock, String> {
        Self::append_with_head(backend, entry, || Self::read_head(backend)).await
    }

    // An elector reporting expiry must revalidate its observation against
    // each new head. Only this preflight may time out. Once creation starts,
    // let the durable mutation and any contested-head repair settle.
    pub(super) async fn append_with_head<F>(
        backend: &Arc<dyn StorageBackend>,
        entry: StateLedgerEntry,
        read_head: impl Fn() -> F,
    ) -> Result<StateLedgerBlock, String>
    where
        F: std::future::Future<Output = Result<LedgerHeadRead, String>>,
    {
        for _ in 0..MAX_APPEND_RETRIES {
            let (cur_rev, head_opt) = read_head().await?;
            let (head_rev, prev_height, prev_hash, mut services) = match head_opt {
                None => (None, 0u64, GENESIS_PREV_HASH.to_string(), BTreeMap::new()),
                Some((rev, head)) => (Some(rev), head.height, head.head_hash, head.services),
            };

            // Check every proposed append, including retries after another
            // writer won this height. Leave immutable replay and repair alone.
            if entry.action == "expired"
                && conflicts_with_owner(&services, &entry.key, &entry.owner, entry.epoch)
            {
                return Err("expiry no longer matches ledger owner".into());
            }

            let next_height = prev_height
                .checked_add(1)
                .ok_or_else(|| "ledger height overflow".to_string())?;
            let timestamp_ms = if entry.timestamp_ms == 0 {
                now_timestamp_ms()
            } else {
                entry.timestamp_ms
            };
            let (mut quorum_term, mut quorum_revision) = (entry.quorum_term, entry.quorum_revision);
            if quorum_term == 0 || quorum_revision == 0 {
                let (term, revision) = backend.ledger_position();
                if quorum_term == 0 {
                    quorum_term = term;
                }
                if quorum_revision == 0 {
                    quorum_revision = cur_rev.max(revision);
                }
            }

            apply_transition(
                &mut services,
                &entry.key,
                &entry.service,
                &entry.action,
                entry.epoch,
                &entry.owner,
                &entry.addr,
            );
            let state_root = compute_state_root(&services);

            let mut block = StateLedgerBlock {
                height: next_height,
                prev_hash: prev_hash.clone(),
                timestamp_ms,
                node_id: entry.node_id.clone(),
                service: entry.service.clone(),
                key: entry.key.clone(),
                action: entry.action.clone(),
                epoch: entry.epoch,
                owner: entry.owner.clone(),
                addr: entry.addr.clone(),
                quorum_term,
                quorum_revision,
                detail: entry.detail.clone(),
                state_root: state_root.clone(),
                block_hash: String::new(),
            };
            block.block_hash = compute_block_hash(&block);

            let key = block_key(next_height);
            let payload =
                serde_json::to_vec(&block).map_err(|e| format!("marshal ledger block: {e}"))?;
            match backend.create(&key, payload, 0).await {
                Ok(_) => {
                    let new_head = StateLedgerHead {
                        height: block.height,
                        head_hash: block.block_hash.clone(),
                        state_root,
                        timestamp_ms: block.timestamp_ms,
                        services,
                    };
                    Self::persist_head(backend, head_rev, &new_head).await?;
                    return Ok(block);
                }
                Err(BackendError::KeyExists) => {
                    // Either another concurrent writer claimed `next_height`, or a prior writer
                    // crashed between creating `next_height` and updating `/hanzo/ha/ledger/head`.
                    // If head has not caught up yet, verify the committed block at `next_height`
                    // and recover head before retrying at `next_height + 1`.
                    let (_, existing_kv) = backend
                        .get(&key, 0, false)
                        .await
                        .map_err(|e| format!("read contested ledger block {next_height}: {e}"))?;
                    if let Some(existing_kv) = existing_kv {
                        let existing: StateLedgerBlock = serde_json::from_slice(&existing_kv.value)
                            .map_err(|e| format!("corrupt ledger block {next_height}: {e}"))?;
                        if existing.height != next_height || existing.prev_hash != prev_hash {
                            return Err(format!(
                                "ledger fork or corruption at height {next_height}: expected prev_hash {prev_hash}, got {}",
                                existing.prev_hash
                            ));
                        }
                        let mut recovered_services = match Self::read_head(backend).await?.1 {
                            Some((_, h)) if h.height >= next_height => continue,
                            Some((_, h)) => h.services,
                            None => BTreeMap::new(),
                        };
                        apply_transition(
                            &mut recovered_services,
                            &existing.key,
                            &existing.service,
                            &existing.action,
                            existing.epoch,
                            &existing.owner,
                            &existing.addr,
                        );
                        verify_block_integrity(&existing, &recovered_services)?;
                        let recovered_head = StateLedgerHead {
                            height: existing.height,
                            head_hash: existing.block_hash,
                            state_root: existing.state_root,
                            timestamp_ms: existing.timestamp_ms,
                            services: recovered_services,
                        };
                        Self::persist_head(backend, head_rev, &recovered_head).await?;
                    }
                    continue;
                }
                Err(e) => return Err(format!("append ledger block {next_height}: {e}")),
            }
        }

        Err(format!(
            "failed to append ledger block after {MAX_APPEND_RETRIES} contention retries"
        ))
    }

    /// Verify every block from genesis (`height = 1`) through `head`, recomputing
    /// `prev_hash`, `state_root`, and `block_hash`. Fails closed if any block is
    /// missing, extra, altered, or unlinked.
    pub async fn verify(backend: &Arc<dyn StorageBackend>) -> Result<LedgerVerifyReport, String> {
        let (_, head_opt) = Self::read_head(backend).await?;
        let (_, raw_blocks) = backend
            .list(LEDGER_BLOCKS_PREFIX, LEDGER_BLOCKS_END, 0, 0, false)
            .await
            .map_err(|e| format!("list ledger blocks: {e}"))?;

        let Some((_, head)) = head_opt else {
            if !raw_blocks.is_empty() {
                return Err(format!(
                    "ledger head missing while {} block(s) exist",
                    raw_blocks.len()
                ));
            }
            return Ok(LedgerVerifyReport {
                valid: true,
                height: 0,
                head_hash: GENESIS_PREV_HASH.to_string(),
                state_root: compute_state_root(&BTreeMap::new()),
                verified_blocks: 0,
                stale_expirations: None,
            });
        };

        if head.height == 0 {
            if !raw_blocks.is_empty() {
                return Err(format!(
                    "ledger head height is 0 while {} block(s) exist",
                    raw_blocks.len()
                ));
            }
            let empty_root = compute_state_root(&BTreeMap::new());
            if head.head_hash != GENESIS_PREV_HASH || head.state_root != empty_root || !head.services.is_empty() {
                return Err("corrupt genesis ledger head".into());
            }
            return Ok(LedgerVerifyReport {
                valid: true,
                height: 0,
                head_hash: head.head_hash,
                state_root: head.state_root,
                verified_blocks: 0,
                stale_expirations: None,
            });
        }

        let mut blocks_by_height: BTreeMap<u64, StateLedgerBlock> = BTreeMap::new();
        for kv in raw_blocks {
            let key_height = parse_block_height_key(&kv.key)
                .ok_or_else(|| format!("malformed ledger block key {:?}", kv.key))?;
            if key_height > head.height {
                return Err(format!(
                    "unexpected ledger block at height {key_height} above head height {}",
                    head.height
                ));
            }
            let block: StateLedgerBlock = serde_json::from_slice(&kv.value)
                .map_err(|e| format!("corrupt ledger block at height {key_height}: {e}"))?;
            if block.height != key_height {
                return Err(format!(
                    "ledger block height mismatch: key {key_height} carries block height {}",
                    block.height
                ));
            }
            blocks_by_height.insert(key_height, block);
        }

        let mut expected_prev = GENESIS_PREV_HASH.to_string();
        let mut last_state_root = compute_state_root(&BTreeMap::new());
        let mut services: BTreeMap<String, CommittedServiceState> = BTreeMap::new();

        let mut stale_expirations: Option<StaleExpirations> = None;
        for h in 1..=head.height {
            let block = blocks_by_height
                .get(&h)
                .ok_or_else(|| format!("missing ledger block at height {h}"))?;
            if block.prev_hash != expected_prev {
                return Err(format!(
                    "broken prev_hash at height {h}: expected {expected_prev}, got {}",
                    block.prev_hash
                ));
            }
            // Diagnose against the state BEFORE this historical block, but
            // replay the original transition exactly to verify its root.
            if block.action == "expired"
                && conflicts_with_owner(&services, &block.key, &block.owner, block.epoch)
            {
                let issues = stale_expirations.get_or_insert(StaleExpirations {
                    count: 0,
                    first_height: h,
                    last_height: h,
                });
                issues.count += 1;
                issues.last_height = h;
            }
            apply_transition(
                &mut services,
                &block.key,
                &block.service,
                &block.action,
                block.epoch,
                &block.owner,
                &block.addr,
            );
            verify_block_integrity(block, &services)?;
            expected_prev = block.block_hash.clone();
            last_state_root = block.state_root.clone();
        }

        if head.head_hash != expected_prev {
            return Err(format!(
                "ledger head_hash mismatch: expected {expected_prev}, got {}",
                head.head_hash
            ));
        }
        if head.state_root != last_state_root {
            return Err(format!(
                "ledger head state_root mismatch: expected {last_state_root}, got {}",
                head.state_root
            ));
        }
        if head.services != services {
            return Err("ledger head services diverge from replayed block state".into());
        }

        Ok(LedgerVerifyReport {
            valid: true,
            height: head.height,
            head_hash: head.head_hash,
            state_root: head.state_root,
            verified_blocks: head.height,
            stale_expirations,
        })
    }

    /// List ledger blocks starting from `from_height` (1-indexed), up to `limit`
    /// blocks (`0` means unbounded).
    pub async fn list(
        backend: &Arc<dyn StorageBackend>,
        from_height: u64,
        limit: usize,
    ) -> Result<Vec<StateLedgerBlock>, String> {
        let start_key = block_key(from_height.max(1));
        let (_, kvs) = backend
            .list(&start_key, LEDGER_BLOCKS_END, limit as i64, 0, false)
            .await
            .map_err(|e| format!("list ledger blocks: {e}"))?;
        let mut out = Vec::with_capacity(kvs.len());
        for kv in kvs {
            let block: StateLedgerBlock = serde_json::from_slice(&kv.value)
                .map_err(|e| format!("corrupt ledger block {:?}: {e}", kv.key))?;
            out.push(block);
        }
        Ok(out)
    }

    /// Return the current committed HA network state snapshot across all services.
    pub async fn current_state(
        backend: &Arc<dyn StorageBackend>,
    ) -> Result<LedgerStateSnapshot, String> {
        let (_, head_opt) = Self::read_head(backend).await?;
        match head_opt {
            None => Ok(LedgerStateSnapshot {
                height: 0,
                head_hash: GENESIS_PREV_HASH.to_string(),
                state_root: compute_state_root(&BTreeMap::new()),
                services: BTreeMap::new(),
            }),
            Some((_, head)) => Ok(LedgerStateSnapshot {
                height: head.height,
                head_hash: head.head_hash,
                state_root: head.state_root,
                services: head.services,
            }),
        }
    }

    /// Build a strictly sanitized public Quasar HA state commitment suitable
    /// for on-chain anchoring and public explorer/RPC display. Strips all
    /// private LAN IPs (`addr`) and internal hostnames (`owner`/`node_id`),
    /// and flattens active services directly onto the `ha` object.
    pub async fn public_snapshot(
        backend: &Arc<dyn StorageBackend>,
        quorum_term: u64,
        has_quorum: bool,
        committee_members_alive: usize,
        quorum_threshold: u32,
    ) -> Result<PublicStateSnapshot, String> {
        let snap = Self::current_state(backend).await?;
        let mut services: BTreeMap<String, PublicServiceState> = BTreeMap::new();
        for s in snap.services.values() {
            let service = canonical_service_name(&s.service);
            if service.is_empty() || is_reserved_ha_field(&service) {
                continue;
            }
            services.insert(
                service.clone(),
                PublicServiceState {
                    service,
                    epoch: s.epoch,
                    owner_id: sanitize_public_node_id(&s.owner),
                },
            );
        }
        let encoded =
            serde_json::to_vec(&(&snap.height, &snap.head_hash, &snap.state_root, &services))
                .map_err(|e| format!("marshal public state: {e}"))?;
        let public_state_hash = sha256_hex(&encoded);
        Ok(PublicStateSnapshot {
            height: snap.height,
            head_hash: snap.head_hash,
            state_root: snap.state_root,
            public_state_hash,
            quorum_term,
            has_quorum,
            committee_members_alive,
            quorum_threshold,
            services,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ha::cluster::{QuasarBackend, QuasarConfig};
    use std::time::Duration;

    async fn open_quasar(dir: &std::path::Path) -> Arc<dyn StorageBackend> {
        let cfg = QuasarConfig {
            data_dir: dir.to_path_buf(),
            node_id: "ledger-node-a".into(),
            listen_addr: String::new(),
            advertise_addr: String::new(),
            peers: Vec::new(),
            quorum: 1,
            heartbeat_interval: Duration::from_millis(100),
            lease_timeout: Duration::from_secs(2),
            rpc_timeout: Duration::from_secs(2),
            sync_writes: false,
            bft: Default::default(),
            peer_tls: None,
        };
        let b = QuasarBackend::open(cfg).await.unwrap();
        Arc::new(b)
    }

    fn mk_entry(
        service: &str,
        key: &str,
        action: &str,
        epoch: u64,
        owner: &str,
        addr: &str,
    ) -> StateLedgerEntry {
        StateLedgerEntry {
            timestamp_ms: 1_797_026_400_000 + epoch * 1000,
            node_id: owner.to_string(),
            service: service.to_string(),
            key: key.to_string(),
            action: action.to_string(),
            epoch,
            owner: owner.to_string(),
            addr: addr.to_string(),
            quorum_term: 1,
            quorum_revision: 0,
            detail: String::new(),
        }
    }

    #[tokio::test]
    async fn genesis_and_multi_service_chain_append_and_verify() {
        let dir = tempfile::tempdir().unwrap();
        let backend = open_quasar(dir.path()).await;

        // Empty ledger verifies cleanly at height 0.
        let empty = StateLedger::verify(&backend).await.unwrap();
        assert!(empty.valid);
        assert_eq!(empty.height, 0);
        assert_eq!(empty.verified_blocks, 0);
        assert_eq!(empty.head_hash, GENESIS_PREV_HASH);

        // Append genesis block (pg grant) and subsequent multi-service transitions.
        let b1 = StateLedger::append(
            &backend,
            mk_entry("pg", "/hanzo/ha/pg/writer", "grant", 1, "node-a", "192.0.2.1:5432"),
        )
        .await
        .unwrap();
        assert_eq!(b1.height, 1);
        assert_eq!(b1.prev_hash, GENESIS_PREV_HASH);
        assert_eq!(b1.block_hash.len(), 64);

        let b2 = StateLedger::append(
            &backend,
            mk_entry("kv", "/hanzo/ha/kv/master", "grant", 1, "node-b", "192.0.2.2:6380"),
        )
        .await
        .unwrap();
        assert_eq!(b2.height, 2);
        assert_eq!(b2.prev_hash, b1.block_hash);

        let b3 = StateLedger::append(
            &backend,
            mk_entry("s3", "/hanzo/ha/s3/leader", "grant", 1, "node-c", "192.0.2.3:9000"),
        )
        .await
        .unwrap();
        assert_eq!(b3.height, 3);
        assert_eq!(b3.prev_hash, b2.block_hash);

        let b4 = StateLedger::append(
            &backend,
            mk_entry("pg", "/hanzo/ha/pg/writer", "takeover", 2, "node-b", "192.0.2.2:5432"),
        )
        .await
        .unwrap();
        assert_eq!(b4.height, 4);
        assert_eq!(b4.prev_hash, b3.block_hash);
        assert_ne!(b4.state_root, b3.state_root);

        // Full chain verification passes.
        let report = StateLedger::verify(&backend).await.unwrap();
        assert!(report.valid);
        assert_eq!(report.height, 4);
        assert_eq!(report.verified_blocks, 4);
        assert_eq!(report.head_hash, b4.block_hash);
        assert_eq!(report.state_root, b4.state_root);

        // List pagination works accurately.
        let page = StateLedger::list(&backend, 2, 2).await.unwrap();
        assert_eq!(page.len(), 2);
        assert_eq!(page[0].height, 2);
        assert_eq!(page[1].height, 3);

        // Current state reflects all 3 services with updated pg takeover.
        let state = StateLedger::current_state(&backend).await.unwrap();
        assert_eq!(state.height, 4);
        assert_eq!(state.services.len(), 3);
        assert_eq!(state.services["/hanzo/ha/pg/writer"].owner, "node-b");
        assert_eq!(state.services["/hanzo/ha/pg/writer"].epoch, 2);
        assert_eq!(state.services["/hanzo/ha/kv/master"].owner, "node-b");
        assert_eq!(state.services["/hanzo/ha/s3/leader"].owner, "node-c");
    }

    #[tokio::test]
    async fn tamper_detection_catches_corrupted_block_hash_prev_hash_and_state_root() {
        // 1. Corrupted block_hash
        {
            let dir = tempfile::tempdir().unwrap();
            let backend = open_quasar(dir.path()).await;
            let _ = StateLedger::append(
                &backend,
                mk_entry("pg", "/hanzo/ha/pg/writer", "grant", 1, "node-a", "192.0.2.1:5432"),
            )
            .await
            .unwrap();
            let b2 = StateLedger::append(
                &backend,
                mk_entry("kv", "/hanzo/ha/kv/master", "grant", 1, "node-b", "192.0.2.2:6380"),
            )
            .await
            .unwrap();

            let key2 = block_key(2);
            let (_, kv) = backend.get(&key2, 0, false).await.unwrap();
            let kv = kv.unwrap();
            let mut tampered = b2.clone();
            tampered.detail = "tampered-payload".into();
            let (_, _, ok) = backend
                .update(&key2, serde_json::to_vec(&tampered).unwrap(), kv.mod_revision, 0)
                .await
                .unwrap();
            assert!(ok);

            let err = StateLedger::verify(&backend).await.unwrap_err();
            assert!(err.contains("block_hash mismatch"), "unexpected error: {err}");
        }

        // 2. Broken prev_hash (even if block_hash is recomputed!)
        {
            let dir = tempfile::tempdir().unwrap();
            let backend = open_quasar(dir.path()).await;
            let _ = StateLedger::append(
                &backend,
                mk_entry("pg", "/hanzo/ha/pg/writer", "grant", 1, "node-a", "192.0.2.1:5432"),
            )
            .await
            .unwrap();
            let mut b2 = StateLedger::append(
                &backend,
                mk_entry("kv", "/hanzo/ha/kv/master", "grant", 1, "node-b", "192.0.2.2:6380"),
            )
            .await
            .unwrap();

            let key2 = block_key(2);
            let (_, kv) = backend.get(&key2, 0, false).await.unwrap();
            let kv = kv.unwrap();
            b2.prev_hash = "f".repeat(64);
            b2.block_hash = compute_block_hash(&b2);
            let (_, _, ok) = backend
                .update(&key2, serde_json::to_vec(&b2).unwrap(), kv.mod_revision, 0)
                .await
                .unwrap();
            assert!(ok);

            let err = StateLedger::verify(&backend).await.unwrap_err();
            assert!(err.contains("broken prev_hash"), "unexpected error: {err}");
        }

        // 3. Corrupted state_root (even if block_hash is recomputed!)
        {
            let dir = tempfile::tempdir().unwrap();
            let backend = open_quasar(dir.path()).await;
            let mut b1 = StateLedger::append(
                &backend,
                mk_entry("pg", "/hanzo/ha/pg/writer", "grant", 1, "node-a", "192.0.2.1:5432"),
            )
            .await
            .unwrap();

            let key1 = block_key(1);
            let (_, kv) = backend.get(&key1, 0, false).await.unwrap();
            let kv = kv.unwrap();
            b1.state_root = "a".repeat(64);
            b1.block_hash = compute_block_hash(&b1);
            let (_, _, ok) = backend
                .update(&key1, serde_json::to_vec(&b1).unwrap(), kv.mod_revision, 0)
                .await
                .unwrap();
            assert!(ok);

            let err = StateLedger::verify(&backend).await.unwrap_err();
            assert!(err.contains("state_root mismatch"), "unexpected error: {err}");
        }
    }

    #[tokio::test]
    async fn immutability_forbids_overwriting_existing_height() {
        let dir = tempfile::tempdir().unwrap();
        let backend = open_quasar(dir.path()).await;

        let b1 = StateLedger::append(
            &backend,
            mk_entry("pg", "/hanzo/ha/pg/writer", "grant", 1, "node-a", "192.0.2.1:5432"),
        )
        .await
        .unwrap();

        let mut forged = b1.clone();
        forged.owner = "node-evil".into();
        forged.block_hash = compute_block_hash(&forged);

        let err = StateLedger::write_block_immutable(&backend, &forged)
            .await
            .unwrap_err();
        assert!(
            err.contains("already exists"),
            "expected immutability error, got: {err}"
        );

        // Original block remains intact and chain verifies cleanly.
        let report = StateLedger::verify(&backend).await.unwrap();
        assert!(report.valid);
        assert_eq!(report.height, 1);
        let blocks = StateLedger::list(&backend, 1, 10).await.unwrap();
        assert_eq!(blocks[0].owner, "node-a");
    }

    #[tokio::test]
    async fn ledger_blocks_survive_mvcc_compaction_and_restart() {
        let dir = tempfile::tempdir().unwrap();
        let expected_hash: String;
        let expected_root: String;
        {
            let backend = open_quasar(dir.path()).await;
            for i in 1..=5u64 {
                let _ = StateLedger::append(
                    &backend,
                    mk_entry(
                        "pg",
                        "/hanzo/ha/pg/writer",
                        if i == 1 { "grant" } else { "reacquire" },
                        i,
                        "node-a",
                        "192.0.2.1:5432",
                    ),
                )
                .await
                .unwrap();
                // Interleave unrelated churn keys.
                let rev = backend
                    .create(&format!("/churn/k-{i}"), b"v1".to_vec(), 0)
                    .await
                    .unwrap();
                let _ = backend
                    .update(&format!("/churn/k-{i}"), b"v2".to_vec(), rev, 0)
                    .await
                    .unwrap();
            }

            // Compact aggressively to current revision, append more blocks, compact again.
            let rev1 = backend.current_revision().await.unwrap();
            backend.compact(rev1).await.unwrap();

            let b6 = StateLedger::append(
                &backend,
                mk_entry("datastore", "/hanzo/ha/datastore/leader", "grant", 1, "node-b", "192.0.2.2:8123"),
            )
            .await
            .unwrap();
            expected_hash = b6.block_hash;
            expected_root = b6.state_root;

            let rev2 = backend.current_revision().await.unwrap();
            backend.compact(rev2).await.unwrap();

            let report = StateLedger::verify(&backend).await.unwrap();
            assert!(report.valid);
            assert_eq!(report.height, 6);
            assert_eq!(report.verified_blocks, 6);
            backend.stop().await;
        }

        // Reopen from ZAPDB on disk and verify every single block from genesis still passes!
        let reopened = open_quasar(dir.path()).await;
        let report = StateLedger::verify(&reopened).await.unwrap();
        assert!(report.valid);
        assert_eq!(report.height, 6);
        assert_eq!(report.verified_blocks, 6);
        assert_eq!(report.head_hash, expected_hash);
        assert_eq!(report.state_root, expected_root);
        let blocks = StateLedger::list(&reopened, 1, 100).await.unwrap();
        assert_eq!(blocks.len(), 6);
        assert_eq!(blocks[0].height, 1);
        assert_eq!(blocks[5].height, 6);
        reopened.stop().await;
    }

    #[tokio::test]
    async fn public_snapshot_strips_private_ips_flattens_services_and_blocks_reserved_keys() {
        let dir = tempfile::tempdir().unwrap();
        let backend = open_quasar(dir.path()).await;

        let _ = StateLedger::append(
            &backend,
            mk_entry("pg", "/hanzo/ha/pg/writer", "grant", 176, "internal-host-a", "192.0.2.19:5432"),
        )
        .await
        .unwrap();
        let _ = StateLedger::append(
            &backend,
            mk_entry(
                "kv",
                "/hanzo/ha/kv/master",
                "grant",
                113,
                "4e11d7cdbaa623cb463cdd764d689d96c210935d",
                "192.0.2.57:6380",
            ),
        )
        .await
        .unwrap();
        // Attempting to record a reserved metadata field name as a service must not
        // collide with or overwrite top-level `ha` metadata.
        let _ = StateLedger::append(
            &backend,
            mk_entry("height", "/hanzo/ha/height/leader", "grant", 9, "internal-host-a", "192.0.2.19:9999"),
        )
        .await
        .unwrap();

        let pub_snap = StateLedger::public_snapshot(&backend, 630, true, 3, 2)
            .await
            .unwrap();
        let serialized = serde_json::to_string(&pub_snap).unwrap();
        let as_json: serde_json::Value = serde_json::from_str(&serialized).unwrap();

        // Must never leak private IPs, ports, internal hostnames, or nested wrapper keys.
        for forbidden in ["192.0.2.19", "192.0.2.57", "5432", "6380", "internal-host-a", "\"addr\"", "\"domains\"", "\"leases\""] {
            assert!(
                !serialized.contains(forbidden),
                "public_snapshot leaked forbidden token {forbidden:?}: {serialized}"
            );
        }

        // Flattened top-level service entries alongside metadata.
        assert_eq!(as_json["height"], 3);
        assert_eq!(as_json["quorum_term"], 630);
        assert_eq!(as_json["has_quorum"], true);
        assert_eq!(as_json["sql"]["service"], "sql");
        assert_eq!(as_json["sql"]["epoch"], 176);
        assert!(as_json["sql"]["owner_id"].as_str().unwrap().starts_with("node-"));
        assert_eq!(as_json["kv"]["service"], "kv");
        assert_eq!(as_json["kv"]["epoch"], 113);
        assert_eq!(
            as_json["kv"]["owner_id"],
            "4e11d7cdbaa623cb463cdd764d689d96c210935d"
        );
        assert!(!pub_snap.services.contains_key("height"));
        assert_eq!(pub_snap.public_state_hash.len(), 64);
        assert_eq!(canonical_service_name("data.pubsub"), "pubsub");
        assert_eq!(canonical_service_name("service.git"), "git");
        backend.stop().await;
    }

    #[tokio::test]
    async fn reads_verifies_and_extends_legacy_pre_151_domains_ledger() {
        let dir = tempfile::tempdir().unwrap();
        let backend = open_quasar(dir.path()).await;

        // Build a 2-block pre-#151 chain using the legacy `domain` / `domains` JSON schema
        // and legacy SHA-256 hashes (matching production blocks persisted by 0.6.8/0.6.9).
        let mut legacy_state: BTreeMap<String, CommittedServiceState> = BTreeMap::new();
        legacy_state.insert(
            "/hanzo/ha/kv/master".into(),
            CommittedServiceState {
                service: "kv".into(),
                epoch: 114,
                owner: "node-a".into(),
                addr: "192.0.2.10:6380".into(),
            },
        );
        let root1 = compute_legacy_state_root(&legacy_state);
        let mut b1 = StateLedgerBlock {
            height: 1,
            prev_hash: GENESIS_PREV_HASH.into(),
            timestamp_ms: 1_797_300_574_608,
            node_id: "node-a".into(),
            service: "kv".into(),
            key: "/hanzo/ha/kv/master".into(),
            action: "grant".into(),
            epoch: 114,
            owner: "node-a".into(),
            addr: "192.0.2.10:6380".into(),
            quorum_term: 684,
            quorum_revision: 3_700_001,
            detail: "legacy grant".into(),
            state_root: root1.clone(),
            block_hash: String::new(),
        };
        b1.block_hash = compute_legacy_block_hash(&b1);

        legacy_state.insert(
            "/hanzo/ha/pg/writer".into(),
            CommittedServiceState {
                service: "pg".into(),
                epoch: 177,
                owner: "node-a".into(),
                addr: "192.0.2.10:5432".into(),
            },
        );
        let root2 = compute_legacy_state_root(&legacy_state);
        let mut b2 = StateLedgerBlock {
            height: 2,
            prev_hash: b1.block_hash.clone(),
            timestamp_ms: 1_797_494_426_735,
            node_id: "node-a".into(),
            service: "pg".into(),
            key: "/hanzo/ha/pg/writer".into(),
            action: "grant".into(),
            epoch: 177,
            owner: "node-a".into(),
            addr: "192.0.2.10:5432".into(),
            quorum_term: 684,
            quorum_revision: 3_700_002,
            detail: "legacy grant".into(),
            state_root: root2.clone(),
            block_hash: String::new(),
        };
        b2.block_hash = compute_legacy_block_hash(&b2);

        // Persist raw legacy JSON (with `"domain"` and `"domains"` keys, zero `"service"`/`"services"`).
        let raw_b1 = serde_json::json!({
            "height": b1.height,
            "prev_hash": b1.prev_hash,
            "timestamp_ms": b1.timestamp_ms,
            "node_id": b1.node_id,
            "domain": b1.service,
            "key": b1.key,
            "action": b1.action,
            "epoch": b1.epoch,
            "owner": b1.owner,
            "addr": b1.addr,
            "quorum_term": b1.quorum_term,
            "quorum_revision": b1.quorum_revision,
            "detail": b1.detail,
            "state_root": b1.state_root,
            "block_hash": b1.block_hash,
        });
        let raw_b2 = serde_json::json!({
            "height": b2.height,
            "prev_hash": b2.prev_hash,
            "timestamp_ms": b2.timestamp_ms,
            "node_id": b2.node_id,
            "domain": b2.service,
            "key": b2.key,
            "action": b2.action,
            "epoch": b2.epoch,
            "owner": b2.owner,
            "addr": b2.addr,
            "quorum_term": b2.quorum_term,
            "quorum_revision": b2.quorum_revision,
            "detail": b2.detail,
            "state_root": b2.state_root,
            "block_hash": b2.block_hash,
        });
        let raw_head = serde_json::json!({
            "height": 2,
            "head_hash": b2.block_hash,
            "state_root": root2,
            "timestamp_ms": b2.timestamp_ms,
            "domains": {
                "/hanzo/ha/kv/master": {
                    "domain": "kv",
                    "epoch": 114,
                    "owner": "node-a",
                    "addr": "192.0.2.10:6380"
                },
                "/hanzo/ha/pg/writer": {
                    "domain": "pg",
                    "epoch": 177,
                    "owner": "node-a",
                    "addr": "192.0.2.10:5432"
                }
            }
        });

        backend
            .create(&block_key(1), serde_json::to_vec(&raw_b1).unwrap(), 0)
            .await
            .unwrap();
        backend
            .create(&block_key(2), serde_json::to_vec(&raw_b2).unwrap(), 0)
            .await
            .unwrap();
        backend
            .create(LEDGER_HEAD_KEY, serde_json::to_vec(&raw_head).unwrap(), 0)
            .await
            .unwrap();

        // 1. Reading state & public_snapshot succeeds and emits flat `kv` + `sql` with zero `domains`.
        let snap = StateLedger::current_state(&backend).await.unwrap();
        assert_eq!(snap.height, 2);
        assert_eq!(snap.services["/hanzo/ha/kv/master"].service, "kv");
        assert_eq!(snap.services["/hanzo/ha/pg/writer"].service, "pg");

        let pub_snap = StateLedger::public_snapshot(&backend, 684, true, 3, 2)
            .await
            .unwrap();
        let pub_json: serde_json::Value = serde_json::to_value(&pub_snap).unwrap();
        assert!(pub_json.get("domains").is_none());
        assert_eq!(pub_json["kv"]["service"], "kv");
        assert_eq!(pub_json["kv"]["epoch"], 114);
        assert_eq!(pub_json["sql"]["service"], "sql");
        assert_eq!(pub_json["sql"]["epoch"], 177);

        // 2. Full chain verify passes on legacy pre-#151 blocks.
        let report = StateLedger::verify(&backend).await.unwrap();
        assert!(report.valid);
        assert_eq!(report.height, 2);
        assert_eq!(report.verified_blocks, 2);

        // 3. Appending a new canonical #151 block (height 3) chains cleanly onto legacy height 2.
        let b3 = StateLedger::append(
            &backend,
            mk_entry("kv", "/hanzo/ha/kv/master", "renew", 115, "node-a", "192.0.2.10:6380"),
        )
        .await
        .unwrap();
        assert_eq!(b3.height, 3);
        assert_eq!(b3.prev_hash, b2.block_hash);

        let report3 = StateLedger::verify(&backend).await.unwrap();
        assert!(report3.valid);
        assert_eq!(report3.height, 3);
        assert_eq!(report3.verified_blocks, 3);

        // 4. Tampering a legacy block fails verify closed.
        let mut tampered = raw_b1.clone();
        tampered["epoch"] = serde_json::json!(999);
        let (_, cur_b1) = backend.get(&block_key(1), 0, false).await.unwrap();
        let rev = cur_b1.unwrap().mod_revision;
        let (_, _, ok) = backend
            .update(&block_key(1), serde_json::to_vec(&tampered).unwrap(), rev, 0)
            .await
            .unwrap();
        assert!(ok);
        assert!(StateLedger::verify(&backend).await.is_err());

        backend.stop().await;
    }

    #[tokio::test]
    async fn a_late_expiration_cannot_remove_a_new_grant_even_after_losing_a_height() {
        let dir = tempfile::tempdir().unwrap();
        let store = open_quasar(dir.path()).await;
        let key = "/hanzo/ha/pg/writer";
        let entry = |action, epoch, owner| mk_entry("pg", key, action, epoch, owner, "192.0.2.1:5432");
        StateLedger::append(&store, entry("grant", 335, "a")).await.unwrap();
        let earlier = StateLedger::read_head(&store).await.unwrap();
        StateLedger::append(&store, entry("reacquire", 336, "a")).await.unwrap();
        let current = StateLedger::read_head(&store).await.unwrap();

        // The expiry observed height 1. Another append committed before
        // create, so the retry must check the new head before writing.
        let attempts = std::cell::Cell::new(0);
        let result = StateLedger::append_with_head(&store, entry("expired", 335, "a"), || {
            let i = attempts.get();
            attempts.set(i + 1);
            std::future::ready(Ok(if i == 0 { earlier.clone() } else { current.clone() }))
        }).await;
        assert!(result.unwrap_err().contains("ledger owner"));
        assert_eq!(attempts.get(), 2);
        let wrong_node = StateLedger::append(&store, entry("expired", 336, "b")).await;
        assert!(wrong_node.unwrap_err().contains("ledger owner"));
        let state = StateLedger::current_state(&store).await.unwrap();
        assert_eq!(state.services[key].epoch, 336);
        let clean = StateLedger::verify(&store).await.unwrap();
        assert_eq!(clean.verified_blocks, 2);
        assert!(serde_json::to_value(&clean).unwrap().get("stale_expirations").is_none());
        StateLedger::append(&store, entry("expired", 336, "a")).await.unwrap();
        assert!(StateLedger::current_state(&store).await.unwrap().services.is_empty());
        assert!(StateLedger::verify(&store).await.unwrap().stale_expirations.is_none());
        store.stop().await;
    }

    #[tokio::test]
    async fn historical_stale_expiration_is_reported_without_rewriting_replay() {
        let dir = tempfile::tempdir().unwrap();
        let store = open_quasar(dir.path()).await;
        let key = "/hanzo/ha/pg/writer";
        let grant = mk_entry("pg", key, "reacquire", 336, "a", "192.0.2.1:5432");
        let first = StateLedger::append(&store, grant).await.unwrap();
        let (_, head) = StateLedger::read_head(&store).await.unwrap();
        let (rev, _) = head.unwrap();

        // Reconstruct the old immutable format directly. A delayed receipt
        // removed the service even though the newer epoch had already won.
        let mut old = StateLedgerBlock {
            height: 2,
            prev_hash: first.block_hash.clone(),
            timestamp_ms: first.timestamp_ms - 5_000,
            node_id: "b".into(),
            action: "expired".into(),
            epoch: 335,
            state_root: compute_state_root(&BTreeMap::new()),
            ..first
        };
        old.block_hash = compute_block_hash(&old);
        StateLedger::write_block_immutable(&store, &old).await.unwrap();
        let tip = StateLedgerHead {
            height: old.height,
            head_hash: old.block_hash.clone(),
            state_root: old.state_root.clone(),
            timestamp_ms: old.timestamp_ms,
            services: BTreeMap::new(),
        };
        StateLedger::persist_head(&store, Some(rev), &tip).await.unwrap();
        let report = StateLedger::verify(&store).await.unwrap();
        assert!(report.valid);
        assert_eq!(report.verified_blocks, 2);
        assert_eq!(report.head_hash, old.block_hash);
        assert_eq!(report.state_root, old.state_root);
        assert_eq!(report.stale_expirations, Some(StaleExpirations {
            count: 1,
            first_height: 2,
            last_height: 2,
        }));
        let next = mk_entry("pg", key, "reacquire", 337, "a", "192.0.2.1:5432");
        let extended = StateLedger::append(&store, next).await.unwrap();
        assert_eq!(extended.prev_hash, old.block_hash);
        assert_eq!(StateLedger::verify(&store).await.unwrap().stale_expirations, report.stale_expirations);
        assert_eq!(StateLedger::current_state(&store).await.unwrap().services[key].epoch, 337);
        store.stop().await;
    }
}
