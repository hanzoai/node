// Copyright (C) 2026, Hanzo AI, Inc. All rights reserved.
// SPDX-License-Identifier: BSD-3-Clause-Eco

//! Unified multi-tenant `zapdb` KV (`0x60`–`0x6F`) on `:9999` Pure Native Binary PQ ZAP.
//!
//! Makes `hanzo-kv` natively BE `zapdb` inside `hanzod`:
//! - Transport: `:9999` Pure Native Binary PQ ZAP (`[be32 len][ZAP\0 v2]` direct mode
//!   matching `hanzoai/resp` byte-for-byte, AND correlated Quasar ZAP v2 multiplexed mode),
//!   `NextProtos: nil`, strict `ML-KEM-1024` + FIPS 204 `ML-DSA-65`.
//! - Opcodes `0x60`–`0x6C` (`KV_OP_*`) with pure little-endian zero-JSON binary wire codecs
//!   and `0x84` `StreamFrame` PubSub delivery (`hanzoai/gateway/v2/edge` binary layout).
//! - Multi-tenant isolation (hard security invariant):
//!   - Every key lives strictly under `kv/<verified_org>/<verified_project>/<key>`.
//!   - `ns` (`<org>/<project>`) is verified against the caller's Pure-PQ mTLS certificate
//!     organization unless the caller is platform SuperAdmin (`owner == "admin"`) or the
//!     verified `service.resp` adapter with explicit delegated `<org>/<project>`.
//!   - Cross-tenant access fails closed with `KV_STATUS_ERR (2)` or blind `KV_STATUS_NOT_FOUND (1)`.
//!   - Zero keys can escape `<org>/<project>/` (rejects NUL bytes, `..`, and empty org/project).
//! - Backed directly by `hanzod`'s shared Quasar replicated `StorageBackend` (`zapdb_store.rs` /
//!   `QuasarBackend`) with lazy TTL expiration on read and a periodic background TTL sweeper.

use crate::chain_native_zap::{
    read_zap_frame, write_zap_frame, ZapMessageView, ZAP_HEADER_SIZE, ZAP_MAGIC, ZAP_VERSION_2,
};
use crate::ha::backend::{below, BackendError, BatchOp, StorageBackend};
use crate::ha::quasar_zap::{
    decode_zap_raw_view, encode_correlated_zap_raw, encode_zap_raw, OutboundSender,
    ZAP_REQ_FLAG_RESP,
};
use std::collections::hash_map::DefaultHasher;
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet, VecDeque};
use std::hash::{Hash, Hasher};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex as StdMutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt, BufReader};
use tokio::sync::{mpsc, Mutex as AsyncMutex, Notify, Semaphore};

// ── Canonical Wire Opcodes (`0x60`–`0x6F`) & `0x84` StreamFrame ──────────────

pub const KV_OP_RANGE_START: u16 = 0x60;
pub const KV_OP_RANGE_END: u16 = 0x6F;

pub const KV_OP_GET: u16 = 0x60;
pub const KV_OP_SET: u16 = 0x61;
pub const KV_OP_DEL: u16 = 0x62;
pub const KV_OP_INCRBY: u16 = 0x63;
pub const KV_OP_EXPIRE_TTL: u16 = 0x64;
pub const KV_OP_MGET_MSET: u16 = 0x65;
pub const KV_OP_SCAN: u16 = 0x66;
pub const KV_OP_CAS: u16 = 0x67;
pub const KV_OP_HASH: u16 = 0x68;
pub const KV_OP_LIST: u16 = 0x69;
pub const KV_OP_SET_OPS: u16 = 0x6A;
pub const KV_OP_ZSET: u16 = 0x6B;
pub const KV_OP_PUBSUB: u16 = 0x6C;

/// Canonical `hanzoai/gateway/v2/edge` `MsgTypeStreamFrame` opcode (`0x84`).
pub const MSG_TYPE_STREAM_FRAME: u16 = 0x84;
pub const STREAM_FLAG_DATA: u32 = 1 << 0;
pub const STREAM_FLAG_END: u32 = 1 << 1;

// Aligned offsets for `edge.StreamFrame` root object (32 bytes, matching zapbridge.go).
const SF_SEQ: usize = 0; // uint64 (8)
const SF_FLAGS: usize = 8; // uint32 (4)
const SF_STREAM_ID: usize = 16; // text   (8: relOffset u32 + len u32)
const SF_DATA: usize = 24; // bytes  (8: relOffset u32 + len u32)
const SF_SLOT_SIZE: usize = 32;

// Common response status codes.
pub const KV_STATUS_OK: u8 = 0;
pub const KV_STATUS_NOT_FOUND: u8 = 1;
pub const KV_STATUS_CONDITION_NOT_MET: u8 = 1;
pub const KV_STATUS_MISMATCH: u8 = 1;
pub const KV_STATUS_ERR: u8 = 2;

// `KV_OP_SET (0x61)` flags.
pub const KV_SET_FLAG_NX: u8 = 1 << 0;
pub const KV_SET_FLAG_XX: u8 = 1 << 1;

// `KV_OP_EXPIRE_TTL (0x64)` subops.
pub const KV_EXPIRE_SUBOP_PEXPIRE: u8 = 0;
pub const KV_EXPIRE_SUBOP_PTTL: u8 = 1;
pub const KV_EXPIRE_SUBOP_EXISTS: u8 = 2;

// `KV_OP_MGET_MSET (0x65)` subops.
pub const KV_MULTI_SUBOP_MGET: u8 = 0;
pub const KV_MULTI_SUBOP_MSET: u8 = 1;

// `KV_OP_HASH (0x68)` subops.
pub const KV_HASH_SUBOP_HGET: u8 = 0;
pub const KV_HASH_SUBOP_HSET: u8 = 1;
pub const KV_HASH_SUBOP_HDEL: u8 = 2;
pub const KV_HASH_SUBOP_HGETALL: u8 = 3;

// `KV_OP_LIST (0x69)` subops.
pub const KV_LIST_SUBOP_LPUSH: u8 = 0;
pub const KV_LIST_SUBOP_RPUSH: u8 = 1;
pub const KV_LIST_SUBOP_LPOP: u8 = 2;
pub const KV_LIST_SUBOP_RPOP: u8 = 3;
pub const KV_LIST_SUBOP_LRANGE: u8 = 4;
pub const KV_LIST_SUBOP_LLEN: u8 = 5;

// `KV_OP_SET_OPS (0x6A)` subops.
pub const KV_SET_SUBOP_SADD: u8 = 0;
pub const KV_SET_SUBOP_SREM: u8 = 1;
pub const KV_SET_SUBOP_SMEMBERS: u8 = 2;
pub const KV_SET_SUBOP_SISMEMBER: u8 = 3;

// `KV_OP_ZSET (0x6B)` subops.
pub const KV_ZSET_SUBOP_ZADD: u8 = 0;
pub const KV_ZSET_SUBOP_ZREM: u8 = 1;
pub const KV_ZSET_SUBOP_ZRANGEBYSCORE: u8 = 2;
pub const KV_ZSET_SUBOP_ZCARD: u8 = 3;

// `KV_OP_PUBSUB (0x6C)` subops.
pub const KV_PUBSUB_SUBOP_PUBLISH: u8 = 0;
pub const KV_PUBSUB_SUBOP_SUBSCRIBE: u8 = 1;
pub const KV_PUBSUB_SUBOP_UNSUBSCRIBE: u8 = 2;

// Safety & memory bounds.
const KV_KEY_PREFIX: &str = "kv/";
const MAX_NS_SEG_LEN: usize = 128;
const MAX_KEY_LEN: usize = 4096;
const MAX_VALUE_LEN: usize = 32 * 1024 * 1024;
const MAX_BATCH_ITEMS: usize = 16_384;
const DEFAULT_SCAN_LIMIT: usize = 100;
const MAX_SCAN_LIMIT: usize = 10_000;
const SWEEP_BATCH_LIMIT: i64 = 1024;
const LOCK_STRIPE_COUNT: usize = 256;
const DIRECT_OUTBOUND_QUEUE: usize = 256;
const DIRECT_IDLE_TIMEOUT: Duration = Duration::from_secs(120);
const CORRELATED_MAX_INFLIGHT: usize = 256;
const MAX_CAS_RETRIES: usize = 8;

/// Default periodic background TTL sweep cadence.
pub const DEFAULT_KV_TTL_SWEEP_INTERVAL: Duration = Duration::from_secs(5);

// On-disk pure binary record envelope (`b"ZKV1"` + kind + expires_at_ms + body).
const REC_MAGIC: &[u8; 4] = b"ZKV1";
const REC_HDR_LEN: usize = 13;
const REC_KIND_STRING: u8 = 1;
const REC_KIND_HASH: u8 = 2;
const REC_KIND_LIST: u8 = 3;
const REC_KIND_SET: u8 = 4;
const REC_KIND_ZSET: u8 = 5;

// X.509 OIDs for pure-Rust DER peer certificate identity extraction.
const OID_CN: &[u8] = &[0x55, 0x04, 0x03]; // 2.5.4.3
const OID_ORG: &[u8] = &[0x55, 0x04, 0x0A]; // 2.5.4.10
const OID_OU: &[u8] = &[0x55, 0x04, 0x0B]; // 2.5.4.11
const OID_SAN: &[u8] = &[0x55, 0x1D, 0x11]; // 2.5.29.17

#[inline]
pub fn is_zapdb_kv_op(op: u16) -> bool {
    (KV_OP_RANGE_START..=KV_OP_RANGE_END).contains(&op)
}

#[inline]
fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_millis().min(u128::from(u64::MAX)) as u64)
}

// ── Pure-PQ mTLS Peer Certificate Identity & Multi-Tenant Authorization ──────

/// Verified multi-tenant caller identity extracted from a Pure-PQ mTLS client certificate.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PeerTenantIdentity {
    /// Verified tenant org extracted from the peer certificate (`O`, SPIFFE URI, or DNS SAN).
    pub org: Option<String>,
    /// Verified canonical IAM owner. SuperAdmin iff `owner == "admin"` (reserved org).
    pub owner: Option<String>,
    /// Verified peer subject (`CN`, URI SAN, or DNS SAN).
    pub subject: Option<String>,
    /// True ONLY when the verified Pure-PQ mTLS cert identifies the trusted `service.resp`
    /// protocol adapter permitted to delegate explicit `<org>/<project>` namespaces.
    pub is_resp_adapter: bool,
    /// Whether the connection completed verified Pure-PQ mTLS client authentication.
    pub tls_authenticated: bool,
}

impl PeerTenantIdentity {
    /// Fail-closed identity for unauthenticated or non-mTLS peers.
    pub fn unauthenticated() -> Self {
        Self {
            org: None,
            owner: None,
            subject: None,
            is_resp_adapter: false,
            tls_authenticated: false,
        }
    }

    /// Canonical SuperAdmin predicate: `owner == "admin"` (reserved org).
    /// Org admin (`isAdmin`) is self-service and NEVER satisfies this predicate.
    #[inline]
    pub fn is_superadmin(&self) -> bool {
        self.tls_authenticated
            && self
                .owner
                .as_deref()
                .is_some_and(|o| o.eq_ignore_ascii_case("admin"))
    }

    /// Whether this verified peer may specify an arbitrary `<org>/<project>` namespace.
    #[inline]
    pub fn can_delegate_any_org(&self) -> bool {
        self.tls_authenticated && (self.is_superadmin() || self.is_resp_adapter)
    }

    /// Extracts verified tenant identity from a negotiated rustls server connection.
    pub fn from_server_conn(conn: &rustls::ServerConnection) -> Self {
        let Some(certs) = conn.peer_certificates() else {
            return Self::unauthenticated();
        };
        let Some(leaf) = certs.first() else {
            return Self::unauthenticated();
        };
        Self::from_cert_der(leaf.as_ref()).unwrap_or_else(|_| Self::unauthenticated())
    }

    /// Parses an X.509v3 DER certificate (`O`, `OU`, `CN`, DNS SANs, URI SANs) without
    /// external crates and builds a fail-closed [`PeerTenantIdentity`].
    pub fn from_cert_der(cert_der: &[u8]) -> Result<Self, String> {
        let (c_tag, c_body, _) =
            read_der_tlv(cert_der).ok_or_else(|| "zapdb-kv: invalid X.509 outer SEQUENCE")?;
        if c_tag != 0x30 {
            return Err("zapdb-kv: X.509 outer tag is not SEQUENCE".into());
        }
        let (tbs_tag, mut tbs, _) =
            read_der_tlv(c_body).ok_or_else(|| "zapdb-kv: invalid TBSCertificate")?;
        if tbs_tag != 0x30 {
            return Err("zapdb-kv: TBSCertificate is not SEQUENCE".into());
        }

        // Skip optional [0] EXPLICIT version.
        if tbs.first() == Some(&0xA0) {
            let (_, _, rest) = read_der_tlv(tbs).ok_or_else(|| "zapdb-kv: invalid cert version")?;
            tbs = rest;
        }
        // Skip serialNumber, signature, issuer, validity (4 fields).
        for _ in 0..4 {
            let (_, _, rest) =
                read_der_tlv(tbs).ok_or_else(|| "zapdb-kv: truncated TBSCertificate")?;
            tbs = rest;
        }

        // Field 5: subject Name.
        let (subj_tag, subj_body, mut rest) =
            read_der_tlv(tbs).ok_or_else(|| "zapdb-kv: missing subject Name")?;
        if subj_tag != 0x30 {
            return Err("zapdb-kv: subject Name is not SEQUENCE".into());
        }
        let (o_vals, ou_vals, cn_vals) = parse_subject_dn(subj_body)?;

        // Scan remaining elements for [3] EXPLICIT extensions -> subjectAltName.
        let mut dns_sans = Vec::new();
        let mut uri_sans = Vec::new();
        while !rest.is_empty() {
            let (tag, val, next) =
                read_der_tlv(rest).ok_or_else(|| "zapdb-kv: malformed TBSCertificate tail")?;
            rest = next;
            if tag == 0xA3 {
                parse_san_extensions(val, &mut dns_sans, &mut uri_sans)?;
            }
        }

        // External/permissionless `.rns.zt` certs NEVER receive internal tenant identity.
        if dns_sans.iter().any(|s| is_rns_zt_name(s)) {
            return Ok(Self::unauthenticated());
        }

        let is_resp_adapter = cn_vals.iter().any(|c| is_resp_service_name(c))
            || ou_vals.iter().any(|u| is_resp_service_name(u))
            || dns_sans.iter().any(|d| is_resp_service_name(d))
            || uri_sans.iter().any(|u| is_resp_spiffe_uri(u));

        let org = o_vals
            .iter()
            .find_map(|o| normalize_org_candidate(o))
            .or_else(|| uri_sans.iter().find_map(|u| extract_org_from_spiffe_uri(u)))
            .or_else(|| dns_sans.iter().find_map(|d| extract_org_from_dns_san(d)));

        let is_admin_owner = o_vals
            .iter()
            .any(|o| o.trim().eq_ignore_ascii_case("admin"))
            || ou_vals
                .iter()
                .any(|u| u.trim().eq_ignore_ascii_case("owner:admin"))
            || dns_sans.iter().any(|d| is_admin_dns_san(d))
            || uri_sans.iter().any(|u| is_admin_spiffe_uri(u));

        let owner = if is_admin_owner {
            Some("admin".to_string())
        } else {
            org.clone()
        };

        let subject = cn_vals
            .first()
            .cloned()
            .or_else(|| uri_sans.first().cloned())
            .or_else(|| dns_sans.first().cloned());

        Ok(Self {
            org,
            owner,
            subject,
            is_resp_adapter,
            tls_authenticated: true,
        })
    }
}

fn read_der_tlv(input: &[u8]) -> Option<(u8, &[u8], &[u8])> {
    let &tag = input.first()?;
    let &len_byte = input.get(1)?;
    let (len, hdr_len) = if len_byte & 0x80 == 0 {
        (len_byte as usize, 2usize)
    } else {
        let num_bytes = (len_byte & 0x7F) as usize;
        if num_bytes == 0 || num_bytes > 4 || input.len() < 2 + num_bytes {
            return None;
        }
        let mut len = 0usize;
        for &b in &input[2..2 + num_bytes] {
            len = (len << 8) | (b as usize);
        }
        (len, 2 + num_bytes)
    };
    let end = hdr_len.checked_add(len)?;
    if end > input.len() {
        return None;
    }
    Some((tag, &input[hdr_len..end], &input[end..]))
}

fn parse_subject_dn(mut body: &[u8]) -> Result<(Vec<String>, Vec<String>, Vec<String>), String> {
    let mut os = Vec::new();
    let mut ous = Vec::new();
    let mut cns = Vec::new();
    while !body.is_empty() {
        let (set_tag, mut set_body, next_rdn) =
            read_der_tlv(body).ok_or_else(|| "zapdb-kv: malformed RDN")?;
        body = next_rdn;
        if set_tag != 0x31 {
            continue;
        }
        while !set_body.is_empty() {
            let (atv_tag, atv_body, next_atv) =
                read_der_tlv(set_body).ok_or_else(|| "zapdb-kv: malformed ATV")?;
            set_body = next_atv;
            if atv_tag != 0x30 {
                continue;
            }
            let (oid_tag, oid, val_rest) =
                read_der_tlv(atv_body).ok_or_else(|| "zapdb-kv: malformed ATV OID")?;
            if oid_tag != 0x06 {
                continue;
            }
            let (_, val_bytes, _) =
                read_der_tlv(val_rest).ok_or_else(|| "zapdb-kv: malformed ATV value")?;
            let Ok(val) = std::str::from_utf8(val_bytes) else {
                continue;
            };
            let trimmed = val.trim();
            if trimmed.is_empty() {
                continue;
            }
            if oid == OID_ORG {
                os.push(trimmed.to_string());
            } else if oid == OID_OU {
                ous.push(trimmed.to_string());
            } else if oid == OID_CN {
                cns.push(trimmed.to_string());
            }
        }
    }
    Ok((os, ous, cns))
}

fn parse_san_extensions(
    val: &[u8],
    dns_sans: &mut Vec<String>,
    uri_sans: &mut Vec<String>,
) -> Result<(), String> {
    let (exts_tag, mut exts, _) =
        read_der_tlv(val).ok_or_else(|| "zapdb-kv: malformed Extensions SEQUENCE")?;
    if exts_tag != 0x30 {
        return Err("zapdb-kv: Extensions wrapper is not SEQUENCE".into());
    }
    while !exts.is_empty() {
        let (ext_tag, ext_body, ext_rest) =
            read_der_tlv(exts).ok_or_else(|| "zapdb-kv: malformed Extension")?;
        exts = ext_rest;
        if ext_tag != 0x30 {
            continue;
        }
        let (oid_tag, oid_bytes, mut ext_cur) =
            read_der_tlv(ext_body).ok_or_else(|| "zapdb-kv: malformed Extension OID")?;
        if oid_tag != 0x06 || oid_bytes != OID_SAN {
            continue;
        }
        if ext_cur.first() == Some(&0x01) {
            let (_, _, next) =
                read_der_tlv(ext_cur).ok_or_else(|| "zapdb-kv: malformed SAN critical flag")?;
            ext_cur = next;
        }
        let (oct_tag, oct_val, _) =
            read_der_tlv(ext_cur).ok_or_else(|| "zapdb-kv: malformed SAN extnValue")?;
        if oct_tag != 0x04 {
            return Err("zapdb-kv: SAN extnValue is not OCTET STRING".into());
        }
        let (gn_tag, mut gn_cur, _) =
            read_der_tlv(oct_val).ok_or_else(|| "zapdb-kv: malformed GeneralNames")?;
        if gn_tag != 0x30 {
            return Err("zapdb-kv: GeneralNames is not SEQUENCE".into());
        }
        while !gn_cur.is_empty() {
            let (name_tag, name_val, gn_rest) =
                read_der_tlv(gn_cur).ok_or_else(|| "zapdb-kv: malformed GeneralName")?;
            gn_cur = gn_rest;
            if name_tag == 0x82 {
                if let Ok(s) = std::str::from_utf8(name_val) {
                    dns_sans.push(s.to_string());
                }
            } else if name_tag == 0x86 {
                if let Ok(s) = std::str::from_utf8(name_val) {
                    uri_sans.push(s.to_string());
                }
            }
        }
    }
    Ok(())
}

fn is_rns_zt_name(name: &str) -> bool {
    let low = name.trim().trim_end_matches('.').to_ascii_lowercase();
    low == "rns.zt" || low.ends_with(".rns.zt")
}

fn is_resp_service_name(name: &str) -> bool {
    let low = name.trim().trim_end_matches('.').to_ascii_lowercase();
    low == "service.resp" || low.starts_with("service.resp.")
}

fn is_resp_spiffe_uri(uri: &str) -> bool {
    let low = uri.trim().to_ascii_lowercase();
    low.starts_with("spiffe://")
        && (low.ends_with("/service/resp")
            || low.ends_with("/service.resp")
            || low.ends_with("/sa/service.resp"))
}

fn is_admin_dns_san(name: &str) -> bool {
    let low = name.trim().trim_end_matches('.').to_ascii_lowercase();
    low == "admin.hanzo.zt"
        || low.ends_with(".admin.hanzo.zt")
        || low == "admin.zt"
        || low.ends_with(".admin.zt")
}

fn is_admin_spiffe_uri(uri: &str) -> bool {
    let low = uri.trim().to_ascii_lowercase();
    low.starts_with("spiffe://")
        && (low.contains("/owner/admin/")
            || low.ends_with("/owner/admin")
            || low.contains("/org/admin/")
            || low.ends_with("/org/admin"))
}

fn normalize_org_candidate(raw: &str) -> Option<String> {
    let s = raw.trim().to_ascii_lowercase();
    if is_valid_ns_segment(&s) {
        Some(s)
    } else {
        None
    }
}

fn extract_org_from_spiffe_uri(uri: &str) -> Option<String> {
    let rest = uri.trim().strip_prefix("spiffe://")?;
    let (_, path) = rest.split_once('/')?;
    let mut parts = path.split('/').filter(|p| !p.is_empty());
    while let Some(seg) = parts.next() {
        if seg.eq_ignore_ascii_case("org") || seg.eq_ignore_ascii_case("ns") {
            let org = parts.next()?;
            return normalize_org_candidate(org);
        }
    }
    None
}

fn extract_org_from_dns_san(dns: &str) -> Option<String> {
    let low = dns.trim().trim_end_matches('.').to_ascii_lowercase();
    if low.is_empty() || is_rns_zt_name(&low) || is_resp_service_name(&low) {
        return None;
    }
    let labels: Vec<&str> = low.split('.').collect();
    if labels.len() >= 4 && labels[labels.len() - 1] == "zt" {
        let brand = labels[labels.len() - 2];
        if matches!(brand, "hanzo" | "lux" | "zoo") {
            let org = labels[labels.len() - 3];
            if org != "service" && org != "rns" {
                return normalize_org_candidate(org);
            }
        }
    }
    if labels.len() >= 3 && labels[labels.len() - 1] == "zt" {
        let org = labels[labels.len() - 2];
        if org != "rns" {
            return normalize_org_candidate(org);
        }
    }
    None
}

// ── Strict Namespace & Key Validation (Zero Prefix Escape) ───────────────────

#[derive(Debug, Clone, PartialEq, Eq)]
struct ValidatedNamespace {
    org: String,
    project: String,
}

impl ValidatedNamespace {
    /// Canonical storage prefix: `kv/<verified_org>/<verified_project>/`.
    fn prefix(&self) -> String {
        format!("{KV_KEY_PREFIX}{}/{}/", self.org, self.project)
    }

    /// Canonical full storage key: `kv/<verified_org>/<verified_project>/<key>`.
    fn full_key(&self, key: &str) -> String {
        format!("{KV_KEY_PREFIX}{}/{}/{key}", self.org, self.project)
    }

    /// Canonical PubSub broker scope key: `(org, project, channel)`.
    fn channel_key(&self, channel: &str) -> PubSubChannelKey {
        PubSubChannelKey {
            org: self.org.clone(),
            project: self.project.clone(),
            channel: channel.to_string(),
        }
    }

    /// Canonical `StreamFrame.stream_id`: `<org>/<project>/<channel>`.
    fn stream_id(&self, channel: &str) -> String {
        format!("{}/{}/{channel}", self.org, self.project)
    }
}

fn is_valid_ns_segment(seg: &str) -> bool {
    if seg.is_empty() || seg.len() > MAX_NS_SEG_LEN || seg == "." || seg == ".." {
        return false;
    }
    if seg.contains("..") || seg.contains('\0') {
        return false;
    }
    seg.bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
}

/// Validates `ns` (`<org>/<project>`). Rejects empty org/project, NUL bytes, `..`,
/// slashes beyond the single `<org>/<project>` separator, and invalid characters.
fn parse_and_validate_ns(ns: &str) -> Result<ValidatedNamespace, &'static str> {
    if ns.is_empty() || ns.contains('\0') || ns.contains("..") {
        return Err("invalid namespace");
    }
    let Some((org_raw, proj_raw)) = ns.split_once('/') else {
        return Err("namespace must be <org>/<project>");
    };
    if proj_raw.contains('/') {
        return Err("namespace must contain exactly one '/'");
    }
    if !is_valid_ns_segment(org_raw) || !is_valid_ns_segment(proj_raw) {
        return Err("invalid org or project segment");
    }
    Ok(ValidatedNamespace {
        org: org_raw.to_ascii_lowercase(),
        project: proj_raw.to_ascii_lowercase(),
    })
}

/// Validates a non-empty tenant-local KV key or PubSub channel name.
/// Rejects NUL bytes, `..`, and oversized keys so no key can ever escape its prefix.
fn validate_key(key: &str) -> Result<&str, &'static str> {
    if key.is_empty() || key.len() > MAX_KEY_LEN {
        return Err("invalid key length");
    }
    if key.contains('\0') || key.contains("..") {
        return Err("forbidden key sequence");
    }
    Ok(key)
}

/// Validates an optional `SCAN` prefix or cursor (empty allowed; forbids NUL and `..`).
fn validate_prefix_or_cursor(val: &str) -> Result<&str, &'static str> {
    if val.len() > MAX_KEY_LEN || val.contains('\0') || val.contains("..") {
        return Err("forbidden prefix or cursor");
    }
    Ok(val)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum AuthError {
    InvalidNamespace,
    CrossTenantDenied,
}

fn authorize_ns(peer: &PeerTenantIdentity, ns_raw: &str) -> Result<ValidatedNamespace, AuthError> {
    let ns = parse_and_validate_ns(ns_raw).map_err(|_| AuthError::InvalidNamespace)?;
    if peer.can_delegate_any_org() {
        return Ok(ns);
    }
    if !peer.tls_authenticated {
        return Err(AuthError::CrossTenantDenied);
    }
    match peer.org.as_deref() {
        Some(cert_org) if cert_org.eq_ignore_ascii_case(&ns.org) => Ok(ns),
        _ => Err(AuthError::CrossTenantDenied),
    }
}

// ── Pure-Binary Little-Endian Reader / Writer Helpers ────────────────────────

struct BinReader<'a> {
    buf: &'a [u8],
    pos: usize,
}

impl<'a> BinReader<'a> {
    fn new(buf: &'a [u8]) -> Self {
        Self { buf, pos: 0 }
    }

    #[inline]
    fn remaining(&self) -> usize {
        self.buf.len().saturating_sub(self.pos)
    }

    fn read_u8(&mut self) -> Option<u8> {
        let v = *self.buf.get(self.pos)?;
        self.pos += 1;
        Some(v)
    }

    fn read_u16(&mut self) -> Option<u16> {
        let s = self.buf.get(self.pos..self.pos + 2)?;
        self.pos += 2;
        Some(u16::from_le_bytes([s[0], s[1]]))
    }

    fn read_u32(&mut self) -> Option<u32> {
        let s = self.buf.get(self.pos..self.pos + 4)?;
        self.pos += 4;
        Some(u32::from_le_bytes([s[0], s[1], s[2], s[3]]))
    }

    fn read_u64(&mut self) -> Option<u64> {
        let s = self.buf.get(self.pos..self.pos + 8)?;
        self.pos += 8;
        Some(u64::from_le_bytes(s.try_into().ok()?))
    }

    fn read_i64(&mut self) -> Option<i64> {
        let s = self.buf.get(self.pos..self.pos + 8)?;
        self.pos += 8;
        Some(i64::from_le_bytes(s.try_into().ok()?))
    }

    fn read_f64(&mut self) -> Option<f64> {
        let s = self.buf.get(self.pos..self.pos + 8)?;
        self.pos += 8;
        Some(f64::from_le_bytes(s.try_into().ok()?))
    }

    fn read_u16_str(&mut self) -> Option<&'a str> {
        let len = self.read_u16()? as usize;
        let end = self.pos.checked_add(len)?;
        let s = self.buf.get(self.pos..end)?;
        self.pos = end;
        std::str::from_utf8(s).ok()
    }

    fn read_u16_bytes(&mut self) -> Option<&'a [u8]> {
        let len = self.read_u16()? as usize;
        let end = self.pos.checked_add(len)?;
        let s = self.buf.get(self.pos..end)?;
        self.pos = end;
        Some(s)
    }

    fn read_u32_bytes(&mut self) -> Option<&'a [u8]> {
        let len = self.read_u32()? as usize;
        if len > MAX_VALUE_LEN {
            return None;
        }
        let end = self.pos.checked_add(len)?;
        let s = self.buf.get(self.pos..end)?;
        self.pos = end;
        Some(s)
    }
}

#[inline]
fn push_u16_bytes(out: &mut Vec<u8>, b: &[u8]) {
    let n = b.len().min(u16::MAX as usize) as u16;
    out.extend_from_slice(&n.to_le_bytes());
    out.extend_from_slice(&b[..n as usize]);
}

#[inline]
fn push_u32_bytes(out: &mut Vec<u8>, b: &[u8]) {
    let n = b.len().min(u32::MAX as usize) as u32;
    out.extend_from_slice(&n.to_le_bytes());
    out.extend_from_slice(&b[..n as usize]);
}

// ── Canonical `0x84` StreamFrame Binary Codec (`edge.BuildStreamFrame`) ──────

/// Encodes a zero-JSON `lux.network/zap` `MsgTypeStreamFrame (0x84)` message byte-for-byte
/// identical to `hanzoai/gateway/v2/edge::BuildStreamFrame`.
pub fn encode_stream_frame(stream_id: &str, seq: u64, flags: u32, data: &[u8]) -> Vec<u8> {
    let mut buf = Vec::with_capacity(ZAP_HEADER_SIZE + SF_SLOT_SIZE + stream_id.len() + data.len());
    buf.resize(ZAP_HEADER_SIZE + SF_SLOT_SIZE, 0);

    let root = ZAP_HEADER_SIZE;
    buf[root + SF_SEQ..root + SF_SEQ + 8].copy_from_slice(&seq.to_le_bytes());
    buf[root + SF_FLAGS..root + SF_FLAGS + 4].copy_from_slice(&flags.to_le_bytes());

    write_zap_var_field(&mut buf, root, SF_STREAM_ID, stream_id.as_bytes());
    write_zap_var_field(&mut buf, root, SF_DATA, data);

    buf[0..4].copy_from_slice(&ZAP_MAGIC);
    buf[4..6].copy_from_slice(&ZAP_VERSION_2.to_le_bytes());
    buf[6..8].copy_from_slice(&(MSG_TYPE_STREAM_FRAME << 8).to_le_bytes());
    buf[8..12].copy_from_slice(&(root as u32).to_le_bytes());
    let total = buf.len() as u32;
    buf[12..16].copy_from_slice(&total.to_le_bytes());
    buf
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StreamFrameOwned {
    pub stream_id: String,
    pub seq: u64,
    pub flags: u32,
    pub data: Vec<u8>,
}

/// Decodes a zero-JSON `MsgTypeStreamFrame (0x84)` ZAP message.
pub fn decode_stream_frame(raw: &[u8]) -> Result<StreamFrameOwned, String> {
    let msg = ZapMessageView::parse(raw)?;
    if msg.msg_type() != MSG_TYPE_STREAM_FRAME {
        return Err(format!(
            "zapdb-kv: expected StreamFrame (0x{MSG_TYPE_STREAM_FRAME:02x}), got 0x{:02x}",
            msg.msg_type()
        ));
    }
    let root = msg.root();
    let seq = root.i64_at(SF_SEQ) as u64;
    let flags = root.u32_at(SF_FLAGS);
    let stream_id = root.text_at(SF_STREAM_ID)?.to_string();
    let data = root.bytes_at(SF_DATA)?.to_vec();
    Ok(StreamFrameOwned {
        stream_id,
        seq,
        flags,
        data,
    })
}

#[inline]
fn write_zap_var_field(buf: &mut Vec<u8>, start_pos: usize, field_offset: usize, bytes: &[u8]) {
    let field_abs = start_pos + field_offset;
    if bytes.is_empty() {
        buf[field_abs..field_abs + 4].copy_from_slice(&0u32.to_le_bytes());
        buf[field_abs + 4..field_abs + 8].copy_from_slice(&0u32.to_le_bytes());
        return;
    }
    let data_pos = buf.len();
    buf.extend_from_slice(bytes);
    let rel_offset = (data_pos - field_abs) as u32;
    buf[field_abs..field_abs + 4].copy_from_slice(&rel_offset.to_le_bytes());
    buf[field_abs + 4..field_abs + 8].copy_from_slice(&(bytes.len() as u32).to_le_bytes());
}

// ── Public Wire Encoders (Canonical Golden Reference for `0x60`–`0x6C`) ──────

pub fn encode_kv_get(ns: &str, key: &str) -> Vec<u8> {
    let mut out = Vec::with_capacity(4 + ns.len() + key.len());
    push_u16_bytes(&mut out, ns.as_bytes());
    push_u16_bytes(&mut out, key.as_bytes());
    out
}

pub fn encode_kv_set(ns: &str, key: &str, ttl_ms: u64, flags: u8, val: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(17 + ns.len() + key.len() + val.len());
    push_u16_bytes(&mut out, ns.as_bytes());
    push_u16_bytes(&mut out, key.as_bytes());
    out.extend_from_slice(&ttl_ms.to_le_bytes());
    out.push(flags);
    push_u32_bytes(&mut out, val);
    out
}

pub fn encode_kv_del(ns: &str, keys: &[&str]) -> Vec<u8> {
    let mut out = Vec::with_capacity(4 + ns.len() + keys.len() * 16);
    push_u16_bytes(&mut out, ns.as_bytes());
    out.extend_from_slice(&(keys.len().min(u16::MAX as usize) as u16).to_le_bytes());
    for k in keys.iter().take(u16::MAX as usize) {
        push_u16_bytes(&mut out, k.as_bytes());
    }
    out
}

pub fn encode_kv_incrby(ns: &str, key: &str, delta: i64) -> Vec<u8> {
    let mut out = Vec::with_capacity(12 + ns.len() + key.len());
    push_u16_bytes(&mut out, ns.as_bytes());
    push_u16_bytes(&mut out, key.as_bytes());
    out.extend_from_slice(&delta.to_le_bytes());
    out
}

pub fn encode_kv_expire_ttl(subop: u8, ns: &str, key: &str, ttl_ms: u64) -> Vec<u8> {
    let mut out = Vec::with_capacity(13 + ns.len() + key.len());
    out.push(subop);
    push_u16_bytes(&mut out, ns.as_bytes());
    push_u16_bytes(&mut out, key.as_bytes());
    out.extend_from_slice(&ttl_ms.to_le_bytes());
    out
}

pub fn encode_kv_mget(ns: &str, keys: &[&str]) -> Vec<u8> {
    let mut out = Vec::with_capacity(5 + ns.len() + keys.len() * 16);
    out.push(KV_MULTI_SUBOP_MGET);
    push_u16_bytes(&mut out, ns.as_bytes());
    out.extend_from_slice(&(keys.len().min(u16::MAX as usize) as u16).to_le_bytes());
    for k in keys.iter().take(u16::MAX as usize) {
        push_u16_bytes(&mut out, k.as_bytes());
    }
    out
}

pub fn encode_kv_mset(ns: &str, pairs: &[(&str, &[u8])]) -> Vec<u8> {
    let mut out = Vec::with_capacity(5 + ns.len() + pairs.len() * 32);
    out.push(KV_MULTI_SUBOP_MSET);
    push_u16_bytes(&mut out, ns.as_bytes());
    out.extend_from_slice(&(pairs.len().min(u16::MAX as usize) as u16).to_le_bytes());
    for (k, v) in pairs.iter().take(u16::MAX as usize) {
        push_u16_bytes(&mut out, k.as_bytes());
        push_u32_bytes(&mut out, v);
    }
    out
}

pub fn encode_kv_scan(ns: &str, prefix: &str, cursor: &str, limit: u32) -> Vec<u8> {
    let mut out = Vec::with_capacity(10 + ns.len() + prefix.len() + cursor.len());
    push_u16_bytes(&mut out, ns.as_bytes());
    push_u16_bytes(&mut out, prefix.as_bytes());
    push_u16_bytes(&mut out, cursor.as_bytes());
    out.extend_from_slice(&limit.to_le_bytes());
    out
}

pub fn encode_kv_cas(
    ns: &str,
    key: &str,
    expected: Option<&[u8]>,
    new_val: &[u8],
    ttl_ms: u64,
) -> Vec<u8> {
    let exp = expected.unwrap_or(&[]);
    let mut out = Vec::with_capacity(21 + ns.len() + key.len() + exp.len() + new_val.len());
    push_u16_bytes(&mut out, ns.as_bytes());
    push_u16_bytes(&mut out, key.as_bytes());
    out.push(u8::from(expected.is_some()));
    push_u32_bytes(&mut out, exp);
    push_u32_bytes(&mut out, new_val);
    out.extend_from_slice(&ttl_ms.to_le_bytes());
    out
}

pub fn encode_kv_pubsub(subop: u8, ns: &str, chan: &str, msg: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(9 + ns.len() + chan.len() + msg.len());
    out.push(subop);
    push_u16_bytes(&mut out, ns.as_bytes());
    push_u16_bytes(&mut out, chan.as_bytes());
    push_u32_bytes(&mut out, msg);
    out
}

// ── On-Disk Pure Binary Storage Record (`ZKV1`) ──────────────────────────────

#[derive(Debug, Clone, PartialEq)]
enum KvValue {
    String(Vec<u8>),
    Hash(BTreeMap<Vec<u8>, Vec<u8>>),
    List(VecDeque<Vec<u8>>),
    Set(BTreeSet<Vec<u8>>),
    ZSet(BTreeMap<Vec<u8>, f64>),
}

#[derive(Debug, Clone, PartialEq)]
struct StoredRecord {
    expires_at_ms: u64,
    value: KvValue,
}

impl StoredRecord {
    #[inline]
    fn is_expired(&self, now: u64) -> bool {
        self.expires_at_ms != 0 && self.expires_at_ms <= now
    }

    fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(REC_HDR_LEN + 32);
        out.extend_from_slice(REC_MAGIC);
        let kind = match &self.value {
            KvValue::String(_) => REC_KIND_STRING,
            KvValue::Hash(_) => REC_KIND_HASH,
            KvValue::List(_) => REC_KIND_LIST,
            KvValue::Set(_) => REC_KIND_SET,
            KvValue::ZSet(_) => REC_KIND_ZSET,
        };
        out.push(kind);
        out.extend_from_slice(&self.expires_at_ms.to_le_bytes());
        match &self.value {
            KvValue::String(b) => out.extend_from_slice(b),
            KvValue::Hash(map) => {
                out.extend_from_slice(&(map.len() as u32).to_le_bytes());
                for (k, v) in map {
                    push_u32_bytes(&mut out, k);
                    push_u32_bytes(&mut out, v);
                }
            }
            KvValue::List(list) => {
                out.extend_from_slice(&(list.len() as u32).to_le_bytes());
                for elem in list {
                    push_u32_bytes(&mut out, elem);
                }
            }
            KvValue::Set(set) => {
                out.extend_from_slice(&(set.len() as u32).to_le_bytes());
                for member in set {
                    push_u32_bytes(&mut out, member);
                }
            }
            KvValue::ZSet(zset) => {
                out.extend_from_slice(&(zset.len() as u32).to_le_bytes());
                for (member, score) in zset {
                    out.extend_from_slice(&score.to_bits().to_le_bytes());
                    push_u32_bytes(&mut out, member);
                }
            }
        }
        out
    }

    fn decode(raw: &[u8]) -> Option<Self> {
        if raw.len() < REC_HDR_LEN || &raw[0..4] != REC_MAGIC {
            return None;
        }
        let kind = raw[4];
        let expires_at_ms = u64::from_le_bytes(raw[5..13].try_into().ok()?);
        let body = &raw[REC_HDR_LEN..];
        let value = match kind {
            REC_KIND_STRING => KvValue::String(body.to_vec()),
            REC_KIND_HASH => {
                let mut r = BinReader::new(body);
                let count = r.read_u32()? as usize;
                let mut map = BTreeMap::new();
                for _ in 0..count {
                    let f = r.read_u32_bytes()?.to_vec();
                    let v = r.read_u32_bytes()?.to_vec();
                    map.insert(f, v);
                }
                KvValue::Hash(map)
            }
            REC_KIND_LIST => {
                let mut r = BinReader::new(body);
                let count = r.read_u32()? as usize;
                let mut list = VecDeque::with_capacity(count.min(4096));
                for _ in 0..count {
                    list.push_back(r.read_u32_bytes()?.to_vec());
                }
                KvValue::List(list)
            }
            REC_KIND_SET => {
                let mut r = BinReader::new(body);
                let count = r.read_u32()? as usize;
                let mut set = BTreeSet::new();
                for _ in 0..count {
                    set.insert(r.read_u32_bytes()?.to_vec());
                }
                KvValue::Set(set)
            }
            REC_KIND_ZSET => {
                let mut r = BinReader::new(body);
                let count = r.read_u32()? as usize;
                let mut zset = BTreeMap::new();
                for _ in 0..count {
                    let score = f64::from_bits(r.read_u64()?);
                    let member = r.read_u32_bytes()?.to_vec();
                    zset.insert(member, score);
                }
                KvValue::ZSet(zset)
            }
            _ => return None,
        };
        Some(Self {
            expires_at_ms,
            value,
        })
    }

    /// Fast header-only check used by the periodic background TTL sweeper.
    #[inline]
    fn header_expires_at_ms(raw: &[u8]) -> Option<u64> {
        if raw.len() < REC_HDR_LEN || &raw[0..4] != REC_MAGIC {
            return None;
        }
        Some(u64::from_le_bytes(raw[5..13].try_into().ok()?))
    }
}

#[inline]
fn ttl_to_expires_at(ttl_ms: u64, now: u64) -> u64 {
    if ttl_ms == 0 {
        0
    } else {
        now.saturating_add(ttl_ms)
    }
}

// ── Multi-Tenant In-Process PubSub Broker (`0x6C` -> `0x84` StreamFrame) ─────

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct PubSubChannelKey {
    org: String,
    project: String,
    channel: String,
}

#[derive(Clone)]
pub(crate) enum PubSubSink {
    /// Direct `[be32 len][ZAP\0 0x84 StreamFrame]` writer channel.
    DirectBe32(mpsc::Sender<Vec<u8>>),
    /// Correlated Quasar ZAP v2 `[le32 len][ZAP\0 0x84 StreamFrame]` outbound sender.
    CorrelatedLe32(OutboundSender),
}

impl PubSubSink {
    fn try_send_stream_frame(&self, frame: Vec<u8>) -> bool {
        match self {
            Self::DirectBe32(tx) => tx.try_send(frame).is_ok(),
            Self::CorrelatedLe32(out_tx) => out_tx.send(frame),
        }
    }

    fn is_closed(&self) -> bool {
        match self {
            Self::DirectBe32(tx) => tx.is_closed(),
            Self::CorrelatedLe32(_) => false,
        }
    }
}

#[derive(Clone)]
struct SubscriberEntry {
    sink: PubSubSink,
    seq: Arc<AtomicU64>,
}

#[derive(Default)]
struct PubSubBroker {
    /// `channel_key -> (conn_id -> subscriber sink)`.
    channels: StdMutex<HashMap<PubSubChannelKey, HashMap<u64, SubscriberEntry>>>,
}

impl PubSubBroker {
    fn subscribe(
        &self,
        conn_id: u64,
        key: PubSubChannelKey,
        sink: PubSubSink,
        seq: Arc<AtomicU64>,
    ) {
        let mut map = self.channels.lock().unwrap();
        map.entry(key)
            .or_default()
            .insert(conn_id, SubscriberEntry { sink, seq });
    }

    fn unsubscribe(&self, conn_id: u64, key: &PubSubChannelKey) {
        let mut map = self.channels.lock().unwrap();
        if let Some(subs) = map.get_mut(key) {
            subs.remove(&conn_id);
            if subs.is_empty() {
                map.remove(key);
            }
        }
    }

    fn unsubscribe_many(&self, conn_id: u64, keys: &[PubSubChannelKey]) {
        if keys.is_empty() {
            return;
        }
        let mut map = self.channels.lock().unwrap();
        for key in keys {
            if let Some(subs) = map.get_mut(key) {
                subs.remove(&conn_id);
                if subs.is_empty() {
                    map.remove(key);
                }
            }
        }
    }

    fn publish(&self, key: &PubSubChannelKey, stream_id: &str, msg: &[u8]) -> u32 {
        let targets: Vec<(u64, SubscriberEntry)> = {
            let map = self.channels.lock().unwrap();
            match map.get(key) {
                Some(subs) => subs.iter().map(|(&id, e)| (id, e.clone())).collect(),
                None => return 0,
            }
        };

        let mut delivered = 0u32;
        let mut dead = Vec::new();
        for (conn_id, entry) in targets {
            let seq = entry.seq.fetch_add(1, Ordering::AcqRel) + 1;
            let frame = encode_stream_frame(stream_id, seq, STREAM_FLAG_DATA, msg);
            if entry.sink.try_send_stream_frame(frame) {
                delivered = delivered.saturating_add(1);
            } else if entry.sink.is_closed() {
                dead.push(conn_id);
            }
        }
        if !dead.is_empty() {
            let mut map = self.channels.lock().unwrap();
            if let Some(subs) = map.get_mut(key) {
                for id in dead {
                    subs.remove(&id);
                }
                if subs.is_empty() {
                    map.remove(key);
                }
            }
        }
        delivered
    }
}

/// Per-connection PubSub subscription tracker; automatically unsubscribes on drop.
pub struct KvPubSubConn {
    conn_id: u64,
    engine: Arc<ZapdbKvEngine>,
    sink: PubSubSink,
    seq: Arc<AtomicU64>,
    subscribed: StdMutex<HashSet<PubSubChannelKey>>,
}

impl KvPubSubConn {
    pub(crate) fn new(conn_id: u64, engine: Arc<ZapdbKvEngine>, sink: PubSubSink) -> Self {
        Self {
            conn_id,
            engine,
            sink,
            seq: Arc::new(AtomicU64::new(0)),
            subscribed: StdMutex::new(HashSet::new()),
        }
    }

    pub fn has_subscriptions(&self) -> bool {
        !self.subscribed.lock().unwrap().is_empty()
    }

    fn subscribe(&self, key: PubSubChannelKey) -> u32 {
        let mut set = self.subscribed.lock().unwrap();
        set.insert(key.clone());
        let count = set.len().min(u32::MAX as usize) as u32;
        drop(set);
        self.engine
            .pubsub
            .subscribe(self.conn_id, key, self.sink.clone(), Arc::clone(&self.seq));
        count
    }

    fn unsubscribe(&self, key: &PubSubChannelKey) -> u32 {
        let mut set = self.subscribed.lock().unwrap();
        set.remove(key);
        let count = set.len().min(u32::MAX as usize) as u32;
        drop(set);
        self.engine.pubsub.unsubscribe(self.conn_id, key);
        count
    }

    pub fn unsubscribe_all(&self) {
        let keys: Vec<PubSubChannelKey> = {
            let mut set = self.subscribed.lock().unwrap();
            set.drain().collect()
        };
        self.engine.pubsub.unsubscribe_many(self.conn_id, &keys);
    }
}

impl Drop for KvPubSubConn {
    fn drop(&mut self) {
        self.unsubscribe_all();
    }
}

// ── Unified Multi-Tenant `ZapdbKvEngine` ─────────────────────────────────────

/// Multi-tenant `zapdb` KV state machine backed by `hanzod`'s shared Quasar
/// `StorageBackend` (`zapdb_store.rs` / `QuasarBackend`).
pub struct ZapdbKvEngine {
    backend: Arc<dyn StorageBackend>,
    stripes: Vec<AsyncMutex<()>>,
    pubsub: PubSubBroker,
    op_sem: Arc<Semaphore>,
}

impl ZapdbKvEngine {
    pub fn new(backend: Arc<dyn StorageBackend>) -> Self {
        let mut stripes = Vec::with_capacity(LOCK_STRIPE_COUNT);
        for _ in 0..LOCK_STRIPE_COUNT {
            stripes.push(AsyncMutex::new(()));
        }
        Self {
            backend,
            stripes,
            pubsub: PubSubBroker::default(),
            op_sem: Arc::new(Semaphore::new(CORRELATED_MAX_INFLIGHT)),
        }
    }

    fn stripe_for(&self, full_key: &str) -> &AsyncMutex<()> {
        let mut h = DefaultHasher::new();
        full_key.hash(&mut h);
        &self.stripes[(h.finish() as usize) % self.stripes.len()]
    }

    /// Reads a key from `StorageBackend`, applying lazy TTL expiration on read.
    /// Returns `Ok(Some((mod_revision, StoredRecord)))` if live, or `Ok(None)` if absent/expired.
    async fn load_live(
        &self,
        full_key: &str,
        now: u64,
    ) -> Result<Option<(i64, StoredRecord)>, BackendError> {
        let (_, kv_opt) = self.backend.get(full_key, 0, false).await?;
        let Some(kv) = kv_opt else {
            return Ok(None);
        };
        let Some(rec) = StoredRecord::decode(&kv.value) else {
            return Ok(None);
        };
        if rec.is_expired(now) {
            // Best-effort CAS lazy deletion of the expired revision (never clobbers newer writes).
            let _ = self.backend.delete(full_key, kv.mod_revision).await;
            return Ok(None);
        }
        Ok(Some((kv.mod_revision, rec)))
    }

    /// Sweeps expired `kv/` entries in bounded batches using revision-checked CAS deletes.
    /// Intended to be invoked periodically by the QuasarZapServer background sweeper task.
    pub async fn sweep_expired_once(&self) -> Result<usize, BackendError> {
        let now = now_ms();
        let end = below(KV_KEY_PREFIX);
        let mut cursor = KV_KEY_PREFIX.to_string();
        let mut swept = 0usize;

        loop {
            let (_, kvs) = self
                .backend
                .list(&cursor, &end, SWEEP_BATCH_LIMIT, 0, false)
                .await?;
            if kvs.is_empty() {
                break;
            }
            let batch_len = kvs.len();
            let last_key = kvs.last().map(|kv| kv.key.clone()).unwrap_or_default();

            for kv in kvs {
                if let Some(exp) = StoredRecord::header_expires_at_ms(&kv.value) {
                    if exp != 0 && exp <= now {
                        if let Ok((_, _, true)) =
                            self.backend.delete(&kv.key, kv.mod_revision).await
                        {
                            swept += 1;
                        }
                    }
                }
            }

            if (batch_len as i64) < SWEEP_BATCH_LIMIT || last_key.is_empty() {
                break;
            }
            // Advance strictly past `last_key` for the next page.
            cursor = format!("{last_key}\x01");
            if cursor >= end {
                break;
            }
        }
        Ok(swept)
    }

    /// Executes one canonical `0x60`–`0x6C` KV operation under verified `peer` mTLS identity
    /// and returns the raw binary response payload.
    pub async fn execute_op(
        &self,
        op: u16,
        payload: &[u8],
        peer: &PeerTenantIdentity,
        pubsub_conn: Option<&KvPubSubConn>,
    ) -> Vec<u8> {
        match op {
            KV_OP_GET => self.exec_get(payload, peer).await,
            KV_OP_SET => self.exec_set(payload, peer).await,
            KV_OP_DEL => self.exec_del(payload, peer).await,
            KV_OP_INCRBY => self.exec_incrby(payload, peer).await,
            KV_OP_EXPIRE_TTL => self.exec_expire_ttl(payload, peer).await,
            KV_OP_MGET_MSET => self.exec_mget_mset(payload, peer).await,
            KV_OP_SCAN => self.exec_scan(payload, peer).await,
            KV_OP_CAS => self.exec_cas(payload, peer).await,
            KV_OP_HASH => self.exec_hash(payload, peer).await,
            KV_OP_LIST => self.exec_list(payload, peer).await,
            KV_OP_SET_OPS => self.exec_set_ops(payload, peer).await,
            KV_OP_ZSET => self.exec_zset(payload, peer).await,
            KV_OP_PUBSUB => self.exec_pubsub(payload, peer, pubsub_conn),
            _ => vec![KV_STATUS_ERR],
        }
    }

    // ── 0x60: KV_GET ─────────────────────────────────────────────────────────

    async fn exec_get(&self, payload: &[u8], peer: &PeerTenantIdentity) -> Vec<u8> {
        let mut r = BinReader::new(payload);
        let (Some(ns_raw), Some(key_raw)) = (r.read_u16_str(), r.read_u16_str()) else {
            return encode_status_u32_bytes(KV_STATUS_ERR, &[]);
        };
        if r.remaining() != 0 {
            return encode_status_u32_bytes(KV_STATUS_ERR, &[]);
        }
        let ns = match authorize_ns(peer, ns_raw) {
            Ok(ns) => ns,
            // Blind not_found prevents cross-tenant key existence oracles; malformed ns errors.
            Err(AuthError::CrossTenantDenied) => {
                return encode_status_u32_bytes(KV_STATUS_NOT_FOUND, &[]);
            }
            Err(AuthError::InvalidNamespace) => {
                return encode_status_u32_bytes(KV_STATUS_ERR, &[]);
            }
        };
        let Ok(key) = validate_key(key_raw) else {
            return encode_status_u32_bytes(KV_STATUS_ERR, &[]);
        };
        let full_key = ns.full_key(key);
        match self.load_live(&full_key, now_ms()).await {
            Ok(Some((
                _,
                StoredRecord {
                    value: KvValue::String(v),
                    ..
                },
            ))) => encode_status_u32_bytes(KV_STATUS_OK, &v),
            Ok(Some(_)) => encode_status_u32_bytes(KV_STATUS_ERR, &[]),
            Ok(None) => encode_status_u32_bytes(KV_STATUS_NOT_FOUND, &[]),
            Err(_) => encode_status_u32_bytes(KV_STATUS_ERR, &[]),
        }
    }

    // ── 0x61: KV_SET ─────────────────────────────────────────────────────────

    async fn exec_set(&self, payload: &[u8], peer: &PeerTenantIdentity) -> Vec<u8> {
        let mut r = BinReader::new(payload);
        let (Some(ns_raw), Some(key_raw), Some(ttl_ms), Some(flags), Some(val)) = (
            r.read_u16_str(),
            r.read_u16_str(),
            r.read_u64(),
            r.read_u8(),
            r.read_u32_bytes(),
        ) else {
            return vec![KV_STATUS_ERR];
        };
        if r.remaining() != 0 {
            return vec![KV_STATUS_ERR];
        }
        // Reject unknown flag bits or mutually exclusive NX+XX.
        if (flags & !(KV_SET_FLAG_NX | KV_SET_FLAG_XX)) != 0
            || (flags & KV_SET_FLAG_NX != 0 && flags & KV_SET_FLAG_XX != 0)
        {
            return vec![KV_STATUS_ERR];
        }
        let Ok(ns) = authorize_ns(peer, ns_raw) else {
            return vec![KV_STATUS_ERR];
        };
        let Ok(key) = validate_key(key_raw) else {
            return vec![KV_STATUS_ERR];
        };
        let full_key = ns.full_key(key);
        let _guard = self.stripe_for(&full_key).lock().await;

        let nx = (flags & KV_SET_FLAG_NX) != 0;
        let xx = (flags & KV_SET_FLAG_XX) != 0;

        for _ in 0..MAX_CAS_RETRIES {
            let now = now_ms();
            let rec = StoredRecord {
                expires_at_ms: ttl_to_expires_at(ttl_ms, now),
                value: KvValue::String(val.to_vec()),
            };
            let encoded = rec.encode();

            if !nx && !xx {
                return match self
                    .backend
                    .commit_batch(vec![BatchOp::PutOrUpdate {
                        key: full_key,
                        value: encoded,
                        expected_rev: None,
                        lease: 0,
                    }])
                    .await
                {
                    Ok((_, true)) => vec![KV_STATUS_OK],
                    _ => vec![KV_STATUS_ERR],
                };
            }

            let cur = match self.load_live(&full_key, now).await {
                Ok(v) => v,
                Err(_) => return vec![KV_STATUS_ERR],
            };

            if nx {
                if cur.is_some() {
                    return vec![KV_STATUS_CONDITION_NOT_MET];
                }
                match self
                    .backend
                    .commit_batch(vec![BatchOp::PutOrUpdate {
                        key: full_key.clone(),
                        value: encoded,
                        expected_rev: Some(0),
                        lease: 0,
                    }])
                    .await
                {
                    Ok((_, true)) => return vec![KV_STATUS_OK],
                    Ok((_, false)) => continue,
                    Err(_) => return vec![KV_STATUS_ERR],
                }
            } else {
                // xx
                let Some((rev, _)) = cur else {
                    return vec![KV_STATUS_CONDITION_NOT_MET];
                };
                match self
                    .backend
                    .commit_batch(vec![BatchOp::PutOrUpdate {
                        key: full_key.clone(),
                        value: encoded,
                        expected_rev: Some(rev),
                        lease: 0,
                    }])
                    .await
                {
                    Ok((_, true)) => return vec![KV_STATUS_OK],
                    Ok((_, false)) => continue,
                    Err(_) => return vec![KV_STATUS_ERR],
                }
            }
        }
        vec![KV_STATUS_ERR]
    }

    // ── 0x62: KV_DEL ─────────────────────────────────────────────────────────

    async fn exec_del(&self, payload: &[u8], peer: &PeerTenantIdentity) -> Vec<u8> {
        let mut r = BinReader::new(payload);
        let (Some(ns_raw), Some(count)) = (r.read_u16_str(), r.read_u16()) else {
            return encode_status_u32(KV_STATUS_ERR, 0);
        };
        let count = count as usize;
        if count > MAX_BATCH_ITEMS {
            return encode_status_u32(KV_STATUS_ERR, 0);
        }
        let mut keys = Vec::with_capacity(count.min(256));
        for _ in 0..count {
            let Some(k) = r.read_u16_str() else {
                return encode_status_u32(KV_STATUS_ERR, 0);
            };
            let Ok(valid) = validate_key(k) else {
                return encode_status_u32(KV_STATUS_ERR, 0);
            };
            keys.push(valid);
        }
        if r.remaining() != 0 {
            return encode_status_u32(KV_STATUS_ERR, 0);
        }
        let Ok(ns) = authorize_ns(peer, ns_raw) else {
            return encode_status_u32(KV_STATUS_ERR, 0);
        };

        let now = now_ms();
        let mut deleted = 0u32;
        for k in keys {
            let full_key = ns.full_key(k);
            let _guard = self.stripe_for(&full_key).lock().await;
            let live = match self.load_live(&full_key, now).await {
                Ok(v) => v,
                Err(_) => return encode_status_u32(KV_STATUS_ERR, deleted),
            };
            if let Some((rev, _)) = live {
                match self.backend.delete(&full_key, rev).await {
                    Ok((_, _, true)) => deleted = deleted.saturating_add(1),
                    Ok((_, _, false)) => {}
                    Err(_) => return encode_status_u32(KV_STATUS_ERR, deleted),
                }
            }
        }
        encode_status_u32(KV_STATUS_OK, deleted)
    }

    // ── 0x63: KV_INCRBY ──────────────────────────────────────────────────────

    async fn exec_incrby(&self, payload: &[u8], peer: &PeerTenantIdentity) -> Vec<u8> {
        let mut r = BinReader::new(payload);
        let (Some(ns_raw), Some(key_raw), Some(delta)) =
            (r.read_u16_str(), r.read_u16_str(), r.read_i64())
        else {
            return encode_status_i64(KV_STATUS_ERR, 0);
        };
        if r.remaining() != 0 {
            return encode_status_i64(KV_STATUS_ERR, 0);
        }
        let Ok(ns) = authorize_ns(peer, ns_raw) else {
            return encode_status_i64(KV_STATUS_ERR, 0);
        };
        let Ok(key) = validate_key(key_raw) else {
            return encode_status_i64(KV_STATUS_ERR, 0);
        };
        let full_key = ns.full_key(key);
        let _guard = self.stripe_for(&full_key).lock().await;

        for _ in 0..MAX_CAS_RETRIES {
            let now = now_ms();
            let cur = match self.load_live(&full_key, now).await {
                Ok(v) => v,
                Err(_) => return encode_status_i64(KV_STATUS_ERR, 0),
            };
            let (expected_rev, current_val, expires_at_ms) = match cur {
                None => (Some(0), 0i64, 0u64),
                Some((
                    rev,
                    StoredRecord {
                        expires_at_ms,
                        value: KvValue::String(bytes),
                    },
                )) => {
                    let Ok(s) = std::str::from_utf8(&bytes) else {
                        return encode_status_i64(KV_STATUS_ERR, 0);
                    };
                    let Ok(n) = s.trim().parse::<i64>() else {
                        return encode_status_i64(KV_STATUS_ERR, 0);
                    };
                    (Some(rev), n, expires_at_ms)
                }
                Some(_) => return encode_status_i64(KV_STATUS_ERR, 0),
            };

            let Some(new_val) = current_val.checked_add(delta) else {
                return encode_status_i64(KV_STATUS_ERR, 0);
            };
            let rec = StoredRecord {
                expires_at_ms,
                value: KvValue::String(new_val.to_string().into_bytes()),
            };
            match self
                .backend
                .commit_batch(vec![BatchOp::PutOrUpdate {
                    key: full_key.clone(),
                    value: rec.encode(),
                    expected_rev,
                    lease: 0,
                }])
                .await
            {
                Ok((_, true)) => return encode_status_i64(KV_STATUS_OK, new_val),
                Ok((_, false)) => continue,
                Err(_) => return encode_status_i64(KV_STATUS_ERR, 0),
            }
        }
        encode_status_i64(KV_STATUS_ERR, 0)
    }

    // ── 0x64: KV_EXPIRE_TTL ──────────────────────────────────────────────────

    async fn exec_expire_ttl(&self, payload: &[u8], peer: &PeerTenantIdentity) -> Vec<u8> {
        let mut r = BinReader::new(payload);
        let (Some(subop), Some(ns_raw), Some(key_raw), Some(ttl_ms)) = (
            r.read_u8(),
            r.read_u16_str(),
            r.read_u16_str(),
            r.read_u64(),
        ) else {
            return encode_status_i64(KV_STATUS_ERR, 0);
        };
        if r.remaining() != 0 {
            return encode_status_i64(KV_STATUS_ERR, 0);
        }
        let Ok(ns) = authorize_ns(peer, ns_raw) else {
            return encode_status_i64(KV_STATUS_ERR, 0);
        };
        let Ok(key) = validate_key(key_raw) else {
            return encode_status_i64(KV_STATUS_ERR, 0);
        };
        let full_key = ns.full_key(key);

        match subop {
            KV_EXPIRE_SUBOP_PEXPIRE => {
                let _guard = self.stripe_for(&full_key).lock().await;
                for _ in 0..MAX_CAS_RETRIES {
                    let now = now_ms();
                    let cur = match self.load_live(&full_key, now).await {
                        Ok(v) => v,
                        Err(_) => return encode_status_i64(KV_STATUS_ERR, 0),
                    };
                    let Some((rev, mut rec)) = cur else {
                        return encode_status_i64(KV_STATUS_OK, 0);
                    };
                    if ttl_ms == 0 {
                        match self.backend.delete(&full_key, rev).await {
                            Ok((_, _, true)) => return encode_status_i64(KV_STATUS_OK, 1),
                            Ok((_, _, false)) => continue,
                            Err(_) => return encode_status_i64(KV_STATUS_ERR, 0),
                        }
                    }
                    rec.expires_at_ms = now.saturating_add(ttl_ms);
                    match self
                        .backend
                        .commit_batch(vec![BatchOp::PutOrUpdate {
                            key: full_key.clone(),
                            value: rec.encode(),
                            expected_rev: Some(rev),
                            lease: 0,
                        }])
                        .await
                    {
                        Ok((_, true)) => return encode_status_i64(KV_STATUS_OK, 1),
                        Ok((_, false)) => continue,
                        Err(_) => return encode_status_i64(KV_STATUS_ERR, 0),
                    }
                }
                encode_status_i64(KV_STATUS_ERR, 0)
            }
            KV_EXPIRE_SUBOP_PTTL => {
                let now = now_ms();
                match self.load_live(&full_key, now).await {
                    Ok(None) => encode_status_i64(KV_STATUS_OK, -2),
                    Ok(Some((_, rec))) if rec.expires_at_ms == 0 => {
                        encode_status_i64(KV_STATUS_OK, -1)
                    }
                    Ok(Some((_, rec))) => {
                        let rem = rec.expires_at_ms.saturating_sub(now).min(i64::MAX as u64) as i64;
                        encode_status_i64(KV_STATUS_OK, rem)
                    }
                    Err(_) => encode_status_i64(KV_STATUS_ERR, 0),
                }
            }
            KV_EXPIRE_SUBOP_EXISTS => match self.load_live(&full_key, now_ms()).await {
                Ok(Some(_)) => encode_status_i64(KV_STATUS_OK, 1),
                Ok(None) => encode_status_i64(KV_STATUS_OK, 0),
                Err(_) => encode_status_i64(KV_STATUS_ERR, 0),
            },
            _ => encode_status_i64(KV_STATUS_ERR, 0),
        }
    }

    // ── 0x65: KV_MGET_MSET ───────────────────────────────────────────────────

    async fn exec_mget_mset(&self, payload: &[u8], peer: &PeerTenantIdentity) -> Vec<u8> {
        let mut r = BinReader::new(payload);
        let (Some(subop), Some(ns_raw), Some(count)) =
            (r.read_u8(), r.read_u16_str(), r.read_u16())
        else {
            return vec![KV_STATUS_ERR];
        };
        let count = count as usize;
        if count > MAX_BATCH_ITEMS {
            return vec![KV_STATUS_ERR];
        }

        match subop {
            KV_MULTI_SUBOP_MGET => {
                let mut keys = Vec::with_capacity(count.min(256));
                for _ in 0..count {
                    let Some(k) = r.read_u16_str() else {
                        return encode_mget_err();
                    };
                    let Ok(valid) = validate_key(k) else {
                        return encode_mget_err();
                    };
                    keys.push(valid);
                }
                if r.remaining() != 0 {
                    return encode_mget_err();
                }
                let Ok(ns) = authorize_ns(peer, ns_raw) else {
                    return encode_mget_err();
                };
                let now = now_ms();
                let mut out = Vec::with_capacity(3 + keys.len() * 16);
                out.push(KV_STATUS_OK);
                out.extend_from_slice(&(keys.len() as u16).to_le_bytes());
                for k in keys {
                    let full_key = ns.full_key(k);
                    match self.load_live(&full_key, now).await {
                        Ok(Some((
                            _,
                            StoredRecord {
                                value: KvValue::String(v),
                                ..
                            },
                        ))) => {
                            out.push(1);
                            push_u32_bytes(&mut out, &v);
                        }
                        Ok(_) => {
                            out.push(0);
                            out.extend_from_slice(&0u32.to_le_bytes());
                        }
                        Err(_) => return encode_mget_err(),
                    }
                }
                out
            }
            KV_MULTI_SUBOP_MSET => {
                let mut pairs = Vec::with_capacity(count.min(256));
                for _ in 0..count {
                    let (Some(k), Some(v)) = (r.read_u16_str(), r.read_u32_bytes()) else {
                        return vec![KV_STATUS_ERR];
                    };
                    let Ok(valid) = validate_key(k) else {
                        return vec![KV_STATUS_ERR];
                    };
                    pairs.push((valid, v));
                }
                if r.remaining() != 0 {
                    return vec![KV_STATUS_ERR];
                }
                let Ok(ns) = authorize_ns(peer, ns_raw) else {
                    return vec![KV_STATUS_ERR];
                };
                if pairs.is_empty() {
                    return vec![KV_STATUS_OK];
                }
                let mut ops = Vec::with_capacity(pairs.len());
                for (k, v) in pairs {
                    let rec = StoredRecord {
                        expires_at_ms: 0,
                        value: KvValue::String(v.to_vec()),
                    };
                    ops.push(BatchOp::PutOrUpdate {
                        key: ns.full_key(k),
                        value: rec.encode(),
                        expected_rev: None,
                        lease: 0,
                    });
                }
                match self.backend.commit_batch(ops).await {
                    Ok((_, true)) => vec![KV_STATUS_OK],
                    _ => vec![KV_STATUS_ERR],
                }
            }
            _ => vec![KV_STATUS_ERR],
        }
    }

    // ── 0x66: KV_SCAN ────────────────────────────────────────────────────────

    async fn exec_scan(&self, payload: &[u8], peer: &PeerTenantIdentity) -> Vec<u8> {
        let mut r = BinReader::new(payload);
        let (Some(ns_raw), Some(prefix_raw), Some(cursor_raw), Some(limit_raw)) = (
            r.read_u16_str(),
            r.read_u16_str(),
            r.read_u16_str(),
            r.read_u32(),
        ) else {
            return encode_scan_err();
        };
        if r.remaining() != 0 {
            return encode_scan_err();
        }
        let Ok(ns) = authorize_ns(peer, ns_raw) else {
            return encode_scan_err();
        };
        let (Ok(prefix), Ok(cursor)) = (
            validate_prefix_or_cursor(prefix_raw),
            validate_prefix_or_cursor(cursor_raw),
        ) else {
            return encode_scan_err();
        };

        let limit = if limit_raw == 0 {
            DEFAULT_SCAN_LIMIT
        } else {
            (limit_raw as usize).min(MAX_SCAN_LIMIT)
        };
        let ns_prefix = ns.prefix();
        let ns_end = below(&ns_prefix);
        let full_prefix = format!("{ns_prefix}{prefix}");
        let start = if cursor.is_empty() {
            full_prefix.clone()
        } else {
            let full_cursor = format!("{ns_prefix}{cursor}");
            if full_cursor >= full_prefix {
                full_cursor
            } else {
                full_prefix.clone()
            }
        };

        let now = now_ms();
        let mut matched: Vec<String> = Vec::with_capacity(limit.min(256));
        let mut has_more = false;
        let mut page_start = start;
        let skip_exact = if cursor.is_empty() {
            None
        } else {
            Some(format!("{ns_prefix}{cursor}"))
        };

        loop {
            let fetch_limit = ((limit - matched.len()) + 32).min(MAX_SCAN_LIMIT) as i64;
            let (_, kvs) = match self
                .backend
                .list(&page_start, &ns_end, fetch_limit, 0, false)
                .await
            {
                Ok(v) => v,
                Err(_) => return encode_scan_err(),
            };
            if kvs.is_empty() {
                break;
            }
            let batch_len = kvs.len();
            let last_raw_key = kvs.last().map(|kv| kv.key.clone()).unwrap_or_default();

            let mut left_prefix = false;
            for kv in kvs {
                if !kv.key.starts_with(&full_prefix) {
                    left_prefix = true;
                    break;
                }
                if skip_exact.as_deref() == Some(kv.key.as_str()) {
                    continue;
                }
                // Lazy TTL filter.
                match StoredRecord::header_expires_at_ms(&kv.value) {
                    Some(exp) if exp != 0 && exp <= now => {
                        let _ = self.backend.delete(&kv.key, kv.mod_revision).await;
                        continue;
                    }
                    None => continue,
                    _ => {}
                }
                if matched.len() == limit {
                    has_more = true;
                    break;
                }
                if let Some(local_key) = kv.key.strip_prefix(&ns_prefix) {
                    matched.push(local_key.to_string());
                }
            }

            if has_more
                || left_prefix
                || (batch_len as i64) < fetch_limit
                || last_raw_key.is_empty()
            {
                break;
            }
            page_start = format!("{last_raw_key}\x01");
            if page_start >= ns_end {
                break;
            }
        }

        let next_cursor = if has_more {
            matched.last().map(String::as_str).unwrap_or("")
        } else {
            ""
        };

        let mut out = Vec::with_capacity(7 + next_cursor.len() + matched.len() * 16);
        out.push(KV_STATUS_OK);
        push_u16_bytes(&mut out, next_cursor.as_bytes());
        out.extend_from_slice(&(matched.len() as u32).to_le_bytes());
        for k in &matched {
            push_u16_bytes(&mut out, k.as_bytes());
        }
        out
    }

    // ── 0x67: KV_CAS ─────────────────────────────────────────────────────────

    async fn exec_cas(&self, payload: &[u8], peer: &PeerTenantIdentity) -> Vec<u8> {
        let mut r = BinReader::new(payload);
        let (
            Some(ns_raw),
            Some(key_raw),
            Some(has_expected),
            Some(exp_bytes),
            Some(new_bytes),
            Some(ttl_ms),
        ) = (
            r.read_u16_str(),
            r.read_u16_str(),
            r.read_u8(),
            r.read_u32_bytes(),
            r.read_u32_bytes(),
            r.read_u64(),
        )
        else {
            return vec![KV_STATUS_ERR];
        };
        if r.remaining() != 0 {
            return vec![KV_STATUS_ERR];
        }
        let Ok(ns) = authorize_ns(peer, ns_raw) else {
            return vec![KV_STATUS_ERR];
        };
        let Ok(key) = validate_key(key_raw) else {
            return vec![KV_STATUS_ERR];
        };
        let full_key = ns.full_key(key);
        let _guard = self.stripe_for(&full_key).lock().await;

        for _ in 0..MAX_CAS_RETRIES {
            let now = now_ms();
            let cur = match self.load_live(&full_key, now).await {
                Ok(v) => v,
                Err(_) => return vec![KV_STATUS_ERR],
            };
            let expected_rev = if has_expected == 0 {
                if cur.is_some() {
                    return vec![KV_STATUS_MISMATCH];
                }
                Some(0)
            } else {
                match cur {
                    Some((
                        rev,
                        StoredRecord {
                            value: KvValue::String(cur_val),
                            ..
                        },
                    )) if cur_val.as_slice() == exp_bytes => Some(rev),
                    _ => return vec![KV_STATUS_MISMATCH],
                }
            };

            let rec = StoredRecord {
                expires_at_ms: ttl_to_expires_at(ttl_ms, now),
                value: KvValue::String(new_bytes.to_vec()),
            };
            match self
                .backend
                .commit_batch(vec![BatchOp::PutOrUpdate {
                    key: full_key.clone(),
                    value: rec.encode(),
                    expected_rev,
                    lease: 0,
                }])
                .await
            {
                Ok((_, true)) => return vec![KV_STATUS_OK],
                Ok((_, false)) => continue,
                Err(_) => return vec![KV_STATUS_ERR],
            }
        }
        vec![KV_STATUS_ERR]
    }

    // ── 0x68: KV_HASH ────────────────────────────────────────────────────────

    async fn exec_hash(&self, payload: &[u8], peer: &PeerTenantIdentity) -> Vec<u8> {
        let mut r = BinReader::new(payload);
        let (Some(subop), Some(ns_raw), Some(key_raw)) =
            (r.read_u8(), r.read_u16_str(), r.read_u16_str())
        else {
            return encode_status_u32(KV_STATUS_ERR, 0);
        };
        let Ok(ns) = authorize_ns(peer, ns_raw) else {
            return encode_status_u32(KV_STATUS_ERR, 0);
        };
        let Ok(key) = validate_key(key_raw) else {
            return encode_status_u32(KV_STATUS_ERR, 0);
        };
        let full_key = ns.full_key(key);

        match subop {
            KV_HASH_SUBOP_HGET => {
                let Some(field) = r.read_u16_bytes() else {
                    return encode_status_u32_bytes(KV_STATUS_ERR, &[]);
                };
                if r.remaining() != 0 {
                    return encode_status_u32_bytes(KV_STATUS_ERR, &[]);
                }
                match self.load_live(&full_key, now_ms()).await {
                    Ok(None) => encode_status_u32_bytes(KV_STATUS_NOT_FOUND, &[]),
                    Ok(Some((
                        _,
                        StoredRecord {
                            value: KvValue::Hash(map),
                            ..
                        },
                    ))) => match map.get(field) {
                        Some(val) => encode_status_u32_bytes(KV_STATUS_OK, val),
                        None => encode_status_u32_bytes(KV_STATUS_NOT_FOUND, &[]),
                    },
                    Ok(Some(_)) | Err(_) => encode_status_u32_bytes(KV_STATUS_ERR, &[]),
                }
            }
            KV_HASH_SUBOP_HSET => {
                let Some(count) = r.read_u16() else {
                    return encode_status_u32(KV_STATUS_ERR, 0);
                };
                let count = count as usize;
                if count > MAX_BATCH_ITEMS {
                    return encode_status_u32(KV_STATUS_ERR, 0);
                }
                let mut pairs = Vec::with_capacity(count.min(256));
                for _ in 0..count {
                    let (Some(f), Some(v)) = (r.read_u16_bytes(), r.read_u32_bytes()) else {
                        return encode_status_u32(KV_STATUS_ERR, 0);
                    };
                    pairs.push((f.to_vec(), v.to_vec()));
                }
                if r.remaining() != 0 {
                    return encode_status_u32(KV_STATUS_ERR, 0);
                }
                let _guard = self.stripe_for(&full_key).lock().await;
                for _ in 0..MAX_CAS_RETRIES {
                    let now = now_ms();
                    let cur = match self.load_live(&full_key, now).await {
                        Ok(v) => v,
                        Err(_) => return encode_status_u32(KV_STATUS_ERR, 0),
                    };
                    let (expected_rev, expires_at_ms, mut map) = match cur {
                        None => (Some(0), 0u64, BTreeMap::new()),
                        Some((
                            rev,
                            StoredRecord {
                                expires_at_ms,
                                value: KvValue::Hash(map),
                            },
                        )) => (Some(rev), expires_at_ms, map),
                        Some(_) => return encode_status_u32(KV_STATUS_ERR, 0),
                    };
                    let mut added = 0u32;
                    for (f, v) in &pairs {
                        if map.insert(f.clone(), v.clone()).is_none() {
                            added = added.saturating_add(1);
                        }
                    }
                    let rec = StoredRecord {
                        expires_at_ms,
                        value: KvValue::Hash(map),
                    };
                    match self
                        .backend
                        .commit_batch(vec![BatchOp::PutOrUpdate {
                            key: full_key.clone(),
                            value: rec.encode(),
                            expected_rev,
                            lease: 0,
                        }])
                        .await
                    {
                        Ok((_, true)) => return encode_status_u32(KV_STATUS_OK, added),
                        Ok((_, false)) => continue,
                        Err(_) => return encode_status_u32(KV_STATUS_ERR, 0),
                    }
                }
                encode_status_u32(KV_STATUS_ERR, 0)
            }
            KV_HASH_SUBOP_HDEL => {
                let Some(count) = r.read_u16() else {
                    return encode_status_u32(KV_STATUS_ERR, 0);
                };
                let count = count as usize;
                if count > MAX_BATCH_ITEMS {
                    return encode_status_u32(KV_STATUS_ERR, 0);
                }
                let mut fields = Vec::with_capacity(count.min(256));
                for _ in 0..count {
                    let Some(f) = r.read_u16_bytes() else {
                        return encode_status_u32(KV_STATUS_ERR, 0);
                    };
                    fields.push(f.to_vec());
                }
                if r.remaining() != 0 {
                    return encode_status_u32(KV_STATUS_ERR, 0);
                }
                let _guard = self.stripe_for(&full_key).lock().await;
                for _ in 0..MAX_CAS_RETRIES {
                    let now = now_ms();
                    let cur = match self.load_live(&full_key, now).await {
                        Ok(v) => v,
                        Err(_) => return encode_status_u32(KV_STATUS_ERR, 0),
                    };
                    let Some((
                        rev,
                        StoredRecord {
                            expires_at_ms,
                            value,
                        },
                    )) = cur
                    else {
                        return encode_status_u32(KV_STATUS_OK, 0);
                    };
                    let KvValue::Hash(mut map) = value else {
                        return encode_status_u32(KV_STATUS_ERR, 0);
                    };
                    let mut removed = 0u32;
                    for f in &fields {
                        if map.remove(f).is_some() {
                            removed = removed.saturating_add(1);
                        }
                    }
                    if removed == 0 {
                        return encode_status_u32(KV_STATUS_OK, 0);
                    }
                    let op = if map.is_empty() {
                        BatchOp::Delete {
                            key: full_key.clone(),
                            expected_rev: Some(rev),
                        }
                    } else {
                        BatchOp::PutOrUpdate {
                            key: full_key.clone(),
                            value: StoredRecord {
                                expires_at_ms,
                                value: KvValue::Hash(map),
                            }
                            .encode(),
                            expected_rev: Some(rev),
                            lease: 0,
                        }
                    };
                    match self.backend.commit_batch(vec![op]).await {
                        Ok((_, true)) => return encode_status_u32(KV_STATUS_OK, removed),
                        Ok((_, false)) => continue,
                        Err(_) => return encode_status_u32(KV_STATUS_ERR, 0),
                    }
                }
                encode_status_u32(KV_STATUS_ERR, 0)
            }
            KV_HASH_SUBOP_HGETALL => {
                if r.remaining() != 0 {
                    return encode_status_u32(KV_STATUS_ERR, 0);
                }
                match self.load_live(&full_key, now_ms()).await {
                    Ok(None) => encode_status_u32(KV_STATUS_OK, 0),
                    Ok(Some((
                        _,
                        StoredRecord {
                            value: KvValue::Hash(map),
                            ..
                        },
                    ))) => {
                        let mut out = Vec::with_capacity(5 + map.len() * 32);
                        out.push(KV_STATUS_OK);
                        out.extend_from_slice(&(map.len() as u32).to_le_bytes());
                        for (f, v) in map {
                            push_u16_bytes(&mut out, &f);
                            push_u32_bytes(&mut out, &v);
                        }
                        out
                    }
                    Ok(Some(_)) | Err(_) => encode_status_u32(KV_STATUS_ERR, 0),
                }
            }
            _ => encode_status_u32(KV_STATUS_ERR, 0),
        }
    }

    // ── 0x69: KV_LIST ────────────────────────────────────────────────────────

    async fn exec_list(&self, payload: &[u8], peer: &PeerTenantIdentity) -> Vec<u8> {
        let mut r = BinReader::new(payload);
        let (Some(subop), Some(ns_raw), Some(key_raw)) =
            (r.read_u8(), r.read_u16_str(), r.read_u16_str())
        else {
            return encode_status_u32(KV_STATUS_ERR, 0);
        };
        let Ok(ns) = authorize_ns(peer, ns_raw) else {
            return encode_status_u32(KV_STATUS_ERR, 0);
        };
        let Ok(key) = validate_key(key_raw) else {
            return encode_status_u32(KV_STATUS_ERR, 0);
        };
        let full_key = ns.full_key(key);

        match subop {
            KV_LIST_SUBOP_LPUSH | KV_LIST_SUBOP_RPUSH => {
                let Some(count) = r.read_u16() else {
                    return encode_status_u32(KV_STATUS_ERR, 0);
                };
                let count = count as usize;
                if count > MAX_BATCH_ITEMS {
                    return encode_status_u32(KV_STATUS_ERR, 0);
                }
                let mut elems = Vec::with_capacity(count.min(256));
                for _ in 0..count {
                    let Some(e) = r.read_u32_bytes() else {
                        return encode_status_u32(KV_STATUS_ERR, 0);
                    };
                    elems.push(e.to_vec());
                }
                if r.remaining() != 0 {
                    return encode_status_u32(KV_STATUS_ERR, 0);
                }
                let _guard = self.stripe_for(&full_key).lock().await;
                for _ in 0..MAX_CAS_RETRIES {
                    let now = now_ms();
                    let cur = match self.load_live(&full_key, now).await {
                        Ok(v) => v,
                        Err(_) => return encode_status_u32(KV_STATUS_ERR, 0),
                    };
                    let (expected_rev, expires_at_ms, mut list) = match cur {
                        None => (Some(0), 0u64, VecDeque::new()),
                        Some((
                            rev,
                            StoredRecord {
                                expires_at_ms,
                                value: KvValue::List(list),
                            },
                        )) => (Some(rev), expires_at_ms, list),
                        Some(_) => return encode_status_u32(KV_STATUS_ERR, 0),
                    };
                    if subop == KV_LIST_SUBOP_LPUSH {
                        for e in &elems {
                            list.push_front(e.clone());
                        }
                    } else {
                        for e in &elems {
                            list.push_back(e.clone());
                        }
                    }
                    let new_len = list.len().min(u32::MAX as usize) as u32;
                    let rec = StoredRecord {
                        expires_at_ms,
                        value: KvValue::List(list),
                    };
                    match self
                        .backend
                        .commit_batch(vec![BatchOp::PutOrUpdate {
                            key: full_key.clone(),
                            value: rec.encode(),
                            expected_rev,
                            lease: 0,
                        }])
                        .await
                    {
                        Ok((_, true)) => return encode_status_u32(KV_STATUS_OK, new_len),
                        Ok((_, false)) => continue,
                        Err(_) => return encode_status_u32(KV_STATUS_ERR, 0),
                    }
                }
                encode_status_u32(KV_STATUS_ERR, 0)
            }
            KV_LIST_SUBOP_LPOP | KV_LIST_SUBOP_RPOP => {
                if r.remaining() != 0 {
                    return encode_status_u32_bytes(KV_STATUS_ERR, &[]);
                }
                let _guard = self.stripe_for(&full_key).lock().await;
                for _ in 0..MAX_CAS_RETRIES {
                    let now = now_ms();
                    let cur = match self.load_live(&full_key, now).await {
                        Ok(v) => v,
                        Err(_) => return encode_status_u32_bytes(KV_STATUS_ERR, &[]),
                    };
                    let Some((
                        rev,
                        StoredRecord {
                            expires_at_ms,
                            value,
                        },
                    )) = cur
                    else {
                        return encode_status_u32_bytes(KV_STATUS_NOT_FOUND, &[]);
                    };
                    let KvValue::List(mut list) = value else {
                        return encode_status_u32_bytes(KV_STATUS_ERR, &[]);
                    };
                    let popped = if subop == KV_LIST_SUBOP_LPOP {
                        list.pop_front()
                    } else {
                        list.pop_back()
                    };
                    let Some(elem) = popped else {
                        return encode_status_u32_bytes(KV_STATUS_NOT_FOUND, &[]);
                    };
                    let op = if list.is_empty() {
                        BatchOp::Delete {
                            key: full_key.clone(),
                            expected_rev: Some(rev),
                        }
                    } else {
                        BatchOp::PutOrUpdate {
                            key: full_key.clone(),
                            value: StoredRecord {
                                expires_at_ms,
                                value: KvValue::List(list),
                            }
                            .encode(),
                            expected_rev: Some(rev),
                            lease: 0,
                        }
                    };
                    match self.backend.commit_batch(vec![op]).await {
                        Ok((_, true)) => return encode_status_u32_bytes(KV_STATUS_OK, &elem),
                        Ok((_, false)) => continue,
                        Err(_) => return encode_status_u32_bytes(KV_STATUS_ERR, &[]),
                    }
                }
                encode_status_u32_bytes(KV_STATUS_ERR, &[])
            }
            KV_LIST_SUBOP_LRANGE => {
                let (Some(start), Some(stop)) = (r.read_i64(), r.read_i64()) else {
                    return encode_status_u32(KV_STATUS_ERR, 0);
                };
                if r.remaining() != 0 {
                    return encode_status_u32(KV_STATUS_ERR, 0);
                }
                match self.load_live(&full_key, now_ms()).await {
                    Ok(None) => encode_status_u32(KV_STATUS_OK, 0),
                    Ok(Some((
                        _,
                        StoredRecord {
                            value: KvValue::List(list),
                            ..
                        },
                    ))) => {
                        let len = list.len() as i64;
                        let mut s = if start < 0 { len + start } else { start };
                        let mut e = if stop < 0 { len + stop } else { stop };
                        if s < 0 {
                            s = 0;
                        }
                        if e >= len {
                            e = len - 1;
                        }
                        if s > e || len == 0 {
                            return encode_status_u32(KV_STATUS_OK, 0);
                        }
                        let su = s as usize;
                        let eu = e as usize;
                        let count = (eu - su + 1) as u32;
                        let mut out = Vec::with_capacity(5 + (count as usize) * 16);
                        out.push(KV_STATUS_OK);
                        out.extend_from_slice(&count.to_le_bytes());
                        for idx in su..=eu {
                            push_u32_bytes(&mut out, &list[idx]);
                        }
                        out
                    }
                    Ok(Some(_)) | Err(_) => encode_status_u32(KV_STATUS_ERR, 0),
                }
            }
            KV_LIST_SUBOP_LLEN => {
                if r.remaining() != 0 {
                    return encode_status_u32(KV_STATUS_ERR, 0);
                }
                match self.load_live(&full_key, now_ms()).await {
                    Ok(None) => encode_status_u32(KV_STATUS_OK, 0),
                    Ok(Some((
                        _,
                        StoredRecord {
                            value: KvValue::List(list),
                            ..
                        },
                    ))) => {
                        encode_status_u32(KV_STATUS_OK, list.len().min(u32::MAX as usize) as u32)
                    }
                    Ok(Some(_)) | Err(_) => encode_status_u32(KV_STATUS_ERR, 0),
                }
            }
            _ => encode_status_u32(KV_STATUS_ERR, 0),
        }
    }

    // ── 0x6A: KV_SET_OPS ─────────────────────────────────────────────────────

    async fn exec_set_ops(&self, payload: &[u8], peer: &PeerTenantIdentity) -> Vec<u8> {
        let mut r = BinReader::new(payload);
        let (Some(subop), Some(ns_raw), Some(key_raw)) =
            (r.read_u8(), r.read_u16_str(), r.read_u16_str())
        else {
            return encode_status_u32(KV_STATUS_ERR, 0);
        };
        let Ok(ns) = authorize_ns(peer, ns_raw) else {
            return encode_status_u32(KV_STATUS_ERR, 0);
        };
        let Ok(key) = validate_key(key_raw) else {
            return encode_status_u32(KV_STATUS_ERR, 0);
        };
        let full_key = ns.full_key(key);

        match subop {
            KV_SET_SUBOP_SADD => {
                let Some(count) = r.read_u16() else {
                    return encode_status_u32(KV_STATUS_ERR, 0);
                };
                let count = count as usize;
                if count > MAX_BATCH_ITEMS {
                    return encode_status_u32(KV_STATUS_ERR, 0);
                }
                let mut members = Vec::with_capacity(count.min(256));
                for _ in 0..count {
                    let Some(m) = r.read_u32_bytes() else {
                        return encode_status_u32(KV_STATUS_ERR, 0);
                    };
                    members.push(m.to_vec());
                }
                if r.remaining() != 0 {
                    return encode_status_u32(KV_STATUS_ERR, 0);
                }
                let _guard = self.stripe_for(&full_key).lock().await;
                for _ in 0..MAX_CAS_RETRIES {
                    let now = now_ms();
                    let cur = match self.load_live(&full_key, now).await {
                        Ok(v) => v,
                        Err(_) => return encode_status_u32(KV_STATUS_ERR, 0),
                    };
                    let (expected_rev, expires_at_ms, mut set) = match cur {
                        None => (Some(0), 0u64, BTreeSet::new()),
                        Some((
                            rev,
                            StoredRecord {
                                expires_at_ms,
                                value: KvValue::Set(set),
                            },
                        )) => (Some(rev), expires_at_ms, set),
                        Some(_) => return encode_status_u32(KV_STATUS_ERR, 0),
                    };
                    let mut added = 0u32;
                    for m in &members {
                        if set.insert(m.clone()) {
                            added = added.saturating_add(1);
                        }
                    }
                    let rec = StoredRecord {
                        expires_at_ms,
                        value: KvValue::Set(set),
                    };
                    match self
                        .backend
                        .commit_batch(vec![BatchOp::PutOrUpdate {
                            key: full_key.clone(),
                            value: rec.encode(),
                            expected_rev,
                            lease: 0,
                        }])
                        .await
                    {
                        Ok((_, true)) => return encode_status_u32(KV_STATUS_OK, added),
                        Ok((_, false)) => continue,
                        Err(_) => return encode_status_u32(KV_STATUS_ERR, 0),
                    }
                }
                encode_status_u32(KV_STATUS_ERR, 0)
            }
            KV_SET_SUBOP_SREM => {
                let Some(count) = r.read_u16() else {
                    return encode_status_u32(KV_STATUS_ERR, 0);
                };
                let count = count as usize;
                if count > MAX_BATCH_ITEMS {
                    return encode_status_u32(KV_STATUS_ERR, 0);
                }
                let mut members = Vec::with_capacity(count.min(256));
                for _ in 0..count {
                    let Some(m) = r.read_u32_bytes() else {
                        return encode_status_u32(KV_STATUS_ERR, 0);
                    };
                    members.push(m.to_vec());
                }
                if r.remaining() != 0 {
                    return encode_status_u32(KV_STATUS_ERR, 0);
                }
                let _guard = self.stripe_for(&full_key).lock().await;
                for _ in 0..MAX_CAS_RETRIES {
                    let now = now_ms();
                    let cur = match self.load_live(&full_key, now).await {
                        Ok(v) => v,
                        Err(_) => return encode_status_u32(KV_STATUS_ERR, 0),
                    };
                    let Some((
                        rev,
                        StoredRecord {
                            expires_at_ms,
                            value,
                        },
                    )) = cur
                    else {
                        return encode_status_u32(KV_STATUS_OK, 0);
                    };
                    let KvValue::Set(mut set) = value else {
                        return encode_status_u32(KV_STATUS_ERR, 0);
                    };
                    let mut removed = 0u32;
                    for m in &members {
                        if set.remove(m) {
                            removed = removed.saturating_add(1);
                        }
                    }
                    if removed == 0 {
                        return encode_status_u32(KV_STATUS_OK, 0);
                    }
                    let op = if set.is_empty() {
                        BatchOp::Delete {
                            key: full_key.clone(),
                            expected_rev: Some(rev),
                        }
                    } else {
                        BatchOp::PutOrUpdate {
                            key: full_key.clone(),
                            value: StoredRecord {
                                expires_at_ms,
                                value: KvValue::Set(set),
                            }
                            .encode(),
                            expected_rev: Some(rev),
                            lease: 0,
                        }
                    };
                    match self.backend.commit_batch(vec![op]).await {
                        Ok((_, true)) => return encode_status_u32(KV_STATUS_OK, removed),
                        Ok((_, false)) => continue,
                        Err(_) => return encode_status_u32(KV_STATUS_ERR, 0),
                    }
                }
                encode_status_u32(KV_STATUS_ERR, 0)
            }
            KV_SET_SUBOP_SMEMBERS => {
                if r.remaining() != 0 {
                    return encode_status_u32(KV_STATUS_ERR, 0);
                }
                match self.load_live(&full_key, now_ms()).await {
                    Ok(None) => encode_status_u32(KV_STATUS_OK, 0),
                    Ok(Some((
                        _,
                        StoredRecord {
                            value: KvValue::Set(set),
                            ..
                        },
                    ))) => {
                        let mut out = Vec::with_capacity(5 + set.len() * 16);
                        out.push(KV_STATUS_OK);
                        out.extend_from_slice(&(set.len() as u32).to_le_bytes());
                        for m in set {
                            push_u32_bytes(&mut out, &m);
                        }
                        out
                    }
                    Ok(Some(_)) | Err(_) => encode_status_u32(KV_STATUS_ERR, 0),
                }
            }
            KV_SET_SUBOP_SISMEMBER => {
                let Some(member) = r.read_u32_bytes() else {
                    return vec![KV_STATUS_ERR, 0];
                };
                if r.remaining() != 0 {
                    return vec![KV_STATUS_ERR, 0];
                }
                match self.load_live(&full_key, now_ms()).await {
                    Ok(None) => vec![KV_STATUS_OK, 0],
                    Ok(Some((
                        _,
                        StoredRecord {
                            value: KvValue::Set(set),
                            ..
                        },
                    ))) => {
                        vec![KV_STATUS_OK, u8::from(set.contains(member))]
                    }
                    Ok(Some(_)) | Err(_) => vec![KV_STATUS_ERR, 0],
                }
            }
            _ => encode_status_u32(KV_STATUS_ERR, 0),
        }
    }

    // ── 0x6B: KV_ZSET ────────────────────────────────────────────────────────

    async fn exec_zset(&self, payload: &[u8], peer: &PeerTenantIdentity) -> Vec<u8> {
        let mut r = BinReader::new(payload);
        let (Some(subop), Some(ns_raw), Some(key_raw)) =
            (r.read_u8(), r.read_u16_str(), r.read_u16_str())
        else {
            return encode_status_u32(KV_STATUS_ERR, 0);
        };
        let Ok(ns) = authorize_ns(peer, ns_raw) else {
            return encode_status_u32(KV_STATUS_ERR, 0);
        };
        let Ok(key) = validate_key(key_raw) else {
            return encode_status_u32(KV_STATUS_ERR, 0);
        };
        let full_key = ns.full_key(key);

        match subop {
            KV_ZSET_SUBOP_ZADD => {
                let Some(count) = r.read_u16() else {
                    return encode_status_u32(KV_STATUS_ERR, 0);
                };
                let count = count as usize;
                if count > MAX_BATCH_ITEMS {
                    return encode_status_u32(KV_STATUS_ERR, 0);
                }
                let mut entries = Vec::with_capacity(count.min(256));
                for _ in 0..count {
                    let (Some(score), Some(member)) = (r.read_f64(), r.read_u32_bytes()) else {
                        return encode_status_u32(KV_STATUS_ERR, 0);
                    };
                    if score.is_nan() {
                        return encode_status_u32(KV_STATUS_ERR, 0);
                    }
                    entries.push((score, member.to_vec()));
                }
                if r.remaining() != 0 {
                    return encode_status_u32(KV_STATUS_ERR, 0);
                }
                let _guard = self.stripe_for(&full_key).lock().await;
                for _ in 0..MAX_CAS_RETRIES {
                    let now = now_ms();
                    let cur = match self.load_live(&full_key, now).await {
                        Ok(v) => v,
                        Err(_) => return encode_status_u32(KV_STATUS_ERR, 0),
                    };
                    let (expected_rev, expires_at_ms, mut zset) = match cur {
                        None => (Some(0), 0u64, BTreeMap::new()),
                        Some((
                            rev,
                            StoredRecord {
                                expires_at_ms,
                                value: KvValue::ZSet(zset),
                            },
                        )) => (Some(rev), expires_at_ms, zset),
                        Some(_) => return encode_status_u32(KV_STATUS_ERR, 0),
                    };
                    let mut added = 0u32;
                    for (score, member) in &entries {
                        if zset.insert(member.clone(), *score).is_none() {
                            added = added.saturating_add(1);
                        }
                    }
                    let rec = StoredRecord {
                        expires_at_ms,
                        value: KvValue::ZSet(zset),
                    };
                    match self
                        .backend
                        .commit_batch(vec![BatchOp::PutOrUpdate {
                            key: full_key.clone(),
                            value: rec.encode(),
                            expected_rev,
                            lease: 0,
                        }])
                        .await
                    {
                        Ok((_, true)) => return encode_status_u32(KV_STATUS_OK, added),
                        Ok((_, false)) => continue,
                        Err(_) => return encode_status_u32(KV_STATUS_ERR, 0),
                    }
                }
                encode_status_u32(KV_STATUS_ERR, 0)
            }
            KV_ZSET_SUBOP_ZREM => {
                let Some(count) = r.read_u16() else {
                    return encode_status_u32(KV_STATUS_ERR, 0);
                };
                let count = count as usize;
                if count > MAX_BATCH_ITEMS {
                    return encode_status_u32(KV_STATUS_ERR, 0);
                }
                let mut members = Vec::with_capacity(count.min(256));
                for _ in 0..count {
                    let Some(m) = r.read_u32_bytes() else {
                        return encode_status_u32(KV_STATUS_ERR, 0);
                    };
                    members.push(m.to_vec());
                }
                if r.remaining() != 0 {
                    return encode_status_u32(KV_STATUS_ERR, 0);
                }
                let _guard = self.stripe_for(&full_key).lock().await;
                for _ in 0..MAX_CAS_RETRIES {
                    let now = now_ms();
                    let cur = match self.load_live(&full_key, now).await {
                        Ok(v) => v,
                        Err(_) => return encode_status_u32(KV_STATUS_ERR, 0),
                    };
                    let Some((
                        rev,
                        StoredRecord {
                            expires_at_ms,
                            value,
                        },
                    )) = cur
                    else {
                        return encode_status_u32(KV_STATUS_OK, 0);
                    };
                    let KvValue::ZSet(mut zset) = value else {
                        return encode_status_u32(KV_STATUS_ERR, 0);
                    };
                    let mut removed = 0u32;
                    for m in &members {
                        if zset.remove(m).is_some() {
                            removed = removed.saturating_add(1);
                        }
                    }
                    if removed == 0 {
                        return encode_status_u32(KV_STATUS_OK, 0);
                    }
                    let op = if zset.is_empty() {
                        BatchOp::Delete {
                            key: full_key.clone(),
                            expected_rev: Some(rev),
                        }
                    } else {
                        BatchOp::PutOrUpdate {
                            key: full_key.clone(),
                            value: StoredRecord {
                                expires_at_ms,
                                value: KvValue::ZSet(zset),
                            }
                            .encode(),
                            expected_rev: Some(rev),
                            lease: 0,
                        }
                    };
                    match self.backend.commit_batch(vec![op]).await {
                        Ok((_, true)) => return encode_status_u32(KV_STATUS_OK, removed),
                        Ok((_, false)) => continue,
                        Err(_) => return encode_status_u32(KV_STATUS_ERR, 0),
                    }
                }
                encode_status_u32(KV_STATUS_ERR, 0)
            }
            KV_ZSET_SUBOP_ZRANGEBYSCORE => {
                let (Some(min), Some(max)) = (r.read_f64(), r.read_f64()) else {
                    return encode_status_u32(KV_STATUS_ERR, 0);
                };
                if min.is_nan() || max.is_nan() {
                    return encode_status_u32(KV_STATUS_ERR, 0);
                }
                let (offset, limit) = if r.remaining() == 0 {
                    (0usize, usize::MAX)
                } else if r.remaining() == 8 {
                    let off = r.read_u32().unwrap_or(0) as usize;
                    let lim_raw = r.read_u32().unwrap_or(0) as usize;
                    (off, if lim_raw == 0 { usize::MAX } else { lim_raw })
                } else {
                    return encode_status_u32(KV_STATUS_ERR, 0);
                };
                match self.load_live(&full_key, now_ms()).await {
                    Ok(None) => encode_status_u32(KV_STATUS_OK, 0),
                    Ok(Some((
                        _,
                        StoredRecord {
                            value: KvValue::ZSet(zset),
                            ..
                        },
                    ))) => {
                        let mut ordered: Vec<(f64, Vec<u8>)> = zset
                            .into_iter()
                            .filter(|(_, s)| *s >= min && *s <= max)
                            .map(|(m, s)| (s, m))
                            .collect();
                        ordered.sort_by(|a, b| a.0.total_cmp(&b.0).then_with(|| a.1.cmp(&b.1)));
                        let slice: Vec<(f64, Vec<u8>)> =
                            ordered.into_iter().skip(offset).take(limit).collect();
                        let mut out = Vec::with_capacity(5 + slice.len() * 24);
                        out.push(KV_STATUS_OK);
                        out.extend_from_slice(&(slice.len() as u32).to_le_bytes());
                        for (score, member) in slice {
                            out.extend_from_slice(&score.to_le_bytes());
                            push_u32_bytes(&mut out, &member);
                        }
                        out
                    }
                    Ok(Some(_)) | Err(_) => encode_status_u32(KV_STATUS_ERR, 0),
                }
            }
            KV_ZSET_SUBOP_ZCARD => {
                if r.remaining() != 0 {
                    return encode_status_u32(KV_STATUS_ERR, 0);
                }
                match self.load_live(&full_key, now_ms()).await {
                    Ok(None) => encode_status_u32(KV_STATUS_OK, 0),
                    Ok(Some((
                        _,
                        StoredRecord {
                            value: KvValue::ZSet(zset),
                            ..
                        },
                    ))) => {
                        encode_status_u32(KV_STATUS_OK, zset.len().min(u32::MAX as usize) as u32)
                    }
                    Ok(Some(_)) | Err(_) => encode_status_u32(KV_STATUS_ERR, 0),
                }
            }
            _ => encode_status_u32(KV_STATUS_ERR, 0),
        }
    }

    // ── 0x6C: KV_PUBSUB ──────────────────────────────────────────────────────

    fn exec_pubsub(
        &self,
        payload: &[u8],
        peer: &PeerTenantIdentity,
        pubsub_conn: Option<&KvPubSubConn>,
    ) -> Vec<u8> {
        let mut r = BinReader::new(payload);
        let (Some(subop), Some(ns_raw), Some(chan_raw)) =
            (r.read_u8(), r.read_u16_str(), r.read_u16_str())
        else {
            return encode_status_u32(KV_STATUS_ERR, 0);
        };
        let msg = if r.remaining() == 0 && subop != KV_PUBSUB_SUBOP_PUBLISH {
            &[][..]
        } else {
            let Some(m) = r.read_u32_bytes() else {
                return encode_status_u32(KV_STATUS_ERR, 0);
            };
            if r.remaining() != 0 {
                return encode_status_u32(KV_STATUS_ERR, 0);
            }
            m
        };
        let Ok(ns) = authorize_ns(peer, ns_raw) else {
            return encode_status_u32(KV_STATUS_ERR, 0);
        };
        let Ok(chan) = validate_key(chan_raw) else {
            return encode_status_u32(KV_STATUS_ERR, 0);
        };

        let key = ns.channel_key(chan);
        match subop {
            KV_PUBSUB_SUBOP_PUBLISH => {
                let stream_id = ns.stream_id(chan);
                let delivered = self.pubsub.publish(&key, &stream_id, msg);
                encode_status_u32(KV_STATUS_OK, delivered)
            }
            KV_PUBSUB_SUBOP_SUBSCRIBE => {
                let Some(conn) = pubsub_conn else {
                    return encode_status_u32(KV_STATUS_ERR, 0);
                };
                let count = conn.subscribe(key);
                encode_status_u32(KV_STATUS_OK, count)
            }
            KV_PUBSUB_SUBOP_UNSUBSCRIBE => {
                let Some(conn) = pubsub_conn else {
                    return encode_status_u32(KV_STATUS_ERR, 0);
                };
                let count = conn.unsubscribe(&key);
                encode_status_u32(KV_STATUS_OK, count)
            }
            _ => encode_status_u32(KV_STATUS_ERR, 0),
        }
    }
}

// ── Response Encoding Helpers ────────────────────────────────────────────────

#[inline]
fn encode_status_u32(status: u8, v: u32) -> Vec<u8> {
    let mut out = Vec::with_capacity(5);
    out.push(status);
    out.extend_from_slice(&v.to_le_bytes());
    out
}

#[inline]
fn encode_status_i64(status: u8, v: i64) -> Vec<u8> {
    let mut out = Vec::with_capacity(9);
    out.push(status);
    out.extend_from_slice(&v.to_le_bytes());
    out
}

#[inline]
fn encode_status_u32_bytes(status: u8, bytes: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(5 + bytes.len());
    out.push(status);
    push_u32_bytes(&mut out, bytes);
    out
}

#[inline]
fn encode_mget_err() -> Vec<u8> {
    vec![KV_STATUS_ERR, 0, 0]
}

#[inline]
fn encode_scan_err() -> Vec<u8> {
    vec![KV_STATUS_ERR, 0, 0, 0, 0, 0, 0]
}

// ── `:9999` Connection Handlers (Direct `[be32 len][ZAP\0 v2]` & Correlated) ──

/// Serves a direct `[be32 len][ZAP\0 v2]` multi-tenant `zapdb` KV (`0x60`–`0x6F`)
/// connection multiplexed on `:9999` (matching `hanzoai/resp` byte-for-byte), with a
/// dedicated outbound writer task so `0x84` `StreamFrame` PubSub pushes stream concurrently
/// without head-of-line blocking.
#[allow(clippy::too_many_arguments)]
pub(crate) async fn serve_direct_zapdb_kv<R, W>(
    mut reader: BufReader<R>,
    mut writer: W,
    mut read_buf: Vec<u8>,
    conn_id: u64,
    peer: PeerTenantIdentity,
    kv_engine: Arc<ZapdbKvEngine>,
    write_timeout: Duration,
    shutdown: Arc<AtomicBool>,
    shutdown_notify: Arc<Notify>,
) where
    R: AsyncRead + Unpin + Send + 'static,
    W: AsyncWrite + Unpin + Send + 'static,
{
    let (out_tx, mut out_rx) = mpsc::channel::<Vec<u8>>(DIRECT_OUTBOUND_QUEUE);
    let pubsub_conn = KvPubSubConn::new(
        conn_id,
        Arc::clone(&kv_engine),
        PubSubSink::DirectBe32(out_tx.clone()),
    );

    let mut writer_task = tokio::spawn(async move {
        let mut wbuf = Vec::with_capacity(4096);
        while let Some(frame) = out_rx.recv().await {
            if !matches!(
                tokio::time::timeout(
                    write_timeout,
                    write_zap_frame(&mut writer, &mut wbuf, &frame)
                )
                .await,
                Ok(Ok(()))
            ) {
                break;
            }
        }
        let _ = tokio::time::timeout(Duration::from_secs(2), writer.shutdown()).await;
    });

    let mut have_first = true;
    loop {
        if shutdown.load(Ordering::Acquire) {
            break;
        }
        if !have_first {
            let shut_fut = shutdown_notify.notified();
            tokio::pin!(shut_fut);
            if shutdown.load(Ordering::Acquire) {
                break;
            }
            let got = if pubsub_conn.has_subscriptions() {
                tokio::select! {
                    _ = &mut shut_fut => break,
                    res = read_zap_frame(&mut reader, &mut read_buf) => matches!(res, Ok(true)),
                }
            } else {
                tokio::select! {
                    _ = &mut shut_fut => break,
                    res = tokio::time::timeout(
                        DIRECT_IDLE_TIMEOUT,
                        read_zap_frame(&mut reader, &mut read_buf),
                    ) => matches!(res, Ok(Ok(true))),
                }
            };
            if !got {
                break;
            }
        }
        have_first = false;

        let Some((op, payload)) = decode_zap_raw_view(&read_buf) else {
            break;
        };
        if !is_zapdb_kv_op(op) {
            break;
        }

        let resp_payload = kv_engine
            .execute_op(op, payload, &peer, Some(&pubsub_conn))
            .await;
        let resp_frame = encode_zap_raw(op, &resp_payload);
        if out_tx.send(resp_frame).await.is_err() {
            break;
        }
    }

    pubsub_conn.unsubscribe_all();
    drop(pubsub_conn);
    drop(out_tx);
    if tokio::time::timeout(Duration::from_secs(2), &mut writer_task)
        .await
        .is_err()
    {
        writer_task.abort();
        let _ = writer_task.await;
    }
}

/// Dispatches a correlated Quasar ZAP v2 (`[le32 len][corr_id][flag][ZAP\0 v2]`) multi-tenant
/// `zapdb` KV (`0x60`–`0x6F`) request asynchronously without blocking the read loop.
#[allow(clippy::too_many_arguments)]
pub(crate) fn dispatch_correlated_zapdb_kv(
    op: u16,
    corr_id: u32,
    payload: Vec<u8>,
    peer: PeerTenantIdentity,
    kv_engine: Arc<ZapdbKvEngine>,
    pubsub_conn: Arc<KvPubSubConn>,
    out_tx: OutboundSender,
) {
    let Ok(permit) = Arc::clone(&kv_engine.op_sem).try_acquire_owned() else {
        let frame = encode_correlated_zap_raw(corr_id, ZAP_REQ_FLAG_RESP, op, &[KV_STATUS_ERR]);
        let _ = out_tx.send(frame);
        return;
    };
    tokio::spawn(async move {
        let _permit = permit;
        let resp_payload = kv_engine
            .execute_op(op, &payload, &peer, Some(pubsub_conn.as_ref()))
            .await;
        let frame = encode_correlated_zap_raw(corr_id, ZAP_REQ_FLAG_RESP, op, &resp_payload);
        let _ = out_tx.send(frame);
    });
}

// ── Comprehensive Unit & Pure-PQ mTLS Integration Tests ──────────────────────

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ha::cluster::{QuasarBackend, QuasarConfig};
    use crate::ha::quasar_tree::QuasarTree;
    use crate::ha::quasar_zap::{
        build_pure_pq_client_connector, decode_zap_node_id_handshake, encode_zap_node_id_handshake,
        read_le_frame, unwrap_zap_correlated, write_le_frame, QuasarZapServer,
        QuasarZapServerConfig, QuasarZapTlsConfig, ZAP_REQ_FLAG_REQ,
    };
    use base64::engine::general_purpose::STANDARD as B64;
    use base64::Engine as _;
    use ml_dsa::{MlDsa65, MlDsa87, Seed, SigningKey};
    use rustls_pki_types::ServerName;
    use sha2::{Digest, Sha256};
    use tempfile::TempDir;
    use tokio::net::TcpStream;

    const OID_ML_DSA_65: &[u8] = &[0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03, 0x12];
    const OID_ML_DSA_87: &[u8] = &[0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03, 0x13];

    fn der_tlv(tag: u8, content: &[u8]) -> Vec<u8> {
        let mut out = vec![tag];
        let len = content.len();
        if len < 0x80 {
            out.push(len as u8);
        } else if len <= 0xFF {
            out.push(0x81);
            out.push(len as u8);
        } else {
            out.push(0x82);
            out.push((len >> 8) as u8);
            out.push((len & 0xFF) as u8);
        }
        out.extend_from_slice(content);
        out
    }

    fn der_seq(items: &[Vec<u8>]) -> Vec<u8> {
        let mut body = Vec::new();
        for it in items {
            body.extend_from_slice(it);
        }
        der_tlv(0x30, &body)
    }

    fn der_set(items: &[Vec<u8>]) -> Vec<u8> {
        let mut body = Vec::new();
        for it in items {
            body.extend_from_slice(it);
        }
        der_tlv(0x31, &body)
    }

    fn der_int(n: u64) -> Vec<u8> {
        let bytes = n.to_be_bytes();
        let mut start = 0;
        while start < 7 && bytes[start] == 0 {
            start += 1;
        }
        let mut slice = bytes[start..].to_vec();
        if slice[0] & 0x80 != 0 {
            slice.insert(0, 0);
        }
        der_tlv(0x02, &slice)
    }

    fn der_bit_string(bytes: &[u8]) -> Vec<u8> {
        let mut content = Vec::with_capacity(1 + bytes.len());
        content.push(0);
        content.extend_from_slice(bytes);
        der_tlv(0x03, &content)
    }

    fn der_alg_id(oid: &[u8]) -> Vec<u8> {
        der_seq(&[der_tlv(0x06, oid)])
    }

    fn der_rdn(oid: &[u8], val: &str) -> Vec<u8> {
        der_set(&[der_seq(&[
            der_tlv(0x06, oid),
            der_tlv(0x0C, val.as_bytes()),
        ])])
    }

    fn der_name(o: Option<&str>, ou: Option<&str>, cn: &str) -> Vec<u8> {
        let mut rdns = Vec::new();
        if let Some(org) = o {
            rdns.push(der_rdn(OID_ORG, org));
        }
        if let Some(unit) = ou {
            rdns.push(der_rdn(OID_OU, unit));
        }
        rdns.push(der_rdn(OID_CN, cn));
        der_seq(&rdns)
    }

    fn der_validity() -> Vec<u8> {
        der_seq(&[
            der_tlv(0x17, b"250101000000Z"),
            der_tlv(0x17, b"350101000000Z"),
        ])
    }

    fn der_ext(oid: &[u8], critical: bool, val: &[u8]) -> Vec<u8> {
        let mut parts = vec![der_tlv(0x06, oid)];
        if critical {
            parts.push(der_tlv(0x01, &[0xFF]));
        }
        parts.push(der_tlv(0x04, val));
        der_seq(&parts)
    }

    fn pem_encode(label: &str, der: &[u8]) -> String {
        let b64 = B64.encode(der);
        let mut out = format!("-----BEGIN {label}-----\n");
        for chunk in b64.as_bytes().chunks(64) {
            out.push_str(std::str::from_utf8(chunk).unwrap());
            out.push('\n');
        }
        out.push_str(&format!("-----END {label}-----\n"));
        out
    }

    fn mldsa65_pkcs8_pem(seed: &[u8; 32]) -> String {
        let seed_choice = der_tlv(0x80, seed);
        let pkcs8 = der_seq(&[
            der_int(0),
            der_alg_id(OID_ML_DSA_65),
            der_tlv(0x04, &seed_choice),
        ]);
        pem_encode("PRIVATE KEY", &pkcs8)
    }

    fn mldsa87_ca_pem(cn: &str, ca_seed: &[u8; 32]) -> String {
        let ca_sk = SigningKey::<MlDsa87>::from_seed(&Seed::from(*ca_seed));
        let ca_pub = ca_sk.expanded_key().verifying_key().encode();
        let spki = der_seq(&[der_alg_id(OID_ML_DSA_87), der_bit_string(ca_pub.as_slice())]);
        let exts = vec![
            der_ext(
                &[0x55, 0x1D, 0x13],
                true,
                &der_seq(&[der_tlv(0x01, &[0xFF])]),
            ),
            der_ext(&[0x55, 0x1D, 0x0F], true, &der_tlv(0x03, &[0x01, 0x06])),
        ];
        let tbs = der_seq(&[
            der_tlv(0xA0, &der_int(2)),
            der_int(1),
            der_alg_id(OID_ML_DSA_87),
            der_name(None, None, cn),
            der_validity(),
            der_name(None, None, cn),
            spki,
            der_tlv(0xA3, &der_seq(&exts)),
        ]);
        let sig = ca_sk.expanded_key().sign_deterministic(&tbs, &[]).unwrap();
        let cert_der = der_seq(&[
            tbs,
            der_alg_id(OID_ML_DSA_87),
            der_bit_string(sig.encode().as_slice()),
        ]);
        pem_encode("CERTIFICATE", &cert_der)
    }

    #[allow(clippy::too_many_arguments)]
    fn mldsa65_leaf(
        serial: u64,
        issuer_cn: &str,
        o: Option<&str>,
        ou: Option<&str>,
        cn: &str,
        leaf_seed: &[u8; 32],
        ca_seed: &[u8; 32],
        san_dns: &[&str],
        san_uris: &[&str],
    ) -> (Vec<u8>, String, String) {
        let leaf_sk = SigningKey::<MlDsa65>::from_seed(&Seed::from(*leaf_seed));
        let leaf_pub = leaf_sk.expanded_key().verifying_key().encode();
        let spki = der_seq(&[
            der_alg_id(OID_ML_DSA_65),
            der_bit_string(leaf_pub.as_slice()),
        ]);
        let eku = der_seq(&[
            der_tlv(0x06, &[0x2B, 0x06, 0x01, 0x05, 0x05, 0x07, 0x03, 0x01]),
            der_tlv(0x06, &[0x2B, 0x06, 0x01, 0x05, 0x05, 0x07, 0x03, 0x02]),
        ]);
        let mut exts = vec![
            der_ext(&[0x55, 0x1D, 0x13], true, &der_seq(&[])),
            der_ext(&[0x55, 0x1D, 0x0F], true, &der_tlv(0x03, &[0x07, 0x80])),
            der_ext(&[0x55, 0x1D, 0x25], false, &eku),
        ];
        if !san_dns.is_empty() || !san_uris.is_empty() {
            let mut names = Vec::new();
            for d in san_dns {
                names.push(der_tlv(0x82, d.as_bytes()));
            }
            for u in san_uris {
                names.push(der_tlv(0x86, u.as_bytes()));
            }
            exts.push(der_ext(OID_SAN, false, &der_seq(&names)));
        }
        let tbs = der_seq(&[
            der_tlv(0xA0, &der_int(2)),
            der_int(serial),
            der_alg_id(OID_ML_DSA_87),
            der_name(None, None, issuer_cn),
            der_validity(),
            der_name(o, ou, cn),
            spki,
            der_tlv(0xA3, &der_seq(&exts)),
        ]);
        let ca_sk = SigningKey::<MlDsa87>::from_seed(&Seed::from(*ca_seed));
        let sig = ca_sk.expanded_key().sign_deterministic(&tbs, &[]).unwrap();
        let cert_der = der_seq(&[
            tbs,
            der_alg_id(OID_ML_DSA_87),
            der_bit_string(sig.encode().as_slice()),
        ]);
        let pem = pem_encode("CERTIFICATE", &cert_der);
        (cert_der, pem, mldsa65_pkcs8_pem(leaf_seed))
    }

    fn seed_from(tag: &str) -> [u8; 32] {
        Sha256::digest(tag.as_bytes()).into()
    }

    fn tenant_peer(org: &str) -> PeerTenantIdentity {
        PeerTenantIdentity {
            org: Some(org.to_string()),
            owner: Some(org.to_string()),
            subject: Some(format!("{org}/svc")),
            is_resp_adapter: false,
            tls_authenticated: true,
        }
    }

    fn superadmin_peer() -> PeerTenantIdentity {
        PeerTenantIdentity {
            org: Some("admin".to_string()),
            owner: Some("admin".to_string()),
            subject: Some("admin/root".to_string()),
            is_resp_adapter: false,
            tls_authenticated: true,
        }
    }

    fn resp_adapter_peer() -> PeerTenantIdentity {
        PeerTenantIdentity {
            org: Some("hanzo".to_string()),
            owner: Some("hanzo".to_string()),
            subject: Some("service.resp".to_string()),
            is_resp_adapter: true,
            tls_authenticated: true,
        }
    }

    async fn open_test_engine() -> (TempDir, Arc<dyn StorageBackend>, Arc<ZapdbKvEngine>) {
        let dir = TempDir::new().unwrap();
        let qcfg = QuasarConfig {
            data_dir: dir.path().join("quasar"),
            node_id: "zapdb-kv-unit-0".into(),
            listen_addr: String::new(),
            advertise_addr: String::new(),
            peers: Vec::new(),
            quorum: 1,
            heartbeat_interval: Duration::from_millis(200),
            lease_timeout: Duration::from_secs(5),
            rpc_timeout: Duration::from_secs(2),
            sync_writes: false,
            bft: None,
            peer_tls: None,
        };
        let qb = QuasarBackend::open(qcfg).await.unwrap();
        qb.start().await.unwrap();
        let backend: Arc<dyn StorageBackend> = Arc::new(qb);
        let engine = Arc::new(ZapdbKvEngine::new(Arc::clone(&backend)));
        (dir, backend, engine)
    }

    #[test]
    fn binary_codec_golden_vectors_and_stream_frame_roundtrip() {
        // Golden vector: KV_GET ("acme/prod", "k1")
        let get_raw = encode_kv_get("acme/prod", "k1");
        assert_eq!(
            get_raw,
            vec![9, 0, b'a', b'c', b'm', b'e', b'/', b'p', b'r', b'o', b'd', 2, 0, b'k', b'1',]
        );

        // Golden vector: KV_SET ("a/b", "k", ttl=1000, flags=NX, "hi")
        let set_raw = encode_kv_set("a/b", "k", 1000, KV_SET_FLAG_NX, b"hi");
        assert_eq!(
            set_raw,
            vec![
                3, 0, b'a', b'/', b'b', // ns
                1, 0, b'k', // key
                0xE8, 0x03, 0, 0, 0, 0, 0, 0, // ttl_ms = 1000 LE
                1, // flags = NX
                2, 0, 0, 0, b'h', b'i', // val
            ]
        );

        // Golden vector: KV_INCRBY ("a/b", "c", -5)
        let incr_raw = encode_kv_incrby("a/b", "c", -5);
        assert_eq!(&incr_raw[0..8], &[3, 0, b'a', b'/', b'b', 1, 0, b'c']);
        assert_eq!(&incr_raw[8..16], &(-5i64).to_le_bytes());

        // Golden vector: KV_CAS ("a/b", "k", Some("v1"), "v2", 500)
        let cas_raw = encode_kv_cas("a/b", "k", Some(b"v1"), b"v2", 500);
        assert_eq!(cas_raw[8], 1); // has_expected = 1
        assert_eq!(&cas_raw[9..15], &[2, 0, 0, 0, b'v', b'1']);
        assert_eq!(&cas_raw[15..21], &[2, 0, 0, 0, b'v', b'2']);
        assert_eq!(&cas_raw[21..29], &500u64.to_le_bytes());

        // Golden vector: 0x84 StreamFrame matching edge.BuildStreamFrame
        let sf_raw = encode_stream_frame("acme/prod/events", 42, STREAM_FLAG_DATA, b"hello");
        assert_eq!(&sf_raw[0..4], b"ZAP\0");
        assert_eq!(u16::from_le_bytes([sf_raw[4], sf_raw[5]]), 2);
        assert_eq!(u16::from_le_bytes([sf_raw[6], sf_raw[7]]), 0x84 << 8);
        let decoded = decode_stream_frame(&sf_raw).expect("decode 0x84 stream frame");
        assert_eq!(
            decoded,
            StreamFrameOwned {
                stream_id: "acme/prod/events".into(),
                seq: 42,
                flags: STREAM_FLAG_DATA,
                data: b"hello".to_vec(),
            }
        );
    }

    #[test]
    fn peer_cert_identity_extraction_mldsa65() {
        let ca_seed = seed_from("zapdb-kv-ca");
        let (acme_der, _, _) = mldsa65_leaf(
            2,
            "hanzo-ca",
            Some("acme"),
            None,
            "app.acme.hanzo.zt",
            &seed_from("acme-leaf"),
            &ca_seed,
            &["app.acme.hanzo.zt"],
            &[],
        );
        let id = PeerTenantIdentity::from_cert_der(&acme_der).expect("parse acme cert");
        assert!(id.tls_authenticated);
        assert_eq!(id.org.as_deref(), Some("acme"));
        assert_eq!(id.owner.as_deref(), Some("acme"));
        assert!(!id.is_superadmin());
        assert!(!id.is_resp_adapter);

        let (admin_der, _, _) = mldsa65_leaf(
            3,
            "hanzo-ca",
            Some("admin"),
            None,
            "root.admin.hanzo.zt",
            &seed_from("admin-leaf"),
            &ca_seed,
            &["root.admin.hanzo.zt"],
            &[],
        );
        let admin_id = PeerTenantIdentity::from_cert_der(&admin_der).expect("parse admin cert");
        assert!(admin_id.is_superadmin());
        assert!(admin_id.can_delegate_any_org());

        let (resp_der, _, _) = mldsa65_leaf(
            4,
            "hanzo-ca",
            Some("hanzo"),
            Some("service.resp"),
            "service.resp",
            &seed_from("resp-leaf"),
            &ca_seed,
            &["service.resp.hanzo.zt"],
            &["spiffe://hanzo.id/service/resp"],
        );
        let resp_id = PeerTenantIdentity::from_cert_der(&resp_der).expect("parse resp cert");
        assert!(resp_id.is_resp_adapter);
        assert!(!resp_id.is_superadmin());
        assert!(resp_id.can_delegate_any_org());

        let (rns_der, _, _) = mldsa65_leaf(
            5,
            "hanzo-ca",
            Some("acme"),
            None,
            "peer.rns.zt",
            &seed_from("rns-leaf"),
            &ca_seed,
            &["deadbeef.rns.zt"],
            &[],
        );
        let rns_id = PeerTenantIdentity::from_cert_der(&rns_der).expect("parse rns cert");
        assert!(!rns_id.tls_authenticated);
        assert!(rns_id.org.is_none());
    }

    #[tokio::test]
    async fn kv_string_ttl_nx_xx_incrby_cas_mget_mset_scan_and_sweeper() {
        let (_dir, backend, engine) = open_test_engine().await;
        let peer = tenant_peer("acme");

        // SET + GET
        let r = engine
            .execute_op(
                KV_OP_SET,
                &encode_kv_set("acme/prod", "k1", 0, 0, b"v1"),
                &peer,
                None,
            )
            .await;
        assert_eq!(r, vec![KV_STATUS_OK]);

        // Verify canonical storage prefix `kv/<org>/<project>/<key>` on backend.
        let (_, stored) = backend.get("kv/acme/prod/k1", 0, false).await.unwrap();
        assert!(stored.is_some());

        let g = engine
            .execute_op(KV_OP_GET, &encode_kv_get("acme/prod", "k1"), &peer, None)
            .await;
        assert_eq!(g[0], KV_STATUS_OK);
        assert_eq!(u32::from_le_bytes(g[1..5].try_into().unwrap()), 2);
        assert_eq!(&g[5..], b"v1");

        // NX on existing -> condition_not_met (1); XX on existing -> ok (0); XX on missing -> 1
        assert_eq!(
            engine
                .execute_op(
                    KV_OP_SET,
                    &encode_kv_set("acme/prod", "k1", 0, KV_SET_FLAG_NX, b"v2"),
                    &peer,
                    None
                )
                .await,
            vec![KV_STATUS_CONDITION_NOT_MET]
        );
        assert_eq!(
            engine
                .execute_op(
                    KV_OP_SET,
                    &encode_kv_set("acme/prod", "k1", 0, KV_SET_FLAG_XX, b"v2"),
                    &peer,
                    None
                )
                .await,
            vec![KV_STATUS_OK]
        );
        assert_eq!(
            engine
                .execute_op(
                    KV_OP_SET,
                    &encode_kv_set("acme/prod", "missing", 0, KV_SET_FLAG_XX, b"v"),
                    &peer,
                    None
                )
                .await,
            vec![KV_STATUS_CONDITION_NOT_MET]
        );
        // NX|XX simultaneously rejected.
        assert_eq!(
            engine
                .execute_op(
                    KV_OP_SET,
                    &encode_kv_set("acme/prod", "k1", 0, KV_SET_FLAG_NX | KV_SET_FLAG_XX, b"x"),
                    &peer,
                    None
                )
                .await,
            vec![KV_STATUS_ERR]
        );

        // INCRBY
        let inc1 = engine
            .execute_op(
                KV_OP_INCRBY,
                &encode_kv_incrby("acme/prod", "ctr", 10),
                &peer,
                None,
            )
            .await;
        assert_eq!(inc1[0], KV_STATUS_OK);
        assert_eq!(i64::from_le_bytes(inc1[1..9].try_into().unwrap()), 10);
        let inc2 = engine
            .execute_op(
                KV_OP_INCRBY,
                &encode_kv_incrby("acme/prod", "ctr", -3),
                &peer,
                None,
            )
            .await;
        assert_eq!(inc2[0], KV_STATUS_OK);
        assert_eq!(i64::from_le_bytes(inc2[1..9].try_into().unwrap()), 7);
        // Non-integer key fails INCRBY cleanly.
        let bad_inc = engine
            .execute_op(
                KV_OP_INCRBY,
                &encode_kv_incrby("acme/prod", "k1", 1),
                &peer,
                None,
            )
            .await;
        assert_eq!(bad_inc[0], KV_STATUS_ERR);

        // CAS create-if-absent, swap-if-equal, and mismatch
        assert_eq!(
            engine
                .execute_op(
                    KV_OP_CAS,
                    &encode_kv_cas("acme/prod", "cas1", None, b"init", 0),
                    &peer,
                    None
                )
                .await,
            vec![KV_STATUS_OK]
        );
        assert_eq!(
            engine
                .execute_op(
                    KV_OP_CAS,
                    &encode_kv_cas("acme/prod", "cas1", Some(b"wrong"), b"next", 0),
                    &peer,
                    None
                )
                .await,
            vec![KV_STATUS_MISMATCH]
        );
        assert_eq!(
            engine
                .execute_op(
                    KV_OP_CAS,
                    &encode_kv_cas("acme/prod", "cas1", Some(b"init"), b"swapped", 0),
                    &peer,
                    None
                )
                .await,
            vec![KV_STATUS_OK]
        );

        // MSET + MGET
        assert_eq!(
            engine
                .execute_op(
                    KV_OP_MGET_MSET,
                    &encode_kv_mset(
                        "acme/prod",
                        &[("scan/a", b"1"), ("scan/b", b"2"), ("scan/c", b"3")]
                    ),
                    &peer,
                    None
                )
                .await,
            vec![KV_STATUS_OK]
        );
        let mg = engine
            .execute_op(
                KV_OP_MGET_MSET,
                &encode_kv_mget("acme/prod", &["scan/a", "scan/missing", "scan/c"]),
                &peer,
                None,
            )
            .await;
        let mut mr = BinReader::new(&mg);
        assert_eq!(mr.read_u8(), Some(KV_STATUS_OK));
        assert_eq!(mr.read_u16(), Some(3));
        assert_eq!(mr.read_u8(), Some(1));
        assert_eq!(mr.read_u32_bytes(), Some(&b"1"[..]));
        assert_eq!(mr.read_u8(), Some(0));
        assert_eq!(mr.read_u32_bytes(), Some(&b""[..]));
        assert_eq!(mr.read_u8(), Some(1));
        assert_eq!(mr.read_u32_bytes(), Some(&b"3"[..]));

        // SCAN with prefix + pagination cursor + limit=2
        let sc1 = engine
            .execute_op(
                KV_OP_SCAN,
                &encode_kv_scan("acme/prod", "scan/", "", 2),
                &peer,
                None,
            )
            .await;
        let mut sr1 = BinReader::new(&sc1);
        assert_eq!(sr1.read_u8(), Some(KV_STATUS_OK));
        let cur1 = sr1.read_u16_str().unwrap().to_string();
        assert_eq!(cur1, "scan/b");
        assert_eq!(sr1.read_u32(), Some(2));
        assert_eq!(sr1.read_u16_str(), Some("scan/a"));
        assert_eq!(sr1.read_u16_str(), Some("scan/b"));

        let sc2 = engine
            .execute_op(
                KV_OP_SCAN,
                &encode_kv_scan("acme/prod", "scan/", &cur1, 2),
                &peer,
                None,
            )
            .await;
        let mut sr2 = BinReader::new(&sc2);
        assert_eq!(sr2.read_u8(), Some(KV_STATUS_OK));
        assert_eq!(sr2.read_u16_str(), Some(""));
        assert_eq!(sr2.read_u32(), Some(1));
        assert_eq!(sr2.read_u16_str(), Some("scan/c"));

        // DEL multi-key
        let del = engine
            .execute_op(
                KV_OP_DEL,
                &encode_kv_del("acme/prod", &["scan/a", "nope"]),
                &peer,
                None,
            )
            .await;
        assert_eq!(del[0], KV_STATUS_OK);
        assert_eq!(u32::from_le_bytes(del[1..5].try_into().unwrap()), 1);

        // TTL expiry: lazy on read + PEXPIRE/PTTL/EXISTS + background sweeper
        assert_eq!(
            engine
                .execute_op(
                    KV_OP_SET,
                    &encode_kv_set("acme/prod", "ephem1", 40, 0, b"bye"),
                    &peer,
                    None
                )
                .await,
            vec![KV_STATUS_OK]
        );
        assert_eq!(
            engine
                .execute_op(
                    KV_OP_SET,
                    &encode_kv_set("acme/prod", "ephem2", 40, 0, b"sweep"),
                    &peer,
                    None
                )
                .await,
            vec![KV_STATUS_OK]
        );
        let pttl = engine
            .execute_op(
                KV_OP_EXPIRE_TTL,
                &encode_kv_expire_ttl(KV_EXPIRE_SUBOP_PTTL, "acme/prod", "ephem1", 0),
                &peer,
                None,
            )
            .await;
        assert_eq!(pttl[0], KV_STATUS_OK);
        assert!(i64::from_le_bytes(pttl[1..9].try_into().unwrap()) > 0);

        tokio::time::sleep(Duration::from_millis(60)).await;
        // Lazy expire on GET
        let expired_get = engine
            .execute_op(
                KV_OP_GET,
                &encode_kv_get("acme/prod", "ephem1"),
                &peer,
                None,
            )
            .await;
        assert_eq!(expired_get[0], KV_STATUS_NOT_FOUND);
        // Periodic sweeper removes ephem2 without ever reading it via GET.
        let swept = engine.sweep_expired_once().await.expect("sweep");
        assert!(swept >= 1);
        let (_, raw_after_sweep) = backend.get("kv/acme/prod/ephem2", 0, false).await.unwrap();
        assert!(raw_after_sweep.is_none());

        // PEXPIRE + EXISTS on live key
        let ex = engine
            .execute_op(
                KV_OP_EXPIRE_TTL,
                &encode_kv_expire_ttl(KV_EXPIRE_SUBOP_EXISTS, "acme/prod", "k1", 0),
                &peer,
                None,
            )
            .await;
        assert_eq!(i64::from_le_bytes(ex[1..9].try_into().unwrap()), 1);
        let pexp = engine
            .execute_op(
                KV_OP_EXPIRE_TTL,
                &encode_kv_expire_ttl(KV_EXPIRE_SUBOP_PEXPIRE, "acme/prod", "k1", 5000),
                &peer,
                None,
            )
            .await;
        assert_eq!(i64::from_le_bytes(pexp[1..9].try_into().unwrap()), 1);
        let pttl2 = engine
            .execute_op(
                KV_OP_EXPIRE_TTL,
                &encode_kv_expire_ttl(KV_EXPIRE_SUBOP_PTTL, "acme/prod", "k1", 0),
                &peer,
                None,
            )
            .await;
        assert!(i64::from_le_bytes(pttl2[1..9].try_into().unwrap()) > 0);
    }

    #[tokio::test]
    async fn kv_hash_list_set_zset_and_pubsub_operations() {
        let (_dir, _backend, engine) = open_test_engine().await;
        let peer = tenant_peer("acme");

        // 1. HASH: HSET, HGET, HGETALL, HDEL
        let mut hset = vec![KV_HASH_SUBOP_HSET];
        push_u16_bytes(&mut hset, b"acme/app");
        push_u16_bytes(&mut hset, b"user:1");
        hset.extend_from_slice(&2u16.to_le_bytes());
        push_u16_bytes(&mut hset, b"name");
        push_u32_bytes(&mut hset, b"alice");
        push_u16_bytes(&mut hset, b"role");
        push_u32_bytes(&mut hset, b"eng");
        let hr = engine.execute_op(KV_OP_HASH, &hset, &peer, None).await;
        assert_eq!(hr, encode_status_u32(KV_STATUS_OK, 2));

        let mut hget = vec![KV_HASH_SUBOP_HGET];
        push_u16_bytes(&mut hget, b"acme/app");
        push_u16_bytes(&mut hget, b"user:1");
        push_u16_bytes(&mut hget, b"name");
        let hgr = engine.execute_op(KV_OP_HASH, &hget, &peer, None).await;
        assert_eq!(hgr[0], KV_STATUS_OK);
        assert_eq!(&hgr[5..], b"alice");

        let mut hgetall = vec![KV_HASH_SUBOP_HGETALL];
        push_u16_bytes(&mut hgetall, b"acme/app");
        push_u16_bytes(&mut hgetall, b"user:1");
        let hall = engine.execute_op(KV_OP_HASH, &hgetall, &peer, None).await;
        let mut hr_rd = BinReader::new(&hall);
        assert_eq!(hr_rd.read_u8(), Some(KV_STATUS_OK));
        assert_eq!(hr_rd.read_u32(), Some(2));
        assert_eq!(hr_rd.read_u16_bytes(), Some(&b"name"[..]));
        assert_eq!(hr_rd.read_u32_bytes(), Some(&b"alice"[..]));
        assert_eq!(hr_rd.read_u16_bytes(), Some(&b"role"[..]));
        assert_eq!(hr_rd.read_u32_bytes(), Some(&b"eng"[..]));

        let mut hdel = vec![KV_HASH_SUBOP_HDEL];
        push_u16_bytes(&mut hdel, b"acme/app");
        push_u16_bytes(&mut hdel, b"user:1");
        hdel.extend_from_slice(&1u16.to_le_bytes());
        push_u16_bytes(&mut hdel, b"role");
        assert_eq!(
            engine.execute_op(KV_OP_HASH, &hdel, &peer, None).await,
            encode_status_u32(KV_STATUS_OK, 1)
        );

        // 2. LIST: LPUSH, RPUSH, LRANGE, LPOP, RPOP, LLEN
        let mut rpush = vec![KV_LIST_SUBOP_RPUSH];
        push_u16_bytes(&mut rpush, b"acme/app");
        push_u16_bytes(&mut rpush, b"jobs");
        rpush.extend_from_slice(&2u16.to_le_bytes());
        push_u32_bytes(&mut rpush, b"j1");
        push_u32_bytes(&mut rpush, b"j2");
        assert_eq!(
            engine.execute_op(KV_OP_LIST, &rpush, &peer, None).await,
            encode_status_u32(KV_STATUS_OK, 2)
        );
        let mut lpush = vec![KV_LIST_SUBOP_LPUSH];
        push_u16_bytes(&mut lpush, b"acme/app");
        push_u16_bytes(&mut lpush, b"jobs");
        lpush.extend_from_slice(&1u16.to_le_bytes());
        push_u32_bytes(&mut lpush, b"j0");
        assert_eq!(
            engine.execute_op(KV_OP_LIST, &lpush, &peer, None).await,
            encode_status_u32(KV_STATUS_OK, 3)
        );
        let mut lrange = vec![KV_LIST_SUBOP_LRANGE];
        push_u16_bytes(&mut lrange, b"acme/app");
        push_u16_bytes(&mut lrange, b"jobs");
        lrange.extend_from_slice(&0i64.to_le_bytes());
        lrange.extend_from_slice(&(-1i64).to_le_bytes());
        let lrr = engine.execute_op(KV_OP_LIST, &lrange, &peer, None).await;
        let mut lr = BinReader::new(&lrr);
        assert_eq!(lr.read_u8(), Some(KV_STATUS_OK));
        assert_eq!(lr.read_u32(), Some(3));
        assert_eq!(lr.read_u32_bytes(), Some(&b"j0"[..]));
        assert_eq!(lr.read_u32_bytes(), Some(&b"j1"[..]));
        assert_eq!(lr.read_u32_bytes(), Some(&b"j2"[..]));

        let mut lpop = vec![KV_LIST_SUBOP_LPOP];
        push_u16_bytes(&mut lpop, b"acme/app");
        push_u16_bytes(&mut lpop, b"jobs");
        let lpr = engine.execute_op(KV_OP_LIST, &lpop, &peer, None).await;
        assert_eq!(lpr[0], KV_STATUS_OK);
        assert_eq!(&lpr[5..], b"j0");

        let mut rpop = vec![KV_LIST_SUBOP_RPOP];
        push_u16_bytes(&mut rpop, b"acme/app");
        push_u16_bytes(&mut rpop, b"jobs");
        let rpr = engine.execute_op(KV_OP_LIST, &rpop, &peer, None).await;
        assert_eq!(rpr[0], KV_STATUS_OK);
        assert_eq!(&rpr[5..], b"j2");

        let mut llen = vec![KV_LIST_SUBOP_LLEN];
        push_u16_bytes(&mut llen, b"acme/app");
        push_u16_bytes(&mut llen, b"jobs");
        assert_eq!(
            engine.execute_op(KV_OP_LIST, &llen, &peer, None).await,
            encode_status_u32(KV_STATUS_OK, 1)
        );

        // 3. SET: SADD, SISMEMBER, SMEMBERS, SREM
        let mut sadd = vec![KV_SET_SUBOP_SADD];
        push_u16_bytes(&mut sadd, b"acme/app");
        push_u16_bytes(&mut sadd, b"tags");
        sadd.extend_from_slice(&3u16.to_le_bytes());
        push_u32_bytes(&mut sadd, b"rust");
        push_u32_bytes(&mut sadd, b"pq");
        push_u32_bytes(&mut sadd, b"rust");
        assert_eq!(
            engine.execute_op(KV_OP_SET_OPS, &sadd, &peer, None).await,
            encode_status_u32(KV_STATUS_OK, 2)
        );
        let mut sismem = vec![KV_SET_SUBOP_SISMEMBER];
        push_u16_bytes(&mut sismem, b"acme/app");
        push_u16_bytes(&mut sismem, b"tags");
        push_u32_bytes(&mut sismem, b"pq");
        assert_eq!(
            engine.execute_op(KV_OP_SET_OPS, &sismem, &peer, None).await,
            vec![KV_STATUS_OK, 1]
        );
        let mut smem = vec![KV_SET_SUBOP_SMEMBERS];
        push_u16_bytes(&mut smem, b"acme/app");
        push_u16_bytes(&mut smem, b"tags");
        let smr = engine.execute_op(KV_OP_SET_OPS, &smem, &peer, None).await;
        let mut sr = BinReader::new(&smr);
        assert_eq!(sr.read_u8(), Some(KV_STATUS_OK));
        assert_eq!(sr.read_u32(), Some(2));
        assert_eq!(sr.read_u32_bytes(), Some(&b"pq"[..]));
        assert_eq!(sr.read_u32_bytes(), Some(&b"rust"[..]));

        let mut srem = vec![KV_SET_SUBOP_SREM];
        push_u16_bytes(&mut srem, b"acme/app");
        push_u16_bytes(&mut srem, b"tags");
        srem.extend_from_slice(&1u16.to_le_bytes());
        push_u32_bytes(&mut srem, b"pq");
        assert_eq!(
            engine.execute_op(KV_OP_SET_OPS, &srem, &peer, None).await,
            encode_status_u32(KV_STATUS_OK, 1)
        );

        // 4. ZSET: ZADD, ZCARD, ZRANGEBYSCORE, ZREM
        let mut zadd = vec![KV_ZSET_SUBOP_ZADD];
        push_u16_bytes(&mut zadd, b"acme/app");
        push_u16_bytes(&mut zadd, b"board");
        zadd.extend_from_slice(&3u16.to_le_bytes());
        zadd.extend_from_slice(&20.5f64.to_le_bytes());
        push_u32_bytes(&mut zadd, b"bob");
        zadd.extend_from_slice(&10.0f64.to_le_bytes());
        push_u32_bytes(&mut zadd, b"alice");
        zadd.extend_from_slice(&30.0f64.to_le_bytes());
        push_u32_bytes(&mut zadd, b"carol");
        assert_eq!(
            engine.execute_op(KV_OP_ZSET, &zadd, &peer, None).await,
            encode_status_u32(KV_STATUS_OK, 3)
        );

        let mut zcard = vec![KV_ZSET_SUBOP_ZCARD];
        push_u16_bytes(&mut zcard, b"acme/app");
        push_u16_bytes(&mut zcard, b"board");
        assert_eq!(
            engine.execute_op(KV_OP_ZSET, &zcard, &peer, None).await,
            encode_status_u32(KV_STATUS_OK, 3)
        );

        let mut zrange = vec![KV_ZSET_SUBOP_ZRANGEBYSCORE];
        push_u16_bytes(&mut zrange, b"acme/app");
        push_u16_bytes(&mut zrange, b"board");
        zrange.extend_from_slice(&10.0f64.to_le_bytes());
        zrange.extend_from_slice(&25.0f64.to_le_bytes());
        let zrr = engine.execute_op(KV_OP_ZSET, &zrange, &peer, None).await;
        let mut zr = BinReader::new(&zrr);
        assert_eq!(zr.read_u8(), Some(KV_STATUS_OK));
        assert_eq!(zr.read_u32(), Some(2));
        assert_eq!(zr.read_f64(), Some(10.0));
        assert_eq!(zr.read_u32_bytes(), Some(&b"alice"[..]));
        assert_eq!(zr.read_f64(), Some(20.5));
        assert_eq!(zr.read_u32_bytes(), Some(&b"bob"[..]));

        let mut zrem = vec![KV_ZSET_SUBOP_ZREM];
        push_u16_bytes(&mut zrem, b"acme/app");
        push_u16_bytes(&mut zrem, b"board");
        zrem.extend_from_slice(&1u16.to_le_bytes());
        push_u32_bytes(&mut zrem, b"alice");
        assert_eq!(
            engine.execute_op(KV_OP_ZSET, &zrem, &peer, None).await,
            encode_status_u32(KV_STATUS_OK, 1)
        );

        // 5. PUBSUB: SUBSCRIBE -> PUBLISH -> 0x84 StreamFrame -> UNSUBSCRIBE
        let (tx, mut rx) = mpsc::channel::<Vec<u8>>(16);
        let sub_conn = KvPubSubConn::new(101, Arc::clone(&engine), PubSubSink::DirectBe32(tx));
        assert_eq!(
            engine
                .execute_op(
                    KV_OP_PUBSUB,
                    &encode_kv_pubsub(KV_PUBSUB_SUBOP_SUBSCRIBE, "acme/app", "updates", &[]),
                    &peer,
                    Some(&sub_conn),
                )
                .await,
            encode_status_u32(KV_STATUS_OK, 1)
        );
        assert_eq!(
            engine
                .execute_op(
                    KV_OP_PUBSUB,
                    &encode_kv_pubsub(KV_PUBSUB_SUBOP_PUBLISH, "acme/app", "updates", b"evt-1"),
                    &peer,
                    None,
                )
                .await,
            encode_status_u32(KV_STATUS_OK, 1)
        );
        let pushed = rx.recv().await.expect("received 0x84 stream frame");
        let sf = decode_stream_frame(&pushed).expect("valid 0x84 stream frame");
        assert_eq!(sf.stream_id, "acme/app/updates");
        assert_eq!(sf.seq, 1);
        assert_eq!(sf.flags, STREAM_FLAG_DATA);
        assert_eq!(sf.data, b"evt-1");

        assert_eq!(
            engine
                .execute_op(
                    KV_OP_PUBSUB,
                    &encode_kv_pubsub(KV_PUBSUB_SUBOP_UNSUBSCRIBE, "acme/app", "updates", &[]),
                    &peer,
                    Some(&sub_conn),
                )
                .await,
            encode_status_u32(KV_STATUS_OK, 0)
        );
        assert_eq!(
            engine
                .execute_op(
                    KV_OP_PUBSUB,
                    &encode_kv_pubsub(KV_PUBSUB_SUBOP_PUBLISH, "acme/app", "updates", b"evt-2"),
                    &peer,
                    None,
                )
                .await,
            encode_status_u32(KV_STATUS_OK, 0)
        );
    }

    #[tokio::test]
    async fn multi_tenant_isolation_denial_and_path_escape_rejection() {
        let (_dir, _backend, engine) = open_test_engine().await;
        let acme = tenant_peer("acme");
        let beta = tenant_peer("beta");
        let admin = superadmin_peer();
        let resp_svc = resp_adapter_peer();
        let unauth = PeerTenantIdentity::unauthenticated();

        // Acme writes a secret in `acme/prod`.
        assert_eq!(
            engine
                .execute_op(
                    KV_OP_SET,
                    &encode_kv_set("acme/prod", "secret", 0, 0, b"top-secret"),
                    &acme,
                    None,
                )
                .await,
            vec![KV_STATUS_OK]
        );

        // Beta CANNOT read (blind not_found = 1, empty val) or overwrite (err = 2) or scan `acme/prod`.
        let beta_get = engine
            .execute_op(
                KV_OP_GET,
                &encode_kv_get("acme/prod", "secret"),
                &beta,
                None,
            )
            .await;
        assert_eq!(beta_get, vec![KV_STATUS_NOT_FOUND, 0, 0, 0, 0]);
        assert_eq!(
            engine
                .execute_op(
                    KV_OP_SET,
                    &encode_kv_set("acme/prod", "secret", 0, 0, b"pwned"),
                    &beta,
                    None,
                )
                .await,
            vec![KV_STATUS_ERR]
        );
        let beta_scan = engine
            .execute_op(
                KV_OP_SCAN,
                &encode_kv_scan("acme/prod", "", "", 10),
                &beta,
                None,
            )
            .await;
        assert_eq!(beta_scan[0], KV_STATUS_ERR);

        // Unauthenticated peer fails closed on both read and write.
        assert_eq!(
            engine
                .execute_op(
                    KV_OP_GET,
                    &encode_kv_get("acme/prod", "secret"),
                    &unauth,
                    None
                )
                .await[0],
            KV_STATUS_NOT_FOUND
        );
        assert_eq!(
            engine
                .execute_op(
                    KV_OP_SET,
                    &encode_kv_set("acme/prod", "k", 0, 0, b"v"),
                    &unauth,
                    None,
                )
                .await,
            vec![KV_STATUS_ERR]
        );

        // Project isolation within same org: `acme/staging` cannot see `acme/prod` keys.
        let staging_get = engine
            .execute_op(
                KV_OP_GET,
                &encode_kv_get("acme/staging", "secret"),
                &acme,
                None,
            )
            .await;
        assert_eq!(staging_get[0], KV_STATUS_NOT_FOUND);

        // Path traversal, NUL bytes, and empty org/project are rejected fail-closed.
        for bad_ns in [
            "",
            "/prod",
            "acme/",
            "acme",
            "acme/../beta",
            "acme/p\0x",
            "a/b/c",
        ] {
            assert_eq!(
                engine
                    .execute_op(
                        KV_OP_SET,
                        &encode_kv_set(bad_ns, "k", 0, 0, b"v"),
                        &admin,
                        None
                    )
                    .await,
                vec![KV_STATUS_ERR],
                "expected bad namespace {bad_ns:?} to fail closed"
            );
        }
        for bad_key in ["", "..", "../beta/secret", "a/../b", "k\0evil"] {
            assert_eq!(
                engine
                    .execute_op(
                        KV_OP_SET,
                        &encode_kv_set("acme/prod", bad_key, 0, 0, b"v"),
                        &acme,
                        None,
                    )
                    .await,
                vec![KV_STATUS_ERR],
                "expected bad key {bad_key:?} to fail closed"
            );
        }

        // Platform SuperAdmin (`owner == "admin"`) and verified `service.resp` adapter CAN read delegated `acme/prod`.
        let admin_get = engine
            .execute_op(
                KV_OP_GET,
                &encode_kv_get("acme/prod", "secret"),
                &admin,
                None,
            )
            .await;
        assert_eq!(admin_get[0], KV_STATUS_OK);
        assert_eq!(&admin_get[5..], b"top-secret");

        let resp_get = engine
            .execute_op(
                KV_OP_GET,
                &encode_kv_get("acme/prod", "secret"),
                &resp_svc,
                None,
            )
            .await;
        assert_eq!(resp_get[0], KV_STATUS_OK);
        assert_eq!(&resp_get[5..], b"top-secret");
    }

    #[tokio::test]
    async fn pure_pq_mtls_9999_direct_be32_and_correlated_e2e_with_tenant_isolation() {
        let dir = TempDir::new().unwrap();
        let qcfg = QuasarConfig {
            data_dir: dir.path().join("quasar"),
            node_id: "zapdb-kv-e2e-0".into(),
            listen_addr: String::new(),
            advertise_addr: String::new(),
            peers: Vec::new(),
            quorum: 1,
            heartbeat_interval: Duration::from_millis(200),
            lease_timeout: Duration::from_secs(5),
            rpc_timeout: Duration::from_secs(2),
            sync_writes: false,
            bft: None,
            peer_tls: None,
        };
        let qb = QuasarBackend::open(qcfg).await.unwrap();
        qb.start().await.unwrap();
        let backend: Arc<dyn StorageBackend> = Arc::new(qb);
        let tree = QuasarTree::start(Arc::clone(&backend)).await.unwrap();

        let ca_seed = seed_from("zapdb-kv-e2e-ca");
        let ca_pem = mldsa87_ca_pem("hanzo-e2e-ca", &ca_seed);
        let (_, srv_cert, srv_key) = mldsa65_leaf(
            10,
            "hanzo-e2e-ca",
            Some("hanzo"),
            None,
            "kv.hanzo.zt",
            &seed_from("zapdb-kv-e2e-srv"),
            &ca_seed,
            &["kv.hanzo.zt"],
            &[],
        );
        let (_, acme_cert, acme_key) = mldsa65_leaf(
            11,
            "hanzo-e2e-ca",
            Some("acme"),
            None,
            "app.acme.hanzo.zt",
            &seed_from("zapdb-kv-e2e-acme"),
            &ca_seed,
            &["app.acme.hanzo.zt"],
            &[],
        );
        let (_, beta_cert, beta_key) = mldsa65_leaf(
            12,
            "hanzo-e2e-ca",
            Some("beta"),
            None,
            "app.beta.hanzo.zt",
            &seed_from("zapdb-kv-e2e-beta"),
            &ca_seed,
            &["app.beta.hanzo.zt"],
            &[],
        );

        let srv_cfg = QuasarZapServerConfig {
            node_id: "zapdb-kv-e2e-0".into(),
            tls: QuasarZapTlsConfig {
                enabled: true,
                require_client_cert: true,
                cert_pem: Some(srv_cert),
                key_pem: Some(srv_key),
                ca_pem: Some(ca_pem.clone()),
                ..Default::default()
            },
            kv_ttl_sweep_interval: Duration::from_millis(50),
            ..Default::default()
        };
        let srv = QuasarZapServer::serve(tree, "127.0.0.1:0", srv_cfg)
            .await
            .expect("start unified :9999 server");

        let srv_addr = srv.listen_addr;
        let connect_client = |cert: String, key: String| {
            let ca = ca_pem.clone();
            async move {
                let tls_cfg = QuasarZapTlsConfig {
                    enabled: true,
                    require_client_cert: true,
                    cert_pem: Some(cert),
                    key_pem: Some(key),
                    ca_pem: Some(ca),
                    ..Default::default()
                };
                let connector = build_pure_pq_client_connector(&tls_cfg).expect("pq connector");
                let tcp = TcpStream::connect(srv_addr).await.unwrap();
                let sni = ServerName::try_from("kv.hanzo.zt").unwrap();
                connector.connect(sni, tcp).await.expect("pq mTLS connect")
            }
        };

        // 1. Direct `[be32 len][ZAP\0 v2]` mode (exact `hanzoai/resp` transport):
        //    Acme SET + GET + SUBSCRIBE -> receives `0x84` StreamFrame on PUBLISH.
        let mut acme_direct = connect_client(acme_cert.clone(), acme_key.clone()).await;
        let mut wbuf = Vec::new();
        let mut rbuf = Vec::new();

        let set_msg = encode_zap_raw(
            KV_OP_SET,
            &encode_kv_set("acme/prod", "greeting", 0, 0, b"hello-zapdb"),
        );
        write_zap_frame(&mut acme_direct, &mut wbuf, &set_msg)
            .await
            .unwrap();
        assert!(read_zap_frame(&mut acme_direct, &mut rbuf).await.unwrap());
        let (op, body) = decode_zap_raw_view(&rbuf).unwrap();
        assert_eq!(op, KV_OP_SET);
        assert_eq!(body, &[KV_STATUS_OK]);

        let sub_msg = encode_zap_raw(
            KV_OP_PUBSUB,
            &encode_kv_pubsub(KV_PUBSUB_SUBOP_SUBSCRIBE, "acme/prod", "news", &[]),
        );
        write_zap_frame(&mut acme_direct, &mut wbuf, &sub_msg)
            .await
            .unwrap();
        assert!(read_zap_frame(&mut acme_direct, &mut rbuf).await.unwrap());
        let (op, body) = decode_zap_raw_view(&rbuf).unwrap();
        assert_eq!(op, KV_OP_PUBSUB);
        assert_eq!(body, encode_status_u32(KV_STATUS_OK, 1).as_slice());

        // Second direct Acme connection publishes to `acme/prod/news`.
        let mut acme_pub = connect_client(acme_cert.clone(), acme_key.clone()).await;
        let pub_msg = encode_zap_raw(
            KV_OP_PUBSUB,
            &encode_kv_pubsub(KV_PUBSUB_SUBOP_PUBLISH, "acme/prod", "news", b"breaking"),
        );
        write_zap_frame(&mut acme_pub, &mut wbuf, &pub_msg)
            .await
            .unwrap();
        let mut pub_rbuf = Vec::new();
        assert!(read_zap_frame(&mut acme_pub, &mut pub_rbuf).await.unwrap());
        let (op, body) = decode_zap_raw_view(&pub_rbuf).unwrap();
        assert_eq!(op, KV_OP_PUBSUB);
        assert_eq!(body, encode_status_u32(KV_STATUS_OK, 1).as_slice());

        // Subscriber receives pushed `0x84` StreamFrame directly on its TLS stream.
        assert!(read_zap_frame(&mut acme_direct, &mut rbuf).await.unwrap());
        let sf = decode_stream_frame(&rbuf).expect("0x84 stream frame");
        assert_eq!(sf.stream_id, "acme/prod/news");
        assert_eq!(sf.data, b"breaking");

        // 2. Beta direct connection fails closed trying to read `acme/prod/greeting`.
        let mut beta_direct = connect_client(beta_cert, beta_key).await;
        let bad_get = encode_zap_raw(KV_OP_GET, &encode_kv_get("acme/prod", "greeting"));
        write_zap_frame(&mut beta_direct, &mut wbuf, &bad_get)
            .await
            .unwrap();
        let mut beta_rbuf = Vec::new();
        assert!(read_zap_frame(&mut beta_direct, &mut beta_rbuf)
            .await
            .unwrap());
        let (op, body) = decode_zap_raw_view(&beta_rbuf).unwrap();
        assert_eq!(op, KV_OP_GET);
        assert_eq!(body, &[KV_STATUS_NOT_FOUND, 0, 0, 0, 0]);

        // 3. Correlated Quasar ZAP v2 mode on `:9999` also serves `0x60` GET for Acme.
        let mut acme_corr = connect_client(acme_cert, acme_key).await;
        write_le_frame(
            &mut acme_corr,
            &encode_zap_node_id_handshake("acme-corr-cli"),
        )
        .await
        .unwrap();
        let hs = read_le_frame(&mut acme_corr).await.unwrap().unwrap();
        assert_eq!(
            decode_zap_node_id_handshake(&hs).as_deref(),
            Some("zapdb-kv-e2e-0")
        );

        let corr_req = encode_correlated_zap_raw(
            77,
            ZAP_REQ_FLAG_REQ,
            KV_OP_GET,
            &encode_kv_get("acme/prod", "greeting"),
        );
        write_le_frame(&mut acme_corr, &corr_req).await.unwrap();
        let corr_raw = read_le_frame(&mut acme_corr).await.unwrap().unwrap();
        let (cid, flag, inner) = unwrap_zap_correlated(&corr_raw).unwrap();
        assert_eq!(cid, 77);
        assert_eq!(flag, ZAP_REQ_FLAG_RESP);
        let (op, body) = decode_zap_raw_view(inner).unwrap();
        assert_eq!(op, KV_OP_GET);
        assert_eq!(body[0], KV_STATUS_OK);
        assert_eq!(&body[5..], b"hello-zapdb");

        srv.stop().await;
    }
}
