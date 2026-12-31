#![deny(warnings)]
//! Unified Hanzo KV wire protocol, fail-closed tenant keyspace isolation, and
//! RESP2/RESP3 framing shared across embedded `hanzod` and standalone `hanzo-kv`.

use bytes::{BufMut, Bytes, BytesMut};
use serde::{Deserialize, Serialize};
use std::fmt;

// ── Canonical ZAP KV Wire Opcodes (`0x60`–`0x6F`) & `0x84` StreamFrame ──────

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

pub const MSG_TYPE_STREAM_FRAME: u16 = 0x84;
pub const STREAM_FLAG_DATA: u32 = 1 << 0;

pub const KV_STATUS_OK: u8 = 0;
pub const KV_STATUS_NOT_FOUND: u8 = 1;
pub const KV_STATUS_ERR: u8 = 2;

/// Returns true if `opcode` falls in the canonical ZAP KV binary range.
#[inline]
pub const fn is_kv_opcode(opcode: u16) -> bool {
    opcode >= KV_OP_RANGE_START && opcode <= KV_OP_RANGE_END
}

// ── Fail-Closed Multi-Tenant Namespace (`kv/<org>/<project>/<key>`) ─────────

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum NamespaceError {
    EmptySegment(&'static str),
    InvalidChar(&'static str),
    PathTraversal(&'static str),
}

impl fmt::Display for NamespaceError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::EmptySegment(part) => write!(f, "hanzo-kv: empty {part} segment"),
            Self::InvalidChar(part) => write!(f, "hanzo-kv: illegal character in {part}"),
            Self::PathTraversal(part) => write!(f, "hanzo-kv: path traversal rejected in {part}"),
        }
    }
}

impl std::error::Error for NamespaceError {}

fn validate_label(part: &'static str, value: &str) -> Result<(), NamespaceError> {
    if value.is_empty() {
        return Err(NamespaceError::EmptySegment(part));
    }
    if value == "." || value == ".." || value.contains("..") {
        return Err(NamespaceError::PathTraversal(part));
    }
    if value
        .bytes()
        .any(|b| b == 0 || b == b'/' || b == b'\\' || b.is_ascii_control())
    {
        return Err(NamespaceError::InvalidChar(part));
    }
    Ok(())
}

/// Verified tenant namespace `<org>/<project>` rooted under `kv/`.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct TenantNamespace {
    org: String,
    project: String,
}

impl TenantNamespace {
    pub fn new(
        org: impl Into<String>,
        project: impl Into<String>,
    ) -> Result<Self, NamespaceError> {
        let org = org.into();
        let project = project.into();
        validate_label("org", &org)?;
        validate_label("project", &project)?;
        Ok(Self { org, project })
    }

    pub fn parse(ns: &str) -> Result<Self, NamespaceError> {
        let (org, project) = ns
            .split_once('/')
            .ok_or(NamespaceError::EmptySegment("project"))?;
        Self::new(org, project)
    }

    pub fn org(&self) -> &str {
        &self.org
    }

    pub fn project(&self) -> &str {
        &self.project
    }

    /// Canonical keyspace prefix `kv/<org>/<project>/`.
    pub fn prefix(&self) -> String {
        format!("kv/{}/{}/", self.org, self.project)
    }

    /// Scopes `key` under `kv/<org>/<project>/<key>`, rejecting NUL bytes and `..`.
    pub fn scoped_key(&self, key: &[u8]) -> Result<Vec<u8>, NamespaceError> {
        if key.is_empty() {
            return Err(NamespaceError::EmptySegment("key"));
        }
        if key.contains(&0) {
            return Err(NamespaceError::InvalidChar("key"));
        }
        if key.windows(2).any(|w| w == b"..") {
            return Err(NamespaceError::PathTraversal("key"));
        }
        let prefix = self.prefix();
        let mut out = Vec::with_capacity(prefix.len() + key.len());
        out.extend_from_slice(prefix.as_bytes());
        out.extend_from_slice(key);
        Ok(out)
    }
}

// ── Minimal RESP2/RESP3 Wire Framing ────────────────────────────────────────

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RespFrame {
    SimpleString(String),
    Error(String),
    Integer(i64),
    Bulk(Bytes),
    Null,
    Array(Vec<RespFrame>),
}

#[inline]
fn put_u64_ascii(out: &mut BytesMut, mut n: u64) {
    let mut buf = [0u8; 20];
    let mut i = buf.len();
    loop {
        i -= 1;
        buf[i] = b'0' + (n % 10) as u8;
        n /= 10;
        if n == 0 {
            break;
        }
    }
    out.extend_from_slice(&buf[i..]);
}

#[inline]
fn put_i64_ascii(out: &mut BytesMut, n: i64) {
    if n < 0 {
        out.put_u8(b'-');
    }
    put_u64_ascii(out, n.unsigned_abs());
}

impl RespFrame {
    pub fn encode(&self, out: &mut BytesMut) {
        match self {
            Self::SimpleString(s) => {
                out.put_u8(b'+');
                out.extend_from_slice(s.as_bytes());
                out.extend_from_slice(b"\r\n");
            }
            Self::Error(msg) => {
                out.put_u8(b'-');
                out.extend_from_slice(msg.as_bytes());
                out.extend_from_slice(b"\r\n");
            }
            Self::Integer(n) => {
                out.put_u8(b':');
                put_i64_ascii(out, *n);
                out.extend_from_slice(b"\r\n");
            }
            Self::Bulk(b) => {
                out.put_u8(b'$');
                put_u64_ascii(out, b.len() as u64);
                out.extend_from_slice(b"\r\n");
                out.extend_from_slice(b);
                out.extend_from_slice(b"\r\n");
            }
            Self::Null => out.extend_from_slice(b"$-1\r\n"),
            Self::Array(items) => {
                out.put_u8(b'*');
                put_u64_ascii(out, items.len() as u64);
                out.extend_from_slice(b"\r\n");
                for item in items {
                    item.encode(out);
                }
            }
        }
    }

    pub fn to_bytes(&self) -> Bytes {
        let mut buf = BytesMut::new();
        self.encode(&mut buf);
        buf.freeze()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn opcode_range_matches_zap_kv() {
        assert!(is_kv_opcode(KV_OP_GET));
        assert!(is_kv_opcode(KV_OP_PUBSUB));
        assert!(is_kv_opcode(KV_OP_RANGE_END));
        assert!(!is_kv_opcode(0x5F));
        assert!(!is_kv_opcode(0x70));
        assert!(!is_kv_opcode(MSG_TYPE_STREAM_FRAME));
    }

    #[test]
    fn tenant_namespace_isolates_and_rejects_escapes() {
        let ns = TenantNamespace::parse("hanzo/cloud").expect("valid ns");
        assert_eq!(ns.prefix(), "kv/hanzo/cloud/");
        assert_eq!(
            ns.scoped_key(b"session:42").expect("scoped"),
            b"kv/hanzo/cloud/session:42"
        );

        assert!(TenantNamespace::new("", "cloud").is_err());
        assert!(TenantNamespace::new("hanzo", "").is_err());
        assert!(TenantNamespace::new("hanzo/other", "cloud").is_err());
        assert!(TenantNamespace::new("..", "cloud").is_err());
        assert!(ns.scoped_key(b"").is_err());
        assert!(ns.scoped_key(b"a\0b").is_err());
        assert!(ns.scoped_key(b"../other/key").is_err());
    }

    #[test]
    fn resp_frame_encodes_wire_bytes() {
        assert_eq!(RespFrame::SimpleString("PONG".into()).to_bytes(), &b"+PONG\r\n"[..]);
        assert_eq!(RespFrame::Null.to_bytes(), &b"$-1\r\n"[..]);
        assert_eq!(RespFrame::Integer(7).to_bytes(), &b":7\r\n"[..]);
        assert_eq!(
            RespFrame::Array(vec![
                RespFrame::Bulk(Bytes::from_static(b"GET")),
                RespFrame::Bulk(Bytes::from_static(b"k")),
            ])
            .to_bytes(),
            &b"*2\r\n$3\r\nGET\r\n$1\r\nk\r\n"[..]
        );
    }
}
