// Copyright (C) 2026, Hanzo AI, Inc. All rights reserved.
// SPDX-License-Identifier: BSD-3-Clause-Eco

//! RNS-inspired unstoppable Pure-PQ cryptographic discovery, multi-hop routing,
//! LAN multicast/mDNS DNS-SD, and Per-Org Name-Constrained PQ Root CA Federation.
//!
//! Architecture ("one and one way to do everything"):
//! - **ONE cryptographic identity:** `DestHash([u8; 16]) = SHA-256(mldsa65_pub_key)[..16]`
//!   is derived directly from the node's existing Hanzo PQ CA `ML-DSA-65` keypair/cert
//!   (`QuasarZapTlsConfig` / `QuasarValidatorSigner`). Zero separate RNS keypair or second CA.
//! - **ONE Pure-PQ ZAP port (`:9999`):** serves `ZAP_OP_MESH_ANNOUNCE (0x55)` and
//!   `ZAP_OP_MESH_RESOLVE (0x56)` alongside Quasar HA/KV/Tree (`0x39`–`0x4F`) and Chain RPC (`0x82`).
//! - **Domain-scoped PQ CA federation:** optional `HANZO_PQ_FEDERATED_CA_DIR` / `federated_ca_bundle`
//!   loads per-org `ML-DSA-87` root CAs for Hanzo (`*.hanzo.zt`), Lux (`*.lux.zt`), and Zoo
//!   (`*.zoo.zt`). Each org root can ONLY vouch for its own brand DNS suffixes. External /
//!   permissionless peers stay strictly isolated in `<dest_hash>.rns.zt` and never receive
//!   internal cluster CA trust.

use crate::ha::quasar_zap::{
    build_pure_pq_client_connector, build_pure_pq_federated_crypto_provider,
    pure_pq_federated_mldsa_sig_algs, verify_mldsa65_signature, verify_negotiated_client_tls,
    QuasarValidatorSigner, QuasarZapTlsConfig,
};
use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine as _;
use ml_dsa::pkcs8::DecodePrivateKey;
use ml_dsa::{EncodedVerifyingKey, MlDsa65, Seed, SigningKey};
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::client::WebPkiServerVerifier;
use rustls::crypto::WebPkiSupportedAlgorithms;
use rustls::server::danger::{ClientCertVerified, ClientCertVerifier};
use rustls::server::WebPkiClientVerifier;
use rustls::{
    CertificateError, DigitallySignedStruct, DistinguishedName, Error as RustlsError,
    PeerIncompatible, RootCertStore, SignatureScheme,
};
use rustls_pki_types::pem::PemObject;
use rustls_pki_types::{CertificateDer, PrivateKeyDer, ServerName, UnixTime};
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use sha2::{Digest, Sha256};
use std::cmp::Reverse;
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::fmt;
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, UdpSocket as StdUdpSocket};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, RwLock};
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::sync::{broadcast, Notify};
use tokio::task::JoinHandle;

/// FIPS 204 ML-DSA-65 raw public key byte length.
pub const MLDSA65_PUB_KEY_LEN: usize = 1952;
/// FIPS 204 ML-DSA-65 raw signature byte length.
pub const MLDSA65_SIG_LEN: usize = 3309;
/// Canonical domain separation prefix for `RnsAnnounce` ML-DSA-65 signing payloads.
pub const RNS_ANNOUNCE_DOMAIN: &[u8] = b"hanzo-rns-announce-v1\0";
/// Compact binary wire magic (`"HRNS"` + version byte `1`).
pub const RNS_WIRE_MAGIC: &[u8; 4] = b"HRNS";
pub const RNS_WIRE_VERSION: u8 = 1;
/// Maximum hop count permitted for multi-hop unstoppable RNS announce propagation.
pub const MAX_HOPS: u8 = 16;
/// Maximum tolerated clock skew into the future (60 seconds).
pub const MAX_FUTURE_SKEW_MS: u64 = 60_000;
/// Default announce time-to-live (5 minutes).
pub const DEFAULT_ANNOUNCE_TTL_SECS: u32 = 300;
/// Maximum permitted announce TTL (24 hours).
pub const MAX_ANNOUNCE_TTL_SECS: u32 = 86_400;
/// Default zero-config LAN UDP multicast group & port (`HANZO_RNS_MCAST`).
pub const DEFAULT_RNS_MCAST_ADDR: &str = "224.0.0.252:9185";
/// Standard mDNS DNS-SD service type advertised for Pure-PQ ZAP nodes.
pub const MDNS_SERVICE_TYPE: &str = "_hanzo-zap._tcp.local";
/// Default unified Pure-PQ ZAP port (canonical `:9999`, matching `ZAP_DEFAULT_PORT`).
pub const DEFAULT_ZAP_PORT: u16 = crate::zap_ws::ZAP_DEFAULT_PORT;
/// Default loopback-only IAM-authenticated `.zt` browser bridge address (`HANZO_ZT_BROWSER_PROXY`).
pub const DEFAULT_ZT_BROWSER_PROXY_ADDR: &str = "127.0.0.1:9188";
/// Public/infrastructure role tags permitted in opaque LAN multicast / mDNS packets.
/// Private customer tenant names and private application service names are NEVER broadcast.
pub const PUBLIC_INFRA_ROLES: &[&str] = &[
    "quasar", "chain", "dns", "git", "oci", "cloud", "iam", "relay", "mesh",
];

const MAX_SEEN_CACHE_ENTRIES: usize = 4096;
const MAX_ENDPOINTS_PER_ANNOUNCE: usize = 32;
const MAX_SERVICES_PER_ANNOUNCE: usize = 64;
const MAX_NODE_NAME_LEN: usize = 63;
const MAX_WIRE_ANNOUNCE_BYTES: usize = 16 * 1024;

// ASN.1 DER OID byte encodings for FIPS 204 ML-DSA-65 / ML-DSA-87 and X.509 SAN.
const OID_ML_DSA_65: &[u8] = &[0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03, 0x12];
const OID_ML_DSA_87: &[u8] = &[0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03, 0x13];
const OID_SUBJECT_ALT_NAME: &[u8] = &[0x55, 0x1D, 0x11];

// ── Error Type ─────────────────────────────────────────────────────────────────

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RnsError {
    InvalidPublicKey(String),
    InvalidPrivateKey(String),
    DestHashMismatch,
    InvalidSignature,
    InvalidNodeName(String),
    FutureTimestamp {
        timestamp_ms: u64,
        now_ms: u64,
    },
    Expired {
        timestamp_ms: u64,
        ttl_secs: u32,
        now_ms: u64,
    },
    InvalidTtl(u32),
    MaxHopsExceeded {
        hops: u8,
    },
    MalformedWire(String),
    SigningFailed(String),
    Federation(String),
}

impl fmt::Display for RnsError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidPublicKey(m) => write!(f, "rns: invalid ML-DSA-65 public key: {m}"),
            Self::InvalidPrivateKey(m) => write!(f, "rns: invalid ML-DSA-65 private key: {m}"),
            Self::DestHashMismatch => write!(f, "rns: dest_hash does not match SHA-256(mldsa_pub_key)[..16]"),
            Self::InvalidSignature => write!(f, "rns: FIPS 204 ML-DSA-65 signature verification failed"),
            Self::InvalidNodeName(m) => write!(f, "rns: invalid node_name: {m}"),
            Self::FutureTimestamp { timestamp_ms, now_ms } => write!(
                f,
                "rns: announce timestamp {timestamp_ms} exceeds max future skew relative to {now_ms}"
            ),
            Self::Expired { timestamp_ms, ttl_secs, now_ms } => write!(
                f,
                "rns: announce expired (ts={timestamp_ms}, ttl={ttl_secs}s, now={now_ms})"
            ),
            Self::InvalidTtl(t) => write!(f, "rns: invalid ttl_secs {t}"),
            Self::MaxHopsExceeded { hops } => {
                write!(f, "rns: hops {hops} exceeds MAX_HOPS ({MAX_HOPS})")
            }
            Self::MalformedWire(m) => write!(f, "rns: malformed wire packet: {m}"),
            Self::SigningFailed(m) => write!(f, "rns: ML-DSA-65 signing failed: {m}"),
            Self::Federation(m) => write!(f, "rns: PQ CA federation error: {m}"),
        }
    }
}

impl std::error::Error for RnsError {}

// ── Time Helper ────────────────────────────────────────────────────────────────

pub fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

// ── Cryptographic Identity Addressing (RNS-Style DestHash) ─────────────────────

/// 128-bit Reticulum-style cryptographic destination address:
/// `SHA-256(mldsa65_pub_key)[..16]`, formatted as 32-char lowercase hex `<dest_hash>.rns.zt`.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
pub struct DestHash(pub [u8; 16]);

impl DestHash {
    /// Computes `DestHash = SHA-256(mldsa65_pub_key)[..16]` after validating that
    /// `pub_key` is a structurally valid 1952-byte FIPS 204 ML-DSA-65 public key.
    pub fn from_mldsa_pub_key(pub_key: &[u8]) -> Result<Self, RnsError> {
        if pub_key.len() != MLDSA65_PUB_KEY_LEN {
            return Err(RnsError::InvalidPublicKey(format!(
                "expected {MLDSA65_PUB_KEY_LEN} bytes, got {}",
                pub_key.len()
            )));
        }
        EncodedVerifyingKey::<MlDsa65>::try_from(pub_key)
            .map_err(|_| RnsError::InvalidPublicKey("malformed ML-DSA-65 verifying key".into()))?;
        let digest = Sha256::digest(pub_key);
        let mut out = [0u8; 16];
        out.copy_from_slice(&digest[..16]);
        Ok(Self(out))
    }

    pub fn from_signing_key(sk: &SigningKey<MlDsa65>) -> Self {
        let pub_raw = sk.expanded_key().verifying_key().encode();
        let digest = Sha256::digest(pub_raw.as_slice());
        let mut out = [0u8; 16];
        out.copy_from_slice(&digest[..16]);
        Self(out)
    }

    pub fn as_bytes(&self) -> &[u8; 16] {
        &self.0
    }

    pub fn to_hex(&self) -> String {
        hex::encode(self.0)
    }

    pub fn from_hex(s: &str) -> Result<Self, RnsError> {
        let trimmed = s.trim();
        if trimmed.len() != 32 {
            return Err(RnsError::MalformedWire(format!(
                "dest_hash hex must be 32 chars, got {}",
                trimmed.len()
            )));
        }
        let raw = hex::decode(trimmed)
            .map_err(|e| RnsError::MalformedWire(format!("invalid dest_hash hex: {e}")))?;
        let mut arr = [0u8; 16];
        arr.copy_from_slice(&raw);
        Ok(Self(arr))
    }

    pub fn rns_fqdn(&self) -> String {
        format!("{}.rns.zt", self.to_hex())
    }
}

impl From<[u8; 16]> for DestHash {
    fn from(v: [u8; 16]) -> Self {
        Self(v)
    }
}

impl fmt::Display for DestHash {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.to_hex())
    }
}

impl fmt::Debug for DestHash {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "DestHash({})", self.to_hex())
    }
}

impl Serialize for DestHash {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&self.to_hex())
    }
}

impl<'de> Deserialize<'de> for DestHash {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let s = String::deserialize(deserializer)?;
        Self::from_hex(&s).map_err(serde::de::Error::custom)
    }
}

// ── Shared Node Identity (ONE ML-DSA-65 Key, ONE Hanzo PQ CA) ──────────────────

/// Unified node RNS identity backed directly by the node's existing Hanzo PQ CA
/// FIPS 204 `ML-DSA-65` signing key (`QuasarZapTlsConfig` or `QuasarValidatorSigner`).
#[derive(Clone)]
pub struct RnsIdentity {
    signing_key: Arc<SigningKey<MlDsa65>>,
    pub_key_raw: Vec<u8>,
    dest_hash: DestHash,
    node_name: String,
}

impl fmt::Debug for RnsIdentity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RnsIdentity")
            .field("node_name", &self.node_name)
            .field("dest_hash", &self.dest_hash)
            .field("pub_key_len", &self.pub_key_raw.len())
            .finish()
    }
}

impl RnsIdentity {
    pub fn from_signing_key(
        node_name: impl Into<String>,
        signing_key: Arc<SigningKey<MlDsa65>>,
    ) -> Self {
        let pub_key_raw = signing_key
            .expanded_key()
            .verifying_key()
            .encode()
            .as_slice()
            .to_vec();
        let digest = Sha256::digest(&pub_key_raw);
        let mut dh = [0u8; 16];
        dh.copy_from_slice(&digest[..16]);
        let clean = sanitize_rns_node_name(&node_name.into());
        Self {
            signing_key,
            pub_key_raw,
            dest_hash: DestHash(dh),
            node_name: clean,
        }
    }

    /// Loads the node's `ML-DSA-65` identity directly from a Hanzo PQ CA PKCS#8 PEM private key.
    pub fn from_pkcs8_pem(
        node_name: impl Into<String>,
        pem_bytes: &[u8],
    ) -> Result<Self, RnsError> {
        let sk = parse_mldsa65_signing_key_pem(pem_bytes)?;
        Ok(Self::from_signing_key(node_name, Arc::new(sk)))
    }

    /// Reuses the node's existing Hanzo PQ CA `ML-DSA-65` key from `QuasarZapTlsConfig`
    /// (`key_pem` or `key_path`). Returns `Ok(None)` when no TLS private key is configured.
    pub fn from_quasar_tls(
        node_name: impl Into<String>,
        tls: &QuasarZapTlsConfig,
    ) -> Result<Option<Self>, RnsError> {
        let pem = if let Some(ref inline) = tls.key_pem {
            if !inline.trim().is_empty() {
                inline.as_bytes().to_vec()
            } else {
                return Ok(None);
            }
        } else if let Some(ref path) = tls.key_path {
            if !path.is_file() {
                return Ok(None);
            }
            std::fs::read(path)
                .map_err(|e| RnsError::InvalidPrivateKey(format!("read {}: {e}", path.display())))?
        } else {
            return Ok(None);
        };
        Self::from_pkcs8_pem(node_name, &pem).map(Some)
    }

    /// Reuses the exact `ML-DSA-65` key held by an existing `QuasarValidatorSigner`.
    pub fn from_validator_signer(signer: &QuasarValidatorSigner) -> Self {
        Self::from_signing_key(signer.node_id.clone(), signer.mldsa_signing_key())
    }

    /// Resolves the node's ONE shared `ML-DSA-65` identity in strict priority order:
    /// 1. `tls` (`QuasarZapTlsConfig.key_pem` / `key_path` — Hanzo PQ CA cert key)
    /// 2. Standard env key paths (`HANZO_HA_QUASAR_ZAP_TLS_KEY`, `HANZO_QUASAR_ZAP_TLS_KEY`,
    ///    `ZAP_TLS_KEY`, or `<ZAP_TLS_DIR>/{tls,server}.key`)
    /// 3. Existing `QuasarValidatorSigner`
    /// 4. Deterministic fallback via `QuasarValidatorSigner::derive` (same key `QuasarZapServer` uses).
    pub fn from_tls_or_validator(
        node_name: &str,
        tls: &QuasarZapTlsConfig,
        fallback_signer: Option<&QuasarValidatorSigner>,
        cluster_seed: Option<&[u8]>,
    ) -> Result<Self, RnsError> {
        if let Some(id) = Self::from_quasar_tls(node_name, tls)? {
            return Ok(id);
        }
        if let Some(env_path) = discover_env_mldsa_key_path() {
            let pem = std::fs::read(&env_path).map_err(|e| {
                RnsError::InvalidPrivateKey(format!("read {}: {e}", env_path.display()))
            })?;
            return Self::from_pkcs8_pem(node_name, &pem);
        }
        if let Some(signer) = fallback_signer {
            return Ok(Self::from_signing_key(
                node_name,
                signer.mldsa_signing_key(),
            ));
        }
        let seed = cluster_seed
            .filter(|s| !s.is_empty())
            .map(ToOwned::to_owned)
            .unwrap_or_else(|| {
                format!("hanzo-hanzod-quasar-default-seed:{node_name}").into_bytes()
            });
        let signer =
            QuasarValidatorSigner::derive(&seed, node_name).map_err(RnsError::InvalidPrivateKey)?;
        Ok(Self::from_validator_signer(&signer))
    }

    pub fn signing_key(&self) -> &SigningKey<MlDsa65> {
        &self.signing_key
    }

    pub fn mldsa_pub_key(&self) -> &[u8] {
        &self.pub_key_raw
    }

    pub fn dest_hash(&self) -> DestHash {
        self.dest_hash
    }

    pub fn node_name(&self) -> &str {
        &self.node_name
    }

    pub fn rns_fqdn(&self) -> String {
        self.dest_hash.rns_fqdn()
    }
}

fn discover_env_mldsa_key_path() -> Option<PathBuf> {
    for key in [
        "HANZO_HA_QUASAR_ZAP_TLS_KEY",
        "HANZO_QUASAR_ZAP_TLS_KEY",
        "HANZO_ZAP_TLS_KEY",
        "ZAP_TLS_KEY",
    ] {
        if let Ok(val) = std::env::var(key) {
            let p = PathBuf::from(val.trim());
            if p.is_file() {
                return Some(p);
            }
        }
    }
    for dir_key in ["HANZO_PQ_TLS_DIR", "ZAP_TLS_DIR"] {
        if let Ok(val) = std::env::var(dir_key) {
            let dir = PathBuf::from(val.trim());
            for name in ["tls.key", "server.key", "key.pem"] {
                let p = dir.join(name);
                if p.is_file() {
                    return Some(p);
                }
            }
        }
    }
    None
}

fn parse_mldsa65_signing_key_pem(pem_bytes: &[u8]) -> Result<SigningKey<MlDsa65>, RnsError> {
    let key = PrivateKeyDer::from_pem_slice(pem_bytes)
        .map_err(|e| RnsError::InvalidPrivateKey(format!("PEM parse failed: {e}")))?;
    let der = match key {
        PrivateKeyDer::Pkcs8(p8) => p8.secret_pkcs8_der().to_vec(),
        _ => {
            return Err(RnsError::InvalidPrivateKey(
                "expected PKCS#8 ML-DSA-65 private key".into(),
            ));
        }
    };
    if let Ok(sk) = SigningKey::<MlDsa65>::from_pkcs8_der(&der) {
        return Ok(sk);
    }
    if let Some(seed) = extract_mldsa65_seed_from_pkcs8_der(&der) {
        return Ok(SigningKey::<MlDsa65>::from_seed(&Seed::from(seed)));
    }
    Err(RnsError::InvalidPrivateKey(
        "PKCS#8 key is not a valid FIPS 204 ML-DSA-65 seed key".into(),
    ))
}

fn sanitize_rns_node_name(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len().min(MAX_NODE_NAME_LEN));
    for ch in raw.trim().chars() {
        if out.len() >= MAX_NODE_NAME_LEN {
            break;
        }
        let c = ch.to_ascii_lowercase();
        if c.is_ascii_alphanumeric() || c == '-' || c == '_' {
            out.push(c);
        } else if c == '.' && out.is_empty() {
            continue;
        } else if c == '.' {
            // Keep bare short hostname label for `<node>.zt`.
            break;
        }
    }
    if out.is_empty() {
        "hanzod".to_string()
    } else {
        out
    }
}

fn validate_node_name(name: &str) -> Result<(), RnsError> {
    if name.is_empty() || name.len() > MAX_NODE_NAME_LEN {
        return Err(RnsError::InvalidNodeName(format!(
            "length {} out of bounds 1..={MAX_NODE_NAME_LEN}",
            name.len()
        )));
    }
    if !name
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    {
        return Err(RnsError::InvalidNodeName(format!(
            "invalid characters in {name:?}"
        )));
    }
    Ok(())
}

// ── Serde Helpers for Compact Human-Readable JSON ──────────────────────────────

mod serde_hex16 {
    use super::*;

    pub fn serialize<S: Serializer>(val: &[u8; 16], s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(&hex::encode(val))
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<[u8; 16], D::Error> {
        let s = String::deserialize(d)?;
        DestHash::from_hex(&s)
            .map(|h| h.0)
            .map_err(serde::de::Error::custom)
    }
}

mod serde_b64 {
    use super::*;

    pub fn serialize<S: Serializer>(val: &Vec<u8>, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(&B64.encode(val))
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<Vec<u8>, D::Error> {
        let s = String::deserialize(d)?;
        B64.decode(s.as_bytes()).map_err(serde::de::Error::custom)
    }
}

// ── Signed Pure-PQ RnsAnnounce Packet ──────────────────────────────────────────

/// FIPS 204 `ML-DSA-65` signed announce packet propagating a node's cryptographic
/// destination, endpoints, and advertised services across LAN multicast & ZAP gossip.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RnsAnnounce {
    #[serde(with = "serde_hex16")]
    pub dest_hash: [u8; 16],
    pub node_name: String,
    #[serde(with = "serde_b64")]
    pub mldsa_pub_key: Vec<u8>,
    pub endpoints: Vec<String>,
    pub services: Vec<String>,
    pub timestamp_ms: u64,
    pub hops: u8,
    pub ttl_secs: u32,
    #[serde(with = "serde_b64")]
    pub signature: Vec<u8>,
}

impl RnsAnnounce {
    /// Constructs an unsigned announce for `node_name`, `endpoints`, and `services`.
    pub fn new(
        node_name: impl Into<String>,
        endpoints: Vec<String>,
        services: Vec<String>,
        timestamp_ms: u64,
        ttl_secs: u32,
    ) -> Self {
        Self {
            dest_hash: [0u8; 16],
            node_name: sanitize_rns_node_name(&node_name.into()),
            mldsa_pub_key: Vec::new(),
            endpoints,
            services,
            timestamp_ms,
            hops: 0,
            ttl_secs,
            signature: Vec::new(),
        }
    }

    /// Canonical domain-separated signing payload (`b"hanzo-rns-announce-v1\0" || ...`).
    ///
    /// Deliberately EXCLUDES mutable `hops` (and `signature`) so intermediate routers
    /// can increment `hops` up to `MAX_HOPS = 16` without invalidating the origin's
    /// FIPS 204 `ML-DSA-65` signature.
    pub fn canonical_signing_payload(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(
            RNS_ANNOUNCE_DOMAIN.len() + 16 + 64 + self.mldsa_pub_key.len() + 256,
        );
        out.extend_from_slice(RNS_ANNOUNCE_DOMAIN);
        out.extend_from_slice(&self.dest_hash);
        put_len_bytes_be(&mut out, self.node_name.as_bytes());
        put_len_bytes_be(&mut out, &self.mldsa_pub_key);
        out.extend_from_slice(&(self.endpoints.len() as u32).to_be_bytes());
        for ep in &self.endpoints {
            put_len_bytes_be(&mut out, ep.as_bytes());
        }
        out.extend_from_slice(&(self.services.len() as u32).to_be_bytes());
        for svc in &self.services {
            put_len_bytes_be(&mut out, svc.as_bytes());
        }
        out.extend_from_slice(&self.timestamp_ms.to_be_bytes());
        out.extend_from_slice(&self.ttl_secs.to_be_bytes());
        out
    }

    /// Populates `mldsa_pub_key` and `dest_hash` from `signing_key` and signs the
    /// canonical domain-separated payload with deterministic FIPS 204 `ML-DSA-65`.
    pub fn sign(&mut self, signing_key: &SigningKey<MlDsa65>) -> Result<(), RnsError> {
        validate_node_name(&self.node_name)?;
        if self.ttl_secs == 0 || self.ttl_secs > MAX_ANNOUNCE_TTL_SECS {
            return Err(RnsError::InvalidTtl(self.ttl_secs));
        }
        if self.hops > MAX_HOPS {
            return Err(RnsError::MaxHopsExceeded { hops: self.hops });
        }
        let vk = signing_key.expanded_key().verifying_key();
        self.mldsa_pub_key = vk.encode().as_slice().to_vec();
        self.dest_hash = DestHash::from_mldsa_pub_key(&self.mldsa_pub_key)?.0;

        let payload = self.canonical_signing_payload();
        let sig = signing_key
            .expanded_key()
            .sign_deterministic(&payload, &[])
            .map_err(|_| RnsError::SigningFailed("sign_deterministic returned error".into()))?;
        self.signature = sig.encode().as_slice().to_vec();
        Ok(())
    }

    /// Verifies identity binding, FIPS 204 `ML-DSA-65` signature, freshness, TTL, and hops
    /// against the current wall clock.
    pub fn verify(&self) -> Result<(), RnsError> {
        self.verify_at(now_ms())
    }

    /// Deterministic verification against an explicit `now_ms` (for testing & replay checks).
    pub fn verify_at(&self, now_ms: u64) -> Result<(), RnsError> {
        validate_node_name(&self.node_name)?;
        if self.hops > MAX_HOPS {
            return Err(RnsError::MaxHopsExceeded { hops: self.hops });
        }
        if self.ttl_secs == 0 || self.ttl_secs > MAX_ANNOUNCE_TTL_SECS {
            return Err(RnsError::InvalidTtl(self.ttl_secs));
        }
        if self.endpoints.len() > MAX_ENDPOINTS_PER_ANNOUNCE {
            return Err(RnsError::MalformedWire("too many endpoints".into()));
        }
        if self.services.len() > MAX_SERVICES_PER_ANNOUNCE {
            return Err(RnsError::MalformedWire("too many services".into()));
        }
        let derived = DestHash::from_mldsa_pub_key(&self.mldsa_pub_key)?;
        if derived.0 != self.dest_hash {
            return Err(RnsError::DestHashMismatch);
        }
        if self.signature.len() != MLDSA65_SIG_LEN {
            return Err(RnsError::InvalidSignature);
        }
        if self.timestamp_ms > now_ms.saturating_add(MAX_FUTURE_SKEW_MS) {
            return Err(RnsError::FutureTimestamp {
                timestamp_ms: self.timestamp_ms,
                now_ms,
            });
        }
        let expires_at = self.expires_at_ms();
        if now_ms > expires_at {
            return Err(RnsError::Expired {
                timestamp_ms: self.timestamp_ms,
                ttl_secs: self.ttl_secs,
                now_ms,
            });
        }
        let payload = self.canonical_signing_payload();
        if !verify_mldsa65_signature(&self.mldsa_pub_key, &payload, &self.signature, &[]) {
            return Err(RnsError::InvalidSignature);
        }
        Ok(())
    }

    pub fn expires_at_ms(&self) -> u64 {
        self.timestamp_ms
            .saturating_add(u64::from(self.ttl_secs).saturating_mul(1000))
    }

    pub fn dest_hash_typed(&self) -> DestHash {
        DestHash(self.dest_hash)
    }

    /// Produces a forwarded copy with `hops + 1`, preserving the origin ML-DSA-65 signature.
    pub fn forward(&self) -> Result<Self, RnsError> {
        if self.hops >= MAX_HOPS {
            return Err(RnsError::MaxHopsExceeded {
                hops: self.hops.saturating_add(1),
            });
        }
        let mut next = self.clone();
        next.hops += 1;
        Ok(next)
    }

    /// Produces an opaque LAN-multicast-safe copy carrying ONLY opaque `dest-<hex>` identity,
    /// transport endpoints, and public/infrastructure role tags (zero private tenant or private
    /// service names), freshly signed with `signing_key`.
    pub fn redacted_for_multicast(
        &self,
        signing_key: &SigningKey<MlDsa65>,
    ) -> Result<Self, RnsError> {
        let dh = DestHash::from_signing_key(signing_key);
        let opaque_name = format!("dest-{}", &dh.to_hex()[..12]);
        let public_services: Vec<String> = self
            .services
            .iter()
            .map(|s| s.trim().to_ascii_lowercase())
            .filter(|s| PUBLIC_INFRA_ROLES.contains(&s.as_str()))
            .collect();
        let mut redacted = Self {
            dest_hash: dh.0,
            node_name: opaque_name,
            mldsa_pub_key: Vec::new(),
            endpoints: self.endpoints.clone(),
            services: public_services,
            timestamp_ms: self.timestamp_ms,
            hops: self.hops,
            ttl_secs: self.ttl_secs,
            signature: Vec::new(),
        };
        redacted.sign(signing_key)?;
        Ok(redacted)
    }

    /// Returns `true` iff this announce contains no private tenant names or non-public services
    /// and is safe for unencrypted LAN multicast / mDNS emission.
    pub fn is_safe_for_multicast(&self) -> bool {
        let expected_opaque = format!("dest-{}", &self.dest_hash_typed().to_hex()[..12]);
        self.node_name == expected_opaque
            && self
                .services
                .iter()
                .all(|s| PUBLIC_INFRA_ROLES.contains(&s.to_ascii_lowercase().as_str()))
    }

    /// Encodes this announce into compact binary wire format (`b"HRNS\x01" || ...`, ~5.4 KiB)
    /// used identically over LAN UDP multicast (`224.0.0.252:9185`) and ZAP `0x55` (`:9999`).
    pub fn encode_wire(&self) -> Result<Vec<u8>, RnsError> {
        let mut out = Vec::with_capacity(
            5 + 16
                + 2
                + self.node_name.len()
                + 2
                + self.mldsa_pub_key.len()
                + 64
                + self.signature.len(),
        );
        out.extend_from_slice(RNS_WIRE_MAGIC);
        out.push(RNS_WIRE_VERSION);
        out.extend_from_slice(&self.dest_hash);
        put_u16_bytes_be(&mut out, self.node_name.as_bytes())?;
        put_u16_bytes_be(&mut out, &self.mldsa_pub_key)?;
        put_u16_count(&mut out, self.endpoints.len())?;
        for ep in &self.endpoints {
            put_u16_bytes_be(&mut out, ep.as_bytes())?;
        }
        put_u16_count(&mut out, self.services.len())?;
        for svc in &self.services {
            put_u16_bytes_be(&mut out, svc.as_bytes())?;
        }
        out.extend_from_slice(&self.timestamp_ms.to_be_bytes());
        out.push(self.hops);
        out.extend_from_slice(&self.ttl_secs.to_be_bytes());
        put_u16_bytes_be(&mut out, &self.signature)?;
        if out.len() > MAX_WIRE_ANNOUNCE_BYTES {
            return Err(RnsError::MalformedWire(
                "encoded announce exceeds wire limit".into(),
            ));
        }
        Ok(out)
    }

    /// Decodes a compact binary wire packet (`b"HRNS\x01" || ...`) into an `RnsAnnounce`.
    pub fn decode_wire(raw: &[u8]) -> Result<Self, RnsError> {
        if raw.len() < 5 + 16 || raw.len() > MAX_WIRE_ANNOUNCE_BYTES {
            return Err(RnsError::MalformedWire(format!(
                "invalid packet size {}",
                raw.len()
            )));
        }
        if &raw[0..4] != RNS_WIRE_MAGIC {
            return Err(RnsError::MalformedWire("bad HRNS magic".into()));
        }
        if raw[4] != RNS_WIRE_VERSION {
            return Err(RnsError::MalformedWire(format!(
                "unsupported wire version {}",
                raw[4]
            )));
        }
        let mut cur = &raw[5..];
        let dest_hash: [u8; 16] = take_bytes(&mut cur, 16)?
            .try_into()
            .expect("exact 16-byte slice");
        let node_name = take_u16_string(&mut cur)?;
        let mldsa_pub_key = take_u16_bytes(&mut cur)?;
        let ep_count = take_u16(&mut cur)? as usize;
        if ep_count > MAX_ENDPOINTS_PER_ANNOUNCE {
            return Err(RnsError::MalformedWire(
                "endpoint count exceeds limit".into(),
            ));
        }
        let mut endpoints = Vec::with_capacity(ep_count);
        for _ in 0..ep_count {
            endpoints.push(take_u16_string(&mut cur)?);
        }
        let svc_count = take_u16(&mut cur)? as usize;
        if svc_count > MAX_SERVICES_PER_ANNOUNCE {
            return Err(RnsError::MalformedWire(
                "service count exceeds limit".into(),
            ));
        }
        let mut services = Vec::with_capacity(svc_count);
        for _ in 0..svc_count {
            services.push(take_u16_string(&mut cur)?);
        }
        let timestamp_ms = u64::from_be_bytes(
            take_bytes(&mut cur, 8)?
                .try_into()
                .expect("exact 8-byte slice"),
        );
        let hops = take_bytes(&mut cur, 1)?[0];
        let ttl_secs = u32::from_be_bytes(
            take_bytes(&mut cur, 4)?
                .try_into()
                .expect("exact 4-byte slice"),
        );
        let signature = take_u16_bytes(&mut cur)?;
        if !cur.is_empty() {
            return Err(RnsError::MalformedWire(
                "trailing bytes after signature".into(),
            ));
        }
        Ok(Self {
            dest_hash,
            node_name,
            mldsa_pub_key,
            endpoints,
            services,
            timestamp_ms,
            hops,
            ttl_secs,
            signature,
        })
    }
}

fn put_len_bytes_be(dst: &mut Vec<u8>, bytes: &[u8]) {
    dst.extend_from_slice(&(bytes.len() as u32).to_be_bytes());
    dst.extend_from_slice(bytes);
}

fn put_u16_count(dst: &mut Vec<u8>, count: usize) -> Result<(), RnsError> {
    let n =
        u16::try_from(count).map_err(|_| RnsError::MalformedWire("count overflows u16".into()))?;
    dst.extend_from_slice(&n.to_be_bytes());
    Ok(())
}

fn put_u16_bytes_be(dst: &mut Vec<u8>, bytes: &[u8]) -> Result<(), RnsError> {
    let n = u16::try_from(bytes.len())
        .map_err(|_| RnsError::MalformedWire("field overflows u16".into()))?;
    dst.extend_from_slice(&n.to_be_bytes());
    dst.extend_from_slice(bytes);
    Ok(())
}

fn take_bytes<'a>(cur: &mut &'a [u8], n: usize) -> Result<&'a [u8], RnsError> {
    if cur.len() < n {
        return Err(RnsError::MalformedWire("unexpected EOF".into()));
    }
    let (head, tail) = cur.split_at(n);
    *cur = tail;
    Ok(head)
}

fn take_u16(cur: &mut &[u8]) -> Result<u16, RnsError> {
    let b = take_bytes(cur, 2)?;
    Ok(u16::from_be_bytes([b[0], b[1]]))
}

fn take_u16_bytes(cur: &mut &[u8]) -> Result<Vec<u8>, RnsError> {
    let n = take_u16(cur)? as usize;
    Ok(take_bytes(cur, n)?.to_vec())
}

fn take_u16_string(cur: &mut &[u8]) -> Result<String, RnsError> {
    let raw = take_u16_bytes(cur)?;
    String::from_utf8(raw).map_err(|_| RnsError::MalformedWire("invalid UTF-8 string".into()))
}

// ── IAM Multi-Tenant Privacy & Zero-Enumeration Authorization ──────────────────

/// Authenticated IAM caller identity evaluated on every `.zt` / `.rns.zt` resolution.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IamPrincipal {
    /// Canonical IAM owner/org. SuperAdmin iff `owner == "admin"` (reserved org).
    pub owner: String,
    /// Caller's tenant organization identifier.
    pub org: String,
    /// Principal subject identifier (e.g. `"acme/alice"`, `"admin/root"`).
    pub subject: String,
}

impl IamPrincipal {
    pub fn new(
        owner: impl Into<String>,
        org: impl Into<String>,
        subject: impl Into<String>,
    ) -> Self {
        Self {
            owner: owner.into(),
            org: org.into(),
            subject: subject.into(),
        }
    }

    /// Canonical SuperAdmin predicate: `owner == "admin"` (reserved org).
    /// Org admin (`isAdmin`) is self-service and NEVER satisfies this predicate.
    pub fn is_superadmin(&self) -> bool {
        self.owner.eq_ignore_ascii_case("admin")
    }
}

/// Tenant-scoped visibility controlling who may discover a `.zt` service record.
/// Unauthorized callers receive a blind empty/NXDOMAIN response identical to nonexistent records.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum Visibility {
    Public,
    Org {
        org: String,
    },
    Shared {
        org: String,
        principals: Vec<String>,
    },
    Private {
        org: String,
        owner: String,
    },
}

impl Default for Visibility {
    fn default() -> Self {
        Self::Public
    }
}

impl Visibility {
    pub fn allows(&self, caller: Option<&IamPrincipal>) -> bool {
        match self {
            Self::Public => true,
            Self::Org { org } => {
                caller.is_some_and(|c| c.is_superadmin() || c.org.eq_ignore_ascii_case(org))
            }
            Self::Shared { org, principals } => caller.is_some_and(|c| {
                c.is_superadmin()
                    || c.org.eq_ignore_ascii_case(org)
                    || principals.iter().any(|p| {
                        p.eq_ignore_ascii_case(&c.org)
                            || p.eq_ignore_ascii_case(&c.subject)
                            || p.eq_ignore_ascii_case(&format!("{}/{}", c.org, c.subject))
                    })
            }),
            Self::Private { org, owner } => caller.is_some_and(|c| {
                c.is_superadmin()
                    || (c.org.eq_ignore_ascii_case(org)
                        && (c.subject.eq_ignore_ascii_case(owner)
                            || format!("{}/{}", c.org, c.subject).eq_ignore_ascii_case(owner)))
            }),
        }
    }

    pub fn org_name(&self) -> &str {
        match self {
            Self::Public => "",
            Self::Org { org } | Self::Shared { org, .. } | Self::Private { org, .. } => {
                org.as_str()
            }
        }
    }
}

/// Tenant-scoped `.zt` service record (e.g. `app.acme.hanzo.zt`, `sql.hanzo.zt`, `shared.beta.hanzo.zt`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct TenantServiceRecord {
    pub fqdn: String,
    pub org: String,
    pub visibility: Visibility,
    pub dest_hash: DestHash,
    pub node_name: String,
    pub ips: Vec<String>,
    pub ports: Vec<u16>,
    pub endpoints: Vec<String>,
    pub services: Vec<String>,
    pub hops: u8,
    pub ttl_secs: u32,
    pub timestamp_ms: u64,
}

impl TenantServiceRecord {
    pub fn expires_at_ms(&self) -> u64 {
        self.timestamp_ms
            .saturating_add(u64::from(self.ttl_secs).saturating_mul(1000))
    }

    pub fn to_zt_record(&self) -> ZtRecord {
        ZtRecord {
            dest_hash: self.dest_hash.to_hex(),
            rns_fqdn: self.dest_hash.rns_fqdn(),
            node_name: self.node_name.clone(),
            org: self.org.clone(),
            visibility: self.visibility.clone(),
            ips: self.ips.clone(),
            ports: self.ports.clone(),
            endpoints: self.endpoints.clone(),
            services: self.services.clone(),
            hops: self.hops,
            ttl_secs: self.ttl_secs,
            timestamp_ms: self.timestamp_ms,
            rtt_ms: None,
            via_peer: None,
        }
    }
}

// ── ZAP Wire Codecs for 0x55 (MESH_ANNOUNCE) & 0x56 (MESH_RESOLVE) ─────────────

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RnsAnnounceAck {
    pub ok: bool,
    pub accepted: bool,
    pub dest_hash: String,
    pub hops: u8,
    pub should_rebroadcast: bool,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub err: String,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ZtRecord {
    pub dest_hash: String,
    pub rns_fqdn: String,
    pub node_name: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub org: String,
    #[serde(default)]
    pub visibility: Visibility,
    pub ips: Vec<String>,
    pub ports: Vec<u16>,
    pub endpoints: Vec<String>,
    pub services: Vec<String>,
    pub hops: u8,
    pub ttl_secs: u32,
    pub timestamp_ms: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rtt_ms: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub via_peer: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct RnsResolveResponse {
    pub ok: bool,
    pub qname: String,
    pub records: Vec<ZtRecord>,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub err: String,
}

/// Encodes an anonymous `ZAP_OP_MESH_RESOLVE (0x56)` request payload: `[u16 LE len][utf8 qname]`.
pub fn encode_rns_resolve_req(qname: &str) -> Vec<u8> {
    let qb = qname.as_bytes();
    let n = qb.len().min(u16::MAX as usize);
    let mut out = Vec::with_capacity(2 + n);
    out.extend_from_slice(&(n as u16).to_le_bytes());
    out.extend_from_slice(&qb[..n]);
    out
}

/// Encodes an IAM-authenticated `ZAP_OP_MESH_RESOLVE (0x56)` request payload in pure zero-JSON binary
/// (1-to-1 with `hanzoai/dns` `plugin/rnszt/wire.go::encodeMeshResolveReq`):
/// `[qname_len: u16 LE][qname UTF-8][org_len: u16 LE][org UTF-8][sub_len: u16 LE][sub UTF-8]`.
pub fn encode_rns_resolve_req_with_caller(qname: &str, caller: &IamPrincipal) -> Vec<u8> {
    let qb = qname.as_bytes();
    let ob = caller.org.as_bytes();
    let sb = caller.subject.as_bytes();
    let qn = qb.len().min(u16::MAX as usize);
    let on = ob.len().min(u16::MAX as usize);
    let sn = sb.len().min(u16::MAX as usize);
    let mut out = Vec::with_capacity(2 + qn + 2 + on + 2 + sn);
    out.extend_from_slice(&(qn as u16).to_le_bytes());
    out.extend_from_slice(&qb[..qn]);
    out.extend_from_slice(&(on as u16).to_le_bytes());
    out.extend_from_slice(&ob[..on]);
    out.extend_from_slice(&(sn as u16).to_le_bytes());
    out.extend_from_slice(&sb[..sn]);
    out
}

/// Decodes a `ZAP_OP_MESH_RESOLVE (0x56)` request payload in pure zero-JSON binary:
/// - Unauthenticated: `[qname_len: u16 LE][qname UTF-8]`
/// - Authenticated: `[qname_len: u16 LE][qname UTF-8][org_len: u16 LE][org UTF-8][sub_len: u16 LE][sub UTF-8]`
///   (`org == "admin"` maps to `owner: "admin"` SuperAdmin; otherwise `owner: org`).
pub fn decode_rns_resolve_req_with_caller(raw: &[u8]) -> Option<(&str, Option<IamPrincipal>)> {
    if raw.len() < 2 {
        return None;
    }
    let qlen = u16::from_le_bytes([raw[0], raw[1]]) as usize;
    let q_end = 2usize.checked_add(qlen)?;
    if raw.len() < q_end {
        return None;
    }
    let qname = std::str::from_utf8(&raw[2..q_end]).ok()?;
    if raw.len() == q_end {
        return Some((qname, None));
    }
    if raw.len() < q_end + 2 {
        return None;
    }
    let olen = u16::from_le_bytes([raw[q_end], raw[q_end + 1]]) as usize;
    let o_start = q_end + 2;
    let o_end = o_start.checked_add(olen)?;
    if raw.len() < o_end + 2 {
        return None;
    }
    let org = std::str::from_utf8(&raw[o_start..o_end]).ok()?;
    let slen = u16::from_le_bytes([raw[o_end], raw[o_end + 1]]) as usize;
    let s_start = o_end + 2;
    let s_end = s_start.checked_add(slen)?;
    if raw.len() != s_end {
        return None;
    }
    let sub = std::str::from_utf8(&raw[s_start..s_end]).ok()?;
    if org.is_empty() && sub.is_empty() {
        return Some((qname, None));
    }
    let owner = if org.eq_ignore_ascii_case("admin") {
        "admin".to_string()
    } else {
        org.to_string()
    };
    Some((qname, Some(IamPrincipal::new(owner, org, sub))))
}

/// Decodes a bare `ZAP_OP_MESH_RESOLVE (0x56)` qname payload.
pub fn decode_rns_resolve_req(raw: &[u8]) -> Option<&str> {
    decode_rns_resolve_req_with_caller(raw).map(|(q, _)| q)
}

// ── RNS Path Table & .zt / .rns.zt Resolver (RnsRouter) ───────────────────────

#[derive(Debug, Clone)]
pub struct RnsRouteEntry {
    pub announce: RnsAnnounce,
    pub org: String,
    pub visibility: Visibility,
    pub via_peer: Option<String>,
    pub rtt_ms: Option<f64>,
    pub last_seen_ms: u64,
}

impl RnsRouteEntry {
    pub fn to_zt_record(&self) -> ZtRecord {
        let mut ips = Vec::new();
        let mut ports = Vec::new();
        for ep in &self.announce.endpoints {
            if let Some((ip, port)) = parse_endpoint_ip_port(ep) {
                let ip_str = ip.to_string();
                if !ips.contains(&ip_str) {
                    ips.push(ip_str);
                }
                if !ports.contains(&port) {
                    ports.push(port);
                }
            }
        }
        let dh = self.announce.dest_hash_typed();
        ZtRecord {
            dest_hash: dh.to_hex(),
            rns_fqdn: dh.rns_fqdn(),
            node_name: self.announce.node_name.clone(),
            org: self.org.clone(),
            visibility: self.visibility.clone(),
            ips,
            ports,
            endpoints: self.announce.endpoints.clone(),
            services: self.announce.services.clone(),
            hops: self.announce.hops,
            ttl_secs: self.announce.ttl_secs,
            timestamp_ms: self.announce.timestamp_ms,
            rtt_ms: self.rtt_ms,
            via_peer: self.via_peer.clone(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IngestResult {
    pub accepted: bool,
    pub is_new_or_better: bool,
    pub dest_hash: DestHash,
    pub hops: u8,
    pub should_rebroadcast: bool,
    pub rebroadcast_announce: Option<RnsAnnounce>,
}

#[derive(Default)]
struct RnsTableState {
    routes: BTreeMap<DestHash, RnsRouteEntry>,
    by_node: HashMap<String, BTreeSet<DestHash>>,
    by_service: HashMap<String, BTreeSet<DestHash>>,
    /// Tenant-scoped `.zt` service records keyed by normalized FQDN (e.g. `app.acme.hanzo.zt`).
    tenant_records: HashMap<String, Vec<TenantServiceRecord>>,
    /// Deduplication table: `(dest_hash, timestamp_ms) -> min_hops_seen`.
    seen: BTreeMap<(DestHash, u64), u8>,
}

impl RnsTableState {
    fn index_route(&mut self, dh: DestHash, announce: &RnsAnnounce) {
        self.by_node
            .entry(announce.node_name.to_ascii_lowercase())
            .or_default()
            .insert(dh);
        for svc in &announce.services {
            let norm = svc.trim().to_ascii_lowercase();
            if !norm.is_empty() {
                self.by_service.entry(norm).or_default().insert(dh);
            }
        }
    }

    fn deindex_route(&mut self, dh: DestHash, announce: &RnsAnnounce) {
        let node_key = announce.node_name.to_ascii_lowercase();
        if let Some(set) = self.by_node.get_mut(&node_key) {
            set.remove(&dh);
            if set.is_empty() {
                self.by_node.remove(&node_key);
            }
        }
        for svc in &announce.services {
            let norm = svc.trim().to_ascii_lowercase();
            if let Some(set) = self.by_service.get_mut(&norm) {
                set.remove(&dh);
                if set.is_empty() {
                    self.by_service.remove(&norm);
                }
            }
        }
    }

    fn insert_or_replace(&mut self, dh: DestHash, entry: RnsRouteEntry) {
        if let Some(old) = self.routes.remove(&dh) {
            self.deindex_route(dh, &old.announce);
        }
        self.index_route(dh, &entry.announce);
        self.routes.insert(dh, entry);
    }

    fn prune_expired(&mut self, now_ms: u64) {
        let expired: Vec<DestHash> = self
            .routes
            .iter()
            .filter(|(_, e)| now_ms > e.announce.expires_at_ms())
            .map(|(dh, _)| *dh)
            .collect();
        for dh in expired {
            if let Some(old) = self.routes.remove(&dh) {
                self.deindex_route(dh, &old.announce);
            }
        }
    }
}

fn rtt_sort_key(rtt_ms: Option<f64>) -> u64 {
    match rtt_ms {
        Some(v) if v.is_finite() && v >= 0.0 => (v * 1000.0) as u64,
        _ => u64::MAX,
    }
}

/// Returns `true` when `cand` is strictly preferred over `cur` under RNS path selection:
/// 1. Lowest `hops`
/// 2. Newest `timestamp_ms`
/// 3. Lowest observed `rtt_ms`
fn is_better_route(
    cand_hops: u8,
    cand_ts: u64,
    cand_rtt: Option<f64>,
    cur: &RnsRouteEntry,
) -> bool {
    let cand_key = (cand_hops, Reverse(cand_ts), rtt_sort_key(cand_rtt));
    let cur_key = (
        cur.announce.hops,
        Reverse(cur.announce.timestamp_ms),
        rtt_sort_key(cur.rtt_ms),
    );
    cand_key < cur_key
}

/// Pure-PQ RNS path table, announce verifier, multi-hop gossip coordinator,
/// and `.zt` / `.rns.zt` cryptographic name resolver.
pub struct RnsRouter {
    identity: RnsIdentity,
    local_endpoints: RwLock<Vec<String>>,
    local_services: RwLock<Vec<String>>,
    local_ttl_secs: u32,
    state: RwLock<RnsTableState>,
    rebroadcast_tx: broadcast::Sender<RnsAnnounce>,
}

impl fmt::Debug for RnsRouter {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RnsRouter")
            .field("identity", &self.identity)
            .field("route_count", &self.route_count())
            .finish()
    }
}

impl RnsRouter {
    pub fn new(identity: RnsIdentity, endpoints: Vec<String>, services: Vec<String>) -> Self {
        let (rebroadcast_tx, _) = broadcast::channel(256);
        let router = Self {
            identity,
            local_endpoints: RwLock::new(endpoints),
            local_services: RwLock::new(services),
            local_ttl_secs: DEFAULT_ANNOUNCE_TTL_SECS,
            state: RwLock::new(RnsTableState::default()),
            rebroadcast_tx,
        };
        // Seed our own local signed announce immediately so `<self>.zt`, `<service>.zt`,
        // and `<self_dest_hash>.rns.zt` resolve from the moment `hanzod` boots.
        if let Ok(local) = router.build_local_announce() {
            let _ = router.ingest_announce_at(local, Some("local".into()), Some(0.0), now_ms());
        }
        router
    }

    pub fn identity(&self) -> &RnsIdentity {
        &self.identity
    }

    pub fn local_dest_hash(&self) -> DestHash {
        self.identity.dest_hash()
    }

    pub fn set_local_endpoints(&self, endpoints: Vec<String>) {
        if let Ok(mut w) = self.local_endpoints.write() {
            *w = endpoints;
        }
        if let Ok(local) = self.build_local_announce() {
            let _ = self.ingest_announce_at(local, Some("local".into()), Some(0.0), now_ms());
        }
    }

    pub fn set_local_services(&self, services: Vec<String>) {
        if let Ok(mut w) = self.local_services.write() {
            *w = services;
        }
        if let Ok(local) = self.build_local_announce() {
            let _ = self.ingest_announce_at(local, Some("local".into()), Some(0.0), now_ms());
        }
    }

    pub fn local_endpoints(&self) -> Vec<String> {
        self.local_endpoints
            .read()
            .map(|g| g.clone())
            .unwrap_or_default()
    }

    pub fn local_services(&self) -> Vec<String> {
        self.local_services
            .read()
            .map(|g| g.clone())
            .unwrap_or_default()
    }

    /// Builds and FIPS 204 `ML-DSA-65`-signs a fresh `hops = 0` announce for this node.
    pub fn build_local_announce(&self) -> Result<RnsAnnounce, RnsError> {
        self.build_local_announce_at(now_ms())
    }

    pub fn build_local_announce_at(&self, timestamp_ms: u64) -> Result<RnsAnnounce, RnsError> {
        let mut ann = RnsAnnounce::new(
            self.identity.node_name(),
            self.local_endpoints(),
            self.local_services(),
            timestamp_ms,
            self.local_ttl_secs,
        );
        ann.sign(self.identity.signing_key())?;
        Ok(ann)
    }

    /// Builds an opaque LAN multicast / mDNS announce carrying ONLY opaque `dest-<hex>`,
    /// `DestHash`, transport endpoints, and public/infrastructure role tags — NEVER private
    /// customer tenant names or private service names.
    pub fn build_local_multicast_announce(&self) -> Result<RnsAnnounce, RnsError> {
        let full = self.build_local_announce()?;
        full.redacted_for_multicast(self.identity.signing_key())
    }

    /// Registers a tenant-scoped `.zt` service record (e.g. `app.acme.hanzo.zt`,
    /// `sql.hanzo.zt`, `shared.beta.hanzo.zt`) subject to strict IAM visibility checks
    /// and blind NXDOMAIN on unauthorized lookups.
    pub fn register_tenant_record(&self, mut record: TenantServiceRecord) {
        let key = record
            .fqdn
            .trim()
            .trim_end_matches('.')
            .to_ascii_lowercase();
        if key.is_empty() || !key.ends_with(".zt") {
            return;
        }
        record.fqdn = key.clone();
        if record.org.is_empty() {
            record.org = record.visibility.org_name().to_string();
        }
        let mut st = self.state.write().unwrap();
        let list = st.tenant_records.entry(key).or_default();
        list.retain(|existing| existing.dest_hash != record.dest_hash);
        list.push(record);
    }

    /// Subscribes to verified multi-hop rebroadcast announces (`hops + 1`) produced by `ingest_announce`.
    pub fn subscribe_rebroadcasts(&self) -> broadcast::Receiver<RnsAnnounce> {
        self.rebroadcast_tx.subscribe()
    }

    /// Verifies, deduplicates, and ingests a signed `RnsAnnounce` into the path table.
    pub fn ingest_announce(
        &self,
        announce: RnsAnnounce,
        via_peer: Option<String>,
        rtt_ms: Option<f64>,
    ) -> Result<IngestResult, RnsError> {
        self.ingest_announce_at(announce, via_peer, rtt_ms, now_ms())
    }

    /// Deterministic `ingest_announce` against an explicit `now_ms`.
    pub fn ingest_announce_at(
        &self,
        announce: RnsAnnounce,
        via_peer: Option<String>,
        rtt_ms: Option<f64>,
        now_ms: u64,
    ) -> Result<IngestResult, RnsError> {
        announce.verify_at(now_ms)?;
        let dh = announce.dest_hash_typed();
        let ts = announce.timestamp_ms;
        let hops = announce.hops;

        let mut st = self.state.write().unwrap();
        st.prune_expired(now_ms);

        // Deduplicate by `(dest_hash, timestamp_ms)`: only rebroadcast if unseen or strictly fewer hops.
        let seen_key = (dh, ts);
        let prev_min_hops = st.seen.get(&seen_key).copied();
        let is_unseen_or_shorter_hop = prev_min_hops.is_none_or(|prev| hops < prev);
        if is_unseen_or_shorter_hop {
            if st.seen.len() >= MAX_SEEN_CACHE_ENTRIES {
                let trim = MAX_SEEN_CACHE_ENTRIES / 4;
                let keys: Vec<(DestHash, u64)> = st.seen.keys().take(trim).copied().collect();
                for k in keys {
                    st.seen.remove(&k);
                }
            }
            st.seen.insert(seen_key, hops);
        }

        let replace = match st.routes.get(&dh) {
            None => true,
            Some(cur) if now_ms > cur.announce.expires_at_ms() => true,
            Some(cur) => is_better_route(hops, ts, rtt_ms, cur),
        };

        if replace {
            st.insert_or_replace(
                dh,
                RnsRouteEntry {
                    announce: announce.clone(),
                    org: String::new(),
                    visibility: Visibility::Public,
                    via_peer,
                    rtt_ms,
                    last_seen_ms: now_ms,
                },
            );
        }

        let is_local_origin = dh == self.identity.dest_hash() && hops == 0;
        let rebroadcast_announce =
            if is_unseen_or_shorter_hop && !is_local_origin && hops < MAX_HOPS {
                announce.forward().ok()
            } else {
                None
            };
        let should_rebroadcast = rebroadcast_announce.is_some();
        drop(st);

        if let Some(ref fwd) = rebroadcast_announce {
            let _ = self.rebroadcast_tx.send(fwd.clone());
        }

        Ok(IngestResult {
            accepted: true,
            is_new_or_better: replace,
            dest_hash: dh,
            hops,
            should_rebroadcast,
            rebroadcast_announce,
        })
    }

    /// Resolves public/anonymous `<node>.zt`, `<service>.zt`, `<service>.<node>.zt`, or
    /// `<dest_hash_hex>.rns.zt` records (fail-closed: never returns org/private tenant records).
    pub fn resolve_zt(&self, qname: &str) -> Vec<ZtRecord> {
        self.resolve_zt_for_caller_at(qname, None, now_ms())
    }

    pub fn resolve_zt_at(&self, qname: &str, now_ms: u64) -> Vec<ZtRecord> {
        self.resolve_zt_for_caller_at(qname, None, now_ms)
    }

    /// Resolves `<qname>` with strict IAM multi-tenant authorization.
    ///
    /// **Blind NXDOMAIN invariant:** if `caller` is not authorized (`SuperAdmin` with
    /// `owner == "admin"`, matching `org`, explicit `Shared` principal match, or matching
    /// `Private` owner), returns an empty `Vec` — byte-for-byte indistinguishable from a
    /// nonexistent record (zero existence leak / zero tenant enumeration).
    pub fn resolve_zt_for_caller(
        &self,
        qname: &str,
        caller: Option<&IamPrincipal>,
    ) -> Vec<ZtRecord> {
        self.resolve_zt_for_caller_at(qname, caller, now_ms())
    }

    pub fn resolve_zt_for_caller_at(
        &self,
        qname: &str,
        caller: Option<&IamPrincipal>,
        now_ms: u64,
    ) -> Vec<ZtRecord> {
        let q = qname.trim().trim_end_matches('.').to_ascii_lowercase();
        if q.is_empty() || !q.ends_with(".zt") {
            return Vec::new();
        }
        let st = self.state.read().unwrap();

        // 1. Check tenant-scoped service records first (`app.acme.hanzo.zt`, `sql.hanzo.zt`, etc.).
        if let Some(recs) = st.tenant_records.get(&q) {
            let mut allowed: Vec<ZtRecord> = recs
                .iter()
                .filter(|r| now_ms <= r.expires_at_ms())
                .filter(|r| r.visibility.allows(caller))
                .map(TenantServiceRecord::to_zt_record)
                .collect();
            allowed.sort_by(|a, b| {
                a.hops
                    .cmp(&b.hops)
                    .then_with(|| b.timestamp_ms.cmp(&a.timestamp_ms))
                    .then_with(|| a.dest_hash.cmp(&b.dest_hash))
            });
            return allowed;
        }

        // 2. Fall back to RNS peer route index (`<dest_hash>.rns.zt`, `<node>.zt`, `<svc>.zt`, `<svc>.<node>.zt`).
        let mut matched: BTreeSet<DestHash> = BTreeSet::new();

        if let Some(hex_part) = q.strip_suffix(".rns.zt") {
            if let Ok(dh) = DestHash::from_hex(hex_part) {
                if st.routes.contains_key(&dh) {
                    matched.insert(dh);
                }
            }
        } else if let Some(prefix) = q.strip_suffix(".zt") {
            if let Some((svc, node)) = prefix.split_once('.') {
                if !svc.is_empty() && !node.is_empty() && !node.contains('.') {
                    if let Some(node_set) = st.by_node.get(node) {
                        for dh in node_set {
                            if let Some(entry) = st.routes.get(dh) {
                                if entry
                                    .announce
                                    .services
                                    .iter()
                                    .any(|s| s.eq_ignore_ascii_case(svc))
                                {
                                    matched.insert(*dh);
                                }
                            }
                        }
                    }
                }
            } else if !prefix.is_empty() {
                if let Some(set) = st.by_node.get(prefix) {
                    matched.extend(set.iter().copied());
                }
                if let Some(set) = st.by_service.get(prefix) {
                    matched.extend(set.iter().copied());
                }
            }
        }

        let mut entries: Vec<&RnsRouteEntry> = matched
            .into_iter()
            .filter_map(|dh| st.routes.get(&dh))
            .filter(|e| now_ms <= e.announce.expires_at_ms())
            .filter(|e| e.visibility.allows(caller))
            .collect();
        entries.sort_by(|a, b| {
            a.announce
                .hops
                .cmp(&b.announce.hops)
                .then_with(|| rtt_sort_key(a.rtt_ms).cmp(&rtt_sort_key(b.rtt_ms)))
                .then_with(|| b.announce.timestamp_ms.cmp(&a.announce.timestamp_ms))
                .then_with(|| a.announce.dest_hash.cmp(&b.announce.dest_hash))
        });
        entries
            .into_iter()
            .map(RnsRouteEntry::to_zt_record)
            .collect()
    }

    pub fn route_count(&self) -> usize {
        self.state.read().map(|s| s.routes.len()).unwrap_or(0)
    }

    pub fn all_records(&self) -> Vec<ZtRecord> {
        let now = now_ms();
        let st = self.state.read().unwrap();
        let mut entries: Vec<&RnsRouteEntry> = st
            .routes
            .values()
            .filter(|e| now <= e.announce.expires_at_ms())
            .collect();
        entries.sort_by(|a, b| {
            a.announce
                .hops
                .cmp(&b.announce.hops)
                .then_with(|| a.announce.node_name.cmp(&b.announce.node_name))
                .then_with(|| a.announce.dest_hash.cmp(&b.announce.dest_hash))
        });
        entries
            .into_iter()
            .map(RnsRouteEntry::to_zt_record)
            .collect()
    }

    pub fn status_json(&self) -> serde_json::Value {
        serde_json::json!({
            "ok": true,
            "dest_hash": self.identity.dest_hash().to_hex(),
            "rns_fqdn": self.identity.rns_fqdn(),
            "node_name": self.identity.node_name(),
            "mldsa_pub_key_hex": hex::encode(self.identity.mldsa_pub_key()),
            "endpoints": self.local_endpoints(),
            "services": self.local_services(),
            "max_hops": MAX_HOPS,
            "route_count": self.route_count(),
            "routes": self.all_records(),
        })
    }
}

/// Parses an endpoint URI like `zap://10.0.0.19`, `zap+pq://10.0.0.19:9999`, or
/// `zap+pq://[fd00::1]:9999` into `(IpAddr, u16)`. Port-less `zap*://` endpoints
/// default to canonical ZAP port `9999`.
pub fn parse_endpoint_ip_port(ep: &str) -> Option<(IpAddr, u16)> {
    let trimmed = ep.trim();
    let (is_zap, without_scheme) = if let Some(rest) = crate::zap_ws::strip_zap_scheme(trimmed) {
        (true, rest)
    } else {
        (
            false,
            trimmed
                .split_once("://")
                .map(|(_, rest)| rest)
                .unwrap_or(trimmed),
        )
    };
    let authority = without_scheme.split('/').next().unwrap_or(without_scheme);
    if let Ok(sa) = authority.parse::<SocketAddr>() {
        return Some((sa.ip(), sa.port()));
    }
    if is_zap {
        let ip_str = authority
            .strip_prefix('[')
            .and_then(|s| s.strip_suffix(']'))
            .unwrap_or(authority);
        if let Ok(ip) = ip_str.parse::<IpAddr>() {
            return Some((ip, crate::zap_ws::ZAP_DEFAULT_PORT));
        }
    }
    None
}

/// Builds this node's shared [`RnsRouter`] from the existing Hanzo PQ CA `ML-DSA-65`
/// identity (via [`crate::ha::Ha::local_rns_identity`]), local `:9999` Pure-PQ ZAP
/// endpoints, and active services.
pub fn build_node_rns_router(
    ha: &crate::ha::Ha,
    advertise_ip: IpAddr,
    hostname: Option<&str>,
    has_embedded_chain: bool,
) -> Result<Arc<RnsRouter>, RnsError> {
    let identity = ha.local_rns_identity(hostname)?;
    let port = ha.quasar_zap_port();
    let endpoints: Vec<String> = match std::env::var("HANZO_RNS_ENDPOINTS") {
        Ok(raw) if !raw.trim().is_empty() => raw
            .split([',', ' ', ';'])
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string)
            .collect(),
        _ => {
            let ip = if advertise_ip.is_loopback() {
                crate::mesh::detect_lan_ip()
            } else {
                advertise_ip
            };
            let ep = match ip {
                IpAddr::V4(v4) => format!("zap+pq://{v4}:{port}"),
                IpAddr::V6(v6) => format!("zap+pq://[{v6}]:{port}"),
            };
            vec![ep]
        }
    };

    let mut svc_set = BTreeSet::new();
    for base in ["quasar", "dns", "cloud", "iam"] {
        svc_set.insert(base.to_string());
    }
    if has_embedded_chain {
        svc_set.insert("chain".to_string());
    }
    if let Ok(extra) = std::env::var("HANZO_RNS_SERVICES") {
        for s in extra
            .split([',', ' ', ';'])
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            svc_set.insert(s.to_ascii_lowercase());
        }
    }
    let services: Vec<String> = svc_set.into_iter().collect();

    Ok(Arc::new(RnsRouter::new(identity, endpoints, services)))
}

// ── Standard mDNS DNS-SD (`_hanzo-zap._tcp.local`) Packet Helper ───────────────

/// Minimal RFC 6762 / RFC 6763 mDNS DNS-SD announcement record for `_hanzo-zap._tcp.local`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MdnsServiceRecord {
    pub instance_name: String,
    pub service_type: String,
    pub host_target: String,
    pub port: u16,
    pub ipv4: Option<Ipv4Addr>,
    pub ipv6: Option<Ipv6Addr>,
    pub txt: Vec<(String, String)>,
}

/// Builds an opaque mDNS `_hanzo-zap._tcp.local` DNS-SD service record from a signed `RnsAnnounce`.
///
/// Emits ONLY opaque `dest-<short_hex>` instance/host labels, `DestHash`, transport endpoint,
/// and public/infrastructure role tags — NEVER private customer tenant names or private services.
pub fn mdns_record_from_announce(announce: &RnsAnnounce) -> MdnsServiceRecord {
    let mut ipv4 = None;
    let mut ipv6 = None;
    let mut port = DEFAULT_ZAP_PORT;
    for ep in &announce.endpoints {
        if let Some((ip, p)) = parse_endpoint_ip_port(ep) {
            port = p;
            match ip {
                IpAddr::V4(v4) if ipv4.is_none() => ipv4 = Some(v4),
                IpAddr::V6(v6) if ipv6.is_none() => ipv6 = Some(v6),
                _ => {}
            }
        }
    }
    let dh_hex = announce.dest_hash_typed().to_hex();
    let opaque_label = format!("dest-{}", &dh_hex[..12]);
    let public_roles: Vec<String> = announce
        .services
        .iter()
        .map(|s| s.trim().to_ascii_lowercase())
        .filter(|s| PUBLIC_INFRA_ROLES.contains(&s.as_str()))
        .collect();
    let txt = vec![
        ("dest".into(), dh_hex),
        ("roles".into(), public_roles.join(",")),
        ("proto".into(), "zap+pq".into()),
        ("pq".into(), "mlkem1024-mldsa65".into()),
    ];
    MdnsServiceRecord {
        instance_name: opaque_label.clone(),
        service_type: MDNS_SERVICE_TYPE.to_string(),
        host_target: format!("{opaque_label}.local"),
        port,
        ipv4,
        ipv6,
        txt,
    }
}

/// Encodes an RFC 6762/6763 mDNS DNS-SD response packet carrying PTR, SRV, TXT, and A/AAAA RRs.
pub fn encode_mdns_announce(record: &MdnsServiceRecord, ttl_secs: u32) -> Vec<u8> {
    let service_fqdn = record.service_type.trim_end_matches('.');
    let instance_fqdn = format!(
        "{}.{service_fqdn}",
        record.instance_name.trim_end_matches('.')
    );
    let host_fqdn = record.host_target.trim_end_matches('.');

    let mut ancount: u16 = 3; // PTR + SRV + TXT
    if record.ipv4.is_some() {
        ancount += 1;
    }
    if record.ipv6.is_some() {
        ancount += 1;
    }

    let mut pkt = Vec::with_capacity(512);
    // DNS Header (12 bytes): ID=0, Flags=0x8400 (QR=1, AA=1), QD=0, AN=ancount, NS=0, AR=0.
    pkt.extend_from_slice(&0u16.to_be_bytes());
    pkt.extend_from_slice(&0x8400u16.to_be_bytes());
    pkt.extend_from_slice(&0u16.to_be_bytes());
    pkt.extend_from_slice(&ancount.to_be_bytes());
    pkt.extend_from_slice(&0u16.to_be_bytes());
    pkt.extend_from_slice(&0u16.to_be_bytes());

    // 1. PTR RR (type=12, class=IN 0x0001)
    let mut ptr_rdata = Vec::new();
    write_dns_name(&mut ptr_rdata, &instance_fqdn);
    write_dns_rr(&mut pkt, service_fqdn, 12, 0x0001, ttl_secs, &ptr_rdata);

    // 2. SRV RR (type=33, class=IN|cache-flush 0x8001)
    let mut srv_rdata = Vec::new();
    srv_rdata.extend_from_slice(&0u16.to_be_bytes()); // priority
    srv_rdata.extend_from_slice(&0u16.to_be_bytes()); // weight
    srv_rdata.extend_from_slice(&record.port.to_be_bytes());
    write_dns_name(&mut srv_rdata, host_fqdn);
    write_dns_rr(&mut pkt, &instance_fqdn, 33, 0x8001, ttl_secs, &srv_rdata);

    // 3. TXT RR (type=16, class=IN|cache-flush 0x8001)
    let mut txt_rdata = Vec::new();
    for (k, v) in &record.txt {
        let entry = format!("{k}={v}");
        let bytes = entry.as_bytes();
        let n = bytes.len().min(255);
        txt_rdata.push(n as u8);
        txt_rdata.extend_from_slice(&bytes[..n]);
    }
    if txt_rdata.is_empty() {
        txt_rdata.push(0);
    }
    write_dns_rr(&mut pkt, &instance_fqdn, 16, 0x8001, ttl_secs, &txt_rdata);

    // 4. A RR (type=1)
    if let Some(v4) = record.ipv4 {
        write_dns_rr(&mut pkt, host_fqdn, 1, 0x8001, ttl_secs, &v4.octets());
    }

    // 5. AAAA RR (type=28)
    if let Some(v6) = record.ipv6 {
        write_dns_rr(&mut pkt, host_fqdn, 28, 0x8001, ttl_secs, &v6.octets());
    }

    pkt
}

/// Decodes an RFC 6762/6763 mDNS DNS-SD response packet into an `MdnsServiceRecord`.
pub fn decode_mdns_announce(pkt: &[u8]) -> Option<MdnsServiceRecord> {
    if pkt.len() < 12 {
        return None;
    }
    let flags = u16::from_be_bytes([pkt[2], pkt[3]]);
    if flags & 0x8000 == 0 {
        return None; // Must be a DNS response (QR=1).
    }
    let qdcount = u16::from_be_bytes([pkt[4], pkt[5]]) as usize;
    let ancount = u16::from_be_bytes([pkt[6], pkt[7]]) as usize;
    let nscount = u16::from_be_bytes([pkt[8], pkt[9]]) as usize;
    let arcount = u16::from_be_bytes([pkt[10], pkt[11]]) as usize;
    let total_rrs = ancount.saturating_add(nscount).saturating_add(arcount);
    if total_rrs == 0 || total_rrs > 128 {
        return None;
    }

    let mut pos = 12usize;
    for _ in 0..qdcount {
        let (_, next) = read_dns_name(pkt, pos)?;
        pos = next.checked_add(4)?;
        if pos > pkt.len() {
            return None;
        }
    }

    let mut service_type: Option<String> = None;
    let mut instance_fqdn: Option<String> = None;
    let mut host_target: Option<String> = None;
    let mut port: Option<u16> = None;
    let mut ipv4: Option<Ipv4Addr> = None;
    let mut ipv6: Option<Ipv6Addr> = None;
    let mut txt: Vec<(String, String)> = Vec::new();

    for _ in 0..total_rrs {
        let (rr_name, next) = read_dns_name(pkt, pos)?;
        if next + 10 > pkt.len() {
            return None;
        }
        let rtype = u16::from_be_bytes([pkt[next], pkt[next + 1]]);
        let rdlen = u16::from_be_bytes([pkt[next + 8], pkt[next + 9]]) as usize;
        let rdata_start = next + 10;
        let rdata_end = rdata_start.checked_add(rdlen)?;
        if rdata_end > pkt.len() {
            return None;
        }
        let rdata = &pkt[rdata_start..rdata_end];

        match rtype {
            12 => {
                // PTR
                let (target, _) = read_dns_name(pkt, rdata_start)?;
                service_type = Some(rr_name);
                instance_fqdn = Some(target);
            }
            33 if rdlen >= 6 => {
                // SRV
                port = Some(u16::from_be_bytes([rdata[4], rdata[5]]));
                let (target, _) = read_dns_name(pkt, rdata_start + 6)?;
                host_target = Some(target);
                if instance_fqdn.is_none() {
                    instance_fqdn = Some(rr_name);
                }
            }
            16 => {
                // TXT
                let mut i = 0usize;
                while i < rdata.len() {
                    let l = rdata[i] as usize;
                    i += 1;
                    if l == 0 {
                        continue;
                    }
                    if i + l > rdata.len() {
                        break;
                    }
                    if let Ok(s) = std::str::from_utf8(&rdata[i..i + l]) {
                        if let Some((k, v)) = s.split_once('=') {
                            txt.push((k.to_string(), v.to_string()));
                        }
                    }
                    i += l;
                }
            }
            1 if rdlen == 4 => {
                // A
                ipv4 = Some(Ipv4Addr::new(rdata[0], rdata[1], rdata[2], rdata[3]));
                if host_target.is_none() {
                    host_target = Some(rr_name);
                }
            }
            28 if rdlen == 16 => {
                // AAAA
                let arr: [u8; 16] = rdata.try_into().ok()?;
                ipv6 = Some(Ipv6Addr::from(arr));
                if host_target.is_none() {
                    host_target = Some(rr_name);
                }
            }
            _ => {}
        }
        pos = rdata_end;
    }

    let svc = service_type?;
    let inst_fqdn = instance_fqdn?;
    let suffix = format!(".{svc}");
    let instance_name = inst_fqdn
        .strip_suffix(&suffix)
        .unwrap_or(&inst_fqdn)
        .to_string();

    Some(MdnsServiceRecord {
        instance_name,
        service_type: svc,
        host_target: host_target.unwrap_or_default(),
        port: port?,
        ipv4,
        ipv6,
        txt,
    })
}

fn write_dns_name(dst: &mut Vec<u8>, fqdn: &str) {
    for label in fqdn.trim_end_matches('.').split('.') {
        if label.is_empty() {
            continue;
        }
        let b = label.as_bytes();
        let n = b.len().min(63);
        dst.push(n as u8);
        dst.extend_from_slice(&b[..n]);
    }
    dst.push(0);
}

fn write_dns_rr(dst: &mut Vec<u8>, name: &str, rtype: u16, rclass: u16, ttl: u32, rdata: &[u8]) {
    write_dns_name(dst, name);
    dst.extend_from_slice(&rtype.to_be_bytes());
    dst.extend_from_slice(&rclass.to_be_bytes());
    dst.extend_from_slice(&ttl.to_be_bytes());
    dst.extend_from_slice(&(rdata.len() as u16).to_be_bytes());
    dst.extend_from_slice(rdata);
}

fn read_dns_name(pkt: &[u8], start: usize) -> Option<(String, usize)> {
    let mut labels = Vec::new();
    let mut pos = start;
    let mut jumped = false;
    let mut end_pos = start;
    let mut hops = 0usize;

    loop {
        if pos >= pkt.len() || hops > 32 {
            return None;
        }
        let len = pkt[pos];
        if len == 0 {
            if !jumped {
                end_pos = pos + 1;
            }
            break;
        }
        if len & 0xC0 == 0xC0 {
            if pos + 1 >= pkt.len() {
                return None;
            }
            let ptr = (((len & 0x3F) as usize) << 8) | (pkt[pos + 1] as usize);
            if !jumped {
                end_pos = pos + 2;
                jumped = true;
            }
            pos = ptr;
            hops += 1;
            continue;
        }
        let l = len as usize;
        pos += 1;
        if pos + l > pkt.len() {
            return None;
        }
        let label = std::str::from_utf8(&pkt[pos..pos + l]).ok()?;
        labels.push(label.to_string());
        pos += l;
        hops += 1;
    }

    Some((labels.join("."), end_pos))
}

// ── LAN Multicast Discovery Announcer & Listener ───────────────────────────────

#[derive(Debug, Clone)]
pub struct RnsLanConfig {
    pub enabled: bool,
    pub mcast_addr: SocketAddr,
    pub announce_interval: Duration,
}

impl Default for RnsLanConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            mcast_addr: DEFAULT_RNS_MCAST_ADDR
                .parse()
                .expect("valid default RNS multicast address"),
            announce_interval: Duration::from_secs(15),
        }
    }
}

impl RnsLanConfig {
    pub fn from_env() -> Self {
        let mut cfg = Self::default();
        if let Ok(v) = std::env::var("HANZO_RNS_LAN_DISCOVERY") {
            let low = v.trim().to_ascii_lowercase();
            if matches!(low.as_str(), "0" | "false" | "off" | "no") {
                cfg.enabled = false;
            }
        }
        if let Ok(raw) = std::env::var("HANZO_RNS_MCAST") {
            if let Ok(sa) = raw.trim().parse::<SocketAddr>() {
                cfg.mcast_addr = sa;
            }
        }
        if let Ok(raw) = std::env::var("HANZO_RNS_ANNOUNCE_INTERVAL_SECS") {
            if let Ok(secs) = raw.trim().parse::<u64>() {
                cfg.announce_interval = Duration::from_secs(secs.clamp(2, 300));
            }
        }
        cfg
    }
}

pub struct RnsLanHandle {
    pub bound_addr: SocketAddr,
    pub mcast_addr: SocketAddr,
    shutdown: Arc<AtomicBool>,
    shutdown_notify: Arc<Notify>,
    rx_task: JoinHandle<()>,
    tx_task: JoinHandle<()>,
}

impl RnsLanHandle {
    pub fn shutdown(&self) {
        self.shutdown.store(true, Ordering::Release);
        self.shutdown_notify.notify_waiters();
    }

    pub async fn stop(self) {
        self.shutdown();
        self.rx_task.abort();
        self.tx_task.abort();
        let _ = self.rx_task.await;
        let _ = self.tx_task.await;
    }
}

/// Starts zero-config LAN UDP multicast discovery (`224.0.0.252:9185` / `HANZO_RNS_MCAST`):
/// - Periodically broadcasts this node's FIPS 204 `ML-DSA-65` signed `RnsAnnounce`.
/// - Listens for peer signed announces, verifies them, feeds `RnsRouter::ingest_announce`,
///   and forwards multi-hop rebroadcasts (`hops + 1`) cleanly deduped by `(dest_hash, timestamp_ms)`.
pub async fn start_lan_discovery(
    router: Arc<RnsRouter>,
    cfg: RnsLanConfig,
) -> io::Result<Option<RnsLanHandle>> {
    if !cfg.enabled {
        return Ok(None);
    }
    let mcast_addr = cfg.mcast_addr;
    let bind_addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), mcast_addr.port());
    let std_sock = match bind_multicast_socket(bind_addr) {
        Ok(s) => s,
        Err(_) => StdUdpSocket::bind(SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0))?,
    };
    std_sock.set_nonblocking(true)?;
    if let IpAddr::V4(mcast_ip) = mcast_addr.ip() {
        if mcast_ip.is_multicast() {
            let _ = std_sock.join_multicast_v4(&mcast_ip, &Ipv4Addr::UNSPECIFIED);
            let _ = std_sock.set_multicast_loop_v4(true);
            let _ = std_sock.set_multicast_ttl_v4(2);
        }
    }
    let sock = Arc::new(UdpSocket::from_std(std_sock)?);
    let bound_addr = sock.local_addr()?;

    let shutdown = Arc::new(AtomicBool::new(false));
    let shutdown_notify = Arc::new(Notify::new());

    // Listener task: verifies incoming signed announces and feeds RnsRouter.
    let rx_sock = Arc::clone(&sock);
    let rx_router = Arc::clone(&router);
    let rx_shut = Arc::clone(&shutdown);
    let rx_notify = Arc::clone(&shutdown_notify);
    let rx_task = tokio::spawn(async move {
        let mut buf = vec![0u8; MAX_WIRE_ANNOUNCE_BYTES];
        loop {
            if rx_shut.load(Ordering::Acquire) {
                break;
            }
            let recv = tokio::select! {
                _ = rx_notify.notified() => break,
                res = rx_sock.recv_from(&mut buf) => res,
            };
            let Ok((n, src)) = recv else {
                continue;
            };
            let Ok(announce) = RnsAnnounce::decode_wire(&buf[..n]) else {
                continue;
            };
            if announce.dest_hash == rx_router.local_dest_hash().0 {
                continue;
            }
            let _ = rx_router.ingest_announce(announce, Some(src.to_string()), None);
        }
    });

    // Announcer + multi-hop rebroadcast task.
    let tx_sock = Arc::clone(&sock);
    let tx_router = Arc::clone(&router);
    let tx_shut = Arc::clone(&shutdown);
    let tx_notify = Arc::clone(&shutdown_notify);
    let mut rebroadcast_rx = router.subscribe_rebroadcasts();
    let interval = cfg.announce_interval.max(Duration::from_secs(1));
    let tx_task = tokio::spawn(async move {
        let mut tick = tokio::time::interval(interval);
        tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        loop {
            if tx_shut.load(Ordering::Acquire) {
                break;
            }
            tokio::select! {
                _ = tx_notify.notified() => break,
                _ = tick.tick() => {
                    // Refresh our full local route locally, but emit ONLY the opaque
                    // multicast-redacted announce (DestHash + endpoint + public infra roles)
                    // onto the LAN multicast group — zero tenant/private service names!
                    if let Ok(local) = tx_router.build_local_announce() {
                        let _ = tx_router.ingest_announce(local, Some("local".into()), Some(0.0));
                    }
                    if let Ok(opaque) = tx_router.build_local_multicast_announce() {
                        if let Ok(wire) = opaque.encode_wire() {
                            let _ = tx_sock.send_to(&wire, mcast_addr).await;
                        }
                    }
                }
                fwd = rebroadcast_rx.recv() => {
                    if let Ok(ann) = fwd {
                        if ann.is_safe_for_multicast() {
                            if let Ok(wire) = ann.encode_wire() {
                                let _ = tx_sock.send_to(&wire, mcast_addr).await;
                            }
                        }
                    }
                }
            }
        }
    });

    Ok(Some(RnsLanHandle {
        bound_addr,
        mcast_addr,
        shutdown,
        shutdown_notify,
        rx_task,
        tx_task,
    }))
}

#[cfg(unix)]
fn bind_multicast_socket(addr: SocketAddr) -> io::Result<StdUdpSocket> {
    use std::os::unix::io::FromRawFd;
    let fd = unsafe { libc::socket(libc::AF_INET, libc::SOCK_DGRAM, 0) };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    let one: libc::c_int = 1;
    unsafe {
        let _ = libc::setsockopt(
            fd,
            libc::SOL_SOCKET,
            libc::SO_REUSEADDR,
            (&one as *const libc::c_int).cast(),
            std::mem::size_of::<libc::c_int>() as libc::socklen_t,
        );
        #[cfg(any(target_os = "linux", target_os = "macos", target_os = "freebsd"))]
        let _ = libc::setsockopt(
            fd,
            libc::SOL_SOCKET,
            libc::SO_REUSEPORT,
            (&one as *const libc::c_int).cast(),
            std::mem::size_of::<libc::c_int>() as libc::socklen_t,
        );
    }
    let sock = unsafe { StdUdpSocket::from_raw_fd(fd) };
    let sa = match addr {
        SocketAddr::V4(v4) => {
            let mut raw: libc::sockaddr_in = unsafe { std::mem::zeroed() };
            raw.sin_family = libc::AF_INET as libc::sa_family_t;
            raw.sin_port = v4.port().to_be();
            raw.sin_addr = libc::in_addr {
                s_addr: u32::from_ne_bytes(v4.ip().octets()),
            };
            raw
        }
        SocketAddr::V6(_) => {
            return StdUdpSocket::bind(addr);
        }
    };
    let rc = unsafe {
        libc::bind(
            fd,
            (&sa as *const libc::sockaddr_in).cast(),
            std::mem::size_of::<libc::sockaddr_in>() as libc::socklen_t,
        )
    };
    if rc != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(sock)
}

#[cfg(not(unix))]
fn bind_multicast_socket(addr: SocketAddr) -> io::Result<StdUdpSocket> {
    StdUdpSocket::bind(addr)
}

// ── Per-Org Name-Constrained PQ Root CA Federation (*.hanzo.zt, *.lux.zt, *.zoo.zt) ──

/// Federated sovereign organizations with strictly name-constrained Pure-PQ root CAs.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum FederatedOrg {
    Hanzo,
    Lux,
    Zoo,
}

impl FederatedOrg {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Hanzo => "hanzo",
            Self::Lux => "lux",
            Self::Zoo => "zoo",
        }
    }

    /// Canonical DNS suffixes this org's PQ root CA is permitted to vouch for.
    /// External/permissionless `<dest_hash>.rns.zt` is NEVER in any org's trust scope.
    pub fn allowed_domains(self) -> &'static [&'static str] {
        match self {
            Self::Hanzo => &[".hanzo.zt", "hanzo-pq-zap.internal"],
            Self::Lux => &[".lux.zt", "lux-pq-zap.internal"],
            Self::Zoo => &[".zoo.zt", "zoo-pq-zap.internal"],
        }
    }

    pub fn matches_domain(self, dns_name: &str) -> bool {
        domain_matches_scope(dns_name, self.allowed_domains())
    }

    pub fn from_file_stem(stem: &str) -> Option<Self> {
        let low = stem.trim().to_ascii_lowercase();
        if low == "hanzo" || low == "hanzo-ca" || low == "hanzo-root" {
            Some(Self::Hanzo)
        } else if low == "lux" || low == "lux-ca" || low == "lux-root" {
            Some(Self::Lux)
        } else if low == "zoo" || low == "zoo-ca" || low == "zoo-root" {
            Some(Self::Zoo)
        } else {
            None
        }
    }
}

/// Inline per-org federated Pure-PQ root CA PEM bundle entry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FederatedCaPem {
    pub org: FederatedOrg,
    pub ca_pem: String,
}

/// Returns `true` iff `dns_name` falls strictly inside `allowed_domains`.
/// Always rejects `.rns.zt` so external/permissionless RNS peers never receive org CA trust.
pub fn domain_matches_scope(dns_name: &str, allowed_domains: &[&str]) -> bool {
    let norm = dns_name.trim().trim_end_matches('.').to_ascii_lowercase();
    if norm.is_empty() || norm == "rns.zt" || norm.ends_with(".rns.zt") {
        return false;
    }
    for &pat in allowed_domains {
        let p = pat.trim().trim_end_matches('.').to_ascii_lowercase();
        if let Some(suffix) = p.strip_prefix('.') {
            // Subdomain match: `<label>.hanzo.zt` (must have a non-empty prefix before `.suffix`).
            if let Some(prefix) = norm.strip_suffix(&format!(".{suffix}")) {
                if !prefix.is_empty() && !prefix.ends_with('.') && !prefix.starts_with('.') {
                    return true;
                }
            }
        } else if norm == p || norm.ends_with(&format!(".{p}")) {
            return true;
        }
    }
    false
}

/// Loaded Per-Org Name-Constrained Pure-PQ Root CA trust store.
#[derive(Debug, Clone, Default)]
pub struct FederatedPqTrustStore {
    pub primary_cas: Vec<CertificateDer<'static>>,
    pub org_cas: BTreeMap<FederatedOrg, Vec<CertificateDer<'static>>>,
}

impl FederatedPqTrustStore {
    /// Loads per-org federated Pure-PQ root CAs from `HANZO_PQ_FEDERATED_CA_DIR` (if set),
    /// inline `federated_ca_bundle` entries, and optional primary `ca_pem`/`ca_path`.
    pub fn from_tls_config(cfg: &QuasarZapTlsConfig) -> Result<Self, RnsError> {
        let mut store = Self::default();

        if let Some(ref pem) = cfg.ca_pem {
            if !pem.trim().is_empty() {
                store
                    .primary_cas
                    .extend(parse_pq_ca_pem(pem.as_bytes(), "primary CA")?);
            }
        } else if let Some(ref path) = cfg.ca_path {
            let bytes = std::fs::read(path)
                .map_err(|e| RnsError::Federation(format!("read {}: {e}", path.display())))?;
            store
                .primary_cas
                .extend(parse_pq_ca_pem(&bytes, &path.display().to_string())?);
        }

        if let Some(ref dir) = cfg.federated_ca_dir {
            store.load_dir(dir)?;
        }

        for entry in &cfg.federated_ca_bundle {
            let certs = parse_pq_ca_pem(entry.ca_pem.as_bytes(), entry.org.as_str())?;
            store.org_cas.entry(entry.org).or_default().extend(certs);
        }

        if store.org_cas.is_empty() && store.primary_cas.is_empty() {
            return Err(RnsError::Federation(
                "no federated or primary Pure-PQ CA certificates loaded".into(),
            ));
        }
        Ok(store)
    }

    /// Loads per-org CA PEM files (`hanzo.{pem,crt}`, `lux.{pem,crt}`, `zoo.{pem,crt}`,
    /// or `*-ca.{pem,crt}`) from `dir`.
    pub fn load_dir(&mut self, dir: &Path) -> Result<(), RnsError> {
        let rd = std::fs::read_dir(dir).map_err(|e| {
            RnsError::Federation(format!(
                "read HANZO_PQ_FEDERATED_CA_DIR {}: {e}",
                dir.display()
            ))
        })?;
        for item in rd {
            let entry = item.map_err(|e| RnsError::Federation(format!("readdir: {e}")))?;
            let path = entry.path();
            if !path.is_file() {
                continue;
            }
            let ext = path
                .extension()
                .and_then(|s| s.to_str())
                .map(str::to_ascii_lowercase)
                .unwrap_or_default();
            if !matches!(ext.as_str(), "pem" | "crt" | "cer") {
                continue;
            }
            let stem = path
                .file_stem()
                .and_then(|s| s.to_str())
                .unwrap_or_default();
            let Some(org) = FederatedOrg::from_file_stem(stem) else {
                continue;
            };
            let bytes = std::fs::read(&path)
                .map_err(|e| RnsError::Federation(format!("read {}: {e}", path.display())))?;
            let certs = parse_pq_ca_pem(&bytes, &path.display().to_string())?;
            self.org_cas.entry(org).or_default().extend(certs);
        }
        Ok(())
    }

    /// Builds a domain-scoped Pure-PQ TLS 1.3 `ServerCertVerifier` enforcing per-org trust.
    pub fn build_server_verifier(&self) -> Result<Arc<dyn ServerCertVerifier>, RnsError> {
        let provider = build_pure_pq_federated_crypto_provider();
        let primary: Option<Arc<dyn ServerCertVerifier>> = if !self.primary_cas.is_empty() {
            let mut roots = RootCertStore::empty();
            for c in &self.primary_cas {
                roots
                    .add(c.clone())
                    .map_err(|e| RnsError::Federation(format!("add primary CA: {e}")))?;
            }
            let v: Arc<dyn ServerCertVerifier> =
                WebPkiServerVerifier::builder_with_provider(Arc::new(roots), Arc::clone(&provider))
                    .build()
                    .map_err(|e| RnsError::Federation(format!("primary server verifier: {e}")))?;
            Some(v)
        } else {
            None
        };

        let mut per_org: BTreeMap<FederatedOrg, Arc<dyn ServerCertVerifier>> = BTreeMap::new();
        for (&org, certs) in &self.org_cas {
            let mut roots = RootCertStore::empty();
            for c in certs {
                roots
                    .add(c.clone())
                    .map_err(|e| RnsError::Federation(format!("add {} CA: {e}", org.as_str())))?;
            }
            let v: Arc<dyn ServerCertVerifier> =
                WebPkiServerVerifier::builder_with_provider(Arc::new(roots), Arc::clone(&provider))
                    .build()
                    .map_err(|e| {
                        RnsError::Federation(format!("{} server verifier: {e}", org.as_str()))
                    })?;
            per_org.insert(org, v);
        }

        Ok(Arc::new(FederatedPqServerCertVerifier {
            primary,
            per_org,
            supported_algs: pure_pq_federated_mldsa_sig_algs(),
        }))
    }

    /// Builds a domain-scoped Pure-PQ mTLS 1.3 `ClientCertVerifier` enforcing per-org trust.
    pub fn build_client_verifier(&self) -> Result<Arc<dyn ClientCertVerifier>, RnsError> {
        let provider = build_pure_pq_federated_crypto_provider();
        let mut root_hints = Vec::new();

        let primary = if !self.primary_cas.is_empty() {
            let mut roots = RootCertStore::empty();
            for c in &self.primary_cas {
                roots
                    .add(c.clone())
                    .map_err(|e| RnsError::Federation(format!("add primary CA: {e}")))?;
            }
            let v =
                WebPkiClientVerifier::builder_with_provider(Arc::new(roots), Arc::clone(&provider))
                    .build()
                    .map_err(|e| RnsError::Federation(format!("primary client verifier: {e}")))?;
            root_hints.extend_from_slice(v.root_hint_subjects());
            Some(v)
        } else {
            None
        };

        let mut per_org = BTreeMap::new();
        for (&org, certs) in &self.org_cas {
            let mut roots = RootCertStore::empty();
            for c in certs {
                roots
                    .add(c.clone())
                    .map_err(|e| RnsError::Federation(format!("add {} CA: {e}", org.as_str())))?;
            }
            let v =
                WebPkiClientVerifier::builder_with_provider(Arc::new(roots), Arc::clone(&provider))
                    .build()
                    .map_err(|e| {
                        RnsError::Federation(format!("{} client verifier: {e}", org.as_str()))
                    })?;
            root_hints.extend_from_slice(v.root_hint_subjects());
            per_org.insert(org, v);
        }

        Ok(Arc::new(FederatedPqClientCertVerifier {
            primary,
            per_org,
            root_hints,
            supported_algs: pure_pq_federated_mldsa_sig_algs(),
        }))
    }
}

fn parse_pq_ca_pem(
    pem_bytes: &[u8],
    label: &str,
) -> Result<Vec<CertificateDer<'static>>, RnsError> {
    let mut out = Vec::new();
    for item in CertificateDer::pem_slice_iter(pem_bytes) {
        let cert = item.map_err(|e| RnsError::Federation(format!("parse {label} cert: {e}")))?;
        verify_cert_spki_is_pure_pq_mldsa(cert.as_ref())
            .map_err(|e| RnsError::Federation(format!("{label}: {e}")))?;
        out.push(cert);
    }
    if out.is_empty() {
        return Err(RnsError::Federation(format!(
            "no certificates found in {label}"
        )));
    }
    Ok(out)
}

#[derive(Debug)]
struct FederatedPqServerCertVerifier {
    primary: Option<Arc<dyn ServerCertVerifier>>,
    per_org: BTreeMap<FederatedOrg, Arc<dyn ServerCertVerifier>>,
    supported_algs: WebPkiSupportedAlgorithms,
}

impl ServerCertVerifier for FederatedPqServerCertVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        server_name: &ServerName<'_>,
        ocsp_response: &[u8],
        now: UnixTime,
    ) -> Result<ServerCertVerified, RustlsError> {
        let sans = extract_x509_dns_sans(end_entity.as_ref())
            .map_err(|_| RustlsError::InvalidCertificate(CertificateError::BadEncoding))?;
        // External/permissionless `.rns.zt` certs are NEVER granted org CA trust.
        if sans.iter().any(|s| {
            let low = s.trim().trim_end_matches('.').to_ascii_lowercase();
            low == "rns.zt" || low.ends_with(".rns.zt")
        }) {
            return Err(RustlsError::InvalidCertificate(
                CertificateError::NotValidForName,
            ));
        }

        if let ServerName::DnsName(dns) = server_name {
            let target = dns.as_ref();
            let low = target.trim().trim_end_matches('.').to_ascii_lowercase();
            if low == "rns.zt" || low.ends_with(".rns.zt") {
                return Err(RustlsError::InvalidCertificate(
                    CertificateError::NotValidForName,
                ));
            }
            for (&org, verifier) in &self.per_org {
                if org.matches_domain(target) {
                    // Belt-and-suspenders: every DNS SAN on the leaf cert MUST stay within `org`.
                    if sans.is_empty() || !sans.iter().all(|s| org.matches_domain(s)) {
                        return Err(RustlsError::InvalidCertificate(
                            CertificateError::NotValidForName,
                        ));
                    }
                    return verifier.verify_server_cert(
                        end_entity,
                        intermediates,
                        server_name,
                        ocsp_response,
                        now,
                    );
                }
            }
        }

        if let Some(ref primary) = self.primary {
            return primary.verify_server_cert(
                end_entity,
                intermediates,
                server_name,
                ocsp_response,
                now,
            );
        }

        Err(RustlsError::InvalidCertificate(
            CertificateError::UnknownIssuer,
        ))
    }

    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, RustlsError> {
        Err(RustlsError::PeerIncompatible(
            PeerIncompatible::Tls12NotOffered,
        ))
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, RustlsError> {
        rustls::crypto::verify_tls13_signature(message, cert, dss, &self.supported_algs)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.supported_algs.supported_schemes()
    }
}

#[derive(Debug)]
struct FederatedPqClientCertVerifier {
    primary: Option<Arc<dyn ClientCertVerifier>>,
    per_org: BTreeMap<FederatedOrg, Arc<dyn ClientCertVerifier>>,
    root_hints: Vec<DistinguishedName>,
    supported_algs: WebPkiSupportedAlgorithms,
}

impl ClientCertVerifier for FederatedPqClientCertVerifier {
    fn root_hint_subjects(&self) -> &[DistinguishedName] {
        &self.root_hints
    }

    fn verify_client_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        now: UnixTime,
    ) -> Result<ClientCertVerified, RustlsError> {
        let sans = extract_x509_dns_sans(end_entity.as_ref())
            .map_err(|_| RustlsError::InvalidCertificate(CertificateError::BadEncoding))?;
        // External/permissionless `.rns.zt` peers NEVER receive internal cluster CA trust.
        if sans.iter().any(|s| {
            let low = s.trim().trim_end_matches('.').to_ascii_lowercase();
            low == "rns.zt" || low.ends_with(".rns.zt")
        }) {
            return Err(RustlsError::InvalidCertificate(
                CertificateError::NotValidForName,
            ));
        }

        let mut last_err = RustlsError::InvalidCertificate(CertificateError::UnknownIssuer);
        for (&org, verifier) in &self.per_org {
            match verifier.verify_client_cert(end_entity, intermediates, now) {
                Ok(verified) => {
                    // Enforce strict domain-scoped trust: EVERY DNS SAN must belong to `org`.
                    if !sans.is_empty() && sans.iter().all(|s| org.matches_domain(s)) {
                        return Ok(verified);
                    }
                    return Err(RustlsError::InvalidCertificate(
                        CertificateError::NotValidForName,
                    ));
                }
                Err(e) => {
                    last_err = e;
                }
            }
        }

        if let Some(ref primary) = self.primary {
            return primary.verify_client_cert(end_entity, intermediates, now);
        }

        Err(last_err)
    }

    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, RustlsError> {
        Err(RustlsError::PeerIncompatible(
            PeerIncompatible::Tls12NotOffered,
        ))
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, RustlsError> {
        rustls::crypto::verify_tls13_signature(message, cert, dss, &self.supported_algs)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.supported_algs.supported_schemes()
    }
}

// ── Loopback IAM-Authenticated `.zt` Browser Bridge (`127.0.0.1:9188`) ────────

const BLIND_NXDOMAIN_HTTP_RESP: &[u8] =
    b"HTTP/1.1 502 Bad Gateway\r\nContent-Type: text/plain\r\nContent-Length: 8\r\nConnection: close\r\n\r\nNXDOMAIN";
const FORBIDDEN_NON_ZT_HTTP_RESP: &[u8] =
    b"HTTP/1.1 403 Forbidden\r\nContent-Type: text/plain\r\nContent-Length: 23\r\nConnection: close\r\n\r\nonly .zt hosts allowed\n";
const MAX_PROXY_HEADER_BYTES: usize = 16 * 1024;
const MAX_PROXY_CACHE_ENTRIES: usize = 1024;
const MAX_PROXY_CACHE_TTL_MS: u64 = 30_000;

/// Configuration for the loopback-only IAM-authenticated `.zt` browser bridge (`127.0.0.1:9188`).
#[derive(Debug, Clone)]
pub struct ZtBrowserProxyConfig {
    pub enabled: bool,
    pub bind_addr: SocketAddr,
    pub tls: QuasarZapTlsConfig,
    /// Optional local signed-in desktop/CLI principal used when requests carry no explicit IAM headers.
    pub default_caller: Option<IamPrincipal>,
}

impl ZtBrowserProxyConfig {
    /// Parses `HANZO_ZT_BROWSER_PROXY` (`0|false|off|none` disables; explicit `SocketAddr`
    /// MUST be loopback `127.0.0.1` or `::1`, NEVER `0.0.0.0`).
    pub fn from_env(
        tls: QuasarZapTlsConfig,
        default_caller: Option<IamPrincipal>,
    ) -> Result<Self, String> {
        let mut enabled = true;
        let mut bind_addr: SocketAddr = DEFAULT_ZT_BROWSER_PROXY_ADDR
            .parse()
            .expect("valid default loopback proxy addr");
        if let Ok(raw) = std::env::var("HANZO_ZT_BROWSER_PROXY") {
            let trimmed = raw.trim();
            if matches!(
                trimmed.to_ascii_lowercase().as_str(),
                "0" | "false" | "off" | "no" | "none"
            ) {
                enabled = false;
            } else if !trimmed.is_empty() {
                bind_addr = trimmed
                    .parse::<SocketAddr>()
                    .map_err(|e| format!("invalid HANZO_ZT_BROWSER_PROXY {trimmed:?}: {e}"))?;
            }
        }
        Self::validate_loopback(bind_addr)?;
        Ok(Self {
            enabled,
            bind_addr,
            tls,
            default_caller,
        })
    }

    /// Hard security invariant: the `.zt` browser bridge may ONLY bind loopback (`127.0.0.1` / `::1`).
    pub fn validate_loopback(addr: SocketAddr) -> Result<(), String> {
        if !addr.ip().is_loopback() {
            return Err(format!(
                "zt-browser-proxy: refusing non-loopback bind {addr} (must be 127.0.0.1 or ::1)"
            ));
        }
        Ok(())
    }
}

/// Validates that `host` is a strict `.zt` hostname (never an IP, never external DNS).
pub fn is_valid_zt_host(host: &str) -> bool {
    let norm = host.trim().trim_end_matches('.').to_ascii_lowercase();
    if norm.len() <= 3 || !norm.ends_with(".zt") || norm.starts_with('.') {
        return false;
    }
    let prefix = &norm[..norm.len() - 3];
    if prefix.is_empty() || prefix.starts_with('.') || prefix.ends_with('.') {
        return false;
    }
    prefix
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'.' || b == b'_')
}

#[derive(Debug, Clone)]
struct CachedZtTarget {
    record: Option<ZtRecord>,
    expires_at_ms: u64,
}

type ProxyCacheKey = (String, String, String);

struct ZtBrowserProxyState {
    router: Arc<RnsRouter>,
    tls_connector: Option<tokio_rustls::TlsConnector>,
    default_caller: Option<IamPrincipal>,
    /// Strictly partitioned by `(caller_org, caller_sub, host)` — zero cross-tenant sharing.
    cache: RwLock<HashMap<ProxyCacheKey, CachedZtTarget>>,
}

impl ZtBrowserProxyState {
    fn resolve_cached(&self, host: &str, caller: Option<&IamPrincipal>) -> Option<ZtRecord> {
        let now = now_ms();
        let key = (
            caller
                .map(|c| c.org.to_ascii_lowercase())
                .unwrap_or_default(),
            caller
                .map(|c| c.subject.to_ascii_lowercase())
                .unwrap_or_default(),
            host.trim().trim_end_matches('.').to_ascii_lowercase(),
        );

        if let Ok(guard) = self.cache.read() {
            if let Some(hit) = guard.get(&key) {
                if now <= hit.expires_at_ms {
                    return hit.record.clone();
                }
            }
        }

        let resolved = self
            .router
            .resolve_zt_for_caller_at(host, caller, now)
            .into_iter()
            .next();
        let ttl_ms = resolved
            .as_ref()
            .map(|r| {
                u64::from(r.ttl_secs)
                    .saturating_mul(1000)
                    .min(MAX_PROXY_CACHE_TTL_MS)
            })
            .unwrap_or(5_000);

        if let Ok(mut guard) = self.cache.write() {
            if guard.len() >= MAX_PROXY_CACHE_ENTRIES {
                guard.clear();
            }
            guard.insert(
                key,
                CachedZtTarget {
                    record: resolved.clone(),
                    expires_at_ms: now.saturating_add(ttl_ms),
                },
            );
        }
        resolved
    }
}

pub struct ZtBrowserProxyHandle {
    pub listen_addr: SocketAddr,
    shutdown: Arc<AtomicBool>,
    shutdown_notify: Arc<Notify>,
    accept_task: JoinHandle<()>,
}

impl ZtBrowserProxyHandle {
    pub fn shutdown(&self) {
        self.shutdown.store(true, Ordering::Release);
        self.shutdown_notify.notify_waiters();
    }

    pub async fn stop(self) {
        self.shutdown();
        self.accept_task.abort();
        let _ = self.accept_task.await;
    }
}

/// Starts the loopback-only IAM-authenticated `.zt` browser bridge (`127.0.0.1:9188`).
///
/// - Refuses non-loopback bind addresses fail-closed.
/// - Refuses any non-`.zt` host with `403 Forbidden` (never an open proxy).
/// - Resolves `<host>.zt` / `<dest_hash>.rns.zt` via `RnsRouter::resolve_zt_for_caller`,
///   returning blind `502 Bad Gateway` (`NXDOMAIN`) on unauthorized or nonexistent targets.
/// - Dials upstream strictly over Pure-PQ mTLS 1.3 (`ML-KEM-1024` + `ML-DSA-65` + federated org CAs).
pub async fn start_zt_browser_proxy(
    router: Arc<RnsRouter>,
    cfg: ZtBrowserProxyConfig,
) -> Result<Option<ZtBrowserProxyHandle>, String> {
    if !cfg.enabled {
        return Ok(None);
    }
    ZtBrowserProxyConfig::validate_loopback(cfg.bind_addr)?;

    let tls_connector = if cfg.tls.is_enabled() || cfg.tls.has_federated_cas() {
        Some(build_pure_pq_client_connector(&cfg.tls)?)
    } else {
        None
    };

    let listener = TcpListener::bind(cfg.bind_addr)
        .await
        .map_err(|e| format!("zt-browser-proxy: bind {}: {e}", cfg.bind_addr))?;
    let listen_addr = listener
        .local_addr()
        .map_err(|e| format!("zt-browser-proxy: local_addr: {e}"))?;

    let state = Arc::new(ZtBrowserProxyState {
        router,
        tls_connector,
        default_caller: cfg.default_caller,
        cache: RwLock::new(HashMap::new()),
    });
    let shutdown = Arc::new(AtomicBool::new(false));
    let shutdown_notify = Arc::new(Notify::new());

    let shut_loop = Arc::clone(&shutdown);
    let notify_loop = Arc::clone(&shutdown_notify);
    let accept_task = tokio::spawn(async move {
        loop {
            if shut_loop.load(Ordering::Acquire) {
                break;
            }
            let accepted = tokio::select! {
                _ = notify_loop.notified() => break,
                res = listener.accept() => res,
            };
            let Ok((stream, peer)) = accepted else {
                continue;
            };
            // Belt-and-suspenders: reject non-loopback peers even on loopback sockets.
            if !peer.ip().is_loopback() {
                drop(stream);
                continue;
            }
            let st = Arc::clone(&state);
            tokio::spawn(async move {
                let _ = handle_zt_browser_proxy_conn(stream, st).await;
            });
        }
    });

    Ok(Some(ZtBrowserProxyHandle {
        listen_addr,
        shutdown,
        shutdown_notify,
        accept_task,
    }))
}

async fn handle_zt_browser_proxy_conn(
    mut client: TcpStream,
    state: Arc<ZtBrowserProxyState>,
) -> io::Result<()> {
    let mut buf = Vec::with_capacity(2048);
    let mut chunk = [0u8; 2048];
    let header_end = loop {
        if buf.len() >= MAX_PROXY_HEADER_BYTES {
            let _ = client.write_all(FORBIDDEN_NON_ZT_HTTP_RESP).await;
            return Ok(());
        }
        let n = tokio::time::timeout(Duration::from_secs(10), client.read(&mut chunk))
            .await
            .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "proxy header read timeout"))??;
        if n == 0 {
            return Ok(());
        }
        buf.extend_from_slice(&chunk[..n]);
        if let Some(pos) = find_http_header_end(&buf) {
            break pos;
        }
    };

    let head_str = match std::str::from_utf8(&buf[..header_end]) {
        Ok(s) => s,
        Err(_) => {
            let _ = client.write_all(FORBIDDEN_NON_ZT_HTTP_RESP).await;
            return Ok(());
        }
    };
    let mut lines = head_str.split("\r\n");
    let Some(req_line) = lines.next() else {
        return Ok(());
    };
    let mut parts = req_line.split_whitespace();
    let Some(method) = parts.next() else {
        return Ok(());
    };
    let Some(target) = parts.next() else {
        return Ok(());
    };
    let version = parts.next().unwrap_or("HTTP/1.1");

    let mut host_hdr: Option<String> = None;
    let mut hdr_owner: Option<String> = None;
    let mut hdr_org: Option<String> = None;
    let mut hdr_subject: Option<String> = None;
    let mut forward_headers = Vec::new();
    for line in lines {
        if line.is_empty() {
            continue;
        }
        if let Some((k, v)) = line.split_once(':') {
            let key_low = k.trim().to_ascii_lowercase();
            let val = v.trim();
            match key_low.as_str() {
                "host" => host_hdr = Some(val.to_string()),
                "x-hanzo-owner" => hdr_owner = Some(val.to_string()),
                "x-hanzo-org" => hdr_org = Some(val.to_string()),
                "x-hanzo-subject" => hdr_subject = Some(val.to_string()),
                "proxy-connection" | "proxy-authorization" => continue,
                _ => {}
            }
            forward_headers.push(line);
        }
    }

    let is_connect = method.eq_ignore_ascii_case("CONNECT");
    let (host, requested_port, origin_path) = if is_connect {
        match split_host_port(target, 443) {
            Some((h, p)) => (h, Some(p), String::new()),
            None => {
                let _ = client.write_all(FORBIDDEN_NON_ZT_HTTP_RESP).await;
                return Ok(());
            }
        }
    } else if let Some(rest) = target
        .strip_prefix("http://")
        .or_else(|| target.strip_prefix("https://"))
    {
        let (authority, path_part) = match rest.find('/') {
            Some(idx) => (&rest[..idx], &rest[idx..]),
            None => (rest, "/"),
        };
        let default_port = if target.starts_with("https://") {
            443
        } else {
            80
        };
        match split_host_port(authority, default_port) {
            Some((h, p)) => (h, Some(p), path_part.to_string()),
            None => {
                let _ = client.write_all(FORBIDDEN_NON_ZT_HTTP_RESP).await;
                return Ok(());
            }
        }
    } else if let Some(ref h) = host_hdr {
        match split_host_port(h, 443) {
            Some((host_only, p)) => (host_only, Some(p), target.to_string()),
            None => {
                let _ = client.write_all(FORBIDDEN_NON_ZT_HTTP_RESP).await;
                return Ok(());
            }
        }
    } else {
        let _ = client.write_all(FORBIDDEN_NON_ZT_HTTP_RESP).await;
        return Ok(());
    };

    // Fail-closed: reject ANY non-`.zt` host immediately with 403 Forbidden.
    if !is_valid_zt_host(&host) {
        let _ = client.write_all(FORBIDDEN_NON_ZT_HTTP_RESP).await;
        let _ = client.shutdown().await;
        return Ok(());
    }

    let caller: Option<IamPrincipal> = match hdr_org {
        Some(org) => {
            let owner = hdr_owner.unwrap_or_else(|| org.clone());
            let subject = hdr_subject.unwrap_or_else(|| format!("{org}/browser"));
            Some(IamPrincipal::new(owner, org, subject))
        }
        None => state.default_caller.clone(),
    };

    // Resolve via IAM-authorized per-caller cache; unauthorized == nonexistent (blind 502 NXDOMAIN).
    let Some(record) = state.resolve_cached(&host, caller.as_ref()) else {
        let _ = client.write_all(BLIND_NXDOMAIN_HTTP_RESP).await;
        let _ = client.shutdown().await;
        return Ok(());
    };
    let Some(ref connector) = state.tls_connector else {
        let _ = client.write_all(BLIND_NXDOMAIN_HTTP_RESP).await;
        let _ = client.shutdown().await;
        return Ok(());
    };
    let Some(upstream_addr) = pick_upstream_addr(&record, requested_port) else {
        let _ = client.write_all(BLIND_NXDOMAIN_HTTP_RESP).await;
        let _ = client.shutdown().await;
        return Ok(());
    };

    let sni = match ServerName::try_from(host.clone()) {
        Ok(s) => s,
        Err(_) => {
            let _ = client.write_all(BLIND_NXDOMAIN_HTTP_RESP).await;
            let _ = client.shutdown().await;
            return Ok(());
        }
    };

    let tcp = match tokio::time::timeout(Duration::from_secs(10), TcpStream::connect(upstream_addr))
        .await
    {
        Ok(Ok(s)) => s,
        _ => {
            let _ = client.write_all(BLIND_NXDOMAIN_HTTP_RESP).await;
            let _ = client.shutdown().await;
            return Ok(());
        }
    };
    let _ = tcp.set_nodelay(true);

    let mut upstream_tls =
        match tokio::time::timeout(Duration::from_secs(10), connector.connect(sni, tcp)).await {
            Ok(Ok(s)) => s,
            _ => {
                let _ = client.write_all(BLIND_NXDOMAIN_HTTP_RESP).await;
                let _ = client.shutdown().await;
                return Ok(());
            }
        };
    if verify_negotiated_client_tls(upstream_tls.get_ref().1).is_err() {
        let _ = client.write_all(BLIND_NXDOMAIN_HTTP_RESP).await;
        let _ = client.shutdown().await;
        return Ok(());
    }

    if is_connect {
        client
            .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
            .await?;
        let trailing = &buf[header_end + 4..];
        if !trailing.is_empty() {
            upstream_tls.write_all(trailing).await?;
        }
    } else {
        let mut req_out = format!("{method} {origin_path} {version}\r\n");
        for h in forward_headers {
            req_out.push_str(h);
            req_out.push_str("\r\n");
        }
        req_out.push_str("\r\n");
        upstream_tls.write_all(req_out.as_bytes()).await?;
        let trailing = &buf[header_end + 4..];
        if !trailing.is_empty() {
            upstream_tls.write_all(trailing).await?;
        }
        upstream_tls.flush().await?;
    }

    let _ = tokio::io::copy_bidirectional(&mut client, &mut upstream_tls).await;
    Ok(())
}

fn find_http_header_end(buf: &[u8]) -> Option<usize> {
    buf.windows(4).position(|w| w == b"\r\n\r\n")
}

fn split_host_port(authority: &str, default_port: u16) -> Option<(String, u16)> {
    let trimmed = authority.trim();
    if trimmed.is_empty() || trimmed.starts_with('[') {
        return None;
    }
    match trimmed.rsplit_once(':') {
        Some((h, p_str)) => {
            let port = p_str.parse::<u16>().ok()?;
            Some((h.trim().to_ascii_lowercase(), port))
        }
        None => Some((trimmed.to_ascii_lowercase(), default_port)),
    }
}

fn pick_upstream_addr(record: &ZtRecord, requested_port: Option<u16>) -> Option<SocketAddr> {
    for ep in &record.endpoints {
        if let Some((ip, ep_port)) = parse_endpoint_ip_port(ep) {
            let port = requested_port.unwrap_or(ep_port);
            return Some(SocketAddr::new(ip, port));
        }
    }
    let ip: IpAddr = record.ips.first()?.parse().ok()?;
    let port = requested_port
        .or_else(|| record.ports.first().copied())
        .unwrap_or(DEFAULT_ZAP_PORT);
    Some(SocketAddr::new(ip, port))
}

// ── Minimal Pure-Rust ASN.1 DER Helpers (Zero External Crates) ─────────────────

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

/// Extracts a 32-byte ML-DSA-65 seed from RFC 9881 PKCS#8 `PrivateKeyInfo` DER
/// (supports both `[0] IMPLICIT OCTET STRING` seed choice and `SEQUENCE { seed, expanded }`).
fn extract_mldsa65_seed_from_pkcs8_der(der: &[u8]) -> Option<[u8; 32]> {
    let (tag, body, _) = read_der_tlv(der)?;
    if tag != 0x30 {
        return None;
    }
    let (v_tag, _, rest) = read_der_tlv(body)?;
    if v_tag != 0x02 {
        return None;
    }
    let (alg_tag, alg_body, rest) = read_der_tlv(rest)?;
    if alg_tag != 0x30 {
        return None;
    }
    let (oid_tag, oid_bytes, _) = read_der_tlv(alg_body)?;
    if oid_tag != 0x06 || oid_bytes != OID_ML_DSA_65 {
        return None;
    }
    let (pk_tag, pk_bytes, _) = read_der_tlv(rest)?;
    if pk_tag != 0x04 {
        return None;
    }
    let (inner_tag, inner_val, _) = read_der_tlv(pk_bytes)?;
    match inner_tag {
        0x80 if inner_val.len() == 32 => inner_val.try_into().ok(),
        0x30 => {
            let (s_tag, s_val, _) = read_der_tlv(inner_val)?;
            if s_tag == 0x04 && s_val.len() == 32 {
                s_val.try_into().ok()
            } else {
                None
            }
        }
        _ => None,
    }
}

/// Verifies that an X.509 certificate's `subjectPublicKeyInfo` uses FIPS 204 `ML-DSA-65`
/// or `ML-DSA-87` (rejecting classical RSA/ECDSA/Ed25519 root or leaf CAs fail-closed).
pub fn verify_cert_spki_is_pure_pq_mldsa(cert_der: &[u8]) -> Result<(), String> {
    let (c_tag, c_body, _) =
        read_der_tlv(cert_der).ok_or_else(|| "invalid X.509 outer SEQUENCE".to_string())?;
    if c_tag != 0x30 {
        return Err("X.509 outer tag is not SEQUENCE".into());
    }
    let (tbs_tag, mut tbs, _) =
        read_der_tlv(c_body).ok_or_else(|| "invalid TBSCertificate".to_string())?;
    if tbs_tag != 0x30 {
        return Err("TBSCertificate is not SEQUENCE".into());
    }
    // Skip optional [0] version
    if tbs.first() == Some(&0xA0) {
        let (_, _, rest) = read_der_tlv(tbs).ok_or_else(|| "invalid version".to_string())?;
        tbs = rest;
    }
    // Skip serialNumber, signature, issuer, validity, subject (5 fields).
    for _ in 0..5 {
        let (_, _, rest) =
            read_der_tlv(tbs).ok_or_else(|| "truncated TBSCertificate".to_string())?;
        tbs = rest;
    }
    let (spki_tag, spki_body, _) =
        read_der_tlv(tbs).ok_or_else(|| "missing SubjectPublicKeyInfo".to_string())?;
    if spki_tag != 0x30 {
        return Err("SubjectPublicKeyInfo is not SEQUENCE".into());
    }
    let (alg_tag, alg_body, _) =
        read_der_tlv(spki_body).ok_or_else(|| "missing SPKI AlgorithmIdentifier".to_string())?;
    if alg_tag != 0x30 {
        return Err("SPKI AlgorithmIdentifier is not SEQUENCE".into());
    }
    let (oid_tag, oid_bytes, _) =
        read_der_tlv(alg_body).ok_or_else(|| "missing SPKI algorithm OID".to_string())?;
    if oid_tag != 0x06 {
        return Err("SPKI algorithm OID has wrong tag".into());
    }
    if oid_bytes == OID_ML_DSA_65 || oid_bytes == OID_ML_DSA_87 {
        Ok(())
    } else {
        Err("certificate public key must be FIPS 204 ML-DSA-65 or ML-DSA-87 (classical keys forbidden)".into())
    }
}

/// Extracts all `dNSName` (`[2] IMPLICIT IA5String`, tag `0x82`) entries from the X.509v3
/// `subjectAltName` extension (`2.5.29.17`) of a DER-encoded certificate.
pub fn extract_x509_dns_sans(cert_der: &[u8]) -> Result<Vec<String>, String> {
    let (c_tag, c_body, _) =
        read_der_tlv(cert_der).ok_or_else(|| "invalid X.509 outer SEQUENCE".to_string())?;
    if c_tag != 0x30 {
        return Err("X.509 outer tag is not SEQUENCE".into());
    }
    let (tbs_tag, mut tbs, _) =
        read_der_tlv(c_body).ok_or_else(|| "invalid TBSCertificate".to_string())?;
    if tbs_tag != 0x30 {
        return Err("TBSCertificate is not SEQUENCE".into());
    }

    let mut sans = Vec::new();
    while !tbs.is_empty() {
        let (tag, val, rest) =
            read_der_tlv(tbs).ok_or_else(|| "malformed TBSCertificate element".to_string())?;
        tbs = rest;
        if tag != 0xA3 {
            continue;
        }
        let (exts_tag, mut exts, _) =
            read_der_tlv(val).ok_or_else(|| "malformed Extensions SEQUENCE".to_string())?;
        if exts_tag != 0x30 {
            return Err("Extensions wrapper is not SEQUENCE".into());
        }
        while !exts.is_empty() {
            let (ext_tag, ext_body, ext_rest) =
                read_der_tlv(exts).ok_or_else(|| "malformed Extension".to_string())?;
            exts = ext_rest;
            if ext_tag != 0x30 {
                continue;
            }
            let (oid_tag, oid_bytes, mut ext_cur) =
                read_der_tlv(ext_body).ok_or_else(|| "malformed Extension OID".to_string())?;
            if oid_tag != 0x06 || oid_bytes != OID_SUBJECT_ALT_NAME {
                continue;
            }
            // Optional critical BOOLEAN (tag 0x01)
            if ext_cur.first() == Some(&0x01) {
                let (_, _, next) =
                    read_der_tlv(ext_cur).ok_or_else(|| "malformed critical flag".to_string())?;
                ext_cur = next;
            }
            let (oct_tag, oct_val, _) =
                read_der_tlv(ext_cur).ok_or_else(|| "malformed SAN extnValue".to_string())?;
            if oct_tag != 0x04 {
                return Err("SAN extnValue is not OCTET STRING".into());
            }
            let (gn_tag, mut gn_cur, _) =
                read_der_tlv(oct_val).ok_or_else(|| "malformed GeneralNames".to_string())?;
            if gn_tag != 0x30 {
                return Err("GeneralNames is not SEQUENCE".into());
            }
            while !gn_cur.is_empty() {
                let (name_tag, name_val, gn_rest) =
                    read_der_tlv(gn_cur).ok_or_else(|| "malformed GeneralName".to_string())?;
                gn_cur = gn_rest;
                if name_tag == 0x82 {
                    let s = std::str::from_utf8(name_val)
                        .map_err(|_| "non-UTF8 dNSName in SAN".to_string())?;
                    sans.push(s.to_string());
                }
            }
        }
    }
    Ok(sans)
}

// ── Unit Tests ─────────────────────────────────────────────────────────────────

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ha::quasar_zap::{
        build_pure_pq_server_acceptor, decode_zap_node_id_handshake, decode_zap_raw_view,
        encode_correlated_zap_raw, encode_zap_node_id_handshake, read_le_frame,
        unwrap_zap_correlated, write_le_frame, QuasarZapServerConfig, RnsRouterSlot,
        ZAP_OP_MESH_ANNOUNCE, ZAP_OP_MESH_RESOLVE, ZAP_REQ_FLAG_REQ, ZAP_REQ_FLAG_RESP,
    };
    use ml_dsa::MlDsa87;

    fn test_identity(name: &str, seed_tag: &str) -> RnsIdentity {
        let seed: [u8; 32] = Sha256::digest(seed_tag.as_bytes()).into();
        let sk = SigningKey::<MlDsa65>::from_seed(&Seed::from(seed));
        RnsIdentity::from_signing_key(name, Arc::new(sk))
    }

    // Minimal DER builders for real ML-DSA-87 root CAs issuing ML-DSA-65 leaf certs.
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

    fn der_cn(cn: &str) -> Vec<u8> {
        der_seq(&[der_set(&[der_seq(&[
            der_tlv(0x06, &[0x55, 0x04, 0x03]),
            der_tlv(0x0C, cn.as_bytes()),
        ])])])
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

    /// Generates a real FIPS 204 `ML-DSA-87` root CA (optionally with RFC 5280 Name Constraints).
    fn mldsa87_root_ca_pem(cn: &str, ca_seed: &[u8; 32], permitted_dns: &[&str]) -> String {
        let ca_sk = SigningKey::<MlDsa87>::from_seed(&Seed::from(*ca_seed));
        let ca_pub = ca_sk.expanded_key().verifying_key().encode();
        let spki = der_seq(&[der_alg_id(OID_ML_DSA_87), der_bit_string(ca_pub.as_slice())]);
        let mut exts = vec![
            der_ext(
                &[0x55, 0x1D, 0x13],
                true,
                &der_seq(&[der_tlv(0x01, &[0xFF])]),
            ),
            der_ext(&[0x55, 0x1D, 0x0F], true, &der_tlv(0x03, &[0x01, 0x06])),
        ];
        if !permitted_dns.is_empty() {
            let subtrees: Vec<Vec<u8>> = permitted_dns
                .iter()
                .map(|d| der_seq(&[der_tlv(0x82, d.as_bytes())]))
                .collect();
            let permitted = der_tlv(0xA0, &subtrees.concat());
            exts.push(der_ext(&[0x55, 0x1D, 0x1E], true, &der_seq(&[permitted])));
        }
        let tbs = der_seq(&[
            der_tlv(0xA0, &der_int(2)),
            der_int(1),
            der_alg_id(OID_ML_DSA_87),
            der_cn(cn),
            der_validity(),
            der_cn(cn),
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

    /// Generates an `ML-DSA-65` leaf cert signed by an `ML-DSA-87` org root CA.
    fn mldsa65_leaf_signed_by_mldsa87(
        serial: u64,
        issuer_cn: &str,
        subject_cn: &str,
        leaf_seed: &[u8; 32],
        ca_seed: &[u8; 32],
        san_dns: &[&str],
    ) -> (String, String) {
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
        if !san_dns.is_empty() {
            let names: Vec<Vec<u8>> = san_dns
                .iter()
                .map(|d| der_tlv(0x82, d.as_bytes()))
                .collect();
            exts.push(der_ext(OID_SUBJECT_ALT_NAME, false, &der_seq(&names)));
        }
        let tbs = der_seq(&[
            der_tlv(0xA0, &der_int(2)),
            der_int(serial),
            der_alg_id(OID_ML_DSA_87),
            der_cn(issuer_cn),
            der_validity(),
            der_cn(subject_cn),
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
        (
            pem_encode("CERTIFICATE", &cert_der),
            mldsa65_pkcs8_pem(leaf_seed),
        )
    }

    #[test]
    fn mldsa65_sign_verify_wire_roundtrip_and_tamper_rejection() {
        let seed: [u8; 32] = Sha256::digest(b"rns-unit-test-dgx").into();
        let pem = mldsa65_pkcs8_pem(&seed);
        let id = RnsIdentity::from_pkcs8_pem("dgx", pem.as_bytes()).expect("load PKCS#8 ML-DSA-65");
        assert_eq!(id.mldsa_pub_key().len(), MLDSA65_PUB_KEY_LEN);
        assert_eq!(id.dest_hash().to_hex().len(), 32);
        assert_eq!(id.rns_fqdn(), format!("{}.rns.zt", id.dest_hash().to_hex()));

        let now = 1_798_663_000_000u64;
        let mut ann = RnsAnnounce::new(
            "dgx",
            vec!["zap+pq://10.0.0.19:9999".into()],
            vec!["quasar".into(), "chain".into(), "dns".into(), "iam".into()],
            now,
            300,
        );
        ann.sign(id.signing_key()).expect("sign announce");
        assert_eq!(ann.dest_hash, id.dest_hash().0);
        assert_eq!(ann.signature.len(), MLDSA65_SIG_LEN);
        assert!(ann.verify_at(now).is_ok());

        // Wire encode/decode round-trip.
        let wire = ann.encode_wire().expect("encode wire");
        let decoded = RnsAnnounce::decode_wire(&wire).expect("decode wire");
        assert_eq!(decoded, ann);
        assert!(decoded.verify_at(now).is_ok());

        // Tamper endpoints -> MUST reject.
        let mut bad_ep = ann.clone();
        bad_ep.endpoints.push("zap+pq://6.6.6.6:9999".into());
        assert_eq!(bad_ep.verify_at(now), Err(RnsError::InvalidSignature));

        // Tamper services -> MUST reject.
        let mut bad_svc = ann.clone();
        bad_svc.services.push("rogue".into());
        assert_eq!(bad_svc.verify_at(now), Err(RnsError::InvalidSignature));

        // Tamper signature -> MUST reject.
        let mut bad_sig = ann.clone();
        bad_sig.signature[0] ^= 0xFF;
        assert_eq!(bad_sig.verify_at(now), Err(RnsError::InvalidSignature));

        // Tamper dest_hash -> MUST reject.
        let mut bad_dh = ann.clone();
        bad_dh.dest_hash[0] ^= 0x01;
        assert_eq!(bad_dh.verify_at(now), Err(RnsError::DestHashMismatch));

        // Future skew > 60s -> MUST reject.
        assert!(matches!(
            ann.verify_at(now - MAX_FUTURE_SKEW_MS - 1),
            Err(RnsError::FutureTimestamp { .. })
        ));

        // Expired TTL -> MUST reject.
        assert!(matches!(
            ann.verify_at(now + 300_001),
            Err(RnsError::Expired { .. })
        ));

        // Hops > MAX_HOPS -> MUST reject.
        let mut too_far = ann.clone();
        too_far.hops = MAX_HOPS + 1;
        assert_eq!(
            too_far.verify_at(now),
            Err(RnsError::MaxHopsExceeded { hops: MAX_HOPS + 1 })
        );
    }

    #[test]
    fn hop_forwarding_preserves_origin_mldsa65_signature_up_to_max_hops() {
        let id = test_identity("evo", "rns-hop-forward-evo");
        let now = 1_798_663_000_000u64;
        let mut ann = RnsAnnounce::new(
            "evo",
            vec!["zap+pq://10.0.0.20:9999".into()],
            vec!["quasar".into(), "cloud".into()],
            now,
            300,
        );
        ann.sign(id.signing_key()).unwrap();
        let origin_sig = ann.signature.clone();

        let mut cur = ann;
        for expected_hop in 1..=MAX_HOPS {
            cur = cur.forward().expect("forward within MAX_HOPS");
            assert_eq!(cur.hops, expected_hop);
            assert_eq!(cur.signature, origin_sig);
            assert!(cur.verify_at(now).is_ok());
        }
        assert!(matches!(
            cur.forward(),
            Err(RnsError::MaxHopsExceeded { .. })
        ));
    }

    #[test]
    fn router_prefers_lowest_hops_then_newest_timestamp_then_lowest_rtt_and_resolves_zt() {
        let local_id = test_identity("dgx", "rns-local-dgx");
        let peer_id = test_identity("van", "rns-peer-van");
        let router = RnsRouter::new(
            local_id.clone(),
            vec!["zap+pq://10.0.0.19:9999".into()],
            vec!["quasar".into(), "chain".into(), "dns".into()],
        );

        let t1 = 1_798_663_100_000u64;
        let mut ann_t1 = RnsAnnounce::new(
            "van",
            vec!["zap+pq://10.0.0.21:9999".into()],
            vec!["quasar".into(), "git".into(), "oci".into()],
            t1,
            300,
        );
        ann_t1.sign(peer_id.signing_key()).unwrap();

        // 2-hop arrival first.
        let hop2 = ann_t1.forward().unwrap().forward().unwrap();
        let r1 = router
            .ingest_announce_at(hop2.clone(), Some("relay-b".into()), Some(12.5), t1 + 10)
            .unwrap();
        assert!(r1.accepted && r1.is_new_or_better && r1.should_rebroadcast);
        assert_eq!(r1.rebroadcast_announce.as_ref().unwrap().hops, 3);

        // Exact duplicate at 2 hops with worse RTT -> deduped, no rebroadcast.
        let r_dup = router
            .ingest_announce_at(hop2.clone(), Some("relay-c".into()), Some(40.0), t1 + 20)
            .unwrap();
        assert!(r_dup.accepted && !r_dup.is_new_or_better && !r_dup.should_rebroadcast);

        // Same timestamp at 2 hops with lower RTT -> improves route, no rebroadcast storm.
        let r_rtt = router
            .ingest_announce_at(hop2, Some("relay-fast".into()), Some(3.2), t1 + 30)
            .unwrap();
        assert!(r_rtt.accepted && r_rtt.is_new_or_better && !r_rtt.should_rebroadcast);

        // Shorter 1-hop path for same timestamp -> replaces 2-hop route AND rebroadcasts at hop 2.
        let hop1 = ann_t1.forward().unwrap();
        let r_short = router
            .ingest_announce_at(hop1, Some("direct-lan".into()), Some(1.1), t1 + 40)
            .unwrap();
        assert!(r_short.accepted && r_short.is_new_or_better && r_short.should_rebroadcast);
        assert_eq!(r_short.rebroadcast_announce.as_ref().unwrap().hops, 2);

        // Newer timestamp at 1 hop -> replaces older 1-hop route.
        let t2 = t1 + 5_000;
        let mut ann_t2 = RnsAnnounce::new(
            "van",
            vec!["zap+pq://10.0.0.22:9999".into()],
            vec!["quasar".into(), "git".into(), "oci".into()],
            t2,
            300,
        );
        ann_t2.sign(peer_id.signing_key()).unwrap();
        let r_new = router
            .ingest_announce_at(
                ann_t2.forward().unwrap(),
                Some("direct-lan".into()),
                Some(1.0),
                t2 + 10,
            )
            .unwrap();
        assert!(r_new.accepted && r_new.is_new_or_better && r_new.should_rebroadcast);

        // Resolve `<node>.zt`, `<service>.zt`, `<service>.<node>.zt`, and `<dest_hash>.rns.zt`.
        let by_node = router.resolve_zt_at("van.zt.", t2 + 20);
        assert_eq!(by_node.len(), 1);
        assert_eq!(by_node[0].ips, vec!["10.0.0.22"]);
        assert_eq!(by_node[0].ports, vec![9999]);
        assert_eq!(by_node[0].hops, 1);
        assert_eq!(by_node[0].dest_hash, peer_id.dest_hash().to_hex());

        let by_rns = router.resolve_zt_at(&peer_id.rns_fqdn(), t2 + 20);
        assert_eq!(by_rns.len(), 1);
        assert_eq!(by_rns[0].node_name, "van");

        let by_svc = router.resolve_zt_at("git.zt", t2 + 20);
        assert_eq!(by_svc.len(), 1);
        assert_eq!(by_svc[0].node_name, "van");

        let by_svc_node = router.resolve_zt_at("oci.van.zt", t2 + 20);
        assert_eq!(by_svc_node.len(), 1);
        assert_eq!(by_svc_node[0].node_name, "van");

        // External non-.zt domain MUST NOT resolve.
        assert!(router.resolve_zt_at("example.com", t2 + 20).is_empty());

        // Expired entries MUST NOT resolve.
        assert!(router.resolve_zt_at("van.zt", t2 + 301_000).is_empty());
    }

    #[test]
    fn mdns_dnssd_packet_encode_decode_roundtrip() {
        let id = test_identity("dgx", "rns-mdns-dgx");
        let now = 1_798_663_000_000u64;
        let mut ann = RnsAnnounce::new(
            "dgx",
            vec!["zap+pq://10.0.0.19:9999".into()],
            vec!["quasar".into(), "chain".into(), "dns".into()],
            now,
            120,
        );
        ann.sign(id.signing_key()).unwrap();

        let rec = mdns_record_from_announce(&ann);
        let pkt = encode_mdns_announce(&rec, 120);
        let decoded = decode_mdns_announce(&pkt).expect("decode mDNS DNS-SD packet");
        assert_eq!(decoded, rec);
        assert_eq!(decoded.service_type, MDNS_SERVICE_TYPE);
        assert_eq!(decoded.port, 9999);
        assert_eq!(decoded.ipv4, Some(Ipv4Addr::new(10, 0, 0, 19)));
        // Opaque mDNS MUST NOT leak node/tenant names; uses `dest-<12-hex>`.
        assert!(decoded.instance_name.starts_with("dest-"));
        assert!(!decoded.instance_name.contains("dgx"));
    }

    #[test]
    fn iam_multi_tenant_privacy_blind_nxdomain_and_opaque_multicast() {
        let node_id = test_identity("dgx", "rns-iam-dgx");
        let router = RnsRouter::new(
            node_id.clone(),
            vec!["zap+pq://10.0.0.19:9999".into()],
            vec![
                "quasar".into(),
                "chain".into(),
                "acme-secret-billing".into(),
                "beta-private-db".into(),
            ],
        );

        // 1. Opaque LAN multicast & mDNS MUST strip private tenant/service names.
        let mcast = router
            .build_local_multicast_announce()
            .expect("build opaque multicast announce");
        assert!(mcast.verify().is_ok());
        assert!(mcast.is_safe_for_multicast());
        assert!(mcast.node_name.starts_with("dest-"));
        assert_eq!(mcast.services, vec!["quasar", "chain"]);
        let mdns = mdns_record_from_announce(&mcast);
        let mdns_wire = encode_mdns_announce(&mdns, 120);
        let wire_text = String::from_utf8_lossy(&mdns_wire);
        assert!(!wire_text.contains("acme-secret-billing"));
        assert!(!wire_text.contains("beta-private-db"));
        assert!(!wire_text.contains("dgx"));

        // 2. Register tenant-scoped and platform-internal .zt service records.
        let now = now_ms();
        let make_rec =
            |fqdn: &str, org: &str, vis: Visibility, ip: &str, port: u16| TenantServiceRecord {
                fqdn: fqdn.into(),
                org: org.into(),
                visibility: vis,
                dest_hash: node_id.dest_hash(),
                node_name: "dgx".into(),
                ips: vec![ip.into()],
                ports: vec![port],
                endpoints: vec![format!("zap+pq://{ip}:{port}")],
                services: vec!["app".into()],
                hops: 0,
                ttl_secs: 300,
                timestamp_ms: now,
            };

        router.register_tenant_record(make_rec(
            "app.acme.hanzo.zt",
            "acme",
            Visibility::Org { org: "acme".into() },
            "10.10.1.10",
            9999,
        ));
        router.register_tenant_record(make_rec(
            "app.beta.hanzo.zt",
            "beta",
            Visibility::Org { org: "beta".into() },
            "10.10.2.10",
            9999,
        ));
        router.register_tenant_record(make_rec(
            "sql.hanzo.zt",
            "hanzo",
            Visibility::Org {
                org: "hanzo".into(),
            },
            "10.0.0.5",
            5432,
        ));
        router.register_tenant_record(make_rec(
            "shared.beta.hanzo.zt",
            "beta",
            Visibility::Shared {
                org: "beta".into(),
                principals: vec!["acme".into()],
            },
            "10.10.2.20",
            9999,
        ));
        router.register_tenant_record(make_rec(
            "vault.acme.hanzo.zt",
            "acme",
            Visibility::Private {
                org: "acme".into(),
                owner: "acme/bob".into(),
            },
            "10.10.1.99",
            9999,
        ));

        let cust_a = IamPrincipal::new("acme", "acme", "acme/alice");
        let cust_a_bob = IamPrincipal::new("acme", "acme", "acme/bob");
        let cust_c = IamPrincipal::new("gamma", "gamma", "gamma/carol");
        let superadmin = IamPrincipal::new("admin", "admin", "admin/root");

        // Customer A (`org="acme"`) resolves its own `app.acme.hanzo.zt`.
        let acme_res = router.resolve_zt_for_caller_at("app.acme.hanzo.zt", Some(&cust_a), now);
        assert_eq!(acme_res.len(), 1);
        assert_eq!(acme_res[0].ips, vec!["10.10.1.10"]);
        assert_eq!(acme_res[0].org, "acme");

        // Blind NXDOMAIN: Customer A gets IDENTICAL empty result for Customer B (`app.beta.hanzo.zt`),
        // platform-internal `sql.hanzo.zt`, and completely nonexistent domains!
        let ghost =
            router.resolve_zt_for_caller_at("nonexistent.beta.hanzo.zt", Some(&cust_a), now);
        let beta_for_a = router.resolve_zt_for_caller_at("app.beta.hanzo.zt", Some(&cust_a), now);
        let sql_for_a = router.resolve_zt_for_caller_at("sql.hanzo.zt", Some(&cust_a), now);
        assert!(ghost.is_empty());
        assert_eq!(
            beta_for_a, ghost,
            "unauthorized tenant MUST look identical to NXDOMAIN"
        );
        assert_eq!(
            sql_for_a, ghost,
            "platform-internal sql.hanzo.zt MUST look identical to NXDOMAIN"
        );

        // Anonymous caller ALSO gets blind NXDOMAIN for all private/org records.
        assert!(router.resolve_zt_at("app.acme.hanzo.zt", now).is_empty());
        assert!(router.resolve_zt_at("sql.hanzo.zt", now).is_empty());

        // Explicit share: `shared.beta.hanzo.zt` resolves for Customer A (`acme`), NOT Customer C (`gamma`).
        let shared_for_a =
            router.resolve_zt_for_caller_at("shared.beta.hanzo.zt", Some(&cust_a), now);
        assert_eq!(shared_for_a.len(), 1);
        assert_eq!(shared_for_a[0].ips, vec!["10.10.2.20"]);
        assert!(router
            .resolve_zt_for_caller_at("shared.beta.hanzo.zt", Some(&cust_c), now)
            .is_empty());

        // Private record: visible to owner `acme/bob` and SuperAdmin (`owner == "admin"`), hidden from `acme/alice`.
        assert!(router
            .resolve_zt_for_caller_at("vault.acme.hanzo.zt", Some(&cust_a), now)
            .is_empty());
        assert_eq!(
            router
                .resolve_zt_for_caller_at("vault.acme.hanzo.zt", Some(&cust_a_bob), now)
                .len(),
            1
        );
        assert_eq!(
            router
                .resolve_zt_for_caller_at("sql.hanzo.zt", Some(&superadmin), now)
                .len(),
            1
        );
        assert_eq!(
            router
                .resolve_zt_for_caller_at("vault.acme.hanzo.zt", Some(&superadmin), now)
                .len(),
            1
        );

        // ZAP 0x56 pure-binary authenticated caller codec round-trip & cross-boundary
        // byte-vector parity with `hanzoai/dns` `plugin/rnszt/wire.go::encodeMeshResolveReq`.
        let wire = encode_rns_resolve_req_with_caller("app.acme.hanzo.zt", &cust_a);
        let (q, decoded_caller) = decode_rns_resolve_req_with_caller(&wire).unwrap();
        assert_eq!(q, "app.acme.hanzo.zt");
        assert_eq!(decoded_caller.as_ref(), Some(&cust_a));
    }

    #[test]
    fn zap_0x56_resolve_req_exact_binary_wire_parity_with_hanzo_dns() {
        // Exact Go `encodeMeshResolveReq("app.acme.hanzo.zt", org="acme", sub="alice")`:
        // [qname_len=17 LE][b"app.acme.hanzo.zt"][org_len=4 LE][b"acme"][sub_len=5 LE][b"alice"]
        let mut expected = Vec::new();
        expected.extend_from_slice(&[0x11, 0x00]);
        expected.extend_from_slice(b"app.acme.hanzo.zt");
        expected.extend_from_slice(&[0x04, 0x00]);
        expected.extend_from_slice(b"acme");
        expected.extend_from_slice(&[0x05, 0x00]);
        expected.extend_from_slice(b"alice");

        let caller = IamPrincipal::new("acme", "acme", "alice");
        assert_eq!(
            encode_rns_resolve_req_with_caller("app.acme.hanzo.zt", &caller),
            expected
        );

        let (qname, decoded) = decode_rns_resolve_req_with_caller(&expected).unwrap();
        assert_eq!(qname, "app.acme.hanzo.zt");
        let p = decoded.expect("authenticated principal");
        assert_eq!(p.owner, "acme");
        assert_eq!(p.org, "acme");
        assert_eq!(p.subject, "alice");
        assert!(!p.is_superadmin());

        // SuperAdmin wire check: `org="admin"` maps strictly to `owner="admin"`.
        let mut admin_wire = Vec::new();
        admin_wire.extend_from_slice(&[0x0c, 0x00]);
        admin_wire.extend_from_slice(b"sql.hanzo.zt");
        admin_wire.extend_from_slice(&[0x05, 0x00]);
        admin_wire.extend_from_slice(b"admin");
        admin_wire.extend_from_slice(&[0x04, 0x00]);
        admin_wire.extend_from_slice(b"root");
        let (aq, ap) = decode_rns_resolve_req_with_caller(&admin_wire).unwrap();
        assert_eq!(aq, "sql.hanzo.zt");
        let ap = ap.unwrap();
        assert_eq!(ap.owner, "admin");
        assert_eq!(ap.org, "admin");
        assert_eq!(ap.subject, "root");
        assert!(ap.is_superadmin());

        // Unauthenticated wire check: `[qname_len LE][qname]` -> caller == None.
        let unauth = encode_rns_resolve_req("dgx.zt");
        assert_eq!(
            decode_rns_resolve_req_with_caller(&unauth),
            Some(("dgx.zt", None))
        );
        assert_eq!(decode_rns_resolve_req(&unauth), Some("dgx.zt"));
    }

    #[tokio::test]
    async fn unified_9999_pure_pq_zap_0x55_announce_and_0x56_resolve_roundtrip() {
        // Generate ephemeral Pure-PQ ML-DSA-87 CA + ML-DSA-65 server & client certs.
        let ca_seed: [u8; 32] = Sha256::digest(b"rns-9999-hanzo-ca").into();
        let srv_seed: [u8; 32] = Sha256::digest(b"rns-9999-dgx-srv").into();
        let cli_seed: [u8; 32] = Sha256::digest(b"rns-9999-cli").into();
        let ca_pem = mldsa87_root_ca_pem("hanzo-rns-root", &ca_seed, &[".hanzo.zt"]);
        let (srv_cert, srv_key) = mldsa65_leaf_signed_by_mldsa87(
            2,
            "hanzo-rns-root",
            "dgx.hanzo.zt",
            &srv_seed,
            &ca_seed,
            &["dgx.hanzo.zt"],
        );
        let (cli_cert, cli_key) = mldsa65_leaf_signed_by_mldsa87(
            3,
            "hanzo-rns-root",
            "dns.hanzo.zt",
            &cli_seed,
            &ca_seed,
            &["dns.hanzo.zt"],
        );

        let srv_tls = QuasarZapTlsConfig {
            enabled: true,
            require_client_cert: true,
            cert_pem: Some(srv_cert),
            key_pem: Some(srv_key),
            federated_ca_bundle: vec![FederatedCaPem {
                org: FederatedOrg::Hanzo,
                ca_pem: ca_pem.clone(),
            }],
            ..Default::default()
        };
        let cli_tls = QuasarZapTlsConfig {
            enabled: true,
            require_client_cert: true,
            cert_pem: Some(cli_cert),
            key_pem: Some(cli_key),
            federated_ca_bundle: vec![FederatedCaPem {
                org: FederatedOrg::Hanzo,
                ca_pem,
            }],
            ..Default::default()
        };

        // ONE identity: RnsRouter derives its ML-DSA-65 DestHash directly from the TLS key!
        let srv_id = RnsIdentity::from_quasar_tls("dgx", &srv_tls)
            .expect("load TLS identity")
            .expect("identity present");
        let router = Arc::new(RnsRouter::new(
            srv_id,
            vec!["zap+pq://10.0.0.19:9999".into()],
            vec!["quasar".into(), "chain".into(), "dns".into()],
        ));

        let dir = tempfile::tempdir().unwrap();
        let backend: Arc<dyn crate::ha::backend::StorageBackend> = Arc::new(
            crate::ha::cluster::QuasarBackend::open(crate::ha::cluster::QuasarConfig {
                data_dir: dir.path().to_path_buf(),
                node_id: "dgx".into(),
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
            })
            .await
            .unwrap(),
        );
        backend.start().await.unwrap();
        let tree = crate::ha::quasar_tree::QuasarTree::start(Arc::clone(&backend))
            .await
            .unwrap();
        let cfg = QuasarZapServerConfig {
            node_id: "dgx".into(),
            tls: srv_tls,
            rns_router: RnsRouterSlot::new(Some(Arc::clone(&router))),
            ..Default::default()
        };
        let handle = crate::ha::quasar_zap::QuasarZapServer::serve(tree, "127.0.0.1:0", cfg)
            .await
            .expect("start unified :9999 server");

        let connector = build_pure_pq_client_connector(&cli_tls).expect("pq client connector");
        let tcp = TcpStream::connect(handle.listen_addr).await.unwrap();
        let sni = ServerName::try_from("dgx.hanzo.zt").unwrap();
        let mut tls = connector.connect(sni, tcp).await.expect("Pure-PQ mTLS 1.3");
        verify_negotiated_client_tls(tls.get_ref().1).expect("ML-KEM-1024 negotiated");

        write_le_frame(&mut tls, &encode_zap_node_id_handshake("hanzo-dns"))
            .await
            .unwrap();
        let srv_hs = read_le_frame(&mut tls).await.unwrap().unwrap();
        assert_eq!(
            decode_zap_node_id_handshake(&srv_hs).as_deref(),
            Some("dgx")
        );

        // 1. Push a signed peer RnsAnnounce via 0x55 (ZAP_OP_MESH_ANNOUNCE).
        let peer_id = test_identity("evo", "rns-9999-peer-evo");
        let mut peer_ann = RnsAnnounce::new(
            "evo",
            vec!["zap+pq://10.0.0.20:9999".into()],
            vec!["quasar".into(), "git".into(), "oci".into()],
            now_ms(),
            300,
        );
        peer_ann.sign(peer_id.signing_key()).unwrap();
        let ann_frame = encode_correlated_zap_raw(
            10,
            ZAP_REQ_FLAG_REQ,
            ZAP_OP_MESH_ANNOUNCE,
            &peer_ann.encode_wire().unwrap(),
        );
        write_le_frame(&mut tls, &ann_frame).await.unwrap();
        let ack_raw = read_le_frame(&mut tls).await.unwrap().unwrap();
        let (cid, flag, inner) = unwrap_zap_correlated(&ack_raw).unwrap();
        assert_eq!(cid, 10);
        assert_eq!(flag, ZAP_REQ_FLAG_RESP);
        let (op, body) = decode_zap_raw_view(inner).unwrap();
        assert_eq!(op, ZAP_OP_MESH_ANNOUNCE);
        let ack: RnsAnnounceAck = serde_json::from_slice(body).unwrap();
        assert!(ack.ok && ack.accepted && ack.should_rebroadcast);
        assert_eq!(ack.dest_hash, peer_id.dest_hash().to_hex());

        // 2. Query `evo.zt` AND `<peer_dest_hash>.rns.zt` via 0x56 (ZAP_OP_MESH_RESOLVE).
        for (req_id, q) in [(11u32, "evo.zt".to_string()), (12u32, peer_id.rns_fqdn())] {
            let res_frame = encode_correlated_zap_raw(
                req_id,
                ZAP_REQ_FLAG_REQ,
                ZAP_OP_MESH_RESOLVE,
                &encode_rns_resolve_req(&q),
            );
            write_le_frame(&mut tls, &res_frame).await.unwrap();
            let raw = read_le_frame(&mut tls).await.unwrap().unwrap();
            let (rcid, rflag, rinner) = unwrap_zap_correlated(&raw).unwrap();
            assert_eq!(rcid, req_id);
            assert_eq!(rflag, ZAP_REQ_FLAG_RESP);
            let (rop, rbody) = decode_zap_raw_view(rinner).unwrap();
            assert_eq!(rop, ZAP_OP_MESH_RESOLVE);
            let resp: RnsResolveResponse = serde_json::from_slice(rbody).unwrap();
            assert!(resp.ok);
            assert_eq!(resp.records.len(), 1);
            assert_eq!(resp.records[0].node_name, "evo");
            assert_eq!(resp.records[0].ips, vec!["10.0.0.20"]);
            assert_eq!(resp.records[0].ports, vec![9999]);
            assert_eq!(resp.records[0].endpoints, vec!["zap+pq://10.0.0.20:9999"]);
        }

        // 3. Tampered announce via 0x55 MUST fail closed.
        let mut bad_ann = peer_ann.clone();
        bad_ann.signature[0] ^= 0xAA;
        let bad_frame = encode_correlated_zap_raw(
            13,
            ZAP_REQ_FLAG_REQ,
            ZAP_OP_MESH_ANNOUNCE,
            &bad_ann.encode_wire().unwrap(),
        );
        write_le_frame(&mut tls, &bad_frame).await.unwrap();
        let bad_raw = read_le_frame(&mut tls).await.unwrap().unwrap();
        let (_, _, bad_inner) = unwrap_zap_correlated(&bad_raw).unwrap();
        let (_, bad_body) = decode_zap_raw_view(bad_inner).unwrap();
        let bad_ack: RnsAnnounceAck = serde_json::from_slice(bad_body).unwrap();
        assert!(!bad_ack.ok && !bad_ack.accepted);

        drop(tls);
        handle.stop().await;
        backend.stop().await;
    }

    async fn try_federated_handshake(
        server_cert: String,
        server_key: String,
        client_cert: String,
        client_key: String,
        sni_name: &str,
        fed_dir: &Path,
    ) -> bool {
        let srv_tls = QuasarZapTlsConfig {
            enabled: true,
            require_client_cert: true,
            cert_pem: Some(server_cert),
            key_pem: Some(server_key),
            federated_ca_dir: Some(fed_dir.to_path_buf()),
            ..Default::default()
        };
        let cli_tls = QuasarZapTlsConfig {
            enabled: true,
            require_client_cert: true,
            cert_pem: Some(client_cert),
            key_pem: Some(client_key),
            federated_ca_dir: Some(fed_dir.to_path_buf()),
            ..Default::default()
        };
        let acceptor = build_pure_pq_server_acceptor(&srv_tls).expect("federated acceptor");
        let connector = build_pure_pq_client_connector(&cli_tls).expect("federated connector");
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        let srv_task = tokio::spawn(async move {
            let (tcp, _) = listener.accept().await.unwrap();
            acceptor.accept(tcp).await.is_ok()
        });

        let tcp = TcpStream::connect(addr).await.unwrap();
        let sni = ServerName::try_from(sni_name.to_string()).unwrap();
        let cli_ok = connector.connect(sni, tcp).await.is_ok();
        let srv_ok = srv_task.await.unwrap_or(false);
        cli_ok && srv_ok
    }

    #[tokio::test]
    async fn federated_pq_ca_domain_scoped_trust_hanzo_lux_zoo_and_rns_isolation() {
        let dir = tempfile::tempdir().unwrap();

        // Three distinct FIPS 204 ML-DSA-87 org root CAs loaded via HANZO_PQ_FEDERATED_CA_DIR.
        // Deliberately omit X.509 NameConstraints on the roots here to prove our Rust verifier
        // ALSO enforces strict per-org domain scoping even without X.509 NameConstraints!
        let hanzo_seed: [u8; 32] = Sha256::digest(b"fed-root-hanzo").into();
        let lux_seed: [u8; 32] = Sha256::digest(b"fed-root-lux").into();
        let zoo_seed: [u8; 32] = Sha256::digest(b"fed-root-zoo").into();

        std::fs::write(
            dir.path().join("hanzo.pem"),
            mldsa87_root_ca_pem("hanzo-pq-root", &hanzo_seed, &[]),
        )
        .unwrap();
        std::fs::write(
            dir.path().join("lux.pem"),
            mldsa87_root_ca_pem("lux-pq-root", &lux_seed, &[]),
        )
        .unwrap();
        std::fs::write(
            dir.path().join("zoo.pem"),
            mldsa87_root_ca_pem("zoo-pq-root", &zoo_seed, &[]),
        )
        .unwrap();

        let s = |tag: &str| -> [u8; 32] { Sha256::digest(tag.as_bytes()).into() };

        // Valid per-org leaf certs.
        let (hanzo_srv_c, hanzo_srv_k) = mldsa65_leaf_signed_by_mldsa87(
            10,
            "hanzo-pq-root",
            "dgx.hanzo.zt",
            &s("hanzo-srv"),
            &hanzo_seed,
            &["dgx.hanzo.zt"],
        );
        let (hanzo_cli_c, hanzo_cli_k) = mldsa65_leaf_signed_by_mldsa87(
            11,
            "hanzo-pq-root",
            "evo.hanzo.zt",
            &s("hanzo-cli"),
            &hanzo_seed,
            &["evo.hanzo.zt"],
        );
        let (lux_srv_c, lux_srv_k) = mldsa65_leaf_signed_by_mldsa87(
            20,
            "lux-pq-root",
            "val0.lux.zt",
            &s("lux-srv"),
            &lux_seed,
            &["val0.lux.zt"],
        );
        let (zoo_srv_c, zoo_srv_k) = mldsa65_leaf_signed_by_mldsa87(
            30,
            "zoo-pq-root",
            "lab0.zoo.zt",
            &s("zoo-srv"),
            &zoo_seed,
            &["lab0.zoo.zt"],
        );

        // 1. Hanzo CA accepts *.hanzo.zt.
        assert!(
            try_federated_handshake(
                hanzo_srv_c,
                hanzo_srv_k,
                hanzo_cli_c.clone(),
                hanzo_cli_k.clone(),
                "dgx.hanzo.zt",
                dir.path(),
            )
            .await,
            "Hanzo CA must accept *.hanzo.zt"
        );

        // 2. Lux CA accepts *.lux.zt.
        assert!(
            try_federated_handshake(
                lux_srv_c,
                lux_srv_k,
                hanzo_cli_c.clone(),
                hanzo_cli_k.clone(),
                "val0.lux.zt",
                dir.path(),
            )
            .await,
            "Lux CA must accept *.lux.zt"
        );

        // 3. Zoo CA accepts *.zoo.zt.
        assert!(
            try_federated_handshake(
                zoo_srv_c,
                zoo_srv_k,
                hanzo_cli_c.clone(),
                hanzo_cli_k.clone(),
                "lab0.zoo.zt",
                dir.path(),
            )
            .await,
            "Zoo CA must accept *.zoo.zt"
        );

        // 4. Rogue Lux CA cert impersonating *.hanzo.zt MUST be REJECTED!
        let (lux_spoof_hanzo_c, lux_spoof_hanzo_k) = mldsa65_leaf_signed_by_mldsa87(
            21,
            "lux-pq-root",
            "dgx.hanzo.zt",
            &s("lux-spoof-hanzo"),
            &lux_seed,
            &["dgx.hanzo.zt"],
        );
        assert!(
            !try_federated_handshake(
                lux_spoof_hanzo_c,
                lux_spoof_hanzo_k,
                hanzo_cli_c.clone(),
                hanzo_cli_k.clone(),
                "dgx.hanzo.zt",
                dir.path(),
            )
            .await,
            "Lux CA MUST be rejected for *.hanzo.zt"
        );

        // 5. Rogue Zoo CA cert impersonating *.hanzo.zt MUST be REJECTED!
        let (zoo_spoof_hanzo_c, zoo_spoof_hanzo_k) = mldsa65_leaf_signed_by_mldsa87(
            31,
            "zoo-pq-root",
            "dgx.hanzo.zt",
            &s("zoo-spoof-hanzo"),
            &zoo_seed,
            &["dgx.hanzo.zt"],
        );
        assert!(
            !try_federated_handshake(
                zoo_spoof_hanzo_c,
                zoo_spoof_hanzo_k,
                hanzo_cli_c.clone(),
                hanzo_cli_k.clone(),
                "dgx.hanzo.zt",
                dir.path(),
            )
            .await,
            "Zoo CA MUST be rejected for *.hanzo.zt"
        );

        // 6. Rogue Zoo CA cert impersonating *.lux.zt MUST be REJECTED!
        let (zoo_spoof_lux_c, zoo_spoof_lux_k) = mldsa65_leaf_signed_by_mldsa87(
            32,
            "zoo-pq-root",
            "val0.lux.zt",
            &s("zoo-spoof-lux"),
            &zoo_seed,
            &["val0.lux.zt"],
        );
        assert!(
            !try_federated_handshake(
                zoo_spoof_lux_c,
                zoo_spoof_lux_k,
                hanzo_cli_c.clone(),
                hanzo_cli_k.clone(),
                "val0.lux.zt",
                dir.path(),
            )
            .await,
            "Zoo CA MUST be rejected for *.lux.zt"
        );

        // 7. External/permissionless `<dest_hash>.rns.zt` cert MUST NEVER get org CA trust!
        let ext_rns = test_identity("external", "rns-external-peer").rns_fqdn();
        let (rns_cert, rns_key) = mldsa65_leaf_signed_by_mldsa87(
            40,
            "hanzo-pq-root",
            &ext_rns,
            &s("rns-ext"),
            &hanzo_seed,
            &[&ext_rns],
        );
        assert!(
            !try_federated_handshake(
                rns_cert,
                rns_key,
                hanzo_cli_c.clone(),
                hanzo_cli_k.clone(),
                &ext_rns,
                dir.path(),
            )
            .await,
            "External *.rns.zt peer MUST NEVER receive internal org CA trust"
        );

        // 8. mTLS client cert signed by Lux CA impersonating *.hanzo.zt MUST be REJECTED by server!
        let (hanzo_srv2_c, hanzo_srv2_k) = mldsa65_leaf_signed_by_mldsa87(
            12,
            "hanzo-pq-root",
            "dgx.hanzo.zt",
            &s("hanzo-srv-2"),
            &hanzo_seed,
            &["dgx.hanzo.zt"],
        );
        let (lux_spoof_cli_c, lux_spoof_cli_k) = mldsa65_leaf_signed_by_mldsa87(
            22,
            "lux-pq-root",
            "evo.hanzo.zt",
            &s("lux-spoof-cli"),
            &lux_seed,
            &["evo.hanzo.zt"],
        );
        assert!(
            !try_federated_handshake(
                hanzo_srv2_c,
                hanzo_srv2_k,
                lux_spoof_cli_c,
                lux_spoof_cli_k,
                "dgx.hanzo.zt",
                dir.path(),
            )
            .await,
            "Lux CA client cert impersonating *.hanzo.zt MUST be rejected"
        );
    }

    async fn proxy_roundtrip(addr: SocketAddr, raw_req: &str) -> Vec<u8> {
        let mut s = TcpStream::connect(addr).await.unwrap();
        s.write_all(raw_req.as_bytes()).await.unwrap();
        let mut out = Vec::new();
        let _ = tokio::time::timeout(Duration::from_secs(3), s.read_to_end(&mut out)).await;
        out
    }

    #[tokio::test]
    async fn zt_browser_proxy_rejects_non_loopback_non_zt_and_enforces_blind_nxdomain() {
        // 1. Non-loopback bind MUST be refused fail-closed.
        assert!(ZtBrowserProxyConfig::validate_loopback("0.0.0.0:9188".parse().unwrap()).is_err());
        assert!(
            ZtBrowserProxyConfig::validate_loopback("10.0.0.19:9188".parse().unwrap()).is_err()
        );
        assert!(ZtBrowserProxyConfig::validate_loopback("127.0.0.1:9188".parse().unwrap()).is_ok());

        // 2. Provision real Hanzo ML-DSA-87 CA + ML-DSA-65 certs for upstream `app.acme.hanzo.zt`
        //    and loopback browser proxy client cert (`browser.hanzo.zt`).
        let hanzo_seed: [u8; 32] = Sha256::digest(b"zt-proxy-hanzo-root").into();
        let ca_pem = mldsa87_root_ca_pem("hanzo-proxy-root", &hanzo_seed, &[".hanzo.zt"]);
        let s = |tag: &str| -> [u8; 32] { Sha256::digest(tag.as_bytes()).into() };
        let (up_cert, up_key) = mldsa65_leaf_signed_by_mldsa87(
            101,
            "hanzo-proxy-root",
            "app.acme.hanzo.zt",
            &s("up-acme"),
            &hanzo_seed,
            &["app.acme.hanzo.zt"],
        );
        let (cli_cert, cli_key) = mldsa65_leaf_signed_by_mldsa87(
            102,
            "hanzo-proxy-root",
            "browser.hanzo.zt",
            &s("proxy-cli"),
            &hanzo_seed,
            &["browser.hanzo.zt"],
        );

        // Start a real Pure-PQ mTLS 1.3 upstream listener for `app.acme.hanzo.zt`.
        let up_tls = QuasarZapTlsConfig {
            enabled: true,
            require_client_cert: true,
            cert_pem: Some(up_cert),
            key_pem: Some(up_key),
            federated_ca_bundle: vec![FederatedCaPem {
                org: FederatedOrg::Hanzo,
                ca_pem: ca_pem.clone(),
            }],
            ..Default::default()
        };
        let up_acceptor = build_pure_pq_server_acceptor(&up_tls).unwrap();
        let up_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let up_port = up_listener.local_addr().unwrap().port();
        let up_task = tokio::spawn(async move {
            let (tcp, _) = up_listener.accept().await.unwrap();
            let mut tls = up_acceptor
                .accept(tcp)
                .await
                .expect("upstream Pure-PQ mTLS");
            let mut req_buf = [0u8; 256];
            let _ = tls.read(&mut req_buf).await;
            let _ = tls
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 13\r\n\r\nhello-acme-pq")
                .await;
            let _ = tls.shutdown().await;
        });

        // Seed RnsRouter with tenant records: acme (authorized), beta (cross-tenant), sql (platform-internal).
        let id = test_identity("dgx", "zt-proxy-node");
        let router = Arc::new(RnsRouter::new(
            id.clone(),
            vec!["zap+pq://127.0.0.1:9999".into()],
            vec!["quasar".into()],
        ));
        let now = now_ms();
        for (fqdn, org, port) in [
            ("app.acme.hanzo.zt", "acme", up_port),
            ("app.beta.hanzo.zt", "beta", up_port),
            ("sql.hanzo.zt", "hanzo", 5432),
        ] {
            router.register_tenant_record(TenantServiceRecord {
                fqdn: fqdn.into(),
                org: org.into(),
                visibility: Visibility::Org { org: org.into() },
                dest_hash: id.dest_hash(),
                node_name: "dgx".into(),
                ips: vec!["127.0.0.1".into()],
                ports: vec![port],
                endpoints: vec![format!("zap+pq://127.0.0.1:{port}")],
                services: vec!["app".into()],
                hops: 0,
                ttl_secs: 300,
                timestamp_ms: now,
            });
        }

        let proxy_cfg = ZtBrowserProxyConfig {
            enabled: true,
            bind_addr: "127.0.0.1:0".parse().unwrap(),
            tls: QuasarZapTlsConfig {
                enabled: true,
                require_client_cert: true,
                cert_pem: Some(cli_cert),
                key_pem: Some(cli_key),
                federated_ca_bundle: vec![FederatedCaPem {
                    org: FederatedOrg::Hanzo,
                    ca_pem,
                }],
                ..Default::default()
            },
            default_caller: Some(IamPrincipal::new("acme", "acme", "acme/alice")),
        };
        let proxy = start_zt_browser_proxy(router, proxy_cfg)
            .await
            .expect("start proxy")
            .expect("proxy enabled");
        let paddr = proxy.listen_addr;

        // 3. Non-.zt hosts MUST be rejected fail-closed with 403 Forbidden.
        let ext = proxy_roundtrip(
            paddr,
            "CONNECT example.com:443 HTTP/1.1\r\nHost: example.com:443\r\n\r\n",
        )
        .await;
        assert!(
            std::str::from_utf8(&ext)
                .unwrap()
                .starts_with("HTTP/1.1 403 Forbidden"),
            "non-.zt CONNECT must be 403"
        );
        let imds = proxy_roundtrip(
            paddr,
            "GET http://169.254.169.254/latest/meta-data HTTP/1.1\r\nHost: 169.254.169.254\r\n\r\n",
        )
        .await;
        assert!(
            std::str::from_utf8(&imds)
                .unwrap()
                .starts_with("HTTP/1.1 403 Forbidden"),
            "IMDS non-.zt HTTP request must be 403"
        );

        // 4. Unauthorized cross-tenant (`app.beta.hanzo.zt`) and platform-internal (`sql.hanzo.zt`)
        //    MUST return byte-for-byte identical blind 502/NXDOMAIN as nonexistent domains!
        let ghost = proxy_roundtrip(
            paddr,
            "CONNECT ghost.beta.hanzo.zt:443 HTTP/1.1\r\nHost: ghost.beta.hanzo.zt:443\r\n\r\n",
        )
        .await;
        let beta = proxy_roundtrip(
            paddr,
            "CONNECT app.beta.hanzo.zt:443 HTTP/1.1\r\nHost: app.beta.hanzo.zt:443\r\n\r\n",
        )
        .await;
        let sql = proxy_roundtrip(
            paddr,
            "CONNECT sql.hanzo.zt:5432 HTTP/1.1\r\nHost: sql.hanzo.zt:5432\r\n\r\n",
        )
        .await;
        assert_eq!(ghost, BLIND_NXDOMAIN_HTTP_RESP);
        assert_eq!(
            beta, ghost,
            "cross-tenant denial MUST be indistinguishable from NXDOMAIN"
        );
        assert_eq!(
            sql, ghost,
            "platform-internal denial MUST be indistinguishable from NXDOMAIN"
        );

        // 5. Authorized tenant `app.acme.hanzo.zt` tunnels cleanly over Pure-PQ mTLS 1.3!
        let mut s = TcpStream::connect(paddr).await.unwrap();
        s.write_all(
            format!("CONNECT app.acme.hanzo.zt:{up_port} HTTP/1.1\r\nHost: app.acme.hanzo.zt:{up_port}\r\n\r\n")
                .as_bytes(),
        )
        .await
        .unwrap();
        let mut head = [0u8; 64];
        let n = s.read(&mut head).await.unwrap();
        let hs = std::str::from_utf8(&head[..n]).unwrap();
        assert!(
            hs.starts_with("HTTP/1.1 200 Connection Established"),
            "expected 200 Connection Established, got: {hs:?}"
        );
        s.write_all(b"GET / HTTP/1.1\r\nHost: app.acme.hanzo.zt\r\n\r\n")
            .await
            .unwrap();
        let mut body = Vec::new();
        let _ = tokio::time::timeout(Duration::from_secs(3), s.read_to_end(&mut body)).await;
        assert!(
            std::str::from_utf8(&body)
                .unwrap()
                .contains("hello-acme-pq"),
            "expected upstream Pure-PQ mTLS response, got: {:?}",
            String::from_utf8_lossy(&body)
        );

        // 6. Per-caller cache isolation: Customer B (`org=beta`) MUST NOT hit Customer A's cached
        //    `app.acme.hanzo.zt` entry — receives blind 502/NXDOMAIN!
        let beta_hit_acme = proxy_roundtrip(
            paddr,
            &format!(
                "CONNECT app.acme.hanzo.zt:{up_port} HTTP/1.1\r\nHost: app.acme.hanzo.zt:{up_port}\r\nX-Hanzo-Org: beta\r\nX-Hanzo-Subject: beta/eve\r\n\r\n"
            ),
        )
        .await;
        assert_eq!(beta_hit_acme, BLIND_NXDOMAIN_HTTP_RESP);

        let _ = up_task.await;
        proxy.stop().await;
    }

    #[test]
    fn parse_endpoint_ip_port_defaults_portless_zap_to_9999() {
        assert_eq!(
            parse_endpoint_ip_port("zap://10.0.0.19"),
            Some((IpAddr::V4(Ipv4Addr::new(10, 0, 0, 19)), 9999))
        );
        assert_eq!(
            parse_endpoint_ip_port("zap+pq://10.0.0.19"),
            Some((IpAddr::V4(Ipv4Addr::new(10, 0, 0, 19)), 9999))
        );
        assert_eq!(
            parse_endpoint_ip_port("zap://[fd00::1]"),
            Some(("fd00::1".parse::<IpAddr>().unwrap(), 9999))
        );
        assert_eq!(
            parse_endpoint_ip_port("zap+pq://10.0.0.19:9999"),
            Some((IpAddr::V4(Ipv4Addr::new(10, 0, 0, 19)), 9999))
        );
        assert_eq!(
            parse_endpoint_ip_port("zap://10.0.0.19:9653"),
            Some((IpAddr::V4(Ipv4Addr::new(10, 0, 0, 19)), 9653))
        );
        assert_eq!(parse_endpoint_ip_port("http://10.0.0.19"), None);
    }
}
