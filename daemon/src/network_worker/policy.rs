// Copyright (C) 2026, Hanzo AI, Inc. All rights reserved.
// SPDX-License-Identifier: BSD-3-Clause-Eco

//! Opt-in Zen 8 Open Network contribution policy (`~/.hanzo/contribute/policy.json`),
//! persistent node signing keypairs (`~/.hanzo/contribute/node.ed25519`, `chmod 600` +
//! deterministic FIPS 204 ML-DSA-65 `PqNodeKeypair`), and canonical hex / RFC3339Nano utilities.

use super::COMMUNITY_SHARE_SCOPE;
use base64::engine::general_purpose::{STANDARD as B64_STD, URL_SAFE_NO_PAD as B64_URL};
use base64::Engine as _;
use ml_dsa::{
    EncodedSignature, EncodedVerifyingKey, MlDsa65, Seed, Signature, SigningKey, VerifyingKey,
};
use ring::rand::{SecureRandom, SystemRandom};
use ring::signature::{Ed25519KeyPair, KeyPair, UnparsedPublicKey, ED25519};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::fmt;
use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

pub const MLDSA65_SEED_LEN: usize = 32;
pub const MLDSA65_PUBLIC_KEY_LEN: usize = 1952;
pub const MLDSA65_SIGNATURE_LEN: usize = 3309;
pub const RECEIPT_SIG_ALGORITHM_MLDSA65: &str = "ml-dsa-65";

// ---------------------------------------------------------------------------
// Utility helpers (hex, RFC3339Nano, timestamps)
// ---------------------------------------------------------------------------

pub fn hex_lower(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        use std::fmt::Write as _;
        let _ = write!(&mut out, "{b:02x}");
    }
    out
}

pub fn hex_decode(input: &str) -> Result<Vec<u8>, String> {
    let s = input.trim();
    let s = s
        .strip_prefix("0x")
        .or_else(|| s.strip_prefix("0X"))
        .unwrap_or(s);
    if s.is_empty() || s.len() % 2 != 0 {
        return Err("invalid hex length".to_string());
    }
    let mut out = Vec::with_capacity(s.len() / 2);
    let bytes = s.as_bytes();
    for pair in bytes.chunks_exact(2) {
        let hi = hex_nibble(pair[0]).ok_or_else(|| "invalid hex character".to_string())?;
        let lo = hex_nibble(pair[1]).ok_or_else(|| "invalid hex character".to_string())?;
        out.push((hi << 4) | lo);
    }
    Ok(out)
}

fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

pub(super) fn now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// Formats UTC `(unix_secs, nanos)` identically to Go's `time.Time.UTC().Format(time.RFC3339Nano)`.
///
/// - When `nanos == 0`: `YYYY-MM-DDTHH:MM:SSZ` (no fractional part).
/// - When `nanos > 0`: `YYYY-MM-DDTHH:MM:SS.<trimmed_9_digits>Z` with trailing `'0'` stripped.
pub fn format_rfc3339_nano_utc(unix_secs: i64, nanos: u32) -> String {
    let days = unix_secs.div_euclid(86_400);
    let rem = unix_secs.rem_euclid(86_400) as u64;
    let hh = rem / 3600;
    let mm = (rem % 3600) / 60;
    let ss = rem % 60;
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146_096) / 365;
    let y = yoe as i64 + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = if m <= 2 { y + 1 } else { y };
    let nanos = nanos % 1_000_000_000;
    if nanos == 0 {
        format!("{year:04}-{m:02}-{d:02}T{hh:02}:{mm:02}:{ss:02}Z")
    } else {
        let frac = format!("{nanos:09}");
        let trimmed = frac.trim_end_matches('0');
        format!("{year:04}-{m:02}-{d:02}T{hh:02}:{mm:02}:{ss:02}.{trimmed}Z")
    }
}

/// Normalizes an RFC 3339 UTC timestamp string to Go's `time.RFC3339Nano` canonical form
/// (e.g. strips trailing fractional zeros so `2026-12-22T18:30:45.123450000Z` -> `2026-12-22T18:30:45.12345Z`
/// and `2026-12-22T18:30:45.000Z` -> `2026-12-22T18:30:45Z`).
pub fn normalize_rfc3339_nano_utc(raw: &str) -> Result<String, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err("empty issued_at timestamp".to_string());
    }
    let body = trimmed
        .strip_suffix('Z')
        .or_else(|| trimmed.strip_suffix('z'))
        .or_else(|| trimmed.strip_suffix("+00:00"))
        .or_else(|| trimmed.strip_suffix("-00:00"))
        .ok_or_else(|| format!("issued_at must be UTC RFC3339 (ending in Z): {trimmed}"))?;
    if let Some((prefix, frac)) = body.split_once('.') {
        if frac.is_empty() || !frac.bytes().all(|b| b.is_ascii_digit()) || frac.len() > 9 {
            return Err(format!(
                "invalid fractional seconds in issued_at: {trimmed}"
            ));
        }
        let no_trailing = frac.trim_end_matches('0');
        if no_trailing.is_empty() {
            Ok(format!("{prefix}Z"))
        } else {
            Ok(format!("{prefix}.{no_trailing}Z"))
        }
    } else {
        Ok(format!("{body}Z"))
    }
}

pub(super) fn rfc3339_now_utc() -> String {
    let dur = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default();
    format_rfc3339_nano_utc(dur.as_secs() as i64, 0)
}

pub(super) fn format_float6(v: f64) -> String {
    let clean = if v == 0.0 { 0.0 } else { v };
    format!("{clean:.6}")
}

fn node_id_for_public_key(public_key: &[u8]) -> String {
    let digest = Sha256::digest(public_key);
    let hex_part = hex_lower(&digest[..8]);
    format!("node-{hex_part}")
}

// ---------------------------------------------------------------------------
// Opt-in ContributionPolicy (`~/.hanzo/contribute/policy.json`)
// ---------------------------------------------------------------------------

fn default_policy_version() -> u32 {
    1
}

/// Opt-in community contribution policy stored at `~/.hanzo/contribute/policy.json`.
///
/// Mirrors `hanzoai/cli::commands::genesis::ContributionPolicy` (domain `hanzo-contribution-v1`)
/// plus `share_scope`, which MUST be `"network"` for the community worker to activate.
/// Never stores or shares personal `provider_accounts`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct ContributionPolicy {
    #[serde(default = "default_policy_version")]
    pub version: u32,
    #[serde(default)]
    pub node_id: String,
    #[serde(default)]
    pub public_key_b64: String,
    #[serde(default)]
    pub network: String,
    #[serde(default)]
    pub enabled: bool,
    #[serde(default)]
    pub consent_granted: Option<bool>,
    #[serde(default)]
    pub share_scope: String,
    #[serde(default)]
    pub execution_classes: Vec<String>,
    #[serde(default)]
    pub max_cpu_cores: Option<usize>,
    #[serde(default)]
    pub max_memory_gb: Option<u32>,
    #[serde(default)]
    pub max_gpu_percent: Option<u8>,
    #[serde(default)]
    pub hours_per_day: Option<f64>,
    #[serde(default)]
    pub schedule: Option<String>,
    #[serde(default)]
    pub zen8_beta_opt_in: bool,
    #[serde(default)]
    pub min_availability_pct: Option<f64>,
    #[serde(default)]
    pub qualification_hours: Option<u32>,
    #[serde(default)]
    pub committed_epoch_hours: Option<u32>,
    #[serde(default)]
    pub when_idle_only: Option<bool>,
    #[serde(default)]
    pub stake_amount: Option<f64>,
    #[serde(default)]
    pub owner_subject: Option<String>,
    #[serde(default)]
    pub org_id: Option<String>,
    #[serde(default)]
    pub issued_at_unix: i64,
    #[serde(default)]
    pub nonce: String,
    #[serde(default)]
    pub payload_sha256: String,
    #[serde(default)]
    pub signature_b64: String,
}

impl ContributionPolicy {
    fn has_signature_envelope(&self) -> bool {
        !self.signature_b64.trim().is_empty()
            || !self.payload_sha256.trim().is_empty()
            || !self.public_key_b64.trim().is_empty()
    }

    fn is_legacy_zen8_default(&self) -> bool {
        !self.zen8_beta_opt_in
            && self.min_availability_pct.is_none()
            && self.qualification_hours.is_none()
            && self.committed_epoch_hours.is_none()
            && !self.when_idle_only.unwrap_or(false)
            && self.stake_amount.is_none()
    }

    /// Reconstructs the exact `hanzo-contribution-v1` canonical preimage produced by
    /// `hanzoai/cli/src/commands/genesis.rs`.
    pub fn canonical_preimage(&self) -> String {
        let consent = self.consent_granted.unwrap_or(false);
        let base = format!(
            "hanzo-contribution-v{}\n{}\n{}\n{}\n{}\n{}\n{}\n{}\n{}\n{}\n{}\n{}\n{}",
            self.version,
            self.node_id,
            self.network,
            self.enabled,
            consent,
            self.execution_classes.join(","),
            self.max_cpu_cores
                .map(|v| v.to_string())
                .unwrap_or_default(),
            self.max_memory_gb
                .map(|v| v.to_string())
                .unwrap_or_default(),
            self.max_gpu_percent
                .map(|v| v.to_string())
                .unwrap_or_default(),
            self.hours_per_day
                .map(|h| format!("{h:.2}"))
                .unwrap_or_default(),
            self.schedule.as_deref().unwrap_or(""),
            self.issued_at_unix,
            self.nonce,
        );
        if self.is_legacy_zen8_default() {
            return base;
        }
        format!(
            "{base}\nzen8={};min_avail={};qual_h={};epoch_h={};idle_only={};stake={}",
            self.zen8_beta_opt_in,
            self.min_availability_pct
                .map(|v| format!("{v:.2}"))
                .unwrap_or_default(),
            self.qualification_hours
                .map(|v| v.to_string())
                .unwrap_or_default(),
            self.committed_epoch_hours
                .map(|v| v.to_string())
                .unwrap_or_default(),
            self.when_idle_only.unwrap_or(false),
            self.stake_amount
                .map(|v| format!("{v:.6}"))
                .unwrap_or_default(),
        )
    }

    /// Verifies the `hanzo-contribution-v1` Ed25519 signature & SHA-256 digest.
    pub fn verify_signature(&self) -> Result<(), String> {
        if self.version != 1 {
            return Err(format!(
                "unsupported contribution policy version {}",
                self.version
            ));
        }
        let pub_bytes = B64_STD
            .decode(self.public_key_b64.trim())
            .map_err(|e| format!("invalid base64 public_key_b64: {e}"))?;
        let expected_node_id = node_id_for_public_key(&pub_bytes);
        if expected_node_id != self.node_id {
            return Err(format!(
                "contribution policy node_id mismatch: claims {}, pubkey hashes to {expected_node_id}",
                self.node_id
            ));
        }
        let preimage = self.canonical_preimage();
        let expected_sha = hex_lower(&Sha256::digest(preimage.as_bytes()));
        if expected_sha != self.payload_sha256 {
            return Err("contribution policy payload_sha256 mismatch".to_string());
        }
        let sig_bytes = B64_STD
            .decode(self.signature_b64.trim())
            .map_err(|e| format!("invalid base64 signature_b64: {e}"))?;
        UnparsedPublicKey::new(&ED25519, &pub_bytes)
            .verify(self.payload_sha256.as_bytes(), &sig_bytes)
            .map_err(|_| "invalid Ed25519 signature on contribution policy".to_string())
    }

    /// Strictly fail-closed opt-in check: returns `Ok(())` ONLY when:
    /// - `enabled == true`
    /// - `zen8_beta_opt_in == true`
    /// - `share_scope == "network"` (case-insensitive trimmed)
    /// - `consent_granted != Some(false)`
    /// - If any signature field is present, `verify_signature()` succeeds and `consent_granted == Some(true)`.
    pub fn check_network_opt_in(&self) -> Result<(), String> {
        if !self.enabled {
            return Err("policy.enabled is false".to_string());
        }
        if !self.zen8_beta_opt_in {
            return Err("policy.zen8_beta_opt_in is false".to_string());
        }
        if !self
            .share_scope
            .trim()
            .eq_ignore_ascii_case(COMMUNITY_SHARE_SCOPE)
        {
            return Err(format!(
                "policy.share_scope must be \"network\" (got {:?})",
                self.share_scope
            ));
        }
        if self.consent_granted == Some(false) {
            return Err("policy.consent_granted is false".to_string());
        }
        if let Some(stake) = self.stake_amount {
            if !stake.is_finite() || stake < 0.0 {
                return Err("policy.stake_amount must be finite and non-negative".to_string());
            }
        }
        if self.has_signature_envelope() {
            if self.consent_granted != Some(true) {
                return Err("signed contribution policy requires consent_granted=true".to_string());
            }
            self.verify_signature()?;
        }
        Ok(())
    }

    pub fn is_network_opted_in(&self) -> bool {
        self.check_network_opt_in().is_ok()
    }

    /// Effective `when_idle_only` guard (defaults to `true` when omitted for safety).
    pub fn effective_when_idle_only(&self) -> bool {
        self.when_idle_only.unwrap_or(true)
    }
}

/// Loads `~/.hanzo/contribute/policy.json` (or an explicit path). Missing file returns `Ok(None)`.
pub fn load_contribution_policy(path: &Path) -> Result<Option<ContributionPolicy>, String> {
    if !path.is_file() {
        return Ok(None);
    }
    let raw =
        std::fs::read_to_string(path).map_err(|e| format!("reading {}: {e}", path.display()))?;
    let policy: ContributionPolicy =
        serde_json::from_str(&raw).map_err(|e| format!("parsing {}: {e}", path.display()))?;
    Ok(Some(policy))
}

// ---------------------------------------------------------------------------
// Persistent Node Signing Keypairs
// - FIPS 204 ML-DSA-65 (`PqNodeKeypair`): canonical PoAI community receipt signer
// - Legacy Ed25519 (`NodeKeypair`): host identity + `hanzo-contribution-v1` policy
//   plus embedded deterministic domain-separated `PqNodeKeypair`
// ---------------------------------------------------------------------------

/// FIPS 204 ML-DSA-65 community receipt signing keypair (1952-byte pubkey, 3309-byte sig).
pub struct PqNodeKeypair {
    seed: [u8; MLDSA65_SEED_LEN],
    pub_bytes: Vec<u8>,
}

impl fmt::Debug for PqNodeKeypair {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PqNodeKeypair")
            .field("algorithm", &RECEIPT_SIG_ALGORITHM_MLDSA65)
            .field("node_id", &self.node_id())
            .field("public_key_len", &self.pub_bytes.len())
            .finish()
    }
}

impl PqNodeKeypair {
    /// Derives a deterministic FIPS 204 ML-DSA-65 keypair from a 32-byte seed `ξ`
    /// (byte-for-byte compatible with Go `mldsa65.NewKeyFromSeed`).
    pub fn from_seed(seed: &[u8; MLDSA65_SEED_LEN]) -> Result<Self, String> {
        let sk = SigningKey::<MlDsa65>::from_seed(&Seed::from(*seed));
        let pub_bytes = sk.expanded_key().verifying_key().encode().as_slice().to_vec();
        if pub_bytes.len() != MLDSA65_PUBLIC_KEY_LEN {
            return Err(format!(
                "ml-dsa-65 public key length mismatch: got {}, expected {MLDSA65_PUBLIC_KEY_LEN}",
                pub_bytes.len()
            ));
        }
        Ok(Self {
            seed: *seed,
            pub_bytes,
        })
    }

    /// Generates a fresh random FIPS 204 ML-DSA-65 keypair using OS entropy.
    pub fn generate() -> Result<(Self, [u8; MLDSA65_SEED_LEN]), String> {
        let rng = SystemRandom::new();
        let mut seed = [0u8; MLDSA65_SEED_LEN];
        rng.fill(&mut seed)
            .map_err(|_| "system entropy unavailable for ML-DSA-65 keygen".to_string())?;
        let kp = Self::from_seed(&seed)?;
        Ok((kp, seed))
    }

    /// Loads a persistent 32-byte ML-DSA-65 seed file, or generates and persists it with mode `0600`.
    pub fn load_or_create(path: &Path) -> Result<Self, String> {
        if path.is_file() {
            let raw = std::fs::read(path)
                .map_err(|e| format!("reading PQ node key {}: {e}", path.display()))?;
            let seed = parse_32byte_seed(&raw, "node.mldsa65")?;
            ensure_key_permissions(path);
            return Self::from_seed(&seed);
        }
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent)
                .map_err(|e| format!("creating {}: {e}", parent.display()))?;
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                let _ = std::fs::set_permissions(parent, std::fs::Permissions::from_mode(0o700));
            }
        }
        let (kp, seed) = Self::generate()?;
        write_key_file_0600(path, &seed)?;
        Ok(kp)
    }

    pub fn public_key_bytes(&self) -> &[u8] {
        &self.pub_bytes
    }

    /// 1952-byte FIPS 204 ML-DSA-65 public key in unpadded base64url.
    pub fn public_key_base64url(&self) -> String {
        B64_URL.encode(&self.pub_bytes)
    }

    /// 1952-byte FIPS 204 ML-DSA-65 public key in lowercase hex.
    pub fn public_key_hex(&self) -> String {
        hex_lower(&self.pub_bytes)
    }

    pub fn node_id(&self) -> String {
        node_id_for_public_key(&self.pub_bytes)
    }

    /// Signs `msg` deterministically with FIPS 204 ML-DSA-65 (empty context `b""`,
    /// byte-for-byte compatible with Go `mldsa65.SignTo(sk, msg, nil, false, sig)`),
    /// returning the raw 3309-byte signature.
    pub fn sign(&self, msg: &[u8]) -> Result<Vec<u8>, String> {
        let sk = SigningKey::<MlDsa65>::from_seed(&Seed::from(self.seed));
        let sig = sk
            .expanded_key()
            .sign_deterministic(msg, b"")
            .map_err(|_| "FIPS 204 ML-DSA-65 signing failed".to_string())?;
        let out = sig.encode().as_slice().to_vec();
        if out.len() != MLDSA65_SIGNATURE_LEN {
            return Err(format!(
                "ml-dsa-65 signature length mismatch: got {}, expected {MLDSA65_SIGNATURE_LEN}",
                out.len()
            ));
        }
        Ok(out)
    }

    /// Signs `msg` with FIPS 204 ML-DSA-65 and encodes the 3309-byte signature as unpadded base64url.
    pub fn sign_base64url(&self, msg: &[u8]) -> Result<String, String> {
        Ok(B64_URL.encode(self.sign(msg)?))
    }
}

/// Verifies a raw 1952-byte FIPS 204 ML-DSA-65 public key and 3309-byte signature
/// over `msg` using the canonical empty FIPS 204 context `b""`.
pub fn verify_mldsa65_raw(pubkey_raw: &[u8], msg: &[u8], sig_raw: &[u8]) -> Result<(), String> {
    if pubkey_raw.len() != MLDSA65_PUBLIC_KEY_LEN {
        return Err(format!(
            "ml-dsa-65 public key must be {MLDSA65_PUBLIC_KEY_LEN} bytes (got {})",
            pubkey_raw.len()
        ));
    }
    if sig_raw.len() != MLDSA65_SIGNATURE_LEN {
        return Err(format!(
            "ml-dsa-65 signature must be {MLDSA65_SIGNATURE_LEN} bytes (got {})",
            sig_raw.len()
        ));
    }
    let vk_enc = EncodedVerifyingKey::<MlDsa65>::try_from(pubkey_raw)
        .map_err(|_| "invalid ml-dsa-65 verifying key encoding".to_string())?;
    let sig_enc = EncodedSignature::<MlDsa65>::try_from(sig_raw)
        .map_err(|_| "invalid ml-dsa-65 signature encoding".to_string())?;
    let Some(sig) = Signature::<MlDsa65>::decode(&sig_enc) else {
        return Err("malformed ml-dsa-65 signature".to_string());
    };
    let vk = VerifyingKey::<MlDsa65>::decode(&vk_enc);
    if !vk.verify_with_context(msg, b"", &sig) {
        return Err("invalid ml-dsa-65 receipt signature".to_string());
    }
    Ok(())
}

pub struct NodeKeypair {
    keypair: Ed25519KeyPair,
    pub_bytes: [u8; 32],
    pq: PqNodeKeypair,
}

impl fmt::Debug for NodeKeypair {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("NodeKeypair")
            .field("node_id", &self.node_id())
            .field("ed25519_public_key_hex", &self.public_key_hex())
            .field("mldsa65_public_key_len", &self.pq.public_key_bytes().len())
            .finish()
    }
}

impl NodeKeypair {
    /// Builds a deterministic keypair from a 32-byte seed: legacy Ed25519 for host
    /// identity / `hanzo-contribution-v1` policy, plus a domain-separated FIPS 204
    /// ML-DSA-65 `PqNodeKeypair` for community PoAI receipt signing.
    pub fn from_seed(seed: &[u8; 32]) -> Result<Self, String> {
        let keypair = Ed25519KeyPair::from_seed_unchecked(seed)
            .map_err(|e| format!("ed25519 key from seed: {e}"))?;
        let mut pub_bytes = [0u8; 32];
        pub_bytes.copy_from_slice(keypair.public_key().as_ref());
        let mut h = Sha256::new();
        h.update(b"hanzo-node-mldsa65/v1\n");
        h.update(seed);
        let pq_seed: [u8; MLDSA65_SEED_LEN] = h.finalize().into();
        let pq = PqNodeKeypair::from_seed(&pq_seed)?;
        Ok(Self {
            keypair,
            pub_bytes,
            pq,
        })
    }

    /// Generates a fresh random keypair using OS entropy.
    pub fn generate() -> Result<(Self, [u8; 32]), String> {
        let rng = SystemRandom::new();
        let mut seed = [0u8; 32];
        rng.fill(&mut seed)
            .map_err(|_| "system entropy unavailable for keygen".to_string())?;
        let kp = Self::from_seed(&seed)?;
        Ok((kp, seed))
    }

    /// Loads `~/.hanzo/contribute/node.ed25519`, or generates and persists it with mode `0600`.
    pub fn load_or_create(path: &Path) -> Result<Self, String> {
        if path.is_file() {
            let raw = std::fs::read(path)
                .map_err(|e| format!("reading node key {}: {e}", path.display()))?;
            let seed = parse_32byte_seed(&raw, "node.ed25519")?;
            ensure_key_permissions(path);
            return Self::from_seed(&seed);
        }
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent)
                .map_err(|e| format!("creating {}: {e}", parent.display()))?;
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                let _ = std::fs::set_permissions(parent, std::fs::Permissions::from_mode(0o700));
            }
        }
        let (kp, seed) = Self::generate()?;
        write_key_file_0600(path, &seed)?;
        Ok(kp)
    }

    /// Returns the node's deterministic FIPS 204 ML-DSA-65 keypair for PoAI receipts.
    pub fn pq_keypair(&self) -> &PqNodeKeypair {
        &self.pq
    }

    /// 1952-byte FIPS 204 ML-DSA-65 public key bytes.
    pub fn mldsa65_public_key_bytes(&self) -> &[u8] {
        self.pq.public_key_bytes()
    }

    /// 1952-byte FIPS 204 ML-DSA-65 public key in unpadded base64url (wire format for `CommunityNode.public_key`).
    pub fn mldsa65_public_key_base64url(&self) -> String {
        self.pq.public_key_base64url()
    }

    /// 1952-byte FIPS 204 ML-DSA-65 public key in lowercase hex.
    pub fn mldsa65_public_key_hex(&self) -> String {
        self.pq.public_key_hex()
    }

    /// Signs `msg` with FIPS 204 ML-DSA-65, returning raw 3309-byte signature.
    pub fn sign_mldsa65(&self, msg: &[u8]) -> Result<Vec<u8>, String> {
        self.pq.sign(msg)
    }

    /// Signs `msg` with FIPS 204 ML-DSA-65 and encodes as unpadded base64url.
    pub fn sign_mldsa65_base64url(&self, msg: &[u8]) -> Result<String, String> {
        self.pq.sign_base64url(msg)
    }

    pub fn public_key_bytes(&self) -> &[u8; 32] {
        &self.pub_bytes
    }

    /// 32-byte legacy Ed25519 public key in unpadded base64url (for host/settlement identity).
    pub fn public_key_base64url(&self) -> String {
        B64_URL.encode(self.pub_bytes)
    }

    /// 32-byte legacy Ed25519 public key in 64 lowercase hex characters (`ed25519_public_key`).
    pub fn public_key_hex(&self) -> String {
        hex_lower(&self.pub_bytes)
    }

    /// Deterministic node ID matching `hanzoai/cli::host::node_id_for_public_key`.
    pub fn node_id(&self) -> String {
        node_id_for_public_key(self.public_key_bytes())
    }

    /// Signs `msg` with Ed25519 (deterministic RFC 8032), returning raw 64-byte signature
    /// (used only for `hanzo-contribution-v1` policy and relayer/heartbeat transport, NEVER PoAI receipts).
    pub fn sign(&self, msg: &[u8]) -> [u8; 64] {
        let sig = self.keypair.sign(msg);
        let mut out = [0u8; 64];
        out.copy_from_slice(sig.as_ref());
        out
    }

    /// Signs `msg` with Ed25519 and encodes the 64-byte signature as unpadded base64url.
    pub fn sign_base64url(&self, msg: &[u8]) -> String {
        B64_URL.encode(self.sign(msg))
    }
}

fn parse_32byte_seed(raw: &[u8], label: &str) -> Result<[u8; 32], String> {
    if raw.len() == 32 {
        let mut seed = [0u8; 32];
        seed.copy_from_slice(raw);
        return Ok(seed);
    }
    let text = std::str::from_utf8(raw)
        .map_err(|_| format!("{label} must be 32 raw bytes or 64-char hex seed"))?
        .trim();
    let decoded = hex_decode(text)?;
    if decoded.len() != 32 {
        return Err(format!(
            "{label} decoded to {} bytes, expected 32-byte seed",
            decoded.len()
        ));
    }
    let mut seed = [0u8; 32];
    seed.copy_from_slice(&decoded);
    Ok(seed)
}

fn write_key_file_0600(path: &Path, seed: &[u8; 32]) -> Result<(), String> {
    let content = format!("{}\n", hex_lower(seed));
    let tmp = path.with_extension("ed25519.tmp");
    #[cfg(unix)]
    {
        use std::io::Write;
        use std::os::unix::fs::OpenOptionsExt;
        let mut f = std::fs::OpenOptions::new()
            .create(true)
            .truncate(true)
            .write(true)
            .mode(0o600)
            .open(&tmp)
            .map_err(|e| format!("creating {}: {e}", tmp.display()))?;
        f.write_all(content.as_bytes())
            .map_err(|e| format!("writing {}: {e}", tmp.display()))?;
        f.sync_all()
            .map_err(|e| format!("syncing {}: {e}", tmp.display()))?;
    }
    #[cfg(not(unix))]
    {
        std::fs::write(&tmp, content.as_bytes())
            .map_err(|e| format!("writing {}: {e}", tmp.display()))?;
    }
    std::fs::rename(&tmp, path)
        .map_err(|e| format!("renaming {} -> {}: {e}", tmp.display(), path.display()))?;
    ensure_key_permissions(path);
    Ok(())
}

fn ensure_key_permissions(path: &Path) {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600));
    }
    #[cfg(not(unix))]
    {
        let _ = path;
    }
}
