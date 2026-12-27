// Copyright (C) 2026, Hanzo AI, Inc. All rights reserved.
// SPDX-License-Identifier: BSD-3-Clause-Eco

//! Opt-in Zen 8 Open Network contribution policy (`~/.hanzo/contribute/policy.json`),
//! persistent FIPS 204 ML-DSA-65 node signing keypair (`~/.hanzo/contribute/node.mldsa65`, `chmod 600`),
//! and canonical hex / RFC3339Nano utilities.

use super::poai_receipt::{
    derive_mldsa65_node_id, mldsa65_public_key_from_seed, mldsa65_sign_deterministic,
    mldsa65_verify, MLDSA65_PUBKEY_BYTES, MLDSA65_SIG_BYTES,
};
use super::COMMUNITY_SHARE_SCOPE;
use base64::engine::general_purpose::{STANDARD as B64_STD, URL_SAFE_NO_PAD as B64_URL};
use base64::Engine as _;
use ring::rand::{SecureRandom, SystemRandom};
use ring::signature::{UnparsedPublicKey, ED25519};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::fmt;
use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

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
    pub light_verifier: bool,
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
            && !self.light_verifier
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
        let extended = format!(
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
        );
        if self.light_verifier {
            format!("{extended};light_verifier=true")
        } else {
            extended
        }
    }

    /// Verifies the `hanzo-contribution-v1` signature & SHA-256 digest.
    ///
    /// Supports FIPS 204 ML-DSA-65 (1952-byte pubkey, 3309-byte sig) as the primary
    /// post-quantum format and retains compatibility for legacy local CLI policy files
    /// signed with 32-byte Ed25519 keys. (Compute receipts strictly require ML-DSA-65.)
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
        if pub_bytes.len() == MLDSA65_PUBKEY_BYTES {
            mldsa65_verify(&pub_bytes, self.payload_sha256.as_bytes(), &sig_bytes)
                .map_err(|e| format!("invalid ML-DSA-65 signature on contribution policy: {e}"))
        } else if pub_bytes.len() == 32 && sig_bytes.len() == 64 {
            UnparsedPublicKey::new(&ED25519, &pub_bytes)
                .verify(self.payload_sha256.as_bytes(), &sig_bytes)
                .map_err(|_| "invalid Ed25519 signature on contribution policy".to_string())
        } else {
            Err(format!(
                "unsupported contribution policy key/signature lengths ({}/{})",
                pub_bytes.len(),
                sig_bytes.len()
            ))
        }
    }

    /// Strictly fail-closed opt-in check: returns `Ok(())` ONLY when:
    /// - `enabled == true`
    /// - `zen8_beta_opt_in == true || light_verifier == true`
    /// - `share_scope == "network"` (case-insensitive trimmed)
    /// - `consent_granted != Some(false)`
    /// - If any signature field is present, `verify_signature()` succeeds and `consent_granted == Some(true)`.
    ///
    /// Zero-capital Tier 0 light verification (`stake_amount: None | Some(0.0)`) is explicitly permitted.
    pub fn check_network_opt_in(&self) -> Result<(), String> {
        if !self.enabled {
            return Err("policy.enabled is false".to_string());
        }
        if !self.zen8_beta_opt_in && !self.light_verifier {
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
// Persistent FIPS 204 ML-DSA-65 Node Signing Keypair
// ---------------------------------------------------------------------------

pub struct NodeKeypair {
    seed: [u8; 32],
    pub_bytes: [u8; MLDSA65_PUBKEY_BYTES],
}

impl fmt::Debug for NodeKeypair {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("NodeKeypair")
            .field("sig_alg", &"ml-dsa-65")
            .field("node_id", &self.node_id())
            .field("mldsa65_public_key_len", &self.pub_bytes.len())
            .finish()
    }
}

impl NodeKeypair {
    /// Builds a deterministic FIPS 204 ML-DSA-65 keypair from a 32-byte seed (`ξ`).
    pub fn from_seed(seed: &[u8; 32]) -> Result<Self, String> {
        let pub_bytes = mldsa65_public_key_from_seed(seed);
        Ok(Self {
            seed: *seed,
            pub_bytes,
        })
    }

    /// Generates a fresh random FIPS 204 ML-DSA-65 keypair using OS entropy.
    pub fn generate() -> Result<(Self, [u8; 32]), String> {
        let rng = SystemRandom::new();
        let mut seed = [0u8; 32];
        rng.fill(&mut seed)
            .map_err(|_| "system entropy unavailable for ML-DSA-65 keygen".to_string())?;
        let kp = Self::from_seed(&seed)?;
        Ok((kp, seed))
    }

    /// Loads a persistent 32-byte seed file, or generates and persists it with mode `0600`.
    pub fn load_or_create(path: &Path) -> Result<Self, String> {
        if path.is_file() {
            let raw = std::fs::read(path)
                .map_err(|e| format!("reading node key {}: {e}", path.display()))?;
            let seed = parse_seed_32(&raw)?;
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

    pub fn public_key_bytes(&self) -> &[u8; MLDSA65_PUBKEY_BYTES] {
        &self.pub_bytes
    }

    pub(super) fn seed_bytes(&self) -> &[u8; 32] {
        &self.seed
    }

    /// Deterministic 20-byte HIP-0085 EVM sender address (`keccak256(mldsa65_pk)[12..32]`),
    /// matching `lux_evm::pq_tx::derive_pq_address(PqSigScheme::MlDsa65, pk)`.
    pub fn pq_evm_address(&self) -> String {
        let addr = lux_evm::pq_tx::derive_pq_address(
            lux_evm::pq_tx::PqSigScheme::MlDsa65,
            &self.pub_bytes,
        );
        format!("0x{}", hex_lower(addr.as_slice()))
    }

    /// 1952-byte FIPS 204 ML-DSA-65 public key in standard Base64
    /// (exact wire format for Cloud `poaireceipt.ComputeReceipt.PublicKeyB64`).
    pub fn public_key_b64(&self) -> String {
        B64_STD.encode(self.pub_bytes)
    }

    /// 1952-byte FIPS 204 ML-DSA-65 public key in unpadded Base64URL.
    pub fn public_key_base64url(&self) -> String {
        B64_URL.encode(self.pub_bytes)
    }

    /// 1952-byte FIPS 204 ML-DSA-65 public key in lowercase hex.
    pub fn public_key_hex(&self) -> String {
        hex_lower(&self.pub_bytes)
    }

    /// Deterministic node ID matching `poaireceipt.deriveNodeID(pub)` byte-for-byte.
    pub fn node_id(&self) -> String {
        derive_mldsa65_node_id(&self.pub_bytes)
    }

    /// Signs `msg` deterministically with NIST FIPS 204 ML-DSA-65 (empty context `&[]`),
    /// returning the raw 3309-byte signature.
    pub fn sign(&self, msg: &[u8]) -> [u8; MLDSA65_SIG_BYTES] {
        mldsa65_sign_deterministic(&self.seed, msg)
            .expect("deterministic FIPS 204 ML-DSA-65 signing with valid seed")
    }

    /// Signs `msg` with FIPS 204 ML-DSA-65 and encodes as standard Base64
    /// (exact wire format for Cloud `poaireceipt.ComputeReceipt.SignatureB64`).
    pub fn sign_b64(&self, msg: &[u8]) -> String {
        B64_STD.encode(self.sign(msg))
    }

    /// Signs `msg` with FIPS 204 ML-DSA-65 and encodes as unpadded Base64URL.
    pub fn sign_base64url(&self, msg: &[u8]) -> String {
        B64_URL.encode(self.sign(msg))
    }
}

fn parse_seed_32(raw: &[u8]) -> Result<[u8; 32], String> {
    if raw.len() == 32 {
        let mut seed = [0u8; 32];
        seed.copy_from_slice(raw);
        return Ok(seed);
    }
    let text = std::str::from_utf8(raw)
        .map_err(|_| "node key file must be 32 raw bytes or 64-char hex seed".to_string())?
        .trim();
    let decoded = hex_decode(text)?;
    if decoded.len() != 32 {
        return Err(format!(
            "node key file decoded to {} bytes, expected 32-byte seed",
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
