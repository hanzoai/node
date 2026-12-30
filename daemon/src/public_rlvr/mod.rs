// Copyright (C) 2026, Hanzo AI, Inc. All rights reserved.
// SPDX-License-Identifier: BSD-3-Clause-Eco

//! Sandboxed Public RLVR Worker Mode (`public_rlvr`) for `hanzod`.
//!
//! Allows any community member to safely contribute idle GPU/CPU compute to Zen 8 RLVR
//! and earn PoAI credits with strict isolation for both the contributor's host and
//! Hanzo's private infrastructure, maintaining 100% byte-for-byte wire parity with
//! Cloud `apps/rlvr` (`hanzo-rlvr-submit-v2`):
//!
//! - **Hard Policy & Resource Gate:** Reads `~/.hanzo/contribute/policy.json` via
//!   `O_NOFOLLOW | O_NONBLOCK` FD-verified bounded I/O before touching key material.
//!   Enforces `enabled == true`, `consent_granted == Some(true)`, `share_scope == "network"`,
//!   valid FIPS 204 ML-DSA-65 policy signature, constant-time 1952-byte public-key binding
//!   (`subtle::ConstantTimeEq`), valid resource caps, runtime [`ResourceGate`] idle/GPU checks,
//!   and monotonic persisted daily-hour budgeting.
//! - **Strict Public Isolation & SSRF Boundary:** Pulls ONLY declarative verifiable prompts
//!   over HTTPS from `POST {api_base}/v1/rlvr/tasks/lease` and submits signed rollouts to
//!   `POST {api_base}/v1/rlvr/tasks/submit`. Enforces DNS-rebinding-safe custom `ureq::Resolver`
//!   (rejecting RFC1918, loopback, link-local, CGNAT, ULA, `.local`, `.zt`, `%`-encoding,
//!   non-empty path prefixes, and HTTP `3xx` redirects). Hard-rejects ANY unknown JSON field,
//!   non-allowlisted domain, expired RFC3339 lease, wrong `signing_domain`, or `pinned_model_sha`
//!   mismatch.
//! - **Local Loopback Inference Only:** Calls ONLY a local loopback `hanzo-engine`
//!   OpenAI-compatible `/v1/chat/completions` endpoint with a loopback-enforcing custom
//!   `ureq::Resolver`, bounded `max_tokens` (`1..=16384`), budget-clamped timeout, and
//!   zero cloud credentials forwarded.
//! - **Cryptographic ML-DSA-65 Receipt Signing (`hanzo-rlvr-submit-v2`):** Signs the exact
//!   canonical domain-separated payload (empty FIPS 204 context `&[]`, standard padded Base64):
//!   ```text
//!   hanzo-rlvr-submit-v2\n<lease_id>\n<task_id>\n<node_id>\n<model_sha>\n<sha256_hex(final_answer)>\n<sha256_hex(reasoning_trace)>\n<sha256_hex(verifier_witness)>\n<normalized_lowercase_0x_wallet_or_empty>
//!   ```

#[cfg(test)]
mod tests;

use crate::engine::configured_standalone_engine_port;
use crate::network_worker::{
    derive_mldsa65_node_id, hex_decode, hex_lower, mldsa65_verify, ContributionPolicy, NodeKeypair,
    MLDSA65_PUBKEY_BYTES, MLDSA65_SIG_BYTES,
};
use crate::paths;
use base64::engine::general_purpose::STANDARD as B64_STD;
use base64::Engine as _;
use ring::rand::{SecureRandom, SystemRandom};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::fmt;
use std::io::{self, Read};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, ToSocketAddrs};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use subtle::ConstantTimeEq;
use tokio::sync::watch;

/// Canonical production RLVR control-plane origin (strictly HTTPS, public routable IP).
pub const DEFAULT_RLVR_API_BASE: &str = "https://api.hanzo.ai";

/// Default preferred model identifier advertised in `POST /v1/rlvr/tasks/lease`.
pub const DEFAULT_PREFERRED_MODEL_ID: &str = "zenlm/zen8";

/// Exact domain separation header for ML-DSA-65 RLVR v2 submission signatures.
pub const RLVR_SUBMIT_DOMAIN: &str = "hanzo-rlvr-submit-v2";

/// Canonical uppercase signature algorithm identifier matching Cloud `apps/rlvr`.
pub const RLVR_SIG_ALG_MLDSA65: &str = "ML-DSA-65";

/// Canonical RLVR lease endpoint path.
pub const RLVR_LEASE_PATH: &str = "/v1/rlvr/tasks/lease";

/// Canonical RLVR submission endpoint path.
pub const RLVR_SUBMIT_PATH: &str = "/v1/rlvr/tasks/submit";

/// Canonical local loopback OpenAI-compatible inference endpoint path.
pub const LOCAL_CHAT_COMPLETIONS_PATH: &str = "/v1/chat/completions";

/// Canonical community share scope required by policy.
pub const REQUIRED_SHARE_SCOPE: &str = "network";

/// Default upper cap on generated tokens per leased RLVR prompt.
pub const DEFAULT_MAX_TOKENS_CAP: u32 = 4096;

/// Hard ceiling on `--max-tokens` / `max_tokens_cap`.
pub const MAX_TOKENS_HARD_CEILING: u32 = 16_384;

/// Maximum UTF-8 bytes allowed for `final_answer` in `SubmitRolloutIn`.
pub const MAX_FINAL_ANSWER_BYTES: usize = 16_384;

/// Maximum UTF-8 bytes allowed for `reasoning_trace` in `SubmitRolloutIn`.
pub const MAX_REASONING_TRACE_BYTES: usize = 65_536;

/// Minimum UTF-8 bytes required for `reasoning_trace` in `SubmitRolloutIn`.
pub const MIN_REASONING_TRACE_BYTES: usize = 8;

/// Default maximum HTTP response size for RLVR lease/submit responses (256 KiB).
pub const DEFAULT_MAX_RESPONSE_BYTES: usize = 256 * 1024;

/// Default maximum HTTP response size for local loopback inference responses (1 MiB).
pub const DEFAULT_MAX_INFERENCE_RESPONSE_BYTES: usize = 1024 * 1024;

/// Default maximum contribution policy file size on disk (256 KiB).
pub const DEFAULT_MAX_POLICY_BYTES: usize = 256 * 1024;

/// Maximum keypair seed file size on disk (256 bytes).
pub const MAX_KEY_FILE_BYTES: usize = 256;

/// Default maximum prompt bytes accepted in a single leased RLVR task (64 KiB).
pub const DEFAULT_MAX_PROMPT_BYTES: usize = 64 * 1024;

/// Maximum allowed length for canonical identifier fields (`lease_id`, `task_id`, `pinned_model_id`).
pub const MAX_IDENTIFIER_LEN: usize = 128;

/// Minimum remaining daily budget seconds required before leasing a new task.
pub const MIN_VIABLE_BUDGET_SECS: f64 = 5.0;

/// Default timeout for RLVR control-plane HTTP calls.
pub const DEFAULT_API_TIMEOUT: Duration = Duration::from_secs(15);

/// Default timeout for local loopback `hanzo-engine` inference calls.
pub const DEFAULT_INFERENCE_TIMEOUT: Duration = Duration::from_secs(120);

/// Hard ceiling for local inference timeout.
pub const MAX_INFERENCE_TIMEOUT: Duration = Duration::from_secs(600);

/// Default initial backoff delay on `204 No Content` / empty queue.
pub const DEFAULT_BACKOFF_BASE: Duration = Duration::from_secs(2);

/// Default maximum backoff delay on consecutive empty queue / transient errors.
pub const DEFAULT_BACKOFF_MAX: Duration = Duration::from_secs(60);

/// Default GPU utilization cap when `max_gpu_percent` is omitted in policy.
pub const DEFAULT_MAX_GPU_PERCENT: u8 = 5;

const ALLOWED_DOMAINS: &[&str] = &["math", "code", "tool", "reasoning"];

const ALLOWED_EXECUTION_CLASSES: &[&str] = &[
    "rlvr",
    "public_rlvr",
    "public-rlvr",
    "rlvr_rollout",
    "rlvr-rollout",
    "rlvr_rollout_verify",
    "rlvr-rollout-verify",
    "rlvr_verify",
    "rlvr-verify",
    "zen8_rlvr",
    "zen8-rlvr",
    "zen8_evo",
    "zen8-evo",
    "inference",
    "verify",
];

const FORBIDDEN_EXECUTION_CLASSES: &[&str] = &[
    "shell",
    "exec",
    "command",
    "cmd",
    "bash",
    "sh",
    "host",
    "root",
    "zt",
    "zt_tunnel",
    "zt-tunnel",
    "ssh",
    "docker",
    "privileged",
    "blind_holdout",
    "blind-holdout",
];

const SHELL_DIRECTIVE_KEYS: &[&str] = &[
    "command",
    "cmd",
    "shell",
    "bash",
    "sh",
    "script",
    "argv",
    "args",
    "exec",
    "entrypoint",
    "subprocess",
    "env",
    "tools",
    "tool_calls",
    "tool_choice",
    "functions",
    "function_call",
    "code_exec",
    "run",
];

const FILE_PATH_DIRECTIVE_KEYS: &[&str] = &[
    "file",
    "files",
    "path",
    "paths",
    "file_path",
    "filepath",
    "workdir",
    "cwd",
    "mount",
    "mounts",
    "volume",
    "volumes",
    "artifact_path",
    "output_path",
    "input_path",
    "upload_path",
    "read_file",
    "write_file",
    "fs",
];

const ZT_TUNNEL_DIRECTIVE_KEYS: &[&str] = &[
    "zt",
    "zt_endpoint",
    "zt_service",
    "zt_token",
    "zt_tunnel",
    "ziti",
    "tunnel",
    "proxy",
    "callback_url",
    "webhook",
    "ssh",
    "ssh_host",
    "socks",
    "endpoint_url",
    "api_base",
    "engine_url",
    "url",
    "redirect",
];

const FORBIDDEN_PROMPT_MARKERS: &[&str] = &["file://", "zt://", "zap://", "ssh://", ".hanzo.zt"];

// ---------------------------------------------------------------------------
// Error type
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq)]
pub enum PublicRlvrError {
    PolicyMissing(String),
    PolicyRejected(String),
    InvalidApiBase(String),
    InvalidEngineUrl(String),
    InvalidModelSha(String),
    InvalidConfig(String),
    ModelShaMismatch {
        expected: String,
        received: String,
    },
    RejectedPayload(String),
    ResponseTooLarge {
        endpoint: String,
        limit: usize,
    },
    HttpStatus {
        endpoint: String,
        status: u16,
        detail: String,
    },
    Transport(String),
    InferenceFailed(String),
    Crypto(String),
    BudgetExhausted {
        used_secs: f64,
        limit_secs: f64,
    },
    Shutdown,
}

impl fmt::Display for PublicRlvrError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::PolicyMissing(msg) => write!(f, "contribution policy missing: {msg}"),
            Self::PolicyRejected(msg) => write!(f, "contribution policy rejected: {msg}"),
            Self::InvalidApiBase(msg) => write!(f, "invalid RLVR api_base: {msg}"),
            Self::InvalidEngineUrl(msg) => write!(f, "invalid local engine_url: {msg}"),
            Self::InvalidModelSha(msg) => write!(f, "invalid model_sha: {msg}"),
            Self::InvalidConfig(msg) => write!(f, "invalid public RLVR config: {msg}"),
            Self::ModelShaMismatch { expected, received } => {
                write!(f, "model_sha mismatch: expected {expected}, got {received}")
            }
            Self::RejectedPayload(msg) => write!(f, "leased RLVR payload rejected: {msg}"),
            Self::ResponseTooLarge { endpoint, limit } => {
                write!(
                    f,
                    "response from {endpoint} exceeded max limit of {limit} bytes"
                )
            }
            Self::HttpStatus {
                endpoint,
                status,
                detail,
            } => write!(f, "HTTP {status} from {endpoint}: {detail}"),
            Self::Transport(msg) => write!(f, "transport error: {msg}"),
            Self::InferenceFailed(msg) => write!(f, "local inference error: {msg}"),
            Self::Crypto(msg) => write!(f, "ML-DSA-65 crypto error: {msg}"),
            Self::BudgetExhausted {
                used_secs,
                limit_secs,
            } => write!(
                f,
                "daily contribution budget exhausted ({used_secs:.1}s / {limit_secs:.1}s)"
            ),
            Self::Shutdown => write!(f, "public RLVR worker shut down"),
        }
    }
}

impl std::error::Error for PublicRlvrError {}

// ---------------------------------------------------------------------------
// Shutdown token (CancellationToken-equivalent over tokio::sync::watch)
// ---------------------------------------------------------------------------

/// Cooperative cancellation token for instant graceful shutdown.
#[derive(Clone)]
pub struct ShutdownToken {
    tx: Arc<watch::Sender<bool>>,
    rx: watch::Receiver<bool>,
}

impl Default for ShutdownToken {
    fn default() -> Self {
        Self::new()
    }
}

impl fmt::Debug for ShutdownToken {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ShutdownToken")
            .field("cancelled", &self.is_cancelled())
            .finish()
    }
}

impl ShutdownToken {
    pub fn new() -> Self {
        let (tx, rx) = watch::channel(false);
        Self {
            tx: Arc::new(tx),
            rx,
        }
    }

    pub fn cancel(&self) {
        let _ = self.tx.send(true);
    }

    pub fn is_cancelled(&self) -> bool {
        *self.rx.borrow()
    }

    pub async fn cancelled(&self) {
        let mut rx = self.rx.clone();
        if *rx.borrow_and_update() {
            return;
        }
        while rx.changed().await.is_ok() {
            if *rx.borrow() {
                return;
            }
        }
    }
}

// ---------------------------------------------------------------------------
// Normalization & Strict Field Validators (SHA-256, Wallet, Model ID, RFC3339)
// ---------------------------------------------------------------------------

/// Normalizes a 32-byte SHA-256 hex digest (optional `0x` prefix) to 64 lowercase hex chars.
pub fn normalize_model_sha(raw: &str) -> Result<String, PublicRlvrError> {
    let trimmed = raw.trim();
    let stripped = trimmed
        .strip_prefix("0x")
        .or_else(|| trimmed.strip_prefix("0X"))
        .unwrap_or(trimmed);
    let lower = stripped.to_ascii_lowercase();
    if lower.len() != 64 {
        return Err(PublicRlvrError::InvalidModelSha(format!(
            "expected 64 hex chars, got {}",
            lower.len()
        )));
    }
    hex_decode(&lower).map_err(PublicRlvrError::InvalidModelSha)?;
    Ok(lower)
}

/// Validates and normalizes an optional EVM wallet address (`0x` + 40 lowercase hex chars,
/// rejecting the all-zero address).
pub fn normalize_wallet_address(raw: &str) -> Result<String, PublicRlvrError> {
    let trimmed = raw.trim();
    let hex_part = trimmed
        .strip_prefix("0x")
        .or_else(|| trimmed.strip_prefix("0X"))
        .ok_or_else(|| {
            PublicRlvrError::InvalidConfig(format!(
                "wallet_address must start with 0x (got {trimmed:?})"
            ))
        })?;
    if hex_part.len() != 40 {
        return Err(PublicRlvrError::InvalidConfig(format!(
            "wallet_address must be 20 bytes (40 hex chars after 0x), got {}",
            hex_part.len()
        )));
    }
    let decoded = hex_decode(hex_part).map_err(|e| {
        PublicRlvrError::InvalidConfig(format!("wallet_address invalid hex: {e}"))
    })?;
    if decoded.iter().all(|&b| b == 0) {
        return Err(PublicRlvrError::InvalidConfig(
            "wallet_address must not be the zero address".to_string(),
        ));
    }
    Ok(format!("0x{}", hex_part.to_ascii_lowercase()))
}

/// Validates a model identifier of safe form `<org>/<model>` (at most one `/`, no `..`,
/// no leading/trailing `/`, no `\`, ASCII alphanumeric + `-._`).
pub fn validate_pinned_model_id(field: &str, raw: &str) -> Result<String, PublicRlvrError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(PublicRlvrError::RejectedPayload(format!(
            "{field} must not be empty"
        )));
    }
    if trimmed.len() > MAX_IDENTIFIER_LEN {
        return Err(PublicRlvrError::RejectedPayload(format!(
            "{field} exceeds {MAX_IDENTIFIER_LEN} bytes"
        )));
    }
    if trimmed.starts_with('/')
        || trimmed.ends_with('/')
        || trimmed.contains("..")
        || trimmed.contains('\\')
        || trimmed.contains("://")
    {
        return Err(PublicRlvrError::RejectedPayload(format!(
            "{field} contains forbidden path or URI syntax: {trimmed:?}"
        )));
    }
    let slash_count = trimmed.bytes().filter(|&b| b == b'/').count();
    if slash_count > 1 {
        return Err(PublicRlvrError::RejectedPayload(format!(
            "{field} must contain at most one '/' (<org>/<model>): {trimmed:?}"
        )));
    }
    let lower = trimmed.to_ascii_lowercase();
    if lower.ends_with(".zt") || lower.contains(".hanzo.zt") {
        return Err(PublicRlvrError::RejectedPayload(format!(
            "{field} must not reference a ZT host: {trimmed:?}"
        )));
    }
    for segment in trimmed.split('/') {
        if segment.is_empty()
            || segment == "."
            || !segment
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
        {
            return Err(PublicRlvrError::RejectedPayload(format!(
                "{field} contains disallowed characters: {trimmed:?}"
            )));
        }
    }
    Ok(trimmed.to_string())
}

/// Validates a declarative RLVR domain strictly in `math | code | tool | reasoning`.
pub fn validate_rlvr_domain(raw: &str) -> Result<String, PublicRlvrError> {
    let norm = raw.trim().to_ascii_lowercase();
    if !ALLOWED_DOMAINS.contains(&norm.as_str()) {
        return Err(PublicRlvrError::RejectedPayload(format!(
            "domain {raw:?} is forbidden; expected one of math|code|tool|reasoning"
        )));
    }
    Ok(norm)
}

/// Pure-Rust RFC 3339 timestamp parser returning Unix epoch seconds.
pub fn parse_rfc3339_to_unix_secs(raw: &str) -> Result<i64, PublicRlvrError> {
    let s = raw.trim();
    // Minimum form: YYYY-MM-DDTHH:MM:SSZ (20 bytes)
    if s.len() < 20 || !s.is_ascii() {
        return Err(PublicRlvrError::RejectedPayload(format!(
            "invalid RFC3339 timestamp: {raw:?}"
        )));
    }
    let b = s.as_bytes();
    if b[4] != b'-'
        || b[7] != b'-'
        || !matches!(b[10], b'T' | b't' | b' ')
        || b[13] != b':'
        || b[16] != b':'
    {
        return Err(PublicRlvrError::RejectedPayload(format!(
            "malformed RFC3339 timestamp: {raw:?}"
        )));
    }
    let parse_u = |slice: &str| -> Result<i64, PublicRlvrError> {
        if !slice.bytes().all(|c| c.is_ascii_digit()) {
            return Err(PublicRlvrError::RejectedPayload(format!(
                "non-digit in RFC3339 timestamp: {raw:?}"
            )));
        }
        slice.parse::<i64>().map_err(|_| {
            PublicRlvrError::RejectedPayload(format!("invalid integer in RFC3339: {raw:?}"))
        })
    };
    let year = parse_u(&s[0..4])?;
    let month = parse_u(&s[5..7])?;
    let day = parse_u(&s[8..10])?;
    let hour = parse_u(&s[11..13])?;
    let minute = parse_u(&s[14..16])?;
    let second = parse_u(&s[17..19])?;

    if !(1..=12).contains(&month)
        || !(0..=23).contains(&hour)
        || !(0..=59).contains(&minute)
        || !(0..=59).contains(&second)
    {
        return Err(PublicRlvrError::RejectedPayload(format!(
            "out-of-range field in RFC3339 timestamp: {raw:?}"
        )));
    }
    let is_leap = (year % 4 == 0 && year % 100 != 0) || (year % 400 == 0);
    let max_day = match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 if is_leap => 29,
        2 => 28,
        _ => unreachable!(),
    };
    if !(1..=max_day).contains(&day) {
        return Err(PublicRlvrError::RejectedPayload(format!(
            "invalid calendar day in RFC3339 timestamp: {raw:?}"
        )));
    }

    let mut rest = &s[19..];
    if let Some(after_dot) = rest.strip_prefix('.') {
        let frac_len = after_dot
            .bytes()
            .take_while(|c| c.is_ascii_digit())
            .count();
        if frac_len == 0 || frac_len > 9 {
            return Err(PublicRlvrError::RejectedPayload(format!(
                "invalid fractional seconds in RFC3339 timestamp: {raw:?}"
            )));
        }
        rest = &after_dot[frac_len..];
    }

    let tz_offset_secs: i64 = if rest == "Z" || rest == "z" {
        0
    } else if rest.len() == 6
        && matches!(rest.as_bytes()[0], b'+' | b'-')
        && rest.as_bytes()[3] == b':'
    {
        let sign = if rest.as_bytes()[0] == b'+' { 1 } else { -1 };
        let tz_h = parse_u(&rest[1..3])?;
        let tz_m = parse_u(&rest[4..6])?;
        if tz_h > 23 || tz_m > 59 {
            return Err(PublicRlvrError::RejectedPayload(format!(
                "out-of-range timezone offset in RFC3339 timestamp: {raw:?}"
            )));
        }
        sign * (tz_h * 3600 + tz_m * 60)
    } else {
        return Err(PublicRlvrError::RejectedPayload(format!(
            "missing or invalid timezone suffix in RFC3339 timestamp: {raw:?}"
        )));
    };

    // Howard Hinnant's days-from-civil algorithm (exact for proleptic Gregorian calendar).
    let y = if month <= 2 { year - 1 } else { year };
    let era = y.div_euclid(400);
    let yoe = y.rem_euclid(400);
    let m_adj = if month > 2 { month - 3 } else { month + 9 };
    let doy = (153 * m_adj + 2) / 5 + day - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    let days_since_epoch = era * 146_097 + doe - 719_468;

    let unix_secs = days_since_epoch
        .checked_mul(86_400)
        .and_then(|d| d.checked_add(hour * 3600 + minute * 60 + second))
        .and_then(|t| t.checked_sub(tz_offset_secs))
        .ok_or_else(|| {
            PublicRlvrError::RejectedPayload(format!("RFC3339 timestamp overflow: {raw:?}"))
        })?;
    Ok(unix_secs)
}

// ---------------------------------------------------------------------------
// URL, SSRF & DNS-Rebinding Protection
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq)]
struct ParsedStrictUrl {
    scheme: String,
    host: String,
    normalized: String,
}

fn is_strict_loopback_host(host: &str) -> bool {
    host == "127.0.0.1" || host.eq_ignore_ascii_case("localhost") || host == "[::1]"
}

fn is_zt_host(host: &str) -> bool {
    let lower = host.to_ascii_lowercase();
    lower == "zt" || lower.ends_with(".zt")
}

fn is_mdns_or_local_host(host: &str) -> bool {
    let lower = host.to_ascii_lowercase();
    lower == "localhost"
        || lower.ends_with(".localhost")
        || lower == "local"
        || lower.ends_with(".local")
        || lower.ends_with(".internal")
}

/// Returns `true` iff `ip` is globally publicly routable (rejects loopback, RFC1918,
/// link-local `169.254.0.0/16`, CGNAT `100.64.0.0/10`, ULA `fc00::/7`, unspecified,
/// multicast, broadcast, benchmark/reserved, and IPv4-mapped private IPv6 addresses).
pub fn is_public_routable_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => is_public_routable_v4(v4),
        IpAddr::V6(v6) => {
            if let Some(mapped_v4) = v6.to_ipv4_mapped() {
                return is_public_routable_v4(mapped_v4);
            }
            if v6.is_loopback() || v6.is_unspecified() || v6.is_multicast() {
                return false;
            }
            let seg0 = v6.segments()[0];
            // ULA fc00::/7
            if (seg0 & 0xfe00) == 0xfc00 {
                return false;
            }
            // Link-local fe80::/10
            if (seg0 & 0xffc0) == 0xfe80 {
                return false;
            }
            // Deprecated site-local fec0::/10
            if (seg0 & 0xffc0) == 0xfec0 {
                return false;
            }
            true
        }
    }
}

fn is_public_routable_v4(v4: Ipv4Addr) -> bool {
    let [a, b, _, _] = v4.octets();
    if v4.is_private()
        || v4.is_loopback()
        || v4.is_link_local()
        || v4.is_broadcast()
        || v4.is_documentation()
        || v4.is_unspecified()
        || v4.is_multicast()
    {
        return false;
    }
    // 0.0.0.0/8 ("this network")
    if a == 0 {
        return false;
    }
    // CGNAT / Shared Address Space 100.64.0.0/10
    if a == 100 && (64..=127).contains(&b) {
        return false;
    }
    // Benchmarking 198.18.0.0/15
    if a == 198 && (b == 18 || b == 19) {
        return false;
    }
    // Reserved / Future use 240.0.0.0/4
    if a >= 240 {
        return false;
    }
    true
}

fn parse_strict_url(raw: &str) -> Result<ParsedStrictUrl, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err("URL must not be empty".to_string());
    }
    if trimmed.len() > 512 {
        return Err("URL exceeds 512 byte safety bound".to_string());
    }
    if trimmed.bytes().any(|b| b <= 0x20 || b == 0x7f) {
        return Err("URL must not contain whitespace or control characters".to_string());
    }
    if trimmed.contains('@')
        || trimmed.contains('?')
        || trimmed.contains('#')
        || trimmed.contains('\\')
        || trimmed.contains('%')
        || trimmed.contains("..")
    {
        return Err(
            "URL must not contain userinfo (@), query (?), fragment (#), percent-encoding (%), backslash, or '..'"
                .to_string(),
        );
    }
    let Some((scheme_raw, rest)) = trimmed.split_once("://") else {
        return Err("URL missing scheme://".to_string());
    };
    let scheme = scheme_raw.to_ascii_lowercase();
    let (authority, path) = match rest.find('/') {
        Some(idx) => (&rest[..idx], &rest[idx..]),
        None => (rest, ""),
    };
    if !path.is_empty() && path != "/" {
        return Err(format!(
            "non-empty path prefix {path:?} is forbidden in base URL"
        ));
    }
    if authority.is_empty() {
        return Err("URL missing host authority".to_string());
    }
    let host = if authority.starts_with('[') {
        let Some(end_bracket) = authority.find(']') else {
            return Err("unclosed IPv6 literal in URL".to_string());
        };
        let ip_inner = &authority[1..end_bracket];
        let parsed_ip: Ipv6Addr = ip_inner
            .parse()
            .map_err(|_| format!("invalid IPv6 host literal [{ip_inner}]"))?;
        let after = &authority[end_bracket + 1..];
        if !after.is_empty() {
            let Some(port_str) = after.strip_prefix(':') else {
                return Err("malformed port after IPv6 literal".to_string());
            };
            let port: u16 = port_str
                .parse()
                .map_err(|_| format!("invalid port {port_str:?}"))?;
            if port == 0 {
                return Err("port 0 is forbidden".to_string());
            }
        }
        format!("[{parsed_ip}]")
    } else {
        let mut parts = authority.split(':');
        let host_part = parts.next().unwrap_or("");
        let port_part = parts.next();
        if parts.next().is_some() {
            return Err("multiple ':' in authority".to_string());
        }
        if let Some(p) = port_part {
            let port: u16 = p.parse().map_err(|_| format!("invalid port {p:?}"))?;
            if port == 0 {
                return Err("port 0 is forbidden".to_string());
            }
        }
        if host_part.is_empty()
            || host_part.starts_with('.')
            || host_part.ends_with('.')
            || host_part.contains("..")
            || !host_part
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'-')
        {
            return Err(format!("invalid hostname {host_part:?}"));
        }
        host_part.to_ascii_lowercase()
    };

    if is_zt_host(&host) {
        return Err(format!(
            "ZT host {host:?} is forbidden in sandboxed public RLVR mode"
        ));
    }
    let normalized = format!("{scheme}://{authority}");
    Ok(ParsedStrictUrl {
        scheme,
        host,
        normalized,
    })
}

fn parse_host_as_ip(host: &str) -> Option<IpAddr> {
    if host.starts_with('[') && host.ends_with(']') {
        host[1..host.len() - 1].parse::<Ipv6Addr>().ok().map(IpAddr::V6)
    } else {
        host.parse::<Ipv4Addr>().ok().map(IpAddr::V4)
    }
}

/// Validates the public RLVR control-plane `api_base`.
///
/// In production (`allow_loopback_http == false`):
/// - Strictly requires `https://`
/// - Rejects non-empty path prefixes, `%`-encoding, userinfo, query, fragment, control chars
/// - Rejects `.zt`, `.local`, `.localhost`, `localhost`, and ALL non-public IP literals
///   (RFC1918, loopback, link-local `169.254.0.0/16`, CGNAT `100.64.0.0/10`, ULA `fc00::/7`, etc.)
/// - Runtime HTTP calls additionally enforce [`is_public_routable_ip`] at DNS resolution time
///   via a custom `ureq::Resolver` to defeat DNS rebinding.
pub fn validate_api_base(raw: &str, allow_loopback_http: bool) -> Result<String, PublicRlvrError> {
    let parsed = parse_strict_url(raw).map_err(PublicRlvrError::InvalidApiBase)?;
    match parsed.scheme.as_str() {
        "https" => {
            if !allow_loopback_http {
                if is_mdns_or_local_host(&parsed.host) {
                    return Err(PublicRlvrError::InvalidApiBase(format!(
                        "local/mDNS host {:?} is forbidden for public RLVR api_base",
                        parsed.host
                    )));
                }
                if let Some(ip) = parse_host_as_ip(&parsed.host) {
                    if !is_public_routable_ip(ip) {
                        return Err(PublicRlvrError::InvalidApiBase(format!(
                            "non-public IP literal {ip} is forbidden for public RLVR api_base"
                        )));
                    }
                }
                // Reject decimal/hex/octal obfuscated integer IP literals like `2130706433` or `0x7f000001`.
                if parsed.host.bytes().all(|b| b.is_ascii_digit())
                    || parsed.host.starts_with("0x")
                {
                    return Err(PublicRlvrError::InvalidApiBase(format!(
                        "numeric/hex obfuscated host {:?} is forbidden",
                        parsed.host
                    )));
                }
            }
            Ok(parsed.normalized)
        }
        "http" if allow_loopback_http && is_strict_loopback_host(&parsed.host) => {
            Ok(parsed.normalized)
        }
        "http" => Err(PublicRlvrError::InvalidApiBase(format!(
            "plain http:// is forbidden for public RLVR api_base (got host {:?})",
            parsed.host
        ))),
        other => Err(PublicRlvrError::InvalidApiBase(format!(
            "unsupported scheme {other:?}; https:// is required"
        ))),
    }
}

/// Validates the local `hanzo-engine` inference base URL.
///
/// Unconditionally requires strict loopback (`127.0.0.1`, `[::1]`, or `localhost`),
/// rejects non-empty path prefixes and `%`-encoding, and runtime calls additionally
/// enforce `addr.ip().is_loopback()` at connect time via a custom `ureq::Resolver`.
pub fn validate_engine_url(raw: &str) -> Result<String, PublicRlvrError> {
    let parsed = parse_strict_url(raw).map_err(PublicRlvrError::InvalidEngineUrl)?;
    if parsed.scheme != "http" && parsed.scheme != "https" {
        return Err(PublicRlvrError::InvalidEngineUrl(format!(
            "unsupported scheme {:?}; http:// or https:// required",
            parsed.scheme
        )));
    }
    if !is_strict_loopback_host(&parsed.host) {
        return Err(PublicRlvrError::InvalidEngineUrl(format!(
            "non-loopback inference host {:?} is forbidden in public RLVR mode; only 127.0.0.1, [::1], or localhost allowed",
            parsed.host
        )));
    }
    Ok(parsed.normalized)
}

/// Pooled HTTP agent with redirects disabled and a DNS-rebinding-proof custom resolver
/// that rejects ANY resolved IP failing [`is_public_routable_ip`].
fn public_api_http_agent() -> &'static ureq::Agent {
    static AGENT: OnceLock<ureq::Agent> = OnceLock::new();
    AGENT.get_or_init(|| {
        ureq::AgentBuilder::new()
            .redirects(0)
            .max_idle_connections(8)
            .max_idle_connections_per_host(4)
            .timeout_connect(Duration::from_secs(5))
            .timeout(DEFAULT_API_TIMEOUT)
            .resolver(|netloc: &str| -> io::Result<Vec<SocketAddr>> {
                let addrs: Vec<SocketAddr> = netloc.to_socket_addrs()?.collect();
                if addrs.is_empty() {
                    return Err(io::Error::new(
                        io::ErrorKind::NotFound,
                        format!("DNS resolution returned no addresses for {netloc}"),
                    ));
                }
                for addr in &addrs {
                    if !is_public_routable_ip(addr.ip()) {
                        return Err(io::Error::new(
                            io::ErrorKind::PermissionDenied,
                            format!(
                                "SSRF guard: {netloc} resolved to non-public IP {}",
                                addr.ip()
                            ),
                        ));
                    }
                }
                Ok(addrs)
            })
            .build()
    })
}

/// Pooled HTTP agent with redirects disabled and a DNS-rebinding-proof custom resolver
/// that accepts ONLY resolved loopback addresses (`addr.ip().is_loopback()`).
fn loopback_http_agent() -> &'static ureq::Agent {
    static AGENT: OnceLock<ureq::Agent> = OnceLock::new();
    AGENT.get_or_init(|| {
        ureq::AgentBuilder::new()
            .redirects(0)
            .max_idle_connections(8)
            .max_idle_connections_per_host(4)
            .timeout_connect(Duration::from_secs(5))
            .timeout(DEFAULT_INFERENCE_TIMEOUT)
            .resolver(|netloc: &str| -> io::Result<Vec<SocketAddr>> {
                let addrs: Vec<SocketAddr> = netloc.to_socket_addrs()?.collect();
                if addrs.is_empty() {
                    return Err(io::Error::new(
                        io::ErrorKind::NotFound,
                        format!("loopback resolution returned no addresses for {netloc}"),
                    ));
                }
                for addr in &addrs {
                    if !addr.ip().is_loopback() {
                        return Err(io::Error::new(
                            io::ErrorKind::PermissionDenied,
                            format!(
                                "loopback guard: {netloc} resolved to non-loopback IP {}",
                                addr.ip()
                            ),
                        ));
                    }
                }
                Ok(addrs)
            })
            .build()
    })
}

// ---------------------------------------------------------------------------
// Symlink-Safe Bounded File I/O (`O_NOFOLLOW | O_NONBLOCK` + FD Metadata)
// ---------------------------------------------------------------------------

fn read_regular_file_bounded(
    path: &Path,
    max_bytes: usize,
) -> Result<Vec<u8>, io::Error> {
    let mut opts = std::fs::OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    }
    let file = opts.open(path)?;
    let meta = file.metadata()?;
    if !meta.is_file() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("{} is not a regular file", path.display()),
        ));
    }
    if meta.len() > max_bytes as u64 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("{} exceeds max limit of {max_bytes} bytes", path.display()),
        ));
    }
    let mut buf = Vec::with_capacity((meta.len() as usize).min(max_bytes));
    file.take((max_bytes as u64).saturating_add(1))
        .read_to_end(&mut buf)?;
    if buf.len() > max_bytes {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("{} exceeded max limit of {max_bytes} bytes", path.display()),
        ));
    }
    Ok(buf)
}

/// Loads `~/.hanzo/contribute/policy.json` with symlink/TOCTOU protection and a hard byte cap.
pub fn load_policy_bounded(
    path: &Path,
    max_bytes: usize,
) -> Result<ContributionPolicy, PublicRlvrError> {
    let buf = read_regular_file_bounded(path, max_bytes).map_err(|e| match e.kind() {
        io::ErrorKind::NotFound => {
            PublicRlvrError::PolicyMissing(format!("policy file absent: {}", path.display()))
        }
        _ => PublicRlvrError::PolicyRejected(format!("reading {}: {e}", path.display())),
    })?;
    serde_json::from_slice(&buf)
        .map_err(|e| PublicRlvrError::PolicyRejected(format!("parsing {}: {e}", path.display())))
}

/// Loads an EXISTING persistent 32-byte ML-DSA-65 seed file without creating one if missing.
pub fn load_existing_keypair_bounded(path: &Path) -> Result<NodeKeypair, PublicRlvrError> {
    let raw = read_regular_file_bounded(path, MAX_KEY_FILE_BYTES).map_err(|e| {
        PublicRlvrError::Crypto(format!(
            "ML-DSA-65 node keypair unavailable at {} (run `hanzo contribute enable` first): {e}",
            path.display()
        ))
    })?;
    let seed: [u8; 32] = if raw.len() == 32 {
        let mut s = [0u8; 32];
        s.copy_from_slice(&raw);
        s
    } else {
        let text = std::str::from_utf8(&raw)
            .map_err(|_| {
                PublicRlvrError::Crypto(
                    "node key file must be 32 raw bytes or 64-char hex seed".to_string(),
                )
            })?
            .trim();
        let decoded = hex_decode(text).map_err(PublicRlvrError::Crypto)?;
        if decoded.len() != 32 {
            return Err(PublicRlvrError::Crypto(format!(
                "node key file decoded to {} bytes, expected 32-byte seed",
                decoded.len()
            )));
        }
        let mut s = [0u8; 32];
        s.copy_from_slice(&decoded);
        s
    };
    NodeKeypair::from_seed(&seed).map_err(PublicRlvrError::Crypto)
}

// ---------------------------------------------------------------------------
// Hard Policy & Resource Gate
// ---------------------------------------------------------------------------

/// Verified resource limits extracted from a valid ML-DSA-65-signed `ContributionPolicy`.
#[derive(Debug, Clone, PartialEq)]
pub struct ValidatedResourcePolicy {
    pub node_id: String,
    pub max_gpu_percent: u8,
    pub max_cpu_cores: Option<usize>,
    pub max_memory_gb: Option<u32>,
    pub hours_per_day: f64,
    pub daily_budget_secs: f64,
    pub when_idle_only: bool,
    pub execution_classes: Vec<String>,
}

/// Strictly validates an ML-DSA-65-signed `hanzo contribute` policy for Public RLVR Mode.
///
/// Fail-closed invariants:
/// - `enabled == true`
/// - `consent_granted == Some(true)`
/// - `share_scope` is `"network"` (case-insensitive trimmed)
/// - Valid FIPS 204 ML-DSA-65 signature (`verify_signature()` succeeds unconditionally)
/// - Full 1952-byte constant-time (`subtle::ConstantTimeEq`) equality between
///   `policy.public_key_b64` and `keypair.public_key_bytes()`
/// - `policy.node_id == keypair.node_id()`
/// - Valid non-zero `max_gpu_percent` (`1..=100`), `max_cpu_cores` (`>= 1`),
///   `max_memory_gb` (`>= 1`), `hours_per_day` (`0.0 < h <= 24.0`)
/// - `execution_classes` contains no forbidden classes and (when non-empty) includes
///   at least one public RLVR / inference class.
pub fn validate_public_rlvr_policy(
    policy: &ContributionPolicy,
    keypair: &NodeKeypair,
) -> Result<ValidatedResourcePolicy, PublicRlvrError> {
    if !policy.enabled {
        return Err(PublicRlvrError::PolicyRejected(
            "policy.enabled is false; run `hanzo contribute enable` first".to_string(),
        ));
    }
    if policy.consent_granted != Some(true) {
        return Err(PublicRlvrError::PolicyRejected(
            "policy.consent_granted must be explicitly true".to_string(),
        ));
    }
    if !policy
        .share_scope
        .trim()
        .eq_ignore_ascii_case(REQUIRED_SHARE_SCOPE)
    {
        return Err(PublicRlvrError::PolicyRejected(format!(
            "policy.share_scope must be {REQUIRED_SHARE_SCOPE:?} (got {:?})",
            policy.share_scope
        )));
    }
    policy.verify_signature().map_err(|e| {
        PublicRlvrError::PolicyRejected(format!("ML-DSA-65 policy check failed: {e}"))
    })?;

    // Full 1952-byte constant-time public key binding (prevents 64-bit node_id prefix collision).
    let policy_pk = B64_STD
        .decode(policy.public_key_b64.trim())
        .map_err(|e| PublicRlvrError::PolicyRejected(format!("invalid public_key_b64: {e}")))?;
    if policy_pk.len() != MLDSA65_PUBKEY_BYTES
        || !bool::from(policy_pk.as_slice().ct_eq(keypair.public_key_bytes()))
    {
        return Err(PublicRlvrError::PolicyRejected(
            "policy public_key_b64 does not match local 1952-byte ML-DSA-65 public key".to_string(),
        ));
    }

    let local_node_id = keypair.node_id();
    if policy.node_id != local_node_id {
        return Err(PublicRlvrError::PolicyRejected(format!(
            "policy node_id {:?} does not match local ML-DSA-65 keypair node_id {local_node_id:?}",
            policy.node_id
        )));
    }

    let max_gpu_percent = match policy.max_gpu_percent {
        Some(0) => {
            return Err(PublicRlvrError::PolicyRejected(
                "policy.max_gpu_percent must be between 1 and 100 (got 0)".to_string(),
            ));
        }
        Some(p) if p > 100 => {
            return Err(PublicRlvrError::PolicyRejected(format!(
                "policy.max_gpu_percent must be <= 100 (got {p})"
            )));
        }
        Some(p) => p,
        None => DEFAULT_MAX_GPU_PERCENT,
    };

    if let Some(0) = policy.max_cpu_cores {
        return Err(PublicRlvrError::PolicyRejected(
            "policy.max_cpu_cores must be >= 1 (got 0)".to_string(),
        ));
    }

    if let Some(0) = policy.max_memory_gb {
        return Err(PublicRlvrError::PolicyRejected(
            "policy.max_memory_gb must be >= 1 (got 0)".to_string(),
        ));
    }

    let hours_per_day = match policy.hours_per_day {
        Some(h) if !h.is_finite() || h <= 0.0 || h > 24.0 => {
            return Err(PublicRlvrError::PolicyRejected(format!(
                "policy.hours_per_day must be finite in (0, 24] (got {h})"
            )));
        }
        Some(h) => h,
        None => 24.0,
    };

    let mut normalized_classes = Vec::new();
    let mut has_rlvr_class = false;
    for raw_class in &policy.execution_classes {
        let cls = raw_class.trim().to_ascii_lowercase();
        if cls.is_empty() {
            continue;
        }
        if FORBIDDEN_EXECUTION_CLASSES.contains(&cls.as_str()) {
            return Err(PublicRlvrError::PolicyRejected(format!(
                "forbidden execution class {cls:?} in public RLVR policy"
            )));
        }
        if ALLOWED_EXECUTION_CLASSES.contains(&cls.as_str()) {
            has_rlvr_class = true;
        }
        normalized_classes.push(cls);
    }
    if !normalized_classes.is_empty() && !has_rlvr_class {
        return Err(PublicRlvrError::PolicyRejected(format!(
            "policy.execution_classes {:?} does not permit public RLVR workloads",
            policy.execution_classes
        )));
    }
    if normalized_classes.is_empty() {
        normalized_classes.push("public_rlvr".to_string());
    }

    Ok(ValidatedResourcePolicy {
        node_id: local_node_id,
        max_gpu_percent,
        max_cpu_cores: policy.max_cpu_cores,
        max_memory_gb: policy.max_memory_gb,
        hours_per_day,
        daily_budget_secs: hours_per_day * 3600.0,
        when_idle_only: policy.effective_when_idle_only(),
        execution_classes: normalized_classes,
    })
}

// ---------------------------------------------------------------------------
// Runtime Resource & Idle Gate (P1-1)
// ---------------------------------------------------------------------------

/// Live snapshot of local host utilization and idle state sampled before leasing.
#[derive(Debug, Clone, PartialEq)]
pub struct ResourceSnapshot {
    pub gpu_util_pct: Option<f64>,
    pub host_idle: bool,
    pub busy_reason: Option<String>,
}

/// Injectable runtime resource & idle gate checked before leasing any public RLVR task.
pub trait ResourceGate: Send + Sync {
    fn sample(&self) -> ResourceSnapshot;
}

/// Default host resource gate: checks external GPU lock (`~/.hanzo/research/controller/gpu.lock`)
/// and samples `nvidia-smi` GPU utilization when present.
pub struct HostResourceGate {
    gpu_lock_path: PathBuf,
}

impl Default for HostResourceGate {
    fn default() -> Self {
        let gpu_lock_path = dirs::home_dir()
            .unwrap_or_else(|| PathBuf::from("."))
            .join(".hanzo")
            .join("research")
            .join("controller")
            .join("gpu.lock");
        Self { gpu_lock_path }
    }
}

impl HostResourceGate {
    fn gpu_lock_held(&self) -> bool {
        #[cfg(unix)]
        {
            use std::os::unix::io::AsRawFd;
            if !self.gpu_lock_path.is_file() {
                return false;
            }
            let Ok(f) = std::fs::OpenOptions::new()
                .read(true)
                .write(true)
                .open(&self.gpu_lock_path)
            else {
                return false;
            };
            let rc = unsafe { libc::flock(f.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) };
            if rc == 0 {
                unsafe {
                    libc::flock(f.as_raw_fd(), libc::LOCK_UN);
                }
                false
            } else {
                true
            }
        }
        #[cfg(not(unix))]
        {
            false
        }
    }

    fn sample_nvidia_gpu_util() -> Option<f64> {
        let out = std::process::Command::new("nvidia-smi")
            .args([
                "--query-gpu=utilization.gpu",
                "--format=csv,noheader,nounits",
            ])
            .output()
            .ok()
            .filter(|o| o.status.success())?;
        String::from_utf8_lossy(&out.stdout)
            .lines()
            .filter_map(|l| l.trim().parse::<f64>().ok())
            .filter(|v| v.is_finite() && *v >= 0.0)
            .fold(None, |acc: Option<f64>, v| {
                Some(acc.map_or(v, |m| m.max(v)))
            })
    }
}

impl ResourceGate for HostResourceGate {
    fn sample(&self) -> ResourceSnapshot {
        if self.gpu_lock_held() {
            return ResourceSnapshot {
                gpu_util_pct: None,
                host_idle: false,
                busy_reason: Some("local_gpu_lock_held".to_string()),
            };
        }
        let gpu_util_pct = Self::sample_nvidia_gpu_util();
        ResourceSnapshot {
            gpu_util_pct,
            host_idle: true,
            busy_reason: None,
        }
    }
}

fn evaluate_resource_gate(
    policy: &ValidatedResourcePolicy,
    snap: &ResourceSnapshot,
) -> Option<String> {
    if policy.when_idle_only && !snap.host_idle {
        return Some(
            snap.busy_reason
                .clone()
                .unwrap_or_else(|| "host_not_idle".to_string()),
        );
    }
    if let Some(u) = snap.gpu_util_pct {
        if !u.is_finite() || u > f64::from(policy.max_gpu_percent) {
            return Some(format!(
                "gpu_utilization_high ({u:.1}% > max {}%)",
                policy.max_gpu_percent
            ));
        }
    }
    None
}

// ---------------------------------------------------------------------------
// Daily Hour Budget Tracker (Monotonic Rollover + Atomic 0600 Persistence)
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Serialize, Deserialize)]
struct PersistedBudgetState {
    utc_day: u64,
    used_secs: f64,
}

/// Tracks active RLVR compute time per UTC calendar day (`unix_secs / 86_400`),
/// monotonically immune to backward clock jumps and optionally persisted atomically (`0600`).
#[derive(Debug, Clone)]
pub struct DailyBudgetTracker {
    utc_day: u64,
    used_secs: f64,
    state_path: Option<PathBuf>,
}

impl DailyBudgetTracker {
    pub fn new(now_unix_secs: u64) -> Self {
        Self {
            utc_day: now_unix_secs / 86_400,
            used_secs: 0.0,
            state_path: None,
        }
    }

    /// Loads persisted budget state from `path` (if present) and applies monotonic rollover.
    pub fn load_or_new(now_unix_secs: u64, state_path: Option<PathBuf>) -> Self {
        let now_day = now_unix_secs / 86_400;
        let mut tracker = Self {
            utc_day: now_day,
            used_secs: 0.0,
            state_path: state_path.clone(),
        };
        if let Some(ref p) = state_path {
            if let Ok(bytes) = read_regular_file_bounded(p, 4096) {
                if let Ok(saved) = serde_json::from_slice::<PersistedBudgetState>(&bytes) {
                    if saved.used_secs.is_finite() && saved.used_secs >= 0.0 {
                        if now_day > saved.utc_day {
                            tracker.utc_day = now_day;
                            tracker.used_secs = 0.0;
                        } else {
                            // Keep persisted day even if local clock stepped backward.
                            tracker.utc_day = saved.utc_day;
                            tracker.used_secs = saved.used_secs;
                        }
                    }
                }
            }
        }
        tracker
    }

    /// Monotonic UTC day rollover: resets ONLY when `day > self.utc_day` (ignores backward clock skew).
    fn maybe_rollover(&mut self, now_unix_secs: u64) {
        let day = now_unix_secs / 86_400;
        if day > self.utc_day {
            self.utc_day = day;
            self.used_secs = 0.0;
            let _ = self.persist_atomic();
        }
    }

    fn persist_atomic(&self) -> io::Result<()> {
        let Some(ref path) = self.state_path else {
            return Ok(());
        };
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent)?;
        }
        let payload = serde_json::to_vec(&PersistedBudgetState {
            utc_day: self.utc_day,
            used_secs: self.used_secs,
        })
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;

        let tmp = path.with_extension("json.tmp");
        #[cfg(unix)]
        {
            use std::io::Write;
            use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
            let mut f = std::fs::OpenOptions::new()
                .create(true)
                .truncate(true)
                .write(true)
                .mode(0o600)
                .open(&tmp)?;
            f.write_all(&payload)?;
            f.sync_all()?;
            let _ = std::fs::set_permissions(&tmp, std::fs::Permissions::from_mode(0o600));
        }
        #[cfg(not(unix))]
        {
            std::fs::write(&tmp, &payload)?;
        }
        std::fs::rename(&tmp, path)?;
        Ok(())
    }

    pub fn used_secs(&mut self, now_unix_secs: u64) -> f64 {
        self.maybe_rollover(now_unix_secs);
        self.used_secs
    }

    pub fn remaining_secs(&mut self, now_unix_secs: u64, limit_secs: f64) -> f64 {
        self.maybe_rollover(now_unix_secs);
        (limit_secs - self.used_secs).max(0.0)
    }

    pub fn is_exhausted(&mut self, now_unix_secs: u64, limit_secs: f64) -> bool {
        self.remaining_secs(now_unix_secs, limit_secs) < MIN_VIABLE_BUDGET_SECS
    }

    pub fn record_elapsed(&mut self, now_unix_secs: u64, elapsed: Duration) {
        self.maybe_rollover(now_unix_secs);
        let secs = elapsed.as_secs_f64();
        if secs.is_finite() && secs > 0.0 {
            self.used_secs += secs;
            let _ = self.persist_atomic();
        }
    }
}

/// Jittered exponential backoff (`±25%` jitter around `min(base * 2^attempt, max)`).
#[derive(Debug, Clone)]
pub struct JitteredBackoff {
    base: Duration,
    max: Duration,
    attempt: u32,
}

impl JitteredBackoff {
    pub fn new(base: Duration, max: Duration) -> Self {
        let base_safe = base.max(Duration::from_millis(1));
        let max_safe = max.max(base_safe);
        Self {
            base: base_safe,
            max: max_safe,
            attempt: 0,
        }
    }

    pub fn reset(&mut self) {
        self.attempt = 0;
    }

    pub fn attempt(&self) -> u32 {
        self.attempt
    }

    pub fn next_delay(&mut self) -> Duration {
        let factor = 1u64.checked_shl(self.attempt.min(20)).unwrap_or(u64::MAX);
        let base_ms = self.base.as_millis() as u64;
        let max_ms = self.max.as_millis() as u64;
        let raw_ms = base_ms.saturating_mul(factor).min(max_ms).max(1);
        self.attempt = self.attempt.saturating_add(1);

        let mut rand_bytes = [0u8; 8];
        let jitter_unit = if SystemRandom::new().fill(&mut rand_bytes).is_ok() {
            (u64::from_le_bytes(rand_bytes) as f64) / (u64::MAX as f64)
        } else {
            0.5
        };
        let scale = 0.75 + (jitter_unit * 0.5);
        let jittered_ms = ((raw_ms as f64) * scale).round().max(1.0) as u64;
        Duration::from_millis(jittered_ms)
    }
}

// ---------------------------------------------------------------------------
// Declarative RLVR Wire Types & Strict Sandbox Validator (Cloud apps/rlvr Parity)
// ---------------------------------------------------------------------------

/// Lease request sent to `POST {api_base}/v1/rlvr/tasks/lease`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct RlvrLeaseRequest {
    pub node_id: String,
    pub preferred_model_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub domain: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub wallet_address: Option<String>,
}

/// Declarative verifiable RLVR task leased from `POST {api_base}/v1/rlvr/tasks/lease`.
///
/// Matches Blue RLVR-Cloud (`apps/rlvr`) canonical response schema byte-for-byte.
/// Any unexpected field is captured in `extra` and hard-rejected.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct RlvrTaskLease {
    pub lease_id: String,
    pub task_id: String,
    pub domain: String,
    pub prompt: String,
    pub pinned_model_id: String,
    pub pinned_model_sha: String,
    pub epoch_id: u64,
    pub issued_at: String,
    pub expires_at: String,
    pub signing_domain: String,
    #[serde(flatten)]
    pub extra: BTreeMap<String, Value>,
}

/// Sanitized chat message safe to forward to local loopback `hanzo-engine`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct SanitizedChatMessage {
    pub role: String,
    pub content: String,
}

/// Validated, sandboxed RLVR inference plan derived from an [`RlvrTaskLease`].
#[derive(Debug, Clone, PartialEq)]
pub struct ValidatedRlvrTask {
    pub lease_id: String,
    pub task_id: String,
    pub domain: String,
    pub epoch_id: u64,
    pub model_id: String,
    pub model_sha: String,
    pub messages: Vec<SanitizedChatMessage>,
    pub max_tokens: u32,
    pub temperature: f64,
}

fn validate_safe_identifier(field: &str, value: &str) -> Result<(), PublicRlvrError> {
    if value.is_empty() {
        return Err(PublicRlvrError::RejectedPayload(format!(
            "{field} must not be empty"
        )));
    }
    if value.len() > MAX_IDENTIFIER_LEN {
        return Err(PublicRlvrError::RejectedPayload(format!(
            "{field} exceeds {MAX_IDENTIFIER_LEN} bytes"
        )));
    }
    if value.contains("..") || value.contains('/') || value.contains('\\') {
        return Err(PublicRlvrError::RejectedPayload(format!(
            "{field} contains forbidden path characters: {value:?}"
        )));
    }
    if value
        .bytes()
        .any(|b| b <= 0x20 || b == 0x7f || !b.is_ascii_graphic())
    {
        return Err(PublicRlvrError::RejectedPayload(format!(
            "{field} must contain only printable non-whitespace ASCII characters"
        )));
    }
    Ok(())
}

fn validate_prompt_text(field: &str, text: &str) -> Result<(), PublicRlvrError> {
    if text.as_bytes().contains(&0) {
        return Err(PublicRlvrError::RejectedPayload(format!(
            "{field} contains forbidden NUL byte"
        )));
    }
    let lower = text.to_ascii_lowercase();
    for marker in FORBIDDEN_PROMPT_MARKERS {
        if lower.contains(marker) {
            return Err(PublicRlvrError::RejectedPayload(format!(
                "{field} contains forbidden URI/tunnel marker {marker:?}"
            )));
        }
    }
    Ok(())
}

fn classify_forbidden_extra_key(key: &str) -> &'static str {
    let lower = key.to_ascii_lowercase();
    if SHELL_DIRECTIVE_KEYS.contains(&lower.as_str()) {
        "shell execution directive"
    } else if FILE_PATH_DIRECTIVE_KEYS.contains(&lower.as_str()) {
        "file path directive"
    } else if ZT_TUNNEL_DIRECTIVE_KEYS.contains(&lower.as_str()) {
        "ZT tunneling or network redirection directive"
    } else {
        "unexpected field"
    }
}

/// Strictly validates a leased RLVR task against the public sandbox boundary and Cloud schema.
///
/// Hard-rejects:
/// - Any unknown/extra JSON field (explicitly categorizing shell, file-path, and ZT attempts)
/// - `signing_domain != "hanzo-rlvr-submit-v2"`
/// - `domain` outside `math | code | tool | reasoning`
/// - `pinned_model_id` failing safe `<org>/<model>` validation
/// - `pinned_model_sha` mismatch against the locally pinned Zen 8 checkpoint
/// - Malformed or expired RFC3339 `issued_at` / `expires_at` (`expires_at <= now`)
/// - Empty, oversized, NUL-containing, or URI/ZT-smuggling `prompt`
pub fn validate_rlvr_lease(
    lease: &RlvrTaskLease,
    expected_model_sha: &str,
    max_tokens_cap: u32,
    now_unix_secs: i64,
) -> Result<ValidatedRlvrTask, PublicRlvrError> {
    // 1. Deny ALL unknown extra fields (explicitly diagnosing shell / file / ZT attempts).
    if let Some((bad_key, _)) = lease.extra.iter().next() {
        let category = classify_forbidden_extra_key(bad_key);
        return Err(PublicRlvrError::RejectedPayload(format!(
            "{category} forbidden in public RLVR mode: {bad_key:?}"
        )));
    }

    // 2. Assert exact canonical signing domain.
    if lease.signing_domain != RLVR_SUBMIT_DOMAIN {
        return Err(PublicRlvrError::RejectedPayload(format!(
            "signing_domain mismatch: expected {RLVR_SUBMIT_DOMAIN:?}, got {:?}",
            lease.signing_domain
        )));
    }

    // 3. Canonical identifiers (no newlines, path separators, or control chars).
    validate_safe_identifier("lease_id", &lease.lease_id)?;
    validate_safe_identifier("task_id", &lease.task_id)?;

    // 4. Domain allowlist (math|code|tool|reasoning).
    let domain = validate_rlvr_domain(&lease.domain)?;

    // 5. Pinned model ID & SHA-256 verification.
    let model_id = validate_pinned_model_id("pinned_model_id", &lease.pinned_model_id)?;
    let expected_norm = normalize_model_sha(expected_model_sha)?;
    let received_norm = normalize_model_sha(&lease.pinned_model_sha)?;
    if received_norm != expected_norm {
        return Err(PublicRlvrError::ModelShaMismatch {
            expected: expected_norm,
            received: received_norm,
        });
    }

    // 6. RFC3339 timestamps & expiration enforcement (`expires_at > now`).
    let issued_unix = parse_rfc3339_to_unix_secs(&lease.issued_at)?;
    let expires_unix = parse_rfc3339_to_unix_secs(&lease.expires_at)?;
    if expires_unix < issued_unix {
        return Err(PublicRlvrError::RejectedPayload(format!(
            "lease expires_at ({}) precedes issued_at ({})",
            lease.expires_at, lease.issued_at
        )));
    }
    if expires_unix <= now_unix_secs {
        return Err(PublicRlvrError::RejectedPayload(format!(
            "lease expired at {} (unix {expires_unix} <= now {now_unix_secs})",
            lease.expires_at
        )));
    }

    // 7. Declarative prompt safety & size bounds.
    if lease.prompt.trim().is_empty() {
        return Err(PublicRlvrError::RejectedPayload(
            "leased task prompt must not be empty".to_string(),
        ));
    }
    if lease.prompt.len() > DEFAULT_MAX_PROMPT_BYTES {
        return Err(PublicRlvrError::RejectedPayload(format!(
            "prompt size {} bytes exceeds limit {DEFAULT_MAX_PROMPT_BYTES}",
            lease.prompt.len()
        )));
    }
    validate_prompt_text("prompt", &lease.prompt)?;

    let max_tokens = max_tokens_cap.clamp(1, MAX_TOKENS_HARD_CEILING);

    Ok(ValidatedRlvrTask {
        lease_id: lease.lease_id.clone(),
        task_id: lease.task_id.clone(),
        domain,
        epoch_id: lease.epoch_id,
        model_id,
        model_sha: expected_norm,
        messages: vec![SanitizedChatMessage {
            role: "user".to_string(),
            content: lease.prompt.clone(),
        }],
        max_tokens,
        temperature: 0.0,
    })
}

// ---------------------------------------------------------------------------
// Cryptographic ML-DSA-65 Receipt Signing & Verification (`hanzo-rlvr-submit-v2`)
// ---------------------------------------------------------------------------

/// Computes lowercase 64-char hex SHA-256 of bytes.
pub fn sha256_hex(data: &[u8]) -> String {
    hex_lower(&Sha256::digest(data))
}

/// Truncates a UTF-8 string cleanly at a char boundary so `out.len() <= max_bytes`.
fn truncate_utf8_bytes(s: &str, max_bytes: usize) -> String {
    if s.len() <= max_bytes {
        return s.to_string();
    }
    let mut end = max_bytes;
    while end > 0 && !s.is_char_boundary(end) {
        end -= 1;
    }
    s[..end].to_string()
}

/// Computes the deterministic `verifier_witness` string (`"sha256:<64-hex>"`) committing to
/// the rollout's canonical tuple.
pub fn compute_verifier_witness(
    lease_id: &str,
    task_id: &str,
    model_sha: &str,
    final_answer: &str,
    reasoning_trace: &str,
) -> String {
    let answer_sha = sha256_hex(final_answer.as_bytes());
    let trace_sha = sha256_hex(reasoning_trace.as_bytes());
    let canonical_input = format!(
        "hanzo-rlvr-witness-v2\n{lease_id}\n{task_id}\n{model_sha}\n{answer_sha}\n{trace_sha}"
    );
    format!("sha256:{}", sha256_hex(canonical_input.as_bytes()))
}

/// Constructs the exact canonical domain-separated `hanzo-rlvr-submit-v2` signing preimage
/// matching Blue RLVR-Cloud (`apps/rlvr`) byte-for-byte:
///
/// ```text
/// hanzo-rlvr-submit-v2\n<lease_id>\n<task_id>\n<node_id>\n<model_sha>\n<sha256_hex(final_answer)>\n<sha256_hex(reasoning_trace)>\n<sha256_hex(verifier_witness)>\n<normalized_lowercase_0x_wallet_or_empty>
/// ```
#[allow(clippy::too_many_arguments)]
pub fn canonical_submit_payload_v2(
    lease_id: &str,
    task_id: &str,
    node_id: &str,
    model_sha: &str,
    final_answer: &str,
    reasoning_trace: &str,
    verifier_witness: &str,
    wallet_address: Option<&str>,
) -> Result<String, PublicRlvrError> {
    for (name, val) in [
        ("lease_id", lease_id),
        ("task_id", task_id),
        ("node_id", node_id),
        ("model_sha", model_sha),
        ("verifier_witness", verifier_witness),
    ] {
        if val.is_empty() || val.contains('\n') || val.contains('\r') || val.contains('\0') {
            return Err(PublicRlvrError::Crypto(format!(
                "canonical signing field {name} is empty or contains forbidden newline/NUL"
            )));
        }
    }
    let model_sha_norm = normalize_model_sha(model_sha)?;
    let answer_sha = sha256_hex(final_answer.as_bytes());
    let trace_sha = sha256_hex(reasoning_trace.as_bytes());
    let witness_sha = sha256_hex(verifier_witness.as_bytes());
    let wallet_norm = match wallet_address.map(str::trim).filter(|s| !s.is_empty()) {
        Some(w) => normalize_wallet_address(w)?,
        None => String::new(),
    };

    Ok(format!(
        "{RLVR_SUBMIT_DOMAIN}\n{lease_id}\n{task_id}\n{node_id}\n{model_sha_norm}\n{answer_sha}\n{trace_sha}\n{witness_sha}\n{wallet_norm}"
    ))
}

/// Signed rollout submitted to `POST {api_base}/v1/rlvr/tasks/submit`.
///
/// Exact JSON wire parity with Cloud `apps/rlvr` `SubmitRolloutIn`.
/// Never sends self-reported `stake_amount` (Cloud computes stake server-side).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct RlvrSubmitRequest {
    pub lease_id: String,
    pub task_id: String,
    pub node_id: String,
    pub public_key_b64: String,
    pub signature_alg: String,
    pub signature_b64: String,
    pub model_sha: String,
    pub reasoning_trace: String,
    pub final_answer: String,
    pub verifier_witness: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub wallet_address: Option<String>,
}

/// Server acknowledgement returned by `POST {api_base}/v1/rlvr/tasks/submit`.
///
/// Exact JSON wire parity with Cloud `apps/rlvr` `SubmitRolloutOut`.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct RlvrSubmitResponse {
    #[serde(default)]
    pub verified: bool,
    #[serde(default)]
    pub rollout_id: Option<String>,
    #[serde(default)]
    pub epoch_id: Option<u64>,
    #[serde(default)]
    pub promotion_state: Option<String>,
    #[serde(default)]
    pub recipient_address: Option<String>,
    #[serde(default)]
    pub credit_awarded_wei: Option<String>,
    #[serde(default)]
    pub spot_check_required: Option<bool>,
    #[serde(default)]
    pub spot_check_seed: Option<String>,
    #[serde(default)]
    pub receipt_digest: Option<String>,
    #[serde(default)]
    pub witness_sha256: Option<String>,
}

/// Signs an RLVR v2 rollout submission with the node's NIST FIPS 204 ML-DSA-65 keypair
/// and self-verifies the produced request before returning.
#[allow(clippy::too_many_arguments)]
pub fn sign_rlvr_submission(
    keypair: &NodeKeypair,
    lease_id: &str,
    task_id: &str,
    model_sha: &str,
    final_answer: String,
    reasoning_trace: String,
    wallet_address: Option<&str>,
) -> Result<RlvrSubmitRequest, PublicRlvrError> {
    let node_id = keypair.node_id();
    let model_sha_norm = normalize_model_sha(model_sha)?;
    let bounded_answer = truncate_utf8_bytes(&final_answer, MAX_FINAL_ANSWER_BYTES);
    let mut bounded_trace = truncate_utf8_bytes(&reasoning_trace, MAX_REASONING_TRACE_BYTES);
    if bounded_trace.len() < MIN_REASONING_TRACE_BYTES {
        bounded_trace = format!(
            "rlvr-rollout:task={task_id};model_sha={};len={}",
            &model_sha_norm[..16],
            bounded_answer.len()
        );
        bounded_trace = truncate_utf8_bytes(&bounded_trace, MAX_REASONING_TRACE_BYTES);
    }
    let verifier_witness = compute_verifier_witness(
        lease_id,
        task_id,
        &model_sha_norm,
        &bounded_answer,
        &bounded_trace,
    );
    let normalized_wallet = match wallet_address.map(str::trim).filter(|s| !s.is_empty()) {
        Some(w) => Some(normalize_wallet_address(w)?),
        None => None,
    };

    let canonical = canonical_submit_payload_v2(
        lease_id,
        task_id,
        &node_id,
        &model_sha_norm,
        &bounded_answer,
        &bounded_trace,
        &verifier_witness,
        normalized_wallet.as_deref(),
    )?;
    let sig = keypair.sign(canonical.as_bytes());
    let req = RlvrSubmitRequest {
        lease_id: lease_id.to_string(),
        task_id: task_id.to_string(),
        node_id,
        public_key_b64: keypair.public_key_b64(),
        signature_alg: RLVR_SIG_ALG_MLDSA65.to_string(),
        signature_b64: B64_STD.encode(sig),
        model_sha: model_sha_norm,
        reasoning_trace: bounded_trace,
        final_answer: bounded_answer,
        verifier_witness,
        wallet_address: normalized_wallet,
    };
    verify_rlvr_submission(&req)?;
    Ok(req)
}

/// Verifies an [`RlvrSubmitRequest`]'s bounds, `ML-DSA-65` algorithm tag, node ID binding,
/// and NIST FIPS 204 ML-DSA-65 signature over the exact `hanzo-rlvr-submit-v2` payload.
pub fn verify_rlvr_submission(req: &RlvrSubmitRequest) -> Result<(), PublicRlvrError> {
    if req.signature_alg != RLVR_SIG_ALG_MLDSA65 {
        return Err(PublicRlvrError::Crypto(format!(
            "unsupported signature_alg {:?}; expected {RLVR_SIG_ALG_MLDSA65:?}",
            req.signature_alg
        )));
    }
    if req.final_answer.len() > MAX_FINAL_ANSWER_BYTES {
        return Err(PublicRlvrError::Crypto(format!(
            "final_answer exceeds {MAX_FINAL_ANSWER_BYTES} bytes"
        )));
    }
    if req.reasoning_trace.len() < MIN_REASONING_TRACE_BYTES
        || req.reasoning_trace.len() > MAX_REASONING_TRACE_BYTES
    {
        return Err(PublicRlvrError::Crypto(format!(
            "reasoning_trace length {} outside [{MIN_REASONING_TRACE_BYTES}, {MAX_REASONING_TRACE_BYTES}]",
            req.reasoning_trace.len()
        )));
    }
    if !req.verifier_witness.starts_with("sha256:") || req.verifier_witness.len() != 71 {
        return Err(PublicRlvrError::Crypto(
            "verifier_witness must be formatted as sha256:<64-hex>".to_string(),
        ));
    }
    let pk_bytes = B64_STD
        .decode(req.public_key_b64.trim())
        .map_err(|e| PublicRlvrError::Crypto(format!("invalid public_key_b64: {e}")))?;
    if pk_bytes.len() != MLDSA65_PUBKEY_BYTES {
        return Err(PublicRlvrError::Crypto(format!(
            "invalid ML-DSA-65 public key length: got {}, expected {MLDSA65_PUBKEY_BYTES}",
            pk_bytes.len()
        )));
    }
    let expected_node_id = derive_mldsa65_node_id(&pk_bytes);
    if expected_node_id != req.node_id {
        return Err(PublicRlvrError::Crypto(format!(
            "node_id mismatch: claims {:?}, pubkey derives {expected_node_id:?}",
            req.node_id
        )));
    }
    let canonical = canonical_submit_payload_v2(
        &req.lease_id,
        &req.task_id,
        &req.node_id,
        &req.model_sha,
        &req.final_answer,
        &req.reasoning_trace,
        &req.verifier_witness,
        req.wallet_address.as_deref(),
    )?;
    let sig_bytes = B64_STD
        .decode(req.signature_b64.trim())
        .map_err(|e| PublicRlvrError::Crypto(format!("invalid signature_b64: {e}")))?;
    if sig_bytes.len() != MLDSA65_SIG_BYTES {
        return Err(PublicRlvrError::Crypto(format!(
            "invalid ML-DSA-65 signature length: got {}, expected {MLDSA65_SIG_BYTES}",
            sig_bytes.len()
        )));
    }
    mldsa65_verify(&pk_bytes, canonical.as_bytes(), &sig_bytes)
        .map_err(PublicRlvrError::Crypto)
}

// ---------------------------------------------------------------------------
// Bounded HTTP Transport (no redirects, DNS-rebinding guards, DoS-safe limits)
// ---------------------------------------------------------------------------

fn read_bounded_body(
    resp: ureq::Response,
    endpoint: &str,
    max_bytes: usize,
) -> Result<Vec<u8>, PublicRlvrError> {
    if let Some(cl_raw) = resp.header("Content-Length") {
        if let Ok(cl) = cl_raw.trim().parse::<usize>() {
            if cl > max_bytes {
                return Err(PublicRlvrError::ResponseTooLarge {
                    endpoint: endpoint.to_string(),
                    limit: max_bytes,
                });
            }
        }
    }
    let mut buf = Vec::new();
    resp.into_reader()
        .take((max_bytes as u64).saturating_add(1))
        .read_to_end(&mut buf)
        .map_err(|e| PublicRlvrError::Transport(format!("reading {endpoint}: {e}")))?;
    if buf.len() > max_bytes {
        return Err(PublicRlvrError::ResponseTooLarge {
            endpoint: endpoint.to_string(),
            limit: max_bytes,
        });
    }
    Ok(buf)
}

fn post_json_bounded(
    agent: &ureq::Agent,
    url: &str,
    endpoint: &str,
    body_bytes: &[u8],
    timeout: Duration,
    max_response_bytes: usize,
    bearer_token: Option<&str>,
) -> Result<(u16, Vec<u8>), PublicRlvrError> {
    let mut req = agent
        .post(url)
        .timeout(timeout)
        .set("Content-Type", "application/json")
        .set("Accept", "application/json");
    if let Some(tok) = bearer_token.map(str::trim).filter(|s| !s.is_empty()) {
        req = req.set("Authorization", &format!("Bearer {tok}"));
    }
    match req.send_bytes(body_bytes) {
        Ok(resp) => {
            let status = resp.status();
            if (300..400).contains(&status) {
                return Err(PublicRlvrError::HttpStatus {
                    endpoint: endpoint.to_string(),
                    status,
                    detail: "HTTP redirects are forbidden in public RLVR mode".to_string(),
                });
            }
            if status == 204 {
                return Ok((204, Vec::new()));
            }
            let body = read_bounded_body(resp, endpoint, max_response_bytes)?;
            Ok((status, body))
        }
        Err(ureq::Error::Status(status, resp)) => {
            let snippet = read_bounded_body(resp, endpoint, 4096)
                .map(|b| String::from_utf8_lossy(&b).trim().to_string())
                .unwrap_or_default();
            Err(PublicRlvrError::HttpStatus {
                endpoint: endpoint.to_string(),
                status,
                detail: snippet,
            })
        }
        Err(e) => Err(PublicRlvrError::Transport(format!("{endpoint}: {e}"))),
    }
}

/// Output from local loopback `hanzo-engine` `/v1/chat/completions`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LocalInferenceResult {
    pub reasoning_trace: String,
    pub final_answer: String,
    pub prompt_tokens: u64,
    pub completion_tokens: u64,
    pub compute_ms: u64,
}

/// Extracts `(reasoning_trace, final_answer)` from `reasoning_content` or `<think>...</think>`,
/// falling back to a deterministic summary `>= 8` bytes and clamping to protocol bounds.
pub fn extract_reasoning_and_answer(
    task_id: &str,
    model_sha: &str,
    reasoning_content: Option<&str>,
    raw_content: &str,
) -> (String, String) {
    let (trace_raw, answer_raw) = if let Some(rc) = reasoning_content
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        (rc.to_string(), raw_content.trim().to_string())
    } else if let (Some(start), Some(end)) =
        (raw_content.find("<think>"), raw_content.find("</think>"))
    {
        let inner_start = start + "<think>".len();
        if inner_start <= end {
            let trace = raw_content[inner_start..end].trim().to_string();
            let before = raw_content[..start].trim();
            let after = raw_content[end + "</think>".len()..].trim();
            let combined_answer = match (before.is_empty(), after.is_empty()) {
                (true, _) => after.to_string(),
                (_, true) => before.to_string(),
                (false, false) => format!("{before}\n{after}"),
            };
            (trace, combined_answer)
        } else {
            (String::new(), raw_content.trim().to_string())
        }
    } else {
        (String::new(), raw_content.trim().to_string())
    };

    let final_answer = truncate_utf8_bytes(&answer_raw, MAX_FINAL_ANSWER_BYTES);
    let mut reasoning_trace = truncate_utf8_bytes(&trace_raw, MAX_REASONING_TRACE_BYTES);
    if reasoning_trace.len() < MIN_REASONING_TRACE_BYTES {
        let sha_prefix = &model_sha[..model_sha.len().min(16)];
        reasoning_trace = format!(
            "rlvr-rollout:task={task_id};model_sha={sha_prefix};answer_bytes={}",
            final_answer.len()
        );
        reasoning_trace = truncate_utf8_bytes(&reasoning_trace, MAX_REASONING_TRACE_BYTES);
    }
    (reasoning_trace, final_answer)
}

/// Invokes ONLY a local loopback `hanzo-engine` `/v1/chat/completions` endpoint with
/// a loopback-enforcing custom resolver, bounded `max_tokens`, bounded timeout,
/// bounded response body, and zero cloud credentials.
pub fn invoke_local_engine(
    engine_url: &str,
    task: &ValidatedRlvrTask,
    timeout: Duration,
    max_response_bytes: usize,
) -> Result<LocalInferenceResult, PublicRlvrError> {
    let base = validate_engine_url(engine_url)?;
    let url = format!("{base}{LOCAL_CHAT_COMPLETIONS_PATH}");
    let bounded_timeout = timeout.clamp(Duration::from_secs(1), MAX_INFERENCE_TIMEOUT);

    let req_obj = json!({
        "model": task.model_id,
        "messages": task.messages,
        "max_tokens": task.max_tokens.clamp(1, MAX_TOKENS_HARD_CEILING),
        "temperature": task.temperature,
        "stream": false,
    });
    let body_bytes = serde_json::to_vec(&req_obj)
        .map_err(|e| PublicRlvrError::InferenceFailed(format!("serialize request: {e}")))?;

    let started = Instant::now();
    // Strictly loopback resolver + zero cloud Authorization headers.
    let (status, resp_bytes) = post_json_bounded(
        loopback_http_agent(),
        &url,
        LOCAL_CHAT_COMPLETIONS_PATH,
        &body_bytes,
        bounded_timeout,
        max_response_bytes,
        None,
    )?;
    let compute_ms = started.elapsed().as_millis().min(u64::MAX as u128) as u64;

    if status != 200 {
        return Err(PublicRlvrError::HttpStatus {
            endpoint: LOCAL_CHAT_COMPLETIONS_PATH.to_string(),
            status,
            detail: String::from_utf8_lossy(&resp_bytes).trim().to_string(),
        });
    }

    let parsed: Value = serde_json::from_slice(&resp_bytes)
        .map_err(|e| PublicRlvrError::InferenceFailed(format!("invalid JSON response: {e}")))?;

    // Defense-in-depth: if local engine reports `served_identity.engine.checkpoint_sha256`,
    // verify it matches the pinned Zen 8 model_sha.
    if let Some(served_sha) = parsed
        .pointer("/served_identity/engine/checkpoint_sha256")
        .and_then(Value::as_str)
    {
        let served_norm = normalize_model_sha(served_sha)?;
        if served_norm != task.model_sha {
            return Err(PublicRlvrError::ModelShaMismatch {
                expected: task.model_sha.clone(),
                received: served_norm,
            });
        }
    }

    let first_choice = parsed
        .get("choices")
        .and_then(Value::as_array)
        .and_then(|arr| arr.first())
        .ok_or_else(|| {
            PublicRlvrError::InferenceFailed("response missing choices[0]".to_string())
        })?;
    let message = first_choice.get("message").ok_or_else(|| {
        PublicRlvrError::InferenceFailed("response missing choices[0].message".to_string())
    })?;
    if message
        .get("tool_calls")
        .and_then(Value::as_array)
        .is_some_and(|a| !a.is_empty())
    {
        return Err(PublicRlvrError::InferenceFailed(
            "tool_calls are forbidden in public RLVR mode".to_string(),
        ));
    }
    let raw_content = message
        .get("content")
        .and_then(Value::as_str)
        .ok_or_else(|| {
            PublicRlvrError::InferenceFailed(
                "response missing string choices[0].message.content".to_string(),
            )
        })?;
    let reasoning_content = message.get("reasoning_content").and_then(Value::as_str);
    let (reasoning_trace, final_answer) = extract_reasoning_and_answer(
        &task.task_id,
        &task.model_sha,
        reasoning_content,
        raw_content,
    );

    let prompt_tokens = parsed
        .pointer("/usage/prompt_tokens")
        .and_then(Value::as_u64)
        .unwrap_or(0);
    let completion_tokens = parsed
        .pointer("/usage/completion_tokens")
        .and_then(Value::as_u64)
        .unwrap_or(0);

    Ok(LocalInferenceResult {
        reasoning_trace,
        final_answer,
        prompt_tokens,
        completion_tokens,
        compute_ms,
    })
}

// ---------------------------------------------------------------------------
// Configuration (Redacted Debug), Metrics & PublicRlvrWorker
// ---------------------------------------------------------------------------

#[derive(Clone)]
pub struct PublicRlvrConfig {
    pub api_base: String,
    pub engine_url: String,
    pub expected_model_sha: String,
    pub preferred_model_id: String,
    pub preferred_domain: Option<String>,
    pub wallet_address: Option<String>,
    pub policy_path: PathBuf,
    pub key_path: PathBuf,
    pub budget_state_path: Option<PathBuf>,
    pub bearer_token: Option<String>,
    pub max_tokens_cap: u32,
    pub max_response_bytes: usize,
    pub max_inference_response_bytes: usize,
    pub api_timeout: Duration,
    pub inference_timeout: Duration,
    pub backoff_base: Duration,
    pub backoff_max: Duration,
    #[cfg(test)]
    allow_loopback_http_api: bool,
}

impl fmt::Debug for PublicRlvrConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PublicRlvrConfig")
            .field("api_base", &self.api_base)
            .field("engine_url", &self.engine_url)
            .field("expected_model_sha", &self.expected_model_sha)
            .field("preferred_model_id", &self.preferred_model_id)
            .field("preferred_domain", &self.preferred_domain)
            .field("wallet_address", &self.wallet_address)
            .field("policy_path", &self.policy_path)
            .field("key_path", &self.key_path)
            .field("budget_state_path", &self.budget_state_path)
            .field(
                "bearer_token",
                &self.bearer_token.as_ref().map(|_| "[REDACTED]"),
            )
            .field("max_tokens_cap", &self.max_tokens_cap)
            .field("max_response_bytes", &self.max_response_bytes)
            .field(
                "max_inference_response_bytes",
                &self.max_inference_response_bytes,
            )
            .field("api_timeout", &self.api_timeout)
            .field("inference_timeout", &self.inference_timeout)
            .field("backoff_base", &self.backoff_base)
            .field("backoff_max", &self.backoff_max)
            .finish()
    }
}

impl PublicRlvrConfig {
    /// Creates a production-safe config (`https://api.hanzo.ai`, local loopback `hanzo-engine`,
    /// `~/.hanzo/contribute/policy.json` and keypair). Non-HTTPS `api_base` is always rejected.
    pub fn new(expected_model_sha: impl Into<String>) -> Self {
        let port = configured_standalone_engine_port();
        Self {
            api_base: DEFAULT_RLVR_API_BASE.to_string(),
            engine_url: format!("http://127.0.0.1:{port}"),
            expected_model_sha: expected_model_sha.into(),
            preferred_model_id: DEFAULT_PREFERRED_MODEL_ID.to_string(),
            preferred_domain: None,
            wallet_address: None,
            policy_path: paths::contribute_policy(),
            key_path: paths::contribute_key(),
            budget_state_path: None,
            bearer_token: None,
            max_tokens_cap: DEFAULT_MAX_TOKENS_CAP,
            max_response_bytes: DEFAULT_MAX_RESPONSE_BYTES,
            max_inference_response_bytes: DEFAULT_MAX_INFERENCE_RESPONSE_BYTES,
            api_timeout: DEFAULT_API_TIMEOUT,
            inference_timeout: DEFAULT_INFERENCE_TIMEOUT,
            backoff_base: DEFAULT_BACKOFF_BASE,
            backoff_max: DEFAULT_BACKOFF_MAX,
            #[cfg(test)]
            allow_loopback_http_api: false,
        }
    }

    fn loopback_http_api_allowed(&self) -> bool {
        #[cfg(test)]
        {
            self.allow_loopback_http_api
        }
        #[cfg(not(test))]
        {
            false
        }
    }

    #[cfg(test)]
    pub fn with_loopback_http_api_for_test(mut self) -> Self {
        self.allow_loopback_http_api = true;
        self
    }

    fn resolved_budget_state_path(&self) -> Option<PathBuf> {
        if let Some(ref p) = self.budget_state_path {
            return Some(p.clone());
        }
        self.policy_path
            .parent()
            .map(|dir| dir.join("rlvr_budget.json"))
    }
}

#[derive(Debug, Default)]
pub struct PublicRlvrMetrics {
    pub lease_requests: AtomicU64,
    pub empty_queues: AtomicU64,
    pub budget_skips: AtomicU64,
    pub resource_busy_skips: AtomicU64,
    pub tasks_rejected_local: AtomicU64,
    pub tasks_completed: AtomicU64,
    pub receipts_submitted: AtomicU64,
    pub receipts_verified: AtomicU64,
}

#[derive(Debug, Clone, PartialEq)]
pub enum RlvrTickOutcome {
    Shutdown,
    EmptyQueue,
    ResourceBusy {
        reason: String,
    },
    BudgetExhausted {
        used_secs: f64,
        limit_secs: f64,
    },
    Submitted {
        lease_id: String,
        task_id: String,
        verified: bool,
        rollout_id: Option<String>,
        epoch_id: Option<u64>,
        promotion_state: Option<String>,
        credit_awarded_wei: Option<String>,
        receipt_digest: Option<String>,
    },
}

fn system_now_unix_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

pub struct PublicRlvrWorker {
    cfg: PublicRlvrConfig,
    api_base: String,
    engine_url: String,
    expected_model_sha: String,
    preferred_model_id: String,
    preferred_domain: Option<String>,
    wallet_address: Option<String>,
    keypair: Arc<NodeKeypair>,
    resource_gate: Arc<dyn ResourceGate>,
    budget: Mutex<DailyBudgetTracker>,
    backoff: Mutex<JitteredBackoff>,
    shutdown: ShutdownToken,
    pub metrics: PublicRlvrMetrics,
    now_override: Mutex<Option<u64>>,
}

impl PublicRlvrWorker {
    /// Constructs a sandboxed public RLVR worker with the default [`HostResourceGate`].
    pub fn new(cfg: PublicRlvrConfig) -> Result<Self, PublicRlvrError> {
        Self::with_resource_gate(cfg, Arc::new(HostResourceGate::default()))
    }

    /// Constructs a sandboxed public RLVR worker with an injectable [`ResourceGate`],
    /// enforcing ALL fail-closed startup gates in strict order:
    /// 1. Validate `api_base`, `engine_url`, `expected_model_sha`, `preferred_model_id`,
    ///    optional `preferred_domain`, optional `wallet_address`, `max_tokens_cap` (`1..=16384`),
    ///    and `inference_timeout`.
    /// 2. Load & parse `~/.hanzo/contribute/policy.json` (`O_NOFOLLOW | O_NONBLOCK`, FD-checked)
    ///    BEFORE reading key material.
    /// 3. Load EXISTING ML-DSA-65 node keypair (fail-closed if missing; never silently creates).
    /// 4. Validate policy (`enabled`, `consent_granted`, `share_scope == "network"`, ML-DSA-65 sig,
    ///    constant-time 1952B pubkey binding, `node_id`, resource caps, `execution_classes`).
    /// 5. Load persisted monotonic daily hour budget state.
    pub fn with_resource_gate(
        cfg: PublicRlvrConfig,
        resource_gate: Arc<dyn ResourceGate>,
    ) -> Result<Self, PublicRlvrError> {
        let api_base = validate_api_base(&cfg.api_base, cfg.loopback_http_api_allowed())?;
        let engine_url = validate_engine_url(&cfg.engine_url)?;
        let expected_model_sha = normalize_model_sha(&cfg.expected_model_sha)?;
        let preferred_model_id =
            validate_pinned_model_id("preferred_model_id", &cfg.preferred_model_id)?;
        let preferred_domain = match cfg
            .preferred_domain
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            Some(d) => Some(validate_rlvr_domain(d)?),
            None => None,
        };
        let wallet_address = match cfg
            .wallet_address
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            Some(w) => Some(normalize_wallet_address(w)?),
            None => None,
        };
        if cfg.max_tokens_cap == 0 || cfg.max_tokens_cap > MAX_TOKENS_HARD_CEILING {
            return Err(PublicRlvrError::InvalidConfig(format!(
                "max_tokens_cap must be in 1..={MAX_TOKENS_HARD_CEILING} (got {})",
                cfg.max_tokens_cap
            )));
        }
        if cfg.inference_timeout.is_zero() || cfg.inference_timeout > MAX_INFERENCE_TIMEOUT {
            return Err(PublicRlvrError::InvalidConfig(format!(
                "inference_timeout must be in 1s..={}s",
                MAX_INFERENCE_TIMEOUT.as_secs()
            )));
        }

        // Load & parse policy BEFORE touching key material on disk (P1-5).
        let policy = load_policy_bounded(&cfg.policy_path, DEFAULT_MAX_POLICY_BYTES)?;
        // Load EXISTING keypair only (fail-closed; never auto-creates key files on disk).
        let keypair = Arc::new(load_existing_keypair_bounded(&cfg.key_path)?);
        let _validated = validate_public_rlvr_policy(&policy, &keypair)?;

        let now = system_now_unix_secs();
        let budget = DailyBudgetTracker::load_or_new(now, cfg.resolved_budget_state_path());
        let backoff = JitteredBackoff::new(cfg.backoff_base, cfg.backoff_max);

        Ok(Self {
            cfg,
            api_base,
            engine_url,
            expected_model_sha,
            preferred_model_id,
            preferred_domain,
            wallet_address,
            keypair,
            resource_gate,
            budget: Mutex::new(budget),
            backoff: Mutex::new(backoff),
            shutdown: ShutdownToken::new(),
            metrics: PublicRlvrMetrics::default(),
            now_override: Mutex::new(None),
        })
    }

    pub fn shutdown_token(&self) -> ShutdownToken {
        self.shutdown.clone()
    }

    pub fn shutdown(&self) {
        self.shutdown.cancel();
    }

    pub fn node_id(&self) -> String {
        self.keypair.node_id()
    }

    pub fn keypair(&self) -> &NodeKeypair {
        &self.keypair
    }

    pub fn api_base(&self) -> &str {
        &self.api_base
    }

    pub fn engine_url(&self) -> &str {
        &self.engine_url
    }

    pub fn expected_model_sha(&self) -> &str {
        &self.expected_model_sha
    }

    fn api_http_agent(&self) -> &'static ureq::Agent {
        if self.cfg.loopback_http_api_allowed() {
            loopback_http_agent()
        } else {
            public_api_http_agent()
        }
    }

    fn current_unix_secs(&self) -> u64 {
        if let Some(ts) = *self.now_override.lock().unwrap_or_else(|e| e.into_inner()) {
            return ts;
        }
        system_now_unix_secs()
    }

    #[cfg(test)]
    pub(crate) fn set_clock_for_test(&self, unix_secs: u64) {
        *self.now_override.lock().unwrap_or_else(|e| e.into_inner()) = Some(unix_secs);
    }

    #[cfg(test)]
    pub(crate) fn record_budget_elapsed_for_test(&self, elapsed: Duration) {
        let now = self.current_unix_secs();
        self.budget
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .record_elapsed(now, elapsed);
    }

    fn load_and_verify_active_policy(&self) -> Result<ValidatedResourcePolicy, PublicRlvrError> {
        let policy = load_policy_bounded(&self.cfg.policy_path, DEFAULT_MAX_POLICY_BYTES)?;
        validate_public_rlvr_policy(&policy, &self.keypair)
    }

    fn lease_task_sync(
        &self,
        policy: &ValidatedResourcePolicy,
    ) -> Result<Option<RlvrTaskLease>, PublicRlvrError> {
        let base = validate_api_base(&self.api_base, self.cfg.loopback_http_api_allowed())?;
        let url = format!("{base}{RLVR_LEASE_PATH}");
        let lease_req = RlvrLeaseRequest {
            node_id: policy.node_id.clone(),
            preferred_model_id: self.preferred_model_id.clone(),
            domain: self.preferred_domain.clone(),
            wallet_address: self.wallet_address.clone(),
        };
        let req_bytes = serde_json::to_vec(&lease_req)
            .map_err(|e| PublicRlvrError::Transport(format!("serialize lease request: {e}")))?;

        self.metrics.lease_requests.fetch_add(1, Ordering::Relaxed);
        let (status, resp_bytes) = post_json_bounded(
            self.api_http_agent(),
            &url,
            RLVR_LEASE_PATH,
            &req_bytes,
            self.cfg.api_timeout,
            self.cfg.max_response_bytes,
            self.cfg.bearer_token.as_deref(),
        )?;
        if status == 204 || resp_bytes.is_empty() {
            return Ok(None);
        }
        if status != 200 {
            return Err(PublicRlvrError::HttpStatus {
                endpoint: RLVR_LEASE_PATH.to_string(),
                status,
                detail: String::from_utf8_lossy(&resp_bytes).trim().to_string(),
            });
        }
        let val: Value = serde_json::from_slice(&resp_bytes)
            .map_err(|e| PublicRlvrError::RejectedPayload(format!("invalid lease JSON: {e}")))?;
        if val.is_null() {
            return Ok(None);
        }
        if let Some(obj) = val.as_object() {
            if obj.len() == 1 && obj.get("task").is_some_and(Value::is_null) {
                return Ok(None);
            }
        }
        let lease: RlvrTaskLease = serde_json::from_value(val)
            .map_err(|e| PublicRlvrError::RejectedPayload(format!("malformed lease: {e}")))?;
        Ok(Some(lease))
    }

    fn submit_receipt_sync(
        &self,
        submission: &RlvrSubmitRequest,
    ) -> Result<RlvrSubmitResponse, PublicRlvrError> {
        let base = validate_api_base(&self.api_base, self.cfg.loopback_http_api_allowed())?;
        let url = format!("{base}{RLVR_SUBMIT_PATH}");
        let req_bytes = serde_json::to_vec(submission)
            .map_err(|e| PublicRlvrError::Transport(format!("serialize submit request: {e}")))?;

        let (status, resp_bytes) = post_json_bounded(
            self.api_http_agent(),
            &url,
            RLVR_SUBMIT_PATH,
            &req_bytes,
            self.cfg.api_timeout,
            self.cfg.max_response_bytes,
            self.cfg.bearer_token.as_deref(),
        )?;
        if status != 200 && status != 201 && status != 202 {
            return Err(PublicRlvrError::HttpStatus {
                endpoint: RLVR_SUBMIT_PATH.to_string(),
                status,
                detail: String::from_utf8_lossy(&resp_bytes).trim().to_string(),
            });
        }
        if resp_bytes.is_empty() {
            return Ok(RlvrSubmitResponse::default());
        }
        serde_json::from_slice(&resp_bytes)
            .map_err(|e| PublicRlvrError::Transport(format!("decode submit response: {e}")))
    }

    /// Executes a single sandboxed RLVR worker cycle:
    /// 1. Checks shutdown token.
    /// 2. Re-verifies the ML-DSA-65-signed local contribution policy (including `share_scope` & 1952B pubkey).
    /// 3. Samples [`ResourceGate`] (`when_idle_only` and `gpu_util <= max_gpu_percent`).
    /// 4. Enforces monotonic persisted daily hour budget & minimum viable floor (`5s`).
    /// 5. Leases one declarative task from `POST {api_base}/v1/rlvr/tasks/lease`.
    /// 6. Strictly validates Cloud schema, `signing_domain == "hanzo-rlvr-submit-v2"`,
    ///    `domain`, `pinned_model_id`, `pinned_model_sha`, RFC3339 `expires_at`, and zero extra fields.
    /// 7. Executes inference against local loopback `hanzo-engine` with timeout clamped to remaining budget.
    /// 8. Signs canonical `hanzo-rlvr-submit-v2` payload with ML-DSA-65 and submits to `POST {api_base}/v1/rlvr/tasks/submit`.
    pub async fn tick_once(self: &Arc<Self>) -> Result<RlvrTickOutcome, PublicRlvrError> {
        if self.shutdown.is_cancelled() {
            return Ok(RlvrTickOutcome::Shutdown);
        }
        let policy = self.load_and_verify_active_policy()?;

        // Runtime resource & idle gate (P1-1).
        let gate = Arc::clone(&self.resource_gate);
        let snap = tokio::task::spawn_blocking(move || gate.sample())
            .await
            .map_err(|e| PublicRlvrError::Transport(format!("resource gate join error: {e}")))?;
        if let Some(reason) = evaluate_resource_gate(&policy, &snap) {
            self.metrics
                .resource_busy_skips
                .fetch_add(1, Ordering::Relaxed);
            return Ok(RlvrTickOutcome::ResourceBusy { reason });
        }

        // Daily hour budget enforcement & timeout ceiling (P1-2).
        let now_secs = self.current_unix_secs();
        let remaining_budget_secs = {
            let mut budget = self.budget.lock().unwrap_or_else(|e| e.into_inner());
            if budget.is_exhausted(now_secs, policy.daily_budget_secs) {
                let used = budget.used_secs(now_secs);
                self.metrics.budget_skips.fetch_add(1, Ordering::Relaxed);
                return Ok(RlvrTickOutcome::BudgetExhausted {
                    used_secs: used,
                    limit_secs: policy.daily_budget_secs,
                });
            }
            budget.remaining_secs(now_secs, policy.daily_budget_secs)
        };

        let worker_lease = Arc::clone(self);
        let policy_clone = policy.clone();
        let maybe_lease =
            tokio::task::spawn_blocking(move || worker_lease.lease_task_sync(&policy_clone))
                .await
                .map_err(|e| PublicRlvrError::Transport(format!("lease task join error: {e}")))??;

        let Some(lease) = maybe_lease else {
            self.metrics.empty_queues.fetch_add(1, Ordering::Relaxed);
            return Ok(RlvrTickOutcome::EmptyQueue);
        };

        let validated = match validate_rlvr_lease(
            &lease,
            &self.expected_model_sha,
            self.cfg.max_tokens_cap,
            self.current_unix_secs() as i64,
        ) {
            Ok(v) => v,
            Err(err) => {
                self.metrics
                    .tasks_rejected_local
                    .fetch_add(1, Ordering::Relaxed);
                return Err(err);
            }
        };

        if self.shutdown.is_cancelled() {
            return Ok(RlvrTickOutcome::Shutdown);
        }

        let engine_url = self.engine_url.clone();
        let task_for_engine = validated.clone();
        // Clamp local inference timeout to remaining daily budget.
        let clamped_inf_timeout = self
            .cfg
            .inference_timeout
            .min(Duration::from_secs_f64(remaining_budget_secs.max(1.0)));
        let max_inf_bytes = self.cfg.max_inference_response_bytes;
        let started = Instant::now();
        let inf_res = tokio::task::spawn_blocking(move || {
            invoke_local_engine(&engine_url, &task_for_engine, clamped_inf_timeout, max_inf_bytes)
        })
        .await
        .map_err(|e| PublicRlvrError::InferenceFailed(format!("inference join error: {e}")))?;

        let elapsed = started.elapsed();
        {
            let now_after = self.current_unix_secs();
            self.budget
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .record_elapsed(now_after, elapsed);
        }
        let inf = inf_res?;

        if self.shutdown.is_cancelled() {
            return Ok(RlvrTickOutcome::Shutdown);
        }

        let submission = sign_rlvr_submission(
            &self.keypair,
            &validated.lease_id,
            &validated.task_id,
            &validated.model_sha,
            inf.final_answer,
            inf.reasoning_trace,
            self.wallet_address.as_deref(),
        )?;

        let worker_submit = Arc::clone(self);
        let submission_clone = submission.clone();
        let ack =
            tokio::task::spawn_blocking(move || worker_submit.submit_receipt_sync(&submission_clone))
                .await
                .map_err(|e| PublicRlvrError::Transport(format!("submit join error: {e}")))??;

        self.metrics.tasks_completed.fetch_add(1, Ordering::Relaxed);
        self.metrics
            .receipts_submitted
            .fetch_add(1, Ordering::Relaxed);
        if ack.verified {
            self.metrics
                .receipts_verified
                .fetch_add(1, Ordering::Relaxed);
        }

        Ok(RlvrTickOutcome::Submitted {
            lease_id: validated.lease_id,
            task_id: validated.task_id,
            verified: ack.verified,
            rollout_id: ack.rollout_id,
            epoch_id: ack.epoch_id,
            promotion_state: ack.promotion_state,
            credit_awarded_wei: ack.credit_awarded_wei,
            receipt_digest: ack.receipt_digest,
        })
    }

    /// Runs the sandboxed public RLVR worker loop until [`Self::shutdown`] is triggered
    /// or the local contribution policy is revoked/disabled.
    pub async fn run_loop(self: &Arc<Self>) -> Result<(), PublicRlvrError> {
        while !self.shutdown.is_cancelled() {
            match self.tick_once().await {
                Ok(RlvrTickOutcome::Shutdown) => break,
                Ok(RlvrTickOutcome::Submitted { .. }) => {
                    self.backoff
                        .lock()
                        .unwrap_or_else(|e| e.into_inner())
                        .reset();
                }
                Ok(RlvrTickOutcome::EmptyQueue)
                | Ok(RlvrTickOutcome::ResourceBusy { .. })
                | Ok(RlvrTickOutcome::BudgetExhausted { .. }) => {
                    let delay = self
                        .backoff
                        .lock()
                        .unwrap_or_else(|e| e.into_inner())
                        .next_delay();
                    tokio::select! {
                        _ = self.shutdown.cancelled() => break,
                        _ = tokio::time::sleep(delay) => {}
                    }
                }
                Err(err @ PublicRlvrError::PolicyMissing(_))
                | Err(err @ PublicRlvrError::PolicyRejected(_)) => {
                    return Err(err);
                }
                Err(err) => {
                    eprintln!("[public_rlvr] tick error (backing off): {err}");
                    let delay = self
                        .backoff
                        .lock()
                        .unwrap_or_else(|e| e.into_inner())
                        .next_delay();
                    tokio::select! {
                        _ = self.shutdown.cancelled() => break,
                        _ = tokio::time::sleep(delay) => {}
                    }
                }
            }
        }
        Ok(())
    }
}

// ---------------------------------------------------------------------------
// Opt-in CLI Entry Point (`hanzod public-rlvr ...`)
// ---------------------------------------------------------------------------

pub const PUBLIC_RLVR_USAGE: &str = "\
usage: hanzod public-rlvr --model-sha <64-hex> [options]

Run the sandboxed Public RLVR community worker (strictly HTTPS control plane + local loopback inference).
Auth token is read strictly from env HANZO_RLVR_TOKEN (fallback HANZO_API_KEY) — never CLI argv.

Options:
  --model-sha <sha256>    Required pinned 64-hex SHA-256 of the locally loaded Zen 8 checkpoint
  --model-id <org/model>  Preferred model ID advertised to RLVR Cloud (default: zenlm/zen8)
  --domain <domain>       Optional task domain filter: math | code | tool | reasoning
  --wallet <0x...>        Optional payout EVM address (0x + 40 hex chars, non-zero)
  --api-base <https://>   RLVR control-plane origin (default: https://api.hanzo.ai; strictly HTTPS)
  --engine-url <url>      Local loopback hanzo-engine URL (default: http://127.0.0.1:<port>)
  --policy <path>         Path to ML-DSA-65-signed policy.json (default: ~/.hanzo/contribute/policy.json)
  --key <path>            Path to ML-DSA-65 node seed (default: ~/.hanzo/contribute/node.ed25519)
  --max-tokens <n>        Upper cap on generated tokens per prompt (1..=16384, default: 4096)
  --once                  Execute a single lease/inference/submit cycle and exit
  -h, --help              Show this help text";

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PublicRlvrCliParsed {
    Help,
    Run {
        model_sha: String,
        model_id: Option<String>,
        domain: Option<String>,
        wallet: Option<String>,
        api_base: Option<String>,
        engine_url: Option<String>,
        policy_path: Option<PathBuf>,
        key_path: Option<PathBuf>,
        max_tokens: Option<u32>,
        once: bool,
    },
}

pub fn parse_cli_args(args: &[String]) -> Result<PublicRlvrCliParsed, String> {
    let mut model_sha: Option<String> = None;
    let mut model_id: Option<String> = None;
    let mut domain: Option<String> = None;
    let mut wallet: Option<String> = None;
    let mut api_base: Option<String> = None;
    let mut engine_url: Option<String> = None;
    let mut policy_path: Option<PathBuf> = None;
    let mut key_path: Option<PathBuf> = None;
    let mut max_tokens: Option<u32> = None;
    let mut once = false;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "-h" | "--help" | "help" => return Ok(PublicRlvrCliParsed::Help),
            "--once" => {
                once = true;
                i += 1;
            }
            "--model-sha" => {
                let val = args
                    .get(i + 1)
                    .ok_or_else(|| "--model-sha requires a value".to_string())?;
                model_sha = Some(val.clone());
                i += 2;
            }
            "--model-id" | "--model" => {
                let val = args
                    .get(i + 1)
                    .ok_or_else(|| format!("{} requires a value", args[i]))?;
                model_id = Some(val.clone());
                i += 2;
            }
            "--domain" => {
                let val = args
                    .get(i + 1)
                    .ok_or_else(|| "--domain requires a value".to_string())?;
                domain = Some(val.clone());
                i += 2;
            }
            "--wallet" => {
                let val = args
                    .get(i + 1)
                    .ok_or_else(|| "--wallet requires a value".to_string())?;
                wallet = Some(val.clone());
                i += 2;
            }
            "--api-base" => {
                let val = args
                    .get(i + 1)
                    .ok_or_else(|| "--api-base requires a value".to_string())?;
                api_base = Some(val.clone());
                i += 2;
            }
            "--engine-url" => {
                let val = args
                    .get(i + 1)
                    .ok_or_else(|| "--engine-url requires a value".to_string())?;
                engine_url = Some(val.clone());
                i += 2;
            }
            "--policy" => {
                let val = args
                    .get(i + 1)
                    .ok_or_else(|| "--policy requires a value".to_string())?;
                policy_path = Some(PathBuf::from(val));
                i += 2;
            }
            "--key" => {
                let val = args
                    .get(i + 1)
                    .ok_or_else(|| "--key requires a value".to_string())?;
                key_path = Some(PathBuf::from(val));
                i += 2;
            }
            "--max-tokens" => {
                let val = args
                    .get(i + 1)
                    .ok_or_else(|| "--max-tokens requires a value".to_string())?;
                let parsed: u32 = val
                    .parse()
                    .map_err(|_| format!("invalid --max-tokens {val:?}"))?;
                if parsed == 0 || parsed > MAX_TOKENS_HARD_CEILING {
                    return Err(format!(
                        "--max-tokens must be in 1..={MAX_TOKENS_HARD_CEILING} (got {parsed})"
                    ));
                }
                max_tokens = Some(parsed);
                i += 2;
            }
            other => {
                return Err(format!("unexpected argument {other:?}"));
            }
        }
    }

    let sha = model_sha
        .or_else(|| std::env::var("HANZO_RLVR_MODEL_SHA").ok())
        .filter(|s| !s.trim().is_empty())
        .ok_or_else(|| "--model-sha (or HANZO_RLVR_MODEL_SHA) is required".to_string())?;

    Ok(PublicRlvrCliParsed::Run {
        model_sha: sha,
        model_id,
        domain,
        wallet,
        api_base,
        engine_url,
        policy_path,
        key_path,
        max_tokens,
        once,
    })
}

/// Resolves contributor bearer token strictly from env (`HANZO_RLVR_TOKEN`, fallback `HANZO_API_KEY`).
pub fn resolve_cli_bearer_token_from(
    rlvr_token: Option<&str>,
    api_key: Option<&str>,
) -> Result<String, String> {
    rlvr_token
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .or_else(|| api_key.map(str::trim).filter(|s| !s.is_empty()))
        .map(str::to_owned)
        .ok_or_else(|| {
            "missing contributor auth token: set HANZO_RLVR_TOKEN (or HANZO_API_KEY) in environment"
                .to_string()
        })
}

/// Runs the `hanzod public-rlvr` CLI subcommand cleanly with SIGTERM/SIGINT cancellation.
pub async fn run_cli(args: &[String]) -> i32 {
    let parsed = match parse_cli_args(args) {
        Ok(PublicRlvrCliParsed::Help) => {
            println!("{PUBLIC_RLVR_USAGE}");
            return 0;
        }
        Ok(p) => p,
        Err(e) => {
            eprintln!("hanzod public-rlvr: {e}\n{PUBLIC_RLVR_USAGE}");
            return 2;
        }
    };

    let PublicRlvrCliParsed::Run {
        model_sha,
        model_id,
        domain,
        wallet,
        api_base,
        engine_url,
        policy_path,
        key_path,
        max_tokens,
        once,
    } = parsed
    else {
        return 0;
    };

    let token = match resolve_cli_bearer_token_from(
        std::env::var("HANZO_RLVR_TOKEN").ok().as_deref(),
        std::env::var("HANZO_API_KEY").ok().as_deref(),
    ) {
        Ok(t) => t,
        Err(e) => {
            eprintln!("hanzod public-rlvr: {e}");
            return 1;
        }
    };

    let mut cfg = PublicRlvrConfig::new(model_sha);
    cfg.bearer_token = Some(token);
    if let Some(mid) = model_id {
        cfg.preferred_model_id = mid;
    }
    if let Some(dom) = domain {
        cfg.preferred_domain = Some(dom);
    }
    if let Some(w) = wallet {
        cfg.wallet_address = Some(w);
    }
    if let Some(base) = api_base {
        cfg.api_base = base;
    }
    if let Some(eng) = engine_url {
        cfg.engine_url = eng;
    }
    if let Some(p) = policy_path {
        cfg.policy_path = p;
    }
    if let Some(k) = key_path {
        cfg.key_path = k;
    }
    if let Some(mt) = max_tokens {
        cfg.max_tokens_cap = mt;
    }

    let worker = match PublicRlvrWorker::new(cfg) {
        Ok(w) => Arc::new(w),
        Err(e) => {
            eprintln!("hanzod public-rlvr: refused to start: {e}");
            return 1;
        }
    };

    let shutdown = worker.shutdown_token();
    tokio::spawn(async move {
        #[cfg(unix)]
        {
            use tokio::signal::unix::{signal, SignalKind};
            let mut term = signal(SignalKind::terminate()).ok();
            let mut int = signal(SignalKind::interrupt()).ok();
            match (&mut term, &mut int) {
                (Some(t), Some(i)) => {
                    tokio::select! {
                        _ = t.recv() => {}
                        _ = i.recv() => {}
                    }
                }
                _ => {
                    let _ = tokio::signal::ctrl_c().await;
                }
            }
        }
        #[cfg(not(unix))]
        {
            let _ = tokio::signal::ctrl_c().await;
        }
        shutdown.cancel();
    });

    eprintln!(
        "hanzod public-rlvr: active node_id={} api={} engine={} model_sha={}",
        worker.node_id(),
        worker.api_base(),
        worker.engine_url(),
        worker.expected_model_sha()
    );

    if once {
        match worker.tick_once().await {
            Ok(outcome) => {
                eprintln!("hanzod public-rlvr: once outcome={outcome:?}");
                0
            }
            Err(e) => {
                eprintln!("hanzod public-rlvr: {e}");
                1
            }
        }
    } else {
        match worker.run_loop().await {
            Ok(()) => 0,
            Err(e) => {
                eprintln!("hanzod public-rlvr: stopped: {e}");
                1
            }
        }
    }
}
