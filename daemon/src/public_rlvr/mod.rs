// Copyright (C) 2026, Hanzo AI, Inc. All rights reserved.
// SPDX-License-Identifier: BSD-3-Clause-Eco

//! Sandboxed Public RLVR Worker Mode (`public_rlvr`) for `hanzod`.
//!
//! Allows any community member to safely contribute idle GPU/CPU compute to Zen 8 RLVR
//! and earn PoAI credits with strict isolation for both the contributor's host and
//! Hanzo's private infrastructure:
//!
//! - **Hard Policy & Resource Gate:** Reads and strictly verifies the local FIPS 204
//!   ML-DSA-65-signed `hanzo contribute` policy (`~/.hanzo/contribute/policy.json`).
//!   Unconditionally refuses to start or lease if `!enabled || consent_granted != Some(true)`,
//!   if the ML-DSA-65 signature is missing or invalid, or if resource/daily-hour caps are
//!   exceeded.
//! - **Strict Public Isolation Boundary:** Pulls ONLY declarative verifiable prompts over
//!   HTTPS from `POST {api_base}/v1/rlvr/tasks/lease` and submits signed receipts to
//!   `POST {api_base}/v1/rlvr/tasks/submit`. Hard-rejects shell execution, file paths,
//!   ZT tunneling (`.zt`), non-HTTPS `api_base` (except loopback in `#[cfg(test)]`),
//!   HTTP redirects, unknown payload fields, and unpinned `model_sha` mismatches.
//! - **Local Loopback Inference Only:** Calls ONLY a local loopback `hanzo-engine`
//!   OpenAI-compatible `/v1/chat/completions` endpoint (`127.0.0.1` / `localhost` / `[::1]`)
//!   with bounded `max_tokens`, bounded timeout, and zero cloud credentials forwarded.
//! - **Cryptographic ML-DSA-65 Receipt Signing:** Signs the exact canonical domain-separated
//!   submission payload:
//!   `"hanzo-rlvr-submit-v1\n" + lease_id + "\n" + task_id + "\n" + node_id + "\n" + model_sha + "\n" + sha256(final_answer)`
//!   using the node's persistent NIST FIPS 204 ML-DSA-65 key.
//! - **DoS Resilience & Graceful Shutdown:** Enforces bounded response bodies (both
//!   `Content-Length` pre-check and `Read::take(limit + 1)`), jittered exponential backoff
//!   on `204 No Content` / empty queue, and instant cancellation via [`ShutdownToken`].

#[cfg(test)]
mod tests;

use crate::engine::configured_standalone_engine_port;
use crate::network_worker::{
    derive_mldsa65_node_id, hex_decode, hex_lower, mldsa65_verify, ContributionPolicy, NodeKeypair,
    MLDSA65_PUBKEY_BYTES, MLDSA65_SIG_BYTES, POAI_SIG_ALG_MLDSA65,
};
use crate::paths;
use crate::zap_client::shared_http_agent_no_redirects;
use base64::engine::general_purpose::STANDARD as B64_STD;
use base64::Engine as _;
use ring::rand::{SecureRandom, SystemRandom};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::fmt;
use std::io::Read;
use std::net::Ipv6Addr;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use tokio::sync::watch;

/// Canonical production RLVR control-plane origin (strictly HTTPS).
pub const DEFAULT_RLVR_API_BASE: &str = "https://api.hanzo.ai";

/// Exact domain separation header for ML-DSA-65 RLVR submission signatures.
pub const RLVR_SUBMIT_DOMAIN: &str = "hanzo-rlvr-submit-v1";

/// Canonical RLVR lease endpoint path.
pub const RLVR_LEASE_PATH: &str = "/v1/rlvr/tasks/lease";

/// Canonical RLVR submission endpoint path.
pub const RLVR_SUBMIT_PATH: &str = "/v1/rlvr/tasks/submit";

/// Canonical local loopback OpenAI-compatible inference endpoint path.
pub const LOCAL_CHAT_COMPLETIONS_PATH: &str = "/v1/chat/completions";

/// Default upper cap on generated tokens per leased RLVR prompt.
pub const DEFAULT_MAX_TOKENS_CAP: u32 = 4096;

/// Default maximum HTTP response size for RLVR lease/submit responses (256 KiB).
pub const DEFAULT_MAX_RESPONSE_BYTES: usize = 256 * 1024;

/// Default maximum HTTP response size for local loopback inference responses (1 MiB).
pub const DEFAULT_MAX_INFERENCE_RESPONSE_BYTES: usize = 1024 * 1024;

/// Default maximum contribution policy file size on disk (256 KiB).
pub const DEFAULT_MAX_POLICY_BYTES: usize = 256 * 1024;

/// Default maximum combined prompt bytes across system prompt and messages (64 KiB).
pub const DEFAULT_MAX_PROMPT_BYTES: usize = 64 * 1024;

/// Maximum chat messages allowed in a single declarative RLVR task.
pub const DEFAULT_MAX_MESSAGES: usize = 64;

/// Maximum allowed length for canonical identifier fields (`lease_id`, `task_id`, `model`).
pub const MAX_IDENTIFIER_LEN: usize = 128;

/// Default timeout for RLVR control-plane HTTP calls.
pub const DEFAULT_API_TIMEOUT: Duration = Duration::from_secs(15);

/// Default timeout for local loopback `hanzo-engine` inference calls.
pub const DEFAULT_INFERENCE_TIMEOUT: Duration = Duration::from_secs(120);

/// Default initial backoff delay on `204 No Content` / empty queue.
pub const DEFAULT_BACKOFF_BASE: Duration = Duration::from_secs(2);

/// Default maximum backoff delay on consecutive empty queue / transient errors.
pub const DEFAULT_BACKOFF_MAX: Duration = Duration::from_secs(60);

/// Default GPU utilization cap when `max_gpu_percent` is omitted in policy.
pub const DEFAULT_MAX_GPU_PERCENT: u8 = 5;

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

const ALLOWED_TASK_KINDS: &[&str] = &[
    "rlvr",
    "rlvr_prompt",
    "rlvr_rollout",
    "rlvr_rollout_verify",
    "rlvr_verify",
    "public_rlvr",
    "declarative_prompt",
];

const ALLOWED_VERIFIER_TYPES: &[&str] = &[
    "exact_match",
    "math",
    "numeric",
    "symbolic",
    "json_schema",
    "unit_test_spec",
    "choice",
    "rubric",
    "declarative",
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
            Self::ModelShaMismatch { expected, received } => {
                write!(f, "model_sha mismatch: expected {expected}, got {received}")
            }
            Self::RejectedPayload(msg) => write!(f, "leased RLVR payload rejected: {msg}"),
            Self::ResponseTooLarge { endpoint, limit } => {
                write!(f, "response from {endpoint} exceeded max limit of {limit} bytes")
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

    /// Signals cancellation to all clones and waiters.
    pub fn cancel(&self) {
        let _ = self.tx.send(true);
    }

    /// Returns `true` if cancellation has been triggered.
    pub fn is_cancelled(&self) -> bool {
        *self.rx.borrow()
    }

    /// Completes immediately if already cancelled, or waits until [`Self::cancel`] is called.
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
// URL & SHA-256 Validation (strict fail-closed isolation boundary)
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
        || trimmed.contains("..")
    {
        return Err(
            "URL must not contain userinfo (@), query (?), fragment (#), backslash, or '..'"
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
    let clean_path = path.trim_end_matches('/');
    let normalized = format!("{scheme}://{authority}{clean_path}");
    Ok(ParsedStrictUrl {
        scheme,
        host,
        normalized,
    })
}

/// Validates the public RLVR control-plane `api_base`.
///
/// Requires `https://` and forbids `.zt` hosts, userinfo, query strings, fragments,
/// and control characters. Loopback `http://127.0.0.1` / `http://localhost` / `http://[::1]`
/// is accepted ONLY when `allow_loopback_http` is `true` (used strictly for local mock tests).
pub fn validate_api_base(raw: &str, allow_loopback_http: bool) -> Result<String, PublicRlvrError> {
    let parsed = parse_strict_url(raw).map_err(PublicRlvrError::InvalidApiBase)?;
    match parsed.scheme.as_str() {
        "https" => Ok(parsed.normalized),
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
/// Unconditionally requires strict loopback (`127.0.0.1`, `localhost`, or `[::1]`)
/// with `http://` or `https://` scheme. Rejects all LAN, WAN, `0.0.0.0`, `.zt`,
/// and IP-encoding bypasses.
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
            "non-loopback inference host {:?} is forbidden in public RLVR mode; only 127.0.0.1, localhost, or [::1] allowed",
            parsed.host
        )));
    }
    Ok(parsed.normalized)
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
    pub execution_classes: Vec<String>,
}

/// Loads `~/.hanzo/contribute/policy.json` with a hard byte bound to prevent OOM DoS.
pub fn load_policy_bounded(
    path: &Path,
    max_bytes: usize,
) -> Result<ContributionPolicy, PublicRlvrError> {
    if !path.is_file() {
        return Err(PublicRlvrError::PolicyMissing(format!(
            "policy file absent: {}",
            path.display()
        )));
    }
    let meta = std::fs::metadata(path)
        .map_err(|e| PublicRlvrError::PolicyRejected(format!("stat {}: {e}", path.display())))?;
    if meta.len() > max_bytes as u64 {
        return Err(PublicRlvrError::PolicyRejected(format!(
            "policy file {} exceeds max limit of {max_bytes} bytes",
            path.display()
        )));
    }
    let f = std::fs::File::open(path)
        .map_err(|e| PublicRlvrError::PolicyRejected(format!("open {}: {e}", path.display())))?;
    let mut buf = Vec::with_capacity((meta.len() as usize).min(max_bytes));
    f.take((max_bytes + 1) as u64)
        .read_to_end(&mut buf)
        .map_err(|e| PublicRlvrError::PolicyRejected(format!("read {}: {e}", path.display())))?;
    if buf.len() > max_bytes {
        return Err(PublicRlvrError::PolicyRejected(format!(
            "policy file {} exceeded max limit of {max_bytes} bytes",
            path.display()
        )));
    }
    serde_json::from_slice(&buf)
        .map_err(|e| PublicRlvrError::PolicyRejected(format!("parse {}: {e}", path.display())))
}

/// Strictly validates an ML-DSA-65-signed `hanzo contribute` policy for Public RLVR Mode.
///
/// Fail-closed invariants:
/// - `enabled == true`
/// - `consent_granted == Some(true)`
/// - Valid FIPS 204 ML-DSA-65 signature (`verify_signature()` succeeds unconditionally)
/// - `policy.node_id == keypair.node_id()` (binds policy to this node's signing key)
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
    policy
        .verify_signature()
        .map_err(|e| PublicRlvrError::PolicyRejected(format!("ML-DSA-65 policy check failed: {e}")))?;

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
        execution_classes: normalized_classes,
    })
}

// ---------------------------------------------------------------------------
// Daily Hour Budget Tracker & Jittered Exponential Backoff
// ---------------------------------------------------------------------------

/// Tracks active RLVR compute time per UTC calendar day (`unix_secs / 86_400`).
#[derive(Debug, Clone)]
pub struct DailyBudgetTracker {
    utc_day: u64,
    used_secs: f64,
}

impl DailyBudgetTracker {
    pub fn new(now_unix_secs: u64) -> Self {
        Self {
            utc_day: now_unix_secs / 86_400,
            used_secs: 0.0,
        }
    }

    fn maybe_rollover(&mut self, now_unix_secs: u64) {
        let day = now_unix_secs / 86_400;
        if day != self.utc_day {
            self.utc_day = day;
            self.used_secs = 0.0;
        }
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
        self.remaining_secs(now_unix_secs, limit_secs) <= 0.0
    }

    pub fn record_elapsed(&mut self, now_unix_secs: u64, elapsed: Duration) {
        self.maybe_rollover(now_unix_secs);
        let secs = elapsed.as_secs_f64();
        if secs.is_finite() && secs > 0.0 {
            self.used_secs += secs;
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

    /// Computes the next jittered delay using OS entropy and advances the attempt counter.
    pub fn next_delay(&mut self) -> Duration {
        let factor = 1u64.checked_shl(self.attempt.min(20)).unwrap_or(u64::MAX);
        let base_ms = self.base.as_millis() as u64;
        let max_ms = self.max.as_millis() as u64;
        let raw_ms = base_ms.saturating_mul(factor).min(max_ms).max(1);
        self.attempt = self.attempt.saturating_add(1);

        // Apply ±25% uniform jitter via OS entropy.
        let mut rand_bytes = [0u8; 8];
        let jitter_unit = if SystemRandom::new().fill(&mut rand_bytes).is_ok() {
            (u64::from_le_bytes(rand_bytes) as f64) / (u64::MAX as f64)
        } else {
            0.5
        };
        // Scale factor in [0.75, 1.25].
        let scale = 0.75 + (jitter_unit * 0.5);
        let jittered_ms = ((raw_ms as f64) * scale).round().max(1.0) as u64;
        Duration::from_millis(jittered_ms)
    }
}

// ---------------------------------------------------------------------------
// Declarative RLVR Wire Types & Strict Sandbox Validator
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct RlvrChatMessage {
    pub role: String,
    pub content: String,
    #[serde(flatten)]
    pub extra: BTreeMap<String, Value>,
}

/// Declarative verifiable RLVR task leased from `POST {api_base}/v1/rlvr/tasks/lease`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct RlvrTaskLease {
    pub lease_id: String,
    pub task_id: String,
    pub model_sha: String,
    #[serde(default)]
    pub model: Option<String>,
    #[serde(default)]
    pub task_kind: Option<String>,
    #[serde(default)]
    pub system_prompt: Option<String>,
    #[serde(default)]
    pub prompt: String,
    #[serde(default)]
    pub messages: Option<Vec<RlvrChatMessage>>,
    #[serde(default)]
    pub max_tokens: Option<u32>,
    #[serde(default)]
    pub temperature: Option<f64>,
    #[serde(default)]
    pub seed: Option<u64>,
    #[serde(default)]
    pub verifier_type: Option<String>,
    #[serde(default)]
    pub expires_at_unix: Option<i64>,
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
    pub model_sha: String,
    pub model: String,
    pub messages: Vec<SanitizedChatMessage>,
    pub max_tokens: u32,
    pub temperature: f64,
    pub seed: Option<u64>,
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

/// Strictly validates a leased RLVR task against the public sandbox boundary.
///
/// Hard-rejects:
/// - Any unknown/extra JSON field (explicitly categorizing shell, file-path, and ZT attempts)
/// - Disallowed `task_kind` or `verifier_type`
/// - `model_sha` mismatch against the locally pinned Zen 8 checkpoint
/// - Expired leases
/// - Path/URL/ZT attempts in `model`, `lease_id`, `task_id`, or prompt text
/// - Non-declarative message roles (e.g. `tool`, `function`) or unknown message keys
/// - Unbounded prompt size, message count, `max_tokens`, or non-finite `temperature`
pub fn validate_rlvr_lease(
    lease: &RlvrTaskLease,
    expected_model_sha: &str,
    default_model_name: &str,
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

    // 2. Canonical identifiers (no newlines, path separators, or control chars).
    validate_safe_identifier("lease_id", &lease.lease_id)?;
    validate_safe_identifier("task_id", &lease.task_id)?;

    // 3. Pinned model_sha verification.
    let expected_norm = normalize_model_sha(expected_model_sha)?;
    let received_norm = normalize_model_sha(&lease.model_sha)?;
    if received_norm != expected_norm {
        return Err(PublicRlvrError::ModelShaMismatch {
            expected: expected_norm,
            received: received_norm,
        });
    }

    // 4. Optional task_kind allowlist.
    if let Some(ref kind) = lease.task_kind {
        let norm = kind.trim().to_ascii_lowercase();
        if !ALLOWED_TASK_KINDS.contains(&norm.as_str()) {
            return Err(PublicRlvrError::RejectedPayload(format!(
                "task_kind {kind:?} is forbidden in public RLVR mode"
            )));
        }
    }

    // 5. Optional verifier_type allowlist.
    if let Some(ref vt) = lease.verifier_type {
        let norm = vt.trim().to_ascii_lowercase();
        if !ALLOWED_VERIFIER_TYPES.contains(&norm.as_str()) {
            return Err(PublicRlvrError::RejectedPayload(format!(
                "verifier_type {vt:?} is forbidden in public RLVR mode"
            )));
        }
    }

    // 6. Optional model name safety check (no paths, URLs, or .zt references).
    let model = match lease.model.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
        Some(m) => {
            validate_safe_identifier("model", m)?;
            let lower = m.to_ascii_lowercase();
            if lower.contains("://") || lower.ends_with(".zt") || lower.contains(".hanzo.zt") {
                return Err(PublicRlvrError::RejectedPayload(format!(
                    "model name {m:?} contains forbidden URI or ZT domain"
                )));
            }
            m.to_string()
        }
        None => default_model_name.to_string(),
    };

    // 7. Expiration check.
    if let Some(exp) = lease.expires_at_unix {
        if exp <= now_unix_secs {
            return Err(PublicRlvrError::RejectedPayload(format!(
                "lease expired at {exp} (now {now_unix_secs})"
            )));
        }
    }

    // 8. Bounded generation parameters.
    let cap = max_tokens_cap.max(1);
    let max_tokens = match lease.max_tokens {
        Some(0) => {
            return Err(PublicRlvrError::RejectedPayload(
                "max_tokens must be >= 1".to_string(),
            ));
        }
        Some(mt) if mt > cap => cap,
        Some(mt) => mt,
        None => cap.min(1024),
    };

    let temperature = match lease.temperature {
        Some(t) if !t.is_finite() || !(0.0..=2.0).contains(&t) => {
            return Err(PublicRlvrError::RejectedPayload(format!(
                "temperature must be finite in [0.0, 2.0] (got {t})"
            )));
        }
        Some(t) => t,
        None => 0.0,
    };

    // 9. Sanitize declarative prompt / chat messages.
    let mut sanitized = Vec::new();
    let mut total_bytes: usize = 0;

    if let Some(ref sys) = lease.system_prompt {
        if !sys.is_empty() {
            validate_prompt_text("system_prompt", sys)?;
            total_bytes = total_bytes.saturating_add(sys.len());
            sanitized.push(SanitizedChatMessage {
                role: "system".to_string(),
                content: sys.clone(),
            });
        }
    }

    if let Some(ref msgs) = lease.messages {
        if msgs.len() > DEFAULT_MAX_MESSAGES {
            return Err(PublicRlvrError::RejectedPayload(format!(
                "messages count {} exceeds max limit {DEFAULT_MAX_MESSAGES}",
                msgs.len()
            )));
        }
        for (idx, msg) in msgs.iter().enumerate() {
            if let Some((bad_key, _)) = msg.extra.iter().next() {
                let category = classify_forbidden_extra_key(bad_key);
                return Err(PublicRlvrError::RejectedPayload(format!(
                    "{category} forbidden inside messages[{idx}]: {bad_key:?}"
                )));
            }
            let role = msg.role.trim().to_ascii_lowercase();
            if !matches!(role.as_str(), "system" | "user" | "assistant") {
                return Err(PublicRlvrError::RejectedPayload(format!(
                    "disallowed message role {:?} at messages[{idx}] (only system/user/assistant allowed)",
                    msg.role
                )));
            }
            validate_prompt_text(&format!("messages[{idx}].content"), &msg.content)?;
            total_bytes = total_bytes.saturating_add(msg.content.len());
            sanitized.push(SanitizedChatMessage {
                role,
                content: msg.content.clone(),
            });
        }
    }

    if !lease.prompt.is_empty() {
        validate_prompt_text("prompt", &lease.prompt)?;
        total_bytes = total_bytes.saturating_add(lease.prompt.len());
        sanitized.push(SanitizedChatMessage {
            role: "user".to_string(),
            content: lease.prompt.clone(),
        });
    }

    if sanitized.is_empty() || total_bytes == 0 {
        return Err(PublicRlvrError::RejectedPayload(
            "leased task must provide a non-empty prompt or messages".to_string(),
        ));
    }
    if total_bytes > DEFAULT_MAX_PROMPT_BYTES {
        return Err(PublicRlvrError::RejectedPayload(format!(
            "total prompt size {total_bytes} bytes exceeds limit {DEFAULT_MAX_PROMPT_BYTES}"
        )));
    }

    Ok(ValidatedRlvrTask {
        lease_id: lease.lease_id.clone(),
        task_id: lease.task_id.clone(),
        model_sha: expected_norm,
        model,
        messages: sanitized,
        max_tokens,
        temperature,
        seed: lease.seed,
    })
}

// ---------------------------------------------------------------------------
// Cryptographic ML-DSA-65 Receipt Signing & Verification
// ---------------------------------------------------------------------------

/// Computes lowercase 64-char hex SHA-256 of UTF-8 text.
pub fn sha256_hex(data: &[u8]) -> String {
    hex_lower(&Sha256::digest(data))
}

/// Constructs the exact canonical domain-separated RLVR submission payload:
///
/// `"hanzo-rlvr-submit-v1\n" + lease_id + "\n" + task_id + "\n" + node_id + "\n" + model_sha + "\n" + sha256(final_answer)`
pub fn canonical_submit_payload(
    lease_id: &str,
    task_id: &str,
    node_id: &str,
    model_sha: &str,
    final_answer_sha256: &str,
) -> Result<String, PublicRlvrError> {
    for (name, val) in [
        ("lease_id", lease_id),
        ("task_id", task_id),
        ("node_id", node_id),
        ("model_sha", model_sha),
        ("answer_sha256", final_answer_sha256),
    ] {
        if val.is_empty() || val.contains('\n') || val.contains('\r') || val.contains('\0') {
            return Err(PublicRlvrError::Crypto(format!(
                "canonical signing field {name} is empty or contains forbidden newline/NUL"
            )));
        }
    }
    let model_sha_norm = normalize_model_sha(model_sha)?;
    let answer_sha_norm = normalize_model_sha(final_answer_sha256)
        .map_err(|_| PublicRlvrError::Crypto("answer_sha256 must be 64 hex chars".to_string()))?;
    Ok(format!(
        "{RLVR_SUBMIT_DOMAIN}\n{lease_id}\n{task_id}\n{node_id}\n{model_sha_norm}\n{answer_sha_norm}"
    ))
}

/// Signed receipt submitted to `POST {api_base}/v1/rlvr/tasks/submit`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct RlvrSubmitRequest {
    pub version: u32,
    pub sig_alg: String,
    pub lease_id: String,
    pub task_id: String,
    pub node_id: String,
    pub public_key_b64: String,
    pub model_sha: String,
    pub final_answer: String,
    pub answer_sha256: String,
    pub signature_b64: String,
    pub prompt_tokens: u64,
    pub completion_tokens: u64,
    pub compute_ms: u64,
}

/// Server acknowledgement returned by `POST {api_base}/v1/rlvr/tasks/submit`.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct RlvrSubmitResponse {
    #[serde(default)]
    pub accepted: bool,
    #[serde(default)]
    pub receipt_id: Option<String>,
    #[serde(default)]
    pub poai_credits_micro: Option<u64>,
    #[serde(default)]
    pub reason: Option<String>,
}

/// Signs an RLVR task result with the node's NIST FIPS 204 ML-DSA-65 keypair and
/// self-verifies the produced receipt before returning.
#[allow(clippy::too_many_arguments)]
pub fn sign_rlvr_submission(
    keypair: &NodeKeypair,
    lease_id: &str,
    task_id: &str,
    model_sha: &str,
    final_answer: String,
    prompt_tokens: u64,
    completion_tokens: u64,
    compute_ms: u64,
) -> Result<RlvrSubmitRequest, PublicRlvrError> {
    let node_id = keypair.node_id();
    let model_sha_norm = normalize_model_sha(model_sha)?;
    let answer_sha256 = sha256_hex(final_answer.as_bytes());
    let canonical = canonical_submit_payload(
        lease_id,
        task_id,
        &node_id,
        &model_sha_norm,
        &answer_sha256,
    )?;
    let sig = keypair.sign(canonical.as_bytes());
    let req = RlvrSubmitRequest {
        version: 1,
        sig_alg: POAI_SIG_ALG_MLDSA65.to_string(),
        lease_id: lease_id.to_string(),
        task_id: task_id.to_string(),
        node_id,
        public_key_b64: keypair.public_key_b64(),
        model_sha: model_sha_norm,
        final_answer,
        answer_sha256,
        signature_b64: B64_STD.encode(sig),
        prompt_tokens,
        completion_tokens,
        compute_ms,
    };
    verify_rlvr_submission(&req)?;
    Ok(req)
}

/// Verifies an [`RlvrSubmitRequest`]'s SHA-256 answer commitment, node ID binding,
/// and NIST FIPS 204 ML-DSA-65 signature over the canonical payload.
pub fn verify_rlvr_submission(req: &RlvrSubmitRequest) -> Result<(), PublicRlvrError> {
    if req.version != 1 {
        return Err(PublicRlvrError::Crypto(format!(
            "unsupported submission version {}",
            req.version
        )));
    }
    if req.sig_alg != POAI_SIG_ALG_MLDSA65 {
        return Err(PublicRlvrError::Crypto(format!(
            "unsupported sig_alg {:?}; expected {POAI_SIG_ALG_MLDSA65:?}",
            req.sig_alg
        )));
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
    let expected_answer_sha = sha256_hex(req.final_answer.as_bytes());
    if expected_answer_sha != req.answer_sha256 {
        return Err(PublicRlvrError::Crypto(
            "answer_sha256 does not match sha256(final_answer)".to_string(),
        ));
    }
    let canonical = canonical_submit_payload(
        &req.lease_id,
        &req.task_id,
        &req.node_id,
        &req.model_sha,
        &req.answer_sha256,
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
// Bounded HTTP Transport (no redirects, DoS-safe body limits)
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
    url: &str,
    endpoint: &str,
    body_bytes: &[u8],
    timeout: Duration,
    max_response_bytes: usize,
    bearer_token: Option<&str>,
) -> Result<(u16, Vec<u8>), PublicRlvrError> {
    let mut req = shared_http_agent_no_redirects()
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
    pub final_answer: String,
    pub prompt_tokens: u64,
    pub completion_tokens: u64,
    pub compute_ms: u64,
}

/// Invokes ONLY a local loopback `hanzo-engine` `/v1/chat/completions` endpoint with
/// bounded `max_tokens`, bounded timeout, bounded response body, and zero cloud credentials.
pub fn invoke_local_engine(
    engine_url: &str,
    task: &ValidatedRlvrTask,
    timeout: Duration,
    max_response_bytes: usize,
) -> Result<LocalInferenceResult, PublicRlvrError> {
    let base = validate_engine_url(engine_url)?;
    let url = format!("{base}{LOCAL_CHAT_COMPLETIONS_PATH}");

    let mut req_obj = json!({
        "model": task.model,
        "messages": task.messages,
        "max_tokens": task.max_tokens,
        "temperature": task.temperature,
        "stream": false,
    });
    if let Some(seed) = task.seed {
        req_obj["seed"] = json!(seed);
    }
    let body_bytes = serde_json::to_vec(&req_obj)
        .map_err(|e| PublicRlvrError::InferenceFailed(format!("serialize request: {e}")))?;

    let started = Instant::now();
    // Never forward any cloud bearer token to local inference.
    let (status, resp_bytes) = post_json_bounded(
        &url,
        LOCAL_CHAT_COMPLETIONS_PATH,
        &body_bytes,
        timeout,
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
    let final_answer = message
        .get("content")
        .and_then(Value::as_str)
        .ok_or_else(|| {
            PublicRlvrError::InferenceFailed(
                "response missing string choices[0].message.content".to_string(),
            )
        })?
        .to_string();

    let prompt_tokens = parsed
        .pointer("/usage/prompt_tokens")
        .and_then(Value::as_u64)
        .unwrap_or(0);
    let completion_tokens = parsed
        .pointer("/usage/completion_tokens")
        .and_then(Value::as_u64)
        .unwrap_or(0);

    Ok(LocalInferenceResult {
        final_answer,
        prompt_tokens,
        completion_tokens,
        compute_ms,
    })
}

// ---------------------------------------------------------------------------
// Configuration, Metrics & PublicRlvrWorker
// ---------------------------------------------------------------------------

#[derive(Debug, Clone)]
pub struct PublicRlvrConfig {
    pub api_base: String,
    pub engine_url: String,
    pub expected_model_sha: String,
    pub default_model_name: String,
    pub policy_path: PathBuf,
    pub key_path: PathBuf,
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

impl PublicRlvrConfig {
    /// Creates a production-safe config (`https://api.hanzo.ai`, local loopback `hanzo-engine`,
    /// `~/.hanzo/contribute/policy.json` and keypair). Non-HTTPS `api_base` is always rejected.
    pub fn new(expected_model_sha: impl Into<String>) -> Self {
        let port = configured_standalone_engine_port();
        Self {
            api_base: DEFAULT_RLVR_API_BASE.to_string(),
            engine_url: format!("http://127.0.0.1:{port}"),
            expected_model_sha: expected_model_sha.into(),
            default_model_name: "zen8".to_string(),
            policy_path: paths::contribute_policy(),
            key_path: paths::contribute_key(),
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
}

#[derive(Debug, Default)]
pub struct PublicRlvrMetrics {
    pub lease_requests: AtomicU64,
    pub empty_queues: AtomicU64,
    pub budget_skips: AtomicU64,
    pub tasks_rejected_local: AtomicU64,
    pub tasks_completed: AtomicU64,
    pub receipts_submitted: AtomicU64,
    pub receipts_accepted: AtomicU64,
}

#[derive(Debug, Clone, PartialEq)]
pub enum RlvrTickOutcome {
    Shutdown,
    EmptyQueue,
    BudgetExhausted {
        used_secs: f64,
        limit_secs: f64,
    },
    Submitted {
        lease_id: String,
        task_id: String,
        accepted: bool,
        receipt_id: Option<String>,
        poai_credits_micro: Option<u64>,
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
    keypair: Arc<NodeKeypair>,
    budget: Mutex<DailyBudgetTracker>,
    backoff: Mutex<JitteredBackoff>,
    shutdown: ShutdownToken,
    pub metrics: PublicRlvrMetrics,
    now_override: Mutex<Option<u64>>,
}

impl PublicRlvrWorker {
    /// Constructs a sandboxed public RLVR worker after enforcing ALL fail-closed startup gates:
    /// - Valid HTTPS `api_base` (no `.zt`, no userinfo/query/fragment)
    /// - Valid loopback-only `engine_url`
    /// - Valid 64-hex pinned `expected_model_sha`
    /// - Persistent ML-DSA-65 node keypair
    /// - Local ML-DSA-65-signed `hanzo contribute` policy with `enabled == true` and
    ///   `consent_granted == Some(true)` bound to the node's keypair.
    pub fn new(cfg: PublicRlvrConfig) -> Result<Self, PublicRlvrError> {
        let api_base = validate_api_base(&cfg.api_base, cfg.loopback_http_api_allowed())?;
        let engine_url = validate_engine_url(&cfg.engine_url)?;
        let expected_model_sha = normalize_model_sha(&cfg.expected_model_sha)?;
        if cfg.max_tokens_cap == 0 {
            return Err(PublicRlvrError::RejectedPayload(
                "max_tokens_cap must be >= 1".to_string(),
            ));
        }
        let keypair = Arc::new(
            NodeKeypair::load_or_create(&cfg.key_path).map_err(PublicRlvrError::Crypto)?,
        );
        // Hard policy gate at startup: refuse to construct/start if policy is missing,
        // disabled, unconsented, unsigned, tampered, or bound to a different key.
        let policy = load_policy_bounded(&cfg.policy_path, DEFAULT_MAX_POLICY_BYTES)?;
        let _validated = validate_public_rlvr_policy(&policy, &keypair)?;

        let now = system_now_unix_secs();
        let backoff = JitteredBackoff::new(cfg.backoff_base, cfg.backoff_max);
        Ok(Self {
            cfg,
            api_base,
            engine_url,
            expected_model_sha,
            keypair,
            budget: Mutex::new(DailyBudgetTracker::new(now)),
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

    fn current_unix_secs(&self) -> u64 {
        if let Some(ts) = *self.now_override.lock().unwrap() {
            return ts;
        }
        system_now_unix_secs()
    }

    #[cfg(test)]
    pub(crate) fn set_clock_for_test(&self, unix_secs: u64) {
        *self.now_override.lock().unwrap() = Some(unix_secs);
    }

    #[cfg(test)]
    pub(crate) fn record_budget_elapsed_for_test(&self, elapsed: Duration) {
        let now = self.current_unix_secs();
        self.budget.lock().unwrap().record_elapsed(now, elapsed);
    }

    fn load_and_verify_active_policy(&self) -> Result<ValidatedResourcePolicy, PublicRlvrError> {
        let policy = load_policy_bounded(&self.cfg.policy_path, DEFAULT_MAX_POLICY_BYTES)?;
        validate_public_rlvr_policy(&policy, &self.keypair)
    }

    fn lease_task_sync(
        &self,
        policy: &ValidatedResourcePolicy,
    ) -> Result<Option<RlvrTaskLease>, PublicRlvrError> {
        // Re-verify isolation boundary before every outbound network call.
        let base = validate_api_base(&self.api_base, self.cfg.loopback_http_api_allowed())?;
        let url = format!("{base}{RLVR_LEASE_PATH}");
        let lease_req = json!({
            "node_id": policy.node_id,
            "public_key_b64": self.keypair.public_key_b64(),
            "model_sha": self.expected_model_sha,
            "execution_classes": policy.execution_classes,
            "max_gpu_percent": policy.max_gpu_percent,
            "max_cpu_cores": policy.max_cpu_cores,
            "max_memory_gb": policy.max_memory_gb,
            "max_tokens_cap": self.cfg.max_tokens_cap,
        });
        let req_bytes = serde_json::to_vec(&lease_req)
            .map_err(|e| PublicRlvrError::Transport(format!("serialize lease request: {e}")))?;

        self.metrics.lease_requests.fetch_add(1, Ordering::Relaxed);
        let (status, resp_bytes) = post_json_bounded(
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
        // Treat `{ "task": null }` (with no other keys) as an explicit empty queue response.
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
            return Ok(RlvrSubmitResponse {
                accepted: true,
                ..Default::default()
            });
        }
        serde_json::from_slice(&resp_bytes)
            .map_err(|e| PublicRlvrError::Transport(format!("decode submit response: {e}")))
    }

    /// Executes a single sandboxed RLVR worker cycle:
    /// 1. Checks shutdown token.
    /// 2. Re-verifies the ML-DSA-65-signed local contribution policy.
    /// 3. Enforces the daily hour budget.
    /// 4. Leases one declarative task from `POST {api_base}/v1/rlvr/tasks/lease`.
    /// 5. Strictly validates the task payload and pinned `model_sha`.
    /// 6. Executes inference against local loopback `hanzo-engine` `/v1/chat/completions`.
    /// 7. Signs the canonical receipt with ML-DSA-65 and submits to `POST {api_base}/v1/rlvr/tasks/submit`.
    pub async fn tick_once(self: &Arc<Self>) -> Result<RlvrTickOutcome, PublicRlvrError> {
        if self.shutdown.is_cancelled() {
            return Ok(RlvrTickOutcome::Shutdown);
        }
        let policy = self.load_and_verify_active_policy()?;

        let now_secs = self.current_unix_secs();
        {
            let mut budget = self.budget.lock().unwrap();
            if budget.is_exhausted(now_secs, policy.daily_budget_secs) {
                let used = budget.used_secs(now_secs);
                self.metrics.budget_skips.fetch_add(1, Ordering::Relaxed);
                return Ok(RlvrTickOutcome::BudgetExhausted {
                    used_secs: used,
                    limit_secs: policy.daily_budget_secs,
                });
            }
        }

        let worker_lease = Arc::clone(self);
        let policy_clone = policy.clone();
        let maybe_lease = tokio::task::spawn_blocking(move || worker_lease.lease_task_sync(&policy_clone))
            .await
            .map_err(|e| PublicRlvrError::Transport(format!("lease task join error: {e}")))??;

        let Some(lease) = maybe_lease else {
            self.metrics.empty_queues.fetch_add(1, Ordering::Relaxed);
            return Ok(RlvrTickOutcome::EmptyQueue);
        };

        let validated = match validate_rlvr_lease(
            &lease,
            &self.expected_model_sha,
            &self.cfg.default_model_name,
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
        let inf_timeout = self.cfg.inference_timeout;
        let max_inf_bytes = self.cfg.max_inference_response_bytes;
        let started = Instant::now();
        let inf_res = tokio::task::spawn_blocking(move || {
            invoke_local_engine(&engine_url, &task_for_engine, inf_timeout, max_inf_bytes)
        })
        .await
        .map_err(|e| PublicRlvrError::InferenceFailed(format!("inference join error: {e}")))?;

        // Always account for local compute wall-clock time against daily hour budget.
        let elapsed = started.elapsed();
        {
            let now_after = self.current_unix_secs();
            self.budget
                .lock()
                .unwrap()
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
            inf.prompt_tokens,
            inf.completion_tokens,
            inf.compute_ms,
        )?;

        let worker_submit = Arc::clone(self);
        let submission_clone = submission.clone();
        let ack = tokio::task::spawn_blocking(move || {
            worker_submit.submit_receipt_sync(&submission_clone)
        })
        .await
        .map_err(|e| PublicRlvrError::Transport(format!("submit join error: {e}")))??;

        self.metrics.tasks_completed.fetch_add(1, Ordering::Relaxed);
        self.metrics
            .receipts_submitted
            .fetch_add(1, Ordering::Relaxed);
        if ack.accepted {
            self.metrics
                .receipts_accepted
                .fetch_add(1, Ordering::Relaxed);
        }

        Ok(RlvrTickOutcome::Submitted {
            lease_id: validated.lease_id,
            task_id: validated.task_id,
            accepted: ack.accepted,
            receipt_id: ack.receipt_id,
            poai_credits_micro: ack.poai_credits_micro,
        })
    }

    /// Runs the sandboxed public RLVR worker loop until [`Self::shutdown`] is triggered
    /// or the local contribution policy is revoked/disabled.
    pub async fn run_loop(self: &Arc<Self>) -> Result<(), PublicRlvrError> {
        while !self.shutdown.is_cancelled() {
            match self.tick_once().await {
                Ok(RlvrTickOutcome::Shutdown) => break,
                Ok(RlvrTickOutcome::Submitted { .. }) => {
                    self.backoff.lock().unwrap().reset();
                }
                Ok(RlvrTickOutcome::EmptyQueue) | Ok(RlvrTickOutcome::BudgetExhausted { .. }) => {
                    let delay = self.backoff.lock().unwrap().next_delay();
                    tokio::select! {
                        _ = self.shutdown.cancelled() => break,
                        _ = tokio::time::sleep(delay) => {}
                    }
                }
                Err(err @ PublicRlvrError::PolicyMissing(_))
                | Err(err @ PublicRlvrError::PolicyRejected(_)) => {
                    // Fail-closed immediately if the user disables or revokes policy consent.
                    return Err(err);
                }
                Err(err) => {
                    eprintln!("[public_rlvr] tick error (backing off): {err}");
                    let delay = self.backoff.lock().unwrap().next_delay();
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

Options:
  --model-sha <sha256>    Required pinned 64-hex SHA-256 of the locally loaded Zen 8 checkpoint
  --api-base <https://>   RLVR control-plane origin (default: https://api.hanzo.ai; strictly HTTPS)
  --engine-url <url>      Local loopback hanzo-engine URL (default: http://127.0.0.1:<port>)
  --model <name>          Default model identifier sent to local hanzo-engine (default: zen8)
  --policy <path>         Path to ML-DSA-65-signed policy.json (default: ~/.hanzo/contribute/policy.json)
  --key <path>            Path to ML-DSA-65 node seed (default: ~/.hanzo/contribute/node.ed25519)
  --max-tokens <n>        Upper cap on generated tokens per prompt (default: 4096)
  --once                  Execute a single lease/inference/submit cycle and exit
  -h, --help              Show this help text";

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PublicRlvrCliParsed {
    Help,
    Run {
        model_sha: String,
        api_base: Option<String>,
        engine_url: Option<String>,
        model: Option<String>,
        policy_path: Option<PathBuf>,
        key_path: Option<PathBuf>,
        max_tokens: Option<u32>,
        once: bool,
    },
}

pub fn parse_cli_args(args: &[String]) -> Result<PublicRlvrCliParsed, String> {
    let mut model_sha: Option<String> = None;
    let mut api_base: Option<String> = None;
    let mut engine_url: Option<String> = None;
    let mut model: Option<String> = None;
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
            "--model" => {
                let val = args
                    .get(i + 1)
                    .ok_or_else(|| "--model requires a value".to_string())?;
                model = Some(val.clone());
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
        api_base,
        engine_url,
        model,
        policy_path,
        key_path,
        max_tokens,
        once,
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
        api_base,
        engine_url,
        model,
        policy_path,
        key_path,
        max_tokens,
        once,
    } = parsed
    else {
        return 0;
    };

    let mut cfg = PublicRlvrConfig::new(model_sha);
    if let Some(base) = api_base {
        cfg.api_base = base;
    }
    if let Some(eng) = engine_url {
        cfg.engine_url = eng;
    }
    if let Some(m) = model {
        cfg.default_model_name = m;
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
