// Copyright (C) 2026, Hanzo AI, Inc. All rights reserved.
// SPDX-License-Identifier: BSD-3-Clause-Eco

//! `/v1/research`: Native Hanzo Dō research & candidate execution subsystem in `hanzod`
//! (HIP-1400, HIP-1401, HIP-1403, HIP-1404).
//!
//! Executes authorized scientific experiments and evolutionary candidates locally
//! (or via linked-desktop HIP-1350 relay), preferring hardware-isolated `hanzo-vm`
//! microVM execution when installed, enforcing pre-registered `max_compute_seconds`
//! budgets, content-addressing artifacts with SHA-256, persisting durable run
//! state in WAL SQLite across restarts, and synchronizing completed Evidence +
//! Run records to Hanzo Cloud (`/v1/research/{artifacts,runs}`).

use crate::ledger::Ledger;
use crate::me;
use crate::paths;
use crate::proc;
use crate::table::{Fut, Reply, Subsystem};
use crate::zap::{Request, Response};
use base64::Engine as _;
use rusqlite::{params, Connection, OptionalExtension};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::ffi::OsStr;
use std::io;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use tokio::io::{AsyncRead, AsyncReadExt};
use tokio::process::Command;
use tokio::sync::Notify;

pub const STANDARD_JSON: &str = include_str!("../../hanzo-standard.json");

const DEFAULT_CLOUD_API: &str = "https://api.hanzo.ai";
const DEFAULT_MAX_COMPUTE_SECONDS: u64 = 600;
const MAX_COMPUTE_SECONDS: u64 = 86_400;
/// A `running` row this old belongs to a process that is gone: no run may ask for
/// longer than `MAX_COMPUTE_SECONDS`, and an hour covers the upload after it.
const STALE_RUN_SECONDS: u64 = MAX_COMPUTE_SECONDS + 3_600;
const DEFAULT_BENCH_TIMEOUT_SECONDS: u64 = 300;
const MAX_CAPTURE_BYTES: usize = 2 * 1024 * 1024;
const MAX_SHARE_RESOURCE_PCT: u8 = 95;

/// Allowed decentralized research & compute sharing pools (HIP-1475 / HIP-1477).
pub const ALLOWED_SHARE_POOLS: &[&str] = &[
    "open-research",
    "open-source",
    "free-network",
    "idle-resale",
    "intelligence-resale",
];

/// Allowed sharing tiers.
pub const ALLOWED_SHARE_TIERS: &[&str] = &["public", "org", "private", "research"];

/// Canonical `hanzo-gen --backend <id>` identifiers.
pub const CANONICAL_GEN_BACKENDS: &[&str] = &[
    "dev", "claude", "codex", "cursor", "agy", "gemini", "qwen", "opencode", "kilo", "crush",
    "pi", "copilot", "amp", "grok", "muse",
];

struct HarnessSpec {
    id: &'static str,
    name: &'static str,
    role: &'static str,
    binaries: &'static [&'static str],
    gen_backend: Option<&'static str>,
    credential_modes: &'static [&'static str],
}

const HARNESS_SPECS: &[HarnessSpec] = &[
    HarnessSpec {
        id: "hanzo-gen",
        name: "Hanzo Gen (Native Orchestrator)",
        role: "native-orchestrator",
        binaries: &["hanzo-gen"],
        gen_backend: Some("dev"),
        credential_modes: &["hanzo_iam", "api_key", "local_model"],
    },
    HarnessSpec {
        id: "zen7",
        name: "Zen7 / Hanzo",
        role: "native-agent",
        binaries: &["zen7", "hanzo"],
        gen_backend: Some("dev"),
        credential_modes: &["hanzo_iam", "api_key", "local_model"],
    },
    HarnessSpec {
        id: "dev",
        name: "Hanzo Dev",
        role: "native-agent",
        binaries: &["hanzo-dev", "hanzo"],
        gen_backend: Some("dev"),
        credential_modes: &["hanzo_iam", "api_key", "local_model"],
    },
    HarnessSpec {
        id: "claude",
        name: "Claude Code",
        role: "third-party-agent",
        binaries: &["claude"],
        gen_backend: Some("claude"),
        credential_modes: &["hanzo_cloud_metered", "api_key", "local_model"],
    },
    HarnessSpec {
        id: "codex",
        name: "OpenAI Codex",
        role: "third-party-agent",
        binaries: &["codex"],
        gen_backend: Some("codex"),
        credential_modes: &["hanzo_cloud_metered", "api_key", "local_model"],
    },
    HarnessSpec {
        id: "gemini",
        name: "Gemini CLI",
        role: "third-party-agent",
        binaries: &["gemini"],
        gen_backend: Some("gemini"),
        credential_modes: &["hanzo_cloud_metered", "api_key", "local_model"],
    },
    HarnessSpec {
        id: "cursor",
        name: "Cursor Agent",
        role: "third-party-agent",
        binaries: &["cursor-agent", "cursor"],
        gen_backend: Some("cursor"),
        credential_modes: &["hanzo_cloud_metered", "api_key", "local_model"],
    },
    HarnessSpec {
        id: "agy",
        name: "Antigravity",
        role: "third-party-agent",
        binaries: &["agy"],
        gen_backend: Some("agy"),
        credential_modes: &["hanzo_cloud_metered", "api_key", "local_model"],
    },
    HarnessSpec {
        id: "qwen",
        name: "Qwen Code",
        role: "third-party-agent",
        binaries: &["qwen"],
        gen_backend: Some("qwen"),
        credential_modes: &["hanzo_cloud_metered", "api_key", "local_model"],
    },
    HarnessSpec {
        id: "opencode",
        name: "OpenCode",
        role: "third-party-agent",
        binaries: &["opencode"],
        gen_backend: Some("opencode"),
        credential_modes: &["hanzo_cloud_metered", "api_key", "local_model"],
    },
    HarnessSpec {
        id: "aider",
        name: "Aider",
        role: "third-party-agent",
        binaries: &["aider"],
        gen_backend: None,
        credential_modes: &["hanzo_cloud_metered", "api_key", "local_model"],
    },
    HarnessSpec {
        id: "kilo",
        name: "Kilo Code",
        role: "third-party-agent",
        binaries: &["kilo", "kilocode"],
        gen_backend: Some("kilo"),
        credential_modes: &["hanzo_cloud_metered", "api_key", "local_model"],
    },
    HarnessSpec {
        id: "crush",
        name: "Crush",
        role: "third-party-agent",
        binaries: &["crush"],
        gen_backend: Some("crush"),
        credential_modes: &["hanzo_cloud_metered", "api_key", "local_model"],
    },
    HarnessSpec {
        id: "pi",
        name: "Pi",
        role: "third-party-agent",
        binaries: &["pi"],
        gen_backend: Some("pi"),
        credential_modes: &["hanzo_cloud_metered", "api_key", "local_model"],
    },
    HarnessSpec {
        id: "copilot",
        name: "GitHub Copilot CLI",
        role: "third-party-agent",
        binaries: &["copilot", "github-copilot-cli"],
        gen_backend: Some("copilot"),
        credential_modes: &["hanzo_cloud_metered", "api_key", "local_model"],
    },
    HarnessSpec {
        id: "amp",
        name: "Amp",
        role: "third-party-agent",
        binaries: &["amp"],
        gen_backend: Some("amp"),
        credential_modes: &["hanzo_cloud_metered", "api_key", "local_model"],
    },
    HarnessSpec {
        id: "grok",
        name: "Grok CLI",
        role: "third-party-agent",
        binaries: &["grok"],
        gen_backend: Some("grok"),
        credential_modes: &["hanzo_cloud_metered", "api_key", "local_model"],
    },
    HarnessSpec {
        id: "muse",
        name: "Muse",
        role: "third-party-agent",
        binaries: &["muse"],
        gen_backend: Some("muse"),
        credential_modes: &["hanzo_cloud_metered", "api_key", "local_model"],
    },
];

fn is_supported_harness_id(id: &str) -> bool {
    id == "hanzo" || HARNESS_SPECS.iter().any(|s| s.id == id)
}

fn canonical_harness_id(raw: &str) -> String {
    let trimmed = raw.trim().to_ascii_lowercase();
    if trimmed == "hanzo" {
        "zen7".to_string()
    } else {
        trimmed
    }
}

fn gen_backend_for_harness(id: &str) -> Option<&'static str> {
    let norm = canonical_harness_id(id);
    HARNESS_SPECS
        .iter()
        .find(|s| s.id == norm)
        .and_then(|s| s.gen_backend)
}

fn normalize_cred_token(raw: &str) -> String {
    raw.trim()
        .to_ascii_lowercase()
        .replace(['-', ' '], "_")
}

fn is_forbidden_credential_source(raw: &str) -> bool {
    let norm = normalize_cred_token(raw);
    matches!(
        norm.as_str(),
        "consumer_subscription"
            | "personal_subscription"
            | "oauth_consumer"
            | "consumer_oauth"
            | "personal_oauth"
            | "subscription_pooling"
            | "account_sharing"
            | "session_cookie"
            | "browser_session"
            | "claude_pro"
            | "claude_max"
            | "chatgpt_plus"
            | "chatgpt_pro"
            | "copilot_individual"
            | "gemini_advanced"
    ) || norm.starts_with("consumer_subscription")
        || norm.starts_with("personal_subscription")
        || norm.contains("subscription_pool")
        || norm.contains("consumer_oauth")
}

fn is_forbidden_policy_key(raw: &str) -> bool {
    let norm = normalize_cred_token(raw);
    matches!(
        norm.as_str(),
        "consumer_subscription"
            | "personal_subscription"
            | "consumer_token"
            | "oauth_token"
            | "access_token"
            | "refresh_token"
            | "session_cookie"
            | "session_token"
            | "browser_session"
            | "cookie"
            | "cookies"
            | "subscription_token"
            | "subscription_key"
            | "shared_credentials"
            | "credential_pool"
            | "pooled_credentials"
            | "claude_session_key"
            | "chatgpt_session"
            | "api_key"
            | "api_keys"
            | "password"
            | "secret"
            | "secrets"
            | "token"
            | "tokens"
    ) || norm.starts_with("consumer_")
        || norm.contains("subscription_pool")
        || norm.contains("session_cookie")
}

fn find_forbidden_policy_key(map: &serde_json::Map<String, Value>) -> Option<String> {
    for key in map.keys() {
        if is_forbidden_policy_key(key) {
            return Some(key.clone());
        }
    }
    None
}

fn is_allowed_credential_source(raw: &str) -> bool {
    let norm = normalize_cred_token(raw);
    matches!(
        norm.as_str(),
        "none"
            | "api_key"
            | "byok"
            | "dedicated_api_key"
            | "local_model"
            | "hanzo_iam"
            | "hanzo_cloud_metered"
    )
}

fn default_max_cpu_pct() -> u8 {
    50
}

fn default_max_gpu_pct() -> u8 {
    50
}

fn default_share_tier() -> String {
    "public".to_string()
}

fn default_credential_source() -> String {
    "none".to_string()
}

/// Persisted opt-in sharing policy (`~/.hanzo/hanzod-share-policy.json`, mode `0600`).
/// Enforces HIP-1475/1477 mandatory default-off invariant (`enabled: false`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SharePolicy {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default)]
    pub pools: Vec<String>,
    #[serde(default)]
    pub harnesses: Vec<String>,
    #[serde(default = "default_max_cpu_pct")]
    pub max_cpu_pct: u8,
    #[serde(default = "default_max_gpu_pct")]
    pub max_gpu_pct: u8,
    #[serde(default = "default_share_tier")]
    pub tier: String,
    #[serde(default = "default_credential_source")]
    pub credential_source: String,
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub updated_at: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub updated_by: Option<String>,
}

impl Default for SharePolicy {
    fn default() -> Self {
        Self {
            enabled: false,
            pools: Vec::new(),
            harnesses: Vec::new(),
            max_cpu_pct: default_max_cpu_pct(),
            max_gpu_pct: default_max_gpu_pct(),
            tier: default_share_tier(),
            credential_source: default_credential_source(),
            updated_at: None,
            updated_by: None,
        }
    }
}

impl SharePolicy {
    pub fn is_harness_opted_in(&self, harness_id: &str) -> bool {
        if !self.enabled {
            return false;
        }
        let target = canonical_harness_id(harness_id);
        self.harnesses
            .iter()
            .any(|h| canonical_harness_id(h) == target)
    }
}

#[derive(Debug, Clone, Deserialize, Default)]
pub struct UpdateSharePolicyReq {
    pub enabled: Option<bool>,
    pub user_confirmed: Option<bool>,
    pub pools: Option<Vec<String>>,
    pub harnesses: Option<Vec<String>>,
    pub max_cpu_pct: Option<u8>,
    pub max_gpu_pct: Option<u8>,
    pub tier: Option<String>,
    pub credential_source: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HarnessInfo {
    pub id: String,
    pub name: String,
    pub role: String,
    pub installed: bool,
    pub binary_path: Option<String>,
    pub opted_in: bool,
    pub gen_backend: Option<String>,
    pub via_hanzo_gen: bool,
    pub credential_mode_allowed: Vec<String>,
}

#[derive(Debug, Clone, Deserialize, Default)]
pub struct BenchResearchReq {
    pub tiers: Option<String>,
    pub model: Option<String>,
    pub pool: Option<String>,
    pub submit: Option<bool>,
    pub science_url: Option<String>,
    pub harness: Option<String>,
    pub task: Option<String>,
    pub timeout_seconds: Option<u64>,
    #[serde(default)]
    pub dry_run: bool,
}

fn coded_error(status: u16, code: &str, message: &str) -> Response {
    Response::json(
        status,
        &json!({
            "code": code,
            "error": format!("{code}: {message}"),
            "message": message,
        }),
    )
}

fn is_executable_file(path: &Path) -> bool {
    if !path.is_file() {
        return false;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::metadata(path)
            .map(|m| (m.permissions().mode() & 0o111) != 0)
            .unwrap_or(false)
    }
    #[cfg(not(unix))]
    {
        true
    }
}

fn find_binary_in_dirs(names: &[&str], dirs: &[PathBuf]) -> Option<PathBuf> {
    for dir in dirs {
        for name in names {
            let cand = dir.join(name);
            if is_executable_file(&cand) {
                return Some(cand);
            }
            #[cfg(windows)]
            {
                for ext in ["exe", "cmd", "bat"] {
                    let win = dir.join(format!("{name}.{ext}"));
                    if win.is_file() {
                        return Some(win);
                    }
                }
            }
        }
    }
    None
}

fn search_dirs_from_path(path_env: Option<&OsStr>, include_standard_fallbacks: bool) -> Vec<PathBuf> {
    let mut dirs_out: Vec<PathBuf> = Vec::new();
    if let Some(p) = path_env {
        for entry in std::env::split_paths(p) {
            if !entry.as_os_str().is_empty() && !dirs_out.contains(&entry) {
                dirs_out.push(entry);
            }
        }
    }
    if include_standard_fallbacks {
        let home = dirs::home_dir().unwrap_or_default();
        for fallback in [
            paths::bin(),
            home.join(".local").join("bin"),
            PathBuf::from("/usr/local/bin"),
            PathBuf::from("/opt/homebrew/bin"),
        ] {
            if !fallback.as_os_str().is_empty() && !dirs_out.contains(&fallback) {
                dirs_out.push(fallback);
            }
        }
    }
    dirs_out
}

fn discover_tool_binary_with(
    explicit_override: Option<&str>,
    name: &str,
    path_env: Option<&OsStr>,
    include_fallbacks: bool,
) -> Option<PathBuf> {
    if let Some(explicit) = explicit_override.map(str::trim).filter(|s| !s.is_empty()) {
        let p = PathBuf::from(explicit);
        if is_executable_file(&p) {
            return Some(p);
        }
    }
    let dirs_list = search_dirs_from_path(path_env, include_fallbacks);
    find_binary_in_dirs(&[name], &dirs_list)
}

fn discover_tool_binary(env_override: &str, name: &str) -> Option<PathBuf> {
    let explicit = std::env::var(env_override).ok();
    discover_tool_binary_with(
        explicit.as_deref(),
        name,
        std::env::var_os("PATH").as_deref(),
        true,
    )
}

/// Detect installed harnesses purely in Rust using the supplied `PATH` (for deterministic tests)
/// or system `PATH` (when `include_fallbacks` is true).
pub fn detect_harnesses_with_path(
    path_env: Option<&OsStr>,
    include_fallbacks: bool,
    policy: &SharePolicy,
) -> Value {
    let dirs_list = search_dirs_from_path(path_env, include_fallbacks);
    let gen_bin = find_binary_in_dirs(&["hanzo-gen"], &dirs_list);
    let gen_installed = gen_bin.is_some();

    let harnesses: Vec<HarnessInfo> = HARNESS_SPECS
        .iter()
        .map(|spec| {
            let bin = find_binary_in_dirs(spec.binaries, &dirs_list);
            let installed = bin.is_some();
            HarnessInfo {
                id: spec.id.to_string(),
                name: spec.name.to_string(),
                role: spec.role.to_string(),
                installed,
                binary_path: bin.map(|p| p.display().to_string()),
                opted_in: policy.is_harness_opted_in(spec.id),
                gen_backend: spec.gen_backend.map(str::to_string),
                via_hanzo_gen: gen_installed && spec.gen_backend.is_some(),
                credential_mode_allowed: spec
                    .credential_modes
                    .iter()
                    .map(|s| (*s).to_string())
                    .collect(),
            }
        })
        .collect();

    json!({
        "orchestrator": {
            "id": "hanzo-gen",
            "name": "Hanzo Gen (Native Orchestrator)",
            "installed": gen_installed,
            "binary_path": gen_bin.map(|p| p.display().to_string()),
            "canonical_backends": CANONICAL_GEN_BACKENDS,
            "metered_cloud_flag": "--cloud",
        },
        "share_enabled": policy.enabled,
        "opted_in_harnesses": policy.harnesses,
        "harnesses": harnesses,
    })
}

fn read_share_policy_file(path: &Path) -> io::Result<SharePolicy> {
    match std::fs::read(path) {
        Ok(bytes) => {
            if bytes.iter().all(|b| b.is_ascii_whitespace()) {
                return Ok(SharePolicy::default());
            }
            let mut parsed: SharePolicy = match serde_json::from_slice(&bytes) {
                Ok(p) => p,
                Err(_) => {
                    // Fail-closed recovery (HIP-1475/1477): a corrupt policy file never enables
                    // sharing and never bricks GET/PUT /v1/node/share-policy.
                    return Ok(SharePolicy::default());
                }
            };
            parsed.max_cpu_pct = parsed.max_cpu_pct.min(MAX_SHARE_RESOURCE_PCT);
            parsed.max_gpu_pct = parsed.max_gpu_pct.min(MAX_SHARE_RESOURCE_PCT);
            if parsed.tier.trim().is_empty() {
                parsed.tier = default_share_tier();
            }
            if parsed.credential_source.trim().is_empty() {
                parsed.credential_source = default_credential_source();
            }
            Ok(parsed)
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(SharePolicy::default()),
        Err(e) => Err(e),
    }
}

fn write_share_policy_0600(path: &Path, policy: &SharePolicy) -> io::Result<()> {
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)?;
    }
    let bytes = serde_json::to_vec_pretty(policy).map_err(io::Error::other)?;
    let tmp_name = format!(
        ".{}.tmp.{}.{}",
        path.file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("hanzod-share-policy.json"),
        std::process::id(),
        RUN_COUNTER.fetch_add(1, Ordering::Relaxed)
    );
    let tmp_path = path
        .parent()
        .map(|p| p.join(&tmp_name))
        .unwrap_or_else(|| PathBuf::from(&tmp_name));
    let _tmp_cleanup = TempFileGuard(tmp_path.clone());

    let mut opts = std::fs::OpenOptions::new();
    opts.create_new(true).write(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    {
        use std::io::Write as _;
        let mut f = opts.open(&tmp_path)?;
        f.write_all(&bytes)?;
        f.write_all(b"\n")?;
        f.sync_all()?;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&tmp_path, std::fs::Permissions::from_mode(0o600))?;
    }
    std::fs::rename(&tmp_path, path)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))?;
    }
    Ok(())
}

struct TempFileGuard(PathBuf);

impl Drop for TempFileGuard {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.0);
    }
}

fn is_token_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'/' | b'+' | b'=')
}

fn is_secret_prefix_at(tail: &[u8]) -> Option<usize> {
    const PREFIXES: &[(&[u8], usize)] = &[
        (b"sk-ant-", 16),
        (b"sk-proj-", 16),
        (b"sk-live-", 16),
        (b"sk_live_", 16),
        (b"pk_live_", 16),
        (b"github_pat_", 20),
        (b"ghp_", 16),
        (b"gho_", 16),
        (b"ghu_", 16),
        (b"ghs_", 16),
        (b"ghr_", 16),
        (b"AIza", 20),
        (b"AKIA", 16),
        (b"ASIA", 16),
        (b"xoxb-", 16),
        (b"xoxp-", 16),
        (b"xoxa-", 16),
        (b"xoxs-", 16),
        (b"hk-", 14),
        (b"hk_", 14),
        (b"hz-", 14),
        (b"hz_", 14),
        (b"sk-", 16),
    ];
    for &(prefix, min_len) in PREFIXES {
        if tail.starts_with(prefix) {
            let token_len = tail.iter().take_while(|&&b| is_token_byte(b)).count();
            if token_len >= min_len {
                return Some(token_len);
            }
        }
    }
    if tail.starts_with(b"eyJ") {
        let token_len = tail.iter().take_while(|&&b| is_token_byte(b)).count();
        let cand = &tail[..token_len];
        if token_len >= 24 && cand.iter().filter(|&&b| b == b'.').count() == 2 {
            return Some(token_len);
        }
    }
    None
}

fn is_sensitive_kv_key(key: &str) -> bool {
    let norm = key.trim().to_ascii_lowercase().replace('-', "_");
    matches!(
        norm.as_str(),
        "api_key"
            | "apikey"
            | "openai_api_key"
            | "anthropic_api_key"
            | "hanzo_api_key"
            | "gemini_api_key"
            | "access_token"
            | "refresh_token"
            | "auth_token"
            | "session_cookie"
            | "cookie"
            | "secret"
            | "client_secret"
            | "password"
            | "passwd"
            | "private_key"
            | "authorization"
    ) || norm.ends_with("_api_key")
        || norm.ends_with("_secret")
        || norm.ends_with("_token")
        || norm.ends_with("_password")
}

/// Scrub API keys, Bearer tokens, JWTs, and sensitive `KEY=VALUE` pairs from
/// captured subprocess output before returning responses or uploading artifacts.
pub fn scrub_secrets(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for (line_idx, line) in input.split('\n').enumerate() {
        if line_idx > 0 {
            out.push('\n');
        }
        out.push_str(&scrub_line(line));
    }
    out
}

fn scrub_line(line: &str) -> String {
    let bytes = line.as_bytes();
    let mut out = String::with_capacity(line.len());
    let mut i = 0;

    while i < bytes.len() {
        // 1. `Bearer <token>` (case-insensitive; compare bytes so multi-byte UTF-8
        // crossing offset `i + 7` can never trigger a char-boundary slice panic).
        if bytes.len() - i >= 7 && bytes[i..i + 7].eq_ignore_ascii_case(b"bearer ") {
            let mut val_start = i + 7;
            while val_start < bytes.len() && bytes[val_start] == b' ' {
                val_start += 1;
            }
            let val_len = bytes[val_start..]
                .iter()
                .take_while(|&&b| is_token_byte(b))
                .count();
            if val_len >= 8 {
                out.push_str(&line[i..val_start]);
                out.push_str("[REDACTED]");
                i = val_start + val_len;
                continue;
            }
        }

        // 2. Prefix-based secret token or JWT at a non-token boundary
        let at_boundary = i == 0 || !bytes[i - 1].is_ascii_alphanumeric();
        if at_boundary {
            if let Some(tok_len) = is_secret_prefix_at(&bytes[i..]) {
                out.push_str("[REDACTED]");
                i += tok_len;
                continue;
            }
        }

        // 3. Sensitive `KEY=VALUE` or `KEY: VALUE` assignment
        if at_boundary && (bytes[i].is_ascii_alphabetic() || bytes[i] == b'_') {
            let key_len = bytes[i..]
                .iter()
                .take_while(|&&b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
                .count();
            let sep_idx = i + key_len;
            if sep_idx < bytes.len() && (bytes[sep_idx] == b'=' || bytes[sep_idx] == b':') {
                let key = &line[i..sep_idx];
                if is_sensitive_kv_key(key) {
                    let mut val_start = sep_idx + 1;
                    while val_start < bytes.len()
                        && matches!(bytes[val_start], b' ' | b'\t' | b'"' | b'\'')
                    {
                        val_start += 1;
                    }
                    let val_len = bytes[val_start..]
                        .iter()
                        .take_while(|&&b| !b.is_ascii_whitespace() && !matches!(b, b'"' | b'\'' | b',' | b';' | b'}' | b']'))
                        .count();
                    if val_len >= 6
                        && !bytes[val_start..val_start + val_len].starts_with(b"[REDACTED")
                    {
                        out.push_str(&line[i..val_start]);
                        out.push_str("[REDACTED]");
                        i = val_start + val_len;
                        continue;
                    }
                }
            }
        }

        let ch = line[i..].chars().next().unwrap();
        out.push(ch);
        i += ch.len_utf8();
    }
    out
}

#[derive(Debug)]
struct BoundedProcessOutput {
    exit_code: i32,
    success: bool,
    stdout: Vec<u8>,
    stderr: Vec<u8>,
    stdout_truncated: bool,
    stderr_truncated: bool,
}

#[derive(Debug)]
enum ProcessRunError {
    Spawn(io::Error),
    Timeout,
}

async fn read_stream_bounded<R: AsyncRead + Unpin>(
    mut reader: R,
    max_bytes: usize,
) -> (Vec<u8>, bool) {
    let mut captured = Vec::with_capacity(max_bytes.min(8192));
    let mut truncated = false;
    let mut buf = [0u8; 8192];
    loop {
        match reader.read(&mut buf).await {
            Ok(0) | Err(_) => break,
            Ok(n) => {
                if captured.len() < max_bytes {
                    let keep = (max_bytes - captured.len()).min(n);
                    captured.extend_from_slice(&buf[..keep]);
                    if keep < n {
                        truncated = true;
                    }
                } else {
                    truncated = true;
                }
            }
        }
    }
    (captured, truncated)
}

async fn run_process_bounded(
    mut cmd: Command,
    timeout: Duration,
    max_capture_bytes: usize,
) -> Result<BoundedProcessOutput, ProcessRunError> {
    cmd.stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true);

    let mut child = {
        let mut attempts = 0u8;
        loop {
            match cmd.spawn() {
                Ok(c) => break c,
                Err(e) if e.kind() == std::io::ErrorKind::ExecutableFileBusy && attempts < 5 => {
                    attempts += 1;
                    tokio::time::sleep(Duration::from_millis(10 * attempts as u64)).await;
                }
                Err(e) => return Err(ProcessRunError::Spawn(e)),
            }
        }
    };
    let stdout = child.stdout.take();
    let stderr = child.stderr.take();

    let so_task = tokio::spawn(async move {
        match stdout {
            Some(s) => read_stream_bounded(s, max_capture_bytes).await,
            None => (Vec::new(), false),
        }
    });
    let se_task = tokio::spawn(async move {
        match stderr {
            Some(s) => read_stream_bounded(s, max_capture_bytes).await,
            None => (Vec::new(), false),
        }
    });

    match tokio::time::timeout(timeout, child.wait()).await {
        Ok(Ok(status)) => {
            let (so, so_trunc) = so_task.await.unwrap_or_else(|_| (Vec::new(), false));
            let (se, se_trunc) = se_task.await.unwrap_or_else(|_| (Vec::new(), false));
            Ok(BoundedProcessOutput {
                exit_code: status.code().unwrap_or(1),
                success: status.success(),
                stdout: so,
                stderr: se,
                stdout_truncated: so_trunc,
                stderr_truncated: se_trunc,
            })
        }
        Ok(Err(e)) => {
            so_task.abort();
            se_task.abort();
            Err(ProcessRunError::Spawn(e))
        }
        Err(_) => {
            let _ = child.start_kill();
            let _ = child.wait().await;
            so_task.abort();
            se_task.abort();
            Err(ProcessRunError::Timeout)
        }
    }
}

fn valid_cli_token(s: &str, max_len: usize) -> bool {
    !s.is_empty()
        && s.len() <= max_len
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b',' | b'-' | b'_' | b'.' | b':' | b'/'))
}

static RUN_COUNTER: AtomicU64 = AtomicU64::new(1);

fn now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn rfc3339_utc(secs: u64) -> String {
    // Civil-from-days algorithm (Howard Hinnant, public domain) — zero extra crate needed.
    let days = (secs / 86_400) as i64;
    let rem = secs % 86_400;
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
    format!("{year:04}-{m:02}-{d:02}T{hh:02}:{mm:02}:{ss:02}Z")
}

fn sha256_hex(bytes: &[u8]) -> String {
    let mut h = Sha256::new();
    h.update(bytes);
    let out = h.finalize();
    let mut hex = String::with_capacity(64);
    for b in out {
        use std::fmt::Write as _;
        let _ = write!(&mut hex, "{b:02x}");
    }
    hex
}

fn validate_run_id(id: &str) -> io::Result<()> {
    if id.is_empty()
        || id.len() > 128
        || id == "."
        || id == ".."
        || !id.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "research run ID must be a single safe path segment (1-128 ASCII characters)",
        ));
    }
    Ok(())
}

/// An id no other request shares: the clock, the process and a counter differ
/// across restarts, across processes on one database, and within one process.
fn next_run_id() -> String {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let seq = RUN_COUNTER.fetch_add(1, Ordering::Relaxed);
    format!("run_{nanos:x}_{:x}_{seq:x}", std::process::id())
}

/// Digest of what decides a run: the request's command, where and how it runs, what is
/// recorded about it and where it is uploaded. A retry must repeat all of it.
fn request_digest(req: &ExecuteResearchReq, benchmark: &str, command: &str) -> String {
    let fields = json!([
        benchmark,
        req.split.trim(),
        req.system.trim(),
        command,
        req.workspace.as_deref().map(str::trim),
        req.sandbox,
        req.hypothesis_id,
        req.candidate_id,
        req.study_id,
        req.artifact_paths,
        req.max_compute_seconds,
        req.questions,
        req.sync_cloud,
        req.cloud_api,
        req.project,
        req.owner_host,
        req.scientist,
    ]);
    sha256_hex(fields.to_string().as_bytes())
}

/// A retry is the run it retries: the same caller, the same request, the same runtime.
/// It gets the stored record and executes nothing. Another caller or request is a
/// conflict, and so is a run that has not finished.
fn replay(
    prior: LocalResearchRun,
    who: &str,
    request: &str,
    sandbox: &str,
) -> io::Result<LocalResearchRun> {
    if prior.owner != who || prior.request != request || prior.sandbox != sandbox {
        return Err(io::Error::new(
            io::ErrorKind::AlreadyExists,
            "research run ID already exists for a different request",
        ));
    }
    if prior.status == "running" {
        return Err(io::Error::new(
            io::ErrorKind::AlreadyExists,
            "research run is still running",
        ));
    }
    Ok(prior)
}

/// A run that never finished: its process is gone, or its request was cancelled.
fn interrupted(run: &mut LocalResearchRun) {
    run.status = "faulted".to_string();
    run.completion = "partial".to_string();
    run.error = Some("interrupted".to_string());
    run.ended_at = Some(rfc3339_utc(now_secs()));
}

/// `error` without the clause a failed upload appended to it.
fn without_sync_failure(error: Option<String>) -> Option<String> {
    let error = error?;
    let head = match error.find("cloud sync failed") {
        Some(at) => error[..at].trim_end_matches(|c: char| c == ';' || c == '.' || c.is_whitespace()),
        None => error.as_str(),
    };
    (!head.is_empty()).then(|| head.to_string())
}

/// Turns `running` rows older than `STALE_RUN_SECONDS` into interrupted runs, so an id
/// whose process died does not answer 409 forever. Returns how many it turned.
fn sweep_stale(c: &Connection) -> io::Result<usize> {
    let cutoff = rfc3339_utc(now_secs().saturating_sub(STALE_RUN_SECONDS));
    let mut stmt = c
        .prepare("SELECT id, payload FROM research_runs WHERE payload LIKE '%\"status\":\"running\"%'")
        .map_err(io::Error::other)?;
    let rows = stmt
        .query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?)))
        .map_err(io::Error::other)?
        .collect::<Result<Vec<(String, String)>, _>>()
        .map_err(io::Error::other)?;
    let mut swept = 0;
    for (id, raw) in rows {
        let Ok(mut run) = serde_json::from_str::<LocalResearchRun>(&raw) else {
            continue;
        };
        if run.status == "running" && run.started_at < cutoff {
            interrupted(&mut run);
            let payload = serde_json::to_string(&run).map_err(io::Error::other)?;
            c.execute(
                "UPDATE research_runs SET payload = ?1 WHERE id = ?2",
                params![payload, id],
            )
            .map_err(io::Error::other)?;
            swept += 1;
        }
    }
    Ok(swept)
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MeasureEntry {
    #[serde(default = "default_category")]
    pub category: String,
    pub metric: String,
    pub value: f64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub lo: Option<f64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub hi: Option<f64>,
}

fn default_category() -> String {
    "all".to_string()
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ArtifactDigest {
    pub path: String,
    pub kind: String,
    pub sha256: String,
    pub r#ref: String,
    pub bytes: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LocalResearchRun {
    /// Who made the request. A retry of this run must come from the same caller;
    /// rows from before this field read "" and are never anyone's retry.
    #[serde(default)]
    pub owner: String,
    /// Digest of the request (`request_digest`); "" on rows from before it existed.
    #[serde(default)]
    pub request: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub scientist: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub job_result: Option<Value>,
    pub id: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub hypothesis_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub candidate_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub study_id: Option<String>,
    pub benchmark: String,
    pub split: String,
    pub system: String,
    pub workspace: String,
    pub command: String,
    pub sandbox: String,
    pub status: String,
    pub completion: String,
    pub questions: i64,
    pub answered: i64,
    pub exit_code: Option<i32>,
    pub commit_sha: String,
    pub started_at: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ended_at: Option<String>,
    pub duration_ms: u64,
    pub measures: Vec<MeasureEntry>,
    pub artifacts: Vec<ArtifactDigest>,
    pub cloud_synced: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

#[derive(Debug, Deserialize)]
pub struct ExecuteResearchReq {
    #[serde(skip)]
    pub scientist: Option<String>,
    pub id: Option<String>,
    pub hypothesis_id: Option<String>,
    pub candidate_id: Option<String>,
    #[serde(default)]
    pub study_id: Option<String>,
    pub benchmark: String,
    #[serde(default = "default_split")]
    pub split: String,
    #[serde(default = "default_system")]
    pub system: String,
    pub workspace: Option<String>,
    pub command: String,
    #[serde(default)]
    pub artifact_paths: Vec<String>,
    pub max_compute_seconds: Option<u64>,
    pub questions: Option<i64>,
    pub sandbox: Option<String>,
    pub cloud_api: Option<String>,
    pub project: Option<String>,
    #[serde(default)]
    pub sync_cloud: bool,
    /// Set by the task worker, never by a request body: this is the machine
    /// owner's own job, so it may run on the host though workspace execution is
    /// off for everyone else.
    #[serde(skip)]
    pub owner_host: bool,
}

fn default_split() -> String {
    "test".to_string()
}

fn default_system() -> String {
    "hanzod-local".to_string()
}

fn discover_hanzo_vm_with(
    explicit_override: Option<&str>,
    path_env: Option<&OsStr>,
    include_fallbacks: bool,
) -> Option<PathBuf> {
    if let Some(explicit) = explicit_override.map(str::trim).filter(|s| !s.is_empty()) {
        let p = PathBuf::from(explicit);
        if p.is_file() {
            return Some(p);
        }
    }
    let names = if cfg!(windows) {
        &["hanzo-vm.exe", "hanzo-vm"][..]
    } else {
        &["hanzo-vm"][..]
    };
    let mut dirs_list = Vec::new();
    if include_fallbacks {
        let home = dirs::home_dir().unwrap_or_default();
        dirs_list.extend([
            paths::bin(),
            home.join(".local").join("bin"),
            PathBuf::from("/usr/local/bin"),
            PathBuf::from("/opt/homebrew/bin"),
        ]);
    }
    if let Some(path_var) = path_env {
        for entry in std::env::split_paths(path_var) {
            if !entry.as_os_str().is_empty() && !dirs_list.contains(&entry) {
                dirs_list.push(entry);
            }
        }
    }
    for dir in &dirs_list {
        for name in names {
            let cand = dir.join(name);
            if cand.is_file() {
                return Some(cand);
            }
        }
    }
    None
}

pub fn discover_hanzo_vm() -> Option<PathBuf> {
    let explicit = std::env::var("HANZO_VM_BIN").ok();
    discover_hanzo_vm_with(explicit.as_deref(), std::env::var_os("PATH").as_deref(), true)
}

pub struct ActiveRunGuard<'a> {
    count: &'a AtomicUsize,
    notify: &'a Notify,
}

impl Drop for ActiveRunGuard<'_> {
    fn drop(&mut self) {
        if self.count.fetch_sub(1, Ordering::SeqCst) == 1 {
            self.notify.notify_waiters();
        }
    }
}

/// A reserved run is finished or interrupted. Dropped before `done`, it saves the run as
/// interrupted: a cancelled request, a client that went away and an early return all leave
/// a finished row instead of a `running` one that answers 409 for the id forever.
struct Reserved<'a> {
    research: &'a Research,
    who: &'a str,
    id: String,
    done: bool,
}

impl Drop for Reserved<'_> {
    fn drop(&mut self) {
        if !self.done {
            if let Err(e) = self.research.interrupt(self.who, &self.id) {
                eprintln!("hanzod research: could not save run {} as interrupted: {e}", self.id);
            }
        }
    }
}

pub struct Research {
    db_path: PathBuf,
    policy_path: PathBuf,
    policy_lock: Mutex<()>,
    conn: Mutex<Option<Connection>>,
    ledger: Arc<Ledger>,
    active: AtomicUsize,
    idle_notify: Arc<Notify>,
    allow_workspace: bool,
    cloud_api: String,
}

impl Research {
    #[allow(dead_code)]
    pub fn new(ledger: Arc<Ledger>) -> Self {
        Self::with_notify(ledger, Arc::new(Notify::new()))
    }

    pub fn with_notify(ledger: Arc<Ledger>, idle_notify: Arc<Notify>) -> Self {
        Self::with_paths_and_notify(
            paths::data().join("research").join("runs.sqlite"),
            paths::share_policy(),
            ledger,
            idle_notify,
        )
    }

    #[allow(dead_code)]
    pub fn with_db_path(db_path: PathBuf, ledger: Arc<Ledger>) -> Self {
        let policy_path = db_path
            .parent()
            .map(|p| p.join("hanzod-share-policy.json"))
            .unwrap_or_else(paths::share_policy);
        Self::with_paths_and_notify(db_path, policy_path, ledger, Arc::new(Notify::new()))
    }

    #[allow(dead_code)]
    pub fn with_paths(db_path: PathBuf, policy_path: PathBuf, ledger: Arc<Ledger>) -> Self {
        Self::with_paths_and_notify(db_path, policy_path, ledger, Arc::new(Notify::new()))
    }

    #[allow(dead_code)]
    pub fn with_db_path_and_notify(
        db_path: PathBuf,
        ledger: Arc<Ledger>,
        idle_notify: Arc<Notify>,
    ) -> Self {
        let policy_path = db_path
            .parent()
            .map(|p| p.join("hanzod-share-policy.json"))
            .unwrap_or_else(paths::share_policy);
        Self::with_paths_and_notify(db_path, policy_path, ledger, idle_notify)
    }

    pub fn with_paths_and_notify(
        db_path: PathBuf,
        policy_path: PathBuf,
        ledger: Arc<Ledger>,
        idle_notify: Arc<Notify>,
    ) -> Self {
        Self {
            db_path,
            policy_path,
            policy_lock: Mutex::new(()),
            conn: Mutex::new(None),
            ledger,
            active: AtomicUsize::new(0),
            idle_notify,
            allow_workspace: std::env::var("HANZO_RESEARCH_ALLOW_WORKSPACE").as_deref() == Ok("1"),
            cloud_api: DEFAULT_CLOUD_API.to_string(),
        }
    }

    #[cfg(test)]
    pub fn allow_workspace_for_test(mut self) -> Self {
        self.allow_workspace = true;
        self
    }

    #[cfg(test)]
    pub fn with_cloud_api_for_test(mut self, api: impl Into<String>) -> Self {
        self.cloud_api = api.into();
        self
    }

    pub fn load_share_policy(&self) -> io::Result<SharePolicy> {
        let _guard = self.policy_lock.lock().unwrap();
        read_share_policy_file(&self.policy_path)
    }

    pub fn share_policy_summary(&self) -> Value {
        let p = self.load_share_policy().unwrap_or_default();
        json!({
            "enabled": p.enabled,
            "pools": p.pools,
            "harnesses": p.harnesses,
            "max_cpu_pct": p.max_cpu_pct,
            "max_gpu_pct": p.max_gpu_pct,
            "tier": p.tier,
        })
    }

    pub fn update_share_policy(
        &self,
        who: &str,
        patch: UpdateSharePolicyReq,
    ) -> Result<SharePolicy, Response> {
        let _guard = self.policy_lock.lock().unwrap();
        let cur = read_share_policy_file(&self.policy_path)
            .map_err(|e| coded_error(500, "POLICY_READ_ERROR", &e.to_string()))?;

        // HIP-1350: strictly forbid consumer subscription credential pooling before anything else.
        let next_cred = match patch.credential_source {
            Some(ref raw) => {
                let norm = raw.trim().to_ascii_lowercase().replace('-', "_");
                if is_forbidden_credential_source(&norm) {
                    return Err(coded_error(
                        400,
                        "FORBIDDEN_CREDENTIAL_POOLING",
                        "consumer_subscription credentials cannot be pooled or shared (HIP-1350)",
                    ));
                }
                if !is_allowed_credential_source(&norm) {
                    return Err(coded_error(
                        400,
                        "INVALID_CREDENTIAL_SOURCE",
                        "credential_source must be one of: none, api_key, byok, dedicated_api_key, local_model, hanzo_iam, hanzo_cloud_metered",
                    ));
                }
                norm
            }
            None => cur.credential_source.clone(),
        };

        // HIP-1475/1477: enabling or updating active sharing requires explicit user_confirmed=true.
        // Disabling/pausing (enabled=false) always succeeds immediately without extra confirmation.
        let next_enabled = patch.enabled.unwrap_or(cur.enabled);
        if next_enabled && patch.user_confirmed != Some(true) {
            return Err(coded_error(
                400,
                "CONSENT_REQUIRED",
                "explicit user_confirmed=true is required to enable or update active sharing (HIP-1475/1477)",
            ));
        }
        if next_enabled && is_forbidden_credential_source(&next_cred) {
            return Err(coded_error(
                400,
                "FORBIDDEN_CREDENTIAL_POOLING",
                "consumer_subscription credentials cannot be pooled or shared (HIP-1350)",
            ));
        }

        let next_pools = match patch.pools {
            Some(raw_pools) => {
                let mut out = Vec::with_capacity(raw_pools.len());
                for p in raw_pools {
                    let norm = p.trim().to_ascii_lowercase();
                    if !ALLOWED_SHARE_POOLS.contains(&norm.as_str()) {
                        return Err(coded_error(
                            400,
                            "INVALID_POOL",
                            &format!(
                                "unsupported pool '{norm}'; allowed: {}",
                                ALLOWED_SHARE_POOLS.join(", ")
                            ),
                        ));
                    }
                    if !out.contains(&norm) {
                        out.push(norm);
                    }
                }
                out
            }
            None => cur.pools.clone(),
        };

        let next_harnesses = match patch.harnesses {
            Some(raw_harnesses) => {
                let mut out = Vec::with_capacity(raw_harnesses.len());
                for h in raw_harnesses {
                    let trimmed = h.trim().to_ascii_lowercase();
                    if !is_supported_harness_id(&trimmed) {
                        return Err(coded_error(
                            400,
                            "INVALID_HARNESS",
                            &format!("unsupported harness '{trimmed}'"),
                        ));
                    }
                    let canon = canonical_harness_id(&trimmed);
                    if !out.contains(&canon) {
                        out.push(canon);
                    }
                }
                out
            }
            None => cur.harnesses.clone(),
        };

        let next_tier = match patch.tier {
            Some(raw_tier) => {
                let norm = raw_tier.trim().to_ascii_lowercase();
                if !ALLOWED_SHARE_TIERS.contains(&norm.as_str()) {
                    return Err(coded_error(
                        400,
                        "INVALID_TIER",
                        &format!(
                            "unsupported tier '{norm}'; allowed: {}",
                            ALLOWED_SHARE_TIERS.join(", ")
                        ),
                    ));
                }
                norm
            }
            None => cur.tier.clone(),
        };

        // HIP-1475/1477: reject CPU/GPU caps above 95% explicitly rather than silently mutating.
        if let Some(cpu) = patch.max_cpu_pct {
            if cpu > MAX_SHARE_RESOURCE_PCT {
                return Err(coded_error(
                    400,
                    "INVALID_RESOURCE_CAP",
                    &format!("max_cpu_pct must be between 0 and {MAX_SHARE_RESOURCE_PCT}"),
                ));
            }
        }
        if let Some(gpu) = patch.max_gpu_pct {
            if gpu > MAX_SHARE_RESOURCE_PCT {
                return Err(coded_error(
                    400,
                    "INVALID_RESOURCE_CAP",
                    &format!("max_gpu_pct must be between 0 and {MAX_SHARE_RESOURCE_PCT}"),
                ));
            }
        }

        let next_cpu = patch
            .max_cpu_pct
            .unwrap_or(cur.max_cpu_pct)
            .min(MAX_SHARE_RESOURCE_PCT);
        let next_gpu = patch
            .max_gpu_pct
            .unwrap_or(cur.max_gpu_pct)
            .min(MAX_SHARE_RESOURCE_PCT);

        let next = SharePolicy {
            enabled: next_enabled,
            pools: next_pools,
            harnesses: next_harnesses,
            max_cpu_pct: next_cpu,
            max_gpu_pct: next_gpu,
            tier: next_tier,
            credential_source: next_cred,
            updated_at: Some(rfc3339_utc(now_secs())),
            updated_by: if who.trim().is_empty() {
                None
            } else {
                Some(who.trim().to_string())
            },
        };

        write_share_policy_0600(&self.policy_path, &next)
            .map_err(|e| coded_error(500, "POLICY_WRITE_ERROR", &e.to_string()))?;

        self.ledger.record(
            who,
            "share_policy.update",
            &format!(
                "enabled={} pools={} harnesses={} cpu={} gpu={} tier={}",
                next.enabled,
                next.pools.join(","),
                next.harnesses.join(","),
                next.max_cpu_pct,
                next.max_gpu_pct,
                next.tier
            ),
        );

        Ok(next)
    }

    pub fn handle_share_policy(&self, who: &str, req: &Request) -> Response {
        match req.method.as_str() {
            "GET" => match self.load_share_policy() {
                Ok(policy) => Response::json(200, &json!(policy)),
                Err(e) => coded_error(500, "POLICY_READ_ERROR", &e.to_string()),
            },
            "PUT" => {
                let raw_val: Value = match serde_json::from_slice(&req.body) {
                    Ok(v) => v,
                    Err(e) => {
                        return coded_error(400, "INVALID_JSON", &format!("invalid JSON body: {e}"));
                    }
                };
                if let Some(obj) = raw_val.as_object() {
                    if let Some(bad_key) = find_forbidden_policy_key(obj) {
                        return coded_error(
                            400,
                            "FORBIDDEN_CREDENTIAL_POOLING",
                            &format!(
                                "forbidden credential key '{bad_key}' cannot be submitted or pooled (HIP-1350)"
                            ),
                        );
                    }
                }
                let patch: UpdateSharePolicyReq = match serde_json::from_value(raw_val) {
                    Ok(p) => p,
                    Err(e) => {
                        return coded_error(400, "INVALID_JSON", &format!("invalid JSON body: {e}"));
                    }
                };
                match self.update_share_policy(who, patch) {
                    Ok(policy) => Response::json(200, &json!(policy)),
                    Err(resp) => resp,
                }
            }
            _ => Response::error(405, "GET or PUT /v1/node/share-policy"),
        }
    }

    pub fn handle_harnesses(&self, req: &Request) -> Response {
        if req.method != "GET" {
            return Response::error(405, "GET /v1/research/harnesses");
        }
        let policy = self.load_share_policy().unwrap_or_default();
        let payload =
            detect_harnesses_with_path(std::env::var_os("PATH").as_deref(), true, &policy);
        Response::json(200, &payload)
    }

    pub async fn handle_bench(&self, who: &str, req: &Request) -> Response {
        if req.method != "POST" {
            return Response::error(405, "POST /v1/research/bench");
        }
        let bench_req: BenchResearchReq = if req.body.is_empty() {
            BenchResearchReq::default()
        } else {
            match serde_json::from_slice(&req.body) {
                Ok(r) => r,
                Err(e) => {
                    return coded_error(400, "INVALID_JSON", &format!("invalid JSON body: {e}"));
                }
            }
        };
        self.execute_bench_with_bins(who, bench_req, None, None).await
    }

    pub async fn execute_bench_with_bins(
        &self,
        who: &str,
        req: BenchResearchReq,
        mcp_bin_override: Option<PathBuf>,
        gen_bin_override: Option<PathBuf>,
    ) -> Response {
        let tiers = req
            .tiers
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or("T1,T3,T5,T8,T12,T19")
            .to_string();
        if !valid_cli_token(&tiers, 128) {
            return coded_error(400, "INVALID_TIERS", "invalid tiers format");
        }

        let pool = req
            .pool
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or("open-research")
            .to_ascii_lowercase();
        if !ALLOWED_SHARE_POOLS.contains(&pool.as_str()) {
            return coded_error(
                400,
                "INVALID_POOL",
                &format!(
                    "unsupported pool '{pool}'; allowed: {}",
                    ALLOWED_SHARE_POOLS.join(", ")
                ),
            );
        }

        let harness = req
            .harness
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or("hanzo-mcp")
            .to_ascii_lowercase();

        let timeout_secs = req
            .timeout_seconds
            .unwrap_or(DEFAULT_BENCH_TIMEOUT_SECONDS)
            .clamp(1, 3_600);

        let policy = self.load_share_policy().unwrap_or_default();
        let _active_guard = self.hold_active_guard();
        let run_seq = RUN_COUNTER.fetch_add(1, Ordering::Relaxed);
        let run_tag = format!("{}_{}_{}", std::process::id(), now_secs(), run_seq);
        let report_path = std::env::temp_dir().join(format!("hanzo-bench-report-{run_tag}.json"));
        let _report_guard = TempFileGuard(report_path.clone());

        // Path 1: Native `hanzo-mcp bench` (default 1 -> 19 canonical MCP ablation)
        if harness == "hanzo-mcp" {
            let model = req
                .model
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .unwrap_or("zen7-native-baseline")
                .to_string();
            if !valid_cli_token(&model, 128) {
                return coded_error(400, "INVALID_MODEL", "invalid model identifier");
            }

            let bin = match mcp_bin_override.or_else(|| discover_tool_binary("HANZO_MCP_BIN", "hanzo-mcp")) {
                Some(p) => p,
                None => {
                    return coded_error(
                        503,
                        "BINARY_NOT_FOUND",
                        "hanzo-mcp binary not found in PATH",
                    );
                }
            };

            let policy_opted_open_research =
                policy.enabled && policy.pools.iter().any(|p| p == "open-research");
            let should_submit = if req.dry_run {
                false
            } else {
                match req.submit {
                    Some(explicit) => explicit,
                    None => pool == "open-research" && policy_opted_open_research,
                }
            };

            let science_url = req
                .science_url
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .unwrap_or(DEFAULT_CLOUD_API)
                .to_string();
            if !(science_url.starts_with("https://") || science_url.starts_with("http://127.0.0.1") || science_url.starts_with("http://localhost")) {
                return coded_error(
                    400,
                    "INVALID_SCIENCE_URL",
                    "science_url must be https:// or loopback http://",
                );
            }

            let dry_path = std::env::temp_dir().join(format!("hanzo-bench-science-{run_tag}.json"));
            let _dry_guard = TempFileGuard(dry_path.clone());

            let mut cmd = proc::bg_tokio_cmd(&bin);
            cmd.arg("bench")
                .arg("--tiers")
                .arg(&tiers)
                .arg("--model")
                .arg(&model)
                .arg("--pool")
                .arg(&pool)
                .arg("--out")
                .arg(&report_path)
                .arg("--science-url")
                .arg(&science_url)
                .kill_on_drop(true);

            if should_submit {
                cmd.arg("--submit");
            } else {
                cmd.arg("--dry-run").arg(&dry_path);
            }

            self.ledger.record(
                who,
                "research.bench.start",
                &format!("harness=hanzo-mcp tiers={tiers} pool={pool} submit={should_submit}"),
            );

            let t0 = Instant::now();
            let output = match run_process_bounded(
                cmd,
                Duration::from_secs(timeout_secs),
                MAX_CAPTURE_BYTES,
            )
            .await
            {
                Ok(o) => o,
                Err(ProcessRunError::Spawn(e)) => {
                    return coded_error(
                        500,
                        "BENCH_SPAWN_FAILED",
                        &format!("failed to spawn hanzo-mcp: {e}"),
                    );
                }
                Err(ProcessRunError::Timeout) => {
                    return coded_error(
                        504,
                        "BENCH_TIMEOUT",
                        &format!("hanzo-mcp bench timed out after {timeout_secs}s"),
                    );
                }
            };
            let duration_ms = t0.elapsed().as_millis() as u64;
            let exit_code = output.exit_code;

            let report_bytes = match std::fs::read(&report_path) {
                Ok(b) => b,
                Err(e) => {
                    let stderr_snip = scrub_secrets(&String::from_utf8_lossy(&output.stderr))
                        .chars()
                        .take(512)
                        .collect::<String>();
                    return coded_error(
                        502,
                        "BENCH_REPORT_MISSING",
                        &format!("hanzo-mcp bench exited {exit_code} without report ({e}): {stderr_snip}"),
                    );
                }
            };
            let report_sha256 = sha256_hex(&report_bytes);
            let report: Value = match serde_json::from_slice(&report_bytes) {
                Ok(v) => v,
                Err(e) => {
                    return coded_error(
                        502,
                        "BENCH_REPORT_INVALID",
                        &format!("failed to parse hanzo-mcp JSON report: {e}"),
                    );
                }
            };

            let science_receipt = if should_submit {
                let stdout_summary = scrub_secrets(&String::from_utf8_lossy(&output.stdout))
                    .lines()
                    .filter(|l| !l.trim().is_empty())
                    .take(20)
                    .collect::<Vec<_>>()
                    .join("\n");
                json!({
                    "submitted": output.success,
                    "mode": "submitted",
                    "science_url": science_url,
                    "benchmark_id": report.get("benchmark_id").cloned().unwrap_or(Value::Null),
                    "report_sha256": report_sha256,
                    "exit_code": exit_code,
                    "summary": stdout_summary,
                })
            } else {
                let dry_doc: Option<Value> = std::fs::read(&dry_path)
                    .ok()
                    .and_then(|b| serde_json::from_slice(&b).ok());
                json!({
                    "submitted": false,
                    "mode": "dry_run",
                    "science_url": science_url,
                    "benchmark_id": dry_doc.as_ref().and_then(|d| d.get("benchmark_id")).cloned()
                        .or_else(|| report.get("benchmark_id").cloned())
                        .unwrap_or(Value::Null),
                    "report_sha256": dry_doc.as_ref().and_then(|d| d.get("report_sha256")).cloned()
                        .unwrap_or_else(|| json!(report_sha256)),
                    "endpoints": dry_doc.as_ref().and_then(|d| d.get("endpoints")).cloned()
                        .unwrap_or_else(|| json!({
                            "benchmarks": format!("{science_url}/v1/research/benchmarks"),
                            "runs": format!("{science_url}/v1/research/runs"),
                            "artifacts": format!("{science_url}/v1/research/artifacts"),
                        })),
                    "artifact_sha256": dry_doc
                        .as_ref()
                        .and_then(|d| d.pointer("/requests/POST ~1v1~1research~1artifacts/sha256"))
                        .cloned()
                        .unwrap_or(Value::Null),
                    "run_id": dry_doc
                        .as_ref()
                        .and_then(|d| d.pointer("/requests/POST ~1v1~1research~1artifacts/run_id"))
                        .cloned()
                        .unwrap_or(Value::Null),
                })
            };

            self.ledger.record(
                who,
                "research.bench.finish",
                &format!("harness=hanzo-mcp exit={exit_code} sha256={report_sha256}"),
            );

            return Response::json(
                if output.success { 200 } else { 502 },
                &json!({
                    "ok": output.success,
                    "harness": "hanzo-mcp",
                    "binary_path": bin.display().to_string(),
                    "tiers": tiers,
                    "model": model,
                    "pool": pool,
                    "submitted": should_submit && output.success,
                    "exit_code": exit_code,
                    "duration_ms": duration_ms,
                    "report_sha256": report_sha256,
                    "report": report,
                    "science_receipt": science_receipt,
                }),
            );
        }

        // Path 2: Opted-in `hanzo-gen --backend <harness>` orchestration via metered Enso/Zen (--cloud)
        if !is_supported_harness_id(&harness) {
            return coded_error(
                400,
                "INVALID_HARNESS",
                &format!("unsupported harness '{harness}'"),
            );
        }
        let Some(gen_backend) = gen_backend_for_harness(&harness) else {
            return coded_error(
                400,
                "UNSUPPORTED_GEN_BACKEND",
                &format!(
                    "harness '{harness}' is not a hanzo-gen --backend target; supported: {}",
                    CANONICAL_GEN_BACKENDS.join(", ")
                ),
            );
        };

        // HIP-1350 defense in depth
        if is_forbidden_credential_source(&policy.credential_source) {
            return coded_error(
                400,
                "FORBIDDEN_CREDENTIAL_POOLING",
                "consumer_subscription credentials cannot be pooled or shared (HIP-1350)",
            );
        }

        // HIP-1475/1477: third-party / harness orchestration MUST be explicitly opted in.
        if !policy.is_harness_opted_in(&harness) {
            return coded_error(
                403,
                "HARNESS_NOT_OPTED_IN",
                &format!(
                    "harness '{harness}' is not opted in; enable sharing and opt in via PUT /v1/node/share-policy with user_confirmed=true"
                ),
            );
        }

        let gen_bin = match gen_bin_override.or_else(|| discover_tool_binary("HANZO_GEN_BIN", "hanzo-gen")) {
            Some(p) => p,
            None => {
                return coded_error(
                    503,
                    "BINARY_NOT_FOUND",
                    "hanzo-gen binary not found in PATH",
                );
            }
        };

        let model = req
            .model
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or("enso-auto")
            .to_string();
        if !valid_cli_token(&model, 128) {
            return coded_error(400, "INVALID_MODEL", "invalid model identifier");
        }

        let task = req
            .task
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string)
            .unwrap_or_else(|| {
                format!(
                    "Run native hanzo-mcp bench --tiers {tiers} --model {model} --pool {pool} --out {}",
                    report_path.display()
                )
            });

        self.ledger.record(
            who,
            "research.bench.start",
            &format!("harness={harness} backend={gen_backend} model={model} pool={pool} cloud=true"),
        );

        let t0 = Instant::now();
        // HIP-1350: always enforce `--cloud --model <model> --no-link` so all third-party
        // harness orchestration runs through metered Enso/Zen (api.hanzo.ai) with zero
        // consumer subscription pooling.
        let mut gen_cmd = proc::bg_tokio_cmd(&gen_bin);
        gen_cmd
            .arg("--backend")
            .arg(gen_backend)
            .arg("--cloud")
            .arg("--model")
            .arg(&model)
            .arg("--no-link")
            .arg(&task);
        let output = match run_process_bounded(
            gen_cmd,
            Duration::from_secs(timeout_secs),
            MAX_CAPTURE_BYTES,
        )
        .await
        {
            Ok(o) => o,
            Err(ProcessRunError::Spawn(e)) => {
                return coded_error(
                    500,
                    "BENCH_SPAWN_FAILED",
                    &format!("failed to spawn hanzo-gen: {e}"),
                );
            }
            Err(ProcessRunError::Timeout) => {
                return coded_error(
                    504,
                    "BENCH_TIMEOUT",
                    &format!("hanzo-gen --backend {gen_backend} timed out after {timeout_secs}s"),
                );
            }
        };

        let duration_ms = t0.elapsed().as_millis() as u64;
        let exit_code = output.exit_code;
        let stdout_text = scrub_secrets(&String::from_utf8_lossy(&output.stdout));
        let stderr_text = scrub_secrets(&String::from_utf8_lossy(&output.stderr));

        let (report, report_sha256) = match std::fs::read(&report_path) {
            Ok(bytes) => {
                let sha = sha256_hex(&bytes);
                let parsed = serde_json::from_slice::<Value>(&bytes).ok();
                (parsed, Some(sha))
            }
            Err(_) => (None, None),
        };

        self.ledger.record(
            who,
            "research.bench.finish",
            &format!("harness={harness} backend={gen_backend} exit={exit_code}"),
        );

        Response::json(
            if output.success { 200 } else { 502 },
            &json!({
                "ok": output.success,
                "harness": harness,
                "backend": gen_backend,
                "orchestrator": "hanzo-gen",
                "binary_path": gen_bin.display().to_string(),
                "credential_mode": "hanzo_cloud_metered",
                "tiers": tiers,
                "model": model,
                "pool": pool,
                "submitted": false,
                "exit_code": exit_code,
                "duration_ms": duration_ms,
                "report_sha256": report_sha256,
                "report": report,
                "stdout": stdout_text,
                "stderr": stderr_text,
                "stdout_truncated": output.stdout_truncated,
                "stderr_truncated": output.stderr_truncated,
                "scrub_verified": true,
                "science_receipt": {
                    "submitted": false,
                    "mode": "hanzo_gen_metered_cloud",
                    "backend": gen_backend,
                    "model": model,
                    "report_sha256": report_sha256,
                },
            }),
        )
    }

    pub fn active_runs(&self) -> usize {
        self.active.load(Ordering::SeqCst)
    }

    pub fn hold_active_guard(&self) -> ActiveRunGuard<'_> {
        self.active.fetch_add(1, Ordering::SeqCst);
        ActiveRunGuard {
            count: &self.active,
            notify: &self.idle_notify,
        }
    }

    pub async fn execute_task(
        &self,
        who: &str,
        req: ExecuteResearchReq,
        bearer: Option<String>,
    ) -> io::Result<LocalResearchRun> {
        self.execute(who, req, bearer).await
    }

    fn with_db<T>(&self, f: impl FnOnce(&Connection) -> io::Result<T>) -> io::Result<T> {
        let mut guard = self.conn.lock().unwrap();
        if guard.is_none() {
            if let Some(parent) = self.db_path.parent() {
                std::fs::create_dir_all(parent)?;
            }
            let c = Connection::open(&self.db_path).map_err(io::Error::other)?;
            c.execute_batch(
                "PRAGMA journal_mode = WAL;
                 PRAGMA synchronous = NORMAL;
                 CREATE TABLE IF NOT EXISTS research_runs (
                     id TEXT PRIMARY KEY,
                     seq INTEGER NOT NULL,
                     payload TEXT NOT NULL
                 );
                 CREATE TABLE IF NOT EXISTS research_blobs (
                     run_id TEXT NOT NULL,
                     sha256 TEXT NOT NULL,
                     art TEXT NOT NULL,
                     bytes BLOB NOT NULL,
                     PRIMARY KEY (run_id, sha256)
                 );",
            )
            .map_err(io::Error::other)?;
            let swept = sweep_stale(&c)?;
            if swept > 0 {
                self.ledger.record("hanzod", "research.sweep", &format!("{swept} interrupted"));
            }
            *guard = Some(c);
        }
        f(guard.as_ref().unwrap())
    }

    fn reserve_run(&self, run: &LocalResearchRun) -> io::Result<()> {
        let payload = serde_json::to_string(run).map_err(io::Error::other)?;
        self.with_db(|c| {
            let changed = c.execute(
                "INSERT INTO research_runs (id, seq, payload)
                 VALUES (?1, (SELECT COALESCE(MAX(seq), 0) + 1 FROM research_runs), ?2)
                 ON CONFLICT(id) DO NOTHING",
                params![run.id, payload],
            ).map_err(io::Error::other)?;
            if changed == 0 {
                return Err(io::Error::new(io::ErrorKind::AlreadyExists, "research run ID already exists"));
            }
            Ok(())
        })
    }

    fn save_run(&self, run: &LocalResearchRun) -> io::Result<()> {
        let payload = serde_json::to_string(run).map_err(io::Error::other)?;
        self.with_db(|c| {
            let seq: i64 = c
                .query_row(
                    "SELECT COALESCE(
                        (SELECT seq FROM research_runs WHERE id = ?1),
                        (SELECT COALESCE(MAX(seq), 0) + 1 FROM research_runs)
                     )",
                    params![run.id],
                    |r| r.get(0),
                )
                .map_err(io::Error::other)?;
            c.execute(
                "INSERT INTO research_runs (id, seq, payload) VALUES (?1, ?2, ?3)
                 ON CONFLICT(id) DO UPDATE SET payload = excluded.payload",
                params![run.id, seq, payload],
            )
            .map_err(io::Error::other)?;
            Ok(())
        })
    }

    /// Keeps what a run uploads when the upload did not happen, so a retry can send it.
    fn keep_blobs(&self, id: &str, blobs: &[(ArtifactDigest, Vec<u8>)]) -> io::Result<()> {
        self.with_db(|c| {
            for (art, bytes) in blobs {
                let described = serde_json::to_string(art).map_err(io::Error::other)?;
                c.execute(
                    "INSERT OR REPLACE INTO research_blobs (run_id, sha256, art, bytes)
                     VALUES (?1, ?2, ?3, ?4)",
                    params![id, art.sha256, described, bytes],
                )
                .map_err(io::Error::other)?;
            }
            Ok(())
        })
    }

    fn load_blobs(&self, id: &str) -> io::Result<Vec<(ArtifactDigest, Vec<u8>)>> {
        self.with_db(|c| {
            let mut stmt = c
                .prepare("SELECT art, bytes FROM research_blobs WHERE run_id = ?1 ORDER BY rowid")
                .map_err(io::Error::other)?;
            let rows = stmt
                .query_map(params![id], |r| Ok((r.get::<_, String>(0)?, r.get::<_, Vec<u8>>(1)?)))
                .map_err(io::Error::other)?;
            let mut out = Vec::new();
            for row in rows {
                let (described, bytes) = row.map_err(io::Error::other)?;
                let art = serde_json::from_str::<ArtifactDigest>(&described).map_err(io::Error::other)?;
                out.push((art, bytes));
            }
            Ok(out)
        })
    }

    fn drop_blobs(&self, id: &str) -> io::Result<()> {
        self.with_db(|c| {
            c.execute("DELETE FROM research_blobs WHERE run_id = ?1", params![id])
                .map_err(io::Error::other)?;
            Ok(())
        })
    }

    /// Answers a request whose id already names a run. Only the same caller repeating the
    /// same request is answered, with the stored run and an audit entry; nothing executes.
    /// A run that finished but never uploaded gets one more upload from what it kept.
    async fn replayed(
        &self,
        who: &str,
        req: &ExecuteResearchReq,
        prior: LocalResearchRun,
        request: &str,
        sandbox: &str,
        resolve: impl FnOnce() -> Option<String> + Send + 'static,
    ) -> io::Result<LocalResearchRun> {
        let mut run = replay(prior, who, request, sandbox)?;
        let mut note = String::new();
        if req.sync_cloud && !run.cloud_synced && !run.artifacts.is_empty() {
            let blobs = self.load_blobs(&run.id)?;
            let bearer = if blobs.len() == run.artifacts.len() {
                tokio::task::spawn_blocking(resolve).await.ok().flatten()
            } else {
                None
            };
            if let Some(tok) = bearer {
                let api = self.cloud_api.clone();
                let proj = req.project.clone();
                let sent = run.clone();
                let sync_res = tokio::task::spawn_blocking(move || {
                    sync_to_cloud(&api, &tok, proj.as_deref(), &sent, &blobs)
                })
                .await
                .map_err(io::Error::other)?;
                match sync_res {
                    Ok(()) => {
                        run.cloud_synced = true;
                        run.error = without_sync_failure(run.error.take());
                        self.save_run(&run)?;
                        self.drop_blobs(&run.id)?;
                        note.push_str(" resynced");
                    }
                    Err(e) => note.push_str(&format!(" resync failed: {e}")),
                }
            }
        }
        self.ledger.record(
            who,
            "research.replay",
            &format!("{} status={} synced={}{note}", run.id, run.status, run.cloud_synced),
        );
        Ok(run)
    }

    /// Saves a run that is still `running` as interrupted.
    fn interrupt(&self, who: &str, id: &str) -> io::Result<()> {
        let Some(mut run) = self.get_run(id)? else {
            return Ok(());
        };
        if run.status != "running" {
            return Ok(());
        }
        interrupted(&mut run);
        self.save_run(&run)?;
        self.ledger.record(who, "research.interrupt", &run.id);
        Ok(())
    }

    pub fn list_runs(&self) -> io::Result<Vec<LocalResearchRun>> {
        self.with_db(|c| {
            let mut stmt = c
                .prepare("SELECT payload FROM research_runs ORDER BY seq DESC LIMIT 500")
                .map_err(io::Error::other)?;
            let rows = stmt
                .query_map([], |r| r.get::<_, String>(0))
                .map_err(io::Error::other)?;
            let mut out = Vec::new();
            for row in rows {
                let raw = row.map_err(io::Error::other)?;
                if let Ok(parsed) = serde_json::from_str::<LocalResearchRun>(&raw) {
                    out.push(parsed);
                }
            }
            Ok(out)
        })
    }

    pub fn get_run(&self, id: &str) -> io::Result<Option<LocalResearchRun>> {
        self.with_db(|c| {
            let raw: Option<String> = c
                .query_row(
                    "SELECT payload FROM research_runs WHERE id = ?1",
                    params![id],
                    |r| r.get(0),
                )
                .optional()
                .map_err(io::Error::other)?;
            Ok(raw.and_then(|s| serde_json::from_str(&s).ok()))
        })
    }

    pub fn health(&self) -> Value {
        let vm_bin = discover_hanzo_vm();
        let runs = self.list_runs().unwrap_or_default();
        let running = runs.iter().filter(|r| r.status == "running").count();
        json!({
            "ok": true,
            "sandbox": if vm_bin.is_some() { "hanzo-vm" } else if self.allow_workspace { "workspace" } else { "unavailable" },
            "workspace_execution_enabled": self.allow_workspace,
            "hanzo_vm_available": vm_bin.is_some(),
            "hanzo_vm_bin": vm_bin.map(|p| p.display().to_string()),
            "runs_total": runs.len(),
            "runs_running": running,
        })
    }

    pub async fn execute(
        &self,
        who: &str,
        req: ExecuteResearchReq,
        bearer_override: Option<String>,
    ) -> io::Result<LocalResearchRun> {
        self.execute_with_sync_bearer(who, req, move || bearer_override.or_else(me::fresh_token))
            .await
    }

    /// Resolve the upload credential after compute, while the activity lease
    /// is still being renewed. A worker may never fall back to an unrelated user.
    pub(crate) async fn execute_with_sync_bearer(
        &self,
        who: &str,
        req: ExecuteResearchReq,
        resolve: impl FnOnce() -> Option<String> + Send + 'static,
    ) -> io::Result<LocalResearchRun> {
        let benchmark = req.benchmark.trim().to_string();
        let command = req.command.trim().to_string();
        if benchmark.is_empty() || command.is_empty() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "benchmark and command are required",
            ));
        }

        // Request parameters may never relax the daemon's execution or egress policy.
        if req.sync_cloud {
            validate_sync_destination(req.cloud_api.as_deref(), &self.cloud_api)?;
        }
        let run_id = req
            .id
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_owned)
            .unwrap_or_else(next_run_id);
        validate_run_id(&run_id)?;
        let vm_bin = select_research_runtime(
            req.sandbox.as_deref(),
            self.allow_workspace || req.owner_host,
            discover_hanzo_vm(),
        )?;
        // A disposable VM has no host mounts. Never treat a caller-provided
        // directory or files left on the host as outputs of this guest.
        if vm_bin.is_some()
            && (req.workspace.as_deref().is_some_and(|s| !s.trim().is_empty())
                || !req.artifact_paths.is_empty())
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "isolated VM jobs support guest-local files and captured output only",
            ));
        }
        let sandbox_kind = if vm_bin.is_some() {
            "hanzo-vm".to_string()
        } else {
            "workspace".to_string()
        };
        let request = request_digest(&req, &benchmark, &command);
        if let Some(prior) = self.get_run(&run_id)? {
            return self
                .replayed(who, &req, prior, &request, &sandbox_kind, resolve)
                .await;
        }
        let _active_guard = self.hold_active_guard();

        let workspace = match req.workspace.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
            Some(ws) => PathBuf::from(ws),
            None => self
                .db_path
                .parent()
                .map(Path::to_path_buf)
                .unwrap_or_else(|| paths::data().join("research"))
                .join("workspaces")
                .join(&run_id),
        };
        std::fs::create_dir_all(&workspace)?;

        let commit_sha = detect_git_head(&workspace).await;
        let max_secs = req
            .max_compute_seconds
            .unwrap_or(DEFAULT_MAX_COMPUTE_SECONDS)
            .clamp(1, MAX_COMPUTE_SECONDS);
        let questions = req.questions.unwrap_or(1).max(1);

        let started_ts = now_secs();
        let mut record = LocalResearchRun {
            owner: who.to_string(),
            request,
            scientist: req.scientist.clone(),
            job_result: None,
            id: run_id.clone(),
            hypothesis_id: req.hypothesis_id.clone(),
            candidate_id: req.candidate_id.clone(),
            study_id: req.study_id.clone(),
            benchmark: benchmark.clone(),
            split: req.split.trim().to_string(),
            system: req.system.trim().to_string(),
            workspace: workspace.display().to_string(),
            command: command.clone(),
            sandbox: sandbox_kind.clone(),
            status: "running".to_string(),
            completion: "partial".to_string(),
            questions,
            answered: 0,
            exit_code: None,
            commit_sha: commit_sha.clone(),
            started_at: rfc3339_utc(started_ts),
            ended_at: None,
            duration_ms: 0,
            measures: Vec::new(),
            artifacts: Vec::new(),
            cloud_synced: false,
            error: None,
        };
        self.reserve_run(&record)?;
        // From here the row says `running`. If this call is cancelled or returns early,
        // the guard saves it as interrupted, so the id is not wedged.
        let mut reserved = Reserved {
            research: self,
            who,
            id: run_id.clone(),
            done: false,
        };
        self.ledger.record(
            who,
            "research.start",
            &format!("{} ({sandbox_kind}) on {benchmark}", record.id),
        );

        let t0 = Instant::now();
        let exec_outcome = run_command_bounded(&workspace, &command, vm_bin.as_deref(), max_secs).await;
        let duration_ms = t0.elapsed().as_millis() as u64;
        let ended_str = rfc3339_utc(now_secs());

        let mut uploaded_blobs: Vec<(ArtifactDigest, Vec<u8>)> = Vec::new();
        match exec_outcome {
            Ok((code, stdout, stderr, actual_sandbox)) => {
                record.sandbox = actual_sandbox;
                record.exit_code = Some(code);
                record.duration_ms = duration_ms;
                record.ended_at = Some(ended_str);

                // Always content-address the scrubbed execution transcript as a report artifact.
                let mut log_text = scrub_secrets(&String::from_utf8_lossy(&stdout));
                if !stderr.is_empty() {
                    log_text.push_str("\n--- stderr ---\n");
                    log_text.push_str(&scrub_secrets(&String::from_utf8_lossy(&stderr)));
                }
                if log_text.is_empty() {
                    log_text.push_str(&format!("exit_code={code}\n"));
                }
                if code == 0 && who == "tasks-worker" {
                    record.job_result = explicit_job_result(&stdout);
                }
                let log_bytes = log_text.into_bytes();
                let log_sha = sha256_hex(&log_bytes);
                let log_art = ArtifactDigest {
                    path: "execution.log".to_string(),
                    kind: "report".to_string(),
                    r#ref: format!("sha256:{log_sha}"),
                    sha256: log_sha,
                    bytes: log_bytes.len(),
                };
                record.artifacts.push(log_art.clone());
                uploaded_blobs.push((log_art, log_bytes));

                // Hash declared output artifacts inside the workspace.
                for rel in &req.artifact_paths {
                    if let Some((art, bytes)) = hash_workspace_artifact(&workspace, rel) {
                        record.artifacts.push(art.clone());
                        uploaded_blobs.push((art, bytes));
                    }
                }

                let (mut parsed_measures, parsed_answered) = parse_stdout_measures(&stdout);
                parsed_measures.push(MeasureEntry {
                    category: "all".to_string(),
                    metric: "duration_ms".to_string(),
                    value: duration_ms as f64,
                    lo: None,
                    hi: None,
                });
                record.measures = parsed_measures;

                if code == 0 {
                    record.status = "complete".to_string();
                    record.answered = parsed_answered.unwrap_or(record.questions);
                    record.completion = if record.answered >= record.questions {
                        "complete".to_string()
                    } else {
                        "partial".to_string()
                    };
                } else {
                    record.status = "faulted".to_string();
                    record.answered = parsed_answered.unwrap_or(0);
                    record.completion = "partial".to_string();
                    record.error = Some(format!("command exited with status {code}"));
                }
            }
            Err(err_msg) => {
                record.status = "faulted".to_string();
                record.completion = "partial".to_string();
                record.duration_ms = duration_ms;
                record.ended_at = Some(ended_str);
                record.error = Some(err_msg);
            }
        }

        let mut unsent = Vec::new();
        if req.sync_cloud {
            let bearer = tokio::task::spawn_blocking(resolve).await.ok().flatten();
            if let Some(tok) = bearer {
                let api = self.cloud_api.clone();
                let proj = req.project.clone();
                let run_clone = record.clone();
                let (sync_res, blobs) = tokio::task::spawn_blocking(move || {
                    let sent = sync_to_cloud(&api, &tok, proj.as_deref(), &run_clone, &uploaded_blobs);
                    (sent, uploaded_blobs)
                })
                .await
                .map_err(io::Error::other)?;
                unsent = blobs;
                match sync_res {
                    Ok(()) => record.cloud_synced = true,
                    Err(e) => {
                        let prev = record.error.take().unwrap_or_default();
                        record.error = Some(if prev.is_empty() {
                            format!("cloud sync failed: {e}")
                        } else {
                            format!("{prev}; cloud sync failed: {e}")
                        });
                    }
                }
            } else {
                let error = record.error.get_or_insert_with(String::new);
                if !error.is_empty() {
                    error.push_str(". ");
                }
                error.push_str("cloud sync failed: no matching credential available");
                unsent = uploaded_blobs;
            }
        }

        self.save_run(&record)?;
        reserved.done = true;
        if req.sync_cloud && !record.cloud_synced {
            self.keep_blobs(&record.id, &unsent)?;
        }
        self.ledger.record(
            who,
            "research.finish",
            &format!("{} status={} synced={}", record.id, record.status, record.cloud_synced),
        );
        Ok(record)
    }

    async fn handle(&self, who: &str, req: Request) -> Response {
        let path = req.path().to_string();
        let method = req.method.as_str();

        if method == "GET" && path == "/v1/research/standard" {
            let v: Value = serde_json::from_str(STANDARD_JSON).unwrap_or_else(|_| json!({}));
            return Response::json(200, &v);
        }
        if method == "GET" && (path == "/v1/research/health" || path == "/v1/research") {
            return Response::json(200, &self.health());
        }
        if path == "/v1/research/harnesses" {
            return self.handle_harnesses(&req);
        }
        if path == "/v1/research/bench" {
            return self.handle_bench(who, &req).await;
        }
        if path == "/v1/research/runs" {
            return match method {
                "GET" => match self.list_runs() {
                    Ok(data) => Response::json(200, &json!({ "total": data.len(), "data": data })),
                    Err(e) => Response::error(500, &e.to_string()),
                },
                "POST" => {
                    let exec_req: ExecuteResearchReq = match serde_json::from_slice(&req.body) {
                        Ok(r) => r,
                        Err(e) => return Response::error(400, &format!("invalid JSON body: {e}")),
                    };
                    let bearer = req.bearer().map(str::to_owned);
                    match self.execute(who, exec_req, bearer).await {
                        Ok(run) => Response::json(200, &json!(run)),
                        Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {
                            Response::error(409, &e.to_string())
                        }
                        Err(e) if e.kind() == io::ErrorKind::InvalidInput => {
                            Response::error(422, &e.to_string())
                        }
                        Err(e) => Response::error(500, &e.to_string()),
                    }
                }
                _ => Response::error(405, "GET or POST /v1/research/runs"),
            };
        }
        if let Some(id) = path.strip_prefix("/v1/research/runs/") {
            let id = id.trim_matches('/');
            if method == "GET" && !id.is_empty() && !id.contains('/') {
                return match self.get_run(id) {
                    Ok(Some(run)) => Response::json(200, &json!(run)),
                    Ok(None) => Response::error(404, &format!("run {id} not found")),
                    Err(e) => Response::error(500, &e.to_string()),
                };
            }
        }
        Response::error(404, "unknown /v1/research route")
    }
}

impl Subsystem for Research {
    fn name(&self) -> &'static str {
        "research"
    }
    fn prefix(&self) -> &'static str {
        "/v1/research"
    }
    fn resident(&self) -> bool {
        true
    }
    fn start(&self) -> Fut<'_, io::Result<()>> {
        Box::pin(async { Ok(()) })
    }
    fn frame<'a>(&'a self, who: &'a str, req: Request) -> Fut<'a, io::Result<Reply>> {
        Box::pin(async move { Ok(Reply::Whole(self.handle(who, req).await)) })
    }
    fn stop(&self) -> Fut<'_, ()> {
        Box::pin(async {})
    }
}

async fn detect_git_head(workspace: &Path) -> String {
    let out = proc::bg_tokio_cmd("git")
        .arg("rev-parse")
        .arg("HEAD")
        .current_dir(workspace)
        .output()
        .await;
    match out {
        Ok(o) if o.status.success() => String::from_utf8_lossy(&o.stdout).trim().to_string(),
        _ => String::new(),
    }
}

fn validate_sync_destination(requested: Option<&str>, approved: &str) -> io::Result<()> {
    if let Some(target) = requested {
        if target.trim_end_matches('/') != approved.trim_end_matches('/') {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "research sync destination is not approved by the daemon",
            ));
        }
    }
    Ok(())
}

fn select_research_runtime(
    requested: Option<&str>,
    allow_workspace: bool,
    vm: Option<PathBuf>,
) -> io::Result<Option<PathBuf>> {
    match requested {
        Some("workspace") if allow_workspace => Ok(None),
        Some("workspace") => Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "workspace execution is disabled by daemon policy",
        )),
        None | Some("hanzo-vm") => vm.map(Some).ok_or_else(|| {
            io::Error::new(io::ErrorKind::InvalidInput, "isolated research runtime unavailable")
        }),
        Some(_) => Err(io::Error::new(io::ErrorKind::InvalidInput, "unknown research runtime")),
    }
}

async fn run_command_bounded(
    workspace: &Path,
    command: &str,
    vm_bin: Option<&Path>,
    max_secs: u64,
) -> Result<(i32, Vec<u8>, Vec<u8>, String), String> {
    if let Some(vm) = vm_bin {
        let mut vm_cmd = proc::bg_tokio_cmd(vm);
        // hanzo-vm boots disposable guests with run, not exec. Keep the
        // command as one argument and create the working directory in-guest.
        vm_cmd
            .args(["run", "--", "/bin/sh", "-c"])
            .arg(r#"mkdir -p /workspace && cd /workspace && exec /bin/sh -lc "$1""#)
            .arg("hanzo-research")
            .arg(command);
        crate::capacity::confine(&mut vm_cmd);
        match run_process_bounded(vm_cmd, Duration::from_secs(max_secs), MAX_CAPTURE_BYTES).await {
            Ok(out) if out.exit_code != 2 => {
                return Ok((out.exit_code, out.stdout, out.stderr, "hanzo-vm".to_string()));
            }
            Err(ProcessRunError::Timeout) => {
                return Err(format!(
                    "budget exceeded: execution timed out after {max_secs}s inside hanzo-vm"
                ));
            }
            Ok(_) => return Err("isolated research runtime refused execution (exit 2)".into()),
            Err(ProcessRunError::Spawn(e)) => {
                return Err(format!("isolated research runtime failed to start: {e}"));
            }
        }
    }

    let mut cmd = if cfg!(windows) {
        let mut c = proc::bg_tokio_cmd("powershell");
        c.args(["-NoProfile", "-NonInteractive", "-WindowStyle", "Hidden", "-Command", command]);
        c
    } else {
        let mut c = proc::bg_tokio_cmd("sh");
        c.arg("-lc").arg(command);
        c
    };
    cmd.current_dir(workspace)
        .kill_on_drop(true)
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped());
    crate::capacity::confine(&mut cmd);
    // A job is the first thing the kernel should kill under memory pressure, never
    // the served model or a validator: oom_score_adj 1000.
    #[cfg(target_os = "linux")]
    unsafe {
        cmd.pre_exec(|| {
            let fd = libc::open(
                c"/proc/self/oom_score_adj".as_ptr(),
                libc::O_WRONLY | libc::O_CLOEXEC,
            );
            if fd >= 0 {
                let _ = libc::write(fd, b"1000".as_ptr().cast(), 4);
                libc::close(fd);
            }
            Ok(())
        });
    }
    let mut child = cmd.spawn().map_err(|e| format!("spawn failed: {e}"))?;
    let pid = child.id();
    let mut guard = GroupGuard { pid, armed: true };
    let so_task = tokio::spawn(read_capped(child.stdout.take()));
    let se_task = tokio::spawn(read_capped(child.stderr.take()));

    // One deadline covers the shell and both pipes: a background process that
    // outlives the shell keeps the pipes open, and must not outlive the budget.
    let kill_group = |pid: Option<u32>| {
        #[cfg(unix)]
        if let Some(pid) = pid {
            // The child leads its own process group (see `proc`), so one signal
            // reaches torchrun workers and every other descendant.
            unsafe {
                libc::kill(-(pid as i32), libc::SIGKILL);
            }
        }
        #[cfg(not(unix))]
        let _ = pid;
    };
    let (so_abort, se_abort) = (so_task.abort_handle(), se_task.abort_handle());
    let exited = std::sync::atomic::AtomicBool::new(false);
    let work = async {
        let status = child.wait().await;
        exited.store(true, std::sync::atomic::Ordering::SeqCst);
        // The job is over: whatever it left running goes with it.
        kill_group(pid);
        let so = so_task.await.unwrap_or_default();
        let se = se_task.await.unwrap_or_default();
        (status, so, se)
    };
    let outcome = tokio::time::timeout(Duration::from_secs(max_secs), work).await;
    guard.armed = false;
    match outcome {
        Ok((Ok(status), so, se)) => Ok((status.code().unwrap_or(1), so, se, "workspace".to_string())),
        Ok((Err(e), _, _)) => Err(format!("spawn failed: {e}")),
        Err(_) => {
            // Once the shell was reaped its group was already signalled; a second
            // signal could land on a recycled id.
            if !exited.load(std::sync::atomic::Ordering::SeqCst) {
                kill_group(pid);
            }
            so_abort.abort();
            se_abort.abort();
            Err(format!(
                "budget exceeded: execution timed out after {max_secs}s (HIP-1403 §2.2)"
            ))
        }
    }
}

/// If a run is dropped before it finishes (the job was canceled), the job's
/// process group gets SIGTERM so it can write a checkpoint, then SIGKILL after a
/// grace period. A finished run disarms it.
struct GroupGuard {
    pid: Option<u32>,
    armed: bool,
}

impl Drop for GroupGuard {
    fn drop(&mut self) {
        #[cfg(unix)]
        if let (true, Some(pid)) = (self.armed, self.pid) {
            let g = -(pid as i32);
            unsafe {
                libc::kill(g, libc::SIGTERM);
            }
            std::thread::spawn(move || {
                std::thread::sleep(Duration::from_secs(CANCEL_GRACE_SECS));
                unsafe {
                    libc::kill(g, libc::SIGKILL);
                }
            });
        }
        #[cfg(not(unix))]
        let _ = (self.armed, self.pid);
    }
}

const CANCEL_GRACE_SECS: u64 = 20;

/// Reads a pipe to its end, keeping the first `MAX_CAPTURE_BYTES` and discarding
/// the rest so a chatty job cannot grow this process.
async fn read_capped<R: tokio::io::AsyncRead + Unpin>(pipe: Option<R>) -> Vec<u8> {
    let Some(mut r) = pipe else { return Vec::new() };
    let mut kept = Vec::new();
    let mut buf = [0u8; 16 * 1024];
    loop {
        match r.read(&mut buf).await {
            Ok(0) | Err(_) => return kept,
            Ok(n) => {
                let room = MAX_CAPTURE_BYTES.saturating_sub(kept.len());
                kept.extend_from_slice(&buf[..n.min(room)]);
            }
        }
    }
}

fn hash_workspace_artifact(workspace: &Path, rel: &str) -> Option<(ArtifactDigest, Vec<u8>)> {
    use std::io::Read;
    use std::path::Component;
    const MAX_ARTIFACT_BYTES: u64 = 16 * 1024 * 1024;

    let trimmed = rel.trim();
    let relative = Path::new(trimmed);
    if trimmed.is_empty() || trimmed.starts_with(['/', '\\']) {
        return None;
    }
    let root = workspace.canonicalize().ok()?;
    let mut full = root.clone();
    // Reject traversal and symlinks in each component, not just the final file.
    for component in relative.components() {
        let Component::Normal(name) = component else {
            return None;
        };
        full.push(name);
        if std::fs::symlink_metadata(&full).ok()?.file_type().is_symlink() {
            return None;
        }
    }
    let full = full.canonicalize().ok()?;
    if !full.starts_with(&root) {
        return None;
    }
    let metadata = std::fs::metadata(&full).ok()?;
    if !metadata.is_file() || metadata.len() == 0 || metadata.len() > MAX_ARTIFACT_BYTES {
        return None;
    }
    let file = std::fs::File::open(&full).ok()?;
    let mut bytes = Vec::new();
    // Bound the read itself in case a file grows after the metadata check.
    file.take(MAX_ARTIFACT_BYTES + 1).read_to_end(&mut bytes).ok()?;
    if bytes.is_empty() || bytes.len() as u64 > MAX_ARTIFACT_BYTES {
        return None;
    }
    let sha = sha256_hex(&bytes);
    let kind = if trimmed.ends_with(".png") {
        "snapshot"
    } else {
        "report"
    };
    Some((
        ArtifactDigest {
            path: trimmed.to_string(),
            kind: kind.to_string(),
            r#ref: format!("sha256:{sha}"),
            sha256: sha,
            bytes: bytes.len(),
        },
        bytes,
    ))
}

// Jobs can opt into returning a small JSON receipt. Never copy a transcript
// into activity results. Treat the receipt as untrusted, worker-reported data.
fn explicit_job_result(stdout: &[u8]) -> Option<Value> {
    let text = String::from_utf8_lossy(stdout);
    let raw = text.lines().rev().find_map(|line| line.strip_prefix("HANZO_RESULT:"))?;
    if raw.len() > 4096 {
        return None;
    }
    let result: Value = serde_json::from_str(&scrub_secrets(raw)).ok()?;
    result.is_object().then_some(result)
}

fn parse_stdout_measures(stdout: &[u8]) -> (Vec<MeasureEntry>, Option<i64>) {
    let text = String::from_utf8_lossy(stdout);
    let mut measures = Vec::new();
    let mut answered = None;
    for line in text.lines() {
        let trimmed = line.trim();
        let json_part = if let Some(rest) = trimmed.strip_prefix("HANZO_MEASURES:") {
            rest.trim()
        } else if trimmed.starts_with('{') && trimmed.ends_with('}') {
            trimmed
        } else {
            continue;
        };
        if let Ok(arr) = serde_json::from_str::<Vec<MeasureEntry>>(json_part) {
            measures.extend(arr);
        } else if let Ok(obj) = serde_json::from_str::<Value>(json_part) {
            if let Some(m_arr) = obj.get("measures") {
                if let Ok(parsed) = serde_json::from_value::<Vec<MeasureEntry>>(m_arr.clone()) {
                    measures.extend(parsed);
                }
            }
            if let Some(a) = obj.get("answered").and_then(Value::as_i64) {
                answered = Some(a);
            }
        }
    }
    (measures, answered)
}

fn sync_to_cloud(
    cloud_api: &str,
    bearer: &str,
    project: Option<&str>,
    run: &LocalResearchRun,
    blobs: &[(ArtifactDigest, Vec<u8>)],
) -> Result<(), String> {
    let auth_header = format!("Bearer {bearer}");
    // Do not follow redirects carrying research data or authorization.
    let agent = ureq::AgentBuilder::new().redirects(0).build();
    for (art, bytes) in blobs {
        let payload = json!({
            "kind": art.kind,
            "run_id": run.id,
            "sha256": art.sha256,
            "git_sha": run.commit_sha,
            "content": base64::engine::general_purpose::STANDARD.encode(bytes),
        });
        let mut req = agent.post(&format!("{cloud_api}/v1/research/artifacts"))
            .timeout(Duration::from_secs(15))
            .set("Authorization", &auth_header)
            .set("Content-Type", "application/json");
        if let Some(p) = project {
            req = req.set("X-Project-Id", p);
        }
        req.send_string(&payload.to_string())
            .map_err(|e| format!("artifact {}: {e}", art.path))?;
    }

    let mut notes = format!("sandbox={}", run.sandbox);
    if let Some(h) = &run.hypothesis_id {
        notes.push_str(&format!(" hypothesis_id={h}"));
    }
    if let Some(c) = &run.candidate_id {
        notes.push_str(&format!(" candidate_id={c}"));
    }
    if let Some(s) = &run.study_id {
        notes.push_str(&format!(" study_id={s}"));
    }
    let facts_digest = run
        .artifacts
        .first()
        .map(|a| a.r#ref.clone())
        .unwrap_or_default();

    let mut run_entry = json!({
        "id": run.id,
        "benchmark": run.benchmark,
        "split": run.split,
        "system": run.system,
        "commit": run.commit_sha,
        "questions": run.questions,
        "answered": run.answered,
        "when": run.started_at,
        "ended": run.ended_at.clone().unwrap_or_default(),
        "facts_digest": facts_digest,
        "measures": run.measures,
        "notes": notes,
    });
    if let Some(by) = &run.scientist {
        run_entry["by"] = json!(by);
    }
    // The cloud Run names these `candidate` and `study`; under those keys a run joins its
    // study's improvement review and the candidate's promotion gate. The hypothesis has no
    // field on a Run and travels in `notes`.
    if let Some(c) = &run.candidate_id {
        run_entry["candidate"] = json!(c);
    }
    if let Some(s) = &run.study_id {
        run_entry["study"] = json!(s);
    }
    let run_payload = json!({ "runs": [run_entry] });
    let mut req = agent.post(&format!("{cloud_api}/v1/research/runs"))
        .timeout(Duration::from_secs(15))
        .set("Authorization", &auth_header)
        .set("Content-Type", "application/json");
    if let Some(p) = project {
        req = req.set("X-Project-Id", p);
    }
    req.send_string(&run_payload.to_string())
        .map_err(|e| format!("runs: {e}"))?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    #[test]
    fn research_run_ids_cannot_escape_workspace_paths() {
        for id in ["", ".", "..", "../outside", "/tmp/run", "a/b", "a\\b", "C:run"] {
            assert!(validate_run_id(id).is_err(), "{id}");
        }
        assert!(validate_run_id(&"x".repeat(129)).is_err());
        assert!(validate_run_id("exp-do-001").is_ok());
        assert!(validate_run_id(&next_run_id()).is_ok());
    }

    #[test]
    fn embedded_standard_manifest_satisfies_hip_1400() {
        let doc: Value = serde_json::from_str(STANDARD_JSON).expect("valid hanzo-standard.json");
        assert_eq!(doc["spec_version"], "1.0.0");
        assert_eq!(doc["component"], "daemon/hanzod");
        let hips = doc["implemented_hips"].as_array().expect("implemented_hips");
        assert!(hips.iter().any(|h| h["hip"] == "1400"));
        assert!(hips.iter().any(|h| h["hip"] == "1401"));
        assert!(hips.iter().any(|h| h["hip"] == "1403"));
    }

    #[test]
    fn artifact_capture_rejects_traversal_absolute_paths_and_oversized_files() {
        let dir = tempfile::tempdir().unwrap();
        let ws = dir.path().join("ws");
        std::fs::create_dir_all(ws.join("nested")).unwrap();
        std::fs::write(ws.join("nested/result.txt"), b"evidence").unwrap();
        std::fs::write(dir.path().join("outside.txt"), b"private").unwrap();
        let (artifact, bytes) = hash_workspace_artifact(&ws, "nested/result.txt").unwrap();
        assert_eq!(artifact.sha256, sha256_hex(b"evidence"));
        assert_eq!(bytes, b"evidence");
        assert!(hash_workspace_artifact(&ws, "../outside.txt").is_none());
        assert!(hash_workspace_artifact(&ws, &dir.path().join("outside.txt").display().to_string()).is_none());
        assert!(hash_workspace_artifact(&ws, "nested").is_none());
        let large = std::fs::File::create(ws.join("large.bin")).unwrap();
        large.set_len(16 * 1024 * 1024 + 1).unwrap();
        assert!(hash_workspace_artifact(&ws, "large.bin").is_none());
    }

    #[cfg(unix)]
    #[test]
    fn artifact_capture_rejects_symlinks_to_files_and_directories() {
        let dir = tempfile::tempdir().unwrap();
        let ws = dir.path().join("ws");
        std::fs::create_dir(&ws).unwrap();
        std::fs::write(dir.path().join("secret.txt"), b"private").unwrap();
        std::os::unix::fs::symlink(dir.path().join("secret.txt"), ws.join("linked.txt")).unwrap();
        std::os::unix::fs::symlink(dir.path(), ws.join("linked-dir")).unwrap();
        assert!(hash_workspace_artifact(&ws, "linked.txt").is_none());
        assert!(hash_workspace_artifact(&ws, "linked-dir/secret.txt").is_none());
    }

    #[test]
    fn research_runtime_policy_fails_closed() {
        assert!(select_research_runtime(None, false, None).is_err());
        assert!(select_research_runtime(Some("workspace"), false, None).is_err());
        assert!(select_research_runtime(Some("unknown"), true, None).is_err());
        assert!(select_research_runtime(Some("hanzo-vm"), true, None).is_err());
        assert_eq!(select_research_runtime(Some("workspace"), true, None).unwrap(), None);
        let vm = PathBuf::from("hanzo-vm");
        assert_eq!(select_research_runtime(None, false, Some(vm.clone())).unwrap(), Some(vm));
    }

    #[test]
    fn a_request_body_cannot_claim_owner_host() {
        let req: ExecuteResearchReq = serde_json::from_value(serde_json::json!({
            "benchmark": "b", "command": "true", "owner_host": true, "sandbox": "workspace"
        }))
        .unwrap();
        assert!(!req.owner_host);
        // Without the flag a workspace request stays refused when the host has not opted in.
        assert!(select_research_runtime(req.sandbox.as_deref(), false || req.owner_host, None).is_err());
    }

    #[test]
    fn research_sync_destination_is_not_request_controlled() {
        assert!(validate_sync_destination(None, DEFAULT_CLOUD_API).is_ok());
        assert!(validate_sync_destination(Some("https://api.hanzo.ai/"), DEFAULT_CLOUD_API).is_ok());
        assert!(validate_sync_destination(Some("https://api.hanzo.ai.attacker.invalid"), DEFAULT_CLOUD_API).is_err());
        assert!(validate_sync_destination(Some("http://127.0.0.1:9000"), DEFAULT_CLOUD_API).is_err());
    }

    #[test]
    fn job_receipts_are_explicit_and_bounded() {
        assert_eq!(explicit_job_result(b"unrelated log"), None);
        assert_eq!(explicit_job_result(b"HANZO_RESULT:[]"), None);
        assert_eq!(explicit_job_result(b"HANZO_RESULT:{bad"), None);
        let big = format!("HANZO_RESULT:{}", json!({"a": "x".repeat(4096)}));
        assert_eq!(explicit_job_result(big.as_bytes()), None);
        let out = b"other log\nHANZO_RESULT:{\"verified\":true}\n";
        assert_eq!(explicit_job_result(out), Some(json!({"verified": true})));
    }

    #[test]
    fn a_new_request_never_shares_a_run_id() {
        let ids: std::collections::HashSet<String> = (0..10_000).map(|_| next_run_id()).collect();
        assert_eq!(ids.len(), 10_000);
        assert!(ids.iter().all(|id| validate_run_id(id).is_ok()));
        let threads: Vec<_> = (0..8)
            .map(|_| std::thread::spawn(|| (0..1_000).map(|_| next_run_id()).collect::<Vec<_>>()))
            .collect();
        let mut all = std::collections::HashSet::new();
        for t in threads {
            for id in t.join().unwrap() {
                assert!(all.insert(id), "two requests got one run id");
            }
        }
    }

    /// One research request in `ws`: it appends a line to `runs.log`, so the lines
    /// count the executions. `patch` overrides any field.
    fn request(id: Option<&str>, ws: &Path, patch: Value) -> ExecuteResearchReq {
        let mut body = json!({
            "id": id, "benchmark": "retry", "command": "echo ran >> runs.log",
            "workspace": ws, "sandbox": "workspace", "max_compute_seconds": 10
        });
        body.as_object_mut()
            .unwrap()
            .extend(patch.as_object().unwrap().clone());
        serde_json::from_value(body).unwrap()
    }

    fn executions(ws: &Path) -> usize {
        std::fs::read_to_string(ws.join("runs.log"))
            .unwrap_or_default()
            .lines()
            .count()
    }

    fn already_exists(r: &io::Result<LocalResearchRun>) -> bool {
        matches!(r, Err(e) if e.kind() == io::ErrorKind::AlreadyExists)
    }

    fn research_in(dir: &Path) -> Research {
        let ledger = Arc::new(Ledger::open(dir.join("ledger")));
        let mut research = Research::with_db_path(dir.join("runs.sqlite"), ledger);
        research.allow_workspace = true;
        research
    }

    #[tokio::test]
    async fn a_retry_is_the_same_run_and_a_new_request_is_a_new_run() {
        let dir = tempfile::tempdir().unwrap();
        let ws = dir.path().join("ws");
        let research = research_in(dir.path());
        let req = |id: Option<&str>, command: &str| request(id, &ws, json!({ "command": command }));

        let first = research
            .execute("alice", req(Some("attempt-1"), "echo ran >> runs.log"), None)
            .await
            .unwrap();
        assert_eq!(first.status, "complete");
        assert_eq!(executions(&ws), 1);

        // The same id and request again: the same run, nothing executes.
        let retry = research
            .execute("alice", req(Some("attempt-1"), "echo ran >> runs.log"), None)
            .await
            .unwrap();
        assert_eq!(retry.id, first.id);
        assert_eq!(retry.started_at, first.started_at);
        assert_eq!(retry.artifacts, first.artifacts);
        assert_eq!(executions(&ws), 1);

        // The same id with another request is a conflict, and overwrites nothing.
        let clash = research
            .execute("alice", req(Some("attempt-1"), "echo other >> runs.log"), None)
            .await;
        assert!(already_exists(&clash));
        assert_eq!(executions(&ws), 1);

        // A failed run retries as that failure, not as "already exists".
        let failed = research.execute("alice", req(Some("attempt-2"), "exit 3"), None).await.unwrap();
        assert_eq!(failed.status, "faulted");
        let failed_again = research.execute("alice", req(Some("attempt-2"), "exit 3"), None).await.unwrap();
        assert_eq!(failed_again.started_at, failed.started_at);
        assert_eq!(failed_again.error, failed.error);
        assert!(failed_again.error.as_deref().unwrap_or("").contains("status 3"));

        // A run that has not finished is never replayed as finished.
        let mut unfinished = first.clone();
        unfinished.id = "attempt-3".into();
        unfinished.status = "running".into();
        research.reserve_run(&unfinished).unwrap();
        let busy = research
            .execute("alice", req(Some("attempt-3"), "echo ran >> runs.log"), None)
            .await;
        assert!(already_exists(&busy));
        assert_eq!(executions(&ws), 1);

        // Requests without an id are new requests: each gets its own id and runs.
        let a = research.execute("alice", req(None, "echo ran >> runs.log"), None).await.unwrap();
        let b = research.execute("alice", req(None, "echo ran >> runs.log"), None).await.unwrap();
        assert_ne!(a.id, b.id);
        assert_eq!(executions(&ws), 3);
    }

    #[tokio::test]
    async fn only_the_caller_that_made_a_run_is_given_it_back() {
        let dir = tempfile::tempdir().unwrap();
        let ws = dir.path().join("ws");
        let research = research_in(dir.path());
        let id = Some("task_wf");

        let made = research.execute("tasks-worker", request(id, &ws, json!({})), None).await.unwrap();
        assert_eq!(made.owner, "tasks-worker");

        // Another caller with the exact id and request gets a conflict, not the record.
        let squatter = research.execute("mallory", request(id, &ws, json!({})), None).await;
        assert!(already_exists(&squatter));
        // The same caller is given the run back, and the replay leaves an audit entry.
        let again = research.execute("tasks-worker", request(id, &ws, json!({})), None).await.unwrap();
        assert_eq!(again.started_at, made.started_at);
        assert_eq!(executions(&ws), 1);
        let audit = std::fs::read_to_string(dir.path().join("ledger")).unwrap();
        assert!(audit.lines().any(|l| l.contains("research.replay") && l.contains("tasks-worker")));

        // A row from before runs had owners is nobody's retry.
        let mut legacy = made.clone();
        legacy.id = "legacy".into();
        legacy.owner = String::new();
        legacy.request = String::new();
        research.reserve_run(&legacy).unwrap();
        let old = research.execute("tasks-worker", request(Some("legacy"), &ws, json!({})), None).await;
        assert!(already_exists(&old));
        assert_eq!(executions(&ws), 1);
    }

    #[tokio::test]
    async fn every_part_of_a_request_must_repeat_for_a_retry() {
        let dir = tempfile::tempdir().unwrap();
        let ws = dir.path().join("ws");
        let research = research_in(dir.path());
        let id = Some("task_parts");
        research.execute("alice", request(id, &ws, json!({})), None).await.unwrap();

        for patch in [
            json!({"candidate_id": "c"}),
            json!({"study_id": "s"}),
            json!({"hypothesis_id": "h"}),
            json!({"artifact_paths": ["out.txt"]}),
            json!({"max_compute_seconds": 11}),
            json!({"sync_cloud": true}),
            json!({"questions": 5}),
            json!({"split": "dev"}),
            json!({"system": "other"}),
            json!({"project": "p"}),
        ] {
            let r = research.execute("alice", request(id, &ws, patch.clone()), None).await;
            assert!(already_exists(&r), "{patch} was answered with the stored run");
        }
        assert_eq!(executions(&ws), 1);

        // The runtime policy is applied first: a host run is never the answer to a
        // request the host may not run, or to one that asks for the VM.
        let mut closed = research_in(dir.path());
        closed.allow_workspace = false;
        let denied = closed.execute("alice", request(id, &ws, json!({})), None).await;
        assert!(matches!(denied, Err(ref e) if e.kind() == io::ErrorKind::InvalidInput));
        let vm = research.execute("alice", request(id, &ws, json!({"sandbox": "hanzo-vm"})), None).await;
        assert!(matches!(vm, Err(ref e) if e.kind() == io::ErrorKind::InvalidInput));
        assert_eq!(executions(&ws), 1);
    }

    #[test]
    fn a_request_digest_covers_everything_that_decides_a_run() {
        let make = |patch: Value| {
            let mut body = json!({"benchmark": "b", "command": "c", "split": "test", "system": "s"});
            body.as_object_mut()
                .unwrap()
                .extend(patch.as_object().unwrap().clone());
            serde_json::from_value::<ExecuteResearchReq>(body).unwrap()
        };
        let digest = |r: &ExecuteResearchReq| request_digest(r, "b", "c");
        let base = digest(&make(json!({})));
        // The id names the run and padding is not content.
        assert_eq!(base, digest(&make(json!({"id": "other", "split": " test "}))));
        for patch in [
            json!({"workspace": "/w"}),
            json!({"sandbox": "workspace"}),
            json!({"hypothesis_id": "h"}),
            json!({"candidate_id": "c"}),
            json!({"study_id": "s"}),
            json!({"artifact_paths": ["a"]}),
            json!({"max_compute_seconds": 5}),
            json!({"questions": 2}),
            json!({"sync_cloud": true}),
            json!({"cloud_api": "https://api.hanzo.ai"}),
            json!({"project": "p"}),
            json!({"split": "dev"}),
            json!({"system": "t"}),
        ] {
            assert_ne!(base, digest(&make(patch.clone())), "{patch}");
        }
        let mut owner = make(json!({}));
        owner.owner_host = true;
        assert_ne!(base, digest(&owner));
        let mut researcher = make(json!({}));
        researcher.scientist = Some("{\"agent_id\":\"x\"}".into());
        assert_ne!(base, digest(&researcher));
        let plain = make(json!({}));
        assert_ne!(base, request_digest(&plain, "b2", "c"));
        assert_ne!(base, request_digest(&plain, "b", "c2"));
    }

    #[tokio::test]
    async fn a_cancelled_run_is_saved_as_interrupted_and_its_retry_gets_that_run() {
        let dir = tempfile::tempdir().unwrap();
        let ws = dir.path().join("ws");
        let research = research_in(dir.path());
        let slow = |id| request(Some(id), &ws, json!({"command": "sleep 30"}));

        tokio::select! {
            _ = research.execute("alice", slow("orphan"), None) => panic!("sleep 30 ended first"),
            _ = async {
                while research.get_run("orphan").unwrap().is_none() {
                    tokio::time::sleep(Duration::from_millis(20)).await;
                }
            } => {}
        }

        let stopped = research.get_run("orphan").unwrap().unwrap();
        assert_eq!(stopped.status, "faulted");
        assert_eq!(stopped.error.as_deref(), Some("interrupted"));
        assert!(stopped.ended_at.is_some());
        let retry = research.execute("alice", slow("orphan"), None).await.unwrap();
        assert_eq!(retry.started_at, stopped.started_at);
        assert_eq!(retry.error.as_deref(), Some("interrupted"));
    }

    #[tokio::test]
    async fn a_restart_interrupts_stale_running_rows_and_keeps_young_ones() {
        let dir = tempfile::tempdir().unwrap();
        let ws = dir.path().join("ws");
        let research = research_in(dir.path());
        let done = research.execute("alice", request(Some("done"), &ws, json!({})), None).await.unwrap();

        let mut stale = done.clone();
        stale.id = "stale".into();
        stale.status = "running".into();
        stale.started_at = rfc3339_utc(now_secs() - STALE_RUN_SECONDS - 60);
        research.reserve_run(&stale).unwrap();
        let mut young = done.clone();
        young.id = "young".into();
        young.status = "running".into();
        young.started_at = rfc3339_utc(now_secs());
        research.reserve_run(&young).unwrap();

        // A new process opens the same database.
        let restarted = research_in(dir.path());
        let swept = restarted.get_run("stale").unwrap().unwrap();
        assert_eq!(swept.status, "faulted");
        assert_eq!(swept.error.as_deref(), Some("interrupted"));
        assert_eq!(restarted.get_run("young").unwrap().unwrap().status, "running");
        assert_eq!(restarted.get_run("done").unwrap().unwrap().status, "complete");
        let audit = std::fs::read_to_string(dir.path().join("ledger")).unwrap();
        assert!(audit.contains("research.sweep"));
    }

    #[test]
    fn an_upload_failure_is_removed_from_the_error_once_it_is_made_good() {
        let cut = |e: &str| without_sync_failure(Some(e.to_string()));
        assert_eq!(
            cut("command exited with status 1; cloud sync failed: runs: timed out"),
            Some("command exited with status 1".to_string())
        );
        assert_eq!(
            cut("boom. cloud sync failed: no matching credential available"),
            Some("boom".to_string())
        );
        assert_eq!(cut("cloud sync failed: runs: timed out"), None);
        assert_eq!(cut("plain"), Some("plain".to_string()));
        assert_eq!(without_sync_failure(None), None);
    }

    /// Answers `count` uploads with 200 and records each request line.
    async fn answer_uploads(listener: TcpListener, count: usize, seen: Arc<Mutex<Vec<String>>>) {
        for _ in 0..count {
            let (mut sock, _) = listener.accept().await.unwrap();
            let mut buf = Vec::new();
            let mut chunk = [0u8; 4096];
            let head_end = loop {
                if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                    break pos + 4;
                }
                let n = sock.read(&mut chunk).await.unwrap();
                if n == 0 {
                    break buf.len();
                }
                buf.extend_from_slice(&chunk[..n]);
            };
            let head = String::from_utf8_lossy(&buf[..head_end]).to_string();
            let length: usize = head
                .lines()
                .find_map(|l| {
                    let (k, v) = l.split_once(':')?;
                    k.eq_ignore_ascii_case("content-length").then(|| v.trim().parse().ok()).flatten()
                })
                .unwrap_or(0);
            while buf.len() < head_end + length {
                let n = sock.read(&mut chunk).await.unwrap();
                if n == 0 {
                    break;
                }
                buf.extend_from_slice(&chunk[..n]);
            }
            seen.lock().unwrap().push(head.lines().next().unwrap_or("").to_string());
            sock.write_all(
                b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 14\r\nConnection: close\r\n\r\n{\"recorded\":1}",
            )
            .await
            .unwrap();
        }
    }

    #[tokio::test]
    async fn a_replay_uploads_once_what_the_first_run_could_not() {
        let dir = tempfile::tempdir().unwrap();
        let ws = dir.path().join("ws");
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let api = format!("http://{}", listener.local_addr().unwrap());
        let mut research = research_in(dir.path());
        research.cloud_api = api.clone();
        let seen = Arc::new(Mutex::new(Vec::<String>::new()));
        let server = tokio::spawn(answer_uploads(listener, 2, seen.clone()));
        let req = || request(Some("task_up"), &ws, json!({"sync_cloud": true, "cloud_api": api}));

        // No credential: the run completes, nothing is sent, and what it would send is kept.
        let first = research.execute_with_sync_bearer("alice", req(), || None).await.unwrap();
        assert_eq!(first.status, "complete");
        assert!(!first.cloud_synced);
        assert!(first.error.as_deref().unwrap_or("").contains("cloud sync failed"));
        let still = research.execute_with_sync_bearer("alice", req(), || None).await.unwrap();
        assert!(!still.cloud_synced);
        assert!(seen.lock().unwrap().is_empty());

        // The replay with a credential uploads the artifact and the run, once.
        let sent = research
            .execute_with_sync_bearer("alice", req(), || Some("token".to_string()))
            .await
            .unwrap();
        assert!(sent.cloud_synced);
        assert_eq!(sent.error, None);
        server.await.unwrap();
        let hits = seen.lock().unwrap().clone();
        assert_eq!(hits.len(), 2);
        assert!(hits[0].starts_with("POST /v1/research/artifacts "));
        assert!(hits[1].starts_with("POST /v1/research/runs "));

        // Uploaded: the kept bytes are gone and a further replay sends nothing.
        assert!(research.load_blobs("task_up").unwrap().is_empty());
        let last = research
            .execute_with_sync_bearer("alice", req(), || Some("token".to_string()))
            .await
            .unwrap();
        assert!(last.cloud_synced);
        assert_eq!(executions(&ws), 1);
    }

    #[tokio::test]
    async fn missing_vm_never_executes_on_host() {
        let dir = tempfile::tempdir().unwrap();
        let vm = dir.path().join("missing-hanzo-vm");
        let result = run_command_bounded(dir.path(), "echo unsafe > host-executed", Some(&vm), 5).await;
        assert!(result.is_err());
        assert!(!dir.path().join("host-executed").exists());
    }

    #[tokio::test]
    async fn durable_execution_hashes_artifacts_enforces_budget_and_syncs_cloud() {
        let dir = tempfile::tempdir().unwrap();
        let db = dir.path().join("runs.sqlite");
        let ledger = Arc::new(Ledger::open(dir.path().join("ledger")));
        let mut research = Research::with_db_path(db.clone(), ledger.clone());
        research.allow_workspace = true;

        // Start a mock Cloud /v1/research HTTP server capturing artifact & run uploads.
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        research.cloud_api = format!("http://{addr}");
        let received = Arc::new(Mutex::new(Vec::<String>::new()));
        let rec_clone = received.clone();
        let srv = tokio::spawn(async move {
            for _ in 0..3 {
                let (mut sock, _) = listener.accept().await.unwrap();
                let mut buf = Vec::new();
                let mut chunk = [0u8; 4096];
                let head_end = loop {
                    if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                        break pos + 4;
                    }
                    let n = sock.read(&mut chunk).await.unwrap();
                    if n == 0 {
                        break buf.len();
                    }
                    buf.extend_from_slice(&chunk[..n]);
                };
                let head_text = String::from_utf8_lossy(&buf[..head_end]).to_string();
                let first_line = head_text.lines().next().unwrap_or("").to_string();
                let content_len: usize = head_text
                    .lines()
                    .find_map(|l| {
                        let (k, v) = l.split_once(':')?;
                        k.eq_ignore_ascii_case("content-length")
                            .then(|| v.trim().parse().ok())
                            .flatten()
                    })
                    .unwrap_or(0);
                while buf.len() < head_end + content_len {
                    let n = sock.read(&mut chunk).await.unwrap();
                    if n == 0 {
                        break;
                    }
                    buf.extend_from_slice(&chunk[..n]);
                }
                rec_clone.lock().unwrap().push(first_line);
                sock.write_all(
                    b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 14\r\nConnection: close\r\n\r\n{\"recorded\":1}",
                )
                .await
                .unwrap();
                let _ = sock.shutdown().await;
            }
        });

        let ws = dir.path().join("ws1");
        let run = research
            .execute(
                "alice",
                ExecuteResearchReq {
                    scientist: None,
                    id: Some("exp-do-001".into()),
                    hypothesis_id: Some("sha256:hyp123".into()),
                    candidate_id: Some("sha256:cand456".into()),
                    study_id: None,
                    benchmark: "swe-bench-verified".into(),
                    split: "test".into(),
                    system: "gen-local".into(),
                    workspace: Some(ws.display().to_string()),
                    command: "printf 'result-bytes' > out.txt && echo 'HANZO_MEASURES: [{\"category\":\"all\",\"metric\":\"pass@1\",\"value\":0.84}]'".into(),
                    artifact_paths: vec!["out.txt".into()],
                    max_compute_seconds: Some(15),
                    questions: Some(50),
                    sandbox: Some("workspace".into()),
                    cloud_api: Some(format!("http://{addr}")),
                    project: Some("do-lab".into()),
                    sync_cloud: true,
                    owner_host: false,
                },
                Some("test-bearer-token".into()),
            )
            .await
            .unwrap();

        srv.await.unwrap();

        assert_eq!(run.status, "complete");
        assert_eq!(run.completion, "complete");
        assert_eq!(run.answered, 50);
        assert!(run.cloud_synced, "expected cloud sync to succeed: {:?}", run.error);
        assert_eq!(run.artifacts.len(), 2);
        assert!(run.artifacts.iter().any(|a| a.path == "out.txt" && a.r#ref.starts_with("sha256:")));
        assert!(run.measures.iter().any(|m| m.metric == "pass@1" && (m.value - 0.84).abs() < 1e-9));

        let hits = received.lock().unwrap().clone();
        assert_eq!(hits.len(), 3);
        assert!(hits[0].starts_with("POST /v1/research/artifacts "));
        assert!(hits[2].starts_with("POST /v1/research/runs "));

        // Re-open Research on the same SQLite file to prove restart durability!
        let mut reopened = Research::with_db_path(db, ledger.clone());
        reopened.allow_workspace = true;
        let persisted = reopened.get_run("exp-do-001").unwrap().expect("persisted across restart");
        assert_eq!(persisted.artifacts, run.artifacts);
        assert!(persisted.cloud_synced);

        let duplicate = reopened.execute(
            "alice",
            ExecuteResearchReq {
                id: Some("exp-do-001".into()),
                hypothesis_id: None,
                candidate_id: None,
                scientist: None,
                study_id: None,
                benchmark: "duplicate".into(),
                split: "test".into(),
                system: "gen-local".into(),
                workspace: Some(ws.display().to_string()),
                command: "echo overwritten > duplicate.txt".into(),
                artifact_paths: vec![],
                max_compute_seconds: Some(1),
                questions: Some(1),
                sandbox: Some("workspace".into()),
                cloud_api: None,
                project: None,
                sync_cloud: false,
                    owner_host: false,
            },
            None,
        ).await;
        assert!(matches!(duplicate, Err(ref e) if e.kind() == io::ErrorKind::AlreadyExists));
        assert!(!ws.join("duplicate.txt").exists());
        assert_eq!(reopened.get_run("exp-do-001").unwrap().unwrap().artifacts, run.artifacts);

        // Verify HIP-1403 §2.2 budget timeout enforcement!
        let timed_out = reopened
            .execute(
                "alice",
                ExecuteResearchReq {
                    scientist: None,
                    id: Some("exp-timeout".into()),
                    hypothesis_id: None,
                    candidate_id: None,
                    study_id: None,
                    benchmark: "swe-bench-verified".into(),
                    split: "test".into(),
                    system: "gen-local".into(),
                    workspace: None,
                    command: "sleep 5".into(),
                    artifact_paths: vec![],
                    max_compute_seconds: Some(1),
                    questions: Some(10),
                    sandbox: Some("workspace".into()),
                    cloud_api: None,
                    project: None,
                    sync_cloud: false,
                    owner_host: false,
                },
                None,
            )
            .await
            .unwrap();
        assert_eq!(timed_out.status, "faulted");
        assert!(timed_out.error.as_deref().unwrap_or("").contains("budget exceeded"));
    }

    #[test]
    fn share_policy_defaults_off_per_hip_1475_1477() {
        let dir = tempfile::tempdir().unwrap();
        let ledger = Arc::new(Ledger::open(dir.path().join("ledger")));
        let policy_path = dir.path().join("hanzod-share-policy.json");
        let research = Research::with_paths(dir.path().join("runs.sqlite"), policy_path, ledger);

        let resp = research.handle_share_policy(
            "alice",
            &Request {
                method: "GET".into(),
                target: "/v1/node/share-policy".into(),
                headers: vec![],
                body: vec![],
            },
        );
        assert_eq!(resp.status, 200);
        let p: SharePolicy = serde_json::from_slice(&resp.body).unwrap();
        assert!(!p.enabled, "HIP-1475/1477 default-off invariant");
        assert!(p.pools.is_empty());
        assert!(p.harnesses.is_empty());
        assert_eq!(p.max_cpu_pct, 50);
        assert_eq!(p.max_gpu_pct, 50);
        assert_eq!(p.tier, "public");
    }

    #[test]
    fn share_policy_rejects_enable_without_consent() {
        let dir = tempfile::tempdir().unwrap();
        let ledger = Arc::new(Ledger::open(dir.path().join("ledger")));
        let policy_path = dir.path().join("hanzod-share-policy.json");
        let research = Research::with_paths(dir.path().join("runs.sqlite"), policy_path.clone(), ledger);

        for body in [
            json!({ "enabled": true, "pools": ["open-research"] }),
            json!({ "enabled": true, "user_confirmed": false, "pools": ["open-research"] }),
        ] {
            let resp = research.handle_share_policy(
                "alice",
                &Request {
                    method: "PUT".into(),
                    target: "/v1/node/share-policy".into(),
                    headers: vec![],
                    body: serde_json::to_vec(&body).unwrap(),
                },
            );
            assert_eq!(resp.status, 400);
            let doc: Value = serde_json::from_slice(&resp.body).unwrap();
            assert_eq!(doc["code"], "CONSENT_REQUIRED");
            assert!(doc["error"].as_str().unwrap().contains("CONSENT_REQUIRED"));
        }

        // File must not be persisted as enabled after rejected attempts.
        assert!(!policy_path.exists());
        assert!(!research.load_share_policy().unwrap().enabled);
    }

    #[test]
    fn share_policy_rejects_consumer_subscription_pooling() {
        let dir = tempfile::tempdir().unwrap();
        let ledger = Arc::new(Ledger::open(dir.path().join("ledger")));
        let policy_path = dir.path().join("hanzod-share-policy.json");
        let research = Research::with_paths(dir.path().join("runs.sqlite"), policy_path.clone(), ledger);

        let body = json!({
            "enabled": true,
            "user_confirmed": true,
            "pools": ["open-research"],
            "harnesses": ["claude"],
            "credential_source": "consumer_subscription"
        });
        let resp = research.handle_share_policy(
            "alice",
            &Request {
                method: "PUT".into(),
                target: "/v1/node/share-policy".into(),
                headers: vec![],
                body: serde_json::to_vec(&body).unwrap(),
            },
        );
        assert_eq!(resp.status, 400);
        let doc: Value = serde_json::from_slice(&resp.body).unwrap();
        assert_eq!(doc["code"], "FORBIDDEN_CREDENTIAL_POOLING");
        assert!(doc["error"]
            .as_str()
            .unwrap()
            .contains("FORBIDDEN_CREDENTIAL_POOLING"));
        assert!(!policy_path.exists());
    }

    #[test]
    fn share_policy_rejects_invalid_pool_harness_and_tier() {
        let dir = tempfile::tempdir().unwrap();
        let ledger = Arc::new(Ledger::open(dir.path().join("ledger")));
        let policy_path = dir.path().join("hanzod-share-policy.json");
        let research = Research::with_paths(dir.path().join("runs.sqlite"), policy_path, ledger);

        let bad_pool = research.handle_share_policy(
            "alice",
            &Request {
                method: "PUT".into(),
                target: "/v1/node/share-policy".into(),
                headers: vec![],
                body: serde_json::to_vec(&json!({
                    "enabled": true,
                    "user_confirmed": true,
                    "pools": ["unknown-pool"]
                }))
                .unwrap(),
            },
        );
        assert_eq!(bad_pool.status, 400);
        assert_eq!(
            serde_json::from_slice::<Value>(&bad_pool.body).unwrap()["code"],
            "INVALID_POOL"
        );

        let bad_harness = research.handle_share_policy(
            "alice",
            &Request {
                method: "PUT".into(),
                target: "/v1/node/share-policy".into(),
                headers: vec![],
                body: serde_json::to_vec(&json!({
                    "enabled": true,
                    "user_confirmed": true,
                    "harnesses": ["nonexistent-agent"]
                }))
                .unwrap(),
            },
        );
        assert_eq!(bad_harness.status, 400);
        assert_eq!(
            serde_json::from_slice::<Value>(&bad_harness.body).unwrap()["code"],
            "INVALID_HARNESS"
        );

        let bad_tier = research.handle_share_policy(
            "alice",
            &Request {
                method: "PUT".into(),
                target: "/v1/node/share-policy".into(),
                headers: vec![],
                body: serde_json::to_vec(&json!({
                    "enabled": false,
                    "tier": "galactic"
                }))
                .unwrap(),
            },
        );
        assert_eq!(bad_tier.status, 400);
        assert_eq!(
            serde_json::from_slice::<Value>(&bad_tier.body).unwrap()["code"],
            "INVALID_TIER"
        );
    }

    #[test]
    fn share_policy_valid_opt_in_caps_resources_persists_0600_and_pauses() {
        let dir = tempfile::tempdir().unwrap();
        let ledger = Arc::new(Ledger::open(dir.path().join("ledger")));
        let policy_path = dir.path().join("nested").join("hanzod-share-policy.json");
        let research = Research::with_paths(dir.path().join("runs.sqlite"), policy_path.clone(), ledger.clone());

        // 0. Over-limit CPU/GPU values (96, 100) must be rejected with 400 INVALID_RESOURCE_CAP.
        for (cpu, gpu) in [(96, 50), (100, 50), (50, 96), (50, 100)] {
            let bad = research.handle_share_policy(
                "alice",
                &Request {
                    method: "PUT".into(),
                    target: "/v1/node/share-policy".into(),
                    headers: vec![],
                    body: serde_json::to_vec(&json!({
                        "enabled": true,
                        "user_confirmed": true,
                        "max_cpu_pct": cpu,
                        "max_gpu_pct": gpu
                    }))
                    .unwrap(),
                },
            );
            assert_eq!(bad.status, 400, "cpu={cpu} gpu={gpu} must be 400");
            assert_eq!(
                serde_json::from_slice::<Value>(&bad.body).unwrap()["code"],
                "INVALID_RESOURCE_CAP"
            );
        }
        assert!(!policy_path.exists());

        // 1. Valid boundary values (0, 1, 95) succeed and persist with 0600 permissions.
        for (cpu, gpu) in [(0u8, 0u8), (1u8, 1u8), (95u8, 95u8)] {
            let ok = research.handle_share_policy(
                "alice",
                &Request {
                    method: "PUT".into(),
                    target: "/v1/node/share-policy".into(),
                    headers: vec![],
                    body: serde_json::to_vec(&json!({
                        "enabled": true,
                        "user_confirmed": true,
                        "pools": ["open-research", "open-source", "open-research"],
                        "harnesses": ["hanzo-gen", "hanzo", "claude", "codex"],
                        "max_cpu_pct": cpu,
                        "max_gpu_pct": gpu,
                        "tier": "research",
                        "credential_source": "hanzo_cloud_metered"
                    }))
                    .unwrap(),
                },
            );
            assert_eq!(ok.status, 200, "cpu={cpu} gpu={gpu} must succeed");
            let parsed: SharePolicy = serde_json::from_slice(&ok.body).unwrap();
            assert_eq!(parsed.max_cpu_pct, cpu);
            assert_eq!(parsed.max_gpu_pct, gpu);
        }

        let active = research.load_share_policy().unwrap();
        assert!(active.enabled);
        assert_eq!(active.pools, vec!["open-research", "open-source"]);
        assert_eq!(active.harnesses, vec!["hanzo-gen", "zen7", "claude", "codex"]);
        assert_eq!(active.max_cpu_pct, 95);
        assert_eq!(active.max_gpu_pct, 95);
        assert_eq!(active.tier, "research");
        assert_eq!(active.credential_source, "hanzo_cloud_metered");
        assert_eq!(active.updated_by.as_deref(), Some("alice"));

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&policy_path).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600, "share policy file must be mode 0600");
        }

        // 2. Re-open Research to verify durable disk persistence.
        let reopened = Research::with_paths(dir.path().join("runs.sqlite"), policy_path.clone(), ledger);
        let reloaded = reopened.load_share_policy().unwrap();
        assert_eq!(reloaded, active);

        // 3. Pause (enabled=false) must succeed immediately without requiring user_confirmed.
        let pause = reopened.handle_share_policy(
            "",
            &Request {
                method: "PUT".into(),
                target: "/v1/node/share-policy".into(),
                headers: vec![],
                body: serde_json::to_vec(&json!({ "enabled": false })).unwrap(),
            },
        );
        assert_eq!(pause.status, 200);
        let paused: SharePolicy = serde_json::from_slice(&pause.body).unwrap();
        assert!(!paused.enabled);
        assert_eq!(paused.updated_by, None);
        assert_eq!(paused.pools, vec!["open-research", "open-source"]);
        assert!(!reopened.load_share_policy().unwrap().enabled);
    }

    #[test]
    fn harness_detection_probes_path_natively_and_reports_hanzo_gen_orchestrator() {
        let dir = tempfile::tempdir().unwrap();
        let bin_dir = dir.path().join("bin");
        std::fs::create_dir_all(&bin_dir).unwrap();

        let make_exe = |name: &str, executable: bool| {
            let p = bin_dir.join(name);
            std::fs::write(&p, "#!/bin/sh\necho ok\n").unwrap();
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                let mode = if executable { 0o755 } else { 0o644 };
                std::fs::set_permissions(&p, std::fs::Permissions::from_mode(mode)).unwrap();
            }
            p
        };

        let gen_path = make_exe("hanzo-gen", true);
        let claude_path = make_exe("claude", true);
        let _non_exec_codex = make_exe("codex", false);
        let aider_path = make_exe("aider", true);

        let policy = SharePolicy {
            enabled: true,
            pools: vec!["open-research".into()],
            harnesses: vec!["hanzo-gen".into(), "claude".into()],
            ..SharePolicy::default()
        };

        let doc = detect_harnesses_with_path(Some(bin_dir.as_os_str()), false, &policy);
        assert_eq!(doc["orchestrator"]["id"], "hanzo-gen");
        assert_eq!(doc["orchestrator"]["installed"], true);
        assert_eq!(
            doc["orchestrator"]["binary_path"].as_str().unwrap(),
            gen_path.display().to_string()
        );
        let backends = doc["orchestrator"]["canonical_backends"].as_array().unwrap();
        for want in [
            "dev", "claude", "codex", "cursor", "agy", "gemini", "qwen", "opencode", "kilo",
            "crush", "pi", "copilot", "amp", "grok", "muse",
        ] {
            assert!(
                backends.iter().any(|b| b == want),
                "missing canonical backend {want}"
            );
        }

        let harnesses = doc["harnesses"].as_array().unwrap();
        let find = |id: &str| harnesses.iter().find(|h| h["id"] == id).unwrap();

        let claude = find("claude");
        assert_eq!(claude["installed"], true);
        assert_eq!(claude["binary_path"], claude_path.display().to_string());
        assert_eq!(claude["opted_in"], true);
        assert_eq!(claude["via_hanzo_gen"], true);
        assert!(claude["credential_mode_allowed"]
            .as_array()
            .unwrap()
            .iter()
            .all(|m| m != "consumer_subscription"));

        let codex = find("codex");
        #[cfg(unix)]
        assert_eq!(codex["installed"], false, "non-executable file should not count as installed");
        assert_eq!(codex["opted_in"], false);
        assert_eq!(codex["via_hanzo_gen"], true);

        let aider = find("aider");
        assert_eq!(aider["installed"], true);
        assert_eq!(aider["binary_path"], aider_path.display().to_string());
        assert_eq!(aider["via_hanzo_gen"], false);
    }

    #[tokio::test]
    async fn bench_runs_native_mcp_and_enforces_opt_in_plus_cloud_flag_for_hanzo_gen() {
        let dir = tempfile::tempdir().unwrap();
        let ledger = Arc::new(Ledger::open(dir.path().join("ledger")));
        let policy_path = dir.path().join("hanzod-share-policy.json");
        let research = Research::with_paths(dir.path().join("runs.sqlite"), policy_path, ledger);

        // 1. Mock `hanzo-mcp` executable writing a valid JSON report and dry-run Science receipt.
        let mock_mcp = dir.path().join("mock-hanzo-mcp.sh");
        std::fs::write(
            &mock_mcp,
            r#"#!/bin/sh
OUT=""
DRY=""
while [ "$#" -gt 0 ]; do
  case "$1" in
    --out) OUT="$2"; shift 2 ;;
    --dry-run) DRY="$2"; shift 2 ;;
    *) shift ;;
  esac
done
printf '{"benchmark_id":"hanzo.mcp.ablation.1to19","pareto_winner":"T1","scrub_verified":true,"tiers":[]}\n' > "$OUT"
if [ -n "$DRY" ]; then
  printf '{"benchmark_id":"hanzo.mcp.ablation.1to19","report_sha256":"abc123","endpoints":{"runs":"https://api.hanzo.ai/v1/research/runs"}}\n' > "$DRY"
fi
echo "bench ok"
"#,
        )
        .unwrap();

        // 2. Mock `hanzo-gen` executable asserting --backend, --cloud, --model, --no-link args.
        let mock_gen = dir.path().join("mock-hanzo-gen.sh");
        let args_log = dir.path().join("gen-args.txt");
        std::fs::write(
            &mock_gen,
            format!(
                "#!/bin/sh\nprintf '%s\\n' \"$@\" > '{}'\necho 'hanzo-gen cloud ok'\n",
                args_log.display()
            ),
        )
        .unwrap();

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&mock_mcp, std::fs::Permissions::from_mode(0o755)).unwrap();
            std::fs::set_permissions(&mock_gen, std::fs::Permissions::from_mode(0o755)).unwrap();
        }

        // Default `hanzo-mcp` bench succeeds with dry-run Science receipt (policy is default-off).
        let mcp_resp = research
            .execute_bench_with_bins(
                "alice",
                BenchResearchReq {
                    tiers: Some("T1".into()),
                    model: Some("zen7-native-baseline".into()),
                    pool: Some("open-research".into()),
                    ..BenchResearchReq::default()
                },
                Some(mock_mcp),
                None,
            )
            .await;
        assert_eq!(mcp_resp.status, 200);
        let mcp_doc: Value = serde_json::from_slice(&mcp_resp.body).unwrap();
        assert_eq!(mcp_doc["ok"], true);
        assert_eq!(mcp_doc["harness"], "hanzo-mcp");
        assert_eq!(mcp_doc["submitted"], false);
        assert_eq!(mcp_doc["report"]["benchmark_id"], "hanzo.mcp.ablation.1to19");
        assert_eq!(mcp_doc["science_receipt"]["mode"], "dry_run");
        assert_eq!(mcp_doc["science_receipt"]["report_sha256"], "abc123");

        // Third-party harness `claude` must be refused with 403 HARNESS_NOT_OPTED_IN before opt-in.
        let denied = research
            .execute_bench_with_bins(
                "alice",
                BenchResearchReq {
                    harness: Some("claude".into()),
                    ..BenchResearchReq::default()
                },
                None,
                Some(mock_gen.clone()),
            )
            .await;
        assert_eq!(denied.status, 403);
        assert_eq!(
            serde_json::from_slice::<Value>(&denied.body).unwrap()["code"],
            "HARNESS_NOT_OPTED_IN"
        );

        // Opt into `claude` with explicit user_confirmed=true and metered credential_source.
        let opt = research.update_share_policy(
            "alice",
            UpdateSharePolicyReq {
                enabled: Some(true),
                user_confirmed: Some(true),
                pools: Some(vec!["open-research".into()]),
                harnesses: Some(vec!["claude".into()]),
                credential_source: Some("hanzo_cloud_metered".into()),
                ..UpdateSharePolicyReq::default()
            },
        );
        assert!(opt.is_ok());

        // Now `claude` runs via `hanzo-gen --backend claude --cloud --model enso-auto --no-link "<task>"`.
        let gen_resp = research
            .execute_bench_with_bins(
                "alice",
                BenchResearchReq {
                    harness: Some("claude".into()),
                    task: Some("run smoke bench".into()),
                    ..BenchResearchReq::default()
                },
                None,
                Some(mock_gen),
            )
            .await;
        assert_eq!(gen_resp.status, 200);
        let gen_doc: Value = serde_json::from_slice(&gen_resp.body).unwrap();
        assert_eq!(gen_doc["ok"], true);
        assert_eq!(gen_doc["backend"], "claude");
        assert_eq!(gen_doc["credential_mode"], "hanzo_cloud_metered");
        assert_eq!(gen_doc["model"], "enso-auto");

        let recorded_args: Vec<String> = std::fs::read_to_string(&args_log)
            .unwrap()
            .lines()
            .map(str::to_string)
            .collect();
        assert_eq!(
            recorded_args,
            vec![
                "--backend",
                "claude",
                "--cloud",
                "--model",
                "enso-auto",
                "--no-link",
                "run smoke bench",
            ]
        );
    }

    #[tokio::test]
    async fn research_subsystem_routes_canonical_harnesses_and_bench_paths() {
        let dir = tempfile::tempdir().unwrap();
        let ledger = Arc::new(Ledger::open(dir.path().join("ledger")));
        let research = Research::with_paths(
            dir.path().join("runs.sqlite"),
            dir.path().join("hanzod-share-policy.json"),
            ledger,
        );

        // GET /v1/research/harnesses succeeds via Subsystem::frame.
        let Reply::Whole(h_ok) = research
            .frame(
                "alice",
                Request {
                    method: "GET".into(),
                    target: "/v1/research/harnesses".into(),
                    headers: vec![],
                    body: vec![],
                },
            )
            .await
            .unwrap()
        else {
            panic!("expected whole response");
        };
        assert_eq!(h_ok.status, 200);
        let h_doc: Value = serde_json::from_slice(&h_ok.body).unwrap();
        assert_eq!(h_doc["orchestrator"]["id"], "hanzo-gen");
        assert!(h_doc["harnesses"].is_array());

        // Wrong method on /v1/research/harnesses returns 405 citing canonical route.
        let Reply::Whole(h_405) = research
            .frame(
                "alice",
                Request {
                    method: "POST".into(),
                    target: "/v1/research/harnesses".into(),
                    headers: vec![],
                    body: vec![],
                },
            )
            .await
            .unwrap()
        else {
            panic!("expected whole response");
        };
        assert_eq!(h_405.status, 405);
        assert!(String::from_utf8_lossy(&h_405.body).contains("/v1/research/harnesses"));

        // GET /v1/research/bench returns 405 citing canonical route; POST with invalid JSON returns 400.
        let Reply::Whole(b_405) = research
            .frame(
                "alice",
                Request {
                    method: "GET".into(),
                    target: "/v1/research/bench".into(),
                    headers: vec![],
                    body: vec![],
                },
            )
            .await
            .unwrap()
        else {
            panic!("expected whole response");
        };
        assert_eq!(b_405.status, 405);
        assert!(String::from_utf8_lossy(&b_405.body).contains("/v1/research/bench"));

        let Reply::Whole(b_400) = research
            .frame(
                "alice",
                Request {
                    method: "POST".into(),
                    target: "/v1/research/bench".into(),
                    headers: vec![],
                    body: b"{not-json".to_vec(),
                },
            )
            .await
            .unwrap()
        else {
            panic!("expected whole response");
        };
        assert_eq!(b_400.status, 400);
        assert_eq!(
            serde_json::from_slice::<Value>(&b_400.body).unwrap()["code"],
            "INVALID_JSON"
        );
    }

    #[test]
    fn share_policy_rejects_all_forbidden_credential_sources_and_keys() {
        let dir = tempfile::tempdir().unwrap();
        let ledger = Arc::new(Ledger::open(dir.path().join("ledger")));
        let policy_path = dir.path().join("hanzod-share-policy.json");
        let research = Research::with_paths(dir.path().join("runs.sqlite"), policy_path.clone(), ledger);

        for src in [
            "consumer_subscription",
            "consumer-subscription-pro",
            "personal_subscription",
            "personal-subscription-team",
            "oauth_consumer",
            "consumer_oauth",
            "personal_oauth",
            "subscription_pooling",
            "account_sharing",
            "session_cookie",
            "browser_session",
            "claude_pro",
            "claude_max",
            "chatgpt_plus",
            "chatgpt_pro",
            "copilot_individual",
            "gemini_advanced",
        ] {
            let resp = research.handle_share_policy(
                "alice",
                &Request {
                    method: "PUT".into(),
                    target: "/v1/node/share-policy".into(),
                    headers: vec![],
                    body: serde_json::to_vec(&json!({
                        "enabled": true,
                        "user_confirmed": true,
                        "credential_source": src,
                    }))
                    .unwrap(),
                },
            );
            assert_eq!(resp.status, 400, "source {src} must return 400");
            assert_eq!(
                serde_json::from_slice::<Value>(&resp.body).unwrap()["code"],
                "FORBIDDEN_CREDENTIAL_POOLING",
                "source {src} must return FORBIDDEN_CREDENTIAL_POOLING"
            );
        }

        // Unknown non-forbidden credential_source -> INVALID_CREDENTIAL_SOURCE.
        let invalid_cred = research.handle_share_policy(
            "alice",
            &Request {
                method: "PUT".into(),
                target: "/v1/node/share-policy".into(),
                headers: vec![],
                body: serde_json::to_vec(&json!({
                    "enabled": false,
                    "credential_source": "carrier_pigeon",
                }))
                .unwrap(),
            },
        );
        assert_eq!(invalid_cred.status, 400);
        assert_eq!(
            serde_json::from_slice::<Value>(&invalid_cred.body).unwrap()["code"],
            "INVALID_CREDENTIAL_SOURCE"
        );

        // Forbidden top-level JSON keys must be rejected with FORBIDDEN_CREDENTIAL_POOLING.
        for bad_key in [
            "consumer_subscription",
            "consumer_token",
            "oauth_token",
            "access_token",
            "refresh_token",
            "session_cookie",
            "session_token",
            "cookie",
            "subscription_token",
            "shared_credentials",
            "credential_pool",
            "claude_session_key",
            "chatgpt_session",
            "api_key",
            "password",
            "consumer_anything",
        ] {
            let mut obj = serde_json::Map::new();
            obj.insert("enabled".into(), json!(true));
            obj.insert("user_confirmed".into(), json!(true));
            obj.insert(bad_key.into(), json!("leaked-value"));
            let resp = research.handle_share_policy(
                "alice",
                &Request {
                    method: "PUT".into(),
                    target: "/v1/node/share-policy".into(),
                    headers: vec![],
                    body: serde_json::to_vec(&Value::Object(obj)).unwrap(),
                },
            );
            assert_eq!(resp.status, 400, "key {bad_key} must return 400");
            assert_eq!(
                serde_json::from_slice::<Value>(&resp.body).unwrap()["code"],
                "FORBIDDEN_CREDENTIAL_POOLING",
                "key {bad_key} must return FORBIDDEN_CREDENTIAL_POOLING"
            );
        }

        // Hand-edited on-disk policy with forbidden credential_source triggers defense-in-depth on PUT.
        std::fs::write(
            &policy_path,
            r#"{"enabled":false,"credential_source":"consumer_subscription"}"#,
        )
        .unwrap();
        let disk_guard = research.handle_share_policy(
            "alice",
            &Request {
                method: "PUT".into(),
                target: "/v1/node/share-policy".into(),
                headers: vec![],
                body: serde_json::to_vec(&json!({ "enabled": true, "user_confirmed": true })).unwrap(),
            },
        );
        assert_eq!(disk_guard.status, 400);
        assert_eq!(
            serde_json::from_slice::<Value>(&disk_guard.body).unwrap()["code"],
            "FORBIDDEN_CREDENTIAL_POOLING"
        );
    }

    #[test]
    fn share_policy_corrupt_recovery_http_errors_and_atomic_concurrent_reads() {
        let dir = tempfile::tempdir().unwrap();
        let ledger = Arc::new(Ledger::open(dir.path().join("ledger")));
        let policy_path = dir.path().join("hanzod-share-policy.json");
        let research = Arc::new(Research::with_paths(
            dir.path().join("runs.sqlite"),
            policy_path.clone(),
            ledger.clone(),
        ));

        // 1. Corrupt / truncated JSON recovers fail-closed (enabled=false) on GET and allows clean PUT overwrite.
        std::fs::write(&policy_path, b"{corrupt-partial-json").unwrap();
        let get_corrupt = research.handle_share_policy(
            "alice",
            &Request {
                method: "GET".into(),
                target: "/v1/node/share-policy".into(),
                headers: vec![],
                body: vec![],
            },
        );
        assert_eq!(get_corrupt.status, 200);
        let recovered: SharePolicy = serde_json::from_slice(&get_corrupt.body).unwrap();
        assert!(!recovered.enabled, "corrupt file must fail closed");

        // Whitespace-only file also recovers fail-closed.
        std::fs::write(&policy_path, b"   \n\t  ").unwrap();
        assert!(!research.load_share_policy().unwrap().enabled);

        // Blank tier/credential_source and over-cap values on disk are normalized safely on read.
        std::fs::write(
            &policy_path,
            br#"{"enabled":false,"tier":" ","credential_source":"","max_cpu_pct":120,"max_gpu_pct":200}"#,
        )
        .unwrap();
        let norm = research.load_share_policy().unwrap();
        assert_eq!(norm.tier, "public");
        assert_eq!(norm.credential_source, "none");
        assert_eq!(norm.max_cpu_pct, 95);
        assert_eq!(norm.max_gpu_pct, 95);

        // PUT recovers from corrupt file atomically and writes 0600 JSON.
        std::fs::write(&policy_path, b"{corrupt").unwrap();
        let put_recover = research.handle_share_policy(
            "alice",
            &Request {
                method: "PUT".into(),
                target: "/v1/node/share-policy".into(),
                headers: vec![],
                body: serde_json::to_vec(&json!({
                    "enabled": true,
                    "user_confirmed": true,
                    "pools": ["open-research"],
                    "max_cpu_pct": 60,
                    "max_gpu_pct": 40
                }))
                .unwrap(),
            },
        );
        assert_eq!(put_recover.status, 200);
        assert!(research.load_share_policy().unwrap().enabled);

        // 2. Concurrent readers during repeated atomic writes never observe corrupt/partial JSON.
        let writer_research = research.clone();
        let reader_path = policy_path.clone();
        let writer = std::thread::spawn(move || {
            for i in 0..25u8 {
                let cpu = 10 + (i % 80);
                let res = writer_research.update_share_policy(
                    "alice",
                    UpdateSharePolicyReq {
                        enabled: Some(true),
                        user_confirmed: Some(true),
                        max_cpu_pct: Some(cpu),
                        ..UpdateSharePolicyReq::default()
                    },
                );
                assert!(res.is_ok());
            }
        });
        for _ in 0..50 {
            let raw = std::fs::read(&reader_path).unwrap();
            let parsed: SharePolicy =
                serde_json::from_slice(&raw).expect("atomic rename guarantees valid JSON on every read");
            assert!(parsed.max_cpu_pct <= 95);
        }
        writer.join().unwrap();

        // 3. Invalid JSON body, wrong schema type, and wrong HTTP method.
        let bad_json = research.handle_share_policy(
            "alice",
            &Request {
                method: "PUT".into(),
                target: "/v1/node/share-policy".into(),
                headers: vec![],
                body: b"{nope".to_vec(),
            },
        );
        assert_eq!(bad_json.status, 400);
        assert_eq!(serde_json::from_slice::<Value>(&bad_json.body).unwrap()["code"], "INVALID_JSON");

        let wrong_type = research.handle_share_policy(
            "alice",
            &Request {
                method: "PUT".into(),
                target: "/v1/node/share-policy".into(),
                headers: vec![],
                body: br#"{"max_cpu_pct":"not-a-number"}"#.to_vec(),
            },
        );
        assert_eq!(wrong_type.status, 400);
        assert_eq!(serde_json::from_slice::<Value>(&wrong_type.body).unwrap()["code"], "INVALID_JSON");

        let method_405 = research.handle_share_policy(
            "alice",
            &Request {
                method: "DELETE".into(),
                target: "/v1/node/share-policy".into(),
                headers: vec![],
                body: vec![],
            },
        );
        assert_eq!(method_405.status, 405);

        // 4. Real OS I/O error (policy_path is a directory) returns 500 POLICY_READ_ERROR.
        let dir_policy_path = dir.path().join("is-a-directory");
        std::fs::create_dir_all(&dir_policy_path).unwrap();
        let broken = Research::with_paths(dir.path().join("runs2.sqlite"), dir_policy_path, ledger);
        let io_err = broken.handle_share_policy(
            "alice",
            &Request {
                method: "GET".into(),
                target: "/v1/node/share-policy".into(),
                headers: vec![],
                body: vec![],
            },
        );
        assert_eq!(io_err.status, 500);
        assert_eq!(
            serde_json::from_slice::<Value>(&io_err.body).unwrap()["code"],
            "POLICY_READ_ERROR"
        );
    }

    #[test]
    fn secret_scrubber_redacts_tokens_keys_jwts_and_sensitive_kv_pairs() {
        let raw = concat!(
            "ok line\n",
            "Authorization: Bearer eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.signaturevalue123\n",
            "anthropic=sk-ant-api03-abcdefghijklmnopqrstuvwxyz012345\n",
            "openai sk-proj-ABCDEFGHIJKLMNOPQRSTUVWXYZ1234567890\n",
            "gh=ghp_1234567890abcdefABCDEF1234567890\n",
            "gcp=AIzaSyA1234567890abcdefABCDEF123456789\n",
            "aws=AKIAIOSFODNN7EXAMPLE\n",
            "hanzo=hz_live_secret_token_9876543210\n",
            "OPENAI_API_KEY=\"custom_secret_value_999\"\n",
            "session_cookie: my_browser_cookie_12345\n",
            "safe_metric=0.987\n"
        );
        let scrubbed = scrub_secrets(raw);
        for leaked in [
            "signaturevalue123",
            "sk-ant-api03",
            "sk-proj-ABC",
            "ghp_1234567890",
            "AIzaSyA1234567890",
            "AKIAIOSFODNN7EXAMPLE",
            "hz_live_secret_token",
            "custom_secret_value_999",
            "my_browser_cookie_12345",
        ] {
            assert!(
                !scrubbed.contains(leaked),
                "secret {leaked} leaked in scrubbed output:\n{scrubbed}"
            );
        }
        assert!(scrubbed.contains("ok line"));
        assert!(scrubbed.contains("safe_metric=0.987"));
        assert!(scrubbed.contains("[REDACTED]"));
    }

    #[test]
    fn secret_scrubber_handles_multibyte_utf8_at_all_offsets_without_panic() {
        // Every padding length 0..16 shifts multi-byte chars across byte offset i + 7,
        // exercising 2-byte ('×'), 3-byte (CJK), and 4-byte (emoji) UTF-8 sequences.
        for pad in 0..=16 {
            let prefix = "a".repeat(pad);
            for sample in [
                "12 × 13 = 156",
                "計算結果：日本語テスト 12 × 13 = 156",
                "🚀🔥✅ 12 × 13 = 156 🧪",
                "×",
                "中×🚀",
            ] {
                let line = format!("{prefix}{sample}");
                assert_eq!(scrub_secrets(&line), line);
            }
        }

        // Multi-byte UTF-8 immediately adjacent to Bearer, prefix tokens, and KV secrets
        let raw = concat!(
            "12 × 13 = 156 | Bearer secret-token-123 × 確認 🚀\n",
            "×Bearer another_secret_98765×\n",
            "🚀sk-proj-ABCDEFGHIJKLMNOPQRSTUVWXYZ1234567890🔥\n",
            "日本語 HF_TOKEN=hf_1234567890abcdefABCDEF 完了\n",
            "認証: api_key=my_utf8_neighbor_secret_value 🎉\n",
        );
        let scrubbed = scrub_secrets(raw);
        for leaked in [
            "secret-token-123",
            "another_secret_98765",
            "sk-proj-ABC",
            "hf_1234567890abcdefABCDEF",
            "my_utf8_neighbor_secret_value",
        ] {
            assert!(
                !scrubbed.contains(leaked),
                "secret {leaked} leaked in UTF-8 scrubbed output:\n{scrubbed}"
            );
        }
        assert!(scrubbed.contains("12 × 13 = 156 | Bearer [REDACTED] × 確認 🚀"));
        assert!(scrubbed.contains("×Bearer [REDACTED]×"));
        assert!(scrubbed.contains("🚀[REDACTED]🔥"));
        assert!(scrubbed.contains("日本語 HF_TOKEN=[REDACTED] 完了"));
        assert!(scrubbed.contains("認証: api_key=[REDACTED] 🎉"));
    }

    #[test]
    fn scoped_path_binary_discovery_handles_explicit_override_and_path_lookup() {
        let dir = tempfile::tempdir().unwrap();
        let bin_dir = dir.path().join("bin");
        std::fs::create_dir_all(&bin_dir).unwrap();

        let make_script = |name: &str, exec: bool| {
            let p = bin_dir.join(name);
            std::fs::write(&p, "#!/bin/sh\necho ok\n").unwrap();
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                std::fs::set_permissions(
                    &p,
                    std::fs::Permissions::from_mode(if exec { 0o755 } else { 0o644 }),
                )
                .unwrap();
            }
            p
        };

        let mcp = make_script("hanzo-mcp", true);
        let vm = make_script("hanzo-vm", true);
        let non_exec = make_script("non-exec-tool", false);

        assert_eq!(
            discover_tool_binary_with(Some(mcp.to_str().unwrap()), "hanzo-mcp", None, false),
            Some(mcp.clone())
        );
        assert_eq!(
            discover_tool_binary_with(None, "hanzo-mcp", Some(bin_dir.as_os_str()), false),
            Some(mcp.clone())
        );
        #[cfg(unix)]
        assert_eq!(
            discover_tool_binary_with(
                Some(non_exec.to_str().unwrap()),
                "non-exec-tool",
                Some(bin_dir.as_os_str()),
                false
            ),
            None
        );
        assert_eq!(
            discover_tool_binary_with(None, "does-not-exist-xyz", Some(bin_dir.as_os_str()), false),
            None
        );

        assert_eq!(
            discover_hanzo_vm_with(Some(vm.to_str().unwrap()), None, false),
            Some(vm.clone())
        );
        assert_eq!(
            discover_hanzo_vm_with(None, Some(bin_dir.as_os_str()), false),
            Some(vm)
        );
        assert_eq!(
            discover_hanzo_vm_with(None, Some(dir.path().as_os_str()), false),
            None
        );
    }

    #[tokio::test]
    async fn bench_covers_validation_failures_timeouts_scrubbing_and_bounded_output() {
        let dir = tempfile::tempdir().unwrap();
        let ledger = Arc::new(Ledger::open(dir.path().join("ledger")));
        let policy_path = dir.path().join("hanzod-share-policy.json");
        let research = Research::with_paths(dir.path().join("runs.sqlite"), policy_path.clone(), ledger);

        let make_exe = |name: &str, body: &str| {
            let p = dir.path().join(name);
            std::fs::write(&p, body).unwrap();
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o755)).unwrap();
            }
            p
        };

        // Validation errors on tiers, pool, model, science_url, harness, unsupported gen backend.
        let r = research
            .execute_bench_with_bins(
                "alice",
                BenchResearchReq { tiers: Some("T1;rm -rf".into()), ..Default::default() },
                None,
                None,
            )
            .await;
        assert_eq!(r.status, 400);
        assert_eq!(serde_json::from_slice::<Value>(&r.body).unwrap()["code"], "INVALID_TIERS");

        let r = research
            .execute_bench_with_bins(
                "alice",
                BenchResearchReq { pool: Some("bad-pool".into()), ..Default::default() },
                None,
                None,
            )
            .await;
        assert_eq!(r.status, 400);
        assert_eq!(serde_json::from_slice::<Value>(&r.body).unwrap()["code"], "INVALID_POOL");

        let r = research
            .execute_bench_with_bins(
                "alice",
                BenchResearchReq { model: Some("bad model!".into()), ..Default::default() },
                None,
                None,
            )
            .await;
        assert_eq!(r.status, 400);
        assert_eq!(serde_json::from_slice::<Value>(&r.body).unwrap()["code"], "INVALID_MODEL");

        let dummy_mcp = make_exe("dummy-mcp.sh", "#!/bin/sh\nexit 0\n");
        let r = research
            .execute_bench_with_bins(
                "alice",
                BenchResearchReq {
                    science_url: Some("http://evil.example".into()),
                    ..Default::default()
                },
                Some(dummy_mcp.clone()),
                None,
            )
            .await;
        assert_eq!(r.status, 400);
        assert_eq!(serde_json::from_slice::<Value>(&r.body).unwrap()["code"], "INVALID_SCIENCE_URL");

        // Missing report + scrubbed stderr secret.
        let fail_no_report = make_exe(
            "fail-no-report.sh",
            "#!/bin/sh\necho 'fatal auth sk-ant-api03-supersecretvalue987654321' >&2\nexit 3\n",
        );
        let r = research
            .execute_bench_with_bins("alice", BenchResearchReq::default(), Some(fail_no_report), None)
            .await;
        assert_eq!(r.status, 502);
        let doc: Value = serde_json::from_slice(&r.body).unwrap();
        assert_eq!(doc["code"], "BENCH_REPORT_MISSING");
        assert!(!doc["message"].as_str().unwrap().contains("sk-ant-api03"));
        assert!(doc["message"].as_str().unwrap().contains("[REDACTED]"));

        // Invalid JSON report.
        let bad_report = make_exe(
            "bad-report.sh",
            "#!/bin/sh\nwhile [ \"$#\" -gt 0 ]; do case \"$1\" in --out) OUT=\"$2\"; shift 2;; *) shift;; esac; done\nprintf '{not-json' > \"$OUT\"\n",
        );
        let r = research
            .execute_bench_with_bins("alice", BenchResearchReq::default(), Some(bad_report), None)
            .await;
        assert_eq!(r.status, 502);
        assert_eq!(serde_json::from_slice::<Value>(&r.body).unwrap()["code"], "BENCH_REPORT_INVALID");

        // Spawn failure (nonexistent binary path).
        let r = research
            .execute_bench_with_bins(
                "alice",
                BenchResearchReq::default(),
                Some(dir.path().join("missing-mcp-bin")),
                None,
            )
            .await;
        assert_eq!(r.status, 500);
        assert_eq!(serde_json::from_slice::<Value>(&r.body).unwrap()["code"], "BENCH_SPAWN_FAILED");

        // Timeout handling on hanzo-mcp (1s).
        let slow_mcp = make_exe("slow-mcp.sh", "#!/bin/sh\nsleep 5\n");
        let r = research
            .execute_bench_with_bins(
                "alice",
                BenchResearchReq { timeout_seconds: Some(1), ..Default::default() },
                Some(slow_mcp),
                None,
            )
            .await;
        assert_eq!(r.status, 504);
        assert_eq!(serde_json::from_slice::<Value>(&r.body).unwrap()["code"], "BENCH_TIMEOUT");

        // Explicit submit=true + dry_run=true fallback endpoints + secret scrubbing in stdout summary.
        let submit_mcp = make_exe(
            "submit-mcp.sh",
            "#!/bin/sh\nwhile [ \"$#\" -gt 0 ]; do case \"$1\" in --out) OUT=\"$2\"; shift 2;; *) shift;; esac; done\nprintf '{\"benchmark_id\":\"hanzo.mcp.ablation.1to19\"}\n' > \"$OUT\"\necho 'submitted Bearer tok_secret_abc123456789'\n",
        );
        let r_submit = research
            .execute_bench_with_bins(
                "alice",
                BenchResearchReq { submit: Some(true), ..Default::default() },
                Some(submit_mcp.clone()),
                None,
            )
            .await;
        assert_eq!(r_submit.status, 200);
        let s_doc: Value = serde_json::from_slice(&r_submit.body).unwrap();
        assert_eq!(s_doc["submitted"], true);
        assert_eq!(s_doc["science_receipt"]["mode"], "submitted");
        assert!(!s_doc["science_receipt"]["summary"].as_str().unwrap().contains("tok_secret_abc123456789"));
        assert!(s_doc["science_receipt"]["summary"].as_str().unwrap().contains("[REDACTED]"));

        // dry_run=true without dry file uses fallback endpoints.
        let r_dry = research
            .execute_bench_with_bins(
                "alice",
                BenchResearchReq { dry_run: true, ..Default::default() },
                Some(submit_mcp),
                None,
            )
            .await;
        assert_eq!(r_dry.status, 200);
        let d_doc: Value = serde_json::from_slice(&r_dry.body).unwrap();
        assert_eq!(d_doc["science_receipt"]["mode"], "dry_run");
        assert!(d_doc["science_receipt"]["endpoints"]["runs"].as_str().unwrap().ends_with("/v1/research/runs"));

        // Unsupported harness & unsupported gen backend (`aider`).
        let r = research
            .execute_bench_with_bins(
                "alice",
                BenchResearchReq { harness: Some("unknown-harness".into()), ..Default::default() },
                None,
                None,
            )
            .await;
        assert_eq!(r.status, 400);
        assert_eq!(serde_json::from_slice::<Value>(&r.body).unwrap()["code"], "INVALID_HARNESS");

        let r = research
            .execute_bench_with_bins(
                "alice",
                BenchResearchReq { harness: Some("aider".into()), ..Default::default() },
                None,
                None,
            )
            .await;
        assert_eq!(r.status, 400);
        assert_eq!(
            serde_json::from_slice::<Value>(&r.body).unwrap()["code"],
            "UNSUPPORTED_GEN_BACKEND"
        );

        // Defense-in-depth: hand-edited forbidden credential source on disk rejects hanzo-gen bench.
        std::fs::write(
            &policy_path,
            r#"{"enabled":true,"harnesses":["claude"],"credential_source":"consumer_subscription"}"#,
        )
        .unwrap();
        let r = research
            .execute_bench_with_bins(
                "alice",
                BenchResearchReq { harness: Some("claude".into()), ..Default::default() },
                None,
                None,
            )
            .await;
        assert_eq!(r.status, 400);
        assert_eq!(
            serde_json::from_slice::<Value>(&r.body).unwrap()["code"],
            "FORBIDDEN_CREDENTIAL_POOLING"
        );

        // Clean opt-in for claude via update_share_policy.
        std::fs::remove_file(&policy_path).unwrap();
        research
            .update_share_policy(
                "alice",
                UpdateSharePolicyReq {
                    enabled: Some(true),
                    user_confirmed: Some(true),
                    pools: Some(vec!["open-research".into()]),
                    harnesses: Some(vec!["claude".into()]),
                    credential_source: Some("hanzo_cloud_metered".into()),
                    ..Default::default()
                },
            )
            .unwrap();

        // Invalid model on gen path.
        let ok_gen = make_exe(
            "ok-gen.sh",
            "#!/bin/sh\necho 'key=sk-proj-secret1234567890abcdef'\necho 'err ghp_secret1234567890abcdef' >&2\nexit 7\n",
        );
        let r = research
            .execute_bench_with_bins(
                "alice",
                BenchResearchReq {
                    harness: Some("claude".into()),
                    model: Some("bad model;".into()),
                    ..Default::default()
                },
                None,
                Some(ok_gen.clone()),
            )
            .await;
        assert_eq!(r.status, 400);
        assert_eq!(serde_json::from_slice::<Value>(&r.body).unwrap()["code"], "INVALID_MODEL");

        // Failing exit code on opted-in harness handled cleanly (502, exit_code=7) + secret scrubbing + default task.
        let r = research
            .execute_bench_with_bins(
                "alice",
                BenchResearchReq { harness: Some("claude".into()), ..Default::default() },
                None,
                Some(ok_gen),
            )
            .await;
        assert_eq!(r.status, 502);
        let g_doc: Value = serde_json::from_slice(&r.body).unwrap();
        assert_eq!(g_doc["ok"], false);
        assert_eq!(g_doc["exit_code"], 7);
        assert_eq!(g_doc["scrub_verified"], true);
        assert!(!g_doc["stdout"].as_str().unwrap().contains("sk-proj-secret"));
        assert!(!g_doc["stderr"].as_str().unwrap().contains("ghp_secret"));
        assert!(g_doc["stdout"].as_str().unwrap().contains("[REDACTED]"));
        assert!(g_doc["stderr"].as_str().unwrap().contains("[REDACTED]"));

        // Spawn failure and timeout on gen path.
        let r = research
            .execute_bench_with_bins(
                "alice",
                BenchResearchReq { harness: Some("claude".into()), ..Default::default() },
                None,
                Some(dir.path().join("missing-gen-bin")),
            )
            .await;
        assert_eq!(r.status, 500);
        assert_eq!(serde_json::from_slice::<Value>(&r.body).unwrap()["code"], "BENCH_SPAWN_FAILED");

        let slow_gen = make_exe("slow-gen.sh", "#!/bin/sh\nsleep 5\n");
        let r = research
            .execute_bench_with_bins(
                "alice",
                BenchResearchReq {
                    harness: Some("claude".into()),
                    timeout_seconds: Some(1),
                    ..Default::default()
                },
                None,
                Some(slow_gen),
            )
            .await;
        assert_eq!(r.status, 504);
        assert_eq!(serde_json::from_slice::<Value>(&r.body).unwrap()["code"], "BENCH_TIMEOUT");

        // Bounded subprocess byte cap drains noisy output without stalling or unbounded memory.
        let mut noisy_cmd = proc::bg_tokio_cmd("sh");
        noisy_cmd.arg("-c").arg("head -c 65536 /dev/zero | tr '\\0' 'A'");
        let bounded = run_process_bounded(noisy_cmd, Duration::from_secs(5), 1024)
            .await
            .unwrap();
        assert!(bounded.success);
        assert_eq!(bounded.stdout.len(), 1024);
        assert!(bounded.stdout_truncated);
        assert!(!bounded.stderr_truncated);
    }

    #[tokio::test]
    async fn research_subsystem_runs_crud_health_vm_fallback_and_artifact_guards() {
        let dir = tempfile::tempdir().unwrap();
        let ledger = Arc::new(Ledger::open(dir.path().join("ledger")));
        let mut research = Research::with_db_path_and_notify(
            dir.path().join("runs.sqlite"),
            ledger.clone(),
            Arc::new(Notify::new()),
        )
        .allow_workspace_for_test();
        research.cloud_api = "http://127.0.0.1:1".into();
        // Exercise constructors & Subsystem trait lifecycle.
        let _r_default = Research::new(ledger.clone());
        assert_eq!(research.name(), "research");
        assert_eq!(research.prefix(), "/v1/research");
        assert!(research.resident());
        research.start().await.unwrap();
        research.stop().await;
        assert_eq!(research.active_runs(), 0);

        let call = |method: &str, target: &str, body: Vec<u8>| {
            research.frame(
                "alice",
                Request {
                    method: method.into(),
                    target: target.into(),
                    headers: vec![],
                    body,
                },
            )
        };

        // GET /v1/research/standard, /v1/research/health, /v1/research
        let Reply::Whole(std_r) = call("GET", "/v1/research/standard", vec![]).await.unwrap() else {
            panic!("whole");
        };
        assert_eq!(std_r.status, 200);
        let Reply::Whole(hlth) = call("GET", "/v1/research/health", vec![]).await.unwrap() else {
            panic!("whole");
        };
        assert_eq!(hlth.status, 200);
        assert_eq!(serde_json::from_slice::<Value>(&hlth.body).unwrap()["ok"], true);
        let Reply::Whole(root) = call("GET", "/v1/research", vec![]).await.unwrap() else {
            panic!("whole");
        };
        assert_eq!(root.status, 200);

        // POST /v1/research/runs validation errors (400 invalid JSON, 422 empty benchmark/command, 405 DELETE).
        let Reply::Whole(bad_j) = call("POST", "/v1/research/runs", b"{bad".to_vec()).await.unwrap() else {
            panic!("whole");
        };
        assert_eq!(bad_j.status, 400);

        let Reply::Whole(empty_b) = call(
            "POST",
            "/v1/research/runs",
            serde_json::to_vec(&json!({ "benchmark": " ", "command": "echo hi" })).unwrap(),
        )
        .await
        .unwrap()
        else {
            panic!("whole");
        };
        assert_eq!(empty_b.status, 422);

        let Reply::Whole(del_405) = call("DELETE", "/v1/research/runs", vec![]).await.unwrap() else {
            panic!("whole");
        };
        assert_eq!(del_405.status, 405);

        // POST /v1/research/runs valid with default id/split/system, partial completion, png snapshot, and traversal guard.
        let ws = dir.path().join("ws_run");
        std::fs::create_dir_all(&ws).unwrap();
        std::fs::write(ws.join("empty.txt"), b"").unwrap();
        std::fs::write(ws.join("plot.png"), b"\x89PNG\r\n\x1a\nfake").unwrap();

        let Reply::Whole(created) = call(
            "POST",
            "/v1/research/runs",
            serde_json::to_vec(&json!({
                "benchmark": "mini-bench",
                "workspace": ws.display().to_string(),
                "command": "echo 'plain log line'; echo '{\"measures\":[{\"metric\":\"acc\",\"value\":0.5}],\"answered\":1}'",
                "artifact_paths": ["plot.png", "empty.txt", "../escape.txt"],
                "questions": 5,
                "sandbox": "workspace"
            }))
            .unwrap(),
        )
        .await
        .unwrap()
        else {
            panic!("whole");
        };
        assert_eq!(created.status, 200);
        let run: LocalResearchRun = serde_json::from_slice(&created.body).unwrap();
        assert!(run.id.starts_with("run_"));
        assert_eq!(run.split, "test");
        assert_eq!(run.system, "hanzod-local");
        assert_eq!(run.status, "complete");
        assert_eq!(run.completion, "partial");
        assert_eq!(run.answered, 1);
        assert!(run.artifacts.iter().any(|a| a.path == "plot.png" && a.kind == "snapshot"));
        assert!(!run.artifacts.iter().any(|a| a.path == "empty.txt"));
        assert!(!run.artifacts.iter().any(|a| a.path.contains("escape")));

        // GET /v1/research/runs & GET /v1/research/runs/<id> & 404 not found & unknown route.
        let Reply::Whole(list_r) = call("GET", "/v1/research/runs", vec![]).await.unwrap() else {
            panic!("whole");
        };
        assert_eq!(list_r.status, 200);
        assert_eq!(serde_json::from_slice::<Value>(&list_r.body).unwrap()["total"], 1);

        let Reply::Whole(get_r) = call("GET", &format!("/v1/research/runs/{}", run.id), vec![]).await.unwrap() else {
            panic!("whole");
        };
        assert_eq!(get_r.status, 200);

        let Reply::Whole(miss_r) = call("GET", "/v1/research/runs/nonexistent-id", vec![]).await.unwrap() else {
            panic!("whole");
        };
        assert_eq!(miss_r.status, 404);

        let Reply::Whole(unk_r) = call("GET", "/v1/research/nope/deep", vec![]).await.unwrap() else {
            panic!("whole");
        };
        assert_eq!(unk_r.status, 404);

        // execute_task with failing exit code, empty stdout, and unreachable cloud_api (appends cloud sync error).
        let failed = research
            .execute_task(
                "alice",
                ExecuteResearchReq {
                    id: Some("exp-fail".into()),
                    hypothesis_id: None,
                    candidate_id: None,
                    scientist: None,
                    study_id: None,
                    benchmark: "mini-bench".into(),
                    split: "test".into(),
                    system: "hanzod-local".into(),
                    workspace: Some(ws.display().to_string()),
                    command: "exit 4".into(),
                    artifact_paths: vec![],
                    max_compute_seconds: Some(5),
                    questions: Some(2),
                    sandbox: Some("workspace".into()),
                    cloud_api: Some("http://127.0.0.1:1".into()),
                    project: None,
                    sync_cloud: true,
                    owner_host: false,
                },
                Some("tok".into()),
            )
            .await
            .unwrap();
        assert_eq!(failed.status, "faulted");
        assert_eq!(failed.exit_code, Some(4));
        assert!(!failed.cloud_synced);
        let err = failed.error.unwrap_or_default();
        assert!(err.contains("exited with status 4") && err.contains("cloud sync failed"));

        // Check the VM CLI contract, fail-closed exit 2, and timeout.
        let make_vm = |name: &str, body: &str| {
            let p = dir.path().join(name);
            std::fs::write(&p, body).unwrap();
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o755)).unwrap();
            }
            p
        };
        let vm_ok = make_vm(
            "vm-ok.sh",
            r#"#!/bin/sh
set -eu
test "$#" = 7
test "$1" = run
test "$2" = --
test "$3" = /bin/sh
test "$4" = -c
test "$5" = 'mkdir -p /workspace && cd /workspace && exec /bin/sh -lc "$1"'
test "$6" = hanzo-research
test "$7" = 'echo hi'
echo vm-ran
"#,
        );
        let (code, so, _se, sb) = run_command_bounded(&ws, "echo hi", Some(&vm_ok), 5).await.unwrap();
        assert_eq!(code, 0);
        assert_eq!(sb, "hanzo-vm");
        assert!(String::from_utf8_lossy(&so).contains("vm-ran"));

        let vm_no_exec = make_vm("vm-exit2.sh", "#!/bin/sh\nexit 2\n");
        let vm_refused = run_command_bounded(&ws, "echo fallback-ran", Some(&vm_no_exec), 5)
            .await
            .unwrap_err();
        assert!(vm_refused.contains("refused execution (exit 2)"), "got {vm_refused}");

        let vm_slow = make_vm("vm-slow.sh", "#!/bin/sh\nsleep 5\n");
        let vm_err = run_command_bounded(&ws, "echo hi", Some(&vm_slow), 1).await.unwrap_err();
        assert!(vm_err.contains("inside hanzo-vm"));
    }
}

#[cfg(all(test, unix))]
mod bounded_tests {
    use super::*;

    #[tokio::test]
    async fn timeout_kills_descendants_not_just_the_shell() {
        let dir = tempfile::tempdir().unwrap();
        let cmd = "sleep 60 & echo $! > child.pid; wait";
        let r = run_command_bounded(dir.path(), cmd, None, 1).await;
        assert!(r.is_err(), "must time out");
        let pid: i32 = std::fs::read_to_string(dir.path().join("child.pid"))
            .unwrap()
            .trim()
            .parse()
            .unwrap();
        tokio::time::sleep(Duration::from_millis(300)).await;
        assert_eq!(unsafe { libc::kill(pid, 0) }, -1, "grandchild must be gone");
    }

    #[tokio::test]
    async fn a_background_child_cannot_hold_the_worker_past_the_shell() {
        let dir = tempfile::tempdir().unwrap();
        let start = std::time::Instant::now();
        let r = run_command_bounded(dir.path(), "sleep 60 & echo $! > child.pid; exit 0", None, 30).await;
        assert!(r.is_ok());
        assert!(start.elapsed() < Duration::from_secs(10), "returned promptly");
        let pid: i32 = std::fs::read_to_string(dir.path().join("child.pid")).unwrap().trim().parse().unwrap();
        tokio::time::sleep(Duration::from_millis(300)).await;
        assert_eq!(unsafe { libc::kill(pid, 0) }, -1, "leftover must be killed");
    }

    #[tokio::test]
    async fn chatty_output_is_capped() {
        let dir = tempfile::tempdir().unwrap();
        let (code, so, _, _) =
            run_command_bounded(dir.path(), "head -c 8000000 /dev/zero | tr '\\0' x", None, 30)
                .await
                .unwrap();
        assert_eq!(code, 0);
        assert_eq!(so.len(), MAX_CAPTURE_BYTES);
    }
}
