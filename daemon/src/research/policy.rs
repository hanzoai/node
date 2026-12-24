// Copyright (C) 2026, Hanzo AI, Inc. All rights reserved.
// SPDX-License-Identifier: BSD-3-Clause-Eco

use super::types::RUN_COUNTER;
use crate::paths;
use crate::zap::Response;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::ffi::OsStr;
use std::io;
use std::path::{Path, PathBuf};
use std::sync::atomic::Ordering;

pub const STANDARD_JSON: &str = include_str!("../../../hanzo-standard.json");

pub(super) const DEFAULT_MAX_COMPUTE_SECONDS: u64 = 600;
pub(super) const MAX_COMPUTE_SECONDS: u64 = 86_400;
pub(super) const DEFAULT_BENCH_TIMEOUT_SECONDS: u64 = 300;
pub(super) const MAX_CAPTURE_BYTES: usize = 2 * 1024 * 1024;
pub(super) const MAX_SHARE_RESOURCE_PCT: u8 = 95;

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
    "dev", "claude", "codex", "cursor", "agy", "gemini", "qwen", "opencode", "kilo", "crush", "pi",
    "copilot", "amp", "grok", "muse",
];

pub(super) struct HarnessSpec {
    id: &'static str,
    name: &'static str,
    role: &'static str,
    binaries: &'static [&'static str],
    gen_backend: Option<&'static str>,
    credential_modes: &'static [&'static str],
}

pub(super) const HARNESS_SPECS: &[HarnessSpec] = &[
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

pub(super) fn is_supported_harness_id(id: &str) -> bool {
    id == "hanzo" || HARNESS_SPECS.iter().any(|s| s.id == id)
}

pub(super) fn canonical_harness_id(raw: &str) -> String {
    let trimmed = raw.trim().to_ascii_lowercase();
    if trimmed == "hanzo" {
        "zen7".to_string()
    } else {
        trimmed
    }
}

pub(super) fn gen_backend_for_harness(id: &str) -> Option<&'static str> {
    let norm = canonical_harness_id(id);
    HARNESS_SPECS
        .iter()
        .find(|s| s.id == norm)
        .and_then(|s| s.gen_backend)
}

pub(super) fn normalize_cred_token(raw: &str) -> String {
    raw.trim().to_ascii_lowercase().replace(['-', ' '], "_")
}

pub(super) fn is_forbidden_credential_source(raw: &str) -> bool {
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

pub(super) fn is_forbidden_policy_key(raw: &str) -> bool {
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

pub(super) fn find_forbidden_policy_key(map: &serde_json::Map<String, Value>) -> Option<String> {
    for key in map.keys() {
        if is_forbidden_policy_key(key) {
            return Some(key.clone());
        }
    }
    None
}

pub(super) fn is_allowed_credential_source(raw: &str) -> bool {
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
    pub harness: Option<String>,
    pub task: Option<String>,
    pub timeout_seconds: Option<u64>,
}

pub(super) fn coded_error(status: u16, code: &str, message: &str) -> Response {
    Response::json(
        status,
        &json!({
            "code": code,
            "error": format!("{code}: {message}"),
            "message": message,
        }),
    )
}

pub(super) fn is_executable_file(path: &Path) -> bool {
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

pub(super) fn find_binary_in_dirs(names: &[&str], dirs: &[PathBuf]) -> Option<PathBuf> {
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

pub(super) fn search_dirs_from_path(
    path_env: Option<&OsStr>,
    include_standard_fallbacks: bool,
) -> Vec<PathBuf> {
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

pub(super) fn discover_tool_binary_with(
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

pub(super) fn discover_tool_binary(env_override: &str, name: &str) -> Option<PathBuf> {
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

pub(super) fn read_share_policy_file(path: &Path) -> io::Result<SharePolicy> {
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

pub(super) fn write_share_policy_0600(path: &Path, policy: &SharePolicy) -> io::Result<()> {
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

pub(super) struct TempFileGuard(pub(super) PathBuf);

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

pub(super) fn is_sensitive_kv_key(key: &str) -> bool {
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
                        .take_while(|&&b| {
                            !b.is_ascii_whitespace()
                                && !matches!(b, b'"' | b'\'' | b',' | b';' | b'}' | b']')
                        })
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
