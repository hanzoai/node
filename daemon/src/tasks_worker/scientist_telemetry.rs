// Copyright (C) 2026, Hanzo AI, Inc. All rights reserved.
// SPDX-License-Identifier: BSD-3-Clause-Eco

//! Passive, privacy-safe local scientist agent & engine telemetry for `hanzod`.
//!
//! Runs asynchronously behind the existing fleet heartbeat loop (non-blocking,
//! bounded timeout, zero overlap). Reports ONLY:
//! - `host`, `worker_id`, `ts`
//! - `loaded_models` (from the local inference engine on `:36900` / active port)
//! - `agents`: `{ harness, model, cwd (basename/repo only), pid, age_s }`
//!
//! Strictly NEVER collects prompt contents, raw argv, env vars, tokens, or secrets.
//! Posts to `POST /v1/research/scientists/heartbeat` and ignores 404/405/501
//! gracefully with backoff until Cloud rolls the endpoint.

use super::{now_secs, TasksWorker};
use serde::Serialize;
use serde_json::Value;
use std::collections::{HashMap, HashSet};
use std::path::Path;
use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::time::Duration;

pub(super) const SCIENTIST_HEARTBEAT_PATH: &str = "/v1/research/scientists/heartbeat";
const DEFAULT_ENGINE_PORT: u16 = 36900;
const MAX_REPORTED_AGENTS: usize = 64;
const DEFAULT_HEARTBEAT_TTL_SECS: u32 = 120;
const UNSUPPORTED_BACKOFF_SECS: u64 = 300;

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub(super) struct LocalAgentSample {
    pub harness: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub model: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cwd: Option<String>,
    pub pid: u32,
    pub age_s: u64,
}

/// Wire payload matching Cloud `POST /v1/research/scientists/heartbeat` (`ScientistHeartbeatIn`).
#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub(super) struct ScientistHeartbeatIn {
    pub host: String,
    pub agent_id: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub harness: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub model: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cwd: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub repo: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub task_summary: Option<String>,
    pub status: String,
    pub ttl_seconds: u32,
}

#[derive(Debug, PartialEq, Eq)]
pub(super) enum HeartbeatOutcome {
    Delivered,
    Unsupported,
    TransientError(String),
}

fn valid_model_slug(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 96
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"._-:/@+".contains(&b))
}

fn is_sentinel(s: &str) -> bool {
    let t = s.trim();
    t.is_empty()
        || t.eq_ignore_ascii_case("unknown")
        || t.eq_ignore_ascii_case("unattributed")
        || t.eq_ignore_ascii_case("none")
        || t.eq_ignore_ascii_case("null")
        || t.eq_ignore_ascii_case("default")
}

pub(super) fn canonicalize_model(raw: &str) -> Option<String> {
    let mut s = raw.trim();
    if is_sentinel(s) {
        return None;
    }
    if let Some(rest) = s
        .strip_prefix("models/")
        .or_else(|| s.strip_prefix("MODELS/"))
    {
        s = rest.trim();
    }
    if let Some((head, _)) = s.split_once('[') {
        s = head.trim();
    }
    let lowered = s.to_ascii_lowercase();
    if is_sentinel(&lowered) || !valid_model_slug(&lowered) {
        return None;
    }
    Some(lowered)
}

/// Parses POSIX `ps` `etime` strings (`MM:SS`, `HH:MM:SS`, `DD-HH:MM:SS`) into seconds.
pub(super) fn parse_etime_secs(raw: &str) -> Option<u64> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    let (days, rest) = match trimmed.split_once('-') {
        Some((d, r)) => (d.parse::<u64>().ok()?, r),
        None => (0u64, trimmed),
    };
    let parts: Vec<u64> = rest
        .split(':')
        .map(|p| p.parse::<u64>().ok())
        .collect::<Option<Vec<_>>>()?;
    let hms = match parts.as_slice() {
        [m, s] => m.checked_mul(60)?.checked_add(*s)?,
        [h, m, s] => h
            .checked_mul(3600)?
            .checked_add(m.checked_mul(60)?)?
            .checked_add(*s)?,
        _ => return None,
    };
    days.checked_mul(86_400)?.checked_add(hms)
}

fn path_basename(raw: &str) -> &str {
    let s = raw.trim().trim_matches('"').trim_matches('\'');
    s.rsplit(['/', '\\']).next().unwrap_or(s)
}

/// Privacy-safe model flag extraction: inspects ONLY `--model`/`-m` flags and
/// validates the value as a short model slug; never retains prompt text or other args.
fn extract_safe_model_flag(tokens: &[&str]) -> Option<String> {
    let mut i = 1usize;
    while i < tokens.len() {
        let tok = tokens[i];
        if tok == "--" {
            break;
        }
        if let Some(val) = tok.strip_prefix("--model=") {
            return canonicalize_model(val);
        }
        if matches!(tok, "--model" | "-m") {
            if let Some(next) = tokens.get(i + 1) {
                if !next.starts_with('-') {
                    return canonicalize_model(next);
                }
            }
        }
        i += 1;
    }
    None
}

/// Classifies a single process `(comm, args)` into `(canonical_harness, optional_flag_model)`.
/// Strictly ignores shells, daemons, helper binaries, and non-agent processes.
pub(super) fn classify_process(comm: &str, args: &str) -> Option<(&'static str, Option<String>)> {
    let tokens: Vec<&str> = args.split_whitespace().collect();
    let comm_base = path_basename(comm).to_ascii_lowercase();
    let arg0_base = tokens
        .first()
        .map(|s| path_basename(s).to_ascii_lowercase())
        .unwrap_or_default();

    let match_exact = |bin: &str| -> Option<&'static str> {
        match bin {
            "claude" | "claude-code" => Some("claude-code"),
            "codex" | "codex-cli" => Some("codex"),
            "agy" | "antigravity" => Some("antigravity"),
            "hanzo-dev" | "hanzo-gen" => Some("hanzo-dev"),
            _ => None,
        }
    };

    let harness = match_exact(&comm_base)
        .or_else(|| match_exact(&arg0_base))
        .or_else(|| {
            // `hanzo dev ...` invocation via the unified CLI binary.
            if (comm_base == "hanzo" || arg0_base == "hanzo")
                && tokens.get(1).is_some_and(|t| *t == "dev")
            {
                return Some("hanzo-dev");
            }
            // Node/Bun wrapped CLI installs (`node .../claude`, `node .../codex`, etc.).
            if matches!(comm_base.as_str(), "node" | "bun")
                || matches!(arg0_base.as_str(), "node" | "bun")
            {
                if let Some(script) = tokens.get(1) {
                    let script_lower = script.to_ascii_lowercase();
                    let script_base = path_basename(&script_lower);
                    if let Some(h) = match_exact(script_base) {
                        return Some(h);
                    }
                    if script_lower.contains("@anthropic-ai/claude-code") {
                        return Some("claude-code");
                    }
                    if script_lower.contains("@openai/codex") {
                        return Some("codex");
                    }
                }
            }
            None
        })?;

    let model = extract_safe_model_flag(&tokens);
    Some((harness, model))
}

/// Converts a filesystem working directory into a privacy-safe basename or repo slug.
/// Never returns full filesystem paths, home directories, or path separators.
pub(super) fn cwd_basename_or_repo(path: &Path) -> Option<String> {
    // Walk up at most 3 ancestors to prefer a git repository directory name if inside one.
    let mut candidate = path;
    let mut cur = Some(path);
    for _ in 0..=3 {
        if let Some(dir) = cur {
            if dir.join(".git").exists() {
                candidate = dir;
                break;
            }
            cur = dir.parent();
        } else {
            break;
        }
    }
    let name = candidate.file_name()?.to_str()?.trim();
    if name.is_empty() || name == "/" || name == "." || name == ".." {
        return None;
    }
    let cleaned: String = name
        .chars()
        .take(64)
        .map(|c| {
            if c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.') {
                c
            } else {
                '-'
            }
        })
        .collect();
    let cleaned = cleaned.trim_matches('-').to_string();
    if cleaned.is_empty() {
        None
    } else {
        Some(cleaned)
    }
}

/// Reads the default model configured in a harness's local config file (model key ONLY).
pub(super) fn fallback_model_for_harness(
    harness: &str,
    home_dir: Option<&Path>,
) -> Option<String> {
    let home = home_dir?;
    match harness {
        "claude-code" => {
            let text = std::fs::read_to_string(home.join(".claude/settings.json")).ok()?;
            let val: Value = serde_json::from_str(&text).ok()?;
            val.get("model")
                .and_then(Value::as_str)
                .and_then(canonicalize_model)
        }
        "codex" => {
            let text = std::fs::read_to_string(home.join(".codex/config.toml")).ok()?;
            let val: toml::Value = toml::from_str(&text).ok()?;
            val.get("model")
                .and_then(toml::Value::as_str)
                .and_then(canonicalize_model)
        }
        "hanzo-dev" => {
            for rel in [".hanzo/dev.toml", ".hanzo/config.toml"] {
                if let Ok(text) = std::fs::read_to_string(home.join(rel)) {
                    if let Ok(val) = toml::from_str::<toml::Value>(&text) {
                        let m = val
                            .get("model")
                            .and_then(toml::Value::as_str)
                            .or_else(|| {
                                val.get("dev")
                                    .and_then(|d| d.get("model"))
                                    .and_then(toml::Value::as_str)
                            });
                        if let Some(canon) = m.and_then(canonicalize_model) {
                            return Some(canon);
                        }
                    }
                }
            }
            None
        }
        "antigravity" => {
            for rel in [".gemini/antigravity/settings.json", ".gemini/settings.json"] {
                if let Ok(text) = std::fs::read_to_string(home.join(rel)) {
                    if let Ok(val) = serde_json::from_str::<Value>(&text) {
                        if let Some(canon) = val
                            .get("model")
                            .and_then(Value::as_str)
                            .and_then(canonicalize_model)
                        {
                            return Some(canon);
                        }
                    }
                }
            }
            None
        }
        _ => None,
    }
}

/// Parses `ps -axo pid=,etime=,comm=,args=` output into privacy-safe agent samples.
pub(super) fn parse_ps_output(
    stdout: &str,
    self_pid: u32,
    home_dir: Option<&Path>,
) -> Vec<LocalAgentSample> {
    let mut out = Vec::new();
    let mut seen_pids = HashSet::new();
    let mut config_cache: HashMap<&'static str, Option<String>> = HashMap::new();

    for line in stdout.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let mut parts = trimmed.split_whitespace();
        let Some(pid_str) = parts.next() else {
            continue;
        };
        let Ok(pid) = pid_str.parse::<u32>() else {
            continue;
        };
        if pid == 0 || pid == self_pid || !seen_pids.insert(pid) {
            continue;
        }
        let Some(etime_str) = parts.next() else {
            continue;
        };
        let age_s = parse_etime_secs(etime_str).unwrap_or(0);
        let Some(comm) = parts.next() else {
            continue;
        };
        let args = parts.collect::<Vec<_>>().join(" ");

        let Some((harness, flag_model)) = classify_process(comm, &args) else {
            continue;
        };
        let model = flag_model.or_else(|| {
            config_cache
                .entry(harness)
                .or_insert_with(|| fallback_model_for_harness(harness, home_dir))
                .clone()
        });
        out.push(LocalAgentSample {
            harness: harness.to_string(),
            model,
            cwd: None,
            pid,
            age_s,
        });
        if out.len() >= MAX_REPORTED_AGENTS {
            break;
        }
    }
    out
}

/// Parses `lsof -a -d cwd -Fn -p <pids>` output into `pid -> privacy-safe cwd basename/repo`.
pub(super) fn parse_lsof_cwd_output(stdout: &str) -> HashMap<u32, String> {
    let mut map = HashMap::new();
    let mut current_pid: Option<u32> = None;
    for line in stdout.lines() {
        if let Some(rest) = line.strip_prefix('p') {
            current_pid = rest.trim().parse::<u32>().ok();
        } else if let Some(rest) = line.strip_prefix('n') {
            if let Some(pid) = current_pid {
                if let Some(label) = cwd_basename_or_repo(Path::new(rest.trim())) {
                    map.entry(pid).or_insert(label);
                }
            }
        }
    }
    map
}

#[cfg(target_os = "linux")]
fn populate_cwds(agents: &mut [LocalAgentSample]) {
    for agent in agents.iter_mut() {
        if let Ok(path) = std::fs::read_link(format!("/proc/{}/cwd", agent.pid)) {
            agent.cwd = cwd_basename_or_repo(&path);
        }
    }
}

#[cfg(target_os = "macos")]
fn populate_cwds(agents: &mut [LocalAgentSample]) {
    if agents.is_empty() {
        return;
    }
    let pids = agents
        .iter()
        .map(|a| a.pid.to_string())
        .collect::<Vec<_>>()
        .join(",");
    let Ok(out) = crate::proc::bg_std_cmd("lsof")
        .args(["-a", "-d", "cwd", "-Fn", "-p", &pids])
        .output()
    else {
        return;
    };
    if !out.status.success() && out.stdout.is_empty() {
        return;
    }
    let cwds = parse_lsof_cwd_output(&String::from_utf8_lossy(&out.stdout));
    for agent in agents.iter_mut() {
        if let Some(cwd) = cwds.get(&agent.pid) {
            agent.cwd = Some(cwd.clone());
        }
    }
}

#[cfg(not(any(target_os = "linux", target_os = "macos")))]
fn populate_cwds(_agents: &mut [LocalAgentSample]) {}

/// Passively scans local scientist processes on Unix hosts.
pub(super) fn scan_local_agents() -> Vec<LocalAgentSample> {
    #[cfg(unix)]
    {
        let Ok(out) = crate::proc::bg_std_cmd("ps")
            .args(["-axo", "pid=,etime=,comm=,args="])
            .output()
        else {
            return Vec::new();
        };
        if !out.status.success() {
            return Vec::new();
        }
        let home = dirs::home_dir();
        let mut agents = parse_ps_output(
            &String::from_utf8_lossy(&out.stdout),
            std::process::id(),
            home.as_deref(),
        );
        populate_cwds(&mut agents);
        agents
    }
    #[cfg(not(unix))]
    {
        Vec::new()
    }
}

/// Probes the local inference engine (`/v1/models` on `:36900` or the active engine port)
/// and merges with `active_model_id`. Non-blocking with a short 1s timeout.
pub(super) fn probe_loaded_engine_models(
    engine_port: Option<u16>,
    active_model_id: Option<String>,
) -> Vec<String> {
    let mut models = Vec::new();
    let mut seen = HashSet::new();
    if let Some(m) = active_model_id.filter(|s| !s.trim().is_empty()) {
        if seen.insert(m.clone()) {
            models.push(m);
        }
    }

    let mut ports = Vec::with_capacity(2);
    if let Some(p) = engine_port {
        ports.push(p);
    }
    if !ports.contains(&DEFAULT_ENGINE_PORT) {
        ports.push(DEFAULT_ENGINE_PORT);
    }

    for port in ports {
        let url = format!("http://127.0.0.1:{port}/v1/models");
        let Ok(resp) = crate::zap_client::shared_http_agent()
            .get(&url)
            .timeout(Duration::from_secs(1))
            .call()
        else {
            continue;
        };
        let Ok(body) = serde_json::from_reader::<_, Value>(resp.into_reader()) else {
            continue;
        };
        if let Some(arr) = body.get("data").and_then(Value::as_array) {
            for item in arr {
                if let Some(id) = item
                    .get("id")
                    .and_then(Value::as_str)
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                {
                    if seen.insert(id.to_string()) {
                        models.push(id.to_string());
                    }
                }
            }
        }
        if !models.is_empty() {
            break;
        }
    }
    models
}

/// Formats an elapsed duration in compact human form (`42s`, `12m`, `3h`, `2d`).
fn format_age_short(secs: u64) -> String {
    match secs {
        0..=119 => format!("{secs}s"),
        120..=7199 => format!("{}m", secs / 60),
        7200..=172_799 => format!("{}h", secs / 3600),
        _ => format!("{}d", secs / 86_400),
    }
}

/// Converts local scanned agent samples + loaded `:36900` engine models into
/// Cloud-compatible `ScientistHeartbeatIn` records (one per active scientist agent,
/// plus a `hanzod:engine` presence record when a local model is loaded and no
/// agent is active or to advertise the local serving model).
pub(super) fn build_scientist_heartbeats(
    host: &str,
    agents: &[LocalAgentSample],
    loaded_models: &[String],
) -> Vec<ScientistHeartbeatIn> {
    let mut out = Vec::with_capacity(agents.len() + usize::from(!loaded_models.is_empty()));
    let engine_tag = loaded_models
        .first()
        .map(|m| format!(" engine={m}"))
        .unwrap_or_default();

    for a in agents {
        let agent_id = format!("{}:{}", a.harness, a.pid);
        let summary = format!("pid={} age={}{engine_tag}", a.pid, format_age_short(a.age_s));
        out.push(ScientistHeartbeatIn {
            host: host.to_string(),
            agent_id,
            harness: Some(a.harness.clone()),
            model: a.model.clone(),
            cwd: a.cwd.clone(),
            repo: a.cwd.clone(),
            task_summary: Some(summary),
            status: "active".to_string(),
            ttl_seconds: DEFAULT_HEARTBEAT_TTL_SECS,
        });
    }

    if let Some(first_model) = loaded_models.first() {
        let extra = if loaded_models.len() > 1 {
            format!(" (+{} more)", loaded_models.len() - 1)
        } else {
            String::new()
        };
        out.push(ScientistHeartbeatIn {
            host: host.to_string(),
            agent_id: "hanzod:engine".to_string(),
            harness: Some("hanzod".to_string()),
            model: Some(first_model.clone()),
            cwd: None,
            repo: None,
            task_summary: Some(format!("serving :36900 {first_model}{extra}")),
            status: "active".to_string(),
            ttl_seconds: DEFAULT_HEARTBEAT_TTL_SECS,
        });
    }
    out
}

/// Posts a single `ScientistHeartbeatIn` to Cloud, ignoring 404/405/501 gracefully.
pub(super) fn post_scientist_heartbeat(
    api: &str,
    token: &str,
    payload: &ScientistHeartbeatIn,
) -> HeartbeatOutcome {
    let url = format!("{}{SCIENTIST_HEARTBEAT_PATH}", api.trim_end_matches('/'));
    let body = match serde_json::to_string(payload) {
        Ok(s) => s,
        Err(e) => return HeartbeatOutcome::TransientError(e.to_string()),
    };
    let res = crate::zap_client::shared_http_agent()
        .post(&url)
        .timeout(Duration::from_secs(5))
        .set("Authorization", &format!("Bearer {token}"))
        .set("Content-Type", "application/json")
        .set("X-Scientist-Host", &payload.host)
        .send_string(&body);

    match res {
        Ok(_) => HeartbeatOutcome::Delivered,
        Err(ureq::Error::Status(code, _)) if matches!(code, 404 | 405 | 501) => {
            HeartbeatOutcome::Unsupported
        }
        Err(ureq::Error::Status(code, resp)) => {
            let text = resp.into_string().unwrap_or_default();
            HeartbeatOutcome::TransientError(format!("HTTP {code}: {}", text.trim()))
        }
        Err(ureq::Error::Transport(t)) => HeartbeatOutcome::TransientError(t.to_string()),
    }
}

/// Posts all local scientist heartbeats sequentially, short-circuiting immediately
/// on 404/405/501 so Cloud is never spammed before rollout.
pub(super) fn post_all_scientist_heartbeats(
    api: &str,
    token: &str,
    heartbeats: &[ScientistHeartbeatIn],
) -> HeartbeatOutcome {
    let mut last = HeartbeatOutcome::Delivered;
    for hb in heartbeats {
        match post_scientist_heartbeat(api, token, hb) {
            HeartbeatOutcome::Delivered => {}
            HeartbeatOutcome::Unsupported => return HeartbeatOutcome::Unsupported,
            err @ HeartbeatOutcome::TransientError(_) => {
                last = err;
            }
        }
    }
    last
}

impl TasksWorker {
    /// Fires a non-blocking, zero-overlap passive scan of local scientist agents and
    /// loaded `:36900` engine models and reports them to `/v1/research/scientists/heartbeat`.
    /// Never blocks or fails the main fleet heartbeat loop.
    pub(super) fn spawn_scientist_telemetry(self: &Arc<Self>, token: String) {
        let now = now_secs();
        if self.scientist_hb_404_until.load(Ordering::Relaxed) > now {
            return;
        }
        if self
            .scientist_hb_inflight
            .compare_exchange(false, true, Ordering::AcqRel, Ordering::Relaxed)
            .is_err()
        {
            return;
        }

        let me = Arc::clone(self);
        tokio::spawn(async move {
            let cfg = me.cfg.lock().unwrap().clone();
            let host = me.hw.hostname.clone();
            let api = cfg.cloud_api.clone();
            let engine_port = me.engine.port();
            let active_model_id = me.engine.active_model_id();

            let outcome = tokio::task::spawn_blocking(move || {
                let agents = scan_local_agents();
                let loaded_models = probe_loaded_engine_models(engine_port, active_model_id);
                let heartbeats = build_scientist_heartbeats(&host, &agents, &loaded_models);
                if heartbeats.is_empty() {
                    return HeartbeatOutcome::Delivered;
                }
                post_all_scientist_heartbeats(&api, &token, &heartbeats)
            })
            .await;

            if matches!(outcome, Ok(HeartbeatOutcome::Unsupported)) {
                me.scientist_hb_404_until.store(
                    now_secs().saturating_add(UNSUPPORTED_BACKOFF_SECS),
                    Ordering::Relaxed,
                );
            }
            me.scientist_hb_inflight.store(false, Ordering::Release);
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{Read, Write};
    use std::net::TcpListener;

    #[test]
    fn parses_ps_etime_formats() {
        assert_eq!(parse_etime_secs("00:42"), Some(42));
        assert_eq!(parse_etime_secs("44:06"), Some(44 * 60 + 6));
        assert_eq!(parse_etime_secs("02:30:46"), Some(2 * 3600 + 30 * 60 + 46));
        assert_eq!(
            parse_etime_secs("02-03:44:02"),
            Some(2 * 86_400 + 3 * 3600 + 44 * 60 + 2)
        );
        assert_eq!(parse_etime_secs(""), None);
    }

    #[test]
    fn classifies_scientist_processes_without_false_positives_or_prompt_leakage() {
        let tmp = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(tmp.path().join(".claude")).unwrap();
        std::fs::create_dir_all(tmp.path().join(".codex")).unwrap();
        std::fs::write(
            tmp.path().join(".claude/settings.json"),
            r#"{"model":"claude-opus-4-6[1m]"}"#,
        )
        .unwrap();
        std::fs::write(
            tmp.path().join(".codex/config.toml"),
            "model = \"gpt-6.2-astra\"\n",
        )
        .unwrap();

        let ps = "\
 5879 29:30 /bin/zsh /bin/zsh /private/tmp/claude-501/s/cargo.sh
 4784 30:25 codex-code-mode-host /opt/homebrew/bin/codex-code-mode-host --listen
77895 02-03:44:02 /Users/z/.codex/skydive/Skydive /Users/z/.codex/skydive/Skydive
89622 44:06 codex codex --dangerously-bypass-hook-trust secret-prompt-must-never-appear
89758 44:03 agy agy --model gemini-2.5-pro --prompt TOP_SECRET_PROMPT
89925 43:52 claude claude --dangerously-skip-permissions
90100 01:02:03 hanzo hanzo dev --model zen7-35b-a3b
90200 00:15 node node /usr/local/lib/node_modules/@anthropic-ai/claude-code/cli.js
";
        let samples = parse_ps_output(ps, 99999, Some(tmp.path()));
        assert_eq!(samples.len(), 5, "samples: {samples:?}");
        assert_eq!(samples[0].harness, "codex");
        assert_eq!(samples[0].model.as_deref(), Some("gpt-6.2-astra"));
        assert_eq!(samples[0].pid, 89622);
        assert_eq!(samples[0].age_s, 44 * 60 + 6);

        assert_eq!(samples[1].harness, "antigravity");
        assert_eq!(samples[1].model.as_deref(), Some("gemini-2.5-pro"));
        assert_eq!(samples[1].pid, 89758);

        assert_eq!(samples[2].harness, "claude-code");
        assert_eq!(samples[2].model.as_deref(), Some("claude-opus-4-6"));
        assert_eq!(samples[2].pid, 89925);

        assert_eq!(samples[3].harness, "hanzo-dev");
        assert_eq!(samples[3].model.as_deref(), Some("zen7-35b-a3b"));

        assert_eq!(samples[4].harness, "claude-code");

        let serialized = serde_json::to_string(&samples).unwrap();
        assert!(!serialized.contains("TOP_SECRET_PROMPT"));
        assert!(!serialized.contains("secret-prompt-must-never-appear"));
    }

    #[test]
    fn lsof_cwd_parser_emits_basename_only() {
        let raw = "p89622\nfcwd\nn/Users/z/work/hanzo/cli\np89925\nfcwd\nn/Users/z/work/afterlife\n";
        let map = parse_lsof_cwd_output(raw);
        assert_eq!(map.get(&89622).map(String::as_str), Some("cli"));
        assert_eq!(map.get(&89925).map(String::as_str), Some("afterlife"));
        for v in map.values() {
            assert!(!v.contains('/'), "cwd must never leak full path: {v}");
        }
    }

    #[test]
    fn posts_scientist_heartbeats_matching_cloud_contract_and_short_circuits_on_404() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let server = std::thread::spawn(move || {
            let mut seen_paths = Vec::new();
            // 2 requests for Delivered batch (agent + engine), then 1 request for 404 short-circuit.
            for status in ["200 OK", "200 OK", "404 Not Found"] {
                let (mut stream, _) = listener.accept().unwrap();
                let mut buf = [0u8; 4096];
                let n = stream.read(&mut buf).unwrap();
                let req = String::from_utf8_lossy(&buf[..n]).to_string();
                let first_line = req.lines().next().unwrap_or("").to_string();
                seen_paths.push((first_line, req));
                let resp = format!(
                    "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{{}}"
                );
                stream.write_all(resp.as_bytes()).unwrap();
            }
            seen_paths
        });

        let agents = vec![LocalAgentSample {
            harness: "claude-code".into(),
            model: Some("claude-opus-4-6".into()),
            cwd: Some("cli".into()),
            pid: 89925,
            age_s: 120,
        }];
        let loaded = vec!["mlx-community/Qwen3-4B-Instruct-2507-4bit".into()];
        let hbs = build_scientist_heartbeats("ra", &agents, &loaded);
        assert_eq!(hbs.len(), 2);
        assert_eq!(hbs[0].agent_id, "claude-code:89925");
        assert_eq!(hbs[1].agent_id, "hanzod:engine");

        let api = format!("http://{addr}");
        assert_eq!(
            post_all_scientist_heartbeats(&api, "test-tok", &hbs),
            HeartbeatOutcome::Delivered
        );
        // Second call hits 404 on first record and short-circuits (does NOT send 2nd record).
        assert_eq!(
            post_all_scientist_heartbeats(&api, "test-tok", &hbs),
            HeartbeatOutcome::Unsupported
        );

        let seen = server.join().unwrap();
        assert_eq!(seen.len(), 3);
        assert!(seen[0]
            .0
            .starts_with("POST /v1/research/scientists/heartbeat HTTP/1.1"));
        assert!(seen[0].1.contains("\"agent_id\":\"claude-code:89925\""));
        assert!(seen[0].1.contains("\"harness\":\"claude-code\""));
        assert!(seen[1].1.contains("\"agent_id\":\"hanzod:engine\""));
        assert!(seen[1]
            .1
            .contains("\"mlx-community/Qwen3-4B-Instruct-2507-4bit\""));
    }
}
