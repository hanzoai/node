// Copyright (C) 2026, Hanzo AI, Inc. All rights reserved.
// SPDX-License-Identifier: BSD-3-Clause-Eco

//! Outbound-only Zero-Trust (`zt`) fabric supervisor for `hanzod`.
//!
//! Instead of binding wildcard LAN/WAN ports (`0.0.0.0:3691`, `0.0.0.0:19640`)
//! or opening ad-hoc direct relays, `hanzod` binds loopback (`127.0.0.1`) only
//! and lets `zt tunnel host` maintain an outbound-only authenticated mTLS
//! tunnel to the Hanzo ZT fabric (`https://zt-api.hanzo.ai`).
//!
//! Activation:
//! - Opt-in via `HANZOD_ZT=1|true|on|yes` or `hanzod.json` `zt.enabled == true`
//!   (explicitly disabled if `HANZOD_ZT=0|false|off|no` or `zt.enabled == false`).
//! - Resolves `zt` binary (`HANZO_ZT_BIN`, `PATH`, `~/.local/bin/zt`, `~/.hanzo/bin/zt`)
//!   and token command (`HANZOD_ZT_TOKEN_COMMAND`, `HANZO_TOKEN_COMMAND`, or
//!   executable `~/.hanzo/link/token`).

use crate::paths;
use crate::pins::Pins;
use crate::proc;
use serde::Deserialize;
use serde_json::{json, Value};
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::Duration;
use tokio::sync::Notify;

pub const DEFAULT_CONTROLLER: &str = "https://zt-api.hanzo.ai";
const FIRST_BACKOFF: Duration = Duration::from_secs(2);
const MAX_BACKOFF: Duration = Duration::from_secs(60);

#[derive(Debug, Default, Deserialize)]
struct ZtSection {
    enabled: Option<bool>,
    controller: Option<String>,
    bin: Option<PathBuf>,
    token_command: Option<String>,
    proxies: Option<Vec<String>>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ZtConfig {
    pub controller: String,
    pub bin: PathBuf,
    pub token_command: String,
    pub proxies: Vec<String>,
}

#[derive(Debug, Clone)]
struct ZtRuntimeStatus {
    status: String,
    mode: String,
    controller: String,
    bin: String,
    pid: Option<u32>,
    restarts: u64,
    proxies: Vec<String>,
    last_error: Option<String>,
}

static STATUS: OnceLock<Mutex<ZtRuntimeStatus>> = OnceLock::new();

fn status_cell() -> &'static Mutex<ZtRuntimeStatus> {
    STATUS.get_or_init(|| {
        Mutex::new(ZtRuntimeStatus {
            status: "disabled".into(),
            mode: "host".into(),
            controller: DEFAULT_CONTROLLER.into(),
            bin: String::new(),
            pid: None,
            restarts: 0,
            proxies: Vec::new(),
            last_error: None,
        })
    })
}

fn set_status(f: impl FnOnce(&mut ZtRuntimeStatus)) {
    if let Ok(mut g) = status_cell().lock() {
        f(&mut g);
    }
}

pub fn status_json() -> Value {
    let g = status_cell().lock().unwrap_or_else(|e| e.into_inner());
    json!({
        "status": g.status,
        "mode": g.mode,
        "controller": g.controller,
        "bin": g.bin,
        "pid": g.pid,
        "restarts": g.restarts,
        "proxies": g.proxies,
        "last_error": g.last_error,
    })
}

/// Build the argv passed to `zt` for outbound-only host mode.
pub fn host_args(controller: &str, token_command: &str) -> Vec<String> {
    vec![
        "tunnel".into(),
        "host".into(),
        "--controller".into(),
        controller.into(),
        "--token-command".into(),
        token_command.into(),
    ]
}

/// Build the argv passed to `zt`:
/// - when `proxies` is empty: `zt tunnel host ...`
/// - when `proxies` is non-empty: `zt tunnel proxy --bind 127.0.0.1 ... <service:port...>`
///   which simultaneously hosts bindable services and exposes dialed peer services
///   strictly on loopback (`127.0.0.1`) so macOS Local Network Privacy is never triggered.
pub fn tunnel_args(cfg: &ZtConfig) -> Vec<String> {
    if cfg.proxies.is_empty() {
        return host_args(&cfg.controller, &cfg.token_command);
    }
    let mut args = vec![
        "tunnel".into(),
        "proxy".into(),
        "--bind".into(),
        "127.0.0.1".into(),
        "--controller".into(),
        cfg.controller.clone(),
        "--token-command".into(),
        cfg.token_command.clone(),
    ];
    args.extend(cfg.proxies.iter().cloned());
    args
}

fn env_enabled(var: Option<&str>) -> Option<bool> {
    var.and_then(|v| match v.trim().to_ascii_lowercase().as_str() {
        "1" | "true" | "on" | "yes" => Some(true),
        "0" | "false" | "off" | "no" => Some(false),
        _ => None,
    })
}

fn is_executable_file(p: &Path) -> bool {
    if !p.is_file() {
        return false;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::metadata(p)
            .map(|m| m.permissions().mode() & 0o111 != 0)
            .unwrap_or(false)
    }
    #[cfg(not(unix))]
    {
        true
    }
}

fn resolve_zt_bin(configured: Option<&Path>, env_bin: Option<&str>, home: Option<&Path>) -> Option<PathBuf> {
    if let Some(p) = env_bin.filter(|s| !s.trim().is_empty()).map(PathBuf::from) {
        if is_executable_file(&p) {
            return Some(p);
        }
    }
    if let Some(p) = configured {
        if is_executable_file(p) {
            return Some(p.to_path_buf());
        }
    }
    let names: &[&str] = if cfg!(windows) {
        &["hanzo-zt.exe", "hanzozt.exe", "zt.exe"]
    } else {
        &["hanzo-zt", "hanzozt", "zt"]
    };
    if let Ok(path_var) = std::env::var("PATH") {
        for name in names {
            for dir in std::env::split_paths(&path_var) {
                let cand = dir.join(name);
                if is_executable_file(&cand) {
                    return Some(cand);
                }
            }
        }
    }
    if let Some(h) = home {
        for name in names {
            for rel in [".local/bin", ".hanzo/bin"] {
                let cand = h.join(rel).join(name);
                if is_executable_file(&cand) {
                    return Some(cand);
                }
            }
        }
    }
    None
}

fn resolve_token_command(
    configured: Option<&str>,
    env_zt_cmd: Option<&str>,
    env_hanzo_cmd: Option<&str>,
    home: Option<&Path>,
) -> Option<String> {
    for cand in [env_zt_cmd, configured, env_hanzo_cmd] {
        if let Some(s) = cand.map(str::trim).filter(|s| !s.is_empty()) {
            return Some(s.to_string());
        }
    }
    if let Some(h) = home {
        let default_token = h.join(".hanzo/link/token");
        if is_executable_file(&default_token) {
            if let Some(s) = default_token.to_str() {
                if !s.contains(char::is_whitespace) {
                    return Some(s.to_string());
                }
            }
        }
    }
    None
}

fn parse_proxies(env_proxies: Option<&str>, cfg_proxies: Option<&[String]>) -> Vec<String> {
    let mut out = Vec::new();
    if let Some(raw) = env_proxies {
        for item in raw.split([',', ' ', ';', '\n', '\t']) {
            let s = item.trim();
            if !s.is_empty() && s.contains(':') && !out.iter().any(|x| x == s) {
                out.push(s.to_string());
            }
        }
    }
    if let Some(list) = cfg_proxies {
        for item in list {
            let s = item.trim();
            if !s.is_empty() && s.contains(':') && !out.iter().any(|x| x == s) {
                out.push(s.to_string());
            }
        }
    }
    out
}

/// Resolve ZT fabric config from `hanzod.json` and environment variables.
pub fn resolve_config(root_cfg: &Value) -> Option<ZtConfig> {
    let env_flag = std::env::var("HANZOD_ZT").ok();
    let env_ctrl = std::env::var("HANZOD_ZT_CONTROLLER").ok();
    let env_bin = std::env::var("HANZO_ZT_BIN").ok();
    let env_zt_cmd = std::env::var("HANZOD_ZT_TOKEN_COMMAND").ok();
    let env_hanzo_cmd = std::env::var("HANZO_TOKEN_COMMAND").ok();
    let env_proxies = std::env::var("HANZOD_ZT_PROXIES").ok();
    let home = dirs::home_dir();
    resolve_config_with(
        root_cfg,
        env_flag.as_deref(),
        env_ctrl.as_deref(),
        env_bin.as_deref(),
        env_zt_cmd.as_deref(),
        env_hanzo_cmd.as_deref(),
        env_proxies.as_deref(),
        home.as_deref(),
    )
}

fn resolve_config_with(
    root_cfg: &Value,
    env_flag: Option<&str>,
    env_ctrl: Option<&str>,
    env_bin: Option<&str>,
    env_zt_cmd: Option<&str>,
    env_hanzo_cmd: Option<&str>,
    env_proxies: Option<&str>,
    home: Option<&Path>,
) -> Option<ZtConfig> {
    let section: ZtSection = root_cfg
        .get("zt")
        .and_then(|v| serde_json::from_value(v.clone()).ok())
        .unwrap_or_default();

    let explicit = env_enabled(env_flag).or(section.enabled);
    if explicit == Some(false) {
        return None;
    }

    let bin = resolve_zt_bin(section.bin.as_deref(), env_bin, home)?;
    let token_command = resolve_token_command(
        section.token_command.as_deref(),
        env_zt_cmd,
        env_hanzo_cmd,
        home,
    )?;
    // Zero-env auto-discovery: if neither explicitly enabled nor disabled, activate
    // automatically when both the ZT binary and a local link token exist.
    if explicit.is_none() && home.is_none() {
        return None;
    }
    let controller = env_ctrl
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .or_else(|| section.controller.as_deref().map(str::trim).filter(|s| !s.is_empty()))
        .unwrap_or(DEFAULT_CONTROLLER)
        .trim_end_matches('/')
        .to_string();
    let proxies = parse_proxies(env_proxies, section.proxies.as_deref());

    Some(ZtConfig {
        controller,
        bin,
        token_command,
        proxies,
    })
}

pub struct ZtHandle {
    stopped: Arc<AtomicBool>,
    wake: Arc<Notify>,
    task: tokio::task::JoinHandle<()>,
}

impl ZtHandle {
    pub async fn shutdown(self) {
        self.stopped.store(true, Ordering::SeqCst);
        self.wake.notify_waiters();
        let _ = tokio::time::timeout(Duration::from_secs(4), self.task).await;
    }
}

/// Verify `bin` against the pinned `hanzo-zt` sha256 table (`daemon/pins.json`
/// plus user-owned `<data>/hanzo/pins.json`). Refuses tampered or floating
/// binaries unless `HANZOD_ZT_ALLOW_UNPINNED=1` is explicitly set for local dev.
pub fn verify_zt_pin(bin: &Path) -> Result<(), String> {
    verify_zt_pin_with(bin, &Pins::load(&paths::data().join("pins.json")), std::env::var("HANZOD_ZT_ALLOW_UNPINNED").ok().as_deref())
}

fn verify_zt_pin_with(bin: &Path, pins: &Pins, allow_unpinned: Option<&str>) -> Result<(), String> {
    if env_enabled(allow_unpinned).unwrap_or(false) {
        return Ok(());
    }
    pins.verify("hanzo-zt", bin)
        .or_else(|err| pins.verify("hanzo-zt-slim", bin).map_err(|_| err))
}

/// Spawn the outbound-only `zt` supervisor (`tunnel host` or loopback
/// `tunnel proxy --bind 127.0.0.1`) after verifying its pinned sha256 digest.
pub fn maybe_spawn(root_cfg: &Value) -> Option<ZtHandle> {
    let cfg = resolve_config(root_cfg)?;
    if let Err(err) = verify_zt_pin(&cfg.bin) {
        set_status(|s| {
            s.status = "refused".into();
            s.controller = cfg.controller.clone();
            s.bin = cfg.bin.display().to_string();
            s.pid = None;
            s.last_error = Some(err.clone());
        });
        eprintln!("hanzod: refusing unpinned hanzo-zt binary {}: {err}", cfg.bin.display());
        return None;
    }
    let stopped = Arc::new(AtomicBool::new(false));
    let wake = Arc::new(Notify::new());
    let stopped_bg = Arc::clone(&stopped);
    let wake_bg = Arc::clone(&wake);

    let mode = if cfg.proxies.is_empty() { "host" } else { "proxy+host" };
    set_status(|s| {
        s.status = "starting".into();
        s.mode = mode.into();
        s.controller = cfg.controller.clone();
        s.bin = cfg.bin.display().to_string();
        s.pid = None;
        s.proxies = cfg.proxies.clone();
        s.last_error = None;
    });

    let task = tokio::spawn(async move {
        let mut backoff = FIRST_BACKOFF;
        let args = tunnel_args(&cfg);

        while !stopped_bg.load(Ordering::Relaxed) {
            let mut cmd = proc::bg_tokio_cmd(&cfg.bin);
            cmd.args(&args).stdin(Stdio::null()).kill_on_drop(true);
            let log_path = paths::data().join("zt.log");
            if let Ok(f) = std::fs::OpenOptions::new().create(true).append(true).open(&log_path) {
                if let Ok(f2) = f.try_clone() {
                    cmd.stdout(Stdio::from(f)).stderr(Stdio::from(f2));
                }
            } else {
                cmd.stdout(Stdio::null()).stderr(Stdio::null());
            }

            match cmd.spawn() {
                Ok(mut child) => {
                    let pid = child.id();
                    set_status(|s| {
                        s.status = "running".into();
                        s.pid = pid;
                        s.last_error = None;
                    });
                    eprintln!(
                        "hanzod: zt fabric tunnel host started (pid={:?}, controller={})",
                        pid, cfg.controller
                    );
                    let started_at = std::time::Instant::now();
                    tokio::select! {
                        status = child.wait() => {
                            let msg = match status {
                                Ok(st) => format!("exited with {st}"),
                                Err(e) => format!("wait error: {e}"),
                            };
                            if started_at.elapsed() >= Duration::from_secs(30) {
                                backoff = FIRST_BACKOFF;
                            }
                            set_status(|s| {
                                s.status = "reconnecting".into();
                                s.pid = None;
                                s.restarts = s.restarts.saturating_add(1);
                                s.last_error = Some(msg.clone());
                            });
                            proc::rate_limited_eprintln("zt.exit", &format!("hanzod: zt tunnel host {msg}; retrying in {}s", backoff.as_secs()));
                        }
                        _ = wake_bg.notified() => {
                            let _ = child.kill().await;
                            let _ = child.wait().await;
                            break;
                        }
                    }
                }
                Err(e) => {
                    let msg = format!("spawn failed: {e}");
                    set_status(|s| {
                        s.status = "error".into();
                        s.pid = None;
                        s.restarts = s.restarts.saturating_add(1);
                        s.last_error = Some(msg.clone());
                    });
                    proc::rate_limited_eprintln("zt.spawn", &format!("hanzod: zt tunnel host {msg}"));
                }
            }

            if stopped_bg.load(Ordering::Relaxed) {
                break;
            }
            tokio::select! {
                _ = wake_bg.notified() => break,
                _ = tokio::time::sleep(backoff) => {}
            }
            backoff = (backoff * 2).min(MAX_BACKOFF);
        }

        set_status(|s| {
            s.status = "stopped".into();
            s.pid = None;
        });
    });

    Some(ZtHandle { stopped, wake, task })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn host_args_target_zt_controller_in_host_mode() {
        assert_eq!(
            host_args("https://zt-api.hanzo.ai", "/Users/a/.hanzo/link/token"),
            vec![
                "tunnel",
                "host",
                "--controller",
                "https://zt-api.hanzo.ai",
                "--token-command",
                "/Users/a/.hanzo/link/token",
            ]
        );
    }

    #[test]
    fn disabled_in_config_or_env_never_resolves() {
        let dir = tempfile::tempdir().unwrap();
        let fake_bin = dir.path().join("zt");
        std::fs::write(&fake_bin, "#!/bin/sh\n").unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&fake_bin, std::fs::Permissions::from_mode(0o755)).unwrap();
        }

        let disabled_cfg = json!({
            "zt": {
                "enabled": false,
                "bin": fake_bin,
                "token_command": "/bin/echo tok"
            }
        });
        assert_eq!(
            resolve_config_with(&disabled_cfg, None, None, None, None, None, None, Some(dir.path())),
            None
        );

        let enabled_cfg = json!({
            "zt": {
                "enabled": true,
                "bin": fake_bin,
                "token_command": "/bin/echo tok",
                "proxies": ["chain-evo-0.hanzo:29640"]
            }
        });
        assert_eq!(
            resolve_config_with(&enabled_cfg, Some("0"), None, None, None, None, None, Some(dir.path())),
            None
        );
        let resolved =
            resolve_config_with(&enabled_cfg, None, None, None, None, None, Some("chain-dgx-0.hanzo:29650"), Some(dir.path()))
                .expect("resolves when bin and token command exist");
        assert_eq!(resolved.controller, DEFAULT_CONTROLLER);
        assert_eq!(resolved.token_command, "/bin/echo tok");
        assert_eq!(resolved.proxies, vec!["chain-dgx-0.hanzo:29650", "chain-evo-0.hanzo:29640"]);
        assert_eq!(
            tunnel_args(&resolved),
            vec![
                "tunnel",
                "proxy",
                "--bind",
                "127.0.0.1",
                "--controller",
                DEFAULT_CONTROLLER,
                "--token-command",
                "/bin/echo tok",
                "chain-dgx-0.hanzo:29650",
                "chain-evo-0.hanzo:29640",
            ]
        );
    }

    #[test]
    fn status_json_has_expected_fields() {
        let v = status_json();
        assert_eq!(v["mode"], "host");
        assert!(v.get("status").is_some());
        assert!(v.get("controller").is_some());
    }

    #[test]
    fn zt_pin_verification_accepts_matching_digest_and_rejects_tampered_binary() {
        let dir = tempfile::tempdir().unwrap();
        let bin = dir.path().join("hanzo-zt");
        std::fs::write(&bin, b"legit-hanzo-zt-binary").unwrap();
        let digest = crate::pins::sha256_file(&bin).unwrap();
        let target = crate::pins::target();
        let pins = Pins::of(
            &format!(r#"{{"programs":{{"hanzo-zt":{{"{target}":"{digest}"}}}}}}"#),
            "{}",
        );
        assert!(verify_zt_pin_with(&bin, &pins, None).is_ok());

        // Tamper binary: must be refused unless explicitly overridden.
        std::fs::write(&bin, b"tampered-binary").unwrap();
        assert!(verify_zt_pin_with(&bin, &pins, None).is_err());
        assert!(verify_zt_pin_with(&bin, &pins, Some("1")).is_ok());
    }

    #[test]
    fn auto_discovers_zt_when_bin_and_token_exist_without_env() {
        let dir = tempfile::tempdir().unwrap();
        let bin_dir = dir.path().join(".local/bin");
        let link_dir = dir.path().join(".hanzo/link");
        std::fs::create_dir_all(&bin_dir).unwrap();
        std::fs::create_dir_all(&link_dir).unwrap();
        let fake_bin = bin_dir.join("hanzo-zt");
        let fake_tok = link_dir.join("token");
        std::fs::write(&fake_bin, "#!/bin/sh\n").unwrap();
        std::fs::write(&fake_tok, "#!/bin/sh\necho tok\n").unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&fake_bin, std::fs::Permissions::from_mode(0o755)).unwrap();
            std::fs::set_permissions(&fake_tok, std::fs::Permissions::from_mode(0o755)).unwrap();
        }
        let cfg = resolve_config_with(&json!({}), None, None, None, None, None, None, Some(dir.path()))
            .expect("zt auto-discovers without HANZOD_ZT env");
        assert_eq!(cfg.token_command, fake_tok.to_str().unwrap());
    }
}
