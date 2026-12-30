// Copyright (C) 2026, Hanzo AI, Inc. All rights reserved.
// SPDX-License-Identifier: BSD-3-Clause-Eco

//! Outbound-only Zero-Trust (`zt`) fabric supervisor for `hanzod`.
//!
//! Instead of binding wildcard LAN/WAN ports (`0.0.0.0:3691`, `0.0.0.0:19640`)
//! or opening host firewall ports for consensus peers, `hanzod` binds loopback
//! (`127.0.0.1`) and lets `zt tunnel` maintain an outbound-only authenticated
//! mTLS tunnel to Hanzo's cloud-native ZT fabric (`https://api.hanzo.ai/v1/zt`).
//!
//! Activation:
//! - Opt-in via `HANZOD_ZT=1|true|on|yes` or `hanzod.json` `zt.enabled == true`
//!   (explicitly disabled if `HANZOD_ZT=0|false|off|no` or `zt.enabled == false`).
//! - Resolves `zt` binary (`HANZO_ZT_BIN`, `PATH`, `~/.local/bin/zt`, `~/.hanzo/bin/zt`)
//!   and token command (`HANZOD_ZT_TOKEN_COMMAND`, `HANZO_TOKEN_COMMAND`, or
//!   executable `~/.hanzo/link/token`).
//! - Optional `HANZOD_ZT_CONSENSUS_PEERS=evo,dgx,van,isis,ra` expands deterministic
//!   loopback proxy bindings (`127.0.0.1`) for Quasar HA (`:22380+s`), Quasar ZAP
//!   (`:29180+s`), 9-chain RPC (`:29630+s`), and 9-chain mesh (`:29640+s*10+k`).

use crate::paths;
use crate::pins::Pins;
use crate::proc;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4};
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::Duration;
use tokio::sync::Notify;

pub const DEFAULT_CONTROLLER: &str = "https://api.hanzo.ai/v1/zt";
pub const DEFAULT_ZT_ORG: &str = "hanzo";
pub const DEFAULT_SOCKS_ADDR: &str = "127.0.0.1:1085";
pub const DEFAULT_GIT_PROXY: &str = "git.hanzo:2224";
pub const QUASAR_PEER_PORT_BASE: u16 = 22380;
pub const QUASAR_ZAP_PORT_BASE: u16 = 29180;
pub const CHAIN_RPC_PORT_BASE: u16 = 29630;
pub const CHAIN_MESH_PORT_BASE: u16 = 29640;
pub const CHAIN_SLOT_COUNT: u16 = 9;
pub const CHAIN_MESH_STRIDE: u16 = 10;
const FIRST_BACKOFF: Duration = Duration::from_secs(2);
const MAX_BACKOFF: Duration = Duration::from_secs(60);

#[derive(Debug, Default, Deserialize)]
struct ZtSection {
    enabled: Option<bool>,
    controller: Option<String>,
    bin: Option<PathBuf>,
    token_command: Option<String>,
    proxies: Option<Vec<String>>,
    socks: Option<Value>,
    git_proxy: Option<bool>,
    dial_only: Option<bool>,
    host: Option<bool>,
    org: Option<String>,
    node: Option<String>,
    consensus_peers: Option<Vec<String>>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ZtConfig {
    pub controller: String,
    pub bin: PathBuf,
    pub token_command: String,
    pub proxies: Vec<String>,
    pub socks_addr: Option<String>,
    pub dial_only: bool,
    pub host: bool,
    pub consensus_peers: Vec<String>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ZtTraySummary {
    pub status: String,
    pub paused: bool,
    pub socks_addr: Option<String>,
    pub git_proxy: bool,
    pub proxy_count: usize,
    pub pid: Option<u32>,
    pub last_error: Option<String>,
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
    socks_addr: Option<String>,
    dial_only: bool,
    consensus_peers: Vec<String>,
    last_error: Option<String>,
}

static STATUS: OnceLock<Mutex<ZtRuntimeStatus>> = OnceLock::new();
static PAUSED: AtomicBool = AtomicBool::new(false);
static RECONNECT_GEN: AtomicU64 = AtomicU64::new(0);
static CONTROL_NOTIFY: OnceLock<Arc<Notify>> = OnceLock::new();
static REFRESH_NOTIFY: OnceLock<Mutex<Option<Arc<Notify>>>> = OnceLock::new();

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
            socks_addr: None,
            dial_only: false,
            consensus_peers: Vec::new(),
            last_error: None,
        })
    })
}

fn control_notify() -> Arc<Notify> {
    CONTROL_NOTIFY.get_or_init(|| Arc::new(Notify::new())).clone()
}

fn refresh_cell() -> &'static Mutex<Option<Arc<Notify>>> {
    REFRESH_NOTIFY.get_or_init(|| Mutex::new(None))
}

fn notify_refresh() {
    let notify = refresh_cell().lock().ok().and_then(|g| g.clone());
    if let Some(n) = notify {
        n.notify_one();
    }
}

/// Register a `StateBus` refresh notifier woken whenever ZT status changes.
pub fn set_refresh_notify(notify: Arc<Notify>) {
    if let Ok(mut g) = refresh_cell().lock() {
        *g = Some(notify);
    }
}

fn set_status(f: impl FnOnce(&mut ZtRuntimeStatus)) {
    if let Ok(mut g) = status_cell().lock() {
        f(&mut g);
    }
}

fn has_git_proxy(proxies: &[String]) -> bool {
    proxies
        .iter()
        .any(|p| p == DEFAULT_GIT_PROXY || p.starts_with("git.hanzo:"))
}

/// Returns whether the unified Hanzo Link ZT supervisor is currently paused/disconnected.
pub fn is_paused() -> bool {
    PAUSED.load(Ordering::Acquire)
}

/// Pause (`true`, disconnecting the `zt` child) or resume (`false`, connecting
/// immediately) the supervised Hanzo Link ZT tunnel, waking both the supervisor
/// loop and any attached `StateBus` / tray subscribers.
pub fn set_paused(paused: bool) {
    let prev = PAUSED.swap(paused, Ordering::SeqCst);
    set_status(|s| {
        if paused {
            if s.status != "disabled" && s.status != "refused" {
                s.status = "disconnected".into();
                s.pid = None;
            }
        } else if s.status == "disconnected" {
            s.status = "connecting".into();
            s.last_error = None;
        }
    });
    if prev != paused || paused {
        control_notify().notify_waiters();
    }
    notify_refresh();
}

/// Request an immediate clean restart of the supervised Hanzo Link ZT tunnel
/// (resuming if paused and resetting backoff).
pub fn reconnect() {
    PAUSED.store(false, Ordering::SeqCst);
    RECONNECT_GEN.fetch_add(1, Ordering::SeqCst);
    set_status(|s| {
        if s.status != "disabled" && s.status != "refused" {
            s.status = "reconnecting".into();
            s.last_error = None;
        }
    });
    control_notify().notify_waiters();
    notify_refresh();
}

/// Compact summary of the supervised Hanzo Link ZT tunnel for the native tray
/// and `StateBus` snapshots.
pub fn tray_summary() -> ZtTraySummary {
    let g = status_cell().lock().unwrap_or_else(|e| e.into_inner());
    ZtTraySummary {
        status: g.status.clone(),
        paused: is_paused(),
        socks_addr: g.socks_addr.clone(),
        git_proxy: has_git_proxy(&g.proxies),
        proxy_count: g.proxies.len(),
        pid: g.pid,
        last_error: g.last_error.clone(),
    }
}

pub fn status_json() -> Value {
    let g = status_cell().lock().unwrap_or_else(|e| e.into_inner());
    json!({
        "status": g.status,
        "mode": g.mode,
        "paused": is_paused(),
        "socks_addr": g.socks_addr,
        "controller": g.controller,
        "bin": g.bin,
        "pid": g.pid,
        "restarts": g.restarts,
        "proxies": g.proxies,
        "dial_only": g.dial_only,
        "consensus_peers": g.consensus_peers,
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

fn mode_label(cfg: &ZtConfig) -> &'static str {
    if cfg.proxies.is_empty() && cfg.socks_addr.is_none() && cfg.host && !cfg.dial_only {
        "host"
    } else if (cfg.proxies.is_empty() && !cfg.host) || cfg.dial_only {
        "dial-only"
    } else {
        "proxy+host"
    }
}

/// Build the argv passed to `zt`:
/// - when `proxies` is empty, `socks_addr` is `None`, and `host` is explicitly true
///   (without `dial_only`): `zt tunnel host ...` for dedicated bare-metal service hosting.
/// - otherwise: `zt tunnel proxy --bind 127.0.0.1 [--socks <addr>] [--dial-only] ... <service:port...>`
///   unifying SOCKS5 (`*.zt`), `git.hanzo:2224` (`git.zt`), consensus proxies, and
///   authorized hosted services in one loopback-bound process.
pub fn tunnel_args(cfg: &ZtConfig) -> Vec<String> {
    if cfg.proxies.is_empty() && cfg.socks_addr.is_none() && cfg.host && !cfg.dial_only {
        return host_args(&cfg.controller, &cfg.token_command);
    }
    let mut args = vec![
        "tunnel".into(),
        "proxy".into(),
        "--bind".into(),
        "127.0.0.1".into(),
    ];
    if let Some(socks) = cfg
        .socks_addr
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        args.push("--socks".into());
        args.push(socks.into());
    }
    if (cfg.proxies.is_empty() && !cfg.host) || cfg.dial_only {
        args.push("--dial-only".into());
    }
    args.extend([
        "--controller".into(),
        cfg.controller.clone(),
        "--token-command".into(),
        cfg.token_command.clone(),
    ]);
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

fn parse_socks_str(raw: Option<&str>) -> Option<Option<String>> {
    let s = raw?.trim();
    if s.is_empty() {
        return None;
    }
    match s.to_ascii_lowercase().as_str() {
        "0" | "off" | "none" | "false" | "no" => Some(None),
        "1" | "on" | "true" | "yes" => Some(Some(DEFAULT_SOCKS_ADDR.to_string())),
        _ => Some(Some(s.to_string())),
    }
}

fn parse_socks_value(val: Option<&Value>) -> Option<Option<String>> {
    match val? {
        Value::Bool(false) => Some(None),
        Value::Bool(true) => Some(Some(DEFAULT_SOCKS_ADDR.to_string())),
        Value::String(s) => parse_socks_str(Some(s)),
        Value::Null => None,
        _ => None,
    }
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

/// Parse an ordered committee peer list (e.g. `evo,dgx,van,isis,ra`),
/// preserving seat index order and deduplicating case-insensitively.
pub fn parse_consensus_peers(env_peers: Option<&str>, cfg_peers: Option<&[String]>) -> Vec<String> {
    let mut out = Vec::new();
    let push = |out: &mut Vec<String>, raw: &str| {
        let name = raw.trim().to_ascii_lowercase();
        if !name.is_empty() && !out.iter().any(|x| x == &name) {
            out.push(name);
        }
    };
    if let Some(raw) = env_peers {
        for item in raw.split([',', ' ', ';', '\n', '\t']) {
            push(&mut out, item);
        }
    }
    if out.is_empty() {
        if let Some(list) = cfg_peers {
            for item in list {
                push(&mut out, item);
            }
        }
    }
    out
}

/// Expand deterministic ZT loopback proxy specifications (`<service>:<port>`)
/// for every remote consensus seat in `peers`:
/// - Quasar HA peer (`:2380`): `quasar-<name>.<org>:(22380 + seat)`
/// - Quasar Pure-PQ ZAP (`:9182`): `quasar-zap-<name>.<org>:(29180 + seat)`
/// - 9-chain RPC (`:19630`): `chain-rpc-<name>.<org>:(29630 + seat)`
/// - 9-chain mesh (`slot 0..9`): `chain-<name>-<slot>.<org>:(29640 + seat*10 + slot)`
pub fn consensus_proxies(peers: &[String], self_node: Option<&str>, org: &str) -> Vec<String> {
    let org = org.trim().trim_start_matches('.');
    let org = if org.is_empty() { DEFAULT_ZT_ORG } else { org };
    let self_norm = self_node
        .map(|s| s.trim().to_ascii_lowercase())
        .filter(|s| !s.is_empty());

    let mut out = Vec::new();
    for (idx, name) in peers.iter().enumerate() {
        let Ok(seat) = u16::try_from(idx) else {
            break;
        };
        if self_norm.as_deref() == Some(name.as_str()) {
            continue;
        }
        if let Some(port) = QUASAR_PEER_PORT_BASE.checked_add(seat) {
            out.push(format!("quasar-{name}.{org}:{port}"));
        }
        if let Some(port) = QUASAR_ZAP_PORT_BASE.checked_add(seat) {
            out.push(format!("quasar-zap-{name}.{org}:{port}"));
        }
        if let Some(port) = CHAIN_RPC_PORT_BASE.checked_add(seat) {
            out.push(format!("chain-rpc-{name}.{org}:{port}"));
        }
        if let Some(base) = seat
            .checked_mul(CHAIN_MESH_STRIDE)
            .and_then(|off| CHAIN_MESH_PORT_BASE.checked_add(off))
        {
            for slot in 0..CHAIN_SLOT_COUNT {
                if let Some(port) = base.checked_add(slot) {
                    out.push(format!("chain-{name}-{slot}.{org}:{port}"));
                }
            }
        }
    }
    out
}

/// Deterministic Quasar HA peer dial overrides (`(node_id, 127.0.0.1:<port>)`)
/// matching [`consensus_proxies`].
pub fn consensus_quasar_overrides(
    peers: &[String],
    self_node: Option<&str>,
) -> Vec<(String, String)> {
    let self_norm = self_node
        .map(|s| s.trim().to_ascii_lowercase())
        .filter(|s| !s.is_empty());
    let mut out = Vec::new();
    for (idx, name) in peers.iter().enumerate() {
        let Ok(seat) = u16::try_from(idx) else {
            break;
        };
        if self_norm.as_deref() == Some(name.as_str()) {
            continue;
        }
        if let Some(port) = QUASAR_PEER_PORT_BASE.checked_add(seat) {
            out.push((name.clone(), format!("127.0.0.1:{port}")));
        }
    }
    out
}

/// Read `HANZOD_ZT_CONSENSUS_PEERS` from the current process environment and
/// return deterministic loopback Quasar HA peer overrides for all remote seats.
pub fn consensus_quasar_overrides_from_env(self_node: &str) -> Vec<(String, String)> {
    let env_peers = std::env::var("HANZOD_ZT_CONSENSUS_PEERS").ok();
    let peers = parse_consensus_peers(env_peers.as_deref(), None);
    consensus_quasar_overrides(&peers, Some(self_node))
}

/// Deterministic 9-chain `MultiNode` peer base addresses aligned with
/// `committee.txt` seat ordering: remote seats map to `127.0.0.1:(29640 + seat*10)`
/// and `self_node` maps to `local_mesh`.
pub fn consensus_chain_peer_bases(
    peers: &[String],
    self_node: Option<&str>,
    local_mesh: SocketAddr,
) -> Vec<SocketAddr> {
    let self_norm = self_node
        .map(|s| s.trim().to_ascii_lowercase())
        .filter(|s| !s.is_empty());
    let mut out = Vec::with_capacity(peers.len());
    for (idx, name) in peers.iter().enumerate() {
        let Ok(seat) = u16::try_from(idx) else {
            break;
        };
        if self_norm.as_deref() == Some(name.as_str()) {
            out.push(local_mesh);
        } else if let Some(port) = seat
            .checked_mul(CHAIN_MESH_STRIDE)
            .and_then(|off| CHAIN_MESH_PORT_BASE.checked_add(off))
        {
            out.push(SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, port)));
        }
    }
    out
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
    let env_socks = std::env::var("HANZOD_ZT_SOCKS").ok();
    let env_git_proxy = std::env::var("HANZOD_ZT_GIT_PROXY").ok();
    let env_dial_only = std::env::var("HANZOD_ZT_DIAL_ONLY").ok();
    let env_host = std::env::var("HANZOD_ZT_HOST").ok();
    let env_consensus_peers = std::env::var("HANZOD_ZT_CONSENSUS_PEERS").ok();
    let env_org = std::env::var("HANZOD_ZT_ORG").ok();
    let env_node = std::env::var("HANZOD_ZT_NODE")
        .ok()
        .or_else(|| std::env::var("HANZO_HA_NODE_ID").ok())
        .or_else(|| std::env::var("HANZOD_WORKER_ID").ok())
        .or_else(|| std::env::var("HOSTNAME").ok());
    let home = dirs::home_dir();
    resolve_config_with(
        root_cfg,
        env_flag.as_deref(),
        env_ctrl.as_deref(),
        env_bin.as_deref(),
        env_zt_cmd.as_deref(),
        env_hanzo_cmd.as_deref(),
        env_proxies.as_deref(),
        env_socks.as_deref(),
        env_git_proxy.as_deref(),
        env_dial_only.as_deref(),
        env_host.as_deref(),
        env_consensus_peers.as_deref(),
        env_node.as_deref(),
        env_org.as_deref(),
        home.as_deref(),
    )
}

#[allow(clippy::too_many_arguments)]
fn resolve_config_with(
    root_cfg: &Value,
    env_flag: Option<&str>,
    env_ctrl: Option<&str>,
    env_bin: Option<&str>,
    env_zt_cmd: Option<&str>,
    env_hanzo_cmd: Option<&str>,
    env_proxies: Option<&str>,
    env_socks: Option<&str>,
    env_git_proxy: Option<&str>,
    env_dial_only: Option<&str>,
    env_host: Option<&str>,
    env_consensus_peers: Option<&str>,
    env_node: Option<&str>,
    env_org: Option<&str>,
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
    let dial_only = env_enabled(env_dial_only).or(section.dial_only).unwrap_or(false);
    let host = env_enabled(env_host).or(section.host).unwrap_or(false);
    let socks_addr = parse_socks_str(env_socks)
        .or_else(|| parse_socks_value(section.socks.as_ref()))
        .unwrap_or_else(|| Some(DEFAULT_SOCKS_ADDR.to_string()));
    let consensus_peers =
        parse_consensus_peers(env_consensus_peers, section.consensus_peers.as_deref());
    let self_node = env_node
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .or_else(|| section.node.as_deref().map(str::trim).filter(|s| !s.is_empty()));
    let org = env_org
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .or_else(|| section.org.as_deref().map(str::trim).filter(|s| !s.is_empty()))
        .unwrap_or(DEFAULT_ZT_ORG);

    let mut proxies = parse_proxies(env_proxies, section.proxies.as_deref());
    for p in consensus_proxies(&consensus_peers, self_node, org) {
        if !proxies.iter().any(|x| x == &p) {
            proxies.push(p);
        }
    }
    let git_proxy_enabled = env_enabled(env_git_proxy)
        .or(section.git_proxy)
        .unwrap_or(true);
    if git_proxy_enabled && !has_git_proxy(&proxies) {
        proxies.push(DEFAULT_GIT_PROXY.to_string());
    }

    Some(ZtConfig {
        controller,
        bin,
        token_command,
        proxies,
        socks_addr,
        dial_only,
        host,
        consensus_peers,
    })
}

/// Probe `zt tunnel proxy --help` once (with a 2s timeout) so older `zt`
/// binaries without `--socks` smoothly omit the flag instead of crash-looping.
async fn probe_socks_support(bin: &Path) -> bool {
    let mut cmd = proc::bg_tokio_cmd(bin);
    cmd.args(["tunnel", "proxy", "--help"])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true);
    let child = match cmd.spawn() {
        Ok(c) => c,
        Err(_) => return false,
    };
    match tokio::time::timeout(Duration::from_secs(2), child.wait_with_output()).await {
        Ok(Ok(out)) => {
            let stdout = String::from_utf8_lossy(&out.stdout);
            let stderr = String::from_utf8_lossy(&out.stderr);
            stdout.contains("--socks") || stderr.contains("--socks")
        }
        _ => false,
    }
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

/// Spawn the unified outbound-only `zt` supervisor (`--socks 127.0.0.1:1085` +
/// `git.hanzo:2224` + host/consensus proxies) after verifying its pinned sha256 digest.
pub fn maybe_spawn(root_cfg: &Value, refresh: Option<Arc<Notify>>) -> Option<ZtHandle> {
    if let Some(n) = refresh {
        set_refresh_notify(n);
    }
    let cfg = resolve_config(root_cfg)?;
    if let Err(err) = verify_zt_pin(&cfg.bin) {
        set_status(|s| {
            s.status = "refused".into();
            s.controller = cfg.controller.clone();
            s.bin = cfg.bin.display().to_string();
            s.pid = None;
            s.last_error = Some(err.clone());
        });
        notify_refresh();
        eprintln!("hanzod: refusing unpinned hanzo-zt binary {}: {err}", cfg.bin.display());
        return None;
    }
    let stopped = Arc::new(AtomicBool::new(false));
    let wake = Arc::new(Notify::new());
    let stopped_bg = Arc::clone(&stopped);
    let wake_bg = Arc::clone(&wake);

    let initial_mode = mode_label(&cfg);
    set_status(|s| {
        s.status = if is_paused() { "disconnected" } else { "starting" }.into();
        s.mode = initial_mode.into();
        s.controller = cfg.controller.clone();
        s.bin = cfg.bin.display().to_string();
        s.pid = None;
        s.proxies = cfg.proxies.clone();
        s.socks_addr = cfg.socks_addr.clone();
        s.dial_only = (cfg.proxies.is_empty() && !cfg.host) || cfg.dial_only;
        s.consensus_peers = cfg.consensus_peers.clone();
        s.last_error = None;
    });
    notify_refresh();

    let task = tokio::spawn(async move {
        let mut backoff = FIRST_BACKOFF;
        let ctrl = control_notify();

        let mut effective_cfg = cfg;
        if effective_cfg.socks_addr.is_some() && !probe_socks_support(&effective_cfg.bin).await {
            eprintln!(
                "hanzod: zt binary {} does not advertise --socks; omitting SOCKS5 listener",
                effective_cfg.bin.display()
            );
            effective_cfg.socks_addr = None;
            let new_mode = mode_label(&effective_cfg);
            set_status(|s| {
                s.socks_addr = None;
                s.mode = new_mode.into();
            });
            notify_refresh();
        }
        let mode = mode_label(&effective_cfg);
        let args = tunnel_args(&effective_cfg);

        while !stopped_bg.load(Ordering::SeqCst) {
            if is_paused() {
                set_status(|s| {
                    s.status = "disconnected".into();
                    s.pid = None;
                });
                notify_refresh();

                let ctrl_fut = ctrl.notified();
                tokio::pin!(ctrl_fut);
                ctrl_fut.as_mut().enable();
                let wake_fut = wake_bg.notified();
                tokio::pin!(wake_fut);
                wake_fut.as_mut().enable();

                if stopped_bg.load(Ordering::SeqCst) {
                    break;
                }
                if !is_paused() {
                    backoff = FIRST_BACKOFF;
                    continue;
                }
                tokio::select! {
                    _ = wake_fut => break,
                    _ = ctrl_fut => {
                        backoff = FIRST_BACKOFF;
                        continue;
                    }
                }
            }

            let seen_gen = RECONNECT_GEN.load(Ordering::SeqCst);
            set_status(|s| {
                s.status = "connecting".into();
                s.pid = None;
                s.last_error = None;
            });
            notify_refresh();

            let mut cmd = proc::bg_tokio_cmd(&effective_cfg.bin);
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
                    notify_refresh();
                    eprintln!(
                        "hanzod: zt fabric {mode} started (pid={:?}, controller={})",
                        pid, effective_cfg.controller
                    );
                    let started_at = std::time::Instant::now();
                    let mut immediate_retry = false;

                    loop {
                        let ctrl_fut = ctrl.notified();
                        tokio::pin!(ctrl_fut);
                        ctrl_fut.as_mut().enable();
                        let wake_fut = wake_bg.notified();
                        tokio::pin!(wake_fut);
                        wake_fut.as_mut().enable();

                        if stopped_bg.load(Ordering::SeqCst) {
                            crate::proc::terminate(&mut child, Duration::from_secs(2)).await;
                            break;
                        }
                        if is_paused() {
                            crate::proc::terminate(&mut child, Duration::from_secs(2)).await;
                            set_status(|s| {
                                s.status = "disconnected".into();
                                s.pid = None;
                                s.last_error = None;
                            });
                            notify_refresh();
                            backoff = FIRST_BACKOFF;
                            immediate_retry = true;
                            break;
                        }
                        if RECONNECT_GEN.load(Ordering::SeqCst) != seen_gen {
                            crate::proc::terminate(&mut child, Duration::from_secs(2)).await;
                            set_status(|s| {
                                s.status = "reconnecting".into();
                                s.pid = None;
                                s.last_error = None;
                            });
                            notify_refresh();
                            backoff = FIRST_BACKOFF;
                            immediate_retry = true;
                            break;
                        }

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
                                notify_refresh();
                                proc::rate_limited_eprintln("zt.exit", &format!("hanzod: zt {mode} {msg}; retrying in {}s", backoff.as_secs()));
                                break;
                            }
                            _ = wake_fut => {
                                crate::proc::terminate(&mut child, Duration::from_secs(2)).await;
                                break;
                            }
                            _ = ctrl_fut => {
                                continue;
                            }
                        }
                    }

                    if stopped_bg.load(Ordering::SeqCst) {
                        break;
                    }
                    if immediate_retry {
                        continue;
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
                    notify_refresh();
                    proc::rate_limited_eprintln("zt.spawn", &format!("hanzod: zt {mode} {msg}"));
                }
            }

            if stopped_bg.load(Ordering::SeqCst) {
                break;
            }
            if is_paused() {
                continue;
            }
            if RECONNECT_GEN.load(Ordering::SeqCst) != seen_gen {
                backoff = FIRST_BACKOFF;
                continue;
            }

            let ctrl_fut = ctrl.notified();
            tokio::pin!(ctrl_fut);
            ctrl_fut.as_mut().enable();
            let wake_fut = wake_bg.notified();
            tokio::pin!(wake_fut);
            wake_fut.as_mut().enable();

            if stopped_bg.load(Ordering::SeqCst) {
                break;
            }
            if is_paused() || RECONNECT_GEN.load(Ordering::SeqCst) != seen_gen {
                backoff = FIRST_BACKOFF;
                continue;
            }

            tokio::select! {
                _ = wake_fut => break,
                _ = ctrl_fut => {
                    backoff = FIRST_BACKOFF;
                    continue;
                }
                _ = tokio::time::sleep(backoff) => {}
            }
            backoff = (backoff * 2).min(MAX_BACKOFF);
        }

        set_status(|s| {
            s.status = "stopped".into();
            s.pid = None;
        });
        notify_refresh();
    });

    Some(ZtHandle { stopped, wake, task })
}

#[cfg(test)]
pub(crate) static TEST_STATE_LOCK: Mutex<()> = Mutex::new(());

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn host_args_target_zt_controller_in_host_mode() {
        assert_eq!(
            host_args(DEFAULT_CONTROLLER, "/Users/a/.hanzo/link/token"),
            vec![
                "tunnel",
                "host",
                "--controller",
                "https://api.hanzo.ai/v1/zt",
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
            resolve_config_with(
                &disabled_cfg,
                None,
                None,
                None,
                None,
                None,
                None,
                None,
                None,
                None,
                None,
                None,
                None,
                None,
                Some(dir.path()),
            ),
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
            resolve_config_with(
                &enabled_cfg,
                Some("0"),
                None,
                None,
                None,
                None,
                None,
                None,
                None,
                None,
                None,
                None,
                None,
                None,
                Some(dir.path()),
            ),
            None
        );
        let resolved = resolve_config_with(
            &enabled_cfg,
            None,
            None,
            None,
            None,
            None,
            Some("chain-dgx-0.hanzo:29650"),
            None,
            None,
            None,
            None,
            None,
            None,
            None,
            Some(dir.path()),
        )
        .expect("resolves when bin and token command exist");
        assert_eq!(resolved.controller, DEFAULT_CONTROLLER);
        assert_eq!(resolved.token_command, "/bin/echo tok");
        assert!(!resolved.dial_only);
        assert_eq!(resolved.socks_addr.as_deref(), Some(DEFAULT_SOCKS_ADDR));
        assert_eq!(
            resolved.proxies,
            vec![
                "chain-dgx-0.hanzo:29650",
                "chain-evo-0.hanzo:29640",
                DEFAULT_GIT_PROXY,
            ]
        );
        assert_eq!(
            tunnel_args(&resolved),
            vec![
                "tunnel",
                "proxy",
                "--bind",
                "127.0.0.1",
                "--socks",
                DEFAULT_SOCKS_ADDR,
                "--controller",
                DEFAULT_CONTROLLER,
                "--token-command",
                "/bin/echo tok",
                "chain-dgx-0.hanzo:29650",
                "chain-evo-0.hanzo:29640",
                DEFAULT_GIT_PROXY,
            ]
        );

        // Explicitly disabling socks & git proxy omits both cleanly.
        let no_socks_or_git = resolve_config_with(
            &enabled_cfg,
            None,
            None,
            None,
            None,
            None,
            Some("chain-dgx-0.hanzo:29650"),
            Some("off"),
            Some("0"),
            None,
            None,
            None,
            None,
            None,
            Some(dir.path()),
        )
        .expect("resolves with socks and git proxy disabled");
        assert_eq!(no_socks_or_git.socks_addr, None);
        assert_eq!(
            no_socks_or_git.proxies,
            vec!["chain-dgx-0.hanzo:29650", "chain-evo-0.hanzo:29640"]
        );
        assert_eq!(
            tunnel_args(&no_socks_or_git),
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
    fn consensus_mesh_expands_five_node_loopback_proxies_and_overrides() {
        let dir = tempfile::tempdir().unwrap();
        let fake_bin = dir.path().join("zt");
        std::fs::write(&fake_bin, "#!/bin/sh\n").unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&fake_bin, std::fs::Permissions::from_mode(0o755)).unwrap();
        }

        let cfg = json!({
            "zt": {
                "enabled": true,
                "bin": fake_bin,
                "token_command": "/bin/echo tok"
            }
        });
        let resolved = resolve_config_with(
            &cfg,
            None,
            None,
            None,
            None,
            None,
            None,
            None,
            None,
            Some("1"),
            None,
            Some("evo,dgx,van,isis,ra"),
            Some("isis"),
            None,
            Some(dir.path()),
        )
        .expect("resolves 5-node consensus ZT mesh");

        assert!(resolved.dial_only);
        assert_eq!(resolved.socks_addr.as_deref(), Some(DEFAULT_SOCKS_ADDR));
        assert_eq!(resolved.consensus_peers, vec!["evo", "dgx", "van", "isis", "ra"]);
        // 4 remote peers x (1 quasar + 1 quasar-zap + 1 chain-rpc + 9 chain slots) + default git.hanzo:2224 = 49 proxies.
        assert_eq!(resolved.proxies.len(), 49);
        assert!(resolved.proxies.contains(&DEFAULT_GIT_PROXY.to_string()));
        assert!(resolved.proxies.contains(&"quasar-evo.hanzo:22380".to_string()));
        assert!(resolved.proxies.contains(&"quasar-dgx.hanzo:22381".to_string()));
        assert!(resolved.proxies.contains(&"quasar-van.hanzo:22382".to_string()));
        assert!(resolved.proxies.contains(&"quasar-ra.hanzo:22384".to_string()));
        assert!(resolved.proxies.contains(&"chain-evo-0.hanzo:29640".to_string()));
        assert!(resolved.proxies.contains(&"chain-dgx-0.hanzo:29650".to_string()));
        assert!(resolved.proxies.contains(&"chain-ra-8.hanzo:29688".to_string()));
        // Self seat (isis) must never dial itself.
        assert!(!resolved.proxies.iter().any(|p| p.contains("-isis")));

        let args = tunnel_args(&resolved);
        assert!(args.contains(&"--socks".to_string()));
        assert!(args.contains(&DEFAULT_SOCKS_ADDR.to_string()));
        assert!(args.contains(&"--dial-only".to_string()));
        assert!(args.contains(&"https://api.hanzo.ai/v1/zt".to_string()));
        assert!(args.contains(&DEFAULT_GIT_PROXY.to_string()));

        let overrides = consensus_quasar_overrides(&resolved.consensus_peers, Some("isis"));
        assert_eq!(
            overrides,
            vec![
                ("evo".into(), "127.0.0.1:22380".into()),
                ("dgx".into(), "127.0.0.1:22381".into()),
                ("van".into(), "127.0.0.1:22382".into()),
                ("ra".into(), "127.0.0.1:22384".into()),
            ]
        );

        let local_mesh: SocketAddr = "127.0.0.1:19640".parse().unwrap();
        let chain_bases = consensus_chain_peer_bases(&resolved.consensus_peers, Some("isis"), local_mesh);
        assert_eq!(
            chain_bases,
            vec![
                "127.0.0.1:29640".parse::<SocketAddr>().unwrap(),
                "127.0.0.1:29650".parse::<SocketAddr>().unwrap(),
                "127.0.0.1:29660".parse::<SocketAddr>().unwrap(),
                local_mesh,
                "127.0.0.1:29680".parse::<SocketAddr>().unwrap(),
            ]
        );
    }

    #[test]
    fn status_json_has_expected_fields() {
        let _guard = TEST_STATE_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let v = status_json();
        assert_eq!(v["mode"], "host");
        assert!(v.get("status").is_some());
        assert!(v.get("controller").is_some());
        assert!(v.get("paused").is_some());
        assert!(v.get("socks_addr").is_some());
    }

    #[test]
    fn pause_reconnect_and_tray_summary_transitions() {
        let _guard = TEST_STATE_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let saved_status = status_cell().lock().unwrap_or_else(|e| e.into_inner()).clone();
        let saved_paused = is_paused();

        set_status(|s| {
            s.status = "running".into();
            s.socks_addr = Some(DEFAULT_SOCKS_ADDR.into());
            s.proxies = vec![DEFAULT_GIT_PROXY.into(), "quasar-evo.hanzo:22380".into()];
            s.pid = Some(4242);
            s.last_error = None;
        });
        PAUSED.store(false, Ordering::SeqCst);

        let running = tray_summary();
        assert_eq!(running.status, "running");
        assert!(!running.paused);
        assert_eq!(running.socks_addr.as_deref(), Some(DEFAULT_SOCKS_ADDR));
        assert!(running.git_proxy);
        assert_eq!(running.proxy_count, 2);
        assert_eq!(running.pid, Some(4242));

        let j_running = status_json();
        assert_eq!(j_running["paused"], false);
        assert_eq!(j_running["socks_addr"], DEFAULT_SOCKS_ADDR);

        // Pausing disconnects cleanly and flips paused=true.
        set_paused(true);
        assert!(is_paused());
        let paused_sum = tray_summary();
        assert!(paused_sum.paused);
        assert_eq!(paused_sum.status, "disconnected");
        assert_eq!(paused_sum.pid, None);
        assert_eq!(status_json()["paused"], true);

        // Resuming transitions back to connecting and clears paused.
        set_paused(false);
        assert!(!is_paused());
        let resumed = tray_summary();
        assert!(!resumed.paused);
        assert_eq!(resumed.status, "connecting");
        assert_eq!(status_json()["paused"], false);

        // Reconnect bumps generation, clears pause even when paused, and marks reconnecting.
        set_paused(true);
        let gen_before = RECONNECT_GEN.load(Ordering::SeqCst);
        reconnect();
        assert!(!is_paused());
        assert_eq!(RECONNECT_GEN.load(Ordering::SeqCst), gen_before + 1);
        assert_eq!(tray_summary().status, "reconnecting");

        // Restore global test state so parallel tests remain isolated.
        PAUSED.store(saved_paused, Ordering::SeqCst);
        set_status(|s| *s = saved_status);
    }

    #[test]
    fn tunnel_args_include_socks_and_git_proxy_and_honor_disable_tokens() {
        let dir = tempfile::tempdir().unwrap();
        let fake_bin = dir.path().join("zt");
        std::fs::write(&fake_bin, "#!/bin/sh\n").unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&fake_bin, std::fs::Permissions::from_mode(0o755)).unwrap();
        }

        for disable in ["0", "off", "none", "false"] {
            let cfg = json!({
                "zt": {
                    "enabled": true,
                    "bin": fake_bin,
                    "token_command": "/bin/echo tok",
                    "socks": disable
                }
            });
            let resolved = resolve_config_with(
                &cfg,
                None,
                None,
                None,
                None,
                None,
                None,
                None,
                None,
                None,
                None,
                None,
                None,
                None,
                Some(dir.path()),
            )
            .expect("resolves with disabled socks");
            assert_eq!(resolved.socks_addr, None, "disable token {disable}");
            assert_eq!(resolved.proxies, vec![DEFAULT_GIT_PROXY]);
            let args = tunnel_args(&resolved);
            assert!(!args.contains(&"--socks".to_string()));
            assert!(args.contains(&DEFAULT_GIT_PROXY.to_string()));
        }

        // Custom SOCKS address in hanzod.json and deduplicated git.hanzo:2224.
        let custom_cfg = json!({
            "zt": {
                "enabled": true,
                "bin": fake_bin,
                "token_command": "/bin/echo tok",
                "socks": "127.0.0.1:1099",
                "proxies": ["git.hanzo:2224"]
            }
        });
        let custom = resolve_config_with(
            &custom_cfg,
            None,
            None,
            None,
            None,
            None,
            None,
            None,
            None,
            None,
            None,
            None,
            None,
            None,
            Some(dir.path()),
        )
        .expect("resolves custom socks");
        assert_eq!(custom.socks_addr.as_deref(), Some("127.0.0.1:1099"));
        assert_eq!(custom.proxies, vec![DEFAULT_GIT_PROXY]);
        assert_eq!(
            tunnel_args(&custom),
            vec![
                "tunnel",
                "proxy",
                "--bind",
                "127.0.0.1",
                "--socks",
                "127.0.0.1:1099",
                "--controller",
                DEFAULT_CONTROLLER,
                "--token-command",
                "/bin/echo tok",
                DEFAULT_GIT_PROXY,
            ]
        );
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn probe_socks_support_detects_flag_and_handles_legacy_binary() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();

        let modern = dir.path().join("zt-modern");
        std::fs::write(
            &modern,
            "#!/bin/sh\necho '  --socks string   SOCKS5 listen addr'\n",
        )
        .unwrap();
        std::fs::set_permissions(&modern, std::fs::Permissions::from_mode(0o755)).unwrap();
        assert!(probe_socks_support(&modern).await);

        let legacy = dir.path().join("zt-legacy");
        std::fs::write(&legacy, "#!/bin/sh\necho '  --bind string   Bind IP'\n").unwrap();
        std::fs::set_permissions(&legacy, std::fs::Permissions::from_mode(0o755)).unwrap();
        assert!(!probe_socks_support(&legacy).await);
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
        let cfg = resolve_config_with(
            &json!({}),
            None,
            None,
            None,
            None,
            None,
            None,
            None,
            None,
            None,
            None,
            None,
            None,
            None,
            Some(dir.path()),
        )
        .expect("zt auto-discovers without HANZOD_ZT env");
        assert_eq!(cfg.token_command, fake_tok.to_str().unwrap());
        assert!(!cfg.host);
        assert_eq!(cfg.socks_addr.as_deref(), Some(DEFAULT_SOCKS_ADDR));
        assert_eq!(cfg.proxies, vec![DEFAULT_GIT_PROXY]);
        assert_eq!(
            tunnel_args(&cfg),
            vec![
                "tunnel",
                "proxy",
                "--bind",
                "127.0.0.1",
                "--socks",
                DEFAULT_SOCKS_ADDR,
                "--controller",
                DEFAULT_CONTROLLER,
                "--token-command",
                fake_tok.to_str().unwrap(),
                DEFAULT_GIT_PROXY,
            ]
        );

        // Explicit pure host opt-in with socks & git proxy disabled uses `tunnel host`.
        let hosted = resolve_config_with(
            &json!({}),
            None,
            None,
            None,
            None,
            None,
            None,
            Some("0"),
            Some("0"),
            None,
            Some("1"),
            None,
            None,
            None,
            Some(dir.path()),
        )
        .expect("explicit host opt-in resolves");
        assert!(hosted.host);
        assert_eq!(
            tunnel_args(&hosted),
            host_args(DEFAULT_CONTROLLER, fake_tok.to_str().unwrap())
        );
    }
}
