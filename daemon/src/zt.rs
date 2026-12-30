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
//! - Hosting: `zt.host` or `HANZOD_ZT_HOST` yes serves every service the identity
//!   may bind, no serves none. With neither, a computer a person linked serves
//!   its own service only, and any other node serves none.
//! - Resolves `zt` binary (`HANZO_ZT_BIN`, `PATH`, `~/.local/bin/zt`, `~/.hanzo/bin/zt`)
//!   and token command (`HANZOD_ZT_TOKEN_COMMAND`, `HANZO_TOKEN_COMMAND`, or
//!   executable `~/.hanzo/link/token`).
//! - Optional `HANZOD_ZT_CONSENSUS_PEERS=evo,dgx,van,isis,ra` expands deterministic
//!   loopback proxy bindings (`127.0.0.1`) for Quasar HA (`:22380+s`), Quasar ZAP
//!   (`:29180+s`), 9-chain RPC (`:29630+s`), and 9-chain mesh (`:29640+s*10+k`).

use crate::paths;
use crate::pins::Pins;
use crate::proc;
use serde::Deserialize;
use serde_json::{json, Value};
use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4};
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::Duration;
use tokio::sync::Notify;

pub const DEFAULT_CONTROLLER: &str = "https://api.hanzo.ai/v1/zt";
pub const DEFAULT_ZT_ORG: &str = "hanzo";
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
    pub dial_only: bool,
    /// What `zt.host` or `HANZOD_ZT_HOST` says; `None` when neither does.
    pub host: Option<bool>,
    pub consensus_peers: Vec<String>,
}

/// The person whose token `zt` signs in with.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Person {
    /// This computer's own service, once it is linked.
    pub service: Option<String>,
}

/// `None` unless `token` is a person's: an application's is not.
fn person(token: &str, device: Option<&str>) -> Option<Person> {
    if crate::me::is_fleet_application_jwt(token) {
        return None;
    }
    let org = crate::me::token_org(token)?;
    Some(Person {
        service: device.map(|id| crate::org::service(id, &org)),
    })
}

/// Who holds `token_command`'s token now; `Err` when it yields none.
async fn holder(token_command: String) -> Result<Option<Person>, ()> {
    tokio::task::spawn_blocking(move || {
        let token = crate::me::command_token(&token_command).ok_or(())?;
        let device = crate::machine::key_path()
            .and_then(|key| crate::machine::advertised(&crate::engine::config_path(), &key));
        Ok(person(&token, device.as_ref().map(|l| l.id.as_str())))
    })
    .await
    .unwrap_or(Err(()))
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
    dial_only: bool,
    consensus_peers: Vec<String>,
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
            dial_only: false,
            consensus_peers: Vec::new(),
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

/// Build the argv passed to `zt`:
/// - no proxies and `host` yes: `zt tunnel host`, serving everything bound.
/// - no proxies, `host` unset, `person` linked: `zt tunnel host <service>`,
///   serving this computer's own service only.
/// - no proxies otherwise: `zt tunnel proxy --bind 127.0.0.1 --dial-only`.
/// - proxies: `zt tunnel proxy --bind 127.0.0.1 [--dial-only] <service:port...>`.
///   It hosts too, so it is dial-only when `host` is no, and when `host` is unset
///   and the token is a person's.
///
/// `dial_only` always hosts nothing.
pub fn tunnel_args(cfg: &ZtConfig, person: Option<&Person>) -> Vec<String> {
    let refused = cfg.host == Some(false) || (cfg.host.is_none() && person.is_some());
    if cfg.proxies.is_empty() && !cfg.dial_only {
        if cfg.host == Some(true) {
            return host_args(&cfg.controller, &cfg.token_command);
        }
        let own = person.and_then(|p| p.service.clone());
        if let (None, Some(service)) = (cfg.host, own) {
            let mut args = host_args(&cfg.controller, &cfg.token_command);
            args.push(service);
            return args;
        }
    }
    let mut args = vec![
        "tunnel".into(),
        "proxy".into(),
        "--bind".into(),
        "127.0.0.1".into(),
    ];
    if cfg.proxies.is_empty() || cfg.dial_only || refused {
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

/// The name a set of `zt` arguments goes by in logs and status.
fn mode(args: &[String]) -> &'static str {
    if args.iter().any(|a| a == "--dial-only") {
        "dial-only"
    } else if args.get(1).is_some_and(|a| a == "host") {
        "host"
    } else {
        "proxy+host"
    }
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
    let host = env_enabled(env_host).or(section.host);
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

    Some(ZtConfig {
        controller,
        bin,
        token_command,
        proxies,
        dial_only,
        host,
        consensus_peers,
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

/// The status line for a `zt` that is not run.
fn refusal(err: &str) -> String {
    format!("this computer is not on the network: zt was not started, {err}")
}

/// Spawn the outbound-only `zt` supervisor (`tunnel host` or loopback
/// `tunnel proxy --bind 127.0.0.1`) after verifying its pinned sha256 digest.
pub fn maybe_spawn(root_cfg: &Value) -> Option<ZtHandle> {
    let cfg = resolve_config(root_cfg)?;
    if let Err(err) = verify_zt_pin(&cfg.bin) {
        let err = refusal(&err);
        set_status(|s| {
            s.status = "refused".into();
            s.controller = cfg.controller.clone();
            s.bin = cfg.bin.display().to_string();
            s.pid = None;
            s.last_error = Some(err.clone());
        });
        eprintln!("hanzod: {err}");
        return None;
    }
    let stopped = Arc::new(AtomicBool::new(false));
    let wake = Arc::new(Notify::new());
    let stopped_bg = Arc::clone(&stopped);
    let wake_bg = Arc::clone(&wake);

    set_status(|s| {
        s.status = "starting".into();
        s.controller = cfg.controller.clone();
        s.bin = cfg.bin.display().to_string();
        s.pid = None;
        s.proxies = cfg.proxies.clone();
        s.consensus_peers = cfg.consensus_peers.clone();
        s.last_error = None;
    });

    let task = tokio::spawn(async move {
        let mut backoff = FIRST_BACKOFF;
        // A link made, or lost, after start changes what this computer serves.
        let mut links = crate::sync::link_changes();
        let mut person = None;

        while !stopped_bg.load(Ordering::Relaxed) {
            if let Ok(now) = holder(cfg.token_command.clone()).await {
                person = now;
            }
            let args = tunnel_args(&cfg, person.as_ref());
            let mode = mode(&args);
            set_status(|s| {
                s.mode = mode.into();
                s.dial_only = mode == "dial-only";
            });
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
                        "hanzod: zt fabric {mode} started (pid={:?}, controller={})",
                        pid, cfg.controller
                    );
                    let started_at = std::time::Instant::now();
                    let changed = async {
                        while links.changed().await.is_ok() {
                            if let Ok(now) = holder(cfg.token_command.clone()).await {
                                if tunnel_args(&cfg, now.as_ref()) != args {
                                    return;
                                }
                            }
                        }
                        std::future::pending::<()>().await
                    };
                    tokio::select! {
                        _ = changed => {
                            crate::proc::terminate(&mut child, Duration::from_secs(2)).await;
                            backoff = FIRST_BACKOFF;
                            continue;
                        }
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
                            proc::rate_limited_eprintln("zt.exit", &format!("hanzod: zt {mode} {msg}; retrying in {}s", backoff.as_secs()));
                        }
                        _ = wake_bg.notified() => {
                            crate::proc::terminate(&mut child, Duration::from_secs(2)).await;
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
                    proc::rate_limited_eprintln("zt.spawn", &format!("hanzod: zt {mode} {msg}"));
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
            resolve_config_with(&disabled_cfg, None, None, None, None, None, None, None, None, None, None, None, Some(dir.path())),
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
            resolve_config_with(&enabled_cfg, Some("0"), None, None, None, None, None, None, None, None, None, None, Some(dir.path())),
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
            Some(dir.path()),
        )
        .expect("resolves when bin and token command exist");
        assert_eq!(resolved.controller, DEFAULT_CONTROLLER);
        assert_eq!(resolved.token_command, "/bin/echo tok");
        assert!(!resolved.dial_only);
        assert_eq!(resolved.proxies, vec!["chain-dgx-0.hanzo:29650", "chain-evo-0.hanzo:29640"]);
        assert_eq!(
            tunnel_args(&resolved, None),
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
            Some("1"),
            None,
            Some("evo,dgx,van,isis,ra"),
            Some("isis"),
            None,
            Some(dir.path()),
        )
        .expect("resolves 5-node consensus ZT mesh");

        assert!(resolved.dial_only);
        assert_eq!(resolved.consensus_peers, vec!["evo", "dgx", "van", "isis", "ra"]);
        // 4 remote peers x (1 quasar + 1 quasar-zap + 1 chain-rpc + 9 chain slots) = 48 proxies.
        assert_eq!(resolved.proxies.len(), 48);
        assert!(resolved.proxies.contains(&"quasar-evo.hanzo:22380".to_string()));
        assert!(resolved.proxies.contains(&"quasar-dgx.hanzo:22381".to_string()));
        assert!(resolved.proxies.contains(&"quasar-van.hanzo:22382".to_string()));
        assert!(resolved.proxies.contains(&"quasar-ra.hanzo:22384".to_string()));
        assert!(resolved.proxies.contains(&"chain-evo-0.hanzo:29640".to_string()));
        assert!(resolved.proxies.contains(&"chain-dgx-0.hanzo:29650".to_string()));
        assert!(resolved.proxies.contains(&"chain-ra-8.hanzo:29688".to_string()));
        // Self seat (isis) must never dial itself.
        assert!(!resolved.proxies.iter().any(|p| p.contains("-isis")));

        let args = tunnel_args(&resolved, None);
        assert!(args.contains(&"--dial-only".to_string()));
        assert!(args.contains(&"https://api.hanzo.ai/v1/zt".to_string()));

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
            Some(dir.path()),
        )
        .expect("zt auto-discovers without HANZOD_ZT env");
        assert_eq!(cfg.token_command, fake_tok.to_str().unwrap());
        assert_eq!(cfg.host, None);
        assert_eq!(
            tunnel_args(&cfg, None),
            vec![
                "tunnel",
                "proxy",
                "--bind",
                "127.0.0.1",
                "--dial-only",
                "--controller",
                DEFAULT_CONTROLLER,
                "--token-command",
                fake_tok.to_str().unwrap(),
            ]
        );

        let hosted = resolve_config_with(
            &json!({}),
            None,
            None,
            None,
            None,
            None,
            None,
            None,
            Some("1"),
            None,
            None,
            None,
            Some(dir.path()),
        )
        .expect("explicit host opt-in resolves");
        assert_eq!(hosted.host, Some(true));
        assert_eq!(
            tunnel_args(&hosted, None),
            host_args(DEFAULT_CONTROLLER, fake_tok.to_str().unwrap())
        );
    }

    #[test]
    fn a_refused_zt_says_so_in_one_line() {
        let dir = tempfile::tempdir().unwrap();
        let bin = dir.path().join("hanzo-zt");
        std::fs::write(&bin, b"another-zt").unwrap();
        let target = crate::pins::target();
        let pins = Pins::of(
            &format!(r#"{{"programs":{{"hanzo-zt":{{"{target}":"{}"}}}}}}"#, "0".repeat(64)),
            "{}",
        );
        let line = refusal(&verify_zt_pin_with(&bin, &pins, None).unwrap_err());
        assert!(line.starts_with("this computer is not on the network"));
        assert!(line.contains("does not match the pinned digest of hanzo-zt"));
        assert!(!line.contains('\n'));
    }

    #[test]
    fn an_explicit_no_never_hosts() {
        let dir = tempfile::tempdir().unwrap();
        let bin = dir.path().join("zt");
        std::fs::write(&bin, "#!/bin/sh\n").unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&bin, std::fs::Permissions::from_mode(0o755)).unwrap();
        }
        let resolve = |host: bool, env: Option<&str>| {
            let cfg = json!({"zt": {"bin": bin, "token_command": "/bin/echo tok", "host": host}});
            resolve_config_with(
                &cfg, None, None, None, None, None, None, None, env, None, None, None,
                Some(dir.path()),
            )
            .unwrap()
        };
        for cfg in [resolve(false, None), resolve(true, Some("0"))] {
            for who in [None, Some(&mine())] {
                assert!(tunnel_args(&cfg, who).contains(&"--dial-only".to_string()));
            }
        }
    }

    fn mine() -> Person {
        Person {
            service: Some("dev-0a1b-computer.acme".into()),
        }
    }

    fn jwt(claims: &str) -> String {
        use base64::Engine;
        format!("h.{}.s", base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(claims))
    }

    fn choosing(host: Option<bool>, proxies: &[&str]) -> ZtConfig {
        ZtConfig {
            controller: DEFAULT_CONTROLLER.into(),
            bin: "zt".into(),
            token_command: "token".into(),
            proxies: proxies.iter().map(|p| p.to_string()).collect(),
            dial_only: false,
            host,
            consensus_peers: Vec::new(),
        }
    }

    #[test]
    fn a_linked_person_serves_their_own_computer_only() {
        let token = jwt(r#"{"owner":"lux","sub":"u-1","orgs":[{"org":"acme"}]}"#);
        let who = person(&token, Some("dev_0a1b"));
        assert_eq!(who, Some(mine()));
        let mut own = host_args(DEFAULT_CONTROLLER, "token");
        own.push("dev-0a1b-computer.acme".into());
        assert_eq!(tunnel_args(&choosing(None, &[]), who.as_ref()), own);

        let app = jwt(r#"{"type":"application","owner":"acme","sub":"app:acme/node"}"#);
        assert_eq!(person(&app, Some("dev_0a1b")), None);
        for who in [None, person(&token, None)] {
            let args = tunnel_args(&choosing(None, &[]), who.as_ref());
            assert_eq!(mode(&args), "dial-only");
        }
        let args = tunnel_args(&choosing(None, &["db:5432"]), Some(&mine()));
        assert_eq!(mode(&args), "dial-only");
    }

    #[test]
    fn an_explicit_yes_serves_everything_bound() {
        for who in [None, Some(&mine())] {
            assert_eq!(
                tunnel_args(&choosing(Some(true), &[]), who),
                host_args(DEFAULT_CONTROLLER, "token")
            );
        }
    }

    #[test]
    fn an_explicit_no_serves_nothing_beside_proxies() {
        for who in [None, Some(&mine())] {
            let args = tunnel_args(&choosing(Some(false), &["db:5432"]), who);
            assert_eq!(mode(&args), "dial-only");
        }
        assert_eq!(mode(&tunnel_args(&choosing(None, &["db:5432"]), None)), "proxy+host");
    }
}
