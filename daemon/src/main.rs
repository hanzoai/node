// Copyright (C) 2026, Hanzo AI, Inc. All rights reserved.
// SPDX-License-Identifier: BSD-3-Clause-Eco

//! `hanzod` — the single unified Hanzo daemon per machine (HIP-1330).
//!
//! One Rust binary for:
//! - Local app & native Rust Dev runtime (`/v1/dev`, ZapDB + `dev-core` + `dev-orchestrator`)
//! - Local inference (`/v1/ai`, `/v1/ai/catalog` — Metal offline from shared HF cache)
//! - Embedded blockchain validator (`/v1/chain` + `HANZOD_MODE=chain` self-exec)
//! - Local cloud host (`/v1/*`) & outbound WebTransport/ZAP relay (`link.rs`)
//! - Shared machine identity (`/v1/iam` via `hanzo-identity`) & platform/node status (`/v1/platform/health`, `/v1/node/*`)
//!
//! Owns `<data>/hanzo/hanzod.zap.sock` (0600) and loopback view `127.0.0.1:3690`.

#![recursion_limit = "256"]

mod admit;
mod app_services;
mod attest;
mod auth;
mod bot;
mod brand;
mod bridge_plugin;
mod capacity;
mod catalog;
mod chain;
#[allow(dead_code)]
mod chain_native_zap;
mod ci_runner;
mod cloud;
mod cluster;
mod coding;
mod daemon;
mod dev;
mod dev_native;
#[cfg(unix)]
mod door;
#[allow(dead_code)]
mod disagg_router;
mod engine;
mod engine_spec;
mod events;
#[allow(dead_code)]
mod evo_chain;
#[allow(dead_code)]
mod evo_mining;
#[allow(dead_code)]
mod evo_quorum;
mod explorer_plugin;
mod gen_runner;
mod ha;
mod hardening;
#[allow(dead_code)]
mod hip0310_economics;
mod http;
mod inventory;
mod ledger;
mod lifecycle;
mod link;
mod local_db;
mod local_models;
#[allow(dead_code)]
mod local_zap;
#[allow(dead_code)]
mod zap_client;
#[allow(dead_code)]
mod zap_ws;
mod machine;
mod me;
mod memory_admission;
mod mesh;
mod mesh_cloud;
#[allow(dead_code)]
mod mesh_rns;
mod mine;
#[allow(dead_code)]
mod native_rpc_compat;
mod network_worker;
#[allow(dead_code)]
mod node_capabilities;
mod o11y;
mod org;
mod paths;
mod pins;
mod plugin;
mod proc;
mod profiles;
#[allow(dead_code)]
mod public_rlvr;
mod queue;
mod realtime_proxy;
mod reconcile;
mod research;
mod routes;
mod rekey;
mod runtimes;
mod safe_plugin;
mod sandbox_vm;
mod service;
mod si_at_home;
#[allow(dead_code)]
mod si_at_home_api;
mod si_at_home_cli;
#[allow(dead_code)]
mod si_at_home_zap;
mod settle;
mod socket;
mod storage;
mod storage_admission;
mod sync;
mod system_vm;
mod table;
mod tasks_worker;
mod team;
mod tee;
mod tray;
mod vm_manager;
mod vm_node;
#[allow(dead_code)]
mod vm_zap;
mod worker;
mod zt;

use std::process::ExitCode;
use std::sync::{Arc, OnceLock};
use tokio::net::TcpListener;
#[cfg(unix)]
use tokio::signal::unix::{signal, SignalKind};
use hanzo_zap as zap;

/// Where sign-in lives. Discovery at `<origin>/.well-known/openid-configuration`
/// names the issuer and keys; `signin_origin` in `hanzod.json` overrides this.
const SIGNIN_ORIGIN: &str = "https://hanzo.ai";

/// Fallback release URL passed to `steward` for standalone `hanzo-chain` downloads.
const CHAIN_RELEASES: &str = "https://github.com/hanzoai/node/releases/download";

fn config() -> serde_json::Value {
    std::fs::read(paths::data().join("hanzod.json"))
        .ok()
        .and_then(|b| serde_json::from_slice(&b).ok())
        .unwrap_or_default()
}

const USAGE: &str = "\
usage: hanzod [--stop-vms | command]

With no command, runs the daemon (keeping detached k3s-node VMs alive across restarts).

  --stop-vms    run the daemon and stop supervised VMs on shutdown
  status        what the running daemon reports of itself
  version       this binary's version
  queue         submit, list, read and cancel queue jobs
  worker        serve queue jobs only
  admit         exit 1 when a caller must wait
  chain         run the chain with validator flags
  ha-serve      run the state store only
  ha-preflight  check the state store settings a restart would load
  posture       report this host's hardening
  harden        harden this host
  tap-up        create the network device the cluster VM uses
  si-at-home    contribute this machine
  public-rlvr   run the sandboxed public RLVR community worker
  install       install the service
  uninstall     remove the service";

#[derive(Debug, Clone, PartialEq, Eq)]
enum CliAction {
    ExecChain,
    RunDaemon,
    RunDaemonStopVms,
    Help,
    Version,
    SubcommandHelp(&'static str),
    Unknown(String),
    UnknownSubcommandArg { cmd: &'static str, arg: String },
    Chain(Vec<String>),
    Queue(Vec<String>),
    Worker,
    Admit(Vec<String>),
    SiAtHome(Vec<String>),
    PublicRlvr(Vec<String>),
    Harden(Vec<String>),
    Posture(Vec<String>),
    TapUp(Vec<String>),
    HaPreflight(Option<String>),
    HaServe,
    Install(Vec<String>),
    Uninstall(Vec<String>),
    Status,
}

const WORKER_USAGE: &str = "\
usage: hanzod worker

Serve queue jobs only (requires HANZO_DATA_DIR set to a dedicated directory).";

const HA_SERVE_USAGE: &str = "\
usage: hanzod ha-serve

Run the HA state store only (Quasar consensus + configured adapters).";

const HA_PREFLIGHT_USAGE: &str = "\
usage: hanzod ha-preflight [unit-file]

Check the HA state store settings a restart would load.";

const STATUS_USAGE: &str = "\
usage: hanzod status

Print what the running daemon reports of itself.";

fn is_help_flag(s: &str) -> bool {
    matches!(s, "--help" | "-h" | "help")
}

fn parse_cli_args(args: &[String], chain_mode: bool) -> CliAction {
    if chain_mode {
        return CliAction::ExecChain;
    }
    let Some(cmd) = args.first().map(String::as_str) else {
        return CliAction::RunDaemon;
    };
    let rest = &args[1..];
    match cmd {
        "--stop-vms" => match rest.first().map(String::as_str) {
            None => CliAction::RunDaemonStopVms,
            Some(a) => CliAction::UnknownSubcommandArg {
                cmd: "--stop-vms",
                arg: a.to_string(),
            },
        },
        "--help" | "-h" | "help" => CliAction::Help,
        "--version" | "-V" | "version" => CliAction::Version,
        "chain" => CliAction::Chain(rest.to_vec()),
        "queue" => CliAction::Queue(rest.to_vec()),
        "worker" => match rest.first().map(String::as_str) {
            None => CliAction::Worker,
            Some(a) if is_help_flag(a) => CliAction::SubcommandHelp(WORKER_USAGE),
            Some(a) => CliAction::UnknownSubcommandArg {
                cmd: "worker",
                arg: a.to_string(),
            },
        },
        "admit" => CliAction::Admit(rest.to_vec()),
        "si-at-home" => CliAction::SiAtHome(rest.to_vec()),
        "public-rlvr" => CliAction::PublicRlvr(rest.to_vec()),
        "harden" => CliAction::Harden(rest.to_vec()),
        "posture" => CliAction::Posture(rest.to_vec()),
        "tap-up" => CliAction::TapUp(rest.to_vec()),
        "ha-preflight" => match rest {
            [] => CliAction::HaPreflight(None),
            [a] if is_help_flag(a) => CliAction::SubcommandHelp(HA_PREFLIGHT_USAGE),
            [path] => CliAction::HaPreflight(Some(path.clone())),
            [_, extra, ..] => CliAction::UnknownSubcommandArg {
                cmd: "ha-preflight",
                arg: extra.clone(),
            },
        },
        "ha-serve" => match rest.first().map(String::as_str) {
            None => CliAction::HaServe,
            Some(a) if is_help_flag(a) => CliAction::SubcommandHelp(HA_SERVE_USAGE),
            Some(a) => CliAction::UnknownSubcommandArg {
                cmd: "ha-serve",
                arg: a.to_string(),
            },
        },
        "install" => CliAction::Install(rest.to_vec()),
        "uninstall" => CliAction::Uninstall(rest.to_vec()),
        "status" => match rest.first().map(String::as_str) {
            None => CliAction::Status,
            Some(a) if is_help_flag(a) => CliAction::SubcommandHelp(STATUS_USAGE),
            Some(a) => CliAction::UnknownSubcommandArg {
                cmd: "status",
                arg: a.to_string(),
            },
        },
        // A second daemon would take the ports of the one this host runs, so only
        // a bare `hanzod` starts it.
        other => CliAction::Unknown(other.to_string()),
    }
}

fn main() -> ExitCode {
    // Install aws-lc-rs as the process-level rustls CryptoProvider before any
    // Tokio task or HTTP/WebTransport client initializes TLS; daemon enables
    // both `aws_lc_rs` (ML-KEM-1024 Pure-PQ) and `ring` features, so rustls
    // 0.23 panics without an explicit default provider.
    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();

    let active_brand = brand::current();
    let args: Vec<String> = std::env::args().skip(1).collect();
    let chain_mode = std::env::var("HANZOD_MODE").as_deref() == Ok("chain");
    let action = parse_cli_args(&args, chain_mode);

    // Reject a competing resident before Tokio, the GPU, or the store starts.
    // Self-exec validators and short-lived commands must remain usable.
    #[cfg(target_os = "linux")]
    let _instance = match action {
        CliAction::RunDaemon
        | CliAction::RunDaemonStopVms
        | CliAction::HaServe
        | CliAction::Worker => {
            match socket::claim(active_brand) {
                Ok(instance) => Some(instance),
                Err(e) => {
                    eprintln!("{e}");
                    return ExitCode::FAILURE;
                }
            }
        }
        _ => None,
    };

    // Every long-running mode, before it opens a listener or a peer.
    #[cfg(unix)]
    if matches!(
        action,
        CliAction::ExecChain
            | CliAction::RunDaemon
            | CliAction::RunDaemonStopVms
            | CliAction::Worker
            | CliAction::HaServe
    ) {
        proc::raise_open_files();
    }

    match action {
        // Self-exec chain mode invoked by Steward (preserves clean argv for `lux-node`).
        CliAction::ExecChain => return hanzo_chain::run_brand_id(active_brand.id()),
        CliAction::Version => {
            println!(
                "{} {} (brand={} dev={} harness={}/{} chain=embedded engine={})",
                active_brand.daemon_name(),
                env!("CARGO_PKG_VERSION"),
                active_brand.id(),
                dev_native::HARNESS_NAME,
                dev_native::HARNESS_NAME,
                dev_native::HARNESS_VERSION,
                if cfg!(feature = "embedded-engine") {
                    "embedded"
                } else {
                    "managed"
                }
            );
            return ExitCode::SUCCESS;
        }
        CliAction::Help => {
            println!("{USAGE}");
            return ExitCode::SUCCESS;
        }
        CliAction::SubcommandHelp(text) => {
            println!("{text}");
            return ExitCode::SUCCESS;
        }
        CliAction::Unknown(other) => {
            eprintln!("hanzod: no command {other:?}\n{USAGE}");
            return ExitCode::from(2);
        }
        CliAction::UnknownSubcommandArg { cmd, arg } => {
            eprintln!("hanzod {cmd}: unexpected argument {arg:?}\n{USAGE}");
            return ExitCode::from(2);
        }
        CliAction::Chain(rest) => {
            // Re-exec self with HANZOD_MODE=chain and stripped "chain" subcommand
            // so `lux_node::run` parses standard validator flags cleanly.
            let exe = match std::env::current_exe() {
                Ok(e) => e,
                Err(e) => {
                    eprintln!("hanzod chain: {e}");
                    return ExitCode::from(1);
                }
            };
            let status = proc::bg_std_cmd(exe)
                .env("HANZOD_MODE", "chain")
                .args(rest)
                .status();
            return match status {
                Ok(s) => ExitCode::from(s.code().unwrap_or(1) as u8),
                Err(e) => {
                    eprintln!("hanzod chain: {e}");
                    ExitCode::from(1)
                }
            };
        }
        CliAction::Queue(rest) => {
            return ExitCode::from(queue::run(&rest) as u8);
        }
        CliAction::Worker => {
            // Queue-only worker: claims `queue:` jobs and nothing else. No listener,
            // no engine supervisors, no chain; give it its own HANZO_DATA_DIR.
            let rt = match tokio::runtime::Builder::new_multi_thread()
                .enable_all()
                .build()
            {
                Ok(rt) => rt,
                Err(e) => {
                    eprintln!("hanzod worker: {e}");
                    return ExitCode::from(2);
                }
            };
            return match rt.block_on(queue_worker()) {
                Ok(()) => ExitCode::SUCCESS,
                Err(e) => {
                    eprintln!("hanzod worker: {e}");
                    ExitCode::from(1)
                }
            };
        }
        CliAction::Admit(rest) => {
            return ExitCode::from(queue::admit(&rest) as u8);
        }
        CliAction::SiAtHome(rest) => {
            return ExitCode::from(si_at_home_cli::run(&rest) as u8);
        }
        CliAction::PublicRlvr(rest) => {
            let rt = match tokio::runtime::Builder::new_multi_thread()
                .enable_all()
                .build()
            {
                Ok(rt) => rt,
                Err(e) => {
                    eprintln!("hanzod public-rlvr: {e}");
                    return ExitCode::from(2);
                }
            };
            return ExitCode::from(rt.block_on(public_rlvr::run_cli(&rest)) as u8);
        }
        CliAction::Harden(rest) => {
            return ExitCode::from(hardening::run_harden(&rest) as u8);
        }
        CliAction::Posture(rest) => {
            return ExitCode::from(hardening::run_posture(&rest) as u8);
        }
        CliAction::TapUp(rest) => {
            return ExitCode::from(hardening::run_tap_up(&rest) as u8);
        }
        CliAction::HaPreflight(unit_path) => {
            // Read-only: evaluates the HA settings a restart would load.
            let (root, env) = match unit_path {
                Some(path) => match std::fs::read_to_string(&path) {
                    Ok(text) => (serde_json::Value::Null, ha::HaConfig::unit_env(&text)),
                    Err(e) => {
                        eprintln!("hanzod ha-preflight: {path}: {e}");
                        return ExitCode::from(2);
                    }
                },
                None => {
                    let raw = std::fs::read(paths::data().join("hanzod.json"))
                        .ok()
                        .and_then(|b| serde_json::from_slice(&b).ok())
                        .unwrap_or_default();
                    (raw, std::env::vars().collect())
                }
            };
            let rt = match tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
            {
                Ok(rt) => rt,
                Err(e) => {
                    eprintln!("hanzod ha-preflight: {e}");
                    return ExitCode::from(2);
                }
            };
            let (ok, report) = rt.block_on(ha::HaConfig::preflight(&root, &env));
            println!("{report:#}");
            return if ok {
                ExitCode::SUCCESS
            } else {
                ExitCode::from(1)
            };
        }
        CliAction::HaServe => {
            // Standalone HA-only runner: Pure-PQ Quasar ZAP consensus (:9999).
            // No engine supervisors, mesh, tray, or chain; ideal for dedicated voters and shadow runs.
            let pending_upgrade = match check_post_reload_boot(&args) {
                Ok(p) => p,
                Err(code) => return code,
            };
            let rt = match tokio::runtime::Builder::new_multi_thread()
                .enable_all()
                .build()
            {
                Ok(rt) => rt,
                Err(e) => {
                    eprintln!("hanzod ha-serve: {e}");
                    return ExitCode::from(2);
                }
            };
            return match rt.block_on(ha_serve_only(pending_upgrade.clone())) {
                Ok(()) => ExitCode::SUCCESS,
                Err(e) => {
                    if let Some((ref exe, ref marker)) = pending_upgrade {
                        trigger_startup_rollback(exe, marker, &args, &format!("ha-serve startup failed: {e}"));
                    }
                    eprintln!("hanzod ha-serve: {e}");
                    ExitCode::from(1)
                }
            };
        }
        CliAction::Install(rest) => {
            return ExitCode::from(service::run_install(&rest) as u8);
        }
        CliAction::Uninstall(rest) => {
            return ExitCode::from(service::run_uninstall(&rest) as u8);
        }
        CliAction::Status => {
            #[cfg(unix)]
            {
                let sock = paths::socket();
                if sock.exists() {
                    if let Ok(rt) = tokio::runtime::Builder::new_current_thread()
                        .enable_all()
                        .build()
                    {
                        let req = zap::Request {
                            method: "GET".into(),
                            target: "/v1/node".into(),
                            headers: Vec::new(),
                            body: Vec::new(),
                        };
                        if let Ok(resp) = rt.block_on(socket::local_zap_call_at(
                            &sock,
                            &req,
                            std::time::Duration::from_secs(2),
                        )) {
                            if resp.status < 400 {
                                println!("{}", String::from_utf8_lossy(&resp.body));
                                return ExitCode::SUCCESS;
                            }
                        }
                    }
                }
            }
            let addr = paths::resolve_http_addr(&config());
            match ureq::get(&format!("http://{addr}/v1/node"))
                .timeout(std::time::Duration::from_secs(2))
                .call()
            {
                Ok(r) => {
                    if let Ok(text) = r.into_string() {
                        println!("{text}");
                        return ExitCode::SUCCESS;
                    }
                }
                Err(e) => eprintln!("hanzod not reachable on {addr}: {e}"),
            }
            return ExitCode::from(1);
        }
        CliAction::RunDaemon | CliAction::RunDaemonStopVms => {}
    }

    let pending_upgrade = match check_post_reload_boot(&args) {
        Ok(p) => p,
        Err(code) => return code,
    };

    let stop_vms = matches!(action, CliAction::RunDaemonStopVms)
        || matches!(
            std::env::var("HANZO_STOP_VMS_ON_SHUTDOWN")
                .ok()
                .as_deref()
                .map(|s| s.trim().to_ascii_lowercase())
                .as_deref(),
            Some("1" | "true" | "yes" | "on")
        );

    proc::detach_standalone_console();
    tune_host_allocator();

    let avail = std::thread::available_parallelism()
        .map(|n| n.get())
        .unwrap_or(4);
    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(optimal_worker_threads(avail))
        .enable_all()
        .build()
        .expect("runtime");
    let res = rt.block_on(run(stop_vms, pending_upgrade.clone()));
    rt.shutdown_timeout(std::time::Duration::from_secs(3));
    if let Err(e) = res {
        if let Some((ref exe, ref marker)) = pending_upgrade {
            trigger_startup_rollback(exe, marker, &args, &format!("startup failed: {e}"));
        }
        eprintln!("hanzod: {e}");
        return ExitCode::from(1);
    }
    ExitCode::SUCCESS
}

/// Evaluate `.hanzo-rollback/hanzod.pending.json` on startup so a newly upgraded
/// binary that crash-looped before reporting ready is automatically restored.
fn check_post_reload_boot(
    args: &[String],
) -> Result<Option<(std::path::PathBuf, ha::upgrade::PendingUpgradeMarker)>, ExitCode> {
    let Ok(exe) = std::env::current_exe() else {
        return Ok(None);
    };
    match ha::upgrade::begin_post_reload_check(&exe) {
        ha::upgrade::PostReloadBootAction::None => Ok(None),
        ha::upgrade::PostReloadBootAction::Verify(marker) => Ok(Some((exe, marker))),
        ha::upgrade::PostReloadBootAction::RolledBack { marker, reason } => {
            eprintln!(
                "hanzod upgrade: rolled back {} ({}) to previous binary: {reason}",
                marker.target_version, marker.plan_id
            );
            if std::env::var_os("INVOCATION_ID").is_none() {
                let _ = proc::bg_std_cmd(&exe).args(args).spawn();
            }
            Err(ExitCode::from(1))
        }
        ha::upgrade::PostReloadBootAction::RollbackFailed { marker, error } => {
            eprintln!(
                "hanzod upgrade: rollback for {} ({}) failed: {error}",
                marker.target_version, marker.plan_id
            );
            Ok(None)
        }
    }
}

fn trigger_startup_rollback(
    exe: &std::path::Path,
    marker: &ha::upgrade::PendingUpgradeMarker,
    args: &[String],
    reason: &str,
) {
    match ha::upgrade::rollback_pending_upgrade(exe, reason) {
        Ok(backup) => {
            eprintln!(
                "hanzod upgrade: rolled back {} ({}) from {} after {reason}",
                marker.target_version,
                marker.plan_id,
                backup.display()
            );
            if std::env::var_os("INVOCATION_ID").is_none() {
                let _ = proc::bg_std_cmd(exe).args(args).spawn();
            }
        }
        Err(e) => {
            eprintln!(
                "hanzod upgrade: failed to rollback {} ({}) after {reason}: {e}",
                marker.target_version, marker.plan_id
            );
        }
    }
}

/// Cap Tokio async workers for minimum idle CPU/RAM footprint across small and large hosts.
/// Async I/O (RPC, ZAP, Quasar consensus) saturates the network well before 6 threads.
fn optimal_worker_threads(host_cpus: usize) -> usize {
    match host_cpus {
        0..=4 => 2,
        5..=8 => 3,
        9..=16 => 4,
        _ => 6,
    }
}

/// Apply low-fragmentation allocator tuning automatically without requiring env vars.
fn tune_host_allocator() {
    #[cfg(all(target_os = "linux", target_env = "gnu"))]
    unsafe {
        // M_TRIM_THRESHOLD (-1), M_MMAP_THRESHOLD (-3), M_ARENA_MAX (-8)
        let _ = libc::mallopt(-8, 2);
        let _ = libc::mallopt(-1, 128 * 1024);
        let _ = libc::mallopt(-3, 128 * 1024);
    }
}

async fn queue_worker() -> std::io::Result<()> {
    // The default data dir is hanzod's own: its ledger, research, bot and team
    // stores. Sharing them corrupts both, so a distinct one is required.
    if std::env::var("HANZO_DATA_DIR").map_or(true, |v| v.trim().is_empty()) {
        return Err(std::io::Error::other(
            "HANZO_DATA_DIR must name a directory of its own, not hanzod's",
        ));
    }
    let pins = Arc::new(pins::Pins::load(&paths::data().join("pins.json")));
    let ledger = Arc::new(ledger::Ledger::open(paths::data().join("ledger")));
    let upstream: cloud::Upstream = Arc::new(std::sync::Mutex::new(None));
    // The engine is built but never supervised: no reaper, no autostart, so this
    // process cannot start, stop or unload a served model.
    let engine = Arc::new(engine::Engine::new(pins));
    let idle_notify = Arc::new(tokio::sync::Notify::new());
    let dev_sub = Arc::new(dev::Dev::with_notify(
        ledger.clone(),
        Some(engine.clone()),
        idle_notify.clone(),
    ));
    let research_sub = Arc::new(research::Research::with_notify(
        ledger.clone(),
        idle_notify.clone(),
    ));
    let bot_sub = Arc::new(bot::Bot::new(ledger.clone(), engine.clone()));
    let team_sub = Arc::new(team::Team::new(ledger.clone(), upstream.clone()));
    let cluster_core = cluster::ClusterCore::new(ledger, upstream);
    let worker = tasks_worker::TasksWorker::new(
        dev_sub,
        research_sub,
        ci_sub,
        bot_sub,
        team_sub,
        engine,
        cluster_core,
        idle_notify,
    );
    worker.queue_only();
    let _handle = worker.spawn();
    eprintln!("hanzod worker: serving {:?}", worker.claim_queues());
    #[cfg(unix)]
    {
        let mut term = signal(SignalKind::terminate())?;
        let mut int = signal(SignalKind::interrupt())?;
        tokio::select! {
            _ = term.recv() => worker.leave(),
            _ = int.recv() => {}
        }
    }
    #[cfg(not(unix))]
    {
        let _ = tokio::signal::ctrl_c().await;
    }
    worker.shutdown();
    Ok(())
}

async fn ha_serve_only(
    pending_upgrade: Option<(std::path::PathBuf, ha::upgrade::PendingUpgradeMarker)>,
) -> std::io::Result<()> {
    let ledger = Arc::new(ledger::Ledger::open(paths::data().join("ledger")));
    let ha_hooks = ha::hooks::spawn_from_env(&|k| std::env::var(k).ok())
        .await
        .map_err(|e| {
            std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                format!("hanzod ha hooks: {e}"),
            )
        })?;
    let ha_sub = ha::Ha::new(ledger);
    let rns_lan = match mesh_rns::build_node_rns_router(
        &ha_sub,
        mesh::detect_lan_ip(),
        None,
        false,
    ) {
        Ok(router) => {
            ha_sub.attach_rns_router(router.clone());
            mesh_rns::start_lan_discovery(router, mesh_rns::RnsLanConfig::from_env())
                .await
                .ok()
                .flatten()
        }
        Err(e) => {
            eprintln!("hanzod ha-serve: RNS discovery init skipped: {e}");
            None
        }
    };
    if !ha_sub.ensure_running().await? {
        if let Some(rl) = rns_lan {
            rl.stop().await;
        }
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "hanzod ha: no store is configured (set `ha` in hanzod.json or HANZO_HA_ENABLED=1)",
        ));
    }
    let _sup = ha_sub.spawn_supervisor();
    if let Some((exe, _marker)) = pending_upgrade {
        ha::upgrade::confirm_post_reload_healthy(&exe);
        ha_sub.notify_upgrade_coordinator();
    }
    #[cfg(unix)]
    {
        let mut term = signal(SignalKind::terminate())?;
        let mut int = signal(SignalKind::interrupt())?;
        tokio::select! {
            _ = term.recv() => {}
            _ = int.recv() => {}
        }
    }
    #[cfg(not(unix))]
    {
        let _ = tokio::signal::ctrl_c().await;
    }
    if let Some(rl) = rns_lan {
        rl.stop().await;
    }
    ha_sub.stop_embedded().await;
    for h in ha_hooks {
        h.shutdown().await;
    }
    Ok(())
}

async fn run(
    stop_vms: bool,
    pending_upgrade: Option<(std::path::PathBuf, ha::upgrade::PendingUpgradeMarker)>,
) -> std::io::Result<()> {
    let sock = socket::bind().await?;
    let pins = Arc::new(pins::Pins::load(&paths::data().join("pins.json")));
    let ledger = Arc::new(ledger::Ledger::open(paths::data().join("ledger")));
    let table_cell: Arc<OnceLock<Arc<table::Table>>> = Arc::new(OnceLock::new());

    let upstream: cloud::Upstream = Arc::new(std::sync::Mutex::new(None));
    let home = dirs::home_dir().unwrap_or_default();
    let chain_pins = steward::Pins::parse(pins::COMPILED).map_err(std::io::Error::other)?;
    let mut steward_inner = steward::Steward::new(
        home.join(".hanzod"),
        paths::bin(),
        CHAIN_RELEASES.into(),
        chain_pins,
    );
    if let Ok(exe) = std::env::current_exe() {
        steward_inner = steward_inner.with_embedded_exe(exe);
    }
    let steward = Arc::new(steward_inner);

    let active_brand = brand::current();
    let chain_running = Arc::new(std::sync::atomic::AtomicBool::new(true));
    let embedded_chain =
        chain::EmbeddedMultiChain::spawn_from_env(active_brand, chain_running.clone());
    if embedded_chain.is_some() {
        settle::start(chain_running.clone());
    }

    let engine = Arc::new(engine::Engine::new(pins.clone()));
    engine.spawn_idle_reaper();
    engine.spawn_autostart_supervisor();
    let idle_notify = Arc::new(tokio::sync::Notify::new());
    let dev_sub = Arc::new(dev::Dev::with_notify(
        ledger.clone(),
        Some(engine.clone()),
        idle_notify.clone(),
    ));
    let agents = dev_sub.native.agents();
    let research_sub = Arc::new(research::Research::with_notify(
        ledger.clone(),
        idle_notify.clone(),
    ));
    let bot_sub = Arc::new(bot::Bot::new(ledger.clone(), engine.clone()));
    let team_sub = Arc::new(team::Team::new(ledger.clone(), upstream.clone()));
    let ha_sub = ha::Ha::new(ledger.clone());
    ha_sub.register_public_rpc_provider();
    ha_sub.attach_engine(engine.clone());
    if let Some(ref emb) = embedded_chain {
        ha_sub.attach_chain_rpc(emb.rpc_dispatch());
    }
    engine.attach_ha(ha_sub.clone());
    let cluster_core = cluster::ClusterCore::new(ledger.clone(), upstream.clone());
    cluster_core.attach_ha(ha_sub.clone());
    ha_sub.attach_system_vm(cluster_core.system_vm());
    cluster_core.set_stop_vms_on_shutdown(stop_vms);
    let coding_core = coding::CodingCore::new(dev_sub.clone(), ledger.clone());
    let lifecycle_sub = Arc::new(lifecycle::Lifecycle::new(
        cluster_core.clone(),
        engine.clone(),
        upstream.clone(),
        dev_sub.clone(),
        ledger.clone(),
    ));
    let services = lifecycle_sub.clone();
    let supervisor = lifecycle_sub.spawn_supervisor(std::time::Duration::from_secs(1));
    let shared_zap = zap_client::ZapClient::spawn_default();
    let tasks_worker = tasks_worker::TasksWorker::new(
        dev_sub.clone(),
        research_sub.clone(),
        bot_sub.clone(),
        team_sub.clone(),
        engine.clone(),
        cluster_core.clone(),
        idle_notify.clone(),
    );
    tasks_worker.set_shared_zap(shared_zap.clone());
    let network_worker = network_worker::NetworkWorker::new(
        dev_sub.clone(),
        research_sub.clone(),
        idle_notify,
    );
    network_worker.set_shared_zap(shared_zap.clone());
    let mesh_fabric = mesh::MeshFabric::new(mesh::MeshConfig::from_env_and_disk(), ledger.clone());
    let rns_router = match mesh_rns::build_node_rns_router(
        &ha_sub,
        mesh_fabric.advertise_ip(),
        Some(mesh_fabric.hostname()),
        embedded_chain.is_some(),
    ) {
        Ok(router) => {
            ha_sub.attach_rns_router(router.clone());
            mesh_fabric.attach_rns_router(router.clone());
            Some(router)
        }
        Err(e) => {
            eprintln!("hanzod: RNS cryptographic discovery init skipped: {e}");
            None
        }
    };
    let storage_core = storage::StorageCore::new(mesh_fabric.clone(), ledger.clone());
    let sync_core = sync::SyncCore::new(mesh_fabric.clone(), ledger.clone(), engine.clone());
    sync_core.attach_ha(ha_sub.clone());
    let apps_sub = Arc::new(app_services::AppServices::new());
    let si_at_home = Arc::new(si_at_home_api::SiAtHomeService::open_default(paths::data()));
    let origin = config()
        .get("signin_origin")
        .and_then(|v| v.as_str())
        .map(str::to_owned)
        .unwrap_or_else(|| SIGNIN_ORIGIN.into());
    let verifier = Arc::new(auth::Verifier::new(origin).kept_at(paths::data().join("signin.json")));
    let sandbox_sub = sandbox_vm::SandboxManager::new(ledger.clone());
    let ci_sub = Arc::new(ci_runner::CiRunnerSub {
        runner: ci_runner::CiRunner::new(ledger.clone()),
    });
    ha_sub.attach_sandbox_rpc(sandbox_sub.zap_dispatch(verifier.clone()));

    let subs: Vec<Arc<dyn table::Subsystem>> = vec![
        Arc::new(routes::Platform {
            table: table_cell.clone(),
            engine: engine.clone(),
            upstream: upstream.clone(),
        }),
        Arc::new(routes::Hanzod {
            table: table_cell.clone(),
            upstream: upstream.clone(),
            ledger: ledger.clone(),
            tasks_worker: tasks_worker.clone(),
            network_worker: network_worker.clone(),
            engine: Some(engine.clone()),
            mesh: mesh_fabric.clone(),
            sync: sync_core.clone(),
            ha: Some(ha_sub.clone()),
            research: research_sub.clone(),
        }),
        Arc::new(routes::Iam),
        Arc::new(mesh::MeshSub {
            fabric: mesh_fabric.clone(),
        }),
        Arc::new(storage::StorageSub {
            core: storage_core.clone(),
        }),
        Arc::new(sync::SyncSub {
            core: sync_core.clone(),
            ledger: ledger.clone(),
        }),
        reconcile::UniverseReconciler::new(ledger.clone()),
        apps_sub.clone(),
        Arc::new(app_services::McpSub::new(apps_sub.clone())),
        lifecycle_sub,
        Arc::new(cloud::Cloud::new(pins.clone(), upstream)),
        dev_sub,
        Arc::new(coding::CodingSub {
            core: coding_core.clone(),
            prefix: "/v1/agent",
            name: "agent",
        }),
        Arc::new(coding::CodingSub {
            core: coding_core,
            prefix: "/v1/agents",
            name: "agents",
        }),
        research_sub,
        ci_sub,
        bot_sub,
        team_sub,
        Arc::new(cluster::ClusterSub {
            core: cluster_core.clone(),
            prefix: "/v1/cluster",
            name: "cluster",
        }),
        Arc::new(cluster::ClusterSub {
            core: cluster_core.clone(),
            prefix: "/v1/k3s",
            name: "k3s",
        }),
        vm_manager::VmManager::new(ledger.clone()),
        sandbox_sub,
        engine.clone(),
        Arc::new(catalog::Catalog::new(engine.clone(), ledger.clone())),
        Arc::new(profiles::Profiles::new(paths::data().join("profiles"))),
        si_at_home.clone(),
        ha_sub.clone(),
        Arc::new(chain::Chain {
            steward: steward.clone(),
            ledger: ledger.clone(),
            embedded: embedded_chain.clone(),
        }),
        Arc::new(routes::SafePlugin::from_env()),
        Arc::new(routes::BridgePlugin::from_env()),
        Arc::new(routes::ExplorerPlugin::from_env()),
    ];
    let table = Arc::new(table::Table::new(subs));
    if let Err(violations) = table.validate_canonical_prefixes() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            format!("route conformance violation: {}", violations.join("; ")),
        ));
    }
    let _ = table_cell.set(table.clone());
    let ha_hooks = ha::hooks::spawn_from_env(&|k| std::env::var(k).ok())
        .await
        .map_err(|e| {
            std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                format!("hanzod ha hooks: {e}"),
            )
        })?;
    cluster_core.autostart_if_enabled().await;
    let _ha_handle = ha_sub.spawn_supervisor();
    let o11y_handle = o11y::maybe_spawn(&config());
    let _worker_handle = tasks_worker.spawn();
    let _network_worker_handle = network_worker.spawn();
    cluster_core.spawn_vm_node();
    let target_runner = gen_runner::maybe_spawn_target_runner();

    let http = paths::resolve_http_addr(&config());
    let events_bus =
        events::StateBus::start(http.clone(), engine.clone(), Some(mesh_fabric.clone()));
    let zt_handle = zt::maybe_spawn(&config(), Some(events_bus.notifier()));
    tokio::spawn(events_bus.clone().follow(agents));
    let (bus, mut link) = (events_bus.clone(), sync::link_changes());
    tokio::spawn(async move {
        while link.changed().await.is_ok() {
            bus.notify();
        }
    });
    let d = Arc::new(daemon::Daemon {
        table: table.clone(),
        verifier,
        engine: engine.clone(),
        apps: apps_sub,
        events: events_bus.clone(),
        si_at_home: Some(si_at_home),
    });

    let http_listener = match TcpListener::bind(&http).await {
        Ok(l) => Some(l),
        Err(e) => {
            // On Windows `socket::bind` uses an ephemeral TCP loopback port, so
            // `http_addr` (127.0.0.1:3690) IS the single-instance lock: if another
            // hanzod already holds it, exit cleanly instead of leaking a zombie.
            #[cfg(not(unix))]
            {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::AddrInUse,
                    format!("another hanzod is already serving {http}: {e}"),
                ));
            }
            #[cfg(unix)]
            {
                eprintln!("hanzod: {http}: {e}; serving the socket only");
                None
            }
        }
    };

    let pidfile = paths::data().join("hanzod.pid");
    std::fs::write(&pidfile, std::process::id().to_string())?;
    tokio::spawn(socket::serve(sock, d.clone()));
    #[cfg(unix)]
    {
        let fabric = mesh_fabric.clone();
        engine.org.join(&sync::resolve_cloud_api());
        door::open(move || fabric.device_id(), engine.clone()).await;
    }
    #[cfg(unix)]
    let local_zap_sock_path = {
        let p = local_zap::socket_path();
        if p != paths::socket() {
            match local_zap::bind_at(&p).await {
                Ok(l) => {
                    tokio::spawn(local_zap::serve(l, events_bus.clone()));
                    Some(p)
                }
                Err(e) => {
                    eprintln!("hanzod: local binary ZAP socket {}: {e}", p.display());
                    None
                }
            }
        } else {
            None
        }
    };
    if let Some(l) = http_listener {
        tokio::spawn(http::serve(l, d.clone()));
    }
    let _ = mesh_fabric.spawn_background().await;
    let (rns_lan_handle, zt_browser_proxy_handle) = match rns_router {
        Some(router) => {
            let lan = match mesh_rns::start_lan_discovery(
                router.clone(),
                mesh_rns::RnsLanConfig::from_env(),
            )
            .await
            {
                Ok(h) => h,
                Err(e) => {
                    eprintln!("hanzod: RNS LAN multicast discovery: {e}");
                    None
                }
            };
            let proxy = match mesh_rns::ZtBrowserProxyConfig::from_env(
                ha_sub.quasar_zap_tls_config(),
                None,
            ) {
                Ok(pcfg) => match mesh_rns::start_zt_browser_proxy(router, pcfg).await {
                    Ok(h) => h,
                    Err(e) => {
                        eprintln!("hanzod: loopback .zt browser bridge: {e}");
                        None
                    }
                },
                Err(e) => {
                    eprintln!("hanzod: loopback .zt browser bridge config: {e}");
                    None
                }
            };
            (lan, proxy)
        }
        None => (None, None),
    };
    storage_core.spawn_watcher();
    sync_core.spawn_background();
    let tray_handle = tray::maybe_spawn(
        http.clone(),
        engine.clone(),
        events_bus.clone(),
        tasks_worker.physical(),
    );

    if embedded_chain.is_none() {
        tokio::task::spawn_blocking({
            let s = steward.clone();
            move || s.resume()
        });
    }

    let upgrade_watchdog = pending_upgrade.map(|(exe, marker)| {
        let http_addr = http.clone();
        let ha_w = ha_sub.clone();
        let cluster_w = cluster_core.clone();
        let ledger_w = ledger.clone();
        tokio::spawn(async move {
            verify_post_reload_or_rollback(exe, marker, http_addr, ha_w, cluster_w, ledger_w).await;
        })
    });

    let mut interrupted = false;
    #[cfg(unix)]
    {
        let mut term = signal(SignalKind::terminate())?;
        let mut int = signal(SignalKind::interrupt())?;
        tokio::select! {
            _ = term.recv() => {}
            _ = int.recv() => interrupted = true,
        }
    }
    #[cfg(not(unix))]
    {
        let _ = tokio::signal::ctrl_c().await;
        interrupted = true;
    }
    if let Some(wd) = upgrade_watchdog {
        wd.abort();
    }
    if !interrupted {
        tasks_worker.leave();
    }
    me::stop_token_commands();
    if let Some(tr) = target_runner {
        tr.shutdown();
    }
    if let Some(oh) = o11y_handle {
        oh.shutdown().await;
    }
    if let Some(zh) = zt_handle {
        zh.shutdown().await;
    }
    if let Some(th) = tray_handle {
        th.shutdown().await;
    }
    supervisor.shutdown();
    sync_core.stop();
    if let Some(rl) = rns_lan_handle {
        rl.stop().await;
    }
    if let Some(bp) = zt_browser_proxy_handle {
        bp.stop().await;
    }
    mesh_fabric.shutdown();
    tasks_worker.shutdown();
    network_worker.shutdown();
    shared_zap.stop();
    chain_running.store(false, std::sync::atomic::Ordering::SeqCst);
    let _ = tokio::time::timeout(system_vm::shutdown_budget(), async {
        // A service manager's stop is most often a restart. A person's interrupt ends it all.
        if interrupted {
            engine.unload().await;
        } else {
            engine.leave().await;
        }
        services.close(!interrupted).await;
        for h in ha_hooks {
            h.shutdown().await;
        }
        ha_sub.stop_embedded().await;
        table.stop_all().await;
        if let Some(ec) = embedded_chain {
            let _ = tokio::task::spawn_blocking(move || ec.shutdown()).await;
        }
    })
    .await;
    let _ = std::fs::remove_file(paths::socket());
    #[cfg(unix)]
    if let Some(p) = local_zap_sock_path {
        let _ = std::fs::remove_file(p);
    }
    let _ = std::fs::remove_file(pidfile);
    Ok(())
}

/// Post-reload readiness watchdog: verifies local UDS ZAP (`/v1/node`), HA quorum
/// (when HA is enabled), and active `SystemVm` readiness within 45 seconds.
/// Clears the pending marker on success or atomically restores `.hanzo-rollback/`
/// and reloads on timeout.
async fn verify_post_reload_or_rollback(
    exe: std::path::PathBuf,
    marker: ha::upgrade::PendingUpgradeMarker,
    http_addr: String,
    ha_sub: Arc<ha::Ha>,
    cluster_core: Arc<cluster::ClusterCore>,
    ledger: Arc<ledger::Ledger>,
) {
    let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(45);
    let mut last_reason = String::from("readiness check did not complete");
    loop {
        let local_ok = probe_local_node_ready(&http_addr).await;
        let ha_ok = ha_sub.is_disabled() || (ha_sub.is_native_running() && ha_sub.has_quorum());
        let sys_vm = cluster_core.system_vm();
        let vm_ok = !(sys_vm.is_enabled() && sys_vm.is_active()) || cluster_core.is_ready();

        if local_ok && ha_ok && vm_ok {
            ha::upgrade::confirm_post_reload_healthy(&exe);
            ledger.record(
                "hanzod",
                "ha.upgrade.verified",
                &format!("plan={} version={}", marker.plan_id, marker.target_version),
            );
            ha_sub.notify_upgrade_coordinator();
            return;
        }
        last_reason = format!("local_ok={local_ok} ha_ok={ha_ok} vm_ok={vm_ok}");
        if tokio::time::Instant::now() >= deadline {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(500)).await;
    }

    match ha::upgrade::rollback_pending_upgrade(&exe, &last_reason) {
        Ok(backup) => {
            eprintln!(
                "hanzod upgrade: post-reload readiness failed ({last_reason}); restored {} from {} and reloading",
                exe.display(),
                backup.display()
            );
            ledger.record(
                "hanzod",
                "ha.upgrade.rollback",
                &format!(
                    "plan={} version={} reason={last_reason}",
                    marker.plan_id, marker.target_version
                ),
            );
            let _ = sync::schedule_self_reload();
        }
        Err(e) => {
            eprintln!(
                "hanzod upgrade: post-reload readiness failed ({last_reason}) and rollback failed: {e}"
            );
        }
    }
}

/// Probe local daemon health preferring local UDS ZAP (`paths::socket()`, `0600`)
/// before falling back to loopback HTTP (`http://<http_addr>/v1/node`).
async fn probe_local_node_ready(http_addr: &str) -> bool {
    #[cfg(unix)]
    {
        let req = zap::Request {
            method: "GET".into(),
            target: "/v1/node".into(),
            headers: Vec::new(),
            body: Vec::new(),
        };
        if let Ok(resp) =
            socket::local_zap_call(&req, std::time::Duration::from_secs(2)).await
        {
            if resp.status < 400 {
                return true;
            }
        }
    }
    let url = format!("http://{http_addr}/v1/node");
    tokio::task::spawn_blocking(move || {
        ureq::get(&url)
            .timeout(std::time::Duration::from_secs(2))
            .call()
            .is_ok_and(|r| r.status() < 400)
    })
    .await
    .unwrap_or(false)
}

#[cfg(test)]
mod cli_tests {
    use super::*;

    fn s(items: &[&str]) -> Vec<String> {
        items.iter().map(|v| (*v).to_string()).collect()
    }

    #[test]
    fn bare_invocation_runs_daemon_and_chain_mode_overrides() {
        assert_eq!(parse_cli_args(&s(&[]), false), CliAction::RunDaemon);
        assert_eq!(
            parse_cli_args(&s(&["--stop-vms"]), false),
            CliAction::RunDaemonStopVms
        );
        assert_eq!(parse_cli_args(&s(&["--help"]), true), CliAction::ExecChain);
    }

    #[test]
    fn help_and_version_flags_never_start_daemon() {
        for flag in ["--help", "-h", "help"] {
            assert_eq!(parse_cli_args(&s(&[flag]), false), CliAction::Help);
        }
        for flag in ["--version", "-V", "version"] {
            assert_eq!(parse_cli_args(&s(&[flag]), false), CliAction::Version);
        }
    }

    #[test]
    fn unknown_flags_and_commands_are_rejected() {
        for bad in ["--no-such-flag", "-x", "devices", "--port=2379"] {
            assert_eq!(
                parse_cli_args(&s(&[bad]), false),
                CliAction::Unknown(bad.to_string())
            );
        }
    }

    #[test]
    fn resident_subcommands_handle_help_and_refuse_unknown_flags() {
        for (cmd, expected_help) in [
            ("ha-serve", HA_SERVE_USAGE),
            ("worker", WORKER_USAGE),
            ("status", STATUS_USAGE),
            ("ha-preflight", HA_PREFLIGHT_USAGE),
        ] {
            for flag in ["--help", "-h", "help"] {
                assert_eq!(
                    parse_cli_args(&s(&[cmd, flag]), false),
                    CliAction::SubcommandHelp(expected_help)
                );
            }
        }
        for cmd in ["ha-serve", "worker", "status"] {
            assert_eq!(
                parse_cli_args(&s(&[cmd, "--bogus"]), false),
                CliAction::UnknownSubcommandArg {
                    cmd,
                    arg: "--bogus".to_string(),
                }
            );
        }
        assert_eq!(
            parse_cli_args(&s(&["ha-preflight", "/etc/unit.conf"]), false),
            CliAction::HaPreflight(Some("/etc/unit.conf".to_string()))
        );
        assert_eq!(
            parse_cli_args(&s(&["ha-preflight", "/etc/unit.conf", "--extra"]), false),
            CliAction::UnknownSubcommandArg {
                cmd: "ha-preflight",
                arg: "--extra".to_string(),
            }
        );
    }

    #[test]
    fn public_rlvr_subcommand_routes_args_cleanly() {
        assert_eq!(
            parse_cli_args(&s(&["public-rlvr", "--help"]), false),
            CliAction::PublicRlvr(s(&["--help"]))
        );
        assert_eq!(
            parse_cli_args(&s(&["public-rlvr", "--model-sha", "abc", "--once"]), false),
            CliAction::PublicRlvr(s(&["--model-sha", "abc", "--once"]))
        );
    }
}
