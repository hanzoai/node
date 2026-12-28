// Copyright (C) 2026, Hanzo AI, Inc. All rights reserved.
// SPDX-License-Identifier: BSD-3-Clause-Eco

//! `hanzod` — the single unified Hanzo daemon per machine (HIP-1330).
//!
//! One Rust binary for:
//! - Local app & native Rust Dev runtime (`/v1/dev`, SQLite + `dev-core` + `dev-orchestrator`)
//! - Local inference (`/v1/ai`, `/v1/ai/catalog` — Metal offline from shared HF cache)
//! - Embedded blockchain validator (`/v1/chain` + `HANZOD_MODE=chain` self-exec)
//! - Local cloud host (`/v1/*`) & outbound WebTransport/ZAP relay (`link.rs`)
//! - Shared machine identity (`/v1/iam` via `hanzo-identity`) & platform/node status (`/v1/platform/health`, `/v1/node/*`)
//!
//! Owns `<data>/hanzo/hanzod.zap.sock` (0600) and loopback view `127.0.0.1:3690`.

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
mod mine;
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
mod queue;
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
mod worker;
mod zt;

use std::process::ExitCode;
use std::sync::{Arc, OnceLock};
use tokio::net::TcpListener;
#[cfg(unix)]
use tokio::signal::unix::{signal, SignalKind};
use zaphttp as zap;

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
usage: hanzod [command]

With no command, runs the daemon.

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
  install       install the service
  uninstall     remove the service";

fn main() -> ExitCode {
    // Install aws-lc-rs as the process-level rustls CryptoProvider before any
    // Tokio task or HTTP/WebTransport client initializes TLS; daemon enables
    // both `aws_lc_rs` (ML-KEM-1024 Pure-PQ) and `ring` features, so rustls
    // 0.23 panics without an explicit default provider.
    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();

    let active_brand = brand::current();

    let arg1 = std::env::args().nth(1);
    let chain_mode = std::env::var("HANZOD_MODE").as_deref() == Ok("chain");
    // Every long-running mode, before it opens a listener or a peer.
    #[cfg(unix)]
    if chain_mode || matches!(arg1.as_deref(), None | Some("worker" | "ha-serve")) {
        proc::raise_open_files();
    }

    // Self-exec chain mode invoked by Steward (preserves clean argv for `lux-node`).
    if chain_mode {
        return hanzo_chain::run_brand_id(active_brand.id());
    }

    match arg1.as_deref() {
        // These two take no arguments: asked for help, they print it and start nothing.
        Some("worker" | "ha-serve")
            if std::env::args()
                .skip(2)
                .any(|a| matches!(a.as_str(), "--help" | "-h" | "help")) =>
        {
            println!("{USAGE}");
            return ExitCode::SUCCESS;
        }
        Some("--version") | Some("-V") | Some("version") => {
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
        Some("chain") => {
            // Re-exec self with HANZOD_MODE=chain and stripped "chain" subcommand
            // so `lux_node::run` parses standard validator flags cleanly.
            let exe = match std::env::current_exe() {
                Ok(e) => e,
                Err(e) => {
                    eprintln!("hanzod chain: {e}");
                    return ExitCode::from(1);
                }
            };
            let rest: Vec<String> = std::env::args().skip(2).collect();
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
        Some("queue") => {
            let rest: Vec<String> = std::env::args().skip(2).collect();
            return ExitCode::from(queue::run(&rest) as u8);
        }
        Some("worker") => {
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
        Some("admit") => {
            let rest: Vec<String> = std::env::args().skip(2).collect();
            return ExitCode::from(queue::admit(&rest) as u8);
        }
        Some("si-at-home") => {
            let rest: Vec<String> = std::env::args().skip(2).collect();
            return ExitCode::from(si_at_home_cli::run(&rest) as u8);
        }
        Some("harden") => {
            let rest: Vec<String> = std::env::args().skip(2).collect();
            return ExitCode::from(hardening::run_harden(&rest) as u8);
        }
        Some("posture") => {
            let rest: Vec<String> = std::env::args().skip(2).collect();
            return ExitCode::from(hardening::run_posture(&rest) as u8);
        }
        Some("tap-up") => {
            let rest: Vec<String> = std::env::args().skip(2).collect();
            return ExitCode::from(hardening::run_tap_up(&rest) as u8);
        }
        Some("ha-preflight") => {
            // Read-only: evaluates the HA settings a restart would load.
            let (root, env) = match std::env::args().nth(2) {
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
        Some("ha-serve") => {
            // Standalone HA-only runner: Quasar consensus + etcd/kine + LP-0400 Keeper TCP.
            // No engine supervisors, mesh, tray, or chain; ideal for dedicated voters and shadow runs.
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
            return match rt.block_on(ha_serve_only()) {
                Ok(()) => ExitCode::SUCCESS,
                Err(e) => {
                    eprintln!("hanzod ha-serve: {e}");
                    ExitCode::from(1)
                }
            };
        }
        Some("install") => {
            let rest: Vec<String> = std::env::args().skip(2).collect();
            return ExitCode::from(service::run_install(&rest) as u8);
        }
        Some("uninstall") => {
            let rest: Vec<String> = std::env::args().skip(2).collect();
            return ExitCode::from(service::run_uninstall(&rest) as u8);
        }
        Some("status") => {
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
        Some("--help") | Some("-h") | Some("help") => {
            println!("{USAGE}");
            return ExitCode::SUCCESS;
        }
        // A second daemon would take the ports of the one this host runs, so only
        // a bare `hanzod` starts it.
        Some(other) => {
            eprintln!("hanzod: no command {other:?}\n{USAGE}");
            return ExitCode::from(2);
        }
        None => {}
    }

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
    if let Err(e) = rt.block_on(run()) {
        eprintln!("hanzod: {e}");
        return ExitCode::from(1);
    }
    ExitCode::SUCCESS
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
            _ = term.recv() => {}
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

async fn ha_serve_only() -> std::io::Result<()> {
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
    let _ = ha_sub.ensure_running().await?;
    let _sup = ha_sub.spawn_supervisor();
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
    ha_sub.stop_embedded().await;
    for h in ha_hooks {
        h.shutdown().await;
    }
    Ok(())
}

async fn run() -> std::io::Result<()> {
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
    engine.attach_ha(ha_sub.clone());
    let cluster_core = cluster::ClusterCore::new(ledger.clone(), upstream.clone());
    let coding_core = coding::CodingCore::new(dev_sub.clone(), ledger.clone());
    let lifecycle_sub = Arc::new(lifecycle::Lifecycle::new(
        cluster_core.clone(),
        engine.clone(),
        upstream.clone(),
        dev_sub.clone(),
        ledger.clone(),
    ));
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
    network_worker.set_shared_zap(shared_zap);
    let mesh_fabric = mesh::MeshFabric::new(mesh::MeshConfig::from_env_and_disk(), ledger.clone());
    let storage_core = storage::StorageCore::new(mesh_fabric.clone(), ledger.clone());
    let sync_core = sync::SyncCore::new(mesh_fabric.clone(), ledger.clone(), engine.clone());
    sync_core.attach_ha(ha_sub.clone());
    let apps_sub = Arc::new(app_services::AppServices::new());
    let si_at_home = Arc::new(si_at_home_api::SiAtHomeService::open_default(paths::data()));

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
        sandbox_vm::SandboxManager::new(ledger.clone()),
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
    let zt_handle = zt::maybe_spawn(&config());
    let _worker_handle = tasks_worker.spawn();
    let _network_worker_handle = network_worker.spawn();
    cluster_core.spawn_vm_node();
    let target_runner = gen_runner::maybe_spawn_target_runner();

    let origin = config()
        .get("signin_origin")
        .and_then(|v| v.as_str())
        .map(str::to_owned)
        .unwrap_or_else(|| SIGNIN_ORIGIN.into());
    let http = paths::resolve_http_addr(&config());
    let events_bus =
        events::StateBus::start(http.clone(), engine.clone(), Some(mesh_fabric.clone()));
    tokio::spawn(events_bus.clone().follow(agents));
    let (bus, mut link) = (events_bus.clone(), sync::link_changes());
    tokio::spawn(async move {
        while link.changed().await.is_ok() {
            bus.notify();
        }
    });
    let d = Arc::new(daemon::Daemon {
        table: table.clone(),
        verifier: Arc::new(auth::Verifier::new(origin).kept_at(paths::data().join("signin.json"))),
        engine: engine.clone(),
        apps: apps_sub,
        events: events_bus.clone(),
        si_at_home: Some(si_at_home),
    });

    let sock = socket::bind().await?;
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
    mesh_fabric.shutdown();
    tasks_worker.shutdown();
    network_worker.shutdown();
    chain_running.store(false, std::sync::atomic::Ordering::SeqCst);
    let _ = tokio::time::timeout(system_vm::shutdown_budget(), async {
        table.stop_all().await;
        engine.unload().await;
        ha_sub.stop_embedded().await;
        for h in ha_hooks {
            h.shutdown().await;
        }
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
