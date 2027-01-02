// Copyright (C) 2026, Hanzo AI, Inc. All rights reserved.
// SPDX-License-Identifier: BSD-3-Clause-Eco

//! In-process C-ABI library entry points for embedding `hanzod` inside iOS / mobile / desktop apps.

#![recursion_limit = "256"]

mod admit;
mod app_services;
mod attest;
mod auth;
mod bot;
mod brand;
pub mod bridge_plugin;
mod capacity;
mod catalog;
mod chain;
pub mod chain_native_zap;
mod ci_runner;
mod cloud;
mod cluster;
mod coding;
mod daemon;
mod dev;
mod dev_native;
#[cfg(unix)]
mod door;
pub mod disagg_router;
mod engine;
mod engine_spec;
mod events;
pub mod evo_chain;
pub mod evo_mining;
pub mod evo_quorum;
pub mod explorer_plugin;
mod gen_runner;
pub mod ha;
pub mod hardening;
pub mod hip0310_economics;
mod http;
mod inventory;
mod ledger;
mod lifecycle;
mod link;
mod local_db;
mod local_models;
pub mod local_zap;
pub mod zap_client;
pub mod zap_ws;
mod machine;
mod me;
mod memory_admission;
mod mesh;
mod mesh_cloud;
pub mod mesh_rns;
mod mine;
pub mod native_rpc_compat;
pub mod network_worker;
pub mod node_capabilities;
mod o11y;
mod org;
pub mod paths;
mod pins;
mod plugin;
mod proc;
mod profiles;
pub mod public_rlvr;
mod queue;
mod realtime_proxy;
mod reconcile;
mod research;
mod routes;
mod rekey;
mod runtimes;
pub mod safe_plugin;
mod sandbox_vm;
pub mod si_at_home;
pub mod si_at_home_api;
pub mod si_at_home_cli;
pub mod si_at_home_zap;
mod settle;
mod socket;
mod storage;
mod storage_admission;
mod sync;
mod system_vm;
mod table;
pub mod tasks_worker;
mod team;
mod tee;
pub mod vm_manager;
mod vm_node;
pub mod vm_zap;
mod worker;
#[allow(dead_code)]
mod zt;

use std::ffi::{CStr, CString};
use std::os::raw::{c_char, c_int};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use tokio::net::TcpListener;
use tokio::sync::oneshot;
use hanzo_zap as zap;

const SIGNIN_ORIGIN: &str = "https://hanzo.ai";
const CHAIN_RELEASES: &str = "https://github.com/hanzoai/node/releases/download";

struct RuntimeHandle {
    shutdown: Option<oneshot::Sender<()>>,
    port: u16,
    data_dir: String,
}

static RUNNING: AtomicBool = AtomicBool::new(false);
static HANDLE: OnceLock<Mutex<Option<RuntimeHandle>>> = OnceLock::new();

fn handle_cell() -> &'static Mutex<Option<RuntimeHandle>> {
    HANDLE.get_or_init(|| Mutex::new(None))
}

fn config() -> serde_json::Value {
    std::fs::read(paths::data().join("hanzod.json"))
        .ok()
        .and_then(|b| serde_json::from_slice(&b).ok())
        .unwrap_or_default()
}

/// Start the embedded `hanzod` daemon on a background thread.
/// Returns 0 on success (including when already running), non-zero on error.
///
/// # Safety
/// `data_dir` must be null or point to a NUL-terminated string.
#[no_mangle]
pub unsafe extern "C" fn hanzod_ffi_start(data_dir: *const c_char, port: u16) -> c_int {
    let mut guard = match handle_cell().lock() {
        Ok(g) => g,
        Err(_) => return -1,
    };
    if RUNNING.load(Ordering::SeqCst) {
        return 0;
    }
    #[cfg(target_os = "linux")]
    let instance = match socket::claim(brand::current()) {
        Ok(instance) => instance,
        Err(_) => return -3,
    };
    #[cfg(unix)]
    proc::raise_open_files();

    let dir_str = if !data_dir.is_null() {
        match unsafe { CStr::from_ptr(data_dir) }.to_str() {
            Ok(s) if !s.trim().is_empty() => {
                std::env::set_var("HANZO_DATA_DIR", s.trim());
                s.trim().to_string()
            }
            _ => paths::data().display().to_string(),
        }
    } else {
        paths::data().display().to_string()
    };

    let listen_port = if port == 0 { 3690 } else { port };
    let (tx, rx) = oneshot::channel::<()>();
    let (ready_tx, ready_rx) = std::sync::mpsc::channel::<Result<(), String>>();

    let spawn_res = std::thread::Builder::new()
        .name("hanzod-embedded".into())
        .spawn(move || {
            #[cfg(target_os = "linux")]
            let _instance = instance;
            let rt = match tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
            {
                Ok(r) => r,
                Err(e) => {
                    let _ = ready_tx.send(Err(e.to_string()));
                    return;
                }
            };
            rt.block_on(async move {
                let sock = match socket::bind().await {
                    Ok(sock) => sock,
                    Err(e) => {
                        let _ = ready_tx.send(Err(e.to_string()));
                        return;
                    }
                };
                let data = paths::data();
                let _ = std::fs::create_dir_all(&data);
                let pins = Arc::new(pins::Pins::load(&data.join("pins.json")));
                let ledger = Arc::new(ledger::Ledger::open(data.join("ledger")));
                let table_cell: Arc<OnceLock<Arc<table::Table>>> = Arc::new(OnceLock::new());
                let upstream: cloud::Upstream = Arc::new(Mutex::new(None));
                let chain_pins = match steward::Pins::parse(pins::COMPILED) {
                    Ok(p) => p,
                    Err(e) => {
                        let _ = ready_tx.send(Err(e.to_string()));
                        return;
                    }
                };
                let mut steward_inner = steward::Steward::new(
                    data.join("chain"),
                    paths::bin(),
                    CHAIN_RELEASES.into(),
                    chain_pins,
                );
                if let Ok(exe) = std::env::current_exe() {
                    steward_inner = steward_inner.with_embedded_exe(exe);
                }
                let steward = Arc::new(steward_inner);
                let engine = Arc::new(engine::Engine::new(pins.clone()));
                engine.spawn_idle_reaper();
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
                let cluster_core = cluster::ClusterCore::new(ledger.clone(), upstream.clone());
                cluster_core.attach_ha(ha_sub.clone());
                ha_sub.attach_system_vm(cluster_core.system_vm());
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
                network_worker.set_shared_zap(shared_zap);
                let mesh_fabric =
                    mesh::MeshFabric::new(mesh::MeshConfig::from_env_and_disk(), ledger.clone());
                let rns_router = match mesh_rns::build_node_rns_router(
                    &ha_sub,
                    mesh_fabric.advertise_ip(),
                    Some(mesh_fabric.hostname()),
                    false,
                ) {
                    Ok(router) => {
                        ha_sub.attach_rns_router(router.clone());
                        mesh_fabric.attach_rns_router(router.clone());
                        Some(router)
                    }
                    Err(_) => None,
                };
                let storage_core = storage::StorageCore::new(mesh_fabric.clone(), ledger.clone());
                let sync_core =
                    sync::SyncCore::new(mesh_fabric.clone(), ledger.clone(), engine.clone());
                sync_core.attach_ha(ha_sub.clone());
                let apps_sub = Arc::new(app_services::AppServices::new());
                let si_at_home =
                    Arc::new(si_at_home_api::SiAtHomeService::open_default(data.clone()));
                let origin = config()
                    .get("signin_origin")
                    .and_then(|v| v.as_str())
                    .map(str::to_owned)
                    .unwrap_or_else(|| SIGNIN_ORIGIN.into());
                let verifier =
                    Arc::new(auth::Verifier::new(origin).kept_at(paths::data().join("signin.json")));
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
                    ha_sub.clone(),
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
                    sandbox_sub,
                    engine.clone(),
                    Arc::new(catalog::Catalog::new(engine.clone(), ledger.clone())),
                    Arc::new(profiles::Profiles::new(paths::data().join("profiles"))),
                    si_at_home.clone(),
                    Arc::new(chain::Chain {
                        steward,
                        ledger,
                        embedded: None,
                    }),
                    Arc::new(routes::SafePlugin::from_env()),
                    Arc::new(routes::BridgePlugin::from_env()),
                    Arc::new(routes::ExplorerPlugin::from_env()),
                ];
                let table = Arc::new(table::Table::new(subs));
                if let Err(violations) = table.validate_canonical_prefixes() {
                    let _ = ready_tx.send(Err(format!(
                        "route conformance violation: {}",
                        violations.join("; ")
                    )));
                    return;
                }
                let _ = table_cell.set(table.clone());
                cluster_core.autostart_if_enabled().await;
                let _ha_handle = ha_sub.spawn_supervisor();
                let _worker_handle = tasks_worker.spawn();
                let _network_worker_handle = network_worker.spawn();
                cluster_core.spawn_vm_node();
                let target_runner = gen_runner::maybe_spawn_target_runner();

                let addr = format!("127.0.0.1:{listen_port}");
                let events_bus = events::StateBus::start(
                    addr.clone(),
                    engine.clone(),
                    Some(mesh_fabric.clone()),
                );
                tokio::spawn(events_bus.clone().follow(agents));
                let d = Arc::new(daemon::Daemon {
                    table: table.clone(),
                    verifier,
                    engine: engine.clone(),
                    apps: apps_sub,
                    events: events_bus.clone(),
                    si_at_home: Some(si_at_home),
                });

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
                            Err(_) => None,
                        }
                    } else {
                        None
                    }
                };
                let _ = mesh_fabric.spawn_background().await;
                let rns_lan_handle = match rns_router {
                    Some(router) => mesh_rns::start_lan_discovery(
                        router,
                        mesh_rns::RnsLanConfig::from_env(),
                    )
                    .await
                    .ok()
                    .flatten(),
                    None => None,
                };
                storage_core.spawn_watcher();
                sync_core.spawn_background();
                match TcpListener::bind(&addr).await {
                    Ok(l) => {
                        tokio::spawn(http::serve(l, d.clone()));
                        RUNNING.store(true, Ordering::SeqCst);
                        let _ = ready_tx.send(Ok(()));
                    }
                    Err(e) => {
                        let _ = ready_tx.send(Err(format!("bind {addr}: {e}")));
                        return;
                    }
                }

                let _ = rx.await;
                if let Some(tr) = target_runner {
                    tr.shutdown();
                }
                supervisor.shutdown();
                sync_core.stop();
                if let Some(rl) = rns_lan_handle {
                    rl.stop().await;
                }
                mesh_fabric.shutdown();
                tasks_worker.shutdown();
                network_worker.shutdown();
                table.stop_all().await;
                engine.unload().await;
                services.close(false).await;
                let _ = std::fs::remove_file(paths::socket());
                #[cfg(unix)]
                if let Some(p) = local_zap_sock_path {
                    let _ = std::fs::remove_file(p);
                }
                RUNNING.store(false, Ordering::SeqCst);
            });
        });

    if spawn_res.is_err() {
        return -2;
    }

    match ready_rx.recv_timeout(std::time::Duration::from_secs(5)) {
        Ok(Ok(())) => {
            *guard = Some(RuntimeHandle {
                shutdown: Some(tx),
                port: listen_port,
                data_dir: dir_str,
            });
            0
        }
        _ => -3,
    }
}

/// Stop the embedded `hanzod` daemon if running.
#[no_mangle]
pub extern "C" fn hanzod_ffi_stop() -> c_int {
    let mut guard = match handle_cell().lock() {
        Ok(g) => g,
        Err(_) => return -1,
    };
    if let Some(mut handle) = guard.take() {
        if let Some(tx) = handle.shutdown.take() {
            let _ = tx.send(());
        }
    }
    RUNNING.store(false, Ordering::SeqCst);
    0
}

/// Returns 1 if the embedded `hanzod` daemon is currently running, 0 otherwise.
#[no_mangle]
pub extern "C" fn hanzod_ffi_running() -> c_int {
    if RUNNING.load(Ordering::SeqCst) {
        1
    } else {
        0
    }
}

/// Returns a newly allocated JSON string describing daemon status; free with `hanzod_ffi_free_string`.
#[no_mangle]
pub extern "C" fn hanzod_ffi_status_json() -> *mut c_char {
    let (port, data_dir) = handle_cell()
        .lock()
        .ok()
        .and_then(|g| g.as_ref().map(|h| (h.port, h.data_dir.clone())))
        .unwrap_or_else(|| (3690, paths::data().display().to_string()));
    let payload = serde_json::json!({
        "running": RUNNING.load(Ordering::SeqCst),
        "version": env!("CARGO_PKG_VERSION"),
        "harness": dev_native::HARNESS_NAME,
        "harness_version": dev_native::HARNESS_VERSION,
        "port": port,
        "dataDir": data_dir,
        "sole_desktop_backend": true,
        "disagg_routing": disagg_router::disagg_routing_summary(),
        "capabilities": {
            "dev": dev_native::HARNESS_NAME,
            "coding": dev_native::HARNESS_NAME,
            "research": "rust-native",
            "bot": "rust-native",
            "team": "rust-native",
            "tasks": "linked-worker",
            "lifecycle": "desired-state-reconciler",
            "universe": "reconciler",
            "operator": "native",
            "cluster": "k3s-orchestrator",
            "chain": "embedded",
            "engine": "managed",
            "cloud": true,
            "apps": "dir+zip+mcp",
            "zap": true
        },
        "routes": ["/healthz", "/readyz", "/metrics", "/.well-known/hanzo-standard.json", "/v1/platform/health", "/v1/platform/capabilities", "/v1/node", "/v1/node/health", "/v1/node/capabilities", "/v1/node/capacity", "/v1/node/worker", "/v1/node/network-worker", "/v1/node/worker/grants", "/v1/node/mine", "/v1/node/share-policy", "/v1/iam", "/v1/apps", "/v1/mcp", "/apps/{id}/", "/v1/lifecycle", "/v1/reconcile", "/v1/dev", "/v1/agent", "/v1/agents", "/v1/research", "/v1/research/harnesses", "/v1/research/bench", "/v1/bot", "/v1/team", "/v1/cluster", "/v1/k3s", "/v1/chain", "/v1/safe", "/v1/bridge", "/v1/explorer", "/v1/ai", "/v1/ai/catalog", "/v1/ai/profiles", "/v1/si-at-home"],
    });
    match CString::new(payload.to_string()) {
        Ok(cs) => cs.into_raw(),
        Err(_) => std::ptr::null_mut(),
    }
}

/// Frees a string returned by `hanzod_ffi_status_json`.
///
/// # Safety
/// `ptr` must be null or an unfreed pointer returned by `hanzod_ffi_status_json`.
#[no_mangle]
pub unsafe extern "C" fn hanzod_ffi_free_string(ptr: *mut c_char) {
    if !ptr.is_null() {
        unsafe {
            drop(CString::from_raw(ptr));
        }
    }
}

#[cfg(test)]
mod route_conformance_tests {
    use super::*;

    #[tokio::test]
    async fn registered_subsystems_pass_canonical_route_conformance_guard() {
        let tmp = tempfile::tempdir().unwrap();
        let pins = Arc::new(pins::Pins::load(&tmp.path().join("pins.json")));
        let ledger = Arc::new(ledger::Ledger::open(tmp.path().join("ledger")));
        let table_cell: Arc<OnceLock<Arc<table::Table>>> = Arc::new(OnceLock::new());
        let upstream: cloud::Upstream = Arc::new(Mutex::new(None));
        let chain_pins = steward::Pins::parse(pins::COMPILED).unwrap();
        let steward = Arc::new(steward::Steward::new(
            tmp.path().join("chain"),
            tmp.path().join("bin"),
            CHAIN_RELEASES.into(),
            chain_pins,
        ));
        let engine = Arc::new(engine::Engine::new(pins.clone()));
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
        let cluster_core = cluster::ClusterCore::new(ledger.clone(), upstream.clone());
        let coding_core = coding::CodingCore::new(dev_sub.clone(), ledger.clone());
        let lifecycle_sub = Arc::new(lifecycle::Lifecycle::new(
            cluster_core.clone(),
            engine.clone(),
            upstream.clone(),
            dev_sub.clone(),
            ledger.clone(),
        ));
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
        let mesh_fabric =
            mesh::MeshFabric::new(mesh::MeshConfig::from_env_and_disk(), ledger.clone());
        let storage_core = storage::StorageCore::new(mesh_fabric.clone(), ledger.clone());
        let sync_core = sync::SyncCore::new(mesh_fabric.clone(), ledger.clone(), engine.clone());
        let apps_sub = Arc::new(app_services::AppServices::new());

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
                tasks_worker,
                network_worker,
                engine: Some(engine.clone()),
                mesh: mesh_fabric.clone(),
                sync: sync_core.clone(),
                ha: None,
                research: research_sub.clone(),
            }),
            Arc::new(routes::Iam),
            Arc::new(mesh::MeshSub {
                fabric: mesh_fabric,
            }),
            Arc::new(storage::StorageSub { core: storage_core }),
            Arc::new(sync::SyncSub {
                core: sync_core,
                ledger: ledger.clone(),
            }),
            reconcile::UniverseReconciler::new(ledger.clone()),
            apps_sub.clone(),
            Arc::new(app_services::McpSub::new(apps_sub)),
            lifecycle_sub,
            Arc::new(cloud::Cloud::new(pins, upstream)),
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
            Arc::new(ci_runner::CiRunnerSub {
                runner: ci_runner::CiRunner::new(ledger.clone()),
            }),
            bot_sub,
            team_sub,
            Arc::new(cluster::ClusterSub {
                core: cluster_core.clone(),
                prefix: "/v1/cluster",
                name: "cluster",
            }),
            Arc::new(cluster::ClusterSub {
                core: cluster_core,
                prefix: "/v1/k3s",
                name: "k3s",
            }),
            vm_manager::VmManager::new(ledger.clone()),
            sandbox_vm::SandboxManager::new(ledger.clone()),
            engine.clone(),
            Arc::new(catalog::Catalog::new(engine, ledger.clone())),
            Arc::new(profiles::Profiles::new(tmp.path().join("profiles"))),
            Arc::new(si_at_home_api::SiAtHomeService::open_default(
                tmp.path().to_path_buf(),
            )),
            Arc::new(chain::Chain {
                steward,
                ledger,
                embedded: None,
            }),
            Arc::new(routes::SafePlugin::from_env()),
            Arc::new(routes::BridgePlugin::from_env()),
            Arc::new(routes::ExplorerPlugin::from_env()),
        ];

        let table = table::Table::new(subs);
        assert!(
            table.validate_canonical_prefixes().is_ok(),
            "registered hanzod subsystems violated canonical /v1/<svc> contract: {:?}",
            table.validate_canonical_prefixes()
        );
        let prefixes: Vec<&str> = table.prefixes().into_iter().map(|(p, _, _)| p).collect();
        for required in [
            "/v1/platform",
            "/v1/node",
            "/v1/iam",
            "/v1/ai",
            "/v1/ai/catalog",
            "/v1/safe",
            "/v1/bridge",
            "/v1/explorer",
        ] {
            assert!(
                prefixes.contains(&required),
                "missing required canonical prefix {required}"
            );
        }
        for forbidden in [
            "/__local",
            "/__cloud",
            "/api",
            "/v1/identity",
            "/v1/secrets",
            "/v1/hanzod",
            "/v1/engine",
        ] {
            assert!(
                !prefixes.contains(&forbidden),
                "forbidden prefix {forbidden} must not be registered"
            );
        }
    }
}
