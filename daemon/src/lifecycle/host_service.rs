// Copyright (C) 2026, Hanzo AI, Inc. All rights reserved.
// SPDX-License-Identifier: BSD-3-Clause-Eco

//! Uniform host-level core infrastructure service specifications and Quasar HA / ZapDB wiring.
//!
//! When core infra binaries (`hanzo-edge`, `hanzo-sql`, `hanzo-kv`, `hanzo-s3`,
//! `hanzo-datastore`, `hanzo-git`, `hanzo-cloud`, `hanzo-iam`, `hanzo-search`) are present
//! on the host, `hanzod` supervises them directly as managed child processes wired to its
//! shared Pure-PQ Quasar HA binary ZAP plane (`127.0.0.1:9999`) and per-service ZapDB data
//! directories, without requiring a K8s VM or `kubectl`.

use super::state::canonical_service_name;
use std::path::{Path, PathBuf};

/// Default loopback address of `hanzod`'s shared Pure-PQ Quasar HA binary ZAP listener.
pub const DEFAULT_QUASAR_ZAP_ADDR: &str = "127.0.0.1:9999";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HostServiceSpec {
    pub name: &'static str,
    pub binaries: &'static [&'static str],
    pub default_args: &'static [&'static str],
    pub default_port: u16,
}

/// Resolve the host-supervised specification for a core infrastructure platform service.
///
/// Returns `None` for `engine` (supervised by `Arc<Engine>`) and services without a
/// host-binary specification.
pub fn host_service_spec(name: &str) -> Option<HostServiceSpec> {
    let canon = canonical_service_name(name)?;
    match canon {
        "edge" => Some(HostServiceSpec {
            name: "edge",
            binaries: &["hanzo-edge", "edge"],
            default_args: &[],
            default_port: 8080,
        }),
        "sql" => Some(HostServiceSpec {
            name: "sql",
            binaries: &["hanzo-sql", "sqld"],
            default_args: &[],
            default_port: 5432,
        }),
        "kv" => Some(HostServiceSpec {
            name: "kv",
            binaries: &["hanzo-kv"],
            default_args: &[],
            default_port: 6379,
        }),
        "storage" => Some(HostServiceSpec {
            name: "storage",
            binaries: &["hanzo-s3", "s3"],
            default_args: &[],
            default_port: 9001,
        }),
        "datastore" => Some(HostServiceSpec {
            name: "datastore",
            binaries: &["hanzo-datastore"],
            default_args: &[],
            default_port: 9000,
        }),
        "git" => Some(HostServiceSpec {
            name: "git",
            binaries: &["hanzo-git"],
            default_args: &[],
            default_port: 3030,
        }),
        "cloud" => Some(HostServiceSpec {
            name: "cloud",
            binaries: &["hanzo-cloud", "cloud"],
            default_args: &[],
            default_port: 8000,
        }),
        "iam" => Some(HostServiceSpec {
            name: "iam",
            binaries: &["hanzo-iam", "iam"],
            default_args: &[],
            default_port: 8001,
        }),
        "search" => Some(HostServiceSpec {
            name: "search",
            binaries: &["hanzo-search"],
            default_args: &[],
            default_port: 7700,
        }),
        _ => None,
    }
}

fn strip_zap_addr(raw: &str) -> String {
    let trimmed = raw.trim();
    let Some(tail) = crate::zap_ws::strip_zap_scheme(trimmed) else {
        return trimmed.to_string();
    };
    let authority = tail.split(['/', '?', '#']).next().unwrap_or("").trim();
    if authority.is_empty() {
        return String::new();
    }
    if let Some(after_open) = authority.strip_prefix('[') {
        if let Some((host, rest)) = after_open.split_once(']') {
            if rest.is_empty() {
                return format!("[{host}]:{}", crate::zap_ws::ZAP_DEFAULT_PORT);
            }
        }
        return authority.to_string();
    }
    if authority.contains(':') {
        authority.to_string()
    } else {
        format!("{authority}:{}", crate::zap_ws::ZAP_DEFAULT_PORT)
    }
}

/// Build the uniform environment wiring a host-managed infra service to `hanzod`'s shared
/// Quasar HA binary ZAP plane and its dedicated ZapDB data directory.
pub fn host_service_env(
    spec: &HostServiceSpec,
    data_root: &Path,
    quasar_zap_addr: &str,
    pq_tls_dir: &Path,
) -> Vec<(String, String)> {
    let bare = strip_zap_addr(quasar_zap_addr);
    let addr = if bare.is_empty() {
        DEFAULT_QUASAR_ZAP_ADDR
    } else {
        bare.as_str()
    };
    let tls_dir = pq_tls_dir.display().to_string();
    let service_data_dir = data_root.join(spec.name).display().to_string();
    vec![
        ("HA_ENDPOINTS".to_string(), format!("zap+pq://{addr}")),
        ("HA_QUASAR_ZAP_ADDR".to_string(), addr.to_string()),
        ("HA_QUASAR_TLS_DIR".to_string(), tls_dir),
        ("HANZO_ZAP_ADDR".to_string(), addr.to_string()),
        ("HANZO_SERVICE".to_string(), spec.name.to_string()),
        ("HANZO_DATA_DIR".to_string(), service_data_dir),
        ("HANZO_KV_ENGINE".to_string(), "zapdb".to_string()),
    ]
}

/// Resolve the first available host binary for `spec` using `find_fn`.
pub fn resolve_host_service_bin(
    spec: &HostServiceSpec,
    find_fn: impl Fn(&str) -> Option<PathBuf>,
) -> Option<PathBuf> {
    spec.binaries.iter().find_map(|bin| find_fn(bin))
}

/// Resolve the loopback Quasar HA binary ZAP address for host-managed infra services.
pub fn resolve_quasar_zap_addr() -> String {
    for key in [
        "HA_QUASAR_ZAP_ADDR",
        "HANZO_ZAP_ADDR",
        "HANZO_ZAP_PORT",
        "HANZO_HA_QUASAR_ZAP_LISTEN",
        "HANZO_QUASAR_ZAP_LISTEN",
    ] {
        if let Ok(raw) = std::env::var(key) {
            let trimmed = raw.trim();
            if trimmed.is_empty() {
                continue;
            }
            if matches!(
                trimmed.to_ascii_lowercase().as_str(),
                "1" | "true" | "on" | "yes" | "default"
            ) {
                return DEFAULT_QUASAR_ZAP_ADDR.to_string();
            }
            if let Ok(port) = trimmed.parse::<u16>() {
                if port == 0 {
                    continue;
                }
                return format!("127.0.0.1:{port}");
            }
            let bare = strip_zap_addr(trimmed);
            if bare.is_empty() {
                continue;
            }
            if let Some(port) = bare.strip_prefix("0.0.0.0:") {
                return format!("127.0.0.1:{port}");
            }
            if let Some(port) = bare.strip_prefix("[::]:") {
                return format!("127.0.0.1:{port}");
            }
            if let Some(port) = bare.strip_prefix(':') {
                return format!("127.0.0.1:{port}");
            }
            if bare == "0.0.0.0" || bare == "[::]" || bare == "127.0.0.1" {
                return DEFAULT_QUASAR_ZAP_ADDR.to_string();
            }
            return bare;
        }
    }
    DEFAULT_QUASAR_ZAP_ADDR.to_string()
}

/// Resolve the Pure-PQ mTLS certificate directory shared with `hanzod`'s Quasar ZAP plane.
pub fn resolve_pq_tls_dir(data_root: &Path) -> PathBuf {
    for key in ["HA_QUASAR_TLS_DIR", "HANZO_PQ_TLS_DIR", "ZAP_TLS_DIR"] {
        if let Ok(raw) = std::env::var(key) {
            let trimmed = raw.trim();
            if !trimmed.is_empty() {
                return PathBuf::from(trimmed);
            }
        }
    }
    if let Some(home) = dirs::home_dir() {
        let local_prod = home.join("local-prod").join("pq-zap-tls");
        if local_prod.is_dir() {
            return local_prod;
        }
    }
    let etc_dir = PathBuf::from("/etc/hanzo/pq-tls");
    if etc_dir.is_dir() {
        return etc_dir;
    }
    data_root.join("pq-tls")
}

#[cfg(test)]
mod tests {
    use super::super::state::{default_service_endpoint, PLATFORM_SERVICES};
    use super::*;
    use std::collections::BTreeMap;

    #[test]
    fn canonical_service_names_and_endpoints_cover_core_infra_fleet() {
        for expected in [
            "edge",
            "sql",
            "kv",
            "storage",
            "datastore",
            "git",
            "cloud",
            "iam",
            "engine",
            "analytics",
            "insights",
            "commerce",
            "search",
        ] {
            assert!(
                PLATFORM_SERVICES.contains(&expected),
                "missing '{expected}' in PLATFORM_SERVICES"
            );
            assert!(
                default_service_endpoint(expected).is_some(),
                "missing default endpoint for '{expected}'"
            );
        }

        assert_eq!(canonical_service_name("edge"), Some("edge"));
        assert_eq!(canonical_service_name("hanzo-edge"), Some("edge"));
        assert_eq!(canonical_service_name("sql"), Some("sql"));
        assert_eq!(canonical_service_name("hanzo-sql"), Some("sql"));
        assert_eq!(canonical_service_name("sqld"), Some("sql"));
        assert_eq!(canonical_service_name("postgres"), Some("sql"));
        assert_eq!(canonical_service_name("kv"), Some("kv"));
        assert_eq!(canonical_service_name("hanzo-kv"), Some("kv"));
        assert_eq!(canonical_service_name("redis"), Some("kv"));
        assert_eq!(canonical_service_name("git"), Some("git"));
        assert_eq!(canonical_service_name("hanzo-git"), Some("git"));
        assert_eq!(canonical_service_name("s3"), Some("storage"));
        assert_eq!(canonical_service_name("hanzo-s3"), Some("storage"));
        assert_eq!(canonical_service_name("hanzo-datastore"), Some("datastore"));
        assert_eq!(canonical_service_name("hanzo-search"), Some("search"));

        assert_eq!(
            default_service_endpoint("edge").as_deref(),
            Some("http://127.0.0.1:8080")
        );
        assert_eq!(
            default_service_endpoint("sql").as_deref(),
            Some("postgres://127.0.0.1:5432")
        );
        assert_eq!(
            default_service_endpoint("kv").as_deref(),
            Some("redis://127.0.0.1:6379")
        );
        assert_eq!(
            default_service_endpoint("git").as_deref(),
            Some("http://127.0.0.1:3030")
        );
    }

    #[test]
    fn host_service_spec_covers_all_core_infra_services() {
        let cases: &[(&str, &str, &[&str], u16)] = &[
            ("edge", "edge", &["hanzo-edge", "edge"], 8080),
            ("sql", "sql", &["hanzo-sql", "sqld"], 5432),
            ("kv", "kv", &["hanzo-kv"], 6379),
            ("storage", "storage", &["hanzo-s3", "s3"], 9001),
            ("s3", "storage", &["hanzo-s3", "s3"], 9001),
            ("datastore", "datastore", &["hanzo-datastore"], 9000),
            ("git", "git", &["hanzo-git"], 3030),
            ("cloud", "cloud", &["hanzo-cloud", "cloud"], 8000),
            ("iam", "iam", &["hanzo-iam", "iam"], 8001),
            ("search", "search", &["hanzo-search"], 7700),
        ];

        for (query, expected_name, expected_bins, expected_port) in cases {
            let spec = host_service_spec(query)
                .unwrap_or_else(|| panic!("expected HostServiceSpec for '{query}'"));
            assert_eq!(spec.name, *expected_name);
            assert_eq!(spec.binaries, *expected_bins);
            assert!(spec.default_args.is_empty());
            assert_eq!(spec.default_port, *expected_port);
        }

        assert!(host_service_spec("engine").is_none());
        assert!(host_service_spec("unknown-svc").is_none());
    }

    #[test]
    fn host_service_env_wires_quasar_ha_zap_and_zapdb() {
        let data_root = Path::new("/var/lib/hanzo/services");
        let pq_tls_dir = Path::new("/etc/hanzo/pq-tls");

        for name in [
            "edge",
            "sql",
            "kv",
            "storage",
            "datastore",
            "git",
            "cloud",
            "iam",
            "search",
        ] {
            let spec = host_service_spec(name).unwrap();
            let env_map: BTreeMap<String, String> =
                host_service_env(&spec, data_root, DEFAULT_QUASAR_ZAP_ADDR, pq_tls_dir)
                    .into_iter()
                    .collect();

            assert_eq!(
                env_map.get("HA_ENDPOINTS").map(String::as_str),
                Some("zap+pq://127.0.0.1:9999")
            );
            assert_eq!(
                env_map.get("HA_QUASAR_ZAP_ADDR").map(String::as_str),
                Some("127.0.0.1:9999")
            );
            assert_eq!(
                env_map.get("HA_QUASAR_TLS_DIR").map(String::as_str),
                Some("/etc/hanzo/pq-tls")
            );
            assert_eq!(
                env_map.get("HANZO_ZAP_ADDR").map(String::as_str),
                Some("127.0.0.1:9999")
            );
            assert_eq!(
                env_map.get("HANZO_SERVICE").map(String::as_str),
                Some(spec.name)
            );
            let expected_data_dir = data_root.join(spec.name).display().to_string();
            assert_eq!(
                env_map.get("HANZO_DATA_DIR").map(String::as_str),
                Some(expected_data_dir.as_str())
            );
            assert_eq!(
                env_map.get("HANZO_KV_ENGINE").map(String::as_str),
                Some("zapdb")
            );
        }

        // Passing an already-prefixed `zap+pq://` address does not double-prefix `HA_ENDPOINTS`.
        let edge = host_service_spec("edge").unwrap();
        let prefixed: BTreeMap<String, String> =
            host_service_env(&edge, data_root, "zap+pq://127.0.0.1:9999", pq_tls_dir)
                .into_iter()
                .collect();
        assert_eq!(
            prefixed.get("HA_ENDPOINTS").map(String::as_str),
            Some("zap+pq://127.0.0.1:9999")
        );
        assert_eq!(
            prefixed.get("HANZO_ZAP_ADDR").map(String::as_str),
            Some("127.0.0.1:9999")
        );

        // Port-less `zap://<host>` defaults to canonical `:9999`, while explicit `:port` is honored.
        let portless: BTreeMap<String, String> =
            host_service_env(&edge, data_root, "zap://dgx.zt", pq_tls_dir)
                .into_iter()
                .collect();
        assert_eq!(
            portless.get("HA_ENDPOINTS").map(String::as_str),
            Some("zap+pq://dgx.zt:9999")
        );
        assert_eq!(
            portless.get("HANZO_ZAP_ADDR").map(String::as_str),
            Some("dgx.zt:9999")
        );
        let explicit: BTreeMap<String, String> =
            host_service_env(&edge, data_root, "zap://dgx.zt:19999", pq_tls_dir)
                .into_iter()
                .collect();
        assert_eq!(
            explicit.get("HANZO_ZAP_ADDR").map(String::as_str),
            Some("dgx.zt:19999")
        );
    }

    #[test]
    fn resolve_host_service_bin_prefers_primary_then_fallback() {
        let sql = host_service_spec("sql").unwrap();

        let primary = resolve_host_service_bin(&sql, |name| match name {
            "hanzo-sql" => Some(PathBuf::from("/usr/local/bin/hanzo-sql")),
            "sqld" => Some(PathBuf::from("/usr/local/bin/sqld")),
            _ => None,
        });
        assert_eq!(primary, Some(PathBuf::from("/usr/local/bin/hanzo-sql")));

        let fallback = resolve_host_service_bin(&sql, |name| match name {
            "sqld" => Some(PathBuf::from("/usr/local/bin/sqld")),
            _ => None,
        });
        assert_eq!(fallback, Some(PathBuf::from("/usr/local/bin/sqld")));

        let missing = resolve_host_service_bin(&sql, |_| None);
        assert_eq!(missing, None);

        let storage = host_service_spec("s3").unwrap();
        let s3_fallback = resolve_host_service_bin(&storage, |name| match name {
            "s3" => Some(PathBuf::from("/home/z/.hanzo/bin/s3")),
            _ => None,
        });
        assert_eq!(s3_fallback, Some(PathBuf::from("/home/z/.hanzo/bin/s3")));
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn system_executor_supervises_host_service_start_observe_restart_and_stop() {
        use crate::cluster::ClusterCore;
        use crate::dev::Dev;
        use crate::engine::Engine;
        use crate::ledger::Ledger;
        use crate::lifecycle::reconciler::LifecycleExecutor;
        use crate::lifecycle::state::{LifecycleState, PlatformState, RuntimeState, StorePaths};
        use crate::lifecycle::SystemExecutor;
        use crate::pins::Pins;
        use std::net::TcpListener;
        use std::os::unix::fs::PermissionsExt;
        use std::sync::{Arc, Mutex};
        use std::time::Duration;

        let tmp = tempfile::tempdir().unwrap();
        let probe_addr = TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap();
        let paths = StorePaths::for_root(tmp.path(), probe_addr);
        let ledger = Arc::new(Ledger::open(tmp.path().join("ledger")));
        let pins = Arc::new(Pins::load(&tmp.path().join("pins.json")));
        let upstream: crate::cloud::Upstream = Arc::new(Mutex::new(None));
        let engine = Arc::new(Engine::new(pins));
        let cluster = ClusterCore::new(ledger.clone(), upstream.clone());
        let dev = Arc::new(Dev::new(ledger, Some(engine.clone())));
        let again = || {
            SystemExecutor::new(
                cluster.clone(),
                engine.clone(),
                upstream.clone(),
                dev.clone(),
                paths.clone(),
            )
        };
        let exec = again();

        let env_dump = tmp.path().join("edge-env.txt");
        let env_tmp = tmp.path().join("edge-env.tmp");
        let mock_bin = tmp.path().join("mock-hanzo-edge.sh");
        let script = format!(
            "#!/bin/sh\nprintf '%s\\n' \"HA_ENDPOINTS=$HA_ENDPOINTS\" \"HA_QUASAR_ZAP_ADDR=$HA_QUASAR_ZAP_ADDR\" \"HANZO_ZAP_ADDR=$HANZO_ZAP_ADDR\" \"HANZO_SERVICE=$HANZO_SERVICE\" \"HANZO_DATA_DIR=$HANZO_DATA_DIR\" \"HANZO_KV_ENGINE=$HANZO_KV_ENGINE\" > \"{}\" && mv \"{}\" \"{}\"\nexec sleep 30\n",
            env_tmp.display(),
            env_tmp.display(),
            env_dump.display(),
        );
        std::fs::write(&mock_bin, script).unwrap();
        std::fs::set_permissions(&mock_bin, std::fs::Permissions::from_mode(0o755)).unwrap();

        let spec = host_service_spec("edge").unwrap();
        let (actual, endpoint) = exec
            .reconcile_host_service(&spec, &mock_bin, false)
            .await
            .unwrap();
        assert_eq!(actual, "running");
        assert_eq!(endpoint.as_deref(), Some("http://127.0.0.1:8080"));
        let pid1 = exec
            .service_child_pid("edge")
            .await
            .expect("host service PID");

        // Wait briefly for the child shell script to atomically publish its env dump file.
        for _ in 0..80 {
            if env_dump.is_file() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
        let dumped = std::fs::read_to_string(&env_dump).unwrap();
        assert!(dumped.contains("HA_ENDPOINTS=zap+pq://"), "got: {dumped}");
        assert!(dumped.contains("HANZO_SERVICE=edge"), "got: {dumped}");
        assert!(dumped.contains("HANZO_KV_ENGINE=zapdb"), "got: {dumped}");
        assert!(
            dumped.contains(&format!(
                "HANZO_DATA_DIR={}",
                paths.service_data_root().join("edge").display()
            )),
            "got: {dumped}"
        );
        assert!(paths.service_data_root().join("edge").is_dir());

        // Idempotent reconcile without `force_restart` preserves the live PID.
        let (actual2, _) = exec
            .reconcile_host_service(&spec, &mock_bin, false)
            .await
            .unwrap();
        assert_eq!(actual2, "running");
        assert_eq!(exec.service_child_pid("edge").await, Some(pid1));

        // `observe` reports the live host service child.
        let obs_alive = exec.observe(&LifecycleState::default()).await;
        assert_eq!(obs_alive.service_processes.get("edge"), Some(&true));

        // `force_restart = true` terminates the old child and spawns a new PID.
        let (actual3, _) = exec
            .reconcile_host_service(&spec, &mock_bin, true)
            .await
            .unwrap();
        assert_eq!(actual3, "running");
        let pid2 = exec
            .service_child_pid("edge")
            .await
            .expect("restarted host service PID");
        assert_ne!(pid1, pid2);

        // Killing the OS child is detected on the next `observe` pass.
        assert!(exec.kill_service_child("edge").await);
        let obs_dead = exec.observe(&LifecycleState::default()).await;
        assert_eq!(obs_dead.service_processes.get("edge"), Some(&false));
        assert_eq!(exec.service_child_pid("edge").await, None);
        let log_txt = std::fs::read_to_string(paths.logs_dir.join("edge.log")).unwrap();
        assert!(log_txt.contains("host service exited unexpectedly"));

        // Respawn and verify `reconcile_service(..., "stopped", ...)` stops it cleanly.
        exec.reconcile_host_service(&spec, &mock_bin, false)
            .await
            .unwrap();
        assert!(exec.service_child_pid("edge").await.is_some());
        let (stopped_actual, stopped_ep) = exec
            .reconcile_service(
                "edge",
                "stopped",
                false,
                &RuntimeState::default(),
                &PlatformState::default(),
            )
            .await
            .unwrap();
        assert_eq!(stopped_actual, "stopped");
        assert_eq!(stopped_ep, None);
        assert_eq!(exec.service_child_pid("edge").await, None);

        // hanzod restarts: the service runs on, and the next executor has it.
        exec.reconcile_host_service(&spec, &mock_bin, false)
            .await
            .unwrap();
        let was = exec.service_child_pid("edge").await;
        exec.close(true).await;
        let next = again();
        assert!(was.is_some());
        assert_eq!(next.service_child_pid("edge").await, was);
        next.reconcile_host_service(&spec, &mock_bin, false)
            .await
            .unwrap();
        assert_eq!(next.service_child_pid("edge").await, was, "it was started twice");
        next.close(false).await;
        assert!(!crate::proc::process_alive(was.unwrap()));
        assert_eq!(again().service_child_pid("edge").await, None);
    }
}
