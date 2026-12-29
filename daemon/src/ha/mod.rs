// Copyright (C) 2026, Hanzo AI, Inc. All rights reserved.
// SPDX-License-Identifier: BSD-3-Clause-Eco

//! `/v1/ha`: Pure native Rust Hanzo HA Quasar+ZAP consensus subsystem with
//! pluggable `StorageBackend` trait (`quasar` default, `base` reserved) and
//! etcd v3 gRPC adapter (`kine`) for Kubernetes / k3s. Zero Go FFI.

#[cfg(test)]
mod bft_tests;
#[cfg(test)]
mod chaos_tests;
pub mod backend;
pub mod cluster;
#[cfg(feature = "k3s-etcd-compat")]
pub mod etcd_proto;
pub mod hardstate;
pub mod hooks;
pub mod host;
pub mod keeper_adapter;
pub mod keeper_server;
#[cfg(feature = "k3s-etcd-compat")]
pub mod kine;
pub mod kv_zap;
pub mod metrics;
#[cfg(unix)]
mod bootstrap_zap;
pub mod lease_coordinator;
pub mod lease_tls;
pub mod pg_tls;
pub mod promoter;
pub mod quasar_bft;
pub mod quasar_zap;
pub mod quasar_zap_kv;
pub mod state_ledger;
pub mod store;
pub mod upgrade;
pub mod zapdb_store;
pub mod wal;
pub mod zap;

use crate::ha::backend::{BackendError, BackendKind, BackendStatus, StorageBackend};
use crate::ha::cluster::{parse_quasar_dsn, QuasarBackend, QuasarPeerTlsConfig};
use crate::ha::keeper_adapter::{parse_digest_users, KeeperAdapter, KeeperAuthConfig};
use crate::ha::keeper_server::{
    KeeperServer, KeeperServerConfig, KeeperServerHandle, KeeperTlsConfig,
};
#[cfg(feature = "k3s-etcd-compat")]
use crate::ha::kine::KineAdapter;
use crate::ha::metrics::{is_metrics_addr_disabled, HaServerHandle};
use crate::ha::lease_coordinator::{
    ha_config_key, validate_service_name, HaWriterLease, LeaseCoordinatorConfig,
    LeaseCoordinatorHandle, ServiceHaPolicy, DEFAULT_LEASE_TTL_SECS, DEFAULT_RENEW_INTERVAL_SECS,
    HA_CONFIG_END, HA_CONFIG_PREFIX, MIN_POLICY_RENEW_INTERVAL_MS,
};
use crate::ha::lease_tls::{LeaseTlsConfig, LeaseTlsServer, LeaseTlsServerHandle};
use crate::ha::quasar_zap::{
    QuasarZapServer, QuasarZapServerConfig, QuasarZapServerHandle, QuasarZapTlsConfig,
    CANONICAL_PQ_CRYPTO_SUITE, CANONICAL_PQ_KEM, CANONICAL_PQ_SIG, HANZO_NETWORK_CHAIN_ID,
};
use crate::ha::state_ledger::{now_timestamp_ms, StateLedger, StateLedgerEntry};
use crate::ha::upgrade::{
    ClusterUpgradeConfig, ClusterUpgradeCoordinator, ClusterUpgradeHandle, ClusterUpgradePlan,
    DefaultUpgradeInstallOps,
};
use crate::ledger::Ledger;
use crate::paths;
use crate::table::{Fut, Reply, Standing, Subsystem};
use crate::zap::{Request, Response};
use serde_json::{json, Value};
use std::collections::HashMap;
use std::io;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex as StdMutex};
use std::time::Duration;
use tokio::sync::{Mutex as AsyncMutex, Notify};

pub const NATIVE_RUST_VERSION: &str = "hanzo-ha-rust-0.6.2";

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HaConfig {
    pub disabled: bool,
    pub backend: BackendKind,
    pub adapter: String,
    pub bootstrap_zap_socket: Option<String>,
    pub bootstrap_zap_tls_dir: Option<String>,
    pub node_id: String,
    pub listen_addr: String,
    pub metrics_addr: String,
    /// Optional LP-0400 ZooKeeper / ClickHouse Keeper TCP listener address
    /// (e.g. `0.0.0.0:9181` or shadow `127.0.0.1:9182`), served directly over
    /// the same shared Quasar `StorageBackend` (zero NuRaft, zero 2nd committee).
    pub keeper_listen: Option<String>,
    /// Configured `digest` users (`HANZO_KEEPER_DIGEST_USERS`: `user:digest,...`).
    pub keeper_digest_users: HashMap<String, String>,
    /// Optional Hanzo IAM OIDC origin URL (`HANZO_KEEPER_IAM_ORIGIN`) for `iam`/`bearer` auth.
    pub keeper_iam_origin: Option<String>,
    /// Strict default-deny ACL mode (`HANZO_KEEPER_REQUIRE_AUTH`). Defaults to `true`
    /// whenever digest users or IAM verification are configured.
    pub keeper_require_auth: bool,
    /// Optional or mandatory TLS 1.3 mTLS config for the Keeper TCP listener.
    pub keeper_tls: KeeperTlsConfig,
    /// Optional native Pure-PQ ZAP Quasar coordination listener (`0x39`–`0x3D`, default port 9182)
    /// directly serving Hanzo Datastore `Coordination::QuasarClient` over `hanzod`'s shared Quasar
    /// consensus backend (zero separate `quasarkeeper`, zero legacy `:9181` Jute framing).
    pub quasar_zap_listen: Option<String>,
    /// Fail-closed Pure-PQ mTLS 1.3 (`MLKEM1024` + FIPS 204 `ML-DSA-65`) config for Quasar ZAP.
    pub quasar_zap_tls: QuasarZapTlsConfig,
    /// Optional deterministic cluster seed for QuasarCert FIPS 204 ML-DSA-65 validator signing.
    pub quasar_zap_cluster_seed: Option<String>,
    /// Chain ID embedded in signed `QuasarCert`s (defaults to `36963` / `hanzo.network`).
    pub quasar_zap_chain_id: u32,
    /// Optional dedicated Pure-PQ mTLS 1.3 HTTPS `/v1/ha/leases`-only listener (e.g. `0.0.0.0:9183`).
    pub lease_tls_listen: Option<String>,
    /// Fail-closed Pure-PQ mTLS 1.3 TLS config for the dedicated lease listener.
    pub lease_tls: QuasarZapTlsConfig,
    /// Optional Bearer token file (`HANZO_HA_LEASE_TOKEN_FILE`) authorizing lease writes.
    pub lease_token_file: Option<PathBuf>,
    /// Fail-closed Pure-PQ mTLS 1.3 (`MLKEM1024` + `ML-DSA-65`) config for the
    /// `:2380` Quasar consensus peer mesh (`HANZO_HA_PEER_REQUIRE_TLS` /
    /// `HANZO_HA_PEER_TLS_{CERT,KEY,CA,SERVER_NAME}` or `quasar://...?tls=true`).
    pub peer_tls: QuasarPeerTlsConfig,
    pub data_dir: PathBuf,
    pub quasar_listen: String,
    pub quasar_advertise: String,
    pub peers: String,
    pub quorum: u32,
    pub heartbeat_interval: String,
    pub lease_timeout: String,
    pub rpc_timeout: String,
    pub sync_writes: Option<bool>,
    pub endpoint_override: Option<String>,
    /// Set when the environment or hanzod.json carries a retired setting. HA
    /// refuses to start rather than run with a configuration the operator did
    /// not mean.
    pub config_error: Option<String>,
    /// Writer-lease services this node may hold; `None` when none is declared.
    pub coordinator: Option<LeaseCoordinatorConfig>,
}

enum RetiredReason {
    Rename(String),
    Remove(&'static str),
}

/// Names retired with the embedded HA proxy, the Go kine sidecar, Patroni, and
/// the peer-list lease coordinator.
fn retired_setting(key: &str) -> Option<RetiredReason> {
    const NO_SUCCESSOR: &str = "remove it: hanzoai/ingress quasarHA owns HA listeners";
    const PATRONI_RETIRED: &str = "remove Patroni: hanzod + hanzoai/ha Quasar consensus owns SQL HA";
    match key {
        "HANZO_HA_PROXY_PEERS" | "HANZO_HA_PEERS_PG" => Some(RetiredReason::Rename(
            "HANZO_HA_PG_ADDR + HANZO_HA_PG_CONNINFO_FILE (this node only)".into(),
        )),
        "HANZO_HA_PROXY_SENTINELS"
        | "HANZO_HA_PROXY_SENTINEL_NAME"
        | "HANZO_KV_SENTINELS"
        | "HANZO_KV_SENTINEL_NAME" => Some(RetiredReason::Rename(
            "HANZO_HA_KV_ADDR (KV authority is verified locally with ROLE)".into(),
        )),
        "HANZO_HA_LEASE_COORDINATOR" => Some(RetiredReason::Rename(
            "nothing: the coordinator runs whenever any HANZO_HA_<SERVICE>_ADDR is set"
                .into(),
        )),
        "HANZO_KINE_LISTEN" => Some(RetiredReason::Rename("HANZO_HA_LISTEN_ADDRESS".into())),
        "HANZO_KINE_METRICS" => Some(RetiredReason::Rename("HANZO_HA_METRICS_BIND_ADDRESS".into())),
        k if k.starts_with("PATRONI_") => Some(RetiredReason::Remove(PATRONI_RETIRED)),
        k if k.starts_with("HANZO_HA_PROXY") => Some(RetiredReason::Remove(NO_SUCCESSOR)),
        k => k
            .strip_prefix("HANZO_KINE_")
            .map(|rest| RetiredReason::Rename(format!("HANZO_HA_{rest}"))),
    }
}

/// One line naming every retired setting present and what replaces it.
fn retired_settings_error<'a>(
    root: &Value,
    env_keys: impl Iterator<Item = &'a str>,
) -> Option<String> {
    const NO_SUCCESSOR: &str = "remove it: hanzoai/ingress quasarHA owns HA listeners";
    let mut found: Vec<String> = env_keys
        .filter_map(|k| {
            retired_setting(k).map(|r| match r {
                RetiredReason::Rename(new) => format!("{k} (rename to {new})"),
                RetiredReason::Remove(msg) => format!("{k} ({msg})"),
            })
        })
        .collect();
    if root.get("kine").is_some() {
        found.push("hanzod.json `kine` (rename to `ha`)".into());
    }
    if root.get("ha").and_then(|h| h.get("proxy")).is_some() {
        found.push(format!("hanzod.json `ha.proxy` ({NO_SUCCESSOR})"));
    }
    if found.is_empty() {
        return None;
    }
    found.sort();
    Some(format!(
        "hanzod HA refuses retired settings: {}",
        found.join("; ")
    ))
}

impl HaConfig {
    pub fn load() -> Self {
        let raw = std::fs::read(paths::data().join("hanzod.json"))
            .ok()
            .and_then(|b| serde_json::from_slice::<Value>(&b).ok())
            .unwrap_or_default();
        let env: HashMap<String, String> = std::env::vars().collect();
        Self::from_sources(&raw, &env)
    }

    /// `hanzod ha-preflight`: the settings a restart would load, checked
    /// without touching the running HA. Reports retired names, half-declared
    /// writer services and membership errors, and verifies (read-only) whether
    /// each declared local writer is the primary. `ok` is false exactly when HA
    /// would refuse to start.
    #[allow(dead_code)] // called by the hanzod binary; the FFI library does not
    pub async fn preflight(root: &Value, env: &HashMap<String, String>) -> (bool, Value) {
        let cfg = Self::from_sources(root, env);
        let mut services = Vec::new();
        if let Some(lc) = &cfg.coordinator {
            for s in &lc.services {
                services.push(json!({
                    "service": s.name,
                    "key": s.key,
                    "addr": s.addr,
                    "takeover": s.takeover,
                    "local_writer": s.probe.verify().await,
                }));
            }
        }
        let ok = cfg.config_error.is_none();
        (
            ok,
            json!({
                "ok": ok,
                "config_error": cfg.config_error,
                "node_id": cfg.node_id,
                "endpoint": cfg.client_endpoint(),
                "adapter": cfg.adapter,
                "bootstrap_zap_socket": cfg.bootstrap_zap_socket,
                "keeper_listen": cfg.keeper_listen,
                "keeper_tls_mtls": cfg.keeper_tls.is_enabled(),
                "keeper_require_auth": cfg.keeper_require_auth,
                "quasar_zap_listen": cfg.quasar_zap_listen,
                "quasar_zap_tls_mtls": cfg.quasar_zap_tls.is_enabled(),
                "quasar_peer_tls_mtls": cfg.peer_tls.is_enabled(),
                "sync_writes": cfg.client_endpoint().contains("sync=true"),
                "writer_services": services,
            }),
        )
    }

    /// The environment a systemd unit gives its process: every
    /// `Environment=` assignment (quoted or not) and every `EnvironmentFile=`
    /// it names, in order, later values winning. Plain `KEY=VALUE` lines are
    /// accepted too, so an env file can be checked directly.
    #[allow(dead_code)] // called by the hanzod binary; the FFI library does not
    pub fn unit_env(text: &str) -> HashMap<String, String> {
        fn assign(env: &mut HashMap<String, String>, tok: &str) {
            if let Some((k, v)) = tok.split_once('=') {
                let k = k.trim();
                if !k.is_empty() && k.chars().all(|c| c.is_ascii_alphanumeric() || c == '_') {
                    env.insert(k.to_string(), v.to_string());
                }
            }
        }
        fn tokens(s: &str) -> Vec<String> {
            let (mut out, mut cur, mut quoted) = (Vec::new(), String::new(), false);
            for c in s.chars() {
                match c {
                    '"' => quoted = !quoted,
                    c if c.is_whitespace() && !quoted => {
                        if !cur.is_empty() {
                            out.push(std::mem::take(&mut cur));
                        }
                    }
                    c => cur.push(c),
                }
            }
            if !cur.is_empty() {
                out.push(cur);
            }
            out
        }
        let mut env = HashMap::new();
        for line in text.lines().map(str::trim) {
            if line.is_empty() || line.starts_with('#') || line.starts_with(';') {
                continue;
            }
            if let Some(rest) = line.strip_prefix("Environment=") {
                for tok in tokens(rest) {
                    assign(&mut env, &tok);
                }
            } else if let Some(path) = line.strip_prefix("EnvironmentFile=") {
                let path = path.trim().trim_start_matches('-');
                if let Ok(body) = std::fs::read_to_string(path) {
                    for l in body.lines().map(str::trim) {
                        if !l.starts_with('#') {
                            assign(&mut env, l.trim_start_matches("export ").trim_matches('"'));
                        }
                    }
                }
            } else if line
                .split_once('=')
                .map(|(k, _)| k.chars().all(|c| c.is_ascii_uppercase() || c.is_ascii_digit() || c == '_'))
                .unwrap_or(false)
            {
                // A bare env-file line; unit directives (ExecStart=...) are not env.
                assign(&mut env, line);
            }
        }
        env
    }

    /// `root` is the whole hanzod.json; HA settings live under its `ha` key.
    pub fn from_sources(root: &Value, env: &HashMap<String, String>) -> Self {
        let json_cfg = root.get("ha").cloned().unwrap_or(Value::Null);
        let env_fn = |k: &str| env.get(k).cloned();
        let str_opt = |keys: &[&str], json_key: &str| -> Option<String> {
            for k in keys {
                if let Some(v) = env_fn(k) {
                    let t = v.trim().to_string();
                    if !t.is_empty() {
                        return Some(t);
                    }
                }
            }
            json_cfg
                .get(json_key)
                .and_then(|v| v.as_str())
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
        };

        // A store is a member of a fleet, so a daemon opens one only where it was given a
        // setting for it: an `ha` section or any variable of the store's own.
        let configured = json_cfg.as_object().is_some_and(|o| !o.is_empty())
            || env.iter().any(|(k, v)| {
                !v.trim().is_empty()
                    && ["HANZO_HA_", "HANZO_KEEPER_", "HANZO_QUASAR_"]
                        .iter()
                        .any(|p| k.starts_with(p))
            });

        let disabled = if let Some(v) = str_opt(&["HANZO_HA_ENABLED"], "enabled") {
            matches!(v.to_ascii_lowercase().as_str(), "0" | "false" | "no")
        } else {
            str_opt(&["HANZO_HA_DISABLE"], "disabled")
                .map(|v| matches!(v.to_ascii_lowercase().as_str(), "1" | "true" | "yes"))
                .unwrap_or_else(|| {
                    json_cfg
                        .get("disabled")
                        .and_then(|v| v.as_bool())
                        .or_else(|| json_cfg.get("enabled").and_then(|v| v.as_bool()).map(|on| !on))
                        .unwrap_or(!configured)
                })
        };

        let backend_raw =
            str_opt(&["HANZO_HA_BACKEND"], "backend").unwrap_or_else(|| "quasar".to_string());
        let backend = BackendKind::parse(&backend_raw).unwrap_or(BackendKind::Quasar);

        let adapter = str_opt(&["HANZO_HA_ADAPTER"], "adapter").unwrap_or_else(|| {
            if cfg!(feature = "k3s-etcd-compat") {
                "kine".to_string()
            } else {
                "native".to_string()
            }
        });
        let peers = str_opt(&["HANZO_HA_PEERS"], "peers").unwrap_or_default();
        let clustered = !peers.is_empty();

        let default_node_id = std::env::var("HOSTNAME")
            .ok()
            .filter(|s| !s.trim().is_empty())
            .unwrap_or_else(|| "local".to_string());
        let node_id = str_opt(&["HANZO_HA_NODE_ID"], "node_id")
            .unwrap_or(default_node_id);

        let listen_addr = str_opt(
            &[
                "HANZO_HA_LISTEN_ADDRESS",
                "HANZO_HA_LISTEN",
            ],
            "listen",
        )
        .unwrap_or_else(|| {
            if clustered {
                "0.0.0.0:2379".to_string()
            } else {
                "127.0.0.1:2379".to_string()
            }
        });

        let metrics_disable_http = str_opt(
            &["HANZO_HA_METRICS_DISABLE_HTTP"],
            "metrics_disable_http",
        )
        .map(|v| matches!(v.to_ascii_lowercase().as_str(), "1" | "true" | "yes" | "on"))
        .unwrap_or_else(|| {
            json_cfg
                .get("metrics_disable_http")
                .and_then(|v| v.as_bool())
                .unwrap_or(false)
        });

        let metrics_addr = if metrics_disable_http {
            String::new()
        } else if let Some(raw) = env_fn("HANZO_HA_METRICS_BIND_ADDRESS")
            .or_else(|| env_fn("HANZO_HA_METRICS"))
        {
            if is_metrics_addr_disabled(&raw) {
                String::new()
            } else {
                raw.trim().to_string()
            }
        } else if let Some(v) = json_cfg.get("metrics") {
            match v {
                Value::Bool(false) | Value::Null => String::new(),
                Value::String(s) if is_metrics_addr_disabled(s) => String::new(),
                Value::String(s) => s.trim().to_string(),
                _ => "127.0.0.1:2381".to_string(),
            }
        } else {
            "127.0.0.1:2381".to_string()
        };

        let keeper_listen = str_opt(
            &["HANZO_HA_KEEPER_LISTEN", "HANZO_KEEPER_LISTEN"],
            "keeper_listen",
        )
        .filter(|v| !matches!(v.to_ascii_lowercase().as_str(), "0" | "false" | "off" | "none"));

        let mut keeper_config_errors: Vec<String> = Vec::new();
        let keeper_digest_users = match str_opt(
            &["HANZO_KEEPER_DIGEST_USERS", "HANZO_HA_KEEPER_DIGEST_USERS"],
            "keeper_digest_users",
        ) {
            Some(raw) => match parse_digest_users(&raw) {
                Ok(m) => m,
                Err(e) => {
                    keeper_config_errors.push(e);
                    HashMap::new()
                }
            },
            None => HashMap::new(),
        };
        let keeper_iam_origin = str_opt(
            &["HANZO_KEEPER_IAM_ORIGIN", "HANZO_HA_KEEPER_IAM_ORIGIN"],
            "keeper_iam_origin",
        );
        let keeper_require_auth = str_opt(
            &["HANZO_KEEPER_REQUIRE_AUTH", "HANZO_HA_KEEPER_REQUIRE_AUTH"],
            "keeper_require_auth",
        )
        .map(|v| matches!(v.to_ascii_lowercase().as_str(), "1" | "true" | "yes"))
        .unwrap_or_else(|| {
            json_cfg
                .get("keeper_require_auth")
                .and_then(|v| v.as_bool())
                .unwrap_or(!keeper_digest_users.is_empty() || keeper_iam_origin.is_some())
        });
        let keeper_require_tls = str_opt(
            &["HANZO_KEEPER_REQUIRE_TLS", "HANZO_HA_KEEPER_REQUIRE_TLS"],
            "keeper_require_tls",
        )
        .map(|v| matches!(v.to_ascii_lowercase().as_str(), "1" | "true" | "yes"))
        .unwrap_or_else(|| {
            json_cfg
                .get("keeper_require_tls")
                .and_then(|v| v.as_bool())
                .unwrap_or(false)
        });
        let keeper_tls = KeeperTlsConfig {
            cert_path: str_opt(
                &["HANZO_KEEPER_TLS_CERT", "HANZO_HA_KEEPER_TLS_CERT"],
                "keeper_tls_cert",
            )
            .map(PathBuf::from),
            key_path: str_opt(
                &["HANZO_KEEPER_TLS_KEY", "HANZO_HA_KEEPER_TLS_KEY"],
                "keeper_tls_key",
            )
            .map(PathBuf::from),
            ca_path: str_opt(
                &["HANZO_KEEPER_TLS_CA", "HANZO_HA_KEEPER_TLS_CA"],
                "keeper_tls_ca",
            )
            .map(PathBuf::from),
            require_tls: keeper_require_tls,
        };
        if keeper_listen.is_some() && keeper_tls.is_enabled() {
            if keeper_tls.cert_path.is_none()
                || keeper_tls.key_path.is_none()
                || keeper_tls.ca_path.is_none()
            {
                keeper_config_errors.push(
                    "keeper mTLS requires HANZO_KEEPER_TLS_CERT, HANZO_KEEPER_TLS_KEY, and HANZO_KEEPER_TLS_CA"
                        .into(),
                );
            }
        }

        let quasar_zap_listen = str_opt(
            &["HANZO_HA_QUASAR_ZAP_LISTEN", "HANZO_QUASAR_ZAP_LISTEN"],
            "quasar_zap_listen",
        )
        .filter(|v| !matches!(v.to_ascii_lowercase().as_str(), "0" | "false" | "off" | "none"));

        let quasar_zap_require_client_cert = str_opt(
            &[
                "HANZO_HA_QUASAR_ZAP_REQUIRE_CLIENT_CERT",
                "HANZO_QUASAR_ZAP_REQUIRE_CLIENT_CERT",
            ],
            "quasar_zap_require_client_cert",
        )
        .map(|v| !matches!(v.to_ascii_lowercase().as_str(), "0" | "false" | "no"))
        .unwrap_or_else(|| {
            json_cfg
                .get("quasar_zap_require_client_cert")
                .and_then(|v| v.as_bool())
                .unwrap_or(true)
        });
        let quasar_zap_require_tls = str_opt(
            &[
                "HANZO_HA_QUASAR_ZAP_REQUIRE_TLS",
                "HANZO_QUASAR_ZAP_REQUIRE_TLS",
            ],
            "quasar_zap_require_tls",
        )
        .map(|v| matches!(v.to_ascii_lowercase().as_str(), "1" | "true" | "yes"))
        .unwrap_or_else(|| {
            json_cfg
                .get("quasar_zap_require_tls")
                .and_then(|v| v.as_bool())
                .unwrap_or(false)
        });
        let quasar_zap_tls = QuasarZapTlsConfig {
            enabled: quasar_zap_require_tls,
            require_client_cert: quasar_zap_require_client_cert,
            cert_path: str_opt(
                &["HANZO_HA_QUASAR_ZAP_TLS_CERT", "HANZO_QUASAR_ZAP_TLS_CERT"],
                "quasar_zap_tls_cert",
            )
            .map(PathBuf::from),
            key_path: str_opt(
                &["HANZO_HA_QUASAR_ZAP_TLS_KEY", "HANZO_QUASAR_ZAP_TLS_KEY"],
                "quasar_zap_tls_key",
            )
            .map(PathBuf::from),
            ca_path: str_opt(
                &["HANZO_HA_QUASAR_ZAP_TLS_CA", "HANZO_QUASAR_ZAP_TLS_CA"],
                "quasar_zap_tls_ca",
            )
            .map(PathBuf::from),
            ..Default::default()
        };
        if quasar_zap_listen.is_some() && quasar_zap_tls.is_enabled() {
            let missing_cert_or_key =
                quasar_zap_tls.cert_path.is_none() || quasar_zap_tls.key_path.is_none();
            let missing_ca =
                quasar_zap_tls.require_client_cert && quasar_zap_tls.ca_path.is_none();
            if missing_cert_or_key || missing_ca {
                keeper_config_errors.push(
                    "quasar-zap Pure-PQ mTLS requires HANZO_HA_QUASAR_ZAP_TLS_CERT, HANZO_HA_QUASAR_ZAP_TLS_KEY, and HANZO_HA_QUASAR_ZAP_TLS_CA"
                        .into(),
                );
            }
        }
        let quasar_zap_cluster_seed = str_opt(
            &[
                "HANZO_HA_QUASAR_ZAP_CLUSTER_SEED",
                "HANZO_QUASAR_ZAP_CLUSTER_SEED",
            ],
            "quasar_zap_cluster_seed",
        );
        let quasar_zap_chain_id = str_opt(
            &["HANZO_HA_QUASAR_ZAP_CHAIN_ID", "HANZO_QUASAR_ZAP_CHAIN_ID"],
            "quasar_zap_chain_id",
        )
        .and_then(|s| s.parse::<u32>().ok())
        .unwrap_or(HANZO_NETWORK_CHAIN_ID);

        let lease_tls_listen = str_opt(&["HANZO_HA_LEASE_TLS_LISTEN"], "lease_tls_listen")
            .filter(|v| !matches!(v.to_ascii_lowercase().as_str(), "0" | "false" | "off" | "none"));
        let lease_tls = QuasarZapTlsConfig {
            enabled: lease_tls_listen.is_some(),
            require_client_cert: true,
            cert_path: str_opt(&["HANZO_HA_LEASE_TLS_CERT"], "lease_tls_cert")
                .map(PathBuf::from)
                .or_else(|| quasar_zap_tls.cert_path.clone()),
            key_path: str_opt(&["HANZO_HA_LEASE_TLS_KEY"], "lease_tls_key")
                .map(PathBuf::from)
                .or_else(|| quasar_zap_tls.key_path.clone()),
            ca_path: str_opt(&["HANZO_HA_LEASE_TLS_CA"], "lease_tls_ca")
                .map(PathBuf::from)
                .or_else(|| quasar_zap_tls.ca_path.clone()),
            ..Default::default()
        };
        let lease_token_file = str_opt(&["HANZO_HA_LEASE_TOKEN_FILE"], "lease_token_file")
            .map(PathBuf::from);
        if lease_tls_listen.is_some()
            && (lease_tls.cert_path.is_none()
                || lease_tls.key_path.is_none()
                || lease_tls.ca_path.is_none())
        {
            keeper_config_errors.push(
                "lease-tls Pure-PQ mTLS requires HANZO_HA_LEASE_TLS_{CERT,KEY,CA} or HANZO_HA_QUASAR_ZAP_TLS_{CERT,KEY,CA}"
                    .into(),
            );
        }

        let data_dir = str_opt(&["HANZO_HA_DATA_DIR"], "data_dir")
            .map(PathBuf::from)
            .unwrap_or_else(|| paths::data().join("ha"));

        let quasar_listen = str_opt(
            &["HANZO_HA_QUASAR_LISTEN"],
            "quasar_listen",
        )
        .unwrap_or_else(|| {
            if clustered {
                "0.0.0.0:2380".to_string()
            } else {
                String::new()
            }
        });

        let quasar_advertise = str_opt(
            &["HANZO_HA_ADVERTISE"],
            "advertise",
        )
        .unwrap_or_default();

        let quorum = str_opt(&["HANZO_HA_QUORUM"], "quorum")
            .and_then(|s| s.parse::<u32>().ok())
            .unwrap_or_else(|| {
                if clustered {
                    let n = peers
                        .split(',')
                        .filter(|p| !p.trim().is_empty())
                        .count() as u32;
                    (n / 2) + 1
                } else {
                    1
                }
            });

        let heartbeat_interval = str_opt(
            &[
                "HANZO_HA_HEARTBEAT_INTERVAL",
            ],
            "heartbeat_interval",
        )
        .unwrap_or_else(|| "500ms".to_string());

        let lease_timeout = str_opt(
            &["HANZO_HA_LEASE_TIMEOUT"],
            "lease_timeout",
        )
        .unwrap_or_else(|| "30s".to_string());

        let rpc_timeout = str_opt(
            &["HANZO_HA_RPC_TIMEOUT"],
            "rpc_timeout",
        )
        .unwrap_or_else(|| "15s".to_string());

        let sync_writes = str_opt(&["HANZO_HA_SYNC"], "sync")
            .map(|v| matches!(v.to_ascii_lowercase().as_str(), "1" | "true" | "yes"));

        let endpoint_override = str_opt(&["HANZO_HA_ENDPOINT"], "endpoint");
        let parsed_ep = endpoint_override
            .as_deref()
            .and_then(|ep| parse_quasar_dsn(ep).ok());
        let (node_id, quasar_listen, peers, quorum) = if let Some(ref parsed) = parsed_ep {
            let p_str = parsed
                .peers
                .iter()
                .map(|p| format!("{}@{}", p.id, p.addr))
                .collect::<Vec<_>>()
                .join(",");
            (
                if parsed.node_id.is_empty() { node_id } else { parsed.node_id.clone() },
                if parsed.listen_addr.is_empty() { quasar_listen } else { parsed.listen_addr.clone() },
                if p_str.is_empty() { peers } else { p_str },
                parsed.quorum as u32,
            )
        } else {
            (node_id, quasar_listen, peers, quorum)
        };

        let dsn_peer_tls = parsed_ep.as_ref().and_then(|p| p.peer_tls.as_ref());
        let peer_require_tls = str_opt(
            &["HANZO_HA_PEER_REQUIRE_TLS", "HANZO_QUASAR_PEER_REQUIRE_TLS"],
            "peer_require_tls",
        )
        .map(|v| matches!(v.to_ascii_lowercase().as_str(), "1" | "true" | "yes"))
        .unwrap_or_else(|| {
            json_cfg
                .get("peer_require_tls")
                .and_then(|v| v.as_bool())
                .unwrap_or(false)
        }) || dsn_peer_tls.is_some_and(QuasarPeerTlsConfig::is_enabled);
        let peer_tls_cert = str_opt(
            &["HANZO_HA_PEER_TLS_CERT", "HANZO_QUASAR_PEER_TLS_CERT"],
            "peer_tls_cert",
        )
        .map(PathBuf::from)
        .or_else(|| dsn_peer_tls.and_then(|t| t.tls.cert_path.clone()));
        let peer_tls_key = str_opt(
            &["HANZO_HA_PEER_TLS_KEY", "HANZO_QUASAR_PEER_TLS_KEY"],
            "peer_tls_key",
        )
        .map(PathBuf::from)
        .or_else(|| dsn_peer_tls.and_then(|t| t.tls.key_path.clone()));
        let peer_tls_ca = str_opt(
            &["HANZO_HA_PEER_TLS_CA", "HANZO_QUASAR_PEER_TLS_CA"],
            "peer_tls_ca",
        )
        .map(PathBuf::from)
        .or_else(|| dsn_peer_tls.and_then(|t| t.tls.ca_path.clone()));
        let peer_tls_server_name = str_opt(
            &[
                "HANZO_HA_PEER_TLS_SERVER_NAME",
                "HANZO_QUASAR_PEER_TLS_SERVER_NAME",
            ],
            "peer_tls_server_name",
        )
        .or_else(|| dsn_peer_tls.and_then(|t| t.server_name.clone()));
        let peer_tls_requested = peer_require_tls
            || peer_tls_cert.is_some()
            || peer_tls_key.is_some()
            || peer_tls_ca.is_some();
        let peer_tls = QuasarPeerTlsConfig {
            tls: QuasarZapTlsConfig {
                enabled: peer_tls_requested,
                require_client_cert: true,
                cert_path: if peer_tls_requested {
                    peer_tls_cert.or_else(|| quasar_zap_tls.cert_path.clone())
                } else {
                    None
                },
                key_path: if peer_tls_requested {
                    peer_tls_key.or_else(|| quasar_zap_tls.key_path.clone())
                } else {
                    None
                },
                ca_path: if peer_tls_requested {
                    peer_tls_ca.or_else(|| quasar_zap_tls.ca_path.clone())
                } else {
                    None
                },
                ..Default::default()
            },
            server_name: peer_tls_server_name,
        };
        if peer_tls.is_enabled()
            && (peer_tls.tls.cert_path.is_none()
                || peer_tls.tls.key_path.is_none()
                || peer_tls.tls.ca_path.is_none())
        {
            keeper_config_errors.push(
                "quasar peer Pure-PQ mTLS (:2380) requires HANZO_HA_PEER_TLS_{CERT,KEY,CA} or HANZO_HA_QUASAR_ZAP_TLS_{CERT,KEY,CA}"
                    .into(),
            );
        }

        let bootstrap_zap_socket = str_opt(
            &["HANZO_HA_BOOTSTRAP_ZAP_SOCKET"],
            "bootstrap_zap_socket",
        );
        let bootstrap_zap_tls_dir = str_opt(
            &["HANZO_HA_BOOTSTRAP_ZAP_TLS_DIR"],
            "bootstrap_zap_tls_dir",
        );
        if let Some(dir) = &bootstrap_zap_tls_dir {
            if !std::path::Path::new(dir).is_absolute() || bootstrap_zap_socket.is_none() {
                keeper_config_errors.push("bootstrap mTLS requires an absolute TLS directory and a socket".into());
            }
        }
        if let Some(path) = &bootstrap_zap_socket {
            if !path.ends_with(".sock") && bootstrap_zap_tls_dir.is_none() {
                keeper_config_errors.push("bootstrap VSOCK requires dedicated mTLS credentials".into());
            }
            if !cfg!(unix) || !std::path::Path::new(path).is_absolute() {
                keeper_config_errors.push("bootstrap ZAP requires an absolute Unix socket path".into());
            }
        }
        if adapter == "zap-only" {
            if keeper_listen.is_some() {
                keeper_config_errors.push("zap-only cannot start a legacy Keeper listener".into());
            }
            if quasar_zap_listen.is_none() && bootstrap_zap_socket.is_none() {
                keeper_config_errors.push("zap-only requires a Quasar ZAP listener or bootstrap socket".into());
            }
        }
        let mut config_error = retired_settings_error(root, env.keys().map(String::as_str));
        for ke in keeper_config_errors {
            config_error = Some(match config_error {
                Some(prev) => format!("{prev}; {ke}"),
                None => ke,
            });
        }
        let members: Vec<String> = peers
            .split(',')
            .filter_map(|p| p.split('@').next())
            .map(|id| id.trim().to_string())
            .filter(|id| !id.is_empty())
            .collect();
        let coordinator = match LeaseCoordinatorConfig::from_lookup(&node_id, &members, &env_fn) {
            Ok(c) => c,
            Err(e) => {
                let e = format!("hanzod HA writer leases: {e}");
                config_error = Some(match config_error {
                    Some(prev) => format!("{prev}; {e}"),
                    None => e,
                });
                None
            }
        };

        Self {
            disabled,
            backend,
            adapter,
            bootstrap_zap_socket,
            bootstrap_zap_tls_dir,
            node_id,
            listen_addr,
            metrics_addr,
            keeper_listen,
            keeper_digest_users,
            keeper_iam_origin,
            keeper_require_auth,
            keeper_tls,
            quasar_zap_listen,
            quasar_zap_tls,
            quasar_zap_cluster_seed,
            quasar_zap_chain_id,
            lease_tls_listen,
            lease_tls,
            lease_token_file,
            peer_tls,
            data_dir,
            quasar_listen,
            quasar_advertise,
            peers,
            quorum,
            heartbeat_interval,
            lease_timeout,
            rpc_timeout,
            sync_writes,
            endpoint_override,
            config_error,
            coordinator,
        }
    }

    pub fn client_endpoint(&self) -> String {
        if let Some(ep) = &self.endpoint_override {
            return ep.clone();
        }
        let mut params = vec![format!("node-id={}", self.node_id)];
        if !self.quasar_listen.is_empty() {
            params.push(format!("listen={}", self.quasar_listen));
        }
        if !self.quasar_advertise.is_empty() {
            params.push(format!("advertise={}", self.quasar_advertise));
        }
        if !self.peers.is_empty() {
            params.push(format!("peers={}", self.peers));
            params.push(format!("quorum={}", self.quorum));
            params.push(format!("heartbeat-interval={}", self.heartbeat_interval));
            params.push(format!("lease-timeout={}", self.lease_timeout));
            params.push(format!("rpc-timeout={}", self.rpc_timeout));
        }
        if let Some(sync) = self.sync_writes {
            params.push(format!("sync={sync}"));
        }
        format!(
            "quasar://{}?{}",
            self.data_dir.display(),
            params.join("&")
        )
    }

    pub fn probe_addr(&self) -> SocketAddr {
        let normalized = self
            .listen_addr
            .replace("0.0.0.0:", "127.0.0.1:")
            .replace("[::]:", "127.0.0.1:");
        normalized
            .parse()
            .unwrap_or_else(|_| SocketAddr::from(([127, 0, 0, 1], 2379)))
    }
}

struct DedicatedHaRuntime(Option<tokio::runtime::Runtime>);

impl DedicatedHaRuntime {
    fn new(rt: tokio::runtime::Runtime) -> Self {
        Self(Some(rt))
    }

    fn handle(&self) -> Option<tokio::runtime::Handle> {
        self.0.as_ref().map(|rt| rt.handle().clone())
    }

    fn take(&mut self) -> Option<tokio::runtime::Runtime> {
        self.0.take()
    }

    /// Shut down the dedicated Tokio runtime off the async worker thread.
    ///
    /// Keeps the runtime wrapped in `DedicatedHaRuntime` even inside the
    /// `spawn_blocking` closure so if this future is cancelled (e.g. by the
    /// outer SIGTERM shutdown timeout) or the blocking task is dropped before
    /// execution, `Drop` falls back to `shutdown_background()` instead of
    /// panicking with `"Cannot drop a runtime in a context where blocking is not allowed"`.
    async fn shutdown_off_thread(mut self, timeout: Duration) {
        if self.0.is_none() {
            return;
        }
        let _ = tokio::task::spawn_blocking(move || {
            if let Some(rt) = self.take() {
                rt.shutdown_timeout(timeout);
            }
        })
        .await;
    }
}

impl Drop for DedicatedHaRuntime {
    fn drop(&mut self) {
        if let Some(rt) = self.0.take() {
            rt.shutdown_background();
        }
    }
}

struct RunningHa {
    backend: Arc<dyn StorageBackend>,
    server: HaServerHandle,
    keeper_server: Option<KeeperServerHandle>,
    quasar_zap_server: Option<QuasarZapServerHandle>,
    lease_tls_server: Option<LeaseTlsServerHandle>,
    lease_coord: Option<Arc<LeaseCoordinatorHandle>>,
    upgrade_coord: Option<Arc<ClusterUpgradeHandle>>,
    #[allow(dead_code)]
    ha_handle: tokio::runtime::Handle,
    dedicated_rt: DedicatedHaRuntime,
}

struct QuasarZapRef {
    listen_addr: SocketAddr,
    tls_enabled: bool,
    chain_id: u32,
    validator_mldsa_pub_key_hex: String,
    adapter: Arc<KeeperAdapter>,
    metrics: Arc<dyn Fn() -> (u64, usize, usize) + Send + Sync>,
}

pub struct Ha {
    ledger: Arc<Ledger>,
    cfg: HaConfig,
    running_flag: AtomicBool,
    shutdown_flag: AtomicBool,
    shutdown_notify: Notify,
    mode: StdMutex<String>,
    last_error: StdMutex<Option<String>>,
    backend_ref: StdMutex<Option<Arc<dyn StorageBackend>>>,
    policy_commit: AsyncMutex<()>,
    status_probe: Arc<AsyncMutex<()>>,
    keeper_ref: StdMutex<Option<(SocketAddr, bool, Arc<KeeperAdapter>)>>,
    quasar_zap_ref: StdMutex<Option<QuasarZapRef>>,
    lease_tls_ref: StdMutex<Option<(SocketAddr, bool, bool)>>,
    coord_ref: StdMutex<Option<Arc<LeaseCoordinatorHandle>>>,
    upgrade_ref: StdMutex<Option<Arc<ClusterUpgradeHandle>>>,
    engine_ref: StdMutex<Option<Arc<crate::engine::Engine>>>,
    public_state_cache: Arc<StdMutex<Option<Value>>>,
    runtime: AsyncMutex<Option<RunningHa>>,
}

const HA_ENGINES_PREFIX: &str = "/hanzo/ha/engines/";
const HA_ENGINES_END: &str = "/hanzo/ha/engines0";

fn ha_engines_key(node: &str) -> String {
    format!("{HA_ENGINES_PREFIX}{node}")
}

impl Ha {
    pub fn new(ledger: Arc<Ledger>) -> Arc<Self> {
        Self::with_config(ledger, HaConfig::load())
    }

    pub fn with_config(ledger: Arc<Ledger>, cfg: HaConfig) -> Arc<Self> {
        if let Some(e) = &cfg.config_error {
            eprintln!("{e}");
        }
        let initial_mode = if cfg.config_error.is_some() {
            "error"
        } else if cfg.disabled {
            "disabled"
        } else {
            "idle"
        };
        let config_error = cfg.config_error.clone();
        Arc::new(Self {
            ledger,
            cfg,
            running_flag: AtomicBool::new(false),
            shutdown_flag: AtomicBool::new(false),
            shutdown_notify: Notify::new(),
            mode: StdMutex::new(initial_mode.to_string()),
            last_error: StdMutex::new(config_error),
            backend_ref: StdMutex::new(None),
            policy_commit: AsyncMutex::new(()),
            status_probe: Arc::new(AsyncMutex::new(())),
            keeper_ref: StdMutex::new(None),
            quasar_zap_ref: StdMutex::new(None),
            lease_tls_ref: StdMutex::new(None),
            coord_ref: StdMutex::new(None),
            upgrade_ref: StdMutex::new(None),
            engine_ref: StdMutex::new(None),
            public_state_cache: Arc::new(StdMutex::new(None)),
            runtime: AsyncMutex::new(None),
        })
    }

    /// Attach the local bare-metal [`crate::engine::Engine`] supervisor so signed
    /// `PUT /v1/ha/config/engines/<node>` updates reconcile immediately on matching nodes.
    pub fn attach_engine(&self, engine: Arc<crate::engine::Engine>) {
        *self.engine_ref.lock().unwrap() = Some(engine);
    }

    /// Logical node identifier for this daemon's HA/Quasar identity.
    pub fn local_node_id(&self) -> String {
        if let Some(backend) = self.backend_ref.lock().unwrap().clone() {
            let id = backend.status().node_id;
            if !id.is_empty() {
                return id;
            }
        }
        self.cfg.node_id.clone()
    }

    /// True when an HA backend is attached and active (or clustered HA is enabled),
    /// meaning `hanzod` self-updates MUST pass through the Quasar rolling-upgrade gate
    /// instead of reloading simultaneously via `/v1/sync`.
    pub fn is_rolling_upgrade_gated(&self) -> bool {
        if self.cfg.disabled {
            return false;
        }
        self.backend_ref.lock().unwrap().is_some()
            || self.is_native_running()
            || !self.cfg.peers.trim().is_empty()
    }

    /// True only while this node currently holds the Quasar `/hanzo/ha/upgrade/lock`
    /// inside its local [`ClusterUpgradeHandle`].
    pub fn holds_local_upgrade_lock(&self) -> bool {
        self.upgrade_ref
            .lock()
            .unwrap()
            .as_ref()
            .is_some_and(|u| u.holds_lock_locally())
    }

    /// Read the declarative [`crate::engine::NodeEngineSpec`] for `node` from Quasar
    /// (falling back to wildcard `"*"` if present).
    pub async fn node_engine_spec(&self, node: &str) -> Option<crate::engine::NodeEngineSpec> {
        let backend = self.backend_ref.lock().unwrap().clone()?;
        for candidate in [node, "*"] {
            if candidate.is_empty() {
                continue;
            }
            let key = ha_engines_key(candidate);
            if let Ok((_, Some(kv))) = backend.get(&key, 0, false).await {
                if let Ok(spec) = serde_json::from_slice::<crate::engine::NodeEngineSpec>(&kv.value)
                {
                    if spec.validate().is_ok() {
                        return Some(spec);
                    }
                }
            }
        }
        None
    }

    async fn probe_addr_open(addr: SocketAddr) -> bool {
        tokio::time::timeout(
            Duration::from_millis(250),
            tokio::net::TcpStream::connect(addr),
        )
        .await
        .is_ok_and(|res| res.is_ok())
    }

    pub fn is_native_running(&self) -> bool {
        self.running_flag.load(Ordering::Acquire)
    }

    pub async fn ensure_running(&self) -> io::Result<bool> {
        if let Some(e) = &self.cfg.config_error {
            *self.last_error.lock().unwrap() = Some(e.clone());
            *self.mode.lock().unwrap() = "error".into();
            return Err(io::Error::new(io::ErrorKind::InvalidInput, e.clone()));
        }
        if self.cfg.disabled {
            *self.mode.lock().unwrap() = "disabled".into();
            return Ok(false);
        }
        if self.is_native_running() {
            return Ok(true);
        }

        let mut rt = self.runtime.lock().await;
        if rt.is_some() {
            return Ok(true);
        }

        let no_grpc = self.cfg.adapter == "zap-only" || self.cfg.adapter == "native";
        if !no_grpc && Self::probe_addr_open(self.cfg.probe_addr()).await {
            let msg = format!(
                "{} is held by another process; the store on it is not this daemon's",
                self.cfg.probe_addr()
            );
            *self.last_error.lock().unwrap() = Some(msg.clone());
            *self.mode.lock().unwrap() = "error".into();
            return Err(io::Error::new(io::ErrorKind::AddrInUse, msg));
        }

        *self.mode.lock().unwrap() = "starting".into();

        if self.cfg.backend == BackendKind::Base {
            let msg = "HANZO_HA_BACKEND=base is gated until Hanzo Base passes the StorageBackend conformance suite".to_string();
            *self.last_error.lock().unwrap() = Some(msg.clone());
            *self.mode.lock().unwrap() = "error".into();
            return Err(io::Error::new(io::ErrorKind::Unsupported, msg));
        }

        let dsn = self.cfg.client_endpoint();
        let mut qcfg = parse_quasar_dsn(&dsn).map_err(|e| {
            *self.last_error.lock().unwrap() = Some(e.clone());
            *self.mode.lock().unwrap() = "error".into();
            io::Error::new(io::ErrorKind::InvalidInput, e)
        })?;
        if self.cfg.peer_tls.is_enabled() {
            qcfg.peer_tls = Some(self.cfg.peer_tls.clone());
        }

        // Run Quasar consensus + etcd v3 gRPC + metrics on a dedicated isolated Tokio
        // runtime so blocking I/O in other hanzod subsystems can never starve HA.
        // Cap worker threads to match `main.rs::optimal_worker_threads` and shrink
        // idle blocking threads promptly to bound per-thread stack/heap overhead.
        let ha_workers = std::thread::available_parallelism()
            .map(|n| n.get().clamp(4, 6))
            .unwrap_or(4);
        let dedicated_rt = DedicatedHaRuntime::new(
            tokio::runtime::Builder::new_multi_thread()
                .worker_threads(ha_workers)
                .max_blocking_threads(16)
                .thread_keep_alive(std::time::Duration::from_secs(10))
                .thread_name("hanzo-ha-rt")
                .enable_all()
                .build()
                .map_err(|e| {
                    let msg = format!("ha runtime: {e}");
                    *self.last_error.lock().unwrap() = Some(msg.clone());
                    *self.mode.lock().unwrap() = "error".into();
                    io::Error::other(msg)
                })?,
        );
        let ha_handle = dedicated_rt
            .handle()
            .expect("dedicated ha runtime initialized");
        let listen_addr = self.cfg.listen_addr.clone();
        let no_grpc = self.cfg.adapter == "zap-only" || self.cfg.adapter == "native";
        #[cfg(unix)]
        let bootstrap = self.cfg.bootstrap_zap_socket.clone().map(|p| (p, self.cfg.node_id.clone()));
        #[cfg(unix)]
        let bootstrap_tls = self.cfg.bootstrap_zap_tls_dir.clone();
        let metrics_addr = self.cfg.metrics_addr.clone();
        let keeper_listen = self.cfg.keeper_listen.clone();
        let keeper_auth = KeeperAuthConfig {
            digest_users: self.cfg.keeper_digest_users.clone(),
            iam_verifier: self
                .cfg
                .keeper_iam_origin
                .clone()
                .map(|origin| Arc::new(crate::auth::Verifier::new(origin))),
            require_auth: self.cfg.keeper_require_auth,
        };
        let keeper_tls = self.cfg.keeper_tls.clone();
        let quasar_zap_listen = self.cfg.quasar_zap_listen.clone();
        let quasar_zap_cfg = QuasarZapServerConfig {
            node_id: self.cfg.node_id.clone(),
            chain_id: self.cfg.quasar_zap_chain_id,
            tls: self.cfg.quasar_zap_tls.clone(),
            cluster_seed: self
                .cfg
                .quasar_zap_cluster_seed
                .as_ref()
                .map(|s| s.as_bytes().to_vec()),
            ..Default::default()
        };

        let lease_tls_listen = self.cfg.lease_tls_listen.clone();
        let lease_tls_cfg = LeaseTlsConfig {
            node_id: self.cfg.node_id.clone(),
            tls: self.cfg.lease_tls.clone(),
            token_file: self.cfg.lease_token_file.clone(),
        };

        let boot_res: Result<
            (
                Arc<dyn StorageBackend>,
                HaServerHandle,
                Option<KeeperServerHandle>,
                Option<QuasarZapServerHandle>,
                Option<LeaseTlsServerHandle>,
            ),
            String,
        > = ha_handle
            .spawn(async move {
                let quasar = QuasarBackend::open(qcfg).await.map_err(|e| e.to_string())?;
                let backend: Arc<dyn StorageBackend> = Arc::new(quasar);
                if let Err(e) = backend.start().await {
                    backend.stop().await;
                    return Err(e.to_string());
                }
                let listener = if no_grpc {
                    HaServerHandle::metrics_only(Arc::clone(&backend), &metrics_addr).await
                } else {
                    #[cfg(feature = "k3s-etcd-compat")]
                    {
                        KineAdapter::new(Arc::clone(&backend))
                            .serve(&listen_addr, &metrics_addr)
                            .await
                    }
                    #[cfg(not(feature = "k3s-etcd-compat"))]
                    {
                        let _ = &listen_addr;
                        Err(
                            "HANZO_HA_ADAPTER=kine requires hanzod compiled with feature `k3s-etcd-compat`; set HANZO_HA_ADAPTER=zap-only for Pure-PQ ZAP mode"
                                .to_string(),
                        )
                    }
                };
                let mut server = match listener {
                    Ok(h) => h,
                    Err(e) => {
                        backend.stop().await;
                        return Err(e);
                    }
                };
                #[cfg(unix)]
                if let Some((path, id)) = bootstrap {
                    let tls = bootstrap_tls.as_deref().map(std::path::Path::new);
                    match bootstrap_zap::Server::bind(path.into(), id, Arc::clone(&backend), tls).await {
                        Ok(s) => server.bootstrap = Some(s),
                        Err(e) => {
                            server.stop().await;
                            backend.stop().await;
                            return Err(format!("bootstrap ZAP: {e}"));
                        }
                    }
                }
                // Share ONE KeeperAdapter across optional legacy :9181 and native Pure-PQ ZAP :9182.
                let shared_keeper = if keeper_listen.is_some() || quasar_zap_listen.is_some() {
                    match KeeperAdapter::start_with_auth(Arc::clone(&backend), keeper_auth).await {
                        Ok(k) => Some(k),
                        Err(e) => {
                            server.stop().await;
                            backend.stop().await;
                            return Err(format!("lp0400 keeper adapter: {e}"));
                        }
                    }
                } else {
                    None
                };
                let keeper_server = if let Some(kaddr) = keeper_listen {
                    let kadapter = Arc::clone(shared_keeper.as_ref().unwrap());
                    let kcfg = KeeperServerConfig {
                        tls: keeper_tls,
                        ..Default::default()
                    };
                    match KeeperServer::serve_with_config(kadapter, &kaddr, kcfg).await {
                        Ok(kh) => Some(kh),
                        Err(e) => {
                            server.stop().await;
                            backend.stop().await;
                            return Err(format!("lp0400 keeper server: {e}"));
                        }
                    }
                } else {
                    None
                };
                let quasar_zap_server = if let Some(qz_addr) = quasar_zap_listen {
                    let kadapter = Arc::clone(shared_keeper.as_ref().unwrap());
                    match QuasarZapServer::serve(kadapter, &qz_addr, quasar_zap_cfg).await {
                        Ok(qzh) => Some(qzh),
                        Err(e) => {
                            if let Some(ks) = keeper_server {
                                ks.stop().await;
                            }
                            server.stop().await;
                            backend.stop().await;
                            return Err(format!("quasar-zap server: {e}"));
                        }
                    }
                } else {
                    None
                };
                let lease_tls_server = if let Some(lt_addr) = lease_tls_listen {
                    match LeaseTlsServer::serve(Arc::clone(&backend), &lt_addr, lease_tls_cfg).await {
                        Ok(lth) => Some(lth),
                        Err(e) => {
                            if let Some(qz) = quasar_zap_server {
                                qz.stop().await;
                            }
                            if let Some(ks) = keeper_server {
                                ks.stop().await;
                            }
                            server.stop().await;
                            backend.stop().await;
                            return Err(e);
                        }
                    }
                } else {
                    None
                };
                Ok((backend, server, keeper_server, quasar_zap_server, lease_tls_server))
            })
            .await
            .map_err(|e| format!("ha boot join: {e}"))
            .and_then(|r| r);

        let (backend, server, keeper_server, quasar_zap_server, lease_tls_server) = match boot_res {
            Ok(quad) => quad,
            Err(msg) => {
                dedicated_rt
                    .shutdown_off_thread(Duration::from_secs(1))
                    .await;
                *self.last_error.lock().unwrap() = Some(msg.clone());
                *self.mode.lock().unwrap() = "error".into();
                return Err(io::Error::other(msg));
            }
        };

        let lease_coord = self.cfg.coordinator.clone().map(|lcfg| {
            Arc::new(LeaseCoordinatorHandle::start(
                lcfg,
                Arc::clone(&backend),
                &ha_handle,
            ))
        });
        if let Some(ref lc) = lease_coord {
            lc.load_persisted_policies().await;
            lc.publish_host(Arc::clone(&self.ledger), &ha_handle);
        }
        *self.coord_ref.lock().unwrap() = lease_coord.clone();

        let upgrade_cfg = ClusterUpgradeConfig::from_ha(
            self.cfg.node_id.clone(),
            &self.cfg.peers,
            self.cfg.quorum,
        );
        let upgrade_coord = Some(Arc::new(ClusterUpgradeHandle::start(
            upgrade_cfg,
            Arc::clone(&backend),
            &ha_handle,
        )));
        *self.upgrade_ref.lock().unwrap() = upgrade_coord.clone();

        *self.keeper_ref.lock().unwrap() = keeper_server
            .as_ref()
            .map(|ks| (ks.listen_addr, ks.tls_enabled, Arc::clone(ks.adapter())));
        *self.quasar_zap_ref.lock().unwrap() = quasar_zap_server.as_ref().map(|qz| {
            let m = qz.metrics_fn();
            QuasarZapRef {
                listen_addr: qz.listen_addr,
                tls_enabled: qz.tls_enabled,
                chain_id: qz.chain_id,
                validator_mldsa_pub_key_hex: qz.validator_mldsa_pub_key_hex.clone(),
                adapter: Arc::clone(qz.adapter()),
                metrics: m,
            }
        });
        *self.lease_tls_ref.lock().unwrap() = lease_tls_server
            .as_ref()
            .map(|lt| (lt.listen_addr, lt.pure_pq, lt.mtls));
        *self.backend_ref.lock().unwrap() = Some(Arc::clone(&backend));
        *rt = Some(RunningHa {
            backend,
            server,
            keeper_server,
            quasar_zap_server,
            lease_tls_server,
            lease_coord,
            upgrade_coord,
            ha_handle,
            dedicated_rt,
        });
        drop(rt);
        self.running_flag.store(true, Ordering::Release);
        *self.mode.lock().unwrap() = "native-rust".into();
        *self.last_error.lock().unwrap() = None;
        self.ledger
            .record("hanzod", "ha.start", &format!("native-rust {}", dsn));
        Ok(true)
    }

    pub fn retry_backoff_with_jitter(attempt: u32, jitter_seed: u32) -> Duration {
        // Exponential backoff: 500ms, 1s, 2s, 4s, 8s, 16s, capped at 30s,
        // with deterministic +/-25% jitter to prevent synchronized peer storms.
        let shift = attempt.min(6);
        let base_ms = (500u64 << shift).min(30_000);
        let span = (base_ms / 2).max(1); // +/-25% = 50% total span
        let offset = (jitter_seed as u64) % span;
        let min_ms = base_ms.saturating_sub(base_ms / 4);
        Duration::from_millis(min_ms + offset)
    }

    pub fn spawn_supervisor(self: &Arc<Self>) -> tokio::task::JoinHandle<()> {
        let this = Arc::clone(self);
        tokio::spawn(async move {
            if this.cfg.disabled || this.cfg.config_error.is_some() {
                return;
            }
            let mut consecutive_failures: u32 = 0;
            loop {
                if this.shutdown_flag.load(Ordering::Acquire) {
                    return;
                }
                let sleep_dur = if !this.is_native_running() {
                    match this.ensure_running().await {
                        Ok(_) => {
                            consecutive_failures = 0;
                            Duration::from_secs(5)
                        }
                        Err(e) => {
                            let seed = std::time::SystemTime::now()
                                .duration_since(std::time::UNIX_EPOCH)
                                .map(|d| d.subsec_nanos())
                                .unwrap_or(consecutive_failures);
                            let wait = Self::retry_backoff_with_jitter(consecutive_failures, seed);
                            consecutive_failures = consecutive_failures.saturating_add(1);
                            crate::proc::rate_limited_eprintln(
                                "ha.supervisor",
                                &format!(
                                    "hanzod ha supervisor: {e} (attempt {consecutive_failures}, retry in {}ms)",
                                    wait.as_millis()
                                ),
                            );
                            wait
                        }
                    }
                } else {
                    consecutive_failures = 0;
                    this.refresh_public_state_cache().await;
                    Duration::from_secs(5)
                };
                if this.shutdown_flag.load(Ordering::Acquire) {
                    return;
                }
                let notified = this.shutdown_notify.notified();
                tokio::pin!(notified);
                notified.as_mut().enable();
                if this.shutdown_flag.load(Ordering::Acquire) {
                    return;
                }
                tokio::select! {
                    _ = notified => return,
                    _ = tokio::time::sleep(sleep_dur) => {}
                }
            }
        })
    }

    /// The first part of an orderly stop. The coordinator stops stepping, and
    /// only then do the hooks fence and close: a step against a closed hook
    /// would record a fenced engine as one that was not confirmed fenced.
    pub async fn retire_hooks(&self, hooks: Vec<hooks::HookHandle>) {
        let coord = self.coord_ref.lock().unwrap().clone();
        if let Some(coord) = coord {
            coord.halt().await;
        }
        for hook in hooks {
            hook.shutdown().await;
        }
    }

    pub async fn stop_embedded(&self) {
        self.shutdown_flag.store(true, Ordering::SeqCst);
        self.shutdown_notify.notify_waiters();
        self.running_flag.store(false, Ordering::SeqCst);
        *self.backend_ref.lock().unwrap() = None;
        *self.keeper_ref.lock().unwrap() = None;
        *self.quasar_zap_ref.lock().unwrap() = None;
        *self.lease_tls_ref.lock().unwrap() = None;
        *self.coord_ref.lock().unwrap() = None;
        *self.upgrade_ref.lock().unwrap() = None;
        let running = match tokio::time::timeout(Duration::from_secs(2), self.runtime.lock()).await {
            Ok(mut guard) => guard.take(),
            Err(_) => None,
        };
        if let Some(mut r) = running {
            if let Some(uc) = r.upgrade_coord.take() {
                uc.stop();
            }
            if let Some(lc) = r.lease_coord.take() {
                lc.stop();
            }
            if let Some(ha_handle) = r.dedicated_rt.handle() {
                let lease_tls_server = r.lease_tls_server.take();
                let keeper_server = r.keeper_server.take();
                let quasar_zap_server = r.quasar_zap_server.take();
                let server = r.server;
                let backend = r.backend;
                let stop_fut = ha_handle.spawn(async move {
                    if let Some(lt) = lease_tls_server {
                        let _ = tokio::time::timeout(Duration::from_secs(2), lt.stop()).await;
                    }
                    if let Some(qz) = quasar_zap_server {
                        let _ = tokio::time::timeout(Duration::from_secs(2), qz.stop()).await;
                    }
                    if let Some(ks) = keeper_server {
                        let _ = tokio::time::timeout(Duration::from_secs(2), ks.stop()).await;
                    }
                    let _ = tokio::time::timeout(Duration::from_secs(2), server.stop()).await;
                    let _ = tokio::time::timeout(Duration::from_secs(2), backend.stop()).await;
                });
                let _ = tokio::time::timeout(Duration::from_secs(4), stop_fut).await;
                r.dedicated_rt
                    .shutdown_off_thread(Duration::from_millis(200))
                    .await;
            } else {
                if let Some(lt) = r.lease_tls_server.take() {
                    let _ = tokio::time::timeout(Duration::from_secs(2), lt.stop()).await;
                }
                if let Some(qz) = r.quasar_zap_server.take() {
                    let _ = tokio::time::timeout(Duration::from_secs(2), qz.stop()).await;
                }
                if let Some(ks) = r.keeper_server.take() {
                    let _ = tokio::time::timeout(Duration::from_secs(2), ks.stop()).await;
                }
                let _ = tokio::time::timeout(Duration::from_secs(2), r.server.stop()).await;
                let _ = tokio::time::timeout(Duration::from_secs(2), r.backend.stop()).await;
            }
            self.ledger
                .record("hanzod", "ha.stop", &self.cfg.client_endpoint());
        }
        *self.mode.lock().unwrap() = "stopped".into();
    }

    pub fn status(&self) -> Value {
        let backend = self.backend_ref.lock().unwrap().clone();
        self.status_value(backend.map(|b| b.status()).unwrap_or_default())
    }

    // db_size acquires the journal writer lock, which may be doing a durable
    // flush. Never wait for that lock on an async worker or under backend_ref.
    async fn probe_status(&self) -> Result<Value, &'static str> {
        let guard = Arc::clone(&self.status_probe).lock_owned().await;
        let backend = self.backend_ref.lock().unwrap().clone();
        let Some(backend) = backend else {
            return Ok(self.status_value(BackendStatus::default()));
        };
        let probe = Arc::clone(&backend);
        let measured = tokio::task::spawn_blocking(move || {
            // A cancelled request must not leave unbounded probes behind.
            let _guard = guard;
            probe.status()
        })
        .await
        .map_err(|_| "HA storage status probe failed")?;
        let current = self.backend_ref.lock().unwrap().clone();
        if !current.as_ref().is_some_and(|b| Arc::ptr_eq(b, &backend)) {
            return Err("HA storage backend changed during status probe");
        }
        Ok(self.status_value(measured))
    }

    fn status_value(&self, bstat: BackendStatus) -> Value {
        let native = self.is_native_running();
        let mode = if self.cfg.config_error.is_some() {
            "error".to_string()
        } else if self.cfg.disabled {
            "disabled".to_string()
        } else if native {
            "native-rust".to_string()
        } else {
            self.mode.lock().unwrap().clone()
        };

        json!({
            "ok": true,
            "running": native,
            "mode": mode,
            "backend": self.cfg.backend.as_str(),
            "storage_engine": if bstat.storage_engine.is_empty() {
                self.cfg.backend.storage_engine().to_string()
            } else {
                bstat.storage_engine
            },
            "adapter": self.cfg.adapter,
            "version": NATIVE_RUST_VERSION,
            "node_id": if bstat.node_id.is_empty() { self.cfg.node_id.clone() } else { bstat.node_id },
            "writer_id": bstat.writer_id,
            "has_quorum": bstat.has_quorum,
            "term": bstat.term,
            "current_revision": bstat.current_revision,
            "compact_revision": bstat.compact_revision,
            "alive_peers": bstat.alive_peers,
            "members": bstat.members,
            "quorum": bstat.quorum,
            "db_size": bstat.db_size,
            "listen": (self.cfg.adapter != "zap-only").then_some(&self.cfg.listen_addr),
            "bootstrap_zap_socket": self.cfg.bootstrap_zap_socket,
            "metrics": (!is_metrics_addr_disabled(&self.cfg.metrics_addr)).then_some(&self.cfg.metrics_addr),
            "keeper_listen": self.cfg.keeper_listen,
            "keeper": self
                .keeper_ref
                .lock()
                .unwrap()
                .as_ref()
                .map(|(addr, tls_mtls, kadapter)| {
                    json!({
                        "running": true,
                        "listen": addr.to_string(),
                        "protocol": "lp0400-zookeeper-tcp",
                        "consensus": "quasar",
                        "tls_mtls": *tls_mtls,
                        "crypto_suite": CANONICAL_PQ_CRYPTO_SUITE,
                        "kem": CANONICAL_PQ_KEM,
                        "sig": CANONICAL_PQ_SIG,
                        "require_auth": kadapter.auth_config().require_auth,
                        "last_zxid": kadapter.last_committed_index(),
                        "active_watches": kadapter.watch_count(),
                    })
                })
                .unwrap_or(Value::Null),
            "quasar_zap_listen": self.cfg.quasar_zap_listen,
            "quasar_zap": self
                .quasar_zap_ref
                .lock()
                .unwrap()
                .as_ref()
                .map(|qz| {
                    let (last_height, active_watch_subscribers, active_connections) = (qz.metrics)();
                    json!({
                        "running": true,
                        "listen": qz.listen_addr.to_string(),
                        "protocol": "zap",
                        "pure_pq": true,
                        "crypto_suite": CANONICAL_PQ_CRYPTO_SUITE,
                        "kem": CANONICAL_PQ_KEM,
                        "sig": CANONICAL_PQ_SIG,
                        "opcodes": "0x39-0x3D",
                        "consensus": "quasar",
                        "tls_mtls": qz.tls_enabled,
                        "chain_id": qz.chain_id,
                        "validator_mldsa_pub_key_hex": qz.validator_mldsa_pub_key_hex,
                        "last_zxid": qz.adapter.last_committed_index(),
                        "last_height": last_height,
                        "active_watch_subscribers": active_watch_subscribers,
                        "active_connections": active_connections,
                    })
                })
                .unwrap_or(Value::Null),
            "lease_tls_listen": self.cfg.lease_tls_listen,
            "lease_tls": self
                .lease_tls_ref
                .lock()
                .unwrap()
                .as_ref()
                .map(|(addr, pure_pq, mtls)| {
                    json!({
                        "running": true,
                        "listen": addr.to_string(),
                        "protocol": "https-lease-only",
                        "pure_pq": *pure_pq,
                        "mtls": *mtls,
                        "crypto_suite": CANONICAL_PQ_CRYPTO_SUITE,
                        "kem": CANONICAL_PQ_KEM,
                        "sig": CANONICAL_PQ_SIG,
                    })
                })
                .unwrap_or(Value::Null),
            "quasar_listen": self.cfg.quasar_listen,
            "quasar_peer_tls_mtls": self.cfg.peer_tls.is_enabled(),
            "peers": self.cfg.peers,
            "quorum": self.cfg.quorum,
            "last_error": self.last_error.lock().unwrap().clone(),
            "leases": self
                .coord_ref
                .lock()
                .unwrap()
                .as_ref()
                .map(|c| json!(c.decisions()))
                .unwrap_or(Value::Null),
        })
    }

    /// Operator grant of a writer lease to this node (`POST /v1/ha/grant`,
    /// body `{"service":"sql"|"pg"|"kv"|"s3"|"pubsub"|"datastore"|"base"|"cloud"|"chain"}`).
    /// The coordinator still requires a verified local primary and never
    /// preempts an unexpired lease.
    async fn grant(&self, who: &str, body: &[u8]) -> Response {
        let service = serde_json::from_slice::<Value>(body)
            .ok()
            .and_then(|v| v.get("service").and_then(|s| s.as_str()).map(str::to_string));
        let Some(service) = service else {
            return Response::error(
                400,
                "body must be {\"service\":\"sql\"|\"pg\"|\"kv\"|\"s3\"|\"pubsub\"|\"datastore\"|\"base\"|\"cloud\"|\"chain\"}",
            );
        };
        let coord = self.coord_ref.lock().unwrap().clone();
        let Some(coord) = coord else {
            return Response::error(409, "no writer-lease service is declared on this node");
        };
        let Some(decision) = coord.grant(&service).await else {
            return Response::error(404, &format!("this node does not serve service {service:?}"));
        };
        let what = format!(
            "{service}: {:?} authorized={} {}",
            decision.outcome, decision.authorized, decision.detail
        );
        self.ledger.record(who, "ha.grant", &what);
        let code = if decision.authorized { 200 } else { 409 };
        Response::json(code, &json!(decision))
    }

    fn parse_query_u64(target: &str, name: &str) -> Option<u64> {
        let query = target.split_once('?')?.1;
        for pair in query.split('&') {
            if let Some((k, v)) = pair.split_once('=') {
                if k == name {
                    return v.parse::<u64>().ok();
                }
            }
        }
        None
    }

    async fn ledger_list_response(&self, target: &str) -> Response {
        let backend = self.backend_ref.lock().unwrap().clone();
        let Some(backend) = backend else {
            return Response::error(503, "HA storage backend is not running");
        };
        let from = Self::parse_query_u64(target, "from").unwrap_or(1).max(1);
        let limit = Self::parse_query_u64(target, "limit")
            .map(|l| (l as usize).min(1000))
            .unwrap_or(100);
        let snap = match StateLedger::current_state(&backend).await {
            Ok(s) => s,
            Err(e) => return Response::error(500, &e),
        };
        let blocks = match StateLedger::list(&backend, from, limit).await {
            Ok(b) => b,
            Err(e) => return Response::error(500, &e),
        };
        Response::json(
            200,
            &json!({
                "head": {
                    "height": snap.height,
                    "head_hash": snap.head_hash,
                    "state_root": snap.state_root,
                },
                "state_root": snap.state_root,
                "blocks": blocks,
            }),
        )
    }

    async fn ledger_verify_response(&self) -> Response {
        let backend = self.backend_ref.lock().unwrap().clone();
        let Some(backend) = backend else {
            return Response::error(503, "HA storage backend is not running");
        };
        match StateLedger::verify(&backend).await {
            Ok(report) => Response::json(200, &json!(report)),
            Err(err) => Response::json(
                409,
                &json!({
                    "valid": false,
                    "height": 0,
                    "head_hash": "",
                    "state_root": "",
                    "verified_blocks": 0,
                    "error": err,
                }),
            ),
        }
    }

    async fn ledger_state_response(&self) -> Response {
        let backend = self.backend_ref.lock().unwrap().clone();
        let Some(backend) = backend else {
            return Response::error(503, "HA storage backend is not running");
        };
        match StateLedger::current_state(&backend).await {
            Ok(snap) => Response::json(200, &json!(snap)),
            Err(e) => Response::error(500, &e),
        }
    }

    async fn build_public_state_value(&self) -> Result<Value, String> {
        let backend = self
            .backend_ref
            .lock()
            .unwrap()
            .clone()
            .ok_or_else(|| "HA storage backend is not running".to_string())?;
        let bstat = backend.status();
        let pub_snap = StateLedger::public_snapshot(
            &backend,
            bstat.term,
            bstat.has_quorum,
            bstat.alive_peers.len(),
            if bstat.quorum > 0 { bstat.quorum as u32 } else { self.cfg.quorum },
        )
        .await?;
        let mut val = json!(pub_snap);
        hanzo_chain::sanitize_public_value(&mut val);
        Ok(val)
    }

    pub async fn refresh_public_state_cache(&self) {
        if let Ok(val) = self.build_public_state_value().await {
            if let Ok(mut w) = self.public_state_cache.lock() {
                *w = Some(val);
            }
        }
    }

    /// Register this `Ha` instance's cached sanitized public state with the
    /// embedded validator RPC (`:19630` `GET /v1/cloud/state` and
    /// `hanzo.getCloudState`).
    pub fn register_public_rpc_provider(&self) {
        let cache = Arc::clone(&self.public_state_cache);
        hanzo_chain::register_cloud_state_provider(Arc::new(move || {
            cache
                .lock()
                .ok()
                .and_then(|g| g.clone())
                .unwrap_or_else(|| json!({"status": "initializing"}))
        }));
    }

    fn parse_query_str(target: &str, name: &str) -> Option<String> {
        let query = target.split_once('?')?.1;
        for pair in query.split('&') {
            if let Some((k, v)) = pair.split_once('=') {
                if k == name {
                    return Some(Self::percent_decode(v));
                }
            }
        }
        None
    }

    fn percent_decode(raw: &str) -> String {
        let bytes = raw.as_bytes();
        let mut out = Vec::with_capacity(bytes.len());
        let mut i = 0;
        while i < bytes.len() {
            if bytes[i] == b'%' && i + 2 < bytes.len() {
                let hex = std::str::from_utf8(&bytes[i + 1..i + 3]).ok();
                if let Some(b) = hex.and_then(|h| u8::from_str_radix(h, 16).ok()) {
                    out.push(b);
                    i += 3;
                    continue;
                }
            }
            out.push(bytes[i]);
            i += 1;
        }
        String::from_utf8_lossy(&out).into_owned()
    }

    fn validate_lease_key(key: &str) -> Result<(), Response> {
        if !key.starts_with("/hanzo/ha/")
            || key.len() <= "/hanzo/ha/".len()
            || key.len() > 256
            || key.contains("..")
            || key.bytes().any(|b| b.is_ascii_control() || b.is_ascii_whitespace())
        {
            return Err(Response::error(
                400,
                "lease key must be a valid path under /hanzo/ha/",
            ));
        }
        Ok(())
    }

    fn normalize_service_name(service_hint: Option<&str>, key: &str) -> String {
        if let Some(s) = service_hint.map(str::trim).filter(|s| !s.is_empty()) {
            let stripped = s
                .strip_prefix("data.")
                .or_else(|| s.strip_prefix("service."))
                .unwrap_or(s);
            return stripped.to_ascii_lowercase();
        }
        key.strip_prefix("/hanzo/ha/")
            .and_then(|rest| rest.split('/').next())
            .unwrap_or("unknown")
            .to_ascii_lowercase()
    }

    async fn maybe_record_external_lease(
        &self,
        backend: &Arc<dyn StorageBackend>,
        key: &str,
        service_hint: Option<&str>,
        prev: Option<&HaWriterLease>,
        next: &HaWriterLease,
        committed_rev: i64,
        who: &str,
    ) {
        if key.ends_with("/state") || next.node.trim().is_empty() || next.epoch == 0 {
            return;
        }
        let action = match prev {
            None => "grant",
            Some(p) if next.epoch > p.epoch && next.node == p.node => "reacquire",
            Some(p) if next.epoch > p.epoch || next.node != p.node => "takeover",
            Some(_) => return, // same-epoch renewal by current owner; no ledger churn
        };
        let bstat = backend.status();
        let entry = StateLedgerEntry {
            timestamp_ms: now_timestamp_ms(),
            node_id: if bstat.node_id.is_empty() {
                self.cfg.node_id.clone()
            } else {
                bstat.node_id
            },
            service: Self::normalize_service_name(service_hint, key),
            key: key.to_string(),
            action: action.to_string(),
            epoch: next.epoch,
            owner: next.node.clone(),
            addr: next.addr.clone(),
            quorum_term: bstat.term,
            quorum_revision: if committed_rev > 0 {
                committed_rev
            } else {
                bstat.current_revision
            },
            detail: format!("via {who}"),
        };
        if StateLedger::append(backend, entry).await.is_ok() {
            self.refresh_public_state_cache().await;
        }
    }

    /// The keys under `prefix`, for the restart guard.
    async fn lease_keys_response(&self, prefix: &str) -> Response {
        if let Err(resp) = Self::validate_lease_key(prefix) {
            return resp;
        }
        let backend = self.backend_ref.lock().unwrap().clone();
        let Some(backend) = backend else {
            return Response::error(503, "HA storage backend is not running");
        };
        match backend.list(prefix, &promoter::prefix_end(prefix), 0, 0, false).await {
            Ok((_, kvs)) => {
                let keys: Vec<String> = kvs.into_iter().map(|kv| kv.key).collect();
                Response::json(200, &json!({ "keys": keys }))
            }
            Err(e) => Response::error(503, &e.to_string()),
        }
    }

    async fn lease_get_response(&self, target: &str) -> Response {
        if let Some(prefix) = Self::parse_query_str(target, "prefix") {
            return self.lease_keys_response(&prefix).await;
        }
        let Some(key) = Self::parse_query_str(target, "key") else {
            return Response::error(400, "missing required query parameter 'key'");
        };
        if let Err(resp) = Self::validate_lease_key(&key) {
            return resp;
        }
        let backend = self.backend_ref.lock().unwrap().clone();
        let Some(backend) = backend else {
            return Response::error(503, "HA storage backend is not running");
        };
        match backend.get(&key, 0, false).await {
            Ok((_, None)) => Response::json(
                200,
                &json!({ "exists": false, "mod_rev": 0, "key": key }),
            ),
            Ok((_, Some(kv))) => {
                let value: Value = serde_json::from_slice(&kv.value).unwrap_or(Value::Null);
                Response::json(
                    200,
                    &json!({
                        "exists": true,
                        "mod_rev": kv.mod_revision,
                        "key": key,
                        "value": value,
                    }),
                )
            }
            Err(e) => Response::error(503, &e.to_string()),
        }
    }

    async fn lease_create_response(&self, who: &str, body: &[u8]) -> Response {
        let Ok(req_json) = serde_json::from_slice::<Value>(body) else {
            return Response::error(400, "invalid JSON body");
        };
        let Some(key) = req_json.get("key").and_then(|v| v.as_str()) else {
            return Response::error(400, "body must include string 'key'");
        };
        if let Err(resp) = Self::validate_lease_key(key) {
            return resp;
        }
        let Some(val) = req_json.get("value") else {
            return Response::error(400, "body must include 'value'");
        };
        let service_hint = req_json.get("service").and_then(|v| v.as_str());
        let Ok(encoded) = serde_json::to_vec(val) else {
            return Response::error(400, "failed to encode 'value'");
        };
        let backend = self.backend_ref.lock().unwrap().clone();
        let Some(backend) = backend else {
            return Response::error(503, "HA storage backend is not running");
        };
        match backend.create(key, encoded, 0).await {
            Ok(new_rev) => {
                if let Ok(lease) = serde_json::from_value::<HaWriterLease>(val.clone()) {
                    self.maybe_record_external_lease(
                        &backend,
                        key,
                        service_hint,
                        None,
                        &lease,
                        new_rev,
                        who,
                    )
                    .await;
                }
                Response::json(
                    200,
                    &json!({
                        "ok": true,
                        "exists": true,
                        "mod_rev": new_rev,
                        "key": key,
                        "value": val,
                    }),
                )
            }
            Err(BackendError::KeyExists) => {
                let (exists, mod_rev, cur_val) = match backend.get(key, 0, false).await {
                    Ok((_, Some(kv))) => (
                        true,
                        kv.mod_revision,
                        serde_json::from_slice::<Value>(&kv.value).unwrap_or(Value::Null),
                    ),
                    _ => (false, 0, Value::Null),
                };
                Response::json(
                    409,
                    &json!({
                        "ok": false,
                        "exists": exists,
                        "mod_rev": mod_rev,
                        "key": key,
                        "value": cur_val,
                    }),
                )
            }
            Err(e) => Response::error(503, &e.to_string()),
        }
    }

    async fn lease_cas_response(&self, who: &str, body: &[u8]) -> Response {
        let Ok(req_json) = serde_json::from_slice::<Value>(body) else {
            return Response::error(400, "invalid JSON body");
        };
        let Some(key) = req_json.get("key").and_then(|v| v.as_str()) else {
            return Response::error(400, "body must include string 'key'");
        };
        if let Err(resp) = Self::validate_lease_key(key) {
            return resp;
        }
        let Some(expected_mod_rev) = req_json.get("expected_mod_rev").and_then(|v| v.as_i64())
        else {
            return Response::error(400, "body must include integer 'expected_mod_rev'");
        };
        let Some(val) = req_json.get("value") else {
            return Response::error(400, "body must include 'value'");
        };
        let service_hint = req_json.get("service").and_then(|v| v.as_str());
        let Ok(encoded) = serde_json::to_vec(val) else {
            return Response::error(400, "failed to encode 'value'");
        };
        let backend = self.backend_ref.lock().unwrap().clone();
        let Some(backend) = backend else {
            return Response::error(503, "HA storage backend is not running");
        };

        let next_lease = serde_json::from_value::<HaWriterLease>(val.clone()).ok();
        let prev_lease = match backend.get(key, 0, false).await {
            Ok((_, Some(kv))) => {
                let parsed = serde_json::from_slice::<HaWriterLease>(&kv.value).ok();
                if let (Some(prev), Some(next)) = (&parsed, &next_lease) {
                    if !key.ends_with("/state") && next.epoch < prev.epoch {
                        return Response::json(
                            409,
                            &json!({
                                "ok": false,
                                "exists": true,
                                "mod_rev": kv.mod_revision,
                                "key": key,
                                "error": "stale or regressive epoch",
                                "value": serde_json::from_slice::<Value>(&kv.value).unwrap_or(Value::Null),
                            }),
                        );
                    }
                }
                parsed
            }
            Ok((_, None)) => None,
            Err(e) => return Response::error(503, &e.to_string()),
        };

        match backend.update(key, encoded, expected_mod_rev, 0).await {
            Ok((new_rev, _, true)) => {
                if let Some(next) = &next_lease {
                    self.maybe_record_external_lease(
                        &backend,
                        key,
                        service_hint,
                        prev_lease.as_ref(),
                        next,
                        new_rev,
                        who,
                    )
                    .await;
                }
                Response::json(
                    200,
                    &json!({
                        "ok": true,
                        "exists": true,
                        "mod_rev": new_rev,
                        "key": key,
                        "value": val,
                    }),
                )
            }
            Ok((_, cur_opt, false)) => {
                let (exists, mod_rev, cur_val) = match cur_opt {
                    Some(kv) => (
                        true,
                        kv.mod_revision,
                        serde_json::from_slice::<Value>(&kv.value).unwrap_or(Value::Null),
                    ),
                    None => (false, 0, Value::Null),
                };
                Response::json(
                    409,
                    &json!({
                        "ok": false,
                        "exists": exists,
                        "mod_rev": mod_rev,
                        "key": key,
                        "value": cur_val,
                    }),
                )
            }
            Err(e) => Response::error(503, &e.to_string()),
        }
    }

    async fn ledger_public_state_response(&self) -> Response {
        match self.build_public_state_value().await {
            Ok(val) => {
                if let Ok(mut w) = self.public_state_cache.lock() {
                    *w = Some(val.clone());
                }
                Response::json(200, &val)
            }
            Err(e) if e.contains("not running") => Response::error(503, &e),
            Err(e) => Response::error(500, &e),
        }
    }

    fn require_ha_admin<'a>(who: &str, standing: Standing<'a>) -> Result<(), Response> {
        if who == "ha/lease-client" {
            return Ok(());
        }
        match standing {
            Standing::Socket => Ok(()),
            Standing::Token(p) if p.owner == "admin" => Ok(()),
            Standing::Token(_) => Err(Response::error(
                403,
                "superadmin (owner == admin) or HA lease token required",
            )),
            Standing::Open => Err(Response::error(
                401,
                "authentication required for /v1/ha/config",
            )),
        }
    }

    async fn members_get_response(&self) -> Response {
        let backend = self.backend_ref.lock().unwrap().clone();
        let Some(backend) = backend else {
            return Response::error(503, "HA storage backend is not running");
        };
        let bstat = backend.status();
        let members = if bstat.members.is_empty() {
            bstat.alive_peers.clone()
        } else {
            bstat.members.clone()
        };
        let quorum = if bstat.quorum > 0 {
            bstat.quorum
        } else {
            crate::ha::promoter::majority_quorum(members.len().max(1))
        };
        Response::json(
            200,
            &json!({
                "node_id": bstat.node_id,
                "writer_id": bstat.writer_id,
                "has_quorum": bstat.has_quorum,
                "members": members,
                "alive_peers": bstat.alive_peers,
                "quorum": quorum,
                "majority_threshold": crate::ha::promoter::majority_quorum(members.len().max(1)),
            }),
        )
    }

    async fn members_post_response(&self, body: &[u8]) -> Response {
        let backend = self.backend_ref.lock().unwrap().clone();
        let Some(backend) = backend else {
            return Response::error(503, "HA storage backend is not running");
        };
        #[derive(serde::Deserialize)]
        struct MemberSpec {
            id: String,
            addr: String,
        }
        #[derive(serde::Deserialize)]
        struct ReconfigReq {
            members: Vec<MemberSpec>,
        }
        let Ok(req) = serde_json::from_slice::<ReconfigReq>(body) else {
            return Response::error(400, "invalid JSON body; expected {\"members\":[{\"id\":\"...\",\"addr\":\"...\"}]}");
        };
        let peers: Vec<(String, String)> = req
            .members
            .into_iter()
            .map(|m| (m.id, m.addr))
            .collect();
        match backend.reconfigure_members(peers).await {
            Ok((members, quorum)) => Response::json(
                200,
                &json!({
                    "ok": true,
                    "members": members,
                    "quorum": quorum,
                    "majority_threshold": crate::ha::promoter::majority_quorum(members.len().max(1)),
                }),
            ),
            Err(BackendError::NoLeader) => Response::error(503, "quasar has no active quorum"),
            Err(e) => Response::error(400, &e.to_string()),
        }
    }

    // Keep the established JSON contract. Persisted values are not proof that
    // this or any other host's elector has adopted them.
    fn config_view(body: Value, source: &str) -> Response {
        let mut response = Response::json(200, &body);
        response.headers.push(("Hanzo-HA-Config-Source".into(), source.into()));
        response
    }

    async fn config_list_response(&self) -> Response {
        let backend = self.backend_ref.lock().unwrap().clone();
        let Some(backend) = backend else {
            return Response::error(503, "HA storage backend is not running");
        };
        let mut services: std::collections::BTreeMap<String, ServiceHaPolicy> =
            std::collections::BTreeMap::new();
        if let Some(coord) = self.coord_ref.lock().unwrap().clone() {
            for p in coord.active_policies() {
                services.insert(p.service.clone(), p);
            }
        }
        match backend.list(HA_CONFIG_PREFIX, HA_CONFIG_END, 0, 0, false).await {
            Ok((_, kvs)) => {
                for kv in kvs {
                    if let Ok(p) = serde_json::from_slice::<ServiceHaPolicy>(&kv.value) {
                        services.insert(p.service.clone(), p);
                    }
                }
                Self::config_view(json!({ "services": services }), "persisted-with-local-fallback")
            }
            Err(e) => Response::error(503, &e.to_string()),
        }
    }

    async fn config_get_response(&self, raw_service: &str) -> Response {
        let service = match validate_service_name(raw_service) {
            Ok(s) => s,
            Err(e) => return Response::error(400, &e),
        };
        let backend = self.backend_ref.lock().unwrap().clone();
        let Some(backend) = backend else {
            return Response::error(503, "HA storage backend is not running");
        };
        let key = ha_config_key(&service);
        match backend.get(&key, 0, false).await {
            Ok((_, Some(kv))) => match serde_json::from_slice::<ServiceHaPolicy>(&kv.value) {
                Ok(policy) => Self::config_view(json!(policy), "persisted"),
                Err(e) => Response::error(500, &format!("corrupt HA config: {e}")),
            },
            Ok((_, None)) => {
                if let Some(coord) = self.coord_ref.lock().unwrap().clone() {
                    if let Some(p) = coord
                        .active_policies()
                        .into_iter()
                        .find(|p| p.service == service)
                    {
                        return Self::config_view(json!(p), "local-active");
                    }
                }
                Response::error(404, &format!("no HA config for service {service:?}"))
            }
            Err(e) => Response::error(503, &e.to_string()),
        }
    }

    async fn config_put_response(&self, who: &str, raw_service: &str, body: &[u8]) -> Response {
        let service = match validate_service_name(raw_service) {
            Ok(s) => s,
            Err(e) => return Response::error(400, &e),
        };
        let Ok(req_json) = serde_json::from_slice::<Value>(body) else {
            return Response::error(400, "invalid JSON body");
        };
        let Some(obj) = req_json.as_object() else {
            return Response::error(400, "request body must be a JSON object");
        };
        if let Some(body_svc) = obj.get("service").and_then(|v| v.as_str()) {
            match validate_service_name(body_svc) {
                Ok(norm) if norm == service => {}
                Ok(other) => {
                    return Response::error(
                        400,
                        &format!("body service {other:?} does not match path service {service:?}"),
                    );
                }
                Err(e) => return Response::error(400, &e),
            }
        }
        let backend = self.backend_ref.lock().unwrap().clone();
        let Some(backend) = backend else {
            return Response::error(503, "HA storage backend is not running");
        };

        let key = ha_config_key(&service);
        let (existing_rev, existing_policy) = match backend.get(&key, 0, false).await {
            Ok((_, Some(kv))) => match serde_json::from_slice::<ServiceHaPolicy>(&kv.value) {
                Ok(p) if validate_service_name(&p.service).as_deref() == Ok(service.as_str()) => {
                    (Some(kv.mod_revision), Some(p))
                }
                _ => return Response::error(500, "invalid stored HA config"),
            },
            Ok((_, None)) => (None, None),
            Err(e) => return Response::error(503, &e.to_string()),
        };

        let mut next = existing_policy
            .or_else(|| {
                self.coord_ref.lock().unwrap().clone().and_then(|c| {
                    c.active_policies()
                        .into_iter()
                        .find(|p| p.service == service)
                })
            })
            .unwrap_or_else(|| {
                ServiceHaPolicy::default_for(
                    &service,
                    false,
                    Duration::from_secs(DEFAULT_LEASE_TTL_SECS),
                    Duration::from_secs(DEFAULT_RENEW_INTERVAL_SECS),
                )
            });

        if let Some(v) = obj.get("enabled") {
            let Some(b) = v.as_bool() else {
                return Response::error(400, "'enabled' must be a boolean");
            };
            next.enabled = b;
        }
        if let Some(v) = obj.get("takeover") {
            let Some(b) = v.as_bool() else {
                return Response::error(400, "'takeover' must be a boolean");
            };
            next.takeover = b;
        }
        if let Some(v) = obj.get("fencing") {
            let Some(b) = v.as_bool() else {
                return Response::error(400, "'fencing' must be a boolean");
            };
            next.fencing = b;
        }
        let mut ttl_changed = false;
        if let Some(v) = obj.get("lease_ttl_ms") {
            let Some(n) = v.as_u64() else {
                return Response::error(400, "'lease_ttl_ms' must be a positive integer");
            };
            next.lease_ttl_ms = n;
            ttl_changed = true;
        }
        if let Some(v) = obj.get("renew_interval_ms") {
            let Some(n) = v.as_u64() else {
                return Response::error(400, "'renew_interval_ms' must be a positive integer");
            };
            next.renew_interval_ms = n;
        } else if ttl_changed && next.renew_interval_ms >= next.lease_ttl_ms / 2 {
            next.renew_interval_ms = (next.lease_ttl_ms / 3).max(MIN_POLICY_RENEW_INTERVAL_MS);
        }

        next.service = service.clone();
        next.updated_at_ms = now_timestamp_ms();
        next.updated_by = who.to_string();

        if let Err(e) = next.validate() {
            return Response::error(400, &e);
        }

        self.commit_policy(&backend, existing_rev, &next).await
    }

    async fn commit_policy(
        &self,
        backend: &Arc<dyn StorageBackend>,
        existing_rev: Option<i64>,
        next: &ServiceHaPolicy,
    ) -> Response {
        let service = &next.service;
        let key = ha_config_key(service);
        let payload = match serde_json::to_vec(next) {
            Ok(p) => p,
            Err(e) => return Response::error(500, &format!("marshal HA config: {e}")),
        };
        // Serialize local commits through apply. A partial edit must only be
        // committed against the exact version from which it was constructed.
        let _commit = self.policy_commit.lock().await;
        if !self.backend_ref.lock().unwrap().as_ref().is_some_and(|b| Arc::ptr_eq(b, backend)) {
            return Response::error(503, "HA storage backend changed");
        }
        let saved = match existing_rev {
            None => backend.create(&key, payload, 0).await,
            Some(rev) => match backend.update(&key, payload, rev, 0).await {
                Ok((rev, _, true)) => Ok(rev),
                Ok((_, _, false)) => Err(BackendError::KeyExists),
                Err(e) => Err(e),
            },
        };
        let revision = match saved {
            Ok(revision) => revision,
            Err(BackendError::KeyExists) => {
                return Response::error(503, "concurrent HA config update; re-read before retry");
            }
            Err(e) => return Response::error(503, &e.to_string()),
        };
        // Account for the commit even if a later write supersedes it before activation.
        self.ledger.record(
            &next.updated_by,
            "ha.config.put",
            &format!(
                "{service}: enabled={} takeover={} lease_ttl_ms={} renew_interval_ms={} fencing={}",
                next.enabled, next.takeover, next.lease_ttl_ms, next.renew_interval_ms, next.fencing
            ),
        );
        self.activate_committed_policy(backend, revision, next).await
    }

    async fn activate_committed_policy(
        &self,
        backend: &Arc<dyn StorageBackend>,
        revision: i64,
        next: &ServiceHaPolicy,
    ) -> Response {
        // Read the current canonical record, never a historical snapshot.
        let key = ha_config_key(&next.service);
        let confirmed = match backend.get(&key, 0, false).await {
            Ok((_, Some(kv))) if kv.mod_revision == revision => {
                serde_json::from_slice::<ServiceHaPolicy>(&kv.value).ok()
            }
            _ => None,
        };
        if confirmed.as_ref() != Some(next) {
            return Response::error(503, "HA config committed but no longer confirmed current");
        }
        let current = self.backend_ref.lock().unwrap();
        if !current.as_ref().is_some_and(|b| Arc::ptr_eq(b, backend)) {
            return Response::error(503, "HA config committed but backend changed");
        }
        if let Some(coord) = self.coord_ref.lock().unwrap().clone() {
            coord.apply_policy(next);
        }
        Self::config_view(json!(next), "persisted")
    }

    async fn engines_config_list_response(&self) -> Response {
        let backend = self.backend_ref.lock().unwrap().clone();
        let Some(backend) = backend else {
            return Response::error(503, "HA storage backend is not running");
        };
        let mut nodes: std::collections::BTreeMap<String, crate::engine::NodeEngineSpec> =
            std::collections::BTreeMap::new();
        match backend.list(HA_ENGINES_PREFIX, HA_ENGINES_END, 0, 0, false).await {
            Ok((_, kvs)) => {
                for kv in kvs {
                    if let Ok(spec) =
                        serde_json::from_slice::<crate::engine::NodeEngineSpec>(&kv.value)
                    {
                        nodes.insert(spec.node.clone(), spec);
                    }
                }
                Response::json(200, &json!({ "nodes": nodes }))
            }
            Err(e) => Response::error(503, &e.to_string()),
        }
    }

    async fn engines_config_get_response(&self, raw_node: &str) -> Response {
        let node = match crate::engine_spec::validate_node_name(raw_node) {
            Ok(n) => n,
            Err(e) => return Response::error(400, &e),
        };
        let backend = self.backend_ref.lock().unwrap().clone();
        let Some(backend) = backend else {
            return Response::error(503, "HA storage backend is not running");
        };
        let key = ha_engines_key(&node);
        match backend.get(&key, 0, false).await {
            Ok((_, Some(kv))) => {
                match serde_json::from_slice::<crate::engine::NodeEngineSpec>(&kv.value) {
                    Ok(spec) => Response::json(200, &json!(spec)),
                    Err(e) => Response::error(500, &format!("corrupt NodeEngineSpec: {e}")),
                }
            }
            Ok((_, None)) => Response::error(404, &format!("no engine spec for node {node:?}")),
            Err(e) => Response::error(503, &e.to_string()),
        }
    }

    async fn engines_config_put_response(
        &self,
        who: &str,
        raw_node: &str,
        body: &[u8],
    ) -> Response {
        let node = match crate::engine_spec::validate_node_name(raw_node) {
            Ok(n) => n,
            Err(e) => return Response::error(400, &e),
        };
        let mut spec: crate::engine::NodeEngineSpec = match serde_json::from_slice(body) {
            Ok(s) => s,
            Err(e) => return Response::error(400, &format!("invalid NodeEngineSpec JSON: {e}")),
        };
        if spec.node.trim().is_empty() {
            spec.node = node.clone();
        } else if spec.node != node {
            return Response::error(
                400,
                &format!("body node {:?} does not match path node {:?}", spec.node, node),
            );
        }
        if let Err(e) = spec.validate() {
            return Response::error(400, &e);
        }
        let backend = self.backend_ref.lock().unwrap().clone();
        let Some(backend) = backend else {
            return Response::error(503, "HA storage backend is not running");
        };
        let key = ha_engines_key(&node);
        let (existing_rev, prev_gen) = match backend.get(&key, 0, false).await {
            Ok((_, Some(kv))) => {
                let g = serde_json::from_slice::<crate::engine::NodeEngineSpec>(&kv.value)
                    .map(|s| s.generation)
                    .unwrap_or(0);
                (Some(kv.mod_revision), g)
            }
            Ok((_, None)) => (None, 0),
            Err(e) => return Response::error(503, &e.to_string()),
        };
        if spec.generation <= prev_gen {
            spec.generation = prev_gen.saturating_add(1);
        }

        let payload = match serde_json::to_vec(&spec) {
            Ok(p) => p,
            Err(e) => return Response::error(500, &format!("marshal NodeEngineSpec: {e}")),
        };
        let save_res = match existing_rev {
            None => match backend.create(&key, payload.clone(), 0).await {
                Ok(_) => Ok(()),
                Err(BackendError::KeyExists) => match backend.get(&key, 0, false).await {
                    Ok((_, Some(kv))) => backend
                        .update(&key, payload, kv.mod_revision, 0)
                        .await
                        .map(|_| ()),
                    Ok((_, None)) => {
                        Err(BackendError::Internal("engine spec key vanished".into()))
                    }
                    Err(e) => Err(e),
                },
                Err(e) => Err(e),
            },
            Some(rev) => backend.update(&key, payload, rev, 0).await.and_then(|(_, _, ok)| {
                if ok {
                    Ok(())
                } else {
                    Err(BackendError::Internal(
                        "concurrent NodeEngineSpec update; retry".into(),
                    ))
                }
            }),
        };
        if let Err(e) = save_res {
            return Response::error(503, &e.to_string());
        }

        let mut reconcile = Value::Null;
        let local_id = self.local_node_id();
        if node == local_id || node == "*" {
            let engine = self.engine_ref.lock().unwrap().clone();
            if let Some(engine) = engine {
                match engine.reconcile_declarative_spec(spec.clone(), "ha-config").await {
                    Ok(rep) => reconcile = serde_json::to_value(rep).unwrap_or(Value::Null),
                    Err(e) => reconcile = json!({ "error": e }),
                }
            }
        }

        self.ledger.record(
            who,
            "ha.config.engines.put",
            &format!(
                "{node}: generation={} engines={}",
                spec.generation,
                spec.engines.len()
            ),
        );
        Response::json(
            200,
            &json!({
                "spec": spec,
                "reconcile": reconcile,
            }),
        )
    }

    async fn upgrade_get_response(&self) -> Response {
        let backend = self.backend_ref.lock().unwrap().clone();
        let Some(backend) = backend else {
            return Response::error(503, "HA storage backend is not running");
        };
        let cfg = ClusterUpgradeConfig::from_ha(
            self.cfg.node_id.clone(),
            &self.cfg.peers,
            self.cfg.quorum,
        );
        let ops = DefaultUpgradeInstallOps;
        match ClusterUpgradeCoordinator::status_snapshot(
            &backend,
            &cfg.node_id,
            &cfg.expected_members,
            cfg.quorum_size,
            &ops,
        )
        .await
        {
            Ok(snap) => Response::json(200, &json!(snap)),
            Err(e) => Response::error(503, &e.to_string()),
        }
    }

    async fn upgrade_post_response(&self, who: &str, body: &[u8]) -> Response {
        let raw_plan: ClusterUpgradePlan = match serde_json::from_slice(body) {
            Ok(p) => p,
            Err(e) => return Response::error(400, &format!("invalid ClusterUpgradePlan JSON: {e}")),
        };
        let plan = match raw_plan.normalize_and_validate(who) {
            Ok(p) => p,
            Err(e) => return Response::error(400, &e),
        };
        let backend = self.backend_ref.lock().unwrap().clone();
        let Some(backend) = backend else {
            return Response::error(503, "HA storage backend is not running");
        };
        let rev = match ClusterUpgradeCoordinator::write_plan(&backend, &plan).await {
            Ok(r) => r,
            Err(e) => return Response::error(503, &e.to_string()),
        };
        if let Some(coord) = self.upgrade_ref.lock().unwrap().clone() {
            coord.notify();
        }
        self.ledger.record(
            who,
            "ha.upgrade.plan",
            &format!(
                "id={} version={} targets={} paused={} cancelled={}",
                plan.id,
                plan.version,
                plan.artifacts.len(),
                plan.paused,
                plan.cancelled
            ),
        );
        Response::json(
            200,
            &json!({
                "ok": true,
                "mod_rev": rev,
                "plan": plan,
            }),
        )
    }

    async fn upgrade_delete_response(&self, who: &str) -> Response {
        let backend = self.backend_ref.lock().unwrap().clone();
        let Some(backend) = backend else {
            return Response::error(503, "HA storage backend is not running");
        };
        match ClusterUpgradeCoordinator::cancel_plan(&backend, who).await {
            Ok(Some(plan)) => {
                if let Some(coord) = self.upgrade_ref.lock().unwrap().clone() {
                    coord.notify();
                }
                self.ledger.record(
                    who,
                    "ha.upgrade.cancel",
                    &format!("id={} version={}", plan.id, plan.version),
                );
                Response::json(
                    200,
                    &json!({
                        "ok": true,
                        "cancelled": true,
                        "plan": plan,
                    }),
                )
            }
            Ok(None) => Response::error(404, "no active cluster upgrade plan"),
            Err(e) => Response::error(503, &e.to_string()),
        }
    }
}

impl Subsystem for Ha {
    fn name(&self) -> &'static str {
        "ha"
    }

    fn prefix(&self) -> &'static str {
        "/v1/ha"
    }

    fn resident(&self) -> bool {
        true
    }

    fn start(&self) -> Fut<'_, io::Result<()>> {
        Box::pin(async {
            let _ = self.ensure_running().await?;
            self.register_public_rpc_provider();
            self.refresh_public_state_cache().await;
            Ok(())
        })
    }

    fn frame<'a>(&'a self, who: &'a str, req: Request) -> Fut<'a, io::Result<Reply>> {
        self.frame_for(who, Standing::Open, req)
    }

    fn frame_for<'a>(
        &'a self,
        who: &'a str,
        standing: Standing<'a>,
        req: Request,
    ) -> Fut<'a, io::Result<Reply>> {
        Box::pin(async move {
            let path = req.target.split('?').next().unwrap_or(&req.target);
            match (req.method.as_str(), path) {
                ("GET", "/v1/ha") | ("GET", "/v1/ha/health") => {
                    Ok(Reply::Whole(match self.probe_status().await {
                        Ok(status) => Response::json(200, &status),
                        Err(reason) => Response::error(503, reason),
                    }))
                }
                ("GET", "/v1/ha/ledger") => {
                    Ok(Reply::Whole(self.ledger_list_response(&req.target).await))
                }
                ("GET", "/v1/ha/ledger/verify") => {
                    Ok(Reply::Whole(self.ledger_verify_response().await))
                }
                ("GET", "/v1/ha/state") => {
                    Ok(Reply::Whole(self.ledger_state_response().await))
                }
                ("GET", "/v1/ha/public-state") => {
                    Ok(Reply::Whole(self.ledger_public_state_response().await))
                }
                ("GET", "/v1/ha/leases") => {
                    Ok(Reply::Whole(self.lease_get_response(&req.target).await))
                }
                ("POST", "/v1/ha/leases/create") => {
                    Ok(Reply::Whole(self.lease_create_response(who, &req.body).await))
                }
                ("POST", "/v1/ha/leases/cas") => {
                    Ok(Reply::Whole(self.lease_cas_response(who, &req.body).await))
                }
                ("GET", "/v1/ha/members") => {
                    Ok(Reply::Whole(self.members_get_response().await))
                }
                ("POST", "/v1/ha/members") => {
                    if let Err(resp) = Self::require_ha_admin(who, standing) {
                        return Ok(Reply::Whole(resp));
                    }
                    Ok(Reply::Whole(self.members_post_response(&req.body).await))
                }
                ("GET", "/v1/ha/config") => {
                    if let Err(resp) = Self::require_ha_admin(who, standing) {
                        return Ok(Reply::Whole(resp));
                    }
                    Ok(Reply::Whole(self.config_list_response().await))
                }
                ("GET", "/v1/ha/config/engines") => {
                    if let Err(resp) = Self::require_ha_admin(who, standing) {
                        return Ok(Reply::Whole(resp));
                    }
                    Ok(Reply::Whole(self.engines_config_list_response().await))
                }
                ("GET", p) if p.starts_with("/v1/ha/config/engines/") => {
                    if let Err(resp) = Self::require_ha_admin(who, standing) {
                        return Ok(Reply::Whole(resp));
                    }
                    let node = p.strip_prefix("/v1/ha/config/engines/").unwrap_or("");
                    Ok(Reply::Whole(self.engines_config_get_response(node).await))
                }
                ("PUT", p) if p.starts_with("/v1/ha/config/engines/") => {
                    if let Err(resp) = Self::require_ha_admin(who, standing) {
                        return Ok(Reply::Whole(resp));
                    }
                    let node = p.strip_prefix("/v1/ha/config/engines/").unwrap_or("");
                    Ok(Reply::Whole(
                        self.engines_config_put_response(who, node, &req.body).await,
                    ))
                }
                ("GET", p) if p.starts_with("/v1/ha/config/") => {
                    if let Err(resp) = Self::require_ha_admin(who, standing) {
                        return Ok(Reply::Whole(resp));
                    }
                    let svc = p.strip_prefix("/v1/ha/config/").unwrap_or("");
                    Ok(Reply::Whole(self.config_get_response(svc).await))
                }
                ("PUT", p) if p.starts_with("/v1/ha/config/") => {
                    if let Err(resp) = Self::require_ha_admin(who, standing) {
                        return Ok(Reply::Whole(resp));
                    }
                    let svc = p.strip_prefix("/v1/ha/config/").unwrap_or("");
                    Ok(Reply::Whole(self.config_put_response(who, svc, &req.body).await))
                }
                ("POST", "/v1/ha/grant") => Ok(Reply::Whole(self.grant(who, &req.body).await)),
                ("GET", "/v1/ha/upgrade") => Ok(Reply::Whole(self.upgrade_get_response().await)),
                ("POST", "/v1/ha/upgrade") => {
                    if let Err(resp) = Self::require_ha_admin(who, standing) {
                        return Ok(Reply::Whole(resp));
                    }
                    Ok(Reply::Whole(
                        self.upgrade_post_response(who, &req.body).await,
                    ))
                }
                ("DELETE", "/v1/ha/upgrade") => {
                    if let Err(resp) = Self::require_ha_admin(who, standing) {
                        return Ok(Reply::Whole(resp));
                    }
                    Ok(Reply::Whole(self.upgrade_delete_response(who).await))
                }
                _ => Ok(Reply::Whole(Response::error(404, "not found"))),
            }
        })
    }

    fn stop(&self) -> Fut<'_, ()> {
        Box::pin(async move {
            self.stop_embedded().await;
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ha::backend::{run_conformance_suite, StorageBackend};
    use crate::ha::cluster::{PeerInfo, QuasarConfig};
    #[cfg(feature = "k3s-etcd-compat")]
    use crate::ha::etcd_proto::{
        CompactionRequest, CompactionResponse, Compare, CompareTargetUnion, DeleteRangeRequest,
        HealthCheckRequest, HealthCheckResponse, LeaseGrantRequest, LeaseGrantResponse,
        MemberListRequest, MemberListResponse, PutRequest, PutResponse, RangeRequest,
        RangeResponse, RequestOp, RequestOpKind, StatusRequest, StatusResponse, TxnRequest,
        TxnResponse, WatchCreateRequest, WatchProgressRequest, WatchRequest, WatchRequestUnion,
        WatchResponse, COMPARE_EQUAL, COMPARE_MOD, HEALTH_SERVING,
    };
    use crate::ha::store::MvccStore;
    use std::collections::HashMap;
    use std::net::TcpListener;
    #[cfg(feature = "k3s-etcd-compat")]
    use tokio_stream::wrappers::ReceiverStream;
    #[cfg(feature = "k3s-etcd-compat")]
    use tokio_stream::StreamExt;

    fn free_addr() -> String {
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        l.local_addr().unwrap().to_string()
    }

    #[cfg(feature = "k3s-etcd-compat")]
    #[tokio::test]
    async fn watch_progress_advances_across_unrelated_prefixes() {
        let dir = tempfile::tempdir().unwrap();
        let dsn = format!("quasar://{}?node-id=prog-test&sync=false", dir.path().display());
        let qcfg = parse_quasar_dsn(&dsn).unwrap();
        let backend: Arc<dyn StorageBackend> = Arc::new(QuasarBackend::open(qcfg).await.unwrap());
        let adapter = KineAdapter::new(Arc::clone(&backend));
        let handle = adapter.serve("127.0.0.1:0", "0").await.unwrap();
        let endpoint = format!("http://{}", handle.grpc_addr.unwrap());
        let ch = tonic::transport::Endpoint::from_shared(endpoint).unwrap().connect().await.unwrap();

        let mut kv_client = tonic::client::Grpc::new(ch.clone());
        let mut watch_client = tonic::client::Grpc::new(ch);

        // Open watch on /prefix-a/ with progress_notify=true
        let (req_tx, req_rx) = tokio::sync::mpsc::channel::<etcd_proto::WatchRequest>(8);
        let req_stream = tokio_stream::wrappers::ReceiverStream::new(req_rx);
        watch_client.ready().await.unwrap();
        let codec = tonic::codec::ProstCodec::<etcd_proto::WatchRequest, etcd_proto::WatchResponse>::default();
        let mut resp_stream = watch_client
            .streaming(
                tonic::Request::new(req_stream),
                tonic::codegen::http::uri::PathAndQuery::from_static("/etcdserverpb.Watch/Watch"),
                codec,
            )
            .await
            .unwrap()
            .into_inner();

        req_tx
            .send(etcd_proto::WatchRequest {
                request_union: Some(etcd_proto::WatchRequestUnion::CreateRequest(
                    etcd_proto::WatchCreateRequest {
                        key: b"/prefix-a/".to_vec(),
                        range_end: b"/prefix-a0".to_vec(),
                        progress_notify: true,
                        ..Default::default()
                    },
                )),
            })
            .await
            .unwrap();

        let created = tokio::time::timeout(Duration::from_secs(3), resp_stream.message())
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        assert!(created.created);
        let rev_before = created.header.unwrap().revision;

        // Write to UNRELATED /prefix-b/ key
        kv_client.ready().await.unwrap();
        let put_codec = tonic::codec::ProstCodec::<etcd_proto::PutRequest, etcd_proto::PutResponse>::default();
        let put_resp = kv_client
            .unary(
                tonic::Request::new(etcd_proto::PutRequest {
                    key: b"/prefix-b/k1".to_vec(),
                    value: b"v1".to_vec(),
                    ..Default::default()
                }),
                tonic::codegen::http::uri::PathAndQuery::from_static("/etcdserverpb.KV/Put"),
                put_codec,
            )
            .await
            .unwrap()
            .into_inner();
        let rev_after = put_resp.header.unwrap().revision;
        assert!(rev_after > rev_before);

        // Request progress on the watch stream; must return >= rev_after, NOT stale rev_before
        req_tx
            .send(etcd_proto::WatchRequest {
                request_union: Some(etcd_proto::WatchRequestUnion::ProgressRequest(
                    etcd_proto::WatchProgressRequest {},
                )),
            })
            .await
            .unwrap();

        let mut got_rev = 0i64;
        for _ in 0..4 {
            let msg = tokio::time::timeout(Duration::from_secs(3), resp_stream.message())
                .await
                .unwrap()
                .unwrap()
                .unwrap();
            let r = msg.header.map_or(0, |h| h.revision);
            if r >= rev_after {
                got_rev = r;
                break;
            }
        }
        assert!(
            got_rev >= rev_after,
            "WatchProgressRequest returned stale rev {got_rev}, expected >= {rev_after}"
        );
        handle.stop().await;
    }

    #[test]
    fn status_probe_yields_without_holding_the_backend_handle() {
        use std::future::{poll_fn, Future};
        use std::task::Poll;
        use tokio::sync::oneshot;

        let rt = tokio::runtime::Builder::new_current_thread()
            .max_blocking_threads(1)
            .enable_all()
            .build()
            .unwrap();
        rt.block_on(async {
            let dir = tempfile::tempdir().unwrap();
            let cfg = HaConfig::from_sources(&Value::Null, &HashMap::new());
            let ha = Ha::with_config(Arc::new(Ledger::open(dir.path().join("ledger.db"))), cfg);
            assert_eq!(ha.probe_status().await.unwrap(), ha.status());

            let dsn = format!("quasar://{}?node-id=status-test&sync=false", dir.path().display());
            let backend = QuasarBackend::open(parse_quasar_dsn(&dsn).unwrap()).await.unwrap();
            *ha.backend_ref.lock().unwrap() = Some(Arc::new(backend.clone()));
            assert_eq!(ha.probe_status().await.unwrap(), ha.status());

            let (started, waiting) = oneshot::channel();
            let (resume, blocked) = oneshot::channel();
            let worker = tokio::task::spawn_blocking(move || {
                started.send(()).unwrap();
                let _ = blocked.blocking_recv();
            });
            waiting.await.unwrap();
            let mut probe = std::pin::pin!(ha.probe_status());
            poll_fn(|cx| {
                assert!(probe.as_mut().poll(cx).is_pending());
                Poll::Ready(())
            }).await;
            assert!(ha.status_probe.try_lock().is_err());
            ha.backend_ref.try_lock().unwrap().take();
            resume.send(()).unwrap();
            worker.await.unwrap();
            assert!(probe.await.is_err(), "reported a removed backend");
            assert_eq!(ha.probe_status().await.unwrap(), ha.status());
            backend.stop().await;
        });
    }

    fn env_of(pairs: &[(&str, &str)]) -> HashMap<String, String> {
        pairs
            .iter()
            .map(|(k, v)| (k.to_string(), v.to_string()))
            .collect()
    }

    /// The canonical settings the three production units carry, verbatim.
    const LIVE_UNIT_ENV: &[(&str, &str)] = &[
        ("HANZO_HA_ENABLED", "1"),
        ("HANZO_HA_BACKEND", "quasar"),
        ("HANZO_HA_ADAPTER", "kine"),
        ("HANZO_HA_LISTEN_ADDRESS", "0.0.0.0:2379"),
        ("HANZO_HA_METRICS_BIND_ADDRESS", "127.0.0.1:2381"),
        (
            "HANZO_HA_ENDPOINT",
            "quasar:///tmp/quasar-kine-data?node-id=b&listen=0.0.0.0:2380&advertise=192.0.2.2:2380&peers=a@192.0.2.1:2380,b@192.0.2.2:2380,c@192.0.2.3:2380&quorum=2&heartbeat-interval=500ms&lease-timeout=15s&rpc-timeout=15s&sync=false",
        ),
    ];

    #[test]
    fn a_daemon_with_no_store_setting_opens_no_store() {
        let bare = HashMap::from([("HOME".to_string(), "/h".to_string())]);
        assert!(HaConfig::from_sources(&Value::Null, &bare).disabled);
        assert!(HaConfig::from_sources(&json!({ "ha": {} }), &bare).disabled);
        assert!(HaConfig::from_sources(&json!({ "ha": { "enabled": false } }), &bare).disabled);
        assert!(!HaConfig::from_sources(&json!({ "ha": { "node_id": "a" } }), &bare).disabled);
        let peers = env_of(&[("HANZO_HA_PEERS", "a@192.0.2.1:2380")]);
        assert!(!HaConfig::from_sources(&Value::Null, &peers).disabled);
        assert!(!HaConfig::from_sources(&Value::Null, &env_of(LIVE_UNIT_ENV)).disabled);
    }

    #[cfg(feature = "k3s-etcd-compat")]
    #[tokio::test]
    async fn a_port_another_process_holds_is_refused_not_adopted() {
        let dir = tempfile::tempdir().unwrap();
        let held = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let mut cfg = HaConfig::from_sources(&json!({ "ha": { "enabled": true } }), &HashMap::new());
        cfg.listen_addr = held.local_addr().unwrap().to_string();
        cfg.data_dir = dir.path().join("ha");
        let ha = Ha::with_config(Arc::new(Ledger::open(dir.path().join("ledger.db"))), cfg);
        assert_eq!(ha.ensure_running().await.unwrap_err().kind(), io::ErrorKind::AddrInUse);
        let st = ha.status();
        assert_eq!(st["running"], false);
        assert_eq!(st["mode"], "error");
        assert!(!dir.path().join("ha").exists());
    }

    #[test]
    fn live_unit_canonical_env_parses_unchanged() {
        let cfg = HaConfig::from_sources(&Value::Null, &env_of(LIVE_UNIT_ENV));
        assert_eq!(cfg.config_error, None);
        assert!(!cfg.disabled);
        assert_eq!(cfg.backend, BackendKind::Quasar);
        assert_eq!(cfg.node_id, "b");
        assert_eq!(cfg.quorum, 2);
        assert_eq!(cfg.listen_addr, "0.0.0.0:2379");
        assert_eq!(cfg.metrics_addr, "127.0.0.1:2381");
        assert_eq!(cfg.client_endpoint(), LIVE_UNIT_ENV[5].1);
    }

    #[test]
    fn canonical_env_without_endpoint_derives_quorum() {
        let env = env_of(&[
            ("HANZO_HA_NODE_ID", "b"),
            ("HANZO_HA_PEERS", "a@192.0.2.1:2380,b@192.0.2.2:2380,c@192.0.2.3:2380"),
            ("HANZO_HA_SYNC", "true"),
        ]);
        let cfg = HaConfig::from_sources(&Value::Null, &env);
        assert_eq!(cfg.config_error, None);
        assert_eq!(cfg.node_id, "b");
        assert_eq!(cfg.quorum, 2);
        assert_eq!(cfg.listen_addr, "0.0.0.0:2379");
        assert_eq!(cfg.sync_writes, Some(true));
        assert!(cfg.client_endpoint().contains("sync=true"));
    }

    #[test]
    fn retired_proxy_names_in_live_units_are_refused() {
        // Every retired name the three production units still set on 2026-12-11.
        let retired = [
            ("HANZO_HA_PROXY", "0"),
            ("HANZO_HA_PROXY_PEERS", "b=192.0.2.2,a=192.0.2.1,c=192.0.2.3:5433"),
            ("HANZO_HA_PROXY_PG_LOCAL_ADDR", "127.0.0.1:5433"),
            ("HANZO_HA_PROXY_WRITER_CANDIDATE", "false"),
            ("HANZO_HA_PROXY_ENSO_HOSTS", "192.0.2.1:8080"),
            ("HANZO_HA_PROXY_ZEN_HOSTS", "192.0.2.1:8081"),
            ("HANZO_HA_PROXY_KAI_HOSTS", "192.0.2.1:8082"),
        ];
        let mut env = env_of(LIVE_UNIT_ENV);
        env.extend(env_of(&retired));
        let cfg = HaConfig::from_sources(&Value::Null, &env);
        let err = cfg.config_error.expect("retired names must be refused");
        for (k, _) in retired {
            assert!(err.contains(k), "{k} missing from: {err}");
        }
        assert!(err.contains("HANZO_HA_PROXY_PEERS (rename to HANZO_HA_PG_ADDR + HANZO_HA_PG_CONNINFO_FILE"));
        assert!(err.contains("HANZO_HA_PROXY (remove it"));
    }

    #[test]
    fn retired_kine_aliases_name_replacement_and_are_not_applied() {
        let env = env_of(&[
            ("HANZO_HA_NODE_ID", "b"),
            ("HANZO_KINE_NODE_ID", "stale"),
            ("HANZO_KINE_LISTEN", "0.0.0.0:9999"),
            ("HANZO_KINE_METRICS", "0.0.0.0:9998"),
            ("HANZO_KINE_SENTINEL_NAME", "x"),
            ("HANZO_KINE_CHAIN_URL", "http://127.0.0.1:2381/chain/ops"),
        ]);
        let cfg = HaConfig::from_sources(&Value::Null, &env);
        assert_eq!(cfg.node_id, "b");
        assert_eq!(cfg.listen_addr, "127.0.0.1:2379");
        assert_eq!(cfg.metrics_addr, "127.0.0.1:2381");
        let err = cfg.config_error.unwrap();
        assert!(err.contains("HANZO_KINE_NODE_ID (rename to HANZO_HA_NODE_ID)"));
        assert!(err.contains("HANZO_KINE_LISTEN (rename to HANZO_HA_LISTEN_ADDRESS)"));
        assert!(err.contains("HANZO_KINE_METRICS (rename to HANZO_HA_METRICS_BIND_ADDRESS)"));
        assert!(err.contains("HANZO_KINE_CHAIN_URL (rename to HANZO_HA_CHAIN_URL)"));
    }

    #[test]
    fn retired_json_keys_are_refused() {
        let cfg = HaConfig::from_sources(
            &serde_json::json!({ "kine": { "node_id": "b" } }),
            &HashMap::new(),
        );
        assert!(cfg.config_error.unwrap().contains("`kine` (rename to `ha`)"));

        let cfg = HaConfig::from_sources(
            &serde_json::json!({ "ha": { "node_id": "b", "proxy": { "enabled": false } } }),
            &HashMap::new(),
        );
        assert_eq!(cfg.node_id, "b");
        assert!(cfg.config_error.unwrap().contains("`ha.proxy`"));
    }

    #[test]
    fn declared_writer_service_reaches_the_coordinator() {
        let mut env = env_of(LIVE_UNIT_ENV);
        env.extend(env_of(&[
            ("HANZO_HA_PG_ADDR", "192.0.2.2:5432"),
            ("HANZO_HA_PG_CONNINFO_FILE", "/run/hanzo/pg-probe"),
        ]));
        let cfg = HaConfig::from_sources(&Value::Null, &env);
        assert_eq!(cfg.config_error, None);
        let lc = cfg.coordinator.expect("pg service declared");
        assert_eq!(lc.node_id, "b");
        assert_eq!(lc.services[0].addr, "192.0.2.2:5432");
        assert!(!lc.services[0].takeover);

        assert_eq!(HaConfig::from_sources(&Value::Null, &env_of(LIVE_UNIT_ENV)).coordinator, None);
    }

    #[test]
    fn a_half_declared_service_or_an_outsider_refuses_ha() {
        let mut env = env_of(LIVE_UNIT_ENV);
        env.insert("HANZO_HA_PG_ADDR".into(), "192.0.2.2:5432".into());
        let err = HaConfig::from_sources(&Value::Null, &env).config_error.unwrap();
        assert!(err.contains("set together"), "{err}");

        let env = env_of(&[
            ("HANZO_HA_NODE_ID", "z"),
            ("HANZO_HA_PEERS", "a@192.0.2.1:2380,b@192.0.2.2:2380,c@192.0.2.3:2380"),
            ("HANZO_HA_KV_ADDR", "192.0.2.9:6380"),
        ]);
        let err = HaConfig::from_sources(&Value::Null, &env).config_error.unwrap();
        assert!(err.contains("not a quorum member"), "{err}");
    }

    #[test]
    fn retired_coordinator_names_point_at_their_replacements() {
        let env = env_of(&[
            ("HANZO_HA_PEERS_PG", "x"),
            ("HANZO_KV_SENTINELS", "x"),
            ("HANZO_KV_SENTINEL_NAME", "x"),
            ("HANZO_HA_LEASE_COORDINATOR", "1"),
        ]);
        let err = HaConfig::from_sources(&Value::Null, &env).config_error.unwrap();
        assert!(err.contains("HANZO_HA_PEERS_PG (rename to HANZO_HA_PG_ADDR"));
        assert!(err.contains("HANZO_KV_SENTINELS (rename to HANZO_HA_KV_ADDR"));
        assert!(err.contains("HANZO_HA_LEASE_COORDINATOR (rename to nothing"));
    }

    #[test]
    fn retired_patroni_env_vars_are_rejected_with_explicit_message() {
        let env = env_of(&[
            ("HANZO_HA_NODE_ID", "b"),
            ("PATRONI_SCOPE", "hanzo-pg"),
            ("PATRONI_NAME", "pg-1"),
        ]);
        let err = HaConfig::from_sources(&Value::Null, &env)
            .config_error
            .expect("PATRONI_* env vars must be refused");
        assert!(
            err.contains("PATRONI_SCOPE (remove Patroni: hanzod + hanzoai/ha Quasar consensus owns SQL HA)"),
            "{err}"
        );
        assert!(
            err.contains("PATRONI_NAME (remove Patroni: hanzod + hanzoai/ha Quasar consensus owns SQL HA)"),
            "{err}"
        );
    }

    #[tokio::test]
    async fn ha_http_routes_serve_ledger_verify_and_state() {
        use crate::ha::state_ledger::StateLedgerEntry;

        let dir = tempfile::tempdir().unwrap();
        let grpc_port = crate::proc::free_port().unwrap();
        let metrics_port = crate::proc::free_port().unwrap();
        let cfg = HaConfig {
            disabled: false,
            backend: BackendKind::Quasar,
            adapter: if cfg!(feature = "k3s-etcd-compat") {
                "kine".into()
            } else {
                "native".into()
            },
            bootstrap_zap_socket: None,
            bootstrap_zap_tls_dir: None,
            node_id: "route-node".into(),
            listen_addr: format!("127.0.0.1:{grpc_port}"),
            metrics_addr: format!("127.0.0.1:{metrics_port}"),
            keeper_listen: None,
            keeper_digest_users: HashMap::new(),
            keeper_iam_origin: None,
            keeper_require_auth: false,
            keeper_tls: KeeperTlsConfig::default(),
            quasar_zap_listen: None,
            quasar_zap_tls: QuasarZapTlsConfig::default(),
            quasar_zap_cluster_seed: None,
            quasar_zap_chain_id: HANZO_NETWORK_CHAIN_ID,
            lease_tls_listen: None,
            lease_tls: QuasarZapTlsConfig::default(),
            lease_token_file: None,
            peer_tls: QuasarPeerTlsConfig::default(),
            data_dir: dir.path().to_path_buf(),
            quasar_listen: String::new(),
            quasar_advertise: String::new(),
            peers: String::new(),
            quorum: 1,
            heartbeat_interval: "200ms".into(),
            lease_timeout: "30s".into(),
            rpc_timeout: "5s".into(),
            sync_writes: Some(false),
            endpoint_override: None,
            config_error: None,
            coordinator: None,
        };
        let ledger = Arc::new(Ledger::open(dir.path().join("ledger.db")));
        let ha = Ha::with_config(ledger, cfg);
        assert!(ha.ensure_running().await.unwrap());

        let backend = ha.backend_ref.lock().unwrap().clone().unwrap();
        let _ = StateLedger::append(
            &backend,
            StateLedgerEntry {
                timestamp_ms: 1_797_026_400_000,
                node_id: "route-node".into(),
                service: "s3".into(),
                key: "/hanzo/ha/s3/leader".into(),
                action: "grant".into(),
                epoch: 1,
                owner: "route-node".into(),
                addr: "192.0.2.10:9000".into(),
                quorum_term: 1,
                quorum_revision: 0,
                detail: "initial grant".into(),
            },
        )
        .await
        .unwrap();

        let req_get = |target: &str| Request {
            method: "GET".into(),
            target: target.into(),
            headers: vec![],
            body: vec![],
        };

        // GET /v1/ha/ledger?from=1&limit=10
        let Reply::Whole(r_ledger) = ha
            .frame("test", req_get("/v1/ha/ledger?from=1&limit=10"))
            .await
            .unwrap()
        else {
            panic!("expected whole reply");
        };
        assert_eq!(r_ledger.status, 200);
        let j_ledger: Value = serde_json::from_slice(&r_ledger.body).unwrap();
        assert_eq!(j_ledger["head"]["height"], 1);
        assert_eq!(j_ledger["blocks"].as_array().unwrap().len(), 1);
        assert_eq!(j_ledger["blocks"][0]["service"], "s3");
        assert_eq!(j_ledger["state_root"], j_ledger["head"]["state_root"]);

        // GET /v1/ha/ledger/verify
        let Reply::Whole(r_verify) = ha
            .frame("test", req_get("/v1/ha/ledger/verify"))
            .await
            .unwrap()
        else {
            panic!("expected whole reply");
        };
        assert_eq!(r_verify.status, 200);
        let j_verify: Value = serde_json::from_slice(&r_verify.body).unwrap();
        assert_eq!(j_verify["valid"], true);
        assert_eq!(j_verify["height"], 1);
        assert_eq!(j_verify["verified_blocks"], 1);

        // GET /v1/ha/state
        let Reply::Whole(r_state) = ha.frame("test", req_get("/v1/ha/state")).await.unwrap() else {
            panic!("expected whole reply");
        };
        assert_eq!(r_state.status, 200);
        let j_state: Value = serde_json::from_slice(&r_state.body).unwrap();
        assert_eq!(j_state["height"], 1);
        assert_eq!(j_state["services"]["/hanzo/ha/s3/leader"]["owner"], "route-node");
        assert_eq!(j_state["services"]["/hanzo/ha/s3/leader"]["addr"], "192.0.2.10:9000");

        // GET /v1/ha/public-state (must scrub addr and internal hostnames and flatten services)
        let Reply::Whole(r_pub) = ha
            .frame("test", req_get("/v1/ha/public-state"))
            .await
            .unwrap()
        else {
            panic!("expected whole reply");
        };
        assert_eq!(r_pub.status, 200);
        let pub_text = String::from_utf8(r_pub.body.clone()).unwrap();
        assert!(!pub_text.contains("192.0.2.10"), "addr leaked: {pub_text}");
        assert!(!pub_text.contains("route-node"), "internal hostname leaked: {pub_text}");
        assert!(!pub_text.contains("\"domains\""), "legacy domains wrapper leaked: {pub_text}");
        let j_pub: Value = serde_json::from_slice(&r_pub.body).unwrap();
        assert_eq!(j_pub["height"], 1);
        assert_eq!(j_pub["s3"]["service"], "s3");
        assert_eq!(j_pub["s3"]["epoch"], 1);
        assert!(j_pub["s3"]["owner_id"].as_str().unwrap().starts_with("node-"));

        ha.stop_embedded().await;
    }

    #[tokio::test]
    async fn ha_leases_http_api_enforces_cas_monotonic_epoch_and_updates_state_ledger() {
        let dir = tempfile::tempdir().unwrap();
        let l1 = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let grpc_addr = l1.local_addr().unwrap().to_string();
        drop(l1);
        let l2 = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let metrics_addr = l2.local_addr().unwrap().to_string();
        drop(l2);

        let mut cfg = HaConfig::from_sources(&json!({ "ha": { "enabled": true } }), &HashMap::new());
        cfg.node_id = "lease-node".into();
        cfg.listen_addr = grpc_addr;
        cfg.metrics_addr = metrics_addr;
        cfg.data_dir = dir.path().join("ha");
        cfg.sync_writes = Some(false);
        let ha = Ha::with_config(Arc::new(Ledger::open(dir.path().join("ledger.db"))), cfg);
        ha.ensure_running().await.unwrap();

        let req_get = |target: &str| Request {
            method: "GET".into(),
            target: target.into(),
            headers: vec![],
            body: vec![],
        };
        let req_post = |target: &str, val: Value| Request {
            method: "POST".into(),
            target: target.into(),
            headers: vec![],
            body: serde_json::to_vec(&val).unwrap(),
        };

        // Keys outside /hanzo/ha/ are rejected fail-closed.
        let Reply::Whole(bad) = ha
            .frame("test", req_get("/v1/ha/leases?key=/registry/secrets/x"))
            .await
            .unwrap()
        else {
            panic!("expected whole reply");
        };
        assert_eq!(bad.status, 400);

        // Absent key returns exists=false.
        let Reply::Whole(absent) = ha
            .frame(
                "test",
                req_get("/v1/ha/leases?key=%2Fhanzo%2Fha%2Fpubsub%2Fleader"),
            )
            .await
            .unwrap()
        else {
            panic!("expected whole reply");
        };
        assert_eq!(absent.status, 200);
        let j_abs: Value = serde_json::from_slice(&absent.body).unwrap();
        assert_eq!(j_abs["exists"], false);

        // Create lease for pubsub -> 200 and records into StateLedger.
        let lease1 = json!({
            "key": "/hanzo/ha/pubsub/leader",
            "node": "pubsub-a",
            "addr": "192.0.2.10:4222",
            "epoch": 1,
            "ttl_seconds": 15,
            "updated_at": "2026-12-20T00:00:00Z",
            "expires_at": "2026-12-20T00:00:15Z",
        });
        let Reply::Whole(c1) = ha
            .frame(
                "ha/lease-client",
                req_post(
                    "/v1/ha/leases/create",
                    json!({
                        "key": "/hanzo/ha/pubsub/leader",
                        "service": "pubsub",
                        "value": lease1,
                    }),
                ),
            )
            .await
            .unwrap()
        else {
            panic!("expected whole reply");
        };
        assert_eq!(c1.status, 200);
        let j_c1: Value = serde_json::from_slice(&c1.body).unwrap();
        assert_eq!(j_c1["ok"], true);
        let rev1 = j_c1["mod_rev"].as_i64().unwrap();
        assert!(rev1 > 0);

        // Duplicate create fails with 409 Conflict carrying current record.
        let Reply::Whole(dup) = ha
            .frame(
                "ha/lease-client",
                req_post(
                    "/v1/ha/leases/create",
                    json!({
                        "key": "/hanzo/ha/pubsub/leader",
                        "service": "pubsub",
                        "value": lease1,
                    }),
                ),
            )
            .await
            .unwrap()
        else {
            panic!("expected whole reply");
        };
        assert_eq!(dup.status, 409);
        let j_dup: Value = serde_json::from_slice(&dup.body).unwrap();
        assert_eq!(j_dup["ok"], false);
        assert_eq!(j_dup["mod_rev"], rev1);

        // Same-epoch renewal succeeds without adding a duplicate StateLedger block.
        let lease1_renew = json!({
            "key": "/hanzo/ha/pubsub/leader",
            "node": "pubsub-a",
            "addr": "192.0.2.10:4222",
            "epoch": 1,
            "ttl_seconds": 15,
            "updated_at": "2026-12-20T00:00:04Z",
            "expires_at": "2026-12-20T00:00:19Z",
        });
        let Reply::Whole(r1) = ha
            .frame(
                "ha/lease-client",
                req_post(
                    "/v1/ha/leases/cas",
                    json!({
                        "key": "/hanzo/ha/pubsub/leader",
                        "service": "pubsub",
                        "expected_mod_rev": rev1,
                        "value": lease1_renew,
                    }),
                ),
            )
            .await
            .unwrap()
        else {
            panic!("expected whole reply");
        };
        assert_eq!(r1.status, 200);
        let rev2 = serde_json::from_slice::<Value>(&r1.body).unwrap()["mod_rev"]
            .as_i64()
            .unwrap();
        assert!(rev2 > rev1);

        // Stale expected_mod_rev fails with 409 Conflict.
        let Reply::Whole(stale_rev) = ha
            .frame(
                "ha/lease-client",
                req_post(
                    "/v1/ha/leases/cas",
                    json!({
                        "key": "/hanzo/ha/pubsub/leader",
                        "service": "pubsub",
                        "expected_mod_rev": rev1,
                        "value": lease1_renew,
                    }),
                ),
            )
            .await
            .unwrap()
        else {
            panic!("expected whole reply");
        };
        assert_eq!(stale_rev.status, 409);

        // Failover takeover at epoch 2 advances StateLedger height to 2 and updates public-state.
        let lease2 = json!({
            "key": "/hanzo/ha/pubsub/leader",
            "node": "pubsub-b",
            "addr": "192.0.2.11:4222",
            "epoch": 2,
            "ttl_seconds": 15,
            "updated_at": "2026-12-20T00:00:25Z",
            "expires_at": "2026-12-20T00:00:40Z",
        });
        let Reply::Whole(r2) = ha
            .frame(
                "ha/lease-client",
                req_post(
                    "/v1/ha/leases/cas",
                    json!({
                        "key": "/hanzo/ha/pubsub/leader",
                        "service": "pubsub",
                        "expected_mod_rev": rev2,
                        "value": lease2,
                    }),
                ),
            )
            .await
            .unwrap()
        else {
            panic!("expected whole reply");
        };
        assert_eq!(r2.status, 200);
        let rev3 = serde_json::from_slice::<Value>(&r2.body).unwrap()["mod_rev"]
            .as_i64()
            .unwrap();

        // Regressive epoch (epoch 1 < 2) is rejected fail-closed even with valid mod_rev.
        let Reply::Whole(reg) = ha
            .frame(
                "ha/lease-client",
                req_post(
                    "/v1/ha/leases/cas",
                    json!({
                        "key": "/hanzo/ha/pubsub/leader",
                        "service": "pubsub",
                        "expected_mod_rev": rev3,
                        "value": lease1_renew,
                    }),
                ),
            )
            .await
            .unwrap()
        else {
            panic!("expected whole reply");
        };
        assert_eq!(reg.status, 409);

        // S3 /state companion key works via CAS without polluting StateLedger services.
        let Reply::Whole(st_c) = ha
            .frame(
                "ha/lease-client",
                req_post(
                    "/v1/ha/leases/create",
                    json!({
                        "key": "/hanzo/ha/s3/master/state",
                        "service": "s3",
                        "value": { "epoch": 5, "writer": "s3-0", "max_volume_id": 42 },
                    }),
                ),
            )
            .await
            .unwrap()
        else {
            panic!("expected whole reply");
        };
        assert_eq!(st_c.status, 200);

        // Public state reflects pubsub flat at top level with ledger height 2 (not polluted by renewal or /state).
        let Reply::Whole(r_pub) = ha
            .frame("test", req_get("/v1/ha/public-state"))
            .await
            .unwrap()
        else {
            panic!("expected whole reply");
        };
        assert_eq!(r_pub.status, 200);
        let j_pub: Value = serde_json::from_slice(&r_pub.body).unwrap();
        assert_eq!(j_pub["height"], 2);
        assert_eq!(j_pub["pubsub"]["service"], "pubsub");
        assert_eq!(j_pub["pubsub"]["epoch"], 2);
        assert!(j_pub.get("s3").is_none());
        assert!(j_pub.get("domains").is_none());

        ha.stop_embedded().await;
    }

    #[tokio::test]
    async fn ha_config_losing_writes_never_replace_or_activate_a_stale_patch() {
        let dir = tempfile::tempdir().unwrap();
        let env = HashMap::from([
            ("HANZO_HA_NODE_ID".into(), "cfg-node".into()),
            ("HANZO_HA_KV_ADDR".into(), "192.0.2.10:6380".into()),
        ]);
        let cfg = HaConfig::from_sources(&Value::Null, &env);
        let dsn = format!("quasar://{}?node-id=cfg-node&sync=false", dir.path().display());
        let backend: Arc<dyn StorageBackend> =
            Arc::new(QuasarBackend::open(parse_quasar_dsn(&dsn).unwrap()).await.unwrap());
        let coord = Arc::new(LeaseCoordinatorHandle::start(
            cfg.coordinator.clone().unwrap(),
            backend.clone(),
            &tokio::runtime::Handle::current(),
        ));
        let ha = Ha::with_config(Arc::new(Ledger::open(dir.path().join("ledger.db"))), cfg);
        *ha.backend_ref.lock().unwrap() = Some(backend.clone());
        *ha.coord_ref.lock().unwrap() = Some(coord.clone());
        let source = |r: &Response, v: &str| {
            assert!(r.headers.contains(&("Hanzo-HA-Config-Source".into(), v.into())));
        };
        let key = ha_config_key("kv");
        source(&ha.config_get_response("redis").await, "local-active");

        // Pause a partial edit just after reading absence. A competing create
        // wins before this edit can commit. No retries against the new revision.
        let mut losing = coord.active_policies()[0].clone();
        losing.lease_ttl_ms = 45_000;
        losing.updated_by = "stale".into();
        let first = ha.config_put_response("one", "kv", br#"{"lease_ttl_ms":20000}"#).await;
        assert_eq!(first.status, 200);
        let read = || async { backend.get(&key, 0, false).await.unwrap().1.unwrap() };
        let created = read().await;
        assert_eq!(ha.commit_policy(&backend, None, &losing).await.status, 503);
        assert_eq!(read().await, created);
        assert_eq!(coord.active_policies()[0].lease_ttl_ms, 20_000);

        // Both updates observed the first revision. The stale one loses CAS.
        let won = ha.config_put_response("two", "valkey", br#"{"lease_ttl_ms":25000}"#).await;
        assert_eq!(won.status, 200);
        source(&won, "persisted");
        let updated = read().await;
        let stale = ha.commit_policy(&backend, Some(created.mod_revision), &losing).await;
        assert_eq!(stale.status, 503);
        assert_eq!(read().await, updated);
        assert_eq!(coord.active_policies()[0].lease_ttl_ms, 25_000);

        // A delayed acknowledgement of a successful commit cannot apply once
        // a newer revision is current. An unrelated revision cannot bless a
        // different policy either.
        let old = serde_json::from_slice::<ServiceHaPolicy>(&created.value).unwrap();
        for rev in [created.mod_revision, updated.mod_revision] {
            assert_eq!(ha.activate_committed_policy(&backend, rev, &old).await.status, 503);
            assert_eq!(coord.active_policies()[0].lease_ttl_ms, 25_000);
        }

        // Simulate a remote persistence change. Reading it must not imply
        // adoption by this host or mutate its live coordinator.
        let value = serde_json::to_vec(&losing).unwrap();
        assert!(backend.update(&key, value, updated.mod_revision, 0).await.unwrap().2);
        let get = ha.config_get_response("kv").await;
        source(&get, "persisted");
        assert_eq!(serde_json::from_slice::<ServiceHaPolicy>(&get.body).unwrap(), losing);
        assert_eq!(coord.active_policies()[0].lease_ttl_ms, 25_000);
        source(&ha.config_list_response().await, "persisted-with-local-fallback");
        coord.stop();
    }

    #[tokio::test]
    async fn ha_config_api_enforces_auth_persists_and_hot_applies() {
        use crate::auth::Principal;

        let dir = tempfile::tempdir().unwrap();
        let l1 = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let grpc_addr = l1.local_addr().unwrap().to_string();
        drop(l1);
        let l2 = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let metrics_addr = l2.local_addr().unwrap().to_string();
        drop(l2);

        let mut env = HashMap::new();
        env.insert("HANZO_HA_NODE_ID".into(), "cfg-node".into());
        env.insert("HANZO_HA_KV_ADDR".into(), "192.0.2.10:6380".into());
        let mut cfg = HaConfig::from_sources(&Value::Null, &env);
        cfg.listen_addr = grpc_addr.clone();
        cfg.metrics_addr = metrics_addr.clone();
        cfg.data_dir = dir.path().join("ha");
        cfg.sync_writes = Some(false);
        let ha = Ha::with_config(Arc::new(Ledger::open(dir.path().join("ledger.db"))), cfg.clone());
        ha.ensure_running().await.unwrap();

        let mk_req = |method: &str, target: &str, val: Option<Value>| Request {
            method: method.into(),
            target: target.into(),
            headers: vec![],
            body: val.map(|v| serde_json::to_vec(&v).unwrap()).unwrap_or_default(),
        };

        // 1. Unauthenticated open standing is rejected (401).
        let Reply::Whole(unauth) = ha
            .frame_for("", Standing::Open, mk_req("GET", "/v1/ha/config", None))
            .await
            .unwrap()
        else {
            panic!("expected whole reply");
        };
        assert_eq!(unauth.status, 401);

        // 2. Non-SuperAdmin IAM token (owner != "admin") is rejected (403).
        let non_admin = Principal {
            owner: "hanzo".into(),
            name: "alice".into(),
            sub: "u-1".into(),
            aud: vec![],
            azp: String::new(),
            token_type: "access-token".into(),
            class: String::new(),
            scope: String::new(),
            imp: false,
            acted: false,
            orgs: vec![],
        };
        let Reply::Whole(forbid) = ha
            .frame_for(
                "hanzo/alice",
                Standing::Token(&non_admin),
                mk_req(
                    "PUT",
                    "/v1/ha/config/kv",
                    Some(json!({ "takeover": true })),
                ),
            )
            .await
            .unwrap()
        else {
            panic!("expected whole reply");
        };
        assert_eq!(forbid.status, 403);

        // 3. SuperAdmin IAM token (owner == "admin") reads initial active coordinator defaults.
        let super_admin = Principal {
            owner: "admin".into(),
            name: "ops".into(),
            sub: "u-0".into(),
            aud: vec![],
            azp: String::new(),
            token_type: "access-token".into(),
            class: String::new(),
            scope: String::new(),
            imp: false,
            acted: false,
            orgs: vec![],
        };
        let Reply::Whole(list0) = ha
            .frame_for(
                "admin/ops",
                Standing::Token(&super_admin),
                mk_req("GET", "/v1/ha/config", None),
            )
            .await
            .unwrap()
        else {
            panic!("expected whole reply");
        };
        assert_eq!(list0.status, 200);
        let j_list0: Value = serde_json::from_slice(&list0.body).unwrap();
        assert_eq!(j_list0["services"]["kv"]["enabled"], true);
        assert_eq!(j_list0["services"]["kv"]["takeover"], false);

        // 4. Reserved `ha` metadata field name is rejected (400).
        let Reply::Whole(bad_svc) = ha
            .frame_for(
                "admin/ops",
                Standing::Token(&super_admin),
                mk_req("PUT", "/v1/ha/config/height", Some(json!({ "takeover": true }))),
            )
            .await
            .unwrap()
        else {
            panic!("expected whole reply");
        };
        assert_eq!(bad_svc.status, 400);

        // 5. Invalid TTL is rejected (400).
        let Reply::Whole(bad_ttl) = ha
            .frame_for(
                "admin/ops",
                Standing::Token(&super_admin),
                mk_req("PUT", "/v1/ha/config/kv", Some(json!({ "lease_ttl_ms": 500 }))),
            )
            .await
            .unwrap()
        else {
            panic!("expected whole reply");
        };
        assert_eq!(bad_ttl.status, 400);

        // 6. PUT /v1/ha/config/kv via SuperAdmin persists to Quasar and hot-applies to LeaseCoordinator.
        let Reply::Whole(put_kv) = ha
            .frame_for(
                "admin/ops",
                Standing::Token(&super_admin),
                mk_req(
                    "PUT",
                    "/v1/ha/config/kv",
                    Some(json!({
                        "enabled": true,
                        "takeover": true,
                        "lease_ttl_ms": 15000,
                        "renew_interval_ms": 4000,
                        "fencing": true,
                    })),
                ),
            )
            .await
            .unwrap()
        else {
            panic!("expected whole reply");
        };
        assert_eq!(put_kv.status, 200);
        let j_put: Value = serde_json::from_slice(&put_kv.body).unwrap();
        assert_eq!(j_put["service"], "kv");
        assert_eq!(j_put["takeover"], true);
        assert_eq!(j_put["lease_ttl_ms"], 15000);
        assert_eq!(j_put["renew_interval_ms"], 4000);
        assert_eq!(j_put["updated_by"], "admin/ops");

        // Verify hot-applied onto live coordinator elector immediately (no restart).
        let coord = ha.coord_ref.lock().unwrap().clone().unwrap();
        let active = coord.active_policies();
        assert_eq!(active[0].takeover, true);
        assert_eq!(active[0].lease_ttl_ms, 15000);

        // 7. Lease token client (`who == "ha/lease-client"`) can read GET /v1/ha/config & /v1/ha/config/kv.
        let Reply::Whole(get_kv) = ha
            .frame_for(
                "ha/lease-client",
                Standing::Open,
                mk_req("GET", "/v1/ha/config/kv", None),
            )
            .await
            .unwrap()
        else {
            panic!("expected whole reply");
        };
        assert_eq!(get_kv.status, 200);
        let j_get: Value = serde_json::from_slice(&get_kv.body).unwrap();
        assert_eq!(j_get["takeover"], true);
        assert_eq!(j_get["lease_ttl_ms"], 15000);

        ha.stop_embedded().await;

        // 8. Restart hanzod on same Quasar data_dir: persisted policy reloads at boot!
        let ha2 = Ha::with_config(Arc::new(Ledger::open(dir.path().join("ledger.db"))), cfg);
        ha2.ensure_running().await.unwrap();
        let coord2 = ha2.coord_ref.lock().unwrap().clone().unwrap();
        let active2 = coord2.active_policies();
        assert_eq!(active2[0].takeover, true);
        assert_eq!(active2[0].lease_ttl_ms, 15000);
        assert_eq!(active2[0].renew_interval_ms, 4000);
        ha2.stop_embedded().await;
    }

    #[tokio::test]
    async fn ha_config_engines_persists_validates_and_reconciles_bare_metal_spec() {
        let dir = tempfile::tempdir().unwrap();
        let l1 = TcpListener::bind("127.0.0.1:0").unwrap();
        let grpc_addr = l1.local_addr().unwrap().to_string();
        drop(l1);
        let l2 = TcpListener::bind("127.0.0.1:0").unwrap();
        let metrics_addr = l2.local_addr().unwrap().to_string();
        drop(l2);
        let l3 = TcpListener::bind("127.0.0.1:0").unwrap();
        let quasar_addr = l3.local_addr().unwrap().to_string();
        drop(l3);

        let mut env = HashMap::new();
        env.insert("HANZO_HA_NODE_ID".into(), "spark".into());
        let mut cfg = HaConfig::from_sources(&Value::Null, &env);
        cfg.listen_addr = grpc_addr;
        cfg.metrics_addr = metrics_addr;
        cfg.quasar_listen = quasar_addr;
        cfg.data_dir = dir.path().join("quasar-engines");
        cfg.sync_writes = Some(false);
        let ha = Ha::with_config(Arc::new(Ledger::open(dir.path().join("ledger.db"))), cfg.clone());
        ha.ensure_running().await.unwrap();

        let mk_req = |method: &str, target: &str, body: Option<Value>| Request {
            method: method.into(),
            target: target.into(),
            headers: vec![],
            body: body
                .map(|v| serde_json::to_vec(&v).unwrap())
                .unwrap_or_default(),
        };
        let admin = crate::auth::Principal {
            owner: "admin".into(),
            name: "ops".into(),
            sub: "u-admin".into(),
            aud: vec![],
            azp: String::new(),
            token_type: "access-token".into(),
            class: String::new(),
            scope: String::new(),
            imp: false,
            acted: false,
            orgs: vec![],
        };

        // 1. Unauthenticated caller refused 401.
        let Reply::Whole(r401) = ha
            .frame_for("", Standing::Open, mk_req("GET", "/v1/ha/config/engines", None))
            .await
            .unwrap()
        else {
            panic!("expected whole reply");
        };
        assert_eq!(r401.status, 401);

        // 2. Invalid spec (floating revision "main") rejected 400.
        let bad_spec = json!({
            "api_version": "hanzo.ai/v1alpha1",
            "kind": "NodeEngineSpec",
            "node": "spark",
            "engines": [{
                "id": "zen7",
                "binary": { "name": "hanzo-engine", "sha256": "a".repeat(64) },
                "backend": "cuda",
                "models": [{
                    "id": "zen7",
                    "source": "hf://zenlm/zen7-35b-a3b-nvfp4",
                    "revision": "main",
                    "sha256": "b".repeat(64)
                }],
                "memory_budget_gb": 76,
                "context_len": 262144,
                "zt_service": "zen7.zt"
            }]
        });
        let Reply::Whole(r400) = ha
            .frame_for(
                "admin/ops",
                Standing::Token(&admin),
                mk_req("PUT", "/v1/ha/config/engines/spark", Some(bad_spec)),
            )
            .await
            .unwrap()
        else {
            panic!("expected whole reply");
        };
        assert_eq!(r400.status, 400);

        // 3. Valid spec persists to Quasar, bumps generation, and is readable via GET & list.
        let valid_spec = json!({
            "api_version": "hanzo.ai/v1alpha1",
            "kind": "NodeEngineSpec",
            "node": "spark",
            "hardware": {
                "class": "gpu-blackwell-gb10",
                "arch": "arm64",
                "memory_gb": 128,
                "backends": ["cuda", "cpu"]
            },
            "engines": [{
                "id": "zen7",
                "enabled": false,
                "binary": { "name": "hanzo-engine", "sha256": "a".repeat(64) },
                "backend": "cuda",
                "models": [{
                    "id": "zen7",
                    "source": "hf://zenlm/zen7-35b-a3b-nvfp4",
                    "revision": "fc694b54fb0174e0913e6adf86691ef85a4ead47",
                    "sha256": "b".repeat(64)
                }],
                "memory_budget_gb": 76,
                "context_len": 262144,
                "qsa": { "enabled": true, "kv_bits": 4, "block_size": 128 },
                "args": ["serve", "--max-seqs", "4"],
                "zt_service": "zen7.zt"
            }]
        });
        let eng = Arc::new(crate::engine::Engine::new(Arc::new(crate::pins::Pins::of("{}", "{}"))));
        ha.attach_engine(eng.clone());

        let Reply::Whole(put_ok) = ha
            .frame_for(
                "admin/ops",
                Standing::Token(&admin),
                mk_req("PUT", "/v1/ha/config/engines/spark", Some(valid_spec)),
            )
            .await
            .unwrap()
        else {
            panic!("expected whole reply");
        };
        assert_eq!(put_ok.status, 200);
        let j_put: Value = serde_json::from_slice(&put_ok.body).unwrap();
        assert_eq!(j_put["spec"]["node"], "spark");
        assert_eq!(j_put["spec"]["generation"], 1);
        assert_eq!(j_put["reconcile"]["source"], "ha-config");

        let Reply::Whole(list_ok) = ha
            .frame_for(
                "ha/lease-client",
                Standing::Open,
                mk_req("GET", "/v1/ha/config/engines", None),
            )
            .await
            .unwrap()
        else {
            panic!("expected whole reply");
        };
        assert_eq!(list_ok.status, 200);
        let j_list: Value = serde_json::from_slice(&list_ok.body).unwrap();
        assert_eq!(j_list["nodes"]["spark"]["engines"][0]["zt_service"], "zen7.zt");

        // Status endpoint on Engine now exposes the reconciled declarative spec + managed_engines.
        let status_reply = eng
            .dispatch(mk_req("GET", "/v1/engine/status", None))
            .await
            .unwrap();
        let Reply::Whole(st_resp) = status_reply else {
            panic!("expected whole reply");
        };
        assert_eq!(st_resp.status, 200);
        let st_json: Value = serde_json::from_slice(&st_resp.body).unwrap();
        assert_eq!(st_json["engine_spec"]["node"], "spark");
        assert_eq!(st_json["managed_engines"][0]["id"], "zen7");
        assert_eq!(st_json["managed_engines"][0]["zt_service"], "zen7.zt");

        ha.stop_embedded().await;

        // 4. Persisted NodeEngineSpec survives Quasar restart.
        let ha2 = Ha::with_config(Arc::new(Ledger::open(dir.path().join("ledger.db"))), cfg);
        ha2.ensure_running().await.unwrap();
        let reloaded = ha2.node_engine_spec("spark").await.expect("reloaded spec");
        assert_eq!(reloaded.generation, 1);
        assert_eq!(reloaded.engines[0].zt_service, "zen7.zt");
        ha2.stop_embedded().await;
    }

    #[tokio::test]
    async fn grant_without_a_declared_service_is_refused() {
        let dir = tempfile::tempdir().unwrap();
        let cfg = HaConfig::from_sources(&Value::Null, &env_of(LIVE_UNIT_ENV));
        let ha = Ha::with_config(Arc::new(Ledger::open(dir.path().join("ledger.db"))), cfg);
        let req = Request {
            method: "POST".into(),
            target: "/v1/ha/grant".into(),
            headers: vec![],
            body: br#"{"service":"pg"}"#.to_vec(),
        };
        let Reply::Whole(resp) = ha.frame("test/operator", req).await.unwrap() else {
            panic!("expected a whole reply");
        };
        assert_eq!(resp.status, 409);
    }

    #[test]
    fn unit_env_reads_assignments_like_systemd() {
        let dir = tempfile::tempdir().unwrap();
        let extra = dir.path().join("extra.env");
        std::fs::write(&extra, "# kms-rendered\nHANZO_HA_PG_CONNINFO_FILE=/run/hanzo/pg-probe\n").unwrap();
        let unit = format!(
            "[Service]\nEnvironment=\"HANZO_HA_ENABLED=1\"\nEnvironment=HANZO_HA_PG_ADDR=192.0.2.2:5432 \"HANZO_X=a b\"\nEnvironmentFile=-{}\nExecStart=/bin/hanzod\n",
            extra.display()
        );
        let env = HaConfig::unit_env(&unit);
        assert_eq!(env.get("HANZO_HA_ENABLED").map(String::as_str), Some("1"));
        assert_eq!(env.get("HANZO_HA_PG_ADDR").map(String::as_str), Some("192.0.2.2:5432"));
        assert_eq!(env.get("HANZO_X").map(String::as_str), Some("a b"));
        assert_eq!(
            env.get("HANZO_HA_PG_CONNINFO_FILE").map(String::as_str),
            Some("/run/hanzo/pg-probe")
        );
        assert!(!env.contains_key("ExecStart"));
    }

    #[tokio::test]
    async fn preflight_flags_a_unit_that_would_refuse_to_start() {
        let mut env = env_of(LIVE_UNIT_ENV);
        env.insert("HANZO_HA_PROXY".into(), "0".into());
        let (ok, report) = HaConfig::preflight(&Value::Null, &env).await;
        assert!(!ok);
        assert!(report["config_error"].as_str().unwrap().contains("HANZO_HA_PROXY"));
        assert_eq!(report["sync_writes"], false);

        let mut env = env_of(LIVE_UNIT_ENV);
        env.insert("HANZO_HA_KV_ADDR".into(), "127.0.0.1:1".into());
        let (ok, report) = HaConfig::preflight(&Value::Null, &env).await;
        assert!(ok, "{report}");
        assert_eq!(report["writer_services"][0]["service"], "kv");
        assert_eq!(report["writer_services"][0]["local_writer"], "unreachable");
    }

    #[tokio::test]
    async fn retired_setting_keeps_ha_from_starting() {
        let dir = tempfile::tempdir().unwrap();
        let port = crate::proc::free_port().unwrap();
        let mut env = env_of(&[
            ("HANZO_HA_LISTEN_ADDRESS", "127.0.0.1:0"),
            ("HANZO_HA_PROXY_PEERS", "b=192.0.2.2"),
        ]);
        env.insert("HANZO_HA_LISTEN_ADDRESS".into(), format!("127.0.0.1:{port}"));
        env.insert("HANZO_HA_DATA_DIR".into(), dir.path().display().to_string());
        let cfg = HaConfig::from_sources(&Value::Null, &env);
        let ledger = Arc::new(Ledger::open(dir.path().join("ledger.db")));
        let ha = Ha::with_config(ledger, cfg);

        assert_eq!(ha.status()["mode"], "error");
        let err = ha.ensure_running().await.unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidInput);
        assert!(!ha.is_native_running());
        assert!(std::net::TcpStream::connect_timeout(
            &format!("127.0.0.1:{port}").parse().unwrap(),
            Duration::from_millis(200)
        )
        .is_err());
        let st = ha.status();
        assert_eq!(st["mode"], "error");
        assert!(st["last_error"].as_str().unwrap().contains("HANZO_HA_PG_ADDR"));
    }

    #[tokio::test]
    async fn conformance_suite_quasar() {
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path().to_path_buf();
        run_conformance_suite(move || {
            let d = dir.clone();
            async move {
                let cfg = QuasarConfig {
                    data_dir: d,
                    node_id: "standalone".into(),
                    listen_addr: String::new(),
                    advertise_addr: String::new(),
                    peers: Vec::new(),
                    quorum: 1,
                    heartbeat_interval: Duration::from_millis(100),
                    lease_timeout: Duration::from_secs(2),
                    rpc_timeout: Duration::from_secs(2),
                    sync_writes: false,
                    bft: None,
                    peer_tls: None,
                };
                let b = QuasarBackend::open(cfg).await.expect("open quasar");
                Arc::new(b)
            }
        })
        .await;
    }

    #[test]
    fn production_wal_replay() {
        let src = std::path::Path::new("/tmp/test-kine.zap.log");
        if !src.exists() {
            eprintln!("skipping production_wal_replay: /tmp/test-kine.zap.log not present");
            return;
        }
        let tmp = tempfile::tempdir().unwrap();
        let dst = tmp.path().join("kine.zap.log");
        std::fs::copy(src, &dst).expect("copy test WAL");

        let store = MvccStore::open(tmp.path(), false).expect("replay production WAL");
        let (term, cur_rev, last_term, compact_rev) = store.meta();
        eprintln!(
            "PRODUCTION WAL REPLAY OK: frames={} snapshots={} entries={} compacts={} bytes={} truncated={} term={} current_rev={} compact_rev={} last_entry_term={}",
            store.replay_stats.frames,
            store.replay_stats.snapshots,
            store.replay_stats.log_entries,
            store.replay_stats.compacts,
            store.replay_stats.valid_bytes,
            store.replay_stats.truncated_tail,
            term,
            cur_rev,
            compact_rev,
            last_term,
        );
        assert!(
            !store.replay_stats.truncated_tail,
            "production WAL must replay with 0 decode errors"
        );
        assert!(cur_rev > 0, "replayed WAL must have current_revision > 0");
        assert!(store.replay_stats.frames > 0);
        let (_, kvs) = store.list("", "", 10, 0, true).expect("list replayed keys");
        assert!(!kvs.is_empty(), "replayed WAL must contain live keys");
    }

    #[tokio::test]
    async fn three_node_quasar_failover_and_catchup() {
        let d_a = tempfile::tempdir().unwrap();
        let d_b = tempfile::tempdir().unwrap();
        let d_c = tempfile::tempdir().unwrap();

        let addr_a = free_addr();
        let addr_b = free_addr();
        let addr_c = free_addr();
        let peers = vec![
            PeerInfo {
                id: "a".into(),
                addr: addr_a.clone(),
            },
            PeerInfo {
                id: "b".into(),
                addr: addr_b.clone(),
            },
            PeerInfo {
                id: "c".into(),
                addr: addr_c.clone(),
            },
        ];

        let mk_cfg = |id: &str, dir: PathBuf, addr: String| QuasarConfig {
            data_dir: dir,
            node_id: id.into(),
            listen_addr: addr.clone(),
            advertise_addr: addr,
            peers: peers.clone(),
            quorum: 2,
            heartbeat_interval: Duration::from_millis(80),
            lease_timeout: Duration::from_millis(600),
            rpc_timeout: Duration::from_secs(2),
            sync_writes: false,
            bft: None,
            peer_tls: None,
        };

        let node_a = Arc::new(
            QuasarBackend::open(mk_cfg("a", d_a.path().to_path_buf(), addr_a.clone()))
                .await
                .unwrap(),
        );
        let node_b = Arc::new(
            QuasarBackend::open(mk_cfg("b", d_b.path().to_path_buf(), addr_b.clone()))
                .await
                .unwrap(),
        );
        let node_c = Arc::new(
            QuasarBackend::open(mk_cfg("c", d_c.path().to_path_buf(), addr_c.clone()))
                .await
                .unwrap(),
        );

        let (ra, rb, rc) = tokio::join!(node_a.start(), node_b.start(), node_c.start());
        ra.unwrap();
        rb.unwrap();
        rc.unwrap();

        // Wait for deterministic writer "a" to be recognized across cluster.
        for _ in 0..30 {
            if node_a.status().writer_id == "a" && node_c.status().writer_id == "a" {
                break;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        assert_eq!(node_a.status().writer_id, "a");

        // Write via follower "c" -> forwarded to "a" -> replicated to quorum.
        let r1 = node_c
            .create("/cluster/k1", b"from-c".to_vec(), 0)
            .await
            .expect("forwarded create from c");
        let (_, kv_b) = node_b.get("/cluster/k1", 0, false).await.unwrap();
        assert_eq!(kv_b.unwrap().value, b"from-c");
        assert!(node_a.current_revision().await.unwrap() >= r1);

        // Fail node "a" and verify deterministic failover to "b".
        node_a.stop().await;
        drop(node_a);

        let mut failed_over = false;
        for _ in 0..30 {
            if node_b.status().writer_id == "b" && node_b.status().has_quorum {
                failed_over = true;
                break;
            }
            tokio::time::sleep(Duration::from_millis(80)).await;
        }
        assert!(failed_over, "node b must become writer after node a stops");

        let r2 = node_c
            .create("/cluster/k2", b"after-failover".to_vec(), 0)
            .await
            .expect("write during failover");
        assert!(r2 > r1);

        // Restart node "a" and verify it catches up to r2 without losing k2.
        let node_a2 = Arc::new(
            QuasarBackend::open(mk_cfg("a", d_a.path().to_path_buf(), addr_a))
                .await
                .unwrap(),
        );
        node_a2.start().await.unwrap();

        let mut caught_up = false;
        for _ in 0..40 {
            if let Ok((_, Some(kv))) = node_a2.get("/cluster/k2", 0, false).await {
                if kv.value == b"after-failover" {
                    caught_up = true;
                    break;
                }
            }
            tokio::time::sleep(Duration::from_millis(80)).await;
        }
        assert!(caught_up, "restarted node a must catch up to k2");

        node_a2.stop().await;
        node_b.stop().await;
        node_c.stop().await;
    }

    #[cfg(feature = "k3s-etcd-compat")]
    #[tokio::test]
    async fn etcd_v3_grpc_end_to_end() {
        let tmp = tempfile::tempdir().unwrap();
        let cfg = QuasarConfig {
            data_dir: tmp.path().to_path_buf(),
            node_id: "grpc-test".into(),
            listen_addr: String::new(),
            advertise_addr: String::new(),
            peers: Vec::new(),
            quorum: 1,
            heartbeat_interval: Duration::from_millis(100),
            lease_timeout: Duration::from_secs(2),
            rpc_timeout: Duration::from_secs(2),
            sync_writes: false,
            bft: None,
            peer_tls: None,
        };
        let quasar = Arc::new(QuasarBackend::open(cfg).await.unwrap());
        let backend: Arc<dyn StorageBackend> = quasar;
        backend.start().await.unwrap();

        let grpc_listen = free_addr();
        let metrics_listen = free_addr();
        let adapter = KineAdapter::new(Arc::clone(&backend));
        let handle = adapter.serve(&grpc_listen, &metrics_listen).await.unwrap();

        let channel = tonic::transport::Endpoint::from_shared(format!("http://{grpc_listen}"))
            .unwrap()
            .connect()
            .await
            .unwrap();
        let mut client = tonic::client::Grpc::new(channel);

        // 1. Health Check
        client.ready().await.unwrap();
        let health: HealthCheckResponse = client
            .unary(
                tonic::Request::new(HealthCheckRequest {
                    service: String::new(),
                }),
                "/grpc.health.v1.Health/Check".parse().unwrap(),
                tonic::codec::ProstCodec::default(),
            )
            .await
            .unwrap()
            .into_inner();
        assert_eq!(health.status, HEALTH_SERVING);

        // 2. Put + Range
        client.ready().await.unwrap();
        let put_resp: PutResponse = client
            .unary(
                tonic::Request::new(PutRequest {
                    key: b"/registry/pods/default/p1".to_vec(),
                    value: b"pod-v1".to_vec(),
                    lease: 0,
                    prev_kv: false,
                    ignore_value: false,
                    ignore_lease: false,
                }),
                "/etcdserverpb.KV/Put".parse().unwrap(),
                tonic::codec::ProstCodec::default(),
            )
            .await
            .unwrap()
            .into_inner();
        let r1 = put_resp.header.unwrap().revision;
        assert!(r1 > 0);

        client.ready().await.unwrap();
        let range_resp: RangeResponse = client
            .unary(
                tonic::Request::new(RangeRequest {
                    key: b"/registry/pods/default/p1".to_vec(),
                    ..Default::default()
                }),
                "/etcdserverpb.KV/Range".parse().unwrap(),
                tonic::codec::ProstCodec::default(),
            )
            .await
            .unwrap()
            .into_inner();
        assert_eq!(range_resp.kvs.len(), 1);
        assert_eq!(range_resp.kvs[0].value, b"pod-v1");

        // 3. Txn Create + Update + Delete
        client.ready().await.unwrap();
        let txn_create: TxnResponse = client
            .unary(
                tonic::Request::new(TxnRequest {
                    compare: vec![Compare {
                        result: COMPARE_EQUAL,
                        target: COMPARE_MOD,
                        key: b"/registry/cm/c1".to_vec(),
                        target_union: Some(CompareTargetUnion::ModRevision(0)),
                        range_end: Vec::new(),
                    }],
                    success: vec![RequestOp {
                        request: Some(RequestOpKind::RequestPut(PutRequest {
                            key: b"/registry/cm/c1".to_vec(),
                            value: b"cm-v1".to_vec(),
                            ..Default::default()
                        })),
                    }],
                    failure: Vec::new(),
                }),
                "/etcdserverpb.KV/Txn".parse().unwrap(),
                tonic::codec::ProstCodec::default(),
            )
            .await
            .unwrap()
            .into_inner();
        assert!(txn_create.succeeded);
        let cm_rev = txn_create.header.unwrap().revision;

        client.ready().await.unwrap();
        let txn_del: TxnResponse = client
            .unary(
                tonic::Request::new(TxnRequest {
                    compare: vec![Compare {
                        result: COMPARE_EQUAL,
                        target: COMPARE_MOD,
                        key: b"/registry/cm/c1".to_vec(),
                        target_union: Some(CompareTargetUnion::ModRevision(cm_rev)),
                        range_end: Vec::new(),
                    }],
                    success: vec![RequestOp {
                        request: Some(RequestOpKind::RequestDeleteRange(DeleteRangeRequest {
                            key: b"/registry/cm/c1".to_vec(),
                            range_end: Vec::new(),
                            prev_kv: true,
                        })),
                    }],
                    failure: vec![RequestOp {
                        request: Some(RequestOpKind::RequestRange(RangeRequest {
                            key: b"/registry/cm/c1".to_vec(),
                            ..Default::default()
                        })),
                    }],
                }),
                "/etcdserverpb.KV/Txn".parse().unwrap(),
                tonic::codec::ProstCodec::default(),
            )
            .await
            .unwrap()
            .into_inner();
        assert!(txn_del.succeeded);

        // 4. Watch + ProgressNotify Bookmark
        let (wtx, wrx) = tokio::sync::mpsc::channel::<WatchRequest>(8);
        wtx.send(WatchRequest {
            request_union: Some(WatchRequestUnion::CreateRequest(WatchCreateRequest {
                key: b"/registry/pods/".to_vec(),
                range_end: b"/registry/pods0".to_vec(),
                start_revision: r1,
                progress_notify: true,
                ..Default::default()
            })),
        })
        .await
        .unwrap();

        client.ready().await.unwrap();
        let mut watch_stream = client
            .streaming::<_, WatchRequest, WatchResponse, _>(
                tonic::Request::new(ReceiverStream::new(wrx)),
                "/etcdserverpb.Watch/Watch".parse().unwrap(),
                tonic::codec::ProstCodec::default(),
            )
            .await
            .unwrap()
            .into_inner();

        let created_msg = tokio::time::timeout(Duration::from_secs(2), watch_stream.next())
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        assert!(created_msg.created);

        let init_events = tokio::time::timeout(Duration::from_secs(2), watch_stream.next())
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        assert!(init_events
            .events
            .iter()
            .any(|e| e.kv.as_ref().is_some_and(|k| k.key == b"/registry/pods/default/p1")));

        // Request explicit bookmark progress notification.
        wtx.send(WatchRequest {
            request_union: Some(WatchRequestUnion::ProgressRequest(WatchProgressRequest {})),
        })
        .await
        .unwrap();
        let bookmark = tokio::time::timeout(Duration::from_secs(2), watch_stream.next())
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        assert!(bookmark.events.is_empty());
        assert!(bookmark.header.unwrap().revision >= r1);
        drop(wtx);

        // 5. Lease, Maintenance, Cluster, Compact
        client.ready().await.unwrap();
        let lease: LeaseGrantResponse = client
            .unary(
                tonic::Request::new(LeaseGrantRequest { ttl: 30, id: 0 }),
                "/etcdserverpb.Lease/LeaseGrant".parse().unwrap(),
                tonic::codec::ProstCodec::default(),
            )
            .await
            .unwrap()
            .into_inner();
        assert_eq!(lease.ttl, 30);

        client.ready().await.unwrap();
        let status: StatusResponse = client
            .unary(
                tonic::Request::new(StatusRequest {}),
                "/etcdserverpb.Maintenance/Status".parse().unwrap(),
                tonic::codec::ProstCodec::default(),
            )
            .await
            .unwrap()
            .into_inner();
        assert!(status.version.contains("kine"));
        assert!(status.db_size > 0);

        client.ready().await.unwrap();
        let members: MemberListResponse = client
            .unary(
                tonic::Request::new(MemberListRequest { linearizable: true }),
                "/etcdserverpb.Cluster/MemberList".parse().unwrap(),
                tonic::codec::ProstCodec::default(),
            )
            .await
            .unwrap()
            .into_inner();
        assert_eq!(members.members.len(), 1);
        assert_eq!(members.members[0].name, "kine");

        client.ready().await.unwrap();
        let _: CompactionResponse = client
            .unary(
                tonic::Request::new(CompactionRequest {
                    revision: r1,
                    physical: false,
                }),
                "/etcdserverpb.KV/Compact".parse().unwrap(),
                tonic::codec::ProstCodec::default(),
            )
            .await
            .unwrap()
            .into_inner();

        // 6. Metrics + Healthz HTTP check
        let url = format!("http://{metrics_listen}/metrics");
        let metrics_body = tokio::task::spawn_blocking(move || {
            ureq::get(&url).call().unwrap().into_string().unwrap()
        })
        .await
        .unwrap();
        assert!(metrics_body.contains("hanzo_ha_current_revision"));

        handle.stop().await;
        backend.stop().await;
    }

    #[test]
    fn retry_backoff_with_jitter_is_exponential_and_bounded() {
        let d0_min = Ha::retry_backoff_with_jitter(0, 0);
        let d0_max = Ha::retry_backoff_with_jitter(0, u32::MAX);
        assert!(d0_min >= Duration::from_millis(375) && d0_min <= Duration::from_millis(625));
        assert!(d0_max >= Duration::from_millis(375) && d0_max <= Duration::from_millis(625));

        let d3 = Ha::retry_backoff_with_jitter(3, 123);
        assert!(d3 >= Duration::from_millis(3000) && d3 <= Duration::from_millis(5000));

        let capped = Ha::retry_backoff_with_jitter(20, 999_999);
        assert!(capped >= Duration::from_millis(22_500) && capped <= Duration::from_millis(37_500));
    }

    #[tokio::test]
    async fn graceful_stop_releases_ports_for_immediate_rebind() {
        let dir = tempfile::tempdir().unwrap();
        let grpc_port = crate::proc::free_port().unwrap();
        let quasar_port = crate::proc::free_port().unwrap();
        let metrics_port = crate::proc::free_port().unwrap();

        let make_cfg = || HaConfig {
            disabled: false,
            backend: BackendKind::Quasar,
            adapter: if cfg!(feature = "k3s-etcd-compat") {
                "kine".into()
            } else {
                "zap-only".into()
            },
            bootstrap_zap_socket: None,
            bootstrap_zap_tls_dir: None,
            node_id: "rebind-node".into(),
            listen_addr: format!("127.0.0.1:{grpc_port}"),
            metrics_addr: format!("127.0.0.1:{metrics_port}"),
            keeper_listen: None,
            keeper_digest_users: HashMap::new(),
            keeper_iam_origin: None,
            keeper_require_auth: false,
            keeper_tls: KeeperTlsConfig::default(),
            quasar_zap_listen: None,
            quasar_zap_tls: QuasarZapTlsConfig::default(),
            quasar_zap_cluster_seed: None,
            quasar_zap_chain_id: HANZO_NETWORK_CHAIN_ID,
            lease_tls_listen: None,
            lease_tls: QuasarZapTlsConfig::default(),
            lease_token_file: None,
            peer_tls: QuasarPeerTlsConfig::default(),
            data_dir: dir.path().to_path_buf(),
            quasar_listen: format!("127.0.0.1:{quasar_port}"),
            quasar_advertise: format!("127.0.0.1:{quasar_port}"),
            peers: format!("rebind-node@127.0.0.1:{quasar_port}"),
            quorum: 1,
            heartbeat_interval: "200ms".into(),
            lease_timeout: "2s".into(),
            rpc_timeout: "2s".into(),
            sync_writes: Some(false),
            endpoint_override: None,
            config_error: None,
            coordinator: None,
        };

        let ledger = Arc::new(Ledger::open(dir.path().join("ledger.db")));
        let ha1 = Ha::with_config(Arc::clone(&ledger), make_cfg());
        let sup1 = ha1.spawn_supervisor();
        assert!(ha1.ensure_running().await.unwrap());

        let t0 = std::time::Instant::now();
        ha1.stop_embedded().await;
        let _ = tokio::time::timeout(Duration::from_secs(2), sup1).await;
        assert!(t0.elapsed() < Duration::from_secs(2), "stop_embedded took {:?}", t0.elapsed());

        // Immediate rebind on the exact same :2379/:2380/:2381 ports must succeed with SO_REUSEADDR
        let ha2 = Ha::with_config(ledger, make_cfg());
        assert!(ha2.ensure_running().await.unwrap());
        ha2.stop_embedded().await;
    }

    #[cfg(feature = "k3s-etcd-compat")]
    #[tokio::test]
    async fn grpc_health_reflects_quorum_and_peer_probes_backoff() {
        use crate::ha::etcd_proto::{
            GrpcHealthService, HealthCheckRequest, HEALTH_NOT_SERVING, HEALTH_SERVING,
        };
        use std::sync::atomic::AtomicUsize;

        // Bind a listener that counts incoming TCP connection attempts and immediately
        // closes them (simulating a peer failing RPC/handshake) so we can prove
        // exponential backoff bounds probe amplification during an outage.
        let blackhole = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let dead_addr = blackhole.local_addr().unwrap();
        let probe_count = Arc::new(AtomicUsize::new(0));
        let counter = Arc::clone(&probe_count);
        let bh_task = tokio::spawn(async move {
            loop {
                match blackhole.accept().await {
                    Ok((sock, _)) => {
                        counter.fetch_add(1, Ordering::Relaxed);
                        drop(sock);
                    }
                    Err(_) => break,
                }
            }
        });

        let dir_a = tempfile::tempdir().unwrap();
        let dir_b = tempfile::tempdir().unwrap();
        let addr_a = free_addr();
        let addr_b = free_addr();
        let peers = vec![
            PeerInfo {
                id: "node-a".into(),
                addr: addr_a.clone(),
            },
            PeerInfo {
                id: "node-b".into(),
                addr: addr_b.clone(),
            },
            PeerInfo {
                id: "node-c".into(),
                addr: dead_addr.to_string(),
            },
        ];

        let mk_cfg = |id: &str, dir: PathBuf, addr: String| QuasarConfig {
            data_dir: dir,
            node_id: id.into(),
            listen_addr: addr.clone(),
            advertise_addr: addr,
            peers: peers.clone(),
            quorum: 2,
            heartbeat_interval: Duration::from_millis(50),
            lease_timeout: Duration::from_millis(300),
            rpc_timeout: Duration::from_millis(100),
            sync_writes: false,
            bft: None,
            peer_tls: None,
        };

        let backend_a: Arc<dyn StorageBackend> = Arc::new(
            QuasarBackend::open(mk_cfg("node-a", dir_a.path().to_path_buf(), addr_a))
                .await
                .unwrap(),
        );
        let backend_b: Arc<dyn StorageBackend> = Arc::new(
            QuasarBackend::open(mk_cfg("node-b", dir_b.path().to_path_buf(), addr_b))
                .await
                .unwrap(),
        );

        let (ra, rb) = tokio::join!(backend_a.start(), backend_b.start());
        ra.unwrap();
        rb.unwrap();

        // With 2 of 3 nodes alive (quorum=2), gRPC health must report HEALTH_SERVING.
        let adapter_a = KineAdapter::new(Arc::clone(&backend_a));
        let health_ok = adapter_a
            .check(tonic::Request::new(HealthCheckRequest {
                service: String::new(),
            }))
            .await
            .unwrap()
            .into_inner();
        assert_eq!(health_ok.status, HEALTH_SERVING);

        // Stop node-b so node-a loses quorum (1 of 3 alive, quorum=2).
        backend_b.stop().await;
        // Wait past lease_timeout (300ms) so node-a marks node-b down, and also observe
        // probe count to dead node-c over ~1.0s (~20 heartbeat ticks at 50ms).
        probe_count.store(0, Ordering::Relaxed);
        tokio::time::sleep(Duration::from_millis(1000)).await;

        let health_lost = adapter_a
            .check(tonic::Request::new(HealthCheckRequest {
                service: String::new(),
            }))
            .await
            .unwrap()
            .into_inner();
        assert_eq!(health_lost.status, HEALTH_NOT_SERVING);

        // With exponential backoff, probe count to dead node-c over 1s (20 ticks)
        // must stay sharply bounded (<= 8 probes instead of ~20).
        let probes = probe_count.load(Ordering::Relaxed);
        assert!(
            probes <= 8,
            "expected bounded exponential backoff probes to dead peer over 1s, got {probes}"
        );

        backend_a.stop().await;
        bh_task.abort();
    }

    #[tokio::test]
    async fn quasar_commit_and_snapshot_offload_does_not_starve_worker_thread() {
        let dir = tempfile::tempdir().unwrap();
        let data_dir = dir.path().to_path_buf();

        // Run QuasarBackend on a 1-worker Tokio runtime to prove open/commit/snapshot/close
        // disk I/O runs on Tokio's blocking pool rather than the async worker thread.
        let rt = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(1)
            .thread_name("test-ha-1w")
            .enable_all()
            .build()
            .unwrap();
        let rt_guard = DedicatedHaRuntime(Some(rt));
        let handle = rt_guard.0.as_ref().unwrap().handle().clone();

        handle
            .spawn(async move {
                let cfg = QuasarConfig {
                    data_dir,
                    node_id: "offload-test".into(),
                    listen_addr: String::new(),
                    advertise_addr: String::new(),
                    peers: Vec::new(),
                    quorum: 1,
                    heartbeat_interval: Duration::from_millis(100),
                    lease_timeout: Duration::from_secs(2),
                    rpc_timeout: Duration::from_secs(2),
                    sync_writes: false,
                    bft: None,
                    peer_tls: None,
                };
                let backend = QuasarBackend::open(cfg).await.unwrap();
                let r1 = backend.create("/offload/k1", b"v1".to_vec(), 0).await.unwrap();
                assert_eq!(r1, 1);
                let (rev, kv, ok) = backend
                    .update("/offload/k1", b"v2".to_vec(), r1, 0)
                    .await
                    .unwrap();
                assert!(ok);
                assert_eq!(rev, 2);
                assert_eq!(kv.unwrap().value, b"v2");
                let snap = backend.store().sync_payload(0, true).snapshot.unwrap();
                backend.store().install_snapshot_async(snap).await.unwrap();
                backend.stop().await;
            })
            .await
            .unwrap();

        rt_guard.shutdown_off_thread(Duration::from_secs(1)).await;
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn cancelled_stop_embedded_never_panics_dropping_runtime_on_async_thread() {
        let dir = tempfile::tempdir().unwrap();
        let grpc_port = crate::proc::free_port().unwrap();
        let quasar_port = crate::proc::free_port().unwrap();
        let metrics_port = crate::proc::free_port().unwrap();

        let make_cfg = |d: &std::path::Path, gp: u16, qp: u16, mp: u16| HaConfig {
            disabled: false,
            backend: BackendKind::Quasar,
            adapter: if cfg!(feature = "k3s-etcd-compat") {
                "kine".into()
            } else {
                "zap-only".into()
            },
            bootstrap_zap_socket: None,
            bootstrap_zap_tls_dir: None,
            node_id: "sigterm-cancel-node".into(),
            listen_addr: format!("127.0.0.1:{gp}"),
            metrics_addr: format!("127.0.0.1:{mp}"),
            keeper_listen: None,
            keeper_digest_users: HashMap::new(),
            keeper_iam_origin: None,
            keeper_require_auth: false,
            keeper_tls: KeeperTlsConfig::default(),
            quasar_zap_listen: None,
            quasar_zap_tls: QuasarZapTlsConfig::default(),
            quasar_zap_cluster_seed: None,
            quasar_zap_chain_id: HANZO_NETWORK_CHAIN_ID,
            lease_tls_listen: None,
            lease_tls: QuasarZapTlsConfig::default(),
            lease_token_file: None,
            peer_tls: QuasarPeerTlsConfig::default(),
            data_dir: d.to_path_buf(),
            quasar_listen: format!("127.0.0.1:{qp}"),
            quasar_advertise: format!("127.0.0.1:{qp}"),
            peers: format!("sigterm-cancel-node@127.0.0.1:{qp}"),
            quorum: 1,
            heartbeat_interval: "200ms".into(),
            lease_timeout: "2s".into(),
            rpc_timeout: "2s".into(),
            sync_writes: Some(false),
            endpoint_override: None,
            config_error: None,
            coordinator: None,
        };

        let ledger = Arc::new(Ledger::open(dir.path().join("ledger.db")));
        let ha = Ha::with_config(
            Arc::clone(&ledger),
            make_cfg(dir.path(), grpc_port, quasar_port, metrics_port),
        );
        assert!(ha.ensure_running().await.unwrap());

        // Simulate main.rs's outer SIGTERM shutdown timeout expiring mid-flight while
        // `stop_embedded()` is awaiting `server.stop()`/`backend.stop()`. Before the fix,
        // `r.dedicated_rt.take()` unwrapped the raw `tokio::runtime::Runtime` before `.await`,
        // so dropping the cancelled future on the async worker panicked with:
        // "Cannot drop a runtime in a context where blocking is not allowed".
        {
            let stop_fut = ha.stop_embedded();
            tokio::pin!(stop_fut);
            tokio::select! {
                biased;
                _ = &mut stop_fut => {}
                _ = tokio::task::yield_now() => {}
            }
        }
        drop(ha);

        // Also verify dropping a live `Ha` directly inside an async context (without
        // calling `stop_embedded`) and a normal bounded `timeout(8s, stop_embedded)`
        // both succeed cleanly without panicking.
        let dir2 = tempfile::tempdir().unwrap();
        let ha2 = Ha::with_config(
            Arc::clone(&ledger),
            make_cfg(
                dir2.path(),
                crate::proc::free_port().unwrap(),
                crate::proc::free_port().unwrap(),
                crate::proc::free_port().unwrap(),
            ),
        );
        assert!(ha2.ensure_running().await.unwrap());
        drop(ha2);

        let dir3 = tempfile::tempdir().unwrap();
        let ha3 = Ha::with_config(
            ledger,
            make_cfg(
                dir3.path(),
                crate::proc::free_port().unwrap(),
                crate::proc::free_port().unwrap(),
                crate::proc::free_port().unwrap(),
            ),
        );
        assert!(ha3.ensure_running().await.unwrap());
        tokio::time::timeout(Duration::from_secs(8), ha3.stop_embedded())
            .await
            .expect("graceful stop_embedded should complete well within SIGTERM budget");
    }

    #[cfg(feature = "k3s-etcd-compat")]
    #[tokio::test]
    async fn ha_subsystem_wires_keeper_server_on_shared_quasar_backend() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let dir = tempfile::tempdir().unwrap();
        let listeners: Vec<TcpListener> = (0..3)
            .map(|_| TcpListener::bind("127.0.0.1:0").unwrap())
            .collect();
        let grpc_addr = listeners[0].local_addr().unwrap().to_string();
        let metrics_addr = listeners[1].local_addr().unwrap().to_string();
        let keeper_addr = listeners[2].local_addr().unwrap().to_string();
        drop(listeners);

        let mut env = HashMap::new();
        env.insert("HANZO_HA_NODE_ID".into(), "shared-node".into());
        env.insert("HANZO_HA_LISTEN_ADDRESS".into(), grpc_addr.clone());
        env.insert("HANZO_HA_METRICS_BIND_ADDRESS".into(), metrics_addr);
        env.insert("HANZO_HA_KEEPER_LISTEN".into(), keeper_addr.clone());
        env.insert("HANZO_HA_DATA_DIR".into(), dir.path().display().to_string());
        env.insert("HANZO_HA_SYNC".into(), "false".into());

        let cfg = HaConfig::from_sources(&Value::Null, &env);
        assert_eq!(cfg.keeper_listen.as_deref(), Some(keeper_addr.as_str()));

        let ledger = Arc::new(Ledger::open(dir.path().join("ledger.db")));
        let ha = Ha::with_config(Arc::clone(&ledger), cfg.clone());
        assert!(ha.ensure_running().await.unwrap());

        let st = ha.status();
        assert_eq!(st["running"], true);
        assert_eq!(st["keeper"]["running"], true);
        assert_eq!(st["keeper"]["consensus"], "quasar");
        assert_eq!(st["keeper"]["listen"], keeper_addr);

        // Verify LP-0400 Keeper TCP port responds to four-letter `ruok`
        let mut s = tokio::net::TcpStream::connect(&keeper_addr).await.unwrap();
        s.write_all(b"ruok").await.unwrap();
        let mut out = String::new();
        s.read_to_string(&mut out).await.unwrap();
        assert_eq!(out, "imok");

        // Verify etcd kine gRPC on :2379 equivalent and LP-0400 Keeper share the same backend
        let ch = tonic::transport::Endpoint::from_shared(format!("http://{grpc_addr}"))
            .unwrap()
            .connect()
            .await
            .unwrap();
        let mut maint = tonic::client::Grpc::new(ch);
        maint.ready().await.unwrap();
        let codec = tonic::codec::ProstCodec::<StatusRequest, StatusResponse>::default();
        let resp = maint
            .unary(
                tonic::Request::new(StatusRequest {}),
                tonic::codegen::http::uri::PathAndQuery::from_static(
                    "/etcdserverpb.Maintenance/Status",
                ),
                codec,
            )
            .await
            .unwrap()
            .into_inner();
        assert!(resp.header.unwrap().revision >= 1);

        // Graceful stop + immediate rebind on exact same ports
        ha.stop_embedded().await;
        let ha2 = Ha::with_config(ledger, cfg);
        assert!(ha2.ensure_running().await.unwrap());
        let mut s2 = tokio::net::TcpStream::connect(&keeper_addr).await.unwrap();
        s2.write_all(b"isro").await.unwrap();
        let mut out2 = String::new();
        s2.read_to_string(&mut out2).await.unwrap();
        assert_eq!(out2, "rw");
        ha2.stop_embedded().await;
    }

    #[test]
    fn keeper_config_fails_closed_on_malformed_digest_or_missing_mtls_files() {
        let mut bad_digest = HashMap::new();
        bad_digest.insert("HANZO_KEEPER_DIGEST_USERS".into(), "alice:not-base64!!!".into());
        let cfg = HaConfig::from_sources(&Value::Null, &bad_digest);
        assert!(cfg.config_error.is_some());

        let mut missing_tls = HashMap::new();
        missing_tls.insert("HANZO_HA_KEEPER_LISTEN".into(), "127.0.0.1:9181".into());
        missing_tls.insert("HANZO_KEEPER_REQUIRE_TLS".into(), "true".into());
        let cfg2 = HaConfig::from_sources(&Value::Null, &missing_tls);
        assert!(cfg2.config_error.is_some());
    }

    #[tokio::test]
    async fn quasar_zap_runs_without_legacy_keeper_and_fails_closed_on_missing_mtls() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        // 1. Missing Pure-PQ mTLS credentials fail closed in HaConfig & preflight.
        let mut missing_pq_tls = HashMap::new();
        missing_pq_tls.insert("HANZO_HA_QUASAR_ZAP_LISTEN".into(), "127.0.0.1:9182".into());
        missing_pq_tls.insert("HANZO_HA_QUASAR_ZAP_REQUIRE_TLS".into(), "true".into());
        let bad_cfg = HaConfig::from_sources(&Value::Null, &missing_pq_tls);
        assert!(bad_cfg.config_error.is_some());
        let (ok, _pf) = HaConfig::preflight(&Value::Null, &missing_pq_tls).await;
        assert!(!ok);

        // 2. Native Quasar ZAP starts cleanly inside Ha with ZERO legacy :9181 Keeper listener.
        let dir = tempfile::tempdir().unwrap();
        let grpc_port = crate::proc::free_port().unwrap();
        let metrics_port = crate::proc::free_port().unwrap();
        let qz_port = crate::proc::free_port().unwrap();
        let qz_addr = format!("127.0.0.1:{qz_port}");

        let mut env = HashMap::new();
        env.insert("HANZO_HA_NODE_ID".into(), "hanzod-qz-0".into());
        env.insert("HANZO_HA_ADAPTER".into(), "zap-only".into());
        assert!(HaConfig::from_sources(&Value::Null, &env).config_error.is_some());
        env.insert("HANZO_HA_LISTEN_ADDRESS".into(), format!("127.0.0.1:{grpc_port}"));
        env.insert("HANZO_HA_METRICS_BIND_ADDRESS".into(), format!("127.0.0.1:{metrics_port}"));
        env.insert("HANZO_HA_DATA_DIR".into(), dir.path().display().to_string());
        env.insert("HANZO_HA_SYNC".into(), "false".into());
        env.insert("HANZO_HA_QUASAR_ZAP_LISTEN".into(), qz_addr.clone());
        env.insert("HANZO_HA_QUASAR_ZAP_CLUSTER_SEED".into(), "test-cluster-seed".into());

        let cfg = HaConfig::from_sources(&Value::Null, &env);
        assert!(cfg.config_error.is_none());
        assert!(cfg.keeper_listen.is_none());
        assert_eq!(cfg.quasar_zap_listen.as_deref(), Some(qz_addr.as_str()));

        let ledger = Arc::new(Ledger::open(dir.path().join("ledger.db")));
        let ha = Ha::with_config(ledger, cfg);
        assert!(ha.ensure_running().await.unwrap());

        let st = ha.status();
        assert_eq!(st["running"], true);
        assert_eq!(st["keeper"], Value::Null);
        assert_eq!(st["quasar_zap"]["running"], true);
        assert_eq!(st["quasar_zap"]["protocol"], "zap");
        assert_eq!(st["quasar_zap"]["pure_pq"], true);
        assert_eq!(st["quasar_zap"]["crypto_suite"], CANONICAL_PQ_CRYPTO_SUITE);
        assert_eq!(st["quasar_zap"]["kem"], CANONICAL_PQ_KEM);
        assert_eq!(st["quasar_zap"]["sig"], CANONICAL_PQ_SIG);
        assert_eq!(st["listen"], Value::Null);
        let _unused_grpc = std::net::TcpListener::bind(("127.0.0.1", grpc_port)).unwrap();
        assert!(tokio::net::TcpStream::connect(("127.0.0.1", metrics_port)).await.is_ok());
        assert_eq!(st["quasar_zap"]["opcodes"], "0x39-0x3D");
        assert_eq!(st["quasar_zap"]["listen"], qz_addr);
        assert_eq!(st["quasar_zap"]["chain_id"], HANZO_NETWORK_CHAIN_ID);
        assert_eq!(
            st["quasar_zap"]["validator_mldsa_pub_key_hex"]
                .as_str()
                .unwrap()
                .len(),
            1952 * 2
        );

        // Verify live ZAP v2 NodeID handshake directly on the embedded hanzod port.
        let mut stream = tokio::net::TcpStream::connect(&qz_addr).await.unwrap();
        let cli_hs = crate::ha::quasar_zap::encode_zap_node_id_handshake("datastore-probe");
        stream.write_all(&(cli_hs.len() as u32).to_le_bytes()).await.unwrap();
        stream.write_all(&cli_hs).await.unwrap();
        let mut lbuf = [0u8; 4];
        stream.read_exact(&mut lbuf).await.unwrap();
        let peer_len = u32::from_le_bytes(lbuf) as usize;
        let mut peer_buf = vec![0u8; peer_len];
        stream.read_exact(&mut peer_buf).await.unwrap();
        assert_eq!(
            crate::ha::quasar_zap::decode_zap_node_id_handshake(&peer_buf).as_deref(),
            Some("hanzod-qz-0")
        );

        ha.stop_embedded().await;
    }

    #[tokio::test]
    async fn quasar_peer_tls_config_fails_closed_when_incomplete_and_inherits_zap_certs() {
        let mut missing = HashMap::new();
        missing.insert("HANZO_HA_PEER_REQUIRE_TLS".into(), "true".into());
        let bad = HaConfig::from_sources(&Value::Null, &missing);
        assert!(
            bad.config_error
                .as_deref()
                .is_some_and(|e| e.contains("quasar peer Pure-PQ mTLS")),
            "expected peer mTLS config error, got: {:?}",
            bad.config_error
        );
        let (ok, report) = HaConfig::preflight(&Value::Null, &missing).await;
        assert!(!ok);
        assert_eq!(report["quasar_peer_tls_mtls"], true);

        // When HANZO_HA_PEER_REQUIRE_TLS=1 and HANZO_HA_QUASAR_ZAP_TLS_* are set,
        // peer TLS cleanly reuses the cluster's Pure-PQ ML-DSA certificates.
        let mut inherited = HashMap::new();
        inherited.insert("HANZO_HA_PEER_REQUIRE_TLS".into(), "1".into());
        inherited.insert("HANZO_HA_QUASAR_ZAP_TLS_CERT".into(), "/etc/ha/peer.crt".into());
        inherited.insert("HANZO_HA_QUASAR_ZAP_TLS_KEY".into(), "/etc/ha/peer.key".into());
        inherited.insert("HANZO_HA_QUASAR_ZAP_TLS_CA".into(), "/etc/ha/ca.crt".into());
        inherited.insert(
            "HANZO_HA_PEER_TLS_SERVER_NAME".into(),
            "quasar.hanzo.internal".into(),
        );
        let good = HaConfig::from_sources(&Value::Null, &inherited);
        assert!(good.config_error.is_none(), "{:?}", good.config_error);
        assert!(good.peer_tls.is_enabled());
        assert_eq!(good.peer_tls.tls.cert_path, Some(PathBuf::from("/etc/ha/peer.crt")));
        assert_eq!(good.peer_tls.tls.key_path, Some(PathBuf::from("/etc/ha/peer.key")));
        assert_eq!(good.peer_tls.tls.ca_path, Some(PathBuf::from("/etc/ha/ca.crt")));
        assert_eq!(
            good.peer_tls.server_name.as_deref(),
            Some("quasar.hanzo.internal")
        );
        let (ok, report) = HaConfig::preflight(&Value::Null, &inherited).await;
        assert!(ok, "{report:#}");
        assert_eq!(report["quasar_peer_tls_mtls"], true);
    }

    #[tokio::test]
    async fn metrics_http_disabled_by_off_none_empty_and_disable_http_flag() {
        for off_val in ["off", "OFF", "none", "false", "0", "disabled", "", "   "] {
            let mut env = HashMap::new();
            env.insert("HANZO_HA_NODE_ID".into(), "no-http-node".into());
            env.insert("HANZO_HA_METRICS_BIND_ADDRESS".into(), off_val.into());
            let cfg = HaConfig::from_sources(&Value::Null, &env);
            assert!(cfg.config_error.is_none(), "off_val={off_val:?}: {:?}", cfg.config_error);
            assert!(
                cfg.metrics_addr.is_empty(),
                "off_val={off_val:?} must disable metrics_addr, got {:?}",
                cfg.metrics_addr
            );
        }

        // HANZO_HA_ADAPTER=zap-only + HANZO_HA_METRICS_DISABLE_HTTP=1 disables HTTP metrics.
        let mut zap_no_http = HashMap::new();
        zap_no_http.insert("HANZO_HA_NODE_ID".into(), "zap-no-http".into());
        zap_no_http.insert("HANZO_HA_ADAPTER".into(), "zap-only".into());
        zap_no_http.insert("HANZO_HA_QUASAR_ZAP_LISTEN".into(), "127.0.0.1:9182".into());
        zap_no_http.insert("HANZO_HA_METRICS_DISABLE_HTTP".into(), "1".into());
        let cfg = HaConfig::from_sources(&Value::Null, &zap_no_http);
        assert!(cfg.config_error.is_none(), "{:?}", cfg.config_error);
        assert!(cfg.metrics_addr.is_empty());

        // Live startup with HANZO_HA_METRICS_BIND_ADDRESS=off succeeds and binds ZERO HTTP port.
        let dir = tempfile::tempdir().unwrap();
        let qz_port = crate::proc::free_port().unwrap();
        let qz_addr = format!("127.0.0.1:{qz_port}");
        let mut env = HashMap::new();
        env.insert("HANZO_HA_NODE_ID".into(), "http-free-0".into());
        env.insert("HANZO_HA_ADAPTER".into(), "zap-only".into());
        env.insert("HANZO_HA_METRICS_BIND_ADDRESS".into(), "off".into());
        env.insert("HANZO_HA_DATA_DIR".into(), dir.path().display().to_string());
        env.insert("HANZO_HA_SYNC".into(), "false".into());
        env.insert("HANZO_HA_QUASAR_ZAP_LISTEN".into(), qz_addr.clone());
        env.insert("HANZO_HA_QUASAR_ZAP_CLUSTER_SEED".into(), "http-free-seed".into());

        let cfg = HaConfig::from_sources(&Value::Null, &env);
        assert!(cfg.config_error.is_none());
        let ledger = Arc::new(Ledger::open(dir.path().join("ledger.db")));
        let ha = Ha::with_config(ledger, cfg);
        assert!(ha.ensure_running().await.unwrap());
        {
            let rt = ha.runtime.lock().await;
            let running = rt.as_ref().unwrap();
            assert!(
                running.server.metrics_addr.is_none(),
                "HANZO_HA_METRICS_BIND_ADDRESS=off must bind zero HTTP metrics port"
            );
            assert!(
                running.server.grpc_addr.is_none(),
                "zap-only must bind zero gRPC port"
            );
        }
        let st = ha.status();
        assert_eq!(st["running"], true);
        assert_eq!(st["metrics"], Value::Null);
        assert_eq!(st["listen"], Value::Null);
        ha.stop_embedded().await;
    }
}
