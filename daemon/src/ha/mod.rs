// Copyright (C) 2026, Hanzo AI, Inc. All rights reserved.
// SPDX-License-Identifier: BSD-3-Clause-Eco

//! `/v1/ha`: Pure native Rust Hanzo HA Quasar+ZAP consensus subsystem with
//! pluggable `StorageBackend` trait (`quasar` default, `base` reserved) and
//! Pure-PQ binary Quasar ZAP (canonical `:9999`). Zero Go FFI.

#[cfg(test)]
mod bft_tests;
#[cfg(test)]
mod chaos_tests;
#[cfg(all(test, target_os = "linux"))]
mod roll_tests;
pub mod backend;
pub mod cluster;
pub mod embedded_kv;
pub mod hardstate;
pub mod hooks;
pub mod quasar_tree;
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
pub mod unified_storage;
pub mod upgrade;
pub mod zapdb_kv;
pub mod zapdb_store;
pub mod wal;
pub mod zap;

use crate::ha::backend::{BackendError, BackendKind, BackendStatus, StorageBackend};
use crate::ha::cluster::{
    is_retired_peer_port_2380, parse_quasar_dsn_with_compat, QuasarBackend, QuasarPeerTlsConfig,
};
#[cfg(test)]
use crate::ha::cluster::parse_quasar_dsn;
use crate::ha::embedded_kv::{EmbeddedKvEngine, EmbeddedKvRespHandle};
use crate::ha::quasar_tree::QuasarTree;
use crate::ha::metrics::{is_metrics_addr_disabled, HaServerHandle};
use crate::ha::lease_coordinator::{
    ha_config_key, validate_service_name, HaWriterLease, LeaseCoordinatorConfig,
    LeaseCoordinatorHandle, ServiceHaPolicy, DEFAULT_LEASE_TTL_SECS, DEFAULT_RENEW_INTERVAL_SECS,
    HA_CONFIG_END, HA_CONFIG_PREFIX, MIN_POLICY_RENEW_INTERVAL_MS,
};
use crate::ha::lease_tls::{LeaseTlsConfig, LeaseTlsServer, LeaseTlsServerHandle};
use crate::ha::quasar_zap::{
    resolve_quasar_zap_uds_path, ChainRpcSlot, QuasarPeerRpcSlot, QuasarZapServer,
    QuasarZapServerConfig, QuasarZapServerHandle, QuasarZapTlsConfig, RnsRouterSlot,
    SandboxRpcSlot, CANONICAL_PQ_CRYPTO_SUITE, CANONICAL_PQ_KEM, CANONICAL_PQ_SIG,
    DEFAULT_QUASAR_ZAP_PORT, HANZO_NETWORK_CHAIN_ID,
};
use crate::ha::state_ledger::{now_timestamp_ms, StateLedger, StateLedgerAnchor, StateLedgerEntry};
use crate::ha::unified_storage::{
    parse_zapdb_sock_setting, EmbeddedZapDbEngine, ExternalZapDbClient, GroupCommitConfig,
    StorageEngine, UnifiedStorageService, ZapDbEndpoint,
};
#[cfg(unix)]
use crate::ha::unified_storage::{NamespaceAcl, UnifiedStorageUnixHandle};
use crate::ha::upgrade::{
    ClusterUpgradeConfig, ClusterUpgradeCoordinator, ClusterUpgradeHandle, ClusterUpgradePlan,
    DefaultUpgradeInstallOps, StandaloneUpgradeManager,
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
    /// Optional Pure-PQ ZAP Quasar coordination listener (`0x39`–`0x3D`, canonical port 9999)
    /// directly serving Hanzo Datastore `Coordination::QuasarClient` over `hanzod`'s shared Quasar
    /// consensus backend.
    pub quasar_zap_listen: Option<String>,
    /// Optional secondary opt-in transition Pure-PQ ZAP listener on `:9182` (`None` by default;
    /// enabled only when `HANZO_QUASAR_COMPAT_9182=1` is explicitly set alongside `:9999`).
    pub quasar_zap_compat_listen: Option<String>,
    /// Opt-in transitional Quasar `:2380` Pure-PQ mTLS peer listener (`false` by default; enabled
    /// only when `HANZO_QUASAR_COMPAT_2380=1` is set during zero-downtime Phase A rolling upgrade).
    pub quasar_compat_2380: bool,
    /// Optional local Unix Domain Socket path (`HANZO_QUASAR_UDS_PATH`, default
    /// `/run/hanzo/quasar.zap.sock` when parent dir is writable) serving co-located
    /// same-UID ZAP clients alongside `:9999` Pure-PQ mTLS.
    pub quasar_zap_uds_path: Option<PathBuf>,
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
    /// Optional wire-compatible RESP2/RESP3 TCP listener (`HANZOD_EMBEDDED_KV_ADDR`, e.g.
    /// `127.0.0.1:6381`) backed by `hanzod`'s embedded Quasar-replicated ZapDB KV.
    pub embedded_kv_addr: Option<String>,
    /// Optional shared secret (`HANZOD_KV_PASSWORD`) enforced by `AUTH` on embedded KV.
    pub embedded_kv_password: Option<String>,
    /// Optional pluggable Unified ZapDB Storage Plane endpoint (`HANZOD_ZAPDB_ENDPOINT`,
    /// e.g. `embedded`, `inproc://...`, `unix:///run/hanzo/zapdb.sock`, or `zap://host.zt`).
    pub zapdb_endpoint: Option<String>,
    /// Optional local UDS listener path (`HANZOD_ZAPDB_SOCK`, defaults to `/run/hanzo/zapdb.sock`
    /// when set to `1`/`true`/`default`) exposing opcodes `304..=308` to co-located services.
    pub zapdb_sock: Option<String>,
    /// Fail-closed Pure-PQ mTLS 1.3 (`MLKEM1024` + `ML-DSA-65`) config for the
    /// `:9999` Quasar consensus peer mesh (`HANZO_HA_PEER_REQUIRE_TLS`,
    /// `HANZO_HA_PEER_TLS_{CERT,KEY,CA,SERVER_NAME}`, `HANZO_HA_QUASAR_ZAP_TLS_*`,
    /// `ZAP_TLS_DIR`, or `quasar://...?tls=true`).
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
    const KEEPER_RETIRED: &str = "remove retired :9181 setting: hanzod serves native Pure-PQ ZAP Quasar on :9999 (HANZO_HA_QUASAR_ZAP_*)";
    match key {
        "HANZO_HA_KEEPER_LISTEN" | "HANZO_KEEPER_LISTEN" => Some(RetiredReason::Rename(
            "HANZO_HA_QUASAR_ZAP_LISTEN".into(),
        )),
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
        k if k.starts_with("HANZO_KEEPER_") || k.starts_with("HANZO_HA_KEEPER_") => {
            Some(RetiredReason::Remove(KEEPER_RETIRED))
        }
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
    if root.get("ha").and_then(|h| h.get("keeper_listen")).is_some() {
        found.push(
            "hanzod.json `ha.keeper_listen` (rename to `ha.quasar_zap_listen`; legacy :9181 ZooKeeper Jute removed)"
                .into(),
        );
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

fn find_first_existing_tls_file(dir: &std::path::Path, names: &[&str]) -> Option<PathBuf> {
    names.iter().map(|n| dir.join(n)).find(|p| p.is_file())
}

fn normalize_quasar_zap_listen(raw: &str) -> String {
    let trimmed = raw.trim();
    if matches!(
        trimmed.to_ascii_lowercase().as_str(),
        "1" | "true" | "on" | "yes" | "default"
    ) {
        return format!("0.0.0.0:{DEFAULT_QUASAR_ZAP_PORT}");
    }
    let tail = crate::zap_ws::strip_zap_scheme(trimmed).unwrap_or(trimmed);
    let authority = tail.split(['/', '?', '#']).next().unwrap_or("").trim();
    if let Ok(port) = authority.parse::<u16>() {
        return format!("0.0.0.0:{port}");
    }
    if authority.starts_with(':') {
        return format!("0.0.0.0{authority}");
    }
    if authority.parse::<SocketAddr>().is_ok() {
        return authority.to_string();
    }
    let ip_str = authority
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(authority);
    if let Ok(ip) = ip_str.parse::<std::net::IpAddr>() {
        return SocketAddr::new(ip, DEFAULT_QUASAR_ZAP_PORT).to_string();
    }
    authority.to_string()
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
                "quasar_zap_listen": cfg.quasar_zap_listen,
                "quasar_zap_uds_path": cfg.quasar_zap_uds_path,
                "embedded_kv_addr": cfg.embedded_kv_addr,
                "zapdb_endpoint": cfg.zapdb_endpoint,
                "zapdb_sock": cfg.zapdb_sock,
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

        let adapter = str_opt(&["HANZO_HA_ADAPTER"], "adapter")
            .unwrap_or_else(|| "native".to_string());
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
        .unwrap_or_default();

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

        let mut ha_config_errors: Vec<String> = Vec::new();

        let legacy_9182_requested = str_opt(
            &["HANZO_QUASAR_LEGACY_9182", "HANZO_HA_LEGACY_9182"],
            "legacy_9182",
        )
        .map(|v| {
            !matches!(
                v.to_ascii_lowercase().as_str(),
                "0" | "false" | "off" | "no" | "none"
            )
        })
        .unwrap_or_else(|| {
            json_cfg
                .get("legacy_9182")
                .and_then(|v| v.as_bool())
                .unwrap_or(false)
        });
        if legacy_9182_requested {
            ha_config_errors.push(
                "HANZO_QUASAR_LEGACY_9182 is retired: :9182 listener has been removed; use canonical Pure-PQ Quasar ZAP port :9999"
                    .into(),
            );
        }

        let quasar_zap_listen = str_opt(
            &[
                "HANZO_HA_ZAP_ADDR",
                "HANZO_ZAP_LISTEN",
                "HANZO_ZAP_PORT",
                "HANZO_HA_ZAP_PORT",
                "HANZO_HA_QUASAR_ZAP_LISTEN",
                "HANZO_QUASAR_ZAP_LISTEN",
            ],
            "zap_addr",
        )
        .or_else(|| str_opt(&[], "quasar_zap_listen"))
        .or_else(|| {
            json_cfg
                .get("zap_port")
                .or_else(|| root.get("zap_addr"))
                .or_else(|| root.get("zap_port"))
                .and_then(|v| match v {
                    Value::String(s) => Some(s.trim().to_string()).filter(|s| !s.is_empty()),
                    Value::Number(n) => Some(n.to_string()),
                    Value::Bool(true) => Some(format!("0.0.0.0:{DEFAULT_QUASAR_ZAP_PORT}")),
                    Value::Bool(false) | Value::Null => Some("0".to_string()),
                    _ => None,
                })
        })
        .filter(|v| {
            !matches!(
                v.to_ascii_lowercase().as_str(),
                "0" | "false" | "off" | "none"
            )
        })
        .map(|v| normalize_quasar_zap_listen(&v));

        if let Some(ref addr) = quasar_zap_listen {
            let parsed_port = addr.parse::<SocketAddr>().ok().map(|sa| sa.port());
            let is_port =
                |p: u16| parsed_port == Some(p) || addr.ends_with(&format!(":{p}"));
            if is_port(9181) {
                ha_config_errors.push(
                    "quasar_zap_listen must not bind retired port :9181; use canonical Pure-PQ Quasar ZAP port :9999"
                        .into(),
                );
            } else if is_port(9182) {
                ha_config_errors.push(
                    "quasar_zap_listen must not bind retired port :9182; use canonical Pure-PQ Quasar ZAP port :9999"
                        .into(),
                );
            } else if is_port(2379) {
                ha_config_errors.push(
                    "quasar_zap_listen must not bind retired port :2379; use canonical Pure-PQ Quasar ZAP port :9999"
                        .into(),
                );
            } else if is_port(2380) {
                ha_config_errors.push(
                    "quasar_zap_listen must not bind retired plaintext peer port :2380; use canonical Pure-PQ Quasar ZAP port :9999"
                        .into(),
                );
            }
        }
        let quasar_zap_compat_requested = str_opt(
            &["HANZO_QUASAR_COMPAT_9182", "HANZO_HA_QUASAR_COMPAT_9182"],
            "quasar_compat_9182",
        )
        .map(|v| {
            matches!(
                v.to_ascii_lowercase().as_str(),
                "1" | "true" | "on" | "yes"
            )
        })
        .unwrap_or_else(|| {
            json_cfg
                .get("quasar_compat_9182")
                .and_then(|v| v.as_bool())
                .unwrap_or(false)
        });
        let quasar_zap_compat_listen = if quasar_zap_compat_requested {
            quasar_zap_listen
                .as_deref()
                .and_then(|addr| addr.parse::<SocketAddr>().ok())
                .filter(|sa| sa.port() != 9182)
                .map(|sa| SocketAddr::new(sa.ip(), 9182).to_string())
        } else {
            None
        };
        let quasar_compat_2380 = str_opt(
            &["HANZO_QUASAR_COMPAT_2380", "HANZO_HA_QUASAR_COMPAT_2380"],
            "quasar_compat_2380",
        )
        .map(|v| {
            matches!(
                v.to_ascii_lowercase().as_str(),
                "1" | "true" | "on" | "yes"
            )
        })
        .unwrap_or_else(|| {
            json_cfg
                .get("quasar_compat_2380")
                .and_then(|v| v.as_bool())
                .unwrap_or(false)
        });
        let quasar_zap_uds_raw = str_opt(
            &[
                "HANZO_QUASAR_UDS_PATH",
                "HANZO_HA_QUASAR_UDS_PATH",
                "HANZO_HA_QUASAR_ZAP_UDS_PATH",
            ],
            "quasar_zap_uds_path",
        );
        let quasar_zap_uds_path = if quasar_zap_listen.is_some() {
            resolve_quasar_zap_uds_path(quasar_zap_uds_raw.as_deref())
        } else {
            None
        };
        if let Some(ref uds) = quasar_zap_uds_path {
            if !cfg!(unix) || !uds.is_absolute() {
                ha_config_errors.push(
                    "HANZO_QUASAR_UDS_PATH requires an absolute Unix domain socket path".into(),
                );
            }
        }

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
        let zap_tls_dir = str_opt(
            &[
                "HANZO_HA_QUASAR_ZAP_TLS_DIR",
                "HANZO_PQ_TLS_DIR",
                "ZAP_TLS_DIR",
            ],
            "quasar_zap_tls_dir",
        )
        .map(PathBuf::from);
        let dir_cert = zap_tls_dir
            .as_deref()
            .and_then(|d| find_first_existing_tls_file(d, &["tls.crt", "server.crt", "cert.pem"]));
        let dir_key = zap_tls_dir
            .as_deref()
            .and_then(|d| find_first_existing_tls_file(d, &["tls.key", "server.key", "key.pem"]));
        let dir_ca = zap_tls_dir
            .as_deref()
            .and_then(|d| find_first_existing_tls_file(d, &["ca.crt", "ca.pem"]));
        let dir_tls_complete = dir_cert.is_some() && dir_key.is_some() && dir_ca.is_some();
        let quasar_zap_tls = QuasarZapTlsConfig {
            enabled: quasar_zap_require_tls || dir_tls_complete,
            require_client_cert: quasar_zap_require_client_cert,
            cert_path: str_opt(
                &["HANZO_HA_QUASAR_ZAP_TLS_CERT", "HANZO_QUASAR_ZAP_TLS_CERT"],
                "quasar_zap_tls_cert",
            )
            .map(PathBuf::from)
            .or(dir_cert),
            key_path: str_opt(
                &["HANZO_HA_QUASAR_ZAP_TLS_KEY", "HANZO_QUASAR_ZAP_TLS_KEY"],
                "quasar_zap_tls_key",
            )
            .map(PathBuf::from)
            .or(dir_key),
            ca_path: str_opt(
                &["HANZO_HA_QUASAR_ZAP_TLS_CA", "HANZO_QUASAR_ZAP_TLS_CA"],
                "quasar_zap_tls_ca",
            )
            .map(PathBuf::from)
            .or(dir_ca),
            federated_ca_dir: str_opt(
                &["HANZO_PQ_FEDERATED_CA_DIR"],
                "quasar_zap_federated_ca_dir",
            )
            .map(PathBuf::from),
            ..Default::default()
        };
        if quasar_zap_listen.is_some() && quasar_zap_tls.is_enabled() {
            let missing_cert_or_key =
                quasar_zap_tls.cert_path.is_none() || quasar_zap_tls.key_path.is_none();
            let missing_ca = quasar_zap_tls.require_client_cert
                && quasar_zap_tls.ca_path.is_none()
                && !quasar_zap_tls.has_federated_cas();
            if missing_cert_or_key || missing_ca {
                ha_config_errors.push(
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
        let embedded_kv_addr = str_opt(
            &["HANZOD_EMBEDDED_KV_ADDR", "HANZO_HA_EMBEDDED_KV_ADDR"],
            "embedded_kv_addr",
        )
        .filter(|v| !matches!(v.to_ascii_lowercase().as_str(), "0" | "false" | "off" | "none"));
        let embedded_kv_password = str_opt(
            &["HANZOD_KV_PASSWORD", "HANZO_HA_EMBEDDED_KV_PASSWORD"],
            "embedded_kv_password",
        );
        let zapdb_endpoint = str_opt(
            &["HANZOD_ZAPDB_ENDPOINT", "HANZO_HA_ZAPDB_ENDPOINT"],
            "zapdb_endpoint",
        );
        if let Some(ref ep) = zapdb_endpoint {
            if let Err(e) = ZapDbEndpoint::parse(ep) {
                ha_config_errors.push(format!("invalid HANZOD_ZAPDB_ENDPOINT: {e}"));
            }
        }
        let zapdb_sock = parse_zapdb_sock_setting(str_opt(
            &["HANZOD_ZAPDB_SOCK", "HANZO_HA_ZAPDB_SOCK"],
            "zapdb_sock",
        ));
        if let Some(ref sock) = zapdb_sock {
            if !cfg!(unix) || !std::path::Path::new(sock).is_absolute() {
                ha_config_errors.push(
                    "HANZOD_ZAPDB_SOCK requires an absolute Unix domain socket path".into(),
                );
            }
        }
        if lease_tls_listen.is_some()
            && (lease_tls.cert_path.is_none()
                || lease_tls.key_path.is_none()
                || lease_tls.ca_path.is_none())
        {
            ha_config_errors.push(
                "lease-tls Pure-PQ mTLS requires HANZO_HA_LEASE_TLS_{CERT,KEY,CA} or HANZO_HA_QUASAR_ZAP_TLS_{CERT,KEY,CA}"
                    .into(),
            );
        }

        let data_dir = str_opt(&["HANZO_HA_DATA_DIR"], "data_dir")
            .map(PathBuf::from)
            .unwrap_or_else(|| paths::data().join("ha"));

        // Quasar peer consensus is multiplexed onto canonical `:9999` Pure-PQ mTLS 1.3;
        // never default to binding retired plaintext port `0.0.0.0:2380`.
        let quasar_listen =
            str_opt(&["HANZO_HA_QUASAR_LISTEN"], "quasar_listen").unwrap_or_default();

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
        let parsed_ep = match endpoint_override.as_deref() {
            Some(ep) => match parse_quasar_dsn_with_compat(ep, quasar_compat_2380) {
                Ok(parsed) => Some(parsed),
                Err(e) => {
                    if e.contains(":2380") {
                        ha_config_errors.push(e);
                    }
                    None
                }
            },
            None => None,
        };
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
        if !quasar_compat_2380 && !quasar_listen.is_empty() {
            let parsed_port = quasar_listen.parse::<SocketAddr>().ok().map(|sa| sa.port());
            if parsed_port == Some(2380) || quasar_listen.ends_with(":2380") {
                ha_config_errors.push(
                    "quasar_listen must not bind retired plaintext peer port :2380; Quasar peer consensus is multiplexed on canonical Pure-PQ mTLS 1.3 port :9999"
                        .into(),
                );
            }
        }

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
        let peer_tls_dir = str_opt(
            &["HANZO_HA_PEER_TLS_DIR", "HANZO_QUASAR_PEER_TLS_DIR"],
            "peer_tls_dir",
        )
        .map(PathBuf::from);
        let peer_dir_cert = peer_tls_dir
            .as_deref()
            .and_then(|d| find_first_existing_tls_file(d, &["tls.crt", "server.crt", "cert.pem"]));
        let peer_dir_key = peer_tls_dir
            .as_deref()
            .and_then(|d| find_first_existing_tls_file(d, &["tls.key", "server.key", "key.pem"]));
        let peer_dir_ca = peer_tls_dir
            .as_deref()
            .and_then(|d| find_first_existing_tls_file(d, &["ca.crt", "ca.pem"]));
        let peer_tls_cert = str_opt(
            &["HANZO_HA_PEER_TLS_CERT", "HANZO_QUASAR_PEER_TLS_CERT"],
            "peer_tls_cert",
        )
        .map(PathBuf::from)
        .or_else(|| dsn_peer_tls.and_then(|t| t.tls.cert_path.clone()))
        .or(peer_dir_cert);
        let peer_tls_key = str_opt(
            &["HANZO_HA_PEER_TLS_KEY", "HANZO_QUASAR_PEER_TLS_KEY"],
            "peer_tls_key",
        )
        .map(PathBuf::from)
        .or_else(|| dsn_peer_tls.and_then(|t| t.tls.key_path.clone()))
        .or(peer_dir_key);
        let peer_tls_ca = str_opt(
            &["HANZO_HA_PEER_TLS_CA", "HANZO_QUASAR_PEER_TLS_CA"],
            "peer_tls_ca",
        )
        .map(PathBuf::from)
        .or_else(|| dsn_peer_tls.and_then(|t| t.tls.ca_path.clone()))
        .or(peer_dir_ca);
        let peer_tls_server_name = str_opt(
            &[
                "HANZO_HA_PEER_TLS_SERVER_NAME",
                "HANZO_QUASAR_PEER_TLS_SERVER_NAME",
            ],
            "peer_tls_server_name",
        )
        .or_else(|| dsn_peer_tls.and_then(|t| t.server_name.clone()));
        let peer_tls_requested = peer_require_tls
            || quasar_zap_tls.is_enabled()
            || peer_tls_cert.is_some()
            || peer_tls_key.is_some()
            || peer_tls_ca.is_some()
            || peer_tls_dir.is_some();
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
                federated_ca_dir: if peer_tls_requested {
                    quasar_zap_tls.federated_ca_dir.clone()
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
                || (peer_tls.tls.ca_path.is_none() && !peer_tls.tls.has_federated_cas()))
        {
            ha_config_errors.push(
                "quasar peer Pure-PQ mTLS (:9999) requires HANZO_HA_PEER_TLS_{CERT,KEY,CA}, HANZO_HA_QUASAR_ZAP_TLS_{CERT,KEY,CA}, or ZAP_TLS_DIR"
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
                ha_config_errors.push("bootstrap mTLS requires an absolute TLS directory and a socket".into());
            }
        }
        if let Some(path) = &bootstrap_zap_socket {
            if !path.ends_with(".sock") && bootstrap_zap_tls_dir.is_none() {
                ha_config_errors.push("bootstrap VSOCK requires dedicated mTLS credentials".into());
            }
            if !cfg!(unix) || !std::path::Path::new(path).is_absolute() {
                ha_config_errors.push("bootstrap ZAP requires an absolute Unix socket path".into());
            }
        }
        if matches!(adapter.to_ascii_lowercase().as_str(), "kine" | "etcd") {
            ha_config_errors.push(format!(
                "HANZO_HA_ADAPTER={adapter} is retired: :2379 gRPC has been removed; use native Pure-PQ Quasar ZAP (:9999, HANZO_HA_ADAPTER=zap-only)"
            ));
        } else if !matches!(adapter.as_str(), "zap-only" | "native") {
            ha_config_errors.push(format!(
                "unsupported HANZO_HA_ADAPTER={adapter:?}; only Pure-PQ Quasar ZAP (`zap-only` or `native`) is supported"
            ));
        }
        if adapter == "zap-only" && quasar_zap_listen.is_none() && bootstrap_zap_socket.is_none() {
            ha_config_errors
                .push("zap-only requires a Quasar ZAP listener or bootstrap socket".into());
        }
        let mut config_error = retired_settings_error(root, env.keys().map(String::as_str));
        for ke in ha_config_errors {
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
            quasar_zap_listen,
            quasar_zap_compat_listen,
            quasar_compat_2380,
            quasar_zap_uds_path,
            quasar_zap_tls,
            quasar_zap_cluster_seed,
            quasar_zap_chain_id,
            lease_tls_listen,
            lease_tls,
            lease_token_file,
            embedded_kv_addr,
            embedded_kv_password,
            zapdb_endpoint,
            zapdb_sock,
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
    quasar_zap_server: Option<QuasarZapServerHandle>,
    lease_tls_server: Option<LeaseTlsServerHandle>,
    embedded_kv_resp: Option<EmbeddedKvRespHandle>,
    #[cfg(unix)]
    unified_storage_unix: Option<UnifiedStorageUnixHandle>,
    lease_coord: Option<Arc<LeaseCoordinatorHandle>>,
    upgrade_coord: Option<Arc<ClusterUpgradeHandle>>,
    #[allow(dead_code)]
    ha_handle: tokio::runtime::Handle,
    dedicated_rt: DedicatedHaRuntime,
}

struct QuasarZapRef {
    listen_addr: SocketAddr,
    extra_listen_addrs: Vec<SocketAddr>,
    uds_path: Option<PathBuf>,
    tls_enabled: bool,
    chain_id: u32,
    validator_mldsa_pub_key_hex: String,
    tree: Arc<QuasarTree>,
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
    quasar_zap_ref: StdMutex<Option<QuasarZapRef>>,
    quasar_peer_compat_ref: StdMutex<Option<SocketAddr>>,
    lease_tls_ref: StdMutex<Option<(SocketAddr, bool, bool)>>,
    embedded_kv_ref: StdMutex<Option<SocketAddr>>,
    unified_storage_ref: StdMutex<Option<(String, Option<String>)>>,
    coord_ref: Arc<StdMutex<Option<Arc<LeaseCoordinatorHandle>>>>,
    upgrade_ref: StdMutex<Option<Arc<ClusterUpgradeHandle>>>,
    system_vm_ref: Arc<StdMutex<Option<Arc<crate::system_vm::SystemVm>>>>,
    standalone_upgrade: Arc<StandaloneUpgradeManager>,
    engine_ref: StdMutex<Option<Arc<crate::engine::Engine>>>,
    chain_rpc_slot: ChainRpcSlot,
    sandbox_rpc_slot: SandboxRpcSlot,
    rns_router_slot: RnsRouterSlot,
    peer_rpc_slot: QuasarPeerRpcSlot,
    public_state_cache: Arc<StdMutex<Option<Value>>>,
    latest_anchor_cache: Arc<StdMutex<Option<StateLedgerAnchor>>>,
    runtime: AsyncMutex<Option<RunningHa>>,
}

const HA_ENGINES_PREFIX: &str = "/hanzo/ha/engines/";
const HA_ENGINES_END: &str = "/hanzo/ha/engines0";

fn ha_engines_key(node: &str) -> String {
    format!("{HA_ENGINES_PREFIX}{node}")
}

/// Quorum heartbeats, peer handshakes and lease renewals share these threads. Two workers saturate
/// under a production member's load, and four blocking threads fill up while the disk is slow: the
/// member then stops answering for seconds and leases lapse.
const DEFAULT_HA_WORKER_THREADS: usize = 8;
const DEFAULT_HA_MAX_BLOCKING_THREADS: usize = 32;

fn parse_ha_runtime_thread_limits(
    workers_env: Option<&str>,
    blocking_env: Option<&str>,
) -> (usize, usize) {
    let workers = workers_env
        .and_then(|v| v.trim().parse::<usize>().ok())
        .map(|n| n.clamp(1, 16))
        .unwrap_or(DEFAULT_HA_WORKER_THREADS);
    let max_blocking = blocking_env
        .and_then(|v| v.trim().parse::<usize>().ok())
        .map(|n| n.clamp(1, 64))
        .unwrap_or(DEFAULT_HA_MAX_BLOCKING_THREADS);
    (workers, max_blocking)
}

fn ha_runtime_thread_limits() -> (usize, usize) {
    let workers_env = std::env::var("HA_WORKER_THREADS").ok();
    let blocking_env = std::env::var("HA_MAX_BLOCKING_THREADS").ok();
    parse_ha_runtime_thread_limits(workers_env.as_deref(), blocking_env.as_deref())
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
        let coord_ref = Arc::new(StdMutex::new(None));
        let system_vm_ref = Arc::new(StdMutex::new(None));
        let standalone_ops = Arc::new(DefaultUpgradeInstallOps::new(
            Arc::clone(&system_vm_ref),
            Arc::clone(&coord_ref),
        ));
        let standalone_upgrade =
            StandaloneUpgradeManager::new(cfg.node_id.clone(), standalone_ops);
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
            quasar_zap_ref: StdMutex::new(None),
            quasar_peer_compat_ref: StdMutex::new(None),
            lease_tls_ref: StdMutex::new(None),
            embedded_kv_ref: StdMutex::new(None),
            unified_storage_ref: StdMutex::new(None),
            coord_ref,
            upgrade_ref: StdMutex::new(None),
            system_vm_ref,
            standalone_upgrade,
            engine_ref: StdMutex::new(None),
            chain_rpc_slot: ChainRpcSlot::default(),
            sandbox_rpc_slot: SandboxRpcSlot::default(),
            rns_router_slot: RnsRouterSlot::default(),
            peer_rpc_slot: QuasarPeerRpcSlot::default(),
            public_state_cache: Arc::new(StdMutex::new(None)),
            latest_anchor_cache: Arc::new(StdMutex::new(None)),
            runtime: AsyncMutex::new(None),
        })
    }

    /// Attach the local bare-metal [`crate::engine::Engine`] supervisor so signed
    /// `PUT /v1/ha/config/engines/<node>` updates reconcile immediately on matching nodes.
    pub fn attach_engine(&self, engine: Arc<crate::engine::Engine>) {
        *self.engine_ref.lock().unwrap() = Some(engine);
    }

    /// Attach the local [`crate::system_vm::SystemVm`] (`k3s-node`) supervisor so the
    /// rolling-upgrade coordinator verifies VM readiness and orchestrates `hanzo-vm`
    /// upgrades cleanly one node at a time.
    pub(crate) fn attach_system_vm(&self, vm: Arc<crate::system_vm::SystemVm>) {
        *self.system_vm_ref.lock().unwrap() = Some(vm);
    }

    pub fn is_disabled(&self) -> bool {
        self.cfg.disabled
    }

    pub fn has_quorum(&self) -> bool {
        self.backend_ref
            .lock()
            .unwrap()
            .as_ref()
            .is_some_and(|b| b.status().has_quorum)
    }

    pub fn notify_upgrade_coordinator(&self) {
        if let Some(coord) = self.upgrade_ref.lock().unwrap().clone() {
            coord.notify();
        }
    }

    fn is_standalone_upgrade_host(&self) -> bool {
        self.cfg.disabled && self.cfg.peers.trim().is_empty()
    }

    /// Attach the in-process embedded chain RPC dispatcher so `:9999` serves
    /// both Quasar HA/KV/Tree (`0x39`–`0x4F`) and Chain Native ZAP (`0x82`/`0x83`)
    /// over one unified Pure-PQ mTLS 1.3 multiplexer.
    pub fn attach_chain_rpc(&self, dispatch: crate::chain_native_zap::ChainRpcDispatch) {
        self.chain_rpc_slot.set(dispatch);
    }

    /// Attach the in-process `/v1/sandbox` microVM dispatcher so `:9999` serves
    /// Pure-PQ ZAP (`0x82`/`0x83`) sandbox lifecycle RPCs with zero internal HTTP.
    pub fn attach_sandbox_rpc(&self, dispatch: crate::ha::quasar_zap::SandboxRpcDispatch) {
        self.sandbox_rpc_slot.set(dispatch);
    }

    /// Attach the shared RNS cryptographic discovery router so `:9999` serves
    /// `ZAP_OP_MESH_ANNOUNCE (0x55)` and `ZAP_OP_MESH_RESOLVE (0x56)` over Pure-PQ mTLS 1.3.
    pub fn attach_rns_router(&self, router: Arc<crate::mesh_rns::RnsRouter>) {
        self.rns_router_slot.set(router);
    }

    /// Derives this node's ONE shared `ML-DSA-65` RNS identity directly from the existing
    /// Hanzo PQ CA TLS private key (falling back to the Quasar validator ML-DSA-65 key).
    pub fn local_rns_identity(
        &self,
        node_name_override: Option<&str>,
    ) -> Result<crate::mesh_rns::RnsIdentity, crate::mesh_rns::RnsError> {
        let name = node_name_override
            .filter(|s| !s.trim().is_empty())
            .unwrap_or(&self.cfg.node_id);
        crate::mesh_rns::RnsIdentity::from_tls_or_validator(
            name,
            &self.cfg.quasar_zap_tls,
            None,
            self.cfg.quasar_zap_cluster_seed.as_deref().map(str::as_bytes),
        )
    }

    /// Configured primary Pure-PQ Quasar ZAP port (defaults to canonical `9999`).
    pub fn quasar_zap_port(&self) -> u16 {
        self.cfg
            .quasar_zap_listen
            .as_deref()
            .and_then(|raw| raw.parse::<SocketAddr>().ok().map(|sa| sa.port()))
            .unwrap_or(DEFAULT_QUASAR_ZAP_PORT)
    }

    /// Clones the configured Pure-PQ TLS material (Hanzo PQ CA + optional federated org CAs)
    /// for sharing with the loopback `.zt` browser bridge (`127.0.0.1:9188`).
    pub fn quasar_zap_tls_config(&self) -> QuasarZapTlsConfig {
        self.cfg.quasar_zap_tls.clone()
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

    /// Evaluate cluster quorum health and any active `/hanzo/ha/upgrade/lock` holder
    /// before admitting a controlled single-node `k3s-node` VM rolling upgrade.
    ///
    /// Returns `(quorum_healthy, active_lock_holder, local_node_id)`.
    pub async fn vm_upgrade_gate_state(&self) -> (bool, Option<String>, String) {
        let local_id = self.local_node_id();
        if !self.is_rolling_upgrade_gated() {
            return (true, None, local_id);
        }
        let backend = self.backend_ref.lock().unwrap().clone();
        let Some(backend) = backend else {
            return (false, None, local_id);
        };
        let bstat = backend.status();
        let total = bstat.members.len();
        let required = bstat
            .quorum
            .max(crate::ha::promoter::majority_quorum(total.max(1)));
        let alive_after_drain = bstat.alive_peers.len().saturating_sub(1);
        let quorum_ok = bstat.has_quorum
            && (total <= 1
                || (bstat.alive_peers.len() >= total && alive_after_drain >= required));
        let lock_holder = upgrade::ClusterUpgradeCoordinator::read_lock(&backend)
            .await
            .ok()
            .flatten()
            .map(|(_, lock)| lock.node_id);
        (quorum_ok, lock_holder, local_id)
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

        *self.mode.lock().unwrap() = "starting".into();

        if self.cfg.backend == BackendKind::Base {
            let msg = "HANZO_HA_BACKEND=base is gated until Hanzo Base passes the StorageBackend conformance suite".to_string();
            *self.last_error.lock().unwrap() = Some(msg.clone());
            *self.mode.lock().unwrap() = "error".into();
            return Err(io::Error::new(io::ErrorKind::Unsupported, msg));
        }

        let compat_2380 = self.cfg.quasar_compat_2380;
        let dsn = self.cfg.client_endpoint();
        let mut qcfg = parse_quasar_dsn_with_compat(&dsn, compat_2380).map_err(|e| {
            *self.last_error.lock().unwrap() = Some(e.clone());
            *self.mode.lock().unwrap() = "error".into();
            io::Error::new(io::ErrorKind::InvalidInput, e)
        })?;
        if self.cfg.peer_tls.is_enabled() {
            qcfg.peer_tls = Some(self.cfg.peer_tls.clone());
        }
        // When `:9999` QuasarZapServer is enabled, Quasar peer consensus multiplexes
        // onto that ONE Pure-PQ mTLS 1.3 port; never bind a second peer listener unless
        // `HANZO_QUASAR_COMPAT_2380=1` explicitly requests transitional `:2380` dual-bind.
        if self.cfg.quasar_zap_listen.is_some() {
            if qcfg.advertise_addr.is_empty() && !qcfg.listen_addr.is_empty() {
                qcfg.advertise_addr = qcfg.listen_addr.clone();
            }
            if compat_2380 && qcfg.is_clustered() {
                if !is_retired_peer_port_2380(&qcfg.listen_addr) {
                    let bind_ip = self
                        .cfg
                        .quasar_zap_listen
                        .as_deref()
                        .and_then(|raw| raw.parse::<SocketAddr>().ok())
                        .map(|sa| sa.ip())
                        .unwrap_or(std::net::IpAddr::V4(std::net::Ipv4Addr::UNSPECIFIED));
                    qcfg.listen_addr = SocketAddr::new(bind_ip, 2380).to_string();
                }
            } else {
                qcfg.listen_addr.clear();
            }
        }

        // Run Quasar consensus + Pure-PQ Quasar ZAP + metrics on a dedicated isolated Tokio
        // runtime so blocking I/O in other hanzod subsystems can never starve HA.
        // Sized by `HA_WORKER_THREADS` / `HA_MAX_BLOCKING_THREADS`.
        let (ha_workers, ha_max_blocking) = ha_runtime_thread_limits();
        let dedicated_rt = DedicatedHaRuntime::new(
            tokio::runtime::Builder::new_multi_thread()
                .worker_threads(ha_workers)
                .max_blocking_threads(ha_max_blocking)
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
        #[cfg(unix)]
        let bootstrap = self.cfg.bootstrap_zap_socket.clone().map(|p| (p, self.cfg.node_id.clone()));
        #[cfg(unix)]
        let bootstrap_tls = self.cfg.bootstrap_zap_tls_dir.clone();
        let metrics_addr = self.cfg.metrics_addr.clone();
        let quasar_zap_listen = self.cfg.quasar_zap_listen.clone();
        let quasar_zap_compat_listen = self.cfg.quasar_zap_compat_listen.clone();
        let embedded_kv_addr = self.cfg.embedded_kv_addr.clone();
        let embedded_kv_password = self.cfg.embedded_kv_password.clone();
        let zapdb_endpoint_raw = self.cfg.zapdb_endpoint.clone();
        let zapdb_tls_cfg = self.cfg.quasar_zap_tls.clone();
        #[cfg(unix)]
        let zapdb_sock_path = self.cfg.zapdb_sock.clone();
        let mut quasar_zap_cfg = QuasarZapServerConfig {
            node_id: self.cfg.node_id.clone(),
            chain_id: self.cfg.quasar_zap_chain_id,
            tls: self.cfg.quasar_zap_tls.clone(),
            cluster_seed: self
                .cfg
                .quasar_zap_cluster_seed
                .as_ref()
                .map(|s| s.as_bytes().to_vec()),
            chain_rpc: self.chain_rpc_slot.clone(),
            sandbox_rpc: self.sandbox_rpc_slot.clone(),
            rns_router: self.rns_router_slot.clone(),
            peer_rpc: self.peer_rpc_slot.clone(),
            embedded_kv_password: embedded_kv_password.clone(),
            uds_path: self.cfg.quasar_zap_uds_path.clone(),
            extra_listen_addrs: quasar_zap_compat_listen.into_iter().collect(),
            ..Default::default()
        };

        let lease_tls_listen = self.cfg.lease_tls_listen.clone();
        let lease_tls_cfg = LeaseTlsConfig {
            node_id: self.cfg.node_id.clone(),
            tls: self.cfg.lease_tls.clone(),
            token_file: self.cfg.lease_token_file.clone(),
        };

        #[cfg(unix)]
        type BootRes = (
            Arc<dyn StorageBackend>,
            HaServerHandle,
            Option<QuasarZapServerHandle>,
            Option<LeaseTlsServerHandle>,
            Option<EmbeddedKvRespHandle>,
            Option<UnifiedStorageUnixHandle>,
            String,
            Option<SocketAddr>,
        );
        #[cfg(not(unix))]
        type BootRes = (
            Arc<dyn StorageBackend>,
            HaServerHandle,
            Option<QuasarZapServerHandle>,
            Option<LeaseTlsServerHandle>,
            Option<EmbeddedKvRespHandle>,
            String,
            Option<SocketAddr>,
        );

        let boot_res: Result<BootRes, String> = ha_handle
            .spawn(async move {
                let quasar = QuasarBackend::open_with_compat(qcfg, compat_2380)
                    .await
                    .map_err(|e| e.to_string())?;
                let bound_compat_peer = quasar.bound_compat_peer_addr();
                quasar_zap_cfg.peer_rpc.set(Arc::clone(&quasar));
                let backend: Arc<dyn StorageBackend> = Arc::new(Arc::clone(&quasar));
                let embedded_kv_engine = Arc::new(EmbeddedKvEngine::with_password(
                    Arc::clone(&backend),
                    embedded_kv_password,
                ));
                quasar_zap_cfg.embedded_kv = Some(Arc::clone(&embedded_kv_engine));

                let parsed_zapdb_ep = match zapdb_endpoint_raw.as_deref() {
                    Some(raw) => match ZapDbEndpoint::parse(raw) {
                        Ok(ep) => ep,
                        Err(e) => {
                            backend.stop().await;
                            return Err(e.to_string());
                        }
                    },
                    None => ZapDbEndpoint::Embedded,
                };
                let (storage_engine, endpoint_label): (Arc<dyn StorageEngine>, String) =
                    match &parsed_zapdb_ep {
                        ZapDbEndpoint::Embedded => (
                            Arc::new(EmbeddedZapDbEngine::new(Arc::clone(&backend))),
                            "embedded".to_string(),
                        ),
                        external => match ExternalZapDbClient::from_endpoint(
                            external,
                            Some(zapdb_tls_cfg),
                        ) {
                            Ok(client) => (
                                Arc::new(client),
                                zapdb_endpoint_raw
                                    .clone()
                                    .unwrap_or_else(|| "external".to_string()),
                            ),
                            Err(e) => {
                                backend.stop().await;
                                return Err(format!("unified zapdb endpoint: {e}"));
                            }
                        },
                    };
                let unified_storage = Arc::new(UnifiedStorageService::new(
                    storage_engine,
                    GroupCommitConfig::default(),
                    endpoint_label.clone(),
                ));
                quasar_zap_cfg.unified_storage = Some(Arc::clone(&unified_storage));

                let listener =
                    HaServerHandle::metrics_only(Arc::clone(&backend), &metrics_addr).await;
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
                // Bind canonical `:9999` Pure-PQ mTLS ZAP BEFORE `backend.start()` so
                // peer consensus RPCs are immediately reachable during multi-node cold boot.
                let quasar_zap_server = if let Some(qz_addr) = quasar_zap_listen {
                    let tree = match QuasarTree::start(Arc::clone(&backend)).await {
                        Ok(t) => t,
                        Err(e) => {
                            server.stop().await;
                            backend.stop().await;
                            return Err(format!("quasar tree: {e}"));
                        }
                    };
                    match QuasarZapServer::serve(tree, &qz_addr, quasar_zap_cfg).await {
                        Ok(qzh) => {
                            quasar.set_bound_peer_addr(qzh.listen_addr);
                            Some(qzh)
                        }
                        Err(e) => {
                            server.stop().await;
                            backend.stop().await;
                            return Err(format!("quasar-zap server: {e}"));
                        }
                    }
                } else {
                    None
                };
                if let Err(e) = backend.start().await {
                    if let Some(qz) = quasar_zap_server {
                        qz.stop().await;
                    }
                    server.stop().await;
                    backend.stop().await;
                    return Err(e.to_string());
                }
                if let Some(ref qzh) = quasar_zap_server {
                    let _ = qzh.tree().ensure_root_initialized().await;
                    let _ = qzh.tree().ensure_system_nodes().await;
                }
                let lease_tls_server = if let Some(lt_addr) = lease_tls_listen {
                    match LeaseTlsServer::serve(Arc::clone(&backend), &lt_addr, lease_tls_cfg).await {
                        Ok(lth) => Some(lth),
                        Err(e) => {
                            if let Some(qz) = quasar_zap_server {
                                qz.stop().await;
                            }
                            server.stop().await;
                            backend.stop().await;
                            return Err(e);
                        }
                    }
                } else {
                    None
                };
                let embedded_kv_resp = if let Some(ekv_addr) = embedded_kv_addr {
                    match EmbeddedKvRespHandle::serve(Arc::clone(&embedded_kv_engine), &ekv_addr)
                        .await
                    {
                        Ok(h) => Some(h),
                        Err(e) => {
                            if let Some(lt) = lease_tls_server {
                                lt.stop().await;
                            }
                            if let Some(qz) = quasar_zap_server {
                                qz.stop().await;
                            }
                            server.stop().await;
                            backend.stop().await;
                            return Err(e);
                        }
                    }
                } else {
                    None
                };
                #[cfg(unix)]
                let unified_storage_unix = if let Some(sock) = zapdb_sock_path {
                    match UnifiedStorageUnixHandle::serve(
                        Arc::clone(&unified_storage),
                        PathBuf::from(sock),
                        NamespaceAcl::allow_all(),
                    )
                    .await
                    {
                        Ok(h) => Some(h),
                        Err(e) => {
                            if let Some(ekv) = embedded_kv_resp {
                                ekv.stop().await;
                            }
                            if let Some(lt) = lease_tls_server {
                                lt.stop().await;
                            }
                            if let Some(qz) = quasar_zap_server {
                                qz.stop().await;
                            }
                            server.stop().await;
                            backend.stop().await;
                            return Err(e);
                        }
                    }
                } else {
                    None
                };
                #[cfg(unix)]
                return Ok((
                    backend,
                    server,
                    quasar_zap_server,
                    lease_tls_server,
                    embedded_kv_resp,
                    unified_storage_unix,
                    endpoint_label,
                    bound_compat_peer,
                ));
                #[cfg(not(unix))]
                Ok((
                    backend,
                    server,
                    quasar_zap_server,
                    lease_tls_server,
                    embedded_kv_resp,
                    endpoint_label,
                    bound_compat_peer,
                ))
            })
            .await
            .map_err(|e| format!("ha boot join: {e}"))
            .and_then(|r| r);

        #[cfg(unix)]
        let (
            backend,
            server,
            quasar_zap_server,
            lease_tls_server,
            embedded_kv_resp,
            unified_storage_unix,
            unified_storage_endpoint,
            bound_compat_peer,
        ) = match boot_res {
            Ok(v) => v,
            Err(msg) => {
                self.peer_rpc_slot.clear();
                *self.quasar_peer_compat_ref.lock().unwrap() = None;
                dedicated_rt
                    .shutdown_off_thread(Duration::from_secs(1))
                    .await;
                *self.last_error.lock().unwrap() = Some(msg.clone());
                *self.mode.lock().unwrap() = "error".into();
                return Err(io::Error::other(msg));
            }
        };
        #[cfg(not(unix))]
        let (
            backend,
            server,
            quasar_zap_server,
            lease_tls_server,
            embedded_kv_resp,
            unified_storage_endpoint,
            bound_compat_peer,
        ) = match boot_res {
            Ok(v) => v,
            Err(msg) => {
                self.peer_rpc_slot.clear();
                *self.quasar_peer_compat_ref.lock().unwrap() = None;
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
        }
        *self.coord_ref.lock().unwrap() = lease_coord.clone();

        let upgrade_cfg = ClusterUpgradeConfig::from_ha(
            self.cfg.node_id.clone(),
            &self.cfg.peers,
            self.cfg.quorum,
        );
        let upgrade_ops = Arc::new(DefaultUpgradeInstallOps::new(
            Arc::clone(&self.system_vm_ref),
            Arc::clone(&self.coord_ref),
        ));
        let upgrade_coord = Some(Arc::new(ClusterUpgradeHandle::start_with_ops(
            upgrade_cfg,
            Arc::clone(&backend),
            &ha_handle,
            upgrade_ops,
        )));
        *self.upgrade_ref.lock().unwrap() = upgrade_coord.clone();

        *self.quasar_zap_ref.lock().unwrap() = quasar_zap_server.as_ref().map(|qz| {
            let m = qz.metrics_fn();
            QuasarZapRef {
                listen_addr: qz.listen_addr,
                extra_listen_addrs: qz.extra_listen_addrs.clone(),
                uds_path: qz.uds_path.clone(),
                tls_enabled: qz.tls_enabled,
                chain_id: qz.chain_id,
                validator_mldsa_pub_key_hex: qz.validator_mldsa_pub_key_hex.clone(),
                tree: Arc::clone(qz.tree()),
                metrics: m,
            }
        });
        *self.quasar_peer_compat_ref.lock().unwrap() = bound_compat_peer;
        *self.lease_tls_ref.lock().unwrap() = lease_tls_server
            .as_ref()
            .map(|lt| (lt.listen_addr, lt.pure_pq, lt.mtls));
        *self.embedded_kv_ref.lock().unwrap() = embedded_kv_resp.as_ref().map(|kv| kv.listen_addr);
        #[cfg(unix)]
        let unified_sock_display = unified_storage_unix
            .as_ref()
            .map(|h| h.socket_path.display().to_string());
        #[cfg(not(unix))]
        let unified_sock_display: Option<String> = None;
        *self.unified_storage_ref.lock().unwrap() =
            Some((unified_storage_endpoint, unified_sock_display));
        *self.backend_ref.lock().unwrap() = Some(Arc::clone(&backend));
        *rt = Some(RunningHa {
            backend,
            server,
            quasar_zap_server,
            lease_tls_server,
            embedded_kv_resp,
            #[cfg(unix)]
            unified_storage_unix,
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

    pub async fn stop_embedded(&self) {
        self.shutdown_flag.store(true, Ordering::SeqCst);
        self.shutdown_notify.notify_waiters();
        self.running_flag.store(false, Ordering::SeqCst);
        *self.backend_ref.lock().unwrap() = None;
        self.peer_rpc_slot.clear();
        *self.quasar_zap_ref.lock().unwrap() = None;
        *self.quasar_peer_compat_ref.lock().unwrap() = None;
        *self.lease_tls_ref.lock().unwrap() = None;
        *self.embedded_kv_ref.lock().unwrap() = None;
        *self.unified_storage_ref.lock().unwrap() = None;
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
                #[cfg(unix)]
                let unified_storage_unix = r.unified_storage_unix.take();
                let embedded_kv_resp = r.embedded_kv_resp.take();
                let lease_tls_server = r.lease_tls_server.take();
                let quasar_zap_server = r.quasar_zap_server.take();
                let server = r.server;
                let backend = r.backend;
                let stop_fut = ha_handle.spawn(async move {
                    #[cfg(unix)]
                    if let Some(us) = unified_storage_unix {
                        let _ = tokio::time::timeout(Duration::from_secs(2), us.stop()).await;
                    }
                    if let Some(ekv) = embedded_kv_resp {
                        let _ = tokio::time::timeout(Duration::from_secs(2), ekv.stop()).await;
                    }
                    if let Some(lt) = lease_tls_server {
                        let _ = tokio::time::timeout(Duration::from_secs(2), lt.stop()).await;
                    }
                    if let Some(qz) = quasar_zap_server {
                        let _ = tokio::time::timeout(Duration::from_secs(2), qz.stop()).await;
                    }
                    let _ = tokio::time::timeout(Duration::from_secs(2), server.stop()).await;
                    let _ = tokio::time::timeout(Duration::from_secs(2), backend.stop()).await;
                });
                let _ = tokio::time::timeout(Duration::from_secs(4), stop_fut).await;
                r.dedicated_rt
                    .shutdown_off_thread(Duration::from_millis(200))
                    .await;
            } else {
                #[cfg(unix)]
                if let Some(us) = r.unified_storage_unix.take() {
                    let _ = tokio::time::timeout(Duration::from_secs(2), us.stop()).await;
                }
                if let Some(ekv) = r.embedded_kv_resp.take() {
                    let _ = tokio::time::timeout(Duration::from_secs(2), ekv.stop()).await;
                }
                if let Some(lt) = r.lease_tls_server.take() {
                    let _ = tokio::time::timeout(Duration::from_secs(2), lt.stop()).await;
                }
                if let Some(qz) = r.quasar_zap_server.take() {
                    let _ = tokio::time::timeout(Duration::from_secs(2), qz.stop()).await;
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

        let coordinator = self.coord_ref.lock().unwrap().clone();
        let (leases_ready, leases) = match coordinator {
            Some(coordinator) => {
                let (ready, decisions) = coordinator.status();
                (ready, Some(decisions))
            }
            None => (self.cfg.coordinator.is_none(), None),
        };

        let quasar_zap = self
                .quasar_zap_ref
                .lock()
                .unwrap()
                .as_ref()
                .map(|qz| {
                    let (last_height, active_watch_subscribers, active_connections) = (qz.metrics)();
                    let opcodes = {
                        let mut ranges = vec!["0x39-0x3D"];
                        if self.peer_rpc_slot.is_attached() {
                            ranges.push("0x50-0x51");
                        }
                        if self.rns_router_slot.is_attached() {
                            ranges.push("0x55-0x56");
                        }
                        if self.chain_rpc_slot.is_attached()
                            || self.sandbox_rpc_slot.is_attached()
                        {
                            ranges.push("0x82-0x83");
                        }
                        ranges.join(",")
                    };
                    let mut qz_json = json!({
                        "running": true,
                        "listen": qz.listen_addr.to_string(),
                        "uds_path": qz.uds_path.as_ref().map(|p| p.display().to_string()),
                        "protocol": "zap",
                        "pure_pq": true,
                        "crypto_suite": CANONICAL_PQ_CRYPTO_SUITE,
                        "kem": CANONICAL_PQ_KEM,
                        "sig": CANONICAL_PQ_SIG,
                        "opcodes": opcodes,
                        "quasar_peer_mux": self.peer_rpc_slot.is_attached(),
                        "chain_rpc_mux": self.chain_rpc_slot.is_attached(),
                        "sandbox_rpc_mux": self.sandbox_rpc_slot.is_attached(),
                        "rns_mesh_mux": self.rns_router_slot.is_attached(),
                        "consensus": "quasar",
                        "tls_mtls": qz.tls_enabled,
                        "chain_id": qz.chain_id,
                        "validator_mldsa_pub_key_hex": qz.validator_mldsa_pub_key_hex,
                        "last_zxid": qz.tree.last_committed_index(),
                        "last_height": last_height,
                        "active_watch_subscribers": active_watch_subscribers,
                        "active_connections": active_connections,
                    });
                    if let Some(compat) = qz.extra_listen_addrs.first() {
                        qz_json["compat_listen"] = json!(compat.to_string());
                    }
                    qz_json
                })
                .unwrap_or(Value::Null);
        let lease_tls = self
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
                .unwrap_or(Value::Null);

        let mut status = json!({
            "ok": native && bstat.ready() && leases_ready,
            "running": native,
            "last_sync_error": bstat.last_sync_error,
            "sync_failures": bstat.sync_failures,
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
            "listen": Value::Null,
            "bootstrap_zap_socket": self.cfg.bootstrap_zap_socket,
            "metrics": (!is_metrics_addr_disabled(&self.cfg.metrics_addr)).then_some(&self.cfg.metrics_addr),
            "quasar_zap_listen": self.cfg.quasar_zap_listen,
            "quasar_zap": quasar_zap,
            "lease_tls_listen": self.cfg.lease_tls_listen,
            "embedded_kv_addr": self.cfg.embedded_kv_addr,
            "embedded_kv": self
                .embedded_kv_ref
                .lock()
                .unwrap()
                .as_ref()
                .map(|addr| {
                    json!({
                        "running": true,
                        "listen": addr.to_string(),
                        "protocol": "resp2/resp3+zap302",
                        "storage_engine": "zapdb-quasar",
                    })
                })
                .unwrap_or(Value::Null),
            "unified_storage": self
                .unified_storage_ref
                .lock()
                .unwrap()
                .as_ref()
                .map(|(endpoint, sock)| {
                    json!({
                        "running": true,
                        "endpoint": endpoint,
                        "unix_socket": sock,
                        "opcodes": "304-308",
                        "namespaces": ["0x01:kv", "0x02:sql", "0x03:datastore", "0x04:ledger"],
                    })
                })
                .unwrap_or(Value::Null),
            "lease_tls": lease_tls,
            "quasar_listen": self.cfg.quasar_listen,
            "quasar_peer_tls_mtls": self.cfg.peer_tls.is_enabled(),
            "peers": self.cfg.peers,
            "quorum": self.cfg.quorum,
            "last_error": self.last_error.lock().unwrap().clone(),
            "leases_ready": leases_ready,
            "leases": leases,
            "latest_anchor": self
                .latest_anchor_cache
                .lock()
                .unwrap()
                .as_ref()
                .map(|a| json!(a))
                .unwrap_or(Value::Null),
        });
        if let Some(compat_peer) = *self.quasar_peer_compat_ref.lock().unwrap() {
            status["quasar_peer_compat_listen"] = json!(compat_peer.to_string());
        }
        status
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
        let latest_anchor = StateLedger::latest_anchor(&backend).await.ok().flatten();
        Response::json(
            200,
            &json!({
                "head": {
                    "height": snap.height,
                    "head_hash": snap.head_hash,
                    "state_root": snap.state_root,
                },
                "state_root": snap.state_root,
                "latest_anchor": latest_anchor,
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
        let backend = self.backend_ref.lock().unwrap().clone();
        if let Some(backend) = backend {
            match StateLedger::anchor_head_if_needed(&backend).await {
                Ok(anchor) => {
                    if let Ok(mut w) = self.latest_anchor_cache.lock() {
                        *w = anchor;
                    }
                }
                Err(e) => {
                    crate::proc::rate_limited_eprintln(
                        "ha.state_ledger.anchor",
                        &format!("hanzod ha ledger catch-up anchor to hanzo.network (36963): {e}"),
                    );
                }
            }
        }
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

    async fn lease_get_response(&self, target: &str) -> Response {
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
            if self.is_standalone_upgrade_host() {
                return Response::json(200, &json!(self.standalone_upgrade.status_snapshot()));
            }
            return Response::error(503, "HA storage backend is not running");
        };
        let cfg = ClusterUpgradeConfig::from_ha(
            self.cfg.node_id.clone(),
            &self.cfg.peers,
            self.cfg.quorum,
        );
        let ops = DefaultUpgradeInstallOps::new(
            Arc::clone(&self.system_vm_ref),
            Arc::clone(&self.coord_ref),
        );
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
            if self.is_standalone_upgrade_host() {
                let (rev, stored) = self.standalone_upgrade.submit_plan(plan);
                self.ledger.record(
                    who,
                    "ha.upgrade.plan",
                    &format!(
                        "standalone=true id={} version={} targets={} vm_targets={} tools={} paused={} cancelled={}",
                        stored.id,
                        stored.version,
                        stored.artifacts.len(),
                        stored.vm_artifacts.len(),
                        stored.tool_artifacts.len(),
                        stored.paused,
                        stored.cancelled
                    ),
                );
                return Response::json(
                    200,
                    &json!({
                        "ok": true,
                        "mod_rev": rev,
                        "plan": stored,
                    }),
                );
            }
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
                "id={} version={} targets={} vm_targets={} tools={} paused={} cancelled={}",
                plan.id,
                plan.version,
                plan.artifacts.len(),
                plan.vm_artifacts.len(),
                plan.tool_artifacts.len(),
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
            if self.is_standalone_upgrade_host() {
                return match self.standalone_upgrade.cancel_plan() {
                    Some(plan) => {
                        self.ledger.record(
                            who,
                            "ha.upgrade.cancel",
                            &format!("standalone=true id={} version={}", plan.id, plan.version),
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
                    None => Response::error(404, "no active cluster upgrade plan"),
                };
            }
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
    use crate::ha::cluster::{parse_quasar_dsn, PeerInfo, QuasarConfig};
    use crate::ha::store::MvccStore;
    use std::collections::HashMap;
    use std::net::TcpListener;

    fn free_addr() -> String {
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        l.local_addr().unwrap().to_string()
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
            let starting = ha.probe_status().await.unwrap();
            assert_eq!(starting, ha.status());
            assert_eq!(starting["running"], false);
            assert_eq!(starting["ok"], false);

            let dsn = format!("quasar://{}?node-id=status-test&sync=false", dir.path().display());
            let backend = QuasarBackend::open(parse_quasar_dsn(&dsn).unwrap()).await.unwrap();
            *ha.backend_ref.lock().unwrap() = Some(Arc::new(backend.clone()));
            let starting = ha.probe_status().await.unwrap();
            assert_eq!(starting, ha.status());
            assert_eq!(starting["running"], false);
            assert_eq!(starting["ok"], false);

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
            let starting = ha.probe_status().await.unwrap();
            assert_eq!(starting, ha.status());
            assert_eq!(starting["running"], false);
            assert_eq!(starting["ok"], false);
            backend.stop().await;
        });
    }

    fn env_of(pairs: &[(&str, &str)]) -> HashMap<String, String> {
        pairs
            .iter()
            .map(|(k, v)| (k.to_string(), v.to_string()))
            .collect()
    }

    /// The canonical Pure-PQ Quasar ZAP settings the three production units carry.
    const LIVE_UNIT_ENV: &[(&str, &str)] = &[
        ("HANZO_HA_ENABLED", "1"),
        ("HANZO_HA_BACKEND", "quasar"),
        ("HANZO_HA_ADAPTER", "zap-only"),
        ("HANZO_HA_QUASAR_ZAP_LISTEN", "0.0.0.0:9999"),
        ("HANZO_HA_METRICS_BIND_ADDRESS", "off"),
        (
            "HANZO_HA_ENDPOINT",
            "quasar:///tmp/quasar-data?node-id=b&advertise=192.0.2.2:9999&peers=a@192.0.2.1:9999,b@192.0.2.2:9999,c@192.0.2.3:9999&quorum=2&heartbeat-interval=500ms&lease-timeout=15s&rpc-timeout=15s&sync=false",
        ),
    ];

    #[test]
    fn a_daemon_with_no_store_setting_opens_no_store() {
        let bare = HashMap::from([("HOME".to_string(), "/h".to_string())]);
        assert!(HaConfig::from_sources(&Value::Null, &bare).disabled);
        assert!(HaConfig::from_sources(&json!({ "ha": {} }), &bare).disabled);
        assert!(HaConfig::from_sources(&json!({ "ha": { "enabled": false } }), &bare).disabled);
        assert!(!HaConfig::from_sources(&json!({ "ha": { "node_id": "a" } }), &bare).disabled);
        let peers = env_of(&[("HANZO_HA_PEERS", "a@192.0.2.1:9999")]);
        assert!(!HaConfig::from_sources(&Value::Null, &peers).disabled);
        assert!(!HaConfig::from_sources(&Value::Null, &env_of(LIVE_UNIT_ENV)).disabled);
    }

    #[test]
    fn retired_kine_and_etcd_adapters_fail_closed() {
        for retired in ["kine", "KINE", "etcd", "ETCD", "grpc"] {
            let env = env_of(&[
                ("HANZO_HA_ENABLED", "1"),
                ("HANZO_HA_ADAPTER", retired),
            ]);
            let cfg = HaConfig::from_sources(&Value::Null, &env);
            let err = cfg
                .config_error
                .unwrap_or_else(|| panic!("HANZO_HA_ADAPTER={retired} must fail closed"));
            assert!(
                err.contains("Pure-PQ Quasar ZAP"),
                "unexpected error for {retired}: {err}"
            );
        }
    }

    #[test]
    fn live_unit_canonical_env_parses_unchanged() {
        let cfg = HaConfig::from_sources(&Value::Null, &env_of(LIVE_UNIT_ENV));
        assert_eq!(cfg.config_error, None);
        assert!(!cfg.disabled);
        assert_eq!(cfg.backend, BackendKind::Quasar);
        assert_eq!(cfg.adapter, "zap-only");
        assert_eq!(cfg.node_id, "b");
        assert_eq!(cfg.quorum, 2);
        assert_eq!(cfg.quasar_zap_listen.as_deref(), Some("0.0.0.0:9999"));
        assert!(cfg.metrics_addr.is_empty());
        assert_eq!(cfg.client_endpoint(), LIVE_UNIT_ENV[5].1);
    }

    #[test]
    fn canonical_env_without_endpoint_derives_quorum() {
        let env = env_of(&[
            ("HANZO_HA_NODE_ID", "b"),
            ("HANZO_HA_PEERS", "a@a.zt,b@b.zt,c@c.zt"),
            ("HANZO_HA_SYNC", "true"),
        ]);
        let cfg = HaConfig::from_sources(&Value::Null, &env);
        assert_eq!(cfg.config_error, None);
        assert_eq!(cfg.node_id, "b");
        assert_eq!(cfg.quorum, 2);
        assert!(cfg.listen_addr.is_empty());
        assert!(
            cfg.quasar_listen.is_empty(),
            "legacy :2380 must NOT be bound by default; got {:?}",
            cfg.quasar_listen
        );
        assert_eq!(cfg.sync_writes, Some(true));
        let ep = cfg.client_endpoint();
        assert!(ep.contains("sync=true"));
        assert!(!ep.contains("2380"));
        let parsed = parse_quasar_dsn(&ep).unwrap();
        assert_eq!(parsed.peer_addr("a").as_deref(), Some("a.zt:9999"));
        assert_eq!(parsed.peer_addr("b").as_deref(), Some("b.zt:9999"));
        assert_eq!(parsed.peer_addr("c").as_deref(), Some("c.zt:9999"));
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
        assert!(cfg.listen_addr.is_empty());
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
            ("HANZO_HA_PEERS", "a@192.0.2.1:9999,b@192.0.2.2:9999,c@192.0.2.3:9999"),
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
            adapter: "native".into(),
            bootstrap_zap_socket: None,
            bootstrap_zap_tls_dir: None,
            node_id: "route-node".into(),
            listen_addr: format!("127.0.0.1:{grpc_port}"),
            metrics_addr: format!("127.0.0.1:{metrics_port}"),
            quasar_zap_listen: None,
            quasar_zap_compat_listen: None,
            quasar_compat_2380: false,
            quasar_zap_uds_path: None,
            quasar_zap_tls: QuasarZapTlsConfig::default(),
            quasar_zap_cluster_seed: None,
            quasar_zap_chain_id: HANZO_NETWORK_CHAIN_ID,
            lease_tls_listen: None,
            lease_tls: QuasarZapTlsConfig::default(),
            lease_token_file: None,
            embedded_kv_addr: None,
            embedded_kv_password: None,
            zapdb_endpoint: None,
            zapdb_sock: None,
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
            adapter: "zap-only".into(),
            bootstrap_zap_socket: None,
            bootstrap_zap_tls_dir: None,
            node_id: "rebind-node".into(),
            listen_addr: format!("127.0.0.1:{grpc_port}"),
            metrics_addr: format!("127.0.0.1:{metrics_port}"),
            quasar_zap_listen: None,
            quasar_zap_compat_listen: None,
            quasar_compat_2380: false,
            quasar_zap_uds_path: None,
            quasar_zap_tls: QuasarZapTlsConfig::default(),
            quasar_zap_cluster_seed: None,
            quasar_zap_chain_id: HANZO_NETWORK_CHAIN_ID,
            lease_tls_listen: None,
            lease_tls: QuasarZapTlsConfig::default(),
            lease_token_file: None,
            embedded_kv_addr: None,
            embedded_kv_password: None,
            zapdb_endpoint: None,
            zapdb_sock: None,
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

        // Immediate rebind on the exact same ports must succeed with SO_REUSEADDR
        let ha2 = Ha::with_config(ledger, make_cfg());
        assert!(ha2.ensure_running().await.unwrap());
        ha2.stop_embedded().await;
    }

    #[tokio::test]
    async fn peer_probes_backoff_exponentially_when_peer_unreachable() {
        use std::sync::atomic::AtomicUsize;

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
        assert!(backend_a.status().has_quorum);

        backend_b.stop().await;
        probe_count.store(0, Ordering::Relaxed);
        tokio::time::sleep(Duration::from_millis(1000)).await;
        assert!(!backend_a.status().has_quorum);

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
            adapter: "zap-only".into(),
            bootstrap_zap_socket: None,
            bootstrap_zap_tls_dir: None,
            node_id: "sigterm-cancel-node".into(),
            listen_addr: format!("127.0.0.1:{gp}"),
            metrics_addr: format!("127.0.0.1:{mp}"),
            quasar_zap_listen: None,
            quasar_zap_compat_listen: None,
            quasar_compat_2380: false,
            quasar_zap_uds_path: None,
            quasar_zap_tls: QuasarZapTlsConfig::default(),
            quasar_zap_cluster_seed: None,
            quasar_zap_chain_id: HANZO_NETWORK_CHAIN_ID,
            lease_tls_listen: None,
            lease_tls: QuasarZapTlsConfig::default(),
            lease_token_file: None,
            embedded_kv_addr: None,
            embedded_kv_password: None,
            zapdb_endpoint: None,
            zapdb_sock: None,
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

    #[test]
    fn retired_keeper_settings_fail_closed_and_name_quasar_zap() {
        let mut legacy_listen = HashMap::new();
        legacy_listen.insert("HANZO_HA_KEEPER_LISTEN".into(), "127.0.0.1:9181".into());
        let cfg = HaConfig::from_sources(&Value::Null, &legacy_listen);
        let err = cfg.config_error.expect("legacy keeper listen must fail closed");
        assert!(err.contains("HANZO_HA_QUASAR_ZAP_LISTEN"), "err={err}");

        let mut legacy_env = HashMap::new();
        legacy_env.insert("HANZO_KEEPER_REQUIRE_TLS".into(), "true".into());
        let cfg2 = HaConfig::from_sources(&Value::Null, &legacy_env);
        assert!(cfg2.config_error.is_some());

        let legacy_json = json!({ "ha": { "keeper_listen": "127.0.0.1:9181" } });
        let cfg3 = HaConfig::from_sources(&legacy_json, &HashMap::new());
        assert!(cfg3.config_error.is_some());

        let mut legacy_port = HashMap::new();
        legacy_port.insert("HANZO_HA_QUASAR_ZAP_LISTEN".into(), "127.0.0.1:9181".into());
        let cfg4 = HaConfig::from_sources(&Value::Null, &legacy_port);
        let err4 = cfg4
            .config_error
            .expect("legacy :9181 port on quasar_zap_listen must fail closed");
        assert!(
            err4.contains(":9181") && err4.contains(":9999"),
            "err={err4}"
        );
    }

    #[tokio::test]
    async fn quasar_zap_defaults_to_9999_and_rejects_retired_ports() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        // 1. Default / bare zap:// / :9999 all normalize cleanly to canonical 0.0.0.0:9999.
        for raw in [
            "default",
            "true",
            "0.0.0.0",
            "zap://0.0.0.0",
            ":9999",
            "0.0.0.0:9999",
        ] {
            let env = env_of(&[
                ("HANZO_HA_NODE_ID", "n1"),
                ("HANZO_HA_ADAPTER", "zap-only"),
                ("HANZO_HA_QUASAR_ZAP_LISTEN", raw),
            ]);
            let cfg = HaConfig::from_sources(&Value::Null, &env);
            assert_eq!(cfg.config_error, None, "raw={raw}");
            assert_eq!(
                cfg.quasar_zap_listen.as_deref(),
                Some("0.0.0.0:9999"),
                "raw={raw}"
            );
        }

        // 2. Retired ports (:9181, :9182, :2379, :2380) fail closed pointing to canonical :9999.
        for raw in [
            "127.0.0.1:9181",
            "0.0.0.0:9182",
            "127.0.0.1:9182",
            ":9182",
            "zap://0.0.0.0:9182",
            "127.0.0.1:2379",
            "0.0.0.0:2380",
            "127.0.0.1:2380",
        ] {
            let env = env_of(&[
                ("HANZO_HA_NODE_ID", "n1"),
                ("HANZO_HA_ADAPTER", "zap-only"),
                ("HANZO_HA_QUASAR_ZAP_LISTEN", raw),
            ]);
            let cfg = HaConfig::from_sources(&Value::Null, &env);
            let err = cfg
                .config_error
                .unwrap_or_else(|| panic!("HANZO_HA_QUASAR_ZAP_LISTEN={raw} must fail closed"));
            assert!(
                err.contains(":9999"),
                "retired port error for {raw} must point to :9999, got: {err}"
            );
        }

        // Retired plaintext peer port :2380 on HANZO_HA_QUASAR_LISTEN also fails closed.
        let legacy_peer_cfg = HaConfig::from_sources(
            &Value::Null,
            &env_of(&[
                ("HANZO_HA_NODE_ID", "n1"),
                ("HANZO_HA_QUASAR_LISTEN", "0.0.0.0:2380"),
            ]),
        );
        assert!(
            legacy_peer_cfg
                .config_error
                .as_deref()
                .is_some_and(|e| e.contains(":2380") && e.contains(":9999")),
            "HANZO_HA_QUASAR_LISTEN=:2380 must fail closed, got: {:?}",
            legacy_peer_cfg.config_error
        );

        // 3. Live Ha::ensure_running binds a single canonical QuasarZapServer listener.
        let dir = tempfile::tempdir().unwrap();
        let p_primary = crate::proc::free_port().unwrap();
        let primary_addr = format!("127.0.0.1:{p_primary}");

        let env = env_of(&[
            ("HANZO_HA_NODE_ID", "hanzod-canon-ha"),
            ("HANZO_HA_ADAPTER", "zap-only"),
            ("HANZO_HA_METRICS_BIND_ADDRESS", "off"),
            ("HANZO_HA_DATA_DIR", &dir.path().display().to_string()),
            ("HANZO_HA_SYNC", "false"),
            ("HANZO_HA_QUASAR_ZAP_LISTEN", &primary_addr),
            ("HANZO_HA_QUASAR_ZAP_CLUSTER_SEED", "canon-ha-seed"),
        ]);
        let cfg = HaConfig::from_sources(&Value::Null, &env);
        assert_eq!(cfg.config_error, None);
        assert_eq!(
            cfg.quasar_zap_listen.as_deref(),
            Some(primary_addr.as_str())
        );

        let ledger = Arc::new(Ledger::open(dir.path().join("ledger.db")));
        let ha = Ha::with_config(ledger, cfg);
        assert_eq!(ha.quasar_zap_port(), p_primary);
        assert!(ha.ensure_running().await.unwrap());

        let st = ha.status();
        assert_eq!(st["quasar_zap"]["listen"], primary_addr);
        assert!(st["quasar_zap"].get("compat_listen").is_none());

        let mut stream = tokio::net::TcpStream::connect(&primary_addr).await.unwrap();
        let cli_hs = crate::ha::quasar_zap::encode_zap_node_id_handshake("canon-probe");
        stream
            .write_all(&(cli_hs.len() as u32).to_le_bytes())
            .await
            .unwrap();
        stream.write_all(&cli_hs).await.unwrap();
        let mut lbuf = [0u8; 4];
        stream.read_exact(&mut lbuf).await.unwrap();
        let peer_len = u32::from_le_bytes(lbuf) as usize;
        let mut peer_buf = vec![0u8; peer_len];
        stream.read_exact(&mut peer_buf).await.unwrap();
        assert_eq!(
            crate::ha::quasar_zap::decode_zap_node_id_handshake(&peer_buf).as_deref(),
            Some("hanzod-canon-ha")
        );

        ha.stop_embedded().await;
    }

    #[tokio::test]
    async fn quasar_zap_runs_without_legacy_keeper_and_fails_closed_on_missing_mtls() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        // 1. Missing Pure-PQ mTLS credentials fail closed in HaConfig & preflight.
        let mut missing_pq_tls = HashMap::new();
        missing_pq_tls.insert("HANZO_HA_QUASAR_ZAP_LISTEN".into(), "127.0.0.1:9999".into());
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
        assert_eq!(cfg.quasar_zap_listen.as_deref(), Some(qz_addr.as_str()));

        let ledger = Arc::new(Ledger::open(dir.path().join("ledger.db")));
        let ha = Ha::with_config(ledger, cfg);
        assert!(ha.ensure_running().await.unwrap());

        let st = ha.status();
        assert_eq!(st["running"], true);
        assert!(st.get("keeper").is_none());
        assert_eq!(st["quasar_zap"]["running"], true);
        assert_eq!(st["quasar_zap"]["protocol"], "zap");
        assert_eq!(st["quasar_zap"]["pure_pq"], true);
        assert_eq!(st["quasar_zap"]["crypto_suite"], CANONICAL_PQ_CRYPTO_SUITE);
        assert_eq!(st["quasar_zap"]["kem"], CANONICAL_PQ_KEM);
        assert_eq!(st["quasar_zap"]["sig"], CANONICAL_PQ_SIG);
        assert_eq!(st["listen"], Value::Null);
        let _unused_grpc = std::net::TcpListener::bind(("127.0.0.1", grpc_port)).unwrap();
        assert!(tokio::net::TcpStream::connect(("127.0.0.1", metrics_port)).await.is_ok());
        assert_eq!(st["quasar_zap"]["rns_mesh_mux"], true);
        assert_eq!(st["quasar_zap"]["quasar_peer_mux"], true);
        assert_eq!(st["quasar_zap"]["opcodes"], "0x39-0x3D,0x50-0x51,0x55-0x56");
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

        // ZAP_TLS_DIR automatically enables Pure-PQ mTLS for BOTH :9999 ZAP and peer dialing.
        let tls_dir = tempfile::tempdir().unwrap();
        std::fs::write(tls_dir.path().join("tls.crt"), b"cert").unwrap();
        std::fs::write(tls_dir.path().join("tls.key"), b"key").unwrap();
        std::fs::write(tls_dir.path().join("ca.crt"), b"ca").unwrap();
        let mut from_dir = HashMap::new();
        from_dir.insert("HANZO_HA_NODE_ID".into(), "dgx".into());
        from_dir.insert("HANZO_HA_QUASAR_ZAP_LISTEN".into(), "0.0.0.0:9999".into());
        from_dir.insert("ZAP_TLS_DIR".into(), tls_dir.path().display().to_string());
        let dir_cfg = HaConfig::from_sources(&Value::Null, &from_dir);
        assert_eq!(dir_cfg.config_error, None);
        assert!(dir_cfg.quasar_zap_tls.is_enabled());
        assert!(dir_cfg.peer_tls.is_enabled());
        assert_eq!(
            dir_cfg.peer_tls.tls.cert_path,
            Some(tls_dir.path().join("tls.crt"))
        );
        assert_eq!(
            dir_cfg.peer_tls.tls.key_path,
            Some(tls_dir.path().join("tls.key"))
        );
        assert_eq!(
            dir_cfg.peer_tls.tls.ca_path,
            Some(tls_dir.path().join("ca.crt"))
        );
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
        zap_no_http.insert("HANZO_HA_QUASAR_ZAP_LISTEN".into(), "127.0.0.1:9999".into());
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
        }
        let st = ha.status();
        assert_eq!(st["running"], true);
        assert_eq!(st["metrics"], Value::Null);
        assert_eq!(st["listen"], Value::Null);
        ha.stop_embedded().await;
    }

    #[test]
    fn ha_runtime_thread_limits_have_defaults_and_bounds() {
        assert_eq!(parse_ha_runtime_thread_limits(None, None), (8, 32));
        assert_eq!(parse_ha_runtime_thread_limits(Some("0"), Some("0")), (1, 1));
        assert_eq!(parse_ha_runtime_thread_limits(Some("6"), Some("12")), (6, 12));
        assert_eq!(parse_ha_runtime_thread_limits(Some("99"), Some("200")), (16, 64));
        assert_eq!(parse_ha_runtime_thread_limits(Some("bad"), Some("")), (8, 32));
    }

    #[test]
    fn hanzo_zap_port_zap_addr_and_legacy_9182_off_configure_sole_9999_bind() {
        // 1. HANZO_ZAP_PORT accepts bare port or host:port, and 0/empty disables it.
        let cfg_port = HaConfig::from_sources(
            &Value::Null,
            &env_of(&[
                ("HANZO_HA_ENABLED", "1"),
                ("HANZO_HA_ADAPTER", "zap-only"),
                ("HANZO_ZAP_PORT", "9999"),
                ("HANZO_QUASAR_LEGACY_9182", "0"),
            ]),
        );
        assert_eq!(cfg_port.config_error, None);
        assert_eq!(cfg_port.quasar_zap_listen.as_deref(), Some("0.0.0.0:9999"));

        // 2. HANZO_QUASAR_LEGACY_9182=0 on the canonical :9999 unit binds sole :9999 cleanly;
        //    HANZO_QUASAR_LEGACY_9182=1 fails closed pointing to :9999.
        let mut post_cutover = env_of(LIVE_UNIT_ENV);
        post_cutover.insert("HANZO_QUASAR_LEGACY_9182".into(), "0".into());
        let sole = HaConfig::from_sources(&Value::Null, &post_cutover);
        assert_eq!(sole.config_error, None);
        assert_eq!(sole.quasar_zap_listen.as_deref(), Some("0.0.0.0:9999"));

        let mut legacy_on = env_of(LIVE_UNIT_ENV);
        legacy_on.insert("HANZO_QUASAR_LEGACY_9182".into(), "1".into());
        let legacy_err = HaConfig::from_sources(&Value::Null, &legacy_on)
            .config_error
            .expect("HANZO_QUASAR_LEGACY_9182=1 must fail closed");
        assert!(legacy_err.contains(":9999"), "err={legacy_err}");

        // 3. hanzod.json `zap_addr` configures primary :9999 cleanly; `0` / empty disables it.
        let json_cfg = HaConfig::from_sources(
            &json!({ "ha": { "zap_addr": "0.0.0.0:9999", "legacy_9182": false } }),
            &HashMap::new(),
        );
        assert_eq!(json_cfg.config_error, None);
        assert_eq!(json_cfg.quasar_zap_listen.as_deref(), Some("0.0.0.0:9999"));

        for off in ["0", "", "off", "false", "none"] {
            let disabled = HaConfig::from_sources(
                &Value::Null,
                &env_of(&[("HANZO_HA_ENABLED", "1"), ("HANZO_ZAP_PORT", off)]),
            );
            assert_eq!(disabled.quasar_zap_listen, None, "HANZO_ZAP_PORT={off:?}");
        }
    }

    #[test]
    fn compat_9182_is_opt_in_only_and_default_remains_sole_9999() {
        // Default (unset or disabled) binds ONLY :9999 with zero :9182 compat listener.
        let unset_cfg = HaConfig::from_sources(&Value::Null, &env_of(LIVE_UNIT_ENV));
        assert_eq!(unset_cfg.config_error, None);
        assert_eq!(unset_cfg.quasar_zap_listen.as_deref(), Some("0.0.0.0:9999"));
        assert_eq!(unset_cfg.quasar_zap_compat_listen, None);

        for off in ["0", "false", "off", "no"] {
            let mut env = env_of(LIVE_UNIT_ENV);
            env.insert("HANZO_QUASAR_COMPAT_9182".into(), off.into());
            let cfg = HaConfig::from_sources(&Value::Null, &env);
            assert_eq!(cfg.config_error, None);
            assert_eq!(cfg.quasar_zap_listen.as_deref(), Some("0.0.0.0:9999"));
            assert_eq!(cfg.quasar_zap_compat_listen, None);
        }

        // Opt-in HANZO_QUASAR_COMPAT_9182=1 binds :9182 compat alongside canonical :9999.
        let mut compat_env = env_of(LIVE_UNIT_ENV);
        compat_env.insert("HANZO_QUASAR_COMPAT_9182".into(), "1".into());
        let compat_cfg = HaConfig::from_sources(&Value::Null, &compat_env);
        assert_eq!(compat_cfg.config_error, None);
        assert_eq!(
            compat_cfg.quasar_zap_listen.as_deref(),
            Some("0.0.0.0:9999")
        );
        assert_eq!(
            compat_cfg.quasar_zap_compat_listen.as_deref(),
            Some("0.0.0.0:9182")
        );

        // Retired HANZO_QUASAR_LEGACY_9182=1 continues to fail closed.
        let mut legacy_env = env_of(LIVE_UNIT_ENV);
        legacy_env.insert("HANZO_QUASAR_LEGACY_9182".into(), "1".into());
        assert!(HaConfig::from_sources(&Value::Null, &legacy_env)
            .config_error
            .is_some());
    }

    #[test]
    fn compat_2380_is_opt_in_only_and_default_fails_closed() {
        let legacy_endpoint = "quasar:///tmp/quasar-data?node-id=evo&listen=0.0.0.0:2380&advertise=10.0.0.57:2380&peers=dgx@10.0.0.19:2380,evo@10.0.0.57:2380,van@10.0.0.235:2380&quorum=2&heartbeat-interval=500ms&lease-timeout=30s&rpc-timeout=20s&sync=true";
        let base_legacy = &[
            ("HANZO_HA_ENABLED", "1"),
            ("HANZO_HA_BACKEND", "quasar"),
            ("HANZO_HA_ADAPTER", "zap-only"),
            ("HANZO_HA_QUASAR_ZAP_LISTEN", "0.0.0.0:9999"),
            ("HANZO_HA_METRICS_BIND_ADDRESS", "off"),
            ("HANZO_HA_ENDPOINT", legacy_endpoint),
        ];

        // Default (unset or disabled) fails closed on :2380 in HANZO_HA_ENDPOINT / HANZO_HA_QUASAR_LISTEN.
        let unset_cfg = HaConfig::from_sources(&Value::Null, &env_of(base_legacy));
        assert!(!unset_cfg.quasar_compat_2380);
        let unset_err = unset_cfg
            .config_error
            .expect("unset HANZO_QUASAR_COMPAT_2380 must fail closed on :2380 DSN");
        assert!(unset_err.contains(":2380") && unset_err.contains(":9999"), "{unset_err}");

        for off in ["0", "false", "off", "no"] {
            let mut env = env_of(base_legacy);
            env.insert("HANZO_QUASAR_COMPAT_2380".into(), off.into());
            let cfg = HaConfig::from_sources(&Value::Null, &env);
            assert!(!cfg.quasar_compat_2380);
            assert!(cfg.config_error.is_some(), "off={off:?} must fail closed on :2380");
        }

        // Opt-in HANZO_QUASAR_COMPAT_2380=1 accepts the transitional :2380 DSN and :9182 compat.
        let mut compat_env = env_of(base_legacy);
        compat_env.insert("HANZO_QUASAR_COMPAT_2380".into(), "1".into());
        compat_env.insert("HANZO_QUASAR_COMPAT_9182".into(), "1".into());
        let compat_cfg = HaConfig::from_sources(&Value::Null, &compat_env);
        assert_eq!(compat_cfg.config_error, None);
        assert!(compat_cfg.quasar_compat_2380);
        assert_eq!(compat_cfg.quasar_zap_listen.as_deref(), Some("0.0.0.0:9999"));
        assert_eq!(compat_cfg.quasar_zap_compat_listen.as_deref(), Some("0.0.0.0:9182"));
        assert_eq!(compat_cfg.quasar_listen, "0.0.0.0:2380");

        // Even with HANZO_QUASAR_COMPAT_2380=1, client ZAP listener on :2380 MUST fail closed.
        let mut bad_zap = compat_env;
        bad_zap.insert("HANZO_HA_QUASAR_ZAP_LISTEN".into(), "0.0.0.0:2380".into());
        assert!(HaConfig::from_sources(&Value::Null, &bad_zap)
            .config_error
            .is_some());
    }

    #[tokio::test]
    async fn compat_2380_opt_in_dual_binds_pure_pq_mtls_peer_and_9999_zap_with_shared_quorum() {
        use crate::ha::cluster::{PeerInfo, QuasarConfig};
        use crate::ha::zap::{read_frame_async, write_frame_async, ZapFrame, MSG_READ_INDEX_REQ, MSG_READ_INDEX_RESP};
        use tokio::io::AsyncWriteExt;

        let pki = crate::ha::quasar_zap::tests::generate_ephemeral_pure_pq_pki("compat-pq-2380");
        let pki_dir = tempfile::tempdir().unwrap();
        std::fs::write(pki_dir.path().join("tls.crt"), &pki.server_cert_pem).unwrap();
        std::fs::write(pki_dir.path().join("tls.key"), &pki.server_key_pem).unwrap();
        std::fs::write(pki_dir.path().join("ca.crt"), &pki.ca_cert_pem).unwrap();

        let dir_a = tempfile::tempdir().unwrap();
        let dir_b = tempfile::tempdir().unwrap();
        let port_a = crate::proc::free_port().unwrap();
        let port_b = crate::proc::free_port().unwrap();
        let addr_a_zap = format!("127.0.0.1:{port_a}");
        let addr_b_peer = format!("127.0.0.1:{port_b}");

        let tls_cfg = QuasarZapTlsConfig {
            enabled: true,
            require_client_cert: true,
            cert_pem: Some(pki.server_cert_pem.clone()),
            key_pem: Some(pki.server_key_pem.clone()),
            ca_pem: Some(pki.ca_cert_pem.clone()),
            ..Default::default()
        };
        let peer_tls_b = QuasarPeerTlsConfig {
            tls: tls_cfg.clone(),
            server_name: Some("localhost".into()),
        };

        // Node B models an un-upgraded 0.6.24 peer speaking Pure-PQ mTLS to Node A on :2380.
        let b_node = QuasarBackend::open(QuasarConfig {
            data_dir: dir_b.path().to_path_buf(),
            node_id: "dgx".into(),
            listen_addr: addr_b_peer.clone(),
            advertise_addr: addr_b_peer.clone(),
            peers: vec![
                PeerInfo {
                    id: "evo".into(),
                    addr: "127.0.0.1:2380".into(),
                },
                PeerInfo {
                    id: "dgx".into(),
                    addr: addr_b_peer.clone(),
                },
            ],
            quorum: 2,
            heartbeat_interval: Duration::from_millis(80),
            lease_timeout: Duration::from_millis(800),
            rpc_timeout: Duration::from_secs(3),
            sync_writes: true,
            bft: None,
            peer_tls: Some(peer_tls_b),
        })
        .await
        .expect("open simulated legacy peer");

        // Phase A Step 1: Node A keeps existing :2380 DSN alongside :9999 ZAP + COMPAT_2380=1.
        let step1_dsn = format!(
            "quasar://{}?node-id=evo&listen=127.0.0.1:2380&advertise=127.0.0.1:2380&peers=evo@127.0.0.1:2380,dgx@{}&quorum=2&heartbeat-interval=80ms&lease-timeout=800ms&rpc-timeout=3s&sync=true",
            dir_a.path().display(),
            addr_b_peer
        );
        let mk_a = |dsn: &str| {
            let env = env_of(&[
                ("HANZO_HA_ENABLED", "1"),
                ("HANZO_HA_BACKEND", "quasar"),
                ("HANZO_HA_ADAPTER", "zap-only"),
                ("HANZO_HA_METRICS_BIND_ADDRESS", "off"),
                ("HANZO_HA_DATA_DIR", &dir_a.path().display().to_string()),
                ("HANZO_HA_QUASAR_ZAP_LISTEN", &addr_a_zap),
                ("HANZO_HA_QUASAR_ZAP_TLS_DIR", &pki_dir.path().display().to_string()),
                ("HANZO_HA_QUASAR_ZAP_CLUSTER_SEED", "compat-2380-seed"),
                ("HANZO_HA_PEER_REQUIRE_TLS", "1"),
                ("HANZO_HA_PEER_TLS_SERVER_NAME", "localhost"),
                ("HANZO_QUASAR_COMPAT_2380", "1"),
                ("HANZO_HA_ENDPOINT", dsn),
            ]);
            let cfg = HaConfig::from_sources(&Value::Null, &env);
            assert_eq!(cfg.config_error, None);
            let ledger = Arc::new(Ledger::open(dir_a.path().join("ledger.db")));
            Ha::with_config(ledger, cfg)
        };

        let ha1 = mk_a(&step1_dsn);
        assert!(ha1.ensure_running().await.unwrap());
        let st1 = ha1.status();
        assert_eq!(st1["quasar_zap"]["listen"], addr_a_zap);
        assert_eq!(st1["quasar_peer_compat_listen"], "127.0.0.1:2380");

        let deadline = std::time::Instant::now() + Duration::from_secs(8);
        while std::time::Instant::now() < deadline {
            if b_node.status().has_quorum && ha1.status()["has_quorum"] == true {
                break;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        assert!(b_node.status().has_quorum, "Node B must reach quorum over :2380");
        assert_eq!(ha1.status()["has_quorum"], true, "Node A must reach quorum over :2380");

        // Replicated write from Node B (:2380 peer) lands in Node A's shared QuasarBackend.
        let rev = b_node
            .create("/compat/2380/phase-a", b"zero-downtime".to_vec(), 0)
            .await
            .expect("replicated create via :2380 compat listener");
        assert!(rev > 0);
        let a_backend = ha1.backend_ref.lock().unwrap().clone().unwrap();
        let (_, got_a) = a_backend.get("/compat/2380/phase-a", 0, false).await.unwrap();
        assert_eq!(got_a.expect("replicated value on Node A").value, b"zero-downtime");

        // Node A simultaneously answers multiplexed Pure-PQ mTLS peer consensus on :9999.
        let connector = crate::ha::quasar_zap::build_pure_pq_client_connector(&tls_cfg).unwrap();
        let sni = rustls_pki_types::ServerName::try_from("localhost").unwrap();
        let mut zap_peer = connector
            .connect(sni, tokio::net::TcpStream::connect(&addr_a_zap).await.unwrap())
            .await
            .expect("Pure-PQ mTLS connect to :9999");
        write_frame_async(
            &mut zap_peer,
            &ZapFrame {
                msg_type: MSG_READ_INDEX_REQ,
                flags: 0,
                req_id: 2380,
                payload: Vec::new(),
            },
        )
        .await
        .unwrap();
        let (resp, _) = read_frame_async(&mut zap_peer).await.unwrap().unwrap();
        assert_eq!(resp.msg_type, MSG_READ_INDEX_RESP);
        assert_eq!(resp.req_id, 2380);
        drop(zap_peer);

        // Plaintext connection to :2380 MUST be rejected fail-closed when Pure-PQ mTLS is enabled.
        let mut plain_2380 = tokio::net::TcpStream::connect("127.0.0.1:2380").await.unwrap();
        let _ = write_frame_async(
            &mut plain_2380,
            &ZapFrame {
                msg_type: MSG_READ_INDEX_REQ,
                flags: 0,
                req_id: 99,
                payload: Vec::new(),
            },
        )
        .await;
        let plain_resp =
            tokio::time::timeout(Duration::from_secs(2), read_frame_async(&mut plain_2380)).await;
        assert!(
            !matches!(plain_resp, Ok(Ok(Some(_)))),
            "plaintext frame to :2380 compat listener must be rejected fail-closed, got: {plain_resp:?}"
        );
        let _ = plain_2380.shutdown().await;
        ha1.stop_embedded().await;

        // Phase A Step 2: listen= removed and peers migrated toward :9999 while COMPAT_2380=1
        // keeps :2380 bound so remaining peers dialing :2380 stay in consensus without a blip.
        let step2_dsn = format!(
            "quasar://{}?node-id=evo&peers=evo@{},dgx@{}&quorum=2&heartbeat-interval=80ms&lease-timeout=800ms&rpc-timeout=3s&sync=true",
            dir_a.path().display(),
            addr_a_zap,
            addr_b_peer
        );
        let ha2 = mk_a(&step2_dsn);
        assert!(ha2.ensure_running().await.unwrap());
        let st2 = ha2.status();
        assert_eq!(st2["quasar_zap"]["listen"], addr_a_zap);
        assert_eq!(st2["quasar_peer_compat_listen"], "127.0.0.1:2380");

        let rev2 = b_node
            .create("/compat/2380/step-2", b"still-connected".to_vec(), 0)
            .await
            .expect("replicated create during Step 2 while :2380 compat remains active");
        assert!(rev2 > rev);

        ha2.stop_embedded().await;
        b_node.stop().await;
    }
}
