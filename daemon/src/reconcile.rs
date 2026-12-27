// Copyright (C) 2026, Hanzo AI, Inc. All rights reserved.
// SPDX-License-Identifier: BSD-3-Clause-Eco

//! `/v1/reconcile`: Native Universe orchestrator inside `hanzod`.
//!
//! Converges three planes from a Universe checkout (`universe.yaml`):
//! 1. `operator_crds` — applies declared CRDs/manifests or runs `operator install --crds-only`.
//! 2. `helm_charts` — renders `charts[]` via `helm template` and applies via `kubectl apply --server-side`.
//! 3. `terraform` — fail-closed; skipped unless `HANZO_RECONCILE_TERRAFORM=1`.

use crate::ledger::Ledger;
use crate::paths;
use crate::proc;
use crate::table::{Fut, Reply, Subsystem};
use crate::zap::{Request, Response};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::io;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::{Arc, Mutex as StdMutex};
use std::time::{SystemTime, UNIX_EPOCH};
use tokio::io::AsyncWriteExt;
use tokio::sync::Mutex;

pub const DEFAULT_UNIVERSE_REPO: &str = "https://github.com/hanzoai/universe";
pub const DEFAULT_UNIVERSE_REF: &str = "main";
pub const DEFAULT_UNIVERSE_ENV: &str = "local";
pub const DEFAULT_INTERVAL_SECS: u64 = 300;
const FIELD_MANAGER: &str = "hanzod-reconciler";

fn now_unix() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0)
}

fn env_or(name: &str, default: &str) -> String {
    std::env::var(name).ok().map(|s| s.trim().to_string()).filter(|s| !s.is_empty()).unwrap_or_else(|| default.into())
}

/// Classify a Universe source as `"local"`, `"saas"`, or `"oss"`.
pub fn classify_edition(repo: &str) -> &'static str {
    let trimmed = repo.trim();
    if is_local_repo(trimmed) { return "local"; }
    let lower = trimmed.to_ascii_lowercase();
    if lower.contains("hanzo-inc/universe") || lower.contains("hanzo-inc/") { "saas" } else { "oss" }
}

fn is_local_repo(repo: &str) -> bool {
    if repo.is_empty() { return false; }
    let b = repo.as_bytes();
    let win_drive = b.len() >= 3 && b[0].is_ascii_alphabetic() && b[1] == b':' && (b[2] == b'\\' || b[2] == b'/');
    repo.starts_with("file://") || repo.starts_with('/') || repo.starts_with("./") || repo.starts_with("../")
        || repo.starts_with("~/") || win_drive
        || !(repo.starts_with("http://") || repo.starts_with("https://") || repo.starts_with("ssh://") || repo.starts_with("git@"))
}

/// Fail-closed gate for the Terraform plane: returns `true` ONLY when value is `"1"`.
pub fn terraform_enabled_from_val(val: Option<&str>) -> bool {
    matches!(val.map(str::trim), Some("1"))
}

pub fn terraform_enabled() -> bool {
    terraform_enabled_from_val(std::env::var("HANZO_RECONCILE_TERRAFORM").ok().as_deref())
}

pub const DEFAULT_CHAIN_OPS_URL: &str = "http://127.0.0.1:2381/chain/ops";

fn default_git_ref() -> String { DEFAULT_UNIVERSE_REF.into() }
fn default_env() -> String { DEFAULT_UNIVERSE_ENV.into() }
fn default_true() -> bool { true }
fn default_chain_ops_url() -> String {
    env_or("HANZO_HA_CHAIN_URL", DEFAULT_CHAIN_OPS_URL)
}

/// One declared Universe managed by `hanzod` in a multi-universe sovereign cluster.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct UniverseTarget {
    pub id: String,
    pub repo: String,
    #[serde(default = "default_git_ref", alias = "ref")]
    pub git_ref: String,
    #[serde(default = "default_env")]
    pub env: String,
    #[serde(default = "default_true")]
    pub enabled: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target_node: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub namespaces: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub services: Vec<String>,
}

/// Canonical 4-universe sovereign LAN topology:
/// - `hanzo-inc/universe` (live local production Cloud + KMS/MPC + SQL/KV/Datastore/Ingress/Gateway + Hanzo chains)
/// - `luxfi/universe` (live Lux chains, `api.lux.network`, `bridge.lux.network` pinned to `van`)
/// - `zooai/universe` (live Zoo mainnet/testnet/devnet pinned to `van`)
/// - `hanzoai/universe` (OSS reference edition, disabled in live production)
pub fn default_sovereign_universes() -> Vec<UniverseTarget> {
    vec![
        UniverseTarget {
            id: "hanzo-inc".into(),
            repo: "https://github.com/hanzo-inc/universe".into(),
            git_ref: "main".into(),
            env: "production".into(),
            enabled: true,
            target_node: None,
            namespaces: vec![
                "hanzo".into(), "hanzo-mainnet".into(), "hanzo-testnet".into(),
                "hanzo-devnet".into(), "hanzo-mpc".into(), "hanzo-cd".into(),
            ],
            services: vec![
                "sql".into(), "kv".into(), "datastore".into(), "cloud".into(),
                "ingress".into(), "gateway".into(), "kms".into(), "mpc".into(), "k3s".into(),
            ],
        },
        UniverseTarget {
            id: "luxfi".into(),
            repo: "https://github.com/luxfi/universe".into(),
            git_ref: "main".into(),
            env: "production".into(),
            enabled: true,
            target_node: Some("van".into()),
            namespaces: vec!["lux-mainnet".into(), "lux-testnet".into()],
            services: vec![
                "luxd".into(), "api.lux.network".into(), "bridge.lux.network".into(),
                "exchange-api".into(), "explorer".into(), "safe".into(),
            ],
        },
        UniverseTarget {
            id: "zooai".into(),
            repo: "https://github.com/zooai/universe".into(),
            git_ref: "main".into(),
            env: "production".into(),
            enabled: true,
            target_node: Some("van".into()),
            namespaces: vec!["zoo-mainnet".into(), "zoo-testnet".into(), "zoo-devnet".into()],
            services: vec!["zood".into(), "zoo-mainnet".into(), "zoo-testnet".into(), "zoo-devnet".into()],
        },
        UniverseTarget {
            id: "hanzoai-oss".into(),
            repo: DEFAULT_UNIVERSE_REPO.into(),
            git_ref: "main".into(),
            env: "local".into(),
            enabled: false,
            target_node: None,
            namespaces: vec!["hanzo".into()],
            services: vec!["cloud".into()],
        },
    ]
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct UniverseConfig {
    pub repo: String,
    pub git_ref: String,
    pub env: String,
    pub auto_reconcile: bool,
    pub interval_secs: u64,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub universes: Vec<UniverseTarget>,
    #[serde(default = "default_chain_ops_url", skip_serializing_if = "String::is_empty")]
    pub chain_ops_url: String,
}

impl Default for UniverseConfig {
    fn default() -> Self {
        Self {
            repo: DEFAULT_UNIVERSE_REPO.into(), git_ref: DEFAULT_UNIVERSE_REF.into(),
            env: DEFAULT_UNIVERSE_ENV.into(), auto_reconcile: false, interval_secs: DEFAULT_INTERVAL_SECS,
            universes: Vec::new(), chain_ops_url: default_chain_ops_url(),
        }
    }
}

impl UniverseConfig {
    pub fn config_path() -> PathBuf { paths::data().join("universe.json") }

    pub fn from_env() -> Self {
        let auto_reconcile = std::env::var("HANZO_RECONCILE_AUTO").ok().is_some_and(|v| matches!(v.trim(), "1" | "true" | "yes"));
        let interval_secs = std::env::var("HANZO_RECONCILE_INTERVAL_SECS").ok()
            .and_then(|v| v.trim().parse::<u64>().ok()).map(|s| s.max(15)).unwrap_or(DEFAULT_INTERVAL_SECS);
        let sovereign = std::env::var("HANZO_SOVEREIGN_UNIVERSES").ok()
            .is_some_and(|v| matches!(v.trim(), "1" | "true" | "yes"));
        Self {
            repo: env_or("HANZO_UNIVERSE", DEFAULT_UNIVERSE_REPO),
            git_ref: env_or("HANZO_UNIVERSE_REF", DEFAULT_UNIVERSE_REF),
            env: env_or("HANZO_UNIVERSE_ENV", DEFAULT_UNIVERSE_ENV),
            auto_reconcile, interval_secs,
            universes: if sovereign { default_sovereign_universes() } else { Vec::new() },
            chain_ops_url: default_chain_ops_url(),
        }
    }

    pub fn effective_universes(&self) -> Vec<UniverseTarget> {
        if !self.universes.is_empty() {
            return self.universes.clone();
        }
        vec![UniverseTarget {
            id: "primary".into(),
            repo: self.repo.clone(),
            git_ref: self.git_ref.clone(),
            env: self.env.clone(),
            enabled: true,
            target_node: None,
            namespaces: Vec::new(),
            services: Vec::new(),
        }]
    }

    pub fn load_from_path(path: &Path) -> Self {
        std::fs::read(path).ok().and_then(|b| serde_json::from_slice(&b).ok()).unwrap_or_else(Self::from_env)
    }

    pub fn save_to_path(&self, path: &Path) -> io::Result<()> {
        if let Some(parent) = path.parent() { std::fs::create_dir_all(parent)?; }
        std::fs::write(path, serde_json::to_vec_pretty(self).map_err(io::Error::other)?)
    }
}

#[derive(Debug, Clone, Deserialize, Default)]
pub struct UniverseConfigPatch {
    pub repo: Option<String>,
    #[serde(alias = "ref")]
    pub git_ref: Option<String>,
    pub env: Option<String>,
    pub auto_reconcile: Option<bool>,
    pub interval_secs: Option<u64>,
    pub universes: Option<Vec<UniverseTarget>>,
    pub chain_ops_url: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default, PartialEq)]
pub struct UniverseManifest {
    #[serde(default)] pub edition: Option<String>,
    #[serde(default)] pub operator: OperatorManifest,
    #[serde(default)] pub charts: Vec<ChartEntry>,
    #[serde(default)] pub terraform: Option<TerraformManifest>,
    #[serde(default)] pub e2e: Option<E2eManifest>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default, PartialEq, Eq)]
pub struct E2eManifest {
    #[serde(default)] pub script: Option<String>,
    #[serde(default)] pub command: Vec<String>,
}

#[derive(Debug, Clone, Deserialize, Default)]
pub struct E2eRequest {
    #[serde(default)] pub env: Option<String>,
    #[serde(default)] pub vars: BTreeMap<String, String>,
}

/// Build target-scoped environment variables for `POST /v1/reconcile/e2e`
/// (`local` vs `staging` vs `prod`), merged with caller overrides.
pub fn build_e2e_env(target_env: &str, overrides: &BTreeMap<String, String>) -> BTreeMap<String, String> {
    let norm = target_env.trim().to_ascii_lowercase();
    let mut env = BTreeMap::new();
    match norm.as_str() {
        "prod" | "production" => {
            env.insert("E2E_ENV".into(), "prod".into());
            env.insert("E2E_CLOUD_URL".into(), "https://api.hanzo.ai".into());
            env.insert("E2E_APP_URL".into(), "https://hanzo.app".into());
            env.insert("E2E_PLATFORM_URL".into(), "https://platform.hanzo.ai".into());
            env.insert("E2E_IAM_URL".into(), "https://hanzo.ai".into());
            env.insert("E2E_HANZOD_URL".into(), "http://127.0.0.1:3690".into());
        }
        "staging" | "testnet" => {
            env.insert("E2E_ENV".into(), "staging".into());
            env.insert("E2E_CLOUD_URL".into(), "https://api-test.hanzo.ai".into());
            env.insert("E2E_APP_URL".into(), "https://test.hanzo.ai".into());
            env.insert("E2E_PLATFORM_URL".into(), "https://platform-test.hanzo.ai".into());
            env.insert("E2E_IAM_URL".into(), "https://test.hanzo.ai".into());
            env.insert("E2E_HANZOD_URL".into(), "http://127.0.0.1:3690".into());
        }
        _ => {
            env.insert("E2E_ENV".into(), "local".into());
            env.insert("E2E_LOCAL_STACK".into(), "1".into());
            env.insert("E2E_CLOUD_URL".into(), "http://127.0.0.1:8000".into());
            env.insert("E2E_APP_URL".into(), "http://127.0.0.1:3000".into());
            env.insert("E2E_PLATFORM_URL".into(), "http://127.0.0.1:4000".into());
            env.insert("E2E_IAM_URL".into(), "http://127.0.0.1:8000".into());
            env.insert("E2E_HANZOD_URL".into(), "http://127.0.0.1:3690".into());
        }
    }
    for (k, v) in overrides {
        if !k.trim().is_empty() {
            env.insert(k.trim().to_string(), v.clone());
        }
    }
    env
}

#[derive(Debug, Clone, Serialize, Deserialize, Default, PartialEq, Eq)]
pub struct OperatorManifest {
    #[serde(default)] pub crds: Vec<String>,
    #[serde(default)] pub manifests: Vec<String>,
    #[serde(default)] pub namespace: Option<String>,
    #[serde(default)] pub api_group: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default, PartialEq, Eq)]
pub struct ChartEntry {
    pub name: String,
    pub chart: String,
    #[serde(default)] pub version: Option<String>,
    #[serde(default)] pub namespace: Option<String>,
    #[serde(default)] pub values_files: Vec<String>,
    #[serde(default)] pub envs: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default, PartialEq, Eq)]
pub struct TerraformManifest {
    pub dir: String,
    #[serde(default)] pub workspace: Option<String>,
    #[serde(default)] pub var_files: Vec<String>,
}

pub fn parse_universe_manifest(yaml: &str) -> Result<UniverseManifest, String> {
    serde_yaml::from_str::<UniverseManifest>(yaml).map_err(|e| format!("invalid universe.yaml: {e}"))
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ChartPlan {
    pub release: String,
    pub namespace: String,
    pub helm_args: Vec<String>,
    pub kubectl_args: Vec<String>,
}

pub fn build_chart_plan(entry: &ChartEntry, checkout_dir: &Path, env: &str, kubeconfig: Option<&Path>) -> ChartPlan {
    let namespace = entry.namespace.as_deref().filter(|s| !s.trim().is_empty()).unwrap_or("hanzo").to_string();
    let chart_arg = if entry.chart.starts_with("oci://") {
        entry.chart.clone()
    } else {
        checkout_dir.join(&entry.chart).to_string_lossy().into_owned()
    };
    let mut helm_args = vec!["template".into(), entry.name.clone(), chart_arg, "--namespace".into(), namespace.clone()];
    if let Some(ver) = entry.version.as_deref().filter(|s| !s.trim().is_empty()) {
        helm_args.extend(["--version".into(), ver.to_string()]);
    }
    helm_args.push("--include-crds".into());
    for vf in &entry.values_files {
        let expanded = vf.replace("{env}", env);
        let p = Path::new(&expanded);
        let resolved = if p.is_absolute() { p.to_path_buf() } else { checkout_dir.join(p) };
        helm_args.extend(["-f".into(), resolved.to_string_lossy().into_owned()]);
    }
    let mut kubectl_args: Vec<String> = kubeconfig
        .map(|kc| vec!["--kubeconfig".into(), kc.to_string_lossy().into_owned()])
        .unwrap_or_default();
    kubectl_args.extend([
        "apply".into(), "--server-side".into(), "--force-conflicts".into(),
        "--field-manager".into(), FIELD_MANAGER.into(), "-n".into(), namespace.clone(), "-f".into(), "-".into(),
    ]);
    ChartPlan { release: entry.name.clone(), namespace, helm_args, kubectl_args }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct PlaneStatus { pub state: String, pub detail: String, pub count: usize }

impl PlaneStatus {
    fn of(s: &str, d: impl Into<String>, n: usize) -> Self { Self { state: s.into(), detail: d.into(), count: n } }
    fn idle() -> Self { Self::of("idle", "not yet reconciled", 0) }
    fn skipped(d: impl Into<String>) -> Self { Self::of("skipped", d, 0) }
    fn applied(d: impl Into<String>, n: usize) -> Self { Self::of("applied", d, n) }
    fn error(d: impl Into<String>, n: usize) -> Self { Self::of("error", d, n) }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ChainOpReceipt {
    #[serde(default)] pub id: String,
    #[serde(default, rename = "receiptHash")] pub receipt_hash: String,
    #[serde(default, rename = "stateHash")] pub state_hash: String,
    #[serde(default, rename = "kineRevision")] pub kine_revision: i64,
    #[serde(default, rename = "quasarTerm")] pub quasar_term: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ReconcileState {
    pub revision: Option<String>,
    pub operator_crds: PlaneStatus,
    pub helm_charts: PlaneStatus,
    pub terraform: PlaneStatus,
    pub last_reconcile_unix: Option<u64>,
    pub last_error: Option<String>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub universes: BTreeMap<String, UniverseReconcileResult>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_chain_receipt: Option<ChainOpReceipt>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UniverseReconcileResult {
    pub id: String,
    pub repo: String,
    pub edition: String,
    pub env: String,
    pub enabled: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target_node: Option<String>,
    pub revision: Option<String>,
    pub operator_crds: PlaneStatus,
    pub helm_charts: PlaneStatus,
    pub terraform: PlaneStatus,
    pub last_reconcile_unix: Option<u64>,
    pub last_error: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub chain_receipt: Option<ChainOpReceipt>,
}

impl Default for ReconcileState {
    fn default() -> Self {
        Self {
            revision: None,
            operator_crds: PlaneStatus::idle(),
            helm_charts: PlaneStatus::idle(),
            terraform: PlaneStatus::skipped("gated: set HANZO_RECONCILE_TERRAFORM=1 to enable"),
            last_reconcile_unix: None,
            last_error: None,
            universes: BTreeMap::new(),
            last_chain_receipt: None,
        }
    }
}

/// Commit a cloud/universe orchestration operation to Quasar+ZAP kine's
/// hash-chained `POST /chain/ops` ledger. Returns `None` gracefully if kine's
/// chain endpoint is unreachable (e.g. standalone laptop dev).
pub fn commit_chain_op(
    url: &str,
    org: &str,
    actor: &str,
    action: &str,
    path: &str,
    status: i32,
    state_key: &str,
    state_value: &str,
) -> Option<ChainOpReceipt> {
    let trimmed = url.trim();
    if trimmed.is_empty() {
        return None;
    }
    let body = json!({
        "kind": "cloud.op",
        "org": org,
        "actor": actor,
        "action": action,
        "method": "POST",
        "path": path,
        "status": status,
        "stateKey": state_key,
        "stateValue": state_value,
    });
    let resp = crate::zap_client::shared_http_agent()
        .post(trimmed)
        .timeout(std::time::Duration::from_secs(2))
        .set("Content-Type", "application/json")
        .send_json(body)
        .ok()?;
    let val: Value = resp.into_json().ok()?;
    let receipt_val = val.get("receipt").cloned().unwrap_or(val);
    serde_json::from_value::<ChainOpReceipt>(receipt_val).ok()
}

pub struct UniverseReconciler {
    ledger: Arc<Ledger>,
    config_path: PathBuf,
    config: StdMutex<UniverseConfig>,
    state: StdMutex<ReconcileState>,
    run_lock: Mutex<()>,
}

impl UniverseReconciler {
    pub fn new(ledger: Arc<Ledger>) -> Arc<Self> {
        let config_path = UniverseConfig::config_path();
        let cfg = UniverseConfig::load_from_path(&config_path);
        Arc::new(Self {
            ledger, config_path, config: StdMutex::new(cfg),
            state: StdMutex::new(ReconcileState::default()), run_lock: Mutex::new(()),
        })
    }

    pub fn status_json(&self) -> Value {
        let cfg = self.config.lock().unwrap().clone();
        let st = self.state.lock().unwrap().clone();
        let effective = cfg.effective_universes();
        json!({
            "edition": classify_edition(&cfg.repo),
            "repo": cfg.repo,
            "git_ref": cfg.git_ref,
            "env": cfg.env,
            "auto_reconcile": cfg.auto_reconcile,
            "interval_secs": cfg.interval_secs,
            "chain_ops_url": cfg.chain_ops_url,
            "config": cfg,
            "universes": effective,
            "universe_states": st.universes,
            "last_chain_receipt": st.last_chain_receipt,
            "revision": st.revision,
            "terraform_enabled": terraform_enabled(),
            "planes": {
                "operator_crds": st.operator_crds,
                "helm_charts": st.helm_charts,
                "terraform": st.terraform,
            },
            "last_reconcile_unix": st.last_reconcile_unix,
            "last_error": st.last_error,
        })
    }

    fn apply_patch(&self, who: &str, patch: UniverseConfigPatch) -> io::Result<Value> {
        let mut cfg = self.config.lock().unwrap();
        if let Some(r) = patch.repo.map(|s| s.trim().to_string()).filter(|s| !s.is_empty()) { cfg.repo = r; }
        if let Some(g) = patch.git_ref.map(|s| s.trim().to_string()).filter(|s| !s.is_empty()) { cfg.git_ref = g; }
        if let Some(e) = patch.env.map(|s| s.trim().to_string()).filter(|s| !s.is_empty()) { cfg.env = e; }
        if let Some(auto) = patch.auto_reconcile { cfg.auto_reconcile = auto; }
        if let Some(secs) = patch.interval_secs { cfg.interval_secs = secs.max(15); }
        if let Some(u) = patch.universes { cfg.universes = u; }
        if let Some(c) = patch.chain_ops_url { cfg.chain_ops_url = c.trim().to_string(); }
        cfg.save_to_path(&self.config_path)?;
        let summary = format!("{}@{} env={} universes={}", cfg.repo, cfg.git_ref, cfg.env, cfg.effective_universes().len());
        let chain_url = cfg.chain_ops_url.clone();
        drop(cfg);
        self.ledger.record(who, "reconcile.configure", &summary);
        let who_owned = who.to_string();
        let summary_owned = summary.clone();
        if !chain_url.trim().is_empty() {
            tokio::task::spawn_blocking(move || {
                let _ = commit_chain_op(
                    &chain_url, "hanzo", &who_owned, "universe.configure",
                    "/v1/reconcile", 200, "universe/config", &summary_owned,
                );
            });
        }
        Ok(self.status_json())
    }

    fn enable_sovereign_topology(&self, who: &str) -> io::Result<Value> {
        self.apply_patch(who, UniverseConfigPatch {
            repo: Some("https://github.com/hanzo-inc/universe".into()),
            env: Some("production".into()),
            universes: Some(default_sovereign_universes()),
            ..UniverseConfigPatch::default()
        })
    }

    async fn reconcile_target(&self, who: &str, target: &UniverseTarget, chain_url: &str, kc: Option<&Path>) -> UniverseReconcileResult {
        let ts = now_unix();
        let mut res = UniverseReconcileResult {
            id: target.id.clone(),
            repo: target.repo.clone(),
            edition: classify_edition(&target.repo).into(),
            env: target.env.clone(),
            enabled: target.enabled,
            target_node: target.target_node.clone(),
            revision: None,
            operator_crds: PlaneStatus::idle(),
            helm_charts: PlaneStatus::idle(),
            terraform: PlaneStatus::skipped("gated: set HANZO_RECONCILE_TERRAFORM=1 to enable"),
            last_reconcile_unix: Some(ts),
            last_error: None,
            chain_receipt: None,
        };
        if !target.enabled {
            res.operator_crds = PlaneStatus::skipped("universe disabled (reference edition)");
            res.helm_charts = PlaneStatus::skipped("universe disabled (reference edition)");
            return res;
        }
        let checkout = match sync_checkout_for(&target.id, &target.repo, &target.git_ref).await {
            Ok((dir, rev)) => { res.revision = rev; dir }
            Err(e) => { res.last_error = Some(e); return res; }
        };
        let mp = checkout.join("universe.yaml");
        let manifest = match std::fs::read_to_string(&mp)
            .map_err(|e| format!("read {}: {e}", mp.display()))
            .and_then(|raw| parse_universe_manifest(&raw))
        {
            Ok(m) => m,
            Err(e) => { res.last_error = Some(e); return res; }
        };

        let mut errs = Vec::new();
        res.operator_crds = reconcile_operator_plane(&manifest.operator, &checkout, kc).await;
        if res.operator_crds.state == "error" { errs.push(format!("operator_crds: {}", res.operator_crds.detail)); }
        res.helm_charts = reconcile_helm_plane(&manifest.charts, &checkout, &target.env, kc).await;
        if res.helm_charts.state == "error" { errs.push(format!("helm_charts: {}", res.helm_charts.detail)); }
        res.terraform = reconcile_terraform_plane(manifest.terraform.as_ref(), &checkout, terraform_enabled()).await;
        if res.terraform.state == "error" { errs.push(format!("terraform: {}", res.terraform.detail)); }
        if !errs.is_empty() { res.last_error = Some(errs.join("; ")); }

        let status_code = if res.last_error.is_none() { 200 } else { 500 };
        let chain_url_owned = chain_url.to_string();
        if !chain_url_owned.trim().is_empty() {
            let org = target.id.clone();
            let actor = who.to_string();
            let state_key = format!("universe/{}", target.id);
            let state_val = json!({
                "repo": target.repo,
                "env": target.env,
                "revision": res.revision,
                "target_node": target.target_node,
                "ok": res.last_error.is_none(),
            }).to_string();
            res.chain_receipt = tokio::task::spawn_blocking(move || {
                commit_chain_op(
                    &chain_url_owned, &org, &actor, "universe.reconcile",
                    "/v1/reconcile", status_code, &state_key, &state_val,
                )
            }).await.ok().flatten();
        }
        res
    }

    async fn reconcile_now(&self, who: &str) -> Value {
        let _guard = self.run_lock.lock().await;
        let cfg = self.config.lock().unwrap().clone();
        let targets = cfg.effective_universes();
        let kc = resolve_kubeconfig();
        let mut next = ReconcileState { last_reconcile_unix: Some(now_unix()), ..ReconcileState::default() };
        let mut all_errs = Vec::new();
        let mut first_active = false;

        for target in &targets {
            let res = self.reconcile_target(who, target, &cfg.chain_ops_url, kc.as_deref()).await;
            if let Some(ref receipt) = res.chain_receipt {
                next.last_chain_receipt = Some(receipt.clone());
            }
            if target.enabled && !first_active {
                first_active = true;
                next.revision = res.revision.clone();
                next.operator_crds = res.operator_crds.clone();
                next.helm_charts = res.helm_charts.clone();
                next.terraform = res.terraform.clone();
            }
            if let Some(ref e) = res.last_error {
                all_errs.push(format!("{}: {e}", target.id));
            }
            next.universes.insert(target.id.clone(), res);
        }
        if !all_errs.is_empty() {
            next.last_error = Some(all_errs.join("; "));
        }
        let rev = next.revision.as_deref().unwrap_or("unknown").to_string();
        *self.state.lock().unwrap() = next;
        self.ledger.record(who, "reconcile.run", &format!("env={} rev={} universes={}", cfg.env, rev, targets.len()));
        self.status_json()
    }
}

fn resolve_kubeconfig() -> Option<PathBuf> {
    if let Ok(kc) = std::env::var("KUBECONFIG") {
        if !kc.trim().is_empty() { return Some(PathBuf::from(kc.trim())); }
    }
    let default_kc = dirs::home_dir()?.join(".kube").join("hanzo.yaml");
    default_kc.is_file().then_some(default_kc)
}

async fn run_cmd(program: &str, args: &[&str], cwd: Option<&Path>) -> Result<Vec<u8>, String> {
    let mut cmd = proc::bg_tokio_cmd(program);
    if let Some(dir) = cwd { cmd.current_dir(dir); }
    let out = cmd.args(args).output().await.map_err(|e| format!("{program}: {e}"))?;
    if !out.status.success() {
        return Err(format!("{program} failed: {}", String::from_utf8_lossy(&out.stderr).trim()));
    }
    Ok(out.stdout)
}

async fn sync_checkout(cfg: &UniverseConfig) -> Result<(PathBuf, Option<String>), String> {
    sync_checkout_for("primary", &cfg.repo, &cfg.git_ref).await
}

async fn sync_checkout_for(id: &str, repo: &str, git_ref: &str) -> Result<(PathBuf, Option<String>), String> {
    let dir = if classify_edition(repo) == "local" {
        let raw = repo.strip_prefix("file://").unwrap_or(repo);
        let p = raw.strip_prefix("~/").map(|r| dirs::home_dir().unwrap_or_default().join(r)).unwrap_or_else(|| PathBuf::from(raw));
        if !p.is_dir() { return Err(format!("local universe directory missing: {}", p.display())); }
        p
    } else {
        let safe_id: String = id.chars().map(|c| if c.is_ascii_alphanumeric() || c == '-' || c == '_' { c } else { '_' }).collect();
        let target = if safe_id == "primary" {
            paths::data().join("universe")
        } else {
            paths::data().join("universes").join(safe_id)
        };
        let t = target.to_string_lossy().into_owned();
        if target.join(".git").exists() {
            run_cmd("git", &["-C", &t, "fetch", "--depth=1", "origin", git_ref], None).await?;
            run_cmd("git", &["-C", &t, "checkout", "-B", git_ref, "FETCH_HEAD"], None).await?;
        } else {
            let _ = std::fs::create_dir_all(target.parent().unwrap_or_else(|| Path::new(".")));
            run_cmd("git", &["clone", "--depth=1", "--branch", git_ref, repo, &t], None).await?;
        }
        target
    };
    let rev = run_cmd("git", &["-C", &dir.to_string_lossy(), "rev-parse", "--short=12", "HEAD"], None)
        .await.ok().map(|b| String::from_utf8_lossy(&b).trim().to_string()).filter(|s| !s.is_empty());
    Ok((dir, rev))
}

async fn reconcile_operator_plane(op: &OperatorManifest, checkout: &Path, kc: Option<&Path>) -> PlaneStatus {
    let targets: Vec<PathBuf> = op.crds.iter().chain(op.manifests.iter()).map(|p| checkout.join(p)).collect();
    if targets.is_empty() {
        let Some(op_bin) = proc::find("operator") else {
            return PlaneStatus::skipped("no CRDs declared and operator binary not installed");
        };
        let mut cmd = proc::bg_tokio_cmd(op_bin);
        if let Some(k) = kc { cmd.env("KUBECONFIG", k); }
        cmd.args(["install", "--crds-only"]);
        if let Some(ref g) = op.api_group { cmd.args(["--api-group", g]); }
        return match cmd.output().await {
            Ok(o) if o.status.success() => PlaneStatus::applied("operator install --crds-only succeeded", 1),
            Ok(o) => PlaneStatus::error(String::from_utf8_lossy(&o.stderr).trim(), 0),
            Err(e) => PlaneStatus::error(e.to_string(), 0),
        };
    }
    let mut applied = 0usize;
    for p in &targets {
        let mut args: Vec<String> = kc.map(|k| vec!["--kubeconfig".into(), k.to_string_lossy().into()]).unwrap_or_default();
        args.extend(["apply".into(), "--server-side".into(), "--force-conflicts".into(), "--field-manager".into(), FIELD_MANAGER.into(), "-f".into(), p.to_string_lossy().into()]);
        let refs: Vec<&str> = args.iter().map(String::as_str).collect();
        match run_cmd("kubectl", &refs, None).await {
            Ok(_) => applied += 1,
            Err(e) => return PlaneStatus::error(format!("{}: {e}", p.display()), applied),
        }
    }
    PlaneStatus::applied(format!("applied {applied} operator CRD/manifest target(s)"), applied)
}

async fn reconcile_helm_plane(charts: &[ChartEntry], checkout: &Path, env: &str, kc: Option<&Path>) -> PlaneStatus {
    let selected: Vec<&ChartEntry> = charts.iter().filter(|c| c.envs.is_empty() || c.envs.iter().any(|e| e == env)).collect();
    if selected.is_empty() { return PlaneStatus::skipped(format!("no charts selected for env={env}")); }
    let mut applied = 0usize;
    for entry in selected {
        let plan = build_chart_plan(entry, checkout, env, kc);
        let helm_refs: Vec<&str> = plan.helm_args.iter().map(String::as_str).collect();
        let rendered = match run_cmd("helm", &helm_refs, None).await {
            Ok(out) => out,
            Err(e) => return PlaneStatus::error(format!("helm {}: {e}", plan.release), applied),
        };
        let mut child = match proc::bg_tokio_cmd("kubectl").args(&plan.kubectl_args)
            .stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::piped()).spawn()
        {
            Ok(c) => c,
            Err(e) => return PlaneStatus::error(format!("kubectl: {e}"), applied),
        };
        if let Some(mut stdin) = child.stdin.take() { let _ = stdin.write_all(&rendered).await; }
        match child.wait_with_output().await {
            Ok(o) if o.status.success() => applied += 1,
            Ok(o) => return PlaneStatus::error(format!("kubectl apply {}: {}", plan.release, String::from_utf8_lossy(&o.stderr).trim()), applied),
            Err(e) => return PlaneStatus::error(format!("kubectl wait: {e}"), applied),
        }
    }
    PlaneStatus::applied(format!("applied {applied} helm chart(s)"), applied)
}

async fn reconcile_terraform_plane(tf: Option<&TerraformManifest>, checkout: &Path, enabled: bool) -> PlaneStatus {
    let Some(tf) = tf else { return PlaneStatus::skipped("no terraform section in universe.yaml"); };
    if !enabled { return PlaneStatus::skipped("gated: set HANZO_RECONCILE_TERRAFORM=1 to enable"); }
    let tf_dir = checkout.join(&tf.dir);
    let bin = if proc::find("tofu").is_some() { "tofu" } else { "terraform" };
    if let Err(e) = run_cmd(bin, &["init", "-input=false"], Some(&tf_dir)).await { return PlaneStatus::error(e, 0); }
    let mut args = vec!["apply".to_string(), "-auto-approve".into(), "-input=false".into()];
    for vf in &tf.var_files { args.push(format!("-var-file={vf}")); }
    let refs: Vec<&str> = args.iter().map(String::as_str).collect();
    match run_cmd(bin, &refs, Some(&tf_dir)).await {
        Ok(_) => PlaneStatus::applied(format!("{bin} apply succeeded in {}", tf.dir), 1),
        Err(e) => PlaneStatus::error(e, 0),
    }
}

impl UniverseReconciler {
    /// Execute the Universe E2E suite (`scripts/local-e2e.sh` or `universe.yaml` `e2e`)
    /// against `local`, `staging`, or `prod` with merged target env vars.
    pub async fn run_e2e(&self, who: &str, req: E2eRequest) -> Value {
        let _guard = self.run_lock.lock().await;
        let cfg = self.config.lock().unwrap().clone();
        let target_env = req.env.as_deref().unwrap_or(&cfg.env).to_string();
        let env_map = build_e2e_env(&target_env, &req.vars);
        self.ledger.record(who, "reconcile.e2e", &format!("{} ({})", cfg.repo, target_env));
        let checkout = match sync_checkout(&cfg).await {
            Ok((p, _)) => p,
            Err(e) => return json!({ "ok": false, "env": target_env, "error": e }),
        };
        let manifest = std::fs::read_to_string(checkout.join("universe.yaml"))
            .ok()
            .and_then(|raw| parse_universe_manifest(&raw).ok())
            .unwrap_or_default();
        let (program, args): (String, Vec<String>) = if let Some(e2e) = manifest.e2e.as_ref().filter(|e| !e.command.is_empty()) {
            (e2e.command[0].clone(), e2e.command[1..].to_vec())
        } else {
            let script = manifest.e2e.and_then(|e| e.script).unwrap_or_else(|| "scripts/local-e2e.sh".into());
            let script_path = checkout.join(&script);
            if !script_path.is_file() {
                return json!({ "ok": false, "env": target_env, "error": format!("e2e script not found: {}", script_path.display()) });
            }
            ("bash".into(), vec![script_path.to_string_lossy().into_owned()])
        };
        let mut cmd = proc::bg_tokio_cmd(&program);
        cmd.args(&args).current_dir(&checkout).envs(&env_map).stdout(Stdio::piped()).stderr(Stdio::piped());
        match cmd.output().await {
            Ok(out) => {
                let code = out.status.code().unwrap_or(-1);
                let tail = |b: &[u8]| {
                    let s = String::from_utf8_lossy(b);
                    let lines: Vec<&str> = s.lines().collect();
                    lines[lines.len().saturating_sub(40)..].join("\n")
                };
                json!({
                    "ok": out.status.success(),
                    "exit_code": code,
                    "env": env_map.get("E2E_ENV").cloned().unwrap_or(target_env),
                    "env_keys": env_map.keys().collect::<Vec<_>>(),
                    "stdout_tail": tail(&out.stdout),
                    "stderr_tail": tail(&out.stderr),
                })
            }
            Err(e) => json!({ "ok": false, "env": target_env, "error": format!("spawn {program}: {e}") }),
        }
    }
}

impl Subsystem for UniverseReconciler {
    fn name(&self) -> &'static str { "reconcile" }
    fn prefix(&self) -> &'static str { "/v1/reconcile" }
    fn resident(&self) -> bool { true }
    fn start(&self) -> Fut<'_, io::Result<()>> { Box::pin(async { Ok(()) }) }
    fn stop(&self) -> Fut<'_, ()> { Box::pin(async {}) }
    fn frame<'a>(&'a self, who: &'a str, req: Request) -> Fut<'a, io::Result<Reply>> {
        Box::pin(async move {
            if req.path() == "/v1/reconcile/universes" {
                let reply = match req.method.as_str() {
                    "GET" => {
                        let cfg = self.config.lock().unwrap().clone();
                        Response::json(200, &json!({
                            "ok": true,
                            "universes": cfg.effective_universes(),
                            "sovereign_defaults": default_sovereign_universes(),
                            "chain_ops_url": cfg.chain_ops_url,
                        }))
                    }
                    _ => Response::error(405, "GET /v1/reconcile/universes"),
                };
                return Ok(Reply::Whole(reply));
            }
            if req.path() == "/v1/reconcile/sovereign" {
                let reply = match req.method.as_str() {
                    "POST" => match self.enable_sovereign_topology(who) {
                        Ok(st) => Response::json(200, &st),
                        Err(e) => Response::error(500, &format!("enable sovereign topology: {e}")),
                    },
                    _ => Response::error(405, "POST /v1/reconcile/sovereign"),
                };
                return Ok(Reply::Whole(reply));
            }
            if req.path() == "/v1/reconcile/e2e" {
                let reply = match req.method.as_str() {
                    "POST" => {
                        let body = if req.body.is_empty() {
                            Ok(E2eRequest::default())
                        } else {
                            serde_json::from_slice::<E2eRequest>(&req.body)
                        };
                        match body {
                            Ok(e2e_req) => Response::json(200, &self.run_e2e(who, e2e_req).await),
                            Err(e) => Response::error(400, &format!("invalid JSON: {e}")),
                        }
                    }
                    _ => Response::error(405, "POST /v1/reconcile/e2e"),
                };
                return Ok(Reply::Whole(reply));
            }
            let reply = match req.method.as_str() {
                "GET" => Response::json(200, &self.status_json()),
                "POST" => Response::json(200, &self.reconcile_now(who).await),
                "PUT" | "PATCH" => match serde_json::from_slice::<UniverseConfigPatch>(&req.body) {
                    Ok(patch) => match self.apply_patch(who, patch) {
                        Ok(st) => Response::json(200, &st),
                        Err(e) => Response::error(500, &format!("persist universe config: {e}")),
                    },
                    Err(e) => Response::error(400, &format!("invalid JSON: {e}")),
                },
                _ => Response::error(405, "GET, POST, or PUT /v1/reconcile"),
            };
            Ok(Reply::Whole(reply))
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn edition_classification_oss_saas_and_local() {
        assert_eq!(classify_edition("https://github.com/hanzoai/universe"), "oss");
        assert_eq!(classify_edition("git@github.com:hanzoai/universe.git"), "oss");
        assert_eq!(classify_edition("https://github.com/hanzo-inc/universe"), "saas");
        assert_eq!(classify_edition("ssh://git@github.com/hanzo-inc/universe.git"), "saas");
        assert_eq!(classify_edition("/Users/z/work/hanzo/universe"), "local");
        assert_eq!(classify_edition("./universe"), "local");
        assert_eq!(classify_edition("file:///tmp/universe"), "local");
    }

    #[test]
    fn parse_oss_and_saas_universe_manifests() {
        let oss = parse_universe_manifest("edition: oss\noperator:\n  crds: [k8s/crds/all-hanzo.ai.yaml]\ncharts:\n  - name: cloud\n    chart: oci://oci.hanzo.ai/charts/cloud\n    version: 0.9.1\n    namespace: hanzo\n    values_files: [\"values/{env}/cloud.yaml\"]\n    envs: [local, staging]\n").unwrap();
        assert_eq!(oss.edition.as_deref(), Some("oss"));
        assert_eq!(oss.operator.crds, vec!["k8s/crds/all-hanzo.ai.yaml"]);
        assert_eq!(oss.charts[0].version.as_deref(), Some("0.9.1"));
        assert!(oss.terraform.is_none());
        let saas = parse_universe_manifest("edition: saas\noperator:\n  crds: [k8s/crds/all-hanzo.ai.yaml]\n  manifests: [k8s/apps/iam.yaml]\ncharts:\n  - name: platform\n    chart: charts/platform\n    namespace: hanzo-prod\n    values_files: [values/base.yaml, \"values/{env}/platform.yaml\"]\nterraform:\n  dir: infra/doks\n  workspace: prod\n  var_files: [prod.tfvars]\n").unwrap();
        assert_eq!(saas.edition.as_deref(), Some("saas"));
        let tf = saas.terraform.expect("terraform section");
        assert_eq!((tf.dir.as_str(), tf.workspace.as_deref()), ("infra/doks", Some("prod")));
        assert_eq!(tf.var_files, vec!["prod.tfvars"]);
    }

    #[test]
    fn helm_template_and_ssa_plan_generation() {
        let entry = ChartEntry {
            name: "cloud".into(), chart: "oci://oci.hanzo.ai/charts/app".into(),
            version: Some("1.2.0".into()), namespace: Some("hanzo".into()),
            values_files: vec!["values/{env}/cloud.yaml".into()], envs: vec!["local".into()],
        };
        let plan = build_chart_plan(&entry, Path::new("/srv/universe"), "local", Some(Path::new("/home/z/.kube/hanzo.yaml")));
        assert_eq!(plan.helm_args, vec!["template", "cloud", "oci://oci.hanzo.ai/charts/app", "--namespace", "hanzo", "--version", "1.2.0", "--include-crds", "-f", "/srv/universe/values/local/cloud.yaml"]);
        assert_eq!(plan.kubectl_args, vec!["--kubeconfig", "/home/z/.kube/hanzo.yaml", "apply", "--server-side", "--force-conflicts", "--field-manager", FIELD_MANAGER, "-n", "hanzo", "-f", "-"]);
    }

    #[tokio::test]
    async fn terraform_plane_fails_closed_unless_explicitly_enabled() {
        for off in [None, Some(""), Some("0"), Some("true"), Some("yes")] { assert!(!terraform_enabled_from_val(off)); }
        assert!(terraform_enabled_from_val(Some("1")) && terraform_enabled_from_val(Some(" 1 ")));
        let tf = TerraformManifest { dir: "infra/doks".into(), workspace: Some("prod".into()), var_files: vec![] };
        let st = reconcile_terraform_plane(Some(&tf), Path::new("/nonexistent"), false).await;
        assert_eq!((st.state.as_str(), st.count), ("skipped", 0));
        assert!(st.detail.contains("HANZO_RECONCILE_TERRAFORM=1"));
    }

    #[test]
    fn config_persistence_round_trip() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("hanzo").join("universe.json");
        let cfg = UniverseConfig {
            repo: "https://github.com/hanzo-inc/universe".into(), git_ref: "release/2026.12".into(),
            env: "production".into(), auto_reconcile: true, interval_secs: 120,
            universes: default_sovereign_universes(),
            chain_ops_url: DEFAULT_CHAIN_OPS_URL.into(),
        };
        cfg.save_to_path(&path).expect("save universe.json");
        assert_eq!(UniverseConfig::load_from_path(&path), cfg);
    }

    #[test]
    fn sovereign_multi_universe_defaults_cover_hanzo_lux_zoo_and_oss_disabled() {
        let us = default_sovereign_universes();
        assert_eq!(us.len(), 4);
        let by_id: BTreeMap<_, _> = us.iter().map(|u| (u.id.as_str(), u)).collect();
        assert!(by_id["hanzo-inc"].enabled);
        assert!(by_id["hanzo-inc"].services.iter().any(|s| s == "kms"));
        assert!(by_id["hanzo-inc"].services.iter().any(|s| s == "mpc"));
        assert!(by_id["hanzo-inc"].services.iter().any(|s| s == "sql"));
        assert!(by_id["luxfi"].enabled);
        assert_eq!(by_id["luxfi"].target_node.as_deref(), Some("van"));
        assert!(by_id["luxfi"].services.iter().any(|s| s == "bridge.lux.network"));
        assert!(by_id["luxfi"].services.iter().any(|s| s == "api.lux.network"));
        assert!(by_id["zooai"].enabled);
        assert_eq!(by_id["zooai"].target_node.as_deref(), Some("van"));
        assert!(!by_id["hanzoai-oss"].enabled);
    }

    #[test]
    fn chain_op_commit_posts_valid_cloud_chain_op_and_parses_receipt() {
        use std::io::{Read, Write};
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let srv = std::thread::spawn(move || {
            let (mut sock, _) = listener.accept().unwrap();
            let _ = sock.set_read_timeout(Some(std::time::Duration::from_secs(2)));
            let mut raw = Vec::new();
            let mut buf = [0u8; 4096];
            loop {
                let n = sock.read(&mut buf).unwrap_or(0);
                if n == 0 { break; }
                raw.extend_from_slice(&buf[..n]);
                if let Some(hdr_end) = raw.windows(4).position(|w| w == b"\r\n\r\n") {
                    let hdrs = String::from_utf8_lossy(&raw[..hdr_end]).to_ascii_lowercase();
                    let cl = hdrs.lines()
                        .find_map(|l| l.strip_prefix("content-length:"))
                        .and_then(|v| v.trim().parse::<usize>().ok())
                        .unwrap_or(0);
                    if raw.len() >= hdr_end + 4 + cl {
                        break;
                    }
                }
            }
            let req = String::from_utf8_lossy(&raw).to_string();
            assert!(req.contains("POST /chain/ops"), "req={req}");
            assert!(req.contains("\"kind\":\"cloud.op\""), "req={req}");
            assert!(req.contains("\"action\":\"universe.reconcile\""), "req={req}");
            let body = r#"{"ok":true,"receipt":{"id":"op-1","receiptHash":"0xabc123","stateHash":"0xdef456","kineRevision":42,"quasarTerm":7}}"#;
            let resp = format!("HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}", body.len(), body);
            let _ = sock.write_all(resp.as_bytes());
        });

        let url = format!("http://{addr}/chain/ops");
        let rec = commit_chain_op(&url, "hanzo-inc", "hanzod", "universe.reconcile", "/v1/reconcile", 200, "universe/hanzo-inc", "{}")
            .expect("expected parsed ChainOpReceipt");
        srv.join().unwrap();
        assert_eq!(rec.id, "op-1");
        assert_eq!(rec.receipt_hash, "0xabc123");
        assert_eq!(rec.kine_revision, 42);
        assert_eq!(rec.quasar_term, 7);
    }

    #[test]
    fn e2e_env_matrix_local_staging_prod_and_overrides() {
        let local = build_e2e_env("local", &BTreeMap::new());
        assert_eq!(local.get("E2E_ENV").map(String::as_str), Some("local"));
        assert_eq!(local.get("E2E_CLOUD_URL").map(String::as_str), Some("http://127.0.0.1:8000"));
        assert_eq!(local.get("E2E_PLATFORM_URL").map(String::as_str), Some("http://127.0.0.1:4000"));

        let mut overrides = BTreeMap::new();
        overrides.insert("E2E_PLATFORM_URL".into(), "https://custom.hanzo.ai".into());
        let prod = build_e2e_env("prod", &overrides);
        assert_eq!(prod.get("E2E_ENV").map(String::as_str), Some("prod"));
        assert_eq!(prod.get("E2E_CLOUD_URL").map(String::as_str), Some("https://api.hanzo.ai"));
        assert_eq!(prod.get("E2E_IAM_URL").map(String::as_str), Some("https://hanzo.ai"));
        assert_eq!(prod.get("E2E_PLATFORM_URL").map(String::as_str), Some("https://custom.hanzo.ai"));

        let staging = build_e2e_env("staging", &BTreeMap::new());
        assert_eq!(staging.get("E2E_CLOUD_URL").map(String::as_str), Some("https://api-test.hanzo.ai"));
    }
}
