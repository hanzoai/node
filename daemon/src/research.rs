// Copyright (C) 2026, Hanzo AI, Inc. All rights reserved.
// SPDX-License-Identifier: BSD-3-Clause-Eco

//! `/v1/research`: Native Hanzo Dō research & candidate execution subsystem in `hanzod`
//! (HIP-1400, HIP-1401, HIP-1403, HIP-1404).
//!
//! Executes authorized scientific experiments and evolutionary candidates locally
//! (or via linked-desktop HIP-1350 relay), preferring hardware-isolated `hanzo-vm`
//! microVM execution when installed, enforcing pre-registered `max_compute_seconds`
//! budgets, content-addressing artifacts with SHA-256, persisting durable run
//! state in ZapDB across restarts. A run is a local record: this machine files
//! no score and no receipt with Hanzo Cloud. Measured results come from cloud's eval
//! service, which dispatches `eval.run` jobs and grades their completions itself.

mod checkout;
mod replay;
use crate::ledger::Ledger;
use crate::local_db::{open_keyspace, open_local_db, zapdb_io};
use crate::paths;
#[cfg(test)]
use crate::proc;
use crate::table::{Fut, Reply, Subsystem};
use crate::zap::{Request, Response};
pub use checkout::Checkout;
pub use fence::Gpu;
pub use runner::{LiveOutput, LIVE};
use keep::Keeps;
use replay::{request_digest, sweep_stale, Reserved};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::io;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
#[cfg(test)]
use std::time::Duration;
use std::time::Instant;
use tokio::sync::Notify;
use zapdb::{Database, Keyspace, PersistMode};

mod bench;
mod keep;
pub(crate) mod fence;
mod policy;
mod runner;
#[cfg(test)]
mod tests;
#[cfg(test)]
mod tests_exec;
mod types;

use policy::{
    canonical_harness_id, coded_error, find_forbidden_policy_key, is_allowed_credential_source,
    is_forbidden_credential_source, is_supported_harness_id, read_share_policy_file,
    write_share_policy_0600, DEFAULT_MAX_COMPUTE_SECONDS, MAX_COMPUTE_SECONDS,
    MAX_SHARE_RESOURCE_PCT,
};
#[allow(unused_imports)]
pub use policy::{
    detect_harnesses_with_path, scrub_secrets, BenchResearchReq, HarnessInfo, SharePolicy,
    UpdateSharePolicyReq, ALLOWED_SHARE_POOLS, ALLOWED_SHARE_TIERS, CANONICAL_GEN_BACKENDS,
    STANDARD_JSON,
};
use runner::*;
use types::*;
pub use types::{
    discover_hanzo_vm, ActiveRunGuard, ArtifactDigest, ExecuteResearchReq, LocalResearchRun,
};

const META_MAX_SEQ: &[u8] = b"max_seq";

pub(super) struct ResearchStore {
    pub(super) db: Database,
    pub(super) meta: Keyspace,
    pub(super) runs: Keyspace,
    pub(super) runs_by_seq: Keyspace,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub(super) struct StoredRun {
    pub(super) seq: u64,
    pub(super) run: LocalResearchRun,
}

pub struct Research {
    db_path: PathBuf,
    policy_path: PathBuf,
    policy_lock: Mutex<()>,
    store: Mutex<Option<ResearchStore>>,
    ledger: Arc<Ledger>,
    active: AtomicUsize,
    idle_notify: Arc<Notify>,
    allow_workspace: bool,
    keeps: Arc<Keeps>,
}

/// Where research keeps what is not in its database.
fn beside(db_path: &Path) -> PathBuf {
    match db_path.parent() {
        Some(dir) => dir.to_path_buf(),
        None => paths::data().join("research"),
    }
}

impl Research {
    #[allow(dead_code)]
    pub fn new(ledger: Arc<Ledger>) -> Self {
        Self::with_notify(ledger, Arc::new(Notify::new()))
    }

    pub fn with_notify(ledger: Arc<Ledger>, idle_notify: Arc<Notify>) -> Self {
        Self::with_paths_and_notify(
            paths::data().join("research").join("zapdb"),
            paths::share_policy(),
            ledger,
            idle_notify,
        )
    }

    #[allow(dead_code)]
    pub fn with_db_path(db_path: PathBuf, ledger: Arc<Ledger>) -> Self {
        let policy_path = db_path
            .parent()
            .map(|p| p.join("hanzod-share-policy.json"))
            .unwrap_or_else(paths::share_policy);
        Self::with_paths_and_notify(db_path, policy_path, ledger, Arc::new(Notify::new()))
    }

    #[allow(dead_code)]
    pub fn with_paths(db_path: PathBuf, policy_path: PathBuf, ledger: Arc<Ledger>) -> Self {
        Self::with_paths_and_notify(db_path, policy_path, ledger, Arc::new(Notify::new()))
    }

    #[allow(dead_code)]
    pub fn with_db_path_and_notify(
        db_path: PathBuf,
        ledger: Arc<Ledger>,
        idle_notify: Arc<Notify>,
    ) -> Self {
        let policy_path = db_path
            .parent()
            .map(|p| p.join("hanzod-share-policy.json"))
            .unwrap_or_else(paths::share_policy);
        Self::with_paths_and_notify(db_path, policy_path, ledger, idle_notify)
    }

    pub fn with_paths_and_notify(
        db_path: PathBuf,
        policy_path: PathBuf,
        ledger: Arc<Ledger>,
        idle_notify: Arc<Notify>,
    ) -> Self {
        let keeps = Keeps::new(beside(&db_path).join("running"));
        Self {
            keeps,
            db_path,
            policy_path,
            policy_lock: Mutex::new(()),
            store: Mutex::new(None),
            ledger,
            active: AtomicUsize::new(0),
            idle_notify,
            allow_workspace: std::env::var("HANZO_RESEARCH_ALLOW_WORKSPACE").as_deref() == Ok("1"),
        }
    }

    #[cfg(test)]
    pub fn allow_workspace_for_test(mut self) -> Self {
        self.allow_workspace = true;
        self
    }

    pub fn load_share_policy(&self) -> io::Result<SharePolicy> {
        let _guard = self.policy_lock.lock().unwrap();
        read_share_policy_file(&self.policy_path)
    }

    pub fn share_policy_summary(&self) -> Value {
        let p = self.load_share_policy().unwrap_or_default();
        json!({
            "enabled": p.enabled,
            "pools": p.pools,
            "harnesses": p.harnesses,
            "max_cpu_pct": p.max_cpu_pct,
            "max_gpu_pct": p.max_gpu_pct,
            "tier": p.tier,
        })
    }

    pub fn update_share_policy(
        &self,
        who: &str,
        patch: UpdateSharePolicyReq,
    ) -> Result<SharePolicy, Response> {
        let _guard = self.policy_lock.lock().unwrap();
        let cur = read_share_policy_file(&self.policy_path)
            .map_err(|e| coded_error(500, "POLICY_READ_ERROR", &e.to_string()))?;

        // HIP-1350: strictly forbid consumer subscription credential pooling before anything else.
        let next_cred = match patch.credential_source {
            Some(ref raw) => {
                let norm = raw.trim().to_ascii_lowercase().replace('-', "_");
                if is_forbidden_credential_source(&norm) {
                    return Err(coded_error(
                        400,
                        "FORBIDDEN_CREDENTIAL_POOLING",
                        "consumer_subscription credentials cannot be pooled or shared (HIP-1350)",
                    ));
                }
                if !is_allowed_credential_source(&norm) {
                    return Err(coded_error(
                        400,
                        "INVALID_CREDENTIAL_SOURCE",
                        "credential_source must be one of: none, api_key, byok, dedicated_api_key, local_model, hanzo_iam, hanzo_cloud_metered",
                    ));
                }
                norm
            }
            None => cur.credential_source.clone(),
        };

        // HIP-1475/1477: enabling or updating active sharing requires explicit user_confirmed=true.
        // Disabling/pausing (enabled=false) always succeeds immediately without extra confirmation.
        let next_enabled = patch.enabled.unwrap_or(cur.enabled);
        if next_enabled && patch.user_confirmed != Some(true) {
            return Err(coded_error(
                400,
                "CONSENT_REQUIRED",
                "explicit user_confirmed=true is required to enable or update active sharing (HIP-1475/1477)",
            ));
        }
        if next_enabled && is_forbidden_credential_source(&next_cred) {
            return Err(coded_error(
                400,
                "FORBIDDEN_CREDENTIAL_POOLING",
                "consumer_subscription credentials cannot be pooled or shared (HIP-1350)",
            ));
        }

        let next_pools = match patch.pools {
            Some(raw_pools) => {
                let mut out = Vec::with_capacity(raw_pools.len());
                for p in raw_pools {
                    let norm = p.trim().to_ascii_lowercase();
                    if !ALLOWED_SHARE_POOLS.contains(&norm.as_str()) {
                        return Err(coded_error(
                            400,
                            "INVALID_POOL",
                            &format!(
                                "unsupported pool '{norm}'; allowed: {}",
                                ALLOWED_SHARE_POOLS.join(", ")
                            ),
                        ));
                    }
                    if !out.contains(&norm) {
                        out.push(norm);
                    }
                }
                out
            }
            None => cur.pools.clone(),
        };

        let next_harnesses = match patch.harnesses {
            Some(raw_harnesses) => {
                let mut out = Vec::with_capacity(raw_harnesses.len());
                for h in raw_harnesses {
                    let trimmed = h.trim().to_ascii_lowercase();
                    if !is_supported_harness_id(&trimmed) {
                        return Err(coded_error(
                            400,
                            "INVALID_HARNESS",
                            &format!("unsupported harness '{trimmed}'"),
                        ));
                    }
                    let canon = canonical_harness_id(&trimmed);
                    if !out.contains(&canon) {
                        out.push(canon);
                    }
                }
                out
            }
            None => cur.harnesses.clone(),
        };

        let next_tier = match patch.tier {
            Some(raw_tier) => {
                let norm = raw_tier.trim().to_ascii_lowercase();
                if !ALLOWED_SHARE_TIERS.contains(&norm.as_str()) {
                    return Err(coded_error(
                        400,
                        "INVALID_TIER",
                        &format!(
                            "unsupported tier '{norm}'; allowed: {}",
                            ALLOWED_SHARE_TIERS.join(", ")
                        ),
                    ));
                }
                norm
            }
            None => cur.tier.clone(),
        };

        // HIP-1475/1477: reject CPU/GPU caps above 95% explicitly rather than silently mutating.
        if let Some(cpu) = patch.max_cpu_pct {
            if cpu > MAX_SHARE_RESOURCE_PCT {
                return Err(coded_error(
                    400,
                    "INVALID_RESOURCE_CAP",
                    &format!("max_cpu_pct must be between 0 and {MAX_SHARE_RESOURCE_PCT}"),
                ));
            }
        }
        if let Some(gpu) = patch.max_gpu_pct {
            if gpu > MAX_SHARE_RESOURCE_PCT {
                return Err(coded_error(
                    400,
                    "INVALID_RESOURCE_CAP",
                    &format!("max_gpu_pct must be between 0 and {MAX_SHARE_RESOURCE_PCT}"),
                ));
            }
        }

        let next_cpu = patch
            .max_cpu_pct
            .unwrap_or(cur.max_cpu_pct)
            .min(MAX_SHARE_RESOURCE_PCT);
        let next_gpu = patch
            .max_gpu_pct
            .unwrap_or(cur.max_gpu_pct)
            .min(MAX_SHARE_RESOURCE_PCT);

        let next = SharePolicy {
            enabled: next_enabled,
            pools: next_pools,
            harnesses: next_harnesses,
            max_cpu_pct: next_cpu,
            max_gpu_pct: next_gpu,
            tier: next_tier,
            credential_source: next_cred,
            updated_at: Some(rfc3339_utc(now_secs())),
            updated_by: if who.trim().is_empty() {
                None
            } else {
                Some(who.trim().to_string())
            },
        };

        write_share_policy_0600(&self.policy_path, &next)
            .map_err(|e| coded_error(500, "POLICY_WRITE_ERROR", &e.to_string()))?;

        self.ledger.record(
            who,
            "share_policy.update",
            &format!(
                "enabled={} pools={} harnesses={} cpu={} gpu={} tier={}",
                next.enabled,
                next.pools.join(","),
                next.harnesses.join(","),
                next.max_cpu_pct,
                next.max_gpu_pct,
                next.tier
            ),
        );

        Ok(next)
    }

    pub fn handle_share_policy(&self, who: &str, req: &Request) -> Response {
        match req.method.as_str() {
            "GET" => match self.load_share_policy() {
                Ok(policy) => Response::json(200, &json!(policy)),
                Err(e) => coded_error(500, "POLICY_READ_ERROR", &e.to_string()),
            },
            "PUT" => {
                let raw_val: Value = match serde_json::from_slice(&req.body) {
                    Ok(v) => v,
                    Err(e) => {
                        return coded_error(
                            400,
                            "INVALID_JSON",
                            &format!("invalid JSON body: {e}"),
                        );
                    }
                };
                if let Some(obj) = raw_val.as_object() {
                    if let Some(bad_key) = find_forbidden_policy_key(obj) {
                        return coded_error(
                            400,
                            "FORBIDDEN_CREDENTIAL_POOLING",
                            &format!(
                                "forbidden credential key '{bad_key}' cannot be submitted or pooled (HIP-1350)"
                            ),
                        );
                    }
                }
                let patch: UpdateSharePolicyReq = match serde_json::from_value(raw_val) {
                    Ok(p) => p,
                    Err(e) => {
                        return coded_error(
                            400,
                            "INVALID_JSON",
                            &format!("invalid JSON body: {e}"),
                        );
                    }
                };
                match self.update_share_policy(who, patch) {
                    Ok(policy) => Response::json(200, &json!(policy)),
                    Err(resp) => resp,
                }
            }
            _ => Response::error(405, "GET or PUT /v1/node/share-policy"),
        }
    }

    pub fn handle_harnesses(&self, req: &Request) -> Response {
        if req.method != "GET" {
            return Response::error(405, "GET /v1/research/harnesses");
        }
        let policy = self.load_share_policy().unwrap_or_default();
        let payload =
            detect_harnesses_with_path(std::env::var_os("PATH").as_deref(), true, &policy);
        Response::json(200, &payload)
    }

    pub fn active_runs(&self) -> usize {
        self.active.load(Ordering::SeqCst)
    }

    pub fn hold_active_guard(&self) -> ActiveRunGuard<'_> {
        self.active.fetch_add(1, Ordering::SeqCst);
        ActiveRunGuard {
            count: &self.active,
            notify: &self.idle_notify,
        }
    }

    fn with_db<T>(&self, f: impl FnOnce(&ResearchStore) -> io::Result<T>) -> io::Result<T> {
        let mut guard = self.store.lock().unwrap();
        if guard.is_none() {
            let db = open_local_db(&self.db_path)?;
            let meta = open_keyspace(&db, "meta")?;
            let runs = open_keyspace(&db, "research_runs")?;
            let runs_by_seq = open_keyspace(&db, "research_runs_by_seq")?;
            let store = ResearchStore {
                db,
                meta,
                runs,
                runs_by_seq,
            };
            let swept = sweep_stale(&store)?;
            if swept > 0 {
                self.ledger
                    .record("hanzod", "research.sweep", &format!("{swept} interrupted"));
            }
            *guard = Some(store);
        }
        f(guard.as_ref().unwrap())
    }

    fn next_seq(store: &ResearchStore) -> io::Result<u64> {
        let cur = match store.meta.get(META_MAX_SEQ).map_err(zapdb_io)? {
            Some(v) if v.len() == 8 => {
                let arr: [u8; 8] = v.as_ref().try_into().unwrap();
                u64::from_be_bytes(arr)
            }
            _ => 0,
        };
        Ok(cur.saturating_add(1))
    }

    /// Takes `run.id` for a new run. When the id is taken, writes nothing and returns the run
    /// that holds it: the insert and the lookup are one step under the store lock, so of
    /// any number of requests for one id exactly one gets `None`.
    fn reserve_run(&self, run: &LocalResearchRun) -> io::Result<Option<LocalResearchRun>> {
        self.with_db(|s| {
            if let Some(held) = s.runs.get(run.id.as_bytes()).map_err(zapdb_io)? {
                let stored: StoredRun =
                    serde_json::from_slice(held.as_ref()).map_err(io::Error::other)?;
                return Ok(Some(stored.run));
            }
            let seq = Self::next_seq(s)?;
            let payload = serde_json::to_vec(&StoredRun {
                seq,
                run: run.clone(),
            })
            .map_err(io::Error::other)?;
            let mut batch = s.db.batch().durability(Some(PersistMode::Buffer));
            batch.insert(&s.meta, META_MAX_SEQ, seq.to_be_bytes());
            batch.insert(&s.runs, run.id.as_bytes(), payload);
            batch.insert(&s.runs_by_seq, seq.to_be_bytes(), run.id.as_bytes());
            batch.commit().map_err(zapdb_io)?;
            Ok(None)
        })
    }

    fn save_run(&self, run: &LocalResearchRun) -> io::Result<()> {
        self.with_db(|s| {
            let existing = s
                .runs
                .get(run.id.as_bytes())
                .map_err(zapdb_io)?
                .and_then(|v| serde_json::from_slice::<StoredRun>(v.as_ref()).ok());
            if let Some(prev) = existing {
                let payload = serde_json::to_vec(&StoredRun {
                    seq: prev.seq,
                    run: run.clone(),
                })
                .map_err(io::Error::other)?;
                s.runs.insert(run.id.as_bytes(), payload).map_err(zapdb_io)
            } else {
                let seq = Self::next_seq(s)?;
                let payload = serde_json::to_vec(&StoredRun {
                    seq,
                    run: run.clone(),
                })
                .map_err(io::Error::other)?;
                let mut batch = s.db.batch().durability(Some(PersistMode::Buffer));
                batch.insert(&s.meta, META_MAX_SEQ, seq.to_be_bytes());
                batch.insert(&s.runs, run.id.as_bytes(), payload);
                batch.insert(&s.runs_by_seq, seq.to_be_bytes(), run.id.as_bytes());
                batch.commit().map_err(zapdb_io)
            }
        })
    }

    pub fn list_runs(&self) -> io::Result<Vec<LocalResearchRun>> {
        self.with_db(|s| {
            let mut out = Vec::new();
            for item in s.runs_by_seq.iter().rev() {
                if out.len() >= 500 {
                    break;
                }
                let id_bytes = item.value().map_err(zapdb_io)?;
                if let Some(raw) = s.runs.get(id_bytes.as_ref()).map_err(zapdb_io)? {
                    if let Ok(parsed) = serde_json::from_slice::<StoredRun>(raw.as_ref()) {
                        out.push(parsed.run);
                    }
                }
            }
            Ok(out)
        })
    }

    pub fn get_run(&self, id: &str) -> io::Result<Option<LocalResearchRun>> {
        self.with_db(|s| {
            let raw = s.runs.get(id.as_bytes()).map_err(zapdb_io)?;
            Ok(raw
                .and_then(|v| serde_json::from_slice::<StoredRun>(v.as_ref()).ok())
                .map(|st| st.run))
        })
    }

    pub fn health(&self) -> Value {
        let vm_bin = discover_hanzo_vm();
        let runs = self.list_runs().unwrap_or_default();
        let running = runs.iter().filter(|r| r.status == "running").count();
        json!({
            "ok": true,
            "sandbox": if vm_bin.is_some() { "hanzo-vm" } else if self.allow_workspace { "workspace" } else { "unavailable" },
            "workspace_execution_enabled": self.allow_workspace,
            "hanzo_vm_available": vm_bin.is_some(),
            "hanzo_vm_bin": vm_bin.map(|p| p.display().to_string()),
            "runs_total": runs.len(),
            "runs_running": running,
        })
    }

    pub fn dir(&self) -> PathBuf {
        beside(&self.db_path)
    }

    /// hanzod is going: the commands of `lasting` runs stay, for the next one.
    pub fn leave(&self) {
        self.keeps.leave();
    }

    pub fn leaving(&self) -> bool {
        self.keeps.leaving()
    }

    /// Whether a `lasting` request for `id` made again now would get that run's own result:
    /// it has not started, it ended, or its command is still to be followed.
    pub fn resumable(&self, id: &str) -> bool {
        match self.get_run(id) {
            Ok(Some(run)) if run.status == "running" => {
                let Some(keep) = self.keeps.take(id) else {
                    return false;
                };
                let whole = keep.whole();
                // Only looked at: what it holds is not to be stopped with it.
                keep.close();
                whole
            }
            Ok(_) => true,
            Err(_) => false,
        }
    }

    /// Stops a run nobody will follow, and says it was interrupted.
    pub fn abandon(&self, id: &str) {
        drop(self.keeps.take(id));
        if let Err(e) = self.interrupt("hanzod", id) {
            eprintln!("hanzod research: could not save run {id} as interrupted: {e}");
        }
    }

    /// Abandons every run an earlier hanzod left that is not in `followed`.
    pub fn abandon_others(&self, followed: &std::collections::HashSet<String>) {
        for id in self.keeps.ids() {
            if !followed.contains(&id) {
                self.abandon(&id);
            }
        }
    }

    pub async fn execute(
        &self,
        who: &str,
        req: ExecuteResearchReq,
    ) -> io::Result<LocalResearchRun> {
        let benchmark = req.benchmark.trim().to_string();
        let command = req.command.trim().to_string();
        if benchmark.is_empty() || command.is_empty() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "benchmark and command are required",
            ));
        }

        let run_id = req
            .id
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_owned)
            .unwrap_or_else(next_run_id);
        validate_run_id(&run_id)?;
        let vm_bin = select_research_runtime(
            req.sandbox.as_deref(),
            self.allow_workspace || req.owner_host,
            discover_hanzo_vm(),
        )?;
        // A disposable VM has no host mounts. Never treat a caller-provided
        // directory or files left on the host as outputs of this guest.
        if vm_bin.is_some()
            && (req
                .workspace
                .as_deref()
                .is_some_and(|s| !s.trim().is_empty())
                || !req.artifact_paths.is_empty())
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "isolated VM jobs support guest-local files and captured output only",
            ));
        }
        let sandbox_kind = if vm_bin.is_some() {
            "hanzo-vm".to_string()
        } else {
            "workspace".to_string()
        };
        let request = request_digest(&req, &benchmark, &command);
        // A run in progress here is not to be followed twice, so it has no place to give.
        let keep = (cfg!(unix) && req.lasting)
            .then(|| self.keeps.take(&run_id))
            .flatten();
        let prior = self.get_run(&run_id)?;
        let since = keep.as_ref().and_then(|k| k.since()).filter(|_| {
            prior.as_ref().is_some_and(|p| {
                p.status == "running"
                    && p.owner == who
                    && p.request == request
                    && p.sandbox == sandbox_kind
            })
        });
        let prior = match prior {
            Some(prior) if since.is_none() => {
                return self.replayed(who, prior, &request, &sandbox_kind);
            }
            prior => prior,
        };
        let _active_guard = self.hold_active_guard();

        let workspace = match req
            .workspace
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            Some(ws) => PathBuf::from(ws),
            None => self.dir().join("workspaces").join(&run_id),
        };
        if since.is_none() {
            std::fs::create_dir_all(&workspace)?;
        }

        let commit_sha = detect_git_head(&workspace).await;
        let max_secs = req
            .max_compute_seconds
            .unwrap_or(DEFAULT_MAX_COMPUTE_SECONDS)
            .clamp(1, MAX_COMPUTE_SECONDS);
        let questions = req.questions.unwrap_or(1).max(1);

        let started_ts = now_secs();
        let fresh = || LocalResearchRun {
            owner: who.to_string(),
            request: request.clone(),
            job_result: None,
            id: run_id.clone(),
            hypothesis_id: req.hypothesis_id.clone(),
            candidate_id: req.candidate_id.clone(),
            study_id: req.study_id.clone(),
            benchmark: benchmark.clone(),
            split: req.split.trim().to_string(),
            system: req.system.trim().to_string(),
            workspace: workspace.display().to_string(),
            command: command.clone(),
            sandbox: sandbox_kind.clone(),
            status: "running".to_string(),
            completion: "partial".to_string(),
            questions,
            answered: 0,
            exit_code: None,
            commit_sha: commit_sha.clone(),
            started_at: rfc3339_utc(started_ts),
            ended_at: None,
            duration_ms: 0,
            artifacts: Vec::new(),
            error: None,
            output_tail: String::new(),
            blobs: Vec::new(),
        };
        // Of concurrent requests for one id, one reserves it and the rest are answered as
        // retries of that run.
        let mut record = match prior {
            Some(prior) => prior,
            None => {
                let record = fresh();
                if let Some(prior) = self.reserve_run(&record)? {
                    return self.replayed(who, prior, &request, &sandbox_kind);
                }
                record
            }
        };
        // From here the row says `running`. If this call is cancelled or returns early,
        // the guard saves it as interrupted, so the id is not wedged.
        let mut reserved = Reserved {
            research: self,
            who,
            id: run_id.clone(),
            done: false,
            kept: keep.is_some(),
        };
        self.ledger.record(
            who,
            if since.is_some() {
                "research.resume"
            } else {
                "research.start"
            },
            &format!("{} ({sandbox_kind}) on {benchmark}", record.id),
        );

        let t0 = Instant::now();
        let checked_out = match &req.checkout {
            _ if since.is_some() => Ok(false),
            Some(_) if vm_bin.is_some() => {
                Err("a repo run needs the host workspace, not an isolated VM".to_string())
            }
            Some(source) => source.into_dir(&workspace).await.map(|()| true),
            None => Ok(false),
        };
        let exec_outcome = match checked_out {
            Ok(fetched) => {
                if fetched {
                    record.commit_sha = detect_git_head(&workspace).await;
                    self.save_run(&record)?;
                }
                let vm = vm_bin.as_deref();
                match &keep {
                    Some(keep) => {
                        let again = since.is_some();
                        let (env, gpu) = (&req.env, req.gpu);
                        run_command_kept(
                            keep, again, &workspace, &command, vm, max_secs, env, gpu,
                        )
                        .await
                    }
                    None => {
                        run_command_bounded(&workspace, &command, vm, max_secs, &req.env, req.gpu)
                            .await
                    }
                }
            }
            Err(why) => Err(why),
        };
        let duration_ms = match since {
            Some(since) => now_secs().saturating_sub(since) * 1000,
            None => t0.elapsed().as_millis() as u64,
        };
        let ended_str = rfc3339_utc(now_secs());

        match exec_outcome {
            Ok((code, stdout, stderr, actual_sandbox)) => {
                record.sandbox = actual_sandbox;
                record.exit_code = Some(code);
                record.duration_ms = duration_ms;
                record.ended_at = Some(ended_str);

                // Always content-address the scrubbed execution transcript as a report artifact.
                let mut log_text = transcript(&stdout, &stderr);
                if log_text.is_empty() {
                    log_text.push_str(&format!("exit_code={code}\n"));
                }
                if code == 0 && who == "tasks-worker" {
                    record.job_result = explicit_job_result(&stdout);
                }
                record.output_tail = output_tail(&log_text).to_string();
                let log_bytes = log_text.into_bytes();
                let log_sha = sha256_hex(&log_bytes);
                let log_art = ArtifactDigest {
                    path: "execution.log".to_string(),
                    kind: "report".to_string(),
                    r#ref: format!("sha256:{log_sha}"),
                    sha256: log_sha,
                    bytes: log_bytes.len(),
                };
                record.artifacts.push(log_art.clone());
                record.blobs.push((log_art, log_bytes));

                // Hash declared output artifacts inside the workspace.
                for rel in &req.artifact_paths {
                    if let Some((art, bytes)) = hash_workspace_artifact(&workspace, rel) {
                        record.artifacts.push(art.clone());
                        record.blobs.push((art, bytes));
                    }
                }

                if code == 0 {
                    record.status = "complete".to_string();
                    record.answered = record.questions;
                    record.completion = if record.answered >= record.questions {
                        "complete".to_string()
                    } else {
                        "partial".to_string()
                    };
                } else {
                    record.status = "faulted".to_string();
                    record.answered = 0;
                    record.completion = "partial".to_string();
                    record.error = Some(format!("command exited with status {code}"));
                }
            }
            Err(err_msg) => {
                record.status = "faulted".to_string();
                record.completion = "partial".to_string();
                record.duration_ms = duration_ms;
                record.ended_at = Some(ended_str);
                record.error = Some(err_msg);
            }
        }

        self.save_run(&record)?;
        reserved.done = true;
        self.ledger.record(
            who,
            "research.finish",
            &format!("{} status={}", record.id, record.status),
        );
        Ok(record)
    }

    async fn handle(&self, who: &str, req: Request) -> Response {
        let path = req.path().to_string();
        let method = req.method.as_str();

        if method == "GET" && path == "/v1/research/standard" {
            let v: Value = serde_json::from_str(STANDARD_JSON).unwrap_or_else(|_| json!({}));
            return Response::json(200, &v);
        }
        if method == "GET" && (path == "/v1/research/health" || path == "/v1/research") {
            return Response::json(200, &self.health());
        }
        if path == "/v1/research/harnesses" {
            return self.handle_harnesses(&req);
        }
        if path == "/v1/research/bench" {
            return self.handle_bench(who, &req).await;
        }
        if path == "/v1/research/runs" {
            return match method {
                "GET" => match self.list_runs() {
                    Ok(data) => Response::json(200, &json!({ "total": data.len(), "data": data })),
                    Err(e) => Response::error(500, &e.to_string()),
                },
                "POST" => {
                    let exec_req: ExecuteResearchReq = match serde_json::from_slice(&req.body) {
                        Ok(r) => r,
                        Err(e) => return Response::error(400, &format!("invalid JSON body: {e}")),
                    };
                    match self.execute(who, exec_req).await {
                        Ok(run) => Response::json(200, &json!(run)),
                        Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {
                            Response::error(409, &e.to_string())
                        }
                        Err(e) if e.kind() == io::ErrorKind::InvalidInput => {
                            Response::error(422, &e.to_string())
                        }
                        Err(e) => Response::error(500, &e.to_string()),
                    }
                }
                _ => Response::error(405, "GET or POST /v1/research/runs"),
            };
        }
        if let Some(id) = path.strip_prefix("/v1/research/runs/") {
            let id = id.trim_matches('/');
            if method == "GET" && !id.is_empty() && !id.contains('/') {
                return match self.get_run(id) {
                    Ok(Some(run)) => Response::json(200, &json!(run)),
                    Ok(None) => Response::error(404, &format!("run {id} not found")),
                    Err(e) => Response::error(500, &e.to_string()),
                };
            }
        }
        Response::error(404, "unknown /v1/research route")
    }
}

impl Subsystem for Research {
    fn name(&self) -> &'static str {
        "research"
    }
    fn prefix(&self) -> &'static str {
        "/v1/research"
    }
    fn resident(&self) -> bool {
        true
    }
    fn start(&self) -> Fut<'_, io::Result<()>> {
        Box::pin(async { Ok(()) })
    }
    fn frame<'a>(&'a self, who: &'a str, req: Request) -> Fut<'a, io::Result<Reply>> {
        Box::pin(async move { Ok(Reply::Whole(self.handle(who, req).await)) })
    }
    fn stop(&self) -> Fut<'_, ()> {
        Box::pin(async {})
    }
}
