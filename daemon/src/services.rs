// Copyright (C) 2026, Hanzo AI, Inc. All rights reserved.
// SPDX-License-Identifier: BSD-3-Clause-Eco

//! `/v1/services`: Declarative host service supervisor inside `hanzod`.
//!
//! Reads `"services"` from `hanzod.json` and supervises helper daemons (`hanzo-router`, `enso`,
//! `zen`, `hanzo beat`, `hanzo-mcp`, `hanzo-git-runner`, `dds-server`, `hanzo-status`, etc.) as
//! managed child processes of `hanzo.service` (`hanzod`), eliminating extra OS service units.

use crate::table::{Fut, Reply, Subsystem};
use crate::zap::{Request, Response};
use serde::Deserialize;
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::fs::OpenOptions;
use std::io;
use std::os::unix::process::CommandExt;
use std::path::Path;
use std::process::Stdio;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use tokio::process::{Child, Command};
use tokio::sync::{Mutex, Notify};

fn default_true() -> bool {
    true
}
fn default_restart_secs() -> u64 {
    3
}
fn default_stop_timeout_secs() -> u64 {
    10
}

fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

#[derive(Clone, Debug, Deserialize)]
pub struct ServiceSpec {
    pub name: String,
    #[serde(default = "default_true")]
    pub enabled: bool,
    pub command: String,
    #[serde(default)]
    pub args: Vec<String>,
    #[serde(default)]
    pub workdir: Option<String>,
    #[serde(default)]
    pub env_files: Vec<String>,
    #[serde(default)]
    pub env: BTreeMap<String, String>,
    #[serde(default)]
    pub log_file: Option<String>,
    #[serde(default = "default_restart_secs")]
    pub restart_secs: u64,
    #[serde(default)]
    pub max_runtime_secs: Option<u64>,
    #[serde(default = "default_stop_timeout_secs")]
    pub stop_timeout_secs: u64,
}

fn valid_service_name(name: &str) -> bool {
    !name.is_empty()
        && name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-'))
}

/// Parses systemd-style `EnvironmentFile` lines without ever logging values.
pub fn parse_env_file_str(contents: &str) -> Vec<(String, String)> {
    let mut out = Vec::new();
    for raw in contents.lines() {
        let line = raw.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let line = line.strip_prefix("export ").map(str::trim_start).unwrap_or(line);
        let Some((k, v)) = line.split_once('=') else {
            continue;
        };
        let key = k.trim();
        if key.is_empty() {
            continue;
        }
        let val = v.trim();
        let unquoted = if (val.starts_with('"') && val.ends_with('"') && val.len() >= 2)
            || (val.starts_with('\'') && val.ends_with('\'') && val.len() >= 2)
        {
            &val[1..val.len() - 1]
        } else {
            val
        };
        out.push((key.to_string(), unquoted.to_string()));
    }
    out
}

pub fn load_env_files(paths: &[String]) -> io::Result<BTreeMap<String, String>> {
    let mut merged = BTreeMap::new();
    for raw in paths {
        let (optional, path_str) = match raw.strip_prefix('-') {
            Some(p) => (true, p),
            None => (false, raw.as_str()),
        };
        match std::fs::read_to_string(path_str) {
            Ok(text) => {
                for (k, v) in parse_env_file_str(&text) {
                    merged.insert(k, v);
                }
            }
            Err(e) if optional && e.kind() == io::ErrorKind::NotFound => continue,
            Err(e) => {
                return Err(io::Error::new(
                    e.kind(),
                    format!("env_file '{path_str}': {e}"),
                ))
            }
        }
    }
    Ok(merged)
}

#[derive(Default)]
struct ServiceState {
    desired: bool,
    running: bool,
    pid: Option<u32>,
    restarts: u64,
    started_at: Option<u64>,
    last_exit: Option<String>,
    restart_seq: u64,
    child: Option<Child>,
}

struct ManagedService {
    spec: ServiceSpec,
    state: Mutex<ServiceState>,
    stop_lock: Mutex<()>,
    notify: Notify,
}

impl ManagedService {
    fn new(spec: ServiceSpec) -> Arc<Self> {
        let desired = spec.enabled;
        Arc::new(Self {
            spec,
            state: Mutex::new(ServiceState {
                desired,
                ..Default::default()
            }),
            stop_lock: Mutex::new(()),
            notify: Notify::new(),
        })
    }

    async fn status_json(&self) -> Value {
        let st = self.state.lock().await;
        json!({
            "name": self.spec.name,
            "enabled": st.desired,
            "running": st.running,
            "pid": st.pid,
            "restarts": st.restarts,
            "started_at": st.started_at,
            "last_exit": st.last_exit,
        })
    }
}

pub struct ServicesManager {
    services: Vec<Arc<ManagedService>>,
    shutdown: AtomicBool,
}

impl ServicesManager {
    pub fn from_config(cfg: &Value) -> Arc<Self> {
        let mut parsed = Vec::new();
        let mut seen = std::collections::BTreeSet::new();
        if let Some(arr) = cfg.get("services").and_then(|v| v.as_array()) {
            for item in arr {
                match serde_json::from_value::<ServiceSpec>(item.clone()) {
                    Ok(spec) if valid_service_name(&spec.name) && seen.insert(spec.name.clone()) => {
                        parsed.push(ManagedService::new(spec));
                    }
                    Ok(spec) => {
                        eprintln!("hanzod services: ignoring invalid or duplicate service '{}'", spec.name);
                    }
                    Err(e) => {
                        eprintln!("hanzod services: ignoring malformed service spec: {e}");
                    }
                }
            }
        }
        Arc::new(Self {
            services: parsed,
            shutdown: AtomicBool::new(false),
        })
    }

    pub fn spawn_all(self: &Arc<Self>) {
        for svc in &self.services {
            let mgr = Arc::clone(self);
            let svc = Arc::clone(svc);
            tokio::spawn(async move {
                run_supervisor(mgr, svc).await;
            });
        }
    }

    pub async fn stop_all(&self) {
        self.shutdown.store(true, Ordering::Release);
        let mut handles = Vec::with_capacity(self.services.len());
        for svc in &self.services {
            svc.notify.notify_waiters();
            let svc = Arc::clone(svc);
            handles.push(tokio::spawn(async move {
                terminate_current(&svc, "daemon shutdown").await;
            }));
        }
        for h in handles {
            let _ = h.await;
        }
    }

    fn find(&self, name: &str) -> Option<&Arc<ManagedService>> {
        self.services.iter().find(|s| s.spec.name == name)
    }
}

async fn send_sigterm(pid: u32) {
    #[cfg(unix)]
    unsafe {
        libc::kill(pid as libc::pid_t, libc::SIGTERM);
    }
    #[cfg(not(unix))]
    let _ = pid;
}

async fn kill_and_wait(child: &mut Child, timeout_secs: u64) -> String {
    if let Some(pid) = child.id() {
        send_sigterm(pid).await;
    } else {
        let _ = child.start_kill();
    }
    let deadline = Duration::from_secs(timeout_secs.max(1));
    match tokio::time::timeout(deadline, child.wait()).await {
        Ok(Ok(status)) => format!("stopped ({status})"),
        Ok(Err(e)) => format!("wait error: {e}"),
        Err(_) => {
            let _ = child.start_kill();
            let _ = tokio::time::timeout(Duration::from_secs(2), child.wait()).await;
            "killed after stop timeout".to_string()
        }
    }
}

async fn terminate_current(svc: &Arc<ManagedService>, reason: &str) {
    let _g = svc.stop_lock.lock().await;
    let mut child_opt = {
        let mut st = svc.state.lock().await;
        st.child.take()
    };
    if let Some(ref mut child) = child_opt {
        let exit_msg = kill_and_wait(child, svc.spec.stop_timeout_secs).await;
        let mut st = svc.state.lock().await;
        st.running = false;
        st.pid = None;
        st.last_exit = Some(format!("{reason}: {exit_msg}"));
    } else {
        let mut st = svc.state.lock().await;
        st.running = false;
        st.pid = None;
    }
}

fn spawn_child_process(spec: &ServiceSpec) -> io::Result<Child> {
    let mut env_map = load_env_files(&spec.env_files)?;
    for (k, v) in &spec.env {
        env_map.insert(k.clone(), v.clone());
    }

    let (stdout_cfg, stderr_cfg) = if let Some(ref log_path) = spec.log_file {
        let p = Path::new(log_path);
        if let Some(parent) = p.parent() {
            let _ = std::fs::create_dir_all(parent);
        }
        let f_out = OpenOptions::new().create(true).append(true).open(p)?;
        let f_err = f_out.try_clone()?;
        (Stdio::from(f_out), Stdio::from(f_err))
    } else {
        (Stdio::null(), Stdio::null())
    };

    let mut std_cmd = std::process::Command::new(&spec.command);
    std_cmd
        .args(&spec.args)
        .stdin(Stdio::null())
        .stdout(stdout_cfg)
        .stderr(stderr_cfg)
        .envs(env_map);
    if let Some(ref wd) = spec.workdir {
        std_cmd.current_dir(wd);
    }
    #[cfg(target_os = "linux")]
    unsafe {
        std_cmd.pre_exec(|| {
            libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGTERM);
            Ok(())
        });
    }

    let mut cmd = Command::from(std_cmd);
    cmd.kill_on_drop(false);
    cmd.spawn()
}

async fn run_supervisor(mgr: Arc<ServicesManager>, svc: Arc<ManagedService>) {
    let base_backoff = svc.spec.restart_secs.max(1);
    let mut backoff = base_backoff;

    while !mgr.shutdown.load(Ordering::Acquire) {
        let (desired, seq_at_start) = {
            let st = svc.state.lock().await;
            (st.desired, st.restart_seq)
        };
        if !desired {
            svc.notify.notified().await;
            continue;
        }

        let started_instant = Instant::now();
        match spawn_child_process(&svc.spec) {
            Ok(child) => {
                let pid = child.id();
                {
                    let mut st = svc.state.lock().await;
                    st.running = true;
                    st.pid = pid;
                    st.started_at = Some(unix_now());
                    st.child = Some(child);
                }

                let max_rt = svc.spec.max_runtime_secs.filter(|&s| s > 0).map(Duration::from_secs);
                loop {
                    if mgr.shutdown.load(Ordering::Acquire) {
                        terminate_current(&svc, "shutdown").await;
                        return;
                    }
                    let (still_desired, cur_seq) = {
                        let st = svc.state.lock().await;
                        (st.desired, st.restart_seq)
                    };
                    if !still_desired {
                        terminate_current(&svc, "stopped by api").await;
                        break;
                    }
                    if cur_seq != seq_at_start {
                        terminate_current(&svc, "restarted by api").await;
                        backoff = base_backoff;
                        break;
                    }
                    if let Some(limit) = max_rt {
                        if started_instant.elapsed() >= limit {
                            terminate_current(&svc, "recycled after max_runtime_secs").await;
                            let mut st = svc.state.lock().await;
                            st.restarts = st.restarts.saturating_add(1);
                            backoff = base_backoff;
                            break;
                        }
                    }

                    // Poll child without holding the state mutex so API calls never stall.
                    let exited = {
                        let mut st = svc.state.lock().await;
                        match st.child.as_mut() {
                            Some(c) => match c.try_wait() {
                                Ok(Some(status)) => {
                                    st.child = None;
                                    st.running = false;
                                    st.pid = None;
                                    st.last_exit = Some(format!("exited ({status})"));
                                    st.restarts = st.restarts.saturating_add(1);
                                    Some(true)
                                }
                                Ok(None) => None,
                                Err(e) => {
                                    st.child = None;
                                    st.running = false;
                                    st.pid = None;
                                    st.last_exit = Some(format!("wait error: {e}"));
                                    st.restarts = st.restarts.saturating_add(1);
                                    Some(true)
                                }
                            },
                            None => Some(false),
                        }
                    };
                    if exited.is_some() {
                        if started_instant.elapsed() >= Duration::from_secs(10) {
                            backoff = base_backoff;
                        } else {
                            backoff = (backoff.saturating_mul(2)).min(30);
                        }
                        break;
                    }

                    tokio::select! {
                        _ = tokio::time::sleep(Duration::from_millis(250)) => {}
                        _ = svc.notify.notified() => {}
                    }
                }
            }
            Err(e) => {
                let mut st = svc.state.lock().await;
                st.running = false;
                st.pid = None;
                st.last_exit = Some(format!("spawn error: {e}"));
                st.restarts = st.restarts.saturating_add(1);
                backoff = (backoff.saturating_mul(2)).min(30);
            }
        }

        if mgr.shutdown.load(Ordering::Acquire) {
            return;
        }
        let still_desired = svc.state.lock().await.desired;
        if still_desired {
            tokio::select! {
                _ = tokio::time::sleep(Duration::from_secs(backoff)) => {}
                _ = svc.notify.notified() => {}
            }
        }
    }
}

impl Subsystem for ServicesManager {
    fn name(&self) -> &'static str {
        "services"
    }

    fn prefix(&self) -> &'static str {
        "/v1/services"
    }

    fn resident(&self) -> bool {
        true
    }

    fn start(&self) -> Fut<'_, io::Result<()>> {
        Box::pin(async { Ok(()) })
    }

    fn frame<'a>(&'a self, _who: &'a str, req: Request) -> Fut<'a, io::Result<Reply>> {
        Box::pin(async move {
            let path = req.path().to_string();
            let method = req.method.as_str();
            if method == "GET" && path == "/v1/services" {
                let mut list = Vec::with_capacity(self.services.len());
                for s in &self.services {
                    list.push(s.status_json().await);
                }
                return Ok(Reply::Whole(Response::json(200, &json!({ "services": list }))));
            }
            if method == "POST" {
                if let Some(rest) = path.strip_prefix("/v1/services/") {
                    let parts: Vec<&str> = rest.split('/').collect();
                    if parts.len() == 2 {
                        let (name, action) = (parts[0], parts[1]);
                        let Some(svc) = self.find(name) else {
                            return Ok(Reply::Whole(Response::error(404, "unknown service")));
                        };
                        match action {
                            "stop" => {
                                {
                                    let mut st = svc.state.lock().await;
                                    st.desired = false;
                                }
                                svc.notify.notify_waiters();
                                terminate_current(svc, "stopped by api").await;
                                return Ok(Reply::Whole(Response::json(
                                    200,
                                    &json!({ "ok": true, "service": name, "action": "stop" }),
                                )));
                            }
                            "start" => {
                                {
                                    let mut st = svc.state.lock().await;
                                    st.desired = true;
                                }
                                svc.notify.notify_waiters();
                                return Ok(Reply::Whole(Response::json(
                                    200,
                                    &json!({ "ok": true, "service": name, "action": "start" }),
                                )));
                            }
                            "restart" => {
                                {
                                    let mut st = svc.state.lock().await;
                                    st.desired = true;
                                    st.restart_seq = st.restart_seq.saturating_add(1);
                                }
                                svc.notify.notify_waiters();
                                return Ok(Reply::Whole(Response::json(
                                    200,
                                    &json!({ "ok": true, "service": name, "action": "restart" }),
                                )));
                            }
                            _ => {}
                        }
                    }
                }
            }
            Ok(Reply::Whole(Response::error(404, "unknown services route")))
        })
    }

    fn stop(&self) -> Fut<'_, ()> {
        Box::pin(async move {
            self.stop_all().await;
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;
    use tempfile::NamedTempFile;

    #[test]
    fn parse_env_file_handles_comments_quotes_and_optional_missing() {
        let mut f = NamedTempFile::new().unwrap();
        writeln!(f, "# comment\n\nFOO=bar\nQUOTED=\"hello world\"\nSINGLE='abc'\nexport X=1=2").unwrap();
        let loaded = load_env_files(&[
            "-/nonexistent-optional-env-file-99999".to_string(),
            f.path().to_string_lossy().to_string(),
        ])
        .unwrap();
        assert_eq!(loaded.get("FOO").map(String::as_str), Some("bar"));
        assert_eq!(loaded.get("QUOTED").map(String::as_str), Some("hello world"));
        assert_eq!(loaded.get("SINGLE").map(String::as_str), Some("abc"));
        assert_eq!(loaded.get("X").map(String::as_str), Some("1=2"));

        let err = load_env_files(&["/nonexistent-required-env-file-99999".to_string()]);
        assert!(err.is_err());
    }

    #[tokio::test]
    async fn spawn_status_restart_and_graceful_stop() {
        let cfg = json!({
            "services": [
                {
                    "name": "sleeper",
                    "command": "/bin/sh",
                    "args": ["-c", "exec sleep 30"],
                    "restart_secs": 1,
                    "stop_timeout_secs": 2
                }
            ]
        });
        let mgr = ServicesManager::from_config(&cfg);
        mgr.spawn_all();

        let mut pid1 = None;
        for _ in 0..20 {
            let Reply::Whole(resp) = mgr
                .frame(
                    "local",
                    Request {
                        method: "GET".into(),
                        target: "/v1/services".into(),
                        headers: vec![],
                        body: vec![],
                    },
                )
                .await
                .unwrap()
            else {
                panic!("expected Whole");
            };
            let v: Value = serde_json::from_slice(&resp.body).unwrap();
            if v["services"][0]["running"].as_bool() == Some(true) {
                pid1 = v["services"][0]["pid"].as_u64();
                break;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        assert!(pid1.is_some(), "service failed to start");

        // Trigger POST /v1/services/sleeper/restart and confirm new PID.
        let Reply::Whole(rresp) = mgr
            .frame(
                "local",
                Request {
                    method: "POST".into(),
                    target: "/v1/services/sleeper/restart".into(),
                    headers: vec![],
                    body: vec![],
                },
            )
            .await
            .unwrap()
        else {
            panic!("expected Whole");
        };
        assert_eq!(rresp.status, 200);
        let mut pid2 = None;
        for _ in 0..30 {
            let Reply::Whole(resp) = mgr
                .frame(
                    "local",
                    Request {
                        method: "GET".into(),
                        target: "/v1/services".into(),
                        headers: vec![],
                        body: vec![],
                    },
                )
                .await
                .unwrap()
            else {
                panic!("expected Whole");
            };
            let v: Value = serde_json::from_slice(&resp.body).unwrap();
            let cur_pid = v["services"][0]["pid"].as_u64();
            if v["services"][0]["running"].as_bool() == Some(true)
                && cur_pid.is_some()
                && cur_pid != pid1
            {
                pid2 = cur_pid;
                break;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        assert!(pid2.is_some(), "service did not respawn with a new PID after restart");

        mgr.stop_all().await;
        let Reply::Whole(resp) = mgr
            .frame(
                "local",
                Request {
                    method: "GET".into(),
                    target: "/v1/services".into(),
                    headers: vec![],
                    body: vec![],
                },
            )
            .await
            .unwrap()
        else {
            panic!("expected Whole");
        };
        let v: Value = serde_json::from_slice(&resp.body).unwrap();
        assert_eq!(v["services"][0]["running"].as_bool(), Some(false));
    }

    #[tokio::test]
    async fn crash_triggers_backoff_restart() {
        let cfg = json!({
            "services": [
                {
                    "name": "crasher",
                    "command": "/bin/sh",
                    "args": ["-c", "exit 1"],
                    "restart_secs": 1
                }
            ]
        });
        let mgr = ServicesManager::from_config(&cfg);
        mgr.spawn_all();
        let mut restarts = 0;
        for _ in 0..40 {
            let Reply::Whole(resp) = mgr
                .frame(
                    "local",
                    Request {
                        method: "GET".into(),
                        target: "/v1/services".into(),
                        headers: vec![],
                        body: vec![],
                    },
                )
                .await
                .unwrap()
            else {
                panic!("expected Whole");
            };
            let v: Value = serde_json::from_slice(&resp.body).unwrap();
            restarts = v["services"][0]["restarts"].as_u64().unwrap_or(0);
            if restarts >= 2 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        mgr.stop_all().await;
        assert!(restarts >= 2, "expected >=2 restarts, got {restarts}");
    }
}
