// Copyright (C) 2026, Hanzo AI, Inc. All rights reserved.
// SPDX-License-Identifier: BSD-3-Clause-Eco

//! This server: the local daemon for reads and writes, systemd for the restart.

use super::snapshot::{Cluster, Health};
use serde_json::{json, Value};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime};

use super::cli::UNIT;
/// Lifts the unit's `RefuseManualStop` for the moment the guard queues its restart.
const PERMIT: &str = "/run/systemd/system/hanzo.service.d/zz-restart-permit.conf";
const HTTP_TIMEOUT: Duration = Duration::from_secs(10);

pub struct Live {
    pub base: String,
}

fn get(url: String) -> Result<Value, String> {
    let res = ureq::get(&url).timeout(HTTP_TIMEOUT).call().map_err(|e| e.to_string())?;
    let text = res.into_string().map_err(|e| e.to_string())?;
    serde_json::from_str(&text).map_err(|e| e.to_string())
}

fn systemctl(args: &[&str]) -> Result<String, String> {
    let out =
        crate::proc::bg_std_cmd("systemctl").args(args).output().map_err(|e| format!("systemctl did not run: {e}"))?;
    if !out.status.success() {
        return Err(format!("systemctl {}: {}", args.join(" "), String::from_utf8_lossy(&out.stderr).trim()));
    }
    Ok(String::from_utf8_lossy(&out.stdout).trim().to_string())
}

/// The lease token the service was configured with, read from the file it names.
fn token() -> Result<String, String> {
    let env = systemctl(&["show", UNIT, "--property=Environment", "--value"])?;
    let file = env
        .split_whitespace()
        .find_map(|kv| kv.strip_prefix("HANZO_HA_LEASE_TOKEN_FILE="))
        .ok_or_else(|| format!("{UNIT} names no HANZO_HA_LEASE_TOKEN_FILE"))?;
    std::fs::read_to_string(file)
        .map(|t| t.trim().to_string())
        .map_err(|e| format!("lease token file (run as root): {e}"))
}

/// The permit drop-in exists only while this value does.
struct Permit(PathBuf);

impl Permit {
    fn open() -> Result<Self, String> {
        let path = Path::new(PERMIT);
        let dir = path.parent().ok_or("permit path has no directory")?;
        std::fs::create_dir_all(dir).map_err(|e| format!("{}: {e}", dir.display()))?;
        std::fs::write(path, "[Unit]\nRefuseManualStop=no\n").map_err(|e| format!("{PERMIT} (run as root): {e}"))?;
        let permit = Permit(path.to_path_buf());
        systemctl(&["daemon-reload"])?;
        Ok(permit)
    }
}

impl Drop for Permit {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.0);
        if let Err(e) = systemctl(&["daemon-reload"]) {
            eprintln!("hanzod host: the permit is removed but systemd was not reloaded: {e}");
        }
    }
}

impl Cluster for Live {
    async fn health(&self) -> Result<Health, String> {
        let v = get(format!("{}/v1/ha/health", self.base))?;
        serde_json::from_value(v).map_err(|e| e.to_string())
    }

    async fn read(&self, key: &str) -> Result<Option<(i64, Value)>, String> {
        let v = get(format!("{}/v1/ha/leases?key={key}", self.base))?;
        match v["exists"].as_bool() {
            Some(false) => Ok(None),
            Some(true) => Ok(Some((v["mod_rev"].as_i64().ok_or("no mod_rev")?, v["value"].clone()))),
            None => Err("not a lease reply".into()),
        }
    }

    async fn keys(&self, prefix: &str) -> Result<Vec<String>, String> {
        let v = get(format!("{}/v1/ha/leases?prefix={prefix}", self.base))?;
        serde_json::from_value(v["keys"].clone()).map_err(|_| "not a key listing".into())
    }

    async fn write(&self, key: &str, value: &Value, rev: Option<i64>) -> Result<bool, String> {
        let (path, body) = match rev {
            None => ("create", json!({ "key": key, "value": value })),
            Some(r) => ("cas", json!({ "key": key, "value": value, "expected_mod_rev": r })),
        };
        let res = ureq::post(&format!("{}/v1/ha/leases/{path}", self.base))
            .timeout(HTTP_TIMEOUT)
            .set("Authorization", &format!("Bearer {}", token()?))
            .set("Content-Type", "application/json")
            .send_string(&body.to_string());
        match res {
            Ok(_) => Ok(true),
            Err(ureq::Error::Status(409, _)) => Ok(false),
            Err(e) => Err(e.to_string()),
        }
    }

    async fn upgrade(&self) -> Result<Option<String>, String> {
        upgrade_hold(&get(format!("{}/v1/ha/upgrade", self.base))?)
    }

    fn permit_open(&self) -> bool {
        Path::new(PERMIT).exists()
    }

    fn now(&self) -> SystemTime {
        SystemTime::now()
    }

    async fn sleep(&self, d: Duration) {
        tokio::time::sleep(d).await;
    }

    fn service_marker(&self) -> Result<String, String> {
        systemctl(&["show", UNIT, "--property=ExecMainStartTimestampMonotonic", "--value"])
    }

    /// Queued without waiting, so the permit is withdrawn while the job runs:
    /// systemd judges the refusal when the job is asked for, not when it runs.
    async fn restart_service(&self) -> Result<(), String> {
        let _permit = Permit::open()?;
        systemctl(&["restart", "--no-block", UNIT]).map(|_| ())
    }

    fn journal(&self, line: &str) {
        let line = line.replace('\n', " ");
        // The terminal may be gone by now; that must not stop a restart half way.
        let _ = writeln!(std::io::stdout(), "{line}");
        #[cfg(unix)]
        {
            let datagram = format!("SYSLOG_IDENTIFIER=hanzod-restart\nPRIORITY=5\nMESSAGE={line}\n");
            let sent = std::os::unix::net::UnixDatagram::unbound()
                .and_then(|s| s.send_to(datagram.as_bytes(), "/run/systemd/journal/socket"));
            if let Err(e) = sent {
                eprintln!("hanzod host: not written to the journal: {e}");
            }
        }
    }
}

/// A rollout is in flight when its lock is held or this node still waits its turn.
pub(super) fn upgrade_hold(v: &Value) -> Result<Option<String>, String> {
    let action = v["local_decision"]["action"].as_str().ok_or("not an upgrade reply")?;
    if !v["lock"].is_null() {
        return Ok(Some(format!("a rolling upgrade holds its lock: {}", v["lock"])));
    }
    Ok(match action {
        "lock_held_by_other" | "waiting_for_peer" | "waiting_for_peers_before_leader" | "proceed" => {
            Some(format!("a rolling upgrade is in flight ({action})"))
        }
        _ => None,
    })
}

/// Variables that name the agent or session a command came from.
const AGENT_VARS: &[&str] = &[
    "AI_AGENT",
    "CLAUDECODE",
    "CLAUDE_CODE_SESSION_ID",
    "CODEX_SESSION_ID",
    "CODEX_THREAD_ID",
    "GEMINI_CLI",
    "HANZO_AGENT",
    "HANZO_SESSION_ID",
    "SSH_CONNECTION",
];

/// Who is asking: the user behind `sudo`, and any agent or session named in this
/// process or one above it (`sudo` drops the environment; its parents keep it).
pub fn caller() -> String {
    let var = |k: &str| std::env::var(k).ok().filter(|v| !v.is_empty());
    let user = var("SUDO_USER").or_else(|| var("USER")).unwrap_or_else(|| "unknown".into());
    let mut found = std::collections::BTreeMap::new();
    for k in AGENT_VARS {
        if let Some(v) = var(k) {
            found.insert(k.to_string(), v);
        }
    }
    let mut pid = std::process::id();
    for _ in 0..12 {
        let Ok(status) = std::fs::read_to_string(format!("/proc/{pid}/status")) else { break };
        let parent = status.lines().find_map(|l| l.strip_prefix("PPid:")).and_then(|v| v.trim().parse::<u32>().ok());
        let Some(parent) = parent.filter(|p| *p > 1) else { break };
        pid = parent;
        let Ok(env) = std::fs::read(format!("/proc/{pid}/environ")) else { continue };
        for kv in env.split(|b| *b == 0) {
            let Some((k, v)) = std::str::from_utf8(kv).ok().and_then(|kv| kv.split_once('=')) else { continue };
            if AGENT_VARS.contains(&k) {
                found.entry(k.to_string()).or_insert_with(|| v.to_string());
            }
        }
    }
    let mut by = format!("user={user}");
    for (k, v) in found {
        by.push_str(&format!(" {k}={}", v.chars().filter(|c| !c.is_control()).take(64).collect::<String>()));
    }
    by
}
