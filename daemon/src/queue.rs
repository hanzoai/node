// Copyright (C) 2026, Hanzo AI, Inc. All rights reserved.
// SPDX-License-Identifier: BSD-3-Clause-Eco

//! `hanzod queue` and `hanzod admit`: the one way to put GPU work on the fleet.
//!
//! A job is an activity on the `gpu` namespace of the cloud workflow engine.
//! Jobs ride the `queue:<device id>` and `gpu:<gpu id>` names, claimed highest
//! priority first (P1-P4), FIFO within a priority (see
//! `tasks_worker::claim_queues`), natively by `hanzod`'s unified embedded worker
//! (and optionally by a standalone `hanzod worker` in `queue_only` mode). A
//! machine is addressed by the id the cloud registry issued it (`GET /v1/devices`),
//! or a specific GPU on it (`GET /v1/gpus`), never by its hostname.

use serde_json::{json, Value};
use std::collections::HashSet;
use std::time::Duration;

const MAX_LIST_PAGES: usize = 50;
pub const DEFAULT_NAMESPACE: &str = "gpu";

pub(crate) fn api_for_host(host: &str) -> String {
    format!("{}/v1/gpus/runs", host.trim_end_matches('/'))
}

fn api() -> String {
    let host = std::env::var("HANZO_API_URL")
        .ok()
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| "https://api.hanzo.ai".into());
    api_for_host(&host)
}
const USAGE: &str = "usage:
  hanzod queue submit [--name N] --target DEVICE_ID|GPU_ID [--class p1|p2|p3|p4] [--attempts N]
        [--backend NVFP4|CUDA|ROCM|METAL|VULKAN|CPU] [--cpus N] [--memory-gb N] [--disk-gb N]
        [--timeout SECS] [--lease DURATION] [--model PATH] [--out DIR]
        [--candidate ID] [--study ID] [--benchmark NAME] [--hypothesis ID] -- COMMAND...
  hanzod queue ls [--limit N]
  hanzod queue get ID
  hanzod queue cancel ID
  hanzod admit [--memory-gb N] [--disk-gb N] [--min-memory-gb N] [--min-disk-gb N]

  --lease (default 20m, 45s to 1h): a longer lease lets a running job ride out a longer loss of contact
  with the queue, but a job on a dead machine waits that long before the queue gives up on it.";

#[derive(Debug, PartialEq)]
pub struct Submission {
    pub id: String,
    pub queue: String,
    pub input: Value,
    /// How long the job's lease runs between accepted heartbeats.
    pub lease: Duration,
}

const DEFAULT_LEASE: Duration = Duration::from_secs(20 * 60);
const LEASES: std::ops::RangeInclusive<Duration> =
    Duration::from_secs(45)..=Duration::from_secs(60 * 60);

/// Builds the queue name and job input from `submit` arguments.
pub fn build(args: &[String], stamp: u64) -> Result<Submission, String> {
    let (flags, cmd) = match args.iter().position(|a| a == "--") {
        Some(i) => (&args[..i], &args[i + 1..]),
        None => (args, &args[args.len()..]),
    };
    if cmd.is_empty() {
        return Err("a command is required after `--`".into());
    }
    let (mut name, mut target, mut prio) = (String::new(), String::new(), "p3".to_string());
    let mut target_gpu: Option<(String, usize)> = None;
    let mut attempts: u64 = 2;
    let mut lease = DEFAULT_LEASE;
    let mut input = json!({});
    let mut it = flags.iter();
    while let Some(f) = it.next() {
        let mut val = || it.next().cloned().ok_or(format!("{f} needs a value"));
        match f.as_str() {
            "--name" => name = crate::tasks_worker::sanitize_hostname(&val()?),
            "--target" => {
                let id = val()?;
                if crate::tasks_worker::is_device_id(&id) {
                    target = id;
                    target_gpu = None;
                } else if let Some((_, gpu_idx)) = crate::tasks_worker::parse_gpu_id(&id) {
                    target_gpu = Some((id, gpu_idx));
                    target.clear();
                } else {
                    return Err(format!(
                        "--target is a device id (dev_ and 32 hex digits, from `GET /v1/devices`) or gpu id (<device_id>-gpu<index>, from `GET /v1/gpus`), not {id}"
                    ));
                }
            }
            "--class" => prio = val()?.to_ascii_lowercase(),
            "--attempts" => {
                attempts = val()?
                    .parse()
                    .map_err(|_| "--attempts must be a whole number".to_string())?
            }
            "--lease" => {
                let text = val()?;
                lease = crate::tasks_worker::parse_duration(&text)
                    .filter(|d| LEASES.contains(d))
                    .ok_or_else(|| {
                        format!("--lease is a duration from 45s to 1h, such as 20m, not {text}")
                    })?;
            }
            "--backend" => input["required_backend"] = json!(val()?.to_ascii_uppercase()),
            "--cpus" | "--memory-gb" | "--disk-gb" | "--timeout" => {
                let key = match f.as_str() {
                    "--cpus" => "cpus",
                    "--memory-gb" => "memory_gb",
                    "--disk-gb" => "disk_gb",
                    _ => "max_compute_seconds",
                };
                let n: u64 = val()?
                    .parse()
                    .map_err(|_| format!("{f} must be a whole number"))?;
                input[key] = json!(n);
            }
            "--model" => input["model_path"] = json!(val()?),
            "--out" => input["outputs_dir"] = json!(val()?),
            "--candidate" | "--study" | "--benchmark" | "--hypothesis" => {
                let v = val()?;
                let trimmed = v.trim();
                if trimmed.is_empty() {
                    return Err(format!("{f} cannot be empty"));
                }
                let key = match f.as_str() {
                    "--candidate" => "candidate_id",
                    "--study" => "study_id",
                    "--benchmark" => "benchmark",
                    _ => "hypothesis_id",
                };
                input[key] = json!(trimmed);
            }
            other => return Err(format!("unknown flag {other}")),
        }
    }
    let tier = match prio.as_str() {
        c @ ("p1" | "p2" | "p3" | "p4") => format!(".{c}"),
        c => return Err(format!("class must be p1, p2, p3 or p4, not {c}")),
    };
    // NVFP4 is a Blackwell-only backend; the worker enforces it, the queue
    // name only narrows who looks.
    let queue = if let Some((gpu_id, gpu_idx)) = target_gpu {
        input["gpu_id"] = json!(gpu_id);
        input["gpu_index"] = json!(gpu_idx);
        format!("gpu:{gpu_id}")
    } else if target.is_empty() {
        return Err("name the computer: --target <device id> or --gpu <gpu id>".to_string());
    } else {
        format!("queue:{target}{tier}")
    };
    if name.is_empty() {
        name = "job".into();
    }
    input["name"] = json!(name);
    input["attempts"] = json!(attempts);
    // One argument is a shell line, verbatim (pipes, `&&`); several are argv and
    // are quoted so spaces and quotes survive.
    let mut command = if cmd.len() == 1 {
        cmd[0].clone()
    } else {
        cmd.iter().map(|a| shq(a)).collect::<Vec<_>>().join(" ")
    };
    if let Some(dir) = input.get("outputs_dir").and_then(Value::as_str) {
        command = format!(
            "mkdir -p {d} && OUTPUTS_DIR={d} && export OUTPUTS_DIR && {command}",
            d = shq(dir)
        );
    }
    input["command"] = json!(command);
    Ok(Submission {
        id: format!("{name}-{stamp}-{:04x}", nonce()),
        queue,
        input,
        lease,
    })
}

fn shq(a: &str) -> String {
    format!("'{}'", a.replace('\'', "'\\''"))
}

enum ApiError {
    NotFound(String),
    Other(String),
}

impl From<ApiError> for String {
    fn from(err: ApiError) -> Self {
        match err {
            ApiError::NotFound(s) | ApiError::Other(s) => s,
        }
    }
}

fn request_json(
    base_url: &str,
    tok: &str,
    method: &str,
    path: &str,
    body: Option<Value>,
) -> Result<Value, ApiError> {
    let req = crate::zap_client::shared_http_agent()
        .request(method, &format!("{base_url}{path}"))
        .timeout(Duration::from_secs(20))
        .set("Authorization", &format!("Bearer {tok}"));
    let res = match body {
        Some(b) => req
            .set("Content-Type", "application/json")
            .send_string(&b.to_string()),
        None => req.call(),
    };
    match res {
        Ok(r) => Ok(serde_json::from_reader(r.into_reader()).unwrap_or(Value::Null)),
        Err(ureq::Error::Status(404, r)) => Err(ApiError::NotFound(format!(
            "HTTP 404: {}",
            r.into_string().unwrap_or_default()
        ))),
        Err(ureq::Error::Status(c, r)) => Err(ApiError::Other(format!(
            "HTTP {c}: {}",
            r.into_string().unwrap_or_default()
        ))),
        Err(e) => Err(ApiError::Other(e.to_string())),
    }
}

fn auth_token() -> Result<String, String> {
    crate::me::fresh_token().ok_or_else(|| "not signed in: run `hanzo auth login`".into())
}

fn call(method: &str, path: &str, body: Option<Value>) -> Result<Value, String> {
    let tok = auth_token()?;
    request_json(&api(), &tok, method, path, body).map_err(Into::into)
}

fn is_terminal_status(status: &str) -> bool {
    let up = status.to_ascii_uppercase();
    up.contains("COMPLETED")
        || up.contains("SUCCEEDED")
        || up.contains("FAILED")
        || up.contains("CANCELED")
        || up.contains("CANCELLED")
        || up.contains("TERMINATED")
        || up.contains("TIMED_OUT")
}

fn encode_query_component(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for b in s.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
            out.push(b as char);
        } else {
            use std::fmt::Write;
            let _ = write!(&mut out, "%{b:02X}");
        }
    }
    out
}

fn runs_list_path(cursor: Option<&str>) -> String {
    match cursor {
        Some(c) if !c.is_empty() => format!("?cursor={}", encode_query_component(c)),
        _ => String::new(),
    }
}

fn extract_next_cursor(listed: &Value) -> Option<String> {
    listed
        .get("nextCursor")
        .or_else(|| listed.get("next_cursor"))
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(String::from)
}

fn resolve_execution(base_url: &str, tok: &str, id: &str) -> Result<(String, String), String> {
    let extract = |x: &Value| -> Option<(String, String, bool)> {
        let wf = x
            .get("job_id")
            .or_else(|| x.get("id"))
            .or_else(|| x.pointer("/execution/workflowId"))
            .and_then(Value::as_str)?;
        let run = x
            .get("run_id")
            .or_else(|| x.pointer("/execution/runId"))
            .and_then(Value::as_str)
            .unwrap_or(wf);
        let active = x
            .get("state")
            .or_else(|| x.get("status"))
            .and_then(Value::as_str)
            .map(|s| !is_terminal_status(s))
            .unwrap_or(true);
        Some((wf.to_string(), run.to_string(), active))
    };

    let validate = |wf: String, run: String| -> Result<(String, String), String> {
        if !crate::tasks_worker::safe_id(&wf) || !crate::tasks_worker::safe_id(&run) {
            return Err("unsafe run id returned by server".into());
        }
        Ok((wf, run))
    };

    let mut cursor: Option<String> = None;
    let mut seen_cursors: HashSet<String> = HashSet::new();
    let mut run_fallback: Option<(String, String)> = None;

    for _ in 0..MAX_LIST_PAGES {
        let path = runs_list_path(cursor.as_deref());
        let listed = request_json(base_url, tok, "GET", &path, None).map_err(String::from)?;
        let empty = Vec::new();
        let entries = listed
            .get("runs")
            .or_else(|| listed.get("activities"))
            .and_then(Value::as_array)
            .or_else(|| listed.as_array())
            .unwrap_or(&empty);

        let mut wf_fallback: Option<(String, String)> = None;
        for entry in entries {
            let Some((wf, run, active)) = extract(entry) else {
                continue;
            };
            if wf == id {
                if active {
                    return validate(wf, run);
                }
                if wf_fallback.is_none() {
                    wf_fallback = Some((wf, run));
                }
            } else if run == id && run_fallback.is_none() {
                run_fallback = Some((wf, run));
            }
        }

        if let Some((wf, run)) = wf_fallback {
            return validate(wf, run);
        }

        let Some(next) = extract_next_cursor(&listed) else {
            break;
        };
        if !seen_cursors.insert(next.clone()) {
            break;
        }
        cursor = Some(next);
    }

    let (wf, run) = run_fallback.ok_or_else(|| format!("gpu run {id} not found"))?;
    validate(wf, run)
}

fn parse_ls_limit(args: &[String]) -> Result<Option<usize>, String> {
    let mut limit = None;
    let mut it = args.iter();
    while let Some(f) = it.next() {
        match f.as_str() {
            "--limit" => {
                let raw = it
                    .next()
                    .ok_or_else(|| "--limit needs a value".to_string())?;
                let n: usize = raw
                    .parse()
                    .map_err(|_| "--limit must be a positive whole number".to_string())?;
                if n == 0 {
                    return Err("--limit must be a positive whole number".into());
                }
                limit = Some(n);
            }
            other => return Err(format!("unknown flag {other}")),
        }
    }
    Ok(limit)
}

fn list_activities(base_url: &str, tok: &str, limit: Option<usize>) -> Result<Value, String> {
    let mut rows: Vec<Value> = Vec::new();
    let mut cursor: Option<String> = None;
    let mut seen_cursors: HashSet<String> = HashSet::new();

    for _ in 0..MAX_LIST_PAGES {
        let path = runs_list_path(cursor.as_deref());
        let listed = request_json(base_url, tok, "GET", &path, None).map_err(String::from)?;
        let empty = Vec::new();
        let entries = listed
            .get("runs")
            .or_else(|| listed.get("activities"))
            .and_then(Value::as_array)
            .or_else(|| listed.as_array())
            .unwrap_or(&empty);

        for x in entries {
            let id = x
                .get("job_id")
                .or_else(|| x.get("id"))
                .or_else(|| x.pointer("/execution/workflowId"))
                .cloned()
                .unwrap_or(Value::Null);
            let queue = x
                .get("task_queue")
                .or_else(|| x.get("taskQueue"))
                .or_else(|| x.get("device_id"))
                .cloned()
                .unwrap_or(Value::Null);
            let status = x
                .get("state")
                .or_else(|| x.get("status"))
                .cloned()
                .unwrap_or(Value::Null);
            let rtype = x
                .get("type")
                .and_then(|t| t.as_str().or_else(|| t.get("name").and_then(Value::as_str)))
                .map(|s| json!(s))
                .unwrap_or(Value::Null);
            rows.push(json!({
                "id": id,
                "queue": queue,
                "status": status,
                "type": rtype,
            }));
            if let Some(max) = limit {
                if rows.len() >= max {
                    return Ok(json!(rows));
                }
            }
        }

        let Some(next) = extract_next_cursor(&listed) else {
            break;
        };
        if !seen_cursors.insert(next.clone()) {
            break;
        }
        cursor = Some(next);
    }

    Ok(json!(rows))
}

fn get_activity(base_url: &str, tok: &str, id: &str) -> Result<Value, String> {
    if !crate::tasks_worker::safe_id(id) {
        return Err(format!("invalid run id: {id}"));
    }
    match request_json(base_url, tok, "GET", &format!("/{id}"), None) {
        Ok(v) => Ok(v),
        Err(ApiError::NotFound(orig)) => {
            let (job_id, _run_id) = resolve_execution(base_url, tok, id)?;
            if job_id == id {
                return Err(orig);
            }
            request_json(base_url, tok, "GET", &format!("/{job_id}"), None).map_err(Into::into)
        }
        Err(ApiError::Other(e)) => Err(e),
    }
}

fn cancel_activity(base_url: &str, tok: &str, id: &str) -> Result<Value, String> {
    if !crate::tasks_worker::safe_id(id) {
        return Err(format!("invalid run id: {id}"));
    }
    match request_json(
        base_url,
        tok,
        "POST",
        &format!("/{id}/cancel"),
        Some(json!({})),
    ) {
        Ok(v) => Ok(v),
        Err(ApiError::NotFound(orig)) => {
            let (job_id, _run_id) = resolve_execution(base_url, tok, id)?;
            if job_id == id {
                return Err(orig);
            }
            request_json(
                base_url,
                tok,
                "POST",
                &format!("/{job_id}/cancel"),
                Some(json!({})),
            )
            .map_err(Into::into)
        }
        Err(ApiError::Other(e)) => Err(e),
    }
}

fn nonce() -> u32 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.subsec_nanos() & 0xffff)
        .unwrap_or(0)
}

fn now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn flag(args: &[String], name: &str) -> Option<u64> {
    args.iter()
        .position(|a| a == name)
        .and_then(|i| args.get(i + 1)?.parse().ok())
}

/// `hanzod admit`: exit 0 when the host has the headroom, 1 when the caller must wait.
pub fn admit(args: &[String]) -> i32 {
    let cfg: Value = std::fs::read(crate::paths::data().join("hanzod.json"))
        .ok()
        .and_then(|b| serde_json::from_slice(&b).ok())
        .unwrap_or_default();
    let tw = cfg.get("tasks_worker").cloned().unwrap_or_default();
    let floors = crate::admit::Floors {
        p1_reserve_gb: flag(args, "--p1-reserve-gb")
            .or_else(|| tw.get("p1_reserve_gb").and_then(Value::as_u64))
            .unwrap_or(0),
        min_free_memory_gb: flag(args, "--min-memory-gb")
            .or_else(|| tw.get("min_free_memory_gb").and_then(Value::as_u64))
            .unwrap_or(crate::memory_admission::DEFAULT_OS_SAFETY_FLOOR_GIB),
        min_free_disk_gb: flag(args, "--min-disk-gb")
            .or_else(|| tw.get("min_free_disk_gb").and_then(Value::as_u64)),
    };
    match crate::admit::check(
        flag(args, "--memory-gb").unwrap_or(0),
        flag(args, "--disk-gb").unwrap_or(0),
        floors,
        args.iter().any(|a| a == "--p1"),
    ) {
        Ok(()) => {
            println!("admitted");
            0
        }
        Err(why) => {
            eprintln!("wait: {why}");
            1
        }
    }
}

pub fn run(args: &[String]) -> i32 {
    let out = match args.first().map(String::as_str) {
        Some("submit") => build(&args[1..], now()).and_then(|s| {
            let gpu = s
                .queue
                .strip_prefix("queue:")
                .and_then(|rest| rest.split('.').next())
                .or_else(|| {
                    s.queue
                        .strip_prefix("gpu:")
                        .and_then(|rest| rest.split('.').next())
                })
                .unwrap_or("shared");
            call(
                "POST",
                "",
                Some(json!({
                    "id": s.id,
                    "type": "hanzod.run",
                    "gpu": gpu,
                    "task_queue": s.queue,
                    "heartbeat_timeout": format!("{}s", s.lease.as_secs()),
                    "max_attempts": s.input["attempts"],
                    "input": s.input,
                    "idempotency_key": s.id,
                })),
            )
            .map(|_| json!({ "id": s.id, "queue": s.queue }))
        }),
        Some("ls") => parse_ls_limit(&args[1..])
            .and_then(|limit| auth_token().and_then(|tok| list_activities(&api(), &tok, limit))),
        Some("get") if args.len() > 1 => {
            auth_token().and_then(|tok| get_activity(&api(), &tok, &args[1]))
        }
        Some("cancel") if args.len() > 1 => {
            auth_token().and_then(|tok| cancel_activity(&api(), &tok, &args[1]))
        }
        _ => {
            eprintln!("{USAGE}");
            return 2;
        }
    };
    match out {
        Ok(v) => {
            println!("{v:#}");
            0
        }
        Err(e) => {
            eprintln!("hanzod queue: {e}");
            1
        }
    }
}

#[cfg(test)]
#[path = "queue/tests.rs"]
mod tests;
