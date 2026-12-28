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
    format!(
        "{}/v1/workflow/namespaces/{DEFAULT_NAMESPACE}",
        host.trim_end_matches('/')
    )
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
        [--timeout SECS] [--model PATH] [--out DIR]
        [--candidate ID] [--study ID] [--benchmark NAME] [--hypothesis ID] -- COMMAND...
  hanzod queue ls [--limit N]
  hanzod queue get ID
  hanzod queue cancel ID
  hanzod admit [--memory-gb N] [--disk-gb N] [--min-memory-gb N] [--min-disk-gb N]";

#[derive(Debug, PartialEq)]
pub struct Submission {
    pub id: String,
    pub queue: String,
    pub input: Value,
}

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

fn activities_list_path(cursor: Option<&str>) -> String {
    match cursor {
        Some(c) if !c.is_empty() => format!("/activities?cursor={}", encode_query_component(c)),
        _ => "/activities".to_string(),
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
        let exec = x.get("execution")?;
        let wf = exec.get("workflowId").and_then(Value::as_str)?;
        let run = exec.get("runId").and_then(Value::as_str)?;
        let active = x
            .get("status")
            .and_then(Value::as_str)
            .map(|s| !is_terminal_status(s))
            .unwrap_or(true);
        Some((wf.to_string(), run.to_string(), active))
    };

    let validate = |wf: String, run: String| -> Result<(String, String), String> {
        if !crate::tasks_worker::safe_id(&wf) || !crate::tasks_worker::safe_id(&run) {
            return Err("unsafe activity execution id returned by server".into());
        }
        Ok((wf, run))
    };

    let mut cursor: Option<String> = None;
    let mut seen_cursors: HashSet<String> = HashSet::new();
    let mut run_fallback: Option<(String, String)> = None;

    for _ in 0..MAX_LIST_PAGES {
        let path = activities_list_path(cursor.as_deref());
        let listed = request_json(base_url, tok, "GET", &path, None).map_err(String::from)?;
        let empty = Vec::new();
        let entries = listed
            .get("activities")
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

    let (wf, run) = run_fallback.ok_or_else(|| format!("activity {id} not found"))?;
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
        let path = activities_list_path(cursor.as_deref());
        let listed = request_json(base_url, tok, "GET", &path, None).map_err(String::from)?;
        let empty = Vec::new();
        let entries = listed
            .get("activities")
            .and_then(Value::as_array)
            .or_else(|| listed.as_array())
            .unwrap_or(&empty);

        for x in entries {
            rows.push(json!({
                "id": x["execution"]["workflowId"],
                "queue": x["taskQueue"],
                "status": x["status"],
                "type": x["type"]["name"],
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
        return Err(format!("invalid activity id: {id}"));
    }
    match request_json(
        base_url,
        tok,
        "GET",
        &format!("/activities/{id}/{id}"),
        None,
    ) {
        Ok(v) => Ok(v),
        Err(ApiError::NotFound(orig)) => {
            let (wf_id, run_id) = resolve_execution(base_url, tok, id)?;
            if wf_id == id && run_id == id {
                return Err(orig);
            }
            request_json(
                base_url,
                tok,
                "GET",
                &format!("/activities/{wf_id}/{run_id}"),
                None,
            )
            .map_err(Into::into)
        }
        Err(ApiError::Other(e)) => Err(e),
    }
}

fn cancel_activity(base_url: &str, tok: &str, id: &str) -> Result<Value, String> {
    if !crate::tasks_worker::safe_id(id) {
        return Err(format!("invalid activity id: {id}"));
    }
    match request_json(
        base_url,
        tok,
        "POST",
        &format!("/activities/{id}/{id}/cancel"),
        Some(json!({})),
    ) {
        Ok(v) => Ok(v),
        Err(ApiError::NotFound(orig)) => {
            let (wf_id, run_id) = resolve_execution(base_url, tok, id)?;
            if wf_id == id && run_id == id {
                return Err(orig);
            }
            request_json(
                base_url,
                tok,
                "POST",
                &format!("/activities/{wf_id}/{run_id}/cancel"),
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
            call(
                "POST",
                "/activities",
                Some(json!({
                    "activityId": s.id,
                    "activityType": { "name": "hanzod.run" },
                    "taskQueue": s.queue,
                    "heartbeatTimeout": "45s",
                    "retryPolicy": { "maximumAttempts": s.input["attempts"] },
                    "input": s.input,
                    "requestId": s.id,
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
mod tests {
    use super::*;
    fn a(s: &str) -> Vec<String> {
        s.split_whitespace().map(String::from).collect()
    }

    const DGX: &str = "dev_0123456789abcdef0123456789abcdef";

    #[test]
    fn nvfp4_job_targets_a_device_at_p1() {
        let s = build(&a(&format!("--name rel --target {DGX} --class p1 --backend nvfp4 --memory-gb 30 --timeout 900 -- ./check.sh")), 7).unwrap();
        assert_eq!(s.queue, format!("queue:{DGX}.p1"));
        assert!(s.input.get("target_machine").is_none());
        assert!(s.id.starts_with("rel-7-"));
        assert_eq!(s.input["required_backend"], "NVFP4");
        assert_eq!(s.input["memory_gb"], 30);
        assert_eq!(s.input["max_compute_seconds"], 900);
        assert_eq!(s.input["command"], "./check.sh");
        let q = build(
            &[
                "--target".into(),
                DGX.into(),
                "--".into(),
                "echo".into(),
                "a b".into(),
                "it's".into(),
            ],
            1,
        )
        .unwrap();
        assert_eq!(q.input["command"], "'echo' 'a b' 'it'\\''s'");
        let t = build(&a(&format!("--target {DGX} -- x")), 1).unwrap();
        assert_eq!(t.queue, format!("queue:{DGX}.p3"));
    }

    #[test]
    fn a_machine_is_targeted_by_its_id_never_its_name() {
        for name in [
            "dgx",
            "dgx.local",
            "dev_short",
            "queue:any",
            "dev_0123456789ABCDEF0123456789abcdef",
        ] {
            assert!(
                build(
                    &["--target".into(), name.into(), "--".into(), "x".into()],
                    1
                )
                .is_err(),
                "{name} was taken for a machine"
            );
        }
        assert!(
            build(&a("--org acme -- x"), 1).is_err(),
            "an org no longer names a queue"
        );
    }

    #[test]
    fn cpu_job_declares_its_cpus() {
        let s = build(&a(&format!("--target {DGX} --backend cpu --cpus 8 --memory-gb 16 -- make -j8")), 1).unwrap();
        assert_eq!(s.input["required_backend"], "CPU");
        assert_eq!(s.input["cpus"], 8);
        assert!(build(&a("--cpus many -- x"), 1).is_err());
    }

    #[test]
    fn a_job_names_its_computer() {
        let why = build(&a("--class p4 -- echo hi"), 1).err().unwrap();
        assert!(why.contains("--target"), "{why}");
    }

    #[test]
    fn refuses_bad_input() {
        assert!(build(&a("--class urgent -- x"), 1).is_err());
        assert!(build(&a("--memory-gb lots -- x"), 1).is_err());
        assert!(build(&a(&format!("--target {DGX}")), 1).is_err());
        assert!(build(&a("--bogus -- x"), 1).is_err());
        assert!(build(
            &["--candidate".into(), " ".into(), "--".into(), "x".into()],
            1
        )
        .is_err());
        assert!(build(&["--study".into(), "".into(), "--".into(), "x".into()], 1).is_err());
        assert!(build(
            &["--benchmark".into(), "".into(), "--".into(), "x".into()],
            1
        )
        .is_err());
        assert!(build(
            &["--hypothesis".into(), "".into(), "--".into(), "x".into()],
            1
        )
        .is_err());
    }

    #[test]
    fn submit_binds_optional_research_receipt_fields() {
        let s = build(
            &a(&format!("--name eval --target {DGX} --class p2 --memory-gb 16 --candidate cand-42 --study study-7 --benchmark arc-agi-2 --hypothesis hyp-9 -- ./eval.sh")),
            99,
        )
        .unwrap();
        assert_eq!(s.queue, format!("queue:{DGX}.p2"));
        assert_eq!(s.input["candidate_id"], "cand-42");
        assert_eq!(s.input["study_id"], "study-7");
        assert_eq!(s.input["benchmark"], "arc-agi-2");
        assert_eq!(s.input["hypothesis_id"], "hyp-9");

        let plain = build(&a(&format!("--target {DGX} --memory-gb 8 -- ./plain.sh")), 100).unwrap();
        assert!(plain.input.get("candidate_id").is_none());
        assert!(plain.input.get("study_id").is_none());
        assert!(plain.input.get("benchmark").is_none());
        assert!(plain.input.get("hypothesis_id").is_none());
    }

    #[test]
    fn get_and_cancel_resolve_distinct_run_id_and_reject_unsafe_ids() {
        use std::io::{Read, Write};
        use std::net::TcpListener;
        use std::sync::{
            atomic::{AtomicBool, Ordering},
            Arc, Mutex,
        };

        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        listener.set_nonblocking(true).unwrap();
        let base_url = format!(
            "http://{}/v1/workflow/namespaces/gpu",
            listener.local_addr().unwrap()
        );
        let requests: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
        let stop = Arc::new(AtomicBool::new(false));
        let reqs_c = Arc::clone(&requests);
        let stop_c = Arc::clone(&stop);

        let srv = std::thread::spawn(move || {
            while !stop_c.load(Ordering::Relaxed) {
                let Ok((mut stream, _)) = listener.accept() else {
                    std::thread::sleep(Duration::from_millis(5));
                    continue;
                };
                let _ = stream.set_nonblocking(false);
                let _ = stream.set_read_timeout(Some(Duration::from_millis(500)));
                let mut buf = [0u8; 8192];
                let n = stream.read(&mut buf).unwrap_or(0);
                if n == 0 {
                    continue;
                }
                let raw = String::from_utf8_lossy(&buf[..n]);
                let first = raw.lines().next().unwrap_or("");
                let mut parts = first.split_whitespace();
                let method = parts.next().unwrap_or("");
                let path = parts.next().unwrap_or("");
                reqs_c.lock().unwrap().push(format!("{method} {path}"));

                let (status, body) = match (method, path) {
                    ("GET", "/v1/workflow/namespaces/gpu/activities") => (
                        "200 OK",
                        json!({
                            "activities": [
                                {
                                    "execution": { "workflowId": "job-1", "runId": "a1b2c3d4e5f6" },
                                    "status": "ACTIVITY_TASK_STATE_COMPLETED"
                                },
                                {
                                    "execution": { "workflowId": "job-1", "runId": "9f8e7d6c5b4a" },
                                    "status": "ACTIVITY_TASK_STATE_STARTED"
                                },
                                {
                                    "execution": { "workflowId": "bad-run-job", "runId": "../../etc/passwd" },
                                    "status": "ACTIVITY_TASK_STATE_STARTED"
                                }
                            ]
                        })
                        .to_string(),
                    ),
                    ("GET", "/v1/workflow/namespaces/gpu/activities/job-1/9f8e7d6c5b4a") => (
                        "200 OK",
                        json!({
                            "execution": { "workflowId": "job-1", "runId": "9f8e7d6c5b4a" },
                            "status": "ACTIVITY_TASK_STATE_STARTED"
                        })
                        .to_string(),
                    ),
                    (
                        "POST",
                        "/v1/workflow/namespaces/gpu/activities/job-1/9f8e7d6c5b4a/cancel",
                    ) => (
                        "200 OK",
                        json!({
                            "execution": { "workflowId": "job-1", "runId": "9f8e7d6c5b4a" },
                            "status": "ACTIVITY_TASK_STATE_CANCELED"
                        })
                        .to_string(),
                    ),
                    _ => ("404 Not Found", r#"{"error":"not found"}"#.to_string()),
                };
                let resp = format!(
                    "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = stream.write_all(resp.as_bytes());
            }
        });

        let got = get_activity(&base_url, "test-tok", "job-1").unwrap();
        assert_eq!(got["execution"]["workflowId"], "job-1");
        assert_eq!(got["execution"]["runId"], "9f8e7d6c5b4a");

        let canceled = cancel_activity(&base_url, "test-tok", "job-1").unwrap();
        assert_eq!(canceled["status"], "ACTIVITY_TASK_STATE_CANCELED");
        assert_eq!(canceled["execution"]["runId"], "9f8e7d6c5b4a");

        assert!(get_activity(&base_url, "test-tok", "../evil").is_err());
        assert!(cancel_activity(&base_url, "test-tok", "a/b").is_err());
        assert!(get_activity(&base_url, "test-tok", "bad-run-job").is_err());
        assert!(cancel_activity(&base_url, "test-tok", "bad-run-job").is_err());

        stop.store(true, Ordering::Relaxed);
        let _ = srv.join();

        let seen = requests.lock().unwrap();
        assert!(
            !seen
                .iter()
                .any(|r| r.contains("evil") || r.contains("etc/passwd")),
            "unsafe ids must never reach request paths: {seen:?}"
        );
    }

    #[test]
    fn resolve_execution_and_list_follow_next_cursor_across_pages() {
        use std::io::{Read, Write};
        use std::net::TcpListener;
        use std::sync::{
            atomic::{AtomicBool, Ordering},
            Arc, Mutex,
        };

        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        listener.set_nonblocking(true).unwrap();
        let base_url = format!(
            "http://{}/v1/workflow/namespaces/gpu",
            listener.local_addr().unwrap()
        );
        let requests: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
        let stop = Arc::new(AtomicBool::new(false));
        let reqs_c = Arc::clone(&requests);
        let stop_c = Arc::clone(&stop);

        let srv = std::thread::spawn(move || {
            while !stop_c.load(Ordering::Relaxed) {
                let Ok((mut stream, _)) = listener.accept() else {
                    std::thread::sleep(Duration::from_millis(5));
                    continue;
                };
                let _ = stream.set_nonblocking(false);
                let _ = stream.set_read_timeout(Some(Duration::from_millis(500)));
                let mut buf = [0u8; 8192];
                let n = stream.read(&mut buf).unwrap_or(0);
                if n == 0 {
                    continue;
                }
                let raw = String::from_utf8_lossy(&buf[..n]);
                let first = raw.lines().next().unwrap_or("");
                let mut parts = first.split_whitespace();
                let method = parts.next().unwrap_or("");
                let path = parts.next().unwrap_or("");
                reqs_c.lock().unwrap().push(format!("{method} {path}"));

                let (status, body) = match (method, path) {
                    ("GET", "/v1/workflow/namespaces/gpu/activities") => (
                        "200 OK",
                        json!({
                            "activities": [
                                {
                                    "execution": { "workflowId": "job-p1-a", "runId": "run-p1-a" },
                                    "taskQueue": "queue:dgx.p1",
                                    "status": "ACTIVITY_TASK_STATE_COMPLETED",
                                    "type": { "name": "hanzod.run" }
                                },
                                {
                                    "execution": { "workflowId": "job-p1-b", "runId": "run-p1-b" },
                                    "taskQueue": "queue:dgx.p2",
                                    "status": "ACTIVITY_TASK_STATE_COMPLETED",
                                    "type": { "name": "hanzod.run" }
                                }
                            ],
                            "nextCursor": "job-p1-b|run-p1-b"
                        })
                        .to_string(),
                    ),
                    ("GET", "/v1/workflow/namespaces/gpu/activities?cursor=job-p1-b%7Crun-p1-b") => (
                        "200 OK",
                        json!({
                            "activities": [
                                {
                                    "execution": { "workflowId": "job-p2-a", "runId": "run-p2-a" },
                                    "taskQueue": "queue:evo.p2",
                                    "status": "ACTIVITY_TASK_STATE_COMPLETED",
                                    "type": { "name": "hanzod.run" }
                                }
                            ],
                            "nextCursor": "job-p2-a|run-p2-a"
                        })
                        .to_string(),
                    ),
                    ("GET", "/v1/workflow/namespaces/gpu/activities?cursor=job-p2-a%7Crun-p2-a") => (
                        "200 OK",
                        json!({
                            "activities": [
                                {
                                    "execution": { "workflowId": "job-p3-target", "runId": "run-p3-999" },
                                    "taskQueue": "queue:dgx.p1",
                                    "status": "ACTIVITY_TASK_STATE_COMPLETED",
                                    "type": { "name": "hanzod.run" }
                                }
                            ],
                            "nextCursor": "job-p3-target|run-p3-999"
                        })
                        .to_string(),
                    ),
                    ("GET", "/v1/workflow/namespaces/gpu/activities?cursor=job-p3-target%7Crun-p3-999") => (
                        "200 OK",
                        json!({
                            "activities": [
                                {
                                    "execution": { "workflowId": "job-p4-last", "runId": "run-p4-last" },
                                    "taskQueue": "queue:any.p3",
                                    "status": "ACTIVITY_TASK_STATE_STARTED",
                                    "type": { "name": "hanzod.run" }
                                }
                            ],
                            "nextCursor": ""
                        })
                        .to_string(),
                    ),
                    ("GET", "/v1/workflow/namespaces/gpu/activities/job-p3-target/run-p3-999") => (
                        "200 OK",
                        json!({
                            "execution": { "workflowId": "job-p3-target", "runId": "run-p3-999" },
                            "status": "ACTIVITY_TASK_STATE_COMPLETED"
                        })
                        .to_string(),
                    ),
                    ("POST", "/v1/workflow/namespaces/gpu/activities/job-p3-target/run-p3-999/cancel") => (
                        "200 OK",
                        json!({
                            "execution": { "workflowId": "job-p3-target", "runId": "run-p3-999" },
                            "status": "ACTIVITY_TASK_STATE_CANCELED"
                        })
                        .to_string(),
                    ),
                    _ => ("404 Not Found", r#"{"error":"not found"}"#.to_string()),
                };
                let resp = format!(
                    "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = stream.write_all(resp.as_bytes());
            }
        });

        // 1. resolve_execution finds a workflow on page 3 via nextCursor and stops before page 4.
        requests.lock().unwrap().clear();
        let (wf, run) = resolve_execution(&base_url, "test-tok", "job-p3-target").unwrap();
        assert_eq!(wf, "job-p3-target");
        assert_eq!(run, "run-p3-999");
        {
            let seen = requests.lock().unwrap();
            assert_eq!(seen.len(), 3, "should stop immediately on page 3: {seen:?}");
            assert!(!seen
                .iter()
                .any(|r| r.contains("job-p3-target%7Crun-p3-999")));
        }

        // 2. get_activity and cancel_activity both resolve page-3 workflow cleanly.
        let got = get_activity(&base_url, "test-tok", "job-p3-target").unwrap();
        assert_eq!(got["execution"]["runId"], "run-p3-999");
        let canceled = cancel_activity(&base_url, "test-tok", "job-p3-target").unwrap();
        assert_eq!(canceled["status"], "ACTIVITY_TASK_STATE_CANCELED");

        // 3. Exhausted pagination returns clean not-found error.
        let err = resolve_execution(&base_url, "test-tok", "nonexistent-job").unwrap_err();
        assert_eq!(err, "activity nonexistent-job not found");

        // 4. list_activities follows all pages when limit is None and honors --limit early.
        let all = list_activities(&base_url, "test-tok", None).unwrap();
        assert_eq!(all.as_array().unwrap().len(), 5);
        assert_eq!(all[4]["id"], "job-p4-last");

        requests.lock().unwrap().clear();
        let limited = list_activities(&base_url, "test-tok", Some(3)).unwrap();
        assert_eq!(limited.as_array().unwrap().len(), 3);
        assert_eq!(limited[2]["id"], "job-p2-a");
        assert_eq!(
            requests.lock().unwrap().len(),
            2,
            "list_activities(--limit 3) should stop after page 2"
        );

        assert_eq!(parse_ls_limit(&[]).unwrap(), None);
        assert_eq!(parse_ls_limit(&a("--limit 25")).unwrap(), Some(25));
        assert!(parse_ls_limit(&a("--limit 0")).is_err());
        assert!(parse_ls_limit(&a("--limit nope")).is_err());
        assert!(parse_ls_limit(&a("--bogus")).is_err());

        stop.store(true, Ordering::Relaxed);
        let _ = srv.join();
    }

    #[test]
    fn default_namespace_is_canonical_gpu_and_supports_per_gpu_target() {
        assert_eq!(DEFAULT_NAMESPACE, "gpu");
        assert_eq!(
            api_for_host("https://api.hanzo.ai/"),
            "https://api.hanzo.ai/v1/workflow/namespaces/gpu"
        );

        let gpu_target = format!("{DGX}-gpu1");
        let s = build(
            &a(&format!(
                "--name train --target {gpu_target} --memory-gb 48 -- ./train.sh"
            )),
            42,
        )
        .unwrap();
        assert_eq!(s.queue, format!("gpu:{gpu_target}"));
        assert_eq!(s.input["gpu_id"], gpu_target);
        assert_eq!(s.input["gpu_index"], 1);
        assert_eq!(s.input["memory_gb"], 48);

        // Malformed GPU targets are still rejected.
        for bad in [
            format!("{DGX}-gpu"),
            format!("{DGX}-gpu-1"),
            format!("{DGX}-gpuabc"),
            "dgx-gpu0".to_string(),
        ] {
            assert!(
                build(
                    &["--target".into(), bad.clone(), "--".into(), "x".into()],
                    1
                )
                .is_err(),
                "expected invalid target {bad} to fail"
            );
        }
    }
}
