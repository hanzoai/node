// Copyright (C) 2026, Hanzo AI, Inc. All rights reserved.
// SPDX-License-Identifier: BSD-3-Clause-Eco

//! `hanzod queue` and `hanzod admit`: the one way to put GPU work on the fleet.
//!
//! A job is an activity on the `gpu-jobs` namespace of the cloud workflow engine.
//! Jobs ride the `queue:<host>` and `queue:any` names, which only a queue-only
//! worker (`hanzod worker`) claims, highest priority first, FIFO within a
//! priority (see `tasks_worker::claim_queues`). A hanzod's embedded worker never
//! sees them.

use serde_json::{json, Value};
use std::time::Duration;

fn api() -> String {
    let host = std::env::var("HANZO_API_URL")
        .ok()
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| "https://api.hanzo.ai".into());
    format!("{}/v1/workflow/namespaces/gpu-jobs", host.trim_end_matches('/'))
}
const USAGE: &str = "usage:
  hanzod queue submit [--name N] [--target HOST] [--class p1|p2|p3|p4] [--attempts N]
        [--backend NVFP4|CUDA|ROCM|METAL|VULKAN] [--memory-gb N] [--disk-gb N]
        [--timeout SECS] [--model PATH] [--out DIR] -- COMMAND...
  hanzod queue ls [MATCH]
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
    let mut attempts: u64 = 2;
    let mut input = json!({});
    let mut it = flags.iter();
    while let Some(f) = it.next() {
        let mut val = || it.next().cloned().ok_or(format!("{f} needs a value"));
        match f.as_str() {
            "--name" => name = crate::tasks_worker::sanitize_hostname(&val()?),
            "--target" => target = crate::tasks_worker::sanitize_hostname(&val()?),
            "--class" => prio = val()?.to_ascii_lowercase(),
            "--attempts" => attempts = val()?.parse().map_err(|_| "--attempts must be a whole number".to_string())?,
            "--backend" => input["required_backend"] = json!(val()?.to_ascii_uppercase()),
            "--memory-gb" | "--disk-gb" | "--timeout" => {
                let key = match f.as_str() {
                    "--memory-gb" => "memory_gb",
                    "--disk-gb" => "disk_gb",
                    _ => "max_compute_seconds",
                };
                let n: u64 = val()?.parse().map_err(|_| format!("{f} must be a whole number"))?;
                input[key] = json!(n);
            }
            "--model" => input["model_path"] = json!(val()?),
            "--out" => input["outputs_dir"] = json!(val()?),
            other => return Err(format!("unknown flag {other}")),
        }
    }
    let tier = match prio.as_str() {
        c @ ("p1" | "p2" | "p3" | "p4") => format!(".{c}"),
        c => return Err(format!("class must be p1, p2, p3 or p4, not {c}")),
    };
    // NVFP4 is a Blackwell-only backend; the worker enforces it, the queue
    // name only narrows who looks.
    let base = if target.is_empty() {
        "queue:any".to_string()
    } else {
        input["target_machine"] = json!(target);
        format!("queue:{target}")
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
        command = format!("mkdir -p {d} && OUTPUTS_DIR={d} && export OUTPUTS_DIR && {command}", d = shq(dir));
    }
    input["command"] = json!(command);
    Ok(Submission {
        id: format!("{name}-{stamp}-{:04x}", nonce()),
        queue: format!("{base}{tier}"),
        input,
    })
}

/// One call returns every activity (the engine sorts by id and pages by scanning,
/// so many small pages are slower than one large one); keep rows whose id or
/// queue contains `m`.
fn list(m: &str) -> Result<Vec<Value>, String> {
    let v = call("GET", "/activities?pageSize=5000", None)?;
    Ok(v["activities"]
        .as_array()
        .into_iter()
        .flatten()
        .filter(|a| {
            m.is_empty()
                || a["execution"]["workflowId"].as_str().is_some_and(|i| i.contains(m))
                || a["taskQueue"].as_str().is_some_and(|q| q.contains(m))
        })
        .cloned()
        .collect())
}

fn summary(x: &Value) -> Value {
    json!({
        "id": x["execution"]["workflowId"],
        "queue": x["taskQueue"],
        "status": x["status"],
        "attempt": x["attempt"],
        "type": x["type"]["name"],
    })
}

fn shq(a: &str) -> String {
    format!("'{}'", a.replace('\'', "'\\''"))
}

fn call(method: &str, path: &str, body: Option<Value>) -> Result<Value, String> {
    let tok = crate::me::fresh_token().ok_or("not signed in: run `hanzo auth login`")?;
    let req = ureq::request(method, &format!("{}{path}", api()))
        .timeout(Duration::from_secs(20))
        .set("Authorization", &format!("Bearer {tok}"));
    let res = match body {
        Some(b) => req.set("Content-Type", "application/json").send_string(&b.to_string()),
        None => req.call(),
    };
    match res {
        Ok(r) => Ok(serde_json::from_reader(r.into_reader()).unwrap_or(Value::Null)),
        Err(ureq::Error::Status(c, r)) => Err(format!("HTTP {c}: {}", r.into_string().unwrap_or_default())),
        Err(e) => Err(e.to_string()),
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
    args.iter().position(|a| a == name).and_then(|i| args.get(i + 1)?.parse().ok())
}

/// `hanzod admit`: exit 0 when the host has the headroom, 1 when the caller must wait.
pub fn admit(args: &[String]) -> i32 {
    let cfg: Value = std::fs::read(crate::paths::data().join("hanzod.json"))
        .ok()
        .and_then(|b| serde_json::from_slice(&b).ok())
        .unwrap_or_default();
    let tw = cfg.get("tasks_worker").cloned().unwrap_or_default();
    let floors = crate::admit::Floors {
        p1_reserve_gb: flag(args, "--p1-reserve-gb").or_else(|| tw.get("p1_reserve_gb").and_then(Value::as_u64)).unwrap_or(0),
        min_free_memory_gb: flag(args, "--min-memory-gb")
            .or_else(|| tw.get("min_free_memory_gb").and_then(Value::as_u64))
            .unwrap_or(24),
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
                    "runId": s.id,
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
        Some("ls") => {
            let m = args.get(1).map(String::as_str).unwrap_or("");
            list(m).map(|rows| json!(rows.iter().map(summary).collect::<Vec<_>>()))
        }
        // A job's run id is its id, so a job is addressed by one name.
        Some("get") if args.len() > 1 => call("GET", &format!("/activities/{0}/{0}", args[1]), None),
        Some("cancel") if args.len() > 1 => call(
            "POST",
            &format!("/activities/{0}/{0}/cancel", args[1]),
            Some(json!({"reason": "canceled by operator"})),
        ),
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

    #[test]
    fn nvfp4_job_targets_dgx_at_p1() {
        let s = build(&a("--name rel --target dgx --class p1 --backend nvfp4 --memory-gb 30 --timeout 900 -- ./check.sh"), 7).unwrap();
        assert_eq!(s.queue, "queue:dgx.p1");
        assert!(s.id.starts_with("rel-7-"));
        assert_eq!(s.input["required_backend"], "NVFP4");
        assert_eq!(s.input["memory_gb"], 30);
        assert_eq!(s.input["max_compute_seconds"], 900);
        assert_eq!(s.input["command"], "./check.sh");
        let q = build(&["--".into(), "echo".into(), "a b".into(), "it's".into()], 1).unwrap();
        assert_eq!(q.input["command"], "'echo' 'a b' 'it'\\''s'");
        let t = build(&a("--target dgx.local -- x"), 1).unwrap();
        assert_eq!(t.queue, "queue:dgx.p3");
    }

    #[test]
    fn untargeted_job_goes_to_the_shared_pool() {
        let s = build(&a("--class p4 -- echo hi"), 1).unwrap();
        assert_eq!(s.queue, "queue:any.p4");
        assert!(s.input.get("target_machine").is_none());
    }

    #[test]
    fn refuses_bad_input() {
        assert!(build(&a("--class urgent -- x"), 1).is_err());
        assert!(build(&a("--memory-gb lots -- x"), 1).is_err());
        assert!(build(&a("--target dgx"), 1).is_err());
        assert!(build(&a("--bogus -- x"), 1).is_err());
    }
}
