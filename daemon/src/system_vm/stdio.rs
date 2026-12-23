// Copyright (C) 2026, Hanzo AI, Inc. All rights reserved.
// SPDX-License-Identifier: BSD-3-Clause-Eco

//! Stdio JSON-RPC guest lifecycle helpers for `SystemVm`.

use serde_json::{json, Value};

/// Build a stdio JSON-RPC `spawn` frame to launch `boot_cmd` inside a ready guest VM.
pub fn build_spawn_request(id: u64, boot_cmd: &str) -> String {
    json!({
        "jsonrpc": "2.0",
        "id": id,
        "method": "spawn",
        "params": { "argv": ["/bin/sh", "-lc", boot_cmd] }
    })
    .to_string()
}

/// Process one stdout JSON-RPC line from `hanzo-vm --stdio`.
/// Returns `Some(reason)` when the guest `boot_cmd` fails to spawn or exits unexpectedly.
pub(super) fn handle_stdio_event(
    vm_name: &str,
    raw: &str,
    boot_pid: &mut Option<String>,
) -> Option<String> {
    let v = serde_json::from_str::<Value>(raw).ok()?;
    if v.get("id").and_then(|x| x.as_u64()) == Some(1) {
        if let Some(pid) = v.pointer("/result/pid").and_then(|p| p.as_str()) {
            *boot_pid = Some(pid.to_string());
        } else if let Some(err) = v.pointer("/error/message").and_then(|m| m.as_str()) {
            return Some(format!("boot_cmd spawn error: {err}"));
        }
    } else if v.get("method").and_then(|m| m.as_str()) == Some("output") {
        if let Some(data) = v.pointer("/params/data").and_then(|d| d.as_str()) {
            for line in data.lines().filter(|l| !l.trim().is_empty()) {
                eprintln!("[system_vm:{vm_name}] {line}");
            }
        }
    } else if v.get("method").and_then(|m| m.as_str()) == Some("exit")
        && boot_pid.is_some()
        && v.pointer("/params/pid").and_then(|p| p.as_str()) == boot_pid.as_deref()
    {
        let code = v.pointer("/params/code").and_then(|c| c.as_i64()).unwrap_or(-1);
        return Some(format!("boot_cmd exited (code {code})"));
    }
    None
}
