// Copyright (C) 2026, Hanzo AI, Inc. All rights reserved.
// SPDX-License-Identifier: BSD-3-Clause-Eco

use crate::paths;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::ffi::OsStr;
use std::io;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};
use tokio::sync::Notify;

pub(super) fn valid_cli_token(s: &str, max_len: usize) -> bool {
    !s.is_empty()
        && s.len() <= max_len
        && s.bytes().all(|b| {
            b.is_ascii_alphanumeric() || matches!(b, b',' | b'-' | b'_' | b'.' | b':' | b'/')
        })
}

pub(super) static RUN_COUNTER: AtomicU64 = AtomicU64::new(1);

pub(super) fn now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

pub(super) fn rfc3339_utc(secs: u64) -> String {
    // Civil-from-days algorithm (Howard Hinnant, public domain) — zero extra crate needed.
    let days = (secs / 86_400) as i64;
    let rem = secs % 86_400;
    let hh = rem / 3600;
    let mm = (rem % 3600) / 60;
    let ss = rem % 60;
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146_096) / 365;
    let y = yoe as i64 + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = if m <= 2 { y + 1 } else { y };
    format!("{year:04}-{m:02}-{d:02}T{hh:02}:{mm:02}:{ss:02}Z")
}

pub(super) fn sha256_hex(bytes: &[u8]) -> String {
    let mut h = Sha256::new();
    h.update(bytes);
    let out = h.finalize();
    let mut hex = String::with_capacity(64);
    for b in out {
        use std::fmt::Write as _;
        let _ = write!(&mut hex, "{b:02x}");
    }
    hex
}

pub(super) fn validate_run_id(id: &str) -> io::Result<()> {
    if id.is_empty()
        || id.len() > 128
        || id == "."
        || id == ".."
        || !id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "research run ID must be a single safe path segment (1-128 ASCII characters)",
        ));
    }
    Ok(())
}

/// An id no other request shares: the clock, the process and a counter differ across
/// restarts, across processes on one database, and within one process (see `replay`).
pub(super) fn next_run_id() -> String {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let seq = RUN_COUNTER.fetch_add(1, Ordering::Relaxed);
    format!("run_{nanos:x}_{:x}_{seq:x}", std::process::id())
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ArtifactDigest {
    pub path: String,
    pub kind: String,
    pub sha256: String,
    pub r#ref: String,
    pub bytes: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LocalResearchRun {
    /// Who made the request. A retry of this run must come from the same caller;
    /// rows from before this field read "" and are never anyone's retry.
    #[serde(default)]
    pub owner: String,
    /// Digest of the request (`request_digest`); "" on rows from before it existed.
    #[serde(default)]
    pub request: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub job_result: Option<Value>,
    pub id: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub hypothesis_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub candidate_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub study_id: Option<String>,
    pub benchmark: String,
    pub split: String,
    pub system: String,
    pub workspace: String,
    pub command: String,
    pub sandbox: String,
    pub status: String,
    pub completion: String,
    pub questions: i64,
    pub answered: i64,
    pub exit_code: Option<i32>,
    pub commit_sha: String,
    pub started_at: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ended_at: Option<String>,
    pub duration_ms: u64,
    pub artifacts: Vec<ArtifactDigest>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
    /// The end of the transcript.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub output_tail: String,
    /// The bytes behind `artifacts`, held only until they are uploaded.
    #[serde(skip)]
    pub blobs: Vec<(ArtifactDigest, Vec<u8>)>,
}

#[derive(Debug, Deserialize)]
pub struct ExecuteResearchReq {
    pub id: Option<String>,
    pub hypothesis_id: Option<String>,
    pub candidate_id: Option<String>,
    #[serde(default)]
    pub study_id: Option<String>,
    pub benchmark: String,
    #[serde(default = "default_split")]
    pub split: String,
    #[serde(default = "default_system")]
    pub system: String,
    pub workspace: Option<String>,
    pub command: String,
    #[serde(default)]
    pub artifact_paths: Vec<String>,
    pub max_compute_seconds: Option<u64>,
    pub questions: Option<i64>,
    pub sandbox: Option<String>,
    /// Set by the task worker, never by a request body: this is the machine
    /// owner's own job, so it may run on the host though workspace execution is
    /// off for everyone else.
    #[serde(skip)]
    pub owner_host: bool,
    /// Extra environment variables injected by the task worker (e.g. per-GPU
    /// `CUDA_VISIBLE_DEVICES` / `ROCR_VISIBLE_DEVICES` scoping on multi-GPU hosts).
    #[serde(skip)]
    pub env: Vec<(String, String)>,
    /// The GPU lease the task worker holds for this run. A request body cannot ask for one:
    /// the queue is the one way to the GPU.
    #[serde(skip)]
    pub gpu: super::fence::Gpu,
    /// The commit the command runs on, set by the task worker.
    #[serde(skip)]
    pub checkout: Option<super::checkout::Checkout>,
    /// The command outlives hanzod, and the same request made of the next one follows it.
    /// Set by the task worker.
    #[serde(skip)]
    pub lasting: bool,
}

/// The most of a transcript's end carried with a result.
const OUTPUT_TAIL_BYTES: usize = 16 * 1024;

/// The last `OUTPUT_TAIL_BYTES` of `text`, starting on a character.
pub(super) fn output_tail(text: &str) -> &str {
    let mut from = text.len().saturating_sub(OUTPUT_TAIL_BYTES);
    while !text.is_char_boundary(from) {
        from += 1;
    }
    &text[from..]
}

fn default_split() -> String {
    "test".to_string()
}

fn default_system() -> String {
    "hanzod-local".to_string()
}

pub(super) fn discover_hanzo_vm_with(
    explicit_override: Option<&str>,
    path_env: Option<&OsStr>,
    include_fallbacks: bool,
) -> Option<PathBuf> {
    if let Some(explicit) = explicit_override.map(str::trim).filter(|s| !s.is_empty()) {
        let p = PathBuf::from(explicit);
        if p.is_file() {
            return Some(p);
        }
    }
    let names = if cfg!(windows) {
        &["hanzo-vm.exe", "hanzo-vm"][..]
    } else {
        &["hanzo-vm"][..]
    };
    let mut dirs_list = Vec::new();
    if include_fallbacks {
        let home = dirs::home_dir().unwrap_or_default();
        dirs_list.extend([
            paths::bin(),
            home.join(".local").join("bin"),
            PathBuf::from("/usr/local/bin"),
            PathBuf::from("/opt/homebrew/bin"),
        ]);
    }
    if let Some(path_var) = path_env {
        for entry in std::env::split_paths(path_var) {
            if !entry.as_os_str().is_empty() && !dirs_list.contains(&entry) {
                dirs_list.push(entry);
            }
        }
    }
    for dir in &dirs_list {
        for name in names {
            let cand = dir.join(name);
            if cand.is_file() {
                return Some(cand);
            }
        }
    }
    None
}

pub fn discover_hanzo_vm() -> Option<PathBuf> {
    let explicit = std::env::var("HANZO_VM_BIN").ok();
    discover_hanzo_vm_with(
        explicit.as_deref(),
        std::env::var_os("PATH").as_deref(),
        true,
    )
}

pub struct ActiveRunGuard<'a> {
    pub(super) count: &'a AtomicUsize,
    pub(super) notify: &'a Notify,
}

impl Drop for ActiveRunGuard<'_> {
    fn drop(&mut self) {
        if self.count.fetch_sub(1, Ordering::SeqCst) == 1 {
            self.notify.notify_waiters();
        }
    }
}
