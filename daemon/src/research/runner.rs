// Copyright (C) 2026, Hanzo AI, Inc. All rights reserved.
// SPDX-License-Identifier: BSD-3-Clause-Eco

use super::fence::{self, Gpu};
use super::keep::Keep;
use super::policy::{scrub_secrets, MAX_CAPTURE_BYTES};
use super::types::{output_tail, sha256_hex, ArtifactDigest};
use crate::proc;
use serde_json::Value;
use std::io;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncReadExt};
use tokio::process::Command;

#[derive(Debug)]
pub(super) struct BoundedProcessOutput {
    pub(super) exit_code: i32,
    pub(super) success: bool,
    pub(super) stdout: Vec<u8>,
    pub(super) stderr: Vec<u8>,
    pub(super) stdout_truncated: bool,
    pub(super) stderr_truncated: bool,
}

#[derive(Debug)]
pub(super) enum ProcessRunError {
    Spawn(io::Error),
    Timeout,
}

async fn read_stream_bounded<R: AsyncRead + Unpin>(
    mut reader: R,
    max_bytes: usize,
) -> (Vec<u8>, bool) {
    let mut captured = Vec::with_capacity(max_bytes.min(8192));
    let mut truncated = false;
    let mut buf = [0u8; 8192];
    loop {
        match reader.read(&mut buf).await {
            Ok(0) | Err(_) => break,
            Ok(n) => {
                if captured.len() < max_bytes {
                    let keep = (max_bytes - captured.len()).min(n);
                    captured.extend_from_slice(&buf[..keep]);
                    if keep < n {
                        truncated = true;
                    }
                } else {
                    truncated = true;
                }
            }
        }
    }
    (captured, truncated)
}

pub(super) async fn run_process_bounded(
    mut cmd: Command,
    timeout: Duration,
    max_capture_bytes: usize,
) -> Result<BoundedProcessOutput, ProcessRunError> {
    cmd.stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());

    let mut child = {
        let mut attempts = 0u8;
        loop {
            match cmd.spawn() {
                Ok(c) => break c,
                Err(e) if e.kind() == std::io::ErrorKind::ExecutableFileBusy && attempts < 5 => {
                    attempts += 1;
                    tokio::time::sleep(Duration::from_millis(10 * attempts as u64)).await;
                }
                Err(e) => return Err(ProcessRunError::Spawn(e)),
            }
        }
    };
    let pid = child.id();
    proc::RunProcesses::spawned(pid);
    let mut guard = GroupGuard { pid, armed: true };
    let stdout = child.stdout.take();
    let stderr = child.stderr.take();

    let so_task = tokio::spawn(async move {
        match stdout {
            Some(s) => read_stream_bounded(s, max_capture_bytes).await,
            None => (Vec::new(), false),
        }
    });
    let se_task = tokio::spawn(async move {
        match stderr {
            Some(s) => read_stream_bounded(s, max_capture_bytes).await,
            None => (Vec::new(), false),
        }
    });

    match tokio::time::timeout(timeout, child.wait()).await {
        Ok(Ok(status)) => {
            #[cfg(unix)]
            if let Some(pgid) = pid {
                if proc::process_group_alive(pgid) {
                    proc::terminate_process_group(
                        &mut child,
                        Some(pgid),
                        Duration::from_millis(500),
                    )
                    .await;
                }
            }
            guard.armed = false;
            let (so, so_trunc) = so_task.await.unwrap_or_else(|_| (Vec::new(), false));
            let (se, se_trunc) = se_task.await.unwrap_or_else(|_| (Vec::new(), false));
            Ok(BoundedProcessOutput {
                exit_code: status.code().unwrap_or(1),
                success: status.success(),
                stdout: so,
                stderr: se,
                stdout_truncated: so_trunc,
                stderr_truncated: se_trunc,
            })
        }
        Ok(Err(e)) => {
            guard.armed = false;
            so_task.abort();
            se_task.abort();
            Err(ProcessRunError::Spawn(e))
        }
        Err(_) => {
            proc::terminate_process_group(&mut child, pid, proc::PGID_TERM_GRACE).await;
            guard.armed = false;
            so_task.abort();
            se_task.abort();
            Err(ProcessRunError::Timeout)
        }
    }
}

pub(super) async fn detect_git_head(workspace: &Path) -> String {
    let out = proc::bg_tokio_cmd("git")
        .arg("rev-parse")
        .arg("HEAD")
        .current_dir(workspace)
        .output()
        .await;
    match out {
        Ok(o) if o.status.success() => String::from_utf8_lossy(&o.stdout).trim().to_string(),
        _ => String::new(),
    }
}

pub(super) fn select_research_runtime(
    requested: Option<&str>,
    allow_workspace: bool,
    vm: Option<PathBuf>,
) -> io::Result<Option<PathBuf>> {
    match requested {
        Some("workspace") if allow_workspace => Ok(None),
        Some("workspace") => Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "workspace execution is disabled by daemon policy",
        )),
        None | Some("hanzo-vm") => vm.map(Some).ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                "isolated research runtime unavailable",
            )
        }),
        Some(_) => Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "unknown research runtime",
        )),
    }
}

/// Makes `cmd`, which starts `hanzo-vm`, run `command` in a disposable guest.
fn in_vm(mut cmd: Command, command: &str) -> Command {
    // hanzo-vm boots disposable guests with run, not exec. Keep the
    // command as one argument and create the working directory in-guest.
    cmd.args(["run", "--", "/bin/sh", "-c"])
        .arg(r#"mkdir -p /workspace && cd /workspace && exec /bin/sh -lc "$1""#)
        .arg("hanzo-research")
        .arg(command);
    crate::capacity::confine(&mut cmd);
    cmd
}

/// Sets `cmd` up as a job on this host, in `workspace`.
fn on_host(
    mut cmd: Command,
    workspace: &Path,
    extra_env: &[(String, String)],
    gpu: Gpu,
) -> Result<Command, String> {
    cmd.current_dir(workspace);
    for (k, v) in extra_env {
        cmd.env(k, v);
    }
    crate::capacity::confine(&mut cmd);
    proc::RunProcesses::adopt(&mut cmd);
    // A job is the first thing the kernel should kill under memory pressure, never
    // the served model or a validator: oom_score_adj 1000.
    #[cfg(target_os = "linux")]
    unsafe {
        cmd.pre_exec(|| {
            let fd = libc::open(
                c"/proc/self/oom_score_adj".as_ptr(),
                libc::O_WRONLY | libc::O_CLOEXEC,
            );
            if fd >= 0 {
                let _ = libc::write(fd, b"1000".as_ptr().cast(), 4);
                libc::close(fd);
            }
            Ok(())
        });
    }
    // Last, so that nothing set up above is behind it.
    fence::raise(&mut cmd, gpu)?;
    Ok(cmd)
}

/// [`run_command_bounded`] in `keep`, where the command outlives hanzod. With `again` it is
/// the one an earlier hanzod started there.
#[allow(clippy::too_many_arguments)]
pub(super) async fn run_command_kept(
    keep: &Keep,
    again: bool,
    workspace: &Path,
    command: &str,
    vm_bin: Option<&Path>,
    max_secs: u64,
    extra_env: &[(String, String)],
    gpu: Gpu,
) -> Result<(i32, Vec<u8>, Vec<u8>, String), String> {
    let cmd = match vm_bin {
        _ if again => None,
        Some(vm) => Some(in_vm(keep.command(vm), command)),
        None => {
            let mut cmd = keep.command("sh");
            cmd.arg("-lc").arg(command);
            Some(on_host(cmd, workspace, extra_env, gpu)?)
        }
    };
    let (code, stdout, stderr) = keep.run(cmd, max_secs).await?;
    if vm_bin.is_some() && code == 2 {
        return Err("isolated research runtime refused execution (exit 2)".into());
    }
    let sandbox = if vm_bin.is_some() { "hanzo-vm" } else { "workspace" };
    Ok((code, stdout, stderr, sandbox.to_string()))
}

pub(super) async fn run_command_bounded(
    workspace: &Path,
    command: &str,
    vm_bin: Option<&Path>,
    max_secs: u64,
    extra_env: &[(String, String)],
    gpu: Gpu,
) -> Result<(i32, Vec<u8>, Vec<u8>, String), String> {
    if let Some(vm) = vm_bin {
        let vm_cmd = in_vm(proc::bg_tokio_cmd(vm), command);
        match run_process_bounded(vm_cmd, Duration::from_secs(max_secs), MAX_CAPTURE_BYTES).await {
            Ok(out) if out.exit_code != 2 => {
                return Ok((
                    out.exit_code,
                    out.stdout,
                    out.stderr,
                    "hanzo-vm".to_string(),
                ));
            }
            Err(ProcessRunError::Timeout) => {
                return Err(format!(
                    "budget exceeded: execution timed out after {max_secs}s inside hanzo-vm"
                ));
            }
            Ok(_) => return Err("isolated research runtime refused execution (exit 2)".into()),
            Err(ProcessRunError::Spawn(e)) => {
                return Err(format!("isolated research runtime failed to start: {e}"));
            }
        }
    }

    let cmd = if cfg!(windows) {
        let mut c = proc::bg_tokio_cmd("powershell");
        c.args([
            "-NoProfile",
            "-NonInteractive",
            "-WindowStyle",
            "Hidden",
            "-Command",
            command,
        ]);
        c
    } else {
        let mut c = proc::bg_tokio_cmd("sh");
        c.arg("-lc").arg(command);
        c
    };
    // Do NOT set `kill_on_drop(true)`: `GroupGuard` + `terminate_process_group` own
    // the full `-pgid` `SIGTERM -> grace -> SIGKILL` lifecycle so `kill_on_drop` never
    // sends an immediate `SIGKILL` to the shell 1µs after `GroupGuard` sends `SIGTERM`.
    let mut cmd = on_host(cmd, workspace, extra_env, gpu)?;
    cmd.stdout(Stdio::piped()).stderr(Stdio::piped());
    let mut child = cmd.spawn().map_err(|e| format!("spawn failed: {e}"))?;
    let pid = child.id();
    proc::RunProcesses::spawned(pid);
    let mut guard = GroupGuard { pid, armed: true };
    let live = LIVE.try_with(Clone::clone).unwrap_or_default();
    let so_task = tokio::spawn(read_capped(child.stdout.take(), live.clone(), 0));
    let se_task = tokio::spawn(read_capped(child.stderr.take(), live, 1));
    let (so_abort, se_abort) = (so_task.abort_handle(), se_task.abort_handle());

    let deadline = tokio::time::Instant::now() + Duration::from_secs(max_secs);
    let wait_res = tokio::time::timeout_at(deadline, child.wait()).await;
    match wait_res {
        Ok(Ok(status)) => {
            // The shell exited; cleanly tear down any stray background processes left
            // in its process group before collecting pipes so they cannot linger or hold
            // stdout/stderr open past completion.
            #[cfg(unix)]
            if let Some(pgid) = pid {
                if proc::process_group_alive(pgid) {
                    proc::terminate_process_group(
                        &mut child,
                        Some(pgid),
                        Duration::from_millis(500),
                    )
                    .await;
                }
            }
            guard.armed = false;
            let pipes = tokio::time::timeout_at(deadline, async {
                let so = so_task.await.unwrap_or_default();
                let se = se_task.await.unwrap_or_default();
                (so, se)
            })
            .await;
            match pipes {
                Ok((so, se)) => Ok((status.code().unwrap_or(1), so, se, "workspace".to_string())),
                Err(_) => {
                    so_abort.abort();
                    se_abort.abort();
                    Err(format!(
                        "budget exceeded: execution timed out after {max_secs}s (HIP-1403 §2.2)"
                    ))
                }
            }
        }
        Ok(Err(e)) => {
            proc::terminate_process_group(&mut child, pid, proc::PGID_TERM_GRACE).await;
            guard.armed = false;
            so_abort.abort();
            se_abort.abort();
            Err(format!("spawn failed: {e}"))
        }
        Err(_) => {
            proc::terminate_process_group(&mut child, pid, proc::PGID_TERM_GRACE).await;
            guard.armed = false;
            so_abort.abort();
            se_abort.abort();
            Err(format!(
                "budget exceeded: execution timed out after {max_secs}s (HIP-1403 §2.2)"
            ))
        }
    }
}

/// If a run is dropped before it finishes (the job was canceled), the job's entire
/// process group (and any nested Linux `/proc` descendants) gets SIGTERM so it can
/// write a checkpoint, then SIGKILL after a grace period. A finished run disarms it.
struct GroupGuard {
    pid: Option<u32>,
    armed: bool,
}

impl Drop for GroupGuard {
    fn drop(&mut self) {
        if let (true, Some(pid)) = (self.armed, self.pid) {
            let extra = proc::collect_descendant_pids(pid);
            proc::spawn_process_group_teardown(pid, extra, Duration::from_secs(CANCEL_GRACE_SECS));
        }
    }
}

const CANCEL_GRACE_SECS: u64 = 5;

/// What a running command has written so far, for whoever reports on it.
#[derive(Clone, Default)]
pub struct LiveOutput {
    streams: Arc<Mutex<[Vec<u8>; 2]>>,
    changed: Arc<tokio::sync::Notify>,
}

/// Kept per stream: well past the tail that is reported, so what is redacted is
/// read whole.
const LIVE_KEEP_BYTES: usize = 64 * 1024;

tokio::task_local! {
    /// Set around a run by a caller that reports its output while it runs.
    pub static LIVE: LiveOutput;
}

impl LiveOutput {
    pub(super) fn push(&self, stream: usize, bytes: &[u8]) {
        if bytes.is_empty() {
            return;
        }
        {
            let mut streams = self.streams.lock().unwrap_or_else(|e| e.into_inner());
            let kept = &mut streams[stream];
            kept.extend_from_slice(bytes);
            if kept.len() > 2 * LIVE_KEEP_BYTES {
                kept.drain(..kept.len() - LIVE_KEEP_BYTES);
            }
        }
        self.changed.notify_one();
    }

    /// Notified whenever new stdout/stderr bytes arrive so lease renewal can
    /// stream live progress reactively instead of noisy fixed-interval polling.
    pub fn changed(&self) -> Arc<tokio::sync::Notify> {
        Arc::clone(&self.changed)
    }

    /// The `output_tail` the run would report if it ended now.
    pub fn tail(&self) -> String {
        let streams = self.streams.lock().unwrap_or_else(|e| e.into_inner());
        output_tail(&transcript(&streams[0], &streams[1])).to_string()
    }
}

/// A run's redacted transcript: stdout, then stderr.
pub(super) fn transcript(stdout: &[u8], stderr: &[u8]) -> String {
    let mut text = scrub_secrets(&String::from_utf8_lossy(stdout));
    if !stderr.is_empty() {
        text.push_str("\n--- stderr ---\n");
        text.push_str(&scrub_secrets(&String::from_utf8_lossy(stderr)));
    }
    text
}

/// Reads a pipe to its end, keeping the last `MAX_CAPTURE_BYTES` and discarding
/// what came before so a chatty job cannot grow this process.
async fn read_capped<R: tokio::io::AsyncRead + Unpin>(
    pipe: Option<R>,
    live: LiveOutput,
    stream: usize,
) -> Vec<u8> {
    let Some(mut r) = pipe else { return Vec::new() };
    let mut kept = Vec::new();
    let mut buf = [0u8; 16 * 1024];
    loop {
        match r.read(&mut buf).await {
            Ok(0) | Err(_) => break,
            Ok(n) => {
                live.push(stream, &buf[..n]);
                kept.extend_from_slice(&buf[..n]);
                if kept.len() > 2 * MAX_CAPTURE_BYTES {
                    kept.drain(..kept.len() - MAX_CAPTURE_BYTES);
                }
            }
        }
    }
    kept.drain(..kept.len().saturating_sub(MAX_CAPTURE_BYTES));
    kept
}

pub(super) fn hash_workspace_artifact(
    workspace: &Path,
    rel: &str,
) -> Option<(ArtifactDigest, Vec<u8>)> {
    use std::io::Read;
    use std::path::Component;
    const MAX_ARTIFACT_BYTES: u64 = 16 * 1024 * 1024;

    let trimmed = rel.trim();
    let relative = Path::new(trimmed);
    if trimmed.is_empty() || trimmed.starts_with(['/', '\\']) {
        return None;
    }
    let root = workspace.canonicalize().ok()?;
    let mut full = root.clone();
    // Reject traversal and symlinks in each component, not just the final file.
    for component in relative.components() {
        let Component::Normal(name) = component else {
            return None;
        };
        full.push(name);
        if std::fs::symlink_metadata(&full)
            .ok()?
            .file_type()
            .is_symlink()
        {
            return None;
        }
    }
    let full = full.canonicalize().ok()?;
    if !full.starts_with(&root) {
        return None;
    }
    let metadata = std::fs::metadata(&full).ok()?;
    if !metadata.is_file() || metadata.len() == 0 || metadata.len() > MAX_ARTIFACT_BYTES {
        return None;
    }
    let file = std::fs::File::open(&full).ok()?;
    let mut bytes = Vec::new();
    // Bound the read itself in case a file grows after the metadata check.
    file.take(MAX_ARTIFACT_BYTES + 1)
        .read_to_end(&mut bytes)
        .ok()?;
    if bytes.is_empty() || bytes.len() as u64 > MAX_ARTIFACT_BYTES {
        return None;
    }
    let sha = sha256_hex(&bytes);
    let kind = if trimmed.ends_with(".png") {
        "snapshot"
    } else {
        "report"
    };
    Some((
        ArtifactDigest {
            path: trimmed.to_string(),
            kind: kind.to_string(),
            r#ref: format!("sha256:{sha}"),
            sha256: sha,
            bytes: bytes.len(),
        },
        bytes,
    ))
}

// Jobs can opt into returning a small JSON receipt. Never copy a transcript
// into activity results. Treat the receipt as untrusted, worker-reported data.
pub(super) fn explicit_job_result(stdout: &[u8]) -> Option<Value> {
    let text = String::from_utf8_lossy(stdout);
    let raw = text
        .lines()
        .rev()
        .find_map(|line| line.strip_prefix("HANZO_RESULT:"))?;
    if raw.len() > 4096 {
        return None;
    }
    let result: Value = serde_json::from_str(&scrub_secrets(raw)).ok()?;
    result.is_object().then_some(result)
}

#[cfg(test)]
mod live {
    use super::*;

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn workspace_shell_and_descendants_give_way_without_renicing_the_daemon() {
        let dir = tempfile::tempdir().unwrap();
        // Observe the real workspace launcher, not just the capacity helper.
        // A trailing command keeps the outer shell from exec'ing the inner one.
        let priorities = || unsafe {
            (
                libc::getpriority(libc::PRIO_PROCESS, 0),
                libc::syscall(libc::SYS_ioprio_get, 1, 0),
            )
        };
        let before = priorities();
        let (code, out, _, runtime) = run_command_bounded(
            dir.path(),
            "set -e; nice; ionice; sh -ec 'nice; ionice'; :",
            None,
            10,
            &[("LC_ALL".into(), "C".into())],
            Gpu::None,
        )
        .await
        .unwrap();
        assert_eq!(priorities(), before);
        assert_eq!(runtime, "workspace");
        assert_eq!(code, 0);
        let expected = format!("{}\nidle\n", before.0.max(10));
        assert_eq!(String::from_utf8(out).unwrap(), expected.repeat(2));
    }

    #[tokio::test]
    async fn a_running_commands_output_can_be_read_before_it_ends() {
        let dir = tempfile::tempdir().unwrap();
        let live = LiveOutput::default();
        let run = LIVE.scope(
            live.clone(),
            run_command_bounded(dir.path(), "echo early; sleep 30", None, 20, &[], Gpu::None),
        );
        let seen = async {
            while !live.tail().contains("early") {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        };
        tokio::select! {
            _ = seen => {}
            out = run => panic!("ended first: {out:?}"),
        }
    }
}
