// Copyright (C) 2026, Hanzo AI, Inc. All rights reserved.
// SPDX-License-Identifier: BSD-3-Clause-Eco

//! The programs hanzod runs for the VM node, behind one function value: the machine's runner
//! runs the real ones; a test passes a function that answers for them.

use crate::cluster::ClusterCore;
use crate::proc;
use crate::table::Fut;
use std::io;
use std::path::PathBuf;
use std::process::Stdio;
use std::sync::Arc;
use std::time::Duration;

/// The programs there are.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Tool {
    /// `hanzo`, the CLI that reads KMS.
    Hanzo,
    Kubectl,
    Systemctl,
    SystemdRun,
}

/// One run: the program, its arguments, and how long it may take.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Cmd {
    pub tool: Tool,
    pub args: Vec<String>,
    pub limit: Duration,
}

impl Cmd {
    pub fn new(tool: Tool, args: &[&str], limit: Duration) -> Cmd {
        Cmd {
            tool,
            args: args.iter().map(|a| a.to_string()).collect(),
            limit,
        }
    }
}

/// How a run ended. Standard output and error are the program's own and may hold a secret:
/// they are read by the caller that asked and are never logged.
pub struct Ran {
    pub code: i32,
    pub out: Vec<u8>,
    pub err: Vec<u8>,
}

pub type Runner = Arc<dyn Fn(Cmd) -> Fut<'static, io::Result<Ran>> + Send + Sync>;

/// The first line of a program's error text, as far as it is safe to show: printable and short.
pub fn gist(err: &[u8]) -> String {
    let line = String::from_utf8_lossy(err)
        .lines()
        .next()
        .unwrap_or_default()
        .to_string();
    line.chars().filter(|c| !c.is_control()).take(160).collect()
}

/// Where a program of the system lives. The `sbin` directories are searched too.
pub fn system_bin(name: &str) -> Option<PathBuf> {
    [
        "/usr/local/sbin",
        "/usr/local/bin",
        "/usr/sbin",
        "/usr/bin",
        "/sbin",
        "/bin",
    ]
    .iter()
    .map(|d| PathBuf::from(d).join(name))
    .find(|p| p.is_file())
}

fn program(tool: Tool) -> io::Result<PathBuf> {
    let (name, found) = match tool {
        Tool::Hanzo => ("hanzo", ClusterCore::find_bin("hanzo")),
        Tool::Kubectl => ("kubectl", ClusterCore::find_bin("kubectl")),
        Tool::Systemctl => ("systemctl", system_bin("systemctl")),
        Tool::SystemdRun => ("systemd-run", system_bin("systemd-run")),
    };
    let path = found.ok_or_else(|| {
        io::Error::new(io::ErrorKind::NotFound, format!("{name} is not installed"))
    })?;
    proc::owned_by_us_alone(&path)?;
    Ok(path)
}

/// The machine's runner: the program, its answer, killed if it outruns its limit.
pub fn system() -> Runner {
    Arc::new(|cmd: Cmd| {
        Box::pin(async move {
            let path = program(cmd.tool)?;
            let run = proc::bg_tokio_cmd(&path)
                .args(&cmd.args)
                .stdin(Stdio::null())
                .stdout(Stdio::piped())
                .stderr(Stdio::piped())
                .kill_on_drop(true)
                .output();
            let out = tokio::time::timeout(cmd.limit, run).await.map_err(|_| {
                io::Error::new(
                    io::ErrorKind::TimedOut,
                    format!("{} took longer than {:?}", path.display(), cmd.limit),
                )
            })??;
            Ok(Ran {
                code: out.status.code().unwrap_or(-1),
                out: out.stdout,
                err: out.stderr,
            })
        })
    })
}

/// A runner that records every command and answers each with `answer`: a plain function value.
#[cfg(test)]
pub(crate) fn scripted(
    answer: impl Fn(&Cmd) -> io::Result<Ran> + Send + Sync + 'static,
) -> (Runner, Arc<std::sync::Mutex<Vec<Cmd>>>) {
    let seen = Arc::new(std::sync::Mutex::new(Vec::new()));
    let log = seen.clone();
    let run: Runner = Arc::new(move |cmd: Cmd| {
        let ans = answer(&cmd);
        log.lock().unwrap().push(cmd);
        Box::pin(async move { ans })
    });
    (run, seen)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn the_machine_runner_runs_a_program() {
        // `systemctl --version` is a program every systemd host has; the runner needs no more.
        let run = system();
        let ran = run(Cmd::new(
            Tool::Systemctl,
            &["--version"],
            Duration::from_secs(10),
        ))
        .await
        .unwrap();
        assert_eq!(ran.code, 0);
        assert!(String::from_utf8_lossy(&ran.out).starts_with("systemd "));
    }
}
