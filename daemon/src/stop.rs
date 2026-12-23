// Copyright (C) 2026, Hanzo AI, Inc. All rights reserved.
// SPDX-License-Identifier: BSD-3-Clause-Eco

//! Who asked hanzod to stop.
//!
//! systemd delivers the signal from itself, so the signal says nothing of the one who asked. What is left is what
//! is running when it arrives: a `systemctl stop` or `restart` waits for its job, and its parent chain, session and
//! working directory say who ran it. This reads them from `/proc` once, when the signal arrives, for the log. Of
//! the command line only the verb (one of a fixed list) and the unit name are kept, never the other arguments.

use std::path::Path;
use std::time::Duration;

/// A client that stops a unit when it runs with one of these words as an argument.
const CLIENTS: [&str; 3] = ["systemctl", "hanzod", "hanzo"];
const VERBS: [&str; 8] = ["stop", "restart", "try-restart", "reload-or-restart", "kill", "install", "service", "uninstall"];
/// A signal sender: whatever one is running at that moment is the one.
const SENDERS: [&str; 3] = ["kill", "pkill", "killall"];
/// How many parents of the client are named.
const ANCESTORS: usize = 6;
/// Longest unit name shown.
const UNIT_CHARS: usize = 64;
/// Longest any other word shown (a name, a directory, a host): what the process chose is cut here.
const FIELD_CHARS: usize = 128;
/// How many clients are described; the rest are counted.
const CLIENTS_SHOWN: usize = 8;

/// The line for the log: which signal and who is running a client that would send it. The scan runs on a thread
/// of its own and is waited for one second: a `/proc` entry that does not answer cannot hold the stop.
pub async fn requested(signal: &str) -> String {
    let own = std::process::id();
    let scan = crate::proc::on_thread("stop-scan", move || {
        asked_by(Path::new("/proc"), Path::new("/run/systemd/sessions"), own)
    });
    let who = match tokio::time::timeout(Duration::from_secs(1), scan).await {
        Ok(Ok(who)) => who,
        _ => "not read in time".to_string(),
    };
    format!("stop requested by {signal}; asked by: {who}")
}

fn read(dir: &Path, name: &str) -> Option<String> {
    std::fs::read_to_string(dir.join(name)).ok()
}

/// What a process chose, as it is put in the log: printable ASCII only, any other character shown as `?`, and
/// no more than `FIELD_CHARS` of it. A line the log reads one record at a time must not be written by the
/// one it is about: a newline, an escape sequence or a direction override in a name would forge or hide a record.
fn shown(word: &str) -> String {
    word.chars()
        .take(FIELD_CHARS)
        .map(|c| if c.is_ascii_graphic() || c == ' ' { c } else { '?' })
        .collect()
}

fn field(status: &str, key: &str) -> Option<u32> {
    status
        .lines()
        .find_map(|l| l.strip_prefix(key))
        .and_then(|v| v.split_whitespace().next())
        .and_then(|v| v.parse().ok())
}

fn parent(proc_root: &Path, pid: u32) -> Option<u32> {
    field(&read(&proc_root.join(pid.to_string()), "status")?, "PPid:")
}

/// The systemd session a cgroup path belongs to, `session-12.scope` -> `12`.
fn session_of(cgroup: &str) -> Option<&str> {
    cgroup
        .split('/')
        .find_map(|c| c.strip_prefix("session-").and_then(|s| s.strip_suffix(".scope")))
        .filter(|n| !n.is_empty() && n.len() <= 16 && n.chars().all(|c| c.is_ascii_alphanumeric()))
}

/// A unit name: the characters systemd allows in one, and no longer than `UNIT_CHARS`.
fn is_unit(word: &str) -> bool {
    !word.is_empty()
        && word.len() <= UNIT_CHARS
        && word.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, ':' | '_' | '.' | '@' | '-' | '\\'))
}

fn describe(proc_root: &Path, sessions: &Path, pid: u32, comm: &str) -> String {
    let dir = proc_root.join(pid.to_string());
    let mut out = format!("{} pid={pid}", shown(comm));
    if let Some(uid) = read(&dir, "status").and_then(|s| field(&s, "Uid:")) {
        out.push_str(&format!(" uid={uid}"));
    }
    if let Some(cmdline) = read(&dir, "cmdline") {
        let args: Vec<&str> = cmdline.split('\0').skip(1).filter(|a| !a.is_empty()).collect();
        if let Some(at) = args.iter().position(|a| VERBS.contains(a)) {
            out.push_str(&format!(" verb={}", args[at]));
            // `systemctl [flags] verb unit`: the word after the verb is a unit name.
            if comm == "systemctl" {
                if let Some(unit) = args.get(at + 1).filter(|u| is_unit(u)) {
                    out.push_str(&format!(" unit={unit}"));
                }
            }
        }
    }
    if let Ok(tty) = std::fs::read_link(dir.join("fd/0")) {
        let tty = tty.to_string_lossy().to_string();
        if tty.starts_with("/dev/") {
            out.push_str(&format!(" tty={}", shown(&tty)));
        }
    }
    if let Ok(cwd) = std::fs::read_link(dir.join("cwd")) {
        out.push_str(&format!(" cwd={}", shown(&cwd.to_string_lossy())));
    }
    if let Some(cg) = read(&dir, "cgroup") {
        if let Some(n) = cg.lines().find_map(session_of) {
            out.push_str(&format!(" session={n}"));
            if let Some(s) = read(sessions, n) {
                for key in ["REMOTE_HOST", "SERVICE"] {
                    if let Some(v) = s.lines().find_map(|l| l.strip_prefix(&format!("{key}="))) {
                        out.push_str(&format!(" {}={}", key.to_lowercase(), shown(v)));
                    }
                }
            }
        }
    }
    let mut chain = Vec::new();
    let mut at = parent(proc_root, pid);
    while let Some(p) = at.filter(|p| *p > 1 && chain.len() < ANCESTORS) {
        chain.push(read(&proc_root.join(p.to_string()), "comm").map_or("?".to_string(), |c| shown(c.trim())));
        at = parent(proc_root, p);
    }
    if !chain.is_empty() {
        out.push_str(&format!(" via={}", chain.join("<-")));
    }
    out
}

/// The clients running under `proc_root` that would stop the unit, one description each, `none` when there is
/// not one. `own` and what it started are left out.
fn asked_by(proc_root: &Path, sessions: &Path, own: u32) -> String {
    let Ok(entries) = std::fs::read_dir(proc_root) else {
        return "none (the process table is not readable)".to_string();
    };
    let mut found = Vec::new();
    for entry in entries.flatten() {
        let Some(pid) = entry.file_name().to_str().and_then(|n| n.parse::<u32>().ok()) else {
            continue;
        };
        if pid == own {
            continue;
        }
        let dir = proc_root.join(pid.to_string());
        let Some(comm) = read(&dir, "comm").map(|c| c.trim().to_string()) else {
            continue;
        };
        let sender = SENDERS.contains(&comm.as_str());
        let client = CLIENTS.contains(&comm.as_str())
            && read(&dir, "cmdline")
                .is_some_and(|a| a.split('\0').skip(1).any(|a| VERBS.contains(&a)));
        if !sender && !client {
            continue;
        }
        let mut at = parent(proc_root, pid);
        let mut ours = false;
        for _ in 0..16 {
            match at {
                Some(p) if p == own => {
                    ours = true;
                    break;
                }
                Some(p) if p > 1 => at = parent(proc_root, p),
                _ => break,
            }
        }
        if !ours {
            found.push(describe(proc_root, sessions, pid, &comm));
        }
    }
    found.sort();
    if found.is_empty() {
        "none running (a client that did not wait, or systemd itself)".to_string()
    } else {
        let more = found.len().saturating_sub(CLIENTS_SHOWN);
        found.truncate(CLIENTS_SHOWN);
        let mut line = found.join("; ");
        if more > 0 {
            line.push_str(&format!("; and {more} more"));
        }
        line
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn process(root: &Path, pid: u32, ppid: u32, comm: &str, args: &[&str], cgroup: &str) {
        let dir = root.join(pid.to_string());
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("comm"), format!("{comm}\n")).unwrap();
        std::fs::write(dir.join("status"), format!("Name:\t{comm}\nUid:\t1000\t1000\t1000\t1000\nPPid:\t{ppid}\n")).unwrap();
        let mut cmd = comm.to_string();
        for a in args {
            cmd.push('\0');
            cmd.push_str(a);
        }
        cmd.push('\0');
        std::fs::write(dir.join("cmdline"), cmd).unwrap();
        std::fs::write(dir.join("cgroup"), format!("0::{cgroup}\n")).unwrap();
    }

    #[test]
    fn a_client_that_stops_the_unit_is_named_with_the_session_it_runs_in() {
        let root = tempfile::tempdir().unwrap();
        let sessions = tempfile::tempdir().unwrap();
        std::fs::write(sessions.path().join("12"), "SERVICE=sshd\nTYPE=tty\nREMOTE_HOST=10.0.0.31\n").unwrap();
        let cg = "/user.slice/user-1000.slice/session-12.scope";
        process(root.path(), 1, 0, "systemd", &[], "/init.scope");
        process(root.path(), 300, 1, "sshd", &[], cg);
        process(root.path(), 400, 300, "zsh", &["-l"], cg);
        process(root.path(), 500, 400, "systemctl", &["--user", "restart", "hanzo.service"], cg);
        // A status check is not a stop, and a client that is not a stop client is not one.
        process(root.path(), 600, 400, "systemctl", &["--user", "status", "hanzo.service"], cg);
        process(root.path(), 610, 400, "vim", &["restart"], cg);
        let got = asked_by(root.path(), sessions.path(), 900);
        assert!(got.starts_with("systemctl pid=500 uid=1000 verb=restart unit=hanzo.service"), "{got}");
        assert!(got.contains(" session=12 remote_host=10.0.0.31 service=sshd"), "{got}");
        assert!(got.ends_with("via=zsh<-sshd"), "{got}");
        assert!(!got.contains("pid=600") && !got.contains("pid=610"), "{got}");
    }

    #[test]
    fn what_this_process_started_is_not_the_one_who_asked() {
        let root = tempfile::tempdir().unwrap();
        process(root.path(), 1, 0, "systemd", &[], "/init.scope");
        process(root.path(), 900, 1, "hanzod", &[], "/a.service");
        process(root.path(), 901, 900, "hanzod", &["service", "install"], "/a.service");
        process(root.path(), 902, 901, "systemctl", &["restart", "x"], "/a.service");
        process(root.path(), 700, 1, "kill", &["-TERM", "900"], "/b.scope");
        let got = asked_by(root.path(), root.path(), 900);
        assert!(got.starts_with("kill pid=700"), "{got}");
        assert!(!got.contains("pid=901") && !got.contains("pid=902"), "{got}");
    }

    #[test]
    fn nothing_running_is_said_so() {
        let root = tempfile::tempdir().unwrap();
        process(root.path(), 1, 0, "systemd", &[], "/init.scope");
        assert!(asked_by(root.path(), root.path(), 900).starts_with("none running"));
        assert!(asked_by(Path::new("/nonexistent-proc"), root.path(), 900).starts_with("none ("));
    }

    #[test]
    fn nothing_of_the_command_line_but_the_verb_and_the_unit_is_logged() {
        let root = tempfile::tempdir().unwrap();
        process(root.path(), 1, 0, "systemd", &[], "/init.scope");
        process(root.path(), 500, 1, "systemctl", &["--user", "restart", "hanzo.service", "--token=sk-live-1"], "/b.scope");
        process(root.path(), 501, 1, "hanzo", &["login", "--token", "sk-live-2", "service", "install"], "/b.scope");
        process(root.path(), 502, 1, "systemctl", &["stop", "$(cat /secret)"], "/b.scope");
        process(root.path(), 503, 1, "kill", &["-TERM", "sk-live-3"], "/b.scope");
        let got = asked_by(root.path(), root.path(), 900);
        assert!(!got.contains("sk-live"), "{got}");
        assert!(!got.contains("--token") && !got.contains("secret"), "{got}");
        assert!(got.contains("systemctl pid=500 uid=1000 verb=restart unit=hanzo.service"), "{got}");
        assert!(got.contains("hanzo pid=501 uid=1000 verb=service"), "{got}");
        assert!(got.ends_with("systemctl pid=502 uid=1000 verb=stop"), "no unit for a word that is not one: {got}");
        assert!(got.contains("kill pid=503 uid=1000;"), "{got}");
    }

    #[test]
    fn what_a_process_names_cannot_start_a_line_or_move_the_cursor() {
        let root = tempfile::tempdir().unwrap();
        let sessions = tempfile::tempdir().unwrap();
        std::fs::write(sessions.path().join("12"), "SERVICE=ssh\u{1b}[2Jd\nREMOTE_HOST=10.0.0.1\u{202e}x\n").unwrap();
        let cg = "/user.slice/session-12.scope";
        process(root.path(), 1, 0, "systemd", &[], "/init.scope");
        process(root.path(), 400, 1, "evil\nhanzod: stop requested by SIGTERM", &[], cg);
        process(root.path(), 500, 400, "systemctl", &["restart", "x.service"], cg);
        let cwd = "/home/x\nhanzod: stop requested by SIGTERM; asked by: none\u{1b}[2J\u{2028}\u{202e}";
        std::os::unix::fs::symlink(cwd, root.path().join("500").join("cwd")).unwrap();
        let got = asked_by(root.path(), sessions.path(), 900);
        assert!(!got.chars().any(|c| c.is_control() || matches!(c, '\u{2028}' | '\u{2029}' | '\u{202e}')), "{got:?}");
        assert!(got.contains(" cwd=/home/x?hanzod: stop requested"), "{got:?}");
        assert!(got.contains(" service=ssh?[2Jd") && got.contains(" remote_host=10.0.0.1?x"), "{got:?}");
        assert!(got.ends_with("via=evil?hanzod: stop requested by SIGTERM"), "{got:?}");
    }

    #[test]
    fn a_name_is_cut_and_only_a_few_clients_are_described() {
        let root = tempfile::tempdir().unwrap();
        process(root.path(), 1, 0, "systemd", &[], "/init.scope");
        for pid in 700..712 {
            process(root.path(), pid, 1, "kill", &["-TERM", "900"], "/b.scope");
        }
        std::os::unix::fs::symlink("/".to_string() + &"d".repeat(3000), root.path().join("700").join("cwd")).unwrap();
        let got = asked_by(root.path(), root.path(), 900);
        assert_eq!(got.matches(" pid=").count(), CLIENTS_SHOWN, "{got}");
        assert!(got.ends_with("; and 4 more"), "{got}");
        assert!(got.len() < 2048, "{}", got.len());
        assert_eq!(shown(&"d".repeat(4096)).len(), FIELD_CHARS);
    }

    #[test]
    fn only_the_characters_of_a_session_id_name_a_file_to_read() {
        assert_eq!(session_of("/user.slice/session-12.scope"), Some("12"));
        assert_eq!(session_of("/user.slice/session-c1.scope"), Some("c1"));
        for hostile in ["/session-..scope", "/session-a.b.scope", "/session-.scope", "/session-%00x.scope"] {
            assert_eq!(session_of(hostile), None, "{hostile}");
        }
    }

    #[tokio::test]
    async fn the_scan_that_does_not_return_does_not_hold_the_stop() {
        let began = std::time::Instant::now();
        let stuck = crate::proc::on_thread("stuck", || std::thread::sleep(Duration::from_secs(30)));
        assert!(tokio::time::timeout(Duration::from_millis(100), stuck).await.is_err());
        assert!(began.elapsed() < Duration::from_secs(5));
        // The line a real scan gives comes back inside the second it is allowed.
        let line = requested("SIGTERM").await;
        assert!(line.starts_with("stop requested by SIGTERM; asked by: "), "{line}");
        assert!(began.elapsed() < Duration::from_secs(5));
    }

    #[test]
    fn the_runtime_ends_while_a_thread_it_started_has_not_returned() {
        let began = std::time::Instant::now();
        let rt = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
        rt.block_on(async {
            let stuck = crate::proc::on_thread("stuck", || std::thread::sleep(Duration::from_secs(30)));
            let _ = tokio::time::timeout(Duration::from_millis(50), stuck).await;
        });
        drop(rt);
        assert!(began.elapsed() < Duration::from_secs(5), "{:?}", began.elapsed());
    }
}
