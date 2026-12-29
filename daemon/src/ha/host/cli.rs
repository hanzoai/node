// Copyright (C) 2026, Hanzo AI, Inc. All rights reserved.
// SPDX-License-Identifier: BSD-3-Clause-Eco

//! `hanzod host`.

use super::check::{safe, Condition, Stage};
use super::guard::{self, Options, Refused};
use super::live::{caller, Live};
use std::time::Duration;

pub const UNIT: &str = "hanzo.service";

const USAGE: &str = "\
usage: hanzod host restart --check   say whether restarting this server is safe now
       hanzod host drain             hand this server's writer leases to a peer
       hanzod host restart           check, drain, check, restart, wait to rejoin
       hanzod host restart --force <reason>   for a platform that is already down
       hanzod host guard             make systemd refuse a plain stop or restart

  --accept <service>   take the loss of that service's copy or writer here (repeatable)
  --accept pg-floor    move or restart the database writer with its durability floor off or unknown
  --min-age <minutes>  how long ago another server must have started (default 15)
  --timeout <seconds>  bound on the hand-over (default 180)";

#[derive(Debug, PartialEq, Eq)]
pub(super) enum Verb {
    Check,
    Drain,
    Restart,
    Force(String),
    Guard,
}

pub(super) fn parse(args: &[String]) -> Result<(Verb, Options), String> {
    let mut o = Options::default();
    let mut it = args.iter();
    let mut verb = match it.next().map(String::as_str) {
        Some("restart") => Verb::Restart,
        Some("drain") => Verb::Drain,
        Some("guard") => Verb::Guard,
        other => return Err(format!("no command {other:?}")),
    };
    while let Some(a) = it.next() {
        let mut value = || it.next().cloned().filter(|v| !v.is_empty()).ok_or(format!("{a} needs a value"));
        let number = |v: String| v.parse::<u64>().map_err(|e| format!("{v:?}: {e}"));
        match a.as_str() {
            "--check" if verb == Verb::Restart => verb = Verb::Check,
            "--force" if verb == Verb::Restart => verb = Verb::Force(value()?),
            "--accept" => {
                o.accept.insert(value()?);
            }
            "--min-age" => o.min_age = Duration::from_secs(number(value()?)? * 60),
            "--timeout" => o.drain = Duration::from_secs(number(value()?)?),
            other => return Err(format!("unknown argument {other:?}")),
        }
    }
    Ok((verb, o))
}

/// A restart kills every process of the service, this one included if it is one.
fn inside_unit(cgroup: &str) -> bool {
    cgroup.lines().any(|l| l.split('/').any(|part| part == UNIT))
}

fn show(checks: &[Condition]) {
    for c in checks {
        println!("{c}");
    }
}

fn refused(r: Refused) -> u8 {
    show(&r.checks);
    eprintln!("hanzod host: {}", r.why);
    1
}

async fn act(verb: Verb, o: Options) -> u8 {
    let addr = crate::paths::resolve_http_addr(&serde_json::Value::Null);
    let live = Live { base: format!("http://{addr}") };
    match verb {
        Verb::Check => {
            let (_, checks) = guard::assess(&live, &o.accept, o.min_age, Stage::Now).await;
            show(&checks);
            u8::from(!safe(&checks))
        }
        Verb::Drain => match guard::drain(&live, &o).await {
            Ok(moved) => {
                for m in &moved {
                    println!("moved {} from {} to {} at epoch {}", m.service, m.from, m.to, m.epoch);
                }
                println!("drained: {} lease(s) moved", moved.len());
                0
            }
            Err(r) => refused(r),
        },
        Verb::Restart => match guard::restart(&live, &o).await {
            Ok(checks) => {
                show(&checks);
                0
            }
            Err(r) => refused(r),
        },
        Verb::Force(reason) => match guard::force(&live, &o, &reason).await {
            Ok(()) => 0,
            Err(r) => refused(r),
        },
        Verb::Guard => match super::dropin::install() {
            Ok(msg) => {
                println!("{msg}");
                0
            }
            Err(e) => {
                eprintln!("hanzod host guard: {e}");
                1
            }
        },
    }
}

/// Held while this process drains or restarts; the quorum's restart right
/// separates servers, this separates two shells on one.
fn only() -> Result<std::fs::File, String> {
    const PATH: &str = "/run/hanzod-host.lock";
    let f = std::fs::OpenOptions::new()
        .create(true)
        .truncate(false)
        .write(true)
        .open(PATH)
        .map_err(|e| format!("{PATH} (run as root): {e}"))?;
    #[cfg(unix)]
    {
        use std::os::fd::AsRawFd;
        // SAFETY: flock on a descriptor this function owns.
        if unsafe { libc::flock(f.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } != 0 {
            return Err("another drain or restart is running on this server".into());
        }
    }
    Ok(f)
}

pub fn run(args: &[String]) -> u8 {
    let (verb, mut o) = match parse(args) {
        Ok(x) => x,
        Err(e) => {
            eprintln!("hanzod host: {e}\n{USAGE}");
            return 2;
        }
    };
    let restarts = matches!(verb, Verb::Restart | Verb::Force(_));
    if restarts && std::fs::read_to_string("/proc/self/cgroup").is_ok_and(|c| inside_unit(&c)) {
        eprintln!("hanzod host: this shell runs inside {UNIT} and would die with it; run from an SSH login");
        return 1;
    }
    let _only = match verb {
        Verb::Drain | Verb::Restart => match only() {
            Ok(f) => Some(f),
            Err(e) => {
                eprintln!("hanzod host: {e}");
                return 1;
            }
        },
        _ => None,
    };
    o.by = caller();
    match tokio::runtime::Builder::new_current_thread().enable_all().build() {
        Ok(rt) => rt.block_on(act(verb, o)),
        Err(e) => {
            eprintln!("hanzod host: {e}");
            2
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn args(s: &str) -> Vec<String> {
        s.split_whitespace().map(String::from).collect()
    }

    #[test]
    fn the_verbs_and_flags_parse_and_nothing_else_does() {
        assert_eq!(parse(&args("restart --check")).unwrap().0, Verb::Check);
        let (v, o) = parse(&args("drain --accept pg --accept git --min-age 30 --timeout 60")).unwrap();
        assert_eq!(v, Verb::Drain);
        assert_eq!(o.accept.len(), 2);
        assert_eq!((o.min_age.as_secs(), o.drain.as_secs()), (1800, 60));
        assert_eq!(parse(&args("restart --force down")).unwrap().0, Verb::Force("down".into()));
        for bad in ["restart --force", "drain --check", "drain --force x", "stop", "restart --yes"] {
            assert!(parse(&args(bad)).is_err(), "{bad}");
        }
    }

    #[test]
    fn a_shell_inside_the_service_is_recognised() {
        assert!(inside_unit("0::/system.slice/hanzo.service\n"));
        assert!(!inside_unit("0::/user.slice/user-1000.slice/session-3.scope\n"));
    }
}
