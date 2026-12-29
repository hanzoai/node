// Copyright (C) 2026, Hanzo AI, Inc. All rights reserved.
// SPDX-License-Identifier: BSD-3-Clause-Eco

//! The VM's systemd unit, as hanzod finds it and what hanzod does about it. The unit outlives
//! hanzod, so hanzod's start reads the unit; it does not assume it made it.

/// What `systemctl --user show hanzo-node` says.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Unit {
    /// Not found or confirmed inactive and dead.
    Absent,
    /// Active and running with a main process. `digest` is the configuration it was started with.
    Running { digest: Option<String> },
    /// On its way down: its guest is stopping.
    Stopping,
}

impl Unit {
    pub fn word(&self) -> &'static str {
        match self {
            Unit::Absent => "inactive",
            Unit::Running { .. } => "active",
            Unit::Stopping => "stopping",
        }
    }
}

/// A failed lookup can still have partial output. Never infer absence from
/// it or include untrusted unit descriptions in errors returned to callers.
pub fn from_show(code: i32, out: &[u8]) -> Result<Unit, String> {
    if code != 0 {
        return Err(format!("systemctl show exited {code}"));
    }
    parse_show(std::str::from_utf8(out).map_err(|_| "invalid systemctl show output")?)
}

/// Interpret a single successful systemctl show result. The main PID is
/// evidence of a running service, never an identifier for adopting a process.
/// Treat ambiguous ownership as a refusal, not a reason to launch another VM.
fn parse_show(text: &str) -> Result<Unit, String> {
    let field = |name: &str| {
        let mut values = text
            .lines()
            .filter_map(|line| line.strip_prefix(name)?.strip_prefix('='));
        let value = values.next();
        if values.next().is_some() {
            return Err(format!("systemctl repeated {name}"));
        }
        Ok(value)
    };
    let load = field("LoadState")?.ok_or("systemctl gave no LoadState")?;
    let active = field("ActiveState")?.ok_or("systemctl gave no ActiveState")?;
    let sub = field("SubState")?;
    let pid = field("MainPID")?;
    let description = field("Description")?;
    match (load, active, sub, pid) {
        // No service properties may be available for a unit that was never loaded.
        ("not-found", "inactive", None | Some("dead"), None | Some("0"))
        | ("loaded", "inactive", Some("dead"), Some("0")) => Ok(Unit::Absent),
        ("loaded", "deactivating", _, _) => Ok(Unit::Stopping),
        ("loaded", "active", Some("running"), Some(pid))
            if pid.as_bytes().iter().all(u8::is_ascii_digit)
                && pid.parse::<i32>().is_ok_and(|p| p > 1) =>
        {
            let mut words = description
                .unwrap_or_default()
                .split_whitespace()
                .filter_map(|w| w.strip_prefix("digest="));
            let digest = words.next().filter(|d| !d.is_empty()).map(str::to_owned);
            if words.next().is_some() {
                return Err("hanzo-node has multiple configuration digests".into());
            }
            Ok(Unit::Running { digest })
        }
        _ => Err(
            "uncertain hanzo-node state; expected active/running with a main PID or inactive/dead"
                .into(),
        ),
    }
}

/// What the caller wants.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Ask {
    /// An explicit `POST /v1/cluster/up`, not hanzod's own start.
    pub explicit: bool,
    /// `"restart": true` on that request.
    pub restart: bool,
    /// `autostart` in the configuration.
    pub autostart: bool,
}

/// What to do about the unit.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Act {
    /// It runs the configuration wanted: leave it.
    Adopt,
    /// It runs another configuration: leave it, and say so. Only an explicit restart replaces it.
    Drift,
    /// Nothing runs and nothing is asked: leave it.
    Idle,
    /// Nothing runs: start it.
    Start,
    /// Stop what runs, then start it.
    Restart,
    /// It is stopping: not now.
    Busy,
}

/// The decision, from the unit, the digest wanted and what was asked. Pure.
pub fn decide(unit: &Unit, wanted: &str, ask: Ask) -> Act {
    match unit {
        Unit::Stopping => Act::Busy,
        Unit::Absent if ask.explicit || ask.autostart => Act::Start,
        Unit::Absent => Act::Idle,
        Unit::Running { .. } if ask.explicit && ask.restart => Act::Restart,
        Unit::Running { digest } if digest.as_deref() == Some(wanted) => Act::Adopt,
        Unit::Running { .. } => Act::Drift,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn failed_lookups_cannot_authorize_a_new_owner() {
        let missing = b"LoadState=not-found\nActiveState=inactive\n";
        assert_eq!(from_show(0, missing), Ok(Unit::Absent));
        for exit in [-1, 1, 4] {
            assert!(from_show(exit, missing).is_err());
        }
        assert!(from_show(
            0,
            b"LoadState=not-found\nActiveState=inactive\nDescription=\xff"
        )
        .is_err());
    }

    fn running(d: Option<&str>) -> Unit {
        Unit::Running {
            digest: d.map(str::to_string),
        }
    }

    const BOOT: Ask = Ask {
        explicit: false,
        restart: false,
        autostart: true,
    };

    #[test]
    fn the_decision_table() {
        let boot = |autostart| Ask { autostart, ..BOOT };
        let up = |restart| Ask {
            explicit: true,
            restart,
            autostart: false,
        };
        let want = "d1";
        // hanzod's own start: adopt a match, report a difference, start what is absent if it should be.
        assert_eq!(decide(&running(Some("d1")), want, BOOT), Act::Adopt);
        assert_eq!(decide(&running(Some("d0")), want, BOOT), Act::Drift);
        assert_eq!(decide(&running(None), want, BOOT), Act::Drift);
        assert_eq!(decide(&Unit::Absent, want, boot(true)), Act::Start);
        assert_eq!(decide(&Unit::Absent, want, boot(false)), Act::Idle);
        assert_eq!(decide(&Unit::Stopping, want, boot(true)), Act::Busy);
        // hanzod's start never restarts, whatever the flag says: only a request does.
        assert_eq!(
            decide(
                &running(Some("d0")),
                want,
                Ask {
                    restart: true,
                    ..BOOT
                }
            ),
            Act::Drift
        );
        // An explicit up: a match is adopted, a difference reported, nothing running is started.
        assert_eq!(decide(&running(Some("d1")), want, up(false)), Act::Adopt);
        assert_eq!(decide(&running(Some("d0")), want, up(false)), Act::Drift);
        assert_eq!(decide(&Unit::Absent, want, up(false)), Act::Start);
        assert_eq!(decide(&Unit::Absent, want, up(true)), Act::Start);
        assert_eq!(decide(&Unit::Stopping, want, up(false)), Act::Busy);
        assert_eq!(decide(&Unit::Stopping, want, up(true)), Act::Busy);
        // An explicit restart replaces what runs, matching or not.
        assert_eq!(decide(&running(Some("d1")), want, up(true)), Act::Restart);
        assert_eq!(decide(&running(Some("d0")), want, up(true)), Act::Restart);
        assert_eq!(decide(&running(None), want, up(true)), Act::Restart);
    }

    #[test]
    fn systemctl_output_is_read_strictly() {
        for absent in [
            "LoadState=not-found\nActiveState=inactive\n",
            "LoadState=not-found\nActiveState=inactive\nSubState=dead\nMainPID=0\n",
            "LoadState=loaded\nActiveState=inactive\nSubState=dead\nMainPID=0\n",
        ] {
            assert_eq!(parse_show(absent), Ok(Unit::Absent));
        }
        for invalid in [
            "",
            "LoadState=loaded\n",
            "LoadStateX=loaded\nActiveState=active\n",
            "LoadState=not-found\nActiveState=active\n",
            "LoadState=not-found\nActiveState=inactive\nMainPID=123\n",
            "LoadState=not-found\nActiveState=inactive\nSubState=running\n",
            "LoadState=error\nActiveState=inactive\n",
            "LoadState=loaded\nActiveState=inactive\n",
            "LoadState=loaded\nActiveState=inactive\nSubState=dead\nMainPID=123\n",
            "LoadState=loaded\nActiveState=inactive\nSubState=running\nMainPID=0\n",
            "LoadState=loaded\nActiveState=failed\nSubState=failed\nMainPID=0\n",
            "LoadState=loaded\nActiveState=activating\nSubState=auto-restart\nMainPID=0\n",
            "LoadState=loaded\nActiveState=reloading\nSubState=reload\nMainPID=123\n",
            "LoadState=loaded\nActiveState=mystery\nSubState=running\nMainPID=123\n",
            "LoadState=loaded\nActiveState=active\nSubState=exited\nMainPID=0\n",
            "LoadState=loaded\nActiveState=active\nMainPID=123\n",
        ] {
            assert!(parse_show(invalid).is_err(), "{invalid}");
        }
        assert_eq!(
            parse_show("LoadState=loaded\nActiveState=deactivating\n"),
            Ok(Unit::Stopping)
        );
    }

    #[test]
    fn only_one_consistent_running_service_can_be_adopted() {
        let base = "LoadState=loaded\nActiveState=active\nSubState=running\n";
        let show = format!("{base}MainPID=123\nDescription=hanzo-node digest=abc\n");
        assert_eq!(parse_show(&show), Ok(running(Some("abc"))));
        for desc in ["hanzo-node.service", "hanzo-node digest="] {
            let unknown = format!("{base}MainPID=123\nDescription={desc}\n");
            assert_eq!(parse_show(&unknown), Ok(running(None)));
        }
        assert!(parse_show(base).is_err());
        for pid in ["", "0", "1", "-2", "+123", "123x", "2147483648"] {
            assert!(
                parse_show(&format!("{base}MainPID={pid}\n")).is_err(),
                "{pid}"
            );
        }
        for duplicate in [
            "MainPID=123",
            "LoadState=loaded",
            "ActiveState=inactive",
            "SubState=dead",
            "Description=other",
        ] {
            assert!(
                parse_show(&format!("{show}{duplicate}\n")).is_err(),
                "{duplicate}"
            );
        }
        assert!(parse_show(&show.replace("digest=abc", "digest=abc digest=abc")).is_err());
    }
}
