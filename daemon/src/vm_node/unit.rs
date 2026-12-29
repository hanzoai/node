// Copyright (C) 2026, Hanzo AI, Inc. All rights reserved.
// SPDX-License-Identifier: BSD-3-Clause-Eco

//! The VM's systemd unit, as hanzod finds it and what hanzod does about it. The unit outlives
//! hanzod, so hanzod's start reads the unit; it does not assume it made it.

/// What `systemctl --user show hanzo-node` says.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Unit {
    /// Not loaded, inactive or failed: nothing runs.
    Absent,
    /// Active, starting or restarting. `digest` is the configuration it was started with.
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

/// The unit from the output of `systemctl --user show --property=LoadState,ActiveState,Description`.
/// The digest is the `digest=` word of the description that `unit_args` wrote.
pub fn parse_show(text: &str) -> Result<Unit, String> {
    let field = |name: &str| {
        text.lines()
            .find_map(|l| l.strip_prefix(name)?.strip_prefix('='))
    };
    let load = field("LoadState").ok_or("systemctl gave no LoadState")?;
    let active = field("ActiveState").ok_or("systemctl gave no ActiveState")?;
    if load == "not-found" && active == "inactive" {
        return Ok(Unit::Absent);
    }
    if load != "loaded" {
        return Err(format!("uncertain hanzo-node state: {load}/{active}"));
    }
    match active {
        "inactive" | "failed" => Ok(Unit::Absent),
        "active" | "activating" | "reloading" => {
            let digest = field("Description")
                .and_then(|d| d.split_whitespace().find_map(|w| w.strip_prefix("digest=")))
                .filter(|d| !d.is_empty())
                .map(str::to_string);
            Ok(Unit::Running { digest })
        }
        "deactivating" => Ok(Unit::Stopping),
        other => Err(format!("systemctl gave ActiveState {other:?}")),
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
        let show = |load: &str, active: &str, desc: &str| {
            format!("LoadState={load}\nActiveState={active}\nDescription={desc}\n")
        };
        assert_eq!(
            parse_show(&show("not-found", "inactive", "hanzo-node.service")),
            Ok(Unit::Absent)
        );
        assert_eq!(
            parse_show(&show("loaded", "inactive", "x")),
            Ok(Unit::Absent)
        );
        assert_eq!(parse_show(&show("loaded", "failed", "x")), Ok(Unit::Absent));
        assert_eq!(
            parse_show(&show("loaded", "active", "hanzo-node digest=abc")),
            Ok(running(Some("abc")))
        );
        assert_eq!(
            parse_show(&show("loaded", "activating", "hanzo-node digest=abc")),
            Ok(running(Some("abc")))
        );
        assert_eq!(
            parse_show(&show("loaded", "reloading", "hanzo-node digest=abc")),
            Ok(running(Some("abc")))
        );
        assert_eq!(
            parse_show(&show("loaded", "active", "hanzo-node.service")),
            Ok(running(None))
        );
        assert_eq!(
            parse_show(&show("loaded", "active", "hanzo-node digest=")),
            Ok(running(None))
        );
        assert_eq!(
            parse_show(&show("loaded", "deactivating", "hanzo-node digest=abc")),
            Ok(Unit::Stopping)
        );
        assert!(parse_show(&show("loaded", "mystery", "x")).is_err());
        assert!(parse_show(&show("not-found", "active", "x")).is_err());
        assert!(parse_show(&show("error", "inactive", "x")).is_err());
        assert!(parse_show("").is_err());
        assert!(parse_show("LoadState=loaded\n").is_err());
        // A field is a name and an equals sign, not a prefix of another name.
        assert!(parse_show("LoadStateX=loaded\nActiveState=active\n").is_err());
    }

    #[test]
    fn the_description_unit_args_wrote_is_what_is_read_back() {
        let d = tempfile::tempdir().unwrap();
        let cfg = super::super::config::tests::config(d.path());
        let digest = cfg.digest();
        let args = super::super::render::unit_args(
            &cfg,
            &digest,
            std::path::Path::new("/v"),
            std::path::Path::new("/s"),
        );
        let desc = args
            .iter()
            .find_map(|a| a.strip_prefix("--description="))
            .unwrap();
        let text = format!("LoadState=loaded\nActiveState=active\nDescription={desc}\n");
        assert_eq!(
            parse_show(&text),
            Ok(Unit::Running {
                digest: Some(digest)
            })
        );
    }
}
