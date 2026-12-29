// Copyright (C) 2026, Hanzo AI, Inc. All rights reserved.
// SPDX-License-Identifier: BSD-3-Clause-Eco

//! The unit drop-in that closes the unguarded path.

use std::path::Path;

/// The drop-in that makes systemd refuse a plain `stop` or `restart` of
/// `hanzo.service`; `hanzod host restart` lifts it for its own restart.
pub const PATH: &str = "/etc/systemd/system/hanzo.service.d/80-restart-guard.conf";

/// `RefuseManualStop` covers `stop`, `restart` and `try-restart` asked for by
/// name, by any user. It does not cover `systemctl kill`, signals, crashes, the
/// OOM killer or a host shutdown. An `ExecStop` check could not refuse a stop.
pub fn render() -> String {
    "# A restart of this service restarts every pod on this server.\n\
# Use `sudo hanzod host restart`; see `hanzod host restart --check`.\n\
[Unit]\n\
RefuseManualStop=yes\n"
        .to_string()
}

/// Writes the drop-in and reloads systemd. Nothing is stopped or started.
pub fn install() -> Result<String, String> {
    if !cfg!(target_os = "linux") {
        return Err("the restart guard is a systemd drop-in: Linux only".into());
    }
    let path = Path::new(PATH);
    let dir = path.parent().ok_or("drop-in path has no directory")?;
    std::fs::create_dir_all(dir).map_err(|e| format!("mkdir {}: {e}", dir.display()))?;
    std::fs::write(path, render()).map_err(|e| format!("write {PATH}: {e}"))?;
    let st = crate::proc::bg_std_cmd("systemctl")
        .arg("daemon-reload")
        .status()
        .map_err(|e| format!("systemctl daemon-reload: {e}"))?;
    if !st.success() {
        return Err(format!("systemctl daemon-reload exited with {st}"));
    }
    Ok(format!("installed {PATH}: a plain stop or restart is now refused"))
}

#[cfg(test)]
mod tests {
    #[test]
    fn the_drop_in_refuses_a_manual_stop_in_the_unit_section() {
        let text = super::render();
        assert!(text.contains("[Unit]\nRefuseManualStop=yes\n"), "{text}");
        assert!(super::PATH.contains(super::super::cli::UNIT));
    }
}
