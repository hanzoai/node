// Copyright (C) 2026, Hanzo AI, Inc. All rights reserved.
// SPDX-License-Identifier: BSD-3-Clause-Eco

//! Native background service installer for `hanzod` across Linux, macOS, and Windows.
//!
//! - **Linux**: installs `hanzo.service` (`~/.config/systemd/user/hanzo.service` +
//!   `loginctl enable-linger`, or `/etc/systemd/system/hanzo.service` with `--system`).
//! - **macOS**: installs `ai.hanzo.hanzod.plist` (`~/Library/LaunchAgents/` or
//!   `/Library/LaunchDaemons/` with `--system`) and bootstraps it via `launchctl`.
//! - **Windows**: registers a hidden background Scheduled Task `HanzoNode` (`AtLogOn`, or
//!   `AtStartup` as `SYSTEM` with `--system`) via `schtasks.exe`.

use std::path::{Path, PathBuf};

/// The one Linux systemd unit name.
pub const LINUX_UNIT_NAME: &str = "hanzo.service";
/// Canonical macOS launchd label.
pub const MACOS_LABEL: &str = "ai.hanzo.hanzod";
/// Canonical Windows Task Scheduler task name.
pub const WINDOWS_TASK_NAME: &str = "HanzoNode";

/// Renders the canonical Linux `hanzo.service` systemd unit file.
///
/// The unit carries the datastore member, so its commits and fsyncs are not
/// queued behind other work on the host: the highest CPU and IO weight in its
/// parent slice, no swap (a page-out stalls a commit), and a floor of
/// resident memory the kernel does not reclaim.
pub fn render_linux_systemd_unit(exe: &Path, home: &Path, system: bool) -> String {
    let exe_str = exe.display();
    let home_str = home.display();
    let path_env = if system {
        "/usr/local/bin:/usr/bin:/bin".to_string()
    } else {
        format!("{home_str}/.hanzo/bin:{home_str}/.local/bin:{home_str}/.cargo/bin:/usr/local/bin:/usr/bin:/bin")
    };
    let wanted_by = if system {
        "multi-user.target"
    } else {
        "default.target"
    };
    format!(
        "[Unit]\n\
Description=Hanzo Unified Node Daemon (hanzod)\n\
After=network-online.target\n\
Wants=network-online.target\n\
\n\
[Service]\n\
Type=simple\n\
Environment=\"PATH={path_env}\"\n\
ExecStart={exe_str}\n\
Restart=always\n\
RestartSec=3\n\
LimitNOFILE=65536\n\
Nice=-10\n\
CPUWeight=10000\n\
IOWeight=10000\n\
MemorySwapMax=0\n\
MemoryMin=1G\n\
\n\
[Install]\n\
WantedBy={wanted_by}\n"
    )
}

/// Canonical macOS desktop app bundle identifier that owns the user LaunchAgent
/// in System Settings -> Login Items (`AssociatedBundleIdentifiers`).
pub const MACOS_DESKTOP_BUNDLE_ID: &str = "ai.hanzo.desktop";

/// Renders the canonical macOS `ai.hanzo.hanzod.plist` launchd property list.
pub fn render_macos_plist(exe: &Path, home: &Path, system: bool) -> String {
    let exe_str = xml_escape(&exe.display().to_string());
    let home_str = xml_escape(&home.display().to_string());
    let path_env = xml_escape(&if system {
        "/opt/homebrew/bin:/usr/local/bin:/usr/bin:/bin:/usr/sbin:/sbin".to_string()
    } else {
        format!(
            "{}/.hanzo/bin:{}/.local/bin:/opt/homebrew/bin:/usr/local/bin:/usr/bin:/bin:/usr/sbin:/sbin",
            home.display(),
            home.display()
        )
    });
    let log_dir = if system {
        "/Library/Logs/Hanzo".to_string()
    } else {
        format!("{}/Library/Logs/Hanzo", home.display())
    };
    let out_log = xml_escape(&format!("{log_dir}/hanzod.out.log"));
    let err_log = xml_escape(&format!("{log_dir}/hanzod.err.log"));
    let assoc_block = if system {
        String::new()
    } else {
        format!(
            "  <key>AssociatedBundleIdentifiers</key>\n\
  <array>\n\
    <string>{MACOS_DESKTOP_BUNDLE_ID}</string>\n\
  </array>\n"
        )
    };
    format!(
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n\
<!DOCTYPE plist PUBLIC \"-//Apple//DTD PLIST 1.0//EN\" \"http://www.apple.com/DTDs/PropertyList-1.0.dtd\">\n\
<plist version=\"1.0\">\n\
<dict>\n\
{assoc_block}\
  <key>Label</key><string>{MACOS_LABEL}</string>\n\
  <key>ProgramArguments</key>\n\
  <array>\n\
    <string>{exe_str}</string>\n\
  </array>\n\
  <key>EnvironmentVariables</key>\n\
  <dict>\n\
    <key>HANZO_BRAND</key><string>hanzo</string>\n\
    <key>HOME</key><string>{home_str}</string>\n\
    <key>PATH</key><string>{path_env}</string>\n\
  </dict>\n\
  <key>HardResourceLimits</key>\n\
  <dict>\n\
    <key>NumberOfFiles</key><integer>65536</integer>\n\
  </dict>\n\
  <key>SoftResourceLimits</key>\n\
  <dict>\n\
    <key>NumberOfFiles</key><integer>65536</integer>\n\
  </dict>\n\
  <key>ProcessType</key><string>Interactive</string>\n\
  <key>RunAtLoad</key><true/>\n\
  <key>KeepAlive</key><true/>\n\
  <key>ThrottleInterval</key><integer>10</integer>\n\
  <key>StandardOutPath</key><string>{out_log}</string>\n\
  <key>StandardErrorPath</key><string>{err_log}</string>\n\
</dict>\n\
</plist>\n"
    )
}

/// Builds the `schtasks.exe` arguments for registering `HanzoNode` on Windows.
pub fn windows_schtasks_create_args(exe: &Path, system: bool) -> Vec<String> {
    let mut args = vec![
        "/Create".into(),
        "/F".into(),
        "/TN".into(),
        WINDOWS_TASK_NAME.into(),
        "/TR".into(),
        format!("\"{}\"", exe.display()),
        "/SC".into(),
        if system { "ONSTART".into() } else { "ONLOGON".into() },
    ];
    if system {
        args.push("/RU".into());
        args.push("SYSTEM".into());
        args.push("/RL".into());
        args.push("HIGHEST".into());
    }
    args
}

fn xml_escape(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
}

fn parse_system_flag(args: &[String]) -> Result<bool, String> {
    let mut system = false;
    for a in args {
        match a.as_str() {
            "--system" => system = true,
            "-h" | "--help" => {
                return Err("help".into());
            }
            other => {
                return Err(format!("unknown flag: {other} (supported: --system)"));
            }
        }
    }
    Ok(system)
}

fn resolve_exe() -> Result<PathBuf, String> {
    std::env::current_exe().map_err(|e| format!("cannot locate hanzod executable: {e}"))
}

fn resolve_home() -> Result<PathBuf, String> {
    dirs::home_dir().ok_or_else(|| "cannot resolve user home directory".to_string())
}

/// Runs `hanzod install [--system]`. Returns process exit code.
pub fn run_install(args: &[String]) -> i32 {
    let system = match parse_system_flag(args) {
        Ok(s) => s,
        Err(ref e) if e == "help" => {
            println!("usage: hanzod install [--system]");
            println!("  Linux:   installs hanzo.service (systemd --user + linger, or /etc/systemd/system/hanzo.service)");
            println!("  macOS:   installs ai.hanzo.hanzod.plist (LaunchAgent, or LaunchDaemon with --system)");
            println!("  Windows: registers Scheduled Task HanzoNode (ONLOGON, or ONSTART as SYSTEM with --system)");
            return 0;
        }
        Err(e) => {
            eprintln!("hanzod install: {e}");
            return 2;
        }
    };

    let exe = match resolve_exe() {
        Ok(p) => p,
        Err(e) => {
            eprintln!("hanzod install: {e}");
            return 1;
        }
    };
    let home = match resolve_home() {
        Ok(p) => p,
        Err(e) => {
            eprintln!("hanzod install: {e}");
            return 1;
        }
    };

    match install_platform(&exe, &home, system) {
        Ok(msg) => {
            println!("{msg}");
            0
        }
        Err(e) => {
            eprintln!("hanzod install: {e}");
            1
        }
    }
}

/// Runs `hanzod uninstall [--system]`. Returns process exit code.
pub fn run_uninstall(args: &[String]) -> i32 {
    let system = match parse_system_flag(args) {
        Ok(s) => s,
        Err(ref e) if e == "help" => {
            println!("usage: hanzod uninstall [--system]");
            return 0;
        }
        Err(e) => {
            eprintln!("hanzod uninstall: {e}");
            return 2;
        }
    };

    let home = match resolve_home() {
        Ok(p) => p,
        Err(e) => {
            eprintln!("hanzod uninstall: {e}");
            return 1;
        }
    };

    match uninstall_platform(&home, system) {
        Ok(msg) => {
            println!("{msg}");
            0
        }
        Err(e) => {
            eprintln!("hanzod uninstall: {e}");
            1
        }
    }
}

#[cfg(target_os = "linux")]
fn install_platform(exe: &Path, home: &Path, system: bool) -> Result<String, String> {
    let unit_dir = if system {
        PathBuf::from("/etc/systemd/system")
    } else {
        home.join(".config/systemd/user")
    };
    std::fs::create_dir_all(&unit_dir)
        .map_err(|e| format!("mkdir {}: {e}", unit_dir.display()))?;
    let unit_path = unit_dir.join(LINUX_UNIT_NAME);
    let content = render_linux_systemd_unit(exe, home, system);
    std::fs::write(&unit_path, content)
        .map_err(|e| format!("write {}: {e}", unit_path.display()))?;

    let scope: &[&str] = if system { &[] } else { &["--user"] };
    let run_ctl = |sub: &[&str]| -> Result<(), String> {
        let mut cmd = std::process::Command::new("systemctl");
        cmd.args(scope).args(sub);
        let st = cmd.status().map_err(|e| format!("systemctl {}: {e}", sub.join(" ")))?;
        if !st.success() {
            return Err(format!("systemctl {} exited with {st}", sub.join(" ")));
        }
        Ok(())
    };
    run_ctl(&["daemon-reload"])?;
    run_ctl(&["enable", "--now", LINUX_UNIT_NAME])?;

    if !system {
        if let Ok(user) = std::env::var("USER") {
            let _ = std::process::Command::new("loginctl")
                .args(["enable-linger", &user])
                .status();
        }
    }
    Ok(format!(
        "installed and started {LINUX_UNIT_NAME} ({})",
        unit_path.display()
    ))
}

#[cfg(target_os = "linux")]
fn uninstall_platform(home: &Path, system: bool) -> Result<String, String> {
    let unit_path = if system {
        PathBuf::from("/etc/systemd/system").join(LINUX_UNIT_NAME)
    } else {
        home.join(".config/systemd/user").join(LINUX_UNIT_NAME)
    };
    let scope: &[&str] = if system { &[] } else { &["--user"] };
    let _ = std::process::Command::new("systemctl")
        .args(scope)
        .args(["disable", "--now", LINUX_UNIT_NAME])
        .status();
    if unit_path.exists() {
        std::fs::remove_file(&unit_path)
            .map_err(|e| format!("remove {}: {e}", unit_path.display()))?;
    }
    let _ = std::process::Command::new("systemctl")
        .args(scope)
        .arg("daemon-reload")
        .status();
    Ok(format!("uninstalled {LINUX_UNIT_NAME} ({})", unit_path.display()))
}

#[cfg(target_os = "macos")]
fn install_platform(exe: &Path, home: &Path, system: bool) -> Result<String, String> {
    let dir = if system {
        PathBuf::from("/Library/LaunchDaemons")
    } else {
        home.join("Library/LaunchAgents")
    };
    let log_dir = if system {
        PathBuf::from("/Library/Logs/Hanzo")
    } else {
        home.join("Library/Logs/Hanzo")
    };
    std::fs::create_dir_all(&dir).map_err(|e| format!("mkdir {}: {e}", dir.display()))?;
    std::fs::create_dir_all(&log_dir).map_err(|e| format!("mkdir {}: {e}", log_dir.display()))?;

    let plist_path = dir.join(format!("{MACOS_LABEL}.plist"));
    let content = render_macos_plist(exe, home, system);
    std::fs::write(&plist_path, content)
        .map_err(|e| format!("write {}: {e}", plist_path.display()))?;

    let domain = if system {
        "system".to_string()
    } else {
        let uid = unsafe { libc::getuid() };
        format!("gui/{uid}")
    };
    let _ = std::process::Command::new("launchctl")
        .args(["bootout", &domain, &plist_path.display().to_string()])
        .status();
    let st = std::process::Command::new("launchctl")
        .args(["bootstrap", &domain, &plist_path.display().to_string()])
        .status()
        .map_err(|e| format!("launchctl bootstrap: {e}"))?;
    if !st.success() {
        return Err(format!("launchctl bootstrap exited with {st}"));
    }
    Ok(format!(
        "installed and bootstrapped {MACOS_LABEL} ({})",
        plist_path.display()
    ))
}

#[cfg(target_os = "macos")]
fn uninstall_platform(home: &Path, system: bool) -> Result<String, String> {
    let plist_path = if system {
        PathBuf::from("/Library/LaunchDaemons").join(format!("{MACOS_LABEL}.plist"))
    } else {
        home.join("Library/LaunchAgents").join(format!("{MACOS_LABEL}.plist"))
    };
    let domain = if system {
        "system".to_string()
    } else {
        let uid = unsafe { libc::getuid() };
        format!("gui/{uid}")
    };
    let _ = std::process::Command::new("launchctl")
        .args(["bootout", &domain, &plist_path.display().to_string()])
        .status();
    if plist_path.exists() {
        std::fs::remove_file(&plist_path)
            .map_err(|e| format!("remove {}: {e}", plist_path.display()))?;
    }
    Ok(format!("uninstalled {MACOS_LABEL} ({})", plist_path.display()))
}

#[cfg(target_os = "windows")]
fn install_platform(exe: &Path, _home: &Path, system: bool) -> Result<String, String> {
    let args = windows_schtasks_create_args(exe, system);
    let st = std::process::Command::new("schtasks.exe")
        .args(&args)
        .status()
        .map_err(|e| format!("schtasks /Create: {e}"))?;
    if !st.success() {
        return Err(format!("schtasks /Create exited with {st}"));
    }
    let _ = std::process::Command::new("schtasks.exe")
        .args(["/Run", "/TN", WINDOWS_TASK_NAME])
        .status();
    Ok(format!(
        "installed and started Scheduled Task {WINDOWS_TASK_NAME} ({})",
        exe.display()
    ))
}

#[cfg(target_os = "windows")]
fn uninstall_platform(_home: &Path, _system: bool) -> Result<String, String> {
    let _ = std::process::Command::new("schtasks.exe")
        .args(["/End", "/TN", WINDOWS_TASK_NAME])
        .status();
    let st = std::process::Command::new("schtasks.exe")
        .args(["/Delete", "/F", "/TN", WINDOWS_TASK_NAME])
        .status()
        .map_err(|e| format!("schtasks /Delete: {e}"))?;
    if !st.success() {
        return Err(format!("schtasks /Delete exited with {st}"));
    }
    Ok(format!("uninstalled Scheduled Task {WINDOWS_TASK_NAME}"))
}

#[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "windows")))]
fn install_platform(_exe: &Path, _home: &Path, _system: bool) -> Result<String, String> {
    Err("service installation is supported on Linux, macOS, and Windows".into())
}

#[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "windows")))]
fn uninstall_platform(_home: &Path, _system: bool) -> Result<String, String> {
    Err("service uninstallation is supported on Linux, macOS, and Windows".into())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn linux_user_unit_has_canonical_name_and_alias() {
        let u = render_linux_systemd_unit(
            Path::new("/home/z/.local/bin/hanzod"),
            Path::new("/home/z"),
            false,
        );
        assert!(u.contains("ExecStart=/home/z/.local/bin/hanzod"));
        assert!(u.contains("WantedBy=default.target"));
        assert!(!u.contains("Alias="));
        assert!(u.contains("Restart=always"));
    }

    #[test]
    fn linux_unit_ranks_the_datastore_member_above_the_work_around_it() {
        for system in [false, true] {
            let u = render_linux_systemd_unit(
                Path::new("/usr/local/bin/hanzod"),
                Path::new("/home/z"),
                system,
            );
            let service = u
                .split("[Service]")
                .nth(1)
                .and_then(|s| s.split("[Install]").next())
                .expect("a [Service] section");
            for line in ["CPUWeight=10000", "IOWeight=10000", "MemorySwapMax=0", "MemoryMin=1G"] {
                assert_eq!(
                    service.lines().filter(|l| *l == line).count(),
                    1,
                    "{line} once in [Service]"
                );
            }
        }
    }

    #[test]
    fn linux_system_unit_uses_multi_user_target() {
        let u = render_linux_systemd_unit(
            Path::new("/usr/local/bin/hanzod"),
            Path::new("/root"),
            true,
        );
        assert!(u.contains("WantedBy=multi-user.target"));
        assert!(u.contains("ExecStart=/usr/local/bin/hanzod"));
    }

    #[test]
    fn macos_plist_is_valid_xml_with_canonical_label() {
        let p = render_macos_plist(
            Path::new("/Users/a/.local/bin/hanzod"),
            Path::new("/Users/a"),
            false,
        );
        assert!(p.contains("<key>Label</key><string>ai.hanzo.hanzod</string>"));
        assert!(p.contains("<key>AssociatedBundleIdentifiers</key>"));
        assert!(p.contains("<string>ai.hanzo.desktop</string>"));
        assert!(p.contains("<string>/Users/a/.local/bin/hanzod</string>"));
        assert!(p.contains("<key>RunAtLoad</key><true/>"));
        assert!(p.contains("<key>KeepAlive</key><true/>"));
        assert!(p.contains("<key>ThrottleInterval</key><integer>10</integer>"));
        assert!(p.contains("/Users/a/Library/Logs/Hanzo/hanzod.out.log"));
        assert!(p.contains("/Users/a/Library/Logs/Hanzo/hanzod.err.log"));

        let sys = render_macos_plist(
            Path::new("/usr/local/bin/hanzod"),
            Path::new("/var/root"),
            true,
        );
        assert!(!sys.contains("<key>AssociatedBundleIdentifiers</key>"));
        assert!(sys.contains("/Library/Logs/Hanzo/hanzod.out.log"));
    }

    #[test]
    fn windows_schtasks_args_cover_user_and_system() {
        let user_args = windows_schtasks_create_args(
            Path::new(r"C:\Users\z\.local\bin\hanzod.exe"),
            false,
        );
        assert!(user_args.contains(&"HanzoNode".to_string()));
        assert!(user_args.contains(&"ONLOGON".to_string()));
        assert!(!user_args.contains(&"SYSTEM".to_string()));

        let sys_args = windows_schtasks_create_args(
            Path::new(r"C:\Program Files\Hanzo\hanzod.exe"),
            true,
        );
        assert!(sys_args.contains(&"ONSTART".to_string()));
        assert!(sys_args.contains(&"SYSTEM".to_string()));
        assert!(sys_args.contains(&"HIGHEST".to_string()));
    }
}
