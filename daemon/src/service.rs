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
/// Dedicated unprivileged OS account for system-level `hanzod` isolation on Linux.
pub const LINUX_SERVICE_USER: &str = "hanzo";
/// Jailed home directory for the `hanzo` system account on Linux (all other `/home/*` hidden via `ProtectHome=tmpfs`).
pub const LINUX_SERVICE_HOME: &str = "/home/hanzo";
/// Dedicated unprivileged OS account for system-level `hanzod` isolation on macOS.
pub const MACOS_SERVICE_USER: &str = "hanzo";
/// Jailed home directory for the `hanzo` system account on macOS (`/Users/hanzo`, isolated from human `/Users/*`).
pub const MACOS_SERVICE_HOME: &str = "/Users/hanzo";
/// Canonical independent Linux systemd unit name for the `hanzo-vm` k3s guest.
#[allow(dead_code)]
pub const LINUX_VM_UNIT_NAME: &str = "hanzo-vm-k3s.service";
/// Canonical macOS launchd label.
pub const MACOS_LABEL: &str = "ai.hanzo.hanzod";
/// Canonical Windows Task Scheduler task name.
pub const WINDOWS_TASK_NAME: &str = "HanzoNode";

/// Renders the canonical Linux `hanzo.service` systemd unit file.
///
/// Uses `KillMode=process` so restarting `hanzo.service` during rolling upgrades
/// never sends SIGTERM/SIGKILL to child or sibling `hanzo-vm` / `k3s-node` processes.
///
/// When `system == true`, `hanzod` is locked down as the dedicated unprivileged
/// `hanzo` system user jailed in `/home/hanzo` (`ProtectHome=tmpfs` +
/// `BindPaths=/home/hanzo` + `ProtectSystem=strict` + `NoNewPrivileges=true` +
/// `PrivateTmp=true`), so neither `hanzod`, `hanzo-engine`, `hanzo-vm`, nor any
/// dispatched Science job can ever read or traverse human user home directories.
pub fn render_linux_systemd_unit(exe: &Path, home: &Path, system: bool) -> String {
    let exe_str = exe.display();
    let home_str = home.display();
    let path_env = if system {
        format!(
            "{LINUX_SERVICE_HOME}/.hanzo/bin:{LINUX_SERVICE_HOME}/.local/bin:/usr/local/bin:/usr/bin:/bin"
        )
    } else {
        format!("{home_str}/.hanzo/bin:{home_str}/.local/bin:{home_str}/.cargo/bin:/usr/local/bin:/usr/bin:/bin")
    };
    let wanted_by = if system {
        "multi-user.target"
    } else {
        "default.target"
    };
    let sandbox_block = if system {
        format!(
            "User={LINUX_SERVICE_USER}\n\
Group={LINUX_SERVICE_USER}\n\
SupplementaryGroups=kvm render video\n\
WorkingDirectory={LINUX_SERVICE_HOME}\n\
Environment=\"HOME={LINUX_SERVICE_HOME}\"\n\
RuntimeDirectory=hanzo\n\
RuntimeDirectoryMode=0755\n\
RuntimeDirectoryPreserve=yes\n\
UMask=0027\n\
CapabilityBoundingSet=\n\
AmbientCapabilities=\n\
NoNewPrivileges=true\n\
PrivateTmp=true\n\
ProtectSystem=strict\n\
ProtectHome=tmpfs\n\
BindPaths={LINUX_SERVICE_HOME}\n\
InaccessiblePaths=/root /boot\n\
ReadWritePaths={LINUX_SERVICE_HOME} -/data/models -/data/hanzo-s3 -/var/lib/hanzo -/var/lib/hanzo-chains -/var/lib/rancher/k3s/storage -/mnt/nvme0/hanzo-s3\n\
ProtectProc=invisible\n\
ProcSubset=all\n\
ProtectKernelTunables=true\n\
ProtectKernelModules=true\n\
ProtectKernelLogs=true\n\
ProtectControlGroups=true\n\
ProtectClock=true\n\
ProtectHostname=true\n\
LockPersonality=true\n\
RestrictRealtime=true\n\
RestrictNamespaces=true\n\
RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6 AF_NETLINK AF_VSOCK\n\
SystemCallArchitectures=native\n\
SystemCallFilter=@system-service\n\
SystemCallFilter=~@privileged @mount @module @raw-io @reboot @swap @clock @cpu-emulation @obsolete @debug\n\
SystemCallFilter=@chown @sandbox\n\
SystemCallErrorNumber=EPERM\n\
DevicePolicy=closed\n\
DeviceAllow=/dev/kvm rw\n\
DeviceAllow=/dev/net/tun rw\n\
DeviceAllow=/dev/vhost-net rw\n\
DeviceAllow=/dev/vhost-vsock rw\n\
DeviceAllow=char-drm rw\n\
DeviceAllow=char-kfd rw\n\
DeviceAllow=char-nvidia rw\n\
DeviceAllow=char-nvidia-uvm rw\n\
DeviceAllow=char-nvidia-caps rw\n\
DeviceAllow=/dev/null rw\n\
DeviceAllow=/dev/zero rw\n\
DeviceAllow=/dev/urandom r\n\
DeviceAllow=/dev/random r\n"
        )
    } else {
        String::new()
    };
    let nice_line = if system { "" } else { "Nice=-10\n" };
    format!(
        "[Unit]\n\
Description=Hanzo Unified Node Daemon (hanzod)\n\
After=network-online.target\n\
Wants=network-online.target\n\
\n\
[Service]\n\
Type=simple\n\
KillMode=process\n\
SendSIGHUP=no\n\
{sandbox_block}\
Environment=\"PATH={path_env}\"\n\
ExecStart={exe_str}\n\
Restart=always\n\
RestartSec=3\n\
TimeoutStopSec=90\n\
LimitNOFILE=1048576:1048576\n\
{nice_line}\n\
[Install]\n\
WantedBy={wanted_by}\n"
    )
}

/// Configuration for the independent Linux `hanzo-vm-k3s.service` systemd unit.
///
/// Decoupling `hanzo-vm` / `k3s-node` into its own unit (matching `dgx`'s layout)
/// lets `hanzo.service` perform rolling upgrades without disrupting the k3s VM.
#[allow(dead_code)]
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LinuxVmUnitConfig {
    pub vm_exe: PathBuf,
    pub home: PathBuf,
    pub args: Vec<String>,
    pub env_file: Option<PathBuf>,
    pub stop_timeout_secs: u64,
    pub system: bool,
}

#[allow(dead_code)]
impl LinuxVmUnitConfig {
    /// Default user-unit configuration for `hanzo-vm-k3s.service`.
    pub fn k3s_default(vm_exe: PathBuf, home: PathBuf) -> Self {
        Self {
            vm_exe,
            env_file: Some(home.join(".config/hanzo/hanzo-vm-k3s.env")),
            home,
            args: vec![
                "run".into(),
                "--persist".into(),
                "k3s-node".into(),
                "--allow-absolute-mounts".into(),
            ],
            stop_timeout_secs: 90,
            system: false,
        }
    }
}

#[allow(dead_code)]
fn systemd_quote_arg(arg: &str) -> String {
    if arg.is_empty()
        || arg
            .chars()
            .any(|c| c.is_whitespace() || c == '"' || c == '\\' || c == '$')
    {
        let escaped = arg.replace('\\', "\\\\").replace('"', "\\\"");
        format!("\"{escaped}\"")
    } else {
        arg.to_string()
    }
}

/// Renders the independent Linux `hanzo-vm-k3s.service` systemd unit file.
///
/// Intentionally orders `After=network-online.target hanzo.service` WITHOUT
/// `PartOf=` or `BindsTo=` so `systemctl restart hanzo.service` never restarts
/// or kills the k3s VM.
#[allow(dead_code)]
pub fn render_linux_vm_systemd_unit(cfg: &LinuxVmUnitConfig) -> String {
    let home_str = cfg.home.display();
    let path_env = if cfg.system {
        format!(
            "{LINUX_SERVICE_HOME}/.hanzo/bin:{LINUX_SERVICE_HOME}/.local/bin:/usr/local/bin:/usr/bin:/bin"
        )
    } else {
        format!(
            "{home_str}/.hanzo/bin:{home_str}/.local/bin:{home_str}/.cargo/bin:/usr/local/bin:/usr/bin:/bin"
        )
    };
    let wanted_by = if cfg.system {
        "multi-user.target"
    } else {
        "default.target"
    };
    let sandbox_block = if cfg.system {
        format!(
            "User={LINUX_SERVICE_USER}\n\
Group={LINUX_SERVICE_USER}\n\
SupplementaryGroups=kvm render video\n\
WorkingDirectory={LINUX_SERVICE_HOME}\n\
Environment=\"HOME={LINUX_SERVICE_HOME}\"\n\
UMask=0027\n\
CapabilityBoundingSet=\n\
AmbientCapabilities=\n\
NoNewPrivileges=true\n\
PrivateTmp=true\n\
ProtectSystem=strict\n\
ProtectHome=tmpfs\n\
BindPaths={LINUX_SERVICE_HOME}\n\
InaccessiblePaths=/root /boot\n"
        )
    } else {
        String::new()
    };
    let mut exec_parts = vec![systemd_quote_arg(&cfg.vm_exe.display().to_string())];
    for a in &cfg.args {
        exec_parts.push(systemd_quote_arg(a));
    }
    let exec_start = exec_parts.join(" ");
    let env_file_line = match &cfg.env_file {
        Some(p) => format!("EnvironmentFile=-{}\n", p.display()),
        None => String::new(),
    };
    let timeout_stop = cfg.stop_timeout_secs.max(30);
    format!(
        "[Unit]\n\
Description=Hanzo k3s System VM (hanzo-vm)\n\
After=network-online.target {LINUX_UNIT_NAME}\n\
Wants=network-online.target\n\
\n\
[Service]\n\
Type=simple\n\
KillMode=mixed\n\
{sandbox_block}\
Environment=\"PATH={path_env}\"\n\
{env_file_line}\
ExecStart={exec_start}\n\
Restart=always\n\
RestartSec=5\n\
TimeoutStopSec={timeout_stop}\n\
LimitNOFILE=1048576:1048576\n\
\n\
[Install]\n\
WantedBy={wanted_by}\n"
    )
}

/// Canonical macOS desktop app bundle identifier that owns the user LaunchAgent
/// in System Settings -> Login Items (`AssociatedBundleIdentifiers`).
pub const MACOS_DESKTOP_BUNDLE_ID: &str = "ai.hanzo.desktop";

/// Renders the canonical macOS `ai.hanzo.hanzod.plist` launchd property list.
///
/// When `system == true` (`/Library/LaunchDaemons/ai.hanzo.hanzod.plist`), `hanzod`
/// is jailed to the dedicated unprivileged `hanzo` OS user in `/Users/hanzo`
/// (`UserName=hanzo`, `GroupName=hanzo`, `WorkingDirectory=/Users/hanzo`,
/// `HOME=/Users/hanzo`, `Umask=0027`, zero root privileges, no access to human
/// `/Users/*` home directories).
pub fn render_macos_plist(exe: &Path, home: &Path, system: bool) -> String {
    let exe_str = xml_escape(&exe.display().to_string());
    let effective_home = if system {
        MACOS_SERVICE_HOME.to_string()
    } else {
        home.display().to_string()
    };
    let home_str = xml_escape(&effective_home);
    let path_env = xml_escape(&if system {
        format!(
            "{MACOS_SERVICE_HOME}/.hanzo/bin:{MACOS_SERVICE_HOME}/.local/bin:/usr/local/bin:/opt/homebrew/bin:/usr/bin:/bin"
        )
    } else {
        format!(
            "{}/.hanzo/bin:{}/.local/bin:/opt/homebrew/bin:/usr/local/bin:/usr/bin:/bin:/usr/sbin:/sbin",
            home.display(),
            home.display()
        )
    });
    let log_dir = format!("{effective_home}/Library/Logs/Hanzo");
    let out_log = xml_escape(&format!("{log_dir}/hanzod.out.log"));
    let err_log = xml_escape(&format!("{log_dir}/hanzod.err.log"));
    let identity_block = if system {
        format!(
            "  <key>UserName</key><string>{MACOS_SERVICE_USER}</string>\n\
  <key>GroupName</key><string>{MACOS_SERVICE_USER}</string>\n\
  <key>WorkingDirectory</key><string>{MACOS_SERVICE_HOME}</string>\n\
  <key>Umask</key><integer>23</integer>\n"
        )
    } else {
        format!(
            "  <key>AssociatedBundleIdentifiers</key>\n\
  <array>\n\
    <string>{MACOS_DESKTOP_BUNDLE_ID}</string>\n\
  </array>\n"
        )
    };
    let zt_env = if system {
        "    <key>HANZOD_ZT</key><string>1</string>\n"
    } else {
        ""
    };
    format!(
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n\
<!DOCTYPE plist PUBLIC \"-//Apple//DTD PLIST 1.0//EN\" \"http://www.apple.com/DTDs/PropertyList-1.0.dtd\">\n\
<plist version=\"1.0\">\n\
<dict>\n\
{identity_block}\
  <key>Label</key><string>{MACOS_LABEL}</string>\n\
  <key>ProgramArguments</key>\n\
  <array>\n\
    <string>{exe_str}</string>\n\
  </array>\n\
  <key>EnvironmentVariables</key>\n\
  <dict>\n\
    <key>HANZO_BRAND</key><string>hanzo</string>\n\
{zt_env}\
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
fn ensure_linux_service_user() -> Result<(), String> {
    let exists = crate::proc::bg_std_cmd("id")
        .arg("-u")
        .arg(LINUX_SERVICE_USER)
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .status()
        .map(|s| s.success())
        .unwrap_or(false);
    if !exists {
        let st = crate::proc::bg_std_cmd("useradd")
            .args([
                "--system",
                "--home-dir",
                LINUX_SERVICE_HOME,
                "--create-home",
                "--shell",
                "/usr/sbin/nologin",
                LINUX_SERVICE_USER,
            ])
            .status()
            .map_err(|e| format!("useradd {LINUX_SERVICE_USER}: {e}"))?;
        if !st.success() {
            return Err(format!("useradd {LINUX_SERVICE_USER} exited with {st}"));
        }
    }
    for grp in ["kvm", "render", "video"] {
        let has_grp = crate::proc::bg_std_cmd("getent")
            .args(["group", grp])
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .status()
            .map(|s| s.success())
            .unwrap_or(false);
        if has_grp {
            let _ = crate::proc::bg_std_cmd("usermod")
                .args(["-aG", grp, LINUX_SERVICE_USER])
                .status();
        }
    }
    let jail = Path::new(LINUX_SERVICE_HOME);
    std::fs::create_dir_all(jail).map_err(|e| format!("mkdir {}: {e}", jail.display()))?;
    let _ = crate::proc::bg_std_cmd("chown")
        .args([
            &format!("{LINUX_SERVICE_USER}:{LINUX_SERVICE_USER}"),
            LINUX_SERVICE_HOME,
        ])
        .status();
    let _ = crate::proc::bg_std_cmd("chmod")
        .args(["0750", LINUX_SERVICE_HOME])
        .status();
    Ok(())
}

/// Validates that Linux service installation never targets `root` or `/root`.
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
pub fn validate_linux_install_paths(exe: &Path, home: &Path, system: bool) -> Result<(), String> {
    if exe == Path::new("/root") || exe.starts_with("/root") {
        return Err(format!(
            "refusing install for binary under /root ({}); copy hanzod to /usr/local/bin/hanzod or {LINUX_SERVICE_HOME}/.local/bin/hanzod first",
            exe.display()
        ));
    }
    if system {
        let exe_s = exe.display().to_string();
        if exe_s.starts_with("/home/") && !exe_s.starts_with(&format!("{LINUX_SERVICE_HOME}/")) {
            return Err(format!(
                "refusing system install for binary inside human home directory ({exe_s}); copy hanzod to /usr/local/bin/hanzod or {LINUX_SERVICE_HOME}/.local/bin/hanzod first"
            ));
        }
    } else if home == Path::new("/root") || home.starts_with("/root") {
        return Err(
            "refusing user-service install for /root; hanzod must run as unprivileged user hanzo"
                .into(),
        );
    }
    Ok(())
}

#[cfg(target_os = "linux")]
fn install_platform(exe: &Path, home: &Path, system: bool) -> Result<String, String> {
    validate_linux_install_paths(exe, home, system)?;
    if !system && unsafe { libc::geteuid() } == 0 {
        return Err(
            "refusing user-service install as root; run as unprivileged user hanzo or pass --system to install the jailed hanzo.service"
                .into(),
        );
    }
    if system {
        ensure_linux_service_user()?;
    }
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
        let mut cmd = crate::proc::bg_std_cmd("systemctl");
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
            let _ = crate::proc::bg_std_cmd("loginctl")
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
    let _ = crate::proc::bg_std_cmd("systemctl")
        .args(scope)
        .args(["disable", "--now", LINUX_UNIT_NAME])
        .status();
    if unit_path.exists() {
        std::fs::remove_file(&unit_path)
            .map_err(|e| format!("remove {}: {e}", unit_path.display()))?;
    }
    let _ = crate::proc::bg_std_cmd("systemctl")
        .args(scope)
        .arg("daemon-reload")
        .status();
    Ok(format!("uninstalled {LINUX_UNIT_NAME} ({})", unit_path.display()))
}

#[cfg(target_os = "macos")]
fn ensure_macos_service_user() -> Result<(), String> {
    let exists = crate::proc::bg_std_cmd("id")
        .args(["-u", MACOS_SERVICE_USER])
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .status()
        .map(|s| s.success())
        .unwrap_or(false);
    if !exists {
        let mut chosen_id = 450u32;
        while chosen_id < 499 {
            let uid_taken = crate::proc::bg_std_cmd("dscl")
                .args([".", "-search", "/Users", "UniqueID", &chosen_id.to_string()])
                .output()
                .map(|o| !o.stdout.is_empty())
                .unwrap_or(true);
            let gid_taken = crate::proc::bg_std_cmd("dscl")
                .args([".", "-search", "/Groups", "PrimaryGroupID", &chosen_id.to_string()])
                .output()
                .map(|o| !o.stdout.is_empty())
                .unwrap_or(true);
            if !uid_taken && !gid_taken {
                break;
            }
            chosen_id += 1;
        }
        let id_s = chosen_id.to_string();
        let grp_path = format!("/Groups/{MACOS_SERVICE_USER}");
        let usr_path = format!("/Users/{MACOS_SERVICE_USER}");
        for args in [
            vec![".", "-create", &grp_path],
            vec![".", "-create", &grp_path, "PrimaryGroupID", &id_s],
            vec![".", "-create", &grp_path, "RealName", "Hanzo Daemon Group"],
            vec![".", "-create", &usr_path],
            vec![".", "-create", &usr_path, "UniqueID", &id_s],
            vec![".", "-create", &usr_path, "PrimaryGroupID", &id_s],
            vec![".", "-create", &usr_path, "UserShell", "/usr/bin/false"],
            vec![".", "-create", &usr_path, "RealName", "Hanzo Daemon"],
            vec![".", "-create", &usr_path, "NFSHomeDirectory", MACOS_SERVICE_HOME],
            vec![".", "-create", &usr_path, "IsHidden", "1"],
        ] {
            let st = crate::proc::bg_std_cmd("dscl")
                .args(&args)
                .status()
                .map_err(|e| format!("dscl {}: {e}", args.join(" ")))?;
            if !st.success() {
                return Err(format!("dscl {} exited with {st}", args.join(" ")));
            }
        }
    }
    let jail = Path::new(MACOS_SERVICE_HOME);
    std::fs::create_dir_all(jail.join("Library/Logs/Hanzo"))
        .map_err(|e| format!("mkdir {}: {e}", jail.display()))?;
    let _ = crate::proc::bg_std_cmd("chown")
        .args([
            "-R",
            &format!("{MACOS_SERVICE_USER}:{MACOS_SERVICE_USER}"),
            MACOS_SERVICE_HOME,
        ])
        .status();
    let _ = crate::proc::bg_std_cmd("chmod")
        .args(["0750", MACOS_SERVICE_HOME])
        .status();
    Ok(())
}

#[cfg(target_os = "macos")]
fn install_platform(exe: &Path, home: &Path, system: bool) -> Result<String, String> {
    if exe.starts_with("/var/root") || exe.starts_with("/root") {
        return Err(format!(
            "refusing install for binary under root home ({}); copy hanzod to /usr/local/bin/hanzod or {MACOS_SERVICE_HOME}/.local/bin/hanzod first",
            exe.display()
        ));
    }
    if !system
        && (home.starts_with("/var/root")
            || home.starts_with("/root")
            || unsafe { libc::geteuid() } == 0)
    {
        return Err(
            "refusing user-service install as root; run as unprivileged user hanzo or pass --system to install the jailed LaunchDaemon"
                .into(),
        );
    }
    if system {
        let exe_s = exe.display().to_string();
        if exe_s.starts_with("/Users/") && !exe_s.starts_with(&format!("{MACOS_SERVICE_HOME}/")) {
            return Err(format!(
                "refusing system install for binary inside human home directory ({exe_s}); copy hanzod to /usr/local/bin/hanzod or {MACOS_SERVICE_HOME}/.local/bin/hanzod first"
            ));
        }
        ensure_macos_service_user()?;
    }
    let dir = if system {
        PathBuf::from("/Library/LaunchDaemons")
    } else {
        home.join("Library/LaunchAgents")
    };
    let log_dir = if system {
        PathBuf::from(MACOS_SERVICE_HOME).join("Library/Logs/Hanzo")
    } else {
        home.join("Library/Logs/Hanzo")
    };
    std::fs::create_dir_all(&dir).map_err(|e| format!("mkdir {}: {e}", dir.display()))?;
    std::fs::create_dir_all(&log_dir).map_err(|e| format!("mkdir {}: {e}", log_dir.display()))?;

    let plist_path = dir.join(format!("{MACOS_LABEL}.plist"));
    let content = render_macos_plist(exe, home, system);
    std::fs::write(&plist_path, content)
        .map_err(|e| format!("write {}: {e}", plist_path.display()))?;
    if system {
        let _ = crate::proc::bg_std_cmd("chown")
            .args(["root:wheel", &plist_path.display().to_string()])
            .status();
        let _ = crate::proc::bg_std_cmd("chmod")
            .args(["0644", &plist_path.display().to_string()])
            .status();
    }

    let domain = if system {
        "system".to_string()
    } else {
        let uid = unsafe { libc::getuid() };
        format!("gui/{uid}")
    };
    let _ = crate::proc::bg_std_cmd("launchctl")
        .args(["bootout", &domain, &plist_path.display().to_string()])
        .status();
    let st = crate::proc::bg_std_cmd("launchctl")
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
    let _ = crate::proc::bg_std_cmd("launchctl")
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
    let st = crate::proc::bg_std_cmd("schtasks.exe")
        .args(&args)
        .status()
        .map_err(|e| format!("schtasks /Create: {e}"))?;
    if !st.success() {
        return Err(format!("schtasks /Create exited with {st}"));
    }
    let _ = crate::proc::bg_std_cmd("schtasks.exe")
        .args(["/Run", "/TN", WINDOWS_TASK_NAME])
        .status();
    Ok(format!(
        "installed and started Scheduled Task {WINDOWS_TASK_NAME} ({})",
        exe.display()
    ))
}

#[cfg(target_os = "windows")]
fn uninstall_platform(_home: &Path, _system: bool) -> Result<String, String> {
    let _ = crate::proc::bg_std_cmd("schtasks.exe")
        .args(["/End", "/TN", WINDOWS_TASK_NAME])
        .status();
    let st = crate::proc::bg_std_cmd("schtasks.exe")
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
        assert!(!u.contains("RuntimeDirectory"), "/run/hanzo is the system service's");
        assert!(u.contains("KillMode=process"));
        assert!(u.contains("SendSIGHUP=no"));
        assert!(u.contains("WantedBy=default.target"));
        assert!(!u.contains("Alias="));
        assert!(u.contains("Restart=always"));
        assert!(u.contains("TimeoutStopSec=90"));
        assert!(u.contains("LimitNOFILE=1048576:1048576"));
    }

    #[test]
    fn linux_system_unit_uses_multi_user_target() {
        let u = render_linux_systemd_unit(
            Path::new("/usr/local/bin/hanzod"),
            Path::new("/root"),
            true,
        );
        assert!(u.contains("KillMode=process"));
        assert!(u.contains("SendSIGHUP=no"));
        assert!(u.contains("WantedBy=multi-user.target"));
        assert!(u.contains("ExecStart=/usr/local/bin/hanzod"));
        assert!(u.contains("User=hanzo"));
        assert!(u.contains("Group=hanzo"));
        assert!(u.contains("SupplementaryGroups=kvm render video"));
        assert!(u.contains("WorkingDirectory=/home/hanzo"));
        assert!(u.contains("Environment=\"HOME=/home/hanzo\""));
        assert!(u.contains("ProtectHome=tmpfs"));
        assert!(u.contains("BindPaths=/home/hanzo"));
        assert!(u.contains("InaccessiblePaths=/root /boot"));
        assert!(u.contains("ProtectSystem=strict"));
        assert!(u.contains("CapabilityBoundingSet=\n"));
        assert!(u.contains("AmbientCapabilities=\n"));
        assert!(u.contains("NoNewPrivileges=true"));
        assert!(u.contains("PrivateTmp=true"));
        assert!(u.contains("ProtectProc=invisible"));
        // hanzod sizes guests and engines from /proc/meminfo.
        assert!(u.contains("ProcSubset=all"));
        assert!(u.contains("ProtectKernelTunables=true"));
        assert!(u.contains("ProtectKernelModules=true"));
        assert!(u.contains("ProtectKernelLogs=true"));
        assert!(u.contains("ProtectControlGroups=true"));
        assert!(u.contains("ProtectClock=true"));
        assert!(u.contains("ProtectHostname=true"));
        assert!(u.contains("LockPersonality=true"));
        assert!(u.contains("RestrictRealtime=true"));
        // Guests set the setgid bit on shared folders through virtiofsd.
        assert!(!u.contains("RestrictSUIDSGID"));
        // virtiofsd tries calls it may not make and goes on without them: they
        // must be refused, not end the process.
        assert!(u.contains("SystemCallErrorNumber=EPERM"));
        let deny = u.find("SystemCallFilter=~@privileged").unwrap();
        // Landlock, which keeps a run off the GPU, is in `@sandbox`.
        assert!(u.find("SystemCallFilter=@chown @sandbox").unwrap() > deny);
        assert!(u.contains("RestrictNamespaces=true"));
        assert!(u.contains("SystemCallFilter=@system-service"));
        assert!(u.contains("DevicePolicy=closed"));
        assert!(u.contains("DeviceAllow=/dev/kvm rw"));
        assert!(u.contains("UMask=0027"));
        // The ledgers that admit the system VM live in /run/hanzo. The unit makes that folder and
        // gives it back to hanzo at every start, so no other account can own a file in it. It
        // outlives a restart, because engines hold their leases there.
        assert!(u.contains(
            "RuntimeDirectory=hanzo\nRuntimeDirectoryMode=0755\nRuntimeDirectoryPreserve=yes\n"
        ));
        assert!(!u.contains("Nice=-10"));
        assert!(
            !u.contains("HOME=/root"),
            "system unit must never run with HOME=/root"
        );
        assert!(
            !u.contains("/home/z"),
            "system unit must never reference a human user home"
        );
    }

    #[test]
    fn linux_vm_unit_is_decoupled_from_hanzo_service_restarts() {
        let cfg = LinuxVmUnitConfig::k3s_default(
            PathBuf::from("/home/z/.local/bin/hanzo-vm"),
            PathBuf::from("/home/z"),
        );
        let u = render_linux_vm_systemd_unit(&cfg);
        assert_eq!(LINUX_VM_UNIT_NAME, "hanzo-vm-k3s.service");
        assert!(u.contains("After=network-online.target hanzo.service"));
        assert!(
            !u.contains("PartOf="),
            "VM unit must not use PartOf=hanzo.service"
        );
        assert!(
            !u.contains("BindsTo="),
            "VM unit must not use BindsTo=hanzo.service"
        );
        assert!(u.contains("KillMode=mixed"));
        assert!(u.contains("EnvironmentFile=-/home/z/.config/hanzo/hanzo-vm-k3s.env"));
        assert!(u.contains(
            "ExecStart=/home/z/.local/bin/hanzo-vm run --persist k3s-node --allow-absolute-mounts"
        ));
        assert!(u.contains("Restart=always"));
        assert!(u.contains("TimeoutStopSec=90"));
        assert!(u.contains("LimitNOFILE=1048576:1048576"));
        assert!(u.contains("WantedBy=default.target"));

        let mut sys_cfg = cfg;
        sys_cfg.system = true;
        sys_cfg.env_file = None;
        sys_cfg.args = vec!["run".into(), "--mount".into(), "/data/k3s with space:/var/lib/hanzo/k3s:rw".into()];
        let sys_u = render_linux_vm_systemd_unit(&sys_cfg);
        assert!(sys_u.contains("WantedBy=multi-user.target"));
        assert!(sys_u.contains("User=hanzo"));
        assert!(sys_u.contains("Group=hanzo"));
        assert!(sys_u.contains("NoNewPrivileges=true"));
        assert!(sys_u.contains("CapabilityBoundingSet=\n"));
        assert!(sys_u.contains("InaccessiblePaths=/root /boot"));
        assert!(!sys_u.contains("HOME=/root"));
        assert!(!sys_u.contains("EnvironmentFile="));
        assert!(sys_u.contains("\"/data/k3s with space:/var/lib/hanzo/k3s:rw\""));
    }

    #[test]
    fn linux_install_rejects_root_paths() {
        assert!(validate_linux_install_paths(
            Path::new("/root/.local/bin/hanzod"),
            Path::new("/home/hanzo"),
            true,
        )
        .is_err());
        assert!(validate_linux_install_paths(
            Path::new("/root/.local/bin/hanzod"),
            Path::new("/home/hanzo"),
            false,
        )
        .is_err());
        assert!(validate_linux_install_paths(
            Path::new("/usr/local/bin/hanzod"),
            Path::new("/root"),
            false,
        )
        .is_err());
        assert!(validate_linux_install_paths(
            Path::new("/home/alice/.local/bin/hanzod"),
            Path::new("/home/hanzo"),
            true,
        )
        .is_err());
        assert!(validate_linux_install_paths(
            Path::new("/usr/local/bin/hanzod"),
            Path::new("/home/hanzo"),
            true,
        )
        .is_ok());
        assert!(validate_linux_install_paths(
            Path::new("/home/hanzo/.local/bin/hanzod"),
            Path::new("/home/hanzo"),
            false,
        )
        .is_ok());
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
        assert!(sys.contains("<key>UserName</key><string>hanzo</string>"));
        assert!(sys.contains("<key>GroupName</key><string>hanzo</string>"));
        assert!(sys.contains("<key>WorkingDirectory</key><string>/Users/hanzo</string>"));
        assert!(sys.contains("<key>Umask</key><integer>23</integer>"));
        assert!(sys.contains("<key>HOME</key><string>/Users/hanzo</string>"));
        assert!(sys.contains("<key>HANZOD_ZT</key><string>1</string>"));
        assert!(sys.contains("/Users/hanzo/Library/Logs/Hanzo/hanzod.out.log"));
        assert!(!sys.contains("/var/root"));
        assert!(!sys.contains("/Users/a"));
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
