// Copyright (C) 2026, Hanzo AI, Inc. All rights reserved.
// SPDX-License-Identifier: BSD-3-Clause-Eco

//! Native system tray icon owned directly by `hanzod` using the canonical
//! Hanzo macOS menu bar mark (`daemon/assets/tray-icon-macos.png`).
//!
//! - On Linux desktop sessions (GNOME `ubuntu-appindicators`, KDE Plasma, etc.),
//!   `hanzod` registers directly as a `StatusNotifierItem` over the user D-Bus
//!   session via pure-Rust `ksni` (zero C/GTK dependencies).
//! - On headless servers/containers without a session D-Bus (or when
//!   `HANZOD_TRAY=0` / `HANZOD_NO_TRAY=1`), this module is a zero-cost no-op.

/// Canonical 32x32 monochrome macOS menu-bar template PNG (`tray-icon-macos.png`).
#[allow(dead_code)]
pub const HANZO_TRAY_ICON_MACOS_PNG: &[u8] = include_bytes!("../assets/tray-icon-macos.png");

/// 32x32 big-endian ARGB32 white-on-transparent icon derived from
/// `tray-icon-macos.png` (24x24 optical glyph centered on 32x32 canvas)
/// for Linux StatusNotifierItem dark/system top bars.
#[allow(dead_code)]
pub const HANZO_TRAY_ICON_32_ARGB: &[u8] = include_bytes!("../assets/tray-icon-32.argb");

/// Returns `false` if the user explicitly opted out via `HANZOD_TRAY=0` or `HANZOD_NO_TRAY=1`.
pub fn tray_enabled() -> bool {
    if let Ok(v) = std::env::var("HANZOD_NO_TRAY") {
        let low = v.trim().to_ascii_lowercase();
        if matches!(low.as_str(), "1" | "true" | "yes" | "on") {
            return false;
        }
    }
    if let Ok(v) = std::env::var("HANZOD_TRAY") {
        let low = v.trim().to_ascii_lowercase();
        if matches!(low.as_str(), "0" | "false" | "no" | "off") {
            return false;
        }
    }
    true
}

/// Checks whether a Linux desktop D-Bus session bus is available without spawning anything.
#[cfg(target_os = "linux")]
pub fn has_session_bus() -> bool {
    if let Ok(addr) = std::env::var("DBUS_SESSION_BUS_ADDRESS") {
        if !addr.trim().is_empty() {
            return true;
        }
    }
    if let Ok(dir) = std::env::var("XDG_RUNTIME_DIR") {
        if std::path::Path::new(&dir).join("bus").exists() {
            return true;
        }
    }
    false
}

#[cfg(target_os = "linux")]
fn node_label() -> String {
    if let Ok(id) = std::env::var("HANZOD_WORKER_ID") {
        let trimmed = id.trim();
        if !trimmed.is_empty() {
            return trimmed.to_string();
        }
    }
    std::fs::read_to_string("/etc/hostname")
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "hanzod".to_string())
}

#[cfg(target_os = "linux")]
fn open_url(url: &str) {
    let _ = std::process::Command::new("xdg-open")
        .arg(url)
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .spawn();
}

#[cfg(target_os = "linux")]
fn desktop_binary() -> Option<&'static str> {
    if std::path::Path::new("/usr/bin/hanzo-desktop").exists() {
        Some("/usr/bin/hanzo-desktop")
    } else {
        None
    }
}

#[cfg(target_os = "linux")]
struct HanzoTray {
    node: String,
    http_addr: String,
    has_desktop: bool,
}

#[cfg(target_os = "linux")]
impl ksni::Tray for HanzoTray {
    fn id(&self) -> String {
        "ai.hanzo.hanzod".into()
    }

    fn category(&self) -> ksni::Category {
        ksni::Category::SystemServices
    }

    fn title(&self) -> String {
        format!("Hanzo Node ({})", self.node)
    }

    fn icon_pixmap(&self) -> Vec<ksni::Icon> {
        vec![ksni::Icon {
            width: 32,
            height: 32,
            data: HANZO_TRAY_ICON_32_ARGB.to_vec(),
        }]
    }

    fn tool_tip(&self) -> ksni::ToolTip {
        ksni::ToolTip {
            title: format!("Hanzo Node — {}", self.node),
            description: format!("hanzod running on http://{}", self.http_addr),
            ..Default::default()
        }
    }

    fn menu(&self) -> Vec<ksni::MenuItem<Self>> {
        use ksni::menu::StandardItem;
        use ksni::MenuItem;

        let mut items: Vec<MenuItem<Self>> = vec![
            StandardItem {
                label: format!("Hanzo Node ({}) · Running", self.node),
                enabled: false,
                ..Default::default()
            }
            .into(),
            StandardItem {
                label: format!("API: http://{}", self.http_addr),
                enabled: false,
                ..Default::default()
            }
            .into(),
            MenuItem::Separator,
            StandardItem {
                label: "Open Hanzo App".into(),
                activate: Box::new(|_| open_url("https://hanzo.app")),
                ..Default::default()
            }
            .into(),
            StandardItem {
                label: "Open Hanzo Platform".into(),
                activate: Box::new(|_| open_url("https://platform.hanzo.ai")),
                ..Default::default()
            }
            .into(),
        ];

        if self.has_desktop {
            items.push(
                StandardItem {
                    label: "Open Hanzo Desktop".into(),
                    activate: Box::new(|_| {
                        if let Some(bin) = desktop_binary() {
                            let _ = std::process::Command::new(bin)
                                .stdin(std::process::Stdio::null())
                                .stdout(std::process::Stdio::null())
                                .stderr(std::process::Stdio::null())
                                .spawn();
                        }
                    }),
                    ..Default::default()
                }
                .into(),
            );
        }

        items.push(
            StandardItem {
                label: "Open Local Node Health".into(),
                activate: Box::new(|this: &mut Self| {
                    open_url(&format!("http://{}/v1/platform/health", this.http_addr));
                }),
                ..Default::default()
            }
            .into(),
        );

        items.push(MenuItem::Separator);
        items.push(
            StandardItem {
                label: "Restart Node Daemon".into(),
                activate: Box::new(|_| {
                    let _ = std::process::Command::new("systemctl")
                        .args(["--user", "restart", "hanzo-hanzod.service"])
                        .stdin(std::process::Stdio::null())
                        .stdout(std::process::Stdio::null())
                        .stderr(std::process::Stdio::null())
                        .spawn();
                }),
                ..Default::default()
            }
            .into(),
        );

        items
    }
}

/// Handle to the running native tray task; shuts down cleanly on daemon exit.
pub struct TrayHandle {
    #[cfg(target_os = "linux")]
    stop_tx: Option<tokio::sync::oneshot::Sender<()>>,
    #[cfg(target_os = "linux")]
    task: Option<tokio::task::JoinHandle<()>>,
}

impl TrayHandle {
    pub async fn shutdown(mut self) {
        #[cfg(target_os = "linux")]
        {
            if let Some(tx) = self.stop_tx.take() {
                let _ = tx.send(());
            }
            if let Some(task) = self.task.take() {
                let _ = tokio::time::timeout(std::time::Duration::from_secs(2), task).await;
            }
        }
    }
}

/// Spawns the native `hanzod` system tray icon if enabled and a desktop session
/// bus is present. Never blocks daemon startup or fails headless hosts.
pub fn maybe_spawn(http_addr: String) -> Option<TrayHandle> {
    if !tray_enabled() {
        return None;
    }
    #[cfg(target_os = "linux")]
    {
        if !has_session_bus() {
            return None;
        }
        let (stop_tx, mut stop_rx) = tokio::sync::oneshot::channel::<()>();
        let task = tokio::spawn(async move {
            use ksni::TrayMethods;
            let delays = [0u64, 2, 5, 10, 20];
            let mut handle: Option<ksni::Handle<HanzoTray>> = None;
            for delay in delays {
                if delay > 0 {
                    tokio::select! {
                        _ = &mut stop_rx => return,
                        _ = tokio::time::sleep(std::time::Duration::from_secs(delay)) => {}
                    }
                }
                let tray = HanzoTray {
                    node: node_label(),
                    http_addr: http_addr.clone(),
                    has_desktop: desktop_binary().is_some(),
                };
                match tray.spawn().await {
                    Ok(h) => {
                        eprintln!("hanzod: system tray registered (ai.hanzo.hanzod)");
                        handle = Some(h);
                        break;
                    }
                    Err(e) => {
                        eprintln!("hanzod: tray registration pending ({e}); retrying");
                    }
                }
            }
            if let Some(h) = handle {
                let _ = stop_rx.await;
                h.shutdown().await;
            }
        });
        Some(TrayHandle {
            stop_tx: Some(stop_tx),
            task: Some(task),
        })
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = http_addr;
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn macos_tray_icon_asset_is_valid_png() {
        assert!(HANZO_TRAY_ICON_MACOS_PNG.len() > 64);
        assert_eq!(
            &HANZO_TRAY_ICON_MACOS_PNG[..8],
            b"\x89PNG\r\n\x1a\n",
            "embedded mac menu icon must be a valid PNG"
        );
    }

    #[test]
    fn linux_tray_icon_is_32x32_white_argb32() {
        assert_eq!(HANZO_TRAY_ICON_32_ARGB.len(), 32 * 32 * 4);
        let mut opaque = 0usize;
        let mut transparent = 0usize;
        for px in HANZO_TRAY_ICON_32_ARGB.chunks_exact(4) {
            let (a, r, g, b) = (px[0], px[1], px[2], px[3]);
            if a > 0 {
                opaque += 1;
                assert_eq!((r, g, b), (255, 255, 255), "opaque pixels must be pure white");
            } else {
                transparent += 1;
            }
        }
        assert!(opaque > 200, "Hanzo H mark should have visible pixels (got {opaque})");
        assert!(transparent > 200, "icon should have transparent background (got {transparent})");
    }

    #[test]
    fn tray_opt_out_env_vars_work() {
        // Guard sequential check within single test so env vars don't race.
        let prev_tray = std::env::var("HANZOD_TRAY").ok();
        let prev_no = std::env::var("HANZOD_NO_TRAY").ok();

        std::env::remove_var("HANZOD_TRAY");
        std::env::remove_var("HANZOD_NO_TRAY");
        assert!(tray_enabled());

        std::env::set_var("HANZOD_TRAY", "0");
        assert!(!tray_enabled());

        std::env::set_var("HANZOD_TRAY", "1");
        std::env::set_var("HANZOD_NO_TRAY", "true");
        assert!(!tray_enabled());

        // Restore
        match prev_tray {
            Some(v) => std::env::set_var("HANZOD_TRAY", v),
            None => std::env::remove_var("HANZOD_TRAY"),
        }
        match prev_no {
            Some(v) => std::env::set_var("HANZOD_NO_TRAY", v),
            None => std::env::remove_var("HANZOD_NO_TRAY"),
        }
    }
}
