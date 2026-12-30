// Copyright (C) 2026, Hanzo AI, Inc. All rights reserved.
// SPDX-License-Identifier: BSD-3-Clause-Eco

//! Native system tray icon owned directly by `hanzod` using the canonical
//! Hanzo macOS menu bar mark (`daemon/assets/tray-icon-macos.png`).
//!
//! - On Linux desktop sessions (GNOME `ubuntu-appindicators`, KDE Plasma, etc.),
//!   `hanzod` registers directly as a `StatusNotifierItem` over the user D-Bus
//!   session via pure-Rust `ksni` (zero C/GTK dependencies).
//! - The icon is up only while Hanzo Desktop, which has its own, is not running:
//!   the daemon follows Desktop's name on the session bus.
//! - Displays live loaded local models (both `hanzod`-managed `Engine` and local
//!   desktop inference endpoints such as Zen7 `:36900`), live
//!   GPU/RAM telemetry, local models on disk (click to load/unload), and local
//!   Hanzo service toggles.
//! - A Capacity submenu shows what the node capacity policy lets schedulers use
//!   and toggles the policy's GPU (`crate::capacity`).
//! - On headless servers/containers without a session D-Bus (or when
//!   `HANZOD_TRAY=0` / `HANZOD_NO_TRAY=1`), this module is a zero-cost no-op.

use std::sync::Arc;

use crate::engine::Engine;
pub use crate::events::{
    canonical_model_id, normalize_endpoint_models, parse_meminfo_gib, parse_models_json,
    NodeEventSnapshot, StateBus,
};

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
fn open_url(url: &str) {
    let _ = std::process::Command::new("xdg-open")
        .arg(url)
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .spawn();
}

#[cfg(target_os = "linux")]
fn daemon_systemd_unit() -> &'static str {
    crate::brand::current().linux_unit()
}

#[cfg(target_os = "linux")]
fn desktop_binary() -> Option<&'static str> {
    if std::path::Path::new("/usr/bin/hanzo-desktop").exists() {
        Some("/usr/bin/hanzo-desktop")
    } else {
        None
    }
}

#[cfg(any(target_os = "linux", test))]
fn zt_is_active_or_connecting(zt: &crate::zt::ZtTraySummary) -> bool {
    !zt.paused
        && matches!(
            zt.status.as_str(),
            "running" | "starting" | "connecting" | "reconnecting"
        )
}

#[cfg(any(target_os = "linux", test))]
fn zt_menu_status_label(zt: &crate::zt::ZtTraySummary) -> String {
    if !zt.paused && zt.status == "running" {
        "● Hanzo Link (ZT): Connected".into()
    } else if !zt.paused
        && matches!(zt.status.as_str(), "starting" | "connecting" | "reconnecting")
    {
        "◐ Hanzo Link (ZT): Connecting…".into()
    } else {
        "○ Hanzo Link (ZT): Disconnected".into()
    }
}

#[cfg(any(target_os = "linux", test))]
fn zt_tooltip_label(zt: &crate::zt::ZtTraySummary) -> &'static str {
    if !zt.paused && zt.status == "running" {
        "Hanzo Link: Connected"
    } else if !zt.paused
        && matches!(zt.status.as_str(), "starting" | "connecting" | "reconnecting")
    {
        "Hanzo Link: Connecting"
    } else {
        "Hanzo Link: Disconnected"
    }
}

#[cfg(any(target_os = "linux", test))]
fn zt_endpoint_details(zt: &crate::zt::ZtTraySummary) -> Vec<String> {
    let mut lines = Vec::new();
    if zt.git_proxy {
        lines.push("git.zt → 127.0.0.1:2224".into());
    }
    if let Some(socks) = zt.socks_addr.as_deref().filter(|s| !s.is_empty()) {
        lines.push(format!("*.zt SSH/SOCKS5 → {socks}"));
    }
    if let Some(pid) = zt.pid {
        lines.push(format!("Proxies: {} · PID {pid}", zt.proxy_count));
    } else {
        lines.push(format!("Proxies: {} · State: {}", zt.proxy_count, zt.status));
    }
    if let Some(err) = zt.last_error.as_deref().filter(|s| !s.is_empty()) {
        lines.push(format!("Last error: {err}"));
    }
    lines
}

#[cfg(target_os = "linux")]
struct HanzoTray {
    node: String,
    http_addr: String,
    has_desktop: bool,
    physical: crate::capacity::Capacity,
    snapshot: Arc<NodeEventSnapshot>,
    engine: Arc<Engine>,
    rt: tokio::runtime::Handle,
    refresh_notify: Arc<tokio::sync::Notify>,
}

#[cfg(target_os = "linux")]
impl ksni::Tray for HanzoTray {
    fn id(&self) -> String {
        crate::brand::current().service_id().into()
    }

    fn category(&self) -> ksni::Category {
        ksni::Category::SystemServices
    }

    fn title(&self) -> String {
        format!("{} ({})", crate::brand::current().display_name(), self.node)
    }

    fn icon_pixmap(&self) -> Vec<ksni::Icon> {
        vec![ksni::Icon {
            width: 32,
            height: 32,
            data: HANZO_TRAY_ICON_32_ARGB.to_vec(),
        }]
    }

    fn tool_tip(&self) -> ksni::ToolTip {
        let brand = crate::brand::current();
        let model_summary = if self.snapshot.loaded.is_empty() {
            "No models loaded".to_string()
        } else {
            let names: Vec<&str> = self.snapshot.loaded.iter().map(|m| m.id.as_str()).collect();
            format!("Loaded: {}", names.join(", "))
        };
        let mem_summary = match (
            self.snapshot.gpu_mem_gib,
            self.snapshot.ram_used_gib,
            self.snapshot.ram_total_gib,
        ) {
            (Some(g), Some(u), Some(t)) => format!(" · GPU {g:.1} GiB · RAM {u:.0}/{t:.0} GiB"),
            (None, Some(u), Some(t)) => format!(" · RAM {u:.0}/{t:.0} GiB"),
            _ => String::new(),
        };
        let chain_summary = crate::chain::active_embedded()
            .map(|e| format!(" · {}", e.summary_line()))
            .unwrap_or_default();
        let zt = self
            .snapshot
            .zt
            .clone()
            .unwrap_or_else(crate::zt::tray_summary);
        let zt_summary = format!(" · {}", zt_tooltip_label(&zt));
        ksni::ToolTip {
            title: format!("{} — {}", brand.display_name(), self.node),
            description: format!("{model_summary}{mem_summary}{chain_summary}{zt_summary}"),
            ..Default::default()
        }
    }

    fn menu(&self) -> Vec<ksni::MenuItem<Self>> {
        use ksni::menu::{StandardItem, SubMenu};
        use ksni::MenuItem;
        let brand = crate::brand::current();

        let mut items: Vec<MenuItem<Self>> = vec![
            StandardItem {
                label: format!("{} ({}) · Running", brand.display_name(), self.node),
                enabled: false,
                ..Default::default()
            }
            .into(),
        ];

        if let Some(why) = &self.snapshot.unlinked {
            items.push(
                StandardItem {
                    label: format!("Not linked: {why}"),
                    enabled: false,
                    ..Default::default()
                }
                .into(),
            );
        }

        if let Some(emb) = crate::chain::active_embedded() {
            items.push(
                StandardItem {
                    label: emb.summary_line(),
                    enabled: false,
                    ..Default::default()
                }
                .into(),
            );
        }

        // Live GPU / RAM telemetry line
        let mem_line = match (
            self.snapshot.gpu_mem_gib,
            self.snapshot.ram_used_gib,
            self.snapshot.ram_total_gib,
        ) {
            (Some(g), Some(u), Some(t)) => {
                Some(format!("GPU: {g:.1} GiB  ·  RAM: {u:.0} / {t:.0} GiB"))
            }
            (None, Some(u), Some(t)) => Some(format!("RAM: {u:.0} / {t:.0} GiB")),
            (Some(g), _, _) => Some(format!("GPU: {g:.1} GiB")),
            _ => None,
        };
        if let Some(line) = mem_line {
            items.push(
                StandardItem {
                    label: line,
                    enabled: false,
                    ..Default::default()
                }
                .into(),
            );
        }

        items.push(MenuItem::Separator);

        // Hanzo Link (ZT) unified tunnel status & controls
        let zt = self
            .snapshot
            .zt
            .clone()
            .unwrap_or_else(crate::zt::tray_summary);
        let zt_active = zt_is_active_or_connecting(&zt);
        let zt_toggle_label = if zt_active {
            "Disconnect Hanzo Link (ZT)"
        } else {
            "Connect Hanzo Link (ZT)"
        };
        let next_paused = zt_active;
        let mut zt_sub: Vec<MenuItem<Self>> = vec![
            StandardItem {
                label: zt_toggle_label.into(),
                activate: Box::new(move |this: &mut Self| {
                    crate::zt::set_paused(next_paused);
                    this.refresh_notify.notify_one();
                }),
                ..Default::default()
            }
            .into(),
            StandardItem {
                label: "Reconnect ZT Tunnel".into(),
                activate: Box::new(|this: &mut Self| {
                    crate::zt::reconnect();
                    this.refresh_notify.notify_one();
                }),
                ..Default::default()
            }
            .into(),
            MenuItem::Separator,
        ];
        for detail in zt_endpoint_details(&zt) {
            zt_sub.push(
                StandardItem {
                    label: detail,
                    enabled: false,
                    ..Default::default()
                }
                .into(),
            );
        }
        items.push(
            SubMenu {
                label: zt_menu_status_label(&zt),
                submenu: zt_sub,
                ..Default::default()
            }
            .into(),
        );

        items.push(MenuItem::Separator);

        // Loaded Models section
        if self.snapshot.loaded.is_empty() {
            items.push(
                StandardItem {
                    label: "Loaded Models: none".into(),
                    enabled: false,
                    ..Default::default()
                }
                .into(),
            );
        } else {
            items.push(
                StandardItem {
                    label: format!("Loaded Models ({})", self.snapshot.loaded.len()),
                    enabled: false,
                    ..Default::default()
                }
                .into(),
            );
            for m in &self.snapshot.loaded {
                let tag = if m.managed {
                    format!("● {}  (hanzod :{})", m.id, m.port)
                } else {
                    format!("● {}  (:{})", m.id, m.port)
                };
                items.push(
                    StandardItem {
                        label: tag,
                        enabled: false,
                        ..Default::default()
                    }
                    .into(),
                );
            }
            if self.snapshot.loaded.iter().any(|m| m.managed) {
                items.push(
                    StandardItem {
                        label: "Unload Managed Model".into(),
                        activate: Box::new(|this: &mut Self| {
                            let eng = this.engine.clone();
                            let notify = this.refresh_notify.clone();
                            this.rt.spawn(async move {
                                eng.unload().await;
                                notify.notify_one();
                            });
                        }),
                        ..Default::default()
                    }
                    .into(),
                );
            }
        }

        // Local Models on Disk submenu (click to load via hanzod Engine)
        if !self.snapshot.disk_models.is_empty() {
            let mut sub_items: Vec<MenuItem<Self>> = Vec::new();
            for dm in &self.snapshot.disk_models {
                let is_loaded = self.snapshot.loaded.iter().any(|l| l.id == dm.id || l.id == dm.title);
                let marker = if is_loaded { "● " } else { "○ " };
                let label = if dm.size_gib >= 0.1 {
                    format!("{}{}  ({:.1} GiB)", marker, dm.title, dm.size_gib)
                } else {
                    format!("{}{}", marker, dm.title)
                };
                let model_id = dm.id.clone();
                sub_items.push(
                    StandardItem {
                        label,
                        activate: Box::new(move |this: &mut Self| {
                            let eng = this.engine.clone();
                            let notify = this.refresh_notify.clone();
                            let id = model_id.clone();
                            this.rt.spawn(async move {
                                if let Err(e) = eng.start_model(Some(&id)).await {
                                    eprintln!("hanzod tray: failed to load {id}: {e}");
                                }
                                notify.notify_one();
                            });
                        }),
                        ..Default::default()
                    }
                    .into(),
                );
            }
            items.push(
                SubMenu {
                    label: format!("Models on Disk ({})", self.snapshot.disk_models.len()),
                    submenu: sub_items,
                    ..Default::default()
                }
                .into(),
            );
        }

        // Local Inference Services submenu (Start / Stop right from tray)
        if !self.snapshot.services.is_empty() {
            let mut svc_items: Vec<MenuItem<Self>> = Vec::new();
            for svc in &self.snapshot.services {
                let action = if svc.active { "Stop" } else { "Start" };
                let dot = if svc.active { "●" } else { "○" };
                let label = format!("{dot} {} — Click to {action}", svc.label);
                let unit = svc.unit.clone();
                let verb = if svc.active { "stop" } else { "start" };
                svc_items.push(
                    StandardItem {
                        label,
                        activate: Box::new(move |this: &mut Self| {
                            let unit = unit.clone();
                            let notify = this.refresh_notify.clone();
                            this.rt.spawn(async move {
                                let _ = tokio::process::Command::new("systemctl")
                                    .args(["--user", verb, &unit])
                                    .status()
                                    .await;
                                tokio::time::sleep(std::time::Duration::from_millis(800)).await;
                                notify.notify_one();
                            });
                        }),
                        ..Default::default()
                    }
                    .into(),
                );
            }
            items.push(
                SubMenu {
                    label: "Local Services".into(),
                    submenu: svc_items,
                    ..Default::default()
                }
                .into(),
            );
        }

        // Capacity: what the schedulers may use now, and the policy's GPU toggle.
        let mut cap_items: Vec<MenuItem<Self>> = crate::capacity::describe(self.physical)
            .into_iter()
            .map(|label| StandardItem { label, enabled: false, ..Default::default() }.into())
            .collect();
        if self.physical.gpus > 0 {
            let on = crate::capacity::load().is_ok_and(|p| p.gpu != Some(false));
            let label = if on {
                "GPU: available — click to take offline"
            } else {
                "GPU: offline — click to make available"
            };
            cap_items.push(MenuItem::Separator);
            cap_items.push(
                StandardItem {
                    label: label.into(),
                    activate: Box::new(|this: &mut Self| {
                        if let Err(e) = crate::capacity::toggle_gpu() {
                            eprintln!("hanzod tray: capacity policy not changed: {e}");
                        }
                        this.refresh_notify.notify_one();
                    }),
                    ..Default::default()
                }
                .into(),
            );
        }
        items.push(SubMenu { label: "Capacity".into(), submenu: cap_items, ..Default::default() }.into());

        // Fleet peers submenu (live mesh state pushed via StateBus)
        if !self.snapshot.peers.is_empty() {
            let mut peer_items: Vec<MenuItem<Self>> = Vec::new();
            for p in &self.snapshot.peers {
                let host = p.get("hostname").and_then(|v| v.as_str()).unwrap_or("peer");
                let os = p.get("os").and_then(|v| v.as_str()).unwrap_or("");
                let arch = p.get("arch").and_then(|v| v.as_str()).unwrap_or("");
                let gpu = p.get("gpu_model").and_then(|v| v.as_str()).unwrap_or("");
                let label = if !gpu.is_empty() {
                    format!("● {host}  ·  {gpu}  ({os}/{arch})")
                } else {
                    format!("● {host}  ({os}/{arch})")
                };
                peer_items.push(
                    StandardItem {
                        label,
                        enabled: false,
                        ..Default::default()
                    }
                    .into(),
                );
            }
            items.push(
                SubMenu {
                    label: format!("Fleet ({} machines)", self.snapshot.peers.len() + 1),
                    submenu: peer_items,
                    ..Default::default()
                }
                .into(),
            );
        }

        items.push(MenuItem::Separator);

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
                label: brand.app_label().into(),
                activate: Box::new(move |_| open_url(brand.app_url())),
                ..Default::default()
            }
            .into(),
        );
        items.push(
            StandardItem {
                label: brand.platform_label().into(),
                activate: Box::new(move |_| open_url(brand.platform_url())),
                ..Default::default()
            }
            .into(),
        );
        items.push(
            StandardItem {
                label: format!("Local API (http://{})", self.http_addr),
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
                label: "Refresh Models & Status".into(),
                activate: Box::new(|this: &mut Self| {
                    this.refresh_notify.notify_one();
                }),
                ..Default::default()
            }
            .into(),
        );
        items.push(
            StandardItem {
                label: format!("Restart {} ({})", brand.display_name(), brand.linux_unit()),
                activate: Box::new(|_| {
                    let unit = daemon_systemd_unit();
                    let _ = std::process::Command::new("systemctl")
                        .args(["--user", "restart", unit])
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

/// Whether `name` is held on the bus: how it is now, then every change. The bus
/// says so itself; nothing is asked again.
#[cfg(target_os = "linux")]
async fn held(
    bus: &zbus::Connection,
    name: &'static str,
) -> zbus::Result<impl futures_util::Stream<Item = bool>> {
    use futures_util::StreamExt;
    let daemon = zbus::fdo::DBusProxy::new(bus).await?;
    // Subscribed before asking, so no change between the two is missed.
    let changes = daemon
        .receive_name_owner_changed_with_args(&[(0, name)])
        .await?;
    let now = daemon.name_has_owner(name.try_into()?).await?;
    let changes = changes.map(|s| s.args().is_ok_and(|a| a.new_owner().is_some()));
    Ok(futures_util::stream::iter([now]).chain(changes))
}

/// Puts the icon up, trying again while the desktop's tray is not there yet.
#[cfg(target_os = "linux")]
async fn register(tray: impl Fn() -> HanzoTray) -> Option<ksni::Handle<HanzoTray>> {
    use ksni::TrayMethods;
    for delay in [0u64, 2, 5, 10, 20] {
        tokio::time::sleep(std::time::Duration::from_secs(delay)).await;
        let tray = tray();
        let said = (
            tray.snapshot.loaded.len(),
            tray.snapshot.disk_models.len(),
            tray.snapshot.peers.len(),
        );
        match tray.spawn().await {
            Ok(h) => {
                let b = crate::brand::current();
                eprintln!(
                    "{}: system tray registered ({}, {} loaded models, {} on disk, {} peers)",
                    b.daemon_name(),
                    b.service_id(),
                    said.0,
                    said.1,
                    said.2
                );
                return Some(h);
            }
            Err(e) => eprintln!("hanzod: tray registration pending ({e}); retrying"),
        }
    }
    None
}

/// Spawns the native `hanzod` system tray icon if enabled and a desktop session
/// bus is present. Subscribes directly to `StateBus` (event-driven, zero polling).
pub fn maybe_spawn(
    http_addr: String,
    engine: Arc<Engine>,
    events: Arc<StateBus>,
    physical: crate::capacity::Capacity,
) -> Option<TrayHandle> {
    if !tray_enabled() {
        return None;
    }
    #[cfg(target_os = "linux")]
    {
        if !has_session_bus() {
            return None;
        }
        let (stop_tx, mut stop_rx) = tokio::sync::oneshot::channel::<()>();
        let refresh_notify = events.notifier();
        let rt = tokio::runtime::Handle::current();
        let task = tokio::spawn(async move {
            use futures_util::StreamExt;

            let (mut rx, _guard) = events.subscribe();
            // Desktop has an icon of its own: ours shows only while it does not run.
            let desktop = async {
                let bus = zbus::Connection::session().await?;
                held(&bus, crate::brand::current().desktop_name()).await
            };
            let mut desktop = match desktop.await {
                Ok(running) => running.boxed(),
                Err(e) => {
                    eprintln!("hanzod: tray cannot watch for Desktop: {e}");
                    futures_util::stream::iter([false]).chain(futures_util::stream::pending()).boxed()
                }
            };
            let mut running = desktop.next().await.unwrap_or(false);
            let mut handle: Option<ksni::Handle<HanzoTray>> = None;
            loop {
                if !running && handle.is_none() {
                    let initial = rx.borrow_and_update().clone();
                    let tray = || HanzoTray {
                        node: initial.node.clone(),
                        http_addr: http_addr.clone(),
                        has_desktop: desktop_binary().is_some(),
                        physical,
                        snapshot: initial.clone(),
                        engine: engine.clone(),
                        rt: rt.clone(),
                        refresh_notify: refresh_notify.clone(),
                    };
                    handle = tokio::select! {
                        _ = &mut stop_rx => return,
                        h = register(tray) => h,
                    };
                }
                tokio::select! {
                    _ = &mut stop_rx => break,
                    changed = rx.changed() => {
                        if changed.is_err() {
                            break;
                        }
                        let snapshot = rx.borrow_and_update().clone();
                        if let Some(h) = &handle {
                            h.update(move |tray: &mut HanzoTray| tray.snapshot = snapshot).await;
                        }
                    }
                    Some(now) = desktop.next() => {
                        running = now;
                        if running {
                            if let Some(h) = handle.take() {
                                h.shutdown().await;
                            }
                        }
                    }
                }
            }
            if let Some(h) = handle {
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
        let _ = (http_addr, engine, events, physical);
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

        match prev_tray {
            Some(v) => std::env::set_var("HANZOD_TRAY", v),
            None => std::env::remove_var("HANZOD_TRAY"),
        }
        match prev_no {
            Some(v) => std::env::set_var("HANZOD_NO_TRAY", v),
            None => std::env::remove_var("HANZOD_NO_TRAY"),
        }
    }

    #[test]
    fn parse_models_json_filters_default_alias() {
        let sample = r#"{"object":"list","data":[{"id":"default"},{"id":"zen7"},{"id":"zen7-mini"}]}"#;
        assert_eq!(parse_models_json(sample), vec!["zen7", "zen7-mini"]);

        let only_default = r#"{"object":"list","data":[{"id":"default"}]}"#;
        assert_eq!(parse_models_json(only_default), vec!["default"]);

        assert!(parse_models_json("not json").is_empty());
    }

    #[test]
    fn endpoint_models_use_canonical_zen_ids() {
        assert_eq!(
            normalize_endpoint_models("engine", vec!["zen7".into(), "zen7-mini".into()]),
            vec!["zen-7", "zen-7-mini"]
        );
    }

    #[test]
    fn zt_tray_labels_and_details_reflect_connection_state() {
        let connected = crate::zt::ZtTraySummary {
            status: "running".into(),
            paused: false,
            socks_addr: Some("127.0.0.1:1085".into()),
            git_proxy: true,
            proxy_count: 5,
            pid: Some(1234),
            last_error: None,
        };
        assert!(zt_is_active_or_connecting(&connected));
        assert_eq!(zt_menu_status_label(&connected), "● Hanzo Link (ZT): Connected");
        assert_eq!(zt_tooltip_label(&connected), "Hanzo Link: Connected");
        let details = zt_endpoint_details(&connected);
        assert!(details.contains(&"git.zt → 127.0.0.1:2224".to_string()));
        assert!(details.contains(&"*.zt SSH/SOCKS5 → 127.0.0.1:1085".to_string()));
        assert!(details.contains(&"Proxies: 5 · PID 1234".to_string()));

        let connecting = crate::zt::ZtTraySummary {
            status: "reconnecting".into(),
            paused: false,
            socks_addr: Some("127.0.0.1:1085".into()),
            git_proxy: true,
            proxy_count: 1,
            pid: None,
            last_error: Some("exited with 1".into()),
        };
        assert!(zt_is_active_or_connecting(&connecting));
        assert_eq!(zt_menu_status_label(&connecting), "◐ Hanzo Link (ZT): Connecting…");
        assert_eq!(zt_tooltip_label(&connecting), "Hanzo Link: Connecting");
        assert!(zt_endpoint_details(&connecting)
            .contains(&"Last error: exited with 1".to_string()));

        let disconnected = crate::zt::ZtTraySummary {
            status: "disconnected".into(),
            paused: true,
            socks_addr: None,
            git_proxy: false,
            proxy_count: 0,
            pid: None,
            last_error: None,
        };
        assert!(!zt_is_active_or_connecting(&disconnected));
        assert_eq!(
            zt_menu_status_label(&disconnected),
            "○ Hanzo Link (ZT): Disconnected"
        );
        assert_eq!(zt_tooltip_label(&disconnected), "Hanzo Link: Disconnected");
    }

    #[test]
    fn parse_meminfo_gib_computes_used_and_total() {
        let sample = "MemTotal:       128130600 kB\nMemFree:        18043016 kB\nMemAvailable:   68953244 kB\n";
        let (used, total) = parse_meminfo_gib(sample).expect("valid meminfo");
        assert!((total - 122.19).abs() < 0.1, "got total={total}");
        assert!((used - 56.43).abs() < 0.1, "got used={used}");
    }

    #[cfg(target_os = "linux")]
    async fn soon<S: futures_util::Stream<Item = bool> + Unpin>(said: &mut S) -> Option<bool> {
        use futures_util::StreamExt;
        tokio::time::timeout(std::time::Duration::from_secs(5), said.next())
            .await
            .unwrap()
    }

    /// A private bus with a stand-in that takes and leaves Desktop's name.
    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn the_icon_follows_whether_desktop_holds_its_name() {
        use std::io::BufRead;
        let mut daemon = std::process::Command::new("dbus-daemon")
            .args(["--session", "--nofork", "--print-address=1"])
            .stdout(std::process::Stdio::piped())
            .spawn()
            .unwrap();
        let mut address = String::new();
        std::io::BufReader::new(daemon.stdout.take().unwrap())
            .read_line(&mut address)
            .unwrap();
        let join = || async {
            zbus::connection::Builder::address(address.trim())
                .unwrap()
                .build()
                .await
                .unwrap()
        };
        let name = crate::brand::Brand::Hanzo.desktop_name();
        let watcher = join().await;
        let mut running = Box::pin(held(&watcher, name).await.unwrap());
        assert_eq!(soon(&mut running).await, Some(false));
        let desktop = join().await;
        desktop.request_name(name).await.unwrap();
        assert_eq!(soon(&mut running).await, Some(true));
        // Desktop leaving, however it leaves, drops its connection.
        drop(desktop);
        assert_eq!(soon(&mut running).await, Some(false));
        daemon.kill().unwrap();
        daemon.wait().unwrap();
    }
}
