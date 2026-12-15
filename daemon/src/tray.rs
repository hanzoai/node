// Copyright (C) 2026, Hanzo AI, Inc. All rights reserved.
// SPDX-License-Identifier: BSD-3-Clause-Eco

//! Native system tray icon owned directly by `hanzod` using the canonical
//! Hanzo macOS menu bar mark (`daemon/assets/tray-icon-macos.png`).
//!
//! - On Linux desktop sessions (GNOME `ubuntu-appindicators`, KDE Plasma, etc.),
//!   `hanzod` registers directly as a `StatusNotifierItem` over the user D-Bus
//!   session via pure-Rust `ksni` (zero C/GTK dependencies).
//! - Displays live loaded local models (both `hanzod`-managed `Engine` and local
//!   desktop inference endpoints such as Zen7 `:36900` and Kai `:8082`), live
//!   GPU/RAM telemetry, local models on disk (click to load/unload), and local
//!   Hanzo service toggles.
//! - On headless servers/containers without a session D-Bus (or when
//!   `HANZOD_TRAY=0` / `HANZOD_NO_TRAY=1`), this module is a zero-cost no-op.

use std::sync::Arc;

use crate::engine::Engine;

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

/// Parses an OpenAI-compatible `/v1/models` JSON payload into concrete model IDs.
/// Drops the synthetic `"default"` alias when real model IDs are present.
pub fn parse_models_json(body: &str) -> Vec<String> {
    let val: serde_json::Value = match serde_json::from_str(body) {
        Ok(v) => v,
        Err(_) => return Vec::new(),
    };
    let Some(arr) = val.get("data").and_then(|v| v.as_array()) else {
        return Vec::new();
    };
    let mut ids: Vec<String> = arr
        .iter()
        .filter_map(|item| item.get("id").and_then(|v| v.as_str()))
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .collect();
    if ids.iter().any(|id| id != "default") {
        ids.retain(|id| id != "default");
    }
    ids.sort();
    ids.dedup();
    ids
}

/// Normalizes model display IDs to the canonical hyphenated `family-version`
/// convention (`zen-7`, `kai-2`, `enso-1`), while preserving backwards-compatible
/// aliases on the wire (`zen7`, `zen7-mini`, `kai`, `kai-2.0`, `enso-*`).
pub fn canonical_model_id(raw: &str) -> String {
    let trimmed = raw.trim();
    if trimmed.eq_ignore_ascii_case("zen7") {
        return "zen-7".to_string();
    }
    if let Some(rest) = trimmed
        .strip_prefix("zen7-")
        .or_else(|| trimmed.strip_prefix("Zen7-"))
    {
        return format!("zen-7-{rest}");
    }
    if trimmed.eq_ignore_ascii_case("kai-2.0") {
        return "kai-2".to_string();
    }
    trimmed.to_string()
}

/// Normalizes endpoint model aliases for display:
/// - Collapses Enso routing tiers (`enso-flash`, `enso-pro`, `enso-max`,
///   `enso-ultra`, etc.) into a single `"enso-1"` entry.
/// - Normalizes Kai's `"kai"` alias (served from `kai-2.0`) to `"kai-2"`.
/// - Normalizes `"zen7"` / `"zen7-*"` to `"zen-7"` / `"zen-7-*"`.
pub fn normalize_endpoint_models(source: &str, mut ids: Vec<String>) -> Vec<String> {
    if source == "enso" && !ids.is_empty() {
        if ids.iter().all(|id| id == "enso" || id.starts_with("enso-")) {
            return vec!["enso-1".to_string()];
        }
    }
    for id in &mut ids {
        if source == "kai" && id == "kai" {
            *id = "kai-2".to_string();
        } else {
            *id = canonical_model_id(id);
        }
    }
    ids.sort();
    ids.dedup();
    ids
}

/// Parses Linux `/proc/meminfo` text into `(used_gib, total_gib)` using
/// `MemTotal - MemAvailable`.
pub fn parse_meminfo_gib(text: &str) -> Option<(f64, f64)> {
    let mut total_kb: Option<u64> = None;
    let mut avail_kb: Option<u64> = None;
    for line in text.lines() {
        if let Some(rest) = line.strip_prefix("MemTotal:") {
            total_kb = rest.split_whitespace().next().and_then(|s| s.parse().ok());
        } else if let Some(rest) = line.strip_prefix("MemAvailable:") {
            avail_kb = rest.split_whitespace().next().and_then(|s| s.parse().ok());
        }
        if total_kb.is_some() && avail_kb.is_some() {
            break;
        }
    }
    let total = total_kb?;
    let avail = avail_kb.unwrap_or(0).min(total);
    let kib_per_gib = 1024.0 * 1024.0;
    Some(((total - avail) as f64 / kib_per_gib, total as f64 / kib_per_gib))
}

#[cfg(target_os = "linux")]
#[derive(Clone, Debug, Default, PartialEq)]
struct LoadedModel {
    id: String,
    port: u16,
    source: String,
    managed: bool,
}

#[cfg(target_os = "linux")]
#[derive(Clone, Debug, Default, PartialEq)]
struct DiskModel {
    id: String,
    title: String,
    size_gib: f64,
}

#[cfg(target_os = "linux")]
#[derive(Clone, Debug, Default, PartialEq)]
struct LocalService {
    unit: String,
    label: String,
    active: bool,
}

#[cfg(target_os = "linux")]
#[derive(Clone, Debug, Default, PartialEq)]
struct TraySnapshot {
    loaded: Vec<LoadedModel>,
    disk_models: Vec<DiskModel>,
    services: Vec<LocalService>,
    gpu_mem_gib: Option<f64>,
    ram_used_gib: Option<f64>,
    ram_total_gib: Option<f64>,
    /// `crate::capacity::describe` lines, and whether the policy's own GPU flag is on.
    capacity: Vec<String>,
    gpu_on: bool,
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
fn daemon_systemd_unit() -> &'static str {
    let loaded = std::process::Command::new("systemctl")
        .args(["--user", "show", "-p", "LoadState", "--value", "hanzo.service"])
        .stdin(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .output()
        .ok()
        .map(|o| String::from_utf8_lossy(&o.stdout).trim() == "loaded")
        .unwrap_or(false);
    if loaded {
        "hanzo.service"
    } else {
        "hanzo-hanzod.service"
    }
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
fn read_gpu_mem_gib() -> Option<f64> {
    let entries = std::fs::read_dir("/sys/class/drm").ok()?;
    let mut total_bytes: u64 = 0;
    for entry in entries.flatten() {
        let name = entry.file_name();
        let s = name.to_string_lossy();
        if !s.starts_with("card") || s.contains('-') {
            continue;
        }
        let dev = entry.path().join("device");
        let gtt = std::fs::read_to_string(dev.join("mem_info_gtt_used"))
            .ok()
            .and_then(|v| v.trim().parse::<u64>().ok())
            .unwrap_or(0);
        let vram = std::fs::read_to_string(dev.join("mem_info_vram_used"))
            .ok()
            .and_then(|v| v.trim().parse::<u64>().ok())
            .unwrap_or(0);
        total_bytes = total_bytes.saturating_add(gtt).saturating_add(vram);
    }
    if total_bytes > 0 {
        Some(total_bytes as f64 / (1024.0 * 1024.0 * 1024.0))
    } else {
        None
    }
}

#[cfg(target_os = "linux")]
fn probe_local_models(port: u16, source: &str) -> Vec<LoadedModel> {
    let url = format!("http://127.0.0.1:{port}/v1/models");
    let resp = ureq::AgentBuilder::new()
        .timeout(std::time::Duration::from_millis(350))
        .build()
        .get(&url)
        .call();
    let Ok(r) = resp else {
        return Vec::new();
    };
    let Ok(body) = r.into_string() else {
        return Vec::new();
    };
    normalize_endpoint_models(source, parse_models_json(&body))
        .into_iter()
        .map(|id| LoadedModel {
            id,
            port,
            source: source.to_string(),
            managed: false,
        })
        .collect()
}

#[cfg(target_os = "linux")]
fn probe_user_services() -> Vec<LocalService> {
    const CANDIDATES: &[(&str, &str)] = &[
        ("hanzo-engine-zen7.service", "Zen 7 Engine (:36900)"),
        ("hanzo-local-kai.service", "Kai Decision (:8082)"),
        ("hanzo-local-enso.service", "Enso Engine (:8080)"),
        ("hanzo-local-zen.service", "Zen Router (:8081)"),
        ("hanzo-router.service", "Model Router (:1235)"),
    ];
    let mut out = Vec::new();
    for (unit, label) in CANDIDATES {
        let show = std::process::Command::new("systemctl")
            .args(["--user", "show", "-p", "LoadState,ActiveState", "--value", unit])
            .stdin(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .output();
        let Ok(o) = show else { continue };
        let text = String::from_utf8_lossy(&o.stdout);
        let mut lines = text.lines();
        let load = lines.next().unwrap_or("").trim();
        let active = lines.next().unwrap_or("").trim();
        if load == "loaded" {
            out.push(LocalService {
                unit: (*unit).to_string(),
                label: (*label).to_string(),
                active: active == "active" || active == "activating",
            });
        }
    }
    out
}

#[cfg(target_os = "linux")]
fn discover_disk_models() -> Vec<DiskModel> {
    let mut models: Vec<DiskModel> = crate::local_models::discover()
        .into_iter()
        .filter(|m| !m.is_drafter && !m.id.starts_with("adapters/"))
        .map(|m| DiskModel {
            id: m.id,
            title: canonical_model_id(&m.title),
            size_gib: m.size_bytes as f64 / (1024.0 * 1024.0 * 1024.0),
        })
        .collect();
    models.sort_by(|a, b| {
        b.size_gib
            .partial_cmp(&a.size_gib)
            .unwrap_or(std::cmp::Ordering::Equal)
            .then_with(|| a.id.cmp(&b.id))
    });
    models.truncate(20);
    models
}

#[cfg(target_os = "linux")]
fn collect_snapshot(
    engine: &Arc<Engine>,
    physical: crate::capacity::Capacity,
    prev_disk: &[DiskModel],
    refresh_disk: bool,
) -> TraySnapshot {
    let mut loaded: Vec<LoadedModel> = Vec::new();

    // 1. Models actively managed by hanzod's own Engine.
    if let (Some(id), Some(port)) = (engine.active_model_id(), engine.port()) {
        loaded.push(LoadedModel {
            id: canonical_model_id(&id),
            port,
            source: "hanzod".into(),
            managed: true,
        });
    }

    // 2. Co-hosted local desktop inference servers (Zen7 :36900, Kai :8082, Enso :8080).
    for (port, src) in [(36900u16, "engine"), (8082u16, "kai"), (8080u16, "enso")] {
        for m in probe_local_models(port, src) {
            if !loaded.iter().any(|x| x.id == m.id && x.port == m.port) {
                loaded.push(m);
            }
        }
    }

    let disk_models = if refresh_disk || prev_disk.is_empty() {
        discover_disk_models()
    } else {
        prev_disk.to_vec()
    };

    let services = probe_user_services();
    let gpu_mem_gib = read_gpu_mem_gib();
    let (ram_used_gib, ram_total_gib) = std::fs::read_to_string("/proc/meminfo")
        .ok()
        .and_then(|s| parse_meminfo_gib(&s))
        .map(|(u, t)| (Some(u), Some(t)))
        .unwrap_or((None, None));

    TraySnapshot {
        loaded,
        disk_models,
        services,
        gpu_mem_gib,
        ram_used_gib,
        ram_total_gib,
        capacity: crate::capacity::describe(physical),
        gpu_on: crate::capacity::load().is_ok_and(|p| p.gpu != Some(false)),
    }
}

#[cfg(target_os = "linux")]
struct HanzoTray {
    node: String,
    http_addr: String,
    has_desktop: bool,
    physical: crate::capacity::Capacity,
    snapshot: TraySnapshot,
    engine: Arc<Engine>,
    rt: tokio::runtime::Handle,
    refresh_notify: Arc<tokio::sync::Notify>,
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
        ksni::ToolTip {
            title: format!("Hanzo Node — {}", self.node),
            description: format!("{model_summary}{mem_summary}"),
            ..Default::default()
        }
    }

    fn menu(&self) -> Vec<ksni::MenuItem<Self>> {
        use ksni::menu::{StandardItem, SubMenu};
        use ksni::MenuItem;

        let mut items: Vec<MenuItem<Self>> = vec![
            StandardItem {
                label: format!("Hanzo Node ({}) · Running", self.node),
                enabled: false,
                ..Default::default()
            }
            .into(),
        ];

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
        let mut cap_items: Vec<MenuItem<Self>> = self.snapshot.capacity.iter()
            .map(|l| StandardItem { label: l.clone(), enabled: false, ..Default::default() }.into())
            .collect();
        if self.physical.gpus > 0 {
            let label = if self.snapshot.gpu_on {
                "GPU: available — click to take offline"
            } else {
                "GPU: offline — click to make available"
            };
            cap_items.push(MenuItem::Separator);
            cap_items.push(
                StandardItem {
                    label: label.into(),
                    activate: Box::new(|this: &mut Self| {
                        let notify = this.refresh_notify.clone();
                        this.rt.spawn_blocking(move || {
                            if let Err(e) = crate::capacity::toggle_gpu() {
                                eprintln!("hanzod tray: capacity policy not changed: {e}");
                            }
                            notify.notify_one();
                        });
                    }),
                    ..Default::default()
                }
                .into(),
            );
        }
        items.push(SubMenu { label: "Capacity".into(), submenu: cap_items, ..Default::default() }.into());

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
                label: "Open Hanzo App".into(),
                activate: Box::new(|_| open_url("https://hanzo.app")),
                ..Default::default()
            }
            .into(),
        );
        items.push(
            StandardItem {
                label: "Open Hanzo Platform".into(),
                activate: Box::new(|_| open_url("https://platform.hanzo.ai")),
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
                label: "Restart Hanzo Daemon (hanzo.service)".into(),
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

/// Spawns the native `hanzod` system tray icon if enabled and a desktop session
/// bus is present. Never blocks daemon startup or fails headless hosts.
pub fn maybe_spawn(
    http_addr: String,
    engine: Arc<Engine>,
    physical: crate::capacity::Capacity,
) -> Option<TrayHandle> {
    if !tray_enabled() {
        return None;
    }
    #[cfg(not(target_os = "linux"))]
    let _ = physical;
    #[cfg(target_os = "linux")]
    {
        if !has_session_bus() {
            return None;
        }
        let (stop_tx, mut stop_rx) = tokio::sync::oneshot::channel::<()>();
        let refresh_notify = Arc::new(tokio::sync::Notify::new());
        let rt = tokio::runtime::Handle::current();
        let task = tokio::spawn(async move {
            use ksni::TrayMethods;

            // Collect initial live snapshot before registering so the first click is populated.
            let eng_init = engine.clone();
            let initial = tokio::task::spawn_blocking(move || collect_snapshot(&eng_init, physical, &[], true))
                .await
                .unwrap_or_default();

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
                    physical,
                    snapshot: initial.clone(),
                    engine: engine.clone(),
                    rt: rt.clone(),
                    refresh_notify: refresh_notify.clone(),
                };
                match tray.spawn().await {
                    Ok(h) => {
                        eprintln!(
                            "hanzod: system tray registered (ai.hanzo.hanzod, {} loaded models, {} on disk)",
                            initial.loaded.len(),
                            initial.disk_models.len()
                        );
                        handle = Some(h);
                        break;
                    }
                    Err(e) => {
                        eprintln!("hanzod: tray registration pending ({e}); retrying");
                    }
                }
            }

            if let Some(h) = handle {
                let mut last_snap = initial;
                let mut tick_count: u64 = 0;
                let mut interval = tokio::time::interval(std::time::Duration::from_secs(15));
                interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
                // Consume immediate first tick
                interval.tick().await;

                loop {
                    let forced = tokio::select! {
                        _ = &mut stop_rx => break,
                        _ = refresh_notify.notified() => true,
                        _ = interval.tick() => false,
                    };
                    tick_count = tick_count.wrapping_add(1);
                    let refresh_disk = forced || tick_count % 4 == 0;
                    let eng_c = engine.clone();
                    let prev_disk = last_snap.disk_models.clone();
                    let next = match tokio::task::spawn_blocking(move || {
                        collect_snapshot(&eng_c, physical, &prev_disk, refresh_disk)
                    })
                    .await
                    {
                        Ok(s) => s,
                        Err(_) => continue,
                    };
                    if forced || next != last_snap {
                        let snap_for_update = next.clone();
                        h.update(move |tray: &mut HanzoTray| {
                            tray.snapshot = snap_for_update;
                        })
                        .await;
                        last_snap = next;
                    }
                }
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
        let _ = (http_addr, engine);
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

        let kai = r#"{"object":"list","data":[{"id":"kai"},{"id":"kai-1"}]}"#;
        assert_eq!(parse_models_json(kai), vec!["kai", "kai-1"]);

        let only_default = r#"{"object":"list","data":[{"id":"default"}]}"#;
        assert_eq!(parse_models_json(only_default), vec!["default"]);

        assert!(parse_models_json("not json").is_empty());
    }

    #[test]
    fn enso_tiers_collapse_into_single_enso_entry() {
        let tiers = vec![
            "enso-flash".into(),
            "enso-max".into(),
            "enso-pro".into(),
            "enso-ultra".into(),
        ];
        assert_eq!(normalize_endpoint_models("enso", tiers), vec!["enso-1"]);
        assert_eq!(
            normalize_endpoint_models("kai", vec!["kai".into()]),
            vec!["kai-2"]
        );
        assert_eq!(
            normalize_endpoint_models("engine", vec!["zen7".into(), "zen7-mini".into()]),
            vec!["zen-7", "zen-7-mini"]
        );
    }

    #[test]
    fn parse_meminfo_gib_computes_used_and_total() {
        let sample = "MemTotal:       128130600 kB\nMemFree:        18043016 kB\nMemAvailable:   68953244 kB\n";
        let (used, total) = parse_meminfo_gib(sample).expect("valid meminfo");
        assert!((total - 122.19).abs() < 0.1, "got total={total}");
        assert!((used - 56.43).abs() < 0.1, "got used={used}");
    }
}
