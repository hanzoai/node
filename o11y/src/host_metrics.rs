// Copyright (C) 2025-2026, Hanzo AI, Inc. All rights reserved.
// SPDX-License-Identifier: BSD-3-Clause

//! 100% unprivileged Linux/Unix host metrics collector (`/proc/*` + `statvfs`).
//!
//! Emits the exact metric families consumed by Hanzo O11y dashboards and alert rules
//! (`NodeDiskNearlyFull`, `NodeDiskCritical`, `NodeDiskCriticalBareMetal85`, `NodePSIStall`).

use crate::client::{now_unix_ns, O11yClient};
use crate::wire::{Metric, MetricBatch, MetricFamily};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::time::Duration;
use tokio::sync::watch;

#[derive(Debug, Clone, Copy, Default)]
struct CpuTimes {
    total: u64,
    idle: u64,
}

pub struct HostMetricsCollector {
    node_name: String,
    proc_root: PathBuf,
    interval: Duration,
    client: O11yClient,
    prev_cpu: Option<CpuTimes>,
}

impl HostMetricsCollector {
    pub fn new(node_name: impl Into<String>, proc_root: PathBuf, interval: Duration, client: O11yClient) -> Self {
        Self {
            node_name: node_name.into(),
            proc_root,
            interval: interval.max(Duration::from_secs(5)),
            client,
            prev_cpu: None,
        }
    }

    pub async fn run(mut self, mut shutdown: watch::Receiver<bool>) {
        // Prime CPU baseline, then immediately push an initial batch.
        self.prev_cpu = read_proc_stat(&self.proc_root.join("stat"));
        let initial = self.collect();
        if let Err(e) = self.client.send_metrics(&initial).await {
            eprintln!("hanzod-o11y: initial host metrics send failed: {e}");
        }

        let mut tick = tokio::time::interval(self.interval);
        tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        tick.tick().await; // consume immediate tick

        loop {
            tokio::select! {
                _ = shutdown.changed() => {
                    if *shutdown.borrow() {
                        break;
                    }
                }
                _ = tick.tick() => {
                    let batch = self.collect();
                    if let Err(e) = self.client.send_metrics(&batch).await {
                        eprintln!("hanzod-o11y: host metrics send failed: {e}");
                    }
                }
            }
        }
    }

    pub fn collect(&mut self) -> MetricBatch {
        let now_ns = now_unix_ns();
        let mut families = Vec::with_capacity(16);

        // 1. Filesystem utilization & k8s.node.filesystem.{usage,capacity}
        let mut fs_util = Vec::new();
        let mut fs_usage = Vec::new();
        let mut fs_cap = Vec::new();

        for mount in ["/", "/var/lib/rancher/k3s/storage"] {
            if let Some((used, total)) = stat_fs(Path::new(mount)) {
                if total == 0 {
                    continue;
                }
                let util = used as f64 / total as f64;
                fs_util.push(Metric {
                    labels: BTreeMap::from([
                        ("k8s.node.name".into(), self.node_name.clone()),
                        ("mountpoint".into(), mount.into()),
                    ]),
                    value: Some(util),
                    ..Default::default()
                });
                if mount == "/" {
                    let lbl = BTreeMap::from([
                        ("k8s.node.name".into(), self.node_name.clone()),
                        ("mountpoint".into(), "/".into()),
                    ]);
                    fs_usage.push(Metric {
                        labels: lbl.clone(),
                        value: Some(used as f64),
                        ..Default::default()
                    });
                    fs_cap.push(Metric {
                        labels: lbl,
                        value: Some(total as f64),
                        ..Default::default()
                    });
                }
            }
        }
        if !fs_util.is_empty() {
            families.push(MetricFamily {
                name: "system.filesystem.utilization".into(),
                help: "Fraction of filesystem space used (0..1)".into(),
                metric_type: "gauge".into(),
                metrics: fs_util,
            });
        }
        if !fs_usage.is_empty() {
            families.push(MetricFamily {
                name: "k8s.node.filesystem.usage".into(),
                help: "Node root filesystem bytes used".into(),
                metric_type: "gauge".into(),
                metrics: fs_usage,
            });
            families.push(MetricFamily {
                name: "k8s.node.filesystem.capacity".into(),
                help: "Node root filesystem capacity bytes".into(),
                metric_type: "gauge".into(),
                metrics: fs_cap,
            });
        }

        // 2. Linux PSI stalls (/proc/pressure/{cpu,memory,io})
        let mut psi_some = Vec::new();
        let mut psi_full = Vec::new();
        for res in ["cpu", "memory", "io"] {
            let (some, full) = read_psi_file(&self.proc_root.join("pressure").join(res));
            if let Some(v) = some {
                psi_some.push(Metric {
                    labels: BTreeMap::from([
                        ("k8s.node.name".into(), self.node_name.clone()),
                        ("resource".into(), res.into()),
                    ]),
                    value: Some(v / 100.0),
                    ..Default::default()
                });
            }
            if let Some(v) = full {
                psi_full.push(Metric {
                    labels: BTreeMap::from([
                        ("k8s.node.name".into(), self.node_name.clone()),
                        ("resource".into(), res.into()),
                    ]),
                    value: Some(v / 100.0),
                    ..Default::default()
                });
            }
        }
        if !psi_some.is_empty() {
            families.push(MetricFamily {
                name: "system.linux.psi.some.avg10".into(),
                help: "Linux PSI some avg10 ratio (0..1)".into(),
                metric_type: "gauge".into(),
                metrics: psi_some,
            });
        }
        if !psi_full.is_empty() {
            families.push(MetricFamily {
                name: "system.linux.psi.full.avg10".into(),
                help: "Linux PSI full avg10 ratio (0..1)".into(),
                metric_type: "gauge".into(),
                metrics: psi_full,
            });
        }

        // 3. CPU utilization (/proc/stat)
        if let Some(cur) = read_proc_stat(&self.proc_root.join("stat")) {
            if let Some(prev) = self.prev_cpu {
                if cur.total > prev.total {
                    let dt = (cur.total - prev.total) as f64;
                    let di = cur.idle.saturating_sub(prev.idle) as f64;
                    let util = ((dt - di) / dt).clamp(0.0, 1.0);
                    families.push(MetricFamily {
                        name: "system.cpu.utilization".into(),
                        help: "Host CPU utilization ratio (0..1)".into(),
                        metric_type: "gauge".into(),
                        metrics: vec![Metric {
                            labels: BTreeMap::from([("k8s.node.name".into(), self.node_name.clone())]),
                            value: Some(util),
                            ..Default::default()
                        }],
                    });
                }
            }
            self.prev_cpu = Some(cur);
        }

        // 4. Memory (/proc/meminfo)
        if let Some((used, total)) = read_meminfo(&self.proc_root.join("meminfo")) {
            if total > 0 {
                let node_lbl = BTreeMap::from([("k8s.node.name".into(), self.node_name.clone())]);
                families.push(MetricFamily {
                    name: "system.memory.utilization".into(),
                    help: "Host memory utilization ratio (0..1)".into(),
                    metric_type: "gauge".into(),
                    metrics: vec![Metric {
                        labels: node_lbl.clone(),
                        value: Some(used as f64 / total as f64),
                        ..Default::default()
                    }],
                });
                families.push(MetricFamily {
                    name: "system.memory.usage".into(),
                    help: "Host memory used bytes".into(),
                    metric_type: "gauge".into(),
                    metrics: vec![Metric {
                        labels: node_lbl.clone(),
                        value: Some(used as f64),
                        ..Default::default()
                    }],
                });
                families.push(MetricFamily {
                    name: "system.memory.limit".into(),
                    help: "Host total memory bytes".into(),
                    metric_type: "gauge".into(),
                    metrics: vec![Metric {
                        labels: node_lbl,
                        value: Some(total as f64),
                        ..Default::default()
                    }],
                });
            }
        }

        // 5. Load averages (/proc/loadavg)
        if let Some((l1, l5, l15)) = read_loadavg(&self.proc_root.join("loadavg")) {
            let node_lbl = BTreeMap::from([("k8s.node.name".into(), self.node_name.clone())]);
            families.push(MetricFamily {
                name: "system.cpu.load_average.1m".into(),
                help: String::new(),
                metric_type: "gauge".into(),
                metrics: vec![Metric {
                    labels: node_lbl.clone(),
                    value: Some(l1),
                    ..Default::default()
                }],
            });
            families.push(MetricFamily {
                name: "system.cpu.load_average.5m".into(),
                help: String::new(),
                metric_type: "gauge".into(),
                metrics: vec![Metric {
                    labels: node_lbl.clone(),
                    value: Some(l5),
                    ..Default::default()
                }],
            });
            families.push(MetricFamily {
                name: "system.cpu.load_average.15m".into(),
                help: String::new(),
                metric_type: "gauge".into(),
                metrics: vec![Metric {
                    labels: node_lbl,
                    value: Some(l15),
                    ..Default::default()
                }],
            });
        }

        // 6. Network I/O (/proc/net/dev, excluding loopback)
        if let Some((rx_bytes, tx_bytes)) = read_net_dev(&self.proc_root.join("net").join("dev")) {
            let node_lbl = BTreeMap::from([("k8s.node.name".into(), self.node_name.clone())]);
            families.push(MetricFamily {
                name: "system.network.io.receive_bytes".into(),
                help: "Cumulative host network receive bytes".into(),
                metric_type: "counter".into(),
                metrics: vec![Metric {
                    labels: node_lbl.clone(),
                    value: Some(rx_bytes as f64),
                    ..Default::default()
                }],
            });
            families.push(MetricFamily {
                name: "system.network.io.transmit_bytes".into(),
                help: "Cumulative host network transmit bytes".into(),
                metric_type: "counter".into(),
                metrics: vec![Metric {
                    labels: node_lbl,
                    value: Some(tx_bytes as f64),
                    ..Default::default()
                }],
            });
        }

        // 7. Open files of the processes a host's microVMs and datastore depend on
        let open_files: Vec<Metric> = open_files_utilization(&self.proc_root)
            .into_iter()
            .map(|(process, share)| Metric {
                labels: BTreeMap::from([
                    ("k8s.node.name".into(), self.node_name.clone()),
                    ("process".into(), process),
                ]),
                value: Some(share),
                ..Default::default()
            })
            .collect();
        if !open_files.is_empty() {
            families.push(MetricFamily {
                name: "hanzo.process.open_files.utilization".into(),
                help: "Open file descriptors as a fraction of the soft limit, the highest instance of each watched process (0..1)".into(),
                metric_type: "gauge".into(),
                metrics: open_files,
            });
        }

        // 8. Agent self-observability (maintains drop-in parity with existing alerts/dashboards)
        let st = self.client.stats();
        let node_lbl = BTreeMap::from([("k8s.node.name".into(), self.node_name.clone())]);
        families.push(MetricFamily {
            name: "o11y_agent_up".into(),
            help: String::new(),
            metric_type: "gauge".into(),
            metrics: vec![Metric {
                labels: node_lbl.clone(),
                value: Some(1.0),
                ..Default::default()
            }],
        });
        families.push(MetricFamily {
            name: "o11y_agent_logs_sent_total".into(),
            help: String::new(),
            metric_type: "counter".into(),
            metrics: vec![Metric {
                labels: node_lbl.clone(),
                value: Some(st.logs_sent as f64),
                ..Default::default()
            }],
        });
        families.push(MetricFamily {
            name: "o11y_agent_spans_sent_total".into(),
            help: String::new(),
            metric_type: "counter".into(),
            metrics: vec![Metric {
                labels: node_lbl.clone(),
                value: Some(st.spans_sent as f64),
                ..Default::default()
            }],
        });
        families.push(MetricFamily {
            name: "o11y_agent_metrics_sent_total".into(),
            help: String::new(),
            metric_type: "counter".into(),
            metrics: vec![Metric {
                labels: node_lbl,
                value: Some(st.metrics_sent as f64),
                ..Default::default()
            }],
        });

        MetricBatch {
            app_name: "hanzod-o11y".into(),
            version: env!("CARGO_PKG_VERSION").into(),
            resource: BTreeMap::from([
                ("service.name".into(), "hanzod-o11y".into()),
                ("k8s.node.name".into(), self.node_name.clone()),
                ("host.name".into(), self.node_name.clone()),
                ("deployment.environment".into(), "production".into()),
            ]),
            timestamp_ns: now_ns,
            families,
        }
    }
}

/// The processes whose descriptor table a host's guests and datastore run out of
/// first: a microVM's file server and monitor, and the daemon that holds the store.
/// Names are as `comm` reports them (at most 15 bytes).
const WATCHED_PROCESSES: [&str; 3] = ["virtiofsd", "hanzo-vm", "hanzod"];

/// A process with a soft limit below this is not one of the watched ones: each of
/// them runs with thousands, and a process that takes their name with a limit of
/// a few cannot raise the alarm.
const MIN_OPEN_FILES_LIMIT: u64 = 1024;

/// For each watched process, the largest share of its soft open-file limit that
/// one instance holds. A process whose limit this one may not read, or which is
/// unlimited, is not counted. This process is measured first and without opening
/// a file, so its own share is still reported when it has none left.
fn open_files_utilization(proc_root: &Path) -> BTreeMap<String, f64> {
    let mut worst: BTreeMap<String, f64> = BTreeMap::new();
    let mut note = |name: &str, share: f64| {
        let slot = worst.entry(name.to_string()).or_insert(0.0);
        *slot = slot.max(share);
    };
    if let Some((name, share)) = own_open_files_share(proc_root) {
        note(name, share);
    }
    let Ok(entries) = std::fs::read_dir(proc_root) else {
        return worst;
    };
    for entry in entries.flatten() {
        if !entry.file_name().as_encoded_bytes().iter().all(u8::is_ascii_digit) {
            continue;
        }
        let dir = entry.path();
        let Ok(comm) = std::fs::read_to_string(dir.join("comm")) else {
            continue;
        };
        let Some(name) = WATCHED_PROCESSES.iter().find(|w| **w == comm.trim()) else {
            continue;
        };
        let Some(limit) = std::fs::read_to_string(dir.join("limits"))
            .ok()
            .as_deref()
            .and_then(parse_open_files_limit)
            .filter(|l| *l >= MIN_OPEN_FILES_LIMIT)
        else {
            continue;
        };
        let Some(fds) = open_files(&dir) else {
            continue;
        };
        note(name, fds as f64 / limit as f64);
    }
    worst
}

/// How many descriptors the process whose `/proc` directory is `dir` holds. On
/// procfs the size of `fd` is the count (Linux 6.2 and later): one `stat`
/// however many are open, and no descriptor of its own. Elsewhere, or where it
/// reads 0, the entries are counted.
fn open_files(dir: &Path) -> Option<u64> {
    let fd = dir.join("fd");
    if on_procfs(&fd) {
        if let Ok(m) = std::fs::metadata(&fd) {
            if m.len() > 0 {
                return Some(m.len());
            }
        }
    }
    std::fs::read_dir(&fd).ok().map(|d| d.count() as u64)
}

#[cfg(target_os = "linux")]
fn on_procfs(path: &Path) -> bool {
    use std::os::unix::ffi::OsStrExt;
    const PROC_SUPER_MAGIC: i64 = 0x9fa0;
    let Ok(c) = std::ffi::CString::new(path.as_os_str().as_bytes()) else {
        return false;
    };
    let mut st: libc::statfs = unsafe { std::mem::zeroed() };
    unsafe { libc::statfs(c.as_ptr(), &mut st) == 0 && st.f_type as i64 == PROC_SUPER_MAGIC }
}

#[cfg(not(target_os = "linux"))]
fn on_procfs(_path: &Path) -> bool {
    false
}

/// This process's own share, when it is one of the watched ones, from the
/// descriptor count under `proc_root/self` and `getrlimit`: neither opens a file.
#[cfg(target_os = "linux")]
fn own_open_files_share(proc_root: &Path) -> Option<(&'static str, f64)> {
    let exe = std::env::current_exe().ok()?;
    let name = exe.file_name()?.to_str()?;
    // A replaced binary reads back with this suffix until the process restarts.
    let name: String = name.trim_end_matches(" (deleted)").chars().take(15).collect();
    let name = WATCHED_PROCESSES.iter().find(|w| **w == name)?;
    let mut lim = libc::rlimit { rlim_cur: 0, rlim_max: 0 };
    if unsafe { libc::getrlimit(libc::RLIMIT_NOFILE, &mut lim) } != 0 {
        return None;
    }
    let soft = lim.rlim_cur as u64;
    if soft == libc::RLIM_INFINITY as u64 || soft < MIN_OPEN_FILES_LIMIT {
        return None;
    }
    Some((name, open_files(&proc_root.join("self"))? as f64 / soft as f64))
}

#[cfg(not(target_os = "linux"))]
fn own_open_files_share(_proc_root: &Path) -> Option<(&'static str, f64)> {
    None
}

/// The soft limit on open files from a `/proc/<pid>/limits` table; `None` when
/// it is unlimited or the line is absent.
fn parse_open_files_limit(raw: &str) -> Option<u64> {
    raw.lines()
        .find_map(|l| l.strip_prefix("Max open files"))
        .and_then(|rest| rest.split_whitespace().next())
        .and_then(|soft| soft.parse().ok())
}

#[cfg(unix)]
fn stat_fs(path: &Path) -> Option<(u64, u64)> {
    use std::ffi::CString;
    use std::os::unix::ffi::OsStrExt;

    let c_path = CString::new(path.as_os_str().as_bytes()).ok()?;
    let mut st: libc::statvfs = unsafe { std::mem::zeroed() };
    let rc = unsafe { libc::statvfs(c_path.as_ptr(), &mut st) };
    if rc != 0 {
        return None;
    }
    let frsize = if st.f_frsize > 0 {
        st.f_frsize as u64
    } else {
        st.f_bsize as u64
    };
    let total = (st.f_blocks as u64).saturating_mul(frsize);
    let avail = (st.f_bavail as u64).saturating_mul(frsize);
    let used = total.saturating_sub(avail);
    Some((used, total))
}

#[cfg(not(unix))]
fn stat_fs(_path: &Path) -> Option<(u64, u64)> {
    None
}

fn read_psi_file(path: &Path) -> (Option<f64>, Option<f64>) {
    let Ok(raw) = std::fs::read_to_string(path) else {
        return (None, None);
    };
    parse_psi(&raw)
}

fn parse_psi(raw: &str) -> (Option<f64>, Option<f64>) {
    let mut some = None;
    let mut full = None;
    for line in raw.lines() {
        let mut fields = line.split_whitespace();
        let Some(kind) = fields.next() else { continue };
        for kv in fields {
            if let Some(val) = kv.strip_prefix("avg10=") {
                if let Ok(v) = val.parse::<f64>() {
                    match kind {
                        "some" => some = Some(v),
                        "full" => full = Some(v),
                        _ => {}
                    }
                }
            }
        }
    }
    (some, full)
}

fn read_proc_stat(path: &Path) -> Option<CpuTimes> {
    let raw = std::fs::read_to_string(path).ok()?;
    parse_proc_stat(&raw)
}

fn parse_proc_stat(raw: &str) -> Option<CpuTimes> {
    let line = raw.lines().find(|l| l.starts_with("cpu "))?;
    let mut nums = line
        .split_whitespace()
        .skip(1)
        .filter_map(|f| f.parse::<u64>().ok());
    let mut total = 0u64;
    let mut idle = 0u64;
    for (idx, v) in nums.by_ref().enumerate() {
        total = total.saturating_add(v);
        if idx == 3 || idx == 4 {
            // idle + iowait
            idle = idle.saturating_add(v);
        }
    }
    if total == 0 {
        None
    } else {
        Some(CpuTimes { total, idle })
    }
}

fn read_meminfo(path: &Path) -> Option<(u64, u64)> {
    let raw = std::fs::read_to_string(path).ok()?;
    parse_meminfo(&raw)
}

fn parse_meminfo(raw: &str) -> Option<(u64, u64)> {
    let mut total_kb = 0u64;
    let mut avail_kb = None;
    let mut free_kb = 0u64;
    let mut buffers_kb = 0u64;
    let mut cached_kb = 0u64;
    for line in raw.lines() {
        let mut parts = line.split_whitespace();
        let Some(key) = parts.next() else { continue };
        let Some(val) = parts.next().and_then(|v| v.parse::<u64>().ok()) else {
            continue;
        };
        match key {
            "MemTotal:" => total_kb = val,
            "MemAvailable:" => avail_kb = Some(val),
            "MemFree:" => free_kb = val,
            "Buffers:" => buffers_kb = val,
            "Cached:" => cached_kb = val,
            _ => {}
        }
    }
    if total_kb == 0 {
        return None;
    }
    let avail = avail_kb.unwrap_or_else(|| free_kb.saturating_add(buffers_kb).saturating_add(cached_kb));
    let used_kb = total_kb.saturating_sub(avail);
    Some((used_kb.saturating_mul(1024), total_kb.saturating_mul(1024)))
}

fn read_loadavg(path: &Path) -> Option<(f64, f64, f64)> {
    let raw = std::fs::read_to_string(path).ok()?;
    let mut fields = raw.split_whitespace();
    let l1 = fields.next()?.parse::<f64>().ok()?;
    let l5 = fields.next()?.parse::<f64>().ok()?;
    let l15 = fields.next()?.parse::<f64>().ok()?;
    Some((l1, l5, l15))
}

fn read_net_dev(path: &Path) -> Option<(u64, u64)> {
    let raw = std::fs::read_to_string(path).ok()?;
    parse_net_dev(&raw)
}

fn parse_net_dev(raw: &str) -> Option<(u64, u64)> {
    let mut rx_total = 0u64;
    let mut tx_total = 0u64;
    let mut seen = false;
    for line in raw.lines().skip(2) {
        let Some((iface, rest)) = line.split_once(':') else {
            continue;
        };
        let iface = iface.trim();
        if iface.is_empty() || iface == "lo" {
            continue;
        }
        let cols: Vec<u64> = rest
            .split_whitespace()
            .filter_map(|v| v.parse::<u64>().ok())
            .collect();
        if cols.len() >= 9 {
            rx_total = rx_total.saturating_add(cols[0]);
            tx_total = tx_total.saturating_add(cols[8]);
            seen = true;
        }
    }
    seen.then_some((rx_total, tx_total))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_proc_files() {
        let psi = "some avg10=1.25 avg60=0.50 avg300=0.10 total=123\nfull avg10=0.40 avg60=0.20 avg300=0.05 total=45\n";
        assert_eq!(parse_psi(psi), (Some(1.25), Some(0.40)));

        let stat = "cpu  100 20 30 400 50 0 0 0 0 0\ncpu0 50 10 15 200 25 0 0 0 0 0\n";
        let ct = parse_proc_stat(stat).unwrap();
        assert_eq!(ct.total, 600);
        assert_eq!(ct.idle, 450);

        let mem = "MemTotal:       16384 kB\nMemFree:         2048 kB\nMemAvailable:    6144 kB\n";
        assert_eq!(parse_meminfo(mem), Some((10240 * 1024, 16384 * 1024)));

        let net = "Inter-|   Receive\n face |bytes\n    lo: 100 1 0 0 0 0 0 0 100 1 0 0 0 0 0 0\n  eth0: 1000 1 0 0 0 0 0 0 2000 1 0 0 0 0 0 0\n";
        assert_eq!(parse_net_dev(net), Some((1000, 2000)));
    }

    #[test]
    fn the_soft_open_files_limit_is_read_from_the_limits_table() {
        let table = "Limit                     Soft Limit           Hard Limit           Units     \nMax cpu time              unlimited            unlimited            seconds   \nMax open files            1024                 524288               files     \n";
        assert_eq!(parse_open_files_limit(table), Some(1024));
        assert_eq!(parse_open_files_limit(&table.replace("1024 ", "unlimited ")), None);
        assert_eq!(parse_open_files_limit("Max cpu time unlimited unlimited seconds\n"), None);
    }

    #[test]
    fn the_fullest_instance_of_each_watched_process_is_the_one_reported() {
        let root = tempfile::tempdir().unwrap();
        let make = |pid: &str, comm: &str, soft: &str, fds: usize| {
            let dir = root.path().join(pid);
            std::fs::create_dir_all(dir.join("fd")).unwrap();
            std::fs::write(dir.join("comm"), format!("{comm}\n")).unwrap();
            std::fs::write(dir.join("limits"), format!("Max open files            {soft}                 524288               files     \n")).unwrap();
            for i in 0..fds {
                std::fs::write(dir.join("fd").join(i.to_string()), "").unwrap();
            }
        };
        make("101", "virtiofsd", "2000", 600);
        make("102", "virtiofsd", "2000", 1200);
        make("103", "hanzo-vm", "4000", 400);
        make("104", "bash", "2000", 1990);
        make("105", "hanzod", "unlimited", 50);
        // A process that takes a watched name with a limit of a few is not one of them.
        make("106", "virtiofsd", "4", 3);
        std::fs::create_dir_all(root.path().join("self")).unwrap();
        let got = open_files_utilization(root.path());
        assert_eq!(got.len(), 2, "{got:?}");
        assert!((got["virtiofsd"] - 0.6).abs() < 1e-9, "{got:?}");
        assert!((got["hanzo-vm"] - 0.1).abs() < 1e-9, "{got:?}");
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn the_descriptors_this_process_holds_are_counted_without_listing_them() {
        let held: Vec<_> = (0..16).map(|_| std::fs::File::open("/dev/null").unwrap()).collect();
        let counted = open_files(Path::new("/proc/self")).unwrap();
        // Other tests open and close files at the same time, so only a floor is exact.
        assert!(counted >= held.len() as u64, "{counted}");
        assert!(on_procfs(Path::new("/proc/self/fd")));
        assert!(!on_procfs(Path::new("/")));
    }
}
