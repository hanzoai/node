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

        let storage_mount = ["/var/lib/hanzo/storage", "/var/lib/rancher/k3s/storage"]
            .into_iter()
            .find(|p| Path::new(p).exists())
            .unwrap_or("/var/lib/hanzo");
        for mount in ["/", storage_mount] {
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

        // 7. Agent self-observability (maintains drop-in parity with existing alerts/dashboards)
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
}
