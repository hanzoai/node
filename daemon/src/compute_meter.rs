// Copyright (C) 2026, Hanzo AI, Inc. All rights reserved.
// SPDX-License-Identifier: BSD-3-Clause-Eco

//! Full local-cluster compute cost metering for CPU, GPU, RAM, disk I/O, and energy.
//!
//! Tracks actual resource consumption across `hanzod` cluster jobs (`tasks_worker` /
//! `research`) and local inference (`engine`), pricing every cycle via HIP-0310
//! [`MarketRateSchedule`] alongside estimated energy consumption (`kWh` and USD) on
//! self-owned cluster hardware (`isis`, `dgx`, `evo`, `ra`, workstations).

#![deny(warnings)]

use crate::hip0310_economics::{FairPayoutBreakdown, MarketRateSchedule, ResourceUsage};
use crate::tasks_worker::{gpu_backend, parse_memory_gb, HardwareInventory};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::{BTreeMap, HashMap};
use std::fs::{File, OpenOptions};
use std::io::{BufRead, BufReader, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

pub const COMPUTE_COST_SCHEMA_VERSION: &str = "hanzo-compute-cost/v1";
pub const DEFAULT_ELECTRICITY_USD_PER_KWH: f64 = 0.14;
pub const DEFAULT_AI_USD_PRICE: f64 = 1.0;
const MS_PER_HOUR: f64 = 3_600_000.0;
const BYTES_PER_GB: f64 = (1u64 << 30) as f64;
const BYTES_PER_TB: f64 = 1_000_000_000_000.0;

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct JobComputeHint {
    pub job_id: String,
    pub worker_id: String,
    pub device_id: String,
    pub benchmark: String,
    /// `"cluster_job"`, `"eval_job"`, `"research_bench"`, or `"local_inference"`.
    pub source: String,
    pub backend: String,
    pub is_gpu: bool,
    pub committed_vram_gb: f64,
    pub declared_cpus: f64,
    pub gpu_power_watts: f64,
    pub cpu_power_watts: f64,
    pub prompt_tokens: u64,
    pub completion_tokens: u64,
    pub cached_tokens: u64,
    pub effective_tok_s: f64,
    pub status: String,
    pub owner: String,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SampledResources {
    pub wall_ms: u64,
    pub cpu_user_ms: u64,
    pub cpu_sys_ms: u64,
    pub peak_ram_bytes: u64,
    pub disk_read_bytes: u64,
    pub disk_write_bytes: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ComputeCostRecord {
    pub schema_version: String,
    pub recorded_at_unix: u64,
    pub recorded_at: String,
    pub id: String,
    pub worker_id: String,
    pub device_id: String,
    pub hostname: String,
    pub os: String,
    pub arch: String,
    pub owner: String,
    pub benchmark: String,
    pub source: String,
    pub status: String,
    pub backend: String,
    pub is_gpu: bool,
    pub wall_ms: u64,
    pub cpu_user_ms: u64,
    pub cpu_sys_ms: u64,
    pub cpu_core_hours: f64,
    pub committed_vram_gb: f64,
    pub gpu_vram_gb_hours: f64,
    pub peak_ram_gb: f64,
    pub ram_gb_hours: f64,
    pub disk_io_bytes: u64,
    pub disk_io_tb: f64,
    pub prompt_tokens: u64,
    pub completion_tokens: u64,
    pub cached_tokens: u64,
    pub effective_tok_s: f64,
    pub estimated_kwh: f64,
    pub electricity_usd_per_kwh: f64,
    pub electricity_usd: f64,
    pub total_cost_usd: f64,
    pub market_cost: FairPayoutBreakdown,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct BucketTotals {
    pub records: u64,
    pub wall_hours: f64,
    pub cpu_core_hours: f64,
    pub gpu_vram_gb_hours: f64,
    pub ram_gb_hours: f64,
    pub disk_io_tb: f64,
    pub prompt_tokens: u64,
    pub completion_tokens: u64,
    pub cached_tokens: u64,
    pub estimated_kwh: f64,
    pub electricity_usd: f64,
    pub gpu_usd: f64,
    pub cpu_usd: f64,
    pub npu_usd: f64,
    pub ram_usd: f64,
    pub disk_io_usd: f64,
    pub bandwidth_usd: f64,
    pub total_cost_usd: f64,
    pub ai_micro_units: u64,
}

impl BucketTotals {
    fn add(&mut self, r: &ComputeCostRecord) {
        self.records += 1;
        self.wall_hours += (r.wall_ms as f64) / MS_PER_HOUR;
        self.cpu_core_hours += r.cpu_core_hours;
        self.gpu_vram_gb_hours += r.gpu_vram_gb_hours;
        self.ram_gb_hours += r.ram_gb_hours;
        self.disk_io_tb += r.disk_io_tb;
        self.prompt_tokens = self.prompt_tokens.saturating_add(r.prompt_tokens);
        self.completion_tokens = self.completion_tokens.saturating_add(r.completion_tokens);
        self.cached_tokens = self.cached_tokens.saturating_add(r.cached_tokens);
        self.estimated_kwh += r.estimated_kwh;
        self.electricity_usd += r.electricity_usd;
        self.gpu_usd += r.market_cost.gpu_usd;
        self.cpu_usd += r.market_cost.cpu_usd;
        self.npu_usd += r.market_cost.npu_usd;
        self.ram_usd += r.market_cost.ram_usd;
        self.disk_io_usd += r.market_cost.disk_io_usd;
        self.bandwidth_usd += r.market_cost.bandwidth_usd;
        self.total_cost_usd += r.total_cost_usd;
        self.ai_micro_units = self
            .ai_micro_units
            .saturating_add(r.market_cost.ai_micro_units);
    }

    fn round_fields(&mut self) {
        self.wall_hours = round6(self.wall_hours);
        self.cpu_core_hours = round6(self.cpu_core_hours);
        self.gpu_vram_gb_hours = round6(self.gpu_vram_gb_hours);
        self.ram_gb_hours = round6(self.ram_gb_hours);
        self.disk_io_tb = round6(self.disk_io_tb);
        self.estimated_kwh = round6(self.estimated_kwh);
        self.electricity_usd = round6(self.electricity_usd);
        self.gpu_usd = round6(self.gpu_usd);
        self.cpu_usd = round6(self.cpu_usd);
        self.npu_usd = round6(self.npu_usd);
        self.ram_usd = round6(self.ram_usd);
        self.disk_io_usd = round6(self.disk_io_usd);
        self.bandwidth_usd = round6(self.bandwidth_usd);
        self.total_cost_usd = round6(self.total_cost_usd);
    }
}

fn round6(x: f64) -> f64 {
    if !x.is_finite() {
        0.0
    } else {
        (x * 1_000_000.0).round() / 1_000_000.0
    }
}

fn now_unix() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn format_utc(secs: u64) -> String {
    let days = (secs / 86_400) as i64;
    let rem = secs % 86_400;
    let hour = rem / 3_600;
    let min = (rem % 3_600) / 60;
    let sec = rem % 60;
    // Howard Hinnant's civil-from-days algorithm in pure integer arithmetic.
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let y = (yoe as i64) + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = y + if m <= 2 { 1 } else { 0 };
    format!("{year:04}-{m:02}-{d:02}T{hour:02}:{min:02}:{sec:02}Z")
}

/// Calibrate active CPU/GPU power profile (Watts) from hardware inventory or env overrides.
pub fn infer_power_watts(hw: &HardwareInventory, backend: &str) -> (f64, f64) {
    let env_gpu = std::env::var("HANZO_GPU_POWER_WATTS")
        .ok()
        .and_then(|s| s.trim().parse::<f64>().ok())
        .filter(|v| v.is_finite() && *v > 0.0);
    let env_cpu = std::env::var("HANZO_CPU_POWER_WATTS")
        .ok()
        .and_then(|s| s.trim().parse::<f64>().ok())
        .filter(|v| v.is_finite() && *v > 0.0);

    let cpu_watts = env_cpu.unwrap_or_else(|| {
        let model = hw.cpu_model.to_ascii_lowercase();
        if model.contains("apple") {
            ((hw.cpus as f64) * 2.2).clamp(15.0, 48.0)
        } else {
            ((hw.cpus as f64) * 3.5).clamp(20.0, 180.0)
        }
    });

    let gpu_watts = env_gpu.unwrap_or_else(|| {
        let upper = backend.trim().to_ascii_uppercase();
        let gpu_name = hw
            .gpus
            .first()
            .map(|g| g.name.to_ascii_lowercase())
            .unwrap_or_default();
        if upper == "CUDA" {
            if gpu_name.contains("gb10") || gpu_name.contains("grace") {
                220.0
            } else if gpu_name.contains("h100") || gpu_name.contains("h200") || gpu_name.contains("b200") {
                550.0
            } else {
                300.0
            }
        } else if upper == "ROCM" {
            115.0
        } else if upper == "METAL" {
            if gpu_name.contains("m4 max") || gpu_name.contains("ultra") {
                80.0
            } else if gpu_name.contains("max") {
                58.0
            } else {
                35.0
            }
        } else if upper == "VULKAN" {
            120.0
        } else {
            0.0
        }
    });

    (cpu_watts, gpu_watts)
}

pub fn default_hint_for_host(
    hw: &HardwareInventory,
    backend_override: Option<&str>,
    memory_gb_override: Option<f64>,
) -> JobComputeHint {
    let backend = backend_override
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_ascii_uppercase)
        .unwrap_or_else(|| {
            hw.gpus
                .first()
                .map(|g| gpu_backend(g, &hw.backends).to_string())
                .unwrap_or_else(|| "CPU".to_string())
        });
    let is_gpu = backend != "CPU" && backend != "UNKNOWN" && !hw.gpus.is_empty();
    let vram_gb = if is_gpu {
        memory_gb_override.filter(|v| *v > 0.0).unwrap_or_else(|| {
            let detected = hw
                .gpus
                .first()
                .map(|g| parse_memory_gb(&g.memory_total, g.unified, hw.memory_bytes) as f64)
                .unwrap_or(0.0);
            if detected > 0.0 {
                detected
            } else {
                ((hw.memory_bytes >> 30) as f64).max(8.0) * 0.5
            }
        })
    } else {
        0.0
    };
    let (cpu_power_watts, gpu_power_watts) = infer_power_watts(hw, &backend);
    JobComputeHint {
        backend,
        is_gpu,
        committed_vram_gb: vram_gb,
        declared_cpus: hw.cpus.max(1) as f64,
        cpu_power_watts,
        gpu_power_watts,
        ..Default::default()
    }
}

/// Build a [`ComputeCostRecord`] using HIP-0310 7-resource fair-market pricing and estimated kWh.
pub fn price_compute(
    hw: &HardwareInventory,
    hint: &JobComputeHint,
    sampled: &SampledResources,
    schedule: &MarketRateSchedule,
) -> ComputeCostRecord {
    let active_hours = (sampled.wall_ms as f64) / MS_PER_HOUR;
    let cpu_total_ms = sampled.cpu_user_ms.saturating_add(sampled.cpu_sys_ms);
    let cpu_core_hours = (cpu_total_ms as f64) / MS_PER_HOUR;
    let effective_cpu_cores = if active_hours > 0.0 {
        if cpu_core_hours > 0.0 {
            cpu_core_hours / active_hours
        } else {
            hint.declared_cpus.max(0.0)
        }
    } else {
        0.0
    };

    let peak_ram_gb = (sampled.peak_ram_bytes as f64) / BYTES_PER_GB;
    let committed_ram_gb = if peak_ram_gb > 0.0 {
        peak_ram_gb
    } else if hint.committed_vram_gb > 0.0 {
        hint.committed_vram_gb
    } else {
        0.0
    };
    let committed_vram_gb = if hint.is_gpu {
        if hint.committed_vram_gb > 0.0 {
            hint.committed_vram_gb
        } else {
            committed_ram_gb.max(1.0)
        }
    } else {
        0.0
    };

    let disk_io_bytes = sampled
        .disk_read_bytes
        .saturating_add(sampled.disk_write_bytes);
    let disk_io_tb = (disk_io_bytes as f64) / BYTES_PER_TB;
    let effective_tok_s = if hint.effective_tok_s.is_finite() && hint.effective_tok_s > 0.0 {
        hint.effective_tok_s
    } else {
        schedule.gpu_ref_tok_s
    };

    let usage = ResourceUsage {
        active_hours,
        committed_vram_gb,
        effective_tok_s,
        committed_cpu_cores: effective_cpu_cores,
        npu_devices: 0.0,
        committed_ram_gb,
        allocated_storage_gb: 0.0,
        disk_io_tb,
        egress_gb: 0.0,
        max_upload_mbps: 0.0,
    };

    let ai_usd_price = std::env::var("HANZO_AI_USD_PRICE")
        .ok()
        .and_then(|s| s.trim().parse::<f64>().ok())
        .filter(|v| v.is_finite() && *v > 0.0)
        .unwrap_or(DEFAULT_AI_USD_PRICE);
    let market_cost = schedule.compute_fair_payout(&usage, true, ai_usd_price);

    let electricity_rate = std::env::var("HANZO_ELECTRICITY_USD_PER_KWH")
        .ok()
        .and_then(|s| s.trim().parse::<f64>().ok())
        .filter(|v| v.is_finite() && *v >= 0.0)
        .unwrap_or(DEFAULT_ELECTRICITY_USD_PER_KWH);

    let cpu_duty = if hw.cpus > 0 && active_hours > 0.0 {
        (cpu_core_hours / (active_hours * (hw.cpus as f64))).clamp(0.05, 1.0)
    } else {
        0.0
    };
    let gpu_power = if hint.is_gpu {
        if hint.gpu_power_watts > 0.0 {
            hint.gpu_power_watts
        } else {
            infer_power_watts(hw, &hint.backend).1
        }
    } else {
        0.0
    };
    let cpu_power = if hint.cpu_power_watts > 0.0 {
        hint.cpu_power_watts
    } else {
        infer_power_watts(hw, &hint.backend).0
    };
    let estimated_kwh = ((cpu_power * cpu_duty + gpu_power * 0.75) * active_hours) / 1_000.0;
    let electricity_usd = estimated_kwh * electricity_rate;

    let ts = now_unix();
    let backend = if hint.backend.trim().is_empty() {
        if hint.is_gpu { "GPU" } else { "CPU" }.to_string()
    } else {
        hint.backend.clone()
    };

    ComputeCostRecord {
        schema_version: COMPUTE_COST_SCHEMA_VERSION.to_string(),
        recorded_at_unix: ts,
        recorded_at: format_utc(ts),
        id: hint.job_id.clone(),
        worker_id: hint.worker_id.clone(),
        device_id: hint.device_id.clone(),
        hostname: hw.hostname.clone(),
        os: hw.os.clone(),
        arch: hw.arch.clone(),
        owner: hint.owner.clone(),
        benchmark: hint.benchmark.clone(),
        source: if hint.source.trim().is_empty() {
            "cluster_job".to_string()
        } else {
            hint.source.clone()
        },
        status: hint.status.clone(),
        backend,
        is_gpu: hint.is_gpu,
        wall_ms: sampled.wall_ms,
        cpu_user_ms: sampled.cpu_user_ms,
        cpu_sys_ms: sampled.cpu_sys_ms,
        cpu_core_hours: round6(cpu_core_hours),
        committed_vram_gb: round6(committed_vram_gb),
        gpu_vram_gb_hours: round6(committed_vram_gb * active_hours),
        peak_ram_gb: round6(committed_ram_gb),
        ram_gb_hours: round6(committed_ram_gb * active_hours),
        disk_io_bytes,
        disk_io_tb: round6(disk_io_tb),
        prompt_tokens: hint.prompt_tokens,
        completion_tokens: hint.completion_tokens,
        cached_tokens: hint.cached_tokens,
        effective_tok_s: round6(effective_tok_s),
        estimated_kwh: round6(estimated_kwh),
        electricity_usd_per_kwh: electricity_rate,
        electricity_usd: round6(electricity_usd),
        total_cost_usd: round6(market_cost.raw_total_usd),
        market_cost,
    }
}

#[derive(Debug, Clone, Default)]
struct PidCounters {
    user_ms: u64,
    sys_ms: u64,
    read_bytes: u64,
    write_bytes: u64,
}

#[derive(Debug, Default)]
struct SamplerState {
    per_pid: HashMap<i32, PidCounters>,
    peak_ram_bytes: u64,
}

impl SamplerState {
    fn snapshot_totals(&self, wall_ms: u64) -> SampledResources {
        let mut cpu_user_ms = 0u64;
        let mut cpu_sys_ms = 0u64;
        let mut disk_read_bytes = 0u64;
        let mut disk_write_bytes = 0u64;
        for c in self.per_pid.values() {
            cpu_user_ms = cpu_user_ms.saturating_add(c.user_ms);
            cpu_sys_ms = cpu_sys_ms.saturating_add(c.sys_ms);
            disk_read_bytes = disk_read_bytes.saturating_add(c.read_bytes);
            disk_write_bytes = disk_write_bytes.saturating_add(c.write_bytes);
        }
        SampledResources {
            wall_ms,
            cpu_user_ms,
            cpu_sys_ms,
            peak_ram_bytes: self.peak_ram_bytes,
            disk_read_bytes,
            disk_write_bytes,
        }
    }
}

/// Asynchronous process-group resource sampler that tracks CPU user/sys ms, peak memory,
/// and disk I/O across descendant processes even when short-lived workers exit mid-run.
pub struct ProcessGroupSampler {
    pgid: Option<u32>,
    stop: Arc<AtomicBool>,
    state: Arc<Mutex<SamplerState>>,
    handle: Option<tokio::task::JoinHandle<()>>,
}

impl ProcessGroupSampler {
    pub fn start(pgid: Option<u32>) -> Self {
        let stop = Arc::new(AtomicBool::new(false));
        let state = Arc::new(Mutex::new(SamplerState::default()));
        let handle = pgid.filter(|p| *p > 0).map(|pg| {
            let stop_c = Arc::clone(&stop);
            let state_c = Arc::clone(&state);
            tokio::spawn(async move {
                while !stop_c.load(Ordering::Relaxed) {
                    {
                        let mut guard = state_c.lock().unwrap();
                        poll_process_group(pg, &mut guard);
                    }
                    tokio::time::sleep(Duration::from_millis(200)).await;
                }
            })
        });
        Self {
            pgid,
            stop,
            state,
            handle,
        }
    }

    /// Capture a final sample right before signaling teardown so short-lived processes are recorded.
    pub fn sample_now(&self) {
        if let Some(pg) = self.pgid.filter(|p| *p > 0) {
            let mut guard = self.state.lock().unwrap();
            poll_process_group(pg, &mut guard);
        }
    }

    pub async fn finish(mut self, wall_ms: u64) -> SampledResources {
        self.stop.store(true, Ordering::Relaxed);
        if let Some(h) = self.handle.take() {
            h.abort();
            let _ = h.await;
        }
        self.sample_now();
        let guard = self.state.lock().unwrap();
        guard.snapshot_totals(wall_ms)
    }
}

impl Drop for ProcessGroupSampler {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        if let Some(h) = self.handle.take() {
            h.abort();
        }
    }
}

#[cfg(target_os = "macos")]
fn mach_ns_scale() -> (u64, u64) {
    static SCALE: OnceLock<(u64, u64)> = OnceLock::new();
    *SCALE.get_or_init(|| {
        #[repr(C)]
        struct MachTimebaseInfo {
            numer: u32,
            denom: u32,
        }
        extern "C" {
            fn mach_timebase_info(info: *mut MachTimebaseInfo) -> i32;
        }
        let mut info = MachTimebaseInfo { numer: 1, denom: 1 };
        let rc = unsafe { mach_timebase_info(&mut info) };
        if rc == 0 && info.denom > 0 && info.numer > 0 {
            (u64::from(info.numer), u64::from(info.denom))
        } else {
            (1, 1)
        }
    })
}

#[cfg(target_os = "macos")]
fn poll_process_group(pgid: u32, state: &mut SamplerState) {
    // From <sys/proc_info.h>: #define PROC_PGRP_ONLY 2
    const PROC_PGRP_ONLY: u32 = 2;
    let mut pids = [0i32; 512];
    let buf_bytes = std::mem::size_of_val(&pids) as libc::c_int;
    let ret = unsafe {
        libc::proc_listpids(
            PROC_PGRP_ONLY,
            pgid,
            pids.as_mut_ptr().cast::<libc::c_void>(),
            buf_bytes,
        )
    };
    if ret <= 0 {
        return;
    }
    let count = ((ret as usize) / std::mem::size_of::<libc::c_int>()).min(pids.len());
    let (numer, denom) = mach_ns_scale();
    let mut live_ram = 0u64;
    for &pid in &pids[..count] {
        if pid <= 0 {
            continue;
        }
        let mut ri: libc::rusage_info_v4 = unsafe { std::mem::zeroed() };
        let rc = unsafe {
            libc::proc_pid_rusage(
                pid,
                libc::RUSAGE_INFO_V4,
                (&mut ri as *mut libc::rusage_info_v4).cast::<libc::rusage_info_t>(),
            )
        };
        if rc != 0 {
            continue;
        }
        let user_ms = (ri.ri_user_time.saturating_mul(numer) / denom) / 1_000_000;
        let sys_ms = (ri.ri_system_time.saturating_mul(numer) / denom) / 1_000_000;
        let ram = ri.ri_phys_footprint.max(ri.ri_resident_size);
        live_ram = live_ram.saturating_add(ram);
        let entry = state.per_pid.entry(pid).or_default();
        entry.user_ms = entry.user_ms.max(user_ms);
        entry.sys_ms = entry.sys_ms.max(sys_ms);
        entry.read_bytes = entry.read_bytes.max(ri.ri_diskio_bytesread);
        entry.write_bytes = entry.write_bytes.max(ri.ri_diskio_byteswritten);
    }
    state.peak_ram_bytes = state.peak_ram_bytes.max(live_ram);
}

#[cfg(target_os = "linux")]
fn poll_process_group(pgid: u32, state: &mut SamplerState) {
    let clk_tck = unsafe { libc::sysconf(libc::_SC_CLK_TCK) };
    let hz = if clk_tck > 0 { clk_tck as u64 } else { 100 };
    let Ok(entries) = std::fs::read_dir("/proc") else {
        return;
    };
    let mut live_ram = 0u64;
    for entry in entries.flatten() {
        let name = entry.file_name();
        let pid_str = name.to_string_lossy();
        let Ok(pid) = pid_str.parse::<i32>() else {
            continue;
        };
        if pid <= 0 {
            continue;
        }
        let Ok(stat) = std::fs::read_to_string(entry.path().join("stat")) else {
            continue;
        };
        let Some(rparen) = stat.rfind(')') else {
            continue;
        };
        let fields: Vec<&str> = stat[rparen + 1..].split_whitespace().collect();
        // After ')': [0]=state, [1]=ppid, [2]=pgrp, [11]=utime, [12]=stime, [21]=rss_pages
        if fields.len() <= 21 {
            continue;
        }
        let pgrp_ok = fields[2].parse::<u32>().ok() == Some(pgid);
        if !pgrp_ok && pid as u32 != pgid {
            continue;
        }
        let utime = fields[11].parse::<u64>().unwrap_or(0);
        let stime = fields[12].parse::<u64>().unwrap_or(0);
        let user_ms = (utime.saturating_mul(1_000)) / hz;
        let sys_ms = (stime.saturating_mul(1_000)) / hz;
        let rss_pages = fields[21].parse::<u64>().unwrap_or(0);
        let page_size = unsafe { libc::sysconf(libc::_SC_PAGESIZE) }.max(4096) as u64;
        live_ram = live_ram.saturating_add(rss_pages.saturating_mul(page_size));

        let mut read_b = 0u64;
        let mut write_b = 0u64;
        if let Ok(io_txt) = std::fs::read_to_string(entry.path().join("io")) {
            for line in io_txt.lines() {
                if let Some(v) = line.strip_prefix("read_bytes:") {
                    read_b = v.trim().parse().unwrap_or(0);
                } else if let Some(v) = line.strip_prefix("write_bytes:") {
                    write_b = v.trim().parse().unwrap_or(0);
                }
            }
        }
        let rec = state.per_pid.entry(pid).or_default();
        rec.user_ms = rec.user_ms.max(user_ms);
        rec.sys_ms = rec.sys_ms.max(sys_ms);
        rec.read_bytes = rec.read_bytes.max(read_b);
        rec.write_bytes = rec.write_bytes.max(write_b);
    }
    state.peak_ram_bytes = state.peak_ram_bytes.max(live_ram);
}

#[cfg(not(any(target_os = "macos", target_os = "linux")))]
fn poll_process_group(_pgid: u32, _state: &mut SamplerState) {}

/// Append-only per-node compute cost log (`<data_dir>/compute-cost.jsonl`).
pub struct ComputeMeterStore {
    path: PathBuf,
    lock: Mutex<()>,
}

impl ComputeMeterStore {
    pub fn open_default() -> Self {
        Self::open(crate::paths::data().join("compute-cost.jsonl"))
    }

    pub fn open(path: PathBuf) -> Self {
        Self {
            path,
            lock: Mutex::new(()),
        }
    }

    #[allow(dead_code)]
    pub fn path(&self) -> &Path {
        &self.path
    }

    pub fn record(&self, rec: &ComputeCostRecord) -> std::io::Result<()> {
        let _guard = self.lock.lock().unwrap();
        if let Some(parent) = self.path.parent().filter(|p| !p.as_os_str().is_empty()) {
            std::fs::create_dir_all(parent)?;
        }
        let mut opts = OpenOptions::new();
        opts.create(true).append(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        let mut f = opts.open(&self.path)?;
        let line = serde_json::to_string(rec).map_err(std::io::Error::other)?;
        writeln!(f, "{line}")?;
        f.sync_all()
    }

    pub fn summary(&self, window: &str, limit: usize) -> std::io::Result<Value> {
        let _guard = self.lock.lock().unwrap();
        let now = now_unix();
        let cutoff = match window.trim().to_ascii_lowercase().as_str() {
            "1h" => Some(now.saturating_sub(3_600)),
            "24h" | "1d" => Some(now.saturating_sub(86_400)),
            "7d" => Some(now.saturating_sub(7 * 86_400)),
            "30d" => Some(now.saturating_sub(30 * 86_400)),
            _ => None,
        };
        let mut records: Vec<ComputeCostRecord> = Vec::new();
        if self.path.is_file() {
            let f = File::open(&self.path)?;
            for line in BufReader::new(f).lines().map_while(Result::ok) {
                let trimmed = line.trim();
                if trimmed.is_empty() {
                    continue;
                }
                if let Ok(rec) = serde_json::from_str::<ComputeCostRecord>(trimmed) {
                    if cutoff.is_none_or(|min_ts| rec.recorded_at_unix >= min_ts) {
                        records.push(rec);
                    }
                }
            }
        }

        let mut total = BucketTotals::default();
        let mut by_source: BTreeMap<String, BucketTotals> = BTreeMap::new();
        let mut by_backend: BTreeMap<String, BucketTotals> = BTreeMap::new();
        let mut by_worker: BTreeMap<String, BucketTotals> = BTreeMap::new();

        for r in &records {
            total.add(r);
            by_source.entry(r.source.clone()).or_default().add(r);
            by_backend.entry(r.backend.clone()).or_default().add(r);
            let w = if r.worker_id.is_empty() {
                r.hostname.clone()
            } else {
                r.worker_id.clone()
            };
            by_worker.entry(w).or_default().add(r);
        }
        total.round_fields();
        for b in by_source.values_mut() {
            b.round_fields();
        }
        for b in by_backend.values_mut() {
            b.round_fields();
        }
        for b in by_worker.values_mut() {
            b.round_fields();
        }

        let keep = limit.clamp(1, 500);
        let start = records.len().saturating_sub(keep);
        let recent: Vec<&ComputeCostRecord> = records[start..].iter().rev().collect();
        let schedule = MarketRateSchedule::default();

        Ok(json!({
            "schema_version": COMPUTE_COST_SCHEMA_VERSION,
            "hostname": host_hardware().hostname,
            "window": window,
            "cutoff_unix": cutoff,
            "ledger_path": self.path.display().to_string(),
            "schedule": schedule,
            "totals": total,
            "by_source": by_source,
            "by_backend": by_backend,
            "by_worker": by_worker,
            "recent": recent,
        }))
    }
}

pub fn shared_store() -> &'static ComputeMeterStore {
    static STORE: OnceLock<ComputeMeterStore> = OnceLock::new();
    STORE.get_or_init(ComputeMeterStore::open_default)
}

/// Process-wide cached hardware inventory so per-job and per-request metering never
/// re-runs slow subprocess probes (`system_profiler` / `nvidia-smi`).
pub fn host_hardware() -> &'static HardwareInventory {
    static HW: OnceLock<HardwareInventory> = OnceLock::new();
    HW.get_or_init(crate::tasks_worker::detect_hardware)
}

/// Extract a query parameter value from a raw HTTP request target (`/path?window=24h&limit=10`).
pub fn query_param<'a>(target: &'a str, key: &str) -> Option<&'a str> {
    let (_, query) = target.split_once('?')?;
    for pair in query.split('&') {
        if let Some((k, v)) = pair.split_once('=') {
            if k == key && !v.is_empty() {
                return Some(v);
            }
        }
    }
    None
}

/// Price and persist a single direct local inference call served by `hanzod`'s Engine proxy.
pub fn record_local_inference(
    store: &ComputeMeterStore,
    who: &str,
    model: &str,
    wall_ms: u64,
    prompt_tokens: u64,
    completion_tokens: u64,
    cached_tokens: u64,
    committed_vram_gb: f64,
) -> std::io::Result<ComputeCostRecord> {
    let hw = host_hardware();
    let mut hint = default_hint_for_host(hw, None, (committed_vram_gb > 0.0).then_some(committed_vram_gb));
    hint.job_id = format!("inf_{}_{}", now_unix(), wall_ms);
    hint.worker_id = hw.hostname.clone();
    hint.benchmark = if model.trim().is_empty() {
        "local_inference".to_string()
    } else {
        model.trim().to_string()
    };
    hint.source = "local_inference".to_string();
    hint.status = "complete".to_string();
    hint.owner = who.to_string();
    hint.prompt_tokens = prompt_tokens;
    hint.completion_tokens = completion_tokens;
    hint.cached_tokens = cached_tokens;
    if wall_ms > 0 && completion_tokens > 0 {
        hint.effective_tok_s = (completion_tokens as f64) / ((wall_ms as f64) / 1000.0);
    }
    let sampled = SampledResources {
        wall_ms: wall_ms.max(1),
        cpu_user_ms: wall_ms.max(1),
        cpu_sys_ms: 0,
        peak_ram_bytes: ((hint.committed_vram_gb.max(1.0)) * BYTES_PER_GB) as u64,
        disk_read_bytes: 0,
        disk_write_bytes: 0,
    };
    let rec = price_compute(hw, &hint, &sampled, &MarketRateSchedule::default());
    store.record(&rec)?;
    Ok(rec)
}

/// CLI entry point for `hanzod compute-cost [--window 24h|7d|30d|all] [--limit N] [--json]`.
pub fn run_cli(args: &[String]) -> i32 {
    let mut window = "all".to_string();
    let mut limit: usize = 25;
    let mut json_out = false;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--window" if i + 1 < args.len() => {
                window = args[i + 1].clone();
                i += 2;
            }
            "--limit" if i + 1 < args.len() => {
                limit = args[i + 1].parse().unwrap_or(25);
                i += 2;
            }
            "--json" => {
                json_out = true;
                i += 1;
            }
            _ => i += 1,
        }
    }
    let summary = match shared_store().summary(&window, limit) {
        Ok(v) => v,
        Err(e) => {
            eprintln!("hanzod compute-cost: {e}");
            return 1;
        }
    };
    if json_out {
        println!("{}", serde_json::to_string_pretty(&summary).unwrap_or_default());
        return 0;
    }
    let t = &summary["totals"];
    println!(
        "Local Cluster Compute Cost (window={window}, ledger={})",
        summary["ledger_path"].as_str().unwrap_or("")
    );
    println!(
        "  Records:          {} (wall {:.4} h)",
        t["records"], t["wall_hours"].as_f64().unwrap_or(0.0)
    );
    println!(
        "  CPU / GPU / RAM:  {:.4} core-h (${:.4}) · {:.4} VRAM-GB-h (${:.4}) · {:.4} RAM-GB-h (${:.4})",
        t["cpu_core_hours"].as_f64().unwrap_or(0.0),
        t["cpu_usd"].as_f64().unwrap_or(0.0),
        t["gpu_vram_gb_hours"].as_f64().unwrap_or(0.0),
        t["gpu_usd"].as_f64().unwrap_or(0.0),
        t["ram_gb_hours"].as_f64().unwrap_or(0.0),
        t["ram_usd"].as_f64().unwrap_or(0.0),
    );
    println!(
        "  Disk I/O / Toks:  {:.6} TB (${:.4}) · in={} out={} cached={}",
        t["disk_io_tb"].as_f64().unwrap_or(0.0),
        t["disk_io_usd"].as_f64().unwrap_or(0.0),
        t["prompt_tokens"],
        t["completion_tokens"],
        t["cached_tokens"],
    );
    println!(
        "  Energy (est):     {:.6} kWh (${:.4} @ elec) | HIP-0310 Market Eq: ${:.4}",
        t["estimated_kwh"].as_f64().unwrap_or(0.0),
        t["electricity_usd"].as_f64().unwrap_or(0.0),
        t["total_cost_usd"].as_f64().unwrap_or(0.0),
    );
    0
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tasks_worker::GpuInventory;

    fn sample_hw(backend: &str) -> HardwareInventory {
        HardwareInventory {
            hostname: "isis".into(),
            os: "darwin".into(),
            arch: "arm64".into(),
            cpus: 16,
            cpu_model: "Apple M4 Max".into(),
            memory_bytes: 128 * (1u64 << 30),
            cuda: String::new(),
            driver: String::new(),
            rocm: String::new(),
            gpus: vec![GpuInventory {
                name: "Apple M4 Max".into(),
                memory_total: "128 GiB".into(),
                arch: backend.to_ascii_lowercase(),
                unified: true,
                uuid: String::new(),
            }],
            backends: vec![backend.to_string()],
        }
    }

    #[test]
    fn prices_cpu_gpu_ram_disk_and_kwh_for_local_hardware() {
        let hw = sample_hw("METAL");
        let mut hint = default_hint_for_host(&hw, Some("METAL"), Some(64.0));
        hint.job_id = "job-test-1".into();
        hint.worker_id = "isis".into();
        hint.source = "cluster_job".into();
        hint.benchmark = "zen1.distill".into();
        hint.status = "complete".into();

        let sampled = SampledResources {
            wall_ms: 1_800_000, // 0.5h
            cpu_user_ms: 5_400_000, // 1.5 core-hours
            cpu_sys_ms: 1_800_000,  // 0.5 core-hours => 2.0 core-hours total
            peak_ram_bytes: 40 * (1u64 << 30),
            disk_read_bytes: 500_000_000_000,
            disk_write_bytes: 500_000_000_000, // 1.0 TB
        };
        let rec = price_compute(&hw, &hint, &sampled, &MarketRateSchedule::default());
        assert!((rec.cpu_core_hours - 2.0).abs() < 1e-6);
        // 2.0 core-hr * $0.012/core-hr = $0.024
        assert!((rec.market_cost.cpu_usd - 0.024).abs() < 1e-6);
        // 64 GB * 0.5 hr * $0.025 = $0.80
        assert!((rec.market_cost.gpu_usd - 0.80).abs() < 1e-6);
        // 40 GB * 0.5 hr * $0.0025 = $0.05
        assert!((rec.market_cost.ram_usd - 0.05).abs() < 1e-6);
        // 1.0 TB * $0.050 = $0.05
        assert!((rec.market_cost.disk_io_usd - 0.05).abs() < 1e-6);
        assert!(rec.estimated_kwh > 0.0 && rec.electricity_usd > 0.0);
        assert!((rec.total_cost_usd - 0.924).abs() < 1e-5);
    }

    #[test]
    fn store_persists_and_aggregates_by_source_backend_and_window() {
        let dir = tempfile::tempdir().unwrap();
        let store = ComputeMeterStore::open(dir.path().join("compute-cost.jsonl"));
        let hw = sample_hw("METAL");
        let mut h1 = default_hint_for_host(&hw, Some("METAL"), Some(32.0));
        h1.job_id = "j1".into();
        h1.source = "cluster_job".into();
        let r1 = price_compute(
            &hw,
            &h1,
            &SampledResources {
                wall_ms: 3_600_000,
                cpu_user_ms: 3_600_000,
                cpu_sys_ms: 0,
                peak_ram_bytes: 16 * (1u64 << 30),
                disk_read_bytes: 0,
                disk_write_bytes: 0,
            },
            &MarketRateSchedule::default(),
        );
        let mut h2 = default_hint_for_host(&hw, Some("CPU"), None);
        h2.job_id = "j2".into();
        h2.source = "local_inference".into();
        let r2 = price_compute(
            &hw,
            &h2,
            &SampledResources {
                wall_ms: 3_600_000,
                cpu_user_ms: 7_200_000,
                cpu_sys_ms: 0,
                peak_ram_bytes: 8 * (1u64 << 30),
                disk_read_bytes: 0,
                disk_write_bytes: 0,
            },
            &MarketRateSchedule::default(),
        );
        store.record(&r1).unwrap();
        store.record(&r2).unwrap();

        let sum = store.summary("24h", 10).unwrap();
        assert_eq!(sum["totals"]["records"], 2);
        assert_eq!(sum["by_source"]["cluster_job"]["records"], 1);
        assert_eq!(sum["by_source"]["local_inference"]["records"], 1);
        assert_eq!(sum["by_backend"]["METAL"]["records"], 1);
        assert_eq!(sum["by_backend"]["CPU"]["records"], 1);
        assert!(sum["totals"]["total_cost_usd"].as_f64().unwrap() > 0.8);
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn process_group_sampler_captures_real_cpu_and_memory() {
        let mut cmd = crate::proc::bg_tokio_cmd("sh");
        cmd.arg("-c")
            .arg("i=0; while [ $i -lt 25000 ]; do i=$((i + 1)); done");
        let child = cmd.spawn().unwrap();
        let pgid = child.id();
        let sampler = ProcessGroupSampler::start(pgid);
        let _ = child.wait_with_output().await.unwrap();
        let res = sampler.finish(200).await;
        assert!(res.wall_ms == 200);
        // Should observe either CPU ticks or resident RAM on live Unix child process.
        assert!(res.cpu_user_ms + res.cpu_sys_ms > 0 || res.peak_ram_bytes > 0);
    }
}
