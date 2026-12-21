// Copyright (C) 2026, Hanzo AI, Inc. All rights reserved.
// SPDX-License-Identifier: BSD-3-Clause-Eco

//! Hardware & host environment discovery for `hanzod`'s linked-machine worker
//! and `/v1/machines` registration/heartbeat payloads.
//!
//! Enumerates 0..N GPUs attached to the host (NVIDIA CUDA via `nvidia-smi`,
//! AMD ROCm via `rocm-smi` / `/sys/class/drm` / `rocminfo`, Apple Metal via
//! `system_profiler SPDisplaysDataType`, and Vulkan via `vulkaninfo --summary`).
//! Zero-GPU hosts cleanly report `gpus: []`, `gpu_count: 0`, `total_vram_mb: 0`,
//! and `backends: ["CPU"]`.

use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

#[derive(Debug, Clone, Serialize, Deserialize, Default, PartialEq, Eq)]
pub struct GpuInventory {
    #[serde(default)]
    pub index: usize,
    #[serde(skip_serializing_if = "String::is_empty", default)]
    pub vendor: String,
    pub name: String,
    #[serde(default)]
    pub memory_total_mb: u64,
    #[serde(default)]
    pub memory_free_mb: u64,
    #[serde(
        rename = "memoryTotal",
        skip_serializing_if = "String::is_empty",
        default
    )]
    pub memory_total: String,
    #[serde(skip_serializing_if = "String::is_empty", default)]
    pub arch: String,
    #[serde(default)]
    pub unified: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HardwareInventory {
    pub hostname: String,
    pub os: String,
    pub arch: String,
    pub cpus: usize,
    pub cpu_model: String,
    pub memory_bytes: u64,
    pub cuda: String,
    pub driver: String,
    pub rocm: String,
    pub gpus: Vec<GpuInventory>,
    #[serde(default)]
    pub gpu_count: usize,
    #[serde(default)]
    pub total_vram_mb: u64,
    #[serde(default)]
    pub free_vram_mb: u64,
    pub backends: Vec<String>,
}

impl HardwareInventory {
    /// Total number of physical GPUs attached to this host.
    pub fn gpu_count(&self) -> usize {
        self.gpus.len()
    }

    /// Aggregate GPU memory in MiB across all attached GPUs (discrete GPUs summed;
    /// unified-memory GPUs share host RAM and are counted once at max).
    pub fn total_vram_mb(&self) -> u64 {
        aggregate_vram_mb(&self.gpus, |g| g.memory_total_mb)
    }

    /// Aggregate free GPU memory in MiB across all attached GPUs.
    pub fn free_vram_mb(&self) -> u64 {
        aggregate_vram_mb(&self.gpus, |g| g.memory_free_mb)
    }

    /// Effective GPU slice, counts, aggregate VRAM, and active backends under a
    /// capacity allowance (`effective_gpus == 0` yields CPU-only).
    pub fn effective_compute(
        &self,
        effective_gpus: usize,
    ) -> (&[GpuInventory], usize, u64, u64, Vec<String>) {
        if effective_gpus == 0 || self.gpus.is_empty() {
            (&[], 0, 0, 0, vec!["CPU".to_string()])
        } else {
            let count = effective_gpus.min(self.gpus.len());
            let slice = &self.gpus[..count];
            let total = aggregate_vram_mb(slice, |g| g.memory_total_mb);
            let free = aggregate_vram_mb(slice, |g| g.memory_free_mb);
            (slice, count, total, free, self.backends.clone())
        }
    }

    /// Structured CPU descriptor for `/v1/machines` payloads.
    pub fn cpu_json(&self) -> Value {
        json!({
            "cores": self.cpus,
            "model": self.cpu_model,
            "arch": self.arch,
            "memory_bytes": self.memory_bytes,
        })
    }
}

pub(crate) fn aggregate_vram_mb(
    gpus: &[GpuInventory],
    field: impl Fn(&GpuInventory) -> u64,
) -> u64 {
    let discrete: u64 = gpus.iter().filter(|g| !g.unified).map(&field).sum();
    let unified: u64 = gpus
        .iter()
        .filter(|g| g.unified)
        .map(&field)
        .max()
        .unwrap_or(0);
    discrete.saturating_add(unified)
}

pub fn sanitize_hostname(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    let mut prev_dash = false;
    for ch in raw.trim().chars() {
        if ch == '.' {
            break;
        }
        if ch.is_ascii_alphanumeric() {
            out.push(ch.to_ascii_lowercase());
            prev_dash = false;
        } else if (ch == '-' || ch == '_') && !out.is_empty() && !prev_dash {
            out.push('-');
            prev_dash = true;
        }
    }
    while out.ends_with('-') {
        out.pop();
    }
    if out.is_empty() {
        "machine".to_string()
    } else {
        out
    }
}

pub(super) fn silent_cmd(program: &str) -> std::process::Command {
    crate::proc::bg_std_cmd(program)
}

#[cfg(windows)]
fn windows_total_memory_bytes() -> u64 {
    #[repr(C)]
    struct MemoryStatusEx {
        dw_length: u32,
        dw_memory_load: u32,
        ull_total_phys: u64,
        ull_avail_phys: u64,
        ull_total_page_file: u64,
        ull_avail_page_file: u64,
        ull_total_virtual: u64,
        ull_avail_virtual: u64,
        ull_avail_extended_virtual: u64,
    }
    extern "system" {
        fn GlobalMemoryStatusEx(lp_buffer: *mut MemoryStatusEx) -> i32;
    }
    let mut mem = MemoryStatusEx {
        dw_length: std::mem::size_of::<MemoryStatusEx>() as u32,
        dw_memory_load: 0,
        ull_total_phys: 0,
        ull_avail_phys: 0,
        ull_total_page_file: 0,
        ull_avail_page_file: 0,
        ull_total_virtual: 0,
        ull_avail_virtual: 0,
        ull_avail_extended_virtual: 0,
    };
    let ok = unsafe { GlobalMemoryStatusEx(&mut mem) };
    if ok != 0 {
        mem.ull_total_phys
    } else {
        0
    }
}

pub(super) fn detect_short_hostname() -> String {
    #[cfg(not(windows))]
    if let Ok(out) = silent_cmd("hostname").arg("-s").output() {
        if out.status.success() {
            let s = sanitize_hostname(&String::from_utf8_lossy(&out.stdout));
            if !s.is_empty() {
                return s;
            }
        }
    }
    if let Ok(out) = silent_cmd("hostname").output() {
        if out.status.success() {
            let s = sanitize_hostname(&String::from_utf8_lossy(&out.stdout));
            if !s.is_empty() {
                return s;
            }
        }
    }
    for key in ["HOSTNAME", "COMPUTERNAME"] {
        if let Ok(h) = std::env::var(key) {
            let s = sanitize_hostname(&h);
            if !s.is_empty() {
                return s;
            }
        }
    }
    "machine".to_string()
}

pub(crate) fn companion_hanzo_link_running() -> bool {
    if cfg!(target_os = "linux") {
        if let Ok(out) = silent_cmd("systemctl")
            .args(["--user", "is-active", "hanzo-node.service"])
            .output()
        {
            if String::from_utf8_lossy(&out.stdout).trim() == "active" {
                return true;
            }
        }
        if let Ok(entries) = std::fs::read_dir("/proc") {
            let my_pid = std::process::id().to_string();
            for entry in entries.flatten() {
                let fname = entry.file_name();
                let pid_str = fname.to_string_lossy();
                if pid_str == my_pid || !pid_str.chars().all(|c| c.is_ascii_digit()) {
                    continue;
                }
                if let Ok(cmdline) = std::fs::read(entry.path().join("cmdline")) {
                    let parts: Vec<&[u8]> = cmdline
                        .split(|b| *b == 0)
                        .filter(|s| !s.is_empty())
                        .collect();
                    if parts.len() >= 2 {
                        let argv0 = String::from_utf8_lossy(parts[0]);
                        let argv1 = String::from_utf8_lossy(parts[1]);
                        if argv0.ends_with("/hanzo") && argv1 == "link" {
                            return true;
                        }
                    }
                }
            }
        }
    }
    false
}

/// The one spelling of an architecture every card, label and row uses: `amd64` or `arm64`
/// (a value already in that form, or one this does not know, is returned as it came).
pub fn canonical_arch(raw: &str) -> String {
    match raw.trim().to_ascii_lowercase().as_str() {
        "x86_64" | "amd64" | "x64" => "amd64".into(),
        "aarch64" | "arm64" => "arm64".into(),
        other => other.to_string(),
    }
}

/// The one spelling of an OS: `linux`, `darwin` or `windows`.
pub fn canonical_os(raw: &str) -> String {
    match raw.trim().to_ascii_lowercase().as_str() {
        "macos" | "darwin" | "osx" => "darwin".into(),
        other => other.to_string(),
    }
}

/// The `uname -m` spelling CI labels were minted with, for a canonical arch.
pub fn uname_arch(canonical: &str) -> &str {
    match canonical {
        "amd64" => "x86_64",
        "arm64" => "aarch64",
        other => other,
    }
}

fn format_mib(mb: u64) -> String {
    if mb > 0 {
        format!("{mb} MiB")
    } else {
        String::new()
    }
}

fn parse_mem_mb(raw: &str) -> Option<u64> {
    let trimmed = raw.trim();
    if trimmed.is_empty()
        || trimmed.contains("N/A")
        || trimmed.contains("Not Supported")
        || trimmed.eq_ignore_ascii_case("unknown")
    {
        return None;
    }
    let mut parts = trimmed.split_whitespace();
    let num_str = parts.next()?;
    let val: f64 = num_str.parse().ok()?;
    if !val.is_finite() || val < 0.0 {
        return None;
    }
    let unit = parts.next().unwrap_or("mib").to_ascii_lowercase();
    let mib = match unit.as_str() {
        "gib" | "gb" => val * 1024.0,
        "tib" | "tb" => val * 1024.0 * 1024.0,
        "kib" | "kb" => val / 1024.0,
        "b" | "bytes" => val / (1024.0 * 1024.0),
        _ => val,
    };
    Some(mib.round() as u64)
}

fn parse_json_u64(v: &Value) -> Option<u64> {
    v.as_u64()
        .or_else(|| v.as_str().and_then(|s| s.trim().parse::<u64>().ok()))
}

fn infer_vendor_from_name(name: &str) -> &'static str {
    let low = name.to_ascii_lowercase();
    if low.contains("nvidia")
        || low.contains("geforce")
        || low.contains("quadro")
        || low.contains("tesla")
        || low.contains("h100")
        || low.contains("h200")
        || low.contains("b200")
        || low.contains("gb10")
        || low.contains("rtx")
    {
        "nvidia"
    } else if low.contains("amd")
        || low.contains("radeon")
        || low.contains("instinct")
        || low.contains("ryzen")
        || low.contains("strix")
    {
        "amd"
    } else if low.contains("apple") {
        "apple"
    } else if low.contains("intel") {
        "intel"
    } else {
        "vulkan"
    }
}

/// Parse `nvidia-smi --query-gpu=index,name,memory.total,memory.free,compute_cap[,driver_version]
/// --format=csv,noheader,nounits` output into one [`GpuInventory`] per attached GPU.
pub(crate) fn parse_nvidia_smi_csv(
    csv: &str,
    system_memory_bytes: u64,
    system_free_bytes: u64,
) -> (Vec<GpuInventory>, String) {
    let mut gpus = Vec::new();
    let mut driver = String::new();
    for line in csv.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let cols: Vec<&str> = trimmed.split(',').map(str::trim).collect();
        if cols.len() < 2 {
            continue;
        }
        // Support both `index,name,mem_total,mem_free,compute_cap[,driver]` and
        // legacy 4-col `name,mem_total,compute_cap,driver`.
        let (index, name, raw_total, raw_free, raw_cap, raw_drv) =
            if let Ok(idx) = cols[0].parse::<usize>() {
                (
                    idx,
                    cols[1],
                    cols.get(2).copied().unwrap_or(""),
                    cols.get(3).copied().unwrap_or(""),
                    cols.get(4).copied().unwrap_or(""),
                    cols.get(5).copied().unwrap_or(""),
                )
            } else {
                (
                    gpus.len(),
                    cols[0],
                    cols.get(1).copied().unwrap_or(""),
                    "",
                    cols.get(2).copied().unwrap_or(""),
                    cols.get(3).copied().unwrap_or(""),
                )
            };
        if name.is_empty() {
            continue;
        }
        if !raw_drv.is_empty() && !raw_drv.contains("N/A") {
            driver = raw_drv.to_string();
        }
        let parsed_total = parse_mem_mb(raw_total);
        let parsed_free = parse_mem_mb(raw_free);
        let unified = parsed_total.is_none();
        let memory_total_mb = if unified {
            system_memory_bytes >> 20
        } else {
            parsed_total.unwrap_or(0)
        };
        let memory_free_mb = if unified {
            system_free_bytes >> 20
        } else {
            parsed_free.unwrap_or(0)
        };
        let arch = if raw_cap.is_empty() || raw_cap.contains("N/A") {
            String::new()
        } else {
            format!("sm_{}", raw_cap.replace('.', ""))
        };
        gpus.push(GpuInventory {
            index,
            vendor: "nvidia".to_string(),
            name: name.to_string(),
            memory_total_mb,
            memory_free_mb,
            memory_total: format_mib(memory_total_mb),
            arch,
            unified,
        });
    }
    (gpus, driver)
}

/// Parse all `gfx*` GPU agents from `rocminfo` output (never stopping at GPU 0).
pub(crate) fn parse_rocminfo_gpus(text: &str) -> Vec<(Option<String>, Option<String>)> {
    let mut out = Vec::new();
    let mut cur_arch: Option<String> = None;
    let mut cur_marketing: Option<String> = None;
    let flush = |out: &mut Vec<(Option<String>, Option<String>)>,
                 arch: &mut Option<String>,
                 marketing: &mut Option<String>| {
        if arch.is_some() {
            out.push((marketing.take(), arch.take()));
        } else {
            marketing.take();
        }
    };
    for line in text.lines() {
        let trimmed = line.trim();
        if trimmed.starts_with("Agent ") {
            flush(&mut out, &mut cur_arch, &mut cur_marketing);
            continue;
        }
        if let Some(rest) = trimmed.strip_prefix("Name:") {
            let v = rest.trim();
            if v.starts_with("gfx") && v[3..].chars().all(|c| c.is_ascii_alphanumeric()) {
                if cur_arch.is_some() {
                    flush(&mut out, &mut cur_arch, &mut cur_marketing);
                }
                cur_arch = Some(v.to_string());
            }
        } else if let Some(rest) = trimmed.strip_prefix("Marketing Name:") {
            let v = rest.trim();
            if !v.is_empty() {
                cur_marketing = Some(v.to_string());
            }
        }
    }
    flush(&mut out, &mut cur_arch, &mut cur_marketing);
    out
}

/// Parse `rocm-smi --showproductname --showmeminfo vram --showmeminfo gtt --json`
/// output into one [`GpuInventory`] per AMD card (discrete MI300X/Radeon or unified
/// APU like AMD Strix Halo `gfx1151`).
pub(crate) fn parse_rocm_smi_json(
    raw: &str,
    rocminfo_gpus: &[(Option<String>, Option<String>)],
    system_memory_bytes: u64,
    system_free_bytes: u64,
    cpu_model: &str,
) -> Vec<GpuInventory> {
    let Ok(Value::Object(root)) = serde_json::from_str::<Value>(raw) else {
        return Vec::new();
    };
    let mut cards: Vec<(usize, &serde_json::Map<String, Value>)> = Vec::new();
    for (k, v) in &root {
        let Some(rest) = k.strip_prefix("card") else {
            continue;
        };
        let Ok(idx) = rest.parse::<usize>() else {
            continue;
        };
        if let Some(obj) = v.as_object() {
            cards.push((idx, obj));
        }
    }
    cards.sort_by_key(|(idx, _)| *idx);

    let mut gpus = Vec::with_capacity(cards.len());
    for (pos, (idx, obj)) in cards.into_iter().enumerate() {
        let vram_total_b = obj
            .get("VRAM Total Memory (B)")
            .and_then(parse_json_u64)
            .unwrap_or(0);
        let vram_used_b = obj
            .get("VRAM Total Used Memory (B)")
            .and_then(parse_json_u64)
            .unwrap_or(0);
        let gtt_total_b = obj
            .get("GTT Total Memory (B)")
            .and_then(parse_json_u64)
            .unwrap_or(0);
        let gtt_used_b = obj
            .get("GTT Total Used Memory (B)")
            .and_then(parse_json_u64)
            .unwrap_or(0);

        let unified = (gtt_total_b > 0
            && (vram_total_b == 0 || gtt_total_b >= vram_total_b.saturating_mul(4)))
            || (vram_total_b == 0 && system_memory_bytes > 0);
        let total_b = if unified {
            gtt_total_b.max(system_memory_bytes)
        } else if vram_total_b > 0 {
            vram_total_b
        } else {
            gtt_total_b
        };
        let free_b = if unified {
            if system_free_bytes > 0 {
                system_free_bytes
            } else {
                gtt_total_b.saturating_sub(gtt_used_b)
            }
        } else if vram_total_b > 0 {
            vram_total_b.saturating_sub(vram_used_b)
        } else {
            gtt_total_b.saturating_sub(gtt_used_b)
        };

        let (rocm_name, rocm_arch) = rocminfo_gpus.get(pos).cloned().unwrap_or((None, None));
        let card_name = ["Card Series", "Card series", "Card Model", "Card model"]
            .iter()
            .find_map(|k| {
                obj.get(*k)
                    .and_then(Value::as_str)
                    .map(str::trim)
                    .filter(|s| !s.is_empty() && !s.eq_ignore_ascii_case("n/a"))
            })
            .map(str::to_string)
            .or(rocm_name)
            .or_else(|| (unified && !cpu_model.is_empty()).then(|| cpu_model.to_string()))
            .unwrap_or_else(|| "AMD Radeon / Instinct GPU".to_string());
        let arch = obj
            .get("GFX Version")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string)
            .or(rocm_arch)
            .unwrap_or_else(|| "rocm".to_string());

        let memory_total_mb = total_b >> 20;
        let memory_free_mb = free_b >> 20;
        gpus.push(GpuInventory {
            index: idx,
            vendor: "amd".to_string(),
            name: card_name,
            memory_total_mb,
            memory_free_mb,
            memory_total: format_mib(memory_total_mb),
            arch,
            unified,
        });
    }
    gpus
}

/// Parse `system_profiler SPDisplaysDataType` output on macOS into one
/// [`GpuInventory`] per GPU (Apple Silicon unified M-series or discrete/multi-GPU).
pub(crate) fn parse_system_profiler_displays(
    text: &str,
    system_memory_bytes: u64,
    system_free_bytes: u64,
) -> Vec<GpuInventory> {
    struct RawBlock {
        name: String,
        kind: String,
        bus: String,
        vendor: String,
        vram_mb: Option<u64>,
    }
    let mut blocks: Vec<RawBlock> = Vec::new();
    let mut current: Option<RawBlock> = None;

    for line in text.lines() {
        let trimmed = line.trim();
        if let Some(model) = trimmed.strip_prefix("Chipset Model:") {
            if let Some(prev) = current.take() {
                blocks.push(prev);
            }
            current = Some(RawBlock {
                name: model.trim().to_string(),
                kind: String::new(),
                bus: String::new(),
                vendor: String::new(),
                vram_mb: None,
            });
            continue;
        }
        let Some(blk) = current.as_mut() else {
            continue;
        };
        if let Some(v) = trimmed.strip_prefix("Type:") {
            blk.kind = v.trim().to_string();
        } else if let Some(v) = trimmed.strip_prefix("Bus:") {
            blk.bus = v.trim().to_string();
        } else if let Some(v) = trimmed.strip_prefix("Vendor:") {
            blk.vendor = v.trim().to_string();
        } else if let Some(v) = trimmed
            .strip_prefix("VRAM (Total):")
            .or_else(|| trimmed.strip_prefix("VRAM (Dynamic, Max):"))
        {
            if let Some(mb) = parse_mem_mb(v) {
                blk.vram_mb = Some(mb);
            }
        }
    }
    if let Some(prev) = current {
        blocks.push(prev);
    }

    let mut gpus = Vec::new();
    for blk in blocks {
        if blk.name.is_empty() {
            continue;
        }
        if !blk.kind.is_empty() && !blk.kind.to_ascii_lowercase().contains("gpu") {
            continue;
        }
        let vendor_low = blk.vendor.to_ascii_lowercase();
        let vendor = if vendor_low.contains("apple") || vendor_low.contains("0x106b") {
            "apple"
        } else if vendor_low.contains("amd")
            || vendor_low.contains("ati")
            || vendor_low.contains("0x1002")
        {
            "amd"
        } else if vendor_low.contains("nvidia") || vendor_low.contains("0x10de") {
            "nvidia"
        } else if vendor_low.contains("intel") || vendor_low.contains("0x8086") {
            "intel"
        } else {
            infer_vendor_from_name(&blk.name)
        };
        let unified = vendor == "apple"
            || (blk.bus.eq_ignore_ascii_case("built-in") && blk.vram_mb.is_none());
        let memory_total_mb = if let Some(mb) = blk.vram_mb {
            mb
        } else if unified {
            system_memory_bytes >> 20
        } else {
            0
        };
        let memory_free_mb = if unified { system_free_bytes >> 20 } else { 0 };
        gpus.push(GpuInventory {
            index: gpus.len(),
            vendor: vendor.to_string(),
            name: blk.name,
            memory_total_mb,
            memory_free_mb,
            memory_total: format_mib(memory_total_mb),
            arch: "metal".to_string(),
            unified,
        });
    }
    gpus
}

/// Parse `vulkaninfo --summary` output into all non-CPU Vulkan GPUs.
pub(crate) fn parse_vulkaninfo_summary(
    text: &str,
    system_memory_bytes: u64,
    system_free_bytes: u64,
) -> (Vec<GpuInventory>, String) {
    let mut gpus = Vec::new();
    let mut driver = String::new();
    let mut cur_idx: Option<usize> = None;
    let mut cur_name = String::new();
    let mut cur_type = String::new();
    let mut cur_vendor = String::new();
    let mut cur_driver = String::new();

    let flush_gpu = |gpus: &mut Vec<GpuInventory>,
                     driver_out: &mut String,
                     idx: &mut Option<usize>,
                     name: &mut String,
                     dtype: &mut String,
                     vendor_id: &mut String,
                     drv: &mut String| {
        let n = name.trim();
        if !n.is_empty() && !dtype.contains("CPU") && !n.to_ascii_lowercase().contains("llvmpipe") {
            let unified = dtype.contains("INTEGRATED_GPU");
            let memory_total_mb = if unified {
                system_memory_bytes >> 20
            } else {
                0
            };
            let memory_free_mb = if unified { system_free_bytes >> 20 } else { 0 };
            if driver_out.is_empty() && !drv.trim().is_empty() {
                *driver_out = drv.trim().to_string();
            }
            let vendor = match vendor_id.trim().to_ascii_lowercase().as_str() {
                "0x10de" => "nvidia",
                "0x1002" => "amd",
                "0x8086" => "intel",
                "0x106b" => "apple",
                _ => infer_vendor_from_name(n),
            };
            let gpu_index = idx.unwrap_or(gpus.len());
            gpus.push(GpuInventory {
                index: gpu_index,
                vendor: vendor.to_string(),
                name: n.to_string(),
                memory_total_mb,
                memory_free_mb,
                memory_total: format_mib(memory_total_mb),
                arch: "vulkan".to_string(),
                unified,
            });
        }
        *idx = None;
        name.clear();
        dtype.clear();
        vendor_id.clear();
        drv.clear();
    };

    for line in text.lines() {
        let trimmed = line.trim();
        if let Some(rest) = trimmed
            .strip_prefix("GPU")
            .and_then(|s| s.strip_suffix(':'))
        {
            flush_gpu(
                &mut gpus,
                &mut driver,
                &mut cur_idx,
                &mut cur_name,
                &mut cur_type,
                &mut cur_vendor,
                &mut cur_driver,
            );
            cur_idx = rest.trim().parse::<usize>().ok();
            continue;
        }
        if let Some((k, v)) = trimmed.split_once('=') {
            match k.trim() {
                "deviceName" => cur_name = v.trim().to_string(),
                "deviceType" => cur_type = v.trim().to_string(),
                "vendorID" => cur_vendor = v.trim().to_string(),
                "driverInfo" => cur_driver = v.trim().to_string(),
                _ => {}
            }
        }
    }
    flush_gpu(
        &mut gpus,
        &mut driver,
        &mut cur_idx,
        &mut cur_name,
        &mut cur_type,
        &mut cur_vendor,
        &mut cur_driver,
    );
    (gpus, driver)
}

/// Derive canonical compute backends from detected GPUs.
/// 0-GPU hosts always yield `["CPU"]`.
pub(crate) fn derive_backends(
    gpus: &[GpuInventory],
    has_cuda: bool,
    has_rocm: bool,
    has_metal: bool,
    has_vulkan: bool,
) -> Vec<String> {
    let mut backends = vec!["CPU".to_string()];
    if gpus.is_empty() {
        return backends;
    }
    let mut push = |b: &str| {
        if !backends.iter().any(|existing| existing == b) {
            backends.push(b.to_string());
        }
    };
    if has_cuda {
        push("CUDA");
        if gpus.iter().any(|g| supports_nvfp4(&g.arch)) {
            push("NVFP4");
        }
        push("VULKAN");
    }
    if has_metal {
        push("METAL");
    }
    if has_rocm {
        push("ROCM");
        push("VULKAN");
    }
    if has_vulkan {
        push("VULKAN");
    }
    backends
}

pub fn detect_hardware() -> HardwareInventory {
    let hostname = detect_short_hostname();
    let os = canonical_os(std::env::consts::OS);
    let arch = canonical_arch(
        &silent_cmd("uname")
            .arg("-m")
            .output()
            .ok()
            .filter(|o| o.status.success())
            .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string())
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| std::env::consts::ARCH.to_string()),
    );
    let cpus = std::thread::available_parallelism()
        .map(|n| n.get())
        .unwrap_or(1);

    let mut cpu_model = String::new();
    let mut memory_bytes: u64 = 0;
    let mut memory_free_bytes: u64 = 0;

    if cfg!(target_os = "macos") {
        if let Ok(o) = silent_cmd("sysctl")
            .args(["-n", "machdep.cpu.brand_string"])
            .output()
        {
            cpu_model = String::from_utf8_lossy(&o.stdout).trim().to_string();
        }
        if let Ok(o) = silent_cmd("sysctl").args(["-n", "hw.memsize"]).output() {
            memory_bytes = String::from_utf8_lossy(&o.stdout)
                .trim()
                .parse::<u64>()
                .unwrap_or(0);
        }
    } else if cfg!(target_os = "linux") {
        if let Ok(meminfo) = std::fs::read_to_string("/proc/meminfo") {
            for line in meminfo.lines() {
                if let Some(rest) = line.strip_prefix("MemTotal:") {
                    if let Some(kb_str) = rest.split_whitespace().next() {
                        if let Ok(kb) = kb_str.parse::<u64>() {
                            memory_bytes = kb * 1024;
                        }
                    }
                } else if let Some(rest) = line.strip_prefix("MemAvailable:") {
                    if let Some(kb_str) = rest.split_whitespace().next() {
                        if let Ok(kb) = kb_str.parse::<u64>() {
                            memory_free_bytes = kb * 1024;
                        }
                    }
                }
                if memory_bytes > 0 && memory_free_bytes > 0 {
                    break;
                }
            }
        }
        if let Ok(cpuinfo) = std::fs::read_to_string("/proc/cpuinfo") {
            for line in cpuinfo.lines() {
                if let Some((_, val)) = line.split_once(':') {
                    let key = line.split(':').next().unwrap_or("").trim();
                    if matches!(key, "model name" | "Model name" | "Hardware" | "Processor") {
                        let v = val.trim();
                        if !v.is_empty() {
                            cpu_model = v.to_string();
                            break;
                        }
                    }
                }
            }
        }
        if cpu_model.is_empty() {
            if let Ok(o) = silent_cmd("lscpu").output() {
                for line in String::from_utf8_lossy(&o.stdout).lines() {
                    if let Some(rest) = line.strip_prefix("Model name:") {
                        let v = rest.trim();
                        if !v.is_empty() {
                            cpu_model = v.to_string();
                            break;
                        }
                    }
                }
            }
        }
    } else if cfg!(target_os = "windows") {
        #[cfg(windows)]
        {
            memory_bytes = windows_total_memory_bytes();
        }
        if let Ok(o) = silent_cmd("reg")
            .args([
                "query",
                r"HKLM\HARDWARE\Description\System\CentralProcessor\0",
                "/v",
                "ProcessorNameString",
            ])
            .output()
        {
            if o.status.success() {
                for line in String::from_utf8_lossy(&o.stdout).lines() {
                    if let Some((_, rhs)) = line.split_once("REG_SZ") {
                        let v = rhs.trim();
                        if !v.is_empty() {
                            cpu_model = v.to_string();
                            break;
                        }
                    }
                }
            }
        }
        if cpu_model.is_empty() {
            if let Ok(id) = std::env::var("PROCESSOR_IDENTIFIER") {
                cpu_model = id.trim().to_string();
            }
        }
    }

    let mut gpus = Vec::new();
    let mut cuda = String::new();
    let mut driver = String::new();
    let mut rocm = String::new();
    let mut has_cuda = false;
    let mut has_metal = false;
    let mut has_rocm = false;
    let mut has_vulkan = false;

    // 1. NVIDIA CUDA: enumerate ALL attached GPUs via nvidia-smi CSV.
    if let Ok(o) = silent_cmd("nvidia-smi")
        .args([
            "--query-gpu=index,name,memory.total,memory.free,compute_cap,driver_version",
            "--format=csv,noheader,nounits",
        ])
        .output()
    {
        if o.status.success() {
            let (found, drv) = parse_nvidia_smi_csv(
                &String::from_utf8_lossy(&o.stdout),
                memory_bytes,
                memory_free_bytes,
            );
            if !drv.is_empty() {
                driver = drv;
            }
            if !found.is_empty() {
                gpus = found;
                has_cuda = true;
                if let Ok(hdr) = silent_cmd("nvidia-smi").output() {
                    let txt = String::from_utf8_lossy(&hdr.stdout);
                    if let Some(pos) = txt.find("CUDA Version:") {
                        let after = &txt[pos + "CUDA Version:".len()..];
                        if let Some(ver) = after.split_whitespace().next() {
                            cuda = ver.trim_matches('|').to_string();
                        }
                    }
                }
            }
        }
    }

    // 2. Apple Metal: enumerate ALL GPUs via system_profiler SPDisplaysDataType.
    if gpus.is_empty() && cfg!(target_os = "macos") {
        if let Ok(o) = silent_cmd("/usr/sbin/system_profiler")
            .arg("SPDisplaysDataType")
            .output()
        {
            if o.status.success() {
                gpus = parse_system_profiler_displays(
                    &String::from_utf8_lossy(&o.stdout),
                    memory_bytes,
                    memory_free_bytes,
                );
            }
        }
        if gpus.is_empty() && arch == "arm64" {
            let name = if cpu_model.is_empty() {
                "Apple Silicon GPU".to_string()
            } else {
                cpu_model.clone()
            };
            let total_mb = memory_bytes >> 20;
            let free_mb = memory_free_bytes >> 20;
            gpus.push(GpuInventory {
                index: 0,
                vendor: "apple".to_string(),
                name,
                memory_total_mb: total_mb,
                memory_free_mb: free_mb,
                memory_total: format_mib(total_mb),
                arch: "metal".to_string(),
                unified: true,
            });
        }
        if !gpus.is_empty() {
            has_metal = true;
        }
    }

    // 3. AMD ROCm: enumerate ALL GPUs via rocm-smi JSON, falling back to multi-card /sys/class/drm.
    if gpus.is_empty() && cfg!(target_os = "linux") {
        let rocminfo_gpus = probe_rocminfo_gpus();
        for bin in ["/opt/rocm/bin/rocm-smi", "rocm-smi"] {
            let Ok(o) = silent_cmd(bin)
                .args([
                    "--showproductname",
                    "--showmeminfo",
                    "vram",
                    "--showmeminfo",
                    "gtt",
                    "--json",
                ])
                .output()
            else {
                continue;
            };
            if o.status.success() {
                let parsed = parse_rocm_smi_json(
                    &String::from_utf8_lossy(&o.stdout),
                    &rocminfo_gpus,
                    memory_bytes,
                    memory_free_bytes,
                    &cpu_model,
                );
                if !parsed.is_empty() {
                    gpus = parsed;
                    break;
                }
            }
        }

        if gpus.is_empty() {
            if let Ok(entries) = std::fs::read_dir("/sys/class/drm") {
                let mut cards: Vec<(usize, std::path::PathBuf)> = Vec::new();
                for entry in entries.flatten() {
                    let fname = entry.file_name();
                    let s = fname.to_string_lossy();
                    if let Some(rest) = s.strip_prefix("card") {
                        if !rest.contains('-') {
                            if let Ok(idx) = rest.parse::<usize>() {
                                cards.push((idx, entry.path()));
                            }
                        }
                    }
                }
                cards.sort_by_key(|(idx, _)| *idx);

                for (pos, (card_idx, card_path)) in cards.into_iter().enumerate() {
                    let dev_dir = card_path.join("device");
                    let vendor =
                        std::fs::read_to_string(dev_dir.join("vendor")).unwrap_or_default();
                    if vendor.trim() != "0x1002" {
                        continue;
                    }
                    let read_u64 = |f: &str| {
                        std::fs::read_to_string(dev_dir.join(f))
                            .ok()
                            .and_then(|v| v.trim().parse::<u64>().ok())
                            .unwrap_or(0)
                    };
                    let vram_bytes = read_u64("mem_info_vram_total");
                    let vram_used = read_u64("mem_info_vram_used");
                    let gtt_bytes = read_u64("mem_info_gtt_total");
                    let gtt_used = read_u64("mem_info_gtt_used");
                    let unified = gtt_bytes > 0
                        && (vram_bytes == 0 || gtt_bytes >= vram_bytes.saturating_mul(4));
                    let total_gpu_bytes = if unified {
                        gtt_bytes.max(memory_bytes)
                    } else if vram_bytes > 0 {
                        vram_bytes
                    } else {
                        gtt_bytes
                    };
                    let free_gpu_bytes = if unified {
                        if memory_free_bytes > 0 {
                            memory_free_bytes
                        } else {
                            gtt_bytes.saturating_sub(gtt_used)
                        }
                    } else if vram_bytes > 0 {
                        vram_bytes.saturating_sub(vram_used)
                    } else {
                        gtt_bytes.saturating_sub(gtt_used)
                    };
                    let (rocm_name, rocm_arch) =
                        rocminfo_gpus.get(pos).cloned().unwrap_or((None, None));
                    let gpu_name = if let Some(n) = rocm_name {
                        n
                    } else if unified && !cpu_model.is_empty() {
                        cpu_model.clone()
                    } else {
                        "AMD Radeon / Instinct GPU".to_string()
                    };
                    let memory_total_mb = total_gpu_bytes >> 20;
                    let memory_free_mb = free_gpu_bytes >> 20;
                    gpus.push(GpuInventory {
                        index: card_idx,
                        vendor: "amd".to_string(),
                        name: gpu_name,
                        memory_total_mb,
                        memory_free_mb,
                        memory_total: format_mib(memory_total_mb),
                        arch: rocm_arch.unwrap_or_else(|| "rocm".to_string()),
                        unified,
                    });
                }
            }
        }

        if !gpus.is_empty() {
            rocm = std::fs::read_to_string("/opt/rocm/.info/version")
                .ok()
                .map(|v| v.trim().to_string())
                .unwrap_or_default();
            has_rocm = true;
        }
    }

    // 4. Vulkan fallback: enumerate ALL non-CPU GPUs via vulkaninfo --summary.
    if gpus.is_empty() {
        if let Ok(o) = silent_cmd("vulkaninfo").arg("--summary").output() {
            if o.status.success() {
                let (found, drv) = parse_vulkaninfo_summary(
                    &String::from_utf8_lossy(&o.stdout),
                    memory_bytes,
                    memory_free_bytes,
                );
                if driver.is_empty() && !drv.is_empty() {
                    driver = drv;
                }
                if !found.is_empty() {
                    gpus = found;
                    has_vulkan = true;
                }
            }
        }
    }

    let backends = derive_backends(&gpus, has_cuda, has_rocm, has_metal, has_vulkan);
    let gpu_count = gpus.len();
    let total_vram_mb = aggregate_vram_mb(&gpus, |g| g.memory_total_mb);
    let free_vram_mb = aggregate_vram_mb(&gpus, |g| g.memory_free_mb);

    HardwareInventory {
        hostname,
        os,
        arch,
        cpus,
        cpu_model,
        memory_bytes,
        cuda,
        driver,
        rocm,
        gpus,
        gpu_count,
        total_vram_mb,
        free_vram_mb,
        backends,
    }
}

fn probe_rocminfo_gpus() -> Vec<(Option<String>, Option<String>)> {
    for bin in ["/opt/rocm/bin/rocminfo", "rocminfo"] {
        let Ok(o) = silent_cmd(bin).output() else {
            continue;
        };
        if !o.status.success() {
            continue;
        }
        let found = parse_rocminfo_gpus(&String::from_utf8_lossy(&o.stdout));
        if !found.is_empty() {
            return found;
        }
    }
    Vec::new()
}

/// Read only aggregate device occupancy. Renderer/tiler percentages are not
/// substitutes and an unavailable sample must never become "idle".
pub(super) fn metal_busy_pct(text: &str) -> Option<f64> {
    let mut peak: Option<f64> = None;
    for stats in text
        .lines()
        .filter(|s| s.contains("\"PerformanceStatistics\""))
    {
        let (_, tail) = stats.split_once("\"Device Utilization %\"")?;
        let number = tail
            .trim_start()
            .strip_prefix('=')?
            .split([',', '}'])
            .next()?
            .trim();
        let value: f64 = number.parse().ok()?;
        if !(0.0..=100.0).contains(&value) {
            return None;
        }
        peak = Some(value.max(peak.unwrap_or(value)));
    }
    peak
}

pub fn read_rocm_gpu_busy_pct() -> Option<f64> {
    if !cfg!(target_os = "linux") {
        return None;
    }
    let entries = std::fs::read_dir("/sys/class/drm").ok()?;
    let mut max_busy: Option<f64> = None;
    for entry in entries.flatten() {
        let name = entry.file_name();
        let s = name.to_string_lossy();
        if !s.starts_with("card") || s.contains('-') {
            continue;
        }
        let busy_path = entry.path().join("device/gpu_busy_percent");
        if let Ok(raw) = std::fs::read_to_string(busy_path) {
            if let Ok(pct) = raw.trim().parse::<f64>() {
                if (0.0..=100.0).contains(&pct) {
                    max_busy = Some(max_busy.map_or(pct, |m| m.max(pct)));
                }
            }
        }
    }
    max_busy
}

/// NVFP4 tensor-core kernels need Blackwell: compute capability 10.0 or newer
/// (`sm_100`, `sm_103`, `sm_120`, `sm_121`). Hopper and older cannot run them.
pub(super) fn supports_nvfp4(arch: &str) -> bool {
    arch.strip_prefix("sm_")
        .and_then(|n| n.parse::<u32>().ok())
        .is_some_and(|n| n >= 100)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn metal_utilization_is_a_measurement_not_a_default() {
        let idle =
            r#""PerformanceStatistics" = {"Renderer Utilization %"=85,"Device Utilization %"=0}"#;
        let active =
            r#""PerformanceStatistics" = {"Device Utilization %" = 9.5, "Tiler Utilization %"=2}"#;
        assert_eq!(metal_busy_pct(idle), Some(0.));
        assert_eq!(metal_busy_pct(&format!("{active}\n{idle}")), Some(9.5));
        assert_eq!(metal_busy_pct(""), None);
        assert_eq!(metal_busy_pct(r#""Device Utilization %"=0"#), None);
        assert_eq!(
            metal_busy_pct(r#""PerformanceStatistics"={"Renderer Utilization %"=0}"#),
            None
        );
        for bad in ["NaN", "-1", "101", "", "\"0\""] {
            let malformed = active.replace("9.5", bad);
            assert_eq!(metal_busy_pct(&format!("{idle}\n{malformed}")), None);
        }
    }

    #[test]
    fn blackwell_only() {
        assert!(supports_nvfp4("sm_121"));
        assert!(supports_nvfp4("sm_100"));
        assert!(!supports_nvfp4("sm_90"));
        assert!(!supports_nvfp4("sm_89"));
        assert!(!supports_nvfp4(""));
        assert!(!supports_nvfp4("gfx1151"));
    }

    #[test]
    fn zero_gpu_cpu_only_host_reports_cleanly() {
        // e.g. `van` before a GPU is installed: 0 GPUs, CPU-only backend, zero VRAM.
        let (gpus, drv) = parse_nvidia_smi_csv("", 64 << 30, 48 << 30);
        assert!(gpus.is_empty());
        assert!(drv.is_empty());
        let backends = derive_backends(&gpus, false, false, false, false);
        assert_eq!(backends, vec!["CPU"]);
        assert_eq!(aggregate_vram_mb(&gpus, |g| g.memory_total_mb), 0);
        assert_eq!(aggregate_vram_mb(&gpus, |g| g.memory_free_mb), 0);
    }

    #[test]
    fn parses_single_nvidia_gb10_unified_memory() {
        let csv = "0, NVIDIA GB10, [N/A], [N/A], 12.1, 620.73.04\n";
        let (gpus, driver) = parse_nvidia_smi_csv(csv, 128 << 30, 96 << 30);
        assert_eq!(driver, "620.73.04");
        assert_eq!(gpus.len(), 1);
        assert_eq!(gpus[0].index, 0);
        assert_eq!(gpus[0].vendor, "nvidia");
        assert_eq!(gpus[0].name, "NVIDIA GB10");
        assert_eq!(gpus[0].memory_total_mb, 131_072);
        assert_eq!(gpus[0].memory_free_mb, 98_304);
        assert_eq!(gpus[0].memory_total, "131072 MiB");
        assert_eq!(gpus[0].arch, "sm_121");
        assert!(gpus[0].unified);

        let backends = derive_backends(&gpus, true, false, false, false);
        assert_eq!(backends, vec!["CPU", "CUDA", "NVFP4", "VULKAN"]);
        assert_eq!(aggregate_vram_mb(&gpus, |g| g.memory_total_mb), 131_072);
        assert_eq!(aggregate_vram_mb(&gpus, |g| g.memory_free_mb), 98_304);
    }

    #[test]
    fn parses_multi_gpu_4x_and_8x_h100s() {
        let csv_4x = "\
0, NVIDIA H100 80GB HBM3, 81559, 80100, 9.0, 560.35.03
1, NVIDIA H100 80GB HBM3, 81559, 79500, 9.0, 560.35.03
2, NVIDIA H100 80GB HBM3, 81559, 80200, 9.0, 560.35.03
3, NVIDIA H100 80GB HBM3, 81559, 80000, 9.0, 560.35.03
";
        let (gpus4, drv4) = parse_nvidia_smi_csv(csv_4x, 512 << 30, 400 << 30);
        assert_eq!(drv4, "560.35.03");
        assert_eq!(gpus4.len(), 4);
        for (i, g) in gpus4.iter().enumerate() {
            assert_eq!(g.index, i);
            assert_eq!(g.vendor, "nvidia");
            assert_eq!(g.name, "NVIDIA H100 80GB HBM3");
            assert_eq!(g.memory_total_mb, 81_559);
            assert_eq!(g.arch, "sm_90");
            assert!(!g.unified);
        }
        assert_eq!(aggregate_vram_mb(&gpus4, |g| g.memory_total_mb), 81_559 * 4);
        assert_eq!(
            aggregate_vram_mb(&gpus4, |g| g.memory_free_mb),
            80_100 + 79_500 + 80_200 + 80_000
        );
        // Hopper (sm_90) does not advertise NVFP4.
        let backends4 = derive_backends(&gpus4, true, false, false, false);
        assert_eq!(backends4, vec!["CPU", "CUDA", "VULKAN"]);

        // 8x H100 HGX node (5-column format without driver_version).
        let csv_8x: String = (0..8)
            .map(|i| format!("{i}, NVIDIA H100 80GB HBM3, 81559, 81000, 9.0\n"))
            .collect();
        let (gpus8, _) = parse_nvidia_smi_csv(&csv_8x, 1024 << 30, 900 << 30);
        assert_eq!(gpus8.len(), 8);
        assert_eq!(gpus8[7].index, 7);
        assert_eq!(aggregate_vram_mb(&gpus8, |g| g.memory_total_mb), 81_559 * 8);
        assert_eq!(aggregate_vram_mb(&gpus8, |g| g.memory_free_mb), 81_000 * 8);
    }

    #[test]
    fn parses_amd_strix_halo_and_multi_gpu_rocm() {
        let rocminfo_strix = "\
*******
Agent 1
*******
  Name:                    AMD RYZEN AI MAX+ 395 w/ Radeon 8060S
  Marketing Name:          AMD RYZEN AI MAX+ 395 w/ Radeon 8060S
*******
Agent 2
*******
  Name:                    gfx1151
  Marketing Name:          AMD Radeon 8060S Graphics
";
        let info = parse_rocminfo_gpus(rocminfo_strix);
        assert_eq!(
            info,
            vec![(
                Some("AMD Radeon 8060S Graphics".to_string()),
                Some("gfx1151".to_string())
            )]
        );

        let strix_json = r#"{
            "card0": {
                "Card Series": "Radeon 8060S Graphics",
                "VRAM Total Memory (B)": "536870912",
                "VRAM Total Used Memory (B)": "134217728",
                "GTT Total Memory (B)": "103079215104",
                "GTT Total Used Memory (B)": "2147483648"
            }
        }"#;
        let gpus = parse_rocm_smi_json(
            strix_json,
            &info,
            128 << 30,
            100 << 30,
            "AMD RYZEN AI MAX+ 395",
        );
        assert_eq!(gpus.len(), 1);
        assert_eq!(gpus[0].index, 0);
        assert_eq!(gpus[0].vendor, "amd");
        assert_eq!(gpus[0].name, "Radeon 8060S Graphics");
        assert_eq!(gpus[0].arch, "gfx1151");
        assert!(gpus[0].unified);
        assert_eq!(gpus[0].memory_total_mb, 131_072);
        assert_eq!(gpus[0].memory_free_mb, 102_400);
        let backends = derive_backends(&gpus, false, true, false, false);
        assert_eq!(backends, vec!["CPU", "ROCM", "VULKAN"]);

        // 4x discrete AMD Instinct MI300X (192 GiB each).
        let mi300x_json = r#"{
            "card0": {"Card Series": "AMD Instinct MI300X", "VRAM Total Memory (B)": "206158430208", "VRAM Total Used Memory (B)": "1073741824", "GFX Version": "gfx942"},
            "card1": {"Card Series": "AMD Instinct MI300X", "VRAM Total Memory (B)": "206158430208", "VRAM Total Used Memory (B)": "2147483648", "GFX Version": "gfx942"},
            "card2": {"Card Series": "AMD Instinct MI300X", "VRAM Total Memory (B)": "206158430208", "VRAM Total Used Memory (B)": "0", "GFX Version": "gfx942"},
            "card3": {"Card Series": "AMD Instinct MI300X", "VRAM Total Memory (B)": "206158430208", "VRAM Total Used Memory (B)": "0", "GFX Version": "gfx942"}
        }"#;
        let mi_gpus = parse_rocm_smi_json(mi300x_json, &[], 512 << 30, 400 << 30, "EPYC");
        assert_eq!(mi_gpus.len(), 4);
        assert_eq!(mi_gpus[3].index, 3);
        assert_eq!(mi_gpus[0].arch, "gfx942");
        assert!(!mi_gpus[0].unified);
        assert_eq!(mi_gpus[0].memory_total_mb, 196_608);
        assert_eq!(mi_gpus[0].memory_free_mb, 195_584);
        assert_eq!(
            aggregate_vram_mb(&mi_gpus, |g| g.memory_total_mb),
            196_608 * 4
        );
    }

    #[test]
    fn parses_apple_m4_max_system_profiler() {
        let sp = "\
Graphics/Displays:

    Apple M4 Max:

      Chipset Model: Apple M4 Max
      Type: GPU
      Bus: Built-In
      Total Number of Cores: 40
      Vendor: Apple (0x106b)
      Metal Support: Metal 3
      Displays:
        Color LCD:
          Display Type: Built-in Liquid Retina XDR Display
";
        let gpus = parse_system_profiler_displays(sp, 128 << 30, 90 << 30);
        assert_eq!(gpus.len(), 1);
        assert_eq!(gpus[0].index, 0);
        assert_eq!(gpus[0].vendor, "apple");
        assert_eq!(gpus[0].name, "Apple M4 Max");
        assert_eq!(gpus[0].memory_total_mb, 131_072);
        assert_eq!(gpus[0].memory_free_mb, 92_160);
        assert_eq!(gpus[0].memory_total, "131072 MiB");
        assert_eq!(gpus[0].arch, "metal");
        assert!(gpus[0].unified);

        let backends = derive_backends(&gpus, false, false, true, false);
        assert_eq!(backends, vec!["CPU", "METAL"]);
    }
}
