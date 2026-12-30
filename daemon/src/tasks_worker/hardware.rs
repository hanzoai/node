// Copyright (C) 2026, Hanzo AI, Inc. All rights reserved.
// SPDX-License-Identifier: BSD-3-Clause-Eco

//! Hardware & host environment discovery for `hanzod`'s linked-machine worker.

use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct GpuInventory {
    pub name: String,
    #[serde(rename = "memoryTotal", skip_serializing_if = "String::is_empty", default)]
    pub memory_total: String,
    #[serde(skip_serializing_if = "String::is_empty", default)]
    pub arch: String,
    #[serde(default)]
    pub unified: bool,
    #[serde(skip_serializing_if = "String::is_empty", default)]
    pub uuid: String,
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
    pub backends: Vec<String>,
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
    if ok != 0 { mem.ull_total_phys } else { 0 }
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

/// The Apple silicon chip a `machdep.cpu.brand_string` names, as CI label parts:
/// `Apple M4 Max` is `("m4", Some("max"))`, `Apple M1` is `("m1", None)`. Anything that is
/// not an `Apple M<n> [Pro|Max|Ultra]` string is not Apple silicon here.
pub fn apple_chip(cpu_model: &str) -> Option<(String, Option<String>)> {
    let mut words = cpu_model.split_whitespace();
    if !words.next()?.eq_ignore_ascii_case("apple") {
        return None;
    }
    let family = words.next()?.to_ascii_lowercase();
    let digits = family.strip_prefix('m')?;
    if digits.is_empty() || !digits.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let tier = words
        .next()
        .map(str::to_ascii_lowercase)
        .filter(|t| matches!(t.as_str(), "pro" | "max" | "ultra"));
    Some((family, tier))
}

/// Every label a node's CI runner answers to, in the order they are advertised.
///
/// All nodes: `<os>-<arch>`, the hostname, and the `uname -m` spelling older runner configs
/// select by. A Mac adds what a job actually targets it by: `macos`, `macos-<arch>` (both
/// spellings), and for Apple silicon `apple-silicon`, the chip family (`m4`) and the chip
/// (`m4-max`). Linux and Windows nodes keep exactly the labels they always had.
pub fn ci_labels_for(os: &str, arch: &str, hostname: &str, cpu_model: &str) -> Vec<String> {
    let mut labels: Vec<String> = Vec::new();
    let mut add = |l: String| {
        if !l.is_empty() && !labels.contains(&l) {
            labels.push(l);
        }
    };
    add(format!("{os}-{arch}"));
    add(hostname.to_string());
    add(format!("{os}-{}", uname_arch(arch)));
    if os == "darwin" {
        add("macos".into());
        add(format!("macos-{arch}"));
        add(format!("macos-{}", uname_arch(arch)));
        if arch == "arm64" {
            if let Some((family, tier)) = apple_chip(cpu_model) {
                add("apple-silicon".into());
                if let Some(tier) = tier {
                    add(format!("{family}-{tier}"));
                }
                add(family);
            }
        }
    }
    labels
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

    if cfg!(target_os = "macos") {
        if let Ok(o) = silent_cmd("sysctl")
            .args(["-n", "machdep.cpu.brand_string"])
            .output()
        {
            cpu_model = String::from_utf8_lossy(&o.stdout).trim().to_string();
        }
        if let Ok(o) = silent_cmd("sysctl")
            .args(["-n", "hw.memsize"])
            .output()
        {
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
    let mut backends = vec!["CPU".to_string()];

    if let crate::proc::NvidiaSmiOutcome::Output(o) = crate::proc::run_nvidia_smi_sync(
        &[
            "--query-gpu=name,memory.total,compute_cap,driver_version,uuid",
            "--format=csv,noheader",
        ],
        std::time::Duration::from_secs(4),
    ) {
        if o.status.success() {
            for line in String::from_utf8_lossy(&o.stdout).lines() {
                let cols: Vec<&str> = line.split(',').map(str::trim).collect();
                if cols.is_empty() || cols[0].is_empty() {
                    continue;
                }
                let name = cols[0].to_string();
                let raw_mem = cols.get(1).copied().unwrap_or("");
                let cap = cols.get(2).copied().unwrap_or("");
                if let Some(drv) = cols.get(3).copied().filter(|s| !s.is_empty()) {
                    driver = drv.to_string();
                }
                let uuid = cols
                    .get(4)
                    .copied()
                    .filter(|s| !s.is_empty() && !s.contains("N/A"))
                    .unwrap_or("")
                    .to_string();
                let unified = raw_mem.contains("N/A") || raw_mem.is_empty();
                let memory_total = if unified && memory_bytes > 0 {
                    format!("{} MiB", memory_bytes >> 20)
                } else {
                    raw_mem.to_string()
                };
                gpus.push(GpuInventory {
                    name,
                    memory_total,
                    arch: if cap.is_empty() {
                        String::new()
                    } else {
                        format!("sm_{}", cap.replace('.', ""))
                    },
                    unified,
                    uuid,
                });
            }
            if !gpus.is_empty() {
                backends.push("CUDA".to_string());
                if gpus.iter().any(|g| supports_nvfp4(&g.arch)) {
                    backends.push("NVFP4".to_string());
                }
                backends.push("VULKAN".to_string());
                if let crate::proc::NvidiaSmiOutcome::Output(hdr) =
                    crate::proc::run_nvidia_smi_sync(&[], std::time::Duration::from_secs(4))
                {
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

    if gpus.is_empty() && cfg!(target_os = "macos") && arch == "arm64" {
        let name = if cpu_model.is_empty() {
            "Apple Silicon GPU".to_string()
        } else {
            cpu_model.clone()
        };
        gpus.push(GpuInventory {
            name,
            memory_total: if memory_bytes > 0 {
                format!("{} MiB", memory_bytes >> 20)
            } else {
                String::new()
            },
            arch: "metal".to_string(),
            unified: true,
            uuid: String::new(),
        });
        backends.push("METAL".to_string());
    }

    if gpus.is_empty() && cfg!(target_os = "linux") {
        if let Ok(entries) = std::fs::read_dir("/sys/class/drm") {
            let mut cards: Vec<(u32, std::path::PathBuf)> = entries
                .flatten()
                .filter_map(|entry| {
                    let name = entry.file_name();
                    let s = name.to_string_lossy();
                    let num = drm_card_index(&s)?;
                    Some((num, entry.path()))
                })
                .collect();
            cards.sort_by_key(|(num, _)| *num);
            let mut rocm_info: Option<(Option<String>, Option<String>)> = None;
            for (_, card_path) in cards {
                let dev_dir = card_path.join("device");
                if amd_device(&dev_dir) {
                    let vram_bytes = std::fs::read_to_string(dev_dir.join("mem_info_vram_total"))
                        .ok()
                        .and_then(|v| v.trim().parse::<u64>().ok())
                        .unwrap_or(0);
                    let gtt_bytes = std::fs::read_to_string(dev_dir.join("mem_info_gtt_total"))
                        .ok()
                        .and_then(|v| v.trim().parse::<u64>().ok())
                        .unwrap_or(0);
                    let unified = gtt_bytes > 0 && (vram_bytes == 0 || gtt_bytes >= vram_bytes.saturating_mul(4));
                    let total_gpu_bytes = if unified {
                        gtt_bytes.max(memory_bytes)
                    } else if vram_bytes > 0 {
                        vram_bytes
                    } else {
                        gtt_bytes
                    };
                    let memory_total = if total_gpu_bytes > 0 {
                        format!("{} MiB", total_gpu_bytes >> 20)
                    } else {
                        String::new()
                    };
                    let (rocm_name, rocm_arch) =
                        rocm_info.get_or_insert_with(probe_rocminfo_gpu).clone();
                    let gpu_name = if let Some(n) = rocm_name {
                        n
                    } else if unified && !cpu_model.is_empty() {
                        cpu_model.clone()
                    } else {
                        "AMD Radeon / Instinct GPU".to_string()
                    };
                    let uuid = std::fs::read_to_string(dev_dir.join("unique_id"))
                        .ok()
                        .map(|v| v.trim().to_string())
                        .filter(|v| !v.is_empty())
                        .unwrap_or_default();
                    gpus.push(GpuInventory {
                        name: gpu_name,
                        memory_total,
                        arch: rocm_arch.unwrap_or_else(|| "rocm".to_string()),
                        unified,
                        uuid,
                    });
                }
            }
            if !gpus.is_empty() {
                rocm = std::fs::read_to_string("/opt/rocm/.info/version")
                    .ok()
                    .map(|v| v.trim().to_string())
                    .unwrap_or_default();
                backends.push("ROCM".to_string());
                backends.push("VULKAN".to_string());
            }
        }
    }

    if gpus.is_empty() {
        if let Ok(o) = silent_cmd("vulkaninfo").arg("--summary").output() {
            if o.status.success() {
                let mut cur_name = String::new();
                let mut cur_type = String::new();
                let mut cur_driver = String::new();
                let flush_gpu = |gpus: &mut Vec<GpuInventory>,
                                 driver_out: &mut String,
                                 name: &mut String,
                                 dtype: &mut String,
                                 drv: &mut String| {
                    let n = name.trim();
                    if !n.is_empty()
                        && !dtype.contains("CPU")
                        && !n.to_ascii_lowercase().contains("llvmpipe")
                    {
                        let unified = dtype.contains("INTEGRATED_GPU");
                        let memory_total = if unified && memory_bytes > 0 {
                            format!("{} MiB", memory_bytes >> 20)
                        } else {
                            String::new()
                        };
                        if driver_out.is_empty() && !drv.trim().is_empty() {
                            *driver_out = drv.trim().to_string();
                        }
                        gpus.push(GpuInventory {
                            name: n.to_string(),
                            memory_total,
                            arch: "vulkan".to_string(),
                            unified,
                            uuid: String::new(),
                        });
                    }
                    name.clear();
                    dtype.clear();
                    drv.clear();
                };
                for line in String::from_utf8_lossy(&o.stdout).lines() {
                    let trimmed = line.trim();
                    if trimmed.starts_with("GPU") && trimmed.ends_with(':') {
                        flush_gpu(&mut gpus, &mut driver, &mut cur_name, &mut cur_type, &mut cur_driver);
                        continue;
                    }
                    if let Some((k, v)) = trimmed.split_once('=') {
                        match k.trim() {
                            "deviceName" => cur_name = v.trim().to_string(),
                            "deviceType" => cur_type = v.trim().to_string(),
                            "driverInfo" => cur_driver = v.trim().to_string(),
                            _ => {}
                        }
                    }
                }
                flush_gpu(&mut gpus, &mut driver, &mut cur_name, &mut cur_type, &mut cur_driver);
                if !gpus.is_empty() && !backends.iter().any(|b| b == "VULKAN") {
                    backends.push("VULKAN".to_string());
                }
            }
        }
    }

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
        backends,
    }
}

fn probe_rocminfo_gpu() -> (Option<String>, Option<String>) {
    for bin in ["/opt/rocm/bin/rocminfo", "rocminfo"] {
        let Ok(o) = silent_cmd(bin).output() else {
            continue;
        };
        if !o.status.success() {
            continue;
        }
        let text = String::from_utf8_lossy(&o.stdout);
        let mut last_name: Option<String> = None;
        let mut cur_marketing: Option<String> = None;
        let mut found_arch: Option<String> = None;
        let mut found_name: Option<String> = None;
        for line in text.lines() {
            let trimmed = line.trim();
            if let Some(rest) = trimmed.strip_prefix("Name:") {
                let v = rest.trim();
                if v.starts_with("gfx") && v[3..].chars().all(|c| c.is_ascii_alphanumeric()) {
                    found_arch = Some(v.to_string());
                    last_name = Some(v.to_string());
                }
            } else if let Some(rest) = trimmed.strip_prefix("Marketing Name:") {
                let v = rest.trim();
                if !v.is_empty() {
                    cur_marketing = Some(v.to_string());
                    if last_name.as_deref().is_some_and(|n| n.starts_with("gfx")) {
                        found_name = cur_marketing.clone();
                        break;
                    }
                }
            }
        }
        if found_arch.is_some() || found_name.is_some() {
            return (found_name.or(cur_marketing), found_arch);
        }
    }
    (None, None)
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

fn drm_card_index(name: &str) -> Option<u32> {
    let rest = name.strip_prefix("card")?;
    if rest.is_empty() || !rest.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    rest.parse().ok()
}

fn amd_device(device: &std::path::Path) -> bool {
    std::fs::read_to_string(device.join("vendor")).is_ok_and(|vendor| vendor.trim() == "0x1002")
}

pub(super) fn read_rocm_gpu_busy_pct(expected: Option<usize>) -> Option<f64> {
    if !cfg!(target_os = "linux") {
        return None;
    }
    let entries = std::fs::read_dir("/sys/class/drm").ok()?;
    let mut max_busy: Option<f64> = None;
    let mut seen = 0;
    for entry in entries {
        let entry = match entry {
            Ok(entry) => entry,
            Err(_) if expected.is_none() => continue,
            Err(_) => return None,
        };
        let name = entry.file_name();
        let s = name.to_string_lossy();
        if !s.starts_with("card") || s.contains('-') {
            continue;
        }
        let device = entry.path().join("device");
        // Admission covers the same AMD cards as detect_hardware. Other
        // vendors' busy counters cannot stand in for a missing AMD reading.
        if expected.is_some() && (drm_card_index(&s).is_none() || !amd_device(&device)) {
            continue;
        }
        let pct = std::fs::read_to_string(device.join("gpu_busy_percent"))
            .ok()
            .and_then(|s| s.trim().parse::<f64>().ok())
            .filter(|u| (0.0..=100.0).contains(u));
        match pct {
            Some(pct) => {
                seen += 1;
                max_busy = Some(max_busy.map_or(pct, |m| m.max(pct)));
            }
            None if expected.is_some() => return None,
            None => {}
        }
    }
    if expected.is_some_and(|n| n != seen) {
        return None;
    }
    max_busy
}

#[test]
fn only_numbered_drm_cards_contribute_to_the_inventory() {
    assert_eq!(drm_card_index("card12"), Some(12));
    for name in ["card", "card-1", "card0-DP-1", "renderD128", "card+1"] {
        assert_eq!(drm_card_index(name), None);
    }
}

/// NVFP4 tensor-core kernels need Blackwell: compute capability 10.0 or newer
/// (`sm_100`, `sm_103`, `sm_120`, `sm_121`). Hopper and older cannot run them.
pub(super) fn supports_nvfp4(arch: &str) -> bool {
    arch.strip_prefix("sm_")
        .and_then(|n| n.parse::<u32>().ok())
        .is_some_and(|n| n >= 100)
}

/// Parses a human-readable GPU memory string (e.g. `"81920 MiB"`, `"141 GiB"`,
/// `"24564 MiB"`) into whole GiB. Falls back to host memory for unified GPUs
/// when the string is empty or unparseable.
pub fn parse_memory_gb(memory_total: &str, unified: bool, host_memory_bytes: u64) -> u64 {
    let trimmed = memory_total.trim();
    if !trimmed.is_empty() {
        let mut parts = trimmed.split_whitespace();
        if let Some(num_str) = parts.next() {
            if let Ok(val) = num_str.parse::<u64>() {
                let unit = parts.next().unwrap_or("MiB").to_ascii_lowercase();
                return match unit.as_str() {
                    "gib" | "gb" => val,
                    "tib" | "tb" => val.saturating_mul(1024),
                    "mib" | "mb" => {
                        if val == 0 {
                            0
                        } else {
                            ((val.saturating_add(512)) / 1024).max(1)
                        }
                    }
                    "kib" | "kb" => val / (1024 * 1024),
                    "b" | "bytes" => val >> 30,
                    _ => val,
                };
            }
        }
    }
    if unified && host_memory_bytes > 0 {
        host_memory_bytes >> 30
    } else {
        0
    }
}

/// Canonical compute backend name for a single detected GPU.
pub fn gpu_backend(gpu: &GpuInventory, host_backends: &[String]) -> &'static str {
    let arch = gpu.arch.trim().to_ascii_lowercase();
    if arch.starts_with("sm_") {
        return "CUDA";
    }
    if arch.starts_with("gfx") || arch == "rocm" {
        return "ROCM";
    }
    if arch == "metal" {
        return "METAL";
    }
    if arch == "vulkan" {
        return "VULKAN";
    }
    for b in host_backends {
        match b.as_str() {
            "CUDA" => return "CUDA",
            "ROCM" => return "ROCM",
            "METAL" => return "METAL",
            "VULKAN" => return "VULKAN",
            _ => {}
        }
    }
    "UNKNOWN"
}

#[cfg(test)]
mod ci_label_tests {
    use super::{apple_chip, ci_labels_for};

    fn labels(os: &str, arch: &str, host: &str, cpu: &str) -> Vec<String> {
        ci_labels_for(os, arch, host, cpu)
    }

    #[test]
    fn apple_chip_names_the_family_and_tier() {
        assert_eq!(apple_chip("Apple M1"), Some(("m1".into(), None)));
        assert_eq!(apple_chip("Apple M1 Pro"), Some(("m1".into(), Some("pro".into()))));
        assert_eq!(apple_chip("Apple M4 Max"), Some(("m4".into(), Some("max".into()))));
        assert_eq!(apple_chip("apple m3 ultra"), Some(("m3".into(), Some("ultra".into()))));
        assert_eq!(apple_chip("Apple M2 Neo"), Some(("m2".into(), None)));
        assert_eq!(apple_chip("Intel(R) Core(TM) i9-9980HK"), None);
        assert_eq!(apple_chip("Apple A18 Pro"), None);
        assert_eq!(apple_chip("Apple M"), None);
        assert_eq!(apple_chip(""), None);
    }

    #[test]
    fn an_m4_max_mac_answers_to_macos_its_arch_and_its_chip() {
        assert_eq!(
            labels("darwin", "arm64", "isis", "Apple M4 Max"),
            [
                "darwin-arm64",
                "isis",
                "darwin-aarch64",
                "macos",
                "macos-arm64",
                "macos-aarch64",
                "apple-silicon",
                "m4-max",
                "m4"
            ]
        );
    }

    #[test]
    fn an_m1_mac_has_a_family_label_and_no_tier() {
        let l = labels("darwin", "arm64", "ra", "Apple M1");
        for want in ["macos", "macos-arm64", "apple-silicon", "m1", "ra"] {
            assert!(l.iter().any(|x| x == want), "{want} missing from {l:?}");
        }
        assert!(!l.iter().any(|x| x.starts_with("m1-")));
    }

    #[test]
    fn an_intel_mac_is_macos_but_not_apple_silicon() {
        let l = labels("darwin", "amd64", "old-mac", "Intel(R) Core(TM) i9-9980HK");
        assert!(l.contains(&"macos".to_string()));
        assert!(l.contains(&"macos-amd64".to_string()));
        assert!(l.contains(&"macos-x86_64".to_string()));
        assert!(!l.contains(&"apple-silicon".to_string()));
    }

    #[test]
    fn linux_and_windows_keep_exactly_the_labels_they_had() {
        assert_eq!(
            labels("linux", "amd64", "dgx", "AMD EPYC"),
            ["linux-amd64", "dgx", "linux-x86_64"]
        );
        assert_eq!(
            labels("linux", "arm64", "evo", "Neoverse"),
            ["linux-arm64", "evo", "linux-aarch64"]
        );
        assert_eq!(labels("windows", "amd64", "pc", ""), ["windows-amd64", "pc", "windows-x86_64"]);
    }
}

#[cfg(test)]
mod nvfp4_tests {
    use super::supports_nvfp4;

    #[test]
    fn blackwell_only() {
        assert!(supports_nvfp4("sm_121"));
        assert!(supports_nvfp4("sm_100"));
        assert!(!supports_nvfp4("sm_90"));
        assert!(!supports_nvfp4("sm_89"));
        assert!(!supports_nvfp4(""));
        assert!(!supports_nvfp4("gfx1151"));
    }
}
