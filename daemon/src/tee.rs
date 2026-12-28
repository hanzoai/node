//! Confidential Compute & NVIDIA TEE-I/O hardware tier detection (HIP-1475).
//!
//! Strictly separates hardware-attested Confidential Compute nodes
//! (`confidential-tee-io` on NVIDIA Blackwell RTX PRO 6000+ / B100/B200/B300/
//! GB200/GB300/GB10 with NVIDIA TEE-I/O, `confidential-cc` on Hopper H100/H200 CC,
//! or CPU-only SEV-SNP/TDX) from standard `public` nodes.
//!
//! Fail-closed invariant:
//! - `"private"` workloads are ONLY advertised when hardware TEE/CC is verified ON.
//! - If `HANZO_TEE_MODE=required` and hardware TEE is not active, `eligible` is
//!   `false` and `workload_classes` is empty so the scheduler never dispatches
//!   private workloads to an unattested host.

use serde_json::{json, Value};
use std::path::Path;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TeeMode {
    Auto,
    Required,
    Off,
}

impl TeeMode {
    pub fn from_env() -> Self {
        Self::parse(std::env::var("HANZO_TEE_MODE").ok().as_deref())
    }

    pub fn parse(raw: Option<&str>) -> Self {
        match raw.map(|s| s.trim().to_ascii_lowercase()).as_deref() {
            Some("required" | "strict" | "confidential") => Self::Required,
            Some("off" | "disabled" | "public") => Self::Off,
            _ => Self::Auto,
        }
    }

    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Auto => "auto",
            Self::Required => "required",
            Self::Off => "off",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GpuTeeClass {
    BlackwellTeeIo,
    HopperCc,
    None,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProbeInput {
    pub mode: TeeMode,
    pub gpu_names: Vec<String>,
    pub nvidia_cc_active: bool,
    pub cpu_tee: Option<String>,
    pub nvtrust_present: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TeeReport {
    pub tier: &'static str,
    pub mode: &'static str,
    pub eligible: bool,
    pub hardware_capable: bool,
    pub attestation_ready: bool,
    pub workload_classes: Vec<&'static str>,
    pub gpus: Vec<String>,
    pub cpu_tee: Option<String>,
    pub nvtrust_present: bool,
    pub reason: Option<String>,
}

impl TeeReport {
    pub fn to_json(&self) -> Value {
        json!({
            "tier": self.tier,
            "mode": self.mode,
            "eligible": self.eligible,
            "hardware_capable": self.hardware_capable,
            "attestation_ready": self.attestation_ready,
            "workload_classes": self.workload_classes,
            "gpus": self.gpus,
            "cpu_tee": self.cpu_tee,
            "nvtrust_present": self.nvtrust_present,
            "reason": self.reason,
        })
    }
}

/// Classify a GPU model string into its NVIDIA Confidential Compute generation.
///
/// Blackwell TEE-I/O covers NVIDIA RTX PRO 6000 Blackwell and above (B100, B200,
/// B300, GB200, GB300, GB10). Hopper CC covers H100 and H200.
pub fn classify_gpu(name: &str) -> GpuTeeClass {
    let u = name.to_ascii_uppercase();
    let is_blackwell_rtx_pro_6000 =
        (u.contains("RTX PRO 6000") || u.contains("RTX 6000 BLACKWELL")) && !u.contains("ADA");
    let is_blackwell_dc = u.contains(" B100")
        || u.ends_with("B100")
        || u.contains(" B200")
        || u.ends_with("B200")
        || u.contains(" B300")
        || u.ends_with("B300")
        || u.contains("GB200")
        || u.contains("GB300")
        || u.contains("GB10")
        || u.contains("BLACKWELL");
    if is_blackwell_rtx_pro_6000 || is_blackwell_dc {
        return GpuTeeClass::BlackwellTeeIo;
    }
    if u.contains("H100") || u.contains("H200") {
        return GpuTeeClass::HopperCc;
    }
    GpuTeeClass::None
}

/// Pure, deterministic classifier for a hardware probe snapshot.
pub fn classify_probe(input: &ProbeInput) -> TeeReport {
    let has_blackwell = input.gpu_names.iter().any(|g| classify_gpu(g) == GpuTeeClass::BlackwellTeeIo);
    let has_hopper = input.gpu_names.iter().any(|g| classify_gpu(g) == GpuTeeClass::HopperCc);
    let has_cpu_tee = input.cpu_tee.is_some();
    let hardware_capable = has_blackwell || has_hopper || has_cpu_tee;

    if input.mode == TeeMode::Off {
        return TeeReport {
            tier: "public",
            mode: input.mode.as_str(),
            eligible: true,
            hardware_capable,
            attestation_ready: false,
            workload_classes: vec!["public"],
            gpus: input.gpu_names.clone(),
            cpu_tee: input.cpu_tee.clone(),
            nvtrust_present: input.nvtrust_present,
            reason: Some("HANZO_TEE_MODE=off; restricted to public workloads".into()),
        };
    }

    if has_blackwell && input.nvidia_cc_active {
        return TeeReport {
            tier: "confidential-tee-io",
            mode: input.mode.as_str(),
            eligible: true,
            hardware_capable: true,
            attestation_ready: true,
            workload_classes: vec!["private", "public"],
            gpus: input.gpu_names.clone(),
            cpu_tee: input.cpu_tee.clone(),
            nvtrust_present: input.nvtrust_present,
            reason: None,
        };
    }

    if has_hopper && input.nvidia_cc_active {
        return TeeReport {
            tier: "confidential-cc",
            mode: input.mode.as_str(),
            eligible: true,
            hardware_capable: true,
            attestation_ready: true,
            workload_classes: vec!["private", "public"],
            gpus: input.gpu_names.clone(),
            cpu_tee: input.cpu_tee.clone(),
            nvtrust_present: input.nvtrust_present,
            reason: None,
        };
    }

    if !has_blackwell && !has_hopper && has_cpu_tee {
        return TeeReport {
            tier: "confidential-cpu",
            mode: input.mode.as_str(),
            eligible: true,
            hardware_capable: true,
            attestation_ready: true,
            workload_classes: vec!["private", "public"],
            gpus: input.gpu_names.clone(),
            cpu_tee: input.cpu_tee.clone(),
            nvtrust_present: input.nvtrust_present,
            reason: None,
        };
    }

    let reason = if has_blackwell || has_hopper {
        Some(
            "TEE-capable NVIDIA GPU detected, but Confidential Compute / TEE-I/O mode is OFF (enable via `nvidia-smi conf-compute -scc ON` + NVTrust attestation)"
                .into(),
        )
    } else if input.mode == TeeMode::Required {
        Some("HANZO_TEE_MODE=required but no hardware TEE attested".into())
    } else {
        None
    };

    if input.mode == TeeMode::Required {
        return TeeReport {
            tier: "unattested",
            mode: input.mode.as_str(),
            eligible: false,
            hardware_capable,
            attestation_ready: false,
            workload_classes: vec![],
            gpus: input.gpu_names.clone(),
            cpu_tee: input.cpu_tee.clone(),
            nvtrust_present: input.nvtrust_present,
            reason,
        };
    }

    TeeReport {
        tier: "public",
        mode: input.mode.as_str(),
        eligible: true,
        hardware_capable,
        attestation_ready: false,
        workload_classes: vec!["public"],
        gpus: input.gpu_names.clone(),
        cpu_tee: input.cpu_tee.clone(),
        nvtrust_present: input.nvtrust_present,
        reason,
    }
}

fn detect_cpu_tee() -> Option<String> {
    if Path::new("/dev/sev-guest").exists() {
        return Some("amd-sev-snp".into());
    }
    if Path::new("/dev/tdx_guest").exists() || Path::new("/dev/tdx-guest").exists() {
        return Some("intel-tdx".into());
    }
    None
}

fn query_nvidia_gpus() -> (Vec<String>, bool) {
    let crate::proc::NvidiaSmiOutcome::Output(out) = crate::proc::run_nvidia_smi_sync(
        &["--query-gpu=name", "--format=csv,noheader"],
        std::time::Duration::from_secs(4),
    ) else {
        return (vec![], false);
    };
    if !out.status.success() {
        return (vec![], false);
    }
    let gpus: Vec<String> = String::from_utf8_lossy(&out.stdout)
        .lines()
        .map(|l| l.trim().to_string())
        .filter(|l| !l.is_empty())
        .collect();
    if gpus.is_empty() {
        return (vec![], false);
    }

    let cc_active = match crate::proc::run_nvidia_smi_sync(
        &["conf-compute", "-f"],
        std::time::Duration::from_secs(4),
    ) {
        crate::proc::NvidiaSmiOutcome::Output(o) if o.status.success() => {
            parse_nvidia_cc_status(&String::from_utf8_lossy(&o.stdout))
        }
        _ => false,
    };

    (gpus, cc_active)
}

pub fn parse_nvidia_cc_status(stdout: &str) -> bool {
    let u = stdout.to_ascii_uppercase();
    // Matches "CC status: ON", "Protected PCIe: ON", "TEE-I/O: ON", excluding "OFF" / "DEVTOOLS"
    if u.contains("DEVTOOLS") {
        return false;
    }
    u.lines().any(|line| {
        (line.contains("CC STATUS") || line.contains("PROTECTED PCIE") || line.contains("TEE-I/O"))
            && line.contains(": ON")
    })
}

fn detect_nvtrust() -> bool {
    crate::proc::bg_std_cmd("nv-attestation-cli")
        .arg("--version")
        .output()
        .map(|o| o.status.success())
        .unwrap_or(false)
}

/// Probe the current host and return its Confidential Compute tier report.
pub fn probe() -> TeeReport {
    let (gpu_names, nvidia_cc_active) = query_nvidia_gpus();
    let input = ProbeInput {
        mode: TeeMode::from_env(),
        gpu_names,
        nvidia_cc_active,
        cpu_tee: detect_cpu_tee(),
        nvtrust_present: detect_nvtrust(),
    };
    classify_probe(&input)
}

/// Canonical alias for [`probe`] respecting `HANZO_TEE_MODE`.
pub fn detect() -> TeeReport {
    probe()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn blackwell_rtx_pro_6000_with_tee_io_on_unlocks_confidential_tier() {
        let r = classify_probe(&ProbeInput {
            mode: TeeMode::Auto,
            gpu_names: vec!["NVIDIA RTX PRO 6000 Blackwell Workstation Edition".into()],
            nvidia_cc_active: true,
            cpu_tee: Some("amd-sev-snp".into()),
            nvtrust_present: true,
        });
        assert_eq!(r.tier, "confidential-tee-io");
        assert!(r.eligible);
        assert!(r.attestation_ready);
        assert_eq!(r.workload_classes, vec!["private", "public"]);
    }

    #[test]
    fn blackwell_b200_and_gb10_classify_as_tee_io() {
        assert_eq!(classify_gpu("NVIDIA B200"), GpuTeeClass::BlackwellTeeIo);
        assert_eq!(classify_gpu("NVIDIA GB200 Grace Blackwell"), GpuTeeClass::BlackwellTeeIo);
        assert_eq!(classify_gpu("NVIDIA GB10"), GpuTeeClass::BlackwellTeeIo);
        assert_eq!(classify_gpu("NVIDIA RTX 6000 Ada Generation"), GpuTeeClass::None);
    }

    #[test]
    fn blackwell_with_cc_off_stays_public_in_auto_mode() {
        let r = classify_probe(&ProbeInput {
            mode: TeeMode::Auto,
            gpu_names: vec!["NVIDIA RTX PRO 6000 Blackwell Max-Q".into()],
            nvidia_cc_active: false,
            cpu_tee: None,
            nvtrust_present: false,
        });
        assert_eq!(r.tier, "public");
        assert!(r.eligible);
        assert!(r.hardware_capable);
        assert!(!r.attestation_ready);
        assert_eq!(r.workload_classes, vec!["public"]);
    }

    #[test]
    fn required_mode_fails_closed_when_tee_is_inactive() {
        let r = classify_probe(&ProbeInput {
            mode: TeeMode::Required,
            gpu_names: vec!["NVIDIA RTX PRO 6000 Blackwell".into()],
            nvidia_cc_active: false,
            cpu_tee: None,
            nvtrust_present: false,
        });
        assert_eq!(r.tier, "unattested");
        assert!(!r.eligible);
        assert!(!r.attestation_ready);
        assert!(r.workload_classes.is_empty());
    }

    #[test]
    fn hopper_h100_cc_on_reports_confidential_cc() {
        let r = classify_probe(&ProbeInput {
            mode: TeeMode::Auto,
            gpu_names: vec!["NVIDIA H100 80GB HBM3".into()],
            nvidia_cc_active: true,
            cpu_tee: Some("intel-tdx".into()),
            nvtrust_present: true,
        });
        assert_eq!(r.tier, "confidential-cc");
        assert!(r.attestation_ready);
        assert_eq!(r.workload_classes, vec!["private", "public"]);
    }

    #[test]
    fn consumer_gpu_only_accepts_public_workloads() {
        let r = classify_probe(&ProbeInput {
            mode: TeeMode::Auto,
            gpu_names: vec!["NVIDIA GeForce RTX 4090".into()],
            nvidia_cc_active: false,
            cpu_tee: None,
            nvtrust_present: false,
        });
        assert_eq!(r.tier, "public");
        assert!(!r.hardware_capable);
        assert_eq!(r.workload_classes, vec!["public"]);
    }

    #[test]
    fn off_mode_forces_public_even_on_attested_blackwell() {
        let r = classify_probe(&ProbeInput {
            mode: TeeMode::Off,
            gpu_names: vec!["NVIDIA RTX PRO 6000 Blackwell".into()],
            nvidia_cc_active: true,
            cpu_tee: Some("amd-sev-snp".into()),
            nvtrust_present: true,
        });
        assert_eq!(r.tier, "public");
        assert!(!r.attestation_ready);
        assert_eq!(r.workload_classes, vec!["public"]);
    }

    #[test]
    fn nvidia_cc_status_parser_rejects_off_and_devtools() {
        assert!(parse_nvidia_cc_status("CC status: ON\n"));
        assert!(parse_nvidia_cc_status("Protected PCIe: ON\n"));
        assert!(!parse_nvidia_cc_status("CC status: OFF\n"));
        assert!(!parse_nvidia_cc_status("CC status: DEVTOOLS\n"));
    }
}
