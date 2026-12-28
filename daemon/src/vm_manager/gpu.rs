// Copyright (C) 2026, Hanzo AI, Inc. All rights reserved.
// SPDX-License-Identifier: BSD-3-Clause-Eco

//! Host native microVM hypervisor and OS-native GPU acceleration profile detection,
//! plus fail-closed GPU mode validation for `/v1/vm` and `network_worker`.

use serde::{Deserialize, Serialize};
use std::path::Path;

/// Explicit host capability probes passed to [`detect_vm_gpu_profile_with`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VmGpuProbe {
    pub os: String,
    pub arch: String,
    pub vm_binary_present: bool,
    pub kvm_available: bool,
    pub whp_available: bool,
    pub cuda_available: bool,
    pub rocm_available: bool,
    pub vulkan_available: bool,
    pub vfio_available: bool,
    pub vfio_requested: bool,
    pub wgpu_available: bool,
}

/// Detected host microVM hypervisor and OS-native GPU acceleration profile.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VmGpuProfile {
    pub hypervisor: String,
    pub vm_binary_present: bool,
    pub vm_capable: bool,
    pub gpu_backend: String,
    pub gpu_bridge: String,
    #[serde(default, skip_serializing)]
    pub vfio_available: bool,
}

/// Validated GPU mode and bridge passed into `hanzo-vm`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResolvedVmGpu {
    pub mode: String,
    pub bridge: String,
}

/// Pure, deterministic host VM + OS-GPU profile classifier from explicit probes.
pub fn detect_vm_gpu_profile_with(probe: &VmGpuProbe) -> VmGpuProfile {
    let os = probe.os.trim().to_ascii_lowercase();
    let arch = probe.arch.trim().to_ascii_lowercase();

    let is_macos = matches!(os.as_str(), "macos" | "darwin");
    let is_linux = os == "linux";
    let is_windows = os == "windows";

    let hypervisor = if is_macos {
        "macos-vz"
    } else if is_linux && probe.kvm_available {
        "linux-kvm"
    } else if is_windows && probe.whp_available {
        "windows-whp"
    } else {
        "none"
    };

    let vm_capable = hypervisor != "none" && probe.vm_binary_present;

    let gpu_backend = if is_macos {
        if matches!(arch.as_str(), "aarch64" | "arm64") {
            "metal"
        } else {
            "none"
        }
    } else if is_linux {
        if probe.cuda_available {
            "cuda"
        } else if probe.rocm_available {
            "rocm"
        } else if probe.vulkan_available {
            "vulkan"
        } else {
            "none"
        }
    } else if is_windows {
        if probe.wgpu_available {
            "wgpu"
        } else if probe.cuda_available {
            "cuda"
        } else {
            "none"
        }
    } else {
        "none"
    };

    let gpu_bridge = match (is_macos, is_linux, is_windows, gpu_backend) {
        (true, _, _, "metal") => "metal-vsock",
        (_, true, _, "cuda") => {
            if probe.vfio_available && probe.vfio_requested {
                "cuda-vfio"
            } else {
                "cuda-vsock"
            }
        }
        (_, true, _, "rocm") => "rocm-vsock",
        (_, true, _, "vulkan") => "vulkan-vsock",
        (_, _, true, "wgpu") => "wgpu-vsock",
        (_, _, true, "cuda") => "cuda-vsock",
        _ => "none",
    };

    VmGpuProfile {
        hypervisor: hypervisor.to_string(),
        vm_binary_present: probe.vm_binary_present,
        vm_capable,
        gpu_backend: gpu_backend.to_string(),
        gpu_bridge: gpu_bridge.to_string(),
        vfio_available: is_linux && probe.vfio_available,
    }
}

fn command_on_path(bin: &str) -> bool {
    if let Some(path_var) = std::env::var_os("PATH") {
        for dir in std::env::split_paths(&path_var) {
            if !dir.as_os_str().is_empty() && dir.join(bin).is_file() {
                return true;
            }
        }
    }
    for fallback in ["/usr/bin", "/usr/local/bin", "/opt/rocm/bin"] {
        if Path::new(fallback).join(bin).is_file() {
            return true;
        }
    }
    false
}

fn dir_has_entries(dir: &Path) -> bool {
    std::fs::read_dir(dir)
        .ok()
        .and_then(|mut it| it.next())
        .is_some()
}

fn has_drm_render_node(dir: &Path) -> bool {
    std::fs::read_dir(dir)
        .ok()
        .into_iter()
        .flatten()
        .flatten()
        .filter_map(|e| e.file_name().into_string().ok())
        .any(|name| name.starts_with("renderD"))
}

/// Probes the local host for native microVM hypervisor and OS-native GPU capabilities.
pub fn detect_vm_gpu_profile() -> VmGpuProfile {
    let os = std::env::consts::OS;
    let arch = std::env::consts::ARCH;
    let is_linux = os == "linux";
    let is_windows = os == "windows";

    let probe = VmGpuProbe {
        os: os.to_string(),
        arch: arch.to_string(),
        vm_binary_present: crate::research::discover_hanzo_vm().is_some(),
        kvm_available: is_linux && Path::new("/dev/kvm").exists(),
        whp_available: is_windows && Path::new(r"C:\Windows\System32\WinHvPlatform.dll").exists(),
        cuda_available: (is_linux
            && (Path::new("/dev/nvidia0").exists() || command_on_path("nvidia-smi")))
            || (is_windows && command_on_path("nvidia-smi.exe")),
        rocm_available: is_linux && (Path::new("/dev/kfd").exists() || command_on_path("rocminfo")),
        vulkan_available: is_linux && has_drm_render_node(Path::new("/dev/dri")),
        vfio_available: is_linux && dir_has_entries(Path::new("/dev/vfio")),
        vfio_requested: std::env::var("HANZO_VM_GPU")
            .is_ok_and(|v| v.trim().eq_ignore_ascii_case("vfio")),
        wgpu_available: is_windows && Path::new(r"C:\Windows\System32\dxgi.dll").exists(),
    };
    detect_vm_gpu_profile_with(&probe)
}

/// Validates and resolves an optional `"gpu"` request against the host's detected profile.
///
/// Allowed inputs: `"auto"` (default when omitted/empty), `"none"`, `"metal"`, `"cuda"`,
/// `"rocm"`, `"vulkan"`, `"wgpu"`, `"vfio"`. Fails closed with a clear explanation when
/// the requested backend or bridge is unavailable on this host.
pub fn resolve_vm_gpu_mode(
    requested: Option<&str>,
    profile: &VmGpuProfile,
) -> Result<ResolvedVmGpu, String> {
    let raw = requested.map(str::trim).unwrap_or("auto");
    let norm = if raw.is_empty() {
        "auto".to_string()
    } else {
        raw.to_ascii_lowercase()
    };

    match norm.as_str() {
        "auto" => {
            if profile.gpu_backend == "none" {
                Ok(ResolvedVmGpu {
                    mode: "none".to_string(),
                    bridge: "none".to_string(),
                })
            } else if profile.gpu_bridge == "cuda-vfio" {
                Ok(ResolvedVmGpu {
                    mode: "vfio".to_string(),
                    bridge: "cuda-vfio".to_string(),
                })
            } else {
                Ok(ResolvedVmGpu {
                    mode: profile.gpu_backend.clone(),
                    bridge: profile.gpu_bridge.clone(),
                })
            }
        }
        "none" => Ok(ResolvedVmGpu {
            mode: "none".to_string(),
            bridge: "none".to_string(),
        }),
        "metal" => {
            if profile.gpu_backend == "metal" {
                Ok(ResolvedVmGpu {
                    mode: "metal".to_string(),
                    bridge: "metal-vsock".to_string(),
                })
            } else {
                Err(format!(
                    "gpu mode 'metal' is not supported on this host (hypervisor='{}', gpu_backend='{}')",
                    profile.hypervisor, profile.gpu_backend
                ))
            }
        }
        "cuda" => {
            if profile.gpu_backend == "cuda" {
                Ok(ResolvedVmGpu {
                    mode: "cuda".to_string(),
                    bridge: "cuda-vsock".to_string(),
                })
            } else {
                Err(format!(
                    "gpu mode 'cuda' is not supported on this host (hypervisor='{}', gpu_backend='{}')",
                    profile.hypervisor, profile.gpu_backend
                ))
            }
        }
        "rocm" => {
            if profile.gpu_backend == "rocm" {
                Ok(ResolvedVmGpu {
                    mode: "rocm".to_string(),
                    bridge: "rocm-vsock".to_string(),
                })
            } else {
                Err(format!(
                    "gpu mode 'rocm' is not supported on this host (hypervisor='{}', gpu_backend='{}')",
                    profile.hypervisor, profile.gpu_backend
                ))
            }
        }
        "vulkan" => {
            if profile.gpu_backend == "vulkan" {
                Ok(ResolvedVmGpu {
                    mode: "vulkan".to_string(),
                    bridge: "vulkan-vsock".to_string(),
                })
            } else {
                Err(format!(
                    "gpu mode 'vulkan' is not supported on this host (hypervisor='{}', gpu_backend='{}')",
                    profile.hypervisor, profile.gpu_backend
                ))
            }
        }
        "wgpu" => {
            if profile.gpu_backend == "wgpu" {
                Ok(ResolvedVmGpu {
                    mode: "wgpu".to_string(),
                    bridge: "wgpu-vsock".to_string(),
                })
            } else {
                Err(format!(
                    "gpu mode 'wgpu' is not supported on this host (hypervisor='{}', gpu_backend='{}')",
                    profile.hypervisor, profile.gpu_backend
                ))
            }
        }
        "vfio" => {
            if profile.hypervisor != "linux-kvm" {
                return Err(format!(
                    "gpu mode 'vfio' requires linux-kvm hypervisor (detected hypervisor='{}')",
                    profile.hypervisor
                ));
            }
            if !(profile.vfio_available || profile.gpu_bridge.ends_with("-vfio")) {
                return Err(
                    "gpu mode 'vfio' requires host /dev/vfio/* passthrough devices, none detected"
                        .to_string(),
                );
            }
            match profile.gpu_backend.as_str() {
                "cuda" => Ok(ResolvedVmGpu {
                    mode: "vfio".to_string(),
                    bridge: "cuda-vfio".to_string(),
                }),
                "rocm" => Ok(ResolvedVmGpu {
                    mode: "vfio".to_string(),
                    bridge: "rocm-vfio".to_string(),
                }),
                "vulkan" => Ok(ResolvedVmGpu {
                    mode: "vfio".to_string(),
                    bridge: "vulkan-vfio".to_string(),
                }),
                other => Err(format!(
                    "gpu mode 'vfio' requires a Linux GPU backend (detected gpu_backend='{other}')"
                )),
            }
        }
        other => Err(format!(
            "unsupported gpu mode '{other}'; must be one of: auto, none, metal, cuda, rocm, vulkan, wgpu, vfio"
        )),
    }
}

#[cfg(test)]
mod gpu_tests {
    use super::*;

    fn base_probe(os: &str, arch: &str) -> VmGpuProbe {
        VmGpuProbe {
            os: os.to_string(),
            arch: arch.to_string(),
            vm_binary_present: true,
            kvm_available: false,
            whp_available: false,
            cuda_available: false,
            rocm_available: false,
            vulkan_available: false,
            vfio_available: false,
            vfio_requested: false,
            wgpu_available: false,
        }
    }

    #[test]
    fn detect_macos_arm64_metal_profile() {
        let p = detect_vm_gpu_profile_with(&base_probe("macos", "aarch64"));
        assert_eq!(p.hypervisor, "macos-vz");
        assert!(p.vm_binary_present);
        assert!(p.vm_capable);
        assert_eq!(p.gpu_backend, "metal");
        assert_eq!(p.gpu_bridge, "metal-vsock");

        let mut no_bin = base_probe("macos", "aarch64");
        no_bin.vm_binary_present = false;
        let p_no_bin = detect_vm_gpu_profile_with(&no_bin);
        assert_eq!(p_no_bin.hypervisor, "macos-vz");
        assert!(!p_no_bin.vm_binary_present);
        assert!(!p_no_bin.vm_capable);
    }

    #[test]
    fn detect_linux_cuda_vsock_and_vfio_profiles() {
        let mut probe = base_probe("linux", "x86_64");
        probe.kvm_available = true;
        probe.cuda_available = true;
        probe.vfio_available = true;

        let p_vsock = detect_vm_gpu_profile_with(&probe);
        assert_eq!(p_vsock.hypervisor, "linux-kvm");
        assert!(p_vsock.vm_capable);
        assert_eq!(p_vsock.gpu_backend, "cuda");
        assert_eq!(p_vsock.gpu_bridge, "cuda-vsock");
        assert!(p_vsock.vfio_available);

        probe.vfio_requested = true;
        let p_vfio = detect_vm_gpu_profile_with(&probe);
        assert_eq!(p_vfio.hypervisor, "linux-kvm");
        assert!(p_vfio.vm_capable);
        assert_eq!(p_vfio.gpu_backend, "cuda");
        assert_eq!(p_vfio.gpu_bridge, "cuda-vfio");
    }

    #[test]
    fn detect_linux_rocm_and_vulkan_profiles() {
        let mut rocm = base_probe("linux", "x86_64");
        rocm.kvm_available = true;
        rocm.rocm_available = true;
        let p_rocm = detect_vm_gpu_profile_with(&rocm);
        assert_eq!(p_rocm.hypervisor, "linux-kvm");
        assert!(p_rocm.vm_capable);
        assert_eq!(p_rocm.gpu_backend, "rocm");
        assert_eq!(p_rocm.gpu_bridge, "rocm-vsock");

        let mut vk = base_probe("linux", "x86_64");
        vk.kvm_available = true;
        vk.vulkan_available = true;
        let p_vk = detect_vm_gpu_profile_with(&vk);
        assert_eq!(p_vk.gpu_backend, "vulkan");
        assert_eq!(p_vk.gpu_bridge, "vulkan-vsock");
    }

    #[test]
    fn detect_windows_whp_wgpu_profile() {
        let mut win = base_probe("windows", "x86_64");
        win.whp_available = true;
        win.wgpu_available = true;
        let p = detect_vm_gpu_profile_with(&win);
        assert_eq!(p.hypervisor, "windows-whp");
        assert!(p.vm_capable);
        assert_eq!(p.gpu_backend, "wgpu");
        assert_eq!(p.gpu_bridge, "wgpu-vsock");
    }

    #[test]
    fn detect_cpu_only_and_no_hypervisor_hosts() {
        let mut linux_cpu = base_probe("linux", "x86_64");
        linux_cpu.kvm_available = true;
        let p_cpu = detect_vm_gpu_profile_with(&linux_cpu);
        assert_eq!(p_cpu.hypervisor, "linux-kvm");
        assert!(p_cpu.vm_capable);
        assert_eq!(p_cpu.gpu_backend, "none");
        assert_eq!(p_cpu.gpu_bridge, "none");

        let linux_no_kvm = base_probe("linux", "x86_64");
        let p_no_kvm = detect_vm_gpu_profile_with(&linux_no_kvm);
        assert_eq!(p_no_kvm.hypervisor, "none");
        assert!(!p_no_kvm.vm_capable);
        assert_eq!(p_no_kvm.gpu_backend, "none");
        assert_eq!(p_no_kvm.gpu_bridge, "none");

        let mac_intel = base_probe("macos", "x86_64");
        let p_intel = detect_vm_gpu_profile_with(&mac_intel);
        assert_eq!(p_intel.hypervisor, "macos-vz");
        assert!(p_intel.vm_capable);
        assert_eq!(p_intel.gpu_backend, "none");
        assert_eq!(p_intel.gpu_bridge, "none");
    }

    #[test]
    fn resolve_vm_gpu_mode_handles_auto_and_refuses_unsupported_backends() {
        let mac = detect_vm_gpu_profile_with(&base_probe("macos", "aarch64"));
        assert_eq!(
            resolve_vm_gpu_mode(None, &mac).unwrap(),
            ResolvedVmGpu {
                mode: "metal".into(),
                bridge: "metal-vsock".into(),
            }
        );
        assert_eq!(
            resolve_vm_gpu_mode(Some("auto"), &mac).unwrap(),
            ResolvedVmGpu {
                mode: "metal".into(),
                bridge: "metal-vsock".into(),
            }
        );
        assert_eq!(
            resolve_vm_gpu_mode(Some("none"), &mac).unwrap(),
            ResolvedVmGpu {
                mode: "none".into(),
                bridge: "none".into(),
            }
        );
        assert!(resolve_vm_gpu_mode(Some("vfio"), &mac)
            .unwrap_err()
            .contains("linux-kvm"));
        assert!(resolve_vm_gpu_mode(Some("cuda"), &mac)
            .unwrap_err()
            .contains("not supported"));
        assert!(resolve_vm_gpu_mode(Some("bogus"), &mac)
            .unwrap_err()
            .contains("unsupported gpu mode"));

        let mut linux_probe = base_probe("linux", "x86_64");
        linux_probe.kvm_available = true;
        linux_probe.cuda_available = true;
        let linux_no_vfio = detect_vm_gpu_profile_with(&linux_probe);
        assert_eq!(
            resolve_vm_gpu_mode(Some("auto"), &linux_no_vfio).unwrap(),
            ResolvedVmGpu {
                mode: "cuda".into(),
                bridge: "cuda-vsock".into(),
            }
        );
        assert!(resolve_vm_gpu_mode(Some("vfio"), &linux_no_vfio)
            .unwrap_err()
            .contains("/dev/vfio"));
        assert!(resolve_vm_gpu_mode(Some("metal"), &linux_no_vfio).is_err());

        linux_probe.vfio_available = true;
        let linux_vfio = detect_vm_gpu_profile_with(&linux_probe);
        assert_eq!(
            resolve_vm_gpu_mode(Some("vfio"), &linux_vfio).unwrap(),
            ResolvedVmGpu {
                mode: "vfio".into(),
                bridge: "cuda-vfio".into(),
            }
        );
    }
}
