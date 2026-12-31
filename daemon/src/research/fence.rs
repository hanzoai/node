// Copyright (C) 2026, Hanzo AI, Inc. All rights reserved.
// SPDX-License-Identifier: BSD-3-Clause-Eco

//! What a run may do with this computer's GPU.
//!
//! hanzod serves the model, in one engine. A run asks that engine for answers and is given
//! no GPU of its own. A run that the queue gave the GPU alone computes on it and may not
//! listen on a port, so it cannot serve a second model. The kernel keeps both (Landlock,
//! Linux 6.10 and later), for the run and everything it starts, whichever program that is.
//! Elsewhere hanzo-engine keeps the rule itself: it loads no model beside hanzod's.

use tokio::process::Command;

/// How much of the GPU a run holds.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Gpu {
    /// None: it asks hanzod's engine.
    #[default]
    None,
    /// All of it, by the queue's exclusive lease.
    Alone,
}

/// Puts `cmd` behind the fence, or says why it cannot be. A computer without a GPU needs none,
/// and one with an older kernel has none.
#[cfg(target_os = "linux")]
pub(crate) fn raise(cmd: &mut Command, gpu: Gpu) -> Result<(), String> {
    raise_at(cmd, gpu, std::path::Path::new("/dev"))
        .map_err(|e| format!("this run cannot be kept off the GPU: {e}"))
}

#[cfg(not(target_os = "linux"))]
pub(crate) fn raise(_: &mut Command, _: Gpu) -> Result<(), String> {
    Ok(())
}

/// A device that computes: NVIDIA, AMD, Direct3D under WSL, or an NPU.
#[cfg(target_os = "linux")]
fn computes(name: &str) -> bool {
    name.starts_with("nvidia") || matches!(name, "kfd" | "dri" | "dxg" | "accel")
}

/// Whether the kernel has the Landlock that `gpu` needs. One that forbids the question to this
/// service is an error and not an old kernel.
#[cfg(target_os = "linux")]
fn kernel_can(gpu: Gpu) -> std::io::Result<bool> {
    let needed = match gpu {
        Gpu::Alone => landlock::ABI::V4,
        Gpu::None => landlock::ABI::V5,
    };
    // LANDLOCK_CREATE_RULESET_VERSION: makes nothing and returns the version.
    let version = unsafe {
        libc::syscall(
            libc::SYS_landlock_create_ruleset,
            std::ptr::null::<libc::c_void>(),
            0usize,
            1u32,
        )
    };
    if version >= 0 {
        return Ok(version >= needed as libc::c_long);
    }
    match std::io::Error::last_os_error() {
        e if matches!(e.raw_os_error(), Some(libc::ENOSYS | libc::EOPNOTSUPP)) => Ok(false),
        e => Err(std::io::Error::other(format!(
            "{e}; the service file is from before it: hanzod install --system"
        ))),
    }
}

#[cfg(target_os = "linux")]
fn raise_at(
    cmd: &mut Command,
    gpu: Gpu,
    dev: &std::path::Path,
) -> Result<(), Box<dyn std::error::Error>> {
    use landlock::{
        AccessFs, AccessNet, CompatLevel, Compatible, PathBeneath, PathFd, Ruleset, RulesetAttr,
        RulesetCreatedAttr,
    };

    // A link names a device that is listed itself, or something that is not one.
    let nodes: Vec<_> = std::fs::read_dir(dev)?
        .filter_map(Result::ok)
        .filter(|e| e.file_type().is_ok_and(|t| !t.is_symlink()))
        .map(|e| (computes(&e.file_name().to_string_lossy()), e.path()))
        .collect();
    if !nodes.iter().any(|(gpu, _)| *gpu) || !kernel_can(gpu)? {
        return Ok(());
    }
    let rules = Ruleset::default().set_compatibility(CompatLevel::HardRequirement);
    let rules = match gpu {
        Gpu::Alone => rules.handle_access(AccessNet::BindTcp)?.create()?,
        // A GPU is worked by ioctl. Every other device keeps it, and files are not touched:
        // moving one to another folder is refused by any fence that does not allow it.
        Gpu::None => {
            let mut rules = rules
                .handle_access(AccessFs::IoctlDev | AccessFs::Refer)?
                .create()?
                .add_rule(PathBeneath::new(PathFd::new("/")?, AccessFs::Refer))?;
            for (_, path) in nodes.iter().filter(|(gpu, _)| !gpu) {
                // One that is gone, or that this user cannot reach, needs no rule.
                if let Ok(node) = PathFd::new(path) {
                    rules = rules.add_rule(PathBeneath::new(node, AccessFs::IoctlDev))?;
                }
            }
            rules
        }
    };
    let mut rules = Some(rules);
    // SAFETY: the rules are made here; the child only makes the calls that apply them.
    unsafe {
        cmd.pre_exec(move || {
            let kept = rules.take().map(|r| r.restrict_self());
            match kept {
                Some(Ok(_)) => Ok(()),
                _ => Err(std::io::Error::from_raw_os_error(libc::EPERM)),
            }
        });
    }
    Ok(())
}

#[cfg(all(test, target_os = "linux"))]
mod tests {
    use super::*;
    use std::path::Path;

    /// A folder that stands for `/dev`. None of the real devices is listed in it, so behind a
    /// fence made from it a real terminal is as closed to a run as a GPU is.
    fn dev(names: &[&str]) -> tempfile::TempDir {
        let dir = tempfile::tempdir().unwrap();
        for name in names {
            std::fs::write(dir.path().join(name), "").unwrap();
        }
        dir
    }

    async fn sh(script: &str, gpu: Gpu, dev: &Path) -> bool {
        let mut cmd = Command::new("sh");
        cmd.arg("-c")
            .arg(script)
            .env("SELF", std::env::current_exe().unwrap());
        raise_at(&mut cmd, gpu, dev).unwrap();
        cmd.output().await.unwrap().status.success()
    }

    /// Reads a terminal's settings, which only `ioctl` can.
    const ASK: &str = "stty -g </dev/ptmx";
    /// Runs `listens` below.
    const LISTEN: &str = "\"$SELF\" --ignored --exact research::fence::tests::listens";

    #[test]
    #[ignore = "the runs below start it"]
    fn listens() {
        std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    }

    #[tokio::test]
    async fn a_run_is_kept_off_the_gpu_and_so_is_what_it_starts() {
        let dev = dev(&["null", "nvidia0"]);
        // A kernel from before the fence leaves the run as it was.
        let open = !kernel_can(Gpu::None).unwrap();
        assert_eq!(sh(ASK, Gpu::None, dev.path()).await, open);
        let below = format!("setsid -w sh -c '{ASK}'");
        assert_eq!(sh(&below, Gpu::None, dev.path()).await, open);
        assert!(sh(LISTEN, Gpu::None, dev.path()).await);
    }

    #[tokio::test]
    async fn a_run_keeps_its_files_and_every_other_device() {
        let (dev, files) = (dev(&["nvidia0"]), tempfile::tempdir().unwrap());
        let moves = format!(
            "cd {} && mkdir a b && touch a/f && mv -T a/f b/f && ln b/f a/g",
            files.path().display()
        );
        assert!(sh(&moves, Gpu::None, dev.path()).await);
        // The real devices, with a GPU among them if there is one: without, there is no fence.
        assert!(sh(ASK, Gpu::None, Path::new("/dev")).await);
    }

    #[tokio::test]
    async fn a_run_that_holds_the_gpu_cannot_serve() {
        let dev = dev(&["kfd"]);
        assert!(sh(ASK, Gpu::Alone, dev.path()).await);
        let open = !kernel_can(Gpu::Alone).unwrap();
        assert_eq!(sh(LISTEN, Gpu::Alone, dev.path()).await, open);
    }

    #[tokio::test]
    async fn a_computer_without_a_gpu_has_no_fence() {
        let dev = dev(&["null"]);
        for gpu in [Gpu::None, Gpu::Alone] {
            assert!(sh(&format!("{ASK} && {LISTEN}"), gpu, dev.path()).await);
        }
    }
}
