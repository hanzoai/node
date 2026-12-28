// Copyright (C) 2026, Hanzo AI, Inc. All rights reserved.
// SPDX-License-Identifier: BSD-3-Clause-Eco

use super::gpu::{detect_vm_gpu_profile_with, VmGpuProbe};
use super::host::{
    fits, headroom, port_is_free, record_vmm, sanitize_segment, statvfs, unfilled, vmm_group_alive,
    Caller, DiskLock, EnsureReq, Plan, Ports, Space, HOST_PORTS, MAX_PORTS,
};
use super::{vm_id, VmScope};
use crate::auth::Principal;
use crate::me::Owner;
use crate::memory_admission::{AdmissionPolicy, PhysicalMemory};
use crate::proc;
use crate::zap::Response;
use std::io;
use std::path::Path;
use std::time::Duration;

pub(super) fn owner() -> Owner {
    Owner {
        sub: "user-1".into(),
        org: "hanzo".into(),
        client: "hanzo-cli".into(),
    }
}

pub(super) fn person(
    sub: &str,
    owner_claim: &str,
    name: &str,
    home: &str,
    role: &str,
) -> Principal {
    Principal {
        owner: owner_claim.into(),
        name: name.into(),
        sub: sub.into(),
        aud: vec!["hanzo-cli".into()],
        azp: "hanzo-cli".into(),
        token_type: "access-token".into(),
        class: String::new(),
        scope: "openid".into(),
        imp: false,
        acted: false,
        orgs: vec![crate::auth::OrgRef {
            org: home.into(),
            role: role.into(),
        }],
    }
}

pub(super) fn the_owner() -> Principal {
    person("user-1", "hanzo", "z", "hanzo", "member")
}

fn status(r: Result<Caller, Response>) -> u16 {
    r.unwrap_err().status
}

pub(super) fn metal_profile() -> super::VmGpuProfile {
    detect_vm_gpu_profile_with(&VmGpuProbe {
        os: "macos".into(),
        arch: "aarch64".into(),
        vm_binary_present: true,
        kvm_available: false,
        whp_available: false,
        cuda_available: false,
        rocm_available: false,
        vulkan_available: false,
        vfio_available: false,
        vfio_requested: false,
        wgpu_available: false,
    })
}

/// A process group left running, and the note a VMM would have left for it.
pub(super) fn leave_group(dir: &Path, leader_exits: bool) -> std::process::Child {
    let mut cmd = proc::bg_std_cmd("sh");
    cmd.args([
        "-c",
        if leader_exits {
            "sleep 30 &"
        } else {
            "sleep 30 & wait"
        },
    ]);
    let mut child = cmd.spawn().unwrap();
    record_vmm(dir, child.id()).unwrap();
    if leader_exits {
        child.wait().unwrap();
    }
    // Give the shell time to start its child.
    std::thread::sleep(Duration::from_millis(200));
    child
}

pub(super) fn end_group(mut leader: std::process::Child) {
    let pid = leader.id() as i32;
    unsafe { libc::kill(-pid, libc::SIGKILL) };
    let _ = leader.wait();
    for _ in 0..250 {
        if unsafe { libc::kill(-pid, 0) } != 0
            && io::Error::last_os_error().raw_os_error() == Some(libc::ESRCH)
        {
            return;
        }
        std::thread::sleep(Duration::from_millis(20));
    }
}

#[test]
fn user_vms_key_on_the_subject_and_never_on_the_label() {
    // Two people who share the label `lux/alice` through a shared app.
    let a = person("sub-a", "lux", "alice", "acme", "member");
    let b = person("sub-b", "lux", "alice", "zoo", "member");
    assert_eq!(a.label(), b.label());
    let (ca, cb) = (
        Caller::of_token(
            &a,
            &Owner {
                sub: "sub-a".into(),
                org: "acme".into(),
                client: "hanzo-cli".into(),
            },
        )
        .unwrap(),
        Caller::of_token(
            &b,
            &Owner {
                sub: "sub-b".into(),
                org: "zoo".into(),
                client: "hanzo-cli".into(),
            },
        )
        .unwrap(),
    );
    assert_ne!(
        ca.vm_id(VmScope::User).unwrap(),
        cb.vm_id(VmScope::User).unwrap()
    );
    // The same person under another label is the same VM.
    assert_eq!(
        vm_id(VmScope::User, "sub-a"),
        ca.vm_id(VmScope::User).unwrap()
    );
    // A user VM is never an org VM, and an org VM keys on the org alone.
    assert_ne!(vm_id(VmScope::User, "acme"), vm_id(VmScope::Org, "acme"));
    assert_ne!(vm_id(VmScope::Org, "acme"), vm_id(VmScope::Org, "acme-x"));
    assert_ne!(vm_id(VmScope::Org, "acme-x"), vm_id(VmScope::Org, "ACME-X"));
    let id = vm_id(VmScope::User, "sub-a");
    assert!(
        id.starts_with("u-") && id.len() == 34 && id[2..].chars().all(|c| c.is_ascii_hexdigit())
    );
}

#[test]
fn only_the_person_who_owns_the_machine_is_served() {
    assert!(Caller::of_token(&the_owner(), &owner()).is_ok());
    // Another person, even in the owner's own org.
    assert_eq!(
        status(Caller::of_token(
            &person("user-2", "hanzo", "z", "hanzo", "admin"),
            &owner()
        )),
        403
    );
    // The owner's label under another subject (a namesake from another org).
    assert_eq!(
        status(Caller::of_token(
            &person("user-9", "hanzo", "z", "acme", "owner"),
            &owner()
        )),
        403
    );
    // No subject at all.
    assert_eq!(
        status(Caller::of_token(
            &person("", "hanzo", "z", "hanzo", "member"),
            &Owner {
                sub: "".into(),
                ..owner()
            }
        )),
        403
    );
}

#[test]
fn a_token_must_be_a_person_access_token_for_the_owners_client() {
    let mut p = the_owner();
    p.token_type = "id-token".into();
    assert_eq!(status(Caller::of_token(&p, &owner())), 401);
    p.token_type = String::new();
    assert_eq!(status(Caller::of_token(&p, &owner())), 401);

    for class in ["application", "service-account"] {
        let mut m = the_owner();
        m.class = class.into();
        assert_eq!(status(Caller::of_token(&m, &owner())), 403, "{class}");
    }

    let mut imp = the_owner();
    imp.imp = true;
    assert_eq!(status(Caller::of_token(&imp, &owner())), 403);

    let mut acted = the_owner();
    acted.acted = true;
    assert_eq!(status(Caller::of_token(&acted, &owner())), 403);

    let mut confined = the_owner();
    confined.scope = "openid ai:inference".into();
    assert_eq!(status(Caller::of_token(&confined, &owner())), 403);

    let mut other_client = the_owner();
    other_client.aud = vec!["some-third-party-app".into()];
    other_client.azp = String::new();
    assert_eq!(status(Caller::of_token(&other_client, &owner())), 403);
    // A third party's token minted with the owner's client as its resource.
    let mut minted_by_another = the_owner();
    minted_by_another.azp = "some-third-party-app".into();
    assert_eq!(status(Caller::of_token(&minted_by_another, &owner())), 403);
    let mut no_aud = the_owner();
    no_aud.aud = vec![];
    no_aud.azp = String::new();
    assert_eq!(status(Caller::of_token(&no_aud, &owner())), 403);
    // Without an authorized party the audience decides.
    let mut by_aud = the_owner();
    by_aud.azp = String::new();
    assert!(Caller::of_token(&by_aud, &owner()).is_ok());

    let mut homeless = the_owner();
    homeless.orgs = vec![];
    assert_eq!(status(Caller::of_token(&homeless, &owner())), 403);
}

#[test]
fn the_org_vm_is_the_home_org_of_the_machine_and_not_the_apps_org() {
    // The `owner` claim is the app's org: it does not make the org VM.
    let via_shared_app = person("user-1", "lux", "z", "acme", "member");
    let c = Caller::of_token(&via_shared_app, &owner()).unwrap();
    assert_eq!(c.home, "acme");
    assert_eq!(c.vm_id(VmScope::Org).unwrap_err().status, 403);
    assert!(c.vm_id(VmScope::User).is_ok());

    // Home org equal to the machine's org: an org VM, with no pooled-org list.
    let c = Caller::of_token(&the_owner(), &owner()).unwrap();
    assert_eq!(c.vm_id(VmScope::Org).unwrap(), vm_id(VmScope::Org, "hanzo"));
    let admin_org = Owner {
        org: "admin".into(),
        ..owner()
    };
    let c = Caller::of_token(
        &person("user-1", "admin", "z", "admin", "owner"),
        &admin_org,
    )
    .unwrap();
    assert!(c.vm_id(VmScope::Org).is_ok());
}

#[test]
fn the_socket_and_a_token_resolve_to_the_same_home_org_and_payer() {
    // Signed in through a shared `lux` app, the person's home org is `acme`:
    // the vault yields `acme`, as the token's `orgs[0]` does.
    let o = Owner {
        sub: "user-1".into(),
        org: "acme".into(),
        client: "lux-cli".into(),
    };
    let mut p = person("user-1", "lux", "z", "acme", "member");
    p.aud = vec!["lux-cli".into()];
    p.azp = "lux-cli".into();
    let by_token = Caller::of_token(&p, &o).unwrap();
    let by_socket = Caller::of_socket("lux/z", &o);
    assert_eq!(
        (by_token.home.as_str(), by_token.machine_org),
        ("acme", true)
    );
    assert_eq!(
        (by_socket.home.clone(), by_socket.machine_org),
        (by_token.home.clone(), by_token.machine_org)
    );
    assert_eq!(
        by_socket.vm_id(VmScope::Org).unwrap(),
        by_token.vm_id(VmScope::Org).unwrap()
    );
    assert_ne!(
        by_socket.vm_id(VmScope::Org).unwrap(),
        vm_id(VmScope::Org, "lux")
    );
}

#[test]
fn only_an_org_admin_claim_makes_an_org_admin() {
    let admin = |role: &str| {
        Caller::of_token(&person("user-1", "hanzo", "z", "hanzo", role), &owner())
            .unwrap()
            .org_admin
    };
    assert!(admin("admin") && admin("Owner"));
    assert!(!admin("member") && !admin(""));
    // The bare socket carries no token, so no admin claim.
    assert!(!Caller::of_socket("hanzo/z", &owner()).org_admin);
}

#[test]
fn a_boot_request_stays_inside_the_ceilings_and_validates_gpu() {
    let profile = metal_profile();
    let plan = Plan::of(&EnsureReq::default(), &profile).unwrap();
    assert_eq!((plan.cpus, plan.memory_mb, plan.disk_mb), (2, 1024, 8192));
    assert_eq!(plan.gpu_mode, "metal");
    assert_eq!(plan.gpu_bridge, "metal-vsock");

    let ask = |f: &dyn Fn(&mut EnsureReq)| {
        let mut r = EnsureReq::default();
        f(&mut r);
        Plan::of(&r, &profile)
    };
    assert!(ask(&|r| r.cpus = Some(4)).is_ok());
    assert!(ask(&|r| r.cpus = Some(5)).is_err());
    assert!(ask(&|r| r.cpus = Some(0)).is_err());
    assert!(ask(&|r| r.memory_mb = Some(8192)).is_ok());
    assert!(ask(&|r| r.memory_mb = Some(16384)).is_err());
    assert!(ask(&|r| r.disk_mb = Some(32768)).is_ok());
    assert!(ask(&|r| r.disk_mb = Some(131072)).is_err());
    assert!(ask(&|r| r.ports = vec![1, 2, 3, 4, 5, 6, 7, 8, 9]).is_err());
    assert!(ask(&|r| r.ports = vec![80, 80]).is_err());
    assert!(ask(&|r| r.ports = vec![0]).is_err());
    assert!(ask(&|r| r.ports = vec![80, 8080]).is_ok());
    assert!(ask(&|r| r.gpu = Some("auto".into())).is_ok());
    assert!(ask(&|r| r.gpu = Some("none".into())).is_ok());
    assert!(ask(&|r| r.gpu = Some("metal".into())).is_ok());
    assert!(ask(&|r| r.gpu = Some("cuda".into())).is_err());
    assert!(ask(&|r| r.gpu = Some("vfio".into())).is_err());
}

#[test]
fn one_caller_can_name_two_vms_and_no_more() {
    let c = Caller::of_token(&the_owner(), &owner()).unwrap();
    let ids: Vec<String> = [VmScope::User, VmScope::Org]
        .iter()
        .map(|s| c.vm_id(*s).unwrap())
        .collect();
    assert_eq!(ids.len(), 2);
    assert_ne!(ids[0], ids[1]);
}

#[test]
fn a_disk_fits_while_it_stays_at_or_under_ninety_percent() {
    let gib = 1u64 << 30;
    let s = Space {
        total: 100 * gib,
        avail: 20 * gib,
    };
    assert!(fits(s, 10 * gib));
    assert!(!fits(s, 10 * gib + 1));
    assert!(!fits(
        Space {
            total: 100 * gib,
            avail: 5 * gib,
        },
        0
    ));
    assert!(!fits(Space { total: 0, avail: 0 }, 0));
    assert!(fits(
        Space {
            total: 100 * gib,
            avail: 100 * gib,
        },
        90 * gib
    ));
    assert!(!fits(
        Space {
            total: 100 * gib,
            avail: 100 * gib,
        },
        90 * gib + 1
    ));
    assert!(!fits(s, u64::MAX), "no overflow into a pass");
}

#[test]
fn the_host_reports_the_space_under_a_path() {
    let d = tempfile::tempdir().unwrap();
    let s = statvfs(d.path()).unwrap();
    assert!(s.total > 0 && s.avail <= s.total);
    assert!(statvfs(&d.path().join("missing")).is_err());
}

#[test]
fn a_sparse_disk_may_still_grow_by_what_it_does_not_hold() {
    let d = tempfile::tempdir().unwrap();
    let img = d.path().join("x.ext4");
    let f = std::fs::File::create(&img).unwrap();
    f.set_len(8 << 30).unwrap();
    let grow = unfilled(&img, 8 << 30);
    assert!(grow > (8 << 30) - (1 << 20), "{grow}");
    assert_eq!(unfilled(&d.path().join("none"), 5), 5);
}

#[test]
fn headroom_matches_shared_admission_policy() {
    let p = PhysicalMemory {
        total_bytes: 64 << 30,
        available_bytes: 64 << 30,
        swap_used_bytes: 0,
    };
    assert_eq!(
        headroom(p),
        AdmissionPolicy::for_host(p).infra_reserve_bytes
    );
    let z = PhysicalMemory {
        total_bytes: 0,
        available_bytes: 0,
        swap_used_bytes: 0,
    };
    assert_eq!(headroom(z), 0);
}

#[test]
fn host_ports_are_loopback_service_free_and_never_privileged() {
    assert!(*HOST_PORTS.start() >= 1024);
    for known in [
        22u16, 80, 443, 2379, 2380, 3690, 6443, 8080, 10250, 10255, 36930,
    ] {
        assert!(!HOST_PORTS.contains(&known), "{known} is a service port");
    }
    assert!(HOST_PORTS.count() >= 2 * MAX_PORTS);
}

#[test]
fn host_ports_are_allocated_not_chosen_and_never_shared() {
    let reg = Ports::new();
    let a = reg.lease("u-a", &[8080, 3000], |_| true).unwrap();
    let b = reg.lease("o-b", &[8080], |_| true).unwrap();
    let hosts: Vec<u16> = a.pairs.iter().chain(&b.pairs).map(|p| p.0).collect();
    let mut uniq = hosts.clone();
    uniq.sort_unstable();
    uniq.dedup();
    assert_eq!(uniq.len(), 3);
    assert!(hosts.iter().all(|h| HOST_PORTS.contains(h)));
    // The guest port is the caller's; the host port never is.
    assert_eq!(
        a.pairs.iter().map(|p| p.1).collect::<Vec<_>>(),
        [8080, 3000]
    );

    // A port something else holds is skipped.
    let first = *HOST_PORTS.start();
    let c = reg.lease("u-c", &[1], |p| p != first + 3).unwrap();
    assert!(!c.pairs.iter().any(|p| p.0 == first + 3));

    // A lease that cannot be filled takes nothing, and a dropped lease frees its ports.
    let before = reg.taken.lock().unwrap().len();
    assert!(reg.lease("u-d", &[1, 2], |_| false).is_err());
    assert_eq!(reg.taken.lock().unwrap().len(), before);
    drop(a);
    assert_eq!(reg.taken.lock().unwrap().len(), before - 2);
}

#[test]
fn a_port_already_bound_on_loopback_is_not_free() {
    let held = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = held.local_addr().unwrap().port();
    assert!(!port_is_free(port));
    drop(held);
    assert!(port_is_free(port));
}

#[test]
fn the_disk_lock_refuses_a_second_holder_and_no_child_inherits_it() {
    let d = tempfile::tempdir().unwrap();
    let path = d.path().join("disk.lock");
    let first = DiskLock::acquire(&path).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::io::AsRawFd;
        let flags = unsafe { libc::fcntl(first.file.as_raw_fd(), libc::F_GETFD) };
        assert!(
            flags >= 0 && (flags & libc::FD_CLOEXEC) != 0,
            "disk.lock fd must carry FD_CLOEXEC"
        );
    }
    assert_eq!(
        DiskLock::acquire(&path).err().unwrap().kind(),
        io::ErrorKind::WouldBlock
    );

    // A child started while the lock is held does not keep it.
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    rt.block_on(async {
        let mut cmd = proc::bg_tokio_cmd("sleep");
        cmd.arg("30").kill_on_drop(true);
        let mut child = cmd.spawn().unwrap();
        drop(first);
        assert!(
            DiskLock::acquire(&path).is_ok(),
            "the child inherited the disk lock"
        );
        child.kill().await.unwrap();
    });
}

#[test]
fn a_vmm_group_left_running_is_found_whether_or_not_its_leader_lives() {
    let d = tempfile::tempdir().unwrap();
    assert!(!vmm_group_alive(d.path()), "no note, no VMM");

    // The leader is gone and its child runs on.
    let leader = leave_group(d.path(), true);
    assert!(vmm_group_alive(d.path()));
    end_group(leader);
    assert!(!vmm_group_alive(d.path()));

    // The leader and its child both run.
    let leader = leave_group(d.path(), false);
    assert!(vmm_group_alive(d.path()));
    end_group(leader);
    assert!(!vmm_group_alive(d.path()));

    // A live process that merely has the recorded pid, started at another time, is a stranger.
    let leader = leave_group(d.path(), false);
    std::fs::write(d.path().join("vmm.pid"), format!("{} 1", leader.id())).unwrap();
    assert!(!vmm_group_alive(d.path()));
    end_group(leader);

    std::fs::write(d.path().join("vmm.pid"), "garbage").unwrap();
    assert!(!vmm_group_alive(d.path()));
}

#[test]
fn a_requested_checkpoint_name_cannot_leave_the_vm() {
    assert_eq!(sanitize_segment("../../u-victim-main"), "u-victim-main");
    assert_eq!(sanitize_segment("a/b"), "ab");
}

#[test]
fn from_is_not_a_field() {
    let r: Result<EnsureReq, _> = serde_json::from_str(r#"{"from":"u-0123-main"}"#);
    assert!(r.is_err());
    let r: Result<EnsureReq, _> = serde_json::from_str(r#"{"ports":["8080:80"]}"#);
    assert!(r.is_err(), "a caller names a guest port, never a host port");
}
