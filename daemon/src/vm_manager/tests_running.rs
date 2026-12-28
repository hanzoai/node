// Copyright (C) 2026, Hanzo AI, Inc. All rights reserved.
// SPDX-License-Identifier: BSD-3-Clause-Eco

//! Manager integration tests against a stand-in VMM script that speaks the stdio
//! protocol and boots nothing.

use super::host::{vmm_group_alive, DiskLock, HOST_PORTS, MAX_SNAPSHOTS};
use super::tests::{end_group, leave_group, metal_profile, owner, person, the_owner};
use super::{vm_id, Host, Space, VmGpuProfile, VmManager, VmScope};
use crate::auth::Principal;
use crate::ledger::Ledger;
use crate::me::Owner;
use crate::memory_admission;
use crate::table::{Reply, Standing, Subsystem};
use crate::zap::Request;
use serde_json::{json, Value};
use std::io;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex as StdMutex};

const FAKE_VMM: &str = r#"#!/bin/sh
printf '%s\n' "$$" >> "$HANZO_VM_HOME/boots"
printf '%s\n' "$@" > "$HANZO_VM_HOME/argv"
printf 'HANZO_VM_GPU=%s\nHANZO_VM_GPU_BRIDGE=%s\nHANZO_GPU_BRIDGE_ADDR=%s\n' \
  "${HANZO_VM_GPU:-}" "${HANZO_VM_GPU_BRIDGE:-}" "${HANZO_GPU_BRIDGE_ADDR:-}" \
  > "$HANZO_VM_HOME/env"
printf '%s\n' '{"jsonrpc":"2.0","method":"ready"}'
while IFS= read -r line; do
  id=$(printf '%s' "$line" | sed -n 's/.*"id":\([0-9][0-9]*\).*/\1/p')
  printf '{"jsonrpc":"2.0","id":%s,"result":{}}\n' "$id"
done
"#;

struct Rig {
    _dir: tempfile::TempDir,
    home: PathBuf,
    mgr: Arc<VmManager>,
    owner: Arc<StdMutex<Owner>>,
    gpu_profile: Arc<StdMutex<VmGpuProfile>>,
    ledger_path: PathBuf,
    memory_ok: Arc<std::sync::atomic::AtomicBool>,
    space: Arc<StdMutex<Space>>,
}

fn rig() -> Rig {
    let dir = tempfile::tempdir().unwrap();
    let home = dir.path().join("vm");
    std::fs::create_dir_all(&home).unwrap();
    std::fs::write(home.join("Image"), b"k").unwrap();
    std::fs::write(home.join("rootfs.ext4"), b"r").unwrap();
    let vmm = dir.path().join("hanzo-vm");
    std::fs::write(&vmm, FAKE_VMM).unwrap();
    std::fs::set_permissions(&vmm, std::fs::Permissions::from_mode(0o700)).unwrap();
    let owner = Arc::new(StdMutex::new(owner()));
    let gpu_profile = Arc::new(StdMutex::new(metal_profile()));
    let memory_ok = Arc::new(std::sync::atomic::AtomicBool::new(true));
    let memory_ledger = dir.path().join("memory.json");
    let space = Arc::new(StdMutex::new(Space {
        total: 1 << 40,
        avail: 900 << 30,
    }));
    let (o, gp, ok, sp) = (
        owner.clone(),
        gpu_profile.clone(),
        memory_ok.clone(),
        space.clone(),
    );
    let host = Host {
        owner: Arc::new(move || Some(o.lock().unwrap().clone())),
        vmm: Arc::new(move || Some(vmm.clone())),
        gpu_profile: Arc::new(move || gp.lock().unwrap().clone()),
        reserve: Arc::new(move |id, bytes| {
            if !ok.load(std::sync::atomic::Ordering::SeqCst) {
                return Err(io::Error::new(io::ErrorKind::OutOfMemory, "headroom"));
            }
            memory_admission::reserve_job_at(memory_ledger.clone(), id, bytes, 0, None)
        }),
        space: Arc::new(move |_| Ok(*sp.lock().unwrap())),
        home: home.clone(),
    };
    let ledger_path = dir.path().join("ledger");
    let mgr = VmManager::on(Arc::new(Ledger::open(ledger_path.clone())), host);
    Rig {
        _dir: dir,
        home,
        mgr,
        owner,
        gpu_profile,
        ledger_path,
        memory_ok,
        space,
    }
}

fn call(m: &str, path: &str, body: Value) -> Request {
    Request {
        method: m.into(),
        target: path.into(),
        headers: vec![],
        body: if body.is_null() {
            vec![]
        } else {
            serde_json::to_vec(&body).unwrap()
        },
    }
}

async fn send(mgr: &VmManager, p: &Principal, m: &str, path: &str, body: Value) -> (u16, Value) {
    let who = p.label();
    let Reply::Whole(r) = mgr
        .frame_for(&who, Standing::Token(p), call(m, path, body))
        .await
        .unwrap()
    else {
        panic!("whole reply")
    };
    (
        r.status,
        serde_json::from_slice(&r.body).unwrap_or(Value::Null),
    )
}

fn pid_alive(pid: i64) -> bool {
    unsafe { libc::kill(pid as i32, 0) == 0 }
}

fn boots(home: &Path, vm_id: &str) -> usize {
    std::fs::read_to_string(home.join("tenants").join(vm_id).join("boots"))
        .map(|s| s.lines().count())
        .unwrap_or(0)
}

#[tokio::test(flavor = "multi_thread")]
async fn post_vm_resolves_gpu_passes_bridge_env_and_refuses_unsupported_backends() {
    let r = rig();
    let p = the_owner();
    let id = vm_id(VmScope::User, "user-1");

    // Unsupported GPU backends fail closed with HTTP 400 before booting anything.
    let (s, body) = send(&r.mgr, &p, "POST", "/v1/vm", json!({ "gpu": "vfio" })).await;
    assert_eq!(s, 400, "{body}");
    assert!(body["error"].as_str().unwrap().contains("linux-kvm"));
    let (s, body) = send(&r.mgr, &p, "POST", "/v1/vm", json!({ "gpu": "cuda" })).await;
    assert_eq!(s, 400, "{body}");
    assert!(body["error"].as_str().unwrap().contains("not supported"));
    assert_eq!(boots(&r.home, &id), 0);

    // Default (`auto`) on macOS Metal resolves to `metal` + `metal-vsock` and sets child env.
    let (s, up) = send(&r.mgr, &p, "POST", "/v1/vm", json!({})).await;
    assert_eq!(s, 200, "{up}");
    assert_eq!(up["vm"]["gpu"], "metal");
    assert_eq!(up["vm"]["gpu_bridge"], "metal-vsock");

    let env_dump = std::fs::read_to_string(r.home.join("tenants").join(&id).join("env")).unwrap();
    assert!(env_dump.contains("HANZO_VM_GPU=metal\n"), "{env_dump}");
    assert!(
        env_dump.contains("HANZO_VM_GPU_BRIDGE=metal-vsock\n"),
        "{env_dump}"
    );
    assert!(
        env_dump.contains("HANZO_GPU_BRIDGE_ADDR=127.0.0.1:3690\n"),
        "{env_dump}"
    );

    // GET /v1/vm and GET /v1/vm/health surface `vm_gpu`.
    let (s, list) = send(&r.mgr, &p, "GET", "/v1/vm", Value::Null).await;
    assert_eq!(s, 200);
    assert_eq!(list["vm_gpu"]["hypervisor"], "macos-vz");
    assert_eq!(list["vm_gpu"]["vm_capable"], true);
    assert_eq!(list["vm_gpu"]["gpu_backend"], "metal");
    assert_eq!(list["vm_gpu"]["gpu_bridge"], "metal-vsock");

    let Reply::Whole(health) = r
        .mgr
        .frame_for(
            "open",
            Standing::Open,
            call("GET", "/v1/vm/health", Value::Null),
        )
        .await
        .unwrap()
    else {
        panic!("whole reply")
    };
    assert_eq!(health.status, 200);
    let health_json: Value = serde_json::from_slice(&health.body).unwrap();
    assert_eq!(health_json["vm_gpu"]["gpu_bridge"], "metal-vsock");

    send(&r.mgr, &p, "POST", "/v1/vm/stop", Value::Null).await;

    // Explicit `"gpu": "none"` passes HANZO_VM_GPU=none and clears HANZO_GPU_BRIDGE_ADDR.
    let (s, up_none) = send(&r.mgr, &p, "POST", "/v1/vm", json!({ "gpu": "none" })).await;
    assert_eq!(s, 200, "{up_none}");
    assert_eq!(up_none["vm"]["gpu"], "none");
    assert_eq!(up_none["vm"]["gpu_bridge"], "none");
    let env_none = std::fs::read_to_string(r.home.join("tenants").join(&id).join("env")).unwrap();
    assert!(env_none.contains("HANZO_VM_GPU=none\n"), "{env_none}");
    assert!(env_none.contains("HANZO_GPU_BRIDGE_ADDR=\n"), "{env_none}");
    send(&r.mgr, &p, "POST", "/v1/vm/stop", Value::Null).await;

    // Switch host profile to Linux KVM + CUDA + VFIO and verify `vfio` succeeds.
    *r.gpu_profile.lock().unwrap() = VmGpuProfile {
        hypervisor: "linux-kvm".into(),
        vm_binary_present: true,
        vm_capable: true,
        gpu_backend: "cuda".into(),
        gpu_bridge: "cuda-vsock".into(),
        vfio_available: true,
    };
    let (s, up_vfio) = send(&r.mgr, &p, "POST", "/v1/vm", json!({ "gpu": "vfio" })).await;
    assert_eq!(s, 200, "{up_vfio}");
    assert_eq!(up_vfio["vm"]["gpu"], "vfio");
    assert_eq!(up_vfio["vm"]["gpu_bridge"], "cuda-vfio");
    send(&r.mgr, &p, "POST", "/v1/vm/stop", Value::Null).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn concurrent_ensures_boot_one_vmm_with_its_own_home_and_no_from() {
    let r = rig();
    let p = the_owner();
    let id = vm_id(VmScope::User, "user-1");
    let ask = || {
        send(
            &r.mgr,
            &p,
            "POST",
            "/v1/vm/ensure",
            json!({ "ports": [8080] }),
        )
    };
    let (a, b, c) = tokio::join!(ask(), ask(), ask());
    for (status, _) in [&a, &b, &c] {
        assert_eq!(*status, 200);
    }
    assert_eq!(boots(&r.home, &id), 1, "three ensures, one VMM");
    let pids: Vec<i64> = [&a, &b, &c]
        .iter()
        .map(|x| x.1["vm"]["pid"].as_i64().unwrap())
        .collect();
    assert!(pids.iter().all(|p| *p == pids[0]));
    assert_eq!(
        [&a, &b, &c]
            .iter()
            .filter(|x| x.1["vm"]["reused"] == false)
            .count(),
        1
    );

    let argv = std::fs::read_to_string(r.home.join("tenants").join(&id).join("argv")).unwrap();
    assert!(argv.contains(&format!("--persist={id}")));
    assert!(!argv.contains("--from"));
    let host = a.1["vm"]["ports"][0]["host"].as_u64().unwrap() as u16;
    assert!(HOST_PORTS.contains(&host));
    assert!(argv.contains(&format!("--port={host}:8080")));
    assert!(argv.contains(&format!("--kernel={}", r.home.join("Image").display())));
    assert_eq!(a.1["vm"]["ports"][0]["addr"], "127.0.0.1");

    send(&r.mgr, &p, "POST", "/v1/vm/stop", Value::Null).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn from_is_refused_before_anything_boots() {
    let r = rig();
    let (s, body) = send(
        &r.mgr,
        &the_owner(),
        "POST",
        "/v1/vm/ensure",
        json!({ "from": "u-victim-main" }),
    )
    .await;
    assert_eq!(s, 400, "{body}");
    assert!(!r.home.join("tenants").exists());
}

#[tokio::test(flavor = "multi_thread")]
async fn stop_returns_only_when_the_vmm_has_exited() {
    let r = rig();
    let p = the_owner();
    let (_, up) = send(&r.mgr, &p, "POST", "/v1/vm/ensure", Value::Null).await;
    let pid = up["vm"]["pid"].as_i64().unwrap();
    assert!(pid_alive(pid));
    let (s, _) = send(&r.mgr, &p, "POST", "/v1/vm/stop", Value::Null).await;
    assert_eq!(s, 200);
    assert!(!pid_alive(pid), "stop answered while the VMM still ran");
    // Stopping again is a no-op, and the next ensure boots a fresh VMM on the same disk.
    assert_eq!(
        send(&r.mgr, &p, "POST", "/v1/vm/stop", Value::Null).await.0,
        200
    );
    let (s, again) = send(&r.mgr, &p, "POST", "/v1/vm/ensure", Value::Null).await;
    assert_eq!(s, 200);
    assert_eq!(again["vm"]["reused"], false);
    send(&r.mgr, &p, "POST", "/v1/vm/stop", Value::Null).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_second_process_on_the_same_disk_is_refused() {
    let r = rig();
    let id = vm_id(VmScope::User, "user-1");
    let tenant = r.home.join("tenants").join(&id);
    std::fs::create_dir_all(&tenant).unwrap();
    let _held = DiskLock::acquire(&tenant.join("disk.lock")).unwrap();
    let (s, _) = send(&r.mgr, &the_owner(), "POST", "/v1/vm/ensure", Value::Null).await;
    assert_eq!(s, 409);
    assert_eq!(boots(&r.home, &id), 0);
}

#[tokio::test(flavor = "multi_thread")]
async fn exec_boots_inside_the_same_admission_as_ensure() {
    let r = rig();
    let p = the_owner();
    r.memory_ok
        .store(false, std::sync::atomic::Ordering::SeqCst);
    let (s, body) = send(
        &r.mgr,
        &p,
        "POST",
        "/v1/vm/exec",
        json!({ "argv": ["true"] }),
    )
    .await;
    assert_eq!(s, 503, "{body}");
    assert!(body["error"].as_str().unwrap().contains("host memory"));
    assert_eq!(boots(&r.home, &vm_id(VmScope::User, "user-1")), 0);

    r.memory_ok.store(true, std::sync::atomic::Ordering::SeqCst);
    let (s, body) = send(
        &r.mgr,
        &p,
        "POST",
        "/v1/vm/exec",
        json!({ "argv": ["true"] }),
    )
    .await;
    assert_eq!(s, 200, "{body}");
    let (s, _) = send(&r.mgr, &p, "POST", "/v1/vm/ensure", json!({ "cpus": 16 })).await;
    assert_eq!(s, 400, "the ceiling holds whether or not the VM is up");
    send(&r.mgr, &p, "POST", "/v1/vm/stop", Value::Null).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn nobody_but_the_owner_reaches_a_vm_and_the_refusal_is_recorded() {
    let r = rig();
    for who in [
        person("user-2", "hanzo", "z", "hanzo", "admin"),
        person("user-9", "lux", "z", "hanzo", "owner"),
    ] {
        let (s, _) = send(&r.mgr, &who, "POST", "/v1/vm/ensure", Value::Null).await;
        assert_eq!(s, 403);
        let (s, _) = send(&r.mgr, &who, "GET", "/v1/vm", Value::Null).await;
        assert_eq!(s, 403);
    }
    let mut machine = the_owner();
    machine.class = "application".into();
    assert_eq!(
        send(
            &r.mgr,
            &machine,
            "POST",
            "/v1/vm/exec",
            json!({ "argv": ["id"] })
        )
        .await
        .0,
        403
    );
    assert!(!r.home.join("tenants").exists());
    let log = std::fs::read_to_string(&r.ledger_path).unwrap();
    assert!(log.lines().filter(|l| l.contains("vm.denied")).count() >= 5);

    // Without a bearer on loopback HTTP: refused, never the owner.
    let Reply::Whole(open) = r
        .mgr
        .frame_for(
            "hanzo/z",
            Standing::Open,
            call("POST", "/v1/vm/ensure", Value::Null),
        )
        .await
        .unwrap()
    else {
        panic!()
    };
    assert_eq!(open.status, 401);
    // The label-only door answers nothing.
    let Reply::Whole(bare) = r
        .mgr
        .frame("hanzo/z", call("GET", "/v1/vm", Value::Null))
        .await
        .unwrap()
    else {
        panic!()
    };
    assert_eq!(bare.status, 401);
}

#[tokio::test(flavor = "multi_thread")]
async fn nobody_signed_in_serves_nobody() {
    let r = rig();
    let host_none = Host {
        owner: Arc::new(|| None),
        vmm: r.mgr.host.vmm.clone(),
        gpu_profile: r.mgr.host.gpu_profile.clone(),
        reserve: r.mgr.host.reserve.clone(),
        space: r.mgr.host.space.clone(),
        home: r.home.clone(),
    };
    let mgr = VmManager::on(Arc::new(Ledger::open(r.ledger_path.clone())), host_none);
    let (s, _) = send(&mgr, &the_owner(), "POST", "/v1/vm/ensure", Value::Null).await;
    assert_eq!(s, 403);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_vm_whose_owner_has_changed_is_stopped_before_the_next_boots() {
    let r = rig();
    let (_, up) = send(&r.mgr, &the_owner(), "POST", "/v1/vm/ensure", Value::Null).await;
    let pid = up["vm"]["pid"].as_i64().unwrap();
    assert!(pid_alive(pid));

    *r.owner.lock().unwrap() = Owner {
        sub: "user-2".into(),
        org: "acme".into(),
        client: "hanzo-cli".into(),
    };
    let next = person("user-2", "acme", "bob", "acme", "member");
    let (s, _) = send(&r.mgr, &next, "POST", "/v1/vm/ensure", Value::Null).await;
    assert_eq!(s, 200);
    assert!(
        !pid_alive(pid),
        "the previous owner's VMM outlived the hand-over"
    );
    let (_, list) = send(&r.mgr, &next, "GET", "/v1/vm", Value::Null).await;
    assert_eq!(list["vms"].as_array().unwrap().len(), 1);
    send(&r.mgr, &next, "POST", "/v1/vm/stop", Value::Null).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn delete_removes_the_disk_snapshots_and_checkpoints_and_the_org_vm_needs_an_admin() {
    let r = rig();
    let member = the_owner();
    let admin = person("user-1", "hanzo", "z", "hanzo", "admin");
    let user_id = vm_id(VmScope::User, "user-1");
    let org_id = vm_id(VmScope::Org, "hanzo");

    for scope in ["user", "org"] {
        let (s, body) = send(
            &r.mgr,
            &member,
            "POST",
            "/v1/vm/ensure",
            json!({ "scope": scope }),
        )
        .await;
        assert_eq!(s, 200, "{body}");
    }
    for id in [&user_id, &org_id] {
        let t = r.home.join("tenants").join(id);
        std::fs::create_dir_all(t.join("snapshots/s1")).unwrap();
        std::fs::create_dir_all(t.join("checkpoints")).unwrap();
        std::fs::write(t.join("checkpoints/c1.ext4"), b"x").unwrap();
        std::fs::create_dir_all(t.join("disks")).unwrap();
        std::fs::write(t.join("disks").join(format!("{id}.ext4")), b"d").unwrap();
    }

    // A member may delete their own user VM, not the org's.
    let (s, _) = send(
        &r.mgr,
        &member,
        "DELETE",
        "/v1/vm",
        json!({ "scope": "org" }),
    )
    .await;
    assert_eq!(s, 403);
    assert!(r
        .home
        .join("tenants")
        .join(&org_id)
        .join("snapshots/s1")
        .exists());
    let (s, body) = send(
        &r.mgr,
        &member,
        "DELETE",
        "/v1/vm",
        json!({ "scope": "user" }),
    )
    .await;
    assert_eq!((s, &body["deleted"]), (200, &json!(true)));
    assert!(!r.home.join("tenants").join(&user_id).exists());
    // The other VM's files are untouched by that delete.
    assert!(r.home.join("tenants").join(&org_id).join("disks").exists());

    let (s, _) = send(
        &r.mgr,
        &admin,
        "DELETE",
        "/v1/vm",
        json!({ "scope": "org" }),
    )
    .await;
    assert_eq!(s, 200);
    assert!(!r.home.join("tenants").join(&org_id).exists());
    // Deleting what is not there says so.
    let (_, body) = send(&r.mgr, &member, "DELETE", "/v1/vm", Value::Null).await;
    assert_eq!(body["deleted"], false);
}

#[tokio::test(flavor = "multi_thread")]
async fn snapshots_land_under_the_vm_and_are_counted() {
    let r = rig();
    let p = the_owner();
    let id = vm_id(VmScope::User, "user-1");
    send(&r.mgr, &p, "POST", "/v1/vm/ensure", Value::Null).await;
    let (s, body) = send(
        &r.mgr,
        &p,
        "POST",
        "/v1/vm/snapshot",
        json!({ "name": "../../u-victim-main" }),
    )
    .await;
    assert_eq!(s, 200, "{body}");
    assert_eq!(body["snapshot"], "u-victim-main");
    let tenant = r.home.join("tenants").join(&id);
    for i in 0..MAX_SNAPSHOTS {
        std::fs::create_dir_all(tenant.join("snapshots").join(format!("held-{i}"))).unwrap();
    }
    let (s, _) = send(&r.mgr, &p, "POST", "/v1/vm/snapshot", Value::Null).await;
    assert_eq!(s, 409);
    send(&r.mgr, &p, "POST", "/v1/vm/stop", Value::Null).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn usage_names_the_owner_and_the_payer_and_exec_is_recorded() {
    let r = rig();
    let p = person("user-1", "lux", "z", "hanzo", "member");
    send(
        &r.mgr,
        &p,
        "POST",
        "/v1/vm/exec",
        json!({ "argv": ["make", "-j4", "secret-arg"] }),
    )
    .await;
    send(&r.mgr, &p, "POST", "/v1/vm/stop", Value::Null).await;
    let lines: Vec<Value> = std::fs::read_to_string(&r.ledger_path)
        .unwrap()
        .lines()
        .map(|l| serde_json::from_str(l).unwrap())
        .collect();
    let actions: Vec<&str> = lines
        .iter()
        .map(|l| l["action"].as_str().unwrap())
        .collect();
    assert_eq!(actions, ["vm.ensure", "vm.exec", "vm.stop"]);
    for l in &lines {
        assert_eq!(l["owner"], "user-1");
        assert_eq!(l["payer"], "hanzo");
        assert_eq!(l["who"], "lux/z");
    }
    assert_eq!(lines[1]["cmd"], "make");
    assert!(lines[1]["exec_ms"].is_number());
    assert!(lines[2]["ran_ms"].is_number());
    assert!(
        !lines.iter().any(|l| l.to_string().contains("secret-arg")),
        "arguments are never recorded"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn a_vmm_left_by_an_earlier_run_refuses_a_second_boot_until_it_ends() {
    let r = rig();
    let id = vm_id(VmScope::User, "user-1");
    let tenant = r.home.join("tenants").join(&id);
    std::fs::create_dir_all(&tenant).unwrap();
    let orphan = leave_group(&tenant, true);
    let (s, body) = send(&r.mgr, &the_owner(), "POST", "/v1/vm/ensure", Value::Null).await;
    assert_eq!(s, 409, "{body}");
    assert_eq!(boots(&r.home, &id), 0);
    end_group(orphan);
    let (s, body) = send(&r.mgr, &the_owner(), "POST", "/v1/vm/ensure", Value::Null).await;
    assert_eq!(s, 200, "{body}");
    // The VMM is recorded as the one holding the disk.
    let note = std::fs::read_to_string(tenant.join("vmm.pid")).unwrap();
    assert_eq!(
        note.split_whitespace().next().unwrap(),
        body["vm"]["pid"].to_string()
    );
    send(&r.mgr, &the_owner(), "POST", "/v1/vm/stop", Value::Null).await;
    assert!(!vmm_group_alive(&tenant));
}

#[tokio::test(flavor = "multi_thread")]
async fn a_boot_that_would_fill_the_host_disk_is_refused() {
    let r = rig();
    let p = the_owner();
    let gib = 1u64 << 30;
    // 100 GiB filesystem, 12 GiB free: an 8 GiB disk would take it to 96% used.
    *r.space.lock().unwrap() = Space {
        total: 100 * gib,
        avail: 12 * gib,
    };
    let (s, body) = send(
        &r.mgr,
        &p,
        "POST",
        "/v1/vm/ensure",
        json!({ "disk_mb": 8192 }),
    )
    .await;
    assert_eq!(s, 507, "{body}");
    assert_eq!(boots(&r.home, &vm_id(VmScope::User, "user-1")), 0);
    // 1 GiB of disk fits: 88 + 1 is 89% used.
    let (s, body) = send(
        &r.mgr,
        &p,
        "POST",
        "/v1/vm/ensure",
        json!({ "disk_mb": 1024 }),
    )
    .await;
    assert_eq!(s, 200, "{body}");
    send(&r.mgr, &p, "POST", "/v1/vm/stop", Value::Null).await;

    // An unreadable filesystem is not a passing one.
    let unreadable = Host {
        owner: r.mgr.host.owner.clone(),
        vmm: r.mgr.host.vmm.clone(),
        gpu_profile: r.mgr.host.gpu_profile.clone(),
        reserve: r.mgr.host.reserve.clone(),
        space: Arc::new(|_| Err(io::Error::other("no statvfs"))),
        home: r.home.clone(),
    };
    let mgr = VmManager::on(Arc::new(Ledger::open(r.ledger_path.clone())), unreadable);
    assert_eq!(
        send(&mgr, &p, "POST", "/v1/vm/ensure", Value::Null).await.0,
        503
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn growing_a_persisted_disk_and_other_vms_disks_count_against_the_host() {
    let r = rig();
    let p = the_owner();
    let gib = 1u64 << 30;
    let id = vm_id(VmScope::User, "user-1");
    let sparse = |vm: &str, size: u64| {
        let dir = r.home.join("tenants").join(vm).join("disks");
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::File::create(dir.join(format!("{vm}.ext4")))
            .unwrap()
            .set_len(size)
            .unwrap();
    };
    // 100 GiB filesystem, 50 GiB used. This VM's disk is an 8 GiB sparse image.
    *r.space.lock().unwrap() = Space {
        total: 100 * gib,
        avail: 50 * gib,
    };
    sparse(&id, 8 * gib);
    // The same size again needs the 8 GiB it has not yet filled: 58% used.
    let (s, body) = send(
        &r.mgr,
        &p,
        "POST",
        "/v1/vm/ensure",
        json!({ "disk_mb": 8192 }),
    )
    .await;
    assert_eq!(s, 200, "{body}");
    send(&r.mgr, &p, "POST", "/v1/vm/stop", Value::Null).await;
    // Growing it to 32 GiB needs 32 GiB: 82% used, still fine.
    assert_eq!(
        send(
            &r.mgr,
            &p,
            "POST",
            "/v1/vm/ensure",
            json!({ "disk_mb": 32768 })
        )
        .await
        .0,
        200
    );
    send(&r.mgr, &p, "POST", "/v1/vm/stop", Value::Null).await;
    // The org VM's image may still grow by 30 GiB: this boot now takes it to 90% plus.
    sparse(&vm_id(VmScope::Org, "hanzo"), 30 * gib);
    let (s, _) = send(
        &r.mgr,
        &p,
        "POST",
        "/v1/vm/ensure",
        json!({ "disk_mb": 32768 }),
    )
    .await;
    assert_eq!(s, 507);
    let (s, _) = send(
        &r.mgr,
        &p,
        "POST",
        "/v1/vm/ensure",
        json!({ "disk_mb": 8192 }),
    )
    .await;
    assert_eq!(s, 200, "a smaller disk still fits beside it");
    send(&r.mgr, &p, "POST", "/v1/vm/stop", Value::Null).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_snapshot_that_would_fill_the_host_disk_is_refused() {
    let r = rig();
    let p = the_owner();
    let gib = 1u64 << 30;
    send(
        &r.mgr,
        &p,
        "POST",
        "/v1/vm/ensure",
        json!({ "memory_mb": 4096 }),
    )
    .await;
    // 4 GiB of guest memory would be written: 100 GiB filesystem at 87 GiB used goes to 91%.
    *r.space.lock().unwrap() = Space {
        total: 100 * gib,
        avail: 13 * gib,
    };
    let (s, body) = send(&r.mgr, &p, "POST", "/v1/vm/snapshot", Value::Null).await;
    assert_eq!(s, 507, "{body}");
    *r.space.lock().unwrap() = Space {
        total: 100 * gib,
        avail: 20 * gib,
    };
    let (s, body) = send(&r.mgr, &p, "POST", "/v1/vm/snapshot", Value::Null).await;
    assert_eq!(s, 200, "{body}");
    send(&r.mgr, &p, "POST", "/v1/vm/stop", Value::Null).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_token_minted_for_an_actor_is_refused() {
    let r = rig();
    let mut p = the_owner();
    p.acted = true;
    let (s, _) = send(&r.mgr, &p, "POST", "/v1/vm/ensure", Value::Null).await;
    assert_eq!(s, 403);
    assert!(!r.home.join("tenants").exists());
}

#[tokio::test(flavor = "multi_thread")]
async fn a_malformed_body_never_falls_back_to_the_user_vm() {
    let r = rig();
    let who = the_owner().label();
    let p = the_owner();
    let req = Request {
        method: "POST".into(),
        target: "/v1/vm/stop".into(),
        headers: vec![],
        body: br#"{"scope":"org""#.to_vec(),
    };
    let Reply::Whole(resp) = r
        .mgr
        .frame_for(&who, Standing::Token(&p), req)
        .await
        .unwrap()
    else {
        panic!()
    };
    assert_eq!(resp.status, 400);
}
