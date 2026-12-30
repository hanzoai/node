use super::*;
use crate::auth::Principal;
use std::os::unix::fs::PermissionsExt;

fn cloud_machine() -> Principal {
    Principal {
        owner: "hanzo".into(),
        name: "hanzo-cloud".into(),
        sub: "app:hanzo-cloud".into(),
        aud: vec!["hanzo-cloud".into()],
        azp: "hanzo-cloud".into(),
        token_type: "access-token".into(),
        class: "application".into(),
        scope: "sandbox:manage".into(),
        imp: false,
        acted: false,
        orgs: vec![],
    }
}

fn human_principal() -> Principal {
    Principal {
        owner: "hanzo".into(),
        name: "alice".into(),
        sub: "user-1".into(),
        aud: vec!["hanzo-cli".into()],
        azp: "hanzo-cli".into(),
        token_type: "access-token".into(),
        class: String::new(),
        scope: "openid".into(),
        imp: false,
        acted: false,
        orgs: vec![],
    }
}

#[test]
fn auth_fails_closed_for_unauthenticated_person_and_unknown_machine() {
    let policy = SandboxPolicy::default();

    assert_eq!(admit_caller(&Standing::Open, &policy).unwrap_err().status, 401);
    assert_eq!(admit_caller(&Standing::Socket, &policy).unwrap_err().status, 401);

    let human = human_principal();
    assert_eq!(admit_caller(&Standing::Token(&human), &policy).unwrap_err().status, 403);

    let mut wrong_app = cloud_machine();
    wrong_app.name = "evil-app".into();
    wrong_app.azp = "evil-app".into();
    wrong_app.aud = vec!["evil-app".into()];
    assert_eq!(
        admit_caller(&Standing::Token(&wrong_app), &policy)
            .unwrap_err()
            .status,
        403
    );

    let mut imp_app = cloud_machine();
    imp_app.imp = true;
    assert_eq!(
        admit_caller(&Standing::Token(&imp_app), &policy)
            .unwrap_err()
            .status,
        403
    );

    let mut id_token = cloud_machine();
    id_token.token_type = "id-token".into();
    assert_eq!(
        admit_caller(&Standing::Token(&id_token), &policy)
            .unwrap_err()
            .status,
        401
    );

    let valid = cloud_machine();
    let caller = admit_caller(&Standing::Token(&valid), &policy).unwrap();
    assert_eq!(caller.label, "hanzo/hanzo-cloud");
}

#[test]
fn plan_enforces_ceilings_zt_default_and_blocks_lan_hosts() {
    let caller = ServiceCaller {
        label: "hanzo/hanzo-cloud".into(),
        sub: "app:hanzo-cloud".into(),
    };
    let policy = SandboxPolicy::default();

    let plan = SandboxPlan::from_req(&CreateSandboxReq::default(), &caller, &policy).unwrap();
    assert!(plan.zt);
    assert!(!plan.allow_net);
    assert_eq!(plan.cpus, DEFAULT_CPUS);
    assert_eq!(plan.memory_mb, DEFAULT_MEMORY_MB);
    assert_eq!(plan.disk_mb, DEFAULT_DISK_MB);

    let mut too_many_cpus = CreateSandboxReq::default();
    too_many_cpus.cpus = Some(policy.max_cpus + 1);
    assert_eq!(
        SandboxPlan::from_req(&too_many_cpus, &caller, &policy)
            .unwrap_err()
            .status,
        400
    );

    let mut too_much_ram = CreateSandboxReq::default();
    too_much_ram.memory_mb = Some(policy.max_memory_mb + 1);
    assert_eq!(
        SandboxPlan::from_req(&too_much_ram, &caller, &policy)
            .unwrap_err()
            .status,
        400
    );

    let mut too_much_disk = CreateSandboxReq::default();
    too_much_disk.disk_mb = Some(policy.max_disk_mb + 1);
    assert_eq!(
        SandboxPlan::from_req(&too_much_disk, &caller, &policy)
            .unwrap_err()
            .status,
        400
    );

    let mut net_req = CreateSandboxReq::default();
    net_req.allow_net = true;
    assert_eq!(
        SandboxPlan::from_req(&net_req, &caller, &policy)
            .unwrap_err()
            .status,
        403
    );

    let mut net_policy = policy.clone();
    net_policy.allow_public_net = true;
    for forbidden in [
        "127.0.0.1",
        "10.0.1.5",
        "192.168.1.10",
        "172.16.0.1",
        "169.254.169.254",
        "::1",
        "localhost",
        "db.internal",
        "git.hanzo.zt",
    ] {
        let mut r = CreateSandboxReq::default();
        r.allow_net = true;
        r.allow_hosts = vec![forbidden.into()];
        assert_eq!(
            SandboxPlan::from_req(&r, &caller, &net_policy)
                .unwrap_err()
                .status,
            403,
            "expected forbidden host {forbidden} to be rejected"
        );
    }

    assert!(serde_json::from_str::<CreateSandboxReq>(r#"{"mounts":["/:/mnt:rw"]}"#).is_err());
    assert!(serde_json::from_str::<CreateSandboxReq>(r#"{"net_tap":"tap0"}"#).is_err());
}

#[test]
fn build_sandbox_args_uses_zt_and_never_exposes_host_or_tap() {
    let caller = ServiceCaller {
        label: "hanzo/hanzo-cloud".into(),
        sub: "app:hanzo-cloud".into(),
    };
    let mut policy = SandboxPolicy::default();
    policy.zt_identity = Some(PathBuf::from("/etc/hanzo/zt-sandbox.json"));
    let req = CreateSandboxReq {
        id: Some("ci-job-42".into()),
        tenant_id: Some("org-acme".into()),
        cpus: Some(4),
        memory_mb: Some(2048),
        disk_mb: Some(8192),
        persistent: true,
        allow_net: false,
        zt_services: vec!["api.hanzo.zt:443".into()],
        allow_hosts: vec![],
    };
    let plan = SandboxPlan::from_req(&req, &caller, &policy).unwrap();
    let args = build_sandbox_args(
        &plan,
        Path::new("/var/lib/hanzo/Image"),
        Path::new("/var/lib/hanzo/rootfs.ext4"),
        &policy,
    );
    assert!(args.contains(&"--stdio".to_string()));
    assert!(args.contains(&"--zt".to_string()));
    assert!(args.contains(&"--persist=ci-job-42".to_string()));
    assert!(args.contains(&"--zt-identity=/etc/hanzo/zt-sandbox.json".to_string()));
    assert!(args.contains(&"--zt-service=api.hanzo.zt:443".to_string()));
    assert!(!args.iter().any(|a| a.starts_with("--allow-net")));
    assert!(!args.iter().any(|a| a.starts_with("--net-tap")));
    assert!(!args.iter().any(|a| a.starts_with("--mount")));
    assert!(!args.iter().any(|a| a.starts_with("--expose-host")));

    policy.allow_public_net = true;
    let pub_req = CreateSandboxReq {
        id: Some("pub-job-1".into()),
        tenant_id: Some("org-acme".into()),
        allow_net: true,
        allow_hosts: vec!["api.example.com".into()],
        ..Default::default()
    };
    let pub_plan = SandboxPlan::from_req(&pub_req, &caller, &policy).unwrap();
    let pub_args = build_sandbox_args(
        &pub_plan,
        Path::new("/var/lib/hanzo/Image"),
        Path::new("/var/lib/hanzo/rootfs.ext4"),
        &policy,
    );
    assert!(pub_args.contains(&"--allow-net".to_string()));
    assert!(pub_args.contains(&"--public-only".to_string()));
    assert!(pub_args.contains(&"--allow-host=api.example.com".to_string()));
}

const FAKE_SANDBOX_VMM: &str = r#"#!/bin/sh
printf '%s\n' "$@" > "$HANZO_VM_HOME/argv"
printf '{"method":"ready"}\n'
while IFS= read -r line; do
  id=$(printf '%s' "$line" | sed -n 's/.*"id":\([0-9][0-9]*\).*/\1/p')
  printf '{"id":%s,"result":{"exit_code":0,"stdout":"hello-sandbox\\n","stderr":""}}\n' "$id"
done
"#;

fn mk_req(method: &str, path: &str, body: Value) -> Request {
    Request {
        method: method.into(),
        target: path.into(),
        headers: vec![],
        body: if body.is_null() {
            vec![]
        } else {
            serde_json::to_vec(&body).unwrap()
        },
    }
}

async fn call_sb(
    mgr: &SandboxManager,
    standing: Standing<'_>,
    method: &str,
    path: &str,
    body: Value,
) -> (u16, Value) {
    let Reply::Whole(r) = mgr
        .frame_for("hanzo/hanzo-cloud", standing, mk_req(method, path, body))
        .await
        .unwrap()
    else {
        panic!("expected whole reply")
    };
    (r.status, serde_json::from_slice(&r.body).unwrap_or(Value::Null))
}

#[tokio::test(flavor = "multi_thread")]
async fn lifecycle_create_exec_list_delete_and_oom_admission() {
    let dir = tempfile::tempdir().unwrap();
    let home = dir.path().join("vm");
    std::fs::create_dir_all(&home).unwrap();
    std::fs::write(home.join("Image"), b"kernel").unwrap();
    std::fs::write(home.join("rootfs.ext4"), b"rootfs").unwrap();
    let vmm = dir.path().join("hanzo-vm");
    std::fs::write(&vmm, FAKE_SANDBOX_VMM).unwrap();
    std::fs::set_permissions(&vmm, std::fs::Permissions::from_mode(0o700)).unwrap();

    let mem_ledger = dir.path().join("memory-admission.json");
    let ceiling = Some(1536 * 1024);
    let led_path = mem_ledger.clone();
    let host = SandboxHost {
        vmm: Arc::new(move || Some(vmm.clone())),
        reserve: Arc::new(move |id, _bytes| {
            memory_admission::reserve_job_at(led_path.clone(), id, 1024 * 1024, 0, ceiling)
        }),
        home: home.clone(),
        policy: SandboxPolicy::default(),
        check_ownership: true,
    };
    let mgr = SandboxManager::with_host(Arc::new(Ledger::open(dir.path().join("ledger"))), host);

    let (st, _) = call_sb(&mgr, Standing::Open, "GET", "/v1/sandbox", Value::Null).await;
    assert_eq!(st, 401);

    let cloud = cloud_machine();

    let (st, created) = call_sb(
        &mgr,
        Standing::Token(&cloud),
        "POST",
        "/v1/sandbox/create",
        json!({ "id": "sb-one", "tenant_id": "org-a", "cpus": 2, "memory_mb": 512 }),
    )
    .await;
    assert_eq!(st, 201, "create failed: {created}");
    assert_eq!(created["sandbox"]["id"], "sb-one");
    assert_eq!(created["sandbox"]["zt"], true);
    assert_eq!(created["sandbox"]["runtime"], "hanzo-vm");

    let argv = std::fs::read_to_string(home.join("sandboxes/sb-one/argv")).unwrap();
    assert!(argv.contains("--zt"));
    assert!(!argv.contains("--allow-net"));

    let (st_oom, oom_body) = call_sb(
        &mgr,
        Standing::Token(&cloud),
        "POST",
        "/v1/sandbox/create",
        json!({ "id": "sb-two", "tenant_id": "org-b" }),
    )
    .await;
    assert_eq!(st_oom, 503, "expected 503 OOM denial, got {st_oom}: {oom_body}");

    let (st_exec, exec_body) = call_sb(
        &mgr,
        Standing::Token(&cloud),
        "POST",
        "/v1/sandbox/sb-one/exec",
        json!({ "argv": ["echo", "hello-sandbox"] }),
    )
    .await;
    assert_eq!(st_exec, 200, "exec failed: {exec_body}");
    assert_eq!(exec_body["result"]["stdout"], "hello-sandbox\n");

    let (st_list, list_body) =
        call_sb(&mgr, Standing::Token(&cloud), "GET", "/v1/sandbox", Value::Null).await;
    assert_eq!(st_list, 200);
    assert_eq!(list_body["sandboxes"].as_array().unwrap().len(), 1);

    let (st_del, del_body) = call_sb(
        &mgr,
        Standing::Token(&cloud),
        "DELETE",
        "/v1/sandbox/sb-one",
        Value::Null,
    )
    .await;
    assert_eq!(st_del, 200, "delete failed: {del_body}");
    assert_eq!(del_body["deleted"], true);
    assert!(!home.join("sandboxes/sb-one").exists());

    let (st2, created2) = call_sb(
        &mgr,
        Standing::Token(&cloud),
        "POST",
        "/v1/sandbox/create",
        json!({ "id": "sb-two", "tenant_id": "org-b" }),
    )
    .await;
    assert_eq!(st2, 201, "expected create after free: {created2}");

    mgr.stop().await;
    let (_, after_stop) =
        call_sb(&mgr, Standing::Token(&cloud), "GET", "/v1/sandbox", Value::Null).await;
    assert_eq!(after_stop["sandboxes"].as_array().unwrap().len(), 0);
}

#[cfg(unix)]
#[tokio::test(flavor = "multi_thread")]
async fn exec_prefers_zero_copy_native_zap_v2_socket_when_present() {
    use crate::vm_zap::{self, ZapMessage, MAX_CONTROL_SIZE, OP_EXEC_REQ, OP_SHUTDOWN_REQ};

    let dir = tempfile::tempdir().unwrap();
    let home = dir.path().join("vm");
    std::fs::create_dir_all(&home).unwrap();
    std::fs::write(home.join("Image"), b"kernel").unwrap();
    std::fs::write(home.join("rootfs.ext4"), b"rootfs").unwrap();
    let vmm = dir.path().join("hanzo-vm");
    std::fs::write(&vmm, FAKE_SANDBOX_VMM).unwrap();
    std::fs::set_permissions(&vmm, std::fs::Permissions::from_mode(0o700)).unwrap();

    let mem_ledger = dir.path().join("memory-admission.json");
    let led_path = mem_ledger.clone();
    let host = SandboxHost {
        vmm: Arc::new(move || Some(vmm.clone())),
        reserve: Arc::new(move |id, _bytes| {
            memory_admission::reserve_job_at(led_path.clone(), id, 1024 * 1024, 0, None)
        }),
        home: home.clone(),
        policy: SandboxPolicy::default(),
        check_ownership: true,
    };
    let mgr = SandboxManager::with_host(Arc::new(Ledger::open(dir.path().join("ledger"))), host);
    let cloud = cloud_machine();

    let (st, _) = call_sb(
        &mgr,
        Standing::Token(&cloud),
        "POST",
        "/v1/sandbox/create",
        json!({ "id": "sb-zap", "tenant_id": "org-z" }),
    )
    .await;
    assert_eq!(st, 201);

    // Bind a pure Zero-Copy Native ZAP (`ZAP\0` v2) Binary WebSocket listener at vm.zap.sock
    // and assert ManagedSandbox reuses ONE persistent Binary WebSocket across multiple execs + shutdown.
    let zap_sock = home.join("sandboxes/sb-zap/vm.zap.sock");
    let listener = tokio::net::UnixListener::bind(&zap_sock).unwrap();
    let server = tokio::spawn(async move {
        let (stream, _) = listener.accept().await.unwrap();
        let (rh, mut wh) = stream.into_split();
        let mut reader = tokio::io::BufReader::new(rh);
        crate::zap::ws_server_accept(&mut reader, &mut wh).await.unwrap();
        let mut req_slab = Vec::new();
        let mut resp_slab = Vec::new();
        for expected_first in ["uname", "true"] {
            assert!(
                vm_zap::ws_read_zap_async_into(&mut reader, &mut wh, false, MAX_CONTROL_SIZE, &mut req_slab)
                    .await
                    .unwrap()
            );
            let req = ZapMessage::parse(&req_slab).unwrap();
            assert_eq!(req.op(), OP_EXEC_REQ);
            let list = req.root().text_list_at(8).unwrap();
            assert!(list.len() >= 1);
            assert_eq!(list.get(0).unwrap(), expected_first);

            let out = format!("via-zero-copy-zap-v2:{expected_first}\n");
            vm_zap::encode_exec_resp_into(
                req.req_id(),
                true,
                0,
                out.as_bytes(),
                b"",
                &mut resp_slab,
            );
            vm_zap::ws_write_server_zap_async(&mut wh, &resp_slab)
                .await
                .unwrap();
        }
        // Shutdown must reuse the exact same persistent Binary WebSocket (OP_SHUTDOWN_REQ = 0x0E).
        assert!(
            vm_zap::ws_read_zap_async_into(&mut reader, &mut wh, false, MAX_CONTROL_SIZE, &mut req_slab)
                .await
                .unwrap()
        );
        let shut = ZapMessage::parse(&req_slab).unwrap();
        assert_eq!(shut.op(), OP_SHUTDOWN_REQ);
        let resp = vm_zap::encode_shutdown_resp(shut.req_id());
        vm_zap::ws_write_server_zap_async(&mut wh, &resp).await.unwrap();
    });

    for (argv, expected) in [
        (json!(["uname", "-a"]), "via-zero-copy-zap-v2:uname\n"),
        (json!(["true"]), "via-zero-copy-zap-v2:true\n"),
    ] {
        let (st_exec, body) = call_sb(
            &mgr,
            Standing::Token(&cloud),
            "POST",
            "/v1/sandbox/sb-zap/exec",
            json!({ "argv": argv }),
        )
        .await;
        assert_eq!(st_exec, 200, "zero-copy zap exec failed: {body}");
        assert_eq!(body["transport"], "zap");
        assert_eq!(body["result"]["stdout"], expected);
        assert_eq!(body["result"]["exit_code"], 0);
    }

    mgr.stop().await;
    server.await.unwrap();
}
