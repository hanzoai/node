// Copyright (C) 2026, Hanzo AI, Inc. All rights reserved.
// SPDX-License-Identifier: BSD-3-Clause-Eco

#[allow(unused_imports)]
use super::tests::{
    build_test_worker, MockTasksServer, DEVICE, GPU, GPU_HIGH, OTHER_DEVICE, P1, P2, P3, P4, P_ALL,
};
#[allow(unused_imports)]
use super::*;
#[allow(unused_imports)]
use crate::ledger::Ledger;
#[allow(unused_imports)]
use crate::pins::Pins;

#[test]
fn trusted_grants_scope_queue_act_type_expiry_and_revocation() {
    use super::claim::{foreign_refusal, queue_matches_pattern};

    // Queue pattern matching: exact + non-empty suffix wildcard; empty and bare "*" fail closed.
    assert!(queue_matches_pattern("gpu:dgx", "gpu:dgx"));
    assert!(!queue_matches_pattern("gpu:dgx", "gpu:dgx.high"));
    assert!(!queue_matches_pattern("gpu:dgx", "gpu:evo"));
    assert!(queue_matches_pattern("queue:dgx.*", "queue:dgx.p1"));
    assert!(queue_matches_pattern("queue:dgx.*", "queue:dgx.p4"));
    assert!(!queue_matches_pattern("queue:dgx.*", "queue:dgx."));
    assert!(!queue_matches_pattern("queue:dgx.*", "queue:evo.p1"));
    assert!(!queue_matches_pattern("*", "gpu:dgx"));
    assert!(!queue_matches_pattern("", "gpu:dgx"));
    assert!(!queue_matches_pattern("gpu:dgx", ""));

    let owner = Some("sub-zach");
    let sub_a = "b474eaa5-e000-474d-b317-c37bbd9a6945";
    let job = json!({"command": "nvidia-smi", "memory_gb": 16});
    let exp_ts = "2026-12-31T00:00:00Z";
    let exp_secs = parse_rfc3339_utc_secs(exp_ts).unwrap();
    let before_exp = exp_secs - 60;

    // 1. Scoped grant with explicit act_types: allows matching queue + act_type, rejects out-of-scope queue/act_type.
    let explicit_grant = vec![TrustedGrant {
        sub: format!(" {sub_a} "),
        queues: vec!["gpu:dgx".into(), "queue:dgx.*".into()],
        act_types: vec!["hanzod.run".into(), "research.bench".into()],
        expires_at: Some(exp_ts.into()),
        revoked: false,
        label: Some("a@hanzo.ai DGX".into()),
        granted_by: Some("hanzo/zach".into()),
        created_at: Some("2026-12-20T00:00:00Z".into()),
    }];

    assert_eq!(
        foreign_refusal(
            "hanzod.run",
            "gpu:dgx",
            &job,
            false,
            Some(sub_a),
            None,
            owner,
            None,
            &[],
            &explicit_grant,
            true,
            false,
            before_exp
        ),
        None
    );
    assert_eq!(
        foreign_refusal(
            "research.bench",
            "gpu:dgx",
            &job,
            false,
            Some(sub_a),
            None,
            owner,
            None,
            &[],
            &explicit_grant,
            true,
            false,
            before_exp
        ),
        None
    );
    assert_eq!(
        foreign_refusal(
            "hanzod.run",
            "queue:dgx.p1",
            &job,
            true,
            Some(sub_a),
            None,
            owner,
            None,
            &[],
            &explicit_grant,
            true,
            false,
            before_exp
        ),
        None
    );
    assert_eq!(
        foreign_refusal(
            "hanzod.run",
            "queue:dgx.p4",
            &job,
            true,
            Some(sub_a),
            None,
            owner,
            None,
            &[],
            &explicit_grant,
            true,
            false,
            before_exp
        ),
        None
    );

    // Out-of-scope queues -> grant_scope_mismatch.
    for bad_q in [
        "gpu:evo",
        "gpu:dgx.high",
        "queue:evo.p1",
        "queue:any.p1",
        "gpu-jobs",
    ] {
        assert_eq!(
            foreign_refusal(
                "hanzod.run",
                bad_q,
                &job,
                bad_q.starts_with("queue:"),
                Some(sub_a),
                None,
                owner,
                None,
                &[],
                &explicit_grant,
                true,
                false,
                before_exp
            ),
            Some("grant_scope_mismatch"),
            "queue={bad_q}"
        );
    }

    // Out-of-scope activity types (including coding.run and ungranted fn.run) -> grant_scope_mismatch.
    for bad_act in [
        "coding.run",
        "gen.run",
        "bot.run",
        "team.task",
        "fn.run",
        "research.tick",
    ] {
        assert_eq!(
            foreign_refusal(
                bad_act,
                "gpu:dgx",
                &job,
                false,
                Some(sub_a),
                None,
                owner,
                None,
                &[],
                &explicit_grant,
                true,
                false,
                before_exp
            ),
            Some("grant_scope_mismatch"),
            "act={bad_act}"
        );
    }

    // 2. Empty act_types defaults strictly to safe compute COMMANDS only, NEVER coding.run/gen.run/bot.run/team.task.
    let default_acts_grant = vec![TrustedGrant {
        sub: sub_a.into(),
        queues: vec!["gpu:dgx".into()],
        act_types: vec![],
        expires_at: None,
        revoked: false,
        label: None,
        granted_by: None,
        created_at: None,
    }];
    for safe in ["hanzod.run", "research.bench", "research.tick", "fn.run"] {
        assert_eq!(
            foreign_refusal(
                safe,
                "gpu:dgx",
                &job,
                false,
                Some(sub_a),
                None,
                owner,
                None,
                &[],
                &default_acts_grant,
                true,
                false,
                before_exp
            ),
            None,
            "{safe}"
        );
    }
    for unsafe_act in [
        "coding.run",
        "gen.run",
        "bot.run",
        "team.task",
        "unknown.act",
    ] {
        assert_eq!(
            foreign_refusal(
                unsafe_act,
                "gpu:dgx",
                &job,
                false,
                Some(sub_a),
                None,
                owner,
                None,
                &[],
                &default_acts_grant,
                true,
                false,
                before_exp
            ),
            Some("grant_scope_mismatch"),
            "{unsafe_act}"
        );
    }

    // 3. Empty queues denies all queues (fail-closed!).
    let empty_queues = vec![TrustedGrant {
        sub: sub_a.into(),
        queues: vec![],
        act_types: vec!["hanzod.run".into()],
        expires_at: None,
        revoked: false,
        label: None,
        granted_by: None,
        created_at: None,
    }];
    assert_eq!(
        foreign_refusal(
            "hanzod.run",
            "gpu:dgx",
            &job,
            false,
            Some(sub_a),
            None,
            owner,
            None,
            &[],
            &empty_queues,
            true,
            false,
            before_exp
        ),
        Some("grant_scope_mismatch")
    );

    // 4. Expiry enforcement: now == expires_at and now > expires_at -> grant_expired.
    assert_eq!(
        foreign_refusal(
            "hanzod.run",
            "gpu:dgx",
            &job,
            false,
            Some(sub_a),
            None,
            owner,
            None,
            &[],
            &explicit_grant,
            true,
            false,
            exp_secs
        ),
        Some("grant_expired")
    );
    assert_eq!(
        foreign_refusal(
            "hanzod.run",
            "gpu:dgx",
            &job,
            false,
            Some(sub_a),
            None,
            owner,
            None,
            &[],
            &explicit_grant,
            true,
            false,
            exp_secs + 1
        ),
        Some("grant_expired")
    );
    // Malformed expires_at fails closed as grant_expired.
    let malformed_exp = vec![TrustedGrant {
        expires_at: Some("not-a-timestamp".into()),
        ..explicit_grant[0].clone()
    }];
    assert_eq!(
        foreign_refusal(
            "hanzod.run",
            "gpu:dgx",
            &job,
            false,
            Some(sub_a),
            None,
            owner,
            None,
            &[],
            &malformed_exp,
            true,
            false,
            before_exp
        ),
        Some("grant_expired")
    );

    // 5. Immediate revocation -> grant_revoked (even when accept_others is true!).
    let revoked_grant = vec![TrustedGrant {
        revoked: true,
        ..explicit_grant[0].clone()
    }];
    assert_eq!(
        foreign_refusal(
            "hanzod.run",
            "gpu:dgx",
            &job,
            false,
            Some(sub_a),
            None,
            owner,
            None,
            &[],
            &revoked_grant,
            true,
            false,
            before_exp
        ),
        Some("grant_revoked")
    );
    assert_eq!(
        foreign_refusal(
            "hanzod.run",
            "gpu:dgx",
            &job,
            false,
            Some(sub_a),
            None,
            owner,
            None,
            &[],
            &revoked_grant,
            true,
            true,
            before_exp
        ),
        Some("grant_revoked")
    );

    // 6. Unvouched job (sender = None or empty, even with spoofed `_submitter`) -> submitter_not_owner.
    let spoofed = json!({"command": "true", "_submitter": sub_a});
    assert_eq!(
        foreign_refusal(
            "hanzod.run",
            "gpu:dgx",
            &spoofed,
            false,
            None,
            None,
            owner,
            None,
            &[],
            &explicit_grant,
            true,
            false,
            before_exp
        ),
        Some("submitter_not_owner")
    );
    assert_eq!(
        foreign_refusal(
            "hanzod.run",
            "gpu:dgx",
            &spoofed,
            false,
            Some(""),
            None,
            owner,
            None,
            &[],
            &explicit_grant,
            true,
            false,
            before_exp
        ),
        Some("submitter_not_owner")
    );
    assert_eq!(
        foreign_refusal(
            "hanzod.run",
            "gpu:dgx",
            &spoofed,
            false,
            Some("sub-stranger"),
            None,
            owner,
            None,
            &[],
            &explicit_grant,
            true,
            false,
            before_exp
        ),
        Some("submitter_not_owner")
    );
}

#[tokio::test]
async fn trusted_grants_end_to_end_scoped_gpu_execution_and_live_revocation() {
    let srv = MockTasksServer::start();
    let dir = tempfile::tempdir().unwrap();
    let (worker, research, _) = build_test_worker(dir.path(), &srv.addr);
    worker.cfg.lock().unwrap().accept_others = false;
    let sub_a = "b474eaa5-e000-474d-b317-c37bbd9a6945";

    // Grant a@hanzo.ai scoped strictly to the device's gpu lane and queue:<device id>.* for hanzod.run & research.bench.
    let (saved, list) = worker
        .upsert_grant(
            TrustedGrant {
                sub: sub_a.into(),
                queues: vec![GPU.into(), P_ALL.into()],
                act_types: vec!["hanzod.run".into(), "research.bench".into()],
                expires_at: Some("2099-12-31T23:59:59Z".into()),
                revoked: false,
                label: Some("a@hanzo.ai DGX GPU eval".into()),
                granted_by: None,
                created_at: None,
            },
            "hanzo/zach",
            false,
        )
        .unwrap();
    assert_eq!(saved.sub, sub_a);
    assert_eq!(saved.granted_by.as_deref(), Some("hanzo/zach"));
    assert!(saved.created_at.is_some());
    assert_eq!(list.len(), 1);
    assert_eq!(worker.status_json()["trusted_grants"][0]["sub"], sub_a);

    let make_job = |id: &str, tq: &str, ty: &str, input: Value, vouched: Value| {
        (
            tq.to_string(),
            json!({
                "execution": { "workflowId": id, "runId": id },
                "type": { "name": ty },
                "taskQueue": tq,
                "input": input,
                "vouched": vouched,
            }),
        )
    };

    // 1. In-scope host GPU job on the gpu lane executes on host workspace, ignoring grantee-chosen workspace.
    srv.queued.lock().unwrap().push(make_job(
        "grant-gpu-dgx",
        GPU,
        "research.bench",
        json!({
            "command": "true",
            "workspace": "/tmp/must-be-ignored-for-grantee",
            "sync_cloud": false
        }),
        json!({"submitter": sub_a}),
    ));
    // 2. In-scope P1 queue job on the device P1 queue executes.
    srv.queued.lock().unwrap().push(make_job(
        "grant-queue-p1",
        P1,
        "hanzod.run",
        json!({"command": "true", "memory_gb": 0, "gpu_count": 1, "sync_cloud": false}),
        json!({"submitter": sub_a}),
    ));
    assert!(worker
        .poll_and_execute_once("test-jwt-token", 0)
        .await
        .unwrap());
    assert!(worker
        .poll_and_execute_once("test-jwt-token", 0)
        .await
        .unwrap());
    assert_eq!(srv.completes.load(Ordering::SeqCst), 2);
    assert_eq!(srv.releases.load(Ordering::SeqCst), 0);
    let run = research.get_run("task_grant-gpu-dgx").unwrap().unwrap();
    assert_eq!(run.sandbox, "workspace");
    assert_ne!(run.workspace, "/tmp/must-be-ignored-for-grantee");

    // 3. Out-of-scope queue (gpu-jobs), out-of-scope act_type (coding.run), and unvouched spoof are refused.
    {
        let mut q = srv.queued.lock().unwrap();
        q.push(make_job(
            "wrong-queue",
            "gpu-jobs",
            "hanzod.run",
            json!({"command": "true"}),
            json!({"submitter": sub_a}),
        ));
        q.push(make_job(
            "wrong-act",
            GPU,
            "coding.run",
            json!({"prompt": "rm -rf /"}),
            json!({"submitter": sub_a}),
        ));
        q.push(make_job(
            "unvouched-spoof",
            GPU,
            "hanzod.run",
            json!({"command": "true", "_submitter": sub_a}),
            Value::Null,
        ));
    }
    let before = srv.reports.lock().unwrap().len();
    for _ in 0..3 {
        assert!(!worker
            .poll_and_execute_once("test-jwt-token", 0)
            .await
            .unwrap());
    }
    assert_eq!(srv.completes.load(Ordering::SeqCst), 2);
    assert_eq!(srv.releases.load(Ordering::SeqCst), 3);
    {
        let reports = srv.reports.lock().unwrap();
        let reasons: Vec<&str> = reports[before..]
            .iter()
            .map(|(_, b)| b["reason"].as_str().unwrap_or(""))
            .collect();
        // the gpu lane is polled before gpu-jobs, so wrong-act & unvouched-spoof are claimed before wrong-queue.
        assert_eq!(
            reasons,
            vec![
                "grant_scope_mismatch",
                "submitter_not_owner",
                "grant_scope_mismatch"
            ]
        );
    }

    // 4. Immediate live revocation without daemon restart: next in-scope job is refused with grant_revoked.
    let (revoked, _) = worker.revoke_grant(sub_a, false).unwrap();
    assert!(revoked.revoked);
    srv.queued.lock().unwrap().push(make_job(
        "after-revoke",
        GPU,
        "hanzod.run",
        json!({"command": "true"}),
        json!({"submitter": sub_a}),
    ));
    let before_rev = srv.reports.lock().unwrap().len();
    assert!(!worker
        .poll_and_execute_once("test-jwt-token", 0)
        .await
        .unwrap());
    assert_eq!(srv.completes.load(Ordering::SeqCst), 2);
    assert_eq!(
        srv.reports.lock().unwrap()[before_rev].1["reason"],
        "grant_revoked"
    );

    // 5. Expired grant refused with grant_expired.
    worker
        .upsert_grant(
            TrustedGrant {
                sub: sub_a.into(),
                queues: vec![GPU.into()],
                act_types: vec!["hanzod.run".into()],
                expires_at: Some("2020-01-01T00:00:00Z".into()),
                revoked: false,
                label: None,
                granted_by: None,
                created_at: None,
            },
            "hanzo/zach",
            false,
        )
        .unwrap();
    srv.queued.lock().unwrap().push(make_job(
        "after-expire",
        GPU,
        "hanzod.run",
        json!({"command": "true"}),
        json!({"submitter": sub_a}),
    ));
    let before_exp = srv.reports.lock().unwrap().len();
    assert!(!worker
        .poll_and_execute_once("test-jwt-token", 0)
        .await
        .unwrap());
    assert_eq!(
        srv.reports.lock().unwrap()[before_exp].1["reason"],
        "grant_expired"
    );
}
