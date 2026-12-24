//! The lease, the drain and the swap, against real child processes.

use super::super::swap::{Swap, SwapError};
use super::*;
use sha2::{Digest, Sha256};

/// `hanzo-engine-<version>` beside the engine the rig runs; it is the same program, and says
/// what it is by its name.
fn install(r: &Rig, version: &str) -> PathBuf {
    let dir = r._tmp.path().join("bin");
    let to = dir.join(format!("hanzo-engine-{version}"));
    std::fs::copy(dir.join("hanzo-engine"), &to).unwrap();
    to
}

fn version(v: &str) -> Swap {
    Swap {
        version: Some(v.into()),
        who: "admin/z".into(),
        ..Default::default()
    }
}

fn saved(key: &str) -> Option<String> {
    config()
        .pointer(&format!("/engine/{key}"))
        .and_then(Value::as_str)
        .map(str::to_owned)
}

fn pid(e: &Engine) -> u32 {
    e.child_pid.lock().unwrap().unwrap()
}

async fn running(r: &Rig) -> Arc<Engine> {
    let e = engine(r);
    e.start_model(Some(&model(r))).await.unwrap();
    e
}

fn sha_of(s: &str) -> String {
    hex::encode(Sha256::digest(s.as_bytes()))
}

#[tokio::test]
async fn a_swap_brings_up_the_version_asked_for_and_saves_the_plan() {
    let r = rig("ok", json!({}));
    let e = running(&r).await;
    let before = pid(&e);
    let bin = install(&r, "2.0.0-abc-cuda");

    let done = e.swap(version("2.0.0-abc-cuda")).await.unwrap();

    assert_eq!(done["status"], "swapped");
    assert_eq!(done["from"]["engine_version"], "base");
    assert_eq!(done["to"]["engine_version"], "2.0.0");
    assert_eq!(
        done["from"]["base_model_sha256"],
        done["to"]["base_model_sha256"]
    );
    assert_ne!(pid(&e), before);
    assert!(gone(before), "the old engine was stopped and reaped");
    assert_eq!(saved("bin"), Some(bin.display().to_string()));
    assert_eq!(e.generation(), 2);
    assert!(e.serving().is_some(), "the gate is open again");
}

#[tokio::test]
async fn a_swap_waits_for_the_requests_in_flight_before_it_stops_the_engine() {
    let r = rig("ok", json!({}));
    let e = running(&r).await;
    let before = pid(&e);
    install(&r, "2.0.0-abc-cuda");
    let (_, request) = e.serving().unwrap();

    let swap = tokio::spawn({
        let e = e.clone();
        async move { e.swap(version("2.0.0-abc-cuda")).await }
    });
    tokio::time::sleep(Duration::from_millis(400)).await;
    assert!(!swap.is_finished(), "the request is still being served");
    assert_eq!(pid(&e), before, "the engine is not stopped under it");
    assert!(
        e.serving().is_none(),
        "no new request is admitted while it drains"
    );
    assert_eq!(e.lease_json()["holder"]["phase"], "draining");

    drop(request);
    let done = swap.await.unwrap().unwrap();
    assert_eq!(done["status"], "swapped");
    assert!(gone(before));
}

#[tokio::test]
async fn a_request_that_comes_while_the_engine_changes_is_told_when_to_retry() {
    let r = rig("ok", json!({}));
    let e = running(&r).await;
    install(&r, "2.0.0-abc-cuda");
    let (_, request) = e.serving().unwrap();
    let swap = tokio::spawn({
        let e = e.clone();
        async move { e.swap(version("2.0.0-abc-cuda")).await }
    });
    tokio::time::sleep(Duration::from_millis(300)).await;

    let Err(refused) = e.resolve_inference_target(None).await else {
        panic!("a request was admitted while the engine drained");
    };
    assert_eq!(refused.status, 503);
    assert!(refused
        .headers
        .iter()
        .any(|(k, v)| k.eq_ignore_ascii_case("retry-after") && v == "30"));

    drop(request);
    swap.await.unwrap().unwrap();
    assert!(
        e.resolve_inference_target(None).await.is_ok(),
        "served again once it is up"
    );
}

#[tokio::test]
async fn a_swap_that_outlasts_its_drain_leaves_the_engine_serving() {
    let r = rig("ok", json!({}));
    let e = running(&r).await;
    let before = pid(&e);
    install(&r, "2.0.0-abc-cuda");
    let (_, _request) = e.serving().unwrap();

    let out = e
        .swap(Swap {
            drain: Some(Duration::from_millis(300)),
            ..version("2.0.0-abc-cuda")
        })
        .await;

    let Err(SwapError::Busy(why)) = out else {
        panic!("{out:?}")
    };
    assert!(why.contains("1 request"), "{why}");
    assert_eq!(pid(&e), before, "the engine was not touched");
    assert_eq!(e.generation(), 1);
    assert!(e.serving().is_some(), "and it takes requests again");
}

#[tokio::test]
async fn a_new_engine_that_will_not_start_is_replaced_by_the_one_that_ran() {
    let r = rig("ok", json!({}));
    let e = running(&r).await;
    let before = pid(&e);
    let old_bin = saved("bin");
    install(&r, "9.9.9-broken-cuda");

    let out = e.swap(version("9.9.9-broken-cuda")).await;

    let Err(SwapError::RolledBack { cause, restored }) = out else {
        panic!("{out:?}")
    };
    assert!(restored, "{cause}");
    assert!(cause.contains("exited before becoming healthy"), "{cause}");
    assert!(gone(before));
    assert!(e.port().is_some(), "an engine serves");
    assert_eq!(e.generation(), 3, "the old, the broken, the old again");
    assert_eq!(saved("bin"), old_bin, "the plan was not changed");
    assert_eq!(
        e.last_swap.lock().unwrap().as_ref().unwrap()["status"],
        "rolled_back"
    );
    assert!(e.serving().is_some());
}

#[tokio::test]
async fn an_engine_that_measures_other_weights_is_not_kept() {
    let r = rig("ok", json!({}));
    let e = running(&r).await;
    install(&r, "3.0.0-wrongsha-cuda");
    install(&r, "3.0.1-cuda");

    // The same checkpoint on another binary must measure the same weights.
    let out = e.swap(version("3.0.0-wrongsha-cuda")).await;
    let Err(SwapError::RolledBack { cause, restored }) = out else {
        panic!("{out:?}")
    };
    assert!(
        restored && cause.contains("without a new checkpoint"),
        "{cause}"
    );

    // And the digest asked for is the digest it must report.
    let out = e
        .swap(Swap {
            sha256: Some("ee".repeat(32)),
            ..version("3.0.1-cuda")
        })
        .await;
    let Err(SwapError::RolledBack { cause, restored }) = out else {
        panic!("{out:?}")
    };
    assert!(restored && cause.contains("not the"), "{cause}");
    assert_eq!(
        saved("bin"),
        Some(r._tmp.path().join("bin/hanzo-engine").display().to_string())
    );
}

#[tokio::test]
async fn an_engine_that_no_longer_serves_a_model_is_not_kept() {
    let r = rig("ok", json!({}));
    let e = running(&r).await;
    install(&r, "6.1.0-fewer-cuda");

    let out = e.swap(version("6.1.0-fewer-cuda")).await;

    let Err(SwapError::RolledBack { cause, restored }) = out else {
        panic!("{out:?}")
    };
    assert!(restored && cause.contains("no longer serves"), "{cause}");
}

#[tokio::test]
async fn a_checkpoint_swap_re_roots_the_config_and_keeps_the_original() {
    let r = rig("ok", json!({}));
    let root = r._tmp.path();
    let (a, b) = (root.join("ckpt-a"), root.join("ckpt-b"));
    std::fs::create_dir_all(&a).unwrap();
    std::fs::create_dir_all(&b).unwrap();
    let cfg = root.join("engine.toml");
    let original = format!(
        "default_model_id = \"m\"\n\n[[models]]\nalias = \"m\"\nmodel_id = \"{a}\"\ntokenizer = \"{a}/tokenizer.json\"\n",
        a = a.display()
    );
    std::fs::write(&cfg, &original).unwrap();
    persist_at(&config_path(), "engine", &[("config_file", json!(cfg))]).unwrap();
    let e = running(&r).await;
    assert_eq!(
        e.identity_reply().await.unwrap()["base_model_sha256"],
        sha_of(&a.display().to_string())
    );

    let done = e
        .swap(Swap {
            checkpoint: Some(b.clone()),
            sha256: Some(sha_of(&b.display().to_string())),
            who: "admin/z".into(),
            ..Default::default()
        })
        .await
        .unwrap();

    assert_eq!(
        done["from"]["base_model_sha256"],
        sha_of(&a.display().to_string())
    );
    assert_eq!(
        done["to"]["base_model_sha256"],
        sha_of(&b.display().to_string())
    );
    assert_eq!(
        std::fs::read_to_string(&cfg).unwrap(),
        original,
        "the operator's file is not touched"
    );
    let derived = PathBuf::from(saved("config_file").unwrap());
    assert_ne!(derived, cfg);
    let text = std::fs::read_to_string(&derived).unwrap();
    assert!(
        text.contains(&format!("model_id = \"{}\"", b.display())),
        "{text}"
    );
    assert!(
        text.contains(&format!("\"{}/tokenizer.json\"", b.display())),
        "{text}"
    );
    assert!(!text.contains(&a.display().to_string()));

    // A digest that is not the checkpoint's sends it back to the one that ran.
    let c = root.join("ckpt-c");
    std::fs::create_dir_all(&c).unwrap();
    let out = e
        .swap(Swap {
            checkpoint: Some(c),
            sha256: Some("ee".repeat(32)),
            who: "admin/z".into(),
            ..Default::default()
        })
        .await;
    let Err(SwapError::RolledBack { restored: true, .. }) = out else {
        panic!("{out:?}")
    };
    assert_eq!(saved("config_file"), Some(derived.display().to_string()));
    assert_eq!(
        e.identity_reply().await.unwrap()["base_model_sha256"],
        sha_of(&b.display().to_string())
    );
}

#[tokio::test]
async fn a_second_swap_waits_its_turn_behind_the_first() {
    let r = rig("slow", json!({}));
    let e = running(&r).await;
    let two = install(&r, "2.0.0-cuda");
    let three = install(&r, "3.0.0-cuda");

    let first = tokio::spawn({
        let e = e.clone();
        async move { e.swap(version("2.0.0-cuda")).await }
    });
    tokio::time::sleep(Duration::from_millis(300)).await;
    let second = tokio::spawn({
        let e = e.clone();
        async move { e.swap(version("3.0.0-cuda")).await }
    });
    tokio::time::sleep(Duration::from_millis(200)).await;
    let lease = e.lease_json();
    assert_eq!(lease["holder"]["what"], "swap");
    assert_eq!(lease["waiting"], 1);
    assert!(!second.is_finished());

    assert_eq!(
        first.await.unwrap().unwrap()["to"]["engine_version"],
        "2.0.0"
    );
    assert_eq!(
        second.await.unwrap().unwrap()["to"]["engine_version"],
        "3.0.0"
    );
    assert_eq!(
        e.generation(),
        3,
        "each ran once, in order, and neither was cut short"
    );
    assert_ne!(saved("bin"), Some(two.display().to_string()));
    assert_eq!(saved("bin"), Some(three.display().to_string()));
    assert_eq!(e.lease_json()["holder"], Value::Null);
}

#[tokio::test]
async fn an_unload_cancels_a_swap_and_nothing_starts_in_its_place() {
    let r = rig("ok", json!({ "start_timeout_secs": 30 }));
    let e = running(&r).await;
    let old_bin = saved("bin");
    install(&r, "5.0.0-hang-cuda");

    let swap = tokio::spawn({
        let e = e.clone();
        async move { e.swap(version("5.0.0-hang-cuda")).await }
    });
    tokio::time::sleep(Duration::from_millis(600)).await;
    assert!(e.unload().await || e.port().is_none());

    let out = tokio::time::timeout(Duration::from_secs(10), swap)
        .await
        .unwrap()
        .unwrap();
    assert!(matches!(out, Err(SwapError::Cancelled)), "{out:?}");
    assert!(e.port().is_none());
    assert!(e.child.lock().await.is_none());
    assert_eq!(saved("bin"), old_bin);
}

#[tokio::test]
async fn a_swap_that_asks_for_nothing_real_changes_nothing() {
    let r = rig("ok", json!({}));
    let e = running(&r).await;
    let before = pid(&e);

    for (what, bad) in [
        (
            "not installed",
            Swap {
                version: Some("7.0.0-cuda".into()),
                ..Default::default()
            },
        ),
        (
            "a path",
            Swap {
                version: Some("../hanzo-engine".into()),
                ..Default::default()
            },
        ),
        (
            "a space",
            Swap {
                version: Some("1.0 x".into()),
                ..Default::default()
            },
        ),
        (
            "empty",
            Swap {
                version: Some(String::new()),
                ..Default::default()
            },
        ),
        (
            "relative",
            Swap {
                checkpoint: Some("ckpt".into()),
                ..Default::default()
            },
        ),
        (
            "missing",
            Swap {
                checkpoint: Some(r._tmp.path().join("nope")),
                ..Default::default()
            },
        ),
        (
            "digest",
            Swap {
                version: Some("base".into()),
                sha256: Some("XYZ".into()),
                ..Default::default()
            },
        ),
    ] {
        let out = e.swap(bad).await;
        assert!(
            matches!(out, Err(SwapError::Invalid(_) | SwapError::Unknown(_))),
            "{what}: {out:?}"
        );
    }
    assert_eq!(pid(&e), before);
    assert_eq!(e.generation(), 1);
}

#[tokio::test]
async fn swap_is_an_operator_route_that_answers_in_json() {
    assert!(is_engine_lifecycle_admin_path("/v1/ai/swap"));
    assert!(is_engine_lifecycle_admin_path("/v1/engine/swap"));
    assert!(!is_local_inference_path("/v1/ai/swap"));

    let r = rig("ok", json!({}));
    let e = running(&r).await;
    install(&r, "2.0.0-abc-cuda");
    install(&r, "9.9.9-broken-cuda");
    let post = |body: Value| Request {
        method: "POST".into(),
        target: "/v1/ai/swap".into(),
        headers: vec![],
        body: body.to_string().into_bytes(),
    };
    let status = |reply: io::Result<Reply>| match reply.unwrap() {
        Reply::Whole(r) => (
            r.status,
            serde_json::from_slice::<Value>(&r.body).unwrap_or_default(),
        ),
        Reply::Frames(_) => panic!("a whole reply"),
    };

    let superadmin = crate::auth::Principal {
        owner: "admin".into(),
        name: "z".into(),
        sub: "u-admin".into(),
        aud: vec![],
        azp: String::new(),
        token_type: "access-token".into(),
        class: String::new(),
        scope: String::new(),
        imp: false,
        acted: false,
        orgs: vec![],
    };
    let as_admin =
        |body: Value| e.dispatch_with_standing("admin/z", Standing::Token(&superadmin), post(body));

    assert_eq!(
        status(
            e.dispatch_as("nobody/x", post(json!({ "version": "2.0.0-abc-cuda" })))
                .await
        )
        .0,
        403
    );
    assert_eq!(
        status(
            e.dispatch_as("admin/z", post(json!({ "version": "2.0.0-abc-cuda" })))
                .await
        )
        .0,
        403
    );
    assert_eq!(status(as_admin(json!({})).await).0, 400);
    let (code, body) = status(as_admin(json!({ "version": "2.0.0-abc-cuda" })).await);
    assert_eq!(
        (code, body["status"].as_str()),
        (200, Some("swapped")),
        "{body}"
    );
    let (code, body) = status(as_admin(json!({ "version": "9.9.9-broken-cuda" })).await);
    assert_eq!(
        (code, body["status"].as_str(), body["restored"].as_bool()),
        (502, Some("rolled_back"), Some(true))
    );
    let (code, _) = status(as_admin(json!({ "version": "1.2.3-none" })).await);
    assert_eq!(code, 404);
}

#[tokio::test]
async fn a_load_or_reload_waits_for_the_requests_it_would_cut() {
    let r = rig("ok", json!({}));
    let e = running(&r).await;
    let before = pid(&e);
    let (_, request) = e.serving().unwrap();
    let reload = tokio::spawn({
        let e = e.clone();
        async move { e.reload_model(None).await }
    });
    tokio::time::sleep(Duration::from_millis(400)).await;
    assert!(!reload.is_finished());
    assert_eq!(pid(&e), before);
    drop(request);
    reload.await.unwrap().unwrap();
    assert_ne!(pid(&e), before);
}

#[tokio::test]
async fn a_read_of_the_engine_never_starts_one() {
    let r = rig("ok", json!({}));
    let e = engine(&r);
    let get = Request {
        method: "GET".into(),
        target: "/v1/ai/learning/identity".into(),
        headers: vec![],
        body: vec![],
    };

    let Reply::Whole(reply) = e.dispatch_as("local/key", get).await.unwrap() else {
        panic!("a whole reply")
    };

    assert_eq!(reply.status, 503);
    assert!(e.port().is_none());
    assert!(
        e.child.lock().await.is_none(),
        "no engine was started to answer a read"
    );
}

#[tokio::test]
async fn idle_resident_engine_suspends_and_restores_cleanly() {
    let r = rig("ok", json!({}));
    let e = running(&r).await;
    let before = pid(&e);
    assert!(e.serves_model(&model(&r)));

    let token = e
        .suspend_if_idle("gpu-job-1", Duration::from_millis(200))
        .await
        .expect("idle suspend succeeds")
        .expect("engine was running");
    assert!(e.port().is_none(), "resident engine unloaded");
    assert!(
        e.is_maintenance_paused(),
        "autostart paused during exclusive job"
    );
    assert!(gone(before), "old engine process reaped and RAM freed");

    let restored_port = e
        .restore_suspended(token)
        .await
        .expect("restore succeeds")
        .expect("engine came back");
    assert_eq!(e.port(), Some(restored_port));
    assert!(!e.is_maintenance_paused());
    assert_ne!(pid(&e), before);
    assert!(e.serving().is_some(), "gate open after restore");
}

#[tokio::test]
async fn suspend_if_idle_refuses_when_requests_are_in_flight() {
    let r = rig("ok", json!({}));
    let e = running(&r).await;
    let before = pid(&e);
    let (_port, _flight) = e.serving().unwrap();

    let err = e
        .suspend_if_idle("gpu-job-2", Duration::from_millis(150))
        .await
        .expect_err("must not unload while requests are in flight");
    assert_eq!(err.kind(), io::ErrorKind::WouldBlock);
    assert_eq!(pid(&e), before, "engine process untouched");
    assert!(e.serving().is_some(), "gate reopened after drain timeout");
}
