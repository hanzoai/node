//! The engine runs on when hanzod does not, and the next hanzod takes it back.

use super::*;

fn pid(e: &Engine) -> u32 {
    e.child_pid.lock().unwrap().unwrap()
}

fn record() -> PathBuf {
    paths::data().join("engine").join("resident.json")
}

/// An engine that serves, left running by the hanzod that started it.
async fn left(r: &Rig) -> u32 {
    let e = engine(r);
    e.start_model(Some(&model(r))).await.unwrap();
    let pid = pid(&e);
    e.leave().await;
    assert!(proc::process_alive(pid), "leaving stopped the engine");
    pid
}

async fn next(r: &Rig) -> Arc<Engine> {
    let e = engine(r);
    if let Some(found) = e.claim() {
        e.reattach(found).await;
    }
    e
}

#[tokio::test]
async fn the_next_hanzod_serves_from_the_same_process() {
    let r = rig("ok", json!({}));
    let was = left(&r).await;

    let e = next(&r).await;

    assert_eq!(pid(&e), was);
    assert_eq!(e.port(), Some(r.port));
    assert_eq!(
        e.active_model.lock().unwrap().as_deref(),
        Some(model(&r).as_str())
    );
    e.unload().await;
    assert!(
        gone(was),
        "an engine taken back must still stop when told to"
    );
    assert!(!record().exists());
}

#[tokio::test]
async fn it_can_be_left_again_and_again() {
    let r = rig("ok", json!({}));
    let was = left(&r).await;
    for _ in 0..2 {
        let e = next(&r).await;
        assert_eq!(pid(&e), was);
        e.leave().await;
        assert!(proc::process_alive(was));
    }
    next(&r).await.unload().await;
    assert!(gone(was));
}

#[tokio::test]
async fn an_exit_after_reattaching_is_noticed() {
    let r = rig("ok", json!({}));
    let was = left(&r).await;
    let e = next(&r).await;

    unsafe { libc::kill(was as i32, libc::SIGKILL) };
    assert!(gone(was));
    e.refresh_liveness().await;

    assert!(e.child.lock().await.is_none());
    assert!(e.port().is_none());
}

#[tokio::test]
async fn a_pid_used_again_is_neither_taken_nor_stopped() {
    let r = rig("ok", json!({}));
    let was = left(&r).await;
    let mut other = proc::bg_std_cmd("sleep").arg("60").spawn().unwrap();
    let kept = std::fs::read_to_string(record()).unwrap();
    let mut changed: Value = serde_json::from_str(&kept).unwrap();
    changed["pid"] = json!(other.id());
    std::fs::write(record(), changed.to_string()).unwrap();

    let e = next(&r).await;

    assert!(e.child.lock().await.is_none());
    assert!(
        other.try_wait().unwrap().is_none(),
        "someone else's process was stopped"
    );
    let _ = other.kill();
    let _ = other.wait();
    std::fs::write(record(), kept).unwrap();
    next(&r).await.unload().await;
    assert!(gone(was));
}

#[tokio::test]
async fn an_engine_that_never_served_is_stopped() {
    let r = rig("ok", json!({}));
    let was = left(&r).await;
    let mut changed: Value = serde_json::from_slice(&std::fs::read(record()).unwrap()).unwrap();
    changed["ready"] = json!(false);
    std::fs::write(record(), changed.to_string()).unwrap();

    let e = next(&r).await;

    assert!(gone(was));
    assert!(e.port().is_none());
}
