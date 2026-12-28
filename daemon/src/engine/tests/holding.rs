//! A resident model comes back when another program's large model lets go.

use super::*;
use crate::memory_admission::LARGE_MODEL_THRESHOLD_BYTES;
use std::path::Path;

/// Writes `ledger` as its writers do, naming `holder` as a large model's.
fn lease(ledger: &Path, holder: Option<u32>) {
    let leases: Vec<Value> = holder
        .iter()
        .map(|pid| {
            json!({
                "lease_id": "peer", "pid": pid, "model_id": "peer-35b",
                "weights_bytes": LARGE_MODEL_THRESHOLD_BYTES, "kv_bytes": 0,
                "overhead_bytes": 0, "total_bytes": LARGE_MODEL_THRESHOLD_BYTES,
                "updated_at_unix": 1
            })
        })
        .collect();
    let next = ledger.with_extension("tmp");
    let file = json!({
        "version": 1, "host_total_bytes": 0, "host_budget_bytes": 0,
        "infra_reserve_bytes": 0, "leases": leases
    });
    std::fs::write(&next, serde_json::to_vec(&file).unwrap()).unwrap();
    std::fs::rename(next, ledger).unwrap();
}

/// An engine owed a start it will not try for a while, watching a file that names a
/// running program; then `let_go` happens, and the engine must be up.
async fn comes_back(let_go: impl FnOnce(&Path, &mut std::process::Child)) {
    let r = rig("ok", json!({}));
    let e = engine(&r);
    {
        let mut recovery = e.recovery.lock().unwrap();
        recovery.fell(Instant::now(), Some(model(&r)));
        recovery.failed(Instant::now());
        recovery.failed(Instant::now());
        assert!(recovery.wait(Instant::now()).is_some());
    }
    let ledger = r._tmp.path().join("memory-admission.json");
    let mut holder = crate::proc::bg_std_cmd("sleep").arg("60").spawn().unwrap();
    lease(&ledger, Some(holder.id()));
    let watching = tokio::spawn(Arc::clone(&e).watch_holders(ledger.clone()));
    tokio::time::sleep(Duration::from_millis(500)).await;
    assert!(e.port().is_none(), "nothing has been let go");

    let_go(&ledger, &mut holder);

    let back = proc::until(Duration::from_secs(8), || {
        let e = Arc::clone(&e);
        async move { e.port().is_some() }
    })
    .await;
    watching.abort();
    let _ = holder.kill();
    let _ = holder.wait();
    assert!(back, "the resident model was not started");
    e.unload().await;
}

#[tokio::test]
async fn a_lease_that_leaves_the_file_brings_the_model_back() {
    comes_back(|ledger, _| lease(ledger, None)).await;
}

#[tokio::test]
async fn a_holder_that_exits_brings_the_model_back() {
    comes_back(|_, holder| {
        holder.kill().unwrap();
        holder.wait().unwrap();
    })
    .await;
}
