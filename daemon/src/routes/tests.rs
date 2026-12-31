use super::*;
use crate::bot::Bot;
use crate::cluster::ClusterCore;
use crate::dev::Dev;
use crate::engine::Engine;
use crate::ledger::Ledger;
use crate::mesh::{MeshConfig, MeshFabric};
use crate::pins::Pins;
use crate::research::Research;
use crate::sync::SyncCore;
use crate::tasks_worker::TasksWorker;
use crate::team::Team;
use tokio::sync::Notify;

#[test]
fn platform_capabilities_honor_placement_and_hide_topology() {
    let priv_caps = platform_capabilities("private", false);
    assert_eq!(priv_caps["api_version"], "1");
    assert_eq!(priv_caps["placement"], "private");
    assert_eq!(priv_caps["capabilities"]["chat"]["available"], true);
    assert_eq!(priv_caps["capabilities"]["billing"]["available"], false);
    assert_eq!(priv_caps["capabilities"]["billing"]["reason"], "offline");

    let serialized = priv_caps.to_string();
    for forbidden in [
        "127.0.0.1",
        "localhost",
        "3690",
        "1234",
        "hostname",
        "upstream",
    ] {
        assert!(
            !serialized.contains(forbidden),
            "capabilities must not leak internal topology token '{forbidden}': {serialized}"
        );
    }

    let cloud_caps = platform_capabilities("cloud", false);
    assert_eq!(cloud_caps["placement"], "cloud");
    assert_eq!(cloud_caps["capabilities"]["billing"]["available"], true);

    let airgapped_hybrid = platform_capabilities("hybrid", true);
    assert_eq!(airgapped_hybrid["placement"], "hybrid");
    assert_eq!(
        airgapped_hybrid["capabilities"]["billing"]["available"],
        false
    );
    assert_eq!(
        airgapped_hybrid["capabilities"]["billing"]["reason"],
        "air_gapped"
    );

    let invalid = platform_capabilities("unknown", false);
    assert_eq!(invalid["placement"], "private");
}

#[tokio::test]
async fn platform_subsystem_serves_capabilities_and_health_and_rejects_bad_methods() {
    let tmp = tempfile::tempdir().unwrap();
    let pins = Arc::new(crate::pins::Pins::load(&tmp.path().join("pins.json")));
    let platform = Platform {
        table: Arc::new(OnceLock::new()),
        engine: Arc::new(crate::engine::Engine::new(pins)),
        upstream: Arc::new(std::sync::Mutex::new(None)),
    };

    let make_req = |method: &str, target: &str| Request {
        method: method.into(),
        target: target.into(),
        headers: vec![],
        body: vec![],
    };

    let Reply::Whole(caps_resp) = platform
        .frame("http", make_req("GET", "/v1/platform/capabilities"))
        .await
        .unwrap()
    else {
        panic!("expected whole response");
    };
    assert_eq!(caps_resp.status, 200);
    let caps_json: serde_json::Value = serde_json::from_slice(&caps_resp.body).unwrap();
    assert_eq!(caps_json["api_version"], "1");
    assert!(caps_json["capabilities"]["chat"]["available"].is_boolean());

    let Reply::Whole(health_resp) = platform
        .frame("http", make_req("GET", "/v1/platform/health"))
        .await
        .unwrap()
    else {
        panic!("expected whole response");
    };
    assert_eq!(health_resp.status, 200);
    let health_json: serde_json::Value = serde_json::from_slice(&health_resp.body).unwrap();
    assert_eq!(health_json["ok"], true);
    assert_eq!(health_json["api_version"], "1");
    assert_eq!(health_json["crypto_suite"], "mlkem1024-mldsa65");
    assert_eq!(health_json["kem"], "ML-KEM-1024");
    assert_eq!(health_json["sig"], "ML-DSA-65");

    let Reply::Whole(post_resp) = platform
        .frame("http", make_req("POST", "/v1/platform/capabilities"))
        .await
        .unwrap()
    else {
        panic!("expected whole response");
    };
    assert_eq!(post_resp.status, 405);

    let Reply::Whole(unknown_resp) = platform
        .frame("http", make_req("GET", "/v1/platform/unknown"))
        .await
        .unwrap()
    else {
        panic!("expected whole response");
    };
    assert_eq!(unknown_resp.status, 404);
}

fn build_routes(dir: &std::path::Path) -> (Arc<Hanzod>, Arc<Table>) {
    let ledger = Arc::new(Ledger::open(dir.join("ledger")));
    let pins = Arc::new(Pins::load(&dir.join("pins.json")));
    let engine = Arc::new(Engine::new(pins));
    let idle = Arc::new(Notify::new());
    let dev_sub = Arc::new(Dev::with_notify(
        ledger.clone(),
        Some(engine.clone()),
        idle.clone(),
    ));
    let research = Arc::new(Research::with_paths(
        dir.join("runs.sqlite"),
        dir.join("hanzod-share-policy.json"),
        ledger.clone(),
    ));
    let bot_sub = Arc::new(Bot::new(ledger.clone(), engine.clone()));
    let upstream = Arc::new(std::sync::Mutex::new(None));
    let team_sub = Arc::new(Team::new(ledger.clone(), upstream.clone()));
    let cluster_core = ClusterCore::new(ledger.clone(), upstream.clone());
    let tasks_worker = TasksWorker::new(
        dev_sub.clone(),
        research.clone(),
        bot_sub,
        team_sub,
        engine.clone(),
        cluster_core,
        idle.clone(),
    );
    let network_worker = crate::network_worker::NetworkWorker::new(dev_sub, research.clone(), idle);
    let mesh = MeshFabric::new(MeshConfig::from_env_and_disk(), ledger.clone());
    let sync = SyncCore::new(mesh.clone(), ledger.clone(), engine.clone());
    let table_cell: Arc<OnceLock<Arc<Table>>> = Arc::new(OnceLock::new());
    let node = Arc::new(Hanzod {
        table: table_cell.clone(),
        upstream,
        ledger,
        tasks_worker,
        network_worker,
        engine: Some(engine),
        mesh,
        sync,
        ha: None,
        research: research.clone(),
    });
    let table = Arc::new(Table::new(vec![
        node.clone() as Arc<dyn Subsystem>,
        Arc::new(Iam) as Arc<dyn Subsystem>,
        research as Arc<dyn Subsystem>,
    ]));
    let _ = table_cell.set(table.clone());
    (node, table)
}

async fn call_sub(sub: &dyn Subsystem, method: &str, target: &str, body: Vec<u8>) -> Response {
    let Reply::Whole(r) = sub
        .frame(
            "alice",
            Request {
                method: method.into(),
                target: target.into(),
                headers: vec![],
                body,
            },
        )
        .await
        .unwrap()
    else {
        panic!("expected whole reply");
    };
    r
}

#[tokio::test]
async fn node_subsystem_covers_status_upstream_worker_share_policy_and_retired_routes() {
    let dir = tempfile::tempdir().unwrap();
    let _data = crate::paths::TestData::at(dir.path());
    let (node, _table) = build_routes(dir.path());

    assert_eq!(node.name(), "node");
    assert_eq!(node.prefix(), "/v1/node");
    assert!(node.resident());
    node.start().await.unwrap();
    node.stop().await;

    // Status endpoints on /v1/node and /v1/node/
    for path in ["/v1/node", "/v1/node/"] {
        let r = call_sub(node.as_ref(), "GET", path, vec![]).await;
        assert_eq!(r.status, 200, "GET {path}");
        let doc: serde_json::Value = serde_json::from_slice(&r.body).unwrap();
        assert_eq!(doc["name"], "hanzod");
        assert_eq!(doc["share_policy"]["enabled"], false);
        assert!(doc["vm_gpu"]["hypervisor"].is_string());
        assert!(doc["vm_gpu"]["vm_capable"].is_boolean());
        assert!(doc["vm_gpu"]["gpu_backend"].is_string());
        assert!(doc["vm_gpu"]["gpu_bridge"].is_string());
        assert!(doc["routes"].as_array().unwrap().len() >= 3);
    }

    // Method guard and unknown route on /v1/node
    assert_eq!(
        call_sub(node.as_ref(), "POST", "/v1/node", vec![])
            .await
            .status,
        405
    );
    assert_eq!(
        call_sub(node.as_ref(), "GET", "/v1/node/nope", vec![])
            .await
            .status,
        404
    );

    // /v1/node/share-policy GET & PUT
    let sp_get = call_sub(node.as_ref(), "GET", "/v1/node/share-policy", vec![]).await;
    assert_eq!(sp_get.status, 200);
    let sp_put = call_sub(
        node.as_ref(),
        "PUT",
        "/v1/node/share-policy",
        serde_json::to_vec(&json!({
            "enabled": true,
            "user_confirmed": true,
            "pools": ["open-research"]
        }))
        .unwrap(),
    )
    .await;
    assert_eq!(sp_put.status, 200);

    // /v1/node/upstream: PUT valid loopback, PUT non-loopback -> 400, PUT bad JSON -> 400, DELETE -> 200, GET -> 405
    let up_ok = call_sub(
        node.as_ref(),
        "PUT",
        "/v1/node/upstream",
        br#"{"addr":"127.0.0.1:18080"}"#.to_vec(),
    )
    .await;
    assert_eq!(up_ok.status, 200);
    assert_eq!(
        serde_json::from_slice::<serde_json::Value>(&up_ok.body).unwrap()["upstream"],
        "127.0.0.1:18080"
    );

    let up_remote = call_sub(
        node.as_ref(),
        "PUT",
        "/v1/node/upstream",
        br#"{"addr":"8.8.8.8:80"}"#.to_vec(),
    )
    .await;
    assert_eq!(up_remote.status, 400);

    let up_bad = call_sub(node.as_ref(), "PUT", "/v1/node/upstream", b"{bad".to_vec()).await;
    assert_eq!(up_bad.status, 400);

    let up_del = call_sub(node.as_ref(), "DELETE", "/v1/node/upstream", vec![]).await;
    assert_eq!(up_del.status, 200);
    assert!(
        serde_json::from_slice::<serde_json::Value>(&up_del.body).unwrap()["upstream"].is_null()
    );

    let up_405 = call_sub(node.as_ref(), "GET", "/v1/node/upstream", vec![]).await;
    assert_eq!(up_405.status, 405);

    // /v1/node/worker: GET, PUT invalid JSON, PUT valid patch (persisted to temp HANZO_DATA_DIR), DELETE -> 405
    let w_get = call_sub(node.as_ref(), "GET", "/v1/node/worker", vec![]).await;
    assert_eq!(w_get.status, 200);

    let w_bad = call_sub(node.as_ref(), "PUT", "/v1/node/worker", b"{bad".to_vec()).await;
    assert_eq!(w_bad.status, 400);

    let w_put = call_sub(
        node.as_ref(),
        "PUT",
        "/v1/node/worker",
        br#"{"enabled":false,"when_idle_only":true}"#.to_vec(),
    )
    .await;
    assert_eq!(w_put.status, 200);

    let w_405 = call_sub(node.as_ref(), "DELETE", "/v1/node/worker", vec![]).await;
    assert_eq!(w_405.status, 405);

    let nw_get = call_sub(node.as_ref(), "GET", "/v1/node/network-worker", vec![]).await;
    assert_eq!(nw_get.status, 200);
    let nw_doc: serde_json::Value = serde_json::from_slice(&nw_get.body).unwrap();
    assert_eq!(nw_doc["ok"], true);
    assert_eq!(nw_doc["dormant"], true);
    assert!(nw_doc["vm_capable"].is_boolean());
    assert!(nw_doc["hypervisor"].is_string());
    assert!(nw_doc["gpu_backend"].is_string());
    assert!(nw_doc["gpu_bridge"].is_string());
    assert!(nw_doc["execution_classes"].is_array());
    assert_eq!(
        call_sub(node.as_ref(), "POST", "/v1/node/network-worker", vec![])
            .await
            .status,
        405
    );

    // /v1/node/worker/grants: GET empty, POST invalid/malformed -> 400, POST valid upsert & persist,
    // GET lists grant, DELETE revokes immediately & persists, DELETE unknown -> 404, wrong methods -> 405
    let g_empty = call_sub(node.as_ref(), "GET", "/v1/node/worker/grants", vec![]).await;
    assert_eq!(g_empty.status, 200);
    let g0: serde_json::Value = serde_json::from_slice(&g_empty.body).unwrap();
    assert_eq!(g0["ok"], true);
    assert_eq!(g0["grants"], json!([]));

    let g_bad_json = call_sub(
        node.as_ref(),
        "POST",
        "/v1/node/worker/grants",
        b"{bad".to_vec(),
    )
    .await;
    assert_eq!(g_bad_json.status, 400);

    let g_blank_sub = call_sub(
        node.as_ref(),
        "POST",
        "/v1/node/worker/grants",
        br#"{"sub":"   ","queues":["gpu:dgx"]}"#.to_vec(),
    )
    .await;
    assert_eq!(g_blank_sub.status, 400);

    let g_bad_exp = call_sub(
        node.as_ref(),
        "POST",
        "/v1/node/worker/grants",
        br#"{"sub":"sub-a","queues":["gpu:dgx"],"expires_at":"not-rfc3339"}"#.to_vec(),
    )
    .await;
    assert_eq!(g_bad_exp.status, 400);

    let g_post = call_sub(
        node.as_ref(),
        "POST",
        "/v1/node/worker/grants",
        serde_json::to_vec(&json!({
            "sub": "b474eaa5-e000-474d-b317-c37bbd9a6945",
            "queues": ["gpu:dgx", "queue:dgx.*"],
            "act_types": ["hanzod.run", "research.bench", "fn.run"],
            "expires_at": "2099-12-31T23:59:59Z",
            "label": "a@hanzo.ai DGX GPU grant"
        }))
        .unwrap(),
    )
    .await;
    assert_eq!(g_post.status, 200);
    let g1: serde_json::Value = serde_json::from_slice(&g_post.body).unwrap();
    assert_eq!(g1["ok"], true);
    assert_eq!(g1["grant"]["sub"], "b474eaa5-e000-474d-b317-c37bbd9a6945");
    assert_eq!(g1["grant"]["queues"], json!(["gpu:dgx", "queue:dgx.*"]));
    assert_eq!(
        g1["grant"]["act_types"],
        json!(["hanzod.run", "research.bench", "fn.run"])
    );
    assert_eq!(g1["grant"]["revoked"], false);
    assert_eq!(g1["grant"]["granted_by"], "alice");
    assert!(g1["grant"]["created_at"].as_str().is_some());
    let persisted_after_post: serde_json::Value =
        serde_json::from_slice(&std::fs::read(dir.path().join("hanzod.json")).unwrap()).unwrap();
    assert_eq!(
        persisted_after_post["tasks_worker"]["trusted_grants"][0]["sub"],
        "b474eaa5-e000-474d-b317-c37bbd9a6945"
    );

    let g_list = call_sub(node.as_ref(), "GET", "/v1/node/worker/grants", vec![]).await;
    assert_eq!(g_list.status, 200);
    let gl: serde_json::Value = serde_json::from_slice(&g_list.body).unwrap();
    assert_eq!(gl["grants"].as_array().unwrap().len(), 1);
    assert_eq!(gl["grants"][0]["revoked"], false);

    // DELETE /v1/node/worker/grants/{sub} marks revoked: true immediately and persists.
    let g_del = call_sub(
        node.as_ref(),
        "DELETE",
        "/v1/node/worker/grants/b474eaa5-e000-474d-b317-c37bbd9a6945",
        vec![],
    )
    .await;
    assert_eq!(g_del.status, 200);
    let gd: serde_json::Value = serde_json::from_slice(&g_del.body).unwrap();
    assert_eq!(gd["ok"], true);
    assert_eq!(gd["revoked"], true);
    assert_eq!(gd["grant"]["revoked"], true);
    let persisted_after_del: serde_json::Value =
        serde_json::from_slice(&std::fs::read(dir.path().join("hanzod.json")).unwrap()).unwrap();
    assert_eq!(
        persisted_after_del["tasks_worker"]["trusted_grants"][0]["revoked"],
        true
    );

    let g_missing = call_sub(
        node.as_ref(),
        "DELETE",
        "/v1/node/worker/grants/unknown-sub",
        vec![],
    )
    .await;
    assert_eq!(g_missing.status, 404);
    assert_eq!(
        call_sub(node.as_ref(), "DELETE", "/v1/node/worker/grants", vec![])
            .await
            .status,
        405
    );
    assert_eq!(
        call_sub(node.as_ref(), "GET", "/v1/node/worker/grants/sub-a", vec![])
            .await
            .status,
        405
    );

    // /v1/node/capacity: no policy means the machine as detected; PUT replaces
    // the policy, persists it under `node.capacity`, and GET reads it back.
    let c_get = call_sub(node.as_ref(), "GET", "/v1/node/capacity", vec![]).await;
    assert_eq!(c_get.status, 200);
    let c0: serde_json::Value = serde_json::from_slice(&c_get.body).unwrap();
    assert_eq!(c0["policy"], json!({}));
    assert_eq!(c0["effective"], c0["physical"]);
    assert!(c0["active_window"].is_null());

    let policy = json!({
        "gpu": false,
        "cpus": 1,
        "memory_gib": 1,
        "windows": [{ "days": "daily", "from": "00:00", "to": "00:00", "gpu": true }]
    });
    let c_put = call_sub(
        node.as_ref(),
        "PUT",
        "/v1/node/capacity",
        serde_json::to_vec(&policy).unwrap(),
    )
    .await;
    assert_eq!(c_put.status, 200);
    let c1: serde_json::Value = serde_json::from_slice(&c_put.body).unwrap();
    assert_eq!(c1["policy"], policy);
    assert_eq!(c1["active_window"], policy["windows"][0]);
    assert_eq!(c1["effective"]["cpus"], 1);
    assert_eq!(c1["effective"]["gpus"], c1["physical"]["gpus"]);
    let stored: serde_json::Value =
        serde_json::from_slice(&std::fs::read(dir.path().join("hanzod.json")).unwrap()).unwrap();
    assert_eq!(stored["node"]["capacity"], policy);
    let c_back = call_sub(node.as_ref(), "GET", "/v1/node/capacity", vec![]).await;
    assert_eq!(
        serde_json::from_slice::<serde_json::Value>(&c_back.body).unwrap(),
        c1
    );

    // Base only: the GPU is offline.
    let c_off = call_sub(
        node.as_ref(),
        "PUT",
        "/v1/node/capacity",
        br#"{"gpu":false}"#.to_vec(),
    )
    .await;
    let c2: serde_json::Value = serde_json::from_slice(&c_off.body).unwrap();
    assert_eq!(c2["effective"]["gpus"], 0);
    assert!(!crate::capacity::gpu_allowed());

    for bad in [
        &br#"{"windows":[{"days":"weekdays","from":"22:00","to":"07:00"}]}"#[..],
        br#"{"windows":[{"days":"daily","from":"25:00","to":"07:00"}]}"#,
        br#"{"memory_gb":8}"#,
        b"{bad",
    ] {
        let r = call_sub(node.as_ref(), "PUT", "/v1/node/capacity", bad.to_vec()).await;
        assert_eq!(r.status, 400, "{}", String::from_utf8_lossy(bad));
    }
    // A refused PUT leaves the stored policy as it was.
    let c_kept = call_sub(node.as_ref(), "GET", "/v1/node/capacity", vec![]).await;
    assert_eq!(
        serde_json::from_slice::<serde_json::Value>(&c_kept.body).unwrap()["policy"],
        json!({"gpu": false})
    );
    assert_eq!(
        call_sub(node.as_ref(), "DELETE", "/v1/node/capacity", vec![])
            .await
            .status,
        405
    );

    // Non-canonical /v1/node/research/* and legacy /v1/hanzod/* return 404 directly on Node subsystem
    for retired in [
        "/v1/node/research/harnesses",
        "/v1/node/research/bench",
        "/v1/hanzod/share-policy",
        "/v1/hanzod/research/harnesses",
        "/v1/hanzod/research/bench",
    ] {
        assert_eq!(
            call_sub(node.as_ref(), "GET", retired, vec![]).await.status,
            404
        );
    }
}

#[tokio::test]
async fn iam_subsystem_handles_methods_and_routes() {
    let iam = Iam;
    assert_eq!(iam.name(), "iam");
    assert_eq!(iam.prefix(), "/v1/iam");
    assert!(iam.resident());
    iam.start().await.unwrap();
    iam.stop().await;
    assert!(now() > 0);

    assert_eq!(call_sub(&iam, "POST", "/v1/iam", vec![]).await.status, 405);
    assert_eq!(
        call_sub(&iam, "GET", "/v1/iam/unknown", vec![])
            .await
            .status,
        404
    );

    let root = call_sub(&iam, "GET", "/v1/iam", vec![]).await;
    assert!(matches!(root.status, 200 | 404));

    let slash = call_sub(&iam, "GET", "/v1/iam/", vec![]).await;
    assert_eq!(slash.status, root.status);

    let me_resp = call_sub(&iam, "GET", "/v1/iam/me", vec![]).await;
    assert_eq!(me_resp.status, root.status);

    let list = call_sub(&iam, "GET", "/v1/iam/list", vec![]).await;
    assert_eq!(list.status, 200);
    let list_doc: serde_json::Value = serde_json::from_slice(&list.body).unwrap();
    assert!(list_doc["identities"].is_array());

    let tok = call_sub(&iam, "GET", "/v1/iam/token", vec![]).await;
    assert!(matches!(tok.status, 200 | 401 | 404));
}

#[tokio::test]
async fn node_capabilities_endpoint_returns_universal_qualification_and_rejects_post() {
    let dir = tempfile::tempdir().unwrap();
    let _data = crate::paths::TestData::at(dir.path());
    let (node, _table) = build_routes(dir.path());

    let caps_resp = call_sub(node.as_ref(), "GET", "/v1/node/capabilities", vec![]).await;
    assert_eq!(caps_resp.status, 200);
    let doc: serde_json::Value = serde_json::from_slice(&caps_resp.body).unwrap();
    assert_eq!(doc["api_version"], "1");
    assert_eq!(doc["crypto_suite"], "mlkem1024-mldsa65");
    assert_eq!(doc["kem"], "ML-KEM-1024");
    assert_eq!(doc["sig"], "ML-DSA-65");
    assert!(doc["device_id"].as_str().is_some_and(|s| !s.is_empty()));
    let canonical_roles: std::collections::BTreeSet<&str> = [
        "validator",
        "full",
        "light",
        "compute",
        "gpu",
        "storage",
        "inference",
        "training",
        "build",
        "relay",
        "gateway",
        "research",
        "private",
        "offline",
    ]
    .into_iter()
    .collect();
    assert_eq!(canonical_roles.len(), 14);
    assert_eq!(crate::node_capabilities::NodeRole::ALL.len(), 14);
    for role in crate::node_capabilities::NodeRole::ALL {
        assert!(
            canonical_roles.contains(role.as_str()),
            "unexpected canonical role {:?}",
            role
        );
    }
    let supported_roles = doc["supported_roles"]
        .as_array()
        .expect("supported_roles array");
    assert!(!supported_roles.is_empty());
    let mut seen_roles = std::collections::BTreeSet::new();
    for r in supported_roles {
        let name = r.as_str().expect("role string");
        assert!(
            canonical_roles.contains(name),
            "unknown role returned by GET /v1/node/capabilities: {name}"
        );
        assert!(seen_roles.insert(name), "duplicate role {name}");
    }
    let active_roles = doc["active_roles"].as_array().expect("active_roles array");
    assert!(!active_roles.is_empty());
    for r in active_roles {
        let name = r.as_str().expect("active role string");
        assert!(
            canonical_roles.contains(name),
            "unknown active role returned by GET /v1/node/capabilities: {name}"
        );
    }
    assert!(doc["platform"].as_str().is_some_and(|s| s.contains('/')));
    assert!(doc["cpu_cores"].as_u64().unwrap_or(0) >= 1);
    assert_eq!(doc["runtime"], "hanzo-vm");
    assert_eq!(doc["active_chains"], 15);
    assert_eq!(doc["supported_chains"], 15);
    let chain_names: Vec<&str> = doc["chain_names"]
        .as_array()
        .expect("chain_names array")
        .iter()
        .map(|v| v.as_str().expect("chain name"))
        .collect();
    assert_eq!(
        chain_names,
        vec![
            "lux/mainnet",
            "lux/testnet",
            "lux/devnet",
            "hanzo/mainnet",
            "hanzo/testnet",
            "hanzo/devnet",
            "zoo/mainnet",
            "zoo/testnet",
            "zoo/devnet",
            "Q",
            "B",
            "M",
            "F",
            "Z",
            "A",
        ]
    );
    assert!(doc["hardware_fingerprint"]
        .as_str()
        .is_some_and(|s| s.starts_with("sha256:") && s.len() == 71));

    // Must reject non-GET with 405.
    let post_resp = call_sub(node.as_ref(), "POST", "/v1/node/capabilities", vec![]).await;
    assert_eq!(post_resp.status, 405);

    // /v1/node/health advertises Pure-PQ suite metadata.
    let health_resp = call_sub(node.as_ref(), "GET", "/v1/node/health", vec![]).await;
    assert_eq!(health_resp.status, 200);
    let health_doc: serde_json::Value = serde_json::from_slice(&health_resp.body).unwrap();
    assert_eq!(health_doc["ok"], true);
    assert_eq!(health_doc["crypto_suite"], "mlkem1024-mldsa65");
    assert_eq!(health_doc["kem"], "ML-KEM-1024");
    assert_eq!(health_doc["sig"], "ML-DSA-65");
}

#[test]
fn node_zt_endpoint_supports_get_and_control_actions() {
    let _guard = crate::zt::TEST_STATE_LOCK
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    let prev_paused = crate::zt::is_paused();

    let dir = tempfile::tempdir().unwrap();
    let _data = crate::paths::TestData::at(dir.path());
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    rt.block_on(async {
        let (node, _table) = build_routes(dir.path());

        let get_resp = call_sub(node.as_ref(), "GET", "/v1/node/zt", vec![]).await;
        assert_eq!(get_resp.status, 200);
        let get_doc: serde_json::Value = serde_json::from_slice(&get_resp.body).unwrap();
        assert!(get_doc.get("paused").is_some());
        assert!(get_doc.get("socks_addr").is_some());

        // Disconnect via JSON action.
        let disc = call_sub(
            node.as_ref(),
            "POST",
            "/v1/node/zt",
            br#"{"action":"disconnect"}"#.to_vec(),
        )
        .await;
        assert_eq!(disc.status, 200);
        let disc_doc: serde_json::Value = serde_json::from_slice(&disc.body).unwrap();
        assert_eq!(disc_doc["paused"], true);
        assert!(crate::zt::is_paused());

        // Empty body toggles back to connected (paused = false).
        let tog = call_sub(node.as_ref(), "POST", "/v1/node/zt", vec![]).await;
        assert_eq!(tog.status, 200);
        let tog_doc: serde_json::Value = serde_json::from_slice(&tog.body).unwrap();
        assert_eq!(tog_doc["paused"], false);
        assert!(!crate::zt::is_paused());

        // Explicit reconnect succeeds and leaves paused = false.
        let reconn = call_sub(
            node.as_ref(),
            "POST",
            "/v1/node/zt",
            br#"{"action":"reconnect"}"#.to_vec(),
        )
        .await;
        assert_eq!(reconn.status, 200);
        let reconn_doc: serde_json::Value = serde_json::from_slice(&reconn.body).unwrap();
        assert_eq!(reconn_doc["paused"], false);

        // Invalid action -> 400; unsupported method -> 405.
        let bad = call_sub(
            node.as_ref(),
            "POST",
            "/v1/node/zt",
            br#"{"action":"bogus"}"#.to_vec(),
        )
        .await;
        assert_eq!(bad.status, 400);
        let bad_method = call_sub(node.as_ref(), "DELETE", "/v1/node/zt", vec![]).await;
        assert_eq!(bad_method.status, 405);
    });

    // Restore prior paused flag.
    crate::zt::set_paused(prev_paused);
}
