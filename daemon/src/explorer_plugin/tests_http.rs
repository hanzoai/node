// Copyright (C) 2026, Hanzo AI, Inc. All rights reserved.
// SPDX-License-Identifier: BSD-3-Clause-Eco

//! End-to-end HTTP integration tests for all `/v1/explorer/*` routes, cache
//! tiers, positive `is_contract` caching, and permissionless `Daemon` access.

use super::chains::EXPLORER_CHAINS;
use super::tests::{
    assert_fresh, assert_immutable, assert_short_state, call_explorer, MockExplorerRpc,
    BLOCK_HASH_100, CONFIRMED_TX_HASH, CONTRACT_ADDR, CREATE2_ADDR, MISSING_TX_HASH,
    PENDING_TX_HASH,
};
use super::ExplorerPlugin;
use crate::app_services::AppServices;
use crate::auth::Verifier;
use crate::daemon::{Daemon, Via};
use crate::engine::Engine;
use crate::pins::Pins;
use crate::table::{Reply, Subsystem, Table};
use crate::zap::Request;
use serde_json::Value;
use std::sync::atomic::Ordering;
use std::sync::Arc;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

#[tokio::test]
async fn all_explorer_routes_cache_tiers_and_positive_contract_cache_verified() {
    let mock = MockExplorerRpc::start().await;
    let plugin = Arc::new(ExplorerPlugin::new(mock.config()));

    // 1. GET /v1/explorer/health [Fresh]
    let r = call_explorer(&plugin, "GET", "/v1/explorer/health").await;
    assert_eq!(r.status, 200);
    assert_fresh(&r, "explorer health");
    let v: Value = serde_json::from_slice(&r.body).unwrap();
    assert_eq!(v["ok"], true);
    assert_eq!(v["stateless"], true);
    assert_eq!(v["dbFree"], true);

    // 2. GET /v1/explorer/chains [ShortState]
    let r = call_explorer(&plugin, "GET", "/v1/explorer/chains").await;
    assert_eq!(r.status, 200);
    assert_short_state(&r, "explorer chains");
    let v: Value = serde_json::from_slice(&r.body).unwrap();
    assert_eq!(v["count"], EXPLORER_CHAINS.len());
    assert_eq!(v["evm_count"], 7);
    assert_eq!(v["native_count"], 6);

    // 3. GET /v1/explorer/chains/:chain_id/stats [ShortState] with concurrent coalescing
    let mut burst = Vec::new();
    for _ in 0..6 {
        let p = plugin.clone();
        burst.push(tokio::spawn(async move {
            call_explorer(&p, "GET", "/v1/explorer/chains/96369/stats").await
        }));
    }
    for h in burst {
        let r = h.await.unwrap();
        assert_eq!(r.status, 200);
        assert_short_state(&r, "explorer stats");
        let v: Value = serde_json::from_slice(&r.body).unwrap();
        assert_eq!(v["block_number"], 100);
        assert_eq!(v["rpc_chain_id"], 96369);
        assert_eq!(v["gas_price_wei"], "25000000000");
    }
    assert_eq!(
        mock.block_num_calls.load(Ordering::SeqCst),
        1,
        "2s stats coalescer should hit eth_blockNumber only once"
    );

    // Native chain Q stats
    let r_q = call_explorer(&plugin, "GET", "/v1/explorer/chains/Q/stats").await;
    assert_eq!(r_q.status, 200);
    assert_short_state(&r_q, "explorer native Q stats");
    let vq: Value = serde_json::from_slice(&r_q.body).unwrap();
    assert_eq!(vq["kind"], "native");
    assert_eq!(vq["height"], 555);

    // 4. GET /v1/explorer/chains/:chain_id/blocks/:ref
    let r_latest = call_explorer(&plugin, "GET", "/v1/explorer/chains/96369/blocks/latest").await;
    assert_eq!(r_latest.status, 200);
    assert_short_state(&r_latest, "block latest");

    let r_pending =
        call_explorer(&plugin, "GET", "/v1/explorer/chains/96369/blocks/pending").await;
    assert_eq!(r_pending.status, 200);
    assert_short_state(&r_pending, "block pending");

    let r_num = call_explorer(&plugin, "GET", "/v1/explorer/chains/96369/blocks/100").await;
    assert_eq!(r_num.status, 200);
    assert_immutable(&r_num, "block numeric");
    let vb: Value = serde_json::from_slice(&r_num.body).unwrap();
    assert_eq!(vb["number"], 100);
    assert_eq!(vb["hash"], BLOCK_HASH_100);
    assert_eq!(vb["tx_count"], 1);

    let r_hash = call_explorer(
        &plugin,
        "GET",
        &format!("/v1/explorer/chains/96369/blocks/{BLOCK_HASH_100}"),
    )
    .await;
    assert_eq!(r_hash.status, 200);
    assert_immutable(&r_hash, "block hash");

    // Native chain Q block by height → Immutable
    let r_qblk = call_explorer(&plugin, "GET", "/v1/explorer/chains/Q/blocks/555").await;
    assert_eq!(r_qblk.status, 200);
    assert_immutable(&r_qblk, "native Q block by height");

    // 5. GET /v1/explorer/chains/:chain_id/txs/:hash
    let r_tx = call_explorer(
        &plugin,
        "GET",
        &format!("/v1/explorer/chains/96369/txs/{CONFIRMED_TX_HASH}"),
    )
    .await;
    assert_eq!(r_tx.status, 200);
    assert_immutable(&r_tx, "confirmed tx");
    let vt: Value = serde_json::from_slice(&r_tx.body).unwrap();
    assert_eq!(vt["confirmed"], true);
    assert_eq!(vt["result"], "success");
    assert_eq!(vt["block_number"], 100);
    assert_eq!(vt["gas_used"], "21000");

    let r_pend_tx = call_explorer(
        &plugin,
        "GET",
        &format!("/v1/explorer/chains/96369/txs/{PENDING_TX_HASH}"),
    )
    .await;
    assert_eq!(r_pend_tx.status, 200);
    assert_short_state(&r_pend_tx, "pending tx");
    let vpt: Value = serde_json::from_slice(&r_pend_tx.body).unwrap();
    assert_eq!(vpt["confirmed"], false);
    assert_eq!(vpt["result"], "pending");

    // 6. GET /v1/explorer/chains/:chain_id/addresses/:address [ShortState + PositiveContractCache]
    let r_contract = call_explorer(
        &plugin,
        "GET",
        &format!("/v1/explorer/chains/96369/addresses/{CONTRACT_ADDR}"),
    )
    .await;
    assert_eq!(r_contract.status, 200);
    assert_short_state(&r_contract, "address contract first");
    let vc1: Value = serde_json::from_slice(&r_contract.body).unwrap();
    assert_eq!(vc1["is_contract"], true);
    assert_eq!(vc1["contract_cache_hit"], false);
    assert_eq!(vc1["coin_balance"], "2000000000000000000");
    assert_eq!(vc1["nonce"], 12);
    let calls_before = mock.get_code_calls.load(Ordering::SeqCst);

    // Simulate eth_getCode RPC flaking — cached contract MUST STILL return is_contract: true!
    mock.flake_get_code.store(true, Ordering::SeqCst);
    let r_contract2 = call_explorer(
        &plugin,
        "GET",
        &format!("/v1/explorer/chains/96369/addresses/{CONTRACT_ADDR}"),
    )
    .await;
    assert_eq!(r_contract2.status, 200);
    let vc2: Value = serde_json::from_slice(&r_contract2.body).unwrap();
    assert_eq!(vc2["is_contract"], true);
    assert_eq!(vc2["contract_cache_hit"], true);
    assert_eq!(
        mock.get_code_calls.load(Ordering::SeqCst),
        calls_before,
        "confirmed contract hit must skip eth_getCode"
    );
    assert_eq!(plugin.state().contracts.hit_count(), 1);
    mock.flake_get_code.store(false, Ordering::SeqCst);

    // EOA / pre-CREATE2 address is NOT cached as false: once deployed, flips to true immediately.
    let r_c2_before = call_explorer(
        &plugin,
        "GET",
        &format!("/v1/explorer/chains/96369/addresses/{CREATE2_ADDR}"),
    )
    .await;
    let v_before: Value = serde_json::from_slice(&r_c2_before.body).unwrap();
    assert_eq!(v_before["is_contract"], false);

    mock.deploy_create2.store(true, Ordering::SeqCst);
    let r_c2_after = call_explorer(
        &plugin,
        "GET",
        &format!("/v1/explorer/chains/96369/addresses/{CREATE2_ADDR}"),
    )
    .await;
    let v_after: Value = serde_json::from_slice(&r_c2_after.body).unwrap();
    assert_eq!(v_after["is_contract"], true);

    // Validation & error guards
    assert_eq!(
        call_explorer(&plugin, "GET", "/v1/explorer/chains/999999/stats")
            .await
            .status,
        404
    );
    assert_eq!(
        call_explorer(&plugin, "GET", "/v1/explorer/chains/96369/blocks/999999")
            .await
            .status,
        404
    );
    assert_eq!(
        call_explorer(&plugin, "GET", "/v1/explorer/chains/96369/blocks/bad-ref")
            .await
            .status,
        400
    );
    assert_eq!(
        call_explorer(
            &plugin,
            "GET",
            &format!("/v1/explorer/chains/96369/txs/{MISSING_TX_HASH}")
        )
        .await
        .status,
        404
    );
    assert_eq!(
        call_explorer(&plugin, "GET", "/v1/explorer/chains/96369/txs/bad-hash")
            .await
            .status,
        400
    );
    assert_eq!(
        call_explorer(
            &plugin,
            "GET",
            "/v1/explorer/chains/96369/addresses/not-hex"
        )
        .await
        .status,
        400
    );
    assert_eq!(
        call_explorer(&plugin, "POST", "/v1/explorer/chains")
            .await
            .status,
        405
    );
    let legacy_about = format!("/v1/explorer/{}/chains", "about");
    assert_eq!(call_explorer(&plugin, "GET", &legacy_about).await.status, 404);
}

#[tokio::test]
async fn permissionless_http_access_via_daemon_and_listener() {
    let mock = MockExplorerRpc::start().await;
    let sub: Arc<dyn Subsystem> = Arc::new(ExplorerPlugin::new(mock.config()));
    let table = Arc::new(Table::new(vec![sub]));
    assert!(table.validate_canonical_prefixes().is_ok());

    let daemon = Arc::new(Daemon {
        table,
        verifier: Arc::new(Verifier::new("https://hanzo.ai".into())),
        engine: Arc::new(Engine::new(Arc::new(Pins::of("{}", "{}")))),
        apps: Arc::new(AppServices::new()),
        events: crate::events::StateBus::detached(),
        si_at_home: None,
    });

    let (Reply::Whole(resp), _) = daemon
        .handle(
            Via::Http,
            Request {
                method: "GET".into(),
                target: "/v1/explorer/chains/96369/blocks/100".into(),
                headers: vec![],
                body: vec![],
            },
        )
        .await
    else {
        panic!("expected whole reply");
    };
    assert_eq!(resp.status, 200);
    assert_immutable(&resp, "daemon http explorer block");

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let srv = tokio::spawn(crate::http::serve(listener, daemon));

    let mut s = TcpStream::connect(addr).await.unwrap();
    s.write_all(b"GET /v1/explorer/health HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n")
        .await
        .unwrap();
    let mut out = Vec::new();
    s.read_to_end(&mut out).await.unwrap();
    let text = String::from_utf8_lossy(&out);
    assert!(text.starts_with("HTTP/1.1 200 OK\r\n"), "{text}");
    assert!(text.contains("Cache-Control: no-store\r\n"), "{text}");
    assert!(
        text.contains("\"service\":\"hanzod-explorer-plugin\""),
        "{text}"
    );

    srv.abort();
}
