// Copyright (C) 2026, Hanzo AI, Inc. All rights reserved.
// SPDX-License-Identifier: BSD-3-Clause-Eco

//! End-to-end integration tests for all 19 `/v1/safe/*` routes, cache tiers,
//! error guards, and permissionless HTTP listener access against an in-process
//! mock EVM JSON-RPC server.

use super::abi::{encode_address_word, encode_u64_word};
use super::chains::PRECOMPILE_MLDSA;
use super::tests::{
    assert_fresh_cache, assert_immutable_cache, assert_short_state_cache, call_plugin,
    test_config, MockEvmRpc, CUSTOM_CONTRACT, EMPTY_EOA, ERC20_ADDR, MISSING_TX_HASH, MODULE_ADDR,
    OWNER_EOA, SAFE_ADDR, SAMPLE_TX_HASH,
};
use super::SafePlugin;
use crate::app_services::AppServices;
use crate::auth::Verifier;
use crate::daemon::{Daemon, Via};
use crate::engine::Engine;
use crate::pins::Pins;
use crate::table::{Reply, Subsystem, Table};
use crate::zap::Request;
use serde_json::{json, Value};
use std::sync::Arc;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

#[tokio::test]
async fn all_19_routes_and_cache_headers_verified_against_mock_evm_rpc() {
    let mock = MockEvmRpc::start().await;
    let plugin = SafePlugin::new(test_config(&mock.url));

    // 1. GET /v1/safe/health [Fresh]
    let r = call_plugin(&plugin, "GET", "/v1/safe/health", vec![]).await;
    assert_eq!(r.status, 200);
    assert_fresh_cache(&r, "health");
    let v: Value = serde_json::from_slice(&r.body).unwrap();
    assert_eq!(v["ok"], true);
    assert_eq!(v["stateless"], true);
    assert_eq!(v["dbFree"], true);

    // 2. GET /v1/safe/chains [ShortState]
    let r = call_plugin(&plugin, "GET", "/v1/safe/chains", vec![]).await;
    assert_eq!(r.status, 200);
    assert_short_state_cache(&r, "chains");
    let v: Value = serde_json::from_slice(&r.body).unwrap();
    assert_eq!(v["count"], 7);
    let ids: Vec<&str> = v["results"]
        .as_array()
        .unwrap()
        .iter()
        .map(|c| c["chainId"].as_str().unwrap())
        .collect();
    for expected in [
        "96369", "200200", "494949", "36963", "96368", "200201", "36962",
    ] {
        assert!(ids.contains(&expected), "missing chain {expected}");
    }

    // 3. GET /v1/safe/chains/:chain_id [ShortState]
    let r = call_plugin(&plugin, "GET", "/v1/safe/chains/36963", vec![]).await;
    assert_eq!(r.status, 200);
    assert_short_state_cache(&r, "chain");
    let v: Value = serde_json::from_slice(&r.body).unwrap();
    assert_eq!(v["chainId"], "36963");
    assert_eq!(v["nativeCurrency"]["symbol"], "AI");

    // 4. GET /v1/safe/chains/:chain_id/master-copies [Immutable]
    let r = call_plugin(&plugin, "GET", "/v1/safe/chains/96369/master-copies", vec![]).await;
    assert_eq!(r.status, 200);
    assert_immutable_cache(&r, "master-copies");
    let v: Value = serde_json::from_slice(&r.body).unwrap();
    assert_eq!(v[0]["address"], "0x8158C4589f41387CAeeA2b81a7f50b5Cba917166");
    assert_eq!(v[0]["version"], "1.5.0");

    // 5. GET /v1/safe/chains/:chain_id/contracts/:address [Immutable]
    let r = call_plugin(
        &plugin,
        "GET",
        "/v1/safe/chains/96369/contracts/0x8158c4589f41387caeea2b81a7f50b5cba917166",
        vec![],
    )
    .await;
    assert_eq!(r.status, 200);
    assert_immutable_cache(&r, "contracts known");
    let v: Value = serde_json::from_slice(&r.body).unwrap();
    assert_eq!(v["name"], "SafeL2");
    assert_eq!(v["trustedForDelegateCall"], true);

    let r_custom = call_plugin(
        &plugin,
        "GET",
        &format!("/v1/safe/chains/96369/contracts/{CUSTOM_CONTRACT}"),
        vec![],
    )
    .await;
    assert_eq!(r_custom.status, 200);
    assert_immutable_cache(&r_custom, "contracts custom");
    let vc: Value = serde_json::from_slice(&r_custom.body).unwrap();
    assert_eq!(vc["name"], "CustomVault");

    let r_eoa = call_plugin(
        &plugin,
        "GET",
        &format!("/v1/safe/chains/96369/contracts/{EMPTY_EOA}"),
        vec![],
    )
    .await;
    assert_eq!(r_eoa.status, 404);
    assert_fresh_cache(&r_eoa, "contracts 404");

    // 6. GET /v1/safe/chains/:chain_id/indexing [ShortState]
    let r = call_plugin(&plugin, "GET", "/v1/safe/chains/96369/indexing", vec![]).await;
    assert_eq!(r.status, 200);
    assert_short_state_cache(&r, "indexing");
    let v: Value = serde_json::from_slice(&r.body).unwrap();
    assert_eq!(v["currentBlockNumber"], 0x10a0b0);
    assert_eq!(v["synced"], true);

    // 7. GET /v1/safe/chains/:chain_id/pq [Immutable]
    let r = call_plugin(&plugin, "GET", "/v1/safe/chains/36963/pq", vec![]).await;
    assert_eq!(r.status, 200);
    assert_immutable_cache(&r, "pq");
    let v: Value = serde_json::from_slice(&r.body).unwrap();
    assert_eq!(v["erc1271Magic"], "0x1626ba7e");
    assert_eq!(v["precompiles"]["mldsa"], PRECOMPILE_MLDSA);
    assert_eq!(v["genesisSafe"], "0xf20a4A55C634F793CB69173768Dd948B15A65915");

    // 8. GET /v1/safe/chains/:chain_id/safes/:address [ShortState]
    let r = call_plugin(
        &plugin,
        "GET",
        &format!("/v1/safe/chains/96369/safes/{SAFE_ADDR}"),
        vec![],
    )
    .await;
    assert_eq!(r.status, 200);
    assert_short_state_cache(&r, "safes");
    let v: Value = serde_json::from_slice(&r.body).unwrap();
    assert_eq!(v["nonce"], 7);
    assert_eq!(v["threshold"], 2);
    assert_eq!(v["version"], "1.5.0");
    assert_eq!(v["implementationVersionState"], "UP_TO_DATE");
    assert_eq!(v["implementation"]["name"], "SafeL2 1.5.0");
    assert_eq!(
        v["fallbackHandler"]["name"],
        "CompatibilityFallbackHandler 1.5.0"
    );
    assert_eq!(v["modules"][0]["value"], MODULE_ADDR);
    assert_eq!(v["owners"][0]["value"], OWNER_EOA);
    assert_eq!(v["owners"][1]["name"], "PQSigner (ML-DSA-65)");
    assert_eq!(v["pqSigners"][0]["modeName"], "ML-DSA-65");

    // 9. GET /v1/safe/chains/:chain_id/safes/:address/nonces [Fresh]
    let r = call_plugin(
        &plugin,
        "GET",
        &format!("/v1/safe/chains/96369/safes/{SAFE_ADDR}/nonces"),
        vec![],
    )
    .await;
    assert_eq!(r.status, 200);
    assert_fresh_cache(&r, "nonces");
    let v: Value = serde_json::from_slice(&r.body).unwrap();
    assert_eq!(v["currentNonce"], 7);
    assert_eq!(v["recommendedNonce"], 7);

    // 10. GET /v1/safe/chains/:chain_id/safes/:address/balances/:currency [ShortState]
    let r = call_plugin(
        &plugin,
        "GET",
        &format!("/v1/safe/chains/96369/safes/{SAFE_ADDR}/balances/usd"),
        vec![],
    )
    .await;
    assert_eq!(r.status, 200);
    assert_short_state_cache(&r, "balances");
    let v: Value = serde_json::from_slice(&r.body).unwrap();
    let items = v["items"].as_array().unwrap();
    assert_eq!(items.len(), 2);
    assert_eq!(items[0]["tokenInfo"]["type"], "NATIVE_TOKEN");
    assert_eq!(items[0]["balance"], "1000000000000000000");
    assert_eq!(items[1]["tokenInfo"]["type"], "ERC20");
    assert_eq!(items[1]["tokenInfo"]["symbol"], "USDC");
    assert_eq!(items[1]["tokenInfo"]["decimals"], 6);
    assert_eq!(items[1]["balance"], "250000000");

    // 11-13 & 15. multisig-transactions, transactions/history, transactions/queued, messages [ShortState]
    for suffix in [
        "multisig-transactions",
        "transactions/history",
        "transactions/queued",
        "messages",
    ] {
        let r = call_plugin(
            &plugin,
            "GET",
            &format!("/v1/safe/chains/96369/safes/{SAFE_ADDR}/{suffix}"),
            vec![],
        )
        .await;
        assert_eq!(r.status, 200, "{suffix}");
        assert_short_state_cache(&r, suffix);
        let v: Value = serde_json::from_slice(&r.body).unwrap();
        assert_eq!(v["count"], 0);
        assert_eq!(v["results"], json!([]));
    }

    // 14. GET /v1/safe/chains/:chain_id/safes/:address/transactions/summary [ShortState]
    let r = call_plugin(
        &plugin,
        "GET",
        &format!("/v1/safe/chains/96369/safes/{SAFE_ADDR}/transactions/summary"),
        vec![],
    )
    .await;
    assert_eq!(r.status, 200);
    assert_short_state_cache(&r, "transactions/summary");
    let v: Value = serde_json::from_slice(&r.body).unwrap();
    assert_eq!(v["currentNonce"], 7);
    assert_eq!(v["queued"], 0);

    // 16. GET /v1/safe/chains/:chain_id/safes/:address/collectibles [ShortState]
    let r = call_plugin(
        &plugin,
        "GET",
        &format!("/v1/safe/chains/96369/safes/{SAFE_ADDR}/collectibles"),
        vec![],
    )
    .await;
    assert_eq!(r.status, 200);
    assert_short_state_cache(&r, "collectibles");
    let v: Value = serde_json::from_slice(&r.body).unwrap();
    assert_eq!(v["count"], 1);
    assert_eq!(v["results"][0]["id"], "42");
    assert_eq!(v["results"][0]["name"], "LUX/ZOO 0.3%");
    assert_eq!(v["results"][0]["tokenSymbol"], "LUX-LP");

    // 17. GET /v1/safe/chains/:chain_id/transactions/:id [ShortState]
    let r = call_plugin(
        &plugin,
        "GET",
        &format!("/v1/safe/chains/96369/transactions/multisig_{SAFE_ADDR}_{SAMPLE_TX_HASH}"),
        vec![],
    )
    .await;
    assert_eq!(r.status, 200);
    assert_short_state_cache(&r, "transactions/:id");
    let v: Value = serde_json::from_slice(&r.body).unwrap();
    assert_eq!(v["txStatus"], "SUCCESS");
    assert_eq!(v["txHash"], SAMPLE_TX_HASH);
    assert_eq!(v["txInfo"]["methodName"], "transfer");

    let r_miss = call_plugin(
        &plugin,
        "GET",
        &format!("/v1/safe/chains/96369/transactions/{MISSING_TX_HASH}"),
        vec![],
    )
    .await;
    assert_eq!(r_miss.status, 404);

    // 18. GET /v1/safe/chains/:chain_id/owners/:address/safes [ShortState]
    let r = call_plugin(
        &plugin,
        "GET",
        &format!("/v1/safe/chains/96369/owners/{OWNER_EOA}/safes"),
        vec![],
    )
    .await;
    assert_eq!(r.status, 200);
    assert_short_state_cache(&r, "owners/safes");
    let v: Value = serde_json::from_slice(&r.body).unwrap();
    assert_eq!(v["safes"], json!([SAFE_ADDR]));

    // 19. POST /v1/safe/chains/:chain_id/data-decoder [Fresh]
    let calldata = format!(
        "0xa9059cbb{}{}",
        encode_address_word(OWNER_EOA).unwrap(),
        encode_u64_word(999)
    );
    let r = call_plugin(
        &plugin,
        "POST",
        "/v1/safe/chains/96369/data-decoder",
        serde_json::to_vec(&json!({ "data": calldata, "to": ERC20_ADDR })).unwrap(),
    )
    .await;
    assert_eq!(r.status, 200);
    assert_fresh_cache(&r, "data-decoder");
    let v: Value = serde_json::from_slice(&r.body).unwrap();
    assert_eq!(v["method"], "transfer");
    assert_eq!(v["parameters"][1]["value"], "999");

    // Validation & error guards
    assert_eq!(
        call_plugin(&plugin, "GET", "/v1/safe/chains/999999", vec![])
            .await
            .status,
        404
    );
    assert_eq!(
        call_plugin(&plugin, "GET", "/v1/safe/chains/96369/safes/not-hex", vec![])
            .await
            .status,
        400
    );
    assert_eq!(
        call_plugin(&plugin, "GET", "/v1/safe/chains/96369/data-decoder", vec![])
            .await
            .status,
        405
    );
    assert_eq!(
        call_plugin(&plugin, "POST", "/v1/safe/chains", vec![])
            .await
            .status,
        405
    );
    let legacy_path = format!("/v1/safe/chains/96369/{}/master-copies", "about");
    assert_eq!(
        call_plugin(&plugin, "GET", &legacy_path, vec![])
            .await
            .status,
        404
    );
}

#[tokio::test]
async fn permissionless_http_access_via_daemon_and_http_listener() {
    let mock = MockEvmRpc::start().await;
    let safe_sub: Arc<dyn Subsystem> = Arc::new(SafePlugin::new(test_config(&mock.url)));
    let table = Arc::new(Table::new(vec![safe_sub]));
    assert!(table.validate_canonical_prefixes().is_ok());

    let daemon = Arc::new(Daemon {
        table,
        verifier: Arc::new(Verifier::new("https://hanzo.ai".into())),
        engine: Arc::new(Engine::new(Arc::new(Pins::of("{}", "{}")))),
        apps: Arc::new(AppServices::new()),
        events: crate::events::StateBus::detached(),
        si_at_home: None,
    });

    // Direct Daemon::handle over Via::Http without any Authorization header
    let (Reply::Whole(r_get), _) = daemon
        .handle(
            Via::Http,
            Request {
                method: "GET".into(),
                target: "/v1/safe/chains/96369/master-copies".into(),
                headers: vec![],
                body: vec![],
            },
        )
        .await
    else {
        panic!("expected whole reply");
    };
    assert_eq!(r_get.status, 200);
    assert_immutable_cache(&r_get, "daemon http master-copies");

    let (Reply::Whole(r_post), _) = daemon
        .handle(
            Via::Http,
            Request {
                method: "POST".into(),
                target: "/v1/safe/chains/96369/data-decoder".into(),
                headers: vec![("Content-Type".into(), "application/json".into())],
                body: br#"{"data":"0x694e80c30000000000000000000000000000000000000000000000000000000000000002"}"#.to_vec(),
            },
        )
        .await
    else {
        panic!("expected whole reply");
    };
    assert_eq!(r_post.status, 200);
    assert_fresh_cache(&r_post, "daemon http data-decoder");
    let decoded: Value = serde_json::from_slice(&r_post.body).unwrap();
    assert_eq!(decoded["method"], "changeThreshold");
    assert_eq!(decoded["parameters"][0]["value"], "2");

    // Full loopback TCP HTTP listener round-trip
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let srv = tokio::spawn(crate::http::serve(listener, daemon));

    let mut s = TcpStream::connect(addr).await.unwrap();
    let raw = format!(
        "GET /v1/safe/chains/96369/safes/{SAFE_ADDR}/nonces HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n"
    );
    s.write_all(raw.as_bytes()).await.unwrap();
    let mut out = Vec::new();
    s.read_to_end(&mut out).await.unwrap();
    let text = String::from_utf8_lossy(&out);
    assert!(text.starts_with("HTTP/1.1 200 OK\r\n"), "{text}");
    assert!(text.contains("Cache-Control: no-store\r\n"), "{text}");
    assert!(text.contains("\"currentNonce\":7"), "{text}");

    srv.abort();
}
