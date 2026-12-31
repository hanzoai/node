// Copyright (C) 2026, Hanzo AI, Inc. All rights reserved.
// SPDX-License-Identifier: BSD-3-Clause-Eco

//! Non-breaking canonical Native Chain JSON-RPC compatibility adapter for
//! `Q-Chain`, `B-Chain`, `M-Chain`, `F-Chain`, `Z-Chain`, and `A-Chain`.
//!
//! Aligns `hanzod` (`lux-node` `NativeChainSuite`: `qvm.*`, `bvm.*`, `mvm.*`/`tvm.*`,
//! `fvm.*`, `zvm.*`, `avm.*`) with `luxd` (`lux.network/chains`: `quantumvm.*`,
//! `bridge_*`/`bridge.*`, `threshold_*`/`mpc_*`, `fchain.*`, `zkvm.*`, `aivm.*`):
//! - Preserves 100% of existing `qvm.*`/`bvm.*`/`mvm.*`/`tvm.*`/`fvm.*`/`zvm.*`/`avm.*`
//!   and `bridge_*` methods and response fields untouched.
//! - Accepts cross-node read/status/info aliases (`quantumvm.*`, `bridgevm.*`,
//!   `bridge_health`, `thresholdvm.*`, `mpcvm.*`, `threshold_getInfo`,
//!   `threshold_health`, `threshold_getParties`, `mpc_getStateRoot`, `mpc_listKeys`,
//!   `fhevm.*`, `fchain.*`, `zkvm.*`, `aivm.*`, plus canonical `*.getInfo`/`*.health`).
//! - Ensures core canonical fields (`chain`, `height`, `tip`, `tipHash`, `status`,
//!   `healthy`) are consistently present additively on read/status responses.

use serde_json::{json, Value};

/// The 6 native non-EVM chains aligned between `hanzod` and `luxd`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NativeChainKind {
    Q,
    B,
    M,
    F,
    Z,
    A,
}

impl NativeChainKind {
    /// Canonical single-letter chain identifier.
    pub const fn letter(self) -> &'static str {
        match self {
            Self::Q => "Q",
            Self::B => "B",
            Self::M => "M",
            Self::F => "F",
            Self::Z => "Z",
            Self::A => "A",
        }
    }

    /// Canonical unified JSON-RPC namespace prefix.
    pub const fn canonical_ns(self) -> &'static str {
        match self {
            Self::Q => "qvm",
            Self::B => "bvm",
            Self::M => "mvm",
            Self::F => "fvm",
            Self::Z => "zvm",
            Self::A => "avm",
        }
    }
}

/// Identifies which native chain (`Q/B/M/F/Z/A`), if any, a request path targets.
pub fn parse_native_chain_path(path: &str) -> Option<NativeChainKind> {
    let base = path.split('?').next().unwrap_or(path);
    let trimmed = base.trim_matches('/');
    let rest = trimmed
        .strip_prefix("v1/chain/")
        .or_else(|| trimmed.strip_prefix("ext/bc/"))?;
    let seg = rest.split('/').next()?;
    match seg.to_ascii_lowercase().as_str() {
        "q" | "qchain" | "q-chain" | "quantum" | "quantumvm" => Some(NativeChainKind::Q),
        "b" | "bchain" | "b-chain" | "bridge" | "bridgevm" => Some(NativeChainKind::B),
        "m" | "t" | "mchain" | "tchain" | "m-chain" | "t-chain" | "mpc" | "mpcvm"
        | "threshold" | "thresholdvm" => Some(NativeChainKind::M),
        "f" | "fchain" | "f-chain" | "fhe" | "fhevm" => Some(NativeChainKind::F),
        "z" | "zchain" | "z-chain" | "zk" | "zkvm" | "privacy" => Some(NativeChainKind::Z),
        "a" | "achain" | "a-chain" | "ai" | "aivm" => Some(NativeChainKind::A),
        _ => None,
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ResponseShape {
    Status,
    Height,
    Block,
    Committee,
    KeySet,
    ModelRegistry,
    StateRoot,
    Passthrough,
}

/// Maps an incoming JSON-RPC method on `chain` to the underlying `lux-node`
/// method name plus its canonical response normalization shape.
fn resolve_alias(chain: NativeChainKind, method: &str) -> Option<(&'static str, ResponseShape)> {
    match chain {
        NativeChainKind::Q => match method {
            "qvm.getStatus"
            | "qvm.health"
            | "qvm.getHealth"
            | "quantumvm.getStatus"
            | "quantumvm.health"
            | "quantumvm.getHealth" => Some(("qvm.getStatus", ResponseShape::Status)),
            "qvm.getHeight" | "quantumvm.getHeight" => {
                Some(("qvm.getHeight", ResponseShape::Height))
            }
            "qvm.getBlock" | "quantumvm.getBlock" => Some(("qvm.getBlock", ResponseShape::Block)),
            "qvm.getBlockByHeight" | "quantumvm.getBlockByHeight" => {
                Some(("qvm.getBlockByHeight", ResponseShape::Block))
            }
            _ => None,
        },
        NativeChainKind::B => match method {
            "bvm.getStatus"
            | "bvm.health"
            | "bvm.getHealth"
            | "bridgevm.getStatus"
            | "bridgevm.health"
            | "bridgevm.getHealth"
            | "bridge_health"
            | "bridge.health" => Some(("bvm.getStatus", ResponseShape::Status)),
            "bvm.getHeight" | "bridgevm.getHeight" | "bridge_getHeight" | "bridge.getHeight" => {
                Some(("bvm.getHeight", ResponseShape::Height))
            }
            "bvm.getBlock" | "bridgevm.getBlock" => Some(("bvm.getBlock", ResponseShape::Block)),
            "bvm.getBlockByHeight" | "bridgevm.getBlockByHeight" => {
                Some(("bvm.getBlockByHeight", ResponseShape::Block))
            }
            "bvm.getInfo" | "bridgevm.getInfo" | "bridge_getInfo" | "bridge.getInfo" => {
                Some(("bridge_getInfo", ResponseShape::Passthrough))
            }
            "bvm.estimateFee" | "bridgevm.estimateFee" => {
                Some(("bridge_estimateFee", ResponseShape::Passthrough))
            }
            _ => None,
        },
        NativeChainKind::M => match method {
            "mvm.getStatus"
            | "tvm.getStatus"
            | "thresholdvm.getStatus"
            | "mpcvm.getStatus"
            | "mvm.health"
            | "mvm.getHealth"
            | "tvm.health"
            | "tvm.getHealth"
            | "thresholdvm.health"
            | "thresholdvm.getHealth"
            | "mpcvm.health"
            | "mpcvm.getHealth"
            | "threshold_health"
            | "threshold_getInfo"
            | "mvm.getInfo"
            | "tvm.getInfo"
            | "thresholdvm.getInfo"
            | "mpcvm.getInfo" => Some(("mvm.getStatus", ResponseShape::Status)),
            "mvm.getStateRoot"
            | "tvm.getStateRoot"
            | "thresholdvm.getStateRoot"
            | "mpcvm.getStateRoot"
            | "mpc_getStateRoot" => Some(("mvm.getStatus", ResponseShape::StateRoot)),
            "mvm.getHeight" | "tvm.getHeight" | "thresholdvm.getHeight" | "mpcvm.getHeight" => {
                Some(("mvm.getHeight", ResponseShape::Height))
            }
            "mvm.getBlock" | "tvm.getBlock" | "thresholdvm.getBlock" | "mpcvm.getBlock" => {
                Some(("mvm.getBlock", ResponseShape::Block))
            }
            "mvm.getBlockByHeight"
            | "tvm.getBlockByHeight"
            | "thresholdvm.getBlockByHeight"
            | "mpcvm.getBlockByHeight" => Some(("mvm.getBlockByHeight", ResponseShape::Block)),
            "mvm.getCommittee"
            | "tvm.getCommittee"
            | "thresholdvm.getCommittee"
            | "mpcvm.getCommittee"
            | "mvm.getParties"
            | "tvm.getParties"
            | "threshold_getParties" => Some(("mvm.getCommittee", ResponseShape::Committee)),
            "mvm.getKeySet"
            | "tvm.getKeySet"
            | "thresholdvm.getKeySet"
            | "mpcvm.getKeySet"
            | "mvm.listKeys"
            | "tvm.listKeys"
            | "mpc_listKeys" => Some(("mvm.getKeySet", ResponseShape::KeySet)),
            _ => None,
        },
        NativeChainKind::F => match method {
            "fvm.getStatus"
            | "fvm.health"
            | "fvm.getHealth"
            | "fhevm.getStatus"
            | "fhevm.health"
            | "fhevm.getHealth"
            | "fchain.getStatus"
            | "fchain.health"
            | "fchain.Health"
            | "fchain.getHealth" => Some(("fvm.getStatus", ResponseShape::Status)),
            "fvm.getHeight" | "fhevm.getHeight" | "fchain.getHeight" => {
                Some(("fvm.getHeight", ResponseShape::Height))
            }
            "fvm.getBlock" | "fhevm.getBlock" | "fchain.getBlock" => {
                Some(("fvm.getBlock", ResponseShape::Block))
            }
            "fvm.getBlockByHeight" | "fhevm.getBlockByHeight" | "fchain.getBlockByHeight" => {
                Some(("fvm.getBlockByHeight", ResponseShape::Block))
            }
            _ => None,
        },
        NativeChainKind::Z => match method {
            "zvm.getStatus"
            | "zvm.health"
            | "zvm.getHealth"
            | "zkvm.getStatus"
            | "zkvm.health"
            | "zkvm.getHealth" => Some(("zvm.getStatus", ResponseShape::Status)),
            "zvm.getHeight" | "zkvm.getHeight" => Some(("zvm.getHeight", ResponseShape::Height)),
            "zvm.getBlock" | "zkvm.getBlock" => Some(("zvm.getBlock", ResponseShape::Block)),
            "zvm.getBlockByHeight" | "zkvm.getBlockByHeight" => {
                Some(("zvm.getBlockByHeight", ResponseShape::Block))
            }
            "zvm.getNoteRoot" | "zkvm.getNoteRoot" => {
                Some(("zvm.getNoteRoot", ResponseShape::Height))
            }
            _ => None,
        },
        NativeChainKind::A => match method {
            "avm.getStatus"
            | "avm.health"
            | "avm.getHealth"
            | "aivm.getStatus"
            | "aivm.health"
            | "aivm.getHealth" => Some(("avm.getStatus", ResponseShape::Status)),
            "avm.getHeight" | "aivm.getHeight" => Some(("avm.getHeight", ResponseShape::Height)),
            "avm.getBlock" | "aivm.getBlock" => Some(("avm.getBlock", ResponseShape::Block)),
            "avm.getBlockByHeight" | "aivm.getBlockByHeight" => {
                Some(("avm.getBlockByHeight", ResponseShape::Block))
            }
            "avm.getModelRegistry" | "aivm.getModelRegistry" => {
                Some(("avm.getModelRegistry", ResponseShape::ModelRegistry))
            }
            "avm.getAttestation" | "aivm.getAttestation" => {
                Some(("avm.getAttestation", ResponseShape::Passthrough))
            }
            _ => None,
        },
    }
}

/// Dispatches an HTTP/ZAP request against `rpc`, applying non-breaking canonical
/// native-chain RPC aliasing and additive core response-key alignment for
/// `Q/B/M/F/Z/A` while leaving all other routes and methods 100% untouched.
pub fn dispatch_http_with_native_compat(
    rpc: &hanzo_chain::Rpc,
    http_method: &str,
    path: &str,
    host: Option<&str>,
    body: &[u8],
) -> hanzo_chain::RpcResponse {
    let Some(chain) = parse_native_chain_path(path) else {
        return rpc.dispatch_http(http_method, path, host, body);
    };
    if !http_method.eq_ignore_ascii_case("POST") || body.is_empty() {
        return rpc.dispatch_http(http_method, path, host, body);
    }

    let Ok(mut req_val) = serde_json::from_slice::<Value>(body) else {
        return rpc.dispatch_http(http_method, path, host, body);
    };
    let Some(req_obj) = req_val.as_object_mut() else {
        return rpc.dispatch_http(http_method, path, host, body);
    };
    let Some(orig_method) = req_obj.get("method").and_then(Value::as_str).map(str::to_string) else {
        return rpc.dispatch_http(http_method, path, host, body);
    };

    let Some((target_method, shape)) = resolve_alias(chain, &orig_method) else {
        return rpc.dispatch_http(http_method, path, host, body);
    };

    let forward_body = if target_method != orig_method {
        req_obj.insert("method".to_string(), Value::String(target_method.to_string()));
        serde_json::to_vec(&req_val).unwrap_or_else(|_| body.to_vec())
    } else {
        body.to_vec()
    };

    let mut resp = rpc.dispatch_http(http_method, path, host, &forward_body);
    if resp.status != 200 || resp.body.is_empty() {
        return resp;
    }

    let Ok(mut env) = serde_json::from_slice::<Value>(&resp.body) else {
        return resp;
    };
    if env.get("error").is_some() {
        return resp;
    }
    if let Some(result) = env.get_mut("result") {
        normalize_result(chain, shape, result);
        if let Ok(encoded) = serde_json::to_vec(&env) {
            resp.body = encoded;
        }
    }
    resp
}

/// Strictly additive canonical field alignment on JSON-RPC `result` objects so
/// `hanzod` and `luxd` expose identical core keys (`chain`, `height`, `tip`,
/// `tipHash`, `status`, `healthy`) without removing or altering existing keys.
fn normalize_result(chain: NativeChainKind, shape: ResponseShape, result: &mut Value) {
    let Some(obj) = result.as_object_mut() else {
        return;
    };
    let letter = chain.letter();
    match shape {
        ResponseShape::Status => {
            obj.entry("chain").or_insert_with(|| json!(letter));
            if !obj.contains_key("status") {
                let healthy = obj.get("healthy").and_then(Value::as_bool).unwrap_or(true);
                obj.insert(
                    "status".to_string(),
                    json!(if healthy { "healthy" } else { "degraded" }),
                );
            }
            if !obj.contains_key("tip") {
                if let Some(tip) = obj.get("tipHash").cloned() {
                    obj.insert("tip".to_string(), tip);
                }
            }
        }
        ResponseShape::Height => {
            obj.entry("chain").or_insert_with(|| json!(letter));
            if !obj.contains_key("tip") {
                if let Some(tip) = obj.get("tipHash").cloned() {
                    obj.insert("tip".to_string(), tip);
                }
            }
        }
        ResponseShape::Block => {
            obj.entry("chain").or_insert_with(|| json!(letter));
            if !obj.contains_key("hash") {
                let hash_val = obj
                    .get("qblockHash")
                    .or_else(|| obj.get("blockHash"))
                    .or_else(|| obj.get("tipHash"))
                    .or_else(|| obj.get("id"))
                    .cloned();
                if let Some(h) = hash_val {
                    obj.insert("hash".to_string(), h);
                }
            }
        }
        ResponseShape::Committee => {
            obj.entry("chain").or_insert_with(|| json!(letter));
            if !obj.contains_key("parties") {
                if let Some(members) = obj.get("members").cloned() {
                    obj.insert("parties".to_string(), members);
                }
            }
        }
        ResponseShape::KeySet => {
            obj.entry("chain").or_insert_with(|| json!(letter));
            if !obj.contains_key("keys") {
                if let Some(sets) = obj.get("keySets").cloned() {
                    obj.insert("keys".to_string(), sets);
                }
            }
        }
        ResponseShape::ModelRegistry => {
            obj.entry("chain").or_insert_with(|| json!(letter));
            if !obj.contains_key("count") {
                if let Some(total) = obj.get("total").cloned() {
                    obj.insert("count".to_string(), total);
                }
            }
            if !obj.contains_key("tip") {
                if let Some(tip) = obj.get("tipHash").cloned() {
                    obj.insert("tip".to_string(), tip);
                }
            }
        }
        ResponseShape::StateRoot => {
            let state_root = obj.get("stateRoot").cloned().unwrap_or_else(|| json!(""));
            let height = obj.get("height").cloned().unwrap_or_else(|| json!(0));
            let tip_hash = obj.get("tipHash").cloned().unwrap_or_else(|| json!(""));
            *result = json!({
                "chain": letter,
                "stateRoot": state_root,
                "height": height,
                "tip": tip_hash,
                "tipHash": tip_hash,
            });
        }
        ResponseShape::Passthrough => {}
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use hanzo_chain::{MpcCommitteeSnapshot, NativeChainSuite, QChainVm, Rpc};
    use std::sync::Arc;

    fn build_native_rpc() -> Rpc {
        let qchain = Arc::new(QChainVm::new_in_memory([0u8; 32]));
        let committee = Arc::new(|| MpcCommitteeSnapshot {
            epoch: 1,
            threshold: 2,
            members: Vec::new(),
        });
        let suite = NativeChainSuite::new_in_memory(qchain, committee);
        suite.register_on_rpc(Rpc::new(36963, "hanzod/conformance-test"))
    }

    fn post_rpc(rpc: &Rpc, path: &str, method: &str, params: Value) -> Value {
        let req = json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": method,
            "params": params,
        });
        let body = serde_json::to_vec(&req).unwrap();
        let resp = dispatch_http_with_native_compat(rpc, "POST", path, None, &body);
        assert_eq!(
            resp.status,
            200,
            "HTTP {} for {path} {method}: {}",
            resp.status,
            String::from_utf8_lossy(&resp.body)
        );
        let env: Value = serde_json::from_slice(&resp.body).unwrap();
        assert!(
            env.get("error").is_none(),
            "unexpected RPC error for {path} {method}: {env}"
        );
        env["result"].clone()
    }

    #[test]
    fn all_six_native_chains_expose_aligned_canonical_and_legacy_rpc_schemas() {
        let rpc = build_native_rpc();

        let cases: &[(&str, &str, &str, &[&str])] = &[
            ("/v1/chain/Q/rpc", "Q", "qvm", &["quantumvm"]),
            ("/v1/chain/B/rpc", "B", "bvm", &["bridgevm"]),
            ("/v1/chain/M/rpc", "M", "mvm", &["tvm", "thresholdvm", "mpcvm"]),
            ("/v1/chain/F/rpc", "F", "fvm", &["fhevm", "fchain"]),
            ("/v1/chain/Z/rpc", "Z", "zvm", &["zkvm"]),
            ("/v1/chain/A/rpc", "A", "avm", &["aivm"]),
        ];

        for &(path, chain_letter, canonical, aliases) in cases {
            let status = post_rpc(&rpc, path, &format!("{canonical}.getStatus"), json!([]));
            assert_eq!(status["chain"], json!(chain_letter), "{canonical}.getStatus chain");
            assert_eq!(status["healthy"], json!(true), "{canonical}.getStatus healthy");
            assert_eq!(status["status"], json!("healthy"), "{canonical}.getStatus status");
            assert!(status["height"].is_u64(), "{canonical}.getStatus height");
            let tip = status["tip"].as_str().expect("status.tip");
            assert!(tip.starts_with("0x") && tip.len() == 66, "{canonical} tip={tip}");
            assert_eq!(status["tipHash"].as_str(), Some(tip));

            let height = post_rpc(&rpc, path, &format!("{canonical}.getHeight"), json!([]));
            assert_eq!(height["chain"], json!(chain_letter));
            assert_eq!(height["height"], status["height"]);
            assert_eq!(height["tip"], status["tip"]);
            assert_eq!(height["tipHash"], status["tipHash"]);

            let blk = post_rpc(
                &rpc,
                path,
                &format!("{canonical}.getBlockByHeight"),
                json!([0]),
            );
            assert_eq!(blk["chain"], json!(chain_letter));
            assert_eq!(blk["height"], json!(0));
            assert!(blk["hash"].is_string(), "{canonical}.getBlockByHeight hash");

            let blk_tip = post_rpc(&rpc, path, &format!("{canonical}.getBlock"), json!([]));
            assert_eq!(blk_tip["chain"], json!(chain_letter));
            assert!(blk_tip["hash"].is_string());

            // Health alias on canonical namespace
            let health = post_rpc(&rpc, path, &format!("{canonical}.getHealth"), json!([]));
            assert_eq!(health["chain"], json!(chain_letter));
            assert_eq!(health["healthy"], json!(true));
            assert_eq!(health["status"], json!("healthy"));

            // Every cross-node legacy alias produces identical core fields
            for &alias in aliases {
                let a_status = post_rpc(&rpc, path, &format!("{alias}.getStatus"), json!([]));
                assert_eq!(a_status["chain"], status["chain"], "{alias}.getStatus chain");
                assert_eq!(a_status["height"], status["height"], "{alias}.getStatus height");
                assert_eq!(a_status["tip"], status["tip"], "{alias}.getStatus tip");
                assert_eq!(a_status["status"], status["status"], "{alias}.getStatus status");

                let a_height = post_rpc(&rpc, path, &format!("{alias}.getHeight"), json!([]));
                assert_eq!(a_height["chain"], height["chain"], "{alias}.getHeight chain");
                assert_eq!(a_height["height"], height["height"], "{alias}.getHeight height");
                assert_eq!(a_height["tip"], height["tip"], "{alias}.getHeight tip");

                let a_blk = post_rpc(
                    &rpc,
                    path,
                    &format!("{alias}.getBlockByHeight"),
                    json!([0]),
                );
                assert_eq!(a_blk["chain"], json!(chain_letter));
                assert_eq!(a_blk["height"], json!(0));
            }
        }
    }

    #[test]
    fn chain_specific_cross_node_aliases_and_backwards_compatibility() {
        let rpc = build_native_rpc();

        // B-Chain: bvm.getInfo, bridge_getInfo, bridge.getInfo, bridge_health, bvm.estimateFee
        let b_info = post_rpc(&rpc, "/v1/chain/B/rpc", "bvm.getInfo", json!([]));
        let leg_info = post_rpc(&rpc, "/v1/chain/B/rpc", "bridge_getInfo", json!({}));
        let dot_info = post_rpc(&rpc, "/v1/chain/B/rpc", "bridge.getInfo", json!({}));
        assert_eq!(b_info, leg_info);
        assert_eq!(b_info, dot_info);

        let b_health = post_rpc(&rpc, "/v1/chain/B/rpc", "bridge_health", json!({}));
        assert_eq!(b_health["chain"], json!("B"));
        assert_eq!(b_health["healthy"], json!(true));

        let b_fee = post_rpc(
            &rpc,
            "/v1/chain/B/rpc",
            "bvm.estimateFee",
            json!({
                "sourceChain": "LUX_MAINNET",
                "destChain": "HANZO_MAINNET",
                "sourceAsset": "LUX",
                "destAsset": "LUX",
                "amount": "1000000"
            }),
        );
        let leg_fee = post_rpc(
            &rpc,
            "/v1/chain/B/rpc",
            "bridge_estimateFee",
            json!({
                "sourceChain": "LUX_MAINNET",
                "destChain": "HANZO_MAINNET",
                "sourceAsset": "LUX",
                "destAsset": "LUX",
                "amount": "1000000"
            }),
        );
        assert_eq!(b_fee, leg_fee);

        // M-Chain: threshold_getInfo, threshold_health, threshold_getParties, mpc_getStateRoot, mpc_listKeys
        let t_info = post_rpc(&rpc, "/v1/chain/M/rpc", "threshold_getInfo", json!({}));
        assert_eq!(t_info["chain"], json!("M"));
        assert_eq!(t_info["status"], json!("healthy"));

        let t_health = post_rpc(&rpc, "/v1/chain/M/rpc", "threshold_health", json!({}));
        assert_eq!(t_health["healthy"], json!(true));

        let t_parties = post_rpc(&rpc, "/v1/chain/M/rpc", "threshold_getParties", json!({}));
        assert_eq!(t_parties["chain"], json!("M"));
        assert!(t_parties["members"].is_array());
        assert_eq!(t_parties["parties"], t_parties["members"]);

        let m_root = post_rpc(&rpc, "/v1/chain/M/rpc", "mpc_getStateRoot", json!({}));
        assert_eq!(m_root["chain"], json!("M"));
        assert!(m_root["stateRoot"].as_str().is_some_and(|s| s.starts_with("0x")));

        let m_keys = post_rpc(&rpc, "/v1/chain/M/rpc", "mpc_listKeys", json!({}));
        assert_eq!(m_keys["chain"], json!("M"));
        assert!(m_keys["keySets"].is_array());
        assert_eq!(m_keys["keys"], m_keys["keySets"]);

        // T-Chain alias path routes cleanly too
        let t_path = post_rpc(&rpc, "/v1/chain/T/rpc", "mvm.getStatus", json!([]));
        assert_eq!(t_path["chain"], json!("M"));

        // F-Chain: fchain.health & fhevm.getStatus
        let f_health = post_rpc(&rpc, "/v1/chain/F/rpc", "fchain.health", json!({}));
        assert_eq!(f_health["chain"], json!("F"));
        assert_eq!(f_health["healthy"], json!(true));

        // Z-Chain: zkvm.getNoteRoot matches zvm.getNoteRoot
        let z_note = post_rpc(&rpc, "/v1/chain/Z/rpc", "zvm.getNoteRoot", json!([]));
        let zk_note = post_rpc(&rpc, "/v1/chain/Z/rpc", "zkvm.getNoteRoot", json!([]));
        assert_eq!(z_note, zk_note);
        assert_eq!(z_note["chain"], json!("Z"));

        // A-Chain: aivm.getModelRegistry matches avm.getModelRegistry
        let a_reg = post_rpc(&rpc, "/v1/chain/A/rpc", "avm.getModelRegistry", json!({}));
        let ai_reg = post_rpc(&rpc, "/v1/chain/A/rpc", "aivm.getModelRegistry", json!({}));
        assert_eq!(a_reg, ai_reg);
        assert_eq!(a_reg["chain"], json!("A"));
        assert_eq!(a_reg["count"], a_reg["total"]);
    }

    #[test]
    fn unknown_methods_still_return_jsonrpc_method_not_found() {
        let rpc = build_native_rpc();
        let req = serde_json::to_vec(&json!({
            "jsonrpc": "2.0",
            "id": 99,
            "method": "qvm.doesNotExist",
            "params": [],
        }))
        .unwrap();
        let resp = dispatch_http_with_native_compat(&rpc, "POST", "/v1/chain/Q/rpc", None, &req);
        let env: Value = serde_json::from_slice(&resp.body).unwrap();
        assert_eq!(env["error"]["code"], json!(-32601));
    }
}
