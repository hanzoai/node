// Copyright (C) 2026, Hanzo AI, Inc. All rights reserved.
// SPDX-License-Identifier: BSD-3-Clause-Eco

#![deny(warnings)]

//! Pure-Rust PoAI operator CLI (`poai-ctl`) for Hanzo Mainnet (`36963`) &
//! Testnet (`36962`).
//!
//! Subcommands:
//!   poai-ctl status --rpc <url>
//!   poai-ctl init-policy --committee <path> --network <mainnet|testnet> \
//!       --operator-address <0x...> --issuer-key <path> \
//!       [--replay-epochs <n>] [--wei-per-micro-usd <n>] --out <poai.json>
//!   poai-ctl emit-usage --issuer-key <path> --policy <poai.json> \
//!       --peers <url1,url2,...> --default-user <0x...> \
//!       [--network <mainnet|testnet>] [--floor-micro-usd <n>] \
//!       [--datastore-url <url> --datastore-user <user> --datastore-pass-file <path>]

use std::path::PathBuf;

use poai::evidence::{fixed, Policy};
use poai::issuer::{
    build_canonical_policy, format_policy_json, open_or_create_key, sync_once, Issuer, IssuerConfig,
};
use poai::node::Local;
use poai::state;
use serde_json::{json, Value};

const ONE_AI: u128 = 1_000_000_000_000_000_000;

fn main() {
    if let Err(e) = run(std::env::args().skip(1).collect()) {
        eprintln!("poai-ctl: {e}");
        std::process::exit(1);
    }
}

fn flag(args: &[String], name: &str) -> Option<String> {
    args.windows(2).find(|w| w[0] == name).map(|w| w[1].clone())
}

fn req_flag(args: &[String], name: &str) -> Result<String, String> {
    flag(args, name).ok_or_else(|| format!("missing required flag {name}"))
}

fn chain_id_of(network: &str) -> Result<u64, String> {
    match network {
        "mainnet" => Ok(36963),
        "testnet" => Ok(36962),
        other => Err(format!("unsupported network {other:?} (expected mainnet|testnet)")),
    }
}

fn rpc_json(url: &str, method: &str, params: Value) -> Result<Value, String> {
    let body = json!({ "jsonrpc": "2.0", "id": 1, "method": method, "params": params }).to_string();
    let ans: Value = ureq::post(url)
        .timeout(std::time::Duration::from_secs(15))
        .send_string(&body)
        .map_err(|e| e.to_string())?
        .into_string()
        .map_err(|e| e.to_string())
        .and_then(|s| serde_json::from_str(&s).map_err(|e| e.to_string()))?;
    match ans.get("error") {
        Some(e) if !e.is_null() => Err(e["message"].as_str().unwrap_or("rpc error").to_string()),
        _ => Ok(ans["result"].clone()),
    }
}

fn run(args: Vec<String>) -> Result<(), String> {
    let Some(cmd) = args.first().map(String::as_str) else {
        return Err("usage: poai-ctl <status|init-policy|emit-usage> [flags]".into());
    };
    let rest = &args[1..];
    match cmd {
        "status" => {
            let rpc = flag(rest, "--rpc")
                .unwrap_or_else(|| "http://127.0.0.1:19630/v1/chain/hanzo/rpc".into());
            let block_hex = rpc_json(&rpc, "eth_blockNumber", json!([]))?
                .as_str()
                .unwrap_or("0x0")
                .to_string();
            let height = u64::from_str_radix(block_hex.trim_start_matches("0x"), 16).unwrap_or(0);
            let local = Local(rpc.clone());
            let view = state::view(&local)?;
            let now = state::Chain::now(&local);
            let epoch_secs = view.params.era_seconds / u64::from(view.params.era_epochs);
            let current_epoch = now.saturating_sub(view.params.genesis_start) / epoch_secs;
            let info = rpc_json(&rpc, "poai_info", json!([])).ok();
            let out = json!({
                "rpc": rpc,
                "chain_id": view.active.chain_id,
                "height": height,
                "attesters": view.active.pin.attesters.len(),
                "threshold": view.active.pin.threshold,
                "genesis_start": view.params.genesis_start,
                "current_epoch": current_epoch,
                "anchor_gen": view.anchor_gen,
                "anchor_floor": view.anchor_floor,
                "anchor_era": view.anchor_era,
                "anchor_replay": view.anchor_replay,
                "poai_info": info,
            });
            println!(
                "{}",
                serde_json::to_string_pretty(&out).map_err(|e| e.to_string())?
            );
            Ok(())
        }
        "init-policy" => {
            let committee_path = PathBuf::from(req_flag(rest, "--committee")?);
            let network = flag(rest, "--network").unwrap_or_else(|| "mainnet".into());
            let chain_id = chain_id_of(&network)?;
            let operator = fixed::<20>(&req_flag(rest, "--operator-address")?)?;
            let issuer_key_path = PathBuf::from(req_flag(rest, "--issuer-key")?);
            let out_path = PathBuf::from(req_flag(rest, "--out")?);
            let replay_epochs: u32 = flag(rest, "--replay-epochs")
                .map(|s| s.parse().map_err(|_| "bad --replay-epochs".to_string()))
                .transpose()?
                .unwrap_or(1);
            // Default: $1 of billed compute (1,000,000 micro-USD) = 1 $AI fee coverage.
            let wei_per_micro_usd: u128 = flag(rest, "--wei-per-micro-usd")
                .map(|s| s.parse().map_err(|_| "bad --wei-per-micro-usd".to_string()))
                .transpose()?
                .unwrap_or(ONE_AI / 1_000_000);
            let committee_text = std::fs::read_to_string(&committee_path)
                .map_err(|e| format!("read {}: {e}", committee_path.display()))?;
            let issuer_key = open_or_create_key(&issuer_key_path)?;
            let issuer_pk_hex = hex::encode(issuer_key.public_key());
            let policy = build_canonical_policy(
                "hanzo",
                &network,
                chain_id,
                &committee_text,
                vec![issuer_pk_hex.clone()],
                1,
                wei_per_micro_usd,
                operator,
                replay_epochs,
            )?;
            let rendered = format_policy_json(&policy)?;
            if let Some(parent) = out_path.parent() {
                std::fs::create_dir_all(parent).map_err(|e| e.to_string())?;
            }
            std::fs::write(&out_path, rendered.as_bytes())
                .map_err(|e| format!("write {}: {e}", out_path.display()))?;
            println!(
                "{}",
                json!({
                    "written": out_path,
                    "network": format!("hanzo/{network}"),
                    "chain_id": chain_id,
                    "operators": policy.operators.len(),
                    "replay_epochs": replay_epochs,
                    "issuer_pubkey_prefix": &issuer_pk_hex[..24],
                })
            );
            Ok(())
        }
        "emit-usage" => {
            let network = flag(rest, "--network").unwrap_or_else(|| "mainnet".into());
            let chain_id = chain_id_of(&network)? as u32;
            let key_path = PathBuf::from(req_flag(rest, "--issuer-key")?);
            let policy_path = PathBuf::from(req_flag(rest, "--policy")?);
            let peers_raw = req_flag(rest, "--peers")?;
            let peers: Vec<String> = peers_raw
                .split(',')
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
                .collect();
            let default_user = req_flag(rest, "--default-user")?;
            let floor: u64 = flag(rest, "--floor-micro-usd")
                .map(|s| s.parse().map_err(|_| "bad --floor-micro-usd".to_string()))
                .transpose()?
                .unwrap_or(0);
            let policy: Policy = serde_json::from_slice(
                &std::fs::read(&policy_path).map_err(|e| e.to_string())?,
            )
            .map_err(|e| e.to_string())?;
            let key = open_or_create_key(&key_path)?;
            let issuer = Issuer::from_policy(key, 0, chain_id, &policy)?;
            let cfg = IssuerConfig {
                issuer_index: 0,
                default_user,
                metered_floor_micro_usd: floor,
                datastore_url: flag(rest, "--datastore-url"),
                datastore_user: flag(rest, "--datastore-user"),
                datastore_password_file: flag(rest, "--datastore-pass-file"),
                poll_secs: 30,
            };
            let (paired, errs) = sync_once(&issuer, &cfg, &peers)?;
            println!("{}", json!({ "paired": paired, "errors": errs }));
            Ok(())
        }
        other => Err(format!("unknown subcommand {other:?}")),
    }
}
