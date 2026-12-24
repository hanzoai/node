//! `/v1/node/mine`: this machine's registration as a Proof-of-AI miner.
//!
//! `PUT` registers the node on one network, `GET` reports what is registered,
//! `DELETE` withdraws it. The registration is one 0600 file under the data
//! directory, so it survives a restart and `hanzo mine status` reports the
//! truth. Registering does not by itself earn anything: AI is minted only from
//! an A-chain attestation of verified work (HIP-0001, HIP-1479), so the answer
//! carries `attested: false` until an attestation source is attached.

use crate::evo_chain::EVO_EPOCH_REGISTRY_MAINNET;
use crate::evo_mining::{
    EVO_EXPERT_DIFFS_ALLOWED, EVO_SUBSPACE_HIERARCHY, EVO_SUBSPACE_TENSOR_COUNT, MAX_ORTHO_LEAK_PPM,
};
use crate::si_at_home::POUI_SETTLEMENT_MAINNET_ADDRESS;
use crate::si_at_home_api::ReceiptLedgerEntry;
use serde_json::{json, Value};
use std::collections::HashSet;
use std::io::{BufRead, BufReader, Write};
use std::path::PathBuf;

const NETWORKS: [&str; 3] = ["mainnet", "testnet", "devnet"];
const MAX_CONCURRENCY: u64 = 1024;

pub struct Mine {
    path: PathBuf,
}

impl Mine {
    pub fn at(path: PathBuf) -> Mine {
        Mine { path }
    }

    pub fn local() -> Mine {
        Mine::at(crate::paths::data().join("mine.json"))
    }

    /// What is registered, or the idle answer.
    pub fn status(&self) -> Value {
        let (attested_receipts, total_earned_micro_units) = self.read_si_at_home_attestations();
        let attested = attested_receipts > 0;
        let evo_subspace = json!({
            "tensor_count": EVO_SUBSPACE_TENSOR_COUNT,
            "expert_diffs_allowed": EVO_EXPERT_DIFFS_ALLOWED,
            "max_ortho_leak_ppm": MAX_ORTHO_LEAK_PPM,
            "hierarchy": EVO_SUBSPACE_HIERARCHY,
        });
        match std::fs::read_to_string(&self.path)
            .ok()
            .and_then(|s| serde_json::from_str::<Value>(&s).ok())
        {
            Some(mut v) => {
                v["active"] = json!(true);
                v["attested"] = json!(attested);
                v["attested_receipts"] = json!(attested_receipts);
                v["total_earned_micro_units"] = json!(total_earned_micro_units);
                v["settlement_contract"] = json!(POUI_SETTLEMENT_MAINNET_ADDRESS);
                v["evo_epoch_registry"] = json!(EVO_EPOCH_REGISTRY_MAINNET);
                v["evo_subspace"] = evo_subspace;
                v
            }
            None => json!({
                "active": false,
                "node_id": null,
                "network": null,
                "attested": attested,
                "attested_receipts": attested_receipts,
                "total_earned_micro_units": total_earned_micro_units,
                "settlement_contract": POUI_SETTLEMENT_MAINNET_ADDRESS,
                "evo_epoch_registry": EVO_EPOCH_REGISTRY_MAINNET,
                "evo_subspace": evo_subspace,
            }),
        }
    }

    /// Scan persisted SI @ Home PoUI receipts alongside `<data>/si-at-home/receipts.jsonl`.
    fn read_si_at_home_attestations(&self) -> (u64, u64) {
        let Some(data_dir) = self.path.parent() else {
            return (0, 0);
        };
        let receipts_path = data_dir.join("si-at-home").join("receipts.jsonl");
        let Ok(file) = std::fs::File::open(receipts_path) else {
            return (0, 0);
        };
        let mut seen = HashSet::new();
        let mut attested_receipts = 0u64;
        let mut total_earned_micro_units = 0u64;
        for line in BufReader::new(file).lines().map_while(Result::ok) {
            let trimmed = line.trim();
            if trimmed.is_empty() {
                continue;
            }
            let Ok(entry) = serde_json::from_str::<ReceiptLedgerEntry>(trimmed) else {
                continue;
            };
            if !entry.receipt.verify_digest() || !entry.receipt.spot_check_passed {
                continue;
            }
            let earned = entry.receipt.compute_ai_coin_micro_units();
            if earned == 0 {
                continue;
            }
            if seen.insert(entry.receipt.receipt_digest) {
                attested_receipts = attested_receipts.saturating_add(1);
                total_earned_micro_units = total_earned_micro_units.saturating_add(earned);
            }
        }
        (attested_receipts, total_earned_micro_units)
    }

    /// Register from a request body. The caller has already authenticated.
    pub fn register(&self, body: &[u8]) -> Result<Value, String> {
        let v: Value = serde_json::from_slice(body).map_err(|e| format!("invalid JSON: {e}"))?;
        let node_id = v.get("node_id").and_then(Value::as_str).unwrap_or("");
        if node_id.is_empty()
            || node_id.len() > 128
            || !node_id.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))
        {
            return Err("node_id must be 1-128 characters of [A-Za-z0-9._-]".into());
        }
        let network = v.get("network").and_then(Value::as_str).unwrap_or("");
        if !NETWORKS.contains(&network) {
            return Err("network must be mainnet, testnet or devnet".into());
        }
        let public_key = v.get("public_key").and_then(Value::as_str).unwrap_or("");
        if public_key.is_empty() || public_key.len() > 8192 {
            return Err("public_key is required".into());
        }
        let max = match v.get("max_concurrency") {
            None | Some(Value::Null) => 1,
            Some(n) => n.as_u64().filter(|n| (1..=MAX_CONCURRENCY).contains(n)).ok_or("max_concurrency must be 1-1024")?,
        };
        let model = match v.get("model") {
            None | Some(Value::Null) => Value::Null,
            Some(Value::String(s)) if !s.is_empty() && s.len() <= 256 => json!(s),
            _ => return Err("model must be a non-empty string".into()),
        };
        let since = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        let rec = json!({
            "node_id": node_id,
            "network": network,
            "public_key": public_key,
            "model": model,
            "max_concurrency": max,
            "execution_classes": v.get("execution_classes").cloned().unwrap_or(Value::Null),
            "contribution_limits": v.get("contribution_limits").cloned().unwrap_or(Value::Null),
            "since": since,
        });
        self.write(&rec).map_err(|e| format!("cannot persist registration: {e}"))?;
        Ok(self.status())
    }

    /// Withdraw. Idempotent.
    pub fn withdraw(&self) -> Value {
        let _ = std::fs::remove_file(&self.path);
        self.status()
    }

    fn write(&self, rec: &Value) -> std::io::Result<()> {
        if let Some(dir) = self.path.parent() {
            std::fs::create_dir_all(dir)?;
        }
        let tmp = self.path.with_extension("tmp");
        let mut opts = std::fs::OpenOptions::new();
        opts.create(true).write(true).truncate(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        let mut f = opts.open(&tmp)?;
        f.write_all(rec.to_string().as_bytes())?;
        f.sync_all()?;
        std::fs::rename(tmp, &self.path)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn mine() -> (tempfile::TempDir, Mine) {
        let d = tempfile::tempdir().unwrap();
        let m = Mine::at(d.path().join("mine.json"));
        (d, m)
    }

    fn body(network: &str) -> Vec<u8> {
        json!({ "node_id": "node-1", "public_key": "AAAA", "network": network, "max_concurrency": 4 })
            .to_string()
            .into_bytes()
    }

    #[test]
    fn idle_until_registered_then_real_state() {
        let (_d, m) = mine();
        assert_eq!(m.status()["active"], json!(false));
        let s = m.register(&body("testnet")).unwrap();
        assert_eq!((s["active"].clone(), s["network"].clone(), s["node_id"].clone()), (json!(true), json!("testnet"), json!("node-1")));
        assert_eq!(s["max_concurrency"], json!(4));
        // a fresh handle on the same file sees it: it is persisted, not in memory
        let again = Mine::at(m.path.clone()).status();
        assert_eq!(again["node_id"], json!("node-1"));
    }

    #[test]
    fn registering_is_not_earning() {
        let (_d, m) = mine();
        assert_eq!(m.register(&body("devnet")).unwrap()["attested"], json!(false));
    }

    #[test]
    fn withdraw_is_idempotent() {
        let (_d, m) = mine();
        m.register(&body("mainnet")).unwrap();
        assert_eq!(m.withdraw()["active"], json!(false));
        assert_eq!(m.withdraw()["active"], json!(false));
    }

    #[test]
    fn refuses_what_it_cannot_honour() {
        let (_d, m) = mine();
        for bad in [
            json!({ "node_id": "n", "public_key": "k", "network": "stagenet" }),
            json!({ "node_id": "", "public_key": "k", "network": "testnet" }),
            json!({ "node_id": "a b", "public_key": "k", "network": "testnet" }),
            json!({ "node_id": "n", "network": "testnet" }),
            json!({ "node_id": "n", "public_key": "k", "network": "testnet", "max_concurrency": 0 }),
            json!({ "node_id": "n", "public_key": "k", "network": "testnet", "max_concurrency": 5000 }),
            json!({ "node_id": "n", "public_key": "k", "network": "testnet", "model": 7 }),
        ] {
            assert!(m.register(bad.to_string().as_bytes()).is_err(), "{bad}");
        }
        assert!(m.register(b"not json").is_err());
        assert_eq!(m.status()["active"], json!(false), "a refused registration leaves nothing behind");
    }

    #[cfg(unix)]
    #[test]
    fn the_registration_file_is_private() {
        use std::os::unix::fs::PermissionsExt;
        let (_d, m) = mine();
        m.register(&body("testnet")).unwrap();
        assert_eq!(std::fs::metadata(&m.path).unwrap().permissions().mode() & 0o777, 0o600);
    }

    #[test]
    fn status_reports_evo_subspace_settlement_and_persisted_si_at_home_receipts() {
        let (d, m) = mine();
        let idle = m.status();
        assert_eq!(idle["active"], json!(false));
        assert_eq!(idle["attested"], json!(false));
        assert_eq!(idle["attested_receipts"], json!(0));
        assert_eq!(idle["total_earned_micro_units"], json!(0));
        assert_eq!(
            idle["settlement_contract"],
            json!(POUI_SETTLEMENT_MAINNET_ADDRESS)
        );
        assert_eq!(
            idle["evo_epoch_registry"],
            json!(EVO_EPOCH_REGISTRY_MAINNET)
        );
        assert_eq!(idle["evo_subspace"]["tensor_count"], json!(57));
        assert_eq!(idle["evo_subspace"]["expert_diffs_allowed"], json!(0));
        assert_eq!(idle["evo_subspace"]["max_ortho_leak_ppm"], json!(10));
        assert_eq!(
            idle["evo_subspace"]["hierarchy"],
            json!("base+global+ortho(project)+ortho(user)")
        );

        m.register(&body("mainnet")).unwrap();
        let svc = crate::si_at_home_api::SiAtHomeService::open_default(d.path().to_path_buf());
        let res = svc
            .submit_receipt_direct(crate::si_at_home_api::DirectReceiptInput {
                node_id: "node-1".to_string(),
                wallet_address: "0x70997970c51812dc3a010c7d01b50e0d17dc79c8".to_string(),
                work_class: crate::si_at_home::WorkClass::NullspaceDeltaStep,
                model_sha256: [0x11; 32],
                input_digest: [0x22; 32],
                output_digest: [0x33; 32],
                verified_tokens: 57,
                verified_rollouts_passed: 1,
                spot_check_seed: [0x44; 32],
                spot_check_passed: true,
                pq_attestation_hash: [0x55; 32],
                expected_digest: [0u8; 32],
            })
            .unwrap();

        let live = m.status();
        assert_eq!(live["active"], json!(true));
        assert_eq!(live["attested"], json!(true));
        assert_eq!(live["attested_receipts"], json!(1));
        assert_eq!(live["total_earned_micro_units"], json!(res.reward_micro_units));
        assert_eq!(
            live["settlement_contract"],
            json!(POUI_SETTLEMENT_MAINNET_ADDRESS)
        );
        assert_eq!(
            live["evo_epoch_registry"],
            json!(EVO_EPOCH_REGISTRY_MAINNET)
        );
        assert_eq!(live["evo_subspace"]["tensor_count"], json!(57));
    }
}
