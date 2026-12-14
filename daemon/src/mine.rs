//! `/v1/node/mine`: this machine's registration as a Proof-of-AI miner.
//!
//! `PUT` registers the node on one network, `GET` reports what is registered,
//! `DELETE` withdraws it. The registration is one 0600 file under the data
//! directory, so it survives a restart and `hanzo mine status` reports the
//! truth. Registering does not by itself earn anything: AI is minted only from
//! an A-chain attestation of verified work (HIP-0001, HIP-1479), so the answer
//! carries `attested: false` until an attestation source is attached.
//!
//! `POST /v1/node/mine/work` hands one signed compute receipt of the registered
//! node to the attestor (`HANZOD_ATTESTOR_URL`), which verifies it, closes the
//! epoch and mints. The node only forwards: it checks the receipt belongs to
//! this registration, and the attestor decides what it is worth.

use serde_json::{json, Value};
use std::io::Write;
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
        match std::fs::read_to_string(&self.path).ok().and_then(|s| serde_json::from_str::<Value>(&s).ok()) {
            Some(mut v) => {
                v["active"] = json!(true);
                v["attested"] = json!(false);
                v
            }
            None => json!({ "active": false, "node_id": null, "network": null, "attested": false }),
        }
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
        let payout = match v.get("payout") {
            None | Some(Value::Null) => Value::Null,
            Some(Value::String(a)) if is_address(a) => json!(a.to_ascii_lowercase()),
            _ => return Err("payout must be a 0x-prefixed 20-byte address".into()),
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
            "payout": payout,
            "max_concurrency": max,
            "execution_classes": v.get("execution_classes").cloned().unwrap_or(Value::Null),
            "contribution_limits": v.get("contribution_limits").cloned().unwrap_or(Value::Null),
            "since": since,
        });
        self.write(&rec).map_err(|e| format!("cannot persist registration: {e}"))?;
        Ok(self.status())
    }

    /// Forward one signed receipt of this registered node to the attestor.
    /// `body` is {receipt, requests?, user?, paid_usd_micros?}; the provider is the
    /// registration's payout address and the user defaults to it.
    pub fn forward(&self, body: &[u8], attestor: &str) -> Result<Value, (u16, String)> {
        let reg = std::fs::read_to_string(&self.path)
            .ok()
            .and_then(|s| serde_json::from_str::<Value>(&s).ok())
            .ok_or((409, "this node is not registered to mine".to_string()))?;
        let payout = reg["payout"].as_str().ok_or((409, "register with a payout address to earn".to_string()))?.to_string();
        let mut v: Value = serde_json::from_slice(body).map_err(|e| (400, format!("invalid JSON: {e}")))?;
        let r = v.get("receipt").ok_or((400, "receipt is required".to_string()))?;
        if r["public_key_b64"] != reg["public_key"] || r["network"] != reg["network"] || r["node_id"] != reg["node_id"] {
            return Err((403, "receipt is not this registration's".into()));
        }
        let user = match v.get("user") {
            None | Some(Value::Null) => payout.clone(),
            Some(Value::String(a)) if is_address(a) => a.clone(),
            _ => return Err((400, "user must be a 0x-prefixed 20-byte address".into())),
        };
        v["user"] = json!(user);
        v["provider"] = json!(payout);
        let url = format!("{}/v1/poai/work", attestor.trim_end_matches('/'));
        match ureq::post(&url).timeout(std::time::Duration::from_secs(15)).send_json(v) {
            Ok(resp) => resp.into_json::<Value>().map_err(|e| (502, format!("attestor answered badly: {e}"))),
            Err(ureq::Error::Status(c, resp)) => Err((if c == 422 { 422 } else { 502 }, resp.into_string().unwrap_or_default().trim().to_string())),
            Err(e) => Err((502, format!("attestor unreachable: {e}"))),
        }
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

fn is_address(a: &str) -> bool {
    a.len() == 42 && a.starts_with("0x") && a[2..].chars().all(|c| c.is_ascii_hexdigit())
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

    #[test]
    fn forward_needs_a_registration_a_payout_and_the_nodes_own_receipt() {
        let (_d, m) = mine();
        let w = json!({ "receipt": { "node_id": "node-1", "public_key_b64": "AAAA", "network": "testnet" } }).to_string();
        assert_eq!(m.forward(w.as_bytes(), "http://127.0.0.1:1").unwrap_err().0, 409);
        m.register(&body("testnet")).unwrap();
        assert_eq!(m.forward(w.as_bytes(), "http://127.0.0.1:1").unwrap_err().0, 409, "no payout address");
        let reg = json!({ "node_id": "node-1", "public_key": "AAAA", "network": "testnet", "payout": format!("0x{}", "ab".repeat(20)) });
        m.register(reg.to_string().as_bytes()).unwrap();
        let other = json!({ "receipt": { "node_id": "node-2", "public_key_b64": "AAAA", "network": "testnet" } }).to_string();
        assert_eq!(m.forward(other.as_bytes(), "http://127.0.0.1:1").unwrap_err().0, 403);
        assert_eq!(m.forward(w.as_bytes(), "http://127.0.0.1:1").unwrap_err().0, 502, "attestor down is reported, not swallowed");
        assert!(m.register(json!({ "node_id": "n", "public_key": "k", "network": "testnet", "payout": "0x12" }).to_string().as_bytes()).is_err());
    }

    #[cfg(unix)]
    #[test]
    fn the_registration_file_is_private() {
        use std::os::unix::fs::PermissionsExt;
        let (_d, m) = mine();
        m.register(&body("testnet")).unwrap();
        assert_eq!(std::fs::metadata(&m.path).unwrap().permissions().mode() & 0o777, 0o600);
    }
}
