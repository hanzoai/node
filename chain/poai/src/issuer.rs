// Copyright (C) 2026, Hanzo AI, Inc. All rights reserved.
// SPDX-License-Identifier: BSD-3-Clause-Eco

//! Pure-Rust Cloud Compute Usage Issuer & Policy Builder for HIP-1479 PoAI.
//!
//! Closes the final link between real Hanzo Cloud compute usage
//! (`hanzo.cloud_usage` in Datastore + node-signed `Compute` statements from
//! `poai_unpaired`) and 4-of-5 ML-DSA-65 settlement on `hanzo/mainnet` (36963):
//!
//! - Holds a dedicated ML-DSA-65 issuer key (`0600` 32-byte seed) pinned in
//!   `poai.json` (`issuers`).
//! - Verifies each node-signed v3 `Compute` statement before signing a matching
//!   v3 `Usage` statement (`hanzo/receipt/usage/v3`), ensuring fail-closed
//!   binding of `(network, workload, node, model, input_tokens, output_tokens,
//!   epoch, user, provider, paid_micro_usd)`.
//! - Queries live Hanzo Cloud Datastore (`hanzo.cloud_usage`) in pure Rust over
//!   HTTP to attach real billed compute spend and deterministic user addresses.
//! - Deterministically builds canonical `poai.json` policies (including the
//!   124-byte `AnchorAttestation` for the chain's exact genesis supply and the
//!   fleet `committee.txt` operator payout map) so all 5 validators pin
//!   byte-identical policy files.

use std::collections::{BTreeMap, HashMap};
use std::fs::{File, OpenOptions};
use std::io::{Read, Write};
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use alloy_primitives::{keccak256, U256};
use lux_consensus::pq::PqSigningKey;
use lux_evm::poai::value::{self, AnchorAttestation};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

use crate::evidence::{bytes, fixed, Pair, Policy};
use crate::receipt::{self, Compute, Id, Usage};
use crate::ComputeStatement;

const DOMAIN_USER_ADDR: &[u8] = b"hanzo/poai/user/v1\0";
const DOMAIN_GENESIS_CLAIMS: &[u8] = b"hanzo/poai/genesis-replay-claims/v1\0";
const DOMAIN_GENESIS_ANCHOR: &[u8] = b"hanzo/poai/genesis-anchor/v1\0";

/// One billed compute row fetched from Hanzo Cloud Datastore (`hanzo.cloud_usage`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CloudUsageRow {
    pub id: String,
    #[serde(default)]
    pub timestamp: u64,
    #[serde(default)]
    pub organization: String,
    #[serde(default)]
    pub user_id: String,
    #[serde(default)]
    pub model: String,
    #[serde(default)]
    pub provider: String,
    #[serde(default)]
    pub prompt_tokens: u64,
    #[serde(default)]
    pub completion_tokens: u64,
    #[serde(default)]
    pub total_tokens: u64,
    #[serde(default)]
    pub cost_cents: u64,
    #[serde(default)]
    pub cost_nano: i64,
}

impl CloudUsageRow {
    /// Paid micro-USD derived strictly from billed `cost_nano` / `cost_cents`.
    /// When `floor_micro_usd > 0` and `total_tokens > 0`, applies the minimum
    /// metered credit floor for real verified inference billed via subscription
    /// or plan quota.
    pub fn paid_micro_usd(&self, floor_micro_usd: u64) -> u64 {
        let from_nano = if self.cost_nano > 0 {
            (self.cost_nano as u64) / 1_000
        } else {
            0
        };
        let from_cents = self.cost_cents.saturating_mul(10_000);
        let paid = from_nano.max(from_cents);
        if paid > 0 {
            paid
        } else if self.total_tokens > 0 {
            floor_micro_usd
        } else {
            0
        }
    }
}

/// Optional on-disk configuration (`<data>/<brand>/<network>/poai-issuer.json`)
/// enabling the embedded pure-Rust Cloud Usage Issuer loop inside `hanzod`.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct IssuerConfig {
    /// Issuer index in `poai.json`'s `issuers` array (default `0`).
    #[serde(default)]
    pub issuer_index: u16,
    /// Fallback user payout address when a compute workload is not matched to
    /// an individual Cloud user wallet (20-byte hex, non-zero).
    pub default_user: String,
    /// Minimum micro-USD credited per verified metered compute run when billed
    /// via a Cloud plan / zero-direct-cost quota (0 = strictly direct-billed).
    #[serde(default)]
    pub metered_floor_micro_usd: u64,
    /// Optional Hanzo Cloud Datastore HTTP URL (e.g. `http://10.43.54.48:8123`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub datastore_url: Option<String>,
    /// Optional Datastore HTTP username (e.g. `hanzo`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub datastore_user: Option<String>,
    /// Optional path to a `0600` file holding the Datastore HTTP password.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub datastore_password_file: Option<String>,
    /// Polling cadence in seconds (clamped to `10..=3600`, default `30`).
    #[serde(default = "default_poll_secs")]
    pub poll_secs: u64,
}

fn default_poll_secs() -> u64 {
    30
}

/// Holds the Cloud Usage Issuer's ML-DSA-65 signing key and policy parameters.
pub struct Issuer {
    key: PqSigningKey,
    issuer_index: u16,
    network: u32,
    operators: HashMap<Id, [u8; 20]>,
}

fn write_secret_file(path: &Path, data: &[u8]) -> Result<(), String> {
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent).map_err(|e| e.to_string())?;
    }
    let tmp = path.with_extension("tmp");
    let mut opts = OpenOptions::new();
    opts.create(true).write(true).truncate(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut opts, 0o600);
    let mut f = opts.open(&tmp).map_err(|e| e.to_string())?;
    f.write_all(data).map_err(|e| e.to_string())?;
    f.sync_all().map_err(|e| e.to_string())?;
    std::fs::rename(tmp, path).map_err(|e| e.to_string())
}

fn random_seed() -> Result<[u8; 32], String> {
    let mut seed = [0u8; 32];
    File::open("/dev/urandom")
        .and_then(|mut f| f.read_exact(&mut seed))
        .map_err(|e| format!("read /dev/urandom: {e}"))?;
    Ok(seed)
}

/// Open a 32-byte ML-DSA-65 seed at `path`, or create one with mode `0600`.
pub fn open_or_create_key(path: &Path) -> Result<PqSigningKey, String> {
    let seed: [u8; 32] = match std::fs::read(path) {
        Ok(raw) => raw
            .try_into()
            .map_err(|_| format!("{} is not a 32-byte ML-DSA-65 seed", path.display()))?,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            let seed = random_seed()?;
            write_secret_file(path, &seed)?;
            seed
        }
        Err(e) => return Err(format!("read {}: {e}", path.display())),
    };
    Ok(PqSigningKey::from_seed_bytes(&seed))
}

impl Issuer {
    pub fn new(
        key: PqSigningKey,
        issuer_index: u16,
        network: u32,
        operators: HashMap<Id, [u8; 20]>,
    ) -> Self {
        Self {
            key,
            issuer_index,
            network,
            operators,
        }
    }

    pub fn from_policy(
        key: PqSigningKey,
        issuer_index: u16,
        network: u32,
        policy: &Policy,
    ) -> Result<Self, String> {
        let trust = policy.trust()?;
        let pinned = trust
            .issuers
            .get(usize::from(issuer_index))
            .ok_or_else(|| format!("issuer_index {issuer_index} out of bounds"))?;
        if pinned.as_slice() != key.public_key() {
            return Err("issuer key does not match pinned public key in poai.json".into());
        }
        Ok(Self::new(key, issuer_index, network, trust.operators))
    }

    pub fn public_key_hex(&self) -> String {
        hex::encode(self.key.public_key())
    }

    /// Sign a canonical v3 `Usage` statement as a single-entry ML-DSA-65 cert set.
    pub fn sign_usage(&self, usage: &Usage) -> Result<Vec<u8>, String> {
        let body = usage.marshal();
        let sig = self
            .key
            .sign_ctx(&receipt::message(receipt::DOMAIN_USAGE, &body), &[])
            .map_err(|e| format!("sign usage: {e:?}"))?;
        let mut set = Vec::with_capacity(2 + sig.len());
        set.extend_from_slice(&self.issuer_index.to_be_bytes());
        set.extend_from_slice(&sig);
        Ok(set)
    }

    /// Verify a node-signed `ComputeStatement` and produce a complete, verified
    /// `Pair` by signing the matching v3 `Usage` statement.
    pub fn pair_compute(
        &self,
        stmt: &ComputeStatement,
        user: [u8; 20],
        paid_micro_usd: u64,
        issued_at: u64,
    ) -> Result<Pair, String> {
        if user == [0u8; 20] {
            return Err("user address must be non-zero".into());
        }
        if paid_micro_usd == 0 {
            return Err("paid_micro_usd must be non-zero".into());
        }
        let cb = bytes(&stmt.compute)?;
        let node_key = bytes(&stmt.node_key)?;
        let compute_sig = bytes(&stmt.compute_sig)?;
        receipt::open_set(
            receipt::DOMAIN_COMPUTE,
            &cb,
            &compute_sig,
            std::slice::from_ref(&node_key),
            1,
        )?;
        let c = Compute::unmarshal(&cb)?;
        if c.network != self.network {
            return Err(format!(
                "compute statement network {} != issuer network {}",
                c.network, self.network
            ));
        }
        if c.node != receipt::node_id(&node_key) {
            return Err("compute statement node does not match node_key".into());
        }
        let provider = *self
            .operators
            .get(&c.node)
            .ok_or_else(|| format!("unregistered operator node {}", hex::encode(c.node)))?;
        if c.model == [0u8; 32]
            || c.compute_ms == 0
            || (c.input_tokens == 0 && c.output_tokens == 0)
        {
            return Err("compute statement missing model, compute_ms, or tokens".into());
        }
        let usage = Usage {
            network: c.network,
            workload: c.workload,
            node: c.node,
            model: c.model,
            input_tokens: c.input_tokens,
            output_tokens: c.output_tokens,
            epoch: c.epoch,
            user,
            provider,
            paid_micro_usd,
            issued_at,
        };
        let ub = usage.marshal();
        let usage_sig = self.sign_usage(&usage)?;
        Ok(Pair {
            compute: stmt.compute.clone(),
            node_key: stmt.node_key.clone(),
            compute_sig: stmt.compute_sig.clone(),
            usage: hex::encode(&ub),
            usage_sig: hex::encode(&usage_sig),
        })
    }
}

/// Derive a deterministic non-zero EVM payout address for a Cloud org/user when
/// no explicit `0x` wallet address is bound.
pub fn deterministic_user_address(org: &str, user_id: &str) -> [u8; 20] {
    if let Ok(addr) = fixed::<20>(user_id.trim()) {
        if addr != [0u8; 20] {
            return addr;
        }
    }
    let mut pre = Vec::with_capacity(DOMAIN_USER_ADDR.len() + org.len() + 1 + user_id.len());
    pre.extend_from_slice(DOMAIN_USER_ADDR);
    pre.extend_from_slice(org.trim().as_bytes());
    pre.push(0);
    pre.extend_from_slice(user_id.trim().as_bytes());
    let hash = keccak256(&pre);
    let mut out = [0u8; 20];
    out.copy_from_slice(&hash.as_slice()[12..32]);
    if out == [0u8; 20] {
        out[19] = 1;
    }
    out
}

/// Build the canonical deterministic 124-byte `AnchorAttestation` for a Hanzo
/// network's genesis supply (`cumulative = genesis_supply(brand, network)`).
pub fn build_genesis_anchor(
    chain_id: u64,
    generation: u32,
    replay_epochs: u32,
    genesis_supply: U256,
) -> Result<AnchorAttestation, String> {
    if generation == 0 {
        return Err("anchor generation must be >= 1".into());
    }
    let max_room = value::replay_room(0, value::DAY_EPOCHS, replay_epochs);
    if genesis_supply > max_room {
        return Err(format!(
            "genesis supply {genesis_supply} exceeds replay room {max_room} for {replay_epochs} epochs"
        ));
    }
    let mut claims_pre = Vec::with_capacity(DOMAIN_GENESIS_CLAIMS.len() + 8 + 4 + 32);
    claims_pre.extend_from_slice(DOMAIN_GENESIS_CLAIMS);
    claims_pre.extend_from_slice(&chain_id.to_be_bytes());
    claims_pre.extend_from_slice(&replay_epochs.to_be_bytes());
    claims_pre.extend_from_slice(&genesis_supply.to_be_bytes::<32>());
    let claims_root = keccak256(&claims_pre).0;

    let mut anchor_pre = Vec::with_capacity(DOMAIN_GENESIS_ANCHOR.len() + 8 + 4 + 4 + 4 + 32 + 32);
    anchor_pre.extend_from_slice(DOMAIN_GENESIS_ANCHOR);
    anchor_pre.extend_from_slice(&chain_id.to_be_bytes());
    anchor_pre.extend_from_slice(&generation.to_be_bytes());
    anchor_pre.extend_from_slice(&0u32.to_be_bytes()); // era 0
    anchor_pre.extend_from_slice(&replay_epochs.to_be_bytes());
    anchor_pre.extend_from_slice(&claims_root);
    anchor_pre.extend_from_slice(&genesis_supply.to_be_bytes::<32>());
    let anchor_digest = keccak256(&anchor_pre).0;

    Ok(AnchorAttestation {
        chain_id,
        generation,
        anchor_digest,
        seq_floor: 1,
        era: 0,
        replay_epochs,
        claims_root,
        cumulative: genesis_supply,
    })
}

/// Parse `<brand>/<network>` lines from `committee.txt` and derive every
/// validator's receipt `node_id` (`SHA-256("hanzo/receipt/node/v3" || identity_pk)`).
pub fn committee_operator_node_ids(
    committee_text: &str,
    chain_key: &str,
) -> Result<Vec<Id>, String> {
    let mut out = Vec::new();
    for line in committee_text.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let parts: Vec<&str> = trimmed.split_whitespace().collect();
        if parts.len() < 2 || !parts[0].eq_ignore_ascii_case(chain_key) {
            continue;
        }
        let identity_pk = bytes(parts[1])?;
        if identity_pk.len() != lux_evm::poai::envelope::PK65 {
            return Err(format!(
                "committee identity key for {chain_key} has len {} (expected {})",
                identity_pk.len(),
                lux_evm::poai::envelope::PK65
            ));
        }
        out.push(receipt::node_id(&identity_pk));
    }
    if out.is_empty() {
        return Err(format!("no {chain_key} entries found in committee file"));
    }
    Ok(out)
}

/// Build a canonical, byte-deterministic `Policy` (`poai.json`) for
/// `<brand>/<network>` ready to deploy identically to all 5 validators.
#[allow(clippy::too_many_arguments)] // one argument per policy field
pub fn build_canonical_policy(
    brand: &str,
    network: &str,
    chain_id: u64,
    committee_text: &str,
    issuer_pubkeys_hex: Vec<String>,
    quorum: usize,
    wei_per_micro_usd: u128,
    operator_address: [u8; 20],
    replay_epochs: u32,
) -> Result<Policy, String> {
    if operator_address == [0u8; 20] {
        return Err("operator address must be non-zero".into());
    }
    let key = format!("{brand}/{network}");
    let node_ids = committee_operator_node_ids(committee_text, &key)?;
    let supply = crate::node::genesis_supply(brand, network)?;
    let anchor = build_genesis_anchor(chain_id, 1, replay_epochs, supply)?;
    let op_hex = format!("0x{}", hex::encode(operator_address));
    let mut operators = HashMap::with_capacity(node_ids.len());
    for id in node_ids {
        operators.insert(hex::encode(id), op_hex.clone());
    }
    let policy = Policy {
        issuers: issuer_pubkeys_hex,
        quorum,
        wei_per_micro_usd,
        operators,
        anchor: Some(hex::encode(anchor.marshal())),
    };
    // Validate fail-closed before returning.
    policy.trust()?;
    Ok(policy)
}

/// Serialize `Policy` deterministically (sorted operator keys) so every
/// validator receives byte-for-byte identical `poai.json`.
pub fn format_policy_json(policy: &Policy) -> Result<String, String> {
    let ops: BTreeMap<&String, &String> = policy.operators.iter().collect();
    let v = json!({
        "issuers": policy.issuers,
        "quorum": policy.quorum,
        "wei_per_micro_usd": policy.wei_per_micro_usd,
        "operators": ops,
        "anchor": policy.anchor,
    });
    serde_json::to_string_pretty(&v)
        .map(|s| format!("{s}\n"))
        .map_err(|e| e.to_string())
}

/// Query recent `hanzo.cloud_usage` rows from Hanzo Cloud Datastore over HTTP
/// (`FORMAT JSONEachRow`) in pure Rust.
pub fn fetch_cloud_usage(
    datastore_url: &str,
    user: &str,
    password: &str,
    since_unix: u64,
    limit: usize,
) -> Result<Vec<CloudUsageRow>, String> {
    let limit = limit.clamp(1, 1000);
    let query = format!(
        "SELECT id, toUnixTimestamp(timestamp) AS timestamp, organization, user_id, model, provider, \
         prompt_tokens, completion_tokens, total_tokens, cost_cents, cost_nano \
         FROM hanzo.cloud_usage \
         WHERE toUnixTimestamp(timestamp) >= {since_unix} AND total_tokens > 0 \
         ORDER BY timestamp DESC LIMIT {limit} FORMAT JSONEachRow"
    );
    let url = format!("{}/", datastore_url.trim_end_matches('/'));
    let auth = format!("Basic {}", base64_encode(format!("{user}:{password}").as_bytes()));
    let body = ureq::post(&url)
        .timeout(Duration::from_secs(10))
        .set("Authorization", &auth)
        .send_string(&query)
        .map_err(|e| format!("datastore query failed: {e}"))?
        .into_string()
        .map_err(|e| format!("datastore read failed: {e}"))?;
    let mut rows = Vec::new();
    for line in body.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let row: CloudUsageRow = serde_json::from_str(trimmed)
            .map_err(|e| format!("parse cloud_usage row: {e}"))?;
        rows.push(row);
    }
    Ok(rows)
}

fn rpc_call(url: &str, method: &str, params: Value) -> Result<Value, String> {
    let req = json!({ "jsonrpc": "2.0", "id": 1, "method": method, "params": params });
    let ans: Value = ureq::post(url)
        .timeout(Duration::from_secs(15))
        .send_string(&req.to_string())
        .map_err(|e| e.to_string())?
        .into_string()
        .map_err(|e| e.to_string())
        .and_then(|s| serde_json::from_str(&s).map_err(|e| e.to_string()))?;
    match ans.get("error") {
        Some(e) if !e.is_null() => Err(e["message"].as_str().unwrap_or("rpc error").to_string()),
        _ => Ok(ans["result"].clone()),
    }
}

/// Run one Cloud Usage Issuer pass across `peer_rpc_urls`:
/// 1. Pulls unpaired node-signed `ComputeStatement`s via `poai_unpaired`.
/// 2. Optionally queries Hanzo Cloud Datastore (`hanzo.cloud_usage`) to price
///    and attribute metered spend to the real user/org.
/// 3. Signs matching v3 `Usage` statements and broadcasts `poai_evidence` to
///    every reachable validator.
///
/// Returns `(paired_count, broadcast_errors)`.
pub fn sync_once(
    issuer: &Issuer,
    cfg: &IssuerConfig,
    peer_rpc_urls: &[String],
) -> Result<(usize, Vec<String>), String> {
    let default_user = fixed::<20>(&cfg.default_user)?;
    if default_user == [0u8; 20] {
        return Err("issuer config default_user must be non-zero".into());
    }
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs());

    // Fetch recent real Cloud Datastore usage rows when configured.
    let cloud_rows: Vec<CloudUsageRow> = match (
        cfg.datastore_url.as_deref(),
        cfg.datastore_user.as_deref(),
        cfg.datastore_password_file.as_deref(),
    ) {
        (Some(url), Some(user), Some(pass_file)) if !url.trim().is_empty() => {
            let pass = std::fs::read_to_string(pass_file)
                .map_err(|e| format!("read datastore password file: {e}"))?;
            let since = now.saturating_sub(7 * 86_400);
            fetch_cloud_usage(url, user, pass.trim(), since, 256).unwrap_or_default()
        }
        _ => Vec::new(),
    };

    let mut paired = 0usize;
    let mut errors = Vec::new();
    for source_url in peer_rpc_urls {
        let Ok(val) = rpc_call(source_url, "poai_unpaired", json!([{ "limit": 64 }])) else {
            continue;
        };
        let Ok(stmts) = serde_json::from_value::<Vec<ComputeStatement>>(val) else {
            continue;
        };
        for stmt in stmts {
            let Ok(cb) = bytes(&stmt.compute) else {
                continue;
            };
            let Ok(c) = Compute::unmarshal(&cb) else {
                continue;
            };
            // Match a real billed Cloud usage row by token counts + time proximity,
            // falling back to configured plan/subscription floor only if set.
            let matched = cloud_rows.iter().find(|r| {
                r.prompt_tokens == c.input_tokens
                    && r.completion_tokens == c.output_tokens
                    && r.timestamp.abs_diff(c.issued_at) <= 600
            });
            let (user, paid_micro_usd) = match matched {
                Some(row) => (
                    deterministic_user_address(&row.organization, &row.user_id),
                    row.paid_micro_usd(cfg.metered_floor_micro_usd),
                ),
                None => (default_user, cfg.metered_floor_micro_usd),
            };
            if paid_micro_usd == 0 {
                continue;
            }
            let pair = match issuer.pair_compute(&stmt, user, paid_micro_usd, now) {
                Ok(p) => p,
                Err(e) => {
                    errors.push(format!("pair {}: {e}", hex::encode(c.workload)));
                    continue;
                }
            };
            let payload = match serde_json::to_value(&pair) {
                Ok(v) => v,
                Err(e) => {
                    errors.push(e.to_string());
                    continue;
                }
            };
            let mut delivered = 0usize;
            for target_url in peer_rpc_urls {
                if rpc_call(target_url, "poai_evidence", json!([payload])).is_ok() {
                    delivered += 1;
                }
            }
            if delivered > 0 {
                paired += 1;
            }
        }
    }
    Ok((paired, errors))
}

/// Start the embedded Cloud Usage Issuer loop beside a running validator ONLY
/// when `<data>/<brand>/<network>/poai-issuer.key` and `poai-issuer.json` exist.
pub fn start(
    data: &Path,
    brand: &str,
    network: &str,
    chain_id: u32,
    peer_rpc_urls: Vec<String>,
    running: Arc<AtomicBool>,
) -> Result<bool, String> {
    let home = data.join(brand).join(network);
    let key_path = home.join("poai-issuer.key");
    let cfg_path = home.join("poai-issuer.json");
    let policy_path = home.join("poai.json");
    if !key_path.exists() || !cfg_path.exists() || !policy_path.exists() {
        return Ok(false);
    }
    let policy: Policy = serde_json::from_slice(
        &std::fs::read(&policy_path).map_err(|e| format!("{}: {e}", policy_path.display()))?,
    )
    .map_err(|e| format!("{}: {e}", policy_path.display()))?;
    let cfg: IssuerConfig = serde_json::from_slice(
        &std::fs::read(&cfg_path).map_err(|e| format!("{}: {e}", cfg_path.display()))?,
    )
    .map_err(|e| format!("{}: {e}", cfg_path.display()))?;
    let key = open_or_create_key(&key_path)?;
    let issuer = Issuer::from_policy(key, cfg.issuer_index, chain_id, &policy)?;
    let poll_secs = cfg.poll_secs.clamp(10, 3600);
    let label = format!("{brand}/{network}");
    std::thread::Builder::new()
        .name(format!("poai-issuer-{network}"))
        .stack_size(8 << 20)
        .spawn(move || {
            while running.load(Ordering::SeqCst) {
                match sync_once(&issuer, &cfg, &peer_rpc_urls) {
                    Ok((paired, errs)) => {
                        if paired > 0 {
                            eprintln!("poai-issuer {label}: paired {paired} compute receipt(s)");
                        }
                        if !errs.is_empty() {
                            eprintln!("poai-issuer {label}: {}", errs.join("; "));
                        }
                    }
                    Err(e) => eprintln!("poai-issuer {label}: {e}"),
                }
                for _ in 0..poll_secs {
                    if !running.load(Ordering::SeqCst) {
                        return;
                    }
                    std::thread::sleep(Duration::from_secs(1));
                }
            }
        })
        .map_err(|e| e.to_string())?;
    Ok(true)
}

fn base64_encode(input: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(input.len().div_ceil(3) * 4);
    for chunk in input.chunks(3) {
        let b0 = chunk[0] as u32;
        let b1 = if chunk.len() > 1 { chunk[1] as u32 } else { 0 };
        let b2 = if chunk.len() > 2 { chunk[2] as u32 } else { 0 };
        let n = (b0 << 16) | (b1 << 8) | b2;
        out.push(TABLE[((n >> 18) & 0x3f) as usize] as char);
        out.push(TABLE[((n >> 12) & 0x3f) as usize] as char);
        out.push(if chunk.len() > 1 {
            TABLE[((n >> 6) & 0x3f) as usize] as char
        } else {
            '='
        });
        out.push(if chunk.len() > 2 {
            TABLE[(n & 0x3f) as usize] as char
        } else {
            '='
        });
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use lux_node::Identity;
    use ml_dsa::Seed;

    #[test]
    fn base64_matches_rfc4648() {
        assert_eq!(base64_encode(b""), "");
        assert_eq!(base64_encode(b"f"), "Zg==");
        assert_eq!(base64_encode(b"fo"), "Zm8=");
        assert_eq!(base64_encode(b"foo"), "Zm9v");
        assert_eq!(base64_encode(b"hanzo:secret"), "aGFuem86c2VjcmV0");
    }

    #[test]
    fn genesis_anchor_for_hanzo_mainnet_is_deterministic_and_within_replay_room() {
        let supply = crate::node::genesis_supply("hanzo", "mainnet").unwrap();
        assert_eq!(supply, U256::from(81_314u128 * 1_000_000_000_000_000_000u128));
        let a = build_genesis_anchor(36963, 1, 1, supply).unwrap();
        let b = build_genesis_anchor(36963, 1, 1, supply).unwrap();
        assert_eq!(a, b);
        assert_eq!(a.chain_id, 36963);
        assert_eq!(a.generation, 1);
        assert_eq!(a.seq_floor, 1);
        assert_eq!(a.era, 0);
        assert_eq!(a.replay_epochs, 1);
        assert_eq!(a.cumulative, supply);
        assert_eq!(AnchorAttestation::unmarshal(&a.marshal()), Ok(a));
    }

    #[test]
    fn issuer_pairs_node_signed_compute_and_passes_policy_verify() {
        let id = Identity::from_seed(&Seed::from([0x11; 32]));
        let issuer_key = PqSigningKey::from_seed_bytes(&[0x22; 32]);
        let node_id = receipt::node_id(id.public());
        let provider = [0xaa; 20];
        let user = deterministic_user_address("hanzo", "usr_123");
        assert_ne!(user, [0u8; 20]);

        let policy = Policy {
            issuers: vec![hex::encode(issuer_key.public_key())],
            quorum: 1,
            wei_per_micro_usd: 1_000_000_000_000,
            operators: HashMap::from([(hex::encode(node_id), hex::encode(provider))]),
            anchor: None,
        };
        let trust = policy.trust().unwrap();
        let issuer = Issuer::from_policy(issuer_key, 0, 36963, &policy).unwrap();

        let compute = Compute {
            network: 36963,
            workload: [0x33; 32],
            node: node_id,
            model: [0x44; 32],
            input_tokens: 120,
            output_tokens: 64,
            compute_ms: 420,
            epoch: 95,
            issued_at: 1_798_000_000,
            nonce: [0x55; 16],
        };
        let cb = compute.marshal();
        let sig = id
            .sign(&receipt::message(receipt::DOMAIN_COMPUTE, &cb), &[])
            .unwrap();
        let mut cset = vec![0u8, 0];
        cset.extend_from_slice(&sig);
        let stmt = ComputeStatement {
            compute: hex::encode(&cb),
            node_key: hex::encode(id.public()),
            compute_sig: hex::encode(&cset),
        };

        let pair = issuer
            .pair_compute(&stmt, user, 1_000_000, 1_798_000_010)
            .unwrap();
        let work = trust.verify(&pair, 36963).unwrap();
        assert_eq!(work.epoch, 95);
        assert_eq!(work.user, user);
        assert_eq!(work.provider, provider);
        assert_eq!(work.paid_micro_usd, 1_000_000);
    }

    #[test]
    fn cloud_usage_row_pricing_respects_direct_cost_and_floor() {
        let billed = CloudUsageRow {
            id: "1".into(),
            timestamp: 100,
            organization: "hanzo".into(),
            user_id: "u1".into(),
            model: "zen7".into(),
            provider: "hanzo".into(),
            prompt_tokens: 10,
            completion_tokens: 20,
            total_tokens: 30,
            cost_cents: 5,
            cost_nano: 0,
        };
        assert_eq!(billed.paid_micro_usd(0), 50_000);

        let sub_only = CloudUsageRow {
            cost_cents: 0,
            cost_nano: 0,
            ..billed.clone()
        };
        assert_eq!(sub_only.paid_micro_usd(0), 0);
        assert_eq!(sub_only.paid_micro_usd(1_000_000), 1_000_000);
    }
}
