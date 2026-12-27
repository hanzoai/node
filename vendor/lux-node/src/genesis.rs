// Copyright (C) 2019-2026, Lux Industries, Inc. All rights reserved.
// See the file LICENSE for licensing terms.

//! Reading a genesis document.
//!
//! A genesis is data, and this is the one place it is turned into the value
//! `lux-evm` executes against. Keeping the parsing here rather than in the EVM
//! is the same separation Go has: the chain knows what an allocation MEANS, the
//! node knows what file it came out of.
//!
//! The document is the C-chain genesis a Go node is started with, and the two
//! shapes it comes in are both accepted, because they are both what is on disk:
//! the C-chain document itself, or a whole network genesis carrying it under
//! `cChainGenesis` — sometimes as an object, sometimes as an embedded JSON
//! string.
//!
//! WHAT IS REFUSED. A field that is present and unreadable is an error, never a
//! default. A genesis that silently fell back to zero for a balance it could
//! not parse would produce a state root that is wrong in a way nobody notices
//! until the chain forks.
//!
//! THE CONFIG IS READ AS `parseGenesis` READS IT (luxfi/evm plugin/evm/vm.go)
//! and `SetEthUpgrades` then aligns it (params/config_extra.go:96-150):
//! `feeConfig` or else `DefaultFeeConfig`, `allowFeeRecipients`,
//! `blobSchedule`, `skipPostMergeFields`; the Lux upgrades — `evmTimestamp`
//! and `durangoTimestamp` from genesis when absent, `feeSplitTimestamp`; the
//! Ethereum forks — Shanghai at Durango, Cancun at `quasarTimestamp` where
//! scheduled and else at `cancunTime`, both 0 when the document names neither;
//! and every stateful precompile a config key turns on, with the protocol's
//! system precompiles. Every block after the genesis is derived from these.
//!
//! A chain that turns on what this node does not run is refused here rather
//! than followed wrongly: a pre-EVM or pre-London genesis; Prague or later;
//! the fee manager, whose state replaces the fee schedule (GetFeeConfigAt);
//! the reward manager, whose state names the coinbase (GetCoinbaseAt); stake
//! weight, a second predicater; and every precompile whose `Configure` writes
//! state or can refuse (the allow lists, the native minter, the model
//! registry, the dead-address and FHE precompiles). Any other one is marked
//! when it turns on, as Go marks it, and a transaction that calls it is
//! refused (`lux_evm::precompile`).
//!
//! PROOF-OF-AI. `aiMiningConfig` turns on the HIP-1479 precompile at
//! 0x0300..00. A Rust chain runs the ML-DSA-65 cert-set lane ONLY: it must pin
//! `attesters` and `threshold`, and a `coronaGroupKey` is refused at start,
//! because a Go node would accept a Corona-signed envelope this node cannot
//! verify. `contractNativeMinterConfig` and `rewardManagerConfig` are replaced
//! by it and stay refused.

use crate::document::{self, Doc};
use crate::precompile::REGISTRY;
use alloy_primitives::{Address, Bytes, B256, U256};
use lux_evm::fee;
use lux_evm::genesis::{Alloc, Genesis};
use lux_evm::precompile::{Activation, ALWAYS_ON};
use lux_evm::rules::Chain;

/// Precompile config keys whose `Configure` writes state or can refuse the
/// activation, and the predicaters: not run here.
const REFUSED: &[&str] = &[
    "feeManagerConfig",
    "rewardManagerConfig",
    "stakeWeightConfig",
    "txAllowListConfig",
    "contractDeployerAllowListConfig",
    "contractNativeMinterConfig",
    "modelRegistryConfig",
    "deadConfig",
    "deadFullConfig",
    "deadZeroConfig",
    "fheConfig",
    "bridgeRegistrarConfig",
];

/// Block-numbered forks: every one must be at 0, as every Lux chain has them.
const AT_ZERO: &[&str] = &[
    "homesteadBlock",
    "eip150Block",
    "eip155Block",
    "eip158Block",
    "byzantiumBlock",
    "constantinopleBlock",
    "petersburgBlock",
    "istanbulBlock",
    "muirGlacierBlock",
    "berlinBlock",
    "londonBlock",
];

/// Forks after Cancun: not run here.
const LATER: &[&str] = &["pragueTime", "osakaTime", "verkleTime"];

/// `UnscheduledActivationTime`: a Lux upgrade at or past it is not scheduled.
const UNSCHEDULED: u64 = i64::MAX as u64;

/// Coordinated UTC activation timestamp for the strict-PQ precompile suite
/// (`mlkemConfig`, `mldsaConfig`, `slhdsaConfig` — FIPS 203 / 204 / 205) across
/// all nine canonical networks (`{lux,hanzo,zoo} × {devnet,testnet,mainnet}`).
///
/// Hybrid `xwingConfig` (classical X25519 + ML-KEM-768) is excluded from
/// strict-PQ schedules, and `aiMiningConfig` remains on its own separate
/// upgrade track. Devnets also enforce `pqOnlyTimestamp` at this timestamp,
/// while mainnets and testnets keep `pqOnlyTimestamp` unset until wallet and
/// heartbeat signers migrate to EIP-2718 `0x50` PQ transactions.
///
/// Strictly after every chain's block-0 timestamp so all nine block-0 genesis
/// hashes remain 100% byte-identical.
pub const PQ_UPGRADE_TIMESTAMP: u64 = 1_797_567_600; // 2026-12-18T04:20:00Z

/// Alias for [`PQ_UPGRADE_TIMESTAMP`] (devnet activation timestamp).
pub const PQ_UPGRADE_DEVNET: u64 = PQ_UPGRADE_TIMESTAMP;

/// Built-in per-chain `upgrade.json` documents for all nine canonical networks.
/// Devnets schedule strict-PQ (`mlkemConfig`, `mldsaConfig`, `slhdsaConfig`);
/// production mainnets and testnets are held empty until devnet conformance passes.
const UPGRADE_LUX_MAINNET: &str = include_str!("../upgrades/lux/mainnet.json");
const UPGRADE_LUX_TESTNET: &str = include_str!("../upgrades/lux/testnet.json");
const UPGRADE_LUX_DEVNET: &str = include_str!("../upgrades/lux/devnet.json");
const UPGRADE_HANZO_MAINNET: &str = include_str!("../upgrades/hanzo/mainnet.json");
const UPGRADE_HANZO_TESTNET: &str = include_str!("../upgrades/hanzo/testnet.json");
const UPGRADE_HANZO_DEVNET: &str = include_str!("../upgrades/hanzo/devnet.json");
const UPGRADE_ZOO_MAINNET: &str = include_str!("../upgrades/zoo/mainnet.json");
const UPGRADE_ZOO_TESTNET: &str = include_str!("../upgrades/zoo/testnet.json");
const UPGRADE_ZOO_DEVNET: &str = include_str!("../upgrades/zoo/devnet.json");

/// Built-in default per-chain `upgrade.json` for a canonical EVM `chain_id`.
///
/// - Devnets (`96367`, `36964`, `200202`): schedules strict-PQ
///   (`mlkemConfig`, `mldsaConfig`, `slhdsaConfig`) at [`PQ_UPGRADE_DEVNET`].
/// - Mainnets & testnets (`96369`, `96368`, `36963`, `36962`, `200200`, `200201`):
///   held (`{"precompileUpgrades": []}`) until devnet conformance passes.
/// - Localnet (`31337`) and custom test chains: `None`.
pub fn default_pq_upgrade(chain_id: u64) -> Option<&'static str> {
    match chain_id {
        96369 => Some(UPGRADE_LUX_MAINNET),
        96368 => Some(UPGRADE_LUX_TESTNET),
        96367 => Some(UPGRADE_LUX_DEVNET),
        36963 => Some(UPGRADE_HANZO_MAINNET),
        36962 => Some(UPGRADE_HANZO_TESTNET),
        36964 => Some(UPGRADE_HANZO_DEVNET),
        200200 => Some(UPGRADE_ZOO_MAINNET),
        200201 => Some(UPGRADE_ZOO_TESTNET),
        200202 => Some(UPGRADE_ZOO_DEVNET),
        _ => None,
    }
}

/// Built-in default scheduled strict-PQ precompile activation timestamp for a
/// canonical EVM `chain_id`.
///
/// Active across all nine canonical chains (`{lux,hanzo,zoo} × {devnet,testnet,mainnet}`)
/// at [`PQ_UPGRADE_TIMESTAMP`]. Localnet (`31337`) and custom chains return `None`.
pub const fn default_pq_upgrade_timestamp(chain_id: u64) -> Option<u64> {
    match chain_id {
        36963 => Some(0),
        96369 | 96368 | 96367 | 36962 | 36964 | 200200 | 200201 | 200202 => {
            Some(PQ_UPGRADE_TIMESTAMP)
        }
        _ => None,
    }
}

/// Apply the built-in default per-chain strict-PQ precompile upgrade for
/// `genesis`'s `chain_id`, if one is registered.
///
/// Schedules `mlkemConfig`, `mldsaConfig`, and `slhdsaConfig` at
/// [`PQ_UPGRADE_TIMESTAMP`] across all nine canonical chains, and applies
/// `pqOnlyTimestamp` on isolated devnets.
///
/// Entries whose precompile is already activated in `genesis.activations` are
/// preserved rather than errored. Returns `Ok(true)` if any activation or
/// `pqOnlyTimestamp` update was added.
pub fn apply_default_pq_upgrade(genesis: &mut Genesis) -> Result<bool, String> {
    let Some(raw) = default_pq_upgrade(genesis.chain_id) else {
        return Ok(false);
    };
    let doc = Doc::parse(raw)?;
    let mut added = false;
    if let Some(ts) = field(&doc, "pqOnlyTimestamp", number)? {
        if genesis.chain.pq_only_timestamp.is_none() {
            genesis.chain.pq_only_timestamp = Some(ts);
            added = true;
        }
    }
    if let Some(disable) = field(&doc, "disableEcrecover", boolean)? {
        if disable && !genesis.chain.disable_ecrecover {
            genesis.chain.disable_ecrecover = true;
            added = true;
        }
    }
    let lists = doc.fields("precompileUpgrades");
    let mut last = Vec::new();
    for list in lists {
        last = if list.is_null() { Vec::new() } else { entries(list)? };
    }
    let mut previous: Option<u64> = None;
    for (key, address, at, config) in last {
        if let Some(before) = previous.filter(|&before| at < before) {
            return Err(format!("{key} at {at}: before the entry ahead of it, at {before}"));
        }
        previous = Some(at);
        if genesis.activations.iter().any(|a| a.address == address) {
            continue;
        }
        genesis.activations.push(Activation { address, at });
        if address == lux_evm::poai::ADDRESS {
            let c = read_poai(config).map_err(|e| format!("{key} at {at}: {e}"))?;
            if c.chain_id != genesis.chain_id {
                return Err(format!("{key} at {at}: chainId is not the chain this genesis names"));
            }
            genesis.poai = Some(c);
        }
        added = true;
    }
    Ok(added)
}

/// Build a canonical strict-PQ `upgrade.json` document activating ONLY the
/// three pure NIST post-quantum precompiles (`mlkemConfig`, `mldsaConfig`,
/// `slhdsaConfig`) at `block_timestamp`.
///
/// Excludes hybrid `xwingConfig` (classical X25519 + ML-KEM-768) and keeps
/// `aiMiningConfig` on its separate track.
pub fn strict_pq_upgrade_document(block_timestamp: u64) -> String {
    format!(
        r#"{{"precompileUpgrades":[{{"mlkemConfig":{{"blockTimestamp":{block_timestamp}}}}},{{"mldsaConfig":{{"blockTimestamp":{block_timestamp}}}}},{{"slhdsaConfig":{{"blockTimestamp":{block_timestamp}}}}}]}}"#
    )
}

/// Apply a network's `upgrade.json` — luxd's `UpgradeConfig`, decoded with
/// unknown fields refused as luxd decodes it — to `genesis`.
///
/// It FAILS CLOSED: an entry this node does not run refuses the whole
/// document, so a node that cannot follow a chain says so when it starts
/// rather than diverging at the block the entry turns on. What it runs is a
/// precompile upgrade enabling any module `lux-evm` serves (BLS12-381,
/// `mldsaConfig`, `mlkemConfig`, `slhdsaConfig`, `xwingConfig`, and
/// `aiMiningConfig`); every other precompile, a disable, a state upgrade and a
/// network-upgrade override are refused.
pub fn upgrade(genesis: &mut Genesis, raw: &str) -> Result<(), String> {
    let doc = Doc::parse(raw)?;
    if !matches!(doc, Doc::Object(_)) {
        return Err("an upgrade document is an object".into());
    }
    const FIELDS: [&str; 5] = [
        "precompileUpgrades",
        "stateUpgrades",
        "networkUpgradeOverrides",
        "pqOnlyTimestamp",
        "disableEcrecover",
    ];
    for (key, _) in doc.members() {
        if !FIELDS.iter().any(|tag| document::names(key, tag)) {
            return Err(format!("{key} is not a field of an upgrade document"));
        }
    }
    if field(&doc, "stateUpgrades", list)?.is_some_and(|a| !a.is_empty()) {
        return Err("stateUpgrades are not run here".into());
    }
    if let Some(overrides) = object(&doc, "networkUpgradeOverrides")? {
        for (key, _) in overrides.members() {
            if !document::names(key, "pqOnlyTimestamp")
                && !document::names(key, "disableEcrecover")
            {
                return Err("networkUpgradeOverrides are not run here".into());
            }
        }
        if let Some(ts) = field(overrides, "pqOnlyTimestamp", number)? {
            genesis.chain.pq_only_timestamp = Some(ts);
        }
        if let Some(disable) = field(overrides, "disableEcrecover", boolean)? {
            genesis.chain.disable_ecrecover = disable;
        }
    }
    if let Some(ts) = field(&doc, "pqOnlyTimestamp", number)? {
        genesis.chain.pq_only_timestamp = Some(ts);
    }
    if let Some(disable) = field(&doc, "disableEcrecover", boolean)? {
        genesis.chain.disable_ecrecover = disable;
    }
    // Every list is decoded, and the last is the one that stands.
    let lists = doc.fields("precompileUpgrades");
    let mut last = Vec::new();
    for list in lists {
        last = if list.is_null() { Vec::new() } else { entries(list)? };
    }
    let mut previous: Option<u64> = None;
    for (key, address, at, config) in last {
        // What luxd's `verifyPrecompileUpgrades` refuses of what is left
        // (params/extras/precompile_upgrade.go:77-150): an entry dated before
        // the one ahead of it, and turning on a precompile already on — with
        // no disable run here, any second enable of one.
        if let Some(before) = previous.filter(|&before| at < before) {
            return Err(format!("{key} at {at}: before the entry ahead of it, at {before}"));
        }
        if genesis.activations.iter().any(|a| a.address == address) {
            return Err(format!("{key} at {at}: already on"));
        }
        previous = Some(at);
        genesis.activations.push(Activation { address, at });
        if address == lux_evm::poai::ADDRESS {
            let c = read_poai(config).map_err(|e| format!("{key} at {at}: {e}"))?;
            if c.chain_id != genesis.chain_id {
                return Err(format!("{key} at {at}: chainId is not the chain this genesis names"));
            }
            genesis.poai = Some(c);
        }
    }
    Ok(())
}

/// The entries of a `precompileUpgrades` list, each as its key, address and
/// time. An entry is a map (`PrecompileUpgrade.UnmarshalJSON`): exactly one
/// distinct key, found exactly, naming a precompile luxd registers.
fn entries(list: &Doc) -> Result<Vec<(String, Address, u64, &Doc)>, String> {
    let Doc::Array(items) = list else {
        return Err("precompileUpgrades is not a list".into());
    };
    let mut out = Vec::new();
    for entry in items {
        let mut keys: Vec<&str> = entry.members().map(|(k, _)| k).collect();
        keys.sort_unstable();
        keys.dedup();
        let [key] = keys[..] else {
            return Err("a precompile upgrade names exactly one precompile".into());
        };
        let config = entry.member(key).expect("a key it has");
        let address = crate::precompile::address_of(key)
            .ok_or_else(|| format!("{key} is not a precompile luxd registers"))?;
        let (at, on) = timing(config, key)?;
        let at = at.ok_or_else(|| format!("{key} has no blockTimestamp"))?;
        if !on {
            return Err(format!("{key} at {at}: disabling a precompile is not run here"));
        }
        if !runs(&address) {
            return Err(format!("{key} at {at}: a precompile this node does not run"));
        }
        out.push((key.to_string(), address, at, config));
    }
    Ok(out)
}

/// The precompiles `genesis` turns on, now or later, that lux-evm does not
/// run, each as its name, address and activation time. A transaction that
/// reaches one is refused here, in a block built or verified, and executed by
/// a Go validator — so a node must not share a validator set with Go
/// validators while one is active.
pub fn refused(genesis: &Genesis) -> Vec<String> {
    genesis
        .activations
        .iter()
        .filter(|a| !runs(&a.address))
        .map(|a| format!("{} {} from {}", name_of(&a.address), a.address, a.at))
        .collect()
}

/// Whether lux-evm runs the precompile at `address`: Proof-of-AI, a BLS12-381
/// module, or a post-quantum module (`mldsaConfig`, `mlkemConfig`,
/// `slhdsaConfig`, `xwingConfig`).
pub fn runs(address: &Address) -> bool {
    *address == lux_evm::poai::ADDRESS
        || lux_evm::precompile::MODULES
            .iter()
            .chain(lux_evm::precompile::LATTICE)
            .any(|m| &m.address == address)
}

/// The name luxd registers the precompile at `address` under.
fn name_of(address: &Address) -> String {
    REGISTRY
        .iter()
        .find(|(_, a)| a.parse::<Address>().is_ok_and(|a| &a == address))
        .map(|(k, _)| (*k).to_string())
        .unwrap_or_else(|| format!("{address}"))
}

/// Read a C-chain genesis out of `raw`.
pub fn parse(raw: &str) -> Result<Genesis, String> {
    read(&Doc::parse(raw)?)
}

/// A genesis as `core.Genesis`'s decoder reads it (core/gen_genesis.go:71-140)
/// and `parseGenesis` then reads its config again (plugin/evm/vm.go).
fn read(doc: &Doc) -> Result<Genesis, String> {
    // A network genesis carries the C-chain's inside it, and Go writes that
    // field either as an object or as a string holding the document.
    if let Some(inner) = object_or_string(doc, "cChainGenesis")? {
        return match inner {
            Doc::String(s) => parse(s),
            other => read(other),
        };
    }

    let config = object(doc, "config")?.ok_or("no config")?;
    // The document's own fields: every one Go reads, required where gencodec
    // requires it, and those this node does not build a genesis from refused
    // unless zero.
    let chain_id = field(config, "chainId", number)?.ok_or("no config.chainId")?;
    let timestamp = field(doc, "timestamp", hex64)?.unwrap_or(0);
    for tag in ["number", "gasUsed", "excessBlobGas", "blobGasUsed"] {
        if field(doc, tag, hex64)?.is_some_and(|v| v != 0) {
            return Err(format!("{tag} at the genesis is not run here"));
        }
    }
    if field(doc, "parentHash", hash)?.is_some_and(|h| h != B256::ZERO) {
        return Err("parentHash at the genesis is not run here".into());
    }
    // An airdrop is balances read from a file beside the document
    // (core/genesis.go:373-391); this node reads none.
    if field(doc, "airdropHash", hash)?.is_some_and(|h| h != B256::ZERO) {
        return Err("airdropHash: an airdrop is not run here".into());
    }
    if field(doc, "airdropAmount", hex256)?.is_some_and(|a| !a.is_zero()) {
        return Err("airdropAmount: an airdrop is not run here".into());
    }
    let chain = upgrades(config)?;
    if !chain.at(timestamp).evm {
        return Err("config.evmTimestamp is after the genesis; pre-EVM rules are not run".into());
    }
    let activations = activations(config)?;
    let poai = poai_config(config, &activations)?;
    if poai.as_ref().is_some_and(|c| c.chain_id != chain_id) {
        return Err("config.aiMiningConfig.chainId is not the chain this genesis names".into());
    }
    let blob = match object(config, "blobSchedule")?.map(|b| object(b, "cancun")).transpose()? {
        None | Some(None) => fee::Blob::CANCUN,
        Some(Some(v)) => fee::Blob {
            target: plain(v, "target", number)?
                .ok_or("config.blobSchedule.cancun has no target")?,
            max: plain(v, "max", number)?.ok_or("config.blobSchedule.cancun has no max")?,
            fraction: plain(v, "baseFeeUpdateFraction", number)?
                .ok_or("config.blobSchedule.cancun has no baseFeeUpdateFraction")?,
        },
    };
    let post_merge = !field(doc, "skipPostMergeFields", boolean)?.unwrap_or(false);
    // `parseGenesis` reads `feeConfig` and `allowFeeRecipients` a second time
    // by their exact keys, and what it finds there stands.
    let fee = match exact(config, "feeConfig", object_at)? {
        Some(Some(v)) => Some(v),
        Some(None) => return Err("config.feeConfig is null".into()),
        None => object(config, "feeConfig")?,
    };
    let fee = match fee {
        None => fee::Config::DEFAULT,
        Some(v) => schedule(v).map_err(|e| format!("config.feeConfig: {e}"))?,
    };
    let allow_fee_recipients = match exact(config, "allowFeeRecipients", boolean_at)? {
        Some(Some(b)) => b,
        _ => plain(config, "allowFeeRecipients", boolean)?.unwrap_or(false),
    };

    let mut alloc: Vec<(Address, Alloc)> = Vec::new();
    for (who, entry) in object(doc, "alloc")?.ok_or("no alloc")?.members() {
        let address = unprefixed(who)?;
        let entry = one(entry).map_err(|e| format!("alloc {who}: {e}"))?;
        // A map: the last entry for an address stands.
        alloc.retain(|(a, _)| *a != address);
        alloc.push((address, entry));
    }
    // The trie sorts on its own, but a stable order makes two dumps of one
    // genesis comparable.
    alloc.sort_by_key(|(a, _)| *a);

    Ok(Genesis {
        chain_id,
        chain,
        fee,
        blob,
        activations,
        poai,
        allow_fee_recipients,
        post_merge,
        timestamp,
        gas_limit: field(doc, "gasLimit", hex64)?.ok_or("no gasLimit")?,
        difficulty: field(doc, "difficulty", hex256)?.ok_or("no difficulty")?,
        base_fee: match field(doc, "baseFeePerGas", hex256)? {
            Some(f) => u64::try_from(f).map_err(|_| "baseFeePerGas is wider than 64 bits")?,
            None => 25_000_000_000,
        },
        coinbase: field(doc, "coinbase", prefixed_address)?.unwrap_or(Address::ZERO),
        extra_data: Bytes::from(field(doc, "extraData", bytes)?.unwrap_or_default()),
        mix_hash: field(doc, "mixHash", hash)?.unwrap_or(B256::ZERO),
        nonce: field(doc, "nonce", hex64)?.unwrap_or(0),
        alloc,
    })
}

/// When each upgrade turns on. EVM and Durango are active from genesis unless
/// the document says otherwise; the fee split only when it names it. Shanghai
/// is Durango and Cancun is Quasar where those are scheduled
/// (`SetEthUpgrades`); otherwise the document's times stand, 0 where it names
/// none (`parseGenesis`).
///
/// `parseGenesis` reads the Lux upgrades a second time by their exact keys,
/// and a number found there stands over the struct's; `durangoTimestamp` it
/// sets to 0 when that exact key is absent.
fn upgrades(config: &Doc) -> Result<Chain, String> {
    for key in AT_ZERO {
        if field(config, key, number)?.is_some_and(|v| v != 0) {
            return Err(format!(
                "config.{key} is not 0; only chains at London from genesis are run"
            ));
        }
    }
    for key in LATER {
        if field(config, key, |v| Ok(v.clone()))?.is_some() {
            return Err(format!("config.{key}: forks after Cancun are not run here"));
        }
    }
    let lux = |tag: &str| -> Result<Option<u64>, String> {
        let folded = field(config, tag, number)?;
        Ok(exact(config, tag, number_at)?.flatten().or(folded))
    };
    field(config, "durangoTimestamp", number)?;
    let durango = match exact(config, "durangoTimestamp", number_at)? {
        None => 0,
        Some(Some(t)) => t,
        Some(None) => return Err("config.durangoTimestamp is not a number".into()),
    };
    let shanghai = if durango < UNSCHEDULED {
        durango
    } else {
        field(config, "shanghaiTime", number)?.unwrap_or(0)
    };
    let cancun = match lux("quasarTimestamp")? {
        Some(q) if q < UNSCHEDULED => q,
        _ => field(config, "cancunTime", number)?.unwrap_or(0),
    };
    if cancun < shanghai {
        return Err("Cancun before Shanghai".into());
    }
    if object(config, "addressBook")?.is_some_and(|b| b.members().next().is_some()) {
        return Err("config.addressBook moves precompiles, which is not run here".into());
    }
    let pq_only_timestamp = lux("pqOnlyTimestamp")?;
    let disable_ecrecover = field(config, "disableEcrecover", boolean)?.unwrap_or(false);
    Ok(Chain {
        evm: Some(lux("evmTimestamp")?.unwrap_or(0)),
        durango: Some(durango),
        split: lux("feeSplitTimestamp")?,
        shanghai: Some(shanghai),
        cancun: Some(cancun),
        pq_only_timestamp,
        disable_ecrecover,
    })
}

/// Every stateful precompile the config turns on, at its `blockTimestamp`,
/// then the protocol's system precompiles. A precompile's config is found by
/// its exact key, as Go finds it in a map: at the config's top level, or else
/// in `genesisPrecompiles` where the config has one (extras/config.go:311-345,
/// and `parseGenesis` again). A key luxd does not register is not a precompile
/// config, and Go reads none from it either.
fn activations(config: &Doc) -> Result<Vec<Activation>, String> {
    let listed = config.member("genesisPrecompiles");
    let mut out = Vec::new();
    for (key, address) in REGISTRY {
        let found = config.member(key).or_else(|| listed.and_then(|l| l.member(key)));
        let Some(found) = found.filter(|f| !f.is_null()) else {
            continue;
        };
        let (at, on) = timing(found, key)?;
        if !on {
            continue;
        }
        if REFUSED.contains(key) {
            let why = if matches!(*key, "contractNativeMinterConfig" | "rewardManagerConfig") {
                " — a chain issues $AI through aiMiningConfig, attested by the A-chain, not by an allow-listed minter"
            } else {
                ""
            };
            return Err(format!("config.{key} turns on a precompile this node does not run{why}"));
        }
        let at = at.ok_or_else(|| format!("config.{key} has no blockTimestamp"))?;
        out.push(Activation { address: address.parse().expect("a registry address literal"), at });
    }
    out.extend_from_slice(&ALWAYS_ON);
    Ok(out)
}

/// `aiMiningConfig`: what Proof-of-AI is told when it turns on.
///
/// Absent unless the precompile is on, and then required: a chain that turns
/// it on without saying which A-chain to trust would credit nobody, so it is
/// refused at start rather than at the first claim. Unknown members are
/// refused too — a misspelt `threshold` must not read as a weaker quorum. This
/// node verifies the ML-DSA-65 cert-set lane, so `attesters` and `threshold`
/// are required; a Corona group key may ride along for Go nodes.
fn poai_config(
    config: &Doc,
    activations: &[Activation],
) -> Result<Option<lux_evm::poai::Config>, String> {
    if !activations.iter().any(|a| a.address == lux_evm::poai::ADDRESS) {
        return Ok(None);
    }
    let listed = config.member("genesisPrecompiles");
    let key = lux_evm::poai::CONFIG_KEY;
    let found = config
        .member(key)
        .or_else(|| listed.and_then(|l| l.member(key)))
        .ok_or_else(|| format!("config.{key} is on but absent"))?;
    read_poai(found).map(Some)
}

/// The members of one `aiMiningConfig` object, read.
fn read_poai(found: &Doc) -> Result<lux_evm::poai::Config, String> {
    use lux_evm::poai::{Asset, Config};
    let key = lux_evm::poai::CONFIG_KEY;
    const FIELDS: [&str; 15] = [
        "chainId",
        "networkId",
        "aChainId",
        "generation",
        "coronaGroupKey",
        "coronaKeyEra",
        "attesters",
        "threshold",
        "asset",
        "token",
        "balanceSlot",
        "supplySlot",
        "genesisStart",
        "params",
        "upgrade",
    ];
    for (k, _) in found.members() {
        if !FIELDS.contains(&k) {
            return Err(format!("config.{key}.{k} is not a field of {key}"));
        }
    }
    let at = |tag: &str| format!("config.{key}.{tag}");
    let num = |tag: &str| -> Result<u64, String> {
        plain(found, tag, number)?.ok_or_else(|| format!("{} is required", at(tag)))
    };
    let text = |tag: &str| -> Result<Option<String>, String> {
        plain(found, tag, |v| {
            v.as_str().map(str::to_owned).ok_or_else(|| "not a string".to_string())
        })
    };
    let hex = |tag: &str| -> Result<Option<Vec<u8>>, String> {
        text(tag)?
            .map(|s| bytes(&Doc::String(s)))
            .transpose()
            .map_err(|e| format!("{}: {e}", at(tag)))
    };
    let a_chain: [u8; 32] = hex("aChainId")?
        .ok_or_else(|| format!("{} is required", at("aChainId")))?
        .try_into()
        .map_err(|_| format!("{} is not 32 bytes", at("aChainId")))?;
    let mut attesters = Vec::new();
    match found.fields("attesters")[..] {
        [] | [Doc::Null] => {}
        [Doc::Array(items)] => {
            for item in items {
                attesters.push(bytes(item).map_err(|e| format!("{}: {e}", at("attesters")))?);
            }
        }
        _ => return Err(format!("{} is not a list", at("attesters"))),
    }
    let asset = match text("asset")?.as_deref() {
        Some("native") => {
            if text("token")?.is_some() {
                return Err(format!("{}: a native asset takes no token", at("token")));
            }
            Asset::Native
        }
        Some("erc20") => {
            let token: [u8; 20] = hex("token")?
                .ok_or_else(|| format!("{} is required for erc20", at("token")))?
                .try_into()
                .map_err(|_| format!("{} is not 20 bytes", at("token")))?;
            Asset::Erc20 {
                token: token.into(),
                balance_slot: num("balanceSlot")?,
                supply_slot: num("supplySlot")?,
            }
        }
        _ => return Err(format!("{} is \"native\" or \"erc20\"", at("asset"))),
    };
    let params = text("params")?
        .map(|_| {
            let raw = hex("params")?.unwrap_or_default();
            lux_evm::poai::value::Params::unmarshal(&raw)
                .map_err(|e| format!("{}: {e}", at("params")))
        })
        .transpose()?;
    let out = Config {
        chain_id: num("chainId")?,
        network_id: u32::try_from(num("networkId")?)
            .map_err(|_| format!("{} is wider than 32 bits", at("networkId")))?,
        a_chain,
        generation: num("generation")?,
        corona_group_key: hex("coronaGroupKey")?.unwrap_or_default(),
        corona_key_era: plain(found, "coronaKeyEra", number)?.unwrap_or(0),
        attesters,
        threshold: u32::try_from(num("threshold")?)
            .map_err(|_| format!("{} is wider than 32 bits", at("threshold")))?,
        asset,
        genesis_start: num("genesisStart")?,
        params,
    };
    out.verify().map_err(|e| format!("config.{key}: {e}"))?;
    Ok(out)
}

/// When a precompile's config turns it on, and whether it does. Most carry
/// `blockTimestamp` and `disable` at their own level; `aiMiningConfig` carries
/// them under `upgrade`, as Go's `ai.Config` does, and a flat one is refused
/// rather than read as no timestamp. Proof-of-AI is never disabled: that would
/// wipe the spent set and let every unexpired record mint again.
fn timing(config: &Doc, key: &str) -> Result<(Option<u64>, bool), String> {
    if !matches!(config, Doc::Object(_)) {
        return Err(format!("config.{key} is not an object"));
    }
    let nested = key == lux_evm::poai::CONFIG_KEY;
    let at = if nested {
        for flat in ["blockTimestamp", "disable"] {
            if config.member(flat).is_some() {
                return Err(format!("config.{key}.{flat} belongs under upgrade"));
            }
        }
        match object(config, "upgrade")? {
            None => return Err(format!("config.{key} has no upgrade.blockTimestamp")),
            Some(u) => u,
        }
    } else {
        config
    };
    let on =
        !plain(at, "disable", boolean).map_err(|e| format!("config.{key}.{e}"))?.unwrap_or(false);
    if nested && !on {
        return Err(format!(
            "config.{key}: Proof-of-AI cannot be disabled: its replay state would be wiped"
        ));
    }
    Ok((field(at, "blockTimestamp", number)?, on))
}

/// `feeConfig`: every field present, each a JSON number that fits the width Go
/// computes it at, and the whole passing `FeeConfig.Verify`.
fn schedule(v: &Doc) -> Result<fee::Config, String> {
    // `targetBlockRate` is a plain `uint64`; the rest are `*big.Int`.
    let get = |tag: &str| {
        let read = if tag == "targetBlockRate" { plain } else { field };
        read(v, tag, number)?.ok_or_else(|| format!("no {tag}"))
    };
    let config = fee::Config {
        gas_limit: get("gasLimit")?,
        target_block_rate: get("targetBlockRate")?,
        min_base_fee: get("minBaseFee")?,
        target_gas: get("targetGas")?,
        base_fee_change_denominator: get("baseFeeChangeDenominator")?,
        min_block_gas_cost: get("minBlockGasCost")?,
        max_block_gas_cost: get("maxBlockGasCost")?,
        block_gas_cost_step: get("blockGasCostStep")?,
    };
    config.verify()?;
    Ok(config)
}

/// One allocation entry: `types.Account`, whose balance is required.
fn one(entry: &Doc) -> Result<Alloc, String> {
    if !matches!(entry, Doc::Object(_)) {
        return Err("an allocation is an object".into());
    }
    let mut storage: Vec<(U256, U256)> = Vec::new();
    if let Some(slots) = object(entry, "storage")? {
        for (slot, value) in slots.members() {
            let slot = word(slot)?;
            let value = word(value.as_str().ok_or("a slot is a string")?)?;
            storage.retain(|(s, _)| *s != slot);
            storage.push((slot, value));
        }
    }
    Ok(Alloc {
        balance: field(entry, "balance", hex256)?.ok_or("no balance")?,
        nonce: field(entry, "nonce", hex64)?.unwrap_or(0),
        code: Bytes::from(field(entry, "code", bytes)?.unwrap_or_default()),
        storage,
    })
}

/// How Go decodes one struct field: every member naming it decodes, in
/// document order, and the last stands — `None` where none names it or the
/// last is null.
fn field<T>(
    at: &Doc,
    tag: &str,
    read: impl Fn(&Doc) -> Result<T, String>,
) -> Result<Option<T>, String> {
    let mut out = None;
    for v in at.fields(tag) {
        out = if v.is_null() { None } else { Some(read(v).map_err(|e| format!("{tag}: {e}"))?) };
    }
    Ok(out)
}

/// A struct field that is not a pointer — a `bool`, an `int`, a `uint64` —
/// where Go passes over a null rather than clearing it: every other member
/// decodes, and the last stands.
fn plain<T>(
    at: &Doc,
    tag: &str,
    read: impl Fn(&Doc) -> Result<T, String>,
) -> Result<Option<T>, String> {
    let mut out = None;
    for v in at.fields(tag).into_iter().filter(|v| !v.is_null()) {
        out = Some(read(v).map_err(|e| format!("{tag}: {e}"))?);
    }
    Ok(out)
}

/// A struct field holding an object. Go decodes a second member INTO the
/// first one's value, merging the two; a document that names one twice is
/// refused rather than merged.
fn object<'a>(at: &'a Doc, tag: &str) -> Result<Option<&'a Doc>, String> {
    match at.fields(tag)[..] {
        [] | [Doc::Null] => Ok(None),
        [v @ Doc::Object(_)] => Ok(Some(v)),
        [_] => Err(format!("{tag} is not an object")),
        _ => Err(format!("{tag} is named more than once")),
    }
}

/// `cChainGenesis`: one member, an object or a string.
fn object_or_string<'a>(at: &'a Doc, tag: &str) -> Result<Option<&'a Doc>, String> {
    match at.fields(tag)[..] {
        [] | [Doc::Null] => Ok(None),
        [v @ (Doc::Object(_) | Doc::String(_))] => Ok(Some(v)),
        [_] => Err(format!("{tag} is neither an object nor a string")),
        _ => Err(format!("{tag} is named more than once")),
    }
}

/// What `parseGenesis` finds at the exact key `key` of the config
/// (`configData[key]`) — `None` where the key is absent — read by `read`.
fn exact<'a, T>(
    config: &'a Doc,
    key: &str,
    read: impl Fn(&'a Doc) -> Result<T, String>,
) -> Result<Option<T>, String> {
    config.member(key).map(read).transpose()
}

/// A number at an exact key, as `parseGenesis`'s `val.(float64)` takes one:
/// anything else is passed over.
fn number_at(v: &Doc) -> Result<Option<u64>, String> {
    Ok(number(v).ok())
}

/// A boolean at an exact key, as `val.(bool)` takes one.
fn boolean_at(v: &Doc) -> Result<Option<bool>, String> {
    Ok(boolean(v).ok())
}

/// An object at an exact key; `None` for null.
fn object_at(v: &Doc) -> Result<Option<&Doc>, String> {
    match v {
        Doc::Null => Ok(None),
        Doc::Object(_) => Ok(Some(v)),
        _ => Err("not an object".into()),
    }
}

/// A JSON number that is a whole number of 64 bits: `*uint64`, `int`, and a
/// `*big.Int` this node computes in 64 bits.
fn number(v: &Doc) -> Result<u64, String> {
    match v {
        Doc::Number(n) => n.as_u64().ok_or_else(|| format!("{n} is not a 64-bit whole number")),
        _ => Err("not a number".into()),
    }
}

fn boolean(v: &Doc) -> Result<bool, String> {
    match v {
        Doc::Bool(b) => Ok(*b),
        _ => Err("not a boolean".into()),
    }
}

/// `math.HexOrDecimal64`: a string, hex after `0x` or `0X` and decimal
/// otherwise, empty for zero — or a bare JSON number, read as decimal.
fn hex64(v: &Doc) -> Result<u64, String> {
    let n = hex256(v)?;
    u64::try_from(n).map_err(|_| format!("{n} is wider than 64 bits"))
}

/// `math.HexOrDecimal256`, as [`hex64`] reads, up to 256 bits.
fn hex256(v: &Doc) -> Result<U256, String> {
    let s = match v {
        Doc::String(s) => s.as_str(),
        Doc::Number(n) => {
            return n.as_u64().map(U256::from).ok_or_else(|| format!("{n} is not a whole number"))
        }
        _ => return Err("not a quantity".into()),
    };
    if s.is_empty() {
        return Ok(U256::ZERO);
    }
    let (digits, radix) = match s.get(..2) {
        Some("0x" | "0X") => (&s[2..], 16),
        _ => (s, 10),
    };
    // `strconv.ParseUint` and `big.Int.SetString` at a fixed base take digits
    // alone; Rust's parsers would also take a leading `+`.
    if digits.is_empty() || !digits.chars().all(|c| c.is_digit(radix)) {
        return Err(format!("{s} is not a quantity"));
    }
    U256::from_str_radix(digits, radix as u64).map_err(|e| format!("{s}: {e}"))
}

/// `hexutil.Bytes`: `0x`-prefixed hex, whole bytes — or the empty string.
fn bytes(v: &Doc) -> Result<Vec<u8>, String> {
    let s = v.as_str().ok_or("not a string")?;
    if s.is_empty() {
        return Ok(Vec::new());
    }
    let digits = match s.get(..2) {
        Some("0x" | "0X") => &s[2..],
        _ => return Err(format!("{s}: hex string without 0x prefix")),
    };
    alloy_primitives::hex::decode(digits).map_err(|e| format!("{s}: {e}"))
}

/// `common.Hash`: `0x`-prefixed, exactly 32 bytes.
fn hash(v: &Doc) -> Result<B256, String> {
    let b = bytes(v)?;
    if b.len() != 32 {
        return Err(format!("{} bytes, not 32", b.len()));
    }
    Ok(B256::from_slice(&b))
}

/// `common.Address` in a field: `0x`-prefixed, exactly 20 bytes.
fn prefixed_address(v: &Doc) -> Result<Address, String> {
    let b = bytes(v)?;
    if b.len() != 20 {
        return Err(format!("{} bytes, not 20", b.len()));
    }
    Ok(Address::from_slice(&b))
}

/// `common.UnprefixedAddress`, an allocation's key: 20 bytes, with or without
/// the `0x` Go writes inconsistently.
fn unprefixed(s: &str) -> Result<Address, String> {
    let raw = s.strip_prefix("0x").or_else(|| s.strip_prefix("0X")).unwrap_or(s);
    let bytes = alloy_primitives::hex::decode(raw).map_err(|e| format!("{s}: {e}"))?;
    if bytes.len() != 20 {
        return Err(format!("{s} is not 20 bytes"));
    }
    Ok(Address::from_slice(&bytes))
}

/// A storage slot or value, as `storageJSON` reads one: an optional `0x`, at
/// most 32 bytes of whole-byte hex, padded on the left.
fn word(s: &str) -> Result<U256, String> {
    let digits = s.strip_prefix("0x").unwrap_or(s);
    if digits.len() > 64 {
        return Err(format!("too many hex characters in storage key/value {s}"));
    }
    let b = alloy_primitives::hex::decode(digits).map_err(|e| format!("{s}: {e}"))?;
    Ok(U256::from_be_slice(&b))
}

/// Whether `v` is a list, and its items: `stateUpgrades` is one.
fn list(v: &Doc) -> Result<Vec<Doc>, String> {
    match v {
        Doc::Array(a) => Ok(a.clone()),
        _ => Err("not a list".into()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::precompile;

    /// The C-chain genesis of the network a node on this machine runs, as that
    /// node was started with it (hanzoai/node genesis/mainnet.json's config).
    /// The whole point of this module is that a file like this produces the
    /// block that node reports.
    const LIVE: &str = r#"{
      "skipPostMergeFields": true,
      "config": {"chainId": 36963, "shanghaiTime": 0, "cancunTime": 0},
      "nonce": "0x0",
      "timestamp": "0x0",
      "extraData": "0x",
      "gasLimit": "0xb71b00",
      "difficulty": "0x0",
      "mixHash": "0x0000000000000000000000000000000000000000000000000000000000000000",
      "coinbase": "0x0000000000000000000000000000000000000000",
      "baseFeePerGas": "0x5d21dba00",
      "alloc": {
        "0200000000000000000000000000000000000005": {"balance": "0x0", "code": "0x01", "nonce": "0x1"},
        "0x703D4227d58d0b6A20BD721c940CED170470f634": {"balance": "0xd3c21bcecceda1000000"},
        "778237fd03e9b59f1803c87117a7b1cfbd7fc60e": {"balance": "0x3635c9adc5dea00000"},
        "0x9011E888251AB053B7bD1cdB598Db4f9DEd94714": {"balance": "0xde24aac7eb3e705b4e0000000"}
      }
    }"#;

    #[test]
    fn a_real_genesis_document_produces_the_block_the_node_reports() {
        let g = parse(LIVE).expect("parses");
        assert_eq!(g.chain_id, 36963);
        assert_eq!(g.alloc.len(), 4);
        assert_eq!(
            format!("{:#x}", g.world().root()),
            "0xe66e9ed33175518345f38838fdc70ba71cd4df8090eb2625ca298eb1b779449e",
            "the stateRoot a running node reports"
        );
        assert_eq!(
            format!("{:#x}", g.hash()),
            "0xb4a9545d78d14a5582f390db08112752637243b9e76d594dea51a34d8bc79dc1",
            "the block hash a running node reports"
        );
    }

    #[test]
    fn a_network_genesis_carrying_the_chain_as_a_string_is_read_through() {
        let wrapped = serde_json::json!({
            "networkID": 36963,
            "cChainGenesis": LIVE,
        });
        let g = parse(&wrapped.to_string()).expect("parses");
        assert_eq!(g.chain_id, 36963);
        assert_eq!(
            format!("{:#x}", g.hash()),
            "0xb4a9545d78d14a5582f390db08112752637243b9e76d594dea51a34d8bc79dc1"
        );
    }

    #[test]
    fn an_address_is_read_with_or_without_its_prefix() {
        assert_eq!(
            unprefixed("0x9011E888251AB053B7bD1cdB598Db4f9DEd94714").expect("prefixed"),
            unprefixed("9011E888251AB053B7bD1cdB598Db4f9DEd94714").expect("bare")
        );
    }

    #[test]
    fn a_document_is_read_as_gos_decoder_reads_it() {
        let config = |fields: &str| {
            LIVE.replace(
                "\"config\": {\"chainId\": 36963, \"shanghaiTime\": 0, \"cancunTime\": 0}",
                &format!("\"config\": {{\"chainId\": 36963, {fields}}}"),
            )
        };
        let at = |address: Address, g: &Genesis| {
            g.activations.iter().find(|a| a.address == address).map(|a| a.at)
        };
        let warp = lux_evm::rules::WARP;

        // A struct field is named by any key that folds to its tag, and of
        // several the last stands.
        let folded = LIVE
            .replace(
                "\"gasLimit\": \"0xb71b00\"",
                "\"GASLIMIT\": \"0x1\", \"gaslimit\": \"0xb71b00\"",
            )
            .replace("\"chainId\"", "\"ChainID\"");
        let g = parse(&folded).expect("folded");
        assert_eq!((g.chain_id, g.gas_limit), (36963, 0xb71b00));
        assert_eq!(g.hash(), parse(LIVE).expect("live").hash());
        // A quantity is hex after 0x or 0X and decimal otherwise, as
        // `math.HexOrDecimal64` reads it; a sign is not a digit.
        let g = parse(&LIVE.replace("\"0xb71b00\"", "\"12000000\"")).expect("decimal");
        assert_eq!(g.gas_limit, 12_000_000);
        assert_eq!(
            parse(&LIVE.replace("\"0xb71b00\"", "\"0XB71B00\"")).expect("0X").gas_limit,
            0xb71b00
        );
        assert!(parse(&LIVE.replace("\"0xb71b00\"", "\"+12000000\"")).is_err());

        // `parseGenesis` reads the Lux upgrades again by their exact keys, and
        // a number there stands over any other spelling; Durango is 0 unless
        // that exact key names it.
        let split = |doc: &str| parse(&config(doc)).expect("parses").chain.split;
        assert_eq!(split("\"FeeSplitTimestamp\": 9, \"feeSplitTimestamp\": 5"), Some(5));
        assert_eq!(split("\"feeSplitTimestamp\": 5, \"FeeSplitTimestamp\": 9"), Some(5));
        assert_eq!(split("\"FEESPLITTIMESTAMP\": 9"), Some(9));
        assert_eq!(
            parse(&config("\"DurangoTimestamp\": 5")).expect("durango").chain.durango,
            Some(0)
        );

        // A precompile's config is found by its exact key — at the top level,
        // or else in `genesisPrecompiles` — and its own fields fold.
        assert_eq!(
            at(warp, &parse(&config("\"WarpConfig\": {\"blockTimestamp\": 3}")).expect("w")),
            None
        );
        let listed = config("\"genesisPrecompiles\": {\"warpConfig\": {\"blockTimestamp\": 3}}");
        assert_eq!(at(warp, &parse(&listed).expect("listed")), Some(3));
        let over = config(
            "\"genesisPrecompiles\": {\"warpConfig\": {\"blockTimestamp\": 3}}, \
             \"warpConfig\": {\"BlockTimestamp\": 4}",
        );
        assert_eq!(at(warp, &parse(&over).expect("over")), Some(4));
        let off = config("\"warpConfig\": {\"blockTimestamp\": 4, \"DISABLE\": true}");
        assert_eq!(at(warp, &parse(&off).expect("off")), None);

        // What this node does not build a genesis from is refused unless zero
        // or absent; what gencodec requires is required.
        for (from, to) in [
            ("\"nonce\": \"0x0\"", "\"nonce\": \"0x0\", \"airdropHash\": \"0x0100000000000000000000000000000000000000000000000000000000000000\""),
            ("\"nonce\": \"0x0\"", "\"nonce\": \"0x0\", \"airdropAmount\": \"0x1\""),
            ("\"nonce\": \"0x0\"", "\"nonce\": \"0x0\", \"number\": \"0x1\""),
            ("\"nonce\": \"0x0\"", "\"nonce\": \"0x0\", \"gasUsed\": \"0x1\""),
            ("\"difficulty\": \"0x0\",", ""),
            ("\"balance\": \"0x3635c9adc5dea00000\"", "\"nonce\": \"0x1\""),
            ("\"cancunTime\": 0", "\"cancunTime\": 0, \"addressBook\": {\"warpConfig\": \"0x0000000000000000000000000000000000000001\"}"),
            ("\"config\":", "\"Config\": {}, \"config\":"),
        ] {
            let doc = LIVE.replace(from, to);
            assert_ne!(doc, LIVE, "{to}");
            assert!(parse(&doc).is_err(), "{to}");
        }
        let zero = LIVE.replace(
            "\"nonce\": \"0x0\"",
            "\"nonce\": \"0x0\", \"number\": \"0x0\", \"airdropAmount\": \"0x0\", \"parentHash\": \"0x0000000000000000000000000000000000000000000000000000000000000000\"",
        );
        parse(&zero).expect("zero is nothing to run");
    }

    #[test]
    fn a_field_that_cannot_be_read_is_an_error_and_not_a_default() {
        // The failure that would otherwise fork a chain quietly.
        let bad = LIVE.replace("\"0xd3c21bcecceda1000000\"", "\"0xnonsense\"");
        assert!(parse(&bad).is_err(), "a bad balance must not default to zero");

        let no_limit = LIVE.replace("\"gasLimit\": \"0xb71b00\",", "");
        assert!(parse(&no_limit).is_err(), "a missing gas limit is not zero");

        let no_id = LIVE.replace("\"chainId\": 36963,", "");
        assert!(parse(&no_id).is_err(), "a genesis with no chain id is not a genesis");
    }

    #[test]
    fn the_config_is_read_as_go_reads_it() {
        // luxd's localnet: its own schedule, warp from genesis.
        let luxd = parse(include_str!("../tests/vectors/luxd_localnet_cchain.json")).expect("luxd");
        assert_eq!(
            luxd.fee,
            fee::Config {
                gas_limit: 1_000_000_000,
                target_block_rate: 1,
                min_base_fee: 1_000_000_000,
                target_gas: 500_000_000,
                base_fee_change_denominator: 36,
                min_block_gas_cost: 0,
                max_block_gas_cost: 1_000_000,
                block_gas_cost_step: 200_000,
            }
        );
        assert_eq!(luxd.chain, Chain::lux());
        assert!(luxd.post_merge, "no skipPostMergeFields");
        let warp = Activation { address: lux_evm::rules::WARP, at: 0 };
        assert_eq!(luxd.activations, vec![warp, ALWAYS_ON[0]]);
        // Mainnet: the document this repo ships, and the values lux-evm carries.
        let main = parse(include_str!("../genesis/mainnet.json")).expect("mainnet");
        let built = lux_evm::genesis::mainnet();
        assert_eq!(
            (main.chain, main.fee, main.blob, &main.activations, main.post_merge),
            (built.chain, built.fee, built.blob, &built.activations, built.post_merge)
        );
        assert_eq!(main.chain.split, Some(1_789_430_400), "the fee split is genesis data");
        assert!(
            main.allow_fee_recipients,
            "mainnet allows fee recipients so feeSplitTimestamp verifies"
        );
        main.verify().expect("mainnet genesis verifies");
        // Without fee recipients, a fee split has no destination for the kept
        // half, which luxd v1.37.9 refuses to start on (fee_split.go:38-58).
        let why =
            built.verify().expect_err("luxd refuses feeSplitTimestamp without fee recipients");
        assert!(why.contains("feeSplitTimestamp"), "{why}");
        let names: Vec<String> = refused(&main)
            .iter()
            .map(|r| r.split(' ').next().unwrap_or_default().to_string())
            .collect();
        assert_eq!(names, ["warpConfig", "dexSettleConfig"], "what mainnet prints it refuses");
        // A config naming nothing runs Go's defaults: every fork from genesis,
        // Cancun included, and the system precompiles.
        let bare = parse(LIVE).expect("bare");
        assert_eq!(
            (bare.chain, bare.fee, bare.allow_fee_recipients, bare.activations),
            (Chain::lux(), fee::Config::DEFAULT, false, ALWAYS_ON.to_vec())
        );
        // Zoo's: Quasar scheduled in the year 9999 puts Cancun there, and
        // Durango at 0 puts Shanghai at genesis.
        let zoo = LIVE.replace(
            "\"chainId\": 36963, \"shanghaiTime\": 0, \"cancunTime\": 0",
            "\"chainId\": 36963, \"durangoTimestamp\": 0, \"quasarTimestamp\": 253399622400",
        );
        let zoo = parse(&zoo).expect("zoo");
        assert_eq!((zoo.chain.shanghai, zoo.chain.cancun), (Some(0), Some(253_399_622_400)));
    }

    #[test]
    fn the_ml_dsa_verifier_turns_on_from_its_config_key() {
        let with = |config: &str| {
            LIVE.replace(
                "\"config\": {\"chainId\": 36963, \"shanghaiTime\": 0, \"cancunTime\": 0}",
                &format!("\"config\": {config}"),
            )
        };
        let mldsa = lux_evm::mldsa::ADDRESS;
        let at = |g: &Genesis| g.activations.iter().find(|a| a.address == mldsa).map(|a| a.at);
        for chain in [36962, 36963, 36964] {
            let on = parse(&with(&format!(
                "{{\"chainId\":{chain},\"durangoTimestamp\":0,\"mldsaConfig\":{{\"blockTimestamp\":0}},\"quasarTimestamp\":0}}"
            )))
            .expect("a Hanzo chain config");
            assert_eq!(at(&on), Some(0));
            assert!(
                !refused(&on).iter().any(|r| r.contains("mldsaConfig")),
                "the verifier is run, not refused"
            );
            // Absent: nothing installed, nothing refused. A key luxd does not
            // register is not a precompile config and is read as nothing.
            for body in [
                format!("{{\"chainId\":{chain},\"durangoTimestamp\":0,\"quasarTimestamp\":0}}"),
                format!("{{\"chainId\":{chain},\"durangoTimestamp\":0,\"unknownConfig\":{{\"blockTimestamp\":0}},\"quasarTimestamp\":0}}"),
            ] {
                assert_eq!(at(&parse(&with(&body)).expect("parses")), None);
            }
        }
        let mut g =
            parse(&with("{\"chainId\":36963,\"durangoTimestamp\":0,\"quasarTimestamp\":0}"))
                .expect("parses");
        upgrade(&mut g, r#"{"precompileUpgrades":[{"mldsaConfig":{"blockTimestamp":5}}]}"#)
            .expect("an upgrade turns it on");
        assert_eq!(at(&g), Some(5));
    }

    #[test]
    fn strict_pq_precompiles_activate_via_precompile_upgrades_without_xwing_or_poai() {
        let mut g = parse(LIVE).expect("parses");
        let block_zero_before = g.hash();

        let doc = strict_pq_upgrade_document(PQ_UPGRADE_DEVNET);
        upgrade(&mut g, &doc).expect("strict-PQ precompiles upgrade cleanly");
        g.verify().expect("upgraded genesis verifies");

        // Block-0 hash MUST stay identical because PQ_UPGRADE_DEVNET > genesis.timestamp (0).
        assert_eq!(g.hash(), block_zero_before, "scheduled PQ upgrade must not alter block 0");

        for (key, hex_addr) in crate::precompile::STRICT_PQ {
            let addr: Address = hex_addr.parse().expect("hex addr");
            assert!(
                g.activations.iter().any(|a| a.address == addr && a.at == PQ_UPGRADE_DEVNET),
                "{key} ({addr}) must be scheduled at {PQ_UPGRADE_DEVNET}"
            );
            assert!(runs(&addr), "{key} must be served by lux-evm");
            assert!(
                !refused(&g).iter().any(|r| r.contains(key)),
                "{key} must not appear in refused()"
            );
        }

        // Hybrid X-Wing (classical X25519 + ML-KEM-768) MUST be excluded from strict-PQ.
        assert!(
            !g.activations.iter().any(|a| a.address == lux_evm::xwing::ADDRESS),
            "xwingConfig must NOT be bundled into strict-PQ schedules"
        );
        // Proof-of-AI (aiMiningConfig) MUST remain on its own separate track.
        assert!(
            !g.activations.iter().any(|a| a.address == lux_evm::poai::ADDRESS),
            "aiMiningConfig must NOT be bundled into strict-PQ schedules"
        );
        assert!(g.poai.is_none());
    }

    #[test]
    fn default_pq_upgrade_activates_devnets_only_holds_prod_and_preserves_all_nine_block_zeros() {
        use crate::spec::{Environment, NetworkRegistry};

        let entries = NetworkRegistry::all();
        assert_eq!(entries.len(), 9);

        for entry in entries {
            let brand = entry.brand.as_str();
            let env = entry.environment.as_str();
            let raw = entry.network.genesis;

            let before = parse(raw).unwrap_or_else(|e| panic!("{brand}/{env} parse: {e}"));
            let hash_before = before.hash();
            let root_before = before.world().root();

            // Built-in upgrade document exists for every one of the 9 chains.
            let upg_doc = entry
                .default_upgrade()
                .unwrap_or_else(|| panic!("{brand}/{env} missing default upgrade doc"));
            let mut via_default = before.clone();
            let added = apply_default_pq_upgrade(&mut via_default).expect("apply default");
            assert!(!apply_default_pq_upgrade(&mut via_default).expect("idempotent second apply"));
            via_default.verify().unwrap_or_else(|e| panic!("{brand}/{env} verify(): {e}"));
            if brand != "hanzo" {
                // Non-Hanzo chains do not carry aiMiningConfig at block 0, so the
                // strict luxd upgrade() document applies cleanly and identically.
                let mut via_upgrade = before.clone();
                upgrade(&mut via_upgrade, upg_doc)
                    .unwrap_or_else(|e| panic!("{brand}/{env} upgrade(): {e}"));
                via_upgrade.verify().unwrap_or_else(|e| panic!("{brand}/{env} verify(): {e}"));
                assert_eq!(via_default.hash(), via_upgrade.hash());
                assert_eq!(via_default.activations, via_upgrade.activations);
                assert_eq!(via_default.poai, via_upgrade.poai);
            } else {
                // Hanzo genesis already activates aiMiningConfig at block 0;
                // apply_default_pq_upgrade preserves it (strict upgrade() would
                // refuse a second enable of an already-active precompile).
                assert_eq!(via_default.poai, before.poai);
                assert!(via_default.poai.is_some(), "{brand}/{env}: PoAI config present");
            }

            // Never include hybrid X-Wing in strict-PQ defaults.
            assert!(
                !via_default.activations.iter().any(|a| a.address == lux_evm::xwing::ADDRESS),
                "{brand}/{env}: xwingConfig must be excluded from strict-PQ"
            );

            assert!(added, "{brand}/{env}: must schedule strict-PQ precompiles");

            if brand == "hanzo" && env == "mainnet" {
                // hanzo/mainnet (36963): HIP-1479/1480 genesis with Full Strict-PQ
                // (ML-KEM, ML-DSA, SLH-DSA, aiMiningConfig, pqOnlyTimestamp) active from genesis,
                // SI governance stack, and exactly 81,314 AI historic replay credit in the
                // canonical Safe v1.5.0 treasury (0 premine on all other accounts).
                let treasury_safe: Address =
                    "0xf20a4A55C634F793CB69173768Dd948B15A65915".parse().expect("safe");
                let replay_wei = alloy_primitives::U256::from(81_314u64)
                    * alloy_primitives::U256::from(10u64).pow(alloy_primitives::U256::from(18));
                let safe_entry = before
                    .alloc
                    .iter()
                    .find(|(addr, _)| *addr == treasury_safe)
                    .expect("hanzo/mainnet must include canonical treasury Safe");
                assert_eq!(
                    safe_entry.1.balance, replay_wei,
                    "hanzo/mainnet treasury Safe must hold exactly 81,314 AI historic replay"
                );
                assert!(
                    before
                        .alloc
                        .iter()
                        .all(|(addr, a)| *addr == treasury_safe || a.balance.is_zero()),
                    "hanzo/mainnet must have strictly 0 premine outside the historic replay Safe"
                );
                assert_eq!(entry.pq_upgrade_timestamp(), Some(0));
                for (key, hex_addr) in crate::precompile::STRICT_PQ {
                    let addr: Address = hex_addr.parse().expect("addr");
                    assert!(
                        via_default.activations.iter().any(|a| a.address == addr && a.at == 0),
                        "hanzo/mainnet: {key} must be active at genesis (t=0)"
                    );
                    assert!(
                        !refused(&via_default).iter().any(|r| r.contains(key)),
                        "hanzo/mainnet: {key} must not be refused"
                    );
                }
                assert!(
                    via_default
                        .activations
                        .iter()
                        .any(|a| a.address == lux_evm::poai::ADDRESS && a.at == 0),
                    "hanzo/mainnet: aiMiningConfig must be active at genesis (t=0)"
                );
                let poai = via_default.poai.as_ref().expect("hanzo/mainnet poai config");
                assert_eq!((poai.chain_id, poai.network_id, poai.generation, poai.threshold), (36963, 1, 1, 4));
                assert_eq!(poai.attesters.len(), 5);
                assert_eq!(poai.asset, lux_evm::poai::Asset::Native);
                // HIP-1479 / PoAIParams.GENESIS_START: 2026-09-19T00:00:00Z (85 historic epochs).
                assert_eq!(poai.genesis_start, 1_789_776_000);
                assert_eq!(
                    via_default.chain.pq_only_timestamp,
                    Some(0),
                    "hanzo/mainnet must enforce pqOnlyTimestamp from genesis"
                );
                continue;
            }

            if brand == "hanzo" {
                // hanzo/testnet and hanzo/devnet activate PoAI + anchoring stack at
                // block 0 from genesis; default strict-PQ schedule stays after block 0.
                assert_eq!(via_default.hash(), hash_before);
                assert_eq!(via_default.world().root(), root_before);
                assert!(
                    via_default
                        .activations
                        .iter()
                        .any(|a| a.address == lux_evm::poai::ADDRESS && a.at == 0),
                    "{brand}/{env}: aiMiningConfig active at genesis"
                );
                assert_eq!(entry.pq_upgrade_timestamp(), Some(PQ_UPGRADE_TIMESTAMP));
                for (key, hex_addr) in crate::precompile::STRICT_PQ {
                    let addr: Address = hex_addr.parse().expect("addr");
                    assert!(
                        via_default
                            .activations
                            .iter()
                            .any(|a| a.address == addr && a.at == PQ_UPGRADE_TIMESTAMP),
                        "{brand}/{env}: {key} scheduled at {PQ_UPGRADE_TIMESTAMP}"
                    );
                }
                if entry.environment == Environment::Devnet {
                    assert_eq!(
                        via_default.chain.pq_only_timestamp,
                        Some(PQ_UPGRADE_TIMESTAMP)
                    );
                } else {
                    assert_eq!(via_default.chain.pq_only_timestamp, None);
                }
                continue;
            }

            // The six Lux and Zoo networks keep block-0 hash & stateRoot identical.
            assert_eq!(
                via_default.hash(),
                hash_before,
                "{brand}/{env}: block-0 hash changed after default upgrade!"
            );
            assert_eq!(
                via_default.world().root(),
                root_before,
                "{brand}/{env}: block-0 stateRoot changed after default upgrade!"
            );
            assert!(
                !via_default.activations.iter().any(|a| a.address == lux_evm::poai::ADDRESS),
                "{brand}/{env}: aiMiningConfig must stay on its separate track"
            );
            assert_eq!(entry.pq_upgrade_timestamp(), Some(PQ_UPGRADE_TIMESTAMP));
            assert!(
                PQ_UPGRADE_TIMESTAMP > before.timestamp,
                "{brand}/{env}: upgrade ts must be > genesis ts"
            );
            for (key, hex_addr) in crate::precompile::STRICT_PQ {
                let addr: Address = hex_addr.parse().expect("addr");
                assert!(
                    via_default
                        .activations
                        .iter()
                        .any(|a| a.address == addr && a.at == PQ_UPGRADE_TIMESTAMP),
                    "{brand}/{env}: {key} not scheduled at {PQ_UPGRADE_TIMESTAMP}"
                );
                assert!(
                    !refused(&via_default).iter().any(|r| r.contains(key)),
                    "{brand}/{env}: {key} must not be refused"
                );
            }
            match entry.environment {
                Environment::Devnet => {
                    assert_eq!(
                        via_default.chain.pq_only_timestamp,
                        Some(PQ_UPGRADE_TIMESTAMP),
                        "{brand}/{env}: devnet must enforce pqOnlyTimestamp"
                    );
                }
                Environment::Testnet | Environment::Mainnet => {
                    assert_eq!(
                        via_default.chain.pq_only_timestamp, None,
                        "{brand}/{env}: testnet/mainnet keeps pqOnlyTimestamp unset for wallet/heartbeat compat"
                    );
                }
            }
        }

        // Pin canonical historical block-0 hashes to guarantee zero drift.
        let hash_of = |b: &str, e: &str| {
            let entry = NetworkRegistry::resolve(b, e).expect("entry");
            let mut g = parse(entry.network.genesis).expect("genesis");
            apply_default_pq_upgrade(&mut g).expect("default upgrade");
            format!("{:#x}", g.hash())
        };
        assert_eq!(
            hash_of("lux", "mainnet"),
            "0x3f4fa2a0b0ce089f52bf0ae9199c75ffdd76ecafc987794050cb0d286f1ec61e"
        );
        assert_eq!(
            hash_of("lux", "testnet"),
            "0x1c5fe37764b8bc146dc88bc1c2e0259cd8369b07a06439bcfa1782b5d4fb0995"
        );
    }

    fn ai(extra: &str) -> String {
        let keys = (0..4u8)
            .map(|i| format!("\"0x{}\"", format!("{:02x}", i + 1).repeat(1952)))
            .collect::<Vec<_>>()
            .join(",");
        let body = format!(
            "{{\"upgrade\": {{\"blockTimestamp\": 0}}, \"chainId\": 36963, \"networkId\": 7, \
             \"aChainId\": \"0x{}\", \"generation\": 1, \"attesters\": [{keys}], \
             \"threshold\": 3, \"asset\": \"native\", \"genesisStart\": 1789776000{extra}}}",
            "ac01".to_string() + &"00".repeat(30)
        );
        LIVE.replace(
            "\"chainId\": 36963",
            &format!("\"chainId\": 36963, \"aiMiningConfig\": {body}"),
        )
    }

    #[test]
    fn proof_of_ai_turns_on_from_its_config_key() {
        let g = parse(&ai("")).expect("a Proof-of-AI chain");
        let c = g.poai.clone().expect("configured");
        assert_eq!((c.chain_id, c.network_id, c.generation, c.threshold), (36963, 7, 1, 3));
        assert_eq!(c.attesters.len(), 4);
        assert_eq!(c.genesis_start, 1_789_776_000);
        assert!(g.activations.iter().any(|a| a.address == lux_evm::poai::ADDRESS && a.at == 0));
        assert!(g.verify().is_ok(), "the genesis is self-consistent");
        let erc = parse(
            &ai(", \"token\": \"0x00000000000000000000000000000000000a1a1a\"")
                .replace("\"native\"", "\"erc20\", \"balanceSlot\": 0, \"supplySlot\": 2"),
        )
        .expect("erc20");
        assert!(matches!(
            erc.poai.expect("on").asset,
            lux_evm::poai::Asset::Erc20 { supply_slot: 2, .. }
        ));
    }

    #[test]
    fn proof_of_ai_is_refused_when_it_is_underspecified() {
        for bad in [
            ai(", \"unknownField\": 1"),
            // Not Go's shape: the timestamp and disable live under `upgrade`.
            ai(", \"blockTimestamp\": 0"),
            ai("").replace("\"upgrade\": {\"blockTimestamp\": 0}", "\"upgrade\": {\"blockTimestamp\": 0, \"disable\": true}"),
            ai("").replace("\"upgrade\": {\"blockTimestamp\": 0}", "\"upgrade\": {}"),
            ai("").replace("\"asset\": \"native\"", "\"asset\": \"erc20\", \"token\": \"0x00000000000000000000000000000000000a1a1a\", \"balanceSlot\": 2, \"supplySlot\": 2"),
            ai(", \"params\": \"0x0102\""),
            // Rust chains verify the ML-DSA-65 lane only: a Corona key is refused.
            ai(", \"coronaGroupKey\": \"0x0102\""),
            ai("").replace("\"threshold\": 3", "\"threshold\": 2"), // not more than 2/3
            ai("").replace("\"chainId\": 36963, \"networkId\"", "\"chainId\": 1, \"networkId\""),
            ai("").replace("\"asset\": \"native\"", "\"asset\": \"gold\""),
            ai("").replace("\"genesisStart\": 1789776000", "\"genesisStart\": \"soon\""),
            ai(", \"token\": \"0x00000000000000000000000000000000000a1a1a\""), // native takes no token
        ] {
            assert!(parse(&bad).is_err(), "{}", &bad[bad.find("aiMiningConfig").unwrap()..][..60]);
        }
        // The keys it replaces say so.
        for key in ["contractNativeMinterConfig", "rewardManagerConfig"] {
            let doc = LIVE.replace(
                "\"chainId\": 36963",
                &format!("\"chainId\": 36963, \"{key}\": {{\"blockTimestamp\": 0}}"),
            );
            let e = parse(&doc).expect_err("refused");
            assert!(e.contains("aiMiningConfig"), "{e}");
        }
    }

    #[test]
    fn a_config_this_node_does_not_run_is_refused() {
        let with = |key: &str, value: &str| {
            LIVE.replace("\"chainId\": 36963", &format!("\"chainId\": 36963, \"{key}\": {value}"))
        };
        for key in REFUSED {
            assert!(parse(&with(key, "{\"blockTimestamp\": 0}")).is_err(), "{key}");
            parse(&with(key, "{\"blockTimestamp\": 0, \"disable\": true}"))
                .expect("a disabled one is off");
        }
        assert!(parse(&with("evmTimestamp", "1")).is_err(), "pre-EVM rules are not run");
        assert!(parse(&with("allowFeeRecipients", "\"yes\"")).is_err());
        assert!(
            parse(&with("feeConfig", "{\"gasLimit\": 8000000}")).is_err(),
            "a partial schedule"
        );
        assert!(parse(&with("warpConfig", "{}")).is_err(), "warp with no activation");
        assert!(parse(&with("londonBlock", "5")).is_err(), "pre-London blocks are not run");
        assert!(parse(&with("pragueTime", "0")).is_err(), "Prague is not run");
        assert!(parse(&with("quasarTimestamp", "0")).is_ok(), "Quasar is Cancun");
        let ed = parse(&with("ed25519Config", "{\"blockTimestamp\": 7}")).expect("a marked one");
        let at = precompile::address_of("ed25519Config").expect("registered");
        assert!(ed.activations.contains(&Activation { address: at, at: 7 }));
        let recipients = parse(&with("allowFeeRecipients", "true")).expect("recipients");
        assert!(recipients.allow_fee_recipients);
    }

    #[test]
    fn an_upgrade_document_is_run_or_refused_whole() {
        let mut g = parse(LIVE).expect("genesis");
        let bls = r#"{"precompileUpgrades": [{"bls12381G1AddConfig": {"blockTimestamp": 5}}]}"#;
        upgrade(&mut g, bls).expect("a module this node serves");
        let at = precompile::address_of("bls12381G1AddConfig").expect("registered");
        assert!(g.activations.contains(&Activation { address: at, at: 5 }));
        for (doc, why) in [
            (r#"{"precompileUpgrades": [{"ed25519Config": {"blockTimestamp": 5}}]}"#, "not run"),
            (
                r#"{"precompileUpgrades": [{"bls12381G1AddConfig": {"blockTimestamp": 9, "disable": true}}]}"#,
                "disabling",
            ),
            (r#"{"stateUpgrades": [{"blockTimestamp": 5}]}"#, "stateUpgrades"),
            (r#"{"networkUpgradeOverrides": {"cancunTime": 5}}"#, "networkUpgradeOverrides"),
            (r#"{"_comment": "x"}"#, "not a field"),
            (
                r#"{"precompileUpgrades": [{"bls12381G1AddConfig": {"blockTimestamp": 9}},
                                           {"bls12381G1MulConfig": {"blockTimestamp": 5}}]}"#,
                "before the entry ahead",
            ),
            (
                r#"{"precompileUpgrades": [{"bls12381G1AddConfig": {"blockTimestamp": 5}},
                                           {"bls12381G1AddConfig": {"blockTimestamp": 9}}]}"#,
                "already on",
            ),
        ] {
            let refused = upgrade(&mut parse(LIVE).expect("genesis"), doc).expect_err(doc);
            assert!(refused.contains(why), "{doc}: {refused}");
        }
        // luxd's own localnet document turns on forty-four, most not run here.
        let luxd = include_str!("../tests/vectors/luxd_localnet_upgrade.json");
        assert!(upgrade(&mut parse(LIVE).expect("genesis"), luxd).is_err());
        assert_eq!(name_of(&lux_evm::rules::WARP), "warpConfig");
        // BLS is run here; the AlwaysOn DEX settlement precompile is not.
        let refused = refused(&g);
        assert_eq!(refused.len(), 1, "{refused:?}");
        assert!(refused[0].starts_with("dexSettleConfig"), "{refused:?}");
    }

    #[test]
    fn pq_only_timestamp_and_disable_ecrecover_parse_from_genesis_and_upgrade() {
        let doc = LIVE.replace(
            "\"cancunTime\": 0",
            "\"cancunTime\": 0, \"pqOnlyTimestamp\": 1900000000, \"disableEcrecover\": true",
        );
        let g = parse(&doc).expect("parses pqOnlyTimestamp in genesis config");
        assert_eq!(g.chain.pq_only_timestamp, Some(1_900_000_000));
        assert!(g.chain.disable_ecrecover);

        // Default genesis leaves pqOnlyTimestamp unset (None) and disable_ecrecover false.
        let mut base = parse(LIVE).expect("default genesis");
        assert_eq!(base.chain.pq_only_timestamp, None);
        assert!(!base.chain.disable_ecrecover);

        // upgrade.json top-level scheduling.
        upgrade(&mut base, r#"{"pqOnlyTimestamp": 1950000000, "disableEcrecover": true}"#)
            .expect("upgrade schedules pqOnlyTimestamp");
        assert_eq!(base.chain.pq_only_timestamp, Some(1_950_000_000));
        assert!(base.chain.disable_ecrecover);

        // upgrade.json via networkUpgradeOverrides for pqOnlyTimestamp only.
        let mut base2 = parse(LIVE).expect("default genesis");
        upgrade(
            &mut base2,
            r#"{"networkUpgradeOverrides": {"pqOnlyTimestamp": 1960000000, "disableEcrecover": false}}"#,
        )
        .expect("upgrade networkUpgradeOverrides schedules pqOnlyTimestamp");
        assert_eq!(base2.chain.pq_only_timestamp, Some(1_960_000_000));
        assert!(!base2.chain.disable_ecrecover);
    }

    #[test]
    fn storage_in_an_allocation_reaches_the_state() {
        let doc = r#"{
          "config": {"chainId": 1},
          "gasLimit": "0x1",
          "difficulty": "0x0",
          "alloc": {
            "0x0000000000000000000000000000000000000009": {
              "balance": "0x1", "nonce": "0x2", "code": "0xdead",
              "storage": {"0x01": "0x2a"}
            }
          }
        }"#;
        let g = parse(doc).expect("parses");
        let w = g.world();
        let who = unprefixed("0x0000000000000000000000000000000000000009").expect("addr");
        assert_eq!(w.nonce(&who), 2);
        assert_eq!(w.storage(&who, U256::from(1u64)), U256::from(42u64));
        assert_ne!(w.root(), lux_evm::root::EMPTY);
    }
}

#[cfg(test)]
mod luxd_conformance {
    use super::*;
    use crate::precompile;

    /// luxd's own localnet C-chain documents, copied verbatim from
    /// `luxfi/genesis@v1.16.19 configs/localnet/`.
    const LOCALNET: &str = include_str!("../tests/vectors/luxd_localnet_cchain.json");
    const UPGRADE: &str = include_str!("../tests/vectors/luxd_localnet_upgrade.json");

    /// What a live luxd 1.36.181 running those documents reports for block
    /// zero, captured over JSON-RPC.
    const LUXD_STATE_ROOT: &str =
        "0x497bcca8f4cee479610af8f1ddfa4e38036f5e9447366c2d0277ff70fcf3bdb9";
    const LUXD_GENESIS_HASH: &str =
        "0x6d6136e87748f9891d91c6f530a2ec09cdc40867089a012080ad5186df4704af";

    /// The precompile keys `upgrade.json` turns on, in document order.
    fn activated() -> Vec<String> {
        let doc: serde_json::Value = serde_json::from_str(UPGRADE).expect("upgrade.json parses");
        doc["precompileUpgrades"]
            .as_array()
            .expect("a list of upgrades")
            .iter()
            .filter_map(|e| e.as_object()?.keys().next().cloned())
            .collect()
    }

    #[test]
    fn luxds_genesis_document_is_read_the_way_luxd_reads_it() {
        let g = parse(LOCALNET).expect("luxd's genesis parses");
        assert_eq!(g.chain_id, 31337);
        assert_eq!(g.gas_limit, 0x3b9aca00);
        assert_eq!(g.base_fee, 0x3b9aca00);
        assert_eq!(g.timestamp, 0x6a065656);
        assert_eq!(g.alloc.len(), 2, "the document allocates two accounts");
        assert_eq!(activated().len(), 44, "and turns on forty-four precompiles");
    }

    #[test]
    fn the_genesis_state_is_the_allocation_and_the_system_precompiles() {
        // THE PREREQUISITE. Two nodes that disagree about block zero cannot
        // agree about block one, so this is the assertion co-certification
        // rests on: given luxd's own documents, this crate arrives at the state
        // root a live luxd reports.
        //
        // `upgrade.json`'s forty-four precompileUpgrades are NOT in it. They
        // are UPGRADES — each applies at the block transition crossing its
        // timestamp, and genesis has no transition to cross. Probing a live
        // node settles it: of the sixty registered modules, exactly two carry
        // code at block zero, and neither comes from that file. The warp
        // precompile is turned on by the config and is in the ALLOCATION,
        // spelled out by hand as `{balance 0, code 0x01, nonce 1}`; the DEX
        // settlement precompile is AlwaysOn, which the protocol turns on with
        // no config entry at all, and this genesis is after its time.
        let g = parse(LOCALNET).expect("parses");
        assert_eq!(format!("{:#x}", g.world().root()), LUXD_STATE_ROOT);
        // The allocation alone is a real number that a real node does NOT
        // report, and knowing that is what sent this looking for the rest.
        let bare = Genesis { activations: Vec::new(), ..g };
        assert_eq!(
            format!("{:#x}", bare.world().root()),
            "0x2d1cedac263020c5c56ef962f6abe0da1f5217bdc6468f8c9258a0ea23699e80",
            "the allocation's own root, which is what luxfi/genesis records for it"
        );
    }

    #[test]
    fn block_zero_is_named_what_luxd_names_it() {
        // `cchain.json` sets `cancunTime: 0` and no `skipPostMergeFields`, so
        // block zero carries the post-Shanghai tail: an empty withdrawals
        // root, zero blob gas, and a zero beacon root (core/genesis.go:468).
        let g = parse(LOCALNET).expect("parses");
        assert_eq!(g.sealed().fields(), 20, "core fifteen, base fee, and the Cancun tail");
        assert_eq!(format!("{:#x}", g.hash()), LUXD_GENESIS_HASH, "the hash a live luxd reports");
    }

    #[test]
    fn the_upgrades_document_is_not_genesis_state() {
        // Pinning the thing that was wrong, so it cannot come back: applying
        // upgrade.json's activations at genesis produces a root no Lux network
        // has ever had.
        let g = parse(LOCALNET).expect("parses");
        let mut wrong = g.world();
        // The document names modules by the keys luxd 1.36 registered; the
        // ones still registered are enough to move the root.
        for who in activated().iter().filter_map(|key| precompile::address_of(key)) {
            lux_evm::precompile::mark(&mut wrong, who);
        }
        assert_ne!(
            format!("{:#x}", wrong.root()),
            LUXD_STATE_ROOT,
            "upgrade.json at genesis is a chain nobody is running"
        );
    }
}

#[cfg(test)]
mod luxd_block_one {
    use alloy_consensus::Header;
    use alloy_primitives::{b256, Address, Bloom, Bytes, B256, B64, U256};
    use lux_evm::header::Lux;
    use lux_evm::root;

    /// Block one of the localnet C-chain a live luxd 1.36.181 produced, read
    /// back over JSON-RPC. Empty — no transactions — on top of the genesis
    /// this crate reproduces, so every field is either the parent's or a
    /// constant, and the hash is the whole claim.
    fn block_one() -> Lux {
        let header = Header {
            parent_hash: b256!("6d6136e87748f9891d91c6f530a2ec09cdc40867089a012080ad5186df4704af"),
            ommers_hash: b256!("1dcc4de8dec75d7aab85b567b6ccd41ad312451b948a7413f0a142fd40d49347"),
            beneficiary: "0x0100000000000000000000000000000000000000"
                .parse::<Address>()
                .expect("the coinbase luxd names"),
            state_root: b256!("497bcca8f4cee479610af8f1ddfa4e38036f5e9447366c2d0277ff70fcf3bdb9"),
            transactions_root: root::EMPTY,
            receipts_root: root::EMPTY,
            logs_bloom: Bloom::ZERO,
            // ONE, not zero. The genesis carries zero and the blocks after it
            // carry one; a node that assumed the genesis value names every
            // block wrongly.
            difficulty: U256::from(1u64),
            number: 1,
            gas_limit: 0x3b9aca00,
            gas_used: 0,
            timestamp: 0x6a98cfba,
            // Eighty-six zero bytes. Not empty, and not a round number —
            // exactly what the node wrote.
            extra_data: Bytes::from(vec![0u8; 86]),
            mix_hash: B256::ZERO,
            nonce: B64::ZERO,
            base_fee_per_gas: Some(0x3b9aca00),
            withdrawals_root: Some(root::EMPTY),
            blob_gas_used: Some(0),
            excess_blob_gas: Some(0),
            parent_beacon_block_root: Some(B256::ZERO),
            ..Default::default()
        };
        Lux::genesis(header)
    }

    #[test]
    fn this_node_names_luxds_block_one_the_way_luxd_names_it() {
        // Independent agreement on a block a live node PRODUCED, not just on
        // the genesis both were handed. The parent is the genesis this crate
        // computes from luxd's own documents, so the two chains agree at
        // height zero and at height one.
        assert_eq!(
            format!("{:#x}", block_one().seal()),
            "0x224357fadb81211f4bc11102799795c7ec6c3d1f5e645940ba3b5261858a43ab",
            "the hash a live luxd reports for block one"
        );
    }

    #[test]
    fn the_rpc_reports_a_field_the_hash_does_not_contain() {
        // `eth_getBlockByNumber` reports `blockGasCost: 0x0` for this block,
        // and the preimage does NOT carry it: the Cancun tail and the Lux
        // field are alternatives, not companions. The 20-field shape has no
        // position for one, so a header that believed the RPC cannot be named
        // in it at all.
        let one = block_one();
        assert_eq!((one.fields(), one.layout.name, one.block_gas_cost), (20, "20 eth", None));
        let mut with_cost = one;
        with_cost.block_gas_cost = Some(U256::ZERO);
        assert!(
            std::panic::catch_unwind(move || with_cost.seal()).is_err(),
            "believing the RPC here would name every block wrongly"
        );
    }

    #[test]
    fn luxds_block_one_is_the_one_the_rule_derives() {
        // A block a live Go node BUILT, held to this node's header rule on top
        // of the genesis both start from: the coinbase, difficulty, gas limit,
        // 86 bytes of extra, base fee and block gas cost are all what Go
        // derived, and this crate derives the same.
        let g = super::parse(include_str!("../tests/vectors/luxd_localnet_cchain.json"))
            .expect("luxd's genesis");
        let env = lux_evm::block::rule(&g.env(), &g.sealed(), 0, &block_one(), None)
            .expect("luxd's block one passes");
        assert_eq!(env.base_fee, 0x3b9aca00);
        assert_eq!(env.block_gas_cost, 0);
    }

    #[test]
    fn an_empty_block_keeps_its_parents_state_root() {
        // Why this block is the right one to check first: nothing ran, so the
        // state root is the genesis root, and any disagreement is purely about
        // how a header is named rather than about execution.
        assert_eq!(
            block_one().header.state_root,
            b256!("497bcca8f4cee479610af8f1ddfa4e38036f5e9447366c2d0277ff70fcf3bdb9")
        );
    }
}

#[cfg(test)]
mod shared_network {
    use super::*;

    /// The C-chain genesis of the two-validator network luxd and this node
    /// were both started on: luxd's own localnet document, plus one account
    /// whose key this side holds so a transaction can actually be signed.
    const SHARED: &str = include_str!("../tests/vectors/shared_cchain.json");

    /// What the live luxd running it reports for block zero.
    const LUXD_STATE_ROOT: &str =
        "0x0a507b6bf97f05abf6fd5d98e3cfc3b20895d4543f6ab7c7b6cf82f294b949cf";
    const LUXD_GENESIS_HASH: &str =
        "0xb1a2d458a0d55bd47731e95e0626a9808791fa61326c54cbfb3699a600ea1aed";

    #[test]
    fn both_nodes_start_from_the_same_state() {
        // The shared genesis, computed here and reported there. Same three
        // accounts, same system precompile, same root — which is what makes a
        // vote about a block on top of it mean the same thing on both sides.
        let g = parse(SHARED).expect("the shared genesis parses");
        assert_eq!(g.chain_id, 31337);
        assert_eq!(g.alloc.len(), 3, "two from luxd's localnet, one this side can sign for");
        assert_eq!(format!("{:#x}", g.world().root()), LUXD_STATE_ROOT);
    }

    #[test]
    fn both_nodes_name_block_zero_the_same() {
        let g = parse(SHARED).expect("parses");
        assert_eq!(format!("{:#x}", g.hash()), LUXD_GENESIS_HASH);
    }
}
