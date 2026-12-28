// Copyright (C) 2019-2026, Lux Industries, Inc. All rights reserved.
// See the file LICENSE for licensing terms.

//! What a network is, to the node that runs it.
//!
//! A brand node is a [`Spec`] and one call to [`crate::run`]. The spec says
//! four things: the brand's name, what its client is called, the client's
//! version, and the networks it runs — each a name, a network id, a chain id
//! and the genesis document compiled in for it. Everything else a node does is
//! the same on every network, so it lives here once and not in every brand.
//!
//! THE NAME IS THE CHAIN'S NAME. A brand's chain is served at
//! `/v1/chain/<name>`. The one exception is Lux's own: the C-chain is the Lux
//! primary network's, it answers at `c`, and no brand can take that name —
//! [`Spec::new`] gives a spec its own name as its chain's, and a single letter
//! is refused, because single letters are the primary network's chains.
//!
//! TWO NUMBERS, BECAUSE THERE ARE TWO QUESTIONS. A validator joins a NETWORK,
//! and the network id is what peers greet each other under. A transaction is
//! signed against a CHAIN, and the chain id is what an EVM signature is bound
//! to. They are stated separately so a wallet and a validator cannot disagree
//! about which one they are on.
//!
//! WHAT IS COMPILED IN IS COMPILED IN. A node pointed at a network by name
//! starts from the document its binary carries. A document read off disk is
//! checked against that network before it is used ([`Network::check`]): a
//! genesis is data, and data from outside is checked, not trusted.

use alloy_primitives::{keccak256, B256};
use serde_json::Value;

/// One network a brand runs.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Network {
    /// The name a person uses: `mainnet`, `testnet`.
    pub name: &'static str,
    /// What peers greet each other under, and what a genesis document names
    /// when it names a network.
    pub id: u32,
    /// The EVM chain id a transaction on this network is signed against.
    pub chain: u64,
    /// The chain's genesis document, compiled in.
    pub genesis: &'static str,
}

/// A brand: its name, its client, and the networks it runs.
///
/// Built with [`Spec::new`]. The chain name is not a field a brand sets: it is
/// the brand's own name, so no brand can answer as another.
#[derive(Clone, Copy, Debug)]
pub struct Spec {
    name: &'static str,
    client: &'static str,
    version: &'static str,
    networks: &'static [Network],
    chain: &'static str,
}

/// How deep a `cChainGenesis` chain is followed before it is called a loop.
/// A document that wraps itself would otherwise recurse until the stack ends.
const MAX_NESTING: u8 = 8;

/// Lux: its C-chain, on the three networks this node runs.
///
/// Localnet is first, so a Lux node given no `--network` runs a local network
/// and never joins mainnet by omission. Mainnet's document is Go's own record
/// of it (`luxfi/genesis configs/mainnet/cchain.canonical.json`); testnet's is
/// the C-chain document the Go testnet node is started with, whose block zero
/// `tests/import.rs` checks against the Go node's.
pub const LUX: Spec = Spec {
    name: "lux",
    client: "lux-node",
    version: env!("CARGO_PKG_VERSION"),
    networks: &[
        Network {
            name: "localnet",
            id: 1337,
            chain: 31337,
            genesis: include_str!("../genesis/localnet.json"),
        },
        Network {
            name: "mainnet",
            id: 1,
            chain: 96369,
            genesis: include_str!("../genesis/mainnet.json"),
        },
        Network {
            name: "testnet",
            id: 2,
            chain: 96368,
            genesis: include_str!("../genesis/testnet.json"),
        },
        Network {
            name: "devnet",
            id: 3,
            chain: 96367,
            genesis: include_str!("../genesis/devnet.json"),
        },
    ],
    chain: "c",
};

/// Hanzo: its sovereign AI chain across mainnet, testnet and devnet.
///
/// `genesis/hanzo/*.json` is byte-identical to `chain/genesis/*.json` (the
/// `hanzo_chain::HANZO` single-chain spec), so single-chain and multi-chain
/// slot genesis produce the same block-0 state root and block hash.
pub const HANZO: Spec = Spec::new(
    "hanzo",
    "hanzod",
    env!("CARGO_PKG_VERSION"),
    &[
        Network {
            name: "mainnet",
            id: 1,
            chain: 36963,
            genesis: include_str!("../genesis/hanzo/mainnet.json"),
        },
        Network {
            name: "testnet",
            id: 2,
            chain: 36962,
            genesis: include_str!("../genesis/hanzo/testnet.json"),
        },
        Network {
            name: "devnet",
            id: 3,
            chain: 36964,
            genesis: include_str!("../genesis/hanzo/devnet.json"),
        },
    ],
);

/// Zoo: its sovereign research chain across mainnet, testnet and devnet.
pub const ZOO: Spec = Spec::new(
    "zoo",
    "zood",
    env!("CARGO_PKG_VERSION"),
    &[
        Network {
            name: "mainnet",
            id: 1,
            chain: 200200,
            genesis: include_str!("../genesis/zoo/mainnet.json"),
        },
        Network {
            name: "testnet",
            id: 2,
            chain: 200201,
            genesis: include_str!("../genesis/zoo/testnet.json"),
        },
        Network {
            name: "devnet",
            id: 3,
            chain: 200202,
            genesis: include_str!("../genesis/zoo/devnet.json"),
        },
    ],
);

/// A canonical ecosystem network brand.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Brand {
    Lux,
    Hanzo,
    Zoo,
}

impl Brand {
    pub const ALL: [Self; 3] = [Self::Lux, Self::Hanzo, Self::Zoo];

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Lux => "lux",
            Self::Hanzo => "hanzo",
            Self::Zoo => "zoo",
        }
    }

    pub fn parse(name: &str) -> Option<Self> {
        match name {
            "lux" => Some(Self::Lux),
            "hanzo" => Some(Self::Hanzo),
            "zoo" => Some(Self::Zoo),
            _ => None,
        }
    }

    pub const fn spec(self) -> &'static Spec {
        match self {
            Self::Lux => &LUX,
            Self::Hanzo => &HANZO,
            Self::Zoo => &ZOO,
        }
    }
}

/// A canonical deployment environment.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Environment {
    Mainnet,
    Testnet,
    Devnet,
}

impl Environment {
    pub const ALL: [Self; 3] = [Self::Mainnet, Self::Testnet, Self::Devnet];

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Mainnet => "mainnet",
            Self::Testnet => "testnet",
            Self::Devnet => "devnet",
        }
    }

    pub fn parse(name: &str) -> Option<Self> {
        match name {
            "mainnet" => Some(Self::Mainnet),
            "testnet" => Some(Self::Testnet),
            "devnet" => Some(Self::Devnet),
            _ => None,
        }
    }
}

/// Strictly separated signing domain for one `(brand, environment)` pair.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct SigningDomain {
    pub brand: Brand,
    pub environment: Environment,
    pub network_id: u32,
    pub chain_id: u64,
    pub blockchain_id: crate::vm::Id,
    pub genesis_hash: B256,
    pub domain_separator: B256,
}

/// One of the 9 canonical `{lux, hanzo, zoo} × {mainnet, testnet, devnet}`
/// environments registered in [`NetworkRegistry`].
#[derive(Clone, Copy, Debug)]
pub struct NetworkEntry {
    pub brand: Brand,
    pub environment: Environment,
    pub spec: &'static Spec,
    pub network: &'static Network,
}

impl NetworkEntry {
    /// Deterministic 32-byte LP-10603 consensus blockchain ID derived from this
    /// environment's EVM chain ID (`keccak256("lux-evm:" ‖ chain_be64)`).
    pub fn blockchain_id(&self) -> crate::vm::Id {
        crate::engine::evm_chain_id(self.network.chain)
    }

    /// Block zero hash for this environment's compiled-in genesis document.
    pub fn genesis_hash(&self) -> Result<B256, String> {
        Ok(crate::genesis::parse(self.network.genesis)?.hash())
    }

    /// Compiled-in default per-chain `upgrade.json` document for this
    /// environment. Devnets schedule strict-PQ (`mlkemConfig`, `mldsaConfig`,
    /// `slhdsaConfig`) without altering block 0; production mainnets and
    /// testnets are held empty (`precompileUpgrades: []`) until devnet
    /// conformance passes.
    pub fn default_upgrade(&self) -> Option<&'static str> {
        crate::genesis::default_pq_upgrade(self.network.chain)
    }

    /// Coordinated UTC `blockTimestamp` at which this environment activates
    /// the strict-PQ precompile suite (`Some` on devnet, `None` on held
    /// mainnet/testnet).
    pub fn pq_upgrade_timestamp(&self) -> Option<u64> {
        crate::genesis::default_pq_upgrade_timestamp(self.network.chain)
    }

    /// LP-10603 committee PoP preimage (`blockchain_id ‖ node ‖ key`) scoped to
    /// this environment.
    pub fn committee_claim(&self, node: &lux_consensus::cert::NodeId, key: &[u8]) -> Vec<u8> {
        crate::engine::Committee::claim(&self.blockchain_id(), node, key)
    }

    /// Strictly separated signing domain for this environment, committing to
    /// brand, environment, network_id, chain_id, blockchain_id, and genesis_hash.
    pub fn signing_domain(&self) -> Result<SigningDomain, String> {
        let blockchain_id = self.blockchain_id();
        let genesis_hash = self.genesis_hash()?;
        let mut preimage = Vec::with_capacity(128);
        preimage.extend_from_slice(b"lux-signing-domain-v1:");
        preimage.extend_from_slice(self.brand.as_str().as_bytes());
        preimage.push(b':');
        preimage.extend_from_slice(self.environment.as_str().as_bytes());
        preimage.push(b':');
        preimage.extend_from_slice(&self.network.id.to_be_bytes());
        preimage.extend_from_slice(&self.network.chain.to_be_bytes());
        preimage.extend_from_slice(&blockchain_id);
        preimage.extend_from_slice(genesis_hash.as_slice());
        let domain_separator = keccak256(&preimage);
        Ok(SigningDomain {
            brand: self.brand,
            environment: self.environment,
            network_id: self.network.id,
            chain_id: self.network.chain,
            blockchain_id,
            genesis_hash,
            domain_separator,
        })
    }
}

/// Canonical 9-environment registry (`{lux, hanzo, zoo} × {mainnet, testnet, devnet}`).
#[derive(Clone, Copy, Debug, Default)]
pub struct NetworkRegistry;

const ENTRIES: [NetworkEntry; 9] = [
    NetworkEntry {
        brand: Brand::Lux,
        environment: Environment::Mainnet,
        spec: &LUX,
        network: &LUX.networks[1],
    },
    NetworkEntry {
        brand: Brand::Lux,
        environment: Environment::Testnet,
        spec: &LUX,
        network: &LUX.networks[2],
    },
    NetworkEntry {
        brand: Brand::Lux,
        environment: Environment::Devnet,
        spec: &LUX,
        network: &LUX.networks[3],
    },
    NetworkEntry {
        brand: Brand::Hanzo,
        environment: Environment::Mainnet,
        spec: &HANZO,
        network: &HANZO.networks[0],
    },
    NetworkEntry {
        brand: Brand::Hanzo,
        environment: Environment::Testnet,
        spec: &HANZO,
        network: &HANZO.networks[1],
    },
    NetworkEntry {
        brand: Brand::Hanzo,
        environment: Environment::Devnet,
        spec: &HANZO,
        network: &HANZO.networks[2],
    },
    NetworkEntry {
        brand: Brand::Zoo,
        environment: Environment::Mainnet,
        spec: &ZOO,
        network: &ZOO.networks[0],
    },
    NetworkEntry {
        brand: Brand::Zoo,
        environment: Environment::Testnet,
        spec: &ZOO,
        network: &ZOO.networks[1],
    },
    NetworkEntry {
        brand: Brand::Zoo,
        environment: Environment::Devnet,
        spec: &ZOO,
        network: &ZOO.networks[2],
    },
];

impl NetworkRegistry {
    /// The canonical 9-environment registry.
    pub const fn canonical() -> Self {
        Self
    }

    /// All 9 registered environments.
    pub const fn all() -> &'static [NetworkEntry; 9] {
        &ENTRIES
    }

    /// All 9 registered environments (instance accessor).
    pub const fn entries(&self) -> &'static [NetworkEntry] {
        &ENTRIES
    }

    /// Look up one environment by typed `(brand, environment)`.
    pub fn get(brand: Brand, environment: Environment) -> &'static NetworkEntry {
        ENTRIES
            .iter()
            .find(|e| e.brand == brand && e.environment == environment)
            .expect("all 9 canonical environments are registered")
    }

    /// Look up a brand's [`Spec`] by name (`lux`, `hanzo`, `zoo`).
    pub fn spec(brand: &str) -> Option<&'static Spec> {
        Brand::parse(brand).map(Brand::spec)
    }

    /// Resolve `--network <lux|hanzo|zoo> --environment <mainnet|testnet|devnet>`.
    pub fn resolve(network: &str, environment: &str) -> Result<&'static NetworkEntry, String> {
        let brand = Brand::parse(network).ok_or_else(|| {
            format!("{network} is not a canonical network; try lux | hanzo | zoo")
        })?;
        let env = Environment::parse(environment).ok_or_else(|| {
            format!("{environment} is not a canonical environment; try mainnet | testnet | devnet")
        })?;
        Ok(Self::get(brand, env))
    }

    /// Look up an environment by its unique EVM chain ID.
    pub fn by_chain_id(chain_id: u64) -> Option<&'static NetworkEntry> {
        ENTRIES.iter().find(|e| e.network.chain == chain_id)
    }
}

/// Every built-in EVM brand compiled into the unified node binary.
pub const BRANDS: [&Spec; 3] = [&LUX, &HANZO, &ZOO];

/// Look up a built-in brand by name (e.g. `"lux"`, `"hanzo"`, `"zoo"`).
pub fn brand(name: &str) -> Option<&'static Spec> {
    BRANDS.into_iter().find(|s| s.name == name)
}

impl Spec {
    /// A brand's spec. `version` is the client's own, usually
    /// `env!("CARGO_PKG_VERSION")`. The first network is the default.
    pub const fn new(
        name: &'static str,
        client: &'static str,
        version: &'static str,
        networks: &'static [Network],
    ) -> Self {
        Self { name, client, version, networks, chain: name }
    }

    /// The brand's name.
    pub fn name(&self) -> &'static str {
        self.name
    }

    /// What the client is called: the binary, and the first word of every
    /// version string it reports.
    pub fn client(&self) -> &'static str {
        self.client
    }

    pub fn version(&self) -> &'static str {
        self.version
    }

    /// `hanzod/v0.3.0` — what `web3_clientVersion` answers.
    pub fn agent(&self) -> String {
        format!("{}/v{}", self.client, self.version)
    }

    /// The name this brand's chain is served under: `/v1/chain/<chain>`.
    pub fn chain(&self) -> &'static str {
        self.chain
    }

    pub fn networks(&self) -> &'static [Network] {
        self.networks
    }

    /// The network called `name`, or nothing.
    ///
    /// Nothing, rather than a default: a node that fell back to a network when
    /// asked for one it does not have would join the wrong network on a typo
    /// and look like it had started correctly.
    pub fn network(&self, name: &str) -> Option<&'static Network> {
        self.networks.iter().find(|n| n.name == name)
    }

    /// The network a node runs when none is named: the first.
    pub fn default_network(&self) -> Option<&'static Network> {
        self.networks.first()
    }

    /// `localnet | mainnet | testnet`, for a message that lists them.
    pub fn names(&self) -> String {
        self.networks.iter().map(|n| n.name).collect::<Vec<_>>().join(" | ")
    }

    /// Refuse a spec no node can run under.
    ///
    /// Checked at startup rather than trusted, because a spec is a brand's
    /// constant and a mistake in one is a node that joins something else.
    pub fn check(&self) -> Result<(), String> {
        let name = self.name;
        if name.len() < 2 || name.len() > 32 {
            return Err(format!(
                "a brand is named in 2 to 32 characters, and {name:?} is {}; single letters \
                 are the Lux primary network's chains",
                name.len()
            ));
        }
        if !name.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit()) {
            return Err(format!("{name:?} is not lower-case letters and digits"));
        }
        for (what, word) in [("client", self.client), ("version", self.version)] {
            if word.is_empty() || word.contains(|c: char| c.is_whitespace() || c == '/') {
                return Err(format!("{name}'s {what} {word:?} is not one word"));
            }
        }
        if self.networks.is_empty() {
            return Err(format!("{name} runs no network"));
        }
        for (i, a) in self.networks.iter().enumerate() {
            if a.name.is_empty() {
                return Err(format!("{name} has a network with no name"));
            }
            // Two networks with one of these is a replay of every signature, or
            // every greeting, across both.
            for b in &self.networks[i + 1..] {
                if a.name == b.name || a.id == b.id || a.chain == b.chain {
                    return Err(format!("{name}'s {} and {} are not two networks", a.name, b.name));
                }
            }
            a.check(a.genesis).map_err(|e| format!("{name} {}: {e}", a.name))?;
        }
        Ok(())
    }
}

impl Network {
    /// Refuse `raw` if it is not this network's genesis.
    ///
    /// THE TWO NUMBERS FIRST. The chain id must be this network's, because it
    /// is what every transaction is signed against. The network id, when the
    /// document states one, must be this network's, because a chain document
    /// carried inside another network's genesis belongs to that network. A
    /// field that is present and unreadable is an error, never a default: a
    /// document that fell back to zero for a number it could not parse would
    /// agree with nothing and look like it had been checked.
    ///
    /// THEN THE BLOCK. Two numbers are not a chain: a document with this
    /// network's ids and another allocation is another block zero, and a node
    /// started on it forks on its first block. So where this network carries
    /// its own document, `raw` must make the same genesis block — the same
    /// hash, whatever shape the file is written in.
    pub fn check(&self, raw: &str) -> Result<(), String> {
        let doc: Value = serde_json::from_str(raw).map_err(|e| format!("not JSON: {e}"))?;
        if !doc.is_object() {
            return Err("not a genesis document".into());
        }

        // A whole-network document carries the chain's own inside it, as an
        // object or as a string holding the document. Both are on disk.
        let mut held;
        let mut chain = &doc;
        let mut depth = 0;
        while let Some(inner) = chain.get("cChainGenesis") {
            depth += 1;
            if depth > MAX_NESTING {
                return Err("cChainGenesis nests too deeply".into());
            }
            chain = match inner {
                Value::String(text) => {
                    held = serde_json::from_str(text)
                        .map_err(|e| format!("cChainGenesis is not JSON: {e}"))?;
                    &held
                }
                other => other,
            };
        }
        if !chain.is_object() {
            return Err("cChainGenesis is not a document".into());
        }

        let config = chain.get("config").filter(|c| c.is_object()).ok_or("no config")?;
        let id = number(config, "chainId")?;
        if id != self.chain {
            return Err(format!(
                "this genesis is chain {id}, not {}'s chain {}",
                self.name, self.chain
            ));
        }
        if doc.get("networkID").is_some() {
            let stated = number(&doc, "networkID")?;
            if stated != u64::from(self.id) {
                return Err(format!(
                    "this genesis is network {stated}, not {} ({})",
                    self.name, self.id
                ));
            }
        }
        if !self.genesis.is_empty() && raw != self.genesis {
            let theirs = crate::genesis::parse(raw)?.hash();
            let ours = crate::genesis::parse(self.genesis)
                .map_err(|e| format!("{}'s own genesis: {e}", self.name))?
                .hash();
            if theirs != ours {
                return Err(format!(
                    "this genesis is block {theirs}, not {}'s block zero {ours}",
                    self.name
                ));
            }
        }
        Ok(())
    }
}

/// How many accounts a document allocates.
pub fn accounts(raw: &str) -> usize {
    serde_json::from_str::<Value>(raw)
        .ok()
        .and_then(|doc| doc.get("alloc").and_then(|a| a.as_object()).map(|a| a.len()))
        .unwrap_or(0)
}

/// A number that must be a number. A quoted or absent value is an error here
/// rather than a zero three lines later.
fn number(at: &Value, field: &str) -> Result<u64, String> {
    at.get(field)
        .ok_or_else(|| format!("no {field}"))?
        .as_u64()
        .ok_or_else(|| format!("{field} is not a whole number"))
}

#[cfg(test)]
mod tests {
    use super::*;

    const ONE: Network = Network {
        name: "mainnet",
        id: 7,
        chain: 7777,
        genesis: r#"{"config":{"chainId":7777},"gasLimit":"0xb71b00","difficulty":"0x0","alloc":{}}"#,
    };
    const TWO: Network = Network {
        name: "testnet",
        id: 8,
        chain: 7778,
        genesis: r#"{"config":{"chainId":7778},"gasLimit":"0xb71b00","difficulty":"0x0","alloc":{}}"#,
    };

    fn net(chain: u64) -> Network {
        Network { name: "mainnet", id: 1, chain, genesis: "" }
    }

    #[test]
    fn lux_is_a_spec_a_node_can_run() {
        LUX.check().expect("lux");
        assert_eq!(LUX.chain(), "c", "Lux keeps its C-chain's name");
        assert_eq!(LUX.agent(), format!("lux-node/v{}", env!("CARGO_PKG_VERSION")));
        assert_eq!(LUX.default_network().map(|n| n.name), Some("localnet"));
    }

    #[test]
    fn every_builtin_brand_and_genesis_verifies() {
        let mut total = 0usize;
        let mut failures = Vec::new();
        for spec in BRANDS {
            if let Err(e) = spec.check() {
                failures.push(format!("{} spec.check failed: {e}", spec.name()));
            }
            for net in spec.networks() {
                total += 1;
                match crate::genesis::parse(net.genesis) {
                    Err(e) => {
                        failures.push(format!("{}/{} parse failed: {e}", spec.name(), net.name))
                    }
                    Ok(g) => {
                        let v = g.verify();
                        let refused = crate::genesis::refused(&g);
                        println!(
                            "{}/{}: id={} chain={} hash={} accounts={} verify={:?} refused={:?}",
                            spec.name(),
                            net.name,
                            net.id,
                            net.chain,
                            g.hash(),
                            accounts(net.genesis),
                            v,
                            refused,
                        );
                        if let Err(e) = v {
                            failures.push(format!(
                                "{}/{} verify failed: {e}",
                                spec.name(),
                                net.name
                            ));
                        }
                        if g.chain_id != net.chain {
                            failures.push(format!(
                                "{}/{} chain_id mismatch: {} vs {}",
                                spec.name(),
                                net.name,
                                g.chain_id,
                                net.chain
                            ));
                        }
                    }
                }
            }
        }
        assert_eq!(total, 10, "4 lux + 3 hanzo + 3 zoo = 10 compiled-in genesis documents");
        assert!(failures.is_empty(), "failures:\n{}", failures.join("\n"));
        assert_eq!(brand("lux").map(|s| s.chain()), Some("c"));
        assert_eq!(brand("hanzo").map(|s| s.chain()), Some("hanzo"));
        assert_eq!(brand("zoo").map(|s| s.chain()), Some("zoo"));
        assert!(brand("unknown").is_none());
    }

    #[test]
    fn luxs_documents_are_the_chains_it_has_always_run() {
        // Mainnet and localnet are the values `lux_evm` carries, to the hash;
        // testnet is the Go testnet's own block zero.
        let hash = |name: &str| {
            let n = LUX.network(name).expect(name);
            crate::genesis::parse(n.genesis).expect("parses").hash()
        };
        assert_eq!(hash("mainnet"), lux_evm::genesis::mainnet().hash());
        assert_eq!(hash("localnet"), lux_evm::genesis::localnet().hash());
        assert_eq!(
            hash("testnet").to_string(),
            "0x1c5fe37764b8bc146dc88bc1c2e0259cd8369b07a06439bcfa1782b5d4fb0995"
        );
    }

    #[test]
    fn a_brand_answers_under_its_own_name() {
        let s = Spec::new("zeta", "zetad", "9.9.9", &[ONE, TWO]);
        s.check().expect("a spec");
        assert_eq!(s.chain(), "zeta");
        assert_eq!(s.agent(), "zetad/v9.9.9");
        assert_eq!(s.network("testnet"), Some(&TWO));
        assert_eq!(s.network("mainet"), None, "a typo is not a network");
        assert_eq!(s.network("MAINNET"), None);
        assert_eq!(s.names(), "mainnet | testnet");
    }

    #[test]
    fn no_brand_can_be_the_c_chain() {
        // A single letter is the primary network's; a brand spelled `c` would
        // answer where only Lux's C-chain may.
        for name in ["c", "C", "p", "x", ""] {
            assert!(Spec::new(name, "d", "1", &[ONE]).check().is_err(), "{name:?}");
        }
        for name in ["Zeta", "ze ta", "ze/ta", "ze-ta"] {
            assert!(Spec::new(name, "d", "1", &[ONE]).check().is_err(), "{name:?}");
        }
    }

    #[test]
    fn a_spec_that_names_two_networks_as_one_is_refused() {
        const TWIN: Network = Network { name: "testnet", ..ONE };
        const SAME: Network = Network { id: 9, chain: 9999, ..ONE };
        const WRONG: Network = Network { genesis: TWO.genesis, ..ONE };
        assert!(Spec::new("zeta", "d", "1", &[ONE, TWIN]).check().is_err(), "one id");
        assert!(Spec::new("zeta", "d", "1", &[ONE, SAME]).check().is_err(), "one name");
        assert!(Spec::new("zeta", "d", "1", &[]).check().is_err(), "no network");
        assert!(Spec::new("zeta", "d", "1", &[WRONG]).check().is_err(), "another's genesis");
        assert!(Spec::new("zeta", "zeta d", "1", &[ONE]).check().is_err(), "a client of two words");
    }

    #[test]
    fn one_networks_genesis_is_not_anothers() {
        for (i, a) in LUX.networks().iter().enumerate() {
            a.check(a.genesis).unwrap_or_else(|e| panic!("{}: {e}", a.name));
            assert!(accounts(a.genesis) > 0, "{} allocates nothing", a.name);
            for b in &LUX.networks()[i + 1..] {
                assert!(b.check(a.genesis).is_err(), "{}'s genesis passed for {}", a.name, b.name);
                assert!(a.check(b.genesis).is_err(), "{}'s genesis passed for {}", b.name, a.name);
            }
        }
    }

    #[test]
    fn a_document_naming_another_network_is_refused() {
        // The chain is right and the network is not.
        let raw = r#"{"networkID":9,"cChainGenesis":{"config":{"chainId":36963}}}"#;
        let err = net(36963).check(raw).expect_err("network 9 is not network 1");
        assert!(err.contains("network 9"), "{err}");
        // And the network is right, in both shapes it is written.
        assert!(net(36962)
            .check(r#"{"networkID":1,"cChainGenesis":{"config":{"chainId":36962}}}"#)
            .is_ok());
        assert!(net(36964)
            .check(r#"{"networkID":1,"cChainGenesis":"{\"config\":{\"chainId\":36964}}"}"#)
            .is_ok());
        // The common shape: the chain's own document, with no network around it.
        assert!(net(36963).check(r#"{"config":{"chainId":36963}}"#).is_ok());
    }

    #[test]
    fn nothing_unreadable_becomes_a_default() {
        let n = net(36963);
        assert!(n.check("").is_err(), "an empty file");
        assert!(n.check(r#"{"config":{"chainId":36963"#).is_err(), "truncated JSON");
        assert!(n.check("[1,2,3]").is_err(), "not an object");
        assert!(n.check(r#"{"alloc":{}}"#).is_err(), "no config");
        assert!(n.check(r#"{"config":{}}"#).is_err(), "no chain id");
        assert!(n.check(r#"{"config":{"chainId":"36963"}}"#).is_err(), "a quoted chain id");
        assert!(n.check(r#"{"config":{"chainId":-1}}"#).is_err(), "a negative chain id");
        assert!(
            n.check(r#"{"networkID":"1","cChainGenesis":{"config":{"chainId":36963}}}"#).is_err(),
            "a quoted network id"
        );
    }

    #[test]
    fn a_document_with_this_networks_numbers_and_another_body_is_refused() {
        // The ids agree and the allocation does not: another block zero.
        let other = r#"{"config":{"chainId":7777},"gasLimit":"0xb71b00","difficulty":"0x0",
            "alloc":{"0x9011E888251AB053B7bD1cdB598Db4f9DEd94714":{"balance":"0x1"}}}"#;
        let err = ONE.check(other).expect_err("another genesis block");
        assert!(err.contains("not mainnet's block zero"), "{err}");
        let other =
            r#"{"config":{"chainId":7777},"gasLimit":"0xb71b01","difficulty":"0x0","alloc":{}}"#;
        assert!(ONE.check(other).is_err(), "a gas limit is part of block zero");

        // The same block zero, written the other way it comes: accepted.
        let wrapped = r#"{"networkID":7,"cChainGenesis":{"config":{"chainId":7777},"gasLimit":"0xb71b00","difficulty":"0x0","alloc":{}}}"#;
        ONE.check(wrapped).expect("the same genesis, in the network's wrapper");
        let text = r#"{"networkID":7,"cChainGenesis":"{\"config\":{\"chainId\":7777},\"gasLimit\":\"0xb71b00\",\"difficulty\":\"0x0\",\"alloc\":{}}"}"#;
        ONE.check(text).expect("and as the string Go writes it as");
    }

    #[test]
    fn a_document_nested_past_the_limit_is_refused() {
        let mut wrapped = r#"{"config":{"chainId":36963}}"#.to_string();
        for _ in 0..12 {
            wrapped = format!(r#"{{"cChainGenesis":{wrapped}}}"#);
        }
        assert!(net(36963).check(&wrapped).is_err());
    }

    #[test]
    fn all_nine_environments_have_distinct_domains_network_ids_and_chain_ids() {
        use std::collections::BTreeSet;

        for spec in [&LUX, &HANZO, &ZOO] {
            spec.check().unwrap_or_else(|e| panic!("{} spec failed: {e}", spec.name()));
        }

        let entries = NetworkRegistry::canonical().entries();
        assert_eq!(entries.len(), 9);

        let expected = [
            ("lux", "mainnet", 1u32, 96369u64, "c"),
            ("lux", "testnet", 2, 96368, "c"),
            ("lux", "devnet", 3, 96367, "c"),
            ("hanzo", "mainnet", 1, 36963, "hanzo"),
            ("hanzo", "testnet", 2, 36962, "hanzo"),
            ("hanzo", "devnet", 3, 36964, "hanzo"),
            ("zoo", "mainnet", 1, 200200, "zoo"),
            ("zoo", "testnet", 2, 200201, "zoo"),
            ("zoo", "devnet", 3, 200202, "zoo"),
        ];

        let mut chain_ids = BTreeSet::new();
        let mut blockchain_ids = BTreeSet::new();
        let mut genesis_hashes = BTreeSet::new();
        let mut domain_separators = BTreeSet::new();
        let mut brand_network_ids = BTreeSet::new();

        for (brand, env, net_id, chain_id, chain_alias) in expected {
            let entry = NetworkRegistry::resolve(brand, env).expect("resolves");
            assert_eq!(entry.brand.as_str(), brand);
            assert_eq!(entry.environment.as_str(), env);
            assert_eq!(entry.network.name, env);
            assert_eq!(entry.network.id, net_id);
            assert_eq!(entry.network.chain, chain_id);
            assert_eq!(entry.spec.chain(), chain_alias);
            assert_eq!(
                NetworkRegistry::by_chain_id(chain_id).map(|e| e.network.chain),
                Some(chain_id)
            );

            // Every genesis document parses cleanly with its exact chain ID.
            let parsed = crate::genesis::parse(entry.network.genesis)
                .unwrap_or_else(|e| panic!("{brand}/{env} genesis parse: {e}"));
            assert_eq!(parsed.chain_id, chain_id);
            if parsed.chain.split.is_some() && !parsed.allow_fee_recipients {
                // Canonical Lux mainnet/devnet carry feeSplitTimestamp without
                // allowFeeRecipients, which verify() refuses just like luxd.
                let err = parsed.verify().expect_err("unbacked feeSplitTimestamp");
                assert!(err.contains("feeSplitTimestamp"), "{brand}/{env}: {err}");
            } else {
                parsed.verify().unwrap_or_else(|e| panic!("{brand}/{env} genesis verify: {e}"));
            }

            let domain = entry.signing_domain().expect("signing domain");
            assert_eq!(domain.network_id, net_id);
            assert_eq!(domain.chain_id, chain_id);
            assert!(
                brand_network_ids.insert((brand, domain.network_id)),
                "duplicate network_id within {brand}"
            );
            assert!(chain_ids.insert(domain.chain_id), "duplicate chain_id {chain_id}");
            assert!(blockchain_ids.insert(domain.blockchain_id), "duplicate blockchain_id");
            assert!(genesis_hashes.insert(domain.genesis_hash), "duplicate genesis_hash");
            assert!(
                domain_separators.insert(domain.domain_separator),
                "duplicate signing domain separator"
            );
        }

        assert_eq!(chain_ids.len(), 9);
        assert_eq!(blockchain_ids.len(), 9);
        assert_eq!(genesis_hashes.len(), 9);
        assert_eq!(domain_separators.len(), 9);
        assert_eq!(brand_network_ids.len(), 9);

        // Cross-environment genesis isolation: no environment's genesis passes for another.
        for (i, a) in entries.iter().enumerate() {
            for (j, b) in entries.iter().enumerate() {
                if i != j {
                    assert!(
                        b.network.check(a.network.genesis).is_err(),
                        "{}/{} genesis accepted by {}/{}",
                        a.brand.as_str(),
                        a.environment.as_str(),
                        b.brand.as_str(),
                        b.environment.as_str()
                    );
                }
            }
        }

        // Invalid network or environment names fail closed.
        assert!(NetworkRegistry::resolve("unknown", "mainnet").is_err());
        assert!(NetworkRegistry::resolve("hanzo", "staging").is_err());
    }
}
