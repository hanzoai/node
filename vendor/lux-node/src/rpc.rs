// Copyright (C) 2019-2026, Lux Industries, Inc. All rights reserved.
// See the file LICENSE for licensing terms.

//! JSON-RPC over HTTP, for whatever chains are registered.
//!
//! One HTTP implementation in the node rather than one per chain. Go hands each
//! VM an `http.Handler` and lets it route inside; here a chain answers one
//! method at a time through [`Vm::call`] and the routing is done once, which
//! means a new chain gets a working RPC surface by existing.
//!
//! THE ROUTES ARE THE RUNNING NODE'S. A chain is served under the name the
//! node gives it — `c` for Lux's C-chain, the brand's own name for a brand's —
//! at `/v1/chain/<name>` and `/v1/chain/<name>/rpc`, one parser that does not
//! care which spelling was used, because two spellings of one route is not two
//! routes. A name the node does not serve is a 404, or, when an archive is
//! configured, the archive's to answer under the same name.
//!
//! WHAT A HOSTILE CLIENT CANNOT DO. Every limit here exists because the
//! opposite is a way to take the node down with a socket:
//!
//! - a request body is capped and the cap is checked against `Content-Length`
//!   BEFORE anything is allocated;
//! - a connection that goes quiet is dropped on a timeout, so it cannot hold a
//!   thread forever;
//! - the number of connections being served at once is capped, so a flood
//!   costs a bounded number of threads rather than one per socket;
//! - a batch is capped, because one request that unrolls into a million is the
//!   same attack wearing a different hat.
//!
//! An error NEVER carries anything the caller did not already send. A chain's
//! refusal reaches the client as a JSON-RPC error object and the node's own
//! failures reach it as a status code, because a client that can read this
//! node's internals through its error strings is a client that has been handed
//! a map.

use std::collections::BTreeMap;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream, ToSocketAddrs};
#[cfg(unix)]
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, OnceLock, RwLock};
use std::time::{Duration, Instant};

use serde_json::{json, Value};

use crate::vm::{Error, Vm};

/// Callback for node-level JSON-RPC methods (`info.getNodeID`, `info.peers`,
/// `info.getCommittee`, `hanzo.getCloudState`, etc.).
pub type InfoHandler = Arc<dyn Fn(&str, &Value) -> Option<Result<Value, Error>> + Send + Sync>;

/// Callback returning a public, sanitized JSON snapshot (e.g. committee or
/// Cloud HA state). Every value returned through public RPC endpoints is
/// additionally filtered by [`sanitize_public_value`] to guarantee zero
/// private LAN IP, internal hostname, or credential leakage.
pub type PublicStateProvider = Arc<dyn Fn() -> Value + Send + Sync>;

static CLOUD_STATE_PROVIDER: OnceLock<RwLock<Option<PublicStateProvider>>> = OnceLock::new();

/// Register a process-wide sanitized public Cloud HA state provider consumed
/// by `:19630` (`GET /v1/cloud/state` and `hanzo.getCloudState`).
pub fn register_cloud_state_provider(provider: PublicStateProvider) {
    let cell = CLOUD_STATE_PROVIDER.get_or_init(|| RwLock::new(None));
    if let Ok(mut w) = cell.write() {
        *w = Some(provider);
    }
}

/// Read the latest public Cloud HA state from the registered provider, if any,
/// passing it through [`sanitize_public_value`].
pub fn current_cloud_state() -> Option<Value> {
    let cell = CLOUD_STATE_PROVIDER.get()?;
    let guard = cell.read().ok()?;
    let mut val = guard.as_ref()?();
    sanitize_public_value(&mut val);
    Some(val)
}

/// A process-wide provider of one chain's methods under one prefix.
pub type MethodProvider = Arc<dyn Fn(&str, &Value) -> Result<Value, String> + Send + Sync>;

static METHOD_PROVIDERS: RwLock<Vec<(String, &str, MethodProvider)>> = RwLock::new(Vec::new());

/// Serve every method of the chain `alias` that starts with `prefix` from
/// `provider`. The first registration of an alias and prefix stands.
pub fn register_method_provider(alias: &str, prefix: &'static str, provider: MethodProvider) {
    if let Ok(mut all) = METHOD_PROVIDERS.write() {
        all.push((alias.to_string(), prefix, provider));
    }
}

fn method_provider(alias: &str, method: &str) -> Option<MethodProvider> {
    let all = METHOD_PROVIDERS.read().ok()?;
    all.iter()
        .find(|(a, p, _)| a.eq_ignore_ascii_case(alias) && method.starts_with(p))
        .map(|(_, _, provider)| provider.clone())
}

/// Keys that must never appear in any public blockchain/RPC state payload.
const FORBIDDEN_PUBLIC_KEYS: &[&str] = &[
    "addr",
    "address_ip",
    "ip",
    "private_ip",
    "lan_ip",
    "host",
    "hostname",
    "mesh",
    "rpc",
    "listen",
    "quasar_listen",
    "quasar_advertise",
    "peers_addr",
    "token",
    "secret",
    "password",
    "private_key",
    "signing_key",
    "seed",
    "mnemonic",
    "cookie",
    "authorization",
];

/// Returns `true` if `s` contains an RFC1918 / loopback IPv4 literal or
/// `.local` / `.internal` host pattern that must never be published on-chain
/// or over public RPC.
pub fn contains_private_network_leak(s: &str) -> bool {
    let low = s.to_ascii_lowercase();
    if low.contains(".local")
        || low.contains(".internal")
        || low.contains(".svc.cluster")
        || low.contains("127.0.0.")
        || low.contains("localhost")
    {
        return true;
    }
    // Scan for dotted-quad IPv4 literals in private/loopback/link-local ranges.
    let bytes = s.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i].is_ascii_digit() {
            let start = i;
            while i < bytes.len() && (bytes[i].is_ascii_digit() || bytes[i] == b'.') {
                i += 1;
            }
            let token = &s[start..i];
            let mut parts = token.split('.');
            if let (Some(a), Some(b), Some(c), Some(d), None) =
                (parts.next(), parts.next(), parts.next(), parts.next(), parts.next())
            {
                if let (Ok(o1), Ok(o2), Ok(_o3), Ok(_o4)) =
                    (a.parse::<u8>(), b.parse::<u8>(), c.parse::<u8>(), d.parse::<u8>())
                {
                    let is_private = o1 == 10
                        || o1 == 127
                        || (o1 == 192 && o2 == 168)
                        || (o1 == 172 && (16..=31).contains(&o2))
                        || (o1 == 169 && o2 == 254)
                        || (o1 == 100 && (64..=127).contains(&o2));
                    if is_private {
                        return true;
                    }
                }
            }
        } else {
            i += 1;
        }
    }
    false
}

/// Recursively scrub forbidden keys and private LAN IP / internal host strings
/// from any JSON payload before it is served on public RPC surfaces.
pub fn sanitize_public_value(val: &mut Value) {
    match val {
        Value::Object(map) => {
            map.retain(|k, _| {
                let low = k.to_ascii_lowercase();
                !FORBIDDEN_PUBLIC_KEYS.iter().any(|bad| low == *bad)
            });
            for v in map.values_mut() {
                sanitize_public_value(v);
            }
        }
        Value::Array(items) => {
            for item in items.iter_mut() {
                sanitize_public_value(item);
            }
        }
        Value::String(s) => {
            if contains_private_network_leak(s) {
                *s = "[redacted]".to_string();
            }
        }
        _ => {}
    }
}

/// The largest request body this server will read.
///
/// A signed transaction is a few kilobytes; a megabyte is generous for a batch
/// of them and small enough that a thousand concurrent liars cannot exhaust
/// memory.
pub const BODY_MAX: usize = 1024 * 1024;

/// The most requests one batch may carry.
pub const BATCH_MAX: usize = 64;

/// How long a connection may be silent before it is dropped.
pub const IDLE_TIMEOUT: Duration = Duration::from_secs(30);

/// How many connections are served at once.
pub const CONNECTIONS_MAX: usize = 128;

/// The header block a client may send before it is judged hostile.
const HEAD_MAX: usize = 16 * 1024;

/// The JSON-RPC codes this server uses. They are the specification's, so a
/// client's own error handling works without knowing anything about Lux.
mod code {
    pub const PARSE: i64 = -32700;
    pub const REQUEST: i64 = -32600;
    pub const NO_METHOD: i64 = -32601;
    pub const PARAMS: i64 = -32602;
    pub const INTERNAL: i64 = -32603;
}

/// The largest answer read back from an archive. Larger than a request,
/// because a log query can be; bounded, because an archive that claimed a
/// terabyte would otherwise be believed.
const ARCHIVE_MAX: usize = 16 * 1024 * 1024;

/// Maximum time to establish a TCP connection to an upstream archive.
const ARCHIVE_CONNECT_TIMEOUT: Duration = Duration::from_secs(2);

/// Maximum time to write a request or read a response from an upstream archive.
const ARCHIVE_IO_TIMEOUT: Duration = Duration::from_secs(5);

/// The longest chain name a path may carry. A CB58 blockchain id is 50.
const ALIAS_MAX: usize = 64;

/// Discovery metadata for one logical chain served by [`Rpc`] on `GET /v1/chains`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ChainMeta {
    /// Canonical uppercase chain identifier (e.g. `"C"`, `"HANZO"`, `"ZOO"`, `"Q"`, `"B"`, `"M"`, `"F"`, `"Z"`, `"A"`).
    pub id: String,
    /// Human-readable chain name (e.g. `"lux/mainnet"`, `"Q-Chain"`, `"B-Chain"`).
    pub name: String,
    /// All route aliases bound to this logical chain (e.g. `["M", "T"]`, `["C", "C-MAINNET"]`).
    pub aliases: Vec<String>,
    /// `"evm"` or `"native"`.
    pub chain_type: String,
    /// Specialized VM role (`"evm"`, `"quasar"`, `"bridge"`, `"mpc"`, `"fhe"`, `"zk"`, `"ai"`).
    pub kind: String,
    pub brand: Option<String>,
    pub network: Option<String>,
    pub network_id: Option<u32>,
    pub chain_id: Option<u64>,
}

impl ChainMeta {
    /// Construct discovery metadata for a native chain VM (`Q`, `B`, `M`/`T`, `F`, `Z`, `A`).
    pub fn native(
        id: impl Into<String>,
        name: impl Into<String>,
        kind: impl Into<String>,
        aliases: Vec<String>,
    ) -> Self {
        Self {
            id: id.into(),
            name: name.into(),
            aliases,
            chain_type: "native".to_string(),
            kind: kind.into(),
            brand: None,
            network: None,
            network_id: None,
            chain_id: None,
        }
    }

    /// Construct discovery metadata for an EVM chain slot.
    pub fn evm(
        id: impl Into<String>,
        name: impl Into<String>,
        brand: impl Into<String>,
        network: impl Into<String>,
        network_id: u32,
        chain_id: u64,
        aliases: Vec<String>,
    ) -> Self {
        Self {
            id: id.into(),
            name: name.into(),
            aliases,
            chain_type: "evm".to_string(),
            kind: "evm".to_string(),
            brand: Some(brand.into()),
            network: Some(network.into()),
            network_id: Some(network_id),
            chain_id: Some(chain_id),
        }
    }

    fn infer(alias: &str, vm: &dyn Vm) -> Self {
        let up = alias.to_ascii_uppercase();
        let ver = vm.version().to_ascii_lowercase();
        let (chain_type, kind, name) = if ver.contains("qchain") {
            ("native", "quasar", "Q-Chain".to_string())
        } else if ver.contains("bchain") {
            ("native", "bridge", "B-Chain".to_string())
        } else if ver.contains("mchain") || ver.contains("tchain") {
            ("native", "mpc", "M-Chain".to_string())
        } else if ver.contains("fchain") {
            ("native", "fhe", "F-Chain".to_string())
        } else if ver.contains("zchain") {
            ("native", "zk", "Z-Chain".to_string())
        } else if ver.contains("achain") {
            ("native", "ai", "A-Chain".to_string())
        } else if ver.contains("pchain") || ver.contains("platform") {
            ("native", "platform", "P-Chain".to_string())
        } else if ver.contains("xchain") || ver.contains("exchange") {
            ("native", "exchange", "X-Chain".to_string())
        } else if ver.contains("dchain") || ver.contains("dex") {
            ("native", "dex", "D-Chain".to_string())
        } else if ver.contains("gchain") || ver.contains("graph") {
            ("native", "graph", "G-Chain".to_string())
        } else if ver.contains("kchain") || ver.contains("kms") {
            ("native", "kms", "K-Chain".to_string())
        } else if ver.contains("ochain") || ver.contains("oracle") {
            ("native", "oracle", "O-Chain".to_string())
        } else {
            ("evm", "evm", up.clone())
        };
        let chain_id = if chain_type == "evm" {
            vm.call("eth_chainId", &json!([]))
                .ok()
                .and_then(|v| v.as_str().map(str::to_string))
                .and_then(|s| u64::from_str_radix(s.trim_start_matches("0x"), 16).ok())
        } else {
            None
        };
        Self {
            id: up.clone(),
            name,
            aliases: vec![up],
            chain_type: chain_type.to_string(),
            kind: kind.to_string(),
            brand: None,
            network: None,
            network_id: None,
            chain_id,
        }
    }
}

/// Structured HTTP/ZAP response returned by [`Rpc::dispatch_http`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RpcResponse {
    pub status: u16,
    pub content_type: &'static str,
    pub body: Vec<u8>,
}

impl RpcResponse {
    pub const JSON_CT: &'static str = "application/json";
    pub const HTML_CT: &'static str = "text/html; charset=utf-8";

    pub fn json(status: u16, body: Vec<u8>) -> Self {
        Self { status, content_type: Self::JSON_CT, body }
    }

    pub fn json_value(status: u16, val: &Value) -> Self {
        let body = serde_json::to_vec(val).unwrap_or_else(|_| b"{}".to_vec());
        Self::json(status, body)
    }

    pub fn html(status: u16, body: Vec<u8>) -> Self {
        Self { status, content_type: Self::HTML_CT, body }
    }

    pub fn empty(status: u16) -> Self {
        Self { status, content_type: Self::JSON_CT, body: Vec::new() }
    }

    pub fn is_html(&self) -> bool {
        self.content_type == Self::HTML_CT
    }
}

/// The chains this node serves, and the answers that are the node's own rather
/// than any chain's.
pub struct Rpc {
    network: u64,
    version: String,
    chains: BTreeMap<String, Arc<dyn Vm>>,
    /// Discovery metadata keyed by canonical lowercase route alias.
    chain_meta: BTreeMap<String, ChainMeta>,
    /// Secondary route aliases pointing to a canonical lowercase route alias
    /// (so `GET /v1/chains` lists each logical chain once with all its aliases).
    alias_of: BTreeMap<String, String>,
    /// The chain served first, which `/` advertises as this node's RPC.
    primary: Option<String>,
    archive: Option<Archive>,
    info_handler: Option<InfoHandler>,
    committee_provider: Option<PublicStateProvider>,
    cloud_state_provider: Option<PublicStateProvider>,
}

/// Where calls this node cannot answer are sent: `http://host:port`.
#[derive(Clone, Debug)]
struct Archive {
    url: String,
    host: String,
    port: u16,
}

impl Archive {
    fn parse(url: &str) -> Result<Self, String> {
        let bad = |why: &str| format!("{url}: {why}");
        let rest =
            url.strip_prefix("http://").ok_or_else(|| bad("an archive is http://host:port"))?;
        let rest = rest.trim_end_matches('/');
        if rest.contains('/') {
            return Err(bad("an archive is a host and a port, with no path"));
        }
        // Everything here reaches a request line, so nothing that could end one.
        if !rest.bytes().all(|b| b.is_ascii_alphanumeric() || b".-:[]".contains(&b)) {
            return Err(bad("not a host"));
        }
        let (host, port) = match rest.rsplit_once(':').filter(|(h, _)| !h.ends_with(':')) {
            Some((h, p)) if !h.is_empty() => {
                (h, p.parse::<u16>().map_err(|e| bad(&format!("port: {e}")))?)
            }
            _ => (rest, 80),
        };
        if host.is_empty() {
            return Err(bad("no host"));
        }
        Ok(Self { url: url.to_string(), host: host.to_string(), port })
    }
}

impl Rpc {
    /// A server for network `network`, reporting itself as `version` — the
    /// client, as `web3_clientVersion` names it.
    pub fn new(network: u64, version: impl Into<String>) -> Self {
        Self {
            network,
            version: version.into(),
            chains: BTreeMap::new(),
            chain_meta: BTreeMap::new(),
            alias_of: BTreeMap::new(),
            primary: None,
            archive: None,
            info_handler: None,
            committee_provider: None,
            cloud_state_provider: None,
        }
    }

    /// Attach a handler for node-level JSON-RPC methods on `/v1/info`.
    pub fn with_info_handler(mut self, handler: InfoHandler) -> Self {
        self.info_handler = Some(handler);
        self
    }

    /// Attach a provider for `GET /v1/committee` (sanitized public committee).
    pub fn with_committee_provider(mut self, provider: PublicStateProvider) -> Self {
        self.committee_provider = Some(provider);
        self
    }

    /// Attach a provider for `GET /v1/cloud/state` and `hanzo.getCloudState`.
    pub fn with_cloud_state_provider(mut self, provider: PublicStateProvider) -> Self {
        self.cloud_state_provider = Some(provider);
        self
    }

    /// Send what this node cannot answer to the archive at `url`, under the
    /// chain name it was asked by.
    pub fn with_archive(mut self, url: &str) -> Result<Self, String> {
        self.archive = Some(Archive::parse(url)?);
        Ok(self)
    }

    /// Serve `vm` at `/v1/chain/<name>`.
    ///
    /// The name is the node's to give, not the chain's: one EVM is Lux's
    /// C-chain on one node and a brand's chain on another.
    pub fn with(mut self, name: &str, vm: Arc<dyn Vm>) -> Self {
        let key = name.to_ascii_lowercase();
        let meta = ChainMeta::infer(&key, vm.as_ref());
        self.primary.get_or_insert_with(|| key.clone());
        self.chains.insert(key.clone(), vm);
        self.chain_meta.entry(key).or_insert(meta);
        self
    }

    /// Serve `vm` at `/v1/chain/<name>` with explicit [`ChainMeta`] discovery metadata.
    pub fn with_meta(mut self, name: &str, vm: Arc<dyn Vm>, meta: ChainMeta) -> Self {
        let key = name.to_ascii_lowercase();
        self.primary.get_or_insert_with(|| key.clone());
        self.chains.insert(key.clone(), vm);
        self.chain_meta.insert(key.clone(), meta);
        self.alias_of.remove(&key);
        self
    }

    /// Register a secondary route alias (e.g. `"t"` -> `"m"`, `"c-mainnet"` -> `"c"`)
    /// pointing to the same `vm` instance without duplicating the entry in `GET /v1/chains`.
    pub fn with_alias(mut self, alias: &str, canonical: &str, vm: Arc<dyn Vm>) -> Self {
        let alias_key = alias.to_ascii_lowercase();
        let canon_key = canonical.to_ascii_lowercase();
        self.chains.insert(alias_key.clone(), vm);
        if alias_key != canon_key {
            self.alias_of.insert(alias_key.clone(), canon_key.clone());
            if let Some(meta) = self.chain_meta.get_mut(&canon_key) {
                let up = alias.to_ascii_uppercase();
                if !meta.aliases.iter().any(|a| a.eq_ignore_ascii_case(&up)) {
                    meta.aliases.push(up);
                }
            }
        }
        self
    }

    pub fn chain(&self, alias: &str) -> Option<&Arc<dyn Vm>> {
        self.chains.get(&alias.to_ascii_lowercase())
    }

    pub(crate) fn network_id(&self) -> u64 {
        self.network
    }

    pub(crate) fn canonical_chains(&self) -> Vec<(String, ChainMeta, Arc<dyn Vm>)> {
        let mut out = Vec::new();
        for (key, vm) in &self.chains {
            if self.alias_of.contains_key(key) {
                continue;
            }
            let meta = self
                .chain_meta
                .get(key)
                .cloned()
                .unwrap_or_else(|| ChainMeta::infer(key, vm.as_ref()));
            out.push((key.clone(), meta, vm.clone()));
        }
        out
    }

    pub(crate) fn resolve_chain_entry(&self, id_or_alias: &str) -> Option<(ChainMeta, Arc<dyn Vm>)> {
        let key = id_or_alias.to_ascii_lowercase();
        let canonical = self.alias_of.get(&key).cloned().unwrap_or(key);
        let vm = self.chains.get(&canonical)?.clone();
        let meta = self
            .chain_meta
            .get(&canonical)
            .cloned()
            .unwrap_or_else(|| ChainMeta::infer(&canonical, vm.as_ref()));
        Some((meta, vm))
    }

    /// Wrap the in-process RPC dispatcher without binding a plaintext HTTP TCP
    /// socket (used when `HANZO_ZAP_ONLY=1` routes all chain RPCs over Pure-PQ ZAP).
    pub fn in_process_only(self) -> Serving {
        Serving {
            addr: SocketAddr::from(([0, 0, 0, 0], 0)),
            running: Arc::new(AtomicBool::new(false)),
            #[cfg(unix)]
            wake_wr: None,
            rpc: Arc::new(self),
            thread: None,
        }
    }

    /// Bind and serve until the returned handle is stopped.
    pub fn listen(self, bind: SocketAddr) -> std::io::Result<Serving> {
        let listener = TcpListener::bind(bind)?;
        let addr = listener.local_addr()?;
        #[cfg(unix)]
        listener.set_nonblocking(true)?;
        #[cfg(unix)]
        let (wake_rd, wake_wr) = make_wake_pipe()?;

        let running = Arc::new(AtomicBool::new(true));
        let live = Arc::new(AtomicUsize::new(0));
        let node = Arc::new(self);
        let rpc = node.clone();

        let stop = running.clone();
        let thread = std::thread::spawn(move || {
            #[cfg(unix)]
            {
                let mut pfds = [
                    libc::pollfd {
                        fd: listener.as_raw_fd(),
                        events: libc::POLLIN,
                        revents: 0,
                    },
                    libc::pollfd {
                        fd: wake_rd.as_raw_fd(),
                        events: libc::POLLIN,
                        revents: 0,
                    },
                ];
                while stop.load(Ordering::Acquire) {
                    pfds[0].revents = 0;
                    pfds[1].revents = 0;
                    // SAFETY: `pfds` holds 2 valid open FDs (`listener` and `wake_rd`).
                    // Blocking in `poll(-1)` keeps idle CPU at 0% while waking immediately
                    // on incoming sockets or `Serving::stop()`.
                    let rc = unsafe { libc::poll(pfds.as_mut_ptr(), 2, -1) };
                    if !stop.load(Ordering::Acquire) {
                        break;
                    }
                    if rc < 0 {
                        let err = std::io::Error::last_os_error();
                        if err.kind() == std::io::ErrorKind::Interrupted {
                            continue;
                        }
                        std::thread::sleep(Duration::from_millis(50));
                        continue;
                    }
                    if (pfds[1].revents & (libc::POLLIN | libc::POLLHUP | libc::POLLERR)) != 0 {
                        break;
                    }
                    if (pfds[0].revents & libc::POLLIN) != 0 {
                        loop {
                            if !stop.load(Ordering::Acquire) {
                                break;
                            }
                            match listener.accept() {
                                Ok((stream, _)) => {
                                    // Accepted sockets inherit non-blocking mode on BSD/macOS.
                                    let _ = stream.set_nonblocking(false);
                                    if live.load(Ordering::Relaxed) >= CONNECTIONS_MAX {
                                        drop(stream);
                                        continue;
                                    }
                                    live.fetch_add(1, Ordering::Relaxed);
                                    let node = node.clone();
                                    let live = live.clone();
                                    std::thread::spawn(move || {
                                        let _ = serve(&node, stream);
                                        live.fetch_sub(1, Ordering::Relaxed);
                                    });
                                }
                                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => break,
                                Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                                Err(_) => {
                                    std::thread::sleep(Duration::from_millis(50));
                                    break;
                                }
                            }
                        }
                    }
                }
            }
            #[cfg(not(unix))]
            {
                while stop.load(Ordering::Acquire) {
                    match listener.accept() {
                        Ok((stream, _)) => {
                            if !stop.load(Ordering::Acquire) {
                                drop(stream);
                                break;
                            }
                            let _ = stream.set_nonblocking(false);
                            if live.load(Ordering::Relaxed) >= CONNECTIONS_MAX {
                                drop(stream);
                                continue;
                            }
                            live.fetch_add(1, Ordering::Relaxed);
                            let node = node.clone();
                            let live = live.clone();
                            std::thread::spawn(move || {
                                let _ = serve(&node, stream);
                                live.fetch_sub(1, Ordering::Relaxed);
                            });
                        }
                        Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                        Err(_) => {
                            if !stop.load(Ordering::Acquire) {
                                break;
                            }
                            std::thread::sleep(Duration::from_millis(50));
                        }
                    }
                }
            }
        });

        Ok(Serving {
            addr,
            running,
            rpc,
            #[cfg(unix)]
            wake_wr: Some(wake_wr),
            thread: Some(thread),
        })
    }

    /// Answer one JSON-RPC request. `alias` is the chain the URL named, or
    /// `None` for a call to the node itself.
    fn answer(&self, alias: Option<&str>, request: &Value) -> Option<Value> {
        let id = request.get("id").cloned();
        // A request without an id is a notification: it is answered by doing
        // the work and saying nothing.
        let quiet = id.is_none();

        let Some(method) = request.get("method").and_then(|m| m.as_str()) else {
            return (!quiet).then(|| fail(id, code::REQUEST, "no method"));
        };
        let params = request.get("params").cloned().unwrap_or(json!([]));

        let outcome = match alias {
            None => self.node_call(method, &params),
            // The client is the node, whichever chain was asked.
            Some(name) if method == "web3_clientVersion" && self.chain(name).is_some() => {
                Ok(json!(self.version))
            }
            Some(name) => {
                let answered = match (method_provider(name, method), self.chain(name)) {
                    (Some(provide), _) => provide(method, &params).map_err(Error::Invalid),
                    (None, Some(vm)) => vm.call(method, &params),
                    (None, None) => Err(Error::NotFound),
                };
                match answered {
                    // What this node does not hold, an archive may.
                    Err(Error::BadRequest(_) | Error::NoMethod(_) | Error::NotFound) => {
                        if let Some(archived) = self.forward(name, request) {
                            return Some(archived);
                        }
                        answered
                    }
                    other => other,
                }
            }
        };

        if quiet {
            return None;
        }
        Some(match outcome {
            Ok(result) => json!({"jsonrpc": "2.0", "id": id, "result": result}),
            Err(e) => {
                let (c, message) = match &e {
                    Error::NoMethod(m) => {
                        (code::NO_METHOD, format!("the method {m} does not exist"))
                    }
                    Error::BadRequest(w) => (code::PARAMS, w.clone()),
                    Error::Malformed(w) => (code::PARAMS, w.clone()),
                    Error::NotFound => (code::INTERNAL, "not found".into()),
                    Error::Empty => (code::INTERNAL, "nothing to build".into()),
                    Error::Invalid(w) | Error::Unavailable(w) => (code::INTERNAL, w.clone()),
                };
                fail(id, c, &message)
            }
        })
    }

    /// The methods that belong to the node rather than to a chain.
    fn node_call(&self, method: &str, params: &Value) -> Result<Value, Error> {
        match method {
            "info.getNodeVersion" => Ok(json!({
                "version": self.version,
                "vmVersions": self.chains.iter()
                    .map(|(k, v)| (k.to_ascii_uppercase(), Value::String(v.version())))
                    .collect::<serde_json::Map<_, _>>(),
            })),
            "info.getNetworkID" => Ok(json!({"networkID": self.network.to_string()})),
            "info.getBlockchainID" => Ok(json!({
                "blockchains": self.chains.keys().map(|k| k.to_ascii_uppercase()).collect::<Vec<_>>(),
            })),
            "info.getChains" => Ok(self.chains_json()),
            "hanzo.getCloudState" | "quasar.getState" => Ok(self.cloud_state_json()),
            other => {
                if let Some(ref handler) = self.info_handler {
                    if let Some(res) = handler(other, params) {
                        return res.map(|mut v| {
                            sanitize_public_value(&mut v);
                            v
                        });
                    }
                }
                Err(Error::NoMethod(other.to_string()))
            }
        }
    }

    fn committee_json(&self) -> Value {
        let mut val = match &self.committee_provider {
            Some(p) => p(),
            None => json!({"chains": []}),
        };
        sanitize_public_value(&mut val);
        val
    }

    fn cloud_state_json(&self) -> Value {
        let mut val = if let Some(ref p) = self.cloud_state_provider {
            p()
        } else if let Some(global) = current_cloud_state() {
            global
        } else {
            json!({
                "status": "unavailable",
                "committee": self.committee_json(),
            })
        };
        sanitize_public_value(&mut val);
        val
    }

    /// Ask the archive, under the name this node was asked by.
    fn forward(&self, name: &str, request: &Value) -> Option<Value> {
        self.archive.as_ref().and_then(|a| proxy(a, name, request))
    }

    /// Auto-discovery payload served by `GET /v1/chains` and `info.getChains`.
    /// Lists every active EVM and native chain with type, RPC paths, and live height.
    pub fn chains_json(&self) -> Value {
        let mut entries = Vec::new();
        let mut evm_count = 0usize;
        let mut native_count = 0usize;

        for (key, vm) in &self.chains {
            if self.alias_of.contains_key(key) {
                continue;
            }
            let meta = self
                .chain_meta
                .get(key)
                .cloned()
                .unwrap_or_else(|| ChainMeta::infer(key, vm.as_ref()));
            if meta.chain_type == "evm" {
                evm_count += 1;
            } else {
                native_count += 1;
            }
            let tip_id = vm.last_accepted();
            let height = vm.get(&tip_id).map(|b| b.height()).unwrap_or(0);
            let healthy = vm.health().is_ok();
            let primary_route = &meta.id;
            let aliases = if meta.aliases.is_empty() {
                vec![primary_route.clone()]
            } else {
                meta.aliases.clone()
            };
            let alias_rpc_paths: Vec<String> =
                aliases.iter().map(|a| format!("/v1/chain/{a}/rpc")).collect();

            let mut item = json!({
                "id": meta.id,
                "name": meta.name,
                "aliases": aliases,
                "type": meta.chain_type,
                "kind": meta.kind,
                "vm": vm.version(),
                "rpcPath": format!("/v1/chain/{primary_route}/rpc"),
                "extRpcPath": format!("/ext/bc/{primary_route}/rpc"),
                "aliasRpcPaths": alias_rpc_paths,
                "healthPath": format!("/v1/chain/{primary_route}/health"),
                "height": height,
                "tipHash": format!("0x{}", alloy_primitives::hex::encode(tip_id)),
                "healthy": healthy,
            });
            if let Some(brand) = meta.brand {
                item["brand"] = json!(brand);
            }
            if let Some(network) = meta.network {
                item["network"] = json!(network);
            }
            if let Some(net_id) = meta.network_id {
                item["networkId"] = json!(net_id);
            }
            if let Some(cid) = meta.chain_id {
                item["chainId"] = json!(cid);
            }
            entries.push(item);
        }

        let mut val = json!({
            "networkId": self.network,
            "version": self.version,
            "count": entries.len(),
            "evmCount": evm_count,
            "nativeCount": native_count,
            "chains": entries,
        });
        sanitize_public_value(&mut val);
        val
    }

    /// What `/` advertises: the chains this node serves, each under the name it
    /// answers to, and nothing it does not.
    fn directory(&self) -> Value {
        let chains: serde_json::Map<String, Value> =
            self.chains.keys().map(|k| (k.clone(), json!(format!("/v1/chain/{k}")))).collect();
        let mut endpoints = json!({
            "info": "/v1/info",
            "chains": "/v1/chains",
            "health": "/v1/health",
            "committee": "/v1/committee",
            "cloudState": "/v1/cloud/state",
        });
        if let Some(primary) = &self.primary {
            endpoints["rpc"] = json!(format!("/v1/chain/{primary}"));
        }
        json!({
            "networkId": self.network,
            "ready": true,
            "mode": "light",
            "version": self.version,
            "crypto_suite": "mlkem1024-mldsa65",
            "kem": "ML-KEM-1024",
            "sig": "ML-DSA-65",
            "archiveRpc": self.archive.as_ref().map(|a| a.url.clone()),
            "chains": chains,
            "endpoints": endpoints,
        })
    }

    fn health(&self) -> (u16, Value) {
        let sick: Vec<&str> = self
            .chains
            .iter()
            .filter(|(_, v)| v.health().is_err())
            .map(|(k, _)| k.as_str())
            .collect();
        if sick.is_empty() {
            (
                200,
                json!({
                    "healthy": true,
                    "crypto_suite": "mlkem1024-mldsa65",
                    "kem": "ML-KEM-1024",
                    "sig": "ML-DSA-65",
                }),
            )
        } else {
            // Fail closed: an unhealthy chain answers with a status a load
            // balancer acts on, not a 200 carrying bad news in its body.
            (
                503,
                json!({
                    "healthy": false,
                    "failing": sick,
                    "crypto_suite": "mlkem1024-mldsa65",
                    "kem": "ML-KEM-1024",
                    "sig": "ML-DSA-65",
                }),
            )
        }
    }

    /// Direct in-process RPC dispatch used by both the loopback HTTP listener and
    /// the Pure-PQ native binary ZAP listener (zero HTTP on the wire).
    ///
    /// Returns `(status, payload_bytes)`. Status `204` with empty bytes indicates
    /// a JSON-RPC notification / all-notification batch with no response body.
    pub fn dispatch(&self, method: &str, path: &str, body: &[u8]) -> (u16, Vec<u8>) {
        let r = self.dispatch_http(method, path, None, body);
        (r.status, r.body)
    }

    /// Host-aware in-process HTTP/ZAP dispatcher serving JSON-RPC (`/v1/info`,
    /// `/v1/chain/*`), discovery (`/v1/chains`, `/v1/health`, `/v1/committee`,
    /// `/v1/cloud/state`), and the embedded pure-Rust SSR HTML + JSON blockchain
    /// explorer (`/`, `/explore`, `/chain/{id}`, `/chain/{id}/block/{ref}`,
    /// `/v1/explore/chains`, `/v1/explore/chain/{id}/blocks`).
    pub fn dispatch_http(
        &self,
        method: &str,
        path: &str,
        host: Option<&str>,
        body: &[u8],
    ) -> RpcResponse {
        let query = path.split_once('?').map(|(_, q)| q);
        let target = route(path);
        match target {
            Route::Directory => {
                if method.eq_ignore_ascii_case("GET") && crate::explorer::is_explorer_host(host) {
                    crate::explorer::handle_overview(self, host)
                } else {
                    RpcResponse::json_value(200, &self.directory())
                }
            }
            Route::ExploreOverview => {
                if !method.eq_ignore_ascii_case("GET") {
                    return RpcResponse::json_value(405, &json!({"error": "use GET"}));
                }
                crate::explorer::handle_overview(self, host)
            }
            Route::ExploreChain(ref id) => {
                if !method.eq_ignore_ascii_case("GET") {
                    return RpcResponse::json_value(405, &json!({"error": "use GET"}));
                }
                crate::explorer::handle_chain_page(self, host, id, query)
            }
            Route::ExploreBlock(ref id, ref selector) => {
                if !method.eq_ignore_ascii_case("GET") {
                    return RpcResponse::json_value(405, &json!({"error": "use GET"}));
                }
                crate::explorer::handle_block_page(self, host, id, selector)
            }
            Route::ExploreApiChains => {
                if !method.eq_ignore_ascii_case("GET") {
                    return RpcResponse::json_value(405, &json!({"error": "use GET"}));
                }
                crate::explorer::handle_api_chains(self, host)
            }
            Route::ExploreApiChainBlocks(ref id) => {
                if !method.eq_ignore_ascii_case("GET") {
                    return RpcResponse::json_value(405, &json!({"error": "use GET"}));
                }
                crate::explorer::handle_api_chain_blocks(self, host, id, query)
            }
            Route::ExploreApiChainBlock(ref id, ref selector) => {
                if !method.eq_ignore_ascii_case("GET") {
                    return RpcResponse::json_value(405, &json!({"error": "use GET"}));
                }
                crate::explorer::handle_api_chain_block(self, host, id, selector)
            }
            Route::Chains => RpcResponse::json_value(200, &self.chains_json()),
            Route::Health => {
                let (status, body) = self.health();
                RpcResponse::json_value(status, &body)
            }
            Route::Committee => RpcResponse::json_value(200, &self.committee_json()),
            Route::CloudState => RpcResponse::json_value(200, &self.cloud_state_json()),
            Route::ChainHealth(ref alias) => {
                if let Some(vm) = self.chain(alias) {
                    let healthy = vm.health().is_ok();
                    let status = if healthy { 200 } else { 503 };
                    RpcResponse::json_value(
                        status,
                        &json!({
                            "chain": alias,
                            "healthy": healthy,
                        }),
                    )
                } else {
                    RpcResponse::json_value(
                        404,
                        &json!({"error": format!("no such chain: {alias}")}),
                    )
                }
            }
            Route::Node | Route::Chain(_) if !method.eq_ignore_ascii_case("POST") => {
                RpcResponse::json_value(405, &json!({"error": "use POST"}))
            }
            Route::Chain(ref alias) if self.chain(alias).is_none() && self.archive.is_none() => {
                let id = serde_json::from_slice::<Value>(body).ok().and_then(|v| v.get("id").cloned());
                RpcResponse::json_value(
                    404,
                    &fail(id, code::NO_METHOD, &format!("no such chain: {alias}")),
                )
            }
            Route::Node | Route::Chain(_) => {
                if body.len() > BODY_MAX {
                    return RpcResponse::json_value(413, &json!({"error": reason(413)}));
                }
                let alias = match &target {
                    Route::Chain(a) => Some(a.clone()),
                    _ => None,
                };
                let Ok(parsed) = serde_json::from_slice::<Value>(body) else {
                    return RpcResponse::json_value(200, &fail(None, code::PARSE, "not JSON"));
                };
                let answer = match &parsed {
                    Value::Array(batch) if batch.len() > BATCH_MAX => {
                        fail(None, code::REQUEST, "batch too large")
                    }
                    Value::Array(batch) => {
                        let answers: Vec<Value> = batch
                            .iter()
                            .filter_map(|one| self.answer(alias.as_deref(), one))
                            .collect();
                        if answers.is_empty() {
                            return RpcResponse::empty(204);
                        }
                        Value::Array(answers)
                    }
                    Value::Object(_) => match self.answer(alias.as_deref(), &parsed) {
                        Some(a) => a,
                        None => return RpcResponse::empty(204),
                    },
                    _ => fail(None, code::REQUEST, "a request is an object or an array"),
                };
                RpcResponse::json_value(200, &answer)
            }
            Route::Unknown => RpcResponse::json_value(404, &json!({"error": "no such endpoint"})),
        }
    }
}

fn fail(id: Option<Value>, code: i64, message: &str) -> Value {
    json!({"jsonrpc": "2.0", "id": id, "error": {"code": code, "message": message}})
}

#[cfg(unix)]
fn make_wake_pipe() -> std::io::Result<(OwnedFd, OwnedFd)> {
    let mut fds = [0 as libc::c_int; 2];
    // SAFETY: `fds` is a valid 2-element stack buffer for `pipe(2)`.
    if unsafe { libc::pipe(fds.as_mut_ptr()) } != 0 {
        return Err(std::io::Error::last_os_error());
    }
    // SAFETY: `pipe(2)` succeeded and returned two newly opened unique FDs.
    let rd = unsafe { OwnedFd::from_raw_fd(fds[0]) };
    let wr = unsafe { OwnedFd::from_raw_fd(fds[1]) };
    for fd in [&rd, &wr] {
        // SAFETY: Setting CLOEXEC and NONBLOCK on our freshly created pipe FDs.
        unsafe {
            let flags = libc::fcntl(fd.as_raw_fd(), libc::F_GETFD);
            if flags >= 0 {
                let _ = libc::fcntl(fd.as_raw_fd(), libc::F_SETFD, flags | libc::FD_CLOEXEC);
            }
            let status = libc::fcntl(fd.as_raw_fd(), libc::F_GETFL);
            if status >= 0 {
                let _ = libc::fcntl(fd.as_raw_fd(), libc::F_SETFL, status | libc::O_NONBLOCK);
            }
        }
    }
    Ok((rd, wr))
}

/// A running server. Dropping it stops the listener and joins its thread, so a
/// server cannot outlive the thing that started it.
pub struct Serving {
    addr: SocketAddr,
    running: Arc<AtomicBool>,
    #[cfg(unix)]
    wake_wr: Option<OwnedFd>,
    rpc: Arc<Rpc>,
    thread: Option<std::thread::JoinHandle<()>>,
}

impl Serving {
    pub fn addr(&self) -> SocketAddr {
        self.addr
    }

    /// True when a plaintext HTTP TCP listener is bound (`false` in ZAP-only mode).
    pub fn has_http_listener(&self) -> bool {
        self.thread.is_some()
    }

    /// Shared in-process RPC dispatcher backing this server.
    pub fn rpc(&self) -> Arc<Rpc> {
        self.rpc.clone()
    }

    pub fn stop(&self) {
        if !self.running.swap(false, Ordering::AcqRel) {
            return;
        }
        #[cfg(unix)]
        if let Some(ref fd) = self.wake_wr {
            let byte: u8 = 1;
            // SAFETY: `fd` is an open non-blocking pipe write end; writing 1 byte wakes `poll`.
            let _ = unsafe { libc::write(fd.as_raw_fd(), (&byte as *const u8).cast(), 1) };
        }
        #[cfg(not(unix))]
        {
            let wake = if self.addr.ip().is_unspecified() {
                if self.addr.is_ipv4() {
                    SocketAddr::from(([127, 0, 0, 1], self.addr.port()))
                } else {
                    SocketAddr::from(([0, 0, 0, 0, 0, 0, 0, 1], self.addr.port()))
                }
            } else {
                self.addr
            };
            let _ = TcpStream::connect_timeout(&wake, Duration::from_millis(200));
        }
    }
}

impl Drop for Serving {
    fn drop(&mut self) {
        self.stop();
        if let Some(t) = self.thread.take() {
            let _ = t.join();
        }
    }
}

/// What a client asked for.
struct Request {
    method: String,
    path: String,
    host: Option<String>,
    body: Vec<u8>,
}

/// Read one request, answer it, and close.
///
/// One request per connection: keep-alive is a state machine whose failure mode
/// is a desynchronised stream, and a node's RPC is not the place to earn that.
/// The client is told `Connection: close` so it knows.
fn serve(node: &Rpc, stream: TcpStream) -> std::io::Result<()> {
    stream.set_read_timeout(Some(IDLE_TIMEOUT))?;
    stream.set_write_timeout(Some(IDLE_TIMEOUT))?;

    let request = match read_request(&stream) {
        Ok(r) => r,
        Err(status) => return respond(&stream, status, &json!({"error": reason(status)})),
    };

    let resp = node.dispatch_http(
        &request.method,
        &request.path,
        request.host.as_deref(),
        &request.body,
    );
    if resp.status == 204 && resp.body.is_empty() {
        return respond_empty(&stream);
    }
    respond_http(&stream, &resp)
}

/// Where a path points.
#[derive(Debug, PartialEq, Eq)]
enum Route {
    Directory,
    ExploreOverview,
    ExploreChain(String),
    ExploreBlock(String, String),
    ExploreApiChains,
    ExploreApiChainBlocks(String),
    ExploreApiChainBlock(String, String),
    Chains,
    Health,
    Committee,
    CloudState,
    ChainHealth(String),
    Node,
    Chain(String),
    Unknown,
}

fn is_safe_alias(alias: &str) -> bool {
    !alias.is_empty()
        && alias.len() <= ALIAS_MAX
        && alias.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

fn is_safe_block_ref(selector: &str) -> bool {
    !selector.is_empty()
        && selector.len() <= 66
        && selector.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

/// Resolve a path.
///
/// `/v1/chain/c`, `/v1/chain/C/rpc`, and `/ext/bc/C/rpc` are the same route:
/// the running node serves `/v1/chain/<name>` and Lux/Avalanche RPC clients
/// call `/ext/bc/<name>/rpc` (including `/ext/bc/Q/rpc` for Q-Chain).
fn route(path: &str) -> Route {
    let path = path.split('?').next().unwrap_or(path);
    let parts: Vec<&str> = path.split('/').filter(|s| !s.is_empty()).collect();
    // A chain is named in letters, digits, `-` and `_`. Anything else — `..`,
    // an encoded slash — is refused here, because a name this node does not
    // serve is forwarded to the archive in a path of its own.
    if let ["v1", "bc" | "chain", alias, ..] | ["ext", "bc", alias, ..] = parts.as_slice() {
        if !is_safe_alias(alias) {
            return Route::Unknown;
        }
    }
    match parts.as_slice() {
        [] => Route::Directory,
        ["explore"] | ["explorer"] => Route::ExploreOverview,
        ["chain", id] if is_safe_alias(id) => Route::ExploreChain(id.to_ascii_uppercase()),
        ["chain", id, "block", selector] if is_safe_alias(id) && is_safe_block_ref(selector) => {
            Route::ExploreBlock(id.to_ascii_uppercase(), selector.to_string())
        }
        ["v1", "explore", "chains"] => Route::ExploreApiChains,
        ["v1", "explore", "chain", id, "blocks"] if is_safe_alias(id) => {
            Route::ExploreApiChainBlocks(id.to_ascii_uppercase())
        }
        ["v1", "explore", "chain", id, "block", selector]
            if is_safe_alias(id) && is_safe_block_ref(selector) =>
        {
            Route::ExploreApiChainBlock(id.to_ascii_uppercase(), selector.to_string())
        }
        ["v1", "chains"] => Route::Chains,
        ["v1", "health"] | ["health"] | ["healthz"] => Route::Health,
        ["v1", "committee"] => Route::Committee,
        ["v1", "cloud", "state"] | ["v1", "quasar", "state"] => Route::CloudState,
        // A chain is keyed by its ALIAS, not by the spelling someone typed:
        // /v1/chain/c, /v1/chain/C, and /ext/bc/C/rpc name one chain, so the
        // alias is folded to upper case here and every caller downstream
        // compares one form.
        ["v1", "bc" | "chain", alias, "health"] | ["ext", "bc", alias, "health"] => {
            Route::ChainHealth(alias.to_ascii_uppercase())
        }
        ["v1", "info"] => Route::Node,
        ["v1", "bc" | "chain", alias]
        | ["v1", "bc" | "chain", alias, "rpc"]
        | ["ext", "bc", alias]
        | ["ext", "bc", alias, "rpc"] => Route::Chain(alias.to_ascii_uppercase()),
        _ => Route::Unknown,
    }
}

/// Read the head and the body, refusing anything oversized before allocating
/// for it.
fn read_request(stream: &TcpStream) -> Result<Request, u16> {
    let mut reader = BufReader::new(stream);
    let mut head = String::new();
    let mut line = String::new();

    // The request line.
    reader.read_line(&mut line).map_err(|_| 400u16)?;
    let mut start = line.split_whitespace();
    let method = start.next().unwrap_or_default().to_string();
    let path = start.next().unwrap_or_default().to_string();
    if method.is_empty() || path.is_empty() {
        return Err(400);
    }

    // The headers. Capture `Content-Length` and `Host` / `X-Forwarded-Host`
    // (for white-label explorer brand isolation).
    let mut length = 0usize;
    let mut host: Option<String> = None;
    let mut forwarded_host: Option<String> = None;
    loop {
        line.clear();
        let n = reader.read_line(&mut line).map_err(|_| 400u16)?;
        if n == 0 || line.trim().is_empty() {
            break;
        }
        head.push_str(&line);
        if head.len() > HEAD_MAX {
            return Err(431);
        }
        if let Some((k, v)) = line.split_once(':') {
            let k = k.trim();
            let v = v.trim();
            if k.eq_ignore_ascii_case("content-length") {
                length = v.parse().map_err(|_| 400u16)?;
            } else if k.eq_ignore_ascii_case("x-forwarded-host") && !v.is_empty() {
                forwarded_host = Some(v.to_string());
            } else if k.eq_ignore_ascii_case("host") && !v.is_empty() {
                host = Some(v.to_string());
            }
        }
    }

    // The cap is applied to the CLAIM, before a byte is reserved for it.
    if length > BODY_MAX {
        return Err(413);
    }
    let mut body = vec![0u8; length];
    reader.read_exact(&mut body).map_err(|_| 400u16)?;

    Ok(Request { method, path, host: forwarded_host.or(host), body })
}

fn reason(status: u16) -> &'static str {
    match status {
        200 => "OK",
        204 => "No Content",
        400 => "malformed request",
        404 => "not found",
        405 => "method not allowed",
        413 => "request too large",
        431 => "headers too large",
        503 => "unhealthy",
        _ => "error",
    }
}

fn respond(stream: &TcpStream, status: u16, body: &Value) -> std::io::Result<()> {
    let body = serde_json::to_vec(body).unwrap_or_else(|_| b"{}".to_vec());
    respond_http(stream, &RpcResponse::json(status, body))
}

fn respond_http(mut stream: &TcpStream, resp: &RpcResponse) -> std::io::Result<()> {
    if resp.is_html() {
        write!(
            stream,
            "HTTP/1.1 {} {}\r\nContent-Type: {}\r\nX-Content-Type-Options: nosniff\r\nContent-Security-Policy: {}\r\nReferrer-Policy: no-referrer\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            resp.status,
            reason(resp.status),
            resp.content_type,
            crate::explorer::HTML_CSP,
            resp.body.len()
        )?;
    } else {
        write!(
            stream,
            "HTTP/1.1 {} {}\r\nContent-Type: {}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            resp.status,
            reason(resp.status),
            resp.content_type,
            resp.body.len()
        )?;
    }
    stream.write_all(&resp.body)?;
    stream.flush()
}

/// Ask the archive the same question, at `/v1/chain/<name>`.
///
/// `None` is every way this can fail — the archive is down, slow, or answered
/// something that is not JSON — and the caller answers with its own refusal.
fn proxy(archive: &Archive, name: &str, request: &Value) -> Option<Value> {
    proxy_with_timeouts(archive, name, request, ARCHIVE_CONNECT_TIMEOUT, ARCHIVE_IO_TIMEOUT)
}

fn proxy_with_timeouts(
    archive: &Archive,
    name: &str,
    request: &Value,
    connect_timeout: Duration,
    io_timeout: Duration,
) -> Option<Value> {
    let path = format!("/v1/chain/{}", name.to_ascii_lowercase());
    let body = serde_json::to_vec(request).ok()?;
    let host = archive.host.trim_start_matches('[').trim_end_matches(']');
    let connect_deadline = Instant::now() + connect_timeout;
    let mut stream = (host, archive.port).to_socket_addrs().ok()?.find_map(|a| {
        let remaining = connect_deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return None;
        }
        TcpStream::connect_timeout(&a, remaining).ok()
    })?;
    stream.set_read_timeout(Some(io_timeout)).ok()?;
    stream.set_write_timeout(Some(io_timeout)).ok()?;
    let io_deadline = Instant::now() + io_timeout;

    write!(
        stream,
        "POST {path} HTTP/1.1\r\nHost: {}:{}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        archive.host,
        archive.port,
        body.len()
    )
    .ok()?;
    stream.write_all(&body).ok()?;
    stream.flush().ok()?;

    let mut reader = BufReader::new(stream.take(ARCHIVE_MAX as u64));
    let mut line = String::new();
    reader.read_line(&mut line).ok()?;
    let mut length = None;
    let mut chunked = false;
    loop {
        if Instant::now() >= io_deadline {
            return None;
        }
        line.clear();
        if reader.read_line(&mut line).ok()? == 0 || line.trim().is_empty() {
            break;
        }
        if let Some((k, v)) = line.split_once(':') {
            if k.trim().eq_ignore_ascii_case("content-length") {
                length = Some(v.trim().parse::<usize>().ok()?);
            } else if k.trim().eq_ignore_ascii_case("transfer-encoding")
                && v.trim().to_ascii_lowercase().contains("chunked")
            {
                chunked = true;
            }
        }
    }
    let mut body = Vec::new();
    if chunked {
        loop {
            if Instant::now() >= io_deadline {
                return None;
            }
            line.clear();
            if reader.read_line(&mut line).ok()? == 0 {
                break;
            }
            let size = line.trim();
            if size.is_empty() {
                continue;
            }
            let size = usize::from_str_radix(size.split(';').next()?.trim(), 16).ok()?;
            if size == 0 {
                break;
            }
            // The cap is on the claim, before a byte is reserved for it.
            if body.len() + size > ARCHIVE_MAX {
                return None;
            }
            let start = body.len();
            body.resize(start + size, 0);
            reader.read_exact(&mut body[start..]).ok()?;
            line.clear();
            reader.read_line(&mut line).ok()?;
        }
    } else if let Some(n) = length {
        if n > ARCHIVE_MAX {
            return None;
        }
        body.resize(n, 0);
        reader.read_exact(&mut body).ok()?;
    } else {
        reader.read_to_end(&mut body).ok()?;
    }
    serde_json::from_slice(&body).ok()
}

fn respond_empty(mut stream: &TcpStream) -> std::io::Result<()> {
    write!(stream, "HTTP/1.1 204 No Content\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")?;
    stream.flush()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn both_spellings_of_a_chain_route_are_one_route() {
        assert_eq!(route("/v1/chain/c"), Route::Chain("C".into()));
        assert_eq!(route("/v1/chain/C/rpc"), Route::Chain("C".into()));
        assert_eq!(route("/ext/bc/Q/rpc"), Route::Chain("Q".into()));
        assert_eq!(route("/ext/bc/q"), Route::Chain("Q".into()));
        assert_eq!(route("/v1/chain/q/rpc"), Route::Chain("Q".into()));
        assert_eq!(route("/ext/bc/Q/health"), Route::ChainHealth("Q".into()));
        assert_eq!(route("/ext/bc/../rpc"), Route::Unknown);
        assert_eq!(route("/v1/chain/C-mainnet/rpc"), Route::Chain("C-MAINNET".into()));
        assert_eq!(route("/v1/chain/C-testnet/rpc"), Route::Chain("C-TESTNET".into()));
        assert_eq!(route("/v1/chain/C-devnet/rpc"), Route::Chain("C-DEVNET".into()));
        assert_eq!(route("/v1/chain/p"), Route::Chain("P".into()));
        assert_eq!(route("/"), Route::Directory);
        assert_eq!(route(""), Route::Directory);
        assert_eq!(route("/v1/chains"), Route::Chains);
        assert_eq!(route("/v1/health"), Route::Health);
        assert_eq!(route("/v1/info"), Route::Node);
        assert_eq!(route("/v1/chain/B/rpc"), Route::Chain("B".into()));
        assert_eq!(route("/v1/chain/M/rpc"), Route::Chain("M".into()));
        assert_eq!(route("/v1/chain/T/rpc"), Route::Chain("T".into()));
        assert_eq!(route("/v1/chain/F/rpc"), Route::Chain("F".into()));
        assert_eq!(route("/v1/chain/Z/rpc"), Route::Chain("Z".into()));
        assert_eq!(route("/v1/chain/A/rpc"), Route::Chain("A".into()));
    }

    /// The server is only a server if something can talk to it.
    ///
    /// Every other test here reads a path and decides a route, which is the
    /// half of this file that never touches a socket. The half that does was
    /// unexercised, and it was broken on this platform: the listener polls, so
    /// it is non-blocking, and on BSD and macOS what it accepts inherits that.
    /// The first read of the request then returned EAGAIN and the connection
    /// was answered with nothing at all.
    #[test]
    fn a_request_over_a_real_socket_is_answered() {
        use std::io::{BufRead, BufReader, Write};
        use std::net::TcpStream;

        let serving =
            Rpc::new(1337, "test").listen("127.0.0.1:0".parse().expect("addr")).expect("listen");
        let mut c = TcpStream::connect(serving.addr()).expect("connect");
        // Connect, then wait before sending. A client whose bytes are already
        // in the buffer when the server first reads is answered either way, so
        // writing immediately tests nothing: it is the read that arrives
        // BEFORE the request that tells a blocking socket from one that
        // returns EAGAIN and gives up.
        std::thread::sleep(Duration::from_millis(50));
        c.write_all(b"GET /v1/health HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n")
            .expect("write");
        let mut status = String::new();
        BufReader::new(&c).read_line(&mut status).expect("read");
        // The status, not merely a status line. Every read error in
        // `read_request` becomes a 400, so a server that could not read the
        // request at all still answers something that starts with HTTP/1.1 —
        // and a test that accepted any status line would pass against a server
        // that never read a byte.
        let code = status.split_whitespace().nth(1).unwrap_or_default();
        assert_eq!(code, "200", "answered {status:?}");
    }

    #[test]
    fn a_query_string_does_not_change_the_route() {
        assert_eq!(route("/v1/chain/c?trace=1"), Route::Chain("C".into()));
    }

    #[test]
    fn a_path_that_is_not_a_route_is_not_a_route() {
        // Including the ones a prober reaches for.
        for p in ["/v1/chain/c/../../admin", "/admin", "/v1", "/v1/bc", "/v1/chain/c/extra"] {
            assert_eq!(route(p), Route::Unknown, "{p}");
        }
    }

    #[test]
    fn an_empty_segment_does_not_smuggle_a_chain() {
        // `//v1//bc//C//rpc` collapses to the same parts, which is fine — what
        // must not happen is an empty alias becoming a chain name.
        assert_eq!(route("/v1/chain//rpc"), Route::Chain("RPC".into()));
        assert_ne!(route("/v1/chain///"), Route::Chain(String::new()));
    }

    #[test]
    fn a_chain_name_is_a_name_and_not_a_path() {
        // A name this node does not serve is forwarded in a path of its own, so
        // nothing that walks a path, or spells one, is a name.
        for p in ["/v1/chain/../rpc", "/v1/chain/%2e%2e", "/v1/chain/c%2Frpc", "/v1/chain/a.b"] {
            assert_eq!(route(p), Route::Unknown, "{p}");
        }
        assert_eq!(route(&format!("/v1/chain/{}", "a".repeat(65))), Route::Unknown);
        assert_eq!(route("/v1/chain/hanzo/rpc"), Route::Chain("HANZO".into()));
        let id = "2q9e4r6Mu3U68nU1fYjgbR6JvwrRx36CohpAX5UQxse55x1Q5";
        assert_eq!(route(&format!("/v1/chain/{id}")), Route::Chain(id.to_ascii_uppercase()));
    }

    #[test]
    fn an_archive_is_an_http_host_and_nothing_else() {
        for ok in
            ["http://127.0.0.1:9630", "http://archive.lux:9650/", "http://[::1]:9650", "http://h"]
        {
            assert!(Archive::parse(ok).is_ok(), "{ok}");
        }
        for bad in [
            "https://archive:9650",
            "archive:9650",
            "http://archive:9650/v1/chain/c",
            "http://archive:port",
            "http://",
            "http://a\r\nX-Evil: 1:80",
        ] {
            assert!(Archive::parse(bad).is_err(), "{bad}");
        }
    }

    /// One request, answered with a fixed JSON body, over a real socket.
    fn call(at: SocketAddr, method: &str, path: &str, body: &str) -> (u16, Value) {
        use std::io::{BufRead, BufReader, Read, Write};
        let mut c = TcpStream::connect(at).expect("connect");
        write!(
            c,
            "{method} {path} HTTP/1.1\r\nHost: x\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        )
        .expect("write");
        let mut r = BufReader::new(c);
        let mut status = String::new();
        r.read_line(&mut status).expect("status");
        let code = status.split_whitespace().nth(1).and_then(|c| c.parse().ok()).unwrap_or(0);
        let mut rest = String::new();
        r.read_to_string(&mut rest).expect("body");
        let body = rest.split_once("\r\n\r\n").map(|(_, b)| b).unwrap_or("");
        (code, serde_json::from_str(body).unwrap_or(Value::Null))
    }

    #[test]
    fn a_chain_is_served_under_the_name_the_node_gives_it() {
        let serving = Rpc::new(7, "zetad/v9.9.9")
            .with("zeta", Arc::new(crate::evm::Evm::new(lux_evm::genesis::localnet())))
            .listen("127.0.0.1:0".parse().expect("addr"))
            .expect("listen");
        let ask = r#"{"jsonrpc":"2.0","id":1,"method":"web3_clientVersion"}"#;
        for path in ["/v1/chain/zeta", "/v1/chain/zeta/rpc", "/v1/chain/ZETA/rpc"] {
            let (code, answer) = call(serving.addr(), "POST", path, ask);
            assert_eq!(code, 200, "{path}");
            assert_eq!(answer["result"], "zetad/v9.9.9", "the client, not the library: {path}");
        }
        // The chain the EVM is on Lux is not this node's name for it.
        for path in ["/v1/chain/c", "/v1/chain/c/rpc", "/v1/chain/p"] {
            let (code, _) = call(serving.addr(), "POST", path, ask);
            assert_eq!(code, 404, "{path}");
        }
        let (_, dir) = call(serving.addr(), "GET", "/", "");
        assert_eq!(dir["chains"], json!({"zeta": "/v1/chain/zeta"}), "only what is served");
        assert_eq!(dir["endpoints"]["rpc"], "/v1/chain/zeta");
        assert_eq!(dir["networkId"], 7);
        assert_eq!(dir["mode"], "light");
        assert_eq!(dir["archiveRpc"], Value::Null);
        let (_, health) = call(serving.addr(), "GET", "/v1/chain/zeta/health", "");
        assert_eq!(health["healthy"], true);
    }

    #[test]
    fn what_this_node_does_not_serve_is_asked_of_the_archive_by_the_same_name() {
        use std::io::{BufRead, BufReader, Read, Write};
        // An archive that records the path it was asked at and answers once.
        let archive = TcpListener::bind("127.0.0.1:0").expect("archive");
        let at = archive.local_addr().expect("addr");
        let asked = std::thread::spawn(move || {
            let (s, _) = archive.accept().expect("asked");
            let mut r = BufReader::new(&s);
            let mut first = String::new();
            r.read_line(&mut first).expect("request line");
            let mut length = 0;
            loop {
                let mut h = String::new();
                r.read_line(&mut h).expect("header");
                if h.trim().is_empty() {
                    break;
                }
                if let Some(v) = h.to_ascii_lowercase().strip_prefix("content-length:") {
                    length = v.trim().parse().expect("length");
                }
            }
            let mut body = vec![0u8; length];
            r.read_exact(&mut body).expect("body");
            let answer = br#"{"jsonrpc":"2.0","id":1,"result":"0x1e61"}"#;
            let mut w = &s;
            write!(w, "HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n", answer.len()).expect("w");
            w.write_all(answer).expect("w");
            first
        });

        let serving = Rpc::new(7, "zetad/v9.9.9")
            .with_archive(&format!("http://{at}"))
            .expect("an archive")
            .listen("127.0.0.1:0".parse().expect("addr"))
            .expect("listen");
        let (code, answer) = call(
            serving.addr(),
            "POST",
            "/v1/chain/Zeta/rpc",
            r#"{"jsonrpc":"2.0","id":1,"method":"eth_chainId"}"#,
        );
        assert_eq!(code, 200);
        assert_eq!(answer["result"], "0x1e61");
        let first = asked.join().expect("the archive was asked");
        assert!(first.starts_with("POST /v1/chain/zeta "), "asked at {first:?}");
        let (_, dir) = call(serving.addr(), "GET", "/", "");
        assert_eq!(dir["archiveRpc"], format!("http://{at}"));
        assert_eq!(dir["chains"], json!({}), "an archive's chains are not advertised as ours");
    }

    #[test]
    fn public_committee_and_cloud_state_routes_scrub_private_leaks() {
        assert_eq!(route("/v1/committee"), Route::Committee);
        assert_eq!(route("/v1/cloud/state"), Route::CloudState);
        assert_eq!(route("/v1/quasar/state"), Route::CloudState);
        assert!(contains_private_network_leak("10.0.0.19:5432"));
        assert!(contains_private_network_leak("http://192.168.1.5:9630"));
        assert!(contains_private_network_leak("dgx.local"));
        assert!(contains_private_network_leak("sql.hanzo.svc.cluster.local"));
        assert!(!contains_private_network_leak("4e11d7cdbaa623cb463cdd764d689d96c210935d"));
        assert!(!contains_private_network_leak("https://api.hanzo.network/v1/chain/hanzo/rpc"));

        let serving = Rpc::new(1, "hanzod/v0.6.9")
            .with_info_handler(Arc::new(|method, _| match method {
                "info.getNodeID" => Some(Ok(json!({
                    "nodeID": "4e11d7cdbaa623cb463cdd764d689d96c210935d",
                    "addr": "10.0.0.19:19640",
                    "token": "secret-leak",
                }))),
                "info.peers" => Some(Ok(json!({
                    "numPeers": 4,
                    "peers": [{"nodeID": "7b2ff18121d1abf4e35f2df652d992948ac8e500", "ip": "10.0.0.57"}],
                }))),
                _ => None,
            }))
            .with_committee_provider(Arc::new(|| {
                json!({
                    "nodeID": "4e11d7cdbaa623cb463cdd764d689d96c210935d",
                    "mesh": "10.0.0.19:19641",
                    "chains": [{"key": "hanzo/mainnet", "chainId": 36963, "quorum": 4, "committeeSize": 5}],
                })
            }))
            .with_cloud_state_provider(Arc::new(|| {
                json!({
                    "stateRoot": "0x3ee7a5d320e08877cac96df1c2cafb9730d962a648fb07beb0ed8ee8312ecaa8",
                    "epoch": 176,
                    "addr": "10.0.0.19:5432",
                    "note": "leader at 10.0.0.19:5432",
                })
            }))
            .listen("127.0.0.1:0".parse().expect("addr"))
            .expect("listen");

        let (code, node_id) = call(
            serving.addr(),
            "POST",
            "/v1/info",
            r#"{"jsonrpc":"2.0","id":1,"method":"info.getNodeID","params":{}}"#,
        );
        assert_eq!(code, 200);
        assert_eq!(node_id["result"]["nodeID"], "4e11d7cdbaa623cb463cdd764d689d96c210935d");
        assert!(node_id["result"].get("addr").is_none());
        assert!(node_id["result"].get("token").is_none());

        let (code, peers) = call(
            serving.addr(),
            "POST",
            "/v1/info",
            r#"{"jsonrpc":"2.0","id":2,"method":"info.peers","params":{}}"#,
        );
        assert_eq!(code, 200);
        assert_eq!(peers["result"]["numPeers"], 4);
        assert!(peers["result"]["peers"][0].get("ip").is_none());

        let (code, comm) = call(serving.addr(), "GET", "/v1/committee", "");
        assert_eq!(code, 200);
        assert!(comm.get("mesh").is_none());
        assert_eq!(comm["chains"][0]["chainId"], 36963);

        let (code, cloud) = call(serving.addr(), "GET", "/v1/cloud/state", "");
        assert_eq!(code, 200);
        assert!(cloud.get("addr").is_none());
        assert_eq!(cloud["note"], "[redacted]");
        assert_eq!(cloud["epoch"], 176);

        let (code, cloud_rpc) = call(
            serving.addr(),
            "POST",
            "/v1/info",
            r#"{"jsonrpc":"2.0","id":3,"method":"hanzo.getCloudState","params":{}}"#,
        );
        assert_eq!(code, 200);
        assert_eq!(cloud_rpc["result"]["epoch"], 176);
        assert!(!cloud_rpc.to_string().contains("10.0.0."));
    }

    #[test]
    fn unhosted_chain_without_archive_returns_fast_404_jsonrpc_error() {
        let serving = Rpc::new(1, "hanzod/test")
            .listen("127.0.0.1:0".parse().expect("addr"))
            .expect("listen");
        let start = Instant::now();
        let (code, body) = call(
            serving.addr(),
            "POST",
            "/v1/chain/missing/rpc",
            r#"{"jsonrpc":"2.0","id":42,"method":"eth_blockNumber","params":[]}"#,
        );
        assert!(start.elapsed() < Duration::from_secs(1));
        assert_eq!(code, 404);
        assert_eq!(body["jsonrpc"], "2.0");
        assert_eq!(body["id"], 42);
        assert_eq!(body["error"]["code"], code::NO_METHOD);
        assert!(body["error"]["message"].as_str().unwrap_or("").contains("no such chain: MISSING"));
    }

    #[test]
    fn archive_proxy_enforces_connect_and_read_timeouts() {
        assert_eq!(ARCHIVE_CONNECT_TIMEOUT, Duration::from_secs(2));
        assert_eq!(ARCHIVE_IO_TIMEOUT, Duration::from_secs(5));

        // Archive accepts TCP and stalls without replying; proxy must time out promptly.
        let stall = TcpListener::bind("127.0.0.1:0").expect("bind stall");
        let at = stall.local_addr().expect("addr");
        let holder = std::thread::spawn(move || {
            let _accepted = stall.accept();
            std::thread::sleep(Duration::from_millis(500));
        });

        let archive = Archive::parse(&format!("http://{at}")).expect("archive");
        let req = json!({"jsonrpc": "2.0", "id": 7, "method": "eth_blockNumber", "params": []});
        let start = Instant::now();
        let resp = proxy_with_timeouts(
            &archive,
            "c",
            &req,
            Duration::from_millis(150),
            Duration::from_millis(150),
        );
        let elapsed = start.elapsed();
        assert!(resp.is_none(), "stalled archive must fail on timeout");
        assert!(elapsed < Duration::from_millis(450), "proxy stalled for {elapsed:?}");
        let _ = holder.join();
    }

    #[test]
    fn serving_stop_exits_promptly_without_polling() {
        let serving = Rpc::new(1337, "test")
            .listen("127.0.0.1:0".parse().expect("addr"))
            .expect("listen");
        let start = Instant::now();
        drop(serving);
        assert!(start.elapsed() < Duration::from_millis(200));
    }
}
