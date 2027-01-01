// Copyright (C) 2026, Hanzo AI, Inc. All rights reserved.
// SPDX-License-Identifier: BSD-3-Clause-Eco

//! `node.vm` in `<data>/hanzo/hanzod.json`: the one microVM that runs this box's
//! k3s server. Every field is checked when the section is read; a section that
//! does not pass starts nothing.

use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::fmt;
use std::net::{IpAddr, Ipv4Addr};
use std::path::{Component, Path, PathBuf};
use std::str::FromStr;

const MIB: u64 = 1 << 20;
const TAINT_EFFECTS: [&str; 3] = ["NoSchedule", "PreferNoSchedule", "NoExecute"];
/// Where the guest sees what hanzod hands it, and where it hands back.
pub const GUEST_CONFIG: &str = "/etc/hanzo/node";
pub const GUEST_OUT: &str = "/run/hanzo-out";
pub const GUEST_BIN: &str = "/opt/host-bin";
/// Guest directories a mount may not cover or sit inside.
const RESERVED: [&str; 9] = [
    "/proc",
    "/sys",
    "/dev",
    "/run",
    "/etc/hanzo",
    "/opt/host-bin",
    "/var/lib/hanzo",
    "/var/lib/kubelet",
    "/var/log/pods",
];

/// An IPv4 address with its prefix length: `10.0.0.60/24`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct Cidr {
    pub addr: Ipv4Addr,
    pub len: u8,
}

impl FromStr for Cidr {
    type Err = String;
    fn from_str(s: &str) -> Result<Self, String> {
        let bad = || format!("{s:?} is not a.b.c.d/N");
        let (a, n) = s.split_once('/').ok_or_else(bad)?;
        let addr: Ipv4Addr = a.parse().map_err(|_| bad())?;
        let len: u8 = n.parse().ok().filter(|l| *l <= 32).ok_or_else(bad)?;
        Ok(Cidr { addr, len })
    }
}

impl TryFrom<String> for Cidr {
    type Error = String;
    fn try_from(s: String) -> Result<Self, String> {
        s.parse()
    }
}

impl From<Cidr> for String {
    fn from(c: Cidr) -> String {
        c.to_string()
    }
}

impl fmt::Display for Cidr {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}/{}", self.addr, self.len)
    }
}

impl Cidr {
    fn mask(self) -> u32 {
        u32::MAX.checked_shl(32 - u32::from(self.len)).unwrap_or(0)
    }

    pub fn network(self) -> Ipv4Addr {
        Ipv4Addr::from(u32::from(self.addr) & self.mask())
    }

    fn broadcast(self) -> Ipv4Addr {
        Ipv4Addr::from(u32::from(self.addr) | !self.mask())
    }

    fn contains(self, ip: Ipv4Addr) -> bool {
        u32::from(ip) & self.mask() == u32::from(self.network())
    }

    /// The subnet itself: `10.0.0.60/24` is on `10.0.0.0/24`.
    pub fn subnet(self) -> Cidr {
        Cidr {
            addr: self.network(),
            len: self.len,
        }
    }
}

/// A MAC address, six hex octets.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct Mac([u8; 6]);

impl FromStr for Mac {
    type Err = String;
    fn from_str(s: &str) -> Result<Self, String> {
        let bad = || format!("{s:?} is not six hex octets like 52:54:00:13:00:3c");
        let parts: Vec<&str> = s.split(':').collect();
        if parts.len() != 6 {
            return Err(bad());
        }
        let mut out = [0u8; 6];
        for (o, p) in out.iter_mut().zip(&parts) {
            if p.len() != 2 {
                return Err(bad());
            }
            *o = u8::from_str_radix(p, 16).map_err(|_| bad())?;
        }
        Ok(Mac(out))
    }
}

impl TryFrom<String> for Mac {
    type Error = String;
    fn try_from(s: String) -> Result<Self, String> {
        s.parse()
    }
}

impl From<Mac> for String {
    fn from(m: Mac) -> String {
        m.to_string()
    }
}

impl fmt::Display for Mac {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let m = self.0;
        write!(
            f,
            "{:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x}",
            m[0], m[1], m[2], m[3], m[4], m[5]
        )
    }
}

/// A node taint: `key=value:Effect`, or `key:Effect` with no value.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct Taint {
    pub key: String,
    pub value: String,
    pub effect: String,
}

impl FromStr for Taint {
    type Err = String;
    fn from_str(s: &str) -> Result<Self, String> {
        let bad = |why: &str| format!("taint {s:?}: {why}; use key=value:Effect or key:Effect");
        let (kv, effect) = s.rsplit_once(':').ok_or_else(|| bad("no effect"))?;
        if !TAINT_EFFECTS.contains(&effect) {
            return Err(bad(
                "the effect is NoSchedule, PreferNoSchedule or NoExecute",
            ));
        }
        let (key, value) = kv.split_once('=').unwrap_or((kv, ""));
        if !label_key(key) {
            return Err(bad("the key is not a valid name"));
        }
        if !label_value(value) {
            return Err(bad("the value is not a valid label value"));
        }
        Ok(Taint {
            key: key.into(),
            value: value.into(),
            effect: effect.into(),
        })
    }
}

impl TryFrom<String> for Taint {
    type Error = String;
    fn try_from(s: String) -> Result<Self, String> {
        s.parse()
    }
}

impl From<Taint> for String {
    fn from(t: Taint) -> String {
        t.to_string()
    }
}

impl fmt::Display for Taint {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.value.is_empty() {
            write!(f, "{}:{}", self.key, self.effect)
        } else {
            write!(f, "{}={}:{}", self.key, self.value, self.effect)
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Data {
    pub path: PathBuf,
    pub size_gb: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Net {
    pub tap: String,
    pub mac: Mac,
    pub ip: Cidr,
    pub gw: Ipv4Addr,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dns: Option<Ipv4Addr>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Mount {
    pub host: PathBuf,
    pub guest: PathBuf,
    #[serde(default)]
    pub write: bool,
}

/// The host node whose labels and taints this node copies once, named by key.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Mirror {
    pub node: String,
    #[serde(default)]
    pub labels: Vec<String>,
    #[serde(default)]
    pub taints: Vec<String>,
}

/// Who may reach the guest's control and data ports besides the peers and the pods.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Guard {
    /// The LAN: control ports answer it, and pods may not reach it. The VM's own subnet when left out.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub lan: Option<Vec<Cidr>>,
    /// Further networks the control ports answer (a point-to-point cable).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub extra: Vec<Cidr>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Config {
    pub name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mirror: Option<Mirror>,
    pub cpus: u32,
    pub memory_mb: u64,
    #[serde(default = "default_root_mb")]
    pub root_mb: u64,
    pub data: Data,
    pub net: Net,
    pub datastore: Vec<String>,
    pub token: String,
    pub peers: Vec<Ipv4Addr>,
    #[serde(default)]
    pub guard: Guard,
    #[serde(default)]
    pub tls_san: Vec<String>,
    #[serde(default)]
    pub labels: BTreeMap<String, String>,
    #[serde(default)]
    pub taints: Vec<Taint>,
    #[serde(default)]
    pub mounts: Vec<Mount>,
    #[serde(default = "default_k3s")]
    pub k3s: PathBuf,
    #[serde(default = "default_stop_timeout")]
    pub stop_timeout_s: u64,
    #[serde(default = "default_autostart")]
    pub autostart: bool,
}

fn default_root_mb() -> u64 {
    16384
}

fn default_k3s() -> PathBuf {
    PathBuf::from("/usr/local/bin/k3s")
}

fn default_stop_timeout() -> u64 {
    90
}

fn default_autostart() -> bool {
    true
}

/// What the machine leaves this VM, and who is asking.
#[derive(Debug, Clone, Copy)]
pub struct Host {
    pub cpus: usize,
    pub memory_bytes: u64,
    pub uid: u32,
}

#[cfg(unix)]
pub fn euid() -> u32 {
    unsafe { libc::geteuid() }
}

#[cfg(not(unix))]
pub fn euid() -> u32 {
    0
}

impl Host {
    /// What the capacity policy leaves the schedulers, for the user hanzod runs as.
    pub fn now() -> Host {
        let hw = crate::tasks_worker::detect_hardware();
        let cap = crate::capacity::effective(crate::capacity::Capacity::of(&hw));
        Host {
            cpus: cap.cpus,
            memory_bytes: cap.memory_bytes,
            uid: euid(),
        }
    }
}

/// A DNS-1123 label: lowercase alphanumerics and `-`, at most 63, alphanumeric at both ends.
fn dns_label(s: &str) -> bool {
    let b = s.as_bytes();
    !b.is_empty()
        && b.len() <= 63
        && b.iter()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || *c == b'-')
        && b[0] != b'-'
        && b[b.len() - 1] != b'-'
}

/// A DNS-1123 subdomain: dot-separated labels, at most 253 bytes.
fn dns_name(s: &str) -> bool {
    s.len() <= 253 && s.split('.').all(dns_label)
}

fn label_name(s: &str) -> bool {
    let b = s.as_bytes();
    !b.is_empty()
        && b.len() <= 63
        && b.iter()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'-' | b'_' | b'.'))
        && b[0].is_ascii_alphanumeric()
        && b[b.len() - 1].is_ascii_alphanumeric()
}

/// A Kubernetes label or taint key: `name` or `prefix/name`.
pub fn label_key(s: &str) -> bool {
    match s.split_once('/') {
        Some((prefix, name)) => dns_name(prefix) && label_name(name),
        None => label_name(s),
    }
}

fn label_value(s: &str) -> bool {
    s.is_empty() || label_name(s)
}

/// Why `key` may never be copied from the host node, if it may not: these keys say what a node is
/// qualified to run, and the VM node is qualified for none of it.
pub fn refused_key(key: &str) -> Option<&'static str> {
    if key.contains("node-restriction.kubernetes.io") {
        return Some("a node-restriction label names what the node is qualified for");
    }
    if ["hanzo.ai/kata", "hanzo.ai/kvm", "hanzo.ai/microvm"]
        .iter()
        .any(|p| key.starts_with(p))
    {
        return Some("a runtime qualification: this node runs trusted infrastructure only");
    }
    let domain = key.split_once('/').map_or("", |(d, _)| d);
    for system in ["kubernetes.io", "k8s.io", "k3s.io"] {
        if domain == system || domain.ends_with(&format!(".{system}")) {
            return Some("a system namespace: the cluster sets it");
        }
    }
    None
}

fn bad<T>(path: &str, why: impl fmt::Display) -> Result<T, String> {
    Err(format!("node.vm.{path}: {why}"))
}

/// An absolute path with no `..`, `.`, whitespace, control character or `:`.
fn plain(path: &Path) -> Result<&str, &'static str> {
    if !path.is_absolute() {
        return Err("is not absolute");
    }
    if path
        .components()
        .any(|c| matches!(c, Component::ParentDir | Component::CurDir))
    {
        return Err("contains . or ..");
    }
    let s = path.to_str().ok_or("is not UTF-8")?;
    if s.chars()
        .any(|c| c.is_control() || c.is_whitespace() || c == ':')
    {
        return Err("contains whitespace, a control character or ':'");
    }
    Ok(s)
}

#[cfg(unix)]
fn owner(m: &std::fs::Metadata) -> u32 {
    use std::os::unix::fs::MetadataExt;
    m.uid()
}

#[cfg(not(unix))]
fn owner(_: &std::fs::Metadata) -> u32 {
    0
}

fn owned(path: &Path, uid: u32) -> Result<std::fs::Metadata, String> {
    let m = std::fs::metadata(path).map_err(|e| format!("{}: {e}", path.display()))?;
    if owner(&m) != uid {
        return Err(format!(
            "{} is not owned by the invoking user",
            path.display()
        ));
    }
    Ok(m)
}

/// `zap+pq://a.b.c.d:port` or `quasarzap://a.b.c.d:port` (optional `?query`):
/// Pure-PQ Quasar ZAP datastore endpoint (`:2379` and retired `:9182`, loopback/unspecified
/// addresses, and plaintext HTTP/ZAP are refused so `k3s-node` can always fail over
/// across cluster Quasar peers during local `hanzod` restarts).
pub fn endpoint(url: &str) -> Option<(Ipv4Addr, u16)> {
    let rest = url
        .strip_prefix("zap+pq://")
        .or_else(|| url.strip_prefix("quasarzap://"))?;
    let host_port = rest.split('?').next()?;
    let (ip, port) = host_port.split_once(':')?;
    let port: u16 = port
        .parse()
        .ok()
        .filter(|p| *p != 0 && *p != 2379 && *p != 9182)?;
    let addr: Ipv4Addr = ip.parse().ok()?;
    if addr.is_loopback() || addr.is_unspecified() {
        return None;
    }
    Some((addr, port))
}

impl Config {
    /// The VM's own address, and the host's address it routes through.
    pub fn ip(&self) -> Ipv4Addr {
        self.net.ip.addr
    }

    /// The networks control ports answer and pods may not reach.
    pub fn lan(&self) -> Vec<Cidr> {
        self.guard
            .lan
            .clone()
            .unwrap_or_else(|| vec![self.net.ip.subnet()])
    }

    /// A stable name for everything that shapes the running VM. `autostart` is not part of
    /// it: whether a stopped VM comes back at hanzod's start does not change a running one.
    pub fn digest(&self) -> String {
        let mut shaped = self.clone();
        shaped.autostart = true;
        let bytes = serde_json::to_vec(&shaped).unwrap_or_default();
        hex::encode(Sha256::digest(bytes))
    }

    /// Everything that can be checked without the machine.
    pub fn check(&self) -> Result<(), String> {
        if !dns_label(&self.name) {
            return bad(
                "name",
                "is not a DNS label (lowercase letters, digits and '-', at most 63)",
            );
        }
        if let Some(m) = &self.mirror {
            if !dns_name(&m.node) {
                return bad("mirror.node", "is not a node name");
            }
            for (field, keys) in [("labels", &m.labels), ("taints", &m.taints)] {
                for k in keys {
                    if !label_key(k) {
                        return bad(
                            &format!("mirror.{field}"),
                            format!("{k:?} is not a valid key"),
                        );
                    }
                    if let Some(why) = refused_key(k) {
                        return bad(
                            &format!("mirror.{field}"),
                            format!("{k:?} is refused: {why}"),
                        );
                    }
                }
            }
        }
        if self.cpus == 0 {
            return bad("cpus", "must be at least 1");
        }
        if self.memory_mb < 1024 {
            return bad("memory_mb", "must be at least 1024");
        }
        if self.root_mb < 1024 {
            return bad("root_mb", "must be at least 1024");
        }
        if !(10..=600).contains(&self.stop_timeout_s) {
            return bad("stop_timeout_s", "must be 10 to 600");
        }
        self.check_data()?;
        self.check_net()?;
        self.check_cluster()?;
        self.check_mounts()
    }

    fn check_data(&self) -> Result<(), String> {
        if self.data.size_gb < 1 {
            return bad("data.size_gb", "must be at least 1");
        }
        if let Err(why) = plain(&self.data.path) {
            return bad("data.path", why);
        }
        Ok(())
    }

    fn check_net(&self) -> Result<(), String> {
        let n = &self.net;
        let tap_ok = !n.tap.is_empty()
            && n.tap.len() <= 15
            && n.tap
                .bytes()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'_' | b'.' | b'-'));
        if !tap_ok {
            return bad(
                "net.tap",
                "is not an interface name (at most 15 of letters, digits, '_', '.', '-')",
            );
        }
        if n.mac.0[0] & 1 != 0 {
            return bad("net.mac", "is a multicast address; use a unicast one");
        }
        if n.mac.0 == [0; 6] {
            return bad("net.mac", "is all zeros");
        }
        if !(8..=30).contains(&n.ip.len) {
            return bad("net.ip", "the prefix length must be 8 to 30");
        }
        if n.ip.addr == n.ip.network() || n.ip.addr == n.ip.broadcast() {
            return bad(
                "net.ip",
                "is the network or broadcast address of its subnet",
            );
        }
        if !n.ip.contains(n.gw) {
            return bad(
                "net.gw",
                format!("{} is not inside {}", n.gw, n.ip.subnet()),
            );
        }
        if n.gw == n.ip.addr || n.gw == n.ip.network() || n.gw == n.ip.broadcast() {
            return bad(
                "net.gw",
                "is the VM itself or the network or broadcast address",
            );
        }
        Ok(())
    }

    fn check_cluster(&self) -> Result<(), String> {
        if self.datastore.is_empty() || self.datastore.len() > 9 {
            return bad("datastore", "lists 1 to 9 endpoints");
        }
        for e in &self.datastore {
            if endpoint(e).is_none() {
                return bad(
                    "datastore",
                    format!("{e:?} is not zap+pq://a.b.c.d:port (legacy etcd/kine :2379 is retired)"),
                );
            }
        }
        let t = &self.token;
        let token_ok = !t.is_empty()
            && !t.starts_with('-')
            && t.len() <= 256
            && t.split('/').all(|s| {
                !s.is_empty()
                    && s != "."
                    && s != ".."
                    && s.bytes()
                        .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'.' | b'_' | b'-'))
            });
        if !token_ok {
            return bad(
                "token",
                "is not a KMS path (segments of letters, digits, '.', '_', '-' joined by '/')",
            );
        }
        if self.peers.is_empty() || self.peers.len() > 16 {
            return bad("peers", "lists 1 to 16 addresses");
        }
        let mut seen = std::collections::BTreeSet::new();
        if !self.peers.iter().all(|p| seen.insert(*p)) {
            return bad("peers", "lists an address twice");
        }
        for own in [self.net.ip.addr, self.net.gw] {
            if !self.peers.contains(&own) {
                return bad("peers", format!("must include {own}"));
            }
        }
        for (field, cidrs) in [
            ("guard.lan", self.guard.lan.as_deref().unwrap_or(&[])),
            ("guard.extra", &self.guard.extra[..]),
        ] {
            for c in cidrs {
                if c.len < 8 || c.addr != c.network() {
                    return bad(field, format!("{c} is not a network of 8 or more bits"));
                }
            }
        }
        if self.guard.lan.as_ref().is_some_and(Vec::is_empty) {
            return bad(
                "guard.lan",
                "is empty; leave it out for the VM's own subnet",
            );
        }
        for san in &self.tls_san {
            if san.parse::<IpAddr>().is_err() && !dns_name(&san.to_ascii_lowercase()) {
                return bad(
                    "tls_san",
                    format!("{san:?} is neither an address nor a DNS name"),
                );
            }
        }
        for (k, v) in &self.labels {
            if !label_key(k) || !label_value(v) {
                return bad("labels", format!("{k}={v} is not a valid label"));
            }
        }
        Ok(())
    }

    fn check_mounts(&self) -> Result<(), String> {
        if self.mounts.len() > 16 {
            return bad("mounts", "lists at most 16");
        }
        let mut guests = std::collections::BTreeSet::new();
        for (i, m) in self.mounts.iter().enumerate() {
            let at = format!("mounts[{i}]");
            if let Err(why) = plain(&m.host) {
                return bad(&format!("{at}.host"), why);
            }
            let guest = match plain(&m.guest) {
                Ok(g) => g,
                Err(why) => return bad(&format!("{at}.guest"), why),
            };
            if guest == "/" || RESERVED.iter().any(|r| m.guest.starts_with(r)) {
                return bad(
                    &format!("{at}.guest"),
                    format!("{guest} is the guest's own"),
                );
            }
            if !guests.insert(guest) {
                return bad(&format!("{at}.guest"), format!("{guest} is mounted twice"));
            }
        }
        Ok(())
    }

    /// Everything that needs the machine: what it can give, and whose files these are.
    pub fn check_host(&self, host: &Host) -> Result<(), String> {
        if host.memory_bytes == 0 {
            return bad("memory_mb", "the host did not report its memory");
        }
        if self.cpus as usize > host.cpus {
            return bad(
                "cpus",
                format!(
                    "{} is more than the {} the host allows",
                    self.cpus, host.cpus
                ),
            );
        }
        if self.memory_mb.saturating_mul(MIB) > host.memory_bytes {
            return bad(
                "memory_mb",
                format!(
                    "{} is more than the {} MiB the host allows",
                    self.memory_mb,
                    host.memory_bytes / MIB
                ),
            );
        }
        let file = |path: &Path, what: &str| -> Result<(), String> {
            match owned(path, host.uid) {
                Ok(m) if m.is_file() => Ok(()),
                Ok(_) => Err(format!("node.vm.{what}: {} is not a file", path.display())),
                Err(e) => Err(format!("node.vm.{what}: {e}")),
            }
        };
        let dir = |path: &Path, what: &str| -> Result<(), String> {
            match owned(path, host.uid) {
                Ok(m) if m.is_dir() => Ok(()),
                Ok(_) => Err(format!(
                    "node.vm.{what}: {} is not a directory",
                    path.display()
                )),
                Err(e) => Err(format!("node.vm.{what}: {e}")),
            }
        };
        if self.data.path.exists() {
            file(&self.data.path, "data.path")?;
        } else {
            dir(
                self.data.path.parent().unwrap_or(Path::new("/")),
                "data.path (its directory)",
            )?;
        }
        for (i, m) in self.mounts.iter().enumerate() {
            dir(&m.host, &format!("mounts[{i}].host"))?;
        }
        crate::proc::owned_by_us_alone(&self.k3s).map_err(|e| format!("node.vm.k3s: {e}"))?;
        if !self.k3s.is_file() {
            return bad("k3s", format!("{} is not a file", self.k3s.display()));
        }
        Ok(())
    }

    pub fn validate(&self, host: &Host) -> Result<(), String> {
        self.check()?;
        self.check_host(host)
    }
}

/// The `node.vm` section of `section`, the whole of hanzod.json, checked against `host`:
/// `None` when there is none, `Err` naming what is wrong with it.
pub fn parse(section: &Value, host: &Host) -> Result<Option<Config>, String> {
    let Some(v) = section.pointer("/node/vm").filter(|v| !v.is_null()) else {
        return Ok(None);
    };
    let cfg: Config = serde_json::from_value(v.clone()).map_err(|e| format!("node.vm: {e}"))?;
    cfg.validate(host)?;
    Ok(Some(cfg))
}

/// The stored `node.vm`, checked against the machine now.
pub fn load() -> Result<Option<Config>, String> {
    parse(&crate::engine::config(), &Host::now())
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use serde_json::json;

    /// A section in the documentation address ranges, with files that exist under `dir`.
    pub fn section(dir: &Path) -> Value {
        let data = dir.join("data");
        std::fs::create_dir_all(&data).unwrap();
        let share = dir.join("share");
        std::fs::create_dir_all(&share).unwrap();
        let k3s = dir.join("bin").join("k3s");
        std::fs::create_dir_all(k3s.parent().unwrap()).unwrap();
        executable(&k3s);
        json!({
            "name": "box-vm",
            "mirror": {"node": "box", "labels": ["hanzo.ai/storage-tier"], "taints": []},
            "cpus": 8,
            "memory_mb": 28672,
            "root_mb": 16384,
            "data": {"path": data.join("box-vm-data.ext4"), "size_gb": 600},
            "net": {"tap": "hvtap0", "mac": "52:54:00:13:00:3c", "ip": "192.0.2.60/24", "gw": "192.0.2.19", "dns": "192.0.2.1"},
            "datastore": ["zap+pq://192.0.2.19:9999", "zap+pq://192.0.2.57:9999", "zap+pq://192.0.2.235:9999"],
            "token": "lan/k3s/server-token",
            "peers": ["192.0.2.19", "192.0.2.57", "192.0.2.235", "192.0.2.60", "192.0.2.61", "192.0.2.62"],
            "tls_san": ["192.0.2.60"],
            "labels": {},
            "taints": [],
            "mounts": [{"host": share, "guest": "/srv/share", "write": true}],
            "k3s": k3s,
            "stop_timeout_s": 90,
            "autostart": true
        })
    }

    /// A program file only its owner can write, whatever the umask.
    pub fn executable(path: &Path) {
        std::fs::write(path, b"program").unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o755)).unwrap();
        }
    }

    pub fn host() -> Host {
        Host {
            cpus: 16,
            memory_bytes: 64 << 30,
            uid: euid(),
        }
    }

    pub fn config(dir: &Path) -> Config {
        let cfg: Config = serde_json::from_value(section(dir)).unwrap();
        cfg.validate(&host()).unwrap();
        cfg
    }

    /// The section with `edit` applied, as `parse` reads it.
    fn edited(dir: &Path, edit: impl FnOnce(&mut Value)) -> Result<Option<Config>, String> {
        let mut v = section(dir);
        edit(&mut v);
        parse(&json!({"node": {"vm": v}}), &host())
    }

    fn refused(dir: &Path, edit: impl FnOnce(&mut Value), field: &str) {
        let err = edited(dir, edit).unwrap_err();
        assert!(err.contains(field), "{err:?} does not name {field}");
    }

    #[test]
    fn a_whole_section_loads_and_none_is_none() {
        let dir = tempfile::tempdir().unwrap();
        let cfg = edited(dir.path(), |_| {}).unwrap().unwrap();
        assert_eq!(cfg.name, "box-vm");
        assert_eq!(cfg.net.ip.to_string(), "192.0.2.60/24");
        assert_eq!(cfg.lan(), vec!["192.0.2.0/24".parse::<Cidr>().unwrap()]);
        assert_eq!(parse(&json!({}), &host()), Ok(None));
        assert_eq!(parse(&json!({"node": {"vm": null}}), &host()), Ok(None));
    }

    #[test]
    fn what_is_left_out_takes_its_default() {
        let dir = tempfile::tempdir().unwrap();
        let mut v = section(dir.path());
        for k in [
            "mirror",
            "root_mb",
            "guard",
            "labels",
            "taints",
            "tls_san",
            "mounts",
            "k3s",
            "stop_timeout_s",
            "autostart",
        ] {
            v.as_object_mut().unwrap().remove(k);
        }
        v["net"].as_object_mut().unwrap().remove("dns");
        let c: Config = serde_json::from_value(v).unwrap();
        assert_eq!((c.root_mb, c.stop_timeout_s), (16384, 90));
        assert!(c.autostart && c.mirror.is_none() && c.net.dns.is_none());
        assert!(
            c.labels.is_empty()
                && c.taints.is_empty()
                && c.tls_san.is_empty()
                && c.mounts.is_empty()
        );
        assert_eq!(c.k3s, std::path::PathBuf::from("/usr/local/bin/k3s"));
        assert_eq!(c.guard, Guard::default());
        assert_eq!(c.lan(), vec![c.net.ip.subnet()]);
    }

    #[test]
    fn unknown_and_missing_fields_are_refused() {
        let dir = tempfile::tempdir().unwrap();
        for (edit, what) in [
            (
                Box::new(|v: &mut Value| v["cpu"] = json!(2)) as Box<dyn FnOnce(&mut Value)>,
                "unknown field",
            ),
            (
                Box::new(|v: &mut Value| v["data"]["gb"] = json!(2)),
                "unknown field",
            ),
            (
                Box::new(|v: &mut Value| v["net"]["vlan"] = json!(2)),
                "unknown field",
            ),
            (
                Box::new(|v: &mut Value| v["mounts"][0]["mode"] = json!("rw")),
                "unknown field",
            ),
            (
                Box::new(|v: &mut Value| v["guard"] = json!({"wan": []})),
                "unknown field",
            ),
            (
                Box::new(|v: &mut Value| v["mirror"]["extra"] = json!([])),
                "unknown field",
            ),
            (
                Box::new(|v: &mut Value| drop(v.as_object_mut().unwrap().remove("name"))),
                "missing field",
            ),
            (
                Box::new(|v: &mut Value| drop(v.as_object_mut().unwrap().remove("peers"))),
                "missing field",
            ),
            (
                Box::new(|v: &mut Value| v["cpus"] = json!("8")),
                "invalid type",
            ),
        ] {
            let err = edited(dir.path(), edit).unwrap_err();
            assert!(err.starts_with("node.vm: ") && err.contains(what), "{err}");
        }
    }

    #[test]
    fn every_value_is_checked() {
        let d = tempfile::tempdir().unwrap();
        let d = d.path();
        refused(d, |v| v["name"] = json!("Box_vm"), "node.vm.name");
        refused(d, |v| v["name"] = json!("-box"), "node.vm.name");
        refused(d, |v| v["name"] = json!("a".repeat(64)), "node.vm.name");
        refused(d, |v| v["cpus"] = json!(0), "node.vm.cpus");
        refused(d, |v| v["cpus"] = json!(17), "node.vm.cpus");
        refused(d, |v| v["memory_mb"] = json!(512), "node.vm.memory_mb");
        refused(d, |v| v["memory_mb"] = json!(65537), "node.vm.memory_mb");
        refused(d, |v| v["root_mb"] = json!(100), "node.vm.root_mb");
        refused(
            d,
            |v| v["stop_timeout_s"] = json!(5),
            "node.vm.stop_timeout_s",
        );
        refused(
            d,
            |v| v["stop_timeout_s"] = json!(601),
            "node.vm.stop_timeout_s",
        );
        refused(
            d,
            |v| v["data"]["size_gb"] = json!(0),
            "node.vm.data.size_gb",
        );
        refused(
            d,
            |v| v["data"]["path"] = json!("relative.ext4"),
            "node.vm.data.path",
        );
        refused(
            d,
            |v| v["data"]["path"] = json!("/a/../b.ext4"),
            "node.vm.data.path",
        );
        refused(
            d,
            |v| v["data"]["path"] = json!("/a:b.ext4"),
            "node.vm.data.path",
        );
        refused(
            d,
            |v| v["net"]["tap"] = json!("a-name-way-too-long"),
            "node.vm.net.tap",
        );
        refused(d, |v| v["net"]["tap"] = json!("tap,0"), "node.vm.net.tap");
        refused(
            d,
            |v| v["net"]["mac"] = json!("53:54:00:13:00:3c"),
            "node.vm.net.mac",
        );
        refused(
            d,
            |v| v["net"]["mac"] = json!("00:00:00:00:00:00"),
            "node.vm.net.mac",
        );
        refused(
            d,
            |v| v["net"]["mac"] = json!("52:54:00:13:00"),
            "six hex octets",
        );
        refused(d, |v| v["net"]["ip"] = json!("192.0.2.60"), "a.b.c.d/N");
        refused(
            d,
            |v| v["net"]["ip"] = json!("192.0.2.60/31"),
            "node.vm.net.ip",
        );
        refused(
            d,
            |v| v["net"]["ip"] = json!("192.0.2.0/24"),
            "node.vm.net.ip",
        );
        refused(
            d,
            |v| v["net"]["ip"] = json!("192.0.2.255/24"),
            "node.vm.net.ip",
        );
        refused(
            d,
            |v| v["net"]["gw"] = json!("198.51.100.1"),
            "node.vm.net.gw",
        );
        refused(
            d,
            |v| v["net"]["gw"] = json!("192.0.2.60"),
            "node.vm.net.gw",
        );
        refused(d, |v| v["net"]["dns"] = json!("resolver"), "IPv4");
        refused(d, |v| v["datastore"] = json!([]), "node.vm.datastore");
        refused(
            d,
            |v| v["datastore"] = json!(["http://192.0.2.19:2379"]),
            "node.vm.datastore",
        );
        refused(
            d,
            |v| v["datastore"] = json!(["zap://192.0.2.19:9999"]),
            "node.vm.datastore",
        );
        refused(
            d,
            |v| v["datastore"] = json!(["zap+pq://db.example:9999"]),
            "node.vm.datastore",
        );
        refused(
            d,
            |v| v["datastore"] = json!(["zap+pq://192.0.2.19"]),
            "node.vm.datastore",
        );
        refused(
            d,
            |v| v["datastore"] = json!(["zap+pq://192.0.2.19:2379"]),
            "node.vm.datastore",
        );
        refused(
            d,
            |v| v["datastore"] = json!(["zap+pq://192.0.2.19:9182"]),
            "node.vm.datastore",
        );
        refused(
            d,
            |v| v["datastore"] = json!(["zap+pq://127.0.0.1:9999"]),
            "node.vm.datastore",
        );
        refused(
            d,
            |v| v["datastore"] = json!(["zap+pq://0.0.0.0:9999"]),
            "node.vm.datastore",
        );
        refused(d, |v| v["token"] = json!("/lan/token"), "node.vm.token");
        refused(d, |v| v["token"] = json!("lan/../token"), "node.vm.token");
        refused(d, |v| v["token"] = json!("lan//token"), "node.vm.token");
        refused(d, |v| v["token"] = json!(""), "node.vm.token");
        refused(d, |v| v["token"] = json!("--as"), "node.vm.token");
        refused(d, |v| v["peers"] = json!([]), "node.vm.peers");
        refused(d, |v| v["peers"] = json!(["192.0.2.19"]), "node.vm.peers");
        refused(d, |v| v["peers"] = json!(["192.0.2.60"]), "node.vm.peers");
        refused(
            d,
            |v| v["peers"] = json!(["192.0.2.60", "192.0.2.60", "192.0.2.19"]),
            "node.vm.peers",
        );
        refused(d, |v| v["peers"] = json!(["10.1"]), "IPv4");
        refused(d, |v| v["guard"] = json!({"lan": []}), "node.vm.guard.lan");
        refused(
            d,
            |v| v["guard"] = json!({"lan": ["192.0.2.5/24"]}),
            "node.vm.guard.lan",
        );
        refused(
            d,
            |v| v["guard"] = json!({"extra": ["0.0.0.0/0"]}),
            "node.vm.guard.extra",
        );
        refused(
            d,
            |v| v["tls_san"] = json!(["not a name"]),
            "node.vm.tls_san",
        );
        refused(d, |v| v["labels"] = json!({"-bad": "x"}), "node.vm.labels");
        refused(d, |v| v["taints"] = json!(["k=v:Sometimes"]), "taint");
        refused(d, |v| v["taints"] = json!(["kv"]), "taint");
    }

    #[test]
    fn mounts_are_checked() {
        let d = tempfile::tempdir().unwrap();
        let d = d.path();
        refused(
            d,
            |v| v["mounts"][0]["host"] = json!("share"),
            "node.vm.mounts[0].host",
        );
        refused(
            d,
            |v| v["mounts"][0]["host"] = json!("/srv/../etc"),
            "node.vm.mounts[0].host",
        );
        refused(
            d,
            |v| v["mounts"][0]["host"] = json!("/srv/a:b"),
            "node.vm.mounts[0].host",
        );
        refused(
            d,
            |v| v["mounts"][0]["guest"] = json!("srv"),
            "node.vm.mounts[0].guest",
        );
        refused(
            d,
            |v| v["mounts"][0]["guest"] = json!("/srv/../etc"),
            "node.vm.mounts[0].guest",
        );
        for own in [
            "/",
            "/proc",
            "/run/x",
            "/etc/hanzo/node",
            "/opt/host-bin",
            "/var/lib/hanzo/x",
            "/var/log/pods",
        ] {
            refused(
                d,
                |v| v["mounts"][0]["guest"] = json!(own),
                "node.vm.mounts[0].guest",
            );
        }
        refused(
            d,
            |v| {
                let m = v["mounts"][0].clone();
                v["mounts"] = json!([m.clone(), m]);
            },
            "mounted twice",
        );
        refused(
            d,
            |v| {
                v["mounts"] = json!((0..17)
                    .map(|i| json!({"host": "/tmp", "guest": format!("/srv/{i}")}))
                    .collect::<Vec<_>>())
            },
            "node.vm.mounts",
        );
    }

    #[test]
    fn the_machine_is_asked_last() {
        let d = tempfile::tempdir().unwrap();
        let d = d.path();
        let cfg = config(d);
        let tight = Host { cpus: 4, ..host() };
        assert!(cfg.check_host(&tight).unwrap_err().contains("node.vm.cpus"));
        let small = Host {
            memory_bytes: 8 << 30,
            ..host()
        };
        assert!(cfg
            .check_host(&small)
            .unwrap_err()
            .contains("node.vm.memory_mb"));
        let unknown = Host {
            memory_bytes: 0,
            ..host()
        };
        assert!(cfg
            .check_host(&unknown)
            .unwrap_err()
            .contains("did not report"));
        // Another user's files are not ours to hand to a VM.
        let other = Host {
            uid: host().uid.wrapping_add(1),
            ..host()
        };
        assert!(cfg
            .check_host(&other)
            .unwrap_err()
            .contains("not owned by the invoking user"));
        // A mount whose directory is gone, and a data disk that is not a file.
        let mut gone = cfg.clone();
        gone.mounts[0].host = d.join("absent");
        assert!(gone
            .check_host(&host())
            .unwrap_err()
            .contains("mounts[0].host"));
        let mut dir_disk = cfg.clone();
        dir_disk.data.path = d.join("share");
        assert!(dir_disk
            .check_host(&host())
            .unwrap_err()
            .contains("is not a file"));
        let mut no_parent = cfg.clone();
        no_parent.data.path = d.join("absent").join("disk.ext4");
        assert!(no_parent
            .check_host(&host())
            .unwrap_err()
            .contains("data.path"));
        // The k3s binary must be one nobody else can replace.
        let mut writable = cfg.clone();
        let bin = d.join("loose-k3s");
        std::fs::write(&bin, b"k3s").unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&bin, std::fs::Permissions::from_mode(0o666)).unwrap();
        }
        writable.k3s = bin;
        assert!(writable
            .check_host(&host())
            .unwrap_err()
            .contains("node.vm.k3s"));
    }

    #[test]
    fn the_mirror_names_keys_and_refuses_what_qualifies_a_node() {
        let d = tempfile::tempdir().unwrap();
        let d = d.path();
        for key in [
            "kubernetes.io/hostname",
            "node.kubernetes.io/instance-type",
            "beta.kubernetes.io/arch",
            "node-role.kubernetes.io/control-plane",
            "k8s.io/x",
            "topology.k8s.io/zone",
            "k3s.io/hostname",
            "hanzo.ai.node-restriction.kubernetes.io/microvm",
            "hanzo.ai/kata",
            "hanzo.ai/kata-clh",
            "hanzo.ai/kvm",
            "hanzo.ai/microvm",
        ] {
            refused(d, |v| v["mirror"]["labels"] = json!([key]), "is refused");
            refused(d, |v| v["mirror"]["taints"] = json!([key]), "is refused");
        }
        refused(
            d,
            |v| v["mirror"]["labels"] = json!(["not a key"]),
            "not a valid key",
        );
        refused(
            d,
            |v| v["mirror"]["node"] = json!("Host_Node"),
            "node.vm.mirror.node",
        );
        let ok = edited(d, |v| v["mirror"] = json!({"node": "box", "labels": ["hanzo.ai/storage-tier", "tier"], "taints": ["hanzo.ai/dedicated"]})).unwrap().unwrap();
        assert_eq!(ok.mirror.unwrap().labels, ["hanzo.ai/storage-tier", "tier"]);
        // Only a name for a node is a name for a node: no mirror, no keys.
        assert!(edited(d, |v| v["mirror"] = json!("box")).is_err());
    }

    #[test]
    fn the_digest_is_stable_and_follows_the_shape() {
        let d = tempfile::tempdir().unwrap();
        let d = d.path();
        let cfg = config(d);
        assert_eq!(cfg.digest(), config(d).digest());
        assert_eq!(cfg.digest().len(), 64);
        // Key order in the file does not matter; what is in it does.
        let mut shuffled = section(d);
        let obj = shuffled.as_object_mut().unwrap();
        let (name, cpus) = (obj.remove("name").unwrap(), obj.remove("cpus").unwrap());
        obj.insert("cpus".into(), cpus);
        obj.insert("name".into(), name);
        let again: Config = serde_json::from_value(shuffled).unwrap();
        assert_eq!(again.digest(), cfg.digest());
        // Whether a stopped VM comes back at hanzod's start is not part of the running one.
        let mut manual = cfg.clone();
        manual.autostart = false;
        assert_eq!(manual.digest(), cfg.digest());
        let changes: [Box<dyn Fn(&mut Config)>; 12] = [
            Box::new(|c: &mut Config| c.name = "other".into()),
            Box::new(|c: &mut Config| c.cpus = 4),
            Box::new(|c: &mut Config| c.memory_mb += 1),
            Box::new(|c: &mut Config| c.root_mb += 1),
            Box::new(|c: &mut Config| c.data.size_gb += 1),
            Box::new(|c: &mut Config| c.net.gw = "192.0.2.57".parse().unwrap()),
            Box::new(|c: &mut Config| c.datastore.pop().map(drop).unwrap_or_default()),
            Box::new(|c: &mut Config| c.peers.pop().map(drop).unwrap_or_default()),
            Box::new(|c: &mut Config| {
                c.labels
                    .insert("k".into(), "v".into())
                    .map(drop)
                    .unwrap_or_default()
            }),
            Box::new(|c: &mut Config| c.guard.extra.push("192.0.2.0/24".parse().unwrap())),
            Box::new(|c: &mut Config| c.stop_timeout_s += 1),
            Box::new(|c: &mut Config| c.mirror.as_mut().unwrap().labels.clear()),
        ];
        let seen: std::collections::BTreeSet<String> = changes
            .iter()
            .map(|change| {
                let mut c = cfg.clone();
                change(&mut c);
                c.digest()
            })
            .chain([cfg.digest()])
            .collect();
        assert_eq!(seen.len(), 13, "each change names a different VM");
    }

    #[test]
    fn taints_and_cidrs_round_trip() {
        let t: Taint = "hanzo.ai/dedicated=infra:NoSchedule".parse().unwrap();
        assert_eq!(
            (t.key.as_str(), t.value.as_str(), t.effect.as_str()),
            ("hanzo.ai/dedicated", "infra", "NoSchedule")
        );
        assert_eq!(t.to_string(), "hanzo.ai/dedicated=infra:NoSchedule");
        assert_eq!(
            "k:NoExecute".parse::<Taint>().unwrap().to_string(),
            "k:NoExecute"
        );
        let c: Cidr = "192.0.2.77/24".parse().unwrap();
        assert_eq!(
            (c.network().to_string(), c.broadcast().to_string()),
            ("192.0.2.0".into(), "192.0.2.255".into())
        );
        assert!(
            c.contains("192.0.2.1".parse().unwrap()) && !c.contains("192.0.3.1".parse().unwrap())
        );
        assert_eq!("0.0.0.0/0".parse::<Cidr>().unwrap().mask(), 0);
        assert!("192.0.2.1/33".parse::<Cidr>().is_err());
    }
}
