// Copyright (C) 2026, Hanzo AI, Inc. All rights reserved.
// SPDX-License-Identifier: BSD-3-Clause-Eco

//! The VM node: a k3s server inside a microVM that hanzod starts and then leaves running.
//!
//! `node.vm` in `hanzod.json` (see [`config`]) describes one `hanzo-vm` guest per box. Its k3s
//! server joins the cluster the host's own k3s belongs to: the same datastore, the same server
//! token. hanzod starts the guest as the transient user unit `hanzo-node`, so the guest survives
//! hanzod's restarts and self-updates. hanzod's start reads the unit and adopts it; it replaces a
//! running guest only when asked to, by `POST /v1/cluster/up {"mode":"vm-node","restart":true}`.
//!
//! State is `<data>/node/`: `config/` (read-only in the guest: `config.yaml`, `registries.yaml`,
//! `guard.nft`, `boot.sh`, and the join token only until the node is Ready), `out/` (read-write in
//! the guest, where k3s writes its kubeconfig; hanzod never reads it), `mirror.json`,
//! `k3s-seed.yaml`, and the `joined` marker.

mod config;
mod disk;
mod launcher;
mod mirror;
pub(crate) mod probe;
pub(crate) mod render;
mod run;
mod token;
mod unit;

pub use config::Config;
pub use run::Runner;

use crate::ledger::Ledger;
use crate::storage_admission::{self, StorageMetrics};
use serde_json::{json, Value};
use std::io;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::sync::Mutex;
use unit::{Act, Ask, Unit};

/// Why a request was refused: an HTTP status and the reason.
pub type Refusal = (u16, String);

const UNIT: &str = "hanzo-node";
const API_PORT: u16 = 6443;
const GIB: u64 = 1 << 30;

/// Writes `bytes` to `path` whole or not at all, with `mode` from the file's creation.
pub(crate) fn write_atomic(path: &Path, bytes: &[u8], mode: u32) -> io::Result<()> {
    use std::io::Write;
    let mut name = path.file_name().unwrap_or_default().to_owned();
    name.push(".tmp");
    let tmp = path.with_file_name(name);
    let mut opts = std::fs::OpenOptions::new();
    opts.write(true).create(true).truncate(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(mode);
    }
    let written = (|| {
        let mut f = opts.open(&tmp)?;
        // The umask may have narrowed the mode at creation; set it exactly, while the file is empty.
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            f.set_permissions(std::fs::Permissions::from_mode(mode))?;
        }
        f.write_all(bytes)?;
        f.sync_all()?;
        std::fs::rename(&tmp, path)
    })();
    if written.is_err() {
        let _ = std::fs::remove_file(&tmp);
    }
    written
}

/// `<data>/node/`.
#[derive(Clone)]
struct State {
    root: PathBuf,
}

impl State {
    fn config(&self) -> PathBuf {
        self.root.join("config")
    }
    fn out(&self) -> PathBuf {
        self.root.join("out")
    }
    fn mirror(&self) -> PathBuf {
        self.root.join("mirror.json")
    }
    fn seed(&self) -> PathBuf {
        self.root.join("k3s-seed.yaml")
    }
    fn joined(&self) -> PathBuf {
        self.root.join("joined")
    }
    fn token(&self) -> PathBuf {
        self.config().join("token")
    }
    fn k3s(&self) -> PathBuf {
        self.config().join("config.yaml")
    }

    fn boot_id(&self) -> io::Result<String> {
        use std::io::Read;
        let mut opts = std::fs::OpenOptions::new();
        opts.read(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
        }
        let f = opts.open(self.out().join("boot-id"))?;
        let mut id = String::new();
        if f.metadata()?.is_file() {
            f.take(38).read_to_string(&mut id)?;
        }
        let id = id.trim();
        if id.len() != 36 || !id.bytes().enumerate().all(|(i, c)| {
            if matches!(i, 8 | 13 | 18 | 23) { c == b'-' } else { c.is_ascii_hexdigit() }
        }) {
            return Err(io::ErrorKind::InvalidData.into());
        }
        Ok(id.to_string())
    }

    fn create(&self) -> io::Result<()> {
        for dir in [self.root.clone(), self.config(), self.out()] {
            std::fs::create_dir_all(&dir)?;
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700))?;
            }
        }
        Ok(())
    }
}

/// The host's own k3s files that the VM's are seeded from, once.
pub struct HostFiles {
    pub k3s: PathBuf,
    pub registries: PathBuf,
}

impl HostFiles {
    fn machine() -> HostFiles {
        HostFiles {
            k3s: PathBuf::from("/etc/hanzo/k3s/config.yaml"),
            registries: PathBuf::from("/etc/hanzo/k3s/registries.yaml"),
        }
    }
}

pub type Load = Arc<dyn Fn() -> Result<Option<Config>, String> + Send + Sync>;
pub type Find = Arc<dyn Fn(&str) -> Option<PathBuf> + Send + Sync>;
pub type Sample = Arc<dyn Fn(&Path) -> io::Result<StorageMetrics> + Send + Sync>;

/// Everything outside hanzod that the VM node reads: what the machine runs, where its files are,
/// what it can hold. The machine's own is `Env::machine`.
pub struct Env {
    pub run: Runner,
    pub vm_help: fn(PathBuf) -> crate::table::Fut<'static, io::Result<Vec<u8>>>,
    pub root: PathBuf,
    pub kubeconfig: PathBuf,
    pub host: HostFiles,
    pub load: Load,
    pub find: Find,
    pub sample: Sample,
    /// How often a node that has not joined is asked whether it is Ready, and for how long.
    pub pace: Duration,
    pub patience: Duration,
}

impl Env {
    pub fn machine(kubeconfig: PathBuf) -> Env {
        Env {
            run: run::system(),
            vm_help: launcher::help,
            root: crate::paths::data().join("node"),
            kubeconfig,
            host: HostFiles::machine(),
            load: Arc::new(config::load),
            find: Arc::new(|name| match name {
                "hanzo-vm" => crate::research::discover_hanzo_vm(),
                other => run::system_bin(other),
            }),
            sample: Arc::new(|dir| {
                storage_admission::sample_host_metrics(&dir.display().to_string())
            }),
            pace: Duration::from_secs(5),
            patience: Duration::from_secs(20 * 60),
        }
    }
}

pub struct VmNode {
    ledger: Arc<Ledger>,
    env: Env,
    /// One change at a time: up, down, the start-up reconcile and the join.
    gate: Mutex<()>,
    watching: AtomicBool,
}

/// Whether the node object reports `Ready`.
fn ready(node: &Value) -> bool {
    node.pointer("/status/conditions")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .any(|c| {
            c.get("type").and_then(Value::as_str) == Some("Ready")
                && c.get("status").and_then(Value::as_str) == Some("True")
        })
}

impl VmNode {
    pub fn new(ledger: Arc<Ledger>, env: Env) -> Arc<VmNode> {
        Arc::new(VmNode {
            ledger,
            env,
            gate: Mutex::new(()),
            watching: AtomicBool::new(false),
        })
    }

    fn state(&self) -> State {
        State {
            root: self.env.root.clone(),
        }
    }

    fn config(&self) -> Result<Option<Config>, Refusal> {
        (self.env.load)().map_err(|e| (400u16, e))
    }

    /// A previous transient unit can outlive removal of its configuration.
    /// Do not require a systemd user bus on a purely direct installation.
    pub(crate) async fn permit_direct(&self) -> Result<(), Refusal> {
        let cfg = self.config()?;
        if cfg.as_ref().is_some_and(|c| c.autostart) {
            return Err((409, "node.vm also requests autostart".into()));
        }
        if cfg.is_some() || self.env.root.try_exists().map_err(|e| (503, e.to_string()))? {
            if self.unit().await? != Unit::Absent {
                return Err((409, "hanzo-node unit already owns the guest".into()));
            }
        }
        Ok(())
    }

    async fn systemctl(&self, args: &[&str], limit: Duration) -> Result<run::Ran, Refusal> {
        let mut all = vec!["--user"];
        all.extend_from_slice(args);
        (self.env.run)(run::Cmd::new(run::Tool::Systemctl, &all, limit))
            .await
            .map_err(|e| (503u16, format!("systemctl did not run: {e}")))
    }

    async fn unit(&self) -> Result<Unit, Refusal> {
        let ran = self
            .systemctl(
                &["show", UNIT, "--property=LoadState,ActiveState,SubState,MainPID,Description"],
                Duration::from_secs(10),
            )
            .await?;
        unit::from_show(ran.code, &ran.out).map_err(|e| (503u16, e))
    }

    /// The node object `name`, or `None` when the cluster has no such node.
    async fn node(&self, name: &str) -> Result<Option<Value>, String> {
        let kube = self.env.kubeconfig.display().to_string();
        let cmd = run::Cmd::new(
            run::Tool::Kubectl,
            &["--kubeconfig", &kube, "get", "node", name, "-o", "json", "--ignore-not-found"],
            Duration::from_secs(10),
        );
        let ran = (self.env.run)(cmd)
            .await
            .map_err(|e| format!("kubectl did not run: {e}"))?;
        if ran.code != 0 {
            return Err(format!("kubectl exited {}: {}", ran.code, run::gist(&ran.err)));
        }
        if ran.out.is_empty() {
            return Ok(None);
        }
        serde_json::from_slice(&ran.out)
            .map(Some)
            .map_err(|e| format!("kubectl gave no JSON: {e}"))
    }

    fn identity(cfg: &Config, node: &Value) -> Option<String> {
        let uid = node.pointer("/metadata/uid")?.as_str()?;
        if uid.is_empty() || node.pointer("/metadata/name")?.as_str()? != cfg.name
            || node.pointer("/metadata/deletionTimestamp").is_some_and(|v| !v.is_null()) {
            return None;
        }
        let ip = cfg.ip().to_string();
        let addresses = node.pointer("/status/addresses")?.as_array()?;
        addresses.iter().any(|a| a["type"] == "InternalIP" && a["address"] == ip)
            .then(|| json!({"uid": uid, "name": cfg.name, "data": cfg.data.path}).to_string())
    }

    fn current_guest(&self, cfg: &Config, n: &Value) -> Option<(String, String)> {
        let id = self.state().boot_id().ok()?;
        if !ready(n) || n.pointer("/status/nodeInfo/bootID")?.as_str()? != id {
            return None;
        }
        Some((Self::identity(cfg, n)?, id))
    }

    // Refuse a pre-existing name before allocating a disk or stopping any
    // owner. A joined node may reuse only its own persisted identity.
    async fn check_identity(&self, cfg: &Config) -> Result<(), Refusal> {
        let joined = match std::fs::read_to_string(self.state().joined()) {
            Ok(s) => Some(s),
            Err(e) if e.kind() == io::ErrorKind::NotFound => None,
            Err(e) => return Err((503, e.to_string())),
        };
        let node = self.node(&cfg.name).await.map_err(|e| (503, e))?;
        match (joined, node) {
            (None, None) => Ok(()),
            (Some(saved), Some(n)) if cfg.data.path.is_file()
                && Self::identity(cfg, &n).as_ref() == Some(&saved) => Ok(()),
            _ => Err((409, "node identity is already in use or cannot be verified".into())),
        }
    }

    /// Everything the guest is given, written under `<data>/node/`. The order puts what can
    /// refuse for want of a token or a node before what allocates: a refusal costs nothing.
    async fn prepare(
        &self,
        cfg: &Config,
        mke2fs: &Path,
        space: &StorageMetrics,
    ) -> Result<(), Refusal> {
        let st = self.state();
        let fail =
            |what: &str, e: &dyn std::fmt::Display| -> Refusal { (500, format!("{what}: {e}")) };
        st.create().map_err(|e| fail("state directory", &e))?;

        // The host's k3s tuning and registries, taken once.
        if !st.seed().exists() {
            let text =
                read_or_empty(&self.env.host.k3s).map_err(|e| fail("the host k3s config", &e))?;
            let seeded =
                render::seed(&text).map_err(|e| (500u16, format!("the host k3s config: {e}")))?;
            write_atomic(&st.seed(), seeded.as_bytes(), 0o644)
                .map_err(|e| fail("k3s-seed.yaml", &e))?;
        }
        let registries = st.config().join("registries.yaml");
        if !registries.exists() {
            let text = read_or_empty(&self.env.host.registries)
                .map_err(|e| fail("the host registries.yaml", &e))?;
            write_atomic(&registries, text.as_bytes(), 0o644)
                .map_err(|e| fail("registries.yaml", &e))?;
        }

        // The host node's labels and taints, taken once: the host node is going away.
        if let Some(m) = cfg.mirror.as_ref().filter(|_| !st.mirror().exists()) {
            let node = self
                .node(&m.node)
                .await
                .map_err(|e| (503u16, format!("mirror: {e}")))?;
            let node = node.ok_or_else(|| {
                (
                    503u16,
                    format!("mirror: the cluster has no node {}", m.node),
                )
            })?;
            let copied = mirror::select(&node, m).map_err(|e| (503u16, e))?;
            let text = serde_json::to_vec_pretty(&copied).map_err(|e| fail("mirror.json", &e))?;
            write_atomic(&st.mirror(), &text, 0o600).map_err(|e| fail("mirror.json", &e))?;
        }
        let copied: mirror::Copied = match std::fs::read(st.mirror()) {
            Ok(b) => serde_json::from_slice(&b).map_err(|e| fail("mirror.json", &e))?,
            Err(e) if e.kind() == io::ErrorKind::NotFound => mirror::Copied::default(),
            Err(e) => return Err(fail("mirror.json", &e)),
        };

        // The join token, while the node has not joined.
        let joined = st.joined().exists();
        let token = token::ensure(&self.env.run, &st.token(), &cfg.token, joined)
            .await
            .map_err(|e| (503u16, e))?;

        // The data disk.
        let made = disk::ensure(
            &cfg.data.path,
            cfg.data.size_gb.saturating_mul(GIB),
            mke2fs,
            space,
        )
        .map_err(|e| {
            let code: u16 = if e.kind() == io::ErrorKind::StorageFull {
                507
            } else {
                500
            };
            (code, format!("data disk {}: {e}", cfg.data.path.display()))
        })?;
        if made {
            self.ledger
                .record("hanzod", "cluster.up", "vm-node data disk made");
        }

        // The files themselves; config.yaml last, so it never names a token that is not there.
        let seed = std::fs::read_to_string(st.seed())
            .map_err(|e| fail("k3s-seed.yaml", &e))
            .and_then(|t| {
                render::read_seed(&t).map_err(|e| (500u16, format!("k3s-seed.yaml: {e}")))
            })?;
        let ha_peers = std::env::var("HANZO_HA_PEERS").ok();
        let k3s = render::k3s_config_with_ha_peers(cfg, &seed, &copied, token, ha_peers.as_deref())
            .map_err(|e| (500u16, e))?;
        let put = |name: &str, text: &str| {
            write_atomic(&st.config().join(name), text.as_bytes(), 0o644)
                .map_err(|e| fail(name, &e))
        };
        put("boot.sh", render::BOOT)?;
        put("guard.nft", &render::guard_rules(cfg))?;
        put("config.yaml", &k3s)
    }

    async fn launcher(&self, cfg: &Config) -> Result<PathBuf, Refusal> {
        let vm =
            (self.env.find)("hanzo-vm").ok_or((404u16, "hanzo-vm is not installed".to_string()))?;
        crate::proc::owned_by_us_alone(&vm).map_err(|e| (403u16, e.to_string()))?;
        let help = (self.env.vm_help)(vm.clone())
            .await
            .map_err(|_| (503u16, "cannot verify hanzo-vm run --help".to_string()))?;
        launcher::check(&render::vm_args(cfg, &self.state().root), &help)
            .map_err(|e| (409u16, e))?;
        Ok(vm)
    }

    async fn start(self: &Arc<Self>, cfg: &Config, vm: &Path) -> Result<(), Refusal> {
        let mke2fs = (self.env.find)("mke2fs").ok_or((
            404u16,
            "mke2fs is not installed: the data disk cannot be formatted".to_string(),
        ))?;
        let dir = cfg.data.path.parent().unwrap_or(Path::new("/"));
        let space = (self.env.sample)(dir).map_err(|e| {
            (
                500u16,
                format!("cannot read the free space of {}: {e}", dir.display()),
            )
        })?;
        self.prepare(cfg, &mke2fs, &space).await?;
        // Allocation can be slow. A different owner may have registered
        // since the first check, before the disk was prepared.
        self.check_identity(cfg).await?;
        match std::fs::remove_file(self.state().out().join("boot-id")) {
            Ok(()) => (),
            Err(e) if e.kind() == io::ErrorKind::NotFound => (),
            Err(e) => return Err((503, e.to_string())),
        }
        crate::proc::owned_by_us_alone(vm).map_err(|e| (403u16, e.to_string()))?;
        let args = render::unit_args(cfg, &cfg.digest(), vm, &self.state().root);
        let args: Vec<&str> = args.iter().map(String::as_str).collect();
        let ran = (self.env.run)(run::Cmd::new(
            run::Tool::SystemdRun,
            &args,
            Duration::from_secs(60),
        ))
        .await
        .map_err(|e| (503u16, format!("systemd-run did not run: {e}")))?;
        if ran.code != 0 {
            return Err((
                500u16,
                format!("systemd-run exited {}: {}", ran.code, run::gist(&ran.err)),
            ));
        }
        self.settle(cfg);
        Ok(())
    }

    /// Stops the guest and waits for it: systemd allows it `TimeoutStopSec`, then kills it.
    async fn stop(&self) -> Result<(), Refusal> {
        let ran = self
            .systemctl(&["stop", UNIT], Duration::from_secs(11 * 60))
            .await?;
        if ran.code != 0 {
            return Err((
                500u16,
                format!(
                    "systemctl stop exited {}: {}",
                    ran.code,
                    run::gist(&ran.err)
                ),
            ));
        }
        Ok(())
    }

    /// What follows a unit that runs: a node that has joined needs no token; one that has not is
    /// watched until it is Ready.
    fn settle(self: &Arc<Self>, cfg: &Config) {
        if self.state().joined().exists() {
            if let Err(e) = self.release() {
                crate::proc::rate_limited_eprintln("vm_node.release", &format!("vm-node: {e}"));
            }
        } else {
            self.watch(cfg.clone());
        }
    }

    /// The node has joined: the token file and the line that names it go. Safe to run again.
    fn release(&self) -> io::Result<()> {
        let st = self.state();
        if let Ok(text) = std::fs::read_to_string(st.k3s()) {
            if text.lines().any(|l| l.starts_with("token-file:")) {
                write_atomic(&st.k3s(), render::without_token(&text).as_bytes(), 0o644)?;
            }
        }
        token::remove(&st.token())
    }

    /// One bounded task per hanzod: asks whether the node is Ready until it is, or until
    /// patience ends. A node that has not joined by then is still not joined; the next up or the
    /// next start of hanzod watches again.
    fn watch(self: &Arc<Self>, cfg: Config) {
        if self.watching.swap(true, Ordering::SeqCst) {
            return;
        }
        let me = Arc::clone(self);
        tokio::spawn(async move {
            let name = &cfg.name;
            let end = Instant::now() + me.env.patience;
            loop {
                let current = me.node(name).await.ok().flatten().and_then(|n| me.current_guest(&cfg, &n));
                if let Some((identity, id)) = current {
                    let _held = me.gate.lock().await;
                    if !matches!(me.unit().await, Ok(Unit::Running { digest: Some(d) }) if d == cfg.digest())
                        || me.state().boot_id().ok() != Some(id) {
                        break;
                    }
                    let marked = write_atomic(&me.state().joined(), identity.as_bytes(), 0o600)
                        .and_then(|()| me.release());
                    match marked {
                        Ok(()) => {
                            me.ledger.record("hanzod", "cluster.up", "vm-node joined");
                        }
                        Err(e) => crate::proc::rate_limited_eprintln(
                            "vm_node.joined",
                            &format!("vm-node: cannot record the join: {e}"),
                        ),
                    }
                    break;
                }
                if Instant::now() >= end {
                    crate::proc::rate_limited_eprintln(
                        "vm_node.watch",
                        &format!("vm-node: node {name} is not Ready yet; no longer watching"),
                    );
                    break;
                }
                tokio::time::sleep(me.env.pace).await;
            }
            me.watching.store(false, Ordering::SeqCst);
        });
    }

    /// What to do about the unit, and doing it.
    async fn reconcile(self: &Arc<Self>, cfg: &Config, ask: Ask) -> Result<Act, Refusal> {
        let _held = self.gate.lock().await;
        let unit = self.unit().await?;
        let act = unit::decide(&unit, &cfg.digest(), ask);
        match act {
            Act::Busy => {
                return Err((
                    409u16,
                    "the node VM is stopping; try again when it has stopped".into(),
                ))
            }
            Act::Idle | Act::Drift => {}
            Act::Adopt => self.settle(cfg),
            Act::Start | Act::Restart => {
                self.check_identity(cfg).await?;
                let vm = self.launcher(cfg).await?;
                if act == Act::Restart {
                    self.stop().await?;
                }
                self.start(cfg, &vm).await?;
            }
        }
        Ok(act)
    }

    /// hanzod's own start: adopt a guest that runs, start one that should, report the rest.
    pub async fn boot(self: &Arc<Self>, allow_start: bool) {
        let cfg = match self.config() {
            Ok(Some(cfg)) => cfg,
            Ok(None) => return,
            Err((_, e)) => {
                crate::proc::rate_limited_eprintln("vm_node.boot", &format!("vm-node: {e}"));
                self.ledger.record(
                    "hanzod",
                    "cluster.up",
                    "vm-node refused: node.vm is not valid",
                );
                return;
            }
        };
        match self
            .reconcile(
                &cfg,
                Ask {
                    explicit: false,
                    restart: false,
                    autostart: cfg.autostart && allow_start,
                },
            )
            .await
        {
            Ok(act) => {
                self.ledger
                    .record("hanzod", "cluster.up", &format!("vm-node {act:?}"));
            }
            Err((_, e)) => {
                crate::proc::rate_limited_eprintln("vm_node.boot", &format!("vm-node: {e}"));
                self.ledger
                    .record("hanzod", "cluster.up", "vm-node refused at start");
            }
        }
    }

    /// `POST /v1/cluster/up {"mode":"vm-node"}`: whether a guest was started.
    pub async fn up(self: &Arc<Self>, who: &str, restart: bool) -> Result<bool, Refusal> {
        let cfg = self
            .config()?
            .ok_or((404u16, "node.vm is not set in hanzod.json".to_string()))?;
        let act = self
            .reconcile(
                &cfg,
                Ask {
                    explicit: true,
                    restart,
                    autostart: cfg.autostart,
                },
            )
            .await?;
        self.ledger
            .record(who, "cluster.up", &format!("vm-node {act:?}"));
        Ok(matches!(act, Act::Start | Act::Restart))
    }

    /// `POST /v1/cluster/down {"mode":"vm-node"}`: stops the guest, gracefully.
    pub async fn down(self: &Arc<Self>, who: &str) -> Result<(), Refusal> {
        let _held = self.gate.lock().await;
        if self.unit().await? != Unit::Absent {
            self.stop().await?;
            self.ledger.record(who, "cluster.down", "vm-node stopped");
        }
        Ok(())
    }

    /// The `vm_node` object of `GET /v1/cluster`.
    pub async fn status(&self) -> Value {
        let cfg = match self.config() {
            Ok(Some(cfg)) => cfg,
            Ok(None) => return json!({ "configured": false }),
            Err((_, e)) => return json!({ "configured": true, "error": e }),
        };
        let wanted = cfg.digest();
        let (unit, running) = match self.unit().await {
            Ok(u) => {
                let running = match &u {
                    Unit::Running { digest } => Some(digest.clone()),
                    _ => None,
                };
                (u.word().to_string(), running)
            }
            Err((_, e)) => {
                return json!({ "configured": true, "digest": wanted, "unit": "unknown", "error": e })
            }
        };
        let up = running.is_some();
        let drift = running.is_some_and(|d| d.as_deref() != Some(wanted.as_str()));
        let api = SocketAddr::new(cfg.ip().into(), API_PORT);
        let (ready_api, node) = if up {
            tokio::join!(probe::ready(api), self.node(&cfg.name))
        } else {
            (false, Ok(None))
        };
        json!({
            "configured": true,
            "unit": unit,
            "digest": wanted,
            "drift": drift,
            "ip": cfg.ip().to_string(),
            "ready_api": ready_api,
            "node_ready": match node {
                Ok(Some(n)) => json!(!drift && self.current_guest(&cfg, &n).is_some()),
                Ok(None) => json!(false),
                Err(_) => Value::Null,
            },
            "joined": self.state().joined().exists(),
        })
    }
}

fn read_or_empty(path: &Path) -> io::Result<String> {
    match std::fs::read_to_string(path) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(String::new()),
        other => other,
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::config::tests::config as test_config;
    use super::run::{scripted, Cmd, Ran, Tool};
    use super::*;
    use std::sync::Mutex as StdMutex;

    const SECRET: &str = "test-placeholder-token";

    #[test]
    fn the_description_unit_args_wrote_is_what_is_read_back() {
        let d = tempfile::tempdir().unwrap();
        let cfg = test_config(d.path());
        let digest = cfg.digest();
        let args = render::unit_args(
            &cfg,
            &digest,
            std::path::Path::new("/v"),
            std::path::Path::new("/s"),
        );
        let desc = args
            .iter()
            .find_map(|a| a.strip_prefix("--description="))
            .unwrap();
        let text = format!("LoadState=loaded\nActiveState=active\nSubState=running\nMainPID=123\nDescription={desc}\n");
        assert_eq!(
            unit::from_show(0, text.as_bytes()),
            Ok(Unit::Running {
                digest: Some(digest)
            })
        );
    }

    fn unit_show(state: &str, digest: &str) -> String {
        let service = match state {
            "active" => "SubState=running\nMainPID=123",
            "inactive" => "SubState=dead\nMainPID=0",
            "activating" => "SubState=auto-restart\nMainPID=0",
            "failed" => "SubState=failed\nMainPID=0",
            _ => "SubState=stop\nMainPID=123",
        };
        format!("LoadState=loaded\nActiveState={state}\n{service}\nDescription=hanzo-node digest={digest}\n")
    }

    #[tokio::test]
    async fn ambiguous_units_prevent_adoption_and_replacement() {
        for state in ["activating", "failed", "reloading"] {
            let r = rig();
            running(&r, &r.cfg.digest());
            r.world.lock().unwrap().unit = state.into();
            r.node.boot(true).await;
            assert_eq!(r.node.status().await["unit"], "unknown");
            assert_eq!(r.node.up("tester", true).await.unwrap_err().0, 503);
            assert_eq!(count(&r, Tool::SystemdRun, ""), 0);
            assert_eq!(count(&r, Tool::Systemctl, "stop"), 0);
            assert_eq!(count(&r, Tool::Kubectl, ""), 0);
            assert_eq!(count(&r, Tool::Hanzo, ""), 0);
            assert!(!r.node.watching.load(Ordering::SeqCst));
            assert!(!r.node.state().root.exists());
        }
    }

    /// A node VM with no `node.vm` section whose unit is in `unit` state, and the list of every
    /// command it runs.
    pub(crate) fn recorded(
        ledger: Arc<Ledger>,
        root: PathBuf,
        unit: &'static str,
    ) -> (Arc<VmNode>, Arc<StdMutex<Vec<Cmd>>>) {
        let (run, seen) = scripted(move |cmd| {
            let out = match (cmd.tool, cmd.args.get(1).map(String::as_str)) {
                (Tool::Systemctl, Some("show")) => unit_show(unit, "x"),
                _ => String::new(),
            };
            Ok(Ran {
                code: 0,
                out: out.into_bytes(),
                err: vec![],
            })
        });
        let mut env = Env::machine(root.join("kubeconfig"));
        env.run = run;
        env.root = root;
        env.load = Arc::new(|| Ok(None));
        (VmNode::new(ledger, env), seen)
    }

    /// The answers of a machine, changed by the test between calls.
    #[derive(Default)]
    struct World {
        unit: String,
        node: Option<Value>,
        digest_of_unit: String,
    }

    struct Rig {
        node: Arc<VmNode>,
        seen: Arc<StdMutex<Vec<Cmd>>>,
        world: Arc<StdMutex<World>>,
        dir: tempfile::TempDir,
        cfg: Config,
    }

    fn host_node(ready: bool) -> Value {
        json!({
            "metadata": {"name": "box", "labels": {"hanzo.ai/storage-tier": "archive", "kubernetes.io/hostname": "box"}},
            "spec": {"taints": []},
            "status": {"conditions": [{"type": "Ready", "status": if ready { "True" } else { "False" }}]}
        })
    }

    const BOOT_ID: &str = "5704293f-e84d-4e43-995a-d5d921fd6f37";

    fn vm_node_object(ready: bool) -> Value {
        json!({"metadata": {"name": "box-vm", "uid": "test-uid"}, "status": {
            "nodeInfo": {"bootID": BOOT_ID},
            "addresses": [{"type":"InternalIP","address":"192.0.2.60"}],
            "conditions": [{"type": "Ready", "status": if ready { "True" } else { "False" }}]}})
    }

    fn rig() -> Rig {
        // Refusal and adoption tests must not shell out to format a disk.
        // Give discovery a path so earlier checks still run. Executing it fails.
        rig_with_formatter(Some(PathBuf::new()))
    }

    fn disk_rig() -> Rig {
        let formatter = run::system_bin("mke2fs").expect("VM disk tests require e2fsprogs");
        rig_with_formatter(Some(formatter))
    }

    fn rig_with_formatter(formatter: Option<PathBuf>) -> Rig {
        let dir = tempfile::tempdir().unwrap();
        let mut cfg = test_config(dir.path());
        cfg.data.size_gb = 1;
        let host = HostFiles {
            k3s: dir.path().join("host-config.yaml"),
            registries: dir.path().join("host-registries.yaml"),
        };
        std::fs::write(&host.k3s, render::tests::HOST).unwrap();
        std::fs::write(&host.registries, "mirrors: {}\n").unwrap();
        let vm = dir.path().join("bin").join("hanzo-vm");
        config::tests::executable(&vm);
        let world = Arc::new(StdMutex::new(World {
            unit: "not-found".into(),
            ..World::default()
        }));
        let w = world.clone();
        let (run, seen) = scripted(move |cmd| {
            let w = w.lock().unwrap();
            let ok = |out: String| {
                Ok(Ran {
                    code: 0,
                    out: out.into_bytes(),
                    err: vec![],
                })
            };
            match cmd.tool {
                Tool::Systemctl if cmd.args.get(1).map(String::as_str) == Some("show") => {
                    let text = match w.unit.as_str() {
                        "not-found" => "LoadState=not-found\nActiveState=inactive\nDescription=hanzo-node.service\n".to_string(),
                        state => unit_show(state, &w.digest_of_unit),
                    };
                    ok(text)
                }
                Tool::Systemctl | Tool::SystemdRun => ok(String::new()),
                Tool::Hanzo => ok(format!("{{\"value\":\"{SECRET}\"}}")),
                Tool::Kubectl => {
                    let name = &cmd.args[4];
                    match (name.as_str(), &w.node) {
                        ("box", _) => ok(host_node(true).to_string()),
                        ("box-vm", Some(n)) => ok(n.to_string()),
                        _ => ok(String::new()),
                    }
                }
            }
        });
        let c = cfg.clone();
        let vm_path = vm.clone();
        let env = Env {
            vm_help: |_| Box::pin(async { Ok(launcher::SUPPORTED.to_vec()) }),
            run,
            root: dir.path().join("node"),
            kubeconfig: dir.path().join("kubeconfig"),
            host,
            load: Arc::new(move || Ok(Some(c.clone()))),
            find: Arc::new(move |name| match name {
                "hanzo-vm" => Some(vm_path.clone()),
                "mke2fs" => formatter.clone(),
                _ => None,
            }),
            sample: Arc::new(|dir| {
                Ok(StorageMetrics {
                    mount_path: dir.display().to_string(),
                    device_id: 1,
                    total_bytes: 1000 * GIB,
                    available_bytes: 900 * GIB,
                    used_pct: 10.0,
                    free_pct: 90.0,
                    io_psi: None,
                    nvme_max_temp_c: None,
                })
            }),
            pace: Duration::from_millis(10),
            patience: Duration::from_secs(10),
        };
        let ledger = Arc::new(Ledger::open(dir.path().join("ledger")));
        Rig {
            node: VmNode::new(ledger, env),
            seen,
            world,
            dir,
            cfg,
        }
    }

    fn commands(r: &Rig) -> Vec<(Tool, String)> {
        r.seen
            .lock()
            .unwrap()
            .iter()
            .map(|c| (c.tool, c.args.join(" ")))
            .collect()
    }

    fn count(r: &Rig, tool: Tool, needle: &str) -> usize {
        commands(r)
            .iter()
            .filter(|(t, a)| *t == tool && a.contains(needle))
            .count()
    }

    fn running(r: &Rig, digest: &str) {
        let mut w = r.world.lock().unwrap();
        w.unit = "active".into();
        w.digest_of_unit = digest.into();
    }

    #[test]
    fn ready_reads_the_node_condition() {
        assert!(ready(&host_node(true)));
        assert!(!ready(&host_node(false)));
        assert!(!ready(&json!({})));
        assert!(!ready(
            &json!({"status": {"conditions": [{"type": "MemoryPressure", "status": "True"}]}})
        ));
    }

    #[tokio::test]
    async fn competing_autostarts_and_leftover_units_are_held() {
        let mut r = rig();
        assert_eq!(r.node.permit_direct().await.unwrap_err().0, 409);
        r.node.boot(false).await;
        assert_eq!(count(&r, Tool::SystemdRun, ""), 0);
        assert_eq!(count(&r, Tool::Systemctl, "stop"), 0);
        assert!(!r.node.state().root.exists());

        // A direct-only machine needs no user manager. If an independent
        // guest's state remains, verify ownership even after config removal.
        Arc::get_mut(&mut r.node).unwrap().env.load = Arc::new(|| Ok(None));
        let calls = commands(&r);
        r.node.permit_direct().await.unwrap();
        assert_eq!(commands(&r), calls);
        r.node.state().create().unwrap();
        running(&r, "old");
        assert_eq!(r.node.permit_direct().await.unwrap_err().0, 409);
        r.world.lock().unwrap().unit = "deactivating".into();
        assert_eq!(r.node.permit_direct().await.unwrap_err().0, 409);
        r.world.lock().unwrap().unit = "not-found".into();
        r.node.permit_direct().await.unwrap();
    }

    #[tokio::test]
    async fn refuse_name_collision_before_stopping_or_allocating() {
        let r = rig();
        for ready in [true, false] {
            r.world.lock().unwrap().node = Some(vm_node_object(ready));
            assert_eq!(r.node.up("tester", false).await.unwrap_err().0, 409);
        }
        running(&r, "another");
        assert_eq!(r.node.up("tester", true).await.unwrap_err().0, 409);
        assert_eq!(count(&r, Tool::Systemctl, "stop"), 0);
        assert_eq!(count(&r, Tool::SystemdRun, ""), 0);
        assert_eq!(count(&r, Tool::Hanzo, ""), 0);
        assert!(!r.node.state().joined().exists());
        assert!(!r.cfg.data.path.exists());
    }

    #[tokio::test]
    async fn node_identity_is_bound_to_the_guest_boot_and_persisted_uid() {
        let r = rig();
        let state = r.node.state();
        state.create().unwrap();
        let n = vm_node_object(true);
        let mut wrong = n.clone();
        wrong["status"]["addresses"][0]["address"] = json!("192.0.2.1");
        assert!(VmNode::identity(&r.cfg, &wrong).is_none());
        std::fs::write(state.out().join("boot-id"), BOOT_ID.replace('5', "9")).unwrap();
        assert!(r.node.current_guest(&r.cfg, &n).is_none());
        std::fs::write(state.out().join("boot-id"), BOOT_ID).unwrap();
        let (marker, _) = r.node.current_guest(&r.cfg, &n).unwrap();
        std::fs::write(state.joined(), marker).unwrap();
        r.world.lock().unwrap().node = Some(n.clone());
        assert_eq!(r.node.check_identity(&r.cfg).await.unwrap_err().0, 409);
        std::fs::write(&r.cfg.data.path, b"fake").unwrap();
        r.node.check_identity(&r.cfg).await.unwrap();
        let mut replacement = n;
        replacement["metadata"]["uid"] = json!("different-uid");
        r.world.lock().unwrap().node = Some(replacement);
        assert_eq!(r.node.check_identity(&r.cfg).await.unwrap_err().0, 409);
    }

    #[tokio::test]
    async fn missing_formatter_refuses_before_setup() {
        let r = rig_with_formatter(None);
        let (code, why) = r.node.up("tester", false).await.unwrap_err();
        assert_eq!(code, 404);
        assert!(why.contains("mke2fs"), "{why}");
        assert!(!r.cfg.data.path.exists());
        assert_eq!(count(&r, Tool::Hanzo, ""), 0);
        assert_eq!(count(&r, Tool::SystemdRun, ""), 0);
    }

    #[tokio::test]
    async fn a_first_up_makes_everything_and_starts_the_unit() {
        let r = disk_rig();
        assert!(r.node.up("tester", false).await.unwrap());
        let st = State {
            root: r.dir.path().join("node"),
        };

        // The state directories are the user's alone.
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            for d in [st.root.clone(), st.config(), st.out()] {
                assert_eq!(
                    std::fs::metadata(&d).unwrap().permissions().mode() & 0o777,
                    0o700,
                    "{}",
                    d.display()
                );
            }
        }
        // What the guest is given.
        assert_eq!(
            std::fs::read_to_string(st.config().join("boot.sh")).unwrap(),
            render::BOOT
        );
        assert_eq!(
            std::fs::read_to_string(st.config().join("guard.nft")).unwrap(),
            render::guard_rules(&r.cfg)
        );
        assert_eq!(
            std::fs::read_to_string(st.config().join("registries.yaml")).unwrap(),
            "mirrors: {}\n"
        );
        let k3s = std::fs::read_to_string(st.k3s()).unwrap();
        assert!(k3s.contains("token-file: /etc/hanzo/node/token\n"));
        assert!(
            k3s.contains("node-label:\n- hanzo.ai/storage-tier=archive\n"),
            "{k3s}"
        );
        assert!(k3s.contains("max-pods=250"));
        assert_eq!(std::fs::read_to_string(st.token()).unwrap(), SECRET);
        assert!(st.seed().is_file() && st.mirror().is_file() && !st.joined().exists());
        // Only the named label was taken from the host node.
        let copied = std::fs::read_to_string(st.mirror()).unwrap();
        assert!(
            copied.contains("hanzo.ai/storage-tier") && !copied.contains("hostname"),
            "{copied}"
        );
        // The data disk exists, formatted, and is the whole size asked.
        assert_eq!(std::fs::metadata(&r.cfg.data.path).unwrap().len(), GIB);
        // The unit command is exactly the golden one; nothing secret is in any argument.
        let calls = commands(&r);
        let vm = r.dir.path().join("bin").join("hanzo-vm");
        let want = render::unit_args(&r.cfg, &r.cfg.digest(), &vm, &st.root).join(" ");
        assert_eq!(
            calls
                .iter()
                .filter(|(t, _)| *t == Tool::SystemdRun)
                .map(|(_, a)| a.clone())
                .collect::<Vec<_>>(),
            [want]
        );
        assert!(calls.iter().all(|(_, a)| !a.contains("s3cr3t")));
        assert_eq!(
            calls.first().unwrap().1,
            "--user show hanzo-node --property=LoadState,ActiveState,SubState,MainPID,Description"
        );
        // The status says what is wanted.
        let status = r.node.status().await;
        assert_eq!(status["configured"], true);
        assert_eq!(status["digest"], r.cfg.digest());
        assert_eq!(status["joined"], false);
        assert_eq!(status["ip"], "192.0.2.60");
        // The node is watched until it is Ready.
        assert!(r.node.watching.load(Ordering::SeqCst));
    }

    #[tokio::test]
    async fn a_guest_that_runs_the_wanted_config_is_adopted_and_another_is_reported() {
        let r = rig();
        running(&r, &r.cfg.digest());
        assert!(!r.node.up("tester", false).await.unwrap());
        let status = r.node.status().await;
        assert_eq!(status["unit"], "active");
        assert_eq!(status["drift"], false);
        assert_eq!(count(&r, Tool::SystemdRun, ""), 0);
        // Nothing was written for a guest that was already running.
        assert!(!r.dir.path().join("node").join("config").exists());

        running(&r, "not-this-one");
        assert!(!r.node.up("tester", false).await.unwrap());
        assert_eq!(r.node.status().await["drift"], true);
        assert_eq!(count(&r, Tool::SystemdRun, ""), 0);
        assert_eq!(count(&r, Tool::Systemctl, "stop"), 0);
    }

    #[tokio::test]
    async fn incompatible_launcher_cannot_provision_or_replace_a_guest() {
        for restart in [false, true] {
            let mut r = rig();
            if restart {
                running(&r, "previous");
            }
            Arc::get_mut(&mut r.node).unwrap().env.vm_help =
                |_| Box::pin(async { Ok(b"--net-tap <IFACE>\n--disk <PATH>".to_vec()) });
            let (code, why) = r.node.up("tester", restart).await.unwrap_err();
            assert_eq!(code, 409);
            assert!(
                why.contains("--net") && why.contains("--stop-timeout"),
                "{why}"
            );
            assert_eq!(count(&r, Tool::Systemctl, "stop"), 0);
            assert_eq!(count(&r, Tool::SystemdRun, ""), 0);
            assert_eq!(count(&r, Tool::Hanzo, ""), 0);
            assert!(!r.node.state().root.exists());
            assert!(!r.cfg.data.path.exists());
        }
    }

    #[tokio::test]
    async fn unavailable_launcher_does_not_prevent_adoption_or_allow_restart() {
        let mut r = rig();
        Arc::get_mut(&mut r.node).unwrap().env.vm_help =
            |_| Box::pin(async { Err(io::Error::other("private details")) });
        running(&r, &r.cfg.digest());
        assert!(!r.node.up("tester", false).await.unwrap());
        let (code, why) = r.node.up("tester", true).await.unwrap_err();
        assert_eq!(code, 503);
        assert!(!why.contains("private details"));
        assert_eq!(count(&r, Tool::Systemctl, "stop"), 0);
        assert_eq!(count(&r, Tool::SystemdRun, ""), 0);
    }

    #[tokio::test]
    async fn managed_unit_survives_daemon_reconstruction_in_manual_mode() {
        let mut r = rig();
        let digest = r.cfg.digest();
        r.cfg.autostart = false;
        assert_eq!(digest, r.cfg.digest());
        let cfg = r.cfg.clone();
        let env = &mut Arc::get_mut(&mut r.node).unwrap().env;
        env.load = Arc::new(move || Ok(Some(cfg.clone())));
        env.find = Arc::new(|_| panic!("adoption should never launch a guest"));

        // A first join needs an unused name. A previous owner's Ready Node
        // alone cannot qualify a new unit, even with a matching internal IP.
        let n = vm_node_object(true);
        r.world.lock().unwrap().node = Some(n.clone());
        assert_eq!(r.node.up("tester", false).await.unwrap_err().0, 409);
        let st = r.node.state();
        assert!(!st.root.exists());

        // Existing independent unit after a completed join. Run the boot
        // path twice with fresh daemon-local state and the same user manager.
        st.create().unwrap();
        std::fs::write(&r.cfg.data.path, b"fixture").unwrap();
        std::fs::write(st.out().join("boot-id"), BOOT_ID).unwrap();
        let (marker, _) = r.node.current_guest(&r.cfg, &n).unwrap();
        std::fs::write(st.joined(), &marker).unwrap();
        running(&r, &digest);
        for _ in 0..2 {
            let VmNode { ledger, env, .. } = Arc::try_unwrap(r.node).ok().unwrap();
            r.node = VmNode::new(ledger, env);
            // settle() completes interrupted post-join cleanup on adoption.
            std::fs::write(st.k3s(), "node-name: box-vm\ntoken-file: /fixture\n").unwrap();
            r.node.boot(true).await;
            assert_eq!(r.node.permit_direct().await.unwrap_err().0, 409);
            r.node.check_identity(&r.cfg).await.unwrap();
            assert_eq!(std::fs::read_to_string(st.joined()).unwrap(), marker);
            assert_eq!(st.boot_id().unwrap(), BOOT_ID);
            assert_eq!(std::fs::read_to_string(st.k3s()).unwrap(), "node-name: box-vm\n");
            assert!(!r.node.watching.load(Ordering::SeqCst));
        }
        // Transient user units can disappear on manager restart. A daemon
        // replacement in manual mode must leave that condition for review.
        r.world.lock().unwrap().unit = "not-found".into();
        r.node.boot(true).await;
        assert_eq!(count(&r, Tool::Systemctl, "stop"), 0);
        assert_eq!(count(&r, Tool::SystemdRun, ""), 0);
        assert_eq!(count(&r, Tool::Hanzo, ""), 0);
    }

    #[tokio::test]
    async fn only_a_request_restarts_a_guest() {
        let r = disk_rig();
        running(&r, "not-this-one");
        assert!(r.node.up("tester", true).await.unwrap());
        let calls = commands(&r);
        let stop = calls
            .iter()
            .position(|(t, a)| *t == Tool::Systemctl && a == "--user stop hanzo-node")
            .expect("stopped first");
        let start = calls
            .iter()
            .position(|(t, _)| *t == Tool::SystemdRun)
            .expect("then started");
        assert!(stop < start);
    }

    #[tokio::test]
    async fn hanzods_own_start_adopts_reports_or_starts() {
        // A guest that runs the wanted config: adopted.
        let r = disk_rig();
        running(&r, &r.cfg.digest());
        r.node.boot(true).await;
        assert_eq!(count(&r, Tool::SystemdRun, ""), 0);
        // A guest that runs another config: left running, never restarted by hanzod.
        running(&r, "not-this-one");
        r.node.boot(true).await;
        assert_eq!(
            (
                count(&r, Tool::SystemdRun, ""),
                count(&r, Tool::Systemctl, "stop")
            ),
            (0, 0)
        );
        // Nothing runs and autostart is on: started.
        r.world.lock().unwrap().unit = "not-found".into();
        r.node.boot(true).await;
        assert_eq!(count(&r, Tool::SystemdRun, ""), 1);
        // Nothing runs and autostart is off: left alone.
        let mut manual = rig();
        manual.cfg.autostart = false;
        let c = manual.cfg.clone();
        Arc::get_mut(&mut manual.node).unwrap().env.load = Arc::new(move || Ok(Some(c.clone())));
        manual.node.boot(true).await;
        assert_eq!(count(&manual, Tool::SystemdRun, ""), 0);
        assert!(!manual.dir.path().join("node").join("config").exists());
    }

    #[tokio::test]
    async fn a_stopping_guest_is_not_started_over() {
        let r = rig();
        r.world.lock().unwrap().unit = "deactivating".into();
        let (code, why) = r.node.up("tester", true).await.unwrap_err();
        assert_eq!(code, 409, "{why}");
        assert_eq!(count(&r, Tool::SystemdRun, ""), 0);
    }

    #[tokio::test]
    async fn a_node_that_reports_ready_has_joined_and_its_token_is_gone() {
        let r = disk_rig();
        r.node.up("tester", false).await.unwrap();
        running(&r, &r.cfg.digest());
        r.world.lock().unwrap().node = Some(vm_node_object(false));
        let st = State {
            root: r.dir.path().join("node"),
        };
        assert!(st.token().exists());
        // Not Ready yet: the watch keeps asking.
        tokio::time::sleep(Duration::from_millis(60)).await;
        assert!(st.token().exists() && !st.joined().exists());
        r.world.lock().unwrap().node = Some(vm_node_object(true));
        // A stale Ready condition from an earlier guest cannot finish this join.
        tokio::time::sleep(Duration::from_millis(60)).await;
        assert!(st.token().exists() && !st.joined().exists());
        std::fs::write(st.out().join("boot-id"), BOOT_ID).unwrap();
        for _ in 0..200 {
            if st.joined().exists() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert!(
            st.joined().exists(),
            "the node reported Ready and was not marked"
        );
        assert!(!st.token().exists());
        let k3s = std::fs::read_to_string(st.k3s()).unwrap();
        assert!(
            !k3s.contains("token-file") && k3s.contains("node-name: box-vm"),
            "{k3s}"
        );
        // The watch ended; a later start never asks KMS or the host node again.
        for _ in 0..200 {
            if !r.node.watching.load(Ordering::SeqCst) {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        let (kms, host) = (
            count(&r, Tool::Hanzo, ""),
            count(&r, Tool::Kubectl, "node box -o"),
        );
        assert_eq!((kms, host), (1, 1));
        r.world.lock().unwrap().unit = "not-found".into();
        r.node.up("tester", false).await.unwrap();
        assert_eq!(
            (
                count(&r, Tool::Hanzo, ""),
                count(&r, Tool::Kubectl, "node box -o")
            ),
            (1, 1)
        );
        assert!(!st.token().exists());
        assert!(!std::fs::read_to_string(st.k3s())
            .unwrap()
            .contains("token-file"));
    }

    #[tokio::test]
    async fn a_node_that_has_not_joined_and_has_no_token_does_not_start() {
        let mut r = rig();
        // KMS fails: the refusal names it, nothing is allocated, nothing is started.
        let failing = scripted(|c| match c.tool {
            Tool::Hanzo => Ok(Ran {
                code: 1,
                out: vec![],
                err: b"not signed in".to_vec(),
            }),
            Tool::Kubectl if c.args[4] == "box-vm" => Ok(Ran {
                code: 0,
                out: vec![],
                err: vec![],
            }),
            Tool::Kubectl => Ok(Ran {
                code: 0,
                out: host_node(true).to_string().into_bytes(),
                err: vec![],
            }),
            _ => Ok(Ran {
                code: 0,
                out: b"LoadState=not-found\nActiveState=inactive\n".to_vec(),
                err: vec![],
            }),
        })
        .0;
        Arc::get_mut(&mut r.node).unwrap().env.run = failing;
        let (code, why) = r.node.up("tester", false).await.unwrap_err();
        assert_eq!(code, 503);
        assert!(
            why.contains("has not joined") && why.contains("not signed in"),
            "{why}"
        );
        assert!(!r.cfg.data.path.exists(), "a refusal allocated the disk");
        assert!(!State {
            root: r.dir.path().join("node")
        }
        .token()
        .exists());
    }

    #[tokio::test]
    async fn down_stops_the_unit_and_asks_nothing_when_it_is_not_there() {
        let r = rig();
        r.node.down("tester").await.unwrap();
        assert_eq!(count(&r, Tool::Systemctl, "stop"), 0);
        running(&r, &r.cfg.digest());
        r.node.down("tester").await.unwrap();
        assert_eq!(count(&r, Tool::Systemctl, "stop hanzo-node"), 1);
    }

    #[tokio::test]
    async fn status_before_and_after() {
        let r = rig();
        let before = r.node.status().await;
        assert_eq!(before["unit"], "inactive");
        assert_eq!(before["ready_api"], false);
        assert_eq!(before["node_ready"], false);
        assert_eq!(before["drift"], false);
        running(&r, "other");
        r.world.lock().unwrap().node = Some(vm_node_object(true));
        let after = r.node.status().await;
        assert_eq!(after["unit"], "active");
        assert_eq!(after["drift"], true);
        assert_eq!(after["node_ready"], false);
        r.node.state().create().unwrap();
        std::fs::write(r.node.state().out().join("boot-id"), BOOT_ID).unwrap();
        running(&r, &r.cfg.digest());
        assert_eq!(r.node.status().await["node_ready"], true);
        // Unconfigured and invalid sections say so.
        let mut off = rig();
        Arc::get_mut(&mut off.node).unwrap().env.load = Arc::new(|| Ok(None));
        assert_eq!(off.node.status().await, json!({"configured": false}));
        Arc::get_mut(&mut off.node).unwrap().env.load =
            Arc::new(|| Err("node.vm.cpus: must be at least 1".into()));
        assert_eq!(
            off.node.status().await["error"],
            "node.vm.cpus: must be at least 1"
        );
        assert_eq!(off.node.up("t", false).await.unwrap_err().0, 400);
        let mut none = rig();
        Arc::get_mut(&mut none.node).unwrap().env.load = Arc::new(|| Ok(None));
        assert_eq!(none.node.up("t", false).await.unwrap_err().0, 404);
    }

    #[test]
    fn writes_are_whole_and_private() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("f");
        write_atomic(&file, b"one", 0o600).unwrap();
        write_atomic(&file, b"two", 0o600).unwrap();
        assert_eq!(std::fs::read(&file).unwrap(), b"two");
        assert!(!dir.path().join("f.tmp").exists());
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(
                std::fs::metadata(&file).unwrap().permissions().mode() & 0o777,
                0o600
            );
        }
        assert!(write_atomic(&dir.path().join("absent").join("f"), b"x", 0o600).is_err());
    }
}
