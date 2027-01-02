// Copyright (C) 2026, Hanzo AI, Inc. All rights reserved.
// SPDX-License-Identifier: BSD-3-Clause-Eco

//! Rolls a three-member Quasar group from one built `hanzod` to another.
//!
//! Each member is a real `hanzod ha-serve` process on its own loopback address
//! with the ports, timeouts and mutual TLS a fleet uses. One lease client per
//! member reads and replaces its own lease throughout, over ML-KEM + ML-DSA.
//! The group first rolls onto the same binary, which gives the cost of a
//! restart alone, then onto the new one.
//!
//! - no acknowledged lease is lost;
//! - while one member restarts, each of the other two goes without an
//!   acknowledged write no longer than `LEASE`;
//! - once a step has settled, every member answers every call.
//!
//! `.hanzo/scripts/roll.sh` builds both binaries into `target/roll` and runs this.

use crate::ha::quasar_zap::tests::generate_ephemeral_pure_pq_pki;
use crate::ha::quasar_zap::{
    build_pure_pq_client_connector, decode_lease_resp, decode_zap_raw, encode_lease_cas_req,
    encode_lease_create_req, encode_lease_get_req, encode_zap_node_id_handshake, encode_zap_raw,
    read_le_frame, unwrap_zap_correlated, wrap_zap_correlated, write_le_frame, LeaseZapResp,
    QuasarZapTlsConfig, LEASE_ERR_CONFLICT, ZAP_OP_LEASE_CAS, ZAP_OP_LEASE_CREATE,
    ZAP_OP_LEASE_GET, ZAP_REQ_FLAG_REQ,
};
use std::fs::File;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::net::TcpStream;
use tokio::process::{Child, Command};
use tokio::time::{sleep, timeout, Instant};
use tokio_rustls::client::TlsStream;
use tokio_rustls::TlsConnector;

const LEASE: Duration = Duration::from_secs(30);
const CALL: Duration = Duration::from_secs(10);
const SETTLE: Duration = Duration::from_secs(20);
const HOLD: Duration = Duration::from_secs(25);

const IDS: [&str; 3] = ["a", "b", "c"];

fn ip(i: usize) -> String {
    format!("127.0.0.{}", 11 + i)
}

struct Member {
    i: usize,
    dir: PathBuf,
    tls: PathBuf,
    child: Option<Child>,
}

impl Member {
    /// `unified` adds the :9999 listener beside :9182 and :2380, as a member has
    /// it while the group still holds members that know only the older ports.
    fn start(&mut self, bin: &Path, unified: bool) {
        let me = ip(self.i);
        let peers: Vec<_> = (0..3).map(|j| format!("{}@{}:2380", IDS[j], ip(j))).collect();
        let log = File::options().create(true).append(true).open(self.dir.join("log")).unwrap();
        let mut c = Command::new(bin);
        c.arg("ha-serve")
            .env_clear()
            .env("PATH", "/usr/bin:/bin")
            .env("HOME", &self.dir)
            .env("HANZO_DATA_DIR", self.dir.join("data"))
            .env("HANZO_RNS_LAN_DISCOVERY", "0")
            .env("HANZO_HA_ENABLED", "1")
            .env("HANZO_HA_BACKEND", "quasar")
            .env("HANZO_HA_ADAPTER", "zap-only")
            .env("HANZO_HA_NODE_ID", IDS[self.i])
            .env("HANZO_HA_METRICS_DISABLE_HTTP", "1")
            .env("HANZO_HA_METRICS_BIND_ADDRESS", "off")
            .env("HANZO_HA_PEER_REQUIRE_TLS", "1")
            .env("HANZO_HA_PEER_TLS_SERVER_NAME", "localhost")
            .env("HANZO_HA_QUASAR_ZAP_LISTEN", format!("{me}:9182"))
            .env("HANZO_HA_QUASAR_ZAP_REQUIRE_TLS", "true")
            .env("HANZO_HA_QUASAR_ZAP_REQUIRE_CLIENT_CERT", "true")
            .env("HANZO_HA_QUASAR_ZAP_TLS_CERT", self.tls.join("tls.crt"))
            .env("HANZO_HA_QUASAR_ZAP_TLS_KEY", self.tls.join("tls.key"))
            .env("HANZO_HA_QUASAR_ZAP_TLS_CA", self.tls.join("ca.crt"))
            .env(
                "HANZO_HA_ENDPOINT",
                format!(
                    "quasar://{}?node-id={}&listen={me}:2380&advertise={me}:2380&peers={}&quorum=2\
                     &heartbeat-interval=500ms&lease-timeout=30s&rpc-timeout=20s&sync=true",
                    self.dir.join("quasar").display(),
                    IDS[self.i],
                    peers.join(",")
                ),
            )
            .stdin(Stdio::null())
            .stdout(log.try_clone().unwrap())
            .stderr(log)
            .kill_on_drop(true);
        if unified {
            c.env("HANZO_HA_ZAP_ADDR", format!("{me}:9999"))
                .env("HANZO_QUASAR_UDS_PATH", self.dir.join("quasar.sock"))
                .env("HANZO_QUASAR_COMPAT_9182", "1")
                .env("HANZO_QUASAR_COMPAT_2380", "1");
        }
        self.child = Some(c.spawn().unwrap_or_else(|e| panic!("{}: {e}", bin.display())));
    }

    async fn stop(&mut self) {
        let Some(mut child) = self.child.take() else {
            return;
        };
        if let Some(pid) = child.id() {
            // SAFETY: the pid is this live child's; signalling it has no memory effects.
            unsafe { libc::kill(pid as i32, libc::SIGTERM) };
        }
        if timeout(Duration::from_secs(20), child.wait()).await.is_err() {
            child.kill().await.unwrap();
        }
    }

    fn count(&self, needle: &str) -> usize {
        let log = std::fs::read_to_string(self.dir.join("log")).unwrap_or_default();
        log.lines().filter(|l| l.contains(needle)).count()
    }
}

struct Conn {
    stream: TlsStream<TcpStream>,
    next: u32,
}

impl Conn {
    async fn open(tls: &TlsConnector, i: usize) -> Result<Conn, String> {
        let tcp = TcpStream::connect((ip(i).as_str(), 9182)).await.map_err(|e| format!("dial: {e}"))?;
        tcp.set_nodelay(true).map_err(|e| e.to_string())?;
        let name = rustls_pki_types::ServerName::try_from("localhost").unwrap();
        let mut stream = tls.connect(name, tcp).await.map_err(|e| format!("tls: {e}"))?;
        write_le_frame(&mut stream, &encode_zap_node_id_handshake("roll"))
            .await
            .map_err(|e| format!("hello: {e}"))?;
        read_le_frame(&mut stream)
            .await
            .map_err(|e| format!("hello: {e}"))?
            .ok_or("hello: closed")?;
        Ok(Conn { stream, next: 1 })
    }

    async fn call(&mut self, op: u16, body: &[u8]) -> Result<LeaseZapResp, String> {
        let id = self.next;
        self.next += 1;
        let req = wrap_zap_correlated(id, ZAP_REQ_FLAG_REQ, &encode_zap_raw(op, body));
        write_le_frame(&mut self.stream, &req).await.map_err(|e| format!("write: {e}"))?;
        loop {
            let raw = read_le_frame(&mut self.stream)
                .await
                .map_err(|e| format!("read: {e}"))?
                .ok_or("read: closed")?;
            let Some((got, _, inner)) = unwrap_zap_correlated(&raw) else {
                continue;
            };
            if got != id {
                continue;
            }
            let (_, body) = decode_zap_raw(inner).ok_or("reply is not a frame")?;
            return decode_lease_resp(&body).ok_or_else(|| "reply is not a lease".into());
        }
    }
}

/// What one client saw: when each write was acknowledged and each call failed.
#[derive(Default)]
struct Seen {
    acks: Vec<Instant>,
    errs: Vec<(Instant, String)>,
    slowest: Duration,
    epoch: u64,
}

impl Seen {
    /// The longest stretch inside `from..to` without an acknowledged write.
    fn gap(&self, from: Instant, to: Instant) -> Duration {
        let mut at = from;
        let mut worst = Duration::ZERO;
        for t in self.acks.iter().copied().filter(|t| *t >= from && *t <= to) {
            worst = worst.max(t - at);
            at = t;
        }
        worst.max(to - at)
    }

    fn errs(&self, from: Instant, to: Instant) -> Vec<&str> {
        self.errs.iter().filter(|(t, _)| *t >= from && *t <= to).map(|(_, e)| e.as_str()).collect()
    }
}

fn key(i: usize) -> String {
    format!("/hanzo/ha/roll{}/writer", IDS[i])
}

fn record(i: usize, epoch: u64) -> Vec<u8> {
    format!(
        r#"{{"key":"{}","node":"{}","addr":"{}:1","epoch":{epoch}}}"#,
        key(i),
        IDS[i],
        ip(i)
    )
    .into_bytes()
}

fn epoch(value: &[u8]) -> u64 {
    serde_json::from_slice::<serde_json::Value>(value)
        .ok()
        .and_then(|v| v.get("epoch").and_then(|e| e.as_u64()))
        .unwrap_or(0)
}

/// Read the lease, then replace it with the next epoch. Only this client
/// writes the key, so a lower epoch than one acknowledged is a lost write.
async fn replace(conn: &mut Conn, i: usize, acked: u64) -> Result<u64, String> {
    let service = format!("roll{}", IDS[i]);
    let k = key(i);
    let now = conn.call(ZAP_OP_LEASE_GET, &encode_lease_get_req(&k)).await?;
    if !now.ok {
        return Err(format!("get: {}", now.err));
    }
    let held = epoch(&now.value);
    assert!(held >= acked, "member {} answered epoch {held} after {acked} was acknowledged", IDS[i]);
    let value = record(i, held + 1);
    let put = if now.exists {
        conn.call(ZAP_OP_LEASE_CAS, &encode_lease_cas_req(&k, now.mod_rev, &service, &value)).await?
    } else {
        conn.call(ZAP_OP_LEASE_CREATE, &encode_lease_create_req(&k, &service, &value)).await?
    };
    if put.ok {
        return Ok(held + 1);
    }
    if put.err_code == LEASE_ERR_CONFLICT {
        return Err("conflict".into());
    }
    Err(format!("put: {}", put.err))
}

async fn client(i: usize, tls: TlsConnector, seen: Arc<Mutex<Seen>>, stop: Arc<AtomicBool>) {
    let mut conn: Option<Conn> = None;
    while !stop.load(Ordering::Acquire) {
        let acked = seen.lock().unwrap().epoch;
        let began = Instant::now();
        let r = timeout(CALL, async {
            if conn.is_none() {
                conn = Some(Conn::open(&tls, i).await?);
            }
            replace(conn.as_mut().unwrap(), i, acked).await
        })
        .await
        .unwrap_or_else(|_| Err("timed out".into()));
        {
            let mut s = seen.lock().unwrap();
            match &r {
                Ok(e) => {
                    s.epoch = *e;
                    s.acks.push(Instant::now());
                    s.slowest = s.slowest.max(began.elapsed());
                }
                Err(e) => s.errs.push((Instant::now(), e.clone())),
            }
        }
        // An abandoned call may still be on the wire, so its connection goes too.
        if r.is_err() {
            conn = None;
        }
        sleep(Duration::from_millis(50)).await;
    }
}

async fn all_write(seen: &[Arc<Mutex<Seen>>], after: Instant, limit: Duration) -> bool {
    let end = Instant::now() + limit;
    while Instant::now() < end {
        if seen.iter().all(|s| s.lock().unwrap().acks.last().is_some_and(|t| *t > after)) {
            return true;
        }
        sleep(Duration::from_millis(100)).await;
    }
    false
}

/// Restart every member onto `bin`, one at a time, and report each step.
async fn roll(
    name: &str,
    members: &mut [Member],
    seen: &[Arc<Mutex<Seen>>],
    bin: &Path,
    unified: bool,
) -> Vec<String> {
    let mut bad = Vec::new();
    for i in 0..members.len() {
        let began = Instant::now();
        members[i].stop().await;
        let down = Instant::now();
        members[i].start(bin, unified);
        if !all_write(seen, down, Duration::from_secs(90)).await {
            bad.push(format!("{name} {}: a member took no write for 90 s", IDS[i]));
        }
        let back = Instant::now();
        sleep(SETTLE).await;
        let settled = Instant::now();
        sleep(HOLD).await;
        let end = Instant::now();
        println!("{name} {}: all writing again after {:.1?}", IDS[i], back - began);
        for (j, s) in seen.iter().enumerate() {
            let s = s.lock().unwrap();
            let gap = s.gap(began, end);
            let late = s.errs(settled, end);
            println!(
                "  {}: gap {:.1?}, errors {} during, {} settled {:?}",
                IDS[j],
                gap,
                s.errs(began, settled).len(),
                late.len(),
                late.first()
            );
            if j != i && gap > LEASE {
                bad.push(format!("{name} {}: {} took no write for {gap:.1?}", IDS[i], IDS[j]));
            }
            if !late.is_empty() {
                bad.push(format!("{name} {}: {} still failing: {}", IDS[i], IDS[j], late[0]));
            }
        }
    }
    bad
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "needs the two binaries .hanzo/scripts/roll.sh builds"]
async fn a_group_keeps_its_leases_while_it_is_upgraded_one_member_at_a_time() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../target/roll");
    let (old, new) = (root.join("old/hanzod"), root.join("new/hanzod"));
    let work = tempfile::tempdir().unwrap();
    let pki = generate_ephemeral_pure_pq_pki("roll");
    let tls_dir = work.path().join("tls");
    std::fs::create_dir_all(&tls_dir).unwrap();
    std::fs::write(tls_dir.join("ca.crt"), &pki.ca_cert_pem).unwrap();
    std::fs::write(tls_dir.join("tls.crt"), &pki.server_cert_pem).unwrap();
    std::fs::write(tls_dir.join("tls.key"), &pki.server_key_pem).unwrap();
    let tls = build_pure_pq_client_connector(&QuasarZapTlsConfig {
        enabled: true,
        require_client_cert: true,
        cert_pem: Some(pki.client_cert_pem.clone()),
        key_pem: Some(pki.client_key_pem.clone()),
        ca_pem: Some(pki.ca_cert_pem.clone()),
        ..Default::default()
    })
    .unwrap();

    let mut members: Vec<Member> = (0..3)
        .map(|i| {
            let dir = work.path().join(IDS[i]);
            std::fs::create_dir_all(dir.join("data")).unwrap();
            Member { i, dir, tls: tls_dir.clone(), child: None }
        })
        .collect();
    let began = Instant::now();
    for m in &mut members {
        m.start(&old, false);
    }
    let stop = Arc::new(AtomicBool::new(false));
    let seen: Vec<_> = (0..3).map(|_| Arc::new(Mutex::new(Seen::default()))).collect();
    let clients: Vec<_> = (0..3)
        .map(|i| tokio::spawn(client(i, tls.clone(), Arc::clone(&seen[i]), Arc::clone(&stop))))
        .collect();

    let up = all_write(&seen, began, Duration::from_secs(90)).await;
    let mut bad = Vec::new();
    if up {
        sleep(SETTLE).await;
        let same = roll("same", &mut members, &seen, &old, false).await;
        println!("same binary: {same:?}");
        bad = roll("new", &mut members, &seen, &new, true).await;
    }

    stop.store(true, Ordering::Release);
    for c in clients {
        c.await.expect("an acknowledged lease was lost");
    }
    for needle in ["no leader", "read-index", "timed out", "handshake"] {
        let n: Vec<_> = members.iter().map(|m| m.count(needle)).collect();
        println!("log lines with {needle:?}: {n:?}");
    }
    for (i, s) in seen.iter().enumerate() {
        let s = s.lock().unwrap();
        println!("{}: {} writes, slowest {:.1?}, {} errors", IDS[i], s.acks.len(), s.slowest, s.errs.len());
    }
    for m in &mut members {
        m.stop().await;
    }
    if !up || !bad.is_empty() {
        for m in &members {
            let log = std::fs::read_to_string(m.dir.join("log")).unwrap_or_default();
            let lines: Vec<_> = log.lines().collect();
            println!("--- {} (last 60 of {})", IDS[m.i], lines.len());
            for l in &lines[lines.len().saturating_sub(60)..] {
                println!("{l}");
            }
        }
    }
    assert!(up, "the group never took a write on the old binary");
    assert!(bad.is_empty(), "{bad:#?}");
}
