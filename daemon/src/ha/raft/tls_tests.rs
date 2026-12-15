//! Transport conformance (SPEC I16): no plaintext, role and member binding,
//! downgrade refusal, reload without restart.

use std::collections::BTreeMap;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::time::Duration;

use rcgen::{
    BasicConstraints, CertificateParams, DnType, ExtendedKeyUsagePurpose, IsCa, KeyPair,
    SanType,
};

use super::node::Node;
use super::sim::fast;
use super::tcp::{TcpServer, TcpWire};
use super::tls::PeerTls;
use super::types::{Op, Reply};
use crate::ha::store::MvccStore;

pub struct Ca {
    cert: rcgen::Certificate,
    key: KeyPair,
}

impl Ca {
    pub fn new(name: &str) -> Self {
        let mut p = CertificateParams::new(vec![]).unwrap();
        p.distinguished_name.push(DnType::CommonName, name);
        p.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        let key = KeyPair::generate().unwrap();
        let cert = p.self_signed(&key).unwrap();
        Self { cert, key }
    }

    pub fn pem(&self) -> String {
        self.cert.pem()
    }

    /// A leaf with exactly the given URI SANs, valid until `years_from_now`
    /// (negative: already expired).
    pub fn leaf(&self, uris: &[&str], expired: bool) -> (String, String) {
        let mut p = CertificateParams::new(vec![]).unwrap();
        p.subject_alt_names = uris
            .iter()
            .map(|u| SanType::URI((*u).to_string().try_into().unwrap()))
            .collect();
        p.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth, ExtendedKeyUsagePurpose::ClientAuth];
        if expired {
            p.not_before = rcgen::date_time_ymd(2020, 1, 1);
            p.not_after = rcgen::date_time_ymd(2021, 1, 1);
        } else {
            p.not_after = rcgen::date_time_ymd(2099, 1, 1);
        }
        let key = KeyPair::generate().unwrap();
        let cert = p.signed_by(&key, &self.cert, &self.key).unwrap();
        (cert.pem(), key.serialize_pem())
    }
}

pub fn peer_uri(id: u64) -> String {
    format!("spiffe://hanzo/quasar/peer/{id}")
}

pub fn write_private(path: &Path, body: &str) {
    let mut f = std::fs::File::create(path).unwrap();
    f.write_all(body.as_bytes()).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600)).unwrap();
    }
}

pub struct Files {
    pub ca: PathBuf,
    pub cert: PathBuf,
    pub key: PathBuf,
}

pub fn install(dir: &Path, name: &str, ca_pem: &str, leaf: &(String, String)) -> Files {
    let f = Files {
        ca: dir.join(format!("{name}.ca.pem")),
        cert: dir.join(format!("{name}.crt")),
        key: dir.join(format!("{name}.key")),
    };
    write_private(&f.ca, ca_pem);
    write_private(&f.cert, &leaf.0);
    write_private(&f.key, &leaf.1);
    f
}

fn free_port() -> u16 {
    std::net::TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port()
}

pub struct Mesh {
    pub dir: tempfile::TempDir,
    pub ca: Ca,
    pub ids: Vec<u64>,
    pub addrs: BTreeMap<u64, String>,
    pub tls: BTreeMap<u64, Arc<PeerTls>>,
    pub nodes: BTreeMap<u64, Arc<Node>>,
    pub servers: Vec<TcpServer>,
}

impl Mesh {
    pub async fn start(ids: &[u64]) -> Self {
        let dir = tempfile::tempdir().unwrap();
        let ca = Ca::new("ha-test-ca");
        let addrs: BTreeMap<u64, String> =
            ids.iter().map(|i| (*i, format!("127.0.0.1:{}", free_port()))).collect();
        let mut tls = BTreeMap::new();
        let mut nodes = BTreeMap::new();
        let mut servers = Vec::new();
        for id in ids {
            let leaf = ca.leaf(&[&peer_uri(*id)], false);
            let f = install(dir.path(), &format!("m{id}"), &ca.pem(), &leaf);
            let t = PeerTls::load(*id, ids, &f.ca, &f.cert, &f.key).unwrap();
            let store = MvccStore::open(&dir.path().join(format!("d{id}")), true).unwrap();
            let wire = TcpWire::new(t.clone(), addrs.clone(), Duration::from_secs(2));
            let node = Node::start(fast(*id, ids), store, wire).await.unwrap();
            servers.push(TcpServer::start(&addrs[id], t.clone(), node.clone()).await.unwrap());
            tls.insert(*id, t);
            nodes.insert(*id, node);
        }
        Self { dir, ca, ids: ids.to_vec(), addrs, tls, nodes, servers }
    }

    pub async fn leader(&self) -> u64 {
        for _ in 0..400 {
            let mut seen = std::collections::BTreeSet::new();
            for n in self.nodes.values() {
                if let Some(l) = n.raft().current_leader().await {
                    seen.insert(l);
                }
            }
            if seen.len() == 1 {
                return *seen.iter().next().unwrap();
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
        panic!("no leader over TLS");
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn tls_cluster_elects_and_replicates() {
    let m = Mesh::start(&[1, 2, 3]).await;
    let l = m.leader().await;
    let f = *m.ids.iter().find(|i| **i != l).unwrap();
    let r = m.nodes[&f]
        .propose(Op::Create { key: "/tls".into(), value: b"1".to_vec(), lease: 0 })
        .await
        .unwrap();
    assert!(matches!(r, Reply::Created { .. }), "{r:?}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn no_plaintext_listener() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let m = Mesh::start(&[1, 2, 3]).await;
    m.leader().await;
    let before = m.tls[&2].rejected.load(Ordering::Relaxed);
    let mut s = tokio::net::TcpStream::connect(&m.addrs[&2]).await.unwrap();
    // A well-formed ZAP frame in the clear.
    let frame = crate::ha::zap::encode_frame(&crate::ha::zap::ZapFrame {
        msg_type: 0x30,
        flags: 0,
        req_id: 1,
        payload: b"{\"ReadIndex\":null}".to_vec(),
    })
    .unwrap();
    let _ = s.write_all(&frame).await;
    let mut buf = [0u8; 64];
    let n = tokio::time::timeout(Duration::from_secs(6), s.read(&mut buf)).await;
    match n {
        Ok(Ok(0)) | Ok(Err(_)) => {}
        Ok(Ok(k)) => {
            // Only a TLS alert may come back; never a ZAP response frame.
            assert_eq!(buf[0], 0x15, "plaintext request got a reply ({k} bytes)");
        }
        Err(_) => panic!("plaintext connection was left open"),
    }
    assert!(m.tls[&2].rejected.load(Ordering::Relaxed) > before, "refusal not counted");
}

async fn handshake_with(
    m: &Mesh,
    to: u64,
    cfg: rustls::ClientConfig,
) -> Result<(), String> {
    let tcp = tokio::net::TcpStream::connect(&m.addrs[&to]).await.map_err(|e| e.to_string())?;
    let c = tokio_rustls::TlsConnector::from(Arc::new(cfg));
    let mut s = c
        .connect(super::tls::server_name(to), tcp)
        .await
        .map_err(|e| e.to_string())?;
    // TLS 1.3 reports a refused client certificate on the first read.
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let frame = crate::ha::zap::encode_frame(&crate::ha::zap::ZapFrame {
        msg_type: 0x30,
        flags: 0,
        req_id: 7,
        payload: b"\"ReadIndex\"".to_vec(),
    })
    .map_err(|e| e.to_string())?;
    s.write_all(&frame).await.map_err(|e| e.to_string())?;
    s.flush().await.map_err(|e| e.to_string())?;
    let mut b = [0u8; 8];
    match tokio::time::timeout(Duration::from_secs(5), s.read(&mut b)).await {
        Ok(Ok(0)) => Err("closed".into()),
        Ok(Ok(_)) => Ok(()),
        Ok(Err(e)) => Err(e.to_string()),
        Err(_) => Err("open but silent".into()),
    }
}

/// A client config that trusts the mesh CA, presenting `leaf`, without our
/// server-side checks, to play a hostile dialler.
fn rogue_client(m: &Mesh, leaf: &(String, String), versions: &[&'static rustls::SupportedProtocolVersion]) -> rustls::ClientConfig {
    use rustls::pki_types::pem::PemObject;
    let mut roots = rustls::RootCertStore::empty();
    for c in rustls::pki_types::CertificateDer::pem_slice_iter(m.ca.pem().as_bytes()) {
        roots.add(c.unwrap()).unwrap();
    }
    let chain: Vec<_> = rustls::pki_types::CertificateDer::pem_slice_iter(leaf.0.as_bytes())
        .map(|c| c.unwrap())
        .collect();
    let key = rustls::pki_types::PrivateKeyDer::from_pem_slice(leaf.1.as_bytes()).unwrap();
    let prov = Arc::new(rustls::crypto::ring::default_provider());
    #[derive(Debug)]
    struct AcceptAny(rustls::crypto::WebPkiSupportedAlgorithms);
    impl rustls::client::danger::ServerCertVerifier for AcceptAny {
        fn verify_server_cert(&self, _: &rustls::pki_types::CertificateDer<'_>, _: &[rustls::pki_types::CertificateDer<'_>], _: &rustls::pki_types::ServerName<'_>, _: &[u8], _: rustls::pki_types::UnixTime) -> Result<rustls::client::danger::ServerCertVerified, rustls::Error> {
            Ok(rustls::client::danger::ServerCertVerified::assertion())
        }
        fn verify_tls12_signature(&self, m: &[u8], c: &rustls::pki_types::CertificateDer<'_>, d: &rustls::DigitallySignedStruct) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
            rustls::crypto::verify_tls12_signature(m, c, d, &self.0)
        }
        fn verify_tls13_signature(&self, m: &[u8], c: &rustls::pki_types::CertificateDer<'_>, d: &rustls::DigitallySignedStruct) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
            rustls::crypto::verify_tls13_signature(m, c, d, &self.0)
        }
        fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
            self.0.supported_schemes()
        }
    }
    let _ = roots;
    rustls::ClientConfig::builder_with_provider(prov.clone())
        .with_protocol_versions(versions)
        .unwrap()
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(AcceptAny(prov.signature_verification_algorithms)))
        .with_client_auth_cert(chain, key)
        .unwrap()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn control_a_genuine_peer_certificate_is_admitted() {
    let m = Mesh::start(&[1, 2, 3]).await;
    m.leader().await;
    let genuine = m.ca.leaf(&[&peer_uri(1)], false);
    let r = handshake_with(&m, 2, rogue_client(&m, &genuine, &[&rustls::version::TLS13])).await;
    assert!(r.is_ok(), "the harness cannot tell admission from refusal: {r:?}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn client_cert_rejected_on_peer_port_and_unknown_member_refused() {
    let m = Mesh::start(&[1, 2, 3]).await;
    m.leader().await;
    // A CA-signed certificate in another role (a kine client) is not a peer.
    let kine = m.ca.leaf(&["spiffe://hanzo/kine/rw/k3s"], false);
    let r = handshake_with(&m, 2, rogue_client(&m, &kine, &[&rustls::version::TLS13])).await;
    assert!(r.is_err(), "a client-role certificate was admitted on the peer port: {r:?}");
    // A peer certificate for a member that is not in the set.
    let stranger = m.ca.leaf(&[&peer_uri(9)], false);
    let r = handshake_with(&m, 2, rogue_client(&m, &stranger, &[&rustls::version::TLS13])).await;
    assert!(r.is_err(), "member 9 is not in the set but was admitted: {r:?}");
    // A certificate from a different CA.
    let other = Ca::new("other-ca").leaf(&[&peer_uri(1)], false);
    let r = handshake_with(&m, 2, rogue_client(&m, &other, &[&rustls::version::TLS13])).await;
    assert!(r.is_err(), "a foreign CA was admitted: {r:?}");
    // A certificate with an extra role in its SANs is not a peer certificate.
    let both = m.ca.leaf(&[&peer_uri(1), "spiffe://hanzo/kine/rw/x"], false);
    let r = handshake_with(&m, 2, rogue_client(&m, &both, &[&rustls::version::TLS13])).await;
    assert!(r.is_err(), "a mixed-role certificate was admitted: {r:?}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn tls_downgrade_refused() {
    let m = Mesh::start(&[1, 2, 3]).await;
    m.leader().await;
    let leaf = m.ca.leaf(&[&peer_uri(1)], false);
    let r = handshake_with(&m, 2, rogue_client(&m, &leaf, &[&rustls::version::TLS12])).await;
    assert!(r.is_err(), "TLS 1.2 was accepted: {r:?}");
}

/// Red: the dialler must check that the server is the member it meant.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn server_certificate_must_be_the_dialled_peer() {
    let mut m = Mesh::start(&[1, 2, 3]).await;
    m.leader().await;
    // Member 1's address book sends "member 3" to member 2's socket.
    let mut addrs = m.addrs.clone();
    addrs.insert(3, m.addrs[&2].clone());
    let wire = TcpWire::new(m.tls[&1].clone(), addrs, Duration::from_secs(2));
    use super::net::Wire;
    let r = wire.call(3, b"{\"ReadIndex\":null}".to_vec()).await;
    assert!(r.is_err(), "member 2 answered as member 3: {r:?}");
    // And a server certificate with a non-peer role is refused outright.
    let kine_server = m.ca.leaf(&["spiffe://hanzo/kine/rw/impostor"], false);
    let f = install(m.dir.path(), "imp", &m.ca.pem(), &kine_server);
    assert!(PeerTls::load(2, &[1, 2, 3], &f.ca, &f.cert, &f.key).is_err());
    m.servers.clear();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn expired_certificate_refuses_to_start() {
    let ca = Ca::new("ca");
    let dir = tempfile::tempdir().unwrap();
    let f = install(dir.path(), "m1", &ca.pem(), &ca.leaf(&[&peer_uri(1)], true));
    assert!(PeerTls::load(1, &[1, 2, 3], &f.ca, &f.cert, &f.key).is_err());
}

#[cfg(unix)]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn group_readable_key_refuses_to_start() {
    use std::os::unix::fs::PermissionsExt;
    let ca = Ca::new("ca");
    let dir = tempfile::tempdir().unwrap();
    let f = install(dir.path(), "m1", &ca.pem(), &ca.leaf(&[&peer_uri(1)], false));
    std::fs::set_permissions(&f.key, std::fs::Permissions::from_mode(0o644)).unwrap();
    assert!(PeerTls::load(1, &[1, 2, 3], &f.ca, &f.cert, &f.key).is_err());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn certificate_reload_needs_no_restart() {
    let m = Mesh::start(&[1, 2, 3]).await;
    let l = m.leader().await;
    let victim = *m.ids.iter().find(|i| **i != l).unwrap();
    let t = m.tls[&victim].clone();
    let before = t.reloads.load(Ordering::Relaxed);
    // Rotate the victim's certificate in place.
    tokio::time::sleep(Duration::from_millis(1100)).await;
    let fresh = m.ca.leaf(&[&peer_uri(victim)], false);
    let name = format!("m{victim}");
    write_private(&m.dir.path().join(format!("{name}.crt")), &fresh.0);
    write_private(&m.dir.path().join(format!("{name}.key")), &fresh.1);
    tokio::time::sleep(Duration::from_millis(1100)).await;
    // Traffic after the rotation still flows, and the new pair was loaded.
    let r = m.nodes[&l]
        .propose(Op::Create { key: "/after-rotation".into(), value: b"1".to_vec(), lease: 0 })
        .await
        .unwrap();
    assert!(matches!(r, Reply::Created { .. }));
    for _ in 0..40 {
        let _ = t.acceptor();
        if t.reloads.load(Ordering::Relaxed) > before {
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert!(t.reloads.load(Ordering::Relaxed) > before, "the new certificate was not picked up");
    // A broken rotation keeps the last good pair and is counted.
    tokio::time::sleep(Duration::from_millis(1100)).await;
    write_private(&m.dir.path().join(format!("{name}.crt")), "not a certificate");
    tokio::time::sleep(Duration::from_millis(1100)).await;
    let _ = t.acceptor();
    assert!(t.reload_failures.load(Ordering::Relaxed) > 0);
    assert!(t.acceptor().is_ok(), "a failed reload must keep serving with the last good pair");
}
