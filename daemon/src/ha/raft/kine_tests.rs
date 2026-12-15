//! Client-port transport conformance: roles, no plaintext, reload.

use std::path::Path;
use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::time::Duration;

use tonic::codec::ProstCodec;
use tonic::transport::Endpoint;
use tonic::Code;

use super::backend::RaftBackend;
use super::kinetls::ClientTls;
use super::sim::Cluster;
use super::tls_tests::{install, write_private, Ca};
use crate::ha::backend::StorageBackend;
use crate::ha::etcd_proto::{PutRequest, PutResponse, RangeRequest, RangeResponse};
use crate::ha::kine::{KineAdapter, KineServerHandle};

struct Rig {
    _c: Cluster,
    ca: Ca,
    dir: tempfile::TempDir,
    tls: Arc<ClientTls>,
    handle: KineServerHandle,
}

async fn rig() -> Rig {
    let c = Cluster::start(&[1]).await;
    let l = c.leader().await;
    let b = RaftBackend::new(c.node(l), c.store(l));
    b.start().await.unwrap();
    let ca = Ca::new("kine-ca");
    let dir = tempfile::tempdir().unwrap();
    // The server's own certificate; clients verify it with their own trust.
    let server = ca.leaf(&["spiffe://hanzo/quasar/peer/1"], false);
    let f = install(dir.path(), "srv", &ca.pem(), &server);
    let tls = ClientTls::load(&f.ca, &f.cert, &f.key).unwrap();
    let adapter = KineAdapter::new(b as Arc<dyn StorageBackend>);
    let handle = adapter.serve_tls("127.0.0.1:0", "0", tls.clone()).await.unwrap();
    Rig { _c: c, ca, dir, tls, handle }
}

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

pub(crate) fn client_cfg(leaf: &(String, String)) -> rustls::ClientConfig {
    use rustls::pki_types::pem::PemObject;
    let chain: Vec<_> = rustls::pki_types::CertificateDer::pem_slice_iter(leaf.0.as_bytes()).map(|c| c.unwrap()).collect();
    let key = rustls::pki_types::PrivateKeyDer::from_pem_slice(leaf.1.as_bytes()).unwrap();
    let prov = Arc::new(rustls::crypto::ring::default_provider());
    let mut c = rustls::ClientConfig::builder_with_provider(prov.clone())
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(AcceptAny(prov.signature_verification_algorithms)))
        .with_client_auth_cert(chain, key)
        .unwrap();
    c.alpn_protocols = vec![b"h2".to_vec()];
    c
}

pub(crate) async fn channel(addr: std::net::SocketAddr, cfg: rustls::ClientConfig) -> Result<tonic::transport::Channel, String> {
    let connector = tokio_rustls::TlsConnector::from(Arc::new(cfg));
    let svc = tower::service_fn(move |_uri: tonic::transport::Uri| {
        let connector = connector.clone();
        async move {
            let tcp = tokio::net::TcpStream::connect(addr).await?;
            let name = rustls::pki_types::ServerName::try_from("kine.hanzo").unwrap();
            let tls = connector.connect(name, tcp).await?;
            Ok::<_, std::io::Error>(hyper_util::rt::TokioIo::new(tls))
        }
    });
    Endpoint::from_static("http://kine.hanzo")
        .connect_timeout(Duration::from_secs(5))
        .connect_with_connector(svc)
        .await
        .map_err(|e| e.to_string())
}

pub(crate) async fn put(ch: tonic::transport::Channel, key: &str) -> Result<PutResponse, tonic::Status> {
    let mut g = tonic::client::Grpc::new(ch);
    g.ready().await.map_err(|e| tonic::Status::unavailable(e.to_string()))?;
    g.unary(
        tonic::Request::new(PutRequest { key: key.as_bytes().to_vec(), value: b"v".to_vec(), ..Default::default() }),
        "/etcdserverpb.KV/Put".parse().unwrap(),
        ProstCodec::<PutRequest, PutResponse>::default(),
    )
    .await
    .map(|r| r.into_inner())
}

pub(crate) async fn range(ch: tonic::transport::Channel, key: &str) -> Result<RangeResponse, tonic::Status> {
    let mut g = tonic::client::Grpc::new(ch);
    g.ready().await.map_err(|e| tonic::Status::unavailable(e.to_string()))?;
    g.unary(
        tonic::Request::new(RangeRequest { key: key.as_bytes().to_vec(), ..Default::default() }),
        "/etcdserverpb.KV/Range".parse().unwrap(),
        ProstCodec::<RangeRequest, RangeResponse>::default(),
    )
    .await
    .map(|r| r.into_inner())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn kine_rw_writes_and_ro_only_reads() {
    let r = rig().await;
    let rw = r.ca.leaf(&["spiffe://hanzo/kine/rw/k3s"], false);
    let ro = r.ca.leaf(&["spiffe://hanzo/kine/ro/ingress"], false);
    let ch = channel(r.handle.grpc_addr, client_cfg(&rw)).await.unwrap();
    // A read-write client may reach the write path (whatever the adapter then
    // decides about this exact request, it is not a permission error).
    let w = put(ch.clone(), "/registry/x").await;
    assert!(!matches!(&w, Err(s) if s.code() == Code::PermissionDenied), "rw denied: {w:?}");
    range(ch, "/registry/x").await.expect("rw read");
    let ch = channel(r.handle.grpc_addr, client_cfg(&ro)).await.unwrap();
    range(ch.clone(), "/registry/x").await.expect("ro read");
    let w = put(ch, "/registry/y").await.unwrap_err();
    assert_eq!(w.code(), Code::PermissionDenied, "ro client wrote: {w:?}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn kine_port_refuses_peer_foreign_mixed_and_plaintext() {
    let r = rig().await;
    let before = r.tls.rejected.load(Ordering::Relaxed);
    let peer = r.ca.leaf(&["spiffe://hanzo/quasar/peer/2"], false);
    assert!(range_via(&r, &peer).await.is_err(), "a peer certificate reached the client port");
    let mixed = r.ca.leaf(&["spiffe://hanzo/kine/rw/a", "spiffe://hanzo/kine/ro/a"], false);
    assert!(range_via(&r, &mixed).await.is_err(), "a mixed-role certificate was admitted");
    let foreign = Ca::new("other").leaf(&["spiffe://hanzo/kine/rw/k3s"], false);
    assert!(range_via(&r, &foreign).await.is_err(), "a foreign CA was admitted");
    // Plaintext h2c.
    let plain = Endpoint::from_shared(format!("http://{}", r.handle.grpc_addr)).unwrap().connect_timeout(Duration::from_secs(3));
    let res = match plain.connect().await {
        Ok(ch) => range(ch, "/x").await.map(|_| ()).map_err(|e| e.to_string()),
        Err(e) => Err(e.to_string()),
    };
    assert!(res.is_err(), "plaintext was served");
    assert!(r.tls.rejected.load(Ordering::Relaxed) > before, "refusals not counted");
    // Control: the harness does admit a proper client.
    let rw = r.ca.leaf(&["spiffe://hanzo/kine/rw/k3s"], false);
    assert!(range_via(&r, &rw).await.is_ok(), "control failed: harness cannot tell admission from refusal");
}

async fn range_via(r: &Rig, leaf: &(String, String)) -> Result<(), String> {
    let ch = channel(r.handle.grpc_addr, client_cfg(leaf)).await?;
    range(ch, "/x").await.map(|_| ()).map_err(|e| e.to_string())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn kine_server_certificate_reloads_without_restart() {
    let r = rig().await;
    let before = r.tls.reloads.load(Ordering::Relaxed);
    tokio::time::sleep(Duration::from_millis(1100)).await;
    let fresh = r.ca.leaf(&["spiffe://hanzo/quasar/peer/1"], false);
    write_private(&r.dir.path().join("srv.crt"), &fresh.0);
    write_private(&r.dir.path().join("srv.key"), &fresh.1);
    tokio::time::sleep(Duration::from_millis(1100)).await;
    let rw = r.ca.leaf(&["spiffe://hanzo/kine/rw/k3s"], false);
    assert!(range_via(&r, &rw).await.is_ok());
    assert!(r.tls.reloads.load(Ordering::Relaxed) > before, "new pair not loaded");
    tokio::time::sleep(Duration::from_millis(1100)).await;
    write_private(&r.dir.path().join("srv.crt"), "garbage");
    tokio::time::sleep(Duration::from_millis(1100)).await;
    assert!(range_via(&r, &rw).await.is_ok(), "a bad reload must keep the last good pair");
    assert!(r.tls.reload_failures.load(Ordering::Relaxed) > 0);
    let _: &Path = r.dir.path();
}
