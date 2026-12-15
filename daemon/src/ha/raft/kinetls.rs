//! Mutual TLS for the etcd client port (:2379), SPEC I16.
//!
//! Clients prove a role by certificate: `spiffe://hanzo/kine/rw/<name>` (k3s)
//! may read and write, `spiffe://hanzo/kine/ro/<name>` (ingress, probes) may
//! only read. A peer certificate is not a client certificate and the reverse.
//! There is no plaintext mode and no fallback. The server pair reloads when
//! its files change; a failed reload keeps the last good pair.

use std::io;
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::task::{Context, Poll};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use rustls::crypto::ring as provider;
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, UnixTime};
use rustls::server::danger::{ClientCertVerified, ClientCertVerifier};
use rustls::server::WebPkiClientVerifier;
use rustls::{
    DigitallySignedStruct, DistinguishedName, Error as TlsError, RootCertStore, ServerConfig,
    SignatureScheme,
};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::mpsc;
use tokio_rustls::TlsAcceptor;

const RW_PREFIX: &str = "spiffe://hanzo/kine/rw/";
const RO_PREFIX: &str = "spiffe://hanzo/kine/ro/";
const HANDSHAKE: Duration = Duration::from_secs(5);
const RELOAD_CHECK: Duration = Duration::from_secs(1);

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Role {
    Rw(String),
    Ro(String),
}

/// What a connection proved. Always set: there is no unauthenticated client.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConnRole(pub Role);

/// The client role in a certificate: exactly one URI SAN, and it is a client
/// identity. Peer identities and mixed certificates are refused.
pub fn client_role(cert: &CertificateDer<'_>) -> Result<Role, String> {
    use x509_parser::extensions::GeneralName;
    let (_, c) = x509_parser::parse_x509_certificate(cert.as_ref()).map_err(|e| format!("cert: {e}"))?;
    let san = c
        .subject_alternative_name()
        .map_err(|e| format!("san: {e}"))?
        .ok_or("no subject alternative name")?;
    let uris: Vec<&str> = san
        .value
        .general_names
        .iter()
        .filter_map(|n| match n {
            GeneralName::URI(u) => Some(*u),
            _ => None,
        })
        .collect();
    let [uri] = uris.as_slice() else {
        return Err(format!("expected exactly one URI SAN, found {}", uris.len()));
    };
    let name = |p: &str| uri.strip_prefix(p).filter(|n| !n.is_empty() && !n.contains('/')).map(str::to_string);
    if let Some(n) = name(RW_PREFIX) {
        return Ok(Role::Rw(n));
    }
    if let Some(n) = name(RO_PREFIX) {
        return Ok(Role::Ro(n));
    }
    Err(format!("{uri} is not a client identity"))
}

#[derive(Debug)]
struct ClientRoleVerifier {
    inner: Arc<dyn ClientCertVerifier>,
}

impl ClientCertVerifier for ClientRoleVerifier {
    fn root_hint_subjects(&self) -> &[DistinguishedName] {
        self.inner.root_hint_subjects()
    }
    fn client_auth_mandatory(&self) -> bool {
        true
    }
    fn verify_client_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        now: UnixTime,
    ) -> Result<ClientCertVerified, TlsError> {
        let ok = self.inner.verify_client_cert(end_entity, intermediates, now)?;
        client_role(end_entity).map_err(|e| TlsError::General(format!("client certificate: {e}")))?;
        Ok(ok)
    }
    fn verify_tls12_signature(&self, m: &[u8], c: &CertificateDer<'_>, d: &DigitallySignedStruct) -> Result<rustls::client::danger::HandshakeSignatureValid, TlsError> {
        self.inner.verify_tls12_signature(m, c, d)
    }
    fn verify_tls13_signature(&self, m: &[u8], c: &CertificateDer<'_>, d: &DigitallySignedStruct) -> Result<rustls::client::danger::HandshakeSignatureValid, TlsError> {
        self.inner.verify_tls13_signature(m, c, d)
    }
    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.inner.supported_verify_schemes()
    }
}

struct Loaded {
    stamp: Vec<(SystemTime, u64)>,
    acceptor: TlsAcceptor,
    not_after: SystemTime,
}

pub struct ClientTls {
    ca: PathBuf,
    cert: PathBuf,
    key: PathBuf,
    cur: RwLock<Arc<Loaded>>,
    last_check: Mutex<Instant>,
    pub rejected: AtomicU64,
    pub reloads: AtomicU64,
    pub reload_failures: AtomicU64,
}

#[cfg(unix)]
fn check_private(path: &Path) -> Result<(), String> {
    use std::os::unix::fs::PermissionsExt;
    let mode = std::fs::metadata(path).map_err(|e| format!("{}: {e}", path.display()))?.permissions().mode();
    if mode & 0o077 != 0 {
        return Err(format!("{} is mode {:o}; a TLS key must be 0600", path.display(), mode & 0o777));
    }
    Ok(())
}
#[cfg(not(unix))]
fn check_private(_: &Path) -> Result<(), String> {
    Ok(())
}

fn stamp(paths: &[&Path]) -> Vec<(SystemTime, u64)> {
    paths
        .iter()
        .map(|p| std::fs::metadata(p).map(|m| (m.modified().unwrap_or(UNIX_EPOCH), m.len())).unwrap_or((UNIX_EPOCH, 0)))
        .collect()
}

fn build(ca: &Path, cert: &Path, key: &Path) -> Result<Loaded, String> {
    check_private(key)?;
    let prov = Arc::new(provider::default_provider());
    let mut roots = RootCertStore::empty();
    for c in CertificateDer::pem_file_iter(ca).map_err(|e| format!("{}: {e}", ca.display()))? {
        roots.add(c.map_err(|e| format!("{}: {e}", ca.display()))?).map_err(|e| format!("ca: {e}"))?;
    }
    if roots.is_empty() {
        return Err(format!("{}: no CA certificate", ca.display()));
    }
    let chain: Vec<CertificateDer<'static>> = CertificateDer::pem_file_iter(cert)
        .map_err(|e| format!("{}: {e}", cert.display()))?
        .collect::<Result<_, _>>()
        .map_err(|e| format!("{}: {e}", cert.display()))?;
    let leaf = chain.first().ok_or_else(|| format!("{}: no certificate", cert.display()))?;
    let not_after = {
        let (_, c) = x509_parser::parse_x509_certificate(leaf.as_ref()).map_err(|e| format!("cert: {e}"))?;
        UNIX_EPOCH + Duration::from_secs(c.validity().not_after.timestamp().max(0) as u64)
    };
    if not_after <= SystemTime::now() {
        return Err(format!("{}: certificate has expired", cert.display()));
    }
    let web = WebPkiClientVerifier::builder_with_provider(Arc::new(roots), prov.clone())
        .build()
        .map_err(|e| format!("client verifier: {e}"))?;
    let key_der = PrivateKeyDer::from_pem_file(key).map_err(|e| format!("{}: {e}", key.display()))?;
    let mut server = ServerConfig::builder_with_provider(prov)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(|e| e.to_string())?
        .with_client_cert_verifier(Arc::new(ClientRoleVerifier { inner: web }))
        .with_single_cert(chain, key_der)
        .map_err(|e| format!("server cert: {e}"))?;
    server.alpn_protocols = vec![b"h2".to_vec()];
    Ok(Loaded { stamp: stamp(&[ca, cert, key]), acceptor: TlsAcceptor::from(Arc::new(server)), not_after })
}

impl ClientTls {
    pub fn load(ca: &Path, cert: &Path, key: &Path) -> Result<Arc<Self>, String> {
        let loaded = build(ca, cert, key)?;
        Ok(Arc::new(Self {
            ca: ca.into(),
            cert: cert.into(),
            key: key.into(),
            cur: RwLock::new(Arc::new(loaded)),
            last_check: Mutex::new(Instant::now()),
            rejected: AtomicU64::new(0),
            reloads: AtomicU64::new(0),
            reload_failures: AtomicU64::new(0),
        }))
    }

    fn acceptor(&self) -> Result<TlsAcceptor, String> {
        {
            let mut last = self.last_check.lock().unwrap();
            if last.elapsed() >= RELOAD_CHECK {
                *last = Instant::now();
                drop(last);
                if stamp(&[&self.ca, &self.cert, &self.key]) != self.cur.read().unwrap().stamp {
                    match build(&self.ca, &self.cert, &self.key) {
                        Ok(l) => {
                            *self.cur.write().unwrap() = Arc::new(l);
                            self.reloads.fetch_add(1, Ordering::Relaxed);
                        }
                        Err(_) => {
                            self.reload_failures.fetch_add(1, Ordering::Relaxed);
                        }
                    }
                }
            }
        }
        let cur = self.cur.read().unwrap().clone();
        if cur.not_after <= SystemTime::now() {
            return Err("server certificate has expired".into());
        }
        Ok(cur.acceptor.clone())
    }

    pub fn seconds_to_expiry(&self) -> i64 {
        match self.cur.read().unwrap().not_after.duration_since(SystemTime::now()) {
            Ok(d) => d.as_secs() as i64,
            Err(e) => -(e.duration().as_secs() as i64),
        }
    }

    pub fn metrics(&self) -> String {
        format!(
            "hanzo_ha_kine_tls_cert_expiry_seconds {}\nhanzo_ha_kine_tls_rejected_total {}\nhanzo_ha_kine_tls_reloads_total {}\nhanzo_ha_kine_tls_reload_failures_total {}\n",
            self.seconds_to_expiry(),
            self.rejected.load(Ordering::Relaxed),
            self.reloads.load(Ordering::Relaxed),
            self.reload_failures.load(Ordering::Relaxed),
        )
    }

    /// Handshake one connection and report who it is.
    pub async fn accept(&self, tcp: TcpStream) -> io::Result<KineConn> {
        let denied = |why: &str| {
            self.rejected.fetch_add(1, Ordering::Relaxed);
            io::Error::new(io::ErrorKind::PermissionDenied, why.to_string())
        };
        let acceptor = self.acceptor().map_err(|e| denied(&e))?;
        let tls = match tokio::time::timeout(HANDSHAKE, acceptor.accept(tcp)).await {
            Ok(Ok(s)) => s,
            _ => return Err(denied("handshake failed")),
        };
        let role = tls
            .get_ref()
            .1
            .peer_certificates()
            .and_then(|c| c.first())
            .and_then(|leaf| client_role(leaf).ok())
            .ok_or_else(|| denied("no client role"))?;
        Ok(KineConn { stream: tokio_rustls::TlsStream::Server(tls), role: ConnRole(role) })
    }
}

/// Accept clients until the receiver is dropped. Handshakes run per
/// connection so a slow client cannot hold up the loop.
pub fn incoming(ln: TcpListener, tls: Arc<ClientTls>) -> (mpsc::Receiver<io::Result<KineConn>>, tokio::task::JoinHandle<()>) {
    let (tx, rx) = mpsc::channel(64);
    let task = tokio::spawn(async move {
        loop {
            let Ok((tcp, _)) = ln.accept().await else {
                tokio::time::sleep(Duration::from_millis(10)).await;
                continue;
            };
            let _ = tcp.set_nodelay(true);
            let (tls, tx) = (tls.clone(), tx.clone());
            tokio::spawn(async move {
                if let Ok(conn) = tls.accept(tcp).await {
                    let _ = tx.send(Ok(conn)).await;
                }
            });
        }
    });
    (rx, task)
}

pub struct KineConn {
    stream: tokio_rustls::TlsStream<TcpStream>,
    role: ConnRole,
}

impl tonic::transport::server::Connected for KineConn {
    type ConnectInfo = ConnRole;
    fn connect_info(&self) -> ConnRole {
        self.role.clone()
    }
}

impl AsyncRead for KineConn {
    fn poll_read(self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &mut ReadBuf<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().stream).poll_read(cx, buf)
    }
}

impl AsyncWrite for KineConn {
    fn poll_write(self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &[u8]) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.get_mut().stream).poll_write(cx, buf)
    }
    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().stream).poll_flush(cx)
    }
    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().stream).poll_shutdown(cx)
    }
}
