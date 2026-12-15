//! Mutual TLS for the two quorum ports: :2380 (peer) and :2379 (etcd client).
//!
//! One CA signs every certificate. Identity is the URI SAN:
//!   spiffe://hanzo/quasar/peer/<node>   a quorum member (the only role :2380 admits)
//!   spiffe://hanzo/kine/rw/<name>       a client that may read and write (k3s)
//!   spiffe://hanzo/kine/ro/<name>       a client that may only read (ingress, probes)
//! A certificate the CA signed with any other role is refused on the port it
//! does not belong to. `permissive` mode (rollout only) also accepts a first
//! byte that is not a TLS ClientHello; `required` drops it. The mode file is
//! read at each accept, so the flip needs no restart, and a missing or
//! unreadable mode file means `required`.

use std::fmt;
use std::io;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use rustls::crypto::ring as ring_provider;
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName};
use rustls::server::WebPkiClientVerifier;
use rustls::{ClientConfig, RootCertStore, ServerConfig};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::net::TcpStream;
use tokio_rustls::{TlsAcceptor, TlsConnector};

const PEER_PREFIX: &str = "spiffe://hanzo/quasar/peer/";
const RW_PREFIX: &str = "spiffe://hanzo/kine/rw/";
const RO_PREFIX: &str = "spiffe://hanzo/kine/ro/";
const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(5);
const MODE_CACHE: Duration = Duration::from_secs(1);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Mode {
    Permissive,
    Required,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Role {
    Peer(String),
    Rw(String),
    Ro(String),
}

/// What a connection proved about its client; `None` is a plaintext
/// connection accepted in permissive mode.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConnRole(pub Option<Role>);

pub struct HaTls {
    node_id: String,
    members: Vec<String>,
    mode_file: PathBuf,
    mode: Mutex<(Instant, Mode)>,
    peer_server: TlsAcceptor,
    kine_server: TlsAcceptor,
    client: TlsConnector,
    not_after: SystemTime,
    plaintext: AtomicU64,
    rejected: AtomicU64,
    plaintext_dials: AtomicU64,
}

impl fmt::Debug for HaTls {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("HaTls").field("node", &self.node_id).finish_non_exhaustive()
    }
}

/// Two configurations are the same only if they are the same loaded identity.
impl PartialEq for HaTls {
    fn eq(&self, other: &Self) -> bool {
        std::ptr::eq(self, other)
    }
}
impl Eq for HaTls {}

/// A byte stream that is either the raw socket or a TLS session over it.
pub enum PeerStream {
    Plain(TcpStream),
    Tls(Box<tokio_rustls::TlsStream<TcpStream>>),
}

impl PeerStream {
    pub fn set_nodelay(&self, on: bool) -> io::Result<()> {
        match self {
            Self::Plain(s) => s.set_nodelay(on),
            Self::Tls(s) => s.get_ref().0.set_nodelay(on),
        }
    }
}

impl AsyncRead for PeerStream {
    fn poll_read(self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &mut ReadBuf<'_>) -> Poll<io::Result<()>> {
        match self.get_mut() {
            Self::Plain(s) => Pin::new(s).poll_read(cx, buf),
            Self::Tls(s) => Pin::new(s.as_mut()).poll_read(cx, buf),
        }
    }
}

impl AsyncWrite for PeerStream {
    fn poll_write(self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &[u8]) -> Poll<io::Result<usize>> {
        match self.get_mut() {
            Self::Plain(s) => Pin::new(s).poll_write(cx, buf),
            Self::Tls(s) => Pin::new(s.as_mut()).poll_write(cx, buf),
        }
    }
    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match self.get_mut() {
            Self::Plain(s) => Pin::new(s).poll_flush(cx),
            Self::Tls(s) => Pin::new(s.as_mut()).poll_flush(cx),
        }
    }
    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match self.get_mut() {
            Self::Plain(s) => Pin::new(s).poll_shutdown(cx),
            Self::Tls(s) => Pin::new(s.as_mut()).poll_shutdown(cx),
        }
    }
}

fn io_err(msg: impl Into<String>) -> io::Error {
    io::Error::new(io::ErrorKind::PermissionDenied, msg.into())
}

#[cfg(unix)]
fn check_private(path: &Path) -> Result<(), String> {
    use std::os::unix::fs::PermissionsExt;
    let mode = std::fs::metadata(path)
        .map_err(|e| format!("{}: {e}", path.display()))?
        .permissions()
        .mode();
    if mode & 0o077 != 0 {
        return Err(format!("{} is mode {:o}; a TLS key must be 0600", path.display(), mode & 0o777));
    }
    Ok(())
}

#[cfg(not(unix))]
fn check_private(_: &Path) -> Result<(), String> {
    Ok(())
}

fn uri_sans(cert: &CertificateDer<'_>) -> Vec<String> {
    use x509_parser::extensions::GeneralName;
    let Ok((_, c)) = x509_parser::parse_x509_certificate(cert.as_ref()) else {
        return Vec::new();
    };
    let Ok(Some(san)) = c.subject_alternative_name() else {
        return Vec::new();
    };
    san.value
        .general_names
        .iter()
        .filter_map(|n| match n {
            GeneralName::URI(u) => Some((*u).to_string()),
            _ => None,
        })
        .collect()
}

fn role_of(cert: &CertificateDer<'_>) -> Option<Role> {
    for uri in uri_sans(cert) {
        let name = |p: &str| uri.strip_prefix(p).filter(|n| !n.is_empty() && !n.contains('/')).map(str::to_string);
        if let Some(n) = name(PEER_PREFIX) {
            return Some(Role::Peer(n));
        }
        if let Some(n) = name(RW_PREFIX) {
            return Some(Role::Rw(n));
        }
        if let Some(n) = name(RO_PREFIX) {
            return Some(Role::Ro(n));
        }
    }
    None
}

impl HaTls {
    /// `Ok(None)` when no TLS setting is present; an error when only some are,
    /// because a half-configured transport must not start.
    pub fn from_lookup(
        node_id: &str,
        members: &[String],
        get: &dyn Fn(&str) -> Option<String>,
    ) -> Result<Option<Arc<Self>>, String> {
        let val = |k: &str| get(k).map(|v| v.trim().to_string()).filter(|v| !v.is_empty());
        let (ca, cert, key, mode) = (
            val("HANZO_HA_TLS_CA_FILE"),
            val("HANZO_HA_TLS_CERT_FILE"),
            val("HANZO_HA_TLS_KEY_FILE"),
            val("HANZO_HA_TLS_MODE_FILE"),
        );
        let (Some(ca), Some(cert), Some(key), Some(mode)) = (ca.clone(), cert.clone(), key.clone(), mode.clone()) else {
            if ca.is_none() && cert.is_none() && key.is_none() && mode.is_none() {
                return Ok(None);
            }
            return Err("HANZO_HA_TLS_{CA,CERT,KEY,MODE}_FILE must all be set together".into());
        };
        Self::load(node_id, members, Path::new(&ca), Path::new(&cert), Path::new(&key), PathBuf::from(mode))
            .map(Some)
    }

    pub fn load(
        node_id: &str,
        members: &[String],
        ca: &Path,
        cert: &Path,
        key: &Path,
        mode_file: PathBuf,
    ) -> Result<Arc<Self>, String> {
        check_private(key)?;
        let provider = Arc::new(ring_provider::default_provider());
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
        match role_of(leaf) {
            Some(Role::Peer(id)) if id == node_id => {}
            _ => return Err(format!("{}: not the peer certificate of node {node_id}", cert.display())),
        }
        let not_after = {
            let (_, c) = x509_parser::parse_x509_certificate(leaf.as_ref()).map_err(|e| format!("cert: {e}"))?;
            let secs = c.validity().not_after.timestamp();
            UNIX_EPOCH + Duration::from_secs(secs.max(0) as u64)
        };
        if not_after <= SystemTime::now() {
            return Err(format!("{}: certificate has expired", cert.display()));
        }
        let key_der = || PrivateKeyDer::from_pem_file(key).map_err(|e| format!("{}: {e}", key.display()));

        let roots = Arc::new(roots);
        let verifier = WebPkiClientVerifier::builder_with_provider(Arc::clone(&roots), Arc::clone(&provider))
            .build()
            .map_err(|e| format!("client verifier: {e}"))?;
        let server = |alpn: &[&[u8]]| -> Result<Arc<ServerConfig>, String> {
            let mut c = ServerConfig::builder_with_provider(Arc::clone(&provider))
                .with_protocol_versions(&[&rustls::version::TLS13])
                .map_err(|e| e.to_string())?
                .with_client_cert_verifier(Arc::clone(&verifier))
                .with_single_cert(chain.clone(), key_der()?)
                .map_err(|e| format!("server cert: {e}"))?;
            c.alpn_protocols = alpn.iter().map(|p| p.to_vec()).collect();
            Ok(Arc::new(c))
        };
        let client = ClientConfig::builder_with_provider(Arc::clone(&provider))
            .with_protocol_versions(&[&rustls::version::TLS13])
            .map_err(|e| e.to_string())?
            .with_root_certificates(roots)
            .with_client_auth_cert(chain.clone(), key_der()?)
            .map_err(|e| format!("client cert: {e}"))?;

        Ok(Arc::new(Self {
            node_id: node_id.to_string(),
            members: members.to_vec(),
            mode_file,
            mode: Mutex::new((Instant::now() - MODE_CACHE, Mode::Required)),
            peer_server: TlsAcceptor::from(server(&[])?),
            kine_server: TlsAcceptor::from(server(&[b"h2"])?),
            client: TlsConnector::from(Arc::new(client)),
            not_after,
            plaintext: AtomicU64::new(0),
            rejected: AtomicU64::new(0),
            plaintext_dials: AtomicU64::new(0),
        }))
    }

    /// The configured mode; anything but the word `permissive` is `required`.
    pub fn mode(&self) -> Mode {
        let mut cached = self.mode.lock().unwrap();
        if cached.0.elapsed() >= MODE_CACHE {
            let m = match std::fs::read_to_string(&self.mode_file) {
                Ok(s) if s.trim() == "permissive" => Mode::Permissive,
                _ => Mode::Required,
            };
            *cached = (Instant::now(), m);
        }
        cached.1
    }

    pub fn seconds_to_expiry(&self) -> i64 {
        match self.not_after.duration_since(SystemTime::now()) {
            Ok(d) => d.as_secs() as i64,
            Err(e) => -(e.duration().as_secs() as i64),
        }
    }

    pub fn plaintext_accepts(&self) -> u64 {
        self.plaintext.load(Ordering::Relaxed)
    }

    pub fn rejected(&self) -> u64 {
        self.rejected.load(Ordering::Relaxed)
    }

    pub fn metrics(&self) -> String {
        format!(
            "hanzo_ha_tls_cert_expiry_seconds {}\nhanzo_ha_tls_permissive {}\nhanzo_ha_plaintext_accepts_total {}\nhanzo_ha_tls_rejected_total {}\nhanzo_ha_plaintext_dials_total {}\n",
            self.seconds_to_expiry(),
            u8::from(self.mode() == Mode::Permissive),
            self.plaintext_accepts(),
            self.rejected(),
            self.plaintext_dials.load(Ordering::Relaxed)
        )
    }

    /// Looks at the first byte: a TLS ClientHello goes to the handshake,
    /// anything else is plaintext, which only permissive mode takes.
    async fn is_tls(&self, tcp: &TcpStream, peer: Option<SocketAddr>) -> io::Result<bool> {
        let mut b = [0u8; 1];
        let n = tokio::time::timeout(HANDSHAKE_TIMEOUT, tcp.peek(&mut b))
            .await
            .map_err(|_| io_err("no first byte"))??;
        if n == 0 {
            return Err(io_err("closed before first byte"));
        }
        if b[0] == 0x16 {
            return Ok(true);
        }
        if self.mode() == Mode::Permissive {
            self.plaintext.fetch_add(1, Ordering::Relaxed);
            tracing_note("plaintext accepted in permissive mode", peer);
            return Ok(false);
        }
        self.rejected.fetch_add(1, Ordering::Relaxed);
        Err(io_err("plaintext refused: TLS is required"))
    }

    async fn handshake(&self, acceptor: &TlsAcceptor, tcp: TcpStream) -> io::Result<(PeerStream, Role)> {
        let tls = tokio::time::timeout(HANDSHAKE_TIMEOUT, acceptor.accept(tcp))
            .await
            .map_err(|_| io_err("TLS handshake timed out"))??;
        let role = tls
            .get_ref()
            .1
            .peer_certificates()
            .and_then(|c| c.first())
            .and_then(role_of)
            .ok_or_else(|| io_err("client certificate carries no role"))?;
        Ok((PeerStream::Tls(Box::new(tokio_rustls::TlsStream::Server(tls))), role))
    }

    /// Accepts a connection on :2380. Only a quorum member's certificate
    /// passes, and only for a node this member is configured with.
    pub async fn accept_peer(&self, tcp: TcpStream) -> io::Result<PeerStream> {
        let peer = tcp.peer_addr().ok();
        if !self.is_tls(&tcp, peer).await? {
            return Ok(PeerStream::Plain(tcp));
        }
        let (stream, role) = self.handshake(&self.peer_server, tcp).await?;
        match role {
            Role::Peer(id) if self.members.iter().any(|m| *m == id) => Ok(stream),
            _ => {
                self.rejected.fetch_add(1, Ordering::Relaxed);
                Err(io_err("certificate is not a quorum member's"))
            }
        }
    }

    /// Accepts a connection on :2379 and reports who it is.
    pub async fn accept_kine(&self, tcp: TcpStream) -> io::Result<(PeerStream, ConnRole)> {
        let peer = tcp.peer_addr().ok();
        if !self.is_tls(&tcp, peer).await? {
            return Ok((PeerStream::Plain(tcp), ConnRole(None)));
        }
        let (stream, role) = self.handshake(&self.kine_server, tcp).await?;
        match role {
            Role::Rw(_) | Role::Ro(_) => Ok((stream, ConnRole(Some(role)))),
            Role::Peer(_) => {
                self.rejected.fetch_add(1, Ordering::Relaxed);
                Err(io_err("a peer certificate is not a client certificate"))
            }
        }
    }

    /// Dials a quorum member on :2380 over TLS, verifying its certificate for
    /// the address dialed. While rolling out (permissive), a member that has
    /// not been upgraded cannot answer a handshake; it is then reached in
    /// plaintext, and the attempt is counted. In `required` there is no such
    /// fallback.
    pub async fn dial_peer(&self, addr: &str, timeout: Duration) -> io::Result<PeerStream> {
        let connect = || async {
            match tokio::time::timeout(timeout, TcpStream::connect(addr)).await {
                Ok(r) => r,
                Err(_) => Err(io::Error::new(io::ErrorKind::TimedOut, format!("quasar dial {addr} timed out"))),
            }
        };
        let tcp = connect().await?;
        let _ = tcp.set_nodelay(true);
        match self.connect_peer(tcp, addr).await {
            Ok(s) => Ok(s),
            Err(e) if self.mode() == Mode::Permissive => {
                let _ = e;
                let tcp = connect().await?;
                let _ = tcp.set_nodelay(true);
                self.plaintext_dials.fetch_add(1, Ordering::Relaxed);
                Ok(PeerStream::Plain(tcp))
            }
            Err(e) => Err(e),
        }
    }

    async fn connect_peer(&self, tcp: TcpStream, addr: &str) -> io::Result<PeerStream> {
        let host = addr.rsplit_once(':').map_or(addr, |(h, _)| h).trim_matches(|c| c == '[' || c == ']');
        let name = ServerName::try_from(host.to_string()).map_err(|e| io_err(format!("server name {host}: {e}")))?;
        let tls = tokio::time::timeout(HANDSHAKE_TIMEOUT, self.client.connect(name, tcp))
            .await
            .map_err(|_| io_err("TLS handshake timed out"))??;
        Ok(PeerStream::Tls(Box::new(tokio_rustls::TlsStream::Client(tls))))
    }
}

fn tracing_note(what: &str, peer: Option<SocketAddr>) {
    eprintln!("hanzod ha tls: {what} from {}", peer.map_or("?".into(), |p| p.ip().to_string()));
}

impl tonic::transport::server::Connected for PeerStream {
    type ConnectInfo = ();
    fn connect_info(&self) -> Self::ConnectInfo {}
}

/// A connection to the etcd client port, with the identity it proved.
pub struct KineConn {
    pub stream: PeerStream,
    pub role: ConnRole,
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

#[cfg(test)]
pub(crate) mod testpki {
    use rcgen::{
        BasicConstraints, CertificateParams, DnType, ExtendedKeyUsagePurpose, IsCa, KeyPair, KeyUsagePurpose, SanType,
    };
    use std::path::{Path, PathBuf};

    pub struct Pki {
        ca: rcgen::Certificate,
        ca_key: KeyPair,
    }

    pub struct Files {
        pub ca: PathBuf,
        pub cert: PathBuf,
        pub key: PathBuf,
    }

    impl Pki {
        pub fn new() -> Self {
            let ca_key = KeyPair::generate().unwrap();
            let mut p = CertificateParams::new(vec![]).unwrap();
            p.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
            p.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
            p.distinguished_name.push(DnType::CommonName, "hanzo test ca");
            let ca = p.self_signed(&ca_key).unwrap();
            Self { ca, ca_key }
        }

        /// A leaf valid for 127.0.0.1 with the given URI identity, written under `dir`.
        pub fn issue(&self, dir: &Path, name: &str, uri: &str) -> Files {
            let key = KeyPair::generate().unwrap();
            let mut p = CertificateParams::new(vec![]).unwrap();
            p.subject_alt_names = vec![
                SanType::IpAddress("127.0.0.1".parse().unwrap()),
                SanType::URI(uri.to_string().try_into().unwrap()),
            ];
            p.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth, ExtendedKeyUsagePurpose::ClientAuth];
            let cert = p.signed_by(&key, &self.ca, &self.ca_key).unwrap();
            let f = Files {
                ca: dir.join(format!("{name}.ca.pem")),
                cert: dir.join(format!("{name}.crt.pem")),
                key: dir.join(format!("{name}.key.pem")),
            };
            std::fs::write(&f.ca, self.ca.pem()).unwrap();
            std::fs::write(&f.cert, cert.pem()).unwrap();
            std::fs::write(&f.key, key.serialize_pem()).unwrap();
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                std::fs::set_permissions(&f.key, std::fs::Permissions::from_mode(0o600)).unwrap();
            }
            f
        }
    }
}

#[cfg(test)]
mod tests {
    use super::testpki::{Files, Pki};
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    const MEMBERS: [&str; 3] = ["n0", "n1", "n2"];

    fn member(pki: &Pki, dir: &Path, id: &str, mode: &str) -> (Arc<HaTls>, PathBuf) {
        let f = pki.issue(dir, id, &format!("{PEER_PREFIX}{id}"));
        let mode_file = dir.join(format!("{id}.mode"));
        std::fs::write(&mode_file, mode).unwrap();
        let members: Vec<String> = MEMBERS.iter().map(|m| m.to_string()).collect();
        (HaTls::load(id, &members, &f.ca, &f.cert, &f.key, mode_file.clone()).unwrap(), mode_file)
    }

    /// A TLS client presenting `f`, as a quorum peer or a kine client would.
    async fn client(f: &Files, addr: SocketAddr) -> io::Result<tokio_rustls::client::TlsStream<TcpStream>> {
        let mut roots = RootCertStore::empty();
        for c in CertificateDer::pem_file_iter(&f.ca).unwrap() {
            roots.add(c.unwrap()).unwrap();
        }
        let chain: Vec<_> = CertificateDer::pem_file_iter(&f.cert).unwrap().map(|c| c.unwrap()).collect();
        let cfg = ClientConfig::builder_with_provider(Arc::new(ring_provider::default_provider()))
            .with_protocol_versions(&[&rustls::version::TLS13])
            .unwrap()
            .with_root_certificates(roots)
            .with_client_auth_cert(chain, PrivateKeyDer::from_pem_file(&f.key).unwrap())
            .unwrap();
        let tcp = TcpStream::connect(addr).await?;
        let mut s = TlsConnector::from(Arc::new(cfg))
            .connect(ServerName::try_from("127.0.0.1").unwrap(), tcp)
            .await?;
        // TLS 1.3 reports a rejected client certificate on the first read.
        s.write_all(b"x").await?;
        s.flush().await?;
        let mut b = [0u8; 1];
        match tokio::time::timeout(Duration::from_millis(500), s.read(&mut b)).await {
            Ok(Ok(0)) | Ok(Err(_)) => Err(io::Error::other("closed by server")),
            _ => Ok(s),
        }
    }

    async fn serve_once<T: Send + 'static>(
        f: impl FnOnce(TcpStream) -> std::pin::Pin<Box<dyn std::future::Future<Output = T> + Send>> + Send + 'static,
    ) -> (SocketAddr, tokio::task::JoinHandle<T>) {
        let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = l.local_addr().unwrap();
        (addr, tokio::spawn(async move { f(l.accept().await.unwrap().0).await }))
    }

    #[tokio::test]
    async fn peer_port_admits_only_a_configured_member() {
        let dir = tempfile::tempdir().unwrap();
        let pki = Pki::new();
        let (tls, _) = member(&pki, dir.path(), "n0", "required");
        let kine = pki.issue(dir.path(), "k3s", &format!("{RW_PREFIX}k3s"));
        let stranger = pki.issue(dir.path(), "n9", &format!("{PEER_PREFIX}n9"));
        let peer = pki.issue(dir.path(), "n1", &format!("{PEER_PREFIX}n1"));
        for (who, ok) in [(&peer, true), (&kine, false), (&stranger, false)] {
            let t = Arc::clone(&tls);
            let (addr, h) = serve_once(move |tcp| Box::pin(async move { t.accept_peer(tcp).await.is_ok() })).await;
            let c = client(who, addr).await;
            assert_eq!(h.await.unwrap(), ok);
            if !ok {
                assert!(c.is_err(), "a refused client must see the refusal");
            }
        }
    }

    #[tokio::test]
    async fn client_port_gives_each_role_and_refuses_a_peer_cert() {
        let dir = tempfile::tempdir().unwrap();
        let pki = Pki::new();
        let (tls, _) = member(&pki, dir.path(), "n0", "required");
        let rw = pki.issue(dir.path(), "rw", &format!("{RW_PREFIX}k3s"));
        let ro = pki.issue(dir.path(), "ro", &format!("{RO_PREFIX}ingress"));
        let peer = pki.issue(dir.path(), "n1", &format!("{PEER_PREFIX}n1"));
        for (who, want) in [
            (&rw, Some(Role::Rw("k3s".into()))),
            (&ro, Some(Role::Ro("ingress".into()))),
            (&peer, None),
        ] {
            let t = Arc::clone(&tls);
            let (addr, h) = serve_once(move |tcp| {
                Box::pin(async move { t.accept_kine(tcp).await.ok().and_then(|(_, r)| r.0) })
            })
            .await;
            let _ = client(who, addr).await;
            assert_eq!(h.await.unwrap(), want);
        }
    }

    #[tokio::test]
    async fn required_refuses_plaintext_and_permissive_counts_it() {
        let dir = tempfile::tempdir().unwrap();
        let pki = Pki::new();
        let (tls, mode_file) = member(&pki, dir.path(), "n0", "required");
        let probe = |tls: Arc<HaTls>| async move {
            let (addr, h) = serve_once(move |tcp| Box::pin(async move { tls.accept_peer(tcp).await.is_ok() })).await;
            let mut c = TcpStream::connect(addr).await.unwrap();
            c.write_all(&[0, 0, 0, 0, 1]).await.unwrap();
            h.await.unwrap()
        };
        assert!(!probe(Arc::clone(&tls)).await);
        assert_eq!((tls.plaintext_accepts(), tls.rejected()), (0, 1));

        std::fs::write(&mode_file, "permissive").unwrap();
        tokio::time::sleep(MODE_CACHE + Duration::from_millis(100)).await;
        assert!(probe(Arc::clone(&tls)).await);
        assert_eq!(tls.plaintext_accepts(), 1);

        std::fs::remove_file(&mode_file).unwrap();
        tokio::time::sleep(MODE_CACHE + Duration::from_millis(100)).await;
        assert_eq!(tls.mode(), Mode::Required, "a missing mode file fails closed");
    }

    #[test]
    fn a_loose_key_or_partial_config_or_wrong_identity_does_not_start() {
        let dir = tempfile::tempdir().unwrap();
        let pki = Pki::new();
        let members: Vec<String> = MEMBERS.iter().map(|m| m.to_string()).collect();
        let f = pki.issue(dir.path(), "n0", &format!("{PEER_PREFIX}n0"));
        let mode = dir.path().join("mode");
        std::fs::write(&mode, "required").unwrap();

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&f.key, std::fs::Permissions::from_mode(0o640)).unwrap();
            let e = HaTls::load("n0", &members, &f.ca, &f.cert, &f.key, mode.clone()).unwrap_err();
            assert!(e.contains("0600"), "{e}");
            std::fs::set_permissions(&f.key, std::fs::Permissions::from_mode(0o600)).unwrap();
        }
        let e = HaTls::load("n1", &members, &f.ca, &f.cert, &f.key, mode.clone()).unwrap_err();
        assert!(e.contains("not the peer certificate of node n1"), "{e}");
        assert!(HaTls::load("n0", &members, &f.ca, &f.cert, &f.key, mode).is_ok());

        let get = |k: &str| (k == "HANZO_HA_TLS_CA_FILE").then(|| "/x".to_string());
        assert!(HaTls::from_lookup("n0", &members, &get).is_err());
        assert!(HaTls::from_lookup("n0", &members, &|_| None).unwrap().is_none());
    }
}
