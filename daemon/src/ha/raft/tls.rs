//! Mutual TLS 1.3 for the Raft peer port (SPEC 11).
//!
//! One CA. A member's identity is the single URI SAN
//! `spiffe://hanzo/quasar/peer/<id>`; the receiver derives the sender id from
//! the certificate and from nothing else. There is no plaintext mode and no
//! fallback: a connection that does not complete a handshake is closed.
//! Both directions check the Peer role AND the member id: the server admits
//! only a configured member's certificate, and the dialer admits only the
//! certificate of the member it meant to reach. Certificates are re-read when
//! the files change, with no restart; a reload that fails keeps the last good
//! pair until it expires.

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::ring as provider;
use rustls::crypto::{verify_tls12_signature, verify_tls13_signature, WebPkiSupportedAlgorithms};
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName, UnixTime};
use rustls::server::danger::{ClientCertVerified, ClientCertVerifier};
use rustls::server::{ParsedCertificate, WebPkiClientVerifier};
use rustls::{
    ClientConfig, DigitallySignedStruct, DistinguishedName, Error as TlsError, RootCertStore,
    ServerConfig, SignatureScheme,
};
use tokio_rustls::{TlsAcceptor, TlsConnector};

const PEER_PREFIX: &str = "spiffe://hanzo/quasar/peer/";
const RELOAD_CHECK: Duration = Duration::from_secs(1);

/// The member id a certificate speaks for, or why it speaks for none.
/// Exactly one URI SAN is allowed and it must be a peer identity: a
/// certificate that also carries another role is not a peer certificate.
pub fn peer_id(cert: &CertificateDer<'_>) -> Result<u64, String> {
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
    let id = uri
        .strip_prefix(PEER_PREFIX)
        .ok_or_else(|| format!("{uri} is not a peer identity"))?;
    if id.is_empty() || !id.bytes().all(|b| b.is_ascii_digit()) || (id.len() > 1 && id.starts_with('0')) {
        return Err(format!("{uri}: member id must be a plain decimal"));
    }
    id.parse::<u64>().map_err(|e| format!("{uri}: {e}"))
}

/// The name a dialer presents so the verifier knows whom it meant to reach.
pub fn server_name(target: u64) -> ServerName<'static> {
    ServerName::try_from(format!("peer-{target}.hanzo")).expect("valid dns name")
}

fn target_of(name: &ServerName<'_>) -> Option<u64> {
    match name {
        ServerName::DnsName(d) => d.as_ref().strip_prefix("peer-")?.strip_suffix(".hanzo")?.parse().ok(),
        _ => None,
    }
}

#[derive(Debug)]
struct PeerClientVerifier {
    inner: Arc<dyn ClientCertVerifier>,
    members: BTreeSet<u64>,
}

impl ClientCertVerifier for PeerClientVerifier {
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
        let id = peer_id(end_entity).map_err(|e| TlsError::General(format!("peer certificate: {e}")))?;
        if !self.members.contains(&id) {
            return Err(TlsError::General(format!("member {id} is not in the member set")));
        }
        Ok(ok)
    }
    fn verify_tls12_signature(&self, m: &[u8], c: &CertificateDer<'_>, d: &DigitallySignedStruct) -> Result<HandshakeSignatureValid, TlsError> {
        self.inner.verify_tls12_signature(m, c, d)
    }
    fn verify_tls13_signature(&self, m: &[u8], c: &CertificateDer<'_>, d: &DigitallySignedStruct) -> Result<HandshakeSignatureValid, TlsError> {
        self.inner.verify_tls13_signature(m, c, d)
    }
    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.inner.supported_verify_schemes()
    }
}

/// Verifies the server's chain against the CA, then that it is the Peer
/// certificate of the member that was dialled. No hostname matching: the
/// identity is the URI SAN.
#[derive(Debug)]
struct PeerServerVerifier {
    roots: Arc<RootCertStore>,
    algs: WebPkiSupportedAlgorithms,
}

impl ServerCertVerifier for PeerServerVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        server_name: &ServerName<'_>,
        _ocsp: &[u8],
        now: UnixTime,
    ) -> Result<ServerCertVerified, TlsError> {
        let parsed = ParsedCertificate::try_from(end_entity)?;
        rustls::client::verify_server_cert_signed_by_trust_anchor(
            &parsed,
            &self.roots,
            intermediates,
            now,
            self.algs.all,
        )?;
        let want = target_of(server_name).ok_or_else(|| TlsError::General("dial without a member id".into()))?;
        let got = peer_id(end_entity).map_err(|e| TlsError::General(format!("server certificate: {e}")))?;
        if got != want {
            return Err(TlsError::General(format!("dialled member {want}, certificate is member {got}")));
        }
        Ok(ServerCertVerified::assertion())
    }
    fn verify_tls12_signature(&self, m: &[u8], c: &CertificateDer<'_>, d: &DigitallySignedStruct) -> Result<HandshakeSignatureValid, TlsError> {
        verify_tls12_signature(m, c, d, &self.algs)
    }
    fn verify_tls13_signature(&self, m: &[u8], c: &CertificateDer<'_>, d: &DigitallySignedStruct) -> Result<HandshakeSignatureValid, TlsError> {
        verify_tls13_signature(m, c, d, &self.algs)
    }
    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.algs.supported_schemes()
    }
}

struct Loaded {
    stamp: Vec<(SystemTime, u64)>,
    acceptor: TlsAcceptor,
    connector: TlsConnector,
    not_after: SystemTime,
}

pub struct PeerTls {
    me: u64,
    members: BTreeSet<u64>,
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
        .map(|p| {
            std::fs::metadata(p)
                .map(|m| (m.modified().unwrap_or(UNIX_EPOCH), m.len()))
                .unwrap_or((UNIX_EPOCH, 0))
        })
        .collect()
}

fn build(me: u64, members: &BTreeSet<u64>, ca: &Path, cert: &Path, key: &Path) -> Result<Loaded, String> {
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
    let id = peer_id(leaf).map_err(|e| format!("{}: {e}", cert.display()))?;
    if id != me {
        return Err(format!("{}: certificate is member {id}, this is member {me}", cert.display()));
    }
    let not_after = {
        let (_, c) = x509_parser::parse_x509_certificate(leaf.as_ref()).map_err(|e| format!("cert: {e}"))?;
        UNIX_EPOCH + Duration::from_secs(c.validity().not_after.timestamp().max(0) as u64)
    };
    if not_after <= SystemTime::now() {
        return Err(format!("{}: certificate has expired", cert.display()));
    }
    let key_der = || PrivateKeyDer::from_pem_file(key).map_err(|e| format!("{}: {e}", key.display()));
    let roots = Arc::new(roots);
    let web = WebPkiClientVerifier::builder_with_provider(roots.clone(), prov.clone())
        .build()
        .map_err(|e| format!("client verifier: {e}"))?;
    let server = ServerConfig::builder_with_provider(prov.clone())
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(|e| e.to_string())?
        .with_client_cert_verifier(Arc::new(PeerClientVerifier { inner: web, members: members.clone() }))
        .with_single_cert(chain.clone(), key_der()?)
        .map_err(|e| format!("server cert: {e}"))?;
    let client = ClientConfig::builder_with_provider(prov.clone())
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(|e| e.to_string())?
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(PeerServerVerifier {
            roots,
            algs: prov.signature_verification_algorithms,
        }))
        .with_client_auth_cert(chain, key_der()?)
        .map_err(|e| format!("client cert: {e}"))?;
    Ok(Loaded {
        stamp: stamp(&[ca, cert, key]),
        acceptor: TlsAcceptor::from(Arc::new(server)),
        connector: TlsConnector::from(Arc::new(client)),
        not_after,
    })
}

impl PeerTls {
    pub fn load(me: u64, members: &[u64], ca: &Path, cert: &Path, key: &Path) -> Result<Arc<Self>, String> {
        let members: BTreeSet<u64> = members.iter().copied().collect();
        let loaded = build(me, &members, ca, cert, key)?;
        Ok(Arc::new(Self {
            me,
            members,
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

    pub fn me(&self) -> u64 {
        self.me
    }

    /// The live configuration, re-read first if a file changed. Failing to
    /// load new files keeps the previous pair; an expired pair is refused.
    fn current(&self) -> Result<Arc<Loaded>, String> {
        {
            let mut last = self.last_check.lock().unwrap();
            if last.elapsed() >= RELOAD_CHECK {
                *last = Instant::now();
                drop(last);
                let now = stamp(&[&self.ca, &self.cert, &self.key]);
                if now != self.cur.read().unwrap().stamp {
                    match build(self.me, &self.members, &self.ca, &self.cert, &self.key) {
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
            return Err("peer certificate has expired".into());
        }
        Ok(cur)
    }

    pub fn acceptor(&self) -> Result<TlsAcceptor, String> {
        self.current().map(|l| l.acceptor.clone())
    }

    pub fn connector(&self) -> Result<TlsConnector, String> {
        self.current().map(|l| l.connector.clone())
    }

    pub fn seconds_to_expiry(&self) -> i64 {
        match self.cur.read().unwrap().not_after.duration_since(SystemTime::now()) {
            Ok(d) => d.as_secs() as i64,
            Err(e) => -(e.duration().as_secs() as i64),
        }
    }
}
