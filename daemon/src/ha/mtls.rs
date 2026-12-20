// Copyright (C) 2026, Hanzo AI, Inc. All rights reserved.
// SPDX-License-Identifier: BSD-3-Clause-Eco

//! Mutual TLS for the `:2380` peer mesh.
//!
//! The handshake, the cluster CA and the bundle are the Quasar ZAP listener's
//! (`quasar_zap`): TLS 1.3, ML-KEM-1024 key exchange, ML-DSA certificates, both
//! directions authenticated, the bundle in `QuasarZapTlsConfig`. Nothing here
//! can be switched off.
//!
//! A certificate proves a peer holds a key the cluster CA signed; it does not
//! say which member the peer is. The node id is a DNS name in the certificate's
//! SAN, the form `GeneratePurePQClusterPKI` issues (the CN is the id too). A
//! dialer connects with the id it expects as the server name, so the handshake
//! itself fails unless the peer's certificate names that member. A listener
//! finds the one configured member the client certificate names, and that
//! member is who the connection speaks for.

use crate::ha::cluster::PeerInfo;
use crate::ha::quasar_zap::{
    build_pure_pq_client_config, build_pure_pq_server_config, load_pem_bytes, parse_certs_from_pem,
    verify_negotiated_server_tls, QuasarZapTlsConfig,
};
use rustls::{NamedGroup, ProtocolVersion};
use rustls_pki_types::{CertificateDer, ServerName};
use std::io;
use std::sync::Arc;
use std::time::Duration;
use tokio::net::TcpStream;
use tokio::sync::Semaphore;
use tokio_rustls::{client, server, TlsAcceptor, TlsConnector};
use webpki::EndEntityCert;

/// Time a peer has to finish the handshake.
const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);
/// Handshakes in flight from peers that have not yet proved who they are.
const MAX_HANDSHAKES: usize = 64;

/// What is missing from the bundle, or `None` when it is complete.
pub(crate) fn bundle_gap(b: &QuasarZapTlsConfig) -> Option<String> {
    let missing: Vec<&str> = [
        ("certificate", b.cert_pem.is_some() || b.cert_path.is_some()),
        ("private key", b.key_pem.is_some() || b.key_path.is_some()),
        ("CA", b.ca_pem.is_some() || b.ca_path.is_some()),
    ]
    .into_iter()
    .filter(|(_, present)| !present)
    .map(|(what, _)| what)
    .collect();
    (!missing.is_empty()).then(|| missing.join(", "))
}

/// The mesh's TLS state: how this node accepts and dials, and who the other
/// members are.
pub(crate) struct MeshTls {
    acceptor: TlsAcceptor,
    connector: TlsConnector,
    /// The bundle as the mesh uses it: a client certificate is always required.
    policy: QuasarZapTlsConfig,
    /// The other members, and the certificate name each answers to.
    members: Vec<(String, ServerName<'static>)>,
    handshakes: Semaphore,
}

impl MeshTls {
    /// Builds the mesh's TLS from the bundle, or says why it cannot. Every
    /// failure is a refusal to start the mesh.
    pub(crate) fn open(
        node_id: &str,
        remotes: &[PeerInfo],
        bundle: &QuasarZapTlsConfig,
    ) -> Result<Self, String> {
        Self::build(node_id, remotes, bundle).map_err(|why| format!("quasar mesh: {why}"))
    }

    fn build(
        node_id: &str,
        remotes: &[PeerInfo],
        bundle: &QuasarZapTlsConfig,
    ) -> Result<Self, String> {
        if let Some(gap) = bundle_gap(bundle) {
            return Err(format!(
                "peers need the PQ mTLS bundle (quasar_zap_tls), missing: {gap}"
            ));
        }
        let policy = QuasarZapTlsConfig {
            enabled: true,
            require_client_cert: true,
            ..bundle.clone()
        };

        let mut server_cfg = build_pure_pq_server_config(&policy)?;
        // Every connection authenticates in full; none resumes an earlier one.
        server_cfg.send_tls13_tickets = 0;
        server_cfg.session_storage = Arc::new(rustls::server::NoServerSessionStorage {});
        let mut client_cfg = build_pure_pq_client_config(&policy)?;
        client_cfg.resumption = rustls::client::Resumption::disabled();

        // Peers dial this node by id: a certificate that does not name it would
        // isolate the node without saying why.
        let chain = parse_certs_from_pem(
            &load_pem_bytes(&policy.cert_pem, &policy.cert_path, "node certificate")?,
            "node",
        )?;
        let me = server_name(node_id)?;
        let leaf = EndEntityCert::try_from(&chain[0])
            .map_err(|e| format!("node certificate: {e}"))?;
        leaf.verify_is_valid_for_subject_name(&me).map_err(|_| {
            format!("the node certificate does not name this node ({node_id})")
        })?;

        let members = remotes
            .iter()
            .map(|p| Ok((p.id.clone(), server_name(&p.id)?)))
            .collect::<Result<Vec<_>, String>>()?;

        Ok(Self {
            acceptor: TlsAcceptor::from(Arc::new(server_cfg)),
            connector: TlsConnector::from(Arc::new(client_cfg)),
            policy,
            members,
            handshakes: Semaphore::new(MAX_HANDSHAKES),
        })
    }

    /// Runs the server handshake on an accepted socket and returns the stream
    /// with the member it authenticated as. Nothing is read from the peer as a
    /// frame until this returns.
    pub(crate) async fn accept(
        &self,
        tcp: TcpStream,
    ) -> io::Result<(server::TlsStream<TcpStream>, String)> {
        let _slot = self
            .handshakes
            .try_acquire()
            .map_err(|_| io::Error::other("quasar mesh: too many handshakes in flight"))?;
        let tls = tokio::time::timeout(HANDSHAKE_TIMEOUT, self.acceptor.accept(tcp))
            .await
            .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "quasar mesh: handshake timed out"))??;
        let conn = tls.get_ref().1;
        verify_negotiated_server_tls(conn, &self.policy).map_err(io::Error::other)?;
        let member = self
            .member_named_by(conn.peer_certificates().unwrap_or_default())
            .ok_or_else(|| {
                io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    "quasar mesh: the client certificate names no configured member",
                )
            })?
            .to_string();
        Ok((tls, member))
    }

    /// Runs the client handshake with `peer_id`. It completes only when the
    /// peer's certificate chains to the cluster CA and names `peer_id`.
    pub(crate) async fn connect(
        &self,
        peer_id: &str,
        tcp: TcpStream,
    ) -> io::Result<client::TlsStream<TcpStream>> {
        let name = self
            .members
            .iter()
            .find(|(id, _)| id == peer_id)
            .map(|(_, name)| name.clone())
            .ok_or_else(|| {
                io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    format!("quasar mesh: {peer_id} is not a configured member"),
                )
            })?;
        let tls = tokio::time::timeout(HANDSHAKE_TIMEOUT, self.connector.connect(name, tcp))
            .await
            .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "quasar mesh: handshake timed out"))??;
        let conn = tls.get_ref().1;
        if conn.protocol_version() != Some(ProtocolVersion::TLSv1_3)
            || conn.negotiated_key_exchange_group().map(|g| g.name()) != Some(NamedGroup::MLKEM1024)
        {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "quasar mesh: peer did not negotiate TLS 1.3 with ML-KEM-1024",
            ));
        }
        Ok(tls)
    }

    /// The one configured member the end-entity certificate names. A
    /// certificate that names none, or several, speaks for nobody.
    fn member_named_by(&self, chain: &[CertificateDer<'_>]) -> Option<&str> {
        let leaf = EndEntityCert::try_from(chain.first()?).ok()?;
        let mut named = self
            .members
            .iter()
            .filter(|(_, name)| leaf.verify_is_valid_for_subject_name(name).is_ok());
        let (id, _) = named.next()?;
        named.next().is_none().then_some(id.as_str())
    }
}

/// A node id as the certificate name it must carry.
fn server_name(id: &str) -> Result<ServerName<'static>, String> {
    ServerName::try_from(id.to_string())
        .map_err(|_| format!("node id {id:?} is not a valid certificate name"))
}

/// Certificates for tests: a cluster CA that issues one certificate per node id,
/// shaped as `GeneratePurePQClusterPKI` issues them (CN and first SAN name are the
/// node id), and the TLS ends a test needs to talk to a mesh node or to stand in
/// for one.
#[cfg(test)]
pub(crate) mod fixture {
    use super::*;
    use crate::ha::quasar_zap::{
        build_pure_pq_client_connector, build_pure_pq_server_acceptor,
        tests::{mldsa65_pkcs8_pem, mldsa65_x509_pem},
    };
    use ml_dsa::{MlDsa65, Seed, SigningKey};
    use sha2::{Digest, Sha256};
    use std::collections::HashMap;
    use std::sync::{Mutex, OnceLock};

    pub(crate) struct Authority {
        label: String,
        seed: [u8; 32],
        ca_pem: String,
        issued: Mutex<HashMap<String, QuasarZapTlsConfig>>,
    }

    impl Authority {
        pub(crate) fn new(label: &str) -> Self {
            let seed: [u8; 32] = Sha256::digest(format!("hanzo-mesh-test-ca:{label}")).into();
            let public = SigningKey::<MlDsa65>::from_seed(&Seed::from(seed))
                .expanded_key()
                .verifying_key()
                .encode()
                .as_slice()
                .to_vec();
            Self {
                label: label.to_string(),
                seed,
                ca_pem: mldsa65_x509_pem(1, label, label, &public, &seed, true, &[]),
                issued: Mutex::new(HashMap::new()),
            }
        }

        pub(crate) fn ca_pem(&self) -> &str {
            &self.ca_pem
        }

        /// The bundle for `node_id`: its certificate and key, and this CA.
        pub(crate) fn bundle(&self, node_id: &str) -> QuasarZapTlsConfig {
            self.bundle_naming(node_id, &[node_id])
        }

        /// A bundle whose certificate carries `names` in its SAN.
        pub(crate) fn bundle_naming(&self, subject: &str, names: &[&str]) -> QuasarZapTlsConfig {
            let key = format!("{subject}/{}", names.join(","));
            self.issued
                .lock()
                .unwrap()
                .entry(key.clone())
                .or_insert_with(|| {
                    let seed: [u8; 32] =
                        Sha256::digest(format!("{}:node:{key}", self.label)).into();
                    let public = SigningKey::<MlDsa65>::from_seed(&Seed::from(seed))
                        .expanded_key()
                        .verifying_key()
                        .encode()
                        .as_slice()
                        .to_vec();
                    let mut sans = names.to_vec();
                    sans.push("localhost");
                    QuasarZapTlsConfig {
                        enabled: true,
                        require_client_cert: true,
                        cert_pem: Some(mldsa65_x509_pem(
                            2,
                            &self.label,
                            subject,
                            &public,
                            &self.seed,
                            false,
                            &sans,
                        )),
                        key_pem: Some(mldsa65_pkcs8_pem(&seed)),
                        ca_pem: Some(self.ca_pem.clone()),
                        ..Default::default()
                    }
                })
                .clone()
        }
    }

    /// The CA every test cluster shares.
    pub(crate) fn cluster() -> &'static Authority {
        static CA: OnceLock<Authority> = OnceLock::new();
        CA.get_or_init(|| Authority::new("hanzo-mesh-test-ca"))
    }

    /// The bundle `node_id` runs with in a test cluster.
    pub(crate) fn tls(node_id: &str) -> QuasarZapTlsConfig {
        cluster().bundle(node_id)
    }

    /// A TLS server for a stand-in peer named `node_id`.
    pub(crate) fn acceptor(node_id: &str) -> TlsAcceptor {
        build_pure_pq_server_acceptor(&tls(node_id)).unwrap()
    }

    /// A TLS client that presents `bundle`, for the peer named `server_id`.
    pub(crate) async fn dial_with(
        addr: &str,
        server_id: &str,
        bundle: &QuasarZapTlsConfig,
    ) -> io::Result<client::TlsStream<TcpStream>> {
        let connector = build_pure_pq_client_connector(bundle).unwrap();
        let tcp = TcpStream::connect(addr).await?;
        connector
            .connect(ServerName::try_from(server_id.to_string()).unwrap(), tcp)
            .await
    }

    /// A member `as_id` dialing the member `server_id` at `addr`.
    pub(crate) async fn dial(
        addr: &str,
        server_id: &str,
        as_id: &str,
    ) -> client::TlsStream<TcpStream> {
        dial_with(addr, server_id, &tls(as_id)).await.unwrap()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ha::cluster::PeerInfo;

    fn peers(ids: &[&str]) -> Vec<PeerInfo> {
        ids.iter()
            .map(|id| PeerInfo {
                id: id.to_string(),
                addr: "127.0.0.1:1".into(),
            })
            .collect()
    }

    fn chain_of(bundle: &QuasarZapTlsConfig) -> Vec<CertificateDer<'static>> {
        parse_certs_from_pem(bundle.cert_pem.as_ref().unwrap().as_bytes(), "t").unwrap()
    }

    #[test]
    fn a_certificate_speaks_for_the_one_member_it_names() {
        let tls = MeshTls::open("n0", &peers(&["n1", "n2"]), &fixture::tls("n0")).unwrap();
        assert_eq!(tls.member_named_by(&chain_of(&fixture::tls("n1"))), Some("n1"));
        assert_eq!(tls.member_named_by(&chain_of(&fixture::tls("n2"))), Some("n2"));
    }

    #[test]
    fn a_certificate_naming_no_member_or_two_speaks_for_nobody() {
        let tls = MeshTls::open("n0", &peers(&["n1", "n2"]), &fixture::tls("n0")).unwrap();
        // Signed by the cluster CA, but not named for a member.
        assert_eq!(tls.member_named_by(&chain_of(&fixture::tls("stranger"))), None);
        // This node's own certificate names a node that is not a remote member.
        assert_eq!(tls.member_named_by(&chain_of(&fixture::tls("n0"))), None);
        // One certificate naming two members could be either.
        let both = fixture::cluster().bundle_naming("n1", &["n1", "n2"]);
        assert_eq!(tls.member_named_by(&chain_of(&both)), None);
        assert_eq!(tls.member_named_by(&[]), None);
    }

    #[test]
    fn the_mesh_does_not_open_without_a_complete_bundle() {
        let n = peers(&["n1", "n2"]);
        let full = fixture::tls("n0");
        assert!(MeshTls::open("n0", &n, &full).is_ok());

        let none = QuasarZapTlsConfig::default();
        let err = MeshTls::open("n0", &n, &none).err().unwrap();
        assert!(err.contains("certificate, private key, CA"), "{err}");

        let no_ca = QuasarZapTlsConfig {
            ca_pem: None,
            ..full.clone()
        };
        assert!(MeshTls::open("n0", &n, &no_ca).err().unwrap().contains("CA"));

        // A certificate for another node, a damaged key, an unusable peer id.
        let other = fixture::tls("n9");
        let err = MeshTls::open("n0", &n, &other).err().unwrap();
        assert!(err.contains("does not name this node"), "{err}");
        let bad_key = QuasarZapTlsConfig {
            key_pem: Some("not a key".into()),
            ..full.clone()
        };
        assert!(MeshTls::open("n0", &n, &bad_key).is_err());
        assert!(MeshTls::open("n0", &peers(&["n 1"]), &full).is_err());
    }

    #[test]
    fn a_classical_certificate_does_not_open_the_mesh() {
        let p256 = rcgen::generate_simple_self_signed(vec!["n0".into()]).unwrap();
        let bundle = QuasarZapTlsConfig {
            cert_pem: Some(p256.cert.pem()),
            key_pem: Some(p256.key_pair.serialize_pem()),
            ..fixture::tls("n0")
        };
        let err = MeshTls::open("n0", &peers(&["n1"]), &bundle).err().unwrap();
        assert!(err.contains("ML-DSA"), "{err}");
    }

    #[test]
    fn the_bundle_gap_names_what_is_missing() {
        assert_eq!(
            bundle_gap(&QuasarZapTlsConfig::default()).as_deref(),
            Some("certificate, private key, CA")
        );
        let only_ca = QuasarZapTlsConfig {
            ca_path: Some("/ca.pem".into()),
            ..Default::default()
        };
        assert_eq!(bundle_gap(&only_ca).as_deref(), Some("certificate, private key"));
        assert_eq!(bundle_gap(&fixture::tls("n0")), None);
    }
}
