// Copyright (C) 2026, Hanzo AI, Inc. All rights reserved.
// SPDX-License-Identifier: BSD-3-Clause-Eco

//! Private K3s bootstrap transport. Cross-VM connections require a dedicated
//! mutual TLS identity in addition to the hypervisor's host socket ownership.
//! These operations use the same flat MVCC keys and consensus as the API server.
//! They are deliberately unavailable on the network-facing Keeper endpoint.

use super::backend::{BackendError, KeyValue, StorageBackend};
use super::quasar_zap::{
    decode_zap_raw_view, encode_correlated_zap_raw, encode_zap_node_id_handshake,
    unwrap_zap_correlated, ZAP_REQ_FLAG_REQ, ZAP_REQ_FLAG_RESP,
};
use std::{
    fs, io,
    os::unix::fs::{FileTypeExt, MetadataExt, PermissionsExt},
    path::PathBuf,
    sync::Arc,
    time::Duration,
};
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, BufReader},
    net::{UnixListener, UnixStream},
    task::{JoinHandle, JoinSet},
    time::timeout,
};
use tokio_rustls::TlsAcceptor;

fn tls_acceptor(dir: &std::path::Path) -> io::Result<TlsAcceptor> {
    use rustls_pki_types::{pem::PemObject, CertificateDer, PrivateKeyDer};
    // The client CA is dedicated to K3s bootstrap. Do not inherit the
    // datastore or system trust roots, or accept a shared writable key.
    // SAFETY: geteuid has no arguments and cannot fail.
    let uid = unsafe { libc::geteuid() };
    let folder = fs::symlink_metadata(dir)?;
    if !dir.is_absolute() || !folder.is_dir() || folder.uid() != uid || folder.mode() & 0o077 != 0 {
        return Err(io::ErrorKind::PermissionDenied.into());
    }
    for name in ["ca.crt", "tls.crt", "tls.key"] {
        let metadata = fs::symlink_metadata(dir.join(name))?;
        let forbidden = if name == "tls.key" { 0o077 } else { 0o022 };
        if !metadata.is_file() || metadata.uid() != uid || metadata.mode() & forbidden != 0 {
            return Err(io::ErrorKind::PermissionDenied.into());
        }
    }
    let certs = |name: &str| -> io::Result<Vec<_>> {
        CertificateDer::pem_file_iter(dir.join(name))
            .map_err(io::Error::other)?
            .collect::<Result<_, _>>()
            .map_err(io::Error::other)
    };
    let provider = super::quasar_zap::build_pure_pq_crypto_provider();
    let mut roots = rustls::RootCertStore::empty();
    for cert in certs("ca.crt")? {
        roots.add(cert).map_err(io::Error::other)?;
    }
    let verifier = rustls::server::WebPkiClientVerifier::builder_with_provider(
        Arc::new(roots),
        provider.clone(),
    )
    .build()
    .map_err(io::Error::other)?;
    let key = PrivateKeyDer::from_pem_file(dir.join("tls.key")).map_err(io::Error::other)?;
    super::quasar_zap::verify_local_key_is_mldsa(&provider, &key).map_err(io::Error::other)?;
    let cfg = rustls::ServerConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(io::Error::other)?
        .with_client_cert_verifier(verifier)
        .with_single_cert(certs("tls.crt")?, key)
        .map_err(io::Error::other)?;
    Ok(TlsAcceptor::from(Arc::new(cfg)))
}

const MAX_FRAME: usize = 16 << 20;
const REQUEST: u16 = 0x46;
const RESPONSE: u16 = 0x47;
const OK: u8 = 0;
const MISSING: u8 = 1;
const EXISTS: u8 = 2;
const CONFLICT: u8 = 3;
const INVALID: u8 = 4;
const UNAVAILABLE: u8 = 5;
const UNCHANGED: u8 = 6;
const IO_TIMEOUT: Duration = Duration::from_secs(30);

pub(super) struct Server {
    path: PathBuf,
    inode: u64,
    task: JoinHandle<()>,
}

impl Drop for Server {
    fn drop(&mut self) {
        self.task.abort();
        if fs::symlink_metadata(&self.path)
            .is_ok_and(|m| m.ino() == self.inode && m.file_type().is_socket())
        {
            let _ = fs::remove_file(&self.path);
        }
    }
}

impl Server {
    pub async fn bind(
        path: PathBuf,
        id: String,
        backend: Arc<dyn StorageBackend>,
        tls_dir: Option<&std::path::Path>,
    ) -> io::Result<Self> {
        let tls = tls_dir.map(tls_acceptor).transpose()?;
        // Cloud Hypervisor forwards CID 2 port P to <vsock socket>_P.
        // Unix peer credentials then identify the VMM, not the guest process.
        if tls.is_none() && path.extension().is_none_or(|ext| ext != "sock") {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "only private .sock endpoints may omit bootstrap mTLS",
            ));
        }
        let parent = path.parent().ok_or(io::ErrorKind::InvalidInput)?;
        let dir = fs::symlink_metadata(parent)?;
        // SAFETY: geteuid takes no arguments and cannot fail.
        let owner = unsafe { libc::geteuid() };
        if !path.is_absolute() || !dir.is_dir() || dir.uid() != owner || dir.mode() & 0o077 != 0 {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "expected a private socket directory owned by hanzod",
            ));
        }
        // Serialize restarts without ever unlinking an active socket.
        let lock = fs::File::open(parent)?;
        lock.try_lock().map_err(io::Error::other)?;
        if let Ok(m) = fs::symlink_metadata(&path) {
            if !m.file_type().is_socket() || m.uid() != owner {
                return Err(io::ErrorKind::AlreadyExists.into());
            }
            match UnixStream::connect(&path).await {
                Err(e) if e.kind() == io::ErrorKind::ConnectionRefused => fs::remove_file(&path)?,
                _ => return Err(io::ErrorKind::AddrInUse.into()),
            }
        }
        let listener = UnixListener::bind(&path)?;
        fs::set_permissions(&path, fs::Permissions::from_mode(0o600))?;
        let inode = fs::symlink_metadata(&path)?.ino();
        let task = tokio::spawn(async move {
            let _lock = lock;
            let mut clients = JoinSet::new();
            loop {
                tokio::select! {
                    Some(_) = clients.join_next(), if !clients.is_empty() => {}
                    accepted = listener.accept(), if clients.len() < 8 => {
                        let Ok((socket, _)) = accepted else { break };
                        if !socket.peer_cred().is_ok_and(|cred| cred.uid() == owner) { continue; }
                        let db = Arc::clone(&backend);
                        let hello = encode_zap_node_id_handshake(&id);
                        let tls = tls.clone();
                        clients.spawn(async move {
                            if let Some(acceptor) = tls {
                                let stream = timeout(IO_TIMEOUT, acceptor.accept(socket)).await??;
                                let tcfg = super::quasar_zap::QuasarZapTlsConfig {
                                    enabled: true,
                                    require_client_cert: true,
                                    ..Default::default()
                                };
                                super::quasar_zap::verify_negotiated_server_tls(
                                    stream.get_ref().1,
                                    &tcfg,
                                )
                                .map_err(io::Error::other)?;
                                serve(stream, db, hello).await
                            } else {
                                serve(socket, db, hello).await
                            }
                        });
                    }
                }
            }
        });
        Ok(Self { path, inode, task })
    }
}

async fn read(socket: &mut (impl AsyncRead + Unpin), max: usize) -> io::Result<Vec<u8>> {
    let len = socket.read_u32_le().await? as usize;
    if len == 0 || len > max {
        return Err(io::ErrorKind::InvalidData.into());
    }
    let mut data = vec![0; len];
    socket.read_exact(&mut data).await?;
    Ok(data)
}

async fn write(socket: &mut (impl AsyncWrite + Unpin), data: &[u8]) -> io::Result<()> {
    let prefix = (data.len() as u32).to_le_bytes();
    if 4 + data.len() <= 4096 {
        let mut stack = [0u8; 4096];
        stack[..4].copy_from_slice(&prefix);
        stack[4..4 + data.len()].copy_from_slice(data);
        socket.write_all(&stack[..4 + data.len()]).await?;
    } else {
        let mut buf = Vec::with_capacity(4 + data.len());
        buf.extend_from_slice(&prefix);
        buf.extend_from_slice(data);
        socket.write_all(&buf).await?;
    }
    socket.flush().await
}

async fn serve(
    socket: impl AsyncRead + AsyncWrite + Unpin,
    db: Arc<dyn StorageBackend>,
    hello: Vec<u8>,
) -> io::Result<()> {
    let mut socket = BufReader::with_capacity(16 * 1024, socket);
    if timeout(IO_TIMEOUT, read(&mut socket, 256)).await??
        != encode_zap_node_id_handshake("k3s-bootstrap")
    {
        return Err(io::ErrorKind::InvalidData.into());
    }
    timeout(IO_TIMEOUT, write(socket.get_mut(), &hello)).await??;
    loop {
        let frame = timeout(IO_TIMEOUT, read(&mut socket, MAX_FRAME)).await??;
        let Some((id, ZAP_REQ_FLAG_REQ, raw)) = unwrap_zap_correlated(&frame) else {
            return Err(io::ErrorKind::InvalidData.into());
        };
        let Some((REQUEST, body)) = decode_zap_raw_view(raw) else {
            return Err(io::ErrorKind::InvalidData.into());
        };
        let result = match execute(db.as_ref(), body).await {
            Ok((rev, rows)) => response(OK, rev, &rows),
            Err(status) => response(status, 0, &[]),
        };
        let out = encode_correlated_zap_raw(id, ZAP_REQ_FLAG_RESP, RESPONSE, &result);
        timeout(IO_TIMEOUT, write(socket.get_mut(), &out)).await??;
    }
}

fn response(status: u8, revision: i64, rows: &[KeyValue]) -> Vec<u8> {
    let mut out = vec![status];
    out.extend(revision.to_be_bytes());
    out.extend((rows.len() as u32).to_be_bytes());
    for row in rows {
        if out.len() + row.key.len() + row.value.len() + 128 > MAX_FRAME {
            return response(UNAVAILABLE, 0, &[]);
        }
        out.extend(row.mod_revision.to_be_bytes());
        for field in [row.key.as_bytes(), &row.value] {
            out.extend((field.len() as u32).to_be_bytes());
            out.extend(field);
        }
    }
    out
}

fn field<'a>(buf: &mut &'a [u8]) -> Result<&'a [u8], u8> {
    let len = u32::from_be_bytes(
        buf.split_off(..4)
            .ok_or(INVALID)?
            .try_into()
            .map_err(|_| INVALID)?,
    ) as usize;
    buf.split_off(..len).ok_or(INVALID)
}

fn valid(key: &str) -> bool {
    key.strip_prefix("/bootstrap/").is_some_and(|hash| {
        hash.len() == 12
            && hash
                .bytes()
                .all(|c| c.is_ascii_digit() || (b'a'..=b'f').contains(&c))
    })
}

type Reply = Result<(i64, Vec<KeyValue>), u8>;
async fn execute(db: &dyn StorageBackend, mut input: &[u8]) -> Reply {
    let op = *input.split_off_first().ok_or(INVALID)?;
    let expected = i64::from_be_bytes(
        input
            .split_off(..8)
            .ok_or(INVALID)?
            .try_into()
            .map_err(|_| INVALID)?,
    );
    let key = std::str::from_utf8(field(&mut input)?).map_err(|_| INVALID)?;
    let value = field(&mut input)?;
    if !input.is_empty() || expected < 0 || (!matches!(op, 3 | 4) && !value.is_empty()) {
        return Err(INVALID);
    }
    if op == 2 && matches!(key, "/bootstrap" | "/bootstrap/") {
        let (rev, rows) = db
            .list("/bootstrap/", "/bootstrap0", 65, expected, false)
            .await
            .map_err(|_| UNAVAILABLE)?;
        if rows.len() > 64 || rows.iter().any(|row| !valid(&row.key)) {
            return Err(UNAVAILABLE);
        }
        return Ok((rev, rows));
    }
    if !valid(key) {
        return Err(INVALID);
    }
    match op {
        1 if expected == 0 => {
            let (rev, row) = db.get(key, 0, false).await.map_err(|_| UNAVAILABLE)?;
            Ok((rev, vec![row.ok_or(MISSING)?]))
        }
        3 if expected == 0 => {
            let rev = db
                .create(key, value.to_vec(), 0)
                .await
                .map_err(|e| match e {
                    BackendError::KeyExists => EXISTS,
                    _ => UNAVAILABLE,
                })?;
            Ok((rev, vec![]))
        }
        4 | 5 if expected > 0 => {
            let (rev, _, changed) = if op == 4 {
                db.update(key, value.to_vec(), expected, 0).await
            } else {
                db.delete(key, expected).await
            }
            .map_err(|_| UNAVAILABLE)?;
            if changed {
                Ok((rev, vec![]))
            } else {
                Err(CONFLICT)
            }
        }
        6 if expected > 0 => {
            let (rev, row) = db.get(key, 0, true).await.map_err(|_| UNAVAILABLE)?;
            if row.is_none_or(|r| r.mod_revision != expected) {
                return Ok((rev, vec![]));
            }
            timeout(Duration::from_secs(25), async {
                let mut stream = db
                    .watch_with_range(rev.checked_add(1).ok_or(INVALID)?, key, "")
                    .await;
                if stream.error.is_some() {
                    return Err(UNAVAILABLE);
                }
                while let Some(batch) = stream.events.recv().await {
                    if batch
                        .events
                        .iter()
                        .any(|e| e.kv.key == key && e.kv.mod_revision > rev)
                    {
                        return Ok((batch.current_rev, vec![]));
                    }
                }
                Err(UNAVAILABLE)
            })
            .await
            .unwrap_or(Err(UNCHANGED))
        }
        _ => Err(INVALID),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ha::cluster::{parse_quasar_dsn, QuasarBackend};

    async fn open(dir: &std::path::Path) -> Arc<dyn StorageBackend> {
        let dsn = format!(
            "quasar://{}?node-id=bootstrap-test&sync=false",
            dir.join("db").display()
        );
        let db: Arc<dyn StorageBackend> = Arc::new(
            QuasarBackend::open(parse_quasar_dsn(&dsn).unwrap())
                .await
                .unwrap(),
        );
        db.start().await.unwrap();
        db
    }

    #[tokio::test]
    async fn bootstrap_is_scoped_and_requires_private_directory() {
        let dir = tempfile::tempdir().unwrap();
        let db = open(dir.path()).await;
        let socket = dir.path().join("boot.sock");
        fs::set_permissions(dir.path(), fs::Permissions::from_mode(0o755)).unwrap();
        assert!(
            Server::bind(socket.clone(), "test".into(), db.clone(), None)
                .await
                .is_err()
        );
        fs::set_permissions(dir.path(), fs::Permissions::from_mode(0o700)).unwrap();
        let forwarded = dir.path().join("vsock.sock_3692");
        assert!(
            Server::bind(forwarded.clone(), "test".into(), db.clone(), None)
                .await
                .is_err()
        );
        assert!(Server::bind(
            forwarded.clone(),
            "test".into(),
            db.clone(),
            Some(dir.path())
        )
        .await
        .is_err());
        assert!(!forwarded.exists());
        let server = Server::bind(socket.clone(), "test".into(), db.clone(), None)
            .await
            .unwrap();
        assert_eq!(fs::metadata(&socket).unwrap().mode() & 0o777, 0o600);
        assert!(
            Server::bind(socket.clone(), "test".into(), db.clone(), None)
                .await
                .is_err()
        );
        for key in [
            "/registry/pods",
            "/bootstrap/",
            "/bootstrap/0123456789ag",
            "/bootstrap/../registry",
        ] {
            let mut req = vec![3];
            req.extend(0_i64.to_be_bytes());
            req.extend((key.len() as u32).to_be_bytes());
            req.extend(key.as_bytes());
            req.extend(0_u32.to_be_bytes());
            assert_eq!(execute(db.as_ref(), &req).await.unwrap_err(), INVALID);
        }
        assert_eq!(execute(db.as_ref(), &[1, 0]).await.unwrap_err(), INVALID);
        drop(server);
        assert!(!socket.exists());
        db.stop().await;
    }

    #[cfg(target_os = "linux")]
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    #[ignore = "requires a K3S_SOURCE checkout containing the native bootstrap client"]
    async fn k3s_go_interop() {
        use rcgen::{BasicConstraints, CertificateParams, IsCa, KeyPair};
        let dir = tempfile::tempdir().unwrap();
        fs::set_permissions(dir.path(), fs::Permissions::from_mode(0o700)).unwrap();
        let db = open(dir.path()).await;
        let path = dir.path().join("boot.sock");
        let mut params = CertificateParams::new(Vec::<String>::new()).unwrap();
        params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        let signer = KeyPair::generate().unwrap();
        let ca = params.self_signed(&signer).unwrap();
        let issue = |name: &str| {
            let path = dir.path().join(name);
            fs::create_dir(&path).unwrap();
            fs::set_permissions(&path, fs::Permissions::from_mode(0o700)).unwrap();
            let key = KeyPair::generate().unwrap();
            let cert = CertificateParams::new(vec![name.to_owned()])
                .unwrap()
                .signed_by(&key, &ca, &signer)
                .unwrap();
            for (file, data) in [
                ("ca.crt", ca.pem()),
                ("tls.crt", cert.pem()),
                ("tls.key", key.serialize_pem()),
            ] {
                fs::write(path.join(file), data).unwrap();
                fs::set_permissions(path.join(file), fs::Permissions::from_mode(0o600)).unwrap();
            }
            path
        };
        let server = issue("k3s-bootstrap.hanzo.internal");
        let client = issue("k3s-client.hanzo.internal");
        let _server = Server::bind(
            path.clone(),
            "bootstrap-test".into(),
            db.clone(),
            Some(&server),
        )
        .await
        .unwrap();
        let mut plain = UnixStream::connect(&path).await.unwrap();
        write(&mut plain, &encode_zap_node_id_handshake("k3s-bootstrap"))
            .await
            .unwrap();
        assert!(timeout(Duration::from_secs(3), read(&mut plain, 256))
            .await
            .unwrap()
            .is_err());
        let status = tokio::process::Command::new("go")
            .current_dir(std::env::var("K3S_SOURCE").unwrap())
            .env("K3S_BOOTSTRAP_ZAP_TEST_SOCKET", path)
            .env("K3S_BOOTSTRAP_ZAP_TLS_DIR", client)
            .args([
                "test",
                "-count=1",
                "-timeout=45s",
                "./pkg/cluster/bootstrapzap",
                "-run",
                "^TestRustInterop$",
                "-v",
            ])
            .status()
            .await
            .unwrap();
        db.stop().await;
        assert!(status.success());
    }

    #[tokio::test]
    async fn tls_acceptor_enforces_pure_pq_mlkem1024_mldsa_and_rejects_hybrid() {
        use crate::ha::quasar_zap::{
            build_pure_pq_client_connector, tests::generate_ephemeral_pure_pq_pki,
            QuasarZapTlsConfig,
        };
        use rustls::crypto::{aws_lc_rs, CryptoProvider};
        use rustls_pki_types::{pem::PemObject, CertificateDer, PrivateKeyDer, ServerName};
        use tokio::net::TcpListener;
        use tokio_rustls::TlsConnector;

        let dir = tempfile::tempdir().unwrap();
        let tls_dir = dir.path().join("tls");
        fs::create_dir(&tls_dir).unwrap();
        fs::set_permissions(&tls_dir, fs::Permissions::from_mode(0o700)).unwrap();

        let pki = generate_ephemeral_pure_pq_pki("bootstrap");
        for (file, pem) in [
            ("ca.crt", &pki.ca_cert_pem),
            ("tls.crt", &pki.server_cert_pem),
            ("tls.key", &pki.server_key_pem),
        ] {
            let p = tls_dir.join(file);
            fs::write(&p, pem).unwrap();
            let mode = if file == "tls.key" { 0o600 } else { 0o644 };
            fs::set_permissions(&p, fs::Permissions::from_mode(mode)).unwrap();
        }

        let acceptor = tls_acceptor(&tls_dir).unwrap();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            loop {
                let Ok((tcp, _)) = listener.accept().await else {
                    return;
                };
                let acceptor = acceptor.clone();
                tokio::spawn(async move {
                    if let Ok(mut tls) = acceptor.accept(tcp).await {
                        let _ = tls.write_all(b"ok").await;
                        let _ = tls.shutdown().await;
                    }
                });
            }
        });

        // Hybrid X25519MLKEM768 client must be rejected fail-closed.
        let hybrid_provider = Arc::new(CryptoProvider {
            kx_groups: vec![aws_lc_rs::kx_group::X25519MLKEM768],
            ..aws_lc_rs::default_provider()
        });
        let ca_certs: Vec<_> = CertificateDer::pem_slice_iter(pki.ca_cert_pem.as_bytes())
            .collect::<Result<_, _>>()
            .unwrap();
        let mut roots = rustls::RootCertStore::empty();
        roots.add_parsable_certificates(ca_certs);
        let cli_certs: Vec<_> = CertificateDer::pem_slice_iter(pki.client_cert_pem.as_bytes())
            .collect::<Result<_, _>>()
            .unwrap();
        let cli_key = PrivateKeyDer::from_pem_slice(pki.client_key_pem.as_bytes()).unwrap();
        let hybrid_cfg = rustls::ClientConfig::builder_with_provider(hybrid_provider)
            .with_protocol_versions(&[&rustls::version::TLS13])
            .unwrap()
            .with_root_certificates(roots)
            .with_client_auth_cert(cli_certs, cli_key)
            .unwrap();
        let hybrid_tcp = tokio::net::TcpStream::connect(addr).await.unwrap();
        let hybrid_res = TlsConnector::from(Arc::new(hybrid_cfg))
            .connect(ServerName::try_from("localhost").unwrap(), hybrid_tcp)
            .await;
        let hybrid_rejected = match hybrid_res {
            Err(_) => true,
            Ok(mut tls) => {
                let mut buf = Vec::new();
                tls.read_to_end(&mut buf).await.is_err() || buf.is_empty()
            }
        };
        assert!(
            hybrid_rejected,
            "hybrid X25519MLKEM768 client must be refused by Pure-PQ bootstrap_zap"
        );

        // Pure-PQ MLKEM1024 + ML-DSA-65 client succeeds.
        let cli_tls = QuasarZapTlsConfig {
            enabled: true,
            require_client_cert: true,
            cert_pem: Some(pki.client_cert_pem),
            key_pem: Some(pki.client_key_pem),
            ca_pem: Some(pki.ca_cert_pem),
            ..Default::default()
        };
        let pq_conn = build_pure_pq_client_connector(&cli_tls).unwrap();
        let pq_tcp = tokio::net::TcpStream::connect(addr).await.unwrap();
        let mut tls = pq_conn
            .connect(ServerName::try_from("localhost").unwrap(), pq_tcp)
            .await
            .unwrap();
        let mut out = Vec::new();
        tls.read_to_end(&mut out).await.unwrap();
        assert_eq!(out, b"ok");

        // Classical P-256 server key must be refused fail-closed at bind time.
        let p256_dir = dir.path().join("tls-p256");
        fs::create_dir(&p256_dir).unwrap();
        fs::set_permissions(&p256_dir, fs::Permissions::from_mode(0o700)).unwrap();
        let mut ca_params = rcgen::CertificateParams::new(Vec::<String>::new()).unwrap();
        ca_params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
        let ca_key = rcgen::KeyPair::generate().unwrap();
        let ca_cert = ca_params.self_signed(&ca_key).unwrap();
        let srv_key = rcgen::KeyPair::generate().unwrap();
        let srv_cert = rcgen::CertificateParams::new(vec!["localhost".to_string()])
            .unwrap()
            .signed_by(&srv_key, &ca_cert, &ca_key)
            .unwrap();
        for (file, pem, mode) in [
            ("ca.crt", ca_cert.pem(), 0o644),
            ("tls.crt", srv_cert.pem(), 0o644),
            ("tls.key", srv_key.serialize_pem(), 0o600),
        ] {
            let p = p256_dir.join(file);
            fs::write(&p, pem).unwrap();
            fs::set_permissions(&p, fs::Permissions::from_mode(mode)).unwrap();
        }
        assert!(
            tls_acceptor(&p256_dir).is_err(),
            "classical P-256 server cert/key must be refused by Pure-PQ bootstrap_zap"
        );
    }
}
