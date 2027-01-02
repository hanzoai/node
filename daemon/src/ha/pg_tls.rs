// Copyright (C) 2026, Hanzo AI, Inc. All rights reserved.
// SPDX-License-Identifier: BSD-3-Clause-Eco

//! The one Postgres client of hanzod, for the hook sessions and the writer probe.
//!
//! TLS 1.3 with ML-KEM-1024 as the only key exchange group and ML-DSA as the only
//! server signature, over the pure-PQ provider the Quasar ZAP transport uses. The
//! server is verified against the CA the conninfo names in `sslrootcert`, a path a
//! KMS render writes, and against the host the conninfo dials: `sslmode=verify-full`.
//! A conninfo that asks for anything less, or a server that cannot meet it, gets no
//! session. tokio-postgres knows neither `verify-full` nor `sslrootcert`, so both are
//! taken out of the conninfo here and enforced by this connector.
//!
//! No session is either a server that is down or a client and server that cannot
//! trust each other. [`Refusal`] tells them apart: an expired certificate or a
//! rotated CA says nothing about whether the server is up, so it must never be
//! read as the server being gone.

use crate::ha::quasar_zap::{build_pure_pq_client_connector, QuasarZapTlsConfig};
use rustls_pki_types::ServerName;
use std::future::Future;
use std::io;
use std::path::PathBuf;
use std::pin::Pin;
use std::task::{Context, Poll};
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio_postgres::config::{Host, SslMode};
use tokio_postgres::tls::{ChannelBinding, MakeTlsConnect, TlsConnect, TlsStream};
use tokio_postgres::{Client, Config, Connection, Socket};

pub(crate) type Link = Connection<Socket, Stream>;

/// Why there is no session.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Refusal {
    /// The conninfo, the CA, or the TLS the server offers is wrong. Another try
    /// changes nothing, and it is no evidence about the server.
    Misconfigured(String),
    /// The server did not answer, or the connection broke.
    Down(String),
}

impl std::fmt::Display for Refusal {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Refusal::Misconfigured(m) | Refusal::Down(m) => f.write_str(m),
        }
    }
}

/// Bounds backend query execution on PostgreSQL's side via startup `options` so
/// disconnecting a timed-out client never leaves orphaned backends running.
fn apply_statement_timeout(config: &mut Config, statement_timeout: Option<Duration>) {
    let Some(limit) = statement_timeout else {
        return;
    };
    let ms = limit.as_millis().clamp(1, i32::MAX as u128);
    let opt = format!("-c statement_timeout={ms}");
    let merged = match config.get_options().map(str::trim).filter(|s| !s.is_empty()) {
        Some(existing) => format!("{existing} {opt}"),
        None => opt,
    };
    config.options(merged);
}

/// Open a session to the server `conninfo` names, or say why there is none.
pub(crate) async fn connect(conninfo: &str, timeout: Duration) -> Result<(Client, Link), Refusal> {
    connect_with_statement_timeout(conninfo, timeout, None).await
}

/// Open a session with an optional server-side `statement_timeout` bound carried in the
/// PostgreSQL startup packet (`options=-c statement_timeout=<ms>`).
pub(crate) async fn connect_with_statement_timeout(
    conninfo: &str,
    timeout: Duration,
    statement_timeout: Option<Duration>,
) -> Result<(Client, Link), Refusal> {
    let bad = Refusal::Misconfigured;
    let (rest, ca) = take_tls(conninfo).map_err(bad)?;
    let mut config: Config = rest.parse().map_err(|e| bad(format!("conninfo: {e}")))?;
    if config.get_hosts().is_empty() || config.get_hosts().iter().any(|h| !matches!(h, Host::Tcp(_))) {
        return Err(bad("conninfo: host must be a TCP address; a local socket carries no TLS".into()));
    }
    config.ssl_mode(SslMode::Require).connect_timeout(timeout);
    apply_statement_timeout(&mut config, statement_timeout);
    let pem = tokio::fs::read_to_string(&ca)
        .await
        .map_err(|e| bad(format!("sslrootcert {}: {e}", ca.display())))?;
    let tls = Tls(connector(pem).map_err(bad)?);
    config.connect(tls).await.map_err(|e| {
        let why = format!("pg connect: {e}");
        if distrusts(&e) { Refusal::Misconfigured(why) } else { Refusal::Down(why) }
    })
}

/// Whether a failed connect is the TLS layer refusing to trust the peer (or the
/// peer refusing the client's TLS) rather than the peer not answering: a rustls
/// verdict on the certificate or the handshake, a name rustls cannot use, or a
/// server that answers the SSL request with "no".
fn distrusts(e: &tokio_postgres::Error) -> bool {
    let mut cause = std::error::Error::source(e);
    while let Some(c) = cause {
        let tls = c.downcast_ref::<io::Error>().and_then(|io| io.get_ref()).is_some_and(|i| i.is::<rustls::Error>());
        if tls || c.is::<rustls_pki_types::InvalidDnsNameError>() || c.to_string() == "server does not support TLS" {
            return true;
        }
        cause = c.source();
    }
    false
}

/// The one TLS client: the pure-PQ provider (ML-KEM-1024 alone, ML-DSA signatures alone) that trusts `ca_pem`.
fn connector(ca_pem: String) -> Result<tokio_rustls::TlsConnector, String> {
    build_pure_pq_client_connector(&QuasarZapTlsConfig { ca_pem: Some(ca_pem), ..Default::default() })
}

/// The `key=value` pairs of a conninfo, in order, with the quoting undone.
pub(crate) fn pairs(conninfo: &str) -> Result<Vec<(String, String)>, String> {
    let mut out = Vec::new();
    let mut s = conninfo.trim();
    if s.contains("://") {
        return Err("conninfo: want key=value pairs".into());
    }
    while !s.is_empty() {
        let (key, after) = s.split_once('=').ok_or("conninfo: want key=value pairs")?;
        let (key, after) = (key.trim(), after.trim_start());
        let (value, tail) = if let Some(quoted) = after.strip_prefix('\'') {
            let mut value = String::new();
            let mut chars = quoted.char_indices();
            let end = loop {
                match chars.next() {
                    Some((_, '\\')) => value.extend(chars.next().map(|(_, c)| c)),
                    Some((i, '\'')) => break i + 1,
                    Some((_, c)) => value.push(c),
                    None => return Err("conninfo: unterminated quote".into()),
                }
            };
            (value, &quoted[end..])
        } else {
            let end = after.find(char::is_whitespace).unwrap_or(after.len());
            (after[..end].to_string(), &after[end..])
        };
        s = tail.trim_start();
        out.push((key.to_string(), value));
    }
    Ok(out)
}

/// The conninfo these pairs make: every value quoted, so no value can carry a key.
pub(crate) fn conninfo_of(pairs: &[(String, String)]) -> String {
    let quoted = |(k, v): &(String, String)| format!("{k}='{}'", v.replace('\\', "\\\\").replace('\'', "\\'"));
    pairs.iter().map(quoted).collect::<Vec<_>>().join(" ")
}

/// The conninfo without `sslmode` and `sslrootcert`, and the CA path. `sslmode` must be
/// `verify-full` and `sslrootcert` must be present.
fn take_tls(conninfo: &str) -> Result<(String, PathBuf), String> {
    let (mut mode, mut root) = (None, None);
    let mut rest = Vec::new();
    for (key, value) in pairs(conninfo)? {
        match key.as_str() {
            "sslmode" => mode = Some(value),
            "sslrootcert" => root = Some(value),
            _ => rest.push((key, value)),
        }
    }
    if mode.as_deref() != Some("verify-full") {
        return Err(format!("conninfo: sslmode must be verify-full, not {:?}", mode.unwrap_or_default()));
    }
    let root = root.filter(|v| !v.is_empty()).ok_or("conninfo: sslrootcert is required")?;
    Ok((conninfo_of(&rest), PathBuf::from(root)))
}

struct Tls(tokio_rustls::TlsConnector);

struct Dial {
    connector: tokio_rustls::TlsConnector,
    name: ServerName<'static>,
}

pub(crate) struct Stream(tokio_rustls::client::TlsStream<Socket>);

impl MakeTlsConnect<Socket> for Tls {
    type Stream = Stream;
    type TlsConnect = Dial;
    type Error = rustls_pki_types::InvalidDnsNameError;

    fn make_tls_connect(&mut self, domain: &str) -> Result<Dial, Self::Error> {
        Ok(Dial { connector: self.0.clone(), name: ServerName::try_from(domain.to_owned())? })
    }
}

impl TlsConnect<Socket> for Dial {
    type Stream = Stream;
    type Error = io::Error;
    type Future = Pin<Box<dyn Future<Output = io::Result<Stream>> + Send>>;

    fn connect(self, socket: Socket) -> Self::Future {
        Box::pin(async move { Ok(Stream(self.connector.connect(self.name, socket).await?)) })
    }
}

impl TlsStream for Stream {
    fn channel_binding(&self) -> ChannelBinding {
        ChannelBinding::none()
    }
}

impl AsyncRead for Stream {
    fn poll_read(mut self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &mut ReadBuf<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.0).poll_read(cx, buf)
    }
}

impl AsyncWrite for Stream {
    fn poll_write(mut self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &[u8]) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.0).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.0).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.0).poll_shutdown(cx)
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::ha::quasar_zap::tests::{generate_ephemeral_pure_pq_pki, EphemeralPurePqPki};
    use crate::ha::quasar_zap::build_pure_pq_server_acceptor;
    use rustls::crypto::CryptoProvider;
    use rustls::{NamedGroup, ServerConfig};
    use rustls_pki_types::pem::PemObject;
    use rustls_pki_types::{CertificateDer, PrivateKeyDer};
    use std::sync::Arc;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;
    use tokio::sync::oneshot;
    use tokio_rustls::TlsAcceptor;

    pub(crate) fn acceptor(pki: &EphemeralPurePqPki) -> TlsAcceptor {
        build_pure_pq_server_acceptor(&QuasarZapTlsConfig {
            enabled: true,
            require_client_cert: false,
            cert_pem: Some(pki.server_cert_pem.clone()),
            key_pem: Some(pki.server_key_pem.clone()),
            ..Default::default()
        })
        .unwrap()
    }

    /// A server that offers only the hybrid X25519MLKEM768 group.
    fn hybrid_acceptor(pki: &EphemeralPurePqPki) -> TlsAcceptor {
        let provider = Arc::new(CryptoProvider {
            kx_groups: vec![rustls::crypto::aws_lc_rs::kx_group::X25519MLKEM768],
            ..rustls::crypto::aws_lc_rs::default_provider()
        });
        let certs = CertificateDer::pem_slice_iter(pki.server_cert_pem.as_bytes()).collect::<Result<Vec<_>, _>>().unwrap();
        let key = PrivateKeyDer::from_pem_slice(pki.server_key_pem.as_bytes()).unwrap();
        let config = ServerConfig::builder_with_provider(provider)
            .with_protocol_versions(&[&rustls::version::TLS13])
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(certs, key)
            .unwrap();
        TlsAcceptor::from(Arc::new(config))
    }

    pub(crate) struct Served {
        pub(crate) port: u16,
        /// The key exchange group the handshake settled on, or why it failed.
        pub(crate) group: oneshot::Receiver<Result<NamedGroup, String>>,
        /// Fires when the client closes the session.
        pub(crate) closed: oneshot::Receiver<()>,
    }

    /// A Postgres server that wants TLS (`Some`) or refuses it (`None`). After the handshake it
    /// completes the startup and then never answers.
    pub(crate) async fn serve(tls: Option<TlsAcceptor>) -> Served {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let (group, group_rx) = oneshot::channel();
        let (closed, closed_rx) = oneshot::channel();
        tokio::spawn(async move {
            let (mut s, _) = listener.accept().await.unwrap();
            let mut ssl_request = [0u8; 8];
            s.read_exact(&mut ssl_request).await.unwrap();
            let Some(acceptor) = tls else {
                s.write_all(b"N").await.unwrap();
                return;
            };
            s.write_all(b"S").await.unwrap();
            let mut s = match acceptor.accept(s).await {
                Ok(s) => s,
                Err(e) => {
                    let _ = group.send(Err(e.to_string()));
                    return;
                }
            };
            let _ = group.send(Ok(s.get_ref().1.negotiated_key_exchange_group().unwrap().name()));
            let len = s.read_i32().await.unwrap();
            let mut startup = vec![0u8; len as usize - 4];
            s.read_exact(&mut startup).await.unwrap();
            // AuthenticationOk, then ReadyForQuery.
            s.write_all(b"R\0\0\0\x08\0\0\0\0Z\0\0\0\x05I").await.unwrap();
            let mut buf = [0u8; 256];
            while s.read(&mut buf).await.unwrap_or(0) > 0 {}
            let _ = closed.send(());
        });
        Served { port, group: group_rx, closed: closed_rx }
    }

    /// The conninfo that dials `host` on `port` and trusts the CA of `pki`, kept in `dir`.
    pub(crate) fn conninfo(dir: &std::path::Path, pki: &EphemeralPurePqPki, host: &str, port: u16) -> String {
        let ca = dir.join("ca.pem");
        std::fs::write(&ca, &pki.ca_cert_pem).unwrap();
        format!(
            "host={host} port={port} user=probe dbname=postgres sslmode=verify-full sslrootcert={}",
            ca.display()
        )
    }

    const WAIT: Duration = Duration::from_secs(5);

    #[tokio::test]
    async fn the_client_offers_ml_kem_1024_and_nothing_else() {
        let pki = generate_ephemeral_pure_pq_pki("pg");
        let connector = connector(pki.ca_cert_pem).unwrap();
        let provider = connector.config().crypto_provider();
        let groups: Vec<NamedGroup> = provider.kx_groups.iter().map(|g| g.name()).collect();
        assert_eq!(groups, vec![NamedGroup::MLKEM1024]);
        assert!(provider.cipher_suites.iter().all(|s| s.version() == &rustls::version::TLS13));
    }

    #[tokio::test]
    async fn a_trusted_server_is_reached_over_ml_kem_1024_and_dialled_by_name() {
        let dir = tempfile::tempdir().unwrap();
        let pki = generate_ephemeral_pure_pq_pki("pg");
        for host in ["host=127.0.0.1", "host=localhost hostaddr=127.0.0.1"] {
            let served = serve(Some(acceptor(&pki))).await;
            let ci = conninfo(dir.path(), &pki, "127.0.0.1", served.port).replace("host=127.0.0.1", host);
            let (_client, _link) = connect(&ci, WAIT).await.expect("a server the CA vouches for");
            assert_eq!(served.group.await.unwrap(), Ok(NamedGroup::MLKEM1024));
        }
    }

    #[tokio::test]
    async fn verify_full_refuses_a_server_the_ca_did_not_issue_and_a_name_it_does_not_hold() {
        let dir = tempfile::tempdir().unwrap();
        let ours = generate_ephemeral_pure_pq_pki("pg");
        let theirs = generate_ephemeral_pure_pq_pki("untrusted");

        let served = serve(Some(acceptor(&theirs))).await;
        let ci = conninfo(dir.path(), &ours, "127.0.0.1", served.port);
        let err = connect(&ci, WAIT).await.err().expect("an untrusted server is refused");
        assert!(err.to_string().contains("pg connect"), "{err}");
        assert!(served.group.await.unwrap().is_err(), "the client aborts the handshake");

        let served = serve(Some(acceptor(&ours))).await;
        let ci = conninfo(dir.path(), &ours, "wrong.example", served.port) + " hostaddr=127.0.0.1";
        assert!(connect(&ci, WAIT).await.is_err(), "the certificate holds no such name");
    }

    #[tokio::test]
    async fn a_server_without_ml_kem_1024_gets_no_session() {
        let dir = tempfile::tempdir().unwrap();
        let pki = generate_ephemeral_pure_pq_pki("pg");
        let served = serve(Some(hybrid_acceptor(&pki))).await;
        let ci = conninfo(dir.path(), &pki, "127.0.0.1", served.port);
        assert!(connect(&ci, WAIT).await.is_err());
        assert!(served.group.await.unwrap().is_err());

        let served = serve(None).await;
        let ci = conninfo(dir.path(), &pki, "127.0.0.1", served.port);
        assert!(connect(&ci, WAIT).await.is_err(), "a server that refuses TLS is not downgraded to");
    }

    /// A server that takes the connection and drops it after `say` (what a server
    /// that is going down does mid-handshake).
    async fn hang_up_after(say: &'static [u8]) -> u16 {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        tokio::spawn(async move {
            let (mut s, _) = listener.accept().await.unwrap();
            if !say.is_empty() {
                let mut ssl_request = [0u8; 8];
                s.read_exact(&mut ssl_request).await.unwrap();
                s.write_all(say).await.unwrap();
            }
        });
        port
    }

    #[tokio::test]
    async fn a_failure_to_trust_is_misconfigured_and_a_failure_to_answer_is_down() {
        let dir = tempfile::tempdir().unwrap();
        let ours = generate_ephemeral_pure_pq_pki("pg");
        let theirs = generate_ephemeral_pure_pq_pki("untrusted");
        let free = TcpListener::bind("127.0.0.1:0").await.unwrap().local_addr().unwrap().port();
        let nothing = format!("host=127.0.0.1 port={free} user=probe sslmode=verify-full sslrootcert={}/absent.pem", dir.path().display());

        let mut cases: Vec<(&str, String, bool)> = Vec::new();
        let served = serve(Some(acceptor(&theirs))).await;
        cases.push(("a certificate the CA did not issue", conninfo(dir.path(), &ours, "127.0.0.1", served.port), true));
        let served = serve(Some(acceptor(&ours))).await;
        cases.push((
            "a name the certificate does not hold",
            conninfo(dir.path(), &ours, "wrong.example", served.port) + " hostaddr=127.0.0.1",
            true,
        ));
        let served = serve(Some(hybrid_acceptor(&ours))).await;
        cases.push(("a server without ML-KEM-1024", conninfo(dir.path(), &ours, "127.0.0.1", served.port), true));
        let served = serve(None).await;
        cases.push(("a server that refuses TLS", conninfo(dir.path(), &ours, "127.0.0.1", served.port), true));
        cases.push(("a CA file that is not there", nothing, true));
        cases.push(("a conninfo that asks for less", "host=127.0.0.1 sslmode=require sslrootcert=/x".into(), true));
        cases.push(("a local socket", "host=/run/postgresql sslmode=verify-full sslrootcert=/x".into(), true));
        cases.push(("a name no certificate can hold", "host=not_a_name! sslmode=verify-full sslrootcert=/x".into(), true));
        cases.push(("a port nobody listens on", conninfo(dir.path(), &ours, "127.0.0.1", free), false));
        let port = hang_up_after(b"").await;
        cases.push(("a server that hangs up at once", conninfo(dir.path(), &ours, "127.0.0.1", port), false));
        let port = hang_up_after(b"S").await;
        cases.push(("a server that hangs up mid-handshake", conninfo(dir.path(), &ours, "127.0.0.1", port), false));

        for (what, ci, misconfigured) in cases {
            let refusal = connect(&ci, WAIT).await.err().unwrap_or_else(|| panic!("{what}: a session"));
            assert_eq!(matches!(refusal, Refusal::Misconfigured(_)), misconfigured, "{what}: {refusal:?}");
        }
    }

    #[tokio::test]
    async fn a_conninfo_that_asks_for_less_than_verify_full_is_refused_before_any_dial() {
        let ca = "sslrootcert=/run/hanzo/pg-ca.crt";
        for ci in [
            format!("host=127.0.0.1 {ca}"),
            format!("host=127.0.0.1 sslmode=require {ca}"),
            format!("host=127.0.0.1 sslmode=disable {ca}"),
            "host=127.0.0.1 sslmode=verify-full".to_string(),
            format!("postgres://probe@127.0.0.1/postgres?sslmode=verify-full&{ca}"),
            format!("host=/run/postgresql sslmode=verify-full {ca}"),
            format!("sslmode=verify-full {ca}"),
        ] {
            assert!(connect(&ci, WAIT).await.is_err(), "{ci}");
        }
    }

    #[test]
    fn the_tls_keys_leave_the_conninfo_and_the_rest_arrives_whole() {
        let (rest, ca) = take_tls(
            r"host=db user = 'a b' sslmode=verify-full options='-c x=1 -c y=\'q\'' sslrootcert='/run/hanzo/ca dir/ca.pem' dbname=postgres",
        )
        .unwrap();
        assert_eq!(rest, r"host='db' user='a b' options='-c x=1 -c y=\'q\'' dbname='postgres'");
        assert_eq!(ca, PathBuf::from("/run/hanzo/ca dir/ca.pem"));
        assert!(rest.parse::<Config>().is_ok());
        assert!(take_tls("host=db sslmode=verify-full sslrootcert='/x").is_err());
    }

    #[test]
    fn statement_timeout_is_bounded_and_preserves_existing_options() {
        let mut bare: Config = "host=127.0.0.1 user=probe".parse().unwrap();
        apply_statement_timeout(&mut bare, None);
        assert_eq!(bare.get_options(), None);

        // Zero milliseconds in Postgres means unlimited timeout; clamp up to 1ms.
        apply_statement_timeout(&mut bare, Some(Duration::ZERO));
        assert_eq!(bare.get_options(), Some("-c statement_timeout=1"));

        apply_statement_timeout(&mut bare, Some(Duration::from_millis(5000)));
        assert_eq!(bare.get_options(), Some("-c statement_timeout=1 -c statement_timeout=5000"));

        let mut fresh: Config = "host=127.0.0.1 user=probe".parse().unwrap();
        apply_statement_timeout(&mut fresh, Some(Duration::from_millis(5000)));
        assert_eq!(fresh.get_options(), Some("-c statement_timeout=5000"));

        let mut custom: Config = "host=127.0.0.1 options='-c lock_timeout=1000'".parse().unwrap();
        apply_statement_timeout(&mut custom, Some(Duration::from_micros(100)));
        assert_eq!(custom.get_options(), Some("-c lock_timeout=1000 -c statement_timeout=1"));
    }
}
