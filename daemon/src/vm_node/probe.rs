// Copyright (C) 2026, Hanzo AI, Inc. All rights reserved.
// SPDX-License-Identifier: BSD-3-Clause-Eco

//! Whether the VM's API server answers `/readyz`. The question is "is something answering
//! there", for a status field: the request carries no credential, so the certificate is not
//! checked and nothing here is trusted with an answer other than yes or no.

use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::CryptoProvider;
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{DigitallySignedStruct, SignatureScheme};
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

const LIMIT: Duration = Duration::from_secs(3);

#[derive(Debug)]
struct Anyone(Arc<CryptoProvider>);

impl ServerCertVerifier for Anyone {
    fn verify_server_cert(
        &self,
        _: &CertificateDer<'_>,
        _: &[CertificateDer<'_>],
        _: &ServerName<'_>,
        _: &[u8],
        _: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        _: &[u8],
        _: &CertificateDer<'_>,
        _: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        Ok(HandshakeSignatureValid::assertion())
    }

    fn verify_tls13_signature(
        &self,
        _: &[u8],
        _: &CertificateDer<'_>,
        _: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        Ok(HandshakeSignatureValid::assertion())
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.0.signature_verification_algorithms.supported_schemes()
    }
}

/// Post-quantum TLS 1.3 provider for guest k3s `/readyz` probes: prefers
/// Pure-PQ `MLKEM1024` first and accepts NIST-approved PQ hybrid
/// `X25519MLKEM768` (used by k3s Go apiserver), refusing classical curves and TLS <=1.2.
fn pq_provider() -> Arc<CryptoProvider> {
    use rustls::crypto::aws_lc_rs;
    Arc::new(CryptoProvider {
        cipher_suites: vec![
            aws_lc_rs::cipher_suite::TLS13_AES_256_GCM_SHA384,
            aws_lc_rs::cipher_suite::TLS13_AES_128_GCM_SHA256,
            aws_lc_rs::cipher_suite::TLS13_CHACHA20_POLY1305_SHA256,
        ],
        kx_groups: vec![
            aws_lc_rs::kx_group::MLKEM1024,
            aws_lc_rs::kx_group::X25519MLKEM768,
        ],
        ..aws_lc_rs::default_provider()
    })
}

async fn ask(addr: SocketAddr) -> Option<bool> {
    let provider = pq_provider();
    let config = rustls::ClientConfig::builder_with_provider(Arc::clone(&provider))
        .with_protocol_versions(&[&rustls::version::TLS13])
        .ok()?
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(Anyone(provider)))
        .with_no_client_auth();
    let tcp = tokio::net::TcpStream::connect(addr).await.ok()?;
    let mut tls = tokio_rustls::TlsConnector::from(Arc::new(config))
        .connect(ServerName::IpAddress(addr.ip().into()), tcp)
        .await
        .ok()?;
    tls.write_all(
        format!(
            "GET /readyz HTTP/1.1\r\nHost: {}\r\nConnection: close\r\n\r\n",
            addr.ip()
        )
        .as_bytes(),
    )
    .await
    .ok()?;
    let mut line = [0u8; 12];
    tls.read_exact(&mut line).await.ok()?;
    Some(&line == b"HTTP/1.1 200")
}

/// True when `https://addr/readyz` answers 200.
pub async fn ready(addr: SocketAddr) -> bool {
    tokio::time::timeout(LIMIT, ask(addr))
        .await
        .ok()
        .flatten()
        .unwrap_or(false)
}

#[cfg(test)]
mod tests {
    use super::*;
    use rustls::pki_types::PrivateKeyDer;
    use tokio::net::TcpListener;

    /// A TLS server with a certificate nobody trusts that answers every request with `status`.
    async fn serve_with_provider(status: &'static str, provider: Arc<CryptoProvider>) -> SocketAddr {
        let key = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
        let config = rustls::ServerConfig::builder_with_provider(provider)
            .with_protocol_versions(&[&rustls::version::TLS13])
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(
                vec![key.cert.der().clone()],
                PrivateKeyDer::try_from(key.key_pair.serialize_der()).unwrap(),
            )
            .unwrap();
        let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(config));
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            loop {
                let Ok((tcp, _)) = listener.accept().await else {
                    return;
                };
                let acceptor = acceptor.clone();
                tokio::spawn(async move {
                    let Ok(mut tls) = acceptor.accept(tcp).await else {
                        return;
                    };
                    let mut req = [0u8; 256];
                    let n = tls.read(&mut req).await.unwrap_or(0);
                    assert!(req[..n].starts_with(b"GET /readyz HTTP/1.1\r\n"));
                    let _ = tls.write_all(format!("HTTP/1.1 {status}\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok").as_bytes()).await;
                    let _ = tls.shutdown().await;
                });
            }
        });
        addr
    }

    async fn serve(status: &'static str) -> SocketAddr {
        serve_with_provider(status, pq_provider()).await
    }

    #[tokio::test]
    async fn an_api_server_that_answers_ready_is_ready() {
        assert!(ready(serve("200 OK").await).await);
        // Classical-only TLS server without PQ key exchange must be rejected fail-closed.
        let classical_provider = Arc::new(CryptoProvider {
            kx_groups: vec![rustls::crypto::aws_lc_rs::kx_group::X25519],
            ..rustls::crypto::aws_lc_rs::default_provider()
        });
        let classical = serve_with_provider("200 OK", classical_provider).await;
        assert!(!ready(classical).await);
    }

    #[tokio::test]
    async fn one_that_is_not_ready_or_not_there_is_not() {
        assert!(!ready(serve("503 Service Unavailable").await).await);
        let closed = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = closed.local_addr().unwrap();
        drop(closed);
        assert!(!ready(addr).await);
        // A listener that is not TLS is not an API server either; it must not hold the probe past its limit.
        let plain = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = plain.local_addr().unwrap();
        tokio::spawn(async move {
            let (mut s, _) = plain.accept().await.unwrap();
            let _ = s.write_all(b"HTTP/1.1 200 OK\r\n\r\n").await;
            tokio::time::sleep(Duration::from_secs(10)).await;
        });
        let t = std::time::Instant::now();
        assert!(!ready(addr).await);
        assert!(t.elapsed() < Duration::from_secs(5));
    }
}
