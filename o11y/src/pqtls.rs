// Copyright (C) 2025-2026, Hanzo AI, Inc. All rights reserved.
// SPDX-License-Identifier: BSD-3-Clause

//! Fail-closed Pure-PQ TLS 1.3 mTLS client connector (`ML-KEM-1024` + FIPS 204 `ML-DSA-65/87`).
//!
//! Zero classical key exchange, zero P-256/RSA/Ed25519 leaf certificates, and zero
//! silent plaintext fallback.

use rustls::crypto::{CryptoProvider, WebPkiSupportedAlgorithms};
use rustls::{ClientConfig, ClientConnection, NamedGroup, ProtocolVersion, RootCertStore, SignatureScheme};
use rustls_pki_types::pem::PemObject;
use rustls_pki_types::{CertificateDer, PrivateKeyDer, ServerName};
use std::path::{Path, PathBuf};
use std::sync::{Arc, OnceLock};
use tokio_rustls::TlsConnector;

pub const DEFAULT_PQ_SERVER_NAME: &str = "hanzo-pq-zap.internal";

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PurePqTlsConfig {
    pub ca_path: PathBuf,
    pub cert_path: PathBuf,
    pub key_path: PathBuf,
    pub server_name: String,
}

impl PurePqTlsConfig {
    /// Resolves Pure-PQ mTLS certificate paths from explicit directories, standard
    /// Hanzo PQ ZAP env vars, or the default local-prod bundle (`~/local-prod/pq-zap-tls`).
    pub fn discover(
        ca_override: Option<&Path>,
        cert_override: Option<&Path>,
        key_override: Option<&Path>,
        server_name_override: Option<&str>,
        home_dir: Option<&Path>,
    ) -> Option<Self> {
        let server_name = server_name_override
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_owned)
            .or_else(|| env_non_empty("HANZO_ZAP_TLS_SERVER_NAME"))
            .unwrap_or_else(|| DEFAULT_PQ_SERVER_NAME.to_string());

        let env_dir = env_non_empty("HANZO_PQ_TLS_DIR").map(PathBuf::from);
        let default_dir = home_dir.map(|h| h.join("local-prod").join("pq-zap-tls"));

        let ca_path = ca_override
            .map(Path::to_path_buf)
            .or_else(|| env_non_empty("HANZO_ZAP_TLS_CA").map(PathBuf::from))
            .or_else(|| env_non_empty("HANZO_HA_QUASAR_ZAP_TLS_CA").map(PathBuf::from))
            .or_else(|| env_dir.as_ref().map(|d| d.join("ca.crt")))
            .or_else(|| default_dir.as_ref().map(|d| d.join("ca.crt")))?;

        let cert_path = cert_override
            .map(Path::to_path_buf)
            .or_else(|| env_non_empty("HANZO_ZAP_TLS_CERT").map(PathBuf::from))
            .or_else(|| env_non_empty("HANZO_HA_QUASAR_ZAP_TLS_CERT").map(PathBuf::from))
            .or_else(|| env_dir.as_ref().map(|d| d.join("tls.crt")))
            .or_else(|| default_dir.as_ref().map(|d| d.join("tls.crt")))?;

        let key_path = key_override
            .map(Path::to_path_buf)
            .or_else(|| env_non_empty("HANZO_ZAP_TLS_KEY").map(PathBuf::from))
            .or_else(|| env_non_empty("HANZO_HA_QUASAR_ZAP_TLS_KEY").map(PathBuf::from))
            .or_else(|| env_dir.as_ref().map(|d| d.join("tls.key")))
            .or_else(|| default_dir.as_ref().map(|d| d.join("tls.key")))?;

        if ca_path.is_file() && cert_path.is_file() && key_path.is_file() {
            Some(Self {
                ca_path,
                cert_path,
                key_path,
                server_name,
            })
        } else {
            None
        }
    }
}

fn env_non_empty(k: &str) -> Option<String> {
    std::env::var(k)
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
}

/// Signature verification algorithms restricted strictly to FIPS 204 `ML-DSA-65` and `ML-DSA-87`.
pub fn pure_pq_mldsa_sig_algs() -> WebPkiSupportedAlgorithms {
    static CACHED: OnceLock<WebPkiSupportedAlgorithms> = OnceLock::new();
    *CACHED.get_or_init(|| {
        let base = rustls::crypto::aws_lc_rs::default_provider().signature_verification_algorithms;
        let pq_mapping: Vec<_> = base
            .mapping
            .iter()
            .copied()
            .filter(|(scheme, _)| {
                matches!(
                    *scheme,
                    SignatureScheme::ML_DSA_65 | SignatureScheme::ML_DSA_87
                )
            })
            .collect();
        let mut pq_all = Vec::new();
        for (_, algs) in &pq_mapping {
            for alg in *algs {
                pq_all.push(*alg);
            }
        }
        WebPkiSupportedAlgorithms {
            all: Box::leak(pq_all.into_boxed_slice()),
            mapping: Box::leak(pq_mapping.into_boxed_slice()),
        }
    })
}

/// The `aws-lc-rs` crypto provider restricted to TLS 1.3 + `ML-KEM-1024` key exchange only.
pub fn mlkem1024_provider() -> CryptoProvider {
    CryptoProvider {
        cipher_suites: vec![
            rustls::crypto::aws_lc_rs::cipher_suite::TLS13_AES_256_GCM_SHA384,
            rustls::crypto::aws_lc_rs::cipher_suite::TLS13_AES_128_GCM_SHA256,
            rustls::crypto::aws_lc_rs::cipher_suite::TLS13_CHACHA20_POLY1305_SHA256,
        ],
        kx_groups: vec![rustls::crypto::aws_lc_rs::kx_group::MLKEM1024],
        ..rustls::crypto::aws_lc_rs::default_provider()
    }
}

/// `aws-lc-rs` crypto provider restricted to TLS 1.3 + `ML-KEM-1024` + FIPS 204 `ML-DSA-65/87`.
pub fn build_pure_pq_crypto_provider() -> Arc<CryptoProvider> {
    Arc::new(CryptoProvider {
        signature_verification_algorithms: pure_pq_mldsa_sig_algs(),
        ..mlkem1024_provider()
    })
}

fn parse_certs_pem(pem_bytes: &[u8], label: &str) -> Result<Vec<CertificateDer<'static>>, String> {
    let mut out = Vec::new();
    for item in CertificateDer::pem_slice_iter(pem_bytes) {
        let cert = item.map_err(|e| format!("o11y PQ TLS: parse {label} cert: {e}"))?;
        out.push(cert);
    }
    if out.is_empty() {
        return Err(format!("o11y PQ TLS: no certificates found in {label}"));
    }
    Ok(out)
}

/// Verifies a local TLS private key uses FIPS 204 `ML-DSA-65` or `ML-DSA-87`.
pub fn verify_local_key_is_mldsa(
    provider: &CryptoProvider,
    key: &PrivateKeyDer<'_>,
    context: &str,
) -> Result<(), String> {
    let signing = provider
        .key_provider
        .load_private_key(key.clone_key())
        .map_err(|e| format!("{context}: load private key: {e}"))?;
    let pq_schemes = [
        SignatureScheme::ML_DSA_65,
        SignatureScheme::ML_DSA_87,
    ];
    if signing.choose_scheme(&pq_schemes).is_none() {
        return Err(format!(
            "{context} requires a FIPS 204 ML-DSA-65/87 private key (classical and ML-DSA-44 keys are forbidden)"
        ));
    }
    Ok(())
}

/// Builds a fail-closed Pure-PQ TLS 1.3 mTLS client connector and parsed `ServerName`.
pub fn build_pure_pq_client_connector(
    cfg: &PurePqTlsConfig,
) -> Result<(TlsConnector, ServerName<'static>), String> {
    let provider = build_pure_pq_crypto_provider();

    let ca_bytes = std::fs::read(&cfg.ca_path)
        .map_err(|e| format!("o11y PQ TLS: read CA {}: {e}", cfg.ca_path.display()))?;
    let cert_bytes = std::fs::read(&cfg.cert_path)
        .map_err(|e| format!("o11y PQ TLS: read cert {}: {e}", cfg.cert_path.display()))?;
    let key_bytes = std::fs::read(&cfg.key_path)
        .map_err(|e| format!("o11y PQ TLS: read key {}: {e}", cfg.key_path.display()))?;

    let ca_certs = parse_certs_pem(&ca_bytes, "CA")?;
    let client_certs = parse_certs_pem(&cert_bytes, "client")?;
    let client_key = PrivateKeyDer::from_pem_slice(&key_bytes)
        .map_err(|e| format!("o11y PQ TLS: parse client key: {e}"))?;

    verify_local_key_is_mldsa(&provider, &client_key, "o11y PQ TLS")?;

    let mut roots = RootCertStore::empty();
    for c in ca_certs {
        roots
            .add(c)
            .map_err(|e| format!("o11y PQ TLS: add CA cert: {e}"))?;
    }

    let server_name = ServerName::try_from(cfg.server_name.clone())
        .map_err(|e| format!("o11y PQ TLS: invalid server_name {:?}: {e}", cfg.server_name))?;

    let client_cfg = ClientConfig::builder_with_provider(Arc::clone(&provider))
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(|e| format!("o11y PQ TLS: TLS 1.3 config failed: {e}"))?
        .with_root_certificates(roots)
        .with_client_auth_cert(client_certs, client_key)
        .map_err(|e| format!("o11y PQ TLS: client cert/key rejected: {e}"))?;

    Ok((TlsConnector::from(Arc::new(client_cfg)), server_name))
}

/// Post-handshake assertion that TLS 1.3, `MLKEM1024`, and a peer certificate were negotiated.
pub fn verify_negotiated_client_tls(conn: &ClientConnection) -> Result<(), String> {
    if conn.protocol_version() != Some(ProtocolVersion::TLSv1_3) {
        return Err("o11y PQ TLS: server did not negotiate TLS 1.3".into());
    }
    let kx = conn
        .negotiated_key_exchange_group()
        .map(|g| g.name())
        .ok_or_else(|| "o11y PQ TLS: missing negotiated key exchange group".to_string())?;
    if kx != NamedGroup::MLKEM1024 {
        return Err(format!("o11y PQ TLS: forbidden key exchange group {kx:?}"));
    }
    if conn.peer_certificates().is_none_or(|c| c.is_empty()) {
        return Err("o11y PQ TLS: server presented no certificate".into());
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn provider_offers_only_mlkem1024_and_mldsa() {
        let provider = build_pure_pq_crypto_provider();
        assert_eq!(provider.kx_groups.len(), 1);
        assert_eq!(provider.kx_groups[0].name(), NamedGroup::MLKEM1024);
        assert!(!provider.signature_verification_algorithms.mapping.is_empty());
        for (scheme, _) in provider.signature_verification_algorithms.mapping {
            assert!(
                matches!(
                    *scheme,
                    SignatureScheme::ML_DSA_65 | SignatureScheme::ML_DSA_87
                ),
                "unexpected signature scheme (only ML-DSA-65/87 permitted): {scheme:?}"
            );
        }
    }
}
