// Copyright (C) 2026, Hanzo AI, Inc. All rights reserved.
// SPDX-License-Identifier: BSD-3-Clause-Eco

//! Standalone `hanzo-kv` server binary over the exact same ZapDB + Quasar
//! [`EmbeddedKvEngine`] embedded in `hanzod` — one unified KV engine across both
//! embedded (in-process `hanzod`) and standalone (dedicated cgroup/pod) deployments.

use hanzod_ffi::ha::backend::StorageBackend;
use hanzod_ffi::ha::cluster::{parse_quasar_dsn, QuasarBackend, QuasarPeerTlsConfig};
use hanzod_ffi::ha::embedded_kv::{EmbeddedKvEngine, EmbeddedKvRespHandle, EmbeddedKvZapHandle};
use hanzod_ffi::ha::quasar_zap::QuasarZapTlsConfig;
use std::path::PathBuf;
use std::sync::Arc;

fn env_non_empty(key: &str) -> Option<String> {
    std::env::var(key)
        .ok()
        .map(|v| v.trim().to_string())
        .filter(|v| !v.is_empty())
}

fn load_tls_from_env() -> Option<QuasarZapTlsConfig> {
    let dir = env_non_empty("HANZO_PQ_TLS_DIR")?;
    let base = PathBuf::from(dir);
    Some(QuasarZapTlsConfig {
        enabled: true,
        require_client_cert: env_non_empty("HANZO_KV_REQUIRE_CLIENT_CERT")
            .map(|v| !matches!(v.to_ascii_lowercase().as_str(), "0" | "false" | "no"))
            .unwrap_or(true),
        cert_path: Some(base.join("tls.crt")),
        key_path: Some(base.join("tls.key")),
        ca_path: Some(base.join("ca.crt")),
        ..Default::default()
    })
}

async fn run() -> Result<(), String> {
    let dsn = env_non_empty("HANZO_KV_DSN").unwrap_or_else(|| {
        let dir = env_non_empty("HANZO_KV_DATA_DIR").unwrap_or_else(|| "/data/kv".to_string());
        format!("quasar://{dir}")
    });
    let resp_listen = env_non_empty("HANZO_KV_RESP_LISTEN")
        .or_else(|| env_non_empty("HANZOD_EMBEDDED_KV_ADDR"))
        .unwrap_or_else(|| "0.0.0.0:6380".to_string());
    let zap_listen = env_non_empty("HANZO_KV_ZAP_LISTEN");
    let password = env_non_empty("HANZO_KV_PASSWORD");

    let mut qcfg = parse_quasar_dsn(&dsn)?;
    if let Some(tls) = load_tls_from_env() {
        qcfg.peer_tls = Some(QuasarPeerTlsConfig {
            tls,
            server_name: env_non_empty("HANZO_ZAP_TLS_SERVER_NAME"),
        });
    }

    let quasar = QuasarBackend::open(qcfg)
        .await
        .map_err(|e| format!("open quasar zapdb backend: {e}"))?;
    let backend: Arc<dyn StorageBackend> = Arc::new(quasar);
    if let Err(e) = backend.start().await {
        backend.stop().await;
        return Err(format!("start quasar zapdb backend: {e}"));
    }

    let engine = Arc::new(EmbeddedKvEngine::with_password(
        Arc::clone(&backend),
        password,
    ));

    let resp_handle = if matches!(
        resp_listen.to_ascii_lowercase().as_str(),
        "0" | "false" | "off" | "none"
    ) {
        None
    } else {
        let h = EmbeddedKvRespHandle::serve(Arc::clone(&engine), &resp_listen).await?;
        eprintln!("hanzo-kv: RESP2/RESP3 listening on {}", h.listen_addr);
        Some(h)
    };

    let zap_handle = match zap_listen {
        Some(addr) if !matches!(addr.to_ascii_lowercase().as_str(), "0" | "false" | "off" | "none") => {
            let h = EmbeddedKvZapHandle::serve(Arc::clone(&engine), &addr, load_tls_from_env()).await?;
            eprintln!(
                "hanzo-kv: binary ZAP listening on {} (pq_tls={})",
                h.listen_addr, h.tls_enabled
            );
            Some(h)
        }
        _ => None,
    };

    wait_shutdown().await;
    eprintln!("hanzo-kv: shutting down cleanly");
    if let Some(h) = zap_handle {
        h.stop().await;
    }
    if let Some(h) = resp_handle {
        h.stop().await;
    }
    backend.stop().await;
    Ok(())
}

async fn wait_shutdown() {
    #[cfg(unix)]
    {
        use tokio::signal::unix::{signal, SignalKind};
        let mut sigterm = signal(SignalKind::terminate()).ok();
        let ctrl_c = tokio::signal::ctrl_c();
        match sigterm.as_mut() {
            Some(term) => {
                tokio::select! {
                    _ = ctrl_c => {}
                    _ = term.recv() => {}
                }
            }
            None => {
                let _ = ctrl_c.await;
            }
        }
    }
    #[cfg(not(unix))]
    {
        let _ = tokio::signal::ctrl_c().await;
    }
}

fn main() {
    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .thread_name("hanzo-kv")
        .build()
        .expect("build tokio runtime");
    if let Err(err) = rt.block_on(run()) {
        eprintln!("hanzo-kv: fatal: {err}");
        std::process::exit(1);
    }
}
