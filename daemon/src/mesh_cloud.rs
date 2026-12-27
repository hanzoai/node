// Copyright (C) 2026, Hanzo AI, Inc. All rights reserved.
// SPDX-License-Identifier: BSD-3-Clause-Eco

//! Cloud-native org mesh rendezvous for `hanzod` (`/v1/mesh/announce` on `api.hanzo.ai`).
//!
//! Out of the box on every signed-in machine, `hanzod` announces its `NodeCard`
//! to Hanzo Cloud under the caller's IAM bearer token and discovers all peer
//! `hanzod` nodes belonging to the same organization — forming a zero-config
//! cross-subnet mesh and replicated S3 storage pool with zero manual peer IPs.

use crate::me;
use crate::mesh::{MeshFabric, NodeCard};
use crate::paths;
use serde::Deserialize;
use serde_json::Value;
use std::sync::Arc;
use std::time::Duration;

const DEFAULT_CLOUD_API: &str = "https://api.hanzo.ai";
const ANNOUNCE_INTERVAL: Duration = Duration::from_secs(20);
const UNSUPPORTED_BACKOFF: Duration = Duration::from_secs(3600);

#[derive(Debug)]
enum AnnounceOutcome {
    Peers(Vec<NodeCard>),
    Unsupported(u16),
    Error,
}

fn is_unsupported_status(status: u16) -> bool {
    matches!(status, 404 | 405 | 501)
}

fn sleep_duration_for(outcome: &AnnounceOutcome) -> Duration {
    match outcome {
        AnnounceOutcome::Unsupported(_) => UNSUPPORTED_BACKOFF,
        AnnounceOutcome::Peers(_) | AnnounceOutcome::Error => ANNOUNCE_INTERVAL,
    }
}

fn post_announce(url: &str, token: &str, card: &NodeCard) -> AnnounceOutcome {
    let Ok(body) = serde_json::to_string(card) else {
        return AnnounceOutcome::Error;
    };
    match crate::zap_client::shared_http_agent()
        .post(url)
        .set("Authorization", &format!("Bearer {token}"))
        .set("Content-Type", "application/json")
        .timeout(Duration::from_secs(5))
        .send_string(&body)
    {
        Ok(resp) => {
            let raw = resp.into_string().unwrap_or_default();
            match serde_json::from_str::<AnnounceReply>(&raw) {
                Ok(parsed) => AnnounceOutcome::Peers(parsed.peers),
                Err(_) => AnnounceOutcome::Error,
            }
        }
        Err(ureq::Error::Status(code, _)) if is_unsupported_status(code) => {
            AnnounceOutcome::Unsupported(code)
        }
        Err(_) => AnnounceOutcome::Error,
    }
}

async fn sleep_interruptible(fabric: &MeshFabric, total: Duration) {
    let mut remaining = total;
    let step = Duration::from_secs(5);
    while !remaining.is_zero() && !fabric.is_stopped() {
        let chunk = remaining.min(step);
        tokio::time::sleep(chunk).await;
        remaining = remaining.saturating_sub(chunk);
    }
}

#[derive(Debug, Deserialize)]
struct AnnounceReply {
    #[serde(default)]
    peers: Vec<NodeCard>,
}

fn cloud_mesh_enabled() -> bool {
    if let Ok(v) = std::env::var("HANZOD_CLOUD_MESH") {
        return matches!(v.trim().to_ascii_lowercase().as_str(), "1" | "true" | "on" | "yes");
    }
    let file_cfg: Value = std::fs::read(paths::data().join("hanzod.json"))
        .ok()
        .and_then(|b| serde_json::from_slice(&b).ok())
        .unwrap_or_default();
    file_cfg
        .get("mesh")
        .and_then(|m| m.get("cloud_rendezvous"))
        .and_then(Value::as_bool)
        .unwrap_or(false)
}

fn resolve_cloud_api() -> String {
    if let Ok(env_url) = std::env::var("HANZO_API_URL") {
        if !env_url.trim().is_empty() {
            return env_url.trim().trim_end_matches('/').to_string();
        }
    }
    let file_cfg: Value = std::fs::read(paths::data().join("hanzod.json"))
        .ok()
        .and_then(|b| serde_json::from_slice(&b).ok())
        .unwrap_or_default();
    file_cfg
        .get("cloud_api")
        .and_then(Value::as_str)
        .filter(|s| !s.trim().is_empty())
        .unwrap_or(DEFAULT_CLOUD_API)
        .trim_end_matches('/')
        .to_string()
}

fn resolve_bearer_token() -> Option<String> {
    for var in ["HANZOD_MESH_TOKEN", "HANZOD_TASKS_TOKEN", "HANZO_API_KEY"] {
        if let Ok(v) = std::env::var(var) {
            if !v.trim().is_empty() {
                return Some(v.trim().to_string());
            }
        }
    }
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0);
    if let Some((_, t)) = me::tokens() {
        let tok = t.access_token.trim();
        if !tok.is_empty() && me::expiry(tok).map_or(true, |exp| exp > now + 30) {
            return Some(tok.to_string());
        }
    }
    me::refresh_token()
}

pub fn spawn_cloud_rendezvous(fabric: Arc<MeshFabric>) {
    if !cloud_mesh_enabled() {
        return;
    }
    tokio::spawn(async move {
        let api = resolve_cloud_api();
        let url = format!("{api}/v1/mesh/announce");
        let mut unsupported_logged = false;
        while !fabric.is_stopped() {
            let mut next_sleep = ANNOUNCE_INTERVAL;
            if let Some(token) = tokio::task::spawn_blocking(resolve_bearer_token)
                .await
                .ok()
                .flatten()
            {
                let card = fabric.self_card();
                let target_url = url.clone();
                let outcome = tokio::task::spawn_blocking(move || {
                    post_announce(&target_url, &token, &card)
                })
                .await
                .unwrap_or(AnnounceOutcome::Error);

                next_sleep = sleep_duration_for(&outcome);
                match outcome {
                    AnnounceOutcome::Peers(peers) => {
                        unsupported_logged = false;
                        let mut added = 0usize;
                        for peer in peers {
                            if fabric.ingest_card(peer, None) {
                                added += 1;
                            }
                        }
                        if added > 0 {
                            let _ = fabric.probe_once().await;
                        }
                    }
                    AnnounceOutcome::Unsupported(code) => {
                        if !unsupported_logged {
                            unsupported_logged = true;
                            eprintln!(
                                "hanzod mesh_cloud: {url} returned HTTP {code} (unsupported); backing off to {}s",
                                UNSUPPORTED_BACKOFF.as_secs()
                            );
                        }
                    }
                    AnnounceOutcome::Error => {}
                }
            }
            sleep_interruptible(&fabric, next_sleep).await;
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ledger::Ledger;
    use crate::mesh::MeshConfig;
    use std::io::{Read, Write};
    use std::net::TcpListener;

    fn respond_once(status_line: &'static str, body: &'static str) -> (String, std::thread::JoinHandle<()>) {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let handle = std::thread::spawn(move || {
            if let Ok((mut stream, _)) = listener.accept() {
                let _ = stream.set_read_timeout(Some(Duration::from_secs(2)));
                let mut buf = Vec::new();
                let mut chunk = [0u8; 4096];
                let mut content_len: Option<usize> = None;
                let mut header_end: Option<usize> = None;
                loop {
                    match stream.read(&mut chunk) {
                        Ok(0) => break,
                        Ok(n) => {
                            buf.extend_from_slice(&chunk[..n]);
                            if header_end.is_none() {
                                if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                                    header_end = Some(pos + 4);
                                    let hdrs = String::from_utf8_lossy(&buf[..pos]);
                                    for line in hdrs.lines() {
                                        if let Some((k, v)) = line.split_once(':') {
                                            if k.eq_ignore_ascii_case("content-length") {
                                                content_len = v.trim().parse::<usize>().ok();
                                            }
                                        }
                                    }
                                }
                            }
                            if let Some(he) = header_end {
                                if buf.len() >= he + content_len.unwrap_or(0) {
                                    break;
                                }
                            }
                        }
                        Err(_) => break,
                    }
                }
                let resp = format!(
                    "HTTP/1.1 {status_line}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = stream.write_all(resp.as_bytes());
                let _ = stream.flush();
            }
        });
        (format!("http://{addr}/v1/mesh/announce"), handle)
    }

    #[test]
    fn announce_backs_off_to_1h_on_404_405_501() {
        let ledger = Arc::new(Ledger::open(tempfile::tempdir().unwrap().path().to_path_buf()));
        let fabric = MeshFabric::new(MeshConfig::from_env_and_disk(), ledger);
        let card = fabric.self_card();

        for (status_line, code) in [
            ("404 Not Found", 404u16),
            ("405 Method Not Allowed", 405u16),
            ("501 Not Implemented", 501u16),
        ] {
            let (url, h) = respond_once(status_line, r#"{"error":"not supported"}"#);
            let outcome = post_announce(&url, "tok", &card);
            let _ = h.join();
            assert!(matches!(outcome, AnnounceOutcome::Unsupported(c) if c == code));
            assert_eq!(sleep_duration_for(&outcome), UNSUPPORTED_BACKOFF);
        }
    }

    #[test]
    fn announce_200_uses_normal_interval() {
        let ledger = Arc::new(Ledger::open(tempfile::tempdir().unwrap().path().to_path_buf()));
        let fabric = MeshFabric::new(MeshConfig::from_env_and_disk(), ledger);
        let card = fabric.self_card();

        let (url, h) = respond_once("200 OK", r#"{"peers":[]}"#);
        let outcome = post_announce(&url, "tok", &card);
        let _ = h.join();
        assert!(matches!(&outcome, AnnounceOutcome::Peers(p) if p.is_empty()));
        assert_eq!(sleep_duration_for(&outcome), ANNOUNCE_INTERVAL);
    }

    #[test]
    fn cloud_mesh_rendezvous_is_disabled_by_default_in_zt_mode() {
        if std::env::var("HANZOD_CLOUD_MESH").is_err() {
            assert!(!cloud_mesh_enabled(), "raw-IP cloud mesh rendezvous must be opt-in");
        }
    }
}
