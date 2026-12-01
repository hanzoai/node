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

#[derive(Debug, Deserialize)]
struct AnnounceReply {
    #[serde(default)]
    peers: Vec<NodeCard>,
}

fn cloud_mesh_enabled() -> bool {
    std::env::var("HANZOD_CLOUD_MESH")
        .ok()
        .map(|v| !matches!(v.trim().to_ascii_lowercase().as_str(), "0" | "false" | "off" | "no"))
        .unwrap_or(true)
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
        while !fabric.is_stopped() {
            if let Some(token) = tokio::task::spawn_blocking(resolve_bearer_token)
                .await
                .ok()
                .flatten()
            {
                let card = fabric.self_card();
                let target_url = url.clone();
                let res = tokio::task::spawn_blocking(move || {
                    let body = serde_json::to_string(&card).ok()?;
                    let resp = ureq::post(&target_url)
                        .set("Authorization", &format!("Bearer {token}"))
                        .set("Content-Type", "application/json")
                        .timeout(Duration::from_secs(5))
                        .send_string(&body)
                        .ok()?;
                    resp.into_string().ok()
                })
                .await
                .ok()
                .flatten();

                if let Some(raw) = res {
                    if let Ok(parsed) = serde_json::from_str::<AnnounceReply>(&raw) {
                        let mut added = 0usize;
                        for peer in parsed.peers {
                            if fabric.ingest_card(peer, None) {
                                added += 1;
                            }
                        }
                        if added > 0 {
                            let _ = fabric.probe_once().await;
                        }
                    }
                }
            }
            tokio::time::sleep(Duration::from_secs(20)).await;
        }
    });
}
