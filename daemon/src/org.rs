// Copyright (C) 2026, Hanzo AI, Inc. All rights reserved.
// SPDX-License-Identifier: BSD-3-Clause-Eco

//! The organisation's loaded model: a computer with none loaded finds one that
//! has it and reaches that computer's door over the network. Nothing to set.

use crate::engine::Engine;
use base64::Engine as _;
use serde_json::Value;
use std::sync::OnceLock;
use std::time::{Duration, Instant};
use tokio::process::{Child, Command};
use tokio::sync::Mutex;
use tokio::task::JoinSet;

/// How long a tunnel has to reach a computer and hear what it holds.
const REACH: Duration = Duration::from_secs(5);
/// How long "nobody has it" stands before the computers are asked again.
const NOBODY: Duration = Duration::from_secs(60);

#[derive(Default)]
pub struct Org {
    /// The cloud that lists the computers; unset, nothing is looked for.
    api: OnceLock<String>,
    held: Mutex<Held>,
}

#[derive(Default)]
struct Held {
    /// The tunnel to the computer that has it, and its local port.
    lent: Option<(Child, u16)>,
    nobody: Option<(String, Instant)>,
}

impl Org {
    pub fn join(&self, api: &str) {
        let _ = self.api.set(api.trim_end_matches('/').to_string());
    }

    /// The local port that reaches a computer with `model` loaded, if there is one.
    pub async fn port(&self, model: &str) -> Option<u16> {
        let api = self.api.get()?;
        let mut held = self.held.lock().await;
        if let Some((tunnel, port)) = &mut held.lent {
            if matches!(tunnel.try_wait(), Ok(None)) && holds(*port, model).await == Some(true) {
                return Some(*port);
            }
            held.lent = None;
        }
        if matches!(&held.nobody, Some((m, at)) if m == model && at.elapsed() < NOBODY) {
            return None;
        }
        held.lent = find(api, model).await;
        held.nobody = held
            .lent
            .is_none()
            .then(|| (model.to_string(), Instant::now()));
        held.lent.as_ref().map(|(_, port)| *port)
    }
}

/// Whether the computer behind `port` has `model` loaded; `None` when nothing answered.
async fn holds(port: u16, model: &str) -> Option<bool> {
    let request = crate::zap::Request {
        method: "GET".into(),
        target: "/v1/models".into(),
        headers: vec![],
        body: vec![],
    };
    let at = ([127, 0, 0, 1], port).into();
    let reply = tokio::time::timeout(REACH, crate::engine::fetch(at, &request))
        .await
        .ok()?
        .ok()?;
    let list: Value = serde_json::from_slice(&reply.body).unwrap_or_default();
    Some(reply.status == 200 && lists(&list, model))
}

/// `model`, or a name it goes by, among the loaded entries of an engine's list.
fn lists(list: &Value, model: &str) -> bool {
    list["data"].as_array().into_iter().flatten().any(|m| {
        m["status"] == "loaded"
            && m["id"]
                .as_str()
                .is_some_and(|id| Engine::matches_active_or_alias(id, model))
    })
}

/// The first of the organisation's computers that has `model` loaded.
async fn find(api: &str, model: &str) -> Option<(Child, u16)> {
    let token = tokio::task::spawn_blocking(crate::sync::device_bearer)
        .await
        .ok()??;
    let org = organisation(&token)?;
    let url = format!("{api}/v1/devices");
    let list: Value = tokio::task::spawn_blocking(move || {
        let body = crate::zap_client::shared_http_agent()
            .get(&url)
            .set("Authorization", &format!("Bearer {token}"))
            .timeout(REACH)
            .call()
            .ok()?
            .into_string()
            .ok()?;
        serde_json::from_str(&body).ok()
    })
    .await
    .ok()??;
    let mut asked = JoinSet::new();
    for id in list["devices"].as_array().into_iter().flatten() {
        let Some(id) = id["id"].as_str().filter(|id| device(id)) else {
            continue;
        };
        let service = service(id, &org);
        let (api, model) = (api.to_string(), model.to_string());
        asked.spawn(async move { reach(&api, &service, &model).await });
    }
    // Returning drops the rest, and their tunnels end with them.
    while let Some(answer) = asked.join_next().await {
        if let Ok(Some(found)) = answer {
            return Some(found);
        }
    }
    None
}

/// The network service of the computer `id` in `org`, as the cloud names it.
pub(crate) fn service(id: &str, org: &str) -> String {
    format!("{}-computer.{org}", id.replace('_', "-"))
}

/// A tunnel to `service`, kept only if its computer has `model` loaded.
async fn reach(api: &str, service: &str, model: &str) -> Option<(Child, u16)> {
    // A port that is free now; the tunnel takes it next.
    let port = std::net::TcpListener::bind("127.0.0.1:0")
        .ok()?
        .local_addr()
        .ok()?
        .port();
    let token_command = crate::me::token_command()
        .or_else(crate::me::default_link_token_command)
        .unwrap_or_else(|| "hanzo auth token".to_string());
    let tunnel = Command::new(crate::proc::find("hanzo-zt")?)
        .args(["tunnel", "proxy", &format!("{service}:{port}")])
        .args(["--bind", "127.0.0.1", "--dial-only", "--cli-agent=false"])
        .args(["--controller", &format!("{api}/v1/zt")])
        .args(["--token-command", &token_command])
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .kill_on_drop(true)
        .spawn()
        .ok()?;
    let end = Instant::now() + REACH;
    loop {
        match holds(port, model).await {
            Some(true) => return Some((tunnel, port)),
            Some(false) => return None,
            // The tunnel is still logging in.
            None if Instant::now() < end => tokio::time::sleep(Duration::from_millis(100)).await,
            None => return None,
        }
    }
}

/// A device id, safe to put in a service name.
fn device(id: &str) -> bool {
    id.strip_prefix("dev_")
        .is_some_and(|rest| rest.bytes().all(|b| b.is_ascii_alphanumeric()))
}

/// The organisation a token is for.
fn organisation(token: &str) -> Option<String> {
    let claims = token.split('.').nth(1)?;
    let claims = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(claims.trim_end_matches('='))
        .ok()?;
    let claims: Value = serde_json::from_slice(&claims).ok()?;
    claims["owner"]
        .as_str()
        .filter(|o| !o.is_empty())
        .map(str::to_string)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    #[test]
    fn a_computer_has_a_model_only_when_it_lists_it_loaded() {
        let list = json!({"data": [{"id": "default"}, {"id": "zen7", "status": "loaded"},
            {"id": "kai", "status": "unloaded"}]});
        assert!(lists(&list, "zen7"));
        assert!(!lists(&list, "kai"));
        assert!(device("dev_a1") && !device("dev_a/../b") && !device("a1"));
        let claims =
            base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(r#"{"owner":"hanzo"}"#);
        assert_eq!(
            organisation(&format!("h.{claims}.s")).as_deref(),
            Some("hanzo")
        );
    }

    #[tokio::test]
    async fn a_door_says_what_it_holds_and_silence_is_not_a_no() {
        let on = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = on.local_addr().unwrap().port();
        tokio::spawn(async move {
            let (mut s, _) = on.accept().await.unwrap();
            let _ = s.read(&mut [0; 1024]).await;
            let body = r#"{"data":[{"id":"zen7","status":"loaded"}]}"#;
            let reply = format!(
                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            );
            let _ = s.write_all(reply.as_bytes()).await;
        });
        assert_eq!(holds(port, "zen7").await, Some(true));
        assert_eq!(holds(port, "zen7").await, None);
    }

    #[tokio::test]
    async fn without_a_cloud_nothing_is_looked_for() {
        assert_eq!(Org::default().port("zen7").await, None);
    }
}
