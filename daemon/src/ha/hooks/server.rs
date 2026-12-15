// Copyright (C) 2026, Hanzo AI, Inc. All rights reserved.
// SPDX-License-Identifier: BSD-3-Clause-Eco

//! Loopback HTTP surface for one hook: bearer-authenticated, JSON, bounded.

use super::pg::PgSessions;
use super::{Api, Call, Fence, Hook, HookError, KvBackend, PgBackend};
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::{TcpListener, TcpStream};

const MAX_BODY: usize = 8 * 1024;
const IO_TIMEOUT: Duration = Duration::from_secs(120);

#[derive(Debug, Clone)]
pub struct HookConfig {
    pub domain: &'static str,
    pub bind: SocketAddr,
    pub token_file: PathBuf,
    pub node: String,
    pub fence_file: PathBuf,
}

impl HookConfig {
    /// `HANZO_HA_<DOM>_HOOK_URL` names the loopback address the hook binds
    /// (`http://127.0.0.1:9732`); a hook is declared only when it is set.
    pub fn from_env(domain: &'static str, get: &dyn Fn(&str) -> Option<String>) -> Result<Option<Self>, String> {
        let dom = domain.to_uppercase();
        let Some(url) = get(&format!("HANZO_HA_{dom}_HOOK_URL")) else { return Ok(None) };
        let hostport = url.trim().trim_start_matches("http://").trim_end_matches('/');
        let bind: SocketAddr = hostport.parse().map_err(|e| format!("HANZO_HA_{dom}_HOOK_URL: {e}"))?;
        if !bind.ip().is_loopback() {
            return Err(format!("HANZO_HA_{dom}_HOOK_URL must be loopback, not {bind}"));
        }
        let need = |k: String| get(&k).filter(|v| !v.trim().is_empty()).ok_or(format!("{k} is required"));
        Ok(Some(HookConfig {
            domain,
            bind,
            token_file: PathBuf::from(need(format!("HANZO_HA_{dom}_HOOK_TOKEN_FILE"))?),
            node: need("HANZO_HA_NODE_ID".to_string())?,
            fence_file: PathBuf::from(need(format!("HANZO_HA_{dom}_FENCE_FILE"))?),
        }))
    }

    /// Build the engine hook this config names.
    pub fn build(&self, get: &dyn Fn(&str) -> Option<String>) -> Result<Arc<dyn Api>, String> {
        let dom = self.domain.to_uppercase();
        let fence = Fence::new(&self.fence_file);
        match self.domain {
            "kv" => {
                let addr = get("HANZO_HA_KV_PROBE_ADDR").or_else(|| get("HANZO_HA_KV_ADDR")).ok_or("HANZO_HA_KV_ADDR is required")?;
                let min = get("HANZO_HA_KV_MIN_REPLICAS").map(|v| v.parse::<u32>().map_err(|e| e.to_string())).transpose()?.unwrap_or(1);
                Ok(Arc::new(Hook::new(&self.node, fence, KvBackend::new(addr, get("HANZO_HA_KV_PASSWORD_FILE").map(PathBuf::from), min).with_user(get("HANZO_HA_KV_USER")))))
            }
            "pg" => {
                let file = get("HANZO_HA_PG_CONNINFO_FILE").ok_or("HANZO_HA_PG_CONNINFO_FILE is required")?;
                let sync = get("HANZO_HA_PG_SYNC_NAMES").unwrap_or_else(|| "ANY 1 (*)".into());
                let sql = PgSessions { conninfo_file: PathBuf::from(file), timeout: Duration::from_secs(10) };
                Ok(Arc::new(Hook::new(&self.node, fence, PgBackend::new(sql, sync, get("HANZO_HA_PG_FOLLOW_CONNINFO")))))
            }
            d => Err(format!("no hook for domain {d} (HANZO_HA_{dom}_HOOK_URL)")),
        }
    }
}

/// Serve until the listener fails. The hook starts fenced when its record says another node writes.
pub async fn serve(cfg: HookConfig, api: Arc<dyn Api>) -> std::io::Result<()> {
    api.init().await.map_err(|e| std::io::Error::other(e.message().to_string()))?;
    let l = TcpListener::bind(cfg.bind).await?;
    serve_on(l, cfg, api).await
}

/// Declare and start every hook the environment names (`HANZO_HA_{KV,PG}_HOOK_URL`).
/// A hook that cannot be built or initialised is an error, not a silent skip.
pub async fn spawn_from_env(get: &(dyn Fn(&str) -> Option<String> + Send + Sync)) -> Result<Vec<tokio::task::JoinHandle<std::io::Result<()>>>, String> {
    let mut out = Vec::new();
    for dom in ["pg", "kv"] {
        let Some(cfg) = HookConfig::from_env(dom, get)? else { continue };
        let api = cfg.build(get)?;
        api.init().await.map_err(|e| format!("{dom} hook init: {}", e.message()))?;
        let l = TcpListener::bind(cfg.bind).await.map_err(|e| format!("{dom} hook bind {}: {e}", cfg.bind))?;
        out.push(tokio::spawn(serve_on(l, cfg, api)));
    }
    Ok(out)
}

pub(crate) async fn serve_on(l: TcpListener, cfg: HookConfig, api: Arc<dyn Api>) -> std::io::Result<()> {
    let cfg = Arc::new(cfg);
    // The dead-man switch: an engine whose keepalives stopped fences itself.
    let wd = api.clone();
    tokio::spawn(async move {
        let mut tick = tokio::time::interval(Duration::from_millis(250));
        loop {
            tick.tick().await;
            let _ = wd.watchdog().await;
        }
    });
    loop {
        let (s, peer) = l.accept().await?;
        if !peer.ip().is_loopback() {
            continue;
        }
        let (api, cfg) = (api.clone(), cfg.clone());
        tokio::spawn(async move {
            let _ = tokio::time::timeout(IO_TIMEOUT, handle(s, &cfg, api.as_ref())).await;
        });
    }
}

async fn handle(s: TcpStream, cfg: &HookConfig, api: &dyn Api) -> std::io::Result<()> {
    let (r, mut w) = s.into_split();
    let mut r = BufReader::new(r);
    let mut line = String::new();
    r.read_line(&mut line).await?;
    let mut parts = line.split_whitespace();
    let (method, path) = (parts.next().unwrap_or("").to_string(), parts.next().unwrap_or("").to_string());
    let (mut len, mut auth) = (0usize, String::new());
    loop {
        let mut h = String::new();
        if r.read_line(&mut h).await? == 0 || h.trim().is_empty() {
            break;
        }
        if let Some((k, v)) = h.split_once(':') {
            match k.trim().to_ascii_lowercase().as_str() {
                "content-length" => len = v.trim().parse().unwrap_or(usize::MAX),
                "authorization" => auth = v.trim().to_string(),
                _ => {}
            }
        }
    }
    let (status, body) = if !authorized(&cfg.token_file, &auth).await {
        (401, err("unauthorized"))
    } else if len > MAX_BODY {
        (413, err("body too large"))
    } else {
        let mut body = vec![0u8; len];
        r.read_exact(&mut body).await?;
        route(&method, &path, &body, cfg, api).await
    };
    let text = match status {
        200 => "OK",
        401 => "Unauthorized",
        400 => "Bad Request",
        404 => "Not Found",
        409 => "Conflict",
        413 => "Payload Too Large",
        501 => "Not Implemented",
        _ => "Error",
    };
    let resp = format!(
        "HTTP/1.1 {status} {text}\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n",
        body.len()
    );
    w.write_all(resp.as_bytes()).await?;
    w.write_all(&body).await?;
    w.shutdown().await
}

fn err(m: &str) -> Vec<u8> {
    serde_json::to_vec(&serde_json::json!({ "error": m })).unwrap()
}

async fn authorized(token_file: &PathBuf, header: &str) -> bool {
    let Some(given) = header.strip_prefix("Bearer ") else { return false };
    let Ok(want) = tokio::fs::read_to_string(token_file).await else { return false };
    let (a, b) = (given.trim().as_bytes(), want.trim().as_bytes());
    !b.is_empty() && a.len() == b.len() && a.iter().zip(b).fold(0u8, |d, (x, y)| d | (x ^ y)) == 0
}

async fn route(method: &str, path: &str, body: &[u8], cfg: &HookConfig, api: &dyn Api) -> (u16, Vec<u8>) {
    let reply = |r: Result<super::Position, HookError>| match r {
        Ok(p) => (200, serde_json::to_vec(&p).unwrap()),
        Err(e) => (e.status(), err(e.message())),
    };
    match (method, path) {
        ("GET", "/position") => reply(api.position().await),
        ("POST", "/demote") | ("POST", "/promote") | ("POST", "/keepalive") => {
            let call: Call = match serde_json::from_slice(body) {
                Ok(c) => c,
                Err(e) => return (400, err(&format!("bad body: {e}"))),
            };
            if !call.domain.is_empty() && call.domain != cfg.domain {
                return (400, err("domain does not match this hook"));
            }
            match path {
                "/demote" => reply(api.demote(&call).await),
                "/keepalive" => reply(api.keepalive(&call).await),
                _ => reply(api.promote(&call).await),
            }
        }
        _ => (404, err("not found")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ha::hooks::kv::tests as kvt;

    async fn http(addr: SocketAddr, method: &str, path: &str, token: Option<&str>, body: &str) -> (u16, serde_json::Value) {
        let mut s = TcpStream::connect(addr).await.unwrap();
        let auth = token.map(|t| format!("Authorization: Bearer {t}\r\n")).unwrap_or_default();
        let req = format!("{method} {path} HTTP/1.1\r\nhost: x\r\n{auth}content-length: {}\r\n\r\n{body}", body.len());
        s.write_all(req.as_bytes()).await.unwrap();
        let mut out = String::new();
        s.read_to_string(&mut out).await.unwrap();
        let status = out.split_whitespace().nth(1).unwrap().parse().unwrap();
        let json = out.split("\r\n\r\n").nth(1).and_then(|b| serde_json::from_str(b).ok()).unwrap_or_default();
        (status, json)
    }

    #[tokio::test]
    async fn http_surface_authenticates_and_serves_the_three_calls() {
        let d = tempfile::tempdir().unwrap();
        std::fs::write(d.path().join("tok"), "s3cret\n").unwrap();
        let (kv, _st) = kvt::fake(false, 99).await;
        let cfg = HookConfig {
            domain: "kv",
            bind: "127.0.0.1:0".parse().unwrap(),
            token_file: d.path().join("tok"),
            node: "evo".into(),
            fence_file: d.path().join("fence"),
        };
        let api: Arc<dyn Api> = Arc::new(Hook::new("evo", Fence::new(&cfg.fence_file), KvBackend::new(kv, None, 1)));
        let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = l.local_addr().unwrap();
        tokio::spawn(serve_on(l, cfg, api));

        assert_eq!(http(addr, "GET", "/position", None, "").await.0, 401);
        assert_eq!(http(addr, "GET", "/position", Some("wrong!"), "").await.0, 401);
        let (c, p) = http(addr, "GET", "/position", Some("s3cret"), "").await;
        assert_eq!((c, p["role"].as_str(), p["position"].as_u64(), p["ready"].as_bool()), (200, Some("replica"), Some(99), Some(true)));
        let body = r#"{"domain":"kv","epoch":5,"holder":"evo","key":"/hanzo/ha/kv/master"}"#;
        let (c, p) = http(addr, "POST", "/promote", Some("s3cret"), body).await;
        assert_eq!((c, p["role"].as_str(), p["fenced_epoch"].as_u64()), (200, Some("primary"), Some(5)));
        assert_eq!(http(addr, "POST", "/promote", Some("s3cret"), body).await.0, 200); // idempotent
        let stale = r#"{"domain":"kv","epoch":4,"holder":"evo","key":"k"}"#;
        assert_eq!(http(addr, "POST", "/promote", Some("s3cret"), stale).await.0, 409);
        assert_eq!(http(addr, "POST", "/demote", Some("s3cret"), stale).await.0, 409);
        let wrong = r#"{"domain":"pg","epoch":9,"holder":"evo","key":"k"}"#;
        assert_eq!(http(addr, "POST", "/promote", Some("s3cret"), wrong).await.0, 400);
        assert_eq!(http(addr, "GET", "/nope", Some("s3cret"), "").await.0, 404);
    }

    #[test]
    fn config_requires_loopback_and_a_token_file() {
        let env = |pairs: &'static [(&str, &str)]| {
            move |k: &str| pairs.iter().find(|(n, _)| *n == k).map(|(_, v)| v.to_string())
        };
        assert!(HookConfig::from_env("kv", &env(&[])).unwrap().is_none());
        let bad = env(&[("HANZO_HA_KV_HOOK_URL", "http://10.0.0.5:9732")]);
        assert!(HookConfig::from_env("kv", &bad).is_err());
        let no_tok = env(&[("HANZO_HA_KV_HOOK_URL", "http://127.0.0.1:9732"), ("HANZO_HA_NODE_ID", "evo")]);
        assert!(HookConfig::from_env("kv", &no_tok).is_err());
        let ok = env(&[
            ("HANZO_HA_KV_HOOK_URL", "http://127.0.0.1:9732"),
            ("HANZO_HA_KV_HOOK_TOKEN_FILE", "/run/t"),
            ("HANZO_HA_NODE_ID", "evo"),
            ("HANZO_HA_KV_FENCE_FILE", "/var/f"),
        ]);
        assert_eq!(HookConfig::from_env("kv", &ok).unwrap().unwrap().bind.port(), 9732);
    }
}
