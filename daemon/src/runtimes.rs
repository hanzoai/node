// Copyright (C) 2026, Hanzo AI, Inc. All rights reserved.
// SPDX-License-Identifier: BSD-3-Clause-Eco

//! Multi-runtime local inference discovery & federation.
//!
//! `hanzod` defaults to native `hanzo-engine` (Metal/Rust on `:3690`), and
//! simultaneously auto-detects and cleanly proxies to all common local
//! OpenAI/Anthropic-compatible runtimes running on loopback:
//! - `hanzo-engine`  (`127.0.0.1:3690`, managed native Metal/Rust engine)
//! - `omlx`          (`127.0.0.1:8000`, reads API key from `~/.omlx/settings.json`)
//! - `lmstudio`      (`127.0.0.1:1234` and `:1235`, `/v1/models` + `/api/v0/models` for `state == "loaded"`)
//! - `ollama`        (`127.0.0.1:11434`, `/api/tags`, `/api/ps`, `/v1/models`)
//! - `llamacpp`      (`127.0.0.1:8080` and `:8081`, `/v1/models` + `/props`)
//! - `vllm`          (`127.0.0.1:30000`, `/v1/models`)
//! - `jan`           (`127.0.0.1:1337`, `/v1/models`)
//!
//! Every probe is bounded by ~350ms so offline ports never stall discovery.
//! Custom ports/endpoints and the preferred `default_runtime` persist under
//! `engine.runtimes` / `engine.default_runtime` in `<data>/hanzo/hanzod.json`.

use crate::paths;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::{HashMap, HashSet};
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

const CONNECT_TIMEOUT: Duration = Duration::from_millis(120);
const PROBE_TIMEOUT: Duration = Duration::from_millis(350);

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "kebab-case")]
pub enum RuntimeKind {
    Omlx,
    LmStudio,
    Ollama,
    LlamaCpp,
    #[default]
    OpenAi,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RuntimeSpec {
    pub id: String,
    pub name: String,
    pub host: String,
    pub port: u16,
    pub anthropic_supported: bool,
    #[serde(default)]
    pub kind: RuntimeKind,
}

#[derive(Debug, Clone, Serialize)]
pub struct RuntimeStatus {
    pub id: String,
    pub name: String,
    pub default: bool,
    pub installed: bool,
    pub running: bool,
    pub port: u16,
    pub url: String,
    pub openai_url: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub anthropic_url: Option<String>,
    pub models: Vec<String>,
    pub loaded_models: Vec<String>,
    pub models_count: usize,
}

pub fn default_specs() -> Vec<RuntimeSpec> {
    vec![
        RuntimeSpec {
            id: "omlx".into(),
            name: "oMLX (Apple Silicon MLX)".into(),
            host: "127.0.0.1".into(),
            port: 8000,
            anthropic_supported: true,
            kind: RuntimeKind::Omlx,
        },
        RuntimeSpec {
            id: "lmstudio".into(),
            name: "LM Studio / MLX-LM (:1234)".into(),
            host: "127.0.0.1".into(),
            port: 1234,
            anthropic_supported: false,
            kind: RuntimeKind::LmStudio,
        },
        RuntimeSpec {
            id: "lmstudio-1235".into(),
            name: "LM Studio / MLX-LM (:1235)".into(),
            host: "127.0.0.1".into(),
            port: 1235,
            anthropic_supported: false,
            kind: RuntimeKind::LmStudio,
        },
        RuntimeSpec {
            id: "ollama".into(),
            name: "Ollama".into(),
            host: "127.0.0.1".into(),
            port: 11434,
            anthropic_supported: true,
            kind: RuntimeKind::Ollama,
        },
        RuntimeSpec {
            id: "llamacpp".into(),
            name: "llama.cpp Server (:8080)".into(),
            host: "127.0.0.1".into(),
            port: 8080,
            anthropic_supported: true,
            kind: RuntimeKind::LlamaCpp,
        },
        RuntimeSpec {
            id: "llamacpp-8081".into(),
            name: "llama.cpp / MLX-LM (:8081)".into(),
            host: "127.0.0.1".into(),
            port: 8081,
            anthropic_supported: true,
            kind: RuntimeKind::LlamaCpp,
        },
        RuntimeSpec {
            id: "vllm".into(),
            name: "vLLM".into(),
            host: "127.0.0.1".into(),
            port: 30000,
            anthropic_supported: false,
            kind: RuntimeKind::OpenAi,
        },
        RuntimeSpec {
            id: "jan".into(),
            name: "Jan".into(),
            host: "127.0.0.1".into(),
            port: 1337,
            anthropic_supported: false,
            kind: RuntimeKind::OpenAi,
        },
    ]
}

pub fn omlx_settings_path() -> PathBuf {
    dirs::home_dir().unwrap_or_default().join(".omlx").join("settings.json")
}

/// Read the configured API key from an oMLX `settings.json` file (`auth.api_key` or top-level `api_key`).
pub fn omlx_api_key_in(path: &Path) -> Option<String> {
    let raw = std::fs::read(path).ok()?;
    let val: Value = serde_json::from_slice(&raw).ok()?;
    val.pointer("/auth/api_key")
        .or_else(|| val.get("api_key"))
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
}

/// Read the local oMLX API key from `~/.omlx/settings.json` if present.
pub fn omlx_api_key() -> Option<String> {
    omlx_api_key_in(&omlx_settings_path())
}

/// Read configured oMLX model directories from `settings.json` (`model.model_dirs` / `model.model_dir`).
pub fn omlx_model_dirs_in(path: &Path) -> Vec<PathBuf> {
    let mut dirs_out = Vec::new();
    let Ok(raw) = std::fs::read(path) else {
        return dirs_out;
    };
    let Ok(val) = serde_json::from_slice::<Value>(&raw) else {
        return dirs_out;
    };
    if let Some(arr) = val.pointer("/model/model_dirs").and_then(|v| v.as_array()) {
        for item in arr {
            if let Some(s) = item.as_str().map(str::trim).filter(|s| !s.is_empty()) {
                let p = PathBuf::from(s);
                if !dirs_out.contains(&p) {
                    dirs_out.push(p);
                }
            }
        }
    }
    if let Some(s) = val.pointer("/model/model_dir").and_then(|v| v.as_str()).map(str::trim).filter(|s| !s.is_empty()) {
        let p = PathBuf::from(s);
        if !dirs_out.contains(&p) {
            dirs_out.push(p);
        }
    }
    dirs_out
}

pub fn omlx_model_dirs() -> Vec<PathBuf> {
    omlx_model_dirs_in(&omlx_settings_path())
}

/// Optional `Authorization` header value to inject when proxying to an external local runtime.
pub fn upstream_auth_header(runtime_id: &str) -> Option<String> {
    if runtime_id == "omlx" {
        return omlx_api_key().map(|k| format!("Bearer {k}"));
    }
    None
}

fn read_config() -> Value {
    std::fs::read(paths::data().join("hanzod.json"))
        .ok()
        .and_then(|b| serde_json::from_slice(&b).ok())
        .unwrap_or_default()
}

/// Configured default runtime id (defaults to `"hanzo-engine"`).
pub fn default_runtime_id() -> String {
    read_config()
        .get("engine")
        .and_then(|e| e.get("default_runtime"))
        .and_then(|v| v.as_str())
        .filter(|s| !s.trim().is_empty())
        .map(str::to_owned)
        .unwrap_or_else(|| "hanzo-engine".into())
}

/// Merge built-in runtime specs with any loopback overrides in `hanzod.json`.
pub fn configured_specs() -> Vec<RuntimeSpec> {
    let mut specs = default_specs();
    let cfg = read_config();
    let Some(overrides) = cfg.get("engine").and_then(|e| e.get("runtimes")).and_then(|v| v.as_object()) else {
        return specs;
    };
    let mut by_id: HashMap<String, usize> = specs.iter().enumerate().map(|(i, s)| (s.id.clone(), i)).collect();
    for (id, entry) in overrides {
        let port = entry
            .get("port")
            .and_then(|v| v.as_u64())
            .and_then(|p| u16::try_from(p).ok())
            .or_else(|| entry.get("url").and_then(|v| v.as_str()).and_then(parse_loopback_port));
        let Some(port) = port else { continue };
        if let Some(&idx) = by_id.get(id) {
            specs[idx].port = port;
        } else {
            let name = entry.get("name").and_then(|v| v.as_str()).unwrap_or(id).to_string();
            let anthropic = entry.get("anthropic_supported").and_then(|v| v.as_bool()).unwrap_or(false);
            let kind = infer_kind(id);
            by_id.insert(id.clone(), specs.len());
            specs.push(RuntimeSpec {
                id: id.clone(),
                name,
                host: "127.0.0.1".into(),
                port,
                anthropic_supported: anthropic,
                kind,
            });
        }
    }
    specs
}

fn infer_kind(id: &str) -> RuntimeKind {
    let low = id.to_ascii_lowercase();
    if low.starts_with("omlx") {
        RuntimeKind::Omlx
    } else if low.starts_with("lmstudio") || low.starts_with("lm-studio") {
        RuntimeKind::LmStudio
    } else if low.starts_with("ollama") {
        RuntimeKind::Ollama
    } else if low.starts_with("llama") {
        RuntimeKind::LlamaCpp
    } else {
        RuntimeKind::OpenAi
    }
}

/// Extract a loopback port from `http://127.0.0.1:PORT[/...]` or `http://localhost:PORT[/...]`.
pub fn parse_loopback_port(url: &str) -> Option<u16> {
    let rest = url.strip_prefix("http://").or_else(|| url.strip_prefix("https://"))?;
    let host_port = rest.split('/').next()?;
    let (host, port_s) = host_port.rsplit_once(':')?;
    if !matches!(host, "127.0.0.1" | "localhost" | "[::1]") {
        return None;
    }
    port_s.parse::<u16>().ok()
}

/// Probe every configured external local runtime concurrently (bounded by ~350ms).
pub async fn probe_external() -> Vec<RuntimeStatus> {
    let specs = configured_specs();
    let default_rt = default_runtime_id();
    let omlx_key = omlx_api_key();
    probe_specs(specs, &default_rt, omlx_key).await
}

/// Probe an explicit list of runtime specs concurrently (unit-testable with mock servers).
pub async fn probe_specs(specs: Vec<RuntimeSpec>, default_rt: &str, omlx_key: Option<String>) -> Vec<RuntimeStatus> {
    let mut handles = Vec::with_capacity(specs.len());
    for spec in specs {
        let is_default = spec.id == default_rt;
        let key = if spec.kind == RuntimeKind::Omlx { omlx_key.clone() } else { None };
        handles.push(tokio::spawn(async move { probe_one_with_key(spec, is_default, key).await }));
    }
    let mut out = Vec::with_capacity(handles.len());
    for h in handles {
        if let Ok(st) = h.await {
            out.push(st);
        }
    }
    out
}

pub async fn probe_one_with_key(spec: RuntimeSpec, is_default: bool, api_key: Option<String>) -> RuntimeStatus {
    let base = format!("http://127.0.0.1:{}", spec.port);
    let openai_url = format!("{base}/v1");
    let anthropic_url = spec.anthropic_supported.then(|| base.clone());

    let offline = |spec: RuntimeSpec| RuntimeStatus {
        id: spec.id,
        name: spec.name,
        default: is_default,
        installed: false,
        running: false,
        port: spec.port,
        url: base.clone(),
        openai_url: openai_url.clone(),
        anthropic_url: anthropic_url.clone(),
        models: Vec::new(),
        loaded_models: Vec::new(),
        models_count: 0,
    };

    // Fast TCP check so offline ports bail out immediately without spawning extra endpoint probes.
    let addr: SocketAddr = ([127, 0, 0, 1], spec.port).into();
    if tokio::time::timeout(CONNECT_TIMEOUT, TcpStream::connect(addr)).await.ok().and_then(Result::ok).is_none() {
        return offline(spec);
    }

    let key_ref = api_key.as_deref();
    let probe_res = tokio::time::timeout(PROBE_TIMEOUT, async {
        match spec.kind {
            RuntimeKind::Omlx => probe_omlx(spec.port, key_ref).await,
            RuntimeKind::LmStudio => probe_lmstudio(spec.port).await,
            RuntimeKind::Ollama => probe_ollama(spec.port).await,
            RuntimeKind::LlamaCpp => probe_llamacpp(spec.port).await,
            RuntimeKind::OpenAi => probe_openai(spec.port, None).await,
        }
    })
    .await;

    let Ok(Some((models, loaded_models))) = probe_res else {
        return offline(spec);
    };

    let count = models.len();
    RuntimeStatus {
        id: spec.id,
        name: spec.name,
        default: is_default,
        installed: true,
        running: true,
        port: spec.port,
        url: base,
        openai_url,
        anthropic_url,
        models,
        loaded_models,
        models_count: count,
    }
}

async fn probe_omlx(port: u16, api_key: Option<&str>) -> Option<(Vec<String>, Vec<String>)> {
    // Verify the listener on `:8000` is actually oMLX (answers 200/401/403 on `/api/status`)
    // rather than an unrelated OpenAI-compatible gateway such as `hanzo-local-cloud` (404).
    let (status_res, models_res) = tokio::join!(
        http_get_json(port, "/api/status", api_key),
        http_get_json(port, "/v1/models", api_key),
    );
    let omlx_status_ok = matches!(status_res, Some((200 | 401 | 403, _)));
    if !omlx_status_ok {
        return None;
    }
    let (status, val) = models_res?;
    if status == 200 {
        let ids = parse_model_ids(&val);
        return Some((ids.clone(), ids));
    }
    // 401/403 from oMLX means the server is genuinely alive on :8000, just awaiting a valid API key.
    if status == 401 || status == 403 {
        return Some((Vec::new(), Vec::new()));
    }
    None
}

async fn probe_lmstudio(port: u16) -> Option<(Vec<String>, Vec<String>)> {
    let (v0_res, v1_res) = tokio::join!(
        http_get_json(port, "/api/v0/models", None),
        http_get_json(port, "/v1/models", None),
    );

    let mut v0_ok = false;
    let mut v1_ok = false;
    let mut loaded = Vec::new();
    let mut all = Vec::new();

    if let Some((200, val)) = v0_res {
        v0_ok = true;
        let (v0_all, v0_loaded) = parse_lmstudio_v0_models(&val);
        extend_unique(&mut loaded, v0_loaded);
        // Put loaded models first in `all` so UIs surface them prominently.
        extend_unique(&mut all, loaded.clone());
        extend_unique(&mut all, v0_all);
    }

    if let Some((200, val)) = v1_res {
        v1_ok = true;
        let v1_ids = parse_model_ids(&val);
        if !v0_ok {
            // MLX-LM server (or OpenAI-only server on :1234/:1235) serves `/v1/models` directly.
            extend_unique(&mut loaded, v1_ids.clone());
        }
        extend_unique(&mut all, v1_ids);
    }

    if !v0_ok && !v1_ok {
        return None;
    }
    Some((all, loaded))
}

async fn probe_ollama(port: u16) -> Option<(Vec<String>, Vec<String>)> {
    let (ps_res, tags_res, v1_res) = tokio::join!(
        http_get_json(port, "/api/ps", None),
        http_get_json(port, "/api/tags", None),
        http_get_json(port, "/v1/models", None),
    );

    let mut any_ok = false;
    let mut loaded = Vec::new();
    let mut all = Vec::new();

    if let Some((200, val)) = ps_res {
        any_ok = true;
        let ps_ids = parse_model_ids(&val);
        extend_unique(&mut loaded, ps_ids.clone());
        extend_unique(&mut all, ps_ids);
    }
    if let Some((200, val)) = tags_res {
        any_ok = true;
        extend_unique(&mut all, parse_model_ids(&val));
    }
    if let Some((200, val)) = v1_res {
        any_ok = true;
        extend_unique(&mut all, parse_model_ids(&val));
    }

    any_ok.then_some((all, loaded))
}

async fn probe_llamacpp(port: u16) -> Option<(Vec<String>, Vec<String>)> {
    let (v1_res, props_res) = tokio::join!(
        http_get_json(port, "/v1/models", None),
        http_get_json(port, "/props", None),
    );

    // Require a valid llama.cpp `/props` response so unrelated HTTP services on :8080/:8081
    // (e.g. cloud gateways returning 404 on `/props`) are never misidentified as llama-server.
    let Some((200, props_val)) = props_res else {
        return None;
    };
    let is_llamacpp_props = props_val.get("default_generation_settings").is_some()
        || props_val.get("model_path").is_some()
        || props_val.get("model_alias").is_some()
        || props_val.get("total_slots").is_some()
        || props_val.get("chat_template").is_some();
    if !is_llamacpp_props {
        return None;
    }

    let mut all = Vec::new();
    if let Some((200, val)) = v1_res {
        extend_unique(&mut all, parse_model_ids(&val));
    }
    if let Some(m) = parse_llamacpp_props(&props_val) {
        extend_unique(&mut all, vec![m]);
    }
    let loaded = all.clone();
    Some((all, loaded))
}

async fn probe_openai(port: u16, api_key: Option<&str>) -> Option<(Vec<String>, Vec<String>)> {
    let (status, val) = http_get_json(port, "/v1/models", api_key).await?;
    if status != 200 {
        return None;
    }
    let ids = parse_model_ids(&val);
    Some((ids.clone(), ids))
}

async fn http_get_json(port: u16, path: &str, api_key: Option<&str>) -> Option<(u16, Value)> {
    let addr: SocketAddr = ([127, 0, 0, 1], port).into();
    let mut s = tokio::time::timeout(CONNECT_TIMEOUT, TcpStream::connect(addr)).await.ok()?.ok()?;
    let mut req = format!("GET {path} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nAccept: application/json\r\nConnection: close\r\n");
    if let Some(key) = api_key {
        if !key.contains(['\r', '\n']) {
            req.push_str(&format!("Authorization: Bearer {key}\r\nX-API-Key: {key}\r\n"));
        }
    }
    req.push_str("\r\n");
    tokio::time::timeout(PROBE_TIMEOUT, s.write_all(req.as_bytes())).await.ok()?.ok()?;
    let mut raw = Vec::new();
    let _ = tokio::time::timeout(PROBE_TIMEOUT, s.take(1 << 20).read_to_end(&mut raw)).await;
    parse_http_json(&raw)
}

fn parse_http_json(raw: &[u8]) -> Option<(u16, Value)> {
    let end = raw.windows(4).position(|w| w == b"\r\n\r\n")?;
    let head = std::str::from_utf8(&raw[..end]).ok()?;
    let mut lines = head.split("\r\n");
    let status: u16 = lines.next()?.split_whitespace().nth(1)?.parse().ok()?;
    let mut chunked = false;
    for l in lines {
        if let Some((k, v)) = l.split_once(':') {
            if k.trim().eq_ignore_ascii_case("transfer-encoding") && v.to_ascii_lowercase().contains("chunked") {
                chunked = true;
            }
        }
    }
    let body_slice = &raw[end + 4..];
    let body = if chunked { dechunk(body_slice)? } else { body_slice.to_vec() };
    let val = serde_json::from_slice::<Value>(&body).unwrap_or(Value::Null);
    Some((status, val))
}

fn dechunk(mut b: &[u8]) -> Option<Vec<u8>> {
    let mut out = Vec::new();
    loop {
        let eol = b.windows(2).position(|w| w == b"\r\n")?;
        let n = usize::from_str_radix(std::str::from_utf8(&b[..eol]).ok()?.split(';').next()?.trim(), 16).ok()?;
        b = &b[eol + 2..];
        if n == 0 {
            return Some(out);
        }
        out.extend_from_slice(b.get(..n)?);
        b = b.get(n + 2..)?;
    }
}

fn extend_unique(dst: &mut Vec<String>, items: Vec<String>) {
    let mut seen: HashSet<String> = dst.iter().cloned().collect();
    for item in items {
        if !item.is_empty() && seen.insert(item.clone()) {
            dst.push(item);
        }
    }
}

/// Extract model ids from OpenAI `/v1/models` (`data[].id`) or Ollama `/api/tags` & `/api/ps` (`models[].name`).
pub fn parse_model_ids(val: &Value) -> Vec<String> {
    if let Some(arr) = val.get("data").and_then(|v| v.as_array()) {
        return arr.iter().filter_map(|m| m.get("id")?.as_str().map(str::to_owned)).collect();
    }
    if let Some(arr) = val.get("models").and_then(|v| v.as_array()) {
        return arr
            .iter()
            .filter_map(|m| m.get("name").or_else(|| m.get("model"))?.as_str().map(str::to_owned))
            .collect();
    }
    Vec::new()
}

/// Parse LM Studio `/api/v0/models` returning `(all_model_ids, loaded_model_ids)`.
pub fn parse_lmstudio_v0_models(val: &Value) -> (Vec<String>, Vec<String>) {
    let Some(arr) = val.get("data").and_then(|v| v.as_array()) else {
        return (Vec::new(), Vec::new());
    };
    let mut all = Vec::with_capacity(arr.len());
    let mut loaded = Vec::new();
    for item in arr {
        let Some(id) = item.get("id").and_then(|v| v.as_str()).filter(|s| !s.is_empty()) else {
            continue;
        };
        all.push(id.to_string());
        if item.get("state").and_then(|v| v.as_str()).is_some_and(|s| s.eq_ignore_ascii_case("loaded")) {
            loaded.push(id.to_string());
        }
    }
    (all, loaded)
}

/// Extract the active model identifier from llama.cpp `/props`.
pub fn parse_llamacpp_props(val: &Value) -> Option<String> {
    let raw = val
        .get("model_alias")
        .or_else(|| val.pointer("/default_generation_settings/model"))
        .or_else(|| val.get("model_path"))
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty())?;
    if raw.contains('/') {
        let base = Path::new(raw)
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or(raw)
            .trim_end_matches(".gguf");
        if !base.is_empty() {
            return Some(base.to_string());
        }
    }
    Some(raw.to_string())
}

/// Find a running external runtime serving `model_hint`, or matching `prefer_runtime`,
/// or the first healthy running external runtime as fallback.
pub async fn find_running_upstream(model_hint: Option<&str>, prefer_runtime: Option<&str>) -> Option<(String, u16)> {
    let probed = probe_external().await;
    let running: Vec<_> = probed.into_iter().filter(|r| r.running).collect();
    if running.is_empty() {
        return None;
    }
    // 1. Exact loaded model match on a running external runtime.
    if let Some(m) = model_hint {
        if let Some(rt) = running
            .iter()
            .find(|r| r.loaded_models.iter().any(|id| id == m || id.eq_ignore_ascii_case(m)))
        {
            return Some((rt.id.clone(), rt.port));
        }
        // 1b. Listed model match (e.g. Ollama / LM Studio on-demand load).
        if let Some(rt) = running
            .iter()
            .find(|r| r.models.iter().any(|id| id == m || id.eq_ignore_ascii_case(m)))
        {
            return Some((rt.id.clone(), rt.port));
        }
    }
    // 2. Explicitly preferred external runtime.
    if let Some(pref) = prefer_runtime {
        if let Some(rt) = running.iter().find(|r| r.id == pref) {
            return Some((rt.id.clone(), rt.port));
        }
    }
    // 3. First healthy running runtime (with loaded models preferred, then any models).
    let pick = running
        .iter()
        .find(|r| !r.loaded_models.is_empty())
        .or_else(|| running.iter().find(|r| !r.models.is_empty()))
        .or_else(|| running.first())?;
    Some((pick.id.clone(), pick.port))
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    use tokio::net::TcpListener;

    #[test]
    fn parses_openai_and_ollama_model_lists() {
        let oai = json!({ "object": "list", "data": [{ "id": "zen7-35b-a3b" }, { "id": "qwen4-35b" }, { "id": "zen6-nano" }] });
        assert_eq!(parse_model_ids(&oai), vec!["zen7-35b-a3b", "qwen4-35b", "zen6-nano"]);

        let ollama = json!({ "models": [{ "name": "qwen3:8b" }, { "model": "llama3.2" }] });
        assert_eq!(parse_model_ids(&ollama), vec!["qwen3:8b", "llama3.2"]);
    }

    #[test]
    fn parses_loopback_ports_only() {
        assert_eq!(parse_loopback_port("http://127.0.0.1:8000/v1"), Some(8000));
        assert_eq!(parse_loopback_port("http://localhost:11434"), Some(11434));
        assert_eq!(parse_loopback_port("http://192.168.1.10:8000"), None);
        assert_eq!(parse_loopback_port("https://api.example.com:443"), None);
    }

    #[test]
    fn parses_lmstudio_v0_loaded_models_and_llamacpp_props() {
        let lms = json!({
            "data": [
                { "id": "qwen/qwen4-35b-a3b", "state": "loaded", "compatibility_type": "mlx" },
                { "id": "qwen4-35b-a3b-dflash2", "state": "not-loaded", "compatibility_type": "gguf" }
            ]
        });
        let (all, loaded) = parse_lmstudio_v0_models(&lms);
        assert_eq!(all, vec!["qwen/qwen4-35b-a3b", "qwen4-35b-a3b-dflash2"]);
        assert_eq!(loaded, vec!["qwen/qwen4-35b-a3b"]);

        let props = json!({
            "default_generation_settings": { "model": "/models/zen7-flash-Q4_K_M.gguf" }
        });
        assert_eq!(parse_llamacpp_props(&props).as_deref(), Some("zen7-flash-Q4_K_M"));
    }

    #[test]
    fn reads_omlx_api_key_and_model_dirs_from_settings() {
        let tmp = tempfile::tempdir().unwrap();
        let settings = tmp.path().join("settings.json");
        std::fs::write(
            &settings,
            r#"{"auth":{"api_key":"omlx-secret-123"},"model":{"model_dirs":["/tmp/m1","/tmp/m2"],"model_dir":"/tmp/m1"}}"#,
        )
        .unwrap();
        assert_eq!(omlx_api_key_in(&settings).as_deref(), Some("omlx-secret-123"));
        assert_eq!(
            omlx_model_dirs_in(&settings),
            vec![PathBuf::from("/tmp/m1"), PathBuf::from("/tmp/m2")]
        );
    }

    async fn spawn_mock_http(
        handler: impl Fn(&str, &str) -> (u16, String) + Send + Sync + 'static,
    ) -> u16 {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let handler = std::sync::Arc::new(handler);
        tokio::spawn(async move {
            loop {
                let Ok((mut conn, _)) = listener.accept().await else { break };
                let h = handler.clone();
                tokio::spawn(async move {
                    let mut buf = vec![0u8; 4096];
                    let Ok(n) = conn.read(&mut buf).await else { return };
                    let req = String::from_utf8_lossy(&buf[..n]);
                    let path = req
                        .lines()
                        .next()
                        .and_then(|l| l.split_whitespace().nth(1))
                        .unwrap_or("/");
                    let (status, body) = h(path, &req);
                    let status_text = match status {
                        200 => "200 OK",
                        401 => "401 Unauthorized",
                        _ => "404 Not Found",
                    };
                    let resp = format!(
                        "HTTP/1.1 {status_text}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                        body.len()
                    );
                    let _ = conn.write_all(resp.as_bytes()).await;
                });
            }
        });
        port
    }

    #[tokio::test]
    async fn probes_lmstudio_ollama_llamacpp_omlx_and_offline_ports_concurrently() {
        // 1. Mock LM Studio (:1235 style) serving /api/v0/models + /v1/models
        let lms_port = spawn_mock_http(|path, _| match path {
            "/api/v0/models" => (
                200,
                json!({
                    "data": [
                        { "id": "qwen/qwen4-35b-a3b", "state": "loaded" },
                        { "id": "nvidia/nemotron-3.5", "state": "not-loaded" }
                    ]
                })
                .to_string(),
            ),
            "/v1/models" => (
                200,
                json!({
                    "data": [
                        { "id": "qwen/qwen4-35b-a3b" },
                        { "id": "nvidia/nemotron-3.5" }
                    ]
                })
                .to_string(),
            ),
            _ => (404, "{}".into()),
        })
        .await;

        // 2. Mock Ollama (:11434 style) serving /api/tags, /api/ps, /v1/models
        let ollama_port = spawn_mock_http(|path, _| match path {
            "/api/ps" => (200, json!({ "models": [{ "name": "qwen3:8b" }] }).to_string()),
            "/api/tags" => (
                200,
                json!({ "models": [{ "name": "qwen3:8b" }, { "name": "llama3.2:latest" }] }).to_string(),
            ),
            "/v1/models" => (200, json!({ "data": [{ "id": "qwen3:8b" }] }).to_string()),
            _ => (404, "{}".into()),
        })
        .await;

        // 3. Mock llama.cpp (:8080 style) serving /v1/models + /props
        let llama_port = spawn_mock_http(|path, _| match path {
            "/v1/models" => (200, json!({ "data": [{ "id": "zen7-flash" }] }).to_string()),
            "/props" => (
                200,
                json!({ "model_alias": "zen7-flash", "model_path": "/models/zen7-flash-Q4_K_M.gguf" }).to_string(),
            ),
            _ => (404, "{}".into()),
        })
        .await;

        // 4. Mock oMLX (:8000 style) requiring Authorization: Bearer <key>
        let omlx_port = spawn_mock_http(|path, req| {
            if path == "/v1/models" && req.contains("Authorization: Bearer test-omlx-key") {
                (200, json!({ "data": [{ "id": "mlx-community/Qwen4-35B-A3B-4bit" }] }).to_string())
            } else {
                (401, json!({ "error": { "message": "API key required" } }).to_string())
            }
        })
        .await;

        // 5. Find a guaranteed closed port for offline timing check.
        let closed_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let closed_port = closed_listener.local_addr().unwrap().port();
        drop(closed_listener);

        let specs = vec![
            RuntimeSpec {
                id: "omlx".into(),
                name: "oMLX".into(),
                host: "127.0.0.1".into(),
                port: omlx_port,
                anthropic_supported: true,
                kind: RuntimeKind::Omlx,
            },
            RuntimeSpec {
                id: "lmstudio-1235".into(),
                name: "LM Studio (:1235)".into(),
                host: "127.0.0.1".into(),
                port: lms_port,
                anthropic_supported: false,
                kind: RuntimeKind::LmStudio,
            },
            RuntimeSpec {
                id: "ollama".into(),
                name: "Ollama".into(),
                host: "127.0.0.1".into(),
                port: ollama_port,
                anthropic_supported: true,
                kind: RuntimeKind::Ollama,
            },
            RuntimeSpec {
                id: "llamacpp".into(),
                name: "llama.cpp (:8080)".into(),
                host: "127.0.0.1".into(),
                port: llama_port,
                anthropic_supported: true,
                kind: RuntimeKind::LlamaCpp,
            },
            RuntimeSpec {
                id: "vllm".into(),
                name: "vLLM".into(),
                host: "127.0.0.1".into(),
                port: closed_port,
                anthropic_supported: false,
                kind: RuntimeKind::OpenAi,
            },
        ];

        let t0 = std::time::Instant::now();
        let results = probe_specs(specs, "hanzo-engine", Some("test-omlx-key".into())).await;
        assert!(t0.elapsed() < Duration::from_secs(1), "probe stalled: {:?}", t0.elapsed());

        let omlx = results.iter().find(|r| r.id == "omlx").unwrap();
        assert!(omlx.running);
        assert_eq!(omlx.models, vec!["mlx-community/Qwen4-35B-A3B-4bit"]);
        assert_eq!(omlx.loaded_models, vec!["mlx-community/Qwen4-35B-A3B-4bit"]);

        let lms = results.iter().find(|r| r.id == "lmstudio-1235").unwrap();
        assert!(lms.running);
        assert_eq!(lms.loaded_models, vec!["qwen/qwen4-35b-a3b"]);
        assert_eq!(lms.models, vec!["qwen/qwen4-35b-a3b", "nvidia/nemotron-3.5"]);

        let ollama = results.iter().find(|r| r.id == "ollama").unwrap();
        assert!(ollama.running);
        assert_eq!(ollama.loaded_models, vec!["qwen3:8b"]);
        assert_eq!(ollama.models, vec!["qwen3:8b", "llama3.2:latest"]);

        let llama = results.iter().find(|r| r.id == "llamacpp").unwrap();
        assert!(llama.running);
        assert_eq!(llama.models, vec!["zen7-flash"]);
        assert_eq!(llama.loaded_models, vec!["zen7-flash"]);

        let vllm = results.iter().find(|r| r.id == "vllm").unwrap();
        assert!(!vllm.running);
        assert!(vllm.models.is_empty());
    }

    #[tokio::test]
    async fn rejects_non_engine_gateways_on_omlx_and_llamacpp_ports() {
        // Cloud gateway answering /v1/models with 200 but 404 on /api/status and /props.
        let gateway_port = spawn_mock_http(|path, _| match path {
            "/v1/models" => (
                200,
                json!({ "data": [{ "id": "aion-labs/aion-2.0" }, { "id": "enso-pro" }] }).to_string(),
            ),
            _ => (404, json!({ "error": "not found" }).to_string()),
        })
        .await;

        let specs = vec![
            RuntimeSpec {
                id: "omlx".into(),
                name: "oMLX".into(),
                host: "127.0.0.1".into(),
                port: gateway_port,
                anthropic_supported: true,
                kind: RuntimeKind::Omlx,
            },
            RuntimeSpec {
                id: "llamacpp".into(),
                name: "llama.cpp (:8080)".into(),
                host: "127.0.0.1".into(),
                port: gateway_port,
                anthropic_supported: true,
                kind: RuntimeKind::LlamaCpp,
            },
        ];
        let results = probe_specs(specs, "hanzo-engine", None).await;
        for rt in results {
            assert!(!rt.running, "{} must not misidentify a cloud gateway", rt.id);
            assert!(rt.loaded_models.is_empty());
        }
    }
}
