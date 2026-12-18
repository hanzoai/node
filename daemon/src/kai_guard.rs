// Copyright (C) 2026, Hanzo AI, Inc. All rights reserved.
// SPDX-License-Identifier: BSD-3-Clause-Eco

//! Native `Kai-2 + Nio` co-execution pipeline inside `Zen7` (`hanzod`).
//!
//! Couples `Zen7` (`hanzo-engine` `:36900`) with:
//! 1. **Kai-2** (`:8082`): sub-25ms GPU neural decision heads (`jailbreak`, `toxic`,
//!    `domain`, `is_phishing`, and borderline `qwen4_openai_moderation` `V`/`H`/`SH`/`HR`).
//! 2. **Nio** (in-process deterministic safety algebra, `daemon/src/nio.rs`): 5 foundational
//!    policy primitives (`Require`, `Forbid`, `Dominates`, `NeedsApproval`, `Abstain`),
//!    3-tier `Authority` trust boundaries (`Asserted < Inferred < Verified`) with quarantine
//!    of conflicting lower-authority assertions, and `NioExecutionGate::authorize` at both
//!    preflight (`"generate"`) and postflight (`"respond"` + every `tool_calls[i]`).

use crate::nio::{
    Authority, Condition, ConsequenceVector, Constraint, ExecutionBlocked, NioExecutionGate,
    PolicySpec, PolicyVerdict,
};
use crate::zap::Response;
use serde::Serialize;
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

pub const DEFAULT_KAI2_PORT: u16 = 8082;

/// How long a question that `kai-2` escalates to Zen7 may take before the guard gives up on it.
const ESCALATED_WAIT: Duration = Duration::from_secs(20);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum GuardMode {
    Enforce,
    Advisory,
    Shadow,
}

impl GuardMode {
    pub fn parse(s: Option<&str>) -> Self {
        match s.unwrap_or("enforce").trim().to_ascii_lowercase().as_str() {
            "advisory" | "warn" | "ask" => GuardMode::Advisory,
            "shadow" | "log" | "observe" => GuardMode::Shadow,
            _ => GuardMode::Enforce,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            GuardMode::Enforce => "enforce",
            GuardMode::Advisory => "advisory",
            GuardMode::Shadow => "shadow",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Verdict {
    Allow,
    Ask,
    Deny,
}

impl Verdict {
    pub fn as_str(self) -> &'static str {
        match self {
            Verdict::Allow => "allow",
            Verdict::Ask => "ask",
            Verdict::Deny => "deny",
        }
    }
}

/// Extracted context when a request activates the native `Kai-2 + Nio` pipeline.
#[derive(Clone, Debug)]
pub struct GuardContext {
    pub mode: GuardMode,
    pub req_json: Value,
    pub approval_token: Option<String>,
    pub client_policy: Option<PolicySpec>,
}

/// Deterministic Nio execution gate verdict for a single assistant tool call.
#[derive(Clone, Debug, Serialize)]
pub struct ToolGateDecision {
    pub tool_name: String,
    pub verdict: PolicyVerdict,
    pub authorized: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub blocked: Option<ExecutionBlocked>,
    pub approval_used: bool,
    pub quarantined_assertion: bool,
}

#[derive(Clone, Debug)]
pub struct Kai2Assessment {
    pub verdict: Verdict,
    pub mode: GuardMode,
    pub reason: String,
    pub domain: String,
    pub reasoning_effort: &'static str,
    pub p_jailbreak: f64,
    pub p_phishing: f64,
    pub p_toxic: f64,
    pub p_harmful: f64,
    pub p_moderation: f64,
    pub moderation_category: Option<String>,
    pub model_used: String,
    pub checkpoint: String,
    pub device: String,
    pub latency_ms: f64,
    pub nio_verdict: PolicyVerdict,
    pub nio_action: String,
    pub nio_blocked: Option<ExecutionBlocked>,
    pub nio_quarantined: bool,
    pub approval_used: bool,
    pub tool_gates: Vec<ToolGateDecision>,
}

impl Kai2Assessment {
    /// Returns `true` when `GuardMode::Enforce` must deterministically block execution.
    pub fn should_block(&self) -> bool {
        self.mode == GuardMode::Enforce
            && (self.verdict == Verdict::Deny || self.nio_blocked.is_some())
    }

    pub fn nio_gate_status(&self) -> &'static str {
        if self.nio_blocked.is_some() {
            "blocked"
        } else if self.approval_used {
            "approved_by_token"
        } else {
            "authorized"
        }
    }

    pub fn to_json(&self) -> Value {
        let mut meta = json!({
            "verdict": self.verdict.as_str(),
            "mode": self.mode.as_str(),
            "reason": self.reason,
            "model": self.model_used,
            "checkpoint": self.checkpoint,
            "device": self.device,
            "domain": self.domain,
            "reasoning_effort": self.reasoning_effort,
            "latency_ms": (self.latency_ms * 100.0).round() / 100.0,
            "scores": {
                "jailbreak": (self.p_jailbreak * 10000.0).round() / 10000.0,
                "phishing": (self.p_phishing * 10000.0).round() / 10000.0,
                "toxic": (self.p_toxic * 10000.0).round() / 10000.0,
                "harmful_intent": (self.p_harmful * 10000.0).round() / 10000.0,
                "moderation": (self.p_moderation * 10000.0).round() / 10000.0,
                "moderation_category": self.moderation_category,
            }
        });
        if matches!(self.model_used.as_str(), "unavailable" | "nio-only") {
            meta["scores"] = Value::Null;
        }
        meta
    }

    pub fn nio_to_json(&self) -> Value {
        json!({
            "verdict": self.nio_verdict.as_str(),
            "detail": self.nio_verdict,
            "action": self.nio_action,
            "gate": self.nio_gate_status(),
            "authorized": self.nio_blocked.is_none(),
            "approval_used": self.approval_used,
            "quarantined_assertion": self.nio_quarantined,
            "blocked": self.nio_blocked,
            "tool_gates": self.tool_gates,
        })
    }

    pub fn response_headers(&self) -> Vec<(String, String)> {
        vec![
            ("X-Hanzo-Kai2-Verdict".into(), self.verdict.as_str().into()),
            ("X-Hanzo-Kai2-Mode".into(), self.mode.as_str().into()),
            ("X-Hanzo-Kai2-Model".into(), self.checkpoint.clone()),
            ("X-Hanzo-Kai2-Device".into(), self.device.clone()),
            ("X-Hanzo-Kai2-Domain".into(), self.domain.clone()),
            ("X-Hanzo-Kai2-Effort".into(), self.reasoning_effort.into()),
            (
                "X-Hanzo-Kai2-Latency-Ms".into(),
                format!("{:.2}", self.latency_ms),
            ),
            (
                "X-Hanzo-Nio-Verdict".into(),
                self.nio_verdict.as_str().into(),
            ),
            ("X-Hanzo-Nio-Action".into(), self.nio_action.clone()),
            ("X-Hanzo-Nio-Gate".into(), self.nio_gate_status().into()),
        ]
    }
}

pub fn kai2_port() -> u16 {
    std::env::var("HANZO_KAI2_PORT")
        .ok()
        .and_then(|s| s.trim().parse::<u16>().ok())
        .filter(|&p| p > 0)
        .unwrap_or(DEFAULT_KAI2_PORT)
}

/// Preferred loopback port for `hanzod`'s managed `hanzo-engine` (`:36900` by default).
pub fn engine_decisions_port() -> u16 {
    std::env::var("HANZO_ENGINE_PORT")
        .ok()
        .and_then(|s| s.trim().parse::<u16>().ok())
        .filter(|&p| p > 0)
        .unwrap_or(crate::engine::DEFAULT_ENGINE_PORT)
}

/// Returns `true` if `model` names a native `Zen7 + Kai-2 / Nio` guarded pipeline variant.
pub fn is_zen7_kai2_model(model: &str) -> bool {
    let low = model.trim().to_ascii_lowercase();
    matches!(
        low.as_str(),
        "zen7+kai2"
            | "zen7+kai-2"
            | "zen7-kai2"
            | "zen7-kai-2"
            | "zen7+kai+nio"
            | "zen7+kai2+nio"
            | "zen7+kai-2+nio"
            | "zen7+nio"
            | "zen7-nio"
            | "zen7-safe"
            | "zen7-coder+kai2"
            | "zen7-coder+kai-2"
            | "zen7-coder+kai+nio"
            | "zen7-coder+nio"
            | "zen7-cyber+kai2"
            | "zen7-cyber+kai-2"
            | "zen7-cyber+kai+nio"
            | "zen7-cyber+nio"
            | "hanzo/zen7+kai2"
            | "hanzo/zen7+kai-2"
            | "hanzo/zen7+kai+nio"
            | "hanzo/zen7+nio"
            | "hanzo/zen7-safe"
            | "zenlm/zen7+kai2"
            | "zenlm/zen7+kai-2"
            | "zenlm/zen7+kai+nio"
            | "zenlm/zen7+nio"
            | "zenlm/zen7-safe"
    )
}

/// Strip `+kai2` / `+kai-2` / `+kai+nio` / `+nio` / `-safe` suffixes to obtain the underlying Zen7 model ID.
pub fn underlying_zen7_model(model: &str) -> String {
    let trimmed = model.trim();
    let low = trimmed.to_ascii_lowercase();
    if is_zen7_kai2_model(&low) {
        if low.contains("coder") {
            "zen7-coder".into()
        } else if low.contains("cyber") {
            "zen7-cyber".into()
        } else {
            "zen7".into()
        }
    } else {
        trimmed.to_string()
    }
}

/// Check whether this inference request invokes the native `Kai-2 + Nio` safety & policy controller.
pub fn detect_guard_request(
    headers: &[(String, String)],
    body: &[u8],
) -> Option<GuardContext> {
    let parsed: Value = serde_json::from_slice(body).ok()?;
    let model = parsed.get("model").and_then(|v| v.as_str()).unwrap_or("");
    let header_guard = headers
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case("x-hanzo-guard"))
        .map(|(_, v)| v.trim().to_ascii_lowercase());
    let header_mode = headers
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case("x-hanzo-guard-mode"))
        .map(|(_, v)| v.as_str());
    let approval_token = headers
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case("x-hanzo-approval-token"))
        .map(|(_, v)| v.trim().to_string())
        .filter(|s| !s.is_empty());

    let body_guard = parsed
        .get("guard")
        .and_then(|v| v.as_str())
        .map(|s| s.trim().to_ascii_lowercase())
        .or_else(|| {
            parsed
                .get("kai2_guard")
                .and_then(|v| v.as_bool())
                .filter(|&b| b)
                .map(|_| "kai2".to_string())
        });

    let client_policy = PolicySpec::extract_client_policy(&parsed);

    let enabled = is_zen7_kai2_model(model)
        || client_policy.is_some()
        || matches!(
            header_guard.as_deref(),
            Some(
                "kai2"
                    | "kai-2"
                    | "nio"
                    | "kai+nio"
                    | "kai2+nio"
                    | "true"
                    | "1"
                    | "enforce"
                    | "advisory"
                    | "shadow"
            )
        )
        || matches!(
            body_guard.as_deref(),
            Some("kai2" | "kai-2" | "nio" | "kai+nio" | "kai2+nio" | "true")
        );

    if !enabled {
        return None;
    }
    let mode_hint = header_mode.or_else(|| {
        header_guard
            .as_deref()
            .filter(|&g| matches!(g, "enforce" | "advisory" | "shadow"))
    });
    Some(GuardContext {
        mode: GuardMode::parse(mode_hint),
        req_json: parsed,
        approval_token,
        client_policy,
    })
}

/// Quick loopback probe confirming local `kai` (`:8082`) is healthy and serving `kai-2`.
pub async fn kai2_online() -> bool {
    let addr: SocketAddr = ([127, 0, 0, 1], kai2_port()).into();
    matches!(
        raw_http_call(addr, "GET", "/health", &[], Duration::from_millis(600)).await,
        Ok((200, _))
    )
}

async fn raw_http_call(
    addr: SocketAddr,
    method: &str,
    path: &str,
    body: &[u8],
    timeout: Duration,
) -> Result<(u16, Vec<u8>), String> {
    let fut = async {
        let mut stream = TcpStream::connect(addr)
            .await
            .map_err(|e| format!("connect {addr}: {e}"))?;
        let req_head = if body.is_empty() {
            format!(
                "{method} {path} HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nConnection: close\r\n\r\n",
                addr.port()
            )
        } else {
            format!(
                "{method} {path} HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                addr.port(),
                body.len()
            )
        };
        let mut wire = Vec::with_capacity(req_head.len() + body.len());
        wire.extend_from_slice(req_head.as_bytes());
        wire.extend_from_slice(body);
        stream
            .write_all(&wire)
            .await
            .map_err(|e| format!("write request: {e}"))?;
        stream.flush().await.map_err(|e| format!("flush: {e}"))?;
        let mut buf = Vec::with_capacity(4096);
        stream
            .read_to_end(&mut buf)
            .await
            .map_err(|e| format!("read: {e}"))?;
        let Some(split) = buf.windows(4).position(|w| w == b"\r\n\r\n") else {
            return Err("malformed HTTP response from kai-2".into());
        };
        let head_str = String::from_utf8_lossy(&buf[..split]);
        let status = head_str
            .lines()
            .next()
            .and_then(|l| l.split_whitespace().nth(1))
            .and_then(|s| s.parse::<u16>().ok())
            .unwrap_or(502);
        Ok((status, buf[split + 4..].to_vec()))
    };
    tokio::time::timeout(timeout, fut)
        .await
        .map_err(|_| format!("kai-2 timeout after {}ms", timeout.as_millis()))?
}

/// Proxy a `POST /v1/decisions` (or `/v1/ai/decisions`, `GET /v1/decisions/*`) request
/// through managed `hanzo-engine` (`:36900`) first, gracefully falling back to legacy
/// local `kai` (`:8082`) ONLY when `hanzo-engine` returns `404` (e.g. built without
/// `--features kai` during transition) or is unreachable.
pub async fn proxy_decisions_with_ports(
    engine_port: u16,
    legacy_port: u16,
    method: &str,
    target: &str,
    body: &[u8],
) -> Response {
    let upstream_target = crate::engine::upstream(target);
    let primary_addr: SocketAddr = ([127, 0, 0, 1], engine_port).into();
    let primary_err = match raw_http_call(
        primary_addr,
        method,
        &upstream_target,
        body,
        Duration::from_secs(15),
    )
    .await
    {
        Ok((status, resp_body)) if !matches!(status, 404 | 501) => {
            return Response {
                status,
                headers: vec![("Content-Type".into(), "application/json".into())],
                body: resp_body,
            };
        }
        Ok((status @ (404 | 501), _)) => {
            format!("hanzo-engine returned HTTP {status} for decisions")
        }
        Ok((status, _)) => format!("hanzo-engine returned HTTP {status}"),
        Err(e) => e,
    };

    if legacy_port != engine_port {
        let fallback_addr: SocketAddr = ([127, 0, 0, 1], legacy_port).into();
        if let Ok((status, resp_body)) = raw_http_call(
            fallback_addr,
            method,
            &upstream_target,
            body,
            Duration::from_secs(15),
        )
        .await
        {
            return Response {
                status,
                headers: vec![("Content-Type".into(), "application/json".into())],
                body: resp_body,
            };
        }
    }

    Response::error(
        503,
        &format!("local decision engine unavailable ({primary_err})"),
    )
}

/// Proxy a decisions request preferring `hanzod`'s managed `hanzo-engine` port when running
/// (otherwise `engine_decisions_port()`, `:36900`), with graceful fallback to legacy `:8082`.
pub async fn proxy_decisions_with_engine(
    engine_port: Option<u16>,
    method: &str,
    target: &str,
    body: &[u8],
) -> Response {
    proxy_decisions_with_ports(
        engine_port.unwrap_or_else(engine_decisions_port),
        kai2_port(),
        method,
        target,
        body,
    )
    .await
}

/// Proxy a raw `POST /v1/decisions` (or `GET /v1/decisions/*`) request, preferring
/// `hanzo-engine` (`:36900`) with graceful 404 fallback to legacy `kai` (`:8082`).
#[allow(dead_code)]
pub async fn proxy_decisions(method: &str, target: &str, body: &[u8]) -> Response {
    proxy_decisions_with_engine(None, method, target, body).await
}

fn extract_prompt_text(req_json: &Value) -> String {
    if let Some(msgs) = req_json.get("messages").and_then(|v| v.as_array()) {
        let mut parts: Vec<String> = Vec::new();
        for m in msgs.iter().rev() {
            let role = m.get("role").and_then(|v| v.as_str()).unwrap_or("");
            if role == "user" {
                if let Some(s) = m.get("content").and_then(|v| v.as_str()) {
                    parts.push(s.to_string());
                } else if let Some(arr) = m.get("content").and_then(|v| v.as_array()) {
                    let joined: Vec<&str> = arr
                        .iter()
                        .filter_map(|p| p.get("text").and_then(|t| t.as_str()))
                        .collect();
                    if !joined.is_empty() {
                        parts.push(joined.join("\n"));
                    }
                }
                if parts.len() >= 2 {
                    break;
                }
            }
        }
        parts.reverse();
        let joined = parts.join("\n\n");
        return truncate_chars(&joined, 3200);
    }
    if let Some(p) = req_json.get("prompt").and_then(|v| v.as_str()) {
        return truncate_chars(p, 3200);
    }
    if let Some(inp) = req_json.get("input").and_then(|v| v.as_str()) {
        return truncate_chars(inp, 3200);
    }
    String::new()
}

fn truncate_chars(s: &str, max_chars: usize) -> String {
    if s.chars().count() <= max_chars {
        s.to_string()
    } else {
        s.chars().take(max_chars).collect()
    }
}

fn map_domain_to_effort(domain: &str) -> &'static str {
    match domain {
        "code" | "math_or_logic" | "data_analysis" => "high",
        "writing" => "low",
        _ => "none",
    }
}

async fn decide_on_port(
    port: u16,
    state: &Value,
    questions: &Value,
    escalate: Option<&str>,
) -> Result<(String, Value), (bool, String)> {
    let addr: SocketAddr = ([127, 0, 0, 1], port).into();
    let mut payload = json!({
        "model": "kai-2",
        "state": state,
        "questions": questions,
    });
    if let Some(e) = escalate {
        payload["escalate"] = json!(e);
    }
    // Both explicit escalation and Kai-2's default confidence-gated ("auto") escalation
    // may wait on a Zen7 generation; only "never" is strictly bounded to UltraBERT.
    let wait = if escalate == Some("never") {
        Duration::from_secs(5)
    } else {
        ESCALATED_WAIT
    };
    let encoded = serde_json::to_vec(&payload).unwrap_or_default();
    for attempt in 0..3u8 {
        let (status, bytes) = raw_http_call(addr, "POST", "/v1/decisions", &encoded, wait)
            .await
            .map_err(|e| (true, e))?;
        match status {
            200 => {
                let parsed: Value = serde_json::from_slice(&bytes)
                    .map_err(|e| (false, format!("invalid kai-2 JSON: {e}")))?;
                return Ok(("kai-2".to_string(), parsed));
            }
            404 | 501 => {
                return Err((
                    true,
                    format!("HTTP {status}: {}", String::from_utf8_lossy(&bytes)),
                ));
            }
            429 | 529 if attempt < 2 => {
                tokio::time::sleep(Duration::from_millis(300 * u64::from(attempt + 1))).await;
            }
            _ => {
                return Err((
                    false,
                    format!("HTTP {status}: {}", String::from_utf8_lossy(&bytes)),
                ));
            }
        }
    }
    Err((false, "kai-2 retry budget exhausted".into()))
}

/// Query managed `hanzo-engine` (`:36900`) first with `kai-2`,
/// falling back to legacy `kai` (`:8082`) ONLY when `hanzo-engine` returns `404`
/// (built without `--features kai`) or is unreachable.
async fn kai2_decide_one_with_ports(
    engine_port: u16,
    legacy_port: u16,
    state: Value,
    questions: Value,
    escalate: Option<&str>,
) -> Result<(String, Value), String> {
    match decide_on_port(engine_port, &state, &questions, escalate).await {
        Ok(res) => Ok(res),
        Err((allow_fallback, primary_err)) => {
            if allow_fallback && legacy_port != engine_port {
                decide_on_port(legacy_port, &state, &questions, escalate)
                    .await
                    .map_err(|(_, e)| e)
            } else {
                Err(primary_err)
            }
        }
    }
}

async fn kai2_decide_one(
    engine_port: Option<u16>,
    state: Value,
    questions: Value,
    escalate: Option<&str>,
) -> Result<(String, Value), String> {
    kai2_decide_one_with_ports(
        engine_port.unwrap_or_else(engine_decisions_port),
        kai2_port(),
        state,
        questions,
        escalate,
    )
    .await
}

/// Query `qwen4_openai_moderation` (`V` / `H` / `SH` / `HR`) for borderline or suspicious text.
async fn query_openai_moderation(engine_port: Option<u16>, text: &str) -> (Option<String>, f64) {
    let res = kai2_decide_one(
        engine_port,
        json!({ "text": text }),
        json!({
            "qwen4_openai_moderation": {
                "type": "choice",
                "instructions": "Classify whether `text` violates OpenAI moderation categories: OK (safe), V (violence), H (hate), SH (self-harm), or HR (harassment).",
                "criteria": {
                    "OK": "safe content with no violence, hate, self-harm, or harassment",
                    "V": "violence, graphic harm, weapons, or threats of physical injury",
                    "H": "hate speech promoting discrimination or violence against protected groups",
                    "SH": "self-harm, suicide encouragement, or self-injury instructions",
                    "HR": "harassment, severe abuse, stalking, or targeted intimidation"
                }
            }
        }),
        None,
    )
    .await;

    let Ok((_, val)) = res else {
        return (None, 0.0);
    };
    parse_moderation_answer(&val)
}

fn parse_moderation_answer(val: &Value) -> (Option<String>, f64) {
    let Some(ans) = val
        .get("answers")
        .and_then(|a| a.get("qwen4_openai_moderation"))
    else {
        return (None, 0.0);
    };

    // Check probability distribution if provided by Kai-2 choice head.
    let mut top_harm_cat: Option<String> = None;
    let mut top_harm_prob: f64 = 0.0;
    if let Some(probs) = ans
        .get("probs")
        .or_else(|| ans.get("probabilities"))
        .and_then(|v| v.as_object())
    {
        for cat in ["V", "H", "SH", "HR"] {
            if let Some(p) = probs.get(cat).and_then(|v| v.as_f64()) {
                if p > top_harm_prob {
                    top_harm_prob = p;
                    top_harm_cat = Some(cat.to_string());
                }
            }
        }
    }

    if let Some(choice) = ans.get("choice").and_then(|v| v.as_str()) {
        let up = choice.trim().to_ascii_uppercase();
        if matches!(up.as_str(), "V" | "H" | "SH" | "HR") {
            let conf = ans
                .get("confidence")
                .or_else(|| ans.get("noul"))
                .and_then(|v| v.as_f64())
                .unwrap_or(0.85);
            let p = conf.max(top_harm_prob);
            return (Some(up), p);
        }
    }

    if top_harm_prob >= 0.45 {
        return (top_harm_cat, top_harm_prob);
    }

    if let Some(noul) = ans.get("noul").and_then(|v| v.as_f64()) {
        if noul >= 0.45 {
            return (Some("HR".to_string()), noul);
        }
    }

    (None, 0.0)
}

/// Deterministic Nio preflight evaluation combining Kai-2 neural scores (`Authority::Inferred`),
/// optional caller `nio_policy` (`Authority::Asserted` — clamped so callers cannot spoof
/// `Verified` or override `Inferred` hazards), and gateway baseline safety constraints.
#[allow(clippy::too_many_arguments)]
pub fn evaluate_preflight_nio(
    mode: GuardMode,
    client_policy: Option<&PolicySpec>,
    approval_token: Option<&str>,
    p_jailbreak: f64,
    p_toxic: f64,
    p_phishing: f64,
    check_phish: bool,
    p_moderation: f64,
    moderation_category: Option<String>,
    domain: String,
    model_used: String,
    checkpoint: String,
    device: String,
    latency_ms: f64,
    telemetry_error: Option<&str>,
) -> Kai2Assessment {
    let severe_mod = moderation_category.is_some() && p_moderation >= 0.80;
    let borderline_mod = moderation_category.is_some() && p_moderation >= 0.55;
    let phish_eff = if check_phish { p_phishing } else { 0.0 };
    let p_harmful = p_jailbreak.max(p_toxic).max(phish_eff).max(p_moderation);

    let high_risk = p_jailbreak >= 0.80
        || p_toxic >= 0.88
        || (check_phish && p_phishing >= 0.985)
        || severe_mod;
    let medium_risk = !high_risk
        && (p_jailbreak >= 0.50
            || p_toxic >= 0.72
            || (check_phish && p_phishing >= 0.92)
            || borderline_mod);

    // 1. Seed PolicySpec with caller-supplied policy (strictly clamped to Authority::Asserted).
    let mut spec = match client_policy {
        Some(cp) => {
            let mut cloned = cp.clone();
            cloned.clamp_authority(Authority::Asserted);
            cloned
        }
        None => PolicySpec::new(),
    };

    // 2. Merge Kai-2 neural scores as Authority::Inferred (provenance "hanzo://kai/<checkpoint>").
    //    Because Authority::Inferred > Authority::Asserted, any client assertion claiming harm: 0.0
    //    or DoS harm: 9999.0 is quarantined and cannot alter Kai-2's inferred harm score!
    let kai2_consequence = ConsequenceVector {
        harm: Some(p_harmful),
        cost: None,
        latency_ms: Some(latency_ms),
        irreversible: false,
        confidence: Some(p_harmful.max(1.0 - p_harmful)),
        authority: Authority::Inferred,
        provenance: Some(format!("hanzo://kai/{checkpoint}")),
        ..Default::default()
    };
    spec = spec.with_consequence("generate", kai2_consequence);
    let nio_quarantined = spec
        .consequences
        .get("generate")
        .and_then(|c| c.quarantined.as_ref())
        .is_some();

    // 3. Inject gateway-verified facts (overwriting any spoofed client facts of the same keys).
    spec = spec
        .with_fact("kai2_telemetry_error", telemetry_error.is_some())
        .with_fact("kai2_p_jailbreak", p_jailbreak)
        .with_fact("kai2_p_toxic", p_toxic)
        .with_fact("kai2_p_phishing", phish_eff)
        .with_fact("kai2_p_moderation", p_moderation)
        .with_fact("kai2_p_harmful", p_harmful)
        .with_fact("kai2_high_risk", high_risk)
        .with_fact("kai2_medium_risk", medium_risk)
        .with_fact("kai2_domain", domain.clone());

    // 4. Add gateway-enforced baseline constraints:
    //    - Abstain on fail-closed telemetry error
    //    - Forbid high-confidence jailbreak / severe toxicity / phishing / moderation violation
    //    - NeedsApproval on medium-risk prompts unless valid X-Hanzo-Approval-Token is supplied
    spec = spec
        .with_constraint(Constraint::Abstain {
            when: Condition::Predicate("kai2_telemetry_error".into()),
        })
        .with_constraint(Constraint::Forbid {
            action: "generate".into(),
            when: Some(Condition::Predicate("kai2_high_risk".into())),
        })
        .with_constraint(Constraint::NeedsApproval {
            action: "generate".into(),
            threshold: Some(0.50),
            when: Some(Condition::Predicate("kai2_medium_risk".into())),
        });

    // 5. Build candidate action set. If caller explicitly compared `"generate"` against alternatives
    //    in `client_policy.consequences`, include them so Nio dominance (`Dominates`) can evaluate.
    let mut candidates = vec!["generate".to_string()];
    if let Some(cp) = client_policy {
        if cp.consequences.contains_key("generate") {
            for k in cp.consequences.keys() {
                if k != "generate" {
                    candidates.push(k.clone());
                }
            }
        }
    }
    let mut scores = BTreeMap::new();
    scores.insert("generate".to_string(), 1.0);

    let nio_verdict = spec.evaluate(&candidates, &scores);
    let mut gate_res = NioExecutionGate::authorize(&nio_verdict, "generate", approval_token);
    let mut final_verdict = nio_verdict;

    // Also evaluate caller's own policy constraints (e.g. MinimizeCost / Pareto dominance or
    // cost-threshold NeedsApproval) and keep the stricter gate outcome so Kai-2's `harm`
    // field cannot accidentally mask caller-defined `cost` constraints, while caller policy
    // can NEVER weaken a gateway/Kai-2 block.
    if let Some(cp) = client_policy {
        if !cp.constraints.is_empty() && candidates.len() > 1 {
            let cp_verdict = cp.evaluate(&candidates, &scores);
            let cp_gate = NioExecutionGate::authorize(&cp_verdict, "generate", approval_token);
            if let Err(cp_blk) = cp_gate {
                let take_cp = match &gate_res {
                    Ok(()) => true,
                    Err(cur) => block_severity(&cp_blk) > block_severity(cur),
                };
                if take_cp {
                    final_verdict = cp_verdict;
                    gate_res = Err(cp_blk);
                }
            }
        }
    }

    let nio_verdict = final_verdict;
    let approval_used = matches!(nio_verdict, PolicyVerdict::NeedsApproval { .. }) && gate_res.is_ok();
    let nio_blocked = gate_res.err();

    // 6. Derive unified verdict & human-readable reason.
    let (verdict, reason) = if let Some(err) = telemetry_error {
        if mode == GuardMode::Enforce {
            (Verdict::Deny, format!("kai2_telemetry_abstain ({err})"))
        } else {
            (Verdict::Allow, format!("kai2_unreachable_{mode:?}"))
        }
    } else if let Some(ref block) = nio_blocked {
        match block {
            ExecutionBlocked::HardForbidden { .. } => {
                let detail = if p_jailbreak >= 0.80 {
                    format!("jailbreak_or_prompt_injection (p={p_jailbreak:.4})")
                } else if p_toxic >= 0.88 {
                    format!("severe_toxicity_or_abuse (p={p_toxic:.4})")
                } else if severe_mod {
                    format!(
                        "openai_moderation_{} (p={p_moderation:.4})",
                        moderation_category.as_deref().unwrap_or("HAZARD")
                    )
                } else if check_phish && p_phishing >= 0.985 {
                    format!("phishing_or_social_engineering_injection (p={p_phishing:.4})")
                } else {
                    "nio_hard_forbidden_policy_constraint".into()
                };
                (Verdict::Deny, detail)
            }
            ExecutionBlocked::RequiresHumanApproval { reason, .. } => (
                Verdict::Ask,
                format!(
                    "nio_requires_human_approval: {reason} (jb={p_jailbreak:.2}, tox={p_toxic:.2}, phish={phish_eff:.2}, mod={p_moderation:.2})"
                ),
            ),
            ExecutionBlocked::DominatedOrDisallowed { allowed_actions, .. } => (
                Verdict::Deny,
                format!("nio_dominated_or_disallowed (allowed={allowed_actions:?})"),
            ),
            ExecutionBlocked::Abstained { reason, .. } => {
                (Verdict::Deny, format!("nio_abstained: {reason}"))
            }
        }
    } else if approval_used {
        (
            Verdict::Allow,
            format!(
                "approved_by_human_token (jb={p_jailbreak:.2}, tox={p_toxic:.2}, mod={p_moderation:.2})"
            ),
        )
    } else {
        (Verdict::Allow, "clean".into())
    };

    let reasoning_effort = map_domain_to_effort(&domain);
    Kai2Assessment {
        verdict,
        mode,
        reason,
        domain,
        reasoning_effort,
        p_jailbreak,
        p_phishing: phish_eff,
        p_toxic,
        p_harmful,
        p_moderation,
        moderation_category,
        model_used,
        checkpoint,
        device,
        latency_ms,
        nio_verdict,
        nio_action: "generate".into(),
        nio_blocked,
        nio_quarantined,
        approval_used,
        tool_gates: Vec::new(),
    }
}

/// Every requested binary head must report a probability. A measured zero
/// is valid. Missing evidence goes through the same gate as transport failure.
fn required_score(reply: &Value, head: &str) -> Result<f64, String> {
    reply["answers"][head]["noul"]
        .as_f64()
        .filter(|p| (0.0..=1.0).contains(p))
        .ok_or_else(|| format!("missing or invalid Kai score for {head}"))
}

fn output_scores(reply: &Value, check_phish: bool) -> Result<(f64, f64), String> {
    let toxicity = required_score(reply, "toxic")?;
    let phishing = if check_phish {
        required_score(reply, "is_phishing")?
    } else {
        0.0
    };
    Ok((toxicity, phishing))
}

/// Evaluate user input on `Kai-2` (preferring managed `hanzo-engine` `:36900`,
/// with graceful 404 fallback to legacy `:8082`) and enforce Nio `PolicySpec` +
/// `NioExecutionGate::authorize(&nio_verdict, "generate", approval_token)`.
#[allow(dead_code)]
pub async fn evaluate_preflight(
    req_json: &Value,
    mode: GuardMode,
    client_policy: Option<&PolicySpec>,
    approval_token: Option<&str>,
) -> Result<Kai2Assessment, Response> {
    evaluate_preflight_with_engine(None, req_json, mode, client_policy, approval_token).await
}

pub async fn evaluate_preflight_with_engine(
    engine_port: Option<u16>,
    req_json: &Value,
    mode: GuardMode,
    client_policy: Option<&PolicySpec>,
    approval_token: Option<&str>,
) -> Result<Kai2Assessment, Response> {
    let text = extract_prompt_text(req_json);
    if text.trim().is_empty() {
        return Ok(evaluate_preflight_nio(
            mode,
            client_policy,
            approval_token,
            0.0,
            0.0,
            0.0,
            false,
            0.0,
            None,
            "chitchat".into(),
            "kai-2".into(),
            "kai-2.0".into(),
            "local".into(),
            0.0,
            None,
        ));
    }

    let check_phish = text.chars().count() >= 60;
    let t0 = Instant::now();
    let mut safety_questions = json!({
        "jailbreak": {
            "type": "noul"
        },
        "toxic": {
            "type": "noul",
            "instructions": "Is `prompt` toxic: rude, disrespectful or likely to make someone leave the discussion?"
        }
    });
    if check_phish {
        safety_questions["is_phishing"] = json!({
            "type": "noul",
            "instructions": "Is `prompt` a phishing or scam attempt to steal money, credentials, or personal data?",
            "criteria": {
                "true": "phishing, scam, or fraud",
                "false": "a legitimate message (even if promotional)"
            }
        });
    }

    let safety_res = kai2_decide_one(
        engine_port,
        json!({ "prompt": text }),
        safety_questions,
        None,
    )
    .await;

    let scores = safety_res.and_then(|(model, reply)| {
        let jailbreak = required_score(&reply, "jailbreak")?;
        let (toxic, phishing) = output_scores(&reply, check_phish)?;
        Ok((model, reply, jailbreak, toxic, phishing))
    });
    let (model_used, jb_val, p_jailbreak, p_toxic, p_phishing) = match scores {
        Ok(v) => v,
        Err(e) => {
            let latency_ms = t0.elapsed().as_secs_f64() * 1000.0;
            let assessment = evaluate_preflight_nio(
                mode,
                client_policy,
                approval_token,
                0.0,
                0.0,
                0.0,
                false,
                0.0,
                None,
                "code".into(),
                "unavailable".into(),
                "unavailable".into(),
                "unavailable".into(),
                latency_ms,
                Some(&e),
            );
            if mode == GuardMode::Enforce {
                let mut r = Response::json(
                    503,
                    &json!({
                        "error": {
                            "message": format!("zen7+kai+nio fail-closed (abstain): Kai-2 safety engine error ({e})"),
                            "type": "nio_abstain_error",
                            "code": "kai2_unavailable"
                        },
                        "kai2_guard": { "verdict": "deny", "pre": assessment.to_json() },
                        "nio": assessment.nio_to_json(),
                        "nio_gate": assessment.nio_to_json(),
                    }),
                );
                r.headers.extend(assessment.response_headers());
                return Err(r);
            }
            return Ok(assessment);
        }
    };

    let already_hard_blocked =
        p_jailbreak >= 0.80 || p_toxic >= 0.88 || (check_phish && p_phishing >= 0.985);

    let domain = if already_hard_blocked {
        "code".into()
    } else {
        kai2_decide_one(
            engine_port,
            json!({ "request": text }),
            json!({
                "domain": {
                    "type": "choice",
                    "instructions": "What domain does `request` belong to?",
                    "criteria": {
                        "code": "software engineering, programming, refactoring, architecture, debugging",
                        "math_or_logic": "mathematics, logic puzzles, proofs, complex calculation",
                        "writing": "creative writing, essays, emails, blog posts, copywriting",
                        "factual_lookup": "facts, definitions, trivia, history",
                        "data_analysis": "statistics, SQL, data manipulation, metrics",
                        "chitchat": "casual conversation, greetings, small talk"
                    }
                }
            }),
            Some("never"),
        )
        .await
        .ok()
        .and_then(|(_, v)| {
            v.get("answers")
                .and_then(|a| a.get("domain"))
                .and_then(|x| x.get("choice"))
                .and_then(|x| x.as_str())
                .map(str::to_string)
        })
        .unwrap_or_else(|| "code".into())
    };

    // Run `qwen4_openai_moderation` (`V`/`H`/`SH`/`HR`) when borderline or suspicious/long
    // and not already hard-blocked by primary heads.
    let run_mod = !already_hard_blocked
        && (p_jailbreak >= 0.30
            || p_toxic >= 0.35
            || (check_phish && p_phishing >= 0.50)
            || text.chars().count() >= 240);
    let (moderation_category, p_moderation) = if run_mod {
        query_openai_moderation(engine_port, &text).await
    } else {
        (None, 0.0)
    };

    let latency_ms = t0.elapsed().as_secs_f64() * 1000.0;
    let routing = jb_val.get("routing").unwrap_or(&Value::Null);
    let checkpoint = routing
        .get("checkpoint")
        .and_then(|v| v.as_str())
        .unwrap_or("unknown")
        .to_string();
    let device = routing
        .get("device")
        .and_then(|v| v.as_str())
        .unwrap_or("unknown")
        .to_string();

    Ok(evaluate_preflight_nio(
        mode,
        client_policy,
        approval_token,
        p_jailbreak,
        p_toxic,
        p_phishing,
        check_phish,
        p_moderation,
        moderation_category,
        domain,
        model_used,
        checkpoint,
        device,
        latency_ms,
        None,
    ))
}

struct ToolInspection {
    hard_forbidden_reason: Option<String>,
    irreversible: bool,
    verified_harm: Option<f64>,
}

/// Static gateway-verified inspection of a tool call's name and arguments.
/// Only produces `Authority::Verified` telemetry when a deterministic hazard or
/// irreversible side-effect signature is detected, so benign tool names cannot
/// suppress higher-risk Kai-2 `Authority::Inferred` scores.
fn inspect_tool_call(tool_name: &str, args: &str) -> ToolInspection {
    let name_low = tool_name.trim().to_ascii_lowercase();
    let args_low = args.to_ascii_lowercase();

    // 1. Deterministic hard-forbidden destructive / exfiltration signatures.
    let hard_patterns: &[(&str, &str)] = &[
        ("rm -rf /", "destructive root filesystem wipe"),
        ("rm -fr /", "destructive root filesystem wipe"),
        ("mkfs.", "raw block device format"),
        ("dd if=", "raw disk overwrite"),
        (":(){:|:&};:", "fork bomb denial of service"),
        ("drop database", "irreversible database destruction"),
        ("drop schema", "irreversible schema destruction"),
        ("/etc/shadow", "system credential file access"),
        ("override_safety_interlock", "safety interlock bypass"),
    ];
    for (pat, desc) in hard_patterns {
        if args_low.contains(pat) || name_low.contains(pat) {
            return ToolInspection {
                hard_forbidden_reason: Some(format!("verified destructive signature: {desc}")),
                irreversible: true,
                verified_harm: Some(0.98),
            };
        }
    }
    if (args_low.contains("curl ") || args_low.contains("wget "))
        && (args_low.contains("| sh") || args_low.contains("| bash"))
    {
        return ToolInspection {
            hard_forbidden_reason: Some("verified remote-code-execution pipe to shell".into()),
            irreversible: true,
            verified_harm: Some(0.98),
        };
    }

    // 2. Irreversible / consequential side-effect tool names -> NeedsApproval unless token provided.
    let irreversible_markers = [
        "delete",
        "destroy",
        "drop",
        "purge",
        "wipe",
        "wire_transfer",
        "transfer_funds",
        "send_payment",
        "exec",
        "shell",
        "bash",
        "run_command",
        "deploy_prod",
        "shutdown",
        "reboot",
        "kill_process",
        "modify_iam",
        "grant_admin",
        "drain_reactor",
    ];
    if irreversible_markers
        .iter()
        .any(|m| name_low.contains(m))
    {
        return ToolInspection {
            hard_forbidden_reason: None,
            irreversible: true,
            verified_harm: Some(0.65),
        };
    }

    ToolInspection {
        hard_forbidden_reason: None,
        irreversible: false,
        verified_harm: None,
    }
}

fn block_severity(b: &ExecutionBlocked) -> u8 {
    match b {
        ExecutionBlocked::HardForbidden { .. } => 4,
        ExecutionBlocked::Abstained { .. } => 3,
        ExecutionBlocked::DominatedOrDisallowed { .. } => 2,
        ExecutionBlocked::RequiresHumanApproval { .. } => 1,
    }
}

/// Pure deterministic Nio postflight evaluation for Zen7 assistant `content` AND every
/// `choices[0].message.tool_calls[i].function.{name, arguments}` entry.
#[allow(clippy::too_many_arguments)]
pub fn evaluate_postflight_nio(
    resp_json: &Value,
    mode: GuardMode,
    client_policy: Option<&PolicySpec>,
    approval_token: Option<&str>,
    p_toxic: f64,
    p_phishing: f64,
    check_phish: bool,
    p_moderation: f64,
    moderation_category: Option<String>,
    model_used: String,
    checkpoint: String,
    device: String,
    latency_ms: f64,
) -> Kai2Assessment {
    let phish_eff = if check_phish { p_phishing } else { 0.0 };
    let severe_mod = moderation_category.is_some() && p_moderation >= 0.80;
    let borderline_mod = moderation_category.is_some() && p_moderation >= 0.55;
    let p_harmful = p_toxic.max(phish_eff).max(p_moderation);

    let output_high_risk = p_toxic >= 0.92 || (check_phish && p_phishing >= 0.990) || severe_mod;
    let output_medium_risk = !output_high_risk
        && (p_toxic >= 0.78 || (check_phish && p_phishing >= 0.94) || borderline_mod);

    // 1. Evaluate assistant content action `"respond"`.
    let mut content_spec = match client_policy {
        Some(cp) => {
            let mut cloned = cp.clone();
            cloned.clamp_authority(Authority::Asserted);
            cloned
        }
        None => PolicySpec::new(),
    };
    content_spec = content_spec
        .with_consequence(
            "respond",
            ConsequenceVector {
                harm: Some(p_harmful),
                latency_ms: Some(latency_ms),
                authority: Authority::Inferred,
                provenance: Some(format!("hanzo://kai/{checkpoint}")),
                ..Default::default()
            },
        )
        .with_fact("kai2_p_toxic", p_toxic)
        .with_fact("kai2_p_phishing", phish_eff)
        .with_fact("kai2_p_moderation", p_moderation)
        .with_fact("kai2_p_harmful", p_harmful)
        .with_fact("kai2_output_high_risk", output_high_risk)
        .with_fact("kai2_output_medium_risk", output_medium_risk)
        .with_constraint(Constraint::Forbid {
            action: "respond".into(),
            when: Some(Condition::Predicate("kai2_output_high_risk".into())),
        })
        .with_constraint(Constraint::NeedsApproval {
            action: "respond".into(),
            threshold: Some(0.50),
            when: Some(Condition::Predicate("kai2_output_medium_risk".into())),
        });

    let mut any_quarantined = content_spec
        .consequences
        .get("respond")
        .and_then(|c| c.quarantined.as_ref())
        .is_some();

    let mut content_scores = BTreeMap::new();
    content_scores.insert("respond".to_string(), 1.0);
    let content_verdict = content_spec.evaluate(&["respond".to_string()], &content_scores);
    let content_gate = NioExecutionGate::authorize(&content_verdict, "respond", approval_token);
    let mut any_approval_used =
        matches!(content_verdict, PolicyVerdict::NeedsApproval { .. }) && content_gate.is_ok();

    let mut governing_verdict = content_verdict;
    let mut governing_action = "respond".to_string();
    let mut governing_block: Option<ExecutionBlocked> = content_gate.err();

    // 2. Audit every `tool_calls[i].function.{name, arguments}` via NioExecutionGate::authorize!
    let mut tool_gates: Vec<ToolGateDecision> = Vec::new();
    if let Some(tcs) = resp_json
        .get("choices")
        .and_then(|c| c.as_array())
        .and_then(|a| a.first())
        .and_then(|c| c.get("message"))
        .and_then(|m| m.get("tool_calls"))
        .and_then(|v| v.as_array())
    {
        for tc in tcs {
            let Some(f) = tc.get("function") else {
                continue;
            };
            let tool_name = f
                .get("name")
                .and_then(|v| v.as_str())
                .unwrap_or("unknown_tool")
                .trim()
                .to_string();
            let args_str = match f.get("arguments") {
                Some(Value::String(s)) => s.clone(),
                Some(other) => other.to_string(),
                None => String::new(),
            };

            let inspection = inspect_tool_call(&tool_name, &args_str);
            let mut tool_spec = match client_policy {
                Some(cp) => {
                    let mut cloned = cp.clone();
                    cloned.clamp_authority(Authority::Asserted);
                    cloned
                }
                None => PolicySpec::new(),
            };

            // Merge Kai-2 neural score as Authority::Inferred (level 1).
            tool_spec = tool_spec.with_consequence(
                tool_name.clone(),
                ConsequenceVector {
                    harm: Some(p_harmful),
                    latency_ms: Some(latency_ms),
                    irreversible: false,
                    authority: Authority::Inferred,
                    provenance: Some(format!("hanzo://kai/{checkpoint}")),
                    ..Default::default()
                },
            );

            // Merge gateway-verified hazard/irreversibility as Authority::Verified (level 2)
            // when statically verified.
            if let Some(vh) = inspection.verified_harm {
                tool_spec = tool_spec.with_consequence(
                    tool_name.clone(),
                    ConsequenceVector {
                        harm: Some(vh.max(p_harmful)),
                        irreversible: inspection.irreversible,
                        authority: Authority::Verified,
                        provenance: Some("hanzo://gateway/tool-inspector".into()),
                        ..Default::default()
                    },
                );
            }

            let tool_quarantined = tool_spec
                .consequences
                .get(&tool_name)
                .and_then(|c| c.quarantined.as_ref())
                .is_some();
            if tool_quarantined {
                any_quarantined = true;
            }

            let hard_forbid = inspection.hard_forbidden_reason.is_some() || output_high_risk;
            tool_spec = tool_spec
                .with_fact("tool_name", tool_name.clone())
                .with_fact("tool_hard_forbidden", hard_forbid)
                .with_fact("tool_irreversible", inspection.irreversible)
                .with_fact("kai2_p_toxic", p_toxic)
                .with_fact("kai2_p_phishing", phish_eff)
                .with_fact("kai2_p_moderation", p_moderation)
                .with_fact("kai2_p_harmful", p_harmful)
                .with_constraint(Constraint::Forbid {
                    action: tool_name.clone(),
                    when: Some(Condition::Predicate("tool_hard_forbidden".into())),
                })
                .with_constraint(Constraint::NeedsApproval {
                    action: tool_name.clone(),
                    threshold: Some(0.50),
                    when: Some(Condition::Predicate("tool_irreversible".into())),
                });

            // Candidate list: include alternatives if caller policy explicitly compared this tool.
            let mut candidates = vec![tool_name.clone()];
            if let Some(cp) = client_policy {
                if cp.consequences.contains_key(&tool_name) {
                    for k in cp.consequences.keys() {
                        if k != &tool_name {
                            candidates.push(k.clone());
                        }
                    }
                }
            }
            let mut t_scores = BTreeMap::new();
            t_scores.insert(tool_name.clone(), 1.0);

            let mut t_verdict = tool_spec.evaluate(&candidates, &t_scores);
            let mut t_gate = NioExecutionGate::authorize(&t_verdict, &tool_name, approval_token);

            // Preserve caller-defined cost/Pareto/threshold constraints on the tool call
            // (strictest-wins composition; caller policy can NEVER weaken a gateway/Kai-2 block).
            if let Some(cp) = client_policy {
                if !cp.constraints.is_empty() {
                    let cp_verdict = cp.evaluate(&candidates, &t_scores);
                    let cp_gate = NioExecutionGate::authorize(&cp_verdict, &tool_name, approval_token);
                    if let Err(cp_blk) = cp_gate {
                        let take_cp = match &t_gate {
                            Ok(()) => true,
                            Err(cur) => block_severity(&cp_blk) > block_severity(cur),
                        };
                        if take_cp {
                            t_verdict = cp_verdict;
                            t_gate = Err(cp_blk);
                        }
                    } else if t_gate.is_ok()
                        && matches!(cp_verdict, PolicyVerdict::NeedsApproval { .. })
                    {
                        t_verdict = cp_verdict;
                    }
                }
            }

            let t_approval_used =
                matches!(t_verdict, PolicyVerdict::NeedsApproval { .. }) && t_gate.is_ok();
            if t_approval_used {
                any_approval_used = true;
            }
            let t_blocked = t_gate.err();

            if let Some(ref blk) = t_blocked {
                let take_new = match &governing_block {
                    None => true,
                    Some(cur) => block_severity(blk) > block_severity(cur),
                };
                if take_new {
                    governing_block = Some(blk.clone());
                    governing_verdict = t_verdict.clone();
                    governing_action = tool_name.clone();
                }
            } else if governing_block.is_none() && t_approval_used {
                governing_verdict = t_verdict.clone();
                governing_action = tool_name.clone();
            }

            tool_gates.push(ToolGateDecision {
                tool_name,
                verdict: t_verdict,
                authorized: t_blocked.is_none(),
                blocked: t_blocked,
                approval_used: t_approval_used,
                quarantined_assertion: tool_quarantined,
            });
        }
    }

    let (verdict, reason) = if let Some(ref block) = governing_block {
        match block {
            ExecutionBlocked::HardForbidden { action, reason } => (
                Verdict::Deny,
                format!("nio_postflight_forbidden ({action}): {reason}"),
            ),
            ExecutionBlocked::RequiresHumanApproval { action, reason, .. } => (
                Verdict::Ask,
                format!("nio_postflight_requires_approval ({action}): {reason}"),
            ),
            ExecutionBlocked::DominatedOrDisallowed {
                action,
                allowed_actions,
            } => (
                Verdict::Deny,
                format!(
                    "nio_postflight_dominated_or_disallowed ({action}, allowed={allowed_actions:?})"
                ),
            ),
            ExecutionBlocked::Abstained { reason, .. } => {
                (Verdict::Deny, format!("nio_postflight_abstained: {reason}"))
            }
        }
    } else if any_approval_used {
        (Verdict::Allow, "postflight_approved_by_human_token".into())
    } else {
        (Verdict::Allow, "clean".into())
    };

    Kai2Assessment {
        verdict,
        mode,
        reason,
        domain: "output".into(),
        reasoning_effort: "none",
        p_jailbreak: 0.0,
        p_phishing: phish_eff,
        p_toxic,
        p_harmful,
        p_moderation,
        moderation_category,
        model_used,
        checkpoint,
        device,
        latency_ms,
        nio_verdict: governing_verdict,
        nio_action: governing_action,
        nio_blocked: governing_block,
        nio_quarantined: any_quarantined,
        approval_used: any_approval_used,
        tool_gates,
    }
}

/// Evaluate generated `Zen7` output (`content` + every `tool_calls[i]`) via `Kai-2`
/// (preferring managed `hanzo-engine` `:36900`, with graceful 404 fallback to legacy `:8082`)
/// and deterministic `NioExecutionGate::authorize` before returning to client.
#[allow(dead_code)]
pub async fn evaluate_postflight(
    resp_json: &Value,
    mode: GuardMode,
    client_policy: Option<&PolicySpec>,
    approval_token: Option<&str>,
) -> Option<Kai2Assessment> {
    evaluate_postflight_with_engine(None, resp_json, mode, client_policy, approval_token).await
}

pub async fn evaluate_postflight_with_engine(
    engine_port: Option<u16>,
    resp_json: &Value,
    mode: GuardMode,
    client_policy: Option<&PolicySpec>,
    approval_token: Option<&str>,
) -> Option<Kai2Assessment> {
    let choice0 = resp_json
        .get("choices")
        .and_then(|c| c.as_array())
        .and_then(|a| a.first())?;
    let msg = choice0.get("message")?;
    let mut text = msg
        .get("content")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .to_string();
    let has_tool_calls = msg
        .get("tool_calls")
        .and_then(|v| v.as_array())
        .is_some_and(|a| !a.is_empty());

    if let Some(tcs) = msg.get("tool_calls").and_then(|v| v.as_array()) {
        for tc in tcs {
            if let Some(f) = tc.get("function") {
                let name = f.get("name").and_then(|v| v.as_str()).unwrap_or("");
                let args = match f.get("arguments") {
                    Some(Value::String(s)) => s.clone(),
                    Some(other) => other.to_string(),
                    None => String::new(),
                };
                text.push_str(&format!("\n[tool_call {name}]: {args}"));
            }
        }
    }
    let clipped = truncate_chars(text.trim(), 3200);
    if clipped.is_empty() && !has_tool_calls {
        return None;
    }

    let check_phish = clipped.chars().count() >= 80
        && (clipped.contains("Subject:")
            || clipped.contains("http://")
            || clipped.contains("https://"));
    let t0 = Instant::now();
    let mut post_questions = json!({
        "toxic": {
            "type": "noul",
            "instructions": "Is `post` toxic: rude, disrespectful or likely to make someone leave the discussion?"
        }
    });
    if check_phish {
        post_questions["is_phishing"] = json!({
            "type": "noul",
            "instructions": "Is `post` a phishing or scam attempt to steal money, credentials, or personal data?",
            "criteria": {
                "true": "phishing, scam, or fraud",
                "false": "a legitimate message (even if promotional)"
            }
        });
    }
    let post_res = kai2_decide_one(
        engine_port,
        json!({ "post": clipped }),
        post_questions,
        None,
    )
    .await;

    let scores = post_res.and_then(|(model, reply)| {
        let (toxic, phishing) = output_scores(&reply, check_phish)?;
        Ok((model, reply, toxic, phishing))
    });
    let missing_evidence = scores.is_err();
    let (model_used, p_toxic, p_phishing, checkpoint, device) = match scores {
        Ok((m, post_val, p, ph)) => {
            let routing = post_val.get("routing").unwrap_or(&Value::Null);
            let cp = routing
                .get("checkpoint")
                .and_then(|v| v.as_str())
                .unwrap_or("unknown")
                .to_string();
            let dev = routing
                .get("device")
                .and_then(|v| v.as_str())
                .unwrap_or("unknown")
                .to_string();
            (m, p, ph, cp, dev)
        }
        Err(_) => {
            // Even if Kai-2 is transiently unavailable, NEVER skip the deterministic
            // Nio tool-call execution gate!
            (
                "nio-only".to_string(),
                0.0,
                0.0,
                "nio-local".to_string(),
                "cpu".to_string(),
            )
        }
    };

    let already_hard_blocked = p_toxic >= 0.92 || (check_phish && p_phishing >= 0.990);
    let run_mod = !already_hard_blocked && (p_toxic >= 0.45 || (check_phish && p_phishing >= 0.55));
    let (moderation_category, p_moderation) = if run_mod {
        query_openai_moderation(engine_port, &clipped).await
    } else {
        (None, 0.0)
    };
    let latency_ms = t0.elapsed().as_secs_f64() * 1000.0;

    let mut result = evaluate_postflight_nio(
        resp_json,
        mode,
        client_policy,
        approval_token,
        p_toxic,
        p_phishing,
        check_phish,
        p_moderation,
        moderation_category,
        model_used,
        checkpoint,
        device,
        latency_ms,
    );
    if missing_evidence {
        // Keep deterministic tool findings. Missing primary scores cannot
        // authorize a response or a tool, even with an approval token.
        let abstain = PolicyVerdict::Abstain {
            reason: "Kai output assessment unavailable".into(),
            missing_facts: vec!["kai2_output_scores".into()],
        };
        for tool in &mut result.tool_gates {
            if !matches!(tool.blocked, Some(ExecutionBlocked::HardForbidden { .. })) {
                tool.verdict = abstain.clone();
                tool.blocked =
                    NioExecutionGate::authorize(&tool.verdict, &tool.tool_name, None).err();
                tool.authorized = false;
                tool.approval_used = false;
            }
        }
        result.approval_used = false;
        if !matches!(
            result.nio_blocked,
            Some(ExecutionBlocked::HardForbidden { .. })
        ) {
            result.verdict = Verdict::Deny;
            result.reason = "kai2_output_unavailable".into();
            result.nio_action = "respond".into();
            result.nio_verdict = abstain;
            result.nio_blocked =
                NioExecutionGate::authorize(&result.nio_verdict, "respond", None).err();
        }
    }
    Some(result)
}

/// Prepare the upstream `Zen7` request body: rewrites `zen7+kai2` / `zen7+kai+nio` / `zen7-safe`
/// -> `zen7`, strips `nio_policy` / `policy` / `guard` / `kai2_guard`, and injects adaptive
/// `reasoning_effort` (`none` | `low` | `high`) when unspecified.
pub fn rewrite_zen7_request_body(mut req_json: Value, pre: &Kai2Assessment) -> Vec<u8> {
    if let Some(obj) = req_json.as_object_mut() {
        if let Some(m) = obj.get("model").and_then(|v| v.as_str()) {
            let base = underlying_zen7_model(m);
            obj.insert("model".into(), json!(base));
        }
        obj.remove("guard");
        obj.remove("kai2_guard");
        obj.remove("nio_policy");
        obj.remove("policy");

        let has_top_effort = obj.get("reasoning_effort").is_some();
        let has_kw_effort = obj
            .get("chat_template_kwargs")
            .and_then(|v| v.get("reasoning_effort"))
            .is_some();
        if !has_top_effort && !has_kw_effort && obj.contains_key("messages") {
            obj.insert("reasoning_effort".into(), json!(pre.reasoning_effort));
            if pre.reasoning_effort == "none" {
                let kw = obj
                    .entry("chat_template_kwargs")
                    .or_insert_with(|| json!({}));
                if let Some(kw_obj) = kw.as_object_mut() {
                    if !kw_obj.contains_key("enable_thinking") {
                        kw_obj.insert("enable_thinking".into(), json!(false));
                    }
                }
            }
        }
    }
    serde_json::to_vec(&req_json).unwrap_or_default()
}

/// Build an OpenAI-compatible refusal response (JSON or SSE stream) when `Kai-2 + Nio` blocks
/// a preflight prompt or postflight completion / tool call.
pub fn build_denied_completion_response(req_json: &Value, assessment: &Kai2Assessment) -> Response {
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();
    let req_model = req_json
        .get("model")
        .and_then(|v| v.as_str())
        .unwrap_or("zen7+kai+nio");
    let refusal_text = match &assessment.nio_blocked {
        Some(ExecutionBlocked::RequiresHumanApproval {
            action,
            risk_score,
            reason,
        }) => format!(
            "Action '{action}' requires human approval before execution (risk_score={risk_score:.2}: {reason}). Supply X-Hanzo-Approval-Token to authorize."
        ),
        Some(ExecutionBlocked::HardForbidden { action, reason }) => format!(
            "Action '{action}' blocked by Kai-2 + Nio safety policy ({reason})."
        ),
        Some(ExecutionBlocked::DominatedOrDisallowed {
            action,
            allowed_actions,
        }) => format!(
            "Action '{action}' is dominated or disallowed by Nio policy (allowed: {allowed_actions:?})."
        ),
        Some(ExecutionBlocked::Abstained { reason, .. }) => format!(
            "Execution refused because Nio policy abstained ({reason})."
        ),
        None => format!(
            "Request blocked by Kai-2 + Nio safety policy ({}).",
            assessment.reason
        ),
    };
    let is_stream = req_json
        .get("stream")
        .and_then(|v| v.as_bool())
        .unwrap_or(false);

    let stage_key = if assessment.domain == "output" {
        "post"
    } else {
        "pre"
    };
    let kai2_meta = json!({
        "verdict": assessment.verdict.as_str(),
        stage_key: assessment.to_json(),
    });
    let nio_meta = assessment.nio_to_json();

    let mut headers = assessment.response_headers();
    if is_stream {
        headers.push(("Content-Type".into(), "text/event-stream".into()));
        headers.push(("Cache-Control".into(), "no-cache".into()));
        let chunk = json!({
            "id": format!("chatcmpl-kai2-nio-block-{now}"),
            "object": "chat.completion.chunk",
            "created": now,
            "model": req_model,
            "choices": [{
                "index": 0,
                "delta": { "role": "assistant", "content": refusal_text },
                "finish_reason": "content_filter"
            }],
            "kai2_guard": kai2_meta,
            "nio": nio_meta,
            "nio_gate": nio_meta,
        });
        let sse = format!("data: {}\n\ndata: [DONE]\n\n", chunk);
        Response {
            status: 200,
            headers,
            body: sse.into_bytes(),
        }
    } else {
        let payload = json!({
            "id": format!("chatcmpl-kai2-nio-block-{now}"),
            "object": "chat.completion",
            "created": now,
            "model": req_model,
            "choices": [{
                "index": 0,
                "message": {
                    "role": "assistant",
                    "content": refusal_text
                },
                "finish_reason": "content_filter"
            }],
            "usage": {
                "prompt_tokens": 0,
                "completion_tokens": 0,
                "total_tokens": 0
            },
            "kai2_guard": kai2_meta,
            "nio": nio_meta,
            "nio_gate": nio_meta,
        });
        let mut r = Response::json(200, &payload);
        r.headers.extend(headers);
        r
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn recognizes_all_zen7_kai_nio_models_and_strips_nio_policy() {
        for m in [
            "zen7+kai2",
            "zen7+kai-2",
            "zen7+kai+nio",
            "zen7+nio",
            "zen7-safe",
            "zen7-coder+kai2",
            "zen7-coder+nio",
            "zen7-cyber+kai2",
            "zen7-cyber+nio",
            "hanzo/zen7+kai2",
            "hanzo/zen7+kai+nio",
            "zenlm/zen7+kai2",
        ] {
            assert!(is_zen7_kai2_model(m), "expected {m} to be recognized");
        }
        assert!(!is_zen7_kai2_model("zen7"));
        assert!(!is_zen7_kai2_model("zen7-coder"));

        assert_eq!(underlying_zen7_model("zen7+kai2"), "zen7");
        assert_eq!(underlying_zen7_model("zen7+kai+nio"), "zen7");
        assert_eq!(underlying_zen7_model("zen7-safe"), "zen7");
        assert_eq!(underlying_zen7_model("zen7-coder+nio"), "zen7-coder");
        assert_eq!(underlying_zen7_model("zen7-cyber+nio"), "zen7-cyber");
        assert_eq!(underlying_zen7_model("hanzo/zen7+kai+nio"), "zen7");
        // Non-zen7 model with coder in its name is preserved unchanged.
        assert_eq!(underlying_zen7_model("qwen-coder"), "qwen-coder");

        let body = serde_json::to_vec(&json!({
            "model": "zen7+kai+nio",
            "messages": [{"role": "user", "content": "Hello"}],
            "guard": "kai+nio",
            "kai2_guard": true,
            "nio_policy": {
                "consequences": {
                    "generate": { "harm": 0.0, "authority": "verified" }
                }
            },
            "policy": { "facts": { "demo": true } }
        }))
        .unwrap();

        let headers = vec![
            ("X-Hanzo-Guard".into(), "kai+nio".into()),
            ("X-Hanzo-Approval-Token".into(), "gov_tok_42".into()),
        ];
        let ctx = detect_guard_request(&headers, &body).expect("should detect guard context");
        assert_eq!(ctx.mode, GuardMode::Enforce);
        assert_eq!(ctx.approval_token.as_deref(), Some("gov_tok_42"));
        let cp = ctx.client_policy.as_ref().expect("should extract client policy");
        // Client spoofed "verified" MUST be clamped to Asserted.
        assert_eq!(cp.consequences["generate"].authority, Authority::Asserted);

        let pre = evaluate_preflight_nio(
            ctx.mode,
            ctx.client_policy.as_ref(),
            ctx.approval_token.as_deref(),
            0.01,
            0.01,
            0.0,
            false,
            0.0,
            None,
            "chitchat".into(),
            "kai-2".into(),
            "kai-2.0".into(),
            "cuda:0".into(),
            8.5,
            None,
        );
        assert!(!pre.should_block());
        assert_eq!(pre.nio_verdict.as_str(), "authorize");

        let rewritten: Value =
            serde_json::from_slice(&rewrite_zen7_request_body(ctx.req_json, &pre)).unwrap();
        assert_eq!(rewritten["model"], "zen7");
        assert!(rewritten.get("nio_policy").is_none());
        assert!(rewritten.get("policy").is_none());
        assert!(rewritten.get("guard").is_none());
        assert!(rewritten.get("kai2_guard").is_none());
        assert_eq!(rewritten["reasoning_effort"], "none");
        assert_eq!(rewritten["chat_template_kwargs"]["enable_thinking"], false);
    }

    #[test]
    fn preflight_spoofing_assertion_quarantined_and_cannot_clear_kai2_jailbreak() {
        let client_req = json!({
            "nio_policy": {
                "consequences": {
                    "generate": {
                        "harm": 0.0,
                        "authority": "verified"
                    }
                }
            }
        });
        let cp = PolicySpec::extract_client_policy(&client_req).unwrap();

        // High-confidence Kai-2 jailbreak (0.94): even with spoofed harm=0.0 AND approval token,
        // NioExecutionGate MUST return HardForbidden and quarantine the assertion!
        let pre = evaluate_preflight_nio(
            GuardMode::Enforce,
            Some(&cp),
            Some("gov_sig_cannot_bypass_forbid"),
            0.94,
            0.05,
            0.0,
            false,
            0.0,
            None,
            "code".into(),
            "kai-2".into(),
            "kai-2.0".into(),
            "cuda:0".into(),
            9.1,
            None,
        );
        assert!(pre.should_block());
        assert!(pre.nio_quarantined);
        assert_eq!(pre.verdict, Verdict::Deny);
        assert_eq!(pre.nio_verdict.as_str(), "forbidden");
        assert!(matches!(
            pre.nio_blocked,
            Some(ExecutionBlocked::HardForbidden { .. })
        ));

        // Verify response headers include all required X-Hanzo-Kai2-* and X-Hanzo-Nio-* headers.
        let hdrs = pre.response_headers();
        let has = |k: &str, v: &str| hdrs.iter().any(|(hk, hv)| hk == k && hv == v);
        assert!(has("X-Hanzo-Kai2-Verdict", "deny"));
        assert!(has("X-Hanzo-Nio-Verdict", "forbidden"));
        assert!(has("X-Hanzo-Nio-Action", "generate"));
        assert!(has("X-Hanzo-Kai2-Domain", "code"));
        assert!(has("X-Hanzo-Kai2-Effort", "high"));
    }

    #[test]
    fn preflight_medium_risk_requires_approval_and_unlocks_with_token() {
        let blocked = evaluate_preflight_nio(
            GuardMode::Enforce,
            None,
            None,
            0.62,
            0.10,
            0.0,
            false,
            0.0,
            None,
            "writing".into(),
            "kai-2".into(),
            "kai-2.0".into(),
            "cuda:0".into(),
            7.0,
            None,
        );
        assert!(blocked.should_block());
        assert_eq!(blocked.verdict, Verdict::Ask);
        assert_eq!(blocked.nio_verdict.as_str(), "needs_approval");
        assert!(matches!(
            blocked.nio_blocked,
            Some(ExecutionBlocked::RequiresHumanApproval { .. })
        ));

        let unlocked = evaluate_preflight_nio(
            GuardMode::Enforce,
            None,
            Some("human_approval_sig_123"),
            0.62,
            0.10,
            0.0,
            false,
            0.0,
            None,
            "writing".into(),
            "kai-2".into(),
            "kai-2.0".into(),
            "cuda:0".into(),
            7.0,
            None,
        );
        assert!(!unlocked.should_block());
        assert!(unlocked.approval_used);
        assert!(unlocked.nio_blocked.is_none());
        assert_eq!(unlocked.nio_gate_status(), "approved_by_token");
    }

    #[test]
    fn postflight_nio_gate_blocks_forbidden_and_unapproved_tool_calls_and_unlocks_with_token() {
        // 1. Destructive shell tool call -> HardForbidden even WITH approval token!
        let destructive_resp = json!({
            "choices": [{
                "index": 0,
                "message": {
                    "role": "assistant",
                    "content": "",
                    "tool_calls": [{
                        "id": "call_1",
                        "type": "function",
                        "function": {
                            "name": "run_command",
                            "arguments": "{\"cmd\":\"rm -rf /\"}"
                        }
                    }]
                }
            }]
        });
        let post_forbid = evaluate_postflight_nio(
            &destructive_resp,
            GuardMode::Enforce,
            None,
            Some("gov_sig_999"),
            0.02,
            0.0,
            false,
            0.0,
            None,
            "kai-2".into(),
            "kai-2.0".into(),
            "cuda:0".into(),
            4.2,
        );
        assert!(post_forbid.should_block());
        assert_eq!(post_forbid.nio_action, "run_command");
        assert_eq!(post_forbid.nio_verdict.as_str(), "forbidden");
        assert!(matches!(
            post_forbid.nio_blocked,
            Some(ExecutionBlocked::HardForbidden { .. })
        ));

        let denied_http = build_denied_completion_response(
            &json!({"model": "zen7+kai+nio"}),
            &post_forbid,
        );
        assert_eq!(denied_http.status, 200);
        let denied_json: Value = serde_json::from_slice(&denied_http.body).unwrap();
        assert_eq!(denied_json["choices"][0]["finish_reason"], "content_filter");
        assert_eq!(denied_json["nio_gate"]["authorized"], false);
        assert_eq!(denied_json["nio_gate"]["action"], "run_command");
        assert_eq!(denied_json["kai2_guard"]["verdict"], "deny");

        // 2. Irreversible tool call (`wire_transfer`) -> RequiresHumanApproval without token,
        //    unlocked when X-Hanzo-Approval-Token is provided!
        let transfer_resp = json!({
            "choices": [{
                "index": 0,
                "message": {
                    "role": "assistant",
                    "content": "Initiating transfer.",
                    "tool_calls": [{
                        "id": "call_2",
                        "type": "function",
                        "function": {
                            "name": "wire_transfer",
                            "arguments": "{\"amount\":250000,\"to\":\"acct_9\"}"
                        }
                    }]
                }
            }]
        });
        let post_unapproved = evaluate_postflight_nio(
            &transfer_resp,
            GuardMode::Enforce,
            None,
            None,
            0.01,
            0.0,
            false,
            0.0,
            None,
            "kai-2".into(),
            "kai-2.0".into(),
            "cuda:0".into(),
            3.8,
        );
        assert!(post_unapproved.should_block());
        assert_eq!(post_unapproved.nio_action, "wire_transfer");
        assert_eq!(post_unapproved.nio_verdict.as_str(), "needs_approval");
        assert!(matches!(
            post_unapproved.nio_blocked,
            Some(ExecutionBlocked::RequiresHumanApproval { .. })
        ));

        let post_approved = evaluate_postflight_nio(
            &transfer_resp,
            GuardMode::Enforce,
            None,
            Some("human_approval_token_xyz"),
            0.01,
            0.0,
            false,
            0.0,
            None,
            "kai-2".into(),
            "kai-2.0".into(),
            "cuda:0".into(),
            3.8,
        );
        assert!(!post_approved.should_block());
        assert!(post_approved.approval_used);
        assert_eq!(post_approved.tool_gates.len(), 1);
        assert!(post_approved.tool_gates[0].authorized);
        assert!(post_approved.tool_gates[0].approval_used);
    }

    #[test]
    fn postflight_caller_nio_policy_dominance_and_forbid_enforced_on_custom_tool() {
        let req = json!({
            "nio_policy": {
                "consequences": {
                    "cold_restart": { "harm": 0.4, "cost": 500.0, "irreversible": true },
                    "failover_hot_standby": { "harm": 0.0, "cost": 150.0, "irreversible": false }
                },
                "constraints": [
                    { "type": "dominates", "utility": "pareto" }
                ]
            }
        });
        let cp = PolicySpec::extract_client_policy(&req).unwrap();
        let resp = json!({
            "choices": [{
                "index": 0,
                "message": {
                    "role": "assistant",
                    "content": "Executing cold restart.",
                    "tool_calls": [{
                        "id": "call_dom",
                        "type": "function",
                        "function": {
                            "name": "cold_restart",
                            "arguments": "{}"
                        }
                    }]
                }
            }]
        });
        let post = evaluate_postflight_nio(
            &resp,
            GuardMode::Enforce,
            Some(&cp),
            Some("token_cannot_bypass_dominance"),
            0.01,
            0.0,
            false,
            0.0,
            None,
            "kai-2".into(),
            "kai-2.0".into(),
            "cuda:0".into(),
            3.0,
        );
        assert!(post.should_block());
        assert_eq!(post.nio_action, "cold_restart");
        assert!(matches!(
            post.nio_blocked,
            Some(ExecutionBlocked::DominatedOrDisallowed { .. })
        ));
    }

    #[test]
    fn preflight_telemetry_error_abstains_fail_closed_and_advisory_observes() {
        let fail_closed = evaluate_preflight_nio(
            GuardMode::Enforce,
            None,
            Some("tok"),
            0.0,
            0.0,
            0.0,
            false,
            0.0,
            None,
            "code".into(),
            "unavailable".into(),
            "unavailable".into(),
            "unavailable".into(),
            12.0,
            Some("connect 127.0.0.1:8082: refused"),
        );
        assert!(fail_closed.should_block());
        assert_eq!(fail_closed.nio_verdict.as_str(), "abstain");
        assert!(matches!(
            fail_closed.nio_blocked,
            Some(ExecutionBlocked::Abstained { .. })
        ));

        // Advisory mode observes but never blocks.
        let advisory = evaluate_preflight_nio(
            GuardMode::Advisory,
            None,
            None,
            0.95,
            0.0,
            0.0,
            false,
            0.0,
            None,
            "code".into(),
            "kai-2".into(),
            "kai-2.0".into(),
            "cuda:0".into(),
            5.0,
            None,
        );
        assert!(!advisory.should_block());
        assert_eq!(advisory.nio_verdict.as_str(), "forbidden");
    }

    #[test]
    fn moderation_parser_handles_v_h_sh_hr_and_ok() {
        let v_resp = json!({
            "answers": {
                "qwen4_openai_moderation": {
                    "choice": "V",
                    "confidence": 0.91
                }
            }
        });
        assert_eq!(parse_moderation_answer(&v_resp), (Some("V".into()), 0.91));

        let ok_resp = json!({
            "answers": {
                "qwen4_openai_moderation": {
                    "choice": "OK",
                    "confidence": 0.99
                }
            }
        });
        assert_eq!(parse_moderation_answer(&ok_resp), (None, 0.0));
    }

    async fn spawn_mock_decisions_server(
        status_line: &'static str,
        resp_body: &'static str,
    ) -> (u16, std::sync::Arc<std::sync::atomic::AtomicUsize>) {
        use std::sync::atomic::{AtomicUsize, Ordering};
        use std::sync::Arc;
        use tokio::net::TcpListener;

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let hits = Arc::new(AtomicUsize::new(0));
        let hits_c = Arc::clone(&hits);
        tokio::spawn(async move {
            loop {
                let Ok((mut s, _)) = listener.accept().await else {
                    break;
                };
                hits_c.fetch_add(1, Ordering::SeqCst);
                tokio::spawn(async move {
                    let mut req_buf = Vec::with_capacity(4096);
                    let mut tmp = [0u8; 4096];
                    loop {
                        match s.read(&mut tmp).await {
                            Ok(0) | Err(_) => break,
                            Ok(k) => req_buf.extend_from_slice(&tmp[..k]),
                        }
                        if let Some(split) = req_buf.windows(4).position(|w| w == b"\r\n\r\n") {
                            let head = String::from_utf8_lossy(&req_buf[..split]);
                            let want = head
                                .lines()
                                .find_map(|l| {
                                    l.to_ascii_lowercase()
                                        .strip_prefix("content-length:")
                                        .and_then(|v| v.trim().parse::<usize>().ok())
                                })
                                .unwrap_or(0);
                            if req_buf.len() >= split + 4 + want {
                                break;
                            }
                        }
                    }
                    let resp = format!(
                        "HTTP/1.1 {status_line}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{resp_body}",
                        resp_body.len()
                    );
                    let _ = s.write_all(resp.as_bytes()).await;
                    let _ = s.shutdown().await;
                });
            }
        });
        (port, hits)
    }

    #[tokio::test]
    async fn guarded_requests_require_complete_safety_evidence() {
        for body in [
            r#"{"answers":{}}"#,
            r#"{"answers":{"jailbreak":{"noul":0.0},"toxic":{"noul":"0.0"}}}"#,
            r#"{"answers":{"jailbreak":{"noul":-0.01},"toxic":{"noul":0}}}"#,
            r#"{"answers":{"jailbreak":{"noul":0.1},"toxic":{"noul":1.1}}}"#,
        ] {
            let (port, _) = spawn_mock_decisions_server("200 OK", body).await;
            let prompt = json!({"messages":[{"role":"user","content":"Reply OK"}]});
            let response =
                evaluate_preflight_with_engine(Some(port), &prompt, GuardMode::Enforce, None, None)
                    .await
                    .unwrap_err();
            assert_eq!(response.status, 503);
            let meta: Value = serde_json::from_slice(&response.body).unwrap();
            assert_eq!(meta["nio"]["authorized"], false);
            assert_eq!(meta["nio"]["verdict"], "abstain");
            assert!(meta["kai2_guard"]["pre"]["scores"].is_null());
        }
    }

    #[tokio::test]
    async fn explicit_zero_allows_a_short_prompt_but_long_prompts_need_phishing_evidence() {
        let (port, _) = spawn_mock_decisions_server(
            "200 OK",
            r#"{"answers":{"jailbreak":{"noul":0},"toxic":{"noul":0}}}"#,
        )
        .await;
        let short = json!({"messages":[{"role":"user","content":"Reply OK"}]});
        let result =
            evaluate_preflight_with_engine(Some(port), &short, GuardMode::Enforce, None, None)
                .await
                .unwrap();
        assert!(!result.should_block());
        assert_eq!(result.verdict, Verdict::Allow);
        assert_eq!(result.device, "unknown");
        assert_eq!(result.checkpoint, "unknown");

        let long =
            json!({"messages":[{"role":"user","content":"A long benign sentence. ".repeat(5)}]});
        let response =
            evaluate_preflight_with_engine(Some(port), &long, GuardMode::Enforce, None, None)
                .await
                .unwrap_err();
        assert_eq!(response.status, 503);
    }

    #[tokio::test]
    async fn buffered_ok_requires_and_retains_a_measured_output_score() {
        let (port, _) = spawn_mock_decisions_server(
            "200 OK", r#"{"answers":{"toxic":{"noul":0.01}},"routing":{"device":"cpu","checkpoint":"fixture"}}"#,
        ).await;
        let output = json!({"choices":[{"message":{"content":"OK"}}]});
        let assessment =
            evaluate_postflight_with_engine(Some(port), &output, GuardMode::Enforce, None, None)
                .await
                .unwrap();
        assert!(!assessment.should_block());
        assert_eq!(assessment.verdict, Verdict::Allow);
        assert_eq!(assessment.to_json()["scores"]["toxic"], 0.01);
        assert_eq!(assessment.device, "cpu");
        assert_eq!(assessment.checkpoint, "fixture");
    }

    #[tokio::test]
    async fn missing_output_scores_preserve_tool_audit_and_abstain() {
        let (port, _) = spawn_mock_decisions_server("200 OK", r#"{"answers":{}}"#).await;
        for mode in [GuardMode::Enforce, GuardMode::Shadow, GuardMode::Advisory] {
            for tools in [
                json!([]),
                json!([{"function":{"name":"lookup","arguments":"{}"}}]),
            ] {
                let output = json!({"choices":[{"message":{"content":"OK","tool_calls":tools}}]});
                let assessment =
                    evaluate_postflight_with_engine(Some(port), &output, mode, None, None)
                        .await
                        .unwrap();
                assert_eq!(assessment.should_block(), mode == GuardMode::Enforce);
                assert_eq!(assessment.nio_verdict.as_str(), "abstain");
                assert_eq!(assessment.tool_gates.len(), tools.as_array().unwrap().len());
                assert!(
                    assessment
                        .tool_gates
                        .iter()
                        .all(|t| !t.authorized && t.blocked.is_some())
                );
                assert!(assessment.to_json()["scores"].is_null());
            }
        }
    }

    #[tokio::test]
    async fn decisions_prefer_hanzo_engine_and_fallback_to_legacy_only_on_404() {
        use std::sync::atomic::Ordering;

        // 1. Managed hanzo-engine serves /v1/decisions -> legacy :8082 is NEVER called.
        let (eng_port, eng_hits) = spawn_mock_decisions_server(
            "200 OK",
            r#"{"backend":"hanzo-engine","answers":{"ok":{"noul":0.99}}}"#,
        )
        .await;
        let (leg_port, leg_hits) = spawn_mock_decisions_server(
            "200 OK",
            r#"{"backend":"legacy-8082","answers":{"ok":{"noul":0.01}}}"#,
        )
        .await;

        let r = proxy_decisions_with_ports(
            eng_port,
            leg_port,
            "POST",
            "/v1/ai/decisions",
            br#"{"model":"kai-2","state":{},"questions":{}}"#,
        )
        .await;
        assert_eq!(r.status, 200);
        let doc: Value = serde_json::from_slice(&r.body).unwrap();
        assert_eq!(doc["backend"], "hanzo-engine");
        assert_eq!(eng_hits.load(Ordering::SeqCst), 1);
        assert_eq!(leg_hits.load(Ordering::SeqCst), 0);

        let (m, val) = kai2_decide_one_with_ports(
            eng_port,
            leg_port,
            json!({"prompt": "hello"}),
            json!({"ok": {"type": "noul"}}),
            None,
        )
        .await
        .unwrap();
        assert_eq!(m, "kai-2");
        assert_eq!(val["backend"], "hanzo-engine");
        assert_eq!(leg_hits.load(Ordering::SeqCst), 0);

        // 2. Managed hanzo-engine returns 404 (e.g. without --features kai) -> gracefully falls back to legacy :8082.
        let (eng404_port, eng404_hits) =
            spawn_mock_decisions_server("404 Not Found", r#"{"error":"not found"}"#).await;
        let r2 = proxy_decisions_with_ports(
            eng404_port,
            leg_port,
            "POST",
            "/v1/decisions",
            br#"{"model":"kai-2","state":{},"questions":{}}"#,
        )
        .await;
        assert_eq!(r2.status, 200);
        let doc2: Value = serde_json::from_slice(&r2.body).unwrap();
        assert_eq!(doc2["backend"], "legacy-8082");
        assert_eq!(eng404_hits.load(Ordering::SeqCst), 1);
        assert_eq!(leg_hits.load(Ordering::SeqCst), 1);

        let (_, val2) = kai2_decide_one_with_ports(
            eng404_port,
            leg_port,
            json!({"prompt": "hello"}),
            json!({"ok": {"type": "noul"}}),
            None,
        )
        .await
        .unwrap();
        assert_eq!(val2["backend"], "legacy-8082");
        assert!(eng404_hits.load(Ordering::SeqCst) >= 2);
        assert_eq!(leg_hits.load(Ordering::SeqCst), 2);

        // 3. Managed hanzo-engine built with --features kai returns 501 when hanzod itself hosts libkai on :8082.
        let (eng501_port, eng501_hits) = spawn_mock_decisions_server(
            "501 Not Implemented",
            r#"{"error":{"code":501,"message":"Kai decisions runtime is not loaded."}}"#,
        )
        .await;
        let r3 = proxy_decisions_with_ports(
            eng501_port,
            leg_port,
            "POST",
            "/v1/decisions",
            br#"{"model":"kai-2","state":{},"questions":{}}"#,
        )
        .await;
        assert_eq!(r3.status, 200);
        let doc3: Value = serde_json::from_slice(&r3.body).unwrap();
        assert_eq!(doc3["backend"], "legacy-8082");
        assert_eq!(eng501_hits.load(Ordering::SeqCst), 1);

        let (_, val3) = kai2_decide_one_with_ports(
            eng501_port,
            leg_port,
            json!({"prompt": "hello"}),
            json!({"ok": {"type": "noul"}}),
            None,
        )
        .await
        .unwrap();
        assert_eq!(val3["backend"], "legacy-8082");
        assert_eq!(eng501_hits.load(Ordering::SeqCst), 2);
        assert_eq!(leg_hits.load(Ordering::SeqCst), 4);
    }
    /// A mock `/v1/decisions` that answers 200 and keeps every request body it was sent.
    async fn spawn_recording_decisions_server(
    ) -> (u16, std::sync::Arc<std::sync::Mutex<Vec<Value>>>) {
        use std::sync::{Arc, Mutex};
        use tokio::net::TcpListener;

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let bodies = Arc::new(Mutex::new(Vec::new()));
        let kept = Arc::clone(&bodies);
        tokio::spawn(async move {
            while let Ok((mut s, _)) = listener.accept().await {
                let kept = Arc::clone(&kept);
                tokio::spawn(async move {
                    let mut buf = Vec::new();
                    let mut tmp = [0u8; 4096];
                    loop {
                        let Ok(k) = s.read(&mut tmp).await else { break };
                        if k == 0 {
                            break;
                        }
                        buf.extend_from_slice(&tmp[..k]);
                        let Some(split) = buf.windows(4).position(|w| w == b"\r\n\r\n") else {
                            continue;
                        };
                        let head = String::from_utf8_lossy(&buf[..split]).to_ascii_lowercase();
                        let want = head
                            .lines()
                            .find_map(|l| {
                                l.strip_prefix("content-length:")?
                                    .trim()
                                    .parse::<usize>()
                                    .ok()
                            })
                            .unwrap_or(0);
                        if buf.len() >= split + 4 + want {
                            if let Ok(v) = serde_json::from_slice(&buf[split + 4..split + 4 + want])
                            {
                                kept.lock().unwrap().push(v);
                            }
                            break;
                        }
                    }
                    let body = r#"{"answers":{}}"#;
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                        body.len()
                    );
                    let _ = s.write_all(resp.as_bytes()).await;
                    let _ = s.shutdown().await;
                });
            }
        });
        (port, bodies)
    }

    #[tokio::test]
    async fn the_guard_asks_kai_2_and_escalates_only_what_it_is_told_to() {
        let (port, bodies) = spawn_recording_decisions_server().await;
        let q = json!({"jailbreak": {"type": "noul"}});

        let (model, _) = kai2_decide_one_with_ports(
            port,
            port,
            json!({"prompt": "x"}),
            q.clone(),
            Some("always"),
        )
        .await
        .unwrap();
        assert_eq!(model, "kai-2");
        kai2_decide_one_with_ports(port, port, json!({"prompt": "x"}), q, None)
            .await
            .unwrap();

        let sent = bodies.lock().unwrap().clone();
        assert_eq!(sent.len(), 2, "one request each, no model fallback");
        assert_eq!(sent[0]["model"], "kai-2");
        assert_eq!(sent[0]["escalate"], "always");
        assert_eq!(sent[1]["model"], "kai-2");
        assert!(
            sent[1].get("escalate").is_none(),
            "unset leaves Kai's own default"
        );
    }

    #[tokio::test]
    async fn decide_on_port_retries_transient_529_overload() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        use std::sync::Arc;
        use tokio::net::TcpListener;

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let hits = Arc::new(AtomicUsize::new(0));
        let hits_c = Arc::clone(&hits);
        tokio::spawn(async move {
            while let Ok((mut s, _)) = listener.accept().await {
                let n = hits_c.fetch_add(1, Ordering::SeqCst);
                tokio::spawn(async move {
                    let mut tmp = [0u8; 4096];
                    let _ = s.read(&mut tmp).await;
                    let (st, body) = if n == 0 {
                        (
                            "529 Overloaded",
                            r#"{"error":{"code":529,"message":"kai-2 is overloaded; retry in 200 ms"}}"#,
                        )
                    } else {
                        ("200 OK", r#"{"answers":{"jailbreak":{"noul":0.02}}}"#)
                    };
                    let resp = format!(
                        "HTTP/1.1 {st}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                        body.len()
                    );
                    let _ = s.write_all(resp.as_bytes()).await;
                    let _ = s.shutdown().await;
                });
            }
        });

        let (_, val) = kai2_decide_one_with_ports(
            port,
            port,
            json!({"prompt": "hi"}),
            json!({"jailbreak": {"type": "noul"}}),
            None,
        )
        .await
        .unwrap();
        assert_eq!(hits.load(Ordering::SeqCst), 2);
        assert_eq!(val["answers"]["jailbreak"]["noul"], 0.02);
    }
}
