// Copyright (C) 2026, Hanzo AI, Inc. All rights reserved.
// SPDX-License-Identifier: BSD-3-Clause-Eco

//! Local `.zip` and directory App Webserver + Native MCP App-Control + Paid Entitlement Gate.
//!
//! Discovers bundles under `HANZO_APPS_DIR` (default `~/.hanzo/apps/`):
//! - Extracted directories: `<dir>/<id>/index.html` (+ optional `manifest.json`)
//! - Single-file `.zip` bundles: `<dir>/<id>.zip` (served directly without extraction)
//!
//! HTTP routes:
//! - `GET  /v1/apps`                — list discovered apps, `apps_dir`, `mode`, `licensed`
//! - `GET  /v1/apps/{id}`           — inspect a single discovered app manifest & status
//! - `POST /v1/apps/{id}/mcp`       — app-scoped MCP JSON-RPC / tool invocation (entitlement gated)
//! - `POST /v1/apps/mcp`            — MCP JSON-RPC endpoint for `apps_list`, `apps_status`, `apps_invoke`
//! - `POST /v1/mcp`                 — unified hanzod native MCP JSON-RPC endpoint
//! - `GET  /apps/{id}`              — `302 Found` -> `/apps/{id}/`
//! - `GET  /apps/{id}/{*path}`      — serve static asset from dir or `.zip` with CSP & paid gate

pub mod archive;
pub mod license;

#[cfg(test)]
mod tests;

use crate::table::{Fut, Reply, Subsystem};
use crate::zap::{Request, Response};
use archive::{is_valid_app_id, read_bundle_file, serve_asset, zip_has_index, BundleSource};
use license::{payment_required_body, BearerEntitlementHook, LicenseGate};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::io;
use std::path::{Path, PathBuf};
use std::sync::Arc;

/// Built-in paid Hanzo OS app IDs that default to `tier: "founders"` when
/// `manifest.json` omits an explicit `tier`.
const DEFAULT_FOUNDERS_APP_IDS: &[&str] = &[
    "crm",
    "cloud",
    "database",
    "passwords",
    "calendar",
    "commerce",
    "campaigns",
    "monitor",
    "maps",
    "mods",
    "auto",
    "finance",
    "payments",
];

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct AppManifest {
    pub id: String,
    pub name: String,
    pub version: String,
    pub suite: String,
    pub tier: String,
    #[serde(default)]
    pub mcp_tools: Vec<Value>,
    #[serde(default)]
    pub api_upstream: Option<String>,
}

#[derive(Deserialize)]
struct RawManifest {
    id: Option<String>,
    name: Option<String>,
    version: Option<String>,
    suite: Option<String>,
    tier: Option<String>,
    #[serde(default)]
    mcp_tools: Vec<Value>,
    api_upstream: Option<String>,
}

#[derive(Clone, Debug)]
pub struct DiscoveredApp {
    pub manifest: AppManifest,
    pub source: BundleSource,
}

impl DiscoveredApp {
    fn is_free(&self) -> bool {
        self.manifest.tier.eq_ignore_ascii_case("free")
    }

    fn summary_json(&self, entitled: bool) -> Value {
        json!({
            "id": self.manifest.id,
            "name": self.manifest.name,
            "version": self.manifest.version,
            "suite": self.manifest.suite,
            "tier": self.manifest.tier,
            "format": self.source.format_label(),
            "url": format!("/apps/{}/", self.manifest.id),
            "mcp_endpoint": format!("/v1/apps/{}/mcp", self.manifest.id),
            "mcp_tools": self.manifest.mcp_tools,
            "api_upstream": self.manifest.api_upstream,
            "entitled": entitled,
        })
    }
}

/// Unified app bundle webserver + native MCP app-control service.
pub struct AppServices {
    apps_dir: PathBuf,
    license: LicenseGate,
}

impl AppServices {
    pub fn new() -> Self {
        Self {
            apps_dir: crate::paths::apps(),
            license: LicenseGate::default(),
        }
    }

    #[allow(dead_code)]
    pub fn with_dirs(apps_dir: PathBuf, license_path: PathBuf) -> Self {
        Self {
            apps_dir,
            license: LicenseGate::new(license_path),
        }
    }

    #[allow(dead_code)]
    pub fn with_env_token_override(mut self, token: Option<String>) -> Self {
        self.license = self.license.with_env_token_override(token);
        self
    }

    #[allow(dead_code)]
    pub fn with_bearer_hook(mut self, hook: BearerEntitlementHook) -> Self {
        self.license = self.license.with_bearer_hook(hook);
        self
    }

    #[allow(dead_code)]
    pub fn apps_dir(&self) -> &Path {
        &self.apps_dir
    }

    /// Discover all valid directory and `.zip` app bundles under `self.apps_dir`.
    pub fn discover(&self) -> BTreeMap<String, DiscoveredApp> {
        let mut found: BTreeMap<String, DiscoveredApp> = BTreeMap::new();
        let Ok(entries) = std::fs::read_dir(&self.apps_dir) else {
            return found;
        };

        let mut dir_candidates: Vec<(String, PathBuf)> = Vec::new();
        let mut zip_candidates: Vec<(String, PathBuf)> = Vec::new();

        for entry in entries.flatten() {
            let path = entry.path();
            let Some(name) = entry.file_name().to_str().map(str::to_string) else {
                continue;
            };
            if path.is_dir() {
                if is_valid_app_id(&name) && path.join("index.html").is_file() {
                    dir_candidates.push((name, path));
                }
            } else if path.is_file() {
                if let Some(stem) = name.strip_suffix(".zip") {
                    if is_valid_app_id(stem) && zip_has_index(&path, stem) {
                        zip_candidates.push((stem.to_string(), path));
                    }
                }
            }
        }

        // Insert zip bundles first, then directories so extracted dir overrides zip on tie.
        for (id, path) in zip_candidates {
            let source = BundleSource::Zip(path);
            let manifest = load_manifest(&id, &source);
            found.insert(id, DiscoveredApp { manifest, source });
        }
        for (id, path) in dir_candidates {
            let source = BundleSource::Directory(path);
            let manifest = load_manifest(&id, &source);
            found.insert(id, DiscoveredApp { manifest, source });
        }

        found
    }

    fn is_entitled_for(&self, app: &DiscoveredApp, bearer: Option<&str>) -> bool {
        app.is_free() || self.license.is_entitled(&app.manifest.id, bearer)
    }

    fn mode_for(&self, apps: &BTreeMap<String, DiscoveredApp>) -> &'static str {
        if !apps.is_empty() {
            "local"
        } else {
            "cloud"
        }
    }

    /// Handle `GET /apps/{id}` and `GET /apps/{id}/{*path}` static web bundle serving.
    pub fn handle_static(&self, req: &Request) -> Response {
        let head_only = req.method.eq_ignore_ascii_case("HEAD");
        if !head_only && !req.method.eq_ignore_ascii_case("GET") {
            return Response::error(405, "GET or HEAD only for /apps/*");
        }

        let raw_path = req.path();
        let query = req.target.split_once('?').map(|(_, q)| q);
        let Some(after_apps) = raw_path.strip_prefix("/apps/") else {
            if raw_path == "/apps" {
                return self.handle_list_apps(req.bearer());
            }
            return Response::error(404, "no such app route");
        };

        if after_apps.is_empty() {
            return self.handle_list_apps(req.bearer());
        }

        let (app_id, rest_opt) = match after_apps.split_once('/') {
            Some((id, rest)) => (id, Some(rest)),
            None => (after_apps, None),
        };

        if !is_valid_app_id(app_id) {
            return Response::error(400, "invalid app id");
        }

        let discovered = self.discover();
        let Some(app) = discovered.get(app_id) else {
            return Response::error(404, "app bundle not found");
        };

        // `GET /apps/{id}` -> 302 redirect to `/apps/{id}/` (never leaks paid assets).
        let Some(rel_path) = rest_opt else {
            let location = match query {
                Some(q) if !q.is_empty() => format!("/apps/{app_id}/?{q}"),
                _ => format!("/apps/{app_id}/"),
            };
            return Response {
                status: 302,
                headers: vec![("Location".into(), location)],
                body: Vec::new(),
            };
        };

        // Strict Paid Entitlement Gate: NEVER serve paid bundle assets when unlicensed.
        if !self.is_entitled_for(app, req.bearer()) {
            return Response::json(402, &payment_required_body(&app.manifest.id));
        }

        serve_asset(&app.source, &app.manifest.id, rel_path, head_only)
    }

    /// Handle `/v1/apps`, `/v1/apps/{id}`, `/v1/apps/{id}/mcp`, and `/v1/apps/mcp`.
    pub fn handle_api(&self, req: &Request) -> Response {
        let path = req.path();
        if path == "/v1/apps" || path == "/v1/apps/" {
            return match req.method.as_str() {
                "GET" => self.handle_list_apps(req.bearer()),
                _ => Response::error(405, "GET /v1/apps"),
            };
        }
        if path == "/v1/apps/mcp" {
            return match req.method.as_str() {
                "POST" => self.handle_mcp_request(req, None),
                "GET" => Response::json(200, &json!({ "tools": mcp_tool_definitions() })),
                _ => Response::error(405, "POST /v1/apps/mcp"),
            };
        }

        let Some(rest) = path.strip_prefix("/v1/apps/") else {
            return Response::error(404, "no such apps route");
        };

        if let Some(app_id) = rest.strip_suffix("/mcp") {
            if !is_valid_app_id(app_id) {
                return Response::error(400, "invalid app id");
            }
            return match req.method.as_str() {
                "POST" => self.handle_mcp_request(req, Some(app_id)),
                _ => Response::error(405, "POST /v1/apps/{id}/mcp"),
            };
        }

        let app_id = rest.trim_end_matches('/');
        if !is_valid_app_id(app_id) {
            return Response::error(400, "invalid app id");
        }
        if req.method != "GET" {
            return Response::error(405, "GET /v1/apps/{id}");
        }
        let discovered = self.discover();
        match discovered.get(app_id) {
            Some(app) => {
                let entitled = self.is_entitled_for(app, req.bearer());
                Response::json(200, &app.summary_json(entitled))
            }
            None => Response::error(404, "app bundle not found"),
        }
    }

    fn handle_list_apps(&self, bearer: Option<&str>) -> Response {
        let discovered = self.discover();
        let licensed = self.license.has_cached_license(bearer);
        let apps: Vec<Value> = discovered
            .values()
            .map(|app| app.summary_json(self.is_entitled_for(app, bearer)))
            .collect();
        Response::json(
            200,
            &json!({
                "apps": apps,
                "apps_dir": self.apps_dir.display().to_string(),
                "mode": self.mode_for(&discovered),
                "licensed": licensed,
            }),
        )
    }

    /// Unified MCP handler supporting both JSON-RPC 2.0 (`initialize`, `tools/list`,
    /// `tools/call`) and direct tool invocation (`{ "tool": "...", "arguments": {...} }`).
    pub fn handle_mcp_request(&self, req: &Request, scoped_app_id: Option<&str>) -> Response {
        let payload: Value = match serde_json::from_slice(&req.body) {
            Ok(v) => v,
            Err(e) => return Response::error(400, &format!("invalid JSON body: {e}")),
        };
        let bearer = req.bearer();

        // JSON-RPC 2.0 dispatch when `jsonrpc` or `method` is present.
        if payload.get("jsonrpc").is_some() || payload.get("method").is_some() {
            let rpc_id = payload.get("id").cloned().unwrap_or(Value::Null);
            let method = payload
                .get("method")
                .and_then(Value::as_str)
                .unwrap_or_default();

            return match method {
                "initialize" => Response::json(
                    200,
                    &json!({
                        "jsonrpc": "2.0",
                        "id": rpc_id,
                        "result": {
                            "protocolVersion": "2024-11-05",
                            "capabilities": { "tools": { "listChanged": false } },
                            "serverInfo": {
                                "name": "hanzod-app-services",
                                "version": env!("CARGO_PKG_VERSION"),
                            }
                        }
                    }),
                ),
                "tools/list" => {
                    let tools = match scoped_app_id {
                        Some(app_id) => self.scoped_tools_for(app_id),
                        None => mcp_tool_definitions(),
                    };
                    Response::json(
                        200,
                        &json!({
                            "jsonrpc": "2.0",
                            "id": rpc_id,
                            "result": { "tools": tools }
                        }),
                    )
                }
                "tools/call" => {
                    let params = payload.get("params").cloned().unwrap_or_else(|| json!({}));
                    let tool_name = params.get("name").and_then(Value::as_str).unwrap_or("");
                    let mut args = params.get("arguments").cloned().unwrap_or_else(|| json!({}));
                    if let (Some(app_id), Some(obj)) = (scoped_app_id, args.as_object_mut()) {
                        obj.entry("app_id".to_string()).or_insert_with(|| json!(app_id));
                    }
                    self.dispatch_mcp_tool(tool_name, &args, bearer, Some(rpc_id), scoped_app_id)
                }
                _ => Response::json(
                    400,
                    &json!({
                        "jsonrpc": "2.0",
                        "id": rpc_id,
                        "error": { "code": -32601, "message": format!("unknown MCP method: {method}") }
                    }),
                ),
            };
        }

        // Direct tool call convenience: `{ "tool": "...", "arguments": {...} }`
        let tool = payload
            .get("tool")
            .or_else(|| payload.get("name"))
            .and_then(Value::as_str)
            .unwrap_or("");
        if tool.is_empty() {
            return Response::error(400, "expected MCP JSON-RPC 'method' or direct 'tool' field");
        }
        let args = payload.get("arguments").cloned().unwrap_or_else(|| json!({}));
        match scoped_app_id {
            Some(app_id) if !matches!(tool, "apps_list" | "apps_status" | "apps_invoke") => {
                let wrapped = json!({ "app_id": app_id, "tool": tool, "arguments": args });
                self.dispatch_mcp_tool("apps_invoke", &wrapped, bearer, None, Some(app_id))
            }
            _ => self.dispatch_mcp_tool(tool, &args, bearer, None, scoped_app_id),
        }
    }

    fn scoped_tools_for(&self, app_id: &str) -> Vec<Value> {
        let mut tools = mcp_tool_definitions();
        if let Some(app) = self.discover().get(app_id) {
            for entry in &app.manifest.mcp_tools {
                if let Some(name) = entry.as_str() {
                    tools.push(json!({
                        "name": name,
                        "description": format!("App tool '{name}' declared by {app_id}"),
                        "inputSchema": { "type": "object" }
                    }));
                } else if entry.is_object() {
                    tools.push(entry.clone());
                }
            }
        }
        tools
    }

    fn dispatch_mcp_tool(
        &self,
        name: &str,
        args: &Value,
        bearer: Option<&str>,
        rpc_id: Option<Value>,
        scoped_app_id: Option<&str>,
    ) -> Response {
        // When invoked via `/v1/apps/{id}/mcp`, allow calling an app's declared tool directly
        // through `tools/call` by routing through `apps_invoke`.
        if let Some(app_id) = scoped_app_id {
            if !matches!(name, "apps_list" | "apps_status" | "apps_invoke") {
                let wrapped = json!({
                    "app_id": app_id,
                    "tool": name,
                    "arguments": args,
                });
                return self.exec_apps_invoke(&wrapped, bearer, rpc_id);
            }
        }

        match name {
            "apps_list" => {
                let discovered = self.discover();
                let licensed = self.license.has_cached_license(bearer);
                let apps: Vec<Value> = discovered
                    .values()
                    .map(|app| app.summary_json(self.is_entitled_for(app, bearer)))
                    .collect();
                let data = json!({
                    "apps": apps,
                    "apps_dir": self.apps_dir.display().to_string(),
                    "mode": self.mode_for(&discovered),
                    "licensed": licensed,
                });
                mcp_ok(rpc_id, data)
            }
            "apps_status" => self.exec_apps_status(args, bearer, rpc_id),
            "apps_invoke" => self.exec_apps_invoke(args, bearer, rpc_id),
            _ => mcp_err(rpc_id, 404, -32602, &format!("unknown tool: {name}"), None),
        }
    }

    fn exec_apps_status(&self, args: &Value, bearer: Option<&str>, rpc_id: Option<Value>) -> Response {
        let discovered = self.discover();
        let licensed = self.license.has_cached_license(bearer);
        let requested_id = args
            .get("app_id")
            .or_else(|| args.get("id"))
            .and_then(Value::as_str);

        if let Some(app_id) = requested_id {
            if !is_valid_app_id(app_id) {
                return mcp_err(rpc_id, 400, -32602, "invalid app_id", None);
            }
            match discovered.get(app_id) {
                Some(app) => {
                    let entitled = self.is_entitled_for(app, bearer);
                    let data = json!({
                        "installed": true,
                        "licensed": licensed,
                        "app": app.summary_json(entitled),
                    });
                    mcp_ok(rpc_id, data)
                }
                None => mcp_err(
                    rpc_id,
                    404,
                    -32004,
                    &format!("app '{app_id}' is not installed"),
                    Some(json!({ "installed": false, "app_id": app_id })),
                ),
            }
        } else {
            let apps: Vec<Value> = discovered
                .values()
                .map(|app| app.summary_json(self.is_entitled_for(app, bearer)))
                .collect();
            mcp_ok(
                rpc_id,
                json!({
                    "apps_dir": self.apps_dir.display().to_string(),
                    "mode": self.mode_for(&discovered),
                    "licensed": licensed,
                    "count": apps.len(),
                    "apps": apps,
                }),
            )
        }
    }

    fn exec_apps_invoke(&self, args: &Value, bearer: Option<&str>, rpc_id: Option<Value>) -> Response {
        let Some(app_id) = args
            .get("app_id")
            .or_else(|| args.get("id"))
            .and_then(Value::as_str)
        else {
            return mcp_err(rpc_id, 400, -32602, "missing required 'app_id'", None);
        };
        if !is_valid_app_id(app_id) {
            return mcp_err(rpc_id, 400, -32602, "invalid app_id", None);
        }
        let Some(tool) = args
            .get("tool")
            .or_else(|| args.get("action"))
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|t| !t.is_empty())
        else {
            return mcp_err(rpc_id, 400, -32602, "missing required 'tool'", None);
        };

        let discovered = self.discover();
        let Some(app) = discovered.get(app_id) else {
            return mcp_err(rpc_id, 404, -32004, &format!("app '{app_id}' is not installed"), None);
        };

        // Enforce the exact same strict paid entitlement gate as static serving.
        if !self.is_entitled_for(app, bearer) {
            let body = payment_required_body(&app.manifest.id);
            return mcp_err(rpc_id, 402, -32002, "license_required", Some(body));
        }

        let tool_args = args.get("arguments").cloned().unwrap_or_else(|| json!({}));
        let declared = app.manifest.mcp_tools.iter().any(|entry| {
            entry.as_str() == Some(tool)
                || entry.get("name").and_then(Value::as_str) == Some(tool)
        });

        mcp_ok(
            rpc_id,
            json!({
                "ok": true,
                "app_id": app.manifest.id,
                "tool": tool,
                "declared": declared,
                "arguments": tool_args,
                "bridge": {
                    "protocol": "hanzo.app.bridge.v1",
                    "type": "hanzo:mcp:invoke",
                    "app_id": app.manifest.id,
                    "tool": tool,
                    "arguments": args.get("arguments").cloned().unwrap_or_else(|| json!({})),
                },
            }),
        )
    }
}

impl Default for AppServices {
    fn default() -> Self {
        Self::new()
    }
}

impl Subsystem for AppServices {
    fn name(&self) -> &'static str {
        "apps"
    }
    fn prefix(&self) -> &'static str {
        "/v1/apps"
    }
    fn resident(&self) -> bool {
        true
    }
    fn start(&self) -> Fut<'_, io::Result<()>> {
        Box::pin(async { Ok(()) })
    }
    fn frame<'a>(&'a self, _who: &'a str, req: Request) -> Fut<'a, io::Result<Reply>> {
        Box::pin(async move { Ok(Reply::Whole(self.handle_api(&req))) })
    }
    fn stop(&self) -> Fut<'_, ()> {
        Box::pin(async {})
    }
}

/// Native `/v1/mcp` JSON-RPC subsystem exposing `apps_list`, `apps_status`, and `apps_invoke`.
pub struct McpSub {
    apps: Arc<AppServices>,
}

impl McpSub {
    pub fn new(apps: Arc<AppServices>) -> Self {
        Self { apps }
    }
}

impl Subsystem for McpSub {
    fn name(&self) -> &'static str {
        "mcp"
    }
    fn prefix(&self) -> &'static str {
        "/v1/mcp"
    }
    fn resident(&self) -> bool {
        true
    }
    fn start(&self) -> Fut<'_, io::Result<()>> {
        Box::pin(async { Ok(()) })
    }
    fn frame<'a>(&'a self, _who: &'a str, req: Request) -> Fut<'a, io::Result<Reply>> {
        Box::pin(async move {
            let resp = match req.method.as_str() {
                "POST" => self.apps.handle_mcp_request(&req, None),
                "GET" => Response::json(200, &json!({ "tools": mcp_tool_definitions() })),
                _ => Response::error(405, "POST /v1/mcp"),
            };
            Ok(Reply::Whole(resp))
        })
    }
    fn stop(&self) -> Fut<'_, ()> {
        Box::pin(async {})
    }
}

fn load_manifest(id: &str, source: &BundleSource) -> AppManifest {
    let raw: Option<RawManifest> = read_bundle_file(source, id, "manifest.json")
        .and_then(|bytes| serde_json::from_slice(&bytes).ok());

    let default_tier = if DEFAULT_FOUNDERS_APP_IDS.contains(&id) {
        "founders"
    } else {
        "free"
    };

    match raw {
        Some(m) => {
            let tier = m
                .tier
                .as_deref()
                .map(|t| t.trim().to_ascii_lowercase())
                .filter(|t| !t.is_empty())
                .unwrap_or_else(|| default_tier.to_string());
            AppManifest {
                id: m
                    .id
                    .filter(|s| is_valid_app_id(s))
                    .unwrap_or_else(|| id.to_string()),
                name: m
                    .name
                    .filter(|s| !s.trim().is_empty())
                    .unwrap_or_else(|| id.to_string()),
                version: m
                    .version
                    .filter(|s| !s.trim().is_empty())
                    .unwrap_or_else(|| "0.0.0".to_string()),
                suite: m
                    .suite
                    .filter(|s| !s.trim().is_empty())
                    .unwrap_or_else(|| "Local".to_string()),
                tier,
                mcp_tools: m.mcp_tools,
                api_upstream: m.api_upstream,
            }
        }
        None => AppManifest {
            id: id.to_string(),
            name: id.to_string(),
            version: "0.0.0".to_string(),
            suite: "Local".to_string(),
            tier: default_tier.to_string(),
            mcp_tools: Vec::new(),
            api_upstream: None,
        },
    }
}

pub fn mcp_tool_definitions() -> Vec<Value> {
    vec![
        json!({
            "name": "apps_list",
            "description": "List locally discovered Hanzo app bundles (.zip and directory) and license state",
            "inputSchema": {
                "type": "object",
                "properties": {},
                "additionalProperties": false
            }
        }),
        json!({
            "name": "apps_status",
            "description": "Get manifest, format, URL, and entitlement status for a local app bundle",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "app_id": { "type": "string", "description": "Optional app bundle id" }
                }
            }
        }),
        json!({
            "name": "apps_invoke",
            "description": "Invoke an MCP control tool on a locally hosted Hanzo app (enforces paid entitlement gate)",
            "inputSchema": {
                "type": "object",
                "required": ["app_id", "tool"],
                "properties": {
                    "app_id": { "type": "string" },
                    "tool": { "type": "string" },
                    "arguments": { "type": "object" }
                }
            }
        }),
    ]
}

fn mcp_ok(rpc_id: Option<Value>, data: Value) -> Response {
    match rpc_id {
        Some(id) => Response::json(
            200,
            &json!({
                "jsonrpc": "2.0",
                "id": id,
                "result": {
                    "content": [{ "type": "text", "text": data.to_string() }],
                    "structuredContent": data,
                    "isError": false
                }
            }),
        ),
        None => Response::json(200, &data),
    }
}

fn mcp_err(
    rpc_id: Option<Value>,
    http_status: u16,
    rpc_code: i64,
    message: &str,
    data: Option<Value>,
) -> Response {
    match rpc_id {
        Some(id) => {
            let mut err_obj = json!({ "code": rpc_code, "message": message });
            if let Some(d) = data {
                err_obj["data"] = d;
            }
            Response::json(
                http_status,
                &json!({
                    "jsonrpc": "2.0",
                    "id": id,
                    "error": err_obj,
                }),
            )
        }
        None => match data {
            Some(d) => Response::json(http_status, &d),
            None => Response::error(http_status, message),
        },
    }
}
