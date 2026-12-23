// Copyright (C) 2026, Hanzo AI, Inc. All rights reserved.
// SPDX-License-Identifier: BSD-3-Clause-Eco

use super::archive::FRAME_ANCESTORS_CSP;
use super::license::{parse_timestamp_secs, UPGRADE_URL};
use super::{AppServices, McpSub};
use crate::auth::Verifier;
use crate::daemon::{Daemon, Via};
use crate::table::{Reply, Table};
use crate::zap::{Request, Response};
use serde_json::{json, Value};
use std::fs::{self, File};
use std::io::Write;
use std::path::Path;
use std::sync::Arc;
use zip::write::SimpleFileOptions;
use zip::ZipWriter;

fn req(method: &str, target: &str) -> Request {
    Request {
        method: method.into(),
        target: target.into(),
        headers: vec![],
        body: vec![],
    }
}

fn req_json(method: &str, target: &str, body: &Value, bearer: Option<&str>) -> Request {
    let mut headers = vec![("Content-Type".into(), "application/json".into())];
    if let Some(tok) = bearer {
        headers.push(("Authorization".into(), format!("Bearer {tok}")));
    }
    Request {
        method: method.into(),
        target: target.into(),
        headers,
        body: serde_json::to_vec(body).unwrap(),
    }
}

fn header_val<'a>(resp: &'a Response, name: &str) -> Option<&'a str> {
    resp.headers
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case(name))
        .map(|(_, v)| v.as_str())
}

fn create_zip_bundle(path: &Path, files: &[(&str, &[u8])]) {
    let file = File::create(path).unwrap();
    let mut writer = ZipWriter::new(file);
    let opts = SimpleFileOptions::default().compression_method(zip::CompressionMethod::Deflated);
    for (name, data) in files {
        writer.start_file(*name, opts).unwrap();
        writer.write_all(data).unwrap();
    }
    writer.finish().unwrap();
}

fn build_daemon_with(apps: Arc<AppServices>) -> Daemon {
    let table = Table::new(vec![
        apps.clone(),
        Arc::new(McpSub::new(apps.clone())),
    ]);
    assert!(table.validate_canonical_prefixes().is_ok());
    Daemon {
        table: Arc::new(table),
        verifier: Arc::new(Verifier::new("https://hanzo.ai".into())),
        engine: Arc::new(crate::engine::Engine::new(Arc::new(crate::pins::Pins::of("{}", "{}")))),
        apps,
        events: crate::events::StateBus::detached(),
        si_at_home: None,
    }
}

#[test]
fn directory_bundle_serves_assets_spa_fallback_redirect_and_csp_headers() {
    let tmp = tempfile::tempdir().unwrap();
    let app_dir = tmp.path().join("notes");
    fs::create_dir_all(app_dir.join("assets")).unwrap();
    fs::write(
        app_dir.join("manifest.json"),
        serde_json::to_vec(&json!({
            "id": "notes",
            "name": "Hanzo Notes",
            "version": "1.2.0",
            "suite": "Personal",
            "tier": "free",
            "mcp_tools": ["notes.list", "notes.create"]
        }))
        .unwrap(),
    )
    .unwrap();
    fs::write(app_dir.join("index.html"), b"<!doctype html><h1>Notes</h1>").unwrap();
    fs::write(app_dir.join("assets/app.js"), b"console.log('notes');").unwrap();

    let svc = AppServices::with_dirs(tmp.path().to_path_buf(), tmp.path().join("license.json"))
        .with_env_token_override(None);

    // 302 redirect on missing trailing slash
    let r_redir = svc.handle_static(&req("GET", "/apps/notes"));
    assert_eq!(r_redir.status, 302);
    assert_eq!(header_val(&r_redir, "Location"), Some("/apps/notes/"));

    // Root index.html with CSP frame-ancestors + nosniff
    let r_index = svc.handle_static(&req("GET", "/apps/notes/"));
    assert_eq!(r_index.status, 200);
    assert_eq!(header_val(&r_index, "Content-Type"), Some("text/html; charset=utf-8"));
    assert_eq!(header_val(&r_index, "Content-Security-Policy"), Some(FRAME_ANCESTORS_CSP));
    assert_eq!(header_val(&r_index, "X-Content-Type-Options"), Some("nosniff"));
    assert_eq!(String::from_utf8(r_index.body).unwrap(), "<!doctype html><h1>Notes</h1>");

    // Nested static JS asset
    let r_js = svc.handle_static(&req("GET", "/apps/notes/assets/app.js"));
    assert_eq!(r_js.status, 200);
    assert_eq!(
        header_val(&r_js, "Content-Type"),
        Some("application/javascript; charset=utf-8")
    );
    assert_eq!(String::from_utf8(r_js.body).unwrap(), "console.log('notes');");

    // SPA fallback on extensionless route
    let r_spa = svc.handle_static(&req("GET", "/apps/notes/folder/42"));
    assert_eq!(r_spa.status, 200);
    assert_eq!(header_val(&r_spa, "Content-Type"), Some("text/html; charset=utf-8"));
    assert_eq!(String::from_utf8(r_spa.body).unwrap(), "<!doctype html><h1>Notes</h1>");

    // Missing file with extension returns 404 (not SPA fallback)
    let r_404 = svc.handle_static(&req("GET", "/apps/notes/assets/missing.js"));
    assert_eq!(r_404.status, 404);
}

#[test]
fn zip_bundle_serves_directly_without_extraction() {
    let tmp = tempfile::tempdir().unwrap();
    let zip_path = tmp.path().join("canvas.zip");
    create_zip_bundle(
        &zip_path,
        &[
            (
                "manifest.json",
                br#"{"id":"canvas","name":"Hanzo Canvas","version":"0.9.1","suite":"Creative","tier":"free","mcp_tools":["canvas.export"]}"#,
            ),
            ("index.html", b"<!doctype html><div id='canvas'>ZIP OK</div>"),
            ("static/style.css", b"body { color: #fff; }"),
        ],
    );

    let svc = AppServices::with_dirs(tmp.path().to_path_buf(), tmp.path().join("license.json"))
        .with_env_token_override(None);

    // Ensure no extracted directory exists
    assert!(!tmp.path().join("canvas").exists());

    let r_index = svc.handle_static(&req("GET", "/apps/canvas/"));
    assert_eq!(r_index.status, 200);
    assert_eq!(header_val(&r_index, "Content-Security-Policy"), Some(FRAME_ANCESTORS_CSP));
    assert_eq!(header_val(&r_index, "X-Content-Type-Options"), Some("nosniff"));
    assert_eq!(
        String::from_utf8(r_index.body).unwrap(),
        "<!doctype html><div id='canvas'>ZIP OK</div>"
    );

    let r_css = svc.handle_static(&req("GET", "/apps/canvas/static/style.css"));
    assert_eq!(r_css.status, 200);
    assert_eq!(header_val(&r_css, "Content-Type"), Some("text/css; charset=utf-8"));
    assert_eq!(String::from_utf8(r_css.body).unwrap(), "body { color: #fff; }");

    // SPA fallback works inside zip too
    let r_spa = svc.handle_static(&req("GET", "/apps/canvas/boards/main"));
    assert_eq!(r_spa.status, 200);
    assert_eq!(
        String::from_utf8(r_spa.body).unwrap(),
        "<!doctype html><div id='canvas'>ZIP OK</div>"
    );

    // Confirm nothing was extracted to disk
    assert!(!tmp.path().join("canvas").exists());

    // GET /v1/apps reports format="zip" and mode="local"
    let r_list = svc.handle_api(&req("GET", "/v1/apps"));
    assert_eq!(r_list.status, 200);
    let list_json: Value = serde_json::from_slice(&r_list.body).unwrap();
    assert_eq!(list_json["mode"], "local");
    assert_eq!(list_json["licensed"], false);
    assert_eq!(list_json["apps"][0]["id"], "canvas");
    assert_eq!(list_json["apps"][0]["format"], "zip");
}

#[test]
fn path_traversal_encoded_null_and_escaping_symlinks_are_rejected() {
    let tmp = tempfile::tempdir().unwrap();
    let secret = tmp.path().join("secret.txt");
    fs::write(&secret, b"TOP_SECRET").unwrap();

    let app_dir = tmp.path().join("demo");
    fs::create_dir_all(&app_dir).unwrap();
    fs::write(app_dir.join("index.html"), b"ok").unwrap();

    #[cfg(unix)]
    std::os::unix::fs::symlink(&secret, app_dir.join("escape.txt")).unwrap();

    let svc = AppServices::with_dirs(tmp.path().to_path_buf(), tmp.path().join("license.json"))
        .with_env_token_override(None);

    for bad_path in [
        "/apps/demo/../secret.txt",
        "/apps/demo/%2e%2e/secret.txt",
        "/apps/demo/%2E%2E/secret.txt",
        "/apps/demo/%252e%252e/secret.txt",
        "/apps/demo/a/../../secret.txt",
        "/apps/demo/index.html%00.png",
        "/apps/demo/..\\secret.txt",
        "/apps/demo/%5csecret.txt",
    ] {
        let r = svc.handle_static(&req("GET", bad_path));
        assert!(
            r.status == 400 || r.status == 403,
            "expected 400/403 for traversal path {bad_path}, got {} ({})",
            r.status,
            String::from_utf8_lossy(&r.body)
        );
        assert!(!String::from_utf8_lossy(&r.body).contains("TOP_SECRET"));
    }

    #[cfg(unix)]
    {
        let r_sym = svc.handle_static(&req("GET", "/apps/demo/escape.txt"));
        assert_eq!(r_sym.status, 403, "escaping symlink must be forbidden");
        assert!(!String::from_utf8_lossy(&r_sym.body).contains("TOP_SECRET"));
    }
}

#[test]
fn paid_founders_bundle_enforces_402_unlicensed_and_200_when_licensed() {
    let tmp = tempfile::tempdir().unwrap();
    let zip_path = tmp.path().join("crm.zip");
    create_zip_bundle(
        &zip_path,
        &[
            (
                "manifest.json",
                br#"{"id":"crm","name":"Hanzo CRM","version":"2.0.0","suite":"Sales & Commerce","tier":"founders","mcp_tools":["contacts.list"]}"#,
            ),
            ("index.html", b"<!doctype html><h1>PAID_CRM_SECRET_BUNDLE</h1>"),
        ],
    );
    let license_path = tmp.path().join("license.json");

    // 1. Unlicensed: 402 Payment Required and NEVER serves bundle bytes
    let svc_unlicensed = AppServices::with_dirs(tmp.path().to_path_buf(), license_path.clone())
        .with_env_token_override(None);

    let r_402 = svc_unlicensed.handle_static(&req("GET", "/apps/crm/"));
    assert_eq!(r_402.status, 402);
    let body_402: Value = serde_json::from_slice(&r_402.body).unwrap();
    assert_eq!(body_402["error"], "license_required");
    assert_eq!(body_402["app_id"], "crm");
    assert_eq!(body_402["upgrade_url"], UPGRADE_URL);
    assert!(!String::from_utf8_lossy(&r_402.body).contains("PAID_CRM_SECRET_BUNDLE"));

    // 2. Expired license.json still returns 402
    fs::write(
        &license_path,
        serde_json::to_vec(&json!({
            "active": true,
            "expires_at": "2020-01-01T00:00:00Z"
        }))
        .unwrap(),
    )
    .unwrap();
    let r_expired = svc_unlicensed.handle_static(&req("GET", "/apps/crm/"));
    assert_eq!(r_expired.status, 402);

    // 3. Active, non-expired license.json returns 200 and serves paid bundle
    fs::write(
        &license_path,
        serde_json::to_vec(&json!({
            "active": true,
            "expires_at": "2099-01-01T00:00:00Z"
        }))
        .unwrap(),
    )
    .unwrap();
    let r_200 = svc_unlicensed.handle_static(&req("GET", "/apps/crm/"));
    assert_eq!(r_200.status, 200);
    assert!(String::from_utf8_lossy(&r_200.body).contains("PAID_CRM_SECRET_BUNDLE"));

    let r_list_lic = svc_unlicensed.handle_api(&req("GET", "/v1/apps"));
    let list_lic: Value = serde_json::from_slice(&r_list_lic.body).unwrap();
    assert_eq!(list_lic["licensed"], true);
    assert_eq!(list_lic["apps"][0]["entitled"], true);

    // 4. HANZO_LICENSE_TOKEN grants access even without license.json
    fs::remove_file(&license_path).unwrap();
    let svc_env = AppServices::with_dirs(tmp.path().to_path_buf(), license_path.clone())
        .with_env_token_override(Some("hnz_lic_founders_valid_12345".into()));
    assert_eq!(svc_env.handle_static(&req("GET", "/apps/crm/")).status, 200);

    // 5. Authorization: Bearer entitlement hook accepts valid token & rejects invalid token
    let svc_hook = AppServices::with_dirs(tmp.path().to_path_buf(), license_path)
        .with_env_token_override(None)
        .with_bearer_hook(Arc::new(|tok, app_id| tok == "valid-entitlement-token" && app_id == "crm"));
    let mut bad_auth = req("GET", "/apps/crm/");
    bad_auth.headers.push(("Authorization".into(), "Bearer wrong-token".into()));
    assert_eq!(svc_hook.handle_static(&bad_auth).status, 402);

    let mut good_auth = req("GET", "/apps/crm/");
    good_auth
        .headers
        .push(("Authorization".into(), "Bearer valid-entitlement-token".into()));
    assert_eq!(svc_hook.handle_static(&good_auth).status, 200);
}

#[tokio::test]
async fn mcp_tools_and_daemon_http_router_enforce_entitlements_end_to_end() {
    let tmp = tempfile::tempdir().unwrap();
    let free_dir = tmp.path().join("editor");
    fs::create_dir_all(&free_dir).unwrap();
    fs::write(free_dir.join("index.html"), b"<html>Editor</html>").unwrap();
    fs::write(
        free_dir.join("manifest.json"),
        br#"{"id":"editor","name":"Hanzo Editor","version":"1.0.0","suite":"Development","tier":"free","mcp_tools":["editor.open"]}"#,
    )
    .unwrap();

    create_zip_bundle(
        &tmp.path().join("crm.zip"),
        &[
            (
                "manifest.json",
                br#"{"id":"crm","name":"Hanzo CRM","version":"1.0.0","suite":"Sales & Commerce","tier":"founders","mcp_tools":["contacts.list"]}"#,
            ),
            ("index.html", b"<html>CRM</html>"),
        ],
    );

    let license_path = tmp.path().join("license.json");
    let apps = Arc::new(
        AppServices::with_dirs(tmp.path().to_path_buf(), license_path.clone())
            .with_env_token_override(None),
    );
    let daemon = build_daemon_with(apps);

    // GET /v1/apps through Daemon over Via::Http (no bearer needed for local discovery)
    let (Reply::Whole(r_apps), _) = daemon.handle(Via::Http, req("GET", "/v1/apps")).await else {
        panic!("expected whole response");
    };
    assert_eq!(r_apps.status, 200);
    let apps_body: Value = serde_json::from_slice(&r_apps.body).unwrap();
    assert_eq!(apps_body["mode"], "local");
    assert_eq!(apps_body["licensed"], false);
    assert_eq!(apps_body["apps"].as_array().unwrap().len(), 2);

    // MCP tools/list on /v1/mcp
    let list_rpc = json!({ "jsonrpc": "2.0", "id": 1, "method": "tools/list" });
    let (Reply::Whole(r_tools), _) = daemon
        .handle(Via::Http, req_json("POST", "/v1/mcp", &list_rpc, None))
        .await
    else {
        panic!("expected whole response");
    };
    assert_eq!(r_tools.status, 200);
    let tools_json: Value = serde_json::from_slice(&r_tools.body).unwrap();
    let names: Vec<&str> = tools_json["result"]["tools"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|t| t["name"].as_str())
        .collect();
    assert!(names.contains(&"apps_list"));
    assert!(names.contains(&"apps_status"));
    assert!(names.contains(&"apps_invoke"));

    // MCP apps_list & apps_status
    let call_list = json!({
        "jsonrpc": "2.0",
        "id": 2,
        "method": "tools/call",
        "params": { "name": "apps_list", "arguments": {} }
    });
    let (Reply::Whole(r_call_list), _) = daemon
        .handle(Via::Http, req_json("POST", "/v1/mcp", &call_list, None))
        .await
    else {
        panic!();
    };
    assert_eq!(r_call_list.status, 200);
    let call_list_json: Value = serde_json::from_slice(&r_call_list.body).unwrap();
    assert_eq!(
        call_list_json["result"]["structuredContent"]["apps"]
            .as_array()
            .unwrap()
            .len(),
        2
    );

    let call_status = json!({
        "jsonrpc": "2.0",
        "id": 3,
        "method": "tools/call",
        "params": { "name": "apps_status", "arguments": { "app_id": "crm" } }
    });
    let (Reply::Whole(r_status), _) = daemon
        .handle(Via::Http, req_json("POST", "/v1/mcp", &call_status, None))
        .await
    else {
        panic!();
    };
    assert_eq!(r_status.status, 200);
    let status_json: Value = serde_json::from_slice(&r_status.body).unwrap();
    assert_eq!(status_json["result"]["structuredContent"]["installed"], true);
    assert_eq!(status_json["result"]["structuredContent"]["app"]["entitled"], false);

    // MCP apps_invoke on free app succeeds
    let invoke_free = json!({
        "jsonrpc": "2.0",
        "id": 4,
        "method": "tools/call",
        "params": {
            "name": "apps_invoke",
            "arguments": { "app_id": "editor", "tool": "editor.open", "arguments": { "file": "README.md" } }
        }
    });
    let (Reply::Whole(r_free_inv), _) = daemon
        .handle(Via::Http, req_json("POST", "/v1/mcp", &invoke_free, None))
        .await
    else {
        panic!();
    };
    assert_eq!(r_free_inv.status, 200);
    let free_inv_json: Value = serde_json::from_slice(&r_free_inv.body).unwrap();
    assert_eq!(free_inv_json["result"]["structuredContent"]["ok"], true);
    assert_eq!(free_inv_json["result"]["structuredContent"]["declared"], true);

    // MCP apps_invoke on unlicensed founders app via /v1/mcp AND /v1/apps/crm/mcp returns 402 license_required!
    let invoke_paid = json!({
        "jsonrpc": "2.0",
        "id": 5,
        "method": "tools/call",
        "params": {
            "name": "apps_invoke",
            "arguments": { "app_id": "crm", "tool": "contacts.list", "arguments": {} }
        }
    });
    let (Reply::Whole(r_paid_denied), _) = daemon
        .handle(Via::Http, req_json("POST", "/v1/mcp", &invoke_paid, None))
        .await
    else {
        panic!();
    };
    assert_eq!(r_paid_denied.status, 402);
    let denied_json: Value = serde_json::from_slice(&r_paid_denied.body).unwrap();
    assert_eq!(denied_json["error"]["message"], "license_required");
    assert_eq!(denied_json["error"]["data"]["error"], "license_required");
    assert_eq!(denied_json["error"]["data"]["app_id"], "crm");

    let direct_scoped = json!({ "tool": "contacts.list", "arguments": {} });
    let (Reply::Whole(r_scoped_denied), _) = daemon
        .handle(Via::Http, req_json("POST", "/v1/apps/crm/mcp", &direct_scoped, None))
        .await
    else {
        panic!();
    };
    assert_eq!(r_scoped_denied.status, 402);
    let scoped_denied_json: Value = serde_json::from_slice(&r_scoped_denied.body).unwrap();
    assert_eq!(scoped_denied_json["error"], "license_required");
    assert_eq!(scoped_denied_json["upgrade_url"], UPGRADE_URL);

    // Activate cached license -> BOTH /apps/crm/ and POST /v1/apps/crm/mcp succeed with 200!
    fs::write(
        &license_path,
        serde_json::to_vec(&json!({ "active": true, "expires_at": "2099-12-31T23:59:59Z" })).unwrap(),
    )
    .unwrap();

    let (Reply::Whole(r_crm_html), _) = daemon.handle(Via::Http, req("GET", "/apps/crm/")).await else {
        panic!();
    };
    assert_eq!(r_crm_html.status, 200);
    assert_eq!(String::from_utf8(r_crm_html.body).unwrap(), "<html>CRM</html>");

    let (Reply::Whole(r_scoped_ok), _) = daemon
        .handle(Via::Http, req_json("POST", "/v1/apps/crm/mcp", &direct_scoped, None))
        .await
    else {
        panic!();
    };
    assert_eq!(r_scoped_ok.status, 200);
    let scoped_ok_json: Value = serde_json::from_slice(&r_scoped_ok.body).unwrap();
    assert_eq!(scoped_ok_json["ok"], true);
    assert_eq!(scoped_ok_json["app_id"], "crm");
    assert_eq!(scoped_ok_json["tool"], "contacts.list");
}

#[test]
fn rfc3339_timestamp_parser_handles_utc_offsets_and_invalid_inputs() {
    assert_eq!(parse_timestamp_secs("1970-01-01T00:00:00Z"), Some(0));
    assert_eq!(parse_timestamp_secs("2026-01-01T00:00:00Z"), Some(1_767_225_600));
    assert_eq!(parse_timestamp_secs("2026-01-01T01:00:00+01:00"), Some(1_767_225_600));
    assert_eq!(parse_timestamp_secs("2026-01-01T00:00:00.500Z"), Some(1_767_225_600));
    assert_eq!(parse_timestamp_secs("1767225600"), Some(1_767_225_600));
    assert_eq!(parse_timestamp_secs("not-a-timestamp"), None);
    assert_eq!(parse_timestamp_secs("2026-02-30T00:00:00Z"), None);
}
