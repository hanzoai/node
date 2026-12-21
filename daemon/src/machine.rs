// Copyright (C) 2026, Hanzo AI, Inc. All rights reserved.
// SPDX-License-Identifier: BSD-3-Clause-Eco

//! This host on Hanzo Cloud: one canonical `Machine` entity at `/v1/machines`.
//!
//! A host is ONE machine per owner however many binaries run on it. The identity
//! is the Ed25519 key at `~/.hanzo/auth/source-key.ed25519` (PKCS#8, migrated
//! once from legacy `~/.config/hanzo/source-key.ed25519` at mode `0600`), shared
//! with the `hanzo` CLI. Linking at `POST /v1/machines` is idempotent on the
//! owner and the key: the cloud answers the same id for the same pair.
//!
//! The id the cloud answers is kept in `~/.hanzo/node/hanzod.json` as `device.id`,
//! beside `device.key`, the fingerprint of the key that linked it. An id is good
//! only with that key: a replaced key links again, and a kept id is named on this
//! host's mesh card only while the key on disk is the one that linked it.
//!
//! A heartbeat (`POST /v1/machines/{id}/heartbeat`) is a JSON document sent as a
//! string and signed with that key over its SHA-256, reporting this host's engine
//! as a `local_ai` provider alongside its structured multi-GPU compute inventory.
//! Org sharing & job execution use a single `PATCH /v1/machines/{id}`; unlinking
//! uses `DELETE /v1/machines/{id}`; persistent ML-KEM-1024 ZAP tunnels dial
//! `https://zap.hanzo.ai/v1/machines/{id}/zap`.

use crate::tasks_worker::{GpuInventory, HardwareInventory};
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use ring::rand::SystemRandom;
use ring::signature::{Ed25519KeyPair, KeyPair};
use serde_json::{json, Value};
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

/// What the cloud takes of one provider's models (`SourceProvider`: `maxModels`,
/// `maxModelName` in bytes).
const MAX_MODELS: usize = 128;
const MAX_MODEL_ID: usize = 128;

/// Structured hardware, model, and worker inventory advertised when linking
/// (`POST /v1/machines`) and beating (`POST /v1/machines/{id}/heartbeat`).
#[derive(Debug, Clone, Default)]
pub struct MachineProfile {
    pub cpu: Value,
    pub gpus: Vec<GpuInventory>,
    pub gpu_count: usize,
    pub total_vram_mb: u64,
    pub free_vram_mb: u64,
    pub backends: Vec<String>,
    pub models: Vec<String>,
    pub worker: Value,
}

impl MachineProfile {
    pub fn from_hardware(hw: &HardwareInventory, providers: &[Value], worker: Value) -> Self {
        let mut models = Vec::new();
        for p in providers {
            if let Some(arr) = p.get("models").and_then(Value::as_array) {
                for id in arr.iter().filter_map(Value::as_str) {
                    if !models.iter().any(|m| m == id) {
                        models.push(id.to_string());
                    }
                }
            }
        }
        Self {
            cpu: hw.cpu_json(),
            gpus: hw.gpus.clone(),
            gpu_count: hw.gpu_count(),
            total_vram_mb: hw.total_vram_mb(),
            free_vram_mb: hw.free_vram_mb(),
            backends: hw.backends.clone(),
            models,
            worker,
        }
    }
}

/// The kind this host links as under `bearer`: `node` for an application's
/// token (the only kind the cloud admits from one), else `desktop`, the kind
/// the `hanzo` CLI links the same key as for a person.
pub fn kind(bearer: Option<&str>) -> &'static str {
    if bearer.is_some_and(crate::me::is_application_jwt) {
        "node"
    } else {
        "desktop"
    }
}

/// Where the host's machine key lives: `~/.hanzo/auth/source-key.ed25519`
/// (atomically migrated once from legacy `~/.config/hanzo/source-key.ed25519`).
pub fn key_path() -> Option<PathBuf> {
    Some(crate::paths::machine_key_file())
}

/// This host in the registry: the record id and the fingerprint of the key that
/// linked it. The id is good only with that key.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Linked {
    pub id: String,
    pub key: String,
}

/// A key's fingerprint: the lowercase hex SHA-256 of its public half.
pub fn fingerprint(kp: &Ed25519KeyPair) -> String {
    use sha2::{Digest, Sha256};
    hex::encode(Sha256::digest(kp.public_key().as_ref()))
}

/// The fingerprint of the key at `path`, without making one.
pub fn fingerprint_at(path: &Path) -> Option<String> {
    let pkcs8 = std::fs::read(path).ok()?;
    Ed25519KeyPair::from_pkcs8(&pkcs8)
        .ok()
        .map(|kp| fingerprint(&kp))
}

/// The link kept in the settings document at `cfg` (`device.id`, `device.key`).
pub fn saved(cfg: &Path) -> Option<Linked> {
    let doc = crate::engine::config_at(cfg);
    let field = |name: &str| {
        doc.get("device")?
            .get(name)?
            .as_str()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string)
    };
    Some(Linked {
        id: field("id")?,
        key: field("key")?,
    })
}

/// Keep `link` in the settings document at `cfg`, or forget it (`None`).
pub fn save(cfg: &Path, link: Option<&Linked>) -> std::io::Result<()> {
    let (id, key) = link.map_or((Value::Null, Value::Null), |l| (json!(l.id), json!(l.key)));
    crate::engine::persist_at(cfg, "device", &[("id", id), ("key", key)])
}

/// The kept link, only while the key at `key` is the one that linked it.
pub fn advertised(cfg: &Path, key: &Path) -> Option<Linked> {
    let link = saved(cfg)?;
    (fingerprint_at(key)? == link.key).then_some(link)
}

/// The link one link-and-beat leaves. `answer` is the beat's status and the link it
/// went under, or, when it got no further than the link, the status the link was
/// refused with (`None` when nothing answered). A 404 (the row is gone) or a 410
/// (the key was revoked), from the link or the beat, forgets the link; any other
/// answered beat keeps the link it went under; no answer leaves `prev` as it was.
pub fn settle(prev: Option<Linked>, answer: Result<(u16, Linked), Option<u16>>) -> Option<Linked> {
    let gone = |code: u16| matches!(code, 404 | 410);
    match answer {
        Ok((code, link)) => (!gone(code)).then_some(link),
        Err(Some(code)) if gone(code) => None,
        Err(_) => prev,
    }
}

/// This host's engine as a `local_ai` provider, from what `GET /v1/ai/models`
/// lists: drafters left out (they serve no request of their own), loaded models
/// first, each id once, and only what the cloud takes, so one odd id never costs
/// the whole beat. It is `ready` only when something serves: a loaded model, a
/// running runtime, or `live` (the engine running or set to autostart); else
/// `limited`. A `ready` provider is what makes the host a dispatch target.
pub fn local_ai(models: &[Value], live: bool) -> Value {
    let loaded = |m: &&Value| m.get("loaded").and_then(Value::as_bool) == Some(true);
    let runtime = |m: &Value| {
        m.get("source")
            .and_then(Value::as_str)
            .is_some_and(|s| s.starts_with("runtime:"))
    };
    let ready = live || models.iter().any(|m| loaded(&m) || runtime(m));
    let mut ids: Vec<&str> = Vec::new();
    for m in models
        .iter()
        .filter(loaded)
        .chain(models.iter().filter(|m| !loaded(m)))
    {
        if ids.len() == MAX_MODELS {
            break;
        }
        if m.get("is_drafter").and_then(Value::as_bool) == Some(true) {
            continue;
        }
        let id = m.get("id").and_then(Value::as_str).unwrap_or("").trim();
        if id.is_empty()
            || id.len() > MAX_MODEL_ID
            || id.chars().any(char::is_control)
            || ids.contains(&id)
        {
            continue;
        }
        ids.push(id);
    }
    let mut p = json!({
        "provider": "hanzod",
        "instance": "hanzod-engine",
        "kind": "local_ai",
        "state": if ready { "ready" } else { "limited" },
        "shared": false,
    });
    if !ids.is_empty() {
        p["models"] = json!(ids);
    }
    p
}

/// Load the PKCS#8 Ed25519 keypair at `path`, generating and writing one (0600)
/// when none exists.
pub fn load_or_create_keypair(path: &std::path::Path) -> Result<Ed25519KeyPair, String> {
    if path.is_file() {
        let pkcs8 = std::fs::read(path)
            .map_err(|e| format!("reading machine key {}: {e}", path.display()))?;
        return Ed25519KeyPair::from_pkcs8(&pkcs8)
            .map_err(|_| format!("invalid Ed25519 keypair in {}", path.display()));
    }
    let doc = Ed25519KeyPair::generate_pkcs8(&SystemRandom::new())
        .map_err(|_| "generating Ed25519 machine keypair".to_string())?;
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)
            .map_err(|e| format!("creating {}: {e}", parent.display()))?;
    }
    write_private(path, doc.as_ref())?;
    Ed25519KeyPair::from_pkcs8(doc.as_ref())
        .map_err(|_| "loading generated Ed25519 machine keypair".to_string())
}

fn write_private(path: &std::path::Path, bytes: &[u8]) -> Result<(), String> {
    #[cfg(unix)]
    {
        use std::io::Write;
        use std::os::unix::fs::OpenOptionsExt;
        let mut f = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(path)
            .map_err(|e| format!("writing {}: {e}", path.display()))?;
        f.write_all(bytes)
            .map_err(|e| format!("writing {}: {e}", path.display()))
    }
    #[cfg(not(unix))]
    {
        std::fs::write(path, bytes).map_err(|e| format!("writing {}: {e}", path.display()))
    }
}

/// The cloud's spelling of this OS and CPU.
pub fn canonical_os() -> &'static str {
    match std::env::consts::OS {
        "macos" => "darwin",
        other => other,
    }
}
pub fn canonical_arch() -> &'static str {
    match std::env::consts::ARCH {
        "aarch64" => "arm64",
        "x86_64" => "amd64",
        other => other,
    }
}

/// The name this host goes by: `HOSTNAME`, else `/etc/hostname`, else (macOS)
/// the local host name, else `hostname`.
pub fn host_name() -> String {
    let clean = |s: String| {
        let t = s.trim().to_string();
        (!t.is_empty()).then_some(t)
    };
    if let Some(h) = std::env::var("HOSTNAME").ok().and_then(clean) {
        return h;
    }
    if let Some(h) = std::fs::read_to_string("/etc/hostname")
        .ok()
        .and_then(clean)
    {
        return h;
    }
    #[cfg(target_os = "macos")]
    if let Some(h) = crate::proc::bg_std_cmd("scutil")
        .args(["--get", "LocalHostName"])
        .output()
        .ok()
        .filter(|o| o.status.success())
        .and_then(|o| clean(String::from_utf8_lossy(&o.stdout).to_string()))
    {
        return h;
    }
    crate::proc::bg_std_cmd("hostname")
        .output()
        .ok()
        .filter(|o| o.status.success())
        .and_then(|o| clean(String::from_utf8_lossy(&o.stdout).to_string()))
        .unwrap_or_else(|| "unknown".to_string())
}

/// Callback for sending a JSON body (`POST` / `PATCH`) with optional bearer token.
pub type JsonSend<'a> = &'a dyn Fn(&str, &Value, Option<&str>) -> Result<(u16, Value), String>;

/// Callback for sending a bodyless request (`DELETE`) with optional bearer token.
pub type JsonDelete<'a> = &'a dyn Fn(&str, Option<&str>) -> Result<(u16, Value), String>;

/// Link/register this machine at `POST /v1/machines` (idempotent on the key)
/// with its full `{cpu, gpus, models, worker}` profile, and learn its id.
#[allow(clippy::too_many_arguments)]
pub fn link(
    api: &str,
    bearer: Option<&str>,
    kp: &Ed25519KeyPair,
    name: &str,
    version: &str,
    profile: &MachineProfile,
    post: JsonSend<'_>,
) -> Result<String, (Option<u16>, String)> {
    let body = json!({
        "kind": kind(bearer),
        "name": name,
        "os": canonical_os(),
        "arch": canonical_arch(),
        "version": version,
        "key": URL_SAFE_NO_PAD.encode(kp.public_key().as_ref()),
        "cpu": profile.cpu,
        "gpus": profile.gpus,
        "gpu_count": profile.gpu_count,
        "total_vram_mb": profile.total_vram_mb,
        "free_vram_mb": profile.free_vram_mb,
        "backends": profile.backends,
        "models": profile.models,
        "worker": profile.worker,
    });
    let (code, val) = post(
        &format!("{}/v1/machines", api.trim_end_matches('/')),
        &body,
        bearer,
    )
    .map_err(|e| (None, e))?;
    if !(200..300).contains(&code) {
        return Err((
            Some(code),
            format!(
                "link machine: HTTP {code}: {}",
                val.get("detail").and_then(Value::as_str).unwrap_or("")
            ),
        ));
    }
    val.get("data")
        .unwrap_or(&val)
        .get("id")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .ok_or_else(|| {
            (
                Some(code),
                "link machine: the cloud answered no id".to_string(),
            )
        })
}

/// Unlink this machine at `DELETE /v1/machines/{id}`.
#[allow(dead_code)]
pub fn unlink(
    api: &str,
    bearer: Option<&str>,
    id: &str,
    delete: JsonDelete<'_>,
) -> Result<u16, String> {
    let (code, val) = delete(
        &format!("{}/v1/machines/{id}", api.trim_end_matches('/')),
        bearer,
    )?;
    if !(200..300).contains(&code) && code != 404 {
        return Err(format!(
            "unlink machine: HTTP {code}: {}",
            val.get("detail").and_then(Value::as_str).unwrap_or("")
        ));
    }
    Ok(code)
}

/// The bytes the cloud verifies a heartbeat against (`beatMessage`): the id and
/// the lowercase hex SHA-256 of the exact beat document sent.
pub fn signing_message(id: &str, doc: &str) -> String {
    use sha2::{Digest, Sha256};
    format!(
        "hanzo-source-heartbeat/2\n{id}\n{}\n",
        hex::encode(Sha256::digest(doc.as_bytes()))
    )
}

/// Now, as the cloud wants it: RFC 3339 UTC to the second.
pub fn rfc3339_now() -> String {
    let secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0) as i64;
    let days = secs.div_euclid(86_400);
    let rem = secs.rem_euclid(86_400);
    // civil-from-days (Howard Hinnant), proleptic Gregorian.
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = if m <= 2 { y + 1 } else { y };
    format!(
        "{y:04}-{m:02}-{d:02}T{:02}:{:02}:{:02}Z",
        rem / 3600,
        (rem % 3600) / 60,
        rem % 60
    )
}

/// The persistent ML-KEM-1024 ZAP tunnel address this host advertises under
/// `bearer`: none for a fleet `node`, else `https://zap.hanzo.ai/v1/machines/{id}/zap`.
pub fn zap(bearer: Option<&str>, id: &str) -> String {
    if kind(bearer) == "node" {
        String::new()
    } else {
        format!("https://zap.hanzo.ai/v1/machines/{id}/zap")
    }
}

/// One signed heartbeat to `POST /v1/machines/{id}/heartbeat` reporting
/// `providers` and multi-GPU compute capabilities (`gpus`, `gpu_count`,
/// `total_vram_mb`, `free_vram_mb`, `backends`). Answers the HTTP status and
/// body; a 404 means the row is gone and the caller links again, a 410 that the
/// key was revoked and the caller stops.
#[allow(clippy::too_many_arguments)]
pub fn beat(
    api: &str,
    bearer: Option<&str>,
    kp: &Ed25519KeyPair,
    id: &str,
    version: &str,
    zap: &str,
    providers: &[Value],
    profile: &MachineProfile,
    busy: i32,
    post: JsonSend<'_>,
) -> Result<(u16, Value), String> {
    let doc = json!({
        "at": rfc3339_now(),
        "version": version,
        "zap": zap,
        "providers": providers,
        "busy": busy,
        "cpu": profile.cpu,
        "gpus": profile.gpus,
        "gpu_count": profile.gpu_count,
        "total_vram_mb": profile.total_vram_mb,
        "free_vram_mb": profile.free_vram_mb,
        "backends": profile.backends,
    })
    .to_string();
    let sig = URL_SAFE_NO_PAD.encode(kp.sign(signing_message(id, &doc).as_bytes()).as_ref());
    let body = json!({ "beat": doc, "sig": sig });
    post(
        &format!("{}/v1/machines/{id}/heartbeat", api.trim_end_matches('/')),
        &body,
        bearer,
    )
}

/// Desired org sharing state from `hanzod.json` (`tasks_worker`) or env
/// (`HANZOD_SHARE_SCOPE`, `HANZOD_RUN_JOBS`) for a personal machine link.
/// Defaults to `(None, false)` (fail-closed private) unless explicitly opted in.
pub fn desired_org_sharing(cfg: &Path) -> (Option<String>, bool) {
    let doc = crate::engine::config_at(cfg);
    let tw = doc.get("tasks_worker").cloned().unwrap_or_default();
    let run_jobs = std::env::var("HANZOD_RUN_JOBS")
        .ok()
        .map(|v| {
            !matches!(
                v.trim().to_ascii_lowercase().as_str(),
                "0" | "false" | "off" | "no" | ""
            )
        })
        .or_else(|| tw.get("run_jobs").and_then(Value::as_bool))
        .or_else(|| tw.get("accept_others").and_then(Value::as_bool))
        .unwrap_or(false);
    let scope = std::env::var("HANZOD_SHARE_SCOPE")
        .ok()
        .or_else(|| {
            tw.get("share_scope")
                .and_then(Value::as_str)
                .map(str::to_owned)
        })
        .map(|s| s.trim().to_ascii_lowercase())
        .filter(|s| matches!(s.as_str(), "team" | "org"))
        .or_else(|| run_jobs.then(|| "org".to_string()));
    (scope, run_jobs)
}

/// Synchronize org visibility (`share_scope`) and teammate job execution (`run_jobs`)
/// in one canonical `PATCH /v1/machines/{id}` call immediately after linking a
/// personal machine. Skipped for fleet `node` tokens (already org-visible and
/// org-admin-dispatchable).
pub fn sync_org_sharing(
    api: &str,
    bearer: Option<&str>,
    id: &str,
    share_scope: Option<&str>,
    run_jobs: bool,
    patch: JsonSend<'_>,
) {
    if kind(bearer) == "node" {
        return;
    }
    let mut body = serde_json::Map::new();
    if let Some(scope) = share_scope.filter(|s| matches!(*s, "team" | "org")) {
        body.insert("share_scope".to_string(), json!(scope));
    }
    if run_jobs {
        body.insert("run_jobs".to_string(), json!(true));
    }
    if body.is_empty() {
        return;
    }
    let base = api.trim_end_matches('/');
    let _ = patch(
        &format!("{base}/v1/machines/{id}"),
        &Value::Object(body),
        bearer,
    );
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sync_org_sharing_sends_single_patch_to_v1_machines_and_skips_fleet_node() {
        let calls = std::cell::RefCell::new(Vec::<(String, Value)>::new());
        let patch = |url: &str, body: &Value, _tok: Option<&str>| {
            calls.borrow_mut().push((url.to_string(), body.clone()));
            Ok((200, json!({})))
        };
        sync_org_sharing(
            "https://api.hanzo.ai",
            Some("user.jwt"),
            "dev_0123456789abcdef0123456789abcdef",
            Some("org"),
            true,
            &patch,
        );
        assert_eq!(calls.borrow().len(), 1);
        assert_eq!(
            calls.borrow()[0],
            (
                "https://api.hanzo.ai/v1/machines/dev_0123456789abcdef0123456789abcdef".to_string(),
                json!({ "share_scope": "org", "run_jobs": true })
            )
        );

        calls.borrow_mut().clear();
        // Private default does nothing.
        sync_org_sharing(
            "https://api.hanzo.ai",
            Some("user.jwt"),
            "dev_0123456789abcdef0123456789abcdef",
            None,
            false,
            &patch,
        );
        assert!(calls.borrow().is_empty());

        // Fleet application JWT skips PATCH.
        let app_payload = URL_SAFE_NO_PAD.encode(r#"{"type":"application"}"#);
        let app_jwt = format!("hdr.{app_payload}.sig");
        sync_org_sharing(
            "https://api.hanzo.ai",
            Some(&app_jwt),
            "dev_0123456789abcdef0123456789abcdef",
            Some("org"),
            true,
            &patch,
        );
        assert!(calls.borrow().is_empty());
    }

    #[test]
    fn unlink_sends_delete_to_v1_machines() {
        let seen = std::cell::RefCell::new(Vec::<String>::new());
        let delete = |url: &str, bearer: Option<&str>| {
            assert_eq!(bearer, Some("tok"));
            seen.borrow_mut().push(url.to_string());
            Ok((204, json!({})))
        };
        let code = unlink("https://api.hanzo.ai/", Some("tok"), "mch_123", &delete).unwrap();
        assert_eq!(code, 204);
        assert_eq!(
            seen.borrow().as_slice(),
            &["https://api.hanzo.ai/v1/machines/mch_123"]
        );
    }

    #[test]
    fn signing_message_is_byte_exact_with_the_cloud() {
        // apps/device/dispatch_test.go TestHeartbeatMessageIsByteExact: the same id
        // and document give the same bytes.
        assert_eq!(
            signing_message(
                "dev_0123456789abcdef0123456789abcdef",
                r#"{"at":"2026-11-20T10:00:00Z","version":"1.8.4","zap":"","providers":[],"busy":0}"#
            ),
            "hanzo-source-heartbeat/2\ndev_0123456789abcdef0123456789abcdef\n4981f45477ae97110fc33cc7ef4e46190ce3030f2c3c136beafd9c8b4b508ab2\n"
        );
    }

    #[test]
    fn an_application_links_a_node_and_a_person_the_desktop() {
        let jwt = |claims: Value| {
            format!(
                "e30.{}.sig",
                URL_SAFE_NO_PAD.encode(serde_json::to_vec(&claims).unwrap())
            )
        };
        let app = jwt(json!({"type": "application", "sub": "admin/hanzo-grid", "owner": "hanzo"}));
        let person = jwt(json!({"type": "normal-user", "sub": "3f1c", "owner": "hanzo"}));
        assert_eq!(kind(Some(&app)), "node");
        assert_eq!(kind(Some(&person)), "desktop");
        assert_eq!(kind(Some("hk-not-a-jwt")), "desktop");
        assert_eq!(kind(None), "desktop");
        // A fleet node advertises no zap; a desktop its canonical machine ZAP address.
        assert_eq!(zap(Some(&app), "mch_1"), "");
        assert_eq!(
            zap(Some(&person), "mch_1"),
            "https://zap.hanzo.ai/v1/machines/mch_1/zap"
        );
    }

    #[test]
    fn rfc3339_now_has_the_cloud_shape() {
        let s = rfc3339_now();
        assert_eq!(s.len(), 20, "{s}");
        assert!(s.ends_with('Z') && s.as_bytes()[10] == b'T', "{s}");
        assert!(s.starts_with("20"), "{s}");
    }

    #[test]
    fn link_then_beat_signs_machine_profile_and_multi_gpu_inventory() {
        let dir = tempfile::tempdir().unwrap();
        let kp = load_or_create_keypair(&dir.path().join("source-key.ed25519")).unwrap();
        // The same file loads the same key.
        let again = load_or_create_keypair(&dir.path().join("source-key.ed25519")).unwrap();
        assert_eq!(kp.public_key().as_ref(), again.public_key().as_ref());

        let seen = std::sync::Mutex::new(Vec::<(String, Value)>::new());
        let post =
            |url: &str, body: &Value, bearer: Option<&str>| -> Result<(u16, Value), String> {
                assert_eq!(bearer, Some("tok"));
                seen.lock().unwrap().push((url.to_string(), body.clone()));
                if url.ends_with("/v1/machines") {
                    Ok((
                        201,
                        json!({"id": "mch_abc", "interval": 30, "level": "linked"}),
                    ))
                } else {
                    Ok((
                        200,
                        json!({"interval": 30, "level": "linked", "revoked": false}),
                    ))
                }
            };
        let served = [
            json!({"id": "zen-nano", "loaded": true}),
            json!({"id": "zen-pro-draft", "is_drafter": true}),
        ];
        let providers = [local_ai(&served, false)];
        let profile = MachineProfile {
            cpu: json!({"cores": 20, "model": "Cortex-X925", "arch": "arm64", "memory_bytes": 128u64 << 30}),
            gpus: vec![GpuInventory {
                index: 0,
                vendor: "nvidia".into(),
                name: "NVIDIA GB10".into(),
                memory_total_mb: 131_072,
                memory_free_mb: 98_304,
                memory_total: "131072 MiB".into(),
                arch: "sm_121".into(),
                unified: true,
            }],
            gpu_count: 1,
            total_vram_mb: 131_072,
            free_vram_mb: 98_304,
            backends: vec!["CPU".into(), "CUDA".into(), "NVFP4".into(), "VULKAN".into()],
            models: vec!["zen-nano".into()],
            worker: json!({"enabled": true, "transport": "sse"}),
        };
        let linked = link(
            "https://api.example",
            Some("tok"),
            &kp,
            "dgx",
            "0.6.13",
            &profile,
            &post,
        )
        .unwrap();
        assert_eq!(linked, "mch_abc");
        let zap = zap(Some("tok"), &linked);
        let (code, _) = beat(
            "https://api.example",
            Some("tok"),
            &kp,
            &linked,
            "0.6.13",
            &zap,
            &providers,
            &profile,
            0,
            &post,
        )
        .unwrap();
        assert_eq!(code, 200);

        let seen = seen.lock().unwrap();
        let (url0, b0) = &seen[0];
        assert_eq!(url0, "https://api.example/v1/machines");
        assert_eq!(b0["kind"], "desktop");
        assert_eq!(b0["name"], "dgx");
        assert_eq!(b0["gpu_count"], 1);
        assert_eq!(b0["total_vram_mb"], 131_072);
        assert_eq!(b0["gpus"][0]["vendor"], "nvidia");
        assert_eq!(b0["models"], json!(["zen-nano"]));
        assert_eq!(b0["worker"]["transport"], "sse");

        let (url1, b1) = &seen[1];
        assert_eq!(url1, "https://api.example/v1/machines/mch_abc/heartbeat");
        // The body is the document and its signature, nothing else.
        assert_eq!(b1.as_object().unwrap().len(), 2, "{b1}");
        let doc = b1["beat"].as_str().unwrap();
        // The signature verifies over the cloud's message with the linked public key.
        let msg = signing_message("mch_abc", doc);
        let sig = URL_SAFE_NO_PAD.decode(b1["sig"].as_str().unwrap()).unwrap();
        let pk = ring::signature::UnparsedPublicKey::new(
            &ring::signature::ED25519,
            kp.public_key().as_ref(),
        );
        pk.verify(msg.as_bytes(), &sig)
            .expect("signature must verify");
        let d: Value = serde_json::from_str(doc).unwrap();
        assert_eq!(d["gpu_count"], 1);
        assert_eq!(d["total_vram_mb"], 131_072);
        assert_eq!(d["free_vram_mb"], 98_304);
        assert_eq!(d["gpus"][0]["name"], "NVIDIA GB10");
        assert_eq!(
            d["providers"],
            json!([{
                "provider": "hanzod",
                "instance": "hanzod-engine",
                "kind": "local_ai",
                "state": "ready",
                "shared": false,
                "models": ["zen-nano"],
            }])
        );
        assert_eq!(d["zap"], zap.as_str());
    }

    #[test]
    fn local_ai_reports_what_the_cloud_takes() {
        let long = "m".repeat(MAX_MODEL_ID + 1);
        let mut served = vec![
            json!({"id": "zen-pro", "loaded": false}),
            json!({"id": "zen-nano", "loaded": true}),
            json!({"id": "zen-pro-draft", "is_drafter": true}),
            json!({"id": " zen-nano "}),
            json!({"id": " "}),
            json!({"id": "bad\u{7}id"}),
            json!({"id": long}),
            json!({"id": "m".repeat(MAX_MODEL_ID)}),
            json!({"object": "model"}),
        ];
        let p = local_ai(&served, false);
        assert_eq!(p["kind"], "local_ai");
        assert_eq!(
            p["models"],
            json!(["zen-nano", "zen-pro", "m".repeat(MAX_MODEL_ID)]),
            "loaded first, trimmed, once each; no drafter, blank, control or over-long id"
        );
        assert!(p.get("plan").is_none(), "{p}");

        // At most 128 ids, and the cap never drops a loaded one.
        served = (0..MAX_MODELS + 10)
            .map(|i| json!({"id": format!("model-{i}")}))
            .collect();
        served.push(json!({"id": "serving", "loaded": true}));
        let p = local_ai(&served, false);
        let ids = p["models"].as_array().unwrap();
        assert_eq!(ids.len(), MAX_MODELS);
        assert_eq!(ids[0], "serving");
        assert_eq!(ids[1], "model-0");
    }

    #[test]
    fn local_ai_is_ready_only_when_something_serves() {
        let on_disk = [json!({"id": "zen-pro", "loaded": false, "source": "local"})];
        let state = |models: &[Value], live: bool| local_ai(models, live)["state"].clone();
        // Weights on disk with nothing running: not a dispatch target.
        assert_eq!(state(&on_disk, false), "limited");
        assert_eq!(state(&[], false), "limited");
        // The engine running or set to autostart.
        assert_eq!(state(&on_disk, true), "ready");
        // A loaded model, or a model a running runtime serves.
        assert_eq!(state(&[json!({"id": "a", "loaded": true})], false), "ready");
        assert_eq!(
            state(
                &[json!({"id": "a", "loaded": false, "source": "runtime:ollama"})],
                false
            ),
            "ready"
        );
        // Limited still names what it has.
        assert_eq!(local_ai(&on_disk, false)["models"], json!(["zen-pro"]));
    }

    #[test]
    fn settle_forgets_a_gone_link_and_keeps_an_answered_one() {
        let link = |id: &str| Linked {
            id: id.into(),
            key: "k1".into(),
        };
        let prev = || Some(link("dev_a"));
        // A beat that was answered keeps the link it went under.
        assert_eq!(
            settle(prev(), Ok((200, link("dev_b")))),
            Some(link("dev_b"))
        );
        assert_eq!(settle(None, Ok((401, link("dev_b")))), Some(link("dev_b")));
        // 404 or 410, from the beat or the link, forgets it.
        for code in [404, 410] {
            assert_eq!(settle(prev(), Ok((code, link("dev_a")))), None);
            assert_eq!(settle(prev(), Err(Some(code))), None);
        }
        // A refused link that is not 404 or 410, or no answer at all, changes nothing.
        assert_eq!(settle(prev(), Err(Some(500))), prev());
        assert_eq!(settle(prev(), Err(None)), prev());
        assert_eq!(settle(None, Err(None)), None);
    }

    #[test]
    fn a_link_is_kept_beside_its_key_and_named_only_with_it() {
        let dir = tempfile::tempdir().unwrap();
        let cfg = dir.path().join("hanzod.json");
        let key = dir.path().join("source-key.ed25519");
        std::fs::write(
            &cfg,
            r#"{"engine": {"model": "zen7"}, "mesh": {"secret": "s"}}"#,
        )
        .unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&cfg, std::fs::Permissions::from_mode(0o600)).unwrap();
        }

        // No key on disk: nothing is named, and none is made.
        assert_eq!(fingerprint_at(&key), None);
        assert!(!key.exists());

        let kp = load_or_create_keypair(&key).unwrap();
        let linked = Linked {
            id: "dev_a".into(),
            key: fingerprint(&kp),
        };
        save(&cfg, Some(&linked)).unwrap();
        assert_eq!(saved(&cfg), Some(linked.clone()));
        assert_eq!(advertised(&cfg, &key), Some(linked.clone()));
        // Every other setting, and the file's mode, survive the write.
        let doc = crate::engine::config_at(&cfg);
        assert_eq!(doc["engine"]["model"], "zen7");
        assert_eq!(doc["mesh"]["secret"], "s");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&cfg).unwrap().permissions().mode();
            assert_eq!(mode & 0o777, 0o600);
        }

        // A replaced key: the kept id is no longer named.
        std::fs::remove_file(&key).unwrap();
        load_or_create_keypair(&key).unwrap();
        assert_eq!(saved(&cfg), Some(linked));
        assert_eq!(advertised(&cfg, &key), None);

        // Forgetting clears both fields.
        save(&cfg, None).unwrap();
        assert_eq!(saved(&cfg), None);
        assert_eq!(crate::engine::config_at(&cfg)["engine"]["model"], "zen7");
    }

    #[test]
    fn a_settings_file_that_does_not_parse_is_never_replaced() {
        let dir = tempfile::tempdir().unwrap();
        let cfg = dir.path().join("hanzod.json");
        let link = Linked {
            id: "dev_a".into(),
            key: "k".into(),
        };
        for bad in [r#"{"engine": {"model": "zen7"},"#, "[]"] {
            std::fs::write(&cfg, bad).unwrap();
            let err = save(&cfg, Some(&link)).unwrap_err();
            assert_eq!(err.kind(), std::io::ErrorKind::InvalidData, "{bad}");
            assert_eq!(std::fs::read_to_string(&cfg).unwrap(), bad);
        }
        // Absent or empty is a new document.
        std::fs::write(&cfg, "\n").unwrap();
        save(&cfg, Some(&link)).unwrap();
        assert_eq!(saved(&cfg), Some(link.clone()));
        std::fs::remove_file(&cfg).unwrap();
        save(&cfg, Some(&link)).unwrap();
        assert_eq!(saved(&cfg), Some(link));
    }

    #[test]
    fn writers_of_one_settings_file_keep_every_field_and_leave_no_temporary() {
        let dir = tempfile::tempdir().unwrap();
        let cfg = dir.path().join("hanzod.json");
        // Many writers at once, each its own section (as the mesh, the worker, the
        // engine and the link are): none drops another's field.
        std::thread::scope(|s| {
            for w in 0..8 {
                let cfg = &cfg;
                s.spawn(move || {
                    let sec = format!("s{w}");
                    for i in 0..15 {
                        crate::engine::persist_at(cfg, &sec, &[("n", json!(i))]).unwrap();
                    }
                });
            }
        });
        let doc = crate::engine::config_at(&cfg);
        for w in 0..8 {
            assert_eq!(doc[format!("s{w}")]["n"], 14, "{doc}");
        }
        let leftover: Vec<_> = std::fs::read_dir(dir.path())
            .unwrap()
            .filter_map(|e| e.ok())
            .map(|e| e.file_name().to_string_lossy().to_string())
            .filter(|n| n != "hanzod.json")
            .collect();
        assert!(leftover.is_empty(), "{leftover:?}");
    }
}
