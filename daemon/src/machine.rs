// Copyright (C) 2026, Hanzo AI, Inc. All rights reserved.
// SPDX-License-Identifier: BSD-3-Clause-Eco

//! This host on Hanzo Cloud: a device in `/v1/devices`.
//!
//! A host is ONE device per owner however many binaries run on it. The identity
//! is the Ed25519 key at `<config>/hanzo/source-key.ed25519` (PKCS#8), the same
//! file the `hanzo` CLI links with. Linking is idempotent on the owner and the
//! key: the cloud answers the same id for the same pair, and refuses a second
//! kind for it. The owner is the principal the bearer carries: the org's
//! application identity makes a fleet `node`; a person makes the `desktop` the
//! CLI links, so the daemon and the CLI are one row, not two.
//!
//! The id the cloud answers is kept in `hanzod.json` as `device.id`, beside
//! `device.key`, the fingerprint of the key that linked it (the CLI keeps its own id
//! in `config.toml` `[device] id`). An id is good only with that key: a replaced key
//! links again, and a kept id is named on this host's mesh card only while the key
//! on disk is the one that linked it.
//!
//! A heartbeat is a JSON document sent as a string and signed with that key over
//! its SHA-256 (`apps/device/device.go beatMessage`), so every field it reports is
//! covered: any drift is a 401, never a stale row. It reports this host's engine as
//! a `local_ai` provider with the models it lists. A 410 is final: the key was
//! revoked and cannot link again.

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use ring::rand::SystemRandom;
use ring::signature::{Ed25519KeyPair, KeyPair};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

/// One independently addressable GPU on a `/v1/devices` host.
///
/// Reported in device registration and signed heartbeat payloads (`gpus`) so a
/// single host with `0..N` GPUs (e.g. 8×H200 or 2×RTX) projects `N` distinct
/// `/v1/gpus` entries.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct GpuDescriptor {
    /// Stable GPU identifier: `<device_id>-gpu<index>` once linked, or
    /// `gpu<index>` before the host has a registry device id.
    pub id: String,
    /// Zero-based device index on this host (`0..N`).
    pub index: usize,
    /// GPU model name (e.g. `"NVIDIA H200"`, `"Apple M3 Max"`).
    pub name: String,
    /// Compute backend (`"CUDA"`, `"ROCM"`, `"METAL"`, `"VULKAN"`).
    pub backend: String,
    /// Total GPU memory in whole GiB (`0` when unavailable).
    pub memory_gb: u64,
    /// Vendor-reported hardware UUID when available (e.g. `GPU-...`).
    #[serde(skip_serializing_if = "String::is_empty", default)]
    pub uuid: String,
}

/// Stable GPU identifier on a host: `<device_id>-gpu<index>` when linked, else
/// `gpu<index>`.
pub fn gpu_id(device_id: &str, index: usize) -> String {
    let dev = device_id.trim();
    if dev.is_empty() {
        format!("gpu{index}")
    } else {
        format!("{dev}-gpu{index}")
    }
}

/// Builds the `0..N` structured GPU descriptors reported on `/v1/devices`
/// registration and heartbeat from detected [`crate::tasks_worker::HardwareInventory`].
pub fn gpu_descriptors(
    hw: &crate::tasks_worker::HardwareInventory,
    device_id: Option<&str>,
) -> Vec<GpuDescriptor> {
    let dev = device_id.unwrap_or("");
    hw.gpus
        .iter()
        .enumerate()
        .map(|(index, g)| GpuDescriptor {
            id: gpu_id(dev, index),
            index,
            name: g.name.clone(),
            backend: crate::tasks_worker::gpu_backend(g, &hw.backends).to_string(),
            memory_gb: crate::tasks_worker::parse_memory_gb(
                &g.memory_total,
                g.unified,
                hw.memory_bytes,
            ),
            uuid: g.uuid.clone(),
        })
        .collect()
}

/// What the cloud takes of one provider's models (`SourceProvider`: `maxModels`,
/// `maxModelName` in bytes).
const MAX_MODELS: usize = 128;
const MAX_MODEL_ID: usize = 128;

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

/// Where the host's machine key lives: the CLI's path, so there is one identity.
pub fn key_path() -> Option<PathBuf> {
    dirs::config_dir()
        .or_else(|| dirs::home_dir().map(|h| h.join(".config")))
        .map(|d| d.join("hanzo").join("source-key.ed25519"))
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
    if let Some(h) = std::process::Command::new("scutil")
        .args(["--get", "LocalHostName"])
        .output()
        .ok()
        .filter(|o| o.status.success())
        .and_then(|o| clean(String::from_utf8_lossy(&o.stdout).to_string()))
    {
        return h;
    }
    std::process::Command::new("hostname")
        .output()
        .ok()
        .filter(|o| o.status.success())
        .and_then(|o| clean(String::from_utf8_lossy(&o.stdout).to_string()))
        .unwrap_or_else(|| "unknown".to_string())
}

/// Link this host (idempotent on the key) and learn its id.
#[allow(clippy::too_many_arguments)]
pub fn link(
    api: &str,
    bearer: Option<&str>,
    kp: &Ed25519KeyPair,
    name: &str,
    version: &str,
    gpus: &[GpuDescriptor],
    post: &dyn Fn(&str, &Value, Option<&str>) -> Result<(u16, Value), String>,
) -> Result<String, (Option<u16>, String)> {
    let body = json!({
        "kind": kind(bearer),
        "name": name,
        "os": canonical_os(),
        "arch": canonical_arch(),
        "version": version,
        "key": URL_SAFE_NO_PAD.encode(kp.public_key().as_ref()),
        "gpus": gpus,
    });
    let (code, val) = post(
        &format!("{}/v1/devices", api.trim_end_matches('/')),
        &body,
        bearer,
    )
    .map_err(|e| (None, e))?;
    if !(200..300).contains(&code) {
        return Err((
            Some(code),
            format!(
                "link device: HTTP {code}: {}",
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
                "link device: the cloud answered no id".to_string(),
            )
        })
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

/// The ZAP address this host advertises under `bearer`: none for a fleet `node`,
/// which the cloud never routes a session to, else the dev-link address.
pub fn zap(bearer: Option<&str>, id: &str) -> String {
    if kind(bearer) == "node" {
        String::new()
    } else {
        format!("https://zap.hanzo.ai/v1/dev/zap/{id}")
    }
}

/// One signed heartbeat reporting `providers` and `gpus`. Answers the HTTP status
/// and body; a 404 means the row is gone and the caller links again, a 410 that
/// the key was revoked and the caller stops.
#[allow(clippy::too_many_arguments)]
pub fn beat(
    api: &str,
    bearer: Option<&str>,
    kp: &Ed25519KeyPair,
    id: &str,
    version: &str,
    zap: &str,
    providers: &[Value],
    gpus: &[GpuDescriptor],
    busy: i32,
    post: &dyn Fn(&str, &Value, Option<&str>) -> Result<(u16, Value), String>,
) -> Result<(u16, Value), String> {
    let wire_gpus: Vec<Value> = gpus
        .iter()
        .map(|g| {
            let mut m = serde_json::Map::new();
            m.insert("index".into(), json!(g.index));
            m.insert("name".into(), json!(g.name));
            m.insert("backend".into(), json!(g.backend));
            m.insert("memory_gb".into(), json!(g.memory_gb));
            if !g.uuid.is_empty() {
                m.insert("uuid".into(), json!(g.uuid));
            }
            Value::Object(m)
        })
        .collect();
    let doc = json!({
        "at": rfc3339_now(),
        "version": version,
        "zap": zap,
        "providers": providers,
        "gpus": wire_gpus,
        "busy": busy,
    })
    .to_string();
    let sig = URL_SAFE_NO_PAD.encode(kp.sign(signing_message(id, &doc).as_bytes()).as_ref());
    let body = json!({ "beat": doc, "sig": sig });
    post(
        &format!("{}/v1/devices/{id}/heartbeat", api.trim_end_matches('/')),
        &body,
        bearer,
    )
}

#[cfg(test)]
mod tests {
    use super::*;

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
        // A fleet node advertises no zap; a desktop its dev-link address.
        assert_eq!(zap(Some(&app), "tgt_1"), "");
        assert_eq!(
            zap(Some(&person), "tgt_1"),
            "https://zap.hanzo.ai/v1/dev/zap/tgt_1"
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
    fn link_then_beat_signs_what_the_cloud_verifies() {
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
                if url.ends_with("/v1/devices") {
                    Ok((
                        201,
                        json!({"id": "tgt_abc", "interval": 30, "level": "linked"}),
                    ))
                } else {
                    Ok((
                        200,
                        json!({"interval": 30, "level": "linked", "revoked": false}),
                    ))
                }
            };
        let linked = link(
            "https://api.example",
            Some("tok"),
            &kp,
            "evo",
            "0.6.3",
            &[],
            &post,
        )
        .unwrap();
        assert_eq!(linked, "tgt_abc");
        let zap = zap(Some("tok"), &linked);
        let served = [
            json!({"id": "zen-nano", "loaded": true}),
            json!({"id": "zen-pro-draft", "is_drafter": true}),
        ];
        let providers = [local_ai(&served, false)];
        let (code, _) = beat(
            "https://api.example",
            Some("tok"),
            &kp,
            &linked,
            "0.6.3",
            &zap,
            &providers,
            &[],
            0,
            &post,
        )
        .unwrap();
        assert_eq!(code, 200);

        let seen = seen.lock().unwrap();
        let (url0, b0) = &seen[0];
        assert_eq!(url0, "https://api.example/v1/devices");
        assert_eq!(b0["kind"], "desktop");
        assert_eq!(b0["name"], "evo");
        assert_eq!(b0["gpus"], json!([]));
        let (url1, b1) = &seen[1];
        assert_eq!(url1, "https://api.example/v1/devices/tgt_abc/heartbeat");
        // The body is the document and its signature, nothing else.
        assert_eq!(b1.as_object().unwrap().len(), 2, "{b1}");
        let doc = b1["beat"].as_str().unwrap();
        // The signature verifies over the cloud's message with the linked public key.
        let msg = signing_message("tgt_abc", doc);
        let sig = URL_SAFE_NO_PAD.decode(b1["sig"].as_str().unwrap()).unwrap();
        let pk = ring::signature::UnparsedPublicKey::new(
            &ring::signature::ED25519,
            kp.public_key().as_ref(),
        );
        pk.verify(msg.as_bytes(), &sig)
            .expect("signature must verify");
        // The document names exactly the fields the cloud's beatDoc decodes.
        let d: Value = serde_json::from_str(doc).unwrap();
        let mut keys: Vec<_> = d.as_object().unwrap().keys().cloned().collect();
        keys.sort();
        assert_eq!(keys, ["at", "busy", "gpus", "providers", "version", "zap"]);
        assert_eq!(d["gpus"], json!([]));
        // The engine is the one provider: `local_ai`, its served models, no drafter,
        // ready because a model is loaded.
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
            state(&[json!({"id": "a", "loaded": false, "source": "runtime:ollama"})], false),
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
        assert_eq!(settle(prev(), Ok((200, link("dev_b")))), Some(link("dev_b")));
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
        std::fs::write(&cfg, r#"{"engine": {"model": "zen7"}, "mesh": {"secret": "s"}}"#).unwrap();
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
                    for n in 0..25 {
                        let section = format!("w{w}");
                        crate::engine::persist_at(cfg, &section, &[("n", json!(n))]).unwrap();
                    }
                });
            }
        });
        let doc = crate::engine::config_at(&cfg);
        for w in 0..8 {
            assert_eq!(doc[format!("w{w}")]["n"], 24, "{doc}");
        }
        let left: Vec<_> = std::fs::read_dir(dir.path())
            .unwrap()
            .map(|e| e.unwrap().file_name())
            .filter(|n| n != "hanzod.json")
            .collect();
        assert!(left.is_empty(), "temporaries left: {left:?}");
        // A new document is its owner's alone from the first byte.
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&cfg).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600);
        }
    }

    #[test]
    fn gpu_descriptors_serialize_for_zero_one_and_multi_gpu_hosts_on_device_heartbeat() {
        use crate::tasks_worker::{GpuInventory, HardwareInventory};

        let make_hw = |gpus: Vec<GpuInventory>, backends: Vec<&str>| HardwareInventory {
            hostname: "gpu-host".into(),
            os: "linux".into(),
            arch: "amd64".into(),
            cpus: 64,
            cpu_model: "EPYC".into(),
            memory_bytes: 512 << 30,
            cuda: "12.8".into(),
            driver: "570.124".into(),
            rocm: String::new(),
            gpus,
            backends: backends.into_iter().map(String::from).collect(),
        };

        let dev_id = "dev_0123456789abcdef0123456789abcdef";

        // 0 GPUs: CPU-only host serializes an empty `gpus: []` array.
        let zero_hw = make_hw(vec![], vec!["CPU"]);
        let zero_gpus = gpu_descriptors(&zero_hw, Some(dev_id));
        assert!(zero_gpus.is_empty());

        // 1 GPU: single-GPU host reports index 0 and its `<device_id>-gpu0` id.
        let one_hw = make_hw(
            vec![GpuInventory {
                name: "NVIDIA GB10".into(),
                memory_total: "131072 MiB".into(),
                arch: "sm_121".into(),
                unified: true,
                uuid: "GPU-11111111-2222-3333-4444-555555555555".into(),
            }],
            vec!["CPU", "CUDA", "NVFP4"],
        );
        let one_gpus = gpu_descriptors(&one_hw, Some(dev_id));
        assert_eq!(one_gpus.len(), 1);
        assert_eq!(
            one_gpus[0],
            GpuDescriptor {
                id: format!("{dev_id}-gpu0"),
                index: 0,
                name: "NVIDIA GB10".into(),
                backend: "CUDA".into(),
                memory_gb: 128,
                uuid: "GPU-11111111-2222-3333-4444-555555555555".into(),
            }
        );

        // N GPUs (8x H200): single device exposes 8 independently addressable GPU descriptors.
        let eight_hw = make_hw(
            (0..8)
                .map(|i| GpuInventory {
                    name: "NVIDIA H200".into(),
                    memory_total: "144384 MiB".into(),
                    arch: "sm_90".into(),
                    unified: false,
                    uuid: format!("GPU-h200-{i:04}"),
                })
                .collect(),
            vec!["CPU", "CUDA"],
        );
        let eight_gpus = gpu_descriptors(&eight_hw, Some(dev_id));
        assert_eq!(eight_gpus.len(), 8);
        for (i, g) in eight_gpus.iter().enumerate() {
            assert_eq!(g.id, format!("{dev_id}-gpu{i}"));
            assert_eq!(g.index, i);
            assert_eq!(g.name, "NVIDIA H200");
            assert_eq!(g.backend, "CUDA");
            assert_eq!(g.memory_gb, 141);
            assert_eq!(g.uuid, format!("GPU-h200-{i:04}"));
        }

        // Verify signed /v1/devices link + heartbeat payloads carry 0, 1, and 8 GPUs cleanly.
        let dir = tempfile::tempdir().unwrap();
        let kp = load_or_create_keypair(&dir.path().join("source-key.ed25519")).unwrap();
        let pk = ring::signature::UnparsedPublicKey::new(
            &ring::signature::ED25519,
            kp.public_key().as_ref(),
        );

        for (expected_len, gpus) in [(0usize, zero_gpus), (1, one_gpus), (8, eight_gpus)] {
            let captured = std::sync::Mutex::new(Vec::<(String, Value)>::new());
            let post =
                |url: &str, body: &Value, _bearer: Option<&str>| -> Result<(u16, Value), String> {
                    captured.lock().unwrap().push((url.to_string(), body.clone()));
                    if url.ends_with("/v1/devices") {
                        Ok((201, json!({"id": dev_id})))
                    } else {
                        Ok((200, json!({"ok": true})))
                    }
                };

            let linked = link(
                "https://api.example",
                Some("tok"),
                &kp,
                "h200-node",
                "0.6.13",
                &gpus,
                &post,
            )
            .unwrap();
            assert_eq!(linked, dev_id);

            let (code, _) = beat(
                "https://api.example",
                Some("tok"),
                &kp,
                &linked,
                "0.6.13",
                "",
                &[],
                &gpus,
                0,
                &post,
            )
            .unwrap();
            assert_eq!(code, 200);

            let seen = captured.lock().unwrap();
            assert_eq!(seen[0].1["gpus"].as_array().unwrap().len(), expected_len);
            let doc_str = seen[1].1["beat"].as_str().unwrap();
            let sig = URL_SAFE_NO_PAD
                .decode(seen[1].1["sig"].as_str().unwrap())
                .unwrap();
            pk.verify(signing_message(dev_id, doc_str).as_bytes(), &sig)
                .expect("heartbeat signature must cover gpus payload");
            let doc: Value = serde_json::from_str(doc_str).unwrap();
            let beat_gpus = doc["gpus"].as_array().unwrap();
            assert_eq!(beat_gpus.len(), expected_len);
            if expected_len > 0 {
                assert!(beat_gpus[0].get("id").is_none());
                assert_eq!(beat_gpus[0]["index"], 0);
                assert_eq!(beat_gpus[0]["backend"], "CUDA");
                assert!(beat_gpus[0]["memory_gb"].as_u64().unwrap() > 0);
                assert!(!beat_gpus[0]["uuid"].as_str().unwrap().is_empty());
            }
            if expected_len == 8 {
                assert!(beat_gpus[7].get("id").is_none());
                assert_eq!(beat_gpus[7]["index"], 7);
                assert_eq!(beat_gpus[7]["uuid"], "GPU-h200-0007");
            }
        }
    }
}
