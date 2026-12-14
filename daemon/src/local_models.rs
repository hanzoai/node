// Copyright (C) 2026, Hanzo AI, Inc. All rights reserved.
// SPDX-License-Identifier: BSD-3-Clause-Eco

//! Multi-store local model discovery + shared concurrent Hugging Face pull manager.
//!
//! Discovers models across all common local stores (pure filesystem inspection, zero network):
//! - Built-in Zen catalog (installed entries in Hugging Face hub cache)
//! - `~/.hanzo/models` (`source: "hanzo"`)
//! - `~/.lmstudio/models` & `~/.cache/lm-studio/models` (`source: "lmstudio"`)
//! - `~/.ollama/models` (`manifests/registry.ollama.ai/...` -> `name:tag`, `source: "ollama"`)
//! - `~/.omlx/models` (+ configured dirs in `~/.omlx/settings.json`, `source: "omlx"`)
//! - `~/.cache/huggingface/hub` (`models--owner--repo/snapshots/*`, `source: "huggingface"`)
//!
//! Also provides [`PullManager`], a shared OS-wide concurrent Hugging Face downloader
//! writing into `~/.hanzo/models/<safe_name>` with per-repo tracking, live progress,
//! cancellation, and RAII cleanup on finish/error/cancel.

use crate::{catalog, runtimes};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::{BTreeMap, HashMap, HashSet};
use std::fs;
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

const HF_HOST: &str = "https://huggingface.co";
const PULL_META_FILE: &str = ".hanzo-pull.json";

/// Demand-paged SSD-mmapped PLE n-gram tables (`*-ple-*.gguf`, `ple-*.gguf`) are never wired
/// wholesale into GPU RAM; matches `hanzo-engine`'s `PLE_MMAP_RESIDENT_ESTIMATE_BYTES`.
pub(crate) const PLE_MMAP_RESIDENT_ESTIMATE_BYTES: u64 = 256 * 1024 * 1024;

/// True when `name` refers to a host-mmapped shared PLE n-gram GGUF shard.
pub(crate) fn is_shared_ple_file(name: &str) -> bool {
    let fname = Path::new(name)
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or(name);
    let lower = fname.to_ascii_lowercase();
    lower.ends_with(".gguf")
        && (lower.contains("-ple-")
            || lower.contains("_ple_")
            || lower.starts_with("ple-")
            || lower.starts_with("ple_"))
}

/// Estimated physical RAM needed for `model`'s weights, capping demand-paged SSD-mmapped
/// shared PLE GGUF shards at [`PLE_MMAP_RESIDENT_ESTIMATE_BYTES`] (matching `hanzo-engine`).
pub(crate) fn resident_weights_bytes(model: &LocalModel) -> u64 {
    let Some(ref spec) = model.gguf_file else {
        return model.size_bytes;
    };
    if !spec.split(';').any(is_shared_ple_file) {
        return model.size_bytes;
    }
    let mut total = 0u64;
    let mut counted = false;
    for part in spec.split(';').map(str::trim).filter(|s| !s.is_empty()) {
        let p = Path::new(part);
        let full = if p.is_absolute() {
            p.to_path_buf()
        } else {
            model.path.join(p)
        };
        if let Ok(meta) = fs::metadata(&full) {
            let sz = meta.len();
            let resident = if is_shared_ple_file(part) {
                sz.min(PLE_MMAP_RESIDENT_ESTIMATE_BYTES)
            } else {
                sz
            };
            total = total.saturating_add(resident);
            counted = true;
        }
    }
    if counted {
        total
    } else {
        model.size_bytes
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct LocalModel {
    pub id: String,
    pub object: &'static str,
    pub created: u64,
    pub owned_by: String,
    pub title: String,
    pub path: PathBuf,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub gguf_file: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub repo: Option<String>,
    pub format: &'static str,
    pub model_type: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub architecture: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub quantization: Option<String>,
    pub size_bytes: u64,
    pub source: &'static str,
    pub runtime: &'static str,
    pub is_drafter: bool,
    pub loaded: bool,
}

/// Explicit set of local model store directories to scan (unit-testable without touching `$HOME`).
#[derive(Debug, Clone)]
pub struct ModelStores {
    pub hanzo: PathBuf,
    pub data_models: Option<PathBuf>,
    pub lmstudio: Vec<PathBuf>,
    pub ollama: PathBuf,
    pub omlx: Vec<PathBuf>,
    pub hf_hub: PathBuf,
}

impl ModelStores {
    pub fn default_system() -> Self {
        let home = dirs::home_dir().unwrap_or_default();
        let mut omlx = vec![home.join(".omlx").join("models")];
        for extra in runtimes::omlx_model_dirs() {
            if !omlx.contains(&extra) {
                omlx.push(extra);
            }
        }
        let data_root = std::env::var("HANZO_MODELS_ROOT")
            .ok()
            .map(|s| PathBuf::from(s.trim()))
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or_else(|| PathBuf::from("/data/models"));
        let data_models = data_root.is_dir().then_some(data_root);
        Self {
            hanzo: hanzo_models_dir(),
            data_models,
            lmstudio: vec![
                home.join(".lmstudio").join("models"),
                home.join(".cache").join("lm-studio").join("models"),
            ],
            ollama: home.join(".ollama").join("models"),
            omlx,
            hf_hub: catalog::hub(),
        }
    }
}

/// Default directory for user-managed Hanzo local models (`~/.hanzo/models`).
pub fn hanzo_models_dir() -> PathBuf {
    dirs::home_dir().unwrap_or_default().join(".hanzo").join("models")
}

/// Discover all locally cached models across Hanzo, `/data/models`, LM Studio, Ollama, oMLX,
/// Hugging Face hub, and the built-in catalog.
pub fn discover() -> Vec<LocalModel> {
    discover_in_stores(&ModelStores::default_system())
}

/// Backward-compatible helper scanning only a Hanzo models dir + Hugging Face hub cache.
#[allow(dead_code)]
pub fn discover_in(hanzo_dir: &Path, hf_hub: &Path) -> Vec<LocalModel> {
    discover_in_stores(&ModelStores {
        hanzo: hanzo_dir.to_path_buf(),
        data_models: None,
        lmstudio: Vec::new(),
        ollama: PathBuf::new(),
        omlx: Vec::new(),
        hf_hub: hf_hub.to_path_buf(),
    })
}

/// Discover models across all configured stores in `stores`.
pub fn discover_in_stores(stores: &ModelStores) -> Vec<LocalModel> {
    let mut out = Vec::new();
    let mut seen_ids = HashSet::new();
    let mut seen_paths = HashSet::new();

    // 1. Installed built-in catalog models first (canonical ids like `zen-eco-3b-agent`).
    if stores.hf_hub.is_dir() {
        for entry in &catalog::MODELS {
            if let Some(file_path) = catalog::installed(&stores.hf_hub, entry) {
                let created = mtime_secs(&file_path);
                let quant = infer_quantization(entry.file, None);
                let canon = fs::canonicalize(&file_path).unwrap_or_else(|_| file_path.clone());
                seen_ids.insert(entry.id.to_string());
                seen_paths.insert(canon);
                if let Some(ple) = entry.ple_file {
                    if let Some(snap_dir) = file_path.parent() {
                        let ple_path = snap_dir.join(ple);
                        let ple_canon = fs::canonicalize(&ple_path).unwrap_or(ple_path);
                        seen_paths.insert(ple_canon);
                    }
                }
                out.push(LocalModel {
                    id: entry.id.to_string(),
                    object: "model",
                    created,
                    owned_by: "hanzo".into(),
                    title: entry.name.to_string(),
                    path: file_path.parent().unwrap_or(&file_path).to_path_buf(),
                    gguf_file: Some(entry.gguf_files_arg()),
                    repo: Some(entry.repo.to_string()),
                    format: "gguf",
                    model_type: infer_model_type(entry.id, None, false),
                    architecture: None,
                    quantization: quant,
                    size_bytes: entry.total_bytes(),
                    source: "catalog",
                    runtime: "hanzo-engine",
                    is_drafter: is_drafter_model(entry.id, None),
                    loaded: false,
                });
            }
        }
    }

    // 1b. Canonical `/data/models` store root (unified non-duplicated server model root).
    if let Some(ref data_dir) = stores.data_models {
        scan_store_root(data_dir, "hanzo", "hanzo-engine", &mut out, &mut seen_ids, &mut seen_paths);
    }

    // 2. `~/.hanzo/models/*` (standalone .gguf files, 1-level model dirs, or 2-level owner/model dirs).
    scan_store_root(&stores.hanzo, "hanzo", "hanzo-engine", &mut out, &mut seen_ids, &mut seen_paths);

    // 3. LM Studio stores (`~/.lmstudio/models` and `~/.cache/lm-studio/models`).
    for lms_dir in &stores.lmstudio {
        scan_store_root(lms_dir, "lmstudio", "lmstudio", &mut out, &mut seen_ids, &mut seen_paths);
    }

    // 4. Ollama store (`~/.ollama/models/manifests/...` -> `name:tag`).
    scan_ollama_store(&stores.ollama, &mut out, &mut seen_ids, &mut seen_paths);

    // 5. oMLX stores (`~/.omlx/models` + configured dirs).
    for omlx_dir in &stores.omlx {
        scan_store_root(omlx_dir, "omlx", "omlx", &mut out, &mut seen_ids, &mut seen_paths);
    }

    // 6. Hugging Face hub cache (`models--<org>--<repo>/snapshots/*`).
    if let Ok(rd) = fs::read_dir(&stores.hf_hub) {
        let mut entries: Vec<_> = rd.flatten().collect();
        entries.sort_by_key(|e| e.file_name());
        for ent in entries {
            let name = ent.file_name().to_string_lossy().to_string();
            let Some(rest) = name.strip_prefix("models--") else {
                continue;
            };
            let repo = rest.replacen("--", "/", 1);
            let dir = ent.path();
            let Some(snap) = resolve_hf_snapshot(&dir) else {
                continue;
            };
            scan_model_dir(
                &snap,
                &repo,
                "huggingface",
                "hanzo-engine",
                Some(repo.clone()),
                &mut out,
                &mut seen_ids,
                &mut seen_paths,
            );
        }
    }

    out
}

/// Look up a locally discovered model by id, repo, path, basename, or canonical Zen7 alias.
pub fn find(id: &str) -> Option<LocalModel> {
    let all = discover();
    find_in_list(&all, id)
}

pub fn find_in_list(all: &[LocalModel], id: &str) -> Option<LocalModel> {
    let trimmed = id.trim();
    if trimmed.is_empty() {
        return None;
    }
    if let Some(m) = all
        .iter()
        .find(|m| m.id == trimmed || m.repo.as_deref() == Some(trimmed))
    {
        return Some(m.clone());
    }
    if let Some(m) = all.iter().find(|m| {
        m.id.eq_ignore_ascii_case(trimmed)
            || m.repo.as_deref().is_some_and(|r| r.eq_ignore_ascii_case(trimmed))
    }) {
        return Some(m.clone());
    }
    // Match by filesystem path or basename (e.g. `/Users/a/.hanzo/models/Zen7-35B-A3B-mlx-4bit-v6`).
    let req_path = Path::new(trimmed);
    let req_base = req_path.file_name().and_then(|s| s.to_str());
    if let Some(m) = all.iter().find(|m| {
        m.path == req_path
            || req_base.is_some_and(|b| {
                m.id.eq_ignore_ascii_case(b)
                    || m.path
                        .file_name()
                        .and_then(|s| s.to_str())
                        .is_some_and(|mb| mb.eq_ignore_ascii_case(b))
            })
    }) {
        return Some(m.clone());
    }
    // Canonical Zen 7 alias resolution (`zen7`, `zenlm/zen7`, `zen7-coder`, `zen7-cyber`, `zen7-mini`).
    let lowered = trimmed.to_ascii_lowercase();
    let norm = lowered
        .strip_prefix("zenlm/")
        .or_else(|| lowered.strip_prefix("hanzo/"))
        .unwrap_or(lowered.as_str());
    let variant = if norm == "zen7-coder" || norm.starts_with("zen7-coder-") {
        Some("coder")
    } else if norm == "zen7-cyber" || norm.starts_with("zen7-cyber-") {
        Some("cyber")
    } else if norm == "zen7-mini" || norm.starts_with("zen7-mini-") {
        Some("mini")
    } else if matches!(
        norm,
        "zen7" | "zen7-35b" | "zen7-35b-a3b" | "zen7-35b-a3b-mlx" | "zen7-35b-a3b-mlx-4bit" | "zen7-35b-a3b-gguf"
    ) {
        Some("flagship")
    } else {
        None
    };
    if let Some(v) = variant {
        let pick = |target_v: &str| -> Option<LocalModel> {
            let mut candidates: Vec<&LocalModel> = all
                .iter()
                .filter(|m| !m.is_drafter)
                .filter(|m| {
                    let low = m.id.to_ascii_lowercase();
                    if !low.contains("zen7") {
                        return false;
                    }
                    match target_v {
                        "coder" => low.contains("zen7-coder"),
                        "cyber" => low.contains("zen7-cyber"),
                        "mini" => low.contains("zen7-mini"),
                        "flagship" => {
                            !low.contains("zen7-coder")
                                && !low.contains("zen7-cyber")
                                && !low.contains("zen7-mini")
                                && !low.contains("zen7-nano")
                        }
                        _ => false,
                    }
                })
                .collect();
            candidates.sort_by(|a, b| {
                let a_exp = a.id.to_ascii_lowercase().contains("-exp");
                let b_exp = b.id.to_ascii_lowercase().contains("-exp");
                a_exp.cmp(&b_exp).then_with(|| b.created.cmp(&a.created)).then_with(|| a.id.cmp(&b.id))
            });
            candidates.first().map(|m| (*m).clone())
        };
        if let Some(best) = pick(v) {
            return Some(best);
        }
        if matches!(v, "coder" | "cyber") {
            if let Some(flagship) = pick("flagship") {
                return Some(flagship);
            }
        }
    }
    None
}

fn scan_store_root(
    root: &Path,
    source: &'static str,
    default_runtime: &'static str,
    out: &mut Vec<LocalModel>,
    seen_ids: &mut HashSet<String>,
    seen_paths: &mut HashSet<PathBuf>,
) {
    let Ok(rd) = fs::read_dir(root) else {
        return;
    };
    let mut entries: Vec<_> = rd.flatten().collect();
    entries.sort_by_key(|e| e.file_name());
    for ent in entries {
        let path = ent.path();
        let name = ent.file_name().to_string_lossy().to_string();
        if name.starts_with('.') {
            continue;
        }
        if path.is_dir() && name.eq_ignore_ascii_case("ple") {
            // Canonical shared PLE n-gram store (`~/.hanzo/models/ple/ple-<sha256>.gguf`) is not a standalone model.
            continue;
        }
        if path.is_file() && is_gguf(&path) && !is_mmproj_file(&name) && !is_shared_ple_file(&name) {
            let id = name.trim_end_matches(".gguf").to_string();
            let canon = fs::canonicalize(&path).unwrap_or_else(|_| path.clone());
            if seen_ids.contains(&id) || seen_paths.contains(&canon) {
                continue;
            }
            let size = fs::metadata(&path).map(|m| m.len()).unwrap_or(0);
            if size == 0 {
                continue;
            }
            seen_ids.insert(id.clone());
            seen_paths.insert(canon);
            out.push(LocalModel {
                id: id.clone(),
                object: "model",
                created: mtime_secs(&path),
                owned_by: owner_for(&id, source),
                title: derive_title(&id),
                path: path.parent().unwrap_or(&path).to_path_buf(),
                gguf_file: Some(name.clone()),
                repo: None,
                format: "gguf",
                model_type: infer_model_type(&id, None, false),
                architecture: None,
                quantization: infer_quantization(&name, None),
                size_bytes: size,
                source,
                runtime: default_runtime,
                is_drafter: is_drafter_model(&id, None),
                loaded: false,
            });
        } else if path.is_dir() {
            let meta_repo = read_pull_meta_repo(&path);
            let before = out.len();
            let base_id = meta_repo.clone().unwrap_or_else(|| name.clone());
            scan_model_dir(
                &path,
                &base_id,
                source,
                default_runtime,
                meta_repo,
                out,
                seen_ids,
                seen_paths,
            );
            // If nothing was found directly in `<root>/<owner>`, check 2-level `<root>/<owner>/<model>`
            // (standard layout for `~/.lmstudio/models/<publisher>/<model>` and `~/.omlx/models/<owner>/<model>`).
            if out.len() == before {
                if let Ok(sub_rd) = fs::read_dir(&path) {
                    let mut subs: Vec<_> = sub_rd.flatten().collect();
                    subs.sort_by_key(|e| e.file_name());
                    for sub in subs {
                        let sub_path = sub.path();
                        let sub_name = sub.file_name().to_string_lossy().to_string();
                        if sub_name.starts_with('.') || !sub_path.is_dir() {
                            continue;
                        }
                        if sub_name == "mlx" || sub_name.starts_with("default_") {
                            // Already explored by `scan_model_dir`.
                            continue;
                        }
                        let repo_id = read_pull_meta_repo(&sub_path).unwrap_or_else(|| format!("{name}/{sub_name}"));
                        scan_model_dir(
                            &sub_path,
                            &repo_id,
                            source,
                            default_runtime,
                            Some(repo_id.clone()),
                            out,
                            seen_ids,
                            seen_paths,
                        );
                    }
                }
            }
        }
    }
}

fn scan_ollama_store(
    ollama_dir: &Path,
    out: &mut Vec<LocalModel>,
    seen_ids: &mut HashSet<String>,
    seen_paths: &mut HashSet<PathBuf>,
) {
    let manifests_root = ollama_dir.join("manifests");
    if !manifests_root.is_dir() {
        return;
    }
    let blobs_root = ollama_dir.join("blobs");
    let mut files = Vec::new();
    collect_files_bounded(&manifests_root, 0, 6, &mut files);
    files.sort();

    for manifest_path in files {
        let Ok(rel) = manifest_path.strip_prefix(&manifests_root) else {
            continue;
        };
        let parts: Vec<String> = rel
            .components()
            .filter_map(|c| c.as_os_str().to_str().map(str::to_owned))
            .collect();
        if parts.is_empty() || parts.iter().any(|p| p.starts_with('.')) {
            continue;
        }
        let Ok(raw) = fs::read(&manifest_path) else {
            continue;
        };
        let Ok(val) = serde_json::from_slice::<Value>(&raw) else {
            continue;
        };
        let layers = val.get("layers").and_then(|v| v.as_array());
        if layers.is_none() && val.get("config").is_none() {
            continue;
        }

        let (name_tag, owned_by) = format_ollama_name_tag(&parts);
        if name_tag.is_empty() || seen_ids.contains(&name_tag) {
            continue;
        }

        let mut size_bytes: u64 = 0;
        let mut model_blob_path: Option<PathBuf> = None;
        let mut quant: Option<String> = None;
        let mut arch: Option<String> = None;

        if let Some(cfg) = val.get("config") {
            let cfg_sz = cfg.get("size").and_then(|v| v.as_u64()).unwrap_or(0);
            size_bytes = size_bytes.saturating_add(cfg_sz);
            if let Some(digest) = cfg.get("digest").and_then(|v| v.as_str()) {
                let blob = blobs_root.join(digest.replace(':', "-"));
                if let Ok(cfg_bytes) = fs::read(&blob) {
                    if let Ok(cfg_val) = serde_json::from_slice::<Value>(&cfg_bytes) {
                        arch = cfg_val
                            .get("model_family")
                            .and_then(|v| v.as_str())
                            .map(str::to_owned);
                        quant = cfg_val
                            .get("file_type")
                            .and_then(|v| v.as_str())
                            .map(str::to_owned);
                    }
                }
            }
        }

        if let Some(arr) = layers {
            for layer in arr {
                let digest = layer.get("digest").and_then(|v| v.as_str());
                let media = layer.get("mediaType").and_then(|v| v.as_str()).unwrap_or("");
                let mut lsize = layer.get("size").and_then(|v| v.as_u64()).unwrap_or(0);
                if let Some(d) = digest {
                    let blob = blobs_root.join(d.replace(':', "-"));
                    if lsize == 0 {
                        lsize = fs::metadata(&blob).map(|m| m.len()).unwrap_or(0);
                    }
                    if media.contains("model") && blob.is_file() {
                        model_blob_path = Some(blob);
                    }
                }
                size_bytes = size_bytes.saturating_add(lsize);
            }
        }

        let resolved_path = model_blob_path.unwrap_or_else(|| manifest_path.clone());
        let canon = fs::canonicalize(&manifest_path).unwrap_or_else(|_| manifest_path.clone());
        if seen_paths.contains(&canon) {
            continue;
        }
        seen_ids.insert(name_tag.clone());
        seen_paths.insert(canon);

        let is_drafter = is_drafter_model(&name_tag, None);
        out.push(LocalModel {
            id: name_tag.clone(),
            object: "model",
            created: mtime_secs(&manifest_path),
            owned_by,
            title: derive_title(&name_tag),
            path: resolved_path,
            gguf_file: None,
            repo: Some(name_tag.clone()),
            format: "ollama",
            model_type: infer_model_type(&name_tag, None, false),
            architecture: arch,
            quantization: quant.or_else(|| infer_quantization(&name_tag, None)),
            size_bytes,
            source: "ollama",
            runtime: "ollama",
            is_drafter,
            loaded: false,
        });
    }
}

fn format_ollama_name_tag(parts: &[String]) -> (String, String) {
    match parts {
        [reg, ns, name, tag] if reg == "registry.ollama.ai" && ns == "library" => {
            (format!("{name}:{tag}"), "ollama".into())
        }
        [reg, ns, name, tag] if reg == "registry.ollama.ai" => {
            (format!("{ns}/{name}:{tag}"), ns.clone())
        }
        [reg, ns, name, tag] if ns == "library" => {
            (format!("{reg}/{name}:{tag}"), reg.clone())
        }
        [reg, ns, name, tag] => (format!("{reg}/{ns}/{name}:{tag}"), ns.clone()),
        [ns, name, tag] if ns == "library" => (format!("{name}:{tag}"), "ollama".into()),
        [ns, name, tag] => (format!("{ns}/{name}:{tag}"), ns.clone()),
        [name, tag] => (format!("{name}:{tag}"), "ollama".into()),
        [single] => (single.clone(), "ollama".into()),
        other => {
            let tag = other.last().cloned().unwrap_or_default();
            let prefix = other[..other.len().saturating_sub(1)].join("/");
            (format!("{prefix}:{tag}"), "ollama".into())
        }
    }
}

fn collect_files_bounded(dir: &Path, depth: usize, max_depth: usize, out: &mut Vec<PathBuf>) {
    if depth > max_depth {
        return;
    }
    let Ok(rd) = fs::read_dir(dir) else {
        return;
    };
    for ent in rd.flatten() {
        let p = ent.path();
        if p.is_file() {
            out.push(p);
        } else if p.is_dir() {
            collect_files_bounded(&p, depth + 1, max_depth, out);
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn scan_model_dir(
    dir: &Path,
    base_id: &str,
    source: &'static str,
    default_runtime: &'static str,
    repo: Option<String>,
    out: &mut Vec<LocalModel>,
    seen_ids: &mut HashSet<String>,
    seen_paths: &mut HashSet<PathBuf>,
) {
    let entries: Vec<PathBuf> = fs::read_dir(dir)
        .ok()
        .into_iter()
        .flat_map(|rd| rd.flatten().map(|e| e.path()))
        .collect();

    let mut ggufs: Vec<(PathBuf, u64)> = Vec::new();
    let mut safetensors_bytes: u64 = 0;
    let mut has_safetensors = false;
    let mut has_vision_preproc = false;
    let mut subdirs: Vec<PathBuf> = Vec::new();

    for p in &entries {
        if p.is_file() {
            let fname = p.file_name().and_then(|s| s.to_str()).unwrap_or("");
            if fname.ends_with(".gguf") {
                if is_mmproj_file(fname) {
                    has_vision_preproc = true;
                } else if let Ok(meta) = fs::metadata(p) {
                    if meta.len() > 0 {
                        ggufs.push((p.clone(), meta.len()));
                    }
                }
            } else if fname.ends_with(".safetensors") {
                has_safetensors = true;
                if let Ok(meta) = fs::metadata(p) {
                    safetensors_bytes = safetensors_bytes.saturating_add(meta.len());
                }
            } else if fname == "preprocessor_config.json" || fname == "video_preprocessor_config.json" {
                has_vision_preproc = true;
            }
        } else if p.is_dir() {
            let dname = p.file_name().and_then(|s| s.to_str()).unwrap_or("");
            if dname == "mlx" || dname.starts_with("default_") {
                subdirs.push(p.clone());
            }
        }
    }

    let cfg = read_config_json(dir);
    let arch = cfg.as_ref().and_then(extract_architecture);
    let mtype = infer_model_type(base_id, cfg.as_ref(), has_vision_preproc);
    let is_mlx_weights = is_mlx(base_id, dir, cfg.as_ref());
    let drafter = is_drafter_model(base_id, cfg.as_ref());

    // Group sharded GGUFs (`model-Q4_K_M-00001-of-00002.gguf` + `00002-of-00002`)
    // and companion PLE GGUFs (`Zen7-35B-A3B-Q4_K_M.gguf;Zen7-35B-A3B-PLE-Q8_0.gguf`) into one entry.
    let grouped_ggufs = group_sharded_ggufs(ggufs);
    let has_ple_gguf_bundle = grouped_ggufs.len() == 1
        && grouped_ggufs[0].1.contains(';')
        && grouped_ggufs[0].1.split(';').any(is_shared_ple_file);

    // Emit safetensors / MLX model entry if weights exist in this directory
    // (skipping auxiliary loop/adapter safetensors when a full PLE GGUF bundle is the primary model).
    if has_safetensors && safetensors_bytes > 0 && !has_ple_gguf_bundle {
        let canon = fs::canonicalize(dir).unwrap_or_else(|_| dir.to_path_buf());
        if !seen_ids.contains(base_id) && !seen_paths.contains(&canon) {
            seen_ids.insert(base_id.to_string());
            seen_paths.insert(canon);
            let format = if is_mlx_weights { "mlx" } else { "safetensors" };
            let runtime = if source == "lmstudio" {
                "lmstudio"
            } else if is_mlx_weights || source == "omlx" {
                "omlx"
            } else {
                default_runtime
            };
            out.push(LocalModel {
                id: base_id.to_string(),
                object: "model",
                created: mtime_secs(dir),
                owned_by: owner_for(base_id, source),
                title: derive_title(base_id),
                path: dir.to_path_buf(),
                gguf_file: None,
                repo: repo.clone(),
                format,
                model_type: mtype,
                architecture: arch.clone(),
                quantization: infer_quantization(base_id, cfg.as_ref()),
                size_bytes: safetensors_bytes,
                source,
                runtime,
                is_drafter: drafter,
                loaded: false,
            });
        }
    }

    let single_gguf_only = grouped_ggufs.len() == 1 && (!has_safetensors || has_ple_gguf_bundle);
    for (gpath, gfile_spec, gsize) in grouped_ggufs {
        let first_gfile = gfile_spec.split(';').next().unwrap_or(&gfile_spec);
        let canon = fs::canonicalize(&gpath).unwrap_or_else(|_| gpath.clone());
        if seen_paths.contains(&canon) {
            continue;
        }
        let gid = if single_gguf_only && !seen_ids.contains(base_id) {
            base_id.to_string()
        } else {
            let stem = strip_gguf_shard_suffix(first_gfile.trim_end_matches(".gguf"));
            if seen_ids.contains(stem) {
                format!("{base_id}/{stem}")
            } else {
                stem.to_string()
            }
        };
        if seen_ids.contains(&gid) {
            continue;
        }
        seen_ids.insert(gid.clone());
        seen_paths.insert(canon);
        let g_drafter = drafter || is_drafter_model(first_gfile, cfg.as_ref());
        out.push(LocalModel {
            id: gid.clone(),
            object: "model",
            created: mtime_secs(&gpath),
            owned_by: owner_for(base_id, source),
            title: derive_title(&gid),
            path: dir.to_path_buf(),
            gguf_file: Some(gfile_spec.clone()),
            repo: repo.clone(),
            format: "gguf",
            model_type: infer_model_type(first_gfile, cfg.as_ref(), has_vision_preproc),
            architecture: arch.clone(),
            quantization: infer_quantization(first_gfile, cfg.as_ref()),
            size_bytes: gsize,
            source,
            runtime: default_runtime,
            is_drafter: g_drafter,
            loaded: false,
        });
    }

    // Recurse one level into nested MLX export directories (e.g. `Looped-Qwen4-35B-A3B/mlx/default_t2`).
    if !has_safetensors && subdirs.len() <= 8 {
        for sub in subdirs {
            let sub_name = sub.file_name().and_then(|s| s.to_str()).unwrap_or("");
            let sub_id = format!("{base_id}/{sub_name}");
            scan_model_dir(
                &sub,
                &sub_id,
                source,
                default_runtime,
                repo.clone(),
                out,
                seen_ids,
                seen_paths,
            );
        }
    }
}

fn is_mmproj_file(fname: &str) -> bool {
    let low = fname.to_ascii_lowercase();
    low.starts_with("mmproj") || low.contains("-mmproj") || low.contains("_mmproj")
}

/// Strip `-00001-of-00002` shard suffix from a GGUF file stem.
fn strip_gguf_shard_suffix(stem: &str) -> &str {
    // Pattern: `-NNNNN-of-NNNNN` (15 chars at end)
    if stem.len() > 15 {
        let tail = &stem[stem.len() - 15..];
        let b = tail.as_bytes();
        if b[0] == b'-'
            && b[1..6].iter().all(u8::is_ascii_digit)
            && &b[6..10] == b"-of-"
            && b[10..15].iter().all(u8::is_ascii_digit)
        {
            return &stem[..stem.len() - 15];
        }
    }
    stem
}

fn group_sharded_ggufs(mut ggufs: Vec<(PathBuf, u64)>) -> Vec<(PathBuf, String, u64)> {
    ggufs.sort_by(|a, b| a.0.cmp(&b.0));
    let mut groups: BTreeMap<String, (PathBuf, Vec<String>, u64)> = BTreeMap::new();
    for (p, sz) in ggufs {
        let fname = p.file_name().and_then(|s| s.to_str()).unwrap_or("").to_string();
        let stem = fname.trim_end_matches(".gguf");
        let key = strip_gguf_shard_suffix(stem).to_string();
        groups
            .entry(key)
            .and_modify(|(_, files, total)| {
                files.push(fname.clone());
                *total = total.saturating_add(sz);
            })
            .or_insert_with(|| (p, vec![fname], sz));
    }
    let collected: Vec<(PathBuf, Vec<String>, u64)> = groups.into_values().collect();
    // Collapse primary + `-PLE-` companion GGUF pair (e.g. `Zen7-35B-A3B-Q4_K_M.gguf` + `Zen7-35B-A3B-PLE-Q8_0.gguf`)
    // so `hanzo-engine` receives `-f <primary>;<ple>` in canonical load order.
    if collected.len() == 2 {
        let is_ple0 = collected[0].1.iter().any(|f| is_shared_ple_file(f));
        let is_ple1 = collected[1].1.iter().any(|f| is_shared_ple_file(f));
        if is_ple0 ^ is_ple1 {
            let (prim, ple) = if is_ple0 {
                (&collected[1], &collected[0])
            } else {
                (&collected[0], &collected[1])
            };
            let mut merged_files = prim.1.clone();
            merged_files.extend(ple.1.clone());
            return vec![(
                prim.0.clone(),
                merged_files.join(";"),
                prim.2.saturating_add(ple.2),
            )];
        }
    }
    collected
        .into_iter()
        .map(|(p, files, sz)| (p, files.join(";"), sz))
        .collect()
}

fn read_pull_meta_repo(dir: &Path) -> Option<String> {
    let raw = fs::read(dir.join(PULL_META_FILE)).ok()?;
    let val: Value = serde_json::from_slice(&raw).ok()?;
    val.get("repo")
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
}

fn resolve_hf_snapshot(repo_dir: &Path) -> Option<PathBuf> {
    if let Ok(commit) = fs::read_to_string(repo_dir.join("refs").join("main")) {
        let p = repo_dir.join("snapshots").join(commit.trim());
        if p.is_dir() {
            return Some(p);
        }
    }
    let snaps = repo_dir.join("snapshots");
    let rd = fs::read_dir(snaps).ok()?;
    rd.flatten()
        .map(|e| e.path())
        .filter(|p| p.is_dir())
        .max_by_key(|p| mtime_secs(p))
}

fn read_config_json(dir: &Path) -> Option<Value> {
    let p = dir.join("config.json");
    let meta = fs::metadata(&p).ok()?;
    if meta.len() > 2 << 20 {
        return None;
    }
    serde_json::from_slice(&fs::read(p).ok()?).ok()
}

fn extract_architecture(cfg: &Value) -> Option<String> {
    cfg.get("architectures")
        .and_then(|a| a.as_array())
        .and_then(|a| a.first())
        .and_then(|v| v.as_str())
        .map(str::to_owned)
        .or_else(|| cfg.get("model_type").and_then(|v| v.as_str()).map(str::to_owned))
}

/// Detect speculative decoding drafter models (DFlash, Eagle, Medusa, draft checkpoints).
pub fn is_drafter_model(id: &str, cfg: Option<&Value>) -> bool {
    let low = id.to_ascii_lowercase();
    if low.contains("dflash")
        || low.contains("drafter")
        || low.contains("-draft")
        || low.contains("_draft")
        || low.contains("eagle")
        || low.contains("medusa")
    {
        return true;
    }
    if let Some(c) = cfg {
        if c.get("draft_vocab_size").is_some()
            || c.get("dflash_config").is_some()
            || c.get("eagle_config").is_some()
            || c.get("medusa_num_heads").is_some()
        {
            return true;
        }
    }
    false
}

/// Derive a clean human-readable display title from a model id or `owner/name` repo.
pub fn derive_title(id: &str) -> String {
    let base = id.rsplit('/').next().unwrap_or(id);
    base.trim().to_string()
}

fn is_mlx(id: &str, dir: &Path, cfg: Option<&Value>) -> bool {
    let low = id.to_ascii_lowercase();
    let dir_low = dir.to_string_lossy().to_ascii_lowercase();
    if low.contains("mlx") || dir_low.contains("/mlx") || dir_low.contains("/.omlx/") {
        return true;
    }
    if let Some(c) = cfg {
        let has_affine_bits = c
            .get("quantization")
            .or_else(|| c.get("quantization_config"))
            .and_then(|q| q.as_object())
            .is_some_and(|q| {
                q.get("mode").and_then(|v| v.as_str()) == Some("affine")
                    || (q.contains_key("bits") && q.contains_key("group_size") && !q.contains_key("quant_method"))
            });
        if has_affine_bits {
            return true;
        }
    }
    false
}

pub(crate) fn infer_model_type(id: &str, cfg: Option<&Value>, has_vision_preproc: bool) -> &'static str {
    let low = id.to_ascii_lowercase();
    if low.contains("embed") || low.contains("minilm") || low.contains("bge-") || low.contains("e5-") || low.contains("rerank") {
        return "embed";
    }
    if let Some(c) = cfg {
        if let Some(mt) = c.get("model_type").and_then(|v| v.as_str()) {
            let mt_low = mt.to_ascii_lowercase();
            if mt_low.contains("bert") || mt_low.contains("embed") {
                return "embed";
            }
            if mt_low.contains("vl") || mt_low.contains("vision") || mt_low.contains("omni") {
                return "vlm";
            }
        }
        if c.get("vision_config").is_some() || c.get("image_token_id").is_some() {
            return "vlm";
        }
    }
    if has_vision_preproc || low.contains("-vl") || low.contains("vision") || low.contains("omni") {
        return "vlm";
    }
    "llm"
}

fn infer_quantization(name: &str, cfg: Option<&Value>) -> Option<String> {
    let up = name.to_ascii_uppercase();
    if let Some(c) = cfg {
        if let Some(q) = c.get("quantization").or_else(|| c.get("quantization_config")) {
            if let Some(qobj) = q.as_object() {
                // Mixed-precision MLX models (e.g. `Zen7-Mini-35B-A3B-mlx-2bit-exp`) keep base `bits: 4`
                // while quantizing interior experts via per-layer overrides (`bits: 2`). Prefer the
                // explicit bit-width tag in the model name when confirmed by per-layer overrides.
                for (tag, bits_val) in [("2BIT", 2u64), ("3BIT", 3), ("4BIT", 4), ("6BIT", 6), ("8BIT", 8)] {
                    if up.contains(tag)
                        && qobj.values().any(|v| v.get("bits").and_then(|b| b.as_u64()) == Some(bits_val))
                    {
                        return Some(format!("{bits_val}bit"));
                    }
                }
            }
            if let Some(bits) = q.get("bits").and_then(|v| v.as_u64()) {
                return Some(format!("{bits}bit"));
            }
            if let Some(method) = q.get("quant_method").and_then(|v| v.as_str()) {
                return Some(method.to_string());
            }
        }
    }
    for tag in [
        "Q4_K_M", "Q4_K_S", "Q5_K_M", "Q5_K_S", "Q6_K", "Q8_0", "Q3_K_M", "Q2_K", "IQ4_XS",
        "PQ2_0", "PTQ1_0", "FP8", "BF16", "FP16", "4BIT", "3BIT", "2BIT", "8BIT",
    ] {
        if up.contains(tag) {
            return Some(tag.to_string());
        }
    }
    None
}

fn owner_for(id: &str, source: &'static str) -> String {
    if let Some((org, _)) = id.split_once('/') {
        return org.to_string();
    }
    match source {
        "catalog" => "hanzo".into(),
        "ollama" => "ollama".into(),
        _ => "local".into(),
    }
}

fn is_gguf(path: &Path) -> bool {
    path.extension().and_then(|s| s.to_str()).is_some_and(|e| e.eq_ignore_ascii_case("gguf"))
}

fn mtime_secs(path: &Path) -> u64 {
    fs::metadata(path)
        .and_then(|m| m.modified())
        .ok()
        .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

// ---------------------------------------------------------------------------
// Shared Concurrent Hugging Face Pull / Download Manager
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Serialize)]
pub struct PullProgress {
    pub repo: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub file: Option<String>,
    pub status: String,
    pub percent: f64,
    pub downloaded_bytes: u64,
    pub total_bytes: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub current_file: Option<String>,
    pub path: PathBuf,
    pub started_at: u64,
    pub updated_at: u64,
    pub error: Option<String>,
}

struct PullEntry {
    gen_id: u64,
    cancel: Arc<AtomicBool>,
    progress: PullProgress,
}

/// Shared concurrent Hugging Face model download manager.
///
/// Each repo runs independently on its own worker thread with per-repo state,
/// atomic cancellation, and RAII temp-file cleanup — starting a pull for repo B
/// NEVER blocks or waits on repo A.
pub struct PullManager {
    hf_base: String,
    models_dir: PathBuf,
    next_gen: AtomicU64,
    entries: Arc<Mutex<HashMap<String, PullEntry>>>,
}

impl Default for PullManager {
    fn default() -> Self {
        Self::new()
    }
}

impl PullManager {
    pub fn new() -> Self {
        Self::with_config(HF_HOST.into(), hanzo_models_dir())
    }

    pub fn with_config(hf_base: String, models_dir: PathBuf) -> Self {
        Self {
            hf_base: hf_base.trim_end_matches('/').to_string(),
            models_dir,
            next_gen: AtomicU64::new(1),
            entries: Arc::new(Mutex::new(HashMap::new())),
        }
    }

    /// Start a non-blocking concurrent pull of `repo` (and optional `file`) into `<models_dir>/<safe_name>`.
    /// If the exact same `repo` is already queued/downloading, returns its current live progress.
    pub fn start_pull(
        &self,
        repo: &str,
        file: Option<&str>,
        revision: Option<&str>,
    ) -> Result<PullProgress, (u16, String)> {
        let repo = validate_repo(repo).map_err(|m| (400, m))?;
        let file = match file.map(str::trim).filter(|s| !s.is_empty()) {
            Some(f) => Some(validate_rel_file(f).map_err(|m| (400, m))?),
            None => None,
        };
        let revision = revision
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or("main")
            .to_string();
        if revision.contains(['/', '\\', '\0']) || revision.contains("..") {
            return Err((400, "invalid revision".into()));
        }

        let safe_name = safe_model_dir_name(&repo);
        let dest_dir = self.models_dir.join(&safe_name);
        let now = now_secs();

        let (gen_id, cancel, initial) = {
            let mut map = self.entries.lock().unwrap();
            if let Some(existing) = map.get(&repo) {
                if existing.progress.status == "queued" || existing.progress.status == "downloading" {
                    return Ok(existing.progress.clone());
                }
            }
            let gen_id = self.next_gen.fetch_add(1, Ordering::SeqCst);
            let cancel = Arc::new(AtomicBool::new(false));
            let progress = PullProgress {
                repo: repo.clone(),
                file: file.clone(),
                status: "queued".into(),
                percent: 0.0,
                downloaded_bytes: 0,
                total_bytes: 0,
                current_file: file.clone(),
                path: dest_dir.clone(),
                started_at: now,
                updated_at: now,
                error: None,
            };
            map.insert(
                repo.clone(),
                PullEntry {
                    gen_id,
                    cancel: cancel.clone(),
                    progress: progress.clone(),
                },
            );
            (gen_id, cancel, progress)
        };

        let entries = self.entries.clone();
        let hf_base = self.hf_base.clone();
        let repo_for_thread = repo.clone();
        let spawn_res = std::thread::Builder::new()
            .name(format!("pull-{}", safe_name.chars().take(24).collect::<String>()))
            .spawn(move || {
                run_pull_worker(
                    entries,
                    hf_base,
                    repo_for_thread,
                    file,
                    revision,
                    dest_dir,
                    gen_id,
                    cancel,
                );
            });

        if let Err(e) = spawn_res {
            let mut map = self.entries.lock().unwrap();
            if let Some(ent) = map.get_mut(&repo) {
                if ent.gen_id == gen_id {
                    ent.progress.status = "error".into();
                    ent.progress.error = Some(format!("failed to spawn download thread: {e}"));
                    ent.progress.updated_at = now_secs();
                }
            }
            return Err((500, format!("failed to spawn download thread: {e}")));
        }

        Ok(initial)
    }

    /// Return all active and recent pulls (active first, then most recently updated).
    pub fn list(&self) -> Vec<PullProgress> {
        let map = self.entries.lock().unwrap();
        let mut out: Vec<PullProgress> = map.values().map(|e| e.progress.clone()).collect();
        out.sort_by(|a, b| {
            let a_active = a.status == "downloading" || a.status == "queued";
            let b_active = b.status == "downloading" || b.status == "queued";
            b_active
                .cmp(&a_active)
                .then_with(|| b.updated_at.cmp(&a.updated_at))
                .then_with(|| a.repo.cmp(&b.repo))
        });
        out
    }

    /// Get live status for a single repo.
    pub fn get(&self, repo: &str) -> Option<PullProgress> {
        let map = self.entries.lock().unwrap();
        map.get(repo)
            .or_else(|| map.iter().find(|(k, _)| k.eq_ignore_ascii_case(repo)).map(|(_, v)| v))
            .map(|e| e.progress.clone())
    }

    /// Cancel an active pull (or acknowledge/clear a finished pull).
    pub fn cancel(&self, repo: &str) -> Option<PullProgress> {
        let mut map = self.entries.lock().unwrap();
        let key = if map.contains_key(repo) {
            repo.to_string()
        } else {
            map.keys().find(|k| k.eq_ignore_ascii_case(repo))?.clone()
        };
        let ent = map.get_mut(&key)?;
        ent.cancel.store(true, Ordering::SeqCst);
        if ent.progress.status == "queued" || ent.progress.status == "downloading" {
            ent.progress.status = "cancelled".into();
            ent.progress.error = None;
            ent.progress.updated_at = now_secs();
            return Some(ent.progress.clone());
        }
        let snapshot = ent.progress.clone();
        map.remove(&key);
        Some(snapshot)
    }
}

/// RAII guard guaranteeing per-repo state finalization and `.part` cleanup on finish, error, cancel, or panic.
struct PullGuard {
    entries: Arc<Mutex<HashMap<String, PullEntry>>>,
    repo: String,
    gen_id: u64,
    dest_dir: PathBuf,
    cancel: Arc<AtomicBool>,
    part_files: Vec<PathBuf>,
    finalized: bool,
}

impl PullGuard {
    fn new(
        entries: Arc<Mutex<HashMap<String, PullEntry>>>,
        repo: String,
        gen_id: u64,
        dest_dir: PathBuf,
        cancel: Arc<AtomicBool>,
    ) -> Self {
        Self {
            entries,
            repo,
            gen_id,
            dest_dir,
            cancel,
            part_files: Vec::new(),
            finalized: false,
        }
    }

    fn track_part(&mut self, part: PathBuf) {
        if !self.part_files.contains(&part) {
            self.part_files.push(part);
        }
    }

    fn untrack_part(&mut self, part: &Path) {
        self.part_files.retain(|p| p != part);
    }

    fn update(&self, f: impl FnOnce(&mut PullProgress)) {
        let mut map = self.entries.lock().unwrap();
        if let Some(ent) = map.get_mut(&self.repo) {
            if ent.gen_id == self.gen_id {
                f(&mut ent.progress);
                ent.progress.updated_at = now_secs();
            }
        }
    }

    fn finish_ok(mut self, total_bytes: u64) {
        self.finalized = true;
        self.update(|p| {
            p.status = "completed".into();
            p.downloaded_bytes = total_bytes.max(p.downloaded_bytes);
            p.total_bytes = total_bytes.max(p.downloaded_bytes);
            p.percent = 100.0;
            p.current_file = None;
            p.error = None;
        });
    }

    fn finish_cancelled(mut self) {
        self.finalized = true;
        self.cleanup_partials();
        self.update(|p| {
            p.status = "cancelled".into();
            p.error = None;
            p.current_file = None;
        });
    }

    fn finish_err(mut self, err: String) {
        self.finalized = true;
        self.cleanup_partials();
        let was_cancelled = self.cancel.load(Ordering::SeqCst);
        self.update(|p| {
            if was_cancelled {
                p.status = "cancelled".into();
                p.error = None;
            } else {
                p.status = "error".into();
                p.error = Some(err);
            }
            p.current_file = None;
        });
    }

    fn cleanup_partials(&mut self) {
        for part in self.part_files.drain(..) {
            let _ = fs::remove_file(&part);
        }
        // Remove empty destination directory if nothing completed inside it.
        if let Ok(mut rd) = fs::read_dir(&self.dest_dir) {
            if rd.next().is_none() {
                let _ = fs::remove_dir(&self.dest_dir);
            }
        }
    }
}

impl Drop for PullGuard {
    fn drop(&mut self) {
        if !self.finalized {
            self.cleanup_partials();
            let was_cancelled = self.cancel.load(Ordering::SeqCst);
            let mut map = self.entries.lock().unwrap();
            if let Some(ent) = map.get_mut(&self.repo) {
                if ent.gen_id == self.gen_id {
                    if was_cancelled {
                        ent.progress.status = "cancelled".into();
                        ent.progress.error = None;
                    } else if ent.progress.status == "queued" || ent.progress.status == "downloading" {
                        ent.progress.status = "error".into();
                        ent.progress.error = Some("download interrupted".into());
                    }
                    ent.progress.current_file = None;
                    ent.progress.updated_at = now_secs();
                }
            }
        }
    }
}

#[derive(Debug, Deserialize)]
struct HfTreeEntry {
    #[serde(rename = "type")]
    entry_type: String,
    path: String,
    #[serde(default)]
    size: u64,
    #[serde(default)]
    lfs: Option<HfLfsInfo>,
}

#[derive(Debug, Deserialize)]
struct HfLfsInfo {
    #[serde(default)]
    size: u64,
}

#[allow(clippy::too_many_arguments)]
fn run_pull_worker(
    entries: Arc<Mutex<HashMap<String, PullEntry>>>,
    hf_base: String,
    repo: String,
    file: Option<String>,
    revision: String,
    dest_dir: PathBuf,
    gen_id: u64,
    cancel: Arc<AtomicBool>,
) {
    let mut guard = PullGuard::new(entries, repo.clone(), gen_id, dest_dir.clone(), cancel.clone());
    if cancel.load(Ordering::SeqCst) {
        guard.finish_cancelled();
        return;
    }

    guard.update(|p| {
        p.status = "downloading".into();
    });

    if let Err(e) = fs::create_dir_all(&dest_dir) {
        guard.finish_err(format!("create destination dir: {e}"));
        return;
    }

    let agent = ureq::AgentBuilder::new()
        .timeout_connect(Duration::from_secs(15))
        .timeout_read(Duration::from_secs(30))
        .build();
    let hf_token = std::env::var("HF_TOKEN")
        .or_else(|_| std::env::var("HUGGING_FACE_HUB_TOKEN"))
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty());

    let files_to_fetch: Vec<(String, u64)> = match file {
        Some(f) => vec![(f, 0)],
        None => match fetch_hf_file_list(&agent, &hf_base, &repo, &revision, hf_token.as_deref()) {
            Ok(list) if !list.is_empty() => list,
            Ok(_) => {
                guard.finish_err(format!("no downloadable model files found in {repo}"));
                return;
            }
            Err(e) => {
                guard.finish_err(e);
                return;
            }
        },
    };

    let known_total: u64 = files_to_fetch.iter().map(|(_, s)| *s).sum();
    if known_total > 0 {
        guard.update(|p| {
            p.total_bytes = known_total;
        });
    }

    let mut completed_bytes: u64 = 0;
    for (rel_path, expected_size) in &files_to_fetch {
        if cancel.load(Ordering::SeqCst) {
            guard.finish_cancelled();
            return;
        }
        let Ok(clean_rel) = validate_rel_file(rel_path) else {
            continue;
        };
        let target = dest_dir.join(&clean_rel);
        if let Some(parent) = target.parent() {
            if let Err(e) = fs::create_dir_all(parent) {
                guard.finish_err(format!("create subdir: {e}"));
                return;
            }
        }

        // Skip file if already present with exact expected size.
        if *expected_size > 0 {
            if let Ok(meta) = fs::metadata(&target) {
                if meta.is_file() && meta.len() == *expected_size {
                    completed_bytes = completed_bytes.saturating_add(*expected_size);
                    guard.update(|p| {
                        p.downloaded_bytes = completed_bytes;
                        p.current_file = Some(clean_rel.clone());
                        if p.total_bytes > 0 {
                            p.percent = calc_percent(p.downloaded_bytes, p.total_bytes);
                        }
                    });
                    continue;
                }
            }
        }

        let part = part_path_for(&target);
        guard.track_part(part.clone());
        guard.update(|p| {
            p.current_file = Some(clean_rel.clone());
        });

        let url = format!("{hf_base}/{repo}/resolve/{revision}/{clean_rel}");
        let mut req = agent.get(&url);
        if let Some(ref tok) = hf_token {
            req = req.set("Authorization", &format!("Bearer {tok}"));
        }
        let resp = match req.call() {
            Ok(r) => r,
            Err(e) => {
                guard.finish_err(format!("fetch {clean_rel}: {e}"));
                return;
            }
        };

        let content_len = resp
            .header("content-length")
            .and_then(|v| v.parse::<u64>().ok())
            .unwrap_or(*expected_size);
        if known_total == 0 && content_len > 0 {
            guard.update(|p| {
                p.total_bytes = completed_bytes.saturating_add(content_len);
            });
        }

        let mut out = match fs::File::create(&part) {
            Ok(f) => f,
            Err(e) => {
                guard.finish_err(format!("create temp file: {e}"));
                return;
            }
        };
        let mut reader = resp.into_reader();
        let mut buf = vec![0u8; 256 * 1024];
        let mut file_done: u64 = 0;

        loop {
            if cancel.load(Ordering::SeqCst) {
                drop(out);
                guard.finish_cancelled();
                return;
            }
            match reader.read(&mut buf) {
                Ok(0) => break,
                Ok(n) => {
                    if let Err(e) = out.write_all(&buf[..n]) {
                        drop(out);
                        guard.finish_err(format!("write {clean_rel}: {e}"));
                        return;
                    }
                    file_done = file_done.saturating_add(n as u64);
                    let dl = completed_bytes.saturating_add(file_done);
                    guard.update(|p| {
                        p.downloaded_bytes = dl;
                        if p.total_bytes > 0 {
                            p.percent = calc_percent(dl, p.total_bytes);
                        }
                    });
                }
                Err(e) => {
                    drop(out);
                    if cancel.load(Ordering::SeqCst) {
                        guard.finish_cancelled();
                    } else {
                        guard.finish_err(format!("read {clean_rel}: {e}"));
                    }
                    return;
                }
            }
        }

        if let Err(e) = out.flush() {
            drop(out);
            guard.finish_err(format!("flush {clean_rel}: {e}"));
            return;
        }
        drop(out);

        if cancel.load(Ordering::SeqCst) {
            guard.finish_cancelled();
            return;
        }

        if let Err(e) = fs::rename(&part, &target) {
            guard.finish_err(format!("commit {clean_rel}: {e}"));
            return;
        }
        guard.untrack_part(&part);
        completed_bytes = completed_bytes.saturating_add(file_done);
    }

    // Persist repo provenance metadata so discovery surfaces canonical `repo` & `title`.
    let meta = json!({
        "repo": repo,
        "revision": revision,
        "completed_at": now_secs(),
    });
    let _ = fs::write(dest_dir.join(PULL_META_FILE), serde_json::to_vec_pretty(&meta).unwrap_or_default());

    let final_total = known_total.max(completed_bytes);
    guard.finish_ok(final_total);
}

fn fetch_hf_file_list(
    agent: &ureq::Agent,
    hf_base: &str,
    repo: &str,
    revision: &str,
    token: Option<&str>,
) -> Result<Vec<(String, u64)>, String> {
    let url = format!("{hf_base}/api/models/{repo}/tree/{revision}?recursive=true");
    let mut req = agent.get(&url);
    if let Some(tok) = token {
        req = req.set("Authorization", &format!("Bearer {tok}"));
    }
    let resp = req.call().map_err(|e| format!("list repo {repo}: {e}"))?;
    let mut body = Vec::new();
    resp.into_reader()
        .take(16 << 20)
        .read_to_end(&mut body)
        .map_err(|e| format!("read tree for {repo}: {e}"))?;
    let entries: Vec<HfTreeEntry> =
        serde_json::from_slice(&body).map_err(|e| format!("parse HF tree for {repo}: {e}"))?;

    let raw_files: Vec<(String, u64)> = entries
        .into_iter()
        .filter(|e| e.entry_type == "file")
        .filter(|e| {
            let p = e.path.as_str();
            let base = p.rsplit('/').next().unwrap_or(p);
            !base.starts_with('.') && !p.starts_with("original/")
        })
        .map(|e| {
            let sz = e.lfs.as_ref().map(|l| l.size).filter(|&s| s > 0).unwrap_or(e.size);
            (e.path, sz)
        })
        .collect();

    Ok(select_repo_files(raw_files))
}

/// Filter HF repo files cleanly: skip redundant `.bin` when backbone `.safetensors` exist,
/// and for multi-quant GGUF repos (ignoring companion `*loop_weights*.safetensors`) pick the
/// best default quantization (Q4_K_M -> Q5_K_M -> Q8_0 -> first) plus any mmproj / PLE companion
/// GGUF shards, companion loop weights, and config files so we don't download 100GB+ of duplicate quants.
fn select_repo_files(files: Vec<(String, u64)>) -> Vec<(String, u64)> {
    let is_ple_file = |base: &str| {
        let low = base.to_ascii_lowercase();
        low.contains("-ple-") || low.contains("_ple_")
    };
    let has_safetensors = files.iter().any(|(p, _)| {
        let low = p.to_ascii_lowercase();
        low.ends_with(".safetensors") && !low.contains("loop_weights")
    });
    let gguf_files: Vec<&(String, u64)> = files
        .iter()
        .filter(|(p, _)| {
            let base = p.rsplit('/').next().unwrap_or(p);
            p.ends_with(".gguf") && !is_mmproj_file(base) && !is_ple_file(base)
        })
        .collect();

    if has_safetensors {
        return files
            .into_iter()
            .filter(|(p, _)| !p.ends_with(".bin") && !p.ends_with(".msgpack") && !p.ends_with(".h5"))
            .collect();
    }

    if gguf_files.len() > 1 {
        // Group GGUFs by normalized stem (grouping shards together).
        let mut stems: Vec<String> = Vec::new();
        for (p, _) in &gguf_files {
            let stem = strip_gguf_shard_suffix(p.trim_end_matches(".gguf")).to_string();
            if !stems.contains(&stem) {
                stems.push(stem);
            }
        }
        let chosen_stem = ["Q4_K_M", "Q5_K_M", "Q8_0", "Q4_K_S", "Q4_0"]
            .iter()
            .find_map(|pref| stems.iter().find(|s| s.to_ascii_uppercase().contains(pref)).cloned())
            .or_else(|| stems.into_iter().next())
            .unwrap_or_default();

        return files
            .into_iter()
            .filter(|(p, _)| {
                if p.ends_with(".gguf") {
                    let base = p.rsplit('/').next().unwrap_or(p);
                    if is_mmproj_file(base) || is_ple_file(base) {
                        return true;
                    }
                    strip_gguf_shard_suffix(p.trim_end_matches(".gguf")) == chosen_stem
                } else {
                    true
                }
            })
            .collect();
    }

    files
}

fn part_path_for(target: &Path) -> PathBuf {
    let mut s = target.as_os_str().to_os_string();
    s.push(".part");
    PathBuf::from(s)
}

fn calc_percent(done: u64, total: u64) -> f64 {
    if total == 0 {
        return 0.0;
    }
    (((done.min(total) as f64 / total as f64) * 1000.0).round() / 10.0).clamp(0.0, 100.0)
}

/// Validate a Hugging Face repo identifier (`owner/name`).
pub fn validate_repo(repo: &str) -> Result<String, String> {
    let trimmed = repo.trim();
    if trimmed.is_empty() || trimmed.len() > 200 {
        return Err("repo must be in `owner/name` format".into());
    }
    if trimmed.contains("..") || trimmed.contains('\\') || trimmed.bytes().any(|b| b.is_ascii_control() || b.is_ascii_whitespace()) {
        return Err("repo contains invalid characters".into());
    }
    let Some((owner, name)) = trimmed.split_once('/') else {
        return Err("repo must be in `owner/name` format".into());
    };
    if owner.is_empty() || name.is_empty() || name.contains('/') {
        return Err("repo must be in `owner/name` format".into());
    }
    Ok(trimmed.to_string())
}

/// Convert `owner/name` into a safe single directory component under `~/.hanzo/models/`.
pub fn safe_model_dir_name(repo: &str) -> String {
    repo.replace('/', "--")
        .chars()
        .map(|c| if c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.') { c } else { '_' })
        .collect()
}

fn validate_rel_file(file: &str) -> Result<String, String> {
    let trimmed = file.trim().trim_start_matches("./");
    if trimmed.is_empty()
        || trimmed.starts_with('/')
        || trimmed.contains("..")
        || trimmed.contains('\\')
        || trimmed.bytes().any(|b| b.is_ascii_control())
    {
        return Err("invalid file path".into());
    }
    Ok(trimmed.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::TcpListener;

    #[test]
    fn discovers_hanzo_gguf_safetensors_mlx_and_hf_cache_models() {
        let tmp = tempfile::tempdir().unwrap();
        let hanzo_dir = tmp.path().join("hanzo_models");
        let hf_dir = tmp.path().join("hf_hub");

        // 1. Local MLX/safetensors model with affine quantization + vision_config.
        let qwen4 = hanzo_dir.join("Qwen4-35B-A3B-3bit-text");
        fs::create_dir_all(&qwen4).unwrap();
        fs::write(
            qwen4.join("config.json"),
            r#"{"architectures":["Qwen4MoeForConditionalGeneration"],"model_type":"qwen4_moe","image_token_id":248056,"quantization":{"bits":3,"group_size":64,"mode":"affine"}}"#,
        )
        .unwrap();
        fs::write(qwen4.join("model.safetensors"), vec![0u8; 4096]).unwrap();

        // 2. Local standalone GGUF models (Zen 7 / Qwen4 + backward-compatible Zen 6).
        let zen7 = hanzo_dir.join("zen7-flash");
        fs::create_dir_all(&zen7).unwrap();
        fs::write(zen7.join("zen7-flash-Q4_K_M.gguf"), vec![0u8; 4096]).unwrap();

        let zen = hanzo_dir.join("zen6-nano");
        fs::create_dir_all(&zen).unwrap();
        fs::write(zen.join("zen6-nano-2b-PQ2_0.gguf"), vec![0u8; 2048]).unwrap();

        // 3. Hugging Face cached GGUF model + dataset (dataset must be skipped).
        let hf_model = hf_dir.join("models--unsloth--Qwen3.5-4B-GGUF");
        fs::create_dir_all(hf_model.join("refs")).unwrap();
        fs::create_dir_all(hf_model.join("snapshots/abc123")).unwrap();
        fs::write(hf_model.join("refs/main"), "abc123").unwrap();
        fs::write(hf_model.join("snapshots/abc123/Qwen3.5-4B-Q4_K_M.gguf"), vec![0u8; 8192]).unwrap();
        fs::create_dir_all(hf_dir.join("datasets--openai--gsm8k")).unwrap();

        // 4. Embedding model in HF cache.
        let hf_embed = hf_dir.join("models--zenlm--zen-embedding-0.6B-GGUF");
        fs::create_dir_all(hf_embed.join("refs")).unwrap();
        fs::create_dir_all(hf_embed.join("snapshots/def456")).unwrap();
        fs::write(hf_embed.join("refs/main"), "def456").unwrap();
        fs::write(hf_embed.join("snapshots/def456/zen-embedding-0.6B-Q8_0.gguf"), vec![0u8; 1024]).unwrap();

        let found = discover_in(&hanzo_dir, &hf_dir);
        assert_eq!(found.len(), 5, "found: {found:?}");

        let m_qwen4 = found.iter().find(|m| m.id == "Qwen4-35B-A3B-3bit-text").unwrap();
        assert_eq!(m_qwen4.format, "mlx");
        assert_eq!(m_qwen4.model_type, "vlm");
        assert_eq!(m_qwen4.quantization.as_deref(), Some("3bit"));
        assert_eq!(m_qwen4.size_bytes, 4096);
        assert_eq!(m_qwen4.architecture.as_deref(), Some("Qwen4MoeForConditionalGeneration"));
        assert!(!m_qwen4.is_drafter);

        let m_zen7 = found.iter().find(|m| m.id == "zen7-flash").unwrap();
        assert_eq!(m_zen7.format, "gguf");
        assert_eq!(m_zen7.quantization.as_deref(), Some("Q4_K_M"));
        assert_eq!(m_zen7.gguf_file.as_deref(), Some("zen7-flash-Q4_K_M.gguf"));

        let m_zen = found.iter().find(|m| m.id == "zen6-nano").unwrap();
        assert_eq!(m_zen.format, "gguf");
        assert_eq!(m_zen.quantization.as_deref(), Some("PQ2_0"));
        assert_eq!(m_zen.gguf_file.as_deref(), Some("zen6-nano-2b-PQ2_0.gguf"));

        let m_hf = found.iter().find(|m| m.id == "unsloth/Qwen3.5-4B-GGUF").unwrap();
        assert_eq!(m_hf.format, "gguf");
        assert_eq!(m_hf.quantization.as_deref(), Some("Q4_K_M"));
        assert_eq!(m_hf.source, "huggingface");

        let m_emb = found.iter().find(|m| m.id == "zenlm/zen-embedding-0.6B-GGUF").unwrap();
        assert_eq!(m_emb.model_type, "embed");
        assert_eq!(m_emb.quantization.as_deref(), Some("Q8_0"));
    }

    #[test]
    fn discovers_all_five_stores_including_lmstudio_ollama_omlx_and_drafters() {
        let tmp = tempfile::tempdir().unwrap();
        let hanzo_dir = tmp.path().join("hanzo");
        let lms_dir = tmp.path().join("lmstudio");
        let lms_cache_dir = tmp.path().join("cache_lmstudio");
        let ollama_dir = tmp.path().join("ollama");
        let omlx_dir = tmp.path().join("omlx");
        let hf_dir = tmp.path().join("hf");

        // 1. Hanzo store with `.hanzo-pull.json` repo metadata.
        let h_mod = hanzo_dir.join("zenlm--zen7-tiny");
        fs::create_dir_all(&h_mod).unwrap();
        fs::write(h_mod.join("model.safetensors"), vec![0u8; 2048]).unwrap();
        fs::write(h_mod.join(PULL_META_FILE), r#"{"repo":"zenlm/zen7-tiny","revision":"main"}"#).unwrap();

        // 2. LM Studio store: MLX model + DFlash drafter + sharded VLM GGUF with mmproj.
        let lms_mlx = lms_dir.join("mlx-community/Qwen4-35B-A3B-4bit");
        fs::create_dir_all(&lms_mlx).unwrap();
        fs::write(lms_mlx.join("model.safetensors"), vec![0u8; 4096]).unwrap();

        let lms_drafter = lms_dir.join("RadixArk/Qwen4-35B-A3B-Dflash2");
        fs::create_dir_all(&lms_drafter).unwrap();
        fs::write(lms_drafter.join("config.json"), r#"{"draft_vocab_size":248320,"model_type":"qwen3"}"#).unwrap();
        fs::write(lms_drafter.join("model.safetensors"), vec![0u8; 1024]).unwrap();

        let lms_sharded = lms_cache_dir.join("lmstudio-community/Nemotron-VL-GGUF");
        fs::create_dir_all(&lms_sharded).unwrap();
        fs::write(lms_sharded.join("Nemotron-VL-Q4_K_M-00001-of-00002.gguf"), vec![0u8; 3000]).unwrap();
        fs::write(lms_sharded.join("Nemotron-VL-Q4_K_M-00002-of-00002.gguf"), vec![0u8; 2000]).unwrap();
        fs::write(lms_sharded.join("mmproj-Nemotron-VL-BF16.gguf"), vec![0u8; 500]).unwrap();

        // 3. Ollama manifests (`library/qwen3/8b` and `hf.co/user/model/q4`).
        let ol_manifest = ollama_dir.join("manifests/registry.ollama.ai/library/qwen3/8b");
        fs::create_dir_all(ol_manifest.parent().unwrap()).unwrap();
        fs::write(
            &ol_manifest,
            r#"{"config":{"digest":"sha256:cfg1","size":256},"layers":[{"mediaType":"application/vnd.ollama.image.model","digest":"sha256:mod1","size":5000000}]}"#,
        )
        .unwrap();

        let ol_ns_manifest = ollama_dir.join("manifests/registry.ollama.ai/hanzo/zen7/latest");
        fs::create_dir_all(ol_ns_manifest.parent().unwrap()).unwrap();
        fs::write(
            &ol_ns_manifest,
            r#"{"layers":[{"mediaType":"application/vnd.ollama.image.model","digest":"sha256:mod2","size":2000000}]}"#,
        )
        .unwrap();

        // 4. oMLX store.
        let omlx_mod = omlx_dir.join("Qwen4-4bit-omlx");
        fs::create_dir_all(&omlx_mod).unwrap();
        fs::write(omlx_mod.join("model.safetensors"), vec![0u8; 8192]).unwrap();

        // 5. HF cache store.
        let hf_mod = hf_dir.join("models--mlx-community--Llama-3.2-3B-4bit");
        fs::create_dir_all(hf_mod.join("refs")).unwrap();
        fs::create_dir_all(hf_mod.join("snapshots/rev1")).unwrap();
        fs::write(hf_mod.join("refs/main"), "rev1").unwrap();
        fs::write(hf_mod.join("snapshots/rev1/model.safetensors"), vec![0u8; 4096]).unwrap();

        let found = discover_in_stores(&ModelStores {
            hanzo: hanzo_dir,
            data_models: None,
            lmstudio: vec![lms_dir, lms_cache_dir],
            ollama: ollama_dir,
            omlx: vec![omlx_dir],
            hf_hub: hf_dir,
        });

        // Hanzo pulled model keeps canonical repo + title.
        let h = found.iter().find(|m| m.id == "zenlm/zen7-tiny").unwrap();
        assert_eq!(h.source, "hanzo");
        assert_eq!(h.repo.as_deref(), Some("zenlm/zen7-tiny"));
        assert_eq!(h.title, "zen7-tiny");
        assert_eq!(h.format, "safetensors");

        // LM Studio MLX model.
        let lm = found.iter().find(|m| m.id == "mlx-community/Qwen4-35B-A3B-4bit").unwrap();
        assert_eq!(lm.source, "lmstudio");
        assert_eq!(lm.format, "mlx");
        assert!(!lm.is_drafter);

        // LM Studio drafter flagged as `is_drafter == true`.
        let dr = found.iter().find(|m| m.id == "RadixArk/Qwen4-35B-A3B-Dflash2").unwrap();
        assert_eq!(dr.source, "lmstudio");
        assert!(dr.is_drafter);

        // LM Studio cache sharded GGUF collapsed into single VLM entry (mmproj excluded as standalone).
        let sh = found.iter().find(|m| m.id == "lmstudio-community/Nemotron-VL-GGUF").unwrap();
        assert_eq!(sh.source, "lmstudio");
        assert_eq!(sh.format, "gguf");
        assert_eq!(sh.model_type, "vlm");
        assert_eq!(sh.size_bytes, 5000);
        assert!(found.iter().all(|m| !m.id.contains("mmproj")));

        // Ollama models parsed into `name:tag` and `ns/name:tag`.
        let ol1 = found.iter().find(|m| m.id == "qwen3:8b").unwrap();
        assert_eq!(ol1.source, "ollama");
        assert_eq!(ol1.format, "ollama");
        assert_eq!(ol1.size_bytes, 5_000_256);

        let ol2 = found.iter().find(|m| m.id == "hanzo/zen7:latest").unwrap();
        assert_eq!(ol2.source, "ollama");
        assert_eq!(ol2.format, "ollama");

        // oMLX model.
        let om = found.iter().find(|m| m.id == "Qwen4-4bit-omlx").unwrap();
        assert_eq!(om.source, "omlx");
        assert_eq!(om.format, "mlx");

        // HF hub model.
        let hf = found.iter().find(|m| m.id == "mlx-community/Llama-3.2-3B-4bit").unwrap();
        assert_eq!(hf.source, "huggingface");
        assert_eq!(hf.format, "mlx");
    }

    #[test]
    fn concurrent_pulls_do_not_block_each_other_and_cancel_cleans_up() {
        let tmp = tempfile::tempdir().unwrap();
        let models_dir = tmp.path().join("models");

        // Mock Hugging Face HTTP server:
        // - `org/slow-model`: streams chunks slowly so we can cancel it mid-flight
        // - `org/fast-model`: responds immediately while `org/slow-model` is active
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        std::thread::spawn(move || {
            for stream in listener.incoming().flatten() {
                std::thread::spawn(move || {
                    let mut s = stream;
                    let mut req_buf = [0u8; 4096];
                    let Ok(n) = s.read(&mut req_buf) else { return };
                    let req = String::from_utf8_lossy(&req_buf[..n]);
                    let path = req
                        .lines()
                        .next()
                        .and_then(|l| l.split_whitespace().nth(1))
                        .unwrap_or("/");
                    if path.contains("org/slow-model/resolve/") {
                        let total = 64 * 1024;
                        let head = format!(
                            "HTTP/1.1 200 OK\r\nContent-Length: {total}\r\nConnection: close\r\n\r\n"
                        );
                        let _ = s.write_all(head.as_bytes());
                        let chunk = vec![b'A'; 4096];
                        for _ in 0..16 {
                            if s.write_all(&chunk).is_err() {
                                break;
                            }
                            let _ = s.flush();
                            std::thread::sleep(Duration::from_millis(60));
                        }
                    } else if path.contains("org/fast-model/resolve/") {
                        let payload = vec![b'B'; 8192];
                        let head = format!(
                            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                            payload.len()
                        );
                        let _ = s.write_all(head.as_bytes());
                        let _ = s.write_all(&payload);
                        let _ = s.flush();
                    } else {
                        let _ = s.write_all(b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n");
                    }
                });
            }
        });

        let mgr = PullManager::with_config(format!("http://127.0.0.1:{port}"), models_dir.clone());

        // Start slow repo first, then immediately start fast repo concurrently!
        let p_slow = mgr.start_pull("org/slow-model", Some("slow.gguf"), None).unwrap();
        assert_eq!(p_slow.repo, "org/slow-model");
        let p_fast = mgr.start_pull("org/fast-model", Some("fast.gguf"), None).unwrap();
        assert_eq!(p_fast.repo, "org/fast-model");

        // Fast repo MUST finish quickly without waiting for slow repo!
        let deadline = std::time::Instant::now() + Duration::from_secs(3);
        loop {
            let st = mgr.get("org/fast-model").unwrap();
            if st.status == "completed" {
                assert_eq!(st.downloaded_bytes, 8192);
                assert_eq!(st.total_bytes, 8192);
                assert_eq!(st.percent, 100.0);
                break;
            }
            assert!(std::time::Instant::now() < deadline, "fast pull blocked or failed: {st:?}");
            std::thread::sleep(Duration::from_millis(20));
        }

        // Slow repo is still running; cancel it cleanly.
        let cancelled = mgr.cancel("org/slow-model").unwrap();
        assert_eq!(cancelled.status, "cancelled");

        // Give worker thread a moment to drop its RAII guard and delete the `.part` file.
        let part_file = models_dir.join("org--slow-model").join("slow.gguf.part");
        let clean_deadline = std::time::Instant::now() + Duration::from_secs(2);
        while part_file.exists() && std::time::Instant::now() < clean_deadline {
            std::thread::sleep(Duration::from_millis(25));
        }
        assert!(!part_file.exists(), "RAII cleanup should remove .part file on cancel");
        assert!(!models_dir.join("org--slow-model").join("slow.gguf").exists());

        // Completed fast model is immediately discoverable in `~/.hanzo/models` with canonical repo.
        let found = discover_in_stores(&ModelStores {
            hanzo: models_dir,
            data_models: None,
            lmstudio: Vec::new(),
            ollama: PathBuf::new(),
            omlx: Vec::new(),
            hf_hub: PathBuf::new(),
        });
        let m = found.iter().find(|m| m.repo.as_deref() == Some("org/fast-model")).unwrap();
        assert_eq!(m.format, "gguf");
        assert_eq!(m.size_bytes, 8192);
    }

    #[test]
    fn resolves_zen7_canonical_aliases_and_mixed_2bit_quant() {
        let mk = |id: &str| LocalModel {
            id: id.into(),
            object: "model",
            created: 100,
            owned_by: "local".into(),
            title: derive_title(id),
            path: PathBuf::from(format!("/Users/a/.hanzo/models/{id}")),
            gguf_file: None,
            repo: None,
            format: "mlx",
            model_type: "vlm",
            architecture: Some("Qwen4MoeForConditionalGeneration".into()),
            quantization: Some("4bit".into()),
            size_bytes: 1024,
            source: "hanzo",
            runtime: "omlx",
            is_drafter: false,
            loaded: false,
        };
        let list = vec![
            mk("Zen7-35B-A3B-mlx-4bit-v6"),
            mk("Zen7-Coder-35B-A3B-mlx-4bit-exp"),
            mk("Zen7-Cyber-35B-A3B-mlx-4bit-exp"),
            mk("Zen7-Mini-35B-A3B-mlx-2bit-exp"),
        ];
        assert_eq!(find_in_list(&list, "zen7").unwrap().id, "Zen7-35B-A3B-mlx-4bit-v6");
        assert_eq!(find_in_list(&list, "zenlm/zen7").unwrap().id, "Zen7-35B-A3B-mlx-4bit-v6");
        assert_eq!(find_in_list(&list, "zenlm/zen7-35b-a3b-mlx-4bit").unwrap().id, "Zen7-35B-A3B-mlx-4bit-v6");
        assert_eq!(
            find_in_list(&list, "/Users/a/.hanzo/models/Zen7-35B-A3B-mlx-4bit-v6").unwrap().id,
            "Zen7-35B-A3B-mlx-4bit-v6"
        );
        assert_eq!(find_in_list(&list, "zen7-coder").unwrap().id, "Zen7-Coder-35B-A3B-mlx-4bit-exp");
        assert_eq!(find_in_list(&list, "zenlm/zen7-cyber").unwrap().id, "Zen7-Cyber-35B-A3B-mlx-4bit-exp");
        assert_eq!(find_in_list(&list, "zen7-mini").unwrap().id, "Zen7-Mini-35B-A3B-mlx-2bit-exp");

        let mixed_cfg = json!({
            "quantization": {
                "bits": 4,
                "group_size": 64,
                "mode": "affine",
                "model.layers.5.mlp.switch_mlp.gate_proj": { "bits": 2, "group_size": 64 }
            }
        });
        assert_eq!(
            infer_quantization("Zen7-Mini-35B-A3B-mlx-2bit-exp", Some(&mixed_cfg)).as_deref(),
            Some("2bit")
        );
    }

    #[test]
    fn select_repo_files_picks_zen7_q4_k_m_plus_ple_and_loop_weights() {
        let files = vec![
            ("README.md".into(), 3597),
            ("Zen7-35B-A3B-PLE-Q8_0.gguf".into(), 21_760_490_368),
            ("Zen7-35B-A3B-Q2_K.gguf".into(), 13_456_001_664),
            ("Zen7-35B-A3B-Q3_K_M.gguf".into(), 17_393_463_424),
            ("Zen7-35B-A3B-Q4_K_M.gguf".into(), 21_984_360_064),
            ("Zen7-35B-A3B-Q6_K.gguf".into(), 29_534_751_616),
            ("Zen7-35B-A3B-Q8_0.gguf".into(), 38_219_227_840),
            ("zen7_loop_weights.safetensors".into(), 24_549_787),
        ];
        let picked: Vec<String> = select_repo_files(files).into_iter().map(|(p, _)| p).collect();
        assert!(picked.contains(&"Zen7-35B-A3B-Q4_K_M.gguf".to_string()), "{picked:?}");
        assert!(picked.contains(&"Zen7-35B-A3B-PLE-Q8_0.gguf".to_string()), "{picked:?}");
        assert!(picked.contains(&"zen7_loop_weights.safetensors".to_string()), "{picked:?}");
        assert!(!picked.contains(&"Zen7-35B-A3B-Q2_K.gguf".to_string()), "{picked:?}");
        assert!(!picked.contains(&"Zen7-35B-A3B-Q8_0.gguf".to_string()), "{picked:?}");
    }

    #[test]
    fn catalog_discovery_reports_combined_ple_gguf_and_total_bytes() {
        let tmp = tempfile::tempdir().unwrap();
        let hanzo_dir = tmp.path().join("hanzo");
        let hf_dir = tmp.path().join("hf");
        let entry = catalog::find("zen7-mini").unwrap();
        let ple = entry.ple_file.unwrap();

        let repo_dir = hf_dir.join(format!("models--{}", entry.repo.replace('/', "--")));
        let snap = repo_dir.join("snapshots/rev1");
        fs::create_dir_all(&snap).unwrap();
        fs::create_dir_all(repo_dir.join("refs")).unwrap();
        fs::write(repo_dir.join("refs/main"), "rev1").unwrap();
        fs::File::create(snap.join(entry.file)).unwrap().set_len(entry.bytes).unwrap();
        fs::File::create(snap.join(ple)).unwrap().set_len(entry.ple_bytes).unwrap();

        let found = discover_in(&hanzo_dir, &hf_dir);
        assert_eq!(found.len(), 1, "expected deduplicated catalog entry: {found:?}");
        let m = &found[0];
        assert_eq!(m.id, "zen7-mini");
        assert_eq!(m.source, "catalog");
        assert_eq!(
            m.gguf_file.as_deref(),
            Some("Zen7-Mini-35B-A3B-PQ2_0.gguf;Zen7-Mini-35B-A3B-PLE-Q4_0.gguf")
        );
        assert_eq!(m.size_bytes, entry.total_bytes());
        assert_eq!(m.quantization.as_deref(), Some("PQ2_0"));
    }

    #[test]
    fn shared_ple_store_skipped_and_resident_weights_cap_mmapped_ple() {
        let tmp = tempfile::tempdir().unwrap();
        let hanzo_dir = tmp.path().join("hanzo");
        let hf_dir = tmp.path().join("hf");
        let ple_dir = hanzo_dir.join("ple");
        let mini_dir = hanzo_dir.join("zen7-mini-gguf");
        fs::create_dir_all(&ple_dir).unwrap();
        fs::create_dir_all(&mini_dir).unwrap();
        fs::create_dir_all(&hf_dir).unwrap();

        let ple_blob = ple_dir.join("ple-c7311d67.gguf");
        fs::File::create(&ple_blob)
            .unwrap()
            .set_len(21 * 1024 * 1024 * 1024)
            .unwrap();
        let main_gguf = mini_dir.join("Zen7-Mini-35B-A3B-MIXED-v2-v2e.gguf");
        fs::File::create(&main_gguf)
            .unwrap()
            .set_len(12 * 1024 * 1024 * 1024)
            .unwrap();
        #[cfg(unix)]
        std::os::unix::fs::symlink(
            "../ple/ple-c7311d67.gguf",
            mini_dir.join("Zen7-Mini-35B-A3B-PLE-Q8_0.gguf"),
        )
        .unwrap();
        #[cfg(not(unix))]
        fs::File::create(mini_dir.join("Zen7-Mini-35B-A3B-PLE-Q8_0.gguf"))
            .unwrap()
            .set_len(21 * 1024 * 1024 * 1024)
            .unwrap();
        fs::write(mini_dir.join("zen7_loop_weights.safetensors"), b"loop").unwrap();

        let found = discover_in(&hanzo_dir, &hf_dir);
        assert_eq!(found.len(), 1, "shared ple dir must not appear as a model: {found:?}");
        let m = &found[0];
        assert_eq!(m.id, "zen7-mini-gguf");
        assert_eq!(
            m.gguf_file.as_deref(),
            Some("Zen7-Mini-35B-A3B-MIXED-v2-v2e.gguf;Zen7-Mini-35B-A3B-PLE-Q8_0.gguf")
        );
        assert_eq!(m.size_bytes, (12 + 21) * 1024 * 1024 * 1024);
        assert_eq!(
            resident_weights_bytes(m),
            12 * 1024 * 1024 * 1024 + PLE_MMAP_RESIDENT_ESTIMATE_BYTES
        );
    }
}
