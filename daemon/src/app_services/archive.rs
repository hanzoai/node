// Copyright (C) 2026, Hanzo AI, Inc. All rights reserved.
// SPDX-License-Identifier: BSD-3-Clause-Eco

//! Safe static asset serving for extracted directory bundles and single-file `.zip`
//! web bundles (served directly from the zip archive without extraction).

use crate::zap::Response;
use std::fs::File;
use std::io::Read;
use std::path::{Component, Path, PathBuf};

/// Strict framing Content-Security-Policy for locally served app surfaces.
pub const FRAME_ANCESTORS_CSP: &str = "frame-ancestors 'self' https://hanzo.ai https://hanzo.app https://hanzo.team http://localhost:* http://127.0.0.1:* tauri://localhost http://tauri.localhost";

/// Maximum single static asset size (32 MiB, matching HTTP `MAX_BODY`).
const MAX_ASSET_BYTES: usize = 32 << 20;

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum BundleSource {
    Directory(PathBuf),
    Zip(PathBuf),
}

impl BundleSource {
    pub fn format_label(&self) -> &'static str {
        match self {
            BundleSource::Directory(_) => "dir",
            BundleSource::Zip(_) => "zip",
        }
    }
}

/// Validate an app bundle identifier (ASCII alphanumeric, `-`, `_`, max 64 chars).
pub fn is_valid_app_id(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= 64
        && id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

/// Strictly validate and normalize an incoming relative asset path.
///
/// Rejects null bytes, backslashes, `..` traversal segments, and percent-encoded
/// traversal (`%2e%2e`, `%2f..`, `%5c`, `%00`, double-encoded variants).
pub fn sanitize_asset_path(raw: &str) -> Result<String, &'static str> {
    if contains_forbidden_raw(raw) {
        return Err("path traversal or invalid character rejected");
    }
    let decoded = percent_decode(raw).ok_or("invalid percent encoding")?;
    if contains_forbidden_raw(&decoded) {
        return Err("encoded path traversal or invalid character rejected");
    }
    // Also reject double-encoded traversal (e.g. `%252e%252e`).
    if let Some(double_decoded) = percent_decode(&decoded) {
        if double_decoded != decoded && contains_forbidden_raw(&double_decoded) {
            return Err("double-encoded path traversal rejected");
        }
    }

    let mut clean_segments = Vec::new();
    for seg in decoded.split('/') {
        if seg.is_empty() {
            continue;
        }
        if seg == "." || seg == ".." || seg.contains('\0') || seg.contains('\\') || seg.contains(':') {
            return Err("path traversal segment rejected");
        }
        clean_segments.push(seg);
    }
    if clean_segments.is_empty() {
        Ok("index.html".to_string())
    } else {
        Ok(clean_segments.join("/"))
    }
}

fn contains_forbidden_raw(s: &str) -> bool {
    if s.bytes().any(|b| b == 0 || b == b'\\' || b.is_ascii_control()) {
        return true;
    }
    let low = s.to_ascii_lowercase();
    low.contains("%00")
        || low.contains("%5c")
        || low.contains("%2e%2e")
        || low.contains("..%2f")
        || low.contains("%2f..")
        || low.contains(".%2e")
        || low.contains("%2e.")
}

fn percent_decode(input: &str) -> Option<String> {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' {
            if i + 2 >= bytes.len() {
                return None;
            }
            let hi = hex_val(bytes[i + 1])?;
            let lo = hex_val(bytes[i + 2])?;
            out.push((hi << 4) | lo);
            i += 3;
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    String::from_utf8(out).ok()
}

fn hex_val(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

fn is_extensionless_route(rel_path: &str) -> bool {
    let last = rel_path.rsplit('/').next().unwrap_or(rel_path);
    !last.contains('.')
}

/// Map a file path to a standard MIME Content-Type.
pub fn mime_type_for(path: &str) -> &'static str {
    let ext = path
        .rsplit('.')
        .next()
        .map(str::to_ascii_lowercase)
        .unwrap_or_default();
    match ext.as_str() {
        "html" | "htm" => "text/html; charset=utf-8",
        "js" | "mjs" | "cjs" => "application/javascript; charset=utf-8",
        "css" => "text/css; charset=utf-8",
        "json" | "map" => "application/json; charset=utf-8",
        "svg" => "image/svg+xml",
        "png" => "image/png",
        "jpg" | "jpeg" => "image/jpeg",
        "gif" => "image/gif",
        "webp" => "image/webp",
        "ico" => "image/x-icon",
        "wasm" => "application/wasm",
        "woff" => "font/woff",
        "woff2" => "font/woff2",
        "ttf" => "font/ttf",
        "otf" => "font/otf",
        "txt" | "md" => "text/plain; charset=utf-8",
        "xml" => "application/xml; charset=utf-8",
        "pdf" => "application/pdf",
        "mp4" => "video/mp4",
        "webm" => "video/webm",
        "mp3" => "audio/mpeg",
        _ => "application/octet-stream",
    }
}

/// Read an optional file (such as `manifest.json`) from a bundle without extraction.
pub fn read_bundle_file(source: &BundleSource, app_id: &str, rel_path: &str) -> Option<Vec<u8>> {
    match source {
        BundleSource::Directory(dir) => read_dir_file_strict(dir, rel_path).ok().flatten(),
        BundleSource::Zip(zip_path) => read_zip_entry(zip_path, app_id, rel_path).ok().flatten(),
    }
}

/// Serve a static asset (with SPA fallback to `index.html` for extensionless routes)
/// and attach strict security & framing headers.
pub fn serve_asset(source: &BundleSource, app_id: &str, raw_rel_path: &str, head_only: bool) -> Response {
    let rel_path = match sanitize_asset_path(raw_rel_path) {
        Ok(p) => p,
        Err(why) => return Response::error(400, why),
    };

    let resolved = match source {
        BundleSource::Directory(dir) => load_from_dir(dir, &rel_path),
        BundleSource::Zip(zip_path) => load_from_zip(zip_path, app_id, &rel_path),
    };

    match resolved {
        Ok(Some((served_path, bytes))) => {
            let ct = mime_type_for(&served_path);
            let cache = if served_path == "index.html" {
                "no-cache"
            } else {
                "public, max-age=3600"
            };
            Response {
                status: 200,
                headers: vec![
                    ("Content-Type".into(), ct.into()),
                    ("Content-Security-Policy".into(), FRAME_ANCESTORS_CSP.into()),
                    ("X-Content-Type-Options".into(), "nosniff".into()),
                    ("Cache-Control".into(), cache.into()),
                ],
                body: if head_only { Vec::new() } else { bytes },
            }
        }
        Ok(None) => Response::error(404, "asset not found"),
        Err(AssetError::Forbidden(why)) => Response::error(403, why),
        Err(AssetError::TooLarge) => Response::error(413, "asset exceeds size limit"),
        Err(AssetError::Io(why)) => Response::error(500, &why),
    }
}

enum AssetError {
    Forbidden(&'static str),
    TooLarge,
    Io(String),
}

fn load_from_dir(root: &Path, rel_path: &str) -> Result<Option<(String, Vec<u8>)>, AssetError> {
    if let Some(bytes) = read_dir_file_strict(root, rel_path)? {
        return Ok(Some((rel_path.to_string(), bytes)));
    }
    if rel_path != "index.html" && is_extensionless_route(rel_path) {
        if let Some(bytes) = read_dir_file_strict(root, "index.html")? {
            return Ok(Some(("index.html".to_string(), bytes)));
        }
    }
    Ok(None)
}

/// Strictly read `rel_path` under `root`, rejecting escaping symlinks and non-files.
fn read_dir_file_strict(root: &Path, rel_path: &str) -> Result<Option<Vec<u8>>, AssetError> {
    let canonical_root = std::fs::canonicalize(root)
        .map_err(|e| AssetError::Io(format!("canonicalize bundle root: {e}")))?;

    let mut joined = root.to_path_buf();
    for comp in Path::new(rel_path).components() {
        match comp {
            Component::Normal(c) => joined.push(c),
            _ => return Err(AssetError::Forbidden("invalid path component")),
        }
    }

    // Check symlink metadata first so a broken or escaping symlink is explicitly forbidden.
    let meta = match std::fs::symlink_metadata(&joined) {
        Ok(m) => m,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(AssetError::Io(e.to_string())),
    };

    let canonical_target = match std::fs::canonicalize(&joined) {
        Ok(p) => p,
        Err(_) if meta.file_type().is_symlink() => {
            return Err(AssetError::Forbidden("escaping or dangling symlink rejected"));
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(AssetError::Io(e.to_string())),
    };

    if !canonical_target.starts_with(&canonical_root) {
        return Err(AssetError::Forbidden("symlink escapes app bundle root"));
    }
    let target_meta = std::fs::metadata(&canonical_target).map_err(|e| AssetError::Io(e.to_string()))?;
    if !target_meta.is_file() {
        return Ok(None);
    }
    if target_meta.len() as usize > MAX_ASSET_BYTES {
        return Err(AssetError::TooLarge);
    }
    let bytes = std::fs::read(&canonical_target).map_err(|e| AssetError::Io(e.to_string()))?;
    Ok(Some(bytes))
}

fn load_from_zip(zip_path: &Path, app_id: &str, rel_path: &str) -> Result<Option<(String, Vec<u8>)>, AssetError> {
    if let Some(bytes) = read_zip_entry(zip_path, app_id, rel_path)? {
        return Ok(Some((rel_path.to_string(), bytes)));
    }
    if rel_path != "index.html" && is_extensionless_route(rel_path) {
        if let Some(bytes) = read_zip_entry(zip_path, app_id, "index.html")? {
            return Ok(Some(("index.html".to_string(), bytes)));
        }
    }
    Ok(None)
}

/// Read an entry directly from a `.zip` archive without extracting anything to disk.
fn read_zip_entry(zip_path: &Path, app_id: &str, rel_path: &str) -> Result<Option<Vec<u8>>, AssetError> {
    let file = File::open(zip_path).map_err(|e| AssetError::Io(format!("open zip: {e}")))?;
    let mut archive = zip::ZipArchive::new(file).map_err(|e| AssetError::Io(format!("invalid zip: {e}")))?;

    let prefixed = format!("{app_id}/{rel_path}");
    let candidates = [rel_path, prefixed.as_str()];

    for candidate in candidates {
        let entry = match archive.by_name(candidate) {
            Ok(f) => f,
            Err(zip::result::ZipError::FileNotFound) => continue,
            Err(e) => return Err(AssetError::Io(format!("zip entry error: {e}"))),
        };
        // Zip-slip guard via zip crate's enclosed_name check.
        if entry.enclosed_name().is_none() || entry.is_dir() {
            return Err(AssetError::Forbidden("unsafe zip archive entry rejected"));
        }
        if entry.size() as usize > MAX_ASSET_BYTES {
            return Err(AssetError::TooLarge);
        }
        let mut buf = Vec::with_capacity(entry.size().min(1 << 20) as usize);
        let mut limited = entry.take((MAX_ASSET_BYTES + 1) as u64);
        limited
            .read_to_end(&mut buf)
            .map_err(|e| AssetError::Io(format!("read zip entry: {e}")))?;
        if buf.len() > MAX_ASSET_BYTES {
            return Err(AssetError::TooLarge);
        }
        return Ok(Some(buf));
    }

    Ok(None)
}

/// Check whether a `.zip` archive contains `index.html` (or `<app_id>/index.html`).
pub fn zip_has_index(zip_path: &Path, app_id: &str) -> bool {
    let Ok(file) = File::open(zip_path) else {
        return false;
    };
    let Ok(mut archive) = zip::ZipArchive::new(file) else {
        return false;
    };
    let prefixed = format!("{app_id}/index.html");
    archive.by_name("index.html").is_ok() || archive.by_name(&prefixed).is_ok()
}
