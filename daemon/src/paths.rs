// Copyright (C) 2026, Hanzo AI, Inc. All rights reserved.
// SPDX-License-Identifier: BSD-3-Clause-Eco

//! Where hanzod keeps things. Everything lives under one unified home
//! (`HANZO_HOME`, defaulting to `~/.hanzo`):
//! - `~/.hanzo/node/` — daemon state, `hanzod.json`, ZAP socket, checkpoints, logs, cache
//! - `~/.hanzo/auth/` — shared machine identity key (`source-key.ed25519`) and auth certs
//! - `~/.hanzo/bin/`, `~/.hanzo/apps/`, `~/.hanzo/license.json`
//!
//! Legacy paths (`~/.local/share/hanzo/`, `~/.config/hanzo/`) are migrated once,
//! atomically on read, with mode `0600` for keys and state, so existing linked
//! machines preserve their exact identity without re-linking.

use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

static MIGRATE_SEQ: AtomicU64 = AtomicU64::new(0);

fn resolve_hanzo_home(override_home: Option<&str>, user_home: Option<PathBuf>) -> PathBuf {
    if let Some(trimmed) = override_home.map(str::trim).filter(|s| !s.is_empty()) {
        return PathBuf::from(trimmed);
    }
    user_home
        .unwrap_or_else(|| PathBuf::from("."))
        .join(".hanzo")
}

/// The unified Hanzo home directory: `HANZO_HOME` when set and non-empty, else `~/.hanzo`.
pub fn hanzo_home() -> PathBuf {
    resolve_hanzo_home(
        std::env::var("HANZO_HOME").ok().as_deref(),
        dirs::home_dir(),
    )
}

fn is_custom_home() -> bool {
    std::env::var("HANZO_HOME")
        .ok()
        .is_some_and(|v| !v.trim().is_empty())
}

fn is_custom_data_dir() -> bool {
    std::env::var("HANZO_DATA_DIR")
        .ok()
        .is_some_and(|v| !v.trim().is_empty())
}

fn resolve_data(override_dir: Option<&str>, home: &Path) -> PathBuf {
    if let Some(trimmed) = override_dir.map(str::trim).filter(|s| !s.is_empty()) {
        return PathBuf::from(trimmed);
    }
    home.join("node")
}

/// Unified daemon state directory: `HANZO_DATA_DIR` when explicitly set (e.g.
/// isolated standalone workers), else `~/.hanzo/node` (`$HANZO_HOME/node`).
pub fn data() -> PathBuf {
    resolve_data(
        std::env::var("HANZO_DATA_DIR").ok().as_deref(),
        &hanzo_home(),
    )
}

/// Canonical `hanzod` node state directory (`~/.hanzo/node`).
#[allow(dead_code)]
pub fn node_dir() -> PathBuf {
    hanzo_home().join("node")
}

/// Shared auth, machine identity keys, and certificates (`~/.hanzo/auth`).
pub fn auth_dir() -> PathBuf {
    hanzo_home().join("auth")
}

/// Unified cache directory (`~/.hanzo/node/cache`).
#[allow(dead_code)]
pub fn cache_dir() -> PathBuf {
    data().join("cache")
}

/// Unified logs directory (`~/.hanzo/node/logs`).
#[allow(dead_code)]
pub fn logs_dir() -> PathBuf {
    data().join("logs")
}

/// Unified checkpoints directory (`~/.hanzo/node/checkpoints`).
pub fn checkpoints_dir() -> PathBuf {
    data().join("checkpoints")
}

/// The one local ZAP socket (mode 0600).
pub fn socket() -> PathBuf {
    data().join("hanzod.zap.sock")
}

/// Where the cloud host's ZAP socket is.
pub fn cloud_socket() -> PathBuf {
    data().join("host").join("host.zap.sock")
}

/// `~/.hanzo/bin`: the one binary of each program on the machine.
pub fn bin() -> PathBuf {
    hanzo_home().join("bin")
}

/// Local app bundles directory (`HANZO_APPS_DIR`, defaulting to `~/.hanzo/apps`).
pub fn apps() -> PathBuf {
    if let Ok(override_dir) = std::env::var("HANZO_APPS_DIR") {
        let trimmed = override_dir.trim();
        if !trimmed.is_empty() {
            return PathBuf::from(trimmed);
        }
    }
    hanzo_home().join("apps")
}

/// Cached Hanzo license path (`HANZO_LICENSE_PATH`, defaulting to `~/.hanzo/license.json`).
pub fn license() -> PathBuf {
    if let Ok(override_path) = std::env::var("HANZO_LICENSE_PATH") {
        let trimmed = override_path.trim();
        if !trimmed.is_empty() {
            return PathBuf::from(trimmed);
        }
    }
    hanzo_home().join("license.json")
}

fn resolve_share_policy(override_path: Option<&str>, home: &Path) -> PathBuf {
    if let Some(trimmed) = override_path.map(str::trim).filter(|s| !s.is_empty()) {
        return PathBuf::from(trimmed);
    }
    home.join("hanzod-share-policy.json")
}

/// `~/.hanzo/hanzod-share-policy.json`: opt-in research/compute sharing policy (mode 0600).
pub fn share_policy() -> PathBuf {
    resolve_share_policy(
        std::env::var("HANZO_SHARE_POLICY_PATH").ok().as_deref(),
        &hanzo_home(),
    )
}

fn legacy_data_dirs() -> Vec<PathBuf> {
    let mut out = Vec::new();
    if let Some(d) = dirs::data_local_dir() {
        out.push(d.join("hanzo"));
    }
    if let Some(h) = dirs::home_dir() {
        let xdg = h.join(".local").join("share").join("hanzo");
        if !out.contains(&xdg) {
            out.push(xdg);
        }
    }
    out
}

fn legacy_config_dirs() -> Vec<PathBuf> {
    let mut out = Vec::new();
    if let Some(d) = dirs::config_dir() {
        out.push(d.join("hanzo"));
    }
    if let Some(h) = dirs::home_dir() {
        let xdg = h.join(".config").join("hanzo");
        if !out.contains(&xdg) {
            out.push(xdg);
        }
    }
    out
}

/// Safe, atomic one-time migration on read.
///
/// If `dest` does not exist yet and one of `legacy_sources` is a regular file,
/// copies its bytes into a unique sibling temporary file (mode `0600` when
/// `private` is true, else `0644`), fsyncs it, and installs it into `dest`
/// without overwriting any file created concurrently. Returns `Ok(true)` when
/// migrated, `Ok(false)` when `dest` already exists or no legacy file was found.
pub fn migrate_file_once(
    dest: &Path,
    legacy_sources: &[PathBuf],
    private: bool,
) -> std::io::Result<bool> {
    if dest.exists() {
        return Ok(false);
    }
    let Some(src) = legacy_sources.iter().find(|p| *p != dest && p.is_file()) else {
        return Ok(false);
    };
    let bytes = std::fs::read(src)?;
    if let Some(parent) = dest.parent() {
        let created = !parent.exists();
        std::fs::create_dir_all(parent)?;
        #[cfg(unix)]
        if created && private {
            use std::os::unix::fs::PermissionsExt;
            let _ = std::fs::set_permissions(parent, std::fs::Permissions::from_mode(0o700));
        }
    }
    let seq = MIGRATE_SEQ.fetch_add(1, Ordering::Relaxed);
    let tmp = dest.with_file_name(format!(
        ".{}.migrate.{}.{}.tmp",
        dest.file_name().and_then(|s| s.to_str()).unwrap_or("file"),
        std::process::id(),
        seq
    ));
    let mode = if private { 0o600 } else { 0o644 };
    let write_res = (|| -> std::io::Result<()> {
        let mut opts = std::fs::OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(mode);
        }
        let mut f = opts.open(&tmp)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            f.set_permissions(std::fs::Permissions::from_mode(mode))?;
        }
        f.write_all(&bytes)?;
        f.sync_all()?;
        Ok(())
    })();
    if let Err(e) = write_res {
        let _ = std::fs::remove_file(&tmp);
        return Err(e);
    }

    let installed = match std::fs::hard_link(&tmp, dest) {
        Ok(()) => {
            let _ = std::fs::remove_file(&tmp);
            true
        }
        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
            let _ = std::fs::remove_file(&tmp);
            false
        }
        Err(_) => {
            if dest.exists() {
                let _ = std::fs::remove_file(&tmp);
                false
            } else if let Err(e) = std::fs::rename(&tmp, dest) {
                let _ = std::fs::remove_file(&tmp);
                return Err(e);
            } else {
                true
            }
        }
    };
    if installed {
        tracing::info!(
            src = %src.display(),
            dest = %dest.display(),
            "migrated legacy hanzod file"
        );
    }
    Ok(installed)
}

/// Resolve a file under `~/.hanzo/node/<name>`, migrating once from legacy
/// `~/.local/share/hanzo/<name>` or `~/.config/hanzo/<name>` when absent.
pub fn node_file(name: &str) -> PathBuf {
    let dest = data().join(name);
    if !is_custom_data_dir() && !is_custom_home() && !dest.exists() {
        let mut sources = Vec::new();
        for dir in legacy_data_dirs() {
            sources.push(dir.join(name));
        }
        for dir in legacy_config_dirs() {
            sources.push(dir.join(name));
        }
        let _ = migrate_file_once(&dest, &sources, true);
    }
    dest
}

/// Resolve a shared auth/key file under `~/.hanzo/auth/<name>`, migrating once
/// from legacy `~/.config/hanzo/<name>` (preferred) or `~/.local/share/hanzo/<name>`
/// when absent.
pub fn auth_file(name: &str) -> PathBuf {
    let dest = auth_dir().join(name);
    if !is_custom_home() && !dest.exists() {
        let mut sources = Vec::new();
        for dir in legacy_config_dirs() {
            sources.push(dir.join(name));
        }
        for dir in legacy_data_dirs() {
            sources.push(dir.join(name));
        }
        let _ = migrate_file_once(&dest, &sources, true);
    }
    dest
}

/// `~/.hanzo/node/hanzod.json` (with one-time migration from legacy XDG paths).
pub fn config_file() -> PathBuf {
    node_file("hanzod.json")
}

/// `~/.hanzo/auth/source-key.ed25519` (with one-time migration from legacy XDG paths).
pub fn machine_key_file() -> PathBuf {
    auth_file("source-key.ed25519")
}

/// Loopback HTTP view of the same routes, for callers that cannot speak ZAP.
pub const HTTP_ADDR: &str = "127.0.0.1:3690";

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hanzo_home_defaults_to_dot_hanzo_and_respects_override() {
        let user_home = PathBuf::from("/home/alice");
        assert_eq!(
            resolve_hanzo_home(None, Some(user_home.clone())),
            PathBuf::from("/home/alice/.hanzo")
        );
        assert_eq!(
            resolve_hanzo_home(Some("   "), Some(user_home.clone())),
            PathBuf::from("/home/alice/.hanzo")
        );
        assert_eq!(
            resolve_hanzo_home(Some(" /data/hanzo-home "), Some(user_home)),
            PathBuf::from("/data/hanzo-home")
        );
    }

    #[test]
    fn resolves_default_and_override_paths() {
        let home = PathBuf::from("/home/alice/.hanzo");
        assert_eq!(
            resolve_data(Some("  /tmp/hanzo-test-data  "), &home),
            PathBuf::from("/tmp/hanzo-test-data")
        );
        assert_eq!(
            resolve_data(Some("   "), &home),
            PathBuf::from("/home/alice/.hanzo/node")
        );
        assert_eq!(
            resolve_data(None, &home),
            PathBuf::from("/home/alice/.hanzo/node")
        );

        assert_eq!(
            resolve_share_policy(Some(" /tmp/custom-share-policy.json "), &home),
            PathBuf::from("/tmp/custom-share-policy.json")
        );
        let default_policy = resolve_share_policy(Some(""), &home);
        assert_eq!(
            default_policy,
            PathBuf::from("/home/alice/.hanzo/hanzod-share-policy.json")
        );
        assert_eq!(default_policy, resolve_share_policy(None, &home));

        let d = data();
        assert_eq!(socket(), d.join("hanzod.zap.sock"));
        assert_eq!(cloud_socket(), d.join("host").join("host.zap.sock"));
        assert_eq!(cache_dir(), d.join("cache"));
        assert_eq!(logs_dir(), d.join("logs"));
        assert_eq!(checkpoints_dir(), d.join("checkpoints"));
        assert_eq!(node_dir(), hanzo_home().join("node"));
        assert_eq!(auth_dir(), hanzo_home().join("auth"));
        assert_eq!(bin(), hanzo_home().join("bin"));
        assert!(!share_policy().as_os_str().is_empty());
        assert_eq!(HTTP_ADDR, "127.0.0.1:3690");
    }

    #[test]
    fn one_time_migration_preserves_key_and_config_at_0600() {
        let root = tempfile::tempdir().unwrap();
        let legacy_data = root.path().join("local_share_hanzo");
        let legacy_cfg = root.path().join("config_hanzo");
        let unified_home = root.path().join("dot_hanzo");
        std::fs::create_dir_all(&legacy_data).unwrap();
        std::fs::create_dir_all(&legacy_cfg).unwrap();

        // Populate legacy ~/.local/share/hanzo/hanzod.json and ~/.config/hanzo/source-key.ed25519
        // plus an older key in ~/.local/share/hanzo/source-key.ed25519 to verify config precedence.
        let cfg_bytes = br#"{"device":{"id":"dev_0123456789abcdef0123456789abcdef","key":"abc"}}"#;
        let active_key_bytes = b"pkcs8-active-config-ed25519-key";
        let stale_key_bytes = b"pkcs8-stale-data-ed25519-key";
        std::fs::write(legacy_data.join("hanzod.json"), cfg_bytes).unwrap();
        std::fs::write(legacy_cfg.join("source-key.ed25519"), active_key_bytes).unwrap();
        std::fs::write(legacy_data.join("source-key.ed25519"), stale_key_bytes).unwrap();

        // 1. Migrate hanzod.json -> ~/.hanzo/node/hanzod.json
        let new_cfg = unified_home.join("node").join("hanzod.json");
        let migrated_cfg = migrate_file_once(
            &new_cfg,
            &[
                legacy_data.join("hanzod.json"),
                legacy_cfg.join("hanzod.json"),
            ],
            true,
        )
        .unwrap();
        assert!(migrated_cfg);
        assert_eq!(std::fs::read(&new_cfg).unwrap(), cfg_bytes);

        // 2. Migrate source-key.ed25519 -> ~/.hanzo/auth/source-key.ed25519 (config preferred)
        let new_key = unified_home.join("auth").join("source-key.ed25519");
        let migrated_key = migrate_file_once(
            &new_key,
            &[
                legacy_cfg.join("source-key.ed25519"),
                legacy_data.join("source-key.ed25519"),
            ],
            true,
        )
        .unwrap();
        assert!(migrated_key);
        assert_eq!(std::fs::read(&new_key).unwrap(), active_key_bytes);

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let cfg_mode = std::fs::metadata(&new_cfg).unwrap().permissions().mode() & 0o777;
            let key_mode = std::fs::metadata(&new_key).unwrap().permissions().mode() & 0o777;
            assert_eq!(cfg_mode, 0o600, "hanzod.json must be 0600");
            assert_eq!(key_mode, 0o600, "source-key.ed25519 must be 0600");
        }

        // 3. Re-running migration never overwrites an existing unified file.
        std::fs::write(&new_cfg, b"{\"updated\":true}").unwrap();
        let migrated_again =
            migrate_file_once(&new_cfg, &[legacy_data.join("hanzod.json")], true).unwrap();
        assert!(!migrated_again);
        assert_eq!(std::fs::read(&new_cfg).unwrap(), b"{\"updated\":true}");

        // 4. Legacy source files remain intact (non-destructive migration) and no temp files linger.
        assert!(legacy_data.join("hanzod.json").is_file());
        assert!(legacy_cfg.join("source-key.ed25519").is_file());
        let leftovers: Vec<_> = std::fs::read_dir(unified_home.join("node"))
            .unwrap()
            .flatten()
            .filter(|e| e.file_name().to_string_lossy().contains(".migrate."))
            .collect();
        assert!(
            leftovers.is_empty(),
            "no temp files left behind: {leftovers:?}"
        );
    }
}
