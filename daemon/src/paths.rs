//! Where hanzod keeps things. One directory, `<data_local_dir>/hanzo`, which is
//! also where the CLI keeps its credential vault and the cloud host's state.

use std::path::PathBuf;

fn resolve_data(override_dir: Option<&str>) -> PathBuf {
    if let Some(trimmed) = override_dir.map(str::trim).filter(|s| !s.is_empty()) {
        return PathBuf::from(trimmed);
    }
    dirs::data_local_dir().unwrap_or_else(|| PathBuf::from(".")).join("hanzo")
}

pub fn data() -> PathBuf {
    resolve_data(std::env::var("HANZO_DATA_DIR").ok().as_deref())
}

/// The one local ZAP socket (mode 0600).
pub fn socket() -> PathBuf {
    data().join("hanzod.zap.sock")
}

/// Where the cloud host's ZAP socket is (the CLI's historical location).
pub fn cloud_socket() -> PathBuf {
    data().join("host").join("host.zap.sock")
}

/// `~/.hanzo/bin`: the one binary of each program on the machine.
pub fn bin() -> PathBuf {
    dirs::home_dir().unwrap_or_default().join(".hanzo").join("bin")
}

/// Local app bundles directory (`HANZO_APPS_DIR`, defaulting to `~/.hanzo/apps`).
pub fn apps() -> PathBuf {
    if let Ok(override_dir) = std::env::var("HANZO_APPS_DIR") {
        let trimmed = override_dir.trim();
        if !trimmed.is_empty() {
            return PathBuf::from(trimmed);
        }
    }
    dirs::home_dir().unwrap_or_default().join(".hanzo").join("apps")
}

/// Cached Hanzo license path (`HANZO_LICENSE_PATH`, defaulting to `~/.hanzo/license.json`).
pub fn license() -> PathBuf {
    if let Ok(override_path) = std::env::var("HANZO_LICENSE_PATH") {
        let trimmed = override_path.trim();
        if !trimmed.is_empty() {
            return PathBuf::from(trimmed);
        }
    }
    dirs::home_dir().unwrap_or_default().join(".hanzo").join("license.json")
}

fn resolve_share_policy(override_path: Option<&str>) -> PathBuf {
    if let Some(trimmed) = override_path.map(str::trim).filter(|s| !s.is_empty()) {
        return PathBuf::from(trimmed);
    }
    dirs::home_dir()
        .unwrap_or_else(|| PathBuf::from("."))
        .join(".hanzo")
        .join("hanzod-share-policy.json")
}

/// `~/.hanzo/hanzod-share-policy.json`: opt-in research/compute sharing policy (mode 0600).
pub fn share_policy() -> PathBuf {
    resolve_share_policy(std::env::var("HANZO_SHARE_POLICY_PATH").ok().as_deref())
}

/// Loopback HTTP view of the same routes, for callers that cannot speak ZAP.
pub const HTTP_ADDR: &str = "127.0.0.1:3690";

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn resolves_default_and_override_paths() {
        assert_eq!(resolve_data(Some("  /tmp/hanzo-test-data  ")), PathBuf::from("/tmp/hanzo-test-data"));
        assert!(resolve_data(Some("   ")).ends_with("hanzo"));
        assert!(resolve_data(None).ends_with("hanzo"));

        assert_eq!(
            resolve_share_policy(Some(" /tmp/custom-share-policy.json ")),
            PathBuf::from("/tmp/custom-share-policy.json")
        );
        let default_policy = resolve_share_policy(Some(""));
        assert!(default_policy.ends_with(PathBuf::from(".hanzo").join("hanzod-share-policy.json")));
        assert_eq!(default_policy, resolve_share_policy(None));

        let d = data();
        assert_eq!(socket(), d.join("hanzod.zap.sock"));
        assert_eq!(cloud_socket(), d.join("host").join("host.zap.sock"));
        assert!(bin().ends_with(PathBuf::from(".hanzo").join("bin")));
        assert!(!share_policy().as_os_str().is_empty());
        assert_eq!(HTTP_ADDR, "127.0.0.1:3690");
    }
}
