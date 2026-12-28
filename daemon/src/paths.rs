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

fn resolve_contribute_file(override_path: Option<&str>, filename: &str) -> PathBuf {
    if let Some(trimmed) = override_path.map(str::trim).filter(|s| !s.is_empty()) {
        return PathBuf::from(trimmed);
    }
    dirs::home_dir()
        .unwrap_or_else(|| PathBuf::from("."))
        .join(".hanzo")
        .join("contribute")
        .join(filename)
}

/// `~/.hanzo/contribute/policy.json`: opt-in Zen 8 Open Network contribution policy.
pub fn contribute_policy() -> PathBuf {
    resolve_contribute_file(
        std::env::var("HANZO_CONTRIBUTE_POLICY_PATH").ok().as_deref(),
        "policy.json",
    )
}

/// `~/.hanzo/contribute/node.ed25519`: persistent 32-byte seed for the FIPS 204 ML-DSA-65 community node signing key (mode 0600).
pub fn contribute_key() -> PathBuf {
    resolve_contribute_file(
        std::env::var("HANZO_CONTRIBUTE_KEY_PATH").ok().as_deref(),
        "node.ed25519",
    )
}

/// `~/.hanzo/contribute/settlement_outbox.json`: durable idempotent on-chain settlement outbox (mode 0600).
pub fn contribute_settlement_state() -> PathBuf {
    resolve_contribute_file(
        std::env::var("HANZO_CONTRIBUTE_SETTLEMENT_STATE_PATH")
            .ok()
            .as_deref(),
        "settlement_outbox.json",
    )
}

/// `~/.hanzo/contribute/receipt_outbox.log`: durable torn-tail safe append-only binary receipt outbox (mode 0600).
#[allow(dead_code)]
pub fn contribute_receipt_outbox() -> PathBuf {
    resolve_contribute_file(
        std::env::var("HANZO_CONTRIBUTE_RECEIPT_OUTBOX_PATH")
            .ok()
            .as_deref(),
        "receipt_outbox.log",
    )
}

/// Loopback HTTP view of the same routes, for callers that cannot speak ZAP.
pub const HTTP_ADDR: &str = "127.0.0.1:3690";

/// Resolve the daemon's HTTP bind address, supporting multi-node port overrides
/// (`HANZOD_HTTP_ADDR` / `NODE_HTTP_ADDR`, `HANZOD_PORT` / `NODE_PORT`, or `http_addr` in config).
pub fn resolve_http_addr_from(
    env_addr: Option<&str>,
    env_port: Option<&str>,
    cfg_addr: Option<&str>,
) -> String {
    if let Some(addr) = env_addr.map(str::trim).filter(|s| !s.is_empty()) {
        return addr.to_string();
    }
    if let Some(port) = env_port
        .map(str::trim)
        .and_then(|s| s.parse::<u16>().ok())
        .filter(|p| *p > 0)
    {
        return format!("127.0.0.1:{port}");
    }
    if let Some(addr) = cfg_addr.map(str::trim).filter(|s| !s.is_empty()) {
        return addr.to_string();
    }
    HTTP_ADDR.to_string()
}

pub fn resolve_http_addr(cfg: &serde_json::Value) -> String {
    let env_addr = std::env::var("HANZOD_HTTP_ADDR")
        .ok()
        .or_else(|| std::env::var("NODE_HTTP_ADDR").ok());
    let env_port = std::env::var("HANZOD_PORT")
        .ok()
        .or_else(|| std::env::var("NODE_PORT").ok());
    let cfg_addr = cfg.get("http_addr").and_then(|v| v.as_str());
    resolve_http_addr_from(env_addr.as_deref(), env_port.as_deref(), cfg_addr)
}

/// The data directory of one test. The variable belongs to the whole process, so
/// a test that points it at its own folder holds it alone until this is dropped.
#[cfg(test)]
pub(crate) struct TestData {
    prev: Option<std::ffi::OsString>,
    _alone: std::sync::MutexGuard<'static, ()>,
}

#[cfg(test)]
impl TestData {
    pub(crate) fn at(dir: &std::path::Path) -> Self {
        static ALONE: std::sync::Mutex<()> = std::sync::Mutex::new(());
        let alone = ALONE.lock().unwrap_or_else(|e| e.into_inner());
        let prev = std::env::var_os("HANZO_DATA_DIR");
        std::env::set_var("HANZO_DATA_DIR", dir);
        Self {
            prev,
            _alone: alone,
        }
    }
}

#[cfg(test)]
impl Drop for TestData {
    fn drop(&mut self) {
        match &self.prev {
            Some(v) => std::env::set_var("HANZO_DATA_DIR", v),
            None => std::env::remove_var("HANZO_DATA_DIR"),
        }
    }
}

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
        assert_eq!(
            resolve_contribute_file(Some(" /tmp/policy.json "), "policy.json"),
            PathBuf::from("/tmp/policy.json")
        );
        assert!(contribute_policy().ends_with(
            PathBuf::from(".hanzo")
                .join("contribute")
                .join("policy.json")
        ));
        assert!(contribute_key().ends_with(
            PathBuf::from(".hanzo")
                .join("contribute")
                .join("node.ed25519")
        ));
        assert_eq!(HTTP_ADDR, "127.0.0.1:3690");
        assert_eq!(resolve_http_addr_from(None, None, None), "127.0.0.1:3690");
        assert_eq!(
            resolve_http_addr_from(None, Some("3691"), Some("127.0.0.1:3699")),
            "127.0.0.1:3691"
        );
        assert_eq!(
            resolve_http_addr_from(Some("127.0.0.1:3692"), Some("3691"), None),
            "127.0.0.1:3692"
        );
        assert_eq!(
            resolve_http_addr_from(None, None, Some("127.0.0.1:3695")),
            "127.0.0.1:3695"
        );
    }
}
