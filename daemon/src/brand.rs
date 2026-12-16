// Copyright (C) 2026, Hanzo AI, Inc. All rights reserved.
// SPDX-License-Identifier: BSD-3-Clause-Eco

//! Runtime brand detection so the single unified node binary can run branded as
//! either `hanzod` (Hanzo) or `zood` (Zoo) depending on `HANZO_BRAND` or
//! `argv[0]` basename.

use std::path::Path;

/// Active daemon brand.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Brand {
    Hanzo,
    Zoo,
}

impl Brand {
    /// Detect the active brand for this process.
    ///
    /// Precedence:
    /// 1. `HANZO_BRAND` environment variable (`zoo`/`zood` vs `hanzo`/`hanzod`).
    /// 2. `argv[0]` basename (`zood` -> `Zoo`, everything else -> `Hanzo`).
    pub fn current() -> Self {
        let env_brand = std::env::var("HANZO_BRAND").ok();
        let argv0 = std::env::args().next();
        Self::detect(env_brand.as_deref(), argv0.as_deref())
    }

    /// Pure brand detection helper for unit tests and deterministic callers.
    pub fn detect(env_brand: Option<&str>, argv0: Option<&str>) -> Self {
        if let Some(raw) = env_brand {
            let low = raw.trim().to_ascii_lowercase();
            match low.as_str() {
                "zoo" | "zood" => return Self::Zoo,
                "hanzo" | "hanzod" => return Self::Hanzo,
                _ => {}
            }
        }
        if let Some(arg) = argv0 {
            let base = Path::new(arg)
                .file_name()
                .and_then(|s| s.to_str())
                .unwrap_or(arg)
                .trim()
                .to_ascii_lowercase();
            let stem = base.strip_suffix(".exe").unwrap_or(&base);
            if stem == "zood" {
                return Self::Zoo;
            }
        }
        Self::Hanzo
    }

    #[inline]
    #[allow(dead_code)]
    pub const fn is_zoo(self) -> bool {
        matches!(self, Self::Zoo)
    }

    /// Canonical lowercase brand identifier (`"hanzo"` or `"zoo"`).
    pub const fn id(self) -> &'static str {
        match self {
            Self::Hanzo => "hanzo",
            Self::Zoo => "zoo",
        }
    }

    /// Binary / service name (`"hanzod"` or `"zood"`).
    pub const fn daemon_name(self) -> &'static str {
        match self {
            Self::Hanzo => "hanzod",
            Self::Zoo => "zood",
        }
    }

    /// Human-readable display title (`"Hanzo Node"` or `"Zoo Node"`).
    pub const fn display_name(self) -> &'static str {
        match self {
            Self::Hanzo => "Hanzo Node",
            Self::Zoo => "Zoo Node",
        }
    }

    /// StatusNotifierItem / LaunchAgent reverse-DNS identifier.
    pub const fn service_id(self) -> &'static str {
        match self {
            Self::Hanzo => "ai.hanzo.hanzod",
            Self::Zoo => "ai.zoo.zood",
        }
    }

    /// Linux systemd unit name.
    pub const fn linux_unit(self) -> &'static str {
        match self {
            Self::Hanzo => "hanzo.service",
            Self::Zoo => "zoo.service",
        }
    }

    /// Primary web app label + URL for tray menu links.
    pub const fn app_label(self) -> &'static str {
        match self {
            Self::Hanzo => "Open Hanzo App",
            Self::Zoo => "Open Zoo",
        }
    }

    pub const fn app_url(self) -> &'static str {
        match self {
            Self::Hanzo => "https://hanzo.app",
            Self::Zoo => "https://zoo.ngo",
        }
    }

    /// Platform / network portal label + URL for tray menu links.
    pub const fn platform_label(self) -> &'static str {
        match self {
            Self::Hanzo => "Open Hanzo Platform",
            Self::Zoo => "Open Zoo Network",
        }
    }

    pub const fn platform_url(self) -> &'static str {
        match self {
            Self::Hanzo => "https://platform.hanzo.ai",
            Self::Zoo => "https://zoo.network",
        }
    }
}

/// Shorthand for `Brand::current()`.
#[inline]
pub fn current() -> Brand {
    Brand::current()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn detects_hanzo_by_default() {
        assert_eq!(Brand::detect(None, None), Brand::Hanzo);
        assert_eq!(Brand::detect(None, Some("/home/z/.local/bin/hanzod")), Brand::Hanzo);
        assert_eq!(Brand::detect(Some(""), Some("hanzod")), Brand::Hanzo);
        assert_eq!(Brand::Hanzo.id(), "hanzo");
        assert_eq!(Brand::Hanzo.daemon_name(), "hanzod");
        assert_eq!(Brand::Hanzo.display_name(), "Hanzo Node");
        assert_eq!(Brand::Hanzo.service_id(), "ai.hanzo.hanzod");
    }

    #[test]
    fn detects_zoo_from_argv0_or_env() {
        assert_eq!(Brand::detect(None, Some("/Users/a/.local/bin/zood")), Brand::Zoo);
        assert_eq!(Brand::detect(None, Some("zood")), Brand::Zoo);
        assert_eq!(Brand::detect(None, Some("zood.exe")), Brand::Zoo);
        assert_eq!(Brand::detect(Some("zoo"), Some("/usr/local/bin/hanzod")), Brand::Zoo);
        assert_eq!(Brand::detect(Some("ZOO"), Some("hanzod")), Brand::Zoo);
        assert_eq!(Brand::detect(Some("hanzo"), Some("/Users/a/.local/bin/zood")), Brand::Hanzo);
        assert_eq!(Brand::Zoo.id(), "zoo");
        assert_eq!(Brand::Zoo.daemon_name(), "zood");
        assert_eq!(Brand::Zoo.display_name(), "Zoo Node");
        assert_eq!(Brand::Zoo.service_id(), "ai.zoo.zood");
        assert_eq!(Brand::Zoo.linux_unit(), "zoo.service");
    }
}
