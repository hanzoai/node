// Copyright (C) 2026, Hanzo AI, Inc. All rights reserved.
// SPDX-License-Identifier: BSD-3-Clause-Eco

//! Cached entitlement and paid license verification for local Hanzo OS apps.
//!
//! Enforces a strict fail-closed gate for any app bundle whose `manifest.tier`
//! is not `"free"`:
//! 1. Non-empty `HANZO_LICENSE_TOKEN` environment variable.
//! 2. Cached `~/.hanzo/license.json` with `active: true`, not revoked, and a
//!    non-expired `expires_at` (RFC3339 string, unix seconds/millis, or null for lifetime).
//! 3. Optional `Authorization: Bearer <token>` verified via an injected
//!    entitlement hook or matched against an active configured license token.

use serde::Deserialize;
use serde_json::Value;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

/// Upgrade URL returned in `402 Payment Required` responses.
pub const UPGRADE_URL: &str = "https://hanzo.ai/os";

/// Optional callback verifying an `Authorization: Bearer <token>` for an app id.
pub type BearerEntitlementHook = Arc<dyn Fn(&str, &str) -> bool + Send + Sync>;

/// Configuration for license evaluation.
#[derive(Clone)]
pub struct LicenseGate {
    license_path: PathBuf,
    /// `None` reads `HANZO_LICENSE_TOKEN` from process env; `Some(v)` overrides for tests.
    env_token_override: Option<Option<String>>,
    bearer_hook: Option<BearerEntitlementHook>,
}

impl Default for LicenseGate {
    fn default() -> Self {
        Self::new(crate::paths::license())
    }
}

impl LicenseGate {
    pub fn new(license_path: PathBuf) -> Self {
        Self {
            license_path,
            env_token_override: None,
            bearer_hook: None,
        }
    }

    #[allow(dead_code)]
    pub fn with_env_token_override(mut self, token: Option<String>) -> Self {
        self.env_token_override = Some(token);
        self
    }

    #[allow(dead_code)]
    pub fn with_bearer_hook(mut self, hook: BearerEntitlementHook) -> Self {
        self.bearer_hook = Some(hook);
        self
    }

    /// Returns `true` when the node has an active cached license (globally or for `app_id`)
    /// or the request supplied an authorized `Bearer` entitlement token.
    pub fn is_entitled(&self, app_id: &str, bearer: Option<&str>) -> bool {
        let now = now_unix_secs();
        if self.has_valid_env_token() {
            return true;
        }
        let cached = read_cached_license(&self.license_path);
        if let Some(ref lic) = cached {
            if lic.is_active_for(app_id, now) {
                return true;
            }
        }
        if let Some(tok) = bearer.map(str::trim).filter(|t| !t.is_empty()) {
            if let Some(ref hook) = self.bearer_hook {
                if hook(tok, app_id) {
                    return true;
                }
            }
            if let Some(ref lic) = cached {
                if lic.matches_active_token(tok, app_id, now) {
                    return true;
                }
            }
        }
        false
    }

    /// Node-level license flag reported by `GET /v1/apps`.
    pub fn has_cached_license(&self, bearer: Option<&str>) -> bool {
        self.is_entitled("*", bearer)
    }

    fn has_valid_env_token(&self) -> bool {
        let raw = match &self.env_token_override {
            Some(v) => v.clone(),
            None => std::env::var("HANZO_LICENSE_TOKEN").ok(),
        };
        raw.as_deref().is_some_and(is_plausible_license_token)
    }
}

/// Build the canonical `402 Payment Required` JSON body.
pub fn payment_required_body(app_id: &str) -> Value {
    serde_json::json!({
        "error": "license_required",
        "app_id": app_id,
        "upgrade_url": UPGRADE_URL,
    })
}

fn is_plausible_license_token(raw: &str) -> bool {
    let t = raw.trim();
    if t.len() < 8 || t.bytes().any(|b| b.is_ascii_control() || b.is_ascii_whitespace()) {
        return false;
    }
    !matches!(
        t.to_ascii_lowercase().as_str(),
        "false" | "null" | "none" | "revoked" | "expired" | "disabled"
    )
}

#[derive(Debug, Deserialize)]
struct CachedLicense {
    #[serde(default)]
    active: bool,
    #[serde(default)]
    revoked: bool,
    #[serde(default)]
    expires_at: Option<Value>,
    #[serde(default)]
    token: Option<String>,
    #[serde(default)]
    apps: Option<Vec<String>>,
}

impl CachedLicense {
    fn is_unexpired(&self, now_secs: i64) -> bool {
        match &self.expires_at {
            None | Some(Value::Null) => true,
            Some(Value::Number(n)) => {
                let Some(raw) = n.as_i64() else {
                    return false;
                };
                // Support unix seconds and unix milliseconds.
                let secs = if raw > 1_000_000_000_000 { raw / 1_000 } else { raw };
                secs > now_secs
            }
            Some(Value::String(s)) => parse_timestamp_secs(s).is_some_and(|secs| secs > now_secs),
            _ => false,
        }
    }

    fn covers_app(&self, app_id: &str) -> bool {
        if app_id == "*" {
            return true;
        }
        match &self.apps {
            None => true,
            Some(list) if list.is_empty() => true,
            Some(list) => list
                .iter()
                .any(|item| item == "*" || item.eq_ignore_ascii_case("all") || item.eq_ignore_ascii_case(app_id)),
        }
    }

    fn is_active_for(&self, app_id: &str, now_secs: i64) -> bool {
        self.active && !self.revoked && self.is_unexpired(now_secs) && self.covers_app(app_id)
    }

    fn matches_active_token(&self, bearer: &str, app_id: &str, now_secs: i64) -> bool {
        if !self.is_active_for(app_id, now_secs) {
            return false;
        }
        self.token
            .as_deref()
            .is_some_and(|expected| is_plausible_license_token(expected) && constant_time_eq(expected.as_bytes(), bearer.as_bytes()))
    }
}

fn read_cached_license(path: &Path) -> Option<CachedLicense> {
    let bytes = std::fs::read(path).ok()?;
    serde_json::from_slice(&bytes).ok()
}

fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

pub fn now_unix_secs() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

/// Parse either an integer unix timestamp string or an RFC3339 timestamp
/// (`YYYY-MM-DDTHH:MM:SS[.fff](Z|+HH:MM|-HH:MM)`) into unix epoch seconds.
pub fn parse_timestamp_secs(raw: &str) -> Option<i64> {
    let s = raw.trim();
    if s.is_empty() {
        return None;
    }
    if let Ok(num) = s.parse::<i64>() {
        return Some(if num > 1_000_000_000_000 { num / 1_000 } else { num });
    }
    let bytes = s.as_bytes();
    if bytes.len() < 20 {
        return None;
    }
    let year: i64 = s.get(0..4)?.parse().ok()?;
    if bytes[4] != b'-' || bytes[7] != b'-' {
        return None;
    }
    let month: u32 = s.get(5..7)?.parse().ok()?;
    let day: u32 = s.get(8..10)?.parse().ok()?;
    if !(bytes[10] == b'T' || bytes[10] == b't' || bytes[10] == b' ') {
        return None;
    }
    let hour: i64 = s.get(11..13)?.parse().ok()?;
    if bytes[13] != b':' || bytes[16] != b':' {
        return None;
    }
    let minute: i64 = s.get(14..16)?.parse().ok()?;
    let second: i64 = s.get(17..19)?.parse().ok()?;
    if !(1..=12).contains(&month) || !(1..=31).contains(&day) || hour > 23 || minute > 59 || second > 60 {
        return None;
    }

    let mut idx = 19;
    if bytes.get(idx) == Some(&b'.') {
        idx += 1;
        let start = idx;
        while bytes.get(idx).is_some_and(|b| b.is_ascii_digit()) {
            idx += 1;
        }
        if idx == start {
            return None;
        }
    }

    let tz = s.get(idx..)?;
    let offset_secs: i64 = if tz.eq_ignore_ascii_case("Z") {
        0
    } else if tz.len() == 6 && (tz.starts_with('+') || tz.starts_with('-')) && tz.as_bytes()[3] == b':' {
        let sign = if tz.starts_with('+') { 1 } else { -1 };
        let oh: i64 = tz.get(1..3)?.parse().ok()?;
        let om: i64 = tz.get(4..6)?.parse().ok()?;
        if oh > 23 || om > 59 {
            return None;
        }
        sign * (oh * 3600 + om * 60)
    } else {
        return None;
    };

    let days = days_from_civil(year, month, day)?;
    Some(days * 86_400 + hour * 3600 + minute * 60 + second - offset_secs)
}

/// Howard Hinnant's civil-to-days algorithm (days since 1970-01-01).
fn days_from_civil(year: i64, month: u32, day: u32) -> Option<i64> {
    let max_day = match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 => {
            if (year % 4 == 0 && year % 100 != 0) || year % 400 == 0 {
                29
            } else {
                28
            }
        }
        _ => return None,
    };
    if day == 0 || day > max_day {
        return None;
    }
    let y = year - if month <= 2 { 1 } else { 0 };
    let era = y.div_euclid(400);
    let yoe = y.rem_euclid(400);
    let m = month as i64;
    let doy = (153 * (m + if m > 2 { -3 } else { 9 }) + 2) / 5 + (day as i64) - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    Some(era * 146_097 + doe - 719_468)
}
