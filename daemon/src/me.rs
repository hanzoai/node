//! The machine's identity as hanzod reads it, through the crate the CLI shares:
//! the non-secret index (`config.toml [auth] active`) names who is active and
//! the 0600 credential vault holds their tokens. hanzod never mints, refreshes
//! or rewrites a token; it reads what the CLI's sign-in filed.

use hanzo_identity::identity::Identity;
use hanzo_identity::token::{self, TokenSet, Vault};

pub const BRAND: &str = "hanzo";

pub fn active() -> Option<Identity> {
    hanzo_identity::index::active(BRAND)
}

pub fn label(id: &Identity) -> String {
    format!("{}/{}", id.owner, id.name)
}

/// The active identity and its stored tokens, if signed in.
pub fn tokens() -> Option<(Identity, TokenSet)> {
    let id = active()?;
    let v = token::vault().ok()?;
    let t = token::load(&*v as &dyn Vault, BRAND, &id).ok()??;
    Some((id, t))
}

/// The claims of a JWT, unverified: labels for this machine's own credential,
/// never an authorization decision (the cloud verifies every token it is sent).
fn payload(token: &str) -> Option<serde_json::Value> {
    use base64::Engine;
    let p = token.split('.').nth(1)?;
    let b = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(p.trim_end_matches('='))
        .ok()?;
    serde_json::from_slice(&b).ok()
}

/// `exp` of a JWT, unverified: a label for "is it spent", never a decision.
pub fn expiry(access_token: &str) -> Option<i64> {
    payload(access_token)?.get("exp")?.as_i64()
}

/// Select the credential for a running lease. The server authenticates every
/// request. These local labels only prevent switching accounts on renewal.
/// An opaque credential stays pinned and is never replaced by a vault login.
pub(crate) fn lease_token(
    claimed: &str,
    now: i64,
    renew: impl FnOnce() -> Option<String>,
) -> Option<String> {
    if claimed.trim().is_empty() {
        return None;
    }
    if expiry(claimed).is_none_or(|exp| exp > now + 30) {
        return Some(claimed.to_owned());
    }
    let next = renew()?;
    if expiry(&next).is_none_or(|exp| exp <= now + 30) {
        return None;
    }
    (lease_binding(claimed) == lease_binding(&next)).then_some(next)
}

/// A stable partition for the worker's *own* leased records. Local labels
/// guard against accidental account changes. Cloud auth remains mandatory.
pub(crate) fn lease_binding(token: &str) -> String {
    use sha2::{Digest, Sha256};
    if let Some(v) = payload(token).filter(|p| {
        p.get("exp").and_then(|e| e.as_i64()).is_some()
            && p.get("sub")
                .and_then(|s| s.as_str())
                .is_some_and(|s| !s.trim().is_empty())
    }) {
        let labels = [
            "iss",
            "sub",
            "aud",
            "azp",
            "client_id",
            "owner",
            "name",
            "org",
            "orgs",
            "tenant",
            "type",
        ];
        // Keep absent distinct from explicit null and retain the original
        // equality of JSON values including array order.
        let parts: Vec<_> = labels
            .iter()
            .map(|name| (v.get(*name).is_some(), v.get(*name)))
            .collect();
        return format!(
            "iam:{:x}",
            Sha256::digest(serde_json::to_vec(&parts).expect("JSON labels"))
        );
    }
    format!("key:{:x}", Sha256::digest(token.as_bytes()))
}

/// Extract `(owner, name)` claims from a JWT payload (used only to identify this
/// machine's configured `HANZO_TOKEN_COMMAND` credential; HTTP callers are still
/// cryptographically verified by `auth::Verifier`).
pub fn jwt_identity(access_token: &str) -> Option<Identity> {
    let v = payload(access_token)?;
    let owner = v.get("owner")?.as_str()?.trim();
    let name = v.get("name")?.as_str()?.trim();
    if owner.is_empty() || name.is_empty() {
        return None;
    }
    Some(Identity {
        owner: owner.to_string(),
        name: name.to_string(),
    })
}

/// The person this machine belongs to, as the vault knows them: the stable
/// subject, their home org, and the IAM client they signed in through. Read from
/// the vault's own token, a label for matching a verified caller against, never a
/// decision about an unverified one. The home org is the first `orgs` entry, the
/// same org a verified token names; the `owner` claim is the org of the app they
/// signed in through and is not it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Owner {
    pub sub: String,
    pub org: String,
    pub client: String,
}

/// The signed-in person's [`Owner`], or `None` when nobody signed in here with
/// `hanzo auth login` (a machine credential from `HANZO_TOKEN_COMMAND` is not a
/// person and owns nothing) or their token names no home org.
pub fn owner() -> Option<Owner> {
    let (_, t) = tokens()?;
    owner_of(&t.access_token)
}

fn owner_of(access_token: &str) -> Option<Owner> {
    Some(Owner {
        sub: hanzo_identity::identity::subject(access_token)?,
        org: home_org(access_token)?,
        client: hanzo_identity::identity::party(access_token)?,
    })
}

/// `org` of the first `{org, role}` entry in a token's `orgs` claim.
fn home_org(access_token: &str) -> Option<String> {
    use base64::Engine;
    let p = access_token.split('.').nth(1)?;
    let b = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(p.trim_end_matches('='))
        .ok()?;
    let v: serde_json::Value = serde_json::from_slice(&b).ok()?;
    let org = v
        .get("orgs")?
        .as_array()?
        .first()?
        .get("org")?
        .as_str()?
        .trim();
    (!org.is_empty()).then(|| org.to_string())
}

/// Derives the served org for an IAM system-hosted fleet grid application token
/// (e.g. `type: "application"`, `owner: "admin"`, `name: "hanzo-grid"` or
/// `sub: "app:admin/hanzo-grid"` -> `"hanzo"`). Never matches human user tokens.
fn fleet_app_served_org(v: &serde_json::Value) -> Option<String> {
    if v.get("type").and_then(|t| t.as_str()) != Some("application") {
        return None;
    }
    let app_name = v
        .get("name")
        .and_then(|s| s.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .or_else(|| {
            v.get("sub")
                .and_then(|s| s.as_str())
                .and_then(|sub| sub.rsplit_once('/').map(|(_, n)| n.trim()))
                .filter(|s| !s.is_empty())
        })?;
    let brand = app_name
        .strip_suffix("-grid")
        .or_else(|| app_name.strip_suffix("_grid"))
        .map(str::trim)?;
    if brand.is_empty()
        || !brand
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    {
        return None;
    }
    Some(brand.to_ascii_lowercase())
}

/// The org carried by a local credential JWT: `orgs[0].org` first, then an explicit
/// `org` claim, and for an application `client_credentials` token (`type: "application"`,
/// such as a headless fleet node's `app:admin/hanzo-grid` token), its served org
/// (`hanzo` when hosted under IAM's `admin` org as `<org>-grid`) or `owner` org.
/// A person's token naming no `orgs` or `org` returns `None` rather than falling
/// back to the app's `owner`.
pub fn token_org(access_token: &str) -> Option<String> {
    let v = payload(access_token)?;
    let is_app = is_application_jwt(access_token);
    if let Some(org) = home_org(access_token) {
        if is_app && org.eq_ignore_ascii_case("admin") {
            if let Some(served) = fleet_app_served_org(&v) {
                return Some(served);
            }
        }
        return Some(org);
    }
    if let Some(org) = v
        .get("org")
        .and_then(|s| s.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        if is_app && org.eq_ignore_ascii_case("admin") {
            if let Some(served) = fleet_app_served_org(&v) {
                return Some(served);
            }
        }
        return Some(org.to_string());
    }
    if is_app {
        if let Some(owner) = v
            .get("owner")
            .and_then(|s| s.as_str())
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            if owner.eq_ignore_ascii_case("admin") {
                if let Some(served) = fleet_app_served_org(&v) {
                    return Some(served);
                }
            }
            return Some(owner.to_string());
        }
        if let Some(served) = fleet_app_served_org(&v) {
            return Some(served);
        }
    }
    None
}

/// The org this machine is signed in or linked under: the interactive vault
/// owner's home org first, falling back to `HANZO_TOKEN_COMMAND`,
/// `HANZOD_TASKS_TOKEN`, or `~/.hanzo/link/token` on headless fleet nodes.
/// Returns `None` when unlinked.
pub fn active_org() -> Option<String> {
    if let Some(o) = owner() {
        return Some(o.org);
    }
    if let Some(tok) = token_command().and_then(|cmd| command_token(&cmd)) {
        return token_org(&tok);
    }
    if let Ok(tok) = std::env::var("HANZOD_TASKS_TOKEN") {
        let trimmed = tok.trim();
        if !trimmed.is_empty() {
            return token_org(trimmed);
        }
    }
    if let Some(tok) = default_link_token_command().and_then(|cmd| command_token(&cmd)) {
        return token_org(&tok);
    }
    None
}

/// Effective machine identity: interactive `hanzo auth` vault identity first,
/// falling back to `HANZO_TOKEN_COMMAND`'s cached IAM identity on headless fleet nodes.
/// Never spawns `hanzo auth token` on the hot request path: when no vault login and
/// no `HANZO_TOKEN_COMMAND` are configured, returns `None` immediately.
pub fn effective_identity() -> Option<Identity> {
    active().or_else(|| {
        token_command()
            .and_then(|cmd| command_token(&cmd))
            .and_then(|t| jwt_identity(&t))
    })
}

/// Check whether a JWT is a fleet worker `client_credentials` token (`*/hanzo-grid`),
/// which is scoped to `/v1/workflow` + `/v1/mcp` and rejected by `/v1/responses` (`401 audience`).
pub fn is_worker_only_jwt(token: &str) -> bool {
    let Some(v) = payload(token) else {
        return false;
    };
    let name = v.get("name").and_then(|s| s.as_str()).unwrap_or("");
    let sub = v.get("sub").and_then(|s| s.as_str()).unwrap_or("");
    name == "hanzo-grid" || sub.ends_with("/hanzo-grid")
}

/// Whether a JWT is an application's `client_credentials` token: IAM stamps
/// `type: application` on it, the claim the cloud reads to mark the caller an
/// application rather than a person.
pub fn is_application_jwt(token: &str) -> bool {
    payload(token)
        .and_then(|v| v.get("type")?.as_str().map(|t| t == "application"))
        .unwrap_or(false)
}

/// Whether a JWT represents a fleet/org service account (e.g. `app:admin/hanzo-grid`).
pub fn is_fleet_application_jwt(token: &str) -> bool {
    is_application_jwt(token) || is_worker_only_jwt(token)
}

/// The configured `HANZO_TOKEN_COMMAND`, when it is set and not blank.
pub fn token_command() -> Option<String> {
    std::env::var("HANZO_TOKEN_COMMAND")
        .ok()
        .map(|c| c.trim().to_string())
        .filter(|c| !c.is_empty())
}

/// Default executable machine link-token command (`~/.hanzo/link/token`), used as
/// an on-demand fallback when `HANZO_TOKEN_COMMAND` is unset and the stored vault
/// token is missing, expired, or rejected with HTTP 401.
pub fn default_link_token_command() -> Option<String> {
    default_link_token_command_in(dirs::home_dir()?)
}

fn default_link_token_command_in(home: std::path::PathBuf) -> Option<String> {
    let path = home.join(".hanzo/link/token");
    if !path.is_file() {
        return None;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(&path).ok()?.permissions().mode();
        if mode & 0o111 == 0 {
            return None;
        }
    }
    Some(path.display().to_string())
}

/// Whether an upstream error string reports an authentication/credential rejection
/// (HTTP 401, or HTTP 403 caused by missing/expired identity during IAM/Cloud churn).
pub fn is_http_401(err: &str) -> bool {
    if err.contains("HTTP 401") {
        return true;
    }
    if err.contains("HTTP 403") {
        let lower = err.to_ascii_lowercase();
        return lower.contains("identity required")
            || lower.contains("token expired")
            || lower.contains("invalid token")
            || lower.contains("credentials expired");
    }
    false
}

struct CachedCmdToken {
    cmd: String,
    token: Option<String>,
    retry_after: i64,
}

static LAST_CMD_TOKEN: std::sync::Mutex<Option<CachedCmdToken>> = std::sync::Mutex::new(None);
static TOKEN_SHELL_STOPPED: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);
const TOKEN_SHELL_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(20);

/// Signal all in-flight and future token shell invocations (`HANZO_TOKEN_COMMAND` /
/// `~/.hanzo/link/token`) to stop immediately so daemon shutdown never hangs on `curl`/`sed`.
pub fn stop_token_commands() {
    TOKEN_SHELL_STOPPED.store(true, std::sync::atomic::Ordering::Release);
}

/// Clear any cached token for `cmd` (or all commands when `None`) so the next
/// on-demand fetch re-executes the token command immediately (e.g. after HTTP 401).
pub fn invalidate_command_token(cmd: Option<&str>) {
    let mut last = LAST_CMD_TOKEN.lock().unwrap_or_else(|e| e.into_inner());
    match cmd {
        Some(target) => {
            if last.as_ref().is_some_and(|e| e.cmd == target) {
                *last = None;
            }
        }
        None => *last = None,
    }
}

/// The token `cmd` prints: the credential a host configured with a token command
/// links and beats with (the org's application token on a fleet node). Positive
/// tokens are cached until they near expiry; empty/failing results are negative-cached
/// briefly so a broken token command never stalls the request path with repeated forks.
pub fn command_token(cmd: &str) -> Option<String> {
    command_token_inner(cmd, false)
}

fn command_token_inner(cmd: &str, force: bool) -> Option<String> {
    const NEGATIVE_CACHE_SECS: i64 = 15;
    const OPAQUE_CACHE_SECS: i64 = 60;
    if TOKEN_SHELL_STOPPED.load(std::sync::atomic::Ordering::Acquire) {
        return None;
    }
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0);
    let mut last = LAST_CMD_TOKEN.lock().unwrap_or_else(|e| e.into_inner());
    if !force {
        if let Some(entry) = last.as_ref().filter(|e| e.cmd == cmd) {
            match entry.token.as_deref() {
                Some(t) if expiry(t).map_or(now < entry.retry_after, |exp| exp > now + 30) => {
                    return Some(t.to_string());
                }
                None if now < entry.retry_after => return None,
                _ => {}
            }
        }
    }
    let tok = run_token_shell(cmd)
        .filter(|o| o.status.success())
        .and_then(|o| String::from_utf8(o.stdout).ok())
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty());
    let retry_after = if tok.is_some() {
        now + OPAQUE_CACHE_SECS
    } else {
        now + NEGATIVE_CACHE_SECS
    };
    *last = Some(CachedCmdToken {
        cmd: cmd.to_string(),
        token: tok.clone(),
        retry_after,
    });
    tok
}

fn run_token_shell(cmd_str: &str) -> Option<std::process::Output> {
    run_token_shell_bounded(cmd_str, TOKEN_SHELL_TIMEOUT, &TOKEN_SHELL_STOPPED)
}

fn kill_std_child_group(child: &mut std::process::Child) {
    #[cfg(unix)]
    if let Some(pgid) = u32::try_from(child.id()).ok().filter(|&p| p > 0) {
        let extra = crate::proc::collect_descendant_pids(pgid);
        let my_pgid = unsafe { libc::getpgrp() };
        let target = pgid as libc::pid_t;
        if target > 0 && target != my_pgid {
            unsafe {
                let _ = libc::kill(-target, libc::SIGKILL);
            }
        }
        for pid in extra {
            if pid > 0 {
                let p = pid as libc::pid_t;
                unsafe {
                    let dpgid = libc::getpgid(p);
                    if dpgid > 0 && dpgid != my_pgid && dpgid != target {
                        let _ = libc::kill(-dpgid, libc::SIGKILL);
                    }
                    let _ = libc::kill(p, libc::SIGKILL);
                }
            }
        }
    }
    let _ = child.kill();
    let _ = child.wait();
}

fn run_token_shell_bounded(
    cmd_str: &str,
    timeout: std::time::Duration,
    stopped: &std::sync::atomic::AtomicBool,
) -> Option<std::process::Output> {
    use std::io::Read as _;
    use std::process::Stdio;
    if stopped.load(std::sync::atomic::Ordering::Acquire) {
        return None;
    }
    let mut c = if cfg!(windows) {
        let mut cmd = crate::proc::bg_std_cmd("cmd.exe");
        cmd.args(["/C", cmd_str]);
        cmd
    } else {
        let mut cmd = crate::proc::bg_std_cmd("sh");
        cmd.args(["-c", cmd_str]);
        cmd
    };
    c.stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null());
    let mut child = c.spawn().ok()?;
    let stdout_pipe = child.stdout.take();
    let reader = std::thread::spawn(move || {
        let mut buf = Vec::new();
        if let Some(mut r) = stdout_pipe {
            let _ = r.read_to_end(&mut buf);
        }
        buf
    });
    let started = std::time::Instant::now();
    loop {
        match child.try_wait() {
            Ok(Some(status)) => {
                let stdout = reader.join().unwrap_or_default();
                return Some(std::process::Output {
                    status,
                    stdout,
                    stderr: Vec::new(),
                });
            }
            Ok(None) => {
                if stopped.load(std::sync::atomic::Ordering::Acquire)
                    || started.elapsed() >= timeout
                {
                    kill_std_child_group(&mut child);
                    let _ = reader.join();
                    return None;
                }
                std::thread::sleep(std::time::Duration::from_millis(25));
            }
            Err(_) => {
                kill_std_child_group(&mut child);
                let _ = reader.join();
                return None;
            }
        }
    }
}

#[cfg(test)]
mod token_shell_tests {
    use super::*;
    use std::time::Duration;

    #[cfg(unix)]
    #[test]
    fn token_shell_timeout_and_stop_reap_grandchild_processes() {
        let d = tempfile::tempdir().unwrap();
        let pidfile = d.path().join("child.pid");
        let cmd = format!("sleep 30 & echo $! > {}; wait", pidfile.display());
        let stopped = std::sync::atomic::AtomicBool::new(false);
        let started = std::time::Instant::now();
        let out = run_token_shell_bounded(&cmd, Duration::from_millis(200), &stopped);
        assert!(out.is_none(), "timed-out token shell must abort cleanly");
        assert!(started.elapsed() < Duration::from_secs(3));
        if let Ok(raw) = std::fs::read_to_string(&pidfile) {
            if let Ok(pid) = raw.trim().parse::<u32>() {
                assert!(!crate::proc::process_alive(pid), "grandchild {pid} must not survive token shell timeout");
            }
        }
    }
}

/// Active user inference credential for `hanzo-gen` / `dev` model routing:
/// reads the user's `hanzo auth` vault token (refreshing via `hanzo auth token`
/// when needed) or `HANZO_API_KEY`, excluding fleet-only `hanzo-grid` worker tokens.
pub fn fresh_inference_token() -> Option<String> {
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0);
    if let Some((_, t)) = tokens() {
        let tok = t.access_token.trim();
        if !tok.is_empty()
            && !is_worker_only_jwt(tok)
            && expiry(tok).is_none_or(|exp| exp > now + 30)
        {
            return Some(tok.to_string());
        }
    }
    let bin_name = if cfg!(windows) { "hanzo.exe" } else { "hanzo" };
    let cli_bin = dirs::home_dir()
        .and_then(|h| {
            [
                h.join(".local/bin").join(bin_name),
                h.join(".hanzo/bin").join(bin_name),
            ]
            .into_iter()
            .find(|p| p.is_file())
        })
        .unwrap_or_else(|| std::path::PathBuf::from(bin_name));
    if let Ok(out) = crate::proc::bg_std_cmd(&cli_bin)
        .args(["auth", "token"])
        .output()
    {
        if out.status.success() {
            let tok = String::from_utf8_lossy(&out.stdout).trim().to_string();
            if !tok.is_empty() && !is_worker_only_jwt(&tok) {
                return Some(tok);
            }
        }
    }
    if let Ok(raw) = std::env::var("HANZO_TOKEN_COMMAND") {
        let cmd_str = raw.trim();
        if !cmd_str.is_empty() {
            if let Some(out) = run_token_shell(cmd_str) {
                if out.status.success() {
                    let tok = String::from_utf8_lossy(&out.stdout).trim().to_string();
                    if !tok.is_empty() && !is_worker_only_jwt(&tok) {
                        return Some(tok);
                    }
                }
            }
        }
    }
    std::env::var("HANZO_API_KEY")
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
}

/// Exact argv `dev` / `hanzo-gen` can re-invoke to refresh an expiring 1h user IAM JWT.
/// Never returns a `hanzo-grid` fleet-only token command or an unsigned CLI command.
pub fn refresh_command(hanzo_bin: Option<std::path::PathBuf>) -> Vec<String> {
    if let Ok(raw) = std::env::var("HANZO_TOKEN_COMMAND") {
        let cmd = raw.trim();
        if !cmd.is_empty() {
            if let Some(out) = run_token_shell(cmd) {
                if out.status.success() {
                    let tok = String::from_utf8_lossy(&out.stdout).trim().to_string();
                    if !tok.is_empty() && !is_worker_only_jwt(&tok) {
                        if std::path::Path::new(cmd).is_file() {
                            return vec![cmd.to_string()];
                        }
                        if cfg!(windows) {
                            return vec!["cmd.exe".into(), "/C".into(), cmd.to_string()];
                        }
                        return vec!["/bin/sh".into(), "-c".into(), cmd.to_string()];
                    }
                }
            }
        }
    }
    if let Some(bin) = hanzo_bin {
        if crate::proc::bg_std_cmd(&bin)
            .args(["auth", "token"])
            .output()
            .is_ok_and(|o| o.status.success())
        {
            return vec![bin.display().to_string(), "auth".into(), "token".into()];
        }
    }
    Vec::new()
}

/// Obtain a fresh IAM token on demand via `HANZO_TOKEN_COMMAND`, `hanzo auth token`,
/// or an executable `~/.hanzo/link/token` script when the vault token is missing or
/// near expiry (100% reactive on-demand; zero timers or background refresh loops).
pub fn refresh_token() -> Option<String> {
    refresh_token_inner(false)
}

/// Force-mint a fresh IAM token reactively (e.g. after HTTP 401), bypassing any
/// cached command-token entry so the machine mints a brand-new credential immediately.
pub fn force_refresh_token() -> Option<String> {
    invalidate_command_token(None);
    refresh_token_inner(true)
}

fn refresh_token_inner(force: bool) -> Option<String> {
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0);
    let unexpired = |tok: &str| !tok.is_empty() && expiry(tok).is_none_or(|exp| exp > now + 30);

    if let Some(cmd) = token_command() {
        if let Some(tok) = command_token_inner(&cmd, force).filter(|t| unexpired(t)) {
            return Some(tok);
        }
    }
    let bin_name = if cfg!(windows) { "hanzo.exe" } else { "hanzo" };
    let cli_bin = dirs::home_dir()
        .and_then(|h| {
            [
                h.join(".local/bin").join(bin_name),
                h.join(".hanzo/bin").join(bin_name),
            ]
            .into_iter()
            .find(|p| p.is_file())
        })
        .unwrap_or_else(|| std::path::PathBuf::from(bin_name));
    if let Ok(out) = crate::proc::bg_std_cmd(cli_bin)
        .args(["auth", "token"])
        .output()
    {
        if out.status.success() {
            let tok = String::from_utf8_lossy(&out.stdout).trim().to_string();
            if unexpired(&tok) {
                return Some(tok);
            }
        }
    }
    if let Some(cmd) = default_link_token_command() {
        if let Some(tok) = command_token_inner(&cmd, force).filter(|t| unexpired(t)) {
            return Some(tok);
        }
    }
    None
}

/// Active unexpired IAM access token, falling back to [`refresh_token`] or `HANZO_API_KEY`.
pub fn fresh_token() -> Option<String> {
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0);
    if let Some((_, t)) = tokens() {
        let tok = t.access_token.trim();
        if !tok.is_empty() && expiry(tok).is_none_or(|exp| exp > now + 30) {
            return Some(tok.to_string());
        }
    }
    if let Some(refreshed) = refresh_token() {
        return Some(refreshed);
    }
    std::env::var("HANZO_API_KEY")
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
}

/// Whether this machine's credential vault holds tokens for `id`: someone here
/// signed in as it with `hanzo [--as <org>] auth login`.
pub fn holds(id: &Identity) -> bool {
    token::vault()
        .ok()
        .and_then(|v| token::load(&*v as &dyn Vault, BRAND, id).ok().flatten())
        .is_some()
}

/// Whether a verified `principal` (`owner/name`) may drive this machine.
///
/// The machine's active identity always may. So may any other identity this
/// machine holds a credential for, because whoever signed it in here is the
/// person at this machine: `hanzo --as admin …` sends `admin/z` while the
/// default stays `hanzo/z`, and was refused as "not the person signed in on this
/// machine" (hanzo-inc/cloud#1287). An identity nobody signed in here is still
/// refused, and the refusal says which identity the machine does hold.
pub fn admits(
    principal: &str,
    active: Option<&Identity>,
    held: impl Fn(&Identity) -> bool,
) -> Result<(), String> {
    let Some(active) = active else {
        return Err("nobody is signed in on this machine".to_string());
    };
    if label(active) == principal {
        return Ok(());
    }
    if let Some((owner, name)) = principal.split_once('/') {
        let id = Identity {
            owner: owner.to_string(),
            name: name.to_string(),
        };
        if !owner.is_empty() && !name.is_empty() && held(&id) {
            return Ok(());
        }
    }
    Err(format!(
        "{principal} is not signed in on this machine (it holds {}); `hanzo --as {} auth login` here signs it in",
        label(active),
        principal.split('/').next().unwrap_or(principal)
    ))
}

#[cfg(test)]
mod admits_tests {
    use super::*;

    fn id(owner: &str, name: &str) -> Identity {
        Identity {
            owner: owner.into(),
            name: name.into(),
        }
    }

    #[test]
    fn the_active_identity_is_admitted() {
        assert!(admits("hanzo/z", Some(&id("hanzo", "z")), |_| false).is_ok());
    }

    #[test]
    fn another_identity_held_here_is_admitted() {
        let held = |i: &Identity| i.owner == "admin" && i.name == "z";
        assert!(admits("admin/z", Some(&id("hanzo", "z")), held).is_ok());
    }

    #[test]
    fn an_identity_not_held_here_is_refused_and_named() {
        let err = admits("admin/z", Some(&id("hanzo", "z")), |_| false).unwrap_err();
        assert!(
            err.contains("admin/z is not signed in on this machine (it holds hanzo/z)"),
            "{err}"
        );
        assert!(err.contains("hanzo --as admin auth login"), "{err}");
    }

    #[test]
    fn nobody_signed_in_is_refused() {
        assert!(admits("hanzo/z", None, |_| true).is_err());
    }

    #[test]
    fn a_malformed_principal_is_never_looked_up() {
        for p in ["admin", "/z", "admin/", ""] {
            assert!(
                admits(p, Some(&id("hanzo", "z")), |_| true).is_err(),
                "{p:?}"
            );
        }
    }
}

#[cfg(test)]
mod owner_tests {
    use super::*;
    use base64::Engine;

    fn jwt(claims: &str) -> String {
        let b = |s: &str| base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(s);
        format!("{}.{}.sig", b(r#"{"alg":"none"}"#), b(claims))
    }

    #[test]
    fn lease_credentials_are_renewed_only_near_expiry_for_the_same_principal() {
        let old = jwt(r#"{"sub":"worker","iss":"iam","aud":"tasks","org":"team","exp":100}"#);
        let fresh = jwt(r#"{"sub":"worker","iss":"iam","aud":"tasks","org":"team","exp":700}"#);
        assert_eq!(lease_token(&old, 40, || panic!()), Some(old.clone()));
        assert_eq!(lease_token(&old, 70, || Some(fresh.clone())), Some(fresh));
        assert!(lease_token(&old, 120, || None).is_none());
        assert!(lease_token(&old, 120, || Some(old.clone())).is_none());
        assert_eq!(
            lease_token("pinned", 100, || panic!()).as_deref(),
            Some("pinned")
        );
        assert!(lease_token("", 100, || panic!()).is_none());
        for invalid in [
            r#"{"sub":"other","iss":"iam","aud":"tasks","org":"team","exp":700}"#,
            r#"{"sub":"worker","iss":"other","aud":"tasks","org":"team","exp":700}"#,
            r#"{"sub":"worker","iss":"iam","aud":"tasks","org":"else","exp":700}"#,
            r#"{"sub":"worker","iss":"iam","aud":"models","org":"team","exp":700}"#,
            r#"{"sub":"worker","iss":"iam","org":"team","aud":"tasks"}"#,
        ] {
            assert!(lease_token(&old, 100, || Some(jwt(invalid))).is_none());
        }
    }

    #[test]
    fn the_owner_is_the_vault_persons_subject_home_org_and_client() {
        // Signed in through a shared `lux` app: `owner` is the app's org, `orgs[0]` the person's.
        let t = jwt(
            r#"{"owner":"lux","name":"z","sub":"u-1","aud":["lux-cli"],"azp":"lux-cli","orgs":[{"org":"acme","role":"member"},{"org":"zoo"}]}"#,
        );
        let o = owner_of(&t).unwrap();
        assert_eq!(
            (o.sub.as_str(), o.org.as_str(), o.client.as_str()),
            ("u-1", "acme", "lux-cli")
        );
    }

    #[test]
    fn a_token_without_a_subject_or_client_owns_nothing() {
        let orgs = r#""orgs":[{"org":"hanzo"}]"#;
        assert!(owner_of(&jwt(&format!(
            r#"{{"owner":"hanzo","aud":["hanzo-cli"],{orgs}}}"#
        )))
        .is_none());
        assert!(owner_of(&jwt(&format!(r#"{{"owner":"hanzo","sub":"u-1",{orgs}}}"#))).is_none());
        assert!(owner_of("not-a-jwt").is_none());
    }

    #[test]
    fn a_token_naming_no_home_org_owns_nothing() {
        for orgs in [
            "",
            r#","orgs":[]"#,
            r#","orgs":[{"role":"admin"}]"#,
            r#","orgs":[{"org":" "}]"#,
        ] {
            let t = jwt(&format!(
                r#"{{"owner":"hanzo","sub":"u-1","aud":["hanzo-cli"]{orgs}}}"#
            ));
            assert!(owner_of(&t).is_none(), "{orgs}");
            assert!(
                token_org(&t).is_none(),
                "user token without orgs/org must not fall back to app owner: {orgs}"
            );
        }
    }

    #[test]
    fn token_org_resolves_user_home_org_and_fleet_application_owner() {
        let user = jwt(r#"{"owner":"lux","sub":"u-1","orgs":[{"org":"hanzo","role":"member"}]}"#);
        assert_eq!(token_org(&user).as_deref(), Some("hanzo"));
        let explicit = jwt(r#"{"owner":"lux","sub":"u-1","org":"hanzo"}"#);
        assert_eq!(token_org(&explicit).as_deref(), Some("hanzo"));
        let fleet_app = jwt(
            r#"{"owner":"hanzo","name":"hanzo-grid","type":"application","sub":"app:hanzo/hanzo-grid"}"#,
        );
        assert_eq!(token_org(&fleet_app).as_deref(), Some("hanzo"));
        // Fleet service account hosted in IAM's `admin` org (`app:admin/hanzo-grid`)
        // resolves to its served org (`hanzo`), NOT `"admin"`.
        let admin_hosted = jwt(
            r#"{"owner":"admin","name":"hanzo-grid","type":"application","sub":"app:admin/hanzo-grid"}"#,
        );
        assert_eq!(token_org(&admin_hosted).as_deref(), Some("hanzo"));
        let admin_with_org = jwt(
            r#"{"owner":"admin","org":"admin","name":"hanzo-grid","type":"application","sub":"app:admin/hanzo-grid"}"#,
        );
        assert_eq!(token_org(&admin_with_org).as_deref(), Some("hanzo"));
        let admin_sub_only =
            jwt(r#"{"owner":"admin","type":"application","sub":"app:admin/lux-grid"}"#);
        assert_eq!(token_org(&admin_sub_only).as_deref(), Some("lux"));
        // Non-application human user token naming no orgs/org NEVER falls back to app/name.
        let human_spoof =
            jwt(r#"{"owner":"admin","name":"hanzo-grid","type":"normal-user","sub":"u-9"}"#);
        assert!(token_org(&human_spoof).is_none());
        assert!(token_org("not-a-jwt").is_none());
    }

    #[cfg(unix)]
    #[test]
    fn command_token_negative_caches_failing_command() {
        let dir = tempfile::tempdir().unwrap();
        let counter = dir.path().join("hits");
        let cmd = format!("echo x >> {}; exit 1", counter.display());
        assert!(command_token(&cmd).is_none());
        assert!(command_token(&cmd).is_none());
        assert!(command_token(&cmd).is_none());
        let hits = std::fs::read_to_string(&counter).unwrap().lines().count();
        assert_eq!(hits, 1, "failing token command must be negative-cached");
    }

    #[cfg(unix)]
    #[test]
    fn default_link_token_command_requires_executable_file_and_force_refresh_remints() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let link_dir = dir.path().join(".hanzo/link");
        std::fs::create_dir_all(&link_dir).unwrap();
        let script = link_dir.join("token");
        let counter = dir.path().join("calls");
        std::fs::write(
            &script,
            format!(
                "#!/bin/sh\nn=$(($(cat {c} 2>/dev/null || echo 0) + 1))\necho \"$n\" > {c}\necho \"tok-$n\"\n",
                c = counter.display()
            ),
        )
        .unwrap();
        // Non-executable file is ignored.
        std::fs::set_permissions(&script, std::fs::Permissions::from_mode(0o600)).unwrap();
        assert!(default_link_token_command_in(dir.path().to_path_buf()).is_none());
        // Executable file is discovered and cached until force-invalidated.
        std::fs::set_permissions(&script, std::fs::Permissions::from_mode(0o700)).unwrap();
        let cmd = default_link_token_command_in(dir.path().to_path_buf()).unwrap();
        assert_eq!(command_token(&cmd).as_deref(), Some("tok-1"));
        assert_eq!(command_token(&cmd).as_deref(), Some("tok-1"));
        invalidate_command_token(Some(&cmd));
        assert_eq!(command_token(&cmd).as_deref(), Some("tok-2"));
        assert!(is_http_401(
            "HTTP 401 on /v1/workflow/namespaces/gpu/activities/claim: expired"
        ));
        assert!(is_http_401(
            r#"claim gpu:dev_123 HTTP 403: {"error":"identity required","code":403}"#
        ));
        assert!(is_http_401(
            r#"claim gpu:dev_123 HTTP 403: {"error":"token expired"}"#
        ));
        assert!(!is_http_401("HTTP 403 on /v1/workflow: forbidden"));
    }
}
