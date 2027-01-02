// Copyright (C) 2026, Hanzo AI, Inc. All rights reserved.
// SPDX-License-Identifier: BSD-3-Clause-Eco

//! A run's source: exactly one commit of a Factory repository, fetched into the
//! job's workspace with hanzod's own identity.

use super::runner::run_process_bounded;
use crate::proc;
use base64::Engine as _;
use std::path::Path;
use std::time::Duration;

const FACTORY: &str = "https://git.hanzo.ai";
const FETCH_WITHIN: Duration = Duration::from_secs(600);

#[derive(Clone)]
pub struct Checkout {
    url: String,
    commit: String,
    /// The IAM access token, the password the Factory takes. It reaches git through
    /// its environment only and is written nowhere.
    token: String,
}

impl std::fmt::Debug for Checkout {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "Checkout({} at {})", self.url, self.commit)
    }
}

impl Checkout {
    /// `repo` is `<org>/<name>` or a Factory address of it; `commit` a full id.
    pub fn new(repo: &str, commit: &str, token: &str) -> Result<Self, String> {
        let mut path = repo.trim();
        for prefix in [
            "https://git.zt/",
            "git@git.zt:",
            "https://git.hanzo.ai/",
            "https://factory.hanzo.ai/",
            "git@git.hanzo.ai:",
            "git@git.hanzo.zt:",
        ] {
            path = path.strip_prefix(prefix).unwrap_or(path);
        }
        let path = path.strip_suffix(".git").unwrap_or(path);
        let part = |p: &str| {
            !p.is_empty()
                && !p.starts_with(['.', '-'])
                && p.bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b))
        };
        if !path.split_once('/').is_some_and(|(o, n)| part(o) && part(n)) {
            return Err(format!("{repo} is not a Factory repository (<org>/<name>)"));
        }
        let commit = commit.trim().to_ascii_lowercase();
        if !matches!(commit.len(), 40 | 64) || !commit.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err(format!("ref must be a full commit id, not {commit}"));
        }
        Ok(Self {
            url: format!("{FACTORY}/{path}.git"),
            commit,
            token: token.to_string(),
        })
    }

    /// Makes `dir` a clean checkout of the commit.
    pub(super) async fn into_dir(&self, dir: &Path) -> Result<(), String> {
        if std::fs::read_dir(dir)
            .map_err(|e| e.to_string())?
            .next()
            .is_some()
        {
            return Err(format!("{} is not empty", dir.display()));
        }
        self.git(dir, &["init", "--quiet"]).await?;
        self.git(dir, &["fetch", "--quiet", "--depth=1", &self.url, &self.commit])
            .await?;
        self.git(dir, &["checkout", "--quiet", "--detach", &self.commit])
            .await
    }

    /// One git command with no configuration but its own: the signed-in user's
    /// helpers and address rewrites do not apply.
    async fn git(&self, dir: &Path, args: &[&str]) -> Result<(), String> {
        let basic =
            base64::engine::general_purpose::STANDARD.encode(format!("hanzod:{}", self.token));
        let mut cmd = proc::bg_tokio_cmd("git");
        cmd.args(args)
            .current_dir(dir)
            .env("GIT_CONFIG_GLOBAL", "/dev/null")
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .env("GIT_TERMINAL_PROMPT", "0")
            .env("GIT_CONFIG_COUNT", "1")
            .env("GIT_CONFIG_KEY_0", format!("http.{FACTORY}/.extraHeader"))
            .env("GIT_CONFIG_VALUE_0", format!("Authorization: Basic {basic}"));
        let fail = |why: String| format!("git {} {} at {}: {why}", args[0], self.url, self.commit);
        match run_process_bounded(cmd, FETCH_WITHIN, 16 * 1024).await {
            Ok(out) if out.success => Ok(()),
            Ok(out) => Err(fail(String::from_utf8_lossy(&out.stderr).trim().to_string())),
            Err(e) => Err(fail(format!("{e:?}"))),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn the_workspace_holds_exactly_the_named_commit_or_says_why_not() {
        let origin = tempfile::tempdir().unwrap();
        let git = |args: &[&str]| {
            let out = std::process::Command::new("git")
                .args(["-c", "user.name=t", "-c", "user.email=t@t"])
                .args(args)
                .current_dir(origin.path())
                .output()
                .unwrap();
            assert!(out.status.success(), "{args:?}: {out:?}");
            String::from_utf8_lossy(&out.stdout).trim().to_string()
        };
        git(&["init", "--quiet"]);
        std::fs::write(origin.path().join("f"), "first").unwrap();
        git(&["add", "f"]);
        git(&["commit", "--quiet", "-m", "first"]);
        let first = git(&["rev-parse", "HEAD"]);
        std::fs::write(origin.path().join("f"), "second").unwrap();
        git(&["commit", "--quiet", "-am", "second"]);

        let mut source = Checkout::new("acme/app", &first, "tok").unwrap();
        assert_eq!(source.url, "https://git.hanzo.ai/acme/app.git");
        source.url = origin.path().display().to_string();
        let work = tempfile::tempdir().unwrap();
        source.into_dir(work.path()).await.unwrap();
        assert_eq!(
            std::fs::read_to_string(work.path().join("f")).unwrap(),
            "first"
        );

        source.url = origin.path().join("missing").display().to_string();
        let empty = tempfile::tempdir().unwrap();
        let why = source.into_dir(empty.path()).await.unwrap_err();
        assert!(why.starts_with("git fetch"), "{why}");

        for (repo, commit) in [
            ("https://github.com/acme/app", first.as_str()),
            ("acme/../x", first.as_str()),
            ("acme/app", "main"),
        ] {
            assert!(Checkout::new(repo, commit, "tok").is_err(), "{repo} {commit}");
        }
    }
}
