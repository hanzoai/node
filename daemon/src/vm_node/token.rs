// Copyright (C) 2026, Hanzo AI, Inc. All rights reserved.
// SPDX-License-Identifier: BSD-3-Clause-Eco

//! The cluster's server token, which a node needs once, to join. KMS holds it, and KMS runs in
//! this cluster: a node that is already part of the cluster never asks KMS again, because
//! k3s keeps the token on the data disk. Until the node has joined, hanzod reads KMS through the
//! `hanzo` CLI, places the token in a file only the user can read, and removes the file the
//! moment the node reports Ready. The token is in no argument, no environment, no log and no error.

use super::run::{gist, Cmd, Runner, Tool};
use std::io;
use std::path::Path;
use std::time::Duration;

const MAX_TOKEN: usize = 1024;

/// The token in the answer of `hanzo kms secrets get --json`: an object whose `value` is text.
/// Anything else is refused, and the refusal never carries what was read.
pub fn parse(out: &[u8]) -> Result<String, String> {
    let json: serde_json::Value =
        serde_json::from_slice(out).map_err(|_| "KMS answered with something that is not JSON")?;
    let value = json
        .get("value")
        .and_then(serde_json::Value::as_str)
        .ok_or("KMS answered in a shape other than {\"value\": text}")?;
    let ok = !value.is_empty()
        && value.len() <= MAX_TOKEN
        && value.bytes().all(|b| b.is_ascii_graphic());
    if !ok {
        return Err(format!(
            "KMS gave a token that is empty, longer than {MAX_TOKEN} bytes, or not printable ASCII"
        ));
    }
    Ok(value.to_string())
}

/// Reads the token at KMS path `path` as the `hanzo` org.
pub async fn fetch(run: &Runner, path: &str) -> Result<String, String> {
    let cmd = Cmd::new(
        Tool::Hanzo,
        &[
            "kms", "secrets", "get", path, "--env", "prod", "--as", "hanzo", "--json",
        ],
        Duration::from_secs(30),
    );
    let ran = run(cmd)
        .await
        .map_err(|e| format!("the hanzo CLI did not run: {e}"))?;
    if ran.code != 0 {
        return Err(format!(
            "the hanzo CLI exited {}: {}",
            ran.code,
            gist(&ran.err)
        ));
    }
    parse(&ran.out)
}

/// Whether `file` holds a token only the user can read.
pub fn placed(file: &Path) -> bool {
    let Ok(m) = std::fs::metadata(file) else {
        return false;
    };
    #[cfg(unix)]
    let private = {
        use std::os::unix::fs::PermissionsExt;
        m.permissions().mode() & 0o777 == 0o600
    };
    #[cfg(not(unix))]
    let private = true;
    m.is_file() && m.len() > 0 && private
}

pub fn remove(file: &Path) -> io::Result<()> {
    match std::fs::remove_file(file) {
        Err(e) if e.kind() != io::ErrorKind::NotFound => Err(e),
        _ => Ok(()),
    }
}

/// Makes the token available to the guest for as long as it is needed, and says whether it is.
/// A node that has `joined` needs none, and any left over is removed. A node that has not needs
/// the file: the one already placed, else the one KMS gives. With neither, the node does not start.
pub async fn ensure(
    run: &Runner,
    file: &Path,
    kms_path: &str,
    joined: bool,
) -> Result<bool, String> {
    if joined {
        remove(file).map_err(|e| format!("cannot remove the token file: {e}"))?;
        return Ok(false);
    }
    if placed(file) {
        return Ok(true);
    }
    remove(file).map_err(|e| format!("cannot replace the token file: {e}"))?;
    let token = fetch(run, kms_path).await.map_err(|e| {
        format!("the node has not joined and has no token, and KMS could not be read: {e}")
    })?;
    super::write_atomic(file, token.as_bytes(), 0o600)
        .map_err(|e| format!("cannot place the token file: {e}"))?;
    Ok(true)
}

#[cfg(test)]
mod tests {
    use super::super::run::{scripted, Ran};
    use super::*;

    const SECRET: &str = "test-placeholder-token";

    fn answer(body: &str) -> impl Fn(&Cmd) -> io::Result<Ran> + Send + Sync + 'static {
        let body = body.to_string();
        move |_| {
            Ok(Ran {
                code: 0,
                out: body.clone().into_bytes(),
                err: vec![],
            })
        }
    }

    #[test]
    fn the_answer_is_an_object_with_a_printable_value() {
        assert_eq!(
            parse(format!("{{\"value\":\"{SECRET}\"}}\n").as_bytes()).unwrap(),
            SECRET
        );
        // Other fields beside it are not read.
        assert_eq!(
            parse(br#"{"name":"x","value":"abc","version":3}"#).unwrap(),
            "abc"
        );
        for bad in [
            r#"{"value":""}"#,
            r#"{"value":5}"#,
            r#"{"value":null}"#,
            r#"{"value":"with space"}"#,
            r#"{"value":"line\nbreak"}"#,
            r#"{"value":"naïve"}"#,
            r#"{"data":{"value":"abc"}}"#,
            r#"{"secret":{"value":"abc"}}"#,
            r#"["abc"]"#,
            r#""abc""#,
            "abc",
            "",
        ] {
            assert!(parse(bad.as_bytes()).is_err(), "{bad}");
        }
        assert!(
            parse(format!("{{\"value\":\"{}\"}}", "a".repeat(MAX_TOKEN + 1)).as_bytes()).is_err()
        );
        assert!(parse(&[0xff, 0xfe]).is_err());
        // The refusal does not carry what was read.
        for body in [
            format!("{{\"value\":\"{SECRET} x\"}}"),
            format!("{{\"v\":\"{SECRET}\"}}"),
            SECRET.to_string(),
        ] {
            let e = parse(body.as_bytes()).unwrap_err();
            assert!(!e.contains("s3cr3t"), "{e}");
        }
    }

    #[tokio::test]
    async fn a_node_that_has_joined_never_asks_kms_and_drops_the_file() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("token");
        let (run, seen) = scripted(answer("{}"));
        super::super::write_atomic(&file, b"left-over", 0o600).unwrap();
        assert_eq!(
            ensure(&run, &file, "lan/k3s/server-token", true).await,
            Ok(false)
        );
        assert!(!file.exists());
        assert_eq!(
            ensure(&run, &file, "lan/k3s/server-token", true).await,
            Ok(false)
        );
        assert!(seen.lock().unwrap().is_empty(), "KMS was asked");
    }

    #[tokio::test]
    async fn a_node_that_has_not_joined_reads_kms_once_and_keeps_the_file_private() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("token");
        let (run, seen) = scripted(answer(&format!("{{\"value\":\"{SECRET}\"}}")));
        assert_eq!(
            ensure(&run, &file, "lan/k3s/server-token", false).await,
            Ok(true)
        );
        assert_eq!(std::fs::read_to_string(&file).unwrap(), SECRET);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(
                std::fs::metadata(&file).unwrap().permissions().mode() & 0o777,
                0o600
            );
        }
        // The command carries the path of the secret and nothing of it.
        {
            let calls = seen.lock().unwrap();
            assert_eq!(calls.len(), 1);
            assert_eq!(calls[0].tool, Tool::Hanzo);
            assert_eq!(
                calls[0].args,
                [
                    "kms",
                    "secrets",
                    "get",
                    "lan/k3s/server-token",
                    "--env",
                    "prod",
                    "--as",
                    "hanzo",
                    "--json"
                ]
            );
            assert!(calls[0].args.iter().all(|a| !a.contains("s3cr3t")));
        }
        // A restart before the join reuses the file; KMS is not asked again.
        assert_eq!(
            ensure(&run, &file, "lan/k3s/server-token", false).await,
            Ok(true)
        );
        assert_eq!(seen.lock().unwrap().len(), 1);
        // The node reports Ready: the file goes, and stays gone.
        assert_eq!(
            ensure(&run, &file, "lan/k3s/server-token", true).await,
            Ok(false)
        );
        assert!(!file.exists());
    }

    #[tokio::test]
    async fn a_file_that_others_can_read_is_not_trusted() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("token");
        let (run, seen) = scripted(answer(&format!("{{\"value\":\"{SECRET}\"}}")));
        std::fs::write(&file, "old").unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o644)).unwrap();
            assert!(!placed(&file));
        }
        assert_eq!(
            ensure(&run, &file, "lan/k3s/server-token", false).await,
            Ok(true)
        );
        assert_eq!(seen.lock().unwrap().len(), 1);
        assert_eq!(std::fs::read_to_string(&file).unwrap(), SECRET);
        assert!(placed(&file));
    }

    #[tokio::test]
    async fn neither_a_marker_nor_a_token_is_a_precise_refusal() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("token");
        // The CLI is missing, fails, or answers in another shape; each refuses and leaves no file.
        let missing = scripted(|_| {
            Err(io::Error::new(
                io::ErrorKind::NotFound,
                "hanzo is not installed",
            ))
        })
        .0;
        let e = ensure(&missing, &file, "lan/k3s/server-token", false)
            .await
            .unwrap_err();
        assert!(
            e.contains("has not joined") && e.contains("hanzo is not installed"),
            "{e}"
        );
        let failing = scripted(|_| {
            Ok(Ran {
                code: 1,
                out: SECRET.as_bytes().to_vec(),
                err: b"not signed in\nsecond line".to_vec(),
            })
        })
        .0;
        let e = ensure(&failing, &file, "lan/k3s/server-token", false)
            .await
            .unwrap_err();
        assert!(
            e.contains("exited 1: not signed in") && !e.contains("second") && !e.contains("s3cr3t"),
            "{e}"
        );
        let shaped = scripted(answer(&format!("{{\"data\":{{\"value\":\"{SECRET}\"}}}}"))).0;
        let e = ensure(&shaped, &file, "lan/k3s/server-token", false)
            .await
            .unwrap_err();
        assert!(
            e.contains("shape other than") && !e.contains("s3cr3t"),
            "{e}"
        );
        assert!(!file.exists());
    }
}
