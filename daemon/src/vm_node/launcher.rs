// Copyright (C) 2026, Hanzo AI, Inc. All rights reserved.
// SPDX-License-Identifier: BSD-3-Clause-Eco

//! A compatibility veto for the independent unit. Never try a candidate
//! invocation to check parsing. VM 18a1cb80 accepts unknown switches as the
//! start of the guest command (cli.rs Commands::Run, trailing_var_arg).
//! Its --net-tap and --disk do not implement the rendered network, attach
//! and stop-timeout contract. Help can rule a launcher out, never certify
//! its networking, storage, shutdown or transport semantics.

use std::io;
use std::path::PathBuf;
use std::process::Stdio;
use std::time::Duration;
use tokio::io::AsyncReadExt;

const LIMIT: u64 = 64 * 1024;

// Only inspect the selected, ownership-checked program. Keep real arguments,
// environment values and raw tool output out of all diagnostics.
pub fn help(path: PathBuf) -> crate::table::Fut<'static, io::Result<Vec<u8>>> {
    Box::pin(async move {
        tokio::time::timeout(Duration::from_secs(5), async {
            let mut child = crate::proc::bg_tokio_cmd(path)
                .args(["run", "--help"])
                .env_clear()
                .stdin(Stdio::null())
                .stderr(Stdio::null())
                .stdout(Stdio::piped())
                .kill_on_drop(true)
                .spawn()?;
            let mut out = Vec::new();
            let stdout = child
                .stdout
                .take()
                .ok_or_else(|| io::Error::other("missing stdout"))?;
            stdout.take(LIMIT + 1).read_to_end(&mut out).await?;
            if out.len() as u64 > LIMIT || !child.wait().await?.success() {
                return Err(io::Error::other("invalid help response"));
            }
            Ok(out)
        })
        .await
        .map_err(|_| io::Error::from(io::ErrorKind::TimedOut))?
    })
}

// Compare actual renderer options through the guest delimiter. Exact long
// names only, ignoring prose and accepting Clap's short option prefixes.
pub fn check(args: &[String], output: &[u8]) -> Result<(), String> {
    let text = std::str::from_utf8(output).map_err(|_| "invalid hanzo-vm run help")?;
    let declarations: Vec<_> = text
        .lines()
        .filter_map(|line| {
            let mut words = line.split_ascii_whitespace();
            let first = words.next()?;
            let flag = if first.starts_with('-') && first.ends_with(',') {
                words.next()?
            } else {
                first
            };
            flag.starts_with("--")
                .then(|| (flag, words.next().is_some_and(|s| s.starts_with('<'))))
        })
        .collect();
    let mut missing = Vec::new();
    let mut host = args.iter().map(String::as_str);
    if host.next() != Some("run") {
        return Err("expected hanzo-vm run".into());
    }
    loop {
        let Some(flag) = host.next() else {
            return Err("missing guest command delimiter".into());
        };
        if flag == "--" {
            if host.next().is_none() {
                return Err("missing guest command".into());
            }
            break;
        }
        let value = match flag {
            "--allow-host-writes" => false,
            "--persist" | "--cpus" | "--memory" | "--disk-size" | "--net" | "--attach"
            | "--stop-timeout" | "--mount" => true,
            _ => return Err("unrecognized vm-node renderer option".into()),
        };
        if value && host.next().is_none() {
            return Err("missing vm-node option value".into());
        }
        if !declarations.contains(&(flag, value)) && !missing.contains(&flag) {
            missing.push(flag);
        }
    }
    if !missing.is_empty() {
        return Err(format!(
            "incompatible hanzo-vm run options (missing or wrong arity): {}",
            missing.join(", ")
        ));
    }
    Ok(())
}

#[cfg(test)]
pub const SUPPORTED: &[u8] = b"Options:
  --persist <NAME>
  --cpus <CPUS>
  --memory <MEMORY>
  --disk-size <SIZE>
  --net <SPEC>
  --attach <PATH>
  --allow-host-writes
  --stop-timeout <SECONDS>
  -m, --mount <MOUNT>";

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rendered_unit_needs_three_options_missing_from_vm_18a1cb80() {
        let dir = tempfile::tempdir().unwrap();
        let cfg = super::super::config::tests::config(dir.path());
        let args = super::super::render::vm_args(&cfg, dir.path());
        check(&args, SUPPORTED).unwrap();
        // Relevant option declarations from vm-cli run --help at 18a1cb80
        // (Clap 4.5.59). Parsing the renderer golden with Cli::try_parse_from
        // succeeds there but sets command[0] to "--net", net_tap=None,
        // disk=[] and mount=[] instead of invoking /bin/sh as intended.
        let advertised = b"Options:
      --cpus <CPUS>
      --memory <MEMORY>
      --disk-size <DISK_SIZE>
      --disk <PATH[:ro|:rw][:direct|:cached][:discard|:nodiscard]>
      --net-tap <IFACE[:MAC]>
      --allow-host-writes
      --allow-absolute-mounts
      --mount <HOST:GUEST[:ro|:rw][:nocache|:cache=never|auto|always]>
      --persist <PERSIST>";
        let reason = check(&args, advertised).unwrap_err();
        assert!(
            reason.ends_with("--net, --attach, --stop-timeout"),
            "{reason}"
        );
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn help_only_accepts_bounded_successful_output() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("launcher");
        let program = |body: &str| {
            std::fs::write(&path, format!("#!/bin/sh\n[ \"$#\" = 2 ] && [ \"$1\" = run ] && [ \"$2\" = --help ] || exit 9\n{body}\n")).unwrap();
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o700)).unwrap();
        };
        program("printf 'help'");
        assert_eq!(help(path.clone()).await.unwrap(), b"help");
        program("printf 'help'; exit 1");
        assert!(help(path.clone()).await.is_err());
        program("printf '%65537s' x");
        assert!(help(path.clone()).await.is_err());
    }

    #[test]
    fn checks_exact_options_and_arity_only_before_guest_command() {
        let args = [
            "run",
            "--net",
            "tap=test",
            "--attach",
            "/disk",
            "--allow-host-writes",
            "--stop-timeout",
            "90",
            "--mount",
            "/x:/y",
            "--",
            "/bin/sh",
            "--guest",
        ]
        .map(String::from);
        check(&args, SUPPORTED).unwrap();
        let wrong = b"Options:
  --net-tap <IFACE>
  --disk <PATH>
  --allow-host-writes
  --stop-timeout
  --mount <MOUNT>
          See --net <SPEC> and --attach <PATH>.";
        let reason = check(&args, wrong).unwrap_err();
        assert!(
            reason.ends_with("--net, --attach, --stop-timeout"),
            "{reason}"
        );
        assert!(check(&args[..11], SUPPORTED).is_err());
        assert!(check(&args[..10], SUPPORTED).is_err());
        assert!(check(&args, b"").is_err());
        assert!(check(&args, &[0xff]).is_err());
    }
}
