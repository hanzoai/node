//! Only a bare `hanzod` starts the daemon.

use std::time::Duration;
use tokio::process::Command;

async fn run_args(args: &[&str]) -> (Option<i32>, String, String) {
    run_at(args, None).await
}

async fn run_at(
    args: &[&str],
    addr: Option<std::net::SocketAddr>,
) -> (Option<i32>, String, String) {
    let dir = tempfile::tempdir().expect("tempdir");
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_hanzod"));
    cmd.args(args)
        .env_remove("HANZOD_MODE")
        .env_remove("HANZO_BRAND")
        .env("HANZO_HA_ENABLED", "0")
        .env("HANZO_DATA_DIR", dir.path())
        .kill_on_drop(true);
    if let Some(addr) = addr {
        cmd.env("HANZOD_HTTP_ADDR", addr.to_string());
    }
    let out = tokio::time::timeout(Duration::from_secs(5), cmd.output())
        .await
        .expect("command started the resident daemon")
        .expect("run hanzod");
    let left = std::fs::read_dir(dir.path()).expect("read dir").count();
    assert_eq!(left, 0, "`hanzod {:?}` wrote to its data directory", args);
    (
        out.status.code(),
        String::from_utf8_lossy(&out.stdout).into_owned(),
        String::from_utf8_lossy(&out.stderr).into_owned(),
    )
}

#[cfg(target_os = "linux")]
#[tokio::test]
async fn one_resident_across_data_directories() {
    use std::os::linux::net::SocketAddrExt;
    use std::os::unix::net::{SocketAddr, UnixDatagram};

    // Each child receives a fresh, empty data directory. The parent holds
    // only the kernel address, with no socket files or HTTP port in common.
    let addr = SocketAddr::from_abstract_name(b"ai.hanzo.hanzod").unwrap();
    let owner = UnixDatagram::bind_addr(&addr).unwrap();
    for args in [&[][..], &["worker"][..], &["ha-serve"][..]] {
        let (code, _, err) = run_args(args).await;
        assert_eq!(code, Some(1), "{args:?}: {err}");
        assert!(err.contains("hanzod is already running"), "{err}");
    }
    assert_eq!(run_args(&["--version"]).await.0, Some(0));
    drop(owner);

    // The incumbent may own only the control listener. The rejected child
    // must neither leave a socket or ledger behind nor retain the claim.
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let http = listener.local_addr().unwrap();
    let (code, _, err) = run_at(&[], Some(http)).await;
    assert_eq!(code, Some(1), "{err}");
    assert!(
        err.contains(&format!("cannot bind control address {http}")),
        "{err}"
    );
    UnixDatagram::bind_addr(&addr).expect("address released on rejection");
}

#[tokio::test]
async fn unknown_command_is_refused() {
    let (code, _, err) = run_args(&["kv", "get", "/test"]).await;
    assert_eq!(code, Some(2), "{err}");
    for arg in ["devices", "--no-such-flag", "-x"] {
        let (code, _, err) = run_args(&[arg]).await;
        assert_eq!(code, Some(2), "{arg}: {err}");
        assert!(err.contains(arg) && err.contains("usage: hanzod"), "{err}");
    }
}

#[tokio::test]
async fn help_prints_usage() {
    for arg in ["--help", "-h", "help"] {
        let (code, out, _) = run_args(&[arg]).await;
        assert_eq!(code, Some(0));
        assert!(out.starts_with("usage: hanzod"), "{out}");
    }
}

#[tokio::test]
async fn version_prints_version_and_exits_cleanly() {
    for arg in ["--version", "-V", "version"] {
        let (code, out, _) = run_args(&[arg]).await;
        assert_eq!(code, Some(0), "{arg}");
        assert!(out.contains("hanzod") && out.contains("chain=embedded"), "{out}");
    }
}

#[tokio::test]
async fn resident_subcommand_help_and_unknown_flags_never_start_daemon() {
    for sub in ["ha-serve", "worker", "status", "ha-preflight"] {
        for flag in ["--help", "-h"] {
            let (code, out, err) = run_args(&[sub, flag]).await;
            assert_eq!(code, Some(0), "hanzod {sub} {flag}: stderr={err}");
            assert!(out.starts_with(&format!("usage: hanzod {sub}")), "{out}");
        }
    }
    for sub in ["ha-serve", "worker", "status"] {
        let (code, _, err) = run_args(&[sub, "--unknown-flag"]).await;
        assert_eq!(code, Some(2), "hanzod {sub} --unknown-flag: {err}");
        assert!(err.contains("--unknown-flag") && err.contains("usage: hanzod"), "{err}");
    }
}
