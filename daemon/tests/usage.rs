//! Only a bare `hanzod` starts the daemon.

use std::time::Duration;
use tokio::process::Command;

async fn run(arg: &str) -> (Option<i32>, String, String) {
    let dir = tempfile::tempdir().expect("tempdir");
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_hanzod"));
    cmd.arg(arg)
        .env_remove("HANZOD_MODE")
        .env("HANZO_HA_ENABLED", "0")
        .env("HANZO_DATA_DIR", dir.path())
        .kill_on_drop(true);
    let out = tokio::time::timeout(Duration::from_secs(5), cmd.output())
        .await
        .expect("command started the resident daemon")
        .expect("run hanzod");
    let left = std::fs::read_dir(dir.path()).expect("read dir").count();
    assert_eq!(left, 0, "`hanzod {arg}` wrote to its data directory");
    (
        out.status.code(),
        String::from_utf8_lossy(&out.stdout).into_owned(),
        String::from_utf8_lossy(&out.stderr).into_owned(),
    )
}

#[tokio::test]
async fn unknown_command_is_refused() {
    for arg in ["devices", "--no-such-flag"] {
        let (code, _, err) = run(arg).await;
        assert_eq!(code, Some(2), "{arg}: {err}");
        assert!(err.contains(arg) && err.contains("usage: hanzod"), "{err}");
    }
}

#[tokio::test]
async fn help_prints_usage() {
    for arg in ["--help", "-h", "help"] {
        let (code, out, _) = run(arg).await;
        assert_eq!(code, Some(0));
        assert!(out.starts_with("usage: hanzod"), "{out}");
    }
}
