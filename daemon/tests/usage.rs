//! Only a bare `hanzod` starts the daemon.

use std::process::Command;

fn run(arg: &str) -> (Option<i32>, String, String) {
    let dir = tempfile::tempdir().expect("tempdir");
    let out = Command::new(env!("CARGO_BIN_EXE_hanzod"))
        .arg(arg)
        .env("HANZO_DATA_DIR", dir.path())
        .output()
        .expect("run hanzod");
    let left = std::fs::read_dir(dir.path()).expect("read dir").count();
    assert_eq!(left, 0, "`hanzod {arg}` wrote to its data directory");
    (
        out.status.code(),
        String::from_utf8_lossy(&out.stdout).into_owned(),
        String::from_utf8_lossy(&out.stderr).into_owned(),
    )
}

#[test]
fn unknown_command_is_refused() {
    for arg in ["devices", "--no-such-flag"] {
        let (code, _, err) = run(arg);
        assert_eq!(code, Some(2), "{arg}: {err}");
        assert!(err.contains(arg) && err.contains("usage: hanzod"), "{err}");
    }
}

#[test]
fn help_prints_usage() {
    for arg in ["--help", "-h", "help"] {
        let (code, out, _) = run(arg);
        assert_eq!(code, Some(0));
        assert!(out.starts_with("usage: hanzod"), "{out}");
    }
}
