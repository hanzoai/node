//! The command line: what each argument list runs.

use super::*;

fn s(items: &[&str]) -> Vec<String> {
    items.iter().map(|v| (*v).to_string()).collect()
}

#[test]
fn bare_invocation_runs_daemon_and_chain_mode_overrides() {
    assert_eq!(parse_cli_args(&s(&[]), false), CliAction::RunDaemon);
    assert_eq!(parse_cli_args(&s(&["--help"]), true), CliAction::ExecChain);
}

#[test]
fn help_and_version_flags_never_start_daemon() {
    for flag in ["--help", "-h", "help"] {
        assert_eq!(parse_cli_args(&s(&[flag]), false), CliAction::Help);
    }
    for flag in ["--version", "-V", "version"] {
        assert_eq!(parse_cli_args(&s(&[flag]), false), CliAction::Version);
    }
}

#[test]
fn unknown_flags_and_commands_are_rejected() {
    for bad in ["--no-such-flag", "-x", "devices", "--port=2379"] {
        assert_eq!(
            parse_cli_args(&s(&[bad]), false),
            CliAction::Unknown(bad.to_string())
        );
    }
}

#[test]
fn resident_subcommands_handle_help_and_refuse_unknown_flags() {
    for (cmd, expected_help) in [
        ("ha-serve", HA_SERVE_USAGE),
        ("worker", WORKER_USAGE),
        ("status", STATUS_USAGE),
        ("ha-preflight", HA_PREFLIGHT_USAGE),
        ("ha-fence", ha::hooks::FENCE_USAGE),
    ] {
        for flag in ["--help", "-h", "help"] {
            assert_eq!(
                parse_cli_args(&s(&[cmd, flag]), false),
                CliAction::SubcommandHelp(expected_help)
            );
        }
    }
    for cmd in ["ha-serve", "ha-fence", "worker", "status"] {
        assert_eq!(
            parse_cli_args(&s(&[cmd, "--bogus"]), false),
            CliAction::UnknownSubcommandArg {
                cmd,
                arg: "--bogus".to_string(),
            }
        );
    }
    assert_eq!(
        parse_cli_args(&s(&["ha-preflight", "/etc/unit.conf"]), false),
        CliAction::HaPreflight(Some("/etc/unit.conf".to_string()))
    );
    assert_eq!(
        parse_cli_args(&s(&["ha-preflight", "/etc/unit.conf", "--extra"]), false),
        CliAction::UnknownSubcommandArg {
            cmd: "ha-preflight",
            arg: "--extra".to_string(),
        }
    );
}
