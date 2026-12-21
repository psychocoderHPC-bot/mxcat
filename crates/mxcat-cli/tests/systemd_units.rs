// SPDX-FileCopyrightText: 2026 mxcat contributors
// SPDX-License-Identifier: MPL-2.0

//! Static assertions for the example systemd user units and deployment docs.

const DAEMON_UNIT: &str = include_str!("../../../examples/systemd/mxcat-daemon@.service");
const LISTENER_UNIT: &str = include_str!("../../../examples/systemd/mxcat-listen-example.service");
const SYSTEMD_DOC: &str = include_str!("../../../docs/systemd.md");

fn active_lines(unit: &str) -> Vec<&str> {
    unit.lines()
        .map(str::trim)
        .filter(|line| !line.is_empty() && !line.starts_with('#'))
        .collect()
}

fn directive<'a>(lines: &'a [&str], name: &str) -> &'a str {
    lines
        .iter()
        .find_map(|line| line.strip_prefix(name))
        .unwrap_or_else(|| panic!("missing {name} directive"))
}

#[test]
fn listener_unit_binds_lifecycle_to_daemon_and_uses_connect_only_exec_stop() {
    let lines = active_lines(LISTENER_UNIT);
    assert!(lines.contains(&"BindsTo=mxcat-daemon@default.service"));
    assert!(lines.contains(&"PartOf=mxcat-daemon@default.service"));
    assert!(lines.contains(&"After=mxcat-daemon@default.service"));
    assert!(lines.contains(&"Wants=mxcat-daemon@default.service"));
    assert!(lines.contains(&"Environment=MXCAT_NO_AUTO_START=1"));
    assert!(lines.contains(&"Restart=on-failure"));
    assert!(lines.contains(&"RestartSec=5"));

    let exec_start = directive(&lines, "ExecStart=");
    let exec_stop = directive(&lines, "ExecStop=");
    assert!(exec_stop.contains(" stop "), "ExecStop={exec_stop}");
    assert!(exec_stop.contains("--connect-only"), "ExecStop={exec_stop}");
    assert!(exec_stop.contains("--name example"), "ExecStop={exec_stop}");
    let start_tokens: Vec<&str> = exec_start.split_whitespace().collect();
    let stop_tokens: Vec<&str> = exec_stop.split_whitespace().collect();
    assert_eq!(
        start_tokens.first(),
        stop_tokens.first(),
        "ExecStart and ExecStop must use the same binary path"
    );
    let start_profile = flag_value(&start_tokens, "--profile")
        .unwrap_or_else(|| panic!("ExecStart missing --profile: {exec_start}"));
    let stop_profile = flag_value(&stop_tokens, "--profile")
        .unwrap_or_else(|| panic!("ExecStop missing --profile: {exec_stop}"));
    assert_eq!(
        start_profile, stop_profile,
        "ExecStart and ExecStop must target the same profile"
    );
    let start_service = start_tokens
        .windows(2)
        .find_map(|pair| (pair[0] == "listen").then_some(pair[1]))
        .unwrap_or_else(|| panic!("ExecStart missing listen <name>: {exec_start}"));
    let stop_service = flag_value(&stop_tokens, "--name")
        .unwrap_or_else(|| panic!("ExecStop missing --name: {exec_stop}"));
    assert_eq!(
        start_service, stop_service,
        "ExecStart listener name and ExecStop --name must match"
    );
    assert!(
        stop_tokens.contains(&"stop"),
        "ExecStop must invoke the stop subcommand: {exec_stop}"
    );
}

fn flag_value<'a>(tokens: &'a [&str], flag: &str) -> Option<&'a str> {
    tokens.iter().enumerate().find_map(|(index, token)| {
        if *token == flag {
            tokens.get(index + 1).copied()
        } else {
            token
                .strip_prefix(flag)
                .and_then(|rest| rest.strip_prefix('='))
        }
    })
}

#[test]
fn user_units_claim_only_effective_hardening() {
    for (name, unit) in [
        ("mxcat-daemon@.service", DAEMON_UNIT),
        ("mxcat-listen-example.service", LISTENER_UNIT),
    ] {
        let lines = active_lines(unit);
        assert!(lines.contains(&"NoNewPrivileges=yes"), "{name}");
        assert!(lines.contains(&"UMask=0077"), "{name}");
        for ineffective in ["PrivateTmp=", "ProtectSystem="] {
            assert!(
                !lines.iter().any(|line| line.starts_with(ineffective)),
                "{name} must not claim ineffective per-user directive {ineffective}"
            );
        }
        assert!(
            !lines.iter().any(|line| line.starts_with("PrivateUsers=")),
            "{name} must not enable unvalidated PrivateUsers"
        );
    }
    for claim in ["`PrivateTmp=yes`", "`ProtectSystem=full`"] {
        assert!(
            !SYSTEMD_DOC.contains(claim),
            "docs/systemd.md still claims {claim}"
        );
    }
}

#[test]
fn daemon_unit_and_docs_cover_binary_path_and_daemon_exit_contract() {
    let daemon = active_lines(DAEMON_UNIT);
    let exec_start = directive(&daemon, "ExecStart=");
    assert!(
        exec_start.contains("--profile %i daemon"),
        "ExecStart={exec_start}"
    );
    assert!(daemon.contains(&"Restart=on-failure"));

    assert!(SYSTEMD_DOC.contains("ExecStart"));
    assert!(SYSTEMD_DOC.contains("ExecStop"));
    assert!(SYSTEMD_DOC.contains("/usr/local/bin/mxcat"));
    assert!(SYSTEMD_DOC.contains("--connect-only"));
    assert!(SYSTEMD_DOC.contains("MXCAT_NO_AUTO_START"));
    assert!(SYSTEMD_DOC.contains("BindsTo="));
    assert!(SYSTEMD_DOC.contains("PartOf="));
    assert!(
        SYSTEMD_DOC.contains("accept-loop") || SYSTEMD_DOC.contains("accept loop"),
        "docs must document accept-loop failure exit status"
    );
    assert!(
        SYSTEMD_DOC.contains("shutdown timeout"),
        "docs must document shutdown timeout exit status"
    );
}
