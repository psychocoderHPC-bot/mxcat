// SPDX-FileCopyrightText: 2026 mxcat contributors
// SPDX-License-Identifier: MPL-2.0

//! TOTP CLI grammar, feature-off rejection, private input and IPC contract
//! tests. All codes, seeds and nonces are synthetic test fixtures; no live
//! Matrix account, credentials or network peers are used.

mod common;

use common::*;

fn parse(args: &[&str]) -> Result<mxcat_cli::ParsedInvocation, mxcat_cli::ParseError> {
    let mut argv = Vec::with_capacity(args.len() + 1);
    argv.push(std::ffi::OsString::from("mxcat"));
    argv.extend(args.iter().map(std::ffi::OsString::from));
    mxcat_cli::parse_invocation_from(argv)
}

fn assert_error_json(output: &std::process::Output, code: &str, exit: i32) -> serde_json::Value {
    assert_eq!(
        output.status.code(),
        Some(exit),
        "unexpected exit: {}",
        output_text(output).1
    );
    let (stdout, stderr) = output_text(output);
    assert!(stdout.is_empty(), "unexpected stdout on error: {stdout}");
    let events = json_lines(&stderr);
    assert_eq!(events.len(), 1, "stderr: {stderr}");
    let event = events[0].clone();
    assert_eq!(event["schema"].as_u64(), Some(1));
    assert_eq!(event["event"].as_str(), Some("error"));
    assert_eq!(event["code"].as_str(), Some(code));
    assert_eq!(event["exit_status"].as_i64(), Some(i64::from(exit)));
    assert!(
        event["message"]
            .as_str()
            .is_some_and(|message| !message.is_empty())
    );
    assert!(
        event["recovery"]
            .as_str()
            .is_some_and(|recovery| !recovery.is_empty())
    );
    event
}

const SYNTHETIC_CODE: &str = "012345";

#[test]
fn strict_stdin_parser_contract_is_exact_and_redacted() {
    use mxcat_cli::totp::parse_totp_input_bytes;

    for raw in [
        &b"012345\n"[..],
        b"012345\r\n",
        b"012345",
        b"000123\n",
        b"012345\nsecond-line-ignored",
        b"012345\r\nsecond-line-ignored",
    ] {
        let code = parse_totp_input_bytes(raw).expect("accepted input");
        assert_eq!(code.expose().len(), 6);
        assert_eq!(format!("{code:?}"), "SecretText(<redacted>)");
    }
    assert_eq!(
        parse_totp_input_bytes(b"012345\n").expect("valid").expose(),
        SYNTHETIC_CODE
    );
    assert_eq!(
        parse_totp_input_bytes(b"000123\r\n")
            .expect("leading zero")
            .expose(),
        "000123"
    );

    for raw in [
        &b""[..],
        b"12345",
        b"12345\n",
        b"1234567\n",
        b"12345678901234567890\n",
        b" 123456\n",
        b"123456 \n",
        b"+123456\n",
        b"-123456\n",
        b"12 456\n",
        b"12345a\n",
        b"12345.6\n",
        b"\xef\xbc\x91\xef\xbc\x92\xef\xbc\x93\xef\xbc\x94\xef\xbc\x95\xef\xbc\x96\n",
        b"\xd9\xa1\xd9\xa2\xd9\xa3\xd9\xa4\xd9\xa5\xd9\xa6\n",
        b"\n",
        b"123456\r",
        b"123456\rX\n",
    ] {
        let error = parse_totp_input_bytes(raw).expect_err("rejected input");
        let message = error.message();
        assert!(!message.is_empty());
        assert!(
            !message.contains("012345")
                && !message.contains("123456")
                && !message.contains("12345"),
            "error message leaked input: {message}"
        );
    }
}

#[test]
fn error_mappings_cover_totp_codes() {
    use mxcat_cli::output::{exit_status_for_error_code, recovery_for_error_code};

    let expected = [
        ("AUTH_UNSUPPORTED", 10),
        ("AUTH_DENIED", 10),
        ("AUTH_INPUT_REQUIRED", 10),
        ("STORE_LOCKED", 3),
        ("STORE_UNLOCK_FAILED", 3),
        ("STORAGE_FAILURE", 9),
        ("INVALID_REQUEST", 2),
        ("NOT_FOUND", 2),
    ];
    for (code, exit) in expected {
        assert_eq!(exit_status_for_error_code(code), exit, "exit for {code}");
        assert!(
            !recovery_for_error_code(code).is_empty(),
            "missing recovery for {code}"
        );
    }
    assert!(
        recovery_for_error_code("AUTH_INPUT_REQUIRED").contains("--2fa-stdin"),
        "AUTH_INPUT_REQUIRED recovery must mention explicit stdin"
    );
    assert!(
        recovery_for_error_code("AUTH_UNSUPPORTED").contains("totp-v1"),
        "AUTH_UNSUPPORTED recovery must mention the feature"
    );
    let denied_recovery = recovery_for_error_code("AUTH_DENIED");
    assert!(
        denied_recovery.contains("passphrase-vault"),
        "AUTH_DENIED recovery must state passphrase-vault recovery: {denied_recovery}"
    );
    assert!(
        !denied_recovery.contains("OS or vault"),
        "AUTH_DENIED recovery must not claim OS-keyring recovery: {denied_recovery}"
    );
}

#[cfg(not(feature = "totp-v1"))]
mod feature_off {
    use super::*;
    use mxcat_cli::{AUTH_UNSUPPORTED, ParseError};

    fn assert_feature_off_parse(args: &[&str]) {
        let error = parse(args).expect_err("feature-off request must fail");
        assert_eq!(error.exit_code(), 10, "args {args:?}: {error}");
        match error {
            ParseError::Validation(validation) => {
                assert_eq!(validation.code(), AUTH_UNSUPPORTED, "args {args:?}");
                assert!(
                    validation.message().contains("totp-v1"),
                    "message must name the feature: {}",
                    validation.message()
                );
            }
            ParseError::Clap(_) => panic!("expected validation rejection for {args:?}"),
        }
    }

    #[test]
    fn feature_off_rejects_totp_commands_and_flags() {
        for args in [
            vec!["2fa", "list"],
            vec!["2fa", "init", "-n", "work"],
            vec!["2fa", "verify", "-n", "work"],
            vec!["2fa", "rotate", "-n", "work"],
            vec!["2fa", "remove", "-n", "work"],
            vec!["2fa", "bind", "--name", "foo", "--factor", "work"],
            vec!["2fa", "unbind", "--name", "foo"],
            vec!["listen", "foo", "-p", "4096", "--2fa"],
            vec!["listen", "foo", "-p", "4096", "--2fa=work"],
            vec!["connect", "foo", "-p", "8080", "--2fa"],
            vec!["connect", "foo", "-p", "8080", "--2fa-stdin"],
            vec!["lock"],
            vec!["unlock"],
        ] {
            assert_feature_off_parse(&args);
        }
    }

    #[test]
    fn feature_off_rejection_happens_before_config_daemon_and_credentials() {
        let env = TestEnv::new();
        let output = env.run_with_env(
            &["--json", "2fa", "list"],
            &[
                ("MXCAT_CONFIG", "/definitely/missing/config.toml"),
                ("MXCAT_ACCESS_TOKEN", "SYNTHETIC-INVALID-ENV"),
            ],
        );
        let event = assert_error_json(&output, "AUTH_UNSUPPORTED", 10);
        assert!(event["message"].as_str().unwrap().contains("totp-v1"));
        assert!(!env.runtime_dir.join("mxcat").exists());
        let (stdout, stderr) = output_text(&output);
        assert!(stdout.is_empty());
        assert!(!stderr.contains("INVALID_ENV") && !stderr.contains("CONFIG_NOT_FOUND"));
        assert!(!stderr.contains("SYNTHETIC-INVALID-ENV"));

        for args in [
            vec![
                "--json",
                "listen",
                "foo",
                "-p",
                "4096",
                "--no-stun",
                "--turn",
                "off",
                "--2fa",
            ],
            vec![
                "--json",
                "connect",
                "foo",
                "-p",
                "8080",
                "--no-stun",
                "--turn",
                "off",
                "--2fa-stdin",
            ],
        ] {
            let output =
                env.run_with_env(&args, &[("MXCAT_ACCESS_TOKEN", "SYNTHETIC-INVALID-ENV")]);
            assert_error_json(&output, "AUTH_UNSUPPORTED", 10);
            assert!(!env.runtime_dir.join("mxcat").exists());
        }
    }
}

#[cfg(feature = "totp-v1")]
mod feature_on {
    use super::*;
    use mxcat_cli::cli::{
        AUTH_UNSUPPORTED as CLI_AUTH_UNSUPPORTED, Action, INVALID_ARGUMENT, TotpAction,
    };
    use mxcat_cli::{ParseError, Shell, completion_script_string};
    use std::path::PathBuf;
    use std::sync::{Arc, Mutex};

    const SYNTHETIC_NONCE: &str = "0123456789abcdef0123456789abcdef";
    use mxcat_runtime::{
        EventFrame, IpcError, IpcEvent, IpcRequest, IpcResponse, IpcResult, ResponseFrame,
        SecretText, TotpBindingInfo, TotpProfileSummary, encode_frame, read_frame_bytes,
    };
    use std::io::Read;
    use std::process::{Command, Stdio};
    use tokio::io::AsyncWriteExt;
    use tokio::task::JoinHandle;

    fn build_rt() -> tokio::runtime::Runtime {
        tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .build()
            .expect("tokio runtime")
    }

    fn validation_err(args: &[&str]) -> (String, i32) {
        let error = parse(args).expect_err("expected validation error");
        assert!(
            !error.is_help_or_version(),
            "unexpected help/version for {args:?}"
        );
        match error {
            ParseError::Validation(validation) => {
                (validation.code().to_owned(), validation.exit_code())
            }
            ParseError::Clap(clap) => {
                panic!("expected validation error for {args:?}, got clap: {clap}")
            }
        }
    }

    fn any_parse_err(args: &[&str]) -> i32 {
        let error = parse(args).expect_err("expected parse error");
        error.exit_code()
    }

    #[test]
    fn totp_management_grammar_and_selectors_parse() {
        assert_eq!(
            parse(&["2fa", "init", "-n", "work"]).unwrap().action,
            Action::Twofa(TotpAction::Init {
                name: "work".into(),
                issuer: None,
                account: None,
            })
        );
        assert_eq!(
            parse(&[
                "2fa",
                "init",
                "--name",
                "work",
                "--issuer",
                "mxcat",
                "--account",
                "laptop"
            ])
            .unwrap()
            .action,
            Action::Twofa(TotpAction::Init {
                name: "work".into(),
                issuer: Some("mxcat".into()),
                account: Some("laptop".into()),
            })
        );
        assert_eq!(
            parse(&["2fa", "list"]).unwrap().action,
            Action::Twofa(TotpAction::List)
        );
        assert_eq!(
            parse(&["2fa", "verify", "--name", "work"]).unwrap().action,
            Action::Twofa(TotpAction::Verify {
                name: "work".into()
            })
        );
        assert_eq!(
            parse(&[
                "2fa",
                "rotate",
                "-n",
                "work",
                "--recovery",
                "--issuer",
                "mxcat",
                "--account",
                "new"
            ])
            .unwrap()
            .action,
            Action::Twofa(TotpAction::Rotate {
                name: "work".into(),
                issuer: Some("mxcat".into()),
                account: Some("new".into()),
                recovery: true,
            })
        );
        assert_eq!(
            parse(&["2fa", "remove", "-n", "work"]).unwrap().action,
            Action::Twofa(TotpAction::Remove {
                name: "work".into()
            })
        );
        assert_eq!(
            parse(&["2fa", "bind", "--name", "opencode", "--factor", "work"])
                .unwrap()
                .action,
            Action::Twofa(TotpAction::Bind {
                service: mxcat_cli::ServiceName::new("opencode").unwrap(),
                factor: "work".into(),
            })
        );
        assert_eq!(
            parse(&["2fa", "unbind", "-n", "opencode"]).unwrap().action,
            Action::Twofa(TotpAction::Unbind {
                service: mxcat_cli::ServiceName::new("opencode").unwrap(),
            })
        );
        assert_eq!(parse(&["lock"]).unwrap().action, Action::Lock);
        assert_eq!(parse(&["unlock"]).unwrap().action, Action::Unlock);

        // The global --profile selects the Matrix installation; -n/--name
        // selects the TOTP factor or service independently.
        let installed =
            parse(&["--profile", "matrix-work", "2fa", "init", "-n", "factor"]).unwrap();
        assert_eq!(installed.profile, "matrix-work");
        assert_eq!(
            installed.action,
            Action::Twofa(TotpAction::Init {
                name: "factor".into(),
                issuer: None,
                account: None,
            })
        );

        // Required selectors, duplicates, invalid labels and empty names fail.
        for args in [
            vec!["2fa", "init"],
            vec!["2fa", "verify"],
            vec!["2fa", "rotate"],
            vec!["2fa", "remove"],
            vec!["2fa", "bind", "--name", "opencode"],
            vec!["2fa", "bind", "--factor", "work"],
            vec!["2fa", "unbind"],
            vec!["2fa", "init", "-n", ""],
            vec!["2fa", "init", "-n", "bad name"],
            vec!["2fa", "init", "-n", "work", "--issuer", ""],
            vec!["2fa", "init", "-n", "work", "--issuer", "bad:issuer"],
            vec!["2fa", "bind", "--name", "bad service", "--factor", "work"],
            vec![
                "2fa",
                "bind",
                "--name",
                "opencode",
                "--factor",
                "bad factor",
            ],
            vec!["2fa", "list", "-n", "work"],
        ] {
            assert_eq!(any_parse_err(&args), 2, "args {args:?}");
        }
        assert_eq!(
            validation_err(&["2fa", "init", "-n", "work", "--issuer", "bad:issuer"]),
            (INVALID_ARGUMENT.to_owned(), 2)
        );
        assert_eq!(
            any_parse_err(&["2fa", "init", "-n", "work", "-n", "other"]),
            2
        );
    }

    #[test]
    fn listen_connect_twofa_optional_equals_value_grammar() {
        match parse(&["listen", "foo", "-p", "4096", "--2fa"])
            .unwrap()
            .action
        {
            Action::Listen(job) => {
                assert_eq!(job.totp.as_deref(), Some("foo"));
            }
            other => panic!("unexpected action {other:?}"),
        }
        match parse(&["listen", "foo", "-p", "4096", "--2fa=work"])
            .unwrap()
            .action
        {
            Action::Listen(job) => {
                assert_eq!(job.totp.as_deref(), Some("work"));
            }
            other => panic!("unexpected action {other:?}"),
        }
        match parse(&["listen", "--2fa", "foo", "-p", "4096"])
            .unwrap()
            .action
        {
            Action::Listen(job) => {
                assert_eq!(job.name.as_str(), "foo");
                assert_eq!(job.totp.as_deref(), Some("foo"));
            }
            other => panic!("unexpected action {other:?}"),
        }
        match parse(&["listen", "--2fa=work", "-p", "8888", "-n", "jupyter"])
            .unwrap()
            .action
        {
            Action::Listen(job) => {
                assert_eq!(job.name.as_str(), "jupyter");
                assert_eq!(job.totp.as_deref(), Some("work"));
            }
            other => panic!("unexpected action {other:?}"),
        }
        match parse(&["listen", "foo", "-p", "4096"]).unwrap().action {
            Action::Listen(job) => assert!(job.totp.is_none()),
            other => panic!("unexpected action {other:?}"),
        }

        match parse(&["connect", "foo", "-p", "8080", "--2fa"])
            .unwrap()
            .action
        {
            Action::Connect(job) => {
                assert_eq!(job.totp.as_deref(), Some("foo"));
                assert!(!job.totp_stdin);
            }
            other => panic!("unexpected action {other:?}"),
        }
        let explicit_connect =
            parse(&["connect", "foo", "-p", "8080", "--2fa=work"]).expect_err("rejected factor");
        assert_eq!(explicit_connect.exit_code(), 2);
        match explicit_connect {
            ParseError::Validation(validation) => {
                assert_eq!(validation.code(), INVALID_ARGUMENT);
                assert!(
                    validation.message().contains("bare `--2fa`"),
                    "message: {}",
                    validation.message()
                );
            }
            ParseError::Clap(clap) => panic!("expected validation error, got clap: {clap}"),
        }
        match parse(&["connect", "foo", "-p", "8080", "--2fa-stdin"])
            .unwrap()
            .action
        {
            Action::Connect(job) => {
                assert!(job.totp.is_none());
                assert!(job.totp_stdin);
            }
            other => panic!("unexpected action {other:?}"),
        }
        match parse(&["connect", "foo", "-p", "8080"]).unwrap().action {
            Action::Connect(job) => {
                assert!(job.totp.is_none());
                assert!(!job.totp_stdin);
            }
            other => panic!("unexpected action {other:?}"),
        }

        // Equals-only value: a separated token is a positional/legacy argument,
        // never the --2fa value.
        assert_eq!(
            any_parse_err(&["listen", "foo", "--2fa", "work", "-p", "4096"]),
            2
        );
        assert_eq!(
            any_parse_err(&["connect", "foo", "--2fa", "work", "-p", "8080"]),
            2
        );
        // Empty explicit factor, duplicate flags, conflicts and no --no-2fa.
        for args in [
            vec!["listen", "foo", "-p", "4096", "--2fa="],
            vec!["listen", "foo", "-p", "4096", "--2fa=bad name"],
            vec!["listen", "foo", "-p", "4096", "--2fa", "--2fa"],
            vec!["listen", "foo", "-p", "4096", "--2fa=work", "--2fa=other"],
            vec!["listen", "foo", "-p", "4096", "--no-2fa"],
            vec!["connect", "foo", "-p", "8080", "--2fa="],
            vec!["connect", "foo", "-p", "8080", "--2fa", "--2fa"],
            vec!["connect", "foo", "-p", "8080", "--2fa=work", "--2fa=other"],
            vec!["connect", "foo", "-p", "8080", "--2fa", "--2fa-stdin"],
            vec!["connect", "foo", "-p", "8080", "--2fa=work", "--2fa-stdin"],
            vec!["connect", "foo", "-p", "8080", "--2fa-stdin", "--2fa-stdin"],
            vec!["connect", "foo", "-p", "8080", "--no-2fa"],
            vec!["connect", "foo", "-p", "8080", "--2fa-stdin", "--no-2fa"],
        ] {
            assert_eq!(any_parse_err(&args), 2, "args {args:?}");
        }
        assert_eq!(
            validation_err(&["listen", "foo", "-p", "4096", "--2fa="]),
            (INVALID_ARGUMENT.to_owned(), 2)
        );
        assert_eq!(
            any_parse_err(&["connect", "foo", "-p", "8080", "--2fa", "--2fa-stdin"]),
            2
        );
    }

    #[test]
    fn local_signaling_rejects_required_totp() {
        for args in [
            vec![
                "listen",
                "foo",
                "-p",
                "4096",
                "--2fa",
                "--signaling",
                "direct",
            ],
            vec![
                "listen",
                "foo",
                "-p",
                "4096",
                "--2fa=work",
                "--signaling",
                "mdns",
            ],
            vec![
                "connect",
                "foo",
                "-p",
                "8080",
                "--2fa-stdin",
                "--signaling",
                "direct",
            ],
            vec![
                "connect",
                "foo",
                "-p",
                "8080",
                "--2fa",
                "--signaling",
                "mdns",
            ],
        ] {
            let (code, exit) = validation_err(&args);
            assert_eq!(code, CLI_AUTH_UNSUPPORTED, "args {args:?}");
            assert_eq!(exit, 10, "args {args:?}");
        }
        // Local signaling without TOTP remains accepted by the feature-on CLI.
        match parse(&["listen", "foo", "-p", "4096", "--signaling", "direct"])
            .expect_err("direct listener still needs local options")
        {
            ParseError::Validation(error) => {
                assert_eq!(error.code(), "INVALID_ARGUMENT");
            }
            ParseError::Clap(error) => panic!("unexpected clap error: {error}"),
        }
    }

    #[test]
    fn render_redaction_completions_and_man_page_include_totp_surface() {
        use mxcat_cli::output::{
            Output, ResultEvent, command, error_metadata, exit_status_for_error_code, man_page,
        };
        use mxcat_cli::render::{OutputEvent, render_ipc_result};

        let marker = "SYNTHETIC-SECRET-MARKER";
        let started = render_ipc_result(IpcResult::TotpEnrollmentStarted {
            enrollment_id: "a".repeat(32),
            nonce: marker.to_owned(),
            name: "work".into(),
            expires_in_ms: 300_000,
            warning: Some("non-secret local recovery warning".into()),
        });
        let OutputEvent::Result(event) = started.event.expect("event") else {
            panic!("expected result");
        };
        assert_eq!(event.action, "2fa");
        assert!(event.message.contains("work"));
        assert!(event.message.contains("expires_in_ms 300000"));
        assert!(!event.message.contains(marker));
        let json = event.to_json_line();
        assert!(json.contains("\"schema\":1"));
        assert!(!json.contains(marker));

        let qr_outcome = render_ipc_result(IpcResult::TotpEnrollmentQr {
            enrollment_id: "b".repeat(32),
        });
        let OutputEvent::Result(event) = qr_outcome.event.expect("event") else {
            panic!("expected result");
        };
        assert!(!event.message.contains("otpauth://"));
        assert!(!event.message.contains(marker));
        assert!(!event.message.contains("secret="));
        let qr_private = SecretText::new(format!(
            "otpauth://totp/mxcat:work?secret={marker}&issuer=mxcat"
        ));
        assert!(!format!("{qr_private:?}").contains(marker));
        drop(qr_private);

        let list = render_ipc_result(IpcResult::TotpList {
            vault_state: "unlocked".into(),
            backend: "passphrase".into(),
            installation_id: Some("installation-opaque".into()),
            profiles: vec![TotpProfileSummary {
                name: "work".into(),
                generation: 2,
                bound_services: vec!["opencode".into()],
                state: "active".into(),
            }],
            bindings: vec![TotpBindingInfo {
                service: "opencode".into(),
                factor: Some("work".into()),
                installation_id: Some("installation-opaque".into()),
                factor_generation: Some(2),
                policy_generation: Some(1),
                state: "bound".into(),
            }],
            clock_jump_warning: Some("local wall-clock jump detected".into()),
        });
        let OutputEvent::Result(event) = list.event.expect("event") else {
            panic!("expected result");
        };
        for expected in [
            "unlocked",
            "passphrase",
            "profile work generation 2",
            "opencode",
            "binding opencode factor work",
            "policy_generation 1",
        ] {
            assert!(
                event.message.contains(expected),
                "missing {expected:?} in {}",
                event.message
            );
        }
        assert!(!event.message.contains(marker));
        let json = event.to_json_line();
        assert!(!json.contains(marker));
        let human = Output::new(false, true, true, true).result_text(&event);
        assert!(human.contains("binding opencode factor work"));

        let rotated = render_ipc_result(IpcResult::TotpRotated {
            name: "work".into(),
            generation: 3,
            invalidated_services: vec!["opencode".into(), "jupyter".into()],
        });
        let OutputEvent::Result(event) = rotated.event.expect("event") else {
            panic!("expected result");
        };
        assert!(event.message.contains("opencode,jupyter"));
        assert!(!event.message.contains(marker));

        for code in [
            "AUTH_UNSUPPORTED",
            "AUTH_DENIED",
            "AUTH_INPUT_REQUIRED",
            "INVALID_REQUEST",
            "NOT_FOUND",
            "STORE_LOCKED",
            "STORAGE_FAILURE",
        ] {
            let metadata = error_metadata(code);
            assert_eq!(metadata.exit_status, exit_status_for_error_code(code));
            let event = mxcat_cli::ErrorEvent::new(code, "safe detail");
            let text = format!("{}{}", event.to_json_line(), event.render_human(false));
            assert!(!text.contains(marker));
        }

        let warning = ResultEvent::new("warning", "non-secret warning");
        assert!(!warning.to_json_line().contains(marker));

        let help = command().render_help().to_string();
        for term in ["2fa", "lock", "unlock"] {
            assert!(help.contains(term), "top help missing {term}");
        }
        let twofa_help = command()
            .find_subcommand_mut("2fa")
            .expect("2fa subcommand")
            .render_help()
            .to_string();
        for term in [
            "init", "list", "verify", "rotate", "remove", "bind", "unbind",
        ] {
            assert!(twofa_help.contains(term), "2fa help missing {term}");
        }
        let listen_help = command()
            .find_subcommand_mut("listen")
            .expect("listen")
            .render_help()
            .to_string();
        assert!(listen_help.contains("--2fa"));
        let connect_help = command()
            .find_subcommand_mut("connect")
            .expect("connect")
            .render_help()
            .to_string();
        assert!(connect_help.contains("--2fa"));
        assert!(connect_help.contains("--2fa-stdin"));

        let man = String::from_utf8(man_page().expect("man page")).expect("UTF-8 man");
        let man_plain = man.replace("\\-", "-");
        for term in [
            "2fa",
            "init",
            "rotate",
            "bind",
            "unbind",
            "lock",
            "unlock",
            "--2fa",
            "--2fa-stdin",
        ] {
            assert!(man_plain.contains(term), "man page missing {term}");
        }
        for shell in [Shell::Bash, Shell::Zsh, Shell::Fish] {
            let script = completion_script_string(shell);
            for term in ["2fa", "lock", "unlock", "2fa-stdin"] {
                assert!(script.contains(term), "{shell:?} completion missing {term}");
            }
        }
    }

    #[test]
    fn help_and_completions_offline_include_totp_and_start_no_daemon() {
        let env = TestEnv::new();
        for args in [
            vec!["--help"],
            vec!["2fa", "--help"],
            vec!["2fa", "init", "--help"],
            vec!["2fa", "rotate", "--help"],
            vec!["listen", "--help"],
            vec!["connect", "--help"],
            vec!["lock", "--help"],
            vec!["unlock", "--help"],
        ] {
            let out = env.run(&args);
            assert_eq!(out.status.code(), Some(0), "args {args:?}");
            let (stdout, stderr) = output_text(&out);
            assert!(stderr.is_empty(), "args {args:?} stderr: {stderr}");
            assert!(stdout.contains("Usage"));
        }
        for shell in ["bash", "zsh", "fish"] {
            let out = env.run(&["completions", "--shell", shell]);
            assert_eq!(out.status.code(), Some(0), "shell {shell}");
            let (stdout, stderr) = output_text(&out);
            assert!(stderr.is_empty(), "shell {shell} stderr: {stderr}");
            assert!(stdout.contains("2fa"), "shell {shell} missing 2fa");
            assert!(
                stdout.contains("2fa-stdin"),
                "shell {shell} missing 2fa-stdin"
            );
            assert!(stdout.contains("lock"), "shell {shell} missing lock");
            assert!(stdout.contains("unlock"), "shell {shell} missing unlock");
        }
        assert!(!env.runtime_dir.join("mxcat").exists());
    }

    #[test]
    fn management_commands_without_controlling_tty_fail_before_daemon() {
        let env = TestEnv::new();
        for args in [
            vec!["--json", "2fa", "init", "-n", "work"],
            vec!["--json", "2fa", "verify", "-n", "work"],
            vec!["--json", "2fa", "rotate", "-n", "work"],
            vec!["--json", "2fa", "remove", "-n", "work"],
            vec![
                "--json", "2fa", "bind", "--name", "open", "--factor", "work",
            ],
            vec!["--json", "2fa", "unbind", "--name", "open"],
            vec!["--json", "unlock"],
        ] {
            let mut command = if std::path::Path::new("/usr/bin/setsid").exists()
                || std::path::Path::new("/bin/setsid").exists()
            {
                let mut cmd = Command::new("setsid");
                cmd.arg(mxcat_bin());
                cmd
            } else {
                Command::new(mxcat_bin())
            };
            env.configure_command(&mut command);
            command.env(
                "PATH",
                std::env::var("PATH").unwrap_or_else(|_| "/usr/local/bin:/usr/bin:/bin".into()),
            );
            let output = command
                .args(&args)
                .stdin(Stdio::null())
                .output()
                .expect("run mxcat");
            let event = assert_error_json(&output, "AUTH_INPUT_REQUIRED", 10);
            assert!(event["recovery"].as_str().unwrap().contains("--2fa-stdin"));
            assert!(!env.runtime_dir.join("mxcat").exists());
        }
    }

    struct ListState {
        ping_calls: usize,
        list_required: Vec<String>,
        list_calls: usize,
        listen_totp: Vec<(String, Option<String>)>,
        connect_totp: Vec<(String, bool)>,
        plain_listen: Vec<String>,
        plain_connect: Vec<String>,
        lock_calls: usize,
        unlock_calls: usize,
    }

    fn spawn_list_server(
        rt: &tokio::runtime::Runtime,
        env: &TestEnv,
        include_feature: bool,
        list_result: IpcResult,
    ) -> (Arc<Mutex<ListState>>, JoinHandle<()>) {
        let paths = env.paths("default");
        paths.prepare_runtime().expect("runtime paths");
        let socket_path = paths.socket_path.clone();
        let _ = std::fs::remove_file(&socket_path);
        let listener = rt
            .block_on(async { tokio::net::UnixListener::bind(&socket_path) })
            .expect("bind fake socket");
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&socket_path, std::fs::Permissions::from_mode(0o600))
            .expect("socket mode");
        let state = Arc::new(Mutex::new(ListState {
            ping_calls: 0,
            list_required: Vec::new(),
            list_calls: 0,
            listen_totp: Vec::new(),
            connect_totp: Vec::new(),
            plain_listen: Vec::new(),
            plain_connect: Vec::new(),
            lock_calls: 0,
            unlock_calls: 0,
        }));
        let task_state = state.clone();
        let task = rt.spawn(async move {
            let features: Vec<String> = if include_feature {
                vec![
                    "forwarding.v1".into(),
                    "authz.device.v1".into(),
                    "authz.totp-v1".into(),
                ]
            } else {
                vec!["forwarding.v1".into(), "authz.device.v1".into()]
            };
            while let Ok((mut stream, _)) = listener.accept().await {
                let state = task_state.clone();
                let features = features.clone();
                let list_result = list_result.clone();
                tokio::spawn(async move {
                    while let Ok(body) = read_frame_bytes(&mut stream).await {
                        let Ok(frame) = mxcat_runtime::decode_client_request_frame(&body) else {
                            break;
                        };
                        let response = match frame.request {
                            IpcRequest::Ping => {
                                state.lock().unwrap().ping_calls += 1;
                                IpcResponse::Ok {
                                    result: IpcResult::Pong {
                                        server_version: "0.1.0".into(),
                                        protocol: 1,
                                        supported_features: features.clone(),
                                    },
                                }
                            }
                            IpcRequest::TotpList => {
                                let mut guard = state.lock().unwrap();
                                guard.list_calls += 1;
                                guard.list_required = frame.required_features.clone();
                                IpcResponse::Ok {
                                    result: list_result.clone(),
                                }
                            }
                            IpcRequest::Lock => {
                                state.lock().unwrap().lock_calls += 1;
                                IpcResponse::Ok {
                                    result: IpcResult::Locked,
                                }
                            }
                            IpcRequest::Unlock { .. } => {
                                state.lock().unwrap().unlock_calls += 1;
                                IpcResponse::Ok {
                                    result: IpcResult::Unlocked {
                                        user: None,
                                        device: None,
                                        homeserver: None,
                                    },
                                }
                            }
                            IpcRequest::Listen { job } => {
                                state.lock().unwrap().plain_listen.push(job.name);
                                IpcResponse::Error {
                                    error: IpcError::invalid_request("captured listen"),
                                }
                            }
                            IpcRequest::Connect { job } => {
                                state.lock().unwrap().plain_connect.push(job.name);
                                IpcResponse::Error {
                                    error: IpcError::invalid_request("captured connect"),
                                }
                            }
                            IpcRequest::ListenTotp { job, factor } => {
                                state.lock().unwrap().listen_totp.push((job.name, factor));
                                IpcResponse::Error {
                                    error: IpcError::invalid_request("captured listen_totp"),
                                }
                            }
                            IpcRequest::ConnectTotp { job, stdin } => {
                                state.lock().unwrap().connect_totp.push((job.name, stdin));
                                IpcResponse::Error {
                                    error: IpcError::invalid_request("captured connect_totp"),
                                }
                            }
                            _ => IpcResponse::Error {
                                error: IpcError::invalid_request("unexpected fake request"),
                            },
                        };
                        let response = ResponseFrame {
                            protocol: 1,
                            id: frame.id,
                            response,
                        };
                        let Ok(bytes) = encode_frame(&response) else {
                            break;
                        };
                        if stream.write_all(&bytes).await.is_err() || stream.flush().await.is_err()
                        {
                            break;
                        }
                    }
                });
            }
        });
        (state, task)
    }

    #[test]
    fn totp_list_lock_and_job_ipc_mapping_with_capability_check() {
        let env = TestEnv::new();
        let rt = build_rt();
        let list_result = IpcResult::TotpList {
            vault_state: "unlocked".into(),
            backend: "passphrase".into(),
            installation_id: Some("opaque".into()),
            profiles: vec![TotpProfileSummary {
                name: "work".into(),
                generation: 1,
                bound_services: vec!["opencode".into()],
                state: "active".into(),
            }],
            bindings: vec![TotpBindingInfo {
                service: "opencode".into(),
                factor: Some("work".into()),
                installation_id: Some("opaque".into()),
                factor_generation: Some(1),
                policy_generation: Some(1),
                state: "bound".into(),
            }],
            clock_jump_warning: None,
        };
        let (state, server) = spawn_list_server(&rt, &env, true, list_result);

        let list = env.run(&["--json", "2fa", "list"]);
        assert_eq!(list.status.code(), Some(0), "{:?}", output_text(&list));
        let (stdout, stderr) = output_text(&list);
        assert!(stderr.is_empty(), "stderr: {stderr}");
        let events = json_lines(&stdout);
        assert_eq!(events.len(), 1);
        assert_eq!(events[0]["action"].as_str(), Some("2fa"));
        let message = events[0]["message"].as_str().unwrap();
        assert!(message.contains("unlocked"));
        assert!(message.contains("profile work generation 1"));
        assert!(message.contains("binding opencode factor work"));
        assert!(!stdout.contains("installation-opaque"));
        {
            let guard = state.lock().unwrap();
            assert_eq!(guard.list_calls, 1);
            assert!(
                guard
                    .list_required
                    .iter()
                    .any(|feature| feature == "authz.totp-v1")
            );
        }

        // Human rendering.
        let human = env.run(&["2fa", "list"]);
        assert_eq!(human.status.code(), Some(0));
        let (stdout, stderr) = output_text(&human);
        assert!(stderr.is_empty());
        assert!(stdout.contains("2fa:"));
        assert!(stdout.contains("opencode"));

        // Lock requires the TOTP capability ping before sending Lock.
        let lock = env.run(&["--json", "lock"]);
        assert_eq!(lock.status.code(), Some(0), "{:?}", output_text(&lock));
        let (stdout, stderr) = output_text(&lock);
        assert!(stderr.is_empty());
        let events = json_lines(&stdout);
        assert_eq!(events[0]["action"].as_str(), Some("lock"));
        assert!(events[0]["message"].as_str().unwrap().contains("locked"));
        {
            let guard = state.lock().unwrap();
            assert_eq!(guard.ping_calls, 3, "list x2 plus lock capability ping");
            assert_eq!(guard.lock_calls, 1);
        }

        // listen/connect TOTP mapping preserves bare service-name resolution,
        // explicit =factor values and --2fa-stdin.
        for (args, expected_factor) in [
            (
                vec![
                    "--json",
                    "listen",
                    "foo",
                    "-p",
                    "4096",
                    "--no-stun",
                    "--turn",
                    "off",
                    "--2fa",
                ],
                Some("foo".to_owned()),
            ),
            (
                vec![
                    "--json",
                    "listen",
                    "foo",
                    "-p",
                    "4096",
                    "--no-stun",
                    "--turn",
                    "off",
                    "--2fa=work",
                ],
                Some("work".to_owned()),
            ),
        ] {
            let out = env.run(&args);
            assert_eq!(out.status.code(), Some(2), "args {args:?}");
            let stderr = output_text(&out).1;
            assert!(stderr.contains("INVALID_REQUEST"));
            let guard = state.lock().unwrap();
            assert_eq!(
                guard.listen_totp.last(),
                Some(&("foo".to_owned(), expected_factor))
            );
        }
        let out = env.run(&[
            "--json",
            "connect",
            "foo",
            "-p",
            "8080",
            "--no-stun",
            "--turn",
            "off",
            "--2fa-stdin",
        ]);
        assert_eq!(out.status.code(), Some(2));
        assert_eq!(
            state.lock().unwrap().connect_totp.last(),
            Some(&("foo".to_owned(), true))
        );
        let out = env.run(&[
            "--json",
            "connect",
            "foo",
            "-p",
            "8080",
            "--no-stun",
            "--turn",
            "off",
            "--2fa",
        ]);
        assert_eq!(out.status.code(), Some(2));
        assert_eq!(
            state.lock().unwrap().connect_totp.last(),
            Some(&("foo".to_owned(), false))
        );

        let connect_calls = state.lock().unwrap().connect_totp.len();
        let explicit = env.run(&[
            "--json",
            "connect",
            "foo",
            "-p",
            "8080",
            "--no-stun",
            "--turn",
            "off",
            "--2fa=work",
        ]);
        let event = assert_error_json(&explicit, "INVALID_ARGUMENT", 2);
        assert!(
            event["message"].as_str().unwrap().contains("bare `--2fa`"),
            "event: {event}"
        );
        assert_eq!(
            state.lock().unwrap().connect_totp.len(),
            connect_calls,
            "explicit connect factor must be rejected before IPC"
        );

        server.abort();
    }

    #[test]
    fn lock_unlock_and_plain_jobs_capability_boundary() {
        let env = TestEnv::new();
        let rt = build_rt();
        let list_result = IpcResult::TotpList {
            vault_state: "unsupported".into(),
            backend: "unavailable".into(),
            installation_id: None,
            profiles: Vec::new(),
            bindings: Vec::new(),
            clock_jump_warning: None,
        };
        let (state, server) = spawn_list_server(&rt, &env, false, list_result);
        let lock = env.run(&["--json", "lock"]);
        let _ = assert_error_json(&lock, "AUTH_UNSUPPORTED", 10);
        {
            let guard = state.lock().unwrap();
            assert_eq!(guard.ping_calls, 1);
            assert_eq!(
                guard.lock_calls, 0,
                "lock must not be sent without capability"
            );
        }
        let (code, output) = run_on_pty(&env, &["--json", "unlock"], b"");
        assert_eq!(code, Some(10), "unlock output: {output}");
        assert!(output.contains("AUTH_UNSUPPORTED"), "{output}");
        {
            let guard = state.lock().unwrap();
            assert_eq!(guard.ping_calls, 2);
            assert_eq!(
                guard.unlock_calls, 0,
                "unlock must not be sent without capability"
            );
        }
        // Plain Matrix jobs skip the CLI capability probe (documented
        // exclusion); the daemon owns sticky-policy fail-closed enforcement.
        let plain_listen = env.run(&[
            "--json",
            "listen",
            "foo",
            "-p",
            "4096",
            "--no-stun",
            "--turn",
            "off",
        ]);
        assert_eq!(plain_listen.status.code(), Some(2));
        assert!(output_text(&plain_listen).1.contains("INVALID_REQUEST"));
        let plain_connect = env.run(&[
            "--json",
            "connect",
            "foo",
            "-p",
            "8080",
            "--no-stun",
            "--turn",
            "off",
        ]);
        assert_eq!(plain_connect.status.code(), Some(2));
        assert!(output_text(&plain_connect).1.contains("INVALID_REQUEST"));
        {
            let guard = state.lock().unwrap();
            assert_eq!(
                guard.ping_calls, 2,
                "plain jobs must not ping TOTP capability"
            );
            assert_eq!(guard.plain_listen, vec!["foo".to_owned()]);
            assert_eq!(guard.plain_connect, vec!["foo".to_owned()]);
            assert!(guard.listen_totp.is_empty());
            assert!(guard.connect_totp.is_empty());
        }
        server.abort();

        // With the capability present, lock and unlock each preflight then map.
        let env = TestEnv::new();
        let (state, server) = spawn_list_server(
            &rt,
            &env,
            true,
            IpcResult::TotpList {
                vault_state: "unlocked".into(),
                backend: "passphrase".into(),
                installation_id: None,
                profiles: Vec::new(),
                bindings: Vec::new(),
                clock_jump_warning: None,
            },
        );
        let lock = env.run(&["--json", "lock"]);
        assert_eq!(lock.status.code(), Some(0), "{:?}", output_text(&lock));
        let (code, output) = run_on_pty(&env, &["--json", "unlock"], b"SYNTHETIC-PASS\n");
        assert_eq!(code, Some(0), "unlock output: {output}");
        {
            let guard = state.lock().unwrap();
            assert_eq!(guard.ping_calls, 2);
            assert_eq!(guard.lock_calls, 1);
            assert_eq!(guard.unlock_calls, 1);
        }
        server.abort();
    }

    #[test]
    fn totp_list_clock_jump_warning_is_shown_locally_without_secrets() {
        let env = TestEnv::new();
        let rt = build_rt();
        let warning_text = "TOTP wall-clock jump detected; rate limits use monotonic time";
        let list_result = IpcResult::TotpList {
            vault_state: "unlocked".into(),
            backend: "passphrase".into(),
            installation_id: None,
            profiles: Vec::new(),
            bindings: Vec::new(),
            clock_jump_warning: Some(warning_text.into()),
        };
        let (state, server) = spawn_list_server(&rt, &env, true, list_result);

        let json_output = env.run(&["--json", "2fa", "list"]);
        assert_eq!(
            json_output.status.code(),
            Some(0),
            "{:?}",
            output_text(&json_output)
        );
        let (stdout, stderr) = output_text(&json_output);
        assert!(stderr.is_empty(), "stderr: {stderr}");
        let events = json_lines(&stdout);
        assert_eq!(events.len(), 2, "events: {stdout}");
        assert_eq!(events[0]["action"].as_str(), Some("2fa"));
        assert_eq!(events[1]["action"].as_str(), Some("warning"));
        assert_eq!(events[1]["message"].as_str(), Some(warning_text));

        let human = env.run(&["2fa", "list"]);
        assert_eq!(human.status.code(), Some(0));
        let (stdout, stderr) = output_text(&human);
        assert!(stderr.is_empty());
        assert!(stdout.contains(warning_text), "stdout: {stdout}");
        assert_eq!(state.lock().unwrap().list_calls, 2);
        server.abort();
    }

    #[test]
    fn missing_daemon_capability_rejects_totp_before_request() {
        let env = TestEnv::new();
        let rt = build_rt();
        let (state, server) = spawn_list_server(
            &rt,
            &env,
            false,
            IpcResult::TotpList {
                vault_state: "unsupported".into(),
                backend: "unavailable".into(),
                installation_id: None,
                profiles: Vec::new(),
                bindings: Vec::new(),
                clock_jump_warning: None,
            },
        );
        let out = env.run(&["--json", "2fa", "list"]);
        let event = assert_error_json(&out, "AUTH_UNSUPPORTED", 10);
        assert!(event["message"].as_str().unwrap().contains("authz.totp-v1"));
        let guard = state.lock().unwrap();
        assert_eq!(
            guard.list_calls, 0,
            "must not send TotpList without capability"
        );
        drop(guard);
        server.abort();
    }

    struct ChallengeState {
        connect_calls: Vec<(String, bool)>,
        responds: Vec<(String, String, String)>,
        nonce: String,
    }

    trait FrameOut {
        fn frame_bytes(&self) -> Result<Vec<u8>, IpcError>;
    }

    impl FrameOut for ResponseFrame {
        fn frame_bytes(&self) -> Result<Vec<u8>, IpcError> {
            encode_frame(self)
        }
    }

    impl FrameOut for EventFrame {
        fn frame_bytes(&self) -> Result<Vec<u8>, IpcError> {
            encode_frame(self)
        }
    }

    async fn send_frame<T: FrameOut>(stream: &mut tokio::net::UnixStream, frame: &T) -> bool {
        let Ok(bytes) = frame.frame_bytes() else {
            return false;
        };
        stream.write_all(&bytes).await.is_ok() && stream.flush().await.is_ok()
    }

    fn spawn_challenge_server(
        rt: &tokio::runtime::Runtime,
        env: &TestEnv,
        challenge: bool,
    ) -> (Arc<Mutex<ChallengeState>>, JoinHandle<()>) {
        let paths = env.paths("default");
        paths.prepare_runtime().expect("runtime paths");
        let socket_path = paths.socket_path.clone();
        let _ = std::fs::remove_file(&socket_path);
        let listener = rt
            .block_on(async { tokio::net::UnixListener::bind(&socket_path) })
            .expect("bind fake socket");
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&socket_path, std::fs::Permissions::from_mode(0o600))
            .expect("socket mode");
        let state = Arc::new(Mutex::new(ChallengeState {
            connect_calls: Vec::new(),
            responds: Vec::new(),
            nonce: SYNTHETIC_NONCE.to_owned(),
        }));
        let task_state = state.clone();
        let task = rt.spawn(async move {
            let state = task_state;
            let Ok((mut stream, _)) = listener.accept().await else {
                return;
            };
            let features = vec![
                "forwarding.v1".to_owned(),
                "authz.device.v1".to_owned(),
                "authz.totp-v1".to_owned(),
            ];
            loop {
                let Ok(body) = read_frame_bytes(&mut stream).await else {
                    break;
                };
                let Ok(frame) = mxcat_runtime::decode_client_request_frame(&body) else {
                    break;
                };
                let response = match frame.request {
                    IpcRequest::Ping => IpcResponse::Ok {
                        result: IpcResult::Pong {
                            server_version: "0.1.0".into(),
                            protocol: 1,
                            supported_features: features.clone(),
                        },
                    },
                    IpcRequest::ConnectTotp { job, stdin } => {
                        state
                            .lock()
                            .unwrap()
                            .connect_calls
                            .push((job.name.clone(), stdin));
                        IpcResponse::Ok {
                            result: IpcResult::JobAccepted {
                                job: "c1".into(),
                                name: job.name,
                                role: "connect".into(),
                            },
                        }
                    }
                    IpcRequest::Connect { job } => {
                        state
                            .lock()
                            .unwrap()
                            .connect_calls
                            .push((job.name.clone(), false));
                        IpcResponse::Ok {
                            result: IpcResult::JobAccepted {
                                job: "c1".into(),
                                name: job.name,
                                role: "connect".into(),
                            },
                        }
                    }
                    IpcRequest::Attach { job } => {
                        let response = IpcResponse::Ok {
                            result: IpcResult::Attached { job },
                        };
                        let response_frame = ResponseFrame {
                            protocol: 1,
                            id: frame.id.clone(),
                            response,
                        };
                        if !send_frame(&mut stream, &response_frame).await {
                            break;
                        }
                        if challenge {
                            let nonce = state.lock().unwrap().nonce.clone();
                            let event = EventFrame {
                                protocol: 1,
                                event: IpcEvent::TotpChallenge {
                                    job: "c1".into(),
                                    service: "foo".into(),
                                    method: "totp-v1".into(),
                                    nonce,
                                    remaining_ms: 5_000,
                                },
                            };
                            if !send_frame(&mut stream, &event).await {
                                break;
                            }
                        } else {
                            let event = EventFrame {
                                protocol: 1,
                                event: IpcEvent::JobEnded {
                                    job: "c1".into(),
                                    status: "failed".into(),
                                    error: Some(IpcError::invalid_request(
                                        "listener does not require TOTP; input was not consumed",
                                    )),
                                },
                            };
                            if !send_frame(&mut stream, &event).await {
                                break;
                            }
                        }
                        continue;
                    }
                    IpcRequest::TotpRespond { job, nonce, code } => {
                        state.lock().unwrap().responds.push((
                            job.clone(),
                            nonce,
                            code.expose().to_owned(),
                        ));
                        let response = ResponseFrame {
                            protocol: 1,
                            id: frame.id.clone(),
                            response: IpcResponse::Ok {
                                result: IpcResult::TotpResponded { job },
                            },
                        };
                        if !send_frame(&mut stream, &response).await {
                            break;
                        }
                        let ready = EventFrame {
                            protocol: 1,
                            event: IpcEvent::Ready {
                                job: "c1".into(),
                                name: "foo".into(),
                                role: "connect".into(),
                                local: Some("127.0.0.1:8080".into()),
                                peer: Some("WORK_ID".into()),
                                path: Some("direct".into()),
                            },
                        };
                        let ended = EventFrame {
                            protocol: 1,
                            event: IpcEvent::JobEnded {
                                job: "c1".into(),
                                status: "ended".into(),
                                error: None,
                            },
                        };
                        if !send_frame(&mut stream, &ready).await
                            || !send_frame(&mut stream, &ended).await
                        {
                            break;
                        }
                        break;
                    }
                    _ => IpcResponse::Error {
                        error: IpcError::invalid_request("unexpected fake request"),
                    },
                };
                let frame = ResponseFrame {
                    protocol: 1,
                    id: frame.id,
                    response,
                };
                if !send_frame(&mut stream, &frame).await {
                    break;
                }
            }
        });
        (state, task)
    }

    fn write_input_file(env: &TestEnv, bytes: &[u8]) -> (PathBuf, std::fs::File) {
        static NEXT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        let path = env.base.join(format!(
            "totp-stdin-{}",
            NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
        ));
        std::fs::write(&path, bytes).expect("write stdin file");
        let file = std::fs::OpenOptions::new()
            .read(true)
            .open(&path)
            .expect("open stdin file");
        (path, file)
    }

    fn run_connect_with_stdin(
        env: &TestEnv,
        input: &[u8],
        args: &[&str],
    ) -> (std::process::Output, std::fs::File) {
        let (_path, file) = write_input_file(env, input);
        let mut command = Command::new(mxcat_bin());
        env.configure_command(&mut command);
        let output = command
            .args(args)
            .stdin(Stdio::from(file.try_clone().expect("clone stdin file")))
            .output()
            .expect("run mxcat");
        (output, file)
    }

    fn connect_args() -> Vec<&'static str> {
        vec![
            "--json",
            "connect",
            "foo",
            "-p",
            "8080",
            "--no-stun",
            "--turn",
            "off",
            "--2fa-stdin",
        ]
    }

    #[test]
    fn stdin_challenge_flow_accepts_exact_lines_and_never_leaks_secrets() {
        let env = TestEnv::new();
        let rt = build_rt();

        for (input, expected) in [
            (b"012345\n".as_slice(), "012345"),
            (b"012345\r\n".as_slice(), "012345"),
            (b"012345".as_slice(), "012345"),
            (b"000123\n".as_slice(), "000123"),
        ] {
            let (state, server) = spawn_challenge_server(&rt, &env, true);
            let (output, _file) = run_connect_with_stdin(&env, input, &connect_args());
            let (stdout, stderr) = output_text(&output);
            assert_eq!(
                output.status.code(),
                Some(0),
                "input {input:?} stdout={stdout} stderr={stderr}"
            );
            assert!(
                !stdout.contains(expected) && !stderr.contains(expected),
                "code leaked for {input:?}: stdout={stdout} stderr={stderr}"
            );
            assert!(
                !stdout.contains(SYNTHETIC_NONCE) && !stderr.contains(SYNTHETIC_NONCE),
                "nonce leaked"
            );
            assert!(
                stderr.is_empty() || !stderr.contains("012345"),
                "unexpected stderr: {stderr}"
            );
            let guard = state.lock().unwrap();
            assert_eq!(guard.connect_calls, vec![("foo".to_owned(), true)]);
            assert_eq!(
                guard.responds,
                vec![(
                    "c1".to_owned(),
                    SYNTHETIC_NONCE.to_owned(),
                    expected.to_owned()
                )]
            );
            drop(guard);
            server.abort();
        }
    }

    #[test]
    fn stdin_challenge_flow_rejects_bad_input_without_respond_retry_or_leak() {
        let env = TestEnv::new();
        let rt = build_rt();

        for input in [
            b"".as_slice(),
            b"12345",
            b"12345\n",
            b"1234567\n",
            b"12345678901234567890\n",
            b" 123456\n",
            b"123456 \n",
            b"+123456\n",
            b"-123456\n",
            b"12 456\n",
            b"12345a\n",
            b"12345.6\n",
            b"\xef\xbc\x91\xef\xbc\x92\xef\xbc\x93\xef\xbc\x94\xef\xbc\x95\xef\xbc\x96\n",
            b"\xd9\xa1\xd9\xa2\xd9\xa3\xd9\xa4\xd9\xa5\xd9\xa6\n",
            b"\n",
            b"123456\r",
            b"123456\rX\n",
        ] {
            let (state, server) = spawn_challenge_server(&rt, &env, true);
            let (output, _file) = run_connect_with_stdin(&env, input, &connect_args());
            let (stdout, stderr) = output_text(&output);
            assert_eq!(
                output.status.code(),
                Some(2),
                "input {input:?} stdout={stdout} stderr={stderr}"
            );
            assert!(stdout.is_empty(), "unexpected stdout: {stdout}");
            assert!(stderr.contains("INVALID_REQUEST"), "stderr: {stderr}");
            assert!(!stderr.contains(SYNTHETIC_NONCE));
            if !input.is_empty() {
                let lossy = String::from_utf8_lossy(input);
                let trimmed = lossy.trim_end_matches(['\r', '\n']);
                if trimmed.len() >= 5 {
                    assert!(
                        !stderr.contains(trimmed),
                        "input leaked for {input:?}: {stderr}"
                    );
                }
            }
            let guard = state.lock().unwrap();
            assert!(
                guard.responds.is_empty(),
                "malformed input must not send TotpRespond: {:?}",
                guard.responds
            );
            drop(guard);
            server.abort();
        }
    }

    #[test]
    fn stdin_is_not_consumed_when_listener_requires_no_code() {
        let env = TestEnv::new();
        let rt = build_rt();
        let (state, server) = spawn_challenge_server(&rt, &env, false);
        let (_path, mut file) = write_input_file(&env, b"012345\n");
        let mut command = Command::new(mxcat_bin());
        env.configure_command(&mut command);
        let output = command
            .args(connect_args())
            .stdin(Stdio::from(file.try_clone().expect("clone stdin file")))
            .output()
            .expect("run mxcat");
        let (stdout, stderr) = output_text(&output);
        assert_eq!(output.status.code(), Some(2), "stderr: {stderr}");
        assert!(stdout.is_empty());
        assert!(stderr.contains("INVALID_REQUEST"));
        let mut remaining = String::new();
        file.read_to_string(&mut remaining)
            .expect("read remaining stdin");
        assert_eq!(
            remaining, "012345\n",
            "stdin was consumed before a challenge"
        );
        assert!(state.lock().unwrap().responds.is_empty());
        server.abort();
    }

    #[test]
    fn interactive_challenge_without_tty_fails_with_input_required() {
        let env = TestEnv::new();
        let rt = build_rt();
        let (state, server) = spawn_challenge_server(&rt, &env, true);
        let args = [
            "--json",
            "connect",
            "foo",
            "-p",
            "8080",
            "--no-stun",
            "--turn",
            "off",
        ];
        let mut command = if std::path::Path::new("/usr/bin/setsid").exists()
            || std::path::Path::new("/bin/setsid").exists()
        {
            let mut cmd = Command::new("setsid");
            cmd.arg(mxcat_bin());
            cmd
        } else {
            Command::new(mxcat_bin())
        };
        env.configure_command(&mut command);
        command.env(
            "PATH",
            std::env::var("PATH").unwrap_or_else(|_| "/usr/local/bin:/usr/bin:/bin".into()),
        );
        let output = command
            .args(args)
            .stdin(Stdio::null())
            .output()
            .expect("run mxcat");
        let (stdout, stderr) = output_text(&output);
        assert_eq!(
            output.status.code(),
            Some(10),
            "stdout={stdout} stderr={stderr}"
        );
        let events = json_lines(&stderr);
        assert_eq!(events.len(), 1, "stderr: {stderr}");
        assert_eq!(events[0]["code"].as_str(), Some("AUTH_INPUT_REQUIRED"));
        assert!(
            events[0]["message"]
                .as_str()
                .unwrap()
                .contains("--2fa-stdin")
        );
        assert!(state.lock().unwrap().responds.is_empty());
        server.abort();
    }

    struct AdminState {
        list_calls: usize,
        unlock_calls: usize,
        unlock_passphrases: Vec<String>,
        lock_init: bool,
        verify_locked: bool,
        remove_locked: bool,
        verify_codes: Vec<String>,
        remove_calls: Vec<(String, bool)>,
        init_calls: usize,
        init_cancels: Vec<(String, String)>,
        init_confirms: Vec<String>,
        bind_reauth: Vec<Option<String>>,
        unbind_reauth: Vec<(Option<String>, bool)>,
        rotate_reauth: Vec<Option<String>>,
        qr_calls: usize,
        confirm_codes: Vec<String>,
    }

    fn spawn_admin_server(
        rt: &tokio::runtime::Runtime,
        env: &TestEnv,
        backend: &'static str,
    ) -> (Arc<Mutex<AdminState>>, JoinHandle<()>) {
        spawn_admin_server_with_qr(rt, env, backend, b"SYNTHETIC-QR\n")
    }

    fn spawn_admin_server_with_qr(
        rt: &tokio::runtime::Runtime,
        env: &TestEnv,
        backend: &'static str,
        qr_payload: &[u8],
    ) -> (Arc<Mutex<AdminState>>, JoinHandle<()>) {
        let paths = env.paths("default");
        paths.prepare_runtime().expect("runtime paths");
        let socket_path = paths.socket_path.clone();
        let _ = std::fs::remove_file(&socket_path);
        let listener = rt
            .block_on(async { tokio::net::UnixListener::bind(&socket_path) })
            .expect("bind fake admin socket");
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&socket_path, std::fs::Permissions::from_mode(0o600))
            .expect("socket mode");
        let state = Arc::new(Mutex::new(AdminState {
            list_calls: 0,
            unlock_calls: 0,
            unlock_passphrases: Vec::new(),
            lock_init: false,
            verify_locked: false,
            remove_locked: false,
            verify_codes: Vec::new(),
            remove_calls: Vec::new(),
            init_calls: 0,
            init_cancels: Vec::new(),
            init_confirms: Vec::new(),
            bind_reauth: Vec::new(),
            unbind_reauth: Vec::new(),
            rotate_reauth: Vec::new(),
            qr_calls: 0,
            confirm_codes: Vec::new(),
        }));
        let task_state = state.clone();
        let qr_payload = qr_payload.to_vec();
        let task = rt.spawn(async move {
            let features = vec![
                "forwarding.v1".into(),
                "authz.device.v1".into(),
                "authz.totp-v1".into(),
            ];
            while let Ok((mut stream, _)) = listener.accept().await {
                let state = task_state.clone();
                let features = features.clone();
                let qr_payload = qr_payload.clone();
                tokio::spawn(async move {
                    while let Ok(body) = read_frame_bytes(&mut stream).await {
                        let Ok(frame) = mxcat_runtime::decode_client_request_frame(&body) else {
                            break;
                        };
                        let frame_id = frame.id.clone();
                        let mut private_frame = None;
                        let response = match frame.request {
                            IpcRequest::Ping => IpcResponse::Ok {
                                result: IpcResult::Pong {
                                    server_version: "0.1.0".into(),
                                    protocol: 1,
                                    supported_features: features.clone(),
                                },
                            },
                            IpcRequest::TotpList => {
                                state.lock().unwrap().list_calls += 1;
                                IpcResponse::Ok {
                                    result: IpcResult::TotpList {
                                        vault_state: "unlocked".into(),
                                        backend: backend.into(),
                                        installation_id: Some("opaque".into()),
                                        profiles: Vec::new(),
                                        bindings: Vec::new(),
                                        clock_jump_warning: None,
                                    },
                                }
                            }
                            IpcRequest::TotpInit { name, .. } => {
                                let mut guard = state.lock().unwrap();
                                guard.init_calls += 1;
                                if guard.lock_init {
                                    IpcResponse::Error {
                                        error: IpcError::new(
                                            "STORE_LOCKED",
                                            "profile store is locked",
                                            mxcat_core::ExitStatus::LoginOrTrustRequired,
                                            false,
                                        ),
                                    }
                                } else {
                                    IpcResponse::Ok {
                                        result: IpcResult::TotpEnrollmentStarted {
                                            enrollment_id: "c".repeat(32),
                                            nonce: "d".repeat(32),
                                            name,
                                            expires_in_ms: 300_000,
                                            warning: None,
                                        },
                                    }
                                }
                            }
                            IpcRequest::Unlock { passphrase } => {
                                let mut guard = state.lock().unwrap();
                                guard.unlock_calls += 1;
                                guard
                                    .unlock_passphrases
                                    .push(passphrase.expose().to_owned());
                                guard.verify_locked = false;
                                guard.remove_locked = false;
                                IpcResponse::Ok {
                                    result: IpcResult::Unlocked {
                                        user: None,
                                        device: None,
                                        homeserver: None,
                                    },
                                }
                            }
                            IpcRequest::TotpVerify { name, code } => {
                                let mut guard = state.lock().unwrap();
                                guard.verify_codes.push(code.expose().to_owned());
                                if guard.verify_locked {
                                    IpcResponse::Error {
                                        error: IpcError::new(
                                            "STORE_LOCKED",
                                            "profile store is locked",
                                            mxcat_core::ExitStatus::LoginOrTrustRequired,
                                            false,
                                        ),
                                    }
                                } else {
                                    IpcResponse::Ok {
                                        result: IpcResult::TotpVerified { name },
                                    }
                                }
                            }
                            IpcRequest::TotpRemove {
                                name,
                                code,
                                confirmed,
                            } => {
                                let mut guard = state.lock().unwrap();
                                guard
                                    .remove_calls
                                    .push((code.expose().to_owned(), confirmed));
                                if guard.remove_locked {
                                    IpcResponse::Error {
                                        error: IpcError::new(
                                            "STORE_LOCKED",
                                            "profile store is locked",
                                            mxcat_core::ExitStatus::LoginOrTrustRequired,
                                            false,
                                        ),
                                    }
                                } else {
                                    IpcResponse::Ok {
                                        result: IpcResult::TotpRemoved { name },
                                    }
                                }
                            }
                            IpcRequest::TotpInitCancel {
                                enrollment_id,
                                nonce,
                            } => {
                                state
                                    .lock()
                                    .unwrap()
                                    .init_cancels
                                    .push((enrollment_id.clone(), nonce));
                                IpcResponse::Ok {
                                    result: IpcResult::TotpEnrollmentCancelled { enrollment_id },
                                }
                            }
                            IpcRequest::TotpInitConfirm { code, .. } => {
                                state
                                    .lock()
                                    .unwrap()
                                    .init_confirms
                                    .push(code.expose().to_owned());
                                IpcResponse::Ok {
                                    result: IpcResult::TotpProfile {
                                        name: "work".into(),
                                        generation: 1,
                                        bound_services: Vec::new(),
                                        state: "active".into(),
                                    },
                                }
                            }
                            IpcRequest::TotpBind {
                                service,
                                factor,
                                reauth,
                            } => {
                                state
                                    .lock()
                                    .unwrap()
                                    .bind_reauth
                                    .push(reauth.map(|value| value.expose().to_owned()));
                                IpcResponse::Ok {
                                    result: IpcResult::TotpBound {
                                        service,
                                        factor,
                                        factor_generation: 1,
                                        policy_generation: 1,
                                    },
                                }
                            }
                            IpcRequest::TotpUnbind {
                                service,
                                reauth,
                                confirmed,
                            } => {
                                state.lock().unwrap().unbind_reauth.push((
                                    reauth.map(|value| value.expose().to_owned()),
                                    confirmed,
                                ));
                                IpcResponse::Ok {
                                    result: IpcResult::TotpUnbound { service },
                                }
                            }
                            IpcRequest::TotpRotateBegin { name, reauth, .. } => {
                                state
                                    .lock()
                                    .unwrap()
                                    .rotate_reauth
                                    .push(reauth.map(|value| value.expose().to_owned()));
                                IpcResponse::Ok {
                                    result: IpcResult::TotpEnrollmentStarted {
                                        enrollment_id: "a".repeat(32),
                                        nonce: "b".repeat(32),
                                        name,
                                        expires_in_ms: 300_000,
                                        warning: Some("recovery warning text".into()),
                                    },
                                }
                            }
                            IpcRequest::TotpEnrollmentQr { enrollment_id, .. } => {
                                state.lock().unwrap().qr_calls += 1;
                                let request_id = frame_id.as_str().as_bytes();
                                let enrollment = enrollment_id.as_bytes();
                                let payload = qr_payload.clone();
                                let mut private_body = Vec::new();
                                private_body.extend_from_slice(b"MXCATPV1");
                                private_body.push(1);
                                private_body
                                    .extend_from_slice(&(request_id.len() as u16).to_be_bytes());
                                private_body.extend_from_slice(request_id);
                                private_body
                                    .extend_from_slice(&(enrollment.len() as u16).to_be_bytes());
                                private_body.extend_from_slice(enrollment);
                                private_body
                                    .extend_from_slice(&(payload.len() as u32).to_be_bytes());
                                private_body.extend_from_slice(&payload);
                                let mut raw = Vec::new();
                                raw.extend_from_slice(&(private_body.len() as u32).to_be_bytes());
                                raw.extend_from_slice(&private_body);
                                private_frame = Some(raw);
                                IpcResponse::Ok {
                                    result: IpcResult::TotpEnrollmentQr { enrollment_id },
                                }
                            }
                            IpcRequest::TotpRotateConfirm { code, .. } => {
                                state
                                    .lock()
                                    .unwrap()
                                    .confirm_codes
                                    .push(code.expose().to_owned());
                                IpcResponse::Ok {
                                    result: IpcResult::TotpRotated {
                                        name: "work".into(),
                                        generation: 2,
                                        invalidated_services: Vec::new(),
                                    },
                                }
                            }
                            _ => IpcResponse::Error {
                                error: IpcError::invalid_request("unexpected fake request"),
                            },
                        };
                        if let Some(raw) = private_frame
                            && (stream.write_all(&raw).await.is_err()
                                || stream.flush().await.is_err())
                        {
                            break;
                        }
                        let response = ResponseFrame {
                            protocol: 1,
                            id: frame.id,
                            response,
                        };
                        let Ok(bytes) = encode_frame(&response) else {
                            break;
                        };
                        if stream.write_all(&bytes).await.is_err() || stream.flush().await.is_err()
                        {
                            break;
                        }
                    }
                });
            }
        });
        (state, task)
    }

    #[allow(clippy::zombie_processes)]
    fn run_on_pty(env: &TestEnv, args: &[&str], input: &[u8]) -> (Option<i32>, String) {
        use std::io::Write;
        use std::os::fd::AsFd;
        use std::os::unix::process::CommandExt;

        let pty = nix::pty::openpty(None, None).expect("open pty");
        let master = pty.master;
        let slave = pty.slave;
        let mut command = Command::new(mxcat_bin());
        env.configure_command(&mut command);
        command.env(
            "PATH",
            std::env::var("PATH").unwrap_or_else(|_| "/usr/local/bin:/usr/bin:/bin".into()),
        );
        command.args(args);
        command.stdin(Stdio::from(slave.try_clone().expect("clone slave")));
        command.stdout(Stdio::from(slave.try_clone().expect("clone slave")));
        command.stderr(Stdio::from(slave));
        unsafe {
            command.pre_exec(|| {
                if nix::libc::setsid() < 0 {
                    return Err(std::io::Error::last_os_error());
                }
                if nix::libc::ioctl(0, nix::libc::TIOCSCTTY, 0) != 0 {
                    return Err(std::io::Error::last_os_error());
                }
                Ok(())
            });
        }
        let mut child = command.spawn().expect("spawn mxcat on pty");
        let mut master = std::fs::File::from(master);
        if !input.is_empty() {
            master.write_all(input).expect("write pty input");
            master.flush().expect("flush pty input");
        }
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(20);
        let mut output = Vec::new();
        let mut status = None;
        loop {
            if status.is_none() {
                status = child.try_wait().expect("try_wait mxcat");
            }
            let mut fds = [nix::poll::PollFd::new(
                master.as_fd(),
                nix::poll::PollFlags::POLLIN,
            )];
            let timeout: u16 = if status.is_some() { 20 } else { 50 };
            let ready = nix::poll::poll(&mut fds, nix::poll::PollTimeout::from(timeout))
                .unwrap_or_default();
            if ready > 0 {
                let mut buffer = [0u8; 4096];
                match master.read(&mut buffer) {
                    Ok(0) => {}
                    Ok(count) => output.extend_from_slice(&buffer[..count]),
                    Err(_) => {
                        if status.is_some() {
                            break;
                        }
                    }
                }
            } else if status.is_some() {
                break;
            }
            if std::time::Instant::now() >= deadline {
                let _ = child.kill();
                let _ = child.wait();
                panic!(
                    "mxcat on pty timed out: {}",
                    String::from_utf8_lossy(&output)
                );
            }
        }
        let code = status.and_then(|value| value.code());
        (code, String::from_utf8_lossy(&output).into_owned())
    }

    #[allow(clippy::zombie_processes)]
    fn pty_prompt_restores_echo_on_signal(
        env: &TestEnv,
        args: &[&str],
        prompt_marker: &str,
        signal: nix::sys::signal::Signal,
    ) {
        use std::io::Read;
        use std::os::fd::AsFd;
        use std::os::unix::process::CommandExt;

        let pty = nix::pty::openpty(None, None).expect("open pty");
        let mut master = std::fs::File::from(pty.master);
        let slave = pty.slave;
        let check = slave.try_clone().expect("clone slave");
        let original = nix::sys::termios::tcgetattr(&check).expect("original termios");
        let mut command = Command::new(mxcat_bin());
        env.configure_command(&mut command);
        command.env(
            "PATH",
            std::env::var("PATH").unwrap_or_else(|_| "/usr/local/bin:/usr/bin:/bin".into()),
        );
        command.args(args);
        command.stdin(Stdio::from(slave.try_clone().expect("clone slave")));
        command.stdout(Stdio::from(slave.try_clone().expect("clone slave")));
        command.stderr(Stdio::from(slave));
        unsafe {
            command.pre_exec(|| {
                if nix::libc::setsid() < 0 {
                    return Err(std::io::Error::last_os_error());
                }
                if nix::libc::ioctl(0, nix::libc::TIOCSCTTY, 0) != 0 {
                    return Err(std::io::Error::last_os_error());
                }
                Ok(())
            });
        }
        let mut child = command.spawn().expect("spawn mxcat on pty");
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
        let mut output = Vec::new();
        let prompt_seen = loop {
            let mut fds = [nix::poll::PollFd::new(
                master.as_fd(),
                nix::poll::PollFlags::POLLIN,
            )];
            let ready =
                nix::poll::poll(&mut fds, nix::poll::PollTimeout::from(50u16)).unwrap_or_default();
            if ready > 0 {
                let mut buffer = [0u8; 2048];
                if let Ok(count) = master.read(&mut buffer)
                    && count > 0
                {
                    output.extend_from_slice(&buffer[..count]);
                }
            }
            let termios = nix::sys::termios::tcgetattr(&check).expect("termios while prompting");
            if String::from_utf8_lossy(&output).contains(prompt_marker)
                && !termios
                    .local_flags
                    .contains(nix::sys::termios::LocalFlags::ECHO)
            {
                break true;
            }
            if std::time::Instant::now() >= deadline {
                break false;
            }
        };
        assert!(
            prompt_seen,
            "prompt {prompt_marker:?} did not disable echo: {}",
            String::from_utf8_lossy(&output)
        );
        nix::sys::signal::kill(
            nix::unistd::Pid::from_raw(i32::try_from(child.id()).expect("pid")),
            signal,
        )
        .expect("send signal");
        let exit_deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
        let mut status = None;
        while std::time::Instant::now() < exit_deadline {
            status = child.try_wait().expect("try_wait");
            if status.is_some() {
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(20));
        }
        if status.is_none() {
            let _ = child.kill();
            let _ = child.wait();
            panic!(
                "mxcat did not exit after {signal:?}: {}",
                String::from_utf8_lossy(&output)
            );
        }
        let restored = nix::sys::termios::tcgetattr(&check).expect("termios after signal");
        assert!(
            restored
                .local_flags
                .contains(nix::sys::termios::LocalFlags::ECHO),
            "terminal echo was not restored after {signal:?}: {}",
            String::from_utf8_lossy(&output)
        );
        assert_eq!(
            restored.local_flags, original.local_flags,
            "terminal flags changed after {signal:?}"
        );
    }

    #[test]
    fn cli_prompts_restore_terminal_echo_on_signals() {
        use nix::sys::signal::Signal;
        for signal in [Signal::SIGINT, Signal::SIGTERM, Signal::SIGHUP] {
            let env = TestEnv::new();
            let rt = build_rt();
            let (_state, server) = spawn_admin_server(&rt, &env, "passphrase");
            pty_prompt_restores_echo_on_signal(&env, &["--json", "unlock"], "passphrase", signal);
            pty_prompt_restores_echo_on_signal(
                &env,
                &["--json", "2fa", "verify", "-n", "work"],
                "Authenticator code",
                signal,
            );
            server.abort();
        }
    }

    #[test]
    fn keyring_backend_admin_paths_fail_closed_without_user_presence() {
        let env = TestEnv::new();
        let rt = build_rt();
        let (state, server) = spawn_admin_server(&rt, &env, "keyring");
        let (code, output) = run_on_pty(
            &env,
            &[
                "--json", "2fa", "bind", "--name", "open", "--factor", "work",
            ],
            b"",
        );
        assert_eq!(code, Some(10), "keyring bind output: {output}");
        assert!(output.contains("AUTH_UNSUPPORTED"), "{output}");
        assert!(
            output.contains("user-presence") || output.contains("passphrase-backed"),
            "{output}"
        );
        assert!(!output.contains("Vault passphrase"), "{output}");
        {
            let guard = state.lock().unwrap();
            assert_eq!(guard.list_calls, 1);
            assert!(guard.bind_reauth.is_empty());
        }
        let (code, output) =
            run_on_pty(&env, &["--json", "2fa", "unbind", "--name", "open"], b"y\n");
        assert_eq!(code, Some(10), "keyring unbind output: {output}");
        assert!(output.contains("AUTH_UNSUPPORTED"), "{output}");
        assert!(state.lock().unwrap().unbind_reauth.is_empty());
        let (code, output) = run_on_pty(
            &env,
            &["--json", "2fa", "rotate", "--recovery", "-n", "work"],
            b"",
        );
        assert_eq!(code, Some(10), "keyring recovery output: {output}");
        assert!(output.contains("AUTH_UNSUPPORTED"), "{output}");
        assert!(
            output.contains("passphrase-backed") || output.contains("user-presence"),
            "keyring recovery must name the passphrase-vault requirement: {output}"
        );
        assert!(!output.contains("OS or vault reauthentication"), "{output}");
        {
            let guard = state.lock().unwrap();
            assert_eq!(guard.list_calls, 3);
            assert!(guard.rotate_reauth.is_empty());
            assert_eq!(guard.qr_calls, 0);
            assert!(guard.confirm_codes.is_empty());
        }
        server.abort();
    }

    #[test]
    fn passphrase_backend_admin_path_requires_nonempty_passphrase() {
        let env = TestEnv::new();
        let rt = build_rt();
        let (state, server) = spawn_admin_server(&rt, &env, "passphrase");
        let (code, output) = run_on_pty(
            &env,
            &[
                "--json", "2fa", "bind", "--name", "open", "--factor", "work",
            ],
            b"\n",
        );
        assert_eq!(code, Some(10), "empty passphrase output: {output}");
        assert!(output.contains("Vault passphrase"), "{output}");
        assert!(output.contains("AUTH_INPUT_REQUIRED"), "{output}");
        {
            let guard = state.lock().unwrap();
            assert_eq!(guard.list_calls, 1);
            assert!(guard.bind_reauth.is_empty());
        }
        let (code, output) = run_on_pty(
            &env,
            &[
                "--json", "2fa", "bind", "--name", "open", "--factor", "work",
            ],
            b"SYNTHETIC-PASS\n",
        );
        assert_eq!(code, Some(0), "passphrase bind output: {output}");
        {
            let guard = state.lock().unwrap();
            assert_eq!(guard.list_calls, 2);
            assert_eq!(guard.bind_reauth, vec![Some("SYNTHETIC-PASS".to_owned())]);
        }
        server.abort();
    }

    fn fixture_qr_payload() -> Vec<u8> {
        let fixture_json: serde_json::Value = serde_json::from_str(include_str!(
            "../../../tests/2fa/qr-terminal-renderer-fixture.json"
        ))
        .expect("QR fixture JSON");
        fixture_json["lines"]
            .as_array()
            .expect("fixture lines")
            .iter()
            .map(|line| line.as_str().expect("fixture line"))
            .collect::<Vec<_>>()
            .join("\n")
            .into_bytes()
    }

    #[test]
    fn init_qr_tty_emits_black_on_white_sgr_reset_and_fixture_matrix() {
        let env = TestEnv::new();
        let rt = build_rt();
        let payload = fixture_qr_payload();
        let fixture = String::from_utf8(payload.clone()).expect("fixture UTF-8");
        let (state, server) = spawn_admin_server_with_qr(&rt, &env, "passphrase", &payload);
        let mut session = common::PtySession::spawn_with_size(
            &env,
            &["--json", "2fa", "init", "-n", "work"],
            &[],
            80,
            50,
        );
        assert!(
            session.wait_echo(false, std::time::Duration::from_secs(5)),
            "code prompt did not disable echo: {}",
            session.output_text()
        );
        session.write_input("123456\n");
        let result = session.finish(std::time::Duration::from_secs(10));
        let output = result.output.replace("\r\n", "\n");
        assert_eq!(result.status, Some(0), "output: {output}");
        let warning = mxcat_cli::totp::ENROLLMENT_WARNING;
        let sgr = "\x1b[0;30;47m";
        let reset = "\x1b[0m";
        assert!(
            sgr.starts_with("\x1b[0;"),
            "SGR must reset inherited attributes"
        );
        let sgr_at = output.find(sgr).expect("explicit black-on-white SGR");
        let reset_at = output.find(reset).expect("SGR reset");
        assert!(sgr_at < reset_at, "SGR/reset ordering in {output:?}");
        assert!(
            output[..sgr_at].contains(warning),
            "enrollment warning must precede the QR: {output:?}"
        );
        assert_eq!(
            output[sgr_at + sgr.len()..reset_at].trim_end_matches('\n'),
            fixture,
            "SGR-wrapped terminal body must contain the QR matrix"
        );
        assert!(
            !output.contains("123456"),
            "authenticator code must not be echoed: {output:?}"
        );
        let guard = state.lock().unwrap();
        assert_eq!(guard.init_calls, 1);
        assert_eq!(guard.qr_calls, 1);
        assert_eq!(guard.init_confirms, vec!["123456".to_owned()]);
        assert!(guard.init_cancels.is_empty());
        assert!(guard.confirm_codes.is_empty());
        drop(guard);
        server.abort();
    }

    #[test]
    fn init_qr_tty_narrow_terminal_fails_closed_and_cancels_pending() {
        let env = TestEnv::new();
        let rt = build_rt();
        let payload = fixture_qr_payload();
        let (state, server) = spawn_admin_server_with_qr(&rt, &env, "passphrase", &payload);
        let session = common::PtySession::spawn_with_size(
            &env,
            &["--json", "2fa", "init", "-n", "work"],
            &[],
            20,
            50,
        );
        let result = session.finish(std::time::Duration::from_secs(10));
        let output = result.output;
        assert_eq!(result.status, Some(2), "output: {output}");
        assert!(output.contains("INVALID_REQUEST"), "output: {output}");
        assert!(
            output.contains("width") || output.contains("too small"),
            "narrow terminal error must explain the width guard: {output}"
        );
        assert!(
            !output.contains('█'),
            "narrow terminal must not render QR blocks: {output:?}"
        );
        assert!(
            !output.contains(mxcat_cli::totp::ENROLLMENT_WARNING),
            "width failure must precede the enrollment warning/QR: {output:?}"
        );
        let guard = state.lock().unwrap();
        assert_eq!(guard.qr_calls, 1);
        assert_eq!(guard.init_cancels, vec![("c".repeat(32), "d".repeat(32))]);
        assert!(guard.init_confirms.is_empty());
        drop(guard);
        server.abort();
    }

    #[allow(clippy::zombie_processes)]
    fn run_cli_with_closed_stdout(env: &TestEnv, args: &[&str]) -> (Option<i32>, String) {
        use std::io::Read;
        use std::os::fd::AsFd;
        use std::os::unix::process::CommandExt;
        use std::process::Stdio;

        let winsize = nix::pty::Winsize {
            ws_row: 24,
            ws_col: 80,
            ws_xpixel: 0,
            ws_ypixel: 0,
        };
        let pty = nix::pty::openpty(Some(&winsize), None).expect("openpty");
        let master = pty.master;
        let slave = pty.slave;
        let mut command = Command::new(mxcat_bin());
        env.configure_command(&mut command);
        command.env(
            "PATH",
            std::env::var("PATH").unwrap_or_else(|_| "/usr/local/bin:/usr/bin:/bin".into()),
        );
        command.args(args);
        command.stdin(Stdio::from(slave.try_clone().expect("clone slave")));
        command.stdout(broken_stdout_stdio());
        command.stderr(Stdio::from(slave));
        unsafe {
            command.pre_exec(|| {
                if nix::libc::setsid() < 0 {
                    return Err(std::io::Error::last_os_error());
                }
                if nix::libc::ioctl(0, nix::libc::TIOCSCTTY, 0) != 0 {
                    return Err(std::io::Error::last_os_error());
                }
                Ok(())
            });
        }
        let mut child = command.spawn().expect("spawn mxcat on pty");
        let mut master = std::fs::File::from(master);
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
        let mut output = Vec::new();
        let mut status = None;
        loop {
            if status.is_none() {
                status = child.try_wait().expect("try_wait mxcat");
            }
            let mut fds = [nix::poll::PollFd::new(
                master.as_fd(),
                nix::poll::PollFlags::POLLIN,
            )];
            let timeout: u16 = if status.is_some() { 20 } else { 50 };
            let ready = nix::poll::poll(&mut fds, nix::poll::PollTimeout::from(timeout))
                .unwrap_or_default();
            if ready > 0 {
                let mut buffer = [0u8; 4096];
                match master.read(&mut buffer) {
                    Ok(0) => {}
                    Ok(count) => output.extend_from_slice(&buffer[..count]),
                    Err(_) if status.is_some() => break,
                    Err(_) => {}
                }
            } else if status.is_some() {
                break;
            }
            if std::time::Instant::now() >= deadline {
                let _ = child.kill();
                let _ = child.wait();
                panic!(
                    "mxcat with closed stdout timed out: {}",
                    String::from_utf8_lossy(&output)
                );
            }
        }
        let code = status.and_then(|value| value.code());
        (code, String::from_utf8_lossy(&output).into_owned())
    }

    #[test]
    fn broken_stdout_during_init_cancels_pending_enrollment_without_qr_prompt() {
        let env = TestEnv::new();
        let rt = build_rt();
        let (state, server) = spawn_admin_server(&rt, &env, "passphrase");
        let (code, output) =
            run_cli_with_closed_stdout(&env, &["--json", "2fa", "init", "-n", "work"]);
        assert_eq!(
            code,
            Some(0),
            "broken stdout is a successful exit: {output}"
        );
        assert!(
            !output.contains(mxcat_cli::totp::ENROLLMENT_WARNING)
                && !output.contains("Authenticator code")
                && !output.contains("SYNTHETIC-QR"),
            "closed stdout must abort before QR or confirmation prompt: {output:?}"
        );
        let guard = state.lock().unwrap();
        assert_eq!(guard.init_calls, 1);
        assert_eq!(
            guard.init_cancels,
            vec![("c".repeat(32), "d".repeat(32))],
            "broken stdout must cancel the pending enrollment"
        );
        assert_eq!(guard.qr_calls, 0);
        assert!(guard.init_confirms.is_empty());
        assert!(guard.confirm_codes.is_empty());
        drop(guard);
        server.abort();
    }

    #[test]
    fn overlong_passphrase_on_auto_unlock_reports_invalid_request() {
        let env = TestEnv::new();
        let rt = build_rt();
        let (state, server) = spawn_admin_server(&rt, &env, "passphrase");
        state.lock().unwrap().lock_init = true;
        let mut session =
            common::PtySession::spawn(&env, &["--json", "2fa", "init", "-n", "work"], &[]);
        assert!(
            session.wait_echo(false, std::time::Duration::from_secs(5)),
            "auto-unlock passphrase prompt did not disable echo: {}",
            session.output_text()
        );
        let mut overlong = "C".repeat(1025);
        overlong.push_str("trailing-junk\n");
        session.write_input(&overlong);
        let status = session
            .wait_exit(std::time::Duration::from_secs(10))
            .expect("child did not exit")
            .expect("exit code");
        let pending = session.read_pending_input(std::time::Duration::from_millis(100));
        assert!(
            pending.is_empty(),
            "overlong auto-unlock passphrase left queued tty bytes: {pending:?}"
        );
        let result = session.finish(std::time::Duration::from_secs(5));
        assert_eq!(
            status, 2,
            "overlong auto-unlock passphrase must exit INVALID_REQUEST: {}",
            result.output
        );
        assert!(
            result.output.contains("INVALID_REQUEST") && result.output.contains("1024"),
            "overlong auto-unlock passphrase output: {}",
            result.output
        );
        assert!(
            !result.output.contains("trailing-junk") && !result.output.contains("CCCC"),
            "queued auto-unlock passphrase input was echoed or rendered: {}",
            result.output
        );
        let guard = state.lock().unwrap();
        assert_eq!(guard.init_calls, 1);
        assert_eq!(
            guard.unlock_calls, 0,
            "overlong passphrase must not be sent to Unlock"
        );
        drop(guard);
        server.abort();
    }

    #[test]
    fn rejected_tty_code_and_passphrase_input_discards_queued_line_tail() {
        let env = TestEnv::new();
        let rt = build_rt();
        let (state, server) = spawn_admin_server(&rt, &env, "passphrase");
        for input in ["123456id\n", "123456789\n", "abc\n", "12345\n"] {
            let mut session =
                common::PtySession::spawn(&env, &["--json", "2fa", "verify", "-n", "work"], &[]);
            assert!(
                session.wait_echo(false, std::time::Duration::from_secs(5)),
                "code prompt did not disable echo: {}",
                session.output_text()
            );
            session.write_input(input);
            let status = session
                .wait_exit(std::time::Duration::from_secs(10))
                .expect("child did not exit")
                .expect("exit code");
            assert_eq!(
                status,
                2,
                "input {input:?} output: {}",
                session.output_text()
            );
            let pending = session.read_pending_input(std::time::Duration::from_millis(100));
            assert!(
                pending.is_empty(),
                "rejected input {input:?} left queued tty bytes: {pending:?}"
            );
            let result = session.finish(std::time::Duration::from_secs(5));
            assert!(
                result.output.contains("INVALID_REQUEST"),
                "input {input:?} output: {}",
                result.output
            );
            assert!(
                !result.output.contains("123456"),
                "input {input:?} echoed the code: {}",
                result.output
            );
        }

        let mut session = common::PtySession::spawn(
            &env,
            &[
                "--json", "2fa", "bind", "--name", "open", "--factor", "work",
            ],
            &[],
        );
        assert!(
            session.wait_echo(false, std::time::Duration::from_secs(5)),
            "passphrase prompt did not disable echo: {}",
            session.output_text()
        );
        let mut overlong = "A".repeat(1025);
        overlong.push_str("trailing-junk\n");
        session.write_input(&overlong);
        let status = session
            .wait_exit(std::time::Duration::from_secs(10))
            .expect("child did not exit")
            .expect("exit code");
        let pending = session.read_pending_input(std::time::Duration::from_millis(100));
        assert!(
            pending.is_empty(),
            "overlong passphrase left queued tty bytes: {pending:?}"
        );
        let result = session.finish(std::time::Duration::from_secs(5));
        assert_eq!(
            status, 2,
            "overlong passphrase must fail closed: {}",
            result.output
        );
        assert!(
            result.output.contains("INVALID_REQUEST") && result.output.contains("1024"),
            "overlong passphrase output: {}",
            result.output
        );
        assert!(
            !result.output.contains("trailing-junk") && !result.output.contains("AAAA"),
            "queued passphrase input was echoed or rendered: {}",
            result.output
        );
        {
            let guard = state.lock().unwrap();
            assert_eq!(guard.list_calls, 1);
            assert!(
                guard.bind_reauth.is_empty(),
                "overlong passphrase must not reach TotpBind: {:?}",
                guard.bind_reauth
            );
        }

        let mut exact = "B".repeat(1024);
        exact.push('\n');
        let mut session = common::PtySession::spawn(
            &env,
            &[
                "--json", "2fa", "bind", "--name", "open", "--factor", "work",
            ],
            &[],
        );
        assert!(
            session.wait_echo(false, std::time::Duration::from_secs(5)),
            "passphrase prompt did not disable echo: {}",
            session.output_text()
        );
        session.write_input(&exact);
        let status = session
            .wait_exit(std::time::Duration::from_secs(10))
            .expect("child did not exit")
            .expect("exit code");
        let pending = session.read_pending_input(std::time::Duration::from_millis(100));
        assert!(
            pending.is_empty(),
            "1024-byte passphrase left queued tty bytes: {pending:?}"
        );
        let result = session.finish(std::time::Duration::from_secs(5));
        assert_eq!(
            status, 0,
            "1024-byte passphrase must be accepted: {}",
            result.output
        );
        assert!(
            !result.output.contains("BBBB"),
            "passphrase input was echoed or rendered: {}",
            result.output
        );
        {
            let guard = state.lock().unwrap();
            assert_eq!(guard.list_calls, 2);
            assert_eq!(guard.bind_reauth, vec![Some("B".repeat(1024))]);
        }
        server.abort();
    }

    #[test]
    fn locked_verify_and_remove_reacquire_fresh_code_after_unlock() {
        let env = TestEnv::new();
        let rt = build_rt();
        let code_marker = "Authenticator code for work";
        let passphrase_marker = "Matrix profile store passphrase";

        let (state, server) = spawn_admin_server(&rt, &env, "passphrase");
        state.lock().unwrap().verify_locked = true;
        let mut session =
            common::PtySession::spawn(&env, &["--json", "2fa", "verify", "-n", "work"], &[]);
        assert!(
            common::wait_until(std::time::Duration::from_secs(5), || {
                session.output_text().matches(code_marker).count() == 1 && !session.echo_enabled()
            }),
            "first code prompt did not appear: {}",
            session.output_text()
        );
        session.write_input("111111\n");
        assert!(
            common::wait_until(std::time::Duration::from_secs(5), || {
                session.output_text().contains(passphrase_marker) && !session.echo_enabled()
            }),
            "unlock prompt did not appear after STORE_LOCKED: {}",
            session.output_text()
        );
        assert_eq!(
            session.output_text().matches(code_marker).count(),
            1,
            "passphrase prompt must precede the fresh code prompt: {}",
            session.output_text()
        );
        session.write_input("SYNTHETIC-PASS\n");
        assert!(
            common::wait_until(std::time::Duration::from_secs(5), || {
                session.output_text().matches(code_marker).count() >= 2 && !session.echo_enabled()
            }),
            "fresh code prompt did not appear after unlock: {}",
            session.output_text()
        );
        session.write_input("222222\n");
        let result = session.finish(std::time::Duration::from_secs(10));
        assert_eq!(result.status, Some(0), "verify output: {}", result.output);
        assert!(
            !result.output.contains("111111") && !result.output.contains("222222"),
            "verify echoed a code: {}",
            result.output
        );
        {
            let guard = state.lock().unwrap();
            assert_eq!(guard.unlock_passphrases, vec!["SYNTHETIC-PASS".to_owned()]);
            assert_eq!(
                guard.verify_codes,
                vec!["111111".to_owned(), "222222".to_owned()],
                "unlocked verify must carry the post-unlock code"
            );
        }
        server.abort();

        let (state, server) = spawn_admin_server(&rt, &env, "passphrase");
        state.lock().unwrap().remove_locked = true;
        let mut session =
            common::PtySession::spawn(&env, &["--json", "2fa", "remove", "-n", "work"], &[]);
        assert!(
            common::wait_until(std::time::Duration::from_secs(5), || {
                session.output_text().contains("Remove TOTP profile work")
            }),
            "confirmation prompt did not appear: {}",
            session.output_text()
        );
        session.write_input("y\n");
        assert!(
            common::wait_until(std::time::Duration::from_secs(5), || {
                session.output_text().matches(code_marker).count() == 1 && !session.echo_enabled()
            }),
            "first code prompt did not appear: {}",
            session.output_text()
        );
        session.write_input("333333\n");
        assert!(
            common::wait_until(std::time::Duration::from_secs(5), || {
                session.output_text().contains(passphrase_marker) && !session.echo_enabled()
            }),
            "unlock prompt did not appear after STORE_LOCKED: {}",
            session.output_text()
        );
        assert_eq!(
            session.output_text().matches(code_marker).count(),
            1,
            "passphrase prompt must precede the fresh code prompt: {}",
            session.output_text()
        );
        session.write_input("SYNTHETIC-PASS\n");
        assert!(
            common::wait_until(std::time::Duration::from_secs(5), || {
                session.output_text().matches(code_marker).count() >= 2 && !session.echo_enabled()
            }),
            "fresh code prompt did not appear after unlock: {}",
            session.output_text()
        );
        session.write_input("444444\n");
        let result = session.finish(std::time::Duration::from_secs(10));
        assert_eq!(result.status, Some(0), "remove output: {}", result.output);
        assert!(
            !result.output.contains("333333") && !result.output.contains("444444"),
            "remove echoed a code: {}",
            result.output
        );
        {
            let guard = state.lock().unwrap();
            assert_eq!(guard.unlock_passphrases, vec!["SYNTHETIC-PASS".to_owned()]);
            assert_eq!(
                guard.remove_calls,
                vec![("333333".to_owned(), true), ("444444".to_owned(), true),],
                "unlocked remove must carry the post-unlock code"
            );
        }
        server.abort();
    }

    fn assert_prompt_input_flags(session: &common::PtySession) {
        use nix::sys::termios::InputFlags;
        assert!(
            wait_until(std::time::Duration::from_secs(5), || {
                let termios = session.termios();
                termios.input_flags.contains(InputFlags::ICRNL)
                    && !termios.input_flags.contains(InputFlags::IGNCR)
            }),
            "prompt guard did not enable ICRNL and clear IGNCR: {}",
            session.output_text()
        );
    }

    fn assert_termios_restored(initial: &nix::sys::termios::Termios, result: &common::PtyResult) {
        assert!(
            result.echo_enabled_after,
            "terminal echo was not restored after prompt completion: {}",
            result.output
        );
        let restored = result
            .termios_after
            .as_ref()
            .expect("pty slave termios captured after exit");
        assert_eq!(restored.local_flags, initial.local_flags);
        assert_eq!(restored.input_flags, initial.input_flags);
    }

    #[test]
    fn pty_icrnl_cleared_unlock_accepts_cr_and_restores_termios() {
        use nix::sys::termios::{InputFlags, LocalFlags};

        let env = TestEnv::new();
        let rt = build_rt();
        let (state, server) = spawn_admin_server(&rt, &env, "passphrase");
        let mut session = common::PtySession::spawn_without_icrnl(&env, &["--json", "unlock"], &[]);
        let initial = session.initial_termios();
        assert!(!initial.input_flags.contains(InputFlags::ICRNL));
        assert!(initial.local_flags.contains(LocalFlags::ECHO));
        assert!(
            session.wait_echo(false, std::time::Duration::from_secs(5)),
            "unlock prompt did not disable terminal echo: {}",
            session.output_text()
        );
        assert_prompt_input_flags(&session);
        session.write_input("SYNTHETIC-PASS\r");
        let result = session.finish(std::time::Duration::from_secs(10));
        assert_eq!(result.status, Some(0), "unlock output: {}", result.output);
        assert_termios_restored(&initial, &result);
        assert_eq!(state.lock().unwrap().unlock_calls, 1);
        server.abort();
    }

    #[test]
    fn pty_icrnl_cleared_twofa_verify_accepts_cr_and_restores_termios() {
        use nix::sys::termios::{InputFlags, LocalFlags};

        let env = TestEnv::new();
        let rt = build_rt();
        let (state, server) = spawn_admin_server(&rt, &env, "passphrase");
        let mut session = common::PtySession::spawn_without_icrnl(
            &env,
            &["--json", "2fa", "verify", "-n", "work"],
            &[],
        );
        let initial = session.initial_termios();
        assert!(!initial.input_flags.contains(InputFlags::ICRNL));
        assert!(initial.local_flags.contains(LocalFlags::ECHO));
        assert!(
            session.wait_echo(false, std::time::Duration::from_secs(5)),
            "2fa verify prompt did not disable terminal echo: {}",
            session.output_text()
        );
        assert_prompt_input_flags(&session);
        session.write_input("123456\r");
        let result = session.finish(std::time::Duration::from_secs(10));
        assert_eq!(
            result.status,
            Some(0),
            "2fa verify output: {}",
            result.output
        );
        assert!(
            !result.output.contains("123456"),
            "2fa verify echoed the code: {}",
            result.output
        );
        assert_termios_restored(&initial, &result);
        assert_eq!(
            state.lock().unwrap().verify_codes,
            vec!["123456".to_owned()]
        );
        server.abort();
    }
}
