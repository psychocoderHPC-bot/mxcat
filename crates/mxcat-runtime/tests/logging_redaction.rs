// SPDX-FileCopyrightText: 2026 mxcat contributors
// SPDX-License-Identifier: MPL-2.0

mod common;

use std::fs;
use std::os::unix::fs::symlink;
use std::sync::Arc;

use common::*;
use mxcat_core::{CoreError, ErrorCode, ExitStatus};
use mxcat_runtime::shutdown::MAX_LOG_LINE_BYTES;
use mxcat_runtime::{
    DaemonError, DaemonExitReason, DaemonExitReport, LogError, LogLevel, LogOptions, StoreError,
    build_dispatch, exit_code_for_daemon_error, exit_code_for_daemon_exit, exit_code_for_ipc,
    exit_code_for_status, redact_log_line, resolve_log_level,
};
use mxcat_tcp::TcpError;

#[test]
fn redaction_removes_secrets_sdp_private_addresses_and_long_tokens() {
    let line = "peer 192.168.1.25:4096 service 10.0.0.7 loopback 127.0.0.1";
    let redacted = redact_log_line(line);
    assert!(!redacted.contains("192.168"));
    assert!(!redacted.contains("10.0.0.7"));
    assert!(!redacted.contains("127.0.0.1"));
    assert!(redacted.contains("<redacted-ip>"));

    let token_line =
        "access_token=abc123secret refresh_token: \"xyz789\" Authorization: Bearer topsecrettoken";
    let redacted = redact_log_line(token_line);
    assert!(!redacted.contains("abc123secret"));
    assert!(!redacted.contains("xyz789"));
    assert!(!redacted.contains("topsecrettoken"));
    assert!(redacted.contains("<redacted>"));

    let basic = redact_log_line("Authorization: Basic dXNlcjpwYXNz");
    assert!(!basic.contains("Basic"), "{basic}");
    assert!(!basic.contains("dXNlcjpwYXNz"), "{basic}");
    assert!(basic.contains("<redacted>"), "{basic}");

    let digest = redact_log_line(
        "Authorization: Digest username=\"alice\", realm=\"example\", nonce=\"abc123\", response=\"deadbeef\"",
    );
    for leaked in ["Digest", "alice", "example", "abc123", "deadbeef"] {
        assert!(!digest.contains(leaked), "{leaked} leaked: {digest}");
    }
    assert!(digest.contains("<redacted>"), "{digest}");

    let passphrase = redact_log_line("passphrase=correct horse battery");
    for leaked in ["correct", "horse", "battery"] {
        assert!(
            !passphrase.contains(leaked),
            "{leaked} leaked: {passphrase}"
        );
    }
    assert!(passphrase.contains("<redacted>"), "{passphrase}");

    let quoted = redact_log_line("password=\"correct horse battery\" secret='other spaced value'");
    for leaked in ["correct", "horse", "battery", "other", "spaced", "value"] {
        assert!(!quoted.contains(leaked), "{leaked} leaked: {quoted}");
    }
    assert_eq!(quoted.matches("<redacted>").count(), 2, "{quoted}");

    let sdp =
        "v=0\r\na=fingerprint:sha-256 AA:BB:CC\na=candidate:1 1 udp 1 192.168.1.2 5000 typ host";
    let redacted = redact_log_line(sdp);
    assert_eq!(redacted, "[redacted: sdp or payload omitted]");

    let v6 = redact_log_line(
        "peer [fd00::1]:8080 and 2001:db8::5 and 2001:4860:4860:0:0:0:0:8888 connected",
    );
    assert!(!v6.contains("fd00::1"));
    assert!(!v6.contains("2001:db8::5"));
    assert!(
        !v6.contains("2001:4860:4860:0:0:0:0:8888"),
        "full numeric IPv6 must be redacted: {v6}"
    );
    assert!(v6.contains("<redacted-ip>"));
    let non_ipv6 = redact_log_line("time 12:34:56 and not-ip 1:2:3:4:5:6:7:8:9");
    assert!(non_ipv6.contains("12:34:56"), "{non_ipv6}");
    assert!(non_ipv6.contains("1:2:3:4:5:6:7:8:9"), "{non_ipv6}");

    let delimited_v6 = redact_log_line(
        "peer=fd00::1 quoted=\"2001:db8::5\" single='2001:4860:4860::8888' json={\"addr\":\"fe80::2\"}",
    );
    for leaked in ["fd00::1", "2001:db8::5", "2001:4860:4860::8888", "fe80::2"] {
        assert!(
            !delimited_v6.contains(leaked),
            "{leaked} leaked: {delimited_v6}"
        );
    }
    assert!(
        delimited_v6.matches("<redacted-ip>").count() >= 4,
        "{delimited_v6}"
    );

    let payload = redact_log_line("payload=RAW-PAYLOAD-SECRET sdp=offer-body");
    assert!(!payload.contains("RAW-PAYLOAD-SECRET"));
    assert!(!payload.contains("offer-body"));

    let long_token = "a".repeat(40);
    let redacted = redact_log_line(&format!("value {long_token} done"));
    assert!(!redacted.contains(&long_token));
    assert!(redacted.contains("<redacted-token>"));

    let uri_line = redact_log_line(
        "TURN turn:alice:uri-secret@turn.example.org:3478?transport=udp HTTPS https://bob:other-secret@turn.example.org/path",
    );
    assert!(!uri_line.contains("alice"), "{uri_line}");
    assert!(!uri_line.contains("uri-secret"), "{uri_line}");
    assert!(!uri_line.contains("bob"), "{uri_line}");
    assert!(!uri_line.contains("other-secret"), "{uri_line}");
    assert!(
        uri_line.contains("turn:<redacted>@turn.example.org:3478"),
        "{uri_line}"
    );
    assert!(
        uri_line.contains("https://<redacted>@turn.example.org/path"),
        "{uri_line}"
    );

    assert_eq!(
        redact_log_line("daemon started profile default"),
        "daemon started profile default"
    );
}

#[test]
fn redaction_covers_uri_subdelimiters_and_escaped_quoted_secrets() {
    // RFC 3986 sub-delimiters in userinfo must not end authority scanning
    // before the '@'.
    for (line, secret) in [
        ("https://user:pa;ss@host.example/path", "pa;ss"),
        ("turn:user:pa,ss@host.example:3478", "pa,ss"),
        ("https://user:pa'ss@host.example", "pa'ss"),
        ("turn:user:pa)ss@host.example", "pa)ss"),
    ] {
        let redacted = redact_log_line(line);
        assert!(!redacted.contains(secret), "{line} leaked: {redacted}");
        assert!(!redacted.contains("user"), "{line} leaked: {redacted}");
        assert!(redacted.contains("<redacted>@host.example"), "{redacted}");
    }

    let adjacent = redact_log_line(
        "https://alice:first-secret@host1,https://bob:second-secret@host2/x;turn:carol:third-secret@host3:3478",
    );
    for secret in [
        "alice",
        "first-secret",
        "bob",
        "second-secret",
        "carol",
        "third-secret",
    ] {
        assert!(!adjacent.contains(secret), "{adjacent}");
    }
    assert!(adjacent.contains("https://<redacted>@host1"), "{adjacent}");
    assert!(adjacent.contains("https://<redacted>@host2"), "{adjacent}");
    assert!(
        adjacent.contains("turn:<redacted>@host3:3478"),
        "{adjacent}"
    );

    // A scheme-like token after a sub-delimiter can still be part of the same
    // userinfo when the authority has not yet reached its closing '@'.
    for (line, secret) in [
        ("https://user:pa,http:foo@host.example", "user:pa,http:foo"),
        ("https://user:secret)turn:carol:third@host", "user:secret"),
    ] {
        let redacted = redact_log_line(line);
        assert!(!redacted.contains(secret), "{line} leaked: {redacted}");
        assert!(redacted.contains("<redacted>@host"), "{redacted}");
    }

    // Escaped quotes and backslashes inside JSON quoted values must not end
    // redaction early.
    let escaped = redact_log_line(r#"{"password":"abc\"def","ok":true}"#);
    assert!(!escaped.contains("abc"), "{escaped}");
    assert!(!escaped.contains("def"), "{escaped}");
    assert!(escaped.contains("\"<redacted>\""), "{escaped}");
    assert!(escaped.contains("\"ok\":true"), "{escaped}");

    let trailing_backslash = redact_log_line(r#"{"password":"abc\\","tail":"visible"}"#);
    assert!(!trailing_backslash.contains("abc"), "{trailing_backslash}");
    assert!(
        trailing_backslash.contains("\"<redacted>\""),
        "{trailing_backslash}"
    );
    assert!(
        trailing_backslash.contains("\"tail\":\"visible\""),
        "{trailing_backslash}"
    );

    let mixed = redact_log_line(r#"{"secret":"pre\\\"MARK\\post","tail":1}"#);
    assert!(!mixed.contains("pre\\"), "{mixed}");
    assert!(!mixed.contains("MARK"), "{mixed}");
    assert!(mixed.contains("\"tail\":1"), "{mixed}");
}

#[test]
fn logging_dispatch_redacts_log_file_and_filters_level() {
    let env = TestEnv::new();
    let paths = env.paths("default");
    paths.prepare_state().unwrap();
    let log_path = paths.profile_state_dir.join("mxcat.log");
    let options = LogOptions {
        verbose: 0,
        quiet: false,
        level: Some(LogLevel::Info),
        log_file: Some(log_path.clone()),
    };
    let dispatch = build_dispatch(&options).expect("dispatch");
    tracing::dispatcher::with_default(&dispatch, || {
        tracing::info!(
            secret = "SUPERSECRET",
            "connected {} with access_token={} and refresh_token=REFRESHSECRET",
            "192.168.10.20",
            "TOPSECRET"
        );
        tracing::debug!("debug line should be filtered");
        tracing::warn!("warn marker 172.16.0.5");
    });
    let contents = fs::read_to_string(&log_path).expect("log contents");
    assert!(contents.contains("connected"), "{contents}");
    assert!(contents.contains("warn marker"), "{contents}");
    assert!(contents.contains("<redacted>"), "{contents}");
    assert!(!contents.contains("SUPERSECRET"), "{contents}");
    assert!(!contents.contains("TOPSECRET"), "{contents}");
    assert!(!contents.contains("REFRESHSECRET"), "{contents}");
    assert!(!contents.contains("192.168.10.20"), "{contents}");
    assert!(!contents.contains("172.16.0.5"), "{contents}");
    assert!(
        !contents.contains("debug line should be filtered"),
        "{contents}"
    );
    assert_eq!(file_mode(&log_path), 0o600);
}

#[test]
fn log_file_symlink_and_unsafe_mode_rejected_by_dispatch() {
    let env = TestEnv::new();
    let paths = env.paths("default");
    paths.prepare_state().unwrap();
    let dir = paths.profile_state_dir.clone();
    let target = env.base.join("target.log");
    fs::write(&target, b"").unwrap();
    set_mode(&target, 0o600);
    let link = dir.join("link.log");
    symlink(&target, &link).unwrap();
    let options = LogOptions {
        log_file: Some(link),
        ..LogOptions::default()
    };
    assert!(matches!(
        build_dispatch(&options),
        Err(LogError::UnsafeLogFile(StoreError::Symlink))
    ));

    let unsafe_file = dir.join("unsafe.log");
    fs::write(&unsafe_file, b"").unwrap();
    set_mode(&unsafe_file, 0o644);
    let options = LogOptions {
        log_file: Some(unsafe_file),
        ..LogOptions::default()
    };
    assert!(matches!(
        build_dispatch(&options),
        Err(LogError::UnsafeLogFile(StoreError::UnsafePermissions))
    ));
}

#[test]
fn log_level_hook_matches_cli_precedence_and_validation() {
    let opts = |verbose, quiet, level| LogOptions {
        verbose,
        quiet,
        level,
        log_file: None,
    };
    assert_eq!(
        resolve_log_level(&opts(0, false, None)).unwrap(),
        LogLevel::Warn
    );
    assert_eq!(
        resolve_log_level(&opts(0, true, None)).unwrap(),
        LogLevel::Error
    );
    assert_eq!(
        resolve_log_level(&opts(1, false, None)).unwrap(),
        LogLevel::Info
    );
    assert_eq!(
        resolve_log_level(&opts(2, false, None)).unwrap(),
        LogLevel::Debug
    );
    assert_eq!(
        resolve_log_level(&opts(3, false, None)).unwrap(),
        LogLevel::Trace
    );
    assert_eq!(
        resolve_log_level(&opts(0, false, Some(LogLevel::Error))).unwrap(),
        LogLevel::Error
    );
    assert!(resolve_log_level(&opts(1, true, None)).is_err());
    assert!(resolve_log_level(&opts(1, false, Some(LogLevel::Info))).is_err());
    assert!(resolve_log_level(&opts(4, false, None)).is_err());
    assert_eq!(LogLevel::parse("debug"), Some(LogLevel::Debug));
    assert_eq!(LogLevel::parse("nope"), None);
}

#[test]
fn exit_status_mapping_helpers_cover_core_tcp_ipc_and_daemon() {
    assert_eq!(exit_code_for_status(ExitStatus::Success), 0);
    assert_eq!(exit_code_for_status(ExitStatus::Interrupted), 130);
    let core = CoreError::new(ErrorCode::StorageFailure, "x");
    assert_eq!(mxcat_runtime::exit_code_for_core(&core), 9);
    let tcp = TcpError::TargetAddressDenied("x".into());
    assert_eq!(mxcat_runtime::exit_code_for_tcp(&tcp), 2);
    let tcp_bind = TcpError::AddressInUse("x".into());
    assert_eq!(mxcat_runtime::exit_code_for_tcp(&tcp_bind), 8);
    let ipc = mxcat_runtime::IpcError::version_mismatch();
    assert_eq!(exit_code_for_ipc(&ipc), 10);
    assert_eq!(
        exit_code_for_ipc(&mxcat_runtime::IpcError::duplicate_request()),
        2
    );
    assert_eq!(exit_code_for_daemon_error(&DaemonError::AlreadyRunning), 9);
    assert_eq!(exit_code_for_daemon_error(&DaemonError::Restore(ipc)), 10);

    let exit_report = |reason, accept_error, shutdown_timed_out| DaemonExitReport {
        reason,
        remaining_tasks: 0,
        shutdown_timed_out,
        socket_removed: true,
        stopped_jobs: 0,
        accept_error,
    };
    for reason in [
        DaemonExitReason::IdleTimeout,
        DaemonExitReason::ShutdownRequested,
    ] {
        assert_eq!(
            exit_code_for_daemon_exit(&exit_report(reason, false, false)),
            0
        );
    }
    for (accept_error, shutdown_timed_out) in [(true, false), (false, true), (true, true)] {
        assert_eq!(
            exit_code_for_daemon_exit(&exit_report(
                DaemonExitReason::ShutdownRequested,
                accept_error,
                shutdown_timed_out,
            )),
            9
        );
    }
}

#[test]
fn long_log_lines_are_truncated_and_redacted() {
    let env = TestEnv::new();
    let paths = env.paths("default");
    paths.prepare_state().unwrap();
    let log_path = paths.profile_state_dir.join("long.log");
    let dispatch = build_dispatch(&LogOptions {
        log_file: Some(log_path.clone()),
        ..LogOptions::default()
    })
    .unwrap();
    tracing::dispatcher::with_default(&dispatch, || {
        // Non-redactable filler so only the truncation path bounds the line.
        let huge = "filler ".repeat(3000);
        tracing::warn!("start access_token=LEAKME {} end", huge);
    });
    let contents = fs::read_to_string(&log_path).unwrap();
    assert!(!contents.contains("LEAKME"));
    assert!(contents.contains("<redacted>"), "token redaction must run");
    assert!(
        !contents.contains("<redacted-token>"),
        "filler must not be collapsed as a long token"
    );
    assert!(
        contents.contains("[truncated]"),
        "long line must be marked truncated"
    );
    assert!(
        contents.len() <= MAX_LOG_LINE_BYTES + 128,
        "truncated output must stay bounded, got {} bytes",
        contents.len()
    );
}

#[test]
fn secret_fragments_straddling_truncation_boundary_are_redacted() {
    let env = TestEnv::new();
    let paths = env.paths("default");
    paths.prepare_state().unwrap();
    let log_path = paths.profile_state_dir.join("boundary.log");
    let dispatch = build_dispatch(&LogOptions {
        log_file: Some(log_path.clone()),
        ..LogOptions::default()
    })
    .unwrap();
    let token = format!("{}{}", "ZXCVBNMASDFGH", "JKLQWERTYUIOP1234567890abcd");
    let uri = "https://alice:URI-SECRET@turn.example.org/path";
    tracing::dispatcher::with_default(&dispatch, || {
        for delta in (-256isize..=256).step_by(8) {
            let target = (MAX_LOG_LINE_BYTES as isize + delta).max(0) as usize;
            let filler = "ok ".repeat(target / 3);
            tracing::warn!("{filler}{token}");
            tracing::warn!("{filler}{uri}");
        }
    });
    let contents = fs::read_to_string(&log_path).unwrap();
    assert!(
        !contents.contains(&token[..12]),
        "partial long token leaked across truncation boundary"
    );
    assert!(
        !contents.contains("URI-SECRET"),
        "partial URI credentials leaked across truncation boundary"
    );
    assert!(
        contents.contains("[truncated]"),
        "long boundary lines must be marked truncated"
    );
    assert!(contents.len() > MAX_LOG_LINE_BYTES);
}

#[test]
fn over_limit_log_lines_emit_bounded_placeholder_without_secret_fragments() {
    let env = TestEnv::new();
    let paths = env.paths("default");
    paths.prepare_state().unwrap();
    let log_path = paths.profile_state_dir.join("overflow.log");
    let dispatch = build_dispatch(&LogOptions {
        log_file: Some(log_path.clone()),
        ..LogOptions::default()
    })
    .unwrap();
    let token = format!(
        "{}{}{}",
        "OVERFLOW-TOKEN-", "0123456789", "ABCDEFGHIJKLMNOPQRSTUVWXYZ"
    );
    tracing::dispatcher::with_default(&dispatch, || {
        let huge = "filler ".repeat(10_000);
        tracing::warn!("start access_token={} {huge} end", token);
    });
    let contents = fs::read_to_string(&log_path).unwrap();
    assert!(contents.contains("<redacted-long-line>"), "{contents}");
    assert!(contents.contains("[truncated]"), "{contents}");
    assert!(!contents.contains("OVERFLOW-TOKEN"), "{contents}");
    assert!(
        !contents.contains("filler"),
        "overflow placeholder must stay bounded"
    );
    assert!(
        contents.len() <= MAX_LOG_LINE_BYTES,
        "overflow output must stay bounded, got {} bytes",
        contents.len()
    );
}

#[test]
fn store_error_mapping_has_no_secret_and_unsafe_log_is_error() {
    let err = mxcat_runtime::IpcError::from_store(&StoreError::UnsafePermissions);
    assert_eq!(err.code, "STORAGE_FAILURE");
    assert_eq!(err.exit_code(), 9);
    assert!(!format!("{err:?}").contains("SECRET"));
    let _ = Arc::new(LogOptions::default());
}
