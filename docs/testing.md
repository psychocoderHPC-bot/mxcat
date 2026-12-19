<!-- SPDX-FileCopyrightText: 2026 mxcat contributors -->
<!-- SPDX-License-Identifier: MPL-2.0 -->

# Testing and verification

This page records the validation history of the workspace. The detailed baseline material recorded 2026-12-18 at code commit `2d62bb79b77b9588b47b18092150cfbfdbcfb285` (tree `b4c9c005aca852127325ebbab550f61fa5795aa0`) on `hal`, `fwk394`, and the local terok container is retained as historical detail below. Historical final main validation at commit `e3a502501b97b4d4ba779aaa34e4b638cb9e0688` (tree `bfcb5e7e1099684400ba04c22e33b14562576aea`, I24) is summarized under [Final main e3a5025 validation](#final-main-e3a5025-validation-i24) below. PR #2 integration validation at code commit `11bc12feb5f10909511542555bb8d7a1aacadb10` (tree `5b728be15e05c3e20f4003934880afb8bed5b339`) is recorded under [I31 integrated signaling/2FA/security/refresh/device-name validation](#i31-integrated-signaling2fasecurityrefreshdevice-name-validation) below. PR #2 was later merged into main at `f67a2e684709717479cf33dc5ca4ba8d2c806270` (tree `7694c14986d4fd2fd3ffceba3810df6871321693`, same tree as PR #2 head `9b3dbcabbf975511eba217bb508c1ad50882b60b`; `9b3dbca` is the documentation-only commit recording I31 on that code tree, and merged main preserves the tree); PR #2 head CI run `50514344098` passed 20/20, while the post-merge main push CI run `50530196365` recorded one timing-sensitive `login_cli_ctrl_c...` failure with a separate fix branch pending, so green main CI is not claimed here.

Historical chain: earlier reports recorded `6a3bf85` (T10c documentation merge), `0593a6cce6b4956758b7c18b22c9e1b0ac77e26e` (T11b documentation update), `503e4757827fb7b628486c01ec326e217b920b5c` (`mxcat/t11-final`), and `5608c866a6558432a85d6f0bb6d3386edcbc1188` (I19 T14 validation). Their counts and live-gap statements are historical and superseded by this report. Historical pre-PR #1/#2 main `e3a502501b97b4d4ba779aaa34e4b638cb9e0688` includes the event namespace, CI/MSRV, T12d/T12e verification and device-revocation work, T12f owner-cross-signed verification-target support, T13b remote ICE candidate handling, T13d raw-frame payload ceiling, T14 approval persistence and pre-connect `NO_ICE_PATH` mapping, T15 trust-epoch revalidation, durable approval poison, and handshake/candidate regression tests, S1 synthetic fixture cleanup, AUTH-1 OAuth refresh scheduling, T23-1 suspend-aware clock, NET-1 pre-gathering disclosure, T25/T26 revocation-marker recovery, T27 documentation/performance/systemd work, T28/T29/T30 credential and refresh serialization fixes, and D1 discovery follow-up.

Live device-code login, fresh-profile device display naming, Element SAS verification (Chrome Element worked; Android Element X stalled after request acceptance), `TRUST_REQUIRED` retry, mutual trust, live `request-access`/approver delivery (~8.3 s; fourth device ~20.8 s), TURN-relayed listen/connect with 0B–64 MiB/concurrent transfers and SSH/`scp -O`, and STUN-only direct failure with an independent NAT proof are recorded below from the live matrix.org campaign. A live final-binary smoke was blocked by a locked local profile and deferred by the user, the exact homeserver/Element client versions were not recorded (so A01 is PARTIAL), and the earlier CLI printed request-ID mismatch was fixed by SEC-FIX (the different live-run ID is retained as historical evidence). The remaining external gates are listed as `PARTIAL` or `PENDING-EXTERNAL` with the exact gate still required. No real Matrix ID, passphrase, device ID, request ID, or exact public IP is recorded here. CI-2/CI-3 Linux arm64 cross-build and protocol fuzz-harness validation on branch `mxcat/ci-arm64-fuzz` (base `2d62bb7`) is recorded in [Linux arm64 and protocol fuzzing CI validation](#linux-arm64-and-protocol-fuzzing-ci-validation) below as historical branch evidence; historical final validation is at `e3a5025` above, and current PR #2 tree/main validation is I31 above (with the post-merge signal-fix note).

## I31 integrated signaling/2FA/security/refresh/device-name validation

This section records integration task I31 on PR #2 branch `feat/local-signaling-2fa`, based on base head `02e4a6ba61ac2b565156ebe6562b4ef55423d065` (tree `76843553d71a67daebd4cf49f0fc84d4d0fcdefe`; base main `76a9ad50e93cdc7ebe131b9fb69c7a071dc23e67`). The merged remote branch tips were `feat/local-signaling-2fa-security` `99d6056232187547387ddea55efe7dbe6770f381`, `feat/auth-refresh-fix` `aadbb92aa6d4e92b5667a9f7807613d60db0ec2e`, `feat/device-display-name` `c10d44b247699666ce1b3ac87a042ba5ba0ebddf`, and `docs/device-onboarding-live` `4fa3e2f488bed265ad45b44008cb63221452ce05`. The final code commit is `11bc12feb5f10909511542555bb8d7a1aacadb10` (tree `5b728be15e05c3e20f4003934880afb8bed5b339`); the following documentation-only commit records this validation.

Conflict resolution kept SEC-FIX private IPC/policy/anchor/keyring/TTY/policy-lock/duplicate-key/request-ID fixes, the OAuth refresh scheduling hint and refresh-before-fail-closed policy, the `mxcat on <hostname>` default device name with profile omitted, and the live matrix.org onboarding/request-access/relay-file/SSH/STUN-NAT evidence and `v0.1.0` tag/blocked-upload status. Integration commits also carried the optional device display name in the private `MXCATCV1` Login frame (`0e208ff`), accepted legacy frames omitting that trailing field, and added an IPC regression test (`11bc12f`). No real Matrix identifier, passphrase, device identifier, request identifier, token, or exact public IP is recorded.

Validation ran on `fwk394` (Rust 1.100.1 and 1.96.0, 28 CPUs, non-root, detached with stdin `/dev/null`, IPv6 disabled so workspace runs used `--skip e15_local_bind_address_in_use_and_ipv6_only`, isolated `/tmp/mxcat-i31-repo`, `/tmp/mxcat-i31-target`, `/tmp/mxcat-i31-target-196`, `/tmp/mxcat-i31-logs`, `/tmp/mxcat-i31-bin`, `/tmp/mxcat-i31-artifacts`; `CARGO_PROFILE_TEST_DEBUG=0`, `CARGO_PROFILE_DEV_DEBUG=0`, `CARGO_INCREMENTAL=0`, `CARGO_BUILD_JOBS=14`, `TMPDIR=/tmp`). The worktree was clean before and after the final gates.

| Check | Result |
|---|---|
| `cargo test --workspace --locked -- --skip e15...` | passed; 703 passed, 0 failed, 5 ignored; 90 s |
| `cargo test --workspace --all-features --locked -- --skip e15...` | passed; 789 passed, 0 failed, 8 ignored; 85 s |
| `cargo test -p mxcat-runtime --locked` | passed; 232 passed, 0 failed, 1 ignored; 65 s |
| `cargo test -p mxcat-runtime --features totp-v1 --locked` (clean rerun) | passed; 272 passed, 0 failed, 1 ignored; 34 s |
| `cargo test -p mxcat-runtime --features totp-v1,local-signaling,webrtc-backend --locked` | passed; 288 passed, 0 failed, 4 ignored; 72 s |
| `cargo test -p mxcat-runtime --all-features --locked` | passed; 288 passed, 0 failed, 4 ignored; 36 s |
| `cargo test -p mxcat-cli --locked` / `--features totp-v1` / `--features local-signaling` / `--all-features` | passed; 72/0/0 (86 s), 86/0/0 (85 s), 76/0/0 (68 s), 90/0/0 (66 s) |
| `cargo test -p mxcat-totp --all-features --locked` | passed; 48 passed, 0 failed; 17 s |
| `cargo test -p mxcat-core --locked` / `-p mxcat-protocol --locked` | passed; 72/0 (0 s) / 60/0 (5 s) |
| `cargo test -p mxcat-rtc --locked` / `--features webrtc-backend --locked` | passed; 39/0 (6 s) / 58/0 (24 s) |
| `cargo test -p mxcat-matrix --features sdk --locked` | passed; 63 passed, 0 failed, 4 ignored; 102 s |
| targeted runtime (`ipc_contract`, `totp_runtime_e2e`, `totp_handshake`, `engine_commands`, `auth_refresh`, `login_session`) | passed; 82 passed, 0 failed; 13 s |
| runtime library tests (`--features totp-v1 --lib`) | passed; 76 passed, 0 failed; 10 s |
| targeted CLI (`login_cli`, `totp_cli`, `config_output`, `cli_binary`, `args_contract`, `--lib`) | passed; 76 passed, 0 failed; 3 s |
| `cargo test -p mxcat-runtime --test auth_refresh --all-features --locked` | passed; 19 passed, 0 failed; 1 s |
| device-name tests (`login_cli`/`config_output`/`args_contract`, `login_session`/`ipc_contract`, matrix `device`) | passed; 41/0 (2 s), 43/0 (1 s), 10/0/1 (10 s) |
| security-targeted tests (IPC/private/duplicate/control, TOTP anchor/policy/TOCTOU, CLI TTY signal, auth duplicate keys) | passed; 56 passed, 0 failed, 0 ignored; 14 s; includes `stale_or_forged_anchor_fails_closed_without_auto_rollback`, `concurrent_bind_and_listen_are_serialized_without_downgrade`, `active_listener_refuses_bind_and_unbind_without_downgrade`, `bind_and_unbind_policy_save_failure_roll_back_atomically`, `cli_prompts_restore_terminal_echo_on_signals`, duplicate-JSON-key and duplicate-request-ID tests, private-frame secret/zeroization tests, and `private_login_preserves_optional_device_name_and_accepts_legacy_frames` |
| `cargo clippy --workspace --all-targets --all-features --locked -- -D warnings` | passed; 13 s |
| `cargo fmt --all -- --check` | passed; 2 s |
| `RUSTDOCFLAGS='-D warnings' cargo doc --workspace --no-deps --locked` | passed; 54 s |
| `reuse lint` | passed; 350/350 files with copyright/license metadata; 1 s |
| `cargo deny check` root and `fuzz/` | passed; advisories/bans/licenses/sources ok; existing fuzz unmatched-license-allowance warnings; 1 s each |
| `bash scripts/check-docs.sh` | passed; 23 Markdown files, 33 metadata files |
| gitleaks 8.30.1 `dir --no-banner --redact --exit-code 1 .` | passed; 0 leaks; 7.44 MB scanned in 2 s |
| `cargo +1.96.0 check --workspace --all-features --locked` | passed; 72 s (`/tmp/mxcat-i31-target-196`) |
| Android metadata (all features, filtered `aarch64-linux-android`) | passed; 448 packages; `mxcat-totp`/`mxcat-runtime`/`mxcat-cli` present; `keyring`, `zbus`, `secret-service`, `zbus-secret-service-keyring-store`, `mdns-sd` absent |
| Host metadata (all features) | passed; 527 packages; required `keyring`, `zbus`, and TOTP packages present |
| Fixtures/leak/private-input self-checks | passed; `totp_fixture_selftest.py` 81/81, `policy_fixture_selftest.py` 44/44, `runbook_fixture_selftest.py` 18/18, `provenance_selftest.py` 4/4, `features.py --check-default-off`, `leak-scan.py --self-test --repo-check`, private-input feature/default binary probes, and artifact leak scan 0 findings over 4 sanitized JSON files |
| `git diff --check` / `git show --check HEAD` | passed; clean worktree |

Flake note: the first `runtime_totp` invocation stopped after an `engine_loopback::half_close_reply_after_multiple_heartbeats_keeps_lease_active` failure with `ADDRESS_IN_USE: local bind address is already in use` (145 passed before the failing binary stopped the run). The clean `runtime_totp` rerun passed 272/0/1 in 34 s, five exact repeats of that test passed 5/0/0 in 8 s, and a clean workspace-default repeat passed 703/0/5 in 65 s. No persistent failure was reproduced.

Rebuilt debug binaries from final code commit `11bc12feb5f10909511542555bb8d7a1aacadb10` (tree `5b728be15e05c3e20f4003934880afb8bed5b339`; stored under `/tmp/mxcat-i31-bin` on `fwk394`; no binaries are committed):

| Binary | SHA-256 | Bytes |
|---|---|---|
| `mxcat-default` | `3c4481dc591a9da2700e0bd47a3db4fec3f5d672e507cf6f9855065e45e23d89` | 194,952,616 |
| `mxcat-all` (`--all-features`) | `2b00e9a3092fb92b7f3a7e7add464e650f3cf5a9d2d75c1fbded300991222fe6` | 215,661,488 |

Matrix and F01-F14 provenance at `11bc12f` tree `5b728be` (artifacts under `/tmp/mxcat-i31-artifacts` on `fwk394`):

- `matrix-off.json`: default binary `mxcat-default` SHA-256 `3c4481dc...`, binary/workspace revision `11bc12fe...` and tree `5b728be1...`, `binary_provenance.status=VERIFIED`; 14 total, 1 PASS (F01), 0 FAIL, 13 SKIP (feature-on runtime/CLI evidence not claimed for the default build).
- `matrix-on.json`: all-features binary `mxcat-all` SHA-256 `2b00e9a3...`, same verified revision/tree, `binary_provenance.status=VERIFIED`; 14 total, 9 PASS (F01, F03, F04, F06, F07, F08, F09, F10, F13), 0 FAIL, 5 explicit SKIPs (F02 external manual Google Authenticator entry, F05 positive interactive controlling-terminal echo-off path, F11 live Matrix/shell-history/panic capture, F12 runtime browser takeover harness, F14 Android lifecycle).
- `private-input-feature.json` and `private-input-default.json`: PASS for feature-on and default binary-surface probes and private-input fixture cases.
- `artifact-leak-scan.json`: PASS, 0 findings over 4 sanitized JSON files; repository gitleaks scan also reports 0 leaks.

Residual gaps/SKIPs: F02/F05/F11/F12/F14 remain explicit SKIPs; `e15_local_bind_address_in_use_and_ipv6_only` is the documented IPv6-disabled `fwk394` skip; live OAuth refresh/revocation re-test, live SSH/file/TURN and local-signaling tests were not rerun in I31 and remain pending live validation; the preserved matrix.org live evidence and `v0.1.0` tag/blocked release-upload status are unchanged; at the time of I31 validation, `main`, `feat/local-signaling`, and remote sibling branches were not modified and PR #2 was not merged.

> **Merge follow-up:** PR #2 was subsequently merged into main at `f67a2e684709717479cf33dc5ca4ba8d2c806270` (tree `7694c14986d4fd2fd3ffceba3810df6871321693`, same tree as PR #2 head `9b3dbcabbf975511eba217bb508c1ad50882b60b`); PR #2 head CI run `50514344098` passed 20/20 jobs and the I31 counts above apply to the identical code/test tree. The post-merge main push CI run `50530196365` recorded one timing-sensitive `login_cli_ctrl_c_cancels_pending_flow_with_exit_130` failure; a separate fix branch exists and green main CI is not claimed here. The `v0.1.0` tag remains on pre-PR #1/#2 commit `43fda97` and its staged artifacts lack local-signaling/2FA; no new tag or GitHub Release was published.

## OAuth refresh expiry policy fix validation (`feat/auth-refresh-fix`)

Branch `feat/auth-refresh-fix` is based on PR #2 head `02e4a6ba61ac2b565156ebe6562b4ef55423d065`. The feature commit is `978c178fa53e991a94c4fb648a0f658b6ac48c1f` (tree `3474e40150e93af63f49071cfc00ab70aee5e357`); the following documentation-only commit records this validation section.

The fix addresses the live symptom where credentials were deleted about one hour after login with `"session expired; login required"`. Root cause: the modeled OAuth access-token lifetime/default expiry was enforced as a hard logout deadline, and the scheduler plus unlock/startup restore could fail closed without attempting OAuth refresh first. No live Matrix identifier, passphrase, token, or profile was used or recorded for this validation.

- `crates/mxcat-matrix/src/refresh.rs`: modeled expiry and `access_token_expires_at_ms` are scheduling hints, not authoritative server expiry (the SDK does not expose one). `decide_refresh` has no terminal expiry action; past refresh/expiry deadlines return `Refresh`, while retry backoff still gates attempts after modeled expiry.
- `crates/mxcat-runtime/src/engine/auth_refresh.rs`: the scheduler attempts refresh before any fail-closed path and after modeled deadlines, including startup restore and next unlock after daemon idle exit. Transient failures retain credentials and use bounded exponential backoff; success persists new credentials and reports `Healthy` (a refreshed but already-due deadline backs off instead of tight-looping). Fail-closed deletion occurs only after a refresh attempt on terminal auth/revocation, missing refresh token, identity mismatch, or persistence failure. The terminal `Expired` status was removed.
- `crates/mxcat-matrix/src/sdk.rs` and `crates/mxcat-runtime/src/engine/backend.rs`: unlock restore attempts an OAuth refresh when `whoami` rejects an elapsed access token with 401 before mapping to terminal `LoginRequired`; terminal refresh errors fail closed and transient errors remain transient.
- Authentication, security, dependency, README, changelog, and credential-store documentation now describe modeled versus authoritative expiry, refresh-before-fail-closed, idle/startup refresh, and the earlier one-hour live expiry bug. Live OAuth refresh and terminal revocation propagation still require a live re-test after this fix.

Tests added/changed: `crates/mxcat-runtime/tests/auth_refresh.rs` now has 19 tests and `crates/mxcat-runtime/tests/login_session.rs` 34 tests (+7 runtime/workspace tests; matrix count unchanged). Coverage includes past modeled expiry and startup restore refresh success (one backend call, persisted credentials, `Healthy`, doctor pass, session retained), missed-window refresh, late unlock after daemon idle exit, unlock stale transient retention, missing-refresh-token fail-closed with a distinct reason after one attempt, terminal `invalid_grant` fail-closed after one attempt, in-flight refresh at modeled expiry joining instead of failing closed, explicit-expiry scheduling and retry backoff, plaintext token scans, and preserved coalescing/CAS/T20/T25/T26/T28/T29/T30 trust/marker/credential invariants.

Validation ran on `fwk394` (Rust 1.100.1 and 1.96.0, 28 CPUs, non-root, IPv6-disabled host so workspace runs used `--skip e15_local_bind_address_in_use_and_ipv6_only`; isolated `/tmp/mxcat-refreshfix-repo`, `/tmp/mxcat-refreshfix-target`, `/tmp/mxcat-refreshfix-target-196`, `/tmp/mxcat-refreshfix-logs`; `CARGO_PROFILE_TEST_DEBUG=0`, `CARGO_PROFILE_DEV_DEBUG=0`, `CARGO_INCREMENTAL=0`, `CARGO_BUILD_JOBS=16`, `TMPDIR=/tmp`; test commands detached with `setsid -w` and stdin `/dev/null`). All final gates exited 0:

| Check | Result |
|---|---|
| `cargo test -p mxcat-matrix --features sdk --locked` | 59 passed, 0 failed, 4 ignored; 114.48 s cold (includes compile) |
| `cargo test -p mxcat-runtime --locked` | 227 passed, 0 failed, 1 ignored; 104.05 s cold (includes compile) |
| `cargo test -p mxcat-runtime --features totp-v1 --locked` | 259 passed, 0 failed, 1 ignored; 101.38 s cold (includes compile) |
| `cargo test -p mxcat-runtime --features totp-v1,local-signaling,webrtc-backend --locked` | 275 passed, 0 failed, 4 ignored; 33.93 s warm clean rerun |
| `cargo test -p mxcat-runtime --all-features --locked` | 275 passed, 0 failed, 4 ignored; 34.56 s warm |
| `cargo test --workspace --locked -- --skip e15...` | 689 passed, 0 failed, 5 ignored; 63.96 s |
| `cargo test --workspace --all-features --locked -- --skip e15...` | 766 passed, 0 failed, 8 ignored; 82.10 s |
| targeted runtime (`--test auth_refresh --test login_session --all-features --locked`) | 53 passed, 0 failed, 0 ignored; 5.08 s (19 + 34) |
| `cargo clippy --workspace --all-targets --locked -- -D warnings` / all-features | passed; 51.56 s / 60.30 s |
| `cargo fmt --all -- --check` / fuzz fmt+metadata | passed; 2.31 s / 0.13 s + metadata ok |
| `RUSTDOCFLAGS="-D warnings" cargo doc --workspace --no-deps --locked` | passed; 73.49 s |
| `reuse lint` | passed; 349/349 files, MPL-2.0, 0 read errors; 0.64 s |
| `cargo deny check` root + `fuzz/` | passed; 1.33 s / 0.92 s; advisories/bans/licenses/sources ok; fuzz showed existing unused Zlib allowance warnings |
| `bash scripts/check-docs.sh` | passed; 23 Markdown, 33 metadata; 0.22 s |
| gitleaks 8.30.1 `dir --no-banner --redact --exit-code 1 .` | passed; 0 leaks, ~7.18 MB scanned in 1.01 s (wall 1.62 s) |
| `cargo +1.96.0 check --workspace --all-features --locked` | passed; 75.76 s |
| Android/default/host metadata gates | passed; Android all-features 448 unique names (485 packages), host default 488 unique names (530 packages), host all-features 527 unique names (569 packages); required TOTP packages present; `keyring`, `zbus`, `secret-service`, `zbus-secret-service-keyring-store`, `mdns-sd` absent on Android; default host has no `keyring`; `features.py --check-default-off` PASS |

Flakes: the first `runtime-combo` run failed once at `totp_handshake::totp_loopback_challenge_retry_ready_replay_and_no_premature_tcp` (`NOT_FOUND: job not found` on `Stop`) while an unrelated cargo test was consuming CPU on the shared host. The clean feature-combo rerun (275/0/4, 33.93 s), all-features runtime run (275/0/4, 34.56 s), and 5 direct `totp_handshake` repeats all passed; no persistent failure or code-related flake was observed.

Residual gaps/SKIPs: live OAuth token refresh, terminal revocation propagation, and live-binary validation after this fix remain pending; the earlier live sessions that expired about one hour after login are attributed to the fixed bug, and no new live pass is claimed. The four `mxcat-matrix` ignored live tests remain empty stubs, `e15` remains the `fwk394` IPv6-disabled environment skip, the SDK restore 401 fallback is compile-covered but not live-tested, Android runtime/NDK compile probe was not rerun (metadata gates only), and `main`, PR #2, and other feature branches were not modified.

> **NET-1 addendum:** Branch `mxcat/network-disclosure` on base `7bcf3102a323e9669450c3ddff524e1c5e17f437` wires the pre-gathering STUN/TURN disclosure gate and status observed-candidate reporting; its `hal` validation is recorded under [NET-1 pre-gathering disclosure validation](#net-1-pre-gathering-disclosure-validation). Follow-up review fixes on top of `acb22839e0af89a443f9734eb98a217418a4c4dd` order external-policy disclosure before locked-store unlock and Matrix restore/sync and restrict observed candidate network details to the owning IPC connection. The two-host live run above predates this gate and did not exercise the interactive disclosure prompt. Deterministic tests use mock/injected backends and make no public STUN/TURN network calls; live interactive confirmation and a controlled STUN/TURN lab remain pending.

## Final main `e3a5025` validation (I24)

Final main `e3a502501b97b4d4ba779aaa34e4b638cb9e0688` (tree
`bfcb5e7e1099684400ba04c22e33b14562576aea`) integrates T11/T12–T15 with the
privacy/approval surface, suspend-aware clock, OAuth refresh scheduling,
pre-gathering network disclosure, credential-marker recovery, T27
documentation/performance/systemd work, T28/T29/T30 credential and refresh
serialization fixes, and release packaging. Integration validation (I24) on
`hal` and `fwk394`, Rust 1.100.1, separate `/home/agent/mxcat-i24` and
`/tmp/mxcat-i24` work dirs/targets, detached `setsid -w` runs, recorded:

- `hal`: default workspace 528 passed, 0 failed, 5 ignored; all-features
  workspace 529 passed, 0 failed, 5 ignored; runtime all-features 206 passed,
  0 failed, 1 ignored (performance test ignored); matrix `--features sdk` 59
  passed + 4 ignored; rtc `--features webrtc-backend` 44 passed; cli 54
  passed; tcp 64 passed; core 52 passed; protocol 49 passed; performance test
  compile/list rc=0 (ignored test listed, not run); clippy default/all-features,
  fmt, fuzz fmt/metadata, doc `-D warnings`, release build, man example, cargo
  deny root+fuzz, check-docs (17 Markdown, 24 metadata), systemd-analyze verify,
  benchmark `--help`/`--dry-run`, and release smoke (FAILURES=0) passed; `reuse
  lint` 260/260; gitleaks 8.30.1 exact CI command (1.264 s, 0 leaks); Rust
  1.96.0 exact minimum-rust checks/tests passed (`check --workspace`, `test
  --workspace` 528 passed/0 failed/5 ignored, `check --all-features`, `test
  --all-features` 529 passed/0 failed/5 ignored).
- `fwk394`: workspace `--skip e15_local_bind_address_in_use_and_ipv6_only` 527
  passed, 0 failed, 5 ignored; all-features `--skip e15` 528 passed, 0 failed,
  5 ignored; full workspace 478 passed, 1 failed, 5 ignored with only the known
  IPv6-disabled `e15` failure and no timing flake; runtime all-features 206
  passed, 0 failed, 1 ignored; matrix 59 passed + 4 ignored; rtc 44 passed; cli
  54 passed; tcp `--skip e15` 63 passed, 0 failed, 1 filtered; core 52 passed;
  protocol 49 passed; clippy default/all-features, fmt, fuzz fmt/metadata, doc,
  release, man example, reuse 260/260, cargo deny root+fuzz, check-docs (17/24),
  systemd-analyze verify, benchmark dry-run, and release smoke passed; the
  release binary is identical to `hal`.
- Both hosts built the identical release binary SHA-256
  `2c0206e64c0db1a6aca864ff549e75df77fea04c84ae0f9513921025a43ab999` (96,828,920
  bytes); smoke covered version/help, `login --strict-isolation`, `doctor
  --network` help, verify/listen/connect flags, doctor/status JSON, completions
  bash/zsh/fish (39,522/34,490/39,094 bytes), man page (2,661 bytes), retired
  two-positional exit 2, external STUN disclosure exit 2, host-only
  `LOGIN_REQUIRED` exit 3, and no leftover daemon or socket.
- The first validation attempt used long `TMPDIR` paths that pushed generated
  Unix socket paths above the 107-byte `sun_path` limit; reruns with short real
  `TMPDIR` directories passed auth_refresh and full suites. This is a test-side
  portability quirk; CI uses short `/tmp`. Pre-existing Cargo manifest warnings
  (`unused workspace dependency rand`, unused `tracing` in `mxcat-tcp`) remain
  non-fatal; clippy `-D warnings` and all required gates exited 0.

| Check | `hal` (64 CPUs) | `fwk394` (28 CPUs, IPv6 disabled) |
|---|---|---|
| `cargo metadata --locked` | 0.34 s; 513 packages, 513 resolve nodes, max `rust_version` 1.96 | 0.39 s; same metadata |
| `cargo test --workspace --locked` | 49.47 s; 528 passed, 0 failed, 5 ignored | full run 50.75 s; 478 passed, 1 failed (known `e15` IPv6 environment only), 5 ignored, no timing flake; `--skip` 56.70 s; 527 passed, 0 failed, 5 ignored |
| `cargo test --workspace --all-features --locked` | 49.88 s; 529 passed, 0 failed, 5 ignored | `--skip e15` 57.79 s; 528 passed, 0 failed, 5 ignored |
| `cargo test -p mxcat-runtime --all-features --locked` | 13.29 s; 206 passed, 0 failed, 1 ignored (performance test) | 15.06 s; 206 passed, 0 failed, 1 ignored |
| `cargo test -p mxcat-matrix --features sdk --locked` | 22.76 s; 59 passed, 0 failed, 4 ignored | 95.31 s; 59 passed, 0 failed, 4 ignored |
| `cargo test -p mxcat-rtc --features webrtc-backend --locked` | 22.16 s; 44 passed | 23.84 s; 44 passed |
| `cargo test -p mxcat-cli --locked` | 63.37 s; 54 passed | 66.54 s; 54 passed |
| `cargo test -p mxcat-tcp --locked` | 10.98 s; 64 passed | `--skip e15` 12.29 s; 63 passed, 0 failed, 1 filtered |
| `cargo test -p mxcat-core --locked` | 0.35 s; 52 passed | 0.37 s; 52 passed |
| `cargo test -p mxcat-protocol --locked` | 4.11 s; 49 passed | 4.53 s; 49 passed |
| `cargo clippy --workspace --all-targets --locked -- -D warnings` | 55.27 s; exit 0 (manifest warnings only) | 59.30 s; exit 0 (same warnings) |
| `cargo clippy --workspace --all-targets --all-features --locked -- -D warnings` | 0.83 s; exit 0 | 0.77 s; exit 0 |
| `cargo fmt --all -- --check` / fuzz fmt+metadata | 1.50 s / 0.10 s + 0.15 s; exit 0 | 1.49 s / 0.13 s + 0.17 s; exit 0 |
| `RUSTDOCFLAGS="-D warnings" cargo doc --workspace --no-deps --locked` | 42.22 s; exit 0 | 41.89 s; exit 0 |
| release build / man example | 139.71 s / 1.10 s; exit 0 | 179.13 s / 1.17 s; exit 0 |
| `reuse lint` | 0.93 s; 260/260 files, MPL-2.0 | 0.62 s; same |
| `cargo deny check` root + fuzz | 1.37 s + 0.91 s; all checks ok | 1.29 s + 0.85 s; same |
| `scripts/check-docs.sh` | 0.14 s; OK (17 Markdown, 24 metadata) | 0.16 s; OK (same counts) |
| gitleaks 8.30.1 exact CI command | 1.264 s; 0 leaks (`no leaks found`) | not rerun (same tree) |
| systemd-analyze verify / bench dry-run | 0.10 s / 0.20 s; exit 0 | 0.09 s / 0.22 s; exit 0 |
| release binary | SHA-256 `2c0206e64c0db1a6aca864ff549e75df77fea04c84ae0f9513921025a43ab999`, 96,828,920 bytes | identical binary |
| release binary smoke | FAILURES=0 (24 PASS lines including socket post-check) | FAILURES=0 (same suite) |
| Rust 1.96.0 check/test | check 65.94 s; test 152.28 s 528/0/5; all-features check 0.79 s, test 64.39 s 529/0/5 | not rerun on `fwk394` |
| leftover check | no mxcat processes; pre-existing stale `/tmp/mxcat-t9b-141942-6/runtime/mxcat/default/daemon.sock` untouched; no source-tree `target` symlink; clean worktree | no processes, sockets, or target symlink; clean worktree |

### T27 documentation, performance, and systemd checks (integrated)

T27 branch `mxcat/final-docs-perf-systemd` added documentation, an ignored
loopback benchmark harness/script, and systemd example units; it was integrated
through I22 and revalidated in I24. T27's baseline was measured on the pre-I24
production source at the T27 base; T28/T29/T30 later changed runtime
credential and refresh serialization paths, and the benchmark was not rerun in
I24 (compile/list, script `--help`, and dry-run passed). Measurement
methodology, fixed workload, hardware/build/commit, percentiles, throughput,
process RSS/CPU/FD high-water, noise notes, and pending one-hour/two-host work
are in [Performance](performance.md); raw logs and `SHA256SUMS` stayed outside
git under the T27 orchestration artifacts. Design-required one-hour soak and
two-host measurements remain pending and are not claimed.

- **CLI documentation (DOC-3):** T27 rechecked top-level and every subcommand
  help, bash/zsh/fish completions, `mxcat-man` man-page generation, and offline
  JSON/human samples; I24 re-ran the release smoke against final binary
  SHA-256 `2c0206e6...`, producing the same completion sizes
  (39,522/34,490/39,094 bytes), a 2,661-byte man page, retired two-positional
  exit 2, doctor/status JSON, strict-isolation warning/refusal exit 10,
  external STUN disclosure exit 2, host-only `LOGIN_REQUIRED` exit 3, and no
  leftover process/socket. External Matrix/TURN/live behavior remains tracked
  below.
- **systemd (SYS-1):** added `examples/systemd/mxcat-daemon@.service`,
  `examples/systemd/mxcat-listen-example.service`, and
  [systemd user units](systemd.md). Units document `Restart=on-failure`,
  `ExecStop` listener cleanup, user-level hardening, manual (non-automatic)
  installation, headless passphrase/network-disclosure limitations, and use
  host-only `--no-stun --turn off` for the example listener.
  `systemd-analyze verify` (systemd 255) on `hal` and `fwk394` exits 0 after
  substituting `/bin/true` for the uninstalled `/usr/bin/mxcat` path; I24
  reran verify with rc=0 on both hosts. Verifying the literal units reports
  only that missing executable path. No live systemd user-manager boot was
  performed.
- **Branch checks:** final I24 `cargo fmt --all -- --check`, `bash -n
  scripts/bench-loopback.sh`, script `--help`/`--dry-run`, targeted CLI binary
  checks, `scripts/check-docs.sh` (17 Markdown, 24 metadata files), `reuse lint`
  (260/260 files, MPL-2.0), `cargo deny check` root/fuzz, rustdoc, and
  `git diff --check`/`git show --check` passed.

## Environments

| Environment | Hardware and OS | Rust and tools | Target/features | Final validation role |
|---|---|---|---|---|
| local terok container | `picongpu-bot-cli-m84rm`, kernel `6.17.0-1033-oem`, x86_64, 14 CPUs, 30 GiB RAM | rustc/cargo 1.100.1, reuse 6.3.0, cargo-deny 0.22.3 | no Rust build or test run locally | documentation edits, `scripts/check-docs.sh`, `reuse lint`, `git diff --check`, stale-value inspection, publication verification |
| `hal` via computeMCP | container `c692209a108c`, x86_64, 64 CPUs, 251 GiB RAM (244 GiB available), IPv6 loopback available | rustc/cargo 1.100.1 (`20ddd0171`), rustfmt 1.11.0, clippy 0.1.100, reuse 6.3.0, cargo-deny 0.22.3, gitleaks 8.30.1, Rust 1.96.0 toolchain | separate I24 copy `/home/agent/mxcat-i24` and targets under `/tmp/mxcat-i24`, `CARGO_BUILD_JOBS=16`; tests detached with `setsid -w ... < /dev/null` | build, full test, gates, Rust 1.96 checks/tests, release-binary, gitleaks, and smoke run; live listener host |
| `fwk394` via computeMCP | container `337def6dbb2f`, x86_64, 28 CPUs, 125 GiB RAM (123 GiB available), `/proc/sys/net/ipv6/conf/all/disable_ipv6=1` | same toolchain and versions as `hal` (Rust 1.96 not rerun here) | separate I24 copy `/home/agent/mxcat-i24` and targets under `/tmp/mxcat-i24`, `CARGO_BUILD_JOBS=14`; tests detached with `setsid -w ... < /dev/null` | second-host build, tests with IPv6 skip variant, gates, release-binary, and smoke run; live connector host |

Additional toolchain and harness facts:

- Rust 1.100.1 was used for both hosts. The workspace declares MSRV `1.96` (`rust-version = "1.96"`), and metadata reports `max rust_version = 1.96` across all 513 locked packages. I24 reran Rust 1.96.0 on `hal` (`check --workspace` exit 0, `test --workspace` 528 passed/0 failed/5 ignored, `check --all-features` exit 0, `test --all-features` 529 passed/0 failed/5 ignored); the earlier T2b/T2c evidence and CI `minimum-rust` job are in [dependencies](dependencies.md#minimum-supported-rust-version).
- Android NDK r27c arm64 compile evidence is recorded in [dependencies](dependencies.md#android-probe) and repeated by the CI `android-arm64` job in `.github/workflows/ci.yml` (`cargo check --workspace --all-features --locked --target aarch64-linux-android`). It is compile-only and was not rerun in I24 final validation; no Android runtime, JNI, Gradle, or APK test exists.
- Running cargo tests or the release-binary login smoke from a PTY that has a controlling terminal makes `mxcat login` open `/dev/tty` for the store passphrase and wait. Validation runs detach with `setsid -w ... < /dev/null`; all reported results below use detached runs.
- `fwk394` has IPv6 disabled. Its `--skip e15_local_bind_address_in_use_and_ipv6_only` workspace run passes 527 tests with 0 failed and 5 ignored (all-features 528/0/5). The full workspace run stops at the known IPv6-environment failure `e15_local_bind_address_in_use_and_ipv6_only` at `crates/mxcat-tcp/tests/endpoint_policy.rs:846` (`IPv6 loopback ::1 is required`), with 478 passed, 1 failed, and 5 ignored; no timing flake occurred in I24. Do not report the skip variant as IPv6 verification.
- Cargo emitted non-fatal manifest warnings for the unused workspace dependency `rand` and the unused `tracing` dependency in `mxcat-tcp`; clippy with `-D warnings` still exited 0 on both hosts.

## Fixes included after T11b

- **T12f (`16cedcd`, branch `mxcat/t12-verify-target`):** tracks owner cross-signing separately from Matrix verification and allows `mxcat verify --device` to target an owner-cross-signed device such as an existing Element session. Trust, approval, and access checks still require full verification; unverified non-cross-signed targets remain rejected.
- **T13b (`2de9cfd`, branch `mxcat/t13-fix-ice`):** runtime RTC session drivers now apply `SessionCmd::RemoteCandidates` at every connector and listener stage, including wait-connected and control-handshake waits, and buffer listener candidates that arrive before the driver starts. Closed transports stay terminal while non-fatal candidate drops do not fail the session; a loopback regression test gates on remote candidate delivery.
- **T13d (`2c1356b`, branch `mxcat/t13-frame-limit`):** RTC raw data-channel frames are capped at 16 KiB including the one-byte DATA opcode. The runtime now negotiates and sets a 16383-byte RTC DATA payload ceiling; boundary tests cover the 16384-byte encoded frame, local rejection of a 16384-byte payload before the adapter, and a strict raw-limit channel round trip.
- **T14 work task (`5608c86`, included in `2d62bb7`):** serializes approval and audit mutation, persistence, and backend sync through a shared gate across `TrustChanged`, enrollment handlers, and IPC commands; fails closed with a durable poison marker and storage errors when approval or audit persistence fails; and maps allocation-time relay-only/TURN and pre-connection RTC/control `NoIcePath` failures to `NO_ICE_PATH`. Regression tests cover the concurrent trust race, save failures, and pre-connect error mapping.
- **T15 work task (`7b5a2a6`, branch `mxcat/t15-trust-race`; merged in `2d62bb7`):** adds a trust epoch and revalidates trust snapshots inside the approval gate so a stale trust command cannot undo a trust change; persists durable approval poison markers when backend approval sync fails; and adds regression tests for trust-change ordering, backend-sync poison, handshake-timeout `NEGOTIATION_FAILED` mapping, and listener early-candidate ordering. Runtime all-features tests increased from 125 to 129.
- **AUTH-1 (historical branch `mxcat/oauth-refresh`, base T16 `7bcf310`, parent `2d62bb7`; its hard modeled-expiry fail-closed policy is superseded by the `feat/auth-refresh-fix` validation above):** adds deterministic OAuth refresh policy in `crates/mxcat-matrix/src/refresh.rs` (explicit/legacy expiry deadlines, pre-expiry margin, bounded retry backoff, wait/refresh/expiry decision) and the runtime scheduler in `crates/mxcat-runtime/src/engine/auth_refresh.rs`. One daemon task wakes from an injected timer, compares the injected clock, refreshes through the single-owner primitive without holding shared locks across SDK awaits, persists refreshed credentials atomically through the encrypted store, retries transient failures with bounded backoff, fails closed on expiry/revocation/mismatch/persistence failure, and surfaces secret-free `auth_refresh` state through `mxcat doctor`. Mock clock/timer/backend tests in `crates/mxcat-runtime/tests/auth_refresh.rs` cover pre-expiry refresh, concurrent scheduler+caller single-owner coalescing, persistence without plaintext tokens, transient failure then expiry, terminal revocation, and shutdown without leaked tasks. Branch validation on `hal` recorded `mxcat-matrix --features sdk` 54 passed + 4 ignored, `mxcat-runtime --all-features` 141 passed, `mxcat-cli` 47 passed, clippy `-D warnings`, fmt, doc `-D warnings`, `scripts/check-docs.sh`, and `reuse lint` passing. Live homeserver OAuth token refresh/revocation propagation and two-machine checks remain external pending work; no live refresh pass is claimed.
- **S1 (`cf589b8`, branch `mxcat/secret-scan-fix`):** replaced five synthetic curve-key fixture strings in `crates/mxcat-runtime/tests/engine_commands.rs` that triggered the gitleaks generic-api-key entropy rule with clearly non-secret `test-fixture-*` strings. No allowlist or scanner configuration was added; test behavior is unchanged.
- **T23-1 suspend-aware clock (branch `mxcat/suspend-clock`, base `7bcf310`; R2b follow-up on `9b1cdfb`):** runtime lease/heartbeat/suspect/session timers, pending discovery deadlines, driver handshake deadlines, verification deadlines, and daemon job age/wait deadlines use the suspend-aware monotonic clock (`CLOCK_BOOTTIME` through the existing `nix` `time` feature on Linux/Android; a process-monotonic fallback elsewhere is selected once and latched). The actor checks overdue timers synchronously before dispatching or admitting work after a clock jump, and TCP accept, stream-admission, handshake, and forwarding paths enforce a suspend-aware lease expiry guard before processing I/O. Deterministic clock-jump tests cover lease expiry, immediate stale connect/read refusal before actor dispatch, and fresh exclusive admission; no live OS suspend/resume was run.

### T23-1 suspend clock validation

Validated on branch `mxcat/suspend-clock` at `9b1cdfbe9c5e98091970c6c02db997c13d3e6c6c` plus the R2b follow-up commit based on it (branch base `7bcf3102a323e9669450c3ddff524e1c5e17f437`, parent main `2d62bb79b77b9588b47b18092150cfbfdbcfb285`). `hal` runs used Rust 1.100.1, `CARGO_TARGET_DIR=/home/agent/mxcat-hal-t22-target`, `CARGO_BUILD_JOBS=16`, and detached `setsid -w`; validation logs stayed outside the repository. Local terok checks used Rust 1.100.1 and the installed 1.96.0 toolchain.

- `cargo test -p mxcat-runtime --all-features --locked` (`hal`): 142 passed, 0 failed, 0 ignored; 23 s wall warm. Includes 27 unit tests (including five clock tests, one covering latched clock-source selection) and `engine_loopback::suspend_clock_jump_expires_lease_before_new_admission_and_blocks_stale_io`, which attempts stale stream I/O and a stale local connect immediately after the clock jump before any new actor message.
- `cargo test -p mxcat-core --locked` (`hal`): 52 passed, 0 failed, 0 ignored; 1 s wall warm. Includes `has_overdue_timers_reports_lease_and_attempt_deadlines_after_jump`.
- `cargo test -p mxcat-tcp --locked` (`hal`): 64 passed, 0 failed, 0 ignored; 7 s wall warm. Includes `session_forward::connector_expiry_guard_blocks_stale_accept_before_invalidation` and `session_forward::expiry_guards_block_existing_stream_forwarding`.
- `cargo test -p mxcat-rtc --features webrtc-backend --locked` (`hal`): 41 passed, 0 failed, 0 ignored; 24 s wall (including feature build).
- `cargo test -p mxcat-cli --locked` (`hal`): 47 passed, 0 failed, 0 ignored; 79 s wall (including build).
- `cargo clippy -p mxcat-core -p mxcat-tcp -p mxcat-runtime -p mxcat-rtc -p mxcat-cli --all-targets --all-features --locked -- -D warnings`: exit 0 (6.7 s wall warm).
- `cargo fmt --all -- --check`, `RUSTDOCFLAGS="-D warnings" cargo doc --workspace --no-deps --locked` (12 s), `scripts/check-docs.sh` (13 Markdown, 16 metadata), `reuse lint` (205/205 files, MPL-2.0), and `git diff --check`: exit 0.
- Earlier W2 MSRV checks (`cargo +1.96.0 check -p mxcat-core --locked` and `cargo +1.96.0 check -p mxcat-runtime --no-default-features --locked`, 58.07 s) passed in the local terok container; the R2b follow-up uses only APIs available in Rust 1.96 and was not rerun under MSRV. `hal` has only the stable 1.100.1 toolchain.
- No live OS suspend/resume was performed; real Linux suspend across a live listener/connector lease and queued-client interrupt remain pending.

## Credential revocation marker recovery (T25/T26)

T25 made credential deletion failures fail closed with a private, atomic, bounded `credentials.revoked` marker and blocked restore/login while the marker existed. T26 closes the stale-marker dead end without weakening that guarantee:

- If the marker exists while `credentials.enc` is absent (for example a crash after deleting credentials but before removing the marker, or a resolved deletion error whose marker was not yet cleared), the marker is stale and is cleared safely at startup, unlock, or credential load; fresh authenticated login then saves new credentials. No revoked credentials exist to restore in this state.
- If the marker and `credentials.enc` both exist, startup, unlock, and login remain fail-closed with `CredentialsRevoked`; a successful retried logout/delete removes both files. If marker persistence itself fails, approval state is poisoned fail-closed instead of leaving credentials restorable.
- Marker files remain `0600` in the `0700` state directory, are written atomically with at most 512 bytes of sanitized error text, contain no tokens or secrets, and reject symlinks, unsafe modes, and non-regular files. A credential path that is a symlink or non-regular file also keeps the marker fail-closed.
- If both `credentials.revoked` and `credentials.enc` remain after restart, no profile-reset command exists: stop the daemon and discard the profile state directory (or delete both files together plus the SDK crypto store) before a fresh login. Never delete only the marker.

Automated coverage: `crates/mxcat-runtime/tests/store_safety.rs::stale_credential_revocation_marker_recovers_only_when_credentials_file_is_absent` (stale-marker clearing across `load_restored`/`load_credentials`/`unlock`, fail-closed marker+credentials paths, retry delete, marker symlink/mode/directory/atomic-bounds checks); `crates/mxcat-runtime/tests/login_session.rs::stale_revocation_marker_without_credentials_allows_fresh_login_and_clears_marker`, `revocation_marker_with_existing_credentials_still_fails_closed_on_restart`, `transient_delete_failure_retry_logout_clears_marker`, and `credential_marker_persistence_failure_still_poisons_fail_closed`; the existing T25 `credential_revocation_marker_fails_closed_and_clears_on_delete_or_login` and `credential_delete_failure_is_fail_closed_for_refresh_logout_and_restart` remain unchanged.

Branch `mxcat/t26-marker-recovery` validation on `hal` at source commit `45e217a80c87fbfd05b0cc4b38f9fe60da52f70f` (tree `93250e1df61ec11af3303d56f10f161d20447489`, isolated `/home/agent/mxcat-t26` and `/home/agent/mxcat-hal-t26-target`, detached `setsid -w` runs):

- Tests: `mxcat-runtime --all-features` 165 passed, 0 failed, 0 ignored (17554 ms); `mxcat-matrix --features sdk` 50 passed, 0 failed, 4 ignored (26669 ms); `mxcat-rtc --features webrtc-backend` 41 passed, 0 failed, 0 ignored (6627 ms); `mxcat-cli` 47 passed, 0 failed, 0 ignored (2588 ms).
- Gates: clippy (`-p mxcat-runtime -p mxcat-rtc -p mxcat-matrix -p mxcat-cli --all-targets --all-features --locked -- -D warnings`) 0 warnings (1547 ms); `cargo fmt --all -- --check` passed (1293 ms); `RUSTDOCFLAGS=-D warnings cargo doc --workspace --no-deps --locked` passed (2797 ms); `scripts/check-docs.sh` passed (121 ms); `reuse lint` passed (861 ms); `git diff --check` and clean-worktree checks passed.
- Release binary on `hal`: `/home/agent/mxcat-hal-t26-target/release/mxcat`, SHA-256 `4189ba1e375d1476c23a8da3573436c54c1763d95a4f69ae4cbf2ae0197545c4`, size `96707032` bytes. The separate fresh target was compiled cold once (runtime test 120315 ms, release build 140067 ms); the timed results above are the final rerun at `45e217a` after a test-only correction, with dependencies already built. The later documentation-only update in this section does not change source, tests, or the release binary.

## Credential mutation race fixes (T28)

Branch `mxcat/credential-races` (merged through I22 and included in final main `e3a5025`) serializes credential installation, clearing, deletion and revocation-marker writes under one runtime credential operation lock ordered before the approval gate. Logout and fail-closed cleanup only delete or mark the observed credential generation, and the daemon delegates logout credential deletion to the engine instead of deleting a second time. `unlock` and startup restore capture the credential/trust epoch and stored-credential snapshot before awaiting backend restore and revalidate them afterward; a concurrent logout, fail-closed clear or fresh login aborts the stale restore without installing credentials or identity and tears down any matching restored backend session. Successful login, unlock and restore reset stale terminal/retry refresh status and wake the scheduler. I24 integrated runtime all-features runs 206 passed, 0 failed, 1 ignored (performance test) on `hal` and `fwk394`.

T29 follow-up (`mxcat/credential-session-guard`, 40889d8, merged through I23 and included in final main `e3a5025`) adds per-install backend session generations and guarded logout/discard, serialized restore attempts, credential-lock waiter barriers in place of the T28 fixed sleeps, and tests for duplicate unlock, same-device re-login/refresh stale discard, concurrent same-device login versus restore, and refresh-status ordering.

Deterministic barrier tests cover concurrent logout and fail-closed during unlock/restore awaits (`login_session::unlock_restore_aborts_and_discards_session_after_concurrent_logout`, `unlock_restore_aborts_and_discards_session_after_concurrent_fail_closed`, `restore_aborts_and_discards_session_after_concurrent_logout`), fresh login versus logout/fail-closed credential delete including failed delete without marker poisoning (`auth_refresh::concurrent_fresh_login_survives_logout_credential_delete`, `failed_logout_delete_does_not_poison_fresh_login`, `concurrent_fresh_login_survives_fail_closed_delete`), terminal-to-fresh-login doctor state (`auth_refresh::terminal_refresh_status_resets_after_fresh_login_and_doctor_passes`), and daemon logout without a second delete (`daemon_runtime::logout_does_not_delete_credentials_saved_after_engine_logout`).

### T30 live unlock and refresh serialization

Branch `mxcat/unlock-refresh-guard` (`dd39bcf`, merged through I24 into main `e3a5025`) serializes live refresh persistence with restore installation. Refresh persistence acquires `session_restore_lock` before `credential_lock` (neither lock is held across the backend refresh await), and an accepted startup restore advances the credential epoch like unlock acceptance. A refresh that finishes its backend call on live generation g1 while a live-profile `unlock` restore awaits can no longer persist refreshed credentials C2 against the g1-to-g2 replacement: unlock accepts g2 with the original credentials and the refresh returns the superseded current credentials, or any concurrent logout/fail-closed/new-login change supersedes or discards both coherently. Refreshed credentials never exist without a matching live backend session, and lock order stays `session_restore_lock` before `credential_lock` before `approval_gate`.

Deterministic barrier tests: `login_session::live_unlock_and_refresh_keep_credentials_and_backend_session_coherent` releases the refresh backend while restore is paused, asserts persistence waits on the restore section and the store keeps C1, then accepts g2 with C1 and checks refresh result, non-terminal refresh status, doctor credentials/auth_refresh/account checks, and `Devices`; `login_session::persisted_refresh_before_live_unlock_keeps_new_credentials_with_session` covers refresh persisted before unlock and accepted with g2; `login_session::blocked_refresh_persistence_and_live_unlock_logout_stay_fail_closed` covers logout while refresh persistence waits and restore is paused, asserting only the speculative g2 is discarded, refresh fails `LoginRequired`, no credentials/live session/revocation marker remain, and doctor is coherent. Existing T28/T29 concurrent logout and fail-closed restore tests remain unchanged.

Validation on `hal` at the T30 branch (separate target `/home/agent/mxcat-hal-t30-target`) recorded `mxcat-runtime --all-features` 206 passed, 0 failed, 0 ignored; `mxcat-matrix --features sdk` 59 passed, 0 failed, 4 ignored; `mxcat-rtc --features webrtc-backend` 44 passed; `mxcat-cli` 54 passed; `mxcat-tcp` 64 passed; clippy `-D warnings`, `cargo fmt --all -- --check`, `RUSTDOCFLAGS=-D warnings cargo doc --workspace --no-deps --locked`, `scripts/check-docs.sh`, `reuse lint`, and `git diff --check` passed. Final I24 integration validation on main `e3a5025` confirmed runtime 206 passed/0 failed/1 ignored (performance test) on both hosts; final documentation re-pin is completed by T31 for `e3a5025`/tree `bfcb5e7e1099684400ba04c22e33b14562576aea`.

## NET-1 pre-gathering disclosure validation

This addendum validates the disclosure change on `hal` only (no live Matrix/TURN/STUN network calls, no live host/profile reuse). Base commit `7bcf310` is the T16 trust-hardening branch; the follow-up fixes validate the tree on top of `acb2283`. No live two-host rerun was performed for this change.

Implemented behavior:

- `mxcat-rtc` computes a `NetworkDisclosure` for the effective policy: configured STUN URIs (scheme/host/port), TURN mode, relay-only and IP-family settings, and observed/contacted metadata (local interface IP/ports, STUN-observed public source IP/UDP port/timing and server-reflexive candidates, Matrix TURN relay IP/ports and relayed volume/endpoints, Matrix routing metadata; relay-only reports suppression of non-relay local candidates). `AdapterConfig::validate` rejects external STUN/TURN policies without explicit consent with `RtcError::NetworkDisclosureRequired` before TURN provider lookup or WebRTC session creation.
- The daemon's `Listen`/`Connect` handling returns the typed `network_disclosure_required` IPC result containing the safe disclosure and creates no job/engine start when the effective policy contacts external STUN/TURN and `network_consent` is false. This check runs before the locked-store check, so a locked store is not unlocked and no Matrix session restore/sync starts before external-policy disclosure consent; refusal leaves the store locked and performs no unlock, backend start, or network gathering. Host-only `--no-stun --turn off` keeps the prior locked-store check flow. `network_consent` is an optional schema-compatible field omitted from canonical wire JSON when false. The engine repeats the check before RTC peer creation and carries consent into `RtcSessionRequest`/`AdapterConfig`.
- The CLI handles the disclosure result by printing the disclosure and `Allow mxcat to contact these STUN/TURN services and gather ICE candidates? [y/N]` on `/dev/tty` with echo off; `--json` keeps stdout machine-readable. Only explicit `y`/`yes` resends the request with `network_consent = true`; refusal, empty input, missing controlling terminal, or prompt read failure returns `NETWORK_DISCLOSURE_DECLINED`/`NETWORK_DISCLOSURE_REQUIRED` (exit 2) with the disclosure in the error message and starts no unlock, Matrix session restore/sync, job, or network gathering. Host-only `--no-stun --turn off` needs no external confirmation.
- After gathering, local candidate events are reported to the job registry as observed type/address/port/protocol summaries. `status` returns candidate `address`, `port`, and `protocol` only to the IPC connection that owns the job; other same-UID daemon connections receive `candidate_type` only with those fields omitted (JSON optional `observed_candidates` omitted when empty; human status adds an `OBSERVED_CANDIDATES` column). Job metadata remains visible to same-UID daemon clients, and logs remain address-redacted.

Tests added (deterministic/mocked/injected):

- `mxcat-rtc` `tests/network_policy.rs`: `disclosure_lists_configured_hosts_and_metadata_exposure`, `local_candidate_event_exposes_observed_ip_port_and_protocol`.
- `mxcat-rtc` `tests/webrtc_loopback.rs`: `rtc_gathering_refuses_unconfirmed_stun_turn_before_provider_or_gather` (recording TURN provider asserts zero calls; host-only still builds).
- `mxcat-runtime` `tests/network_disclosure.rs`: `daemon_requires_disclosure_before_starting_stun_turn_jobs` (default/custom STUN and Matrix TURN rendering, no engine start on refusal, consent starts job, host-only accepted non-interactively), `locked_store_requests_disclosure_before_unlock_or_backend_start` (locked profile returns disclosure before unlock/Matrix restore, host-only still returns `STORE_LOCKED`, explicit consent alone does not unlock), `disclosure_wire_and_old_frames_stay_compatible`.
- `mxcat-runtime` `tests/engine_loopback.rs`: `status_reports_observed_local_candidates_with_ip_and_port` (fake candidate event surfaces host 127.0.0.1:40000/udp), `status_redacts_observed_candidates_for_non_owner_connection` (owner status keeps address/port/protocol; second same-UID connection and single-job selector see candidate_type only).
- `mxcat-cli` `tests/config_output.rs`: `network_disclosure_rendering_and_status_observed_candidates` (configured-host/metadata rendering, optional status field compatibility).
- `mxcat-cli` `tests/cli_binary.rs`: `stun_turn_disclosure_consent_gate_is_fail_closed_and_deterministic` (non-interactive JSON/human fail closed, injected callback refusal/missing-terminal start no job, explicit confirmation starts one job), `locked_store_disclosure_consent_precedes_unlock_and_decline_starts_nothing` (injected consent callback fires before any engine unlock on a locked store; decline and locked host-only request perform no unlock, backend start, or job creation and leave the store locked).

Final validation on `hal` (separate `CARGO_TARGET_DIR=/home/agent/mxcat-hal-t24-target`, `CARGO_BUILD_JOBS=16`, detached runs with `setsid -w ... </dev/null`; no public STUN/TURN calls; tree on top of `acb2283`; target directory was cold, so test timings include dependency compilation):

| Check | Result |
|---|---|
| `cargo test -p mxcat-runtime --all-features --locked` | passed; 141 passed, 0 failed, 0 ignored (131.94 s) |
| `cargo test -p mxcat-rtc --features webrtc-backend --locked` | passed; 44 passed, 0 failed, 0 ignored (24.11 s) |
| `cargo test -p mxcat-cli --locked` | passed; 50 passed, 0 failed, 0 ignored (82.90 s) |
| `cargo clippy -p mxcat-runtime -p mxcat-rtc -p mxcat-cli --all-targets --all-features --locked -- -D warnings` | passed; exit 0 (60.06 s) |
| `cargo fmt --all -- --check` | passed; exit 0 (1.27 s) |
| `RUSTDOCFLAGS="-D warnings" cargo doc --workspace --no-deps --locked` | passed; exit 0 (45.42 s) |
| `bash scripts/check-docs.sh` | passed; exit 0 (0.13 s) |
| `reuse lint` | passed; exit 0 (0.91 s) |
| `git diff --check` | passed; exit 0 |

The test counts include the existing T16 behavior plus five new runtime tests over T16 (141 total: three from NET-1 plus two follow-up), three new RTC tests (44 total), and three new CLI tests over T16 (50 total: two from NET-1 plus one follow-up); existing tests and assertions were preserved (mock CLI foreground fixtures use explicit host-only `--no-stun --turn off` to avoid the new external-STUN confirmation prompt in non-TTY tests, and the runtime common test helper marks consent for its default external-STUN mock job fixture).

Pending live/controlled-lab work (not claimed by this addendum): interactive confirmation against a real `/dev/tty` and public/controlled STUN/TURN providers, verification that configured-host rendering matches actual network destinations with packet capture in a controlled lab, live TURN credential expiry/refresh and live `--relay-only` (existing T17/R06 gaps), and a live two-host rerun through the new disclosure gate. No public STUN/TURN network calls are made by these tests.

## Local signaling RTC policy validation (SIG-W3)

Branch `feat/local-signaling-rtc` on base main `e3a502501b97b4d4ba779aaa34e4b638cb9e0688` adds the strict local signaling RTC policy in `mxcat-rtc` only; runtime, CLI and core sources are unchanged. Validation was run on `hal` (Rust 1.100.1, isolated `/tmp/mxcat-sigw3/repo` and warm `/tmp/mxcat-sigw3-target` (initial dependency/build cache cold), detached `setsid -w` runs, no public STUN/TURN network calls) at source commit `fa8472de801aa1ccfd047c629cbcd538d7b9287b` (tree `b4aa6d916b34c462a2cb99dd303068a52f6a71c2`).

| Check | Result |
|---|---|
| `cargo test -p mxcat-rtc --features webrtc-backend --locked` | passed; 58 passed, 0 failed, 0 ignored (8.10 s warm) — 1 lib, 6 limits, 22 network_policy, 10 stats_classification, 19 webrtc_loopback |
| `cargo test -p mxcat-rtc --locked` | passed; 39 passed, 0 failed, 0 ignored (0.93 s warm) |
| `cargo clippy -p mxcat-rtc --all-targets --all-features --locked -- -D warnings` | passed; exit 0 (1.06 s warm) |
| `cargo clippy -p mxcat-rtc --all-targets --locked -- -D warnings` | passed; exit 0 (0.60 s warm) |
| `cargo fmt --all -- --check` | passed; exit 0 (1.53 s) |
| `RUSTDOCFLAGS="-D warnings" cargo doc --workspace --no-deps --locked` | passed; exit 0 (4.55 s warm) |
| `reuse lint` | passed; 260/260 files MPL-2.0 (0.97 s) |
| `scripts/check-docs.sh` | passed; 17 Markdown, 24 metadata files (0.14 s) |
| `git diff --check` | passed; clean worktree before and after |
| `cargo test -p mxcat-runtime --all-features --locked` | passed; 206 passed, 0 failed, 1 ignored (48.15 s warm), preserving T13/T14/T24 and other existing runtime behavior |

Added deterministic coverage:

- `tests/network_policy.rs`: CIDR normalization and rejection of public, link-local, multicast, catch-all and malformed ranges; strict local policy configuration and host-only requirement; production loopback rejection versus explicit `loopback_for_tests`; interface/name validation; local/remote subnet, family, candidate-type and address allow/deny; selection-pair validation rejecting local/remote PRFLX, server-reflexive, relay, wrong family, wrong interface, outside-subnet, malformed/missing address and non-UDP protocol; adapter validation rejecting non-strict policy and wildcard/multiple/mismatched bind overrides with `LOCAL_POLICY_UNSUPPORTED`; Matrix `validate_selected_pair` remains permissive.
- `tests/stats_classification.rs`: selected-pair address/port/protocol and interface evidence propagation, mismatch fails closed as unknown, and fallback completion from the exact selected pair.
- `tests/webrtc_loopback.rs`: real loopback candidate gathering is restricted to the selected interface host/UDP candidate; remote candidate filtering drops srflx/prflx/relay/outside-subnet/wrong-family/mDNS/malformed candidates; remote SDP candidate rejection with typed `LOCAL_POLICY_VIOLATION`; unverified local path tears down failed; unsupported local enforcement fails session build; Matrix SDP candidate filtering unchanged; a real loopback pair test accepts either validated host-pair evidence with stream round trip or typed PRFLX rejection and failed-state teardown, covering the stack's authenticated inbound-STUN PRFLX behavior honestly.

Limits of this validation: no public network, STUN or TURN calls were made; tests use deterministic policy/snapshot inputs plus local loopback sockets. Private-IP network-namespace, Podman, multicast mDNS discovery and local signaling CLI/runtime integration were not executed on that W4F branch and are covered by the later combined integration validation below. The documentation-only testing update does not change code or tests.

## Local signaling runtime fixes (SIG-W4F)

Branch `feat/local-signaling-runtime-fixes` on base `8af21b57bc5d11ea541357b5fa0b495722c080e7` (tree `1e4613f5ac025e4678aa3c08f1659a8f336a62d5`) addresses the independent review findings on the SIG-W4 runtime while preserving core/local/rtc APIs and existing invariants:

- Production wire and resolver no longer accept client `test_loopback`/`test_harness`; the loopback/ephemeral test allowance is daemon-internal configuration only, and the loopback test path validates the selected loopback interface. Production IPC rejects unknown test fields, port zero and loopback ICE interface selection.
- The discovery-only direct listener now uses bounded pending TLS handshake and active connection semaphores, configured handshake/idle deadlines and cancellation-aware task shutdown instead of detaching after 2 s.
- Owner-only local bind addresses in `READY` events are redacted for non-owner subscribers while owner status/events retain them; an observer attached before `READY` sees the redacted event.
- Validated `LocalListenRequest` heartbeat, lease and handshake timings drive the direct listener grant protocol and runtime heartbeat, lease and handshake guards; the connector applies the granted timings, and non-default bounds are rejected with typed errors.
- mDNS `lab_subnet` filters resolved candidates before any TLS probe or service-name exchange while retaining final endpoint validation; the historical mDNS connect path reserved half its startup budget for the authenticated connection after bounded discovery. That half-budget split was superseded by the SIG-W7 review fix below, which uses the full startup window for discovery/endpoint appearance and an independent handshake deadline.
- `signaling.local.v1` is mandatory for `LocalListen`, `LocalConnect` and `LocalDiscover`, and feature checks apply consistently to discovery and job starts. Local discovery offers include explicit `principal_kind` and `principal_fingerprint` fields while keeping the legacy `device` field as the authenticated listener SAN.

Added coverage includes production IPC negative tests; discovery-only pending cap, close and shutdown/rebind cycles; observer-before-READY redaction; configured grant timings, handshake timeout, heartbeat refresh and lease expiry; feature-off capability assertions and feature-downgraded daemon tests; mDNS candidate subnet filtering before probe; direct startup timeout and bind conflict mapping; and runtime mDNS advertise/discover/auth/ambiguity/cleanup and subnet-fixture tests. The two runtime mDNS integration tests are `#[ignore]` because they require a multicast-capable private IPv4 interface; they passed on `hal` (`eth0`, `172.17.0.4`) with `cargo test -p mxcat-runtime --features local-signaling,webrtc-backend --locked --offline --test local_signaling -- --ignored --test-threads=1` (2 passed, 15.60 s).

Validation on `hal` (Rust 1.100.1, isolated `/tmp/mxcat-sigw4f/repo` and `/tmp/mxcat-sigw4f/target`, offline, `CARGO_PROFILE_DEV_DEBUG=0`, `CARGO_PROFILE_TEST_DEBUG=0`, `CARGO_INCREMENTAL=0`, detached `setsid -w` run; shared host):

| Check | Result |
|---|---|
| `cargo fmt --all -- --check` | passed; exit 0 (1.69 s) |
| `cargo check --workspace --locked` | passed; exit 0 (43.43 s) |
| `cargo check --workspace --all-features --locked` | passed; exit 0 (7.67 s) |
| `cargo clippy --workspace --all-targets --all-features --locked -- -D warnings` | passed; exit 0 (43.15 s) |
| `RUSTDOCFLAGS="-D warnings" cargo doc --workspace --no-deps --locked` | passed; exit 0 (3.01 s) |
| `reuse lint` | passed; exit 0 (0.93 s) |
| `cargo deny check` (root) | passed; exit 0 (1.39 s) |
| `cargo deny check` (`fuzz/`) | passed; exit 0 (0.97 s) |
| `bash scripts/check-docs.sh` | passed; exit 0 (0.14 s) |
| `cargo +1.96.0 check -p mxcat-runtime --all-features --locked` | passed; exit 0 (64.91 s) |
| `cargo test -p mxcat-runtime --locked` | passed; 214 passed, 0 failed, 1 ignored (16.12 s warm) |
| `cargo test -p mxcat-runtime --features local-signaling,webrtc-backend --locked` | passed; 229 passed, 0 failed, 3 ignored (31.12 s) |
| `cargo test -p mxcat-runtime --all-features --locked` | passed; 229 passed, 0 failed, 3 ignored (15.38 s) |
| `cargo test -p mxcat-local --features mdns --locked` | passed; 42 passed, 0 failed, 0 ignored (9.69 s) |
| ignored runtime mDNS fixture test, serialized | passed; 2 passed, 0 failed (15.60 s) |

Limits: no live Matrix profiles or credentials were used; all local signaling tests use disposable test certificates and local sockets. mDNS runtime tests require a multicast-capable private IPv4 interface and are not part of default CI runs. The subnet fixture test proves a resolved outside-subnet candidate is not probed by a raw TCP accept counter; it does not capture packets.

## Local signaling test infrastructure (SIG-W6)

`tests/local-signaling/` provides disposable fixtures, harnesses, and a
structured PASS/FAIL/SKIP runner for the Matrix-free local signaling work.
The default-off `mxcat-cli`/`mxcat-runtime` `local-signaling` integration is
implemented and covered by feature-on CLI/runtime tests in addition to this
test infrastructure.

- **Fixtures and self-check:** `generate-fixture.sh` creates one-day
  listener/connector identities (optionally `--clients N`), removes the CA
  private key after issuance, enforces `0700` directories and `0600` keys,
  refuses repository-local output paths, and writes negative identities for
  wrong CA, wrong role, wrong SAN, expired certificate, and missing
  certificate. `cleanup-fixture.sh` removes only directories carrying the
  disposable-fixture marker. `fixture-selftest.py` validates layout,
  certificates, peer-name files, CA key removal, OpenSSL negative
  verification, an independent Python loopback mTLS handshake with ALPN
  `mxcat-signal/1`, and cleanup. No generated keys or certificates are
  tracked in the repository.
- **A1 and feature-off rejection:** `a1_tcp_preflight.py` runs the
  signaling.md section 6 A1 OS preflight (fixed bind, `EADDRINUSE`, source
  selection, reverse data after EOF). `feature-off-rejection.py` runs local
  direct/mDNS commands against a default feature-off binary in fresh private
  profiles and requires exit 2 or 10 with a clear diagnostic and no
  `daemon.sock`, credentials, or approval state.
- **Direct and mDNS harness:** `run_matrix.py` starts a counting loopback
  target and a direct listener on an explicit nonzero `127.0.0.1:<port>`,
  verifies the published signaling port through `status --json`, exercises
  authenticated discovery, wrong-CA/role/SAN/expired/missing identities,
  `ICE_INTERFACE_REQUIRED` on reservation without `--ice-interface`,
  port-zero rejection (`INVALID_SPEC`) before daemon state, occupied-port
  failure, and no target connection. CLI-dependent cases return SKIP with an
  explicit reason when the supplied binary lacks `--signaling`; the
  feature-on CI job runs with `--require-cli` and treats missing flags as a
  failure. `mdns_preflight.py` checks interface eligibility, UDP 5353
  multicast bind/join, and read-only Avahi detection before any mDNS smoke.
- **Structured matrix:** `test-matrix.json` maps A1/A2, L01-L24, B1-B7,
  C1-C6, fixture, feature-off, and mDNS cases with exact syntax, requirements,
  skip rules, and existing deterministic crate-test evidence. The runner
  records binary revision and tree, binary SHA-256, feature set, OS, tool
  versions, host capability facts, and sanitized PASS/FAIL/SKIP results. It never records keys, raw SDP,
  credentials, or traffic.
- **CI jobs:** `.github/workflows/ci.yml` preserves every existing job and
  adds `local-signaling-off`, `local-signaling-on`, `local-signaling-mdns`,
  `local-signaling-netns`, and `local-signaling-podman`. Offline test commands
  use `--locked --offline` after `cargo fetch --locked`. The namespace and
  rootless Podman jobs are isolated and gated (`MXCAT_RUN_LOCAL_SIGNALING_NETNS=1`
  or `MXCAT_RUN_LOCAL_SIGNALING_PODMAN=1`) with explicit SKIP reasons when
  privileges, tooling, preloaded pinned images, or a feature-on binary are
  missing. The feature-on job runs the feature-on `mxcat-cli` tests, the
  runtime `local_signaling`/`local_signaling_off` integration tests, and the
  direct loopback matrix. mDNS smoke runs only when a multicast-capable
  private IPv4 interface and socket are available.
- **SIG-W6 infrastructure validation facts:** the fixture self-check and A1
  preflight passed in the local container (OpenSSL 3.0.13, Python 3.12.3).
  The runner base suite reported fixture/A1 PASS and feature-off/mDNS SKIP
  because no binary was supplied locally. `mdns_preflight.py` reported
  iproute2 and Avahi absent, no eligible private interface, and loopback
  socket multicast smoke feasible. Shell syntax, Python compilation, JSON
  parsing, YAML parsing, `scripts/check-docs.sh`, `reuse lint`,
  `git diff --check`, and `git show --check` were run on that branch; the
  combined feature-on build and integration are validated separately below.
- **Limits and SKIP rules:** loopback cannot certify the real WebRTC path
  (RFC 8445 excludes loopback host candidates). `hal` and `fwk394` are not
  cross-routable, so cross-host WebRTC tests are skipped; same-host private-IP
  RTC on `hal` `eth0` is feasible. Podman, iproute2, and Avahi are absent in
  the local container; `fwk394` user namespaces are blocked and `hal` user
  namespaces expose only loopback. Missing network privileges, tooling,
  multicast support, or a feature-on CLI binary are SKIPs with reasons; an
  available runner with a failing assertion is a FAIL. Runbooks B and C remain pending
  execution on suitable isolated runners, and live Matrix verification remains
  the required gate for the Matrix backend.

## Local signaling combined integration validation (I27)

The combined `feat/local-signaling` branch at base `bcb861b8aac5ffff420c6b53a0549b6cab106c70` merges the runtime fixes (`e18ecb4e7b8648027c8f019ecbeb8d8cc5ee63eb`), CLI (`7f7d5960b47bbea06beb2836c4366b9a3c087171`), and tests/docs (`ce6efc3984dde68e6281ac9789ff1c2a72e408fa`) branches. Integration resolves the `render.rs` merge while preserving discovery `principal_kind`/`principal_fingerprint` and local output extensions, adapts the CLI to the hardened production wire (no `test_loopback`/`test_harness` fields; `--signal-bind IP:0` rejected with `INVALID_SPEC`; explicit nonzero ports for direct listeners; mandatory `signaling.local.v1`; ping and single reconnect before local operations), and updates the W6 harness, docs, and CI feature-on job.

Validation on `hal` (Rust 1.100.1, isolated `/tmp/mxcat-i27`, `setsid` detached from any controlling terminal, dev/test debuginfo disabled, warm target after initial build):

| Check | Result |
|---|---|
| `cargo test --workspace --locked` | passed; 606 passed, 0 failed, 5 ignored (115 s) |
| `cargo test --workspace --all-features --locked` | passed; 635 passed, 0 failed, 7 ignored (119 s) |
| `cargo test -p mxcat-cli --locked` / `--features local-signaling` / `--all-features` | passed; 60/0/0 (5 s), 64/0/0 (5 s), 64/0/0 (3 s) |
| `cargo test -p mxcat-runtime --features local-signaling,webrtc-backend --locked` | passed; 229 passed, 0 failed, 3 ignored (41 s) |
| `cargo test -p mxcat-runtime --all-features --locked` | passed; 229 passed, 0 failed, 3 ignored (16 s) |
| `cargo test -p mxcat-local --all-features --locked` | passed; 42 passed, 0 failed (5 s); default 33 passed (10 s) |
| `cargo test -p mxcat-rtc --features webrtc-backend --locked` | passed; 58 passed, 0 failed (19 s) |
| `cargo test -p mxcat-core --locked` / `-p mxcat-protocol --locked` | passed; 63 (0 s) / 55 (4 s) |
| `cargo fmt --all -- --check` | passed (1 s) |
| `cargo check --workspace --locked` / `--all-features --locked` | passed (1 s / 0 s warm) |
| `cargo clippy --workspace --all-targets --locked -- -D warnings` | passed (1 s) |
| `cargo clippy --workspace --all-targets --all-features --locked -- -D warnings` | passed (8 s) |
| `RUSTDOCFLAGS="-D warnings" cargo doc --workspace --no-deps --locked` | passed (2 s) |
| `reuse lint` | passed; 299/299 files MPL-2.0 (1 s) |
| `cargo deny check` (root and `fuzz/`) | passed; advisories, bans, licenses, sources ok (2 s / 1 s) |
| `bash scripts/check-docs.sh` | passed; 20 Markdown, 28 metadata (0 s) |
| gitleaks 8.30.1 `dir --no-banner --redact --exit-code 1 .` | passed; 0 leaks (~5.92 MB scanned) |
| `cargo +1.96.0 check --workspace --all-features --locked` | passed; exit 0 (66 s, fresh target after main target cleanup) |
| `cargo metadata --locked --format-version 1 --all-features` | 519 packages/nodes, max `rust_version` 1.96, enabled `matrix-sdk` features `bundled-sqlite`, `e2e-encryption`, `experimental-send-custom-to-device`, `rustls-aws-lc-rs`, `sqlite` (no `automatic-room-key-forwarding`); `--filter-platform aarch64-linux-android` 469 packages with `mdns-sd` excluded and `nix` present; `x86_64-unknown-linux-gnu` 470 packages with `mdns-sd` present. Android NDK compile probe was not rerun in this environment (NDK/target unavailable). |

Ignored tests are the four live-gated `mxcat-matrix` tests, the manual loopback performance baseline, and the two runtime mDNS integration tests (the latter require a multicast-capable private IPv4 interface and are excluded by default). W6 fixture/E2E runs on `hal`: `fixture-selftest.py` PASS (layout, certificates, mTLS/ALPN, negative identities, cleanup); `a1_tcp_preflight.py` PASS; `feature-off-rejection.py` PASS (8/8 cases incl. default Matrix help, no state leaks); `run_matrix.py --suite feature-off` PASS 3/0/0 (fixture, A1, OFF1); `run_matrix.py --suite direct --require-cli` PASS 6/0/0 (FIXTURE, A1, A2, L01, L04, L07) with explicit nonzero signaling ports, port-zero rejection (`INVALID_SPEC`), negative identities, and occupied-port failure. The real same-host private-IP CLI direct listen/connect E2E on `hal` `eth0` `172.17.0.4` used explicit nonzero signaling and downstream ports, separate isolated profiles, and disposable fixture identities: a 118,784-byte HTTP transfer matched SHA-256 `fc47838e0841f6e9c15ba014f90e50b2ba62a3f77995f8357bc90833c2f59160` (59-65 ms), both jobs reached `active` with `backend=direct`, `principal_kind=local`, `path=direct`, selected host/host pair on `eth0`, and zero `credentials.*`/`approvals.json` files were created. No public STUN, TURN, Matrix login, SDK sync, or live Matrix claim is involved; namespace, Podman, and real mDNS CLI smoke remain gated/unexecuted as listed above.

## Local signaling SIG-W7 review fixes

Branch `feat/local-signaling` (base `f5cc3ca096e88adcecf403aff1ea89cd19a54c84`, tree `5fb82801b9013c1094da839bdb2934f88cbebaa7`) adds review-fix commits `eb22f6d5f05ab70be9744932dec0b1e4232df1b8` and `2ef6e88b096a9a1ad4ebe2dcea11e78bc33e8310` (code/test tree `08860f012821498190a40e3c25c9ab3c5bd9a43c`):

- mDNS discovery and endpoint appearance use the full configured `--startup-timeout`; discovered probes and the authenticated connection/handshake use independent five-second deadlines. A connector-first runtime test starts the listener after `startup/2`.
- mDNS candidate filtering always uses a subnet: the configured `lab_subnet` or the selected interface network/prefix derived from the IPv4 netmask via nix `getifaddrs`. Default local/remote RTC subnets use the same derived prefix instead of a hardcoded `/24`, with `/16` and `/30` tests and containment validation.
- `ScopeUnavailable` errors and `MdnsStatus` diagnostics include Avahi detection, IPv4/IPv6 bind errors, interface enablement and join state; docs state that Avahi coexistence is not actively verified and treat a pid file as an unverified preflight SKIP.
- The direct A2 harness reason now identifies its reservation check as client validation of a missing `--ice-interface`, with listener-side Reserve rejection covered by runtime test `local_direct_discovery_only_listener_and_ice_required`. Docs correct the earlier link-local interface claim: discovery may accept link-local IPv4, but production RTC rejects link-local for full sessions.
- Matrix runner evidence records `binary_revision_tree` and per-binary SHA-256 (`binary_sha256`, `binary_off_sha256`) alongside revision, feature set, OS and tool versions.

Full validation ran on `hal` (Rust 1.100.1, isolated `/tmp/mxcat-sigw7`, target `/tmp/mxcat-sigw7/target`, dev/test debuginfo disabled, detached `setsid -w`, no live Matrix profiles or credentials, no public STUN/TURN):

| Check | Result |
|---|---|
| `cargo test --workspace --locked` | passed; 608 passed, 0 failed, 5 ignored (114 s) |
| `cargo test --workspace --all-features --locked` | passed; 640 passed, 0 failed, 8 ignored (119 s) |
| `cargo test -p mxcat-local --all-features --locked` / `--features mdns` | passed; 46/0/0 (9 s) / 46/0/0 (1 s) |
| `cargo test -p mxcat-rtc --features webrtc-backend --locked` | passed; 58/0/0 (19 s) |
| `cargo test -p mxcat-cli --locked` / `--features local-signaling` / `--all-features` | passed; 60/0/0 (5 s), 64/0/0 (6 s), 64/0/0 (2 s) |
| `cargo test -p mxcat-runtime --locked` | passed; 214 passed, 0 failed, 1 ignored (54 s) |
| `cargo test -p mxcat-runtime --features local-signaling,webrtc-backend --locked` / `--all-features` | passed; 230/0/4 (36 s) / 230/0/4 (16 s) |
| ignored runtime mDNS tests `--ignored --test-threads=1` | passed; 3/0 (23.56 s), including late-listener-after-half-startup and omitted-subnet tests |
| `cargo fmt --all -- --check` | passed (2 s) |
| `cargo check --workspace --locked` / `--all-features --locked` | passed (55 s / 43 s) |
| `cargo clippy --workspace --all-targets --locked -- -D warnings` / `--all-features` | passed (42 s / 44 s) |
| `RUSTDOCFLAGS="-D warnings" cargo doc --workspace --no-deps --locked` | passed (3 s) |
| `reuse lint` | passed; 299/299 files MPL-2.0 (1 s) |
| `cargo deny check` (root and `fuzz/`) | passed; advisories, bans, licenses, sources ok (1 s / 1 s) |
| `bash scripts/check-docs.sh` | passed; 20 Markdown, 28 metadata (0 s) |
| gitleaks 8.30.1 `dir --no-banner --redact --exit-code 1 .` | passed; 0 leaks (~5.94 MB scanned, 1 s) |
| `cargo +1.96.0 check --workspace --all-features --locked` | passed; exit 0 (66 s, fresh target after main target cleanup) |
| `cargo metadata --locked --format-version 1 --all-features` | 519 packages/nodes, max `rust_version` 1.96, `matrix-sdk` features `bundled-sqlite`, `e2e-encryption`, `experimental-send-custom-to-device`, `rustls-aws-lc-rs`, `sqlite` (no `automatic-room-key-forwarding`); Android target 469 packages without `mdns-sd` with `nix`; Linux target 470 packages with `mdns-sd` |

Fixture/matrix/E2E evidence at code commit `2ef6e88b096a9a1ad4ebe2dcea11e78bc33e8310` (tree `08860f012821498190a40e3c25c9ab3c5bd9a43c`), feature-on binary SHA-256 `c6ae6920e0ea125a6124b7f392cf020685d7e84694c9c3abfc4847e9db230b1e`, feature-off SHA-256 `e5c3e4f2930d4b23ca42431e22a25e9791064d67d53922f9f70978d102a9eb5c`:

- `fixture-selftest.py` PASS; `a1_tcp_preflight.py` PASS; `feature-off-rejection.py` PASS 8/8.
- `run_matrix.py --suite feature-off` PASS 3/0/0 (FIXTURE, A1, OFF1); `--suite direct --require-cli` PASS 6/0/0 (FIXTURE, A1, A2, L01, L04, L07) at 15 s; `--suite mdns --require-cli` with `MXCAT_MDNS_INTERFACE=eth0` PASS 2/0/0 (FIXTURE and the real socket-gated mDNS CLI smoke on `eth0` `172.17.0.4`, target connections 0) at 13 s. JSON records revision, tree and binary SHA-256.
- Same-host private-IP CLI direct E2E on `hal` `eth0` `172.17.0.4` (explicit nonzero target/signaling/downstream ports, isolated profiles, disposable fixture, no Matrix credentials/STUN/TURN): 126,976-byte HTTP transfer matched SHA-256 `84315786d410b7458ccc43e94745c649ffdbc7f866f6cc9b054f96a2d4bbd6d0` in 52 ms; both jobs `active` with `backend=direct`, `principal_kind=local`, `path=direct`, selected host/host pair on `eth0`, zero `credentials.*`/`approvals.json`.

After this documentation sync, the branch's final commit has the same code/test tree as `2ef6e88`; matrix and E2E evidence are re-run from the final commit and record its exact revision/tree and identical rebuilt binary hash. Remaining SKIP/pending scope stays honest: Runbook B network namespaces and Runbook C rootless Podman/DNS were not run (`hal` still lacks iproute2/Podman/Avahi; `fwk394` namespaces are blocked); cross-host WebRTC and Android NDK compile probes were not rerun; live Matrix/TURN verification is unchanged and outside this Matrix-free work.

## 2FA contract integration validation (I28)

Branch `feat/local-signaling-2fa` is stacked on `feat/local-signaling` commit `01b00373b94e5965e7b2378be99c4db5e4fad76d` (tree `19da0641d3f16de912618a3fbb560eda986b2bea`) and merges `feat/local-signaling-2fa-core` (`c71d20e48f4182af5fae6d4151f0d19eac7e0368`) and `feat/local-signaling-2fa-crypto` (`1a530193e0b8b612fdedb7f9d7765a95c7ed4ad6`) in integration merge `e7250bbfaf88b83db3534bfb3edbb473db0b6ce3` (tree `c2ee21b0fe9e5b44e886f57c6949c02ee60e8870`; this documentation sync keeps the same code and test tree). Both merges applied without conflicts and preserve the signaling workspace dependencies, local crate versions, and local-signaling feature-off behavior. The branch adds the core/protocol/control TOTP contract and the `mxcat-totp` crate; runtime store/actor commands, CLI enrollment, `--2fa` flags, and local-mode TOTP execution remain unwired and fail closed, and `device-v1` stays the default.

Validation ran on `hal` (Rust 1.100.1, isolated `/tmp/mxcat-i28`, dev/test debuginfo disabled, stripped test binaries, no Matrix credentials or live services):

| Check | Result |
|---|---|
| `cargo metadata --locked` | passed; default 530 packages/nodes, all-features 569 packages/nodes, max `rust_version` 1.96 (2 s) |
| `cargo test -p mxcat-core -p mxcat-protocol --locked` | passed; 129 tests + 2 doctests, 0 failed (core 70, protocol 59; 5 s) |
| `cargo test -p mxcat-totp --all-features --locked` / `--locked` | passed; 46 passed, 0 failed each (45 tests + 1 doctest; 21 s / 12 s) |
| `cargo test --workspace --locked` | passed; 669 passed, 0 failed, 5 ignored (148 s) |
| `cargo test --workspace --all-features --locked` | passed; 701 passed, 0 failed, 8 ignored (153 s) |
| `cargo test -p mxcat-runtime --features local-signaling,webrtc-backend --locked` | passed; 232 passed, 0 failed, 4 ignored (105 s) |
| `cargo check --workspace --locked` / `--all-features --locked` | passed (58 s / 53 s) |
| `cargo clippy --workspace --all-targets --all-features --locked -- -D warnings` | passed (62 s; pre-existing manifest warnings only) |
| `cargo fmt --all -- --check` | passed (2 s) |
| `RUSTDOCFLAGS="-D warnings" cargo doc --workspace --no-deps --locked` | passed (54 s) |
| `reuse lint` | passed; 318/318 files MPL-2.0 (1 s) |
| `cargo deny check` (root and `fuzz/`) | passed; advisories, bans, licenses, sources ok (2 s / 1 s) |
| `bash scripts/check-docs.sh` | passed; 20 Markdown, 28 metadata (1 s) |
| gitleaks 8.30.1 `dir --no-banner --redact --exit-code 1 .` | passed; 0 leaks (~6.29 MB scanned, 1 s) |
| `cargo +1.96.0 check --workspace --all-features --locked` | passed; exit 0 (66 s, fresh target) |
| Android metadata gating | passed; `--filter-platform aarch64-linux-android` 485 packages without `keyring`, `zbus`, `secret-service`, `zbus-secret-service-keyring-store`, or `mdns-sd`, and with `mxcat-totp`, `totp-rs`, `qrcode`, `argon2`, `chacha20poly1305`, and `nix`; `x86_64-unknown-linux-gnu` 517 packages with `keyring`, `zbus`, `secret-service`, `zbus-secret-service-keyring-store`, and `mdns-sd`; default metadata has no `keyring`; direct `mxcat-totp` versions match `Cargo.toml` (`totp-rs` 6.0.0, `qrcode` 0.15.0, `argon2` 0.6.0, `chacha20poly1305` 0.11.0, `secrecy` 0.10.3, `zeroize` 1.9.2, `hkdf` 0.13.0, `data-encoding` 2.11.1, `constant_time_eq` 0.4.2, `keyring` 4.2.0, `rqrr` 0.11.0). |

Ignored tests are the four live-gated `mxcat-matrix` stubs and the manual loopback performance baseline in default workspace runs; all-features adds the three runtime mDNS integration tests, and the targeted runtime run ignores those three mDNS tests plus the performance baseline. No test failures or flakes occurred. Initial validation attempts hit the shared `hal` root filesystem at 100% (`No space left on device`) after other tasks filled `/tmp`; those attempts failed only in build-directory creation and were rerun from clean targets with the passing counts and timings above. The four live-gated Matrix stubs, Android NDK compile probe, cross-host WebRTC, and live Matrix/TURN scope remain unchanged from the earlier evidence.

## Optional TOTP runtime fixes validation (2FA-W3F)

Branch `feat/local-signaling-2fa-runtime-fixes` is stacked on `feat/local-signaling-2fa-runtime` commit `9201bf8b3bf436fc45946a90801fb79732106a54` (tree `6baec70622eec5b33e7749584acf6424382f6f8f`). It fixes the R8 runtime TOTP findings: metadata-first vault backend selection without silent passphrase/keyring fallback or mutation, feature-on test expectations, connector challenge/response tracking with forged READY rejection, current-code validation for normal rotation with distinct explicit recovery confirmation/warning, suspend-aware monotonic rate timestamps with local wall-clock jump warnings, an external rollback anchor outside the backed-up profile tree with full-profile replay detection, private non-JSON enrollment QR IPC delivery, and background pending-seed expiry plus connection-close purge. Deterministic loopback/runtime coverage adds timeout/late approval, three-attempt generic denial, delivery-failure consumption, mid-session rotation/lock/revoke invalidation, forged READY, concurrent shared-profile replay, keyring fallback, full backup rollback, clock-jump warning/rate window, pending timer/connection purge, and private frame wire tests.

Validation ran on `fwk394` (Rust 1.100.1 and 1.96.0, isolated `/tmp/mxcat-2faw3f-repo` and `/tmp/mxcat-2faw3f-target`, no Matrix credentials or live services). `hal` was not used because its root overlay had about 1 GiB free and `/home/agent` was full, so a full target could not be built there.

| Check | Result |
|---|---|
| `cargo test -p mxcat-runtime --locked` | passed; 219 passed, 0 failed, 1 ignored (performance baseline); 144 s including feature build |
| `cargo test -p mxcat-runtime --features totp-v1 --locked` | passed; 243 passed, 0 failed, 1 ignored; 134 s |
| `cargo test -p mxcat-runtime --features totp-v1,local-signaling,webrtc-backend --locked` | passed; 259 passed, 0 failed, 4 ignored (3 mDNS + performance baseline); 61 s |
| `cargo test -p mxcat-runtime --all-features --locked` | passed; 259 passed, 0 failed, 4 ignored; 36 s |
| `cargo test -p mxcat-core -p mxcat-protocol -p mxcat-totp --all-features --locked` | passed; 178 passed, 0 failed, 0 ignored; 19 s |
| `cargo test -p mxcat-totp --locked` | passed; 47 passed, 0 failed, 0 ignored; 11 s |
| `cargo test --workspace --locked` | stopped at known `fwk394` IPv6-disabled environment failure `e15_local_bind_address_in_use_and_ipv6_only` (`IPv6 loopback ::1 is required`); 576 passed before the stop, 5 ignored in prefix crates; 148 s |
| `cargo test --workspace --all-features --locked` | stopped at the same `e15` IPv6 environment failure; 632 passed before the stop, 8 ignored in prefix crates; 158 s |
| `cargo test --workspace --all-features --locked -- --skip e15_local_bind_address_in_use_and_ipv6_only` | passed; 728 passed, 0 failed, 8 ignored; 95 s |
| `cargo test --workspace --locked -- --skip e15_local_bind_address_in_use_and_ipv6_only` | passed; 672 passed, 0 failed, 5 ignored; 79 s |
| `cargo clippy --workspace --all-targets --all-features --locked -- -D warnings` | passed with 0 warnings after fixing new lints (initial run caught duplicated attribute, collapsible if, large enum variant, and bool assert comparison); warm rerun under 1 s |
| `cargo fmt --all -- --check` | passed; 2 s |
| `RUSTDOCFLAGS="-D warnings" cargo doc --workspace --no-deps --locked` | passed; 63 s |
| `RUSTDOCFLAGS="-D warnings" cargo doc -p mxcat-runtime -p mxcat-totp --all-features --no-deps --locked` | passed; 12 s |
| `reuse lint` | passed; 326/326 files MPL-2.0 (1 s) |
| `cargo deny check` (root and `fuzz/`) | passed; advisories, bans, licenses, sources ok (1 s / 1 s) |
| `bash scripts/check-docs.sh` | passed; 20 Markdown, 28 metadata (0 s) |
| `cargo +1.96.0 check --workspace --all-features --locked` | passed; 73 s initial check, cached final rerun |
| Android metadata gating | passed; `--filter-platform aarch64-linux-android --all-features` 485 packages without `keyring`, `zbus`, `secret-service`, `zbus-secret-service-keyring-store`, or `mdns-sd`, and with `mxcat-totp`, `totp-rs`, `qrcode`, `argon2`, `chacha20poly1305`, and `nix`; default metadata 530 packages without `keyring`; host `--all-features` 569 packages with `keyring`, `zbus`, `mdns-sd`, and TOTP dependencies. |

No flakes occurred in the final validation runs. The `e15` failure is the documented `fwk394` IPv6-disabled environment limitation; all remaining workspace tests passed with the explicit skip. Live Matrix/TURN and Android runtime remain outside this runtime workstream; CLI presentation-layer TOTP integration landed in the CLI workstream and is validated in the I29 section below.

## 2FA test fixtures, CI and documentation (W5)

The 2FA test-documentation workstream adds `tests/2fa/` synthetic fixtures,
self-checks, a leak scanner and the F01-F14 matrix runner; `docs/2fa.md` with
the CLI/policy lifecycle, recovery/downgrade runbooks and implementation-status
matrix; and CI jobs `totp-v1-off`, `totp-v1-on`, `totp-v1-gates` and
`totp-v1-leak-scan`. Existing CI jobs are preserved. Fixtures use the public
RFC 6238 synthetic seed, clearly marked test-only passphrases and URI
templates; generated fixture material is created only at runtime in private
temporary directories and never committed.

Local fixture validation uses no Rust builds and no live Matrix credentials:
`totp_fixture_selftest.py`, `private_input_harness.py`,
`policy_fixture_selftest.py`, `runbook_fixture_selftest.py`,
`leak-scan.py --self-test --repo-check`, fixture generator/cleanup mode
checks, `features.py` default-off detection, `scripts/2fa-matrix.sh`
list/dry-run/fixture runs, `bash -n`, Python compilation, JSON/`yq` parsing,
`scripts/check-docs.sh`, `reuse lint` and `git diff --check`. Runtime and CLI
TOTP tests now exist behind `totp-v1`; the feature-on CI job runs them and
records runtime/CLI matrix evidence, while external authenticator entry,
live Matrix/TURN and Android lifecycle remain pending. See
[2FA authentication](2fa.md), [2FA test infrastructure](../tests/2fa/README.md),
and `tests/2fa/f01-f14-matrix.json`.

## Optional TOTP runtime/CLI integration validation (I29, historical)

This I29 evidence is retained as historical detail; later W3G and W3H sections record subsequent fixes and current-head validation. Branch `feat/local-signaling-2fa` integrates `feat/local-signaling-2fa-runtime-fixes` (`d4dc2eb17bf901c6735e666c916f78cf18468712`, containing W3 `9201bf8`), `feat/local-signaling-2fa-cli` (`79b86ee293f0a5f1c8955c77ef55a06280de49b7`) and `feat/local-signaling-2fa-tests` (`5ae4aecf9bef819942b93ada25c435460f142599`) onto base `64f7164320afb3a3e2fe296707b97a1366857976` (tree `1b3b235dbe4c234c2a5508599fb3cb7016230b75`). The CLI is adapted to the W3F runtime contract: enrollment QR is fetched with `IpcClient::call_with_private`, validated via `PrivateFrame::kind()`/`enrollment_id()`/request binding and rendered from `payload().expose()` only on a trusted controlling terminal; `TotpRotateBegin` sends `current_code` for normal rotation and `recovery=true` with `confirm_recovery=true` and no current code for explicit recovery; recovery `warning` and `TotpList.clock_jump_warning` are displayed locally without secret leakage. TTY/stdin/echo/no-leak protections and feature-off rejection are preserved.

Validation ran on `fwk394` (Rust 1.100.1 and 1.96.0, isolated `/tmp/mxcat-i29-*`, real locked dependencies, no Matrix credentials, STUN/TURN or live network services; `CARGO_PROFILE_DEV_DEBUG=0`, `CARGO_PROFILE_TEST_DEBUG=0`, incremental off). Tests were run detached from a controlling terminal with stdin `/dev/null`, matching the documented command style; an initial invocation attached to a PTY waited on `/dev/tty` password prompts and was rerun (harness artifact, no code failure). The I29 code commit was `bda8058718f205fb38f02173486886e2c47e638e` (tree `97ff8efc2d2870821dc210160f67be6b7f641333`); the I29 documentation commit changed no code or tests.

| Check | Result |
|---|---|
| `cargo test -p mxcat-runtime --locked` | passed; 219 passed, 0 failed, 1 ignored (performance baseline); 102 s |
| `cargo test -p mxcat-runtime --features totp-v1 --locked` | passed; 243 passed, 0 failed, 1 ignored; 115 s |
| `cargo test -p mxcat-runtime --features totp-v1,local-signaling,webrtc-backend --locked` | passed; 259 passed, 0 failed, 4 ignored (3 mDNS + performance baseline); 102 s |
| `cargo test -p mxcat-runtime --all-features --locked` | passed; 259 passed, 0 failed, 4 ignored; 32 s |
| `cargo test -p mxcat-cli --locked` | passed; 68 passed, 0 failed; 84 s (feature-off rejection tests included) |
| `cargo test -p mxcat-cli --features totp-v1 --locked` | passed; 79 passed, 0 failed; 4 s warm |
| `cargo test -p mxcat-cli --features totp-v1,local-signaling --locked` | passed; 83 passed, 0 failed; 68 s |
| `cargo test -p mxcat-cli --all-features --locked` | passed; 83 passed, 0 failed; 3 s warm |
| `cargo test -p mxcat-totp --all-features --locked` | passed; 47 passed, 0 failed; 17 s |
| `cargo test -p mxcat-core -p mxcat-protocol --locked` | passed; 131 passed, 0 failed; 5 s |
| `cargo test -p mxcat-rtc --features webrtc-backend --locked` | passed; 58 passed, 0 failed; 24 s |
| `cargo test -p mxcat-runtime --features local-signaling,webrtc-backend --locked --test local_signaling --test local_signaling_off` | passed; 11 passed, 0 failed, 3 ignored (mDNS); 63 s |
| `cargo test -p mxcat-runtime --locked --test local_signaling_off` | passed; 1 passed, 0 failed; 1 s |
| `cargo test -p mxcat-local --features mdns --locked` | passed; 46 passed, 0 failed; 8 s |
| `cargo test --workspace --locked -- --skip e15_local_bind_address_in_use_and_ipv6_only` | passed; 680 passed, 0 failed, 5 ignored (4 live Matrix stubs + performance baseline); 112 s cold, 68 s warm recheck after clippy fix |
| `cargo test --workspace --all-features --locked -- --skip e15_local_bind_address_in_use_and_ipv6_only` | passed; 747 passed, 0 failed, 8 ignored (adds 3 runtime mDNS integration tests); 113 s cold, 86 s warm recheck after clippy fix |
| `cargo check --workspace --locked` / `--all-features --locked` | passed; 52 s / 65 s initial, warm 0 s |
| `cargo clippy --workspace --all-targets --all-features --locked -- -D warnings` | passed after fixing three CLI adaptation lints (too_many_arguments, two bool_assert_comparison) and rerunning; 2 s warm |
| `cargo fmt --all -- --check` | passed; 2 s |
| `RUSTDOCFLAGS="-D warnings" cargo doc --workspace --no-deps --locked` | passed; 4 s warm |
| `reuse lint` | passed; 348/348 files MPL-2.0 |
| `cargo deny check` (root and `fuzz/`) | passed; advisories, bans, licenses, sources ok (2 s / 1 s) |
| `bash scripts/check-docs.sh` | passed; 23 Markdown files, 33 metadata files (design-doc cross-check skipped as before) |
| gitleaks 8.30.1 `dir --no-banner --redact --exit-code 1 .` | passed; 0 leaks (~7.02 MB scanned, 1.0 s) |
| `cargo +1.96.0 check --workspace --all-features --locked` | passed; 71 s fresh `/tmp/mxcat-i29-target-196` |
| Android metadata gating | passed; host all-features 569 packages/nodes, default 530 without `keyring`, Android-filtered all-features 485 without `keyring`, `zbus`, `secret-service`, `zbus-secret-service-keyring-store`, `mdns-sd` and with `mxcat-totp`, `totp-rs`, `qrcode`, `argon2`, `chacha20poly1305`, `nix`; max `rust_version` 1.96; `matrix-sdk` E2E/SQLite/bundled-sqlite/rustls-aws-lc-rs/send-custom-to-device features enabled without automatic-room-key-forwarding; direct `mxcat-totp` dependency versions match `Cargo.toml`. |
| `git diff --check` / `git status --porcelain` | passed / clean after removing untracked `__pycache__`; no flakes or targeted reruns required after the clippy fix (workspace and CLI suites rerun clean). |

The `e15_local_bind_address_in_use_and_ipv6_only` test remains the documented `fwk394` IPv6-disabled environment failure; it was excluded with the explicit skip, not worked around in code. Unfiltered workspace runs on this host are expected to fail only on that environment limitation as recorded in W3F.

Fixture, matrix and metadata evidence (all generated under `/tmp/mxcat-i29/artifacts` outside the repository):

- `tests/2fa/features.py --check-default-off`: PASS; `totp-v1` present on CLI and runtime, default-off, `device-v1` default, local-signaling CLI/runtime present, `mxcat-totp` keyring feature present and default-off.
- Selftests: `totp_fixture_selftest.py` 81/81 PASS; `policy_fixture_selftest.py` 44/44 PASS; `runbook_fixture_selftest.py` 18/18 PASS; `private_input_harness.py` 19/19 fixture PASS with feature-on and feature-off binary surface probes PASS; `leak-scan.py --self-test --repo-check` PASS with 0 findings; `generate-fixtures.sh` dry-run/actual and `cleanup-fixtures.sh` PASS; Bash syntax, Python compilation and JSON parsing PASS; artifact leak scan PASS over 19 files with 0 findings.
- `scripts/2fa-matrix.sh --suite all --crate-tests-passed --runtime-cli-tests-passed --require-cli --bin .../mxcat-all`: 14 total, 9 PASS, 0 FAIL, 5 SKIP. PASS: F01, F03, F04, F06, F07, F08, F09, F10, F13. SKIP with explicit reasons: F02 (manual external Google Authenticator entry not executed offline; runtime/CLI private-QR tests PASS), F05 (stdin/parser/no-read/no-TTY tests PASS; positive interactive controlling-terminal echo-off path not executed headlessly), F11 (synthetic-store/CLI/output/leak-scan checks PASS; live Matrix event, shell-history and panic-output capture not generated offline), F12 (runtime browser/multi-client takeover harness not implemented; core contract tests only), F14 (no Android app/Keystore/lifecycle). Feature-off matrix with the default binary reports F01 PASS and 13 SKIP (runtime/CLI feature-on test evidence is not claimed for the feature-off build), 0 FAIL.

The CLI/runtime tests use synthetic fixtures only; no live Matrix, STUN/TURN, public network, real secrets, Android device or manual external authenticator was used.

## 2FA W3G fixes validation (R9 follow-up, historical)

The W3G code commit is `3a2648380d033945c60864777ebc6e0fc17c97a7` (tree `241082b289d74fe016291b982170a7bd40c239ee`, parent `33f2e54c2155685a72be6d557987467f5729b002`, base `1cc8e9aee1ba2f05dea8b74c408e8c6a969cdbe2` tree `dd6c9b999b1ca8fc309505c549d3ed73e047a3a8`). This W3G evidence is retained as historical detail and is superseded by the 2FA-W3H final validation below; its binaries and matrix artifacts were built from `3a26483` tree `241082b2` and are not current-head artifacts. The W3G documentation-only commit changed only `docs/testing.md`; the code, tests, matrix JSON, CI and runtime-facing docs are in the W3G code commits above. W3G validation ran on `fwk394` (Rust 1.100.1 and 1.96.0, 28 CPUs, isolated `/tmp/mxcat-2faw3g*`, detached from a controlling terminal with stdin `/dev/null`, `CARGO_PROFILE_TEST_DEBUG=0`, `CARGO_PROFILE_DEV_DEBUG=0`, incremental off, IPv6-disabled host so workspace runs used the explicit `--skip e15_local_bind_address_in_use_and_ipv6_only`).

Findings fixed in this workstream:

- **F03 rotation failure preservation:** runtime tests `wrong_and_failed_rotate_confirm_preserve_old_generation` (wrong connection/nonce, three invalid confirmations/discard, old generation and binding still active, staged new seed rejected), `expired_rotate_confirm_preserves_old_generation` (five-minute pending expiry) and `persistence_failed_rotate_confirm_preserves_old_generation` (permission-injected commit failure; executes on non-root `fwk394`) prove old/new challenge and code semantics stay safe. F03 is PASS in `matrix-on.json` with these tests listed in `tests/2fa/f01-f14-matrix.json` and `docs/2fa.md`.
- **Rate threshold UX:** 5th peer/factor and 10th factor-wide failures persist the cooldown and return immediate rate-limited denial; `rate_threshold_failures_deny_immediately_at_fifth_and_tenth`, `fifth_and_tenth_rate_thresholds_deny_without_new_challenge` and the updated shared-profile replay test assert no extra challenge is issued.
- **Keyring admin reauthentication (historical, superseded by SEC-FIX):** the W3G behavior let the OS-keyring backend perform bind/unbind/recovery without a passphrase. SEC-FIX removes that path: bind/unbind/recovery now require a passphrase-backed vault and fail closed on the keyring backend because a bare keyring read is not user presence; only normal rotation with a current code may use the unlocked keyring. Current tests are `keyring_admin_paths_fail_closed_and_passphrase_backend_requires_it` and `keyring_backend_admin_paths_fail_closed_without_user_presence`; the old test names in this historical record are superseded.
- **Binary provenance:** `tests/2fa/run_matrix.py` now requires `--binary-revision` and `--binary-sha256` with `--bin`, resolves/checks an optional `--binary-tree`, records separate binary and workspace revision/tree plus `binary_provenance`, and writes a FAIL `MISMATCH` artifact instead of stamping workspace HEAD. The default/feature/totp/all-features binaries were rebuilt from the final code commit.
- **Documentation:** `docs/cli.md` now scopes the absent Linux keyring backend to the Matrix profile store and documents the optional Linux-only `mxcat-totp` keyring feature and backend-aware admin reauthentication.

`fwk394` validation results (all rc=0, no flakes in the final run):

| Check | Result |
|---|---|
| `cargo test --workspace --locked -- --skip e15...` | passed; 680 passed, 0 failed, 5 ignored; 153 s |
| `cargo test --workspace --all-features --locked -- --skip e15...` | passed; 755 passed, 0 failed, 8 ignored; 156 s |
| `cargo test -p mxcat-runtime --locked` | passed; 219 passed, 0 failed, 1 ignored; 61 s |
| `cargo test -p mxcat-runtime --features totp-v1 --locked` | passed; 249 passed, 0 failed, 1 ignored; 53 s |
| `cargo test -p mxcat-runtime --features totp-v1,local-signaling,webrtc-backend --locked` | passed; 265 passed, 0 failed, 4 ignored; 62 s |
| `cargo test -p mxcat-runtime --all-features --locked` | passed; 265 passed, 0 failed, 4 ignored; 33 s |
| `cargo test -p mxcat-cli --locked` | passed; 68 passed, 0 failed; 83 s |
| `cargo test -p mxcat-cli --features totp-v1 --locked` | passed; 81 passed, 0 failed; 5 s |
| `cargo test -p mxcat-cli --features local-signaling --locked` | passed; 72 passed, 0 failed; 68 s |
| `cargo test -p mxcat-cli --features totp-v1,local-signaling --locked` | passed; 85 passed, 0 failed; 4 s |
| `cargo test -p mxcat-cli --all-features --locked` | passed; 85 passed, 0 failed; 65 s |
| `cargo test -p mxcat-totp --all-features --locked` | passed; 47 passed, 0 failed; 17 s |
| `cargo clippy --workspace --all-targets --all-features --locked -- -D warnings` | passed; 4 s warm |
| `cargo fmt --all -- --check` | passed; 5 s |
| `RUSTDOCFLAGS="-D warnings" cargo doc --workspace --no-deps --locked` | passed; 59 s |
| `reuse lint` | passed; 348/348 files MPL-2.0, 0 read errors |
| `cargo deny check` (root and `fuzz/`) | passed; advisories/bans/licenses/sources ok (fuzz showed the existing unused Zlib allowance warning); 1 s / 1 s |
| `bash scripts/check-docs.sh` | passed; 23 Markdown files, 33 metadata files |
| gitleaks 8.30.1 `dir --no-banner --redact --exit-code 1 .` | passed; 0 leaks, ~7.08 MB scanned, 2 s |
| `cargo +1.96.0 check --workspace --all-features --locked` | passed; 78 s fresh `/tmp/mxcat-2faw3g/target-196` |
| Android/default/host metadata | passed; host all-features 569 packages/nodes, default 530, Android-filtered all-features 485, max `rust_version` 1.96; metadata gates PASS (448/488/527 unique-name package counts on Android default/host-all; required present, forbidden absent: `keyring`, `zbus`, `secret-service`, `zbus-secret-service-keyring-store`, `mdns-sd` absent on Android) |
| fixtures and leak checks | passed; `totp_fixture_selftest.py` 81/81, `policy_fixture_selftest.py` 44/44, `runbook_fixture_selftest.py` 18/18, `private_input_harness.py` 19/19 with feature-on/default binary probes PASS, `leak-scan.py --self-test --repo-check` PASS 0 findings, generator dry-run/actual and cleanup PASS, artifact leak scan 19 files 0 findings, `features.py --check-default-off` PASS |
| `git diff --check` / `git status --porcelain` | passed / clean; no flakes in the final validation run |

The new feature-gated tests explain the count changes: runtime `totp-v1` added 6 tests (243→249), CLI `totp-v1` added 2 (79→81), and workspace all-features added 8 (747→755). Default workspace/runtime/CLI counts (680/219/68) are unchanged because the new tests live in `totp-v1`-gated modules; no default-gate tests were added artificially. An initial WIP run during implementation failed a new challenge-freshness test because the test reused a challenge ID across a retry loop; the test was fixed before the final code commit, and the final validation above is clean.

W3G rebuilt binaries from commit `3a26483` tree `241082b2` (historical debug binaries stored under `/tmp/mxcat-2faw3g/tools` on `fwk394`; no binaries are committed):

| Binary | SHA-256 | Bytes |
|---|---|---|
| `mxcat-default` | `1c240b9ed1f5f12ca61ccdf67f939a51070ec115bd145dc4d9bcd3551cb43933` | 194,432,424 |
| `mxcat-feature` (`local-signaling`) | `aa8df0407b2e4a1b080ee6ee539d4d25baf4e144143cb354d74bd1211bfdf1dd` | 202,099,296 |
| `mxcat-totp` (`totp-v1`) | `003c68963d570b072a55cad1ad91cdb8cc7d09eed038037d531a93d8437d4997` | 207,347,592 |
| `mxcat-all` (`--all-features`) | `ab5ede57b306ec85eeb0dec77703d39eaf9d248f831427180712fab2aa79c3c7` | 215,022,768 |

W3G matrix provenance and results (historical artifacts under `/tmp/mxcat-2faw3g/artifacts` on `fwk394` and copied under `/tmp/alpaka-orchestration/mxcat-run/2FAW3G/artifacts/fwk/`; not current-head artifacts):

- `matrix-on.json`: binary `mxcat-all` SHA `ab5ede57...`, `binary_revision=3a2648380d033945c60864777ebc6e0fc17c97a7`, `binary_revision_tree=241082b289d74fe016291b982170a7bd40c239ee`, `workspace_revision` same, `binary_provenance.status=VERIFIED`; 14 total, 9 PASS (F01, F03, F04, F06, F07, F08, F09, F10, F13), 0 FAIL, 5 SKIP (F02 external manual Google Authenticator, F05 positive interactive echo-off/matrix path, F11 live Matrix/shell/panic capture, F12 runtime browser takeover harness, F14 Android; each with its recorded reason).
- `matrix-off.json`: binary `mxcat-default` SHA `1c240b9e...`, same explicit revision/tree, `binary_provenance.status=VERIFIED`; 14 total, 1 PASS (F01), 0 FAIL, 13 SKIP (feature-on runtime/CLI evidence not claimed for the default build).
- `matrix-provenance-mismatch.json`: deliberate wrong SHA produced status `FAIL`, `binary_provenance.status=MISMATCH`, `sha256_matches=false`, exit 2, and did not run matrix evaluation.
- No stale `1cc8e9a`/`514513...` binary provenance is claimed: those earlier I29 artifacts remain outside the repository as historical evidence only; current-head validation is recorded in the 2FA-W3H section below.

Residual gaps/SKIPs: F02/F05/F11/F12/F14 remain explicit SKIPs as above; `e15_local_bind_address_in_use_and_ipv6_only` is the documented `fwk394` IPv6-disabled environment skip; the keyring tests use the deterministic fake keyring backend/daemon rather than a live Secret Service daemon; the persistence-failure rotation test is skipped when run as root; live Matrix/TURN/OAuth/Android behavior is not re-exercised.

## 2FA W3H fixes validation (R9b follow-up)

Final code commit is `ffb2f5a6a8411aff138453db3fb5e7a2bc93e44a` (tree `4e26255dfdf97261bef9c6a4f643ee4e9c2495e3`, parent `c5cafe4b1834ca37c5dfe850eb9582b31a13e3d2` tree `caea200fcf751c3dd3489f42d0cf336995f941b1`). The following documentation-only commit changes only `docs/testing.md`; the code, tests, matrix runner, CI, matrix JSON and runtime-facing docs are in the final code commit. Validation ran on `fwk394` (Rust 1.100.1 and 1.96.0, 28 CPUs, isolated `/tmp/mxcat-2faw3h*`, detached from a controlling terminal with stdin `/dev/null`, `CARGO_PROFILE_TEST_DEBUG=0`, `CARGO_PROFILE_DEV_DEBUG=0`, incremental off, IPv6-disabled host so workspace runs used the explicit `--skip e15_local_bind_address_in_use_and_ipv6_only`). The host user is non-root, so the permission-injected failure tests executed; no test failures or flakes occurred. An initial WIP targeted invocation used a stale module path and matched zero tests; it was corrected and the full final validation above includes the targeted and package runs.

Findings fixed in this workstream:

- **Transactional vault and external anchor commit (R9b MEDIUM, historical):** `VaultStore::rollback_data_generation` restores the previous encrypted envelope and marker (or removes a generation-1 artifact and marker when no prior data existed), and W3H added an external anchor outside the profile tree. W3H's automatic one-generation stale-anchor recovery is superseded by SEC-FIX: `load_data_locked` now fails closed on any anchor mismatch, the anchor lives under `$XDG_CONFIG_HOME/mxcat/totp-anchors/` with a vault-key authenticated proof envelope and nonsecret binding marker, and stale/forged/missing/key-mismatched anchors are rejected (`stale_or_forged_anchor_fails_closed_without_auto_rollback`). `rollback_data_generation_restores_previous_or_removes_first` and `anchor_write_failed_rotate_confirm_rolls_back_and_preserves_old_generation` remain valid; the old `stale_anchor_recovery_rolls_back_unanchored_generation` behavior was deliberately removed. Full state-root backup restore is detected; restoring the whole user home/config/state tree together remains an unavoidable limitation.
- **Matrix binary provenance (R9b LOW):** `tests/2fa/run_matrix.py` now appends explicit reasons and returns `MISMATCH`/exit 2 when the supplied binary revision or tree differs from the workspace revision/tree, in addition to SHA and revision/tree consistency checks. `tests/2fa/provenance_selftest.py` exercises four cases (matching verification, old revision/tree with matching SHA rejected, workspace tree mismatch rejected, workspace revision mismatch rejected) and is wired into the `totp-v1-leak-scan` CI job. Validation also reproduced the old-revision case end-to-end with revision `c5cafe4b...`/tree `caea200f...` and the current binary SHA, producing `FAIL`/`MISMATCH`, `sha256_matches=true`, `revision_matches_workspace=false`, `tree_matches_workspace=false`, and both workspace mismatch reasons; the deliberate wrong-SHA case remains exit 2 `MISMATCH`.
- **Documentation scope (R9b LOW, historical):** the W3H documentation statements about stale-anchor recovery and keyring admin reauthentication are superseded by SEC-FIX; current documents state fail-closed keyed anchor/marker handling and passphrase-only bind/unbind/recovery administration.

`fwk394` validation results (all rc=0, no flakes in the final run):

| Check | Result |
|---|---|
| `cargo test --workspace --locked -- --skip e15...` | passed; 681 passed, 0 failed, 5 ignored; 113 s |
| `cargo test --workspace --all-features --locked -- --skip e15...` | passed; 758 passed, 0 failed, 8 ignored; 117 s |
| `cargo test -p mxcat-runtime --locked` | passed; 219 passed, 0 failed, 1 ignored; 101 s |
| `cargo test -p mxcat-runtime --features totp-v1 --locked` | passed; 251 passed, 0 failed, 1 ignored; 50 s |
| `cargo test -p mxcat-runtime --features totp-v1,local-signaling,webrtc-backend --locked` | passed; 267 passed, 0 failed, 4 ignored; 106 s |
| `cargo test -p mxcat-runtime --all-features --locked` | passed; 267 passed, 0 failed, 4 ignored; 33 s |
| `cargo test -p mxcat-cli --features totp-v1 --locked` | passed; 81 passed, 0 failed; 86 s |
| `cargo test -p mxcat-cli --all-features --locked` | passed; 85 passed, 0 failed; 68 s |
| `cargo test -p mxcat-totp --all-features --locked` | passed; 48 passed, 0 failed; 15 s |
| Targeted runtime unit/integration tests | passed; `totp::manager::tests::` 23 passed; `totp_ipc`/`totp_handshake`/`totp_runtime_e2e`/`totp_off` 11 passed; new anchor-failure and stale-recovery tests 1 passed each; vault rollback test 1 passed |
| `cargo clippy --workspace --all-targets --all-features --locked -- -D warnings` | passed; 20 s warm (pre-existing manifest warning only) |
| `cargo fmt --all -- --check` | passed; 2 s |
| `RUSTDOCFLAGS="-D warnings" cargo doc --workspace --no-deps --locked` | passed; 54 s |
| `reuse lint` | passed; 349/349 files MPL-2.0, 0 read errors |
| `cargo deny check` (root and `fuzz/`) | passed; advisories/bans/licenses/sources ok (fuzz showed the existing unused Zlib allowance warning); 1 s / 1 s |
| `bash scripts/check-docs.sh` | passed; 23 Markdown files, 33 metadata files |
| gitleaks 8.30.1 `dir --no-banner --redact --exit-code 1 .` | passed; 0 leaks, ~7.11 MB scanned, 1 s |
| `cargo +1.96.0 check --workspace --all-features --locked` | passed; 72 s fresh `/tmp/mxcat-2faw3h/target-196` |
| Android/default/host metadata | passed; metadata gates PASS at 448/488/527 unique-name package counts (Android all-features, host default, host all-features); required TOTP dependencies present and `keyring`, `zbus`, `secret-service`, `zbus-secret-service-keyring-store`, `mdns-sd` absent on Android; default host metadata has no `keyring`; host all-features has `keyring`/`zbus`/`mdns-sd` |
| fixtures and leak checks | passed; `totp_fixture_selftest.py` 81/81, `policy_fixture_selftest.py` 44/44, `runbook_fixture_selftest.py` 18/18, `provenance_selftest.py` 4/4, `private_input_harness.py` 19/19 with feature-on and default binary probes PASS, `leak-scan.py --self-test --repo-check` PASS 0 findings, generator dry-run/actual and cleanup PASS, artifact leak scan 0 findings, `features.py --check-default-off` PASS (`totp-v1` present/default-off, `device-v1` default, local-signaling and keyring features present) |
| `git diff --check` / `git status --porcelain` | passed / clean; no flakes in the final validation run |

The count changes match the new tests: default workspace 680→681 and `mxcat-totp` all-features 47→48 from the new vault rollback test; runtime `totp-v1` 249→251, combo/all 265→267 from the two feature-gated runtime tests; workspace all-features 755→758. Default runtime (219) and CLI counts are unchanged; CLI default tests are included in the workspace default run. All R8/R9/R9b invariants (vault fallback, forged READY rejection, rotation recovery, monotonic clocks, external anchor, private QR IPC, pending purge, feature-off/local rejection, cooldown thresholds, local-signaling features, T13-T30) passed via the suites above.

Rebuilt binaries from final code commit `ffb2f5a` tree `4e26255` (debug, stored under `/tmp/mxcat-2faw3h/tools` on `fwk394`; no binaries are committed):

| Binary | SHA-256 | Bytes |
|---|---|---|
| `mxcat-default` | `1c240b9ed1f5f12ca61ccdf67f939a51070ec115bd145dc4d9bcd3551cb43933` | 194,432,424 |
| `mxcat-feature` (`local-signaling`) | `aa8df0407b2e4a1b080ee6ee539d4d25baf4e144143cb354d74bd1211bfdf1dd` | 202,099,296 |
| `mxcat-totp` (`totp-v1`) | `e4b2d18f244a30ebcde8a13af86946e7278a705ff8219e9328bb1ab1990b0c0a` | 207,358,752 |
| `mxcat-all` (`--all-features`) | `1f1ee85f09f2ff7a87f4c00eb055aae03d12853348d3de7ba40f32a0c54122f3` | 215,034,032 |

The default and `local-signaling` binaries keep the same SHA-256 as W3G because the changed TOTP code is feature-gated out of those builds; both were rebuilt from the W3H final code head and their provenance records the W3H revision/tree. The `totp-v1` and all-features binaries changed from the W3G hashes as expected.

Matrix provenance and results (artifacts under `/tmp/mxcat-2faw3h/artifacts` on `fwk394` and copied under `/tmp/alpaka-orchestration/mxcat-run/2FAW3H/artifacts/fwk/`):

- `matrix-on.json`: binary `mxcat-all` SHA `1f1ee85f...`, `binary_revision=ffb2f5a6a8411aff138453db3fb5e7a2bc93e44a`, `binary_revision_tree=4e26255dfdf97261bef9c6a4f643ee4e9c2495e3`, `workspace_revision`/tree same, `binary_provenance.status=VERIFIED`; 14 total, 9 PASS (F01, F03, F04, F06, F07, F08, F09, F10, F13), 0 FAIL, 5 SKIP (F02 external manual Google Authenticator, F05 positive interactive echo-off/matrix path, F11 live Matrix/shell/panic capture, F12 runtime browser takeover harness, F14 Android; each with its recorded reason).
- `matrix-off.json`: binary `mxcat-default` SHA `1c240b9e...`, same explicit W3H revision/tree, `binary_provenance.status=VERIFIED`; 14 total, 1 PASS (F01), 0 FAIL, 13 SKIP (feature-on runtime/CLI evidence not claimed for the default build).
- `matrix-provenance-mismatch.json`: deliberate wrong SHA produced status `FAIL`, `binary_provenance.status=MISMATCH`, `sha256_matches=false`, exit 2, and did not run matrix evaluation.
- `matrix-provenance-old-revision.json`: old revision `c5cafe4b...`/tree `caea200f...` with matching current binary SHA produced status `FAIL`, `binary_provenance.status=MISMATCH`, `sha256_matches=true`, `revision_matches_workspace=false`, `tree_matches_workspace=false`, explicit revision/tree workspace mismatch reasons, exit 2, and did not run matrix evaluation.
- No stale W3G/I29 hashes are claimed as current: W3G and earlier artifacts remain historical outside the repository; W3H artifacts were regenerated from the final head.

Residual gaps/SKIPs: F02/F05/F11/F12/F14 remain explicit SKIPs as above; `e15_local_bind_address_in_use_and_ipv6_only` is the documented `fwk394` IPv6-disabled environment skip; the anchor-write-failure and vault-root persistence-failure tests skip when run as root but executed on non-root `fwk394`; the historical W3H stale-anchor recovery behavior was removed by SEC-FIX (a stale anchor now fails closed rather than rolling back); the keyring tests use the deterministic fake keyring backend/daemon rather than a live Secret Service daemon; live Matrix/TURN/OAuth/Android behavior is not re-exercised; no PR/main/release artifact was created.

## 2FA I30 stacked signaling merge validation

Code merge commit is `555edd06c5c197a39afbbdcc80a0318199f018dd` (tree `105bca4793297474ddca4fa2d5fa73c5d4ef2769`), merging `feat/local-signaling` `f9dab22ff7a6ca43def066610c06fc3f59141899` into `feat/local-signaling-2fa` `6ff5e32a705b9145a3094db2d70c4cb74ee39b9e`. The merge had no conflicts and introduced exactly the five files changed by `f9dab22` (293 insertions, 38 deletions: `engine.rs`, `engine/auth_refresh.rs`, `tests/auth_refresh.rs`, `tests/engine_common/mod.rs`, `tests/login_session.rs`). `engine/auth_refresh.rs` and `tests/login_session.rs` in the merge tree are identical to `f9dab22`. Both parent commits are ancestors of the merge commit. The merge-base with `feat/local-signaling` is `f9dab22`; `git diff --stat feat/local-signaling...HEAD` shows 104 files containing only the 2FA work already present at `6ff5e32`, with no extra signaling changes beyond the `f9dab22` fix. A following documentation-only commit updates `docs/testing.md`. The merge commit has human author and committer `René Widera <r.widera@hzdr.de>` and one last-line bot trailer.

Validation ran on `fwk394` (Rust 1.100.1 and 1.96.0, 28 CPUs, isolated `/tmp/mxcat-i30*`, detached from a controlling terminal with stdin `/dev/null`, `CARGO_PROFILE_TEST_DEBUG=0`, `CARGO_PROFILE_DEV_DEBUG=0`, incremental off, IPv6-disabled host so workspace runs used the explicit `--skip e15_local_bind_address_in_use_and_ipv6_only`). The host user is non-root, so permission-injected tests executed. No test failures or flakes occurred.

| Check | Result |
|---|---|
| `cargo test -p mxcat-runtime --test auth_refresh --all-features --locked` (3 warm repeats) | passed; 16 passed, 0 failed each (test time 0.16 s, 0.21 s, 0.14 s); includes the new `scheduler_skips_redundant_refresh_after_concurrent_refresh_installs_new_credentials` test |
| `cargo test -p mxcat-runtime --locked` | passed; 220 passed, 0 failed, 1 ignored; 16 s |
| `cargo test -p mxcat-runtime --features totp-v1 --locked` | passed; 252 passed, 0 failed, 1 ignored; 76 s |
| `cargo test -p mxcat-runtime --features totp-v1,local-signaling,webrtc-backend --locked` | passed; 268 passed, 0 failed, 4 ignored; 52 s |
| `cargo test -p mxcat-runtime --all-features --locked` | passed; 268 passed, 0 failed, 4 ignored; 33 s |
| `cargo test -p mxcat-cli --features totp-v1 --locked` | passed; 81 passed, 0 failed; 86 s |
| `cargo test -p mxcat-cli --all-features --locked` | passed; 85 passed, 0 failed; 69 s |
| `cargo test -p mxcat-totp --all-features --locked` | passed; 48 passed, 0 failed; 17 s |
| `cargo test --workspace --locked -- --skip e15...` | passed; 682 passed, 0 failed, 5 ignored; 114 s |
| `cargo test --workspace --all-features --locked -- --skip e15...` | passed; 759 passed, 0 failed, 8 ignored; 117 s |

The count changes match the added auth_refresh test: default workspace 681 to 682, runtime default 219 to 220, runtime `totp-v1` 251 to 252, combo and all-features runtime 267 to 268, workspace all-features 758 to 759. CLI and `mxcat-totp` counts are unchanged.

Rebuilt debug binaries from the merge commit `555edd0` tree `105bca47` are stored under `/tmp/mxcat-i30/tools` on `fwk394`; no binaries are committed:

| Binary | SHA-256 | Bytes |
|---|---|---|
| `mxcat-default` | `a9233a821f75f6364369b6d77e3807ac0e6ba22f4b877077504bf884491e2028` | 194,437,272 |
| `mxcat-feature` (`local-signaling`) | `30fccee8312f8dd8222573634b0cbc32224d9b712180f9ec8d9d221b0dbc7a6a` | 202,104,992 |
| `mxcat-totp` (`totp-v1`) | `ca42101bddcfb01a9a4ed4554497f87230ca3454f9a0775634dad56200938bf0` | 207,363,992 |
| `mxcat-all` (`--all-features`) | `e14713b417308cc72c4e5376ea5d7b07495020664d093108d93a670cdee3fd48` | 215,039,368 |

All four binaries changed relative to W3H because the merge brings in the `auth_refresh` runtime fix and the binaries were rebuilt from the merged head. Matrix provenance and results (artifacts under `/tmp/mxcat-i30/artifacts` on `fwk394`, copied under `/tmp/alpaka-orchestration/mxcat-run/I30/artifacts/fwk/mxcat-i30-artifacts.tar.gz`):

- `matrix-on.json`: binary `mxcat-all` SHA `e14713b4...`, `binary_revision=555edd06c5c197a39afbbdcc80a0318199f018dd`, `binary_revision_tree=105bca4793297474ddca4fa2d5fa73c5d4ef2769`, `workspace_revision` and tree same, `binary_provenance.status=VERIFIED`; 14 total, 9 PASS (F01, F03, F04, F06, F07, F08, F09, F10, F13), 0 FAIL, 5 SKIP (F02 external manual Google Authenticator, F05 positive interactive echo-off/matrix path, F11 live Matrix/shell/panic capture, F12 runtime browser takeover harness, F14 Android; each with its recorded reason).
- `matrix-off.json`: binary `mxcat-default` SHA `a9233a82...`, same explicit merged-head revision and tree, `binary_provenance.status=VERIFIED`; 14 total, 1 PASS (F01), 0 FAIL, 13 SKIP (feature-on runtime/CLI evidence not claimed for the default build).
- `matrix-provenance-mismatch.json`: deliberate wrong SHA produced status `FAIL`, `binary_provenance.status=MISMATCH`, `sha256_matches=false`, exit 2, and did not run matrix evaluation.
- `matrix-provenance-old-revision.json`: old revision `c5cafe4b...` and tree `caea200f...` with matching current binary SHA produced status `FAIL`, `binary_provenance.status=MISMATCH`, `sha256_matches=true`, `revision_matches_workspace=false`, `tree_matches_workspace=false`, both workspace mismatch reasons, exit 2, and did not run matrix evaluation.
- The I30 binaries and artifacts are the current-head evidence; W3G, W3H and I29 hashes remain historical outside the repository.

| Gate | Result |
|---|---|
| `cargo clippy --workspace --all-targets --all-features --locked -- -D warnings` | passed; 60 s (pre-existing manifest warnings only) |
| `cargo fmt --all -- --check` and fuzz fmt | passed; 2.08 s and 0.13 s |
| `RUSTDOCFLAGS="-D warnings" cargo doc --workspace --no-deps --locked` | passed; 55 s |
| `reuse lint` | passed; 349/349 files MPL-2.0, 0.62 s |
| `cargo deny check` (root and `fuzz/`) | passed; advisories/bans/licenses/sources ok (fuzz showed the existing unused Zlib allowance warning); 1.47 s and 0.84 s |
| `bash scripts/check-docs.sh` | passed; 23 Markdown files, 33 metadata files, 0.21 s |
| gitleaks 8.30.1 `dir --no-banner --redact --exit-code 1 .` | passed; 0 leaks, ~7.13 MB scanned, 999 ms |
| `cargo +1.96.0 check --workspace --all-features --locked` | passed; 71 s fresh `/tmp/mxcat-i30/target-196` |
| Android/default/host metadata | passed; Android all-features 448 packages, host default 488, host all-features 527; required TOTP packages present and `keyring`, `zbus`, `secret-service`, `zbus-secret-service-keyring-store`, `mdns-sd` absent on Android; default host metadata has no `keyring`; host all-features has `keyring`/`zbus`/`mdns-sd` |
| fixtures and leak checks | passed; `totp_fixture_selftest.py` 81/81, `policy_fixture_selftest.py` 44/44, `runbook_fixture_selftest.py` 18/18, `provenance_selftest.py` 4/4, `private_input_harness.py` 19/19 with feature-on and default binary probes PASS, `leak-scan.py --self-test --repo-check` PASS 0 findings, generator dry-run/actual and cleanup PASS, artifact leak scan 24 files 0 findings, `features.py --check-default-off` PASS (`totp-v1` present/default-off, `device-v1` default, local-signaling and keyring features present) |
| `git diff --check` / `git status --porcelain` | passed / clean; no flakes in the final validation run |

Residual gaps/SKIPs: F02/F05/F11/F12/F14 remain explicit SKIPs as above; `e15_local_bind_address_in_use_and_ipv6_only` is the documented `fwk394` IPv6-disabled environment skip; the keyring tests use the deterministic fake keyring backend/daemon rather than a live Secret Service daemon; the anchor-write-failure and vault-root persistence-failure tests executed on non-root `fwk394`; the historical W3H stale-anchor recovery behavior was removed by SEC-FIX (a stale anchor now fails closed rather than rolling back); live Matrix/TURN/OAuth/Android behavior is not re-exercised; no PR was created and `main` and `feat/local-signaling` were not modified.

## 2FA PR #2 CI fix validation

Final code commit is `108ab38955a0c3a665094147620b6618de593d20` (tree `3aae73cf826d976550cef13d92d1133355e6d0c8`, parent `794f283a0a994a73b937565944c6ed71a7e00aab`; the parent chain continues through `08423726501a827975912fd102d58a1d66066e3f` to `b2bc1e911ce3df3b442c20889ae7931b1b0dae29`). The following documentation-only commit changes only `docs/testing.md`; the code, tests, CI workflow and runtime-facing docs changes are in the three code commits. Validation ran on `fwk394` (Rust 1.100.1 and 1.96.0, 28 CPUs, isolated `/tmp/mxcat-2facific*`, detached from a controlling terminal with stdin `/dev/null`, `CARGO_PROFILE_TEST_DEBUG=0`, `CARGO_PROFILE_DEV_DEBUG=0`, incremental off, IPv6-disabled host so workspace runs used the explicit `--skip e15_local_bind_address_in_use_and_ipv6_only`). The host user is non-root. No test failures or flakes occurred at the final head.

Findings fixed in this workstream:

- **Clippy feature-off parity and unused dependencies:** the feature-off TOTP stubs in `crates/mxcat-runtime/src/totp/disabled.rs` now carry targeted `#[allow(clippy::too_many_arguments)]` attributes matching the feature-on manager for `rotate_begin` and `verify_and_consume`. The unused workspace `rand` dependency and the unused `mxcat-tcp` `tracing` dependency (plus its `Cargo.lock` edge) were removed. `cargo clippy --workspace --all-targets --locked -- -D warnings` and the all-features equivalent both pass.
- **Local signaling locked-listener shutdown race:** stopping the listener before the connector could tear down the active local session and let the connector job finish and leave the registry before `Stop(Job)` arrived, producing `NOT_FOUND`. The test in `crates/mxcat-runtime/tests/local_signaling.rs` now stops and removes the connector first while the listener is alive, then stops the listener, preserving the documented `Stop` `NOT_FOUND` semantics. The exact feature-on test command and 10 direct repeats of the test binary passed.
- **TOTP leak-scan artifact isolation and failure summary:** `.github/workflows/ci.yml` now places compiled `mxcat-default`/`mxcat-all` binaries under `$RUNNER_TEMP/2fa-bin` outside the scanned `$RUNNER_TEMP/2fa-artifacts` JSON directory in both feature-off and feature-on jobs. `tests/2fa/leak-scan.py` prints sanitized PASS summaries and, on failure, only finding category counts and totals without paths or matched values. Clean/leaky self-tests, repository checks, a deliberate synthetic URI failure test (`uri_scheme=1`), and an oversized-artifact check (`oversized_artifact=1`) verified detection remains intact.
- **Engine loopback readiness timeout and port race:** adding fail-fast `JobEnded` diagnostics to the shared loopback test helper exposed the actual failure hidden by the former 5 s ready timeout: parallel tests picked ephemeral ports with bind-close-rebind and collision produced `ADDRESS_IN_USE: local bind address is already in use`. `engine_common::free_loopback_port` and `local_signaling::free_port` now reserve selected ports process-wide. Readiness/startup deadlines were widened (`ready_client` 15 s, `wait_for_job_state` 20 s, `wait_for_ready_event` 45 s), the default loopback listener handshake timeout is 30 s, and `JobEnded` before READY now reports the terminal job error. On Rust 1.96.0, 10 full `engine_loopback` runs (34 tests each) plus 20 exact `trust_change_revokes_active_session_and_approval` runs all passed, 360 passed/0 failed; the stable runs were also repeated.
- **WebRTC peer-loss terminal state race:** a workspace recheck exposed `blocked_writer_close_and_peer_loss_wake_and_release_reservations` observing `Closed` instead of `Failed` after `mark_peer_lost`. Closing the peer connection during shutdown delivers a late `Closed` callback that overwrote the terminal `Failed` state. `handle_connection_state` now ignores callbacks after shutdown starts. `mxcat-rtc --features webrtc-backend` passed 58/0/0, and 5 full `webrtc_loopback` runs plus 20 exact target runs passed on stable and Rust 1.96.0 (115/0/0 each).
- **All-features job inspection:** the all-features check, clippy, workspace tests, isolated feature combinations and documentation build all pass at the final head; no additional failure remained beyond the fixed clippy/adaptor and test races above.

Stable `fwk394` validation results (C1c head; warm timings include any needed rebuilds):

| Check | Result |
|---|---|
| `cargo test --workspace --locked -- --skip e15...` | passed; 682 passed, 0 failed, 5 ignored; 85.70 s |
| `cargo test --workspace --all-features --locked -- --skip e15...` | passed; 759 passed, 0 failed, 8 ignored; 106.52 s |
| targeted runtime (`auth_refresh`, `engine_loopback`, `local_signaling`, `local_signaling_off`, `totp_handshake`, `totp_ipc`, `totp_runtime_e2e`, `totp_off`, `engine_commands`) | passed; 79 passed, 0 failed, 3 ignored; 37.98 s |
| `cargo test -p mxcat-runtime --features totp-v1 --locked` | passed; 252 passed, 0 failed, 1 ignored; 52.34 s |
| `cargo test -p mxcat-runtime --all-features --locked` | passed; 268 passed, 0 failed, 4 ignored; 47.83 s |
| `cargo test -p mxcat-runtime --features totp-v1,local-signaling,webrtc-backend --locked` | passed; 268 passed, 0 failed, 4 ignored; 32.70 s |
| `cargo test -p mxcat-runtime --features local-signaling,webrtc-backend --locked --offline --test local_signaling --test local_signaling_off` | passed; 11 passed, 0 failed, 3 ignored; 19.23 s; 10 direct test-binary repeats plus one exact locked-store test passed (111 passed, 0 failed, 30 ignored total) |
| `cargo test -p mxcat-rtc --features webrtc-backend --locked` | passed; 58 passed, 0 failed; 9.70 s; 5 full `webrtc_loopback` repeats plus 20 exact peer-loss runs passed (115/0/0) |
| `cargo test -p mxcat-cli --features totp-v1 --locked` / `--all-features` / `--features totp-v1,local-signaling` / `--features local-signaling` / default | passed; 81/0/0 (7.39 s), 85/0/0 (7.28 s), 85/0/0 (3.45 s), 72/0/0 (6.79 s), 68/0/0 (6.67 s) |
| `cargo test -p mxcat-core -p mxcat-protocol -p mxcat-totp --locked` / `mxcat-totp --all-features` | passed; 179/0/0 (10.98 s), 48/0/0 (14.91 s) |
| `cargo test -p mxcat-matrix --features sdk --locked` / `mxcat-feasibility --features backends` | passed; 59/0/4 (27.65 s), 1/0/0 (0.83 s) |
| `cargo clippy --workspace --all-targets --locked -- -D warnings` / all-features | passed; 11.08 s / 11.79 s |
| `cargo fmt --all -- --check` | passed; 2.01 s |
| `RUSTDOCFLAGS="-D warnings" cargo doc --workspace --no-deps --locked` | passed; 54.22 s fresh, 10.36 s warm |
| `cargo deny check` (root and `fuzz/`) | passed; 1.49 s and 0.86 s; advisories/bans/licenses/sources ok; fuzz has the existing unused Zlib allowance warning |
| `reuse lint` | passed; 349/349 files, MPL-2.0, 0 read errors |
| `bash scripts/check-docs.sh` | passed; 23 Markdown files, 33 metadata files |
| gitleaks 8.30.1 `dir --no-banner --redact --exit-code 1 .` | passed; 0 leaks, ~7.15 MB scanned; 1.06 s |
| Android/default/host metadata gates | passed; Android all-features 448 packages, host default 488, host all-features 527; required TOTP packages present; `keyring`, `zbus`, `secret-service`, `zbus-secret-service-keyring-store`, `mdns-sd` absent on Android; default host has no `keyring`; host all-features has `keyring`/`zbus`/`mdns-sd`; `features.py --check-default-off` PASS |
| fixtures and artifact leak checks | passed; `totp_fixture_selftest.py` 81/81, `policy_fixture_selftest.py` 44/44, `runbook_fixture_selftest.py` 18/18, `private_input_harness.py` 19/19, `provenance_selftest.py` 4/4, `leak-scan.py --self-test --repo-check` PASS 0 findings, generator dry-run/actual and cleanup PASS; fixture artifact scan 9 files 0 findings; feature-off matrix artifact scan 4 files 0 findings; feature-on matrix artifact scan 3 files 0 findings |

Rust 1.96.0 validation on `fwk394` (final code head):

| Check | Result |
|---|---|
| `cargo +1.96.0 check -p mxcat-core -p mxcat-protocol -p mxcat-totp --locked` / test | passed; test 179/0/0 (4.61 s); `mxcat-totp --all-features` 48/0/0 (4.23 s) |
| `cargo +1.96.0 check/test -p mxcat-cli --features totp-v1 --locked` | passed; check 10.96 s, test 81/0/0 (22.22 s) |
| `cargo +1.96.0 check/test -p mxcat-runtime --features totp-v1 --locked` | passed; check 9.59 s, test 252/0/1 (54.16 s); 10 full `engine_loopback` repeats plus 20 exact trust-change runs 360/0/0 (57.27 s) |
| `cargo +1.96.0 test -p mxcat-rtc --features webrtc-backend --locked` | passed; 58/0/0 (24.61 s); 5 full `webrtc_loopback` repeats plus 20 exact peer-loss runs 115/0/0 (37.31 s) |
| `cargo +1.96.0 check --workspace --locked` / `--all-features` | passed; 10.76 s / 11.62 s |
| `cargo +1.96.0 test --workspace --locked -- --skip e15...` / `--all-features` | passed; 682 passed, 0 failed, 5 ignored (89.77 s); 759 passed, 0 failed, 8 ignored (110.08 s) |

Rebuilt debug binaries from final code commit `108ab38` tree `3aae73cf` (stored under `/tmp/mxcat-2facific-tools` on `fwk394`; no binaries are committed):

| Binary | SHA-256 | Bytes |
|---|---|---|
| `mxcat-default` | `7dfde0f66a3b9a4df009e1ebd3f7af7b964ad9a9a4ddd738dd24d53276648d69` | 194,427,296 |
| `mxcat-feature` (`local-signaling`) | `7b67f9f246bad8fc7a324b4253a0ac8f6a6bb2066d9312814889268a19fd7387` | 202,103,352 |
| `mxcat-totp` (`totp-v1`) | `dd80ce373daed620c4c074e03f2d60bd83ef62a366dd510eddd22f070caaf6d9` | 207,361,624 |
| `mxcat-all` (`--all-features`) | `6777d41fbd2325d1410f61c158253b288d263e316fb10c1d8f6b1c36538046ac` | 215,040,776 |

Matrix provenance and results at `108ab38` tree `3aae73cf` (artifacts under `/tmp/mxcat-2facific-2fa` on `fwk394`, copied under `/tmp/alpaka-orchestration/mxcat-run/2FACIFIX/artifacts/`):

- `matrix-off.json`: binary `mxcat-default` SHA `7dfde0f6...`, binary revision/tree and workspace revision/tree both `108ab38955a0c3a665094147620b6618de593d20`/`3aae73cf826d976550cef13d92d1133355e6d0c8`, `binary_provenance.status=VERIFIED`; 14 total, 1 PASS (F01), 0 FAIL, 13 SKIP (feature-on runtime/CLI evidence not claimed for the default build).
- `matrix-on.json`: binary `mxcat-all` SHA `6777d41f...`, same verified provenance; 14 total, 9 PASS (F01, F03, F04, F06, F07, F08, F09, F10, F13), 0 FAIL, 5 SKIP (F02 external Google Authenticator entry, F05 positive interactive echo-off/matrix path, F11 live Matrix/shell/panic capture, F12 runtime browser takeover harness, F14 Android; each has its explicit reason).
- All three artifact leak scans report 0 findings; no compiled binary is inside any scanned artifact directory. No stale I30/W3G hashes are claimed as current.

Residual gaps/SKIPs: F02/F05/F11/F12/F14 remain explicit SKIPs as above; `e15_local_bind_address_in_use_and_ipv6_only` is the documented `fwk394` IPv6-disabled environment skip; live Matrix/TURN/OAuth/Android behavior and external labs are not re-exercised; at the time of this validation `main` and `feat/local-signaling` were not modified and PR #2 was not merged (later merged into main at `f67a2e6`, tree `7694c14`, with PR #2 head CI 20/20; see merge follow-up above).

## Live matrix.org onboarding, relay, and network test evidence

The live campaign used fresh mxcat profiles on one Matrix account on `matrix.org`, with `hal` and `fwk394` as hosts and an existing Matrix-verified Element session as the verification peer. The host logs, profile stores, request IDs, device IDs, and passphrases stayed outside the repository; no real Matrix ID, passphrase, device ID, request ID, or exact public IP is reproduced here.

### Live onboarding, device naming, and request-access

- **Fresh profiles and device-code login:** fresh profiles on the same account completed device-code OAuth login through the `mxcat` CLI. Login displayed a default device display name with no OS username, Matrix ID, or IP address added; the follow-up `feat/device-display-name` commit `c10d44b` removes the profile from the default, which is now `mxcat on <hostname>` (sanitized hostname, fallback `mxcat`). `--device-name NAME`, `MXCAT_DEVICE_NAME`, and `[login] device_name` precedence over the default was covered by the feature validation tests on `feat/device-display-name` commit `c10d44b` (CLI > environment > config > default; explicit values validated 1-100 chars with no leading/trailing whitespace or control characters; existing devices are renamed in Element or the homeserver device manager; help/man/completions updated).
- **Element SAS verification:** the fresh mxcat devices on the same account (listener, admin, requester, and subsequent new/named profiles) were verified through Element SAS using one outgoing `mxcat verify --device` request at a time. The target was the Element session Device ID from Element's Device overview (not an mxcat device ID), as documented. The verified Element on Chrome for Linux session worked. An Android Element X session repeatedly accepted the request but stalled after `start` verification/acceptance without presenting SAS symbols, ending in timeout or cancellation and leaving the Android device unverified; this is a documented client compatibility caveat. Parallel SAS requests were avoided because they cancel each other.
- **Trust-refresh retry and self-view:** after an Element accept and explicit `y` confirmation, `TRUST_REQUIRED: device trust state changed during refresh; retry` occurred once during a concurrent trust refresh; refreshing with `mxcat devices` and re-running `mxcat verify` once with new SAS symbols succeeded. Each profile's own device could show `verified=true` from the local own-device self-view while peer profiles and Element required cross-signing verification; after SAS, peers/Element reported the device verified.
- **Live request-access flow:** the requester profile sent `request-access` to the listener; the configured admin profile approved it; the listener persisted the approval; listener/admin/requester audit records showed `requested`, `approved`, and `confirmed`; live delivery completed in about 8.3 s from request to requester confirmation. A fourth new device was verified and approved through the same request-access flow in about 20.8 s. The requester was Matrix-verified and already trusted the listener locally; the listener did not need to pre-approve the requester. During the live run before SEC-FIX, a CLI bug printed a local request ID that differed from the approver/audit/confirmation request ID; approval succeeded using the approver-visible ID shown by `mxcat approvals`. SEC-FIX fixes the CLI to print and persist the canonical enrollment message ID so it matches the approver-visible pending request ID; malformed or replayed IDs are rejected. Three profiles (`listener`, `admin`, `requester`) on one account are three devices on that account, not three accounts. Mutual local `mxcat trust` remains available.
- **Onboarding constraints:** `mxcat verify` starts outgoing SAS only and does not accept Element-initiated requests; existing verified mxcat devices cannot verify a new mxcat device directly because there is no incoming SAS subscription or IPC accept flow, so an existing verified mxcat device ID as target stalls until cancel or the 120-second timeout. The available Element view is Device overview (no Settings -> Sessions menu); current Element session details are opened from Device overview. These observations are documented in [Authentication](authentication.md#adding-a-new-device--matrix-verification), [Getting started](getting-started.md), and the README troubleshooting sections.

### Live relay, file transfer, SSH, and STUN/NAT evidence

- **TURN relay session:** `mxcat listen foo -p 4096 --turn matrix` on `hal` and `mxcat connect foo --turn matrix` on `fwk394` selected `path=relay` through matrix.org TURN while direct UDP between the container public endpoints was blocked. DTLS fingerprints were verified on both hosts, `HELLO`/`READY` were accepted, and session status remained `path=relay` throughout.
- **File transfers:** HTTP fixture transfers of 0B, 1B, 1KiB, 64KiB, 1MiB, 8MiB (two concurrent), and 64MiB all matched exact byte sizes and SHA-256 hashes. Recorded timings: 0B 0.187s; 1B 0.186s; 1KiB 0.186s; 64KiB 0.434s; 1MiB 1.206s; 8MiB 8.211s; second concurrent 8MiB 8.191s (concurrent pair 8.5239s/8.5731s, wall 8.5866s, `streams=2` observed); 64MiB 64.326s. `stop` cleaned up jobs.
- **SSH over the tunnel:** a temporary sshd on `hal` was reached through the relayed connector; `ssh` returned `MXCAT_SSH_OK` (rc=0, ~1.59s), and `scp -O` uploaded 4096 bytes matching the local SHA-256 (~1.83s). Default `scp` failed with "subsystem request failed" because the temporary sshd had no SFTP subsystem, so `scp -O` was used. Temporary sshd/config/key artifacts were removed after the test.
- **STUN-only direct failure and independent NAT proof:** with TURN disabled, both peers gathered host and server-reflexive candidates but no selected path was established and the requester ended `NEGOTIATION_FAILED` with a handshake timeout. An independent non-mxcat Python STUN/UDP probe showed port-preserving STUN mappings on both hosts, 0 packets received in either direction, 0 received under simultaneous hole punching, and ICMP port unreachable (ECONNREFUSED) toward mapped endpoints; Docker/NAT isolation in that environment requires TURN.
- **TURN provider scope:** matrix.org TURN was used because the profiles were logged into matrix.org. `matrix.helmholtz.cloud` was untested and no account existed there. A TURN relay sees relayed volume and endpoint metadata, not the DTLS-encrypted payload.

### Pending and discrepancies

- The earlier live-run CLI printed request-ID mismatch for `request-access` was fixed by SEC-FIX; CLI, approver/audit/confirmation now use the canonical enrollment message ID. Live deny, live multi-device race, live SDK recipient-failure behavior, and live-gated stubs remain pending.
- Android Element X SAS after request acceptance remains unverified (stalled without SAS symbols); the Chrome Element session was the working verification target. Android runtime/APK remains pending.
- Exact matrix.org homeserver and Element client versions were not recorded, so design section 6 A01 remains PARTIAL pending that compatibility record. Browser PKCE, live filtered-sync server enforcement/store inspection, live device-directory refresh/revocation, live OAuth refresh/revocation, live privacy room-marker checks, live TURN expiry/refresh and relay-only, live interactive STUN/TURN disclosure confirmation, a controlled STUN/TURN lab, public STUN direct traversal, OpenCode/real browser, Podman/third-host/NIC-DNS, real OS suspend/resume, foreign UID, live systemd user manager, two-host/one-hour performance, cross-host local-signaling labs, and release publication remain pending.
- The F02/F05/F11/F12/F14 manual/external matrix SKIPs remain explicit SKIPs as recorded; `e15_local_bind_address_in_use_and_ipv6_only` remains the documented `fwk394` IPv6-disabled skip.

## Reproducible commands

Run from current merged main `f67a2e684709717479cf33dc5ca4ba8d2c806270` (tree `7694c14986d4fd2fd3ffceba3810df6871321693`, same tree as PR #2 head `9b3dbca`); historical I24 used pre-PR #1/#2 main `e3a5025` (tree `bfcb5e7e1099684400ba04c22e33b14562576aea`), and the baseline table further below was recorded at `2d62bb7` and is retained as historical detail:

```bash
export CARGO_TARGET_DIR=/home/agent/mxcat-i24/target-hal-tests
export CARGO_BUILD_JOBS=16
# Use the fwk394 work dir, target dir, and job count on the second host.
cargo metadata --locked --format-version 1
cargo check --workspace --locked
setsid -w cargo test --workspace --locked < /dev/null
setsid -w cargo test --workspace --all-features --locked < /dev/null
setsid -w cargo test -p mxcat-core --locked < /dev/null
setsid -w cargo test -p mxcat-protocol --locked < /dev/null
setsid -w cargo test -p mxcat-tcp --locked < /dev/null
setsid -w cargo test -p mxcat-matrix --features sdk --locked < /dev/null
setsid -w cargo test -p mxcat-rtc --features webrtc-backend --locked < /dev/null
setsid -w cargo test -p mxcat-runtime --all-features --locked < /dev/null
setsid -w cargo test -p mxcat-cli --locked < /dev/null
cargo +1.96.0 check --workspace --locked
cargo +1.96.0 test --workspace --locked
cargo +1.96.0 check --workspace --all-features --locked
cargo +1.96.0 test --workspace --all-features --locked
cargo clippy --workspace --all-targets --locked -- -D warnings
cargo clippy --workspace --all-targets --all-features --locked -- -D warnings
cargo fmt --all -- --check
cargo fmt --manifest-path fuzz/Cargo.toml -- --check
cargo metadata --manifest-path fuzz/Cargo.toml --locked --format-version 1
RUSTDOCFLAGS="-D warnings" cargo doc --workspace --no-deps --locked
cargo build --release --locked -p mxcat-cli --bin mxcat
cargo build --release --locked -p mxcat-cli --example mxcat-man
reuse lint
cargo deny check
(cd fuzz && cargo deny check)
systemd-analyze verify <substituted-unit-copies>
bash scripts/bench-loopback.sh --help
bash scripts/bench-loopback.sh --dry-run --out /tmp/mxcat-bench-dry
./scripts/check-docs.sh
git diff --check
```

Second-host IPv6-disabled runs:

```bash
# Expected environment-only failure in the full run: e15 IPv6 loopback ::1.
setsid -w cargo test --workspace --locked < /dev/null
setsid -w cargo test --workspace --locked -- --skip e15_local_bind_address_in_use_and_ipv6_only < /dev/null
setsid -w cargo test --workspace --all-features --locked -- --skip e15_local_bind_address_in_use_and_ipv6_only < /dev/null
setsid -w cargo test -p mxcat-tcp --locked -- --skip e15_local_bind_address_in_use_and_ipv6_only < /dev/null
```

Exact CI secret scan command used on `hal` with gitleaks 8.30.1:

```bash
/home/agent/mxcat-i24/gitleaks version
/home/agent/mxcat-i24/gitleaks dir --no-banner --redact --exit-code 1 .
```

Illustrative live relay commands (input values and profiles are ephemeral; no real identifiers are stored):

```bash
mxcat listen foo -p 4096 --turn matrix
mxcat connect foo -p 8081 --turn matrix
mxcat status
mxcat stop --name foo
```

Release-binary smoke used a temporary `HOME`, `XDG_CONFIG_HOME`, `XDG_STATE_HOME`, and private `XDG_RUNTIME_DIR` directories (0700), with the built binary (`$CARGO_TARGET_DIR/release/mxcat`). The historical I24 smoke on both hosts (old pre-PR #1/#2 binary SHA-256 `2c0206e6...`) checked `--version`, `--help` includes `verify`/`doctor`, `login --help` includes `--strict-isolation`, `doctor --help` includes `--network`, `verify --help` exposes `--device`/`-d`, `listen`/`connect --help` include network-policy flags, `completions --shell bash|zsh|fish` (39,522/34,490/39,094 bytes), man page (2,661 bytes), no daemon runtime directory created by offline commands, old two-positional `listen foo 4096` and `connect foo 8080` exit 2 with `INVALID_ARGUMENT`, invalid input creates no runtime daemon directory, doctor/status JSON schema-1 shapes, `login --strict-isolation` warning + `STRICT_ISOLATION_REFUSED` exit 10, external STUN listen without a controlling terminal exits 2 `NETWORK_DISCLOSURE_REQUIRED`, host-only `--no-stun --turn off` proceeds to `LOGIN_REQUIRED` exit 3, status job list remains empty, and no mxcat daemon or `daemon.sock` remains (`FAILURES=0`, 24 PASS lines). Current PR #2 tree release binaries (`e627e85f...` default, `f046fc4e...` all-features) passed the version/help surface checks recorded in FINALBUILD; a full release smoke was not rerun on them.

## Historical baseline timings and results (`2d62bb7`)

The table below is the earlier I20/`2d62bb7` baseline retained as historical detail; historical I24 results and current PR #2 tree I31 results are above. All exit statuses below are zero unless noted. Test totals sum the `test result:` lines of the listed cargo invocation. I20 validation verified the 266-file tracked source tree and that `git diff --check` and `git show --check HEAD` were clean on both hosts.

| Check | `hal` (64 CPUs) | `fwk394` (28 CPUs, IPv6 disabled) |
|---|---|---|
| `cargo metadata --locked` | 0.34 s; 513 packages, 513 resolve nodes, max `rust_version` 1.96 | 0.38 s; same metadata |
| `cargo check --workspace --locked` | 9.04 s | not rerun in I20 |
| `cargo test --workspace --locked` | 92.57 s; 429 passed, 0 failed, 4 ignored | full run 64.11 s; 381 passed, 1 failed (known `e15` IPv6 environment only), 4 ignored, no timing flake; `--skip` variant 113.67 s; 428 passed, 0 failed, 4 ignored |
| `cargo test -p mxcat-core --locked` | 0.35 s; 51 passed | covered by workspace skip variant |
| `cargo test -p mxcat-protocol --locked` | 1.80 s; 49 passed | covered by workspace skip variant |
| `cargo test -p mxcat-tcp --locked` | 8.77 s; 62 passed | covered by workspace skip variant except `e15` |
| `cargo test -p mxcat-matrix --features sdk --locked` | 36.96 s; 50 passed, 4 ignored | 47.70 s; 50 passed, 4 ignored |
| `cargo test -p mxcat-rtc --features webrtc-backend --locked` | 10.90 s; 41 passed | 11.02 s; 41 passed |
| `cargo test -p mxcat-runtime --all-features --locked` | 45.87 s; 129 passed | 53.47 s; 129 passed |
| `cargo test -p mxcat-cli --locked` | 31.39 s; 47 passed | covered by workspace skip variant |
| `cargo clippy --workspace --all-targets --locked -- -D warnings` | 9.93 s; exit 0 (manifest warnings only) | 10.66 s; exit 0 (same manifest warnings) |
| `cargo clippy --workspace --all-targets --all-features --locked -- -D warnings` | 0.86 s; exit 0 | 0.85 s; exit 0 |
| `cargo fmt --all -- --check` | 1.24 s; exit 0 | 1.20 s; exit 0 |
| `RUSTDOCFLAGS="-D warnings" cargo doc --workspace --no-deps --locked` | 4.40 s; exit 0 | 10.53 s; exit 0 |
| release build `mxcat-cli` | 44.23 s; exit 0 | 49.68 s; exit 0 |
| `reuse lint` | 0.88 s; REUSE 3.3, 204/204 files with copyright/license metadata, MPL-2.0 | 0.73 s; same |
| `cargo deny check` | 1.39 s; `advisories ok, bans ok, licenses ok, sources ok` | 1.26 s; same four checks ok |
| `scripts/check-docs.sh` at final source snapshot | 0.12 s; OK (13 Markdown, 16 metadata files) | 0.14 s; OK (same counts) |
| gitleaks 8.30.1 exact CI command | 1.16 s; 0 leaks (`no leaks found`, 4.06 MB scanned) | not rerun (same tree) |
| release binary | SHA-256 `e3853f21598ddb812a3f7ad043cbf59f8e390af17681b1fcc8219ce9b21be691`, 96,584,344 bytes | identical SHA-256 `e3853f21598ddb812a3f7ad043cbf59f8e390af17681b1fcc8219ce9b21be691` |
| release binary smoke | 12 PASS lines including socket post-check, 0 failures (0.26 s) | 12 PASS lines including socket post-check, 0 failures (0.40 s) |
| leftover check | no mxcat processes; one pre-existing stale `/tmp/mxcat-t9b-141942-6/runtime/mxcat/default/daemon.sock` (not from I20); no source-tree `target` symlink; clean worktree | no mxcat processes, sockets, or target symlink; clean worktree |

The four ignored `mxcat-matrix` tests are the live-gated tests in `crates/mxcat-matrix/tests/live_matrix.rs`: `live_device_code_login_refresh_restart_pending`, `live_verification_and_enrollment_pending`, `live_encrypted_signaling_filtered_sync_pending`, and `live_turn_server_endpoint_pending`. They remain ignored; the live evidence above was collected through the CLI and host checks, not by enabling those stubs. The enabled live smoke `live_auth_metadata_smoke_gated_by_environment` returns early without its environment variables and does not claim a live result.

Final I24 documentation and metadata checks at main `e3a5025` use 17 Markdown files and 24 metadata files (`scripts/check-docs.sh`), `reuse lint` passes with 260/260 files and the SPDX headers retained, and `git diff --check`/`git show --check` are clean. Earlier T11b/I20 counts and smoke runs at `0593a6c` are historical and superseded by the I24 checks above.

### Regression coverage summary

- Integrated `mxcat-runtime --all-features` and `mxcat-matrix --features sdk` coverage includes the T13b remote-candidate driver regression, T13d frame-limit boundary tests, T12f owner-cross-signed verification-target tests, T14 approval/trust serialization, save-failure poison marker, and pre-connect `NO_ICE_PATH` mapping tests, T15 trust-epoch ordering, durable backend approval sync poison, handshake-timeout `NEGOTIATION_FAILED` mapping, and listener early-candidate ordering tests, T12b/T12d privacy poison and trust-change persistence tests, AUTH-1 deterministic OAuth refresh policy and mock-clock runtime scheduler tests, suspend-aware clock tests, T25/T26 credential revocation marker recovery tests, T28/T29/T30 credential-mutation lock, per-install backend session generation, restore/refresh-persistence serialization barrier tests, credential fail-closed tests, and login/verification/enrollment/TURN-refresh loopback flows.
- Final I24 `mxcat-tcp` (64 tests), `mxcat-rtc --features webrtc-backend` (44 tests), and `mxcat-cli` (54 tests) cover TCP stream limits, half-close, credit, endpoint/DNS/interface policy, the 64 MiB loopback relay hash test, WebRTC loopback and negative DTLS cases, relay-only fail-closed statistics, CLI argument/help/completions, login, trust, and SAS verification command contracts.
- `mxcat-core` (52 tests) and `mxcat-protocol` (49 tests) cover deterministic admission/lease/discovery/failover, authorization policy, and message/codec/SDP/limit fixtures.
- Protocol v1 event namespace contract tests (`crates/mxcat-matrix/src/event_namespace.rs` and `crates/mxcat-matrix/tests/adapter_contract.rs`) assert the fixed release namespace `de.hzdr.mxcat.v1` and event types `de.hzdr.mxcat.v1.signal` / `de.hzdr.mxcat.v1.enrollment`, verify the `EventFamily` mapping, and reject the retired `org.example` development prefix.

### Local SDK persistence-order verification (PRIV-1)

On branch `mxcat/sdk-persistence-order` based on `mxcat/t16-trust-hardening` commit `7bcf310`, a deterministic local mock-homeserver and SQLite harness in `crates/mxcat-matrix/src/sdk.rs` verified `matrix-sdk` 0.21.0 ordering without any live Matrix server or external network:

- `sdk_store_persistence_completes_before_callbacks` observes the sync token already persisted in the SQLite state store inside the to-device callback.
- `sdk_persists_hostile_room_before_callbacks_and_guard_poisons_after` returns a room join and a custom to-device event from the local mock homeserver; the callback observes the room metadata and `m.room.name` state (`LEAK`) already persisted in the SQLite state store, and only afterwards `SdkMatrix::sync_once_with_plan` returns `Privacy(RoomContent)` and writes the privacy poison marker.

Verified guarantee: matrix-sdk 0.21.0 completes state-store persistence before application to-device callbacks, so the post-sync privacy guard runs after automatic SDK persistence and cannot prevent hostile room content/metadata from reaching SDK SQLite. Remaining limitation: this is local harness evidence, not live Matrix verification; live server/store inspection and the restart timeline remain pending; the guard still poisons the session and stops further sync and live operations, and strict isolation requires a dedicated Matrix account without rooms.

Validation on `hal` with `CARGO_TARGET_DIR=/home/agent/mxcat-hal-priv1-target` and detached `setsid -w` runs: `cargo test -p mxcat-matrix --features sdk --locked` passed 52 tests with 4 ignored (46 unit tests including both new tests in 26.49 s, 4 adapter contract, 1 device identity, 1 enabled live-gated smoke returning early); `cargo clippy -p mxcat-matrix --all-targets --features sdk --locked -- -D warnings` passed in 49.53 s; `cargo fmt --all -- --check` passed in 1.26 s; and `RUSTDOCFLAGS="-D warnings" cargo doc --workspace --no-deps --locked` passed in 58.83 s.

### Performance and memory observations

- Local loopback baseline measurements recorded for the T27 base (production source at the T27 base, harness integrated into final main `e3a5025`; not rerun in I24) are recorded in [Performance](performance.md): fixed-workload 100-cycle setup/teardown and 5 x 64 MiB transfers on `hal` and `fwk394` with setup/discovery and first-byte p50/p95, throughput, process RSS/CPU/FD high-water, noise notes, and raw artifact hashes outside git. The harness uses the test-only in-memory Matrix-signaling/RTC backends in one process; it does not include STUN, TURN, real WebRTC/DTLS/SCTP, Matrix HTTP/Olm signaling, WAN latency, or browser traffic.
- The live two-host run verified byte-exact 64 MiB and concurrent 8 MiB downloads over a TURN-relayed session, but one-hour soak, two-host percentile/throughput/resource measurements, and OpenCode/browser measurements remain pending external work. Design section 6/8 asks for those measurements on selected paths; publish only measurements actually taken.
- The earlier T11 64 MiB loopback relay measurement (`t13_relay_64mib_byte_exact_with_half_close`) reported about 4 s wall time and 3.5-4.6 MiB max RSS on both hosts. That figure is historical debug-test-binary evidence and does not include STUN, TURN, Matrix signaling, WAN latency, or browser traffic.

## Release-binary and smoke verification summary

Both hosts built the same I24 release binary SHA-256 `2c0206e64c0db1a6aca864ff549e75df77fea04c84ae0f9513921025a43ab999` (96,828,920 bytes) and passed the I24 release smoke (`FAILURES=0`, 24 PASS lines):

- `--version` prints `mxcat 0.1.0`; `--help` lists the command set including `verify`/`doctor`; `login --help` includes `--strict-isolation`; `doctor --help` includes `--network`; `verify --help` shows `--device`/`-d`; `listen`/`connect --help` include network-policy flags; `completions --shell bash|zsh|fish` writes non-empty distinct scripts (39,522; 34,490; 39,094 bytes on both hosts) and the generated man page is 2,661 bytes, all without creating a daemon runtime directory.
- Old two-positional `listen foo 4096` and `connect foo 8080` exit 2 with the retired two-positional diagnostic; invalid input creates no runtime daemon directory; doctor/status JSON schema shapes, `login --strict-isolation` warning/refusal exit 10, external STUN disclosure refusal exit 2, and host-only `LOGIN_REQUIRED` exit 3 were checked; no daemon or socket remains after smoke cleanup.
- Expected external prerequisites still absent for the remaining gates: no OpenCode installation, no controlled TURN/STUN lab or packet capture fixture, no Podman/DNS network fixture, no third machine or network namespace, no real OS suspend or separate local UID process, no real browser automation, and no Android runtime/APK. Later live matrix.org runs recorded fresh-profile device-code login, device display naming, Element SAS verification (Chrome; Android Element X caveat), live `request-access`/approver delivery, relay/file/SSH transfers, and STUN-only/NAT proof; live deny/multi-device race, live OAuth refresh/revocation, live TURN expiry/refresh, relay-only, live systemd user-manager behavior, and privacy room-marker checks were not performed; a live final-binary smoke is blocked by a locked local profile and deferred by the user. The annotated unsigned `v0.1.0` tag exists, local release artifacts were staged/checksum-verified, and GitHub release asset upload is blocked (no published release).

## Traceability matrix

Status meanings: `PASS` means automated local/loopback/mock evidence covers the listed observation in final validation and, where explicitly noted, live evidence was also recorded; `PARTIAL` means local evidence exists and some live or environment piece was exercised, but a required observation or external gate remains; `PENDING-EXTERNAL` means the required setup is unavailable here and needs a live or external lab. Unless a row says otherwise, live evidence in this matrix was collected on the earlier T12f/T13d live-test stack and the later live matrix.org campaign on fresh profiles (device display naming, fresh-device onboarding and Element SAS verification with Chrome/Android caveats, live request-access/approver delivery, relay/file/SSH transfers, and STUN-only/NAT proof); a live final-binary smoke was blocked by a locked local profile and deferred by the user. Live-verified items and their scope notes are called out explicitly; pending external gates are not marked passed.

| ID | Status | Evidence and remaining gate |
|---|---|---|
| T01 | PASS | `crates/mxcat-cli/tests/args_contract.rs` (`listener_permutations_normalize_identically`, `connect_permutations_normalize_identically`, `design_workflow_examples_parse`, `invalid_ports_and_durations_are_rejected`, `malformed_uris_and_identifiers_are_rejected`, `conflicting_and_duplicate_singletons_are_rejected`, `name_selectors_and_service_names_are_validated`), `crates/mxcat-cli/tests/cli_binary.rs::invalid_input_and_old_two_positional_exit_2`; final smoke exit-2 checks. |
| T02 | PASS | `crates/mxcat-runtime/tests/daemon_runtime.rs::t02_concurrent_clients_start_one_daemon_and_run_independent_jobs`; final smoke auto-start/no-runtime-dir checks; T12b `crates/mxcat-runtime/tests/login_session.rs::device_code_login_persists_encrypted_session_and_unlock_restores` (direct listen/connect/discover on a locked profile return synchronous `STORE_LOCKED` exit 3 and succeed after unlock); T28/T29/T30 credential-generation, guarded logout/discard, restore, and live-unlock/refresh serialization barrier tests. |
| T03 | PARTIAL | Mock/loopback: `crates/mxcat-runtime/tests/login_session.rs`, `crates/mxcat-runtime/src/engine/login.rs` auth-metadata tests, `crates/mxcat-cli/tests/login_cli.rs`; `feat/device-display-name` c10d44b validates default `mxcat on <hostname>` (profile omitted) and CLI>env>config>default precedence/validation plus help/man/completion updates; T12b poison-marker tests (`crates/mxcat-matrix/src/sdk.rs::poisoned_store_persists_and_blocks_reconnect_and_restore_until_fresh_store`, `crates/mxcat-runtime/src/engine/backend.rs::poisoned_store_blocks_login_and_restore_after_restart_until_fresh_store`). Live: fresh-profile device-code OAuth login through the mxcat CLI succeeded on matrix.org and showed the default device display name; restarted encrypted profile unlock/passphrase restore was exercised during the live profile runs (partial/live). Local: `crates/mxcat-matrix/src/refresh.rs` deterministic deadline/backoff/decision tests and `crates/mxcat-runtime/tests/auth_refresh.rs` mock-clock scheduler tests cover pre-expiry and past-deadline refresh, single-owner no-overlap, persistence/no plaintext tokens, transient retention with bounded retry, missing-refresh-token and terminal revocation fail-closed behavior, doctor auth state, and scheduler shutdown/no leak; T28/T29/T30 add credential-mutation lock, session-generation, restore/refresh-persistence, and barrier tests; I24 runtime all-features 206 passed/0 failed/1 ignored (performance test). Pending: live OAuth token refresh and terminal revocation propagation; `live_device_code_login_refresh_restart_pending` remains ignored. |
| T04 | PARTIAL | Local: `crates/mxcat-core/tests/machine_discovery.rs::t04_*`, `crates/mxcat-matrix/src/identity.rs::trust_requires_verified_key_and_key_change_resets_approval`, `crates/mxcat-matrix/src/signaling.rs::rejects_cleartext_wrong_recipient_untrusted_malformed_and_replays`, runtime `revoke_tears_down_active_session_and_persists_revocation`, `trust_change_revokes_active_session_and_approval`, T12b `trust_change_persists_and_stale_approval_is_not_reapplied_after_restart`, `state.rs::trust_change_removes_approvals_derived_grants_and_pending_records`, and device-update fail-closed tests. Live: fresh mxcat devices on one matrix.org account (listener, admin, requester, and subsequent new/named profiles) were verified via Element SAS with one outgoing `mxcat verify --device` at a time against the verified Element session; the Chrome Element session worked, Android Element X accepted but stalled before SAS symbols (compatibility caveat), one `TRUST_REQUIRED` refresh retry succeeded, own-profile self-view differed from peer/cross-signing verification as documented, and mutual `mxcat trust --device` plus verified/approved devices were observed. Live revocation propagation remains pending. `live_verification_and_enrollment_pending` remains ignored. |
| T05 | PARTIAL | Local: `crates/mxcat-core/tests/machine_registry.rs::parallel_services_are_independent`, `crates/mxcat-core/tests/machine_discovery.rs::list_discovery_and_query_hooks_do_not_create_sessions`, matrix `required_filter_is_exact_and_validated`, `public_filter_and_privacy_guard_contract`, `public_signaling_explicit_recipient_failure_and_rejection_contract`, `public_event_namespace_contract`, runtime discovery and T12b sync-summary/device-update tests. Live: explicit two-host discovery/signaling basics worked through `listen foo` on `hal` and `connect foo` on `fwk394` over relayed Matrix signaling. Pending: captured live Matrix request/config and filtered-sync HTTP shape inspection; `live_encrypted_signaling_filtered_sync_pending` remains ignored. |
| T06 | PASS | `crates/mxcat-core/tests/machine_discovery.rs::t06_two_owners_are_ambiguous_then_explicit_device_selection_resolves`; `crates/mxcat-cli/tests/cli_binary.rs::mock_daemon_commands_json_human_and_exit_mapping` (`dup` ambiguity and device selection guidance). |
| T07 | PASS | `crates/mxcat-core/tests/machine_discovery.rs::t07_listener_restart_replays_stale_grants_and_delayed_events_are_ignored`; `crates/mxcat-runtime/tests/daemon_runtime.rs::daemon_replaces_stale_socket_on_start`; `crates/mxcat-runtime/tests/store_safety.rs::stale_socket_is_replaced_privately_and_non_sockets_are_preserved`. |
| T08 | PASS | `crates/mxcat-core/tests/machine_admission.rs::t08_exclusive_idempotent_busy_failure_and_release_once`, `t08_handshake_deadline_is_thirty_seconds_and_frees_slot`. |
| T09 | PASS | `crates/mxcat-core/tests/machine_lease.rs::t09_lease_timings_and_stale_duplicate_cross_session_pongs_ignored`, `crates/mxcat-core/tests/core_auth_lease.rs::lease_timings_59_60_119_120_and_closed_is_terminal`, `lease_stale_duplicate_expired_and_cross_session_pongs`, runtime `heartbeat_lease_deadline_releases_frozen_session`. |
| T10 | PASS | `crates/mxcat-core/tests/machine_lease.rs::t10_valid_response_recovers_suspect_and_terminal_failure_releases_immediately`. |
| T11 | PASS | `crates/mxcat-core/tests/machine_discovery.rs::t11_waiter_replaces_killed_client_and_recovered_old_machine_cannot_preempt`; runtime `listener_survives_disconnect_and_connect_cancels`. |
| T12 | PASS | `crates/mxcat-core/tests/machine_admission.rs::t12_multi_clients_isolation_capacity_and_speakers`; runtime `multi_mode_two_connectors_no_cross_delivery_and_disconnect_isolation`; `crates/mxcat-core/tests/machine_discovery.rs::multi_and_exclusive_capacity_behavior_stays_intact`. |
| T13 | PASS | Live plus loopback: live relay transfers of 0B, 1B, 1KiB, 64KiB, 1MiB, two concurrent 8MiB, and 64MiB all matched exact byte sizes and SHA-256 hashes (timings 0.187s/0.186s/0.186s/0.434s/1.206s/8.211s+8.191s/64.326s; concurrent pair wall 8.5866s with `streams=2`), and SSH/`scp -O` over the tunnel matched a 4096-byte upload hash. Loopback: `crates/mxcat-protocol/tests/codec.rs::t13_t19_frame_data_1_16k_boundaries_embedded_zeros`; `crates/mxcat-tcp/tests/forward_tcp.rs::relay_is_byte_exact_for_1b_16k_16k_plus_1_and_zeros`, `relay_8mib_matches_hash`, `t13_relay_64mib_byte_exact_with_half_close`, `half_close_keeps_reverse_direction_open_for_delayed_response`; T13d 16 KiB/16383 payload boundary tests; runtime `engine_loopback_e2e_byte_exact_half_close_and_status`, `half_close_reply_after_multiple_heartbeats_keeps_lease_active`. |
| T14 | PASS | `crates/mxcat-tcp/tests/session_limits.rs` (`listener_admits_32_streams_and_refuses_33rd_with_limit_code_3`, `connector_enforces_32_open_streams_and_recovers_after_close`, `blocked_receiver_is_bounded_and_other_streams_progress`, `rapid_close_reopen_uses_unique_ids_and_leaves_no_tasks`); runtime `load_32_streams_blocked_receiver_keeps_control_responsive_and_cleans_up`; re-passed in the final I24 64-test tcp and 206-test runtime (1 ignored performance test) runs. Work task T14 approval persistence/NO_ICE_PATH fixes are covered under A03/A04/T15/T18. |
| T15 | PASS | `crates/mxcat-tcp/tests/session_errors.rs` (`t15_target_down_refused_then_late_restart_next_stream_works`, `t15_connector_closes_local_socket_on_open_err_and_recovers`, `t15_full_backlog_maps_to_open_err_timeout_code_2`, `t15_local_port_in_use_maps_address_in_use`); `crates/mxcat-tcp/tests/dial.rs::pending_admission_cannot_dial_and_opens_nothing`; T12b `engine_loopback.rs::rtc_path_property_loss_fails_connector_with_no_ice_path`; T14 pre-connect RTC/control and allocation-time relay-only/TURN `NO_ICE_PATH` mapping tests; T15 work-task listener early-candidate ordering and handshake-timeout `NEGOTIATION_FAILED` mapping tests. |
| T16 | PARTIAL | `crates/mxcat-rtc/tests/network_policy.rs` (`default_policy_uses_cloudflare_stun_only`, `replacement_stun_list_never_appends_public_default`, `disabled_or_empty_stun_is_host_candidates_only`, `family_filter_rejects_incompatible_literals_and_remote_addresses`, `turn_modes_and_relay_only_rules`, `disclosure_lists_configured_hosts_and_metadata_exposure`, `local_candidate_event_exposes_observed_ip_port_and_protocol`), `crates/mxcat-rtc/tests/webrtc_loopback.rs::rtc_gathering_refuses_unconfirmed_stun_turn_before_provider_or_gather`, `crates/mxcat-cli/tests/args_contract.rs::ice_policy_defaults_and_overrides`, core `model_ice_policy_stun_selection_and_validation`; runtime `network_disclosure.rs` (`daemon_requires_disclosure_before_starting_stun_turn_jobs`, `disclosure_wire_and_old_frames_stay_compatible`), `engine_loopback.rs::status_reports_observed_local_candidates_with_ip_and_port`, CLI `config_output.rs::network_disclosure_rendering_and_status_observed_candidates`, `cli_binary.rs::stun_turn_disclosure_consent_gate_is_fail_closed_and_deterministic`; T12b `stats_classification.rs::relay_only_requires_verified_relayed_selected_pair`, `webrtc_loopback.rs::relay_only_unverified_path_stats_fail_closed`, runtime `rtc_path_property_loss_fails_connector_with_no_ice_path`; live STUN-only direct negotiation gathered host+srflx candidates but timed out, and an independent STUN/NAT probe received 0 packets both ways with ICMP port unreachable; live relay used matrix.org TURN with direct UDP blocked. Pending: live interactive disclosure confirmation, resolver-call/UDP-destination packet capture, a controlled STUN/TURN lab, and public STUN direct traversal. |
| T17 | PARTIAL | Local policy/refresh: `crates/mxcat-rtc/tests/network_policy.rs` (`matrix_turn_success_adds_authenticated_relay_without_stun_downgrade`, `relay_only_suppresses_stun_and_fails_closed`, `local_stun_policy_is_preserved_when_matrix_turn_refresh_fails`), `webrtc_loopback.rs::ordinary_matrix_turn_warning_continues_but_relay_only_fails_closed`, `stats_classification.rs::relay_only_requires_verified_relayed_selected_pair`, `crates/mxcat-matrix/src/turn.rs` lease tests, `crates/mxcat-runtime/tests/turn_refresh.rs`. Live basics: `--turn matrix` on both peers selected `path=relay` through matrix.org TURN while direct UDP between container public endpoints was blocked; DTLS fingerprint verified, HELLO/READY accepted, byte-exact 0B/1B/1KiB/64KiB/1MiB/8MiB x2 concurrent/64MiB transfers matched, and SSH/`scp -O` succeeded over the tunnel. matrix.org TURN was used because the profiles were logged into matrix.org; matrix.helmholtz.cloud was untested with no account there, and TURN sees metadata not DTLS payload. Pending: live TURN credential expiry/refresh, live `--relay-only`, a disposable controlled TURN/STUN lab, and matrix.helmholtz.cloud compatibility; `live_turn_server_endpoint_pending` remains ignored. |
| T18 | PARTIAL | Local: core/runtime sync failure, restore, privacy, terminal tests; T12b device-update fail-closed and persisted poison tests; T14 serialized approval/audit persistence gate and durable poison marker on save failure (concurrent trust race and save-failure tests); T15 trust-epoch revalidation and durable poison marker on backend approval sync failure. Pending: live Matrix outage and revocation propagation. |
| T19 | PASS | `crates/mxcat-protocol/tests/messages.rs`, `codec.rs`, `fixtures.rs`, `limits.rs`, `sdp.rs` `t19_*` tests; `crates/mxcat-core/tests/machine_admission.rs::t19_stream_limits_credit_validation_and_stale_events`; `crates/mxcat-tcp/tests/forward_tcp.rs::malformed_and_credit_violating_frames_are_rejected_without_panic`; live signaling capture pending under T05. |
| T20 | PASS | `crates/mxcat-matrix/tests/device_identity.rs::reinstall_same_display_name_needs_new_approval_and_key_change_resets_approval`; `crates/mxcat-matrix/src/identity.rs::trust_requires_verified_key_and_key_change_resets_approval`. |
| T21 | PARTIAL | Runtime `http_fixture_loads_assets_and_streams_over_loopback_session`, `websocket_echo_tabs_remain_independent_over_loopback_session` in `crates/mxcat-runtime/tests/engine_loopback.rs` with `tests/engine_common/http_ws.rs`; exercises assets, gated chunked streaming, RFC 6455 WebSocket echo and socket independence with a socket client, not a real browser. |
| T22 | PENDING-EXTERNAL | Offline CLI/README workflow, live two-host relay basics, loopback engine tests, and the local loopback performance baseline in [Performance](performance.md) exist; OpenCode is not installed and no own test machine or disposable project is available here. Run the design section 6 manual smoke with OpenCode on two approved machines and record versions, port behavior, two-host and one-hour performance. |
| T23 | PARTIAL | `crates/mxcat-core/tests/machine_lease.rs::t23_overdue_lease_closes_before_io_and_never_auto_reconnects`, `has_overdue_timers_reports_lease_and_attempt_deadlines_after_jump`; `crates/mxcat-runtime/src/clock.rs` unit tests (`manual_clock_deadline_expires_after_suspend_jump`, `deadline_conversion_rounds_nonzero_submillisecond_durations`, `system_clock_is_non_decreasing_and_matches_boottime_on_linux`, `sleep_until_monotonic_observes_external_clock_jump`, `system_clock_source_is_latched_and_never_switches_origin`); `crates/mxcat-tcp/tests/session_forward.rs::connector_expiry_guard_blocks_stale_accept_before_invalidation`, `expiry_guards_block_existing_stream_forwarding`; `crates/mxcat-runtime/tests/engine_loopback.rs::suspend_clock_jump_expires_lease_before_new_admission_and_blocks_stale_io`; `crates/mxcat-runtime/tests/daemon_runtime.rs::shutdown_cleanup_has_no_leaked_tasks_or_socket`; `crates/mxcat-cli/tests/cli_binary.rs::foreground_daemon_ping_status_doctor_and_graceful_shutdown`, `mock_foreground_listen_connect_sigint_and_status_stop`; real OS suspend/resume and queued-client interrupt pending. |
| T24 | PARTIAL | `crates/mxcat-runtime/tests/ipc_contract.rs::peer_uid_accept_and_reject_via_injected_credentials` (real `SO_PEERCRED` same-UID accept and injected foreign-UID drop), `crates/mxcat-runtime/tests/logging_redaction.rs` redaction tests, `crates/mxcat-runtime/tests/store_safety.rs` permissions tests, final smoke socket mode 0600; an actual separate local UID process was not run. |
| T25/T26 | PASS | Runtime `store_safety.rs::credential_revocation_marker_fails_closed_and_clears_on_delete_or_login`, `stale_credential_revocation_marker_recovers_only_when_credentials_file_is_absent`, and `login_session.rs::credential_delete_failure_is_fail_closed_for_refresh_logout_and_restart`, `stale_revocation_marker_without_credentials_allows_fresh_login_and_clears_marker`, `revocation_marker_with_existing_credentials_still_fails_closed_on_restart`, `transient_delete_failure_retry_logout_clears_marker`, `credential_marker_persistence_failure_still_poisons_fail_closed`; hal validation at `45e217a` recorded under credential revocation marker recovery. |
| A01 | PARTIAL | Live: fresh-profile device-code OAuth login through the mxcat CLI on matrix.org, default device display naming (`mxcat on <hostname>`), Element SAS verification with one outgoing `mxcat verify --device` at a time against the verified Element session (Chrome Element worked; Android Element X accepted but stalled without SAS symbols), `TRUST_REQUIRED` refresh retry, own-profile self-view versus peer/cross-signing verified state, mutual `mxcat trust --device`, fresh-device onboarding/request-access approval, and profile restart/passphrase unlock were exercised live. Design section 6 A01 also requires recording server and client compatibility; exact matrix.org homeserver and Element versions were not recorded (see [Authentication](authentication.md#element-compatibility)), so the live path is verified while the server/client-version record remains pending. Local: mocked `crates/mxcat-runtime/tests/login_session.rs`, `crates/mxcat-cli/tests/login_cli.rs`, `crates/mxcat-runtime/tests/verify_flow.rs`; I24 Rust 1.96 and workspace tests pass. Pending: server/client compatibility record, browser PKCE live, live token refresh/revocation, Element X SAS, and closed live-gated stubs. |
| A02 | PARTIAL | `crates/mxcat-runtime/tests/login_session.rs::device_code_denial_expiry_cancel_and_mismatch_leave_no_session`, `browser_pkce_mismatch_expiry_and_unsupported_fail_closed`; matrix identity/auth tests and core revocation tests; live mismatched SAS, stale QR, browser PKCE callback, and revoked-device live flow pending. |
| A03 | PARTIAL | Local: `crates/mxcat-runtime/tests/enrollment_flow.rs::remote_approver_flow_over_encrypted_enrollment_events`, `approver_removal_cancels_pending_and_revokes_derived_grants`, `trust_change_cancels_pending_and_revokes_derived_grants`; `crates/mxcat-runtime/tests/engine_commands.rs::delegated_enrollment_request_approve_deny`; `crates/mxcat-matrix/src/adapter.rs::request_approve_confirmation_phrase_and_single_use`; T12b trust-change/poison tests; T14 serialized persistence gate and poison-on-save-failure tests; T15 trust-epoch revalidation and backend-sync poison tests. Live: mutual local `mxcat trust` verified; live matrix.org `request-access` from a verified requester trusted by the listener to a configured admin approver succeeded, with listener persistence and audit `requested`/`approved`/`confirmed` and live delivery in ~8.3 s; a fourth new device completed the flow in ~20.8 s; the listener did not need to pre-approve the requester and the requester trusted the listener locally. SEC-FIX fixes the earlier CLI printed request-ID mismatch. Pending: live deny/multi-device race, SDK recipient-failure behavior, and live-gated stubs; `live_verification_and_enrollment_pending` remains ignored. |
| A04 | PARTIAL | Local: `crates/mxcat-matrix/src/adapter.rs::replay_swap_approver_removal_and_revoke_race_are_rejected`; `crates/mxcat-runtime/tests/enrollment_flow.rs::deny_approve_race_and_replay_are_single_use`, `swapped_requester_key_invalidates_pending_request`, `trust_change_cancels_pending_and_revokes_derived_grants`; T14 concurrent trust race and save-failure poison tests; T15 trust-epoch ordering test; `crates/mxcat-matrix/src/signaling.rs` replay/recipient tests. Live: delegated request/approve/confirm/audit flow succeeded between real matrix.org devices (~8.3 s and ~20.8 s), with listener persistence and pending requests cleared; SEC-FIX fixes the earlier CLI printed request-ID mismatch. Pending: live multi-device race, live deny/replay, and SDK recipient-failure behavior. |
| A05 | PASS | `crates/mxcat-runtime/tests/enrollment_flow.rs::room_protocol_spoof_label_and_unauthorized_decision_do_not_grant`; `crates/mxcat-matrix/src/signaling.rs::enrollment_family_is_separate_and_verified_unapproved_device_can_request` and `rejects_cleartext_wrong_recipient_untrusted_malformed_and_replays`; room events cannot become enrollment messages. |
| A06 | PENDING-EXTERNAL | Local privacy evidence: `crates/mxcat-matrix/src/privacy.rs`, `src/sdk.rs::sdk_privacy_filter_excludes_rooms_presence_and_account_data`, `src/sdk.rs::sdk_store_persistence_completes_before_callbacks`, `src/sdk.rs::sdk_persists_hostile_room_before_callbacks_and_guard_poisons_after`, `public_filter_and_privacy_guard_contract`, `crates/mxcat-runtime/tests/sync_loop.rs::privacy_poison_stops_loop_and_never_exposes_room_content`; T12b persisted-marker evidence. The local SDK harness verifies state-store persistence completes before to-device callbacks and hostile room content/metadata is persisted before the post-sync guard poisons the session. Pending: live disposable-account room-marker traffic/store inspection, gated by `live_encrypted_signaling_filtered_sync_pending` (ignored). |
| A07 | PARTIAL | Local: `crates/mxcat-matrix/src/privacy.rs` (`required_filter_is_exact_and_validated`, `sync_settings_plan_requires_filtered_non_full_state`, `guard_fails_closed_and_never_echoes_room_or_account_content`), `sdk.rs::sdk_privacy_filter_excludes_rooms_presence_and_account_data`, `sdk.rs::sdk_store_persistence_completes_before_callbacks`, `sdk.rs::sdk_persists_hostile_room_before_callbacks_and_guard_poisons_after`, `poisoned_store_persists_and_blocks_reconnect_and_restore_until_fresh_store`, `crates/mxcat-runtime/tests/sync_loop.rs::privacy_poison_stops_loop_and_never_exposes_room_content`, device-update fail-closed tests, `store_safety.rs::missing_key_provider_fails_closed_without_plaintext_fallback`; documentation states filtering is client-side, not server-enforced and records the verified SDK persistence-before-callback limitation. Pending: live room-marker/store inspection and live homeserver filter enforcement. |
| A08 | PARTIAL | Room-empty filter, core discovery/admission tests, and loopback engine tests run without room creation; live disposable-account zero-membership/room-marker observation was not possible with the live test account. Pending live privacy room-marker check. |
| R01 | PASS | Final I24 metadata gates (513 packages, max `rust_version` 1.96, exact `matrix-sdk` features, zero `automatic-room-key-forwarding` nodes), `docs/dependencies.md`, `cargo deny check` root+fuzz, `reuse lint` (260/260 files, MPL-2.0), `scripts/check-docs.sh` (17 Markdown, 24 metadata), gitleaks 8.30.1 exact CI command 0 leaks (S1 fixture fix), Rust 1.96.0 check/test 528/0/5 and all-features 529/0/5, and `.github/workflows/ci.yml` (`android-arm64` NDK r27c probe recorded in `docs/dependencies.md#android-probe`). Android compile probe not rerun in I24 final validation. |
| R02 | PASS | `crates/mxcat-matrix/src/signaling.rs::sends_only_explicit_approved_recipient_and_handles_failed_recipient`, `enrollment_send_is_explicit_and_tracks_failed_recipients_without_retry`, `dedup_cache_is_bounded_retains_two_minutes_and_includes_peer_key`; `crates/mxcat-matrix/tests/adapter_contract.rs::public_signaling_explicit_recipient_failure_and_rejection_contract`; runtime enrollment replay tests. |
| R03 | PARTIAL | Local: `crates/mxcat-rtc/tests/webrtc_loopback.rs::signaling_fingerprint_mismatch_rejected_before_remote_description`, `negative_dtls_fingerprint_fails_handshake_before_any_stream`; T12b relay-only fail-closed statistics tests. Live: DTLS fingerprint verified on the TURN-relayed two-host path with `path=relay` for file transfers and SSH; TURN relay sees metadata not encrypted payload. Pending: negative DTLS live relay fixture and controlled lab. |
| R04 | PASS | `crates/mxcat-rtc/tests/webrtc_loopback.rs::blocked_writer_close_and_peer_loss_wake_and_release_reservations`, `slow_consumer_is_bounded_and_receives_every_frame_once_in_order`, `cancellation_wakes_control_and_stream_waiters`; `crates/mxcat-tcp/tests/forward_tcp.rs::sending_respects_window_until_window_update`, `cancellation_wakes_blocked_forwarder_on_full_transport`; stream-state queue-budget tests; T12b `engine_loopback.rs::rtc_path_property_loss_fails_connector_with_no_ice_path`. |
| R05 | PASS | `crates/mxcat-tcp/tests/forward_tcp.rs::half_close_keeps_reverse_direction_open_for_delayed_response`; runtime `half_close_reply_after_multiple_heartbeats_keeps_lease_active`; `crates/mxcat-tcp/tests/stream_state.rs::half_close_queues_fin_after_data_and_keeps_reverse_active`. |
| R06 | PARTIAL | Live two-host relay basics: two verified/trusted mxcat devices talked through matrix.org TURN with `path=relay` while direct UDP between container public endpoints was blocked, using standard Matrix signaling/TURN without a project-specific signaling service; 0B–64 MiB/concurrent transfers and SSH/`scp -O` verified. STUN-only direct negotiation gathered host+srflx but timed out, and an independent STUN/NAT probe received 0 packets both ways with ICMP port unreachable, confirming Docker/NAT isolation requires TURN here. matrix.org TURN was used because the profiles were logged into matrix.org; matrix.helmholtz.cloud was untested/no account; TURN sees metadata not encrypted payload. Local supporting evidence: `crates/mxcat-rtc/tests/network_policy.rs`, runtime `engine_loopback.rs`, RTC/TCP tests. Pending: controlled STUN/TURN lab, general direct-path NAT traversal, and third-machine lab. |
| C01 | PASS | `crates/mxcat-cli/tests/args_contract.rs` (`listener_permutations_normalize_identically`, `connect_permutations_normalize_identically`, `global_options_work_before_and_after_the_action`, `no_long_option_abbreviation_and_equals_values`, `clap_model_and_normalize_are_usable_separately`); `crates/mxcat-cli/tests/config_output.rs::completions_man_and_help_are_offline`, `cli_permutations_and_multi_job_resolution_are_independent`; final help/completions smoke. |
| C02 | PASS | `crates/mxcat-cli/tests/args_contract.rs` invalid/conflict/name tests; `crates/mxcat-cli/tests/cli_binary.rs::invalid_input_and_old_two_positional_exit_2`, `ambiguous_stop_exits_5_with_ids_and_recovery`; `crates/mxcat-runtime/tests/daemon_runtime.rs::stop_selector_ambiguity_hook_and_exact_semantics`. |
| C03 | PASS | `crates/mxcat-cli/tests/config_output.rs` precedence/profile/permutation/secrets tests; `crates/mxcat-runtime/tests/daemon_runtime.rs::profile_isolation_and_invalid_profile_names`, `t02_concurrent_clients_start_one_daemon_and_run_independent_jobs`; `crates/mxcat-runtime/tests/logging_redaction.rs`; final smoke profile/no-runtime-dir checks. |
| C04 | PASS | `crates/mxcat-rtc/tests/network_policy.rs` family/relay/transport rules; `crates/mxcat-rtc/tests/webrtc_loopback.rs::family_filter_drops_remote_candidate_of_wrong_family`, `ordinary_matrix_turn_warning_continues_but_relay_only_fails_closed`, `relay_only_unverified_path_stats_fail_closed`; `stats_classification.rs::relay_only_requires_verified_relayed_selected_pair`; `crates/mxcat-runtime/tests/turn_refresh.rs` including T14 pre-connect `NO_ICE_PATH` mapping; `crates/mxcat-tcp/tests/endpoint_policy.rs` and session tests keep TCP endpoints unchanged. Live relay used `--turn matrix` successfully; live expiry/relay-only pending under T17. |
| C05 | PASS | `crates/mxcat-core/tests/machine_admission.rs::c05_pending_authorizer_premature_stream_cancel_late_and_stale`; `crates/mxcat-protocol/tests/messages.rs::c05_protocol_ice_batch_tracks_pair_generation_and_candidate_cap`, `c05_protocol_cancel_close_and_role_boundaries`; `crates/mxcat-tcp/tests/dial.rs::pending_admission_cannot_dial_and_opens_nothing`, `invalidated_stale_and_mismatched_authorization_fail_without_connecting`; T12b/T14 `engine_loopback.rs::rtc_path_property_loss_fails_connector_with_no_ice_path` and pre-connect `NO_ICE_PATH` mapping show path-property failure ends the connector instead of continuing a stream. |
| C06 | PASS | `crates/mxcat-core/tests/machine_admission.rs::c06_device_only_success_unknown_method_future_daemon_and_no_totp`; `crates/mxcat-protocol/tests/messages.rs::c06_grant_accepts_device_v1_and_totp_v1_and_rejects_unknown_methods`; `crates/mxcat-core/tests/totp_authorization.rs`; `crates/mxcat-protocol/tests/auth.rs`; `crates/mxcat-totp` tests (45 tests + doctest); `crates/mxcat-runtime/tests/engine_commands.rs::totp_policy_and_reserved_control_fail_closed`; `ipc_contract.rs::version_feature_and_missing_feature_fail_closed`; `login_cli.rs::login_cli_unsupported_diagnostic_exits_without_tokens`; T12b locked-store/poison tests and T14 persistence-poison fail-closed tests.; T28/T29/T30 credential failure fail-closed and restore/refresh serialization tests. |
| E01 | PASS | `crates/mxcat-tcp/tests/endpoint_policy.rs::e01_role_and_selector_canonicalization`; CLI endpoint selector tests in `crates/mxcat-cli/tests/args_contract.rs`. |
| E02 | PASS | `crates/mxcat-tcp/tests/endpoint_policy.rs::e02_target_parsing_canonicalization_and_address_policy`; `crates/mxcat-cli/tests/args_contract.rs::endpoint_syntax_and_address_policy`, `invalid_ports_and_durations_are_rejected`; `hal` passes IPv6 parsing; `fwk394` IPv6 bind caveat is only `e15`. |
| E03 | PENDING-EXTERNAL | Podman is not installed in the containers. Local partial evidence is limited to CLI parse examples (`design_workflow_examples_parse`) and mock DNS pinning in `crates/mxcat-tcp/tests/endpoint_policy.rs::e07_dns_resolution_pinning_and_generation_restart`; run a DNS-enabled Podman network fixture and a published host-loopback fallback. |
| E04 | PENDING-EXTERNAL | No third machine/network namespace. Local partial evidence: `engine_loopback_e2e_byte_exact_half_close_and_status`, `t19_reserve_never_carries_destination_host_or_port`, `reserve_with_host`/`reserve_with_port` invalid fixtures, and `listener_rejects_invalid_open_credit_and_non_open_first_frame`; run a separate namespace/machine private LAN service. |
| E05 | PASS | `crates/mxcat-tcp/tests/endpoint_policy.rs::e05_source_policy_allow_from_and_lan_binding`; `crates/mxcat-tcp/tests/session_errors.rs::e05_source_denied_produces_no_stream_and_no_target_connection`, `listener_source_denied_refuses_without_target_connection`; `crates/mxcat-cli/tests/args_contract.rs::allow_from_policy_is_enforced`. |
| E06 | PARTIAL | `crates/mxcat-tcp/tests/endpoint_policy.rs::e06_interface_selection_and_address_removal` and `crates/mxcat-tcp/tests/session_forward.rs::bound_address_removal_stops_listener_and_streams` use mock interface lookup and loopback removal; real NIC address removal pending. |
| E07 | PARTIAL | `crates/mxcat-tcp/tests/endpoint_policy.rs::e07_dns_resolution_pinning_and_generation_restart` uses `MockResolver` to reject mixed/forbidden answers, pin generations, and re-resolve on restart; real DNS answer and container address change pending. |
| E08 | PASS | `crates/mxcat-tcp/tests/session_forward.rs::multiple_downstream_sockets_share_one_grant_e08`; core `multi_and_exclusive_capacity_behavior_stays_intact`, `t12_multi_clients_isolation_capacity_and_speakers`; runtime `multi_mode_two_connectors_no_cross_delivery_and_disconnect_isolation`. |
| D1 | PASS | Read-only discovery report findings addressed across final main: Rust 1.96 compatibility (CI-1), final documentation/stale-claim sync (DOC-1), fixed `de.hzdr.mxcat.v1` event namespace (REL-1), broad-scope warning/doctor/strict-isolation surface (SEC-1), pre-gathering network disclosure (NET-1), suspend-aware clock (T23-1), OAuth refresh scheduler (AUTH-1), approval prompt fields (ENR-1), Linux arm64/fuzz CI (CI-2/CI-3), PVR enabled/private route documented (SEC-2), local SDK persistence-order test (PRIV-1), loopback performance baseline (DOC-2), final CLI recheck (DOC-3), systemd examples (SYS-1), and packaging automation (REL-2). The annotated unsigned `v0.1.0` tag exists at main commit `43fda972bf0cb49a4664d08ba8f108854ddbedb6`; local release artifacts were staged/checksum-verified, GitHub release asset upload is blocked, and live external gates remain pending as listed below. |
| T27 | PASS | T27 added `docs/performance.md`, `scripts/bench-loopback.sh`, the ignored `performance_loopback` test, `docs/systemd.md`, and `examples/systemd/*`; I24 reran benchmark compile/list, script `--help`/`--dry-run`, and `systemd-analyze verify` rc=0 on both hosts, with `docs/cli.md` rechecked against final binary `2c0206e6...`. One-hour/two-host performance and live systemd user-manager checks remain `PENDING-EXTERNAL`. |
| T28 | PASS | Credential mutation/restore race serialization (credential operation lock, observed-generation deletion, restore revalidation, refresh-status reset) and deterministic tests are integrated; I24 runtime all-features 206 passed/0 failed/1 ignored on both hosts. |
| T29 | PASS | Per-install backend session generations, guarded logout/discard, serialized restore attempts, credential-lock waiter barriers, and concurrency/status tests are integrated; I24 runtime all-features 206 passed/0 failed/1 ignored on both hosts. |
| T30 | PASS | Refresh persistence serialization with speculative restore installation (`session_restore_lock` before `credential_lock`, no lock across SDK await) and barrier tests are integrated; I24 runtime all-features 206 passed/0 failed/1 ignored on both hosts; live OAuth refresh/revocation remains pending under T03. |
| T31 | PASS | Final pre-release doc sync at main `e3a502501b97b4d4ba779aaa34e4b638cb9e0688`/tree `bfcb5e7e1099684400ba04c22e33b14562576aea`: I24 counts and release binary SHA-256 `2c0206e6...` (96,828,920 bytes), live scope and pending list, A01 downgraded to PARTIAL pending server/client-version record, stale implemented-feature gaps removed, docs checks/reuse/diff/show validations. |

## Linux arm64 and protocol fuzzing CI validation

This section is historical branch validation; final I24 validation at main `e3a5025` is recorded above. Recorded on branch `mxcat/ci-arm64-fuzz` based on main
`2d62bb79b77b9588b47b18092150cfbfdbcfb285` in the local terok container
(x86_64, Rust 1.100.1 stable plus nightly `1.102.0-nightly (781473635 2026-12-17)`,
cargo-fuzz 0.13.2, reuse 6.3.0, cargo-deny 0.22.3). The earlier validation
report above remains the historical `5608c86` baseline.

- **Linux arm64 cross-build (CI-2):** installed `gcc-aarch64-linux-gnu` and
  `g++-aarch64-linux-gnu` 13.3.0, added the `aarch64-unknown-linux-gnu` target
  with `rustup target add`, exported `CC_aarch64_unknown_linux_gnu`,
  `CXX_aarch64_unknown_linux_gnu`, `AR_aarch64_unknown_linux_gnu`, and
  `CARGO_TARGET_AARCH64_UNKNOWN_LINUX_GNU_LINKER`, and ran
  `cargo check --workspace --all-features --locked --target aarch64-unknown-linux-gnu`
  with a separate target directory (`CARGO_TARGET_DIR=.../CI23/target-arm64`,
  `CARGO_BUILD_JOBS=16`). Result: exit 0 in 2m31s, with only the existing
  non-fatal `mxcat-tcp` unused `tracing` manifest warning. Compile-only: no
  arm64 link, execution, or hardware test was run. The GitHub Actions
  `linux-arm64` job repeats this command with pinned actions.
- **Protocol fuzzing (CI-3):** added the separate `fuzz/` workspace with
  `frame_decode`, `message_decode`, and `enrollment_decode` cargo-fuzz targets,
  committed seed corpus, and README. Local checks:
  `cargo metadata --manifest-path fuzz/Cargo.toml --locked --format-version 1`
  passed (33 locked packages in `fuzz/Cargo.lock`, main `Cargo.lock` unchanged);
  `cargo fmt --manifest-path fuzz/Cargo.toml -- --check` passed;
  `cargo +nightly fuzz build` built all targets; 5-second local smoke runs
  completed with no crash or artifact (`frame_decode` 1,890,168 runs,
  `message_decode` 58,832 runs, `enrollment_decode` 5,282 runs). The 60-second
  per-target CI smoke runs and the GitHub Actions job itself were not executed
  in this local environment; extended fuzzing campaigns remain pending.
- **Gates:** `cargo test -p mxcat-protocol --locked` passed (49 tests across
  seven test binaries/units), `cargo deny check` passed at the root and from
  `fuzz/`, `reuse lint` passed (245/245 files after adding the harness),
  `bash scripts/check-docs.sh` passed (14 Markdown, 17 metadata files),
  `git diff --check` was clean, and the workflow YAML parsed with `yq`.

## Pending tests and gates

1. **Live delegated enrollment, refresh/revocation, and privacy checks (T03, T04, T05, T18, A01, A02, A03, A04, A06, A07, A08).** Live matrix.org evidence now includes fresh-profile device-code login, default device display naming, Element SAS verification (Chrome Element worked; Android Element X stalled after request acceptance), `TRUST_REQUIRED` retry, mutual trust, and successful `request-access`/approver delivery (~8.3 s; fourth device ~20.8 s), plus relay/file/SSH transfers and STUN-only/NAT proof. A live final-binary smoke was blocked by a locked local profile and deferred by the user. Record the exact homeserver and Element versions to close the A01 server/client-version record. Still required with disposable accounts/devices: live deny, live multi-device race, and live-gated request/approver flows; live SDK recipient-failure behavior (the earlier CLI printed request-ID mismatch is fixed by SEC-FIX); Element X SAS compatibility; live OAuth refresh and terminal revocation propagation; live mismatched SAS/QR/revoked-device flows; captured filtered-sync request shape, server enforcement, device-directory refresh, and live room-marker/store inspection showing no room content; live TURN expiry/refresh and relay-only; live interactive STUN/TURN disclosure and live systemd user-manager behavior. The four `live_matrix.rs` tests remain empty ignored stubs; fill them with assertions and record homeserver/Element versions before relying on them.
2. **Controlled TURN/STUN lab and relay failure modes (T16, T17, R03, R06).** Basic TURN relay through matrix.org worked while direct UDP between container public endpoints was blocked; 0B–64 MiB/concurrent transfers and SSH/`scp -O` matched hashes. STUN-only direct negotiation failed (host+srflx gathered, handshake timeout), and an independent STUN/NAT probe received 0 packets both ways with ICMP port unreachable; Docker/NAT isolation requires TURN here, matrix.org TURN was used because profiles were logged into matrix.org, matrix.helmholtz.cloud was untested/no account, and TURN sees metadata not encrypted payload. Still required in a controlled lab: live interactive STUN/TURN disclosure confirmation on a controlling terminal with configured-host/packet-capture verification, TURN credential expiry and pre-expiry refresh live, refresh-failure warning fallback, live `--relay-only` fail-closed behavior, negative DTLS over relay, no-relay `NO_ICE_PATH`, packet capture of resolver calls and UDP destinations, general direct-path NAT traversal, and confirmation that no Matrix payload fallback or outside-policy endpoint is used.
3. **OpenCode two-machine smoke and external performance (T22 / DOC-2).** OpenCode is not installed here. On an owned test machine and a second approved device with a disposable project, run the design section 6 manual smoke: login, `mxcat listen`, `mxcat connect`, open the exact local URL, check session list, a harmless streamed prompt, concurrent tabs, browser socket independence, and graceful stop. Record OS, Matrix SDK versions, OpenCode version, port behavior, path, setup p50/p95, first-byte time, sustained throughput, memory high-water mark, CPU, file descriptors, 100 connect/disconnect cycles, and a one-hour idle run. The local loopback baseline is already recorded in [Performance](performance.md); the two-host path, real STUN/TURN/WebRTC, and one-hour soak remain pending.
4. **Podman, third-machine LAN, real NIC and DNS changes (E03, E04, E06, E07).** Run the listener daemon in a Podman container on a DNS-enabled network with a named TCP fixture (`mxcat listen` by container name) and check the connector needs no container DNS; also test the published host-loopback fallback. On a separate machine or network namespace, run the private LAN service and confirm byte/half-close behavior and target-host exclusion from offers. On hosts with real NICs, remove an address during forwarding, move a container to a new address, and restart the listener generation.
5. **Suspend, queued client interrupt, and foreign local UID (T23, T24).** Deterministic simulated suspend coverage passes with the `CLOCK_BOOTTIME` suspend-aware clock, overdue-before-dispatch check, and TCP accept/forward expiry guards that reject stale I/O before the next actor tick (T23 row). Still required: suspend/resume a real Linux listener or client across lease expiry and confirm the expired session is discarded before I/O with no delayed connect. Run a second local UID attempt against the profile socket (mode 0600, `SO_PEERCRED`) and inspect logs and file modes; current coverage uses `FixedPeerUid` injection plus same-UID `SO_PEERCRED`.
6. **Real browser fixture (T21).** Serve the local fixture through an authorized session and load it in a real browser, verifying static assets, progressive streaming updates, WebSocket echo, concurrent tabs, and independent socket teardown. The current loopback test uses a minimal RFC 6455 socket client and no browser.
7. **Android, Linux arm64, fuzzing, and MSRV gates.** Rust 1.96.0 exactly passed historical I24 checks/tests on `hal` (pre-PR #1/#2: `check --workspace` 65.938 s; `test --workspace` 152.280 s, 528 passed/0 failed/5 ignored; `check --all-features` 0.786 s; `test --all-features` 64.387 s, 529 passed/0 failed/5 ignored); I31 on the PR #2 tree additionally passed `cargo +1.96.0 check --workspace --all-features --locked`, and the CI `minimum-rust` job is configured. The Android arm64 compile probe command is `cargo check --workspace --all-features --locked --target aarch64-linux-android` with NDK r27c and the environment variables from `.github/workflows/ci.yml`; it passed locally during T2c but was not rerun in I24 or I31 (I31 ran filtered Android package metadata checks), and Android runtime/JNI/APK tests remain outside this repository. Live Android Element X accepted an SAS request but stalled after `start`/acceptance without presenting SAS symbols (Chrome Element worked); that compatibility caveat remains pending. The F02/F05/F11/F12/F14 manual/external 2FA matrix SKIPs remain explicit SKIPs as recorded, and cross-host local-signaling labs are pending/gated. Linux arm64 cross-build and protocol fuzz smokes have historical local validation in the section above; PR #2 head CI passed 20/20 including the workflow's `linux-arm64` and `fuzz` jobs, while extended fuzzing campaigns remain pending.
8. **Second-host IPv6 failure and transient flake.** `fwk394` reports `/proc/sys/net/ipv6/conf/all/disable_ipv6=1`; in historical I24 its `--skip` workspace run gave 527 passed, 0 failed, 5 ignored (all-features 528/0/5), and the full run gave 478 passed, 1 failed (`e15` IPv6 only), 5 ignored with no timing flake. I31 on the PR #2 tree used the same `--skip e15` and recorded 703 passed/0 failed/5 ignored default and 789/0/8 all-features; the full IPv6-disabled run was not repeated in I31. Enable IPv6 loopback (or use a host such as `hal`) and run `cargo test -p mxcat-tcp --locked e15_local_bind_address_in_use_and_ipv6_only --exact`, or keep documenting the skip result. Do not report the skip variant as IPv6 verification.
9. **Release packaging and publication.** Packaging automation, man-page example, notice/license generator, and procedure are prepared in `scripts/package-release.sh`, `crates/mxcat-cli/examples/mxcat-man.rs`, and [release](release.md). Historical I24 at pre-PR #1/#2 main `e3a5025` built the identical old release binary `2c0206e64c0db1a6aca864ff549e75df77fea04c84ae0f9513921025a43ab999` (96,828,920 bytes) on both hosts and passed the release smoke; a live final-binary smoke was blocked by a locked local profile and deferred by the user and remains pending. An annotated unsigned `v0.1.0` tag object `1fe554f11fd5c62087658a90b28e87dec5e19446` points to commit `43fda972bf0cb49a4664d08ba8f108854ddbedb6` (tree `ddba0ad35b36c621cb560d81bf09491c2dc892ad`), which predates PR #1/#2 (8 workspace members, 513 locked packages); deterministic local packaging and checksum verification passed for that old tag, and its staged artifacts do not contain local-signaling or 2FA. The tag was not moved; no new tag was created for merged main `f67a2e6` (tree `7694c14`). Current-tree release builds at PR #2 head `9b3dbca` are default `e627e85fad9c48938234291ab6b088c0011a2649ad7de9460f9764c87e078ea4` (98,686,296 bytes) and all-features `f046fc4e71b14add58f0572618235a7fa5c36fa2d1ab3d6c937a362f7d01c546` (106,573,104 bytes), staged outside git with surface checks only. GitHub release publication is blocked at asset upload (`uploads.github.com` returns 404/401 through the vault; draft rolled back; zero releases and zero drafts; no published release exists). A controller-side version/tag decision and upload through an allowed route remain pending; the verified tracked source manifest is not a published release artifact.

10. **Local signaling CLI/runtime and isolated labs (SIG-W6/I27).** `mxcat-core`, `mxcat-protocol`, `mxcat-local`, `mxcat-rtc`, `mxcat-runtime`, and `mxcat-cli` implement local signaling specifications, identities, direct mTLS transport, optional Linux mDNS adapter, strict local ICE policy, and the default-off `local-signaling` CLI/runtime integration with mandatory `signaling.local.v1` capability checks. Feature-off rejection and direct loopback discovery execute with real binaries; production validation rejects client test-harness fields, port zero, and loopback ICE interfaces. The socket-gated real mDNS CLI smoke passed on `hal` `eth0` `172.17.0.4` with `MXCAT_MDNS_INTERFACE=eth0` in SIG-W7; still pending or gated: Runbook B namespace execution on an approved disposable VM/runner (`hal`/`fwk394` are not cross-routable; `fwk394` user namespaces are blocked; `hal` user netns exposes only loopback), Runbook C rootless Podman/Podman DNS execution (Podman, iproute2, and Avahi are absent locally), and broader private-IP lab runs. Loopback results cannot certify WebRTC, and no Matrix-free pass substitutes for live Matrix verification.

## SEC-FIX hardening validation

This section records the security hardening branch `feat/local-signaling-2fa-security` based on PR #2 head `02e4a6ba61ac2b565156ebe6562b4ef55423d065`. The code/tests/docs commit is `b54340081ef38a61b95f91dc70734df4385d5c1e` (tree `fa1735f110d6974368968a7500f2b352ed8bf9e4`); the following documentation-only commit records the matrix/provenance evidence below (same code tree and binaries). It fixes the blocking/high/medium audit findings: locked-vault sticky-policy fail-open, non-atomic binding/policy updates and active-service TOCTOU; stale/forged anchor rollback; secrets in generic JSON IPC, `SecretText` serialization and unzeroized secret buffers; keyring possession-only administrative reauth; TTY echo restoration on signals; post-consume authorization/grant races; duplicate JSON keys in control/IPC decoders; and the CLI `request-access` canonical request-ID mismatch.

New/updated regression coverage includes `locked_vault_and_policy_mismatch_fail_closed_never_device_v1`, `stale_or_forged_anchor_fails_closed_without_auto_rollback`, `keyring_admin_paths_fail_closed_and_passphrase_backend_requires_it`, `cli_prompts_restore_terminal_echo_on_signals`, private-frame/duplicate-key/leak unit tests, `concurrent_bind_and_listen_are_serialized_without_downgrade`, `active_listener_refuses_bind_and_unbind_without_downgrade`, `bind_and_unbind_policy_save_failure_roll_back_atomically`, `stored_totp_policy_rejects_device_v1_listen_and_connect`, `private_totp_response_is_bound_to_job_nonce_and_connection`, `rotation_waits_for_authorization_grant_and_then_invalidates`, canonical request-ID assertions, device-v1 `listener_policy` rejection, and protocol/core control duplicate-key and zeroization tests. The previously flaky timing-sensitive `totp_handshake` connect request was given a larger wait window for loaded validation hosts; the final rerun passed.

Validation ran on `fwk394` (Rust 1.100.1 and 1.96.0, 28 CPUs, non-root, detached from a controlling terminal with stdin `/dev/null`, incremental off, IPv6 disabled so workspace runs used `--skip e15_local_bind_address_in_use_and_ipv6_only`, isolated `/tmp/mxcat-secfix*`). All final runs exited 0 with no failures:

| Check | Result |
|---|---|
| `cargo test --workspace --locked -- --skip e15...` | passed; 687 passed, 0 failed, 5 ignored; 156 s |
| `cargo test --workspace --all-features --locked -- --skip e15...` | passed; 773 passed, 0 failed, 8 ignored; 104 s |
| `cargo test -p mxcat-runtime --locked` | passed; 224 passed, 0 failed, 1 ignored; 147 s |
| `cargo test -p mxcat-runtime --features totp-v1 --locked` | passed; 264 passed, 0 failed, 1 ignored; 148 s |
| `cargo test -p mxcat-runtime --features totp-v1,local-signaling --locked` | passed; 280 passed, 0 failed, 4 ignored; 43 s |
| `cargo test -p mxcat-runtime --all-features --locked` | passed; 280 passed, 0 failed, 4 ignored; 93 s |
| `cargo test -p mxcat-cli --locked` | passed; 68 passed, 0 failed; 94 s |
| `cargo test -p mxcat-cli --features totp-v1 --locked` | passed; 82 passed, 0 failed; 78 s |
| `cargo test -p mxcat-cli --features local-signaling --locked` | passed; 72 passed, 0 failed; 78 s |
| `cargo test -p mxcat-cli --features totp-v1,local-signaling --locked` | passed; 86 passed, 0 failed; 4 s |
| `cargo test -p mxcat-cli --all-features --locked` | passed; 86 passed, 0 failed; 30 s |
| `cargo test -p mxcat-totp --all-features --locked` | passed; 48 passed, 0 failed; 17 s |
| `cargo test -p mxcat-core --locked` | passed; 72 passed, 0 failed; 1 s |
| `cargo test -p mxcat-protocol --locked` | passed; 60 passed, 0 failed; 2 s |
| `cargo test -p mxcat-rtc --locked` / `--features webrtc-backend` | passed; 39 / 58 passed, 0 failed; 6 s / 25 s |
| `cargo clippy --workspace --all-targets --all-features --locked -- -D warnings` | passed; 0 warnings |
| `cargo fmt --all -- --check` | passed; 2 s |
| `RUSTDOCFLAGS='-D warnings' cargo doc --workspace --no-deps --locked` | passed; 57 s |
| `bash scripts/check-docs.sh` | passed; 23 Markdown, 33 metadata files |
| `reuse lint` | passed; 350/350 files with copyright/license metadata |
| `cargo deny check` (root and `fuzz/`) | passed; advisories/bans/licenses/sources ok (existing fuzz unused Zlib allowance warning) |
| gitleaks 8.30.1 `dir --no-banner --redact --exit-code 1 .` | passed; 0 leaks, ~7.27 MB scanned |
| `cargo +1.96.0 check --workspace --all-features --locked` | passed; 72 s fresh `/tmp/mxcat-secfix-target-196` |
| Android metadata (all features, filtered aarch64-linux-android) | passed; 448 packages; `mxcat-totp`/`mxcat-runtime`/`mxcat-cli` present; `keyring`, `zbus`, `secret-service`, `zbus-secret-service-keyring-store`, `mdns-sd` absent |
| Host metadata (all features) | passed; 527 packages; `keyring`/`zbus`/TOTP packages present |
| Fixtures/leak self-checks | passed; `totp_fixture_selftest.py` 81/81, `policy_fixture_selftest.py` 44/44, `runbook_fixture_selftest.py` 18/18, `provenance_selftest.py` 4/4, `features.py --check-default-off`, `leak-scan.py --self-test --repo-check` PASS 0 findings |

Matrix/provenance evidence rebuilt from code commit `b54340081ef38a61b95f91dc70734df4385d5c1e` (tree `fa1735f110d6974368968a7500f2b352ed8bf9e4`) under `/tmp/mxcat-secfix-evidence` on `fwk394`:

- `matrix-on.json`: feature-on binary `mxcat-all` SHA-256 `04fbb5d383983d021eab4aaf106a94c993f03afa612ebc33a03d27590a737b5d`, `binary_revision`/`workspace_revision` `b5434008...`, revision/workspace tree `fa1735f1...`, `binary_provenance.status=VERIFIED`; 14 total, 9 PASS (F01, F03, F04, F06, F07, F08, F09, F10, F13), 0 FAIL, 5 explicit SKIPs (F02 manual external authenticator, F05 positive interactive terminal matrix path, F11 live Matrix/history/panic capture, F12 runtime browser takeover harness, F14 Android).
- `matrix-off.json`: default binary `mxcat-default` SHA-256 `a3de3d650dbf319c10e32c11c1cf709670f00f0288cdd35521e1c3c7ffd1770f`, same explicit revision/tree, `VERIFIED`; 14 total, 1 PASS (F01), 0 FAIL, 13 SKIPs (feature-on runtime/CLI evidence not claimed for the default build).
- `private-input-on.json` / `private-input-off.json`: PASS for feature-on and default binary surface probes and private-input fixture cases.
- `leak-scan.py --self-test --repo-check --dir /tmp/mxcat-secfix-evidence`: PASS, 0 findings over 54 sanitized artifact files; gitleaks 8.30.1 repository scan: 0 leaks (~7.29 MB).
- Final gates on the exact code commit: `cargo fmt --all -- --check`, `RUSTDOCFLAGS='-D warnings' cargo doc --workspace --no-deps --locked`, clippy workspace all-targets/all-features `-D warnings`, `scripts/check-docs.sh`, `reuse lint`, `cargo deny check` (root and `fuzz/`), gitleaks and `git diff --check` all passed.

Residual gaps/SKIPs: F02/F05/F11/F12/F14 remain explicit SKIPs; `e15_local_bind_address_in_use_and_ipv6_only` is skipped on IPv6-disabled `fwk394`; live Matrix/TURN/OAuth/Android behavior and real Secret Service hardware are not exercised; keyring tests use deterministic fake backends; permission-injected failure tests executed on non-root `fwk394`; restoring a whole user home tree (state plus config anchor) can restore an old anchor and remains an unavoidable backup-restore limitation; enrollment QR TTY enforcement remains client-side while delivery is daemon-bound to connection/request/enrollment/nonce; same-UID isolation relies on OS permissions.
