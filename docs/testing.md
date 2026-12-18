<!-- SPDX-FileCopyrightText: 2026 mxcat contributors -->
<!-- SPDX-License-Identifier: MPL-2.0 -->

# Testing and verification

This page records the final validation (recorded 2026-12-18) of the workspace at code commit `5608c866a6558432a85d6f0bb6d3386edcbc1188` (tree `e6a21189b9caea0de0aaac5ed4c1aa8a09604771`) on two compute hosts (`hal` and `fwk394`) plus documentation and metadata checks in the local terok container. The branch `mxcat/t11c-final` updates documentation only; no Rust source, tests, scripts, or metadata change, and the builds, tests, gates, and release binary below ran at the same final source tree.

Historical chain: earlier reports recorded `6a3bf85` (T10c documentation merge), `0593a6cce6b4956758b7c18b22c9e1b0ac77e26f` (T11b documentation update), and `503e4757827fb7b628486c01ec326e217b920b5c` (`mxcat/t11-final`). Their counts and live-gap statements are historical and superseded by this report. Final main `5608c866a6558432a85d6f0bb6d3386edcbc1188` includes T12d/T12e verification and device-revocation work, T12f owner-cross-signed verification-target support, T13b remote ICE candidate handling, T13d raw-frame payload ceiling, T14 approval persistence and pre-connect `NO_ICE_PATH` mapping, and S1 synthetic fixture cleanup.

Live device-code login, Element SAS verification, mutual trust, and TURN-relayed listen/connect forwarding are recorded below from the two-host live run; the remaining external gates are listed as `PARTIAL` or `PENDING-EXTERNAL` with the exact gate still required. No real Matrix ID, passphrase, or device ID is recorded here. CI-2/CI-3 Linux arm64 cross-build and protocol fuzz-harness validation on branch `mxcat/ci-arm64-fuzz` (base `2d62bb7`) is recorded in [Linux arm64 and protocol fuzzing CI validation](#linux-arm64-and-protocol-fuzzing-ci-validation) below; the summary counts above remain the historical `5608c86` baseline.

## Environments

| Environment | Hardware and OS | Rust and tools | Target/features | Final validation role |
|---|---|---|---|---|
| local terok container | `picongpu-bot-cli-m84rm`, kernel `6.17.0-1033-oem`, x86_64, 14 CPUs, 30 GiB RAM | rustc/cargo 1.100.1, reuse 6.3.0, cargo-deny 0.22.3 | no Rust build or test run locally | documentation edits, `scripts/check-docs.sh`, `reuse lint`, `git diff --check`, stale-value inspection, publication verification |
| `hal` via computeMCP | container `c692209a108c`, x86_64, 64 CPUs, 251 GiB RAM (244 GiB available), IPv6 loopback available | rustc/cargo 1.100.1 (`20ddd0171`), rustfmt 1.11.0, clippy 0.1.100, reuse 6.3.0, cargo-deny 0.22.3, gitleaks 8.30.1 | `CARGO_TARGET_DIR=/home/agent/mxcat-hal-t12f-target` (warm), `CARGO_BUILD_JOBS=16`; tests detached with `setsid -w ... < /dev/null` | build, full test, gate, release-binary, gitleaks, and smoke run; live listener host |
| `fwk394` via computeMCP | container `337def6dbb2f`, x86_64, 28 CPUs, 125 GiB RAM (123 GiB available), `/proc/sys/net/ipv6/conf/all/disable_ipv6=1` | same toolchain and versions as `hal` | `CARGO_TARGET_DIR=/home/agent/mxcat-t11-target` (warm), `CARGO_BUILD_JOBS=14`; tests detached with `setsid -w ... < /dev/null` | second-host build, tests with IPv6 skip variant, gates, release-binary, and smoke run; live connector host |

Additional toolchain and harness facts:

- Rust 1.100.1 was used for both hosts. The workspace declares MSRV `1.96` (`rust-version = "1.96"`), and metadata reports `max rust_version = 1.96` across all 513 locked packages. The earlier Rust 1.96.0 check/test/all-features evidence and the CI `minimum-rust` job are in [dependencies](dependencies.md#minimum-supported-rust-version); Rust 1.96 was not installed for a fresh final rerun.
- Android NDK r27c arm64 compile evidence is recorded in [dependencies](dependencies.md#android-probe) and repeated by the CI `android-arm64` job in `.github/workflows/ci.yml` (`cargo check --workspace --all-features --locked --target aarch64-linux-android`). It is compile-only and was not rerun in final validation; no Android runtime, JNI, Gradle, or APK test exists.
- Running cargo tests or the release-binary login smoke from a PTY that has a controlling terminal makes `mxcat login` open `/dev/tty` for the store passphrase and wait. Validation runs detach with `setsid -w ... < /dev/null`; all reported results below use detached runs.
- `fwk394` has IPv6 disabled. Its `--skip e15_local_bind_address_in_use_and_ipv6_only` workspace run passes 424 tests with 0 failed and 4 live-gated ignored tests. The full workspace run has only the known IPv6-environment failure `e15_local_bind_address_in_use_and_ipv6_only` at `crates/mxcat-tcp/tests/endpoint_policy.rs:846` (`IPv6 loopback ::1 is required`) on rerun, plus one transient timing flake in `remote_ice_candidates_are_processed_while_waiting_for_connection` during the initial full parallel run (`wait_for_ready_event` 5 s timeout; initial run 292 passed, 1 failed, 4 ignored; rerun 377 passed, 1 failed `e15`, 4 ignored). The remote-ice test passed 5/5 standalone targeted reruns. Do not report the skip variant as IPv6 verification.
- Cargo emitted non-fatal manifest warnings for the unused workspace dependency `rand` and the unused `tracing` dependency in `mxcat-tcp`; clippy with `-D warnings` still exited 0 on both hosts.

## Fixes included after T11b

- **T12f (`16cedcd`, branch `mxcat/t12-verify-target`):** tracks owner cross-signing separately from Matrix verification and allows `mxcat verify --device` to target an owner-cross-signed device such as an existing Element session. Trust, approval, and access checks still require full verification; unverified non-cross-signed targets remain rejected.
- **T13b (`2de9cfd`, branch `mxcat/t13-fix-ice`):** runtime RTC session drivers now apply `SessionCmd::RemoteCandidates` at every connector and listener stage, including wait-connected and control-handshake waits, and buffer listener candidates that arrive before the driver starts. Closed transports stay terminal while non-fatal candidate drops do not fail the session; a loopback regression test gates on remote candidate delivery.
- **T13d (`2c1356b`, branch `mxcat/t13-frame-limit`):** RTC raw data-channel frames are capped at 16 KiB including the one-byte DATA opcode. The runtime now negotiates and sets a 16383-byte RTC DATA payload ceiling; boundary tests cover the 16384-byte encoded frame, local rejection of a 16384-byte payload before the adapter, and a strict raw-limit channel round trip.
- **T14 work task (`5608c86`):** serializes approval and audit mutation, persistence, and backend sync through a shared gate across `TrustChanged`, enrollment handlers, and IPC commands; fails closed with a durable poison marker and storage errors when approval or audit persistence fails; and maps allocation-time relay-only/TURN and pre-connection RTC/control `NoIcePath` failures to `NO_ICE_PATH`. Regression tests cover the concurrent trust race, save failures, and pre-connect error mapping.
- **S1 (`cf589b8`, branch `mxcat/secret-scan-fix`):** replaced five synthetic curve-key fixture strings in `crates/mxcat-runtime/tests/engine_commands.rs` that triggered the gitleaks generic-api-key entropy rule with clearly non-secret `test-fixture-*` strings. No allowlist or scanner configuration was added; test behavior is unchanged.

## Live Matrix and TURN relay test evidence

The live campaign used two fresh mxcat profiles on one disposable-style Matrix account on `matrix.org`, one on `hal` (listener side) and one on `fwk394` (connector side), with an existing Matrix-verified Element session as the verification peer. The host logs and profile stores stayed outside the repository; no real Matrix ID, passphrase, or device ID is reproduced here.

- **Login and verification:** device-code OAuth login ran through the `mxcat` CLI on both `hal` and `fwk394`, with each device-code approval completed in the browser. Both mxcat processes were verified through Element SAS by initiating verification with `mxcat verify --device` (T12f owner-cross-signed target support lets the owner-cross-signed Element session be selected as the SAS target); the SAS symbols were compared locally and both processes were confirmed. Mutual `mxcat trust --device` then ran on each side, and `mxcat devices` reported both peers verified and approved. Subsequent commands unlocked the restarted encrypted profile store with the `/dev/tty` passphrase prompt; automatic OAuth refresh scheduling and terminal revocation propagation remain pending live checks.
- **Relayed session:** `mxcat listen foo -p 4096 --turn matrix` ran on `hal` against the local HTTP fixture, and `mxcat connect foo -p 8081 --turn matrix` ran on `fwk394`. Both jobs reached the active state, status reported `path=relay`, the DTLS fingerprint was verified, and `HELLO`/`READY` were accepted. Direct UDP between the two container public endpoints was blocked; the Matrix TURN relay path worked.
- **Transfers and status:** a small HTTP transfer returned the expected `mxcat-ok` body. A 64 MiB download matched SHA-256 `b53a26a96d42d3abeb2ea3c98904d92d65b65374103a381ebf4471ce0770daeb` exactly. Two concurrent 8 MiB downloads both matched SHA-256 `5c6c0b00a93441c36398090752f6ad6bf4d084be534211041c34f4902e42e558`; mid-transfer `mxcat status` showed `streams=2` on the session. `--json status` output was checked against the documented schema-1 event shape, and `mxcat stop --name foo` removed both jobs with no leftover mxcat processes or sockets.
- **Scope of the live result:** this verifies basic two-host device-code login, Element SAS verification, mutual trust, Matrix signaling and TURN relay, relayed DTLS transport, and byte-exact small and large transfers, including concurrent streams. It does not verify live TURN credential expiry or refresh, live `--relay-only`, a controlled/disposable STUN/TURN lab, delegated enrollment delivery between real devices, live revocation propagation, live privacy room-marker inspection, browser PKCE, OpenCode, a real browser fixture, Podman DNS, third-machine LAN, real suspend, foreign local UID, or Android runtime. The live evidence was recorded during the T12f/T13b/T13d live-test sequence; the T14 commit at `5608c86` is covered by the final automated validation below rather than a separate live rerun.

## Reproducible commands

Run from a source snapshot of commit `5608c866a6558432a85d6f0bb6d3386edcbc1188` (or branch `mxcat/t11c-final`, which changes documentation only):

```bash
export CARGO_TARGET_DIR=/home/agent/mxcat-hal-t12f-target
export CARGO_BUILD_JOBS=16
# Use the fwk394 target dir and job count on the second host.
cargo metadata --locked --format-version 1
cargo check --workspace --locked
setsid -w cargo test --workspace --locked < /dev/null
setsid -w cargo test -p mxcat-core --locked < /dev/null
setsid -w cargo test -p mxcat-protocol --locked < /dev/null
setsid -w cargo test -p mxcat-tcp --locked < /dev/null
setsid -w cargo test -p mxcat-matrix --features sdk --locked < /dev/null
setsid -w cargo test -p mxcat-rtc --features webrtc-backend --locked < /dev/null
setsid -w cargo test -p mxcat-runtime --all-features --locked < /dev/null
setsid -w cargo test -p mxcat-cli --locked < /dev/null
cargo clippy --workspace --all-targets --locked -- -D warnings
cargo clippy --workspace --all-targets --all-features --locked -- -D warnings
cargo fmt --all -- --check
RUSTDOCFLAGS="-D warnings" cargo doc --workspace --no-deps --locked
cargo build --release --locked -p mxcat-cli --bin mxcat
reuse lint
cargo deny check
./scripts/check-docs.sh
git diff --check
```

Second-host IPv6-disabled runs:

```bash
# Expected environment-only failure in the full run: e15 IPv6 loopback ::1.
setsid -w cargo test --workspace --locked < /dev/null
setsid -w cargo test --workspace --locked -- --skip e15_local_bind_address_in_use_and_ipv6_only < /dev/null
# Targeted rerun of the transient full-parallel remote-ice test:
setsid -w cargo test -p mxcat-runtime --test engine_loopback --all-features --locked remote_ice_candidates_are_processed_while_waiting_for_connection --exact < /dev/null
```

Exact CI secret scan command used on `hal` with gitleaks 8.30.1:

```bash
/home/agent/mxcat-i19-gitleaks version
/home/agent/mxcat-i19-gitleaks dir --no-banner --redact --exit-code 1 .
```

Illustrative live relay commands (input values and profiles are ephemeral; no real identifiers are stored):

```bash
mxcat listen foo -p 4096 --turn matrix
mxcat connect foo -p 8081 --turn matrix
mxcat status
mxcat stop --name foo
```

Release-binary smoke used a temporary `HOME`, `XDG_CONFIG_HOME`, `XDG_STATE_HOME`, and private `XDG_RUNTIME_DIR` directories (0700), with the built binary (`$CARGO_TARGET_DIR/release/mxcat`). The I19 smoke checked `--version`, `--help` includes `verify`, `verify --help` exposes `--device`/`-d`, `completions --shell bash|zsh|fish`, old two-positional `listen foo 4096` and `connect foo 8080` exit 2 with `INVALID_ARGUMENT`, invalid input creates no runtime daemon directory, no daemon remains, and the smoke runtime directory has no leftover `daemon.sock`.

## Final timings and results

All exit statuses below are zero unless noted. Test totals sum the `test result:` lines of the listed cargo invocation. Final I19 validation verified the 266-file tracked source tree and that `git diff --check` and `git show --check HEAD` were clean on both hosts.

| Check | `hal` (64 CPUs) | `fwk394` (28 CPUs, IPv6 disabled) |
|---|---|---|
| `cargo metadata --locked` | 0.34 s; 513 packages, 513 resolve nodes, max `rust_version` 1.96 | 0.40 s; same metadata |
| `cargo check --workspace --locked` | 9.02 s | not rerun in I19 |
| `cargo test --workspace --locked` | 93.84 s; 425 passed, 0 failed, 4 ignored | full initial run 62.22 s; 292 passed, 1 failed (transient `remote_ice_candidates_are_processed_while_waiting_for_connection` timeout), 4 ignored; full rerun 377 passed, 1 failed (`e15` IPv6), 4 ignored; `--skip` variant 111.49 s; 424 passed, 0 failed, 4 ignored |
| `cargo test -p mxcat-core --locked` | 0.35 s; 51 passed | covered by workspace skip variant |
| `cargo test -p mxcat-protocol --locked` | 1.82 s; 49 passed | covered by workspace skip variant |
| `cargo test -p mxcat-tcp --locked` | 8.76 s; 62 passed | covered by workspace skip variant except `e15` |
| `cargo test -p mxcat-matrix --features sdk --locked` | 37.02 s; 50 passed, 4 ignored | 47.23 s; 50 passed, 4 ignored |
| `cargo test -p mxcat-rtc --features webrtc-backend --locked` | 10.92 s; 41 passed | 11.06 s; 41 passed |
| `cargo test -p mxcat-runtime --all-features --locked` | 45.56 s; 125 passed | 53.44 s; 125 passed |
| `cargo test -p mxcat-cli --locked` | 31.32 s; 47 passed | covered by workspace skip variant |
| `cargo clippy --workspace --all-targets --locked -- -D warnings` | 9.78 s; exit 0 (manifest warnings only) | 10.58 s; exit 0 (same manifest warnings) |
| `cargo clippy --workspace --all-targets --all-features --locked -- -D warnings` | 0.85 s; exit 0 | 0.79 s; exit 0 |
| `cargo fmt --all -- --check` | 1.22 s; exit 0 | 1.19 s; exit 0 |
| `RUSTDOCFLAGS="-D warnings" cargo doc --workspace --no-deps --locked` | 3.42 s; exit 0 | 12.36 s; exit 0 |
| release build `mxcat-cli` | 44.14 s; exit 0 | 49.71 s; exit 0 |
| `reuse lint` | 0.85 s; REUSE 3.3, 204/204 files with copyright/license metadata, MPL-2.0 | 0.76 s; same |
| `cargo deny check` | 1.36 s; `advisories ok, bans ok, licenses ok, sources ok` | 1.26 s; same four checks ok |
| `scripts/check-docs.sh` at final source snapshot | 0.12 s; OK (13 Markdown, 16 metadata files) | 0.13 s; OK (same counts) |
| gitleaks 8.30.1 exact CI command | 1.16 s; 0 leaks (`no leaks found`, 4.03 MB scanned) | not rerun (same tree) |
| release binary | SHA-256 `76933e4f41a7f1c841566b63269c6a5482fb1bd8667ebe6c669b4b54571c6055`, 96,578,032 bytes | identical SHA-256 `76933e4f41a7f1c841566b63269c6a5482fb1bd8667ebe6c669b4b54571c6055` |
| release binary smoke | 12 PASS lines including socket post-check, 0 failures | 12 PASS lines including socket post-check, 0 failures (0.40 s) |
| leftover check | no mxcat processes; one pre-existing stale `/tmp/mxcat-t9b-141942-6/runtime/mxcat/default/daemon.sock` (not from I19); no source-tree `target` symlink; clean worktree | no mxcat processes, sockets, or target symlink; clean worktree |

The four ignored `mxcat-matrix` tests are the live-gated tests in `crates/mxcat-matrix/tests/live_matrix.rs`: `live_device_code_login_refresh_restart_pending`, `live_verification_and_enrollment_pending`, `live_encrypted_signaling_filtered_sync_pending`, and `live_turn_server_endpoint_pending`. They remain ignored; the live evidence above was collected through the CLI and host checks, not by enabling those stubs. The enabled live smoke `live_auth_metadata_smoke_gated_by_environment` returns early without its environment variables and does not claim a live result.

Documentation and metadata checks after updating this page use the same source snapshot counts: `scripts/check-docs.sh` passes with 13 Markdown files and 16 metadata files, `reuse lint` passes with 204/204 files and the SPDX headers retained, and `git diff --check` is empty. The earlier T11b 62-check smoke and exact README quick-start runs at `0593a6c` are historical and were superseded by the I19 smoke script above.

### Regression coverage summary

- Final `mxcat-runtime --all-features` (125 tests) and `mxcat-matrix --features sdk` (50 passed, 4 ignored) include the T13b remote-candidate driver regression, T13d frame-limit boundary tests, T12f owner-cross-signed verification-target tests, T14 approval/trust serialization, save-failure poison marker, and pre-connect `NO_ICE_PATH` mapping tests, T12b/T12d privacy poison and trust-change persistence tests, and login/verification/enrollment/TURN-refresh loopback flows.
- Final `mxcat-tcp` (62 tests), `mxcat-rtc --features webrtc-backend` (41 tests), and `mxcat-cli` (47 tests) cover TCP stream limits, half-close, credit, endpoint/DNS/interface policy, the 64 MiB loopback relay hash test, WebRTC loopback and negative DTLS cases, relay-only fail-closed statistics, CLI argument/help/completions, login, trust, and SAS verification command contracts.
- `mxcat-core` (51 tests) and `mxcat-protocol` (49 tests) cover deterministic admission/lease/discovery/failover, authorization policy, and message/codec/SDP/limit fixtures.

### Performance and memory observations

- The live run verified byte-exact 64 MiB and concurrent 8 MiB downloads over a TURN-relayed two-host session, but no release throughput, setup p50/p95, first-byte time, memory high-water mark, CPU, file-descriptor, 100 connect/disconnect, or one-hour idle measurements were recorded in this environment. Design section 6 asks for those measurements on selected paths; publish only measurements taken in that lab.
- The earlier T11 64 MiB loopback relay measurement (`t13_relay_64mib_byte_exact_with_half_close`) reported about 4 s wall time and 3.5-4.6 MiB max RSS on both hosts. That figure is historical debug-test-binary evidence and does not include STUN, TURN, Matrix signaling, WAN latency, or browser traffic.

## Release-binary and smoke verification summary

Both hosts built the same release binary hash and passed the I19 release smoke:

- `--version` prints `mxcat 0.1.0`; `--help` lists the command set including `verify` and global options; `verify --help` shows `--device`/`-d`; `completions --shell bash|zsh|fish` writes non-empty distinct scripts (39,503; 34,386; 38,930 bytes on both hosts) without creating a daemon runtime directory.
- Old two-positional `listen foo 4096` and `connect foo 8080` exit 2 with the retired two-positional diagnostic; invalid input creates no runtime daemon directory; no daemon or socket remains after smoke cleanup.
- Expected external prerequisites still absent for the remaining gates: no OpenCode installation, no controlled TURN/STUN lab or packet capture fixture, no Podman/DNS network fixture, no third machine or network namespace, no real OS suspend or separate local UID process, no real browser automation, and no Android runtime/APK. Live delegated enrollment, TURN expiry/refresh, relay-only, and privacy room-marker checks were not performed.

## Traceability matrix

Status meanings: `PASS` means automated local/loopback/mock evidence covers the listed observation in final validation and, where explicitly noted, live evidence was also recorded; `PARTIAL` means local evidence exists and some live or environment piece was exercised, but a required observation or external gate remains; `PENDING-EXTERNAL` means the required setup is unavailable here and needs a live or external lab. Live-verified items and their scope notes are called out explicitly; pending external gates are not marked passed.

| ID | Status | Evidence and remaining gate |
|---|---|---|
| T01 | PASS | `crates/mxcat-cli/tests/args_contract.rs` (`listener_permutations_normalize_identically`, `connect_permutations_normalize_identically`, `design_workflow_examples_parse`, `invalid_ports_and_durations_are_rejected`, `malformed_uris_and_identifiers_are_rejected`, `conflicting_and_duplicate_singletons_are_rejected`, `name_selectors_and_service_names_are_validated`), `crates/mxcat-cli/tests/cli_binary.rs::invalid_input_and_old_two_positional_exit_2`; final smoke exit-2 checks. |
| T02 | PASS | `crates/mxcat-runtime/tests/daemon_runtime.rs::t02_concurrent_clients_start_one_daemon_and_run_independent_jobs`; final smoke auto-start/no-runtime-dir checks; T12b `crates/mxcat-runtime/tests/login_session.rs::device_code_login_persists_encrypted_session_and_unlock_restores` (direct listen/connect/discover on a locked profile return synchronous `STORE_LOCKED` exit 3 and succeed after unlock). |
| T03 | PARTIAL | Mock/loopback: `crates/mxcat-runtime/tests/login_session.rs`, `crates/mxcat-runtime/src/engine/login.rs` auth-metadata tests, `crates/mxcat-cli/tests/login_cli.rs`; T12b poison-marker tests (`crates/mxcat-matrix/src/sdk.rs::poisoned_store_persists_and_blocks_reconnect_and_restore_until_fresh_store`, `crates/mxcat-runtime/src/engine/backend.rs::poisoned_store_blocks_login_and_restore_after_restart_until_fresh_store`). Live: device-code OAuth login through the mxcat CLI succeeded on `hal` and `fwk394` on matrix.org; restarted encrypted profile unlock/passphrase restore was exercised during the live profile runs (partial/live). Pending: live OAuth token refresh scheduling and terminal revocation propagation; `live_device_code_login_refresh_restart_pending` remains ignored. |
| T04 | PARTIAL | Local: `crates/mxcat-core/tests/machine_discovery.rs::t04_*`, `crates/mxcat-matrix/src/identity.rs::trust_requires_verified_key_and_key_change_resets_approval`, `crates/mxcat-matrix/src/signaling.rs::rejects_cleartext_wrong_recipient_untrusted_malformed_and_replays`, runtime `revoke_tears_down_active_session_and_persists_revocation`, `trust_change_revokes_active_session_and_approval`, T12b `trust_change_persists_and_stale_approval_is_not_reapplied_after_restart`, `state.rs::trust_change_removes_approvals_derived_grants_and_pending_records`, and device-update fail-closed tests. Live: Element SAS verification of both mxcat processes using `mxcat verify --device` (T12f owner-cross-signed target support), mutual `mxcat trust --device`, and both verified/approved devices were observed; live revocation propagation remains pending. `live_verification_and_enrollment_pending` remains ignored. |
| T05 | PARTIAL | Local: `crates/mxcat-core/tests/machine_registry.rs::parallel_services_are_independent`, `crates/mxcat-core/tests/machine_discovery.rs::list_discovery_and_query_hooks_do_not_create_sessions`, matrix `required_filter_is_exact_and_validated`, `public_filter_and_privacy_guard_contract`, `public_signaling_explicit_recipient_failure_and_rejection_contract`, runtime discovery and T12b sync-summary/device-update tests. Live: explicit two-host discovery/signaling basics worked through `listen foo` on `hal` and `connect foo` on `fwk394` over relayed Matrix signaling. Pending: captured live Matrix request/config and filtered-sync HTTP shape inspection; `live_encrypted_signaling_filtered_sync_pending` remains ignored. |
| T06 | PASS | `crates/mxcat-core/tests/machine_discovery.rs::t06_two_owners_are_ambiguous_then_explicit_device_selection_resolves`; `crates/mxcat-cli/tests/cli_binary.rs::mock_daemon_commands_json_human_and_exit_mapping` (`dup` ambiguity and device selection guidance). |
| T07 | PASS | `crates/mxcat-core/tests/machine_discovery.rs::t07_listener_restart_replays_stale_grants_and_delayed_events_are_ignored`; `crates/mxcat-runtime/tests/daemon_runtime.rs::daemon_replaces_stale_socket_on_start`; `crates/mxcat-runtime/tests/store_safety.rs::stale_socket_is_replaced_privately_and_non_sockets_are_preserved`. |
| T08 | PASS | `crates/mxcat-core/tests/machine_admission.rs::t08_exclusive_idempotent_busy_failure_and_release_once`, `t08_handshake_deadline_is_thirty_seconds_and_frees_slot`. |
| T09 | PASS | `crates/mxcat-core/tests/machine_lease.rs::t09_lease_timings_and_stale_duplicate_cross_session_pongs_ignored`, `crates/mxcat-core/tests/core_auth_lease.rs::lease_timings_59_60_119_120_and_closed_is_terminal`, `lease_stale_duplicate_expired_and_cross_session_pongs`, runtime `heartbeat_lease_deadline_releases_frozen_session`. |
| T10 | PASS | `crates/mxcat-core/tests/machine_lease.rs::t10_valid_response_recovers_suspect_and_terminal_failure_releases_immediately`. |
| T11 | PASS | `crates/mxcat-core/tests/machine_discovery.rs::t11_waiter_replaces_killed_client_and_recovered_old_machine_cannot_preempt`; runtime `listener_survives_disconnect_and_connect_cancels`. |
| T12 | PASS | `crates/mxcat-core/tests/machine_admission.rs::t12_multi_clients_isolation_capacity_and_speakers`; runtime `multi_mode_two_connectors_no_cross_delivery_and_disconnect_isolation`; `crates/mxcat-core/tests/machine_discovery.rs::multi_and_exclusive_capacity_behavior_stays_intact`. |
| T13 | PASS | Live plus loopback: live small HTTP transfer returned `mxcat-ok`, 64 MiB download matched SHA-256 `b53a26a96d42d3abeb2ea3c98904d92d65b65374103a381ebf4471ce0770daeb`, and two concurrent 8 MiB downloads both matched SHA-256 `5c6c0b00a93441c36398090752f6ad6bf4d084be534211041c34f4902e42e558` with `streams=2` mid-status. Loopback: `crates/mxcat-protocol/tests/codec.rs::t13_t19_frame_data_1_16k_boundaries_embedded_zeros`; `crates/mxcat-tcp/tests/forward_tcp.rs::relay_is_byte_exact_for_1b_16k_16k_plus_1_and_zeros`, `relay_8mib_matches_hash`, `t13_relay_64mib_byte_exact_with_half_close`, `half_close_keeps_reverse_direction_open_for_delayed_response`; T13d 16 KiB/16383 payload boundary tests; runtime `engine_loopback_e2e_byte_exact_half_close_and_status`, `half_close_reply_after_multiple_heartbeats_keeps_lease_active`. |
| T14 | PASS | `crates/mxcat-tcp/tests/session_limits.rs` (`listener_admits_32_streams_and_refuses_33rd_with_limit_code_3`, `connector_enforces_32_open_streams_and_recovers_after_close`, `blocked_receiver_is_bounded_and_other_streams_progress`, `rapid_close_reopen_uses_unique_ids_and_leaves_no_tasks`); runtime `load_32_streams_blocked_receiver_keeps_control_responsive_and_cleans_up`; re-passed in the final 62-test tcp and 125-test runtime runs. Work task T14 approval persistence/NO_ICE_PATH fixes are covered under A03/A04/T15/T18. |
| T15 | PASS | `crates/mxcat-tcp/tests/session_errors.rs` (`t15_target_down_refused_then_late_restart_next_stream_works`, `t15_connector_closes_local_socket_on_open_err_and_recovers`, `t15_full_backlog_maps_to_open_err_timeout_code_2`, `t15_local_port_in_use_maps_address_in_use`); `crates/mxcat-tcp/tests/dial.rs::pending_admission_cannot_dial_and_opens_nothing`; T12b `engine_loopback.rs::rtc_path_property_loss_fails_connector_with_no_ice_path`; T14 pre-connect RTC/control and allocation-time relay-only/TURN `NO_ICE_PATH` mapping tests. |
| T16 | PARTIAL | `crates/mxcat-rtc/tests/network_policy.rs` (`default_policy_uses_cloudflare_stun_only`, `replacement_stun_list_never_appends_public_default`, `disabled_or_empty_stun_is_host_candidates_only`, `family_filter_rejects_incompatible_literals_and_remote_addresses`, `turn_modes_and_relay_only_rules`), `crates/mxcat-cli/tests/args_contract.rs::ice_policy_defaults_and_overrides`, core `model_ice_policy_stun_selection_and_validation`; T12b `stats_classification.rs::relay_only_requires_verified_relayed_selected_pair`, `webrtc_loopback.rs::relay_only_unverified_path_stats_fail_closed`, runtime `rtc_path_property_loss_fails_connector_with_no_ice_path`; live relay used TURN with direct UDP blocked. Pending: resolver-call/UDP-destination packet capture and a controlled STUN/TURN lab. |
| T17 | PARTIAL | Local policy/refresh: `crates/mxcat-rtc/tests/network_policy.rs` (`matrix_turn_success_adds_authenticated_relay_without_stun_downgrade`, `relay_only_suppresses_stun_and_fails_closed`, `local_stun_policy_is_preserved_when_matrix_turn_refresh_fails`), `webrtc_loopback.rs::ordinary_matrix_turn_warning_continues_but_relay_only_fails_closed`, `stats_classification.rs::relay_only_requires_verified_relayed_selected_pair`, `crates/mxcat-matrix/src/turn.rs` lease tests, `crates/mxcat-runtime/tests/turn_refresh.rs`. Live basics: `--turn matrix` on both peers selected `path=relay` through matrix.org TURN while direct UDP between container public endpoints was blocked; DTLS fingerprint verified, HELLO/READY accepted, small/64 MiB/concurrent 8 MiB transfers matched. Pending: live TURN credential expiry/refresh, live `--relay-only`, and a disposable controlled TURN/STUN lab; `live_turn_server_endpoint_pending` remains ignored. |
| T18 | PARTIAL | Local: core/runtime sync failure, restore, privacy, terminal tests; T12b device-update fail-closed and persisted poison tests; T14 serialized approval/audit persistence gate and durable poison marker on save failure (concurrent trust race and save-failure tests). Pending: live Matrix outage and revocation propagation. |
| T19 | PASS | `crates/mxcat-protocol/tests/messages.rs`, `codec.rs`, `fixtures.rs`, `limits.rs`, `sdp.rs` `t19_*` tests; `crates/mxcat-core/tests/machine_admission.rs::t19_stream_limits_credit_validation_and_stale_events`; `crates/mxcat-tcp/tests/forward_tcp.rs::malformed_and_credit_violating_frames_are_rejected_without_panic`; live signaling capture pending under T05. |
| T20 | PASS | `crates/mxcat-matrix/tests/device_identity.rs::reinstall_same_display_name_needs_new_approval_and_key_change_resets_approval`; `crates/mxcat-matrix/src/identity.rs::trust_requires_verified_key_and_key_change_resets_approval`. |
| T21 | PARTIAL | Runtime `http_fixture_loads_assets_and_streams_over_loopback_session`, `websocket_echo_tabs_remain_independent_over_loopback_session` in `crates/mxcat-runtime/tests/engine_loopback.rs` with `tests/engine_common/http_ws.rs`; exercises assets, gated chunked streaming, RFC 6455 WebSocket echo and socket independence with a socket client, not a real browser. |
| T22 | PENDING-EXTERNAL | Offline CLI/README workflow, live two-host relay basics, and loopback engine tests exist; OpenCode is not installed and no own test machine or disposable project is available here. Run the design section 6 manual smoke with OpenCode on two approved machines and record versions and port behavior. |
| T23 | PARTIAL | `crates/mxcat-core/tests/machine_lease.rs::t23_overdue_lease_closes_before_io_and_never_auto_reconnects`; `crates/mxcat-runtime/tests/daemon_runtime.rs::shutdown_cleanup_has_no_leaked_tasks_or_socket`; `crates/mxcat-cli/tests/cli_binary.rs::foreground_daemon_ping_status_doctor_and_graceful_shutdown`, `mock_foreground_listen_connect_sigint_and_status_stop`; real OS suspend/resume and queued-client interrupt pending. |
| T24 | PARTIAL | `crates/mxcat-runtime/tests/ipc_contract.rs::peer_uid_accept_and_reject_via_injected_credentials` (real `SO_PEERCRED` same-UID accept and injected foreign-UID drop), `crates/mxcat-runtime/tests/logging_redaction.rs` redaction tests, `crates/mxcat-runtime/tests/store_safety.rs` permissions tests, final smoke socket mode 0600; an actual separate local UID process was not run. |
| A01 | PASS | Live: device-code OAuth login through the mxcat CLI on `hal` and `fwk394` on matrix.org, Element SAS verification of both mxcat processes using `mxcat verify --device` (T12f owner-cross-signed target support), mutual `mxcat trust --device`, and both devices verified/approved; profile restart/passphrase unlock exercised live. Local: mocked `crates/mxcat-runtime/tests/login_session.rs`, `crates/mxcat-cli/tests/login_cli.rs`, `crates/mxcat-runtime/tests/verify_flow.rs`. Pending: browser PKCE live, live token refresh/revocation, delegated enrollment, and closed live-gated stubs. |
| A02 | PARTIAL | `crates/mxcat-runtime/tests/login_session.rs::device_code_denial_expiry_cancel_and_mismatch_leave_no_session`, `browser_pkce_mismatch_expiry_and_unsupported_fail_closed`; matrix identity/auth tests and core revocation tests; live mismatched SAS, stale QR, browser PKCE callback, and revoked-device live flow pending. |
| A03 | PARTIAL | Local: `crates/mxcat-runtime/tests/enrollment_flow.rs::remote_approver_flow_over_encrypted_enrollment_events`, `approver_removal_cancels_pending_and_revokes_derived_grants`, `trust_change_cancels_pending_and_revokes_derived_grants`; `crates/mxcat-runtime/tests/engine_commands.rs::delegated_enrollment_request_approve_deny`; `crates/mxcat-matrix/src/adapter.rs::request_approve_confirmation_phrase_and_single_use`; T12b trust-change/poison tests; T14 serialized persistence gate and poison-on-save-failure tests. Live: mutual local `mxcat trust` verified; delegated enrollment delivery between real homeserver devices and remote approver live flow remain pending; `live_verification_and_enrollment_pending` remains ignored. |
| A04 | PARTIAL | Local: `crates/mxcat-matrix/src/adapter.rs::replay_swap_approver_removal_and_revoke_race_are_rejected`; `crates/mxcat-runtime/tests/enrollment_flow.rs::deny_approve_race_and_replay_are_single_use`, `swapped_requester_key_invalidates_pending_request`, `trust_change_cancels_pending_and_revokes_derived_grants`; T14 concurrent trust race and save-failure poison tests; `crates/mxcat-matrix/src/signaling.rs` replay/recipient tests. Pending: live multi-device race and delegated approval flow. |
| A05 | PASS | `crates/mxcat-runtime/tests/enrollment_flow.rs::room_protocol_spoof_label_and_unauthorized_decision_do_not_grant`; `crates/mxcat-matrix/src/signaling.rs::enrollment_family_is_separate_and_verified_unapproved_device_can_request` and `rejects_cleartext_wrong_recipient_untrusted_malformed_and_replays`; room events cannot become enrollment messages. |
| A06 | PENDING-EXTERNAL | Local privacy evidence only: `crates/mxcat-matrix/src/privacy.rs`, `src/sdk.rs::sdk_privacy_filter_excludes_rooms_presence_and_account_data`, `public_filter_and_privacy_guard_contract`, `crates/mxcat-runtime/tests/sync_loop.rs::privacy_poison_stops_loop_and_never_exposes_room_content`; T12b persisted-marker evidence. Pending: live disposable-account room-marker traffic/store inspection, gated by `live_encrypted_signaling_filtered_sync_pending` (ignored). |
| A07 | PARTIAL | Local: `crates/mxcat-matrix/src/privacy.rs` (`required_filter_is_exact_and_validated`, `sync_settings_plan_requires_filtered_non_full_state`, `guard_fails_closed_and_never_echoes_room_or_account_content`), `sdk.rs::sdk_privacy_filter_excludes_rooms_presence_and_account_data`, `poisoned_store_persists_and_blocks_reconnect_and_restore_until_fresh_store`, `crates/mxcat-runtime/tests/sync_loop.rs::privacy_poison_stops_loop_and_never_exposes_room_content`, device-update fail-closed tests, `store_safety.rs::missing_key_provider_fails_closed_without_plaintext_fallback`; documentation states filtering is client-side, not server-enforced. Pending: live room-marker/store inspection and live homeserver filter enforcement. |
| A08 | PARTIAL | Room-empty filter, core discovery/admission tests, and loopback engine tests run without room creation; live disposable-account zero-membership/room-marker observation was not possible with the live test account. Pending live privacy room-marker check. |
| R01 | PASS | Final metadata gates (513 packages, max `rust_version` 1.96, exact `matrix-sdk` features, zero `automatic-room-key-forwarding` nodes), `docs/dependencies.md`, `cargo deny check`, `reuse lint` (204/204 files, MPL-2.0), gitleaks 8.30.1 exact CI command 0 leaks (S1 fixture fix), and `.github/workflows/ci.yml` (`android-arm64` NDK r27c probe recorded in `docs/dependencies.md#android-probe`). Android compile probe not rerun in final validation. |
| R02 | PASS | `crates/mxcat-matrix/src/signaling.rs::sends_only_explicit_approved_recipient_and_handles_failed_recipient`, `enrollment_send_is_explicit_and_tracks_failed_recipients_without_retry`, `dedup_cache_is_bounded_retains_two_minutes_and_includes_peer_key`; `crates/mxcat-matrix/tests/adapter_contract.rs::public_signaling_explicit_recipient_failure_and_rejection_contract`; runtime enrollment replay tests. |
| R03 | PARTIAL | Local: `crates/mxcat-rtc/tests/webrtc_loopback.rs::signaling_fingerprint_mismatch_rejected_before_remote_description`, `negative_dtls_fingerprint_fails_handshake_before_any_stream`; T12b relay-only fail-closed statistics tests. Live: DTLS fingerprint verified on the TURN-relayed two-host path with `path=relay`. Pending: negative DTLS live relay fixture and controlled lab. |
| R04 | PASS | `crates/mxcat-rtc/tests/webrtc_loopback.rs::blocked_writer_close_and_peer_loss_wake_and_release_reservations`, `slow_consumer_is_bounded_and_receives_every_frame_once_in_order`, `cancellation_wakes_control_and_stream_waiters`; `crates/mxcat-tcp/tests/forward_tcp.rs::sending_respects_window_until_window_update`, `cancellation_wakes_blocked_forwarder_on_full_transport`; stream-state queue-budget tests; T12b `engine_loopback.rs::rtc_path_property_loss_fails_connector_with_no_ice_path`. |
| R05 | PASS | `crates/mxcat-tcp/tests/forward_tcp.rs::half_close_keeps_reverse_direction_open_for_delayed_response`; runtime `half_close_reply_after_multiple_heartbeats_keeps_lease_active`; `crates/mxcat-tcp/tests/stream_state.rs::half_close_queues_fin_after_data_and_keeps_reverse_active`. |
| R06 | PARTIAL | Live two-host relay basics: two verified/trusted mxcat devices talked through matrix.org TURN with `path=relay` while direct UDP between container public endpoints was blocked, using the standard Matrix signaling/TURN services without a project-specific signaling service. Local supporting evidence: `crates/mxcat-rtc/tests/network_policy.rs`, runtime `engine_loopback.rs`, RTC/TCP tests. Pending: controlled STUN/TURN lab, direct-path NAT traversal, and third-machine lab. |
| C01 | PASS | `crates/mxcat-cli/tests/args_contract.rs` (`listener_permutations_normalize_identically`, `connect_permutations_normalize_identically`, `global_options_work_before_and_after_the_action`, `no_long_option_abbreviation_and_equals_values`, `clap_model_and_normalize_are_usable_separately`); `crates/mxcat-cli/tests/config_output.rs::completions_man_and_help_are_offline`, `cli_permutations_and_multi_job_resolution_are_independent`; final help/completions smoke. |
| C02 | PASS | `crates/mxcat-cli/tests/args_contract.rs` invalid/conflict/name tests; `crates/mxcat-cli/tests/cli_binary.rs::invalid_input_and_old_two_positional_exit_2`, `ambiguous_stop_exits_5_with_ids_and_recovery`; `crates/mxcat-runtime/tests/daemon_runtime.rs::stop_selector_ambiguity_hook_and_exact_semantics`. |
| C03 | PASS | `crates/mxcat-cli/tests/config_output.rs` precedence/profile/permutation/secrets tests; `crates/mxcat-runtime/tests/daemon_runtime.rs::profile_isolation_and_invalid_profile_names`, `t02_concurrent_clients_start_one_daemon_and_run_independent_jobs`; `crates/mxcat-runtime/tests/logging_redaction.rs`; final smoke profile/no-runtime-dir checks. |
| C04 | PASS | `crates/mxcat-rtc/tests/network_policy.rs` family/relay/transport rules; `crates/mxcat-rtc/tests/webrtc_loopback.rs::family_filter_drops_remote_candidate_of_wrong_family`, `ordinary_matrix_turn_warning_continues_but_relay_only_fails_closed`, `relay_only_unverified_path_stats_fail_closed`; `stats_classification.rs::relay_only_requires_verified_relayed_selected_pair`; `crates/mxcat-runtime/tests/turn_refresh.rs` including T14 pre-connect `NO_ICE_PATH` mapping; `crates/mxcat-tcp/tests/endpoint_policy.rs` and session tests keep TCP endpoints unchanged. Live relay used `--turn matrix` successfully; live expiry/relay-only pending under T17. |
| C05 | PASS | `crates/mxcat-core/tests/machine_admission.rs::c05_pending_authorizer_premature_stream_cancel_late_and_stale`; `crates/mxcat-protocol/tests/messages.rs::c05_protocol_ice_batch_tracks_pair_generation_and_candidate_cap`, `c05_protocol_cancel_close_and_role_boundaries`; `crates/mxcat-tcp/tests/dial.rs::pending_admission_cannot_dial_and_opens_nothing`, `invalidated_stale_and_mismatched_authorization_fail_without_connecting`; T12b/T14 `engine_loopback.rs::rtc_path_property_loss_fails_connector_with_no_ice_path` and pre-connect `NO_ICE_PATH` mapping show path-property failure ends the connector instead of continuing a stream. |
| C06 | PASS | `crates/mxcat-core/tests/machine_admission.rs::c06_device_only_success_unknown_method_future_daemon_and_no_totp`; `crates/mxcat-protocol/tests/messages.rs::c06_grant_accepts_only_device_v1_and_rejects_unknown_methods`; `crates/mxcat-runtime/tests/engine_commands.rs::totp_policy_and_reserved_control_fail_closed`; `ipc_contract.rs::version_feature_and_missing_feature_fail_closed`; `login_cli.rs::login_cli_unsupported_diagnostic_exits_without_tokens`; T12b locked-store/poison tests and T14 persistence-poison fail-closed tests. |
| E01 | PASS | `crates/mxcat-tcp/tests/endpoint_policy.rs::e01_role_and_selector_canonicalization`; CLI endpoint selector tests in `crates/mxcat-cli/tests/args_contract.rs`. |
| E02 | PASS | `crates/mxcat-tcp/tests/endpoint_policy.rs::e02_target_parsing_canonicalization_and_address_policy`; `crates/mxcat-cli/tests/args_contract.rs::endpoint_syntax_and_address_policy`, `invalid_ports_and_durations_are_rejected`; `hal` passes IPv6 parsing; `fwk394` IPv6 bind caveat is only `e15`. |
| E03 | PENDING-EXTERNAL | Podman is not installed in the containers. Local partial evidence is limited to CLI parse examples (`design_workflow_examples_parse`) and mock DNS pinning in `crates/mxcat-tcp/tests/endpoint_policy.rs::e07_dns_resolution_pinning_and_generation_restart`; run a DNS-enabled Podman network fixture and a published host-loopback fallback. |
| E04 | PENDING-EXTERNAL | No third machine/network namespace. Local partial evidence: `engine_loopback_e2e_byte_exact_half_close_and_status`, `t19_reserve_never_carries_destination_host_or_port`, `reserve_with_host`/`reserve_with_port` invalid fixtures, and `listener_rejects_invalid_open_credit_and_non_open_first_frame`; run a separate namespace/machine private LAN service. |
| E05 | PASS | `crates/mxcat-tcp/tests/endpoint_policy.rs::e05_source_policy_allow_from_and_lan_binding`; `crates/mxcat-tcp/tests/session_errors.rs::e05_source_denied_produces_no_stream_and_no_target_connection`, `listener_source_denied_refuses_without_target_connection`; `crates/mxcat-cli/tests/args_contract.rs::allow_from_policy_is_enforced`. |
| E06 | PARTIAL | `crates/mxcat-tcp/tests/endpoint_policy.rs::e06_interface_selection_and_address_removal` and `crates/mxcat-tcp/tests/session_forward.rs::bound_address_removal_stops_listener_and_streams` use mock interface lookup and loopback removal; real NIC address removal pending. |
| E07 | PARTIAL | `crates/mxcat-tcp/tests/endpoint_policy.rs::e07_dns_resolution_pinning_and_generation_restart` uses `MockResolver` to reject mixed/forbidden answers, pin generations, and re-resolve on restart; real DNS answer and container address change pending. |
| E08 | PASS | `crates/mxcat-tcp/tests/session_forward.rs::multiple_downstream_sockets_share_one_grant_e08`; core `multi_and_exclusive_capacity_behavior_stays_intact`, `t12_multi_clients_isolation_capacity_and_speakers`; runtime `multi_mode_two_connectors_no_cross_delivery_and_disconnect_isolation`. |

## Linux arm64 and protocol fuzzing CI validation

Recorded on branch `mxcat/ci-arm64-fuzz` based on main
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

1. **Live delegated enrollment, refresh/revocation, and privacy checks (T03, T04, T05, T18, A02, A03, A04, A06, A07, A08).** Device-code login, Element SAS verification, mutual trust, and basic relay are recorded above. Still required with disposable accounts/devices: delegated enrollment request/approver/approve/deny delivery between real devices and SDK recipient-failure behavior; live OAuth refresh and terminal revocation propagation; live mismatched SAS/QR/revoked-device flows; captured filtered-sync request shape, server enforcement, device-directory refresh, and live room-marker/store inspection showing no room content. The four `live_matrix.rs` tests remain empty ignored stubs; fill them with assertions and record homeserver/Element versions before relying on them.
2. **Controlled TURN/STUN lab and relay failure modes (T16, T17, R03, R06).** Basic TURN relay through matrix.org worked while direct UDP between container public endpoints was blocked. Still required in a controlled lab: TURN credential expiry and pre-expiry refresh live, refresh-failure warning fallback, live `--relay-only` fail-closed behavior, negative DTLS over relay, no-relay `NO_ICE_PATH`, packet capture of resolver calls and UDP destinations, direct-path NAT traversal, and confirmation that no Matrix payload fallback or outside-policy endpoint is used.
3. **OpenCode two-machine smoke (T22).** OpenCode is not installed here. On an owned test machine and a second approved device with a disposable project, run the design section 6 manual smoke: login, `mxcat listen`, `mxcat connect`, open the exact local URL, check session list, a harmless streamed prompt, concurrent tabs, browser socket independence, and graceful stop. Record OS, Matrix SDK versions, OpenCode version, port behavior, path, setup p50/p95, first-byte time, sustained throughput, memory high-water mark, CPU, file descriptors, 100 connect/disconnect cycles, and a one-hour idle run.
4. **Podman, third-machine LAN, real NIC and DNS changes (E03, E04, E06, E07).** Run the listener daemon in a Podman container on a DNS-enabled network with a named TCP fixture (`mxcat listen` by container name) and check the connector needs no container DNS; also test the published host-loopback fallback. On a separate machine or network namespace, run the private LAN service and confirm byte/half-close behavior and target-host exclusion from offers. On hosts with real NICs, remove an address during forwarding, move a container to a new address, and restart the listener generation.
5. **Suspend, queued client interrupt, and foreign local UID (T23, T24).** Suspend/resume a listener or client across lease expiry and confirm the expired session is discarded before I/O with no delayed connect. Run a second local UID attempt against the profile socket (mode 0600, `SO_PEERCRED`) and inspect logs and file modes; current coverage uses `FixedPeerUid` injection plus same-UID `SO_PEERCRED`.
6. **Real browser fixture (T21).** Serve the local fixture through an authorized session and load it in a real browser, verifying static assets, progressive streaming updates, WebSocket echo, concurrent tabs, and independent socket teardown. The current loopback test uses a minimal RFC 6455 socket client and no browser.
7. **Android, Linux arm64, fuzzing, and MSRV gates.** The Android arm64 compile probe command is `cargo check --workspace --all-features --locked --target aarch64-linux-android` with NDK r27c and the environment variables from `.github/workflows/ci.yml`; run it on a host with the Android target installed and record the result. Android runtime/JNI/APK tests remain outside this repository. Linux arm64 cross-build and protocol fuzz smokes have local validation in the section above, but the GitHub Actions `linux-arm64`/`fuzz` jobs themselves and extended fuzzing campaigns have not run. For MSRV, run `cargo +1.96.0 check --workspace --locked`, `cargo +1.96.0 test --workspace --locked`, and `cargo +1.96.0 check --workspace --all-features --locked`; the CI `minimum-rust` job and earlier T2b/T2c records cover this, not final validation.
8. **Second-host IPv6 failure and transient flake.** `fwk394` reports `/proc/sys/net/ipv6/conf/all/disable_ipv6=1`; its `--skip` variant gave 424 passed, 0 failed, 4 ignored, and the full rerun gave only the `e15` IPv6 failure. The initial full parallel run also hit one transient 5 s timing flake in `remote_ice_candidates_are_processed_while_waiting_for_connection`; targeted reruns passed 5/5. Either enable IPv6 loopback (or use a host such as `hal`) and run `cargo test -p mxcat-tcp --locked e15_local_bind_address_in_use_and_ipv6_only --exact`, and keep the remote-ice timing note visible, or keep documenting the skip result. Do not report the skip variant as IPv6 verification.
9. **Release packaging.** No release tag, published source archive/checksum set, notice bundle, or published binary exists yet. The verified 266-file tree manifest used for two-host validation is not a published release artifact. Produce the tagged source archive, checksums, notices, and binary artifacts and verify commit attribution, license/notice contents, and source-availability statements before release.
