<!-- SPDX-FileCopyrightText: 2026 mxcat contributors -->
<!-- SPDX-License-Identifier: MPL-2.0 -->

# Testing and verification

This page records the T11 final validation of the workspace at code commit `8456c61d4481bc9969e6b173601f857f22183930` on two compute hosts (`hal` and `fwk394`) plus non-build checks in the local terok container. The final branch `mxcat/t11-final` adds this document, its README link, and a required-document entry for `docs/testing.md` in `scripts/check-docs.sh`; no Rust source changed, and Rust builds and tests ran at the same Rust source tree. Live Matrix account login/verification/sync/enrollment, live relayed TURN paths, OpenCode, Podman container DNS, third-machine LAN tests, real system suspend, foreign local-UID processes, real NIC/DNS changes, and Android runtime behavior were not available in this environment and are not claimed to have passed here. They are listed as `PARTIAL` or `PENDING-EXTERNAL` below with the exact command or gate still required.

## Environments

| Environment | Hardware and OS | Rust and tools | Target/features | T11 role |
|---|---|---|---|---|
| local terok container | `picongpu-bot-cli-m84rm`, kernel `6.17.0-1033-oem`, x86_64, 14 CPUs, 30 GiB RAM | rustc/cargo 1.100.1, reuse 6.3.0, cargo-deny 0.22.3 | no Rust build or test run locally | documentation edits, `scripts/check-docs.sh`, `reuse lint`, `cargo fmt --check`, `git diff --check`, README verification, log collection |
| `hal` via computeMCP | container `c692209a108c`, x86_64, 64 CPUs, 251 GiB RAM (244 GiB available) | rustc/cargo 1.100.1 (`20ddd0171`), rustfmt 1.11.0, clippy 0.1.100, reuse 6.3.0, cargo-deny 0.22.3 | `CARGO_TARGET_DIR=/home/agent/mxcat-hal-target` (warm, about 69 GiB at start), `CARGO_BUILD_JOBS=16`; tests detached with `setsid -w ... < /dev/null` | primary build, full test, gate, release-binary, and README smoke run |
| `fwk394` via computeMCP | container `337def6dbb2f`, x86_64, 28 CPUs, 125 GiB RAM (123 GiB available), `/proc/sys/net/ipv6/conf/all/disable_ipv6=1` | same toolchain and versions as `hal` | `CARGO_TARGET_DIR=/home/agent/mxcat-t11-target` (warm, about 14 GiB), `CARGO_BUILD_JOBS=8`; tests detached with `setsid -w ... < /dev/null` | second-host build, tests with IPv6 skip variant, gates, release-binary, and README smoke run |

Additional toolchain facts:

- Rust 1.100.1 was used for both hosts. The workspace declares MSRV `1.96` (`rust-version = "1.96"`), and metadata reports `max rust_version = 1.96` across all 513 locked packages. The recorded Rust 1.96.0 check/test/all-features evidence and the CI `minimum-rust` job are in [dependencies](dependencies.md#minimum-supported-rust-version); Rust 1.96 was not installed for a fresh T11 rerun.
- Android NDK r27c arm64 compile evidence is recorded in [dependencies](dependencies.md#android-probe) and repeated by the CI `android-arm64` job in `.github/workflows/ci.yml` (`cargo check --workspace --all-features --locked --target aarch64-linux-android`). It is compile-only and was not rerun in T11; no Android runtime, JNI, Gradle, or APK test exists.
- Running cargo tests from a PTY that has a controlling terminal makes tests which spawn `mxcat login` open `/dev/tty` for the store passphrase and wait. Both hosts detach test runs with `setsid -w ... < /dev/null`; the first `fwk394` run without detaching hung in `cli_binary` login tests and was discarded. All reported results below use detached runs.
- `fwk394` has IPv6 disabled. Its full workspace run fails only `mxcat-tcp` test `e15_local_bind_address_in_use_and_ipv6_only` at `crates/mxcat-tcp/tests/endpoint_policy.rs:846` with `IPv6 loopback ::1 is required`. The `--skip` workspace variant passes 374 active tests with 4 live-gated ignored tests. `hal` has IPv6 loopback and passes all 375 active tests.

## Reproducible commands

Run from a source snapshot of commit `8456c61d4481bc9969e6b173601f857f22183930` (or the final branch, which changes only `README.md`, `docs/testing.md`, and the required-document check in `scripts/check-docs.sh`):

```bash
export CARGO_TARGET_DIR=/home/agent/mxcat-hal-target
export CARGO_BUILD_JOBS=16
# Use setsid on hal; use the fwk394 target dir and job count on the second host.
cargo metadata --locked --format-version 1
cargo metadata --locked --all-features --format-version 1
cargo check --workspace --locked
cargo check --workspace --all-features --locked
setsid -w cargo test --workspace --locked < /dev/null
setsid -w cargo test -p mxcat-core --locked < /dev/null
setsid -w cargo test -p mxcat-protocol --locked < /dev/null
setsid -w cargo test -p mxcat-tcp --locked < /dev/null
setsid -w cargo test -p mxcat-matrix --features sdk --locked < /dev/null
setsid -w cargo test -p mxcat-rtc --features webrtc-backend --locked < /dev/null
setsid -w cargo test -p mxcat-runtime --all-features --locked < /dev/null
setsid -w cargo test -p mxcat-cli --locked < /dev/null
setsid -w cargo test -p mxcat-feasibility --features backends --locked < /dev/null
cargo clippy --workspace --all-targets --locked -- -D warnings
cargo clippy --workspace --all-targets --all-features --locked -- -D warnings
cargo fmt --all -- --check
RUSTDOCFLAGS="-D warnings" cargo doc --workspace --no-deps --locked
RUSTDOCFLAGS="-D warnings" cargo doc --workspace --no-deps --all-features --locked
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
setsid -w cargo test --workspace --locked --no-fail-fast < /dev/null
setsid -w cargo test --workspace --locked -- --skip e15_local_bind_address_in_use_and_ipv6_only < /dev/null
```

The targeted 64 MiB loopback relay measurement ran the compiled `forward_tcp` test binary directly under GNU time so the test binary's maximum resident set size is reported:

```bash
BIN=$(find "$CARGO_TARGET_DIR/debug/build/mxcat-tcp" -type f -perm -u+x \
  -name 'forward_tcp-*' -printf '%T@ %p\n' | sort -nr | head -1 | cut -d' ' -f2-)
/usr/bin/time -v "$BIN" t13_relay_64mib_byte_exact_with_half_close --exact
```

Release-binary smoke used temporary `HOME`, `XDG_CONFIG_HOME`, `XDG_STATE_HOME`, and private `XDG_RUNTIME_DIR` directories (0700), with the built binary (`$CARGO_TARGET_DIR/release/mxcat`). The smoke checked `--version`, `--help`, every subcommand help, `completions --shell bash|zsh|fish`, old two-positional `listen foo 4096` and `connect foo 8080` exit 2, invalid port/duration/flag exit 2, forbidden `MXCAT_ACCESS_TOKEN` exit 2 with no value leak, `--profile alpha|beta --json status` and `doctor` auto-start (one daemon per profile, socket mode 0600, checks report `ok profile`, `ok state_directory`, `network: skipped`), invalid profile and missing explicit config exit 2, foreground daemon SIGINT/SIGTERM exit 0 with socket removal, login failure without config (exit 7, no secret, no `credentials.enc`), and README commands `devices`, `trust`, `listen`, `connect` failing with exit 3 `LOGIN_REQUIRED` before binding port 4096. It also ran `examples/local-http-demo.sh` from the checkout and verified the body `mxcat-ok`, then checked for leftover daemons and sockets.

Exact README quick-start commands were also run from the source root using a temporary `target -> $CARGO_TARGET_DIR` symlink so `./target/release/mxcat ...` resolves to the prebuilt binary without compiling in the source tree. The documented `./examples/local-http-demo.sh 4096` served `mxcat-ok` and was stopped with its process group.

## Final timings and results

All exit statuses below are zero unless noted. Test totals sum the `test result:` lines of the listed cargo invocation.

| Check | `hal` (64 CPUs) | `fwk394` (28 CPUs, IPv6 disabled) |
|---|---|---|
| `cargo metadata --locked` | 0.33 s; 513 packages, 513 resolve nodes, max `rust_version` 1.96, `matrix-sdk` features `bundled-sqlite`, `e2e-encryption`, `experimental-send-custom-to-device`, `rustls-aws-lc-rs`, `sqlite`; no `automatic-room-key-forwarding` node | 0.38 s |
| `cargo metadata --locked --all-features` | 0.33 s; same 513 packages and feature facts | not rerun |
| `cargo check --workspace --locked` | 0.35 s | 0.33 s |
| `cargo check --workspace --all-features --locked` | 0.78 s | not rerun |
| `cargo test --workspace --locked` | 55.13 s; 375 passed, 0 failed, 4 ignored | full run 20.14 s; 327 passed, 1 failed (`e15` IPv6), 4 ignored; `--skip` variant 26.82 s; 374 passed, 0 failed, 4 ignored; `--no-fail-fast` full 26.75 s; 374 passed, 1 failed (`e15`), 4 ignored |
| `cargo test -p mxcat-core --locked` | 0.35 s; 51 passed | covered by workspace skip variant |
| `cargo test -p mxcat-protocol --locked` | 1.79 s; 49 passed | covered by workspace skip variant |
| `cargo test -p mxcat-tcp --locked` | 8.80 s; 62 passed | covered by workspace skip variant except `e15` |
| `cargo test -p mxcat-matrix --features sdk --locked` | 15.63 s; 44 passed, 4 ignored | 17.59 s; 44 passed, 4 ignored |
| `cargo test -p mxcat-rtc --features webrtc-backend --locked` | 10.76 s; 39 passed | 26.53 s; 39 passed |
| `cargo test -p mxcat-runtime --all-features --locked` | 33.01 s; 87 passed | 38.17 s; 87 passed |
| `cargo test -p mxcat-cli --locked` | 28.19 s; 43 passed | covered by workspace skip variant |
| `cargo test -p mxcat-feasibility --features backends --locked` | 80.22 s; 1 passed | not rerun |
| `cargo clippy --workspace --all-targets --locked -- -D warnings` | 7.89 s; exit 0 (manifest warnings only: unused workspace `rand` and unused `mxcat-tcp` dependency `tracing`) | 10.71 s; exit 0 (same manifest warnings) |
| `cargo clippy --workspace --all-targets --all-features --locked -- -D warnings` | 0.86 s; exit 0 | 0.77 s; exit 0 |
| `cargo fmt --all -- --check` | 1.04 s; exit 0 | 1.05 s; exit 0 |
| `RUSTDOCFLAGS="-D warnings" cargo doc --workspace --no-deps --locked` | 4.04 s; exit 0 | 2.51 s; exit 0 |
| doc all-features | 1.37 s; exit 0 | not rerun |
| release build `mxcat-cli` | 0.35 s warm; binary 92 MiB | 0.35 s warm after the first T11 release compile (210.40 s); binary 92 MiB |
| `reuse lint` | 0.83 s; REUSE 3.3, 198/198 files, MPL-2.0 | 0.70 s; REUSE 3.3, 198/198 files, MPL-2.0 |
| `cargo deny check` | 1.39 s; `advisories ok, bans ok, licenses ok, sources ok` | 1.26 s; same four checks ok |
| `scripts/check-docs.sh` at code snapshot | 0.11 s; OK (12 Markdown, 15 metadata files) | 0.12 s; OK (same counts) |
| release binary smoke | 62 PASS, 0 FAIL | 62 PASS, 0 FAIL |
| exact README quick-start smoke | 11 PASS, 0 FAIL | 11 PASS, 0 FAIL |
| 64 MiB loopback relay test T13 (debug binary, GNU time) | 4.26 s wall, 3,584 KiB max RSS | 3.93 s wall, 4,548 KiB max RSS |

The 4 ignored `mxcat-matrix` tests are the live-gated tests in `crates/mxcat-matrix/tests/live_matrix.rs`: `live_device_code_login_refresh_restart_pending`, `live_verification_and_enrollment_pending`, `live_encrypted_signaling_filtered_sync_pending`, and `live_turn_server_endpoint_pending`. The enabled live smoke `live_auth_metadata_smoke_gated_by_environment` returns early without its environment variables and does not claim a live result.

Documentation checks after adding this page and the README link are recorded in the T11 final summary: `scripts/check-docs.sh` passes with 13 Markdown files, `reuse lint` passes with 199/199 files after the new page carries its SPDX header, and `git diff --check` is empty.

### Performance and memory observations

- The table records actual wall-clock timings for warm-target builds, tests, lint, docs, packaging gates, and release smoke. The first release compile on `fwk394` in the fresh T11 workspace took 210.40 s; subsequent warm release builds take about 0.35 s.
- The 64 MiB loopback relay test (`t13_relay_64mib_byte_exact_with_half_close`) is a debug test-binary measurement over an in-process loopback transport with TCP-like framing and half-close. It reports about 4 s wall time and 3.5-4.6 MiB max RSS for the test process on both hosts. This is not a release throughput benchmark and does not include STUN, TURN, Matrix signaling, WAN latency, or browser traffic.
- No live-network performance result exists in this environment. Design section 6 asks for selected path, setup p50/p95, first-byte time, sustained throughput, memory high-water mark, CPU, file descriptors, 100 connect/disconnect cycles, and a one-hour idle run; those require live Matrix/WebRTC/TURN infrastructure and were not measured. Publish only measurements taken in that lab.

## Release-binary and README verification summary

Both hosts produced the same 62-pass smoke result and the same exact-README 11-pass result:

- `--version` prints `mxcat 0.1.0`; `--help` lists the 17 commands and global options; each subcommand help exits 0; `completions --shell bash|zsh|fish` writes distinct non-empty scripts (37,887; 33,062; 37,485 bytes on `hal`) without creating a daemon runtime directory.
- Old two-positional `listen foo 4096` and `connect foo 8080` exit 2 with `INVALID_ARGUMENT` and the retired two-positional recovery text; port 0, zero duration, unknown flag, invalid profile, and missing explicit config exit 2; `MXCAT_ACCESS_TOKEN=SECRETVALUE123` exits 2 `ENV_FORBIDDEN` without printing the value.
- Auto-start creates one daemon per profile with `daemon.sock` mode 0600; `doctor` reports `ok profile`, `ok state_directory`, `ok credentials: not logged in`, `ok approvals: 0 approved devices`, `ok authorization_policy: 0 service policies`, `ok config`, and `network: skipped (offline doctor)`; SIGTERM removes the socket and process. Foreground daemon exits 0 with empty stdout/stderr on SIGINT and SIGTERM and removes its socket.
- Login without configuration and without a controlling terminal exits 7 with `MATRIX_BACKEND_UNAVAILABLE` (`live login requires a configured secure store passphrase`), no token or secret text, and no `credentials.enc`. Exact README commands: `login --user @you:example.org` exits 7; `devices`, `trust --device HOME_ID`, `trust --device WORK_ID`, `listen foo -p 4096`, and `connect foo -p 8080` exit 3 `LOGIN_REQUIRED`; failed `listen` does not bind port 4096; no daemon or socket remains after cleanup.
- `./examples/local-http-demo.sh 4096` serves `mxcat-ok` on loopback and removes its temporary directory on stop.
- Expected external prerequisites not present: no live Matrix account, homeserver, or Element browser; no STUN reachability test data or TURN credentials; no OpenCode installation. Live login, device verification, trust, discovery, forwarding, and browser/OpenCode behavior therefore could not complete and are not claimed passed.

## Traceability matrix

Status meanings: `PASS` means automated local/loopback/mock evidence in this repository covered the listed observation in T11; `PARTIAL` means local evidence exists but a required observation or environment piece is missing; `PENDING-EXTERNAL` means the required setup is unavailable here and needs a live or external lab. Live Matrix, SAS, enrollment delivery, TURN relay, OpenCode, Podman, third-machine LAN, real DNS/interface changes, suspend, foreign UID, and Android runtime are not claimed passed.

| ID | Status | Evidence and remaining gate |
|---|---|---|
| T01 | PASS | `crates/mxcat-cli/tests/args_contract.rs` (`listener_permutations_normalize_identically`, `connect_permutations_normalize_identically`, `design_workflow_examples_parse`, `invalid_ports_and_durations_are_rejected`, `malformed_uris_and_identifiers_are_rejected`, `conflicting_and_duplicate_singletons_are_rejected`, `name_selectors_and_service_names_are_validated`), `crates/mxcat-cli/tests/cli_binary.rs::invalid_input_and_old_two_positional_exit_2`; T11 smoke exit-2 checks. |
| T02 | PASS | `crates/mxcat-runtime/tests/daemon_runtime.rs::t02_concurrent_clients_start_one_daemon_and_run_independent_jobs`; T11 auto-start profile checks. |
| T03 | PARTIAL | `crates/mxcat-runtime/tests/login_session.rs` (`device_code_login_persists_encrypted_session_and_unlock_restores`, `device_code_denial_expiry_cancel_and_mismatch_leave_no_session`, `refresh_single_owner_and_terminal_revocation`, `browser_pkce_login_shows_url_without_tokens_and_completes`, `browser_pkce_mismatch_expiry_and_unsupported_fail_closed`), `crates/mxcat-runtime/src/engine/login.rs` mock auth-metadata tests, `crates/mxcat-cli/tests/login_cli.rs`; live approval pending `crates/mxcat-matrix/tests/live_matrix.rs::live_device_code_login_refresh_restart_pending` (ignored). |
| T04 | PARTIAL | `crates/mxcat-core/tests/machine_discovery.rs::t04_untrusted_forged_and_invalid_offers_are_ignored`, `crates/mxcat-matrix/src/identity.rs::trust_requires_verified_key_and_key_change_resets_approval`, `crates/mxcat-matrix/src/signaling.rs::rejects_cleartext_wrong_recipient_untrusted_malformed_and_replays`, runtime `revoke_tears_down_active_session_and_persists_revocation`, `trust_change_revokes_active_session_and_approval`; live SAS verification pending `live_verification_and_enrollment_pending` (ignored). |
| T05 | PARTIAL | `crates/mxcat-core/tests/machine_registry.rs::parallel_services_are_independent`, `crates/mxcat-core/tests/machine_discovery.rs::list_discovery_and_query_hooks_do_not_create_sessions`, matrix `required_filter_is_exact_and_validated`, `public_filter_and_privacy_guard_contract`, `public_signaling_explicit_recipient_failure_and_rejection_contract`, runtime `discover_command_reports_named_and_list_offers`; live captured Matrix request/config check pending `live_encrypted_signaling_filtered_sync_pending` (ignored). |
| T06 | PASS | `crates/mxcat-core/tests/machine_discovery.rs::t06_two_owners_are_ambiguous_then_explicit_device_selection_resolves`; `crates/mxcat-cli/tests/cli_binary.rs::mock_daemon_commands_json_human_and_exit_mapping` (`dup` ambiguity and device selection guidance). |
| T07 | PASS | `crates/mxcat-core/tests/machine_discovery.rs::t07_listener_restart_replays_stale_grants_and_delayed_events_are_ignored`; `crates/mxcat-runtime/tests/daemon_runtime.rs::daemon_replaces_stale_socket_on_start`; `crates/mxcat-runtime/tests/store_safety.rs::stale_socket_is_replaced_privately_and_non_sockets_are_preserved`. |
| T08 | PASS | `crates/mxcat-core/tests/machine_admission.rs::t08_exclusive_idempotent_busy_failure_and_release_once`, `t08_handshake_deadline_is_thirty_seconds_and_frees_slot`. |
| T09 | PASS | `crates/mxcat-core/tests/machine_lease.rs::t09_lease_timings_and_stale_duplicate_cross_session_pongs_ignored`, `crates/mxcat-core/tests/core_auth_lease.rs::lease_timings_59_60_119_120_and_closed_is_terminal`, `lease_stale_duplicate_expired_and_cross_session_pongs`, runtime `heartbeat_lease_deadline_releases_frozen_session`. |
| T10 | PASS | `crates/mxcat-core/tests/machine_lease.rs::t10_valid_response_recovers_suspect_and_terminal_failure_releases_immediately`. |
| T11 | PASS | `crates/mxcat-core/tests/machine_discovery.rs::t11_waiter_replaces_killed_client_and_recovered_old_machine_cannot_preempt`; runtime `listener_survives_disconnect_and_connect_cancels`. |
| T12 | PASS | `crates/mxcat-core/tests/machine_admission.rs::t12_multi_clients_isolation_capacity_and_speakers`; T11a2 runtime `multi_mode_two_connectors_no_cross_delivery_and_disconnect_isolation`; `crates/mxcat-core/tests/machine_discovery.rs::multi_and_exclusive_capacity_behavior_stays_intact`. |
| T13 | PASS | `crates/mxcat-protocol/tests/codec.rs::t13_t19_frame_data_1_16k_boundaries_embedded_zeros`; `crates/mxcat-tcp/tests/forward_tcp.rs::relay_is_byte_exact_for_1b_16k_16k_plus_1_and_zeros`, `relay_8mib_matches_hash`, `t13_relay_64mib_byte_exact_with_half_close`, `half_close_keeps_reverse_direction_open_for_delayed_response`; runtime `engine_loopback_e2e_byte_exact_half_close_and_status`, `half_close_reply_after_multiple_heartbeats_keeps_lease_active`. |
| T14 | PASS | `crates/mxcat-tcp/tests/session_limits.rs` (`listener_admits_32_streams_and_refuses_33rd_with_limit_code_3`, `connector_enforces_32_open_streams_and_recovers_after_close`, `blocked_receiver_is_bounded_and_other_streams_progress`, `rapid_close_reopen_uses_unique_ids_and_leaves_no_tasks`); T11a3 runtime `load_32_streams_blocked_receiver_keeps_control_responsive_and_cleans_up`. |
| T15 | PASS | `crates/mxcat-tcp/tests/session_errors.rs` (`t15_target_down_refused_then_late_restart_next_stream_works`, `t15_connector_closes_local_socket_on_open_err_and_recovers`, `t15_full_backlog_maps_to_open_err_timeout_code_2`, `t15_local_port_in_use_maps_address_in_use`); `crates/mxcat-tcp/tests/dial.rs::pending_admission_cannot_dial_and_opens_nothing`. |
| T16 | PARTIAL | `crates/mxcat-rtc/tests/network_policy.rs` (`default_policy_uses_cloudflare_stun_only`, `replacement_stun_list_never_appends_public_default`, `disabled_or_empty_stun_is_host_candidates_only`, `family_filter_rejects_incompatible_literals_and_remote_addresses`, `turn_modes_and_relay_only_rules`), `crates/mxcat-cli/tests/args_contract.rs::ice_policy_defaults_and_overrides`, core `model_ice_policy_stun_selection_and_validation`; live resolver-call and UDP-destination capture pending. |
| T17 | PENDING-EXTERNAL | Local policy/refresh evidence: `crates/mxcat-rtc/tests/network_policy.rs` (`matrix_turn_success_adds_authenticated_relay_without_stun_downgrade`, `relay_only_suppresses_stun_and_fails_closed`, `local_stun_policy_is_preserved_when_matrix_turn_refresh_fails`), `crates/mxcat-rtc/tests/webrtc_loopback.rs::ordinary_matrix_turn_warning_continues_but_relay_only_fails_closed`, `crates/mxcat-matrix/src/turn.rs` lease tests, `crates/mxcat-runtime/tests/turn_refresh.rs`; live relay pair pending `live_turn_server_endpoint_pending` (ignored). |
| T18 | PARTIAL | `crates/mxcat-core/tests/machine_lease.rs::sync_failure_stops_admissions_grace_expiry_closes_and_restore_requires_trust_refresh`, `revocation_during_grace_tears_down_and_frees_capacity_once`, `crates/mxcat-core/tests/core_auth_lease.rs::control_plane_sync_grace_stops_admissions_and_requires_trust_refresh`, runtime `crates/mxcat-runtime/tests/sync_loop.rs` failure/restore/privacy/terminal tests, `sync_failure_stops_admissions_until_trust_refresh`; live Matrix outage/revocation propagation pending. |
| T19 | PASS | `crates/mxcat-protocol/tests/messages.rs`, `codec.rs`, `fixtures.rs`, `limits.rs`, `sdp.rs` `t19_*` tests; `crates/mxcat-core/tests/machine_admission.rs::t19_stream_limits_credit_validation_and_stale_events`; `crates/mxcat-tcp/tests/forward_tcp.rs::malformed_and_credit_violating_frames_are_rejected_without_panic`; live signaling test pending under T05. |
| T20 | PASS | `crates/mxcat-matrix/tests/device_identity.rs::reinstall_same_display_name_needs_new_approval_and_key_change_resets_approval`; `crates/mxcat-matrix/src/identity.rs::trust_requires_verified_key_and_key_change_resets_approval`. |
| T21 | PARTIAL | T11a3 runtime `http_fixture_loads_assets_and_streams_over_loopback_session`, `websocket_echo_tabs_remain_independent_over_loopback_session` in `crates/mxcat-runtime/tests/engine_loopback.rs` with `tests/engine_common/http_ws.rs`; exercises assets, gated chunked streaming, RFC 6455 WebSocket echo and socket independence with a socket client, not a real browser. |
| T22 | PENDING-EXTERNAL | Offline CLI/README workflow and loopback engine tests only; OpenCode is not installed and no own test machine or disposable project is available here. Run the design section 6 manual smoke with OpenCode on two approved machines and record versions and port behavior. |
| T23 | PARTIAL | `crates/mxcat-core/tests/machine_lease.rs::t23_overdue_lease_closes_before_io_and_never_auto_reconnects`; `crates/mxcat-runtime/tests/daemon_runtime.rs::shutdown_cleanup_has_no_leaked_tasks_or_socket`; `crates/mxcat-cli/tests/cli_binary.rs::foreground_daemon_ping_status_doctor_and_graceful_shutdown`, `mock_foreground_listen_connect_sigint_and_status_stop`; real OS suspend/resume and queued-client interrupt pending. |
| T24 | PARTIAL | `crates/mxcat-runtime/tests/ipc_contract.rs::peer_uid_accept_and_reject_via_injected_credentials` (real `SO_PEERCRED` same-UID accept and injected foreign-UID drop), `crates/mxcat-runtime/tests/logging_redaction.rs` redaction tests, `crates/mxcat-runtime/tests/store_safety.rs` permissions tests, T11 smoke socket mode 0600; an actual separate local UID process was not run. |
| A01 | PENDING-EXTERNAL | No live Matrix account, browser, or Element session. Only mocked `crates/mxcat-runtime/tests/login_session.rs`, `crates/mxcat-cli/tests/login_cli.rs`, and ignored `live_device_code_login_refresh_restart_pending`/`live_verification_and_enrollment_pending` exist. |
| A02 | PARTIAL | `crates/mxcat-runtime/tests/login_session.rs::device_code_denial_expiry_cancel_and_mismatch_leave_no_session`, `browser_pkce_mismatch_expiry_and_unsupported_fail_closed`; matrix identity/auth tests and core revocation tests; live mismatched SAS, stale QR, and revoked-device live flow pending. |
| A03 | PARTIAL | `crates/mxcat-runtime/tests/enrollment_flow.rs::remote_approver_flow_over_encrypted_enrollment_events`, `approver_removal_cancels_pending_and_revokes_derived_grants`; `crates/mxcat-runtime/tests/engine_commands.rs::delegated_enrollment_request_approve_deny`; `crates/mxcat-matrix/src/adapter.rs::request_approve_confirmation_phrase_and_single_use`; live homeserver delivery between real devices pending `live_verification_and_enrollment_pending` (ignored). |
| A04 | PARTIAL | `crates/mxcat-matrix/src/adapter.rs::replay_swap_approver_removal_and_revoke_race_are_rejected`; `crates/mxcat-runtime/tests/enrollment_flow.rs::deny_approve_race_and_replay_are_single_use`, `swapped_requester_key_invalidates_pending_request`; `crates/mxcat-matrix/src/signaling.rs` replay/recipient tests; live multi-device race pending. |
| A05 | PASS | `crates/mxcat-runtime/tests/enrollment_flow.rs::room_protocol_spoof_label_and_unauthorized_decision_do_not_grant`; `crates/mxcat-matrix/src/signaling.rs::enrollment_family_is_separate_and_verified_unapproved_device_can_request` and `rejects_cleartext_wrong_recipient_untrusted_malformed_and_replays`; room events cannot become enrollment messages. |
| A06 | PENDING-EXTERNAL | Local privacy evidence only: `crates/mxcat-matrix/src/privacy.rs`, `src/sdk.rs::sdk_privacy_filter_excludes_rooms_presence_and_account_data`, `public_filter_and_privacy_guard_contract`, `crates/mxcat-runtime/tests/sync_loop.rs::privacy_poison_stops_loop_and_never_exposes_room_content`. Live disposable-account room-marker traffic/store inspection pending and gated by `live_encrypted_signaling_filtered_sync_pending` (ignored). |
| A07 | PASS | `crates/mxcat-matrix/src/privacy.rs` (`required_filter_is_exact_and_validated`, `sync_settings_plan_requires_filtered_non_full_state`, `guard_fails_closed_and_never_echoes_room_or_account_content`), `crates/mxcat-matrix/src/sdk.rs::sdk_privacy_filter_excludes_rooms_presence_and_account_data`, `crates/mxcat-runtime/tests/sync_loop.rs::privacy_poison_stops_loop_and_never_exposes_room_content`, `crates/mxcat-runtime/tests/store_safety.rs::missing_key_provider_fails_closed_without_plaintext_fallback`; documentation states filtering is client-side, not server-enforced. |
| A08 | PARTIAL | Room-empty filter, core discovery/admission tests, and loopback engine tests run without room creation; no live dedicated-account-on-matrix test with zero memberships was possible here. |
| R01 | PASS | T11 metadata gates (513 packages, max `rust_version` 1.96, exact `matrix-sdk` features, zero `automatic-room-key-forwarding` nodes), `docs/dependencies.md`, `cargo deny check`, `reuse lint`, and `.github/workflows/ci.yml` (`android-arm64` NDK r27c probe recorded in `docs/dependencies.md#android-probe`). Android compile probe not rerun in T11. |
| R02 | PASS | `crates/mxcat-matrix/src/signaling.rs::sends_only_explicit_approved_recipient_and_handles_failed_recipient`, `enrollment_send_is_explicit_and_tracks_failed_recipients_without_retry`, `dedup_cache_is_bounded_retains_two_minutes_and_includes_peer_key`; `crates/mxcat-matrix/tests/adapter_contract.rs::public_signaling_explicit_recipient_failure_and_rejection_contract`; runtime enrollment replay tests. |
| R03 | PARTIAL | `crates/mxcat-rtc/tests/webrtc_loopback.rs::signaling_fingerprint_mismatch_rejected_before_remote_description`, `negative_dtls_fingerprint_fails_handshake_before_any_stream`; direct loopback path only; relay-path negative DTLS pending live TURN fixture. |
| R04 | PASS | `crates/mxcat-rtc/tests/webrtc_loopback.rs::blocked_writer_close_and_peer_loss_wake_and_release_reservations`, `slow_consumer_is_bounded_and_receives_every_frame_once_in_order`, `cancellation_wakes_control_and_stream_waiters`; `crates/mxcat-tcp/tests/forward_tcp.rs::sending_respects_window_until_window_update`, `cancellation_wakes_blocked_forwarder_on_full_transport`; stream-state queue-budget tests. |
| R05 | PASS | `crates/mxcat-tcp/tests/forward_tcp.rs::half_close_keeps_reverse_direction_open_for_delayed_response`; runtime T11a2 `half_close_reply_after_multiple_heartbeats_keeps_lease_active`; `crates/mxcat-tcp/tests/stream_state.rs::half_close_queues_fin_after_data_and_keeps_reverse_active`. |
| R06 | PENDING-EXTERNAL | Two-machine lab with approved Matrix server and controlled ICE fixtures is unavailable. Local supporting evidence: `crates/mxcat-rtc/tests/network_policy.rs`, `crates/mxcat-runtime/tests/engine_loopback.rs` (test-only loopback backend, no broker), and RTC/TCP tests show no project-specific signaling service. |
| C01 | PASS | `crates/mxcat-cli/tests/args_contract.rs` (`listener_permutations_normalize_identically`, `connect_permutations_normalize_identically`, `global_options_work_before_and_after_the_action`, `no_long_option_abbreviation_and_equals_values`, `clap_model_and_normalize_are_usable_separately`); `crates/mxcat-cli/tests/config_output.rs::completions_man_and_help_are_offline`, `cli_permutations_and_multi_job_resolution_are_independent`; T11 help/completions smoke. |
| C02 | PASS | `crates/mxcat-cli/tests/args_contract.rs` invalid/conflict/name tests; `crates/mxcat-cli/tests/cli_binary.rs::invalid_input_and_old_two_positional_exit_2`, `ambiguous_stop_exits_5_with_ids_and_recovery`; `crates/mxcat-runtime/tests/daemon_runtime.rs::stop_selector_ambiguity_hook_and_exact_semantics`. |
| C03 | PASS | `crates/mxcat-cli/tests/config_output.rs` precedence/profile/permutation/secrets tests; `crates/mxcat-runtime/tests/daemon_runtime.rs::profile_isolation_and_invalid_profile_names`, `t02_concurrent_clients_start_one_daemon_and_run_independent_jobs`; `crates/mxcat-runtime/tests/logging_redaction.rs`; T11 smoke alpha/beta profiles and redacted env error. |
| C04 | PASS | `crates/mxcat-rtc/tests/network_policy.rs` family/relay/transport rules; `crates/mxcat-rtc/tests/webrtc_loopback.rs::family_filter_drops_remote_candidate_of_wrong_family`, `ordinary_matrix_turn_warning_continues_but_relay_only_fails_closed`; `crates/mxcat-runtime/tests/turn_refresh.rs`; `crates/mxcat-tcp/tests/endpoint_policy.rs` and session tests keep TCP endpoints unchanged. |
| C05 | PASS | `crates/mxcat-core/tests/machine_admission.rs::c05_pending_authorizer_premature_stream_cancel_late_and_stale`; `crates/mxcat-protocol/tests/messages.rs::c05_protocol_ice_batch_tracks_pair_generation_and_candidate_cap`, `c05_protocol_cancel_close_and_role_boundaries`; `crates/mxcat-tcp/tests/dial.rs::pending_admission_cannot_dial_and_opens_nothing`, `invalidated_stale_and_mismatched_authorization_fail_without_connecting`. |
| C06 | PASS | `crates/mxcat-core/tests/machine_admission.rs::c06_device_only_success_unknown_method_future_daemon_and_no_totp`; `crates/mxcat-protocol/tests/messages.rs::c06_grant_accepts_only_device_v1_and_rejects_unknown_methods`; `crates/mxcat-runtime/tests/engine_commands.rs::totp_policy_and_reserved_control_fail_closed`; `crates/mxcat-runtime/tests/ipc_contract.rs::version_feature_and_missing_feature_fail_closed`; `crates/mxcat-cli/tests/login_cli.rs::login_cli_unsupported_diagnostic_exits_without_tokens`. |
| E01 | PASS | `crates/mxcat-tcp/tests/endpoint_policy.rs::e01_role_and_selector_canonicalization`; CLI endpoint selector tests in `crates/mxcat-cli/tests/args_contract.rs`. |
| E02 | PASS | `crates/mxcat-tcp/tests/endpoint_policy.rs::e02_target_parsing_canonicalization_and_address_policy`; `crates/mxcat-cli/tests/args_contract.rs::endpoint_syntax_and_address_policy`, `invalid_ports_and_durations_are_rejected`; `hal` passes IPv6 parsing; `fwk394` IPv6 bind caveat is only `e15`. |
| E03 | PENDING-EXTERNAL | Podman is not installed in the containers. Local partial evidence is limited to CLI parse examples (`design_workflow_examples_parse`) and mock DNS pinning in `crates/mxcat-tcp/tests/endpoint_policy.rs::e07_dns_resolution_pinning_and_generation_restart`; run a DNS-enabled Podman network fixture and a published host-loopback fallback. |
| E04 | PENDING-EXTERNAL | No third machine/network namespace. Local partial evidence: `engine_loopback_e2e_byte_exact_half_close_and_status`, `t19_reserve_never_carries_destination_host_or_port`, `reserve_with_host`/`reserve_with_port` invalid fixtures, and `listener_rejects_invalid_open_credit_and_non_open_first_frame`; run a separate namespace/machine private LAN service. |
| E05 | PASS | `crates/mxcat-tcp/tests/endpoint_policy.rs::e05_source_policy_allow_from_and_lan_binding`; `crates/mxcat-tcp/tests/session_errors.rs::e05_source_denied_produces_no_stream_and_no_target_connection`, `listener_source_denied_refuses_without_target_connection`; `crates/mxcat-cli/tests/args_contract.rs::allow_from_policy_is_enforced`. |
| E06 | PARTIAL | `crates/mxcat-tcp/tests/endpoint_policy.rs::e06_interface_selection_and_address_removal` and `crates/mxcat-tcp/tests/session_forward.rs::bound_address_removal_stops_listener_and_streams` use mock interface lookup and loopback removal; real NIC address removal pending. |
| E07 | PARTIAL | `crates/mxcat-tcp/tests/endpoint_policy.rs::e07_dns_resolution_pinning_and_generation_restart` uses `MockResolver` to reject mixed/forbidden answers, pin generations, and re-resolve on restart; real DNS answer and container address change pending. |
| E08 | PASS | `crates/mxcat-tcp/tests/session_forward.rs::multiple_downstream_sockets_share_one_grant_e08`; core `multi_and_exclusive_capacity_behavior_stays_intact`, `t12_multi_clients_isolation_capacity_and_speakers`; runtime `multi_mode_two_connectors_no_cross_delivery_and_disconnect_isolation`. |

## Pending tests and gates

1. **Live Matrix login, verification, and filtered sync (T03, T04, T05, T18, T24, A01, A02, A06, A08).** Supply a disposable Matrix account and two independent devices plus an existing verified client for SAS. The ignored tests in `crates/mxcat-matrix/tests/live_matrix.rs` are gated by `MXCAT_TEST_SERVER_NAME`, `MXCAT_TEST_PASSPHRASE`, `MXCAT_TEST_USER`, `MXCAT_TEST_APPROVER_DEVICE_ID`, `MXCAT_TEST_HOMESERVER`, `MXCAT_TEST_ACCESS_TOKEN`, `MXCAT_TEST_DEVICE_ID`, and `MXCAT_TEST_LIVE=1`. Run them only with a disposable account, for example:

   ```bash
   # Replace with disposable test values; never use production credentials.
   MXCAT_TEST_SERVER_NAME=example.org MXCAT_TEST_PASSPHRASE=... MXCAT_TEST_USER=@mxcat-test:example.org \
     MXCAT_TEST_LIVE=1 cargo test -p mxcat-matrix --features sdk --locked live_auth_metadata_smoke_gated_by_environment -- --nocapture
   cargo test -p mxcat-matrix --features sdk --locked -- --ignored
   ```

   The four ignored tests are empty pending stubs; replace them with real assertions and record homeserver/Element versions and server-enforced filter observations before changing any row to `PASS`. Then run the [Getting started](getting-started.md) workflow on two machines with `mxcat login`, Element verification, `mxcat devices`, `mxcat trust`, `mxcat listen`, `mxcat connect`, and `curl`.

2. **Live encrypted signaling and delegated enrollment delivery (T05, T17, A01-A04).** With two logged-in devices on a disposable homeserver, run the enrollment request/approver/approve/deny flow, inspect Matrix to-device traffic and the local encrypted stores, confirm no room creation, no plaintext service/SDP, no transitive approver grants, and rejection/expiry/revocation behavior. Live delivery is not claimed by the loopback tests in `crates/mxcat-runtime/tests/enrollment_flow.rs`.

3. **Live TURN and STUN path (T16, T17, R03, R06).** Use a homeserver with a working Matrix TURN endpoint and a controlled lab where direct paths are blocked; test working relay, expired TURN, refresh failure, `--relay-only`, and no-relay failure, and verify no Matrix payload fallback or outside-policy endpoint. The ignored `live_turn_server_endpoint_pending` test is a stub until filled with real endpoint/expiry assertions. Capture resolver calls and UDP destinations for T16 with packet capture or fixture servers; local tests currently verify the resolved ICE policy only.

4. **OpenCode two-machine smoke (T22).** On an owned test machine and a second approved device with a disposable project, run the design section 6 manual smoke: login, `mxcat listen`, `mxcat connect`, open the exact local URL, check session list, a harmless streamed prompt, concurrent tabs, browser socket independence, and graceful stop. Record OS, Matrix SDK versions, OpenCode version, port behavior, path, setup p50/p95, first-byte time, sustained throughput, memory high-water mark, CPU, file descriptors, 100 connect/disconnect cycles, and a one-hour idle run. None of these live-network measurements were taken here.

5. **Podman and third-machine LAN (E03, E04, E06, E07).** Run the listener daemon in a Podman container on a DNS-enabled network with a named TCP fixture (`mxcat listen` by container name) and check the connector needs no container DNS; also test the published host-loopback fallback. On a separate machine or network namespace, run the private LAN service and confirm byte/half-close behavior and target-host exclusion from offers. On hosts with real NICs, remove an address during forwarding, move a container to a new address, and restart the listener generation.

6. **Suspend, queued client interrupt, and foreign local UID (T23, T24).** Suspend/resume a listener or client across lease expiry and confirm the expired session is discarded before I/O with no delayed connect. Run a second local UID attempt against the profile socket (mode 0600, `SO_PEERCRED`) and inspect logs and file modes; current coverage uses `FixedPeerUid` injection plus same-UID `SO_PEERCRED`. Confirm no `credentials.enc` or secret markers are accessible in logs or temp state.

7. **Real browser fixture (T21).** Serve the local fixture through an authorized loopback session and load it in a real browser, verifying static assets, progressive streaming updates, WebSocket echo, concurrent tabs, and independent socket teardown. The current loopback test uses a minimal RFC 6455 socket client and no browser.

8. **Android and MSRV gates.** The Android arm64 compile probe command is `cargo check --workspace --all-features --locked --target aarch64-linux-android` with NDK r27c and the environment variables from `.github/workflows/ci.yml`; run it on a host with the Android target installed and record the result. Android runtime/JNI/APK tests remain outside this repository. For MSRV, run `cargo +1.96.0 check --workspace --locked`, `cargo +1.96.0 test --workspace --locked`, and `cargo +1.96.0 check --workspace --all-features --locked`; the CI `minimum-rust` job and earlier T2b/T2c records cover this, not T11.

9. **Second-host IPv6 failure.** `fwk394` reports `/proc/sys/net/ipv6/conf/all/disable_ipv6=1`; either enable IPv6 loopback (or use an IPv6-capable host such as `hal`, where the test passes) and run `cargo test -p mxcat-tcp --locked e15_local_bind_address_in_use_and_ipv6_only --exact`, or keep documenting the `--skip` result. Do not report the skip variant as IPv6 verification.

10. **Release packaging.** No release tag, source archive, checksum set, notice bundle, or published binary exists yet. T12/packaging must produce those artifacts and verify commit attribution, license/notice contents, and source-availability statements before release.
