<!-- SPDX-FileCopyrightText: 2026 mxcat contributors -->
<!-- SPDX-License-Identifier: MPL-2.0 -->

# Verification and tests

This page summarizes current test suites, reproducible commands, validation environments, evidence, and pending gates. It records only what was exercised; unavailable hardware, providers, and live paths remain pending. Detailed security limits are in [Security](security.md), and feature contracts are in the linked documentation.

## Current suites and reproducible commands

Run from the workspace root. Use a short real temporary directory for `TMPDIR` and a separate `CARGO_TARGET_DIR` when validating a clean checkout. Tests that may reach interactive `/dev/tty` prompts should run detached with `setsid -w ... < /dev/null`; otherwise a login or passphrase smoke can wait for terminal input.

```bash
cargo metadata --locked --format-version 1
cargo check --workspace --locked
cargo test --workspace --locked
cargo test --workspace --all-features --locked
cargo test -p mxcat-core --locked
cargo test -p mxcat-protocol --locked
cargo test -p mxcat-tcp --locked
cargo test -p mxcat-matrix --features sdk --locked
cargo test -p mxcat-rtc --features webrtc-backend --locked
cargo test -p mxcat-runtime --all-features --locked
cargo test -p mxcat-cli --locked
cargo test -p mxcat-local --all-features --locked
cargo test -p mxcat-totp --all-features --locked
cargo +1.96.0 check --workspace --all-features --locked
cargo clippy --workspace --all-targets --all-features --locked -- -D warnings
cargo fmt --all -- --check
cargo fmt --manifest-path fuzz/Cargo.toml -- --check
cargo metadata --manifest-path fuzz/Cargo.toml --locked --format-version 1
RUSTDOCFLAGS="-D warnings" cargo doc --workspace --no-deps --locked
cargo build --release --locked -p mxcat-cli --bin mxcat
cargo build --release --locked -p mxcat-cli --example mxcat-man
reuse lint
python3 scripts/check-deny-targets.py
cargo deny check
(cd fuzz && cargo deny check)
bash scripts/check-docs.sh
git diff --check
```

Local-signaling feature builds and tests:

```bash
cargo test -p mxcat-cli --features local-signaling --locked --offline
cargo test -p mxcat-runtime --features local-signaling,webrtc-backend --locked --offline
cargo test -p mxcat-local --features mdns --locked
cargo build -p mxcat-cli --features local-signaling --locked --offline --bin mxcat
```

TOTP feature builds and tests:

```bash
cargo test -p mxcat-runtime --features totp-v1 --locked
cargo test -p mxcat-runtime --features totp-v1,local-signaling,webrtc-backend --locked
cargo test -p mxcat-cli --features totp-v1 --locked
cargo test -p mxcat-cli --features local-signaling --locked
cargo test -p mxcat-cli --all-features --locked
```

On hosts with IPv6 disabled, the workspace run is expected to fail only at the `e15` IPv6 loopback endpoint test (`IPv6 loopback ::1 is required`). Use the explicit skip variant and do not report it as IPv6 verification:

```bash
cargo test --workspace --locked -- --skip e15_local_bind_address_in_use_and_ipv6_only
cargo test --workspace --all-features --locked -- --skip e15_local_bind_address_in_use_and_ipv6_only
cargo test -p mxcat-tcp --locked -- --skip e15_local_bind_address_in_use_and_ipv6_only
```

Fixture and benchmark checks:

```bash
tests/local-signaling/fixture-selftest.py --out /tmp/mxcat-fixture.json
python3 tests/local-signaling/harness-selftest.py
python3 tests/local-signaling/a1_tcp_preflight.py
# Use the default-features release binary, not the feature-on debug binary above.
cargo build --release --locked -p mxcat-cli --bin mxcat
# Built source artifact path for the test script argument (not installed usage).
tests/local-signaling/feature-off-rejection.py --bin ./target/release/mxcat
bash scripts/bench-loopback.sh --help
bash scripts/bench-loopback.sh --dry-run --out /tmp/mxcat-bench-dry
bash -n scripts/bench-loopback.sh
bash tests/scripts/bench_loopback_selftest.sh
systemd-analyze verify <substituted-unit-copies>
```

Live test commands must use disposable profiles and devices only; never commit real credentials, profile IDs, request IDs, passphrases, or host logs. Example relay commands after Matrix login and approval:

```bash
mxcat listen foo -p 4096 --turn matrix
mxcat connect foo -p 8081 --turn matrix
mxcat status
mxcat stop --name foo
```

## Validation environments

| Environment | Hardware and OS | Rust and tools | Role |
|---|---|---|---|
| Documentation container | x86_64 Linux, 14 CPUs, 30 GiB RAM | rustc/cargo 1.100.1, reuse 6.3.0, cargo-deny 0.22.3 | Documentation edits, `scripts/check-docs.sh`, `reuse lint`, `git diff --check`, stale-value inspection, publication verification; no Rust build/test locally |
| Validation host A | x86_64 Linux container, 64 CPUs, ~251 GiB RAM, IPv6 loopback available | rustc/cargo 1.100.1, Rust 1.96.0 toolchain, reuse 6.3.0, cargo-deny 0.22.3, gitleaks 8.30.1 | Full build, workspace tests, gates, MSRV checks, release build and smoke, gitleaks, live listener host |
| Validation host B | x86_64 Linux container, 28 CPUs, ~125 GiB RAM, IPv6 disabled | Same toolchain and tools; workflow runs use e15 skip | Second-host full build, tests with IPv6 skip, gates, release build and smoke; live connector host |
| Android cross-check environment | Linux x86_64 with Android NDK r27c | workspace all-features compile check | Compile-only Android arm64 probe; no Android runtime, JNI, APK, or device test |

Additional environment facts:

- The workspace declares MSRV `rust-version = "1.96"` and CI pins Rust 1.96.0 for the `minimum-rust` job. `cargo +1.96.0 check --workspace --all-features --locked` passed on the validated tree.
- The `android-arm64` CI job runs `cargo check --workspace --all-features --all-targets --locked --target aarch64-linux-android` with NDK r27c. The all-targets probe type-checks tests as well as libraries/binaries and is compile-only. The CI `android-all-features` metadata gate runs `cargo metadata --locked --all-features --filter-platform aarch64-linux-android` and requires `mxcat-totp`, `mxcat-runtime`, `mxcat-cli`, `totp-rs`, `qrcode`, `argon2`, and `chacha20poly1305`; it inspects `resolve.nodes[].features/deps` to require the `mxcat-runtime`/`mxcat-cli` `totp-v1` features and normal `mxcat-runtime`->`mxcat-totp` and `mxcat-cli`->`mxcat-runtime` edges, and forbids `keyring`, `zbus`, `secret-service`, `zbus-secret-service-keyring-store`, and `mdns-sd` packages along with `mxcat-local`->`mdns-sd` and `mxcat-totp`->`keyring` resolved edges.
- The CI `host-default` metadata gate runs `cargo metadata --locked --format-version 1` and requires `mxcat-totp` while forbidding `keyring`, `zbus`, `secret-service`, `zbus-secret-service-keyring-store`, and `mdns-sd` packages, default-on `totp-v1`/`local-signaling`/`keyring` resolved features, and default `mxcat-runtime`->`mxcat-totp`/`mxcat-local` dependency edges. CI has no host all-features metadata gate, so keyring dependency presence in a host all-features graph is not gated. `tests/2fa/features.py --check-default-off` resolves cross-crate feature entries across workspace manifests, including target-scoped Linux dependency features when an optional dependency is active, and checks that `totp-v1`, `local-signaling` on `mxcat-cli`/`mxcat-runtime`, and the `mxcat-totp` `keyring` feature are not enabled by default, while `device-v1` remains the core default. The TOTP feature-off CI job prints the feature flags, including `local_signaling_default_on`; `tests/2fa/features_selftest.py` mutates temporary manifests to cover direct, forwarded, and target-scoped defaults, and `tests/2fa/metadata_gate_selftest.py` covers missing feature wiring, edges, and forbidden resolved entries.
- The `deny` CI job runs `python3 scripts/check-deny-targets.py` before `cargo deny check` for the root and `fuzz/` workspaces, asserting that every CI `--target` triple is listed in `deny.toml` `[graph].targets` with `all-features = true`.
- Running tests or login smokes from a PTY with a controlling terminal makes `/dev/tty` prompts wait; detached `setsid -w ... < /dev/null` runs avoid that test-harness artifact.
- Non-fatal Cargo manifest warnings observed during validation do not fail clippy with `-D warnings` or required gates; CI treats the repository as submitted.

## Current validation summary

### Current main validation summary

On code main `25c34299a1c29b58860672b6a903f8be7b7b68ad` (tree `dc1410d016466c2f3ce2d3db676c5fd22b019d65`, 2026-12-20), with IPv6 loopback available and no `e15` skip, the final validation ran with Rust 1.100.1 on the computeMCP HAL validation host using a fresh isolated Cargo target directory (`/home/agent/mxcat-merge-batch10-target`, removed after validation), `CARGO_BUILD_JOBS=8`, and detached `setsid` runs. This table lists only checks rerun on the final main tree; default-features workspace, per-crate, MSRV, package-release, and live gates were not rerun in that batch.

| Check | Result |
|---|---|
| `cargo test --workspace --all-features --locked` | passed; 1132 passed, 0 failed, 9 ignored (91 result lines; 143.4 s) |
| `cargo clippy --workspace --all-targets --all-features --locked -- -D warnings` | passed (70.0 s) |
| `cargo fmt --all -- --check` | passed (2.8 s) |
| `reuse lint` | passed; 369/369 files compliant (1.2 s) |
| `bash scripts/check-docs.sh` / `bash tests/scripts/check_docs_selftest.sh` | passed; 23 Markdown files, 34 metadata files (0.2 s) / selftest PASS (0.6 s) |
| `python3 tests/fuzz_corpus_selftest.py` | passed (0.0 s) |
| gitleaks 8.30.1 `dir --no-banner --redact --exit-code 1 .` | passed; 0 leaks (8.75 MB scanned, 1.5 s) |
| `cargo build --release --workspace --all-features --locked` | passed (202.8 s) |
| main push CI run `50651293904` on `25c34299` | 20/20 jobs successful (attempt 1, completed 2026-12-20T16:49:48Z) |
| `git show --check --format=` / `git diff --check` on final main | clean |

In this all-features run, 9 tests were ignored: the four live-gated `mxcat-matrix` stubs, the ignored loopback performance baseline, and four runtime mDNS integration tests gated behind `local-signaling` in `crates/mxcat-runtime/tests/local_signaling.rs`. Earlier default-features and per-crate results remain historical snapshots.

The login foreground signal-handler fix merged in `1b2e71b` (from `4696d4c`), with regression test `login_cli_ctrl_c_during_login_start_is_not_lost` in `crates/mxcat-cli/tests/login_cli.rs`. Main push CI run `50651293904` on `25c34299` completed with 20 of 20 jobs successful. The timing-sensitive login Ctrl+C tests remain under observation for new failures.

### Historical validation snapshot (commit `0c8ec606`)

On code main `0c8ec6064289712f4dd2348b3593ed200b4e8394` (tree `e42b9c969717891ec309948e080879ec8bd784dc`, 2026-12-20), with IPv6 loopback available and no `e15` skip, measured with Rust 1.100.1 on Validation host A using a fresh isolated Cargo target directory (`/home/agent/mxcat-docs-eng-target`, removed after validation) and detached `setsid` runs. This table is a historical snapshot from main `0c8ec606`; the corresponding branch was rebased onto `0ca9c8d08fa27df350f7a35eb5ddae831e7a5b35`, whose delta from `0c8ec606` is documentation and CLI test-harness refactoring only (no product Rust crate or test-count change). It is superseded by the final main `25c34299` summary above and was not rerun on final main.

| Check | Result |
|---|---|
| `cargo test --workspace --locked` | passed; 986 passed, 0 failed, 5 ignored (203 s) |
| `cargo test --workspace --all-features --locked` | passed; 1123 passed, 0 failed, 9 ignored (238 s) |
| `cargo clippy --workspace --all-targets --all-features --locked -- -D warnings` | passed (69 s) |
| `cargo fmt --all -- --check` | passed (3 s) |
| `reuse lint` | passed; 369/369 files with copyright/license metadata |
| `bash scripts/check-docs.sh` / `bash tests/scripts/check_docs_selftest.sh` | passed; 23 Markdown files, 34 metadata files / selftest PASS |
| gitleaks 8.30.1 `dir --no-banner --redact --exit-code 1 .` | passed; 0 leaks (~8.88 MB scanned) |
| `bash tests/scripts/package-release-selftest.sh`, `scripts/package-release.sh` dry-run (default, `--features`, `--all-features`) and pre-release package builds | passed; default vs all-features notice bundles differ (385 vs 436 external crates) and all-features includes optional `totp-rs`, `qrcode`, `argon2`, `keyring`, `mdns-sd`, and `zbus`; checksums verified; `--binary --all-features` produced matching notices |
| 2FA CLI-surface/feature/metadata selftests and local-signaling harness selftest | passed on the clean tree |
| main push CI run `50629951068` on `0c8ec606` | 20/20 jobs successful |
| `git diff --check` | passed before commit |

For this historical snapshot, the ignored default tests were the four live-gated `mxcat-matrix` stubs and the ignored loopback performance baseline; all-features added four runtime mDNS integration tests (gated behind `local-signaling` in `crates/mxcat-runtime/tests/local_signaling.rs`), giving 9 ignored.

### Historical validation snapshot (commit `5834b595`)

On commit `5834b59581e7da15d12b64c748b1bad5c1cd4790` (2026-12-20) with IPv6 loopback available and no `e15` skip, measured on Validation host A with a fresh isolated Cargo target directory (Rust 1.100.1). Wall times are single-run observations on a shared host and include compilation where required. This per-crate table is a historical snapshot from an earlier main; it is superseded by the later `0c8ec606` and final `25c34299` summaries above and was not rerun per crate on later commits.

| Check | Result | Wall time |
|---|---|---|
| `cargo test --workspace --locked` | passed; 797 passed, 0 failed, 5 ignored | 67 s |
| `cargo test --workspace --all-features --locked` | passed; 900 passed, 0 failed, 8 ignored | 248 s |
| `cargo test -p mxcat-runtime --locked` | passed; 265 passed, 0 failed, 1 ignored | 111 s |
| `cargo test -p mxcat-runtime --features totp-v1 --locked` | passed; 317 passed, 0 failed, 1 ignored | 169 s |
| `cargo test -p mxcat-runtime --features totp-v1,local-signaling,webrtc-backend --locked` | passed; 336 passed, 0 failed, 4 ignored | 123 s |
| `cargo test -p mxcat-runtime --all-features --locked` | passed; 336 passed, 0 failed, 4 ignored | 45 s |
| `cargo test -p mxcat-cli --locked` / `--features totp-v1` / `--features local-signaling` / `--all-features` | passed; 89, 104, 94, 109 passed respectively, 0 failed | 115 s, 114 s, 97 s, 101 s |
| `cargo test -p mxcat-totp --all-features --locked` | passed; 48 passed, 0 failed | 23 s |
| `cargo test -p mxcat-core --locked` / `-p mxcat-protocol --locked` | passed; 79 passed / 69 passed, 0 failed | 1 s / 6 s |
| `cargo test -p mxcat-rtc --locked` / `--features webrtc-backend --locked` | passed; 41 passed / 69 passed, 0 failed | 6 s / 31 s |
| `cargo test -p mxcat-matrix --features sdk --locked` | passed; 67 passed, 0 failed, 4 ignored | 123 s |
| `cargo +1.96.0 check --workspace --all-features --locked` | passed | 90 s |
| all-features clippy `-D warnings`, `cargo fmt --all -- --check`, `RUSTDOCFLAGS="-D warnings" cargo doc --workspace --no-deps --locked` | passed | 73 s, 2 s, 3 s |
| `cargo deny check` root and `fuzz/` | passed; advisories/bans/licenses/sources ok; expected unmatched-allowance warnings in fuzz | 1 s / 1 s |
| `reuse lint` | passed; 355/355 files with copyright/license metadata | 1 s |
| `bash scripts/check-docs.sh` | passed; 23 Markdown files, 33 metadata files | 1 s |
| CI secret scan (gitleaks 8.30.1) | passed in main push CI run `50572722639` on `5834b595` (20/20 jobs); local gitleaks was not rerun for this historical snapshot | not rerun locally |
| Android `android-all-features` and `host-default` metadata gates; `tests/2fa/features.py --check-default-off` | passed; Android requires `mxcat-totp`, `mxcat-runtime`, `mxcat-cli`, `totp-rs`, `qrcode`, `argon2`, `chacha20poly1305`, `mxcat-runtime=totp-v1`/`mxcat-cli=totp-v1`, and normal `mxcat-runtime`->`mxcat-totp`/`mxcat-cli`->`mxcat-runtime` edges while forbidding `keyring`, `zbus`, `secret-service`, `zbus-secret-service-keyring-store`, `mdns-sd`, and `mxcat-local`->`mdns-sd`/`mxcat-totp`->`keyring` resolved edges; host-default requires `mxcat-totp` and forbids Linux packages, default-on `totp-v1`/`local-signaling`/`keyring` features, and default `mxcat-runtime`->`mxcat-totp`/`mxcat-local` edges; no host all-features metadata gate; `features.py --check-default-off` resolves cross-crate and target-scoped entries and verifies `totp-v1`, `mxcat-cli`/`mxcat-runtime` `local-signaling`, and keyring default-off plus `device-v1` default; `features_selftest.py` and `metadata_gate_selftest.py` passed mutation/fixture cases | <1 s |
| local-signaling and 2FA fixture, leak, private-input, policy, runbook, and provenance self-checks | passed; synthetic fixtures only, repository leak scan 0 findings | 1–4 s |
| `git diff --check` | passed; clean worktree | <1 s |

For this historical snapshot, the ignored default tests were the four live-gated `mxcat-matrix` stubs and the ignored loopback performance baseline; all-features added three runtime mDNS integration tests that require a multicast-capable private IPv4 interface. No persistent failure was reproduced in this historical snapshot. Earlier validation attempts on short-lived branches are superseded by the integrated summaries.

### Live Matrix, relay, SSH, and network evidence

Live testing used fresh mxcat profiles on one Matrix account and an existing verified Element session for verification. Logs, profile stores, request IDs, device IDs, and passphrases stayed outside the repository; no real identifiers are reproduced here.

- **Onboarding and verification:** fresh profiles completed device-code OAuth login through the CLI and showed the default device display name; the follow-up device-name change removed the profile from the default, so the default is `mxcat on <hostname>` (sanitized hostname, fallback `mxcat`), with `--device-name NAME`, `MXCAT_DEVICE_NAME`, and `[login] device_name` precedence covered by validation tests. Element SAS verification used one outgoing `mxcat verify --device` request at a time against the Element session Device ID from Device overview. A Chrome Element session worked; Android Element X repeatedly accepted the request but stalled after start acceptance without SAS symbols, ending in timeout or cancellation and leaving the device unverified. Parallel SAS requests cancel each other.
- **Trust refresh and verification:** a concurrent trust refresh caused one `TRUST_REQUIRED: device trust state changed during refresh; retry`; refreshing with `mxcat devices` and re-running verify once succeeded. Own-device directory verification follows the same account cross-signing requirement as peer devices; the own profile reports `verified=true` only after cross-signing verification completes, and `mxcat trust` rejects the current device.
- **Delegated request-access:** a verified requester that already trusted the listener locally sent `request-access` to the listener; a configured verified admin approved it; the listener persisted the approval; audits recorded requested/approved/confirmed; live delivery completed in about 8.3 s. A fourth new device completed the same flow in about 20.8 s. The listener did not need to pre-approve the requester. The requester must be verified and locally trust the listener. A live-run CLI printed request-ID mismatch was fixed so CLI, approver, audit, and confirmation use the canonical enrollment message ID; malformed or replayed IDs are rejected. Live deny, multi-device race, and SDK recipient-failure behavior remain untested.
- **TURN relay:** `mxcat listen foo -p 4096 --turn matrix` and `mxcat connect foo --turn matrix` selected `path=relay` through homeserver-provided TURN while direct UDP between container public endpoints was blocked. DTLS fingerprints were verified, `HELLO`/`READY` were accepted, and 0B, 1B, 1 KiB, 64 KiB, 1 MiB, two concurrent 8 MiB, and 64 MiB transfers matched exact byte sizes and SHA-256 hashes. Recorded timings: 0B 0.187 s; 1B 0.186 s; 1 KiB 0.186 s; 64 KiB 0.434 s; 1 MiB 1.206 s; 8 MiB 8.211 s; second concurrent 8 MiB 8.191 s (concurrent pair 8.5239 s/8.5731 s, wall 8.5866 s, `streams=2`); 64 MiB 64.326 s. `stop` cleaned up jobs.
- **SSH over the tunnel:** a temporary sshd was reached through the relayed connector; `ssh` returned `MXCAT_SSH_OK` (exit 0, ~1.59 s), and `scp -O` uploaded 4096 bytes matching the local hash (~1.83 s). Default `scp` failed with "subsystem request failed" because the temporary sshd had no SFTP subsystem, so `scp -O` was used. Temporary sshd/config/key artifacts were removed after the test.
- **STUN-only direct failure and NAT proof:** with TURN disabled, both peers gathered host and server-reflexive candidates but no selected path was established and the requester ended `NEGOTIATION_FAILED` with a handshake timeout. An independent non-mxcat Python STUN/UDP probe showed port-preserving STUN mappings on both hosts, 0 packets received in either direction, 0 received under simultaneous hole punching, and ICMP port unreachable toward mapped endpoints; Docker/NAT isolation in that environment requires TURN. Matrix TURN was used because the profiles were logged in to that homeserver; other TURN providers were not tested. A TURN relay sees relayed volume and endpoint metadata, not the DTLS-encrypted payload.
- **Pending live paths:** exact homeserver and Element versions were not recorded, so server/client compatibility remains partial. Browser PKCE, live filtered-sync request shape and server enforcement, live device-directory refresh/revocation, live deny and multi-device race, SDK recipient-failure behavior, live OAuth refresh and terminal revocation propagation, live TURN credential expiry/refresh and relay-only, live interactive STUN/TURN disclosure confirmation, a controlled STUN/TURN lab, public STUN direct traversal, negative DTLS over a live relay, two-machine OpenCode/browser behavior, Podman/third-host/NIC-DNS, real OS suspend/resume, foreign-UID process checks, live systemd user-manager behavior, two-host/one-hour performance, Android runtime, and release publication remain untested. A live final-binary smoke remains pending external credentials and a disposable unlocked profile; live evidence remains scoped to the recorded campaign.

### Local signaling evidence

- Fixture self-check, TCP preflight, feature-off rejection, and direct loopback discovery cases passed with disposable identities and isolated profiles. Production validation rejects client test-harness fields, port zero, and loopback ICE interfaces; in-process runtime tests use the hidden daemon test harness.
- Same-host private-IP CLI direct listen/connect passed on a validation host with explicit nonzero signaling and downstream ports, separate isolated profiles, and a disposable fixture: a 126,976-byte HTTP transfer matched SHA-256 in 52 ms; both jobs reached `active` with `backend=direct`, `principal_kind=local`, `path=direct`, selected host/host pair evidence, and zero credential/approval files. The earlier same-host run recorded a 118,784-byte transfer matching SHA-256 in 59–65 ms.
- A socket-gated real mDNS CLI smoke passed on a multicast-capable private IPv4 interface with read-only Avahi detection and target connections 0. No public STUN, TURN, Matrix login, SDK sync, or live Matrix claim is involved.
- Namespace and rootless Podman/DNS lab runs remain gated or pending on suitable isolated runners; loopback cannot certify the real WebRTC path, and cross-host tests between non-routable validation hosts skip. Evidence records PASS, FAIL, or SKIP with reason, feature set, OS, and tool versions; an available runner that fails an assertion is a FAIL.

### TOTP evidence

- `mxcat-totp` crate tests, core/protocol TOTP contract tests, feature-gated runtime tests, and feature-gated CLI tests cover RFC 6238 vectors, QR generation/decoding, private-frame QR delivery, stdin LF/CRLF/EOF and malformed input, no-read-before-challenge, timeout/late approval, attempt exhaustion, delivery-failure consumption, shared-profile replay, rotation/rollback, clock-jump warnings, rate thresholds, pending-seed expiry, keyring/passphrase backend rules, private IPC, policy locks, and feature-off rejection.
- The fixture matrix with the feature-on binary recorded 9 PASS and 5 explicit SKIPs. PASS entries covered RFC vectors, rotation/failure preservation, device-only and TOTP client/policy combinations, timeout/late approval, shared-profile replay, clock drift/rollback, rate thresholds, restart/locked vault/stale daemon policy, and rotate/revoke/lock/cancel during pending verification. SKIPs were manual external Google Authenticator entry, the positive interactive controlling-terminal echo-off path, live Matrix/shell-history/panic capture, the runtime browser/multi-client takeover harness, and Android lifecycle. The feature-off matrix records only RFC vectors and skips feature-on evidence.
- Fixtures and leak checks use public synthetic RFC 6238 vectors, clearly marked test-only passphrases, and temporary directories; repository generated-secret checks and artifact leak scans reported 0 findings. Deterministic tests use fake keyring backends and injected clocks.
- No live TOTP enrollment, live Matrix challenge, or Android lifecycle evidence exists. Android lifecycle remains pending.

### Local SDK persistence and credential serialization

- A deterministic local mock-homeserver and SQLite harness in `crates/mxcat-matrix/src/sdk.rs` verified `matrix-sdk` 0.21 ordering without a live Matrix server or external network. `sdk_store_persistence_completes_before_callbacks` observes the sync token already persisted in SQLite inside the to-device callback. `sdk_persists_hostile_room_before_callbacks_and_guard_poisons_after` returns a room join and a custom to-device event from the local mock homeserver; the callback observes room metadata and `m.room.name` state already persisted in SQLite, and only afterwards the sync plan returns `Privacy(RoomContent)` and writes the privacy poison marker. The post-sync guard therefore runs after automatic SDK persistence and cannot prevent hostile room content or metadata from reaching SDK SQLite. It still poisons the session and stops further sync and live operations; live server/store inspection and restart timeline remain pending.
- Credential mutation, restore, logout, and refresh persistence have deterministic barrier and mock-clock tests covering observed-generation deletion, concurrent fresh login versus logout/fail-closed deletion, stale restore discard, per-install session generations, terminal status reset, pre-expiry and past-deadline refresh scheduling, transient retention, missing-refresh-token and terminal revocation fail-closed behavior, persistence without plaintext tokens, and scheduler shutdown. Live OAuth refresh and revocation propagation remain pending.

### Release-binary checks

- The older `v0.1.0` release binary built once on both validation hosts and passed an offline smoke (version/help, completions, man page, retired two-positional rejection, doctor/status JSON, strict-isolation refusal, external-STUN disclosure refusal, host-only `LOGIN_REQUIRED`, no leftover daemon or socket), but that binary and tag predate local signaling and TOTP.
- Release packaging was validated on the earlier code tree at `0c8ec606` (historical; not rerun on final main `25c34299`) without publishing: default and `--all-features` packages (385 vs 436 external crates in that snapshot) produced distinct notice bundles containing the optional TOTP/local-signaling crates, verified binary `--version`/`--help`, deterministic archive layout, and passing `sha256sum -c`; the `--binary --all-features` path produced matching notices. A full current-tree live release smoke remains pending external credentials and a disposable unlocked profile. No GitHub Release is published; release asset upload is blocked, and the tag has not been moved.

## Capability traceability

Status meanings: `PASS` means automated local/loopback/mock evidence covers the listed behavior; `PARTIAL` means local evidence exists and some live behavior was exercised, but a required observation or external gate remains; `PENDING-EXTERNAL` means required setup was unavailable.

| Capability | Status | Evidence and remaining gate |
|---|---|---|
| Build, CLI, config, JSON, IPC, profiles | PASS | CLI argument/config/output/IPC tests, offline help/completions/man checks, daemon auto-start and profile isolation, and final smoke checks. |
| Core discovery, admission, lease, failover, authorization | PASS | Deterministic core reducer tests, delivery/trust/revocation tests, and loopback engine tests. |
| TCP forwarding, half-close, credit, limits, endpoint/DNS/source policy | PASS; PARTIAL live topology | TCP protocol/stream/session tests, 64 MiB loopback relay hash tests, and endpoint/DNS/interface/source-policy tests. Real NIC address removal, real DNS/container address change, Podman DNS, and third-machine/network-namespace service tests remain pending. |
| Matrix login, verification, approval, delegated enrollment, filtered sync | PARTIAL | Loopback/mock login/verification/enrollment tests and live device-code login, device naming, Element SAS (Chrome; Android Element X caveat), trust retry, mutual trust, request-access/approver delivery, and audit persistence. Exact homeserver/Element versions, browser PKCE, live filtered-sync shape/enforcement, live privacy room-marker/store inspection, device-directory refresh, live deny/multi-device race, SDK recipient-failure behavior, live OAuth refresh/revocation, and live-gated stubs remain pending. |
| WebRTC DTLS, relay, STUN/TURN, disclosure | PARTIAL | Loopback WebRTC/negative-DTLS tests, network policy (including IPv4-mapped IPv6 normalization, credential redaction, `turns:` rejection, and case-insensitive TURN parsing), relay-only fail-closed, TURN refresh tests including real-stack driver application and empty-replacement fail-closed behavior, disclosure tests, and live relayed transfers/file/SSH with STUN-only failure and independent NAT proof. Live interactive disclosure, controlled STUN/TURN lab, live TURN expiry/refresh and relay-only, negative DTLS over relay, public STUN direct traversal, and general NAT traversal remain pending. |
| Profile store, passphrase unlock, revocation marker, OAuth refresh scheduling | PASS; live pending | Store permissions/atomicity/poison/barrier/mock-clock tests; live restart/passphrase unlock was exercised. Live OAuth refresh/revocation propagation and real foreign-UID process checks remain pending; no OS keyring backend exists for the Matrix profile store. |
| Local signaling | PARTIAL | Fixture self-check, feature-off rejection, direct loopback discovery, same-host private-IP direct E2E, and real mDNS smoke passed. Namespace and rootless Podman/DNS labs remain gated or pending; loopback and private-host tests cannot certify every WebRTC path. |
| TOTP feature | PARTIAL | Feature-off/on crate/runtime/CLI tests, synthetic fixtures, leak scan, matrix local PASS entries, and 5 explicit SKIPs (manual external authenticator entry, positive interactive TTY path, live Matrix/shell/panic capture, runtime browser takeover, Android lifecycle). No live TOTP enrollment/challenge or Android lifecycle evidence exists. |
| Android | PENDING-EXTERNAL | Workspace arm64 compile probe only; no app, FFI/UniFFI crate, JNI, APK, Keystore, lifecycle, or device test. |
| Performance and systemd | PARTIAL | Loopback benchmark baseline recorded in [Performance](performance.md); ad-hoc live two-host relay timings recorded above; example units statically checked with `systemd-analyze verify` when available and CLI static assertions for daemon binding, connect-only idempotent stop, no-auto-start environment handling, executable-path consistency, and effective-only hardening. Full two-host percentile/resource measurement, one-hour soak, live systemd user-manager behavior, restart timing, and headless unlock remain pending. |
| Packaging/release | PENDING-EXTERNAL | Packaging automation, feature-set-aware manifests/notices, man-page generation, and checksum verification prepared and validated for default and `--all-features` packages; existing v0.1.0 tag predates local signaling and TOTP, no new tag or GitHub Release exists, and release asset upload is blocked. |
| MSRV, arm64 cross-build, fuzzing | PASS for compile/smoke; extended pending | Rust 1.96.0 all-features check passed and CI pins it; Linux arm64 all-features `cargo check` exited 0; fuzz targets built and completed short smoke runs with no crashes. Extended fuzz campaigns and arm64 runtime/hardware tests remain pending. |

## Pending tests and gates

1. **Live Matrix and privacy checks.** Record exact homeserver and Element versions to close the compatibility record. With disposable accounts/devices, test live deny, multi-device race, SDK recipient-failure behavior, live-gated request/approver flows, Element X SAS compatibility, live OAuth refresh and terminal revocation, live mismatched SAS and revoked-device flows, captured filtered-sync request shape, server enforcement, device-directory refresh, and live room-marker/store inspection. The four live-gated `mxcat-matrix` tests remain empty ignored stubs; fill them with assertions before relying on them. A live final-binary smoke remains pending external credentials and a disposable unlocked profile.
2. **Controlled TURN/STUN lab and relay failure modes.** Basic relay through homeserver-provided TURN worked while direct UDP between container public endpoints was blocked; 0B through 64 MiB/concurrent transfers and SSH/`scp -O` matched. STUN-only direct negotiation failed (host and server-reflexive candidates gathered, handshake timeout), and an independent UDP/STUN probe received 0 packets both ways with ICMP port unreachable. Still required in a controlled lab: live interactive STUN/TURN disclosure confirmation with configured-host/packet-capture verification, live TURN credential expiry and pre-expiry refresh, refresh-failure warning fallback, live `--relay-only` fail-closed behavior, negative DTLS over relay, no-relay `NO_ICE_PATH`, packet capture of resolver calls and UDP destinations, general direct-path NAT traversal, and confirmation that no Matrix payload fallback or outside-policy endpoint is used.
3. **OpenCode two-machine smoke and external performance.** OpenCode is not installed in the validation environment. On an owned test machine and a second approved device with a disposable project, run the manual login/listen/connect/browser smoke and record OS, Matrix SDK versions, OpenCode version, port behavior, path, setup p50/p95, first-byte time, sustained throughput, memory high-water mark, CPU, file descriptors, 100 connect/disconnect cycles, and a one-hour idle run. The loopback baseline is in [Performance](performance.md); full two-host percentile/resource measurements and one-hour soak remain pending (ad-hoc live relay transfer timings are recorded above and are not comparable to the loopback baseline).
4. **Podman, third-machine LAN, real NIC and DNS changes.** Run the listener daemon in a Podman container on a DNS-enabled network with a named TCP fixture (`mxcat listen` by container name) and check the connector needs no container DNS; also test the published host-loopback fallback. On a separate machine or network namespace, run a private LAN service and confirm byte/half-close behavior and target-host exclusion from offers. On hosts with real NICs, remove an address during forwarding, move a container to a new address, and restart the listener generation.
5. **Suspend, queued client interrupt, and foreign local UID.** Deterministic simulated suspend coverage passes with the `CLOCK_BOOTTIME` suspend-aware clock, overdue-before-dispatch check, and TCP accept/forward expiry guards. Still required: suspend/resume a real Linux listener or client across lease expiry and confirm the expired session is discarded before I/O with no delayed connect. Run a second local UID attempt against the profile socket (mode `0600`, `SO_PEERCRED`) and inspect logs and file modes; current coverage uses injected peer-UID values plus same-UID `SO_PEERCRED`.
6. **Real browser fixture.** Serve the local fixture through an authorized session and load it in a real browser, verifying static assets, progressive streaming updates, WebSocket echo, concurrent tabs, and independent socket teardown. The current loopback test uses a minimal RFC 6455 socket client and no browser.
7. **Android, Linux arm64, fuzzing, and MSRV gates.** The Android compile probe command is `cargo check --workspace --all-features --locked --target aarch64-linux-android` with NDK r27c; it passed locally during implementation and the CI job repeats it. It was not rerun during final documentation checks, and Android runtime/JNI/APK tests remain outside this repository. Live Android Element X accepted an SAS request but stalled after start acceptance without SAS symbols (Chrome Element worked); that compatibility caveat remains pending. The TOTP matrix's five manual/external SKIPs and cross-host local-signaling labs remain pending or gated. Linux arm64 cross-build and protocol fuzz smoke ran locally; extended fuzzing campaigns remain pending.
8. **IPv6 and transient timing.** On IPv6-disabled validation hosts, workspace runs use the documented `e15` skip; do not report the skip as IPv6 verification. Enable IPv6 loopback or use an IPv6-capable host and run `cargo test -p mxcat-tcp --locked e15_local_bind_address_in_use_and_ipv6_only --exact`. The login foreground signal-handler fix merged in `1b2e71b` with regression test `login_cli_ctrl_c_during_login_start_is_not_lost`; main push CI run `50651293904` on `25c34299` completed successfully with 20 of 20 jobs. Keep the timing-sensitive login Ctrl+C tests under observation for new failures.
9. **Release packaging and publication.** Packaging automation, the man-page example, the feature-set-aware notice/license generator, and the procedure are prepared in `scripts/package-release.sh`, `crates/mxcat-cli/examples/mxcat-man.rs`, and [Release packaging](release.md). Default and `--all-features` packaging produce distinct notice bundles with the matching optional crates, and both are validated for pre-release preparation; packaging itself never tags or publishes. The existing v0.1.0 tag predates local signaling and TOTP; it was not moved, no new tag exists for the current tree, and no published GitHub Release or artifact exists because release asset upload is still blocked. A live final-binary smoke remains pending external credentials. A controller-side version/tag decision and a working upload route are required.
10. **Local signaling lab execution.** Feature-off rejection and direct loopback discovery execute with real binaries; production validation rejects client test-harness fields, port zero, and loopback ICE interfaces. Socket-gated real mDNS CLI smoke passed on an eligible private interface. Still pending or gated: namespace execution on an approved disposable VM/runner and rootless Podman/Podman DNS execution with pinned images; broader private-IP lab runs also remain pending. Loopback and same-host results cannot certify all WebRTC paths, and no Matrix-free pass substitutes for live Matrix verification.

## Security hardening coverage

Security hardening tests cover: locked-vault sticky-policy fail-open, non-atomic binding/policy updates and active-service TOCTOU, stale/forged anchor rollback, secrets in generic JSON IPC, `SecretText` serialization and unzeroized secret buffers, keyring possession-only administrative reauthentication, TTY echo restoration on signals, post-consume authorization/grant races, duplicate JSON keys in control/IPC decoders, and the CLI `request-access` canonical request-ID mismatch. Deterministic regression coverage includes locked-vault/policy mismatch fail-closed behavior, stale/forged anchor fail-closed behavior, keyring admin rejection with passphrase-vault requirement, PTY signal echo restoration, private-frame and duplicate-key tests, serialized bind/listen and active-service refusal, atomic rollback on save failure, stored-TOTP-policy rejection by device authorization, job/nonce/connection-bound TOTP responses, rotation waiting for grant, canonical request IDs, and protocol/core duplicate-key and zeroization tests. Post-validation hardening tests also cover full SHA-256 device-key fingerprint binding across approvals, sender authentication, enrollment bindings, policies, and authorizer reuse with fail-closed rejection of legacy short-fingerprint approval files; account binding and live-session identity coherence; non-transitive direct approver authority and transitive revocation cleanup; SAS key/session-generation binding and terminal Done cleanup; private IPC canonical-envelope/capacity/zeroizing-read checks; shared queue budgets and local lease nonces; TOTP/TTY/QR edge cases; and Matrix replay/store/atomic-write safety. Residual limits remain: no live TOTP/Matrix/Android evidence, fake keyring backends, whole-home backup restore can restore an old anchor, enrollment QR TTY enforcement is client-side, and same-UID isolation relies on OS permissions.
