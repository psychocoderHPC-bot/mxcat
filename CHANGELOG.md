<!-- SPDX-FileCopyrightText: 2026 mxcat contributors -->
<!-- SPDX-License-Identifier: MPL-2.0 -->

# Changelog

All notable changes to mxcat are recorded in this file. The project is pre-release: no version has been tagged and no binary or source archive artifact exists yet. Items under Unreleased describe the current repository snapshot, including the sync, login, TURN, and enrollment work; final release-binary/two-host validation and live Matrix/TURN/Android verification remain pending.

## Unreleased

### Added

- MPL-2.0 Cargo workspace with eight members: `mxcat-cli`, `mxcat-core`, `mxcat-matrix`, `mxcat-protocol`, `mxcat-rtc`, `mxcat-runtime`, `mxcat-tcp`, and `tools/feasibility`; edition 2024, resolver 3, MSRV `rust-version = "1.96"` (CI checks Rust 1.96.0; Rust 1.96.0 check/test evidence was recorded in T2b/T2c), and binary name `mxcat`.
- Locked dependency graph in `Cargo.lock` (513 package entries: 8 workspace crates and 505 external crates.io packages), with pinned `matrix-sdk` 0.21.0 and `webrtc` 0.21.4 behind production default features, bundled SQLite 3.54.1 compiled through `cc`, and dependency policy in [docs/dependencies.md](docs/dependencies.md).
- Canonical MPL-2.0 license text in `LICENSES/MPL-2.0.txt`, top-level [LICENSE](LICENSE), and REUSE 3.3 metadata.
- `mxcat-protocol`: validated service and enrollment message schemas, SDP fragment/reassembly validation with SHA-256, DTLS fingerprint validation, binary DataChannel frame codec and credit accounting, bounded limits, and JSON/frame fixtures; unified enrollment schema shared with the Matrix adapter.
- Separate `fuzz/` cargo-fuzz workspace with reviewed `frame_decode`, `message_decode`, and `enrollment_decode` targets over `mxcat-protocol`, committed seed corpus, and bounded 60-second CI smoke runs.
- `mxcat-core`: deterministic session reducer with discovery, admission, lease/heartbeat/suspect, failover, sync grace, `device-v1` authorization boundary, and stable error/exit mapping.
- `mxcat-matrix`: pinned Matrix SDK adapter, canonical filtered-sync privacy guard, explicit HTTPS homeserver override that skips well-known and validates host binding, passphrase-encrypted fail-closed file store, device directory/verification/trust/revocation, delegated enrollment state, Matrix TURN credential fetch/refresh validation, OAuth device-code support, browser PKCE login support with loopback callback, and encrypted session restore.
- `mxcat-rtc`: pinned WebRTC adapter with DTLS fingerprint verification, 128 KiB per-channel send buffer, bounded channels/queues, selected-path statistics, STUN/TURN/relay-only/IP-family policy, and real-stack loopback tests including negative DTLS checks.
- `mxcat-tcp`: endpoint parsing and application address policy, DNS pinning, interface/source-CIDR policy, authorized pinned target dialing, credit/flow control, TCP half-close, queue budgets, and session listener/connector multiplexing.
- `mxcat-runtime`: per-profile daemon, exclusive profile lock, private Unix IPC with `SO_PEERCRED`, 64 KiB framed protocol/version/capability checks, redacted logging, production engine composition, loopback E2E forwarding tests, interactive login with `auth_metadata` selection (device authorization preferred, browser PKCE loopback fallback, legacy SSO diagnostic), explicit homeserver override, passphrase unlock prompt integration, credential schema v2 with serialized OAuth session material (v1 readable), session restore, single filtered classic sync owner with canonical plan revalidation, transient backoff, sync-failure admission stop and 120s grace control-plane events, trust refresh on restore and device updates, privacy-poison shutdown, pre-expiry Matrix TURN refresh scheduling, encrypted enrollment send/receive transport with authenticated sender checks/deduplication and remote approver flow, bounded `audit.json` log (max 512 records), and single-owner refresh/terminal-revocation primitives.
- `mxcat-cli`: clap command model, ordering and endpoint validation, config/env/CLI precedence with named profiles, schema-1 JSON output, exit-code mapping, shell completions, man-page generation functions, daemon auto-start, IPC commands, `/dev/tty` echo-off passphrase prompt, login method/URL/user-code handling, polling/cancellation/expiry/denial handling, enrollment/approval commands, and foreground listen/connect signal/detach behavior.
- CI workflow covering formatting, workspace check, clippy, tests, documentation build, release binary build, REUSE lint, cargo-deny, secret scan, documentation checks, an Android arm64 workspace compile probe with NDK r27c, a Linux arm64 cross-build job pinned to `aarch64-unknown-linux-gnu` with the cross gcc toolchain, and a bounded cargo-fuzz protocol smoke job; all actions pinned to full commit SHAs. The Android arm64 all-features compile probe passed locally with NDK r27c (compile-only; no app, JNI, APK, or device test), and the Linux arm64 all-features `cargo check` exited 0 locally.
- Documentation: [README](README.md), [CLI reference](docs/cli.md), [getting started](docs/getting-started.md), [authentication and approval](docs/authentication.md), [networking](docs/networking.md), [protocol v1](docs/protocol-v1.md), [security](docs/security.md), [Android milestone](docs/android.md), [dependencies](docs/dependencies.md), [contributing](CONTRIBUTING.md), and [security policy](SECURITY.md).
- Example configuration in [examples/config.toml](examples/config.toml) with `[ice]`, `[session]`, `[discovery]`, `[log]`, and `[profiles.<name>]` tables; synthetic local HTTP fixture in [examples/local-http-demo.sh](examples/local-http-demo.sh); documentation checker `scripts/check-docs.sh`.

### Changed

- Documentation now describes the implemented filtered sync loop, auth-metadata login selection with browser PKCE fallback, explicit homeserver override, pre-expiry TURN refresh, encrypted enrollment transport with remote approver flow and bounded audit log, and accurate verified-versus-pending evidence. Stale claims that the CLI/engine were an early scaffold or that these features were unwired were removed.
- README quick start still leads with the copy-paste clone/build command, passphrase/login flow, Element verification, trust fingerprint, and two-machine listen/connect commands; status and limitations now match the implemented snapshot while keeping live Matrix/TURN/Android gaps explicit.
- CLI reference documents actual help output, man-page/completions generation, full command/option reference, ordering rules, precedence, exit statuses, JSON schema 1, concurrent jobs/profiles/IPC, login/unlock flows, enrollment transport, and config examples.
- Documentation no longer claims a Secret Service keyring backend, live delegated-enrollment delivery, live TURN relay, live Matrix sync/enrollment, system SQLite dependency, or live Matrix/STUN/TURN results. It states that the behavior guard checks after the sync response and no persistence-before-callback test exists.
- Encrypted credential store schema version 2 persists serialized SDK OAuth session material and restores live sessions over peer-verified IPC after passphrase unlock; version 1 records remain readable. Private state also includes bounded `audit.json`.
- Protocol v1 custom Matrix event namespace finalized to the application-owned reverse-DNS value `de.hzdr.mxcat.v1` (`de.hzdr.mxcat.v1.signal` and `de.hzdr.mxcat.v1.enrollment`), adopted from controller institutional reverse DNS and centralized in `mxcat_matrix::event_namespace`; the wire strings are fixed for protocol v1, not user-configurable, and validated by namespace and retired-prefix regression tests.

### Validation recorded for this snapshot

- Worker-recorded targeted logs for the sync/TURN/enrollment branches (`T8b2b1`, `T8b2b2a`, `T8b2b2b`; latest local commit `d2bcb6f`) record `mxcat-protocol` 49 tests, `mxcat-matrix` 43 passed plus 4 live-gated ignored tests, `mxcat-runtime` 81 tests (including `sync_loop` 8, `turn_refresh` 4, `enrollment_flow` 6, `store_safety` 11, and loopback engine E2E), and `mxcat-cli` 43 tests passing across targeted per-crate suites. Clippy (`-D warnings`), rustfmt, REUSE lint, and `git diff --check` passed in those worker runs.
- Earlier full-workspace validation at `cbe5c24` recorded 319 passed and 4 live-gated ignored tests. Worker logs at `96d21e1` recorded `mxcat-cli` 41 and `mxcat-runtime` 51 tests passing with default and all-features builds. Full-workspace, release-binary, two-host, and documentation validation at the combined snapshot remain for T11.
- CI includes the Android arm64 workspace compile probe; the same probe passed locally with NDK r27c during T2c. This is a compile check, not an Android app/runtime/JNI/APK test.
- CI-2/CI-3 validation on branch `mxcat/ci-arm64-fuzz` (base `2d62bb7`) recorded the Linux arm64 all-features cross-check exiting 0 locally (Rust 1.100.1, `gcc-aarch64-linux-gnu` 13.3.0, compile-only), `cargo test -p mxcat-protocol --locked` passing 49 tests, the fuzz workspace locked metadata/format checks, `cargo +nightly fuzz build`, and 5-second local smokes for all three fuzz targets with no crashes (no 60-second CI run or extended campaign).
- The workspace declares MSRV 1.96 and CI pins Rust 1.96.0; recorded Rust 1.96.0 check/test measurements are in [docs/dependencies.md](docs/dependencies.md).

### Pending

- Live Matrix account login (device-code and browser PKCE), Element cross-signing verification, filtered `/sync` HTTP request shape and server enforcement, device-directory refresh, trust/revocation, encrypted to-device protocol signaling, and sync-failure recovery on a real homeserver and disposable devices.
- Live encrypted delegated-enrollment delivery between real devices and SDK recipient-failure behavior; transport, remote approver flow, audit persistence, and approve/deny logic are wired and loopback-tested. Live-gated `mxcat-matrix` tests remain ignored/pending.
- Live public STUN, live Matrix TURN relay/relay-only and provider expiry behavior, NAT traversal, and two-machine OpenCode/browser smoke.
- Android app, UniFFI/FFI crate, Gradle project, Keystore integration, lifecycle code, and APK.
- Final release-binary smoke tests, two-host validation, test-matrix report (T11), and release packaging/tag/checksums/notices.
- GitHub Actions execution of the new Linux arm64 cross-build and protocol fuzz jobs and extended fuzzing campaigns; local validation covers the arm64 cross-check and short fuzz smokes only.

### Known limitations

- Linux v1 is the only runtime target; Android is a future milestone with no FFI crate, app, or APK. The arm64 workspace compile probe passed locally with NDK r27c and is repeated by the CI job. The Linux arm64 CI job is a cross-compile check only, not an arm64 runtime or hardware test.
- TOTP two-factor authentication is deferred. The v1 authorization boundary reserves `2fa`, `--2fa`, `--2fa-stdin`, and `totp-v1` and rejects them until implemented; there is no dependency on TOTP in v1.
- No OS keyring/Secret Service backend is implemented. The passphrase-backed encrypted file store is a self-contained PBKDF2-HMAC-SHA256/HMAC-SHA256 construction, not a reviewed AEAD/keyring design; `/dev/tty` echo-off prompts are required for login/unlock and non-interactive locked use fails closed. The daemon keeps derived key material in memory until exit.
- Login selects device authorization (preferred) or browser PKCE (loopback callback) from `auth_metadata`; legacy SSO is unavailable in this SDK build and returns `LOGIN_UNSUPPORTED`. Device-code display polling is fixed at 5 seconds in the production backend, browser PKCE display polling is 1 second with a 600-second expiry, and neither live path is verified.
- Explicit `--homeserver` URLs are validated as HTTPS without credentials/query/fragment with a host equal to the server-name host or a subdomain beneath it; a valid override skips well-known and is checked against the effective SDK homeserver. Live use is unverified.
- The CLI/config parser accepts `stun:` and `stuns:` syntax; the current RTC network policy validates only `stun:` URIs. No interactive pre-gathering STUN/TURN disclosure prompt is wired.
- The broad OAuth scope warning text is defined in the privacy module but is not rendered by the login CLI; `mxcat doctor` does not report effective account or privacy mode; there is no server-enforced isolation mode or generic-token refusal option.
- Filtered sync runs with the canonical filter on every request, including restart and reconnect, and a violation poisons the session until a fresh store is used; the guard checks after the sync response, so SDK storage may process a hostile response before rejection and no persistence-before-callback test exists. Live homeserver enforcement is unverified.
- Single-owner OAuth session refresh is implemented/tested as a primitive, but automatic refresh scheduling before token expiry is not wired into the daemon.
- No release tag, matching source archive, binary package, checksum set, or notice bundle has been produced.
- One Matrix account with verified devices is required. Standard Matrix login grants broad Client-Server access; filtered sync is not a permission boundary, and a dedicated Matrix account is recommended for strict isolation.
- Exclusive listeners admit one client session; busy clients wait on the client up to the wait budget. Forced takeover is not supported.
- Public and wildcard binds, peer-chosen targets, arbitrary UDP, SOCKS, transparent VPN, raw Matrix payload transport, automatic background reconnection after ownership loss, and persistent global service registration are excluded from v1.
- The default public STUN service is a third-party dependency with no availability guarantee. Direct paths can fail on restrictive NAT or blocked UDP; without a usable authorized relay mxcat reports `NO_ICE_PATH`.
- Browser Host/Origin, redirects, cookies, and certificate-name assumptions can fail across forwarded ports. Application TLS and authentication remain required.
- Peak memory under sustained load and two-host performance have not been measured; protocol fuzzing in CI is bounded 60-second smoke coverage, not an extended campaign or a guarantee of bug-free decoders.

### Security

- No advisory or vulnerability status is claimed here. See [docs/security.md](docs/security.md) for the threat model and residual risks, [docs/dependencies.md](docs/dependencies.md) for locked dependency policy and advisory checks, and [SECURITY.md](SECURITY.md) for the private reporting route.
