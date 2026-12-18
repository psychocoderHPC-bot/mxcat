<!-- SPDX-FileCopyrightText: 2026 mxcat contributors -->
<!-- SPDX-License-Identifier: MPL-2.0 -->

# Changelog

All notable changes to mxcat are recorded in this file. The project is pre-release: no version has been tagged and no binary or source archive artifact exists yet. Items under Unreleased describe the current repository snapshot; final release-binary/two-host validation and live Matrix/TURN/Android verification are still pending.

## Unreleased

### Added

- MPL-2.0 Cargo workspace with eight members: `mxcat-cli`, `mxcat-core`, `mxcat-matrix`, `mxcat-protocol`, `mxcat-rtc`, `mxcat-runtime`, `mxcat-tcp`, and `tools/feasibility`; edition 2024, resolver 3, MSRV `rust-version = "1.96"` (CI checks Rust 1.96.0), and binary name `mxcat`.
- Locked dependency graph in `Cargo.lock`, with pinned `matrix-sdk` 0.21.0 and `webrtc` 0.21.4 behind production default features, bundled SQLite 3.54.1 compiled through `cc` (no system SQLite development package required for normal builds), and dependency policy in [docs/dependencies.md](docs/dependencies.md).
- Canonical MPL-2.0 license text in `LICENSES/MPL-2.0.txt`, top-level [LICENSE](LICENSE), and REUSE 3.3 metadata.
- `mxcat-protocol`: validated service and enrollment message schemas, SDP fragment/reassembly validation with SHA-256, DTLS fingerprint validation, binary DataChannel frame codec and credit accounting, bounded limits, and JSON/frame fixtures.
- `mxcat-core`: deterministic session reducer with discovery, admission, lease/heartbeat/suspect, failover, sync grace, `device-v1` authorization boundary, and stable error/exit mapping.
- `mxcat-matrix`: pinned Matrix SDK adapter, filtered-sync privacy guard, passphrase-encrypted fail-closed file store, device directory/verification/trust/revocation, delegated enrollment state, Matrix TURN credential fetch/validation, OAuth device-code login support, and encrypted session restore.
- `mxcat-rtc`: pinned WebRTC adapter with DTLS fingerprint verification, 128 KiB per-channel send buffer, bounded channels/queues, selected-path statistics, STUN/TURN/relay-only/IP-family policy, and real-stack loopback tests including negative DTLS checks.
- `mxcat-tcp`: endpoint parsing and application address policy, DNS pinning, interface/source-CIDR policy, authorized pinned target dialing, credit/flow control, TCP half-close, queue budgets, and session listener/connector multiplexing.
- `mxcat-runtime`: per-profile daemon, exclusive profile lock, private Unix IPC with `SO_PEERCRED`, 64 KiB framed protocol/version/capability checks, redacted logging, production engine composition, loopback E2E forwarding tests, interactive device-code login over IPC, passphrase unlock prompt integration, credential schema v2 with serialized OAuth session material (v1 readable), session restore, and single-owner refresh/terminal-revocation primitives.
- `mxcat-cli`: clap command model, ordering and endpoint validation, config/env/CLI precedence with named profiles, schema-1 JSON output, exit-code mapping, shell completions, man-page generation functions, daemon auto-start, IPC commands, `/dev/tty` echo-off passphrase prompt, device-code polling/cancellation/expiry/denial handling, and foreground listen/connect signal/detach behavior.
- CI workflow covering formatting, workspace check, clippy, tests, documentation build, release binary build, REUSE lint, cargo-deny, secret scan, documentation checks, and an Android arm64 workspace compile probe with NDK r27c; all actions pinned to full commit SHAs.
- Documentation: [README](README.md), [CLI reference](docs/cli.md), [getting started](docs/getting-started.md), [authentication and approval](docs/authentication.md), [networking](docs/networking.md), [protocol v1](docs/protocol-v1.md), [security](docs/security.md), [Android milestone](docs/android.md), [dependencies](docs/dependencies.md), [contributing](CONTRIBUTING.md), and [security policy](SECURITY.md).
- Example configuration in [examples/config.toml](examples/config.toml) with `[ice]`, `[session]`, `[discovery]`, `[log]`, and `[profiles.<name>]` tables; synthetic local HTTP fixture in [examples/local-http-demo.sh](examples/local-http-demo.sh); documentation checker `scripts/check-docs.sh`.

### Changed

- README quick start now leads with the copy-paste clone/build command, passphrase/device-code login, Element verification, trust fingerprint, and two-machine listen/connect commands; status and limitations match the actual implementation, including no release artifact yet.
- CLI reference documents actual help output, man-page/completions generation, full command/option reference, ordering rules, precedence, exit statuses, JSON schema 1, concurrent jobs/profiles/IPC, login/unlock flows, and config examples.
- Documentation no longer claims a Secret Service keyring backend, a live delegated-enrollment transport, live TURN refresh, a wired PKCE/SSO login fallback, system SQLite dependency, or live Matrix/STUN/TURN results.
- Encrypted credential store schema version 2 persists serialized SDK OAuth session material and restores live sessions over peer-verified IPC after passphrase unlock; version 1 records remain readable.

### Validation recorded for this snapshot

- Worker logs at commit `96d21e1` record `mxcat-cli` 41 tests and `mxcat-runtime` 51 tests passing with default and all-features builds, including loopback engine E2E, TCP half-close, CLI login against a fake IPC server, encrypted store schema v2, unlock/restore, single-owner refresh, and terminal revocation tests.
- An earlier full-workspace validation at `cbe5c24` recorded 319 passed and 4 live-gated ignored tests. Full-workspace, release-binary, and two-host validation at `96d21e1`, plus final documentation recheck against the release binary, remain pending.
- CI includes an Android arm64 workspace compile probe; a local NDK r27c compile check was reported passing during development. This is not an Android app/runtime test.

### In progress or pending

- Live Matrix account device-code login, Element cross-signing verification, device-directory refresh, trust/revocation, and encrypted to-device discovery/SDP exchange on a real homeserver and disposable devices.
- Live encrypted delegated-enrollment send/receive between real devices; the production backend currently returns `MATRIX_BACKEND_UNAVAILABLE` for enrollment sends and quarantines inbound live enrollment events. Local enrollment state and loopback tests are implemented.
- Matrix TURN TTL refresh scheduling before credential expiry, live public STUN, live TURN relay/relay-only, NAT traversal, and two-machine OpenCode/browser smoke.
- Android app, UniFFI/FFI crate, Gradle project, Keystore integration, lifecycle code, and APK.
- Final release-binary smoke tests, two-host validation, test-matrix report, and release packaging/tag/checksums/notices.

### Known limitations

- Linux v1 is the only runtime target; Android is a future milestone with no FFI crate, app, or APK.
- TOTP two-factor authentication is deferred. The v1 authorization boundary reserves `2fa`, `--2fa`, `--2fa-stdin`, and `totp-v1` and rejects them until implemented; there is no dependency on TOTP in v1.
- No OS keyring/Secret Service backend is implemented. The passphrase-backed encrypted file store is a self-contained PBKDF2-HMAC-SHA256/HMAC-SHA256 construction, not a reviewed AEAD/keyring design; `/dev/tty` echo-off prompts are required for login/unlock and non-interactive locked use fails closed. The daemon keeps derived key material in memory until exit.
- The CLI login path uses OAuth device authorization only with a fixed 5-second production poll display interval; no browser PKCE or legacy SSO fallback is wired. The broad OAuth scope warning text is defined in the privacy module but is not yet rendered by the login CLI.
- Explicit `--homeserver` URLs are validated and normalized, but the SDK adapter resolves `/.well-known/matrix/client` and rejects a mismatch instead of overriding the base URL.
- The CLI/config parser accepts `stun:` and `stuns:` syntax; the current RTC network policy validates only `stun:` URIs. No interactive pre-gathering STUN/TURN disclosure prompt is wired.
- Single-owner session refresh is implemented/tested as a primitive, but automatic refresh scheduling before token expiry is not wired into the daemon.
- No release tag, matching source archive, binary package, checksum set, or notice bundle has been produced.
- One Matrix account with verified devices is required. Standard Matrix login grants broad Client-Server access; filtered sync is not a permission boundary, and a dedicated Matrix account is recommended for strict isolation.
- Exclusive listeners admit one client session; busy clients wait on the client up to the wait budget. Forced takeover is not supported.
- Public and wildcard binds, peer-chosen targets, arbitrary UDP, SOCKS, transparent VPN, raw Matrix payload transport, automatic background reconnection after ownership loss, and persistent global service registration are excluded from v1.
- The default public STUN service is a third-party dependency with no availability guarantee. Direct paths can fail on restrictive NAT or blocked UDP; without a usable authorized relay mxcat reports `NO_ICE_PATH`.
- Browser Host/Origin, redirects, cookies, and certificate-name assumptions can fail across forwarded ports. Application TLS and authentication remain required.
- Peak memory under sustained load and two-host performance have not been measured; protocol fuzzing is not in CI (deterministic malformed/oversized/corrupt fixture tests exist).

### Security

- No advisory or vulnerability status is claimed here. See [docs/security.md](docs/security.md) for the threat model and residual risks, [docs/dependencies.md](docs/dependencies.md) for locked dependency policy and advisory checks, and [SECURITY.md](SECURITY.md) for the private reporting route.
