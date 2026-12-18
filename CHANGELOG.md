<!-- SPDX-FileCopyrightText: 2026 mxcat contributors -->
<!-- SPDX-License-Identifier: MPL-2.0 -->

# Changelog

All notable changes to mxcat are recorded in this file. The project is pre-release: no version has been tagged and no binary or source archive artifact exists yet. Items under Unreleased describe the current repository snapshot and planned v1 contract, not a completed release.

## Unreleased

### Added

- MPL-2.0 Cargo workspace scaffold with crates `mxcat-cli`, `mxcat-core`, `mxcat-matrix`, `mxcat-protocol`, `mxcat-rtc`, `mxcat-runtime`, and `mxcat-tcp`, using edition 2024, resolver 3, and the binary name `mxcat`.
- Locked dependency graph in `Cargo.lock`, with pinned `matrix-sdk` 0.21.0 and `webrtc` 0.21.4 behind non-default adapter features, and the dependency policy in [docs/dependencies.md](docs/dependencies.md).
- Canonical MPL-2.0 license text in `LICENSES/MPL-2.0.txt`, top-level [LICENSE](LICENSE), and REUSE 3.3 metadata.
- CI workflow covering formatting, workspace check, clippy, tests, documentation build, release binary build, REUSE lint, and cargo-deny checks, with actions pinned to full commit SHAs.
- User-facing documentation: [README](README.md), [getting started](docs/getting-started.md), [authentication and approval](docs/authentication.md), [networking](docs/networking.md), [protocol v1](docs/protocol-v1.md), [security](docs/security.md), [Android milestone](docs/android.md), [contributing](CONTRIBUTING.md), and [security policy](SECURITY.md).
- Example configuration in [examples/config.toml](examples/config.toml), a synthetic local HTTP fixture in [examples/local-http-demo.sh](examples/local-http-demo.sh), and the documentation checker `scripts/check-docs.sh`.

### In progress or planned for Linux v1

- Linux CLI and engine implementation following the v1 command contract: login, devices, trust, revoke, discover, request-access and approval commands, approver management, listen, connect, status, stop, daemon, logout, doctor, and completions.
- Encrypted Matrix to-device discovery and approval, verified-device policy `device-v1`, WebRTC data channels, TCP forwarding with half-close and credit, loopback defaults, Podman target DNS, LAN sharing with source restrictions, direct STUN paths, and optional Matrix TURN relays.
- Protocol v1 codec, fixtures, synthetic traces, and the full test matrix. Implementation status is pending in this snapshot.

### Known limitations

- Linux v1 is the only target; Android is a future milestone with no FFI crate, app, or APK.
- TOTP two-factor authentication is deferred. The v1 authorization boundary reserves `2fa`, `--2fa`, `--2fa-stdin`, and `totp-v1` and rejects them until implemented; there is no dependency on TOTP in v1.
- No release tag, matching source archive, binary package, checksum set, or notice bundle has been produced.
- Live Matrix account enrollment, device verification, peer approval, delegated approval, public STUN, Matrix TURN relay, relay-only, and OpenCode/browser smoke paths are pending controlled verification with disposable accounts and machines. No live results are claimed.
- One Matrix account with verified devices is required. Standard Matrix login grants broad Client-Server access; filtered sync is not a permission boundary, and a dedicated Matrix account is recommended for strict isolation.
- Exclusive listeners admit one client session; busy clients wait on the client up to the wait budget. Forced takeover is not supported.
- Public and wildcard binds, peer-chosen targets, arbitrary UDP, SOCKS, transparent VPN, raw Matrix payload transport, automatic background reconnection after ownership loss, and persistent global service registration are excluded from v1.
- The default public STUN service is a third-party dependency with no availability guarantee. Direct paths can fail on restrictive NAT or blocked UDP; without a usable authorized relay mxcat reports `NO_ICE_PATH`.
- Browser Host/Origin, redirects, cookies, and certificate-name assumptions can fail across forwarded ports. Application TLS and authentication remain required.
- System SQLite 3.45.3 or newer is required for the Matrix SDK backend without bundled SQLite; Rust 1.96.0 remains the candidate minimum until measured.

### Security

- No advisory or vulnerability status is claimed here. See [docs/security.md](docs/security.md) for the threat model and residual risks, [docs/dependencies.md](docs/dependencies.md) for locked dependency policy and advisory checks, and [SECURITY.md](SECURITY.md) for the private reporting route.
