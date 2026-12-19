<!-- SPDX-FileCopyrightText: 2026 mxcat contributors -->
<!-- SPDX-License-Identifier: MPL-2.0 -->

# Security policy

## Supported versions

No release has been tagged and no binary artifact exists yet. Security fixes target the `main` branch during development. Version support windows will be recorded here once v1 releases are published.

The repository snapshot contains the Linux v1 CLI, daemon, protocol, TCP session layer, Matrix/WebRTC adapters, passphrase-encrypted login/session store, filtered sync loop, auth-metadata login selection with browser PKCE loopback fallback, explicit homeserver override, automatic OAuth access-token refresh scheduler and pre-expiry TURN refresh scheduling, strict-isolation and pre-gathering network disclosure gates, suspend-aware timers, credential-mutation/restore serialization and revocation-marker recovery, encrypted enrollment transport with remote approver flow and bounded audit log, and deterministic/loopback/mock tests. Final automated validation at final main commit `e3a502501b97b4d4ba779aaa34e4b638cb9e0688` (tree `bfcb5e7e1099684400ba04c22e33b14562576aea`, I24) is recorded in [docs/testing.md](docs/testing.md). Live device-code Matrix login, Element SAS verification, mutual trust, and TURN-relayed `listen`/`connect` transfers (small HTTP, 64 MiB, and two concurrent 8 MiB downloads) were verified on the earlier T12f/T13d live-test stack; T14 onward is covered by automated validation only, and final-binary live smoke is blocked by a locked local profile and deferred by the user. The repository is pre-release and unaudited; do not treat this policy, the tests, or the design as an audit result. Live delegated enrollment delivery, browser PKCE, filtered-sync server enforcement and live privacy room-marker/store inspection, live OAuth refresh/revocation, live TURN expiry/refresh and relay-only, live interactive STUN/TURN disclosure and a controlled STUN/TURN lab, public STUN direct traversal, OpenCode and real browser behavior, Podman/third-host/NIC-DNS, real OS suspend/resume, a foreign UID process, live systemd user-manager behavior, two-host/one-hour performance, and the Android runtime remain pending; the Android arm64 workspace compile probe passed locally with NDK r27c and the CI job repeats it. Residual implementation gaps include the self-contained passphrase-store construction with no OS keyring backend, a post-sync privacy guard whose deterministic local harness tests verify that matrix-sdk 0.21 persists the sync token, room metadata, and `m.room.name` in SQLite before to-device callbacks and before the guard poisons the session, so hostile room content/metadata reaches SDK SQLite before rejection (live server/store inspection and the restart timeline remain pending, and a dedicated account without rooms is recommended), and unverified live paths listed above; see [docs/security.md](docs/security.md#residual-risks).

## Reporting a vulnerability

Report vulnerabilities privately through GitHub Private Vulnerability Reporting for this repository (repository **Security** tab, **Report a vulnerability**):

<https://github.com/psychocoderHPC-bot/mxcat/security/advisories/new>

GitHub Private Vulnerability Reporting is enabled and is the monitored private reporting mechanism. No separate security email address is published. If the private reporting form is unavailable, do not post exploit details in a public issue. Contact the repository maintainers through the least public channel available and wait for a private route to be confirmed.

Do not open a public issue, discussion, or pull request containing exploit details, credentials, tokens, real homeserver names, private addresses, or captured personal data.

## What to include

Provide only what is needed to reproduce and triage:

- A concise description of the issue and its security impact.
- Affected commit or branch, operating system, toolchain, and dependency versions if relevant.
- Reproduction steps using disposable data, synthetic fixtures, and test accounts you own.
- Relevant logs with tokens, device codes, OTPs, passphrases, SDP, raw payloads, secrets, and persistent private addresses removed.
- Any suggested fix or mitigation, if available.
- Whether the issue affects the Linux CLI, login/passphrase store and unlock flow, Matrix adapter, WebRTC or TCP layer, protocol v1, documentation, or packaging.

Never send live Matrix passwords, access tokens, device codes, store passphrases, TOTP secrets, private keys, or production service data.

## Scope and safe testing

In scope: mxcat source and documentation in this repository, its default configurations and network policy, CLI and daemon boundaries, protocol v1, login (device-code/browser PKCE) IPC, filtered sync loop, encrypted profile store and session restore, encrypted enrollment/approval and revocation flows, audit logging, logging, and packaged artifacts when they exist.

Out of scope or requiring separate coordination: upstream Matrix SDK, WebRTC, crypto, or system library vulnerabilities should also be reported to the relevant upstream project. Do not test against accounts, services, or machines you do not own or lack explicit permission to test. Do not access, exfiltrate, or modify other people's data. Avoid denial-of-service testing against shared infrastructure, production homeservers, or public STUN/TURN services. Public STUN/TURN tests are opt-in developer checks only.

## Handling and disclosure

Maintainers will acknowledge and triage reports on a best-effort basis through the monitored private vulnerability-reporting route. No response-time or disclosure deadline is promised here. Please allow time for investigation and a coordinated fix before public disclosure. Reporters are encouraged to keep details private until a fix or mitigation is available and a disclosure plan is agreed.

## Related documentation

- [Security](docs/security.md): threat model, controls, and residual risks and pending live gaps.
- [Authentication and approval](docs/authentication.md): login, verification, approval, passphrase storage, revocation, and privacy limits.
- [Protocol v1](docs/protocol-v1.md): event schemas, admission states, wire limits, and pending live Matrix/enrollment/TURN verification.
- [Networking](docs/networking.md): binds, source restrictions, DNS pinning, STUN, and TURN.
- [CLI reference](docs/cli.md): exit codes, JSON error events, passphrase/unlock flow, and IPC behavior.
