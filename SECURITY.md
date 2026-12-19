<!-- SPDX-FileCopyrightText: 2026 mxcat contributors -->
<!-- SPDX-License-Identifier: MPL-2.0 -->

# Security policy

## Supported versions

No GitHub Release has been published and no published binary artifact exists. An annotated unsigned `v0.1.0` tag exists on pre-PR #1/#2 commit `43fda972bf0cb49a4664d08ba8f108854ddbedb6` (tree `ddba0ad35b36c621cb560d81bf09491c2dc892ad`), with staged local artifacts that lack local-signaling and 2FA; no tag was moved for merged PR #1/#2 main `f67a2e684709717479cf33dc5ca4ba8d2c806270` (tree `7694c14986d4fd2fd3ffceba3810df6871321693`). Security fixes target the `main` branch during development. Version support windows will be recorded here once releases are published.

The repository snapshot at merged main `f67a2e684709717479cf33dc5ca4ba8d2c806270` (tree `7694c14986d4fd2fd3ffceba3810df6871321693`, same tree as PR #2 head `9b3dbcabbf975511eba217bb508c1ad50882b60b`) contains the Linux v1 CLI, daemon, protocol, TCP session layer, Matrix/WebRTC adapters, default-off local-signaling transport (`mxcat-local` and feature-gated CLI/runtime wiring), optional default-off TOTP 2FA (`mxcat-totp` and feature-gated runtime/CLI), passphrase-encrypted Matrix profile login/session store, filtered sync loop, auth-metadata login selection with browser PKCE loopback fallback, explicit homeserver override, validated default device display name `mxcat on <hostname>`, automatic OAuth access-token refresh scheduler (modeled expiry as a scheduling hint, refresh attempted before fail-closed), pre-expiry TURN refresh scheduling, strict-isolation and pre-gathering network disclosure gates, suspend-aware timers, credential-mutation/restore serialization and revocation-marker recovery, encrypted enrollment transport with remote approver flow and bounded audit log, and deterministic/loopback/mock tests. I31 validation on the PR #2 tree is recorded in [docs/testing.md](docs/testing.md): `fwk394` with `--skip e15` recorded workspace default 703 passed/0 failed/5 ignored and all-features 789/0/8; runtime 232 default / 272 `totp-v1` / 288 combo/all-features; CLI 72/86/76/90; `mxcat-totp` 48; core 72; protocol 60; matrix `--features sdk` 63 passed/4 ignored; all-features clippy, fmt, rustdoc, cargo deny root+fuzz, reuse 350/350, check-docs 23 Markdown/33 metadata, gitleaks 8.30.1 0 leaks, Rust 1.96 all-features check, and fixture self-checks passed. PR #2 head CI run `50514344098` passed 20/20 on the same tree; the post-merge main push CI run `50530196365` recorded one timing-sensitive `login_cli_ctrl_c...` failure with a separate fix branch pending, so green main CI is not claimed. Live matrix.org evidence includes fresh-profile device-code Matrix login, default device display naming, Element SAS verification (Chrome Element worked; Android Element X stalled after request acceptance), `TRUST_REQUIRED` retry, mutual trust, live `request-access`/approver delivery (~8.3 s; fourth device ~20.8 s), TURN-relayed `listen`/`connect` transfers (small HTTP, 64 MiB, and two concurrent 8 MiB downloads) plus SSH/`scp -O`, and STUN-only direct failure with an independent NAT proof; I31 did not rerun live Matrix/TURN/OAuth/Android paths, and final-binary live smoke remains blocked by a locked local profile and deferred by the user. The repository is pre-release and unaudited; do not treat this policy, the tests, or the design as an audit result. Local-signaling SIG-W7 same-host private-IP direct E2E and socket-gated real mDNS CLI smoke passed on `hal`; namespace/Podman labs remain gated/pending. Still pending: live deny/multi-device race, SDK recipient-failure behavior, browser PKCE, filtered-sync server enforcement and live privacy room-marker/store inspection, device-directory refresh, live OAuth refresh/revocation, live TURN expiry/refresh and relay-only, live interactive STUN/TURN disclosure and a controlled STUN/TURN lab, public STUN direct traversal, OpenCode and real browser behavior, Podman/third-host/NIC-DNS, real OS suspend/resume, a foreign UID process, live systemd user-manager behavior, two-host/one-hour performance, Android runtime, F02/F05/F11/F12/F14 external manual SKIPs, and release publication. Residual implementation gaps include the self-contained Matrix passphrase-store construction with no OS keyring backend for that store (the separate optional `mxcat-totp` crate has a Linux-only default-off keyring feature), a post-sync privacy guard whose deterministic local harness tests verify that matrix-sdk 0.21 persists the sync token, room metadata, and `m.room.name` in SQLite before to-device callbacks and before the guard poisons the session, so hostile room content/metadata reaches SDK SQLite before rejection (live server/store inspection and the restart timeline remain pending, and a dedicated account without rooms is recommended), and unverified live paths listed above; see [docs/security.md](docs/security.md#residual-risks).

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
