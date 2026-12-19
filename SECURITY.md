<!-- SPDX-FileCopyrightText: 2026 mxcat contributors -->
<!-- SPDX-License-Identifier: MPL-2.0 -->

# Security policy

## Supported versions

No GitHub Release has been published and no published binary artifact exists. An annotated unsigned `v0.1.0` tag exists on an earlier commit before local signaling and TOTP; its staged local artifacts predate those features and the tag has not been moved for the current tree. Security fixes target the `main` branch during development. Version support windows will be recorded here once releases are published.

The current tree is pre-release and unaudited; do not treat this policy, the tests, or the design as an audit result. Current security behavior and residual risks are documented in [docs/security.md](docs/security.md), and test coverage and pending gates are in [docs/testing.md](docs/testing.md). Do not assume features or live paths are verified unless the documentation records them. Optional TOTP is compiled only with the non-default `totp-v1` feature; default builds reject TOTP and fail closed. Optional local signaling is compiled only with the non-default `local-signaling` feature; Matrix remains the default.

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
- Whether the issue affects the Linux CLI, login/passphrase store and unlock flow, Matrix adapter, WebRTC or TCP layer, protocol v1, local signaling, TOTP, documentation, or packaging.

Never send live Matrix passwords, access tokens, device codes, profile store passphrases, TOTP secrets, private keys, or production service data.

## Scope and safe testing

In scope: mxcat source and documentation in this repository, its default configurations and network policy, CLI and daemon boundaries, protocol v1, login (device-code/browser PKCE) IPC, filtered sync loop, encrypted profile store and session restore, encrypted enrollment/approval and revocation flows, audit logging, logging, optional feature-gated local signaling and TOTP implementations, and packaged artifacts when they exist.

Out of scope or requiring separate coordination: upstream Matrix SDK, WebRTC, crypto, or system library vulnerabilities should also be reported to the relevant upstream project. Do not test against accounts, services, or machines you do not own or lack explicit permission to test. Do not access, exfiltrate, or modify other people's data. Avoid denial-of-service testing against shared infrastructure, production homeservers, or public STUN/TURN services. Public STUN/TURN tests are opt-in developer checks only.

## Handling and disclosure

Maintainers will acknowledge and triage reports on a best-effort basis through the monitored private vulnerability-reporting route. No response-time or disclosure deadline is promised here. Please allow time for investigation and a coordinated fix before public disclosure. Reporters are encouraged to keep details private until a fix or mitigation is available and a disclosure plan is agreed.

## Related documentation

- [Security](docs/security.md): threat model, controls, residual risks, and current coverage limits.
- [Authentication and approval](docs/authentication.md): login, verification, approval, passphrase storage, revocation, and privacy limits.
- [Protocol v1](docs/protocol-v1.md): event schemas, admission states, wire limits, and pending live verification.
- [Networking](docs/networking.md): binds, source restrictions, DNS pinning, STUN, and TURN.
- [CLI reference](docs/cli.md): exit codes, JSON error events, passphrase/unlock flow, and IPC behavior.
- [Verification and tests](docs/testing.md): current coverage and pending gates.
