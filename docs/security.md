<!-- SPDX-FileCopyrightText: 2026 mxcat contributors -->
<!-- SPDX-License-Identifier: MPL-2.0 -->

# Security

This document describes the mxcat threat model, security controls, privacy behavior, and residual risks. The Linux v1 CLI, daemon, protocol, TCP session layer, loopback WebRTC engine, login IPC/passphrase store, and deterministic/mocked test suite are implemented in this snapshot. Live Matrix account enrollment/verification, public STUN, Matrix TURN relay/refresh, two-host OpenCode/browser behavior, and Android are not verified end to end in this environment. Do not treat this document as an audit result or a claim that every control is exhaustively tested.

## Threat model

Assets include:

- Matrix session credentials, OAuth session material, crypto store keys, device verification state, and mxcat peer approvals.
- Service targets, bind addresses, allowed source lists, and the availability of listeners and leases.
- Forwarded application bytes and local TCP sockets on both machines.
- Administrative authority over an unattended listener, including delegated approver grants.

Relevant adversaries and failure sources:

- A network attacker or on-path observer between peers, STUN servers, TURN relays, or the homeserver.
- A curious or compromised homeserver, or a Matrix provider observing metadata and timing.
- A malicious, lost, or compromised verified device on the same account.
- Another local user, process, container, or browser on either machine, including a shared LAN socket.
- A stolen bearer token, stolen crypto store, copied credential, or lost profile passphrase.
- A compromised or unexpected service endpoint, DNS answer, or application origin.
- Bugs, resource exhaustion, stale leases, clock errors, dependency behavior, and vulnerabilities in the self-contained passphrase-store construction.

Assumptions: the operating system protects user processes and private storage according to its policy; the user verifies fingerprints and approves only expected devices; the application keeps its own authentication enabled; the network owner permits the configured service and network paths; the user protects the profile passphrase.

## Identity and authorization controls

- **One account, verified devices.** Each installation has an independent Matrix device session and keys. Discovery and signaling require a verified, explicitly approved peer. `mxcat trust` confirms a verified device key and never overrides a failed verification.
- **Login and session ownership.** The implemented CLI login flow uses OAuth device authorization over peer-verified local IPC, checks the returned account/device/homeserver against the request, rejects guest/mismatched results, persists credentials atomically only on success, and leaves no session on denial/expiry/cancel/mismatch. It is device-code only; browser PKCE/SSO fallback is not wired, and the production backend reports a fixed 5-second display poll interval. The broad OAuth scope warning text exists in the privacy module but is not yet rendered by the login CLI.
- **Passphrase-encrypted store.** Encrypted credentials use a passphrase-backed file store (PBKDF2-HMAC-SHA256 with at least 100,000 production iterations, HMAC-SHA256 counter-mode keystream, encrypt-then-MAC HMAC-SHA256, per-entry salt/nonce) with private `0700` directories, `0600` files, atomic replacement, and no plaintext fallback. No OS keyring/Secret Service backend is implemented in this workspace. The daemon holds the passphrase-derived key material in memory until exit; unlock arrives only over peer-verified IPC after a `/dev/tty` echo-off prompt. Wrong, empty, or unavailable passphrases fail closed. Credential schema 2 stores OAuth session material; schema 1 remains readable.
- **Encrypted signaling binds the transport.** Olm encrypts the Matrix to-device signaling that carries SDP and DTLS fingerprints. WebRTC DTLS protects payloads between mxcat processes even when TURN relays them. Both are required. Mismatched DTLS fingerprints are rejected before any stream opens; real-stack loopback tests include negative DTLS cases. Live Matrix signaling and public-network DTLS paths remain unverified.
- **Local authorization boundary.** A Matrix grant reserves capacity only. The listener authenticates the encrypted WebRTC control channel and HELLO, then evaluates its local policy in a dedicated state before sending READY or opening a target socket. Only this state mints an opaque, session-scoped capability; the TCP dispatcher requires it. V1 uses only `device-v1` (verified, explicitly approved Matrix peer plus bound DTLS connection). TOTP is deferred; reserved identifiers/flags and `totp-v1` are rejected rather than ignored.
- **No weaker fallback.** A missing, conflicting, or unknown authorization method fails the attempt. Never select a weaker method on retry. Never accept service access from a grant, a valid HELLO, or successful ICE alone.
- **No chat-message authority.** Room messages, display names, embedded sender fields, and service names carry no authority. Approval prompts never trigger from room activity.
- **Refresh primitive.** Single-owner session refresh, mismatch handling, and terminal revocation deletion are implemented and tested; automatic scheduling of refresh before token expiry is not yet wired into the daemon.

Residual risk: an approved peer or compromised device can reach the configured service and observe bytes delivered to it. Application authentication and TLS remain part of the security boundary. A future TOTP factor is not available in v1. A live Matrix login/verification/trust flow on a real account is still pending; mocked tests do not prove homeserver or Element compatibility.

## Loopback and LAN exposure

- `connect` binds `127.0.0.1` by default. `listen` never binds the target port; it connects outward to a fixed target when an authorized stream opens.
- A non-loopback bind requires an explicit `--bind` or `--interface` plus at least one `--allow-from CIDR`. Wildcard, public, catch-all, and mismatched-family source rules are rejected. The source check runs on the actual accepted TCP peer before any target connection; denied sockets are dropped without connecting to the target.
- Host firewall rules still apply independently. mxcat never edits firewall rules, changes router settings, or enables UPnP.
- mxcat shows the effective bind and a LAN-sharing warning locally before accepting clients. On a shared LAN socket, downstream devices share the workstation's authorized session and do not individually authenticate through Matrix or a future TOTP prompt. Exclusive mode limits mxcat sessions but cannot distinguish people behind one shared connector.
- Restrict application targets to unicast loopback, RFC 1918 IPv4, and IPv6 unique-local addresses. Reject public, unspecified, link-local, multicast, broadcast, and wildcard destinations. A peer cannot choose a target or turn a service into a general LAN proxy.
- Target hosts, bind addresses, interface names, and source lists stay out of Matrix offers, SDP application metadata, OPEN frames, and remote diagnostics. Only the configured service port and existing service metadata are advertised.

Residual risk: loopback is not a process sandbox. Other processes, applications, or users with access to the same host or UID may reach a loopback listener or connector socket, read local HTTP, or use the local daemon when authorized by OS permissions. Keep application authentication enabled and do not expose unauthenticated tools even on loopback. A LAN or container leg outside the WebRTC endpoints is not protected by DTLS.

## DNS pinning and service metadata

For a named listener target, the daemon resolves the name in its own namespace, validates every returned address against permitted private unicast ranges, rejects mixed permitted and forbidden answers, and pins the approved socket addresses for that listener generation. The original hostname is never passed to a second resolver during connect; retries use only pinned addresses within the overall 5 second budget. If a Podman container moves to a new address, restart the listener to resolve again.

Residual risk: an IP pin does not protect against IP reassignment or a compromised service at the pinned address. A DNS answer can change after resolution only by creating a new listener generation. Use application TLS with hostname verification so a reassigned address cannot impersonate the intended service. Detailed target addresses are shown only to the local job owner; logs redact them.

## Application TLS and local legs

WebRTC DTLS protects traffic only between the two mxcat processes. Browser-to-connector and listener-to-service traffic inherits the local application protocol. Plain HTTP remains readable on either local leg by local processes and, if that leg crosses a LAN or container network, by that network. Prefer application TLS with a matching hostname and verified certificate for sensitive endpoints. Retain the application's own authentication.

A private bind does not authenticate a browser, and a browser sends the forwarded local Host and Origin. Redirects, cookies, TLS certificate names, and origin allowlists may assume the original host or port. Do not disable browser protections or relax CORS globally. The browser caveats in [Networking](networking.md#browser-caveats) apply.

## Stolen credentials and token limits

- The passphrase-backed encrypted file store protects credentials and session material; there is no OS keyring/Secret Service backend, no plaintext fallback, and no recovery of the encrypted store without the passphrase and matching state. The self-contained construction is not a reviewed AEAD/keyring design; treat it as a residual risk until a reviewed backend lands.
- Tokens, device codes, OTPs, passphrases, and keys are never placed in command arguments, logs, crash reports, fixture recordings, environment dumps, or version control. Environment overrides never accept identity grants, secrets, device pins, or tokens; secret-like `MXCAT_*` names are rejected.
- The per-user daemon owns the Matrix session and sync loop. The runtime directory is `0700`, the IPC socket is `0600`, peer UID is checked with `SO_PEERCRED`, and unauthenticated localhost management APIs do not exist. Refuse unsafe paths, symlinks, and foreign ownership. IPC frames are bounded to 64 KiB with protocol/version/feature checks and duplicate request-id rejection.
- OAuth scope `urn:matrix:client:api:*` grants broad Client-Server access, and standard Matrix login provides no reliable to-device-only token. A stolen bearer token may request room data if the homeserver permits it; encrypted history also requires room keys. A filtered sync reduces what mxcat processes, but it is not a permission boundary and does not make the credential least-privileged.
- For strict isolation, use a dedicated Matrix account with no personal chat rooms. The sync privacy guard fails closed on room, presence, and account-data content returned in a response. A hostile homeserver ignoring the filter could still have content processed by SDK storage before the guard rejects the response; use a dedicated account without rooms for strict isolation. The login CLI does not yet display the broad-scope warning.
- `mxcat logout` tries server logout and erases local Matrix credentials, reporting incomplete remote invalidation. Revoke a lost device at the homeserver as well.

Residual risk: a compromised device with an unlocked store or same-UID access can act as that mxcat installation until revoked. A copied bearer token may expose broad account data on a personal account. Homeserver-side revocation may not reach an offline or partitioned listener immediately; leases and the bounded sync grace period limit delay but do not eliminate it.

## Malicious devices and delegated approvers

- A device on the same Matrix account must be verified and explicitly approved before discovery or forwarding. Matrix verification reset or changed peer keys remove approvals and require fresh verification.
- `mxcat revoke --device ID` revokes local approval, persists approvals, and closes active sessions immediately. It is distinct from Matrix session deletion; revoke the Matrix session at the homeserver too.
- Delegated enrollment state is explicitly named by a trusted installation and tested with a loopback backend. Approver privileges are not transitive. Requests use a separate protocol event family, bind a random 128-bit challenge to the boot generation, requesting device key, and named approver, compare a short phrase on both displays, expire after 120 seconds, are capped at 16 pending with 5 requests per 60 seconds per requester, and are consumed once. They never permit discovery, service names, candidates, or forwarding before approval, and never trigger from chat messages.
- Removing an approver invalidates its outstanding requests and revokes derived access by default. Local approval remains possible. Losing every approver requires local re-verification and approval; a new login alone cannot silently recover authority.
- **Live gap:** the production Matrix backend does not yet send or receive the enrollment event family (it returns `MATRIX_BACKEND_UNAVAILABLE` due to schema mismatch and quarantines live inbound enrollment events). Remote delegated approval therefore does not work between real devices yet; use local trust on each peer.

Residual risk: social engineering can convince a user to verify or approve an attacker's device. Fingerprint and phrase comparison are essential. A malicious approved peer can use every service the user exposes to it, including opening multiple streams in one session, so keep application authentication and least-privilege services. V1 has no interactive per-session second factor. Until live enrollment transport lands, delegated approval cannot be used end to end.

## Compromised homeserver and Matrix metadata

- Signaling and service messages are encrypted to-device events. The homeserver can observe account and device metadata, event timing and sizes, recipient sets, and connection metadata. It can drop, delay, reorder, or deny services.
- Sender checks use the authenticated Matrix user, encryption provenance, pinned verified device key, and local approvals, not the embedded JSON sender field. Cleartext or unknown-provenance events are rejected. Peer key changes trigger verification and approval checks, and events from an unapproved key are rejected.
- Matrix TURN is used only when explicitly configured with `--turn matrix`. A server-supplied STUN source never replaces local configuration. There is no payload fallback through Matrix, and relay-only fails closed when no relayed path is selected or verified. Live TURN behavior and TTL refresh scheduling remain pending.
- If Matrix sync fails, new admissions stop and an existing healthy session has at most a bounded 120 second control-plane grace period before closing if trust cannot refresh. On sync restoration, trust is refreshed before admitting peers.
- The explicit `--homeserver` URL is validated as HTTPS but the SDK adapter rejects a URL differing from `/.well-known/matrix/client` rather than overriding it; this is a functional limitation and a future wiring point, not a silent downgrade.

Residual risk: a compromised homeserver can deny availability, learn metadata, or serve malicious client configuration or TURN credentials within protocol limits; it cannot be assumed trustworthy for privacy. Availability depends on Matrix, STUN, and optional TURN providers. See [Authentication](authentication.md#strict-privacy-limitations) for account-level privacy limits.

## STUN TURN and network metadata

The default public STUN is `stun:stun.cloudflare.com:3478`, a third-party dependency with no availability guarantee. It observes a source IP, port, and timing. Direct peers learn network candidates; Matrix sees routing metadata; a TURN provider sees relayed traffic volume and endpoints. DTLS protects application payloads through a relay, not traffic metadata. The RTC policy validates configured STUN/TURN and logs relay warnings; no interactive pre-gathering disclosure prompt is wired into the current CLI, so review the configured policy before first network use. Override or disable STUN on both endpoints when external contact is unacceptable. Host-only LAN tests use `--no-stun --turn off`, though TURN allocations can still expose mapped addresses under `--turn matrix`. `--relay-only` suppresses non-relay candidates and fails closed on property loss. Credentials and TURN secrets stay in memory and are never logged. The current WebRTC policy validates only `stun:` URIs (CLI/config `stuns:` syntax is rejected before use), Matrix TURN credentials are fetched once per session, and pre-expiry refresh is not scheduled by the runtime.

Residual risk: network observers and providers learn communication patterns even with encrypted payloads. Some NATs and UDP-blocking networks prevent direct connections or any relay path; STUN alone cannot solve every restriction. The default STUN provider can become unavailable or change policy. Live STUN/TURN relay behavior is not verified here.

## Consent prompts and logging

- The CLI prompts for the profile store passphrase on `/dev/tty` with echo off and never sends prompts to stdout. Login displays the verification URL/user code over stdout (or JSON result) and cancels cleanly on Ctrl+C. The broad OAuth scope warning is documented but not yet rendered by the login CLI; an interactive STUN/TURN pre-gathering disclosure is not yet wired. LAN-sharing warning and effective bind are shown locally before accepting clients.
- `--json` emits versioned newline-delimited JSON without secret-bearing events; prompts stay on the controlling terminal and errors go to stderr. `--no-color` and redirected output disable ANSI color.
- `--log-file` appends redacted diagnostics to a user-owned private file and rejects symlinks and unsafe permissions. Logs exclude tokens, device codes, passphrases, SDP, raw payloads, and persistent private addresses. `status` exposes job details only to the local job owner.
- `doctor` is offline unless `--network` is explicitly supplied; `--network` attempts an authenticated Matrix homeserver probe (`whoami`) through a live session and does not probe STUN/TURN. The daemon does not log full configuration or serialize process environments over IPC.

Residual risk: local users with legitimate access to the job owner's terminal or profile storage can see status and approved configuration. Crash dumps, shell history of arguments, or third-party tooling could still capture user-supplied data outside mxcat's control; avoid placing secrets on command lines. A locked store causes `doctor` to report a failed credentials check until unlocked.

## Local IPC and daemon isolation

One daemon runs per Linux user and profile under `$XDG_RUNTIME_DIR/mxcat/<profile>` (`0700`) with a `0600` socket and lock. The daemon verifies peer UID with `SO_PEERCRED`, refuses unsafe paths, symlinks, and foreign ownership, and uses bounded length-prefixed JSON IPC with protocol version, request ID, required capability features, duplicate-request rejection, and a 64 KiB limit. It owns one SDK sync loop and store. CLI disappearance cancels that CLI's connector job and removes its registration; it never terminates a listener. An idle daemon can exit after 60 seconds; a restart restores credentials and approvals (credentials locked until passphrase unlock) and never stale sessions. A second account or state directory cannot attach to a live profile. A malformed `MXCAT_` value is rejected, secret-like `MXCAT_*` names are rejected, and mandatory listener authentication policy is never lowered by precedence.

Residual risk: same-UID local processes can interact with that user's mxcat profile and local sockets if OS permissions allow. Use separate OS users and host permissions when isolation from other local users is required. A daemon holding unlocked key material in memory can be inspected by a process with equivalent access.

## Residual risks

- **Implementation and verification maturity.** The controls above are implemented across the workspace and covered by deterministic, loopback, and mocked tests, but this snapshot is not audited. Live Matrix login/verification/trust/signaling, live Matrix TURN/relay-only and refresh, live public STUN, two-host OpenCode/browser behavior, and Android remain pending. Final release-binary and two-host validation is also pending.
- **Delegated enrollment live gap.** Local approver state and approve/deny logic are tested, but production enrollment send/receive transport is not wired and live inbound enrollment events are quarantined; remote delegated approval is unavailable until that lands.
- **Passphrase-store design.** The encrypted file store is a self-contained PBKDF2/HMAC construction, not a reviewed AEAD/keyring backend; there is no OS keyring backend, no automatic token refresh scheduler, and the login flow is device-code only with a fixed 5-second display poll interval.
- **Local exposure.** Loopback sockets are reachable by local processes; shared LAN binds expose a socket to a whole allowed source network and share one mxcat authorization. Application authentication, application TLS, source restrictions, and host firewall rules are required.
- **Stolen account or device.** A stolen bearer token can access broad Matrix account data on a personal account; a stolen unlocked device can act as an approved mxcat peer until revoked. A dedicated Matrix account, device revocation, and short lease windows reduce but do not remove this risk.
- **Malicious peers and social engineering.** Approved devices can access all services allowed to them. Fingerprint and phrase comparison can be defeated by user error. No TOTP is available in v1.
- **Server and network metadata.** Homeservers, STUN servers, TURN relays, direct peers, and network observers learn metadata even when payload content is encrypted. Encrypted signaling or data does not hide participant identities, timing, or traffic volume from all intermediaries. No pre-gathering STUN/TURN disclosure prompt is currently wired; no broad-scope warning is currently rendered by the login CLI.
- **Availability and partition behavior.** Matrix, STUN, and TURN outages, NAT restrictions, blocked UDP, and missing TURN refresh can prevent discovery or traffic. A crashed client may hold an exclusive slot until the lease timeout (default 120 seconds) while the listener runs. Revocation propagation can wait up to the bounded sync grace period plus lease behavior when the network is partitioned.
- **DNS and service identity.** IP pinning does not prevent IP reassignment; restarting a listener re-resolves DNS. Application TLS with verified hostname and certificate remains necessary for sensitive services.
- **Local application leg.** Browser-to-connector and listener-to-service traffic is not protected by WebRTC. Plain HTTP is readable on those legs; browser Host/Origin and certificate assumptions can break across port forwarding.
- **Tooling and packaging.** Dependency advisories, upstream behavior, and distribution notices must be rechecked for each lockfile update and release. No release package, tag, binary artifact, or notice bundle exists yet.

## Reporting a vulnerability

Follow the private reporting route in [SECURITY.md](../SECURITY.md). Do not include live credentials, tokens, personal data, or exploit details in a public issue. See [Protocol v1](protocol-v1.md) for wire details and [Authentication](authentication.md) for account and approval flows.
