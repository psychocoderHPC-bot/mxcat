<!-- SPDX-FileCopyrightText: 2026 mxcat contributors -->
<!-- SPDX-License-Identifier: MPL-2.0 -->

# Security

This document describes the mxcat threat model, security controls, privacy behavior, and residual risks. The controls are design requirements for Linux v1. The repository snapshot is an early scaffold with the CLI and engine under implementation; end-to-end Matrix, WebRTC, STUN, and TURN verification, including the full test matrix, is pending. Do not treat this document as an audit result or a claim that every control is implemented and tested.

## Threat model

Assets include:

- Matrix session credentials, crypto store keys, device verification state, and mxcat peer approvals.
- Service targets, bind addresses, allowed source lists, and the availability of listeners and leases.
- Forwarded application bytes and local TCP sockets on both machines.
- Administrative authority over an unattended listener, including delegated approver grants.

Relevant adversaries and failure sources:

- A network attacker or on-path observer between peers, STUN servers, TURN relays, or the homeserver.
- A curious or compromised homeserver, or a Matrix provider observing metadata and timing.
- A malicious, lost, or compromised verified device on the same account.
- Another local user, process, container, or browser on either machine, including a shared LAN socket.
- A stolen bearer token, stolen crypto store, or copied credential.
- A compromised or unexpected service endpoint, DNS answer, or application origin.
- Bugs, resource exhaustion, stale leases, clock errors, and dependency behavior.

Assumptions: the operating system protects user processes and encrypted storage according to its policy; the user verifies fingerprints and approves only expected devices; the application keeps its own authentication enabled; the network owner permits the configured service and network paths.

## Identity and authorization controls

- **One account, verified devices.** Each installation has an independent Matrix device session and keys. Discovery and signaling require a verified, explicitly approved peer. `mxcat trust` confirms a verified device key and never overrides a failed verification.
- **Encrypted signaling binds the transport.** Olm encrypts the Matrix to-device signaling that carries SDP and DTLS fingerprints. WebRTC DTLS protects payloads between mxcat processes even when TURN relays them. Both are required. Mismatched DTLS fingerprints are rejected before any stream opens.
- **Local authorization boundary.** A Matrix grant reserves capacity only. The listener authenticates the encrypted WebRTC control channel and HELLO, then evaluates its local policy in a dedicated state before sending READY or opening a target socket. Only this state mints an opaque, session-scoped capability; the TCP dispatcher requires it. V1 uses only `device-v1` (verified, explicitly approved Matrix peer plus bound DTLS connection). TOTP is deferred; reserved flags and `totp-v1` are rejected rather than ignored.
- **No weaker fallback.** A missing, conflicting, or unknown authorization method fails the attempt. Never select a weaker method on retry. Never accept service access from a grant, a valid HELLO, or successful ICE alone.
- **No chat-message authority.** Room messages, display names, embedded sender fields, and service names carry no authority. Approval prompts never trigger from room activity.

Residual risk: an approved peer or compromised device can reach the configured service and observe bytes delivered to it. Application authentication and TLS remain part of the security boundary. A future TOTP factor is not available in v1.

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

- The SDK store key is random and stored in Linux Secret Service or a passphrase-backed encrypted store for headless use. There is no plaintext fallback. Private directories use `0700`, files use `0600`, and writes are atomic.
- Tokens, device codes, OTPs, and keys are never placed in command arguments, logs, crash reports, fixture recordings, environment dumps, or version control. Environment overrides never accept identity grants, secrets, device pins, or tokens.
- The per-user daemon owns the Matrix session and sync loop. The runtime directory is `0700`, the IPC socket is `0600`, peer UID is checked with `SO_PEERCRED`, and unauthenticated localhost management APIs do not exist. Refuse unsafe paths, symlinks, and foreign ownership.
- OAuth scope `urn:matrix:client:api:*` grants broad Client-Server access, and standard Matrix login provides no reliable to-device-only token. A stolen bearer token may request room data if the homeserver permits it; encrypted history also requires room keys. A filtered sync reduces what mxcat processes, but it is not a permission boundary and does not make the credential least-privileged.
- For strict isolation, use a dedicated Matrix account with no personal chat rooms. If the SDK cannot enforce filtering or key exclusion, mxcat discloses the limitation and requires the dedicated account. Fail closed on room content returned contrary to policy; never display, log, index, or store it.
- `mxcat logout` tries server logout and erases local Matrix credentials, reporting incomplete remote invalidation. Revoke a lost device at the homeserver as well.

Residual risk: a compromised device with an unlocked store or same-UID access can act as that mxcat installation until revoked. A copied bearer token may expose broad account data on a personal account. Homeserver-side revocation may not reach an offline or partitioned listener immediately; leases and the bounded sync grace period limit delay but do not eliminate it.

## Malicious devices and delegated approvers

- A device on the same Matrix account must be verified and explicitly approved before discovery or forwarding. Matrix verification reset or changed peer keys remove approvals and require fresh verification.
- `mxcat revoke --device ID` revokes local approval, cancels pending attempts, and closes active sessions immediately. It is distinct from Matrix session deletion; revoke the Matrix session at the homeserver too.
- Delegated approvers are explicitly named by a trusted installation. Approver privileges are not transitive. Requests use a separate encrypted event family, bind a random 128-bit challenge to the boot generation, requesting device key, and named approver, compare a short phrase on both displays, expire after 120 seconds, are bounded and rate-limited, and are consumed once. They never permit discovery, service names, candidates, or forwarding before approval, and never trigger from chat messages.
- Removing an approver invalidates its outstanding requests and revokes derived access by default. Local approval remains possible. Losing every approver requires local re-verification and approval; a new login alone cannot silently recover authority.

Residual risk: social engineering can convince a user to verify or approve an attacker's device. Fingerprint and phrase comparison are essential. A malicious approved peer can use every service the user exposes to it, including opening multiple streams in one session, so keep application authentication and least-privilege services. V1 has no interactive per-session second factor.

## Compromised homeserver and Matrix metadata

- Signaling and service messages are encrypted to-device events. The homeserver can observe account and device metadata, event timing and sizes, recipient sets, and connection metadata. It can drop, delay, reorder, or deny services.
- Sender checks use the authenticated Matrix user, encryption provenance, pinned verified device key, and local approvals, not the embedded JSON sender field. Cleartext or unknown-provenance events are rejected. Peer key changes trigger verification and approval checks, and events from an unapproved key are rejected.
- Matrix TURN is used only when explicitly configured with `--turn matrix`. A server-supplied STUN source never replaces local configuration. There is no payload fallback through Matrix, and relay-only fails closed.
- If Matrix sync fails, new admissions stop and an existing healthy session has at most a bounded 120 second control-plane grace period before closing if trust cannot refresh. On sync restoration, trust is refreshed before admitting peers.

Residual risk: a compromised homeserver can deny availability, learn metadata, or serve malicious client configuration or TURN credentials within protocol limits; it cannot be assumed trustworthy for privacy. Availability depends on Matrix, STUN, and optional TURN providers. See [Authentication](authentication.md#strict-privacy-limitations) for account-level privacy limits.

## STUN TURN and network metadata

The default public STUN is `stun:stun.cloudflare.com:3478`, a third-party dependency with no availability guarantee. It observes a source IP, port, and timing. Direct peers learn network candidates; Matrix sees routing metadata; a TURN provider sees relayed traffic volume and endpoints. DTLS protects application payloads through a relay, not traffic metadata. Public STUN is disclosed before first network use; override or disable it on both endpoints when external contact is unacceptable. Host-only LAN tests use `--no-stun --turn off`, though TURN allocations can still expose mapped addresses under `--turn matrix`. `--relay-only` suppresses non-relay candidates and fails closed on property loss. Credentials and TURN secrets stay in memory and are never logged.

Residual risk: network observers and providers learn communication patterns even with encrypted payloads. Some NATs and UDP-blocking networks prevent direct connections or any relay path; STUN alone cannot solve every restriction. The default STUN provider can become unavailable or change policy.

## Consent prompts and logging

- Show the authorization scope warning before Matrix sign-in; display the account, device label, device ID, fingerprint, and approval expiry before approving a peer; compare verification symbols and enrollment phrases locally; warn locally before accepting LAN-shared sockets; disclose STUN/TURN hosts and observed address metadata before first candidate gathering.
- `--json` emits versioned newline-delimited JSON without secret-bearing events; prompts stay on the controlling terminal and errors go to stderr.
- `--log-file` appends redacted diagnostics to a user-owned private file and rejects symlinks and unsafe permissions. Logs exclude tokens, device codes, SDP, raw payloads, and persistent private addresses. `status` exposes job details only to the local job owner.
- `doctor` is offline unless `--network` is explicitly supplied, and then probes only configured infrastructure. The daemon does not log full configuration or serialize process environments over IPC.

Residual risk: local users with legitimate access to the job owner's terminal or profile storage can see status and approved configuration. Crash dumps, shell history of arguments, or third-party tooling could still capture user-supplied data outside mxcat's control; avoid placing secrets on command lines.

## Local IPC and daemon isolation

One daemon runs per Linux user and profile under `$XDG_RUNTIME_DIR/mxcat` (`0700`) with a `0600` socket. The daemon verifies peer UID with `SO_PEERCRED`, refuses unsafe paths, symlinks, and foreign ownership, and uses bounded length-prefixed JSON IPC with protocol version, request ID, and a 64 KiB limit. It owns one SDK sync loop and store. CLI disappearance cancels that CLI's job and removes its registration; it never terminates a listener. An idle daemon can exit after 60 seconds; a restart restores credentials and approvals, never stale sessions. A second account or state directory cannot attach to a live profile. A malformed `MXCAT_` value is rejected, and mandatory listener authentication policy is never lowered by precedence.

Residual risk: same-UID local processes can interact with that user's mxcat profile and local sockets if OS permissions allow. Use separate OS users and host permissions when isolation from other local users is required.

## Residual risks

- **Implementation maturity.** These controls are specified, not fully implemented or audited in this snapshot. Live Matrix login/verification/approval, WebRTC DTLS fingerprint rejection, STUN/TURN paths, and the full test matrix in the design are pending. Dependency and SDK behavior must be reverified as code lands.
- **Local exposure.** Loopback sockets are reachable by local processes; shared LAN binds expose a socket to a whole allowed source network and share one mxcat authorization. Application authentication, application TLS, source restrictions, and host firewall rules are required.
- **Stolen account or device.** A stolen bearer token can access broad Matrix account data on a personal account; a stolen unlocked device can act as an approved mxcat peer until revoked. A dedicated Matrix account, device revocation, and short lease windows reduce but do not remove this risk.
- **Malicious peers and social engineering.** Approved devices can access all services allowed to them. Fingerprint and phrase comparison can be defeated by user error. No TOTP is available in v1.
- **Server and network metadata.** Homeservers, STUN servers, TURN relays, direct peers, and network observers learn metadata even when payload content is encrypted. Encrypted signaling or data does not hide participant identities, timing, or traffic volume from all intermediaries.
- **Availability and partition behavior.** Matrix, STUN, and TURN outages, NAT restrictions, and blocked UDP can prevent discovery or traffic. A crashed client may hold an exclusive slot until the lease timeout (default 120 seconds) while the listener runs. Revocation propagation can wait up to the bounded sync grace period plus lease behavior when the network is partitioned.
- **DNS and service identity.** IP pinning does not prevent IP reassignment; restarting a listener re-resolves DNS. Application TLS with verified hostname and certificate remains necessary for sensitive services.
- **Local application leg.** Browser-to-connector and listener-to-service traffic is not protected by WebRTC. Plain HTTP is readable on those legs; browser Host/Origin and certificate assumptions can break across port forwarding.
- **Tooling and packaging.** Dependency advisories, upstream behavior, and distribution notices must be rechecked for each lockfile update and release. No release package or notice bundle exists yet.

## Reporting a vulnerability

Follow the private reporting route in [SECURITY.md](../SECURITY.md). Do not include live credentials, tokens, personal data, or exploit details in a public issue. See [Protocol v1](protocol-v1.md) for wire details and [Authentication](authentication.md) for account and approval flows.
