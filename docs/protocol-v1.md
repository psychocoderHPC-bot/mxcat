<!-- SPDX-FileCopyrightText: 2026 mxcat contributors -->
<!-- SPDX-License-Identifier: MPL-2.0 -->

# Protocol v1

This document specifies the mxcat v1 control and TCP framing contract and records what is implemented in the current snapshot. It follows the design specification for encrypted Matrix to-device signaling, listener admission, WebRTC setup, and TCP stream forwarding. Values and identifiers in examples are illustrative unless stated otherwise; field names match the implemented protocol types.

## Implementation status

The `mxcat-protocol` crate implements validated service message types, the separate enrollment message family, SDP inline/fragment validation and reassembly, DTLS fingerprint validation, the binary WebRTC DataChannel frame codec, credit accounting, bounded limits, JSON/frame fixtures, and the local direct signaling message/frame contract. `mxcat-core`, `mxcat-tcp`, `mxcat-rtc`, `mxcat-runtime`, and `mxcat-matrix` implement the deterministic state machine, stream/session forwarding with half-close and credit, the WebRTC adapter with loopback and negative-DTLS tests, runtime loopback E2E forwarding, the single filtered sync loop with fail-closed privacy guard and control-plane sync events, explicit homeserver override, automatic OAuth refresh scheduling, pre-expiry TURN refresh scheduling, unified encrypted enrollment transport with remote approver flow and `audit.json`, credential/restore serialization, strict-isolation and pre-gathering disclosure gates, suspend-aware timers, and authenticated Matrix signaling envelopes. `mxcat-local` implements feature-gated local direct mTLS transport and an optional Linux mDNS adapter, `mxcat-cli`/`mxcat-runtime` implement the default-off `local-signaling` CLI and runtime wiring with mandatory `signaling.local.v1` capability checks, and `mxcat-totp` implements the optional default-off TOTP crypto/vault adapter. Current I31 validation on PR #2 tree `7694c14986d4fd2fd3ffceba3810df6871321693` (PR #2 head `9b3dbca`, merged main `f67a2e6`, `fwk394` with `--skip e15`) recorded workspace default 703 passed/0 failed/5 ignored and all-features 789/0/8; runtime 232 default/272 `totp-v1`/288 combo and all-features; CLI 72/86/76/90; `mxcat-totp` 48; core 72; protocol 60; RTC 39 default/58 `webrtc-backend`; matrix `--features sdk` 63 passed/4 ignored; reuse 350/350; gitleaks 0; docs 23 Markdown/33 metadata. Historical I24 validation at pre-PR #1/#2 main `e3a5025` recorded 528/0/5 default and 529/0/5 all-features on `hal`. See [Testing and verification](testing.md).

Live matrix.org evidence includes fresh-profile device-code Matrix login, default device display naming, Element SAS verification (Chrome Element worked; Android Element X accepted but stalled before SAS symbols), `TRUST_REQUIRED` retry, mutual trust, live `request-access`/approver delivery (~8.3 s and ~20.8 s), and TURN-relayed listen/connect transfers (0B–64 MiB and concurrent 8 MiB) plus SSH/`scp -O`; final-binary live smoke is blocked by a locked local profile and deferred by the user. Real-account filtered sync request shape and server enforcement, live deny/multi-device race, live OAuth refresh/revocation, live TURN expiry/refresh and relay-only, public STUN direct traversal (STUN-only direct failed with host+srflx gathered and handshake timeout; independent NAT proof showed 0 packets and ICMP port unreachable), controlled STUN/TURN lab, live interactive disclosure, live systemd user manager, two-host/one-hour performance, release publication (annotated unsigned `v0.1.0` tag exists on pre-PR #1/#2 commit `43fda97` and its staged artifacts lack local-signaling/2FA; no new tag or published release; asset upload blocked), and Android app behavior remain unverified in this environment. Known live gaps:

- Enrollment transport is wired over single-recipient encrypted to-device messages with authenticated sender user/key/verification, recipient, deduplication, and schema checks, plus engine-level approval authority/challenge/single-use checks and loopback tests; live matrix.org request-access/approver delivery succeeded (requester verified and trusting the listener; listener need not pre-approve); SEC-FIX fixes the earlier CLI printed request-ID mismatch so printed and approver-visible IDs match. Live deny/multi-device race and SDK recipient-failure behavior remain unverified, live-gated tests are ignored/pending, and the production backend fails closed without an attached live session.
- Matrix TURN credentials are fetched through the SDK from `GET /_matrix/client/v3/voip/turnServer` and refreshed by the runtime before TTL expiry using the injected clock; expired leases are rejected before allocation, matrix mode warns and keeps direct candidates on refresh failure, and relay-only fails closed. Live TURN relay basics were verified through matrix.org TURN because profiles were logged into matrix.org (DTLS, 0B–64 MiB/concurrent transfers, SSH); matrix.helmholtz.cloud was untested/no account and TURN sees metadata not encrypted payload. Live expiry/refresh and live relay-only remain unverified.
- The explicit `--homeserver` override validates HTTPS syntax and host binding (server-name host or subdomain), skips well-known, disables SDK well-known lookup, and checks the effective client homeserver; live use is unverified.
- Login selects method from `auth_metadata`: OAuth device authorization preferred, browser PKCE with a loopback callback fallback, legacy SSO rejected with a diagnostic; fresh-profile device-code login and default display naming were exercised live on matrix.org, while browser PKCE and live auth-metadata fallback remain unverified.

Protocol v1 uses the fixed application-owned reverse-DNS event namespace `de.hzdr.mxcat.v1` for `de.hzdr.mxcat.v1.signal` and `de.hzdr.mxcat.v1.enrollment`. Design section 4.4 requires an application-owned reverse-DNS prefix before release and leaves the exact name to the owner; this release adopts the controller institutional reverse DNS `de.hzdr.mxcat.v1` as the documented production namespace. The namespace is not user-configurable. Wire-string stability is a compatibility assumption for protocol v1: changing the namespace is wire-incompatible and requires a new protocol major version or explicit compatibility handling such as dual subscriptions during a migration.

## Transport and trust checks

- Custom events travel inside Matrix SDK-encrypted to-device messages (`send_encrypted_to_device` with one explicit recipient device). The visible Matrix event is encrypted. A single subscription to the custom event families is installed before starting filtered sync.
- mxcat never creates a room, publishes state, sends chat messages, or uses the wildcard recipient. Each encrypted payload is sent to one approved recipient; the local device is ignored/rejected.
- Before acting on any event, verify the authenticated Matrix user and encryption metadata for the exact sending device, its pinned key, and its verification status. A sender field embedded in JSON proves nothing. Cleartext events, unknown encryption provenance, unverified or unapproved devices, wrong recipients, unknown major versions, malformed values, and expired events are rejected. Never respond to untrusted probes.
- A service name selects a forwarding rule and carries no authority. Construct the explicit recipient map after checking local pins. An outer success with failed recipients does not prove delivery; track failed recipients individually and require authenticated protocol replies. Never broaden delivery on retry.
- Control payloads are limited to 16 KiB before encryption. SDP is limited to 64 KiB total. A larger-than-single-message SDP uses at most eight numbered fragments of at most 12 KiB raw each with a common transfer ID, part count, and SHA-256 digest. Verify limits before allocation, assemble once per session within the handshake deadline, and reject conflicting duplicates.
- Cap candidate count at 64 per peer per generation and enforce a separate maximum on the final encrypted request. Report provider size errors. Never send TCP data through Matrix.
- The runtime owns one filtered classic sync loop per live profile, installs protocol/enrollment and device-list subscriptions before the first sync, revalidates the canonical room/presence/account-data exclusion on every request (including restart and reconnect), backs off transient failures, refreshes trust on restore/device changes, and emits control-plane events that stop new admissions and bound the sync-failure grace period. The privacy guard poisons the session on room, presence, or account-data content; deterministic local harness tests verify that matrix-sdk 0.21 persists the sync token, room metadata, and `m.room.name` in SQLite before to-device callbacks and before the post-sync guard rejects and poisons, so hostile room content/metadata reaches SDK SQLite before it can be rejected; live server/store inspection and the restart timeline remain pending, and a dedicated account without rooms is recommended. This is data minimization, not a server permission boundary; live homeserver behavior remains unverified.

## Local direct signaling wire (feature-gated CLI/runtime)

Matrix-free direct signaling uses one mutually authenticated TLS stream per
connector attempt with ALPN `mxcat-signal/1` and four-byte big-endian
length-prefixed UTF-8 JSON frames. The frame ceiling is 32 KiB and is checked
before body allocation; the logical envelope ceiling remains 16 KiB. The
local `LocalMessage` contract mirrors discovery, offer, reserve, busy/reject,
grant, SDP offer/answer, ICE candidates/done, cancel, and close semantics
without a Matrix recipient device identifier; unknown fields including a
Matrix `to` field are rejected. Local grants use the `local-mtls-v1`
authorization method, which is distinct from Matrix `device-v1`; required
TOTP policy is rejected locally (`AUTH_UNSUPPORTED`/`LOCAL_POLICY_UNSUPPORTED`)
rather than weakened, and no Matrix identity is created. SDP fragmentation and candidate limits match
the protocol v1 limits, and incremental decoders handle partial reads while
rejecting zero-length, oversized, truncated, malformed, and wrong-role frames.
`mxcat-protocol` and `mxcat-local` implement and test this wire contract; the
`mxcat-cli` `--signaling` options and runtime wiring are implemented behind
the default-off `local-signaling` Cargo feature (feature-off builds reject local
commands before daemon state).
See [Local signaling](local-signaling.md) for identity, ALPN, exposure, and
runbook details.

## Common event fields

All service messages except list discovery include:

| Field | Type | Meaning |
|---|---|---|
| `v` | integer | Protocol major version, `1` for this contract |
| `kind` | string | Message kind from the table below |
| `id` | string | Independent random 128-bit message ID as lowercase hex |
| `to` | string | Intended Matrix device ID (opaque safe token, at most 255 bytes) |
| `service` | string | Case-sensitive service name matching `^[A-Za-z0-9][A-Za-z0-9._-]{0,62}$` |
| `sent_ms` | integer | Wall-clock send time in milliseconds since the Unix epoch |
| `ttl_ms` | integer | Freshness lifetime in milliseconds, 1..=30000 for discovery and negotiation |

List discovery omits only `service`. The listener generation is carried in `instance`; a reply carries `request_id`; one connect attempt carries `attempt`; `session` appears after admission. Each logical message gets a new ID. Preserve the logical event ID across retries; let the Matrix SDK own transport transaction IDs and HTTP retries. Never assume a second SDK call reuses a previous HTTP transaction ID; use a new ID for new intent. Include the peer key in all correlation and deduplication keys. Unknown fields are rejected by serde and explicit per-kind presence validation.

## Service messages

| Message | Recipient and required behavior |
|---|---|
| `discover` | Trusted mxcat peers or a selected peer. Omit service only for a list request. Reply only for active matches |
| `offer` | Requester only. Include request ID, listener instance, service name, configured service port, mode, and availability. This is a service response, separate from SDP |
| `reserve` | One selected owner. Echo the listener instance and offer reference. Never supply a destination address or port |
| `busy`, `reject` | Return a stable reason (`busy`, `no-such-service`, `denied`, `unsupported`, `stale-instance`, `capacity`, `protocol`, `cancelled`, `unavailable`) and optional retry delay. No sensitive network details |
| `grant` | Selected requester. Generate a session ID and reserve capacity for the handshake deadline, default 30 seconds. Include required authorization method (`device-v1` default or contract-layer `totp-v1`), handshake limit, heartbeat and lease settings. Never carry seeds, codes or challenge material |
| `rtc_offer`, `rtc_answer` | Bound pair only. Carry local SDP or SDP fragments with DTLS fingerprints and the granted session ID |
| `ice`, `ice_done` | Same pair and ICE generation. Batch small candidate updates, bound early arrivals, and discard after close |
| `cancel`, `close` | Best-effort notification for the matching attempt or session. Always rely on local cleanup as well |

Replies add `request_id` referencing the message being answered. Negotiation messages are bound to the selected peer, listener generation `instance`, and `session` after grant. `cancel` and `close` must be safe to lose; they never replace local cleanup or lease timers.

## Event examples

The following examples are illustrative; field names follow the implemented protocol types and fixtures. Timestamps and identifiers are synthetic.

```json
{
  "v": 1,
  "kind": "discover",
  "id": "536fae05a3b54712804ad74c829898ce",
  "to": "WORK_ID",
  "service": "foo",
  "sent_ms": 1800000000000,
  "ttl_ms": 30000
}
```

```json
{
  "v": 1,
  "kind": "offer",
  "id": "d8e2a55a2a5e4d61a8cf38a4eb8f8c11",
  "to": "HOME_ID",
  "service": "foo",
  "request_id": "536fae05a3b54712804ad74c829898ce",
  "instance": "9b6a4e8f7c3d4a2e8f1b0c9d8e7f6a50",
  "port": 4096,
  "mode": "exclusive",
  "availability": "available",
  "sent_ms": 1800000000410,
  "ttl_ms": 30000
}
```

```json
{
  "v": 1,
  "kind": "reserve",
  "id": "6d1f4b8a9c2e4f73b5a1d0c8e7f6a543",
  "to": "WORK_ID",
  "service": "foo",
  "request_id": "d8e2a55a2a5e4d61a8cf38a4eb8f8c11",
  "instance": "9b6a4e8f7c3d4a2e8f1b0c9d8e7f6a50",
  "attempt": "1c2d3e4f5a6b7c8d9e0f1a2b3c4d5e6f",
  "sent_ms": 1800000000620,
  "ttl_ms": 30000
}
```

```json
{
  "v": 1,
  "kind": "grant",
  "id": "f0e1d2c3b4a5968778695a4b3c2d1e0f",
  "to": "HOME_ID",
  "service": "foo",
  "request_id": "6d1f4b8a9c2e4f73b5a1d0c8e7f6a543",
  "instance": "9b6a4e8f7c3d4a2e8f1b0c9d8e7f6a50",
  "attempt": "1c2d3e4f5a6b7c8d9e0f1a2b3c4d5e6f",
  "session": "aa11bb22cc33dd44ee55ff6677889900",
  "auth_method": "device-v1",
  "handshake_ms": 30000,
  "heartbeat_ms": 20000,
  "timeout_ms": 120000,
  "sent_ms": 1800000000800,
  "ttl_ms": 30000
}
```

`rtc_offer` and `rtc_answer` carry the local SDP (inline up to 12 KiB or `sdp_fragment`) and DTLS fingerprints bound to `session` and `attempt`; `ice` batches candidate updates for the same pair and `ice_generation`. Service messages never carry a target host or port, bind address, interface name, or source prefix.

## Enrollment event family

Delegated enrollment uses a separate encrypted event family (`de.hzdr.mxcat.v1.enrollment`), not the service messages above. The protocol crate defines `EnrollmentMessage` with no `service` field, a 120-second TTL ceiling, bounded 16 KiB control payload, 128-bit challenge, requester device/key bindings, approver device, confirmation phrase, `single_use: true` validation, and kinds `enrollment_request`, `enrollment_challenge`, `enrollment_approval`, `enrollment_denial`, `enrollment_confirmed`, `approver_add`, and `approver_remove`.

Implemented behavior and tests:

- The protocol `EnrollmentMessage` and Matrix enrollment envelope are unified; the production backend encodes and sends enrollment events through the authenticated single-recipient encrypted to-device path and decodes inbound events only after authenticated sender user/key/verification, recipient, deduplication, and schema checks. A verified same-account device may send a rate-limited enrollment request without prior approval; the engine enforces approver authority, challenge binding, expiry, single-use semantics, and decisions. Rejected events are dropped without logging content, and the backend fails closed without an attached live session.
- A rate-limited enrollment request from an already Matrix-verified, same-account device is the sole exception to ordinary preapproval. It never permits discovery, service names, candidate data, or forwarding.
- The listener creates a random 128-bit challenge bound to its boot generation, the requesting Matrix device and key, and the named authorized approver, and sends separate encrypted challenge events to requester and approver with the same bindings and phrase.
- A short confirmation phrase is derived for requester and approver displays; the user compares both displays. Requests expire after 120 seconds, are capped at 16 pending, allow 5 requests per 60 seconds per requester, and are consumed exactly once.
- On approval, the listener rechecks fresh device listing/verification and the requester key fingerprint before persisting a non-delegable peer grant, then constructs and sends a confirmation message.
- Approval requires explicit human acceptance and never triggers from an ordinary chat message or room activity. Approver privileges are not transitive.
- Grant provenance is recorded without secrets in bounded `audit.json` (schema-versioned, atomically written, at most 512 records, timestamps/decisions/device and request identifiers only), and removing an approver invalidates outstanding requests and revokes derived access by default.
- Loopback/mock tests cover the encrypted remote approver challenge/approval flow, approve/deny, expiry/rate limits, revocation, wildcard-recipient rejection, and audit persistence; live matrix.org `request-access`/approver delivery was recorded (~8.3 s; fourth device ~20.8 s), while live deny/multi-device race and SDK recipient-failure behavior remain pending verification.

## Discovery and conflict handling

1. The client collects encrypted discovery replies for 3 seconds by default (`--discovery-timeout` adjusts this, or `[discovery] timeout_seconds`).
2. A single verified match proceeds. Multiple verified matches, including busy instances, fail with `AMBIGUOUS` and display device IDs. Resolve with `mxcat connect foo --device WORK_ID`.
3. If no peer answers, retry once with a fresh ID within the user's wait budget.
4. Duplicate names on one local daemon are rejected. Because there is no distributed registry, global uniqueness cannot be guaranteed during partitions.
5. A late response cannot redirect a selected session. Pin the device for sensitive services.

```text
Home client        Matrix             Work listener      Other device
    |-- discover foo -->|----------------->|                   |
    |                   |----------------->| no match          |
    |<-- offer ---------|<-----------------|                   |
    |-- reserve ------->|----------------->|                   |
    |<-- grant ---------|<-----------------|                   |
    |-- rtc_offer ----->|----------------->|                   |
    |<-- rtc_answer ----|<-----------------|                   |
    |<== ICE checks and DTLS =============>|                   |
    |<== session confirm and TCP streams ==>|                   |
```

## Timing and deduplication

- Use wall time only for event freshness. Discovery and negotiation require TTL at most 30 seconds, allow at most 10 seconds clock skew, and report large local clock errors. Enrollment uses a 120-second TTL ceiling.
- Deduplicate authenticated messages for at least 2 minutes with a bounded cache keyed by authenticated peer and logical event identity. TTL alone cannot prevent replay.
- Require a live outstanding request and a current random listener generation. A fresh grant and channel confirmation are mandatory before any target socket opens. An offline device waking hours later must not replay old commands.
- The listener's admission serializes `reserve` events. It confirms the service generation and peer before atomically claiming capacity. An identical live reservation returns the same live grant idempotently.
- Count negotiating and authorizing sessions toward capacity. The configured handshake deadline starts at grant and ends on validated `HELLO`. A pending policy decision has a separate bounded deadline. Every exit path frees capacity exactly once.
- Busy waiting happens on the new client. In exclusive mode the listener returns `BUSY` with a retry delay. The client retries the selected owner with fresh requests every 5 seconds plus small bounded jitter until the 150 second default deadline. `--wait 0s` allows one attempt and no busy retry. Cancel immediately on Ctrl+C. Waiting creates no durable queue.
- If the owner restarts while a client waits, the client rediscovers the same trusted device and new instance before reserving. It never silently chooses a different owner. Concurrent waiters race for the next slot with no fairness guarantee. V1 has no forced takeover.
- Send a control `PING` with a fresh nonce every 20 seconds in each direction and answer immediately with `PONG`. Advance a session lease only for an outstanding, unexpired nonce on that session. Ignore duplicate, stale, and cross-session replies; expire old nonces. The core reducer uses injected monotonic milliseconds; deterministic fake-clock tests cover suspect/recovery/expiry and sync grace behavior. The runtime supplies those ticks from a suspend-aware monotonic clock (`CLOCK_BOOTTIME` on Linux/Android, process-monotonic fallback elsewhere) with a latched source, runs overdue timers before dispatching new work after a clock jump, enforces the lease deadline in TCP accept/forward paths before I/O, and has deterministic suspend-jump tests; real OS suspend/resume and live timing remain to be verified end to end.
- A terminal transport failure may release a session earlier, but a transient disconnected state alone does not. WebRTC consent freshness remains mandatory and independent of application timers.
- If Matrix sync fails, stop new admissions, allow an existing healthy session a bounded 120 second control-plane grace period, then close if trust cannot be refreshed. On sync restoration refresh trust before admitting peers. Never auto-reconnect a client whose previously active session expired; only an explicit new connect creates fresh intent.

## Admission and session state transitions

The listener enforces authorization locally in a dedicated state after the encrypted control channel and HELLO are confirmed and before issuing READY. A Matrix grant reserves capacity only. Successful ICE or DTLS alone cannot open a target socket.

| State | Action or trigger | Result |
|---|---|---|
| Available | Valid reservation | Reserve slot, issue grant, start handshake deadline |
| Negotiating | Authenticated WebRTC control confirmation and valid HELLO | Enter Authorizing; no TCP traffic allowed |
| Authorizing | Policy grants access | Send READY, enter Active, initialize lease |
| Authorizing | Rejection, expiry, cancellation, or revoked device | Close and release slot |
| Negotiating | Cancellation, timeout, or failed transport | Dispose peer, release slot |
| Active | Valid heartbeat response | Refresh that session's lease only |
| Active | 60 seconds without response or transient ICE disruption | Enter Suspect, keep slot while checking |
| Suspect | Fresh response on the current session | Return to Active |
| Active or Suspect | Explicit close, terminal transport failure, revoked trust, or lease deadline | Invalidate generation, close streams, release slot |
| Any | Stop listener | Cancel pending work and close all sessions for that service |

```text
[*] -> Reserved: valid reserve, issue grant
Reserved -> Negotiating: start WebRTC
Negotiating -> Authorizing: validate HELLO and peer
Authorizing -> Active: device-v1 policy satisfied, send READY
Authorizing -> Closed: denied, unsupported, or timed out
Negotiating -> Closed: cancelled, timeout, or transport failure
Active -> Suspect: missing heartbeat response or transient ICE disruption
Suspect -> Active: fresh heartbeat response
Active -> Closed: close, terminal failure, revocation, or lease deadline
Suspect -> Closed: close, terminal failure, revocation, or lease deadline
Closed -> [*]
```

The v1 authorization boundary details:

1. Resolve the service policy at listener startup from trusted local state keyed by profile and service. Persist a versioned policy record when a future feature imposes stronger requirements. Reject unknown schema versions, inaccessible stores, unrecognized mandatory requirements, and missing required keys. Check daemon and CLI versions/capability features so a new CLI never sends a protected job to an older daemon that could ignore security fields.
2. Advertise the required method in the authenticated Matrix `grant`. The connector sends `HELLO` on the established encrypted control channel with supported method IDs, bound to protocol version, instance, session, and authenticated peer. Preserve the same required method. A missing, conflicting, or unknown method ends the attempt; never pick a weaker method on retry.
3. In Authorizing, permit HELLO, matching authorization control messages, cancellation, and close only. The contract layer defines `AUTH_CHALLENGE`, `AUTH_RESPONSE`, and `AUTH_DENIED` on the control channel with strict unknown-field validation, a 1 KiB frame cap, session/challenge identifiers, `totp-v1`, remaining milliseconds, and a six-digit response echo. Unknown required messages fail closed. Ordinary device-only approval completes immediately after rechecking trust.
4. Send `READY` only after approval. Recheck the live generation and authorization at each stream open. Reject early stream channels and close on attempted bypass. Start heartbeat accounting after authorization. On failure invalidate capabilities, cancel tasks, and release capacity exactly once. Active session loss requires fresh admission. One authorized session can carry multiple TCP connections.
5. Keep the reducer deterministic. Inject policy decisions as events tagged with session, generation, and challenge ID; drop stale completions. The core/protocol contract layer implements TOTP policy/generation metadata, a 128-bit challenge bound to peer key, service instance, session, policy generation and connection, a 60 s absolute monotonic deadline separate from the 30 s handshake, three attempts per session, consumed-challenge rejection, and post-consumption recheck hooks with a crypto-free verifier interface. The `mxcat-totp` crate implements RFC 6238/QR/vault/keyring policy crypto and synthetic fixtures live under `tests/2fa/`. Runtime storage, actor, IPC and CLI enrollment/`--2fa` input are compiled only with the non-default `totp-v1` feature; default builds fail closed, Android lifecycle remains pending, and a security option is never accepted as a no-op. See [2FA authentication](2fa.md).

## Data channel and WebRTC setup

- The connector is always the WebRTC offerer. SDP and candidates are exchanged exclusively inside authenticated encrypted Matrix events scoped to the current grant.
- Bind DTLS fingerprints from that exchange to the actual transport through the WebRTC implementation. Require successful fingerprint verification and reject mismatches before opening any stream; negative DTLS fingerprint tests run against the real loopback WebRTC stack.
- Restrict negotiation to a data-only session. Reject unsolicited reoffers and unsupported protocol versions. Validate ICE credentials and candidate parsing through the stack. Drop mismatched generations and bound early candidates until the remote description is installed (bounded at 64 early candidates).
- Create one ordered reliable control channel named `mxcat.v1.control` before the offer. Confirm session ID, service generation, protocol version, and negotiated limits in `HELLO` and `READY` on that channel. Reject duplicates and data channels opened before confirmation.
- Only the connector may create TCP channels. Bind and accept on the client only after the listener sends READY and the client verifies it against the current session and policy. On bind failure close the session immediately. Report the local ready event only after the bind succeeds.
- One reliable ordered in-band DataChannel named `mxcat.v1.tcp.<id>` carries one stream, with a unique stream ID within the session. Never reuse IDs within a session; the adapter caps stream IDs at 4096 with 4096 tracked IDs.
- One writer per channel awaits send capacity with cancellation and a separate event pump. The per-channel send buffer limit is 128 KiB (zero is rejected because the pinned `webrtc` stack treats zero as unbounded); there are bounded outbound/inbound queues (64 frames outbound, 32 frames / 256 KiB inbound defaults), a 1 MiB SCTP receive-buffer bound, and a reserved control-traffic budget. Never drop or duplicate TCP bytes. If `try_send` is used, retain the exact pending frame and retry only when writable.

## Wire opcodes

Each DataChannel message carries exactly one frame: a one-byte opcode followed by payload. A stream begins with OPEN and one OPEN_OK or OPEN_ERR.

| Opcode | Name | Payload |
|---:|---|---|
| 1 | `OPEN` | Positive 32-bit big-endian receive credit in bytes, initially 64 KiB |
| 2 | `OPEN_OK` | Positive 32-bit big-endian receive credit in bytes, initially 64 KiB; sender may reduce to fit available capacity |
| 3 | `OPEN_ERR` | Two-byte big-endian error code |
| 4 | `DATA` | One or more arbitrary bytes, including zeros |
| 5 | `FIN` | No body; TCP EOF after queued data |
| 6 | `RESET` | Two-byte big-endian error code |
| 7 | `FIN_ACK` | No body; acknowledges FIN after flushing preceding bytes |
| 8 | `WINDOW_UPDATE` | Big-endian unsigned 32-bit credit increment |

Error codes for `OPEN_ERR` and `RESET`: `1` refused, `2` timeout, `3` limit, `4` protocol, `5` local I/O.

On channel open, the connector sends OPEN on that channel. The listener checks the live authorization permit, limits, and stream ID, then connects to the pinned listener-side target with a 5 second deadline after local source admission and session authorization, and replies OPEN_OK or OPEN_ERR. On refusal, close only that stream. Never accept peer-specified hosts or ports and never synthesize a generic HTTP response in the TCP tool.

## Credit and frame validation

- OPEN and OPEN_OK each carry a positive big-endian 32-bit receive credit in bytes, initially 64 KiB, allocated from both session and process budgets. Refuse admission if zero.
- A sender may reduce advertised credit to fit available capacity. Advertise an initial receive window in OPEN and OPEN_OK, add `WINDOW_UPDATE` with a big-endian u32 increment, and replenish credit only after writing bytes to TCP.
- Validate overflow, refuse DATA beyond remaining credit, and reserve capacity before granting it. Enable credit in both directions for v1.
- One DataChannel message carries exactly one frame. Reject unknown opcodes or malformed sizes before allocation. A zero-byte TCP read is EOF; an empty WebRTC message is invalid.
- Reserve outstanding advertised credit until used or reclaimed on teardown. Track transport queue bytes separately from receiver credit. Pause reads at high water (3/4 of queue budget) and resume below half; reserve 256 KiB of control budget in the TCP queue budget layer. Avoid blocking the WebRTC event loop on a slow socket. Keep the control event loop independent of stream writers; cancel awaiters when the stream or session closes.
- Split DATA at `min(16 KiB, negotiated maximum minus header, library receive limit minus header)`. Do not rely on TCP read boundaries.

## Limits

| Resource | Limit |
|---|---|
| Control event payload | 16 KiB before encryption |
| SDP total | 64 KiB; up to 8 fragments of at most 12 KiB raw each with transfer ID, part count, SHA-256 digest; inline SDP at most 12 KiB |
| ICE candidates | 64 per peer per generation; candidate line at most 1024 bytes; at most 64 early candidates |
| Initial receive credit | 64 KiB per direction per stream; adapter max receive credit 256 KiB |
| Open streams | 32 per session; stream IDs unique, max 4096 |
| Application queue | 256 KiB queued per stream per direction; 8 MiB per session; 64 MiB per daemon |
| Outbound DataChannel buffer | 128 KiB per channel; measured with transport bytes and one frame overshoot per writer |
| Data frame chunk | At most 16 KiB and bounded by negotiated and library limits |
| Stream ID | Unique within a session, never reused |
| Discovery window | 3 seconds default |
| Event TTL and clock skew | At most 30 seconds TTL for service messages, 120 seconds ceiling for enrollment, at most 10 seconds skew |
| Message deduplication | At least 2 minutes, bounded cache |
| Handshake deadline | 30 seconds default from grant through validated HELLO; grant accepts up to 300 seconds |
| Heartbeat interval | 20 seconds default each direction; grant accepts up to 120 seconds |
| Lease timeout | 120 seconds default; suspect at half; at least three heartbeats; grant accepts up to 1 hour |
| Busy wait | 150 seconds default; retry every 5 seconds with bounded jitter |
| Enrollment request | 120 seconds expiry; 16 pending cap; 5 per 60 seconds per requester; single use |
| Enrollment audit log | Private `audit.json`, schema-versioned, atomic, at most 512 records, identifiers/decisions/timestamps only |
| Matrix sync grace | 120 seconds before closing a healthy session if trust cannot refresh |
| Idle daemon | Exit after 60 seconds without jobs |

Limits count application queues separately from stack buffering. At 32 streams, 128 KiB per outbound channel gives a nominal 4 MiB plus control traffic, in-flight frames, and stack overhead. Peak resident memory under sustained load and two-host performance are not measured here and remain a validation task.

## Half-close and teardown

- On TCP EOF, send FIN after queued data. On receipt of FIN, flush preceding bytes, shut down only the local TCP write half, and send FIN_ACK. Continue the reverse direction.
- Close the channel after both FINs and acknowledgments, or abort after a bounded final drain. Do not impose a short timeout while a legitimate reverse response is still being produced.
- Unexpected channel close or socket error resets only that stream. Failure of an individual stream has no effect on the session lease.
- On session loss, close all streams and local listener sockets for that connector, cancel queued writes, and never replay partially transmitted requests or silently reattach a TCP stream to a new session.
- No synthetic bytes are injected for generic TCP streams. Application protocols own their own framing and errors.
- TCP half-close with delayed reverse response, byte-exact loopback E2E transfer, credit exhaustion, cancellation, and bounded limit behaviors are covered by deterministic TCP/core/runtime tests; live two-host Matrix/WebRTC/E2E TURN-relayed transfers and SSH were recorded as documented in [Testing and verification](testing.md), while half-close edge cases remain local deterministic coverage.

## Compatibility

- `v` identifies the protocol major version. Reject unknown major versions and malformed or missing required fields. `device-v1` remains the default. The protocol/core contract layer accepts `totp-v1` and defines the AUTH frames above; `mxcat-totp` provides the crypto/vault/policy adapter, and runtime/CLI TOTP execution and `2fa` enrollment/flags are feature-gated behind `totp-v1` and fail closed when disabled. Android lifecycle remains pending. See [2FA authentication](2fa.md).
- Unknown required message types fail closed. `AUTH_CHALLENGE`, `AUTH_RESPONSE`, and `AUTH_DENIED` are critical authorization control types with a 1 KiB cap. Never downgrade methods or fall back to plaintext, rooms, or another crypto implementation.
- The service event namespace is the fixed application-owned reverse-DNS value `de.hzdr.mxcat.v1` (`de.hzdr.mxcat.v1.signal` and `de.hzdr.mxcat.v1.enrollment`). It is not user-configurable; changing it is wire-incompatible and requires a protocol major version bump or explicit compatibility handling.
- CLI option spellings and ordering are a separate contract from the wire protocol. There is no compatibility alias required for the old two-positional CLI before release.
- Local direct signaling is a separate transport and authorization method (`local-mtls-v1`, ALPN `mxcat-signal/1`) for explicit local modes. It does not change Matrix event schemas, the fixed Matrix event namespace, or Matrix approval rules. The feature-gated CLI/runtime integration implements these modes and requires the `signaling.local.v1` capability on local IPC requests.
- Matrix SDK changes in the experimental custom to-device send API are adapter maintenance; a change must never trigger plaintext delivery, room fallback, or a second crypto implementation. Reject changing backend pins unless the lock, policy gates, and compatibility tests rerun.

## Synthetic traces

Synthetic traces use deterministic fake clocks and seeded loss/reordering in core tests. Protocol JSON/frame fixtures and deterministic state-machine, TCP, WebRTC-loopback, and engine-loopback tests are implemented; live-account traces remain unverified.

### Normal discovery and forwarding trace

```text
t=0.000s  C -> W  discover service=foo (new id, ttl 30s)
t=0.410s  W -> C  offer request_id=discover, instance=I1, port=4096,
                  mode=exclusive, availability=available
t=0.620s  C -> W  reserve request_id=offer, instance=I1, attempt=A1
t=0.800s  W -> C  grant session=S1, auth_method=device-v1,
                  handshake_ms=30000, heartbeat_ms=20000, timeout_ms=120000
t=0.900s  C -> W  rtc_offer session=S1, local SDP + DTLS fingerprint
t=1.000s  W -> C  rtc_answer session=S1, local SDP + DTLS fingerprint
t=1.050s  C <-> W ice batches and ice_done (same generation)
t=1.300s  C <-> W DTLS completes, fingerprint verified
t=1.320s  C -> W  HELLO on mxcat.v1.control (version, instance I1, session S1,
                  peer key, supported methods=[device-v1])
t=1.330s  W       state: Authorizing -> policy device-v1 satisfied -> Active
t=1.340s  W -> C  READY on control (S1, I1, limits)
t=1.350s  C       bind local 127.0.0.1:8080 succeeds, ready event emitted
t=1.360s  C -> W  open stream ID 1, DataChannel mxcat.v1.tcp.1, OPEN credit 64 KiB
t=1.380s  W       authorization rechecked, local source admitted,
                  target socket pinned, connect within 5s
t=1.400s  W -> C  OPEN_OK credit 64 KiB
t=1.500s  C -> W  DATA request bytes
t=1.600s  W -> C  DATA service response bytes, WINDOW_UPDATE as bytes written to TCP
t=1.700s  C -> W  FIN after request EOF
t=1.750s  W -> C  FIN_ACK after flushing request bytes; response direction stays open
t=2.500s  W -> C  DATA final response bytes, then FIN
t=2.520s  C -> W  FIN_ACK; both directions closed; channel closes
```

### Power loss and lease replacement trace

```text
t=21:00:00  last valid heartbeat response; lease refreshed
t=21:00:05  client machine loses power; transport failure notifications suppressed
t=21:00:45  replacement client requests foo, receives BUSY with retry delay
t=21:01:00  listener reaches suspect threshold (half of 120s timeout)
t=21:01:00..21:02:00  replacement client waits; no stale PONG accepted
t=21:02:00  at latest while running, listener releases the expired lease
t=21:02:05  replacement client retries with fresh request IDs and new attempt
t=21:02:20  new grant, fresh handshake, new session, READY, new listeners
```

Old browser sessions, HTTP requests, or TCP streams never migrate. Stale PONGs, old grants, and delayed candidates from the previous session are ignored. A recovered old client cannot evict the replacement.

### Half-close and blocked-consumer traces

```text
# Half-close with delayed response
C -> W DATA request
C -> W FIN
W -> C FIN_ACK after writing request bytes to target
W -> C DATA response after several heartbeat intervals
W -> C FIN
C -> W FIN_ACK
```

```text
# Blocked receiver and credit exhaustion
C -> W OPEN credit=65536
W -> C OPEN_OK credit=65536
W -> C DATA 65536 bytes (credit reaches zero)
C       pauses TCP writes while receiver is blocked
W       waits on WINDOW_UPDATE; control PING/PONG continues
C       closes stream or session; reserved credit reclaimed, writer wakes with
        cancellation/close error, no bytes silently dropped or duplicated
```

Failure and limit traces cover duplicate, expired, reordered, oversized, and corrupt events, invalid frames, zero credit, credit overflow, early data channels before READY, unknown required methods, replayed grants, and stale listener generations in the deterministic protocol/core/TCP/engine tests; live matrix.org TURN-relayed transfer/SSH evidence is recorded in [Testing and verification](testing.md), while public-network direct traversal beyond the recorded STUN-only failure remains pending.
