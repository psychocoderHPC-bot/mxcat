<!-- SPDX-FileCopyrightText: 2026 mxcat contributors -->
<!-- SPDX-License-Identifier: MPL-2.0 -->

# Android milestone

Android support is a later milestone and is not implemented as an application in this repository snapshot. No Android app, UniFFI crate, FFI bindings, Gradle project, or APK exists yet. The shared Rust library crates (`mxcat-protocol`, `mxcat-core`, `mxcat-matrix`, `mxcat-rtc`, `mxcat-tcp`, `mxcat-runtime`) are intended to back both the Linux release and the future Android app, and the Linux listener/protocol remain unchanged.

## Status

- Future milestone: no Android app or downloadable artifact; no Android lifecycle, Keystore, or UI code exists.
- Shared Rust workspace: CI includes an Android arm64 compile probe using NDK r27c and `cargo check --workspace --all-features --locked --target aarch64-linux-android`. The same all-features compile probe passed locally with NDK r27c during T2c; it is a compile check only, not an Android runtime, JNI, APK, or app test. See [dependencies](dependencies.md#android-probe).
- Live matrix.org evidence includes fresh-profile device-code login, device display naming, Element SAS verification (Chrome Element worked; Android Element X accepted but stalled after request acceptance without SAS symbols), `TRUST_REQUIRED` retry, mutual trust, live `request-access`/approver delivery (~8.3 s and ~20.8 s), TURN-relayed listen/connect transfers (0B–64 MiB and concurrent 8 MiB), SSH/`scp -O`, and STUN-only direct failure with an independent NAT proof. Final-binary live smoke is blocked by a locked local profile and deferred by the user. Public STUN direct traversal, live filtered-sync room-marker checks, live deny/multi-device race, live TURN expiry/refresh and relay-only, live systemd/OAuth/disclosure paths, two-host/one-hour performance, release publication (annotated unsigned `v0.1.0` tag exists on pre-PR #1/#2 commit `43fda97` and its staged artifacts lack local-signaling/2FA; no new tag or published release; asset upload blocked), and Android device behavior remain unverified in this environment. TURN pre-expiry refresh scheduling, filtered sync loop, login method selection, suspend-aware timers, and encrypted enrollment transport are wired and covered by Linux loopback/mock tests; loopback WebRTC/TCP and engine tests are verified on Linux.
- Target architecture: Kotlin with Jetpack Compose and UniFFI, using a Rust library built for `arm64-v8a` plus `x86_64` emulator tests.
- Priority: `connect` and device approval first. The app must reuse the same protocol fixtures and engine as Linux and interoperate with an unmodified released Linux listener; no such release exists yet.
- v1 parity: the `device-v1` authorization boundary remains the default. Optional TOTP core/protocol contracts, the `mxcat-totp` crypto/vault crate, and feature-gated Linux runtime/CLI TOTP commands exist, while Android single-use lifecycle/callback handling remains pending; F14 and Android Keystore/backup rules are tracked in [2FA authentication](2fa.md).

## Architecture and library boundary

```text
Android UI (Kotlin, Jetpack Compose, main thread)
        |
        v
mxcat Android library (UniFFI)
        |
        v
Rust engine (mxcat-core, mxcat-protocol, mxcat-matrix, mxcat-rtc, mxcat-tcp)
```

- Add `crates/mxcat-ffi/` during this milestone. Expose stable commands, events, and opaque handles. The core public API keeps CLI, Android, and Matrix SDK types out of its boundary.
- Android calls the engine directly, without Unix IPC and without a Linux daemon. Keep one runtime per application and profile; the engine owns Matrix credentials, the encrypted store, discovery, admission, and TCP streams.
- Commands are cancellable asynchronous calls. Events are subscribed with lifecycle-safe subscriptions; callbacks never require blocking the UI thread. Marshal UI updates onto the main thread.
- No polling loops, access tokens, device codes, OTPs, or crypto material in UI state snapshots. Show only user-facing state such as account, device ID, verification state, pending request, service, local port, state, and path.
- Keep the same state machine and authorization capability boundary as Linux: Matrix grant reserves capacity, encrypted WebRTC control confirmation and HELLO are verified, local policy authorizes, READY is sent, and only then may a local listener socket bind and accept streams.
- Preserve protocol v1 limits, deduplication, lease timers, and error codes. The shared runtime uses a suspend-aware monotonic clock (`CLOCK_BOOTTIME` on Linux and Android, matching Android elapsed realtime, with a process-monotonic fallback on other targets) for lease, heartbeat, suspect, session, handshake, discovery, and verification deadlines; the clock source is latched once, overdue timers run before new work is dispatched after a clock jump, and TCP accept/forward paths reject overdue sessions through a suspend-aware expiry guard. Deterministic suspend-jump tests cover lease expiry, stale I/O refusal, and fresh admission, while real Linux/Android OS suspend/resume and live timing remain pending. Capabilities and error codes map to the same recovery guidance as the Linux CLI.
- The existing Linux login path selects device authorization (preferred) or browser PKCE (loopback callback fallback) from `auth_metadata` over local IPC, with a passphrase-encrypted profile store and no OS keyring backend. Device-code login was exercised live on matrix.org on the earlier T12f/T13d stack; browser PKCE, live auth-metadata fallback, and any Android native login/session surface remain pending. Android needs its own native login/session surface and secure-store integration; it cannot reuse the Linux `/dev/tty` prompt.

## Engine lifecycle and background limits

- Start ongoing, user-initiated forwarding while the activity is visible and show a foreground notification with a Disconnect action.
- Validate the applicable foreground service type, permissions, time limits, and distribution policy against the actual target SDK. Do not assume perpetual background operation or immediate delivery of an approval prompt to a stopped app.
- Support opening the app to review pending approvals. A requester waiting for approval must be able to retry or continue after returning to the foreground; approval expiration remains binding.
- Handle activity backgrounding, locked screen, Doze, process death, and mobile-to-Wi-Fi transitions. If connectivity cannot be restored within the original active lease, close old TCP streams and require fresh connection intent.
- Never transfer an old session to a different device, replay partially transmitted requests, or silently reattach a TCP stream to a new session. A new connection requires fresh admission.
- Cancel jobs cleanly when the user disconnects or the foreground service ends; restore engine state from encrypted persistence, never stale sessions. The Linux runtime currently restores credentials only after passphrase unlock and never restores jobs/sessions; Android must preserve the same no-stale-session rule.

## Local port and browser handoff

- Bind the connector socket to `127.0.0.1` only, using an ephemeral or user-selected local port. Reject public and wildcard binds. A port collision returns a specific local socket error and requires a different port; never silently switch ports.
- After the listener sends READY and the client verifies the session, bind the local socket. Open the exact returned URL only after READY, through an Android browser intent.
- Provide a custom local port field and validate decimal ports 1 to 65535. A default can use the offered target port, but the UI shows the actual bound address.
- No VPN permission or root requirement. Check local-network permissions again at release time for the target SDK.
- The browser sends the local Host and Origin and may have certificate or origin assumptions about the original port. Document supported application settings and do not disable browser protections.

## Screens and approval UI (future)

The future Android UI covers:

- Account choice and device-code or supported native login, with a clear distinction between Matrix sign-in, cross-signing device verification, and mxcat approval. The current Linux CLI selects device-code preferred with browser PKCE loopback fallback from `auth_metadata`, rejects legacy SSO with a diagnostic, and device-code login was exercised live on the earlier T12f/T13d stack while browser PKCE and Android native login remain pending; Android needs a native surface for these flows.
- SAS verification with local symbol comparison and cancellation/expiry handling. Do not approve unexpected or mismatched requests.
- Trusted device management, including labels, device IDs, verification, approval state, and short fingerprints.
- Pending approval review: list bounded requests with requester, expiry, and short confirmation phrase; approve or deny explicitly. Approver privileges are not transitive. The shared backend has wired encrypted enrollment transport with remote approver flow, audit logging, loopback tests, and recorded live matrix.org `request-access`/approver delivery through the Linux CLI; Android end-to-end approval remains pending live validation.
- Service discovery with device IDs and ambiguity handling; pin a device for sensitive services.
- Custom local port, connection status, direct or relayed path, Open browser, and Disconnect.
- Clear error and recovery messages for missing trust, ambiguous names, busy leases, clock errors, blocked UDP, missing TURN, port collisions, and storage or key errors, without exposing secrets or remote network details.

Approval prompts require the app to be running with a live engine session or opened to review pending requests. Do not promise immediate push delivery to a stopped app or approval through an ordinary Matrix chat message.

## Permissions and storage (future)

- Declare `INTERNET`. Declare only permissions required by the chosen foreground service type and validated Android release policy; no root or VPN permission.
- Protect a random store key with Android Keystore. Keep the encrypted Matrix crypto store and credentials in app-private storage.
- Exclude credentials, crypto databases, and sensitive settings from Android backup and device transfer. A restore requires a fresh verified device session with new verification and approval.
- Keep tokens, device codes, SDP, raw payloads, and persistent private addresses out of logs, notifications, screenshots where avoidable, and UI state snapshots.
- The app never scrapes passwords or copies tokens from another Matrix client. A complete independent session import is allowed only with its matching crypto store, matching the Linux rule.
- No Android Keystore, UniFFI, Gradle, or Android storage code exists yet; these are milestone requirements, not current behavior. The current Linux passphrase file store is not an Android backend.

## Test plan (not executed for Android)

Required before claiming Android support:

- Build and link the Rust library for `arm64-v8a`; run protocol and engine tests on `x86_64` emulator. (Current CI/local coverage is only a workspace compile probe, which passed locally with NDK r27c and is repeated by the CI job.)
- Verify interoperation with an unmodified released Linux listener: discovery, approval, connect, multiple streams, TCP half-close, bounded queues, and graceful stop. An annotated unsigned `v0.1.0` tag exists on pre-PR #1/#2 commit `43fda97` and its staged artifacts lack local-signaling/2FA; no new tag or published Linux release exists and GitHub release asset upload is blocked. Live matrix.org onboarding/request-access and relay/SSH evidence is recorded in [Testing](testing.md), while further live Matrix/TURN paths, Android Element X SAS compatibility, two-host/one-hour performance, and release publication remain pending.
- Exercise device-code and browser PKCE login, SAS verification, approval/deny, approval expiry, revoked credentials, stale sessions, and reinstall with a new device ID; delegated approval uses wired encrypted enrollment transport but requires live homeserver validation first.
- Test a browser and a native client through a forwarded local port, including multiple profiles and local port collision.
- Test app background, locked screen, Doze, process death, mobile/Wi-Fi transition, foreground notification Disconnect, and battery consumption.
- Verify that reconnect after lease expiry closes old streams and requires fresh intent, and that an old session never transfers to another device.
- Verify Keystore protection and backup/device-transfer exclusion; confirm a restored install needs fresh verification.
- Confirm UI state, logs, notifications, and crash output contain no credentials, tokens, OTPs, SDP, raw payloads, or persistent private addresses.
- For optional TOTP, exercise foreground/background, screen rotation, prompt dismissal, process termination and duplicate callback delivery (F14 in [2FA authentication](2fa.md)): no persisted code or seed, no duplicate submission, single-use callback, and explicit fresh recovery; none of this Android lifecycle behavior is implemented or executed yet.
- Record device models, Android versions, target SDK, server versions, and measured battery/connectivity behavior with actual results. Mark unavailable hardware or provider checks as pending.

See [Protocol v1](protocol-v1.md), [Authentication](authentication.md), and [Security](security.md) for the shared engine contract. All Android implementation and Android device verification remain pending; the arm64 workspace compile probe passed locally with NDK r27c and is repeated by the CI job. Live evidence elsewhere includes the recorded matrix.org onboarding/request-access/relay/SSH/STUN-NAT campaign on the shared Linux backend; I31 added automated validation without rerunning live paths, final-binary live smoke is blocked by a locked local profile and deferred by the user, and the external pending gates are tracked in [Testing](testing.md).
