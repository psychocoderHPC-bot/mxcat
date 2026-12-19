<!-- SPDX-FileCopyrightText: 2026 mxcat contributors -->
<!-- SPDX-License-Identifier: MPL-2.0 -->

# mxcat

mxcat reaches a named TCP service on another computer, container, or private LAN you control without opening a public port, using Matrix for encrypted device discovery and WebRTC for the data path. **Status: Linux v1 implementation at final main commit `e3a502501b97b4d4ba779aaa34e4b638cb9e0688` (tree `bfcb5e7e1099684400ba04c22e33b14562576aea`, I24) with validation recorded in [Testing and verification](docs/testing.md). Final I24 automated validation on `hal` and `fwk394`: workspace default 528 passed/0 failed/5 ignored and all-features 529/0/5 on `hal`; `fwk394` `--skip e15` 527/0/5 and all-features 528/0/5, with the full run 478/1/5 hitting only the known IPv6-disabled `e15` environment failure; runtime 206/0/1 (performance test ignored), matrix 59 passed/4 ignored, rtc 44, cli 54, tcp 64 (63 passed plus 1 filtered on `fwk394`), core 52, protocol 49; default/all-features clippy, fmt, rustdoc, reuse 260/260, cargo deny root+fuzz, check-docs, systemd-analyze verify, benchmark dry-run/list, and release smoke pass; gitleaks 8.30.1 exact CI command reports 0 leaks; Rust 1.96 check/test passes 528/0/5 and all-features 529/0/5; both hosts build the identical release binary SHA-256 `2c0206e64c0db1a6aca864ff549e75df77fea04c84ae0f9513921025a43ab999` (96,828,920 bytes). Live device-code Matrix login, Element SAS verification, mutual trust, and TURN-relayed `listen`/`connect` transfers (small HTTP, 64 MiB, and two concurrent 8 MiB downloads) remain verified on the earlier T12f/T13d live-test stack; T14 onward is covered by automated validation only, and final-binary live smoke is blocked by a locked local profile and deferred by the user. Local loopback performance baselines are in [Performance](docs/performance.md); one-hour soak and two-host performance remain pending. Delegated enrollment live delivery, TURN expiry/refresh and relay-only, controlled STUN/TURN lab, OpenCode, real browser, Podman/third-host/NIC-DNS, real OS suspend/resume, foreign UID, live privacy room-marker, Android runtime, live systemd user manager, live STUN/TURN/OAuth/disclosure paths, two-host/one-hour performance, and final release tagging/publishing remain pending (packaging automation and procedure are prepared in `scripts/package-release.sh` and [docs/release.md](docs/release.md)); no release tag or published binary artifact exists.**

## Quick start

Prerequisites: Linux at both ends, Rust stable (workspace MSRV 1.96), a C/C++ compiler, CMake, `pkg-config`, and `perl`; SQLite is compiled from the bundled source through `cc`. See [dependencies](docs/dependencies.md) and the [CLI reference](docs/cli.md).

**Build once on each machine:**

```bash
git clone https://github.com/psychocoderHPC-bot/mxcat.git
cd mxcat
cargo build --release --locked -p mxcat-cli --bin mxcat
```

**First use on each machine:** `./target/release/mxcat login --user @you:example.org`; the prompt reads the profile store passphrase on `/dev/tty` with echo off, then selects the login method advertised by `auth_metadata` (device authorization preferred, browser PKCE with a loopback callback as fallback) and prints the verification URL and device user code when applicable. Verify the new device in an existing verified Matrix client such as Element (SAS or QR), or start SAS from the CLI with `./target/release/mxcat verify --device ELEMENT_DEVICE_ID` while accepting and comparing the symbols in Element. Then run `./target/release/mxcat devices` and compare the short fingerprint.

**Machine A** (service on `127.0.0.1:4096`; replace `HOME_ID` with Machine B's device ID from `devices`):

```bash
./target/release/mxcat trust --device HOME_ID
./target/release/mxcat listen foo -p 4096
```

**Machine B** (client side; replace `WORK_ID` with Machine A's device ID):

```bash
./target/release/mxcat trust --device WORK_ID
./target/release/mxcat connect foo -p 8080
```

Then open `http://127.0.0.1:8080/` on Machine B. `connect` binds `127.0.0.1:8080` on Machine B and forwards accepted TCP connections through the encrypted WebRTC session to `127.0.0.1:4096` on Machine A. If the direct UDP path is blocked, add `--turn matrix` to both `listen` and `connect`; the live two-host test selected `path=relay` through Matrix TURN with that option on both ends. Read [Getting started](docs/getting-started.md) for login, verification, trust, and recovery details, and the [CLI reference](docs/cli.md) for every command, option, exit code, and JSON event.

### Try it with a disposable HTTP fixture

If no service is running on port 4096 yet, start the synthetic fixture from this repository on Machine A in a separate terminal:

```bash
./examples/local-http-demo.sh 4096
```

On Machine B, after `connect` reports ready:

```bash
curl --fail --silent --show-error http://127.0.0.1:8080/
```

The expected body from the synthetic fixture is `mxcat-ok`. It serves one generated directory and is only for trying the forward; it is not a production service. Using `cargo run --release -- ...` instead of `./target/release/mxcat ...` is equivalent, for example `cargo run --release -- listen foo -p 4096`.

## Adding a new device / Matrix verification

`mxcat login` creates an independent Matrix device session for this installation. Login does not verify that device or the Matrix account. Verify the device through Matrix cross-signing before relying on it for `mxcat trust` or delegated approval.

**Why `mxcat devices` can show your own device as `verified=true`:** the local profile applies an own-device compatibility rule. When the Matrix SDK marks the current session's own device as locally verified, mxcat records that own device as `verified=true` even if account cross-signing has not verified it. Other profiles and Element treat the device as a non-own device and require Matrix cross-signing verification, so they show it unverified (red in Element) until verification completes. Do not treat the own-profile line as account-wide verification. Only an existing verified Matrix client or cross-signed account state establishes that the device belongs to the account.

See [Authentication and approval](docs/authentication.md) for the source-level explanation of `DeviceSummary.verified`, `cross_signed_by_owner`, and `verified_with_cross_signing`, and [Getting started](docs/getting-started.md) for the full walkthrough.

### Before verifying: establish a verified Element session

If the account is fresh or you deleted all old devices, no verified session may remain. Verify one current Element session first, then use that session to verify new mxcat devices:

1. In Element, open **Device overview** (the client used in this workflow shows Device overview, not Settings -> Sessions) and open your current Element session details. Copy the **Device ID** from the current Element session, not the `mxcat` device entry.
2. Complete verification for the current Element session using your security key, recovery phrase/key, or account password as offered by Element. If no verified device remains and these recovery steps cannot verify the session, reset cross-signing in Element, then verify the current session again. Do not verify mxcat devices while no verified active session exists.
3. On each mxcat machine, run `./target/release/mxcat devices` and copy the new mxcat device ID and short fingerprint. Labels such as `mxcat@laptop` are display labels only; select devices by device ID.

### Verify a new mxcat device

Start verification from mxcat toward the verified Element session:

```text
./target/release/mxcat verify --device ELEMENT_DEVICE_ID
```

- `mxcat verify` starts an outgoing SAS request only. It does not accept verification requests initiated from Element. Start the request from mxcat and accept it in Element.
- **Existing verified mxcat devices cannot verify a new mxcat device directly.** Incoming SAS is not implemented: the SDK only calls `request_verification_with_methods`, there is no incoming verification request subscription or IPC accept flow, and the engine's verify target check requires a target that is verified or owner-cross-signed. `newdev verify --device <existing mxcat ID>` therefore stalls waiting for acceptance until you cancel it or the 120-second verification timeout fires. Verify a new mxcat device through an existing verified Element session; supporting incoming SAS from mxcat would be a future feature.
- The target must already be a verified device or an owner-cross-signed device of the same account, and it must be able to accept the SAS request (use the verified Element session). Find the target Device ID under Element's Device overview for the current Element session. That target Device ID is the Element session ID, not the mxcat device ID. The command rejects the current mxcat device and unknown devices, and denies unverified devices that are not owner-cross-signed with `VERIFICATION_DENIED`.
- Launch one SAS verification at a time. Parallel SAS requests cancel each other, which can close the Element popup. Let a cancelled or mismatched request finish before retrying.
- When the symbols appear, compare the seven emoji and three decimal values on both clients. The CLI prints them to `/dev/tty` and asks `Matches the other device? [y/N]` with echo off. Only an explicit `y` or `yes` confirms. A missing controlling terminal fails closed with `VERIFICATION_INTERACTIVE_REQUIRED`; JSON output never contains SAS symbols or auto-confirms.
- After Element accepts and you confirm with `y` on `/dev/tty`, mxcat can return `TRUST_REQUIRED: device trust state changed during refresh; retry`. This is a concurrent trust-refresh race during the post-verification refresh. Refresh device state with `./target/release/mxcat devices`, then re-run `./target/release/mxcat verify --device ELEMENT_DEVICE_ID` once. That starts a new SAS request; accept and confirm the new symbols and verification succeeds.
- After verification succeeds, run `./target/release/mxcat devices` on each profile. Other profiles and Element should now report the device as Matrix-verified. Then approve peers with `mxcat trust --device DEVICE_ID` after comparing fingerprints locally.

Device IDs identify devices, while labels are not authoritative. Profiles isolate local state, credentials, sockets, and jobs. Three profiles such as `listener`, `admin`, and `requester` are three separate Matrix devices on the same account, not three accounts. Each device must be verified separately: after the listener and admin devices are verified, the listener profile sees them as `verified=true`, while the requester device remains unverified until its own SAS verification completes. The encrypted profile store reads its passphrase from `/dev/tty` with echo off and requires the passphrase again after a daemon restart; an idle daemon exits after 60 seconds without jobs, so credentials and approvals persist while live sessions and jobs do not.

### Delegated approval prerequisites (`request-access`)

Delegated approval uses the same account and verified devices. Complete Matrix verification for every device first.

- The requester must be Matrix-verified and must already trust the listener locally: run `mxcat trust --device LISTENER_ID` on the requester before `mxcat request-access --device LISTENER_ID`.
- The listener does not need to pre-approve the requester. The enrollment event family accepts a verified same-account requester without prior mxcat approval, while the listener still requires an explicit approval decision before granting access.
- To bootstrap a remote approver, on the listener designate a Matrix-verified admin device that the listener already trusts and directly approves: `mxcat trust --device ADMIN_ID` then `mxcat approver add --device ADMIN_ID`. Verify the admin is a directly approved local root; `approver add` rejects unverified or untrusted devices with `TRUST_REQUIRED`.
- If no approver is configured on the listener, the listener itself becomes the approver and approves locally with `mxcat approvals` and `mxcat approve --request REQUEST_ID`. With configured approvers, a request sent to the listener is routed to a configured approver.
- The requester must stay Matrix-verified through the decision. Approval rechecks the fresh requester listing, verification state, and key fingerprint; a reset or key change invalidates the request.
- Requests expire after 120 seconds, allow one pending request per requester, cap pending requests at 16, and allow 5 requests per 60 seconds per requester. Requests are single-use.
- Live enrollment delivery between real homeserver devices and a live `request-access`/approver run have not been recorded as passed. Keep the live-verified mutual local `mxcat trust --device DEVICE_ID` path on both peers while live delegated delivery remains unverified.

### Device verification troubleshooting

| Symptom | Cause | What to do |
|---|---|---|
| New device is red in Element or `verified=false` on another profile | Login did not verify the device; cross-signing verification is incomplete | Verify one existing Element session first, then run `mxcat verify --device ELEMENT_DEVICE_ID` from mxcat and compare symbols in Element. |
| Own profile shows `verified=true`, Element or all other profiles show `verified=false` | Own-profile self-view uses the own-device compatibility rule, not account-wide cross-signing | Ignore the own-profile `verified=true` line as proof of account verification; verify through Element/SAS and check another profile or Element. |
| Listener profile shows listener/admin `verified=true`, but requester still shows `verified=false` | Listener, admin, and requester are separate Matrix devices | Complete SAS verification for the requester profile too; verifying listener and admin does not verify requester. |
| Element verification popup closes quickly, or requests cancel | Parallel SAS requests cancel each other; a request also expires or was mismatched | Launch one `mxcat verify` at a time, accept one request in Element, and retry only after the old request is cancelled or finished. |
| `newdev verify --device <existing mxcat ID>` stalls and ends in cancel or timeout | mxcat supports outgoing SAS only and has no incoming verification request subscription or IPC accept flow; the existing mxcat device cannot accept the request | Cancel the stalled command and verify the new mxcat device using the verified Element session ID from Device overview as the target. Do not use an existing mxcat device ID as the target unless incoming SAS support is added later. |
| `VERIFICATION_DENIED` | Target is unknown, the current mxcat device, unverified and not owner-cross-signed, or the peer denied/cancelled verification | Copy the current Element session Device ID from Device overview (the Element session ID, not the mxcat device ID), verify that Element session first, and start one outgoing request from mxcat. |
| `TRUST_REQUIRED: device trust state changed during refresh; retry` after `y` | Concurrent trust refresh during post-verification refresh | Refresh with `mxcat devices`, then re-run `mxcat verify --device ELEMENT_DEVICE_ID` once; accept and confirm the new SAS request, which succeeds. |
| `TRUST_REQUIRED` | Device or approver is not Matrix-verified, not locally trusted, or the requester/listener approval prerequisite is missing | Verify the device, run `mxcat trust --device DEVICE_ID` on the local machine, and recheck approver/request-access prerequisites. Re-verify after a reset. |
| Element shows Device overview only, with no Settings -> Sessions entry | The client exposes the current session under Device overview | Open Device overview, select the current Element session details, and copy its Device ID. |
| Element-initiated verification never appears in mxcat | mxcat only starts outgoing SAS verification | Start from mxcat with `mxcat verify --device ELEMENT_DEVICE_ID` and accept in Element. |
| Request expired or approvals list empty | Enrollment request lifetime is 120 seconds; rate limit is 5 per 60 seconds; only one pending request per requester | Retry with a fresh `mxcat request-access --device LISTENER_ID` after confirming verification and trust. |
| Passphrase prompt repeats or command says `STORE_LOCKED` | The daemon exited after 60 idle seconds or the profile store is locked | Run a command with a controlling terminal and enter the profile passphrase on `/dev/tty`; credentials and approvals remain stored. |

## Current status and limitations

**Implemented in this repository snapshot:**

- A nine-member MPL-2.0 Cargo workspace (eight `mxcat-*` crates plus `tools/feasibility`) with edition 2024 and MSRV 1.96: `mxcat-cli`, `mxcat-core`, `mxcat-local`, `mxcat-matrix`, `mxcat-protocol`, `mxcat-rtc`, `mxcat-runtime`, `mxcat-tcp`, and `tools/feasibility`.
- `mxcat-protocol`: validated service and enrollment message types, SDP fragment/reassembly codec, binary DataChannel frame codec, credit accounting, limits, and fixtures, plus a separate `fuzz/` cargo-fuzz workspace for frame, service-message, and enrollment-message decoders.
- `mxcat-core`: deterministic session machine, discovery/admission/lease/failover logic, authorization policy boundary (`device-v1`), typed local signaling specifications and `local-mtls-v1` principals/authorizer, and error/exit mapping.
- `mxcat-local`: optional Rust-only local signaling transport with validated identity directories, rustls mutual TLS and ALPN `mxcat-signal/1`, bounded JSON frames, direct listener/client with bounded retry, and a Linux-only optional `mdns` DNS-SD adapter. The default-off `local-signaling` feature wires the CLI/runtime path; see [Local signaling](docs/local-signaling.md).
- `mxcat-matrix`: pinned `matrix-sdk` 0.21.0 adapter, canonical filtered-sync privacy guard, explicit HTTPS homeserver override that skips well-known and validates host binding, device directory and verification state, trust/revocation, delegated enrollment state, Matrix TURN credential fetch/refresh validation, deterministic OAuth refresh deadline/backoff policy, and a fail-closed passphrase-encrypted file store.
- `mxcat-rtc`: pinned `webrtc` 0.21.4 adapter with DTLS fingerprint enforcement, 128 KiB per-channel send buffer, bounded queues, path statistics, STUN/TURN/IP-family policy, and real-stack loopback tests including negative DTLS cases.
- `mxcat-tcp`: endpoint parsing and address policy, DNS pinning, interface and source-CIDR policy, authorized pinned target dialing, stream flow control/credit, TCP half-close, and session listener/connector multiplexing with bounded stream counts and queues.
- `mxcat-runtime`: per-profile daemon, private Unix IPC with `SO_PEERCRED`, 64 KiB framed protocol/version/capability checks, profile store/logging, production engine composition, loopback E2E forwarding tests, interactive login with `auth_metadata` selection (device-code preferred, browser PKCE loopback fallback, legacy SSO rejected with a diagnostic), interactive SAS device verification, passphrase unlock, encrypted session restore (credential schema v2), single filtered sync owner with backoff, sync-failure admission stop and 120s grace control-plane events, trust refresh on restore and device updates, privacy-poison shutdown, serialized approval persistence with fail-closed poison handling and pre-connect `NO_ICE_PATH` mapping, automatic pre-expiry OAuth access-token refresh scheduling with injected clock/timer and single-owner serialization, pre-expiry Matrix TURN refresh scheduling, encrypted enrollment transport with remote approver flow, suspend-aware `CLOCK_BOOTTIME` monotonic deadlines with overdue-before-dispatch checks, deterministic suspend-jump tests, and a bounded `audit.json` log.
- `mxcat-cli`: full clap command model, ordering/validation, config/env precedence, JSON schema 1 output, exit codes, completions, man page generation functions, daemon auto-start, IPC commands, `/dev/tty` passphrase prompt, login polling with a safe `method` label, `verify` SAS command, enrollment and approval commands, and foreground listen/connect signal handling.
- Documentation check script, REUSE 3.3 metadata, canonical `LICENSES/MPL-2.0.txt`, CI workflows for formatting/checks/tests/docs/release build/REUSE/cargo-deny/Android compile probe/Linux arm64 cross-build/protocol cargo-fuzz smoke, and the documentation in this directory.

**Verified in this environment:**

- Final validation at final main commit `e3a502501b97b4d4ba779aaa34e4b638cb9e0688` (tree `bfcb5e7e1099684400ba04c22e33b14562576aea`, I24) is recorded in [Testing and verification](docs/testing.md): `hal` workspace 528 passed, 0 failed, 5 ignored (all-features 529/0/5); `fwk394` `--skip` 527/0/5 (all-features 528/0/5; full run 478 passed, 1 failed, 5 ignored, only the known IPv6-disabled `e15` failure, no timing flake); runtime all-features 206/0/1 (performance test ignored), matrix `--features sdk` 59 passed/4 ignored, rtc 44, cli 54, tcp 64 (63 passed plus 1 filtered on `fwk394`), core 52, protocol 49; default/all-features clippy, fmt, rustdoc, release build, reuse 260/260, cargo deny root+fuzz, check-docs, systemd-analyze verify, benchmark dry-run/list, and release smoke pass; gitleaks 8.30.1 (0 leaks); Rust 1.96 check/test 528/0/5 and all-features 529/0/5; both hosts produced the identical release binary SHA-256 `2c0206e64c0db1a6aca864ff549e75df77fea04c84ae0f9513921025a43ab999` (96,828,920 bytes). T27 performance/systemd/CLI documentation, D1 discovery follow-up, and T28/T29/T30 credential and refresh serialization fixes are integrated and validated on this main.
- Live two-host Matrix relay test verified device-code OAuth login on `hal` and `fwk394` on matrix.org, Element SAS verification of both mxcat processes (`mxcat verify --device`), mutual `mxcat trust`, both devices verified, `--turn matrix` on both ends with `path=relay`, verified DTLS fingerprint, accepted `HELLO`/`READY`, small HTTP `mxcat-ok`, a 64 MiB download matching its SHA-256, and two concurrent 8 MiB downloads matching their SHA-256 with `streams=2` mid-status; `stop` cleaned up both jobs.
- The workspace declares MSRV `rust-version = "1.96"`; Rust 1.96.0 check/test evidence recorded during T2b/T2c is in [dependencies](docs/dependencies.md), the I24 final validation reran Rust 1.96.0 workspace checks/tests (528 passed/0 failed/5 ignored default, 529/0/5 all-features), and CI pins Rust 1.96.0 for the minimum-rust job. The release binary target builds as `target/release/mxcat`; CLI help/version/completions/man functions work offline.

**Pending or not verified in this environment:**

- **Live Matrix path:** device-code login, Element SAS verification of both mxcat processes, mutual trust, explicit two-host discovery, TURN-relayed `listen`/`connect` forwarding, and small/64 MiB/concurrent 8 MiB transfers are verified live on matrix.org. Browser PKCE, filtered `/sync` request shape and server enforcement, live privacy room-marker/store inspection, device-directory refresh, live revocation/token-refresh propagation, live sync-failure recovery, and real-account compatibility beyond those runs remain pending; delegated enrollment live delivery is pending below. The automated final-binary release smoke passed; a live final-binary smoke was blocked by a locked local profile and deferred by the user, so live evidence remains limited to the earlier T12f/T13d stack and T14 onward is covered by automated validation only.
- **Delegated enrollment transport:** the protocol and Matrix enrollment schemas are unified, and the production backend sends and receives encrypted enrollment events over single-recipient encrypted to-device messages with authenticated sender user/key/verification checks, recipient binding, deduplication, and schema validation; a verified same-account device may send a rate-limited enrollment request without prior mxcat approval, while requester/listener/approver challenge/decision flow and higher-layer approval authority checks run in the engine. Requester/listener/approver challenge/decision flow and persistence are covered by loopback tests; live delivery to real homeserver devices, SDK recipient failures, and live-gated tests remain pending, and the production backend fails closed without an attached live session. Mutual local `mxcat trust` is verified live; keep using it while delegated enrollment live behavior is verified. Decisions and approver changes append to private `audit.json` (schema-versioned, capped at 512 records, identifiers/decisions/timestamps only; no secrets, tokens, keys, SDP, or payloads).
- **TURN refresh and live relay:** Matrix TURN credentials are fetched through the SDK from `GET /_matrix/client/v3/voip/turnServer`, validated, and refreshed before TTL expiry by the runtime using the injected clock (refresh margin `min(TTL/4, 30s)`). Expired credentials are rejected before allocation; ordinary `--turn matrix` warns and continues with configured direct candidates on refresh failure or expiry, while `--relay-only` fails closed and closes the peer. Live relay is verified for basic two-host `listen`/`connect` transfers through matrix.org TURN when direct UDP between container public endpoints was blocked (small HTTP, 64 MiB, and two concurrent 8 MiB downloads matched hashes). Live TURN credential expiry/refresh, live `--relay-only`, controlled TURN/STUN lab, and NAT traversal remain pending. When direct UDP is blocked, configure `--turn matrix` on both ends.
- **Explicit `--homeserver`:** the URL is validated as HTTPS without credentials, query, or fragment, normalized, and must have a host equal to the Matrix server-name host or a subdomain beneath it. A valid override skips the well-known lookup, disables the SDK's own well-known lookup, and is checked against the effective client homeserver. Live use against a homeserver remains untested.
- **Login method coverage:** login queries `GET /_matrix/client/v1/auth_metadata`, prefers OAuth device authorization, falls back to OAuth browser PKCE with a loopback callback listener on `127.0.0.1` when advertised, and returns a clear `LOGIN_UNSUPPORTED` diagnostic when neither is usable or for legacy Matrix SSO (the SDK build has no SSO feature). Device-code login is still polled over IPC at a fixed 5-second display cadence (the SDK owns the actual token polling/slow-down); browser PKCE displays a safe HTTPS URL only with a 1-second poll cadence and 600-second expiry. There is no password scraping or Element token import. Device-code approval was exercised live on matrix.org and Element SAS verification works through `mxcat verify --device`; browser PKCE callback and live auth-metadata fallback remain untested.
- **Storage:** credentials are stored in a passphrase-encrypted private file store using a self-contained PBKDF2-HMAC-SHA256/HMAC-SHA256 construction. No OS keyring/Secret Service backend is implemented in this workspace; the passphrase is read from `/dev/tty` with echo off, sent over peer-verified local IPC, and absent or wrong passphrases fail closed. Credential schema v2 includes serialized OAuth session material; version 1 records remain readable. Profile restart and passphrase unlock were exercised during the live run. Private state metadata includes `approvals.json`, `policies.json`, and bounded `audit.json`.
- **Privacy behavior:** the runtime issues filtered classic sync with the canonical room/presence/account-data exclusion on every request, including restart and reconnect, and validates the plan before each request; live homeserver request shape and enforcement are untested. A privacy violation poisons the live session, stops sync and new admissions, and fails live operations until a fresh store is used; stored-session room content is also refused on login/restore. A deterministic local SDK harness test verifies that matrix-sdk 0.21 completes state-store writes before to-device callbacks; the privacy guard checks after `sync_once`, so SDK storage may already have persisted a hostile response's room content before rejection and poisoning. The guard cannot undo that storage; live homeserver enforcement is untested. `mxcat doctor` reports the effective account and privacy/isolation/token mode (`filtered_sync_only`, `server_enforced_isolation=false`, `standard` or `strict_isolation_refused` when `[privacy] strict_isolation = true` is loaded, and `broad_oauth_client_scope`); the broad-scope warning is printed before `mxcat login` authorization and `mxcat trust` (including non-interactive/redirected output). `mxcat login --strict-isolation` or `[privacy] strict_isolation = true` refuses the general broad-scope token before store unlock or authorization with `STRICT_ISOLATION_REFUSED` and dedicated-account guidance. The daemon loads the selected profile's `[privacy] strict_isolation` as authoritative login policy at startup, so a legacy/raw Login IPC frame omitting the field cannot bypass it; no server-enforced isolation is claimed, and a dedicated Matrix account is recommended for account-level isolation.
- **STUN URI syntax:** the CLI/config parser accepts `stun:` and `stuns:` URI syntax, while the current WebRTC network policy validates only `stun:` URIs and rejects others before use. Use `stun:HOST:PORT`.
- **Network disclosure:** before the first ICE gathering for a job whose effective policy configures an external STUN host or `--turn matrix`, the daemon returns `network_disclosure_required` with the configured STUN hosts (scheme/host/port), TURN mode, relay-only/family settings, and the network metadata that will be observed or contacted. The CLI prints that disclosure on `/dev/tty` and requires an explicit `y`/`yes` answer (`Allow mxcat to contact these STUN/TURN services and gather ICE candidates? [y/N]`); refusal or a missing controlling terminal returns `NETWORK_DISCLOSURE_DECLINED`/`NETWORK_DISCLOSURE_REQUIRED` (exit 2) and starts no job or STUN/TURN gathering. On a locked store the disclosure is returned before unlock or Matrix session restore/sync, so refusal leaves the store locked and starts no unlock, backend session, or network gathering. `--json` keeps the prompt on the controlling terminal; host-only `--no-stun --turn off` contacts no external STUN/TURN host and needs no confirmation. After gathering, `mxcat status` returns observed local candidate type/IP/port/protocol only to the IPC connection that owns the job; other same-UID daemon connections receive candidate type only, and logs keep addresses redacted. Live interactive confirmation and a controlled STUN/TURN lab remain pending.
- **Automatic token refresh:** the daemon runs one automatic OAuth refresh scheduler before modeled token expiry using the injected clock and timer. It refreshes through the single-owner primitive without holding shared locks across SDK awaits, persists refreshed credentials atomically through the store, retries transient failures with bounded backoff, and fails closed on expiration, revocation, mismatch, or persistence failure while surfacing safe `auth_refresh` state in `mxcat doctor`. Mock-clock tests cover pre-expiry scheduling, concurrent-caller coalescing, persistence without plaintext tokens, expiry/revocation, and shutdown without leaked tasks. The SDK session does not expose server token expiry, so scheduling uses optional stored expiry metadata with a bounded default lifetime; live homeserver token refresh and terminal revocation propagation remain pending.
- **Suspend handling:** runtime lease, heartbeat, suspect, session, handshake, discovery, and verification deadlines use a suspend-aware monotonic clock (`CLOCK_BOOTTIME` on Linux/Android, process-monotonic fallback elsewhere) with one latched clock source, overdue timers run before new work is dispatched after a clock jump, and TCP accept and forwarding paths enforce a suspend-aware lease expiry guard before I/O. Deterministic suspend-jump and expiry-guard tests pass; real Linux OS suspend/resume across a live lease remains pending.
- **Android:** no Android app, UniFFI/FFI crate, Gradle project, or APK exists. The workspace `cargo check --workspace --all-features --locked --target aarch64-linux-android` compile probe passed locally with NDK r27c (compile-only), and CI has an `android-arm64` job that repeats the probe with NDK r27c; runtime, JNI, APK linkage, and device behavior remain pending.
- **Linux arm64 and protocol fuzzing CI:** CI adds a `linux-arm64` cross-build job pinned to `aarch64-unknown-linux-gnu` with the cross gcc toolchain and a `fuzz` job with reviewed `frame_decode`, `message_decode`, and `enrollment_decode` cargo-fuzz harnesses in the separate `fuzz/` workspace. The arm64 all-features `cargo check` exited 0 locally and the harnesses built and completed local 5-second smoke runs with no crash; the GitHub Actions jobs themselves, the 60-second per-target CI smokes, arm64 runtime/hardware testing, and extended fuzzing campaigns have not run.
- **Local signaling (feature-gated):** `mxcat-core`, `mxcat-protocol`, `mxcat-local`, and `mxcat-rtc` implement the typed local signaling specifications, disposable mTLS identity validation, bounded direct transport, optional Linux mDNS adapter, and strict local host-only ICE policy. `mxcat-cli` and `mxcat-runtime` implement the default-off `local-signaling` Cargo feature, explicit `--signaling direct|mdns` options, local IPC requests, runtime jobs/discovery, owner-only status and event fields, and feature/capability gates; Matrix remains the default and feature-off builds reject local commands before daemon state. Disposable fixtures, feature-off rejection, A1 preflight, direct loopback matrix runner, and gated CI jobs are under `tests/local-signaling/`; isolated private-IP/mDNS lab runs remain gated. See [Local signaling](docs/local-signaling.md).
- **TOTP:** optional runtime and CLI support is compiled only with the non-default `totp-v1` Cargo feature; default builds use only `device-v1` and reject TOTP requests, stored TOTP policy, and reserved `2fa`/`totp-v1` identifiers and flags. The feature-gated runtime implements listener-only encrypted storage, sticky policy, private non-JSON enrollment QR delivery to trusted terminals, rotation requiring the current code (with explicit recovery), monotonic rate limits and clock-jump warnings, an external rollback anchor, pending-seed expiry, and connector challenge/response enforcement; the feature-gated CLI implements `2fa init/list/verify/rotate/remove/bind/unbind`, `--2fa[=NAME]`, `--2fa-stdin`, `lock` and `unlock`. Contract/crypto layers and synthetic fixtures are in `mxcat-core`, `mxcat-protocol`, `mxcat-totp` and `tests/2fa/`. Android lifecycle remains pending. See [2FA authentication](docs/2fa.md).
- **Release:** packaging automation (`scripts/package-release.sh`) and procedure ([docs/release.md](docs/release.md)) are prepared and validated without publishing; no release tag, published binary, published source archive, checksum set, notice bundle, or package exists yet.

## How it works

One Matrix account holds one independent verified device session per mxcat installation. A single filtered Matrix sync owner per live profile delivers encrypted to-device events and device-key updates without rooms; discovery, offers, reservations, grants, SDP, and ICE candidates travel as encrypted Matrix to-device events, and no room is created or persistent service directory exists. Protocol v1 uses the fixed release event namespace `de.hzdr.mxcat.v1` (`de.hzdr.mxcat.v1.signal` and `de.hzdr.mxcat.v1.enrollment`), adopted from the controller institutional reverse DNS; it is not user-configurable, and changing it is wire-incompatible without a protocol major version bump or explicit compatibility handling. WebRTC carries TCP traffic over one reliable ordered data channel per accepted TCP connection, protected by DTLS between the two mxcat processes. Olm protects the signaling that binds the DTLS fingerprints.

The listener waits for Matrix requests and connects outward to a fixed local target only after a stream is authorized. It never binds the target port. The connector owns the local TCP listening socket on the machine where you run `connect`; the default bind is loopback, and a non-loopback bind requires an explicit source restriction. Neither command edits router settings, opens UPnP mappings, or changes a firewall. See [Security](docs/security.md) for the threat model and residual risks.

## Prerequisites and installation

- Linux at both endpoints for v1; Android is a later milestone (workspace arm64 compile probe passes; no app or APK).
- Rust stable installed with rustup. The workspace uses edition 2024, resolver 3, and `rust-version = "1.96"`; CI checks Rust 1.96.0 and Rust 1.96.0 checks/tests were measured during T2b/T2c, while the lockfile was generated with Rust 1.100.1. See [dependencies](docs/dependencies.md).
- A C/C++ compiler, CMake, `pkg-config`, and `perl` for native crates (`aws-lc-sys`, `ring`, and the bundled SQLite amalgamated build). SQLite 3.54.1 is compiled statically from the bundled `libsqlite3-sys` source; no system SQLite development package is required unless `LIBSQLITE3_SYS_USE_PKG_CONFIG` is deliberately set.
- A Matrix account on a homeserver that advertises OAuth device authorization or browser PKCE in `auth_metadata` and supports device verification. A working homeserver account does not itself authorize exposing a service: the network owner must permit remote access and the chosen STUN or TURN provider.

Build from source:

```bash
git clone https://github.com/psychocoderHPC-bot/mxcat.git
cd mxcat
cargo build --release --locked -p mxcat-cli --bin mxcat
./target/release/mxcat --help
```

Installation is a copy of `target/release/mxcat` into a directory on your `PATH` or invoking it by path. The default build enables the production Matrix SDK and WebRTC backends through `mxcat-runtime` default features. No prebuilt release binaries, system packages, or crates.io publication exist. Production feature combinations and packaging are tracked in [dependencies](docs/dependencies.md) and [CHANGELOG](CHANGELOG.md); release packaging automation and artifacts are documented in [docs/release.md](docs/release.md).

## First-use commands

The three decisions are separate: sign in to Matrix, verify the new device through account cross-signing in an existing verified client, and approve the peer for mxcat access. The login command reads the profile store passphrase from `/dev/tty` with echo off; no passphrase is accepted from arguments or environment variables. Pass `--quiet` or `--json` when automation should not mix chatter with machine-readable output.

```bash
# On each machine: sign in, create the encrypted profile store, then list devices.
./target/release/mxcat login --user @you:example.org
./target/release/mxcat devices

# On each machine: approve the other machine's verified device ID after
# comparing its fingerprint locally.
./target/release/mxcat trust --device HOME_ID    # on Machine A, for Machine B
./target/release/mxcat trust --device WORK_ID    # on Machine B, for Machine A

# Delegated approval is wired over encrypted enrollment events and covered by
# loopback tests; live homeserver delivery is unverified. Mutual local trust
# is verified live; keep it as the working path while delegated delivery is tested.
./target/release/mxcat approver add --device ADMIN_ID
./target/release/mxcat approver list
./target/release/mxcat request-access --device WORK_ID
./target/release/mxcat approvals
./target/release/mxcat approve --request REQUEST_ID
./target/release/mxcat deny --request REQUEST_ID
```

Before authorization, `login` and `trust` print the broad OAuth scope warning to stdout (a `warning` result event in JSON mode), even when output is redirected or `--quiet` is used. `mxcat login --strict-isolation` or `[privacy] strict_isolation = true` refuses a general broad-scope token with `STRICT_ISOLATION_REFUSED` and explains the dedicated-account option; the daemon also enforces the configured profile policy on raw/legacy Login IPC frames that omit the request field, before store unlock or backend authorization. During `login`, device authorization prints a verification URL and user code to enter in a browser; browser PKCE fallback prints an authorization URL and waits for the loopback callback after you finish in the browser. Browser approval may require SSO. A QR representation of the complete device-code verification URL may be encoded by another client, but the URL and user code are the user-facing values. The internal device code, PKCE state, and tokens are never printed. If a previous session exists, running any command that needs the store while it is locked prompts for the passphrase and unlocks the encrypted profile store over peer-verified local IPC; a wrong or missing passphrase fails closed. Ctrl+C cancels a pending login with exit status 130. Device denial exits 10; expiry or cancellation reports a stable error and leaves no stored session.

Details, recovery, revocation, and Element compatibility are in [Getting started](docs/getting-started.md) and [Authentication](docs/authentication.md). The complete option, precedence, exit-code, JSON, and config reference is in [docs/cli.md](docs/cli.md).

## Defaults

| Setting | Default | Notes |
|---|---|---|
| Config file | `$XDG_CONFIG_HOME/mxcat/config.toml` | Home default `~/.config/mxcat/config.toml`; `-c/--config`; explicit missing file is an error |
| State directory | `$XDG_STATE_HOME/mxcat/<profile>/` | Home default `~/.local/state/mxcat/<profile>/`; encrypted credentials plus private approval/policy metadata and bounded `audit.json` |
| Runtime directory | `$XDG_RUNTIME_DIR/mxcat/<profile>/` | Private directories `0700`; IPC socket `0600`; peer UID checked with `SO_PEERCRED`; `HOME` must be absolute and `XDG_RUNTIME_DIR` must exist privately |
| Profile | `default` | `--profile NAME`; isolated sockets, storage, trust, and jobs |
| Listen target | Required; `-p PORT` expands to `127.0.0.1:PORT` | `--target HOST:PORT` or `-T`; fixed for one listener generation |
| Listen mode | Exclusive | `--multi` enables multi-client mode with `--max-clients 4` by default, range 1 to 16 |
| Heartbeat | 20s | `--heartbeat DURATION`; suspect at half the lease timeout |
| Lease timeout | 120s | `--timeout DURATION`; at least three heartbeat intervals |
| Handshake timeout | 30s | `--handshake-timeout DURATION`; from grant through authenticated control confirmation |
| Connect bind | `127.0.0.1` on the offered port | `--bind IP:PORT`, `--interface IFNAME`, or `-p PORT`; non-loopback requires `--allow-from CIDR` |
| Busy wait | 150s | `--wait DURATION`; `--no-wait` equals 0s; single initial attempt allowed |
| Discovery timeout | 3s | `--discovery-timeout DURATION`; config uses `discovery.timeout_seconds` |
| STUN | `stun:stun.cloudflare.com:3478` | `--stun URI` replaces the list; `--no-stun` disables gathering; both endpoints must opt out to avoid external STUN |
| TURN | `off` | `--turn matrix` uses authenticated homeserver relays and schedules pre-expiry refresh; `--relay-only` requires matrix mode and fails closed; use `--turn matrix` on both ends when direct UDP is blocked; live relay basics verified, expiry/refresh and relay-only live pending |
| ICE address family | Automatic | `-4/--ipv4` or `-6/--ipv6` are exclusive filters, independent of TCP target family |
| Signaling backend | `matrix` | Local `direct` and `mdns` modes are explicit and feature-gated behind `local-signaling`; see [Local signaling](docs/local-signaling.md) |
| Log level | Warn plus normal results | `-v` may repeat up to 3 for info, debug, trace; `--log-level LEVEL`; `-q/--quiet` |
| Idle daemon exit | 60s without jobs | Credentials and approvals persist; live sessions do not |
| Enrollment request expiry | 120s | Single use; 16 pending requests cap and 5 requests per 60s rate window; encrypted transport wired and loopback-tested, live delivery pending |
| Enrollment audit log | 512 records | Private `audit.json`; schema-versioned, atomically written, identifiers/decisions/timestamps only, excludes secrets |
| Event TTL and clock skew | At most 30s TTL, at most 10s skew | Service discovery and negotiation; enrollment TTL ceiling is 120s |
| Deduplication cache | At least 2 minutes | Bounded cache keyed by authenticated peer and event identity |
| Open streams per session | 32 | Credit and queue limits also apply per stream and per session |
| Credentials record | Schema v2 | Encrypted `credentials.enc` includes OAuth session material; v1 records remain readable |

Precedence is command line, then `MXCAT_` environment overrides, then the selected TOML profile, then built-in defaults. Named profiles under `[profiles.<name>]` do not inherit top-level default-profile tables. Identity grants, OTPs, secrets, device pins, and tokens are never read from environment variables; secret-like `MXCAT_*` names are rejected. See [examples/config.toml](examples/config.toml) for a commented configuration and [docs/cli.md](docs/cli.md) for resolution details.

## Example output

`--json` emits one schema-1 JSON object per line. These are schema examples matching the implemented output model, not captured live-path results:

```json
{"schema":1,"event":"ready","job":"c7","name":"foo","local":"127.0.0.1:8080","peer":"WORK_ID","path":"direct"}
{"schema":1,"event":"result","action":"warning","message":"Matrix login grants broad Client-Server API access (for example urn:matrix:client:api:*). Filtered sync minimizes data transfer but does not make the token least-privileged; use a dedicated Matrix account without personal rooms for strict isolation."}
{"schema":1,"event":"result","action":"login_completed","message":"logged in @you:example.org with device DEV-NEW at https://matrix.example.org (state complete)"}
{"schema":1,"event":"error","code":"STORE_LOCKED","message":"profile store is locked; passphrase required","recovery":"Run `mxcat login` or unlock the profile with its passphrase.","exit_status":3}
```

`mxcat status` reports job ID, role, name, local/service ports, peer ID, path, state, age, stream count, and byte totals; JSON has a stable schema for automation. Human-readable wording is not fixed. Error events include a stable code and concrete recovery action. Exit statuses are 0 clean stop, 2 invalid input, 3 login or trust required, 4 no live matching response, 5 ambiguous selection, 6 busy or queue deadline, 7 negotiation or network failure, 8 local socket failure, 9 daemon or storage failure, 10 session authorization denied or unsupported, and 130 interrupted foreground command. See [docs/cli.md](docs/cli.md) for the complete event schema and exit-code mapping.

## Limitations and out of scope

- v1 targets Linux at both ends. Android is deferred (workspace arm64 compile probe only; no app or APK). Optional TOTP runtime and CLI support is feature-gated behind `totp-v1` with device-only `device-v1` still the default; default builds reject TOTP requests and reserved identifiers/flags, local modes reject required TOTP, and Android lifecycle work remains pending. See [2FA authentication](docs/2fa.md).
- One Matrix account with verified devices is required. Live device-code login, Element SAS verification, mutual trust, explicit discovery, and TURN-relayed forwarding were exercised on matrix.org between `hal` and `fwk394`; browser PKCE, live filtered-sync server enforcement, live device-directory refresh/revocation, delegated enrollment, live privacy room-marker checks, sync-failure recovery, and broader homeserver/Element compatibility remain pending.
- Delegated enrollment is implemented over encrypted to-device enrollment events with sender authentication, deduplication, remote approver flow, and loopback tests, but live homeserver delivery is unverified; mutual local `trust` is the live-verified path.
- `--homeserver` validates HTTPS URL syntax and host binding (server-name host or a subdomain beneath it), skips well-known, and checks the effective SDK homeserver; live use remains unverified.
- Matrix TURN credentials are fetched and refreshed before TTL expiry by the runtime; ordinary matrix mode warns and continues with direct candidates on refresh failure, and relay-only fails closed. Live TURN relay basics verified through matrix.org TURN when direct UDP between container public endpoints was blocked; `--turn matrix` on both ends is recommended when direct paths fail, while live TURN expiry/refresh and live relay-only behavior remain pending.
- The default STUN provider is a third-party dependency with no availability guarantee. Direct paths do not work on every NAT or UDP-blocked network; add `--turn matrix` on both ends for a Matrix TURN relay, and without a usable authorized relay mxcat reports `NO_ICE_PATH`. STUN alone cannot solve every restriction. Live public STUN direct traversal and live interactive disclosure against a controlled STUN/TURN lab remain pending.
- Public and wildcard binds, peer-chosen targets, arbitrary UDP forwarding, SOCKS, transparent VPN, raw Matrix payload transport, automatic background reconnection after ownership loss, and persistent global service registration are not part of v1.
- Non-loopback binds require explicit `--allow-from` source restrictions. Other devices using a shared LAN socket share the workstation's authorized session and do not individually authenticate through Matrix.
- The browser sends the local Host and Origin; absolute redirects, TLS certificate names, cookies, origin allowlists, and server-generated URLs may assume the original port. mxcat never disables browser protections or relaxes CORS globally.
- Plain HTTP on either local leg is readable by other local processes or across a LAN or container network. Use application TLS with verified service identity and keep application authentication enabled.
- Same-account Matrix login grants broad Client-Server access; filtered sync is data minimization, not a permission boundary, and a privacy violation poisons the session until a fresh store is used. A deterministic local SDK harness test verifies that matrix-sdk 0.21 completes state-store writes before to-device callbacks; the guard runs after `sync_once`, so SDK storage may persist a hostile response's room content before rejection and poisoning. The broad-scope warning is rendered before `mxcat login` and `mxcat trust`; `mxcat doctor` reports effective account/privacy/isolation/token mode, including `strict_isolation_refused` when the daemon loaded `[privacy] strict_isolation = true`; strict-isolation requests and configured-policy logins are refused with `STRICT_ISOLATION_REFUSED` and dedicated-account guidance before store unlock or authorization. A dedicated Matrix account is recommended for strict isolation.
- The Matrix profile credential store has no OS keyring/Secret Service backend; it remains a self-contained passphrase-derived encrypted file store and is not a reviewed AEAD/keyring design. The separate `mxcat-totp` crate includes an optional Linux-only `keyring` feature with fail-closed passphrase-vault fallback, using an Argon2id/XChaCha20-Poly1305 vault; runtime/CLI integration of that TOTP vault is compiled only with the non-default `totp-v1` Cargo feature and fails closed when disabled.
- Pre-gathering STUN/TURN disclosure confirmation is enforced before external STUN/TURN candidate gathering and, for external policies, before locked-store unlock or Matrix session restore/sync; deterministic CLI/runtime/RTC tests cover ordering, refusal, and non-owner candidate redaction, while live interactive confirmation and a controlled STUN/TURN lab remain pending.
- Automatic OAuth token refresh scheduling is implemented and mock-clock tested, but live homeserver token-refresh behavior and terminal revocation propagation remain pending external checks.
- No release tag, published binary, published source archive, checksum set, or package exists yet; packaging automation is prepared in [docs/release.md](docs/release.md).
- Performance coverage is local loopback baseline only (in-memory signaling/RTC test backends); one-hour soak, two-host path timings, real STUN/TURN, and OpenCode/browser measurements remain pending. systemd units are examples that require manual installation and validation on a live user manager.

## Security and privacy

Credentials are stored in a passphrase-encrypted private file store and restored after unlock; there is no plaintext fallback, and no OS keyring backend is present in this workspace. The broad OAuth scope warning is shown before login authorization and trust, and `mxcat doctor` reports the effective account, privacy, isolation and token mode; strict-isolation requests and the daemon-loaded `[privacy] strict_isolation = true` policy are refused with dedicated-account guidance before store unlock or authorization. The passphrase is read from `/dev/tty` with echo off and sent only over peer-verified local IPC; non-interactive invocations without a terminal fail closed when the store is locked. Private directories use `0700` and files `0600` with atomic replacement. Tokens never appear in command arguments, logs, crash reports, fixtures, or version control. The daemon owns one Matrix session and one filtered sync loop per profile; sync failures stop new admissions with a bounded 120-second grace period, and a privacy violation stops sync until a fresh store is used. When direct UDP is blocked, configure `--turn matrix` on both peers so signaling stays on Matrix and WebRTC relays through the homeserver-provided TURN service. Enrollment and approval decisions append to bounded private `audit.json` without secrets. The default public STUN host is contacted only when it is in the effective configured list, and external STUN or Matrix TURN gathering requires explicit pre-gathering disclosure confirmation on a controlling terminal before any locked-store unlock or Matrix session restore; refusal leaves a locked store locked and starts no backend or network activity. Use `--no-stun --turn off` for host-candidates-only LAN tests, or configure both endpoints to avoid external STUN. Read [Security](docs/security.md), [Authentication](docs/authentication.md), and [Networking](docs/networking.md) before exposing a sensitive service.

## Documentation

- [CLI reference](docs/cli.md): generated help/man/completions guidance, full command and option reference, ordering rules, precedence, exit codes, JSON schema 1 events, concurrent jobs and IPC sockets, login/unlock/daemon flows, and config examples.
- [Getting started](docs/getting-started.md): prerequisites, first login, verification, mutual approval, connecting, stopping, recovery, and troubleshooting.
- [Authentication and approval](docs/authentication.md): device authorization versus verification versus mxcat approval, Element compatibility, delegated approvers, revocation, storage, and privacy limits.
- [Networking](docs/networking.md): targets and binds, Podman DNS, Home Assistant, LAN sharing, direct and relayed paths, STUN disclosure, TURN modes, and diagnostics.
- [Protocol v1](docs/protocol-v1.md): Matrix event schemas, discovery and admission state machine, timing, deduplication, data channel opcodes, credit, limits, and synthetic traces, plus the bounded local direct signaling frame contract.
- [Local signaling](docs/local-signaling.md): Matrix-free `direct` and `mdns` modes, feature-gated CLI/runtime integration, disposable OpenSSL fixture and mTLS identity directory, peer-name/SAN/ALPN/frame limits, ICE policy, network exposure, test matrix A1/A2/L01-L24/B/C, and gated lab limits.
- [2FA authentication](docs/2fa.md): optional TOTP contract and crypto status, proposed `2fa`/`--2fa`/`--2fa-stdin` CLI lifecycle, QR TTY rules, sticky policy, challenge/rate/replay rules, vault/keyring fallback, local-signaling rejection, compatibility/downgrade table, recovery runbook, F01-F14 matrix and pending Android lifecycle.
- [Security](docs/security.md): threat model, exposure, DNS pinning, token handling, malicious devices, compromised server, logging, and residual risks.
- [Android milestone](docs/android.md): future library boundary, lifecycle, local port, approval UI, permissions, and test plan.
- [Testing](docs/testing.md): final validation at `e3a5025`, live Matrix/TURN test evidence and its T12f/T13d scope, reproducible commands, timings, the traceability matrix for T01-T24, A01-A08, R01-R06, C01-C06, E01-E08, work-task rows D1/T27-T31, and pending external gates.
- [Performance](docs/performance.md): reproducible local loopback baseline methodology, fixed workload, measured setup/discovery and first-byte percentiles, 64 MiB sustained throughput, process RSS/CPU/FD high-water, 100 setup/teardown cycles, noise notes, and pending two-host/one-hour measurements.
- [systemd user units](docs/systemd.md) and [example units](examples/systemd/mxcat-daemon@.service): optional manually installed user units with `Restart=on-failure`, hardening, restart/stop behavior, and headless disclosure/unlock limitations; mxcat never installs units.
- [Dependencies](docs/dependencies.md): reviewed sources, locked versions, features, licenses, advisories, and backend-change policy.
- [Release packaging](docs/release.md): packaging script, deterministic source/binary/license artifacts, checksum verification, notices/license bundle, build/install instructions, and pending tag/publication steps.
- [Example configuration](examples/config.toml) and [local HTTP fixture](examples/local-http-demo.sh).
- [Contributing](CONTRIBUTING.md), [Security policy](SECURITY.md), and [Changelog](CHANGELOG.md).

## License and source availability

mxcat is licensed under the Mozilla Public License 2.0 (`MPL-2.0`). The canonical license text is [LICENSES/MPL-2.0.txt](LICENSES/MPL-2.0.txt) and [LICENSE](LICENSE). Third-party dependencies retain their own licenses; see [dependencies](docs/dependencies.md).

The source is available at <https://github.com/psychocoderHPC-bot/mxcat>. Every release is expected to provide a matching source archive, build instructions, notices, and checksums as described by the design; release packaging automation and procedure are in [docs/release.md](docs/release.md), and no release tag or published artifact exists yet. Source for a distributed binary must remain available under the MPL-2.0, and applicable upstream license texts and notices must accompany distributions.

## Contributing and security reporting

Contributions follow [CONTRIBUTING.md](CONTRIBUTING.md), including REUSE metadata and documentation checks. Report vulnerabilities through the private route in [SECURITY.md](SECURITY.md); do not open a public issue with exploit details.
