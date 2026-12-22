<!-- SPDX-FileCopyrightText: 2026 mxcat contributors -->
<!-- SPDX-License-Identifier: MPL-2.0 -->

# Getting started

This guide covers first use of the Linux v1 workflow: signing in with a Matrix account, verifying each new device, approving peers, forwarding a TCP service, switching machines, and recovering from common failures. It describes current behavior; automated and live-test scope is recorded in [Verification and tests](testing.md). The [CLI reference](cli.md) documents every option, default, exit code, and JSON event.

## Prerequisites

- Two Linux machines for the basic workflow. The service machine runs `listen`; the client machine runs `connect`. Either role can run on a laptop, workstation, or container.
- One Matrix account with a homeserver that advertises OAuth device authorization or browser PKCE in `auth_metadata` and supports device verification, plus an existing verified Matrix client such as Element for cross-signing verification. Login prefers device authorization and falls back to browser PKCE with a loopback callback; legacy SSO is unavailable in this build and returns a diagnostic.
- One independent Matrix device session per mxcat installation. Do not copy a session token or crypto store between machines.
- Rust stable (workspace MSRV 1.96), a C/C++ compiler, CMake, `pkg-config`, and `perl` for native crates. SQLite 3.54.1 is compiled statically from the bundled `libsqlite3-sys` source through `cc`; no system SQLite development package is required; an unset `LIBSQLITE3_SYS_USE_PKG_CONFIG` or the value `0` keeps the bundled build, while a nonzero value forces linking a system SQLite development package. See [dependencies](dependencies.md).
- No OS keyring/Secret Service backend is implemented for the Matrix profile store. The store is protected by a passphrase entered on `/dev/tty` with echo off; keep it available for unlock after daemon restart.
- Permission from the network owner to reach the selected service and use the chosen STUN or TURN provider. A Matrix account alone does not authorize exposing a work service.
- Unprivileged TCP ports are sufficient; plan for a port above 1024 unless your system explicitly allows otherwise.

## Choose an account

Use one Matrix account for all mxcat devices.

For strict isolation, use a dedicated Matrix account with no personal chat rooms, verified from a separate session of the same account. Do not invite that account to private rooms. The dedicated account still uses one account for every computer and service; it does not require one account per machine.

Using an ordinary Matrix account is supported, with an important limitation: standard Matrix login grants broad Client-Server access, and no portable login reliably restricts a token to to-device events only. A modified client or stolen bearer token could request room data if the server allows it. A sync filter reduces what mxcat processes, and a contrary response poisons the session until a fresh profile store is used, but it is not a server-enforced permission boundary and the guard runs after the sync response. The broad-scope warning is printed before `mxcat login` authorization and before `mxcat trust`, including non-interactive/redirected runs, and `mxcat doctor` reports the effective account, privacy, isolation, and token mode. Requesting `--strict-isolation` or setting `[privacy] strict_isolation = true` refuses the general broad-scope token with `STRICT_ISOLATION_REFUSED` and explains the dedicated-account option; the daemon loads the selected profile setting as authoritative login policy, so a legacy or raw Login IPC frame omitting the field cannot bypass it. No server-enforced isolation is claimed. See [Authentication](authentication.md) for the detailed privacy limits.

## Install with Cargo

Install from a checkout. No crates.io package or prebuilt release binary exists yet.

```bash
git clone https://github.com/psychocoderHPC-bot/mxcat.git
cd mxcat
cargo install --path crates/mxcat-cli --locked
mxcat --help
```

Cargo installs the `mxcat` binary to `$CARGO_HOME/bin/mxcat` (default `~/.cargo/bin/mxcat`), to `$CARGO_INSTALL_ROOT/bin/mxcat` when `CARGO_INSTALL_ROOT` is set, or to `DIR/bin/mxcat` with `--root DIR`. Ensure that directory is on your `PATH`. Remove the installed binary with `cargo uninstall mxcat-cli`.

The default `mxcat-cli` feature set is empty and keeps the production Matrix SDK and WebRTC backends enabled through `mxcat-runtime`. Install optional features explicitly:

```bash
cargo install --path crates/mxcat-cli --locked --features totp-v1
cargo install --path crates/mxcat-cli --locked --features local-signaling
cargo install --path crates/mxcat-cli --locked --features "totp-v1 local-signaling"
# or: cargo install --path crates/mxcat-cli --locked --all-features
```

Default builds use only `device-v1` and reject TOTP requests and flags; local signaling modes require `local-signaling`. See [Optional TOTP](2fa.md) and [Local signaling](local-signaling.md).

### Build from source (contributors and packagers)

To build a release binary in the checkout without installing it:

```bash
git clone https://github.com/psychocoderHPC-bot/mxcat.git
cd mxcat
cargo build --release --locked -p mxcat-cli --bin mxcat
```

The build writes `target/release/mxcat`; invoke that path directly or copy it to a directory on your `PATH`. `cargo install` above does not require this step. The existing annotated unsigned `v0.1.0` tag and staged artifacts predate local signaling and TOTP; no new tag has been created for the current tree, release asset upload is blocked, and no published release binary, archive, or package exists yet. See [Release packaging](release.md).

## Add a new device and verify it

Complete these steps on both machines before trusting each other. Logging in creates an unverified Matrix device session; login does not verify the device or the account. Keep an existing verified Matrix client available from the same account.

### Establish a verified Matrix client session

If the account is fresh or all old devices were deleted, no verified session may remain. Verify one current Element session first:

1. In Element, open **Device overview** (the client used for this workflow shows Device overview, not Settings -> Sessions) and open current session details. Copy the **Device ID** of that Element session, not the `mxcat` device entry. Element also lists new mxcat devices as unverified (red).
2. Verify the current Element session using the security key, recovery phrase/key, or account password offered by Element. If no verified device remains and those steps cannot verify the session, reset cross-signing in Element and verify the current session again.
3. Do not verify new mxcat devices until one existing Element session is verified. Do not treat a freshly logged-in session as verified.

### Sign in and select a login method

```bash
mxcat login --user YOUR_MATRIX_ID
```

Replace `YOUR_MATRIX_ID` with your full Matrix account identifier. To choose the name shown in Element and other device lists, add `--device-name "mxcat on work-laptop"` (or set `[login] device_name` or `MXCAT_DEVICE_NAME`). When omitted, the new device is named `mxcat on <hostname>` from the sanitized system hostname (for example `mxcat on my-laptop`), falling back to `mxcat` if no safe hostname is available. The default never adds an OS username, Matrix ID, or IP address. An explicit value is used exactly after validation (1-100 characters, no leading/trailing whitespace or control characters), with precedence CLI > environment > config > default. This names only the device created by this login; rename existing devices in Element or the homeserver device manager.

The CLI first prints the broad OAuth scope warning on stdout (a `warning` result event in JSON mode), even when output is redirected or `--quiet` is used. It is a disclosure, not a terminal prompt. `mxcat login --strict-isolation` or the loaded `[privacy] strict_isolation = true` daemon policy refuses the general broad-scope token before store unlock or authorization with `STRICT_ISOLATION_REFUSED` (exit 10) and explains that a dedicated Matrix account without personal rooms is required for account-level isolation.

After that warning, the command prompts `Matrix profile store passphrase:` on `/dev/tty` with echo disabled. Enter a non-empty passphrase for the encrypted profile store; the passphrase is sent only over peer-verified local IPC, never through arguments or environment variables. A fresh login requires the passphrase to configure the SDK store, and an empty entry or missing controlling terminal fails closed.

By default the homeserver is resolved through `https://<server-name>/.well-known/matrix/client` and its HTTPS base URL is validated. You may pass `--homeserver https://matrix.example.org` as an explicit HTTPS URL without credentials, query, or fragment whose host equals the Matrix server-name host or is a subdomain beneath it. A valid override skips well-known resolution, disables the SDK's own well-known lookup, and is checked against the effective client homeserver. Login reports the resolved homeserver URL; live override behavior is untested.

The daemon queries `GET /_matrix/client/v1/auth_metadata` and chooses the login method. If the homeserver advertises OAuth device authorization, the command displays a verification URL and user code: open the URL on your phone or browser, enter the code, and approve; browser approval may require SSO. If device authorization is unavailable but browser PKCE is advertised, the daemon binds a loopback callback listener on `127.0.0.1` with an ephemeral port and displays only a safe HTTPS authorization URL (no user code); finish the flow in a browser on the same machine. Device-code display polling is fixed at 5 seconds in the production backend (the SDK owns token polling and slow-down); browser PKCE displays at 1-second intervals with a 600-second expiry, and the transport-neutral scheduler honors pending/slow-down/expiry in mock-clock tests. Legacy Matrix SSO is unavailable in this build and yields `LOGIN_UNSUPPORTED`, as does a homeserver advertising neither method. mxcat never scrapes a password or copies an Element session token. The internal device code, PKCE state, and tokens are never printed. Device-code approval was exercised during live Matrix testing; browser PKCE callback and live auth-metadata fallback remain untested.

The daemon sets the requested display name through the authenticated Matrix client API after confirming the new device and verifies the readback. A failed label update logs a redacted warning and keeps the login with the server-assigned name. On success, the confirmed account, device ID, homeserver, and serialized SDK OAuth session are stored atomically in the encrypted profile store using schema version 2. On denial (exit 10), expiry (exit 3), account/device/homeserver mismatch (exit 10), or Ctrl+C cancellation (exit 130), no session is stored. If the returned account or device differs from the requested one, the incomplete session is cancelled and deleted.

### Verify the new device

Signing in creates a Matrix device session but does not mark it verified. Open an existing verified Matrix client such as Element and complete cross-signing device verification for the new mxcat device using the supported emoji/decimal SAS flow. mxcat supports outgoing SAS only and does not implement QR verification or native QR login. You can start one SAS request from mxcat with `mxcat verify --device ELEMENT_DEVICE_ID`. The target Device ID is the current Element session ID from Device overview, not the mxcat device ID. Then accept the request in Element and compare both sets of verification symbols locally.

`mxcat verify` starts an outgoing request only; it does not accept Element-initiated verification requests. The target must already be Matrix-verified or owner-cross-signed by the account owner; unknown, current, and unverified non-cross-signed targets are rejected (`VERIFICATION_DENIED` for the last case). Owner-cross-signed targets such as an Element session are allowed as SAS targets while trust and approval still require full verification.

**Incoming SAS limitation:** mxcat supports outgoing SAS only. There is no incoming verification request subscription or IPC accept flow, and the engine requires a target that is verified or owner-cross-signed. An existing verified mxcat device therefore cannot verify a new mxcat device directly: a verify command targeting an existing mxcat device stalls waiting for acceptance until you cancel it or the 120-second verification timeout expires. Use the current verified Element session as the target; supporting incoming SAS from mxcat would require a future feature.

During live testing, SAS verification worked against a verified Element session on Chrome. An Android Element X session repeatedly accepted the request but stalled after start acceptance without presenting SAS symbols, ending in timeout or cancellation and leaving the Android device unverified. Use the verified Chrome/Element Web session as the SAS target until that path is investigated. Launch one SAS request at a time. Parallel SAS requests cancel each other and can close the Element popup; retry only after the cancelled or mismatched attempt ends.

The CLI writes the three decimal values (and the seven emoji symbols when the other client provides them) to `/dev/tty` (never JSON output), prompts `Matches the other device? [y/N]` with echo off, and never auto-confirms; only an explicit `y` or `yes` confirms. A missing controlling terminal fails closed with `VERIFICATION_INTERACTIVE_REQUIRED`. An unexpected request, mismatched code, cancellation, expiry, or timeout leaves the device unauthorized.

After Element accepts and you confirm with `y`, mxcat can return `TRUST_REQUIRED: device trust state changed during refresh; retry`. Refresh device state with `mxcat devices`, then re-run `mxcat verify --device ELEMENT_DEVICE_ID` once. That starts a new SAS request; accept it in Element, confirm the new symbols with `y`, and verification succeeds.

**Own-device verification requires cross-signing:** `mxcat devices` reports the current profile's own device `verified=false` until account cross-signing verifies the own identity and device, matching other profiles and Element. Local SDK self-trust for the own session is not treated as verification. After cross-signing verification completes, the own device reports `verified=true` in its own profile, other profiles, and Element. `mxcat trust --device` and `mxcat verify --device` reject the current device (`INVALID_REQUEST`). `cross_signed_by_owner` is tracked separately and never grants trust or approval. See [Authentication](authentication.md#own-device-verification-requires-cross-signing) for the detailed explanation.

Then inspect the local device ID, label, verification, approval, and short fingerprint:

```bash
mxcat devices
```

Run this on both machines. If the profile store was locked after a daemon restart, the command prompts for the passphrase on `/dev/tty`, unlocks the profile, and restores the stored Matrix session before listing devices. Copy the device ID from Machine B to use on Machine A, and the device ID from Machine A to use on Machine B. Display names such as `mxcat on work-laptop` are labels only and never select a peer. Profiles isolate local state and jobs; three profiles such as `listener`, `admin`, and `requester` on one account are three Matrix devices, not three accounts. Verify every device separately: each profile's own device stays `verified=false` until its own cross-signing verification completes; after listener and admin are verified, the listener profile sees them as `verified=true`, while the requester remains unverified until its own SAS verification completes. An idle daemon exits after 60 seconds without jobs; credentials and approvals persist, while live sessions and jobs do not.

Optional diagnostics before network use:

```bash
mxcat doctor
mxcat doctor --network
```

`doctor` checks the profile, private state directory, credentials (a locked store is reported as a failed check), approvals, authorization policy, and explicit config permissions, and reports the effective account plus privacy mode (`filtered_sync_only`, `server_enforced_isolation=false`), isolation mode (`standard`, or `strict_isolation_refused` when the daemon loaded `[privacy] strict_isolation = true`; strict requests are refused), and token mode (`broad_oauth_client_scope`). `--network` attempts an authenticated Matrix homeserver probe through a live session; it does not probe STUN or TURN, and fails if no live Matrix session is available. Run it only when you intend to contact the configured homeserver. Any failed check exits with status 9.

### Approve devices for mxcat access

Device verification, mxcat peer approval, and service authorization are separate. Complete login and Matrix verification on both machines before mutual trust. Approve each verified peer once per installation:

```bash
# Machine A: approve Machine B's verified device ID
mxcat trust --device HOME_ID

# Machine B: approve Machine A's verified device ID
mxcat trust --device WORK_ID
```

Compare the short fingerprint shown by `mxcat devices` locally before confirming the device ID. `mxcat trust` requires a known Matrix-verified device key and pins that key's full SHA-256 fingerprint; apart from the broad-scope privacy warning, it reports the trusted device ID, rejects an unverified device or changed key, and never overrides failed verification. Legacy approval files containing only short fingerprints are discarded fail-closed and require fresh trust. A first installation needs a local trust decision on the work machine before leaving it unattended. Remote grants are not accepted by default.

### Delegated approval from a trusted mxcat device

Delegated approval lets you add a new machine later without touching the work machine. It is separate from ordinary service access and is granted only by explicit local configuration. All devices must be logged in to the same Matrix account and Matrix-verified; three profiles such as `listener`, `admin`, and `requester` are three devices on that account, not three accounts.

Prerequisites and routing:

- The requester must be Matrix-verified and must locally trust the listener (`mxcat trust --device LISTENER_ID` on the requester) before `mxcat request-access --device LISTENER_ID`. The listener does not need to pre-approve the requester; the verified same-account enrollment exception delivers the request, and access is granted only after explicit approval.
- To bootstrap a remote approver, on the listener trust a Matrix-verified admin device locally and add it as approver: `mxcat trust --device ADMIN_ID` then `mxcat approver add --device ADMIN_ID`. `approver add` requires a verified, directly approved local root; unverified or untrusted admin devices fail with `TRUST_REQUIRED`.
- If no approver is configured on the listener, the listener itself becomes the approver and approves locally (`mxcat approvals`, `mxcat approve --request REQUEST_ID`). If approvers are configured, a request sent to the listener is routed to a configured approver.
- The requester must stay Matrix-verified through the approval decision; approval rechecks the fresh requester listing, verification state, and full SHA-256 key fingerprint. Requests expire after 120 seconds, allow one pending request per requester, cap pending requests at 16, allow 5 requests per 60 seconds per requester, and are single-use.
- Enrollment, approval, denial, approver add/remove, revocation, expiry, and cancellation decisions append to private `audit.json` in the profile state directory (schema-versioned, atomically written, capped at 512 records, identifiers/timestamps/decision labels only; no secrets, tokens, keys, SDP, or payloads).

```bash
# On the listener: designate a Matrix-verified, locally trusted admin device
# as approver and inspect configured approvers.
mxcat trust --device ADMIN_ID
mxcat approver add --device ADMIN_ID
mxcat approver list

# On the new machine, after Matrix login and verification: trust the listener
# locally, then request delegated access from it.
mxcat devices
mxcat trust --device LISTENER_ID
mxcat request-access --device LISTENER_ID

# On the configured ADMIN device, or on the listener when no approver is
# configured: list and decide pending requests.
mxcat approvals
mxcat approve --request REQUEST_ID
# Or decline.
mxcat deny --request REQUEST_ID
```

`mxcat approvals` displays each pending prompt with the effective Matrix account, device label, device ID, short fingerprint, approval expiry, and confirmation phrase so requester and approver can compare the account/device bindings as well as the phrase.

The enrollment model binds a random 128-bit challenge to the listener boot generation, requesting device key, and named approver; compares a short confirmation phrase; expires requests after 120 seconds; caps pending requests at 16; permits 5 requests per 60 seconds per requester; requires explicit acceptance; rechecks current verification and key state on approval; and consumes each request once. Approvers never inherit authority transitively. Removing an approver invalidates its outstanding requests, revokes derived access by default, and appends an audit record:

```bash
mxcat approver remove --device ADMIN_ID
```

Local approval remains possible. No approval action is triggered by an ordinary Matrix chat message or room activity. Live delegated delivery has been exercised through a Matrix homeserver, while live deny, multi-device race, and SDK recipient-failure behavior remain untested. See [Authentication](authentication.md#delegated-approver-workflow).

## Forward a port between two machines

The examples use a service on Machine A at `127.0.0.1:4096` and a local client socket on Machine B at `127.0.0.1:8080`. Substitute your own service port and local port. The service name `foo` is case-sensitive and local to your account; it is not a secret.

### Service side: Machine A

```bash
mxcat listen foo -p 4096
```

`-p 4096` expands to `--target 127.0.0.1:4096`. The listener waits for Matrix requests and connects outward to the target only when an authorized client stream opens. It never binds port 4096 itself. The target is fixed for one listener generation; changing the target requires restarting the listener and fresh admission. A foreground `listen` command stays attached while running; Ctrl+C detaches it without stopping the daemon-owned listener. If direct UDP is blocked, add `--turn matrix` here and on the connector so both peers use the homeserver-provided TURN relay.

If a TCP HTTP fixture is useful for a first try, start the repository example in another terminal on Machine A:

```bash
./examples/local-http-demo.sh 4096
```

The fixture serves a temporary directory containing `mxcat-ok` on loopback. It is synthetic demo data, not a production service. Python 3 is needed only for this optional fixture (`python3 -m http.server`), not to build or run mxcat. The demo tunnel needs the default `mxcat-runtime` features `matrix-sdk` and `webrtc-backend`, which the default `cargo install` or `cargo build --release` commands above enable through `mxcat-cli`'s dependency on `mxcat-runtime`; optional `totp-v1` and `local-signaling` features are not needed.

### Client side: Machine B

```bash
mxcat connect foo -p 8080
```

`-p 8080` expands to `--bind 127.0.0.1:8080`. The connector owns this local TCP listening socket. Without `-p` or `--bind`, the local port defaults to the authenticated offer's target port, which in this example would be `4096`. `connect` binds locally only after the listener sends `READY` and the client verifies the session against the current policy; a bind failure closes the session immediately. The foreground command emits the ready event only after the bind succeeds. If the CLI connection ends, the daemon cancels that connector job.

### Test the forward

From another terminal on Machine B:

```bash
curl --fail --silent --show-error http://127.0.0.1:8080/
mxcat status
```

With the synthetic fixture, the response body is `mxcat-ok` followed by a newline. `status` reports the job ID, role, name, local/service ports, peer ID, direct or relayed path, state, age, stream counts, and byte totals. Browser and HTTP clients may create several TCP sockets for assets, streaming updates, and terminal traffic; all belong to one authorized mxcat session.

The client connects to `127.0.0.1:8080`; confirm the listening socket stays bound to loopback unless you explicitly shared it on a LAN address. A non-loopback bind requires `--allow-from CIDR`, and the daemon prints a LAN-sharing warning locally before accepting clients.

## Parallel services and switching machines

Run separate service names for separate jobs; each has its own owner and timeout.

```bash
# Machine A, separate terminals or jobs
mxcat listen opencode -p 4096
mxcat listen jupyter -p 8888
mxcat listen dashboard -p 3000 --multi

# Machine B, separate terminals
mxcat connect opencode
mxcat connect jupyter -p 9000
mxcat connect dashboard -p 3001
```

With an omitted local port, `connect` uses the offered target port. Closing `jupyter` must not affect `opencode`. In multi mode, the default capacity is four client sessions and `--max-clients N` sets a value from 1 to 16; capacity counts mxcat client sessions, not individual browser sockets. Exclusive mode rejects `--max-clients`. Bounded queues, 32 open streams per session, 64 KiB initial credit, TCP half-close, and per-stream/session/daemon queue limits apply.

If Machine B loses power while the session is active, start a fresh client on another trusted machine:

```bash
mxcat connect opencode --wait 150s
```

The listener stays up. The new client waits for release (default busy budget 150 seconds), then performs a fresh handshake. An old browser session, HTTP request, or TCP stream never migrates; reopen the UI on the new machine. A recovered old client cannot evict the replacement. Waiting clients retry every five seconds with small bounded jitter; a waiting owner restart requires rediscovery of the same trusted device and a new instance, never a silent switch to another owner. Concurrent waiters race for the next slot with no fairness guarantee, and forced takeover is not supported.

The power-loss timeline, assuming default timers: last valid reply at 21:00:00, power loss at 21:00:05, a new request at 21:00:45 receives busy, the listener marks the session suspect at 21:01:00, and releases the lease by 21:02:00 while still running. Those times describe slot release, not guaranteed internet connectivity.

## Stop work gracefully

- On Machine B, stop a connector with `mxcat stop --name foo`. If more than one job matches the name, the command lists job IDs and requires `mxcat stop --job c7`; it never stops several jobs by accident.
- Ctrl+C or SIGTERM interrupts a foreground command with exit status 130. For `listen`, the CLI detaches and the listener remains active in the daemon; for `connect`, the connector job is cancelled when the client disconnects. A client disconnect never stops a listener. A pending `login` is cancelled with exit 130.
- On Machine A, stop a listener with `mxcat stop --name foo`. Stopping a listener cancels pending work, closes all sessions for that service, and invalidates the listener generation.
- If the CLI disappears, the daemon cancels that CLI's connector job and removes its registration. An idle daemon without jobs can exit after 60 seconds; credentials and approvals remain, but live jobs and sessions do not.
- Close browser tabs or clients when finished. A stopped connector closes its local listener; the service on Machine A remains untouched.

Use `mxcat status` to see jobs before stopping. Do not kill the daemon to stop one service: use `mxcat stop` so other jobs and registrations stay intact. `mxcat logout` cancels profile jobs, tries server logout, and erases local Matrix credentials; it reports incomplete remote invalidation and does not erase independent service secrets, policies, or the SDK crypto store.

### Keep a listener running with systemd (optional)

Example user units are in `examples/systemd/` and documented in [systemd user units](systemd.md). mxcat never installs unit files; copy and enable them manually (`systemctl --user`). The listener example keeps an explicitly configured `listen` liveness attachment with `Restart=on-failure`, idempotent `ExecStop` cleanup using `stop --connect-only`, and `MXCAT_NO_AUTO_START=1`; `PartOf=` and `BindsTo=` bind it to the per-profile daemon template so stopping the daemon also stops the listener. If the binary is not `/usr/bin/mxcat` (the release procedure installs `/usr/local/bin/mxcat`), update every executable path, including both `ExecStart` and `ExecStop` in the listener unit. A headless unit cannot answer the store passphrase prompt or the external STUN/TURN disclosure prompt: the listener example uses `--no-stun --turn off`, and after a daemon restart run an interactive command such as `mxcat devices` to unlock the store before the unit retry succeeds.

## Switching and reusing machines

- Reinstalling mxcat creates a new Matrix device ID and keys. Verify the new device in Element (if no verified session remains, verify one current Element session from Device overview first), approve it on the peer with `mxcat trust` or live-verified delegated approval, then revoke the obsolete device with `mxcat revoke --device OLD_ID`.
- The old service name can then be reused without recovering a separate service secret; service names select forwarding rules and carry no authority.
- When you switch client machines, expect a fresh handshake and reopen application sessions. Active TCP streams are not migrated.
- If a Matrix verification reset or peer key change occurs, local approvals for that peer are removed and fresh verification and approval are required.
- Keep one profile per account state; `--profile NAME` isolates sockets, storage, trust, and jobs. Multiple profiles on one Matrix account are separate Matrix devices, not separate accounts. Runtime directory and profile identify a running daemon, and the state directory resolved when that daemon started is authoritative for all clients. Changing `XDG_STATE_HOME` alone does not redirect a live profile because clients still reach the daemon owning that runtime directory and profile; stop the daemon and start it with the desired environment, or use another profile/runtime directory. The daemon rejects a different Matrix account with `ACCOUNT_MISMATCH`.

## Recovery and revocation

- Immediate local approval revocation: `mxcat revoke --device HOME_ID`. This revokes local approval, persists approvals, and closes active sessions for that peer immediately.
- Revocation is distinct from deleting a Matrix session. To invalidate the Matrix login itself, use the homeserver or client session management after local revocation as appropriate.
- `mxcat logout` erases local Matrix credentials for the profile, tries server logout, cancels jobs, and reports if remote invalidation was incomplete. It does not delete the SDK crypto store.
- Unlocking a restarted profile requires the profile store passphrase on `/dev/tty`. A wrong passphrase fails with `STORE_UNLOCK_FAILED` (exit 3) and leaves the store locked; there is no plaintext fallback and no OS keyring backend. Run `mxcat doctor` to inspect store permissions and profile checks.
- If the privacy guard poisons the session after a disallowed sync response, sync and new admissions stop and live operations fail until you discard the profile state (including the SDK store) and log in with a fresh store, preferably on a dedicated account without rooms.
- If every verified session and recovery material are lost, recovery depends on the account provider's Matrix recovery procedure. When no verified device remains, verify one current Element session first (Device overview current session details with security key/recovery/password, or reset cross-signing), then verify new mxcat devices. Losing every approver leaves local approval possible on a machine you control, but a newly logged-in session alone cannot silently recover administrative access to an unattended listener.
- If a machine was lost while holding an active session, revoke its Matrix device and mxcat approval. The listener also releases a dead session by the lease timeout (default 120 seconds) while running.

## Troubleshooting

| Symptom or error | Likely cause | What to do |
|---|---|---|
| Unsupported login (`LOGIN_UNSUPPORTED`) | Homeserver advertises neither OAuth device authorization nor browser PKCE, advertises only legacy SSO, or the PKCE loopback callback could not bind | Read the diagnostic. Legacy SSO is unavailable in this build and the CLI does not scrape passwords, paste tokens, or copy an Element session token. Use a homeserver/account with device authorization or browser PKCE, or use a client that provides SSO. |
| Homeserver URL error | `--homeserver` is not HTTPS, contains credentials/query/fragment, or its host is not the Matrix server-name host or a subdomain beneath it | Pass a clean HTTPS base URL whose host belongs to the account's server-name domain. A valid override skips well-known and is checked against the effective SDK homeserver. |
| Discovery gets no offer or connection ends with `NO_RESPONSE` (exit 4) or `AUTH_DENIED` (exit 10) | Peer device is unverified, not approved for mxcat on the relevant side, or approval was revoked after a key change; unverified or unapproved peers are filtered from discovery, and authorization denial at or after READY reports `AUTH_DENIED` | Run `mxcat devices` on both machines, verify the new device through the existing Element session or `mxcat verify --device ELEMENT_DEVICE_ID`, compare fingerprints, and run `mxcat trust --device ID` on each side. Re-approve after any reset. |
| New device is red in Element or `verified=false` in any profile (including its own) | Login created an unverified Matrix device; cross-signing verification is incomplete | Verify one current Element session first (Device overview, current session details, security key/recovery/password, or reset cross-signing if none), then verify the mxcat device with one outgoing SAS request. |
| `INVALID_REQUEST` on `mxcat trust` or `mxcat verify` | The command names the current device; an own device cannot be locally trusted or verified against itself | Use `mxcat verify --device ELEMENT_DEVICE_ID` with a different verified or owner-cross-signed device, and `mxcat trust --device PEER_ID` only on the peer profile. |
| Listener profile shows listener/admin `verified=true`, but requester still shows `verified=false` | Listener, admin, and requester are separate Matrix devices | Verify the requester profile with its own SAS flow; verifying listener and admin does not verify requester. |
| Element verification popup closes quickly or requests cancel | Parallel SAS requests cancel each other; a request also expires or was mismatched | Launch one `mxcat verify --device ELEMENT_DEVICE_ID` at a time and accept one request in Element; retry only after the old attempt is cancelled or finished. |
| Verify target is an existing mxcat device and stalls | mxcat supports outgoing SAS only and has no incoming verification request subscription or IPC accept flow | Cancel the stalled verify and use the verified Element session ID from Device overview as the target. |
| `VERIFICATION_DENIED` | Target device is unverified and not owner-cross-signed, or the peer denied/cancelled verification | Copy the current Element session Device ID from Device overview (the Element session ID, not the mxcat device ID), verify that Element session first, and start one outgoing request from mxcat. Current-device targets fail with `INVALID_REQUEST` and unknown devices with `NOT_FOUND`. |
| `TRUST_REQUIRED: device trust state changed during refresh; retry` after `y` | Concurrent trust refresh during post-verification device directory refresh | Refresh with `mxcat devices`, then re-run `mxcat verify --device ELEMENT_DEVICE_ID` once; accept and confirm the new SAS request, which succeeds. |
| `TRUST_REQUIRED` (exit status 3) | A local trust or approval prerequisite failed: `mxcat trust` target unknown or unverified, `mxcat request-access` target listener not trusted or requester not Matrix-verified, `mxcat approver add` admin not verified or not directly approved, or trust state changed during verification refresh | Verify the device, run `mxcat trust --device ID` locally, and check delegated approval prerequisites: requester verified and trusting the listener, approver verified and directly approved locally, requester still verified at decision time. |
| Element shows Device overview but no Settings -> Sessions | The client exposes the current session under Device overview | Open Device overview, select current session details, and copy the Element session Device ID. |
| Enrollment request expired or approvals list empty | Request expiry is 120 seconds; one pending request per requester; 5 per 60 seconds; pending cap 16 | Recheck verification and local trust, then send a fresh `mxcat request-access --device LISTENER_ID`. |
| Android Element X accepts SAS request then stalls or times out | Android Element X did not advance to SAS symbols after acceptance; Chrome Element worked | Verify against the verified Element on Chrome session from Device overview. The Android device remains unverified. |
| Repeated passphrase prompt or `STORE_LOCKED` | Daemon exited after 60 idle seconds without jobs, or the profile store is locked | Run a command with a controlling terminal and enter the profile passphrase on `/dev/tty`; credentials and approvals persist but live jobs and sessions do not. |
| Ambiguous service name or exit status 5 | Several verified listeners advertise the name, or a client selection is missing | Run `mxcat discover foo` and read the device IDs, then use `mxcat connect foo --device WORK_ID`. Pin the device for sensitive services. Duplicate names on one daemon are rejected. |
| Stale devices or old name conflict | Reinstall created a new device ID and keys, or a lost device is still approved | Verify and approve the new device, then `mxcat revoke --device OLD_ID`. Reuse the service name after the obsolete approval is gone. Display names are labels and require confirmation. |
| Busy lease or exit status 6 | Exclusive listener already has an active or negotiating session, or the queue deadline expired | Wait with `mxcat connect foo --wait 150s`, enable `--multi --max-clients N` on the listener for independent clients, or stop the old job. A crashed owner releases after the lease timeout; forced takeover is not supported. |
| Clock skew or expired events | Local clock differs from wall time used for event freshness or TTL | Enable time synchronization such as NTP, check the clock, and retry with a fresh discovery. Freshness requires TTL at most 30 seconds with at most 10 seconds skew; large local clock errors are reported. |
| Wrong local port or address already in use | `connect` bound the offered target port because `-p` was omitted, or another process already owns the requested port | Check `mxcat status` for the effective local port and run `connect foo -p 8080`. On `ADDRESS_IN_USE`, choose a free local port; mxcat never silently selects another port. |
| Blocked UDP or `NO_ICE_PATH` | Network blocks STUN/TURN UDP, NAT blocks a direct path, or host candidates cannot reach each other | Allow configured STUN/TURN traffic under the network owner's policy, test a LAN with `--no-stun --turn off`, or use an authorized relay with `--turn matrix` on both peers. Verify selected path in `mxcat status`. |
| Missing TURN relay failure | Homeserver lacks `/voip/turnServer`, refresh failed or credentials expired, transport is unsupported, or relay policy cannot be satisfied | The runtime refreshes before TTL expiry and rejects expired leases. A transient credential-fetch failure while the current lease is still valid keeps that lease and retries. After expiry or failure, ordinary `--turn matrix` mode warns and continues with configured direct candidates for non-fatal credential fetch, expiry, resolution, or validation failures and for `set_configuration`/`restart_ice` errors mapped to negotiation failures; an empty refreshed server list that the pinned stack cannot clear or a refreshed configuration the stack reads back without applying closes the session with `NEGOTIATION_FAILED` and tears it down (an empty list with no active ICE servers is accepted). `--relay-only` closes the peer with `NEGOTIATION_FAILED` on any refresh failure, expiry, or configuration-application error with no direct fallback, while allocation-time TURN or pre-connection ICE/relay failures fail closed with `NO_ICE_PATH`; configure a working authorized relay on both peers or relax the relay-only policy. |
| Browser origin or Host failures | The application rejects `http://127.0.0.1:8080` because its redirects, origin allowlist, cookies, or certificate names assume another port or hostname | Try the same port on both ends, configure the application's supported origin or redirect settings, and use application TLS with a matching verified hostname for sensitive services. Do not disable browser protections or relax CORS globally. |
| Locked store, wrong passphrase, or storage failure | The profile store is locked after restart, the passphrase was wrong, `/dev/tty` is unavailable, or private permissions are unsafe | Run a command that prompts for the passphrase on `/dev/tty`, enter the correct passphrase, and fix ownership/permissions: directories `0700`, files `0600`, no symlinks. There is no keyring or plaintext fallback. `mxcat doctor` reports a locked store as failed until unlocked; a wrong passphrase returns `STORE_UNLOCK_FAILED`. |
| Login succeeds but discovery gets no reply | Peer is offline, untrusted, unreachable, or its listener stopped | Check both machines with `mxcat status`, verify trust, confirm the listener is running with the same profile and account, and retry. `mxcat doctor --network` only probes the homeserver through a live session; it does not probe STUN/TURN. A missing reply does not prove which cause applies. |
| Delegated approval request or approval fails | No attached live Matrix session, requester not verified or not trusting the listener locally, approver not verified or not directly approved locally, request expired or rate-limited, sender/key rejected, or a malformed/replayed request ID | Confirm all profiles are logged in to the same account as separate devices, requester verification and local trust of the listener are current, the approver is verified and directly approved locally (or no approver is configured so the listener self-approves), and the request is still pending via `mxcat approvals`; check `mxcat approver list` and `audit.json`. Use the pending request ID shown by `mxcat approvals`. |
| Privacy violation or poisoned sync | Homeserver returned room, presence, or account-data content contrary to the filter, or the stored session contains room content | The session stops sync and admissions; discard the profile state including the SDK store and log in with a fresh store, preferably on a dedicated account without rooms. `mxcat logout` alone does not delete the SDK store. |
| Service target fails after restart | Listener-side DNS name moved to a new container address, target is denied by address policy, or target is down | Inspect local-only diagnostics on the listener, fix the service, and restart the listener so DNS resolves and validates a new pinned generation. Remote clients see generic stream errors. |

## Next steps

- [CLI reference](cli.md) for every option, ordering rule, precedence, exit status, JSON schema, login/unlock flow, and config example.
- [systemd user units](systemd.md) for optional manually installed listener and daemon user units, restart behavior, hardening, and headless limitations.
- [Authentication and approval](authentication.md) for device authorization, verification, delegated approval, revocation, and privacy limits.
- [Networking](networking.md) for Podman, Home Assistant, LAN sharing, STUN, and TURN details.
- [Security](security.md) for the threat model and residual risks.
- [Protocol v1](protocol-v1.md) for event and stream details, and [example configuration](../examples/config.toml) for configuration.
