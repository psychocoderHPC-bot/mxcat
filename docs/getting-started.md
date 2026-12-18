<!-- SPDX-FileCopyrightText: 2026 mxcat contributors -->
<!-- SPDX-License-Identifier: MPL-2.0 -->

# Getting started

This guide covers first use of the Linux v1 workflow: signing in with a Matrix account, verifying each new device, approving peers, forwarding a TCP service, switching machines, and recovering from common failures. Commands follow the v1 CLI contract. In the current repository snapshot the CLI and engine are still being implemented, and live Matrix, STUN, and TURN behavior remains pending verification with a disposable account.

## Prerequisites

- Two Linux machines for the basic workflow. The service machine runs `listen`; the client machine runs `connect`. Either role can run on a laptop, workstation, or container.
- One Matrix account with a homeserver that supports device authorization or a supported SSO fallback, plus an existing verified Matrix client such as Element for cross-signing verification.
- One independent Matrix device session per mxcat installation. Do not copy a session token or crypto store between machines.
- Rust stable and the build prerequisites in [dependencies](dependencies.md). A C/C++ compiler and CMake are needed for native crypto crates; the Matrix SDK backend also requires system SQLite 3.45.3 or newer.
- Permission from the network owner to reach the selected service and use the chosen STUN or TURN provider. A Matrix account alone does not authorize exposing a work service.
- Unprivileged TCP ports are sufficient; plan for a port above 1024 unless your system explicitly allows otherwise.

## Choose an account

Use one Matrix account for all mxcat devices.

For strict isolation, use a dedicated Matrix account with no personal chat rooms, verified from a separate session of the same account. Do not invite that account to private rooms. The dedicated account still uses one account for every computer and service; it does not require one account per machine.

Using your ordinary Matrix account is supported, with an important limitation: standard Matrix login grants broad Client-Server access, and no portable login reliably restricts a token to to-device events. A modified client or stolen bearer token could request room data if the server allows it. A sync filter reduces what mxcat processes, but it is not a server-enforced permission boundary. See [Authentication](authentication.md) for the detailed privacy limits.

## Build from source

```bash
git clone https://github.com/psychocoderHPC-bot/mxcat.git
cd mxcat
cargo build --release --locked -p mxcat-cli --bin mxcat
./target/release/mxcat --help
```

The binary is `./target/release/mxcat`. You can copy it to a directory on your `PATH`, or invoke it by path. No release binary or package exists yet.

## First login and device verification

Complete these steps on both machines before trusting each other. Keep an existing verified Matrix client available from the same account.

### Sign in with device authorization

```bash
./target/release/mxcat login --user @you:example.org
```

Replace the Matrix ID with your own. If your homeserver requires an explicit URL instead of discovery through `https://<server-name>/.well-known/matrix/client`, add `--homeserver https://matrix.example.org`.

When the homeserver supports OAuth device authorization, the command displays a verification URL and a user code. Open the URL on your phone or a browser, approve the request, and wait for mxcat to finish. Browser approval may require SSO. The internal device code and tokens are not printed. If device authorization is unavailable, use the supported login method described by the diagnostic; if no supported method exists, login fails rather than scraping a password or copying an Element session token.

### Verify the new device

Signing in creates a Matrix device session but does not mark it verified. Open an existing verified Matrix client such as Element and complete cross-signing device verification for the new mxcat device using the supported emoji/decimal SAS or QR flow. Compare both sets of verification symbols locally. An unexpected request, mismatched code, cancellation, or expiry leaves the device unauthorized.

Then inspect the local device ID, label, verification, approval, and short fingerprint:

```bash
./target/release/mxcat devices
```

Run this on both machines. Copy the device ID from Machine B to use on Machine A, and the device ID from Machine A to use on Machine B. Display names such as `mxcat@laptop` are labels only and never select a peer.

Optional diagnostics before network use:

```bash
./target/release/mxcat doctor
./target/release/mxcat doctor --network
```

`doctor` checks offline configuration, store, and permissions. `--network` explicitly probes configured infrastructure only; run it only when you intend to contact those configured services.

### Approve devices for mxcat access

Device verification, mxcat peer approval, and service authorization are separate. Complete login and Matrix verification on both machines before mutual trust. Approve each verified peer once per installation:

```bash
# Machine A: approve Machine B's verified device ID
./target/release/mxcat trust --device HOME_ID

# Machine B: approve Machine A's verified device ID
./target/release/mxcat trust --device WORK_ID
```

Compare the displayed fingerprint locally before confirming. `mxcat trust` selects an already verified device and pins its key; it must never override a failed verification. A first installation needs a local trust decision on the work machine before leaving it unattended. Remote grants are not accepted by default.

### Delegated approval from a trusted mxcat device

To let a new machine join later without touching the listener machine, designate an existing trusted mxcat installation as an approver once:

```bash
# On the listener or another admin machine
./target/release/mxcat approver add --device ADMIN_ID
./target/release/mxcat approver list

# Later on the new machine, after Matrix login and verification
./target/release/mxcat devices
./target/release/mxcat trust --device WORK_ID
./target/release/mxcat request-access --device WORK_ID

# On the trusted ADMIN device
./target/release/mxcat approvals
./target/release/mxcat approve --request REQUEST_ID
# Or decline
./target/release/mxcat deny --request REQUEST_ID
```

After approval, the new machine can connect. Compare the short confirmation phrase shown on both the requester and the approver. Requests expire after 120 seconds, are rate-limited and capped, are bound to the boot generation, requesting device key, and named approver, and are consumed once. Approvers never inherit authority transitively. Remove an approver with:

```bash
./target/release/mxcat approver remove --device ADMIN_ID
```

Removing an approver invalidates its outstanding requests and revokes derived access by default. Local approval remains possible. No approval action is triggered by an ordinary Matrix chat message.

## Forward a port between two machines

The examples use a service on Machine A at `127.0.0.1:4096` and a local client socket on Machine B at `127.0.0.1:8080`. Substitute your own service port and local port. The service name `foo` is case-sensitive and local to your account; it is not a secret.

### Service side Machine A

```bash
./target/release/mxcat listen foo -p 4096
```

`-p 4096` expands to `--target 127.0.0.1:4096`. The listener waits for Matrix requests and connects outward to the target only when an authorized client stream opens. It never binds port 4096 itself. The target is fixed for one listener generation; changing the target requires restarting the listener and fresh admission.

If a TCP HTTP fixture is useful for a first try, start the repository example in another terminal on Machine A:

```bash
./examples/local-http-demo.sh 4096
```

The fixture serves a temporary directory containing `mxcat-ok` on loopback. It is synthetic demo data, not a production service.

### Client side Machine B

```bash
./target/release/mxcat connect foo -p 8080
```

`-p 8080` expands to `--bind 127.0.0.1:8080`. The connector owns this local TCP listening socket. Without `-p` or `--bind`, the local port defaults to the authenticated offer's target port, which in this example would be `4096`. `connect` binds locally only after the listener sends `READY` and the client verifies the session against the current policy; a bind failure closes the session immediately.

### Test the forward

From another terminal on Machine B:

```bash
curl --fail --silent --show-error http://127.0.0.1:8080/
./target/release/mxcat status
```

With the synthetic fixture, the response body is `mxcat-ok` followed by a newline. `status` reports the job ID, role, name, ports, peer IDs, direct or relayed path, state, age, stream counts, and byte totals. Browser and HTTP clients may create several TCP sockets for assets, streaming updates, and terminal traffic; all belong to one authorized mxcat session.

The client connects to `127.0.0.1:8080`; confirm the listening socket stays bound to loopback unless you explicitly shared it on a LAN address.

## Parallel services and switching machines

Run separate service names for separate jobs; each has its own owner and timeout.

```bash
# Machine A, separate terminals or jobs
./target/release/mxcat listen opencode -p 4096
./target/release/mxcat listen jupyter -p 8888
./target/release/mxcat listen dashboard -p 3000 --multi

# Machine B, separate terminals
./target/release/mxcat connect opencode
./target/release/mxcat connect jupyter -p 9000
./target/release/mxcat connect dashboard -p 3001
```

With an omitted local port, `connect` uses the offered target port. Closing `jupyter` must not affect `opencode`. In multi mode, the default capacity is four client sessions and `--max-clients N` sets a value from 1 to 16; capacity counts mxcat client sessions, not individual browser sockets. Exclusive mode rejects `--max-clients`.

If Machine B loses power while the session is active, start a fresh client on another trusted machine:

```bash
./target/release/mxcat connect opencode --wait 150s
```

The listener stays up. The new client waits for release (default busy budget 150 seconds), then performs a fresh handshake. An old browser session, HTTP request, or TCP stream never migrates; reopen the UI on the new machine. A recovered old client cannot evict the replacement. Waiting clients retry every five seconds with small bounded jitter; a waiting owner restart requires rediscovery of the same trusted device and a new instance, never a silent switch to another owner. Concurrent waiters race for the next slot with no fairness guarantee, and forced takeover is not supported.

The design's power-loss timeline, assuming default timers: last valid reply at 21:00:00, power loss at 21:00:05, a new request at 21:00:45 receives busy, the listener marks the session suspect at 21:01:00, and releases the lease by 21:02:00 while still running. Those times describe slot release, not guaranteed internet connectivity.

## Stopping work gracefully

- On Machine B, stop a connector with `mxcat stop --name foo`. If more than one job matches the name, the command lists job IDs and requires `mxcat stop --job c7`; it never stops several jobs by accident.
- Ctrl+C interrupts a foreground command with exit status 130 and cancels that job. A client disconnect never stops a listener.
- On Machine A, stop a listener with `mxcat stop --name foo`. Stopping a listener cancels pending work, closes all sessions for that service, and invalidates the listener generation.
- If the CLI disappears, the daemon cancels that CLI's job and removes its registration. An idle daemon without jobs can exit after 60 seconds; credentials and approvals remain, but stale sessions do not.
- Close browser tabs or clients when finished. A stopped connector closes its local listener; the service on Machine A remains untouched.

Use `mxcat status` to see jobs before stopping. Do not kill the daemon to stop one service: use `mxcat stop` so other jobs and registrations stay intact. `mxcat logout` cancels profile jobs, tries server logout, and erases local Matrix credentials; it reports incomplete remote invalidation and does not erase independent service secrets or policies.

## Switching and reusing machines

- Reinstalling mxcat creates a new Matrix device ID and keys. Verify the new device in Element, approve it on the peer with `mxcat trust` or delegated approval, then revoke the obsolete device with `mxcat revoke --device OLD_ID`.
- The old service name can then be reused without recovering a separate service secret; service names select forwarding rules and carry no authority.
- When you switch client machines, expect a fresh handshake and reopen application sessions. Active TCP streams are not migrated.
- If a Matrix verification reset or peer key change occurs, local approvals for that peer are removed and fresh verification and approval are required.
- Keep one profile per account state; `--profile NAME` isolates sockets, storage, trust, and jobs. A running daemon owns its profile identity, and attaching another account or state directory to a live profile is rejected.

## Recovery and revocation

- Immediate local approval revocation: `mxcat revoke --device HOME_ID`. This revokes local approval, cancels pending attempts, and closes active sessions for that peer immediately.
- Revocation is distinct from deleting a Matrix session. To invalidate the Matrix login itself, use the homeserver or client session management after local revocation as appropriate.
- `mxcat logout` erases local Matrix credentials for the profile, tries server logout, cancels jobs, and reports if remote invalidation was incomplete.
- If every verified session and recovery material are lost, recovery depends on the account provider's Matrix recovery procedure. Losing every approver leaves local approval possible on a machine you control, but a newly logged-in session alone cannot silently recover administrative access to an unattended listener.
- If a machine was lost while holding an active session, revoke its Matrix device and mxcat approval. The listener also releases a dead session by the lease timeout (default 120 seconds) while running.

## Troubleshooting

| Symptom or error | Likely cause | What to do |
|---|---|---|
| Unsupported device login | Homeserver lacks OAuth device authorization, usable client registration, or the expected SSO flow | Follow the diagnostic's supported login or SSO method. Do not scrape passwords, paste tokens, or copy an Element session token. If no supported flow exists, enroll on a supported homeserver or wait for adapter support. |
| Missing trust or exit status 3 | Peer device is unverified, not approved for mxcat, or the approval was revoked after a key change | Run `mxcat devices` on both machines, verify the new device in Element, compare fingerprints, and run `mxcat trust --device ID` on each side. Re-approve after any reset. |
| Ambiguous service name or exit status 5 | Several verified listeners advertise the name, or a client selection is missing | Run `mxcat discover foo` and read the device IDs, then use `mxcat connect foo --device WORK_ID`. Pin the device for sensitive services. Duplicate names on one daemon are rejected. |
| Stale devices or old name conflict | Reinstall created a new device ID and keys, or a lost device is still approved | Verify and approve the new device, then `mxcat revoke --device OLD_ID`. Reuse the service name after the obsolete approval is gone. Display names are labels and require confirmation. |
| Busy lease or exit status 6 | Exclusive listener already has an active or negotiating session, or the queue deadline expired | Wait with `mxcat connect foo --wait 150s`, enable `--multi --max-clients N` on the listener for independent clients, or stop the old job. A crashed owner releases after the lease timeout; forced takeover is not supported. |
| Clock skew or expired events | Local clock differs from wall time used for event freshness or TTL | Enable time synchronization such as NTP, check the clock, and retry with a fresh discovery. Freshness requires TTL at most 30 seconds with at most 10 seconds skew; large local clock errors are reported. |
| Wrong local port or address already in use | `connect` bound the offered target port because `-p` was omitted, or another process already owns the requested port | Check `mxcat status` for the effective local port and run `connect foo -p 8080`. On `ADDRESS_IN_USE`, choose a free local port; mxcat never silently selects another port. |
| Blocked UDP or `NO_ICE_PATH` | Network blocks STUN/TURN UDP, NAT blocks a direct path, or host candidates cannot reach each other | Allow configured STUN/TURN traffic under the network owner's policy, test a LAN with `--no-stun --turn off`, or use an authorized relay with `--turn matrix` on both peers. Verify selected path in `mxcat status`; never assume a call in Element proves the relay works. |
| Missing TURN relay failure | Homeserver lacks `/voip/turnServer`, credentials expired, transport is unsupported, or relay policy cannot be satisfied | In ordinary `--turn matrix` mode, mxcat warns and continues only with configured direct candidates. In `--relay-only` mode, it fails closed with `NO_ICE_PATH`; configure a working authorized relay on both peers or relax the explicit relay-only policy. |
| Browser origin or Host failures | The application rejects `http://127.0.0.1:8080` because its redirects, origin allowlist, cookies, or certificate names assume another port or hostname | Try the same port on both ends, configure the application's supported origin or redirect settings, and use application TLS with a matching verified hostname for sensitive services. Do not disable browser protections or relax CORS globally. |
| Keyring lock or storage failure | Secret Service is locked or unavailable, or a headless passphrase store is not unlocked | Unlock the keyring or provide the passphrase-backed encrypted store for headless use. There is no plaintext fallback. Run `mxcat doctor` and fix private directory or file permissions and ownership; never make the store world-readable. |
| Login succeeds but discovery gets no reply | Peer is offline, untrusted, unreachable, or its listener stopped | A missing reply does not prove which cause applies. Check both machines with `mxcat status`, verify trust, confirm the listener is running with the same profile and account, and retry. `mxcat doctor --network` explicitly probes configured infrastructure. |
| Service target fails after restart | Listener-side DNS name moved to a new container address, target is denied by address policy, or target is down | Inspect local-only diagnostics on the listener, fix the service, and restart the listener so DNS resolves and validates a new pinned generation. Remote clients see generic stream errors. |

## Next steps

- [Authentication and approval](authentication.md) for OAuth, verification, delegated approval, revocation, and privacy limits.
- [Networking](networking.md) for Podman, Home Assistant, LAN sharing, STUN, and TURN details.
- [Security](security.md) for the threat model and residual risks.
- [Protocol v1](protocol-v1.md) for event and stream details, and [examples/config.toml](../examples/config.toml) for configuration.
