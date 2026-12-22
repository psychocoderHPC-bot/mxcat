<!-- SPDX-FileCopyrightText: 2026 mxcat contributors -->
<!-- SPDX-License-Identifier: MPL-2.0 -->

![mxcat logo](docs/logo/mxcat-log.svg)

Encrypted TCP tunneling between machines you control.

mxcat uses Matrix-signaled authenticated WebRTC (DTLS DataChannels), with optional TURN relay fallback, optional local mDNS/mTLS signaling, and optional feature-gated TOTP. Developers and operators can reach a fixed TCP service on a remote host, container, or private LAN without opening a public inbound port.

## Quick start
- **Build prerequisites:** Rust stable with rustup (workspace MSRV 1.96), a C/C++ compiler, CMake, `pkg-config`, and `perl`; SQLite is built from the bundled source through `cc`.
- **Runtime prerequisites:** two Linux machines, a Matrix account whose homeserver supports OAuth device authorization or browser PKCE in `auth_metadata` plus device verification, an existing verified Element session for SAS verification, and one independent Matrix device session per installation. See [dependencies](docs/dependencies.md) and [getting started](docs/getting-started.md).

**Install once on each machine:**

```bash
git clone https://github.com/psychocoderHPC-bot/mxcat.git
cd mxcat
cargo install --path crates/mxcat-cli --locked
```

Cargo installs `mxcat` to `$CARGO_HOME/bin` (default `~/.cargo/bin`), `$CARGO_INSTALL_ROOT/bin`, or `DIR/bin` with `--root DIR`; keep that directory on `PATH`. There is no crates.io package or prebuilt release, so install from the checkout. Optional features: add `--features totp-v1`, `--features local-signaling`, or `--features "totp-v1 local-signaling"` (or `--all-features`); see [Requirements and installation](#requirements-and-installation).

**One-time setup on both machines (same Matrix account; each profile is a separate Matrix device):** run `login`, `verify`, and `devices` for each profile, then approve the peer's verified device ID with `trust`. `mxcat verify` starts outgoing SAS only: accept the request in Element, compare the symbols, and confirm. Element-initiated verification is not accepted. `trust` requires a Matrix-verified peer device and fails with `TRUST_REQUIRED` for unknown or unverified devices; it rejects the current device with `INVALID_REQUEST`. Use the Element session Device ID from Device overview for `ELEMENT_DEVICE_ID`, not the peer mxcat device ID.

```bash
# terok machine: login, verify, and list devices
mxcat --profile terok login --user YOUR_MATRIX_ID
mxcat --profile terok verify --device ELEMENT_DEVICE_ID
mxcat --profile terok devices
# remote machine: login, verify, and list devices
mxcat --profile remote login --user YOUR_MATRIX_ID
mxcat --profile remote verify --device ELEMENT_DEVICE_ID
mxcat --profile remote devices
# each machine approves the peer's verified device ID
mxcat --profile terok trust --device REMOTE_DEVICE_ID
mxcat --profile remote trust --device TEROK_DEVICE_ID
```

**Forward raw TCP over the Matrix relay** (`--turn matrix` on both sides; `-p PORT` is shorthand for loopback `--target`/`--bind`):

```bash
# A: terok service listener -> remote connector; test on the remote machine
mxcat --profile terok listen web --target 127.0.0.1:8080 --turn matrix
mxcat --profile remote connect web --bind 127.0.0.1:18080 --turn matrix
curl http://127.0.0.1:18080/
# B: remote service listener -> terok connector; test on the terok machine
mxcat --profile remote listen ssh --target 127.0.0.1:22 --turn matrix
mxcat --profile terok connect ssh --bind 127.0.0.1:18022 --turn matrix
ssh -p 18022 USER@127.0.0.1
```

Use `status` and `stop --name SERVICE` with the matching `--profile`, for example `mxcat --profile remote status` and `mxcat --profile remote stop --name web`. Add `--relay-only` on both sides to require a relayed path (live `--relay-only` use remains untested). See [getting started](docs/getting-started.md), [Authentication](docs/authentication.md), [Networking](docs/networking.md), [testing](docs/testing.md), and the [CLI reference](docs/cli.md) for details, troubleshooting, and every command and option.

## What mxcat provides

- **Matrix-signaled sessions.** One Matrix account holds one independent Matrix device per mxcat installation. Discovery, offers, reservations, grants, SDP, and ICE candidates travel as encrypted Matrix to-device events in the fixed namespace `de.hzdr.mxcat.v1`; no room or public service directory is created. WebRTC carries TCP streams over one reliable ordered DTLS DataChannel per connection, and Olm protects the signaling that binds the DTLS fingerprints.
- **Fixed local targets.** The listener waits for requests and dials only its locally configured target after authorization; it never binds the target port. The connector owns the local TCP listening socket, binds loopback by default, and requires explicit `--allow-from` source restrictions for any private LAN bind. mxcat does not edit firewall rules, router settings, or UPnP mappings.
- **Optional TURN relay.** `--turn matrix` uses authenticated homeserver-provided TURN credentials with pre-expiry refresh; `--relay-only` fails closed if a relayed path cannot be verified. Use `--turn matrix` on both peers when direct UDP fails.
- **Optional local signaling.** The default-off `local-signaling` Cargo feature adds explicit `--signaling direct` and `--signaling mdns` modes with disposable mTLS identities, bounded direct frames, and host-only ICE. Matrix remains the default. See [Local signaling](docs/local-signaling.md).
- **Optional TOTP.** The default-off `totp-v1` Cargo feature adds listener-side TOTP profiles, sticky service policy, and feature-gated CLI enrollment and challenge flows. Default builds use only `device-v1` and reject TOTP requests and flags. See [Optional TOTP](docs/2fa.md).
- **Current scope.** Linux v1 at both endpoints. Optional TOTP is feature-gated and Android is a future milestone with no app or APK. There is no published GitHub release binary yet; install from source.

## Requirements and installation

### Build dependencies

- Rust stable with rustup. The workspace uses edition 2024, resolver 3, and `rust-version = "1.96"`; CI also checks Rust 1.96.0. The locked workspace has ten members and 569 package entries. See [dependencies](docs/dependencies.md).
- A C/C++ compiler, CMake, `pkg-config`, and `perl` for native crates (`aws-lc-sys`, `ring`, and the bundled SQLite build). SQLite 3.54.1 is compiled statically from `libsqlite3-sys`; an unset `LIBSQLITE3_SYS_USE_PKG_CONFIG` or the value `0` keeps the bundled build, while a nonzero value forces linking a system SQLite development package.

### Runtime dependencies

- Two Linux machines for a basic session. Either role can run on a laptop, workstation, or container; a single host can be used for local signaling experiments with explicit private interfaces and isolated profiles.
- A Matrix account on a homeserver that advertises OAuth device authorization or browser PKCE in `auth_metadata` and supports device verification. A working account does not authorize exposing a service; the network owner must permit the service and the selected STUN or TURN provider.
- An existing verified Element session for SAS verification, as described in [Device verification and peer approval](#device-verification-and-peer-approval) and [getting started](docs/getting-started.md).
- One independent Matrix device session per mxcat installation. Do not copy a session token or crypto store between machines.

### Installation

Install from a checkout with Cargo. No crates.io package or prebuilt release binary exists yet.

```bash
git clone https://github.com/psychocoderHPC-bot/mxcat.git
cd mxcat
cargo install --path crates/mxcat-cli --locked
mxcat --help
```

Cargo installs `mxcat` to `$CARGO_HOME/bin/mxcat` (default `~/.cargo/bin/mxcat`), `$CARGO_INSTALL_ROOT/bin/mxcat` when `CARGO_INSTALL_ROOT` is set, or `DIR/bin/mxcat` with `--root DIR`. Ensure that directory is on `PATH`. Remove the binary with `cargo uninstall mxcat-cli`. The default `mxcat-cli` feature set is empty and keeps the production Matrix SDK and WebRTC backends enabled through `mxcat-runtime`; install optional features explicitly:

```bash
cargo install --path crates/mxcat-cli --locked --features totp-v1
cargo install --path crates/mxcat-cli --locked --features local-signaling
cargo install --path crates/mxcat-cli --locked --features "totp-v1 local-signaling"
# or: cargo install --path crates/mxcat-cli --locked --all-features
```

For contributors and packagers, a release build from the checkout remains available:

```bash
cargo build --release --locked -p mxcat-cli --bin mxcat
```

The build writes `target/release/mxcat`; invoke that path directly or copy it onto `PATH`. This in-tree build is separate from `cargo install`. No prebuilt release binaries, system packages, or crates.io publication exist. Local signaling and TOTP require their non-default Cargo features.

### Optional local HTTP demo

The [local HTTP fixture](examples/local-http-demo.sh) serves synthetic `mxcat-ok` content on loopback for trying forwarding. Python 3 provides the fixture's `http.server`; Python is not required to build or run mxcat and is not part of the mandatory prerequisites.

The Matrix-signaled demo tunnel needs the default `mxcat-runtime` features `matrix-sdk` and `webrtc-backend`, which the default `mxcat-cli` build enables through its dependency on `mxcat-runtime`. Build or install mxcat with its default features, for example:

```bash
cargo install --path crates/mxcat-cli --locked
# or from a checkout:
cargo build --release --locked -p mxcat-cli --bin mxcat
```

The optional `totp-v1` and `local-signaling` features are not needed for the demo. The example uses the Quick start profiles (`terok` on Machine A, `remote` on Machine B); set them up as in Quick start first. Start the fixture on Machine A, connect it with a listener, and forward it to Machine B:

```bash
# Machine A (terok profile)
./examples/local-http-demo.sh 4096
mxcat --profile terok listen foo -p 4096
# Machine B (remote profile)
mxcat --profile remote connect foo -p 8080
curl http://127.0.0.1:8080/
```

## Device verification and peer approval

Three decisions are separate: sign in to Matrix, verify the new Matrix device through account cross-signing, and approve the verified device for mxcat access. Login never grants service access, and a service name never carries authority.

- **Verify one existing client first.** In Element, open **Device overview**, select the current Element session details, and copy that session's Device ID. If no verified session remains, verify the current Element session with the security key, recovery phrase/key, or account password, or reset cross-signing and verify it again.
- **Start outgoing SAS from mxcat.** Run `mxcat verify --device ELEMENT_DEVICE_ID`, accept in Element, compare the three decimal values (and the seven emoji symbols when the other client provides them) on the controlling terminal, and confirm only with an explicit `y` or `yes`. mxcat supports outgoing SAS only; it does not accept Element-initiated verification, and an existing verified mxcat device cannot verify a new mxcat device directly. Launch one request at a time. A Chrome Element session worked in testing; an Android Element X session stalled after accepting the request and is a compatibility caveat.
- **Own devices require cross-signing too.** Directory verification requires cross-signing trust and the owner signature for every device, including the current profile's own device. Local SDK self-trust for the own session is not treated as verified; `mxcat devices` reports the own device `verified=false` until account cross-signing verification completes, then reports `verified=true` like other profiles and Element. `mxcat trust` and `mxcat verify` reject the current device.
- **Approve verified peers by fingerprint.** Run `mxcat trust --device DEVICE_ID` on each machine after comparing the short fingerprint shown by `mxcat devices` locally. `trust` reports the trusted device ID apart from the broad-scope privacy warning, rejects the current device, unknown or unverified devices, and changed keys, and records the verified device key's full SHA-256 fingerprint as the approval binding; the short value is display-only. Legacy approval files that stored only the short fingerprint are discarded fail-closed on load and require fresh `mxcat trust`. Existing devices are renamed in Element or the homeserver device manager; block selection uses device IDs, not labels.
- **Delegated approval.** A Matrix-verified requester that already trusts the listener locally can send `mxcat request-access --device LISTENER_ID`. Configure a remote approver on the listener with `mxcat trust --device ADMIN_ID` followed by `mxcat approver add --device ADMIN_ID`; without a configured approver the listener self-approves locally. Requests expire after 120 seconds, allow one pending request per requester, cap pending requests at 16, and allow 5 requests per 60 seconds. See [Authentication and approval](docs/authentication.md) and [Getting started](docs/getting-started.md).

## Defaults

| Setting | Default | Notes |
|---|---|---|
| Config file | `$XDG_CONFIG_HOME/mxcat/config.toml` | Home default `~/.config/mxcat/config.toml`; `-c/--config`; explicit missing file is an error |
| State directory | `$XDG_STATE_HOME/mxcat/<profile>/` | Home default `~/.local/state/mxcat/<profile>/`; encrypted profile store plus private approval/policy metadata and bounded `audit.json` |
| Runtime directory | `$XDG_RUNTIME_DIR/mxcat/<profile>/` | Private directories `0700`; IPC socket `0600`; peer UID checked with `SO_PEERCRED`; `HOME` must be absolute and `XDG_RUNTIME_DIR` private |
| Profile | `default` | `--profile NAME`; isolated sockets, storage, trust, and jobs |
| Device display name | `mxcat on <hostname>` | `--device-name`, `MXCAT_DEVICE_NAME`, `[login] device_name`; precedence CLI > env > config > default; explicit values validated 1-100 chars without surrounding whitespace/control characters; existing devices renamed in Element/device manager |
| Listen target | Required; `-p PORT` expands to `127.0.0.1:PORT` | `--target HOST:PORT` or `-T`; fixed for one listener generation |
| Listen mode | Exclusive | `--multi` enables multi-client mode with `--max-clients 4` by default, range 1 to 16 |
| Heartbeat | 20s | `--heartbeat DURATION`; suspect at half the lease timeout |
| Lease timeout | 120s | `--timeout DURATION`; at least three heartbeat intervals |
| Handshake timeout | 30s | `--handshake-timeout DURATION`; from grant through authenticated control confirmation |
| Connect bind | `127.0.0.1` on the offered port | `--bind IP:PORT`, `--interface IFNAME`, or `-p PORT`; non-loopback requires `--allow-from CIDR` |
| Busy wait | 150s | `--wait DURATION`; `--no-wait` equals 0s; single initial attempt allowed |
| Discovery timeout | 3s | `--discovery-timeout DURATION`; config uses `discovery.timeout_seconds` |
| STUN | `stun:stun.cloudflare.com:3478` | `--stun URI` replaces the list; `--no-stun` disables gathering; both endpoints must opt out to avoid external STUN |
| TURN | `off` | `--turn matrix` uses authenticated homeserver relays with pre-expiry refresh; `--relay-only` requires matrix mode and fails closed; use `--turn matrix` on both ends when direct UDP is blocked |
| ICE address family | Automatic | `-4/--ipv4` or `-6/--ipv6` are exclusive filters, independent of TCP target family |
| Signaling backend | `matrix` | Local `direct` and `mdns` modes are explicit and feature-gated behind `local-signaling`; see [Local signaling](docs/local-signaling.md) |
| Log level | Warn plus normal results | `-v` may repeat up to 3 for info, debug, trace; `--log-level LEVEL`; `-q/--quiet` |
| Idle daemon exit | 60s without jobs | Credentials and approvals persist; live sessions do not |
| Enrollment request expiry | 120s | Single use; 16 pending cap and 5 requests per 60s rate window |
| Enrollment audit log | 512 records | Private `audit.json`; schema-versioned, atomically written, identifiers/decisions/timestamps only, excludes secrets |
| Event TTL and clock skew | At most 30s TTL, at most 10s skew | Service discovery and negotiation; enrollment TTL ceiling is 120s |
| Deduplication cache | At least 140 seconds (enrollment TTL + skew + margin) | Bounded cache keyed by authenticated peer and event identity; consumed enrollment IDs persisted |
| Open streams per session | 32 | Credit and queue limits also apply per stream and per session |
| Profile store schema | Version 2 | Encrypted `credentials.enc` includes OAuth session material; version 1 records remain readable |

Precedence is command line, then `MXCAT_` environment overrides, then the selected TOML profile, then built-in defaults. Named profiles under `[profiles.<name>]` do not inherit top-level default-profile tables. Identity grants, TOTP codes, secrets, device pins, and tokens are never read from environment variables; secret-like `MXCAT_*` names are rejected. See [example configuration](examples/config.toml) and [CLI reference](docs/cli.md#configuration-and-precedence).

## Example JSON output

`--json` emits one schema-1 JSON object per line. These examples match the implemented output schema; they are not captured live-path results.

```json
{"schema":1,"event":"ready","job":"c7","name":"foo","local":"127.0.0.1:8080","peer":"WORK_DEVICE_ID","path":"direct"}
{"schema":1,"event":"result","action":"warning","message":"Matrix login grants broad Client-Server API access (for example urn:matrix:client:api:*). Filtered sync minimizes data transfer but does not make the token least-privileged; use a dedicated Matrix account without personal rooms for strict isolation."}
{"schema":1,"event":"result","action":"login_completed","message":"logged in @you:example.org with device DEV-NEW at https://matrix.example.org (state complete)"}
{"schema":1,"event":"error","code":"STORE_LOCKED","message":"profile store is locked; passphrase required","recovery":"Run `mxcat login` or unlock the profile with its passphrase.","exit_status":3}
```

`mxcat status` reports job ID, role, name, local/service ports, peer ID, path, state, age, stream count, and byte totals; JSON has a stable schema for automation. Human-readable wording is not fixed. Error events include a stable code and concrete recovery action. Exit statuses are 0 clean stop, 2 invalid input, 3 login or trust required, 4 no live matching response, 5 ambiguous selection, 6 busy or queue deadline, 7 negotiation or network failure, 8 local socket failure, 9 daemon or storage failure, 10 authorization denied or unsupported, and 130 interrupted foreground command. See [CLI reference](docs/cli.md#exit-statuses-and-stable-error-codes) for the complete event schema and exit-code mapping.

## Limitations and security notes

**Platform and feature limits.** Linux v1 is the only runtime target. Android is a future milestone: no app, Gradle project, UniFFI crate, or APK exists, and the arm64 workspace check is compile-only. Optional TOTP is compiled only with `totp-v1`; default builds reject TOTP requests, stored TOTP policy, and reserved flags, and local signaling modes reject required TOTP. `--homeserver` validates HTTPS syntax and host binding and skips well-known lookup, but live use against a homeserver is untested. `stuns:` URI syntax is parsed but the current WebRTC policy validates only `stun:` URIs. See [Optional TOTP](docs/2fa.md), [Android milestone](docs/android.md), and [CLI reference](docs/cli.md).

**Matrix identity and privacy.** One Matrix account with verified devices is required. Standard Matrix login grants broad Client-Server access (`urn:matrix:client:api:*`); filtered sync is data minimization, not a permission boundary, and a dedicated Matrix account without personal rooms is recommended for strict isolation. `--strict-isolation` or `[privacy] strict_isolation = true` refuses the broad-scope token with `STRICT_ISOLATION_REFUSED` before store unlock or authorization; no server-enforced isolation is claimed. The privacy guard checks after the SDK sync response: deterministic local harness tests show `matrix-sdk` persists sync state and hostile room metadata before to-device callbacks and before the post-sync guard rejects and poisons the session, so hostile room content can reach SDK SQLite before rejection. Recovery requires a fresh profile store. Live filtered-sync request shape and server enforcement remain untested.

**Verification and approval.** `mxcat verify` is outgoing-only: existing verified mxcat devices cannot accept a verification request from a new mxcat device, and an Android Element X session stalled after accepting SAS during testing. Own-device verification follows the same account cross-signing requirement as other profiles and Element; local SDK self-trust is ignored, and `mxcat trust` and `mxcat verify` reject the current device. Delegated enrollment is wired over encrypted to-device events, but live deny, multi-device races, and SDK recipient-failure behavior remain untested. The production backend fails closed without an attached live session. `--homeserver`, browser PKCE, live OAuth refresh, and terminal revocation propagation also remain untested live. See [Authentication](docs/authentication.md).

**Network paths and disclosure.** The default STUN provider is a third-party dependency with no availability guarantee. Direct paths fail on some NATs and UDP-blocked networks; use `--turn matrix` on both peers, and without a usable authorized relay mxcat reports `NO_ICE_PATH`. STUN alone cannot solve every restriction: in a Docker/NAT-isolated test pair, STUN-only negotiation gathered host and server-reflexive candidates but timed out, and an independent UDP/STUN probe received 0 packets both ways with ICMP port unreachable. TURN relays see relayed volume and endpoint metadata, not the DTLS-encrypted payload. Live TURN credential expiry/refresh and live `--relay-only` remain untested. Before external STUN or Matrix TURN gathering, mxcat requires an explicit disclosure confirmation on `/dev/tty`; refusal or a missing terminal fails closed, and on a locked profile the disclosure is returned before unlock or Matrix restore. Use `--no-stun --turn off` for host-only LAN tests. Live interactive confirmation and a controlled STUN/TURN lab remain untested. See [Networking](docs/networking.md).

**Local exposure.** Loopback is not a process sandbox. Plain HTTP on either local leg is readable by local processes and, if that leg crosses a LAN or container network, by that network; use application TLS with verified identity and keep application authentication enabled. A non-loopback bind requires `--allow-from CIDR`, and other devices using that shared LAN socket share the workstation's authorized session rather than authenticating individually through Matrix or TOTP. Browsers send the forwarded local `Host` and `Origin`; absolute redirects, cookies, certificate names, origin allowlists, and generated URLs may assume the original port. Do not disable browser protections or relax CORS globally.

**Profile store and local IPC.** The Matrix profile store has no OS keyring/Secret Service backend. It uses a self-contained PBKDF2-HMAC-SHA256/HMAC-SHA256 construction with encrypt-then-MAC, not a reviewed AEAD/keyring design. The passphrase is read from `/dev/tty` with echo off and sent only over peer-verified local IPC; missing or wrong passphrases fail closed. The per-user daemon uses private `0700`/`0600` paths and checks peer UID with `SO_PEERCRED`; same-UID processes can still access the profile and local socket, and job metadata is visible to same-UID daemon clients while observed candidate addresses are owner-only. The optional `mxcat-totp` vault uses Argon2id/XChaCha20-Poly1305 and a default-off Linux keyring feature; bind, unbind, and recovery require the passphrase-backed vault because keyring possession alone does not prove user presence. Enrollment QR TTY enforcement is client-side; the daemon binds private QR delivery to the connection, request, enrollment, and nonce but cannot attest that a same-UID process owns a controlling terminal. TOTP rollback anchors detect restored profile state, but restoring the whole home tree can restore an old anchor; no live TOTP enrollment or Android lifecycle evidence exists.

**systemd and performance.** Example systemd user units are not installed by mxcat and were checked statically only; the listener unit binds to the daemon with `PartOf=`/`BindsTo=`, disables CLI auto-start, and uses idempotent `stop --connect-only` cleanup, while a headless unit cannot answer the store passphrase or STUN/TURN disclosure prompts. Live user-manager restart behavior remains an operator check. Performance figures are a local loopback baseline using in-memory test backends; one-hour soak, two-host path timings, real STUN/TURN, and browser/application measurements remain pending. See [systemd user units](docs/systemd.md) and [Performance](docs/performance.md).

**Release status.** An annotated unsigned `v0.1.0` tag exists on an earlier commit and its staged artifacts predate local signaling and TOTP. The tag has not been moved, and no GitHub Release or published artifact exists because release asset upload is currently blocked. See [Release packaging](docs/release.md).

## Documentation

- [Getting started](docs/getting-started.md): prerequisites, login, verification, approval, connecting, stopping, recovery, and troubleshooting.
- [CLI reference](docs/cli.md): generated help, man pages, completions, options, precedence, exit codes, JSON schema 1, IPC, feature-gated flags, and configuration.
- [Authentication and approval](docs/authentication.md): sign-in, verification, trust, delegated approval, revocation, storage, and privacy limits.
- [Networking](docs/networking.md): roles and binds, endpoint/DNS policy, Podman and Home Assistant examples, LAN sharing, direct and relay paths, TURN, STUN disclosure, diagnostics, and browser caveats.
- [Protocol v1](docs/protocol-v1.md): Matrix event schemas, trust checks, discovery and admission state machine, opcodes, limits, half-close, and synthetic traces.
- [Local signaling](docs/local-signaling.md): feature-gated `direct` and `mdns` modes, identity and mTLS contract, ICE policy, exposure, and troubleshooting.
- [Optional TOTP](docs/2fa.md): feature gate, enrollment and QR TTY rules, CLI lifecycle, challenge policy, storage, compatibility, recovery, and security limits.
- [Security](docs/security.md): threat model, controls, exposure, token limits, and residual risks.
- [Android milestone](docs/android.md): future architecture, lifecycle, UI, and test plan.
- [Verification and tests](docs/testing.md): test suites, reproducible commands, environments, evidence summary, and pending gates.
- [Performance](docs/performance.md): local loopback benchmark methodology, workload, results, and limits.
- [systemd user units](docs/systemd.md) and [example units](examples/systemd/mxcat-daemon@.service).
- [Dependencies](docs/dependencies.md): locked graph, feature decisions, licenses, advisories, MSRV, and change policy.
- [Release packaging](docs/release.md): build, package, verify, notices, tag, and publication procedure.
- [Example configuration](examples/config.toml), [local HTTP fixture](examples/local-http-demo.sh), [Contributing](CONTRIBUTING.md), [Security policy](SECURITY.md), and [Changelog](CHANGELOG.md).

## License

mxcat is licensed under the Mozilla Public License 2.0 (`MPL-2.0`). The canonical license text is [LICENSES/MPL-2.0.txt](LICENSES/MPL-2.0.txt); [LICENSE](LICENSE) is the project license pointer. Third-party dependencies retain their own licenses; see [dependencies](docs/dependencies.md). Source for a distributed binary must remain available under the MPL-2.0, and applicable upstream license texts and notices must accompany distributions.

## Contributing and security reporting

Contributions follow [CONTRIBUTING.md](CONTRIBUTING.md), including REUSE metadata and documentation checks. Report vulnerabilities through the private route in [SECURITY.md](SECURITY.md); do not open a public issue or pull request with exploit details.
