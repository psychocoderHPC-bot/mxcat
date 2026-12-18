<!-- SPDX-FileCopyrightText: 2026 mxcat contributors -->
<!-- SPDX-License-Identifier: MPL-2.0 -->

# mxcat

mxcat reaches a named TCP service on another computer, container, or private LAN you control without opening a public port, using Matrix for encrypted device discovery and WebRTC for the data path.

**Status: early development.** The repository currently contains the Cargo workspace scaffold, locked dependencies, CI, and documentation; the Linux CLI and engine are under active implementation. No release has been tagged and no prebuilt binary is published. Commands below follow the Linux v1 CLI contract, and live Matrix enrollment, public STUN, and Matrix TURN paths are pending end-to-end verification.

## Quick start

Prerequisites: Linux at both ends, Rust stable, and one Matrix account with a verified device session per installation. Access is per device and requires mutual approval, so sign in and verify each new device in an existing verified Matrix client such as Element before trusting its fingerprint on the peer. Native crypto dependencies need a C/C++ compiler and CMake; the Matrix SDK build also needs system SQLite 3.45.3 or newer. See [dependencies](docs/dependencies.md).

**Build once on each machine:**

```bash
git clone https://github.com/psychocoderHPC-bot/mxcat.git
cd mxcat
cargo build --release --locked -p mxcat-cli --bin mxcat
```

**Machine A** (service side; a TCP service is listening on `127.0.0.1:4096`):

```bash
./target/release/mxcat login --user @you:example.org
# Verify this device in Element or another verified Matrix client, then:
./target/release/mxcat devices
./target/release/mxcat trust --device HOME_ID   # ID shown by mxcat devices on Machine B
./target/release/mxcat listen foo -p 4096
```

**Machine B** (client side):

```bash
./target/release/mxcat login --user @you:example.org
# Verify this device in Element or another verified Matrix client, then:
./target/release/mxcat devices
./target/release/mxcat trust --device WORK_ID   # ID shown by mxcat devices on Machine A
./target/release/mxcat connect foo -p 8080
```

Then open `http://127.0.0.1:8080/` on Machine B. `connect` binds `127.0.0.1:8080` on Machine B and forwards accepted TCP connections through the encrypted WebRTC session to `127.0.0.1:4096` on Machine A. See [Getting started](docs/getting-started.md) for the full first-use flow and [Networking](docs/networking.md) for targets, LAN sharing, STUN, and TURN.

### Try it with a disposable HTTP fixture

If no service is running on port 4096 yet, start the synthetic fixture from this repository on Machine A in a separate terminal:

```bash
./examples/local-http-demo.sh 4096
```

On Machine B, after `connect` reports ready:

```bash
curl --fail --silent --show-error http://127.0.0.1:8080/
```

The expected body from the synthetic fixture is `mxcat-ok`. It serves one generated directory and is only for trying the forward; it is not a test result or a production service.

Using `cargo run --release -- ...` instead of `./target/release/mxcat ...` is equivalent, for example `cargo run --release -- listen foo -p 4096`.

## What works and what is pending

**Present in the repository snapshot:**

- MPL-2.0 Cargo workspace scaffold with crates for the CLI, core, Matrix adapter, protocol, WebRTC adapter, runtime, and TCP adapter.
- Locked dependency graph and dependency policy recorded in [docs/dependencies.md](docs/dependencies.md), with non-default Matrix SDK and WebRTC backend features.
- REUSE 3.3 metadata, canonical `LICENSES/MPL-2.0.txt`, CI workflows for formatting, checks, tests, documentation, release build, REUSE, and `cargo deny`.
- User, protocol, security, Android, and contributor documentation.

**Planned for Linux v1 per the design:**

- Matrix sign-in with OAuth device authorization where supported, cross-signing device verification, mutual explicit peer approval, and optional delegated approvers.
- One daemon per user and profile with a single Matrix SDK session owner, encrypted local storage, and per-job configuration precedence.
- Named service discovery over encrypted Matrix to-device events, exclusive and multi-client listeners, busy waiting on the client, heartbeat leases, and failover by fresh handshake.
- TCP forwarding with loopback defaults, fixed listener-side targets including Podman DNS names, explicit LAN sharing with source CIDR restrictions, TCP half-close, bounded queues, and per-stream credit.
- Direct WebRTC paths using public STUN by default, optional authenticated Matrix TURN relays, relay-only enforcement, status and diagnostics, JSON output, and graceful stop.

**Pending or unverified:**

- The Linux CLI and engine implementation are in progress; this documentation branch does not include a completed user-facing command implementation.
- Live Matrix account enrollment, cross-signing verification, peer approval, and delegated approval have not been verified end to end in this repository and need an account and disposable devices.
- Public STUN direct connectivity, Matrix TURN relay connectivity, relay-only behavior, NAT traversal, and the OpenCode/browser smoke test are pending controlled two-machine tests.
- No release tag, source archive, binary artifact, checksum set, or package exists yet.
- TOTP two-factor authentication is deferred to a later release; v1 includes only the reserved session authorization boundary and `device-v1` policy.
- Android is a later milestone; no Android app, FFI crate, or APK exists yet.

## How it works

One Matrix account holds one independent verified device session per mxcat installation. Discovery, offers, reservations, grants, SDP, and ICE candidates travel as encrypted Matrix to-device events; no room is created and no persistent service directory exists. WebRTC carries TCP traffic over one reliable ordered data channel per accepted TCP connection, protected by DTLS between the two mxcat processes. Olm protects the signaling that binds the DTLS fingerprints.

The listener waits for Matrix requests and connects outward to a fixed local target only after a stream is authorized. It never binds the target port. The connector owns the local TCP listening socket on the machine where you run `connect`; the default bind is loopback, and a non-loopback bind requires an explicit source restriction. Neither command edits router settings, opens UPnP mappings, or changes a firewall. See [Security](docs/security.md) for the threat model and residual risks.

## Prerequisites and installation

- Linux at both endpoints for v1; Android is deferred.
- Rust stable installed with rustup. The workspace uses edition 2024 and resolver 3; the candidate minimum toolchain is 1.96.0 pending a measured CI run, and the dependency lock was generated with Rust 1.100.1. See [dependencies](docs/dependencies.md).
- A C/C++ compiler and CMake for native crypto crates `aws-lc-sys` and `ring`.
- System SQLite 3.45.3 or newer when building the Matrix SDK backend without bundled SQLite.
- A Matrix account on a homeserver that supports a usable login flow and device verification. A working homeserver account does not itself authorize exposing a service: the network owner must permit remote access and the chosen STUN or TURN provider.

Build from source:

```bash
git clone https://github.com/psychocoderHPC-bot/mxcat.git
cd mxcat
cargo build --release --locked -p mxcat-cli --bin mxcat
./target/release/mxcat --help
```

Installation is a copy of `target/release/mxcat` into a directory on your `PATH` or invoking it by path. No prebuilt release binaries, system packages, or crates.io publication exist. Production feature combinations and packaging are tracked in [dependencies](docs/dependencies.md) and [CHANGELOG](CHANGELOG.md).

## First-use commands

The three decisions are separate: sign in to Matrix, verify the new device through account cross-signing in an existing verified client, and approve the peer for mxcat access. `mxcat trust` pins an already verified device key and must never override a failed verification.

```bash
# On each machine: sign in, list devices and verification state.
mxcat login --user @you:example.org
mxcat devices

# On each machine: approve the other machine's verified device ID after
# comparing its fingerprint locally.
mxcat trust --device HOME_ID    # on Machine A, for Machine B
mxcat trust --device WORK_ID    # on Machine B, for Machine A

# Optional delegated approval when an existing trusted mxcat device is online:
mxcat approver add --device ADMIN_ID       # on the listener machine
mxcat request-access --device WORK_ID      # on the new machine
mxcat approvals                            # on the approver
mxcat approve --request REQUEST_ID
mxcat deny --request REQUEST_ID
```

Details, recovery, revocation, and Element compatibility are in [Getting started](docs/getting-started.md) and [Authentication](docs/authentication.md).

## Defaults

| Setting | Default | Notes |
|---|---|---|
| Config file | `$XDG_CONFIG_HOME/mxcat/config.toml` | Home default `~/.config/mxcat/config.toml`; `-c/--config`; explicit missing file is an error |
| State directory | `$XDG_STATE_HOME/mxcat/` | Stores credentials and approvals; no live session ownership |
| Runtime directory | `$XDG_RUNTIME_DIR/mxcat` | Private directory `0700`; IPC socket `0600`; peer UID checked with `SO_PEERCRED` |
| Profile | `default` | `--profile NAME`; isolated sockets, storage, trust, and jobs |
| Listen target | Required; `-p PORT` expands to `127.0.0.1:PORT` | `--target HOST:PORT` or `-T`; fixed for one listener generation |
| Listen mode | Exclusive | `--multi` enables multi-client mode with `--max-clients 4` by default, range 1 to 16 |
| Heartbeat | 20s | `--heartbeat DURATION`; suspect at half the lease timeout |
| Lease timeout | 120s | `--timeout DURATION`; at least three heartbeat intervals |
| Handshake timeout | 30s | `--handshake-timeout DURATION`; from grant through authenticated control confirmation |
| Connect bind | `127.0.0.1` on the offered port | `--bind IP:PORT`, `--interface IFNAME`, or `-p PORT`; non-loopback requires `--allow-from CIDR` |
| Busy wait | 150s | `--wait DURATION`; `--no-wait` equals 0s; single initial attempt allowed |
| Discovery timeout | 3s | `--discovery-timeout DURATION` |
| STUN | `stun:stun.cloudflare.com:3478` | `--stun URI` replaces the list; `--no-stun` disables gathering; both endpoints must opt out to avoid external STUN |
| TURN | `off` | `--turn matrix` uses authenticated homeserver relays; `--relay-only` requires matrix mode and fails closed |
| ICE address family | Automatic | `-4/--ipv4` or `-6/--ipv6` are exclusive filters, independent of TCP target family |
| Log level | Warn plus normal results | `-v` may repeat up to 3 for info, debug, trace; `--log-level LEVEL`; `-q/--quiet` |
| Idle daemon exit | 60s without jobs | Credentials and approvals persist; live sessions do not |
| Enrollment request expiry | 120s | Single use; pending requests capped; delegated approvers only |
| Event TTL and clock skew | At most 30s TTL, at most 10s skew | Discovery and negotiation; large local clock errors are reported |
| Deduplication cache | At least 2 minutes | Bounded cache keyed by authenticated peer and event identity |
| Open streams per session | 32 | Credit and queue limits also apply per stream and per session |

Precedence is command line, then `MXCAT_` environment overrides, then the selected TOML profile, then built-in defaults. Identity grants, OTPs, secrets, device pins, and tokens are never read from environment variables. See [examples/config.toml](examples/config.toml) for a commented configuration.

## Example output

The design defines versioned newline-delimited JSON output for `--json` and stable fields for `mxcat status`. The following is an illustrative ready event from the protocol contract, not captured from a live run:

```json
{"schema":1,"event":"ready","job":"c7","name":"foo","local":"127.0.0.1:8080","peer":"WORK_ID","path":"direct"}
```

`mxcat status` reports job ID, role, name, ports, peer IDs, direct or relayed path, state, age, stream counts, and byte totals. Human-readable wording is not fixed by the design; JSON has a stable schema for automation. Errors include a stable code and a concrete recovery action. Exit statuses are 0 for clean stop, 2 invalid input, 3 login or trust required, 4 no live matching response, 5 ambiguous selection, 6 busy or queue deadline, 7 negotiation or network failure, 8 local socket failure, 9 daemon or storage failure, 10 session authorization denied or unsupported, and 130 interrupted foreground command.

## Limitations and out of scope

- v1 targets Linux at both ends. Android is deferred to a later milestone; TOTP is deferred and reserved flags are rejected rather than accepted as no-ops.
- One Matrix account with verified devices is required. Without a live account, enrollment, verification, discovery, and approval cannot be exercised.
- Exclusive listeners allow one client session at a time; a busy client waits on the new client, and forced takeover is not supported.
- The default STUN provider is a third-party dependency with no availability guarantee. Direct paths do not work on every NAT or UDP-blocked network; without a usable authorized relay, mxcat reports `NO_ICE_PATH`. STUN alone cannot solve every restriction.
- Public and wildcard binds, peer-chosen targets, arbitrary UDP forwarding, SOCKS, transparent VPN, raw Matrix payload transport, automatic background reconnection after ownership loss, and persistent global service registration are not part of v1.
- Non-loopback binds require explicit `--allow-from` source restrictions. Other devices using a shared LAN socket share the workstation's authorized session and do not individually authenticate through Matrix.
- The browser sends the local Host and Origin; absolute redirects, TLS certificate names, cookies, origin allowlists, and server-generated URLs may assume the original port. mxcat never disables browser protections or relaxes CORS globally.
- Plain HTTP on either local leg is readable by other local processes or across a LAN or container network. Use application TLS with verified service identity and keep application authentication enabled.
- Same-account Matrix login grants broad Client-Server access; a sync filter is data minimization, not a permission boundary. A dedicated Matrix account is recommended for strict isolation.

## Security and privacy

Credentials live in an encrypted SDK store protected by a key in Linux Secret Service or a passphrase-backed encrypted store for headless use, with no plaintext fallback. Tokens never appear in command arguments, logs, crash reports, fixtures, or version control. The default public STUN host is contacted only as configured and disclosed before first network use; use `--no-stun --turn off` for host-candidates-only LAN tests, or configure both endpoints to avoid external STUN. Read [Security](docs/security.md), [Authentication](docs/authentication.md), and [Networking](docs/networking.md) before exposing a sensitive service.

## Documentation

- [Getting started](docs/getting-started.md): prerequisites, first login, verification, mutual approval, connecting, stopping, recovery, and troubleshooting.
- [Authentication and approval](docs/authentication.md): OAuth device authorization versus verification versus mxcat approval, Element compatibility, delegated approvers, revocation, and privacy limits.
- [Networking](docs/networking.md): targets and binds, Podman DNS, Home Assistant, LAN sharing, direct and relayed paths, STUN disclosure, TURN modes, and diagnostics.
- [Protocol v1](docs/protocol-v1.md): Matrix event schemas, discovery and admission state machine, timing, deduplication, data channel opcodes, credit, limits, and synthetic traces.
- [Security](docs/security.md): threat model, exposure, DNS pinning, token handling, malicious devices, compromised server, logging, and residual risks.
- [Android milestone](docs/android.md): future library boundary, lifecycle, local port, approval UI, permissions, and test plan.
- [Dependencies](docs/dependencies.md): reviewed sources, locked versions, features, licenses, advisories, and backend-change policy.
- [Example configuration](examples/config.toml) and [local HTTP fixture](examples/local-http-demo.sh).
- [Contributing](CONTRIBUTING.md), [Security policy](SECURITY.md), and [Changelog](CHANGELOG.md).

## License and source availability

mxcat is licensed under the Mozilla Public License 2.0 (`MPL-2.0`). The canonical license text is [LICENSES/MPL-2.0.txt](LICENSES/MPL-2.0.txt) and [LICENSE](LICENSE). Third-party dependencies retain their own licenses; see [dependencies](docs/dependencies.md).

The source is available at <https://github.com/psychocoderHPC-bot/mxcat>. Every release is expected to provide a matching source archive, build instructions, notices, and checksums as described by the design; no release or binary artifact exists yet. Source for a distributed binary must remain available under the MPL-2.0, and applicable upstream license texts and notices must accompany distributions.

## Contributing and security reporting

Contributions follow [CONTRIBUTING.md](CONTRIBUTING.md), including REUSE metadata and documentation checks. Report vulnerabilities through the private route in [SECURITY.md](SECURITY.md); do not open a public issue with exploit details.
