<!-- SPDX-FileCopyrightText: 2026 mxcat contributors -->
<!-- SPDX-License-Identifier: MPL-2.0 -->

# mxcat

mxcat reaches a named TCP service on another computer, container, or private LAN you control without opening a public port, using Matrix for encrypted device discovery and WebRTC for the data path. **Status: Linux v1 implementation with loopback/tests validated; live Matrix account enrollment, public STUN/TURN relay paths, and Android are not verified end to end in this environment, and no release tag or published binary artifact exists.**

## Quick start

Prerequisites: Linux at both ends, Rust stable (workspace MSRV 1.96), a C/C++ compiler, CMake, `pkg-config`, and `perl`; SQLite is compiled from the bundled source through `cc`. See [dependencies](docs/dependencies.md) and the [CLI reference](docs/cli.md).

**Build once on each machine:**

```bash
git clone https://github.com/psychocoderHPC-bot/mxcat.git
cd mxcat
cargo build --release --locked -p mxcat-cli --bin mxcat
```

**First use on each machine:** `./target/release/mxcat login --user @you:example.org`; the prompt reads the profile store passphrase on `/dev/tty` with echo off, then prints a verification URL and user code to enter in a browser. Verify the new device in an existing verified Matrix client such as Element (SAS or QR), then run `./target/release/mxcat devices` and compare the short fingerprint.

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

Then open `http://127.0.0.1:8080/` on Machine B. `connect` binds `127.0.0.1:8080` on Machine B and forwards accepted TCP connections through the encrypted WebRTC session to `127.0.0.1:4096` on Machine A. Read [Getting started](docs/getting-started.md) for login, verification, trust, and recovery details, and the [CLI reference](docs/cli.md) for every command, option, exit code, and JSON event.

### Try it with a disposable HTTP fixture

If no service is running on port 4096 yet, start the synthetic fixture from this repository on Machine A in a separate terminal:

```bash
./examples/local-http-demo.sh 4096
```

On Machine B, after `connect` reports ready:

```bash
curl --fail --silent --show-error http://127.0.0.1:8080/
```

The expected body from the synthetic fixture is `mxcat-ok`. It serves one generated directory and is only for trying the forward; it is not a production service or proof of the live Matrix path. Using `cargo run --release -- ...` instead of `./target/release/mxcat ...` is equivalent, for example `cargo run --release -- listen foo -p 4096`.

## Current status and limitations

**Implemented in this repository snapshot:**

- An eight-crate MPL-2.0 Cargo workspace with edition 2024 and MSRV 1.96: `mxcat-cli`, `mxcat-core`, `mxcat-matrix`, `mxcat-protocol`, `mxcat-rtc`, `mxcat-runtime`, `mxcat-tcp`, and `tools/feasibility`.
- `mxcat-protocol`: validated service and enrollment message types, SDP fragment/reassembly codec, binary DataChannel frame codec, credit accounting, limits, and fixtures.
- `mxcat-core`: deterministic session machine, discovery/admission/lease/failover logic, authorization policy boundary (`device-v1`), and error/exit mapping.
- `mxcat-matrix`: pinned `matrix-sdk` 0.21.0 adapter, filtered-sync privacy guard, device directory and verification state, trust/revocation, delegated enrollment state, Matrix TURN credential fetch, and a fail-closed passphrase-encrypted file store.
- `mxcat-rtc`: pinned `webrtc` 0.21.4 adapter with DTLS fingerprint enforcement, 128 KiB per-channel send buffer, bounded queues, path statistics, STUN/TURN/IP-family policy, and real-stack loopback tests including negative DTLS cases.
- `mxcat-tcp`: endpoint parsing and address policy, DNS pinning, interface and source-CIDR policy, authorized pinned target dialing, stream flow control/credit, TCP half-close, and session listener/connector multiplexing with bounded stream counts and queues.
- `mxcat-runtime`: per-profile daemon, private Unix IPC with `SO_PEERCRED`, 64 KiB framed protocol/version/capability checks, profile store/logging, production engine composition, loopback E2E forwarding tests, interactive Matrix device-code login over IPC, passphrase unlock, encrypted session restore (credential schema v2), and single-owner refresh primitives.
- `mxcat-cli`: full clap command model, ordering/validation, config/env precedence, JSON schema 1 output, exit codes, completions, man page generation functions, daemon auto-start, IPC commands, `/dev/tty` passphrase prompt, device-code login polling, and foreground listen/connect signal handling.
- Documentation check script, REUSE 3.3 metadata, canonical `LICENSES/MPL-2.0.txt`, CI workflows for formatting/checks/tests/docs/release build/REUSE/cargo-deny/Android compile probe, and the documentation in this directory.

**Verified in this environment:**

- Worker-recorded targeted logs at commit `96d21e1` show `mxcat-cli` 41 tests and `mxcat-runtime` 51 tests passing with both default and all-features builds, including loopback engine E2E, TCP half-close, CLI login against a fake IPC server, encrypted store schema v2, unlock/restore, single-owner refresh, and terminal revocation tests.
- Earlier full-workspace validation at commit `cbe5c24` recorded 319 passed and 4 live-gated ignored tests. Full-workspace, release-binary, and two-host validation at `96d21e1` is pending final test work, and this documentation must be rechecked against the final binary.
- The release binary target builds as `target/release/mxcat`; the CLI help/version/completions/man tests run offline.

**Pending or not verified in this environment:**

- **Live Matrix path:** real homeserver device-code login, Element cross-signing verification, device-directory refresh, trust/revocation, and encrypted to-device discovery/SDP exchange have not been exercised end to end with a disposable account. The live Matrix backend is present and covered with mocked SDK/IPC tests, but no live result is claimed.
- **Delegated enrollment transport:** local enrollment state, approver bookkeeping, expiry/rate limits, challenge/phrase generation, and loopback approve/deny tests are implemented. The production backend's `send_enrollment` currently returns `MATRIX_BACKEND_UNAVAILABLE` because the protocol and Matrix enrollment schemas are not wired together, and inbound live enrollment events are quarantined. Remote approval therefore does not work live yet; local `trust` is required on each peer.
- **TURN refresh and live relay:** Matrix TURN credentials are fetched once per session from `GET /_matrix/client/v3/voip/turnServer` and validated before use. The adapter exposes credential refresh, but the runtime does not yet schedule refresh before TTL expiry. Public STUN, TURN relay, relay-only, and NAT traversal paths are not verified end to end here.
- **Explicit `--homeserver` caveat:** the URL is validated as HTTPS and normalized before login, but the linked SDK adapter currently resolves `/.well-known/matrix/client`; if the explicit base URL differs from that resolution, login fails with a clear backend-unavailable error instead of overriding the base URL. Pass the URL matching well-known or wait for the override hook.
- **Login method coverage:** the CLI login path uses OAuth device authorization only. There is no wired browser PKCE or legacy SSO fallback and no password scraping; a homeserver without usable device authorization fails with a diagnostic. Poll display interval is currently fixed at 5 seconds in the production backend.
- **Storage:** credentials are stored in a passphrase-encrypted private file store using a self-contained PBKDF2-HMAC-SHA256/HMAC-SHA256 construction. No OS keyring/Secret Service backend is implemented in this workspace; the passphrase is read from `/dev/tty` with echo off, sent over peer-verified local IPC, and absent or wrong passphrases fail closed. Credential schema v2 includes serialized OAuth session material; version 1 records remain readable.
- **STUN URI syntax:** the CLI/config parser accepts `stun:` and `stuns:` URI syntax, while the current WebRTC network policy validates only `stun:` URIs and rejects others before use. Use `stun:HOST:PORT`.
- **Network disclosure:** configured STUN/TURN values are passed to the RTC policy and relay failures are logged, but no interactive pre-gathering disclosure prompt is wired into the current CLI.
- **Android:** no Android app, UniFFI/FFI crate, Gradle project, or APK exists. CI has an `aarch64-linux-android` compile probe for the workspace; device behavior remains a later milestone.
- **TOTP:** deferred; v1 uses only `device-v1`, and reserved `2fa`/`totp-v1` identifiers and flags are rejected rather than ignored.
- **Release:** no release tag, published binary, source archive, checksum set, notice bundle, or package exists yet.

## How it works

One Matrix account holds one independent verified device session per mxcat installation. Discovery, offers, reservations, grants, SDP, and ICE candidates are designed to travel as encrypted Matrix to-device events; no room is created and no persistent service directory exists. The service event prefix in this snapshot is the development value `org.example.mxcat.v1` and must be finalized before release. WebRTC carries TCP traffic over one reliable ordered data channel per accepted TCP connection, protected by DTLS between the two mxcat processes. Olm protects the signaling that binds the DTLS fingerprints.

The listener waits for Matrix requests and connects outward to a fixed local target only after a stream is authorized. It never binds the target port. The connector owns the local TCP listening socket on the machine where you run `connect`; the default bind is loopback, and a non-loopback bind requires an explicit source restriction. Neither command edits router settings, opens UPnP mappings, or changes a firewall. See [Security](docs/security.md) for the threat model and residual risks.

## Prerequisites and installation

- Linux at both endpoints for v1; Android is a later milestone.
- Rust stable installed with rustup. The workspace uses edition 2024, resolver 3, and `rust-version = "1.96"`; CI checks Rust 1.96.0, and the lockfile was generated with Rust 1.100.1. See [dependencies](docs/dependencies.md).
- A C/C++ compiler, CMake, `pkg-config`, and `perl` for native crates (`aws-lc-sys`, `ring`, and the bundled SQLite amalgamated build). SQLite 3.54.1 is compiled statically from the bundled `libsqlite3-sys` source; no system SQLite development package is required unless `LIBSQLITE3_SYS_USE_PKG_CONFIG` is deliberately set.
- A Matrix account on a homeserver that supports OAuth device authorization and device verification. A working homeserver account does not itself authorize exposing a service: the network owner must permit remote access and the chosen STUN or TURN provider.

Build from source:

```bash
git clone https://github.com/psychocoderHPC-bot/mxcat.git
cd mxcat
cargo build --release --locked -p mxcat-cli --bin mxcat
./target/release/mxcat --help
```

Installation is a copy of `target/release/mxcat` into a directory on your `PATH` or invoking it by path. The default build enables the production Matrix SDK and WebRTC backends through `mxcat-runtime` default features. No prebuilt release binaries, system packages, or crates.io publication exist. Production feature combinations and packaging are tracked in [dependencies](docs/dependencies.md) and [CHANGELOG](CHANGELOG.md).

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

# Local delegated-approval bookkeeping exists, but remote enrollment transport
# is not wired live yet; keep local trust on both peers until it lands.
./target/release/mxcat approver add --device ADMIN_ID
./target/release/mxcat approver list
./target/release/mxcat request-access --device WORK_ID
./target/release/mxcat approvals
./target/release/mxcat approve --request REQUEST_ID
./target/release/mxcat deny --request REQUEST_ID
```

During `login`, open the printed verification URL on another browser-capable device and enter the printed user code; browser approval may require SSO. A QR representation of the complete verification URL may be encoded by another client, but the URL and user code are the user-facing values. The internal device code and tokens are never printed. If a previous session exists, running any command that needs the store while it is locked prompts for the passphrase and unlocks the encrypted profile store over peer-verified local IPC; a wrong or missing passphrase fails closed. Ctrl+C cancels a pending login with exit status 130. Device denial exits 10; expiry or cancellation reports a stable error and leaves no stored session.

Details, recovery, revocation, and Element compatibility are in [Getting started](docs/getting-started.md) and [Authentication](docs/authentication.md). The complete option, precedence, exit-code, JSON, and config reference is in [docs/cli.md](docs/cli.md).

## Defaults

| Setting | Default | Notes |
|---|---|---|
| Config file | `$XDG_CONFIG_HOME/mxcat/config.toml` | Home default `~/.config/mxcat/config.toml`; `-c/--config`; explicit missing file is an error |
| State directory | `$XDG_STATE_HOME/mxcat/<profile>/` | Home default `~/.local/state/mxcat/<profile>/`; encrypted credentials plus private approval/policy metadata |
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
| TURN | `off` | `--turn matrix` uses authenticated homeserver relays; `--relay-only` requires matrix mode and fails closed; live relay and refresh remain pending |
| ICE address family | Automatic | `-4/--ipv4` or `-6/--ipv6` are exclusive filters, independent of TCP target family |
| Log level | Warn plus normal results | `-v` may repeat up to 3 for info, debug, trace; `--log-level LEVEL`; `-q/--quiet` |
| Idle daemon exit | 60s without jobs | Credentials and approvals persist; live sessions do not |
| Enrollment request expiry | 120s | Single use; 16 pending requests cap and 5 requests per 60s rate window; local state only until live transport lands |
| Event TTL and clock skew | At most 30s TTL, at most 10s skew | Service discovery and negotiation; enrollment TTL ceiling is 120s |
| Deduplication cache | At least 2 minutes | Bounded cache keyed by authenticated peer and event identity |
| Open streams per session | 32 | Credit and queue limits also apply per stream and per session |
| Credentials record | Schema v2 | Encrypted `credentials.enc` includes OAuth session material; v1 records remain readable |

Precedence is command line, then `MXCAT_` environment overrides, then the selected TOML profile, then built-in defaults. Named profiles under `[profiles.<name>]` do not inherit top-level default-profile tables. Identity grants, OTPs, secrets, device pins, and tokens are never read from environment variables; secret-like `MXCAT_*` names are rejected. See [examples/config.toml](examples/config.toml) for a commented configuration and [docs/cli.md](docs/cli.md) for resolution details.

## Example output

`--json` emits one schema-1 JSON object per line. These are schema examples matching the implemented output model, not captured live-path results:

```json
{"schema":1,"event":"ready","job":"c7","name":"foo","local":"127.0.0.1:8080","peer":"WORK_ID","path":"direct"}
{"schema":1,"event":"result","action":"login_completed","message":"logged in @you:example.org with device DEV-NEW at https://matrix.example.org (state complete)"}
{"schema":1,"event":"error","code":"STORE_LOCKED","message":"profile store is locked; passphrase required","recovery":"Run `mxcat login` or unlock the profile with its passphrase.","exit_status":3}
```

`mxcat status` reports job ID, role, name, local/service ports, peer ID, path, state, age, stream count, and byte totals; JSON has a stable schema for automation. Human-readable wording is not fixed. Error events include a stable code and concrete recovery action. Exit statuses are 0 clean stop, 2 invalid input, 3 login or trust required, 4 no live matching response, 5 ambiguous selection, 6 busy or queue deadline, 7 negotiation or network failure, 8 local socket failure, 9 daemon or storage failure, 10 session authorization denied or unsupported, and 130 interrupted foreground command. See [docs/cli.md](docs/cli.md) for the complete event schema and exit-code mapping.

## Limitations and out of scope

- v1 targets Linux at both ends. Android is deferred; TOTP is deferred and reserved identifiers/flags are rejected rather than ignored.
- One Matrix account with verified devices is required. Live enrollment, cross-signing verification, and encrypted discovery have not been exercised on a real account here; the CLI login path is device-code only and fails clearly when the homeserver cannot offer it.
- Delegated enrollment commands/state exist and are tested with a loopback backend, but live encrypted enrollment send/receive is not wired; local `trust` is required on each peer for now.
- `--homeserver` is validated and normalized, but the current SDK adapter rejects a URL that differs from well-known resolution instead of overriding the base URL.
- Matrix TURN credentials are fetched once per session. Refresh before credential expiry is implemented as an adapter method but not scheduled by the runtime; live TURN/relay-only behavior is pending.
- The default STUN provider is a third-party dependency with no availability guarantee. Direct paths do not work on every NAT or UDP-blocked network; without a usable authorized relay, mxcat reports `NO_ICE_PATH`. STUN alone cannot solve every restriction.
- Public and wildcard binds, peer-chosen targets, arbitrary UDP forwarding, SOCKS, transparent VPN, raw Matrix payload transport, automatic background reconnection after ownership loss, and persistent global service registration are not part of v1.
- Non-loopback binds require explicit `--allow-from` source restrictions. Other devices using a shared LAN socket share the workstation's authorized session and do not individually authenticate through Matrix.
- The browser sends the local Host and Origin; absolute redirects, TLS certificate names, cookies, origin allowlists, and server-generated URLs may assume the original port. mxcat never disables browser protections or relaxes CORS globally.
- Plain HTTP on either local leg is readable by other local processes or across a LAN or container network. Use application TLS with verified service identity and keep application authentication enabled.
- Same-account Matrix login grants broad Client-Server access; a sync filter is data minimization, not a permission boundary. A dedicated Matrix account is recommended for strict isolation. The broad-scope warning text is defined in the privacy module but is not yet rendered by the login CLI.
- No OS keyring/Secret Service backend is implemented; the passphrase-derived encrypted file store is self-contained and not a reviewed AEAD/keyring design. No interactive pre-gathering STUN/TURN disclosure prompt is wired yet.
- No release tag, published binary, source archive, checksum set, or package exists yet.

## Security and privacy

Credentials are stored in a passphrase-encrypted private file store and restored after unlock; there is no plaintext fallback, and no OS keyring backend is present in this workspace. The passphrase is read from `/dev/tty` with echo off and sent only over peer-verified local IPC; non-interactive invocations without a terminal fail closed when the store is locked. Private directories use `0700` and files `0600` with atomic replacement. Tokens never appear in command arguments, logs, crash reports, fixtures, or version control. The default public STUN host is contacted only when it is in the effective configured list; use `--no-stun --turn off` for host-candidates-only LAN tests, or configure both endpoints to avoid external STUN. Read [Security](docs/security.md), [Authentication](docs/authentication.md), and [Networking](docs/networking.md) before exposing a sensitive service.

## Documentation

- [CLI reference](docs/cli.md): generated help/man/completions guidance, full command and option reference, ordering rules, precedence, exit codes, JSON schema 1 events, concurrent jobs and IPC sockets, login/unlock/daemon flows, and config examples.
- [Getting started](docs/getting-started.md): prerequisites, first login, verification, mutual approval, connecting, stopping, recovery, and troubleshooting.
- [Authentication and approval](docs/authentication.md): device authorization versus verification versus mxcat approval, Element compatibility, delegated approvers, revocation, storage, and privacy limits.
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
