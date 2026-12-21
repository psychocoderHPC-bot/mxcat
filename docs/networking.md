<!-- SPDX-FileCopyrightText: 2026 mxcat contributors -->
<!-- SPDX-License-Identifier: MPL-2.0 -->

# Networking

mxcat has two TCP roles. A `listen` job owns a persistent service on the service machine and connects outward to a fixed local target only when an authorized client stream opens. A `connect` job owns the local TCP listening socket on the machine where you run it. The default bind is loopback; a private LAN bind is explicit and requires source restrictions. Neither role changes router settings, edits a firewall, enables UPnP, or binds a public address. Standard unprivileged ports work without root.

The endpoint policy, DNS pinning, interface selection, source filtering, bind preparation, TCP session multiplexing, credit and queue limits, half-close, RTC network-policy validation, TURN lease validation, and pre-expiry TURN refresh scheduling are implemented and covered by tests. TCP stream forwarding reserves per-stream, shared per-session and shared per-daemon queue budgets atomically across every direction and session, pauses transport reads at the high-water mark with low-water hysteresis, and releases reservations on completion, cancellation and task drop. RTC channels additionally bound per-channel outbound/receive queues and per-session stream reservations within the configured daemon ceiling. Real-stack loopback WebRTC/TCP tests, engine loopback E2E forwarding, and focused TURN refresh tests cover deterministic behavior; two-host relay/file/SSH behavior and remaining live gaps are summarized in [Verification and tests](testing.md). See the [CLI reference](cli.md) for complete option and error semantics.

## Roles, targets, and local binds

| Role | Full option | Shorthand | If omitted |
|---|---|---|---|
| `listen` | `--target HOST:PORT` | `-T HOST:PORT` | Require a target or `-p PORT`; `-p` expands to `127.0.0.1:PORT` |
| `connect` | `--bind IP:PORT` | `-b IP:PORT` | Bind `127.0.0.1` on the offered port |
| `connect` on an interface | `--interface IFNAME -p PORT` | `-i IFNAME -p PORT` | With only `--interface`, use the offered port |

`-p/--port PORT` is port-only shorthand for loopback and conflicts with an explicit `--target` or `--bind` that already contains a port. Reject `--target` on `connect` and `--bind` or `--interface` on `listen`. Reject simultaneous bind and interface selectors. Ports are decimal 1 to 65535; `-t` remains the lease timeout option.

Examples:

```bash
# Service machine: forward a local service on 127.0.0.1:4096
mxcat listen foo --target 127.0.0.1:4096
mxcat listen foo -p 4096

# Client machine: bind loopback 127.0.0.1:8080 locally
mxcat connect foo --bind 127.0.0.1:8080
mxcat connect foo -p 8080

# Client machine: use the local port that matches the listener target
mxcat connect foo
```

The target is configured locally and fixed for one listener generation. A peer can never choose a destination host or port, turn a service into a general LAN proxy, or supply target addresses through offers, SDP metadata, OPEN frames, or remote diagnostics. Changing the target requires a new listener generation and fresh admission.

## Endpoint syntax and address policy

- Accept canonical dotted IPv4, bracketed IPv6 such as `[::1]:8080`, and DNS names including single-label container names for listener targets. Require an explicit port for DNS names and IPv6.
- Reject abbreviated or ambiguous numeric hosts such as `127.0.01`, unbracketed IPv6 with a port, zone IDs in v1, URLs, credentials, paths, CIDR targets, and wildcards. Normalize IPv4-mapped IPv6 before policy checks.
- Explicit binds must be literal local IP addresses that are currently assigned; DNS names are rejected for bind. Interface selection resolves the interface name to exactly one eligible IPv4 address at startup; zero or multiple matches fail with `BIND_ADDRESS_REQUIRED` and suggest `--bind`. Use an explicit bracketed IPv6 address and an IPv6-only socket to avoid dual-stack surprises. Device selection does not force egress routing or require `SO_BINDTODEVICE`; never silently choose another NIC or switch to a wildcard. If the bound address is removed, the job stops.
- For v1, application endpoints must be unicast loopback, RFC 1918 IPv4, or IPv6 unique-local (`fc00::/7`) addresses. Reject unspecified, link-local, multicast, broadcast, and public addresses. Apply this policy to every DNS answer before dialing; mixed permitted and forbidden answers reject the set.
- ICE and configured STUN/TURN endpoints are separate from this application address policy and do not inherit it.
- Non-loopback binds require at least one explicit `--allow-from CIDR` matching the bind address family; see [Sharing a client socket on a LAN](#sharing-a-client-socket-on-a-lan).

For a named listener target, the listener daemon resolves the name in its own namespace during listener setup, validates the entire returned address set, and pins the approved socket addresses for that listener generation. It never passes the original hostname to a second resolver during connect. Retries use only pinned addresses within the overall 5 second connect budget. An IP pin does not protect against IP reassignment. If a Podman container moves to a different address, restart the listener to resolve the name again. Use application TLS and verify the service identity for sensitive endpoints. The listener resolves locally without probing the service before an authorized stream request.

Distinct failure codes include `INVALID_ENDPOINT`, `TARGET_RESOLUTION_FAILED`, `TARGET_ADDRESS_DENIED`, `BIND_ADDRESS_REQUIRED`, `BIND_NOT_LOCAL`, `SOURCE_POLICY_REQUIRED`, and `ADDRESS_IN_USE`. Detailed addresses are shown only to the local job owner and redacted in logs; remote OPEN failures keep generic stream error codes.

## Podman container DNS

On the service side, with the mxcat daemon on a DNS-enabled container network:

```bash
mxcat listen alpaka --target alpakaContainer:12345
```

On the other Linux machine:

```bash
mxcat connect alpaka --bind 127.0.0.1:8080
```

The listener daemon resolves `alpakaContainer` in its own network namespace. The connecting machine needs neither Podman nor a DNS entry for the container. A service reached from a separate container must accept connections on its container-facing address.

Podman registers names and aliases on DNS-enabled networks, but a host process does not automatically share that resolver. Either:

1. Put the listener daemon in a container on the same DNS-enabled network, or
2. Publish the application port to host loopback when creating the application container, for example `--publish 127.0.0.1:18080:12345`, then run `mxcat listen alpaka --target 127.0.0.1:18080` on that host.

An unrelated container's loopback will not reach the published socket. A service reached from a separate container must accept connections on its container-facing address. mxcat needs no Podman socket access and no elevated privileges.

## Home Assistant and home LAN example

Suppose an always-on machine can reach a separate web application on `192.168.10.42:8080`, or Home Assistant itself on `192.168.10.20:8123`. Run the listener on that machine or another authorized host with the same reachability. Substitute actual addresses.

```bash
# At home, on a machine that can reach the LAN application
mxcat listen home-ui --target 192.168.10.42:8080

# On a remote laptop
mxcat connect home-ui --bind 127.0.0.1:18080
```

Open `http://127.0.0.1:18080` on the laptop if the destination speaks HTTP. The application sees the listener-side network source address, possibly translated by its container network. Keep the application's authentication enabled.

To forward Home Assistant itself, use its reachable address and actual port:

```bash
mxcat listen ha --target 192.168.10.20:8123
```

A Home Assistant OS deployment needs an appropriate app or container packaging arrangement. The Linux binary does not by itself provide a Home Assistant app, add-on, or supervisor integration. A second trusted computer can run its own `connect`; add `--multi` on the listener for simultaneous independent clients, because exclusive mode admits only one client session.

```text
Laptop browser -> mxcat connect 127.0.0.1:18080
               <-> encrypted WebRTC <-> mxcat listen on home host
                                              -> LAN TCP to 192.168.10.42:8080
```

## Sharing a client socket on a LAN

A different scenario is a workstation running `connect` on behalf of a second device that has no mxcat installation. Prefer independent verified clients where feasible. To share, name the exact workstation address and allowed source:

```bash
# Remote workstation owns 192.168.50.10
mxcat connect home-ui --bind 192.168.50.10:18080 --allow-from 192.168.50.21/32

# Equivalent when the workstation has exactly one eligible IPv4 address on enp3s0
mxcat connect home-ui --interface enp3s0 -p 18080 --allow-from 192.168.50.21/32
```

The second device at `192.168.50.21` connects to `192.168.50.10:18080`. This intentionally creates a LAN-accessible TCP socket. Requirements and consequences:

- At least one explicit `--allow-from CIDR` is required for a non-loopback bind. Repeat the option to allow several source networks.
- Entries must match the bind address family and private ranges; catch-all prefixes are rejected. `--allow-from` is rejected for loopback binds.
- The source restriction applies to the actual accepted TCP peer before a stream is created. Denied sockets are dropped without any target connection. Host firewall rules still apply independently.
- Identity is never inferred from a source IP or forwarded HTTP headers. Other devices using the shared socket share the workstation's authorized mxcat session; they do not individually authenticate through Matrix or an optional TOTP prompt.
- mxcat shows the effective bind and a LAN-sharing warning locally before accepting clients. Exclusive mode limits mxcat sessions and cannot distinguish people behind a shared connector.
- Keep application login enabled and use application TLS on untrusted LANs or for sensitive services. Explicit source filtering and host firewall rules are essential.

Public bind addresses, wildcard binds, and public destination targets are rejected in v1.

## Direct and relayed paths

Each endpoint controls its own network policy. The default gathers host candidates and public STUN server-reflexive candidates and prefers a working direct path. No public TURN account is assumed.

- **Direct path:** ICE finds a candidate pair that connects the two peers, for example on a LAN or through working NAT mappings. STUN discovers the public address and port observed by the STUN service.
- **Relayed path:** when `--turn matrix` is selected and the homeserver provides authorized relays, TURN relays encrypted WebRTC packets. DTLS protects payloads between mxcat processes; a TURN provider sees relayed volume and endpoint metadata, not the encrypted payload.
- **No path:** if UDP or NAT rules block a direct path and no usable authorized relay exists, mxcat reports `NO_ICE_PATH`. STUN alone cannot solve every network restriction.
- **Path reporting:** the RTC adapter queries selected candidate-pair statistics and status reports `direct`, `relay`, or `unknown`. In relay-only mode an unverified selected path also fails closed with `NO_ICE_PATH`, and a verified selected path that is not relayed fails closed with `RelayPropertyLost`, which maps to `NO_ICE_PATH`.

A working call in Element does not establish that the Matrix TURN endpoint is available to mxcat; modern Matrix calling systems can use other infrastructure. mxcat retrieves Matrix TURN with authenticated `GET /_matrix/client/v3/voip/turnServer` through the SDK, accepts case-insensitive TURN scheme and transport query values and canonicalizes them to lowercase before the case-sensitive pinned stack parser, explicitly rejects `turns:` because the pinned WebRTC backend has no TLS TURN relayer, validates IP-family compatibility (IPv4-mapped IPv6 literals normalize before family checks), and keeps URI list, username, password, and TTL in memory. The runtime schedules refresh before credential expiry using the injected clock with a refresh margin of `min(TTL/4, 30s)`: expired credentials are rejected before allocation; a successful refresh replaces the ICE server configuration and triggers a restart gathering so the active driver consumes the refreshed configuration without changing the independently configured local STUN policy. A same-URL credential rotation updates future allocations while the pinned stack retains an existing RFC 8656 allocation; an empty replacement that cannot be cleared by the pinned stack fails closed. Signaling v1 completes one ICE batch, so a server-list replacement cannot publish new candidates to the peer and relies on path failure handling rather than renegotiation. A transient credential-fetch failure while the current lease is still valid keeps that lease and schedules a bounded retry. After expiry or failure, ordinary `--turn matrix` mode logs a warning, invalidates the relay credentials, retries after 30 seconds, and continues with configured direct candidates for any non-fatal credential-fetch, expiry, resolution, or validation failure (for example, an unsupported `turns:` URI); refreshed-configuration `set_configuration`/`restart_ice` errors map to negotiation failures, which ordinary mode warns and continues past, while an empty refreshed server list that the pinned stack cannot clear or a refreshed configuration the stack reads back without applying fails closed with `NEGOTIATION_FAILED` and tears the session down. An empty refreshed list with no active ICE servers is accepted. In `--relay-only` mode any refresh failure, expiry, or refreshed-configuration application error closes the peer and ends the session closed with `NEGOTIATION_FAILED` and no direct fallback, while allocation-time relay-only failures and initial relay-only TURN policy failures report `NO_ICE_PATH`, including expired or unavailable credentials and a failed homeserver TURN fetch, as do pre-connection ICE or relay-required failures. Focused tests cover pre-expiry refresh, failed refresh in matrix mode, expired-lease rejection, relay-only closure, real-stack driver refresh, same-URL credential rotation with Allocate `MESSAGE-INTEGRITY` verification against the rotated password, uppercase scheme/transport URI canonicalization on the real stack, and empty-replacement fail-closed behavior, parser alignment, and allocation-time/pre-connection `NO_ICE_PATH` mapping.

During live two-host testing, `--turn matrix` on both peers selected `path=relay` through homeserver-provided TURN while direct UDP between container public endpoints was blocked; DTLS fingerprints were verified, `HELLO`/`READY` were accepted, and 0B through 64 MiB and concurrent transfers matched hashes. SSH and `scp -O` over the tunnel also matched. STUN-only direct negotiation gathered host and server-reflexive candidates but timed out, and an independent UDP/STUN probe received 0 packets both ways with ICMP port unreachable, confirming that Docker/NAT isolation required TURN in that environment. Live TURN credential expiry/refresh, live `--relay-only`, controlled TURN/STUN lab fixtures, and provider expiry behavior remain untested. A TURN relay sees metadata and volume, not the DTLS-encrypted payload.

## Local signaling transport and RTC policy

Matrix-free local signaling is separate from the default Matrix backend. `mxcat-local` implements the feature-gated direct transport with validated `ca.pem`/`cert.pem`/`key.pem`/`peer-name` identity directories, mutual TLS with ALPN `mxcat-signal/1`, bounded length-prefixed JSON frames, direct listener/client retry and session handling, and an optional Linux `mdns` adapter for `_mxcat._tcp.local.` with random instance/host labels, TXT `v=1`, interface-scoped discovery, fresh authenticated probes, and read-only Avahi detection. Local modes ignore inherited Matrix STUN defaults, require TURN off, reject explicit STUN, Matrix TURN, and `--relay-only` with `LOCAL_POLICY_UNSUPPORTED`, and make no public DNS lookup for infrastructure. Direct or mDNS signaling across machines opens a temporary LAN signaling socket and mDNS exposes mxcat presence through local-link multicast on UDP 5353; service names are not advertised. When interface scope or Avahi socket sharing cannot be guaranteed, use explicit direct mode with `--peer IP:PORT`. See [Local signaling](local-signaling.md).

`mxcat-rtc` exposes a strict local signaling RTC policy for isolated direct and mDNS test modes. It is separate from the Matrix network policy and leaves default STUN/TURN, relay-only, TURN refresh, address-family, and existing candidate behavior unchanged. The policy records the selected interface IP and optional interface name, allowed local and remote private CIDRs, the single address family derived from the selected interface, host-only no-STUN/no-TURN/no-relay-only mode, and an explicit test-only loopback mode. Production construction rejects loopback interfaces and loopback CIDRs; `LocalRtcPolicy::loopback_for_tests` is the only constructor that permits loopback, and the adapter rejects the loopback test flag on a production local policy.

Adapter enforcement:

- Binds one concrete selected-interface UDP address with `with_udp_addrs` instead of a wildcard. An explicit bind override is accepted only when it is the single selected interface address. Non-strict requests, wildcard, multiple or mismatched bind overrides, and family filters that differ from the selected interface family fail before session creation with `LOCAL_POLICY_UNSUPPORTED`.
- Disables the WebRTC stack mDNS mode (`Disabled`) and restricts stack network types to UDP in the selected family, so local gathering and remote network-type filtering stay in that family.
- Filters local candidate events to UDP host candidates whose literal address equals the selected interface address. A disallowed local candidate or zero allowed local candidates at gathering completion tears the session down.
- Filters remote SDP candidate lines and remote candidate messages to host candidates in an allowed private remote CIDR of the selected family. Server-reflexive, peer-reflexive, relay, unknown types, the other family, mDNS names, malformed candidate lines, and disallowed addresses are rejected. Local SDP candidate lines remain stripped.
- At `Connected`, before the remote DTLS fingerprint can become verified, before `wait_connected` returns, and before streams are admitted or created, validates the actual selected candidate pair: both candidates must be host/UDP, the local address must equal the selected interface address, and the remote address must be in an allowed remote subnet. A periodic monitor rechecks the selected pair after validation. PRFLX or unexpected pairs and interface or subnet violations record `LOCAL_POLICY_VIOLATION`, tear down the session with failed state, and block READY and stream admission. `admit_streams` and stream creation recheck the selected path as well.
- Exposes selected-pair evidence in `PathStats` and `SelectedPairSnapshot`: selected pair ID, local and remote candidate types, addresses, ports and protocols, and the configured local interface name and address when the selected local address matches the selected interface address. The interface name is advisory metadata carried from policy for diagnostics; binding and selected-pair validation use the selected interface IP and the bound UDP socket, not an OS interface-name lookup.

Preventive and detective limits: adapter-side binding, mDNS disablement, network-type restriction, SDP/candidate filtering, and local-candidate filtering are preventive controls. The pinned WebRTC stack has no interface or IP candidate filter hook and accepts authenticated inbound STUN that can internally create peer-reflexive candidates. The adapter cannot prevent that stack behavior, so PRFLX and unexpected selected pairs are rejected detectively at `Connected`, before READY or streams, or by tearing down an established session from the monitor. Interface binding alone does not guarantee physical locality or routing; definitive offline labs require network namespaces with no default route and verified destinations. Loopback cannot certify the real WebRTC path because RFC 8445 excludes loopback host candidates; same-host private-IP RTC testing is possible, while cross-host tests between non-routable validation hosts skip.

## Public STUN and privacy disclosure

The default STUN URI is `stun:stun.cloudflare.com:3478` over UDP. This is a third-party dependency with no availability guarantee. It learns a source address, port, and timing. Direct peers learn network candidates; Matrix sees routing metadata; a TURN provider sees relayed traffic volume and endpoints. Application data remains encrypted by DTLS, and application authentication should stay enabled.

The configured STUN/TURN policy is passed to the RTC adapter, which never appends hidden public defaults from the library when STUN is overridden or disabled. Before the first ICE gathering for a job whose effective policy has at least one STUN host or `--turn matrix`, the daemon returns the pre-gathering disclosure (`network_disclosure_required`) with the configured STUN hosts (scheme, host, port), TURN mode, relay-only and transport-family settings, and the metadata that will be observed or contacted: local interface IP/port candidates, STUN-observed public source IP/UDP port and timing, server-reflexive candidates, Matrix TURN relay IP/port candidates and relayed volume/endpoints, and Matrix routing metadata. On a locked store, external-policy disclosure is returned before unlock or Matrix session restore/sync, so refusal leaves the store locked and starts no unlock, backend session, job, TURN credential fetch, or network gathering. The CLI prints the disclosure on `/dev/tty` and prompts `Allow mxcat to contact these STUN/TURN services and gather ICE candidates? [y/N]` with echo off; only an explicit `y` or `yes` resends the job request with `network_consent = true`. Empty input, any other answer, an unavailable controlling terminal, or an IPC refusal returns `NETWORK_DISCLOSURE_DECLINED`/`NETWORK_DISCLOSURE_REQUIRED` (exit 2) and starts no job, TURN credential fetch, or STUN/TURN candidate gathering. `--json` keeps the prompt on the controlling terminal and stdout free of prompt text. Host-only `--no-stun --turn off` contacts no external STUN/TURN host and needs no confirmation. A server supplied by a peer never replaces local configuration; the actual Matrix TURN relay URI(s) are fetched from the homeserver only after consent. After gathering, `mxcat status` returns observed local candidate type/address/port/protocol only to the IPC connection that owns the job; other same-UID daemon connections receive candidate type only, and logs do not include persistent addresses. When STUN is overridden or disabled, the default public hostname is not resolved or contacted. Each endpoint configures its own network policy; configure both endpoints if external STUN must never be contacted. Live interactive confirmation and a controlled STUN/TURN lab remain untested.

## STUN override and TURN modes

```bash
# Default public STUN
mxcat listen foo -p 4096

# Alternative on each end, replacing the default completely
mxcat listen foo -p 4096 --stun stun:stun.example.org:3478
mxcat connect foo -p 8080 --stun stun:stun.example.org:3478

# Internal STUN override
mxcat listen foo -p 4096 --stun stun:internal.example:3478

# Host candidates only for a LAN test
mxcat connect foo -p 8080 --no-stun --turn off

# Authenticated homeserver relays; use on both peers when direct UDP is blocked
mxcat listen foo -p 4096 --turn matrix
mxcat connect foo -p 8080 --turn matrix
```

| Policy | Behavior |
|---|---|
| Default | Gather host and public STUN candidates; prefer a working direct path; no public TURN account assumed |
| `--stun URI` | Replace the list completely; repeat the option for multiple URIs; validate `stun:host:port` and bracketed IPv6 with ports; no embedded credentials |
| `--no-stun` | Disable standalone STUN gathering; conflicts with `--stun` |
| `--turn off` | Default; no TURN relay |
| `--turn matrix` | Add authenticated homeserver-provided relays; local STUN policy stays independent; transient fetch failure keeps a still-valid lease, ordinary non-fatal credential fetch/expiry/validation and configuration-apply errors warn and continue on configured direct candidates, while an empty list that cannot clear active ICE servers or a read-back-unapplied configuration fails closed with `NEGOTIATION_FAILED` (an empty list with no active ICE servers is accepted); use it on both endpoints when direct UDP is blocked |
| `--no-stun --turn matrix` | No standalone STUN service, but TURN allocations can still expose mapped addresses |
| `--relay-only` | Require a local TURN relay; requires effective `--turn matrix`; suppress standalone STUN and non-relay candidates; reject explicit `--stun`; fail closed on any loss of relayed property; never fall back to direct |

The CLI/config parser accepts `stun:` and `stuns:` URI syntax, but the current RTC network policy validates only `stun:` URIs and rejects other schemes before use; use `stun:` until the policy supports additional schemes. `--relay-only` and address-family restrictions must be configured on both peers when both must enforce them. Explicit `-4/--ipv4` or `-6/--ipv6` filters ICE transport family independently of the TCP target and bind family. Unsupported transport or family restrictions are rejected before use. There is no payload fallback through Matrix and no automatic probing of unrelated hosts.

## Configuration file example

The example configuration in [examples/config.toml](../examples/config.toml) uses the actual field names, including `[discovery]` and `[log]` tables:

```toml
[ice]
stun = ["stun:stun.cloudflare.com:3478"]
turn = "off"

[session]
heartbeat_seconds = 20
timeout_seconds = 120
handshake_seconds = 30
wait_seconds = 150

[discovery]
timeout_seconds = 3

[log]
level = "warn"
```

`_seconds` fields use integer seconds. An empty `stun` array disables STUN. Precedence is command line, then `MXCAT_` environment overrides, then the selected TOML profile, then built-in defaults. Named profiles under `[profiles.<name>]` do not inherit top-level default-profile tables. Apply settings per job, including jobs started through an already running daemon. Environment overrides include `MXCAT_CONFIG`, `MXCAT_PROFILE`, `MXCAT_STUN` (comma-separated replacement list), `MXCAT_TURN`, `MXCAT_HEARTBEAT`, `MXCAT_TIMEOUT`, `MXCAT_HANDSHAKE_TIMEOUT`, `MXCAT_WAIT`, `MXCAT_DISCOVERY_TIMEOUT`, `MXCAT_LOG_LEVEL`, `MXCAT_NO_COLOR`, and `MXCAT_DEVICE_NAME`. Malformed values are rejected; identity grants, secrets, device pins, and tokens are never accepted from the environment, and secret-like `MXCAT_*` names are rejected. See [CLI reference](cli.md#configuration-and-precedence) for the full resolution rules.

## Diagnostics and failure examples

```bash
mxcat status
mxcat doctor
mxcat doctor --network
mxcat -vv listen foo -p 4096 --log-file ~/.local/state/mxcat/diagnostics.log
```

- `status` reports the effective local bind, job state, peer IDs, direct or relayed path, stream counts, byte totals, and observed local ICE candidate summaries when candidates have been gathered. Only the IPC connection that owns the job receives candidate type, observed address, port, and protocol; other same-UID daemon connections receive candidate type only with address/port/protocol omitted. JSON status omits the optional `observed_candidates` field when empty.
- `doctor` checks offline configuration paths, store access, permissions, approvals, and policy state; a locked profile store is reported as a failed check until unlocked. `--network` attempts only an authenticated Matrix homeserver probe (`whoami`) through a live session; it does not probe STUN or TURN and fails if no live session is attached.
- `--log-file` appends redacted diagnostics to a user-owned private file, rejecting symlinks and unsafe permissions. Logs exclude tokens, device codes, passphrases, SDP, raw payloads, and persistent private addresses.

| Failure | Meaning | Recovery |
|---|---|---|
| `INVALID_ENDPOINT` | Malformed host, port, scheme, or endpoint syntax | Use canonical `HOST:PORT` or `IP:PORT`; check ports are decimal 1 to 65535 and match the required address family |
| `INVALID_ARGUMENT` | Wrong-role option or conflicting option combination (for example `--target` on `connect`, `--bind`/`--interface` on `listen`, `--target` or `--bind` with `-p`, or `--bind` with `--interface`) | Remove the role-inapplicable or conflicting option; check `mxcat <command> --help` |
| `TARGET_RESOLUTION_FAILED` | Listener-side DNS lookup failed | Fix the target name or network namespace; restart the listener |
| `TARGET_ADDRESS_DENIED` | Target or DNS answer is outside permitted loopback/private unicast ranges | Use an allowed private address; public or link-local targets are rejected |
| `BIND_ADDRESS_REQUIRED` | `--interface` matched zero or several eligible addresses | Pass an explicit `--bind IP:PORT` |
| `BIND_NOT_LOCAL` | Explicit bind address is not assigned to the daemon's namespace | Use a local address or choose the correct interface/host |
| `SOURCE_POLICY_REQUIRED` | Non-loopback bind lacks `--allow-from` | Add one or more private CIDRs, or switch back to loopback |
| `ADDRESS_IN_USE` | Requested local port is already bound | Choose another local port; mxcat never silently selects one |
| `NO_ICE_PATH` | No direct or allowed relayed candidate pair succeeded, relay-only selected path is not relayed or unverified, or pre-connection relay-only allocation failed because TURN credentials were expired/unavailable, the homeserver TURN fetch failed, or ICE failed before connected | Permit UDP or configured relay, use `--turn matrix` on both peers, or test on a LAN with `--no-stun --turn off` |
| `NEGOTIATION_FAILED` | ICE/DTLS negotiation failed or a TURN refresh failed closed (ordinary empty/unapplied refreshed configuration, or relay-only refresh failure/expiry) | Retry with compatible settings, verify peer trust, and configure an authorized relay on both peers |
| `NETWORK_DISCLOSURE_REQUIRED` / `NETWORK_DISCLOSURE_DECLINED` | External STUN/TURN gathering needs explicit confirmation on a controlling terminal and was not confirmed | Re-run with a controlling terminal and answer `y`, or use `--no-stun --turn off` for host candidates only; no job or network gathering starts on refusal |
| `BUSY` | Exclusive listener already owns a client session | Wait with `--wait`, use `--multi`, or stop the existing job |

If the target is down, the TCP stream fails with a generic stream error rather than exposing the listener-side address. The next stream after recovery can succeed in the same authorized session. Before authorization, no target socket opens.

## NAT and connectivity limits

- Carrier-grade NAT, symmetric NAT, firewall policies, or blocked UDP can prevent a direct path. STUN discovers mappings but does not create a relay. Without an authorized TURN relay, report failure clearly.
- Some networks block all UDP; TURN over supported transports must be configured and verified on that network. Do not assume TCP fallback through Matrix exists.
- ICE candidate and path behavior can differ between IPv4 and IPv6. Family filters apply only to ICE, not to the application TCP endpoints.
- TURN credentials can expire. The runtime schedules pre-expiry refresh, rejects expired leases, keeps a still-valid lease across transient fetch failures, and in ordinary matrix mode warns and continues with configured direct candidates for non-fatal credential-fetch, expiry, resolution, or validation failures and for `set_configuration`/`restart_ice` negotiation errors; an empty refreshed list that cannot clear active ICE servers or a configuration the stack reads back without applying closes the session with `NEGOTIATION_FAILED` (an empty list with no active ICE servers is accepted), and relay-only failure, expiry, or configuration-application errors also fail closed with `NEGOTIATION_FAILED`. Live provider expiry behavior and live relay-only remain untested.
- `--relay-only` fails closed if the selected path is verified as non-relayed and fails when no relay is available. A transient path downgrade must not silently switch to direct traffic.
- Real two-host WebRTC connectivity was verified over homeserver-provided TURN with `--turn matrix` on both peers when direct UDP between container public endpoints was blocked: DTLS verified, 0B through 64 MiB and concurrent 8 MiB transfers matched hashes, and SSH/`scp -O` worked through the tunnel. STUN-only direct negotiation failed (host and server-reflexive candidates gathered, handshake timeout), and an independent UDP/STUN probe received 0 packets both ways with ICMP port unreachable. Other TURN providers were not tested. Public STUN direct traversal across NAT, live interactive STUN/TURN disclosure confirmation, live TURN expiry/refresh, live relay-only, a controlled STUN/TURN lab, two-host/one-hour performance, and live systemd/OAuth paths remain pending or untested. Loopback WebRTC, mock/injected disclosure tests, and TCP/engine loopback tests are verified.
- Router and firewall configuration remains the network owner's responsibility. mxcat does not open ports, create NAT mappings, or edit firewall rules.

## Browser caveats

mxcat forwards TCP bytes unchanged. A browser connected to a local forwarded HTTP port sends the local `Host` and `Origin` headers. Absolute redirects, TLS certificate names, cookies, origin allowlists, and server-generated URLs may assume the original port or hostname. Prefer equal local and remote ports when the application allows it, and document supported application settings.

Do not disable browser protections or globally relax CORS to make an application work. Avoid exposing unauthenticated OpenCode or other tools even on loopback; other processes and apps on the device may be able to reach the local socket. Use application login and application TLS with a matching hostname and verified certificate for sensitive services. A private bind does not authenticate a browser, and WebRTC does not protect the browser-to-connector or listener-to-service leg if either crosses a LAN or container network.

See [Getting started](getting-started.md#troubleshooting) for the troubleshooting table and [Security](security.md) for the threat model and residual network risks.
