<!--
SPDX-FileCopyrightText: 2026 mxcat contributors
SPDX-License-Identifier: MPL-2.0
-->

# Local signaling without Matrix

mxcat keeps Matrix as the default signaling backend. The local signaling
feature adds explicit `direct` and `mdns` modes for building and testing the
forwarding engine on an isolated network before creating a Matrix account.
This page describes the implemented transport and RTC policy APIs, the
implemented feature-gated CLI and runtime integration, the disposable
certificate fixture, and the test matrix.

The specification for the feature is the companion `signaling.md` document
and `mxcat-design.md` 2.2. The matrix and runbook identifiers used here
(A1, A2, L01-L24, B1-B7, C1-C6) follow that specification.

## Current implementation status

| Area | State | Details |
|---|---|---|
| Core specifications and principals | Implemented | `mxcat-core::signaling` has typed `SignalingSpec`, `DirectSpec`, `MdnsSpec`, endpoint validation, retry/timeout constants, and local ICE-policy resolution. `mxcat-core::local` has validated identity directories, certificate fingerprints, channel proofs, `local-mtls-v1`, verified certificate principals, a local authorizer, and trusted local offers. |
| Local wire protocol | Implemented | `mxcat-protocol::local` defines `LocalMessage`, `LocalAuthorizationMethod`, ALPN `mxcat-signal/1`, four-byte big-endian length-prefixed frames, and bounded incremental signal-frame decoding. |
| Direct mTLS transport | Implemented | `mxcat-local` implements identity directory validation, rustls mutual TLS with client/server EKU and SAN checks, bounded frames, `DirectListener`, `DirectClient`, five-second TLS deadline, bounded retry backoff, sessions, revocation by fingerprint, and cleanup. |
| mDNS adapter | Implemented behind `mdns` | Linux `mxcat-local::mdns` advertises `_mxcat._tcp.local.` with random instance/host labels, TXT `v=1`, actual SRV port, interface scoping, interface-subnet candidate filtering, untrusted candidate collection, fresh mTLS probes with independent handshake deadlines, ambiguity handling, and read-only Avahi/scope diagnostics. |
| Strict local RTC policy | Implemented | `mxcat-rtc` has host-only, no-STUN/no-TURN/no-relay-only policy, selected-interface UDP binding, local/remote candidate filtering, selected-pair validation, PRFLX detection, and selected-pair evidence. |
| CLI flags and runtime engine wiring | Implemented behind `local-signaling` | `mxcat-cli` exposes `--signaling`, local endpoint/identity/timeout flags, the `local-signaling` Cargo feature (off by default), local IPC requests, owner-only and observer status/output fields, completions, and man-page entries. `mxcat-runtime` implements local jobs, discovery, configured timings, bounded discovery-only admission, READY redaction, and mandatory `signaling.local.v1`. The default feature-off binary and daemon reject local commands before daemon state. |
| Test infrastructure | Implemented | `tests/local-signaling/` contains the disposable OpenSSL fixture, mTLS/ALPN self-check, A1 preflight, feature-off rejection harness, mDNS preflight, and structured PASS/FAIL/SKIP runner. |

The fixture self-check, A1 preflight, feature-off rejection, and direct
loopback discovery cases are exercised with disposable fixtures and isolated
profiles. The CLI direct loopback harness uses explicit nonzero signaling
ports; production validation rejects client test-harness fields, port zero,
and loopback ICE interfaces, while in-process runtime tests use the hidden
daemon test harness. The namespace and Podman runbooks remain isolated,
gated operator jobs with explicit SKIP rules; mDNS runtime discovery requires
an eligible multicast-capable private IPv4 interface and is skipped when
unavailable.

## Matrix remains the default

- `--signaling matrix` is the default for `listen`, `connect`, and `discover`.
  Existing Matrix login, verification, approval, filtered sync, default STUN,
  and optional Matrix TURN behavior stay unchanged.
- The Matrix device onboarding rules in [Authentication](authentication.md)
  and [Getting started](getting-started.md) apply only to Matrix signaling.
  Matrix login creates an unverified device, own-profile `verified=true` is a
  local self-view, Element verification and outgoing `mxcat verify --device`
  SAS apply before `mxcat trust` or delegated approval, and live matrix.org
  `request-access`/approver delivery was recorded (see
  [Authentication](authentication.md) and [Testing](testing.md)). Local
  `direct` and `mdns` modes use disposable `local-mtls-v1` identities instead:
  they have no Matrix login, device ID, Matrix verification, Element Device
  overview step, `mxcat devices` verification state, or delegated
  request-access flow.
- Local modes are explicit. mxcat never switches from Matrix to direct or
  mDNS because login, discovery, or verification failed, and never selects
  local signaling implicitly.
- `--signaling memory` has no public CLI mode. Memory transports remain
  test-only implementations in test code.
- A build without the local-signaling feature must reject local commands
  clearly before creating a signaling socket, daemon state, credentials, or
  approval files. The default build still prefers no Matrix credentials for
  local tests.
- Local modes do not authenticate a Matrix user and do not create Matrix
  device identifiers. A local grant uses `local-mtls-v1`, separate from
  Matrix `device-v1`. Stronger or future policy such as required TOTP is
  rejected rather than weakened: runtime local validation rejects a
  `totp-v1` request with `AUTH_UNSUPPORTED`/`LOCAL_POLICY_UNSUPPORTED`. The
  optional TOTP core/protocol contract, `mxcat-totp` crypto crate, and
  feature-gated runtime/CLI TOTP commands plus `--2fa` flags exist, and
  local modes never fall back to TOTP; `--2fa`/`--2fa-stdin` with local
  signaling fail before daemon IPC. See [2FA authentication](2fa.md).

## Feature gating and builds

`mxcat-local` is a workspace crate whose default feature set is empty. Its
optional `mdns` feature is Linux-only and enables `mdns-sd = 0.23.1`; the
crate carries rustls, tokio-rustls, rustls-pki-types, x509-parser, sha2, and
nix for identity and direct transport support. No Go component is required.

The Linux test build uses a `local-signaling` Cargo feature on `mxcat-cli`
that enables `mxcat-runtime/local-signaling`. The feature is off by default:

```bash
cargo test --workspace --locked --offline
cargo test -p mxcat-cli --features local-signaling --locked --offline
cargo test -p mxcat-runtime --features local-signaling,webrtc-backend --locked --offline
cargo build -p mxcat-cli --features local-signaling --locked --offline --bin mxcat
```

Cargo's `--offline` controls dependency access; it does not sandbox network
calls made by test binaries. Local-mode tests must not use Matrix
credentials, STUN or TURN services, or public DNS infrastructure. The
isolated namespace and Podman labs enforce their network boundary separately.

CI preserves the existing `stable`, `minimum-rust`, `all-features`,
`protocol`, `fuzz`, `docs`, `secret-scan`, `android-arm64`, `linux-arm64`,
`reuse`, and `deny` jobs. Added local-signaling jobs are:

| Job | Behavior |
|---|---|
| `local-signaling-off` | Builds the default feature-off binary, runs fixture/A1/feature-off rejection checks, and tests `mxcat-core`, `mxcat-protocol`, `mxcat-local`, and `mxcat-rtc` with `--locked --offline`. |
| `local-signaling-on` | Detects the `local-signaling` CLI feature. When present, builds the feature-on binary, runs the feature-on `mxcat-cli` tests and runtime local-signaling integration tests, and runs the direct loopback matrix with `--require-cli`. When absent, records an explicit SKIP notice and summary instead of claiming feature-on coverage. |
| `local-signaling-mdns` | Tests `mxcat-local --features mdns`; when CLI mDNS flags are present, runs the socket-gated mDNS smoke. Missing multicast socket, interface, or unverified Avahi scope records SKIP with the preflight reason. |
| `local-signaling-netns` | Isolated Runbook B job. Disabled by default on shared runners; gated by repository variable `MXCAT_RUN_LOCAL_SIGNALING_NETNS=1` on an approved disposable Linux VM/runner with sudo, iproute2, util-linux, curl, Python 3, OpenSSL, and a feature-on binary. Missing prerequisites record explicit SKIP. |
| `local-signaling-podman` | Isolated Runbook C job. Disabled by default; gated by `MXCAT_RUN_LOCAL_SIGNALING_PODMAN=1` with rootless Podman and preloaded pinned image digests. Missing Podman, rootless DNS networking, or image digests record explicit SKIP. |

No new job requests Matrix credentials or contacts STUN, TURN, or public DNS.

## Command-line contract

The following options are implemented by the feature-gated CLI and runtime.
Invalid combinations are rejected before socket creation or daemon state.
A build without the `local-signaling` Cargo feature parses local flags, then
rejects local commands with `LOCAL_SIGNALING_UNSUPPORTED` (exit 10) before
configuration resolution, daemon socket creation, store access, or Matrix
credentials. A feature-on CLI probes the daemon with `ping`, verifies the
mandatory `signaling.local.v1` capability before issuing any local request,
and reconnects once if the daemon closed the connection after a protocol or
feature rejection. The daemon closes the connection after `UNSUPPORTED_FEATURE`.

| Option | Applies to | Meaning |
|---|---|---|
| `--signaling matrix` | `listen`, `connect`, `discover` | Default Matrix backend with existing approval, STUN, and optional TURN rules. |
| `--signaling direct` | `listen`, `connect`, `discover` | Explicit signaling endpoint. Never browses multicast. |
| `--signaling mdns` | `listen`, `connect`, `discover` | Interface-scoped DNS-SD discovery followed by authenticated direct signaling. |
| `--signal-bind IP:PORT` | Direct listener | Required numeric loopback or permitted private address with a nonzero port. The public CLI rejects port `0` with `INVALID_SPEC`; the ephemeral-port test harness is daemon-internal and not exposed over IPC or CLI. |
| `--peer IP:PORT` | Direct connector or discover | Required numeric unicast endpoint with a nonzero port. It is a signaling endpoint, never an application destination. |
| `--signal-interface IFNAME` | mDNS listener, connector, discover | Required local multicast-capable interface. V1 selects one eligible private IPv4 address and refuses ambiguity. |
| `--signal-port PORT` | mDNS listener | Default `0`. mxcat binds the signaling socket first and advertises the actual bound port. |
| `--ice-interface IFNAME` | Both local modes | Restrict ICE gathering and selected path to one eligible private interface. Required for direct end-to-end sessions; defaults to `--signal-interface` in mDNS mode. |
| `--identity-dir DIR` | Both local modes | Required private directory with `ca.pem`, `cert.pem`, `key.pem`, and `peer-name`. |
| `--startup-timeout DURATION` | Local `connect`, `discover` | Discovery/startup deadline, default `15s`, independent of busy wait and WebRTC handshake. |
| `--interface IFNAME`, `--bind IP:PORT`, `--allow-from CIDR` | Connector | Existing downstream TCP options; they never change signaling or ICE. |
| `--target HOST:PORT` | Listener | Existing locally configured target; the peer cannot choose it. |

Keep `-p/--port`, `-T/--target`, `-b/--bind`, `-i/--interface`, named or
positional service, `--multi`, `--wait`, `--no-wait`, `--heartbeat`,
`--timeout`, `--json`, and profile isolation unchanged.

Local modes ignore inherited Matrix STUN defaults and default to
`--no-stun --turn off`. Explicit `--stun URI`, `--turn matrix`, and
`--relay-only` are rejected with `LOCAL_POLICY_UNSUPPORTED`. Local modes do no
Matrix login, SDK initialization, sync, account lookup, TURN lookup, or
Matrix key-store access. Use a separate disposable profile and IPC path per
peer. A local job must never expose an existing Matrix listener or silently
reuse Matrix approval state.

A full local session requires an ICE interface. A discovery-only direct
listener without `--ice-interface` may answer discovery, but reservation must
fail with `ICE_INTERFACE_REQUIRED`. A direct connect attempt without a full
session policy also fails with that code.

## Identity directory, mutual TLS, and peer names

Each peer loads exactly these files from its own identity directory:

| File | Contract |
|---|---|
| `ca.pem` | Disposable fixture CA certificate, the only trust root used for local signaling. |
| `cert.pem` | Leaf role certificate with `serverAuth` for a listener or `clientAuth` for a connector, plus a matching DNS SAN. |
| `key.pem` | Private key with mode `0600`, matching the leaf certificate. |
| `peer-name` | Expected peer DNS SAN list, one name per line. The connector has exactly one listener name; a listener may list explicitly allowed connector SANs. |

Identity directory validation in `mxcat-local::identity` requires an owner-only
`0700` directory owned by the effective user, regular files (no symlinks or
special files), a `0600` private key, non-group/world-writable non-key files,
and at most 64 KiB per file. Peer names are lowercase DNS names with no IP
addresses, wildcards, or malformed labels; the maximum is 32 names. A CA
certificate is rejected as a leaf. Certificates must be currently valid, have
the required EKU, and present a DNS SAN matching the configured peer name.
Private key material is zeroed on drop and excluded from `Debug` and errors.

TLS uses standard rustls verification with the fixture CA only:

- The stream negotiates ALPN `mxcat-signal/1`; a missing or different ALPN is
  rejected before any envelope is exchanged.
- The client verifies the listener certificate and uses its configured
  listener name for SNI and hostname verification even when dialing a numeric
  address.
- The listener verifies the client chain and explicitly checks the connector
  SAN against its `peer-name` list. The verified certificate public-key
  fingerprint (SHA-256 of the SPKI DER) is bound to grants and sessions.
- Every connection has a five-second TLS/mTLS signaling handshake deadline
  independent of the endpoint-appearance startup budget. `--startup-timeout`
  bounds discovery/endpoint appearance; once an endpoint appears, its
  authenticated signaling handshake has its own bounded deadline.
- Service names, source IP addresses, multicast replies, and timestamps are
  never proof of identity. Authentication completes before a service name is
  sent in mDNS mode and before any service offer is returned.

### Direct wire framing

Direct signaling uses one mutually authenticated TLS stream per connector
attempt with ALPN `mxcat-signal/1`. Each frame is a four-byte big-endian
length followed by UTF-8 JSON. The frame ceiling is 32 KiB and is checked
before body allocation; the logical envelope ceiling remains 16 KiB. The
envelope mirrors discovery, offer, reserve, busy/reject, grant, SDP
offer/answer (inline or fragmented), ICE candidates/done, cancel, and close
semantics without Matrix recipient fields. Unknown fields, including a Matrix
`to` field, are rejected. SDP limits (64 KiB total, up to eight 12 KiB
fragments), candidate limits (64 per peer per generation), and envelope
identifiers stay bounded by `mxcat-protocol`. Fresh request, instance,
attempt, and session IDs are generated per attempt; duplicate IDs,
mismatched session bindings, stale instances, and wrong-role envelopes are
rejected. After READY the signaling stream stays open for revocation and
session termination.

## Disposable OpenSSL fixture

Never commit fixture keys or certificates. Generate the lab at runtime in a
temporary directory outside the repository:

```bash
tests/local-signaling/generate-fixture.sh --out /tmp/mxcat-local-lab
export LAB=/tmp/mxcat-local-lab
```

The script uses OpenSSL 3 and creates:

- `listener/` with SAN `listener.mxcat.test` and `serverAuth`, with
  `peer-name` listing `connector.mxcat.test` (and additional connectors when
  `--clients N` is used);
- `connector/` (and optional `connector2/`, ...) with SAN
  `connector.mxcat.test` (or `connectorN.mxcat.test`) and `clientAuth`, with
  `peer-name` set to `listener.mxcat.test`;
- `negative/wrong-ca/connector/` signed by a separate disposable CA;
- `negative/wrong-role/server-as-client/connector/` and
  `negative/wrong-role/client-as-server/listener/` with swapped EKU;
- `negative/wrong-san/connector/` signed by the fixture CA with SAN
  `rogue.mxcat.test`;
- `negative/expired/connector/` signed by the fixture CA with past validity;
- `negative/missing-cert/connector/` with `ca.pem`, `key.pem`, and
  `peer-name` but no `cert.pem`.

Positive certificates are valid for one day. Directories are `0700` and
private keys are `0600`. The CA private key, serial files, requests, and
extension files are removed after issuance. The script verifies the positive
server and client certificates before deleting the CA key and refuses output
paths inside the repository or non-empty targets. A marker file
`.mxcat-disposable-fixture` allows safe cleanup:

```bash
tests/local-signaling/fixture-selftest.py --out /tmp/mxcat-fixture.json
tests/local-signaling/cleanup-fixture.sh "$LAB"
```

`fixture-selftest.py` checks layout, modes, one-day validity, SAN/EKU,
peer-name contents, CA key absence, negative identities with OpenSSL, an
independent Python loopback mTLS handshake negotiating `mxcat-signal/1` and
exchanging one length-prefixed frame, and cleanup behavior. This validates
fixture behavior only; it does not test the mxcat binary or certify WebRTC.

### Certificate lifecycle and key warnings

- Use a fresh disposable CA and peer identities for each test generation.
  Never install the fixture CA in the system trust store or reuse it for
  real services.
- Transfer only each host's own identity directory over an existing trusted
  channel for multi-host labs.
- Protect `key.pem` as `0600` and its directory as `0700`; `mxcat-local`
  rejects unsafe modes, symlinks, foreign owners, and missing files.
- One-day validity requires reasonable wall clocks on both peers. Expired
  identities fail closed; create a new fixture rather than disabling time
  checks.
- Do not place keys in command arguments, advertisements, logs, generic IPC,
  CI artifacts, or commits. The runner reports sanitized JSON only.
- Use `cleanup-fixture.sh` after log review. Secure disposal removes the
  disposable fixture directory and its marker.

## Direct and mDNS modes

### Direct signaling

`mxcat-local::DirectListener` validates the bind endpoint, loads and checks
invalid identity material immediately, binds one concrete signaling address,
and starts accepting with a fresh listener generation. The direct transport
defaults include 16 pending handshakes, 16 established sessions, a 30-second
grant handshake limit, 20-second heartbeat, 120-second lease timeout, and
5-second busy retry. It rejects wildcard, broadcast, multicast, public, and
zero-port endpoints; port zero on a direct listener bind is accepted only by
the daemon-internal test-harness policy, never by production validation or
the public CLI. Discovery returns one trusted
offer without reserving capacity or connecting to the target. Connect
authenticates, discovers the exact service, reserves, receives a grant bound
to the authenticated fingerprint, and returns a session channel. Transient
transport failures retry with bounded backoff from 100 ms to 1 s; invalid
configured identity fails immediately. Revocation by fingerprint cancels
matching sessions and rejects later handshakes.

### mDNS discovery

The Linux `mdns` adapter advertises `_mxcat._tcp.local.` with a unique random
instance label, a unique `.local.` host name, the actual signaling port, and
a minimal TXT record containing only `v=1`. Service names are not published
in announcements by default. Browsing is scoped to one selected interface by
disabling all interfaces in the mDNS daemon and enabling only the chosen
name. The selected interface must be up, multicast-capable, and carry exactly
one private or link-local IPv4 address; loopback is not eligible. Production
full-session RTC policy rejects link-local interface and candidate addresses
(`mxcat-rtc::network`), so a link-local interface can be used only for
discovery; full sessions require an RFC 1918 private ICE interface.

The adapter derives the selected interface network and prefix from the
interface IPv4 netmask (nix `getifaddrs`), never a hardcoded `/24`. When
`lab_subnet` is configured, it must contain the selected interface address
and is used for filtering; when `lab_subnet` is omitted, the interface
network/prefix itself is the default filter. Resolved candidates outside the
effective subnet are discarded before any TCP/TLS probe or service-name
exchange. The same derived prefix (or the configured lab subnet) supplies the
default local and remote RTC candidate subnets, so wider `/16` peers and
narrower `/30` prefixes follow the actual interface prefix; explicit
local/remote subnets remain validated against the interface and RTC policy.

Resolved announcements are untrusted. The adapter requires TXT `v=1`, a
nonzero SRV port, the service type suffix, a `.local.` host, and a permitted
private non-loopback IPv4 address. It skips local instance/host records,
deduplicates endpoints, caps candidates at 32, and limits concurrent probes
to four in the local adapter (core constants cap discovery candidates at 32,
probes at 8, and trusted offers at 64). Every candidate is authenticated over
fresh mutual TLS before the exact service name is queried. Discovery and
endpoint appearance use the full `--startup-timeout` window; probes started
for candidates announced within that window use an independent five-second
handshake deadline, and the subsequent authenticated connection/handshake is
also independent of the discovery deadline. A connector started first can
therefore reach a listener that appears after half of the startup window.
Untrusted or malformed advertisements are ignored; two distinct trusted
listeners produce `AMBIGUOUS` and select no peer. A cached reply still requires
fresh TLS and a current listener generation.

Coexistence with Avahi is explicit and read-only. The adapter detects
`/run/avahi-daemon/pid` and reports `avahi_detected` in status diagnostics
without stopping or reconfiguring Avahi. It checks IPv4/IPv6 socket bind
state and bind errors, interface enablement, and IPv4 multicast join state
and join error; `ScopeUnavailable` errors include this detail (including
Avahi detection and bind/join errors) and suggest explicit direct mode with
`--peer IP:PORT`. Avahi coexistence itself is not actively established or
verified by the adapter; the mDNS smoke preflight treats a detected Avahi pid
file as unverified scope and skips with that reason. The adapter never
disables a system resolver or existing service. On a LAN, an observer can
still see that mxcat is present even though service names stay out of
announcements.

## ICE policy and network exposure

Local signaling uses host candidates only with STUN disabled and TURN off.
`mxcat-rtc` implements a strict local policy separate from the Matrix network
policy:

- The adapter binds one concrete selected-interface UDP address, disables
  WebRTC stack mDNS, restricts stack network types to UDP in the selected
  family, and filters local candidates to UDP host candidates at the selected
  interface address.
- Remote SDP candidate lines and candidate messages accept only host
  candidates in allowed private CIDRs of the selected family. Server-reflexive,
  peer-reflexive, relay, wrong-family, mDNS, malformed, and disallowed
  addresses are rejected.
- At `Connected`, before remote DTLS fingerprint verification, before READY,
  and before stream admission, the adapter validates the actual selected pair
  and interface. A periodic monitor rechecks the pair. Violations tear down
  the session with `LOCAL_POLICY_VIOLATION`.
- Policy requests that cannot be enforced preventively, including non-strict
  requests, wildcard/multiple/mismatched bind overrides, and inconsistent
  family filters, fail before session creation with
  `LOCAL_POLICY_UNSUPPORTED`.
- Production local policies reject loopback interfaces and loopback CIDRs.
  Loopback RTC is available only through the daemon-internal
  `DaemonConfig::with_local_test_harness` test policy used by in-process
  runtime tests and the explicit RTC test-only constructor; production IPC
  requests cannot enable it. Because RFC 8445 section 5.1.1.1 excludes loopback from host
  ICE candidates, loopback cannot certify the real WebRTC path. Loopback can
  test TCP behavior, authentication, framing, and the signaling state machine;
  a same-host permitted private interface can test a real host ICE pair.
- The pinned WebRTC stack accepts authenticated inbound STUN that can create
  peer-reflexive candidates internally and has no interface/IP filter hook.
  Preventive binding and filtering cannot stop that stack behavior; PRFLX and
  unexpected selected pairs are rejected detectively at `Connected` or by the
  selected-pair monitor. Interface selection alone does not guarantee
  physical locality or routing. Definitive offline tests use namespaces with
  no default route and verified destinations.

Network exposure consequences:

- Loopback direct signaling stays on loopback and opens no LAN socket. A
  cross-machine direct or mDNS test necessarily opens a temporary LAN TCP
  signaling socket on the selected private address.
- mDNS adds local-link multicast traffic on UDP 5353 and announces mxcat
  presence. It carries no application frames, SDP, or credential material.
- Local modes never open a public endpoint, enable UPnP, edit firewall rules,
  add a universal trust flag, or fall back to a raw TCP bridge when ICE fails.
- The existing application bind and source-filter rules still apply. The
  parent guide rejects source lists on loopback; private LAB tests use
  permitted private addresses.
- mxcat does not bridge discovery between networks. Keep real accounts and
  work networks outside these labs.

## Profiles, IPC isolation, and status fields

Local modes use disposable profiles and separate per-peer runtime/state/config
paths. They perform no Matrix login, SDK sync, account lookup, TURN lookup,
or Matrix key-store access, and they must not expose an existing Matrix
listener. The core authorizer path supports a separate verified local
principal kind and `local-mtls-v1`; Matrix and local authorizers cannot grant
each other's methods, and a local principal never fabricates a Matrix device
ID. Stronger mandatory service policy is preserved or rejected, never lowered
by precedence.

The runtime and CLI expose owner-only `status --json` fields for backend,
authenticated principal kind, signaling endpoint/port, selected ICE pair
types and interfaces, effective TCP bind, session count, accepted and denied
counts, OPEN attempts, and target dial attempts. Local and remote addresses
appear only in authorized owner diagnostics; observer connections and events
omit address-bearing owner fields, including a redacted READY event. Harness
artifacts must exclude private keys, secret material, raw SDP, credential
files, and user traffic. A sample merged schema from the specification is
illustrative rather than an observed run:

```json
{
  "case": "L14",
  "backend": "direct",
  "signaling_port": 19000,
  "candidate_types": ["host", "host"],
  "ice_interfaces": ["sig0", "csig0"],
  "connector": {"bind": "10.77.2.1:28080", "accepted": 1, "denied": 1},
  "listener": {"open_requests": 1, "target_dials": 1},
  "matrix_requests": 0,
  "external_stun_requests": 0
}
```

Local jobs extend the schema-1 output with these optional fields while
Matrix job objects and events remain unchanged and omit them. Discovery
offers include explicit `principal_kind` and `principal_fingerprint` fields
while keeping the legacy `device` field as the authenticated listener SAN.

## Runbooks and exact syntax

The full commands are in `tests/local-signaling/test-matrix.json` and the
specification runbooks. The main operator fixtures are summarized here.

### A1: OS preflight

```bash
python3 tests/local-signaling/a1_tcp_preflight.py
```

The script runs the Python preflight from the specification: fixed bind,
duplicate bind producing `EADDRINUSE`, source selection with `127.0.0.2` and
`127.0.0.3`, and reverse data after a client write half-close. It requires
only Python 3 and loopback aliases; it does not require mxcat.

### A2: Direct discovery over loopback

Generate the fixture and use a feature-on test binary. Each peer uses a
separate profile and runtime root.

```bash
# Terminal A
mxcat --profile lab-a listen foo -p 18080 \
  --signaling direct --signal-bind 127.0.0.1:19000 \
  --identity-dir "$LAB/listener"
```

```bash
# Terminal B
mxcat --profile lab-b discover foo \
  --signaling direct --peer 127.0.0.1:19000 \
  --identity-dir "$LAB/connector" --json
```

Expect one trusted service `foo` advertising the configured port with no
target connection and no ICE traffic. A listener without `--ice-interface`
answers discovery but rejects reservation with `ICE_INTERFACE_REQUIRED`.
The CLI harness's direct negative check rejects a connector missing
`--ice-interface` during client validation with `ICE_INTERFACE_REQUIRED`
before any reservation; the listener-side Reserve rejection is covered by
the runtime test `local_direct_discovery_only_listener_and_ice_required`.
Successful discovery must not consume the exclusive slot. Replacing the
connector identity with a second CA must fail authentication without service
information. Quit both jobs before the next test.

### B: Real WebRTC on one isolated Linux VM

Runbook B creates four namespaces (`mx-l`, `mx-c`, `mx-t`, `mx-d`) and three
veth pairs (`10.77.0.0/30` for signaling/ICE, `10.77.1.0/30` for the target
leg, `10.77.2.0/29` for downstream sources). The target listens on
`10.77.1.2:18080`; the listener uses `--signal-bind 10.77.0.1:19000
--ice-interface sig0`; the connector uses `--bind 10.77.2.1:28080
--allow-from 10.77.2.2/32 --peer 10.77.0.1:19000 --ice-interface csig0`.
Both peers pass `--no-stun --turn off`. Key commands:

```bash
# B3 listener and connector inside their namespaces
mxcat_lab_run mx-l "$BIN" --profile lab-l listen foo \
  --target 10.77.1.2:18080 --signaling direct \
  --signal-bind 10.77.0.1:19000 --ice-interface sig0 \
  --identity-dir "$LAB/listener" --no-stun --turn off
mxcat_lab_run mx-c "$BIN" --profile lab-c connect foo \
  --bind 10.77.2.1:28080 --allow-from 10.77.2.2/32 \
  --signaling direct --peer 10.77.0.1:19000 --ice-interface csig0 \
  --identity-dir "$LAB/connector" --no-stun --turn off
```

Runbook B cases require `sudo`, `iproute2`, `util-linux` (`runuser`), Python 3,
curl, OpenSSL, a feature-on binary, and no default routes in the namespaces.
B5 changes application bind/source policy; B6 tests interface-scoped mDNS with
the connector starting first; B7 removes only namespaces recorded in
`$LAB/created`. On ordinary or shared CI these cases SKIP with a reason
unless an approved disposable runner enables them. Missing network
privileges, tooling, or multicast support are SKIPs; an available runner
with a failing assertion is a FAIL.

### C: Podman container names and target pinning

Runbook C uses rootless Podman, a DNS-enabled private target network, a
second private signaling network, and preloaded pinned image digests. The
listener resolves `alpakaContainer:12345`; the connector has no target DNS or
direct target connectivity and binds `127.0.0.1:28080`. Both roles mount only
their own credential directory read-only:

```bash
# Listener container
mxcat listen alpaka --target alpakaContainer:12345 \
  --signaling direct --signal-bind "${LISTENER_IP}:19000" \
  --ice-interface "$LISTENER_IF" --identity-dir /fixture/listener

# Connector container
mxcat connect alpaka --bind 127.0.0.1:28080 \
  --signaling direct --peer "${LISTENER_IP}:19000" \
  --ice-interface "$CONNECTOR_IF" --identity-dir /fixture/connector
```

C4 stops and restarts the target at a different permitted address and requires
the old listener generation to fail until the listener restarts and resolves
again. C5 uses Podman `--publish 127.0.0.1:18080:12345` with the listener on
the host. C6 removes only test-created containers and networks. Rootless
networking or DNS unsupported on the host, or missing Podman/preloaded image
digests, is a SKIP with reason; a hosts-file alias is not Podman DNS.

## Test matrix mapping and runner

`tests/local-signaling/test-matrix.json` is the structured plan. It records
each case's specification reference, exact syntax, runner, requirements, skip
rules, and existing deterministic evidence. `scripts/local-signaling-matrix.sh`
invokes the runner:

```bash
scripts/local-signaling-matrix.sh --list --suite loopback
scripts/local-signaling-matrix.sh --suite base --out /tmp/mxcat-base.json
scripts/local-signaling-matrix.sh --suite direct --bin ./target/debug/mxcat \
  --bin-off ./target/debug/mxcat-default --require-cli --out /tmp/mxcat-direct.json
```

Suites are `base`, `feature-off`, `direct`, `loopback`, `mdns`, `netns`,
`podman`, and `all`. `--case` selects individual entries; `B` and `C` expand
their runbook cases. Each invocation records the binary revision and tree,
feature set, binary SHA-256 for each supplied binary, OS, tool versions, host
capability facts, and per-case `status` (`PASS`, `FAIL`, or `SKIP`) with a
reason and sanitized evidence.

| Case / group | Runner or existing evidence | Current behavior |
|---|---|---|
| `FIXTURE` | `fixture-selftest.py` | PASS locally; one-day identities, modes, mTLS ALPN, negative identities, cleanup. |
| `A1` | `a1_tcp_preflight.py` | PASS locally. |
| `OFF1` | `feature-off-rejection.py` | Requires a feature-off binary; CI `local-signaling-off` executes it. Rejects local commands with exit 2 or 10, clear diagnostic, no socket/credentials/Matrix state. |
| `A2`, `L01`, `L04`, `L07` | Direct loopback CLI harness in `run_matrix.py` | Implemented; runs with a feature-on binary and explicit nonzero signaling ports, or SKIPs when the supplied binary lacks `--signaling` (FAIL with `--require-cli`). Checks discovery, invalid combinations and port-zero rejection (`INVALID_SPEC`), negative identities, explicit port publication, and occupied port failure. |
| `L02`, `L03`, `L05`, `L06`, `L08`-`L24` | Deterministic crate and runtime tests listed in `test-matrix.json`; additional operator harness pending | SKIP with explicit reason when the automated runner for a case is not implemented or the required private-IP/mDNS capability is unavailable; `mxcat-core`, `mxcat-protocol`, `mxcat-local`, `mxcat-rtc`, `mxcat-tcp`, `mxcat-runtime`, and `mxcat-cli` tests cover contract portions. |
| `MDNS` | `mdns_preflight.py` plus socket-gated smoke | Runs only when the feature-on CLI is present and UDP 5353 with an eligible multicast-capable private IPv4 interface and verified Avahi scope are available; otherwise SKIP with the preflight reason. Preflight records loopback socket feasibility separately. On SIG-W7 `hal` it passed on `eth0` `172.17.0.4` with `MXCAT_MDNS_INTERFACE=eth0` (FIXTURE plus smoke, target connections 0). |
| `B1`-`B7` | Gated Runbook B preflight | SKIP by default; explicit reason for disabled isolated runner or missing sudo/iproute2/util-linux/curl/OpenSSL/binary. |
| `C1`-`C6` | Gated Runbook C preflight | SKIP by default; explicit reason for missing rootless Podman, pinned image digests, DNS support, or binary. |

Every advertised mode requires a real successful run before release. A
Matrix-free pass never substitutes for live Matrix verification.

## Host capability facts and limits

The validation environment has known constraints that determine SKIP outcomes:

- `hal` and `fwk394` are not cross-routable, so cross-host WebRTC tests
  between them are skipped. Same-host private-IP RTC testing is feasible on
  `hal` `eth0`.
- Loopback mDNS socket smoke is feasible, but mxcat mDNS interface selection
  requires an eligible multicast-capable private IPv4 interface; loopback is
  not eligible for the adapter.
- Podman, iproute2, and Avahi are absent in the local container. `fwk394`
  blocks user namespaces; user namespace testing on `hal` has only loopback.
  mDNS preflight can still select an explicit interface (`MXCAT_MDNS_INTERFACE`);
  on `hal` the CLI mDNS smoke passed on `eth0` `172.17.0.4` with read-only
  Avahi detection and detailed scope diagnostics.
- The RTC loopback pair test accepts either validated host-pair evidence or a
  typed PRFLX rejection and teardown; it does not certify a private-IP path.
- Direct loopback discovery, feature-off rejection, fixture self-check, and
  invalid CLI policy paths are exercised in automated tests. Same-host
  private-IP CLI direct listen/connect was exercised on `hal` `eth0`
  (`172.17.0.4`) with explicit nonzero ports, isolated disposable profiles,
  and a disposable fixture: a byte-exact transfer matched SHA-256 with
  selected host/host pair evidence on `eth0` and zero Matrix credential or
  approval state. SIG-W7 re-ran this E2E from the review-fix commit (126,976
  bytes, 52 ms) and also passed the real mDNS CLI smoke on `eth0`. Private-IP
  namespace lab and Podman lab remain gated or pending execution on suitable
  isolated runners.
  No public STUN or TURN service is contacted, no public DNS infrastructure
  lookup is allowed, and no Matrix-free result is claimed as live Matrix
  verification.
- Android and the original Matrix release gates remain pending or unchanged. The optional TOTP core/protocol contract, `mxcat-totp` crypto crate, feature-gated runtime/CLI TOTP commands and synthetic fixtures under `tests/2fa/` are present (default-off `totp-v1`); local modes continue to reject required TOTP; see [2FA authentication](2fa.md). PR #1/#2 are merged into main at `f67a2e6` (tree `7694c14`), and the annotated unsigned `v0.1.0` tag predates them with no published GitHub Release.

## Status fields and evidence rules

Harnesses compare accepted/denied counters on the connector and OPEN/target
dial attempts on the listener. A failed curl alone can indicate a routing
error; admission assertions also check that denied sources increment the
connector denial counter while OPEN attempts and target dials stay unchanged.
An OS TCP handshake may complete before the connector rejects a source, so a
handshake is not admission. Evidence must record PASS, FAIL, or SKIP with
reason, binary revision and tree, binary SHA-256, feature set, OS, and tool
versions. Missing network
privileges, tooling, or multicast support are SKIPs. An available runner that
fails an assertion is a FAIL. Artifacts contain no private keys, raw SDP,
credentials, or application traffic.

## Troubleshooting

| Symptom | Meaning and recovery |
|---|---|
| `LOCAL_POLICY_UNSUPPORTED` | Local mode received explicit STUN, Matrix TURN, relay-only, or another policy it cannot enforce. Remove `--stun`, use `--turn off`, remove `--relay-only`; local modes never contact STUN/TURN. |
| `ICE_INTERFACE_REQUIRED` | A local full session started without `--ice-interface` on direct, or reservation reached a discovery-only listener. Pass an eligible private interface or keep discovery-only tests separate. |
| mDNS `ScopeUnavailable` or scope diagnostic | Interface lookup, multicast socket bind/join, or Avahi coexistence could not be guaranteed. The error includes interface, Avahi detection, bind and join diagnostics. Select one multicast-capable private IPv4 interface, fix socket permissions, or use explicit direct mode with `--peer IP:PORT`. |
| Link-local mDNS interface | Discovery may select a private or link-local IPv4 interface, but production RTC rejects link-local interface and candidate addresses. Use an RFC 1918 private `--ice-interface` for full sessions. |
| `NoTrustedListener` / `AMBIGUOUS` | No authenticated listener matched or two distinct trusted listeners match. Check peer-name/SAN, listener availability, and interface scope; select one endpoint with explicit direct mode. |
| Identity `UnsafePermissions`, `UnsafeOwner`, `Symlink`, `Missing` | Regenerate the fixture with `generate-fixture.sh`; keep directories `0700`, keys `0600`, regular files owned by the effective user. Never loosen modes to bypass validation. |
| `Expired`, `WrongExtendedKeyUsage`, `SanMismatch`, TLS handshake failure | Check wall clock, role EKU, peer-name list, DNS SAN, and that both peers trust the same disposable CA. Create a new fixture generation after changing CA or identities. |
| ALPN mismatch | Both sides must negotiate `mxcat-signal/1`; do not terminate the signaling stream with a generic TLS proxy. |
| `StaleInstance`, `Busy`, `ADDRESS_IN_USE`, `BIND_NOT_LOCAL`, `SOURCE_POLICY_REQUIRED` | Restart the listener for a new generation, wait or use `--multi`, select an available local port, or follow the base bind/source policy. Do not fall back to a wildcard or raw TCP bridge. |
| Feature-off rejection / unknown `--signaling` | The binary was built without the `local-signaling` CLI feature, or the daemon does not advertise `signaling.local.v1`. Rebuild both with the feature for local modes; the default Matrix workflow is unchanged. |
| `INVALID_SPEC` on `--signal-bind` | The direct listener bind used port `0` or an invalid local specification. Public CLI signaling binds require an explicit nonzero port; port-zero and loopback test-harness allowances are daemon-internal only. |
| Unexpected credentials, daemon socket, or keys in artifacts | Treat as a test failure. Use isolated private profiles, never place keys on command lines, remove generated fixtures with `cleanup-fixture.sh`, and sanitize CI output. |

## References

- RFC 8445 section 5.1.1.1: host candidates and loopback exclusion.
- RFC 6762 and RFC 6763: multicast DNS and DNS-based service discovery.
- RFC 8827 and RFC 8831: WebRTC security architecture and DataChannels.
- Linux `ip-netns`, veth pairs, and Podman network DNS documentation.
- Rust `mdns-sd` interface controls and `rustls` client certificate
  verification.
- [`Testing and verification`](testing.md),
  [`Networking`](networking.md), [`Security`](security.md),
  [`Authentication and approval`](authentication.md),
  [`Protocol v1`](protocol-v1.md), and
  [`Dependencies`](dependencies.md).
