<!--
SPDX-FileCopyrightText: 2026 mxcat contributors
SPDX-License-Identifier: MPL-2.0
-->

# Local signaling examples

These examples describe the Matrix-free local signaling modes. They use only synthetic identities, service names, and isolated lab addresses; never point them at real accounts, production keys, or a personal LAN.

## Status

`mxcat-core`, `mxcat-protocol`, `mxcat-local`, `mxcat-rtc`, `mxcat-runtime`, and `mxcat-cli` implement the local signaling specification types, identities, mutual TLS transport, bounded framing, direct listener/client, optional mDNS adapter, strict local ICE policy, and feature-gated CLI/runtime wiring. The commands below require a test binary built with the default-off `local-signaling` Cargo feature (`cargo build -p mxcat-cli --features local-signaling`); the default build rejects local commands clearly because the feature is absent, and Matrix remains the default. Public CLI direct listeners require an explicit nonzero signaling port; port zero and the loopback test harness are daemon-internal only. Local signaling support requires the `local-signaling` Cargo feature on both the CLI and daemon. See [`docs/local-signaling.md`](../../docs/local-signaling.md) for the complete contract, limitations, and certificate lifecycle.

## Disposable identities

Create a unique private temporary directory outside the repository and generate a one-day fixture in it:

```bash
LAB="$(mktemp -d "${TMPDIR:-/tmp}/mxcat-local-example-XXXXXX")"
export LAB
tests/local-signaling/generate-fixture.sh --out "$LAB"
```

Each identity directory is `0700`, `key.pem` is `0600`, and the CA private key is removed after issuance. Remove the fixture when done:

```bash
tests/local-signaling/cleanup-fixture.sh "$LAB"
```

## Direct loopback discovery (feature-on binary)

The listener below is discovery-only: it has no `--ice-interface`, so it can answer discovery but reserves no WebRTC session and returns `ICE_INTERFACE_REQUIRED` when a connector tries to reserve.

```bash
# Terminal A, feature-on test binary
mxcat --profile lab-a listen foo -p 18080 \
  --signaling direct --signal-bind 127.0.0.1:19000 \
  --identity-dir "$LAB/listener"
```

```bash
# Terminal B, feature-on test binary
mxcat --profile lab-b discover foo \
  --signaling direct --peer 127.0.0.1:19000 \
  --identity-dir "$LAB/connector" --json
```

Use separate `--profile` names and separate `XDG_RUNTIME_DIR`/state roots per peer. Loopback direct discovery tests authentication, framing, and discovery; it does not certify a real WebRTC path because RFC 8445 excludes loopback ICE candidates.

## mDNS (eligible private interface required)

mDNS needs an eligible multicast-capable private IPv4 interface and a usable interface-scoped multicast socket. Replace `PRIVATE_IF` with the selected interface name:

```bash
mxcat --profile lab-a listen foo -p 18080 \
  --signaling mdns --signal-interface PRIVATE_IF --signal-port 0 \
  --identity-dir "$LAB/listener"
```

```bash
mxcat --profile lab-b discover foo \
  --signaling mdns --signal-interface PRIVATE_IF \
  --identity-dir "$LAB/connector" --startup-timeout 15s --json
```

If interface-scoped socket sharing or Avahi coexistence cannot be guaranteed, use explicit direct mode with `--peer IP:PORT`. See [`docs/local-signaling.md`](../../docs/local-signaling.md) for exposure, trust-root, and troubleshooting notes.
