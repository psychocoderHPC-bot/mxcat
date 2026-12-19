<!--
SPDX-FileCopyrightText: 2026 mxcat contributors
SPDX-License-Identifier: MPL-2.0
-->

# Local signaling test infrastructure

This directory contains disposable fixtures, self-checks, and the structured test-matrix runner for Matrix-free local signaling described in [`docs/local-signaling.md`](../../docs/local-signaling.md). The production crates `mxcat-core`, `mxcat-protocol`, `mxcat-local`, and `mxcat-rtc` own the implemented transport, identity, framing, and RTC policy APIs. The `mxcat-cli` and `mxcat-runtime` local signaling integration is compiled behind the default-off `local-signaling` Cargo feature; CLI cases run when a feature-on binary is supplied and SKIP with an explicit reason when the supplied binary lacks `--signaling` (or FAIL with `--require-cli`).

No private keys, certificates, or credentials are stored in this repository. The fixture generator creates everything at runtime under a private temporary directory outside the repository and removes the CA private key after issuing one-day certificates.

## Files

| File | Purpose |
|---|---|
| `generate-fixture.sh` | Create the disposable CA, listener/connector identities, optional extra clients, and negative identities using OpenSSL 3. |
| `cleanup-fixture.sh` | Remove only a directory carrying the generated disposable-fixture marker. |
| `fixture-selftest.py` | Validate permissions, one-day certificate lifetime, SAN/EKU, peer-name files, CA key removal, loopback mTLS with ALPN `mxcat-signal/1`, negative identities, and cleanup. |
| `fixture-expectations.json` | Sanitized role names, expected modes, synthetic service/lab addresses, and negative-case expectations. |
| `a1_tcp_preflight.py` | Run the OS TCP preflight: fixed bind, duplicate-bind error, source selection, and reverse data after client write half-close. |
| `feature-off-rejection.py` | Run local signaling commands against a default feature-off binary and assert rejection before daemon sockets, credentials, or Matrix state. |
| `mdns_preflight.py` | Read-only mDNS socket/interface/Avahi availability preflight. |
| `run_matrix.py` | Run the structured plan and emit PASS/FAIL/SKIP with binary revision/tree, binary SHA-256, feature set, OS, and tool versions. |
| `test-matrix.json` | Structured mapping of direct, discovery, loopback, mDNS, namespace, and Podman checks with syntax and skip rules. |

The wrapper [`scripts/local-signaling-matrix.sh`](../../scripts/local-signaling-matrix.sh) invokes `run_matrix.py` from the repository root.

## Fixture usage

Create a disposable lab outside the repository:

```bash
tests/local-signaling/generate-fixture.sh --out /tmp/mxcat-local-lab
export LAB=/tmp/mxcat-local-lab
```

The generated tree contains `listener/`, `connector/`, optionally `connector2/` with `--clients 2`, and `negative/` identities for wrong CA, wrong role, wrong SAN, expired certificate, and missing certificate. Direct signaling consumes the identity directory names `ca.pem`, `cert.pem`, `key.pem`, and `peer-name` (for example `listener/peer-name` contains `connector.mxcat.test`, and `connector/peer-name` contains `listener.mxcat.test`). Directory modes are `0700` and private keys are `0600`.

Run the fixture self-check:

```bash
tests/local-signaling/fixture-selftest.py --out /tmp/mxcat-fixture-result.json
tests/local-signaling/fixture-selftest.py --clients 2
```

Remove the fixture when finished:

```bash
tests/local-signaling/cleanup-fixture.sh "$LAB"
```

`cleanup-fixture.sh` refuses symlinks, the repository root, paths inside the repository, and directories without the disposable-fixture marker.

## OS preflight and feature-off checks

```bash
python3 tests/local-signaling/a1_tcp_preflight.py
python3 tests/local-signaling/feature-off-rejection.py \
  --bin ./target/debug/mxcat \
  --out /tmp/mxcat-feature-off.json
```

The TCP preflight needs only Python 3 and loopback aliases `127.0.0.2` and `127.0.0.3`. The feature-off harness creates a fresh private `HOME`, `XDG_RUNTIME_DIR`, `XDG_STATE_HOME`, and `XDG_CONFIG_HOME` per case and checks that no `daemon.sock`, `credentials.enc`, or approval file appears.

## Direct loopback and mDNS checks

Build a feature-on binary with the `local-signaling` feature and run the direct loopback suite:

```bash
cargo build -p mxcat-cli --features local-signaling --locked --offline --bin mxcat
scripts/local-signaling-matrix.sh --suite direct --bin ./target/debug/mxcat \
  --bin-off ./target/debug/mxcat-default --require-cli
```

The direct harness starts a counting loopback target, launches a discovery listener on an explicit nonzero loopback port, verifies the published signaling port through `status --json`, runs authenticated discovery with a separate connector profile, checks negative identities, verifies that a connector missing `--ice-interface` is rejected by client validation with `ICE_INTERFACE_REQUIRED` before reservation (listener-side reservation rejection is covered by runtime test `local_direct_discovery_only_listener_and_ice_required`), and verifies that discovery does not reserve the exclusive slot. It also checks that public CLI signaling port zero is rejected with `INVALID_SPEC` before creating daemon state. It asserts zero target connections and zero Matrix credential files.

The mDNS job runs `mdns_preflight.py` first and executes the smoke only on a host with an eligible multicast-capable private IPv4 interface, a usable UDP 5353 multicast socket, and no unverified Avahi scope conflict. Otherwise it reports SKIP with the preflight reason. Loopback socket multicast can be feasible while mxcat mDNS still requires an eligible private interface.

When no feature-on binary is supplied or the supplied binary lacks `--signaling`, direct and mDNS CLI cases SKIP with an explicit reason; with `--require-cli` a missing feature-on CLI is a FAIL. Fixture, TCP preflight, and feature-off checks still execute independently.

## Test-matrix runner

List or dry-run the plan:

```bash
scripts/local-signaling-matrix.sh --list --suite loopback
scripts/local-signaling-matrix.sh --dry-run --suite all
```

Suites are `base`, `feature-off`, `direct`, `loopback`, `mdns`, `netns`, `podman`, and `all`. Select individual cases with repeated `--case ID`; namespace and Podman suite names expand their runbook entries.

```bash
scripts/local-signaling-matrix.sh --suite base --out /tmp/mxcat-matrix-base.json
```

JSON output records `binary_revision`, `binary_revision_tree`, `binary_sha256`/`binary_off_sha256` when supplied, `feature_set`, `os`, `tool_versions`, the host capability facts, and one entry per case with `status` (`PASS`, `FAIL`, or `SKIP`), reason, syntax, and sanitized evidence. The runner never records private keys, raw SDP, credentials, or application traffic.

Namespace and rootless Podman runbooks require isolated, disposable runners. By default their cases SKIP with an explicit reason. On a capable runner, set `MXCAT_RUN_LOCAL_SIGNALING_NETNS=1` or pass `--enable-privileged`, or set `MXCAT_RUN_LOCAL_SIGNALING_PODMAN=1` or pass `--enable-podman`; the runner still checks prerequisites and records explicit SKIP when privileges, tools, pinned image digests, or a feature-on binary are missing. This infrastructure does not run privileged namespace or container provisioning on an ordinary shared runner.

## Test cleanup

The fixture generator refuses paths inside the repository and non-empty targets. Tests create per-peer profile directories under a private temporary root, terminate child process groups, stop jobs, and remove the fixture and temporary root on completion. Use `--keep-temp` only for local debugging and inspect the path before disposing of it. No generated material belongs in a commit or CI artifact.
