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
| `a1_tcp_preflight.py` | Run the OS TCP preflight: fixed bind, duplicate-bind error, source selection, and reverse data after client write half-close; reports JSON status `SKIP` with distinct exit 77 when a loopback alias cannot be bound. |
| `feature-off-rejection.py` | Run local signaling commands with `--json` against a default feature-off binary and assert exact rejection codes, empty stdout, and no daemon socket or durable state. |
| `harness_common.py` | Shared complete state-leak list and recursive profile-root scanner used by the feature-off and matrix harnesses. |
| `harness-selftest.py` | Deterministic self-tests for port parsing, state-leak scans, fake-binary rejection, preflight failures, process-group cleanup, A1 alias skip, fixture cleanup traps, and occupied-port retry. |
| `mdns_preflight.py` | Read-only mDNS socket/interface/Avahi availability preflight. |
| `run_matrix.py` | Run the structured plan and emit PASS/FAIL/SKIP with workspace revision/tree, explicitly supplied and verified binary revision/tree/SHA-256, feature set, OS, and tool versions. |
| `test-matrix.json` | Structured mapping of direct, discovery, loopback, mDNS, namespace, and Podman checks with syntax and skip rules. |

The wrapper [`scripts/local-signaling-matrix.sh`](../../scripts/local-signaling-matrix.sh) invokes `run_matrix.py` from the repository root.

## Fixture usage

Create a disposable lab outside the repository:

```bash
tests/local-signaling/generate-fixture.sh --out /tmp/mxcat-local-lab
export LAB=/tmp/mxcat-local-lab
```

The generated tree contains `listener/`, `connector/`, optionally `connector2/` with `--clients 2`, and `negative/` identities for wrong CA, wrong role, wrong SAN, expired certificate, and missing certificate. Direct signaling consumes the identity directory names `ca.pem`, `cert.pem`, `key.pem`, and `peer-name` (for example `listener/peer-name` contains `connector.mxcat.test`, and `connector/peer-name` contains `listener.mxcat.test`). Directory modes are `0700` and private keys are `0600`. The generator removes the CA key, serial files, requests, extension files, and temporary signing directories on success and through an ERR/INT/TERM cleanup trap on failure or interruption. `harness-selftest.py` injects OpenSSL failures and interruption to verify that partial fixtures retain no CA key or signing leftovers.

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

Build a default feature-off binary in a separate target directory so it does not
collide with the feature-on binary used below, then run the rejection harness
and the feature-off matrix suite:

```bash
cargo build -p mxcat-cli --locked --offline --bin mxcat \
  --target-dir target/feature-off
python3 tests/local-signaling/a1_tcp_preflight.py
python3 tests/local-signaling/feature-off-rejection.py \
  --bin ./target/feature-off/debug/mxcat \
  --out /tmp/mxcat-feature-off.json
scripts/local-signaling-matrix.sh --suite feature-off \
  --bin-off ./target/feature-off/debug/mxcat \
  --out /tmp/mxcat-feature-off-matrix.json
```

The TCP preflight needs only Python 3 and loopback aliases `127.0.0.2` and `127.0.0.3`. If an alias cannot be bound it writes a JSON `SKIP` result and exits 77; `run_matrix.py` records `SKIP` only when both the distinct exit status and a valid JSON `SKIP` result with metadata are present, and requires a valid JSON `PASS` result for success.

The feature-off harness creates a fresh private `HOME`, `XDG_RUNTIME_DIR`, `XDG_STATE_HOME`, and `XDG_CONFIG_HOME` per case, runs every local command with `--json`, and requires empty stdout plus a single stderr JSON error event: `LOCAL_SIGNALING_UNSUPPORTED` with exit 10 for direct and mDNS commands, and `INVALID_ARGUMENT` with exit 2 for `memory`. It scans the entire profile root for `daemon.sock`, `daemon.lock`, `credentials.enc`, `credentials.revoked`, `approvals.json`, `policies.json`, and `audit.json` using the same shared list as the matrix runner.

Run the deterministic harness self-tests without a compiled binary:

```bash
python3 tests/local-signaling/harness-selftest.py
```

## Direct loopback and mDNS checks

Build a feature-on binary with the `local-signaling` feature and run the direct loopback suite:

```bash
cargo build -p mxcat-cli --features local-signaling --locked --offline --bin mxcat
scripts/local-signaling-matrix.sh --suite direct --bin ./target/debug/mxcat \
  --binary-revision "$(git rev-parse HEAD)" \
  --binary-tree "$(git rev-parse 'HEAD^{tree}')" \
  --binary-sha256 "$(sha256sum ./target/debug/mxcat | awk '{print $1}')" \
  --require-cli
```

The direct harness starts a counting loopback target, launches a discovery listener on an explicit nonzero loopback port (retrying with a fresh port if the selected port becomes occupied before bind), verifies the published signaling port through `status --json`, runs authenticated discovery with a separate connector profile, checks negative identities followed by another valid discovery that must still report `foo` and the configured port with exit 0, verifies that a connector missing `--ice-interface` is rejected by client validation with `ICE_INTERFACE_REQUIRED` before reservation (listener-side reservation rejection is covered by runtime test `local_direct_discovery_only_listener_and_ice_required`), and verifies that discovery does not reserve the exclusive slot. One-shot CLI calls and listeners run in saved process groups that are terminated after use; auto-started daemons in their own process group are located by profile environment and stopped, and the occupied-port check asserts no live daemon or Matrix state remains. It also checks that public CLI signaling port zero is rejected with `INVALID_SPEC` before creating daemon state. It scans all profile roots for Matrix credential, approval, policy, and audit leaks and asserts zero target connections.

The mDNS job runs `mdns_preflight.py` first and executes the smoke only on a host with an eligible multicast-capable private IPv4 interface, a usable UDP 5353 multicast socket, and no unverified Avahi scope conflict. A preflight timeout, nonzero exit, malformed JSON, missing JSON, or missing selected interface is a FAIL; SKIP is reserved for valid JSON with `available: false` or a missing feature-on binary. Loopback socket multicast can be feasible while mxcat mDNS still requires an eligible private interface.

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

JSON output records `workspace_revision`/`workspace_revision_tree` for the checkout, and, when `--bin` is supplied, `binary_revision`/`binary_revision_tree`/`binary_sha256` from explicit `--binary-revision`, `--binary-tree`, and `--binary-sha256` flags verified against the workspace revision/tree and binary bytes. Supplying `--bin` without all three provenance flags is rejected; a revision, tree, or SHA mismatch writes a FAIL artifact and exits nonzero instead of recording the workspace HEAD as the binary revision. `binary_off_sha256` records the hash of an optional `--bin-off` binary. Output also includes `binary_provenance`, `feature_set`, `os`, `tool_versions`, the host capability facts, and one entry per case with `status` (`PASS`, `FAIL`, or `SKIP`), reason, syntax, and sanitized evidence. The runner never records private keys, raw SDP, credentials, or application traffic.

Namespace and rootless Podman runbook cases (B1-B7, C1-C6, and L17/L18, which use the runbook runners) are preflight-only in this infrastructure and always record `SKIP`: by default because they are disabled, and after explicit enablement because operator lab sequence dispatch is not automated here. Set `MXCAT_RUN_LOCAL_SIGNALING_NETNS=1` or pass `--enable-privileged`, or set `MXCAT_RUN_LOCAL_SIGNALING_PODMAN=1` or pass `--enable-podman` on an approved disposable runner to run prerequisite preflight checks. The runner records SKIP with the missing-prerequisite reason when privileges, tools, pinned image digests, or a feature-on binary are missing, and records SKIP with a preflight-passed/dispatch-not-implemented reason when all prerequisites are present. This infrastructure does not provision or run privileged namespace or container labs, including on an ordinary shared runner.

## Test cleanup

The fixture generator refuses paths inside the repository and non-empty targets. Tests create per-peer profile directories under a private temporary root, save process-group identifiers for listeners and one-shot CLI calls, terminate child process groups even after a leader exits, stop detached auto-started daemons by profile environment, stop jobs, and remove the fixture and temporary root on completion. Use `--keep-temp` only for local debugging and inspect the path before disposing of it. No generated material belongs in a commit or CI artifact.
