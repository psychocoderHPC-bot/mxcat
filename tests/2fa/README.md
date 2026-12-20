<!--
SPDX-FileCopyrightText: 2026 mxcat contributors
SPDX-License-Identifier: MPL-2.0
-->

# TOTP test infrastructure

This directory contains synthetic fixtures, self-checks, a leak scanner, and a structured acceptance-matrix runner for optional TOTP authentication. The authoritative behavior contract is [`docs/2fa.md`](../../docs/2fa.md). No real seeds, passphrases, codes, QR payloads, URIs, Matrix credentials, or private keys belong in this repository. Committed fixture vectors use the public RFC 6238 synthetic seed and clearly marked test-only passphrases. Generated URIs, QR renders, and passphrase files are created only at runtime in a private temporary directory and removed after use.

## Coverage

- `mxcat-totp` implements RFC 6238, URI/QR generation, encrypted vault, optional Linux keyring with passphrase fallback, replay/rate/rotation policy, and crate tests.
- `mxcat-core` and `mxcat-protocol` define `totp-v1`, strict 1 KiB AUTH frames, sticky policy, and challenge/deadline/retry/rate/replay contracts; local modes reject required TOTP.
- Runtime and CLI TOTP support is compiled behind the default-off `totp-v1` Cargo feature: feature-gated runtime store/actor/commands, private QR IPC, rotation and recovery, clock warnings, sticky listener enforcement, and the `2fa` commands/`--2fa`/`--2fa-stdin` with TTY/stdin/echo/no-leak protections; default builds fail closed.
- Android lifecycle remains pending; no Android app, UI, Keystore, or lifecycle handler exists.
- CI runs feature-off/feature-on TOTP tests and fixture checks, TOTP-specific MSRV checks, leak scanning, and Android metadata checks.

## Files

| File | Purpose |
|---|---|
| `totp-vectors.json` | Public RFC 6238 synthetic vectors, time boundaries, skew cases, malformed code strings, stdin LF/CRLF/EOF/malformed/overlong/leading-zero cases, and synthetic passphrases for leak scanning. |
| `shared-profile-fixtures.json` | Shared-factor replay/high-water, rotation, rate limit, cooldown, clock rollback, and skew fixtures for two services sharing one profile. |
| `runbook-fixtures.json` | Compatibility, downgrade, backup rollback/recovery, and Android-lifecycle expectations. |
| Acceptance-matrix JSON | Requirement-to-evidence acceptance matrix in this directory with contract, fixture, runtime/CLI, external, Android, and CI layers plus SKIP rules. |
| `generate-fixtures.sh` | Creates a disposable synthetic vault/enrollment fixture layout outside the repository (`0700` dirs, `0600` files); prints sanitized JSON and never prints passphrases, seeds, codes, or URIs. |
| `cleanup-fixtures.sh` | Removes only a marked disposable fixture directory outside the repository. |
| `totp_fixture_selftest.py` | Independent test-oracle validation of vectors, Base32/URI template, skew, wall-time range, and stdin cases. |
| `private_input_harness.py` | Validates private-input/stdin contract cases and probes an optional binary for the TOTP CLI surface without reading credentials. |
| `policy_fixture_selftest.py` | Validates shared-profile replay/rate/clock/rotation fixture expectations. |
| `runbook_fixture_selftest.py` | Validates recovery/compatibility/downgrade/Android-lifecycle fixture expectations. |
| `provenance_selftest.py` | Exercises binary provenance verification, including rejection of an old revision/tree with a matching hash and workspace revision/tree mismatches. |
| `cleanup_fixtures_selftest.py` | Exercises cleanup refusal for wrong/empty marker content, symlink targets, and targets inside a symlinked repository path. |
| `cli_surface_selftest.py` | Exercises required-CLI propagation for binaries exposing `2fa` with missing `--2fa`/`--2fa-stdin`, including nonzero matrix exit on F04/F05. |
| `leak-scan.py` | Scans logs/status/history/Matrix-fixture directories for seed, code, passphrase, URI, QR, secret-assignment, and private-key markers; `--self-test` verifies detection; `--repo-check` rejects tracked generated secret/key/QR artifacts. Findings and failure summaries report only count/category metadata and paths, never matched values. |
| `run_matrix.py` | Runs fixture self-checks, probes an optional CLI binary, and emits sanitized per-case PASS/FAIL/SKIP with caller-reported cargo test evidence and explicit runtime/CLI/external/Android limitations. |
| `features.py` | Parses Cargo manifests to detect `totp-v1`, default-off invariants, `device-v1` default, local-signaling, and optional keyring features. |
| `metadata_gate.py` | Checks `cargo metadata` package sets for required/forbidden dependencies, used for Android keyring/Linux dependency gating. |

Wrappers: [`scripts/2fa-matrix.sh`](../../scripts/2fa-matrix.sh) and [`scripts/2fa-leak-scan.sh`](../../scripts/2fa-leak-scan.sh).

## Local dry-run and self-checks

These checks need only Python 3 and bash; they do not build Rust:

```bash
tests/2fa/generate-fixtures.sh --dry-run
tests/2fa/totp_fixture_selftest.py
tests/2fa/private_input_harness.py
tests/2fa/policy_fixture_selftest.py
tests/2fa/runbook_fixture_selftest.py
tests/2fa/provenance_selftest.py
tests/2fa/cleanup_fixtures_selftest.py
tests/2fa/cli_surface_selftest.py
tests/2fa/leak-scan.py --self-test --repo-check
scripts/2fa-matrix.sh --list
scripts/2fa-matrix.sh --dry-run --suite all
scripts/2fa-matrix.sh --suite all --out /tmp/mxcat-2fa-matrix.json
```

`--crate-tests-passed` records that separate `cargo test` commands covering the listed contract/crypto evidence passed; without it contract/crypto layers report SKIP with exact evidence paths. `--runtime-cli-tests-passed` records that the listed feature-on runtime and CLI cargo tests passed; without it implemented runtime/CLI layers report SKIP. `--bin PATH` probes only the CLI surface; authenticated challenge/stdin execution is asserted by the CLI cargo tests, and layers with headless/manual/external/Android limitations still report SKIP with the explicit reason. With `--require-cli`, a missing TOTP CLI surface becomes FAIL when a runtime/CLI layer is required or executed.

`--bin PATH` requires explicit build provenance: `--binary-revision <commit-id>` and `--binary-sha256 <hash>`; an optional `--binary-tree <tree-id>` is checked against the revision. The runner verifies the binary SHA-256 against the file, resolves/checks the tree, rejects a binary revision or tree that differs from the workspace revision/tree, and records `binary_revision`/`binary_revision_tree`/`binary_sha256` from the supplied provenance plus separate `workspace_revision`/`workspace_revision_tree` and `binary_provenance` fields. Any hash, revision, tree, or workspace mismatch writes a FAIL `MISMATCH` artifact and exits nonzero; it never stamps the workspace HEAD onto an arbitrary binary. `provenance_selftest.py` exercises matching and mismatch cases. Example:

```bash
bin=target/debug/mxcat
scripts/2fa-matrix.sh --suite all --crate-tests-passed \
  --runtime-cli-tests-passed --require-cli \
  --bin "$bin" --binary-revision "$(git rev-parse HEAD)" \
  --binary-sha256 "$(sha256sum "$bin" | awk '{print $1}')"
```

## Disposable fixture cleanup

```bash
out="$(mktemp -d /tmp/mxcat-2fa-fixtures-$$)"
rmdir "$out"
tests/2fa/generate-fixtures.sh --out "$out"
tests/2fa/cleanup-fixtures.sh "$out"
```

The generator refuses paths inside the repository, symlinks, and non-empty targets. `cleanup-fixtures.sh` resolves the repository root physically, refuses symlink targets and paths inside the physical repository, and requires the exact marker line `mxcat 2fa disposable synthetic fixture`. It stores generated synthetic passphrases and URI material only in `0600` files under the private directory; stdout and JSON manifests omit all secret values. Never commit generated fixture files or CI artifacts containing secret material.
