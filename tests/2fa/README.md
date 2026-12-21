<!--
SPDX-FileCopyrightText: 2026 mxcat contributors
SPDX-License-Identifier: MPL-2.0
-->

# TOTP test infrastructure

This directory contains synthetic fixtures, self-checks, a leak scanner, and a structured acceptance-matrix runner for optional TOTP authentication. The authoritative behavior contract is [`docs/2fa.md`](../../docs/2fa.md). No real seeds, passphrases, codes, QR payloads, URIs, Matrix credentials, or private keys belong in this repository. Committed fixture vectors use the public RFC 6238 synthetic seed and clearly marked test-only passphrases. A single synthetic terminal-QR render derived from that public seed is committed as the leak-scanner renderer fixture; it encodes no real credential. Other generated URIs, QR renders, and passphrase files are created only at runtime in a private temporary directory and removed after use.

## Coverage

- `mxcat-totp` implements RFC 6238, URI/QR generation, encrypted vault, optional Linux keyring with passphrase fallback, replay/rate/rotation policy, and crate tests.
- `mxcat-core` and `mxcat-protocol` define `totp-v1`, strict 1 KiB AUTH frames, sticky policy, and challenge/deadline/retry/rate/replay contracts; local modes reject required TOTP.
- Runtime and CLI TOTP support is compiled behind the default-off `totp-v1` Cargo feature: feature-gated runtime store/actor/commands, private QR IPC, rotation and recovery, clock warnings, sticky listener enforcement, and the `2fa` commands/`--2fa`/`--2fa-stdin` with TTY/stdin/echo/no-leak protections; default builds fail closed.
- Android lifecycle remains pending; no Android app, UI, Keystore, or lifecycle handler exists.
- CI runs feature-off/feature-on TOTP tests and fixture checks, TOTP-specific MSRV checks, leak scanning of both feature-off and feature-on sanitized artifact directories (with feature-on matrix artifact assertion), and Android metadata checks.

## Files

| File | Purpose |
|---|---|
| `totp-vectors.json` | Public RFC 6238 synthetic vectors, time boundaries, skew cases, malformed code strings, stdin LF/CRLF/EOF/malformed/overlong/leading-zero cases, and synthetic passphrases for leak scanning. |
| `shared-profile-fixtures.json` | Shared-factor replay/high-water, rotation, rate limit, cooldown, clock rollback, and skew fixtures for two services sharing one profile. |
| `runbook-fixtures.json` | Compatibility, downgrade, backup rollback/recovery, and Android-lifecycle expectations. |
| Acceptance-matrix JSON | Requirement-to-evidence acceptance matrix in this directory with contract, fixture, runtime/CLI, external, Android, and CI layers plus SKIP rules. |
| `generate-fixtures.sh` | Creates a disposable synthetic vault/enrollment fixture layout outside the repository (`0700` dirs, `0600` files); prints sanitized JSON and never prints passphrases, seeds, codes, or URIs. |
| `cleanup-fixtures.sh` | Removes only a marked disposable fixture directory outside the repository; rejects symlinks, `.`/`..` path components, and path-swap races by anchoring marker checks and deletion to an `O_NOFOLLOW` directory descriptor. |
| `totp_fixture_selftest.py` | Independent test-oracle validation of vectors, Base32/URI template, skew, wall-time range, and stdin cases. |
| `private_input_harness.py` | Validates private-input/stdin contract cases and probes an optional binary's help surface plus its compiled `totp-v1` feature gate with a non-secret, non-mutating config-error probe; feature-off binaries with identical help fail `--require-cli`. |
| `policy_fixture_selftest.py` | Validates shared-profile replay/rate/clock/rotation fixture expectations. |
| `runbook_fixture_selftest.py` | Validates recovery/compatibility/downgrade/Android-lifecycle fixture expectations. |
| `provenance_selftest.py` | Exercises binary provenance verification, including rejection of an old revision/tree with a matching hash, workspace revision/tree mismatches, unreadable binaries reported as MISMATCH, and uncommitted workspace changes detected through `git status`/`git diff-index` using an isolated temporary git environment/config. |
| `cleanup_fixtures_selftest.py` | Exercises cleanup refusal for missing/wrong/empty/symlinked marker content, symlink targets including trailing-slash and trailing-dot spellings, filesystem and repository roots, ancestor directories containing the repository, and targets inside a symlinked repository path; also exercises generator symlink/path-safety refusals and file modes. |
| `cli_surface_selftest.py` | Exercises required-CLI propagation for feature-off binaries with identical help, feature-on binaries missing `--2fa`/`--2fa-stdin`, and nonzero matrix exits on F04/F05. |
| `features_selftest.py` | Mutates temporary copies of workspace manifests to verify cross-crate and target-scoped feature resolution and default-off failure for direct and forwarded `local-signaling`, `totp-v1`, and keyring defaults. |
| `metadata_gate_selftest.py` | Exercises `metadata_gate.py` resolved feature and dependency checks: complete Android TOTP wiring passes; missing `totp-v1` feature, missing normal `mxcat-runtime`->`mxcat-totp` edge, dev-only edge, forbidden packages, forbidden features, and forbidden dependency edges fail closed. |
| `leak-scan.py` | Scans logs/status/history/Matrix-fixture directories for seed, code, passphrase, URI, QR, secret-assignment, and private-key markers; QR detection matches rectangular terminal block structure with light-module spaces and density rather than contiguous runs; `--self-test` uses the actual renderer fixture, checks normal-docs negatives, and verifies `--repo-check`. Findings and failure summaries report only count/category metadata and paths, never matched values. |
| `qr-terminal-renderer-fixture.json` | Actual `mxcat-totp` Dense1x2 terminal QR output rows (escaped JSON strings) for the public synthetic test seed; used only by the leak-scanner and renderer regression fixture check. |
| `run_matrix.py` | Runs fixture self-checks, probes an optional CLI binary, enforces clean-workspace binary provenance, and emits sanitized per-case PASS/FAIL/SKIP with caller-reported cargo test evidence and explicit runtime/CLI/external/Android limitations. |
| `features.py` | Parses workspace Cargo manifests, resolves cross-crate and target-scoped feature forwarding, and checks `totp-v1`, `local-signaling`, `device-v1`, and keyring default-off invariants. |
| `metadata_gate.py` | Checks `cargo metadata` package sets and `resolve.nodes[].features`/deps for required/forbidden packages, resolved features, and normal dependency edges, used for Android keyring/Linux dependency gating and TOTP wiring. |

Wrappers: [`scripts/2fa-matrix.sh`](../../scripts/2fa-matrix.sh) and [`scripts/2fa-leak-scan.sh`](../../scripts/2fa-leak-scan.sh).

## Local dry-run and self-checks

These checks need Python 3, bash, and git; they do not build Rust:

```bash
tests/2fa/generate-fixtures.sh --dry-run
tests/2fa/totp_fixture_selftest.py
tests/2fa/private_input_harness.py
tests/2fa/policy_fixture_selftest.py
tests/2fa/runbook_fixture_selftest.py
tests/2fa/provenance_selftest.py
tests/2fa/cleanup_fixtures_selftest.py
tests/2fa/cli_surface_selftest.py
tests/2fa/features_selftest.py
tests/2fa/metadata_gate_selftest.py
tests/2fa/leak-scan.py --self-test --repo-check
scripts/2fa-matrix.sh --list
scripts/2fa-matrix.sh --dry-run --suite all
scripts/2fa-matrix.sh --suite all --out /tmp/mxcat-2fa-matrix.json
```

`--crate-tests-passed` records that separate `cargo test` commands covering the listed contract/crypto evidence passed; without it contract/crypto layers report SKIP with exact evidence paths. `--runtime-cli-tests-passed` records that the listed feature-on runtime and CLI cargo tests passed; without it implemented runtime/CLI layers report SKIP. `--bin PATH` probes only the CLI surface; authenticated challenge/stdin execution is asserted by the CLI cargo tests, and layers with headless/manual/external/Android limitations still report SKIP with the explicit reason. With `--require-cli`, a missing TOTP CLI surface becomes FAIL when a runtime/CLI layer is required or executed.

`--bin PATH` requires explicit build provenance: `--binary-revision <commit-id>` and `--binary-sha256 <hash>`; an optional `--binary-tree <tree-id>` is checked against the revision. The runner verifies the binary SHA-256 against the file, resolves/checks the tree, rejects a binary revision or tree that differs from the workspace revision/tree, and records `binary_revision`/`binary_revision_tree`/`binary_sha256` from the supplied provenance plus separate `workspace_revision`/`workspace_revision_tree`, `workspace_dirty` (from `git status` and `git diff-index` against HEAD), and `binary_provenance` fields. A dirty workspace fails provenance even when the revision, tree, and SHA-256 match, so binaries built from uncommitted edits cannot be recorded as verified. Any hash, revision, tree, or cleanliness mismatch writes a FAIL `MISMATCH` artifact and exits nonzero; it never stamps the workspace HEAD onto an arbitrary binary. `provenance_selftest.py` exercises matching, mismatch, and dirty-workspace cases. Example:

Build a feature-on binary before running the matrix with `--require-cli`:

```bash
cargo build -p mxcat-cli --features totp-v1 --locked --bin mxcat
bin=target/debug/mxcat
scripts/2fa-matrix.sh --suite all --crate-tests-passed \
  --runtime-cli-tests-passed --require-cli \
  --bin "$bin" --binary-revision "$(git rev-parse HEAD)" \
  --binary-sha256 "$(sha256sum "$bin" | awk '{print $1}')"
```

## Disposable fixture cleanup

```bash
out="$(mktemp -d /tmp/mxcat-2fa-fixtures-XXXXXX)"
tests/2fa/generate-fixtures.sh --out "$out"
tests/2fa/cleanup-fixtures.sh "$out"
```

The generator refuses paths inside the repository, symlink targets, `.`/`..` path components, and non-empty targets, and creates directories/files relative to an `O_NOFOLLOW` directory descriptor (dirfd `mkdirat`/`openat` with `O_EXCL`/`O_NOFOLLOW` for secret files) so a path swap cannot redirect generated secret material. `cleanup-fixtures.sh` resolves the repository root and target physically, refuses symlink targets (including trailing-slash and `.`/`..` spellings), the filesystem root, the repository root, any ancestor directory containing the repository, paths inside the physical repository, and directories without the exact marker line `mxcat 2fa disposable synthetic fixture`. Marker validation and recursive deletion use the same verified `O_NOFOLLOW` directory descriptor, and the final `rmdir` verifies the directory identity, so check-then-delete path swaps cannot delete an unverified tree. It stores generated synthetic passphrases and URI material only in `0600` files under the private directory; stdout and JSON manifests omit all secret values. The generator writes the disposable-fixture marker last; if generation is interrupted before the marker exists, cleanup intentionally refuses the markerless directory and the operator must inspect and remove that private path manually. Never weaken the marker check for interrupted generation. Never commit generated fixture files or CI artifacts containing secret material.
