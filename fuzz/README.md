# SPDX-FileCopyrightText: 2026 mxcat contributors
# SPDX-License-Identifier: MPL-2.0

# Protocol fuzzing harness

This directory is a separate Cargo workspace for reviewed `cargo-fuzz`
harnesses over `mxcat-protocol` decoders. It is not a member of the main
workspace and does not change the main `Cargo.lock`. The main workspace's
`cargo deny` and `reuse lint` gates still run from the repository root.

## Targets

- `frame_decode`: calls `Frame::decode` with `NegotiatedLimits::default` and
  checks that any accepted frame re-encodes to the exact input bytes.
- `message_decode`: calls `Message::from_json_bytes` and checks that any
  accepted service message round-trips through `to_json_bytes` and
  `from_json_bytes`.
- `enrollment_decode`: calls `EnrollmentMessage::from_json_bytes` and checks
  the same round-trip invariant for enrollment messages.

The harnesses call only safe public protocol APIs. They perform no file,
network, or environment I/O, and bounds come from the protocol crate's
payload, field, and frame limits.

## Seed corpus

`corpus/<target>/` contains original MPL-2.0 seed inputs copied from the
committed `crates/mxcat-protocol/fixtures` valid service/enrollment JSON
fixtures and the byte values in the valid frame trace. No upstream example,
real account, secret, or private identifier is included. `tests/fuzz_corpus_selftest.py`
checks that every registered `VALID_MESSAGE_FIXTURES` and
`VALID_ENROLLMENT_FIXTURES` entry has a matching JSON corpus seed whose
decoded JSON equals the fixture; the CI fuzz job runs it before fuzzing.

## Local commands

Install a current nightly toolchain and the pinned tool:

```bash
rustup toolchain install nightly --profile minimal
cargo install cargo-fuzz --version 0.13.2 --locked
cargo +nightly fuzz run frame_decode -- -max_total_time=60
cargo +nightly fuzz run message_decode -- -max_total_time=60
cargo +nightly fuzz run enrollment_decode -- -max_total_time=60
```

Check formatting and build the harness workspace with the pinned lockfile:

```bash
cargo fmt --manifest-path fuzz/Cargo.toml -- --check
cargo metadata --manifest-path fuzz/Cargo.toml --locked --format-version 1
```

## CI behavior

The `fuzz` job in `.github/workflows/ci.yml` installs nightly Rust and pinned
cargo-fuzz 0.13.2, checks formatting, and runs each target for a bounded
60-second smoke run. This is bounded decoder stability coverage, not a claim
of exhaustive fuzzing or absence of bugs. Crashes and artifacts belong under
ignored `fuzz/artifacts/` and `fuzz/coverage/` paths and must be reviewed and
added as regression tests before a fix lands. See
[docs/dependencies.md](../docs/dependencies.md) and
[docs/testing.md](../docs/testing.md) for the CI and validation record.
