<!-- SPDX-FileCopyrightText: 2026 mxcat contributors -->
<!-- SPDX-License-Identifier: MPL-2.0 -->

# Contributing to mxcat

mxcat is an MPL-2.0 Rust project for Linux v1 with a future Android milestone. Contributions should keep the design contract, licensing metadata, privacy behavior, and security boundaries intact. No production Matrix account, real work system, or private credential is needed to contribute code or documentation.

## Development setup

Required tools for the workspace:

- Linux and a Rust stable toolchain installed with rustup. `rust-toolchain.toml` selects the stable channel with rustfmt and clippy. The workspace uses edition 2024 and resolver 3; the candidate minimum is Rust 1.96.0 pending a measured run, while `Cargo.lock` was generated with Rust 1.100.1. See [docs/dependencies.md](docs/dependencies.md).
- A C/C++ compiler and CMake for building native crypto dependencies `aws-lc-sys` and `ring` when the production backends are enabled.
- System SQLite 3.45.3 or newer for the Matrix SDK backend without bundled SQLite.
- Optional tools from CI: `reuse` 6.3.0 for license metadata and `cargo-deny` 0.22.3 for advisories, licenses, bans, and sources.

Clone and explore:

```bash
git clone https://github.com/psychocoderHPC-bot/mxcat.git
cd mxcat
cargo metadata --locked --format-version 1
```

Do not commit a local toolchain override, generated `target/` content, editor files, or machine-specific paths.

## Build and validation commands

Run from the workspace root before sharing a change:

```bash
cargo fmt --all -- --check
cargo check --workspace --locked
cargo clippy --workspace --all-targets --locked -- -D warnings
cargo test --workspace --locked
RUSTDOCFLAGS="-D warnings" cargo doc --workspace --no-deps --locked
cargo build --release --locked -p mxcat-cli --bin mxcat
reuse lint
cargo deny check
bash scripts/check-docs.sh
git diff --check
```

For production backend feature changes, also run the feature-specific checks and dependency graph commands recorded in [docs/dependencies.md](docs/dependencies.md), including Matrix SDK feature trees and WebRTC backend builds. CI runs the repository as submitted and does not auto-repair metadata.

Use disposable fixtures for integration tests. Never use production Matrix credentials, real work services, or public STUN/TURN in CI. Public connectivity checks are opt-in developer tests only. Reports should state the commit, OS, SDK versions, selected path, and actual observations; mark unavailable hardware or provider checks as pending rather than claiming success.

## Commit and review guidance

- Work on a focused branch and keep changes minimal. Do not mix protocol, dependency, CLI, and documentation changes unless the change requires them together.
- Keep commits readable and scoped. Describe the behavior changed and the validation actually performed. Do not claim tests or live results that were not run.
- Preserve public APIs, CLI spellings, exit codes, JSON schema, and protocol v1 compatibility unless the change explicitly updates the documented contract and migration notes.
- Review changes for correctness, object lifetime, concurrency and cancellation, bounded memory, CLI and IPC validation, TCP half-close behavior, privacy, and portability. Treat unsafe code and data races as correctness concerns; new unsafe code is not expected in v1 crates.
- Check that documentation examples match the actual CLI contract and run them on clean machines before describing them as working. Test cleanup, cancellation, and error paths, not only successful startup.
- Review changes to authentication, approvals, trust, storage, logging, and network policy with the threat model in [docs/security.md](docs/security.md) in mind. Do not weaken a mandatory listener policy through precedence, environment overrides, or defaults.
- Security reports should follow [SECURITY.md](SECURITY.md), not a public pull request or issue with exploit details.

## REUSE and licensing

Original source, tests, examples, documentation, configuration, and scripts are MPL-2.0. The canonical unmodified license text is `LICENSES/MPL-2.0.txt`. `LICENSE` is the short top-level pointer. Dependencies retain their original licenses; see [docs/dependencies.md](docs/dependencies.md) for the resolved graph and notices policy.

Every new file needs SPDX metadata using valid comment syntax for that format:

- Markdown: HTML comments:

  ```markdown
  <!-- SPDX-FileCopyrightText: 2026 mxcat contributors -->
  <!-- SPDX-License-Identifier: MPL-2.0 -->
  ```

- Rust: double-slash comments before code:

  ```rust
  // SPDX-FileCopyrightText: 2026 mxcat contributors
  // SPDX-License-Identifier: MPL-2.0
  ```

- Shell: hash comments after the shebang:

  ```bash
  #!/usr/bin/env bash
  # SPDX-FileCopyrightText: 2026 mxcat contributors
  # SPDX-License-Identifier: MPL-2.0
  ```

- TOML, YAML, and similar hash-comment formats: hash comments at the top.

For non-commentable files, use adjacent `.license` sidecars or a narrow annotation in `REUSE.toml`; do not blanket-relicense third-party material. Do not copy upstream source, examples, tests, or headers without recording exact revision, permission terms, retained notices, modifications, and maintenance ownership. Preserve upstream copyright and license metadata. Verify with `reuse lint` and keep `LICENSES/MPL-2.0.txt` canonical and unmodified. Packaging and binary distribution must also include applicable upstream notices and matching source; REUSE lint alone does not replace that audit.

## Documentation checks

`scripts/check-docs.sh` verifies local Markdown links and anchors, SPDX headers on documentation/example/script files, required README quick-start commands, and the absence of draft markers and unverified release claims. Run it with `bash scripts/check-docs.sh`.

Documentation should:

- Describe current status honestly, including pending implementation and live Matrix/STUN/TURN verification.
- Use the exact CLI commands, options, defaults, exit codes, and field names from the design and implementation. Do not present an unimplemented flag as working.
- Avoid real homeserver names, credentials, tokens, private addresses, actual QR codes, or captured personal data in examples.
- Keep Markdown links relative and valid. Add new pages to the README documentation list when appropriate.
- Avoid draft markers and unverified release claims in committed docs. Track open work in issues or design records instead.

## Tests and test data

- Use synthetic payloads, generated temporary directories, and disposable test accounts or fixtures. The manual HTTP fixture in [examples/local-http-demo.sh](examples/local-http-demo.sh) is an example of synthetic data; never serve a home directory.
- Prefer deterministic fake clocks and seeded loss/reordering for core tests. Keep timing tests independent of real two-minute waits by injecting time.
- Use isolated homeserver and STUN/TURN fixtures for integration tests. Do not commit credentials, recordings, or logs with secrets or private addresses.
- Record only actual measurements and observations. If a platform or provider path cannot be exercised, label it pending.

## Security and privacy

Do not include secrets, tokens, private homeserver names, or personal data in commits, issues, or test fixtures. Logging and diagnostics must stay redacted: no tokens, SDP, raw payloads, or persistent private addresses. Changes affecting credential storage, local IPC permissions, approval flows, socket binds, DNS handling, source restrictions, or network policy need extra review against [docs/security.md](docs/security.md) and [docs/authentication.md](docs/authentication.md).

## Release and packaging expectations

A release must provide a matching source archive, notices, build instructions, checksums, and license metadata as required by the MPL-2.0 and third-party licenses. Binary distributions must include the covered source and applicable upstream notices. Do not publish a release artifact or tag without completing the repository checks, live-path disclosures, and packaging audit. No release exists yet; see [CHANGELOG.md](CHANGELOG.md).
