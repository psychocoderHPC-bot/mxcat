<!-- SPDX-FileCopyrightText: 2026 mxcat contributors -->
<!-- SPDX-License-Identifier: MPL-2.0 -->

# Contributing to mxcat

mxcat is an MPL-2.0 Rust project for Linux v1 with a future Android milestone. Contributions should keep the design contract, licensing metadata, privacy behavior, and security boundaries intact. No production Matrix account, real work system, or private credential is needed to contribute code or documentation. The Linux workspace now includes the default-off `local-signaling` transport (`mxcat-local` and CLI/runtime wiring), optional default-off `totp-v1` TOTP 2FA (`mxcat-totp` and runtime/CLI wiring), filtered sync loop, auth-metadata login selection with browser PKCE fallback, explicit homeserver override, validated default device name `mxcat on <hostname>`, automatic OAuth refresh scheduling (modeled expiry as a scheduling hint, refresh before fail-closed) and pre-expiry TURN refresh scheduling, strict-isolation and pre-gathering network disclosure gates, suspend-aware timers, credential-mutation/restore serialization, and encrypted enrollment transport with remote approver flow and bounded audit log, covered by mocked/loopback tests plus synthetic fixtures. Current validation on PR #2 tree `7694c14986d4fd2fd3ffceba3810df6871321693` (PR #2 head `9b3dbca`, merged main `f67a2e684709717479cf33dc5ca4ba8d2c806270`) is I31 recorded in [docs/testing.md](docs/testing.md): `fwk394` with `--skip e15` recorded workspace default 703 passed/0 failed/5 ignored and all-features 789/0/8; PR #2 head CI passed 20/20; the post-merge main push CI observed one timing-sensitive `login_cli_ctrl_c...` failure with a separate fix branch pending. Live matrix.org evidence includes fresh-profile device-code login, default device display naming, Element SAS verification (Chrome; Android Element X caveat), `TRUST_REQUIRED` retry, mutual trust, live `request-access`/approver delivery (~8.3 s and ~20.8 s), TURN-relayed transfers/SSH/STUN-NAT proof, and SIG-W7 direct/mDNS local-signaling smoke on `hal`; final-binary live smoke is blocked by a locked local profile and deferred. Still pending: live deny/multi-device race, SDK recipient failure, browser PKCE, live OAuth refresh/revocation, live TURN expiry/refresh and relay-only, controlled STUN/TURN lab, OpenCode/browser, Podman/third-host/NIC-DNS, real OS suspend/resume, foreign UID, live privacy room-marker, live systemd user manager, two-host/one-hour performance, Android runtime paths, local-signaling namespace/Podman labs, and release publication. The annotated unsigned `v0.1.0` tag is on pre-PR #1/#2 commit `43fda972bf0cb49a4664d08ba8f108854ddbedb6` and its staged artifacts lack local-signaling/2FA; no new tag was created for merged main, and no published release exists (asset upload blocked). Do not claim pending results in a change.

## Development setup

Required tools for the workspace:

- Linux and a Rust stable toolchain installed with rustup. `rust-toolchain.toml` selects the stable channel with rustfmt and clippy. The workspace uses edition 2024, resolver 3, and `rust-version = "1.96"`; CI checks Rust 1.96.0, while `Cargo.lock` was generated with Rust 1.100.1. See [docs/dependencies.md](docs/dependencies.md).
- A C/C++ compiler, CMake, `pkg-config`, and `perl` for native crates: `aws-lc-sys`, `ring`, and the bundled SQLite build.
- SQLite is compiled statically from the bundled `libsqlite3-sys` 0.40.0 source (SQLite 3.54.1) through `cc`; no system SQLite development package is required for normal builds. Leave `LIBSQLITE3_SYS_USE_PKG_CONFIG` unset to keep the bundled path; setting it restores a system SQLite 3.45.3 header/library requirement.
- Optional tools from CI: `reuse` 6.3.0 for license metadata and `cargo-deny` 0.22.3 for advisories, licenses, bans, and sources.
- The Matrix profile store has no Linux Secret Service/keyring backend; it remains passphrase-encrypted. The optional `mxcat-totp` crate provides a Linux-only, default-off `keyring` feature for the TOTP vault and is gated out of Android builds; its runtime/CLI integration is compiled only with the non-default `totp-v1` Cargo feature, and default builds and Android metadata keep `keyring` absent. Do not add another keyring dependency casually; update the dependency policy and records in [docs/dependencies.md](docs/dependencies.md) first.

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

For production backend feature changes, also run the feature-specific checks and dependency graph commands recorded in [docs/dependencies.md](docs/dependencies.md), including Matrix SDK feature trees and WebRTC backend builds, and the all-features workspace commands used by CI. For optional feature changes, also run the `local-signaling` and `totp-v1` feature-specific CLI/runtime/crate tests and harnesses documented in [Local signaling](docs/local-signaling.md) and [2FA authentication](docs/2fa.md); default builds must continue to reject those features. CI runs the repository as submitted and does not auto-repair metadata. The Android CI job is a workspace compile probe (`cargo check --workspace --all-features --locked --target aarch64-linux-android` with NDK r27c); the same probe passed locally with NDK r27c, but it is not an Android app/runtime/JNI/APK test.

Use disposable fixtures for integration tests. Never use production Matrix credentials, real work services, or public STUN/TURN in CI. Public connectivity checks and live Matrix tests are opt-in developer tests only, currently gated/ignored until credentials and disposable devices are supplied. Reports should state the commit, OS, toolchain, SDK versions, selected path, and actual observations; mark unavailable hardware or provider checks as pending rather than claiming success. Current PR #2 tree validation (I31 at `9b3dbca`/tree `7694c14`, merged main `f67a2e6`) and the current traceability matrix and pending gates are recorded in [docs/testing.md](docs/testing.md); I24 at `e3a5025` and earlier worker logs at `d2bcb6f`, `96d21e1`, and `cbe5c24` are historical pre-PR #1/#2 records and superseded.

## Commit and review guidance

- Work on a focused branch and keep changes minimal. Do not mix protocol, dependency, CLI, and documentation changes unless the change requires them together.
- Keep commits readable and scoped. Describe the behavior changed and the validation actually performed. Do not claim tests or live results that were not run.
- Preserve public APIs, CLI spellings, exit codes, JSON schema, and protocol v1 compatibility unless the change explicitly updates the documented contract and migration notes. The CLI reference is [docs/cli.md](docs/cli.md); CLI/config ordering, exit statuses, JSON schema 1, and login/unlock semantics must stay synchronized with `crates/mxcat-cli/src/args.rs`, `cli.rs`, `config.rs`, `output.rs`, and `run.rs`.
- Review changes for correctness, object lifetime, concurrency and cancellation, bounded memory, CLI and IPC validation, TCP half-close behavior, privacy, and portability. Treat unsafe code and data races as correctness concerns; new unsafe code is not expected in v1 crates.
- Check that documentation examples match the actual CLI contract and run them on clean machines before describing them as working. Test cleanup, cancellation, and error paths, not only successful startup.
- Review changes to authentication, login/passphrase storage, session restore, approvals, trust, logging, and network policy with the threat model in [docs/security.md](docs/security.md) in mind. Do not weaken a mandatory listener policy through precedence, environment overrides, or defaults.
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

`scripts/check-docs.sh` verifies local Markdown links and anchors, SPDX headers on documentation/example/script files, required README first-screen quick-start commands and links (including `docs/cli.md`), CLI verb usage in fenced shell examples, and the absence of draft markers and unverified release claims. Run it with `bash scripts/check-docs.sh`.

Documentation should:

- Describe current status honestly, including implemented mechanisms (filtered sync loop, login method selection, homeserver override, automatic OAuth refresh scheduling with modeled expiry as a scheduling hint and refresh-before-fail-closed, TURN refresh scheduling, default-off local-signaling transport/CLI/runtime wiring, optional default-off `totp-v1` TOTP 2FA, strict-isolation and pre-gathering disclosure gates, suspend-aware timers, credential-mutation/restore serialization, encrypted enrollment transport and bounded audit log, and validated default device naming), the broad-scope warning rendered before login/trust and doctor account/privacy/isolation/token reporting, recorded live matrix.org device-code/Element/request-access/relay/SSH/STUN-NAT evidence with remaining live gaps, the post-sync privacy guard with verified local persistence-before-callback harness tests and the remaining hostile-content-to-SQLite limitation (live server/store inspection and restart timeline pending, dedicated account recommended), passphrase-store/no-keyring behavior for the Matrix store (and optional TOTP keyring feature), release-tag status (old `v0.1.0` tag predates PR #1/#2 and no GitHub Release is published), and Android app deferral with the passed arm64 workspace compile probe.
- Use the exact CLI commands, options, defaults, exit codes, and field names from the implementation and [docs/cli.md](docs/cli.md). Do not present an unimplemented flag or live path as working.
- Avoid real homeserver names, credentials, tokens, private addresses, actual QR codes, or captured personal data in examples.
- Keep Markdown links relative and valid. Add new pages to the README documentation list when appropriate.
- Avoid draft markers and unverified release claims in committed docs. Track open work in issues or design records instead.

## Tests and test data

- Use synthetic payloads, generated temporary directories, and disposable test accounts or fixtures. The manual HTTP fixture in [examples/local-http-demo.sh](examples/local-http-demo.sh) is an example of synthetic data; never serve a home directory.
- Prefer deterministic fake clocks and seeded loss/reordering for core tests. Keep timing tests independent of real two-minute waits by injecting time.
- Use isolated homeserver and STUN/TURN fixtures for integration tests. Do not commit credentials, recordings, or logs with secrets or private addresses.
- Record only actual measurements and observations. If a platform or provider path cannot be exercised, label it pending. Live-gated tests must remain ignored unless credentials and disposable peers are explicitly supplied outside CI.

## Security and privacy

Do not include secrets, tokens, private homeserver names, or personal data in commits, issues, or test fixtures. Logging and diagnostics must stay redacted: no tokens, device codes, passphrases, SDP, raw payloads, or persistent private addresses. Changes affecting credential storage, passphrase unlock/restore, local IPC permissions, approval flows, socket binds, DNS handling, source restrictions, or network policy need extra review against [docs/security.md](docs/security.md) and [docs/authentication.md](docs/authentication.md). The passphrase-encrypted file store is self-contained and not a reviewed AEAD/keyring design; do not silently weaken its fail-closed behavior or add plaintext fallbacks.

## Release and packaging expectations

A release must provide a matching source archive, notices, build instructions, checksums, and license metadata as required by the MPL-2.0 and third-party licenses. Binary distributions must include the covered source and applicable upstream notices. Packaging is automated by `scripts/package-release.sh` and documented in [docs/release.md](docs/release.md), including deterministic source/binary/license archives, checksums, notices, and API-generated man page. Current PR #2 tree validation (I31 at PR #2 head `9b3dbca`/tree `7694c14`, merged main `f67a2e6`) is recorded in [docs/testing.md](docs/testing.md); final-binary live smoke is blocked by a locked local profile and deferred by the user, and the external pending gates in [docs/testing.md](docs/testing.md) remain open. The existing annotated unsigned `v0.1.0` tag is on pre-PR #1/#2 commit `43fda97` and its staged artifacts lack local-signaling/2FA; no new tag was created for merged main, and no published GitHub Release or artifact exists because asset upload is blocked. Do not publish a release artifact or tag until the controller decides on version/tag for the merged tree and completes the pending checks and publication steps in [docs/release.md](docs/release.md); do not move the existing tag. See [CHANGELOG.md](CHANGELOG.md).
