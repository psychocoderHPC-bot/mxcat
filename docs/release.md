<!-- SPDX-FileCopyrightText: 2026 mxcat contributors -->
<!-- SPDX-License-Identifier: MPL-2.0 -->

# Release packaging

This page documents release preparation for the Linux v1 milestone. Packaging automation and the procedure are prepared here; no release tag, GitHub release, or published artifact has been created yet. Final automated validation at main commit `e3a502501b97b4d4ba779aaa34e4b638cb9e0688` (tree `bfcb5e7e1099684400ba04c22e33b14562576aea`, I24) is complete and recorded in [testing](testing.md); the release controller creates the tag, packages the tagged commit, and publishes artifacts after the documented pending external gates are recorded as limitations rather than claimed as passed.

## Scope and release requirements

Design section 7 and section 10 step 6 require every release to provide:

- a tagged source archive with matching build instructions and source availability;
- third-party notices and applicable license texts, including MPL-2.0, `libsqlite3-sys` MIT, the bundled SQLite public-domain notice, and upstream Apache NOTICE material;
- a Linux release binary artifact and an installed `mxcat(1)` man page;
- SHA-256 checksums covering the published files.

The design does not require an SBOM, so packaging does not generate one. `reuse lint` checks repository metadata; it does not replace the binary notice audit in this procedure.

## Prerequisites

Use a clean Linux checkout of the release commit with the toolchain and native build prerequisites from [CONTRIBUTING.md](../CONTRIBUTING.md) and [dependencies](dependencies.md). The packaging script additionally requires `git`, `python3`, `sha256sum`, `tar`, `cargo`, and `rustc`. Registry sources used to collect dependency license files must be present; run `cargo fetch --locked` first when the local Cargo cache is cold.

## Build the release binary

From the release commit:

```bash
cargo build --release --locked -p mxcat-cli --bin mxcat
./target/release/mxcat --version
```

The default build enables the production Matrix SDK and WebRTC backends. The expected version line is `mxcat 0.1.0` for the current workspace version. The release binary is `target/release/mxcat` (or `target/<triple>/release/mxcat` when building with `--target`). At final main `e3a502501b97b4d4ba779aaa34e4b638cb9e0688` (tree `bfcb5e7e1099684400ba04c22e33b14562576aea`), `hal` and `fwk394` produced the identical release binary SHA-256 `2c0206e64c0db1a6aca864ff549e75df77fea04c84ae0f9513921025a43ab999` (96,828,920 bytes) and passed the 24-check release smoke (`FAILURES=0`).

## Run the packaging script

`scripts/package-release.sh` prepares all artifacts in one output directory. It defaults the version to `[workspace.package].version` in `Cargo.toml`, requires a clean worktree, requires an exact Git tag matching the requested version, verifies that the checked-out `HEAD` and the tagged `Cargo.toml` match the requested version, and builds the release binary unless an existing binary is supplied.

After the controller creates the final tag (for example `v0.1.0`) on the integrated release commit:

```bash
git switch --detach v0.1.0
scripts/package-release.sh --version v0.1.0 --output-dir dist
```

To package an already-built binary and verify its SHA-256:

```bash
cargo build --release --locked -p mxcat-cli --bin mxcat
BIN="$PWD/target/release/mxcat"
SHA="$(sha256sum "$BIN" | cut -d' ' -f1)"
scripts/package-release.sh --version v0.1.0 --binary "$BIN" --binary-sha256 "$SHA" --output-dir dist
```

Pre-release preparation without a tag must opt in explicitly and must not be published:

```bash
scripts/package-release.sh --version 0.1.0 --source-ref HEAD --allow-untagged --output-dir /tmp/mxcat-package-preview
```

Other options:

- `--target TRIPLE` selects the Linux target (default `x86_64-unknown-linux-gnu`).
- `--allow-dirty` permits a dirty worktree for local preparation; archives still use the committed source ref, while build, man page, and notices use the worktree. Do not use this option for a release.
- `--dry-run` validates arguments, source ref, version, and binary choice and prints the plan without building or writing files.
- `--force` writes into a non-empty output directory.
- `--help` lists all options and artifacts.

The script refuses a dirty tree, a missing tag, a commit that differs from the checked-out `HEAD`, a version mismatch between the requested version, the tag, and `Cargo.toml`, a binary whose `--version` does not match, a binary with the wrong Linux ELF architecture, and a supplied binary whose SHA-256 does not match `--binary-sha256`. It does not create tags, push branches, or publish a GitHub release.

## Artifacts

The output directory contains:

| File | Contents |
|---|---|
| `mxcat-<version>.tar.gz` | Source archive from tracked files at the release commit with top-level `mxcat-<version>/`, plus generated `THIRD-PARTY-NOTICES.md` and `LICENSES/third-party/`. Includes `LICENSE`, `LICENSES/MPL-2.0.txt`, `REUSE.toml`, `README.md`, `CONTRIBUTING.md`, `docs/release.md`, `Cargo.toml`, and `Cargo.lock`. |
| `mxcat-<version>-linux-<arch>.tar.gz` | Binary package with `bin/mxcat`, `share/man/man1/mxcat.1`, and `share/doc/mxcat/` containing `README.md`, `docs/release.md`, `LICENSE`, `LICENSES/`, and `THIRD-PARTY-NOTICES.md`. |
| `mxcat-<version>-licenses.tar.gz` | Standalone notice and license bundle with `THIRD-PARTY-NOTICES.md`, `LICENSE`, `LICENSES/MPL-2.0.txt`, and `LICENSES/third-party/`. |
| `mxcat.1` | Man page generated through `mxcat_cli::output::man_page()` by the `mxcat-cli` example `crates/mxcat-cli/examples/mxcat-man.rs`. |
| `THIRD-PARTY-NOTICES.md` | Generated third-party crate inventory, license file list, canonical texts, SQLite public-domain notice, and upstream NOTICE material. |
| `SHA256SUMS` | SHA-256 checksums for the five files above in `sha256sum -c` format. |

Archives are deterministic: members are sorted, ownership is `0:0`, names are empty, tar mtimes use the release commit timestamp, file modes normalize to `0644`/`0755`, and gzip headers use mtime zero and no file name. The script rejects archive paths under `.git`, `target`, `tmp`, or `dist` and rejects likely secret filenames. The tracked source archive also includes the local-signaling documentation, `tests/local-signaling/` fixture/harness scripts and sanitized JSON plan, `scripts/local-signaling-matrix.sh`, and `examples/local-signaling/`. The tracked source archive likewise includes the 2FA documentation and synthetic `tests/2fa/` fixtures, matrix/harness scripts, `scripts/2fa-matrix.sh`, `scripts/2fa-leak-scan.sh`, and `examples/2fa/`; these contain only public synthetic RFC 6238 vectors, clearly marked test-only passphrases and URI templates, with no generated passphrases, seeds, codes, URIs, QR images, certificates or private keys. Runtime and CLI TOTP enrollment and enforcement are implemented behind the optional non-default `totp-v1` Cargo feature, so the default release build keeps TOTP unavailable and makes no claim that `2fa` commands or TOTP enforcement are enabled in that binary. Fixture material is created only at runtime in temporary directories and none of it is packaged.

## Verify and install

Verify checksums, inspect archive members, and render the man page:

```bash
cd dist
sha256sum -c SHA256SUMS
tar -tzf mxcat-0.1.0.tar.gz | head
tar -tzf mxcat-0.1.0-linux-x86_64.tar.gz | head
MANPAGER=cat man -l mxcat.1
```

Install the binary and man page from the extracted binary package:

```bash
tar -xzf mxcat-0.1.0-linux-x86_64.tar.gz
sudo install -Dm755 -t /usr/local/bin mxcat-0.1.0-linux-x86_64/bin/mxcat
sudo install -Dm644 -t /usr/local/share/man/man1 mxcat-0.1.0-linux-x86_64/share/man/man1/mxcat.1
man mxcat
```

## Notices and license basis

The notice bundle is generated from `cargo tree -p mxcat-cli --locked --target <triple> -e normal,build`, which resolves the actual normal and build dependency graph for the Linux release binary from `Cargo.lock`; dev-only and unselected optional or platform packages are excluded from that binary inventory. For each external package the script records the SPDX expression, source, repository, authors, and copies every license, copying, notice, copyright, or unlicense file found in the crates.io package directory into `LICENSES/third-party/<name>-<version>/`.

Some crates.io packages omit a license file even though `Cargo.toml` declares a license expression. The script records that fact in each package entry and includes canonical license texts under `LICENSES/third-party/texts/` for license identifiers needed by those packages: MPL-2.0 from this repository, and MIT or Apache-2.0 reproduced verbatim from a dependency license file with its source package recorded in `THIRD-PARTY-NOTICES.md`. The script fails if a needed license identifier has no available text rather than composing or guessing license text.

The bundle also includes:

- the bundled SQLite public-domain disclaimer quoted verbatim from `libsqlite3-sys` `sqlite3/sqlite3.c`, plus the `libsqlite3-sys` MIT license file;
- all upstream NOTICE files found in dependency packages, including `cfg_aliases` `NOTICES.md`;
- the MPL-2.0 canonical text and project source-availability statement.

Recheck `cargo deny check licenses`, `cargo deny check`, `reuse lint`, and dependency advisory status for every lockfile change or release. If a dependency update adds a new license identifier without available text or changes the NOTICE set, review the generated `THIRD-PARTY-NOTICES.md` and the package entries before release.

## Final pending tag and publication steps (controller/I25)

Final automated validation and integration are complete at main
`e3a502501b97b4d4ba779aaa34e4b638cb9e0688` (tree
`bfcb5e7e1099684400ba04c22e33b14562576aea`, I24). The release tag and GitHub
release remain pending controller steps:

1. Confirm the integrated release commit is the final main commit (or a later
   controller-approved commit whose docs re-pin it) and that no release blocker
   is open.
2. On the final integrated commit, the repository gates from
   [CONTRIBUTING.md](../CONTRIBUTING.md) were run in I24: formatting, check,
   clippy default/all-features, tests, rustdoc, release build, `reuse lint`
   260/260, `cargo deny check` root and fuzz, `bash scripts/check-docs.sh`,
   gitleaks 8.30.1 exact CI command (0 leaks), systemd-analyze verify,
   benchmark dry-run, and `git diff --check`. Record live-path results and keep
   unavailable external gates labeled pending.
3. Release-binary automated smoke passed on both hosts; a live final-binary
   smoke is blocked by a locked local profile and deferred by the user, so keep
   that item pending and do not claim it passed.
4. Create and verify a signed tag `v0.1.0` on the final integrated commit. Do
   not move or reuse a published tag.
5. Check out the tag with a clean worktree and run
   `scripts/package-release.sh --version v0.1.0 --output-dir dist` (or supply
   the verified release binary with `--binary` and `--binary-sha256`).
6. Verify `sha256sum -c SHA256SUMS`, archive membership and exclusions, man-page
   rendering, notices and license contents, commit/tag identity, and
   source-availability links.
7. Publish the GitHub release from the controller side with the source archive,
   binary archive, license bundle, man page, `THIRD-PARTY-NOTICES.md`, and
   `SHA256SUMS`; include known limitations and pending external gates from
   [testing](testing.md) rather than claiming unverified paths work.
8. Push the tag and release only after the controller approves publication; the
   packaging script itself never tags, pushes, or publishes.

## Preparation validation note

The packaging flow was validated during release-preparation work without
publishing: script syntax/help/dry-run, packaging a committed preparation tree
with an earlier verified Linux release binary, deterministic reruns,
`sha256sum -c`, archive member inspection, man-page rendering through the CLI
API, `bash scripts/check-docs.sh`, `reuse lint`, and `git diff --check`. Final
I24 validation at main `e3a5025` rebuilt and smoke-checked the final release
binary (`2c0206e64c0db1a6aca864ff549e75df77fea04c84ae0f9513921025a43ab999`,
96,828,920 bytes) and the man-page example; packaging the tagged final commit
and publishing artifacts remain pending. These checks validate the packaging
automation; they do not create a release tag, publish artifacts, or replace
final validation of the tagged release commit.
