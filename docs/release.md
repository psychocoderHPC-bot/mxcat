<!-- SPDX-FileCopyrightText: 2026 mxcat contributors -->
<!-- SPDX-License-Identifier: MPL-2.0 -->

# Release packaging

This page documents release preparation for the Linux v1 milestone. Packaging automation and the procedure are prepared here. The existing annotated unsigned `v0.1.0` tag and the local artifacts staged from it predate local signaling and TOTP, have not been moved or recreated, and no GitHub Release or published artifact exists; release asset upload is currently blocked.

## Scope and release requirements

Every release must provide:

- a tagged source archive with matching build instructions and source availability;
- third-party notices and applicable license texts, including MPL-2.0, `libsqlite3-sys` MIT, the bundled SQLite public-domain notice, and upstream Apache NOTICE material;
- a Linux release binary artifact and an installed `mxcat(1)` man page;
- SHA-256 checksums covering the published files.

A software bill of materials is not required, so packaging does not generate one. `reuse lint` checks repository metadata; it does not replace the binary notice audit in this procedure.

## Prerequisites

Use a clean Linux checkout of the release commit with the toolchain and native build prerequisites from [CONTRIBUTING.md](../CONTRIBUTING.md) and [dependencies](dependencies.md). The packaging script additionally requires `git`, `python3` (standard library only; Python 3.8 or newer), `sha256sum`, `tar`, `cargo`, and `rustc`. Registry sources used to collect dependency license files must be present; run `cargo fetch --locked` first when the local Cargo cache is cold.

## Build the release binary

From the release commit:

```bash
cargo build --release --locked -p mxcat-cli --bin mxcat
# Built source artifact path (not an installed binary); for user invocation use
# `mxcat` after `cargo install` or packaged installation below.
./target/release/mxcat --version
```

The default build enables the production Matrix SDK and WebRTC backends; local signaling and TOTP remain default-off Cargo features. The expected version line is `mxcat 0.1.0` for the current workspace version. The release binary is `target/release/mxcat` (or `target/<triple>/release/mxcat` when building with `--target`). A default release binary parses the full CLI model but omits the feature-gated runtime/authorization implementation for `2fa` commands, TOTP enforcement, and local-signaling modes; it rejects them fail-closed. Build with the corresponding features only if you intentionally want those surfaces in a binary, and document the feature set with any artifact you distribute.

When packaging a feature-enabled binary, pass the same feature selection to `scripts/package-release.sh` with `--features FEATURES` or `--all-features`. The script forwards that selection to the binary build, the man-page generation example, `cargo metadata`, and the `cargo tree` dependency graph used for `THIRD-PARTY-NOTICES.md` and the license bundle. A default-feature package contains only default release dependencies, while an all-features package includes additional optional crates from the enabled local-signaling and TOTP features, such as `totp-rs`, `qrcode`, `argon2`, `keyring`, `mdns-sd`, and `zbus`. The script cannot inspect the feature set of a binary supplied with `--binary`; pass the matching `--features` or `--all-features` explicitly, or the packaged man page and notices will not match that binary. Use a separate output directory per target and feature set because artifact names include the target triple but not the feature selection.

## Run the packaging script

`scripts/package-release.sh` prepares all artifacts in one output directory. It defaults the version to `[workspace.package].version` in `Cargo.toml`, requires a clean worktree, requires an exact Git tag matching the requested version, verifies that the checked-out `HEAD` and the tagged `Cargo.toml` match the requested version, and builds the release binary unless an existing binary is supplied.

After the controller updates `[workspace.package].version` and creates the new release tag on the integrated release commit (for example `v0.2.0`; create the tag first and do not move or reuse the existing `v0.1.0` tag):

```bash
# Replace v0.2.0 with the new release tag, which must already exist.
RELEASE_TAG=v0.2.0
git switch --detach "$RELEASE_TAG"
scripts/package-release.sh --version "$RELEASE_TAG" --output-dir dist
```

To package an already-built binary and verify its SHA-256:

```bash
# Replace v0.2.0 with the new release tag, which must already exist.
RELEASE_TAG=v0.2.0
cargo build --release --locked -p mxcat-cli --bin mxcat
# Packaging input from the source build above (not installed usage).
BIN="$PWD/target/release/mxcat"
SHA="$(sha256sum "$BIN" | cut -d' ' -f1)"
scripts/package-release.sh --version "$RELEASE_TAG" --binary "$BIN" --binary-sha256 "$SHA" --output-dir dist
```

For a feature-enabled binary, build with the same Cargo feature selection and pass it to the script, for example `cargo build --release --locked --all-features -p mxcat-cli --bin mxcat` followed by `--all-features` and a separate output directory such as `--output-dir dist-all-features`.

Pre-release preparation without a tag must opt in explicitly and must not be published:

```bash
scripts/package-release.sh --version 0.1.0 --source-ref HEAD --allow-untagged --output-dir /tmp/mxcat-package-preview
```

Other options:

- `--target TRIPLE` selects the Linux target (default `x86_64-unknown-linux-gnu`). Only `x86_64` or `aarch64` triples matching `<arch>-<vendor>-linux-gnu` or `<arch>-<vendor>-linux-musl` are accepted; malformed or non-Linux targets fail before artifacts are created.
- `--features FEATURES` and `--all-features` select Cargo features for the binary build, man-page generation, metadata, dependency tree, and notices; they are mutually exclusive. When supplying `--binary`, pass the feature selection that matches how the binary was built.
- `--runner COMMAND` runs the target binary through an emulator or compatibility runner for the `--version` and `--help` checks, for example `--runner "qemu-aarch64-static -L /usr/aarch64-linux-gnu"`. Commands are split on whitespace without shell evaluation.
- `--allow-dirty` permits a dirty worktree for local preparation; archives still use the committed source ref, while build, man page, and notices use the worktree. Do not use this option for a release.
- `--dry-run` validates arguments, source ref, version, and binary choice and prints the plan without building or writing files.
- `--force` writes into a non-empty output directory.
- `--help` lists all options and artifacts.

When `--target` differs from the `rustc` host target, the script checks the ELF architecture and skips executing the binary for `--version` and `--help` unless `--runner` is supplied; it never tries to execute a foreign-architecture binary on the host. The script refuses a dirty tree, a missing tag, a commit that differs from the checked-out `HEAD`, a version mismatch between the requested version, the tag, and `Cargo.toml`, a binary whose `--version` does not match when it is executed (on the host target or through `--runner`), a binary with the wrong Linux ELF architecture, and a supplied binary whose SHA-256 does not match `--binary-sha256`. It does not create tags, push branches, or publish a GitHub release.

## Artifacts

The output directory contains:

| File | Contents |
|---|---|
| `mxcat-<version>.tar.gz` | Target-neutral source archive from tracked files at the release commit with top-level `mxcat-<version>/`. Includes tracked `LICENSE`, `LICENSES/MPL-2.0.txt`, `REUSE.toml`, `README.md`, `CONTRIBUTING.md`, `docs/release.md`, `Cargo.toml`, and `Cargo.lock`. Target-specific dependency notices and license files are in the per-target files below. |
| `mxcat-<version>-<target>.tar.gz` | Target-specific binary package with `bin/mxcat`, `share/man/man1/mxcat.1`, and `share/doc/mxcat/` containing `README.md`, `docs/release.md`, `LICENSE`, `LICENSES/`, and `THIRD-PARTY-NOTICES.md`. |
| `mxcat-<version>-licenses-<target>.tar.gz` | Standalone target-specific notice and license bundle with `THIRD-PARTY-NOTICES.md`, `LICENSE`, `LICENSES/MPL-2.0.txt`, and `LICENSES/third-party/`. |
| `mxcat.1` | Man page generated through `mxcat_cli::output::man_page()` by the `mxcat-cli` example `crates/mxcat-cli/examples/mxcat-man.rs`. |
| `THIRD-PARTY-NOTICES-<target>.md` | Generated target-specific third-party crate inventory for the selected feature set, license file list, canonical texts, SQLite public-domain notice, upstream NOTICE material, and the recorded feature selection. |
| `SHA256SUMS-<target>` | SHA-256 checksums for the five files above for that target in `sha256sum -c` format. |

Target-specific artifacts include the full target triple in their names, so packaging different Linux targets does not overwrite the binary archive, license bundle, notices, or checksum list. Artifact names do not include the feature selection, so use a separate output directory per target and feature set (or `--force` with a shared directory); the target-specific checksum file covers the shared target-neutral source archive and man page plus that target's files for the selected feature set.

Archives are deterministic: members are sorted, ownership is `0:0`, names are empty, tar mtimes use the release commit timestamp, file modes normalize to `0644`/`0755`, and gzip headers use mtime zero and no file name. The script rejects archive paths under `.git`, `target`, `tmp`, or `dist` and rejects likely secret filenames. A source archive from the current tree includes the local-signaling documentation, disposable fixture/harness scripts, sanitized JSON plan, and example identities under `tests/local-signaling/`, `scripts/local-signaling-matrix.sh`, and `examples/local-signaling/`; it also includes the TOTP documentation, synthetic `tests/2fa/` fixtures, matrix/harness scripts, `scripts/2fa-matrix.sh`, `scripts/2fa-leak-scan.sh`, and `examples/2fa/`. The TOTP fixtures contain only public synthetic RFC 6238 vectors, clearly marked test-only passphrases, and URI templates, with no generated passphrases, seeds, codes, URIs, QR images, certificates, or private keys. Fixture material is created only at runtime in temporary directories and none of it is packaged.

The existing staged `v0.1.0` artifacts were built from the earlier `v0.1.0` tag and therefore predate the local-signaling and TOTP additions (`mxcat-local`, `mxcat-totp`, `docs/local-signaling.md`, `docs/2fa.md`, `tests/local-signaling/`, `tests/2fa/`, `scripts/local-signaling-matrix.sh`, `scripts/2fa-matrix.sh`, `scripts/2fa-leak-scan.sh`, `examples/local-signaling/`, and `examples/2fa/`). They are not a current-tree release.

## Verify and install

Verify checksums, inspect archive members, and render the man page:

```bash
cd dist
VERSION=0.2.0  # substitute the actual release version
sha256sum -c SHA256SUMS-x86_64-unknown-linux-gnu
tar -tzf "mxcat-$VERSION.tar.gz" | head
tar -tzf "mxcat-$VERSION-x86_64-unknown-linux-gnu.tar.gz" | head
MANPAGER=cat man -l mxcat.1
```

Install the binary and man page from the extracted binary package:

```bash
VERSION=0.2.0  # substitute the actual release version
tar -xzf "mxcat-$VERSION-x86_64-unknown-linux-gnu.tar.gz"
sudo install -Dm755 -t /usr/local/bin "mxcat-$VERSION-x86_64-unknown-linux-gnu/bin/mxcat"
sudo install -Dm644 -t /usr/local/share/man/man1 "mxcat-$VERSION-x86_64-unknown-linux-gnu/share/man/man1/mxcat.1"
man mxcat
```

### Cargo install from a source checkout

For a source checkout without a packaged archive, install the binary directly with Cargo (no crates.io publication is involved):

```bash
cargo install --path crates/mxcat-cli --locked
mxcat --version
```

By default this installs `~/.cargo/bin/mxcat`; use `--root DIR` or set `CARGO_INSTALL_ROOT` to choose another prefix. The default features enable the production Matrix SDK and WebRTC backends. Add `--features totp-v1`, `--features local-signaling`, or both only when you intentionally want those optional surfaces, matching the feature-selection notes above. `cargo install` installs only the binary; it does not install the man page, license, or third-party notice bundle, so use the packaged archive for distribution or install those files separately.

## Notices and license basis

The notice bundle is generated from `cargo tree -p mxcat-cli --locked --target <triple> -e normal,build [--features FEATURES | --all-features]`, which resolves the actual normal and build dependency graph for the Linux release binary and selected feature set from `Cargo.lock`; dev-only and unselected optional or platform packages are excluded from that binary inventory. Default and `--all-features` bundles therefore differ: for example, all-features includes the optional local-signaling and TOTP dependency crates while the default bundle omits them. For each external package the script records the SPDX expression, source, repository, authors, and recursively collects every license, copying, notice, copyright, or unlicense file in the crates.io package tree into `LICENSES/third-party/<name>-<version>/`, preserving relative paths. Nested files such as `ring` `third_party/fiat/LICENSE`, `src/polyfill/once_cell/LICENSE-APACHE`, and `src/polyfill/once_cell/LICENSE-MIT` are included; symbolic links are rejected rather than followed.

Some crates.io packages omit a license file even though `Cargo.toml` declares a license expression. The script records that fact in each package entry and includes canonical license texts under `LICENSES/third-party/texts/` for license identifiers needed by those packages: MPL-2.0 from this repository, and MIT or Apache-2.0 reproduced verbatim from a dependency license file with its source package recorded in the generated notice file. The script fails if a needed license identifier has no available text rather than composing or guessing license text.

The bundle also includes:

- the bundled SQLite public-domain disclaimer quoted verbatim from `libsqlite3-sys` `sqlite3/sqlite3.c`, plus the `libsqlite3-sys` MIT license file;
- all upstream NOTICE files found in dependency packages, including `cfg_aliases` `NOTICES.md`;
- the MPL-2.0 canonical text and project source-availability statement.

Recheck `cargo deny check licenses`, `cargo deny check`, `reuse lint`, and dependency advisory status for every lockfile change, feature-set change, or release. If a dependency update adds a new license identifier without available text or changes the NOTICE set, review the generated `THIRD-PARTY-NOTICES-<target>.md` and the package entries for every feature set you distribute before release.

## Tag and publication procedure

1. The existing annotated unsigned `v0.1.0` tag points to an earlier commit before local signaling and TOTP; its workspace has eight members and 513 locked packages. The tag is unsigned because no configured GPG/SSH signing key was available. Create any new release tag first on the chosen integrated commit, after updating the workspace version, and leave the `v0.1.0` tag and existing staged artifacts untouched unless the controller decides on a new version; do not move or reuse `v0.1.0`.
2. Pack and verify the chosen release tree from a clean checkout of the intended tag or commit using `scripts/package-release.sh`; verify `sha256sum -c SHA256SUMS-<target>` for each target, archive membership and exclusions, man-page rendering, notices and license contents, tag identity, and source-availability links.
3. Publication requires controller approval, a decision on version and tag for the current tree (the existing `v0.1.0` tag is left untouched by default), and a working release asset-upload route. The packaging script itself never tags, pushes, or publishes.
4. **Current blocker:** release asset upload is blocked at the upload endpoint, and no GitHub Release (draft or published), matching source archive, binary package, checksum set, or notice bundle has been published. The existing v0.1.0 tag predates local signaling and TOTP and remains untouched. Do not claim a published release or published artifact until publication is completed and verified.

## Preparation validation note

The packaging flow was validated without publishing: script syntax, help, dry-run for default, `--features`, and `--all-features`, packaging a committed preparation tree with verified Linux release binaries, deterministic reruns, `sha256sum -c`, archive member inspection, man-page rendering through the CLI API, default versus `--all-features` notice bundles differing and including optional crates (385 vs 436 external crates in the validated snapshot), `bash scripts/check-docs.sh`, `reuse lint`, and `git diff --check`. Packaging and checksum verification completed for the tagged `v0.1.0` commit, but those artifacts predate local signaling and TOTP. Current-tree release builds remain unpublished; full release publication from the current tree requires a controller version/tag decision and working upload route, and remains unpublished.
