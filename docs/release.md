<!-- SPDX-FileCopyrightText: 2026 mxcat contributors -->
<!-- SPDX-License-Identifier: MPL-2.0 -->

# Release packaging

This page documents release preparation for the Linux v1 milestone. Packaging automation and the procedure are prepared here. PR #1 (local signaling) and PR #2 (optional TOTP 2FA, device display naming, OAuth refresh fix, SEC-FIX hardening, documentation) are merged into main at `f67a2e684709717479cf33dc5ca4ba8d2c806270` (tree `7694c14986d4fd2fd3ffceba3810df6871321693`, the same tree as PR #2 head `9b3dbcabbf975511eba217bb508c1ad50882b60b`). An annotated unsigned `v0.1.0` tag exists on earlier main commit `43fda972bf0cb49a4664d08ba8f108854ddbedb6` (tree `ddba0ad35b36c621cb560d81bf09491c2dc892ad`); that tag and the local artifacts staged from it predate PR #1 and PR #2, contain an eight-member/513-package workspace, and do not contain local-signaling or 2FA sources/features. No tag was moved or recreated. Local packaging and checksum verification completed for that old tag (source archive, Linux x86_64 binary archive, license bundle, man page, third-party notices, and `SHA256SUMS` staged outside git), and release binaries for the current tree were built separately outside git. GitHub release publication is blocked at the asset-upload endpoint: the Terok vault forwards API requests to `api.github.com` regardless of Host, so `uploads.github.com` asset uploads return 404/401, the draft release was rolled back, and no GitHub release (draft or published) or published artifact exists. Validation of the pre-PR #1/#2 code is historical I24 at main `e3a502501b97b4d4ba779aaa34e4b638cb9e0688` (tree `bfcb5e7e1099684400ba04c22e33b14562576aea`; the tagged `v0.1.0` commit `43fda97` is the subsequent documentation-only commit); current PR #2 tree validation is I31 plus the PR #2-head builds recorded in [testing](testing.md). Documented pending external gates remain limitations rather than claimed passes.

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

The default build enables the production Matrix SDK and WebRTC backends; local signaling and TOTP remain default-off Cargo features. The expected version line is `mxcat 0.1.0` for the current workspace version. The release binary is `target/release/mxcat` (or `target/<triple>/release/mxcat` when building with `--target`). Historical I24 validation at pre-PR #1/#2 main `e3a502501b97b4d4ba779aaa34e4b638cb9e0688` (tree `bfcb5e7e1099684400ba04c22e33b14562576aea`) produced the old tag's binary SHA-256 `2c0206e64c0db1a6aca864ff549e75df77fea04c84ae0f9513921025a43ab999` (96,828,920 bytes) and passed the 24-check release smoke (`FAILURES=0`). Current PR #2 code tree `7694c14986d4fd2fd3ffceba3810df6871321693` (PR #2 head `9b3dbcabbf975511eba217bb508c1ad50882b60b`, identical to merged main `f67a2e684709717479cf33dc5ca4ba8d2c806270`) was built in release mode on `fwk394`, with identical SHA-256 copies staged locally and on `hal`: default SHA-256 `e627e85fad9c48938234291ab6b088c0011a2649ad7de9460f9764c87e078ea4` (98,686,296 bytes) and `--all-features` SHA-256 `f046fc4e71b14add58f0572618235a7fa5c36fa2d1ab3d6c937a362f7d01c546` (106,573,104 bytes). Both report `mxcat 0.1.0`; surface checks verified `login --help` includes `--device-name <NAME>`, `2fa --help` lists the feature-gated TOTP subcommands, and `listen`/`connect --help` include the local-signaling flags. These new binaries are staged outside git and have not been packaged under a new tag or published.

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

Archives are deterministic: members are sorted, ownership is `0:0`, names are empty, tar mtimes use the release commit timestamp, file modes normalize to `0644`/`0755`, and gzip headers use mtime zero and no file name. The script rejects archive paths under `.git`, `target`, `tmp`, or `dist` and rejects likely secret filenames. The existing staged `v0.1.0` artifacts were built from tag commit `43fda972bf0cb49a4664d08ba8f108854ddbedb6` (pre-PR #1/#2) and therefore do not contain the local-signaling or 2FA additions (`mxcat-local`, `mxcat-totp`, `docs/local-signaling.md`, `docs/2fa.md`, `tests/local-signaling/`, `tests/2fa/`, `scripts/local-signaling-matrix.sh`, `scripts/2fa-matrix.sh`, `scripts/2fa-leak-scan.sh`, `examples/local-signaling/`, or `examples/2fa/`). Packaging a source ref from the merged PR #1/#2 tree includes those tracked files: the local-signaling documentation and disposable `tests/local-signaling/` fixture/harness scripts and sanitized JSON plan, `scripts/local-signaling-matrix.sh`, and `examples/local-signaling/`; and the 2FA documentation and synthetic `tests/2fa/` fixtures, matrix/harness scripts, `scripts/2fa-matrix.sh`, `scripts/2fa-leak-scan.sh`, and `examples/2fa/`. The 2FA fixtures contain only public synthetic RFC 6238 vectors, clearly marked test-only passphrases and URI templates, with no generated passphrases, seeds, codes, URIs, QR images, certificates, or private keys. Runtime and CLI TOTP enrollment and enforcement are implemented behind the optional non-default `totp-v1` Cargo feature, and local signaling behind the non-default `local-signaling` feature, so a default release build keeps both unavailable and makes no claim that `2fa` commands, TOTP enforcement, or local-signaling modes are enabled in that binary. Fixture material is created only at runtime in temporary directories and none of it is packaged.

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

## Tag and publication status

PR #1 and PR #2 are merged into main at `f67a2e684709717479cf33dc5ca4ba8d2c806270`
(tree `7694c14986d4fd2fd3ffceba3810df6871321693`, the same tree as PR #2 head
`9b3dbcabbf975511eba217bb508c1ad50882b60b`). The existing `v0.1.0` tag and its
staged artifacts are older than those merges; no GitHub release has been
published.

1. The existing annotated unsigned `v0.1.0` tag is object
   `1fe554f11fd5c62087658a90b28e87dec5e19446`, pointing to commit
   `43fda972bf0cb49a4664d08ba8f108854ddbedb6` (tree
   `ddba0ad35b36c621cb560d81bf09491c2dc892ad`). That commit predates PR #1
   (local signaling) and PR #2 (optional TOTP 2FA, device naming, OAuth refresh
   fix, SEC-FIX hardening, documentation); its workspace has eight members and
   513 locked packages. The tag is unsigned because no configured GPG/SSH
   signing key was available. Leave the tag and existing staged artifacts
   untouched unless the controller decides on a new version or re-tag; do not
   move or reuse it.
2. Current PR #2 tree validation (I31, `fwk394` with the documented IPv6
   `--skip e15`): workspace default 703 passed/0 failed/5 ignored and
   all-features 789/0/8; runtime default 232, `totp-v1` 272, combo/all-features
   288; CLI 72 default / 86 `totp-v1` / 76 `local-signaling` / 90
   all-features; `mxcat-totp` 48; core 72; protocol 60; RTC 39 default / 58
   `webrtc-backend`; matrix `--features sdk` 63 passed/4 ignored; `reuse lint`
   350/350; gitleaks 8.30.1 0 leaks; check-docs 23 Markdown/33 metadata;
   all-features clippy, fmt, rustdoc, cargo deny root+fuzz, Rust 1.96
   all-features check, fixture self-checks, and `git diff --check` passed. PR #2
   head CI run `50514344098` passed 20/20 jobs on the same tree. The post-merge
   main push CI run `50530196365` recorded one timing-sensitive
   `login_cli_ctrl_c_cancels_pending_flow_with_exit_130` failure; a separate fix
   branch exists and green main CI is not claimed here.
3. Historical I24 validation at pre-PR #1/#2 main
   `e3a502501b97b4d4ba779aaa34e4b638cb9e0688` (tree
   `bfcb5e7e1099684400ba04c22e33b14562576aea`) and the old tag's release-binary
   smoke (SHA-256
   `2c0206e64c0db1a6aca864ff549e75df77fea04c84ae0f9513921025a43ab999`,
   96,828,920 bytes, 24 checks, `FAILURES=0`) describe only the pre-PR #1/#2
   tree. Current-tree release builds at `7694c14` are default SHA-256
   `e627e85fad9c48938234291ab6b088c0011a2649ad7de9460f9764c87e078ea4`
   (98,686,296 bytes) and all-features SHA-256
   `f046fc4e71b14add58f0572618235a7fa5c36fa2d1ab3d6c937a362f7d01c546`
   (106,573,104 bytes); surface checks passed, and a live final-binary smoke
   remains pending and is not claimed as passed.
4. The old tag was checked out with a clean worktree and
   `scripts/package-release.sh --version v0.1.0 --source-ref v0.1.0 --output-dir dist`
   built the old release binary (`2c0206e6...`) and staged deterministic
   artifacts; a rerun produced identical `SHA256SUMS`. Those artifacts do not
   include local-signaling or 2FA files and are not a current-tree release.
   `sha256sum -c SHA256SUMS`, archive membership and exclusions, man-page
   rendering, notices and license contents, commit/tag identity, and
   source-availability links were verified for the old staged artifacts.
5. GitHub release publication is blocked: creating a draft release worked, but
   asset upload to `uploads.github.com` returned HTTP 404/401 because the vault
   HTTP socket forwards all requests to `api.github.com` regardless of Host and
   GraphQL has no asset-upload mutation. The draft was rolled back; API
   readback confirms zero releases (no `v0.1.0` release, zero drafts). The
   uploads route is still unusable; do not claim it works. Verified old-tag
   artifacts remain staged outside git, and current-tree binaries remain
   staged outside git as unreleased evidence.
6. The packaging script itself never tags, pushes, or publishes; publication
   still requires controller approval, a decision on version/tag for the merged
   main tree (the existing `v0.1.0` tag is left untouched by default), and a
   working asset-upload route.

## Preparation validation note

The packaging flow was validated during release-preparation work without
publishing: script syntax/help/dry-run, packaging a committed preparation tree
with an earlier verified Linux release binary, deterministic reruns,
`sha256sum -c`, archive member inspection, man-page rendering through the CLI
API, `bash scripts/check-docs.sh`, `reuse lint`, and `git diff --check`.
Historical I24 validation at pre-PR #1/#2 main `e3a5025` rebuilt and
smoke-checked the old release binary (`2c0206e6...`, 96,828,920 bytes) and the
man-page example. Local packaging of the tagged `v0.1.0` commit (`43fda97`)
completed and checksum verification passed, but those artifacts predate PR #1
and PR #2. Current-tree release binaries (`e627e85f...` default and
`f046fc4e...` all-features) are staged outside git; packaging a new release
from merged main requires a controller version/tag decision and remains
unpublished, and GitHub release asset publication remains blocked.
