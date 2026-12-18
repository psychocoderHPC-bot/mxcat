<!-- SPDX-FileCopyrightText: 2026 mxcat contributors -->
<!-- SPDX-License-Identifier: MPL-2.0 -->

# Dependencies

This file records the reviewed dependency sources, pinned versions, resolved
features, license and advisory results, and the policy for changing the
protocol backends. It describes the locked graph committed in `Cargo.lock` for
the workspace at this revision. `Cargo.lock` is committed because mxcat builds
an application binary.

## Locked graph summary

The lockfile was generated with Rust 1.100.1 (`cargo generate-lockfile`) and
fetched with `cargo fetch --locked`. `Cargo.lock` uses format version 4 and
contains 509 package entries: the 7 workspace crates plus 502 external crates.
Every external package comes from the crates.io registry. There are no git,
path-external, vendored or local-registry dependencies.

Package counts differ by view because Cargo metadata includes target-specific
and optional lock entries, while `cargo tree` shows the selected host graph:

| View | Packages | Notes |
|---|---:|---|
| `Cargo.lock` | 509 | 7 workspace crates + 502 crates.io packages |
| `cargo metadata --locked` | 83 | default features, all target platforms |
| `cargo metadata --locked --all-features` | 509 | workspace optional backends enabled |
| `cargo metadata --locked --all-features --filter-platform aarch64-linux-android` | 464 | resolution only; Android does not compile or link yet |
| `cargo tree --locked` (host) | 72 | default features, 65 external crates |
| `cargo tree --locked --features mxcat-matrix/sdk` (host) | 315 | Matrix SDK backend only |
| `cargo tree --locked --features mxcat-rtc/webrtc-backend` (host) | 221 | WebRTC backend only |
| `cargo tree --locked --all-features` (host) | 390 | both optional backends |

## Reviewed sources and pinned versions

Workspace pins use exact versions for the two protocol backends
(`matrix-sdk =0.21.0`, `webrtc =0.21.4`) and semver ranges for the remaining
libraries. `Cargo.toml` and every crate manifest already used these versions;
no manifest dependency or feature change was needed to resolve the workspace.
The following are the principal resolved versions. Cargo.lock is authoritative.

| Component | Pinned version | License (declared) | Resolved features or role |
|---|---:|---|---|
| `matrix-sdk` | 0.21.0 | Apache-2.0 | `e2e-encryption`, `sqlite`, `rustls-aws-lc-rs`, `experimental-send-custom-to-device`; defaults disabled |
| `matrix-sdk-base` | 0.21.0 | Apache-2.0 | e2e encryption and custom to-device support |
| `matrix-sdk-common` | 0.21.0 | Apache-2.0 | SDK common types |
| `matrix-sdk-crypto` | 0.21.0 | Apache-2.0 | Olm/Megolm crypto state |
| `matrix-sdk-sqlite` | 0.21.0 | Apache-2.0 | state, event cache, media and crypto stores |
| `matrix-sdk-store-encryption` | 0.21.0 | Apache-2.0 | store encryption |
| `vodozemac` | 0.12.0 | Apache-2.0 | Matrix cryptographic primitives |
| `ruma` / `ruma-common` / `ruma-events` | 0.18.0 / 0.21.0 / 0.36.0 | MIT OR Apache-2.0 | Matrix types and API bindings |
| `webrtc` | 0.21.4 | MIT/Apache-2.0 | `runtime-tokio`, `crypto-ring`; defaults disabled |
| `rtc`, `rtc-dtls`, `rtc-crypto`, `rtc-ice`, `rtc-stun`, `rtc-turn`, `rtc-sctp`, `rtc-datachannel`, `rtc-sdp` | 0.21.4 | MIT/Apache-2.0 | WebRTC protocol stack; RTC crypto provider `crypto-ring` |
| `reqwest` | 0.13.5 | MIT OR Apache-2.0 | Matrix HTTP client with rustls; no native-tls |
| `hyper-rustls` / `tokio-rustls` | 0.27.11 / 0.26.6 | MIT OR Apache-2.0 / MIT OR Apache-2.0 | HTTPS integration for reqwest |
| `rustls` | 0.23.49 | MIT OR Apache-2.0 | Matrix TLS provider `aws-lc-rs`; WebRTC adds `ring` in the combined graph |
| `rustls-webpki` | 0.103.17 | ISC | certificate verification |
| `rustls-native-certs` / `rustls-platform-verifier` | 0.8.5 / 0.7.1 | MIT OR Apache-2.0 | platform trust store discovery |
| `aws-lc-rs` / `aws-lc-sys` | 1.20.0 / 0.48.0 | ISC AND (Apache-2.0 OR ISC) / compound permissive expression | Matrix rustls crypto provider; native C/C++/assembly library |
| `ring` | 0.17.14 | Apache-2.0 AND ISC | WebRTC `crypto-ring` provider; native C/assembly library |
| `libsqlite3-sys` / `rusqlite` | 0.40.0 / 0.43.0 | MIT / MIT | SQLite store; links system `sqlite3`, minimum 3.45.3, not bundled |
| `tokio` / `tokio-util` | 1.54.2 / 0.7.20 | MIT OR Apache-2.0 | async runtime and utilities |
| `serde` / `serde_json` | 1.0.230 / 1.0.157 | MIT OR Apache-2.0 | serialization |
| `toml` | 1.2.3+spec-1.1.0 | MIT OR Apache-2.0 | configuration parsing |
| `clap` | 4.6.10 | MIT OR Apache-2.0 | CLI parsing |
| `tracing` / `tracing-subscriber` | 0.1.45 / 0.3.24 | MIT | diagnostics |
| `thiserror` | 2.0.21 | MIT OR Apache-2.0 | error types |
| `bytes` | 1.12.2 | MIT | byte buffers |

The workspace manifest declares `rand`, `getrandom`, `sha2` and `hex` in
`[workspace.dependencies]` even though the scaffold crates do not use them yet.
Cargo reports these as unused workspace dependencies. The removed Go
implementations and the excluded Rust candidates do not appear in `Cargo.lock`.

## Feature decisions

### Matrix SDK

`mxcat-matrix` is the only crate that depends on `matrix-sdk`. Its manifest
declares:

```toml
matrix-sdk = { version = "=0.21.0", default-features = false, features = [
    "e2e-encryption",
    "sqlite",
    "rustls-aws-lc-rs",
    "experimental-send-custom-to-device",
] }
```

The resolved `matrix-sdk` node has exactly those four features. Its default
feature set includes `automatic-room-key-forwarding`; that feature is absent
from every resolved graph checked here, including the default, matrix-only,
combined Linux and Android-filtered metadata. No other dependency enables
`matrix-sdk` defaults. `qrcode` is not enabled; add it only when the adapter
implements SDK verification QR support. Rendering an OAuth verification URL as
a QR code does not require that feature.

The `sqlite` feature resolves `matrix-sdk-sqlite` with `crypto-store`,
`event-cache-store`, `media-store` and `state-store`. `bundled-sqlite` is not
enabled, so `libsqlite3-sys` resolves without `bundled` and links the system
SQLite library. It requires SQLite 3.45.3 or newer. The current container has
runtime `libsqlite3.so.0` 3.45.1 and no `sqlite3.pc` or `sqlite3.h`;
`cargo check -p mxcat-matrix --features sdk` still passed because the build
script fell back to `-lsqlite3` and check mode does not perform the final link.
T2b must provision `libsqlite3-dev` 3.45.3 or newer for a final link and runtime
check, or the project must decide explicitly to enable `bundled-sqlite` in the
workspace manifest. That decision is not changed by this lockfile task.

### WebRTC

`mxcat-rtc` is the only crate that depends on `webrtc` for normal builds. Its
manifest declares:

```toml
webrtc = { version = "=0.21.4", default-features = false, features = [
    "runtime-tokio",
    "crypto-ring",
] }
```

The resolved `webrtc` node has `runtime-tokio` and `crypto-ring`. The `rtc`
crate's dependency on `webrtc` 0.14 is a dev-dependency of `rtc` and is not part
of a consumer build. `crypto-aws-lc-rs` is not enabled for WebRTC.

### Resolved crypto and TLS providers

The Matrix backend uses `reqwest` 0.13.5 with the rustls features
`__rustls`, `__rustls-aws-lc-rs`, `__tls`, `rustls`, `rustls-no-provider`,
`gzip`, `http2` and `stream`. `hyper-rustls` 0.27.11 and `tokio-rustls` 0.26.6
resolve `aws-lc-rs`; `rustls` 0.23.49 resolves `aws-lc-rs`, `aws_lc_rs`, `std`
and `tls12` in the matrix-only host graph. It uses `aws-lc-rs` 1.20.0 backed by
`aws-lc-sys` 0.48.0. `rustls-platform-verifier` 0.7.1 and `rustls-native-certs`
0.8.5 supply the platform trust store. There is no `openssl`, `openssl-sys` or
`native-tls` crate. `openssl-probe` 0.2.2 is only a certificate-path probing
helper used by `rustls-native-certs`; it does not link OpenSSL.

The WebRTC backend resolves `rtc-crypto`, `rtc-dtls`, `rtc` and `webrtc` with
`crypto-ring`. That pulls `ring` 0.17.14 and enables the `ring` feature on
`rustls` 0.23.49 when the WebRTC backend is active. The RTC-only host graph does
not contain `aws-lc-rs`.

When both optional backends are enabled in one workspace build, the unified
graph contains both providers: `rustls` resolves `aws-lc-rs`, `aws_lc_rs`,
`ring`, `std` and `tls12`, and `rustls-webpki` resolves both `aws-lc-rs` and
`ring` features. Matrix HTTP selects `aws-lc-rs`; WebRTC uses `ring`. T2b must
verify the combined feature build and explicit provider selection, because
Cargo feature unification cannot turn either feature off once both backends are
linked.

### Native and transitive components

- `aws-lc-sys` 0.48.0 links the static native library
  `aws_lc_0_48_0_crypto` (Cargo `links` value `aws_lc_0_48_0`). It builds
  C/C++/assembly sources through `cmake` 0.1.58 and `cc` 1.15.0. The `rustls`
  `aws_lc_rs` feature enables `aws-lc-rs/prebuilt-nasm`; the feature is present
  in the resolved graph even though NASM is not required on this Linux host.
- `ring` 0.17.14 links `ring_core_0_17_14_` and builds C/assembly sources
  through `cc` 1.15.0.
- `libsqlite3-sys` 0.40.0 links the system `sqlite3` library and requires
  SQLite 3.45.3 or newer. No SQLCipher or OpenSSL variant is selected.
- No other system C library is linked. Pure-Rust crates such as `rustls`,
  `rustls-webpki`, `ruma`, `vodozemac`, `rtc-sctp`, `rtc-ice` and the
  serialization stack account for the rest of the graph.

Native build tools and system libraries must be present in CI and distribution
build images: a C/C++ compiler and CMake for AWS-LC, and a compatible system
SQLite development package when `sdk` is enabled without `bundled-sqlite`.
Android cross-compilation and arm64 linkage remain pending the Android
milestone and the T2b compile proof.

## Licenses and notices

`cargo deny check` reports `licenses ok` against the allow list in `deny.toml`.
All 502 external lock entries declare license metadata. No package is
copyleft-only and no package requires a license outside the allow list.

The main license families in the resolved graph are:

- `MIT OR Apache-2.0` for most crates, including the Tokio, reqwest,
  rustls/hyper-rustls/tokio-rustls and clap stacks.
- `Apache-2.0` for the Matrix SDK family and several supporting crates.
- `MIT`, `BSD-2-Clause`, `BSD-3-Clause`, `ISC`, `Zlib`, `0BSD`, `CC0-1.0`,
  `BSL-1.0`, `Unicode-3.0`, `Apache-2.0 WITH LLVM-exception` and
  `CDLA-Permissive-2.0` where applicable. `curve25519-dalek`,
  `ed25519-dalek`, `subtle` and `x25519-dalek` are BSD-3-Clause.
- `Apache-2.0 AND ISC` for `ring`; `ISC AND (Apache-2.0 OR ISC)` for
  `aws-lc-rs`; a compound permissive AND expression for `aws-lc-sys`.
- `MPL-2.0` for `as_variant`, `eyeball`, `eyeball-im`, `readlock` and
  `readlock-tokio`; `MPL-2.0+` for `imbl` and `imbl-sized-chunks`.
- Permissive choices in disjunctive expressions: `Unlicense OR MIT` for
  `aho-corasick`, `byteorder` and `memchr`; `MIT OR Apache-2.0 OR
  LGPL-2.1-or-later` for `r-efi`; `BlueOak-1.0.0 OR MIT OR Apache-2.0` for
  `anymap3`; `MIT/Apache-2.0` legacy expressions for the WebRTC `rtc` crates.
  None of these resolves to a copyleft-only obligation.

`cargo deny check licenses` emitted four `license-not-encountered` warnings for
allow-list entries not seen on the configured targets: `CDLA-Permissive-2.0`,
`NCSA`, `OpenSSL` and `Unicode-DFS-2016`. These are warnings only. The allow
list remains conservative; `CDLA-Permissive-2.0` appears on a cross-platform
lock entry (`webpki-root-certs` 1.0.12) that is not reached by the two Linux
targets configured in `deny.toml`.

The project is MPL-2.0. Cargo dependencies retain their original licenses and
SPDX attribution. For binary distributions, include the applicable upstream
license texts and required notices, including Apache-2.0 NOTICE material where
applicable, and make the corresponding source available as required by the
project license and the third-party licenses. REUSE lint verifies file
metadata for repository files; it does not replace the separate binary
packaging and notice audit required before release. No upstream source,
example, test fixture or header is copied into this repository.

## Security advisories, bans and sources

The T2a run used cargo-deny 0.22.3 with the repository `deny.toml`:

- `advisories ok`: no RUSTSEC advisory was reported for the locked graph. The
  `advisories.ignore` list is empty. The advisory database changes over time,
  so CI must rerun this gate on every change.
- `bans ok`: no banned crates; `multiple-versions` is set to `warn` and
  `wildcards` to `allow`. cargo-deny reported 20 duplicate-crate warnings on
  the configured Linux targets: `aead`, `aes`, `base64`, `block-buffer`,
  `cipher`, `cpufeatures`, `crypto-common`, `ctr`, `digest`, `getrandom`,
  `hmac`, `inout`, `pem`, `rand`, `rand_core`, `sha2`, `syn`, `synstructure`,
  `thiserror` and `thiserror-impl`. They come mainly from the older crypto and
  procedural-macro stack pulled by `webrtc`/`rtc` 0.21.4 alongside the newer
  stack used by `matrix-sdk` 0.21.0. The lockfile has 36 crate names with more
  than one version when all cross-platform and optional entries are counted.
  These warnings do not fail the policy.
- `licenses ok`: results are described above.
- `sources ok`: `unknown-registry` and `unknown-git` are denied; only
  `https://github.com/rust-lang/crates.io-index` is allowed and `allow-git` is
  empty. All third-party packages are crates.io registry packages.

## Candidates kept outside the build

The following reviewed candidates stay out of `Cargo.lock`, the binary and the
build graph:

- **rustrtc 0.6.17** (MIT, reviewed at revision `7a12786b...`): reserved as a
  possible alternative backend, not built. Its `DataChannel` implementation
  creates an unbounded internal event channel, so peak memory, cancellation and
  provider compatibility would need measurement before adoption. Reconsider
  only if the preferred adapter fails a required test; compare identical
  workloads, measured peak memory, cancellation, provider compatibility and
  Android linkage. Keep one backend in production.
- **RPort** (MIT client manifest, reviewed at revision `7f3d3166...`): study
  only. It depends on rustrtc and carries its own DTLS signaling and
  known-hosts logic. Its TCP worker and client channel setup use unbounded
  queues; its empty-message EOF convention and loop exit close both directions
  and do not satisfy half-close and bounded-memory requirements. The small
  project-specific stream state machine is implemented in mxcat instead.
  Copying any source file would require a separate copyright and permission
  notice; a package declaration alone is not sufficient provenance.
- **rtc2tcp** (Unlicense, reviewed at revision `33b8f8e6...`): design reference
  only. It is Go and is not shipped, ported, linked or invoked. Its bridge
  closes both endpoints on a TCP read termination, including EOF, which can
  discard a response after a request half-close.
- **RTCTunnel** (MIT, reviewed at revision `0c018ec8...`): design reference
  only. It is Go, is not shipped, ported, linked or invoked, and its broker is
  not a dependency. Its loopback-first default remains a design principle.

## Minimum supported Rust version

The workspace uses edition 2024 and Cargo resolver 3. `Cargo.toml` does not yet
set `[workspace.package] rust-version`. The highest explicit `rust-version`
among the resolved packages is **1.96**:

- `matrix-sdk`, `matrix-sdk-base`, `matrix-sdk-common`, `matrix-sdk-crypto`,
  `matrix-sdk-sqlite`, `matrix-sdk-indexeddb`,
  `matrix-sdk-store-encryption` 0.21.0 and `vodozemac` 0.12.0 declare 1.96.
- `rusqlite` 0.43.0, `uuid` 1.29.3, `konst` 0.4.3, `ruma-signatures` 0.23.0
  and related Ruma crates declare 1.89.
- `libsqlite3-sys` 0.40.0 declares 1.88; `tokio` 1.54.2 declares 1.85.

The candidate minimum **1.96.0** recorded by T1 is consistent with these
declarations, and the lockfile contains no package declaring a higher minimum.
The lockfile was generated with stable Rust 1.100.1 and this container has only
the stable 1.100.1 toolchain. A build and test run on Rust 1.96.0, and adding
`rust-version = "1.96"` to the workspace after that run passes, remain pending
for T2b/CI. The minimum-rust CI job currently names 1.96.0.

## Benchmark and backend-change policy

The pinned versions and lockfile are the baseline. Do not track branches or
silently update either backend.

- A `matrix-sdk` version or feature change requires rerunning the full lock and
  policy gates, including `cargo tree --locked -e features -i matrix-sdk`, and
  confirming that `automatic-room-key-forwarding` remains absent from every
  resolved graph. Any feature that could restore room-key forwarding, plaintext
  delivery or room-based fallback blocks the change.
- A WebRTC backend change or second backend requires a documented requirement
  and security review, source and manifest review at an exact revision, a
  license and provenance update, a new lockfile, `cargo deny check`, `reuse
  lint`, Linux and Android arm64 link probes, and loopback plus controlled
  network measurements. Compare setup p50/p95, first-byte time, sustained
  throughput, measured peak memory or high-water mark, CPU use, open file
  descriptors, cancellation and teardown behavior, and provider compatibility
  against identical workloads. Publish only measured results. A second backend
  does not ship in production; rustrtc is reconsidered only if webrtc-rs fails
  a required test.
- Any dependency update must keep the pinned backend versions exact, preserve
  MPL-2.0 and upstream notices, pass advisories, bans, licenses and sources
  checks, and update this document with the actual resolved versions and
  results.

## Commands used

Run from the workspace root during T2a with Rust 1.100.1, cargo-deny 0.22.3 and
reuse 6.3.0:

```bash
cargo generate-lockfile
cargo fetch --locked
cargo metadata --locked --format-version 1
cargo metadata --locked --all-features --format-version 1
cargo metadata --locked --format-version 1 --features mxcat-matrix/sdk
cargo metadata --locked --format-version 1 --features mxcat-rtc/webrtc-backend
cargo metadata --locked --all-features --filter-platform aarch64-linux-android --format-version 1
cargo tree --locked -e features -i matrix-sdk
cargo tree --locked --features mxcat-matrix/sdk -e features -i matrix-sdk
cargo tree --locked --features mxcat-rtc/webrtc-backend -e features -i webrtc
cargo tree --locked --all-features -e features -i matrix-sdk
cargo tree --locked --all-features -e features -i webrtc
cargo tree --locked --all-features -e features -i rustls
cargo tree --locked --all-features -e features -i aws-lc-rs
cargo tree --locked --all-features -e features -i ring
cargo tree --locked --all-features -e features -i libsqlite3-sys
cargo tree --locked -d
cargo tree --locked --all-features -d
cargo check --workspace --locked
cargo check -p mxcat-matrix --features sdk --locked
cargo check -p mxcat-rtc --features webrtc-backend --locked
cargo clippy --workspace --all-targets --locked -- -D warnings
cargo fmt --all -- --check
cargo test --workspace --locked
cargo deny check
reuse lint
git diff --check
```

The default `cargo tree --locked -e features -i matrix-sdk` reports that no
such package is selected because the optional `sdk` feature is off, and default
`cargo tree --locked -d` reports nothing. The feature-scoped tree commands show
the resolved features listed above.

Results: lock generation and locked fetch succeeded; default and feature-scoped
checks, clippy, formatting, workspace tests (3 unit tests plus doc-test
harnesses), REUSE lint, cargo deny and diff checking passed. The only warnings
were Cargo manifest warnings for unused dependencies in the scaffold crates and
the unused workspace dependencies noted above. Full workspace builds with both
backends enabled, release binary linking, the Rust 1.96.0 toolchain run and
Android arm64 compilation and linkage are pending T2b and the Android
milestone.
