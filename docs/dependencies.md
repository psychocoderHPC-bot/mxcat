<!-- SPDX-FileCopyrightText: 2026 mxcat contributors -->
<!-- SPDX-License-Identifier: MPL-2.0 -->

# Dependencies

This file records the reviewed dependency sources, pinned versions, resolved
features, license and advisory results, and the policy for changing the
protocol backends. It describes the locked graph committed in `Cargo.lock` for
the workspace at this revision. `Cargo.lock` is committed because mxcat builds
an application binary.

## Locked graph summary

The lockfile was generated with Rust 1.100.1 (`cargo generate-lockfile`) in
T2a and updated in T2b for the bundled SQLite feature and the feasibility
crate. The current `Cargo.lock` uses format version 4 and contains 569 package
entries: 10 workspace packages (nine `mxcat-*` crates plus
`mxcat-feasibility`) and 559 external crates. T2b's update added only the `cc`
build dependency to `libsqlite3-sys` and the `mxcat-feasibility` workspace
package; later milestones added the CLI completion/man-page crates
`clap_complete` 4.6.12, `clap_mangen` 0.3.4 and `roff` 1.1.1, a workspace
path edge from `mxcat-matrix` to `mxcat-protocol`, the PR #1 local signaling
addition (`mxcat-local` plus `flume` 0.12.0, `if-addrs` 0.15.0, `mdns-sd`
0.23.1, `socket-pktinfo` 0.4.3, and `spin` 0.9.9 for the optional Linux mDNS
adapter), and the PR #2 optional TOTP addition (`mxcat-totp` plus `totp-rs`
6.0.0, `qrcode` 0.15.0, `chacha20poly1305` 0.11.0, `argon2` 0.6.0, `hkdf`
0.13.0, `data-encoding` 2.11.1, `constant_time_eq` 0.4.2, the optional Linux
`keyring` 4.2.0 stack, and dev-dependency `rqrr` 0.11.0). The pre-PR #1/#2
`v0.1.0` tag lockfile has 513 entries (8 workspace packages + 505 external).
No pinned external backend version changed. Every external package comes from
the crates.io registry. There are no git, path-external, vendored or
local-registry dependencies.

Package counts differ by view because Cargo metadata includes target-specific
and optional lock entries, while `cargo tree` shows the selected host graph.
The current `Cargo.lock` has 569 package entries: 10 workspace packages and
559 external crates.io packages. The remaining metadata/tree rows below are
T2b baseline snapshots measured on the earlier 510-entry lockfile (8 workspace
crates + 502 external) while the workspace still held scaffold crates; they
are retained as historical feasibility baseline and do not describe the current
graph.

| View | Packages | Notes |
|---|---:|---|
| `Cargo.lock` | 569 | current: 10 workspace packages + 559 crates.io packages (pre-PR #1/#2 `v0.1.0` tag lockfile: 513 entries = 8 + 505) |
| `cargo metadata --locked` | 84 | T2b snapshot: default features, all target platforms |
| `cargo metadata --locked --all-features` | 510 | T2b snapshot: optional backends and feasibility probe enabled |
| `cargo metadata --locked --all-features --filter-platform aarch64-linux-android` | 465 | T2b resolution only; Android compile probe result below |
| `cargo tree --locked` (host) | 73 | T2b snapshot: default features, 65 external crates |
| `cargo tree --locked --features mxcat-matrix/sdk` (host) | 316 | T2b snapshot: Matrix SDK backend only |
| `cargo tree --locked --features mxcat-rtc/webrtc-backend` (host) | 222 | T2b snapshot: WebRTC backend only |
| `cargo tree --locked --all-features` (host) | 391 | T2b snapshot: both optional backends and feasibility probe |

## Reviewed sources and pinned versions

Workspace pins use exact versions for the two protocol backends
(`matrix-sdk =0.21.0`, `webrtc =0.21.4`) and semver ranges for the remaining
libraries. T2b added the `bundled-sqlite` feature to the workspace `matrix-sdk`
declaration and added `tools/feasibility` as a workspace member. No pinned
backend version changed. The following are the principal resolved versions.
Cargo.lock is authoritative.

| Component | Pinned version | License (declared) | Resolved features or role |
|---|---:|---|---|
| `matrix-sdk` | 0.21.0 | Apache-2.0 | `e2e-encryption`, `sqlite`, `bundled-sqlite`, `rustls-aws-lc-rs`, `experimental-send-custom-to-device`; defaults disabled |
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
| `libsqlite3-sys` / `rusqlite` | 0.40.0 / 0.43.0 | MIT / MIT | SQLite store; bundled SQLite 3.54.1 compiled statically through `cc`, no system SQLite dependency |
| `cc` | 1.15.0 | MIT OR Apache-2.0 | C/assembly compiler driver for bundled SQLite, `ring` and AWS-LC |
| `tokio` / `tokio-util` | 1.54.2 / 0.7.20 | MIT OR Apache-2.0 | async runtime and utilities |
| `serde` / `serde_json` | 1.0.230 / 1.0.157 | MIT OR Apache-2.0 | serialization |
| `toml` | 1.2.3+spec-1.1.0 | MIT OR Apache-2.0 | configuration parsing |
| `clap` | 4.6.10 | MIT OR Apache-2.0 | CLI parsing |
| `tracing` / `tracing-subscriber` | 0.1.45 / 0.3.24 | MIT | diagnostics |
| `thiserror` | 2.0.21 | MIT OR Apache-2.0 | error types |
| `bytes` | 1.12.2 | MIT | byte buffers |

The workspace manifest declares `rand`, `getrandom`, `sha2` and `hex` in
`[workspace.dependencies]`. The implemented crates now use `getrandom`,
`sha2` and `hex`; `rand` remains declared in the workspace manifest without a
current crate dependency and Cargo may report it as unused. The removed Go
implementations and the excluded Rust candidates do not appear in `Cargo.lock`.
Later milestones did not change the pinned `matrix-sdk` or `webrtc` versions;
they rely on the existing `nix` 0.31.4, `clap_complete` 4.6.12,
`clap_mangen` 0.3.4 and `roff` 1.1.1 lock entries. `mxcat-runtime` enables
the existing `nix` 0.31.4 `time` feature for `ClockId::CLOCK_BOOTTIME`; this
adds no package or version and keeps `#![forbid(unsafe_code)]` without custom
FFI.

`tools/feasibility` is an original MPL-2.0 workspace crate (`mxcat-feasibility`)
with no default dependencies. Its non-default `backends` feature pulls the
workspace `matrix-sdk`, `webrtc` and `tokio` declarations. It adds no external
packages to the lockfile.

## Feature decisions

### Local signaling transport

`mxcat-local` is an original MPL-2.0 workspace crate dedicated to
Matrix-free local signaling. Its default feature set is empty; the optional
`mdns` feature is Linux-only and enables `mdns-sd = 0.23.1` with
`default-features = false` and `features = ["async"]`. The crate uses the
workspace `tokio`, `serde`, `serde_json`, `thiserror`, `getrandom`, `hex`,
`sha2`, and `rustls` declarations plus `tokio-rustls = 0.26.6`,
`rustls-pki-types = 1.16.0`, `x509-parser = 0.18.1`, and the existing
`nix = 0.31.4` (`net`, `user`). Its tests use `rcgen = 0.14.12` as a
dev-dependency for temporary identities; no Go dependency or second crypto
backend is introduced. The repository's disposable OpenSSL fixture scripts
under `tests/local-signaling/` generate keys and certificates only at runtime
under temporary directories and commit no key material. Local modes reject
inherited Matrix STUN/TURN defaults, and no Matrix credential or public
infrastructure lookup is needed. The default-off `mxcat-cli` `local-signaling` feature enables
`mxcat-runtime/local-signaling` and wires the local CLI/runtime tests and CI
jobs documented in [Local signaling](local-signaling.md).

### TOTP authentication adapter

`mxcat-totp` is an original MPL-2.0 workspace crate with no default features,
used only by the optional TOTP milestone. Its direct dependencies are pinned
in the workspace manifest: `totp-rs = 6.0.0` (`std`, `otpauth`, `zeroize`),
`qrcode = 0.15.0` (`std`), `chacha20poly1305 = 0.11.0`, `argon2 = 0.6.0`,
`hkdf = 0.13.0`, `secrecy = 0.10.3`, `zeroize = 1.9.2`,
`data-encoding = 2.11.1`, `constant_time_eq = 0.4.2`, plus existing workspace
`getrandom`, `sha2`, `serde`, `serde_json` and `thiserror` declarations. Its
optional Linux-only `keyring` feature resolves `keyring = 4.2.0` with `v1`
(and its `zbus`/`secret-service` Linux stack) only when enabled on a Linux
target; Android-filtered metadata must exclude those packages while including
`mxcat-totp`. `rqrr = 0.11.0` is a dev-dependency for local QR decoding in
crate tests. No Go component is added. `mxcat-totp` remains independent of
`mxcat-core`, `mxcat-runtime`, Matrix, terminal I/O and network code; runtime
and CLI wiring of the optional TOTP feature is gated behind the non-default
`totp-v1` Cargo feature and fails closed when disabled. The crate is
covered by the existing workspace `minimum-rust`, `reuse`, `deny` and
`android-arm64` jobs, and by the added `totp-v1-off`, `totp-v1-on`,
`totp-v1-gates` and `totp-v1-leak-scan` jobs in `.github/workflows/ci.yml`.
Synthetic fixtures under `tests/2fa/` commit no generated seeds, passphrases,
URIs, QR images or keys. See [2FA authentication](2fa.md) and
[2FA test infrastructure](../tests/2fa/README.md).

### Matrix SDK

`mxcat-matrix` is the only crate that depends on `matrix-sdk`. Its manifest
declares:

```toml
matrix-sdk = { version = "=0.21.0", default-features = false, features = [
    "e2e-encryption",
    "sqlite",
    "bundled-sqlite",
    "rustls-aws-lc-rs",
    "experimental-send-custom-to-device",
] }
```

The resolved `matrix-sdk` node has exactly those five features. Its default
feature set includes `automatic-room-key-forwarding`; that feature is absent
from every resolved graph checked here, including the default, matrix-only,
combined Linux and Android-filtered metadata. No other dependency enables
`matrix-sdk` defaults. `qrcode` is not enabled; add it only when the adapter
implements SDK verification QR support. Rendering an OAuth verification URL as
a QR code does not require that feature.

The `sqlite` feature resolves `matrix-sdk-sqlite` with `crypto-store`,
`event-cache-store`, `media-store` and `state-store`. The additional
`bundled-sqlite` feature enables `matrix-sdk-sqlite/bundled`, which resolves
`rusqlite/bundled`, `rusqlite/modern_sqlite`, `libsqlite3-sys/bundled`,
`libsqlite3-sys/bundled_bindings` and the `cc` build dependency.
`libsqlite3-sys` 0.40.0 therefore compiles its bundled SQLite 3.54.1
amalgamation (`sqlite3/sqlite3.c`, 9.58 MB) with `cc` instead of linking a
system `libsqlite3`. Its default `min_sqlite_version_3_45_3` feature still
resolves `pkg-config` and `vcpkg` build dependencies, but `build.rs` selects the
bundled branch before those probes. Builds and CI must leave
`LIBSQLITE3_SYS_USE_PKG_CONFIG` unset; setting it forces the system-library
path and restores the SQLite 3.45.3 header and library requirement. The local
container has no `sqlite3.h` or `sqlite3.pc` and only runtime
`libsqlite3.so.0` 3.45.1, so the project enables bundled SQLite for portable
Linux and CI builds.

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
`ring` features. Matrix HTTP uses `aws-lc-rs` through reqwest/hyper-rustls; the
WebRTC peer connection resolves `rtc::crypto::default_provider()` to the `ring`
provider under `crypto-ring`. T2b verified this combined graph and built it into
one release binary, where both providers remain enabled by Cargo feature
unification and both native libraries are linked. There is no `openssl`,
`openssl-sys` or `native-tls` crate in `Cargo.lock`.

### Native and transitive components

- `aws-lc-sys` 0.48.0 links the static native library
  `aws_lc_0_48_0_crypto` (Cargo `links` value `aws_lc_0_48_0`). It builds
  C/C++/assembly sources through `cmake` 0.1.58 and `cc` 1.15.0. The `rustls`
  `aws_lc_rs` feature enables `aws-lc-rs/prebuilt-nasm`; the feature is present
  in the resolved graph even though NASM is not required on this Linux host.
- `ring` 0.17.14 links `ring_core_0_17_14_` and builds C/assembly sources
  through `cc` 1.15.0.
- `libsqlite3-sys` 0.40.0 builds its bundled SQLite 3.54.1 amalgamation into a
  static library through `cc` 1.15.0. No SQLCipher, OpenSSL variant or system
  `sqlite3` library is selected.
- No other system C library is linked. Pure-Rust crates such as `rustls`,
  `rustls-webpki`, `ruma`, `vodozemac`, `rtc-sctp`, `rtc-ice` and the
  serialization stack account for the rest of the graph.

Native build tools and system libraries must be present in CI and distribution
build images: a C/C++ compiler and CMake for AWS-LC, and a C/C++ compiler for
bundled SQLite and `ring`. No system SQLite development package is required for
`sdk` builds with `bundled-sqlite`. The built release feasibility binary links
both crypto libraries and bundled SQLite statically; its only dynamic
dependencies are `libgcc_s`, `libm` and `libc` (see build and link evidence
below). Android cross-compilation and arm64 linkage remain part of the Android
milestone; the workspace `cargo check --workspace --all-features --locked
--target aarch64-linux-android` compile probe passed locally with NDK r27c and
the CI job repeats it, while Android app, JNI, APK linkage and runtime tests
remain pending.

## Build and link feasibility (T2b)

T2b proved full compile and link of the pinned Matrix and WebRTC feature
graphs and of a workspace release build with all features. This is build and
link feasibility only; it does not run a Matrix homeserver, TURN service, live
sync, device verification or network transfer tests. The measurements in this
section and the Android probe below are historical T2b/T2c records on the
earlier 510-entry lockfile and scaffold workspace; the workspace has since
replaced the scaffold with the implemented crates, and later validation is
recorded in [CHANGELOG.md](../CHANGELOG.md) and [README.md](../README.md).

`tools/feasibility` is the workspace crate `mxcat-feasibility`. Its default
feature set is empty, so ordinary default workspace builds stay light. The
non-default `backends` feature pulls the workspace `matrix-sdk`, `webrtc` and
`tokio` declarations. Its library references `matrix-sdk` through
`Client::builder().homeserver_url(...).sqlite_store(...).build()`, the
encryption handle, `ToDeviceMessage`, and the
`Client::send_encrypted_to_device` signature with `ToDeviceEventType`,
`DeviceIdOrAllDevices`, `Raw<AnyToDeviceEventContent>` and the failure-map
return type. It references `webrtc` through `MediaEngine::register_default_codecs`,
`register_default_interceptors`, `PeerConnectionBuilder` with an event handler,
the Tokio runtime, a loopback UDP bind and a 128 KiB data-channel send-buffer
limit, then a control data channel, SDP offer and local description. The probe
test and the `mxcat-feasibility` binary initialize a Matrix client with a
temporary SQLite store and a local WebRTC peer connection without network I/O.
On both hosts the test passed and the binary reported the client homeserver,
zero rooms, an SDP offer, send-buffer limit 131072 and channel id 0.

Hosts and clean-target build results (separate `CARGO_TARGET_DIR` per host,
`/usr/bin/time -v` in each row; peak RSS is the maximum resident set size of the
timed process tree):

- **fwk394**: Linux 5.15.0-208-generic, x86_64, 28 CPUs, 125 GiB RAM, container
  `337def6dbb2f`, rustc/cargo 1.100.1, gcc 13.3.0, cmake 3.28.3, runtime SQLite
  3.45.1 with no `sqlite3.h` or `sqlite3.pc`, cargo-deny 0.22.3, reuse 6.3.0.
  Target directory `/home/agent/mxcat-t2b/target-fwk394`.

  | Command | Result | Wall time | Peak RSS |
  |---|---|---:|---:|
  | `cargo build --release --locked -p mxcat-cli --bin mxcat` | pass | 9.07 s | 479,016 KiB |
  | `cargo check --workspace --all-features --locked` | pass | 55.65 s | 1,170,388 KiB |
  | `cargo test --workspace --all-features --locked` | pass | 1:29.91 | 2,719,408 KiB |
  | `cargo build --release --workspace --all-features --locked` | pass | 2:26.72 | 3,086,144 KiB |

  The release `mxcat-feasibility` binary also ran successfully on fwk394; its
  short run was logged without `/usr/bin/time`.

- **picongpu-bot-cli-m84rm (local)**: Ubuntu 24.04.5, Linux 6.17.0-1033-oem,
  x86_64, 14 CPUs, 30 GiB RAM, rustc/cargo 1.100.1, gcc 13.3.0, cmake 3.28.3,
  runtime SQLite 3.45.1 with no `sqlite3.h` or `sqlite3.pc`, cargo-deny
  0.22.3, reuse 6.3.0. Target directory
  `/tmp/alpaka-orchestration/mxcat-run/T2b/target-local`. Another unrelated
  Rust build ran concurrently on this shared local container during the
  measurements, so local wall times are conservative.

  | Command | Result | Wall time | Peak RSS |
  |---|---|---:|---:|
  | `cargo build --release --locked -p mxcat-cli --bin mxcat` | pass | 22.92 s | 472,756 KiB |
  | `cargo check --workspace --all-features --locked` | pass | 2:14.36 | 1,170,192 KiB |
  | `cargo test --workspace --all-features --locked` | pass | 3:05.51 | 2,718,772 KiB |
  | `cargo build --release --workspace --all-features --locked` | pass | 6:05.61 | 2,957,312 KiB |
  | release `mxcat-feasibility` run | pass | 0.41 s | 23,072 KiB |

Additional local gates all passed: `cargo fmt --all -- --check` (0.13 s),
`cargo clippy --workspace --all-targets --locked -- -D warnings` (9.99 s),
`cargo clippy --workspace --all-targets --all-features --locked -- -D warnings`
(1:25.52), `cargo deny check` (6.90 s) and `reuse lint` (1.24 s).

Both release binaries were inspected on both hosts:

- The T2b default `mxcat` binary is 428 KiB and dynamically links only
  `libgcc_s.so.1` and `libc.so.6`. At T2b it contained facade code and did not
  reference the backend libraries yet; later milestones replaced that facade
  with the production CLI/runtime composition.
- The all-features feasibility binary is 61 MiB and dynamically links only
  `libgcc_s.so.1`, `libm.so.6` and `libc.so.6`. It has no `libsqlite3`,
  `libssl` or `libcrypto` dynamic dependency. Counts of `nm -C` symbol matches
  are 298 for `sqlite3_`, 1685 for `aws_lc` and 115 for `ring_core`, confirming
  that the bundled SQLite and both crypto providers are linked into the final
  binary.
- `cargo test --workspace --all-features --locked` ran 18 test binaries and
  doc-test harnesses with 4 passing unit tests (the T2b scaffold's three tests
  plus `probe::tests::links_and_initializes_pinned_backends`) and no failures.
  The feasibility test took 0.37 s on fwk394 and 1.00 s on the local host.
  This 4-test count is historical T2b scaffold evidence, not the current test
  count.

Warnings in those historical T2b compile, test and release logs are Cargo
manifest warnings for unused scaffold dependencies and the four unused
workspace dependencies recorded at that time. The feasibility crate,
all-features release binary and clippy runs produced no compiler or clippy
warnings. The resolved feature graphs were
rechecked with `cargo tree --locked --all-features -e features -i matrix-sdk`,
`-i webrtc`, `-i libsqlite3-sys`, `-i rusqlite`, `-i rustls`, `-i aws-lc-rs`,
`-i ring` and `cargo tree --locked --all-features -d`: `matrix-sdk` resolves
`bundled-sqlite`, `e2e-encryption`, `experimental-send-custom-to-device`,
`rustls-aws-lc-rs` and `sqlite`; `automatic-room-key-forwarding` is absent;
`webrtc` resolves `runtime-tokio` and `crypto-ring`; `libsqlite3-sys` resolves
`bundled`, `bundled_bindings`, `cc`, `default`, `min_sqlite_version_3_45_3`,
`pkg-config` and `vcpkg`; `rusqlite` resolves `bundled`, `modern_sqlite`,
`cache`, `fallible_uint`, `hashlink` and `limits`.

### Android probe

T2b first attempted the probe on a host without an NDK. With the
`aarch64-linux-android` rust-std installed,
`cargo check --workspace --all-features --locked --target aarch64-linux-android`
failed after 13.84 s (peak RSS 391,096 KiB, exit 101) in the `ring` 0.17.14
build script:

```text
error occurred in cc-rs: failed to find tool "aarch64-linux-android-clang": No such file or directory (os error 2)
```

`cargo metadata --locked --all-features --filter-platform aarch64-linux-android`
succeeds with 465 packages.

T2c repeated the probe on the local host with Android NDK r27c
(`27.2.12479018`), the NDK LLVM toolchain on `PATH`, and the Android API 24
clang wrappers:

```bash
NDK=/path/to/android-ndk-r27c
TOOLCHAIN="$NDK/toolchains/llvm/prebuilt/linux-x86_64"
export PATH="$TOOLCHAIN/bin:$PATH"
export ANDROID_NDK_HOME="$NDK" ANDROID_NDK_ROOT="$NDK" ANDROID_NDK="$NDK"
export CC_aarch64_linux_android="$TOOLCHAIN/bin/aarch64-linux-android24-clang"
export CXX_aarch64_linux_android="$TOOLCHAIN/bin/aarch64-linux-android24-clang++"
export AR_aarch64_linux_android="$TOOLCHAIN/bin/llvm-ar"
export CARGO_TARGET_AARCH64_LINUX_ANDROID_LINKER="$TOOLCHAIN/bin/aarch64-linux-android24-clang"
cargo check --workspace --all-features --locked --target aarch64-linux-android
```

The workspace all-features compile check exited 0 in 1m04s on the partially
warm target directory, after the individual `mxcat-rtc` and `mxcat-matrix`
Android all-features workspace checks passed locally with NDK r27c. The CI
`android-arm64` job repeats this compile probe with `nttld/setup-ndk` pinned to
v1.6.0 and NDK r27c. This is a compile-only probe; Android runtime, JNI, APK
linkage and device tests remain for the Android milestone.

## Licenses and notices

`cargo deny check` reports `licenses ok` against the allow list in `deny.toml`
in both T2a and T2b, and I31 `cargo deny check` root and `fuzz/` passed for the
PR #2 tree. All 502 external lock entries in the historical T2a/T2b lockfile
declared license metadata. No package is copyleft-only and no package requires
a license outside the allow list.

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

The `bundled-sqlite` feature compiles the SQLite 3.54.1 amalgamation shipped
inside `libsqlite3-sys` 0.40.0. The amalgamation is public-domain SQLite source
and adds no new crate license to `cargo deny` output. Retain the SQLite
public-domain notice in the binary distribution inventory together with the
MIT notice for `libsqlite3-sys`. The `mxcat-feasibility` workspace crate is
original MPL-2.0 code. The T2b `cargo deny check` run reported the same four
`license-not-encountered` warnings and 20 duplicate-version warnings described
below, with `advisories ok, bans ok, licenses ok, sources ok`.

The project is MPL-2.0. Cargo dependencies retain their original licenses and
SPDX attribution. For binary distributions, include the applicable upstream
license texts and required notices, including Apache-2.0 NOTICE material and
the SQLite public-domain notice where applicable, and make the corresponding
source available as required by the project license and the third-party
licenses. REUSE lint verifies file metadata for repository files; it does not
replace the separate binary packaging and notice audit required before release.
No upstream source, example, test fixture or header is copied into this
repository.

## Security advisories, bans and sources

The T2a and T2b runs used cargo-deny 0.22.3 with the repository `deny.toml`:

- `advisories ok`: no RUSTSEC advisory was reported for the locked graph. The
  `advisories.ignore` list is empty. The advisory database changes over time,
  so CI must rerun this gate on every change.
- `bans ok`: no banned crates; `multiple-versions` is set to `warn` and
  `wildcards` to `allow`. T2b reported the same 20 duplicate-version warnings
  on the configured Linux targets: `aead`, `aes`, `base64`, `block-buffer`,
  `cipher`, `cpufeatures`, `crypto-common`, `ctr`, `digest`, `getrandom`,
  `hmac`, `inout`, `pem`, `rand`, `rand_core`, `sha2`, `syn`, `synstructure`,
  `thiserror` and `thiserror-impl`. They come mainly from the older crypto and
  procedural-macro stack pulled by `webrtc`/`rtc` 0.21.4 alongside the newer
  stack used by `matrix-sdk` 0.21.0. The lockfile has 36 crate names with more
  than one version when all cross-platform and optional entries are counted.
  These warnings do not fail the policy.
- `licenses ok`: results are described above, including the four
  `license-not-encountered` warnings for unused allow-list entries.
- `sources ok`: `unknown-registry` and `unknown-git` are denied; only
  `https://github.com/rust-lang/crates.io-index` is allowed and `allow-git` is
  empty. All third-party packages are crates.io registry packages.

The T2b `cargo deny check` result ended with
`advisories ok, bans ok, licenses ok, sources ok`.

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

The workspace uses edition 2024, Cargo resolver 3 and
`[workspace.package] rust-version = "1.96"`. Every workspace member, including
`tools/feasibility`, inherits `rust-version.workspace = true`. The highest
explicit `rust-version` among the resolved packages is **1.96**:

- `matrix-sdk`, `matrix-sdk-base`, `matrix-sdk-common`, `matrix-sdk-crypto`,
  `matrix-sdk-sqlite`, `matrix-sdk-indexeddb`,
  `matrix-sdk-store-encryption` 0.21.0 and `vodozemac` 0.12.0 declare 1.96.
- `rusqlite` 0.43.0, `uuid` 1.29.3, `konst` 0.4.3, `ruma-signatures` 0.23.0
  and related Ruma crates declare 1.89.
- `libsqlite3-sys` 0.40.0 declares 1.88; `tokio` 1.54.2 declares 1.85.

The minimum **1.96** recorded by T1 is consistent with these declarations, and
the lockfile contains no package declaring a higher minimum. The current
workspace declares `rust-version = "1.96"` and the CI `minimum-rust` job pins
Rust 1.96.0. I31 validation on the PR #2 tree `7694c14986d4fd2fd3ffceba3810df6871321693`
(PR #2 head `9b3dbcabbf975511eba217bb508c1ad50882b60b`, identical to merged
main `f67a2e684709717479cf33dc5ca4ba8d2c806270`) passed
`cargo +1.96.0 check --workspace --all-features --locked`. Historical I24
validation at pre-PR #1/#2 main
`e3a502501b97b4d4ba779aaa34e4b638cb9e0688` (tree
`bfcb5e7e1099684400ba04c22e33b14562576aea`) reran Rust 1.96.0
`check --workspace` (exit 0), `test --workspace` (528 passed, 0 failed, 5
ignored), `check --all-features` (exit 0), and `test --all-features` (529
passed, 0 failed, 5 ignored). The measured T2b/T2c evidence below is retained as
historical detail. T2b installed
rustup toolchain 1.96.0 (`rustc 1.96.0 (ac68faa20 2026-05-25)`) and ran on the
local host with target directory `target-local-196`:

- `cargo +1.96.0 check --workspace --all-features --locked`: pass in 2:12.24,
  peak RSS 1,217,256 KiB, zero warnings.
- `cargo +1.96.0 test --workspace --locked`: pass in 0:24.56, peak RSS
  487,188 KiB, zero warnings; the T2b scaffold's three unit tests passed
  (historical T2b count, not the current suite).

T2c added `rust-version = "1.96"` to `[workspace.package]` and
`rust-version.workspace = true` to all eight member manifests current at that
time, then repeated the minimum-toolchain checks from the workspace root on
rustc 1.96.0:

- `cargo +1.96.0 check --workspace --locked`: pass in 11.34 s, zero warnings.
- `cargo +1.96.0 test --workspace --locked`: pass in 16.80 s.
- `cargo +1.96.0 check --workspace --all-features --locked`: pass in 2m40.64 s,
  zero warnings.

The CI `minimum-rust` job pins Rust 1.96.0 and runs the default check, default
tests and all-features check.

### CI coverage

`.github/workflows/ci.yml` pins every action to a reviewed commit SHA, keeps
`permissions: contents: read`, disables checkout credential persistence and
runs validation from the workspace root:

- `stable`: formatting, default workspace check, clippy with `-D warnings`,
  workspace tests, rustdoc with `-D warnings`, Rust example check and release
  `mxcat` build.
- `minimum-rust`: Rust 1.96.0 default check, default tests and all-features
  check.
- `all-features`: all-features check, clippy, tests, isolated feature tests for
  `mxcat-matrix`, `mxcat-rtc` and `mxcat-feasibility`, and workspace release
  build. The job installs `build-essential`, `cmake`, `pkg-config` and `perl`;
  bundled SQLite needs no `libsqlite3-dev` package.
- `protocol`: `cargo test -p mxcat-protocol --locked`, also covered by the
  workspace test command.
- `fuzz`: nightly Rust toolchain, pinned cargo-fuzz 0.13.2, fuzz harness
  formatting and locked-manifest checks, and bounded 60-second `cargo fuzz run`
  smoke runs for `frame_decode`, `message_decode`, and `enrollment_decode` from
  the separate `fuzz/` workspace.
- `docs`: `bash scripts/check-docs.sh`, a pinned lychee 0.24.2 offline Markdown
  link check and a local HTTP example smoke check.
- `secret-scan`: pinned gitleaks 8.30.1 directory scan of the checkout.
- `android-arm64`: pinned `nttld/setup-ndk` v1.6.0 with NDK r27c and
  `cargo check --workspace --all-features --locked --target aarch64-linux-android`.
- `linux-arm64`: stable Rust with the pinned `aarch64-unknown-linux-gnu` target,
  `gcc-aarch64-linux-gnu` and `g++-aarch64-linux-gnu` cross tools, `CC`/`CXX`/
  `AR`/linker environment variables, and
  `cargo check --workspace --all-features --locked --target aarch64-unknown-linux-gnu`.
- `reuse`: pinned REUSE 6.3.0 `reuse lint`.
- `deny`: pinned cargo-deny 0.22.3 `cargo deny check` for the main workspace and
  the separate `fuzz/` workspace.
- `local-signaling-off`: Linux feature-off build, fixture/A1/feature-off
  rejection harness, locked/offline local crate tests, and sanitized summary.
- `local-signaling-on`: Linux feature-on detection/build/tests (`mxcat-cli`
  and runtime local-signaling integration tests) and direct loopback matrix;
  emits an explicit SKIP summary only when the `local-signaling` feature is
  absent at the revision.
- `local-signaling-mdns`: `mxcat-local --features mdns` tests and a
  socket-gated mDNS smoke with explicit SKIP when multicast/interface/Avahi
  scope or a feature-on binary is unavailable.
- `local-signaling-netns` and `local-signaling-podman`: isolated Runbook B/C
  skeleton jobs, disabled by default and gated by repository variables with
  explicit SKIP reasons for missing privileges, tools, pinned image digests,
  or a feature-on binary.

### Linux arm64 cross-build and protocol fuzzing

The `linux-arm64` CI job pins the Rust `aarch64-unknown-linux-gnu` target,
installs `gcc-aarch64-linux-gnu` and `g++-aarch64-linux-gnu`, exports
`CC_aarch64_unknown_linux_gnu`, `CXX_aarch64_unknown_linux_gnu`,
`AR_aarch64_unknown_linux_gnu`, and
`CARGO_TARGET_AARCH64_UNKNOWN_LINUX_GNU_LINKER`, then runs
`cargo check --workspace --all-features --locked --target aarch64-unknown-linux-gnu`.
The local validation run of this exact command with Rust 1.100.1 and Ubuntu
`gcc-aarch64-linux-gnu` 13.3.0 exited 0 in 2m31s (compile-only; no arm64
execution or link/run test).

The `fuzz/` directory is a separate Cargo workspace (empty `[workspace]` root
with its own `fuzz/Cargo.lock`) providing reviewed `cargo-fuzz` targets
`frame_decode`, `message_decode`, and `enrollment_decode` over the safe public
`mxcat-protocol` decoders plus round-trip invariants. It pins
`libfuzzer-sys = 0.4.13` and uses the committed seed corpus under
`fuzz/corpus/`. It does not add dependencies to or alter the main workspace
lockfile; the root `cargo deny check` still checks the main graph, and the deny
job also runs `cargo deny check` from `fuzz/` against the same `deny.toml`.
The `fuzz` CI job pins cargo-fuzz 0.13.2 on nightly Rust and runs each target
for a bounded 60-second smoke (`-max_total_time=60`). This is bounded smoke
coverage, not an extended campaign or a guarantee of bug-free decoders.
Local validation built all three targets with nightly and ran a 5-second smoke
for each target with no crashes or artifacts; PR #2 head CI passed 20/20
including the workflow's 60-second `fuzz` job on the validated tree, while
extended fuzzing campaigns remain pending.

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
  against identical workloads. Publish only measured results. The current
  local loopback baseline for the Linux implementation is recorded in
  [performance](performance.md); one-hour soak and two-host measurements
  remain pending. A second backend does not ship in production; rustrtc is
  reconsidered only if webrtc-rs fails a required test.
- Any dependency update must keep the pinned backend versions exact, preserve
  MPL-2.0 and upstream notices, pass advisories, bans, licenses and sources
  checks, and update this document with the actual resolved versions and
  results.

## Commands used

T2a and T2b ran from the workspace root with Rust 1.100.1, cargo-deny 0.22.3
and reuse 6.3.0 unless noted. The Rust 1.96.0 probes used rustup toolchain
`1.96.0`.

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
cargo tree --locked --all-features -e features -i libsqlite3-sys
cargo tree --locked --all-features -e features -i rusqlite
cargo tree --locked --all-features -e features -i rustls
cargo tree --locked --all-features -e features -i aws-lc-rs
cargo tree --locked --all-features -e features -i aws-lc-sys
cargo tree --locked --all-features -e features -i ring
cargo tree --locked -d
cargo tree --locked --all-features -d
cargo check --workspace --locked
cargo check -p mxcat-matrix --features sdk --locked
cargo check -p mxcat-rtc --features webrtc-backend --locked
cargo check --workspace --all-features --locked
cargo test --workspace --locked
cargo test --workspace --all-features --locked
cargo build --release --locked -p mxcat-cli --bin mxcat
cargo build --release --workspace --all-features --locked
"$CARGO_TARGET_DIR/release/mxcat-feasibility"
cargo clippy --workspace --all-targets --locked -- -D warnings
cargo clippy --workspace --all-targets --all-features --locked -- -D warnings
cargo fmt --all -- --check
cargo deny check
reuse lint
git diff --check
rustup toolchain install 1.96.0 --profile minimal --component rustfmt,clippy
cargo +1.96.0 check --workspace --all-features --locked
cargo +1.96.0 test --workspace --locked
rustup target add aarch64-linux-android
cargo check --workspace --all-features --locked --target aarch64-linux-android
```

The default `cargo tree --locked -e features -i matrix-sdk` reports that no
such package is selected because the optional `sdk` feature is off, and default
`cargo tree --locked -d` reports nothing. The feature-scoped tree commands show
the resolved features listed above.

Results: T2a lock generation and locked fetch succeeded; default and
feature-scoped checks, clippy, formatting, workspace tests, REUSE lint,
cargo-deny and diff checking passed. T2b updated the lockfile minimally for
`bundled-sqlite` and `mxcat-feasibility`, resolved and verified the combined
feature graph, and passed all-features check, test, workspace release build and
feasibility link/run on both fwk394 and the local host. `cargo fmt`, clippy with
`-D warnings` (default and all-features), `cargo deny check` and `reuse lint`
passed locally in T2b. Rust 1.96.0 all-features check and default tests passed
(the measured MSRV evidence). Later milestones changed the workspace and
lockfile as recorded above; targeted tests for the implemented features are in
[CHANGELOG.md](../CHANGELOG.md), while combined-snapshot validation for the
merged PR #1/#2 tree (PR #2 head `9b3dbca`, merged main `f67a2e6`, tree
`7694c14`) is I31 in [docs/testing.md](testing.md); I24 at pre-PR #1/#2 main
`e3a502501b97b4d4ba779aaa34e4b638cb9e0688` (tree
`bfcb5e7e1099684400ba04c22e33b14562576aea`) is recorded there as historical
detail.
The only T2b warnings were Cargo manifest warnings for unused scaffold
dependencies and the four unused workspace dependencies (5 warning lines in
the default release build, 31 in all-features build/test/clippy logs), plus the
20 duplicate-version and four unmatched-allowance warnings from cargo-deny
noted above. T2c set the workspace MSRV to 1.96, extended CI with all-features,
minimum-Rust, documentation, secret-scan and Android arm64 compile jobs, and
verified the Android arm64 all-features compile probe locally with NDK r27c.
The current workspace has implemented crates, filtered sync, TURN refresh,
OAuth refresh scheduling with modeled expiry as a scheduling hint and refresh
attempted before fail-closed (including next unlock/startup after idle exit),
default-off local signaling and optional TOTP (`totp-v1`), suspend-aware timers,
pre-gathering disclosure, credential/restore serialization, enrollment
transport and other features covered by targeted mocked/loopback and fixture
tests recorded in [CHANGELOG.md](../CHANGELOG.md) and
[docs/testing.md](testing.md). Live matrix.org evidence includes fresh-profile
device-code login, default device display naming (`mxcat on <hostname>`),
Element SAS verification (Chrome Element worked; Android Element X stalled after
request acceptance), `TRUST_REQUIRED` retry, mutual trust, live
`request-access`/approver delivery (~8.3 s and ~20.8 s), TURN-relayed
file/SSH transfers, and STUN-only direct failure with an independent NAT proof;
a final-binary live smoke is blocked by a locked local profile and deferred by
the user. SIG-W7 same-host private-IP direct E2E and socket-gated mDNS CLI smoke
passed on `hal`. Live filtered-sync room-marker checks, live deny/multi-device
race, live TURN expiry/refresh and relay-only, live OAuth refresh/revocation
re-test after the expiry-policy fix, live interactive disclosure and systemd
user-manager behavior, two-host/one-hour performance, release publication
(annotated unsigned `v0.1.0` tag exists on pre-PR #1/#2 commit `43fda97` and
its staged artifacts lack local-signaling/2FA; no new tag or published release;
asset upload blocked), and Android runtime/JNI/APK tests remain pending.
