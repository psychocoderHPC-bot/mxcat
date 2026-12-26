<!-- SPDX-FileCopyrightText: 2026 mxcat contributors -->
<!-- SPDX-License-Identifier: MPL-2.0 -->

# Dependencies

This file records the reviewed dependency sources, pinned versions, resolved features, license and advisory results, and the policy for changing the protocol backends. It describes the locked graph committed in `Cargo.lock` for the workspace at this revision. `Cargo.lock` is committed because mxcat builds an application binary.

## Locked graph summary

`Cargo.lock` uses format version 4 and contains 569 package entries: 10 workspace packages (nine `mxcat-*` crates plus `mxcat-feasibility`) and 559 external crates.io packages. The workspace members are `mxcat-cli`, `mxcat-core`, `mxcat-local`, `mxcat-matrix`, `mxcat-protocol`, `mxcat-rtc`, `mxcat-runtime`, `mxcat-tcp`, `mxcat-totp`, and `tools/feasibility` (`mxcat-feasibility`). Every external package comes from the crates.io registry. There are no git, path-external, vendored, or local-registry dependencies. The pre-local-signaling/TOTP `v0.1.0` tag lockfile has 513 entries (8 workspace packages and 505 external packages).

Package counts differ by view. On this Linux host, `cargo metadata --locked --format-version 1` reports 530 packages (10 workspace and 520 external) because the 39 entries contributed by inactive optional features (`keyring` and its platform/`zbus`/`secret-service` stack, and `mdns-sd` and its async/socket stack) are omitted; `cargo metadata --locked --all-features --format-version 1` reports all 569 entries matching `Cargo.lock`. `cargo tree` shows the selected host graph for the default features of the workspace members. The `Cargo.lock` count is authoritative for the repository graph.

## Reviewed sources and pinned versions

Workspace manifests pin exact (`=`) versions for the protocol backends (`matrix-sdk =0.21.0`, `webrtc =0.21.4`, `rtc =0.21.4`), TLS and local-signaling dependencies (`rustls =0.23.49`, `tokio-rustls =0.26.6`, `rustls-pki-types =1.16.0`, `x509-parser =0.18.1`, `nix =0.31.4`, `mdns-sd =0.23.1`, and dev-dependencies `rcgen =0.14.12` and `rqrr =0.11.0`), and TOTP/secret-handling dependencies (`totp-rs =6.0.0`, `qrcode =0.15.0`, `chacha20poly1305 =0.11.0`, `argon2 =0.6.0`, `hkdf =0.13.0`, `secrecy =0.10.3`, `zeroize =1.9.2`, `data-encoding =2.11.1`, `constant_time_eq =0.4.2`, `keyring =4.2.0`). The remaining direct dependencies use semver ranges: `tokio ^1`, `tokio-util ^0.7`, `bytes ^1`, `serde ^1`, `serde_json ^1`, `toml ^1`, `clap ^4`, `clap_complete ^4.6.12`, `clap_mangen ^0.3.4`, `tracing ^0.1`, `tracing-subscriber ^0.3`, `thiserror ^2`, `futures-util ^0.3`, `getrandom ^0.4`, `sha2 ^0.11`, and `hex ^0.4`. The following are the principal resolved versions. `Cargo.lock` is authoritative.

| Component | Pinned version | License (declared) | Resolved features or role |
|---|---:|---|---|
| `matrix-sdk` | 0.21.0 | Apache-2.0 | `e2e-encryption`, `sqlite`, `bundled-sqlite`, `rustls-aws-lc-rs`, `experimental-send-custom-to-device`; defaults disabled |
| `matrix-sdk-base` | 0.21.0 | Apache-2.0 | e2e encryption and custom to-device support |
| `matrix-sdk-common` | 0.21.0 | Apache-2.0 | SDK common types |
| `matrix-sdk-crypto` | 0.21.0 | Apache-2.0 | Olm/Megolm crypto state |
| `matrix-sdk-sqlite` | 0.21.0 | Apache-2.0 | state, event cache, media, and crypto stores |
| `matrix-sdk-store-encryption` | 0.21.0 | Apache-2.0 | store encryption |
| `vodozemac` | 0.12.0 | Apache-2.0 | Matrix cryptographic primitives |
| `ruma` / `ruma-common` / `ruma-events` | 0.18.0 / 0.21.0 / 0.36.0 | MIT | Matrix types and API bindings |
| `webrtc` | 0.21.4 | MIT/Apache-2.0 | `runtime-tokio`, `crypto-ring`; defaults disabled |
| `rtc`, `rtc-dtls`, `rtc-crypto`, `rtc-ice`, `rtc-stun`, `rtc-turn`, `rtc-sctp`, `rtc-datachannel`, `rtc-sdp` | 0.21.4 | MIT/Apache-2.0 | WebRTC protocol stack; RTC crypto provider `crypto-ring` |
| `reqwest` | 0.13.5 | MIT OR Apache-2.0 | Matrix HTTP client with rustls; no native-tls |
| `hyper-rustls` / `tokio-rustls` | 0.27.11 / 0.26.6 | Apache-2.0 OR ISC OR MIT / MIT OR Apache-2.0 | HTTPS integration for reqwest |
| `rustls` | 0.23.49 | Apache-2.0 OR ISC OR MIT | Matrix TLS provider `aws-lc-rs`; WebRTC adds `ring` in the combined graph |
| `rustls-webpki` | 0.103.17 | ISC | certificate verification |
| `rustls-native-certs` / `rustls-platform-verifier` | 0.8.5 / 0.7.1 | Apache-2.0 OR ISC OR MIT / MIT OR Apache-2.0 | platform trust store discovery |
| `aws-lc-rs` / `aws-lc-sys` | 1.20.0 / 0.48.0 | ISC AND (Apache-2.0 OR ISC) / ISC AND (Apache-2.0 OR ISC) AND Apache-2.0 AND MIT AND BSD-3-Clause AND (Apache-2.0 OR ISC OR MIT) AND (Apache-2.0 OR ISC OR MIT-0) | Matrix rustls crypto provider; native C/C++/assembly library |
| `ring` | 0.17.14 | Apache-2.0 AND ISC | WebRTC `crypto-ring` provider; native C/assembly library |
| `libsqlite3-sys` / `rusqlite` | 0.40.0 / 0.43.0 | MIT / MIT | SQLite store; bundled SQLite 3.54.1 compiled statically through `cc`, no system SQLite dependency |
| `cc` | 1.15.0 | MIT OR Apache-2.0 | C/assembly compiler driver for bundled SQLite, `ring`, and AWS-LC |
| `tokio` / `tokio-util` | 1.54.2 / 0.7.20 | MIT / MIT | async runtime and utilities |
| `serde` / `serde_json` | 1.0.230 / 1.0.157 | MIT OR Apache-2.0 | serialization |
| `toml` | 1.2.3+spec-1.1.0 | MIT OR Apache-2.0 | configuration parsing |
| `clap` | 4.6.10 | MIT OR Apache-2.0 | CLI parsing |
| `tracing` / `tracing-subscriber` | 0.1.45 / 0.3.24 | MIT | diagnostics |
| `thiserror` | 2.0.21 | MIT OR Apache-2.0 | error types |
| `bytes` | 1.12.2 | MIT | byte buffers |
| `rustls-pki-types` / `x509-parser` | 1.16.0 / 0.18.1 | MIT OR Apache-2.0 / MIT OR Apache-2.0 | local-signaling certificate types and parsing |
| `nix` | 0.31.4 | MIT | process, signal, socket, and filesystem helpers (`time` enabled in runtime for `ClockId::CLOCK_BOOTTIME`) |
| `mdns-sd` | 0.23.1 | Apache-2.0 OR MIT | optional Linux mDNS discovery (`async`) |
| `rcgen` / `rqrr` | 0.14.12 / 0.11.0 | MIT OR Apache-2.0 / (MIT OR Apache-2.0) AND ISC | dev-dependencies for temporary identities and local QR decoding |
| `totp-rs` | 6.0.0 | MIT | TOTP generation and verification; `std`, `otpauth`, `zeroize` |
| `qrcode` | 0.15.0 | MIT OR Apache-2.0 | otpauth QR rendering (`std`) |
| `chacha20poly1305` / `argon2` / `hkdf` | 0.11.0 / 0.6.0 / 0.13.0 | Apache-2.0 OR MIT / MIT OR Apache-2.0 / MIT OR Apache-2.0 | TOTP secret wrapping and key derivation |
| `secrecy` / `zeroize` | 0.10.3 / 1.9.2 | Apache-2.0 OR MIT / Apache-2.0 OR MIT | secret handling and zeroization |
| `data-encoding` / `constant_time_eq` | 2.11.1 / 0.4.2 | MIT / CC0-1.0 OR MIT-0 OR Apache-2.0 | encoding and constant-time comparison |
| `keyring` | 4.2.0 | MIT OR Apache-2.0 | optional Linux secret-store backend (`v1`, `zbus`/`secret-service`) |

Additional resolved entries include `clap_complete` 4.6.12, `clap_mangen` 0.3.4, and `roff` 1.1.1. The workspace manifest declares shared dependencies for the implemented crates; `Cargo.lock` is the source of truth for resolved versions. `tools/feasibility` is an original MPL-2.0 workspace crate (`mxcat-feasibility`) with no default dependencies; its non-default `backends` feature pulls the workspace `matrix-sdk`, `webrtc`, and `tokio` declarations and adds no external packages to the lockfile.

## Feature decisions

### Local signaling transport

`mxcat-local` is an original MPL-2.0 workspace crate dedicated to Matrix-free local signaling. Its default feature set is empty; the optional `mdns` feature is Linux-only and enables `mdns-sd = 0.23.1` with `default-features = false` and `features = ["async"]`. The crate uses the workspace `tokio`, `serde`, `serde_json`, `thiserror`, `getrandom`, `hex`, `sha2`, and `rustls` declarations plus `tokio-rustls = 0.26.6`, `rustls-pki-types = 1.16.0`, `x509-parser = 0.18.1`, and the existing `nix = 0.31.4` (`net`, `user`). Its tests use `rcgen = 0.14.12` as a dev-dependency for temporary identities; no Go dependency or second crypto backend is introduced. Disposable OpenSSL fixture scripts under `tests/local-signaling/` generate keys and certificates only at runtime under temporary directories and commit no key material. `mxcat-runtime` enables `mxcat-local/mdns` only through its Linux target-specific dependency entry, so Android and other targets keep direct local signaling without requesting the mDNS feature. Local modes reject inherited Matrix STUN/TURN defaults, and no Matrix credential or public infrastructure lookup is needed. The default-off `mxcat-cli` `local-signaling` feature enables `mxcat-runtime/local-signaling` and wires the local CLI/runtime tests and CI jobs documented in [Local signaling](local-signaling.md).

### TOTP authentication adapter

`mxcat-totp` is an original MPL-2.0 workspace crate with no default features, used only by the optional TOTP feature. Its direct dependencies are pinned in the workspace manifest: `totp-rs = 6.0.0` (`std`, `otpauth`, `zeroize`), `qrcode = 0.15.0` (`std`), `chacha20poly1305 = 0.11.0`, `argon2 = 0.6.0`, `hkdf = 0.13.0`, `secrecy = 0.10.3`, `zeroize = 1.9.2`, `data-encoding = 2.11.1`, `constant_time_eq = 0.4.2`, plus existing workspace `getrandom`, `sha2`, `serde`, `serde_json`, and `thiserror` declarations. Its optional Linux-only `keyring` feature resolves `keyring = 4.2.0` with `v1` (and its `zbus`/`secret-service` Linux stack) only when enabled on a Linux target; `mxcat-runtime` requests `mxcat-totp/keyring` only through its Linux target-specific dependency entry. Android-filtered all-features metadata must include `mxcat-totp`, `mxcat-runtime`, `mxcat-cli`, `totp-rs`, `qrcode`, `argon2`, and `chacha20poly1305`, resolve the `mxcat-runtime` and `mxcat-cli` `totp-v1` features with normal `mxcat-runtime`->`mxcat-totp` and `mxcat-cli`->`mxcat-runtime` dependency edges, and exclude `keyring`, `zbus`, `secret-service`, `zbus-secret-service-keyring-store`, and `mdns-sd` packages plus `mxcat-local`->`mdns-sd` and `mxcat-totp`->`keyring` resolved edges. The `mdns` and `keyring` features are reached only through Linux target-specific dependency entries: `mxcat-local` and `mxcat-totp` keep their optional Linux dependencies target-scoped, and `mxcat-runtime` requests `mxcat-local/mdns` and `mxcat-totp/keyring` only from its Linux target-specific dependency entry, so Android resolves direct local signaling and TOTP without them. `rqrr = 0.11.0` is a dev-dependency for local QR decoding in crate tests. No Go component is added. `mxcat-totp` remains independent of `mxcat-core`, `mxcat-runtime`, Matrix, terminal I/O, and network code; runtime and CLI wiring of the optional TOTP feature is gated behind the non-default `totp-v1` Cargo feature and fails closed when disabled. The crate is covered by the workspace `minimum-rust`, `reuse`, `deny`, and `android-arm64` jobs, and by the `totp-v1-off`, `totp-v1-on`, `totp-v1-gates`, and `totp-v1-leak-scan` jobs in `.github/workflows/ci.yml`. Synthetic fixtures under `tests/2fa/` commit no generated seeds, passphrases, URIs, QR images, or keys. See [Optional TOTP](2fa.md) and [TOTP test infrastructure](../tests/2fa/README.md).

### Matrix SDK

`mxcat-matrix` is the only crate that depends on `matrix-sdk` in normal builds: it references the workspace declaration as an optional dependency behind its non-default `sdk` feature (`matrix-sdk = { workspace = true, optional = true }`, `sdk = ["dep:matrix-sdk"]`). `mxcat-runtime` enables `mxcat-matrix/sdk` through its default `matrix-sdk` feature, and `mxcat-cli` depends on `mxcat-runtime` with default features, so default workspace builds include `matrix-sdk`. `tools/feasibility` also declares `matrix-sdk` as an optional dependency behind its non-default `backends` feature. The root `Cargo.toml` `[workspace.dependencies]` block declares:

```toml
matrix-sdk = { version = "=0.21.0", default-features = false, features = [
    "e2e-encryption",
    "sqlite",
    "bundled-sqlite",
    "rustls-aws-lc-rs",
    "experimental-send-custom-to-device",
] }
```

The resolved `matrix-sdk` node has exactly those five features. Its default feature set includes `automatic-room-key-forwarding`; that feature is absent from every resolved graph checked, including the default, matrix-only, combined Linux, and Android-filtered metadata. No other dependency enables `matrix-sdk` defaults. `qrcode` is not enabled for the SDK; add it only when the adapter implements SDK verification QR support. Rendering an OAuth verification URL as a QR code does not require that feature.

The `sqlite` feature resolves `matrix-sdk-sqlite` with `crypto-store`, `event-cache-store`, `media-store`, and `state-store`. The additional `bundled-sqlite` feature enables `matrix-sdk-sqlite/bundled`, which resolves `rusqlite/bundled`, `rusqlite/modern_sqlite`, `libsqlite3-sys/bundled`, `libsqlite3-sys/bundled_bindings`, and the `cc` build dependency. `libsqlite3-sys` 0.40.0 therefore compiles its bundled SQLite 3.54.1 amalgamation (`sqlite3/sqlite3.c`, 9.58 MB) with `cc` instead of linking a system `libsqlite3`. Its default `min_sqlite_version_3_45_3` feature still resolves `pkg-config` and `vcpkg` build dependencies, but `build.rs` selects the bundled branch before those probes. `libsqlite3-sys` `build.rs` takes the linked system-library branch only when `LIBSQLITE3_SYS_USE_PKG_CONFIG` is set to a value other than `0` (or when the `loadable_extension` feature is enabled); an unset variable or the value `0` keeps the bundled path. Builds and CI leave `LIBSQLITE3_SYS_USE_PKG_CONFIG` unset, and forcing the linked branch restores the SQLite 3.45.3 header and library requirement.

### WebRTC

`mxcat-rtc` is the only crate that depends on `webrtc` for normal builds: it references the workspace declaration as an optional dependency behind its non-default `webrtc-backend` feature (`webrtc = { workspace = true, optional = true }`). `mxcat-runtime` enables `mxcat-rtc/webrtc-backend` through its default `webrtc-backend` feature, and `mxcat-cli` depends on `mxcat-runtime` with default features, so default workspace builds include `webrtc`. `tools/feasibility` also declares `webrtc` as an optional dependency behind its non-default `backends` feature. The root `Cargo.toml` `[workspace.dependencies]` block declares:

```toml
webrtc = { version = "=0.21.4", default-features = false, features = [
    "runtime-tokio",
    "crypto-ring",
] }
```

The resolved `webrtc` node has `runtime-tokio` and `crypto-ring`. `mxcat-rtc` also pins `rtc = { version = "=0.21.4", default-features = false, optional = true }` under the same feature. The `rtc` crate's dependency on `webrtc` 0.14 is a dev-dependency of `rtc` and is not part of a consumer build. `crypto-aws-lc-rs` is not enabled for WebRTC.

### Resolved crypto and TLS providers

The Matrix backend uses `reqwest` 0.13.5 with the rustls features `__rustls`, `__rustls-aws-lc-rs`, `__tls`, `rustls`, `rustls-no-provider`, `gzip`, `http2`, and `stream`. `hyper-rustls` 0.27.11 and `tokio-rustls` 0.26.6 resolve `aws-lc-rs`; `rustls` 0.23.49 resolves `aws-lc-rs`, `aws_lc_rs`, `std`, and `tls12` in the matrix-only host graph. It uses `aws-lc-rs` 1.20.0 backed by `aws-lc-sys` 0.48.0. `rustls-platform-verifier` 0.7.1 and `rustls-native-certs` 0.8.5 supply the platform trust store. There is no `openssl`, `openssl-sys`, or `native-tls` crate. `openssl-probe` 0.2.2 is only a certificate-path probing helper used by `rustls-native-certs`; it does not link OpenSSL.

The WebRTC backend resolves `rtc-crypto`, `rtc-dtls`, `rtc`, and `webrtc` with `crypto-ring`. That pulls `ring` 0.17.14 and enables the `ring` feature on `rustls` 0.23.49 when the WebRTC backend is active. The RTC-only host graph does not contain `aws-lc-rs`.

When both optional backends are enabled in one workspace build, the unified graph contains both providers: `rustls` resolves `aws-lc-rs`, `aws_lc_rs`, `ring`, `std`, and `tls12`, and `rustls-webpki` resolves both `aws-lc-rs` and `ring` features. Matrix HTTP uses `aws-lc-rs` through reqwest/hyper-rustls; the WebRTC peer connection resolves `rtc::crypto::default_provider()` to the `ring` provider under `crypto-ring`. Both providers remain enabled by Cargo feature unification and both native libraries are linked. There is no `openssl`, `openssl-sys`, or `native-tls` crate in `Cargo.lock`.

### Native and transitive components

- `aws-lc-sys` 0.48.0 links the static native library `aws_lc_0_48_0_crypto` (Cargo `links` value `aws_lc_0_48_0`). It builds C/C++/assembly sources through `cmake` 0.1.58 and `cc` 1.15.0. The `rustls` `aws_lc_rs` feature enables `aws-lc-rs/prebuilt-nasm`; the feature is present in the resolved graph even though NASM is not required on this Linux host.
- `ring` 0.17.14 links `ring_core_0_17_14_` and builds C/assembly sources through `cc` 1.15.0.
- `libsqlite3-sys` 0.40.0 builds its bundled SQLite 3.54.1 amalgamation into a static library through `cc` 1.15.0. No SQLCipher, OpenSSL variant, or system `sqlite3` library is selected.
- No other system C library is linked. Pure-Rust crates such as `rustls`, `rustls-webpki`, `ruma`, `vodozemac`, `rtc-sctp`, `rtc-ice`, and the serialization stack account for the rest of the graph.

Native build tools and system libraries must be present in CI and distribution build images: a C/C++ compiler and CMake for AWS-LC, and a C/C++ compiler for bundled SQLite and `ring`. No system SQLite development package is required for `sdk` builds with `bundled-sqlite`. A release binary using both crypto providers and bundled SQLite links them statically; its only dynamic dependencies are `libgcc_s`, `libm`, and `libc`.

### Build and link feasibility

The pinned Matrix and WebRTC feature graphs compile and link in a workspace release build with all features. `tools/feasibility` exercises `matrix-sdk` through `Client::builder().homeserver_url(...).sqlite_store(...).build()`, the encryption handle, `ToDeviceMessage`, and `Client::send_encrypted_to_device` with `ToDeviceEventType`, `DeviceIdOrAllDevices`, `Raw<AnyToDeviceEventContent>`, and the failure-map return type. It exercises `webrtc` through `MediaEngine::register_default_codecs`, `register_default_interceptors`, `PeerConnectionBuilder` with an event handler, the Tokio runtime, a loopback UDP bind and a 128 KiB data-channel send-buffer limit, then a control data channel, SDP offer, and local description. The probe test and binary initialize a Matrix client with a temporary SQLite store and a local WebRTC peer connection without network I/O. This is build and link feasibility only; it does not run a Matrix homeserver, TURN service, live sync, device verification, or network transfer tests.

### Android probe

The Android arm64 workspace compile check requires an NDK and the `aarch64-linux-android` rust-std. Without an NDK, the `ring` 0.17.14 build script fails to find `aarch64-linux-android-clang`. With Android NDK r27c (`27.2.12479018`), the NDK LLVM toolchain on `PATH`, and the Android API 24 clang wrappers:

```bash
NDK=/path/to/android-ndk-r27c
TOOLCHAIN="$NDK/toolchains/llvm/prebuilt/linux-x86_64"
export PATH="$TOOLCHAIN/bin:$PATH"
export ANDROID_NDK_HOME="$NDK" ANDROID_NDK_ROOT="$NDK" ANDROID_NDK="$NDK"
export CC_aarch64_linux_android="$TOOLCHAIN/bin/aarch64-linux-android24-clang"
export CXX_aarch64_linux_android="$TOOLCHAIN/bin/aarch64-linux-android24-clang++"
export AR_aarch64_linux_android="$TOOLCHAIN/bin/llvm-ar"
export CARGO_TARGET_AARCH64_LINUX_ANDROID_LINKER="$TOOLCHAIN/bin/aarch64-linux-android24-clang"
cargo check --workspace --all-features --all-targets --locked --target aarch64-linux-android
```

The workspace all-features all-targets compile check exercises test targets as well as library and binary targets. The CI `android-arm64` job repeats this compile probe with `nttld/setup-ndk` pinned to v1.6.0 and NDK r27c. This is a compile-only probe; Android runtime, JNI, APK linkage, and device tests remain for the Android milestone. Android-filtered metadata must include `mxcat-totp`, `mxcat-runtime`, `mxcat-cli`, and the required TOTP support packages, resolve `mxcat-runtime=totp-v1`/`mxcat-cli=totp-v1` with the `mxcat-runtime`->`mxcat-totp` and `mxcat-cli`->`mxcat-runtime` normal dependency edges, and exclude `keyring`, `zbus`, `secret-service`, `zbus-secret-service-keyring-store`, and `mdns-sd` packages plus `mxcat-local`->`mdns-sd` and `mxcat-totp`->`keyring` resolved edges.

## Licenses and notices

`cargo deny check licenses` reports `licenses ok` against the allow list in `deny.toml` for the main workspace with `all-features = true`; CI also runs the check for the separate `fuzz/` workspace. All 559 external lock entries declare license metadata, and no package requires a license outside the allow list.

The declared license expressions across the 559 external lock entries (`cargo metadata --locked --all-features --format-version 1`) group as follows:

- `MIT OR Apache-2.0` (268 entries), `Apache-2.0 OR MIT` (47), `MIT` (108), `MIT/Apache-2.0` (41 legacy expression used by `webrtc`, the `rtc` crates, and several transitive dependencies), and `Apache-2.0` (23, including the Matrix SDK family and supporting crates such as `matrix-pickle`, `prost`, and `vodozemac`).
- `Apache-2.0 OR ISC OR MIT` for `rustls`, `hyper-rustls`, and `rustls-native-certs`; `MIT OR Apache-2.0` for `tokio-rustls`, `rustls-platform-verifier`, `rustls-pki-types`, `x509-parser`, `reqwest`, and `clap`; `ISC` for `rustls-webpki` and `untrusted`; `MIT` for `tokio`, `tokio-util`, `nix`, `bytes`, `tracing`, `tracing-subscriber`, `libsqlite3-sys`, `rusqlite`, `totp-rs`, `data-encoding`, and `ruma`/`ruma-common`/`ruma-events`.
- `Apache-2.0 AND ISC` for `ring`; `ISC AND (Apache-2.0 OR ISC)` for `aws-lc-rs`; `ISC AND (Apache-2.0 OR ISC) AND Apache-2.0 AND MIT AND BSD-3-Clause AND (Apache-2.0 OR ISC OR MIT) AND (Apache-2.0 OR ISC OR MIT-0)` for `aws-lc-sys`; `(MIT OR Apache-2.0) AND ISC` for `rqrr`.
- `BSD-3-Clause` for `curve25519-dalek`, `ed25519-dalek`, `subtle`, and `x25519-dalek`; `BSD-2-Clause OR Apache-2.0 OR MIT` for `zerocopy` and `zerocopy-derive`; `(MIT OR Apache-2.0) AND Unicode-3.0` for `unicode-ident` and `unicode-normalization`.
- `Unicode-3.0` (18 entries, including the `icu_*` crates, `yoke`, `zerovec`, and related crates); `Zlib` for `const_panic`, `foldhash`, `konst`, `typewit`, and `zlib-rs`; `Zlib OR Apache-2.0 OR MIT` for `bytemuck`, `safe_arch`, `tinyvec`, and `wide`; `BSL-1.0` for `xxhash-rust`; `CDLA-Permissive-2.0` for `webpki-root-certs`.
- `MPL-2.0` for `as_variant`, `eyeball`, `eyeball-im`, `readlock`, and `readlock-tokio`; `MPL-2.0+` for `imbl` and `imbl-sized-chunks`.
- Disjunctive expressions with permissive choices: `Unlicense OR MIT` for `aho-corasick`, `byteorder`, and `memchr`; `0BSD OR MIT OR Apache-2.0` for `adler2`; `CC0-1.0 OR MIT-0 OR Apache-2.0` for `constant_time_eq` and `dunce`; `CC0-1.0 OR Apache-2.0 OR Apache-2.0 WITH LLVM-exception` for `blake3`; `Apache-2.0 WITH LLVM-exception OR Apache-2.0 OR MIT` for `linux-raw-sys`, `rustix`, and `wasi`; `BlueOak-1.0.0 OR MIT OR Apache-2.0` for `anymap3`; `MIT OR Apache-2.0 OR LGPL-2.1-or-later` for `r-efi`; `MIT OR Apache-2.0 OR BSD-1-Clause` for `fiat-crypto`; `MIT OR Apache-2.0 OR Zlib` for `lru-slab`; `MIT OR Zlib OR Apache-2.0` for `miniz_oxide`; `MIT OR BSD-3-Clause` for `if-addrs`; and the legacy slash forms `Apache-2.0/MIT` for `flume` and `Apache-2.0 / MIT` for `fnv`. None of these resolves to a copyleft-only obligation.

`cargo deny check licenses` reports `license-not-encountered` warnings for allow-list entries not seen on the configured targets in `deny.toml`: `CDLA-Permissive-2.0`, `NCSA`, `OpenSSL`, and `Unicode-DFS-2016`. These are warnings only. The allow list remains conservative; for example `CDLA-Permissive-2.0` appears on the wasm32 dependency `webpki-root-certs` 1.0.12, which is not reached by the configured targets in `deny.toml`.

The `bundled-sqlite` feature compiles the SQLite 3.54.1 amalgamation shipped inside `libsqlite3-sys` 0.40.0. The amalgamation is public-domain SQLite source and adds no new crate license to `cargo deny` output. Retain the SQLite public-domain notice in the binary distribution inventory together with the MIT notice for `libsqlite3-sys`. The `mxcat-feasibility` workspace crate is original MPL-2.0 code.

The project is MPL-2.0. Cargo dependencies retain their original licenses and SPDX attribution. For binary distributions, include the applicable upstream license texts and required notices, including Apache-2.0 NOTICE material and the SQLite public-domain notice where applicable, and make the corresponding source available as required by the project license and the third-party licenses. REUSE lint verifies file metadata for repository files; it does not replace the separate binary packaging and notice audit required before release. No upstream source, example, test fixture, or header is copied into this repository.

## Security advisories, bans, and sources

cargo-deny is configured with the repository `deny.toml`:

- `advisories ok`: no unignored RUSTSEC advisory was reported for the locked graph at review time. `yanked = "deny"` and `unmaintained = "all"` fail CI on yanked or unmaintained crates; `advisories.ignore` contains only reviewed unmaintained transitive exceptions with no safe upgrade (`RUSTSEC-2026-0370`, `RUSTSEC-2026-0371`, `RUSTSEC-2026-0372` for keyring/zbus 5.19, and `RUSTSEC-2026-0543` for chrono via matrix-sdk/oauth2). The advisory database changes over time, so CI must rerun this gate on every change.
- `bans ok`: no banned crates; `multiple-versions` is set to `warn` and `wildcards` to `allow`. Duplicate-version warnings appear mainly from the older crypto and procedural-macro stack pulled by `webrtc`/`rtc` 0.21.4 alongside the newer stack used by `matrix-sdk` 0.21.0. The lockfile contains multiple versions of several crate names when all cross-platform and optional entries are counted. These warnings do not fail the policy.
- `licenses ok`: results are described above, including possible `license-not-encountered` warnings for unused allow-list entries.
- `sources ok`: `unknown-registry` and `unknown-git` are denied; only `https://github.com/rust-lang/crates.io-index` is allowed and `allow-git` is empty. All third-party packages are crates.io registry packages.

## Candidates kept outside the build

The following reviewed candidates stay out of `Cargo.lock`, the binary, and the build graph:

- **rustrtc 0.6.17** (MIT): reserved as a possible alternative backend, not built. Its `DataChannel` implementation creates an unbounded internal event channel, so peak memory, cancellation, and provider compatibility would need measurement before adoption. Reconsider only if the preferred adapter fails a required test; compare identical workloads, measured peak memory, cancellation, provider compatibility, and Android linkage. Keep one backend in production.
- **RPort** (MIT client manifest): study only. It depends on rustrtc and carries its own DTLS signaling and known-hosts logic. Its TCP worker and client channel setup use unbounded queues; its empty-message EOF convention and loop exit close both directions and do not satisfy half-close and bounded-memory requirements. The small project-specific stream state machine is implemented in mxcat instead. Copying any source file would require a separate copyright and permission notice; a package declaration alone is not sufficient provenance.
- **rtc2tcp** (Unlicense): design reference only. It is Go and is not shipped, ported, linked, or invoked. Its bridge closes both endpoints on a TCP read termination, including EOF, which can discard a response after a request half-close.
- **RTCTunnel** (MIT): design reference only. It is Go, is not shipped, ported, linked, or invoked, and its broker is not a dependency. Its loopback-first default remains a design principle.

## Minimum supported Rust version

The workspace uses edition 2024, Cargo resolver 3, and `[workspace.package] rust-version = "1.96"`. Every workspace member, including `tools/feasibility`, inherits `rust-version.workspace = true`. The highest explicit `rust-version` among the resolved packages is **1.96**:

- `matrix-sdk`, `matrix-sdk-base`, `matrix-sdk-common`, `matrix-sdk-crypto`, `matrix-sdk-sqlite`, `matrix-sdk-indexeddb`, `matrix-sdk-store-encryption` 0.21.0, and `vodozemac` 0.12.0 declare 1.96.
- `rusqlite` 0.43.0, `uuid` 1.29.3, `konst` 0.4.3, `ruma-signatures` 0.23.0, and related Ruma crates declare 1.89.
- `libsqlite3-sys` 0.40.0 declares 1.88; `tokio` 1.54.2 declares 1.85.

The lockfile contains no package declaring a higher minimum. The workspace declares `rust-version = "1.96"` and the CI `minimum-rust` job pins Rust 1.96.0. `cargo +1.96.0 check --workspace --all-features --locked` passes for the current graph. The CI `minimum-rust` job runs the default check, default tests, and all-features check.

## CI coverage

`.github/workflows/ci.yml` pins every action to a reviewed commit SHA, keeps `permissions: contents: read`, disables checkout credential persistence, and runs validation from the workspace root:

- `stable`: formatting, default workspace check, clippy with `-D warnings`, workspace tests, rustdoc with `-D warnings`, Rust example check, and release `mxcat` build.
- `minimum-rust`: Rust 1.96.0 default check, default tests, and all-features check.
- `all-features`: all-features check, clippy, tests, isolated feature tests for `mxcat-matrix`, `mxcat-rtc`, and `mxcat-feasibility`, and workspace release build. The job installs `build-essential`, `cmake`, `pkg-config`, and `perl`; bundled SQLite needs no `libsqlite3-dev` package.
- `protocol`: `cargo test -p mxcat-protocol --locked`, also covered by the workspace test command.
- `fuzz`: nightly Rust toolchain, pinned cargo-fuzz 0.13.2, fuzz harness formatting and locked-manifest checks, and bounded 60-second `cargo fuzz run` smoke runs for `frame_decode`, `message_decode`, and `enrollment_decode` from the separate `fuzz/` workspace.
- `docs`: `bash scripts/check-docs.sh`, a pinned lychee 0.24.2 offline Markdown link check, and a local HTTP example smoke check.
- `secret-scan`: pinned gitleaks 8.30.1 commit-history scan (`gitleaks git`) with full checkout history (`fetch-depth: 0`) over the pull-request or push commit range, falling back to `HEAD` history when no base commit is available.
- `android-arm64`: pinned `nttld/setup-ndk` v1.6.0 with NDK r27c and `cargo check --workspace --all-features --all-targets --locked --target aarch64-linux-android`.
- `linux-arm64`: stable Rust with the pinned `aarch64-unknown-linux-gnu` target, `gcc-aarch64-linux-gnu` and `g++-aarch64-linux-gnu` cross tools, `CC`/`CXX`/`AR`/linker environment variables, and `cargo check --workspace --all-features --locked --target aarch64-unknown-linux-gnu`.
- `reuse`: pinned REUSE 6.3.0 `reuse lint`.
- `deny`: `scripts/check-deny-targets.py` asserts `deny.toml` graph targets cover every CI cross target, then pinned cargo-deny 0.22.3 runs `cargo deny check` for the main workspace and the separate `fuzz/` workspace. `deny.toml` targets `x86_64-unknown-linux-gnu`, `aarch64-unknown-linux-gnu`, and `aarch64-linux-android`.
- `local-signaling-off`: Linux feature-off build, fixture/A1/feature-off rejection harness, locked/offline local crate tests, the runtime `local_signaling_off` integration test, and sanitized summary.
- `local-signaling-on`: Linux feature-on detection/build/tests (`mxcat-cli` and runtime local-signaling integration tests) and direct loopback matrix; emits an explicit SKIP summary only when the `local-signaling` feature is absent at the revision.
- `local-signaling-mdns`: `mxcat-local --features mdns` tests and a socket-gated mDNS smoke with explicit SKIP when multicast/interface/Avahi scope or a feature-on binary is unavailable.
- `local-signaling-netns` and `local-signaling-podman`: isolated namespace and Podman skeleton jobs, disabled by default and gated by repository variables with explicit SKIP reasons for missing privileges, tools, pinned image digests, or a feature-on binary.
- `totp-v1-off`, `totp-v1-on`, `totp-v1-gates`, and `totp-v1-leak-scan`: TOTP feature-off/feature-on tests and fixtures, TOTP-specific MSRV checks, leak scanning, and resolved-feature/dependency metadata gates that keep Linux keyring and mDNS packages out of Android and default dependency metadata while verifying `mxcat-runtime`/`mxcat-cli` `totp-v1` wiring.

### Linux arm64 cross-build and protocol fuzzing

The `linux-arm64` CI job pins the Rust `aarch64-unknown-linux-gnu` target, installs `gcc-aarch64-linux-gnu` and `g++-aarch64-linux-gnu`, exports `CC_aarch64_unknown_linux_gnu`, `CXX_aarch64_unknown_linux_gnu`, `AR_aarch64_unknown_linux_gnu`, and `CARGO_TARGET_AARCH64_UNKNOWN_LINUX_GNU_LINKER`, then runs `cargo check --workspace --all-features --locked --target aarch64-unknown-linux-gnu`. The local validation run of this command with Rust 1.100.1 and Ubuntu `gcc-aarch64-linux-gnu` 13.3.0 exited 0 in 2m31s (compile-only; no arm64 execution or link/run test).

The `fuzz/` directory is a separate Cargo workspace (empty `[workspace]` root with its own `fuzz/Cargo.lock`) providing reviewed `cargo-fuzz` targets `frame_decode`, `message_decode`, and `enrollment_decode` over the safe public `mxcat-protocol` decoders plus round-trip invariants. It pins `libfuzzer-sys = 0.4.13` and uses the committed seed corpus under `fuzz/corpus/`. It does not add dependencies to or alter the main workspace lockfile; the root `cargo deny check` still checks the main graph, and the deny job also runs `cargo deny check` from `fuzz/` against the same `deny.toml`. Local validation built all three targets with nightly and ran a 5-second smoke for each target with no crashes or artifacts; the CI job runs each target for a bounded 60-second smoke (`-max_total_time=60`). This is bounded smoke coverage, not an extended campaign or a guarantee of bug-free decoders.

## Benchmark and backend-change policy

The pinned versions and lockfile are the baseline. Do not track branches or silently update either backend.

- A `matrix-sdk` version or feature change requires rerunning the full lock and policy gates, including `cargo tree --locked -e features -i matrix-sdk`, and confirming that `automatic-room-key-forwarding` remains absent from every resolved graph. Any feature that could restore room-key forwarding, plaintext delivery, or room-based fallback blocks the change.
- A WebRTC backend change or second backend requires a documented requirement and security review, source and manifest review at an exact revision, a license and provenance update, a new lockfile, `cargo deny check`, `reuse lint`, Linux and Android arm64 link probes, and loopback plus controlled network measurements. Compare setup p50/p95, first-byte time, sustained throughput, measured peak memory or high-water mark, CPU use, open file descriptors, cancellation and teardown behavior, and provider compatibility against identical workloads. Publish only measured results. The current local loopback baseline for the Linux implementation is recorded in [Performance](performance.md); one-hour soak and two-host measurements remain pending. A second backend does not ship in production; rustrtc is reconsidered only if webrtc-rs fails a required test.
- Any dependency update must keep the pinned backend versions exact, preserve MPL-2.0 and upstream notices, pass advisories, bans, licenses, and sources checks, and update this document with the actual resolved versions and results.

## Commands used

Run from the workspace root with Rust 1.100.1, cargo-deny 0.22.3, and reuse 6.3.0 unless noted. The Rust 1.96.0 probes use rustup toolchain `1.96.0`.

```bash
cargo generate-lockfile
cargo fetch --locked
cargo metadata --locked --format-version 1
cargo metadata --locked --all-features --format-version 1
cargo metadata --locked --format-version 1 --features mxcat-matrix/sdk
cargo metadata --locked --format-version 1 --features mxcat-rtc/webrtc-backend
cargo metadata --locked --all-features --filter-platform aarch64-linux-android --format-version 1
cargo tree --locked -e features -i matrix-sdk
cargo tree --locked -e features -i webrtc
cargo tree --locked -p mxcat-matrix --features sdk -e features -i matrix-sdk
cargo tree --locked -p mxcat-rtc --features webrtc-backend -e features -i webrtc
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
cargo clippy --workspace --all-targets --locked -- -D warnings
cargo clippy --workspace --all-targets --all-features --locked -- -D warnings
cargo fmt --all -- --check
cargo deny check
(cd fuzz && cargo deny check)
reuse lint
git diff --check
rustup toolchain install 1.96.0 --profile minimal --component rustfmt,clippy
cargo +1.96.0 check --workspace --all-features --locked
cargo +1.96.0 test --workspace --locked
rustup target add aarch64-linux-android
cargo check --workspace --all-features --locked --target aarch64-linux-android
```

The default workspace graph includes both backends because `mxcat-runtime`'s default features enable `mxcat-matrix/sdk` and `mxcat-rtc/webrtc-backend`, and `mxcat-cli` depends on `mxcat-runtime` with default features. Accordingly, `cargo tree --locked -e features -i matrix-sdk` and `cargo tree --locked -e features -i webrtc` select the pinned packages with the features listed above, and default `cargo tree --locked -d` reports duplicate-version entries (for example the parallel `aead`, `aes`, `base64`, and `thiserror` versions) rather than reporting nothing. Workspace-scoped `--features mxcat-matrix/sdk` and `--features mxcat-rtc/webrtc-backend` options add features on top of the default workspace graph; the isolated `-p mxcat-matrix --features sdk` and `-p mxcat-rtc --features webrtc-backend` commands select only the named package graph. Without the feature, `cargo tree --locked -p mxcat-matrix -e features -i matrix-sdk` and `cargo tree --locked -p mxcat-rtc -e features -i webrtc` report that the package is not selected. Targeted and live test results are summarized in [Verification and tests](testing.md) and [CHANGELOG](../CHANGELOG.md).
