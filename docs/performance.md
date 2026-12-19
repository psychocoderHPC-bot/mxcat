<!-- SPDX-FileCopyrightText: 2026 mxcat contributors -->
<!-- SPDX-License-Identifier: MPL-2.0 -->

# Performance methodology and local loopback baseline

This page records the reproducible local loopback performance baseline for the
Linux v1 implementation. The current main is
`f67a2e684709717479cf33dc5ca4ba8d2c806270` (tree
`7694c14986d4fd2fd3ffceba3810df6871321693`, same tree as PR #2 head `9b3dbca`);
historical I24 validation was at pre-PR #1/#2 main
`e3a502501b97b4d4ba779aaa34e4b638cb9e0688` (tree
`bfcb5e7e1099684400ba04c22e33b14562576aea`). The benchmark harness,
example systemd units, and documentation were added on branch
`mxcat/final-docs-perf-systemd` and integrated into main; the measurements were
taken on 2026-12-18 UTC on `hal` and `fwk394` using the release test build of
the harness against the pre-I24 production source at the T27 base commit.
Later T28/T29/T30 changes serialize runtime credential and refresh persistence
paths, and PR #1/#2 added feature-gated local signaling, TOTP, device naming,
refresh and security changes; the benchmark was not rerun in I24 or after the
PR #1/#2 merge (only compile/list, script `--help`, and dry-run checks passed).
The figures below therefore remain the historical loopback baseline for the
in-memory test backends, not a current-tree re-measurement. The recorded
`metadata.txt` has `worktree_dirty=true` because the new harness test file was
present as an untracked addition atop that T27 base commit; no production crate
differed from that commit.

**Scope.** This baseline exercises the runtime daemon, Unix IPC, deterministic
engine state machine, TCP forwarding, and loopback RTC framing with the
test-only in-memory Matrix-signaling and RTC backends from
`crates/mxcat-runtime/tests/engine_common`. It makes no Matrix, STUN, TURN,
TLS, DTLS/SCTP, or non-loopback network calls. It is not a measurement of
real WebRTC, Matrix signaling latency, browser traffic, or a two-host path.
Design-required one-hour soak and two-host performance measurements remain
pending external work and are not claimed here.

## Reproducible harness

- Harness: [`crates/mxcat-runtime/tests/performance_loopback.rs`](../crates/mxcat-runtime/tests/performance_loopback.rs),
  an ignored integration test that prints `BENCH_NOTE` and `BENCH_METRIC`
  lines.
- Driver: [`scripts/bench-loopback.sh`](../scripts/bench-loopback.sh). It
  records commit, tree, worktree cleanliness, host hardware/kernel, Rust and
  Cargo versions, build settings, and the exact command; it writes the raw
  log, metadata, parsed summary, and `SHA256SUMS` only under `--out` (default
  a fresh `/tmp/mxcat-bench-*` directory) and never commits artifacts.
- Fixed command:

```bash
CARGO_TARGET_DIR=/home/agent/mxcat-t27/target CARGO_BUILD_JOBS=16 \
  cargo test --release -p mxcat-runtime --test performance_loopback \
  --all-features --locked -- --ignored --nocapture
```

- Typical invocation on a validation host (detached without a controlling
  terminal):

```bash
setsid -w env CARGO_TARGET_DIR=/home/agent/mxcat-t27/target \
  CARGO_BUILD_JOBS=16 scripts/bench-loopback.sh \
  --out /home/agent/mxcat-t27/bench-hal </dev/null
```

- Dry run and syntax check: `scripts/bench-loopback.sh --dry-run --out
  /tmp/mxcat-bench-dry` prints metadata and the command without building or
  running; `bash -n scripts/bench-loopback.sh` and `--help` also pass.

### Fixed workload

- One test process, `#[tokio::test(flavor = "multi_thread", worker_threads =
  4)]`, two in-process runtime engines (listener and connector) with the
  test-only loopback backends, and one loopback TCP target/application pair.
- Host-only IPv4 loopback ICE policy (`--no-stun --turn off` equivalent:
  empty STUN list, `no_stun=true`, `turn=off`); listener defaults: heartbeat
  20 s, lease timeout 120 s, handshake timeout 30 s.
- Listener/connector setup window: `discovery_timeout_ms = 300`, `wait_ms =
  1000`. The 300 ms discovery collection deadline is the same bounded test
  value used by the loopback integration tests; it dominates the measured
  setup/discovery latency (see noise notes).
- Warmup: 3 listen/connect/echo/stop cycles and 1 x 64 MiB transfer before
  measurement.
- 100 measured cycles: start listener, wait for `listening`, start connector,
  wait for `ready`, perform one-byte probe `P` -> `P` over the local TCP bind,
  stop connector, stop listener. `listen_start` is listener `Listen` request
  to `listening`; `setup_discovery` is the connector `Connect` request through
  the `ready` event (IPC + discovery round + loopback signaling/RTC
  negotiation + local bind); `first_byte` is local `TcpStream::connect` +
  one-byte write/read through the forwarded stream; `cycle` is the complete
  cycle including teardown. Percentiles use linear interpolation over the 100
  sorted samples.
- Sustained throughput: one persistent ready session, then 5 measured 64 MiB
  downloads from the target through the connector's local TCP bind, each
  verified byte-for-byte against the deterministic 64 KiB repeating block
  generated from seed `0x6d786361742d7065`. Throughput is measured from
  writing the one-byte `G` trigger to the last byte read; `MiB/s` uses
  64 * 1024 * 1024 bytes per transfer.
- Resources measured across the 100-cycle and throughput phase in the single
  test process (which contains both loopback endpoints, the simulated
  transport, and the application client): `VmRSS` start/end and cumulative
  `VmHWM` peak from `/proc/self/status`; file descriptor count before/after
  and sampled peak every 2 ms from `/proc/self/fd`; CPU user/sys from
  `/proc/self/stat` with Linux `USER_HZ = 100`, plus average cores
  (`(user+sys)/wall`).

## Environments

| Host | Hardware and kernel | Userspace / build |
|---|---|---|
| `hal` | container `c692209a108c`, x86_64, 64 CPUs AMD EPYC 7452 32-Core Processor, 263,766,700 kB RAM (~251.5 GiB), Linux `6.8.0-149-generic` | rustc/cargo 1.100.1 (`20ddd0171`/`3acc79c0c`), `CARGO_TARGET_DIR=/home/agent/mxcat-t27/target`, release test build, `CARGO_BUILD_JOBS=16` |
| `fwk394` | container `337def6dbb2f`, x86_64, 28 CPUs Intel Xeon W-2175 @ 2.50 GHz, 131,567,104 kB RAM (~125.5 GiB), Linux `5.15.0-208-generic`, IPv6 disabled in the container | rustc/cargo 1.100.1, same target layout, release test build, `CARGO_BUILD_JOBS=14` |

## Measured results

Both hosts ran the final harness with no warnings and `BENCH_METRIC
result=PASS`. Values below are from those recorded runs; raw logs stayed
outside the repository.

| Metric | `hal` | `fwk394` |
|---|---:|---:|
| Cycles measured | 100 | 100 |
| Cycle total wall (100 cycles) | 31.995 s | 32.031 s |
| Cycle ms p50 / p95 | 319.973 / 320.898 | 320.074 / 321.327 |
| Cycle ms mean / min / max | 319.946 / 315.005 / 321.090 | 320.310 / 318.207 / 340.122 |
| Listener start ms p50 / p95 | 2.611 / 2.747 | 10.731 / 13.068 |
| Setup/discovery ms p50 / p95 | 316.220 / 317.172 | 307.895 / 311.702 |
| Setup/discovery ms mean / min / max | 316.190 / 312.598 / 317.761 | 308.515 / 303.684 / 321.806 |
| First-byte ms p50 / p95 | 0.558 / 0.691 | 0.768 / 0.920 |
| First-byte ms mean / min / max | 0.575 / 0.374 / 1.434 | 0.777 / 0.557 / 0.976 |
| 64 MiB throughput mean | 359.844 MiB/s | 1,180.263 MiB/s |
| 64 MiB throughput min / max | 350.094 / 377.949 | 642.540 / 1,392.639 |
| Throughput per iteration (MiB/s) | 350.094, 353.896, 361.398, 355.882, 377.949 | 642.540, 1,114.922, 1,379.966, 1,392.639, 1,371.249 |
| 5 x 64 MiB transfer wall | 0.890 s | 0.296 s |
| Measured phase wall | 33.208 s | 32.647 s |
| RSS start / end / high-water (`VmHWM`) | 8.879 / 9.887 / 9.887 MiB | 5.934 / 6.973 / 6.973 MiB |
| FD start / end / sampled high-water | 19 / 19 / 25 | 19 / 19 / 25 |
| CPU user / sys | 1.440 / 3.040 s | 1.960 / 1.770 s |
| Average CPU cores | 0.135 | 0.114 |

Recorded raw artifact hashes (outside git; SHA-256):

- `hal`: `metadata.txt` `c61c25fb84b6bd3c180edfb0ef1d05ff04f2b87992ff5db5ff2cbe072cc42c01`; `raw.log` `167b8369445e1d7b639caaad20068b1cc782510fe129b2fd58e5550a976b3983`; `summary.txt` `47aaefe9f447b4e40f2806056ea5150159f5e3f664d3b46c89c05bbdfc13bc93`.
- `fwk394`: `metadata.txt` `1f9e7c64c7c16a8ae597f7365d42a42fca065f575cd8c3d2b17b9f3a2793af1d`; `raw.log` `8e7f23604dcca9ff5c27074671fed5d0dc84debd3111dfd63abe590402591581`; `summary.txt` `57d551fb698a3e2564aafb6085d89b748e3ee8b7e7464d0db102797c5df36c22`.

## Noise notes and interpretation limits

- **Single process, simulated transport.** Each row covers both daemon
  endpoints plus the test client in one process. RSS and CPU are whole-process
  figures, not per-endpoint measurements. The in-memory loopback backend
  omits Matrix HTTP/Olm signaling, real WebRTC ICE/DTLS/SCTP, TURN relay,
  encryption, and cross-host scheduling; memory and throughput do not predict
  the production WebRTC path.
- **Discovery window dominates setup.** `setup_discovery` includes the fixed
  300 ms discovery collection deadline used by the loopback harness: p50 is
  about 308-316 ms, while the rest of the connector setup and handshake is
  roughly 8-17 ms. A production default `--discovery-timeout` is 3 s, so
  user-visible discovery waits depend on that configured deadline and network
  signaling; do not read the 316 ms p50 as a pure handshake cost.
- **Throughput differs by host.** Both hosts produced consistent means across
  repeated local runs (`hal` ~356-360 MiB/s, `fwk394` ~1,180 MiB/s), despite
  the in-memory transport. The cause of the roughly 3x host difference was
  not investigated; it may reflect CPU generation, kernel, container CPU
  scheduling, or host load. Iteration variance within each host is recorded
  above (for example `fwk394` min 642.5 vs max 1,392.6 MiB/s).
- **Shared containers.** The compute targets reported `sharing: unknown`, so
  the containers may share hosts with other workloads. Runs used detached
  `setsid -w ... </dev/null` sessions; each host result is one run of the
  fixed harness (100 cycles and 5 transfers), not a distribution over
  repeated full runs.
- **Resource sampling.** FD high-water is sampled every 2 ms and can miss
  shorter-lived descriptors; RSS high-water includes the warmup cycles and is
  cumulative for the test process; CPU resolution is 10 ms ticks (100 Hz).
  The low RSS (~7-10 MiB) reflects the in-memory test backends, not the
  production Matrix SDK/WebRTC working set.
- **Warmup and cache.** Three cycle warmups and one 64 MiB warmup transfer
  precede measurement; the release test binary was already built (compile
  time is not part of any metric).

## Design-required metrics and pending work

| Design sections 6 and 8 metric | Status | Evidence |
|---|---|---|
| Setup/discovery p50/p95 | Local loopback baseline measured | table above; fixed 300 ms discovery deadline noted |
| First-byte p50/p95 | Local loopback baseline measured | table above (one-byte probe through forwarded TCP stream) |
| Sustained throughput (64 MiB, multiple iterations) | Local loopback baseline measured | 5 x 64 MiB per host, byte-verified; table above |
| RSS / CPU / FD high-water | Local loopback baseline measured (process-wide) | table above; single-process simulated stack |
| 100-cycle session setup/teardown | Measured on both hosts | 100 cycles per host, ~32 s each; table above |
| One-hour soak | PENDING-EXTERNAL | Not run; requires a dedicated long-running session on selected paths |
| Two-host / real Matrix/WebRTC/TURN/OpenCode measurements | PENDING-EXTERNAL | Not run; live two-host transfer correctness was recorded earlier without this benchmark's percentile/resource methodology |

Reproduce the local baseline with the harness above; keep raw output outside
the repository and do not present it as a two-host or production-path result.
