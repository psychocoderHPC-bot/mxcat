#!/usr/bin/env bash
# SPDX-FileCopyrightText: 2026 mxcat contributors
# SPDX-License-Identifier: MPL-2.0
#
# Reproducible local loopback performance baseline harness for mxcat.
#
# Fixed workload (see crates/mxcat-runtime/tests/performance_loopback.rs):
# - test-only in-memory Matrix signaling and RTC loopback backends (no
#   Matrix, STUN, TURN or non-loopback network activity)
# - 100 listen/connect/echo setup/teardown cycles plus 3 warmup cycles
# - 5 x 64 MiB download transfers plus 1 warmup transfer
# - one process, 4 tokio worker threads, host-only IPv4 loopback
#
# Raw output is written only under --out (default: a fresh /tmp directory);
# the script never writes benchmark artifacts into the repository.

set -euo pipefail

usage() {
    cat <<'EOF'
Usage: scripts/bench-loopback.sh [OPTIONS]

Options:
  --out DIR    Write raw logs, metadata and summary to DIR.
               Default: a fresh unique ${TMPDIR:-/tmp}/mxcat-bench-<UTC timestamp>-XXXXXX
               directory
  --dry-run    Print metadata and the cargo command without building or running.
  -h, --help   Show this help.

Environment:
  CARGO_TARGET_DIR          Cargo target directory (recommended outside repo)
  CARGO_BUILD_JOBS          Cargo build parallelism
  MXCAT_BENCH_CLK_TCK        Linux USER_HZ for /proc/self/stat CPU ticks (default 100)

The benchmark requires a release test build and is expected to take several
minutes on a cold target directory. Run it from any directory; it locates the
repository from this script path.
EOF
}

out=""
dry_run=0
while (($# > 0)); do
    case "$1" in
        --out)
            if (($# < 2)); then
                printf 'error: --out requires a directory\n' >&2
                exit 2
            fi
            out="$2"
            shift 2
            ;;
        --out=*)
            out="${1#--out=}"
            shift
            ;;
        --dry-run)
            dry_run=1
            shift
            ;;
        -h|--help)
            usage
            exit 0
            ;;
        *)
            printf 'error: unknown option: %s\n' "$1" >&2
            usage >&2
            exit 2
            ;;
    esac
done

repo_root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
default_prefix=""
if [[ -z "$out" ]]; then
    default_prefix="${TMPDIR:-/tmp}/mxcat-bench-$(date -u +%Y%m%dT%H%M%SZ)"
    if ((dry_run == 1)); then
        out="${default_prefix}-XXXXXX"
    fi
fi

if ! command -v cargo >/dev/null 2>&1; then
    printf 'error: cargo is not available\n' >&2
    exit 1
fi

commit="$(git -C "$repo_root" rev-parse HEAD)"
tree="$(git -C "$repo_root" rev-parse 'HEAD^{tree}')"
subject="$(git -C "$repo_root" log -1 --format='%s')"
if [[ -n "$(git -C "$repo_root" status --porcelain)" ]]; then
    dirty="true"
else
    dirty="false"
fi
rustc_version="$(rustc --version)"
cargo_version="$(cargo --version)"
kernel="$(uname -srm)"
hostname="$(hostname 2>/dev/null || printf unknown)"
cpu_count="$(nproc 2>/dev/null || printf unknown)"
cpu_model="$(awk -F: '/^model name/ {gsub(/^ +/, "", $2); print $2; exit}' /proc/cpuinfo 2>/dev/null || true)"
if [[ -z "$cpu_model" ]]; then
    cpu_model="unknown"
fi
mem_total="$(awk '/^MemTotal:/ {print $2 " kB"}' /proc/meminfo 2>/dev/null || true)"
if [[ -z "$mem_total" ]]; then
    mem_total="unknown"
fi
if [[ -n "${MXCAT_BENCH_CLK_TCK:-}" ]]; then
    clk_tck="$MXCAT_BENCH_CLK_TCK"
else
    clk_tck="$(getconf CLK_TCK 2>/dev/null || printf 100)"
fi
if ! [[ "$clk_tck" =~ ^[1-9][0-9]*$ ]]; then
    printf 'error: invalid CLK_TCK value %q (expected positive integer)\n' "$clk_tck" >&2
    exit 2
fi
clk_tck_max=1000000
if (( ${#clk_tck} > ${#clk_tck_max} )) || \
    { (( ${#clk_tck} == ${#clk_tck_max} )) && [[ "$clk_tck" > "$clk_tck_max" ]]; }; then
    printf 'error: CLK_TCK value %s exceeds supported maximum %s\n' \
        "$clk_tck" "$clk_tck_max" >&2
    exit 2
fi
target_dir="${CARGO_TARGET_DIR:-$repo_root/target}"
jobs="${CARGO_BUILD_JOBS:-$(nproc 2>/dev/null || printf 1)}"
timestamp="$(date -u +%Y-%m-%dT%H:%M:%SZ)"
command_text="cargo test --release -p mxcat-runtime --test performance_loopback --all-features --locked -- --ignored --nocapture"

metadata() {
    printf 'timestamp=%s\n' "$timestamp"
    printf 'repo_root=%s\n' "$repo_root"
    printf 'commit=%s\n' "$commit"
    printf 'tree=%s\n' "$tree"
    printf 'subject=%s\n' "$subject"
    printf 'worktree_dirty=%s\n' "$dirty"
    printf 'rustc=%s\n' "$rustc_version"
    printf 'cargo=%s\n' "$cargo_version"
    printf 'hostname=%s\n' "$hostname"
    printf 'kernel=%s\n' "$kernel"
    printf 'cpu_count=%s\n' "$cpu_count"
    printf 'cpu_model=%s\n' "$cpu_model"
    printf 'mem_total=%s\n' "$mem_total"
    printf 'clk_tck=%s\n' "$clk_tck"
    printf 'target_dir=%s\n' "$target_dir"
    printf 'build_jobs=%s\n' "$jobs"
    printf 'workload=100_cycles+5x64MiB_in_memory_loopback\n'
    printf 'command=%s\n' "$command_text"
}

if ((dry_run == 1)); then
    printf 'bench-loopback dry-run\n'
    metadata
    printf 'output_dir=%s\n' "$out"
    exit 0
fi

if [[ -z "$out" ]]; then
    out="$(mktemp -d "${default_prefix}-XXXXXX")"
fi
if [[ "$out" != /* ]]; then
    out="$(pwd)/$out"
fi
mkdir -p "$out"
case "$out/" in
    "$repo_root"/*)
        printf 'warning: output directory is inside the repository checkout; do not commit raw artifacts\n' >&2
        ;;
esac

metadata >"$out/metadata.txt"
{
    printf '# bench-loopback run\n'
    printf 'metadata: %s/metadata.txt\n' "$out"
    printf 'raw log: %s/raw.log\n' "$out"
    printf 'started: %s\n' "$timestamp"
} >"$out/run.txt"

printf 'bench-loopback: commit=%s tree=%s dirty=%s\n' "$commit" "$tree" "$dirty"
printf 'bench-loopback: host=%s cpus=%s target=%s\n' "$hostname" "$cpu_count" "$target_dir"
printf 'bench-loopback: raw output -> %s/raw.log\n' "$out"

set +e
(
    cd "$repo_root"
    CARGO_BUILD_JOBS="$jobs" MXCAT_BENCH_CLK_TCK="$clk_tck" \
        cargo test --release -p mxcat-runtime --test performance_loopback \
        --all-features --locked -- --ignored --nocapture
) 2>&1 | tee "$out/raw.log"
status="${PIPESTATUS[0]}"
set -e

printf 'exit_status=%s\n' "$status" >"$out/run.txt"
grep -E '^BENCH_(METRIC|NOTE) ' "$out/raw.log" >"$out/summary.txt" || true
{
    printf 'finished=%s\n' "$(date -u +%Y-%m-%dT%H:%M:%SZ)"
    printf 'exit_status=%s\n' "$status"
} >>"$out/run.txt"
if [[ -s "$out/summary.txt" ]]; then
    printf '\nbench-loopback summary:\n'
    cat "$out/summary.txt"
fi
if command -v sha256sum >/dev/null 2>&1; then
    (
        cd "$out"
        sha256sum metadata.txt raw.log summary.txt >SHA256SUMS
    )
fi
printf '\nbench-loopback: artifacts under %s\n' "$out"
exit "$status"
