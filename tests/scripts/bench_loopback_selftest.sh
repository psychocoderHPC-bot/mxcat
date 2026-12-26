#!/usr/bin/env bash
# SPDX-FileCopyrightText: 2026 mxcat contributors
# SPDX-License-Identifier: MPL-2.0
#
# Self-tests for scripts/bench-loopback.sh output directory and CLK_TCK handling.

set -euo pipefail

script_dir="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd -P)"
repo_root="$(cd -- "$script_dir/../.." && pwd -P)"
bench_script="$repo_root/scripts/bench-loopback.sh"
work="$(mktemp -d "${TMPDIR:-/tmp}/mxcat-bench-selftest-XXXXXX")"
trap 'rm -rf -- "$work"' EXIT

mkdir -p "$work/bin" "$work/tmp"
cat >"$work/bin/cargo" <<'STUB'
#!/usr/bin/env bash
case "${1:-}" in
    --version)
        printf 'cargo stub\n'
        ;;
    test)
        printf 'BENCH_METRIC cycles=1\n'
        ;;
    *)
        exit 2
        ;;
esac
STUB
cat >"$work/bin/rustc" <<'STUB'
#!/usr/bin/env bash
if [[ "${1:-}" == "--version" ]]; then
    printf 'rustc stub\n'
    exit 0
fi
exit 2
STUB
cat >"$work/bin/date" <<'STUB'
#!/usr/bin/env bash
if [[ "${1:-}" == "-u" ]]; then
    case "${2:-}" in
        +%Y%m%dT%H%M%SZ)
            printf '20260101T000000\n'
            exit 0
            ;;
        +%Y-%m-%dT%H:%M:%SZ)
            printf '2026-01-01T00:00:00Z\n'
            exit 0
            ;;
    esac
fi
exec /bin/date "$@"
STUB
chmod 0755 "$work/bin/cargo" "$work/bin/rustc" "$work/bin/date"

run_bench() {
    local out_file="$1"
    shift
    env -u MXCAT_BENCH_CLK_TCK PATH="$work/bin:$PATH" TMPDIR="$work/tmp" \
        bash "$bench_script" "$@" >"$out_file" 2>&1
}

run_bench "$work/dry-run.out" --dry-run
dry_out="$work/tmp/mxcat-bench-20260101T000000-XXXXXX"
if ! grep -qx 'bench-loopback dry-run' "$work/dry-run.out"; then
    printf 'bench-loopback selftest: missing dry-run header\n' >&2
    cat "$work/dry-run.out" >&2
    exit 1
fi
if ! grep -qx "output_dir=$dry_out" "$work/dry-run.out"; then
    printf 'bench-loopback selftest: unexpected dry-run default output directory\n' >&2
    cat "$work/dry-run.out" >&2
    exit 1
fi
if [[ -e "$dry_out" ]]; then
    printf 'bench-loopback selftest: dry-run created default output directory: %s\n' \
        "$dry_out" >&2
    exit 1
fi

env -u MXCAT_BENCH_CLK_TCK PATH="$work/bin:$PATH" TMPDIR="$work/tmp" \
    MXCAT_BENCH_CLK_TCK=250 bash "$bench_script" --dry-run \
    >"$work/clk-override.out" 2>&1
if ! grep -qx 'clk_tck=250' "$work/clk-override.out"; then
    printf 'bench-loopback selftest: MXCAT_BENCH_CLK_TCK override was not honored\n' >&2
    cat "$work/clk-override.out" >&2
    exit 1
fi

if env -u MXCAT_BENCH_CLK_TCK PATH="$work/bin:$PATH" TMPDIR="$work/tmp" \
    MXCAT_BENCH_CLK_TCK=not-a-number bash "$bench_script" --dry-run \
    >"$work/clk-invalid.out" 2>&1; then
    printf 'bench-loopback selftest: invalid MXCAT_BENCH_CLK_TCK was accepted\n' >&2
    cat "$work/clk-invalid.out" >&2
    exit 1
fi
if ! grep -q 'invalid CLK_TCK value' "$work/clk-invalid.out"; then
    printf 'bench-loopback selftest: invalid CLK_TCK lacked diagnostic\n' >&2
    cat "$work/clk-invalid.out" >&2
    exit 1
fi

for oversized in 1000001 18446744073709551616; do
    if env -u MXCAT_BENCH_CLK_TCK PATH="$work/bin:$PATH" TMPDIR="$work/tmp" \
        MXCAT_BENCH_CLK_TCK="$oversized" bash "$bench_script" --dry-run \
        >"$work/clk-oversized.out" 2>&1; then
        printf 'bench-loopback selftest: oversized MXCAT_BENCH_CLK_TCK %s was accepted\n' \
            "$oversized" >&2
        cat "$work/clk-oversized.out" >&2
        exit 1
    fi
    if ! grep -q 'exceeds supported maximum' "$work/clk-oversized.out"; then
        printf 'bench-loopback selftest: oversized CLK_TCK %s lacked diagnostic\n' \
            "$oversized" >&2
        cat "$work/clk-oversized.out" >&2
        exit 1
    fi
done

run_bench "$work/run1.out" &
pid1=$!
run_bench "$work/run2.out" &
pid2=$!
wait "$pid1"
wait "$pid2"

out1="$(sed -n 's/^bench-loopback: artifacts under //p' "$work/run1.out")"
out2="$(sed -n 's/^bench-loopback: artifacts under //p' "$work/run2.out")"
if [[ -z "$out1" || -z "$out2" ]]; then
    printf 'bench-loopback selftest: missing artifact directory in output\n' >&2
    cat "$work/run1.out" "$work/run2.out" >&2
    exit 1
fi
if [[ "$out1" == "$out2" ]]; then
    printf 'bench-loopback selftest: default output directory collided: %s\n' "$out1" >&2
    exit 1
fi
for dir in "$out1" "$out2"; do
    case "$dir" in
        "$work/tmp"/mxcat-bench-*) ;;
        *)
            printf 'bench-loopback selftest: unexpected output directory: %s\n' "$dir" >&2
            exit 1
            ;;
    esac
    if [[ ! -f "$dir/metadata.txt" || ! -f "$dir/raw.log" || ! -f "$dir/summary.txt" || ! -f "$dir/run.txt" ]]; then
        printf 'bench-loopback selftest: missing artifacts under %s\n' "$dir" >&2
        exit 1
    fi
    if ! grep -qx 'BENCH_METRIC cycles=1' "$dir/raw.log"; then
        printf 'bench-loopback selftest: raw log content missing under %s\n' "$dir" >&2
        cat "$dir/raw.log" >&2
        exit 1
    fi
    for expected in \
        '# bench-loopback run' \
        "metadata: $dir/metadata.txt" \
        "raw log: $dir/raw.log" \
        'started: 2026-01-01T00:00:00Z' \
        'finished=2026-01-01T00:00:00Z' \
        'exit_status=0'; do
        if ! grep -Fqx -- "$expected" "$dir/run.txt"; then
            printf 'bench-loopback selftest: run.txt missing %s under %s\n' \
                "$expected" "$dir" >&2
            cat "$dir/run.txt" >&2
            exit 1
        fi
    done
    if [[ "$(grep -c '^exit_status=' "$dir/run.txt")" != "1" ]]; then
        printf 'bench-loopback selftest: run.txt has duplicate or missing exit_status under %s\n' \
            "$dir" >&2
        cat "$dir/run.txt" >&2
        exit 1
    fi
    mode="$(stat -c '%a' "$dir" 2>/dev/null || printf unknown)"
    if [[ "$mode" != "700" ]]; then
        printf 'bench-loopback selftest: default output directory mode is %s, expected 700: %s\n' \
            "$mode" "$dir" >&2
        exit 1
    fi
done

explicit="$work/explicit"
run_bench "$work/explicit.out" --out "$explicit"
if [[ ! -f "$explicit/metadata.txt" ]]; then
    printf 'bench-loopback selftest: explicit --out was not honored\n' >&2
    cat "$work/explicit.out" >&2
    exit 1
fi

printf 'bench-loopback selftest: PASS\n'
