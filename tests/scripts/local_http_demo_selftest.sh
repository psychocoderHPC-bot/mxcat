#!/usr/bin/env bash
# SPDX-FileCopyrightText: 2026 mxcat contributors
# SPDX-License-Identifier: MPL-2.0
#
# Self-tests for examples/local-http-demo.sh port validation.

set -euo pipefail

script_dir="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd -P)"
repo_root="$(cd -- "$script_dir/../.." && pwd -P)"
demo_script="$repo_root/examples/local-http-demo.sh"
work="$(mktemp -d "${TMPDIR:-/tmp}/mxcat-local-http-demo-selftest-XXXXXX")"
trap 'rm -rf -- "$work"' EXIT

mkdir -p "$work/bin" "$work/tmp"
cat >"$work/bin/python3" <<'STUB'
#!/usr/bin/env bash
printf '%s\n' "$*" >"$PYTHON_STUB_LOG"
exit 0
STUB
chmod 0755 "$work/bin/python3"

run_demo() {
    local log_file="$1"
    shift
    env PATH="$work/bin:$PATH" TMPDIR="$work/tmp" PYTHON_STUB_LOG="$log_file" \
        bash "$demo_script" "$@"
}

invalid_ports=(08 0100000 0 00 00001 09 65536 99999 0x10 -1 1abc "80 " " 80" "")
for port in "${invalid_ports[@]}"; do
    stub_log="$work/invalid-python.log"
    status=0
    run_demo "$stub_log" "$port" >"$work/out" 2>"$work/err" || status=$?
    if [[ "$status" -ne 2 ]]; then
        printf 'local-http-demo selftest: port %q exited %s, expected 2\n' \
            "$port" "$status" >&2
        cat "$work/err" >&2
        exit 1
    fi
    if [[ -s "$work/out" ]]; then
        printf 'local-http-demo selftest: port %q produced stdout\n' "$port" >&2
        cat "$work/out" >&2
        exit 1
    fi
    if ! grep -q 'error: port must be a decimal integer from 1 to 65535' "$work/err"; then
        printf 'local-http-demo selftest: port %q lacked diagnostic\n' "$port" >&2
        cat "$work/err" >&2
        exit 1
    fi
    if grep -qi 'arithmetic' "$work/err"; then
        printf 'local-http-demo selftest: port %q triggered shell arithmetic error\n' \
            "$port" >&2
        cat "$work/err" >&2
        exit 1
    fi
    if [[ -e "$stub_log" ]]; then
        printf 'local-http-demo selftest: port %q invoked python3\n' "$port" >&2
        exit 1
    fi
done

for port in 1 4096 65535; do
    stub_log="$work/valid-python.log"
    rm -f -- "$stub_log"
    run_demo "$stub_log" "$port" >"$work/out" 2>"$work/err"
    if ! grep -q "Serving synthetic mxcat content on http://127.0.0.1:${port}/" "$work/out"; then
        printf 'local-http-demo selftest: valid port %q lacked serving banner\n' \
            "$port" >&2
        cat "$work/out" >&2
        exit 1
    fi
    expected="-m http.server ${port} --bind 127.0.0.1 --directory "
    if [[ "$(cat "$stub_log")" != "$expected"* ]]; then
        printf 'local-http-demo selftest: valid port %q invoked python3 with %q\n' \
            "$port" "$(cat "$stub_log" 2>/dev/null || true)" >&2
        exit 1
    fi
done

printf 'local-http-demo-selftest: PASS\n'
