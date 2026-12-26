#!/usr/bin/env bash
# SPDX-FileCopyrightText: 2026 mxcat contributors
# SPDX-License-Identifier: MPL-2.0
#
# Start a disposable HTTP fixture on loopback for trying mxcat forwarding.
# Usage: ./examples/local-http-demo.sh [port]
# The fixture serves a generated temporary directory containing "mxcat-ok".
# It is synthetic demo data: never point it at a home directory or real data.

set -euo pipefail

port="${1-4096}"
if ! [[ "$port" =~ ^[1-9][0-9]{0,4}$ ]] || (( 10#$port > 65535 )); then
  printf 'error: port must be a decimal integer from 1 to 65535 (no leading zeros)\n' >&2
  exit 2
fi

demo_dir="$(mktemp -d)"
cleanup() {
  rm -rf "$demo_dir"
}
trap cleanup EXIT INT TERM

printf 'mxcat-ok\n' >"$demo_dir/index.html"
printf 'Serving synthetic mxcat content on http://127.0.0.1:%s/\n' "$port"
printf 'Press Ctrl+C to stop and remove the temporary directory.\n'
python3 -m http.server "$port" --bind 127.0.0.1 --directory "$demo_dir"
