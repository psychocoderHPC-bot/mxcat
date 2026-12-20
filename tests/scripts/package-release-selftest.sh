#!/usr/bin/env bash
# SPDX-FileCopyrightText: 2026 mxcat contributors
# SPDX-License-Identifier: MPL-2.0
#
# Negative and positive dry-run self-tests for release target validation.

set -euo pipefail

script_dir="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd -P)"
repo_root="$(cd -- "$script_dir/../.." && pwd -P)"
release_script="$repo_root/scripts/package-release.sh"
work="$(mktemp -d "${TMPDIR:-/tmp}/mxcat-release-selftest-XXXXXX")"
trap 'rm -rf -- "$work"' EXIT

fake_binary="$work/fake-mxcat"
printf 'not an ELF binary\n' >"$fake_binary"
chmod 0755 "$fake_binary"

bad_targets=(
  x86_64
  x86_64-apple-darwin
  aarch64-unknown-freebsd
  x86_64-unknown-linux
  x86_64-unknown-linux-gnu-musl
  x86_64-unknown-windows-gnu
  i686-unknown-linux-gnu
)

for target in "${bad_targets[@]}"; do
  for mode in dry-run binary; do
    out_dir="$work/out-invalid"
    args=(--allow-untagged --allow-dirty --source-ref HEAD --target "$target" --output-dir "$out_dir")
    if [[ "$mode" == "dry-run" ]]; then
      args+=(--dry-run)
    else
      args+=(--binary "$fake_binary")
    fi
    if bash "$release_script" "${args[@]}" >"$work/stdout" 2>"$work/stderr"; then
      printf 'package-release selftest: invalid target %s (%s) was accepted\n' \
        "$target" "$mode" >&2
      exit 1
    fi
    if ! grep -q "invalid target" "$work/stderr"; then
      printf 'package-release selftest: invalid target %s (%s) lacked target diagnostic\n' \
        "$target" "$mode" >&2
      cat "$work/stderr" >&2
      exit 1
    fi
    if [[ -e "$out_dir" ]]; then
      printf 'package-release selftest: invalid target %s (%s) created output directory\n' \
        "$target" "$mode" >&2
      exit 1
    fi
  done
done

valid_out="$work/out-valid"
bash "$release_script" --allow-untagged --allow-dirty --source-ref HEAD --dry-run \
  --target x86_64-unknown-linux-musl --output-dir "$valid_out" \
  >"$work/valid.stdout" 2>"$work/valid.stderr"
grep -q "target: x86_64-unknown-linux-musl" "$work/valid.stdout"

printf 'package-release selftest: PASS\n'
