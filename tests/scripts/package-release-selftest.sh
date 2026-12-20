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

wrong_arch_binary="$work/fake-wrong-arch"
python3 - "$wrong_arch_binary" <<'PY'
import struct
import sys

data = bytearray(64)
data[:4] = b"\x7fELF"
data[4] = 2
data[5] = 1
struct.pack_into("<H", data, 18, 62)
with open(sys.argv[1], "wb") as handle:
    handle.write(data)
PY
chmod 0755 "$wrong_arch_binary"

expect_binary_failure() {
  local label="$1" expected="$2" binary="$3" target="$4"
  local out_dir="$work/out-$label"
  if bash "$release_script" --allow-untagged --allow-dirty --source-ref HEAD \
      --target "$target" --binary "$binary" --output-dir "$out_dir" \
      >"$work/$label.stdout" 2>"$work/$label.stderr"; then
    printf 'package-release selftest: %s binary was accepted\n' "$label" >&2
    exit 1
  fi
  if ! grep -q "$expected" "$work/$label.stderr"; then
    printf 'package-release selftest: %s binary lacked diagnostic %s\n' \
      "$label" "$expected" >&2
    cat "$work/$label.stderr" >&2
    exit 1
  fi
  if [[ -e "$out_dir" ]]; then
    printf 'package-release selftest: %s binary created output directory\n' "$label" >&2
    exit 1
  fi
}

expect_binary_failure "non-elf" "is not an ELF binary" "$fake_binary" \
  "x86_64-unknown-linux-gnu"
expect_binary_failure "wrong-arch" \
  "ELF machine 62 does not match target aarch64-unknown-linux-gnu" \
  "$wrong_arch_binary" "aarch64-unknown-linux-gnu"

dry_dir="$work/dry-run"
mkdir -p "$dry_dir"
valid_out="$dry_dir/out-valid"
bash "$release_script" --allow-untagged --allow-dirty --source-ref HEAD --dry-run \
  --target x86_64-unknown-linux-musl --output-dir "$valid_out" \
  >"$work/valid.stdout" 2>"$work/valid.stderr"
grep -q "target: x86_64-unknown-linux-musl" "$work/valid.stdout"
if [[ -e "$valid_out" ]]; then
  printf 'package-release selftest: dry-run created output directory\n' >&2
  exit 1
fi
if [[ -n "$(find "$dry_dir" -mindepth 1 -print -quit)" ]]; then
  printf 'package-release selftest: dry-run wrote artifacts:\n' >&2
  find "$dry_dir" -mindepth 1 >&2
  exit 1
fi

printf 'package-release selftest: PASS\n'
