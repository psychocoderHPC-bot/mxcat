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

python3 - "$release_script" "$work" <<'PY'
import re
import sys
from pathlib import Path

release_script = Path(sys.argv[1])
work = Path(sys.argv[2])
text = release_script.read_text(encoding="utf-8")
match = re.search(
    r"^forbidden = \{.*?(?=^for output, stage in pairs:)",
    text,
    re.M | re.S,
)
if not match:
    raise SystemExit("package-release selftest: archive_tree function not found")
namespace = {"mtime": 0}
exec(
    "import gzip\nimport os\nimport stat\nimport sys\nimport tarfile\nfrom pathlib import Path\n"
    + match.group(0),
    namespace,
)
archive_tree = namespace["archive_tree"]

base = work / "archive-selftest"
outside = work / "archive-outside"
outside.mkdir(parents=True)
(outside / "secret.txt").write_text("secret\n", encoding="utf-8")
stage = base / "stage"
root = stage / "mxcat-1"
root.mkdir(parents=True)
(root / "ok.txt").write_text("ok\n", encoding="utf-8")
archive_tree(stage, base / "good.tar.gz")

(root / "linkdir").symlink_to(outside, target_is_directory=True)
out = base / "bad.tar.gz"
try:
    archive_tree(stage, out)
except SystemExit as exc:
    if "refusing symlink in archive" not in str(exc):
        raise SystemExit(f"package-release selftest: unexpected symlink diagnostic: {exc}")
else:
    raise SystemExit("package-release selftest: symlinked directory was accepted")
if out.exists():
    raise SystemExit("package-release selftest: symlinked directory produced archive")

(root / "linkdir").unlink()
(root / "link.txt").symlink_to(outside / "secret.txt")
try:
    archive_tree(stage, out)
except SystemExit as exc:
    if "refusing symlink in archive" not in str(exc):
        raise SystemExit(f"package-release selftest: unexpected symlink diagnostic: {exc}")
else:
    raise SystemExit("package-release selftest: symlinked file was accepted")

top_stage = base / "stage-top"
top_stage.mkdir()
(top_stage / "mxcat-1").symlink_to(outside, target_is_directory=True)
try:
    archive_tree(top_stage, out)
except SystemExit as exc:
    if "refusing symlink in archive" not in str(exc):
        raise SystemExit(f"package-release selftest: unexpected symlink diagnostic: {exc}")
else:
    raise SystemExit("package-release selftest: symlinked top-level directory was accepted")
PY

printf 'package-release selftest: PASS\n'
