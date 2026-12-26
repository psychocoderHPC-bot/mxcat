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

expect_features_error() {
  local label="$1"
  local expected="$2"
  shift 2
  local out_dir="$work/out-invalid-features"
  if bash "$release_script" --allow-untagged --allow-dirty --source-ref HEAD --dry-run \
      --target x86_64-unknown-linux-musl --output-dir "$out_dir" "$@" \
      >"$work/features.stdout" 2>"$work/features.stderr"; then
    printf 'package-release selftest: %s was accepted\n' "$label" >&2
    exit 1
  fi
  if ! grep -q "$expected" "$work/features.stderr"; then
    printf 'package-release selftest: %s lacked expected diagnostic\n' "$label" >&2
    cat "$work/features.stderr" >&2
    exit 1
  fi
  if [[ -e "$out_dir" ]]; then
    printf 'package-release selftest: %s created output directory\n' "$label" >&2
    exit 1
  fi
}

expect_binary_failure "non-elf" "is not an ELF binary" "$fake_binary" \
  "x86_64-unknown-linux-gnu"
expect_binary_failure "wrong-arch" \
  "ELF machine 62 does not match target aarch64-unknown-linux-gnu" \
  "$wrong_arch_binary" "aarch64-unknown-linux-gnu"

expect_features_error "--features= (empty)" \
  "requires a non-empty feature list" --features=
expect_features_error "--features (empty argument)" \
  "requires a non-empty feature list" --features ""
expect_features_error "--features= (whitespace)" \
  "requires a non-empty feature list" --features="   "
expect_features_error "--features (whitespace argument)" \
  "requires a non-empty feature list" --features "   "
expect_features_error "--features= with --all-features" \
  "mutually exclusive" --features= --all-features
expect_features_error "--features (whitespace argument) with --all-features" \
  "mutually exclusive" --features "   " --all-features

# Exercise SPDX WITH exception parsing through the actual notice bundle
# generator with deterministic cargo and rustc stubs and a fake ELF binary.
stub_bin="$work/stub-bin"
mkdir -p "$stub_bin" "$work/reg/base-license-0.1.0" "$work/reg/with-exception-0.1.0"
python3 - "$work" <<'PY'
import json
import struct
import sys
from pathlib import Path

work = Path(sys.argv[1])
base = work / "reg" / "base-license-0.1.0"
missing = work / "reg" / "with-exception-0.1.0"
(base / "LICENSE-GPL-2.0-only").write_text(
    "GNU GENERAL PUBLIC LICENSE\n" + "Version 2, June 1991\n" * 20,
    encoding="utf-8",
)
metadata = {
    "packages": [
        {
            "name": "base-license",
            "version": "0.1.0",
            "source": "registry+https://github.com/rust-lang/crates.io-index",
            "manifest_path": str(base / "Cargo.toml"),
            "license": "GPL-2.0-only",
            "repository": "https://example.invalid/base-license",
            "authors": [],
        },
        {
            "name": "with-exception",
            "version": "0.1.0",
            "source": "registry+https://github.com/rust-lang/crates.io-index",
            "manifest_path": str(missing / "Cargo.toml"),
            "license": "GPL-2.0-only WITH Classpath-exception-2.0",
            "repository": "https://example.invalid/with-exception",
            "authors": [],
        },
    ],
    "target_directory": str(work / "target"),
}
(work / "metadata.json").write_text(json.dumps(metadata), encoding="utf-8")
(work / "tree.txt").write_text(
    "base-license v0.1.0\nwith-exception v0.1.0\n",
    encoding="utf-8",
)
elf = bytearray(64)
elf[:4] = b"\x7fELF"
elf[4] = 2
elf[5] = 1
struct.pack_into("<H", elf, 18, 62)
(work / "fake-elf").write_bytes(elf)
PY
chmod 0755 "$work/fake-elf"

cat >"$stub_bin/rustc" <<'STUB'
#!/usr/bin/env bash
if [[ "${1:-}" == "-vV" ]]; then
  printf 'host: x86_64-unknown-linux-gnu\n'
  exit 0
fi
printf 'rustc stub: unsupported invocation: %s\n' "$*" >&2
exit 1
STUB
cat >"$stub_bin/cargo" <<'STUB'
#!/usr/bin/env bash
set -euo pipefail
if [[ -n "${CARGO_STUB_LOG:-}" ]]; then
  printf '%s\n' "$*" >>"$CARGO_STUB_LOG"
fi
case "${1:-}" in
  metadata)
    manifest_path=""
    has_features=0
    prev=""
    for arg in "$@"; do
      case "$arg" in
        --features|--features=*) has_features=1 ;;
      esac
      if [[ "$prev" == "--manifest-path" ]]; then
        manifest_path="$arg"
      fi
      prev="$arg"
    done
    if [[ "$has_features" == 1 && "$manifest_path" != */crates/mxcat-cli/Cargo.toml ]]; then
      printf 'cargo stub: metadata --features requires package manifest path: %s\n' "$*" >&2
      exit 1
    fi
    cat "$CARGO_STUB_METADATA"
    ;;
  tree)
    cat "$CARGO_STUB_TREE"
    ;;
  run)
    out="${@: -1}"
    cat >"$out" <<'MAN'
.TH MxCat 1
.SH NAME
mxcat
.SH OPTIONS
listen
connect
completions
MAN
    ;;
  *)
    printf 'cargo stub: unsupported invocation: %s\n' "$*" >&2
    exit 1
    ;;
esac
STUB
chmod 0755 "$stub_bin/rustc" "$stub_bin/cargo"

dry_dir="$work/dry-run"
mkdir -p "$dry_dir"
valid_out="$dry_dir/out-valid"
PATH="$stub_bin:$PATH" \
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

# Exact release tags use the documented v<version> convention. Default
# source_ref must resolve that tag without --source-ref, and non-v tags must
# be rejected consistently by exact_tag validation.
make_tag_repo() {
  local repo="$1" tag="$2" version="$3"
  mkdir -p "$repo/scripts"
  cp "$release_script" "$repo/scripts/package-release.sh"
  cat >"$repo/Cargo.toml" <<TOML
[workspace]
members = []

[workspace.package]
version = "$version"
TOML
  git -C "$repo" init -q
  git -C "$repo" add Cargo.toml scripts/package-release.sh
  git -C "$repo" -c user.name=selftest -c user.email=selftest@example.invalid \
    -c commit.gpgsign=false commit -q -m "release $version"
  git -C "$repo" tag "$tag"
}

tag_v_repo="$work/tag-repo-v"
tag_v_out="$work/out-tag-v"
make_tag_repo "$tag_v_repo" v0.2.0 0.2.0
PATH="$stub_bin:$PATH" \
  bash "$tag_v_repo/scripts/package-release.sh" --version 0.2.0 --dry-run \
  --output-dir "$tag_v_out" \
  >"$work/tag-v.stdout" 2>"$work/tag-v.stderr"
grep -Fq -- 'source ref: v0.2.0 (commit ' "$work/tag-v.stdout"
grep -Fq -- 'tag: v0.2.0)' "$work/tag-v.stdout"
if [[ -e "$tag_v_out" ]]; then
  printf 'package-release selftest: exact tag dry-run created output directory\n' >&2
  exit 1
fi

tag_plain_repo="$work/tag-repo-plain"
tag_plain_out="$work/out-tag-plain"
make_tag_repo "$tag_plain_repo" 0.2.0 0.2.0
if PATH="$stub_bin:$PATH" \
  bash "$tag_plain_repo/scripts/package-release.sh" --version 0.2.0 \
  --source-ref 0.2.0 --dry-run --output-dir "$tag_plain_out" \
  >"$work/tag-plain.stdout" 2>"$work/tag-plain.stderr"; then
  printf 'package-release selftest: non-v exact tag 0.2.0 was accepted\n' >&2
  exit 1
fi
if ! grep -Fq -- "exact tag '0.2.0' does not match requested version '0.2.0'" \
    "$work/tag-plain.stderr"; then
  printf 'package-release selftest: non-v exact tag lacked expected diagnostic\n' >&2
  cat "$work/tag-plain.stderr" >&2
  exit 1
fi
if [[ -e "$tag_plain_out" ]]; then
  printf 'package-release selftest: non-v exact tag created output directory\n' >&2
  exit 1
fi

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
exception_out="$work/out-with-exception"
PATH="$stub_bin:$PATH" \
CARGO_STUB_METADATA="$work/metadata.json" \
CARGO_STUB_TREE="$work/tree.txt" \
  bash "$release_script" --allow-untagged --allow-dirty --source-ref HEAD \
  --target x86_64-unknown-linux-musl --binary "$work/fake-elf" \
  --output-dir "$exception_out" \
  >"$work/with-exception.stdout" 2>"$work/with-exception.stderr"

notices="$exception_out/THIRD-PARTY-NOTICES-x86_64-unknown-linux-musl.md"
grep -Fq -- '- `GPL-2.0-only`: ' "$notices"
if grep -Fq -- '- `Classpath-exception-2.0`: ' "$notices"; then
  printf 'package-release selftest: WITH exception was treated as a license id\n' >&2
  exit 1
fi
workspace_version="$(git -C "$repo_root" show HEAD:Cargo.toml | python3 -c '
import re
import sys
text = sys.stdin.read()
section = re.search(r"^\[workspace\.package\][ \t]*\r?\n(.*?)(?=^\[|\Z)", text, re.M | re.S)
if not section:
    raise SystemExit("package-release selftest: workspace.package section missing")
match = re.search(r"^\s*version\s*=\s*[\"\x27]([^\"\x27]+)[\"\x27]", section.group(1), re.M)
if not match:
    raise SystemExit("package-release selftest: workspace.package.version missing")
print(match.group(1))
')"
[[ -n "$workspace_version" ]] || {
  printf 'package-release selftest: could not determine workspace version\n' >&2
  exit 1
}
expected_licenses_archive="mxcat-${workspace_version}-licenses-x86_64-unknown-linux-musl.tar.gz"
licenses_tar="$exception_out/$expected_licenses_archive"
if [[ ! -f "$licenses_tar" ]]; then
  shopt -s nullglob
  candidates=("$exception_out"/mxcat-*-licenses-x86_64-unknown-linux-musl.tar.gz)
  shopt -u nullglob
  if ((${#candidates[@]} == 0)); then
    printf 'package-release selftest: no licenses archive for x86_64-unknown-linux-musl in %s (expected %s)\n' \
      "$exception_out" "$expected_licenses_archive" >&2
  else
    found=""
    for candidate in "${candidates[@]}"; do
      found+="${found:+, }$(basename -- "$candidate")"
    done
    printf 'package-release selftest: expected licenses archive %s, found %s\n' \
      "$expected_licenses_archive" "$found" >&2
  fi
  exit 1
fi
license_entries="$(tar -tzf "$licenses_tar")"
grep -q 'texts/GPL-2\.0-only\.txt' <<<"$license_entries"
if grep -q 'Classpath-exception-2\.0' <<<"$license_entries"; then
  printf 'package-release selftest: WITH exception produced a license text file\n' >&2
  exit 1
fi

package_feature_run() {
  local label="$1"
  local expected_notice="$2"
  shift 2
  local out_dir="$work/out-$label"
  local cargo_log="$work/$label.cargo.log"
  PATH="$stub_bin:$PATH" \
  CARGO_STUB_METADATA="$work/metadata.json" \
  CARGO_STUB_TREE="$work/tree.txt" \
  CARGO_STUB_LOG="$cargo_log" \
    bash "$release_script" --allow-untagged --allow-dirty --source-ref HEAD \
    --target x86_64-unknown-linux-musl --binary "$work/fake-elf" \
    --output-dir "$out_dir" "$@" \
    >"$work/$label.stdout" 2>"$work/$label.stderr"

  notices="$out_dir/THIRD-PARTY-NOTICES-x86_64-unknown-linux-musl.md"
  grep -Fq -- "$expected_notice" "$notices"
  local checksums="$out_dir/SHA256SUMS-x86_64-unknown-linux-musl"
  for artifact in \
    mxcat-0.1.0.tar.gz \
    mxcat-0.1.0-x86_64-unknown-linux-musl.tar.gz \
    mxcat-0.1.0-licenses-x86_64-unknown-linux-musl.tar.gz \
    mxcat.1 \
    THIRD-PARTY-NOTICES-x86_64-unknown-linux-musl.md; do
    if ! grep -Fq -- "$artifact" "$checksums"; then
      printf 'package-release selftest: %s checksums lack %s\n' "$label" "$artifact" >&2
      cat "$checksums" >&2
      exit 1
    fi
  done
  (cd "$out_dir" && sha256sum -c SHA256SUMS-x86_64-unknown-linux-musl >/dev/null)
}

package_feature_run "features-local-signaling" "features local-signaling" \
  --features local-signaling
if ! grep -F -- 'metadata' "$work/features-local-signaling.cargo.log" | grep -Fq -- '--features local-signaling'; then
  printf 'package-release selftest: metadata invocation lacked --features local-signaling\n' >&2
  cat "$work/features-local-signaling.cargo.log" >&2
  exit 1
fi
if ! grep -F -- 'metadata' "$work/features-local-signaling.cargo.log" | grep -Fq -- '--manifest-path'; then
  printf 'package-release selftest: metadata invocation lacked --manifest-path\n' >&2
  cat "$work/features-local-signaling.cargo.log" >&2
  exit 1
fi
if ! grep -F -- 'tree' "$work/features-local-signaling.cargo.log" | grep -Fq -- '--features local-signaling'; then
  printf 'package-release selftest: tree invocation lacked --features local-signaling\n' >&2
  cat "$work/features-local-signaling.cargo.log" >&2
  exit 1
fi

package_feature_run "all-features" "all features" --all-features
if ! grep -F -- 'metadata' "$work/all-features.cargo.log" | grep -Fq -- '--all-features'; then
  printf 'package-release selftest: metadata invocation lacked --all-features\n' >&2
  cat "$work/all-features.cargo.log" >&2
  exit 1
fi

printf 'package-release selftest: PASS\n'
