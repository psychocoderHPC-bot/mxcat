#!/usr/bin/env bash
# SPDX-FileCopyrightText: 2026 mxcat contributors
# SPDX-License-Identifier: MPL-2.0
#
# Prepare deterministic mxcat source, binary, notices and checksum release
# artifacts. This script does not create tags, push branches, or publish a
# GitHub release; the release controller performs those steps after review.

set -euo pipefail

usage() {
    cat <<'EOF'
Usage: scripts/package-release.sh [OPTIONS] [VERSION_OR_TAG] [OUTPUT_DIR]

Prepare release artifacts for mxcat from the checked-out release commit.

Arguments:
  VERSION_OR_TAG          Release version (X.Y.Z) or tag (vX.Y.Z); defaults to
                          [workspace.package] version in Cargo.toml
  OUTPUT_DIR              Artifact directory (default: dist)

Options:
  --version VERSION|TAG   Same as positional VERSION_OR_TAG
  --output-dir DIR        Same as positional OUTPUT_DIR
  --source-ref REF        Git ref to package; defaults to tag v<version>
  --binary PATH           Use an existing Linux release mxcat binary instead
                          of building one (cannot inspect its Cargo features;
                          pass matching --features or --all-features)
  --binary-sha256 HEX     Require the existing binary to have this SHA-256
  --build                 Build target/release/mxcat with cargo (default)
  --target TRIPLE         Linux release target (default:
                          x86_64-unknown-linux-gnu)
  --features FEATURES     Build and package with the given Cargo features
                          (comma- or space-separated list); forwarded to the
                          binary build, man page generation, dependency
                          metadata/tree and notice graph. With --binary, pass
                          the features the supplied binary was built with so
                          the man page and notices match it
  --all-features          Build and package with all Cargo features; forwarded
                          like --features and mutually exclusive with it
  --runner COMMAND        Run the binary through an emulator/runner for the
                          --version/--help checks (for example
                          "qemu-aarch64-static -L /usr/aarch64-linux-gnu").
                          Cross-target binaries are not executed on the host
                          without an explicit runner
  --allow-dirty           Allow packaging with a dirty working tree
                          (pre-release preparation only; not for a release)
  --allow-untagged        Allow packaging a commit that is not an exact tag
                          (pre-release preparation only; not for a release)
  --force                 Write into a non-empty output directory
  --dry-run               Validate inputs and print the plan without building
                          or writing artifacts
  -h, --help              Show this help

Artifacts written to OUTPUT_DIR:
  mxcat-<version>.tar.gz
  mxcat-<version>-<target>.tar.gz
  mxcat-<version>-licenses-<target>.tar.gz
  mxcat.1
  THIRD-PARTY-NOTICES-<target>.md
  SHA256SUMS-<target>

The source archive is target-neutral and contains tracked files from the
release ref, including the project LICENSE and LICENSES/MPL-2.0.txt. The
target-specific binary archive contains bin/mxcat, share/man/man1/mxcat.1,
README, docs/release.md, and the license/notice bundle. The target-specific
licenses archive and THIRD-PARTY-NOTICES file contain the dependency license
bundle for that target and selected feature set. The man page is generated
through mxcat_cli::output::man_page() by the mxcat-cli example rather than a
hand-written template. Use a separate output directory per target and feature
set; target-specific names include only the target triple.
EOF
}

die() {
    printf 'package-release: error: %s\n' "$*" >&2
    exit 1
}

log() {
    printf 'package-release: %s\n' "$*" >&2
}

need_tool() {
    command -v "$1" >/dev/null 2>&1 || die "required tool not found: $1"
}

version_arg=""
output_dir="dist"
output_dir_set=0
source_ref=""
source_ref_explicit=0
binary_arg=""
binary_sha256=""
build_requested=0
allow_dirty=0
allow_untagged=0
force=0
dry_run=0
target="x86_64-unknown-linux-gnu"
runner_arg=""
features_arg=""
features_set=0
all_features=0
declare -a positional=()

while (($# > 0)); do
    case "$1" in
        -h|--help)
            usage
            exit 0
            ;;
        --version)
            (($# >= 2)) || die "--version requires an argument"
            version_arg="$2"
            shift 2
            ;;
        --version=*)
            version_arg="${1#*=}"
            shift
            ;;
        --output-dir)
            (($# >= 2)) || die "--output-dir requires an argument"
            output_dir="$2"
            output_dir_set=1
            shift 2
            ;;
        --output-dir=*)
            output_dir="${1#*=}"
            output_dir_set=1
            shift
            ;;
        --source-ref)
            (($# >= 2)) || die "--source-ref requires an argument"
            source_ref="$2"
            source_ref_explicit=1
            shift 2
            ;;
        --source-ref=*)
            source_ref="${1#*=}"
            source_ref_explicit=1
            shift
            ;;
        --binary)
            (($# >= 2)) || die "--binary requires an argument"
            binary_arg="$2"
            shift 2
            ;;
        --binary=*)
            binary_arg="${1#*=}"
            shift
            ;;
        --binary-sha256)
            (($# >= 2)) || die "--binary-sha256 requires an argument"
            binary_sha256="$2"
            shift 2
            ;;
        --binary-sha256=*)
            binary_sha256="${1#*=}"
            shift
            ;;
        --build)
            build_requested=1
            shift
            ;;
        --target)
            (($# >= 2)) || die "--target requires an argument"
            target="$2"
            shift 2
            ;;
        --target=*)
            target="${1#*=}"
            shift
            ;;
        --runner)
            (($# >= 2)) || die "--runner requires an argument"
            runner_arg="$2"
            shift 2
            ;;
        --runner=*)
            runner_arg="${1#*=}"
            shift
            ;;
        --features)
            (($# >= 2)) || die "--features requires an argument"
            features_arg="$2"
            features_set=1
            shift 2
            ;;
        --features=*)
            features_arg="${1#*=}"
            features_set=1
            shift
            ;;
        --all-features)
            all_features=1
            shift
            ;;
        --allow-dirty)
            allow_dirty=1
            shift
            ;;
        --allow-untagged)
            allow_untagged=1
            shift
            ;;
        --force)
            force=1
            shift
            ;;
        --dry-run)
            dry_run=1
            shift
            ;;
        --)
            shift
            while (($# > 0)); do
                positional+=("$1")
                shift
            done
            ;;
        -*)
            die "unknown option: $1 (see --help)"
            ;;
        *)
            positional+=("$1")
            shift
            ;;
    esac
done

if ((${#positional[@]} > 2)); then
    die "too many positional arguments (see --help)"
fi
if ((${#positional[@]} >= 1)); then
    [[ -z "$version_arg" ]] || die "version given both positionally and with --version"
    version_arg="${positional[0]}"
fi
if ((${#positional[@]} == 2)); then
    [[ "$output_dir_set" == 0 ]] || die "output directory given both positionally and with --output-dir"
    output_dir="${positional[1]}"
fi
if [[ -n "$binary_arg" && "$build_requested" == 1 ]]; then
    die "--binary and --build are mutually exclusive"
fi
if [[ -n "$binary_sha256" && -z "$binary_arg" ]]; then
    die "--binary-sha256 requires --binary"
fi
if [[ "$all_features" == 1 && "$features_set" == 1 ]]; then
    die "--features and --all-features are mutually exclusive"
fi
if [[ "$features_set" == 1 && -z "${features_arg//[[:space:]]/}" ]]; then
    die "--features requires a non-empty feature list"
fi
if [[ ! "$target" =~ ^(x86_64|aarch64)-[a-z0-9_]+-linux-(gnu|musl)$ ]]; then
    die "invalid target '$target': expected a Linux triple matching ^(x86_64|aarch64)-<vendor>-linux-(gnu|musl)$"
fi
arch="${target%%-*}"
declare -a feature_args=()
if [[ "$all_features" == 1 ]]; then
    feature_args=(--all-features)
    feature_label="all-features"
elif [[ "$features_set" == 1 ]]; then
    feature_args=(--features "$features_arg")
    feature_label="$features_arg"
else
    feature_label="default"
fi

need_tool git
need_tool python3
need_tool sha256sum
need_tool cargo
need_tool rustc
need_tool tar

repo_root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
[[ -f "$repo_root/Cargo.toml" ]] || die "Cargo.toml not found under $repo_root"
git -C "$repo_root" rev-parse --verify HEAD >/dev/null 2>&1 || die "$repo_root is not a Git worktree"

host_target="$(rustc -vV | sed -n 's/^host: //p')"
[[ -n "$host_target" ]] || die "could not determine host target from rustc -vV"

declare -a runner_cmd=()
if [[ -n "$runner_arg" ]]; then
    read -r -a runner_cmd <<< "$runner_arg"
    ((${#runner_cmd[@]} > 0)) || die "--runner requires a non-empty command"
fi

workspace_version() {
    python3 -c '
import re
import sys
text = sys.stdin.read()
section = re.search(r"^\[workspace\.package\][ \t]*\r?\n(.*?)(?=^\[|\Z)", text, re.M | re.S)
if not section:
    raise SystemExit("workspace.package section missing")
match = re.search(r"^\s*version\s*=\s*[\"\x27]([^\"\x27]+)[\"\x27]", section.group(1), re.M)
if not match:
    raise SystemExit("workspace.package.version missing")
print(match.group(1))
'
}

if [[ -z "$version_arg" ]]; then
    version_arg="$(git -C "$repo_root" show HEAD:Cargo.toml | workspace_version)"
fi
version="${version_arg#v}"
[[ "$version" =~ ^[0-9]+\.[0-9]+\.[0-9]+([-+][0-9A-Za-z.-]+)?$ ]] || die "invalid version or tag '$version_arg' (expected X.Y.Z or vX.Y.Z)"

if [[ -z "$source_ref" ]]; then
    source_ref="v$version"
fi
if ! git -C "$repo_root" rev-parse --verify --quiet "${source_ref}^{commit}" >/dev/null; then
    if [[ "$source_ref_explicit" == 0 && "$allow_untagged" == 1 ]]; then
        source_ref="HEAD"
    else
        die "source ref '$source_ref' not found; create the release tag or pass --allow-untagged for pre-release packaging"
    fi
fi
commit="$(git -C "$repo_root" rev-parse --verify "${source_ref}^{commit}")"
head_commit="$(git -C "$repo_root" rev-parse HEAD)"
[[ "$head_commit" == "$commit" ]] || die "checked-out HEAD $head_commit does not match source ref '$source_ref' ($commit); check out the release commit first"

exact_tag="$(git -C "$repo_root" describe --tags --exact-match "$commit" 2>/dev/null || true)"
if [[ -z "$exact_tag" && "$allow_untagged" != 1 ]]; then
    die "source commit $commit is not an exact Git tag; create tag v$version or pass --allow-untagged for pre-release packaging"
fi
if [[ -n "$exact_tag" && "$exact_tag" != "v$version" && "$exact_tag" != "$version" ]]; then
    die "exact tag '$exact_tag' does not match requested version '$version'"
fi

commit_version="$(git -C "$repo_root" show "$commit:Cargo.toml" | workspace_version)"
[[ "$commit_version" == "$version" ]] || die "version mismatch: requested '$version' but Cargo.toml at $commit declares '$commit_version'"

if [[ -n "$(git -C "$repo_root" status --porcelain --untracked-files=normal)" ]]; then
    if [[ "$allow_dirty" != 1 ]]; then
        die "working tree is dirty; commit or stash changes, or pass --allow-dirty for pre-release packaging"
    fi
    log "WARNING: working tree is dirty; archives use commit $commit, while build/man/notices use the current worktree"
fi

binary_sha256="${binary_sha256,,}"
if [[ -n "$binary_sha256" ]]; then
    [[ "$binary_sha256" =~ ^[0-9a-f]{64}$ ]] || die "--binary-sha256 must be 64 hexadecimal characters"
fi

build_mode=1
if [[ -n "$binary_arg" ]]; then
    build_mode=0
    if [[ -n "$binary_arg" && ( "$features_set" == 1 || "$all_features" == 1 ) ]]; then
        log "using supplied binary with feature selection '$feature_label'; the script cannot inspect binary features, so this selection must match how the binary was built"
    fi
    [[ -f "$binary_arg" ]] || die "existing binary not found: $binary_arg"
    [[ ! -L "$binary_arg" ]] || die "existing binary must not be a symbolic link: $binary_arg"
    [[ -r "$binary_arg" ]] || die "existing binary is not readable: $binary_arg"
    read -r actual_binary_sha _ < <(sha256sum "$binary_arg")
    if [[ -n "$binary_sha256" && "$actual_binary_sha" != "$binary_sha256" ]]; then
        die "binary SHA-256 mismatch for $binary_arg: expected $binary_sha256, got $actual_binary_sha"
    fi
    binary_input="$binary_arg"
else
    binary_input=""
fi

source_archive="mxcat-$version.tar.gz"
binary_archive="mxcat-$version-$target.tar.gz"
licenses_archive="mxcat-$version-licenses-$target.tar.gz"
notices_file="THIRD-PARTY-NOTICES-$target.md"
checksums_file="SHA256SUMS-$target"

if [[ "$dry_run" == 1 ]]; then
    printf 'package-release: dry-run plan\n'
    printf '  version: %s\n' "$version"
    printf '  source ref: %s (commit %s, tag: %s)\n' "$source_ref" "$commit" "${exact_tag:-none}"
    printf '  target: %s (%s)\n' "$target" "$arch"
    printf '  features: %s\n' "$feature_label"
    printf '  output dir: %s\n' "$output_dir"
    if [[ "$build_mode" == 1 ]]; then
        printf '  binary: would run cargo build --release --locked -p mxcat-cli --bin mxcat'
        if ((${#feature_args[@]} > 0)); then
            printf ' %s' "${feature_args[@]}"
        fi
        if [[ "$target" != "$host_target" ]]; then
            printf ' --target %s' "$target"
        fi
        printf '\n'
    else
        printf '  binary: reuse %s (sha256 %s)\n' "$binary_input" "$actual_binary_sha"
    fi
    printf '  man page: generated with feature selection %s\n' "$feature_label"
    printf '  notices: cargo tree dependency graph with feature selection %s\n' "$feature_label"
    if [[ ${#runner_cmd[@]} -gt 0 ]]; then
        printf '  binary check: run through runner %s\n' "$runner_arg"
    elif [[ "$target" != "$host_target" ]]; then
        printf '  binary check: skipped (target %s differs from host %s; no --runner configured)\n' \
            "$target" "$host_target"
    else
        printf '  binary check: run directly on host\n'
    fi
    printf '  artifacts: %s, %s, %s, mxcat.1, %s, %s\n' \
        "$source_archive" "$binary_archive" "$licenses_archive" "$notices_file" "$checksums_file"
    exit 0
fi

if [[ "$build_mode" == 1 ]]; then
    target_dir="$(cd "$repo_root" && cargo metadata --locked --no-deps --format-version 1 | python3 -c 'import json, sys; print(json.load(sys.stdin)["target_directory"])')"
    build_cmd=(cargo build --release --locked -p mxcat-cli --bin mxcat "${feature_args[@]}")
    if [[ "$target" != "$host_target" ]]; then
        build_cmd+=(--target "$target")
        binary_input="$target_dir/$target/release/mxcat"
    else
        binary_input="$target_dir/release/mxcat"
    fi
    log "building release binary: ${build_cmd[*]}"
    (cd "$repo_root" && "${build_cmd[@]}")
    [[ -f "$binary_input" ]] || die "built binary not found: $binary_input"
    read -r actual_binary_sha _ < <(sha256sum "$binary_input")
fi

python3 - "$binary_input" "$target" <<'PY'
import struct
import sys
from pathlib import Path

path = Path(sys.argv[1])
target = sys.argv[2]
arch = target.split("-", 1)[0]
data = path.read_bytes()[:64]
if len(data) < 64 or data[:4] != b"\x7fELF":
    raise SystemExit(f"package-release: error: {path} is not an ELF binary")
if data[4] != 2 or data[5] != 1:
    raise SystemExit(f"package-release: error: {path} is not a 64-bit little-endian ELF binary")
machine = struct.unpack_from("<H", data, 18)[0]
expected = {"x86_64": 62, "aarch64": 183}.get(arch)
if expected is None or machine != expected:
    raise SystemExit(
        f"package-release: error: {path} ELF machine {machine} does not match target {target}"
    )
PY

output_abs="$output_dir"
if [[ -d "$output_dir" ]]; then
    output_abs="$(cd "$output_dir" && pwd)"
fi
mkdir -p "$output_dir"
output_abs="$(cd "$output_dir" && pwd)"
if [[ -n "$(ls -A "$output_abs")" && "$force" != 1 ]]; then
    die "output directory is not empty: $output_abs (pass --force to overwrite release files)"
fi

work="$(mktemp -d "${TMPDIR:-/tmp}/mxcat-release.XXXXXX")"
cleanup() {
    rm -rf "$work"
}
trap cleanup EXIT
mkdir -p "$work/bin" "$work/home"

install -m 0755 "$binary_input" "$work/bin/mxcat"
read -r packaged_binary_sha _ < <(sha256sum "$work/bin/mxcat")
[[ "$packaged_binary_sha" == "$actual_binary_sha" ]] || die "copied binary SHA-256 changed unexpectedly"

if [[ ${#runner_cmd[@]} -gt 0 ]]; then
    binary_version="$(cd "$work" && env -u MXCAT_CONFIG -u MXCAT_PROFILE "${runner_cmd[@]}" ./bin/mxcat --version)"
    [[ "$binary_version" == "mxcat $version" ]] || die "binary version mismatch: expected 'mxcat $version', got '$binary_version'"
    (cd "$work" && env -u MXCAT_CONFIG -u MXCAT_PROFILE "${runner_cmd[@]}" ./bin/mxcat --help >/dev/null) || die "packaged binary --help failed"
    log "binary version/help verified through runner: $binary_version (sha256 $packaged_binary_sha)"
elif [[ "$target" == "$host_target" ]]; then
    binary_version="$(cd "$work" && env -u MXCAT_CONFIG -u MXCAT_PROFILE ./bin/mxcat --version)"
    [[ "$binary_version" == "mxcat $version" ]] || die "binary version mismatch: expected 'mxcat $version', got '$binary_version'"
    (cd "$work" && env -u MXCAT_CONFIG -u MXCAT_PROFILE ./bin/mxcat --help >/dev/null) || die "packaged binary --help failed"
    log "binary version/help verified: $binary_version (sha256 $packaged_binary_sha)"
else
    log "skipping binary --version/--help checks: target $target does not match host target $host_target; pass --runner COMMAND to execute it through an emulator"
fi

log "generating man page through mxcat_cli::output::man_page() with features: $feature_label"
(cd "$repo_root" && cargo run --locked --quiet --release -p mxcat-cli "${feature_args[@]}" --example mxcat-man -- "$work/mxcat.1")
[[ -s "$work/mxcat.1" ]] || die "generated man page is empty"
grep -q '^\.TH' "$work/mxcat.1" || die "generated man page lacks .TH header"
grep -q 'mxcat' "$work/mxcat.1" || die "generated man page does not mention mxcat"
grep -q 'listen' "$work/mxcat.1" || die "generated man page does not mention listen"
grep -q 'connect' "$work/mxcat.1" || die "generated man page does not mention connect"
grep -q 'completions' "$work/mxcat.1" || die "generated man page does not mention completions"

log "reading locked release dependency metadata and license files with features: $feature_label"
(cd "$repo_root" && cargo metadata --locked --format-version 1 --manifest-path "$repo_root/crates/mxcat-cli/Cargo.toml" "${feature_args[@]}" > "$work/metadata.json")
(cd "$repo_root" && cargo tree -p mxcat-cli --locked --target "$target" -e normal,build "${feature_args[@]}" --prefix none --format '{p}' > "$work/tree.txt")

python3 - "$repo_root" "$commit" "$version" "$target" "$source_archive" "$binary_archive" "$licenses_archive" \
    "$notices_file" "$checksums_file" "$work/metadata.json" "$work/tree.txt" "$work/bundle" "$work/notes.txt" \
    "$feature_label" <<'PY'
import json
import os
import re
import subprocess
import sys
from pathlib import Path

(
    repo,
    commit,
    version,
    target,
    source_archive,
    binary_archive,
    licenses_archive,
    notices_file,
    checksums_file,
    metadata_path,
    tree_path,
    bundle_arg,
    notes_path,
    feature_label,
) = sys.argv[1:15]

repo = Path(repo)
bundle = Path(bundle_arg)
notes = Path(notes_path)
if feature_label == "default":
    feature_clause = ""
    feature_description = "default features"
elif feature_label == "all-features":
    feature_clause = " --all-features"
    feature_description = "all features"
else:
    feature_clause = f" --features {feature_label}"
    feature_description = f"features {feature_label}"
bundle.mkdir(parents=True, exist_ok=True)
(bundle / "LICENSES").mkdir(exist_ok=True)

metadata = json.loads(Path(metadata_path).read_text(encoding="utf-8"))
packages = metadata["packages"]
by_key = {}
for package in packages:
    key = (package["name"], package["version"])
    if key in by_key and by_key[key].get("source") != package.get("source"):
        raise SystemExit(f"package-release: error: duplicate package key {key}")
    by_key[key] = package

tree_keys = set()
for raw_line in Path(tree_path).read_text(encoding="utf-8").splitlines():
    line = raw_line.strip()
    if not line:
        continue
    match = re.match(r"^(\S+) v([^\s(]+)", line)
    if not match:
        raise SystemExit(f"package-release: error: cannot parse cargo tree line: {raw_line!r}")
    tree_keys.add((match.group(1), match.group(2)))

external = []
for key in sorted(tree_keys):
    package = by_key.get(key)
    if package is None:
        raise SystemExit(
            f"package-release: error: cargo tree package {key[0]} {key[1]} missing from cargo metadata"
        )
    if package.get("source"):
        external.append(package)
if not external:
    raise SystemExit("package-release: error: no external dependencies found in release graph")

def git_show(path):
    return subprocess.check_output(["git", "-C", str(repo), "show", f"{commit}:{path}"])

(bundle / "LICENSE").write_bytes(git_show("LICENSE"))
(bundle / "LICENSES" / "MPL-2.0.txt").write_bytes(git_show("LICENSES/MPL-2.0.txt"))

license_file_re = re.compile(r"(?i)^(licen[cs]e|copying|notice|copyright|unlicense)")
license_dir_re = re.compile(r"(?i)^licen[cs]es$")

def package_license_files(root):
    found = []
    if root.is_symlink():
        raise SystemExit(f"package-release: error: refusing symlink in license bundle: {root}")
    for current, dirnames, filenames in os.walk(root, topdown=True, followlinks=False):
        current_path = Path(current)
        dirnames.sort()
        filenames.sort()
        for dirname in dirnames:
            path = current_path / dirname
            if path.is_symlink():
                raise SystemExit(f"package-release: error: refusing symlink in license bundle: {path}")
        in_license_dir = any(
            license_dir_re.match(part) for part in current_path.relative_to(root).parts
        )
        for filename in filenames:
            path = current_path / filename
            if path.is_symlink():
                raise SystemExit(f"package-release: error: refusing symlink in license bundle: {path}")
            if not path.is_file():
                continue
            if in_license_dir or license_file_re.match(filename):
                found.append(path)
    return sorted(set(found), key=lambda item: item.relative_to(root).as_posix())

def split_ids(expression):
    if not expression:
        return []
    text = expression.replace("/", " OR ")
    # SPDX license exceptions qualify the preceding base license; their text
    # is not a separate license ID that needs its own canonical license file.
    text = re.sub(r"(?i)\s+WITH\s+[A-Za-z0-9.+-]+", "", text)
    text = text.replace("(", " ").replace(")", " ")
    ids = []
    for part in re.split(r"\s+(?:AND|OR)\s+|,", text):
        part = part.strip()
        if not part:
            continue
        ids.append(part)
    return sorted(set(ids))

all_copied = []
package_records = []
missing_records = []

for package in external:
    name = package["name"]
    pkg_version = package["version"]
    root = Path(package["manifest_path"]).parent
    if not root.is_dir():
        raise SystemExit(
            f"package-release: error: registry source directory missing for {name} {pkg_version}: {root}; "
            "run cargo fetch --locked first"
        )
    expression = package.get("license")
    if not expression:
        raise SystemExit(
            f"package-release: error: Cargo metadata has no license expression for {name} {pkg_version}"
        )
    files = package_license_files(root)
    rel_files = []
    for source in files:
        rel = source.relative_to(root).as_posix()
        dest = bundle / "LICENSES" / "third-party" / f"{name}-{pkg_version}" / rel
        dest.parent.mkdir(parents=True, exist_ok=True)
        data = source.read_bytes()
        dest.write_bytes(data)
        rel_files.append(rel)
        all_copied.append((name, pkg_version, rel, data, expression))
    record = {
        "name": name,
        "version": pkg_version,
        "license": expression,
        "source": package.get("source") or "",
        "repository": package.get("repository") or package.get("homepage") or "",
        "authors": package.get("authors") or [],
        "files": sorted(rel_files),
    }
    package_records.append(record)
    if not rel_files:
        missing_records.append(record)

texts = {}

def candidates_for(license_id):
    candidates = []
    for name, pkg_version, rel, data, expression in all_copied:
        base = os.path.basename(rel).lower()
        score = None
        if license_id == "Apache-2.0":
            if b"Apache License" in data and b"Version 2.0" in data:
                score = 0 if "apache" in base else 1
        elif license_id == "MIT":
            if b"Permission is hereby granted, free of charge" in data:
                if base.startswith("license-mit") or base.startswith("licence-mit"):
                    score = 0
                elif "mit" in base:
                    score = 1
                else:
                    score = 2
        elif license_id == "MPL-2.0":
            if b"Mozilla Public License Version 2.0" in data:
                score = 0 if "mpl" in base else 1
        else:
            norm = re.sub(r"[^a-z0-9]", "", license_id.lower())
            if norm and norm in re.sub(r"[^a-z0-9]", "", base) and len(data) > 200:
                score = 0
        if score is not None:
            candidates.append((score, name, pkg_version, rel, data))
    candidates.sort(key=lambda item: (item[0], item[1], item[2], item[3]))
    return candidates

needed_ids = set()
for record in missing_records:
    needed_ids.update(split_ids(record["license"]))
needed_ids.add("MPL-2.0")

for license_id in sorted(needed_ids):
    if license_id == "MPL-2.0":
        texts[license_id] = (
            "LICENSES/MPL-2.0.txt",
            "mxcat repository canonical license text",
            (bundle / "LICENSES" / "MPL-2.0.txt").read_bytes(),
        )
        continue
    candidates = candidates_for(license_id)
    if not candidates:
        raise SystemExit(
            f"package-release: error: no license text available for SPDX id {license_id!r}; "
            "cannot construct a compliant notice bundle without inventing text"
        )
    _, source_name, source_version, source_rel, data = candidates[0]
    out_rel = f"LICENSES/third-party/texts/{re.sub(r'[^A-Za-z0-9._+-]', '_', license_id)}.txt"
    dest = bundle / out_rel
    dest.parent.mkdir(parents=True, exist_ok=True)
    dest.write_bytes(data)
    texts[license_id] = (out_rel, f"{source_name} {source_version} {source_rel}", data)

# Bundled SQLite public-domain notice, quoted verbatim from libsqlite3-sys.
sqlite_notice = None
sqlite_version = None
sqlite_package = next((p for p in external if p["name"] == "libsqlite3-sys"), None)
if sqlite_package is not None:
    sqlite_root = Path(sqlite_package["manifest_path"]).parent
    sqlite_c = sqlite_root / "sqlite3" / "sqlite3.c"
    if not sqlite_c.is_file():
        raise SystemExit(f"package-release: error: bundled SQLite source not found: {sqlite_c}")
    text = sqlite_c.read_text(encoding="utf-8", errors="replace")
    version_match = re.search(r"version\s+([0-9]+\.[0-9]+\.[0-9]+)", text[:4000])
    if version_match:
        sqlite_version = version_match.group(1)
    marker = "** The author disclaims copyright to this source code."
    index = text.find(marker)
    if index < 0:
        raise SystemExit("package-release: error: SQLite public-domain disclaimer not found")
    start = text.rfind("\n", 0, index) + 1
    end_marker = "**    May you share freely, never taking more than you give."
    end_index = text.find(end_marker, index)
    if end_index < 0:
        raise SystemExit("package-release: error: SQLite disclaimer end marker not found")
    end = text.find("\n", end_index)
    block = text[start:end].rstrip("\n")
    sqlite_notice = block
    sqlite_rel = "LICENSES/third-party/texts/SQLite-public-domain.txt"
    sqlite_text = (
        "SQLite public-domain notice\n"
        f"Quoted verbatim from libsqlite3-sys {sqlite_package['version']} bundled sqlite3/sqlite3.c:\n\n"
        + block
        + "\n"
    )
    dest = bundle / sqlite_rel
    dest.parent.mkdir(parents=True, exist_ok=True)
    dest.write_text(sqlite_text, encoding="utf-8")
else:
    sqlite_rel = None

notice_files = []
for name, pkg_version, rel, data, expression in all_copied:
    if os.path.basename(rel).lower().startswith("notice"):
        notice_files.append((name, pkg_version, rel))
notice_files = sorted(set(notice_files))

lines = []
lines.append(f"# mxcat {version} third-party notices and license bundle")
lines.append("")
lines.append(
    f"This bundle accompanies mxcat {version} built for `{target}` ({feature_description}) "
    f"from source commit `{commit}`."
)
lines.append(
    f"Release files: `{source_archive}`, `{binary_archive}`, `{licenses_archive}`, "
    f"`{notices_file}`, `mxcat.1`, and `{checksums_file}`."
)
lines.append("")
lines.append("## Project license and source availability")
lines.append("")
lines.append(
    "mxcat original source, tests, examples, documentation, and configuration are licensed under "
    "the Mozilla Public License 2.0 (`MPL-2.0`). The canonical unmodified text is "
    "`LICENSES/MPL-2.0.txt`; the top-level `LICENSE` file is the project license pointer."
)
lines.append(
    "Matching source for distributed binaries is available in the tagged source archive "
    f"`{source_archive}`, from the repository <https://github.com/psychocoderHPC-bot/mxcat>, "
    "and from the commit identified above. `Cargo.lock` pins the complete dependency graph."
)
lines.append("")
lines.append("## Bundled SQLite")
lines.append("")
if sqlite_notice is not None:
    sqlite_label = sqlite_version or "3.x"
    lines.append(
        f"SQLite {sqlite_label} is compiled statically from the bundled amalgamation in "
        f"`libsqlite3-sys` {sqlite_package['version']} and is in the public domain. "
        f"The verbatim upstream disclaimer is in `{sqlite_rel}`. The `libsqlite3-sys` MIT "
        f"license is in `LICENSES/third-party/libsqlite3-sys-{sqlite_package['version']}/LICENSE`."
    )
else:
    lines.append("Bundled SQLite is not present in this release dependency graph.")
lines.append("")
lines.append("## Upstream Apache NOTICE material")
lines.append("")
if notice_files:
    for name, pkg_version, rel in notice_files:
        lines.append(f"- `{name} {pkg_version}`: `LICENSES/third-party/{name}-{pkg_version}/{rel}`")
else:
    lines.append("No dependency in the release graph ships a NOTICE file.")
lines.append("")
lines.append("## Canonical license texts")
lines.append("")
for license_id in sorted(texts):
    rel, source, _ = texts[license_id]
    lines.append(f"- `{license_id}`: `{rel}` (source: {source})")
if sqlite_notice is not None:
    lines.append(f"- SQLite public domain: `{sqlite_rel}` (quoted from bundled `sqlite3/sqlite3.c`)")
lines.append("")
lines.append("## External crates in the Linux release binary graph")
lines.append("")
lock_external_count = sum(1 for package in packages if package.get("source"))
lines.append(
    "Inventory generated from `cargo tree -p mxcat-cli --locked --target "
    f"{target} -e normal,build{feature_clause}` (normal and build dependencies resolved from "
    "`Cargo.lock`; dev-only and unselected optional/platform packages are excluded). "
    f"{len(package_records)} external crates are included; `Cargo.lock` lists "
    f"{lock_external_count} external packages across all targets and optional features."
)
lines.append("")
lines.append(
    "Matching crate sources are available from crates.io at "
    "`https://crates.io/api/v1/crates/<name>/<version>/download` and are pinned by the "
    "checksums in `Cargo.lock`; repository links are listed for each crate below. "
    f"{len(missing_records)} crates.io packages omit a license file from the published crate "
    "archive and are marked below; canonical texts for the SPDX identifiers they require are "
    "included in `LICENSES/third-party/texts/`."
)
lines.append("")
for record in package_records:
    lines.append(f"### {record['name']} {record['version']}")
    lines.append("")
    lines.append(f"- License: `{record['license']}`")
    if record["source"]:
        lines.append(f"- Source: `{record['source']}`")
    if record["repository"]:
        lines.append(f"- Repository: {record['repository']}")
    if record["authors"]:
        lines.append("- Authors: " + "; ".join(record["authors"]))
    if record["files"]:
        files_text = ", ".join(
            f"`LICENSES/third-party/{record['name']}-{record['version']}/{rel}`"
            for rel in record["files"]
        )
        lines.append(f"- License files: {files_text}")
    else:
        lines.append(
            "- License files: none included in the crates.io package; "
            "see the canonical license texts above and the upstream repository."
        )
    lines.append("")

(bundle / "THIRD-PARTY-NOTICES.md").write_text("\n".join(lines), encoding="utf-8")
notes.write_text(
    "\n".join(
        [
            f"external_crates={len(package_records)}",
            f"missing_license_files={len(missing_records)}",
            f"canonical_texts={','.join(sorted(texts))}",
            f"sqlite_version={sqlite_version or 'none'}",
            f"notice_files={len(notice_files)}",
            f"features={feature_label}",
        ]
    )
    + "\n",
    encoding="utf-8",
)
PY
sed -n '1,20p' "$work/notes.txt" >&2

mkdir -p "$work/stage-source/mxcat-$version" "$work/stage-binary/mxcat-$version-$target" \
    "$work/stage-licenses/mxcat-$version-licenses-$target"
git -C "$repo_root" archive --format=tar "$commit" | tar -x -C "$work/stage-source/mxcat-$version"

binary_stage="$work/stage-binary/mxcat-$version-$target"
mkdir -p "$binary_stage/bin" "$binary_stage/share/man/man1" "$binary_stage/share/doc/mxcat/docs"
install -m 0755 "$work/bin/mxcat" "$binary_stage/bin/mxcat"
install -m 0644 "$work/mxcat.1" "$binary_stage/share/man/man1/mxcat.1"
git -C "$repo_root" show "$commit:README.md" > "$binary_stage/share/doc/mxcat/README.md"
git -C "$repo_root" show "$commit:docs/release.md" > "$binary_stage/share/doc/mxcat/docs/release.md"
cp "$work/bundle/THIRD-PARTY-NOTICES.md" "$binary_stage/share/doc/mxcat/"
cp "$work/bundle/LICENSE" "$binary_stage/share/doc/mxcat/"
cp -R "$work/bundle/LICENSES" "$binary_stage/share/doc/mxcat/"

license_stage="$work/stage-licenses/mxcat-$version-licenses-$target"
cp "$work/bundle/THIRD-PARTY-NOTICES.md" "$license_stage/"
cp "$work/bundle/LICENSE" "$license_stage/"
cp -R "$work/bundle/LICENSES" "$license_stage/"

commit_epoch="$(git -C "$repo_root" show -s --format=%ct "$commit")"
python3 - "$commit_epoch" "$output_abs/$source_archive" "$work/stage-source" \
    "$output_abs/$binary_archive" "$work/stage-binary" \
    "$output_abs/$licenses_archive" "$work/stage-licenses" <<'PY'
import gzip
import os
import stat
import sys
import tarfile
from pathlib import Path

mtime = int(sys.argv[1])
pairs = [
    (Path(sys.argv[2]), Path(sys.argv[3])),
    (Path(sys.argv[4]), Path(sys.argv[5])),
    (Path(sys.argv[6]), Path(sys.argv[7])),
]
forbidden = {".git", "target", "tmp", "dist", "__pycache__"}
forbidden_names = {".env", "id_rsa", "id_ed25519"}

def archive_tree(stage_root, output):
    entries = sorted(p for p in stage_root.iterdir() if p.name != ".DS_Store")
    for entry in entries:
        if entry.is_symlink():
            raise SystemExit(f"package-release: error: refusing symlink in archive: {entry}")
    top_dirs = [p for p in entries if p.is_dir()]
    if len(top_dirs) != 1 or len(entries) != 1:
        raise SystemExit(f"package-release: error: unexpected staging layout: {stage_root}")
    top = top_dirs[0]
    items = []
    for current, dirnames, filenames in os.walk(top, followlinks=False):
        dirnames.sort()
        filenames.sort()
        current_path = Path(current)
        for dirname in dirnames:
            dir_path = current_path / dirname
            if dir_path.is_symlink():
                raise SystemExit(f"package-release: error: refusing symlink in archive: {dir_path}")
        rel_dir = current_path.relative_to(stage_root)
        items.append((rel_dir.as_posix(), "dir", current_path))
        for filename in filenames:
            path = current_path / filename
            if path.is_symlink():
                raise SystemExit(f"package-release: error: refusing symlink in archive: {path}")
            rel = path.relative_to(stage_root).as_posix()
            items.append((rel, "file", path))
    items.sort(key=lambda item: item[0])
    for rel, _kind, _path in items:
        parts = rel.split("/")
        if any(part in forbidden for part in parts):
            raise SystemExit(f"package-release: error: forbidden archive path: {rel}")
        if parts[-1] in forbidden_names or parts[-1].endswith((".pem", ".key")):
            raise SystemExit(f"package-release: error: possible secret path in archive: {rel}")
    with open(output, "wb") as raw:
        with gzip.GzipFile(filename="", mode="wb", fileobj=raw, mtime=0, compresslevel=9) as gz:
            with tarfile.open(fileobj=gz, mode="w", format=tarfile.GNU_FORMAT) as tar:
                for rel, kind, path in items:
                    info = tarfile.TarInfo(name=rel)
                    info.uid = 0
                    info.gid = 0
                    info.uname = ""
                    info.gname = ""
                    info.mtime = mtime
                    if kind == "dir":
                        info.type = tarfile.DIRTYPE
                        info.mode = 0o755
                        info.size = 0
                        tar.addfile(info)
                    else:
                        st = path.stat()
                        info.type = tarfile.REGTYPE
                        info.mode = 0o755 if (st.st_mode & 0o111) else 0o644
                        info.size = st.st_size
                        with open(path, "rb") as handle:
                            tar.addfile(info, handle)

for output, stage in pairs:
    archive_tree(stage, output)
PY

install -m 0644 "$work/mxcat.1" "$output_abs/mxcat.1"
install -m 0644 "$work/bundle/THIRD-PARTY-NOTICES.md" "$output_abs/$notices_file"

artifacts=(
    "$source_archive"
    "$binary_archive"
    "$licenses_archive"
    "mxcat.1"
    "$notices_file"
)
(
    cd "$output_abs"
    sha256sum "${artifacts[@]}" > "$checksums_file"
    sha256sum -c "$checksums_file"
)

log "release artifacts prepared in $output_abs"
log "source commit $commit ($source_ref), features $feature_label, binary sha256 $packaged_binary_sha"
if [[ -n "$exact_tag" ]]; then
    log "exact tag: $exact_tag"
else
    log "WARNING: package was prepared from untagged commit (pre-release only; not publishable as a release)"
fi
for artifact in "${artifacts[@]}"; do
    printf '%s\n' "$output_abs/$artifact"
done
printf '%s\n' "$output_abs/$checksums_file"
