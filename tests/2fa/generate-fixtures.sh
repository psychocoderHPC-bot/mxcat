#!/usr/bin/env bash
# SPDX-FileCopyrightText: 2026 mxcat contributors
# SPDX-License-Identifier: MPL-2.0
#
# Generate a disposable, synthetic 2FA vault/enrollment fixture layout in a
# private temporary directory outside the repository. Generated material is
# test-only and must not be committed. No passphrase, seed, code or URI value
# is printed. See tests/2fa/README.md and docs/2fa.md.
# Output path checks and file creation use O_NOFOLLOW/dir_fd operations so
# symlinks and path swaps cannot redirect generated secret material.

set -euo pipefail
umask 077

script_dir="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
repo_root="$(cd -- "$script_dir/../.." && pwd)"
vectors="$script_dir/totp-vectors.json"

usage() {
  cat <<'USAGE'
Usage: tests/2fa/generate-fixtures.sh [--out DIR] [--dry-run] [--help]

Create directories (0700) and files (0600) for synthetic vault and enrollment
fixtures. Requires an output path outside the repository; refuses a non-empty
existing target, symlink targets, and '.' or '..' path components. Output is
sanitized JSON without secret values.
USAGE
}

out=""
out_supplied=0
dry_run=0
while [ "$#" -gt 0 ]; do
  case "$1" in
    --out)
      [ "$#" -ge 2 ] || { echo "generate-fixtures: --out requires a path" >&2; exit 2; }
      out="$2"
      out_supplied=1
      shift 2
      ;;
    --dry-run)
      dry_run=1
      shift
      ;;
    --help|-h)
      usage
      exit 0
      ;;
    *)
      echo "generate-fixtures: unknown argument: $1" >&2
      usage >&2
      exit 2
      ;;
  esac
done

if [ "$out_supplied" -eq 0 ]; then
  if [ "$dry_run" -eq 1 ]; then
    out="/tmp/mxcat-2fa-fixtures-dry-run"
  else
    out="$(mktemp -d /tmp/mxcat-2fa-fixtures-XXXXXX)"
    chmod 0700 "$out"
  fi
elif [ -z "$out" ]; then
  echo "generate-fixtures: --out requires a non-empty path" >&2
  exit 2
fi

python3 - "$repo_root" "$vectors" "$out" "$dry_run" <<'PY'
import base64
import json
import os
import secrets
import stat
import sys
from pathlib import Path

repo_root = os.path.realpath(sys.argv[1])
vectors_path = Path(sys.argv[2])
out_arg = sys.argv[3]
dry_run = sys.argv[4] == "1"


def fail(message: str) -> None:
    print(f"generate-fixtures: {message}", file=sys.stderr)
    raise SystemExit(2)


expanded = os.path.expanduser(out_arg)
if not expanded:
    fail("output path must not be empty")
stripped = expanded.rstrip("/") or "/"
parts = [part for part in stripped.split("/") if part != ""]
if any(part in (".", "..") for part in parts):
    fail("output path must not contain '.' or '..' components")
out_abs = os.path.abspath(stripped)
if out_abs == "/":
    fail("output path must not be the filesystem root")
leaf = os.path.basename(out_abs)
if leaf in ("", ".", ".."):
    fail("output path must name a directory")
parent_path = os.path.dirname(out_abs)
out_display = str(Path(expanded))

resolved_candidate = os.path.realpath(out_abs)
if resolved_candidate == repo_root or resolved_candidate.startswith(
    repo_root.rstrip("/") + "/"
):
    fail("output path must be outside the repository")

vectors = json.loads(vectors_path.read_text(encoding="utf-8"))
profile = vectors["profile"]
seed_ascii = profile["seed_ascii"]
seed_b32 = base64.b32encode(seed_ascii.encode("ascii")).decode("ascii").rstrip("=")
uri = vectors["otpauth"]["uri_template"].replace("${SEED_BASE32}", seed_b32)
sample = vectors["rfc6238_vectors"][0]


def sanitized_plan() -> dict:
    return {
        "schema": 1,
        "synthetic_test_only": True,
        "dry_run": dry_run,
        "output_root": out_display,
        "directories": [
            "home", "run", "state", "config", "tmp", "vault", "vault/store",
            "enrollment", "logs",
        ],
        "files": [
            {"path": "passphrase", "mode": "0600", "purpose": "synthetic vault passphrase"},
            {"path": "vault/passphrase", "mode": "0600", "purpose": "synthetic vault passphrase copy"},
            {"path": "vault/layout.json", "mode": "0600", "purpose": "expected vault artifact names"},
            {"path": "enrollment/seed.txt", "mode": "0600", "purpose": "public RFC synthetic seed"},
            {"path": "enrollment/expected-code.txt", "mode": "0600", "purpose": "synthetic code"},
            {"path": "enrollment/otpauth-uri.txt", "mode": "0600", "purpose": "synthetic URI"},
            {"path": "enrollment/meta.json", "mode": "0600", "purpose": "issuer/label/profile metadata"},
            {"path": "fixture-manifest.json", "mode": "0600", "purpose": "sanitized path and mode manifest"},
            {"path": ".mxcat-2fa-disposable-fixture", "mode": "0600", "purpose": "cleanup marker"},
        ],
        "runtime_cli_pending": True,
        "note": "No passphrase, seed, code or URI value is printed. Generated files are synthetic and must not be committed.",
    }


if dry_run:
    if os.path.islink(out_abs):
        fail("output path must not be a symlink")
    if os.path.exists(out_abs):
        if not os.path.isdir(out_abs):
            fail("output path exists and is not a directory")
        try:
            if os.listdir(out_abs):
                fail("refusing non-empty output directory")
        except OSError:
            fail("output path is not accessible")
    print(json.dumps(sanitized_plan(), indent=2, sort_keys=True))
    sys.exit(0)

parent_fd = None
dir_fds: dict[str, int] = {}
try:
    if not os.path.isdir(parent_path):
        try:
            os.makedirs(parent_path, mode=0o700, exist_ok=True)
        except OSError:
            fail("cannot create output parent directory")
    try:
        parent_fd = os.open(parent_path, os.O_RDONLY | os.O_DIRECTORY)
    except OSError:
        fail("output parent directory is not accessible")
    try:
        parent_real = os.readlink(f"/proc/self/fd/{parent_fd}")
    except OSError:
        parent_real = os.path.realpath(parent_path)
    resolved = os.path.join(parent_real, leaf)
    if resolved == repo_root or resolved.startswith(repo_root.rstrip("/") + "/"):
        fail("output path must be outside the repository")

    try:
        entry = os.stat(leaf, dir_fd=parent_fd, follow_symlinks=False)
    except FileNotFoundError:
        entry = None
    except OSError:
        fail("output path is not accessible")
    if entry is not None:
        if stat.S_ISLNK(entry.st_mode):
            fail("output path must not be a symlink")
        if not stat.S_ISDIR(entry.st_mode):
            fail("output path exists and is not a directory")
        try:
            out_fd = os.open(
                leaf,
                os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW,
                dir_fd=parent_fd,
            )
        except OSError:
            fail("output path must not be a symlink or is not accessible")
        opened = os.fstat(out_fd)
        if (opened.st_dev, opened.st_ino) != (entry.st_dev, entry.st_ino):
            os.close(out_fd)
            fail("output path changed during validation")
        if os.listdir(out_fd):
            os.close(out_fd)
            fail("refusing non-empty output directory")
        os.fchmod(out_fd, 0o700)
    else:
        try:
            os.mkdir(leaf, 0o700, dir_fd=parent_fd)
        except FileExistsError:
            fail("output path appeared concurrently; refusing to use it")
        except OSError:
            fail("cannot create output directory")
        try:
            out_fd = os.open(
                leaf,
                os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW,
                dir_fd=parent_fd,
            )
        except OSError:
            fail("created output path is not a safe directory")
        os.fchmod(out_fd, 0o700)
    dir_fds[""] = out_fd

    for rel in (
        "home", "run", "state", "config", "tmp", "vault", "vault/store",
        "enrollment", "logs",
    ):
        if "/" in rel:
            parent_key, name = rel.rsplit("/", 1)
        else:
            parent_key, name = "", rel
        pfd = dir_fds[parent_key]
        try:
            os.mkdir(name, 0o700, dir_fd=pfd)
            child_fd = os.open(
                name,
                os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW,
                dir_fd=pfd,
            )
            os.fchmod(child_fd, 0o700)
        except OSError:
            fail(f"failed to create fixture directory: {rel}")
        dir_fds[rel] = child_fd

    def write_private(parent_key: str, name: str, text: str) -> None:
        fd = os.open(
            name,
            os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW,
            0o600,
            dir_fd=dir_fds[parent_key],
        )
        try:
            os.fchmod(fd, 0o600)
            data = text.encode("utf-8")
            while data:
                written = os.write(fd, data)
                data = data[written:]
        finally:
            os.close(fd)

    passphrase = secrets.token_urlsafe(24)
    write_private("", "passphrase", passphrase + "\n")
    write_private("vault", "passphrase", passphrase + "\n")
    write_private(
        "vault",
        "layout.json",
        json.dumps(
            {
                "schema": 1,
                "synthetic_test_only": True,
                "note": "mxcat-totp produces authenticated XChaCha20-Poly1305 envelope files at runtime; this fixture only seeds the owner-only layout.",
                "expected_runtime_artifacts": {
                    "wrapped_key": "0600 regular file",
                    "data_matrix": "0600 regular file",
                    "data_totp": "0600 regular file",
                    "marker": "0600 regular file",
                    "directory": "0700",
                },
                "runtime_cli_pending": True,
            },
            indent=2,
            sort_keys=True,
        ) + "\n",
    )
    write_private("enrollment", "seed.txt", seed_ascii + "\n")
    write_private("enrollment", "expected-code.txt", sample["code"] + "\n")
    write_private("enrollment", "otpauth-uri.txt", uri + "\n")
    write_private(
        "enrollment",
        "meta.json",
        json.dumps(
            {
                "synthetic_test_only": True,
                "issuer": profile["issuer"],
                "account": profile["account"],
                "label": profile["label"],
                "algorithm": profile["algorithm"],
                "digits": profile["digits"],
                "period_secs": profile["period_secs"],
                "sample_time_unix_secs": sample["time_unix_secs"],
            },
            indent=2,
            sort_keys=True,
        ) + "\n",
    )
    manifest = {
        "schema": 1,
        "synthetic_test_only": True,
        "output_root": out_display,
        "runtime_cli_pending": True,
        "files": [
            "passphrase",
            "vault/passphrase",
            "vault/layout.json",
            "enrollment/seed.txt",
            "enrollment/expected-code.txt",
            "enrollment/otpauth-uri.txt",
            "enrollment/meta.json",
        ],
        "note": "Generated values are test-only and intentionally omitted from this manifest.",
    }
    write_private(
        "", "fixture-manifest.json", json.dumps(manifest, indent=2, sort_keys=True) + "\n"
    )
    write_private(
        "", ".mxcat-2fa-disposable-fixture",
        "mxcat 2fa disposable synthetic fixture\n",
    )
    print(json.dumps(manifest, indent=2, sort_keys=True))
finally:
    for fd in reversed(list(dir_fds.values())):
        os.close(fd)
    if parent_fd is not None:
        os.close(parent_fd)
PY
