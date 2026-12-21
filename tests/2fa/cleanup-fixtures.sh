#!/usr/bin/env bash
# SPDX-FileCopyrightText: 2026 mxcat contributors
# SPDX-License-Identifier: MPL-2.0
#
# Safely remove a disposable synthetic 2FA fixture directory created by
# generate-fixtures.sh. Refuses symlinks, '.', '..' spellings, the repository,
# paths inside the repository, and directories without the disposable-fixture
# marker. Marker inspection and deletion are anchored to an O_NOFOLLOW
# directory descriptor so a path swap cannot redirect deletion.

set -euo pipefail

script_dir="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd -P)"
repo_root="$(cd -- "$script_dir/../.." && pwd -P)"

usage() {
  cat <<'USAGE'
Usage: tests/2fa/cleanup-fixtures.sh DIR [--help]

Remove only a directory carrying the .mxcat-2fa-disposable-fixture marker.
The directory must be outside the repository and must not be a symlink.
USAGE
}

target=""
while [ "$#" -gt 0 ]; do
  case "$1" in
    --help|-h)
      usage
      exit 0
      ;;
    -*)
      echo "cleanup-fixtures: unknown option: $1" >&2
      usage >&2
      exit 2
      ;;
    *)
      if [ -n "$target" ]; then
        echo "cleanup-fixtures: exactly one directory argument is allowed" >&2
        exit 2
      fi
      target="$1"
      shift
      ;;
  esac
done

if [ -z "$target" ]; then
  usage >&2
  exit 2
fi

python3 - "$repo_root" "$target" <<'PY'
import os
import stat
import sys

repo_root = os.path.realpath(sys.argv[1])
raw = sys.argv[2]


def refuse(message: str) -> None:
    print(f"cleanup-fixtures: {message}", file=sys.stderr)
    raise SystemExit(2)


if not raw:
    refuse("empty target path")
stripped = raw.rstrip("/") or "/"
parts = [part for part in stripped.split("/") if part != ""]
if any(part in (".", "..") for part in parts):
    refuse("target path must not contain '.' or '..' components")
target = os.path.abspath(stripped)
if target == "/" or repo_root == "/":
    refuse("refusing filesystem root or repository root target")
basename = os.path.basename(target)
if basename in ("", ".", ".."):
    refuse("target is not a directory")
parent_path = os.path.dirname(target)

parent_fd = None
target_fd = None
try:
    try:
        parent_fd = os.open(parent_path, os.O_RDONLY | os.O_DIRECTORY)
    except OSError:
        refuse("target parent directory is not accessible")
    try:
        parent_real = os.readlink(f"/proc/self/fd/{parent_fd}")
    except OSError:
        parent_real = os.path.realpath(parent_path)
    resolved = os.path.join(parent_real, basename)
    if resolved == "/" or repo_root == "/":
        refuse("refusing filesystem root or repository root target")
    if resolved == repo_root or resolved.startswith(repo_root.rstrip("/") + "/"):
        refuse("refusing repository or path inside repository target")
    if repo_root.startswith(resolved.rstrip("/") + "/"):
        refuse("refusing ancestor directory containing the repository")
    try:
        entry = os.stat(basename, dir_fd=parent_fd, follow_symlinks=False)
    except OSError:
        refuse("target is not a directory")
    if stat.S_ISLNK(entry.st_mode):
        refuse("refusing symlink target")
    if not stat.S_ISDIR(entry.st_mode):
        refuse("target is not a directory")
    try:
        target_fd = os.open(
            basename,
            os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW,
            dir_fd=parent_fd,
        )
    except OSError:
        refuse("refusing symlink or inaccessible target")
    opened = os.fstat(target_fd)
    if (opened.st_dev, opened.st_ino) != (entry.st_dev, entry.st_ino):
        refuse("target changed during validation")

    marker_name = ".mxcat-2fa-disposable-fixture"
    try:
        marker_entry = os.stat(
            marker_name, dir_fd=target_fd, follow_symlinks=False
        )
    except OSError:
        refuse("missing disposable-fixture marker; refusing deletion")
    if stat.S_ISLNK(marker_entry.st_mode) or not stat.S_ISREG(marker_entry.st_mode):
        refuse("missing disposable-fixture marker; refusing deletion")
    try:
        marker_fd = os.open(
            marker_name, os.O_RDONLY | os.O_NOFOLLOW, dir_fd=target_fd
        )
    except OSError:
        refuse("unreadable disposable-fixture marker; refusing deletion")
    try:
        data = b""
        while b"\n" not in data and len(data) < 4096:
            chunk = os.read(marker_fd, 4096 - len(data))
            if not chunk:
                break
            data += chunk
    finally:
        os.close(marker_fd)
    first_line = data.split(b"\n", 1)[0]
    try:
        first_text = first_line.decode("utf-8")
    except UnicodeDecodeError:
        first_text = ""
    if first_text != "mxcat 2fa disposable synthetic fixture":
        refuse("unrecognized disposable-fixture marker; refusing deletion")

    def remove_children(dir_fd: int) -> None:
        for name in os.listdir(dir_fd):
            child = os.stat(name, dir_fd=dir_fd, follow_symlinks=False)
            if stat.S_ISDIR(child.st_mode):
                child_fd = os.open(
                    name,
                    os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW,
                    dir_fd=dir_fd,
                )
                try:
                    remove_children(child_fd)
                finally:
                    os.close(child_fd)
                os.rmdir(name, dir_fd=dir_fd)
            else:
                os.unlink(name, dir_fd=dir_fd)

    try:
        remove_children(target_fd)
    except OSError:
        refuse("failed to remove fixture contents; refusing incomplete cleanup")

    try:
        current = os.stat(basename, dir_fd=parent_fd, follow_symlinks=False)
    except OSError:
        refuse("target disappeared during cleanup")
    opened = os.fstat(target_fd)
    if (current.st_dev, current.st_ino) != (opened.st_dev, opened.st_ino):
        refuse("target changed during cleanup; refusing path deletion")
    try:
        os.rmdir(basename, dir_fd=parent_fd)
    except OSError:
        refuse("failed to remove fixture directory")
finally:
    if target_fd is not None:
        os.close(target_fd)
    if parent_fd is not None:
        os.close(parent_fd)
PY
echo "cleanup-fixtures: removed disposable synthetic fixture directory"
