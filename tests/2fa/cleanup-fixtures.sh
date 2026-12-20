#!/usr/bin/env bash
# SPDX-FileCopyrightText: 2026 mxcat contributors
# SPDX-License-Identifier: MPL-2.0
#
# Safely remove a disposable synthetic 2FA fixture directory created by
# generate-fixtures.sh. Refuses symlinks, the repository, paths inside the
# repository, and directories without the disposable-fixture marker.

set -euo pipefail

script_dir="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
repo_root="$(cd -- "$script_dir/../.." && pwd -P)"

usage() {
  cat <<'EOF'
Usage: tests/2fa/cleanup-fixtures.sh DIR [--help]

Remove only a directory carrying the .mxcat-2fa-disposable-fixture marker.
The directory must be outside the repository and must not be a symlink.
EOF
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
if [ -L "$target" ]; then
  echo "cleanup-fixtures: refusing symlink target" >&2
  exit 2
fi
if [ ! -d "$target" ]; then
  echo "cleanup-fixtures: target is not a directory" >&2
  exit 2
fi

resolved="$(cd -- "$target" && pwd -P)"
case "$resolved/" in
  "/"|"$repo_root/"*)
    echo "cleanup-fixtures: refusing repository or filesystem root target" >&2
    exit 2
    ;;
esac
marker="$resolved/.mxcat-2fa-disposable-fixture"
if [ -L "$marker" ] || [ ! -f "$marker" ]; then
  echo "cleanup-fixtures: missing disposable-fixture marker; refusing deletion" >&2
  exit 2
fi
first_line=""
IFS= read -r first_line <"$marker" || true
if [ "$first_line" != "mxcat 2fa disposable synthetic fixture" ]; then
  echo "cleanup-fixtures: unrecognized disposable-fixture marker; refusing deletion" >&2
  exit 2
fi
rm -rf -- "$resolved"
echo "cleanup-fixtures: removed disposable synthetic fixture directory"
