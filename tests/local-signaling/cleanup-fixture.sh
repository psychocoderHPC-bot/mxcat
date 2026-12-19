#!/usr/bin/env bash
# SPDX-FileCopyrightText: 2026 mxcat contributors
# SPDX-License-Identifier: MPL-2.0
#
# Safely remove a fixture directory created by generate-fixture.sh.
# Refuses symlinks, paths without the disposable-fixture marker, and the
# repository root. Usage: cleanup-fixture.sh DIR [--dry-run]

set -euo pipefail

if (($# < 1)); then
  printf 'usage: %s DIR [--dry-run]\n' "${BASH_SOURCE[0]}" >&2
  exit 2
fi

target="$1"
dry_run=0
if (($# >= 2)); then
  if [[ "$2" == "--dry-run" ]]; then
    dry_run=1
  else
    printf 'error: unknown argument: %s\n' "$2" >&2
    exit 2
  fi
fi

if [[ -L "$target" ]]; then
  printf 'error: refusing to clean a symlink: %s\n' "$target" >&2
  exit 2
fi
if [[ ! -d "$target" ]]; then
  printf 'error: not a directory: %s\n' "$target" >&2
  exit 2
fi

target_abs="$(cd -- "$target" && pwd -P)"
repo_root="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/../.." && pwd -P)"
if [[ "$target_abs" == "/" || "$target_abs" == "$repo_root" ]]; then
  printf 'error: refusing to clean protected path: %s\n' "$target_abs" >&2
  exit 2
fi
case "$target_abs/" in
  "$repo_root"/*)
    printf 'error: refusing to clean inside the repository: %s\n' "$target_abs" >&2
    exit 2
    ;;
esac

marker="$target_abs/.mxcat-disposable-fixture"
if [[ -L "$marker" || ! -f "$marker" ]]; then
  printf 'error: missing disposable-fixture marker in %s\n' "$target_abs" >&2
  exit 2
fi
first_line=""
IFS= read -r first_line <"$marker" || true
if [[ "$first_line" != "mxcat disposable fixture v1" ]]; then
  printf 'error: unrecognized disposable-fixture marker in %s\n' "$target_abs" >&2
  exit 2
fi

if ((dry_run)); then
  printf 'dry-run: would remove disposable fixture %s\n' "$target_abs"
  exit 0
fi
rm -rf -- "$target_abs"
printf 'Removed disposable fixture: %s\n' "$target_abs"
