#!/usr/bin/env bash
# SPDX-FileCopyrightText: 2026 mxcat contributors
# SPDX-License-Identifier: MPL-2.0
#
# Self-tests for scripts/check-docs.sh path filtering and CLI verb checks.

set -euo pipefail

script_dir="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd -P)"
repo_root="$(cd -- "$script_dir/../.." && pwd -P)"
work="$(mktemp -d "${TMPDIR:-/tmp}/mxcat-check-docs-selftest-XXXXXX")"
trap 'rm -rf -- "$work"' EXIT

# Put the checkout under ancestor directories named target and .git; the path
# filter must inspect paths relative to the repository root.
checkout="$work/target/.git/repo"
mkdir -p "$checkout"
tar --exclude=./.git --exclude=./target -C "$repo_root" -cf - . |
  tar -C "$checkout" -xf -

baseline="$(MXCAT_DESIGN=/nonexistent bash "$checkout/scripts/check-docs.sh" 2>&1)"
if ! printf '%s\n' "$baseline" | grep -Eq 'check-docs: OK \([1-9][0-9]* Markdown files,'; then
  printf 'check-docs selftest: checkout under target/.git ancestor skipped Markdown files:\n%s\n' \
    "$baseline" >&2
  exit 1
fi

valid_doc="$checkout/docs/verb-selftest.md"
cat >"$valid_doc" <<'MD'
<!--
SPDX-FileCopyrightText: 2026 mxcat contributors
SPDX-License-Identifier: MPL-2.0
-->

# Verb self-test

```bash
mxcat verify --device DEVICE_ID
mxcat 2fa init --name work
mxcat 2fa list
mxcat 2fa --help
mxcat lock
mxcat unlock
```
MD
if ! MXCAT_DESIGN=/nonexistent bash "$checkout/scripts/check-docs.sh" >"$work/valid.out" 2>&1; then
  printf 'check-docs selftest: valid commands were rejected:\n' >&2
  cat "$work/valid.out" >&2
  exit 1
fi

cat >"$valid_doc" <<'MD'
<!--
SPDX-FileCopyrightText: 2026 mxcat contributors
SPDX-License-Identifier: MPL-2.0
-->

# Verb self-test

```bash
mxcat frobnicate
```
MD
if MXCAT_DESIGN=/nonexistent bash "$checkout/scripts/check-docs.sh" >"$work/invalid.out" 2>&1; then
  printf 'check-docs selftest: unknown mxcat verb was accepted\n' >&2
  exit 1
fi
if ! grep -q "unknown mxcat command verb 'frobnicate'" "$work/invalid.out"; then
  printf 'check-docs selftest: missing unknown-verb diagnostic:\n' >&2
  cat "$work/invalid.out" >&2
  exit 1
fi

printf 'check-docs selftest: PASS\n'
