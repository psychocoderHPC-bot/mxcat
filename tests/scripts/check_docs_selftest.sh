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
mxcat --profile lab-a listen foo -p 18080 \
  --signaling direct --identity-dir /tmp/lab
mxcat 2fa \
  list
mxcat lock; mxcat unlock
mxcat lock||mxcat unlock
if mxcat lock; then
  mxcat unlock
elif mxcat lock; then
  :
else
  while mxcat lock; do :; done
  for item in a b; do mxcat lock; done
fi
! mxcat lock
FOO=1 mxcat lock
env -i mxcat lock
env -u FOO mxcat lock
command -p mxcat lock
sudo -u root mxcat lock
time -p mxcat lock
timeout 5 mxcat lock
timeout -k 1 5 mxcat unlock
nohup mxcat lock
xargs -I {} mxcat lock
cargo run --bin mxcat -- discover foo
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

cat >"$valid_doc" <<'MD'
<!--
SPDX-FileCopyrightText: 2026 mxcat contributors
SPDX-License-Identifier: MPL-2.0
-->

# Verb self-test

```bash
mxcat --profile lab-a \
  frobnicate --device DEVICE_ID
```
MD
if MXCAT_DESIGN=/nonexistent bash "$checkout/scripts/check-docs.sh" >"$work/continued-invalid.out" 2>&1; then
  printf 'check-docs selftest: continued unknown mxcat verb was accepted\n' >&2
  exit 1
fi
if ! grep -q "unknown mxcat command verb 'frobnicate'" "$work/continued-invalid.out"; then
  printf 'check-docs selftest: missing continued unknown-verb diagnostic:\n' >&2
  cat "$work/continued-invalid.out" >&2
  exit 1
fi

cat >"$valid_doc" <<'MD'
<!--
SPDX-FileCopyrightText: 2026 mxcat contributors
SPDX-License-Identifier: MPL-2.0
-->

# Verb self-test

```bash
mxcat 2fa \
  frobnicate
```
MD
if MXCAT_DESIGN=/nonexistent bash "$checkout/scripts/check-docs.sh" >"$work/continued-subcommand.out" 2>&1; then
  printf 'check-docs selftest: continued unknown 2fa subcommand was accepted\n' >&2
  exit 1
fi
if ! grep -q "unknown 2fa subcommand 'frobnicate'" "$work/continued-subcommand.out"; then
  printf 'check-docs selftest: missing continued subcommand diagnostic:\n' >&2
  cat "$work/continued-subcommand.out" >&2
  exit 1
fi

expect_invalid_verb() {
  local label="$1"
  local snippet="$2"
  local fence_lang="${3:-bash}"
  {
    printf '%s\n' '<!--'
    printf '%s\n' 'SPDX-FileCopyrightText: 2026 mxcat contributors'
    printf '%s: MPL-2.0\n' 'SPDX-License-Identifier'
    printf '%s\n' '-->'
    printf '%s\n' ''
    printf '%s\n' '# Verb self-test'
    printf '%s\n' ''
    printf '%s%s\n' '```' "$fence_lang"
    printf '%s\n' "$snippet"
    printf '%s\n' '```'
  } >"$valid_doc"
  if MXCAT_DESIGN=/nonexistent bash "$checkout/scripts/check-docs.sh" \
      >"$work/$label.out" 2>&1; then
    printf 'check-docs selftest: %s was accepted\n' "$label" >&2
    exit 1
  fi
  if ! grep -q "unknown mxcat command verb 'frobnicate'" "$work/$label.out"; then
    printf 'check-docs selftest: %s missing unknown-verb diagnostic:\n' "$label" >&2
    cat "$work/$label.out" >&2
    exit 1
  fi
}

expect_invalid_verb 'separated command' 'mxcat lock; mxcat frobnicate'
expect_invalid_verb 'attached separator' 'mxcat lock;mxcat frobnicate'
expect_invalid_verb 'leading attached separator' ';mxcat frobnicate'
expect_invalid_verb 'pipe separator' 'mxcat lock||mxcat frobnicate'
expect_invalid_verb 'if keyword' 'if mxcat frobnicate; then echo x; fi'
expect_invalid_verb 'elif keyword' 'if :; then :; elif mxcat frobnicate; then :; fi'
expect_invalid_verb 'then keyword' 'if :; then mxcat frobnicate; fi'
expect_invalid_verb 'else keyword' 'if :; then :; else mxcat frobnicate; fi'
expect_invalid_verb 'while keyword' 'while mxcat frobnicate; do :; done'
expect_invalid_verb 'until keyword' 'until mxcat frobnicate; do :; done'
expect_invalid_verb 'do keyword' 'while :; do mxcat frobnicate; done'
expect_invalid_verb 'for keyword' 'for item in a; do mxcat frobnicate; done'
expect_invalid_verb 'negation keyword' '! mxcat frobnicate'
expect_invalid_verb 'env wrapper' 'env -i mxcat frobnicate'
expect_invalid_verb 'env option arg wrapper' 'env -u FOO mxcat frobnicate'
expect_invalid_verb 'command wrapper' 'command -p mxcat frobnicate'
expect_invalid_verb 'sudo wrapper' 'sudo -u root mxcat frobnicate'
expect_invalid_verb 'time wrapper' 'time -p mxcat frobnicate'
expect_invalid_verb 'timeout duration wrapper' 'timeout 5 mxcat frobnicate'
expect_invalid_verb 'timeout options duration wrapper' 'timeout -k 1 5 mxcat frobnicate'
expect_invalid_verb 'timeout separator duration wrapper' 'timeout -- 5 mxcat frobnicate'
expect_invalid_verb 'nohup wrapper' 'nohup mxcat frobnicate'
expect_invalid_verb 'xargs wrapper' 'xargs -I {} mxcat frobnicate'
expect_invalid_verb 'assignment prefix' 'FOO=1 mxcat frobnicate'
expect_invalid_verb 'leading fd redirection' '2>/dev/null mxcat frobnicate'
expect_invalid_verb 'leading fd redirection spaced' '2> /dev/null mxcat frobnicate'
expect_invalid_verb 'leading fd duplication' '2>&1 mxcat frobnicate'
expect_invalid_verb 'leading multiple fd redirections' '2>/dev/null 3>&1 mxcat frobnicate'
expect_invalid_verb 'console prompt' '$ mxcat frobnicate' console

cat >"$valid_doc" <<'MD'
<!--
SPDX-FileCopyrightText: 2026 mxcat contributors
SPDX-License-Identifier: MPL-2.0
-->

# Fence self-test

````markdown
```
[inside-fence](missing-inside.md)
mxcat frobnicate-inside
```
````

[outside-fence](missing-outside.md)

```bash
mxcat frobnicate-outside
```
MD
if MXCAT_DESIGN=/nonexistent bash "$checkout/scripts/check-docs.sh" \
    >"$work/fence-invalid.out" 2>&1; then
  printf 'check-docs selftest: long-fence content after literal triple backticks was skipped\n' >&2
  exit 1
fi
for diagnostic in \
    "broken link target 'missing-outside.md'" \
    "unknown mxcat command verb 'frobnicate-outside'"; do
  if ! grep -qF "$diagnostic" "$work/fence-invalid.out"; then
    printf 'check-docs selftest: missing long-fence diagnostic %s:\n' "$diagnostic" >&2
    cat "$work/fence-invalid.out" >&2
    exit 1
  fi
done
if grep -Eq 'missing-inside\.md|frobnicate-inside' "$work/fence-invalid.out"; then
  printf 'check-docs selftest: content inside long fence was misparsed:\n' >&2
  cat "$work/fence-invalid.out" >&2
  exit 1
fi

outside_abs="$work/outside-absolute.txt"
printf 'outside\n' >"$outside_abs"
outside_escape="$work/target/outside-escape.txt"
printf 'outside\n' >"$outside_escape"

expect_rejected_link() {
  local label="$1"
  local markdown_link="$2"
  local expected="$3"
  cat >"$valid_doc" <<MD
<!--
SPDX-FileCopyrightText: 2026 mxcat contributors
SPDX-License-Identifier: MPL-2.0
-->

# Link self-test

$markdown_link
MD
  if MXCAT_DESIGN=/nonexistent bash "$checkout/scripts/check-docs.sh" \
      >"$work/$label.out" 2>&1; then
    printf 'check-docs selftest: %s was accepted\n' "$label" >&2
    exit 1
  fi
  if ! grep -q "$expected" "$work/$label.out"; then
    printf 'check-docs selftest: %s missing diagnostic:\n' "$label" >&2
    cat "$work/$label.out" >&2
    exit 1
  fi
}

expect_rejected_link 'absolute existing link target' \
  "[absolute]($outside_abs)" \
  'absolute link target is not allowed'
expect_rejected_link 'escaping image target' \
  '![escape](../../../outside-escape.txt)' \
  'link target escapes repository root'

printf 'check-docs selftest: PASS\n'
