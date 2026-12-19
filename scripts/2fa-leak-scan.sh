#!/usr/bin/env bash
# SPDX-FileCopyrightText: 2026 mxcat contributors
# SPDX-License-Identifier: MPL-2.0
#
# Wrapper for the synthetic 2FA leak scanner and fixture hygiene checker.
# See tests/2fa/README.md and docs/2fa.md.

set -euo pipefail

script_dir="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
repo_root="$(cd -- "$script_dir/.." && pwd)"
exec python3 "$repo_root/tests/2fa/leak-scan.py" "$@"
