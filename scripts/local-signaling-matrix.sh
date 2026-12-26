#!/usr/bin/env bash
# SPDX-FileCopyrightText: 2026 mxcat contributors
# SPDX-License-Identifier: MPL-2.0
#
# Wrapper for the structured local-signaling test matrix runner.
# See tests/local-signaling/README.md and docs/local-signaling.md.

set -euo pipefail

script_dir="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
repo_root="$(cd -- "$script_dir/.." && pwd)"
cd -- "$repo_root"
exec python3 "$repo_root/tests/local-signaling/run_matrix.py" "$@"
