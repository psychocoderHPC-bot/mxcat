#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 mxcat contributors
# SPDX-License-Identifier: MPL-2.0
"""Check cargo metadata package sets for required/forbidden dependencies.

Used for Android keyring/Linux dependency gating and default feature checks.
"""

from __future__ import annotations

import argparse
from pathlib import Path
from typing import Any

from common import load_json, write_json


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--metadata", required=True, help="cargo metadata JSON file")
    parser.add_argument("--forbid", nargs="*", default=[], help="package names that must be absent")
    parser.add_argument("--require", nargs="*", default=[], help="package names that must be present")
    parser.add_argument("--label", default="metadata")
    parser.add_argument("--out", help="write sanitized JSON result")
    args = parser.parse_args()

    metadata: dict[str, Any] = load_json(Path(args.metadata))
    packages = {package["name"] for package in metadata.get("packages", [])}
    missing_required = sorted(set(args.require) - packages)
    forbidden_present = sorted(set(args.forbid) & packages)
    ok = not missing_required and not forbidden_present
    result = {
        "schema": 1,
        "label": args.label,
        "status": "PASS" if ok else "FAIL",
        "package_count": len(packages),
        "required": sorted(set(args.require)),
        "missing_required": missing_required,
        "forbidden": sorted(set(args.forbid)),
        "forbidden_present": forbidden_present,
    }
    write_json(Path(args.out) if args.out else None, result)
    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
