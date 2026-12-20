#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 mxcat contributors
# SPDX-License-Identifier: MPL-2.0
"""Assert deny.toml graph targets cover every CI cross-compilation target.

Extracts every `cargo ... --target <triple>` invocation from the CI workflow
and checks that deny.toml [graph].targets includes each triple.
"""

from __future__ import annotations

import argparse
import json
import re
import sys
import tomllib
from pathlib import Path

HERE = Path(__file__).resolve().parent
REPO = HERE.parent

TARGET_RE = re.compile(r"--target[\s=]+([A-Za-z0-9_.-]+)")


def ci_targets(ci_path: Path) -> list[str]:
    text = ci_path.read_text(encoding="utf-8")
    return sorted(set(TARGET_RE.findall(text)))


def deny_targets(deny_path: Path) -> tuple[list[str], bool]:
    data = tomllib.loads(deny_path.read_text(encoding="utf-8"))
    graph = data.get("graph", {})
    targets = [str(item) for item in graph.get("targets", [])]
    all_features = bool(graph.get("all-features", False))
    return targets, all_features


def evaluate(ci_path: Path, deny_path: Path) -> dict:
    discovered = ci_targets(ci_path)
    configured, all_features = deny_targets(deny_path)
    missing = sorted(set(discovered) - set(configured))
    ok = not missing and all_features
    return {
        "schema": 1,
        "status": "PASS" if ok else "FAIL",
        "ci_targets": discovered,
        "deny_targets": configured,
        "missing_deny_targets": missing,
        "all_features": all_features,
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--ci", default=str(REPO / ".github" / "workflows" / "ci.yml"))
    parser.add_argument("--deny", default=str(REPO / "deny.toml"))
    parser.add_argument("--out", help="write JSON result")
    args = parser.parse_args()

    result = evaluate(Path(args.ci), Path(args.deny))
    text = json.dumps(result, indent=2, sort_keys=True) + "\n"
    if args.out:
        out = Path(args.out)
        out.parent.mkdir(parents=True, exist_ok=True)
        out.write_text(text, encoding="utf-8")
        print(f"deny-targets: {result['status']} ci={result['ci_targets']} missing={result['missing_deny_targets']}")
    else:
        sys.stdout.write(text)
    return 0 if result["status"] == "PASS" else 1


if __name__ == "__main__":
    raise SystemExit(main())
