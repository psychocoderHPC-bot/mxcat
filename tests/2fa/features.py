#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 mxcat contributors
# SPDX-License-Identifier: MPL-2.0
"""Detect 2FA-related Cargo features and default-off invariants.

Reports whether the planned `totp-v1` feature exists in workspace crates,
whether any default feature set enables it, whether `device-v1` remains the
default authorization method, and whether the local-signaling feature exists.
"""

from __future__ import annotations

import argparse
import tomllib
from pathlib import Path
from typing import Any

from common import REPO, write_json


def feature_data(crate: str) -> dict[str, list[str]]:
    path = REPO / "crates" / crate / "Cargo.toml"
    data = tomllib.loads(path.read_text(encoding="utf-8"))
    features = data.get("features", {})
    return {key: list(value) for key, value in features.items()}


def closure(features: dict[str, list[str]], start: list[str]) -> set[str]:
    seen: set[str] = set()
    stack = list(start)
    while stack:
        item = stack.pop()
        if item in seen:
            continue
        seen.add(item)
        for dep in features.get(item, []):
            if ":" not in dep and "/" not in dep and dep not in seen:
                stack.append(dep)
    return seen


def detect() -> dict[str, Any]:
    crates = ["mxcat-cli", "mxcat-runtime", "mxcat-totp", "mxcat-core", "mxcat-protocol"]
    features: dict[str, dict[str, list[str]]] = {crate: feature_data(crate) for crate in crates}
    totp_targets: list[str] = []
    default_on_crates: list[str] = []
    default_closures: dict[str, list[str]] = {}
    for crate, data in features.items():
        default = data.get("default", [])
        closure_set = closure(data, default)
        default_closures[crate] = sorted(closure_set)
        if "totp-v1" in data:
            totp_targets.append(crate)
        if "totp-v1" in closure_set:
            default_on_crates.append(crate)
    auth_rs = (REPO / "crates" / "mxcat-core" / "src" / "auth.rs").read_text(encoding="utf-8")
    device_v1_default = 'SUPPORTED_AUTH_METHOD: &str = "device-v1"' in auth_rs
    totp_present = bool(totp_targets)
    local_signaling_cli = "local-signaling" in features["mxcat-cli"]
    keyring = features["mxcat-totp"].get("keyring")
    keyring_default_on = "keyring" in closure(features["mxcat-totp"], features["mxcat-totp"].get("default", []))
    return {
        "schema": 1,
        "features": features,
        "default_feature_closures": default_closures,
        "totp_v1_present": totp_present,
        "totp_v1_targets": sorted(totp_targets),
        "totp_v1_cli": "totp-v1" in features["mxcat-cli"],
        "totp_v1_runtime": "totp-v1" in features["mxcat-runtime"],
        "totp_v1_totp_crate": "totp-v1" in features["mxcat-totp"],
        "totp_v1_default_on": bool(default_on_crates),
        "totp_v1_default_on_crates": sorted(default_on_crates),
        "device_v1_default": device_v1_default,
        "local_signaling_cli": local_signaling_cli,
        "local_signaling_runtime": "local-signaling" in features["mxcat-runtime"],
        "mxcat_totp_keyring_feature": keyring is not None,
        "mxcat_totp_keyring_default_on": keyring_default_on,
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--check-default-off", action="store_true",
                        help="fail if totp-v1 is enabled by default or device-v1 is no longer default")
    parser.add_argument("--github-output", help="append key=value lines to this path")
    parser.add_argument("--out", help="write sanitized JSON result")
    args = parser.parse_args()

    result = detect()
    result["status"] = (
        "PASS"
        if (not result["totp_v1_default_on"] and result["device_v1_default"]
            and not result["mxcat_totp_keyring_default_on"])
        else "FAIL"
    )
    write_json(Path(args.out) if args.out else None, result)
    if args.github_output:
        lines = [
            f"totp_v1_present={'true' if result['totp_v1_present'] else 'false'}",
            f"totp_v1_cli={'true' if result['totp_v1_cli'] else 'false'}",
            f"totp_v1_runtime={'true' if result['totp_v1_runtime'] else 'false'}",
            f"totp_v1_targets={','.join(result['totp_v1_targets']) or 'none'}",
            f"totp_v1_default_on={'true' if result['totp_v1_default_on'] else 'false'}",
            f"local_signaling_cli={'true' if result['local_signaling_cli'] else 'false'}",
            f"mxcat_totp_keyring_feature={'true' if result['mxcat_totp_keyring_feature'] else 'false'}",
            f"device_v1_default={'true' if result['device_v1_default'] else 'false'}",
        ]
        with Path(args.github_output).open("a", encoding="utf-8") as handle:
            handle.write("\n".join(lines) + "\n")
    if args.check_default_off and result["status"] != "PASS":
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
