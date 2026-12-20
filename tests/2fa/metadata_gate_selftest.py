#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 mxcat contributors
# SPDX-License-Identifier: MPL-2.0
"""Self-tests for metadata_gate.py resolved feature and dependency checks.

Builds synthetic cargo metadata JSON documents and verifies that package-name
presence alone cannot satisfy feature/dependency gates and that missing feature
wiring, forbidden packages, forbidden features, and forbidden dependency edges
fail closed.
"""

from __future__ import annotations

import argparse
import sys
from pathlib import Path
from typing import Any

HERE = Path(__file__).resolve().parent
if str(HERE) not in sys.path:
    sys.path.insert(0, str(HERE))

import metadata_gate  # noqa: E402
from common import write_json  # noqa: E402


def check(checks: list[dict[str, Any]], check_id: str, condition: bool, reason: str = "") -> None:
    checks.append(
        {
            "id": check_id,
            "status": "PASS" if condition else "FAIL",
            "reason": reason if reason else ("ok" if condition else "assertion failed"),
        }
    )


def synthetic_metadata() -> dict[str, Any]:
    names = [
        "mxcat-cli",
        "mxcat-runtime",
        "mxcat-totp",
        "mxcat-local",
        "totp-rs",
        "qrcode",
        "argon2",
        "chacha20poly1305",
    ]

    def pkg(name: str) -> dict[str, Any]:
        return {"name": name, "id": f"path+file:///synthetic/{name}#0.1.0"}

    def node(
        name: str,
        features: list[str],
        deps: list[tuple[str, str | None]],
    ) -> dict[str, Any]:
        return {
            "id": f"path+file:///synthetic/{name}#0.1.0",
            "features": features,
            "deps": [
                {
                    "name": target.replace("-", "_"),
                    "pkg": f"path+file:///synthetic/{target}#0.1.0",
                    "dep_kinds": [{"kind": kind, "target": None}],
                }
                for target, kind in deps
            ],
            "dependencies": [],
        }

    packages = [pkg(name) for name in names]
    nodes = [
        node("mxcat-cli", ["default", "totp-v1"], [("mxcat-runtime", None)]),
        node("mxcat-runtime", ["default", "totp-v1"], [("mxcat-totp", None)]),
        node("mxcat-totp", ["default"], []),
        node("mxcat-local", ["default"], []),
        node("totp-rs", ["default"], []),
        node("qrcode", ["default"], []),
        node("argon2", ["default"], []),
        node("chacha20poly1305", ["default"], []),
    ]
    return {"packages": packages, "resolve": {"nodes": nodes}}


ANDROID_REQUIRED = ["mxcat-totp", "mxcat-runtime", "mxcat-cli", "totp-rs", "qrcode", "argon2", "chacha20poly1305"]
ANDROID_FORBID = ["keyring", "zbus", "secret-service", "zbus-secret-service-keyring-store", "mdns-sd"]
ANDROID_REQUIRED_FEATURES = ["mxcat-runtime=totp-v1", "mxcat-cli=totp-v1"]
ANDROID_REQUIRED_DEPS = ["mxcat-runtime->mxcat-totp", "mxcat-cli->mxcat-runtime"]
ANDROID_FORBID_DEPS = ["mxcat-local->mdns-sd", "mxcat-totp->keyring"]


def android_evaluate(metadata: dict[str, Any]) -> dict[str, Any]:
    return metadata_gate.evaluate(
        metadata,
        require=ANDROID_REQUIRED,
        forbid=ANDROID_FORBID,
        require_features=ANDROID_REQUIRED_FEATURES,
        require_deps=ANDROID_REQUIRED_DEPS,
        forbid_deps=ANDROID_FORBID_DEPS,
    )


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--out", help="write sanitized JSON result")
    args = parser.parse_args()

    checks: list[dict[str, Any]] = []
    baseline = android_evaluate(synthetic_metadata())
    check(
        checks,
        "baseline_resolved_wiring_passes",
        baseline["status"] == "PASS",
        "complete R10A Android wiring passes package, feature, and edge checks",
    )

    missing_feature = synthetic_metadata()
    for node in missing_feature["resolve"]["nodes"]:
        if node["id"].endswith("/mxcat-runtime#0.1.0"):
            node["features"] = ["default"]
    result = android_evaluate(missing_feature)
    check(
        checks,
        "missing_runtime_totp_v1_feature_fails",
        result["status"] == "FAIL"
        and "mxcat-runtime=totp-v1" in result["missing_features"],
        "removing mxcat-runtime/totp-v1 from resolved features fails the gate",
    )

    missing_edge = synthetic_metadata()
    for node in missing_edge["resolve"]["nodes"]:
        if node["id"].endswith("/mxcat-runtime#0.1.0"):
            node["deps"] = []
    result = android_evaluate(missing_edge)
    check(
        checks,
        "missing_runtime_totp_edge_fails_even_with_feature",
        result["status"] == "FAIL"
        and result["missing_features"] == []
        and "mxcat-runtime->mxcat-totp" in result["missing_deps"],
        "feature flag without resolved mxcat-totp dependency edge fails the gate",
    )

    dev_only_edge = synthetic_metadata()
    for node in dev_only_edge["resolve"]["nodes"]:
        if node["id"].endswith("/mxcat-runtime#0.1.0"):
            node["deps"][0]["dep_kinds"] = [{"kind": "dev", "target": None}]
    result = android_evaluate(dev_only_edge)
    check(
        checks,
        "dev_only_totp_edge_fails",
        result["status"] == "FAIL"
        and "mxcat-runtime->mxcat-totp" in result["missing_deps"],
        "a dev-dependency edge does not satisfy the normal dependency requirement",
    )

    forbidden_package = synthetic_metadata()
    forbidden_package["packages"].append(
        {"name": "mdns-sd", "id": "registry+https://github.com/rust-lang/crates.io-index#mdns-sd@0.23.1"}
    )
    result = android_evaluate(forbidden_package)
    check(
        checks,
        "forbidden_package_fails",
        result["status"] == "FAIL" and "mdns-sd" in result["forbidden_present"],
        "forbidden Linux-only package presence fails the gate",
    )

    forbidden_feature = synthetic_metadata()
    for node in forbidden_feature["resolve"]["nodes"]:
        if node["id"].endswith("/mxcat-totp#0.1.0"):
            node["features"] = ["default", "keyring"]
    result = metadata_gate.evaluate(
        forbidden_feature,
        require=["mxcat-totp"],
        forbid_features=["mxcat-totp=keyring"],
    )
    check(
        checks,
        "forbidden_feature_fails",
        result["status"] == "FAIL"
        and "mxcat-totp=keyring" in result["forbidden_features_present"],
        "forbidden keyring feature on a non-Linux/default graph fails the gate",
    )

    forbidden_edge = synthetic_metadata()
    for node in forbidden_edge["resolve"]["nodes"]:
        if node["id"].endswith("/mxcat-local#0.1.0"):
            node["deps"] = [
                {
                    "name": "mdns_sd",
                    "pkg": "registry+https://github.com/rust-lang/crates.io-index#mdns-sd@0.23.1",
                    "dep_kinds": [{"kind": None, "target": None}],
                }
            ]
            node["dependencies"] = ["registry+https://github.com/rust-lang/crates.io-index#mdns-sd@0.23.1"]
    forbidden_edge["packages"].append(
        {"name": "mdns-sd", "id": "registry+https://github.com/rust-lang/crates.io-index#mdns-sd@0.23.1"}
    )
    result = android_evaluate(forbidden_edge)
    check(
        checks,
        "forbidden_dependency_edge_fails",
        result["status"] == "FAIL"
        and "mxcat-local->mdns-sd" in result["forbidden_deps_present"],
        "forbidden resolved Linux-only dependency edge fails the gate",
    )

    failed = [item for item in checks if item["status"] != "PASS"]
    report = {
        "schema": 1,
        "synthetic_test_only": True,
        "status": "PASS" if not failed else "FAIL",
        "checks_total": len(checks),
        "checks_failed": len(failed),
        "checks": checks,
    }
    write_json(Path(args.out) if args.out else None, report)
    return 0 if not failed else 1


if __name__ == "__main__":
    raise SystemExit(main())
