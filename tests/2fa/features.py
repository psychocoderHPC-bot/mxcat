#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 mxcat contributors
# SPDX-License-Identifier: MPL-2.0
"""Detect 2FA-related Cargo features and default-off invariants.

Reports whether workspace features exist, whether default feature sets enable
`totp-v1` or `local-signaling` directly or through cross-crate forwarding,
whether `device-v1` remains the default authorization method, and whether the
optional `mxcat-totp` keyring feature is default-off.
"""

from __future__ import annotations

import argparse
import tomllib
from pathlib import Path
from typing import Any

from common import REPO, write_json

TRACKED_CRATES = [
    "mxcat-cli",
    "mxcat-runtime",
    "mxcat-totp",
    "mxcat-core",
    "mxcat-protocol",
]
LOCAL_SIGNALING_DEFAULT_CRATES = ("mxcat-cli", "mxcat-runtime")


def feature_data(crate: str, root: Path = REPO) -> dict[str, list[str]]:
    path = root / "crates" / crate / "Cargo.toml"
    data = tomllib.loads(path.read_text(encoding="utf-8"))
    features = data.get("features", {})
    return {key: list(value) for key, value in features.items()}


def closure(features: dict[str, list[str]], start: list[str]) -> set[str]:
    """Resolve a single manifest's local feature closure (legacy helper)."""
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


def _dependency_tables(data: dict[str, Any]) -> list[dict[str, Any]]:
    tables: list[dict[str, Any]] = []
    for table_name in ("dependencies", "build-dependencies"):
        table = data.get(table_name, {})
        if isinstance(table, dict):
            tables.append(table)
    targets = data.get("target", {})
    if isinstance(targets, dict):
        for target_cfg in targets.values():
            if not isinstance(target_cfg, dict):
                continue
            for table_name in ("dependencies", "build-dependencies"):
                table = target_cfg.get(table_name, {})
                if isinstance(table, dict):
                    tables.append(table)
    return tables


def _dependency_packages(data: dict[str, Any]) -> dict[str, str]:
    packages: dict[str, str] = {}
    for table in _dependency_tables(data):
        for key, spec in table.items():
            if isinstance(spec, dict) and isinstance(spec.get("package"), str):
                packages[key] = spec["package"]
            else:
                packages[key] = key
    return packages


def _dependency_features(data: dict[str, Any]) -> dict[str, list[str]]:
    """Dependency features added by normal, build, and target dependency tables."""
    added: dict[str, list[str]] = {}
    for table in _dependency_tables(data):
        for key, spec in table.items():
            if not isinstance(spec, dict):
                continue
            feature_list = spec.get("features", [])
            if not isinstance(feature_list, list):
                continue
            added.setdefault(key, []).extend(
                str(feature) for feature in feature_list if isinstance(feature, str)
            )
    return {key: sorted(set(values)) for key, values in added.items()}


def _unconditional_dependency_keys(data: dict[str, Any]) -> list[str]:
    """Dependency keys that are enabled even without a feature activation."""
    keys: set[str] = set()
    for table in _dependency_tables(data):
        for key, spec in table.items():
            if not isinstance(spec, dict) or not spec.get("optional", False):
                keys.add(key)
    return sorted(keys)


def _workspace_manifests(root: Path) -> dict[str, tuple[Path, dict[str, Any]]]:
    root_manifest = root / "Cargo.toml"
    members: list[str] = []
    if root_manifest.is_file():
        root_data = tomllib.loads(root_manifest.read_text(encoding="utf-8"))
        workspace = root_data.get("workspace", {})
        members = [str(item) for item in workspace.get("members", [])]
    if not members:
        members = sorted(
            str(path.parent.relative_to(root))
            for path in (root / "crates").glob("*/Cargo.toml")
        )
    manifests: dict[str, tuple[Path, dict[str, Any]]] = {}
    for member in members:
        manifest = root / member / "Cargo.toml"
        if not manifest.is_file():
            continue
        data = tomllib.loads(manifest.read_text(encoding="utf-8"))
        package = data.get("package", {})
        name = package.get("name") if isinstance(package, dict) else None
        if isinstance(name, str) and name:
            manifests[name] = (manifest, data)
    return manifests


def resolve_closure(
    crate: str,
    feature_map: dict[str, dict[str, list[str]]],
    deps_map: dict[str, dict[str, str]],
    start: list[str],
    dependency_features: dict[str, dict[str, list[str]]] | None = None,
    unconditional_dependencies: dict[str, list[str]] | None = None,
) -> set[tuple[str, str]]:
    """Resolve crate/feature entries across workspace manifests.

    Optional dependencies activated by a feature contribute dependency features
    from normal, build, and target-specific tables (for example Linux-only
    mdns/keyring entries). Features on unconditional dependencies are always
    active, so default-off checks cannot be weakened by moving a dependency or
    its features between tables.
    """
    dependency_features = dependency_features or {}
    unconditional_dependencies = unconditional_dependencies or {}
    seen: set[tuple[str, str]] = set()
    started_crates: set[str] = set()
    stack: list[tuple[str, str]] = []

    def push_dependency_features(current_crate: str, dep_key: str) -> None:
        target = deps_map.get(current_crate, {}).get(dep_key, dep_key)
        for feature in dependency_features.get(current_crate, {}).get(dep_key, []):
            stack.append((target, feature))

    def push_unconditional_dependencies(current_crate: str) -> None:
        if current_crate in started_crates:
            return
        started_crates.add(current_crate)
        for dep_key in unconditional_dependencies.get(current_crate, []):
            target = deps_map.get(current_crate, {}).get(dep_key, dep_key)
            if target in feature_map:
                push_dependency_features(current_crate, dep_key)

    def push_entry(current_crate: str, entry: str) -> None:
        if entry.startswith("dep:"):
            push_dependency_features(current_crate, entry[4:])
            return
        if ":" in entry and "/" not in entry:
            return
        if "/" in entry:
            dep_key, dep_feature = entry.split("/", 1)
            weak = dep_key.endswith("?")
            dep_key = dep_key.removesuffix("?")
            target = deps_map.get(current_crate, {}).get(dep_key, dep_key)
            stack.append((target, dep_feature))
            if not weak:
                push_dependency_features(current_crate, dep_key)
        else:
            stack.append((current_crate, entry))

    push_unconditional_dependencies(crate)
    for item in start:
        push_entry(crate, item)
    while stack:
        current_crate, item = stack.pop()
        if (current_crate, item) in seen:
            continue
        seen.add((current_crate, item))
        push_unconditional_dependencies(current_crate)
        for entry in feature_map.get(current_crate, {}).get(item, []):
            push_entry(current_crate, entry)
    return seen


def detect(root: Path = REPO) -> dict[str, Any]:
    manifests = _workspace_manifests(root)
    features: dict[str, dict[str, list[str]]] = {}
    deps_map: dict[str, dict[str, str]] = {}
    dependency_features: dict[str, dict[str, list[str]]] = {}
    unconditional_dependencies: dict[str, list[str]] = {}
    for name, (_, data) in manifests.items():
        feature_table = data.get("features", {})
        features[name] = {
            key: list(value) for key, value in feature_table.items()
        }
        deps_map[name] = _dependency_packages(data)
        dependency_features[name] = _dependency_features(data)
        unconditional_dependencies[name] = _unconditional_dependency_keys(data)
    for crate in TRACKED_CRATES:
        if crate not in features:
            features[crate] = feature_data(crate, root)
            deps_map[crate] = {}
            dependency_features[crate] = {}
            unconditional_dependencies[crate] = []

    resolutions: dict[str, set[tuple[str, str]]] = {}
    default_closures: dict[str, list[str]] = {}
    for crate, data in features.items():
        resolved = resolve_closure(
            crate,
            features,
            deps_map,
            data.get("default", []),
            dependency_features,
            unconditional_dependencies,
        )
        resolutions[crate] = resolved
        default_closures[crate] = sorted(
            f"{owner}/{feature}" for owner, feature in resolved
        )

    totp_targets = sorted(
        crate for crate, data in features.items() if "totp-v1" in data
    )
    default_on_crates = sorted(
        crate
        for crate, resolved in resolutions.items()
        if any(feature == "totp-v1" for _, feature in resolved)
    )
    local_default_crates = sorted(
        crate
        for crate in LOCAL_SIGNALING_DEFAULT_CRATES
        if any(
            feature == "local-signaling"
            for _, feature in resolutions.get(crate, set())
        )
    )
    keyring_default_crates = sorted(
        crate
        for crate, resolved in resolutions.items()
        if ("mxcat-totp", "keyring") in resolved
    )
    keyring_default_on = bool(keyring_default_crates)
    local_signaling_default_on = bool(local_default_crates)

    auth_rs_path = root / "crates" / "mxcat-core" / "src" / "auth.rs"
    auth_rs = (
        auth_rs_path.read_text(encoding="utf-8")
        if auth_rs_path.is_file()
        else ""
    )
    device_v1_default = 'SUPPORTED_AUTH_METHOD: &str = "device-v1"' in auth_rs
    keyring = features["mxcat-totp"].get("keyring")
    return {
        "schema": 1,
        "features": features,
        "default_feature_closures": default_closures,
        "totp_v1_present": bool(totp_targets),
        "totp_v1_targets": totp_targets,
        "totp_v1_cli": "totp-v1" in features["mxcat-cli"],
        "totp_v1_runtime": "totp-v1" in features["mxcat-runtime"],
        "totp_v1_totp_crate": "totp-v1" in features["mxcat-totp"],
        "totp_v1_default_on": bool(default_on_crates),
        "totp_v1_default_on_crates": default_on_crates,
        "device_v1_default": device_v1_default,
        "local_signaling_cli": "local-signaling" in features["mxcat-cli"],
        "local_signaling_runtime": "local-signaling" in features["mxcat-runtime"],
        "local_signaling_cli_default_on": "mxcat-cli" in local_default_crates,
        "local_signaling_runtime_default_on": "mxcat-runtime" in local_default_crates,
        "local_signaling_default_on": local_signaling_default_on,
        "local_signaling_default_on_crates": local_default_crates,
        "mxcat_totp_keyring_feature": keyring is not None,
        "mxcat_totp_keyring_default_on": keyring_default_on,
        "mxcat_totp_keyring_default_on_crates": keyring_default_crates,
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--check-default-off", action="store_true",
                        help="fail if totp-v1 or local-signaling is enabled by default or device-v1 is no longer default")
    parser.add_argument("--github-output", help="append key=value lines to this path")
    parser.add_argument("--out", help="write sanitized JSON result")
    args = parser.parse_args()

    result = detect()
    result["status"] = (
        "PASS"
        if (
            not result["totp_v1_default_on"]
            and not result["local_signaling_default_on"]
            and result["device_v1_default"]
            and not result["mxcat_totp_keyring_default_on"]
        )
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
            f"totp_v1_default_on_crates={','.join(result['totp_v1_default_on_crates']) or 'none'}",
            f"local_signaling_cli={'true' if result['local_signaling_cli'] else 'false'}",
            f"local_signaling_runtime={'true' if result['local_signaling_runtime'] else 'false'}",
            f"local_signaling_default_on={'true' if result['local_signaling_default_on'] else 'false'}",
            f"local_signaling_default_on_crates={','.join(result['local_signaling_default_on_crates']) or 'none'}",
            f"mxcat_totp_keyring_feature={'true' if result['mxcat_totp_keyring_feature'] else 'false'}",
            f"mxcat_totp_keyring_default_on={'true' if result['mxcat_totp_keyring_default_on'] else 'false'}",
            f"device_v1_default={'true' if result['device_v1_default'] else 'false'}",
        ]
        with Path(args.github_output).open("a", encoding="utf-8") as handle:
            handle.write("\n".join(lines) + "\n")
    if args.check_default_off and result["status"] != "PASS":
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
