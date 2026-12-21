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
    if not path.is_file():
        return {}
    data = tomllib.loads(path.read_text(encoding="utf-8"))
    features = data.get("features", {})
    if not isinstance(features, dict):
        return {}
    return {
        key: list(value)
        for key, value in features.items()
        if isinstance(value, list)
    }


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


def _dependency_specs(data: dict[str, Any]) -> dict[str, dict[str, Any]]:
    """Merge dependency specs from all dependency and build-dependency tables."""
    specs: dict[str, dict[str, Any]] = {}
    for table in _dependency_tables(data):
        for key, spec in table.items():
            is_table = isinstance(spec, dict)
            entry_optional = bool(spec.get("optional", False)) if is_table else False
            entry_default = True
            if is_table and spec.get("default-features") is False:
                entry_default = False
            entry_features: list[str] = []
            if is_table and isinstance(spec.get("features"), list):
                entry_features = [
                    str(feature)
                    for feature in spec["features"]
                    if isinstance(feature, str)
                ]
            current = specs.get(key)
            if current is None:
                packages = key
                if is_table and isinstance(spec.get("package"), str):
                    packages = spec["package"]
                specs[key] = {
                    "package": packages,
                    "optional": entry_optional,
                    "default_features": entry_default,
                    "features": list(entry_features),
                }
            else:
                current["optional"] = current["optional"] and entry_optional
                # Cargo treats dependency declarations as separate edges; any
                # active edge without default-features=false enables defaults.
                current["default_features"] = (
                    current["default_features"] or entry_default
                )
                for feature in entry_features:
                    if feature not in current["features"]:
                        current["features"].append(feature)
                if (
                    is_table
                    and isinstance(spec.get("package"), str)
                    and current["package"] == key
                ):
                    current["package"] = spec["package"]
    return specs


def _dependency_packages(data: dict[str, Any]) -> dict[str, str]:
    return {
        key: spec["package"]
        for key, spec in _dependency_specs(data).items()
    }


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
    dep_specs: dict[str, dict[str, dict[str, Any]]] | None = None,
) -> set[tuple[str, str]]:
    """Resolve crate/feature entries across workspace manifests.

    Non-optional dependencies always contribute their dependency-spec features
    and, unless default-features=false, their default feature closure across all
    dependency/build-dependency tables (including target-scoped entries).
    Optional dependencies contribute dependency-spec features, all-table
    dependency features and their default closure only once activated by a
    feature. Features on unconditional dependencies are always active, so
    default-off checks cannot be weakened by moving a dependency or its features
    between tables.
    """
    dependency_features = dependency_features or {}
    unconditional_dependencies = unconditional_dependencies or {}
    dep_specs = dep_specs or {}
    seen: set[tuple[str, str]] = set()
    stack: list[tuple[str, str]] = []
    activated: set[tuple[str, str]] = set()
    initialized_crates: set[str] = set()
    pending_weak: dict[tuple[str, str], list[str]] = {}

    def activate_dependency(owner: str, dep_key: str) -> None:
        if (owner, dep_key) in activated:
            return
        activated.add((owner, dep_key))
        target = deps_map.get(owner, {}).get(dep_key, dep_key)
        ensure_crate(target)
        spec = dep_specs.get(owner, {}).get(dep_key)
        if spec is not None:
            features = [str(feature) for feature in spec.get("features", [])]
            default_features = spec.get("default_features", True)
        else:
            features = []
            default_features = True
        for feature in dependency_features.get(owner, {}).get(dep_key, []):
            if feature not in features:
                features.append(feature)
        for feature in features:
            stack.append((target, feature))
        if default_features:
            for feature in feature_map.get(target, {}).get("default", []):
                stack.append((target, feature))
        for feature in pending_weak.pop((owner, dep_key), []):
            stack.append((target, feature))

    def ensure_crate(owner: str) -> None:
        if owner in initialized_crates:
            return
        initialized_crates.add(owner)
        for dep_key, spec in dep_specs.get(owner, {}).items():
            if not spec.get("optional", False):
                activate_dependency(owner, dep_key)
        for dep_key in unconditional_dependencies.get(owner, []):
            activate_dependency(owner, dep_key)

    def push_entry(current_crate: str, entry: str) -> None:
        if entry.startswith("dep:"):
            activate_dependency(current_crate, entry[4:])
            return
        if ":" in entry and "/" not in entry:
            return
        if "/" in entry:
            dep_key, dep_feature = entry.split("/", 1)
            weak = dep_key.endswith("?")
            dep_key = dep_key.removesuffix("?")
            target = deps_map.get(current_crate, {}).get(dep_key, dep_key)
            if weak:
                if (current_crate, dep_key) in activated:
                    stack.append((target, dep_feature))
                else:
                    pending_weak.setdefault((current_crate, dep_key), []).append(
                        dep_feature
                    )
            else:
                stack.append((target, dep_feature))
                activate_dependency(current_crate, dep_key)
        else:
            spec = dep_specs.get(current_crate, {}).get(entry)
            if (
                entry not in feature_map.get(current_crate, {})
                and spec is not None
                and spec.get("optional", False)
            ):
                activate_dependency(current_crate, entry)
                return
            stack.append((current_crate, entry))

    ensure_crate(crate)
    for item in start:
        push_entry(crate, item)
    while stack:
        current_crate, item = stack.pop()
        ensure_crate(current_crate)
        if (current_crate, item) in seen:
            continue
        seen.add((current_crate, item))
        for entry in feature_map.get(current_crate, {}).get(item, []):
            push_entry(current_crate, entry)
    return seen


def detect(root: Path = REPO) -> dict[str, Any]:
    manifests = _workspace_manifests(root)
    features: dict[str, dict[str, list[str]]] = {}
    deps_map: dict[str, dict[str, str]] = {}
    dependency_features: dict[str, dict[str, list[str]]] = {}
    unconditional_dependencies: dict[str, list[str]] = {}
    dep_specs: dict[str, dict[str, dict[str, Any]]] = {}
    for name, (_, data) in manifests.items():
        feature_table = data.get("features", {})
        features[name] = {
            key: list(value)
            for key, value in feature_table.items()
            if isinstance(value, list)
        }
        deps_map[name] = _dependency_packages(data)
        dependency_features[name] = _dependency_features(data)
        unconditional_dependencies[name] = _unconditional_dependency_keys(data)
        dep_specs[name] = _dependency_specs(data)
    for crate in TRACKED_CRATES:
        if crate not in features:
            features[crate] = feature_data(crate, root)
            deps_map[crate] = {}
            dependency_features[crate] = {}
            unconditional_dependencies[crate] = []
            dep_specs[crate] = {}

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
            dep_specs,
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
