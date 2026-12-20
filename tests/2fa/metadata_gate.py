#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 mxcat contributors
# SPDX-License-Identifier: MPL-2.0
"""Check cargo metadata package sets and resolved features/dependencies.

Used for Android keyring/Linux dependency gating, TOTP wiring checks, and
default-off feature checks. Package-name presence alone is not enough because
workspace members appear in metadata even when they are not wired as resolved
dependencies; feature and dependency-edge checks close that gap.
"""

from __future__ import annotations

import argparse
from pathlib import Path
from typing import Any

from common import load_json, write_json


def _split_feature(token: str) -> tuple[str, str]:
    crate, sep, feature = token.partition("=")
    if not sep or not crate or not feature:
        raise ValueError(f"invalid feature reference {token!r}; expected CRATE=FEATURE")
    return crate, feature


def _split_dep(token: str) -> tuple[str, str]:
    separator = "->" if "->" in token else ":"
    source, sep, target = token.partition(separator)
    if not sep or not source or not target:
        raise ValueError(
            f"invalid dependency reference {token!r}; expected FROM->TO or FROM:TO"
        )
    return source, target


def _resolved_graph(metadata: dict[str, Any]) -> tuple[dict[str, list[dict[str, Any]]], dict[str, str]]:
    packages = metadata.get("packages", [])
    id_to_name = {
        package["id"]: package["name"]
        for package in packages
        if isinstance(package, dict) and isinstance(package.get("id"), str)
    }
    nodes_by_name: dict[str, list[dict[str, Any]]] = {}
    resolve = metadata.get("resolve", {})
    for node in resolve.get("nodes", []) if isinstance(resolve, dict) else []:
        if not isinstance(node, dict):
            continue
        name = id_to_name.get(node.get("id"))
        if isinstance(name, str):
            nodes_by_name.setdefault(name, []).append(node)
    return nodes_by_name, id_to_name


def _node_features(nodes: list[dict[str, Any]]) -> set[str]:
    features: set[str] = set()
    for node in nodes:
        for feature in node.get("features", []) or []:
            if isinstance(feature, str):
                features.add(feature)
    return features


def _node_dep_names(node: dict[str, Any], id_to_name: dict[str, str]) -> set[str]:
    names: set[str] = set()
    deps = node.get("deps")
    if isinstance(deps, list):
        for dep in deps:
            if not isinstance(dep, dict):
                continue
            name = id_to_name.get(dep.get("pkg"))
            if not isinstance(name, str):
                continue
            kinds = dep.get("dep_kinds")
            if isinstance(kinds, list) and kinds:
                normal = any(
                    isinstance(kind, dict) and kind.get("kind") in (None, "normal")
                    for kind in kinds
                )
                if not normal:
                    continue
            names.add(name)
        return names
    for pkg_id in node.get("dependencies", []) or []:
        name = id_to_name.get(pkg_id)
        if isinstance(name, str):
            names.add(name)
    return names


def _resolved_edges(
    nodes_by_name: dict[str, list[dict[str, Any]]], id_to_name: dict[str, str]
) -> set[tuple[str, str]]:
    edges: set[tuple[str, str]] = set()
    for source, nodes in nodes_by_name.items():
        for node in nodes:
            for target in _node_dep_names(node, id_to_name):
                edges.add((source, target))
    return edges


def evaluate(
    metadata: dict[str, Any],
    *,
    require: list[str] | None = None,
    forbid: list[str] | None = None,
    require_features: list[str] | None = None,
    require_deps: list[str] | None = None,
    forbid_features: list[str] | None = None,
    forbid_deps: list[str] | None = None,
) -> dict[str, Any]:
    require = list(require or [])
    forbid = list(forbid or [])
    require_features = list(require_features or [])
    require_deps = list(require_deps or [])
    forbid_features = list(forbid_features or [])
    forbid_deps = list(forbid_deps or [])

    packages = {
        package["name"]
        for package in metadata.get("packages", [])
        if isinstance(package, dict) and isinstance(package.get("name"), str)
    }
    nodes_by_name, id_to_name = _resolved_graph(metadata)
    features_by_name = {
        name: _node_features(nodes) for name, nodes in nodes_by_name.items()
    }
    edges = _resolved_edges(nodes_by_name, id_to_name)

    missing_required = sorted(set(require) - packages)
    forbidden_present = sorted(set(forbid) & packages)

    required_feature_pairs = {_split_feature(token) for token in require_features}
    missing_features = sorted(
        f"{crate}={feature}"
        for crate, feature in required_feature_pairs
        if feature not in features_by_name.get(crate, set())
    )
    forbidden_feature_pairs = {_split_feature(token) for token in forbid_features}
    forbidden_features_present = sorted(
        f"{crate}={feature}"
        for crate, feature in forbidden_feature_pairs
        if feature in features_by_name.get(crate, set())
    )

    required_dep_pairs = {_split_dep(token) for token in require_deps}
    missing_deps = sorted(
        f"{source}->{target}"
        for source, target in required_dep_pairs
        if (source, target) not in edges
    )
    forbidden_dep_pairs = {_split_dep(token) for token in forbid_deps}
    forbidden_deps_present = sorted(
        f"{source}->{target}"
        for source, target in forbidden_dep_pairs
        if (source, target) in edges
    )

    ok = not (
        missing_required
        or forbidden_present
        or missing_features
        or forbidden_features_present
        or missing_deps
        or forbidden_deps_present
    )
    return {
        "schema": 1,
        "status": "PASS" if ok else "FAIL",
        "package_count": len(packages),
        "resolve_node_count": sum(len(nodes) for nodes in nodes_by_name.values()),
        "required": sorted(set(require)),
        "missing_required": missing_required,
        "forbidden": sorted(set(forbid)),
        "forbidden_present": forbidden_present,
        "required_features": sorted(f"{c}={f}" for c, f in required_feature_pairs),
        "missing_features": missing_features,
        "required_deps": sorted(f"{s}->{t}" for s, t in required_dep_pairs),
        "missing_deps": missing_deps,
        "forbidden_features": sorted(f"{c}={f}" for c, f in forbidden_feature_pairs),
        "forbidden_features_present": forbidden_features_present,
        "forbidden_deps": sorted(f"{s}->{t}" for s, t in forbidden_dep_pairs),
        "forbidden_deps_present": forbidden_deps_present,
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--metadata", required=True, help="cargo metadata JSON file")
    parser.add_argument("--forbid", nargs="*", default=[], help="package names that must be absent")
    parser.add_argument("--require", nargs="*", default=[], help="package names that must be present")
    parser.add_argument(
        "--require-feature",
        action="append",
        default=[],
        metavar="CRATE=FEATURE",
        help="resolved feature that must be enabled (repeatable)",
    )
    parser.add_argument(
        "--require-dep",
        action="append",
        default=[],
        metavar="FROM:TO",
        help="normal resolved dependency edge FROM:TO (or FROM->TO) that must exist (repeatable)",
    )
    parser.add_argument(
        "--forbid-feature",
        action="append",
        default=[],
        metavar="CRATE=FEATURE",
        help="resolved feature that must not be enabled (repeatable)",
    )
    parser.add_argument(
        "--forbid-dep",
        action="append",
        default=[],
        metavar="FROM:TO",
        help="resolved dependency edge FROM:TO (or FROM->TO) that must not exist (repeatable)",
    )
    parser.add_argument("--label", default="metadata")
    parser.add_argument("--out", help="write sanitized JSON result")
    args = parser.parse_args()

    try:
        for token in args.require_feature + args.forbid_feature:
            _split_feature(token)
        for token in args.require_dep + args.forbid_dep:
            _split_dep(token)
    except ValueError as error:
        parser.error(str(error))

    metadata: dict[str, Any] = load_json(Path(args.metadata))
    result = evaluate(
        metadata,
        require=args.require,
        forbid=args.forbid,
        require_features=args.require_feature,
        require_deps=args.require_dep,
        forbid_features=args.forbid_feature,
        forbid_deps=args.forbid_dep,
    )
    result["label"] = args.label
    write_json(Path(args.out) if args.out else None, result)
    return 0 if result["status"] == "PASS" else 1


if __name__ == "__main__":
    raise SystemExit(main())
