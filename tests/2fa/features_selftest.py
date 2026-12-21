#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 mxcat contributors
# SPDX-License-Identifier: MPL-2.0
"""Manifest mutation self-tests for 2FA feature default-off detection.

Copies workspace manifests and the core auth source into a temporary tree,
mutates default feature sets through direct and cross-crate entries, and
checks that features.py resolves closures and fails the default-off gate.
"""

from __future__ import annotations

import argparse
import shutil
import sys
import tempfile
from pathlib import Path
from typing import Any, Callable

HERE = Path(__file__).resolve().parent
if str(HERE) not in sys.path:
    sys.path.insert(0, str(HERE))

import features  # noqa: E402
from common import REPO, write_json  # noqa: E402


def check(checks: list[dict[str, Any]], check_id: str, condition: bool, reason: str = "") -> None:
    checks.append(
        {
            "id": check_id,
            "status": "PASS" if condition else "FAIL",
            "reason": reason if reason else ("ok" if condition else "assertion failed"),
        }
    )


def edit_manifest(root: Path, crate: str, old: str, new: str) -> None:
    path = root / "crates" / crate / "Cargo.toml"
    text = path.read_text(encoding="utf-8")
    if old not in text:
        raise AssertionError(f"mutation anchor not found in {crate}: {old!r}")
    path.write_text(text.replace(old, new, 1), encoding="utf-8")


def make_workspace(base: Path) -> Path:
    root = base / "workspace"
    (root / "crates").mkdir(parents=True, mode=0o700)
    shutil.copy2(REPO / "Cargo.toml", root / "Cargo.toml")
    for manifest in sorted((REPO / "crates").glob("*/Cargo.toml")):
        target = root / "crates" / manifest.parent.name / "Cargo.toml"
        target.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(manifest, target)
    auth_target = root / "crates" / "mxcat-core" / "src" / "auth.rs"
    auth_target.parent.mkdir(parents=True, exist_ok=True)
    shutil.copy2(REPO / "crates" / "mxcat-core" / "src" / "auth.rs", auth_target)
    return root


def mutated_detect(
    tmp: Path, name: str, mutate: Callable[[Path], None] | None
) -> dict[str, Any]:
    case_dir = tmp / name
    case_dir.mkdir(mode=0o700)
    root = make_workspace(case_dir)
    if mutate is not None:
        mutate(root)
    return features.detect(root)


def default_off_passes(result: dict[str, Any]) -> bool:
    return (
        not result["totp_v1_default_on"]
        and not result["local_signaling_default_on"]
        and result["device_v1_default"]
        and not result["mxcat_totp_keyring_default_on"]
    )


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--out", help="write sanitized JSON result")
    args = parser.parse_args()

    checks: list[dict[str, Any]] = []
    with tempfile.TemporaryDirectory(prefix="mxcat-2fa-features-") as raw:
        tmp = Path(raw)

        baseline = mutated_detect(tmp, "baseline", None)
        check(
            checks,
            "baseline_default_off_passes",
            default_off_passes(baseline),
            "current manifests keep totp-v1, local-signaling and keyring default-off",
        )

        def missing_totp_crate(root: Path) -> None:
            (root / "crates" / "mxcat-totp" / "Cargo.toml").unlink()

        result = mutated_detect(tmp, "missing-tracked-crate", missing_totp_crate)
        missing_root = tmp / "missing-tracked-crate" / "workspace"
        check(
            checks,
            "absent_tracked_crate_reported_absent",
            features.feature_data("mxcat-totp", missing_root) == {}
            and result["totp_v1_totp_crate"] is False
            and result["mxcat_totp_keyring_feature"] is False
            and result["mxcat_totp_keyring_default_on"] is False
            and result["totp_v1_default_on"] is False
            and default_off_passes(result),
            "missing tracked crate manifest must not crash and must report its features absent",
        )

        def cli_local(root: Path) -> None:
            edit_manifest(
                root, "mxcat-cli", "default = []", 'default = ["local-signaling"]'
            )

        result = mutated_detect(tmp, "cli-local", cli_local)
        check(
            checks,
            "cli_default_local_signaling_fails",
            not default_off_passes(result)
            and result["local_signaling_default_on"] is True
            and result["local_signaling_cli_default_on"] is True
            and "mxcat-cli" in result["local_signaling_default_on_crates"],
            "CLI default local-signaling is detected",
        )

        def cli_forward_local(root: Path) -> None:
            edit_manifest(
                root,
                "mxcat-cli",
                "default = []",
                'default = ["mxcat-runtime/local-signaling"]',
            )

        result = mutated_detect(tmp, "cli-forward-local", cli_forward_local)
        check(
            checks,
            "cli_default_forwarded_local_signaling_fails",
            not default_off_passes(result)
            and result["local_signaling_default_on"] is True
            and result["local_signaling_cli_default_on"] is True
            and "mxcat-cli" in result["local_signaling_default_on_crates"],
            "CLI default mxcat-runtime/local-signaling resolves across manifests",
        )

        def cli_forward_totp(root: Path) -> None:
            edit_manifest(
                root,
                "mxcat-cli",
                "default = []",
                'default = ["mxcat-runtime/totp-v1"]',
            )

        result = mutated_detect(tmp, "cli-forward-totp", cli_forward_totp)
        check(
            checks,
            "cli_default_forwarded_totp_v1_fails",
            not default_off_passes(result)
            and result["totp_v1_default_on"] is True
            and "mxcat-cli" in result["totp_v1_default_on_crates"],
            "CLI default mxcat-runtime/totp-v1 resolves across manifests",
        )

        def runtime_local(root: Path) -> None:
            edit_manifest(
                root,
                "mxcat-runtime",
                'default = ["matrix-sdk", "webrtc-backend"]',
                'default = ["matrix-sdk", "webrtc-backend", "local-signaling"]',
            )

        result = mutated_detect(tmp, "runtime-local", runtime_local)
        check(
            checks,
            "runtime_default_local_signaling_fails",
            not default_off_passes(result)
            and result["local_signaling_default_on"] is True
            and result["local_signaling_runtime_default_on"] is True
            and "mxcat-runtime" in result["local_signaling_default_on_crates"]
            and "mxcat-local/mdns"
            in result["default_feature_closures"]["mxcat-runtime"],
            "runtime default local-signaling is detected including target-scoped mdns",
        )

        def runtime_totp(root: Path) -> None:
            edit_manifest(
                root,
                "mxcat-runtime",
                'default = ["matrix-sdk", "webrtc-backend"]',
                'default = ["matrix-sdk", "webrtc-backend", "totp-v1"]',
            )

        result = mutated_detect(tmp, "runtime-totp", runtime_totp)
        check(
            checks,
            "runtime_default_totp_v1_fails",
            not default_off_passes(result)
            and result["totp_v1_default_on"] is True
            and "mxcat-runtime" in result["totp_v1_default_on_crates"]
            and result["mxcat_totp_keyring_default_on"] is True
            and "mxcat-totp/keyring"
            in result["default_feature_closures"]["mxcat-runtime"],
            "runtime default totp-v1 is detected including target-scoped keyring",
        )

        def runtime_normal_dep_keyring(root: Path) -> None:
            edit_manifest(
                root,
                "mxcat-runtime",
                'default = ["matrix-sdk", "webrtc-backend"]',
                'default = ["matrix-sdk", "webrtc-backend", "totp-v1"]',
            )
            edit_manifest(
                root,
                "mxcat-runtime",
                'mxcat-totp = { path = "../mxcat-totp", optional = true }\n',
                'mxcat-totp = { path = "../mxcat-totp", optional = true, features = ["keyring"] }\n',
            )
            edit_manifest(
                root,
                "mxcat-runtime",
                """[target.'cfg(target_os = "linux")'.dependencies]
mxcat-local = { path = "../mxcat-local", optional = true, features = ["mdns"] }
mxcat-totp = { path = "../mxcat-totp", optional = true, features = ["keyring"] }""",
                """[target.'cfg(target_os = "linux")'.dependencies]
mxcat-local = { path = "../mxcat-local", optional = true, features = ["mdns"] }
mxcat-totp = { path = "../mxcat-totp", optional = true }""",
            )

        result = mutated_detect(tmp, "runtime-normal-dep-keyring", runtime_normal_dep_keyring)
        check(
            checks,
            "runtime_normal_dependency_feature_keyring_fails",
            not default_off_passes(result)
            and result["mxcat_totp_keyring_default_on"] is True
            and "mxcat-runtime" in result["mxcat_totp_keyring_default_on_crates"]
            and "mxcat-totp/keyring"
            in result["default_feature_closures"]["mxcat-runtime"],
            "normal dependency table features activating an optional dependency are detected",
        )

        def cli_dep_feature_totp(root: Path) -> None:
            edit_manifest(
                root,
                "mxcat-cli",
                'mxcat-runtime = { path = "../mxcat-runtime" }',
                'mxcat-runtime = { path = "../mxcat-runtime", features = ["totp-v1"] }',
            )

        result = mutated_detect(tmp, "cli-dep-feature-totp", cli_dep_feature_totp)
        check(
            checks,
            "default_dependency_spec_feature_totp_v1_fails",
            not default_off_passes(result)
            and result["totp_v1_default_on"] is True
            and "mxcat-cli" in result["totp_v1_default_on_crates"]
            and "mxcat-runtime/totp-v1"
            in result["default_feature_closures"]["mxcat-cli"],
            "non-optional dependency spec features=['totp-v1'] enable totp-v1 by default",
        )

        def cli_unconditional_dep_totp(root: Path) -> None:
            edit_manifest(
                root,
                "mxcat-cli",
                'mxcat-runtime = { path = "../mxcat-runtime" }',
                'mxcat-runtime = { path = "../mxcat-runtime", features = ["totp-v1"] }',
            )

        result = mutated_detect(tmp, "cli-unconditional-dep-totp", cli_unconditional_dep_totp)
        check(
            checks,
            "cli_unconditional_dependency_features_fail",
            not default_off_passes(result)
            and result["totp_v1_default_on"] is True
            and "mxcat-cli" in result["totp_v1_default_on_crates"]
            and result["mxcat_totp_keyring_default_on"] is True,
            "features on an unconditional normal dependency are resolved from empty defaults",
        )

        def runtime_optional_dep_default_keyring(root: Path) -> None:
            edit_manifest(
                root, "mxcat-totp", "default = []", 'default = ["keyring"]'
            )
            edit_manifest(
                root,
                "mxcat-runtime",
                'default = ["matrix-sdk", "webrtc-backend"]',
                'default = ["matrix-sdk", "webrtc-backend", "totp-v1"]',
            )
            edit_manifest(
                root,
                "mxcat-runtime",
                'mxcat-totp = { path = "../mxcat-totp", optional = true, features = ["keyring"] }',
                'mxcat-totp = { path = "../mxcat-totp", optional = true }',
            )

        result = mutated_detect(
            tmp, "runtime-optional-dep-default-keyring", runtime_optional_dep_default_keyring
        )
        check(
            checks,
            "activated_optional_dependency_default_keyring_fails",
            not default_off_passes(result)
            and result["mxcat_totp_keyring_default_on"] is True
            and "mxcat-runtime" in result["mxcat_totp_keyring_default_on_crates"]
            and "mxcat-totp/keyring"
            in result["default_feature_closures"]["mxcat-runtime"],
            "activated optional mxcat-totp pulls its default keyring closure",
        )

        def runtime_target_conflicting_defaults(root: Path) -> None:
            edit_manifest(
                root, "mxcat-totp", "default = []", 'default = ["keyring"]'
            )
            edit_manifest(
                root,
                "mxcat-runtime",
                'default = ["matrix-sdk", "webrtc-backend"]',
                'default = ["matrix-sdk", "webrtc-backend", "totp-v1"]',
            )
            edit_manifest(
                root,
                "mxcat-runtime",
                'mxcat-totp = { path = "../mxcat-totp", optional = true, features = ["keyring"] }',
                'mxcat-totp = { path = "../mxcat-totp", optional = true, default-features = false }',
            )

        result = mutated_detect(
            tmp, "runtime-target-conflicting-defaults", runtime_target_conflicting_defaults
        )
        check(
            checks,
            "conflicting_target_default_features_fail_closed",
            not default_off_passes(result)
            and result["mxcat_totp_keyring_default_on"] is True
            and "mxcat-runtime" in result["mxcat_totp_keyring_default_on_crates"]
            and "mxcat-totp/keyring"
            in result["default_feature_closures"]["mxcat-runtime"],
            "base default-enabled edge must keep optional dependency defaults despite target default-features=false",
        )

        def runtime_build_conflicting_defaults(root: Path) -> None:
            edit_manifest(
                root, "mxcat-totp", "default = []", 'default = ["keyring"]'
            )
            edit_manifest(
                root,
                "mxcat-runtime",
                'mxcat-totp = { path = "../mxcat-totp", optional = true }',
                'mxcat-totp = { path = "../mxcat-totp", optional = true, default-features = false }',
            )
            edit_manifest(
                root,
                "mxcat-runtime",
                'mxcat-totp = { path = "../mxcat-totp", optional = true, features = ["keyring"] }',
                'mxcat-totp = { path = "../mxcat-totp", optional = true, default-features = false }',
            )
            manifest = root / "crates" / "mxcat-runtime" / "Cargo.toml"
            manifest.write_text(
                manifest.read_text(encoding="utf-8")
                + '\n[build-dependencies]\nmxcat-totp = { path = "../mxcat-totp" }\n',
                encoding="utf-8",
            )

        result = mutated_detect(
            tmp, "runtime-build-conflicting-defaults", runtime_build_conflicting_defaults
        )
        check(
            checks,
            "conflicting_build_default_features_fail_closed",
            not default_off_passes(result)
            and result["mxcat_totp_keyring_default_on"] is True
            and "mxcat-runtime" in result["mxcat_totp_keyring_default_on_crates"]
            and "mxcat-totp/keyring"
            in result["default_feature_closures"]["mxcat-runtime"],
            "normal/build duplicate declarations enable defaults when any active edge enables them",
        )

        def totp_keyring(root: Path) -> None:
            edit_manifest(
                root, "mxcat-totp", "default = []", 'default = ["keyring"]'
            )

        result = mutated_detect(tmp, "totp-keyring", totp_keyring)
        check(
            checks,
            "totp_crate_default_keyring_fails",
            not default_off_passes(result)
            and result["mxcat_totp_keyring_default_on"] is True
            and "mxcat-totp" in result["mxcat_totp_keyring_default_on_crates"],
            "mxcat-totp default keyring is detected",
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
    import json

    if args.out:
        out = Path(args.out)
        out.parent.mkdir(parents=True, exist_ok=True)
        out.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    print(json.dumps(report, indent=2))
    return 0 if not failed else 1


if __name__ == "__main__":
    raise SystemExit(main())
