#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 mxcat contributors
# SPDX-License-Identifier: MPL-2.0
"""Self-tests for required-CLI surface propagation in the 2FA matrix.

Uses synthetic executable probes and asserts that a feature-off binary whose
help still lists the `2fa` surface fails the required-CLI probe, that a
feature-on binary missing `--2fa` or `--2fa-stdin` fails the fixture/runtime
layers, and that the matrix exits nonzero.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import subprocess
import sys
import tempfile
from pathlib import Path
from typing import Any

HERE = Path(__file__).resolve().parent
REPO = HERE.parent.parent
sys.path.insert(0, str(HERE))

import run_matrix  # noqa: E402


def check(checks: list[dict[str, Any]], check_id: str, condition: bool, reason: str = "") -> None:
    checks.append(
        {
            "id": check_id,
            "status": "PASS" if condition else "FAIL",
            "reason": reason if reason else ("ok" if condition else "assertion failed"),
        }
    )


def write_fake_binary(
    path: Path, *, include_listen_flag: bool, feature_active: bool = True
) -> Path:
    listen_text = "listen --signaling direct --2fa" if include_listen_flag else "listen --signaling direct"
    probe_code = "CONFIG_NOT_FOUND" if feature_active else "AUTH_UNSUPPORTED"
    probe_status = 2 if feature_active else 10
    path.write_text(
        f"""#!/usr/bin/env python3
import json
import sys

args = sys.argv[1:]
if args == ["--help"]:
    print("Usage: mxcat <command>")
    sys.exit(0)
if args[:2] == ["2fa", "--help"]:
    print("init rotate bind")
    sys.exit(0)
if args[:2] == ["connect", "--help"]:
    print("connect placeholder --2fa-stdin")
    sys.exit(0)
if args[:2] == ["listen", "--help"]:
    print({listen_text!r})
    sys.exit(0)
if "--json" in args and "2fa" in args and "list" in args:
    print(json.dumps({{"schema": 1, "event": "error", "code": {probe_code!r},
        "message": "synthetic config probe", "recovery": "synthetic",
        "exit_status": {probe_status}}}))
    sys.exit({probe_status})
sys.exit(2)
""",
        encoding="utf-8",
    )
    path.chmod(0o755)
    return path


def run_harness(binary: Path, out: Path) -> tuple[int, dict[str, Any]]:
    proc = subprocess.run(
        [
            sys.executable,
            str(HERE / "private_input_harness.py"),
            "--bin",
            str(binary),
            "--require-cli",
            "--out",
            str(out),
        ],
        stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        timeout=30.0,
        check=False,
    )
    data = json.loads(out.read_text(encoding="utf-8"))
    return proc.returncode, data


def git_output(*args: str) -> str:
    return subprocess.check_output(
        ["git", "-C", str(REPO), *args], text=True, stderr=subprocess.DEVNULL
    ).strip()


def run_matrix_case(
    binary: Path,
    case_id: str,
    out: Path,
) -> tuple[int, dict[str, Any]]:
    proc = subprocess.run(
        [
            sys.executable,
            str(HERE / "run_matrix.py"),
            "--suite",
            "all",
            "--case",
            case_id,
            "--require-cli",
            "--crate-tests-passed",
            "--runtime-cli-tests-passed",
            "--bin",
            str(binary),
            "--binary-revision",
            git_output("rev-parse", "HEAD"),
            "--binary-tree",
            git_output("rev-parse", "HEAD^{tree}"),
            "--binary-sha256",
            hashlib.sha256(binary.read_bytes()).hexdigest(),
            "--out",
            str(out),
        ],
        stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        timeout=120.0,
        check=False,
    )
    data = json.loads(out.read_text(encoding="utf-8"))
    return proc.returncode, data


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--out", help="write sanitized JSON result")
    args = parser.parse_args()

    checks: list[dict[str, Any]] = []
    with tempfile.TemporaryDirectory(prefix="mxcat-2fa-cli-surface-") as raw:
        tmp = Path(raw)
        partial = write_fake_binary(tmp / "mxcat-partial", include_listen_flag=False)
        full = write_fake_binary(tmp / "mxcat-full", include_listen_flag=True)
        feature_off = write_fake_binary(
            tmp / "mxcat-feature-off", include_listen_flag=True, feature_active=False
        )

        feature_off_code, feature_off_data = run_harness(
            feature_off, tmp / "harness-feature-off.json"
        )
        feature_off_probe = feature_off_data.get("binary_probe", {})
        check(
            checks,
            "feature_off_cli_harness_fails_under_require_cli",
            feature_off_code != 0
            and feature_off_data.get("status") == "FAIL"
            and feature_off_data.get("fixture_status") == "PASS"
            and feature_off_probe.get("totp_v1_feature_active") is False
            and feature_off_probe.get("twofa_help_surface_present") is True
            and feature_off_probe.get("twofa_command_present") is False
            and feature_off_probe.get("twofa_stdin_flag_present") is False
            and feature_off_probe.get("twofa_listen_flag_present") is False
            and feature_off_probe.get("twofa_behavior_probe", {}).get(
                "auth_unsupported"
            )
            is True,
            "feature-off binary with identical help must fail required-CLI and report no active 2FA surface",
        )
        feature_off_matrix_code, feature_off_matrix = run_matrix_case(
            feature_off, "F05", tmp / "matrix-feature-off-F05.json"
        )
        feature_off_cases = {
            item["case"]: item for item in feature_off_matrix.get("cases", [])
        }
        check(
            checks,
            "feature_off_cli_matrix_f05_fails",
            feature_off_matrix_code != 0
            and feature_off_cases.get("F05", {}).get("status") == "FAIL",
            "matrix with --require-cli must fail a feature-off binary",
        )

        partial_code, partial_data = run_harness(partial, tmp / "harness-partial.json")
        partial_probe = partial_data.get("binary_probe", {})
        check(
            checks,
            "partial_cli_harness_fails_under_require_cli",
            partial_code != 0
            and partial_data.get("status") == "FAIL"
            and partial_data.get("fixture_status") == "PASS"
            and partial_probe.get("totp_v1_feature_active") is True
            and partial_probe.get("twofa_command_present") is True
            and partial_probe.get("twofa_stdin_flag_present") is True
            and partial_probe.get("twofa_listen_flag_present") is False,
            "harness status must propagate partial-CLI failure while fixture status stays PASS",
        )
        check(
            checks,
            "partial_cli_precheck_status_fails",
            run_matrix.precheck_status(
                {
                    "private_input_harness": {
                        "status": partial_data.get("status"),
                        "fixture_status": partial_data.get("fixture_status"),
                    }
                },
                "private_input_harness",
            )
            == "FAIL",
            "precheck_status must not discard harness require-cli failure",
        )
        check(
            checks,
            "nonzero_precheck_exit_fails_even_if_artifact_passed",
            run_matrix.precheck_status(
                {"script": {"status": "PASS", "exit_status": 1}}, "script"
            )
            == "FAIL",
            "nonzero precheck exit status must force FAIL",
        )

        for case_id in ("F04", "F05"):
            code, data = run_matrix_case(
                partial, case_id, tmp / f"matrix-partial-{case_id}.json"
            )
            cases = {item["case"]: item for item in data.get("cases", [])}
            layer_text = json.dumps(cases.get(case_id, {}))
            check(
                checks,
                f"partial_cli_matrix_{case_id.lower()}_fails",
                code != 0
                and cases.get(case_id, {}).get("status") == "FAIL"
                and "required 2FA CLI surface" in layer_text,
                "matrix must fail required runtime/CLI or fixture layer on partial CLI",
            )

        full_code, full_data = run_harness(full, tmp / "harness-full.json")
        full_probe = full_data.get("binary_probe", {})
        check(
            checks,
            "full_cli_harness_passes",
            full_code == 0
            and full_data.get("status") == "PASS"
            and full_data.get("fixture_status") == "PASS"
            and full_probe.get("status") == "PASS"
            and full_probe.get("totp_v1_feature_active") is True
            and full_probe.get("twofa_behavior_probe", {}).get("error_codes")
            == ["CONFIG_NOT_FOUND"],
            "complete CLI surface with active feature must pass the required-CLI harness",
        )
        full_matrix_code, full_matrix = run_matrix_case(
            full, "F04", tmp / "matrix-full-F04.json"
        )
        full_cases = {item["case"]: item for item in full_matrix.get("cases", [])}
        check(
            checks,
            "full_cli_matrix_f04_passes",
            full_matrix_code == 0
            and full_cases.get("F04", {}).get("status") == "PASS",
            "matrix must pass F04 when the complete required CLI surface is present",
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
    if args.out:
        out = Path(args.out)
        out.parent.mkdir(parents=True, exist_ok=True)
        out.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    print(json.dumps(report, indent=2))
    return 0 if not failed else 1


if __name__ == "__main__":
    raise SystemExit(main())
