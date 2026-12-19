#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 mxcat contributors
# SPDX-License-Identifier: MPL-2.0
"""F01-F14 2FA test-matrix runner.

Executes synthetic fixture/model self-checks and maps each acceptance case to
contract/crypto, fixture, runtime/CLI, external and Android evidence layers.
The runner itself performs fixture self-checks and binary surface probing;
separate cargo test evidence is reported by the caller with
--crate-tests-passed and --runtime-cli-tests-passed. Implemented layers that
were not executed, or that carry headless/manual/external/Android
limitations, report explicit SKIP with reasons. Output is sanitized JSON with
no secret values.
"""

from __future__ import annotations

import argparse
import hashlib
import os
import subprocess
import sys
import tempfile
from pathlib import Path
from typing import Any

from common import (
    HERE,
    MATRIX,
    REPO,
    git_revision,
    git_tree,
    host_info,
    load_json,
    tool_versions,
    write_json,
)
from features import detect as detect_features

SUITES: dict[str, list[str]] = {
    "all": [],
    "contract": [],
    "fixtures": [],
    "cli": ["F04", "F05", "F06", "F10", "F12", "F13", "F14"],
    "runtime-cli": ["F04", "F05", "F06", "F10", "F12", "F13", "F14"],
    "leak": ["F11"],
}

FIXTURE_SCRIPT_TO_PRECHECK = {
    "totp_fixture_selftest.py": "totp_fixture_selftest",
    "private_input_harness.py": "private_input_harness",
    "policy_fixture_selftest.py": "policy_fixture_selftest",
    "runbook_fixture_selftest.py": "runbook_fixture_selftest",
    "leak-scan.py": "leak_scan",
}


def sha256_file(path: Path | None) -> str | None:
    if path is None or not path.is_file():
        return None
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def run_precheck(
    script: str,
    extra: list[str],
    tmpdir: Path,
    result_key: str | None = None,
) -> dict[str, Any]:
    out_path = tmpdir / f"{script}.json"
    cmd = [sys.executable, str(HERE / script), *extra, "--out", str(out_path)]
    try:
        proc = subprocess.run(
            cmd,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            timeout=60.0,
            check=False,
        )
    except (OSError, subprocess.TimeoutExpired) as exc:
        return {
            "script": script,
            "status": "FAIL",
            "exit_status": 255,
            "reason": f"precheck failed to launch: {type(exc).__name__}",
        }
    if out_path.is_file():
        try:
            data = load_json(out_path)
        except (OSError, ValueError):
            data = {"status": "FAIL", "reason": "precheck output was not valid JSON"}
    else:
        data = {"status": "FAIL", "reason": "precheck produced no output JSON"}
    return {
        "script": script,
        "status": data.get("status", "FAIL"),
        "fixture_status": data.get("fixture_status"),
        "exit_status": proc.returncode,
        "result": data,
    }


def collect_prechecks(tmpdir: Path, binary: Path | None, require_cli: bool) -> dict[str, dict[str, Any]]:
    prechecks: dict[str, dict[str, Any]] = {}
    prechecks["totp_fixture_selftest"] = run_precheck("totp_fixture_selftest.py", [], tmpdir)
    input_extra: list[str] = []
    if binary is not None:
        input_extra += ["--bin", str(binary)]
    if require_cli:
        input_extra.append("--require-cli")
    prechecks["private_input_harness"] = run_precheck(
        "private_input_harness.py", input_extra, tmpdir
    )
    prechecks["policy_fixture_selftest"] = run_precheck("policy_fixture_selftest.py", [], tmpdir)
    prechecks["runbook_fixture_selftest"] = run_precheck("runbook_fixture_selftest.py", [], tmpdir)
    prechecks["leak_scan"] = run_precheck(
        "leak-scan.py", ["--self-test", "--repo-check", str(REPO)], tmpdir
    )
    return prechecks


def precheck_status(prechecks: dict[str, dict[str, Any]], key: str) -> str:
    item = prechecks.get(key, {})
    if key == "private_input_harness":
        return item.get("fixture_status") or item.get("status") or "FAIL"
    if key == "leak_scan":
        return item.get("status") or "FAIL"
    return item.get("status") or "FAIL"


def evaluate_case(
    case: dict[str, Any],
    prechecks: dict[str, dict[str, Any]],
    crate_tests_passed: bool,
    runtime_cli_tests_passed: bool,
    require_cli: bool,
    binary_probe: dict[str, Any],
) -> dict[str, Any]:
    layer_outputs: dict[str, dict[str, Any]] = {}
    failed: list[str] = []
    pending: list[str] = []

    for layer_name, layer in case.get("layers", {}).items():
        status = layer.get("status", "pending")
        if layer_name == "contract_crypto":
            if status == "implemented":
                if crate_tests_passed:
                    layer_outputs[layer_name] = {
                        "status": "PASS",
                        "evidence": layer.get("evidence", []),
                        "reason": "existing crate/protocol/totp tests executed by caller",
                    }
                else:
                    layer_outputs[layer_name] = {
                        "status": "SKIP",
                        "evidence": layer.get("evidence", []),
                        "reason": "cargo test evidence listed; not executed by this runner invocation",
                    }
                    pending.append(f"{layer_name}: crate tests not executed by runner")
            else:
                reason = layer.get("reason", "contract/crypto layer pending")
                layer_outputs[layer_name] = {
                    "status": "SKIP",
                    "evidence": layer.get("evidence", []),
                    "reason": reason,
                }
                pending.append(f"{layer_name}: {reason}")
        elif layer_name == "fixture":
            if status == "implemented":
                tests = layer.get("tests", [])
                test_statuses = {
                    test: precheck_status(prechecks, FIXTURE_SCRIPT_TO_PRECHECK.get(test, test))
                    for test in tests
                }
                bad = [test for test, value in test_statuses.items() if value != "PASS"]
                if bad:
                    layer_outputs[layer_name] = {
                        "status": "FAIL",
                        "tests": test_statuses,
                        "reason": "fixture self-check failed",
                    }
                    failed.append(f"{layer_name}: fixture self-check failed: {', '.join(bad)}")
                else:
                    layer_outputs[layer_name] = {
                        "status": "PASS",
                        "tests": test_statuses,
                        "reason": "fixture/model self-check passed",
                    }
            else:
                reason = layer.get("reason", "fixture layer pending")
                layer_outputs[layer_name] = {"status": "SKIP", "reason": reason}
                pending.append(f"{layer_name}: {reason}")
        elif layer_name == "runtime_cli":
            if status == "not_required":
                layer_outputs[layer_name] = {
                    "status": "PASS",
                    "reason": layer.get("reason", "not required for this case"),
                }
            elif status == "pending":
                reason = layer.get("reason", "runtime/CLI layer pending")
                if require_cli and not binary_probe.get("twofa_command_present", False):
                    layer_outputs[layer_name] = {
                        "status": "FAIL",
                        "reason": "required 2FA CLI surface is absent",
                        "binary_probe": binary_probe,
                    }
                    failed.append(f"{layer_name}: required 2FA CLI surface absent")
                else:
                    layer_outputs[layer_name] = {
                        "status": "SKIP",
                        "reason": reason,
                        "binary_probe": binary_probe,
                    }
                    pending.append(f"{layer_name}: {reason}")
            elif status == "implemented":
                if require_cli and not binary_probe.get("twofa_command_present", False):
                    layer_outputs[layer_name] = {
                        "status": "FAIL",
                        "reason": "required 2FA CLI surface is absent",
                        "binary_probe": binary_probe,
                    }
                    failed.append(f"{layer_name}: required 2FA CLI surface absent")
                elif not runtime_cli_tests_passed:
                    reason = (
                        "runtime/CLI test evidence listed; not executed by this runner invocation"
                    )
                    layer_outputs[layer_name] = {
                        "status": "SKIP",
                        "evidence": layer.get("evidence", []),
                        "reason": reason,
                        "binary_probe": binary_probe,
                    }
                    pending.append(f"{layer_name}: runtime/CLI tests not executed by runner")
                elif layer.get("headless_limitation_reason"):
                    reason = layer["headless_limitation_reason"]
                    layer_outputs[layer_name] = {
                        "status": "SKIP",
                        "evidence": layer.get("evidence", []),
                        "reason": reason,
                        "tests_reported_passed": True,
                        "binary_probe": binary_probe,
                    }
                    pending.append(f"{layer_name}: {reason}")
                else:
                    layer_outputs[layer_name] = {
                        "status": "PASS",
                        "evidence": layer.get("evidence", []),
                        "reason": "runtime/CLI tests executed by caller",
                        "binary_probe": binary_probe,
                    }
            else:
                reason = layer.get("reason", f"{layer_name} layer status {status}")
                layer_outputs[layer_name] = {"status": "SKIP", "reason": reason}
                pending.append(f"{layer_name}: {reason}")
        else:
            if status == "pending":
                reason = layer.get("reason", f"{layer_name} layer pending")
                layer_outputs[layer_name] = {"status": "SKIP", "reason": reason}
                pending.append(f"{layer_name}: {reason}")
            elif status == "not_required":
                layer_outputs[layer_name] = {"status": "PASS", "reason": "not required"}
            else:
                reason = layer.get("reason", f"{layer_name} layer status {status}")
                layer_outputs[layer_name] = {"status": "SKIP", "reason": reason}
                pending.append(f"{layer_name}: {reason}")

    if failed:
        status = "FAIL"
        reason = "; ".join(failed + pending)
    elif pending:
        status = "SKIP"
        reason = "; ".join(pending)
    else:
        status = "PASS"
        reason = "all required layers passed"

    return {
        "case": case["id"],
        "title": case.get("title", ""),
        "spec": case.get("spec", ""),
        "status": status,
        "reason": reason,
        "layers": layer_outputs,
        "ci_jobs": case.get("ci_jobs", []),
        "skip_rules": case.get("skip_rules", []),
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--list", action="store_true", help="list cases and exit")
    parser.add_argument("--dry-run", action="store_true", help="print plan without executing prechecks")
    parser.add_argument("--suite", default="all", help=f"one of {', '.join(SUITES)}")
    parser.add_argument("--case", action="append", default=[], help="select case id (repeatable)")
    parser.add_argument("--bin", help="optional mxcat binary for CLI surface probing")
    parser.add_argument("--require-cli", action="store_true",
                        help="fail cases needing runtime/CLI when the 2FA CLI surface is absent")
    parser.add_argument("--crate-tests-passed", action="store_true",
                        help="record that separate cargo tests covering listed crate evidence passed")
    parser.add_argument("--runtime-cli-tests-passed", action="store_true",
                        help="record that separate feature-on cargo runtime/CLI tests passed")
    parser.add_argument("--out", help="write sanitized JSON result")
    args = parser.parse_args()

    matrix = load_json(MATRIX)
    cases = matrix["cases"]
    by_id = {case["id"]: case for case in cases}

    if args.list:
        for case in cases:
            print(f"{case['id']}: {case['title']}")
        return 0

    requested_ids = args.case or SUITES.get(args.suite, [])
    if args.case:
        unknown = [case_id for case_id in args.case if case_id not in by_id]
        if unknown:
            parser.error(f"unknown case id(s): {', '.join(unknown)}")
        selected = [by_id[case_id] for case_id in args.case]
    elif requested_ids:
        selected = [by_id[case_id] for case_id in requested_ids]
    else:
        selected = cases

    binary = Path(args.bin).resolve() if args.bin else None
    binary_probe: dict[str, Any] = {
        "status": "SKIP",
        "reason": "no mxcat binary supplied",
        "twofa_command_present": False,
        "twofa_stdin_flag_present": False,
        "twofa_listen_flag_present": False,
    }

    if args.dry_run:
        result = {
            "schema": 1,
            "synthetic_test_only": True,
            "dry_run": True,
            "source_spec": matrix.get("source_spec"),
            "cases": [
                {
                    "case": case["id"],
                    "title": case.get("title", ""),
                    "status": "PLANNED",
                    "layers": {name: layer.get("status") for name, layer in case.get("layers", {}).items()},
                    "fixtures": matrix.get("fixtures", {}),
                    "ci_jobs": case.get("ci_jobs", []),
                    "skip_rules": case.get("skip_rules", []),
                }
                for case in selected
            ],
            "would_run": [
                "totp_fixture_selftest.py",
                "private_input_harness.py",
                "policy_fixture_selftest.py",
                "runbook_fixture_selftest.py",
                "leak-scan.py --self-test --repo-check",
            ],
            "note": "Dry-run plan only; no fixtures, binaries or cargo tests were executed.",
        }
        write_json(Path(args.out) if args.out else None, result)
        return 0

    features = detect_features()
    with tempfile.TemporaryDirectory(prefix="mxcat-2fa-matrix-") as tmp:
        tmpdir = Path(tmp)
        prechecks = collect_prechecks(
            tmpdir, binary if binary and binary.is_file() else None, args.require_cli
        )

    probe_result = prechecks["private_input_harness"].get("result", {})
    binary_probe = probe_result.get(
        "binary_probe",
        {
            "status": "SKIP",
            "reason": "no mxcat binary supplied",
            "twofa_command_present": False,
            "twofa_stdin_flag_present": False,
            "twofa_listen_flag_present": False,
        },
    )

    evaluated = [
        evaluate_case(
            case,
            prechecks,
            args.crate_tests_passed,
            args.runtime_cli_tests_passed,
            args.require_cli,
            binary_probe,
        )
        for case in selected
    ]
    pass_count = sum(1 for item in evaluated if item["status"] == "PASS")
    fail_count = sum(1 for item in evaluated if item["status"] == "FAIL")
    skip_count = sum(1 for item in evaluated if item["status"] == "SKIP")
    precheck_summary = {
        key: {
            "status": precheck_status(prechecks, key),
            "exit_status": value.get("exit_status"),
            "checks_total": value.get("result", {}).get("checks_total"),
            "checks_failed": value.get("result", {}).get("checks_failed"),
            "findings_count": value.get("result", {}).get("findings_count"),
        }
        for key, value in prechecks.items()
    }
    result = {
        "schema": 1,
        "synthetic_test_only": True,
        "source_spec": matrix.get("source_spec"),
        "binary_revision": git_revision(),
        "binary_revision_tree": git_tree(),
        "binary_sha256": sha256_file(binary),
        "feature_set": {
            "suite": args.suite,
            "selected_cases": [case["id"] for case in selected],
            "cargo_features": features,
        },
        "os": host_info(),
        "tool_versions": tool_versions(),
        "crate_tests_reported_by_caller": args.crate_tests_passed,
        "runtime_cli_tests_reported_by_caller": args.runtime_cli_tests_passed,
        "binary_probe": binary_probe,
        "prechecks": precheck_summary,
        "cases": evaluated,
        "summary": {
            "total": len(evaluated),
            "pass": pass_count,
            "fail": fail_count,
            "skip": skip_count,
        },
        "note": "Sanitized fixture/matrix output only. Implemented runtime/CLI layers require caller-reported cargo test evidence; external, live, headless-limited and Android layers report explicit SKIP; SKIP is not a pass.",
    }
    write_json(Path(args.out) if args.out else None, result)
    return 1 if fail_count else 0


if __name__ == "__main__":
    raise SystemExit(main())
