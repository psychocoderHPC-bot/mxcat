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


def is_regular_file(path: Path | None) -> bool:
    if path is None:
        return False
    try:
        return path.is_file()
    except OSError:
        return False


def sha256_file(path: Path | None) -> str | None:
    if path is None:
        return None
    digest = hashlib.sha256()
    try:
        if not path.is_file():
            return None
        with path.open("rb") as handle:
            for chunk in iter(lambda: handle.read(1024 * 1024), b""):
                digest.update(chunk)
    except OSError:
        return None
    return digest.hexdigest()


def is_git_object_id(value: str) -> bool:
    value = value.strip().lower()
    return len(value) == 40 and all(char in "0123456789abcdef" for char in value)


def resolve_git_tree(revision: str) -> str | None:
    try:
        out = subprocess.check_output(
            ["git", "-C", str(REPO), "rev-parse", f"{revision}^{{tree}}"],
            stderr=subprocess.DEVNULL,
        )
        return out.decode().strip()
    except (OSError, subprocess.CalledProcessError):
        return None


def git_workspace_state(
    root: Path = REPO, env: dict[str, str] | None = None
) -> dict[str, Any]:
    """Capture `git status` and `git diff-index` cleanliness versus HEAD."""
    try:
        status = subprocess.run(
            [
                "git",
                "-C",
                str(root),
                "status",
                "--porcelain=v1",
                "--untracked-files=normal",
            ],
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            text=True,
            timeout=15.0,
            check=False,
            env=env,
        )
        diff_index = subprocess.run(
            ["git", "-C", str(root), "diff-index", "--quiet", "HEAD", "--"],
            stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            timeout=15.0,
            check=False,
            env=env,
        )
    except (OSError, subprocess.TimeoutExpired):
        return {
            "dirty": None,
            "status_dirty": None,
            "diff_index_dirty": None,
            "status_entry_count": None,
            "reason": "git status/diff-index check failed to launch",
        }
    if status.returncode != 0 or diff_index.returncode not in (0, 1):
        return {
            "dirty": None,
            "status_dirty": None,
            "diff_index_dirty": None,
            "status_entry_count": None,
            "reason": "git status/diff-index check returned an error",
        }
    status_dirty = bool(status.stdout.strip())
    diff_index_dirty = diff_index.returncode == 1
    entry_count = len([line for line in status.stdout.splitlines() if line.strip()])
    return {
        "dirty": status_dirty or diff_index_dirty,
        "status_dirty": status_dirty,
        "diff_index_dirty": diff_index_dirty,
        "status_entry_count": entry_count,
    }


def build_binary_provenance(
    binary: Path | None,
    revision: str | None,
    tree: str | None,
    expected_sha256: str | None,
) -> tuple[dict[str, Any], list[str]]:
    workspace_revision = git_revision()
    workspace_tree = git_tree()
    workspace_state = git_workspace_state()
    workspace_dirty = workspace_state.get("dirty")
    workspace_fields = {
        "workspace_dirty": workspace_dirty,
        "workspace_git_status_dirty": workspace_state.get("status_dirty"),
        "workspace_diff_index_dirty": workspace_state.get("diff_index_dirty"),
        "workspace_status_entry_count": workspace_state.get("status_entry_count"),
    }
    if binary is None:
        return (
            {
                "status": "NOT_APPLIED",
                "binary_path": None,
                "binary_revision": None,
                "binary_revision_tree": None,
                "binary_sha256_expected": None,
                "binary_sha256_actual": None,
                "sha256_matches": None,
                "workspace_revision": workspace_revision,
                "workspace_revision_tree": workspace_tree,
                **workspace_fields,
                "revision_matches_workspace": None,
                "tree_matches_workspace": None,
                "note": "No --bin was supplied; only the workspace revision/tree and cleanliness are recorded.",
            },
            [],
        )
    reasons: list[str] = []
    revision_text = (revision or "").strip().lower()
    tree_text = (tree or "").strip().lower()
    expected_text = (expected_sha256 or "").strip().lower()
    if not is_git_object_id(revision_text):
        reasons.append("binary revision must be a 40-character lowercase hexadecimal commit id")
        resolved_tree = None
    else:
        resolved_tree = resolve_git_tree(revision_text)
        if resolved_tree is None:
            reasons.append(
                "binary revision tree cannot be resolved from the current repository"
            )
    explicit_tree: str | None = None
    if tree_text:
        if not is_git_object_id(tree_text):
            reasons.append(
                "binary tree must be a 40-character lowercase hexadecimal tree id"
            )
        else:
            explicit_tree = tree_text
            if resolved_tree is not None and explicit_tree != resolved_tree:
                reasons.append(
                    "binary tree does not match the tree of the supplied binary revision"
                )
    resolved_tree_value = explicit_tree or resolved_tree
    if resolved_tree_value is None:
        reasons.append(
            "binary revision tree cannot be resolved and no explicit --binary-tree was supplied"
        )
    if len(expected_text) != 64 or any(
        char not in "0123456789abcdef" for char in expected_text
    ):
        reasons.append("binary SHA-256 must be 64 lowercase hexadecimal characters")
        expected_valid = False
    else:
        expected_valid = True
    actual_sha = sha256_file(binary)
    if actual_sha is None:
        reasons.append(
            "binary path does not exist, is not a regular file, or cannot be read"
        )
    sha_matches = expected_valid and actual_sha is not None and actual_sha == expected_text
    if expected_valid and actual_sha is not None and not sha_matches:
        reasons.append(
            f"binary SHA-256 mismatch: expected {expected_text}, got {actual_sha}"
        )
    binary_revision = revision_text if revision_text else None
    binary_tree = resolved_tree_value if resolved_tree_value else None
    revision_matches_workspace = (
        binary_revision == workspace_revision if binary_revision else None
    )
    tree_matches_workspace = (
        binary_tree == workspace_tree if binary_tree else None
    )
    if binary_revision is not None and not revision_matches_workspace:
        reasons.append(
            f"binary revision {binary_revision} does not match workspace revision {workspace_revision}"
        )
    if binary_tree is not None and not tree_matches_workspace:
        reasons.append(
            f"binary tree {binary_tree} does not match workspace tree {workspace_tree}"
        )
    if workspace_dirty is True:
        reasons.append(
            "workspace has uncommitted changes (git status/diff-index differs from HEAD)"
        )
    elif workspace_dirty is not False:
        same_reason = workspace_state.get("reason") or "unknown git state"
        reasons.append(
            f"workspace cleanliness could not be determined from git status/diff-index: {same_reason}"
        )
    provenance = {
        "status": "VERIFIED" if not reasons else "MISMATCH",
        "binary_path": str(binary),
        "binary_revision": binary_revision,
        "binary_revision_tree": binary_tree,
        "binary_sha256_expected": expected_text if expected_valid else None,
        "binary_sha256_actual": actual_sha,
        "sha256_matches": sha_matches,
        "workspace_revision": workspace_revision,
        "workspace_revision_tree": workspace_tree,
        **workspace_fields,
        "revision_matches_workspace": revision_matches_workspace,
        "tree_matches_workspace": tree_matches_workspace,
        "note": (
            "Binary provenance is supplied explicitly by the caller and verified; "
            "it is never inferred from the workspace HEAD. Binaries are rejected "
            "unless the workspace working tree is clean against HEAD."
        ),
    }
    if reasons:
        provenance["mismatch_reasons"] = reasons
    return provenance, reasons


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
    data = dict(data)
    if proc.returncode != 0:
        if data.get("status") != "FAIL":
            data["status"] = "FAIL"
            data["reason"] = (
                f"precheck exited with status {proc.returncode} despite reporting a passing result"
            )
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
    if item.get("exit_status") not in (None, 0):
        return "FAIL"
    if key == "private_input_harness":
        overall = item.get("status") or "FAIL"
        if overall != "PASS":
            return "FAIL"
        return item.get("fixture_status") or "FAIL"
    if key == "leak_scan":
        return item.get("status") or "FAIL"
    return item.get("status") or "FAIL"


def binary_surface_missing(binary_probe: dict[str, Any]) -> list[str]:
    missing: list[str] = []
    if binary_probe.get("status") != "PASS":
        missing.append("binary_probe.status")
    for key in (
        "twofa_command_present",
        "twofa_stdin_flag_present",
        "twofa_listen_flag_present",
    ):
        if binary_probe.get(key) is not True:
            missing.append(key)
    return missing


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
                missing_surface = binary_surface_missing(binary_probe)
                if require_cli and missing_surface:
                    layer_outputs[layer_name] = {
                        "status": "FAIL",
                        "reason": "required 2FA CLI surface is absent or incomplete: "
                        + ", ".join(missing_surface),
                        "binary_probe": binary_probe,
                    }
                    failed.append(
                        f"{layer_name}: required 2FA CLI surface absent or incomplete: "
                        + ", ".join(missing_surface)
                    )
                else:
                    layer_outputs[layer_name] = {
                        "status": "SKIP",
                        "reason": reason,
                        "binary_probe": binary_probe,
                    }
                    pending.append(f"{layer_name}: {reason}")
            elif status == "implemented":
                missing_surface = binary_surface_missing(binary_probe)
                if require_cli and missing_surface:
                    layer_outputs[layer_name] = {
                        "status": "FAIL",
                        "reason": "required 2FA CLI surface is absent or incomplete: "
                        + ", ".join(missing_surface),
                        "binary_probe": binary_probe,
                    }
                    failed.append(
                        f"{layer_name}: required 2FA CLI surface absent or incomplete: "
                        + ", ".join(missing_surface)
                    )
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
    parser.add_argument(
        "--suite",
        choices=list(SUITES),
        default="all",
        help=f"one of {', '.join(SUITES)}",
    )
    parser.add_argument("--case", action="append", default=[], help="select case id (repeatable)")
    parser.add_argument("--bin", help="optional mxcat binary for CLI surface probing")
    parser.add_argument("--binary-revision",
                        help="explicit commit id the supplied --bin was built from")
    parser.add_argument("--binary-tree",
                        help="optional explicit tree id for --binary-revision (resolved from git when omitted)")
    parser.add_argument("--binary-sha256",
                        help="expected SHA-256 of the supplied --bin (required with --bin)")
    parser.add_argument("--require-cli", action="store_true",
                        help="fail cases needing runtime/CLI when the 2FA CLI surface is absent")
    parser.add_argument("--crate-tests-passed", action="store_true",
                        help="record that separate cargo tests covering listed crate evidence passed")
    parser.add_argument("--runtime-cli-tests-passed", action="store_true",
                        help="record that separate feature-on cargo runtime/CLI tests passed")
    parser.add_argument("--out", help="write sanitized JSON result")
    args = parser.parse_args()

    if args.bin and not args.dry_run:
        missing = []
        if not args.binary_revision:
            missing.append("--binary-revision")
        if not args.binary_sha256:
            missing.append("--binary-sha256")
        if missing:
            parser.error(
                f"--bin requires explicit provenance: missing {', '.join(missing)}"
            )
    if not args.bin and (args.binary_revision or args.binary_tree or args.binary_sha256):
        parser.error("--binary-revision/--binary-tree/--binary-sha256 require --bin")

    matrix = load_json(MATRIX)
    cases = matrix["cases"]
    by_id = {case["id"]: case for case in cases}

    if args.list:
        for case in cases:
            print(f"{case['id']}: {case['title']}")
        return 0

    requested_ids = args.case or SUITES[args.suite]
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
        "totp_v1_feature_active": False,
        "twofa_help_surface_present": False,
        "twofa_command_present": False,
        "twofa_stdin_flag_present": False,
        "twofa_listen_flag_present": False,
    }

    if args.dry_run:
        dry_run_provenance, _ = build_binary_provenance(None, None, None, None)
        dry_run_note = "Dry-run plan only; no fixtures, binaries or cargo tests were executed."
        result = {
            "schema": 1,
            "synthetic_test_only": True,
            "status": "PLANNED",
            "reason": dry_run_note,
            "dry_run": True,
            "source_spec": matrix.get("source_spec"),
            "binary_revision": None,
            "binary_revision_tree": None,
            "binary_sha256": None,
            "workspace_revision": dry_run_provenance["workspace_revision"],
            "workspace_revision_tree": dry_run_provenance["workspace_revision_tree"],
            "binary_provenance": dry_run_provenance,
            "feature_set": {
                "suite": args.suite,
                "selected_cases": [case["id"] for case in selected],
                "cargo_features": detect_features(),
            },
            "os": host_info(),
            "tool_versions": tool_versions(),
            "cases": [
                {
                    "case": case["id"],
                    "title": case.get("title", ""),
                    "status": "PLANNED",
                    "reason": "dry-run plan only; case not executed",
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
            "note": dry_run_note,
        }
        write_json(Path(args.out) if args.out else None, result)
        return 0

    features = detect_features()
    provenance, provenance_errors = build_binary_provenance(
        binary,
        args.binary_revision,
        args.binary_tree,
        args.binary_sha256,
    )
    if provenance_errors:
        failure_message = "binary provenance verification failed: " + "; ".join(
            provenance_errors
        )
        failure = {
            "schema": 1,
            "synthetic_test_only": True,
            "status": "FAIL",
            "reason": failure_message,
            "error": failure_message,
            "source_spec": matrix.get("source_spec"),
            "binary_revision": provenance["binary_revision"],
            "binary_revision_tree": provenance["binary_revision_tree"],
            "binary_sha256": provenance["binary_sha256_actual"],
            "workspace_revision": provenance["workspace_revision"],
            "workspace_revision_tree": provenance["workspace_revision_tree"],
            "binary_provenance": provenance,
            "feature_set": {
                "suite": args.suite,
                "selected_cases": [case["id"] for case in selected],
                "cargo_features": features,
            },
            "os": host_info(),
            "tool_versions": tool_versions(),
            "note": "Matrix evaluation did not run because binary provenance verification failed.",
        }
        write_json(Path(args.out) if args.out else None, failure)
        return 2
    with tempfile.TemporaryDirectory(prefix="mxcat-2fa-matrix-") as tmp:
        tmpdir = Path(tmp)
        prechecks = collect_prechecks(
            tmpdir, binary if is_regular_file(binary) else None, args.require_cli
        )

    probe_result = prechecks["private_input_harness"].get("result", {})
    binary_probe = probe_result.get(
        "binary_probe",
        {
            "status": "SKIP",
            "reason": "no mxcat binary supplied",
            "totp_v1_feature_active": False,
            "twofa_help_surface_present": False,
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
    precheck_failures = [
        key for key in prechecks if precheck_status(prechecks, key) == "FAIL"
    ]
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
        "binary_revision": provenance["binary_revision"],
        "binary_revision_tree": provenance["binary_revision_tree"],
        "binary_sha256": provenance["binary_sha256_actual"],
        "workspace_revision": provenance["workspace_revision"],
        "workspace_revision_tree": provenance["workspace_revision_tree"],
        "binary_provenance": provenance,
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
            "precheck_fail": len(precheck_failures),
        },
        "precheck_failures": sorted(precheck_failures),
        "note": "Sanitized fixture/matrix output only. Implemented runtime/CLI layers require caller-reported cargo test evidence; external, live, headless-limited and Android layers report explicit SKIP; SKIP is not a pass.",
    }
    write_json(Path(args.out) if args.out else None, result)
    return 1 if fail_count or precheck_failures else 0


if __name__ == "__main__":
    raise SystemExit(main())
