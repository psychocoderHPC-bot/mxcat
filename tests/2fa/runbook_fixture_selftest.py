#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 mxcat contributors
# SPDX-License-Identifier: MPL-2.0
"""Validate recovery/compatibility/downgrade/Android-lifecycle fixture data.

Checks that the runbook expectations required by the 2FA design are present
and internally labeled pending where runtime, CLI, previous-release or Android
execution has not happened.
"""

from __future__ import annotations

import argparse
from pathlib import Path
from typing import Any

from common import RUNBOOK_FIXTURES, load_json, write_json


def check(checks: list[dict[str, Any]], check_id: str, condition: bool, reason: str = "") -> None:
    checks.append(
        {
            "id": check_id,
            "status": "PASS" if condition else "FAIL",
            "reason": reason if reason else ("ok" if condition else "assertion failed"),
        }
    )


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--out", help="write sanitized JSON result")
    args = parser.parse_args()

    fixtures = load_json(RUNBOOK_FIXTURES)
    checks: list[dict[str, Any]] = []

    check(checks, "schema", fixtures.get("schema") == 1 and fixtures.get("synthetic_test_only") is True,
          "schema and test-only marker")
    expected_ids = [f"F{i:02d}" for i in range(1, 15)]
    check(checks, "acceptance-ids", fixtures.get("acceptance_ids") == expected_ids,
          "F01-F14 listed")

    compat = {item["id"]: item for item in fixtures.get("compatibility", [])}
    check(checks, "compat-device-default",
          compat.get("C-DEVICE-DEVICE", {}).get("expected") == "accept",
          "device-v1 remains the default")
    totp_device = compat.get("C-TOTP-DEVICE", {})
    check(checks, "compat-no-downgrade",
          totp_device.get("expected") == "reject"
          and "AUTH_UNSUPPORTED" in totp_device.get("error", "")
          and "never retry" in totp_device.get("detail", ""),
          "device-only client never retries under device-v1")
    local_totp = compat.get("C-LOCAL-TOTP-REJECTED", {})
    check(checks, "compat-local-reject",
          local_totp.get("expected") == "reject"
          and "AUTH_UNSUPPORTED" in local_totp.get("error", "")
          and "LOCAL_POLICY_UNSUPPORTED" in local_totp.get("error", ""),
          "local modes reject required TOTP")
    check(checks, "compat-downgrade-reject",
          compat.get("C-DOWNGRADE-PROTECTED", {}).get("expected") == "reject",
          "protected profile rejects old software")
    check(checks, "compat-unknown-policy-reject",
          compat.get("C-OLD-SOFTWARE-UNKNOWN-POLICY", {}).get("expected") == "reject",
          "old software rejects unknown mandatory policy data")

    recovery = {item["id"]: item for item in fixtures.get("recovery", [])}
    rollback = recovery.get("R-BACKUP-ROLLBACK", {})
    check(checks, "recovery-backup-rollback",
          "fail closed" in rollback.get("expected", "")
          and "re-enroll" in rollback.get("action", ""),
          "backup rollback disables protected services until re-enrollment")
    lost_auth = recovery.get("R-LOST-AUTHENTICATOR", {})
    check(checks, "recovery-local-authority",
          "no remote recovery" in lost_auth.get("expected", "")
          and "locally" in lost_auth.get("action", ""),
          "recovery only through local administrative authorization")
    locked = recovery.get("R-LOCKED-VAULT-OR-MISSING-SECRET", {})
    check(checks, "recovery-fail-closed",
          "no advertisement" in locked.get("expected", ""),
          "locked/missing state prevents advertisement")
    rotation = recovery.get("R-ROTATION-FAILURE", {})
    check(checks, "recovery-rotation-preserves-old",
          "old working secret remains" in rotation.get("expected", ""),
          "rotation failure preserves working credential")

    downgrade = {item["id"]: item for item in fixtures.get("downgrade", [])}
    check(checks, "downgrade-no-policy-removal",
          "must not delete policy files" in downgrade.get("D-REMOVE-POLICY-FORBIDDEN", {}).get("expected", ""),
          "policy files must not be removed to regain access")

    android = fixtures.get("android_lifecycle", {})
    events = {item["id"]: item for item in android.get("events", [])}
    check(checks, "android-pending",
          android.get("status") == "pending" and "No Android app" in android.get("detail", ""),
          "Android lifecycle explicitly pending")
    for event_id, keyword in (
        ("A-BACKGROUND", "no persisted input"),
        ("A-ROTATION", "no duplicate submission"),
        ("A-PROMPT-DISMISSAL", "explicit recovery"),
        ("A-PROCESS-TERMINATION", "no persisted code"),
        ("A-SINGLE-USE-CALLBACK", "single-use"),
    ):
        check(checks, f"android/{event_id}",
              keyword in events.get(event_id, {}).get("expected", ""),
              f"expected {keyword}")

    failures = [item for item in checks if item["status"] != "PASS"]
    result = {
        "schema": 1,
        "synthetic_test_only": True,
        "script": "runbook_fixture_selftest.py",
        "layers": ["fixture", "runbook-expectations"],
        "runtime_cli_executed": False,
        "android_executed": False,
        "checks_total": len(checks),
        "checks_passed": len(checks) - len(failures),
        "checks_failed": len(failures),
        "status": "PASS" if not failures else "FAIL",
        "failures": failures,
        "checks": checks,
        "note": "Fixture expectation validation only; runtime recovery, previous-release downgrade and Android lifecycle execution remain pending.",
    }
    write_json(Path(args.out) if args.out else None, result)
    return 0 if not failures else 1


if __name__ == "__main__":
    raise SystemExit(main())
