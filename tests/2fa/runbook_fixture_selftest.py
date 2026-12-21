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


EXPECTED_COMPAT_IDS = {
    "C-DEVICE-DEVICE",
    "C-TOTP-DEVICE",
    "C-DEVICE-TOTP",
    "C-TOTP-TOTP",
    "C-LOCAL-TOTP-REJECTED",
    "C-OLD-SOFTWARE-UNKNOWN-POLICY",
    "C-NEW-SOFTWARE-OLD-DEVICE-ONLY",
    "C-DOWNGRADE-PROTECTED",
}
EXPECTED_RECOVERY_IDS = {
    "R-BACKUP-ROLLBACK",
    "R-LOST-AUTHENTICATOR",
    "R-LOST-PASSPHRASE",
    "R-ROTATION-FAILURE",
    "R-LOCKED-VAULT-OR-MISSING-SECRET",
    "R-BACKWARD-CLOCK-OR-RESTORE",
}
EXPECTED_DOWNGRADE_IDS = {
    "D-UPGRADE-PRECONDITION",
    "D-REMOVE-POLICY-FORBIDDEN",
    "D-RESET-OR-OLD-BINARY-STATE",
}
EXPECTED_ANDROID_EVENT_IDS = {
    "A-FOREGROUND-PROMPT",
    "A-BACKGROUND",
    "A-ROTATION",
    "A-PROMPT-DISMISSAL",
    "A-PROCESS-TERMINATION",
    "A-SINGLE-USE-CALLBACK",
}


def exact_id_set(items: Any, expected: set[str]) -> bool:
    if not isinstance(items, list):
        return False
    if not all(isinstance(item, dict) for item in items):
        return False
    ids = [item.get("id") for item in items]
    return (
        all(isinstance(item_id, str) for item_id in ids)
        and len(ids) == len(set(ids)) == len(expected)
        and set(ids) == expected
    )


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--out", help="write sanitized JSON result")
    args = parser.parse_args()

    fixtures = load_json(RUNBOOK_FIXTURES)
    checks: list[dict[str, Any]] = []

    check(checks, "schema", fixtures.get("schema") == 1 and fixtures.get("synthetic_test_only") is True,
          "schema and test-only marker")
    check(checks, "exact-id-set-rejects-duplicates",
          not exact_id_set(
              [{"id": "A"}, {"id": "A"}, {"id": "B"}], {"A", "B"}
          )
          and exact_id_set([{"id": "A"}, {"id": "B"}], {"A", "B"}),
          "exact_id_set rejects duplicate IDs even when all expected IDs are present")
    expected_ids = [f"F{i:02d}" for i in range(1, 15)]
    check(checks, "acceptance-ids", fixtures.get("acceptance_ids") == expected_ids,
          "F01-F14 listed")

    compat_items = fixtures.get("compatibility", [])
    check(checks, "compat-ids", exact_id_set(compat_items, EXPECTED_COMPAT_IDS),
          "exact compatibility fixture ID set")
    compat = {item["id"]: item for item in compat_items}
    check(checks, "compat-device-default",
          compat.get("C-DEVICE-DEVICE", {}).get("expected") == "accept",
          "device-v1 remains the default")
    totp_device = compat.get("C-TOTP-DEVICE", {})
    check(checks, "compat-no-downgrade",
          totp_device.get("expected") == "reject"
          and "AUTH_UNSUPPORTED" in totp_device.get("error", "")
          and "never retry" in totp_device.get("detail", ""),
          "device-only client never retries under device-v1")
    device_totp = compat.get("C-DEVICE-TOTP", {})
    check(checks, "compat-device-totp",
          device_totp.get("expected") == "accept"
          and "authoritative" in device_totp.get("detail", ""),
          "device-only listener policy remains authoritative")
    totp_totp = compat.get("C-TOTP-TOTP", {})
    check(checks, "compat-totp-challenge",
          totp_totp.get("expected") == "challenge"
          and "AUTH_CHALLENGE" in totp_totp.get("detail", "")
          and "AUTH_RESPONSE" in totp_totp.get("detail", ""),
          "TOTP-capable endpoints negotiate challenge/response")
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
    new_device_only = compat.get("C-NEW-SOFTWARE-OLD-DEVICE-ONLY", {})
    check(checks, "compat-new-software-device-only",
          new_device_only.get("expected") == "accept"
          and "unprotected" in new_device_only.get("detail", ""),
          "new software retains device-only compatibility")

    recovery_items = fixtures.get("recovery", [])
    check(checks, "recovery-ids", exact_id_set(recovery_items, EXPECTED_RECOVERY_IDS),
          "exact recovery fixture ID set")
    recovery = {item["id"]: item for item in recovery_items}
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
    lost_passphrase = recovery.get("R-LOST-PASSPHRASE", {})
    check(checks, "recovery-lost-passphrase",
          "no plaintext fallback" in lost_passphrase.get("expected", "")
          and "discard" in lost_passphrase.get("action", ""),
          "lost passphrase has no plaintext fallback")
    locked = recovery.get("R-LOCKED-VAULT-OR-MISSING-SECRET", {})
    check(checks, "recovery-fail-closed",
          "no advertisement" in locked.get("expected", ""),
          "locked/missing state prevents advertisement")
    rotation = recovery.get("R-ROTATION-FAILURE", {})
    check(checks, "recovery-rotation-preserves-old",
          "old working secret remains" in rotation.get("expected", ""),
          "rotation failure preserves working credential")
    backward = recovery.get("R-BACKWARD-CLOCK-OR-RESTORE", {})
    check(checks, "recovery-backward-clock",
          "remain consumed" in backward.get("expected", "")
          and "never automatically widen" in backward.get("action", ""),
          "backward clock or restore fails closed without widening skew")

    downgrade_items = fixtures.get("downgrade", [])
    check(checks, "downgrade-ids", exact_id_set(downgrade_items, EXPECTED_DOWNGRADE_IDS),
          "exact downgrade fixture ID set")
    downgrade = {item["id"]: item for item in downgrade_items}
    check(checks, "downgrade-precondition",
          "upgrade listener and connector before enabling" in downgrade.get(
              "D-UPGRADE-PRECONDITION", {}
          ).get("expected", ""),
          "upgrade precondition covers listener and connector")
    check(checks, "downgrade-no-policy-removal",
          "must not delete policy files" in downgrade.get("D-REMOVE-POLICY-FORBIDDEN", {}).get("expected", ""),
          "policy files must not be removed to regain access")
    check(checks, "downgrade-reset-state",
          "explicit local administrative checks" in downgrade.get(
              "D-RESET-OR-OLD-BINARY-STATE", {}
          ).get("expected", ""),
          "installation reset or old-binary state requires explicit checks")

    android = fixtures.get("android_lifecycle", {})
    event_items = android.get("events", [])
    check(checks, "android-event-ids", exact_id_set(event_items, EXPECTED_ANDROID_EVENT_IDS),
          "exact Android lifecycle event ID set")
    events = {item["id"]: item for item in event_items}
    check(checks, "android-pending",
          android.get("status") == "pending" and "No Android app" in android.get("detail", ""),
          "Android lifecycle explicitly pending")
    for event_id, keyword in (
        ("A-FOREGROUND-PROMPT", "prompt only attached to job owner"),
        ("A-BACKGROUND", "no persisted input"),
        ("A-ROTATION", "no duplicate submission"),
        ("A-PROMPT-DISMISSAL", "explicit recovery"),
        ("A-PROCESS-TERMINATION", "no persisted code"),
        ("A-SINGLE-USE-CALLBACK", "single-use"),
    ):
        check(checks, f"android/{event_id}",
              keyword in events.get(event_id, {}).get("expected", ""),
              f"expected {keyword}")
    check(checks, "android-foreground-transient",
          "transient" in events.get("A-FOREGROUND-PROMPT", {}).get("expected", ""),
          "foreground prompt code is transient and excluded from snapshots")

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
