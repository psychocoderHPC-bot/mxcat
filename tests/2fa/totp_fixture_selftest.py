#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 mxcat contributors
# SPDX-License-Identifier: MPL-2.0
"""Validate synthetic TOTP fixture vectors and input cases.

This is a fixture/oracle self-check, not a replacement for the Rust crate
tests or runtime/CLI execution. Output is sanitized and never echoes seeds,
codes, passphrases or URIs.
"""

from __future__ import annotations

import argparse
from pathlib import Path
from typing import Any

from common import HERE, VECTORS, load_json, otpauth_uri, parse_stdin_contract, seed_base32, totp_code, write_json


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

    vectors = load_json(VECTORS)
    checks: list[dict[str, Any]] = []

    check(checks, "schema", vectors.get("schema") == 1, "fixture schema")
    check(checks, "synthetic_test_only", vectors.get("synthetic_test_only") is True, "explicit test-only marker")
    profile = vectors["profile"]
    check(checks, "profile", profile.get("algorithm") == "SHA1" and profile.get("digits") == 6
          and profile.get("period_secs") == 30 and profile.get("skew_steps") == 1, "fixed RFC 6238 profile")
    seed_ascii = profile["seed_ascii"]
    check(checks, "seed_length", len(seed_ascii.encode("ascii")) == 20, "20-byte synthetic seed")

    b32 = seed_base32(vectors)
    check(checks, "base32_format", len(b32) == 32 and b32 == b32.upper() and "=" not in b32,
          "unpadded uppercase Base32")
    uri = otpauth_uri(vectors)
    check(checks, "uri_template",
          uri.startswith("otpauth://totp/mxcat:WORK-opencode?")
          and f"secret={b32}" in uri
          and "issuer=mxcat" in uri
          and "algorithm=SHA1" in uri
          and "digits=6" in uri
          and "period=30" in uri,
          "URI template fills expected parameters")
    raw_fixture = VECTORS.read_text(encoding="utf-8")
    check(checks, "no_committed_literal_uri", f"secret={b32}" not in raw_fixture,
          "fixture stores template, not a literal secret URI")

    for vector in vectors["rfc6238_vectors"] + vectors["time_boundaries"]:
        vid = vector["id"]
        expected_code = vector["code"]
        actual = totp_code(seed_ascii, int(vector["time_unix_secs"]))
        check(checks, f"totp/{vid}", actual == expected_code and len(actual) == 6 and actual.isascii(),
              "oracle matches fixture and six-digit formatting")
        check(checks, f"step/{vid}", int(vector["time_unix_secs"]) // 30 == int(vector["step"]),
              "step calculation")

    leading_zero_codes = [v for v in vectors["rfc6238_vectors"] if v["code"].startswith("0")]
    check(checks, "leading_zero_vectors_present", len(leading_zero_codes) >= 2,
          "fixture includes preserved leading-zero vectors")

    rejected_skew_deltas: list[int] = []
    for case in vectors["skew_cases"]:
        cid = case["id"]
        now_step = int(case["now_unix_secs"]) // 30
        code_step = int(case["code_time_unix_secs"]) // 30
        accepted = abs(code_step - now_step) <= 1
        expected_accept = case["expected"] == "accept"
        check(checks, f"skew/{cid}", accepted == expected_accept, "skew window membership")
        if expected_accept:
            check(checks, f"skew-step/{cid}", int(case["matched_step"]) == code_step,
                  "matched step")
            check(checks, f"skew-code/{cid}",
                  totp_code(seed_ascii, int(case["code_time_unix_secs"])) == case["code"],
                  "skew fixture code matches oracle")
        else:
            delta = abs(code_step - now_step)
            rejected_skew_deltas.append(delta)
            check(checks, f"skew-boundary/{cid}", delta == 2,
                  "rejected skew fixture exercises the two-step boundary")
    check(checks, "skew-past-and-future-two-step-rejected",
          sorted(rejected_skew_deltas) == [2, 2],
          "fixture rejects both past and future two-step boundary cases")

    for index, bad_time in enumerate(vectors["invalid_wall_times"]):
        check(checks, f"invalid-wall-time/{index}",
              int(bad_time) == 0 or int(bad_time) > 253_402_300_799,
              "invalid wall time outside accepted range")
    check(checks, "valid-max-wall-time", 253_402_300_799 > 0, "maximum wall time constant")

    for index, code in enumerate(vectors["valid_code_strings"]):
        ok = len(code) == 6 and all("0" <= ch <= "9" for ch in code)
        check(checks, f"valid-code/{index}", ok, "strict six ASCII digits")

    for index, case in enumerate(vectors["malformed_codes"]):
        value = case["input"]
        ok = not (len(value) == 6 and all("0" <= ch <= "9" for ch in value))
        check(checks, f"malformed-code/{index}", ok, case["reason"])

    for case in vectors["stdin_cases"]:
        raw = bytes.fromhex(case["input_hex"])
        accepted, reason = parse_stdin_contract(raw)
        expected = case["expected"] == "accept"
        check(checks, f"stdin/{case['id']}", accepted == expected, f"{case['note']}: {reason}")

    for index, passphrase in enumerate(vectors["synthetic_passphrases"]):
        check(checks, f"synthetic-passphrase/{index}",
              passphrase.startswith("test-only-passphrase-") and len(passphrase) >= 16,
              "clearly synthetic low-entropy test passphrase")

    failures = [item for item in checks if item["status"] != "PASS"]
    result = {
        "schema": 1,
        "synthetic_test_only": True,
        "script": "totp_fixture_selftest.py",
        "layers": ["fixture", "contract-input-model"],
        "runtime_cli_executed": False,
        "checks_total": len(checks),
        "checks_passed": len(checks) - len(failures),
        "checks_failed": len(failures),
        "status": "PASS" if not failures else "FAIL",
        "failures": failures,
        "checks": checks,
        "note": "Sanitized fixture validation only; Rust crate and runtime/CLI tests are separate evidence.",
    }
    write_json(Path(args.out) if args.out else None, result)
    return 0 if not failures else 1


if __name__ == "__main__":
    raise SystemExit(main())
