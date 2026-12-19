#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 mxcat contributors
# SPDX-License-Identifier: MPL-2.0
"""Private-input/stdin contract harness for synthetic 2FA fixture data.

Validates exact six-digit input cases (LF, CRLF, EOF, malformed, overlong,
leading zeros) against the documented parser model. When a binary is supplied,
the harness only probes whether the 2FA CLI surface exists; authenticated
challenge execution stays pending until runtime/CLI wiring lands. Output never
contains input codes.
"""

from __future__ import annotations

import argparse
import os
import subprocess
import tempfile
from pathlib import Path
from typing import Any

from common import VECTORS, load_json, parse_stdin_contract, write_json


def probe_binary(binary: Path) -> dict[str, Any]:
    if not binary.is_file() or not os.access(binary, os.X_OK):
        return {
            "status": "SKIP",
            "reason": "supplied binary is missing or not executable",
            "twofa_command_present": False,
            "twofa_stdin_flag_present": False,
            "twofa_listen_flag_present": False,
        }
    with tempfile.TemporaryDirectory(prefix="mxcat-2fa-probe-") as tmp:
        root = Path(tmp)
        for sub in ("home", "run", "state", "config", "tmp"):
            path = root / sub
            path.mkdir(mode=0o700, parents=True, exist_ok=True)
            os.chmod(path, 0o700)
        env = {
            "PATH": os.environ.get("PATH", "/usr/local/bin:/usr/bin:/bin"),
            "HOME": str(root / "home"),
            "XDG_RUNTIME_DIR": str(root / "run"),
            "XDG_STATE_HOME": str(root / "state"),
            "XDG_CONFIG_HOME": str(root / "config"),
            "TMPDIR": str(root / "tmp"),
            "LANG": "C",
            "LC_ALL": "C",
            "NO_COLOR": "1",
        }

        def run(args: list[str]) -> tuple[int, str]:
            try:
                result = subprocess.run(
                    [str(binary), *args],
                    stdin=subprocess.DEVNULL,
                    stdout=subprocess.PIPE,
                    stderr=subprocess.STDOUT,
                    text=True,
                    timeout=10.0,
                    env=env,
                    check=False,
                )
                return result.returncode, result.stdout
            except (OSError, subprocess.TimeoutExpired) as exc:
                return 255, str(exc)

        top_code, top_out = run(["--help"])
        twofa_code, twofa_out = run(["2fa", "--help"])
        connect_code, connect_out = run(["connect", "--help"])
        listen_code, listen_out = run(["listen", "--help"])
        twofa_command_present = (
            twofa_code == 0
            and "init" in twofa_out
            and "rotate" in twofa_out
            and "bind" in twofa_out
        )
        twofa_stdin_flag_present = connect_code == 0 and "--2fa-stdin" in connect_out
        twofa_listen_flag_present = listen_code == 0 and "--2fa" in listen_out
        present = twofa_command_present and twofa_stdin_flag_present and twofa_listen_flag_present
        return {
            "status": "PASS" if present else "SKIP",
            "reason": (
                "2FA CLI surface present; authenticated challenge/stdin execution harness pending"
                if present
                else "CLI 2fa command and --2fa/--2fa-stdin flags are not present at this revision (runtime/CLI wiring pending)"
            ),
            "top_help_ok": top_code == 0 and bool(top_out.strip()),
            "twofa_command_present": twofa_command_present,
            "twofa_stdin_flag_present": twofa_stdin_flag_present,
            "twofa_listen_flag_present": twofa_listen_flag_present,
        }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--bin", help="optional mxcat binary to probe for 2FA CLI surface")
    parser.add_argument("--require-cli", action="store_true",
                        help="fail when the supplied binary lacks the 2FA CLI surface")
    parser.add_argument("--out", help="write sanitized JSON result")
    args = parser.parse_args()

    vectors = load_json(VECTORS)
    checks: list[dict[str, Any]] = []
    for case in vectors["stdin_cases"]:
        raw = bytes.fromhex(case["input_hex"])
        accepted, reason = parse_stdin_contract(raw)
        expected = case["expected"] == "accept"
        checks.append(
            {
                "id": f"stdin/{case['id']}",
                "status": "PASS" if accepted == expected else "FAIL",
                "expected": case["expected"],
                "actual": "accept" if accepted else "reject",
                "reason": reason,
            }
        )

    binary_probe: dict[str, Any] = {
        "status": "SKIP",
        "reason": "no mxcat binary supplied",
        "twofa_command_present": False,
        "twofa_stdin_flag_present": False,
        "twofa_listen_flag_present": False,
    }
    if args.bin:
        binary_probe = probe_binary(Path(args.bin))

    fixture_failures = [item for item in checks if item["status"] != "PASS"]
    results: dict[str, Any] = {
        "schema": 1,
        "synthetic_test_only": True,
        "script": "private_input_harness.py",
        "layers": ["fixture", "stdin-contract-model"],
        "input_cases_total": len(checks),
        "input_cases_passed": len(checks) - len(fixture_failures),
        "input_cases_failed": len(fixture_failures),
        "fixture_status": "PASS" if not fixture_failures else "FAIL",
        "binary_probe": binary_probe,
        "runtime_cli_status": "SKIP",
        "runtime_cli_reason": (
            "echo restoration, no-read-before-challenge and no-code-leak CLI execution require runtime/CLI wiring and an authenticated isolated listener"
        ),
        "status": "PASS" if not fixture_failures else "FAIL",
        "checks": checks,
    }
    if args.require_cli and binary_probe.get("status") != "PASS":
        results["status"] = "FAIL"
        results["require_cli_failure"] = binary_probe.get("reason")
        write_json(Path(args.out) if args.out else None, results)
        return 1
    write_json(Path(args.out) if args.out else None, results)
    return 0 if not fixture_failures else 1


if __name__ == "__main__":
    raise SystemExit(main())
