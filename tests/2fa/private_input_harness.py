#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 mxcat contributors
# SPDX-License-Identifier: MPL-2.0
"""Private-input/stdin contract harness for synthetic 2FA fixture data.

Validates exact six-digit input cases (LF, CRLF, EOF, malformed, overlong,
leading zeros) against the documented parser model. When a binary is supplied,
the harness checks the help surface and probes the compiled `totp-v1` feature
gate with a non-secret, non-mutating command that fails during configuration
resolution on feature-on builds; authenticated challenge/stdin execution is
covered by the feature-gated CLI cargo tests. Output never contains input codes.
"""

from __future__ import annotations

import argparse
import json
import os
import subprocess
import tempfile
from pathlib import Path
from typing import Any

from common import VECTORS, load_json, parse_stdin_contract, write_json

MISSING_BINARY_PROBE: dict[str, Any] = {
    "status": "SKIP",
    "reason": "supplied binary is missing or not executable",
    "totp_v1_feature_active": False,
    "twofa_help_surface_present": False,
    "twofa_command_present": False,
    "twofa_stdin_flag_present": False,
    "twofa_listen_flag_present": False,
    "twofa_behavior_probe": {
        "command": "--json --config <missing> 2fa list",
        "exit_status": None,
        "error_codes": [],
        "auth_unsupported": None,
        "feature_active": False,
    },
}

NO_BINARY_PROBE: dict[str, Any] = {
    "status": "SKIP",
    "reason": "no mxcat binary supplied",
    "totp_v1_feature_active": False,
    "twofa_help_surface_present": False,
    "twofa_command_present": False,
    "twofa_stdin_flag_present": False,
    "twofa_listen_flag_present": False,
    "twofa_behavior_probe": {
        "command": "--json --config <missing> 2fa list",
        "exit_status": None,
        "error_codes": [],
        "auth_unsupported": None,
        "feature_active": False,
    },
}


def json_error_codes(output: str) -> list[str]:
    codes: list[str] = []
    for line in output.splitlines():
        line = line.strip()
        if not line.startswith("{"):
            continue
        try:
            event = json.loads(line)
        except json.JSONDecodeError:
            continue
        if isinstance(event, dict) and isinstance(event.get("code"), str):
            codes.append(event["code"])
    return codes


def probe_binary(binary: Path) -> dict[str, Any]:
    if not binary.is_file() or not os.access(binary, os.X_OK):
        return dict(MISSING_BINARY_PROBE)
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
        twofa_help_present = (
            twofa_code == 0
            and "init" in twofa_out
            and "rotate" in twofa_out
            and "bind" in twofa_out
        )
        stdin_help_present = connect_code == 0 and "--2fa-stdin" in connect_out
        listen_help_present = listen_code == 0 and "--2fa" in listen_out
        help_surface_present = (
            twofa_help_present and stdin_help_present and listen_help_present
        )

        # Probe the compiled feature gate without credentials, daemon access,
        # or state changes: an explicit missing config fails before the daemon
        # on feature-on builds, while feature-off builds reject the TOTP action
        # during normalization with AUTH_UNSUPPORTED.
        missing_config = root / "missing-config.toml"
        probe_code, probe_out = run(
            ["--json", "--config", str(missing_config), "2fa", "list"]
        )
        probe_codes = json_error_codes(probe_out)
        probe_auth_unsupported = (
            "AUTH_UNSUPPORTED" in probe_codes
            or '"code":"AUTH_UNSUPPORTED"' in probe_out
        )
        feature_active = (
            probe_code != 0
            and bool(probe_codes)
            and not probe_auth_unsupported
        )
        twofa_command_present = twofa_help_present and feature_active
        twofa_stdin_flag_present = stdin_help_present and feature_active
        twofa_listen_flag_present = listen_help_present and feature_active
        present = twofa_command_present and twofa_stdin_flag_present and twofa_listen_flag_present
        if present:
            reason = "2FA CLI surface present and totp-v1 feature active; authenticated challenge/stdin execution is covered by CLI tests"
        elif not feature_active:
            reason = "2FA CLI surface is not active in this binary; the feature probe was rejected as unsupported"
        else:
            reason = "CLI 2fa command and --2fa/--2fa-stdin flags are not present in this binary"
        return {
            "status": "PASS" if present else "SKIP",
            "reason": reason,
            "top_help_ok": top_code == 0 and bool(top_out.strip()),
            "totp_v1_feature_active": feature_active,
            "twofa_help_surface_present": help_surface_present,
            "twofa_command_present": twofa_command_present,
            "twofa_stdin_flag_present": twofa_stdin_flag_present,
            "twofa_listen_flag_present": twofa_listen_flag_present,
            "twofa_behavior_probe": {
                "command": "--json --config <missing> 2fa list",
                "exit_status": probe_code,
                "error_codes": sorted(set(probe_codes)),
                "auth_unsupported": probe_auth_unsupported,
                "feature_active": feature_active,
            },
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

    binary_probe: dict[str, Any] = dict(NO_BINARY_PROBE)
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
            "this harness validates the input contract model and probes the CLI surface; real CLI stdin/no-read/no-leak execution is reported by the CLI cargo tests"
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
