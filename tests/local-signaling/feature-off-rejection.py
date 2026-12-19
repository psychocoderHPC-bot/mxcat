#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 mxcat contributors
# SPDX-License-Identifier: MPL-2.0
"""Feature-off rejection harness for local signaling CLI commands.

Runs the default (feature-off) mxcat binary with local-signaling commands in
fresh private profiles. Each command must fail closed with an input/policy
rejection before creating a daemon socket, credentials, or Matrix state.
"""

from __future__ import annotations

import argparse
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path
from typing import Any

HERE = Path(__file__).resolve().parent


def isolated_env(root: Path) -> dict[str, str]:
    root.mkdir(mode=0o700, parents=True, exist_ok=True)
    os.chmod(root, 0o700)
    for name in ("run", "state", "config", "home", "tmp"):
        path = root / name
        path.mkdir(mode=0o700, exist_ok=True)
        os.chmod(path, 0o700)
    return {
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


def state_leaks(root: Path) -> list[str]:
    leaks: list[str] = []
    for base in (root / "run", root / "state", root / "config"):
        if not base.exists():
            continue
        for path in base.rglob("*"):
            if path.name in {
                "daemon.sock",
                "daemon.lock",
                "credentials.enc",
                "approvals.json",
                "policies.json",
                "credentials.revoked",
            }:
                leaks.append(str(path.relative_to(root)))
    return leaks


REJECTION_TEXT = re.compile(
    r"(unrecognized|unexpected argument|unknown|unsupported|not supported|disabled|"
    r"signaling|local[- ]signaling|invalid|LOCAL_POLICY_UNSUPPORTED|feature)",
    re.IGNORECASE,
)


def run_command(binary: Path, fixture: Path, root: Path, args: list[str], timeout: float = 10.0) -> dict[str, Any]:
    env = isolated_env(root)
    cmd = [str(binary), "--profile", "lab-off", *args]
    try:
        completed = subprocess.run(
            cmd,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            timeout=timeout,
            env=env,
            check=False,
        )
        timed_out = False
        returncode = completed.returncode
        stdout = completed.stdout
        stderr = completed.stderr
    except subprocess.TimeoutExpired as exc:
        timed_out = True
        returncode = -1
        stdout = (exc.stdout or "") if isinstance(exc.stdout, str) else ""
        stderr = (exc.stderr or "") if isinstance(exc.stderr, str) else ""
    leaks = state_leaks(root)
    combined = f"{stdout}\n{stderr}".strip()
    first_line = next((line.strip() for line in combined.splitlines() if line.strip()), "")
    failures: list[str] = []
    if timed_out:
        failures.append("command timed out")
    if returncode not in (2, 10):
        failures.append(f"expected exit status 2 or 10, got {returncode}")
    if not combined:
        failures.append("empty rejection diagnostic")
    elif not REJECTION_TEXT.search(combined):
        failures.append("diagnostic does not identify the rejected local signaling command")
    if re.search(r"LOGIN_REQUIRED|TRUST_REQUIRED|STORE_LOCKED", combined):
        failures.append("feature-off command reached login/trust/store handling")
    if leaks:
        failures.append(f"left local state: {leaks}")
    return {
        "command": " ".join([binary.name, "--profile", "lab-off", *args]),
        "exit_status": returncode,
        "diagnostic": first_line[:200],
        "state_leaks": leaks,
        "status": "FAIL" if failures else "PASS",
        "failures": failures,
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--bin", dest="binary", type=Path, default=Path("mxcat"), help="feature-off mxcat binary")
    parser.add_argument("--fixture", type=Path, help="existing fixture directory; generated when omitted")
    parser.add_argument("--out", type=Path, help="write sanitized JSON result")
    parser.add_argument("--dry-run", action="store_true", help="print planned commands only")
    args = parser.parse_args()

    if args.dry_run:
        print("dry-run: feature-off listen/connect/discover direct and mDNS commands must exit 2 or 10 without sockets or credentials")
        return 0
    binary = args.binary.resolve()
    if not binary.is_file() or not os.access(binary, os.X_OK):
        print(f"error: binary is not executable: {binary}", file=sys.stderr)
        return 2

    temporary_root: Path | None = None
    cleanup_lab: Path | None = None
    try:
        if args.fixture:
            fixture = args.fixture.resolve()
            if not fixture.is_dir():
                print(f"error: fixture directory not found: {fixture}", file=sys.stderr)
                return 2
        else:
            temporary_root = Path(tempfile.mkdtemp(prefix="mxcat-local-off-"))
            cleanup_lab = temporary_root / "lab"
            generated = subprocess.run(
                [str(HERE / "generate-fixture.sh"), "--out", str(cleanup_lab)],
                text=True,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                timeout=45.0,
                check=False,
            )
            if generated.returncode != 0:
                print(f"error: fixture generation failed: {generated.stderr.strip()}", file=sys.stderr)
                return 1
            fixture = cleanup_lab

        listener = fixture / "listener"
        connector = fixture / "connector"
        cases = [
            ("listen-direct", ["listen", "foo", "-p", "18080", "--signaling", "direct",
                               "--signal-bind", "127.0.0.1:19000", "--identity-dir", str(listener)]),
            ("connect-direct", ["connect", "foo", "--bind", "127.0.0.1:28080", "--signaling", "direct",
                                "--peer", "127.0.0.1:19000", "--identity-dir", str(connector)]),
            ("discover-direct", ["discover", "foo", "--signaling", "direct",
                                 "--peer", "127.0.0.1:19000", "--identity-dir", str(connector),
                                 "--startup-timeout", "1s"]),
            ("listen-mdns", ["listen", "foo", "-p", "18080", "--signaling", "mdns",
                             "--signal-interface", "lo", "--signal-port", "0",
                             "--identity-dir", str(listener)]),
            ("connect-mdns", ["connect", "foo", "--bind", "127.0.0.1:28080", "--signaling", "mdns",
                              "--signal-interface", "lo", "--startup-timeout", "1s",
                              "--identity-dir", str(connector)]),
            ("discover-mdns", ["discover", "foo", "--signaling", "mdns",
                               "--signal-interface", "lo", "--startup-timeout", "1s",
                               "--identity-dir", str(connector)]),
            ("memory-mode", ["listen", "foo", "-p", "18080", "--signaling", "memory",
                             "--identity-dir", str(listener)]),
        ]
        results: list[dict[str, Any]] = []
        base_root = Path(tempfile.mkdtemp(prefix="mxcat-local-off-profiles-"))
        try:
            for index, (name, command_args) in enumerate(cases):
                root = base_root / f"case-{index}-{name}"
                result = run_command(binary, fixture, root, command_args)
                result["case"] = name
                results.append(result)
            # Default Matrix help must stay offline and must not create local state.
            help_root = base_root / "help"
            help_env = isolated_env(help_root)
            help_failures: list[str] = []
            for label, help_args in (("help", ["--help"]), ("listen-help", ["listen", "--help"]),
                                     ("connect-help", ["connect", "--help"])):
                completed = subprocess.run(
                    [str(binary), *help_args],
                    stdin=subprocess.DEVNULL,
                    stdout=subprocess.PIPE,
                    stderr=subprocess.PIPE,
                    text=True,
                    timeout=10.0,
                    env=help_env,
                    check=False,
                )
                if completed.returncode != 0 or "listen" not in completed.stdout or "connect" not in completed.stdout:
                    help_failures.append(f"{label} did not report the default Matrix command model")
                leaks = state_leaks(help_root)
                if leaks:
                    help_failures.append(f"{label} left state: {leaks}")
            results.append({
                "case": "default-matrix-help",
                "status": "FAIL" if help_failures else "PASS",
                "failures": help_failures,
            })
        finally:
            shutil.rmtree(base_root, ignore_errors=True)

        status = "PASS" if all(item["status"] == "PASS" for item in results) else "FAIL"
        report = {
            "case": "OFF1",
            "status": status,
            "feature_set": "default-features (local-signaling off)",
            "results": results,
        }
        if args.out:
            args.out.parent.mkdir(parents=True, exist_ok=True)
            args.out.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
        for item in results:
            if item["status"] == "PASS":
                print(f"PASS: OFF1/{item['case']}")
            else:
                print(f"FAIL: OFF1/{item['case']}: {'; '.join(item['failures'])}", file=sys.stderr)
        if status == "PASS":
            print("PASS: OFF1 feature-off commands rejected before socket, Matrix state, or credentials")
            return 0
        return 1
    finally:
        if cleanup_lab is not None:
            subprocess.run([str(HERE / "cleanup-fixture.sh"), str(cleanup_lab)],
                           stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, check=False)
        if temporary_root is not None:
            shutil.rmtree(temporary_root, ignore_errors=True)


if __name__ == "__main__":
    raise SystemExit(main())
