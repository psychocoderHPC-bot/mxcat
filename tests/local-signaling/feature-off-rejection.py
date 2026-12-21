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
import shutil
import signal
import subprocess
import sys
import tempfile
import time
from pathlib import Path
from typing import Any

from harness_common import state_leaks

HERE = Path(__file__).resolve().parent
GENERATOR = HERE / "generate-fixture.sh"
PROFILE = "lab-off"
HELP_TIMEOUT = 10.0
FIXTURE_TIMEOUT = 45.0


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


def first_line(text: str) -> str:
    return next((line.strip() for line in text.splitlines() if line.strip()), "")


def process_group_alive(pgid: int) -> bool:
    try:
        os.killpg(pgid, 0)
    except ProcessLookupError:
        return False
    except PermissionError:
        return True
    return True


def signal_process_group(pgid: int, sig: int) -> bool:
    try:
        os.killpg(pgid, sig)
        return True
    except (ProcessLookupError, PermissionError):
        return False


def wait_process_group_gone(pgid: int, timeout: float = 1.5) -> bool:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if not process_group_alive(pgid):
            return True
        time.sleep(0.05)
    return not process_group_alive(pgid)


def cleanup_process_group(pgid: int, grace: float = 1.5) -> None:
    if not signal_process_group(pgid, signal.SIGTERM):
        return
    if wait_process_group_gone(pgid, grace):
        return
    signal_process_group(pgid, signal.SIGKILL)
    wait_process_group_gone(pgid, 1.0)


def pid_running(pid: int) -> bool:
    try:
        stat = Path(f"/proc/{pid}/stat").read_text(encoding="utf-8")
    except OSError:
        return False
    rest = stat.rsplit(")", 1)[-1].split()
    return len(rest) > 1 and rest[0] != "Z"


def wait_pids_gone(pids: set[int], timeout: float = 1.5) -> bool:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if all(not pid_running(pid) for pid in pids):
            return True
        time.sleep(0.05)
    return all(not pid_running(pid) for pid in pids)


def terminate_pids(pids: set[int], grace: float = 1.5) -> None:
    pids = {pid for pid in pids if pid > 1 and pid != os.getpid()}
    if not pids:
        return
    for pid in pids:
        try:
            os.kill(pid, signal.SIGTERM)
        except (ProcessLookupError, PermissionError):
            pass
    if wait_pids_gone(pids, grace):
        return
    for pid in pids:
        try:
            os.kill(pid, signal.SIGKILL)
        except (ProcessLookupError, PermissionError):
            pass
    wait_pids_gone(pids, 1.0)


def profile_daemon_pids(root: Path, profile: str) -> set[int]:
    required_env = {
        f"HOME={root / 'home'}".encode(),
        f"XDG_RUNTIME_DIR={root / 'run'}".encode(),
        f"XDG_STATE_HOME={root / 'state'}".encode(),
        f"XDG_CONFIG_HOME={root / 'config'}".encode(),
    }
    pids: set[int] = set()
    proc = Path("/proc")
    try:
        entries = list(proc.iterdir())
    except OSError:
        return pids
    for entry in entries:
        if not entry.name.isdigit():
            continue
        pid = int(entry.name)
        if pid <= 1 or pid == os.getpid():
            continue
        try:
            environ = set((entry / "environ").read_bytes().split(b"\0"))
            if not required_env.issubset(environ):
                continue
            args = [
                part.decode("utf-8", errors="ignore")
                for part in (entry / "cmdline").read_bytes().split(b"\0")
                if part
            ]
        except OSError:
            continue
        if "daemon" not in args:
            continue
        try:
            index = args.index("--profile")
        except ValueError:
            pass
        else:
            if index + 1 < len(args) and args[index + 1] != profile:
                continue
        pids.add(pid)
    return pids


def cleanup_new_daemons(root: Path, profile: str, before: set[int]) -> None:
    terminate_pids(profile_daemon_pids(root, profile) - before)


def run_with_process_group(proc: subprocess.Popen[str], timeout: float) -> tuple[int, str, str, bool]:
    pgid = proc.pid
    try:
        stdout, stderr = proc.communicate(timeout=timeout)
        return proc.returncode, stdout, stderr, False
    except subprocess.TimeoutExpired:
        signal_process_group(pgid, signal.SIGTERM)
        try:
            stdout, stderr = proc.communicate(timeout=1.0)
        except subprocess.TimeoutExpired:
            signal_process_group(pgid, signal.SIGKILL)
            stdout, stderr = proc.communicate()
        return -1, stdout, stderr, True


def run_process(cmd: list[str], timeout: float, env: dict[str, str] | None = None) -> dict[str, Any]:
    try:
        proc = subprocess.Popen(
            cmd,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            env=env,
            start_new_session=True,
        )
    except OSError as exc:
        return {"returncode": -1, "stdout": "", "stderr": str(exc), "timed_out": False}
    try:
        returncode, stdout, stderr, timed_out = run_with_process_group(proc, timeout)
    finally:
        cleanup_process_group(proc.pid)
        if proc.poll() is None:
            try:
                proc.wait(timeout=1.0)
            except subprocess.TimeoutExpired:
                pass
    return {
        "returncode": returncode,
        "stdout": stdout,
        "stderr": stderr,
        "timed_out": timed_out,
    }


def run_isolated_command(cmd: list[str], root: Path, profile: str, timeout: float) -> dict[str, Any]:
    env = isolated_env(root)
    existing_daemons = profile_daemon_pids(root, profile)
    try:
        proc = subprocess.Popen(
            cmd,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            env=env,
            start_new_session=True,
        )
    except OSError as exc:
        return {
            "returncode": -1,
            "stdout": "",
            "stderr": str(exc),
            "timed_out": False,
            "state_leaks": state_leaks(root),
            "daemon_pids": [],
            "process_group_alive": False,
        }
    try:
        returncode, stdout, stderr, timed_out = run_with_process_group(proc, timeout)
        leaks = state_leaks(root)
        daemon_pids = sorted(profile_daemon_pids(root, profile) - existing_daemons)
        group_alive = process_group_alive(proc.pid)
    finally:
        cleanup_process_group(proc.pid)
        cleanup_new_daemons(root, profile, existing_daemons)
        if proc.poll() is None:
            try:
                proc.wait(timeout=1.0)
            except subprocess.TimeoutExpired:
                pass
    return {
        "returncode": returncode,
        "stdout": stdout,
        "stderr": stderr,
        "timed_out": timed_out,
        "state_leaks": leaks,
        "daemon_pids": daemon_pids,
        "process_group_alive": group_alive,
    }


def _rejection_failures(
    stdout: str,
    stderr: str,
    returncode: int,
    timed_out: bool,
    expected_code: str,
    expected_exit: int,
    leaks: list[str],
    expected_message_token: str,
    daemon_pids: list[int] | None = None,
    leftover_process_group: bool = False,
) -> tuple[list[str], str]:
    failures: list[str] = []
    if timed_out:
        failures.append("command timed out")
    if stdout:
        failures.append(f"expected empty stdout, got: {first_line(stdout)[:120]}")
    if returncode != expected_exit:
        failures.append(f"expected exit status {expected_exit}, got {returncode}")
    diagnostic = first_line(stderr)
    stderr_text = stderr.strip()
    if not stderr_text:
        failures.append("empty JSON error diagnostic on stderr")
    else:
        try:
            event = json.loads(stderr_text)
        except json.JSONDecodeError:
            failures.append(f"stderr diagnostic is not a JSON error event: {diagnostic[:120]}")
        else:
            if not isinstance(event, dict):
                failures.append("JSON error diagnostic is not an object")
            else:
                if event.get("schema") != 1:
                    failures.append(f"expected schema 1 error event, got schema={event.get('schema')!r}")
                if event.get("event") != "error":
                    failures.append(f"expected error event, got event={event.get('event')!r}")
                if event.get("code") != expected_code:
                    failures.append(f"expected error code {expected_code}, got {event.get('code')!r}")
                if event.get("exit_status") != expected_exit:
                    failures.append(
                        f"JSON exit_status {event.get('exit_status')!r} does not match expected {expected_exit}"
                    )
                message = event.get("message")
                if not isinstance(message, str) or not message.strip():
                    failures.append("JSON error event missing message")
                elif expected_message_token.lower() not in message.lower():
                    failures.append(
                        f"JSON error message does not mention {expected_message_token!r}: {message[:120]}"
                    )
    if leaks:
        failures.append(f"left local state: {leaks}")
    if daemon_pids:
        failures.append(f"left daemon process(es) running: {daemon_pids}")
    if leftover_process_group:
        failures.append("left background process(es) in command process group")
    return failures, diagnostic


def run_command(
    binary: Path,
    fixture: Path,
    root: Path,
    args: list[str],
    expected_code: str,
    expected_exit: int,
    expected_message_token: str,
    timeout: float = 10.0,
) -> dict[str, Any]:
    cmd = [str(binary), "--profile", PROFILE, "--json", *args]
    run = run_isolated_command(cmd, root, PROFILE, timeout)
    leaks = run["state_leaks"]
    failures, diagnostic = _rejection_failures(
        run["stdout"],
        run["stderr"],
        run["returncode"],
        run["timed_out"],
        expected_code,
        expected_exit,
        leaks,
        expected_message_token,
        daemon_pids=run["daemon_pids"],
        leftover_process_group=run["process_group_alive"],
    )
    return {
        "command": " ".join([binary.name, "--profile", PROFILE, "--json", *args]),
        "exit_status": run["returncode"],
        "expected_exit_status": expected_exit,
        "expected_code": expected_code,
        "diagnostic": diagnostic[:200],
        "state_leaks": leaks,
        "daemon_pids": run["daemon_pids"],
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
        print("dry-run: feature-off direct/mDNS commands must emit --json LOCAL_SIGNALING_UNSUPPORTED exit 10; memory must emit INVALID_ARGUMENT exit 2; stdout empty and no sockets or credentials")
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
            generated = run_process(
                [str(GENERATOR), "--out", str(cleanup_lab)],
                timeout=FIXTURE_TIMEOUT,
            )
            if generated["timed_out"]:
                print("error: fixture generation timed out", file=sys.stderr)
                return 1
            if generated["returncode"] != 0:
                print(f"error: fixture generation failed: {generated['stderr'].strip()}", file=sys.stderr)
                return 1
            fixture = cleanup_lab

        listener = fixture / "listener"
        connector = fixture / "connector"
        cases = [
            ("listen-direct", ["listen", "foo", "-p", "18080", "--signaling", "direct",
                               "--signal-bind", "127.0.0.1:19000", "--identity-dir", str(listener)],
             "LOCAL_SIGNALING_UNSUPPORTED", 10, "local-signaling"),
            ("connect-direct", ["connect", "foo", "--bind", "127.0.0.1:28080", "--signaling", "direct",
                                "--peer", "127.0.0.1:19000", "--identity-dir", str(connector)],
             "LOCAL_SIGNALING_UNSUPPORTED", 10, "local-signaling"),
            ("discover-direct", ["discover", "foo", "--signaling", "direct",
                                 "--peer", "127.0.0.1:19000", "--identity-dir", str(connector),
                                 "--startup-timeout", "1s"],
             "LOCAL_SIGNALING_UNSUPPORTED", 10, "local-signaling"),
            ("listen-mdns", ["listen", "foo", "-p", "18080", "--signaling", "mdns",
                             "--signal-interface", "lo", "--signal-port", "0",
                             "--identity-dir", str(listener)],
             "LOCAL_SIGNALING_UNSUPPORTED", 10, "local-signaling"),
            ("connect-mdns", ["connect", "foo", "--bind", "127.0.0.1:28080", "--signaling", "mdns",
                              "--signal-interface", "lo", "--startup-timeout", "1s",
                              "--identity-dir", str(connector)],
             "LOCAL_SIGNALING_UNSUPPORTED", 10, "local-signaling"),
            ("discover-mdns", ["discover", "foo", "--signaling", "mdns",
                               "--signal-interface", "lo", "--startup-timeout", "1s",
                               "--identity-dir", str(connector)],
             "LOCAL_SIGNALING_UNSUPPORTED", 10, "local-signaling"),
            ("memory-mode", ["listen", "foo", "-p", "18080", "--signaling", "memory",
                             "--identity-dir", str(listener)],
             "INVALID_ARGUMENT", 2, "memory"),
        ]
        results: list[dict[str, Any]] = []
        base_root = Path(tempfile.mkdtemp(prefix="mxcat-local-off-profiles-"))
        try:
            for index, (name, command_args, expected_code, expected_exit, message_token) in enumerate(cases):
                root = base_root / f"case-{index}-{name}"
                result = run_command(
                    binary,
                    fixture,
                    root,
                    command_args,
                    expected_code,
                    expected_exit,
                    message_token,
                )
                result["case"] = name
                results.append(result)
            # Default Matrix help must stay offline and must not create local state.
            help_root = base_root / "help"
            help_failures: list[str] = []
            for label, help_args in (("help", ["--help"]), ("listen-help", ["listen", "--help"]),
                                     ("connect-help", ["connect", "--help"])):
                run = run_isolated_command(
                    [str(binary), *help_args],
                    help_root,
                    "default",
                    HELP_TIMEOUT,
                )
                if run["timed_out"]:
                    help_failures.append(f"{label} timed out after {HELP_TIMEOUT:g}s")
                elif (
                    run["returncode"] != 0
                    or "listen" not in run["stdout"]
                    or "connect" not in run["stdout"]
                ):
                    help_failures.append(f"{label} did not report the default Matrix command model")
                if run["state_leaks"]:
                    help_failures.append(f"{label} left state: {run['state_leaks']}")
                if run["daemon_pids"]:
                    help_failures.append(f"{label} left daemon process(es) running: {run['daemon_pids']}")
                if run["process_group_alive"]:
                    help_failures.append(f"{label} left background process(es) in command process group")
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
