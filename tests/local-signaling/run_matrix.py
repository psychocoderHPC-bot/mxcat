#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 mxcat contributors
# SPDX-License-Identifier: MPL-2.0
"""Structured local-signaling test-matrix runner.

Maps signaling.md A1/A2, L01-L24 and the B/C runbooks to PASS, FAIL or SKIP
with explicit reasons. It records binary revision, feature set, OS and tool
versions in sanitized JSON. Direct loopback CLI cases run when a feature-on
mxcat binary is supplied; otherwise they SKIP with an explicit missing-feature
reason (or FAIL under --require-cli). Privileged Runbook B/C entries are
preflight-only in this runner: they SKIP by default, and when explicitly
enabled they still only check prerequisites and record SKIP because operator
lab sequence dispatch is not automated here.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import platform
import re
import shutil
import signal
import socket
import subprocess
import sys
import tempfile
import threading
import time
from pathlib import Path
from typing import Any, Callable

from harness_common import MATRIX_STATE_NAMES, state_leaks

HERE = Path(__file__).resolve().parent
REPO = HERE.parent.parent
PLAN_PATH = HERE / "test-matrix.json"
GENERATOR = HERE / "generate-fixture.sh"
CLEANUP = HERE / "cleanup-fixture.sh"
FIXTURE_SELFTEST = HERE / "fixture-selftest.py"
A1_SCRIPT = HERE / "a1_tcp_preflight.py"
FEATURE_OFF_SCRIPT = HERE / "feature-off-rejection.py"
MDNS_PREFLIGHT = HERE / "mdns_preflight.py"

# a1_tcp_preflight.py exits with this distinct status when loopback aliases are
# unavailable on the host, as permitted by test-matrix.json A1 skip_rules.
A1_SKIP_EXIT = 77

SUITES: dict[str, list[str]] = {
    "base": ["FIXTURE", "A1", "OFF1", "MDNS"],
    "feature-off": ["FIXTURE", "A1", "OFF1"],
    "direct": ["FIXTURE", "A1", "A2", "L01", "L04", "L07"],
    "loopback": ["FIXTURE", "A1", "A2", "L01", "L02", "L03", "L04", "L05", "L06", "L07",
                 "L08", "L09", "L10", "L11", "L12", "L13", "L14", "L15", "L16", "L17",
                 "L18", "L19", "L20", "L21", "L22", "L23", "L24"],
    "mdns": ["FIXTURE", "MDNS"],
    "netns": ["B1", "B2", "B3", "B4", "B5", "B6", "B7"],
    "podman": ["C1", "C2", "C3", "C4", "C5", "C6"],
    "all": [],
}


def run_cmd(cmd: list[str], env: dict[str, str] | None = None, timeout: float = 20.0) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        cmd,
        stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        timeout=timeout,
        env=env,
        check=False,
    )


def git_revision() -> str:
    try:
        result = run_cmd(["git", "-C", str(REPO), "rev-parse", "HEAD"], timeout=5.0)
        if result.returncode == 0:
            return result.stdout.strip()
    except (OSError, subprocess.TimeoutExpired):
        pass
    return "unknown"


def git_tree() -> str:
    try:
        result = run_cmd(["git", "-C", str(REPO), "rev-parse", "HEAD^{tree}"], timeout=5.0)
        if result.returncode == 0:
            return result.stdout.strip()
    except (OSError, subprocess.TimeoutExpired):
        pass
    return "unknown"


def binary_sha256(path: Path | None) -> str | None:
    if path is None:
        return None
    resolved = path.resolve()
    if not resolved.is_file():
        return None
    digest = hashlib.sha256()
    try:
        with resolved.open("rb") as handle:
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


def build_binary_provenance(
    binary: Path | None,
    revision: str | None,
    tree: str | None,
    expected_sha256: str | None,
) -> tuple[dict[str, Any], list[str]]:
    workspace_revision = git_revision()
    workspace_tree = git_tree()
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
                "revision_matches_workspace": None,
                "tree_matches_workspace": None,
                "note": "No --bin was supplied; only the workspace revision/tree is recorded.",
            },
            [],
        )
    reasons: list[str] = []
    revision_text = (revision or "").strip().lower()
    tree_text = (tree or "").strip().lower()
    expected_text = (expected_sha256 or "").strip().lower()
    if not is_git_object_id(revision_text):
        reasons.append(
            "binary revision must be a 40-character lowercase hexadecimal commit id"
        )
        resolved_tree = None
    else:
        resolved_tree = resolve_git_tree(revision_text)
        if resolved_tree is None:
            reasons.append(
                "binary revision tree cannot be resolved from the current repository"
            )
    explicit_tree: str | None = None
    if not tree_text:
        reasons.append("binary tree id is required")
    elif not is_git_object_id(tree_text):
        reasons.append(
            "binary tree must be a 40-character lowercase hexadecimal tree id"
        )
    else:
        explicit_tree = tree_text
        if resolved_tree is not None and explicit_tree != resolved_tree:
            reasons.append(
                "binary tree does not match the tree of the supplied binary revision"
            )
    resolved_tree_value = explicit_tree
    if len(expected_text) != 64 or any(
        char not in "0123456789abcdef" for char in expected_text
    ):
        reasons.append("binary SHA-256 must be 64 lowercase hexadecimal characters")
        expected_valid = False
    else:
        expected_valid = True
    actual_sha = binary_sha256(binary)
    if actual_sha is None:
        reasons.append("binary path does not exist or is not a regular file")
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
        "revision_matches_workspace": revision_matches_workspace,
        "tree_matches_workspace": tree_matches_workspace,
        "note": (
            "Binary revision/tree/SHA-256 are supplied explicitly by the caller "
            "and verified against the workspace; they are never inferred from HEAD."
        ),
    }
    if reasons:
        provenance["mismatch_reasons"] = reasons
    return provenance, reasons


def tool_versions() -> dict[str, str]:
    tools: dict[str, str] = {}
    for name, cmd in (
        ("python", [sys.executable, "--version"]),
        ("openssl", ["openssl", "version"]),
        ("git", ["git", "--version"]),
        ("cargo", ["cargo", "--version"]),
    ):
        if shutil.which(cmd[0]) is None and cmd[0] != sys.executable:
            tools[name] = "absent"
            continue
        try:
            result = run_cmd(cmd, timeout=5.0)
            text = (result.stdout or result.stderr).strip().splitlines()
            tools[name] = text[0] if text else f"exit {result.returncode}"
        except (OSError, subprocess.TimeoutExpired):
            tools[name] = "unavailable"
    return tools


def make_profile_root(parent: Path, name: str) -> Path:
    root = parent / name
    root.mkdir(mode=0o700, parents=True, exist_ok=True)
    os.chmod(root, 0o700)
    for sub in ("run", "state", "config", "home", "tmp"):
        path = root / sub
        path.mkdir(mode=0o700, exist_ok=True)
        os.chmod(path, 0o700)
    return root


def cli_env(root: Path) -> dict[str, str]:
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
    """Find auto-started daemon processes for one isolated profile root."""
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


def capture_observation(observer: Callable[[], Any] | None) -> Any:
    if observer is None:
        return None
    try:
        return observer()
    except Exception as exc:  # noqa: BLE001
        return {"error": f"{type(exc).__name__}: {exc}"}


def run_profile(
    binary: Path,
    root: Path,
    profile: str,
    args: list[str],
    timeout: float = 15.0,
    observe: Callable[[], Any] | None = None,
    post_cleanup_observe: Callable[[], Any] | None = None,
) -> dict[str, Any]:
    cmd = [str(binary), "--profile", profile, *args]
    existing_daemons = profile_daemon_pids(root, profile)
    try:
        proc = subprocess.Popen(
            cmd,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            env=cli_env(root),
            start_new_session=True,
        )
    except OSError as exc:
        return {
            "command": cmd,
            "returncode": -1,
            "stdout": "",
            "stderr": str(exc),
            "timed_out": False,
        }
    # The child is a session leader, so its pid is also the saved process
    # group id that remains valid even after the CLI leader exits.
    pgid = proc.pid
    timed_out = False
    stdout = ""
    stderr = ""
    returncode = -1
    pre_cleanup_observation: Any = None
    post_cleanup_observation: Any = None
    try:
        try:
            stdout, stderr = proc.communicate(timeout=timeout)
            returncode = proc.returncode
        except subprocess.TimeoutExpired:
            timed_out = True
            signal_process_group(pgid, signal.SIGTERM)
            try:
                stdout, stderr = proc.communicate(timeout=1.0)
            except subprocess.TimeoutExpired:
                signal_process_group(pgid, signal.SIGKILL)
                stdout, stderr = proc.communicate()
            returncode = -1
    finally:
        # Snapshot the command's own leftovers before cleanup removes them, so
        # callers can distinguish a self-cleaning command from a leaking one
        # that cleanup happened to hide.
        if observe is not None:
            pre_cleanup_observation = capture_observation(observe)
        # One-shot CLI commands may auto-start a detached daemon plus helpers
        # in this process group; terminate both so nothing outlives the command.
        cleanup_process_group(pgid)
        cleanup_new_daemons(root, profile, existing_daemons)
        if proc.poll() is None:
            try:
                proc.wait(timeout=1.0)
            except subprocess.TimeoutExpired:
                pass
        if post_cleanup_observe is not None:
            post_cleanup_observation = capture_observation(post_cleanup_observe)
    result = {
        "command": cmd,
        "returncode": returncode,
        "stdout": stdout,
        "stderr": stderr,
        "timed_out": timed_out,
    }
    if observe is not None:
        result["pre_cleanup_observation"] = pre_cleanup_observation
    if post_cleanup_observe is not None:
        result["post_cleanup_observation"] = post_cleanup_observation
    return result


def first_line(text: str) -> str:
    line = next((part.strip() for part in text.splitlines() if part.strip()), "")
    return line[:240]


def json_lines(text: str) -> list[Any]:
    objs: list[Any] = []
    for line in text.splitlines():
        stripped = line.strip()
        if not stripped.startswith("{"):
            continue
        try:
            objs.append(json.loads(stripped))
        except json.JSONDecodeError:
            continue
    return objs


def detect_cli(binary: Path | None) -> tuple[bool, str]:
    if binary is None:
        return False, "no feature-on mxcat binary supplied (pass --bin PATH)"
    binary = binary.resolve()
    if not binary.is_file() or not os.access(binary, os.X_OK):
        return False, f"binary is not executable: {binary}"
    try:
        result = run_cmd([str(binary), "listen", "--help"], timeout=8.0)
    except (OSError, subprocess.TimeoutExpired) as exc:
        return False, f"cannot query binary help: {exc}"
    if result.returncode == 0 and "--signaling" in result.stdout:
        return True, ""
    return False, "binary help lacks --signaling (build mxcat-cli with --features local-signaling)"


def detect_mdns_cli(binary: Path | None) -> tuple[bool, str]:
    ok, reason = detect_cli(binary)
    if not ok:
        return False, reason
    assert binary is not None
    try:
        result = run_cmd([str(binary), "discover", "--help"], timeout=8.0)
    except (OSError, subprocess.TimeoutExpired) as exc:
        return False, f"cannot query discover help: {exc}"
    if result.returncode == 0 and "--signal-interface" in result.stdout:
        return True, ""
    return False, "discover help lacks --signal-interface (build mxcat-cli with --features local-signaling)"


def parse_signal_port(value: Any) -> int | None:
    if isinstance(value, bool):
        return None
    if isinstance(value, int):
        return value if 0 < value < 65536 else None
    if isinstance(value, str):
        stripped = value.strip()
        if stripped.isdigit():
            port = int(stripped)
            return port if 0 < port < 65536 else None
        match = re.search(r"(?:^|\]|:)(\d{1,5})$", stripped)
        if match:
            port = int(match.group(1))
            if 0 < port < 65536:
                return port
    if isinstance(value, dict):
        for key in ("port", "endpoint", "address", "local", "bind", "listen"):
            if key in value:
                port = parse_signal_port(value[key])
                if port:
                    return port
    return None


def find_signal_port(obj: Any) -> int | None:
    if isinstance(obj, dict):
        for key, value in obj.items():
            if "signal" in str(key).lower():
                port = parse_signal_port(value)
                if port:
                    return port
        for value in obj.values():
            port = find_signal_port(value)
            if port:
                return port
    elif isinstance(obj, list):
        for item in obj:
            port = find_signal_port(item)
            if port:
                return port
    return None


def find_matrix_state_leaks(root: Path) -> list[str]:
    return state_leaks(root, MATRIX_STATE_NAMES)


def free_loopback_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


def daemon_socket_live(root: Path, profile: str) -> bool:
    socket_path = root / "run" / "mxcat" / profile / "daemon.sock"
    if not socket_path.exists():
        return False
    sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    try:
        sock.settimeout(0.5)
        sock.connect(str(socket_path))
        return True
    except OSError:
        return False
    finally:
        sock.close()


def is_address_in_use(text: str) -> bool:
    return bool(re.search(r"ADDRESS_IN_USE|EADDRINUSE|address already in use", text, re.IGNORECASE))


class CountingServer:
    """Loopback TCP target that counts accepted connections."""

    def __init__(self) -> None:
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.sock.bind(("127.0.0.1", 0))
        self.sock.listen(8)
        self.sock.settimeout(0.2)
        self.port = self.sock.getsockname()[1]
        self.count = 0
        self.stop = False
        self.thread = threading.Thread(target=self._loop, daemon=True)
        self.thread.start()

    def _loop(self) -> None:
        while not self.stop:
            try:
                conn, _ = self.sock.accept()
            except socket.timeout:
                continue
            except OSError:
                break
            self.count += 1
            try:
                conn.close()
            except OSError:
                pass

    def close(self) -> None:
        self.stop = True
        try:
            self.sock.close()
        except OSError:
            pass
        self.thread.join(timeout=1.0)


def start_listener(
    binary: Path,
    root: Path,
    profile: str,
    args: list[str],
    log_dir: Path,
) -> tuple[subprocess.Popen[str], Path, Path, Any, Any]:
    log_dir.mkdir(mode=0o700, parents=True, exist_ok=True)
    out_path = log_dir / f"{profile}-listener.out"
    err_path = log_dir / f"{profile}-listener.err"
    out_handle = open(out_path, "w", encoding="utf-8")
    err_handle = open(err_path, "w", encoding="utf-8")
    proc = subprocess.Popen(
        [str(binary), "--profile", profile, *args],
        stdin=subprocess.DEVNULL,
        stdout=out_handle,
        stderr=err_handle,
        text=True,
        env=cli_env(root),
        start_new_session=True,
    )
    return proc, out_path, err_path, out_handle, err_handle


def stop_listener(binary: Path, root: Path, profile: str, service: str, proc: subprocess.Popen[str], handles: list[Any]) -> None:
    try:
        run_profile(binary, root, profile, ["stop", "-n", service], timeout=5.0)
    except Exception:  # noqa: BLE001
        pass
    # start_listener creates a new session, so proc.pid is the saved process
    # group id and remains usable even after the leader has already exited.
    pgid = proc.pid
    signal_process_group(pgid, signal.SIGTERM)
    try:
        proc.wait(timeout=2.0)
    except subprocess.TimeoutExpired:
        pass
    if not wait_process_group_gone(pgid, 2.0):
        signal_process_group(pgid, signal.SIGKILL)
        try:
            proc.wait(timeout=1.0)
        except subprocess.TimeoutExpired:
            pass
        wait_process_group_gone(pgid, 1.0)
    terminate_pids(profile_daemon_pids(root, profile))
    for handle in handles:
        try:
            handle.close()
        except OSError:
            pass


def wait_for_signal_port(
    binary: Path,
    root: Path,
    profile: str,
    proc: subprocess.Popen[str],
    err_path: Path,
    timeout: float = 12.0,
) -> tuple[int | None, str]:
    deadline = time.monotonic() + timeout
    last_status = ""
    socket_path = root / "run" / "mxcat" / profile / "daemon.sock"
    while time.monotonic() < deadline:
        if proc.poll() is not None:
            try:
                tail = first_line(err_path.read_text(encoding="utf-8", errors="replace"))
            except OSError:
                tail = ""
            return None, f"listener exited early with status {proc.returncode}: {tail}"
        if not socket_path.exists():
            time.sleep(0.2)
            continue
        status = run_profile(binary, root, profile, ["status", "--json"], timeout=5.0)
        if status["returncode"] == 0:
            for obj in json_lines(status["stdout"]):
                port = find_signal_port(obj)
                if port:
                    return port, ""
        else:
            last_status = first_line(status["stderr"])
        time.sleep(0.2)
    try:
        tail = first_line(err_path.read_text(encoding="utf-8", errors="replace"))
    except OSError:
        tail = ""
    return None, f"listener did not publish a signaling endpoint in status --json within {timeout:.0f}s; stderr={tail or last_status}"


def start_listener_retry(
    binary: Path,
    root: Path,
    profile: str,
    service: str,
    args_for_port: Callable[[int], list[str]],
    log_dir: Path,
    timeout: float = 12.0,
    attempts: int = 4,
    port_factory: Callable[[], int] = free_loopback_port,
) -> dict[str, Any]:
    last_reason = ""
    retriable = False
    for attempt in range(attempts):
        signal_port = port_factory()
        attempt_logs = log_dir / f"attempt-{attempt + 1}"
        proc, out_path, err_path, out_h, err_h = start_listener(
            binary,
            root,
            profile,
            args_for_port(signal_port),
            attempt_logs,
        )
        handles = [out_h, err_h]
        port, wait_reason = wait_for_signal_port(
            binary, root, profile, proc, err_path, timeout=timeout
        )
        if port is not None:
            return {
                "signal_port": signal_port,
                "port": port,
                "proc": proc,
                "err_path": err_path,
                "handles": handles,
                "error": "",
            }
        stop_listener(binary, root, profile, service, proc, handles)
        last_reason = wait_reason
        retriable = is_address_in_use(wait_reason)
        if not retriable:
            break
    if retriable and last_reason:
        error = f"listener could not bind a loopback signaling port after {attempts} attempts: {last_reason}"
    else:
        error = last_reason or "listener did not publish a signaling endpoint"
    return {
        "signal_port": None,
        "port": None,
        "proc": None,
        "err_path": None,
        "handles": [],
        "error": error,
    }


def case_entry(plan: dict[str, Any], case_id: str) -> dict[str, Any]:
    for case in plan["cases"]:
        if case["id"] == case_id:
            return case
    raise KeyError(case_id)


def result_for(case: dict[str, Any], status: str, reason: str, evidence: Any = None) -> dict[str, Any]:
    result: dict[str, Any] = {
        "case": case["id"],
        "title": case["title"],
        "spec": case["spec"],
        "status": status,
        "reason": reason,
        "syntax": case.get("syntax", []),
    }
    if evidence is not None:
        result["evidence"] = evidence
    return result


def run_fixture(binary: Path | None, fixture: Path | None, tmp: Path, require_cli: bool, args: argparse.Namespace) -> tuple[str, str, Any]:
    out = tmp / "fixture-selftest.json"
    try:
        result = run_cmd([sys.executable, str(FIXTURE_SELFTEST), "--out", str(out)], timeout=90.0)
    except (OSError, subprocess.TimeoutExpired) as exc:
        return "FAIL", f"fixture selftest failed to run: {exc}", None
    data: dict[str, Any] | None = None
    report_error = ""
    if out.is_file():
        try:
            loaded = json.loads(out.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError) as exc:
            report_error = f"fixture selftest wrote invalid JSON: {exc}"
        else:
            if isinstance(loaded, dict):
                data = loaded
            else:
                report_error = "fixture selftest JSON result is not an object"
    else:
        report_error = "fixture selftest did not write a JSON result"
    if result.returncode != 0:
        detail = first_line(result.stderr or result.stdout)
        checks = data.get("checks") if data is not None else None
        evidence = {"checks": checks} if isinstance(checks, dict) else None
        return "FAIL", f"fixture selftest exited {result.returncode}: {detail}", evidence
    if data is None:
        return "FAIL", report_error, None
    if data.get("status") != "PASS":
        checks = data.get("checks", {})
        failed = (
            [name for name, value in checks.items() if value != "PASS"]
            if isinstance(checks, dict)
            else []
        )
        detail = f"fixture selftest report status {data.get('status')!r}"
        if failed:
            detail += f"; failed checks: {', '.join(failed)}"
        return "FAIL", detail, {"checks": checks if isinstance(checks, dict) else {}}
    return "PASS", "fixture lifecycle, mTLS ALPN and negative identities", {"checks": data.get("checks", {})}


def run_a1(binary: Path | None, fixture: Path | None, tmp: Path, require_cli: bool, args: argparse.Namespace) -> tuple[str, str, Any]:
    out = tmp / "a1.json"
    try:
        result = run_cmd([sys.executable, str(A1_SCRIPT), "--out", str(out)], timeout=30.0)
    except (OSError, subprocess.TimeoutExpired) as exc:
        return "FAIL", f"A1 preflight failed to run: {exc}", None
    data: dict[str, Any] | None = None
    load_error = "A1 preflight did not write a JSON result"
    if out.is_file():
        try:
            loaded = json.loads(out.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError) as exc:
            load_error = f"A1 preflight wrote invalid JSON: {exc}"
        else:
            if isinstance(loaded, dict):
                data = loaded
                load_error = ""
            else:
                load_error = "A1 preflight JSON result is not an object"

    def valid_metadata(payload: dict[str, Any]) -> str:
        if payload.get("case") != "A1":
            return f"A1 JSON result has unexpected case={payload.get('case')!r}"
        for field in ("python", "platform"):
            value = payload.get(field)
            if not isinstance(value, str) or not value.strip():
                return f"A1 JSON result lacks a non-empty {field} field"
        return ""

    if result.returncode == A1_SKIP_EXIT:
        if data is None:
            return "FAIL", f"A1 exited {A1_SKIP_EXIT} without a valid JSON SKIP result: {load_error}", None
        if data.get("status") != "SKIP":
            return "FAIL", f"A1 exited {A1_SKIP_EXIT} but JSON status is {data.get('status')!r}, expected 'SKIP'", None
        metadata_error = valid_metadata(data)
        if metadata_error:
            return "FAIL", metadata_error, None
        reason = data.get("reason")
        if not isinstance(reason, str) or not reason.strip():
            return "FAIL", "A1 JSON SKIP result lacks a non-empty reason", None
        evidence: dict[str, Any] = {"skip_reason": reason}
        for field in ("python", "platform"):
            evidence[field] = data[field]
        return "SKIP", reason, evidence
    if result.returncode == 0:
        if data is None:
            return "FAIL", f"A1 exited 0 without a valid JSON PASS result: {load_error}", None
        if data.get("status") != "PASS":
            return "FAIL", f"A1 exited 0 but JSON status is {data.get('status')!r}, expected 'PASS'", None
        metadata_error = valid_metadata(data)
        if metadata_error:
            return "FAIL", metadata_error, None
        assertions = data.get("evidence")
        if (
            not isinstance(assertions, list)
            or not assertions
            or not all(isinstance(item, str) and item.strip() for item in assertions)
        ):
            return "FAIL", "A1 JSON PASS result lacks non-empty evidence metadata", None
        return "PASS", "fixed bind, collision, source selection, reverse data after EOF", {
            "python": data["python"],
            "platform": data["platform"],
            "assertions": assertions,
        }
    return "FAIL", first_line(result.stderr or result.stdout) or f"A1 exited {result.returncode}", None


def run_off1(binary: Path | None, fixture: Path | None, tmp: Path, require_cli: bool, args: argparse.Namespace) -> tuple[str, str, Any]:
    if args.bin_off is None:
        return "SKIP", "no feature-off binary supplied (pass --bin-off PATH; CI builds the default binary)", None
    if not args.bin_off.is_file():
        return "FAIL", f"feature-off binary not found: {args.bin_off}", None
    out = tmp / "feature-off.json"
    cmd = [sys.executable, str(FEATURE_OFF_SCRIPT), "--bin", str(args.bin_off), "--out", str(out)]
    if fixture is not None:
        cmd += ["--fixture", str(fixture)]
    try:
        result = run_cmd(cmd, timeout=120.0)
    except (OSError, subprocess.TimeoutExpired) as exc:
        return "FAIL", f"feature-off harness failed to run: {exc}", None
    data: dict[str, Any] | None = None
    report_error = ""
    if out.is_file():
        try:
            loaded = json.loads(out.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError) as exc:
            report_error = f"feature-off harness wrote invalid JSON: {exc}"
        else:
            if isinstance(loaded, dict):
                data = loaded
            else:
                report_error = "feature-off harness JSON result is not an object"
    else:
        report_error = "feature-off harness did not write a JSON result"
    failed: list[dict[str, Any]] = []
    if data is not None:
        results_value = data.get("results", [])
        if isinstance(results_value, list):
            failed = [
                item for item in results_value
                if isinstance(item, dict) and item.get("status") != "PASS"
            ]
    if result.returncode != 0:
        if data is not None and data.get("status") == "PASS":
            return "FAIL", f"feature-off harness exited {result.returncode} despite a PASS report", None
        detail = "; ".join(
            f"{item.get('case')}: {item.get('failures')}" for item in failed
        )[:500]
        if not detail:
            detail = first_line(result.stderr or result.stdout)
        return "FAIL", detail or f"feature-off harness exited {result.returncode}", None
    if data is None:
        return "FAIL", report_error, None
    if data.get("status") != "PASS":
        detail = "; ".join(
            f"{item.get('case')}: {item.get('failures')}" for item in failed
        )[:500]
        if not detail:
            detail = f"feature-off report status {data.get('status')!r}"
        return "FAIL", detail, None
    return "PASS", "feature-off commands rejected before socket, credentials or Matrix state", {"cases": len(data.get("results", []))}


def run_direct_negative_loop(
    binary: Path,
    fixture: Path,
    profiles_root: Path,
    log_dir: Path,
    target: CountingServer,
    listener_port: int,
    include_valid_first: bool,
) -> list[str]:
    failures: list[str] = []
    make_profile_root(profiles_root, "lab-a-neg")
    lab_b = make_profile_root(profiles_root, "lab-b-neg")
    valid = run_profile(
        binary, lab_b, "lab-b",
        ["discover", "foo", "--signaling", "direct", "--peer", f"127.0.0.1:{listener_port}",
         "--identity-dir", str(fixture / "connector"), "--json"],
        timeout=15.0,
    )
    if include_valid_first and valid["returncode"] != 0:
        failures.append(f"valid discovery failed rc={valid['returncode']}: {first_line(valid['stderr'] or valid['stdout'])}")
    if include_valid_first and (str(target.port) not in valid["stdout"] or "foo" not in valid["stdout"]):
        failures.append("valid discovery output missing foo or configured port")
    if target.count != 0:
        failures.append(f"target received {target.count} connection(s) during discovery")
    negatives = [
        "negative/wrong-ca/connector",
        "negative/wrong-role/server-as-client/connector",
        "negative/wrong-san/connector",
        "negative/expired/connector",
        "negative/missing-cert/connector",
    ]
    for rel in negatives:
        result = run_profile(
            binary, lab_b, "lab-b",
            ["discover", "foo", "--signaling", "direct", "--peer", f"127.0.0.1:{listener_port}",
             "--identity-dir", str(fixture / rel), "--startup-timeout", "5s", "--json"],
            timeout=12.0,
        )
        if result["timed_out"]:
            failures.append(f"{rel}: timed out")
            continue
        if result["returncode"] == 0:
            failures.append(f"{rel}: discovery unexpectedly succeeded")
        if str(target.port) in result["stdout"]:
            failures.append(f"{rel}: service port leaked before mutual authentication")
        if target.count != 0:
            failures.append(f"{rel}: target connection opened")
    # A valid peer must remain usable after every negative identity attempt.
    post = run_profile(
        binary, lab_b, "lab-b",
        ["discover", "foo", "--signaling", "direct", "--peer", f"127.0.0.1:{listener_port}",
         "--identity-dir", str(fixture / "connector"), "--json"],
        timeout=15.0,
    )
    if post["timed_out"]:
        failures.append("post-negative valid discovery timed out")
    elif post["returncode"] != 0:
        failures.append(
            f"post-negative valid discovery failed rc={post['returncode']}: "
            f"{first_line(post['stderr'] or post['stdout'])}"
        )
    elif "foo" not in post["stdout"] or str(target.port) not in post["stdout"]:
        failures.append("post-negative valid discovery output missing foo or configured port")
    if target.count != 0:
        failures.append(f"target received {target.count} connection(s) after post-negative discovery")
    leaks = find_matrix_state_leaks(profiles_root)
    if leaks:
        failures.append(f"Matrix credential/approval/policy/audit state created in local mode: {leaks}")
    return failures


def run_direct_a2(binary: Path | None, fixture: Path | None, tmp: Path, require_cli: bool, args: argparse.Namespace) -> tuple[str, str, Any]:
    ok, reason = detect_cli(binary)
    if not ok:
        return ("FAIL" if require_cli else "SKIP"), reason, None
    assert binary is not None and fixture is not None
    profiles = tmp / "profiles-a2"
    lab_a = make_profile_root(profiles, "lab-a")
    lab_b = make_profile_root(profiles, "lab-b")
    target = CountingServer()
    proc = None
    handles: list[Any] = []
    failures: list[str] = []
    try:
        started = start_listener_retry(
            binary, lab_a, "lab-a", "foo",
            lambda signal_port: [
                "listen", "foo", "-p", str(target.port), "--signaling", "direct",
                "--signal-bind", f"127.0.0.1:{signal_port}",
                "--identity-dir", str(fixture / "listener"), "--json",
            ],
            tmp / "logs-a2",
        )
        proc = started["proc"]
        handles = started["handles"]
        if started["error"]:
            return "FAIL", started["error"], None
        signal_port = started["signal_port"]
        port = started["port"]
        if port != signal_port:
            return "FAIL", f"listener published signaling port {port}, expected explicit port {signal_port}", None
        discovery = run_profile(
            binary, lab_b, "lab-b",
            ["discover", "foo", "--signaling", "direct", "--peer", f"127.0.0.1:{port}",
             "--identity-dir", str(fixture / "connector"), "--json"],
            timeout=15.0,
        )
        if discovery["returncode"] != 0:
            failures.append(f"valid discovery failed rc={discovery['returncode']}: {first_line(discovery['stderr'] or discovery['stdout'])}")
        if "foo" not in discovery["stdout"] or str(target.port) not in discovery["stdout"]:
            failures.append("trusted discovery did not report foo and the configured service port")
        if any(isinstance(obj, dict) and obj.get("event") == "error" for obj in json_lines(discovery["stdout"])):
            failures.append("valid discovery emitted an error event")
        if target.count != 0:
            failures.append(f"discovery opened {target.count} target connection(s)")
        failures.extend(run_direct_negative_loop(binary, fixture, profiles, tmp / "logs-a2", target, port, True))
        reservation = run_profile(
            binary, lab_b, "lab-b",
            ["connect", "foo", "--bind", f"127.0.0.1:{free_loopback_port()}", "--signaling", "direct",
             "--peer", f"127.0.0.1:{port}", "--identity-dir", str(fixture / "connector"),
             "--startup-timeout", "5s", "--json"],
            timeout=12.0,
        )
        combined = f"{reservation['stdout']}\n{reservation['stderr']}"
        if reservation["returncode"] == 0:
            failures.append(
                "connector without --ice-interface connected; expected client validation rejection"
            )
        if "ICE_INTERFACE_REQUIRED" not in combined:
            failures.append(
                "connector missing --ice-interface did not report ICE_INTERFACE_REQUIRED in client validation"
            )
        if target.count != 0:
            failures.append(f"reservation attempt opened {target.count} target connection(s)")
        follow_up = run_profile(
            binary, lab_b, "lab-b",
            ["discover", "foo", "--signaling", "direct", "--peer", f"127.0.0.1:{port}",
             "--identity-dir", str(fixture / "connector"), "--json"],
            timeout=15.0,
        )
        if follow_up["timed_out"]:
            failures.append("discovery after rejected reservation timed out")
        elif follow_up["returncode"] != 0:
            failures.append("discovery stopped working after a rejected reservation; exclusive slot may have been reserved")
        else:
            if "foo" not in follow_up["stdout"] or str(target.port) not in follow_up["stdout"]:
                failures.append("discovery after rejected reservation did not report foo and the configured service port")
            if any(isinstance(obj, dict) and obj.get("event") == "error" for obj in json_lines(follow_up["stdout"])):
                failures.append("discovery after rejected reservation emitted an error event")
        if target.count != 0:
            failures.append(f"follow-up discovery opened {target.count} target connection(s)")
        leaks = find_matrix_state_leaks(profiles)
        if leaks:
            failures.append(f"Matrix credential/approval/policy/audit state created in local mode: {leaks}")
        evidence = {
            "signaling_port": port,
            "target_connections": target.count,
            "matrix_credentials": 0 if not leaks else len(leaks),
            "state_leaks": leaks,
            "discovery_port": port,
            "reservation_negative": "connector missing --ice-interface rejected with ICE_INTERFACE_REQUIRED by client validation before reservation",
            "listener_side_reserve_rejection": "covered by crates/mxcat-runtime/tests/local_signaling.rs::local_direct_discovery_only_listener_and_ice_required",
        }
        if failures:
            return "FAIL", "; ".join(failures)[:800], evidence
        return "PASS", "one trusted service foo advertising the configured port; no target connection; wrong identities rejected; connector missing --ice-interface rejected by client validation with ICE_INTERFACE_REQUIRED; listener-side Reserve rejection covered by runtime test", evidence
    finally:
        if proc is not None:
            stop_listener(binary, lab_a, "lab-a", "foo", proc, handles)
        target.close()


def run_direct_l01(binary: Path | None, fixture: Path | None, tmp: Path, require_cli: bool, args: argparse.Namespace) -> tuple[str, str, Any]:
    ok, reason = detect_cli(binary)
    if not ok:
        return ("FAIL" if require_cli else "SKIP"), reason, None
    assert binary is not None and fixture is not None
    listener = fixture / "listener"
    connector = fixture / "connector"
    profiles = tmp / "profiles-l01"
    failures: list[str] = []
    cases: list[tuple[str, list[str], list[str]]] = [
        ("memory-mode", ["listen", "foo", "-p", "18080", "--signaling", "memory", "--identity-dir", str(listener)],
         ["memory", "test-only", "invalid", "unrecognized", "unexpected"]),
        ("missing-signal-bind", ["listen", "foo", "-p", "18080", "--signaling", "direct", "--identity-dir", str(listener)],
         ["signal-bind", "required", "invalid", "unrecognized", "unexpected"]),
        ("missing-peer", ["connect", "foo", "--signaling", "direct", "--identity-dir", str(connector)],
         ["peer", "required", "invalid", "unrecognized", "unexpected"]),
        ("wildcard-bind", ["listen", "foo", "-p", "18080", "--signaling", "direct",
                           "--signal-bind", "0.0.0.0:19000", "--identity-dir", str(listener)],
         ["wildcard", "unspecified", "loopback", "private", "invalid", "rejected", "endpoint"]),
        ("zero-signal-bind-port", ["listen", "foo", "-p", "18080", "--signaling", "direct",
                                   "--signal-bind", "127.0.0.1:0", "--identity-dir", str(listener)],
         ["INVALID_SPEC", "port 0", "test harness", "nonzero"]),
        ("multicast-peer", ["connect", "foo", "--signaling", "direct", "--peer", "224.0.0.251:19000",
                            "--identity-dir", str(connector)],
         ["multicast", "invalid", "rejected", "endpoint"]),
        ("public-peer", ["connect", "foo", "--signaling", "direct", "--peer", "192.0.2.1:19000",
                         "--identity-dir", str(connector)],
         ["loopback", "private", "invalid", "rejected", "endpoint"]),
        ("mdns-port-on-connector", ["connect", "foo", "--signaling", "mdns", "--signal-interface", "eth0",
                                    "--signal-port", "19000", "--identity-dir", str(connector)],
         ["signal-port", "only valid", "invalid", "listener"]),
        ("explicit-stun", ["listen", "foo", "-p", "18080", "--signaling", "direct",
                           "--signal-bind", "127.0.0.1:19000", "--identity-dir", str(listener),
                           "--stun", "stun:127.0.0.1:3478"],
         ["LOCAL_POLICY_UNSUPPORTED"]),
        ("matrix-turn", ["listen", "foo", "-p", "18080", "--signaling", "direct",
                         "--signal-bind", "127.0.0.1:19000", "--identity-dir", str(listener),
                         "--turn", "matrix"],
         ["LOCAL_POLICY_UNSUPPORTED"]),
        ("relay-only", ["listen", "foo", "-p", "18080", "--signaling", "direct",
                        "--signal-bind", "127.0.0.1:19000", "--identity-dir", str(listener),
                        "--turn", "matrix", "--relay-only"],
         ["LOCAL_POLICY_UNSUPPORTED"]),
    ]
    for name, cli_args, expected in cases:
        root = make_profile_root(profiles, name)
        result = run_profile(binary, root, "lab-invalid", cli_args, timeout=10.0)
        combined = f"{result['stdout']}\n{result['stderr']}"
        lower = combined.lower()
        if result["timed_out"]:
            failures.append(f"{name}: timed out")
            continue
        if result["returncode"] not in (2, 10):
            failures.append(f"{name}: expected exit 2 or 10, got {result['returncode']}")
        if not any(token.lower() in lower for token in expected):
            failures.append(f"{name}: diagnostic did not match expected rejection ({expected}); got {first_line(combined)}")
        leaks = state_leaks(root)
        if leaks:
            failures.append(f"{name}: created state before rejection: {leaks}")
    help_root = make_profile_root(profiles, "help")
    for label, cli_args in (("help", ["--help"]), ("listen-help", ["listen", "--help"])):
        result = run_profile(binary, help_root, "default", cli_args, timeout=8.0)
        if result["returncode"] != 0 or "listen" not in result["stdout"] or "connect" not in result["stdout"]:
            failures.append(f"{label}: default Matrix help changed or failed")
        leaks = state_leaks(help_root)
        if leaks:
            failures.append(f"{label}: help created runtime state: {leaks}")
    if failures:
        return "FAIL", "; ".join(failures)[:800], None
    return "PASS", "default Matrix help unchanged; invalid local combinations rejected before socket or daemon state creation", {"invalid_cases": len(cases)}


def run_direct_l04(binary: Path | None, fixture: Path | None, tmp: Path, require_cli: bool, args: argparse.Namespace) -> tuple[str, str, Any]:
    ok, reason = detect_cli(binary)
    if not ok:
        return ("FAIL" if require_cli else "SKIP"), reason, None
    assert binary is not None and fixture is not None
    profiles = tmp / "profiles-l04"
    lab_a = make_profile_root(profiles, "lab-a")
    target = CountingServer()
    proc = None
    handles: list[Any] = []
    try:
        started = start_listener_retry(
            binary, lab_a, "lab-a", "foo",
            lambda signal_port: [
                "listen", "foo", "-p", str(target.port), "--signaling", "direct",
                "--signal-bind", f"127.0.0.1:{signal_port}",
                "--identity-dir", str(fixture / "listener"), "--json",
            ],
            tmp / "logs-l04",
        )
        proc = started["proc"]
        handles = started["handles"]
        if started["error"]:
            return "FAIL", started["error"], None
        signal_port = started["signal_port"]
        port = started["port"]
        if port != signal_port:
            return "FAIL", f"listener published signaling port {port}, expected explicit port {signal_port}", None
        failures = run_direct_negative_loop(binary, fixture, profiles, tmp / "logs-l04", target, port, True)
        if failures:
            return "FAIL", "; ".join(failures)[:800], {"target_connections": target.count}
        return "PASS", "wrong CA, wrong role, wrong SAN, expired and missing certificate rejected without service information or target connection", {"target_connections": target.count}
    finally:
        if proc is not None:
            stop_listener(binary, lab_a, "lab-a", "foo", proc, handles)
        target.close()


def occupied_port_observation_failures(observation: Any, phase: str = "pre-cleanup") -> list[str]:
    failures: list[str] = []
    if not isinstance(observation, dict):
        return [f"occupied signaling port {phase} observation missing"]
    if observation.get("error"):
        return [
            f"occupied signaling port {phase} observation failed: {observation['error']}"
        ]
    required = {
        "daemon_socket_live": bool,
        "daemon_pids": list,
        "matrix_state_leaks": list,
    }
    missing = [key for key in required if key not in observation]
    if missing:
        return [
            f"occupied signaling port {phase} observation missing key(s): {', '.join(missing)}"
        ]
    for key, expected_type in required.items():
        if not isinstance(observation[key], expected_type):
            failures.append(
                f"occupied signaling port {phase} observation has invalid {key} type"
            )
    if failures:
        return failures
    # The occupied-port listen CLI auto-starts the shared daemon before it
    # fails to bind, and that daemon legitimately stays alive until its idle
    # timeout. Pre-cleanup state therefore records daemon liveness instead of
    # treating it as a leak; only post-cleanup state must show it gone.
    if phase == "post-cleanup":
        if observation["daemon_socket_live"]:
            failures.append(
                f"occupied signaling port {phase} left a live daemon behind"
            )
        if observation["daemon_pids"]:
            failures.append(
                f"occupied signaling port {phase} left daemon process(es) running: {observation['daemon_pids']}"
            )
    if observation["matrix_state_leaks"]:
        failures.append(
            f"occupied signaling port {phase} created Matrix state: {observation['matrix_state_leaks']}"
        )
    return failures


def run_direct_l07(binary: Path | None, fixture: Path | None, tmp: Path, require_cli: bool, args: argparse.Namespace) -> tuple[str, str, Any]:
    ok, reason = detect_cli(binary)
    if not ok:
        return ("FAIL" if require_cli else "SKIP"), reason, None
    assert binary is not None and fixture is not None
    profiles = tmp / "profiles-l07"
    failures: list[str] = []
    target = CountingServer()
    # Public CLI must reject direct signaling port zero before creating daemon state.
    zero_root = make_profile_root(profiles, "lab-bind-zero")
    zero = run_profile(
        binary, zero_root, "lab-a",
        ["listen", "foo", "-p", str(target.port), "--signaling", "direct",
         "--signal-bind", "127.0.0.1:0", "--identity-dir", str(fixture / "listener"), "--json"],
        timeout=10.0,
    )
    zero_combined = f"{zero['stdout']}\n{zero['stderr']}"
    if zero["timed_out"]:
        failures.append("port zero listen timed out")
    elif zero["returncode"] != 2:
        failures.append(f"port zero listen expected exit 2, got {zero['returncode']}: {first_line(zero_combined)}")
    elif not any(token.lower() in zero_combined.lower() for token in ("invalid_spec", "port 0", "test harness", "nonzero")):
        failures.append(f"port zero diagnostic unclear: {first_line(zero_combined)}")
    zero_leaks = state_leaks(zero_root)
    if zero_leaks:
        failures.append(f"port zero rejection created daemon state: {zero_leaks}")

    # Explicit nonzero port is accepted and published in status.
    lab_a = make_profile_root(profiles, "lab-explicit")
    proc = None
    handles: list[Any] = []
    assigned_port: int | None = None
    try:
        started = start_listener_retry(
            binary, lab_a, "lab-a", "foo",
            lambda signal_port: [
                "listen", "foo", "-p", str(target.port), "--signaling", "direct",
                "--signal-bind", f"127.0.0.1:{signal_port}",
                "--identity-dir", str(fixture / "listener"), "--json",
            ],
            tmp / "logs-l07",
        )
        proc = started["proc"]
        handles = started["handles"]
        if started["error"]:
            failures.append(started["error"])
        else:
            explicit_port = started["signal_port"]
            assigned_port = started["port"]
            if assigned_port is None:
                failures.append("listener did not publish an explicit signaling port")
            elif assigned_port != explicit_port:
                failures.append(f"listener published port {assigned_port}, expected explicit port {explicit_port}")
            stop_listener(binary, lab_a, "lab-a", "foo", proc, handles)
            proc = None
            handles = []
    finally:
        if proc is not None:
            stop_listener(binary, lab_a, "lab-a", "foo", proc, handles)
    occupied = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    occupied_port = None
    try:
        occupied.bind(("127.0.0.1", 0))
        occupied.listen(1)
        occupied_port = occupied.getsockname()[1]
        occupied_root = make_profile_root(profiles, "lab-occupied")

        def inspect_occupied() -> dict[str, Any]:
            return {
                "daemon_socket_live": daemon_socket_live(occupied_root, "lab-a"),
                "daemon_pids": sorted(profile_daemon_pids(occupied_root, "lab-a")),
                "matrix_state_leaks": state_leaks(occupied_root, MATRIX_STATE_NAMES),
            }

        result = run_profile(
            binary, occupied_root, "lab-a",
            ["listen", "foo", "-p", str(free_loopback_port()), "--signaling", "direct",
             "--signal-bind", f"127.0.0.1:{occupied_port}", "--identity-dir", str(fixture / "listener"), "--json"],
            timeout=10.0,
            observe=inspect_occupied,
            post_cleanup_observe=inspect_occupied,
        )
        combined = f"{result['stdout']}\n{result['stderr']}"
        if result["timed_out"]:
            failures.append("occupied signaling port caused a hang")
        elif result["returncode"] == 0:
            failures.append("occupied signaling port listen succeeded unexpectedly")
        elif not re.search(r"(ADDRESS_IN_USE|LOCAL_SOCKET_FAILURE|in use|bind)", combined, re.IGNORECASE):
            failures.append(f"occupied signaling port diagnostic unclear: {first_line(combined)}")
        failures.extend(
            occupied_port_observation_failures(
                result.get("pre_cleanup_observation"), "pre-cleanup"
            )
        )
        failures.extend(
            occupied_port_observation_failures(
                result.get("post_cleanup_observation"), "post-cleanup"
            )
        )
        if target.count != 0:
            failures.append(f"occupied signaling port opened {target.count} target connection(s)")
    finally:
        occupied.close()
        target.close()
    if failures:
        return "FAIL", "; ".join(failures)[:800], None
    return "PASS", "port zero rejected by CLI validation before state; explicit port published in status; occupied signaling port fails predictably", {"assigned_port": assigned_port, "occupied_port": occupied_port}


def load_mdns_preflight(tmp: Path, timeout: float = 15.0) -> tuple[dict[str, Any] | None, str]:
    preflight_out = tmp / "mdns-preflight.json"
    preflight_cmd = [sys.executable, str(MDNS_PREFLIGHT), "--out", str(preflight_out)]
    if os.environ.get("MXCAT_MDNS_INTERFACE"):
        preflight_cmd += ["--interface", os.environ["MXCAT_MDNS_INTERFACE"]]
    try:
        result = run_cmd(preflight_cmd, timeout=timeout)
    except subprocess.TimeoutExpired:
        return None, f"mDNS preflight timed out after {timeout:.0f}s"
    except OSError as exc:
        return None, f"mDNS preflight failed to start: {exc}"
    if result.returncode != 0:
        return None, f"mDNS preflight exited {result.returncode}: {first_line(result.stderr or result.stdout)}"
    if not preflight_out.is_file():
        return None, "mDNS preflight did not write a JSON result"
    try:
        preflight = json.loads(preflight_out.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        return None, f"mDNS preflight wrote invalid JSON: {exc}"
    if not isinstance(preflight, dict):
        return None, "mDNS preflight JSON result is not an object"
    if not isinstance(preflight.get("available"), bool):
        return None, "mDNS preflight JSON result lacks a boolean available field"
    return preflight, ""


def run_mdns(binary: Path | None, fixture: Path | None, tmp: Path, require_cli: bool, args: argparse.Namespace) -> tuple[str, str, Any]:
    preflight, preflight_error = load_mdns_preflight(tmp)
    if preflight_error or preflight is None:
        return "FAIL", preflight_error or "mDNS preflight failed", None
    ok, reason = detect_mdns_cli(binary)
    if not ok:
        return ("FAIL" if require_cli else "SKIP"), f"{reason}; preflight: {preflight.get('reason', 'unknown')}", preflight
    if preflight["available"] is not True:
        return "SKIP", f"mDNS socket/interface unavailable: {preflight.get('reason', 'unknown')}", preflight
    assert binary is not None and fixture is not None
    selected = preflight.get("selected") or {}
    interface = selected.get("interface") if isinstance(selected, dict) else None
    if not isinstance(interface, str) or not interface:
        return "FAIL", "mDNS preflight reported available without a selected interface", preflight
    profiles = tmp / "profiles-mdns"
    lab_a = make_profile_root(profiles, "lab-a")
    lab_b = make_profile_root(profiles, "lab-b")
    target = CountingServer()
    proc = None
    handles: list[Any] = []
    failures: list[str] = []
    try:
        proc, _, err_path, out_h, err_h = start_listener(
            binary, lab_a, "lab-a",
            ["listen", "foo", "-p", str(target.port), "--signaling", "mdns",
             "--signal-interface", interface, "--signal-port", "0",
             "--identity-dir", str(fixture / "listener"), "--json"],
            tmp / "logs-mdns",
        )
        handles = [out_h, err_h]
        time.sleep(0.5)
        if proc.poll() is not None:
            failures.append(f"mDNS listener exited early: {first_line(err_path.read_text(encoding='utf-8', errors='replace'))}")
        else:
            discovery = run_profile(
                binary, lab_b, "lab-b",
                ["discover", "foo", "--signaling", "mdns", "--signal-interface", interface,
                 "--identity-dir", str(fixture / "connector"), "--startup-timeout", "10s", "--json"],
                timeout=15.0,
            )
            combined = f"{discovery['stdout']}\n{discovery['stderr']}"
            if discovery["returncode"] != 0:
                failures.append(f"mDNS discovery failed rc={discovery['returncode']}: {first_line(combined)}")
            if "foo" not in discovery["stdout"] or str(target.port) not in discovery["stdout"]:
                failures.append("mDNS discovery did not report foo and the configured service port")
            if target.count != 0:
                failures.append(f"mDNS discovery opened {target.count} target connection(s)")
        evidence = {"interface": interface, "interface_ipv4": selected.get("ipv4"), "target_connections": target.count}
        if failures:
            return "FAIL", "; ".join(failures)[:800], evidence
        return "PASS", "interface-scoped mDNS discovery found one trusted service with no target connection", evidence
    finally:
        if proc is not None:
            stop_listener(binary, lab_a, "lab-a", "foo", proc, handles)
        target.close()


def runbook_prereq_b(binary: Path | None) -> tuple[bool, str]:
    missing: list[str] = []
    for tool in ("ip", "sudo", "runuser", "curl", "openssl", "python3"):
        if shutil.which(tool) is None:
            missing.append(tool)
    if missing:
        return False, f"missing tools: {', '.join(missing)}"
    can_root = os.geteuid() == 0
    if not can_root:
        try:
            sudo = run_cmd(["sudo", "-n", "true"], timeout=5.0)
            can_root = sudo.returncode == 0
        except (OSError, subprocess.TimeoutExpired):
            can_root = False
    if not can_root:
        return False, "no sudo/root network namespace privilege"
    ok, reason = detect_cli(binary)
    if not ok:
        return False, reason
    return True, ""


def runbook_prereq_c(binary: Path | None) -> tuple[bool, str]:
    if shutil.which("podman") is None:
        return False, "Podman is not installed"
    ok, reason = detect_cli(binary)
    if not ok:
        return False, reason
    for name in ("MXCAT_LOCAL_SIGNALING_TEST_IMAGE", "MXCAT_LOCAL_SIGNALING_TARGET_IMAGE"):
        value = os.environ.get(name, "")
        if "@sha256:" not in value:
            return False, f"{name} is unset or not pinned to an image digest"
    return True, ""


def run_runbook_b(binary: Path | None, fixture: Path | None, tmp: Path, require_cli: bool, args: argparse.Namespace) -> tuple[str, str, Any]:
    enabled = args.enable_privileged or os.environ.get("MXCAT_RUN_LOCAL_SIGNALING_NETNS") == "1"
    if not enabled:
        return "SKIP", "isolated network-namespace runner not enabled; set MXCAT_RUN_LOCAL_SIGNALING_NETNS=1 on an approved disposable Linux VM/runner with sudo, iproute2 and util-linux", None
    ok, reason = runbook_prereq_b(binary)
    if not ok:
        return (
            "SKIP",
            f"Runbook B prerequisites unavailable: {reason}",
            {"preflight": "failed", "reason": reason},
        )
    try:
        listed = run_cmd(["ip", "netns", "list"], timeout=5.0)
    except (OSError, subprocess.TimeoutExpired) as exc:
        detail = f"cannot list network namespaces: {exc}"
        return (
            "SKIP",
            f"Runbook B preflight failed: {detail}",
            {"preflight": "failed", "error": detail},
        )
    if listed.returncode != 0:
        detail = first_line(listed.stderr or listed.stdout) or f"exited {listed.returncode}"
        detail = f"ip netns list exited {listed.returncode}: {detail}"
        return (
            "SKIP",
            f"Runbook B preflight failed: {detail}",
            {"preflight": "failed", "error": detail},
        )
    names = {line.split()[0] for line in listed.stdout.splitlines() if line.strip()}
    existing = sorted(names & {"mx-l", "mx-c", "mx-t", "mx-d"})
    if existing:
        return "SKIP", f"reserved Runbook B namespaces already exist: {', '.join(existing)}", {"preflight": "failed", "reserved_namespaces": existing}
    return "SKIP", "Runbook B preflight succeeded, but this runner is preflight-only and does not dispatch the isolated network-namespace lab sequence documented in test-matrix.json", {"preflight": "passed", "dispatch": "not implemented"}


def run_runbook_c(binary: Path | None, fixture: Path | None, tmp: Path, require_cli: bool, args: argparse.Namespace) -> tuple[str, str, Any]:
    enabled = args.enable_podman or os.environ.get("MXCAT_RUN_LOCAL_SIGNALING_PODMAN") == "1"
    if not enabled:
        return "SKIP", "rootless Podman container job not enabled; set MXCAT_RUN_LOCAL_SIGNALING_PODMAN=1 with preloaded pinned image digests on an isolated runner", None
    ok, reason = runbook_prereq_c(binary)
    if not ok:
        return (
            "SKIP",
            f"Runbook C prerequisites unavailable: {reason}",
            {"preflight": "failed", "reason": reason},
        )
    return "SKIP", "Runbook C preflight succeeded, but this runner is preflight-only and does not dispatch the isolated rootless Podman lab sequence documented in test-matrix.json", {"preflight": "passed", "dispatch": "not implemented"}


def dispatch(case: dict[str, Any], args: argparse.Namespace, fixture: Path | None, tmp: Path) -> dict[str, Any]:
    runner = case.get("runner", "pending")
    binary = args.bin.resolve() if args.bin else None
    if runner == "pending":
        reason = case.get("pending_reason", "not executed in this infrastructure run")
        existing = case.get("existing_evidence")
        evidence = {"existing_evidence": existing} if existing else None
        return result_for(case, "SKIP", reason, evidence)
    handlers: dict[str, Callable[[Path | None, Path | None, Path, bool, argparse.Namespace], tuple[str, str, Any]]] = {
        "fixture": run_fixture,
        "a1": run_a1,
        "off1": run_off1,
        "direct_a2": run_direct_a2,
        "direct_l01": run_direct_l01,
        "direct_l04": run_direct_l04,
        "direct_l07": run_direct_l07,
        "mdns": run_mdns,
        "runbook_b": run_runbook_b,
        "runbook_c": run_runbook_c,
    }
    handler = handlers.get(runner)
    if handler is None:
        return result_for(case, "SKIP", f"no runner implementation for {runner}", None)
    try:
        status, reason, evidence = handler(binary if runner != "off1" else binary, fixture, tmp, args.require_cli, args)
    except Exception as exc:  # noqa: BLE001
        return result_for(case, "FAIL", f"runner exception: {type(exc).__name__}: {exc}", None)
    return result_for(case, status, reason, evidence)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--bin", type=Path, help="feature-on mxcat binary for direct/mDNS checks")
    parser.add_argument("--bin-off", type=Path, help="feature-off mxcat binary for OFF1 checks")
    parser.add_argument("--binary-revision",
                        help="explicit commit id the supplied --bin was built from (required with --bin)")
    parser.add_argument("--binary-tree",
                        help="explicit tree id the supplied --bin was built from (required with --bin)")
    parser.add_argument("--binary-sha256",
                        help="expected SHA-256 of the supplied --bin (required with --bin)")
    parser.add_argument("--fixture", type=Path, help="use an existing disposable fixture instead of generating one")
    parser.add_argument("--suite", choices=sorted(SUITES), default="base", help="test suite to run")
    parser.add_argument("--case", action="append", help="run one case id (repeatable; B or C selects the runbook cases)")
    parser.add_argument("--out", type=Path, help="write sanitized JSON results")
    parser.add_argument("--require-cli", action="store_true", help="treat missing local-signaling CLI flags as FAIL instead of SKIP")
    parser.add_argument("--enable-privileged", action="store_true", help="enable Runbook B preflight on an approved isolated runner")
    parser.add_argument("--enable-podman", action="store_true", help="enable Runbook C preflight on an approved isolated runner")
    parser.add_argument("--feature-set", default="auto", help="recorded feature set label")
    parser.add_argument("--keep-temp", action="store_true", help="keep the temporary working directory for inspection")
    parser.add_argument("--list", action="store_true", help="list planned cases and exit")
    parser.add_argument("--dry-run", action="store_true", help="print selected cases without executing them")
    args = parser.parse_args()

    if args.bin and not args.dry_run and not args.list:
        missing = []
        if not args.binary_revision:
            missing.append("--binary-revision")
        if not args.binary_tree:
            missing.append("--binary-tree")
        if not args.binary_sha256:
            missing.append("--binary-sha256")
        if missing:
            parser.error(
                f"--bin requires explicit provenance: missing {', '.join(missing)}"
            )
    if not args.bin and (args.binary_revision or args.binary_tree or args.binary_sha256):
        parser.error("--binary-revision/--binary-tree/--binary-sha256 require --bin")

    plan = json.loads(PLAN_PATH.read_text(encoding="utf-8"))
    all_ids = [case["id"] for case in plan["cases"]]
    SUITES["all"] = list(all_ids)
    if args.case:
        selected_ids: list[str] = []
        for raw in args.case:
            if raw == "B":
                selected_ids.extend([cid for cid in all_ids if cid.startswith("B")])
            elif raw == "C":
                selected_ids.extend([cid for cid in all_ids if cid.startswith("C")])
            elif raw in all_ids:
                selected_ids.append(raw)
            else:
                parser.error(f"unknown case id: {raw}")
    else:
        selected_ids = list(SUITES[args.suite])
    selected_ids = [cid for cid in all_ids if cid in set(selected_ids)]
    cases = [case_entry(plan, cid) for cid in selected_ids]

    if args.list:
        for case in cases:
            print(f"{case['id']}\t{case.get('runner', 'pending')}\t{case['title']}")
            for syntax in case.get("syntax", []):
                print(f"  $ {syntax}")
        return 0
    if args.dry_run:
        print(f"dry-run: suite={args.suite} cases={','.join(selected_ids)}")
        for case in cases:
            print(f"dry-run: {case['id']} runner={case.get('runner', 'pending')} spec={case['spec']}")
        return 0

    provenance, provenance_errors = build_binary_provenance(
        args.bin,
        args.binary_revision,
        args.binary_tree,
        args.binary_sha256,
    )
    if provenance_errors:
        message = "binary provenance verification failed: " + "; ".join(provenance_errors)
        print(f"error: {message}", file=sys.stderr)
        failure = {
            "schema": 1,
            "suite": args.suite,
            "selected_cases": selected_ids,
            "status": "FAIL",
            "error": message,
            "workspace_revision": provenance["workspace_revision"],
            "workspace_revision_tree": provenance["workspace_revision_tree"],
            "binary_revision": provenance["binary_revision"],
            "binary_revision_tree": provenance["binary_revision_tree"],
            "binary_sha256": provenance["binary_sha256_actual"],
            "binary_provenance": provenance,
            "note": "Matrix evaluation did not run because binary provenance verification failed.",
        }
        if args.out:
            args.out.parent.mkdir(parents=True, exist_ok=True)
            args.out.write_text(json.dumps(failure, indent=2) + "\n", encoding="utf-8")
        return 2

    feature_set = args.feature_set
    if feature_set == "auto":
        ok, _ = detect_cli(args.bin)
        feature_set = "local-signaling (probed)" if ok else "default-features or feature-on binary without --signaling"

    tmp = Path(tempfile.mkdtemp(prefix="mxcat-local-matrix-"))
    os.chmod(tmp, 0o700)
    fixture: Path | None = None
    generated_fixture: Path | None = None
    results: list[dict[str, Any]] = []
    cleanup_code = 0
    try:
        if args.fixture:
            fixture = args.fixture.resolve()
            if not fixture.is_dir():
                print(f"error: fixture directory not found: {fixture}", file=sys.stderr)
                return 2
        else:
            needs_fixture = any(case.get("id") in {
                "A2", "L01", "L04", "L07", "MDNS", "OFF1"
            } for case in cases)
            if needs_fixture:
                generated_fixture = tmp / "fixture"
                generated = run_cmd(
                    [str(GENERATOR), "--out", str(generated_fixture)],
                    timeout=60.0,
                )
                if generated.returncode != 0:
                    print(f"error: fixture generation failed: {first_line(generated.stderr or generated.stdout)}", file=sys.stderr)
                    return 1
                fixture = generated_fixture

        for case in cases:
            result = dispatch(case, args, fixture, tmp)
            results.append(result)
            if result["status"] == "PASS":
                print(f"PASS: {result['case']} - {result['reason']}")
            elif result["status"] == "FAIL":
                print(f"FAIL: {result['case']} - {result['reason']}", file=sys.stderr)
            else:
                print(f"SKIP: {result['case']} - {result['reason']}")

        counts = {status: sum(1 for item in results if item["status"] == status) for status in ("PASS", "FAIL", "SKIP")}
        report = {
            "schema": 1,
            "suite": args.suite,
            "selected_cases": selected_ids,
            "summary": counts,
            "workspace_revision": provenance["workspace_revision"],
            "workspace_revision_tree": provenance["workspace_revision_tree"],
            "binary_revision": provenance["binary_revision"],
            "binary_revision_tree": provenance["binary_revision_tree"],
            "binary_sha256": provenance["binary_sha256_actual"],
            "binary_sha256_expected": provenance["binary_sha256_expected"],
            "binary_provenance": provenance,
            "binary_off_sha256": binary_sha256(args.bin_off),
            "feature_set": feature_set,
            "os": platform.platform(),
            "tool_versions": tool_versions(),
            "host_capability_facts": plan.get("host_capability_facts", {}),
            "results": results,
        }
        if args.out:
            args.out.parent.mkdir(parents=True, exist_ok=True)
            args.out.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
        print(f"SUMMARY: PASS={counts['PASS']} FAIL={counts['FAIL']} SKIP={counts['SKIP']}")
        cleanup_code = 1 if counts["FAIL"] else 0
        return cleanup_code
    finally:
        if generated_fixture is not None:
            try:
                run_cmd([str(CLEANUP), str(generated_fixture)], timeout=20.0)
            except (OSError, subprocess.TimeoutExpired):
                pass
        if args.keep_temp:
            print(f"kept temporary directory: {tmp}", file=sys.stderr)
        else:
            shutil.rmtree(tmp, ignore_errors=True)


if __name__ == "__main__":
    raise SystemExit(main())
