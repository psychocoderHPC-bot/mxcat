#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 mxcat contributors
# SPDX-License-Identifier: MPL-2.0
"""Deterministic self-tests for the local-signaling Python test harness.

Uses fake binaries and loopback sockets only. It does not require an mxcat
build, Rust compilation, or privileged networking.
"""

from __future__ import annotations

import argparse
import ast
import contextlib
import errno
import io
import hashlib
import importlib.util
import json
import os
import shutil
import signal
import socket
import subprocess
import sys
import tempfile
import time
from pathlib import Path
from typing import Any
from unittest import mock

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))

import a1_tcp_preflight  # noqa: E402
import harness_common  # noqa: E402
import run_matrix  # noqa: E402


def write_executable(path: Path, content: str) -> Path:
    path.write_text(content, encoding="utf-8")
    path.chmod(0o755)
    return path


def load_feature_off_module() -> Any:
    spec = importlib.util.spec_from_file_location(
        "feature_off_rejection", HERE / "feature-off-rejection.py"
    )
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def pid_alive(pid: int) -> bool:
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return False
    except PermissionError:
        return True
    try:
        state = Path(f"/proc/{pid}/stat").read_text(encoding="utf-8").split()[2]
    except (OSError, IndexError):
        return False
    return state != "Z"


def wait_pid_dead(pid: int, timeout: float = 3.0) -> bool:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if not pid_alive(pid):
            return True
        time.sleep(0.05)
    return not pid_alive(pid)


def test_parse_signal_port() -> list[str]:
    errors: list[str] = []
    cases: list[tuple[Any, int | None]] = [
        (19000, 19000),
        (0, None),
        (65536, None),
        (True, None),
        ("19000", 19000),
        ("127.0.0.1:19000", 19000),
        ("[::1]:19000", 19000),
        ("tcp://[::1]:19000", 19000),
        ("127.0.0.1:0", None),
        ("127.0.0.1:70000", None),
        ("foobar", None),
        ({"port": 19000}, 19000),
        ({"port": "19000"}, 19000),
        ({"endpoint": "127.0.0.1:19000"}, 19000),
        ({"bind": "[::1]:19000"}, 19000),
        ({"local": "127.0.0.1:19000"}, 19000),
        ({"local": {"bind": "[::1]:19000"}}, 19000),
    ]
    for value, expected in cases:
        actual = run_matrix.parse_signal_port(value)
        if actual != expected:
            errors.append(f"parse_signal_port({value!r})={actual!r}, expected {expected!r}")
    for obj in (
        {"signaling_endpoint": "127.0.0.1:19000"},
        {"signal": {"endpoint": "[::1]:19000"}},
    ):
        actual = run_matrix.find_signal_port(obj)
        if actual != 19000:
            errors.append(f"find_signal_port({obj!r})={actual!r}, expected 19000")
    return errors


def test_state_leak_helpers() -> list[str]:
    errors: list[str] = []
    feature_off = load_feature_off_module()
    if feature_off.state_leaks is not harness_common.state_leaks:
        errors.append("feature-off-rejection.py does not share harness_common.state_leaks")
    with tempfile.TemporaryDirectory(prefix="mxcat-state-leak-selftest-") as raw:
        root = Path(raw) / "profile"
        for name in harness_common.FORBIDDEN_STATE_NAMES:
            sub = root / "state" if name.endswith((".json", ".enc", ".revoked")) else root / "run"
            sub.mkdir(parents=True, exist_ok=True)
            (sub / name).write_text("", encoding="utf-8")
        leaks = harness_common.state_leaks(root)
        if len(leaks) != len(harness_common.FORBIDDEN_STATE_NAMES):
            errors.append(f"complete state_leaks returned {leaks!r}")
        matrix_leaks = harness_common.state_leaks(root, harness_common.MATRIX_STATE_NAMES)
        if any(Path(path).name in {"daemon.sock", "daemon.lock"} for path in matrix_leaks):
            errors.append(f"MATRIX_STATE_NAMES unexpectedly included daemon files: {matrix_leaks!r}")
        if len(matrix_leaks) != len(harness_common.MATRIX_STATE_NAMES):
            errors.append(f"MATRIX_STATE_NAMES leaks returned {matrix_leaks!r}")
    return errors


def test_binary_provenance() -> list[str]:
    errors: list[str] = []
    workspace_rev = "1" * 40
    workspace_tree = "2" * 40
    old_rev = "3" * 40
    old_tree = "4" * 40
    with tempfile.TemporaryDirectory(prefix="mxcat-provenance-selftest-") as raw:
        tmp = Path(raw)
        binary = write_executable(
            tmp / "mxcat-fake",
            "#!/usr/bin/env bash\nexit 0\n",
        )
        sha = hashlib.sha256(binary.read_bytes()).hexdigest()
        original = (
            run_matrix.git_revision,
            run_matrix.git_tree,
            run_matrix.resolve_git_tree,
        )
        try:
            run_matrix.git_revision = lambda: workspace_rev
            run_matrix.git_tree = lambda: workspace_tree
            run_matrix.resolve_git_tree = lambda revision: (
                workspace_tree if revision == workspace_rev else old_tree
            )
            provenance, reasons = run_matrix.build_binary_provenance(
                binary, workspace_rev, workspace_tree, sha
            )
            if (
                reasons
                or provenance["status"] != "VERIFIED"
                or provenance["revision_matches_workspace"] is not True
                or provenance["tree_matches_workspace"] is not True
            ):
                errors.append("matching binary provenance did not verify")
            stale, stale_reasons = run_matrix.build_binary_provenance(
                binary, old_rev, old_tree, sha
            )
            stale_text = " ".join(stale_reasons)
            if (
                stale["status"] != "MISMATCH"
                or stale["sha256_matches"] is not True
                or stale["revision_matches_workspace"] is not False
                or stale["tree_matches_workspace"] is not False
                or "does not match workspace revision" not in stale_text
                or "does not match workspace tree" not in stale_text
            ):
                errors.append("stale binary revision/tree with matching hash was not rejected")
            if run_matrix.build_binary_provenance(
                binary, workspace_rev, workspace_tree, "0" * 64
            )[1] == []:
                errors.append("binary SHA-256 mismatch was accepted")
            if run_matrix.build_binary_provenance(
                binary, workspace_rev, old_tree, sha
            )[1] == []:
                errors.append("binary tree mismatch against revision was accepted")
        finally:
            (
                run_matrix.git_revision,
                run_matrix.git_tree,
                run_matrix.resolve_git_tree,
            ) = original

        missing = subprocess.run(
            [sys.executable, str(run_matrix.__file__), "--suite", "base", "--bin", str(binary)],
            stdin=subprocess.DEVNULL,
            text=True,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            timeout=15.0,
            check=False,
        )
        if missing.returncode == 0 or "requires explicit provenance" not in missing.stderr:
            errors.append("--bin without explicit provenance flags was not rejected")

        stale_out = tmp / "stale.json"
        stale_run = subprocess.run(
            [
                sys.executable,
                str(run_matrix.__file__),
                "--suite",
                "base",
                "--bin",
                str(binary),
                "--binary-revision",
                old_rev,
                "--binary-tree",
                old_tree,
                "--binary-sha256",
                sha,
                "--out",
                str(stale_out),
            ],
            stdin=subprocess.DEVNULL,
            text=True,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            timeout=15.0,
            check=False,
        )
        if stale_run.returncode == 0:
            errors.append("stale binary provenance unexpectedly exited 0")
        elif not stale_out.is_file():
            errors.append("stale binary provenance failure did not write report")
        else:
            report = json.loads(stale_out.read_text(encoding="utf-8"))
            if (
                report.get("status") != "FAIL"
                or report.get("binary_revision") != old_rev
                or report.get("binary_provenance", {}).get("status") != "MISMATCH"
            ):
                errors.append("stale binary report did not record FAIL/MISMATCH provenance")
    return errors


def test_feature_off_fake_binaries() -> list[str]:
    errors: list[str] = []
    with tempfile.TemporaryDirectory(prefix="mxcat-off-fake-selftest-") as raw:
        tmp = Path(raw)
        fixture = tmp / "fixture"
        fixture.mkdir()
        good = write_executable(
            tmp / "mxcat-good",
            """#!/usr/bin/env python3
import json
import sys

args = sys.argv[1:]
if "--help" in args:
    print("Usage: mxcat [--profile NAME] listen|connect|discover")
    sys.exit(0)
if "memory" in args:
    event = {
        "schema": 1,
        "event": "error",
        "code": "INVALID_ARGUMENT",
        "message": "invalid value 'memory' for '--signaling <SIGNALING>'; memory is test-only",
        "recovery": "Use direct or mdns",
        "exit_status": 2,
    }
    print(json.dumps(event), file=sys.stderr)
    sys.exit(2)
event = {
    "schema": 1,
    "event": "error",
    "code": "LOCAL_SIGNALING_UNSUPPORTED",
    "message": "local signaling is not enabled in this mxcat build; rebuild with the `local-signaling` Cargo feature",
    "recovery": "Rebuild with --features local-signaling",
    "exit_status": 10,
}
print(json.dumps(event), file=sys.stderr)
sys.exit(10)
""",
        )
        good_out = tmp / "good.json"
        good_run = subprocess.run(
            [
                sys.executable,
                str(HERE / "feature-off-rejection.py"),
                "--bin",
                str(good),
                "--fixture",
                str(fixture),
                "--out",
                str(good_out),
            ],
            text=True,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            timeout=30.0,
            check=False,
        )
        if good_run.returncode != 0:
            errors.append(
                f"feature-off good fake failed rc={good_run.returncode}: "
                f"{good_run.stderr.strip() or good_run.stdout.strip()}"
            )
        elif good_out.is_file():
            report = json.loads(good_out.read_text(encoding="utf-8"))
            if report.get("status") != "PASS":
                errors.append("feature-off good fake report was not PASS")
        else:
            errors.append("feature-off good fake did not write report")

        bad = write_executable(
            tmp / "mxcat-bad",
            """#!/usr/bin/env python3
import json
import sys

args = sys.argv[1:]
if "--help" in args:
    print("listen connect")
    sys.exit(0)
print("noise on stdout")
if "memory" in args:
    event = {
        "schema": 1,
        "event": "error",
        "code": "WRONG_CODE",
        "message": "invalid memory",
        "exit_status": 2,
    }
    print(json.dumps(event), file=sys.stderr)
    sys.exit(2)
event = {
    "schema": 1,
    "event": "error",
    "code": "INVALID_ARGUMENT",
    "message": "invalid signaling option",
    "recovery": "Use direct or mdns",
    "exit_status": 2,
}
print(json.dumps(event), file=sys.stderr)
sys.exit(2)
""",
        )
        bad_out = tmp / "bad.json"
        bad_run = subprocess.run(
            [
                sys.executable,
                str(HERE / "feature-off-rejection.py"),
                "--bin",
                str(bad),
                "--fixture",
                str(fixture),
                "--out",
                str(bad_out),
            ],
            text=True,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            timeout=30.0,
            check=False,
        )
        if bad_run.returncode == 0:
            errors.append("feature-off permissive fake binary unexpectedly passed")
        if not bad_out.is_file():
            errors.append("feature-off permissive fake did not write report")
        else:
            bad_report = json.loads(bad_out.read_text(encoding="utf-8"))
            if bad_report.get("status") != "FAIL":
                errors.append("feature-off permissive fake report was not FAIL")
            failure_texts = [
                failure
                for item in bad_report.get("results", [])
                if isinstance(item, dict)
                for failure in item.get("failures", [])
                if isinstance(failure, str)
            ]
            if not any(
                "expected error code LOCAL_SIGNALING_UNSUPPORTED" in text
                for text in failure_texts
            ):
                errors.append(
                    "feature-off regression report did not record missing exact error code in failures"
                )
    return errors


def fake_mdns_binary(path: Path) -> Path:
    return write_executable(
        path,
        """#!/usr/bin/env python3
import sys

args = sys.argv[1:]
if "listen" in args and "--help" in args:
    print("listen --signaling direct|mdns")
    sys.exit(0)
if "discover" in args and "--help" in args:
    print("discover --signaling --signal-interface")
    sys.exit(0)
sys.exit(0)
""",
    )


def test_mdns_preflight_failures() -> list[str]:
    errors: list[str] = []
    binary = None
    with tempfile.TemporaryDirectory(prefix="mxcat-mdns-preflight-selftest-") as raw:
        tmp = Path(raw)
        feature_bin = fake_mdns_binary(tmp / "mxcat-mdns")
        real_preflight = run_matrix.MDNS_PREFLIGHT
        try:
            cases = [
                (
                    "nonzero",
                    """#!/usr/bin/env python3
import sys
print("preflight exploded", file=sys.stderr)
sys.exit(2)
""",
                    "FAIL",
                    "exited 2",
                ),
                (
                    "malformed",
                    """#!/usr/bin/env python3
import sys
out = sys.argv[sys.argv.index("--out") + 1]
open(out, "w", encoding="utf-8").write("{not-json")
sys.exit(0)
""",
                    "FAIL",
                    "invalid JSON",
                ),
                (
                    "missing",
                    """#!/usr/bin/env python3
import sys
sys.exit(0)
""",
                    "FAIL",
                    "did not write",
                ),
                (
                    "timeout",
                    """#!/usr/bin/env python3
import time
time.sleep(5)
""",
                    "FAIL",
                    "timed out",
                ),
            ]
            for name, body, expected_status, reason_token in cases:
                case_dir = tmp / name
                case_dir.mkdir()
                script = write_executable(case_dir / "preflight.py", body)
                run_matrix.MDNS_PREFLIGHT = script
                if name == "timeout":
                    preflight, error = run_matrix.load_mdns_preflight(case_dir, timeout=0.3)
                    if preflight is not None or reason_token not in error:
                        errors.append(f"mdns timeout helper returned {preflight!r}, {error!r}")
                    continue
                status, reason, _ = run_matrix.run_mdns(binary, None, case_dir, False, argparse.Namespace())
                if status != expected_status or reason_token.lower() not in reason.lower():
                    errors.append(f"mdns {name} returned {status}, {reason!r}")

            unavailable_dir = tmp / "unavailable"
            unavailable_dir.mkdir()
            run_matrix.MDNS_PREFLIGHT = write_executable(
                unavailable_dir / "preflight.py",
                """#!/usr/bin/env python3
import json
import sys
out = sys.argv[sys.argv.index("--out") + 1]
json.dump({"available": False, "reason": "no eligible interface"}, open(out, "w"))
print("SKIP: mDNS preflight: no eligible interface")
""",
            )
            unavailable_bin = fake_mdns_binary(tmp / "mxcat-mdns-unavailable")
            status, reason, evidence = run_matrix.run_mdns(
                unavailable_bin, tmp, unavailable_dir, True, argparse.Namespace()
            )
            if (
                status != "SKIP"
                or not reason.startswith("mDNS socket/interface unavailable")
                or "no eligible interface" not in reason
                or not isinstance(evidence, dict)
                or evidence.get("available") is not False
            ):
                errors.append(
                    f"mdns valid unavailable returned {status}, {reason!r}, {evidence!r}"
                )

            missing_selected_dir = tmp / "missing-selected"
            missing_selected_dir.mkdir()
            run_matrix.MDNS_PREFLIGHT = write_executable(
                missing_selected_dir / "preflight.py",
                """#!/usr/bin/env python3
import json
import sys
out = sys.argv[sys.argv.index("--out") + 1]
json.dump({"available": True, "reason": "ok"}, open(out, "w"))
""",
            )
            status, reason, _ = run_matrix.run_mdns(
                feature_bin, tmp, missing_selected_dir, True, argparse.Namespace()
            )
            if status != "FAIL" or "selected interface" not in reason:
                errors.append(f"mdns available without selected returned {status}, {reason!r}")
        finally:
            run_matrix.MDNS_PREFLIGHT = real_preflight
    return errors


def test_run_profile_and_stop_listener_cleanup() -> list[str]:
    errors: list[str] = []
    with tempfile.TemporaryDirectory(prefix="mxcat-process-group-selftest-") as raw:
        tmp = Path(raw)
        fake = write_executable(
            tmp / "mxcat-spawn",
            """#!/usr/bin/env python3
import os
import subprocess
import sys
import time

args = sys.argv[1:]
if "stop" in args:
    sys.exit(0)
child = subprocess.Popen(
    [sys.executable, "-c", "import time; time.sleep(60)"],
    stdin=subprocess.DEVNULL,
    stdout=subprocess.DEVNULL,
    stderr=subprocess.DEVNULL,
)
detached = subprocess.Popen(
    [sys.executable, "-c", "import time; time.sleep(60)", "daemon"],
    stdin=subprocess.DEVNULL,
    stdout=subprocess.DEVNULL,
    stderr=subprocess.DEVNULL,
    start_new_session=True,
)
with open(os.path.join(os.environ["TMPDIR"], "child.pid"), "w", encoding="utf-8") as handle:
    handle.write(str(child.pid))
with open(os.path.join(os.environ["TMPDIR"], "daemon.pid"), "w", encoding="utf-8") as handle:
    handle.write(str(detached.pid))
if "hang" in args:
    time.sleep(60)
sys.exit(8)
""",
        )
        root = run_matrix.make_profile_root(tmp, "profile-one")

        def observe_running() -> dict[str, Any]:
            observation: dict[str, Any] = {}
            for name in ("child", "daemon"):
                pid_file = root / "tmp" / f"{name}.pid"
                if pid_file.is_file():
                    observation[f"{name}_alive"] = pid_alive(
                        int(pid_file.read_text(encoding="utf-8"))
                    )
            return observation

        result = run_matrix.run_profile(
            fake,
            root,
            "lab-test",
            ["listen"],
            timeout=5.0,
            observe=observe_running,
            post_cleanup_observe=observe_running,
        )
        if result["returncode"] != 8:
            errors.append(f"run_profile fake returned {result!r}")
        pre_observed = result.get("pre_cleanup_observation") or {}
        if pre_observed.get("child_alive") is not True or pre_observed.get("daemon_alive") is not True:
            errors.append(
                f"run_profile pre-cleanup observation did not see live child/daemon: {pre_observed!r}"
            )
        post_observed = result.get("post_cleanup_observation") or {}
        if post_observed.get("child_alive") is not False or post_observed.get("daemon_alive") is not False:
            errors.append(
                f"run_profile post-cleanup observation did not confirm cleanup: {post_observed!r}"
            )
        pid_path = root / "tmp" / "child.pid"
        if not pid_path.is_file():
            errors.append("run_profile fake did not write child pid")
        else:
            child_pid = int(pid_path.read_text(encoding="utf-8"))
            if not wait_pid_dead(child_pid):
                errors.append("run_profile left auto-started process group child alive")
        daemon_path = root / "tmp" / "daemon.pid"
        if not daemon_path.is_file():
            errors.append("run_profile fake did not write detached daemon pid")
        else:
            daemon_pid = int(daemon_path.read_text(encoding="utf-8"))
            if not wait_pid_dead(daemon_pid):
                errors.append("run_profile left detached auto-started daemon alive")

        timeout_root = run_matrix.make_profile_root(tmp, "profile-timeout")
        began = time.monotonic()
        timeout_result = run_matrix.run_profile(fake, timeout_root, "lab-test", ["hang"], timeout=0.5)
        elapsed = time.monotonic() - began
        if not timeout_result["timed_out"]:
            errors.append("run_profile did not mark timeout")
        if elapsed > 8.0:
            errors.append(f"run_profile timeout cleanup took too long: {elapsed:.1f}s")
        timeout_pid_path = timeout_root / "tmp" / "child.pid"
        if timeout_pid_path.is_file():
            timeout_pid = int(timeout_pid_path.read_text(encoding="utf-8"))
            if not wait_pid_dead(timeout_pid):
                errors.append("run_profile timeout left process group child alive")
        timeout_daemon_path = timeout_root / "tmp" / "daemon.pid"
        if timeout_daemon_path.is_file():
            timeout_daemon = int(timeout_daemon_path.read_text(encoding="utf-8"))
            if not wait_pid_dead(timeout_daemon):
                errors.append("run_profile timeout left detached daemon alive")

        stop_root = run_matrix.make_profile_root(tmp, "profile-stop")
        proc, _, _, out_h, err_h = run_matrix.start_listener(
            fake, stop_root, "lab-test", ["daemon-like"], tmp / "logs-stop"
        )
        try:
            deadline = time.monotonic() + 3.0
            while proc.poll() is None and time.monotonic() < deadline:
                time.sleep(0.05)
            pid_path = stop_root / "tmp" / "child.pid"
            if not pid_path.is_file():
                errors.append("stop_listener fake did not write child pid")
            else:
                child_pid = int(pid_path.read_text(encoding="utf-8"))
                run_matrix.stop_listener(fake, stop_root, "lab-test", "foo", proc, [])
                if not wait_pid_dead(child_pid):
                    errors.append("stop_listener failed to kill saved process group after leader exit")
                daemon_path = stop_root / "tmp" / "daemon.pid"
                if daemon_path.is_file():
                    daemon_pid = int(daemon_path.read_text(encoding="utf-8"))
                    if not wait_pid_dead(daemon_pid):
                        errors.append("stop_listener failed to kill detached daemon after leader exit")
                else:
                    errors.append("stop_listener fake did not write detached daemon pid")
        finally:
            out_h.close()
            err_h.close()
    return errors



def test_observer_error_validation() -> list[str]:
    errors: list[str] = []
    clean = {
        "daemon_socket_live": False,
        "daemon_pids": [],
        "matrix_state_leaks": [],
    }
    if run_matrix.occupied_port_observation_failures(clean):
        errors.append("clean occupied-port observation was rejected")
    if not run_matrix.occupied_port_observation_failures(None):
        errors.append("missing occupied-port observation was treated as clean")
    error_observation = {"error": "RuntimeError: observer boom"}
    failures = run_matrix.occupied_port_observation_failures(error_observation)
    if not any("observation failed" in item for item in failures):
        errors.append(f"observer error observation was not rejected: {failures!r}")
    missing = run_matrix.occupied_port_observation_failures({"daemon_socket_live": False})
    if not any("missing key" in item for item in missing):
        errors.append(f"missing occupied-port observation keys were not rejected: {missing!r}")
    auto_started = {
        "daemon_socket_live": True,
        "daemon_pids": [123],
        "matrix_state_leaks": [],
    }
    if run_matrix.occupied_port_observation_failures(auto_started, "pre-cleanup"):
        errors.append("pre-cleanup auto-started daemon state was treated as a leak")
    pre_leak = dict(auto_started, matrix_state_leaks=["audit.json"])
    pre_leak_failures = run_matrix.occupied_port_observation_failures(pre_leak, "pre-cleanup")
    if len(pre_leak_failures) != 1 or not any(
        "pre-cleanup" in item and "Matrix state" in item for item in pre_leak_failures
    ):
        errors.append(
            f"pre-cleanup Matrix state leak was not reported with phase: {pre_leak_failures!r}"
        )
    if run_matrix.occupied_port_observation_failures(clean, "post-cleanup"):
        errors.append("clean post-cleanup occupied-port observation was rejected")
    post_leaks = {
        "daemon_socket_live": True,
        "daemon_pids": [123],
        "matrix_state_leaks": ["audit.json"],
    }
    post_failures = run_matrix.occupied_port_observation_failures(post_leaks, "post-cleanup")
    if len(post_failures) != 3 or not all(
        "post-cleanup" in item for item in post_failures
    ):
        errors.append(
            f"post-cleanup daemon/state leaks were not all reported with phase: {post_failures!r}"
        )

    with tempfile.TemporaryDirectory(prefix="mxcat-observer-error-selftest-") as raw:
        tmp = Path(raw)
        fake = write_executable(
            tmp / "mxcat-observer-fake",
            """#!/usr/bin/env python3
import sys
sys.exit(0)
""",
        )
        root = run_matrix.make_profile_root(tmp, "profile-observer-error")

        def broken_observer() -> dict[str, Any]:
            raise RuntimeError("observer boom")

        result = run_matrix.run_profile(
            fake, root, "lab-test", ["listen"], timeout=5.0, observe=broken_observer
        )
        observation = result.get("pre_cleanup_observation")
        if (
            not isinstance(observation, dict)
            or "observer boom" not in str(observation.get("error", ""))
        ):
            errors.append(f"run_profile did not record observer exception: {observation!r}")
        if not run_matrix.occupied_port_observation_failures(observation):
            errors.append("run_profile observer exception would allow a false PASS")
    return errors

def test_a1_alias_skip() -> list[str]:
    errors: list[str] = []

    class BindFailingSocket:
        def __init__(self, *_args: Any, **_kwargs: Any) -> None:
            pass

        def settimeout(self, _timeout: float) -> None:
            pass

        def bind(self, _address: tuple[str, int]) -> None:
            raise OSError(errno.EADDRNOTAVAIL, "Cannot assign requested address")

        def close(self) -> None:
            pass

    with mock.patch.object(a1_tcp_preflight.socket, "socket", BindFailingSocket):
        try:
            with a1_tcp_preflight.connect_from_source(("127.0.0.1", 19000), "127.0.0.2"):
                pass
        except a1_tcp_preflight.LoopbackAliasUnavailable as exc:
            if exc.source != "127.0.0.2":
                errors.append(f"alias exception source was {exc.source!r}")
        else:
            errors.append("bind failure did not raise LoopbackAliasUnavailable")

    with tempfile.TemporaryDirectory(prefix="mxcat-a1-selftest-") as raw:
        tmp = Path(raw)
        out = tmp / "a1.json"
        fake_error = OSError(errno.EADDRNOTAVAIL, "Cannot assign requested address")

        def raise_alias() -> list[str]:
            raise a1_tcp_preflight.LoopbackAliasUnavailable("127.0.0.2", fake_error)

        with (
            mock.patch.object(a1_tcp_preflight, "run_preflight", raise_alias),
            mock.patch.object(sys, "argv", ["a1_tcp_preflight.py", "--out", str(out)]),
        ):
            code = a1_tcp_preflight.main()
        if code != a1_tcp_preflight.SKIP_EXIT:
            errors.append(f"a1 main alias skip exit code was {code}, expected {a1_tcp_preflight.SKIP_EXIT}")
        if not out.is_file():
            errors.append("a1 main alias skip did not write JSON result")
        else:
            data = json.loads(out.read_text(encoding="utf-8"))
            if data.get("status") != "SKIP" or "127.0.0.2" not in data.get("reason", ""):
                errors.append(f"a1 skip JSON was {data!r}")

        fake_a1 = write_executable(
            tmp / "a1_fake.py",
            """#!/usr/bin/env python3
import json
import sys
out = sys.argv[sys.argv.index("--out") + 1]
json.dump({"case": "A1", "status": "SKIP", "reason": "loopback alias unavailable: 127.0.0.2", "python": "3", "platform": "p"}, open(out, "w"))
print("SKIP: A1 loopback alias unavailable: 127.0.0.2")
sys.exit(77)
""",
        )
        real_a1 = run_matrix.A1_SCRIPT
        try:
            run_matrix.A1_SCRIPT = fake_a1
            status, reason, evidence = run_matrix.run_a1(
                None, None, tmp, False, argparse.Namespace()
            )
        finally:
            run_matrix.A1_SCRIPT = real_a1
        if status != "SKIP" or "loopback alias unavailable" not in reason:
            errors.append(f"run_a1 did not propagate SKIP: {status}, {reason!r}, {evidence!r}")

        def check_a1_case(name: str, body: str, expected_status: str) -> None:
            fake = write_executable(tmp / f"a1_{name}.py", "#!/usr/bin/env python3\n" + body)
            case_tmp = tmp / f"a1_{name}"
            case_tmp.mkdir()
            try:
                run_matrix.A1_SCRIPT = fake
                got_status, got_reason, _ = run_matrix.run_a1(
                    None, None, case_tmp, False, argparse.Namespace()
                )
            finally:
                run_matrix.A1_SCRIPT = real_a1
            if got_status != expected_status:
                errors.append(f"run_a1 {name} returned {got_status}, expected {expected_status}: {got_reason!r}")

        check_a1_case(
            "exit0_no_json",
            "import sys\nsys.exit(0)\n",
            "FAIL",
        )
        check_a1_case(
            "exit0_skip_status",
            """import json
import sys
out = sys.argv[sys.argv.index("--out") + 1]
json.dump({"case": "A1", "status": "SKIP", "reason": "x", "python": "3", "platform": "p"}, open(out, "w"))
sys.exit(0)
""",
            "FAIL",
        )
        check_a1_case(
            "exit0_missing_metadata",
            """import json
import sys
out = sys.argv[sys.argv.index("--out") + 1]
json.dump({"case": "A1", "status": "PASS", "evidence": ["ok"]}, open(out, "w"))
sys.exit(0)
""",
            "FAIL",
        )
        check_a1_case(
            "exit77_no_json",
            "import sys\nsys.exit(77)\n",
            "FAIL",
        )
        check_a1_case(
            "exit0_valid_pass",
            """import json
import sys
out = sys.argv[sys.argv.index("--out") + 1]
json.dump({"case": "A1", "status": "PASS", "evidence": ["listener=127.0.0.1:1"], "python": "3", "platform": "p"}, open(out, "w"))
sys.exit(0)
""",
            "PASS",
        )
    return errors


def assert_fixture_partial_clean(lab: Path) -> list[str]:
    errors: list[str] = []
    if list(lab.rglob("ca.key")):
        errors.append("fixture cleanup left a ca.key file")
    for pattern in ("*.csr", "*.srl"):
        if list(lab.rglob(pattern)):
            errors.append(f"fixture cleanup left {pattern} files")
    if list(lab.rglob("extensions")):
        errors.append("fixture cleanup left extensions files")
    for leftover in (".wrong-ca", ".expired-ca"):
        if any(path.name == leftover for path in lab.rglob(leftover)):
            errors.append(f"fixture cleanup left {leftover} directory")
    return errors


def test_generate_fixture_cleanup() -> list[str]:
    errors: list[str] = []
    real_openssl = shutil.which("openssl")
    if real_openssl is None:
        return ["openssl not available for fixture cleanup self-test"]
    with tempfile.TemporaryDirectory(prefix="mxcat-fixture-cleanup-selftest-") as raw:
        tmp = Path(raw)
        fakebin = tmp / "bin"
        fakebin.mkdir()
        wrapper = write_executable(
            fakebin / "openssl",
            f"""#!/usr/bin/env bash
if [[ "$*" == *"-newkey"* && "$*" != *"-x509"* ]]; then
  if [[ -n "${{MXCAT_TEST_BLOCK_MARKER:-}}" ]]; then
    : >"$MXCAT_TEST_BLOCK_MARKER"
    sleep 30
  fi
  printf 'injected openssl failure\\n' >&2
  exit 1
fi
exec {real_openssl!r} "$@"
""",
        )
        env = os.environ.copy()
        env["PATH"] = f"{fakebin}:{env.get('PATH', '')}"

        fail_lab = tmp / "fail-lab"
        fail = subprocess.run(
            [str(HERE / "generate-fixture.sh"), "--out", str(fail_lab)],
            env=env,
            text=True,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            timeout=20.0,
            check=False,
        )
        if fail.returncode == 0:
            errors.append("generate-fixture.sh injected failure unexpectedly succeeded")
        errors.extend(assert_fixture_partial_clean(fail_lab))

        marker = tmp / "blocked.marker"
        term_lab = tmp / "term-lab"
        term_env = env.copy()
        term_env["MXCAT_TEST_BLOCK_MARKER"] = str(marker)
        proc = subprocess.Popen(
            [str(HERE / "generate-fixture.sh"), "--out", str(term_lab)],
            env=term_env,
            text=True,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            start_new_session=True,
        )
        try:
            deadline = time.monotonic() + 8.0
            while not marker.exists() and time.monotonic() < deadline:
                time.sleep(0.05)
            if not marker.exists():
                errors.append("generate-fixture.sh TERM test never reached injected block")
            else:
                os.killpg(proc.pid, signal.SIGTERM)
            try:
                proc.communicate(timeout=8.0)
            except subprocess.TimeoutExpired:
                os.killpg(proc.pid, signal.SIGKILL)
                proc.communicate()
                errors.append("generate-fixture.sh TERM cleanup did not exit")
        finally:
            if proc.poll() is None:
                os.killpg(proc.pid, signal.SIGKILL)
                proc.wait(timeout=3.0)
        if proc.returncode == 0:
            errors.append("generate-fixture.sh TERM test unexpectedly succeeded")
        errors.extend(assert_fixture_partial_clean(term_lab))

        success_lab = tmp / "success-lab"
        success = subprocess.run(
            [str(HERE / "generate-fixture.sh"), "--out", str(success_lab)],
            text=True,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            timeout=30.0,
            check=False,
        )
        if success.returncode != 0:
            errors.append(f"generate-fixture.sh success failed: {success.stderr.strip()}")
        else:
            errors.extend(assert_fixture_partial_clean(success_lab))
    return errors


def test_start_listener_retry() -> list[str]:
    errors: list[str] = []
    with tempfile.TemporaryDirectory(prefix="mxcat-listener-retry-selftest-") as raw:
        tmp = Path(raw)
        fake = write_executable(
            tmp / "mxcat-fake-listener",
            """#!/usr/bin/env python3
import json
import os
import socket
import sys
import time

args = sys.argv[1:]
profile = None
rest = []
index = 0
while index < len(args):
    arg = args[index]
    if arg == "--profile":
        profile = args[index + 1]
        index += 2
        continue
    if arg.startswith("--profile="):
        profile = arg.split("=", 1)[1]
        index += 1
        continue
    if arg == "--json":
        index += 1
        continue
    rest.append(arg)
    index += 1
command = rest[0] if rest else ""
state_dir = os.environ["XDG_STATE_HOME"]
state_path = os.path.join(state_dir, f"fake-state-{profile}.json")
if command == "stop":
    sys.exit(0)
if command == "status":
    try:
        with open(state_path, encoding="utf-8") as handle:
            state = json.load(handle)
    except OSError:
        sys.exit(1)
    print(json.dumps({"schema": 1, "event": "status", "signaling_endpoint": f"127.0.0.1:{state['signal_port']}"}))
    sys.exit(0)
if command != "listen":
    sys.exit(2)
try:
    bind = rest[rest.index("--signal-bind") + 1]
except (ValueError, IndexError):
    sys.exit(2)
host, raw_port = bind.rsplit(":", 1)
port = int(raw_port)
sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
try:
    sock.bind((host, port))
    sock.listen(1)
except OSError as exc:
    event = {
        "schema": 1,
        "event": "error",
        "code": "ADDRESS_IN_USE",
        "message": f"bind {bind}: Address already in use ({exc})",
        "recovery": "Choose a free loopback port",
        "exit_status": 8,
    }
    print(json.dumps(event), file=sys.stderr)
    sys.exit(8)
runtime_dir = os.path.join(os.environ["XDG_RUNTIME_DIR"], "mxcat", profile or "default")
os.makedirs(runtime_dir, exist_ok=True)
with open(os.path.join(runtime_dir, "daemon.sock"), "w", encoding="utf-8") as handle:
    handle.write("")
os.makedirs(state_dir, exist_ok=True)
with open(state_path, "w", encoding="utf-8") as handle:
    json.dump({"signal_port": port}, handle)
print(json.dumps({"schema": 1, "event": "ready", "service": "foo", "signaling_endpoint": bind}), flush=True)
while True:
    time.sleep(1)
""",
        )
        occupied = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        occupied.bind(("127.0.0.1", 0))
        occupied.listen(1)
        occupied_port = occupied.getsockname()[1]
        try:
            free_port = run_matrix.free_loopback_port()
            while free_port == occupied_port:
                free_port = run_matrix.free_loopback_port()
            ports = iter([occupied_port, free_port])
            calls: list[int] = []

            def port_factory() -> int:
                port = next(ports)
                calls.append(port)
                return port

            root = run_matrix.make_profile_root(tmp, "profile")
            started = run_matrix.start_listener_retry(
                fake,
                root,
                "lab-a",
                "foo",
                lambda port: [
                    "listen", "foo", "-p", "18080", "--signaling", "direct",
                    "--signal-bind", f"127.0.0.1:{port}", "--json",
                ],
                tmp / "logs",
                timeout=5.0,
                attempts=3,
                port_factory=port_factory,
            )
            try:
                if started["error"]:
                    errors.append(f"start_listener_retry failed: {started['error']}")
                if calls != [occupied_port, free_port]:
                    errors.append(f"start_listener_retry port attempts were {calls!r}")
                if started["signal_port"] != free_port or started["port"] != free_port:
                    errors.append(
                        f"start_listener_retry used ports {started['signal_port']!r}/{started['port']!r}, expected {free_port}"
                    )
            finally:
                if started["proc"] is not None:
                    run_matrix.stop_listener(
                        fake, root, "lab-a", "foo", started["proc"], started["handles"]
                    )
            probe = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            try:
                probe.bind(("127.0.0.1", free_port))
            except OSError as exc:
                errors.append(f"listener retry left port {free_port} bound: {exc}")
            finally:
                probe.close()
        finally:
            occupied.close()
    return errors



def test_a1_explicit_checks() -> list[str]:
    errors: list[str] = []
    source = (HERE / "a1_tcp_preflight.py").read_text(encoding="utf-8")
    tree = ast.parse(source)
    asserts = [node for node in ast.walk(tree) if isinstance(node, ast.Assert)]
    if asserts:
        errors.append(
            f"a1_tcp_preflight.py uses {len(asserts)} assert statement(s) disabled by python -O"
        )
    run_preflight = next(
        (
            node
            for node in tree.body
            if isinstance(node, ast.FunctionDef) and node.name == "run_preflight"
        ),
        None,
    )
    if run_preflight is None:
        errors.append("a1_tcp_preflight.py lacks run_preflight")
    elif not any(isinstance(node, ast.Raise) for node in ast.walk(run_preflight)):
        errors.append("a1 run_preflight has no explicit raise checks")
    return errors


def test_run_matrix_report_validation() -> list[str]:
    errors: list[str] = []
    with tempfile.TemporaryDirectory(prefix="mxcat-matrix-report-selftest-") as raw:
        tmp = Path(raw)

        def reporter(name: str, status: str, exit_code: int) -> Path:
            return write_executable(
                tmp / name,
                f"""#!/usr/bin/env python3
import json
import sys

out = sys.argv[sys.argv.index("--out") + 1]
json.dump(
    {{
        "status": {status!r},
        "reason": "fake",
        "checks": {{"fixture": "PASS"}},
        "results": [],
        "case": "A1",
        "python": "3",
        "platform": "p",
        "evidence": ["ok"],
    }},
    open(out, "w", encoding="utf-8"),
)
sys.exit({exit_code})
""",
            )

        fake_bin_off = write_executable(tmp / "mxcat-off", "#!/usr/bin/env bash\nexit 0\n")
        args = argparse.Namespace(bin_off=fake_bin_off)
        real_fixture = run_matrix.FIXTURE_SELFTEST
        real_a1 = run_matrix.A1_SCRIPT
        real_off1 = run_matrix.FEATURE_OFF_SCRIPT
        try:
            run_matrix.FIXTURE_SELFTEST = reporter("fixture-pass-0.py", "PASS", 0)
            status, reason, _ = run_matrix.run_fixture(None, None, tmp, False, argparse.Namespace())
            if status != "PASS":
                errors.append(f"fixture exit 0 + PASS report returned {status}, {reason!r}")
            run_matrix.FIXTURE_SELFTEST = reporter("fixture-pass-1.py", "PASS", 1)
            status, reason, _ = run_matrix.run_fixture(None, None, tmp, False, argparse.Namespace())
            if status != "FAIL":
                errors.append(f"fixture exit 1 + PASS report returned {status}, {reason!r}")

            run_matrix.A1_SCRIPT = reporter("a1-pass-0.py", "PASS", 0)
            status, reason, _ = run_matrix.run_a1(None, None, tmp, False, argparse.Namespace())
            if status != "PASS":
                errors.append(f"A1 exit 0 + PASS report returned {status}, {reason!r}")
            run_matrix.A1_SCRIPT = reporter("a1-fail-0.py", "FAIL", 0)
            status, reason, _ = run_matrix.run_a1(None, None, tmp, False, argparse.Namespace())
            if status != "FAIL":
                errors.append(f"A1 exit 0 + FAIL report returned {status}, {reason!r}")
            run_matrix.A1_SCRIPT = reporter("a1-pass-1.py", "PASS", 1)
            status, reason, _ = run_matrix.run_a1(None, None, tmp, False, argparse.Namespace())
            if status != "FAIL":
                errors.append(f"A1 exit 1 + PASS report returned {status}, {reason!r}")

            run_matrix.FEATURE_OFF_SCRIPT = reporter("off1-pass-0.py", "PASS", 0)
            status, reason, _ = run_matrix.run_off1(None, None, tmp, False, args)
            if status != "PASS":
                errors.append(f"OFF1 exit 0 + PASS report returned {status}, {reason!r}")
            run_matrix.FEATURE_OFF_SCRIPT = reporter("off1-pass-1.py", "PASS", 1)
            status, reason, _ = run_matrix.run_off1(None, None, tmp, False, args)
            if status != "FAIL":
                errors.append(f"OFF1 exit 1 + PASS report returned {status}, {reason!r}")
            run_matrix.FEATURE_OFF_SCRIPT = reporter("off1-fail-0.py", "FAIL", 0)
            status, reason, _ = run_matrix.run_off1(None, None, tmp, False, args)
            if status != "FAIL":
                errors.append(f"OFF1 exit 0 + FAIL report returned {status}, {reason!r}")
        finally:
            run_matrix.FIXTURE_SELFTEST = real_fixture
            run_matrix.A1_SCRIPT = real_a1
            run_matrix.FEATURE_OFF_SCRIPT = real_off1
    return errors


def test_runbook_preflight_only() -> list[str]:
    errors: list[str] = []
    real_prereq_b = run_matrix.runbook_prereq_b
    real_prereq_c = run_matrix.runbook_prereq_c
    real_run_cmd = run_matrix.run_cmd
    try:
        run_matrix.runbook_prereq_b = lambda binary: (True, "")
        run_matrix.runbook_prereq_c = lambda binary: (True, "")
        run_matrix.run_cmd = lambda cmd, env=None, timeout=20.0: subprocess.CompletedProcess(
            cmd, 0, "", ""
        )
        args = argparse.Namespace(enable_privileged=True, enable_podman=True)
        with tempfile.TemporaryDirectory(prefix="mxcat-runbook-selftest-") as raw:
            tmp = Path(raw)
            for label, handler in (
                ("B", run_matrix.run_runbook_b),
                ("C", run_matrix.run_runbook_c),
            ):
                status, reason, evidence = handler(None, None, tmp, False, args)
                if status != "SKIP" or "preflight-only" not in reason:
                    errors.append(
                        f"runbook {label} enabled preflight returned {status}, {reason!r}"
                    )
                if not isinstance(evidence, dict) or evidence.get("dispatch") != "not implemented":
                    errors.append(
                        f"runbook {label} did not record preflight-only evidence: {evidence!r}"
                    )

            run_matrix.run_cmd = lambda cmd, env=None, timeout=20.0: subprocess.CompletedProcess(
                cmd, 2, "", "namespace list denied"
            )
            status, reason, evidence = run_matrix.run_runbook_b(None, None, tmp, False, args)
            if status != "SKIP" or "preflight failed" not in reason or "exited 2" not in reason:
                errors.append(f"runbook B nonzero netns list returned {status}, {reason!r}")
            if (
                not isinstance(evidence, dict)
                or evidence.get("preflight") != "failed"
                or "exited 2" not in str(evidence.get("error", ""))
            ):
                errors.append(f"runbook B nonzero netns list evidence was {evidence!r}")

            def raise_oserror(cmd: list[str], env: dict[str, str] | None = None, timeout: float = 20.0) -> Any:
                raise OSError("ip unavailable")

            run_matrix.run_cmd = raise_oserror
            status, reason, evidence = run_matrix.run_runbook_b(None, None, tmp, False, args)
            if status != "SKIP" or "preflight failed" not in reason or "cannot list network namespaces" not in reason:
                errors.append(f"runbook B OSError netns list returned {status}, {reason!r}")
            if not isinstance(evidence, dict) or evidence.get("preflight") != "failed":
                errors.append(f"runbook B OSError netns list evidence was {evidence!r}")

            def raise_timeout(cmd: list[str], env: dict[str, str] | None = None, timeout: float = 20.0) -> Any:
                raise subprocess.TimeoutExpired(cmd, 5.0)

            run_matrix.run_cmd = raise_timeout
            status, reason, evidence = run_matrix.run_runbook_b(None, None, tmp, False, args)
            if status != "SKIP" or "preflight failed" not in reason or "cannot list network namespaces" not in reason:
                errors.append(f"runbook B timeout netns list returned {status}, {reason!r}")
            if not isinstance(evidence, dict) or evidence.get("preflight") != "failed":
                errors.append(f"runbook B timeout netns list evidence was {evidence!r}")

            run_matrix.runbook_prereq_b = lambda binary: (False, "missing sudo privilege")
            status, reason, evidence = run_matrix.run_runbook_b(None, None, tmp, False, args)
            if status != "SKIP" or "prerequisites unavailable" not in reason:
                errors.append(f"runbook B prereq failure returned {status}, {reason!r}")
            if not isinstance(evidence, dict) or evidence.get("preflight") != "failed":
                errors.append(f"runbook B prereq failure evidence was {evidence!r}")

            run_matrix.runbook_prereq_c = lambda binary: (False, "Podman is not installed")
            status, reason, evidence = run_matrix.run_runbook_c(None, None, tmp, False, args)
            if status != "SKIP" or "prerequisites unavailable" not in reason:
                errors.append(f"runbook C prereq failure returned {status}, {reason!r}")
            if not isinstance(evidence, dict) or evidence.get("preflight") != "failed":
                errors.append(f"runbook C prereq failure evidence was {evidence!r}")
    finally:
        run_matrix.runbook_prereq_b = real_prereq_b
        run_matrix.runbook_prereq_c = real_prereq_c
        run_matrix.run_cmd = real_run_cmd
    return errors


def test_feature_off_process_cleanup() -> list[str]:
    errors: list[str] = []
    feature_off = load_feature_off_module()
    with tempfile.TemporaryDirectory(prefix="mxcat-off-cleanup-selftest-") as raw:
        tmp = Path(raw)
        fixture = tmp / "fixture"
        fixture.mkdir()
        spawner = write_executable(
            tmp / "mxcat-spawner",
            """#!/usr/bin/env python3
import json
import os
import subprocess
import sys
import time

args = sys.argv[1:]
if "--help" in args:
    print("Usage: mxcat listen connect")
    sys.exit(0)
child = subprocess.Popen(
    [sys.executable, "-c", "import time; time.sleep(60)"],
    stdin=subprocess.DEVNULL,
    stdout=subprocess.DEVNULL,
    stderr=subprocess.DEVNULL,
)
detached = subprocess.Popen(
    [sys.executable, "-c", "import time; time.sleep(60)", "daemon"],
    stdin=subprocess.DEVNULL,
    stdout=subprocess.DEVNULL,
    stderr=subprocess.DEVNULL,
    start_new_session=True,
)
for name, pid in (("child.pid", child.pid), ("daemon.pid", detached.pid), ("leader.pid", os.getpid())):
    with open(os.path.join(os.environ["TMPDIR"], name), "w", encoding="utf-8") as handle:
        handle.write(str(pid))
if "hang" in args:
    time.sleep(60)
event = {
    "schema": 1,
    "event": "error",
    "code": "LOCAL_SIGNALING_UNSUPPORTED",
    "message": "local-signaling is disabled in this build",
    "recovery": "Rebuild with --features local-signaling",
    "exit_status": 10,
}
print(json.dumps(event), file=sys.stderr)
sys.exit(10)
""",
        )

        def check_pid_file(path: Path, label: str) -> None:
            if not path.is_file():
                errors.append(f"{label} pid file missing: {path.name}")
                return
            pid = int(path.read_text(encoding="utf-8"))
            if not wait_pid_dead(pid, timeout=4.0):
                errors.append(f"feature-off cleanup left {label} alive (pid {pid})")

        root = tmp / "root-normal"
        result = feature_off.run_command(
            spawner,
            fixture,
            root,
            ["listen"],
            "LOCAL_SIGNALING_UNSUPPORTED",
            10,
            "local-signaling",
            timeout=5.0,
        )
        if result["status"] != "FAIL":
            errors.append(f"feature-off spawner unexpectedly passed: {result!r}")
        failure_text = " ".join(result.get("failures", []))
        if "left daemon process" not in failure_text:
            errors.append(f"feature-off did not report daemon leak: {failure_text!r}")
        for name in ("child", "daemon", "leader"):
            check_pid_file(root / "tmp" / f"{name}.pid", name)

        timeout_root = tmp / "root-timeout"
        began = time.monotonic()
        timeout_result = feature_off.run_command(
            spawner,
            fixture,
            timeout_root,
            ["hang"],
            "LOCAL_SIGNALING_UNSUPPORTED",
            10,
            "local-signaling",
            timeout=1.2,
        )
        elapsed = time.monotonic() - began
        if elapsed > 8.0:
            errors.append(f"feature-off timeout cleanup took too long: {elapsed:.1f}s")
        if "command timed out" not in " ".join(timeout_result.get("failures", [])):
            errors.append(f"feature-off timeout was not reported: {timeout_result!r}")
        for name in ("child", "daemon", "leader"):
            check_pid_file(timeout_root / "tmp" / f"{name}.pid", f"timeout-{name}")

        record_dir = tmp / "help-pids"
        record_dir.mkdir()
        help_fake = write_executable(
            tmp / "mxcat-help-hang",
            f"""#!/usr/bin/env python3
import json
import os
import subprocess
import sys
import time

args = sys.argv[1:]
if "--help" in args:
    label = "listen" if "listen" in args else "connect" if "connect" in args else "help"
    record = {str(record_dir)!r}
    child = subprocess.Popen(
        [sys.executable, "-c", "import time; time.sleep(60)"],
        stdin=subprocess.DEVNULL,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    detached = subprocess.Popen(
        [sys.executable, "-c", "import time; time.sleep(60)", "daemon"],
        stdin=subprocess.DEVNULL,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
        start_new_session=True,
    )
    for suffix, pid in (("child", child.pid), ("daemon", detached.pid), ("leader", os.getpid())):
        with open(os.path.join(record, f"{{label}}-{{suffix}}.pid"), "w", encoding="utf-8") as handle:
            handle.write(str(pid))
    time.sleep(60)
if "memory" in args:
    event = {{
        "schema": 1,
        "event": "error",
        "code": "INVALID_ARGUMENT",
        "message": "invalid value 'memory' for '--signaling <SIGNALING>'; memory is test-only",
        "recovery": "Use direct or mdns",
        "exit_status": 2,
    }}
    print(json.dumps(event), file=sys.stderr)
    sys.exit(2)
event = {{
    "schema": 1,
    "event": "error",
    "code": "LOCAL_SIGNALING_UNSUPPORTED",
    "message": "local-signaling is disabled in this build",
    "recovery": "Rebuild with --features local-signaling",
    "exit_status": 10,
}}
print(json.dumps(event), file=sys.stderr)
sys.exit(10)
""",
        )
        help_out = tmp / "help-report.json"
        real_help_timeout = feature_off.HELP_TIMEOUT
        real_generator = feature_off.GENERATOR
        real_fixture_timeout = feature_off.FIXTURE_TIMEOUT
        try:
            feature_off.HELP_TIMEOUT = 1.2
            began = time.monotonic()
            with (
                mock.patch.object(
                    sys,
                    "argv",
                    [
                        "feature-off-rejection.py",
                        "--bin",
                        str(help_fake),
                        "--fixture",
                        str(fixture),
                        "--out",
                        str(help_out),
                    ],
                ),
                contextlib.redirect_stdout(io.StringIO()),
                contextlib.redirect_stderr(io.StringIO()),
            ):
                code = feature_off.main()
            elapsed = time.monotonic() - began
            if code != 1:
                errors.append(f"feature-off help timeout main exited {code}, expected 1")
            if elapsed > 10.0:
                errors.append(f"feature-off help timeout took too long: {elapsed:.1f}s")
            if not help_out.is_file():
                errors.append("feature-off help timeout did not write report")
            else:
                report = json.loads(help_out.read_text(encoding="utf-8"))
                help_item = next(
                    (item for item in report.get("results", []) if item.get("case") == "default-matrix-help"),
                    None,
                )
                if not isinstance(help_item, dict) or help_item.get("status") != "FAIL":
                    errors.append(f"feature-off help timeout report was {help_item!r}")
                elif "timed out" not in " ".join(help_item.get("failures", [])):
                    errors.append(f"feature-off help timeout failure unclear: {help_item!r}")
            for label in ("help", "listen", "connect"):
                for suffix in ("child", "daemon", "leader"):
                    check_pid_file(
                        record_dir / f"{label}-{suffix}.pid",
                        f"help-{label}-{suffix}",
                    )

            generator_child_record = tmp / "generator-child.pid"
            slow_generator = write_executable(
                tmp / "slow-generator.sh",
                f"""#!/usr/bin/env python3
import subprocess
import sys
import time

child = subprocess.Popen(
    [sys.executable, "-c", "import time; time.sleep(60)"],
    stdin=subprocess.DEVNULL,
    stdout=subprocess.DEVNULL,
    stderr=subprocess.DEVNULL,
)
with open({str(generator_child_record)!r}, "w", encoding="utf-8") as handle:
    handle.write(str(child.pid))
time.sleep(60)
""",
            )
            feature_off.GENERATOR = slow_generator
            feature_off.FIXTURE_TIMEOUT = 1.2
            err_capture = io.StringIO()
            started = time.monotonic()
            with (
                mock.patch.object(
                    sys,
                    "argv",
                    ["feature-off-rejection.py", "--bin", str(help_fake)],
                ),
                contextlib.redirect_stdout(io.StringIO()),
                contextlib.redirect_stderr(err_capture),
            ):
                gen_code = feature_off.main()
            gen_elapsed = time.monotonic() - started
            if gen_code != 1 or "timed out" not in err_capture.getvalue():
                errors.append(
                    f"fixture generation timeout returned {gen_code}: {err_capture.getvalue()!r}"
                )
            if gen_elapsed > 8.0:
                errors.append(f"fixture generation timeout took too long: {gen_elapsed:.1f}s")
            check_pid_file(generator_child_record, "generator-child")
        finally:
            feature_off.HELP_TIMEOUT = real_help_timeout
            feature_off.GENERATOR = real_generator
            feature_off.FIXTURE_TIMEOUT = real_fixture_timeout
    return errors

def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--out", type=Path, help="write a sanitized JSON result")
    args = parser.parse_args()

    tests = [
        ("parse_signal_port", test_parse_signal_port),
        ("binary_provenance", test_binary_provenance),
        ("state_leak_helpers", test_state_leak_helpers),
        ("feature_off_fake_binaries", test_feature_off_fake_binaries),
        ("mdns_preflight_failures", test_mdns_preflight_failures),
        ("run_profile_and_stop_listener_cleanup", test_run_profile_and_stop_listener_cleanup),
        ("observer_error_validation", test_observer_error_validation),
        ("a1_alias_skip", test_a1_alias_skip),
        ("a1_explicit_checks", test_a1_explicit_checks),
        ("run_matrix_report_validation", test_run_matrix_report_validation),
        ("runbook_preflight_only", test_runbook_preflight_only),
        ("feature_off_process_cleanup", test_feature_off_process_cleanup),
        ("generate_fixture_cleanup", test_generate_fixture_cleanup),
        ("start_listener_retry", test_start_listener_retry),
    ]
    results: dict[str, list[str]] = {}
    status = "PASS"
    for name, fn in tests:
        try:
            errors = fn()
        except Exception as exc:  # noqa: BLE001
            errors = [f"{type(exc).__name__}: {exc}"]
        results[name] = errors
        if errors:
            status = "FAIL"
            for error in errors:
                print(f"FAIL: {name}: {error}", file=sys.stderr)
        else:
            print(f"PASS: {name}")
    report = {"case": "HARNESS-SELFTEST", "status": status, "results": results}
    if args.out:
        args.out.parent.mkdir(parents=True, exist_ok=True)
        args.out.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    if status == "PASS":
        print("PASS: local-signaling harness self-tests")
        return 0
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
