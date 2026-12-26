#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 mxcat contributors
# SPDX-License-Identifier: MPL-2.0
"""Check that CI's example step detects workspace member examples."""

from __future__ import annotations

import os
import re
import stat
import subprocess
import sys
import tempfile
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]
WORKFLOW = REPO_ROOT / ".github" / "workflows" / "ci.yml"


def extract_check_examples_step() -> str:
    text = WORKFLOW.read_text(encoding="utf-8")
    match = re.search(
        r"^      - name: Check examples\n        run: \|\n((?:          .*\n)+)",
        text,
        re.M,
    )
    if not match:
        raise SystemExit("ci-examples-selftest: Check examples step not found")
    lines = [line[10:] for line in match.group(1).splitlines()]
    script = "\n".join(lines) + "\n"
    if "cargo check --workspace --examples --locked" not in script:
        raise SystemExit(
            "ci-examples-selftest: Check examples step lacks workspace example check"
        )
    return script


def run_step(script: str, cwd: Path, stub_bin: Path) -> tuple[subprocess.CompletedProcess[str], str]:
    with tempfile.NamedTemporaryFile(delete=False) as log_handle:
        log_path = Path(log_handle.name)
    try:
        env = os.environ.copy()
        env["PATH"] = f"{stub_bin}:{env.get('PATH', '')}"
        env["STUB_CARGO_LOG"] = str(log_path)
        result = subprocess.run(
            ["bash", "-c", script],
            cwd=cwd,
            env=env,
            capture_output=True,
            text=True,
            check=False,
        )
        log = log_path.read_text(encoding="utf-8") if log_path.exists() else ""
    finally:
        log_path.unlink(missing_ok=True)
    return result, log


def main() -> int:
    script = extract_check_examples_step()
    with tempfile.TemporaryDirectory(prefix="mxcat-ci-examples-") as tmp:
        work = Path(tmp)
        stub_bin = work / "bin"
        stub_bin.mkdir()
        cargo = stub_bin / "cargo"
        cargo.write_text(
            "#!/usr/bin/env bash\n"
            "printf '%s\\n' \"$*\" >>\"$STUB_CARGO_LOG\"\n"
            "printf 'CARGO_CHECK_RAN\\n'\n",
            encoding="utf-8",
        )
        cargo.chmod(cargo.stat().st_mode | stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH)

        result, log = run_step(script, REPO_ROOT, stub_bin)
        if result.returncode != 0:
            raise SystemExit(
                "ci-examples-selftest: example step failed in repository:\n"
                f"stdout:\n{result.stdout}\nstderr:\n{result.stderr}"
            )
        if "CARGO_CHECK_RAN" not in result.stdout:
            raise SystemExit(
                "ci-examples-selftest: example step did not take cargo check branch:\n"
                f"stdout:\n{result.stdout}\nstderr:\n{result.stderr}"
            )
        if "crates/mxcat-cli/examples/mxcat-man.rs" not in result.stdout:
            raise SystemExit(
                "ci-examples-selftest: example step did not report workspace example:\n"
                f"stdout:\n{result.stdout}"
            )
        if log.strip() != "check --workspace --examples --locked":
            raise SystemExit(f"ci-examples-selftest: unexpected cargo invocation: {log!r}")

        empty = work / "empty"
        (empty / "target" / "examples").mkdir(parents=True)
        (empty / "target" / "examples" / "ignored.rs").write_text("fn main() {}\n", encoding="utf-8")
        (empty / ".git" / "examples").mkdir(parents=True)
        (empty / ".git" / "examples" / "ignored.rs").write_text("fn main() {}\n", encoding="utf-8")
        (empty / "crates").mkdir()
        result, log = run_step(script, empty, stub_bin)
        if result.returncode != 0:
            raise SystemExit(
                "ci-examples-selftest: example step failed without examples:\n"
                f"stdout:\n{result.stdout}\nstderr:\n{result.stderr}"
            )
        if "No Rust examples present yet." not in result.stdout:
            raise SystemExit(
                "ci-examples-selftest: example step did not report missing examples:\n"
                f"stdout:\n{result.stdout}"
            )
        if log or "CARGO_CHECK_RAN" in result.stdout:
            raise SystemExit(
                "ci-examples-selftest: example step ran cargo without Rust examples"
            )
    print("ci-examples-selftest: PASS")
    return 0


if __name__ == "__main__":
    sys.exit(main())
