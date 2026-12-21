#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 mxcat contributors
# SPDX-License-Identifier: MPL-2.0
"""Self-tests for scripts/check-deny-targets.py workflow parsing and fail-closed checks."""

from __future__ import annotations

import json
import subprocess
import sys
import tempfile
from pathlib import Path

SCRIPT = Path(__file__).resolve().parents[2] / "scripts" / "check-deny-targets.py"
DENY = """\
[graph]
targets = [
    "aarch64-linux-android",
    "aarch64-unknown-linux-gnu",
]
all-features = true
"""


def run_check(ci_text: str, deny_text: str = DENY) -> tuple[int, dict]:
    with tempfile.TemporaryDirectory(prefix="mxcat-deny-selftest-") as tmp:
        root = Path(tmp)
        ci = root / "ci.yml"
        deny = root / "deny.toml"
        ci.write_text(ci_text, encoding="utf-8")
        deny.write_text(deny_text, encoding="utf-8")
        result = subprocess.run(
            [sys.executable, str(SCRIPT), "--ci", str(ci), "--deny", str(deny)],
            check=False,
            capture_output=True,
            text=True,
        )
        if not result.stdout:
            raise AssertionError(f"no JSON output; stderr={result.stderr}")
        return result.returncode, json.loads(result.stdout)


def expect_pass(name: str, ci_text: str) -> None:
    code, result = run_check(ci_text)
    if code != 0 or result["status"] != "PASS":
        raise AssertionError(f"{name}: expected PASS, got code={code} result={result}")


def expect_fail(
    name: str,
    ci_text: str,
    *,
    deny_text: str = DENY,
    missing: list[str] | None = None,
    unresolved_contains: str | None = None,
) -> None:
    code, result = run_check(ci_text, deny_text)
    if code == 0 or result["status"] != "FAIL":
        raise AssertionError(f"{name}: expected FAIL, got code={code} result={result}")
    if missing is not None and result["missing_deny_targets"] != missing:
        raise AssertionError(
            f"{name}: missing_deny_targets={result['missing_deny_targets']}, expected {missing}"
        )
    if unresolved_contains is not None and not any(
        unresolved_contains in item for item in result["unresolved_targets"]
    ):
        raise AssertionError(
            f"{name}: unresolved_targets={result['unresolved_targets']} "
            f"does not contain {unresolved_contains!r}"
        )


def main() -> int:
    expect_pass(
        "quoted-and-inline targets",
        """\
jobs:
  check:
    steps:
      - run: cargo check --target "aarch64-linux-android"
      - run: cargo check --target='aarch64-unknown-linux-gnu'
      # cargo check --target commented-target
      - run: cargo check --target aarch64-unknown-linux-gnu # --target inline-comment
      - with:
          targets: "aarch64-linux-android"
""",
    )

    expect_pass(
        "workflow block targets declaration",
        """\
jobs:
  check:
    steps:
      - with:
          targets:
            - aarch64-linux-android
            - "aarch64-unknown-linux-gnu"
      - run: cargo check --target aarch64-linux-android
      # targets: commented-workflow-target
""",
    )

    expect_fail(
        "variable target fails closed",
        """\
jobs:
  check:
    steps:
      - run: cargo check --target "$TARGET_TRIPLE"
""",
        unresolved_contains="TARGET_TRIPLE",
    )

    expect_fail(
        "workflow expression target fails closed",
        """\
jobs:
  check:
    steps:
      - run: cargo check --target ${{ matrix.target }}
""",
        unresolved_contains="matrix.target",
    )

    expect_fail(
        "missing target value fails closed",
        """\
jobs:
  check:
    steps:
      - run: cargo check --target
""",
        unresolved_contains="<missing>",
    )

    for indicator in ("|", ">", "|-", ">-"):
        expect_fail(
            f"unsupported targets block scalar {indicator} fails closed",
            f"""\
jobs:
  check:
    steps:
      - with:
          targets: {indicator}
            aarch64-linux-android
""",
            unresolved_contains=indicator,
        )

    expect_fail(
        "empty target set fails closed",
        """\
jobs:
  check:
    steps:
      - run: cargo check --workspace
      # cargo check --target only-in-comment
""",
    )

    expect_fail(
        "comment target is ignored and real target must be denied",
        """\
jobs:
  check:
    steps:
      # - run: cargo check --target ignored-target
      - run: cargo check --target quoted-target
""",
        missing=["quoted-target"],
    )

    expect_fail(
        "all-features false fails",
        """\
jobs:
  check:
    steps:
      - run: cargo check --target aarch64-linux-android
""",
        deny_text=DENY.replace("all-features = true", "all-features = false"),
    )

    print("check-deny-targets selftest: PASS")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
