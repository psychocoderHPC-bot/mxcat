#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 mxcat contributors
# SPDX-License-Identifier: MPL-2.0
"""Self-tests for 2FA disposable-fixture cleanup safety guards.

Exercises marker-content validation, symlinked marker files, symlink targets
(including trailing slashes), filesystem root, repository root, ancestor
directories containing the repository, and cleanup invoked through a symlinked
repository path. Uses temporary directories and synthetic marker text only.
"""

from __future__ import annotations

import argparse
import shutil
import subprocess
import tempfile
from pathlib import Path
from typing import Any

HERE = Path(__file__).resolve().parent
SCRIPT = HERE / "cleanup-fixtures.sh"
MARKER_TEXT = "mxcat 2fa disposable synthetic fixture\n"


def check(checks: list[dict[str, Any]], check_id: str, condition: bool, reason: str = "") -> None:
    checks.append(
        {
            "id": check_id,
            "status": "PASS" if condition else "FAIL",
            "reason": reason if reason else ("ok" if condition else "assertion failed"),
        }
    )


def run_cleanup(script: Path, target: Path | str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        ["bash", str(script), str(target)],
        stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        timeout=20.0,
        check=False,
    )


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--out", help="write sanitized JSON result")
    args = parser.parse_args()

    checks: list[dict[str, Any]] = []
    with tempfile.TemporaryDirectory(prefix="mxcat-2fa-cleanup-selftest-") as raw:
        tmp = Path(raw)

        wrong = tmp / "wrong-content"
        wrong.mkdir(mode=0o700)
        (wrong / ".mxcat-2fa-disposable-fixture").write_text(
            "not the mxcat marker\n", encoding="utf-8"
        )
        (wrong / "sentinel").write_text("keep\n", encoding="utf-8")
        result = run_cleanup(SCRIPT, wrong)
        check(
            checks,
            "wrong_content_refused",
            result.returncode != 0 and wrong.is_dir() and (wrong / "sentinel").is_file(),
            "cleanup must refuse a wrong marker content",
        )

        empty = tmp / "empty-marker"
        empty.mkdir(mode=0o700)
        (empty / ".mxcat-2fa-disposable-fixture").write_text("", encoding="utf-8")
        result = run_cleanup(SCRIPT, empty)
        check(
            checks,
            "empty_marker_refused",
            result.returncode != 0 and empty.is_dir(),
            "cleanup must refuse an empty marker file",
        )

        missing = tmp / "missing-marker"
        missing.mkdir(mode=0o700)
        (missing / "secret-material.txt").write_text("keep\n", encoding="utf-8")
        result = run_cleanup(SCRIPT, missing)
        check(
            checks,
            "missing_marker_refused",
            result.returncode != 0
            and missing.is_dir()
            and (missing / "secret-material.txt").is_file(),
            "cleanup must refuse a markerless interrupted fixture directory",
        )

        symlink_marker = tmp / "symlink-marker"
        symlink_marker.mkdir(mode=0o700)
        marker_source = tmp / "valid-marker-source.txt"
        marker_source.write_text(MARKER_TEXT, encoding="utf-8")
        marker_link = symlink_marker / ".mxcat-2fa-disposable-fixture"
        marker_link.symlink_to(marker_source)
        (symlink_marker / "sentinel").write_text("keep\n", encoding="utf-8")
        result = run_cleanup(SCRIPT, symlink_marker)
        check(
            checks,
            "symlink_marker_refused",
            result.returncode != 0
            and symlink_marker.is_dir()
            and marker_link.is_symlink()
            and (symlink_marker / "sentinel").is_file()
            and marker_source.is_file(),
            "cleanup must refuse a symlinked marker even when it points to valid marker content",
        )

        valid = tmp / "valid-marker"
        valid.mkdir(mode=0o700)
        (valid / ".mxcat-2fa-disposable-fixture").write_text(MARKER_TEXT, encoding="utf-8")
        result = run_cleanup(SCRIPT, valid)
        check(
            checks,
            "valid_marker_removed",
            result.returncode == 0 and not valid.exists(),
            "cleanup must remove a valid marked fixture",
        )

        fake_repo = tmp / "real-repo"
        fake_script = fake_repo / "tests" / "2fa" / "cleanup-fixtures.sh"
        fake_script.parent.mkdir(parents=True, mode=0o700)
        shutil.copy2(SCRIPT, fake_script)
        repo_link = tmp / "repo-link"
        repo_link.symlink_to(fake_repo)
        inside = fake_repo / "inside-target"
        inside.mkdir(mode=0o700)
        (inside / ".mxcat-2fa-disposable-fixture").write_text(MARKER_TEXT, encoding="utf-8")
        (inside / "sentinel").write_text("keep\n", encoding="utf-8")
        result = run_cleanup(repo_link / "tests" / "2fa" / "cleanup-fixtures.sh", inside)
        check(
            checks,
            "symlinked_repo_path_refuses_inside_target",
            result.returncode != 0 and inside.is_dir() and (inside / "sentinel").is_file(),
            "cleanup invoked through a symlinked repository must refuse targets inside the physical repository",
        )

        (fake_repo / ".mxcat-2fa-disposable-fixture").write_text(
            MARKER_TEXT, encoding="utf-8"
        )
        (fake_repo / "repo-sentinel").write_text("keep\n", encoding="utf-8")
        result = run_cleanup(fake_script, fake_repo)
        check(
            checks,
            "exact_repository_root_refused",
            result.returncode != 0
            and fake_repo.is_dir()
            and (fake_repo / "repo-sentinel").is_file(),
            "cleanup must refuse the exact physical repository root",
        )

        ancestor = tmp / "contains-repo"
        ancestor.mkdir(mode=0o700)
        (ancestor / ".mxcat-2fa-disposable-fixture").write_text(
            MARKER_TEXT, encoding="utf-8"
        )
        (ancestor / "ancestor-sentinel").write_text("keep\n", encoding="utf-8")
        ancestor_repo = ancestor / "repo"
        ancestor_script = ancestor_repo / "tests" / "2fa" / "cleanup-fixtures.sh"
        ancestor_script.parent.mkdir(parents=True, mode=0o700)
        shutil.copy2(SCRIPT, ancestor_script)
        result = run_cleanup(ancestor_script, ancestor)
        check(
            checks,
            "ancestor_containing_repository_refused",
            result.returncode != 0
            and ancestor.is_dir()
            and (ancestor / "ancestor-sentinel").is_file()
            and ancestor_repo.is_dir(),
            "cleanup must refuse a marked ancestor directory that contains the repository",
        )

        result = run_cleanup(SCRIPT, "/")
        check(
            checks,
            "filesystem_root_refused",
            result.returncode != 0 and Path("/").is_dir(),
            "cleanup must refuse the filesystem root before marker checks",
        )

        target_link = tmp / "target-link"
        valid_link_target = tmp / "link-destination"
        valid_link_target.mkdir(mode=0o700)
        (valid_link_target / ".mxcat-2fa-disposable-fixture").write_text(
            MARKER_TEXT, encoding="utf-8"
        )
        (valid_link_target / "sentinel").write_text("keep\n", encoding="utf-8")
        target_link.symlink_to(valid_link_target)
        result = run_cleanup(SCRIPT, target_link)
        check(
            checks,
            "symlink_target_refused",
            result.returncode != 0 and valid_link_target.is_dir(),
            "cleanup must refuse a symlink target",
        )
        for check_id, suffix in (
            ("symlink_target_trailing_slash_refused", "/"),
            ("symlink_target_dot_suffix_refused", "/."),
            ("symlink_target_trailing_dot_refused", "/."),
            ("symlink_target_trailing_dot_slash_refused", "/./"),
            ("symlink_target_trailing_dot_slash_dot_refused", "/./."),
            ("symlink_target_double_slash_dot_refused", "//.//"),
        ):
            result = run_cleanup(SCRIPT, f"{target_link}{suffix}")
            check(
                checks,
                check_id,
                result.returncode != 0
                and target_link.is_symlink()
                and valid_link_target.is_dir()
                and (valid_link_target / ".mxcat-2fa-disposable-fixture").is_file()
                and (valid_link_target / "sentinel").is_file(),
                "cleanup must refuse a symlink target despite trailing slash/dot variants without deleting its target",
            )

    failed = [item for item in checks if item["status"] != "PASS"]
    report = {
        "schema": 1,
        "synthetic_test_only": True,
        "status": "PASS" if not failed else "FAIL",
        "checks_total": len(checks),
        "checks_failed": len(failed),
        "checks": checks,
    }
    import json

    if args.out:
        out = Path(args.out)
        out.parent.mkdir(parents=True, exist_ok=True)
        out.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    print(json.dumps(report, indent=2))
    return 0 if not failed else 1


if __name__ == "__main__":
    raise SystemExit(main())
