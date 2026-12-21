#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 mxcat contributors
# SPDX-License-Identifier: MPL-2.0
"""Self-check binary provenance rejection for dirty workspaces and mismatches.

This exercises the matrix runner's provenance verifier with synthetic
provenance metadata and a temporary git repository for status/diff-index
cleanliness detection; no real binary build is required and no secrets are used.
"""

from __future__ import annotations

import argparse
import hashlib
import os
import subprocess
import sys
import tempfile
from pathlib import Path
from typing import Any

HERE = Path(__file__).resolve().parent
if str(HERE) not in sys.path:
    sys.path.insert(0, str(HERE))

import run_matrix  # noqa: E402
from common import write_json  # noqa: E402


def check(checks: list[dict[str, Any]], check_id: str, condition: bool, reason: str = "") -> None:
    checks.append(
        {
            "id": check_id,
            "status": "PASS" if condition else "FAIL",
            "reason": reason if reason else ("ok" if condition else "assertion failed"),
        }
    )


class UnreadablePath:
    """Synthetic path whose regular-file check succeeds but open fails."""

    def is_file(self) -> bool:
        return True

    def open(self, mode: str = "rb") -> None:
        raise PermissionError("synthetic unreadable binary")

    def __str__(self) -> str:
        return "/synthetic/unreadable-binary"


class InaccessibleStatPath:
    """Synthetic path whose is_file() check raises PermissionError."""

    def is_file(self) -> bool:
        raise PermissionError("synthetic inaccessible ancestor")

    def open(self, mode: str = "rb") -> None:
        raise AssertionError("open must not be reached")

    def __str__(self) -> str:
        return "/synthetic/inaccessible-ancestor-binary"


def isolated_git_env(root: Path) -> dict[str, str]:
    """Build a minimal git environment unaffected by caller config or GIT_* vars."""
    home = root / "home"
    home.mkdir(mode=0o700, exist_ok=True)
    env = {key: value for key, value in os.environ.items() if not key.startswith("GIT_")}
    env.update(
        {
            "HOME": str(home),
            "XDG_CONFIG_HOME": str(home / ".config"),
            "GIT_CONFIG_NOSYSTEM": "1",
            "GIT_CONFIG_GLOBAL": os.devnull,
            "GIT_TERMINAL_PROMPT": "0",
            "GIT_AUTHOR_NAME": "Test",
            "GIT_AUTHOR_EMAIL": "test@example.invalid",
            "GIT_COMMITTER_NAME": "Test",
            "GIT_COMMITTER_EMAIL": "test@example.invalid",
        }
    )
    return env


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--out", help="write sanitized JSON result")
    args = parser.parse_args()

    workspace_rev = "1" * 40
    workspace_tree = "2" * 40
    old_rev = "3" * 40
    old_tree = "4" * 40
    checks: list[dict[str, Any]] = []
    with tempfile.TemporaryDirectory(prefix="mxcat-2fa-provenance-") as tmp:
        binary = Path(tmp) / "mxcat-synthetic"
        binary.write_bytes(b"synthetic provenance test binary")
        sha = hashlib.sha256(binary.read_bytes()).hexdigest()
        clean_state = {
            "dirty": False,
            "status_dirty": False,
            "diff_index_dirty": False,
            "status_entry_count": 0,
        }
        dirty_state = {
            "dirty": True,
            "status_dirty": True,
            "diff_index_dirty": True,
            "status_entry_count": 1,
        }
        original = (
            run_matrix.git_revision,
            run_matrix.git_tree,
            run_matrix.resolve_git_tree,
            run_matrix.git_workspace_state,
        )
        try:
            run_matrix.git_revision = lambda: workspace_rev
            run_matrix.git_tree = lambda: workspace_tree
            run_matrix.resolve_git_tree = lambda revision: (
                workspace_tree if revision == workspace_rev else old_tree
            )
            run_matrix.git_workspace_state = lambda: dict(clean_state)
            provenance, reasons = run_matrix.build_binary_provenance(
                binary, workspace_rev, workspace_tree, sha
            )
            check(
                checks,
                "matching_workspace_verified",
                not reasons and provenance["status"] == "VERIFIED"
                and provenance["revision_matches_workspace"] is True
                and provenance["tree_matches_workspace"] is True
                and provenance["workspace_dirty"] is False,
                "matching revision/tree/SHA in a clean workspace verifies",
            )
            provenance, reasons = run_matrix.build_binary_provenance(
                binary, old_rev, old_tree, sha
            )
            mismatch_text = " ".join(reasons)
            check(
                checks,
                "old_revision_matching_sha_rejected",
                provenance["status"] == "MISMATCH"
                and provenance["sha256_matches"] is True
                and provenance["revision_matches_workspace"] is False
                and provenance["tree_matches_workspace"] is False
                and "does not match workspace revision" in mismatch_text
                and "does not match workspace tree" in mismatch_text,
                "old revision/tree with matching SHA fails provenance",
            )
            provenance, reasons = run_matrix.build_binary_provenance(
                binary, workspace_rev, old_tree, sha
            )
            check(
                checks,
                "tree_workspace_mismatch_rejected",
                provenance["status"] == "MISMATCH"
                and provenance["revision_matches_workspace"] is True
                and provenance["tree_matches_workspace"] is False
                and any("does not match workspace tree" in reason for reason in reasons),
                "tree mismatch against workspace fails provenance",
            )
            provenance, reasons = run_matrix.build_binary_provenance(
                binary, old_rev, workspace_tree, sha
            )
            check(
                checks,
                "revision_workspace_mismatch_rejected",
                provenance["status"] == "MISMATCH"
                and provenance["revision_matches_workspace"] is False
                and any("does not match workspace revision" in reason for reason in reasons),
                "revision mismatch against workspace fails provenance",
            )
            run_matrix.git_workspace_state = lambda: dict(dirty_state)
            provenance, reasons = run_matrix.build_binary_provenance(
                binary, workspace_rev, workspace_tree, sha
            )
            dirty_text = " ".join(reasons)
            check(
                checks,
                "dirty_workspace_rejected",
                provenance["status"] == "MISMATCH"
                and provenance["sha256_matches"] is True
                and provenance["workspace_dirty"] is True
                and provenance["revision_matches_workspace"] is True
                and provenance["tree_matches_workspace"] is True
                and "uncommitted changes" in dirty_text,
                "uncommitted workspace changes fail provenance even with matching revision/tree/SHA",
            )
            provenance, reasons = run_matrix.build_binary_provenance(
                None, None, None, None
            )
            check(
                checks,
                "dirty_workspace_recorded_without_binary",
                provenance["status"] == "NOT_APPLIED"
                and provenance["workspace_dirty"] is True
                and not reasons,
                "workspace dirty state is recorded even without a binary",
            )
            run_matrix.git_workspace_state = lambda: dict(clean_state)
            provenance, reasons = run_matrix.build_binary_provenance(
                UnreadablePath(), workspace_rev, workspace_tree, sha
            )
            check(
                checks,
                "unreadable_binary_reports_mismatch",
                provenance["status"] == "MISMATCH"
                and provenance["binary_sha256_actual"] is None
                and any("cannot be read" in reason for reason in reasons),
                "unreadable binary path becomes a MISMATCH report instead of raising",
            )
            provenance, reasons = run_matrix.build_binary_provenance(
                InaccessibleStatPath(), workspace_rev, workspace_tree, sha
            )
            check(
                checks,
                "inaccessible_stat_binary_reports_mismatch",
                provenance["status"] == "MISMATCH"
                and provenance["binary_sha256_actual"] is None
                and any("cannot be read" in reason for reason in reasons),
                "is_file PermissionError becomes a MISMATCH report instead of raising",
            )
        finally:
            (
                run_matrix.git_revision,
                run_matrix.git_tree,
                run_matrix.resolve_git_tree,
                run_matrix.git_workspace_state,
            ) = original

        git_repo = Path(tmp) / "repo-cleanliness"
        git_repo.mkdir(mode=0o700)
        git_env = isolated_git_env(Path(tmp))
        git = [
            "git",
            "-C",
            str(git_repo),
            "-c",
            "user.name=Test",
            "-c",
            "user.email=test@example.invalid",
            "-c",
            "commit.gpgsign=false",
            "-c",
            "tag.gpgsign=false",
            "-c",
            "core.hooksPath=/dev/null",
            "-c",
            "init.defaultBranch=main",
        ]
        subprocess.run([*git, "init", "-q"], check=True, env=git_env)
        (git_repo / "tracked.txt").write_text("clean\n", encoding="utf-8")
        subprocess.run([*git, "add", "tracked.txt"], check=True, env=git_env)
        subprocess.run([*git, "commit", "-q", "-m", "initial"], check=True, env=git_env)
        state = run_matrix.git_workspace_state(git_repo, env=git_env)
        check(
            checks,
            "git_status_clean_detected",
            state.get("dirty") is False
            and state.get("status_dirty") is False
            and state.get("diff_index_dirty") is False,
            "clean temporary repository is detected as clean",
        )
        (git_repo / "tracked.txt").write_text("modified\n", encoding="utf-8")
        state = run_matrix.git_workspace_state(git_repo, env=git_env)
        check(
            checks,
            "git_status_unstaged_modification_detected",
            state.get("dirty") is True
            and state.get("diff_index_dirty") is True,
            "unstaged modification is detected via git status and diff-index",
        )
        subprocess.run([*git, "add", "tracked.txt"], check=True, env=git_env)
        state = run_matrix.git_workspace_state(git_repo, env=git_env)
        check(
            checks,
            "git_status_staged_modification_detected",
            state.get("dirty") is True and state.get("status_dirty") is True,
            "staged modification is detected via git status",
        )
        subprocess.run([*git, "commit", "-q", "-m", "modified"], check=True, env=git_env)
        (git_repo / "untracked.txt").write_text("new\n", encoding="utf-8")
        state = run_matrix.git_workspace_state(git_repo, env=git_env)
        check(
            checks,
            "git_status_untracked_file_detected",
            state.get("dirty") is True and state.get("status_dirty") is True,
            "untracked file is detected via git status",
        )

    failed = [item for item in checks if item["status"] != "PASS"]
    result = {
        "schema": 1,
        "synthetic_test_only": True,
        "status": "PASS" if not failed else "FAIL",
        "checks_total": len(checks),
        "checks_failed": len(failed),
        "checks": checks,
    }
    write_json(Path(args.out) if args.out else None, result)
    return 0 if not failed else 1


if __name__ == "__main__":
    raise SystemExit(main())
