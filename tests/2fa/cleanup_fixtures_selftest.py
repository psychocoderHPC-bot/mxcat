#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 mxcat contributors
# SPDX-License-Identifier: MPL-2.0
"""Self-tests for 2FA disposable-fixture cleanup safety guards.

Exercises marker-content validation, symlinked marker files, symlink
targets (including trailing-slash and trailing-dot spellings and dot path
components), filesystem root, repository root, ancestor directories containing
the repository, and cleanup invoked through a symlinked repository path. Uses
temporary directories and synthetic marker text only.
"""

from __future__ import annotations

import argparse
import os
import shutil
import stat
import subprocess
import tempfile
from pathlib import Path
from typing import Any

HERE = Path(__file__).resolve().parent
REPO = HERE.parent.parent
SCRIPT = HERE / "cleanup-fixtures.sh"
GENERATOR = HERE / "generate-fixtures.sh"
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


def run_generator(target: Path | str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        ["bash", str(GENERATOR), "--out", str(target)],
        stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        timeout=30.0,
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
            ("symlink_target_trailing_dot_refused", "/."),
            ("symlink_target_dot_suffix_refused", "/."),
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

        marker_symlink_dir = tmp / "marker-symlink"
        marker_symlink_dir.mkdir(mode=0o700)
        outside_marker = tmp / "outside-marker"
        outside_marker.write_text(MARKER_TEXT, encoding="utf-8")
        marker_link = marker_symlink_dir / ".mxcat-2fa-disposable-fixture"
        marker_link.symlink_to(outside_marker)
        (marker_symlink_dir / "sentinel").write_text("keep\n", encoding="utf-8")
        result = run_cleanup(SCRIPT, marker_symlink_dir)
        check(
            checks,
            "symlink_marker_refused",
            result.returncode != 0
            and marker_symlink_dir.is_dir()
            and marker_link.is_symlink()
            and (marker_symlink_dir / "sentinel").is_file()
            and outside_marker.is_file(),
            "cleanup must refuse a symlinked marker even when it points to valid marker content",
        )

        dot_target = tmp / "dot-component"
        dot_target.mkdir(mode=0o700)
        (dot_target / ".mxcat-2fa-disposable-fixture").write_text(
            MARKER_TEXT, encoding="utf-8"
        )
        (dot_target / "sentinel").write_text("keep\n", encoding="utf-8")
        result = run_cleanup(SCRIPT, f"{dot_target}/.")
        check(
            checks,
            "dot_path_component_refused",
            result.returncode != 0 and (dot_target / "sentinel").is_file(),
            "cleanup must refuse ambiguous '.' path spellings",
        )

        generated = tmp / "generated-fixture"
        result = run_generator(generated)
        passphrase_path = generated / "passphrase"
        passphrase = (
            passphrase_path.read_text(encoding="utf-8").strip()
            if passphrase_path.is_file()
            else ""
        )
        modes_ok = result.returncode == 0
        if modes_ok:
            for rel_dir in (
                "home", "run", "state", "config", "tmp", "vault", "vault/store",
                "enrollment", "logs",
            ):
                st = os.lstat(generated / rel_dir)
                modes_ok = modes_ok and stat.S_ISDIR(st.st_mode) and stat.S_IMODE(
                    st.st_mode
                ) == 0o700
            for rel_file in (
                "passphrase",
                "vault/passphrase",
                "vault/layout.json",
                "enrollment/seed.txt",
                "enrollment/expected-code.txt",
                "enrollment/otpauth-uri.txt",
                "enrollment/meta.json",
                "fixture-manifest.json",
                ".mxcat-2fa-disposable-fixture",
            ):
                st = os.lstat(generated / rel_file)
                modes_ok = modes_ok and stat.S_ISREG(st.st_mode) and stat.S_IMODE(
                    st.st_mode
                ) == 0o600
        check(
            checks,
            "generator_creates_private_layout",
            result.returncode == 0
            and modes_ok
            and len(passphrase) >= 16
            and passphrase not in result.stdout
            and (generated / ".mxcat-2fa-disposable-fixture").is_file(),
            "generator must create 0700/0600 synthetic layout without printing secrets",
        )
        result = run_cleanup(SCRIPT, generated)
        check(
            checks,
            "generated_fixture_cleanup_removed",
            result.returncode == 0 and not generated.exists(),
            "cleanup must remove a generated marked fixture",
        )

        existing_empty = tmp / "generated-existing-empty"
        existing_empty.mkdir(mode=0o700)
        result = run_generator(existing_empty)
        check(
            checks,
            "generator_accepts_existing_empty_directory",
            result.returncode == 0
            and (existing_empty / ".mxcat-2fa-disposable-fixture").is_file(),
            "generator must accept an existing empty private directory",
        )
        run_cleanup(SCRIPT, existing_empty)

        symlink_dest = tmp / "generator-symlink-dest"
        symlink_dest.mkdir(mode=0o700)
        symlink_out = tmp / "generator-symlink-out"
        symlink_out.symlink_to(symlink_dest)
        result = run_generator(symlink_out)
        check(
            checks,
            "generator_symlink_output_refused",
            result.returncode != 0
            and symlink_out.is_symlink()
            and not any(symlink_dest.iterdir()),
            "generator must refuse a symlink output without writing through it",
        )
        result = run_generator(f"{symlink_out}/.")
        check(
            checks,
            "generator_trailing_dot_symlink_refused",
            result.returncode != 0
            and not any(symlink_dest.iterdir()),
            "generator must refuse symlink output spelled with a trailing dot",
        )

        result = run_generator("")
        check(
            checks,
            "generator_explicit_empty_out_refused",
            result.returncode != 0
            and "non-empty" in result.stderr
            and "--out requires a non-empty path" in result.stderr,
            "generator must reject an explicit empty --out value",
        )

        nonempty = tmp / "generator-nonempty"
        nonempty.mkdir(mode=0o700)
        (nonempty / "sentinel").write_text("keep\n", encoding="utf-8")
        result = run_generator(nonempty)
        check(
            checks,
            "generator_nonempty_output_refused",
            result.returncode != 0 and (nonempty / "sentinel").is_file(),
            "generator must refuse a non-empty output directory",
        )

        inside_repo = REPO / f".mxcat-2fa-selftest-{os.getpid()}"
        result = run_generator(inside_repo)
        check(
            checks,
            "generator_repository_output_refused",
            result.returncode != 0 and not inside_repo.exists(),
            "generator must refuse an output path inside the repository",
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
