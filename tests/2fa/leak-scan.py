#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 mxcat contributors
# SPDX-License-Identifier: MPL-2.0
"""Leak scanner for synthetic 2FA artifacts and generated-secret hygiene.

Loads public synthetic denylist markers from totp-vectors.json and scans
supplied log/status/history/Matrix-fixture directories for seed, code,
passphrase, URI, QR and private-key material. Findings report only file and
category, never the matched secret value. `--repo-check` rejects tracked
generated secret/key/QR artifacts.
"""

from __future__ import annotations

import argparse
import os
import re
import sys
import tempfile
from pathlib import Path
from typing import Any

from common import REPO, VECTORS, load_json, otpauth_uri, seed_base32, write_json

MAX_SCAN_BYTES = 16 * 1024 * 1024
QR_BLOCK_CHARS = {"█", "▀", "▄"}
QR_LINE_CHARS = QR_BLOCK_CHARS | {" "}
QR_FIXTURE = Path(__file__).resolve().parent / "qr-terminal-renderer-fixture.json"


def load_qr_fixture() -> str:
    if not QR_FIXTURE.is_file():
        return ""
    data = load_json(QR_FIXTURE)
    lines = data.get("lines") if isinstance(data, dict) else None
    if not isinstance(lines, list) or not all(isinstance(line, str) for line in lines):
        return ""
    return "\n".join(lines)


def has_qr_terminal_render(data: bytes) -> bool:
    """Detect a terminal QR block matrix, including Dense1x2 light spaces.

    A real renderer line consists only of block glyphs and spaces, spans at
    least a minimal QR width, has meaningful block density with quiet-zone or
    light-module spaces, and repeats as a rectangular multi-row block.
    """
    run_width: int | None = None
    run_length = 0
    for raw_line in data.splitlines():
        try:
            line = raw_line.decode("utf-8")
        except UnicodeDecodeError:
            run_width = None
            run_length = 0
            continue
        if not line or any(char not in QR_LINE_CHARS for char in line):
            run_width = None
            run_length = 0
            continue
        blocks = sum(char in QR_BLOCK_CHARS for char in line)
        spaces = len(line) - blocks
        width = len(line)
        if width < 21 or blocks < 10 or spaces < 2 or blocks * 4 < width:
            run_width = None
            run_length = 0
            continue
        if run_width is None or width != run_width:
            run_width = width
            run_length = 1
        else:
            run_length += 1
        if run_length >= 8:
            return True
    return False


def build_markers(vectors: dict[str, Any]) -> dict[str, Any]:
    b32 = seed_base32(vectors)
    codes = sorted(
        {
            item["code"]
            for item in vectors["rfc6238_vectors"] + vectors["time_boundaries"]
        }
        | {item["code"] for item in vectors["skew_cases"] if item.get("code")}
        | {code for code in vectors["valid_code_strings"] if code != "000000"}
    )
    return {
        "literal": {
            "seed_ascii": vectors["profile"]["seed_ascii"].encode("ascii"),
            "seed_base32": b32.encode("ascii"),
            "uri": otpauth_uri(vectors).encode("ascii"),
            "passphrases": [
                value.encode("utf-8") for value in vectors["synthetic_passphrases"]
            ],
        },
        "codes": [code.encode("ascii") for code in codes],
        "code_regex": re.compile(
            rb"(?<![0-9])(" + b"|".join(code.encode("ascii") for code in codes) + rb")(?![0-9])"
        ),
        "uri_scheme_regex": re.compile(rb"otpauth://(?:totp|hotp)/", re.IGNORECASE),
        "secret_assignment_regex": re.compile(rb"secret=[A-Z2-7]{16,}"),
        "private_key_regex": re.compile(rb"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----"),
    }


def categories_at(data: bytes, markers: dict[str, Any]) -> set[str]:
    found: set[str] = set()
    for name, marker in markers["literal"].items():
        if name == "passphrases":
            if any(value in data for value in marker):
                found.add("passphrase")
        elif marker in data:
            found.add(name)
    if any(code in data for code in markers["codes"]):
        # Binary search is fast; regex supplies token-boundary confirmation below.
        if markers["code_regex"].search(data):
            found.add("code")
    if markers["uri_scheme_regex"].search(data):
        found.add("uri_scheme")
    if markers["secret_assignment_regex"].search(data):
        found.add("secret_assignment")
    if has_qr_terminal_render(data):
        found.add("qr_blocks")
    if markers["private_key_regex"].search(data):
        found.add("private_key_header")
    return found


def scan_directory(root: Path, markers: dict[str, Any]) -> tuple[list[dict[str, Any]], int]:
    findings: list[dict[str, Any]] = []
    scanned = 0
    if not root.exists():
        findings.append({"path": str(root), "category": "missing_scan_root"})
        return findings, scanned
    if not root.is_dir():
        findings.append({"path": str(root), "category": "not_a_directory"})
        return findings, scanned

    def on_walk_error(exc: OSError) -> None:
        bad_path = getattr(exc, "filename", None) or str(root)
        try:
            rel_bad = str(Path(bad_path).relative_to(root))
        except ValueError:
            rel_bad = str(bad_path)
        findings.append({"path": rel_bad, "category": "unreadable_directory"})

    for dirpath, dirnames, filenames in os.walk(root, onerror=on_walk_error):
        dirnames.sort()
        for filename in sorted(filenames):
            path = Path(dirpath) / filename
            if path.is_symlink() or not path.is_file():
                continue
            try:
                size = path.stat().st_size
            except OSError:
                findings.append({"path": str(path.relative_to(root)), "category": "unreadable"})
                continue
            if size > MAX_SCAN_BYTES:
                findings.append({"path": str(path.relative_to(root)), "category": "oversized_artifact"})
                continue
            try:
                data = path.read_bytes()
            except OSError:
                findings.append({"path": str(path.relative_to(root)), "category": "unreadable"})
                continue
            scanned += 1
            for category in sorted(categories_at(data, markers)):
                findings.append({"path": str(path.relative_to(root)), "category": category})
            suffix = path.suffix.lower()
            if suffix in {".png", ".svg", ".ppm", ".pgm", ".bmp", ".jpg", ".jpeg"}:
                findings.append({"path": str(path.relative_to(root)), "category": "qr_image_file"})
            lowered = filename.lower()
            if any(token in lowered for token in ("otpauth", "passphrase", "vault-key", "wrapped-key")):
                findings.append({"path": str(path.relative_to(root)), "category": "suspicious_secret_filename"})
            if filename == ".mxcat-2fa-disposable-fixture":
                findings.append({"path": str(path.relative_to(root)), "category": "disposable_fixture_marker"})
    return findings, scanned


def repo_check(root: Path, vectors: dict[str, Any]) -> list[dict[str, Any]]:
    findings: list[dict[str, Any]] = []
    try:
        import subprocess

        out = subprocess.check_output(
            ["git", "-C", str(root), "ls-files", "-z", "--cached", "--others", "--exclude-standard"]
        )
    except (OSError, subprocess.CalledProcessError):
        return [{"path": str(root), "category": "repo_check_unavailable"}]
    b32 = seed_base32(vectors).encode("ascii")
    literal_uri = otpauth_uri(vectors).encode("ascii")
    for raw in out.split(b"\x00"):
        if not raw:
            continue
        rel = raw.decode("utf-8", errors="replace")
        if "__pycache__" in Path(rel).parts or Path(rel).suffix.lower() in {".pyc", ".pyo"}:
            continue
        lowered = rel.lower()
        suffix = Path(rel).suffix.lower()
        base = Path(rel).name.lower()
        if rel.startswith("tests/2fa/") or rel.startswith("examples/2fa/") or rel.startswith("docs/"):
            logo_asset = rel.startswith("docs/logo/") and suffix in {".png", ".svg"}
            if not logo_asset and suffix in {
                ".pem", ".key", ".p12", ".pfx", ".enc",
                ".png", ".svg", ".ppm", ".pgm", ".bmp", ".jpg", ".jpeg",
            }:
                findings.append({"path": rel, "category": "committed_secret_or_image_extension"})
            if base in {"passphrase", "passphrase.txt", "vault-key", "wrapped-key", "otpauth-uri.txt"}:
                findings.append({"path": rel, "category": "committed_secret_filename"})
        if base == ".mxcat-2fa-disposable-fixture":
            findings.append({"path": rel, "category": "committed_fixture_marker"})
        if rel.startswith("tests/2fa/") or rel.startswith("docs/") or rel.startswith("examples/2fa/"):
            path = root / rel
            try:
                data = path.read_bytes()
            except OSError:
                continue
            if literal_uri in data:
                findings.append({"path": rel, "category": "literal_synthetic_uri"})
            if b"secret=" + b32 in data:
                findings.append({"path": rel, "category": "literal_synthetic_secret_assignment"})
    return findings


def self_test(markers: dict[str, Any], vectors: dict[str, Any], root: Path) -> tuple[bool, list[dict[str, Any]]]:
    findings: list[dict[str, Any]] = []
    with tempfile.TemporaryDirectory(prefix="mxcat-2fa-leak-selftest-") as tmp:
        base = Path(tmp)
        clean = base / "clean"
        clean.mkdir(mode=0o700)
        (clean / "status.json").write_text(
            '{"schema":1,"event":"result","action":"status","jobs":[]}\n', encoding="utf-8"
        )
        (clean / "history.txt").write_text(
            "mxcat --help\nmxcat listen foo -p 4096 --no-stun --turn off\n", encoding="utf-8"
        )
        (clean / "matrix-events.json").write_text(
            '{"type":"de.hzdr.mxcat.v1.signal","method":"totp-v1","challenge":"synthetic-challenge-id"}\n',
            encoding="utf-8",
        )
        clean_findings, scanned = scan_directory(clean, markers)
        if clean_findings:
            findings.append({"case": "clean-artifacts", "status": "FAIL", "count": len(clean_findings)})
        else:
            findings.append({"case": "clean-artifacts", "status": "PASS", "scanned": scanned})

        leaky = base / "leaky"
        (leaky / "logs").mkdir(parents=True, mode=0o700)
        (leaky / "status").mkdir(mode=0o700)
        (leaky / "history").mkdir(mode=0o700)
        (leaky / "matrix").mkdir(mode=0o700)
        (leaky / "logs" / "debug.log").write_text(
            "seed=" + vectors["profile"]["seed_ascii"] + "\n", encoding="utf-8"
        )
        (leaky / "logs" / "panic.log").write_text(
            "code " + vectors["rfc6238_vectors"][0]["code"] + "\n", encoding="utf-8"
        )
        (leaky / "logs" / "recovery.log").write_text(
            "passphrase=" + vectors["synthetic_passphrases"][0] + "\n", encoding="utf-8"
        )
        (leaky / "status" / "status.json").write_text(
            '{"debug":"' + otpauth_uri(vectors) + '"}\n', encoding="utf-8"
        )
        (leaky / "matrix" / "events.json").write_text(
            '{"debug":"seed=' + seed_base32(vectors) + '"}\n', encoding="utf-8"
        )
        (leaky / "history" / "shell.txt").write_text(
            "secret=" + seed_base32(vectors) + "\n", encoding="utf-8"
        )
        qr_fixture_text = load_qr_fixture()
        (leaky / "logs" / "qr.txt").write_text(qr_fixture_text, encoding="utf-8")
        (leaky / "logs" / "key.txt").write_text("-----BEGIN PRIVATE KEY-----\n", encoding="utf-8")
        (leaky / "status" / "qr.png").write_bytes(b"not-a-real-image")
        findings.append(
            {
                "case": "qr-renderer-fixture",
                "status": "PASS"
                if qr_fixture_text and has_qr_terminal_render(qr_fixture_text.encode("utf-8"))
                else "FAIL",
                "reason": "committed fixture must be actual terminal QR renderer output detected by structure",
            }
        )
        leaky_findings, _ = scan_directory(leaky, markers)
        normal_docs = base / "normal-docs"
        normal_docs.mkdir(mode=0o700)
        (normal_docs / "guide.md").write_text(
            "# Guide\n\nRun `mxcat --help` for options.\n"
            "Table:\n┌────────┬────────┐\n│ status │ result │\n└────────┴────────┘\n"
            "Progress bar illustration: ████████████ done.\n",
            encoding="utf-8",
        )
        normal_findings, _ = scan_directory(normal_docs, markers)
        normal_qr = [
            item for item in normal_findings if item["category"] == "qr_blocks"
        ]
        findings.append(
            {
                "case": "qr-normal-docs-negative",
                "status": "PASS" if not normal_qr else "FAIL",
                "qr_findings": len(normal_qr),
                "reason": "normal docs with decorative block glyphs must not trigger qr_blocks",
            }
        )
        detected = {item["category"] for item in leaky_findings}
        expected = {
            "seed_ascii",
            "code",
            "passphrase",
            "uri",
            "secret_assignment",
            "seed_base32",
            "qr_blocks",
            "private_key_header",
            "qr_image_file",
        }
        missing = sorted(expected - detected)
        findings.append(
            {
                "case": "leaky-artifacts",
                "status": "PASS" if not missing else "FAIL",
                "detected_categories": sorted(detected),
                "missing_categories": missing,
            }
        )

        import subprocess

        repo_root = base / "repo"
        (repo_root / "docs").mkdir(parents=True, mode=0o700)
        (repo_root / "docs" / "fake.png").write_bytes(b"not-a-real-image")
        (repo_root / "docs" / "fake.bmp").write_bytes(b"not-a-real-image")
        (repo_root / "docs" / "fake.jpg").write_bytes(b"not-a-real-image")
        (repo_root / "docs" / "fake.jpeg").write_bytes(b"not-a-real-image")
        (repo_root / "docs" / "key.pem").write_text("not-a-real-key\n", encoding="utf-8")
        (repo_root / "docs" / "logo").mkdir(mode=0o700)
        (repo_root / "docs" / "logo" / "logo.png").write_bytes(b"not-a-real-image")
        (repo_root / "docs" / "logo" / "logo.svg").write_text("<svg/>\n", encoding="utf-8")
        (repo_root / "docs" / "logo" / "logo.bmp").write_bytes(b"not-a-real-image")
        (repo_root / "docs" / "logo" / "logo.jpg").write_bytes(b"not-a-real-image")
        (repo_root / "docs" / "logo" / "logo.jpeg").write_bytes(b"not-a-real-image")
        (repo_root / "docs" / "logo" / "key.pem").write_text("not-a-real-key\n", encoding="utf-8")
        subprocess.check_call(["git", "init", "-q", str(repo_root)])
        repo_hits = repo_check(repo_root, vectors)
        hits = {(item["path"], item["category"]) for item in repo_hits}
        expected_hits = {
            ("docs/fake.png", "committed_secret_or_image_extension"),
            ("docs/fake.bmp", "committed_secret_or_image_extension"),
            ("docs/fake.jpg", "committed_secret_or_image_extension"),
            ("docs/fake.jpeg", "committed_secret_or_image_extension"),
            ("docs/key.pem", "committed_secret_or_image_extension"),
            ("docs/logo/logo.bmp", "committed_secret_or_image_extension"),
            ("docs/logo/logo.jpg", "committed_secret_or_image_extension"),
            ("docs/logo/logo.jpeg", "committed_secret_or_image_extension"),
            ("docs/logo/key.pem", "committed_secret_or_image_extension"),
        }
        missing_hits = sorted(expected_hits - hits)
        unexpected_hits = sorted(hits - expected_hits)
        findings.append(
            {
                "case": "docs-repo-artifacts",
                "status": "PASS" if not missing_hits and not unexpected_hits else "FAIL",
                "missing_findings": missing_hits,
                "unexpected_findings": unexpected_hits,
            }
        )

        file_root = base / "not-a-directory.txt"
        file_root.write_text("plain file, not a scan root\n", encoding="utf-8")
        file_findings, file_scanned = scan_directory(file_root, markers)
        file_categories = {item["category"] for item in file_findings}
        findings.append(
            {
                "case": "file-root-rejected",
                "status": "PASS"
                if "not_a_directory" in file_categories and file_scanned == 0
                else "FAIL",
                "detected_categories": sorted(file_categories),
            }
        )

        unreadable = base / "unreadable-root"
        closed = unreadable / "closed"
        closed.mkdir(parents=True, mode=0o700)
        (closed / "hidden.log").write_text("synthetic hidden artifact\n", encoding="utf-8")
        os.chmod(closed, 0)
        try:
            if os.geteuid() == 0:
                findings.append(
                    {
                        "case": "unreadable-directory-finding",
                        "status": "SKIP",
                        "reason": "running as root; directory permissions cannot force a walk error",
                    }
                )
            else:
                unreadable_findings, _ = scan_directory(unreadable, markers)
                unreadable_categories = {item["category"] for item in unreadable_findings}
                findings.append(
                    {
                        "case": "unreadable-directory-finding",
                        "status": "PASS"
                        if "unreadable_directory" in unreadable_categories
                        else "FAIL",
                        "detected_categories": sorted(unreadable_categories),
                    }
                )
        finally:
            os.chmod(closed, 0o700)
    return all(item["status"] != "FAIL" for item in findings), findings


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--dir", action="append", default=[], help="artifact directory to scan")
    parser.add_argument("--self-test", action="store_true", help="run clean/leaky self-test")
    parser.add_argument("--repo-check", nargs="?", const=str(REPO),
                        help="check tracked repository files for generated secret artifacts")
    parser.add_argument("--out", help="write sanitized JSON result")
    args = parser.parse_args()

    vectors = load_json(VECTORS)
    markers = build_markers(vectors)
    all_findings: list[dict[str, Any]] = []
    scanned = 0
    self_test_result: dict[str, Any] | None = None
    repo_findings: list[dict[str, Any]] = []

    run_default = not args.dir and not args.self_test and args.repo_check is None
    if args.self_test or run_default:
        ok, cases = self_test(markers, vectors, REPO)
        self_test_result = {"status": "PASS" if ok else "FAIL", "cases": cases}
        if not ok:
            all_findings.append({"path": "self-test", "category": "self_test_failure"})
    for directory in args.dir:
        findings, count = scan_directory(Path(directory), markers)
        scanned += count
        all_findings.extend({"path": f"{directory}:{item['path']}", **{k: v for k, v in item.items() if k != "path"}}
                            for item in findings)
    if args.repo_check is not None or run_default:
        repo_root = Path(args.repo_check) if args.repo_check else REPO
        repo_findings = repo_check(repo_root, vectors)
        all_findings.extend(repo_findings)

    result = {
        "schema": 1,
        "synthetic_test_only": True,
        "script": "leak-scan.py",
        "scanned_files": scanned,
        "self_test": self_test_result,
        "findings_count": len(all_findings),
        "findings": all_findings,
        "status": "PASS" if not all_findings else "FAIL",
        "note": "Findings report paths and categories only; matched secret values are never printed.",
    }
    write_json(Path(args.out) if args.out else None, result)
    if all_findings:
        categories: dict[str, int] = {}
        for item in all_findings:
            category = str(item.get("category", "unknown"))
            categories[category] = categories.get(category, 0) + 1
        summary = ", ".join(f"{name}={count}" for name, count in sorted(categories.items()))
        print(
            f"leak-scan: FAIL findings={len(all_findings)} scanned_files={scanned} categories=[{summary}]",
            file=sys.stderr,
        )
    else:
        print(f"leak-scan: PASS findings=0 scanned_files={scanned}", file=sys.stderr)
    return 0 if not all_findings else 1


if __name__ == "__main__":
    raise SystemExit(main())
