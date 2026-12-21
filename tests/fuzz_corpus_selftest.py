#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 mxcat contributors
# SPDX-License-Identifier: MPL-2.0
"""Check that fuzz seed corpora cover all registered valid protocol fixtures."""

from __future__ import annotations

import json
import re
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
REPO = HERE.parent
FIXTURES_RS = REPO / "crates" / "mxcat-protocol" / "src" / "fixtures.rs"
FIXTURE_ROOT = REPO / "crates" / "mxcat-protocol" / "fixtures"
CORPUS_ROOT = REPO / "fuzz" / "corpus"

TARGETS = (
    ("VALID_MESSAGE_FIXTURES", "message_decode"),
    ("VALID_ENROLLMENT_FIXTURES", "enrollment_decode"),
)


def registered_fixtures(text: str, const_name: str) -> list[tuple[str, str]]:
    match = re.search(
        r"pub const " + re.escape(const_name) + r"\s*:\s*&\[JsonFixture\]\s*=\s*json_fixtures!\[(.*?)\];",
        text,
        re.S,
    )
    if not match:
        raise SystemExit(f"fuzz-corpus-check: missing fixture registration {const_name}")
    entries = re.findall(
        r"\(\s*\"([^\"]+)\"\s*,\s*\"([^\"]+)\"\s*\)", match.group(1)
    )
    if not entries:
        raise SystemExit(f"fuzz-corpus-check: no fixtures found in {const_name}")
    return entries


def main() -> int:
    text = FIXTURES_RS.read_text(encoding="utf-8")
    errors: list[str] = []
    for const_name, target in TARGETS:
        corpus_dir = CORPUS_ROOT / target
        if not corpus_dir.is_dir():
            errors.append(f"{corpus_dir.relative_to(REPO)}: missing corpus directory")
            continue
        entries = registered_fixtures(text, const_name)
        for name, fixture_rel in entries:
            source = FIXTURE_ROOT / fixture_rel
            seed = corpus_dir / f"{name}.json"
            if not source.is_file():
                errors.append(
                    f"{source.relative_to(REPO)}: registered fixture source missing"
                )
                continue
            if not seed.is_file():
                errors.append(
                    f"{seed.relative_to(REPO)}: missing seed for registered fixture {name}"
                )
                continue
            try:
                fixture_data = json.loads(source.read_text(encoding="utf-8"))
            except (OSError, ValueError) as exc:
                errors.append(
                    f"{source.relative_to(REPO)}: fixture is not valid JSON ({type(exc).__name__})"
                )
                continue
            try:
                seed_data = json.loads(seed.read_text(encoding="utf-8"))
            except (OSError, ValueError) as exc:
                errors.append(
                    f"{seed.relative_to(REPO)}: seed is not valid JSON ({type(exc).__name__})"
                )
                continue
            if seed_data != fixture_data:
                errors.append(
                    f"{seed.relative_to(REPO)}: seed content differs from fixture "
                    f"{source.relative_to(REPO)}"
                )
    if errors:
        for error in errors:
            print(f"fuzz-corpus-check: error: {error}", file=sys.stderr)
        print(f"fuzz-corpus-check: FAILED ({len(errors)} error(s))", file=sys.stderr)
        return 1
    print("fuzz-corpus-check: OK (message and enrollment seeds match registered fixtures)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
