#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 mxcat contributors
# SPDX-License-Identifier: MPL-2.0
"""Shared helpers for synthetic 2FA test fixtures and runners.

These helpers are test-only oracles and metadata utilities. They never print
seed material, codes, passphrases or generated URIs.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import os
import platform
import shutil
import struct
import subprocess
import sys
from pathlib import Path
from typing import Any

HERE = Path(__file__).resolve().parent
REPO = HERE.parent.parent
VECTORS = HERE / "totp-vectors.json"
SHARED_FIXTURES = HERE / "shared-profile-fixtures.json"
RUNBOOK_FIXTURES = HERE / "runbook-fixtures.json"
MATRIX = HERE / "f01-f14-matrix.json"


def load_json(path: Path) -> Any:
    with path.open("r", encoding="utf-8") as handle:
        return json.load(handle)


def write_json(path: Path | None, data: Any) -> None:
    text = json.dumps(data, ensure_ascii=False, indent=2, sort_keys=True) + "\n"
    if path is None:
        sys.stdout.write(text)
        return
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")


def seed_base32(vectors: dict[str, Any]) -> str:
    seed = vectors["profile"]["seed_ascii"].encode("ascii")
    return base64.b32encode(seed).decode("ascii").rstrip("=")


def otpauth_uri(vectors: dict[str, Any]) -> str:
    return vectors["otpauth"]["uri_template"].replace(
        "${SEED_BASE32}", seed_base32(vectors)
    )


def totp_code(seed_ascii: str, unix_secs: int, step_secs: int = 30) -> str:
    """Independent RFC 6238 SHA-1 test oracle (never used by production code)."""
    counter = struct.pack(">Q", unix_secs // step_secs)
    digest = hmac.new(seed_ascii.encode("ascii"), counter, hashlib.sha1).digest()
    offset = digest[-1] & 0x0F
    truncated = struct.unpack(">I", digest[offset : offset + 4])[0] & 0x7FFFFFFF
    return f"{truncated % 1_000_000:06d}"


def parse_stdin_contract(raw: bytes) -> tuple[bool, str]:
    """Model the specified --2fa-stdin input contract for fixture checks.

    Exactly one line, six ASCII digits, optional LF or CRLF, or EOF after the
    six digits. Leading zeros are preserved. Malformed, spaced, signed,
    Unicode-digit, overlong and premature-EOF input is rejected.
    """
    if raw == b"":
        return False, "premature EOF with no digits"
    newline = raw.find(b"\n")
    if newline >= 0:
        line = raw[:newline]
        if line.endswith(b"\r"):
            line = line[:-1]
    else:
        line = raw
    if any(not (0x30 <= byte <= 0x39) for byte in line):
        return False, "malformed input (non-ASCII digit or rejected character)"
    if len(line) != 6:
        if len(line) < 6:
            return False, "short input or premature EOF"
        return False, "overlong input"
    return True, "accepted six ASCII digits"


def git_revision(root: Path = REPO) -> str:
    try:
        out = subprocess.check_output(
            ["git", "-C", str(root), "rev-parse", "HEAD"], stderr=subprocess.DEVNULL
        )
        return out.decode().strip()
    except (OSError, subprocess.CalledProcessError):
        return "unknown"


def git_tree(root: Path = REPO) -> str:
    try:
        out = subprocess.check_output(
            ["git", "-C", str(root), "rev-parse", "HEAD^{tree}"], stderr=subprocess.DEVNULL
        )
        return out.decode().strip()
    except (OSError, subprocess.CalledProcessError):
        return "unknown"


def tool_versions() -> dict[str, str]:
    tools: dict[str, str] = {}
    for name, cmd in (
        ("python", [sys.executable, "--version"]),
        ("git", ["git", "--version"]),
        ("cargo", ["cargo", "--version"]),
        ("yq", ["yq", "--version"]),
    ):
        if shutil.which(cmd[0]) is None and cmd[0] != sys.executable:
            tools[name] = "absent"
            continue
        try:
            result = subprocess.run(
                cmd,
                stdin=subprocess.DEVNULL,
                stdout=subprocess.PIPE,
                stderr=subprocess.STDOUT,
                text=True,
                timeout=5.0,
                check=False,
            )
            text = result.stdout.strip().splitlines()
            tools[name] = text[0] if text else f"exit {result.returncode}"
        except (OSError, subprocess.TimeoutExpired):
            tools[name] = "unavailable"
    return tools


def host_info() -> dict[str, str]:
    return {
        "platform": platform.platform(),
        "system": platform.system(),
        "machine": platform.machine(),
        "python": platform.python_version(),
        "repo": str(REPO),
    }
