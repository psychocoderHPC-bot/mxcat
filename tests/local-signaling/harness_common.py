#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 mxcat contributors
# SPDX-License-Identifier: MPL-2.0
"""Shared state-leak definitions for the local-signaling test harness."""

from __future__ import annotations

from collections.abc import Iterable
from pathlib import Path

# Complete set of runtime, credential, approval, policy and audit artifacts
# that must not appear in rejected or local-only profiles.
FORBIDDEN_STATE_NAMES = frozenset(
    {
        "daemon.sock",
        "daemon.lock",
        "credentials.enc",
        "credentials.revoked",
        "approvals.json",
        "policies.json",
        "audit.json",
    }
)

# Local feature-on profiles legitimately run a daemon, so only durable Matrix
# and policy state is forbidden there.
MATRIX_STATE_NAMES = FORBIDDEN_STATE_NAMES - {"daemon.sock", "daemon.lock"}


def state_leaks(
    root: Path, names: Iterable[str] = FORBIDDEN_STATE_NAMES
) -> list[str]:
    """Return sorted root-relative paths matching the forbidden state names."""
    if not root.exists():
        return []
    wanted = set(names)
    leaks: list[str] = []
    for path in root.rglob("*"):
        if path.name in wanted:
            try:
                leaks.append(str(path.relative_to(root)))
            except ValueError:
                leaks.append(str(path))
    return sorted(leaks)
