#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 mxcat contributors
# SPDX-License-Identifier: MPL-2.0
"""Runbook A1 OS preflight: fixed bind, collision, source selection, half-close.

This is the Python preflight from signaling.md section 6 A1. It requires only
Python 3 and uses 127.0.0.1/127.0.0.2/127.0.0.3 loopback aliases.
"""

from __future__ import annotations

import argparse
from collections.abc import Iterator
from contextlib import contextmanager
import errno
import json
import platform
import socket
import sys
from typing import Any

SKIP_EXIT = 77


class LoopbackAliasUnavailable(RuntimeError):
    """Raised when a required loopback source alias cannot be bound."""

    def __init__(self, source: str, error: OSError) -> None:
        self.source = source
        self.error = error
        super().__init__(f"cannot bind loopback alias {source}: {error}")


@contextmanager
def connect_from_source(addr: tuple[str, int], source: str, timeout: float = 3.0) -> Iterator[socket.socket]:
    client = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    try:
        client.settimeout(timeout)
        try:
            client.bind((source, 0))
        except OSError as exc:
            raise LoopbackAliasUnavailable(source, exc) from exc
        client.connect(addr)
        yield client
    finally:
        client.close()


def run_preflight() -> list[str]:
    evidence: list[str] = []
    with socket.socket() as listener:
        listener.settimeout(3)
        listener.bind(("127.0.0.1", 0))
        listener.listen()
        addr = listener.getsockname()
        evidence.append(f"listener={addr[0]}:{addr[1]}")
        with socket.socket() as other:
            try:
                other.bind(addr)
            except OSError as exc:
                if exc.errno != errno.EADDRINUSE:
                    raise RuntimeError(
                        f"duplicate bind failed with unexpected errno {exc.errno}: {exc}"
                    ) from exc
                evidence.append("duplicate_bind=EADDRINUSE")
            else:
                raise RuntimeError("duplicate bind succeeded")
        for source in ("127.0.0.2", "127.0.0.3"):
            with connect_from_source(addr, source) as client:
                conn, peer = listener.accept()
                with conn:
                    conn.settimeout(3)
                    if peer[0] != source:
                        raise RuntimeError(
                            f"listener accepted peer {peer[0]!r}, expected {source!r}"
                        )
                    client.sendall(b"request")
                    client.shutdown(socket.SHUT_WR)
                    with conn.makefile("rb") as reader:
                        request = reader.read()
                    if request != b"request":
                        raise RuntimeError(f"listener read {request!r}, expected b'request'")
                    conn.sendall(b"response")
                    conn.shutdown(socket.SHUT_WR)
                    with client.makefile("rb") as reader:
                        response = reader.read()
                    if response != b"response":
                        raise RuntimeError(f"client read {response!r}, expected b'response'")
                evidence.append(f"source={source},reverse_after_eof=ok")
    return evidence


def _write_result(path: str | None, result: dict[str, Any]) -> None:
    if path:
        with open(path, "w", encoding="utf-8") as handle:
            json.dump(result, handle, indent=2)
            handle.write("\n")


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--out", help="optional sanitized JSON result path")
    parser.add_argument("--dry-run", action="store_true", help="print planned assertions only")
    args = parser.parse_args()
    if args.dry_run:
        print("dry-run: A1 fixed bind, duplicate bind, source 127.0.0.2/127.0.0.3, reverse data after EOF")
        return 0
    try:
        evidence = run_preflight()
    except LoopbackAliasUnavailable as exc:
        reason = f"loopback alias unavailable: {exc}"
        result = {
            "case": "A1",
            "status": "SKIP",
            "reason": reason,
            "python": sys.version.split()[0],
            "platform": platform.platform(),
        }
        _write_result(args.out, result)
        print(f"SKIP: A1 {reason}")
        return SKIP_EXIT
    except Exception as exc:  # noqa: BLE001
        print(f"FAIL: A1 {exc}", file=sys.stderr)
        return 1
    result = {
        "case": "A1",
        "status": "PASS",
        "evidence": evidence,
        "python": sys.version.split()[0],
        "platform": platform.platform(),
    }
    _write_result(args.out, result)
    print("PASS: fixed bind, collision, source selection, reverse data after EOF")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
