#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 mxcat contributors
# SPDX-License-Identifier: MPL-2.0
"""Runbook A1 OS preflight: fixed bind, collision, source selection, half-close.

This is the Python preflight from signaling.md section 6 A1. It requires only
Python 3 and uses 127.0.0.1/127.0.0.2/127.0.0.3 loopback aliases.
"""

from __future__ import annotations

import argparse
import errno
import json
import platform
import socket
import sys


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
                assert exc.errno == errno.EADDRINUSE, exc
                evidence.append("duplicate_bind=EADDRINUSE")
            else:
                raise AssertionError("duplicate bind succeeded")
        for source in ("127.0.0.2", "127.0.0.3"):
            with socket.create_connection(
                addr, timeout=3, source_address=(source, 0)
            ) as client:
                conn, peer = listener.accept()
                with conn:
                    conn.settimeout(3)
                    assert peer[0] == source, (peer, source)
                    client.sendall(b"request")
                    client.shutdown(socket.SHUT_WR)
                    with conn.makefile("rb") as reader:
                        assert reader.read() == b"request"
                    conn.sendall(b"response")
                    conn.shutdown(socket.SHUT_WR)
                    with client.makefile("rb") as reader:
                        assert reader.read() == b"response"
                evidence.append(f"source={source},reverse_after_eof=ok")
    return evidence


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
    if args.out:
        with open(args.out, "w", encoding="utf-8") as handle:
            json.dump(result, handle, indent=2)
            handle.write("\n")
    print("PASS: fixed bind, collision, source selection, reverse data after EOF")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
