#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 mxcat contributors
# SPDX-License-Identifier: MPL-2.0
"""Read-only mDNS smoke preflight for local signaling CI jobs.

Checks whether an eligible multicast-capable private IPv4 interface exists,
whether the UDP multicast socket can bind and join the group, and whether an
Avahi daemon pid file is present. No system resolver or service is modified.
"""

from __future__ import annotations

import argparse
import fcntl
import ipaddress
import json
import os
import shutil
import socket
import struct
import subprocess
import sys
from pathlib import Path
from typing import Any

MDNS_GROUP = "224.0.0.251"
MDNS_PORT = 5353
SIOCGIFADDR = 0x8915
IFF_UP = 0x1
IFF_MULTICAST = 0x1000


def interface_ipv4(name: str) -> str | None:
    if not name or len(name.encode()) > 15:
        return None
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
            request = struct.pack("256s", name.encode()[:15])
            response = fcntl.ioctl(sock.fileno(), SIOCGIFADDR, request)
            return socket.inet_ntoa(response[20:24])
    except OSError:
        return None


def interface_flags(name: str) -> int | None:
    path = Path("/sys/class/net") / name / "flags"
    try:
        return int(path.read_text(encoding="ascii").strip(), 16)
    except (OSError, ValueError):
        return None


def iproute_interfaces() -> list[str]:
    ip = shutil.which("ip")
    if not ip:
        return []
    try:
        result = subprocess.run(
            [ip, "-o", "-4", "addr", "show"],
            text=True,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            timeout=5.0,
            check=False,
        )
    except (OSError, subprocess.TimeoutExpired):
        return []
    if result.returncode != 0:
        return []
    names: list[str] = []
    for line in result.stdout.splitlines():
        parts = line.split()
        if len(parts) >= 4 and parts[2] == "inet":
            name = parts[1].rstrip(":")
            if name not in names:
                names.append(name)
    return names


def is_private_ipv4(value: str) -> bool:
    try:
        addr = ipaddress.IPv4Address(value)
    except ValueError:
        return False
    return addr.is_private and not addr.is_loopback and not addr.is_link_local


def multicast_socket_ok(interface: str | None, interface_ip: str | None) -> tuple[bool, str]:
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        if hasattr(socket, "SO_REUSEPORT"):
            try:
                sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEPORT, 1)
            except OSError:
                pass
        try:
            sock.bind(("0.0.0.0", MDNS_PORT))
        except OSError as exc:
            return False, f"UDP multicast port {MDNS_PORT} bind unavailable: {exc}"
        if interface and interface_ip:
            mreq = socket.inet_aton(MDNS_GROUP) + socket.inet_aton(interface_ip)
            try:
                sock.setsockopt(socket.IPPROTO_IP, socket.IP_ADD_MEMBERSHIP, mreq)
            except OSError as exc:
                return False, f"multicast group join unavailable on {interface}: {exc}"
        return True, "UDP multicast bind/join available"
    finally:
        sock.close()


def avahi_detected() -> bool:
    return any(Path(path).exists() for path in ("/run/avahi-daemon/pid", "/var/run/avahi-daemon/pid"))


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--interface", help="explicit interface override (or MXCAT_MDNS_INTERFACE)")
    parser.add_argument("--out", type=Path, help="write JSON result")
    parser.add_argument("--dry-run", action="store_true")
    args = parser.parse_args()
    if args.dry_run:
        print("dry-run: check multicast-capable private IPv4 interface, UDP 5353 socket, Avahi pid, and direct-mode fallback")
        return 0

    requested = args.interface or os.environ.get("MXCAT_MDNS_INTERFACE")
    result: dict[str, Any] = {
        "case": "MDNS-PREFLIGHT",
        "iproute2": shutil.which("ip") is not None,
        "avahi_detected": avahi_detected(),
        "requested_interface": requested,
    }
    reasons: list[str] = []
    candidates: list[str] = []
    if requested:
        candidates = [requested]
    else:
        candidates = iproute_interfaces()
        if not candidates:
            reasons.append("iproute2 unavailable or no IPv4 interfaces discovered; set MXCAT_MDNS_INTERFACE")
    selected: dict[str, Any] | None = None
    for name in candidates:
        ip = interface_ipv4(name)
        flags = interface_flags(name)
        if ip is None:
            reasons.append(f"{name}: no IPv4 address")
            continue
        if flags is None or not (flags & IFF_UP) or not (flags & IFF_MULTICAST):
            reasons.append(f"{name}: interface is down or not multicast capable")
            continue
        if not is_private_ipv4(ip):
            reasons.append(f"{name}: IPv4 {ip} is not a permitted private address")
            continue
        if name == "lo":
            reasons.append("lo: loopback is not eligible for mxcat mDNS interface selection")
            continue
        ok, detail = multicast_socket_ok(name, ip)
        if not ok:
            reasons.append(f"{name}: {detail}")
            continue
        selected = {"interface": name, "ipv4": ip, "multicast_socket": detail}
        break

    if selected is not None and result["avahi_detected"]:
        result["available"] = False
        result["reason"] = "Avahi daemon pid file present; interface-scoped socket sharing is not verified (use explicit direct mode)"
        result["selected"] = selected
    elif selected is not None:
        result["available"] = True
        result["reason"] = "multicast-capable private IPv4 interface available"
        result["selected"] = selected
    else:
        result["available"] = False
        if result["avahi_detected"]:
            reasons.append("Avahi daemon pid file present; scope sharing not verified")
        result["reason"] = "; ".join(reasons) if reasons else "no eligible multicast-capable private IPv4 interface"

    # Loopback socket-only smoke feasibility is separate from mxcat interface eligibility.
    loop_ok, loop_detail = multicast_socket_ok("lo", "127.0.0.1")
    result["loopback_socket_smoke"] = {"available": loop_ok, "detail": loop_detail}

    if args.out:
        args.out.parent.mkdir(parents=True, exist_ok=True)
        args.out.write_text(json.dumps(result, indent=2) + "\n", encoding="utf-8")
    print(("AVAILABLE" if result["available"] else "SKIP") + f": mDNS preflight: {result['reason']}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
