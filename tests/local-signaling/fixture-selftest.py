#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 mxcat contributors
# SPDX-License-Identifier: MPL-2.0
"""Validate the disposable OpenSSL fixture and a loopback mTLS handshake.

The harness checks the certificate lifecycle, permissions, peer-name files,
negative identities, and one independent Python TLS handshake with ALPN
``mxcat-signal/1``. It validates fixture behavior only; it does not test the
mxcat binary, WebRTC, or the production CLI.
"""

from __future__ import annotations

import argparse
import datetime as dt
import json
import os
import shutil
import socket
import ssl
import stat
import subprocess
import sys
import tempfile
import threading
from pathlib import Path
from typing import Any

HERE = Path(__file__).resolve().parent
EXPECTATIONS = HERE / "fixture-expectations.json"
ALPN = "mxcat-signal/1"


def run(cmd: list[str], cwd: Path | None = None, timeout: float = 20.0) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        cmd,
        cwd=str(cwd) if cwd else None,
        text=True,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        timeout=timeout,
        check=False,
    )


def mode_of(path: Path) -> int:
    return stat.S_IMODE(path.lstat().st_mode)


def check_layout(lab: Path, expectations: dict[str, Any], clients: int) -> list[str]:
    errors: list[str] = []
    roles = {"listener": lab / "listener", "connector": lab / "connector"}
    for index in range(2, clients + 1):
        roles[f"connector{index}"] = lab / f"connector{index}"

    for path in lab.rglob("*"):
        if path.is_symlink():
            errors.append(f"symlink present: {path.relative_to(lab)}")
        if path.is_dir() and mode_of(path) != 0o700:
            errors.append(f"directory mode {mode_of(path):04o} is not 0700: {path.relative_to(lab)}")

    for role, directory in roles.items():
        if not directory.is_dir():
            errors.append(f"missing identity directory: {role}")
            continue
        if mode_of(directory) != 0o700:
            errors.append(f"{role} directory mode {mode_of(directory):04o} is not 0700")
        expected_files = set(expectations["roles"]["connector" if role != "listener" else "listener"]["identity_files"])
        present = {p.name for p in directory.iterdir()}
        if present != expected_files:
            errors.append(f"{role} files {sorted(present)} do not match {sorted(expected_files)}")
        if mode_of(directory / "key.pem") != 0o600:
            errors.append(f"{role} key.pem mode {mode_of(directory / 'key.pem'):04o} is not 0600")
        for name in expected_files:
            path = directory / name
            if not path.is_file() or path.is_symlink():
                errors.append(f"{role}/{name} is not a regular file")

    for path in lab.rglob("ca.key"):
        errors.append(f"CA private key remained: {path.relative_to(lab)}")
    for pattern in ("*.csr", "*.srl", "extensions"):
        for path in lab.rglob(pattern):
            errors.append(f"temporary signing file remained: {path.relative_to(lab)}")
    for required in ("negative/wrong-ca/connector", "negative/wrong-role/server-as-client/connector",
                     "negative/wrong-role/client-as-server/listener", "negative/wrong-san/connector",
                     "negative/expired/connector", "negative/missing-cert/connector"):
        if not (lab / required).is_dir():
            errors.append(f"missing negative identity directory: {required}")
    if (lab / "negative/missing-cert/connector/cert.pem").exists():
        errors.append("missing-cert negative fixture unexpectedly contains cert.pem")
    if mode_of(lab / "negative/missing-cert/connector/key.pem") != 0o600:
        errors.append("missing-cert negative key mode is not 0600")
    return errors


def cert_field(path: Path, *options: str) -> str:
    result = run(["openssl", "x509", "-in", str(path), "-noout", *options])
    if result.returncode != 0:
        raise RuntimeError(f"openssl x509 failed for {path.name}: {result.stderr.strip()}")
    return result.stdout.strip()


def parse_cert_time(value: str) -> dt.datetime:
    return dt.datetime.strptime(value.strip(), "%b %d %H:%M:%S %Y %Z").replace(tzinfo=dt.timezone.utc)


def check_certificates(lab: Path, expectations: dict[str, Any], clients: int) -> list[str]:
    errors: list[str] = []
    expected_listener_peers = ["connector.mxcat.test"] + [f"connector{i}.mxcat.test" for i in range(2, clients + 1)]
    role_specs = {
        "listener": {
            "san": expectations["roles"]["listener"]["san"],
            "extended_key_usage": expectations["roles"]["listener"]["extended_key_usage"],
            "peer_names": expected_listener_peers,
        },
        "connector": expectations["roles"]["connector"],
    }
    for index in range(2, clients + 1):
        role_specs[f"connector{index}"] = {
            "san": f"connector{index}.mxcat.test",
            "extended_key_usage": "clientAuth",
            "peer_names": ["listener.mxcat.test"],
        }
    for role, spec in role_specs.items():
        directory = lab / role
        cert = directory / "cert.pem"
        if not cert.is_file():
            errors.append(f"{role}: missing cert.pem")
            continue
        try:
            dates = cert_field(cert, "-dates").splitlines()
            not_before = parse_cert_time(dates[0].split("=", 1)[1])
            not_after = parse_cert_time(dates[1].split("=", 1)[1])
            if not (not_before < dt.datetime.now(dt.timezone.utc) < not_after):
                errors.append(f"{role}: cert.pem is not currently valid")
            if (not_after - not_before) > dt.timedelta(days=1, minutes=5):
                errors.append(f"{role}: cert.pem validity exceeds one day")
            subject = cert_field(cert, "-subject")
            if f"CN = {spec['san']}" not in subject and f"CN={spec['san']}" not in subject:
                errors.append(f"{role}: unexpected subject {subject!r}")
            san_text = cert_field(cert, "-ext", "subjectAltName")
            eku_text = cert_field(cert, "-ext", "extendedKeyUsage")
            if f"DNS:{spec['san']}" not in san_text:
                errors.append(f"{role}: missing DNS SAN {spec['san']}")
            eku_display = {
                "serverAuth": "TLS Web Server Authentication",
                "clientAuth": "TLS Web Client Authentication",
            }.get(spec["extended_key_usage"], spec["extended_key_usage"])
            if eku_display not in eku_text:
                errors.append(f"{role}: missing EKU {spec['extended_key_usage']}")
            peer_names = (directory / "peer-name").read_text(encoding="utf-8").splitlines()
            if peer_names != list(spec["peer_names"]):
                errors.append(f"{role}: peer-name {peer_names!r} does not match {spec['peer_names']!r}")
        except Exception as exc:  # noqa: BLE001
            errors.append(f"{role}: certificate inspection failed: {exc}")

    listener_peers = (lab / "listener" / "peer-name").read_text(encoding="utf-8").splitlines()
    expected_peers = ["connector.mxcat.test"] + [f"connector{i}.mxcat.test" for i in range(2, clients + 1)]
    if listener_peers != expected_peers:
        errors.append(f"listener peer-name {listener_peers!r} does not match {expected_peers!r}")

    verify_server = run([
        "openssl", "verify", "-CAfile", str(lab / "ca.pem"), "-purpose", "sslserver",
        "-verify_hostname", "listener.mxcat.test", str(lab / "listener" / "cert.pem"),
    ])
    if verify_server.returncode != 0:
        errors.append(f"positive server verification failed: {verify_server.stderr.strip()}")
    for index in range(1, clients + 1):
        role = "connector" if index == 1 else f"connector{index}"
        san = "connector.mxcat.test" if index == 1 else f"connector{index}.mxcat.test"
        result = run([
            "openssl", "verify", "-CAfile", str(lab / "ca.pem"), "-purpose", "sslclient",
            "-verify_hostname", san, str(lab / role / "cert.pem"),
        ])
        if result.returncode != 0:
            errors.append(f"positive client verification failed for {role}: {result.stderr.strip()}")
    return errors


def build_contexts(server_dir: Path, client_dir: Path, client_alpn: str = ALPN) -> tuple[ssl.SSLContext, ssl.SSLContext]:
    server = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    server.load_verify_locations(cafile=str(server_dir / "ca.pem"))
    server.load_cert_chain(str(server_dir / "cert.pem"), str(server_dir / "key.pem"))
    server.verify_mode = ssl.CERT_REQUIRED
    server.set_alpn_protocols([ALPN])

    client = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    client.load_verify_locations(cafile=str(client_dir / "ca.pem"))
    client.load_cert_chain(str(client_dir / "cert.pem"), str(client_dir / "key.pem"))
    client.check_hostname = True
    client.verify_mode = ssl.CERT_REQUIRED
    client.set_alpn_protocols([client_alpn])
    return server, client


def allowed_peer_names(server_dir: Path) -> set[str]:
    return {line.strip().lower() for line in (server_dir / "peer-name").read_text(encoding="utf-8").splitlines() if line.strip()}


def cert_sans(cert: dict[str, Any]) -> set[str]:
    return {value.lower() for kind, value in cert.get("subjectAltName", ()) if kind == "DNS"}


def mutual_tls_attempt(server_dir: Path, client_dir: Path) -> tuple[bool, str]:
    """Run one loopback mTLS attempt and return (accepted_by_fixture, detail)."""
    if not (server_dir / "cert.pem").is_file() or not (client_dir / "cert.pem").is_file():
        return False, "missing certificate file"
    try:
        server_ctx, client_ctx = build_contexts(server_dir, client_dir)
    except Exception as exc:  # noqa: BLE001
        return False, f"context error: {exc}"

    listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    listener.bind(("127.0.0.1", 0))
    listener.listen(1)
    listener.settimeout(3.0)
    port = listener.getsockname()[1]
    outcome: dict[str, Any] = {}

    def server_worker() -> None:
        try:
            raw, _ = listener.accept()
            with raw:
                raw.settimeout(3.0)
                with server_ctx.wrap_socket(raw, server_side=True) as tls:
                    outcome["server_alpn"] = tls.selected_alpn_protocol()
                    peer = tls.getpeercert()
                    outcome["peer_sans"] = sorted(cert_sans(peer))
                    if tls.selected_alpn_protocol() != ALPN:
                        outcome["server_error"] = "ALPN mismatch"
                        return
                    if not (cert_sans(peer) & allowed_peer_names(server_dir)):
                        outcome["server_error"] = "client SAN mismatch"
                        return
                    frame = tls.recv(64)
                    outcome["frame"] = frame
                    tls.sendall(b"accepted")
        except Exception as exc:  # noqa: BLE001
            outcome["server_error"] = str(exc)
        finally:
            listener.close()

    thread = threading.Thread(target=server_worker, daemon=True)
    thread.start()
    try:
        raw = socket.create_connection(("127.0.0.1", port), timeout=3.0)
        with raw:
            raw.settimeout(3.0)
            with client_ctx.wrap_socket(raw, server_hostname="listener.mxcat.test") as tls:
                outcome["client_alpn"] = tls.selected_alpn_protocol()
                if tls.selected_alpn_protocol() != ALPN:
                    return False, "client ALPN mismatch"
                tls.sendall(b"\x00\x00\x00\x02{}")
                reply = tls.recv(16)
                outcome["reply"] = reply
    except Exception as exc:  # noqa: BLE001
        thread.join(timeout=3.0)
        return False, f"client error: {exc}"
    thread.join(timeout=3.0)
    if outcome.get("server_error"):
        return False, f"server rejected: {outcome['server_error']}"
    if outcome.get("reply") != b"accepted":
        return False, "no acceptance marker"
    if outcome.get("client_alpn") != ALPN or outcome.get("server_alpn") != ALPN:
        return False, "ALPN was not negotiated as mxcat-signal/1"
    if outcome.get("frame") != b"\x00\x00\x00\x02{}":
        return False, "length-prefixed frame was not preserved"
    return True, "mTLS ok with ALPN mxcat-signal/1 and verified connector SAN"


def check_negative_fixtures(lab: Path, expectations: dict[str, Any]) -> list[str]:
    errors: list[str] = []
    ca_verify = str(lab / "listener" / "ca.pem")
    verify_cases = [
        ("negative/wrong-ca/connector/cert.pem", ca_verify, "sslclient", "connector.mxcat.test"),
        ("negative/wrong-role/server-as-client/connector/cert.pem", ca_verify, "sslclient", "connector.mxcat.test"),
        ("negative/wrong-role/client-as-server/listener/cert.pem", ca_verify, "sslserver", "listener.mxcat.test"),
        ("negative/wrong-san/connector/cert.pem", ca_verify, "sslclient", "connector.mxcat.test"),
        ("negative/expired/connector/cert.pem", ca_verify, "sslclient", "connector.mxcat.test"),
    ]
    for rel, ca, purpose, hostname in verify_cases:
        result = run([
            "openssl", "verify", "-CAfile", ca, "-purpose", purpose,
            "-verify_hostname", hostname, str(lab / rel),
        ])
        if result.returncode == 0:
            errors.append(f"negative certificate unexpectedly verified: {rel}")
        elif not (result.stderr + result.stdout).strip():
            errors.append(f"negative certificate produced no verification diagnostic: {rel}")

    if (lab / "negative/missing-cert/connector/cert.pem").exists():
        errors.append("negative/missing-cert/connector/cert.pem exists")

    cases = [
        ("negative/wrong-ca/connector", True),
        ("negative/wrong-role/server-as-client/connector", True),
        ("negative/wrong-role/client-as-server/listener", True),
        ("negative/wrong-san/connector", True),
        ("negative/expired/connector", True),
        ("negative/missing-cert/connector", True),
    ]
    for rel, expect_fail in cases:
        identity = lab / rel
        if rel.endswith("client-as-server/listener"):
            # Swap roles: this identity is presented as the TLS server.
            ok, detail = mutual_tls_attempt(identity, lab / "connector")
            if ok:
                errors.append(f"{rel}: mTLS unexpectedly succeeded ({detail})")
            continue
        ok, detail = mutual_tls_attempt(lab / "listener", identity)
        if expect_fail and ok:
            errors.append(f"{rel}: mTLS unexpectedly succeeded ({detail})")
        if not expect_fail and not ok:
            errors.append(f"{rel}: mTLS unexpectedly failed ({detail})")
    return errors


def check_cleanup() -> list[str]:
    errors: list[str] = []
    tmp = Path(tempfile.mkdtemp(prefix="mxcat-local-cleanup-"))
    lab = tmp / "lab"
    try:
        generated = run([str(HERE / "generate-fixture.sh"), "--out", str(lab)], timeout=30.0)
        if generated.returncode != 0:
            errors.append(f"cleanup fixture generation failed: {generated.stderr.strip()}")
            return errors
        removed = run([str(HERE / "cleanup-fixture.sh"), str(lab)], timeout=20.0)
        if removed.returncode != 0 or lab.exists():
            errors.append("cleanup-fixture.sh did not remove the disposable fixture")
        plain = tmp / "not-a-fixture"
        plain.mkdir(mode=0o700)
        refused = run([str(HERE / "cleanup-fixture.sh"), str(plain)], timeout=20.0)
        if refused.returncode == 0 or not plain.exists():
            errors.append("cleanup-fixture.sh removed a directory without its marker")
    finally:
        shutil.rmtree(tmp, ignore_errors=True)
    return errors


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--fixture", type=Path, help="use an existing fixture instead of generating one")
    parser.add_argument("--clients", type=int, default=1, help="number of connector identities to generate (1..8)")
    parser.add_argument("--out", type=Path, help="write a sanitized JSON result file")
    parser.add_argument("--dry-run", action="store_true", help="print planned checks without writing fixtures")
    args = parser.parse_args()

    if not 1 <= args.clients <= 8:
        parser.error("--clients must be between 1 and 8")
    if args.dry_run:
        version = run(["openssl", "version"])
        print(f"dry-run: openssl: {version.stdout.strip() or version.stderr.strip()}")
        print("dry-run: checks: layout, certificate lifecycle/purpose/SAN, peer-name, mTLS ALPN, negative fixtures, cleanup")
        return 0

    expectations = json.loads(EXPECTATIONS.read_text(encoding="utf-8"))
    temporary_root: Path | None = None
    if args.fixture:
        lab = args.fixture.resolve()
        if not lab.is_dir():
            print(f"error: fixture directory not found: {lab}", file=sys.stderr)
            return 2
    else:
        temporary_root = Path(tempfile.mkdtemp(prefix="mxcat-local-selftest-"))
        lab = temporary_root / "lab"
        generated = run(
            [str(HERE / "generate-fixture.sh"), "--out", str(lab), "--clients", str(args.clients)],
            timeout=45.0,
        )
        if generated.returncode != 0:
            shutil.rmtree(temporary_root, ignore_errors=True)
            print(
                f"error: fixture generation failed: {generated.stderr.strip() or generated.stdout.strip()}",
                file=sys.stderr,
            )
            return 1

    checks: dict[str, str] = {}
    details: list[str] = []

    def record(name: str, errors: list[str], ok_message: str) -> None:
        if errors:
            checks[name] = "FAIL"
            details.extend(f"{name}: {error}" for error in errors)
        else:
            checks[name] = "PASS"
            details.append(f"{name}: {ok_message}")

    try:
        record("layout", check_layout(lab, expectations, args.clients), "private directories, key modes, no CA key or temp files")
        record("certificates", check_certificates(lab, expectations, args.clients), "one-day certs, SAN, EKU and peer-name files verified")
        positive_errors: list[str] = []
        for index in range(1, args.clients + 1):
            role = "connector" if index == 1 else f"connector{index}"
            ok, detail = mutual_tls_attempt(lab / "listener", lab / role)
            if not ok:
                positive_errors.append(f"{role}: {detail}")
        record("mtls", positive_errors, "loopback mTLS handshake with ALPN mxcat-signal/1 and verified SAN")
        record("negative", check_negative_fixtures(lab, expectations), "wrong CA, role, SAN, expired and missing cert rejected")
        record("cleanup", check_cleanup(), "cleanup removes only marked disposable fixtures")
        if temporary_root is not None:
            cleanup_errors: list[str] = []
            removed = run([str(HERE / "cleanup-fixture.sh"), str(lab)], timeout=20.0)
            if removed.returncode != 0 or lab.exists():
                cleanup_errors.append("generated fixture was not removed")
            shutil.rmtree(temporary_root, ignore_errors=True)
            if cleanup_errors:
                checks["teardown"] = "FAIL"
                details.extend(cleanup_errors)
            else:
                checks["teardown"] = "PASS"
        status = "PASS" if all(value == "PASS" for value in checks.values()) else "FAIL"
        result = {
            "case": "FIXTURE",
            "status": status,
            "checks": checks,
            "details": details,
            "clients": args.clients,
            "openssl": run(["openssl", "version"]).stdout.strip(),
            "python": sys.version.split()[0],
        }
        if args.out:
            args.out.parent.mkdir(parents=True, exist_ok=True)
            args.out.write_text(json.dumps(result, indent=2) + "\n", encoding="utf-8")
        for check, value in checks.items():
            print(f"{value}: FIXTURE/{check}")
        if status != "PASS":
            for name, value in checks.items():
                if value == "FAIL":
                    for detail in details:
                        if detail.startswith(f"{name}:"):
                            print(f"detail: {detail}", file=sys.stderr)
            return 1
        print("PASS: FIXTURE fixture lifecycle, permissions, mTLS ALPN and negative identities")
        return 0
    finally:
        if temporary_root is not None:
            shutil.rmtree(temporary_root, ignore_errors=True)


if __name__ == "__main__":
    raise SystemExit(main())
