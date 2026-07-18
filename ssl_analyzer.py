#!/usr/bin/env python3
"""SSL/TLS certificate analyzer for remote hosts."""

from __future__ import annotations

import argparse
import json
import socket
import ssl
import sys
from datetime import datetime, timezone
from pathlib import Path


def fetch_cert(host: str, port: int, timeout: float) -> dict:
    context = ssl.create_default_context()
    with socket.create_connection((host, port), timeout=timeout) as sock:
        with context.wrap_socket(sock, server_hostname=host) as tls:
            cert = tls.getpeercert()

    not_before = datetime.strptime(cert["notBefore"], "%b %d %H:%M:%S %Y %Z").replace(tzinfo=timezone.utc)
    not_after = datetime.strptime(cert["notAfter"], "%b %d %H:%M:%S %Y %Z").replace(tzinfo=timezone.utc)
    days_left = (not_after - datetime.now(timezone.utc)).days

    subject = dict(x[0] for x in cert.get("subject", ()))
    issuer = dict(x[0] for x in cert.get("issuer", ()))
    san = [value for kind, value in cert.get("subjectAltName", ()) if kind == "DNS"]

    warnings = []
    if days_left < 0:
        warnings.append("Certificate expired")
    elif days_left <= 30:
        warnings.append(f"Certificate expires in {days_left} days")

    return {
        "host": host,
        "port": port,
        "subject_cn": subject.get("commonName"),
        "issuer_cn": issuer.get("commonName"),
        "valid_from": not_before.isoformat(),
        "valid_until": not_after.isoformat(),
        "days_remaining": days_left,
        "san": san,
        "warnings": warnings,
    }


def main() -> int:
    parser = argparse.ArgumentParser(description="SSL certificate analyzer")
    parser.add_argument("host", help="Target hostname")
    parser.add_argument("--port", type=int, default=443)
    parser.add_argument("--timeout", type=float, default=5.0)
    parser.add_argument("--output", type=Path, help="Save JSON report")
    args = parser.parse_args()

    report = fetch_cert(args.host, args.port, args.timeout)

    print(f"[+] Host: {report['host']}:{report['port']}")
    print(f"    Subject: {report['subject_cn']}")
    print(f"    Issuer: {report['issuer_cn']}")
    print(f"    Valid until: {report['valid_until']} ({report['days_remaining']} days left)")
    if report["san"]:
        print(f"    SANs: {', '.join(report['san'][:5])}")
    for warning in report["warnings"]:
        print(f"    [!] {warning}")

    if args.output:
        args.output.write_text(json.dumps(report, indent=2), encoding="utf-8")
        print(f"[+] Saved: {args.output}")

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
