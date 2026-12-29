"""Framework configuration and the safety guard that keeps testing legal.

This framework is an *offensive* testing tool. It must only ever be pointed at a
deliberately vulnerable application that the operator is authorised to attack,
running on their own machine. To make misuse hard by accident, the target host
is validated here and anything that is not a loopback or private (RFC 1918)
address is rejected unless the operator explicitly sets ``allow_external=True``.
"""
from __future__ import annotations

import ipaddress
import socket
from dataclasses import dataclass, field
from urllib.parse import urlparse


class UnsafeTargetError(Exception):
    """Raised when the configured target is not a local / private instance."""


def _host_is_local_or_private(host: str) -> bool:
    """True if ``host`` resolves only to loopback or RFC 1918 private addresses."""
    if host in ("localhost",):
        return True
    try:
        infos = socket.getaddrinfo(host, None)
    except socket.gaierror:
        # Unresolvable host: treat as unsafe, the caller must opt in.
        return False
    addresses = {info[4][0] for info in infos}
    if not addresses:
        return False
    for addr in addresses:
        try:
            ip = ipaddress.ip_address(addr)
        except ValueError:
            return False
        if not (ip.is_loopback or ip.is_private):
            return False
    return True


@dataclass
class Config:
    """Everything a run needs to reach a target and set up test identities."""

    base_url: str = "http://127.0.0.1:5000"
    timeout: float = 15.0

    # Admin credentials for the few tests that need an authorised approver.
    # vuln-bank ships a default admin; override for a different target.
    admin_username: str = "admin"
    admin_password: str = "admin123"
    run_admin_tests: bool = True

    # Merchant-flow tests register their own merchant; set False to skip them.
    run_merchant_tests: bool = True

    # Concurrency used by race-condition tests.
    race_threads: int = 20

    # Escape hatch for an authorised engagement on a non-local target.
    allow_external: bool = False

    # Populated by validate().
    host: str = field(default="", init=False)

    def validate(self) -> "Config":
        parsed = urlparse(self.base_url)
        if parsed.scheme not in ("http", "https"):
            raise UnsafeTargetError(f"Unsupported URL scheme: {self.base_url!r}")
        if not parsed.hostname:
            raise UnsafeTargetError(f"Could not parse a host from {self.base_url!r}")
        self.host = parsed.hostname
        if not self.allow_external and not _host_is_local_or_private(self.host):
            raise UnsafeTargetError(
                f"Refusing to target {self.host!r}: it is not a loopback or private "
                "address. This tool is for a local, deliberately vulnerable app you "
                "are authorised to test. If you have written authorisation for this "
                "target, set allow_external=True (CLI: --allow-external)."
            )
        return self
