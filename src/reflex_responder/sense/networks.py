"""Known-good address ranges, from a policy's ``networks`` (BUILD_PLAN 18.3).

A covered address counts as a known network for the burst and new-network detectors. It never
silences a decoy or known-leak signal, and it doesn't change the session-theft detector, which
compares a session with the address it was issued to."""

from __future__ import annotations

import ipaddress
from dataclasses import dataclass, field
from fnmatch import fnmatchcase

IPNetwork = ipaddress.IPv4Network | ipaddress.IPv6Network


@dataclass(frozen=True)
class KnownRange:
    name: str
    networks: tuple[IPNetwork, ...]
    principals: tuple[str, ...] = ("*",)  # glob patterns; "*" means every principal

    def covers(self, ip: str, principal: str | None) -> bool:
        try:
            addr = ipaddress.ip_address(ip)
        except ValueError:
            return False  # a service name such as ec2.amazonaws.com
        if not any(addr in n for n in self.networks):
            return False
        return any(fnmatchcase(principal or "", p) for p in self.principals)


@dataclass(frozen=True)
class KnownNetworks:
    ranges: tuple[KnownRange, ...] = field(default_factory=tuple)

    def covers(self, ip: str | None, principal: str | None) -> str | None:
        """The name of the first range covering ``ip`` for ``principal``, if any."""
        if not ip:
            return None
        return next((r.name for r in self.ranges if r.covers(ip, principal)), None)
