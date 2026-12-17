"""What Sense needs to judge a GitHub web identity exchange (v9.0, ``RFX-S-021`` and
``RFX-S-022``): your GitHub owners, your self-hosted runners' networks, and GitHub's own
Actions address ranges.

``oidc.yaml``::

    owners: [example-org]          # whose subjects you expect
    runners: [198.51.100.0/26]     # self-hosted runner networks
    meta: meta.json                # GitHub's meta endpoint, exported: its "actions" ranges

``meta`` is a path relative to the file, or the ranges inline as ``actions: [...]``.
TODO(verify): the ``actions`` key of https://api.github.com/meta and how often it changes.
"""

from __future__ import annotations

import ipaddress
import json
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import yaml

IPNetwork = ipaddress.IPv4Network | ipaddress.IPv6Network


@dataclass(frozen=True)
class OidcConfig:
    owners: frozenset[str] = frozenset()
    runners: tuple[IPNetwork, ...] = ()
    actions: tuple[IPNetwork, ...] = ()
    has_ranges: bool = False  # GitHub's ranges were given: RFX-S-022 can be judged
    notes: list[str] = field(default_factory=list)

    def on_runner(self, ip: str) -> bool | None:
        """True on a runner, False off them, None when it can't be told (not an address)."""
        try:
            addr = ipaddress.ip_address(ip)
        except ValueError:
            return None
        return any(addr in n for n in (*self.runners, *self.actions))


def _nets(values: object, where: str) -> tuple[IPNetwork, ...]:
    if values is None:
        return ()
    if not isinstance(values, list):
        raise ValueError(f"{where}: a list of networks, such as 198.51.100.0/24")
    try:
        return tuple(ipaddress.ip_network(str(v), strict=False) for v in values)
    except ValueError as e:
        raise ValueError(f"{where}: {e}") from None


def load(path: Path) -> OidcConfig:
    data: Any = yaml.safe_load(path.read_text("utf-8")) or {}
    if not isinstance(data, dict):
        raise ValueError(f"{path.name}: not an oidc.yaml (see docs/trust.md).")
    unknown = set(data) - {"owners", "runners", "meta", "actions"}
    if unknown:
        raise ValueError(f"{path.name}: unknown key(s) {', '.join(sorted(unknown))}.")
    owners = frozenset(str(o).lower() for o in data.get("owners") or [])
    actions = _nets(data.get("actions"), f"{path.name} actions")
    if data.get("meta"):
        meta = json.loads((path.parent / str(data["meta"])).read_text("utf-8"))
        actions += _nets(meta.get("actions") if isinstance(meta, dict) else None, "meta actions")
    return OidcConfig(
        owners=owners,
        runners=_nets(data.get("runners"), f"{path.name} runners"),
        actions=actions,
        has_ranges=bool(actions) or "runners" in data,
    )


__all__ = ["OidcConfig", "load"]
