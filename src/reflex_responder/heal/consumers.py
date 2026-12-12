"""Who used a credential before the incident: its consumers (BUILD_PLAN 20.3).

A consumer is everything that must get the replacement before the old credential can go.
Logs never name a machine, so consumers are grouped by what the logs do show:
- AWS keys and GitHub tokens: the user agent without version numbers (the tool and how it is
  set up). A tool upgrade isn't a new consumer.
- Entra secrets: the resource signed in to. Service principal sign-ins carry no user agent.

Each consumer lists its networks: the policy's name for a known range, or the address itself,
never a guess. A consumer seen from one address, or only inside one known network, is
**confirmed**. One seen from several unnamed addresses is **possible**: one machine that moves,
or several hosts with the same tool."""

from __future__ import annotations

import hashlib
import ipaddress
from collections import defaultdict
from datetime import datetime
from itertools import pairwise

from pydantic import BaseModel, ConfigDict, Field

from reflex_responder.models import Event, Grade, Result
from reflex_responder.sense.baseline import service
from reflex_responder.sense.detectors import agent_family
from reflex_responder.sense.networks import KnownNetworks

NO_AGENT = "no user agent"


class Consumer(BaseModel):
    model_config = ConfigDict(extra="forbid")

    id: str = Field(description="Stable across runs: derived from the grouping key")
    by: str = Field(description="agent or resource: what the logs grouped it by")
    key: str = Field(description="The agent family or the resource name")
    agents: list[str] = Field(default_factory=list, description="The user agents seen, in full")
    addresses: list[str] = Field(default_factory=list)
    networks: list[str] = Field(
        default_factory=list, description="Known network names, then unnamed addresses"
    )
    repositories: list[str] = Field(default_factory=list)
    services: list[str] = Field(default_factory=list)
    sequential: bool = Field(
        False, description="Several addresses, used one after another: a host that moved"
    )
    first_seen: datetime
    last_seen: datetime
    events: int
    failures: int = 0
    grade: Grade
    why: str

    @property
    def label(self) -> str:
        where = self.networks[0] if len(self.networks) == 1 else f"{len(self.networks)} networks"
        return f"{self.key} from {where}"


def is_reflex(e: Event) -> bool:
    """Reflex's own call: flagged by Explain, or carrying Reflex's user agent."""
    return e.responder or (e.user_agent or "").startswith("reflex/")


def is_address(ip: str | None) -> bool:
    if not ip:
        return False
    try:
        ipaddress.ip_address(ip)
    except ValueError:
        return False
    return True


def group_key(e: Event) -> tuple[str, str]:
    if e.source.startswith("entra"):
        return "resource", e.target or "unknown resource"
    return "agent", agent_family(e.user_agent) if e.user_agent else NO_AGENT


def consumer_id(by: str, key: str) -> str:
    return "c-" + hashlib.sha256(f"{by}:{key}".encode()).hexdigest()[:8]


def find(
    events: list[Event],
    credential_id: str,
    *,
    until: datetime | None = None,
    networks: KnownNetworks | None = None,
) -> list[Consumer]:
    """The consumers of ``credential_id`` in events before ``until``. Reflex's own calls, and
    calls an AWS service makes on the credential's behalf, are left out."""
    known = networks or KnownNetworks()
    groups: dict[tuple[str, str], list[Event]] = defaultdict(list)
    for e in events:
        if e.credential_id != credential_id or is_reflex(e):
            continue
        if until is not None and e.time >= until:
            continue
        if e.ip and not is_address(e.ip):
            continue  # e.g. cloudformation.amazonaws.com acting for the caller
        groups[group_key(e)].append(e)

    out = []
    for (by, key), evs in groups.items():
        addresses = sorted({e.ip for e in evs if e.ip})
        principal = next((e.principal for e in evs if e.principal), None)
        names = {a: known.covers(a, principal) for a in addresses}
        named = sorted({n for n in names.values() if n})
        unnamed = [a for a, n in names.items() if not n]
        if len(addresses) <= 1 or (len(named) == 1 and not unnamed):
            grade = Grade.CONFIRMED
            why = "seen from one place" if addresses else "seen without an address"
        else:
            grade = Grade.POSSIBLE
            why = (
                f"seen from {len(addresses)} addresses: one machine that moves, or several "
                "hosts with the same tool"
            )
        spans = sorted(
            (min(e.time for e in evs if e.ip == a), max(e.time for e in evs if e.ip == a))
            for a in addresses
        )
        sequential = len(spans) > 1 and all(
            later[0] > earlier[1] for earlier, later in pairwise(spans)
        )
        out.append(
            Consumer(
                id=consumer_id(by, key),
                by=by,
                key=key,
                agents=sorted({e.user_agent for e in evs if e.user_agent}),
                addresses=addresses,
                networks=named + unnamed,
                repositories=sorted(
                    {e.target for e in evs if e.target and e.source.startswith("github")}
                ),
                services=sorted({service(e) for e in evs if e.source == "cloudtrail"}),
                first_seen=min(e.time for e in evs),
                last_seen=max(e.time for e in evs),
                events=len(evs),
                failures=sum(1 for e in evs if e.result is not Result.SUCCESS),
                grade=grade,
                why=why,
                sequential=sequential,
            )
        )
    return sorted(out, key=lambda c: (c.first_seen, c.id))


def principal_of(events: list[Event], credential_id: str) -> str | None:
    """The principal most often seen with the credential: the user, app or actor that owns it."""
    counts: dict[str, int] = defaultdict(int)
    for e in events:
        if e.credential_id == credential_id and e.principal and not is_reflex(e):
            counts[e.principal] += 1
    return max(counts, key=lambda p: (counts[p], p)) if counts else None
