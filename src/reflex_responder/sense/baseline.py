"""What each credential normally does (BUILD_PLAN 17.1, goal 2).

A baseline holds derived values only: networks, user agents, services and regions seen for a
credential, with counts and first and last times. Never a secret.
"""

from __future__ import annotations

from collections import defaultdict
from datetime import date, datetime
from pathlib import Path
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field

from reflex_responder.models import Event

BASELINE_FILE = "baseline.json"


def service(e: Event) -> str:
    """The service an event belongs to: "iam" for CloudTrail, "repo" for GitHub "repo.access"."""
    if e.source == "cloudtrail":
        return e.action.split(":", 1)[0]
    name = e.action.split(":", 1)[-1]
    return name.split(".", 1)[0]


class CredentialBaseline(BaseModel):
    model_config = ConfigDict(extra="forbid")

    credential: str
    principal: str | None = None
    source: str
    first_seen: datetime
    last_seen: datetime
    events: int = 0
    networks: list[str] = Field(default_factory=list)
    agents: list[str] = Field(default_factory=list)
    services: list[str] = Field(default_factory=list)
    regions: list[str] = Field(default_factory=list)
    days: list[date] = Field(default_factory=list, description="UTC days it was used")

    def knows_network(self, ip: str | None) -> bool:
        return ip is None or ip in self.networks

    def knows_agent(self, agent: str | None) -> bool:
        return agent is None or agent in self.agents


def role_of(principal: str | None) -> str | None:
    """``arn:aws:sts::A:assumed-role/ROLE/`` for an assumed-role ARN, else None."""
    if not principal or ":assumed-role/" not in principal:
        return None
    head, rest = principal.split(":assumed-role/", 1)
    return f"{head}:assumed-role/{rest.split('/', 1)[0]}/"


class Baseline(BaseModel):
    model_config = ConfigDict(extra="forbid")

    schema_version: Literal[1] = 1
    until: datetime | None = Field(None, description="Events before this time were learned")
    credentials: dict[str, CredentialBaseline] = Field(default_factory=dict)

    def get(self, credential: str | None) -> CredentialBaseline | None:
        return self.credentials.get(credential) if credential else None

    def role_sessions(self, principal: str | None) -> CredentialBaseline | None:
        """Every earlier session of the role behind ``principal`` (an assumed-role ARN), merged
        into one: where and how that role's sessions have been used. None for anything else, or
        a role with no history."""
        role = role_of(principal)
        if role is None:
            return None
        mine = [cb for cb in self.credentials.values() if role_of(cb.principal) == role]
        if not mine:
            return None
        return CredentialBaseline(
            credential=role,
            principal=role,
            source=mine[0].source,
            first_seen=min(cb.first_seen for cb in mine),
            last_seen=max(cb.last_seen for cb in mine),
            events=sum(cb.events for cb in mine),
            networks=sorted({n for cb in mine for n in cb.networks}),
            agents=sorted({a for cb in mine for a in cb.agents}),
            services=sorted({s for cb in mine for s in cb.services}),
            regions=sorted({r for cb in mine for r in cb.regions}),
            days=sorted({d for cb in mine for d in cb.days}),
        )

    def merge(self, other: Baseline) -> Baseline:
        """Union of two baselines: sets are joined, counts added, times widened."""
        out = Baseline(until=max((t for t in (self.until, other.until) if t), default=None))
        for cb in [*self.credentials.values(), *other.credentials.values()]:
            have = out.credentials.get(cb.credential)
            if have is None:
                out.credentials[cb.credential] = cb.model_copy(deep=True)
                continue
            have.principal = have.principal or cb.principal
            have.first_seen = min(have.first_seen, cb.first_seen)
            have.last_seen = max(have.last_seen, cb.last_seen)
            have.events += cb.events
            for name in ("networks", "agents", "services", "regions", "days"):
                setattr(have, name, sorted({*getattr(have, name), *getattr(cb, name)}))
        return out

    def save(self, folder: Path) -> Path:
        folder.mkdir(parents=True, exist_ok=True)
        path = folder / BASELINE_FILE
        path.write_text(self.model_dump_json(indent=2) + "\n", encoding="utf-8")
        return path

    @classmethod
    def load(cls, path: Path) -> Baseline:
        return cls.model_validate_json(path.read_text(encoding="utf-8"))


def build(events: list[Event], *, until: datetime | None) -> Baseline:
    """Learn from every event with a credential. Reflex's own calls are never learned."""
    groups: dict[str, list[Event]] = defaultdict(list)
    for e in events:
        if e.credential_id and not e.responder:
            groups[e.credential_id].append(e)
    out = Baseline(until=until)
    for cred, evs in sorted(groups.items()):
        out.credentials[cred] = CredentialBaseline(
            credential=cred,
            principal=next((e.principal for e in evs if e.principal), None),
            source=evs[0].source,
            first_seen=min(e.time for e in evs),
            last_seen=max(e.time for e in evs),
            events=len(evs),
            networks=sorted({e.ip for e in evs if e.ip}),
            agents=sorted({e.user_agent for e in evs if e.user_agent}),
            services=sorted({service(e) for e in evs}),
            regions=sorted({e.region for e in evs if e.region}),
            days=sorted({e.time.date() for e in evs}),
        )
    return out
