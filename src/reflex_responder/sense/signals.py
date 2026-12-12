"""What a detector returns (BUILD_PLAN 17.4)."""

from __future__ import annotations

from datetime import datetime

from pydantic import BaseModel, ConfigDict, Field

from reflex_responder.models import Event, Severity

MAX_EVIDENCE = 50


class Signal(BaseModel):
    """One detector's finding about one credential, with the events behind it."""

    model_config = ConfigDict(extra="forbid")

    detector: str = Field(description="RFX-S-00x")
    title: str
    credential: str
    principal: str | None = None
    source: str
    time: datetime = Field(description="When the detector could first have fired (log time)")
    severity: Severity
    reason: str = Field(description="One plain sentence a responder can act on")
    evidence: list[str] = Field(default_factory=list, description="raw_ref of each event")
    first_event: datetime
    exposed_at: datetime | None = Field(
        None, description="When the credential is known to have been exposed, if earlier"
    )
    networks: list[str] = Field(default_factory=list)


def evidence(events: list[Event]) -> list[str]:
    refs = [e.raw_ref for e in events if e.raw_ref]
    return refs[:MAX_EVIDENCE]


def networks(events: list[Event]) -> list[str]:
    return sorted({e.ip for e in events if e.ip})


def when(t: datetime) -> str:
    return t.strftime("%Y-%m-%d %H:%M:%S UTC")
