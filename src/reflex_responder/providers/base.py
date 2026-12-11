"""The provider contract: identify, reach, trace, children. That's the whole design."""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime
from typing import Protocol

from reflex_responder.intake import CredentialRef
from reflex_responder.models import Child, Event, Grant, Identity, SourceCoverage


@dataclass
class Ctx:
    case_id: str
    now: datetime
    window_start: datetime
    window_end: datetime
    leaked_at: datetime | None = None
    notes: list[str] = field(default_factory=list)
    coverage: list[SourceCoverage] = field(default_factory=list)


class Provider(Protocol):
    name: str

    def matches(self, ref: CredentialRef) -> bool: ...

    def identify(self, ref: CredentialRef, ctx: Ctx) -> Identity | None: ...

    def reach(self, ident: Identity, ctx: Ctx) -> list[Grant]: ...

    def trace(self, ref: CredentialRef, ident: Identity, ctx: Ctx) -> list[Event]: ...

    def children(self, ident: Identity, events: list[Event], ctx: Ctx) -> list[Child]: ...

    def next_moves(self, ident: Identity, children: list[Child], ctx: Ctx) -> list[str]: ...
