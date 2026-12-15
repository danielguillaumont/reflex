"""Timeline logic shared by every provider (BUILD_PLAN section 8).

Providers return raw events. ``process`` sorts them, separates Reflex's own calls, splits at
the leak time, marks networks and user agents never seen before the leak, and groups
machine-speed bursts.
"""

from __future__ import annotations

import re
from collections.abc import Iterable
from dataclasses import dataclass
from datetime import timedelta

from reflex_responder.models import Event, Phase
from reflex_responder.providers.base import Ctx

RESPONDER_MARK = "reflex/"
BURST_GAP = timedelta(seconds=5)
BURST_MIN = 5
# The roles docs/permissions.md tells you to create for Reflex, in any account.
OWN_ROLES = ("ReflexReadOnly", "ReflexContain")
_OWN_ARN = re.compile(
    r"^arn:aws[\w-]*:(?:iam::\d{12}:role/|sts::\d{12}:assumed-role/)"
    rf"(?:{'|'.join(OWN_ROLES)})(?:/|$)"
)


@dataclass(frozen=True)
class Responders:
    """Reflex's own identities (v3.0). The documented AWS roles always count; GitHub logins,
    Entra app IDs and other ARNs count when given (``--responder``)."""

    principals: frozenset[str] = frozenset()

    @classmethod
    def of(cls, extra: Iterable[str] = ()) -> Responders:
        return cls(frozenset(p.strip() for p in extra if p.strip()))

    def owns(self, principal: str | None) -> bool:
        if not principal:
            return False
        return principal in self.principals or _OWN_ARN.match(principal) is not None


DEFAULT = Responders()


def carries_mark(e: Event) -> bool:
    """The event carries Reflex's user agent. Anyone can set a user agent."""
    return bool(e.user_agent and RESPONDER_MARK in e.user_agent)


def is_responder(e: Event, own: Responders = DEFAULT, *, trust_mark: bool = False) -> bool:
    """Reflex's own call: Reflex's user agent *and* one of Reflex's identities. Until v3.0 the
    user agent alone was enough (``trust_mark``, kept so earlier races replay), which let anyone
    hide behind it."""
    if not carries_mark(e):
        return False
    return trust_mark or own.owns(e.principal)


def posing(e: Event, own: Responders = DEFAULT) -> bool:
    """Reflex's user agent from someone who isn't Reflex."""
    return carries_mark(e) and not own.owns(e.principal)


def process(events: list[Event], ctx: Ctx) -> list[Event]:
    events = sorted(events, key=lambda e: e.time)
    for e in events:
        # Explain investigates one credential with a person reading the result, so calls with
        # Reflex's user agent are still set aside, but a note names any that didn't come from
        # one of Reflex's identities (v3.0). Sense, which runs alone, doesn't trust the agent.
        e.responder = is_responder(e, trust_mark=True)
        if ctx.leaked_at is None:
            e.phase = Phase.UNSPLIT
        else:
            e.phase = Phase.BEFORE_LEAK if e.time < ctx.leaked_at else Phase.AFTER_LEAK
    suspect = [e for e in events if not e.responder]
    posers = sorted({e.principal or "an unknown identity" for e in events if posing(e)})
    if posers:
        n = sum(1 for e in events if posing(e))
        ctx.notes.append(
            f"{n} call(s) with Reflex's user agent were set aside as Reflex's own, but came from "
            f"{', '.join(posers)}, not from one of Reflex's identities. Reflex's own retest with "
            "the old secret looks like this; anything else is someone hiding behind Reflex's "
            "user agent: read them in the responder section."
        )
    _mark_novelty(suspect, ctx)
    _mark_bursts(suspect)
    return events


def _mark_novelty(suspect: list[Event], ctx: Ctx) -> None:
    if ctx.leaked_at is None:
        return
    before = [e for e in suspect if e.phase is Phase.BEFORE_LEAK]
    nets = {e.ip for e in before if e.ip}
    agents = {e.user_agent for e in before if e.user_agent}
    if not before:
        ctx.notes.append(
            "No activity before the leak in the window, so every network after it counts as new."
        )
    for e in suspect:
        if e.phase is Phase.AFTER_LEAK:
            e.novel_network = bool(e.ip) and e.ip not in nets
            e.novel_agent = bool(e.user_agent) and e.user_agent not in agents


def _mark_bursts(suspect: list[Event]) -> None:
    groups: list[list[Event]] = []
    for e in suspect:
        e.burst_id = None
        last = groups[-1][-1] if groups else None
        if last is not None and e.ip == last.ip and e.time - last.time <= BURST_GAP:
            groups[-1].append(e)
        else:
            groups.append([e])
    n = 0
    for g in groups:
        if len(g) >= BURST_MIN:
            n += 1
            for e in g:
                e.burst_id = n
