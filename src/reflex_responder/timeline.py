"""Timeline logic shared by every provider (BUILD_PLAN section 8).

Providers return raw events. ``process`` sorts them, separates Reflex's own calls, splits at
the leak time, marks networks and user agents never seen before the leak, and groups
machine-speed bursts.
"""

from __future__ import annotations

from datetime import timedelta

from reflex_responder.models import Event, Phase
from reflex_responder.providers.base import Ctx

RESPONDER_MARK = "reflex/"
BURST_GAP = timedelta(seconds=5)
BURST_MIN = 5


def is_responder(e: Event) -> bool:
    return bool(e.user_agent and RESPONDER_MARK in e.user_agent)


def process(events: list[Event], ctx: Ctx) -> list[Event]:
    events = sorted(events, key=lambda e: e.time)
    for e in events:
        e.responder = is_responder(e)
        if ctx.leaked_at is None:
            e.phase = Phase.UNSPLIT
        else:
            e.phase = Phase.BEFORE_LEAK if e.time < ctx.leaked_at else Phase.AFTER_LEAK
    suspect = [e for e in events if not e.responder]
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
