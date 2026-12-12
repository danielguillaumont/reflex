"""Sense detectors (BUILD_PLAN 17.3). Each is a pure function: events, baseline and config in,
signals out. ``events`` are the window's events, oldest first, Reflex's own calls removed."""

from __future__ import annotations

from collections import defaultdict
from datetime import timedelta

from reflex_responder.models import Event, Result, Severity
from reflex_responder.sense.baseline import Baseline, service
from reflex_responder.sense.inputs import HoneyList, LeakReport
from reflex_responder.sense.signals import Signal, evidence, networks, when

HONEY = "RFX-S-001"
LEAK = "RFX-S-002"
BURST = "RFX-S-003"

BURST_GAP = timedelta(seconds=5)
BURST_MIN = 5


def by_credential(events: list[Event]) -> dict[str, list[Event]]:
    out: dict[str, list[Event]] = defaultdict(list)
    for e in events:
        if e.credential_id:
            out[e.credential_id].append(e)
    return out


def _calls(n: int) -> str:
    return f"{n} call" + ("" if n == 1 else "s")


def _principal(evs: list[Event]) -> str | None:
    return next((e.principal for e in evs if e.principal), None)


# -- RFX-S-001 Honey touch --------------------------------------------------------------------


def honey_touch(events: list[Event], honey: HoneyList) -> list[Signal]:
    out = []
    for cred, evs in by_credential(events).items():
        hits = [e for e in evs if honey.matches(cred, e.principal)]
        if not hits:
            continue
        first = hits[0]
        nets = networks(hits)
        out.append(
            Signal(
                detector=HONEY,
                title="Decoy credential used",
                credential=cred,
                principal=_principal(hits),
                source=first.source,
                time=first.time,
                severity=Severity.CRITICAL,
                reason=(
                    f"A decoy credential with no legitimate use made {_calls(len(hits))}, "
                    f"starting {when(first.time)} from {', '.join(nets) or 'an unknown network'}."
                ),
                evidence=evidence(hits),
                first_event=first.time,
                networks=nets,
            )
        )
    return out


# -- RFX-S-002 Known leak used ----------------------------------------------------------------


def known_leak(events: list[Event], leaks: LeakReport) -> list[Signal]:
    found = leaks.by_credential()
    out = []
    for cred, evs in by_credential(events).items():
        leak = found.get(cred)
        if leak is None:
            continue
        after = [e for e in evs if leak.found_at is None or e.time >= leak.found_at]
        if not after:
            continue
        first = after[0]
        since = f"committed {when(leak.found_at)}" if leak.found_at else "date unknown"
        nets = networks(after)
        out.append(
            Signal(
                detector=LEAK,
                title="Leaked credential used",
                credential=cred,
                principal=_principal(after),
                source=first.source,
                time=first.time,
                severity=Severity.CRITICAL,
                reason=(
                    f"{leak.scanner} found this credential in {leak.where} ({since}); it made "
                    f"{_calls(len(after))} after that, the first at {when(first.time)} from "
                    f"{', '.join(nets) or 'an unknown network'}."
                ),
                evidence=evidence(after),
                first_event=first.time,
                networks=nets,
            )
        )
    return out


# -- RFX-S-003 Machine-speed burst from a new place -------------------------------------------


def bursts(evs: list[Event]) -> list[list[Event]]:
    """Runs of at least BURST_MIN calls from one network, each at most BURST_GAP after the last."""
    groups: list[list[Event]] = []
    for e in evs:
        last = groups[-1][-1] if groups else None
        if last is not None and e.ip == last.ip and e.time - last.time <= BURST_GAP:
            groups[-1].append(e)
        else:
            groups.append([e])
    return [g for g in groups if len(g) >= BURST_MIN]


def new_place_burst(events: list[Event], baseline: Baseline) -> list[Signal]:
    out = []
    for cred, evs in by_credential(events).items():
        known = baseline.get(cred)
        for g in bursts(evs):
            ip = g[0].ip
            agents = {e.user_agent for e in g if e.user_agent}
            new_net = ip is not None and not (known and known.knows_network(ip))
            new_agents = sorted(a for a in agents if not (known and known.knows_agent(a)))
            if not new_net and not new_agents:
                continue  # a fast run from a known place: CI doing its job
            seconds = max((g[-1].time - g[0].time).total_seconds(), 1.0)
            denied = sum(e.result is Result.DENIED for e in g)
            services = sorted({service(e) for e in g})
            novelty = []
            if new_net:
                novelty.append(f"{ip} was never seen for this credential")
            if new_agents:
                novelty.append(f"new user agent {new_agents[0]!r}")
            if known is None:
                novelty = ["the credential has no history in these logs"]
            out.append(
                Signal(
                    detector=BURST,
                    title="Machine-speed burst from a new place",
                    credential=cred,
                    principal=_principal(g),
                    source=g[0].source,
                    time=g[BURST_MIN - 1].time,
                    severity=Severity.HIGH,
                    reason=(
                        f"{_calls(len(g))} in {seconds:.0f} s from {ip or 'an unknown network'} "
                        f"({len(g) / seconds:.1f} per second) across {len(services)} service(s), "
                        f"{denied} denied; {'; '.join(novelty)}."
                    ),
                    evidence=evidence(g),
                    first_event=g[0].time,
                    networks=[ip] if ip else [],
                )
            )
    return out
