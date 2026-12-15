"""The shadow engine (BUILD_PLAN 18.5): turn alerts into the decisions a policy would have made.

Nothing here acts. A decision records what Reflex *would* have done, to which credential, at
what log time, which guard stopped it, and what it would have broken.

Guards apply in a fixed order: a suppression first, then the never-list, then the caps. Tier 2
actions are irreversible, so they always end as ``would_ask``: a human decides. Each
credential gets at most one decision per action once it reaches a final outcome
(``would_act``, ``would_ask`` or ``blocked_by_never_list``): Reflex doesn't switch off the same
key twice."""

from __future__ import annotations

import hashlib
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from pathlib import Path
from typing import Literal

from pydantic import BaseModel, Field

from reflex_responder.catalogs import containment_actions
from reflex_responder.sense.alerts import Alert
from reflex_responder.sense.baseline import Baseline, CredentialBaseline
from reflex_responder.sense.signals import Signal
from reflex_responder.shadow.policy import Policy, Rule, provider_of

DECISIONS_FILE = "decisions.jsonl"
SHADOW_MD = "shadow.md"
HOUR = timedelta(hours=1)
DAY = timedelta(days=1)
RECENT_DAYS = 30

Outcome = Literal["would_act", "would_ask", "blocked_by_never_list", "capped", "suppressed"]
OUTCOMES: tuple[Outcome, ...] = (
    "would_act",
    "would_ask",
    "blocked_by_never_list",
    "capped",
    "suppressed",
)
FINAL: frozenset[str] = frozenset({"would_act", "would_ask", "blocked_by_never_list"})

# User-agent fragments that suggest a person at a laptop or in a browser. A hint, not proof.
# TODO(verify): the OS part of current AWS CLI and SDK user agents on Windows and macOS.
PERSON_AGENT_HINTS = ("Windows/", "Darwin/", "macOS", "Mozilla/", "console.amazonaws.com")


class BlastRadius(BaseModel):
    """What the action would break, from what the baseline learned before the alert."""

    days_used: int = Field(description=f"Days with activity in the {RECENT_DAYS} days before")
    services: list[str]
    last_benign_use: datetime | None = Field(
        description="The last use learned before the examined window"
    )
    looks_like: Literal["machine", "person", "workload", "unknown"]
    basis: str = Field(description="Why it looks like that: a hint, not proof")
    breaks: str = Field(description="What the action breaks, from the action catalog")


class Decision(BaseModel):
    """One thing Reflex would have done (or been stopped from doing). Shadow mode only."""

    id: str = Field(description="RFX-D- and 10 hex characters, stable for the same input")
    policy: str
    alert: str
    credential: str
    principal: str | None = None
    source: str
    action: str
    tier: int
    outcome: Outcome
    detectors: list[str] = Field(description="The alert's detectors that this policy names")
    first_event: datetime = Field(description="The earliest event behind the alert")
    fires_at: datetime = Field(description="Log time of the first signal the policy matched")
    lands_at: datetime | None = Field(
        None, description="would_act only: fires_at plus the ratify window"
    )
    guard: str | None = Field(None, description="Which guard stopped it, and why")
    parent: str | None = Field(
        None, description="Lineage (v2.0): the credential that made this one, when followed"
    )
    blast_radius: BlastRadius
    severity: str | None = Field(None, description="The alert's severity (v3.0)")


@dataclass
class Ledger:
    """Guard state that outlives one run: what was already decided, and when Reflex acted.
    ``reflex corpus score`` keeps one per corpus across its daily runs."""

    acted: list[datetime] = field(default_factory=list)
    done: set[tuple[str, str]] = field(default_factory=set)


@dataclass
class _Candidate:
    alert: Alert
    rule: Rule
    signals: list[Signal]
    suppressed: bool

    @property
    def fires_at(self) -> datetime:
        return min(s.time for s in self.signals)


def blast_radius(
    credential: str, source: str, known: CredentialBaseline | None, at: datetime, breaks: str
) -> BlastRadius:
    if known is None:
        return BlastRadius(
            days_used=0,
            services=[],
            last_benign_use=None,
            looks_like="workload" if provider_of(source) == "entra" else "unknown",
            basis="Nothing was learned about this credential before the window.",
            breaks=breaks,
        )
    since = (at - timedelta(days=RECENT_DAYS)).date()
    days = sum(1 for d in known.days if since <= d < at.date())
    if provider_of(source) == "entra":
        looks, basis = "workload", "An app (service principal) signs in with it."
    else:
        hint = next((h for h in PERSON_AGENT_HINTS for a in known.agents if h in a), None)
        if hint:
            looks, basis = "person", f"A learned user agent contains {hint!r}."
        elif known.agents:
            looks, basis = "machine", "No learned user agent looks like a laptop or browser."
        else:
            looks, basis = "unknown", "No user agent was learned."
    return BlastRadius(
        days_used=days,
        services=known.services,
        last_benign_use=known.last_seen,
        looks_like=looks,
        basis=basis,
        breaks=breaks,
    )


def _candidates(alerts: list[Alert], suppressed: list[Alert], policy: Policy) -> list[_Candidate]:
    out = []
    for alert, quiet in [*((a, False) for a in alerts), *((a, True) for a in suppressed)]:
        seen: set[str] = set()
        for rule in policy.policies:
            if rule.do in seen:
                continue
            matched = [s for s in alert.signals if rule.matches(s)]
            if matched:
                seen.add(rule.do)
                out.append(_Candidate(alert, rule, matched, quiet))
    return sorted(out, key=lambda c: (c.fires_at, c.alert.id, c.rule.do))


def window_of(rule: Rule, policy: Policy) -> timedelta:
    """The rule's own ratify window (v2.0), or the policy's."""
    return rule.ratify_window if rule.ratify_window is not None else policy.ratify_window


def _id(alert: str, action: str) -> str:
    return "RFX-D-" + hashlib.sha256(f"{alert}|{action}".encode()).hexdigest()[:10]


def decide(
    alerts: list[Alert],
    policy: Policy,
    baseline: Baseline,
    *,
    suppressed: list[Alert] | None = None,
    ledger: Ledger | None = None,
) -> list[Decision]:
    """Decisions in log-time order. ``suppressed`` are alerts built from signals the policy's
    suppressions silenced; they only ever yield ``suppressed`` decisions."""
    ledger = ledger if ledger is not None else Ledger()
    actions = containment_actions()
    decisions: list[Decision] = []
    this_run: set[tuple[str, str, str]] = set()
    for c in _candidates(alerts, suppressed or [], policy):
        key = (c.alert.credential, c.rule.do)
        if key in ledger.done:
            continue
        action = actions[c.rule.do]
        t = c.fires_at
        guard = None
        if c.suppressed:
            outcome: Outcome = "suppressed"
            s = policy.suppression_for(c.signals[0])
            guard = f"Suppressed until {s.until.isoformat()}: {s.reason}" if s else "Suppressed."
        elif policy.never.matches(c.alert.credential, c.alert.principal):
            outcome = "blocked_by_never_list"
            guard = "The credential or principal is on the never-list."
        elif action.tier >= 2:
            outcome = "would_ask"
            guard = "Tier 2: irreversible, so a human decides."
        else:
            hour = sum(1 for x in ledger.acted if t - HOUR < x <= t)
            day = sum(1 for x in ledger.acted if t - DAY < x <= t)
            per_hour, per_day = policy.caps.limits(c.alert.severity == "critical")
            if hour >= per_hour:
                outcome = "capped"
                guard = f"Cap reached: {hour} action(s) in the hour before."
            elif day >= per_day:
                outcome = "capped"
                guard = f"Cap reached: {day} action(s) in the day before."
            else:
                outcome = "would_act"
        if (*key, outcome) in this_run:
            continue  # one suppressed or capped decision per credential and action is enough
        this_run.add((*key, outcome))
        if outcome == "would_act":
            ledger.acted.append(t)
        if outcome in FINAL:
            ledger.done.add(key)
        decisions.append(
            Decision(
                id=_id(c.alert.id, c.rule.do),
                policy=c.rule.name,
                alert=c.alert.id,
                severity=str(c.alert.severity),
                credential=c.alert.credential,
                principal=c.alert.principal,
                source=c.alert.source,
                action=c.rule.do,
                tier=action.tier,
                outcome=outcome,
                detectors=sorted({s.detector for s in c.signals}),
                first_event=c.alert.first_event,
                fires_at=t,
                lands_at=t + window_of(c.rule, policy) if outcome == "would_act" else None,
                guard=guard,
                blast_radius=blast_radius(
                    c.alert.credential,
                    c.alert.source,
                    baseline.get(c.alert.credential),
                    t,
                    action.breaks,
                ),
            )
        )
    return decisions


# -- Output -----------------------------------------------------------------------------------


def save(decisions: list[Decision], folder: Path, *, policy_name: str) -> tuple[Path, Path]:
    folder.mkdir(parents=True, exist_ok=True)
    jsonl = folder / DECISIONS_FILE
    jsonl.write_text(
        "".join(d.model_dump_json() + "\n" for d in decisions), encoding="utf-8", newline="\n"
    )
    md = folder / SHADOW_MD
    md.write_text(markdown(decisions, policy_name=policy_name), encoding="utf-8", newline="\n")
    return jsonl, md


def _short(credential: str) -> str:
    return credential if len(credential) <= 24 else credential[:12] + "…"


def _iso(t: datetime | None) -> str:
    return t.strftime("%Y-%m-%d %H:%M:%S UTC") if t else "-"


def counts(decisions: list[Decision]) -> dict[str, int]:
    return {o: sum(1 for d in decisions if d.outcome == o) for o in OUTCOMES}


def markdown(decisions: list[Decision], *, policy_name: str) -> str:
    lines = [
        "# Reflex shadow decisions",
        "",
        f"Policy: `{policy_name}`. **Shadow mode: nothing was done.** Each row is what Reflex "
        "would have done, at log time.",
        "",
    ]
    if not decisions:
        return "\n".join([*lines, "No decisions: no alert matched a policy.", ""])
    n = counts(decisions)
    lines += [
        "| Outcome | Decisions |",
        "|---|---|",
        *(f"| {o} | {n[o]} |" for o in OUTCOMES),
        "",
    ]
    for d in decisions:
        b = d.blast_radius
        who = f" ({d.principal})" if d.principal else ""
        lines += [
            f"## {d.outcome}: {d.action} on `{_short(d.credential)}`{who}",
            "",
            f"- **Policy** `{d.policy}`, on alert {d.alert} ({', '.join(d.detectors)}); "
            f"tier {d.tier}.",
            f"- **Would fire** at {_iso(d.fires_at)}"
            + (f"; lands after the ratify window at {_iso(d.lands_at)}." if d.lands_at else "."),
            f"- **First event** behind the alert: {_iso(d.first_event)}.",
        ]
        if d.guard:
            lines.append(f"- **Guard**: {d.guard}")
        lines += [
            f"- **Blast radius**: used on {b.days_used} of the last {RECENT_DAYS} days; last "
            f"benign use {_iso(b.last_benign_use)}; services "
            f"{', '.join(b.services) or 'none learned'}; looks like **{b.looks_like}**: "
            f"{b.basis} Breaks: {b.breaks}",
            "",
        ]
    return "\n".join(lines)
