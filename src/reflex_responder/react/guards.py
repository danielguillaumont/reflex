"""The guards, re-checked at the moment an action would be carried out (BUILD_PLAN 19.1).

Order: kill switch, ``--execute``, ``mode: react``, a resolved target, Tier 1, scope,
never-list, caps. An action outbreak mode queued (v5.0) passes the same guards up to the
never-list, then outbreak's own: a declaration in force that lists the credential, earlier waves
done, and ``caps.outbreak`` instead of the normal caps.

A refusal is either temporary (the action stays pending and is tried again on the next run) or
final (the action is marked ``refused``)."""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass
from datetime import datetime, timedelta

from reflex_responder.catalogs import containment_actions
from reflex_responder.react.state import PendingAction, State
from reflex_responder.shadow.policy import Policy

HOUR = timedelta(hours=1)
DAY = timedelta(days=1)


@dataclass(frozen=True)
class Refusal:
    reason: str
    final: bool


def check(
    action: PendingAction,
    policy: Policy,
    state: State,
    *,
    execute: bool,
    now: datetime,
    env: Mapping[str, str] | None = None,
) -> Refusal | None:
    """None when every guard passes and the action may be carried out now."""
    stop = state.stopped(env)
    if stop:
        return Refusal(stop, final=False)
    if not execute:
        return Refusal("dry run: pass --execute to carry it out", final=False)
    if not policy.acts:
        return Refusal(f"the policy's mode is {policy.mode}, not react", final=False)
    if action.unresolved:
        return Refusal(f"target unresolved: {action.unresolved}", final=True)
    if containment_actions()[action.action].tier != 1:
        return Refusal("Tier 2 actions are never automatic: a human runs them", final=True)
    target = action.target
    if policy.scope is None or not policy.scope.covers(target.provider, target.where):
        return Refusal(
            f"{target.provider} {target.where or '(unknown)'} is outside the policy's scope",
            final=True,
        )
    if policy.never.matches(action.credential, action.principal):
        return Refusal("the credential or principal is on the never-list", final=True)
    if action.wave is not None:
        return _outbreak(action, policy, state, now)
    applied = [
        a.applied_at
        for a in state.actions.values()
        if a.applied_at and a.status == "applied" and a.wave is None
    ]
    hour = sum(1 for t in applied if now - HOUR < t <= now)
    day = sum(1 for t in applied if now - DAY < t <= now)
    per_hour, per_day = policy.caps.limits(action.severity == "critical")
    if hour >= per_hour:
        return Refusal(f"cap reached: {hour} action(s) in the last hour", final=False)
    if day >= per_day:
        return Refusal(f"cap reached: {day} action(s) in the last day", final=False)
    return None


def _outbreak(action: PendingAction, policy: Policy, state: State, now: datetime) -> Refusal | None:
    from reflex_responder.outbreak.mode import active

    d = active(state.folder, now)
    if d is None:
        return Refusal("outbreak mode isn't declared, or has ended or expired", final=True)
    listed = d.listed(action.credential)
    if listed is None or listed.grade != "confirmed" or action.alert != d.id:
        return Refusal(
            f"{action.credential} isn't a Confirmed credential on declaration {d.id}", final=True
        )
    wave = action.wave or 0
    earlier = [
        a.wave
        for a in state.actions.values()
        if a.wave is not None and a.wave < wave and a.alert == d.id and a.status == "pending"
    ]
    if earlier:
        return Refusal(f"wave {action.wave} waits for wave {min(earlier)}", final=False)
    if policy.caps.outbreak == 0:
        return Refusal(
            "caps.outbreak is 0 (off): outbreak mode queues but doesn't act", final=False
        )
    used = sum(
        1
        for a in state.actions.values()
        if a.wave is not None
        and a.status == "applied"
        and a.applied_at is not None
        and now - HOUR < a.applied_at <= now
    )
    if used >= policy.caps.outbreak:
        return Refusal(f"outbreak cap reached: {used} action(s) in the last hour", final=False)
    return None
