"""The guards, re-checked at the moment an action would be carried out (BUILD_PLAN 19.1).

Order: kill switch, ``--execute``, ``mode: react``, a resolved target, Tier 1, scope,
never-list, caps. A refusal is either temporary (the action stays pending and is tried again
on the next run) or final (the action is marked ``refused``)."""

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
    applied = [
        a.applied_at for a in state.actions.values() if a.applied_at and a.status == "applied"
    ]
    hour = sum(1 for t in applied if now - HOUR < t <= now)
    day = sum(1 for t in applied if now - DAY < t <= now)
    per_hour, per_day = policy.caps.limits(action.severity == "critical")
    if hour >= per_hour:
        return Refusal(f"cap reached: {hour} action(s) in the last hour", final=False)
    if day >= per_day:
        return Refusal(f"cap reached: {day} action(s) in the last day", final=False)
    return None
