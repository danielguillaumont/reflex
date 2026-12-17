"""Queue decisions as pending actions, and carry out, veto, approve or undo them."""

from __future__ import annotations

from collections.abc import Mapping
from datetime import datetime
from typing import Any, Protocol

from reflex_responder.react import guards
from reflex_responder.react.state import PendingAction, State, action_id
from reflex_responder.react.targets import resolve
from reflex_responder.shadow.engine import Decision
from reflex_responder.shadow.policy import Policy


class Executor(Protocol):
    """Carries out one kind of action against one provider. Built in R2 (AWS) and R3 (Entra)."""

    def read(self, action: PendingAction) -> dict[str, Any]:
        """The target's current state, as far as this action changes it."""

    def apply(self, action: PendingAction) -> None:
        """Make the change. Raises on failure."""

    def undo(self, action: PendingAction) -> None:
        """Restore ``action.before``. Raises on failure."""

    def contained(self, action: PendingAction, state: dict[str, Any]) -> bool:
        """Whether ``state`` already has the action's effect (so applying is a no-op)."""


Executors = Mapping[str, Executor]


def enqueue(
    decisions: list[Decision],
    policy: Policy,
    state: State,
    *,
    now: datetime,
    entra_tenant: str | None = None,
) -> list[PendingAction]:
    """Queue every new ``would_act`` decision. A decision already queued is left alone.

    ``entra_tenant`` is the tenant the logs came from. It is never taken from the policy's
    scope: an app ID is the same in every tenant the app is used in, so guessing the tenant
    could switch off the app somewhere the alert never happened."""
    added = []
    for d in decisions:
        if d.outcome != "would_act":
            continue
        ident = action_id(d.id)
        if ident in state.actions:
            continue
        target, unresolved = resolve(d, entra_tenant)
        a = PendingAction(
            id=ident,
            decision=d.id,
            alert=d.alert,
            severity=d.severity,
            policy=d.policy,
            action=d.action,
            tier=d.tier,
            credential=d.credential,
            principal=d.principal,
            target=target,
            unresolved=unresolved,
            fires_at=d.fires_at,
            first_event=d.first_event,
            queued_at=now,
            # The decision's window: a rule may set its own (v2.0); lands_at - fires_at is it.
            due_at=now + (d.lands_at - d.fires_at if d.lands_at else policy.ratify_window),
        )
        a.log(now, "queued", f"due {a.due_at.isoformat()}")
        state.actions[ident] = a
        state.record("queue", a, now)
        added.append(a)
    return added


def apply_due(
    policy: Policy,
    state: State,
    executors: Executors,
    *,
    execute: bool,
    now: datetime,
    env: Mapping[str, str] | None = None,
) -> list[tuple[PendingAction, str]]:
    """Try every due action once. Returns each action tried and what happened to it."""
    out = []
    for a in sorted(state.actions.values(), key=lambda x: _order(x, policy)):
        if not a.due(now):
            continue
        refusal = guards.check(a, policy, state, execute=execute, now=now, env=env)
        if refusal is None and a.action not in executors:
            refusal = guards.Refusal(f"no executor for {a.action} in this version", final=False)
        if refusal is not None:
            if refusal.final:
                a.status = "refused"
            a.log(now, "refused" if refusal.final else "held", refusal.reason)
            state.record("refuse" if refusal.final else "hold", a, now, reason=refusal.reason)
            out.append((a, refusal.reason))
            continue
        out.append((a, _carry_out(a, executors[a.action], state, now)))
    return out


RANK = {"critical": 0, "high": 1, "medium": 2}


def _order(a: PendingAction, policy: Policy) -> tuple[int, int, datetime, str]:
    """Due order: by severity first (v3.0, ``caps.order: severity``), so decoy alerts queued
    earlier can't use up the caps before a critical one; then outbreak waves in order (v5.0;
    0 for every other action); then by due time."""
    rank = RANK.get(a.severity or "", 3) if policy.caps.order == "severity" else 0
    return rank, a.wave or 0, a.due_at, a.id


def _carry_out(a: PendingAction, ex: Executor, state: State, now: datetime) -> str:
    try:
        a.before = ex.read(a)
        if ex.contained(a, a.before):
            a.status, a.after = "noop", a.before
            a.log(now, "noop", "already in effect; nothing was changed")
            state.record("noop", a, now)
            return "already in effect; nothing was changed"
        ex.apply(a)
        a.after = ex.read(a)
    except Exception as exc:
        a.status = "failed"
        reason = f"{type(exc).__name__}: {exc}"
        a.log(now, "failed", reason)
        state.record("fail", a, now, reason=reason)
        return f"failed: {reason}"
    if not ex.contained(a, a.after):
        a.status = "failed"
        a.log(now, "failed", "the change didn't show when read back")
        state.record("fail", a, now, reason="not verified")
        return "failed: the change didn't show when read back"
    a.status, a.applied_at = "applied", now
    a.log(now, "applied")
    state.record("apply", a, now)
    return "applied"


def veto(state: State, ident: str, *, now: datetime, reason: str) -> PendingAction:
    a = state.get(ident)
    if a.status != "pending":
        raise ValueError(f"{ident} is {a.status}; only a pending action can be vetoed")
    a.status = "vetoed"
    a.log(now, "vetoed", reason)
    state.record("veto", a, now, reason=reason)
    return a


def approve(state: State, ident: str, *, now: datetime, reason: str) -> PendingAction:
    a = state.get(ident)
    if a.status != "pending":
        raise ValueError(f"{ident} is {a.status}; only a pending action can be approved")
    a.approved_at = now
    a.log(now, "approved", reason)
    state.record("approve", a, now, reason=reason)
    return a


def undo(state: State, ident: str, executors: Executors, *, execute: bool, now: datetime) -> str:
    """Undo an applied action. The kill switch doesn't block undo: undo only restores."""
    a = state.get(ident)
    if a.status != "applied":
        raise ValueError(f"{ident} is {a.status}; only an applied action can be undone")
    if not execute:
        return "dry run: pass --execute to undo it"
    ex = executors.get(a.action)
    if ex is None:
        raise ValueError(f"no executor for {a.action} in this version")
    try:
        ex.undo(a)
        now_state = ex.read(a)
    except Exception as exc:
        reason = f"{type(exc).__name__}: {exc}"
        a.log(now, "undo failed", reason)
        state.record("undo-fail", a, now, reason=reason)
        return f"undo failed: {reason}"
    if now_state != a.before:
        a.log(now, "undo failed", "the state read back differs from the state before")
        state.record("undo-fail", a, now, reason="not verified")
        return "undo failed: the state read back differs from the state before"
    a.status, a.undone_at = "undone", now
    a.log(now, "undone")
    state.record("undo", a, now)
    return "undone"
