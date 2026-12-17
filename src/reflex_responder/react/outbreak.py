"""Queue containment for a declared outbreak (BUILD_PLAN 25.2 goal 4, milestone E4).

The same Tier 1 actions an alert would queue, for every Confirmed credential on the declared
list that Reflex can contain, before any alert. Each is due after the ratify window, like any
other, and passes the same guards; ``guards.check`` then holds it until earlier waves are done
and charges it to ``caps.outbreak``."""

from __future__ import annotations

from datetime import datetime

from reflex_responder.outbreak.mode import Declaration, Listed
from reflex_responder.react.state import PendingAction, State, Target, action_id
from reflex_responder.react.targets import GUID, _arn_parts
from reflex_responder.shadow.policy import Policy


def contain(c: Listed, entra_tenant: str | None) -> tuple[str, Target, str | None] | None:
    """The Tier 1 action for one credential, its target, and why the target is unresolved.
    None when no Tier 1 action contains this kind: a person rotates it, from the plan."""
    if c.kind == "aws_access_key":
        target = Target(provider="aws", where=None, access_key_id=c.credential)
        arn = _arn_parts(c.principal)
        if arn is None:
            return "aws.deactivate_access_key", target, "the inventory names no IAM user ARN"
        service, account, resource = arn
        target.where = account
        if service != "iam" or not resource.startswith("user/"):
            return "aws.deactivate_access_key", target, f"{c.principal} isn't an IAM user"
        target.user = resource.rsplit("/", 1)[-1]
        return "aws.deactivate_access_key", target, None
    if c.kind in ("entra_client_secret", "entra_app_grant"):
        target = Target(provider="entra", where=entra_tenant, app_id=c.principal)
        if not c.principal or not GUID.match(c.principal):
            return "entra.disable_service_principal", target, "the inventory names no app ID"
        if not entra_tenant:
            return "entra.disable_service_principal", target, "no Entra tenant: pass --entra-tenant"
        return "entra.disable_service_principal", target, None
    return None


def enqueue(
    d: Declaration,
    policy: Policy,
    state: State,
    *,
    now: datetime,
    entra_tenant: str | None = None,
) -> tuple[list[PendingAction], list[Listed]]:
    """Queue one action per containable Confirmed credential, once. Returns what was queued and
    the Confirmed credentials no Tier 1 action contains."""
    added: list[PendingAction] = []
    human: list[Listed] = []
    for c in sorted(d.credentials, key=lambda x: (x.wave, x.credential)):
        if c.grade != "confirmed" or not d.active(now):
            continue
        found = contain(c, entra_tenant)
        if found is None:
            human.append(c)
            continue
        kind, target, unresolved = found
        decision = f"{d.id}:{c.credential}"
        ident = action_id(decision)
        if ident in state.actions:
            continue
        a = PendingAction(
            id=ident,
            decision=decision,
            alert=d.id,
            severity="critical",
            policy="outbreak mode",
            action=kind,
            tier=1,
            credential=c.credential,
            principal=c.principal,
            target=target,
            unresolved=unresolved,
            fires_at=now,
            first_event=d.declared_at,
            queued_at=now,
            due_at=now + policy.ratify_window,
            wave=c.wave,
        )
        a.log(now, "queued", f"outbreak {d.id}, wave {c.wave}; due {a.due_at.isoformat()}")
        state.actions[ident] = a
        state.record("queue", a, now)
        added.append(a)
    return added, human
