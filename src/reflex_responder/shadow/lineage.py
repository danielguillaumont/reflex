"""Lineage containment (BUILD_PLAN 22.2, goal 1): when Reflex would act on a credential, it also
acts on what that credential made during the incident.

v1.0's race showed why: switching off a leaked key leaves the second key the attacker created,
and removing a leaked Entra secret leaves the one it added. A child gets the action that fits
it, through the same guards as any decision: the never-list, the caps, and Tier 2 asks.

- an access key it created: ``aws.deactivate_access_key``;
- a role session it started: ``aws.revoke_role_sessions`` on that role;
- a secret added to an app: ``entra.disable_service_principal`` (removing one secret would
  leave the other);
- a deploy key or webhook a GitHub token created: an ask (Tier 2), for a human to remove.

Only children made from an hour before the alert's first event are followed: an attacker's first
calls often come before the ones a detector flags, and what a credential made long before the
incident is its owner's. Children of children are followed too.
"""

from __future__ import annotations

import hashlib
from collections import defaultdict
from datetime import timedelta

from reflex_responder.catalogs import containment_actions
from reflex_responder.sense.baseline import Baseline
from reflex_responder.sense.logs import Made
from reflex_responder.shadow.engine import DAY, HOUR, Decision, Ledger, blast_radius
from reflex_responder.shadow.policy import Policy

CHILD_ACTION = {
    "access-key": "aws.deactivate_access_key",
    "session": "aws.revoke_role_sessions",
    "app-secret": "entra.disable_service_principal",
    "deploy-key": "github.remove_deploy_key",
    "webhook": "github.remove_webhook",
    # v3.0: access that outlives the key. Removing it is a human's call (Tier 2).
    "aws-foothold": "aws.remove_foothold",
    "entra-foothold": "entra.remove_foothold",
    "github-foothold": "github.remove_foothold",
}
LOOKBACK = timedelta(hours=1)

# Actions on a whole principal, and the children they already cover when it is the same one.
COVERS = {
    "aws.deny_all_inline": ("access-key",),
    "aws.revoke_role_sessions": ("session",),
    "entra.disable_service_principal": ("app-secret",),
}
CHILD_SOURCE = {
    "access-key": "cloudtrail",
    "session": "cloudtrail",
    "app-secret": "entra:directoryAudits",
    "deploy-key": "github:audit-log",
    "webhook": "github:audit-log",
    "aws-foothold": "cloudtrail",
    "entra-foothold": "entra:directoryAudits",
    "github-foothold": "github:audit-log",
}


# Reflex follows what a credential made when it would act on it, or would ask a human to: a
# flagged credential minting new ones during the incident is the persistence lineage exists for.
FOLLOW_FROM = ("would_act", "would_ask")


def session_principal(role_arn: str | None) -> str | None:
    """``arn:aws:iam::A:role/path/R`` to ``arn:aws:sts::A:assumed-role/R/``: the form React's
    target rules read a role from."""
    if not role_arn or ":role/" not in role_arn:
        return None
    head, _, name = role_arn.partition(":role/")
    account = head.split(":")[4] if head.count(":") >= 4 else ""
    return f"arn:aws:sts::{account}:assumed-role/{name.rsplit('/', 1)[-1]}/"


def _principal(child: Made) -> str | None:
    if child.kind == "session":
        return session_principal(child.owner)
    return child.owner


def _id(parent: str, child: str, action: str) -> str:
    return "RFX-D-" + hashlib.sha256(f"{parent}|child|{child}|{action}".encode()).hexdigest()[:10]


def follow(
    acted: list[Decision],
    made: list[Made],
    policy: Policy,
    baseline: Baseline,
    *,
    ledger: Ledger | None = None,
) -> list[Decision]:
    """Decisions for what the credentials in ``acted`` (``would_act`` or ``would_ask``
    decisions) made. Call it again as more logs arrive: children already decided are skipped
    through ``ledger``."""
    ledger = ledger if ledger is not None else Ledger()
    actions = containment_actions()
    by_parent: dict[str, list[Made]] = defaultdict(list)
    for m in made:
        by_parent[m.parent].append(m)
    out: list[Decision] = []
    queue = [d for d in acted if d.outcome in FOLLOW_FROM]
    seen: set[str] = set()
    while queue:
        parent = queue.pop(0)
        keys = {parent.credential, parent.principal or ""} - {""}
        for child in sorted(
            (m for k in keys for m in by_parent.get(k, [])), key=lambda m: (m.at, m.credential)
        ):
            if child.credential in seen or child.at < parent.first_event - LOOKBACK:
                continue
            seen.add(child.credential)
            do = CHILD_ACTION[child.kind]
            principal = _principal(child)
            if child.kind in COVERS.get(parent.action, ()) and principal == parent.principal:
                continue  # the parent's action already covers the whole user, role or app
            key = (child.credential, do)
            if key in ledger.done:
                continue
            action = actions[do]
            t = max(parent.fires_at, child.at)
            # A child waits as long as its parent was given: the same incident.
            window = parent.lands_at - parent.fires_at if parent.lands_at else policy.ratify_window
            guard = None
            if policy.never.matches(child.credential, principal):
                outcome = "blocked_by_never_list"
                guard = "The credential or principal is on the never-list."
            elif action.tier >= 2:
                outcome = "would_ask"
                guard = "Tier 2: irreversible, so a human decides."
            else:
                hour = sum(1 for x in ledger.acted if t - HOUR < x <= t)
                day = sum(1 for x in ledger.acted if t - DAY < x <= t)
                per_hour, per_day = policy.caps.limits(parent.severity == "critical")
                if hour >= per_hour:
                    outcome, guard = "capped", f"Cap reached: {hour} action(s) in the hour before."
                elif day >= per_day:
                    outcome, guard = "capped", f"Cap reached: {day} action(s) in the day before."
                else:
                    outcome = "would_act"
            if outcome == "would_act":
                ledger.acted.append(t)
            ledger.done.add(key)
            d = Decision(
                id=_id(parent.id, child.credential, do),
                policy=f"{parent.policy} (made by {parent.credential})",
                alert=parent.alert,
                severity=parent.severity,
                credential=child.credential,
                principal=principal,
                source=CHILD_SOURCE[child.kind],
                action=do,
                tier=action.tier,
                outcome=outcome,
                detectors=parent.detectors,
                first_event=parent.first_event,
                fires_at=t,
                lands_at=t + window if outcome == "would_act" else None,
                guard=guard,
                parent=parent.credential,
                blast_radius=blast_radius(
                    child.credential,
                    CHILD_SOURCE[child.kind],
                    baseline.get(child.credential),
                    t,
                    action.breaks,
                ),
            )
            out.append(d)
            if outcome == "would_act":
                queue.append(d)
    return out
