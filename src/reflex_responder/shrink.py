"""Shrink (v2.0, BUILD_PLAN 22.2 goal 4): least privilege from logs.

For each AWS identity, what it actually used (actions, regions, days) and the IAM policy that
would allow exactly that. Read-only: Reflex prints the policy and a human applies it. It never
calls AWS.

The idea is IAM Access Analyzer's policy generation, which "analyzes your CloudTrail events to
identify actions and services that have been used by an IAM entity"
(https://docs.aws.amazon.com/IAM/latest/UserGuide/access-analyzer-policy-generation.html).
Shrink runs offline on exported logs instead, and differs in two ways: it leaves denied calls out
(Access Analyzer reviews them too), and it compares the result with what a Reach case found
granted. It shares Access Analyzer's blind spots: actions recorded only as data events are seen
only when the trail records data events, and ``iam:PassRole`` is never in CloudTrail.

Event names become IAM actions by the Service Authorization Reference, checked 2026-12-14 for the
exceptions below. Every other event name is taken as its own action, which holds for most AWS
APIs. TODO(verify): any event name not in ``ACTIONS`` whose IAM action differs.
"""

from __future__ import annotations

import json
import re
from collections import defaultdict
from dataclasses import dataclass, field
from datetime import date
from fnmatch import fnmatchcase
from typing import Any

from reflex_responder.models import Event, Grant, Result

POLICY_VERSION = "2012-10-17"
# Every key a policy Shrink writes may use: the IAM JSON policy element reference.
DOCUMENTED_KEYS = {"Version", "Statement", "Sid", "Effect", "Action", "Resource", "Condition"}

# CloudTrail event names whose IAM action has another name (Service Authorization Reference).
ACTIONS = {
    "s3:ListBuckets": "s3:ListAllMyBuckets",
    "s3:ListObjects": "s3:ListBucket",
    "s3:ListObjectsV2": "s3:ListBucket",
    "s3:HeadBucket": "s3:ListBucket",
    "s3:HeadObject": "s3:GetObject",
    "bedrock:Converse": "bedrock:InvokeModel",
    "bedrock:ConverseStream": "bedrock:InvokeModelWithResponseStream",
    "lambda:Invoke": "lambda:InvokeFunction",
    "lambda:InvokeWithResponseStream": "lambda:InvokeFunction",
}
# "No permissions are required to perform this operation." (STS API reference)
NEEDS_NO_PERMISSION = {"sts:GetCallerIdentity"}
# CloudTrail adds an API version to some Lambda event names, such as UpdateFunctionCode20150331v2.
# TODO(verify): which Lambda events carry it; the IAM action never does.
_VERSION_SUFFIX = re.compile(r"(\d{8}(v\d+)?)$")
# Global services: no region condition. TODO(verify): the aws:RequestedRegion value their
# requests carry; leaving them unconditioned can't break a caller.
GLOBAL = {"iam", "sts", "organizations", "cloudfront", "route53", "account"}
DATA_EVENT_SERVICES = {"s3", "lambda", "bedrock", "dynamodb", "sns", "sqs"}


def iam_action(event_action: str) -> str | None:
    """The IAM action a CloudTrail event needed, or None when it needs none."""
    if event_action in NEEDS_NO_PERMISSION:
        return None
    service, _, name = event_action.partition(":")
    if service == "lambda":
        name = _VERSION_SUFFIX.sub("", name)
    action = f"{service}:{name}"
    return ACTIONS.get(action, action)


def identity_of(e: Event) -> str | None:
    """The identity whose policy governs the call: an IAM user ARN, or the role ARN behind an
    assumed-role session."""
    p = e.principal
    if not p:
        return None
    if ":assumed-role/" in p:
        head, rest = p.split(":assumed-role/", 1)
        account = head.split(":")[4] if len(head.split(":")) > 4 else ""
        return f"arn:aws:iam::{account}:role/{rest.split('/', 1)[0]}"
    if ":user/" in p or ":role/" in p:
        return p
    return None


@dataclass
class Usage:
    identity: str
    actions: dict[str, int] = field(default_factory=dict)
    regions: dict[str, set[str]] = field(default_factory=lambda: defaultdict(set))
    days: set[date] = field(default_factory=set)
    credentials: set[str] = field(default_factory=set)
    calls: int = 0
    unneeded: int = 0  # calls that need no permission

    def services(self) -> list[str]:
        return sorted({a.split(":", 1)[0] for a in self.actions})

    def policy(self) -> dict[str, Any]:
        """The IAM policy allowing exactly the actions used, in the regions used."""
        by_service: dict[str, list[str]] = defaultdict(list)
        for a in sorted(self.actions):
            by_service[a.split(":", 1)[0]].append(a)
        statements: list[dict[str, Any]] = []
        for service, actions in sorted(by_service.items()):
            st: dict[str, Any] = {
                "Sid": "Used" + re.sub(r"[^A-Za-z0-9]", "", service.title()),
                "Effect": "Allow",
                "Action": actions,
                "Resource": "*",
            }
            regions = sorted({r for a in actions for r in self.regions.get(a, set())})
            if service not in GLOBAL and regions:
                st["Condition"] = {"StringEquals": {"aws:RequestedRegion": regions}}
            statements.append(st)
        return {"Version": POLICY_VERSION, "Statement": statements}

    def allows(self, event_action: str, region: str | None = None) -> bool:
        """Would the shrunk policy allow this call?"""
        action = iam_action(event_action)
        if action is None:
            return True
        if action not in self.actions:
            return False
        service = action.split(":", 1)[0]
        return service in GLOBAL or region is None or region in self.regions.get(action, set())


def usage(events: list[Event]) -> dict[str, Usage]:
    """What each AWS identity used: successful calls only, Reflex's own left out."""
    out: dict[str, Usage] = {}
    for e in events:
        if e.source != "cloudtrail" or e.responder or e.result != Result.SUCCESS:
            continue
        who = identity_of(e)
        if who is None:
            continue
        u = out.setdefault(who, Usage(who))
        u.calls += 1
        u.days.add(e.time.date())
        if e.credential_id:
            u.credentials.add(e.credential_id)
        action = iam_action(e.action)
        if action is None:
            u.unneeded += 1
            continue
        u.actions[action] = u.actions.get(action, 0) + 1
        if e.region:
            u.regions[action].add(e.region)
    return dict(sorted(out.items()))


def unused_grants(u: Usage, grants: list[Grant]) -> list[Grant]:
    """Grants from a Reach case that no used action falls under: the access to take away."""
    return [
        g
        for g in grants
        if not any(fnmatchcase(a.lower(), g.permission.lower()) for a in u.actions)
    ]


def caveats(u: Usage) -> list[str]:
    out = [
        'Resource is "*": narrow it to the resources the identity needs before applying.',
        "iam:PassRole never appears in CloudTrail: add it by hand if the identity passes roles.",
    ]
    data = sorted(set(u.services()) & DATA_EVENT_SERVICES)
    if data:
        out.append(
            f"Some {', '.join(data)} calls are data events, in the logs only when the trail "
            "records data events: check that it did, or the policy will deny them."
        )
    out.append(
        f"Based on {u.calls} calls over {len(u.days)} days: anything used less often than that "
        "(monthly jobs, incident tools) will be denied."
    )
    return out


def markdown(found: dict[str, Usage], grants: dict[str, list[Grant]] | None = None) -> str:
    lines = [
        "# Shrink",
        "",
        "Least privilege from logs: for each identity, what it used and the IAM policy that "
        "allows exactly that. Reflex changed nothing; review each policy, then apply it.",
        "",
    ]
    if not found:
        lines.append("No AWS identity made a successful call in these logs.")
    for who, u in found.items():
        lines += [
            f"## `{who}`",
            "",
            f"{u.calls} successful calls on {len(u.days)} days, {len(u.actions)} actions across "
            f"{len(u.services())} services, by {len(u.credentials)} credentials.",
            "",
            "```json",
            json.dumps(u.policy(), indent=2),
            "```",
            "",
        ]
        mine = (grants or {}).get(who)
        if mine is not None:
            unused = unused_grants(u, mine)
            lines.append(f"**Granted and unused** ({len(unused)} of {len(mine)} grants):")
            lines.append("")
            lines += [f"- `{g.permission}` on `{g.scope}` ({g.grade.value})" for g in unused] or [
                "- none"
            ]
            lines.append("")
        lines += ["Before applying:", "", *[f"- {c}" for c in caveats(u)], ""]
    return "\n".join(lines)
