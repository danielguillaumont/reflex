"""Read-only by construction (ADR-0001).

Every cloud call passes through one of these guards. A call that isn't on the allowlist
raises ``ReadOnlyViolation`` before the request is signed or sent.
"""

from __future__ import annotations

from typing import Any

# Mirrors docs/permissions.md. Adding an operation here means adding it there, with a test.
ALLOWED_AWS_OPS = frozenset(
    {
        "sts:GetAccessKeyInfo",
        "sts:GetCallerIdentity",
        "sts:AssumeRole",  # only into the responder role; checked in sources/aws.py
        "iam:GetAccessKeyLastUsed",
        "iam:ListAccessKeys",
        "iam:GetUser",
        "iam:ListUsers",
        "iam:ListAttachedUserPolicies",
        "iam:ListUserPolicies",
        "iam:GetUserPolicy",
        "iam:ListGroupsForUser",
        "iam:ListAttachedGroupPolicies",
        "iam:ListGroupPolicies",
        "iam:GetGroupPolicy",
        "iam:GetPolicy",
        "iam:GetPolicyVersion",
        "iam:ListRoles",
        "iam:GetRole",
        "iam:SimulatePrincipalPolicy",
        "cloudtrail:LookupEvents",
        "cloudtrail:DescribeTrails",
        "ec2:DescribeRegions",
    }
)


class ReadOnlyViolation(RuntimeError):
    """A write (or unlisted) call was attempted. Nothing was sent."""


def check_aws_op(service: str, op: str) -> None:
    key = f"{service}:{op}"
    if key not in ALLOWED_AWS_OPS:
        raise ReadOnlyViolation(f"{key} is not on Reflex's read-only allowlist; nothing was sent.")


def botocore_guard(model: Any, **_: Any) -> None:
    """botocore ``before-call`` handler: the last check before a request is signed."""
    check_aws_op(model.service_model.service_name, model.name)


def install_aws_guard(client: Any) -> Any:
    client.meta.events.register("before-call", botocore_guard)
    return client
