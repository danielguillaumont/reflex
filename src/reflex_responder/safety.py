"""Read-only by construction (ADR-0001).

Every cloud call passes through one of these guards. A call that isn't on the allowlist
raises ``ReadOnlyViolation`` before the request is signed or sent.
"""

from __future__ import annotations

import re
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
    # before-parameter-build runs first, before anything is serialised (and before a test
    # Stubber answers); before-call is the last check before signing.
    client.meta.events.register("before-parameter-build", botocore_guard)
    client.meta.events.register("before-call", botocore_guard)
    return client


# -- Writes (v0.4 React) ------------------------------------------------------------------------
#
# The only calls that change anything: the Tier 1 containment actions and their undo calls
# (BUILD_PLAN 19.5, docs/permissions.md "ReflexContain"). Only the react package builds a
# client that allows them, and only once every guard in react/guards.py has passed.
WRITE_AWS_OPS = frozenset(
    {
        "iam:UpdateAccessKey",  # aws.deactivate_access_key, and its undo
        "iam:PutUserPolicy",  # aws.deny_all_inline
        "iam:DeleteUserPolicy",  # ...its undo
        "iam:PutRolePolicy",  # aws.revoke_role_sessions
        "iam:DeleteRolePolicy",  # ...its undo
    }
)
# Reads a containment action needs to record the before-state and verify the after-state.
CONTAIN_READ_AWS_OPS = frozenset({"iam:GetRolePolicy"})
# Everything the ReflexContain role may do (docs/permissions.md, tested): the writes and the
# reads that record each action's before and after state.
CONTAIN_ROLE_OPS = (
    WRITE_AWS_OPS | CONTAIN_READ_AWS_OPS | {"iam:ListAccessKeys", "iam:GetUserPolicy"}
)
# Inline policy names Reflex writes. It never writes or deletes any other inline policy.
REFLEX_POLICY_NAMES = frozenset({"ReflexDenyAll", "AWSRevokeOlderSessions"})

_GUID = r"[0-9a-fA-F]{8}-(?:[0-9a-fA-F]{4}-){3}[0-9a-fA-F]{12}"
# Graph: PATCH a service principal's accountEnabled (entra.disable_service_principal and undo).
GRAPH_SP_PATCH = re.compile(
    rf"^https://graph\.microsoft\.com/v1\.0/servicePrincipals(?:/{_GUID}|\(appId='{_GUID}'\))$"
)


class WriteNotAllowed(RuntimeError):
    """A write that isn't on the containment allowlist. Nothing was sent."""


def check_aws_contain_op(service: str, op: str, params: dict[str, Any] | None = None) -> None:
    """Allow reads, the containment reads, and the containment writes on Reflex's own policies."""
    key = f"{service}:{op}"
    if key in ALLOWED_AWS_OPS or key in CONTAIN_READ_AWS_OPS:
        return
    if key not in WRITE_AWS_OPS:
        raise WriteNotAllowed(f"{key} is not on Reflex's containment allowlist; nothing was sent.")
    name = (params or {}).get("PolicyName")
    if op.endswith("Policy") and name not in REFLEX_POLICY_NAMES:
        raise WriteNotAllowed(
            f"{key} on inline policy {name!r}: Reflex only writes its own policies "
            f"({', '.join(sorted(REFLEX_POLICY_NAMES))}); nothing was sent."
        )


def botocore_contain_guard(params: Any = None, model: Any = None, **_: Any) -> None:
    """botocore ``before-parameter-build`` handler: sees the operation and its parameters before
    anything is serialised, signed or sent (and before a test Stubber answers)."""
    check_aws_contain_op(model.service_model.service_name, model.name, params)


def _contain_last_check(model: Any, **_: Any) -> None:
    """``before-call``: the operation is checked again just before signing."""
    key = f"{model.service_model.service_name}:{model.name}"
    if key not in ALLOWED_AWS_OPS | CONTAIN_READ_AWS_OPS | WRITE_AWS_OPS:
        raise WriteNotAllowed(f"{key} is not on Reflex's containment allowlist; nothing was sent.")


def install_aws_contain_guard(client: Any) -> Any:
    client.meta.events.register("before-parameter-build", botocore_contain_guard)
    client.meta.events.register("before-call", _contain_last_check)
    return client


def check_http_contain(method: str, url: str, body: Any = None) -> None:
    """The one Graph write: PATCH a service principal with exactly ``{"accountEnabled": bool}``.
    Anything else must pass the read-only check in sources/http.py."""
    if method.upper() != "PATCH":
        raise WriteNotAllowed(f"{method} {url} is not a containment call; nothing was sent.")
    if not GRAPH_SP_PATCH.match(url):
        raise WriteNotAllowed(f"PATCH {url} is not on the containment allowlist; nothing was sent.")
    if not (
        isinstance(body, dict)
        and set(body) == {"accountEnabled"}
        and isinstance(body["accountEnabled"], bool)
    ):
        raise WriteNotAllowed("A service principal PATCH may only set accountEnabled.")


# -- Probes (v0.5 Heal) -------------------------------------------------------------------------
#
# The prove-dead retests are the only calls made with an old secret, and only with --probe.
# AWS uses sts:GetCallerIdentity (on the read-only list) and GitHub uses GET /user (a read). The
# Entra retest asks the token endpoint for a token with the old secret: a POST, allowed here and
# nowhere else. A token it returns is dropped unread (heal/retest.py).
ENTRA_TOKEN_URL = re.compile(
    rf"^https://login\.microsoftonline\.com/(?:{_GUID}|[a-z0-9-]+(?:\.[a-z0-9-]+)+)/oauth2/v2\.0/token$"
)


def check_probe_http(method: str, url: str) -> None:
    """The one HTTP probe that isn't a read: POST to Entra's v2.0 token endpoint."""
    if method.upper() != "POST" or not ENTRA_TOKEN_URL.match(url):
        raise ReadOnlyViolation(f"{method} {url} is not an allowed probe; nothing was sent.")
