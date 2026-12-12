"""Work out what an action would change, from the alert alone. Anything that can't be read from
the alert is left unresolved, and the action is refused rather than guessed."""

from __future__ import annotations

import re

from reflex_responder.react.state import Target
from reflex_responder.shadow.engine import Decision
from reflex_responder.shadow.policy import provider_of

GUID = re.compile(r"^[0-9a-fA-F]{8}-(?:[0-9a-fA-F]{4}-){3}[0-9a-fA-F]{12}$")


def _arn_parts(arn: str | None) -> tuple[str, str, str] | None:
    """(service, account, resource) of an ARN, or None."""
    if not arn or not arn.startswith("arn:"):
        return None
    parts = arn.split(":", 5)
    if len(parts) != 6:
        return None
    return parts[2], parts[4], parts[5]


def resolve(decision: Decision, entra_tenant: str | None = None) -> tuple[Target, str | None]:
    """The target, and why it couldn't be resolved (None when it could)."""
    provider = provider_of(decision.source)
    if provider == "entra":
        target = Target(provider="entra", where=entra_tenant, app_id=decision.principal)
        if not decision.principal or not GUID.match(decision.principal):
            return target, "the alert names no app ID (a GUID)"
        if not entra_tenant:
            return target, "no Entra tenant: pass --entra-tenant with the tenant the logs came from"
        return target, None
    if provider != "aws":
        return Target(provider=provider, where=None), f"Reflex can't act on {provider}"
    arn = _arn_parts(decision.principal)
    if arn is None:
        return Target(provider="aws", where=None), "the alert names no IAM principal ARN"
    service, account, resource = arn
    if decision.action in ("aws.deactivate_access_key", "aws.deny_all_inline"):
        target = Target(provider="aws", where=account)
        if decision.action == "aws.deactivate_access_key":
            target.access_key_id = decision.credential
        if service != "iam" or not resource.startswith("user/"):
            return target, f"{decision.principal} isn't an IAM user (root keys are out of reach)"
        target.user = resource.rsplit("/", 1)[-1]  # user/path/name -> name
        return target, None
    if decision.action == "aws.revoke_role_sessions":
        target = Target(provider="aws", where=account)
        if service != "sts" or not resource.startswith("assumed-role/"):
            return target, f"{decision.principal} isn't an assumed-role session"
        target.role = resource.split("/")[1]
        return target, None
    return Target(provider="aws", where=account), f"{decision.action} has no AWS target rule"
