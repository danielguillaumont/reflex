"""The three AWS Tier 1 actions (BUILD_PLAN 19.5), each with its read, apply and undo.

Every call goes through an IAM client built with ``safety.install_aws_contain_guard``. Calls
are made only with the parameters in BUILD_PLAN 19.5, and each one is written to the ledger.
Tests run against botocore's Stubber only: v0.4 has never run against a real account."""

from __future__ import annotations

from collections.abc import Callable
from datetime import UTC, datetime, timedelta
from typing import Any, Protocol

from reflex_responder.react.state import PendingAction
from reflex_responder.safety import install_aws_contain_guard, install_aws_guard

CONTAIN_ROLE = "ReflexContain"
DENY_ALL_NAME = "ReflexDenyAll"
REVOKE_NAME = "AWSRevokeOlderSessions"
# The console sets the revoke time slightly in the future, to allow for propagation.
# TODO(verify): how far ahead the console sets it; 30 s is an estimate until a lab run.
REVOKE_LEAD = timedelta(seconds=30)

DENY_ALL: dict[str, Any] = {
    "Version": "2012-10-17",
    "Statement": [{"Sid": "ReflexDenyAll", "Effect": "Deny", "Action": "*", "Resource": "*"}],
}


def revoke_document(before: datetime) -> dict[str, Any]:
    """The policy the console writes for "Revoke active sessions" (IAM User Guide)."""
    stamp = before.astimezone(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")
    return {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Effect": "Deny",
                "Action": ["*"],
                "Resource": ["*"],
                "Condition": {"DateLessThan": {"aws:TokenIssueTime": stamp}},
            }
        ],
    }


def revoked_before(document: Any) -> datetime | None:
    """The time before which a revoke policy denies sessions, or None if it isn't one."""
    try:
        [statement] = document["Statement"]
        stamp = statement["Condition"]["DateLessThan"]["aws:TokenIssueTime"]
        if statement["Effect"] != "Deny":
            return None
        return datetime.fromisoformat(str(stamp).replace("Z", "+00:00"))
    except (KeyError, TypeError, ValueError):
        return None


class ContainError(RuntimeError):
    """An AWS call failed. The message carries the AWS error code, never a secret."""


def _before(action: PendingAction) -> dict[str, Any]:
    if action.before is None:
        raise ContainError(f"{action.id} has no recorded before-state to restore")
    return action.before


class IamClients(Protocol):
    def iam(self, account: str) -> Any:
        """An IAM client in ``account`` with the containment guard installed."""


Log = Callable[[str, dict[str, Any], str], None]


class LiveIam:
    """Assumes ``ReflexContain`` in the target account. Built only when an action is carried out.
    Never used in tests or CI."""

    def __init__(self, profile: str | None) -> None:
        self.profile = profile
        self._clients: dict[str, Any] = {}

    def iam(self, account: str) -> Any:  # pragma: no cover - live only
        if account not in self._clients:
            import boto3
            from botocore.config import Config

            session = boto3.session.Session(profile_name=self.profile)
            cfg = Config(user_agent_extra="reflex-contain", retries={"mode": "standard"})
            sts = install_aws_guard(session.client("sts", config=cfg))
            creds = sts.assume_role(
                RoleArn=f"arn:aws:iam::{account}:role/{CONTAIN_ROLE}",
                RoleSessionName="reflex-contain",
            )["Credentials"]
            # TODO(verify): IAM's global endpoint is served from us-east-1 in the aws partition.
            client = boto3.client(
                "iam",
                region_name="us-east-1",
                aws_access_key_id=creds["AccessKeyId"],
                aws_secret_access_key=creds["SecretAccessKey"],
                aws_session_token=creds["SessionToken"],
                config=cfg,
            )
            self._clients[account] = install_aws_contain_guard(client)
        return self._clients[account]


class _Aws:
    def __init__(self, clients: IamClients, log: Log, clock: Callable[[], datetime]) -> None:
        self.clients = clients
        self.log = log
        self.clock = clock

    def _call(self, action: PendingAction, op: str, **params: Any) -> Any:
        from botocore import xform_name
        from botocore.exceptions import ClientError

        account = str(action.target.where)
        client = self.clients.iam(account)
        shown = {k: v for k, v in params.items() if k != "PolicyDocument"}
        try:
            out = getattr(client, xform_name(op))(**params)
        except ClientError as exc:
            err = exc.response.get("Error", {})
            code = str(err.get("Code", "Error"))
            self.log(op, {"account": account, **shown}, f"error {code}")
            if code == "NoSuchEntity" and op.startswith("Get"):
                return None
            raise ContainError(f"iam:{op} failed: {code}: {err.get('Message', '')}") from None
        self.log(op, {"account": account, **shown}, "ok")
        return out


class DeactivateAccessKey(_Aws):
    """``aws.deactivate_access_key``: UpdateAccessKey Status=Inactive; undo restores Active."""

    def read(self, action: PendingAction) -> dict[str, Any]:
        t = action.target
        out = self._call(action, "ListAccessKeys", UserName=t.user)
        for key in (out or {}).get("AccessKeyMetadata", []):
            if key.get("AccessKeyId") == t.access_key_id:
                return {"Status": key.get("Status")}
        raise ContainError(f"iam:ListAccessKeys: user {t.user} has no key {t.access_key_id}")

    def contained(self, action: PendingAction, state: dict[str, Any]) -> bool:
        return state.get("Status") in ("Inactive", "Expired")

    def apply(self, action: PendingAction) -> None:
        t = action.target
        self._call(
            action,
            "UpdateAccessKey",
            UserName=t.user,
            AccessKeyId=t.access_key_id,
            Status="Inactive",
        )

    def undo(self, action: PendingAction) -> None:
        t = action.target
        before = _before(action)
        self._call(
            action,
            "UpdateAccessKey",
            UserName=t.user,
            AccessKeyId=t.access_key_id,
            Status=before["Status"],
        )


class DenyAllInline(_Aws):
    """``aws.deny_all_inline``: PutUserPolicy ReflexDenyAll; undo deletes it (or restores it)."""

    def read(self, action: PendingAction) -> dict[str, Any]:
        out = self._call(
            action, "GetUserPolicy", UserName=action.target.user, PolicyName=DENY_ALL_NAME
        )
        return {DENY_ALL_NAME: out["PolicyDocument"] if out else None}

    def contained(self, action: PendingAction, state: dict[str, Any]) -> bool:
        return bool(state.get(DENY_ALL_NAME) == DENY_ALL)

    def apply(self, action: PendingAction) -> None:
        self._put(action, DENY_ALL)

    def undo(self, action: PendingAction) -> None:
        before = _before(action).get(DENY_ALL_NAME)
        if before is None:
            self._call(
                action, "DeleteUserPolicy", UserName=action.target.user, PolicyName=DENY_ALL_NAME
            )
        else:
            self._put(action, before)

    def _put(self, action: PendingAction, document: dict[str, Any]) -> None:
        import json

        self._call(
            action,
            "PutUserPolicy",
            UserName=action.target.user,
            PolicyName=DENY_ALL_NAME,
            PolicyDocument=json.dumps(document),
        )


class RevokeRoleSessions(_Aws):
    """``aws.revoke_role_sessions``: PutRolePolicy AWSRevokeOlderSessions, denying sessions issued
    before now (plus a short lead); undo deletes it, or restores the policy that was there."""

    def read(self, action: PendingAction) -> dict[str, Any]:
        out = self._call(
            action, "GetRolePolicy", RoleName=action.target.role, PolicyName=REVOKE_NAME
        )
        return {REVOKE_NAME: out["PolicyDocument"] if out else None}

    def contained(self, action: PendingAction, state: dict[str, Any]) -> bool:
        """Sessions issued before the alert fired are already denied."""
        before = revoked_before(state.get(REVOKE_NAME))
        return before is not None and before >= action.fires_at

    def apply(self, action: PendingAction) -> None:
        self._put(action, revoke_document(self.clock() + REVOKE_LEAD))

    def undo(self, action: PendingAction) -> None:
        before = _before(action).get(REVOKE_NAME)
        if before is None:
            self._call(
                action, "DeleteRolePolicy", RoleName=action.target.role, PolicyName=REVOKE_NAME
            )
        else:
            self._put(action, before)

    def _put(self, action: PendingAction, document: dict[str, Any]) -> None:
        import json

        self._call(
            action,
            "PutRolePolicy",
            RoleName=action.target.role,
            PolicyName=REVOKE_NAME,
            PolicyDocument=json.dumps(document),
        )


def executors(clients: IamClients, log: Log, clock: Callable[[], datetime]) -> dict[str, Any]:
    return {
        "aws.deactivate_access_key": DeactivateAccessKey(clients, log, clock),
        "aws.deny_all_inline": DenyAllInline(clients, log, clock),
        "aws.revoke_role_sessions": RevokeRoleSessions(clients, log, clock),
    }
