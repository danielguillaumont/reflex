"""What the provider's own inventory says about a credential, read with Reflex's read-only
identity (never with the old secret). Every call goes through the v0.1 sources and their
read-only allowlists."""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime
from typing import Any, Protocol

from reflex_responder.heal.prove import Inventory
from reflex_responder.sources.base import CallError

GRAPH = "https://graph.microsoft.com/v1.0"
APP_SELECT = "id,appId,passwordCredentials"
# TODO(verify): the Graph error code for an application that doesn't exist (often
# Request_ResourceNotFound, with HTTP 404).
GRAPH_NOT_FOUND = frozenset({"Request_ResourceNotFound", "HTTP404"})


@dataclass(frozen=True)
class InventoryResult:
    state: Inventory
    source: str
    code: str | None = None
    note: str = ""
    # The owner's other usable credentials: (ID, created). The playbook's "create the
    # replacement" check looks here. IDs only: never a secret.
    others: tuple[tuple[str, datetime | None], ...] = ()


class AwsCalls(Protocol):
    def call(self, service: str, op: str, *, region: str | None = None, **params: Any) -> Any: ...

    def for_account(self, account: str) -> Any: ...


class HttpGet(Protocol):
    def get(self, url: str, params: dict[str, Any] | None = None) -> Any: ...


def aws(hub: AwsCalls, key_id: str, user: str | None = None) -> InventoryResult:
    """The key's status in its own account: ListAccessKeys for its user."""
    try:
        account = str(hub.call("sts", "GetAccessKeyInfo", AccessKeyId=key_id)["Account"])
    except CallError as exc:
        return InventoryResult(Inventory.UNKNOWN, "sts:GetAccessKeyInfo", exc.code)
    try:
        acct = hub.for_account(account)
    except Exception as exc:
        note = f"Reflex can't enter account {account}"
        return InventoryResult(Inventory.UNKNOWN, "sts:AssumeRole", type(exc).__name__, note)
    if user is None:
        try:
            user = str(acct.call("iam", "GetAccessKeyLastUsed", AccessKeyId=key_id)["UserName"])
        except CallError as exc:
            # TODO(verify): GetAccessKeyLastUsed returns NoSuchEntity for a deleted key.
            state = Inventory.GONE if exc.code == "NoSuchEntity" else Inventory.UNKNOWN
            return InventoryResult(state, "iam:GetAccessKeyLastUsed", exc.code)
    try:
        keys = acct.call("iam", "ListAccessKeys", UserName=user)["AccessKeyMetadata"]
    except CallError as exc:
        state = Inventory.GONE if exc.code == "NoSuchEntity" else Inventory.UNKNOWN
        note = f"user {user} no longer exists" if state is Inventory.GONE else ""
        return InventoryResult(state, "iam:ListAccessKeys", exc.code, note)
    others = tuple(
        (str(k["AccessKeyId"]), _time(k.get("CreateDate")))
        for k in keys
        if k.get("AccessKeyId") != key_id and k.get("Status") == "Active"
    )
    meta = next((k for k in keys if k.get("AccessKeyId") == key_id), None)
    source = "iam:ListAccessKeys"
    if meta is None:
        return InventoryResult(Inventory.GONE, source, note=f"not listed for {user}", others=others)
    state = Inventory.ACTIVE if meta.get("Status") == "Active" else Inventory.INACTIVE
    return InventoryResult(state, source, note=f"user {user}", others=others)


def entra(
    graph: HttpGet,
    app_id: str,
    now: datetime,
    *,
    key_id: str | None = None,
    hint: str | None = None,
) -> InventoryResult:
    """The secret in the app's ``passwordCredentials``, and whether the app is enabled."""
    source = "graph:applications.passwordCredentials"
    try:
        app = graph.get(f"{GRAPH}/applications(appId='{app_id}')", {"$select": APP_SELECT}).json()
    except CallError as exc:
        state = Inventory.GONE if exc.code in GRAPH_NOT_FOUND else Inventory.UNKNOWN
        note = "the application no longer exists" if state is Inventory.GONE else ""
        return InventoryResult(state, source, exc.code, note)
    every = app.get("passwordCredentials") or []
    creds = [
        c
        for c in every
        if (key_id and c.get("keyId") == key_id) or (not key_id and hint and c.get("hint") == hint)
    ]
    others = tuple(
        (str(c.get("keyId")), _time(c.get("startDateTime")))
        for c in every
        if c not in creds and not _ended(c.get("endDateTime"), now)
    )
    if not creds:
        return InventoryResult(
            Inventory.GONE, source, note="the secret is no longer listed", others=others
        )
    live = [c for c in creds if not _ended(c.get("endDateTime"), now)]
    if not live:
        return InventoryResult(Inventory.EXPIRED, source, note="past its end date", others=others)
    note = ""
    if len(creds) > 1:
        note = f"{len(creds)} secrets share the hint {hint!r}; any live one counts as live"
    try:
        sp = graph.get(
            f"{GRAPH}/servicePrincipals(appId='{app_id}')", {"$select": "id,accountEnabled"}
        ).json()
    except CallError as exc:
        return InventoryResult(
            Inventory.ACTIVE, source, exc.code, note or "app state unread", others=others
        )
    if sp.get("accountEnabled") is False:
        return InventoryResult(
            Inventory.INACTIVE, "graph:servicePrincipals", note="disabled", others=others
        )
    return InventoryResult(Inventory.ACTIVE, source, note=note, others=others)


def _time(value: Any) -> datetime | None:
    if isinstance(value, datetime):
        return value
    if not value:
        return None
    try:
        return datetime.fromisoformat(str(value).replace("Z", "+00:00"))
    except ValueError:
        return None


def _ended(end: Any, now: datetime) -> bool:
    ended = _time(end)
    return ended is not None and ended <= now


def github(kind: str) -> InventoryResult:
    """GitHub keeps no list of classic tokens that a responder can read. Fine-grained tokens
    are listed by ``GET /orgs/{org}/personal-access-tokens``, which only a GitHub App can call,
    and only by the token's ID, so v0.5 L1 doesn't read it."""
    if kind == "github_classic_pat":
        return InventoryResult(
            Inventory.NONE_EXISTS, "github", note="GitHub lists no classic tokens to responders"
        )
    return InventoryResult(
        Inventory.UNKNOWN,
        "github:orgs/personal-access-tokens",
        note="only a GitHub App can list fine-grained tokens, by the token's ID",
    )
