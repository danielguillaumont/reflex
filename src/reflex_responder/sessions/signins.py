"""People's sign-ins and what follows them, from exports (BUILD_PLAN 28.2 goal 1).

Sense has skipped a person's sign-in since v0.2: its detectors follow credentials. This module
reads people's records into their own types, so nothing earlier changes:

- Entra sign-ins (Graph ``signIn``, beta): interactive and non-interactive, with the
  authentication protocol, the original transfer method, the incoming token type and the
  session. Field names checked against the docs on 2026-12-17.
- Entra audit records: a device registered, an owner or user added to a device, a device
  deleted, security info registered.
- The GitHub audit log: a person's OAuth token in use (``hashed_token``,
  ``oauth_application_id``, ``token_scopes``).
- CloudTrail from IAM Identity Center: ``CreateToken`` and ``GetRoleCredentials``.

No token value is ever read: only session IDs, hashed tokens, device IDs and user IDs.
"""

from __future__ import annotations

import ipaddress
import json
from collections.abc import Iterable
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from reflex_responder.sense.logs import read_bytes, record_kind

# The Microsoft Authentication Broker: a device code grant to it can register a device.
# Its app ID is the one Elastic's rule names. TODO(verify): against Microsoft's first-party list.
BROKER_APP = "29d9ed98-a469-4536-ade2-f981bc1d605e"
DEVICE_CODE_PROTOCOL = "deviceCode"
DEVICE_CODE_TRANSFER = "deviceCodeFlow"

DEVICE_OPS = {
    "Register device": "register",
    "Add device": "register",
    "Add registered owner to device": "owner",
    "Add registered users to device": "owner",
    "Delete device": "delete",
    "Hard Delete device": "delete",
}
METHOD_OPS = {"User registered security info": "register", "User deleted security info": "delete"}

# TODO(verify): the event source of CreateToken. The docs list it under sso.amazonaws.com in
# one place; the OIDC service logs as sso-oauth.amazonaws.com elsewhere.
SSO_SOURCES = {"sso.amazonaws.com", "sso-oauth.amazonaws.com"}
SSO_OPS = {"CreateToken": "portal", "CreateTokenWithIAM": "portal", "GetRoleCredentials": "role"}


def _time(raw: object) -> datetime | None:
    if isinstance(raw, (int, float)) and not isinstance(raw, bool):
        return datetime.fromtimestamp(raw / 1000, UTC)  # GitHub: epoch milliseconds
    if isinstance(raw, str) and raw:
        if raw.isdigit():
            return datetime.fromtimestamp(int(raw) / 1000, UTC)
        try:
            t = datetime.fromisoformat(raw.replace("Z", "+00:00"))
        except ValueError:
            return None
        return t if t.tzinfo else t.replace(tzinfo=UTC)
    return None


def _obj(v: object) -> dict[str, Any]:
    return v if isinstance(v, dict) else {}


def _str(v: object) -> str | None:
    return str(v) if isinstance(v, (str, int)) and not isinstance(v, bool) and str(v) else None


def network(ip: str | None) -> str | None:
    """The /24 (IPv4) or /48 (IPv6) an address is in, as Sense counts networks."""
    if not ip:
        return None
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        return None
    bits = 24 if addr.version == 4 else 48
    return str(ipaddress.ip_network(f"{addr}/{bits}", strict=False))


@dataclass
class SignIn:
    at: datetime
    user_id: str | None
    upn: str | None
    app: str
    app_name: str
    ip: str | None
    interactive: bool
    device_code: bool
    token_type: str  # none, refreshToken, primaryRefreshToken, ...
    session: str | None
    device: str | None
    ok: bool
    agent: str | None = None


@dataclass
class DeviceEvent:
    at: datetime
    op: str  # register, owner, delete
    device: str
    name: str
    user_id: str | None
    upn: str | None
    ip: str | None
    ok: bool


@dataclass
class MethodEvent:
    at: datetime
    op: str  # register, delete
    user_id: str | None
    upn: str | None
    ip: str | None
    method: str
    ok: bool


@dataclass
class TokenUse:
    at: datetime
    login: str
    token: str  # the hashed token, never the value
    app: str | None
    scopes: list[str]
    ip: str | None
    action: str


@dataclass
class SsoEvent:
    at: datetime
    op: str  # portal, role
    user_id: str
    ip: str | None
    account: str | None
    role: str | None
    ok: bool


@dataclass
class Records:
    """Everything read, and which sources were present."""

    signins: list[SignIn] = field(default_factory=list)
    devices: list[DeviceEvent] = field(default_factory=list)
    methods: list[MethodEvent] = field(default_factory=list)
    tokens: list[TokenUse] = field(default_factory=list)
    sso: list[SsoEvent] = field(default_factory=list)
    sources: set[str] = field(default_factory=set)
    skipped: int = 0

    def extend(self, other: Records) -> None:
        self.signins += other.signins
        self.devices += other.devices
        self.methods += other.methods
        self.tokens += other.tokens
        self.sso += other.sso
        self.sources |= other.sources
        self.skipped += other.skipped

    def last(self, source: str) -> datetime | None:
        """The latest record of a source: how far the logs read reach."""
        groups: dict[str, Iterable[Any]] = {
            "entra-signins": self.signins,
            "entra-audit": [*self.devices, *self.methods],
            "github-audit": self.tokens,
            "identity-center": self.sso,
        }
        times = [r.at for r in groups.get(source, [])]
        return max(times) if times else None


def signin(r: dict[str, Any]) -> SignIn | None:
    """A person's sign-in, or None for an app's or a managed identity's."""
    types = r.get("signInEventTypes")
    kinds = {str(t) for t in types} if isinstance(types, list) else set()
    if kinds & {"servicePrincipal", "managedIdentity"}:
        return None
    if not (r.get("userId") or r.get("userPrincipalName")):
        return None
    at = _time(r.get("createdDateTime"))
    if at is None:
        return None
    status, detail = _obj(r.get("status")), _obj(r.get("deviceDetail"))
    protocol = str(r.get("authenticationProtocol") or "")
    transfer = str(r.get("originalTransferMethod") or "")
    # v1.0 sign-ins carry isInteractive and no signInEventTypes.
    interactive = "interactiveUser" in kinds if kinds else bool(r.get("isInteractive", True))
    return SignIn(
        at=at,
        user_id=_str(r.get("userId")),
        upn=(_str(r.get("userPrincipalName")) or "").lower() or None,
        app=str(r.get("appId") or ""),
        app_name=str(r.get("appDisplayName") or r.get("appId") or ""),
        ip=_str(r.get("ipAddress")),
        interactive=interactive,
        device_code=protocol == DEVICE_CODE_PROTOCOL or transfer == DEVICE_CODE_TRANSFER,
        token_type=str(r.get("incomingTokenType") or "none"),
        session=_str(r.get("sessionId")),
        device=_str(detail.get("deviceId")),  # TODO(verify): deviceDetail.deviceId
        ok=str(status.get("errorCode", 0)) == "0",
        agent=_str(r.get("userAgent")),
    )


def _person(r: dict[str, Any]) -> tuple[str | None, str | None, str | None]:
    """(user ID, UPN, IP) of the person an audit record is about.
    TODO(verify): which of initiatedBy and targetResources carries the person for each
    device activity; the Device Registration Service may be the initiator."""
    user = _obj(_obj(r.get("initiatedBy")).get("user"))
    uid, upn, ip = _str(user.get("id")), _str(user.get("userPrincipalName")), user.get("ipAddress")
    for t in r.get("targetResources") or []:
        if isinstance(t, dict) and str(t.get("type", "")).lower() == "user":
            uid = uid or _str(t.get("id"))
            upn = upn or _str(t.get("userPrincipalName"))
    return uid, (upn or "").lower() or None, _str(ip)


def audit(r: dict[str, Any]) -> DeviceEvent | MethodEvent | None:
    name = str(r.get("activityDisplayName") or "")
    at = _time(r.get("activityDateTime"))
    if at is None or (name not in DEVICE_OPS and name not in METHOD_OPS):
        return None
    uid, upn, ip = _person(r)
    ok = str(r.get("result", "success")).lower() == "success"
    if name in METHOD_OPS:
        method = "security info"
        for d in r.get("additionalDetails") or []:
            if isinstance(d, dict) and str(d.get("key", "")).lower() in {"method", "methods"}:
                method = str(d.get("value") or method)  # TODO(verify): the key's name
        return MethodEvent(at, METHOD_OPS[name], uid, upn, ip, method, ok)
    for t in r.get("targetResources") or []:
        if isinstance(t, dict) and str(t.get("type", "")).lower() == "device" and t.get("id"):
            return DeviceEvent(
                at,
                DEVICE_OPS[name],
                str(t["id"]),
                str(t.get("displayName") or t["id"]),
                uid,
                upn,
                ip,
                ok,
            )
    return None


def token_use(r: dict[str, Any]) -> TokenUse | None:
    """A person's OAuth token in use. TODO(verify): the exact programmatic_access_type value for
    an OAuth app token, and the name of the IP field (actor_ip, shown only when the enterprise
    turns on IP disclosure)."""
    kind = str(r.get("programmatic_access_type") or "").lower()
    if "oauth" not in kind and not r.get("oauth_application_id"):
        return None
    token, login = r.get("hashed_token"), r.get("actor")
    at = _time(r.get("@timestamp", r.get("created_at")))
    if not token or not login or at is None:
        return None
    raw = r.get("token_scopes")
    scopes = raw.split(",") if isinstance(raw, str) else raw if isinstance(raw, list) else []
    return TokenUse(
        at=at,
        login=str(login).lower(),
        token=str(token),
        app=_str(r.get("oauth_application_id")),
        scopes=sorted({str(s).strip() for s in scopes if str(s).strip()}),
        ip=_str(r.get("actor_ip")),
        action=str(r.get("action") or ""),
    )


def sso(r: dict[str, Any]) -> SsoEvent | None:
    if r.get("eventSource") not in SSO_SOURCES or r.get("eventName") not in SSO_OPS:
        return None
    who = _obj(r.get("userIdentity"))
    behalf = _obj(who.get("onBehalfOf"))
    uid = _str(behalf.get("userId")) or _str(who.get("userId"))
    at = _time(r.get("eventTime"))
    if not uid or at is None:
        return None
    req = _obj(r.get("requestParameters"))
    return SsoEvent(
        at=at,
        op=SSO_OPS[str(r["eventName"])],
        user_id=uid,
        ip=_str(r.get("sourceIPAddress")),
        account=_str(req.get("accountId")),  # TODO(verify): GetRoleCredentials parameters
        role=_str(req.get("roleName")),
        ok=not r.get("errorCode"),
    )


def from_records(records: list[Any]) -> Records:
    out = Records()
    for r in records:
        if not isinstance(r, dict):
            out.skipped += 1
            continue
        kind = record_kind(r)
        if kind == "entra-signins":
            out.sources.add("entra-signins")
            if (s := signin(r)) is not None:
                out.signins.append(s)
                continue
        elif kind == "entra-audit":
            out.sources.add("entra-audit")
            hit = audit(r)
            if isinstance(hit, DeviceEvent):
                out.devices.append(hit)
                continue
            if isinstance(hit, MethodEvent):
                out.methods.append(hit)
                continue
        elif kind == "github-audit":
            out.sources.add("github-audit")
            if (t := token_use(r)) is not None:
                out.tokens.append(t)
                continue
        elif kind == "cloudtrail":
            if r.get("eventSource") in SSO_SOURCES:
                out.sources.add("identity-center")
            if (e := sso(r)) is not None:
                out.sso.append(e)
                continue
        out.skipped += 1
    return out


def _parse(text: str) -> list[Any]:
    try:
        data: Any = json.loads(text)
    except json.JSONDecodeError:
        data = []
        for n, line in enumerate(text.splitlines(), start=1):
            if line.strip():
                try:
                    data.append(json.loads(line))
                except json.JSONDecodeError:
                    raise ValueError(f"line {n} isn't JSON") from None
    if isinstance(data, dict):
        for key in ("value", "Records"):
            if isinstance(data.get(key), list):
                return list(data[key])
        return [data]
    return list(data) if isinstance(data, list) else []


def load(paths: Iterable[Path]) -> Records:
    out = Records()
    for path in paths:
        try:
            records = _parse(read_bytes(path))
        except (OSError, UnicodeDecodeError, EOFError, ValueError) as e:
            raise ValueError(f"{path.name}: can't read it ({e}).") from None
        part = from_records(records)
        if records and not part.sources:
            raise ValueError(f"{path.name}: not a sign-in, audit or CloudTrail log Reflex reads.")
        out.extend(part)
    return out


__all__ = [
    "BROKER_APP",
    "DeviceEvent",
    "MethodEvent",
    "Records",
    "SignIn",
    "SsoEvent",
    "TokenUse",
    "load",
    "network",
]
