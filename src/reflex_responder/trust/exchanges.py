"""Web identity exchanges read from logs: who minted credentials through a trust.

- AWS: CloudTrail ``AssumeRoleWithWebIdentity``, logged in the role's account. The subject is
  ``responseElements.subjectFromWebIdentityToken`` (also ``userIdentity.userName``), the
  provider ``responseElements.provider`` (also ``userIdentity.identityProvider``), and the
  session key it issued ``responseElements.credentials.accessKeyId``
  (https://docs.aws.amazon.com/IAM/latest/UserGuide/cloudtrail-integration.html). Some refused
  exchanges "might not be logged", so a missing refusal is a gap, never proof.
- Entra: a service principal sign-in whose ``clientCredentialType`` is
  ``federatedIdentityCredential`` names the credential (``federatedCredentialId``) but not the
  subject presented: the subject is Unknown.

No token value is ever read: only IDs, subjects and addresses.
"""

from __future__ import annotations

import json
from collections.abc import Iterable
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path
from typing import Any

from reflex_responder.trust import github as gh

FEDERATED = "federatedIdentityCredential"


@dataclass(frozen=True)
class Exchange:
    provider: str  # "aws" or "entra"
    target: str  # the role ARN, or the application (client) ID
    subject: str | None  # None when the log doesn't give it (Entra)
    at: datetime
    ip: str | None
    issuer: str | None = None  # the OIDC provider ARN or host, when given
    audience: str | None = None
    session_key: str | None = None  # the ASIA… key ID it issued (AWS)
    credential_id: str | None = None  # the federated credential's ID (Entra)
    refused: bool = False
    session_arn: str | None = None  # the assumed-role ARN its session acts as (AWS)
    ref: str | None = None  # the record's ID

    @property
    def github(self) -> bool:
        if self.provider == "aws":
            return bool(self.issuer) and gh.ISSUER_HOST in str(self.issuer)
        return True  # an Entra credential's issuer comes from its configuration


def _time(value: object) -> datetime | None:
    if not isinstance(value, str) or not value:
        return None
    try:
        return datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        return None


def _obj(v: object) -> dict[str, Any]:
    return v if isinstance(v, dict) else {}


def from_cloudtrail(r: dict[str, Any]) -> Exchange | None:
    if r.get("eventName") != "AssumeRoleWithWebIdentity":
        return None
    at = _time(r.get("eventTime"))
    req, resp, who = (
        _obj(r.get("requestParameters")),
        _obj(r.get("responseElements")),
        _obj(r.get("userIdentity")),
    )
    role = req.get("roleArn")
    if at is None or not isinstance(role, str):
        return None
    subject = resp.get("subjectFromWebIdentityToken") or who.get("userName")
    issuer = resp.get("provider") or who.get("identityProvider")
    key = _obj(resp.get("credentials")).get("accessKeyId")
    session = _obj(resp.get("assumedRoleUser")).get("arn")
    if not session and ":role/" in role and req.get("roleSessionName"):
        head, name = role.split(":role/", 1)
        session = (
            f"{head.replace(':iam:', ':sts:')}:assumed-role/{name.rsplit('/', 1)[-1]}/"
            f"{req['roleSessionName']}"
        )
    return Exchange(
        provider="aws",
        target=role,
        subject=str(subject) if subject else None,
        at=at,
        ip=str(r["sourceIPAddress"]) if r.get("sourceIPAddress") else None,
        issuer=str(issuer) if issuer else None,
        audience=str(resp["audience"]) if resp.get("audience") else None,
        session_key=str(key) if key else None,
        refused=bool(r.get("errorCode")),
        session_arn=str(session) if session else None,
        ref=str(r["eventID"]) if r.get("eventID") else None,
    )


def from_entra(r: dict[str, Any]) -> Exchange | None:
    if r.get("clientCredentialType") != FEDERATED:
        return None
    at = _time(r.get("createdDateTime"))
    app = r.get("appId")
    if at is None or not isinstance(app, str):
        return None
    status = _obj(r.get("status"))
    return Exchange(
        provider="entra",
        target=app,
        subject=None,
        at=at,
        ip=str(r["ipAddress"]) if r.get("ipAddress") else None,
        credential_id=str(r["federatedCredentialId"]) if r.get("federatedCredentialId") else None,
        refused=bool(status.get("errorCode")),
        ref=str(r["id"]) if r.get("id") else None,
    )


def from_records(records: Iterable[Any]) -> list[Exchange]:
    out = []
    for r in records:
        if not isinstance(r, dict):
            continue
        x = from_cloudtrail(r) or from_entra(r)
        if x is not None:
            out.append(x)
    return sorted(out, key=lambda x: x.at)


def _parse(text: str) -> list[Any]:
    try:
        data: Any = json.loads(text)
    except json.JSONDecodeError:
        data = [json.loads(line) for line in text.splitlines() if line.strip()]
    if isinstance(data, dict):
        for key in ("Records", "value"):
            if isinstance(data.get(key), list):
                return list(data[key])
        if isinstance(data.get("Events"), list):  # LookupEvents: each record is a JSON string
            return [json.loads(e["CloudTrailEvent"]) for e in data["Events"]]
        return [data]
    return list(data) if isinstance(data, list) else []


def load(paths: Iterable[Path]) -> list[Exchange]:
    from reflex_responder.sense.logs import read_bytes  # sense.logs imports this module

    out: list[Exchange] = []
    for path in paths:
        try:
            out += from_records(_parse(read_bytes(path)))
        except (OSError, UnicodeDecodeError, EOFError, ValueError, KeyError, TypeError) as e:
            raise ValueError(f"{path.name}: can't read it ({type(e).__name__}).") from None
    return sorted(out, key=lambda x: x.at)


__all__ = ["FEDERATED", "Exchange", "from_cloudtrail", "from_entra", "from_records", "load"]
