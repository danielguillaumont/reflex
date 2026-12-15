"""Read exported log files into Events (BUILD_PLAN 17.1).

Formats, told apart by shape:

- CloudTrail as delivered to S3: ``{"Records": [...]}``, plain or gzip.
- ``aws cloudtrail lookup-events`` output: ``{"Events": [{"CloudTrailEvent": "<json>"}]}``.
- Entra service principal sign-ins from Graph: ``{"value": [...]}`` or a bare list.
- GitHub org audit log: a JSON list (export) or JSON lines (stream).
- Reflex's own ``timeline.jsonl``.

Records that name no credential (an AWS service acting on its own, a person in the GitHub web
UI) are counted as skipped: Sense works per credential.

TODO(verify): GitHub doesn't document whether a JSON export or a streamed ``.json.log.gz`` is
a list or JSON lines, nor whether exports carry ``@timestamp`` or only ``created_at``; Entra
doesn't document its admin-center JSON download. Both shapes are accepted for each.
"""

from __future__ import annotations

import gzip
import json
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from reflex_responder.models import Event
from reflex_responder.providers.aws_trace import is_caller_call, to_event
from reflex_responder.providers.entra import signin_event
from reflex_responder.providers.github import audit_event

GZIP_MAGIC = b"\x1f\x8b"


class LogFormatError(ValueError):
    """A file Sense can't read. The message names the file, never its contents."""


# Calls whose responseElements name a new credential. AssumeRoleWithSAML's record shows
# credentials in AWS's CloudTrail examples; TODO(verify): AssumeRoleWithWebIdentity's.
# https://docs.aws.amazon.com/IAM/latest/UserGuide/cloudtrail-integration.html
SESSION_ISSUERS = {
    "AssumeRole",
    "AssumeRoleWithSAML",
    "AssumeRoleWithWebIdentity",
    "GetSessionToken",
    "GetFederationToken",
}


@dataclass(frozen=True)
class Issuance:
    """A credential created by a logged call: who made it, from where, and when."""

    child: str
    parent: str | None  # the access key that made the call; None for SAML and web identity
    op: str
    at: datetime
    ip: str | None
    role_arn: str | None = None


@dataclass
class LogFile:
    path: Path
    format: str
    events: list[Event]
    skipped: int = 0
    issued: list[Issuance] = field(default_factory=list)


def read_bytes(path: Path) -> str:
    data = path.read_bytes()
    if data[:2] == GZIP_MAGIC:
        data = gzip.decompress(data)
    return data.decode("utf-8-sig")


def load(path: Path) -> LogFile:
    """Read one file. Raises LogFormatError for anything it doesn't recognise."""
    try:
        text = read_bytes(path)
    except (OSError, UnicodeDecodeError, EOFError) as exc:
        raise LogFormatError(f"{path.name}: can't read it ({type(exc).__name__}).") from None
    try:
        data: Any = json.loads(text)
    except json.JSONDecodeError:
        data = _json_lines(text, path)
    if isinstance(data, dict):
        if isinstance(data.get("Records"), list):
            return _records(path, "cloudtrail", data["Records"])
        if isinstance(data.get("Events"), list):
            raw = [_lookup_record(item, path) for item in data["Events"]]
            return _records(path, "cloudtrail-lookup", raw)
        if isinstance(data.get("value"), list):
            return _records(path, "entra-signins", data["value"])
        data = [data]
    if isinstance(data, list):
        return _records(path, "records", data)
    raise LogFormatError(f"{path.name}: not a log format Sense reads.")


def load_all(paths: list[Path]) -> list[LogFile]:
    return [load(p) for p in paths]


def from_records(name: str, records: list[Any]) -> LogFile:
    """Read records already in memory, exactly as ``load`` reads a file of them. The race uses
    it to hand Sense each record as it is delivered."""
    return _records(Path(name), "records", records)


def _json_lines(text: str, path: Path) -> list[Any]:
    out = []
    for n, line in enumerate(text.splitlines(), start=1):
        if not line.strip():
            continue
        try:
            out.append(json.loads(line))
        except json.JSONDecodeError:
            raise LogFormatError(f"{path.name}: line {n} isn't JSON.") from None
    return out


def _lookup_record(item: Any, path: Path) -> dict[str, Any]:
    try:
        raw = json.loads(item["CloudTrailEvent"])
    except (TypeError, KeyError, json.JSONDecodeError):
        raise LogFormatError(f"{path.name}: an Events entry has no CloudTrailEvent.") from None
    if not isinstance(raw, dict):
        raise LogFormatError(f"{path.name}: a CloudTrailEvent isn't an object.")
    return raw


def _records(path: Path, fmt: str, records: list[Any]) -> LogFile:
    out = LogFile(path, fmt, [])
    kinds = set()
    for n, r in enumerate(records, start=1):
        if not isinstance(r, dict):
            raise LogFormatError(f"{path.name}: record {n} isn't an object.")
        kind = record_kind(r)
        if kind is None:
            raise LogFormatError(f"{path.name}: record {n} isn't a log format Sense reads.")
        kinds.add(kind)
        if kind == "cloudtrail" and (issued := issuance(r)) is not None:
            out.issued.append(issued)
        event = to_sense_event(kind, r)
        if event is None:
            out.skipped += 1
        else:
            out.events.append(event)
    if fmt == "records":
        out.format = "+".join(sorted(kinds)) or "empty"
    return out


def record_kind(r: dict[str, Any]) -> str | None:
    if "eventSource" in r and "eventTime" in r:
        return "cloudtrail"
    if "action" in r and ("@timestamp" in r or "created_at" in r) and "source" not in r:
        return "github-audit"
    if "createdDateTime" in r and "appId" in r:
        return "entra-signins"
    if {"time", "source", "action"} <= r.keys():
        return "reflex-timeline"
    return None


def to_sense_event(kind: str, r: dict[str, Any]) -> Event | None:
    if kind == "cloudtrail":
        return _cloudtrail(r)
    if kind == "github-audit":
        return _github(r)
    if kind == "entra-signins":
        return _entra(r)
    event = Event.model_validate(r)
    return event if event.credential_id else None


def issuance(r: dict[str, Any]) -> Issuance | None:
    """The credential a CloudTrail record created, if any (sessions and new access keys)."""
    name = r.get("eventName")
    resp = r.get("responseElements") or {}
    if not isinstance(resp, dict) or r.get("errorCode"):
        return None
    if name in SESSION_ISSUERS:
        child = (resp.get("credentials") or {}).get("accessKeyId")
        role = (r.get("requestParameters") or {}).get("roleArn")
    elif name == "CreateAccessKey":
        # TODO(verify): no AWS example; field names follow the API response (see aws_trace).
        child = (resp.get("accessKey") or {}).get("accessKeyId")
        role = None
    else:
        return None
    if not child:
        return None
    return Issuance(
        child=str(child),
        parent=(r.get("userIdentity") or {}).get("accessKeyId") or None,
        op=str(name),
        at=datetime.fromisoformat(str(r["eventTime"]).replace("Z", "+00:00")),
        ip=r.get("sourceIPAddress"),
        role_arn=role,
    )


def _cloudtrail(r: dict[str, Any]) -> Event | None:
    if not is_caller_call(r):
        return None
    who = r.get("userIdentity") or {}
    key = who.get("accessKeyId")
    if not key:
        return None
    event = to_event(r, str(r.get("awsRegion") or ""), str(key)).event
    event.principal = who.get("arn") or who.get("userName")
    return event


def _github(r: dict[str, Any]) -> Event | None:
    # The hashed token is the credential: it's what a leak or honey list can name.
    credential = r.get("hashed_token") or r.get("token_id")
    if not credential:
        return None
    # Both are UTC epoch milliseconds in GitHub's docs; ISO text is tolerated as well.
    ts = r.get("@timestamp", r.get("created_at"))
    if isinstance(ts, str) and not ts.isdigit():
        ts = int(datetime.fromisoformat(ts).astimezone(UTC).timestamp() * 1000)
    return audit_event({**r, "@timestamp": ts}, str(credential))


def _entra(r: dict[str, Any]) -> Event | None:
    types = r.get("signInEventTypes")
    if isinstance(types, list) and types and "servicePrincipal" not in types:
        return None  # a person's sign-in: out of scope for v0.2
    credential = r.get("servicePrincipalCredentialKeyId") or r.get("appId")
    return signin_event(r, str(credential)) if credential else None
