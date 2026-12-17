"""Salesforce event logs (v6.0 F3): what an integration did in a Salesforce org.

Reads EventLogFile CSVs as Salesforce exports them (one file per event type and day), the API
Total Usage and Bulk API types among them. A row made through a connected app is an event of
that app: its credential is ``salesforce-app:<CONNECTED_APP_ID>`` and its principal the user it
acts as. A row with rows processed is also kept as a pull, for ``RFX-S-015``.

A row with no connected app is a person's own session: not an integration's, so skipped.

TODO(verify): every column name below against Salesforce's EventLogFile reference for each
event type (EVENT_TYPE, TIMESTAMP_DERIVED, USER_ID, CLIENT_IP, CONNECTED_APP_ID, ENTITY_NAME or
ENTITY_TYPE, ROWS_PROCESSED, STATUS_CODE, API_TYPE, METHOD_NAME). Salesforce's USER_AGENT column
is a numeric client code, not the agent text, so it is not read as one.
"""

from __future__ import annotations

import csv
import io
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path

from reflex_responder.models import Event, Result

APP_PREFIX = "salesforce-app:"
SOURCE = "salesforce"
ENTITY_COLUMNS = ("ENTITY_NAME", "ENTITY_TYPE", "ENTITY")


@dataclass(frozen=True)
class Pull:
    """Rows an integration read in one request."""

    time: datetime
    credential: str
    principal: str | None
    entity: str
    rows: int
    ip: str | None
    raw_ref: str | None


def is_event_log(text: str) -> bool:
    head = text.lstrip()[:2000].split("\n", 1)[0]
    return "EVENT_TYPE" in head and "TIMESTAMP_DERIVED" in head


def _time(value: str) -> datetime | None:
    value = value.strip()
    if not value:
        return None
    try:
        t = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        return None
    return t.astimezone(UTC) if t.tzinfo else t.replace(tzinfo=UTC)


def _result(row: dict[str, str]) -> Result:
    code = (row.get("STATUS_CODE") or "").strip()
    if code.startswith(("401", "403")):
        return Result.DENIED
    if code[:1] in {"4", "5"}:
        return Result.ERROR
    return Result.SUCCESS


def read(path: Path, text: str) -> tuple[list[Event], list[Pull], int]:
    """Events, pulls, and how many rows were skipped."""
    events: list[Event] = []
    pulls: list[Pull] = []
    skipped = 0
    reader = csv.DictReader(io.StringIO(text))
    for n, row in enumerate(reader, start=2):
        app = (row.get("CONNECTED_APP_ID") or "").strip()
        when = _time(row.get("TIMESTAMP_DERIVED") or "")
        if not app or when is None:
            skipped += 1
            continue
        kind = (row.get("EVENT_TYPE") or "").strip() or "Event"
        entity = next((row[c].strip() for c in ENTITY_COLUMNS if (row.get(c) or "").strip()), "")
        method = (row.get("METHOD_NAME") or row.get("API_TYPE") or "").strip()
        credential = APP_PREFIX + app
        user = (row.get("USER_ID") or "").strip() or None
        ip = (row.get("CLIENT_IP") or "").strip() or None
        ref = f"{path.name}#{n}"
        events.append(
            Event(
                time=when,
                source=SOURCE,
                action=f"{kind}:{method or 'call'}",
                target=entity or None,
                result=_result(row),
                ip=ip,
                credential_id=credential,
                principal=user,
                raw_ref=ref,
            )
        )
        raw_rows = (row.get("ROWS_PROCESSED") or "").strip()
        if entity and raw_rows:
            try:
                count = int(float(raw_rows))
            except ValueError:
                count = 0
            if count > 0:
                pulls.append(Pull(when, credential, user, entity, count, ip, ref))
    return events, pulls, skipped
