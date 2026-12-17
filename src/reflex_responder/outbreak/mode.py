"""Outbreak mode (BUILD_PLAN 25.2 goal 4, 25.4, milestone E4).

A human declares it on the command line, with a reason, for at most 48 hours. While it holds,
React queues containment for the Confirmed exposed credentials, wave by wave, without waiting
for an alert, and those actions draw on ``caps.outbreak`` instead of the normal caps. Only
credentials on the declared list can use it, matched exactly. Every other guard is unchanged.

The declaration is ``outbreak.json`` in React's state folder. It, the hash of the exposure list
it was made from, and its end are written to the state folder's ledger. Files only."""

from __future__ import annotations

import hashlib
import json
import re
from datetime import datetime, timedelta
from pathlib import Path
from typing import Any

from pydantic import BaseModel, ConfigDict, Field

from reflex_responder.ledger import Ledger
from reflex_responder.outbreak.plan import EXPOSURE_JSON, PLAN_JSON, read_plan
from reflex_responder.sanitize import UnsafeFixture, check_no_secrets
from reflex_responder.text import defanged

DECLARATION = "outbreak.json"
LEDGER = "ledger.jsonl"  # React's ledger in the same state folder
MAX_SPAN = timedelta(hours=48)
_SPAN = re.compile(r"^(\d{1,4})([mh])$")


class Listed(BaseModel):
    model_config = ConfigDict(extra="forbid")

    credential: str
    kind: str
    grade: str
    wave: int
    principal: str | None = None


class Declaration(BaseModel):
    model_config = ConfigDict(extra="forbid")

    id: str = Field(description="RFX-O- and 10 hex characters")
    name: str
    reason: str
    declared_at: datetime
    expires_at: datetime
    exposure_sha256: str
    plan_sha256: str
    credentials: list[Listed]
    ended_at: datetime | None = None
    end_reason: str = ""

    def active(self, now: datetime) -> bool:
        return self.ended_at is None and self.declared_at <= now < self.expires_at

    def listed(self, credential: str) -> Listed | None:
        """The entry for exactly this credential: key ID or fingerprint, no pattern."""
        return next((c for c in self.credentials if c.credential == credential), None)


def parse_span(text: str) -> timedelta:
    m = _SPAN.match(text.strip())
    if not m:
        raise ValueError("--expires takes minutes or hours, such as 90m or 12h.")
    span = timedelta(minutes=int(m[1])) if m[2] == "m" else timedelta(hours=int(m[1]))
    if span <= timedelta(0) or span > MAX_SPAN:
        raise ValueError("Outbreak mode lasts at most 48h; declare it again if it must go on.")
    return span


def _reason(text: str) -> str:
    try:
        check_no_secrets(text, "the reason")
    except UnsafeFixture:
        raise ValueError("The reason looks like it holds a secret value.") from None
    clean = defanged(" ".join(text.split()), 300)
    if not clean:
        raise ValueError("Say why: --reason is required.")
    return clean


def load(state: Path) -> Declaration | None:
    path = state / DECLARATION
    if not path.exists():
        return None
    return Declaration.model_validate_json(path.read_text("utf-8"))


def active(state: Path, now: datetime) -> Declaration | None:
    d = load(state)
    return d if d is not None and d.active(now) else None


def _save(state: Path, d: Declaration) -> None:
    state.mkdir(parents=True, exist_ok=True)
    path = state / DECLARATION
    tmp = path.with_suffix(".json.tmp")
    tmp.write_text(d.model_dump_json(indent=2) + "\n", encoding="utf-8", newline="\n")
    tmp.replace(path)


def declare_params(d: Declaration) -> dict[str, Any]:
    """What the ledger's ``outbreak_declare`` line is a digest of: recompute it from the
    declaration to check one against the other."""
    return {
        "declaration": d.id,
        "exposure_sha256": d.exposure_sha256,
        "plan_sha256": d.plan_sha256,
        "credentials": [c.credential for c in d.credentials],
        "expires_at": d.expires_at.isoformat(),
    }


def declare(
    folder: Path,
    state: Path,
    *,
    span: timedelta,
    reason: str,
    now: datetime,
    ledger: Ledger | None = None,
) -> Declaration:
    """Declare outbreak mode from an outbreak folder that has been scoped and planned. Pass
    ``ledger`` when a React ``State`` on the same folder is open, so both write one chain."""
    why = _reason(reason)
    if span > MAX_SPAN or span <= timedelta(0):
        raise ValueError("Outbreak mode lasts at most 48h.")
    current = active(state, now)
    if current is not None:
        raise ValueError(
            f"Outbreak mode {current.id} is already declared until "
            f"{current.expires_at.isoformat()}: end it first."
        )
    try:
        exposure_raw = (folder / EXPOSURE_JSON).read_bytes()
        plan_raw = (folder / PLAN_JSON).read_bytes()
    except OSError:
        raise ValueError(
            f"{folder} needs {EXPOSURE_JSON} and {PLAN_JSON}: scope and plan first."
        ) from None
    exposure: dict[str, Any] = json.loads(exposure_raw)
    plan = read_plan(folder)
    exposure_sha = hashlib.sha256(exposure_raw).hexdigest()
    if plan.get("exposure_sha256") and plan["exposure_sha256"] != exposure_sha:
        raise ValueError("The plan was made from another exposure list: run reflex outbreak plan.")
    rows = {e["credential"]: e for e in exposure.get("exposures") or []}
    listed = [
        Listed(
            credential=c["credential"],
            kind=c["kind"],
            grade=c["grade"],
            wave=w["wave"],
            principal=(rows.get(c["credential"]) or {}).get("principal"),
        )
        for w in plan["waves"]
        for c in w["credentials"]
    ]
    ident = "RFX-O-" + hashlib.sha256(f"{exposure_sha}|{now.isoformat()}".encode()).hexdigest()[:10]
    d = Declaration(
        id=ident,
        name=str((exposure.get("ioc") or {}).get("name") or ""),
        reason=why,
        declared_at=now,
        expires_at=now + span,
        exposure_sha256=exposure_sha,
        plan_sha256=hashlib.sha256(plan_raw).hexdigest(),
        credentials=listed,
    )
    _save(state, d)
    (ledger or Ledger(state / LEDGER)).append(
        "outbreak_declare",
        service="reflex",
        params=declare_params(d),
        response={"reason": why},
        status="declared",
        mode="react",
        now=now,
    )
    return d


def end(state: Path, *, reason: str, now: datetime, ledger: Ledger | None = None) -> Declaration:
    why = _reason(reason)
    d = load(state)
    if d is None or d.ended_at is not None:
        raise ValueError("No outbreak mode is declared.")
    d.ended_at = min(now, d.expires_at)
    d.end_reason = why
    _save(state, d)
    (ledger or Ledger(state / LEDGER)).append(
        "outbreak_end",
        service="reflex",
        params={"declaration": d.id, "exposure_sha256": d.exposure_sha256},
        response={"reason": why, "expired": now >= d.expires_at},
        status="ended",
        mode="react",
        now=now,
    )
    return d
