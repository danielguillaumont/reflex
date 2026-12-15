"""The react state folder: every action and its status, the hash-chained ledger, the kill switch.

.reflex/
  actions.json   every action Reflex queued, and what became of it
  ledger.jsonl   hash-chained record of every queue event, read and write (digests only)
  STOP           if present, nothing is carried out (also REFLEX_STOP=1)
"""

from __future__ import annotations

import hashlib
import os
from collections.abc import Mapping
from datetime import datetime
from pathlib import Path
from typing import Any, Literal

from pydantic import BaseModel, Field

from reflex_responder.ledger import Ledger

ACTIONS_FILE = "actions.json"
LEDGER_FILE = "ledger.jsonl"
STOP_FILE = "STOP"
STOP_ENV = "REFLEX_STOP"

Status = Literal["pending", "vetoed", "refused", "applied", "noop", "failed", "undone"]
OPEN: frozenset[str] = frozenset({"pending"})


class Target(BaseModel):
    """What an action would change. Every field comes from the alert, never from a guess."""

    provider: str
    where: str | None = Field(description="AWS account ID or Entra tenant ID")
    user: str | None = None
    role: str | None = None
    access_key_id: str | None = None
    app_id: str | None = None

    def describe(self) -> str:
        parts = [f"{k}={v}" for k, v in self.model_dump().items() if v and k != "provider"]
        return f"{self.provider} " + " ".join(parts)


class Note(BaseModel):
    time: datetime
    event: str
    note: str = ""


class PendingAction(BaseModel):
    id: str = Field(description="RFX-X- and 10 hex characters, from the decision")
    decision: str
    alert: str
    severity: str | None = Field(None, description="The alert's severity (v3.0)")
    policy: str
    action: str
    tier: int
    credential: str
    principal: str | None = None
    target: Target
    unresolved: str | None = Field(None, description="Why the target couldn't be resolved")
    status: Status = "pending"
    fires_at: datetime = Field(description="Log time the policy fired")
    first_event: datetime = Field(description="Log time of the alert's first event")
    queued_at: datetime
    due_at: datetime = Field(description="queued_at plus the ratify window, in wall-clock time")
    approved_at: datetime | None = None
    applied_at: datetime | None = None
    undone_at: datetime | None = None
    before: dict[str, Any] | None = None
    after: dict[str, Any] | None = None
    notes: list[Note] = Field(default_factory=list)

    def due(self, now: datetime) -> bool:
        return self.status == "pending" and (self.approved_at is not None or now >= self.due_at)

    def log(self, now: datetime, event: str, note: str = "") -> None:
        self.notes.append(Note(time=now, event=event, note=note))


def action_id(decision: str) -> str:
    return "RFX-X-" + hashlib.sha256(decision.encode()).hexdigest()[:10]


class State:
    """A state folder. Load, change, then ``save``: the actions file is replaced atomically."""

    def __init__(self, folder: Path) -> None:
        self.folder = folder
        self.actions: dict[str, PendingAction] = {}
        path = folder / ACTIONS_FILE
        if path.exists():
            for raw in _load_list(path):
                a = PendingAction.model_validate(raw)
                self.actions[a.id] = a
        self.ledger = Ledger(folder / LEDGER_FILE)

    def stopped(self, env: Mapping[str, str] | None = None) -> str | None:
        source = os.environ if env is None else env
        if (self.folder / STOP_FILE).exists():
            return f"the kill switch is on ({self.folder / STOP_FILE} exists)"
        if source.get(STOP_ENV) == "1":
            return f"the kill switch is on ({STOP_ENV}=1)"
        return None

    def get(self, ident: str) -> PendingAction:
        if ident not in self.actions:
            raise KeyError(f"no action {ident} in {self.folder}")
        return self.actions[ident]

    def record(self, event: str, action: PendingAction, now: datetime, **extra: Any) -> None:
        self.ledger.append(
            event,
            service="reflex",
            params={
                "action": action.id,
                "kind": action.action,
                "target": action.target.model_dump(),
            },
            response=extra or None,
            status=action.status,
            mode="react",
            now=now,
        )

    def save(self) -> Path:
        self.folder.mkdir(parents=True, exist_ok=True)
        path = self.folder / ACTIONS_FILE
        tmp = path.with_suffix(".json.tmp")
        rows = [a.model_dump(mode="json") for a in sorted(self.actions.values(), key=_order)]
        from reflex_responder.ledger import canonical

        tmp.write_text(canonical(rows) + "\n", encoding="utf-8", newline="\n")
        tmp.replace(path)
        return path


def _order(a: PendingAction) -> tuple[datetime, str]:
    return (a.queued_at, a.id)


def _load_list(path: Path) -> list[Any]:
    import json

    data = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(data, list):
        raise ValueError(f"{path} isn't a Reflex actions file")
    return data
