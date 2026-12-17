"""The react state folder: every action and its status, the hash-chained ledger, the kill switch.

.reflex/
  actions.json   every action Reflex queued, and what became of it
  asks.json      every Tier 2 step Reflex asked a human to take, and whether it was done (v3.0)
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
ASKS_FILE = "asks.json"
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
    wave: int | None = Field(
        None, description="v5.0: queued by outbreak mode for this wave, not by an alert"
    )

    def due(self, now: datetime) -> bool:
        return self.status == "pending" and (self.approved_at is not None or now >= self.due_at)

    def log(self, now: datetime, event: str, note: str = "") -> None:
        self.notes.append(Note(time=now, event=event, note=note))


def action_id(decision: str) -> str:
    return "RFX-X-" + hashlib.sha256(decision.encode()).hexdigest()[:10]


class Ask(BaseModel):
    """A step Reflex can't take and asks a human to (Tier 2): removing a foothold, a deploy
    key, a webhook (v3.0). Open until someone runs `reflex done`."""

    id: str = Field(description="RFX-K- and 10 hex characters, from the decision")
    decision: str
    alert: str
    policy: str
    action: str
    credential: str
    principal: str | None = None
    parent: str | None = Field(None, description="The credential that made it, for lineage")
    command: str | None = None
    asked_at: datetime
    done_at: datetime | None = None
    done_note: str = ""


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
        self.asks: dict[str, Ask] = {}
        if (folder / ASKS_FILE).exists():
            for raw in _load_list(folder / ASKS_FILE):
                k = Ask.model_validate(raw)
                self.asks[k.id] = k

    def ask(self, k: Ask, now: datetime) -> bool:
        """Record an ask once; ``False`` when it was already recorded."""
        if k.id in self.asks:
            return False
        self.asks[k.id] = k
        self._note("asked", k, now)
        return True

    def done(self, ident: str, now: datetime, note: str) -> Ask:
        if ident not in self.asks:
            raise KeyError(f"no ask {ident} in {self.folder}")
        k = self.asks[ident]
        if k.done_at is not None:
            raise ValueError(f"{ident} was already marked done at {k.done_at.isoformat()}")
        k.done_at, k.done_note = now, note
        self._note("ask_done", k, now, note=note)
        return k

    def _note(self, event: str, k: Ask, now: datetime, **extra: Any) -> None:
        self.ledger.append(
            event,
            service="reflex",
            params={"ask": k.id, "kind": k.action, "credential": k.credential},
            response=extra or None,
            status="done" if k.done_at else "open",
            mode="react",
            now=now,
        )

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
        if self.asks:
            asks = self.folder / ASKS_FILE
            tmp = asks.with_suffix(".json.tmp")
            rows = [k.model_dump(mode="json") for k in sorted(self.asks.values(), key=_ask_order)]
            tmp.write_text(canonical(rows) + "\n", encoding="utf-8", newline="\n")
            tmp.replace(asks)
        return path


def _ask_order(k: Ask) -> tuple[datetime, str]:
    return (k.asked_at, k.id)


def _order(a: PendingAction) -> tuple[datetime, str]:
    return (a.queued_at, a.id)


def _load_list(path: Path) -> list[Any]:
    import json

    data = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(data, list):
        raise ValueError(f"{path} isn't a Reflex actions file")
    return data
