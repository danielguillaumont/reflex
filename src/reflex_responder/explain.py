"""Run one explanation: identify, reach, trace, children, then findings."""

from __future__ import annotations

import json
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

from reflex_responder import __version__
from reflex_responder.findings import evaluate
from reflex_responder.intake import CredentialKind, CredentialRef, build_ref
from reflex_responder.ledger import Ledger
from reflex_responder.models import Case, CredentialSummary
from reflex_responder.providers.base import Ctx, Provider
from reflex_responder.sources.base import ResponseStore
from reflex_responder.timeline import process

META_FILE = "meta.json"


def run_explain(
    ref: CredentialRef, provider: Provider, ctx: Ctx, *, mode: str, synthetic: bool = False
) -> Case:
    ident = provider.identify(ref, ctx)
    grants, events, children, moves = [], [], [], []
    if ident is not None:
        grants = provider.reach(ident, ctx)
        events = process(provider.trace(ref, ident, ctx), ctx)
        children = provider.children(ident, events, ctx)
        moves = provider.next_moves(ident, children, ctx)
    case = Case(
        case_id=ctx.case_id,
        created_at=ctx.now,
        reflex_version=__version__,
        mode="replay" if mode == "replay" else "live",
        synthetic=synthetic,
        credential=CredentialSummary.from_ref(ref),
        window_start=ctx.window_start,
        window_end=ctx.window_end,
        leaked_at=ctx.leaked_at,
        identity=ident,
        grants=grants,
        events=sorted(events, key=lambda e: e.time),
        children=children,
        coverage=ctx.coverage,
        next_moves=moves,
        notes=ctx.notes,
    )
    case.findings = evaluate(case)
    return case


def parse_since(value: str) -> timedelta:
    """'90d', '12h' or '30m'."""
    units = {"d": "days", "h": "hours", "m": "minutes"}
    if len(value) < 2 or value[-1] not in units or not value[:-1].isdigit():
        raise ValueError("Use a number and a unit, such as 90d, 12h or 30m.")
    return timedelta(**{units[value[-1]]: int(value[:-1])})


def make_ctx(
    case_id: str, *, now: datetime | None, since: timedelta, leaked_at: datetime | None
) -> Ctx:
    now = now or datetime.now(UTC)
    return Ctx(
        case_id=case_id,
        now=now,
        window_start=now - since,
        window_end=now,
        leaked_at=leaked_at,
    )


@dataclass
class Fixture:
    """A recorded run: meta.json (what was asked) plus responses.json (what came back)."""

    folder: Path
    meta: dict[str, Any]
    store: ResponseStore

    @classmethod
    def load(cls, folder: Path) -> Fixture:
        meta = json.loads((folder / META_FILE).read_text(encoding="utf-8"))
        return cls(folder, meta, ResponseStore.load(folder))

    def ref(self) -> CredentialRef:
        cred = self.meta["credential"]
        kind = CredentialKind(cred["kind"])
        if cred.get("key_id"):
            return build_ref(kind, cred["key_id"])
        # Fixtures for secret-based kinds carry only derived values, never a secret.
        return CredentialRef(
            kind=kind,
            fingerprint=cred["fingerprint"],
            display=cred["display"],
            hint=cred.get("hint"),
            hashed_token=cred.get("hashed_token"),
            app_id=cred.get("app_id"),
        )

    def ctx(self) -> Ctx:
        m = self.meta
        leaked = datetime.fromisoformat(m["leaked_at"]) if m.get("leaked_at") else None
        return make_ctx(
            m["case_id"],
            now=datetime.fromisoformat(m["now"]),
            since=parse_since(m.get("since", "90d")),
            leaked_at=leaked,
        )

    @property
    def synthetic(self) -> bool:
        return bool(self.meta.get("synthetic", True))


def open_ledger(out: Path, case_id: str) -> Ledger:
    return Ledger(out / case_id / "ledger.jsonl")
