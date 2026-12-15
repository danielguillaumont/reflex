from __future__ import annotations

import os
from collections import Counter
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path

from jinja2 import Environment, PackageLoader, StrictUndefined, select_autoescape

from reflex_responder.findings import service_of
from reflex_responder.ledger import Ledger
from reflex_responder.ledger import canonical as _canonical
from reflex_responder.models import Case, Event, Grade, Phase, Result
from reflex_responder.text import md_text

_ENV = Environment(
    loader=PackageLoader("reflex_responder", "report/templates"),
    autoescape=select_autoescape(["html", "html.j2"], default_for_string=True),
    undefined=StrictUndefined,
    trim_blocks=True,
    lstrip_blocks=True,
    keep_trailing_newline=True,
)


def _ts(value: datetime | None) -> str:
    return "" if value is None else value.strftime("%Y-%m-%d %H:%M:%S UTC")


def _short(value: datetime | None) -> str:
    return "" if value is None else value.strftime("%H:%M UTC")


_ENV.filters["ts"] = _ts


def _md_cell(value: object) -> str:
    """A Markdown table cell. Values come from logs, so they are made inert (v3.0)."""
    return md_text(value, limit=300)


_ENV.filters["md"] = _md_cell


def verdict(case: Case) -> list[str]:
    """Three short lines a responder reads first."""
    c = case.credential
    ident = case.identity
    if ident:
        first = (
            f"{c.display} belongs to {ident.principal_type} {ident.principal_name} "
            f"in {ident.account}. {ident.status.upper()}."
        )
    else:
        first = f"{c.display} ({c.label}): identity unknown."

    tier0 = sorted({g.permission for g in case.grants if g.tier0})
    if tier0:
        shown = ", ".join(tier0[:3]) + (f" and {len(tier0) - 3} more" if len(tier0) > 3 else "")
        second = f"Reach: {len(tier0)} Tier-0 permission(s) ({shown})."
    elif case.grants:
        second = f"Reach: {len(case.grants)} permission(s), none Tier-0."
    else:
        second = "Reach: unknown."

    suspect = case.suspect_events
    kids = len(case.children)
    if case.leaked_at:
        after = [e for e in suspect if e.phase is Phase.AFTER_LEAK]
        nets = {e.ip for e in after if e.novel_network and e.ip}
        third = (
            f"After the leak ({_short(case.leaked_at)}): {len(after)} call(s) "
            f"from {len(nets)} new network(s), {kids} created."
        )
    else:
        third = f"No leak time given: {len(suspect)} call(s) in the window, {kids} created."
    return [first, second, third]


@dataclass(frozen=True)
class Burst:
    id: int
    start: datetime
    seconds: float
    calls: int
    denied: int
    services: int


def _bursts(events: list[Event]) -> list[Burst]:
    groups: dict[int, list[Event]] = {}
    for e in events:
        if e.burst_id is not None:
            groups.setdefault(e.burst_id, []).append(e)
    out = []
    for bid, evs in sorted(groups.items()):
        out.append(
            Burst(
                id=bid,
                start=evs[0].time,
                seconds=max((evs[-1].time - evs[0].time).total_seconds(), 0.0),
                calls=len(evs),
                denied=sum(e.result is Result.DENIED for e in evs),
                services=len({service_of(e.action) for e in evs}),
            )
        )
    return out


def _context(case: Case) -> dict[str, object]:
    suspect = case.suspect_events
    grade_order = {Grade.CONFIRMED: 0, Grade.POSSIBLE: 1, Grade.UNKNOWN: 2}
    grants = sorted(case.grants, key=lambda g: (not g.tier0, grade_order[g.grade], g.permission))
    phases = Counter(e.phase for e in suspect)
    return {
        "case": case,
        "verdict": verdict(case),
        "grants": grants,
        "suspect": suspect,
        "responder": case.responder_events,
        "bursts": _bursts(suspect),
        "before": phases[Phase.BEFORE_LEAK],
        "after": phases[Phase.AFTER_LEAK],
        "Phase": Phase,
        "Result": Result,
    }


def render_html(case: Case, *, ledger_head: str | None = None) -> str:
    return _ENV.get_template("case.html.j2").render(**_context(case), ledger_head=ledger_head)


def render_markdown(case: Case, *, ledger_head: str | None = None) -> str:
    return _ENV.get_template("case.md.j2").render(**_context(case), ledger_head=ledger_head)


def write_case(case: Case, out_dir: Path, *, ledger: Ledger | None = None) -> Path:
    """Write the case folder. Returns its path."""
    folder = out_dir / case.case_id
    folder.mkdir(parents=True, exist_ok=True)
    if os.name == "posix":
        folder.chmod(0o700)  # case data is incident data
    head = ledger.head if ledger else None
    (folder / "case.json").write_text(case.model_dump_json(indent=2) + "\n", encoding="utf-8")
    with (folder / "timeline.jsonl").open("w", encoding="utf-8", newline="\n") as fh:
        for e in sorted(case.events, key=lambda e: e.time):
            fh.write(_canonical(e.model_dump(mode="json")) + "\n")
    (folder / "report.html").write_text(render_html(case, ledger_head=head), encoding="utf-8")
    (folder / "report.md").write_text(render_markdown(case, ledger_head=head), encoding="utf-8")
    return folder
