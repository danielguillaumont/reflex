"""Revocation debt: everything left open after an incident, oldest first (BUILD_PLAN 20.1,
goal 4).

``reflex debt`` reads files only: v0.4's state folder, v0.1 case folders and Heal's folders.
It makes no cloud call. Inventory is re-read by ``reflex heal status``, which writes what it
finds into ``heal.json``, so run that first for fresh evidence.

An item is closed only by evidence: a prove-dead result graded DEAD, a done playbook step, an
undone v0.4 action, or a child Explain saw gone. Anything else stays open, including what
Reflex can't see ("unknown" is never "closed")."""

from __future__ import annotations

import html
from datetime import datetime, timedelta
from enum import StrEnum
from pathlib import Path

from pydantic import BaseModel, ConfigDict, Field

from reflex_responder.heal.migrate import Migration
from reflex_responder.heal.playbook import HEAL_FILE, HealPlan, StepStatus
from reflex_responder.heal.prove import Inventory, ProveDead, Verdict
from reflex_responder.heal.verify import RESULT_FILE
from reflex_responder.models import Case
from reflex_responder.react.state import State

DEBT_MD = "debt.md"
DEBT_HTML = "debt.html"


class DebtKind(StrEnum):
    ALIVE = "alive"
    NOT_PROVEN = "contained-not-proven-dead"
    LEFT_INACTIVE = "left-inactive"
    POLICY_LEFT = "containment-policy-left"
    PLAYBOOK_OPEN = "playbook-open"
    CHILD = "child-not-cleaned-up"
    TOO_OLD = "past-max-age"
    SHORT_LIVED = "short-lived-path-available"
    ASK_OPEN = "human-step-not-done"  # v3.0: a Tier 2 ask nobody marked done


class DebtItem(BaseModel):
    model_config = ConfigDict(extra="forbid")

    kind: DebtKind
    opened_at: datetime
    credential: str
    title: str
    detail: str = ""
    source: str = Field(description="The file it came from")


class Debt(BaseModel):
    model_config = ConfigDict(extra="forbid")

    generated_at: datetime
    max_age_days: int
    items: list[DebtItem] = Field(default_factory=list)
    sources: list[str] = Field(default_factory=list, description="What was read")
    gaps: list[str] = Field(default_factory=list, description="What wasn't given")

    @property
    def alive(self) -> bool:
        return any(i.kind is DebtKind.ALIVE for i in self.items)


# -- Gathering --------------------------------------------------------------------------------


def _heal_folders(heal: Path) -> list[Path]:
    found = {p.parent for p in heal.glob(f"*/{HEAL_FILE}")}
    found |= {p.parent for p in heal.glob(f"*/{RESULT_FILE}")}
    return sorted(found)


def _proven_time(p: ProveDead, fallback: datetime) -> datetime:
    return min((e.time for e in p.evidence), default=fallback)


def gather(
    *,
    now: datetime,
    state: Path | None = None,
    cases: Path | None = None,
    heal: Path | None = None,
    max_age: timedelta = timedelta(days=90),
) -> Debt:
    debt = Debt(generated_at=now, max_age_days=max_age.days)
    items = debt.items

    # Heal: playbooks and prove-dead results, indexed by credential ID.
    plans: dict[str, tuple[HealPlan, Path]] = {}
    proofs: dict[str, tuple[ProveDead, Path]] = {}
    if heal is not None and heal.is_dir():
        debt.sources.append(str(heal))
        for folder in _heal_folders(heal):
            plan_path, proof_path = folder / HEAL_FILE, folder / RESULT_FILE
            plan = HealPlan.model_validate_json(plan_path.read_text("utf-8")) if (
                plan_path.exists()) else None  # fmt: skip
            proof = ProveDead.model_validate_json(proof_path.read_text("utf-8")) if (
                proof_path.exists()) else None  # fmt: skip
            key = (plan.credential_id if plan else None) or (proof.credential_id if proof else None)
            key = key or folder.name
            if plan is not None:
                plans[key] = (plan, plan_path)
            if proof is not None:
                proofs[key] = (proof, proof_path)
    else:
        debt.gaps.append("no heal folder: prove-dead results and playbooks weren't read")

    for key, (proof, path) in proofs.items():
        if proof.verdict is Verdict.ALIVE:
            items.append(
                DebtItem(
                    kind=DebtKind.ALIVE,
                    opened_at=_proven_time(proof, now),
                    credential=proof.credential,
                    title="The old credential still works",
                    detail="; ".join(proof.reasons),
                    source=str(path),
                )
            )
        elif proof.verdict is Verdict.DEAD and proof.inventory is Inventory.INACTIVE:
            mine = plans.get(key)
            deleted = mine is not None and mine[0].step("delete").status is StepStatus.DONE
            if not deleted:
                items.append(
                    DebtItem(
                        kind=DebtKind.LEFT_INACTIVE,
                        opened_at=_proven_time(proof, now),
                        credential=proof.credential,
                        title="Dead but not deleted: still listed as inactive",
                        detail="Delete it, so it can't be switched back on.",
                        source=str(path),
                    )
                )

    for plan, path in plans.values():
        left = plan.open_steps
        if not left:
            continue
        items.append(
            DebtItem(
                kind=DebtKind.PLAYBOOK_OPEN,
                opened_at=plan.started_at,
                credential=plan.credential,
                title=f"Rotation playbook: {len(left)} of {len(plan.steps)} steps open",
                detail="Next: " + left[0].title,
                source=str(path),
            )
        )
        better = [m for m in plan.migrations if m.migration is not Migration.ROTATE]
        if better:
            names = {c.id: c.key for c in plan.consumers}
            what = ", ".join(f"{names.get(m.consumer, m.consumer)} ({m.migration.value})"
                             for m in better)  # fmt: skip
            items.append(
                DebtItem(
                    kind=DebtKind.SHORT_LIVED,
                    opened_at=plan.started_at,
                    credential=plan.credential,
                    title="A long-lived secret with a short-lived path available",
                    detail=what,
                    source=str(path),
                )
            )

    # v0.4: containment applied and not undone.
    if state is not None and state.is_dir():
        debt.sources.append(str(state))
        st = State(state)
        # v3.0: steps Reflex asked a human to take (Tier 2) and nobody marked done.
        for k in st.asks.values():
            if k.done_at is None:
                items.append(
                    DebtItem(
                        kind=DebtKind.ASK_OPEN,
                        opened_at=k.asked_at,
                        credential=k.credential,
                        title=f"{k.action} not done"
                        + (f" (made by {k.parent})" if k.parent else ""),
                        detail=(k.command or "")
                        + f" Then: reflex done {k.id} --reason '<what was done>'",
                        source=str(state / "asks.json"),
                    )
                )
        for a in st.actions.values():
            if a.status != "applied" or a.applied_at is None:
                continue
            src = str(state / "actions.json")
            if a.action == "aws.revoke_role_sessions":
                items.append(
                    DebtItem(
                        kind=DebtKind.POLICY_LEFT,
                        opened_at=a.applied_at,
                        credential=a.credential,
                        title=f"AWSRevokeOlderSessions left on role {a.target.role}",
                        detail=f"Once the stolen sessions have expired, remove it: reflex undo "
                        f"{a.id} --execute",
                        source=src,
                    )
                )
                continue
            if a.action == "aws.deny_all_inline":
                items.append(
                    DebtItem(
                        kind=DebtKind.POLICY_LEFT,
                        opened_at=a.applied_at,
                        credential=a.credential,
                        title=f"ReflexDenyAll left on user {a.target.user}",
                        detail=f"After rotation, remove it: reflex undo {a.id} --execute",
                        source=src,
                    )
                )
            settled = proofs.get(a.credential)
            if settled is not None and settled[0].verdict is Verdict.DEAD:
                continue
            if a.credential in plans:
                continue  # its playbook is listed
            items.append(
                DebtItem(
                    kind=DebtKind.NOT_PROVEN,
                    opened_at=a.applied_at,
                    credential=a.credential,
                    title=f"Contained by {a.action} ({a.id}), not proven dead",
                    detail="Rotate it with reflex heal plan, then reflex heal verify --probe.",
                    source=src,
                )
            )
    else:
        debt.gaps.append("no v0.4 state folder: containment actions weren't read")

    # v0.1 cases: children and credential age.
    if cases is not None and cases.is_dir():
        debt.sources.append(str(cases))
        for path in sorted(cases.glob("*/case.json")):
            case = Case.model_validate_json(path.read_text("utf-8"))
            cred = case.credential.display
            for ch in case.children:
                if ch.still_exists is False:
                    continue
                state_text = "still exists" if ch.still_exists else "not confirmed gone"
                items.append(
                    DebtItem(
                        kind=DebtKind.CHILD,
                        opened_at=ch.created_at or case.created_at,
                        credential=cred,
                        title=f"{ch.kind} {ch.id} {state_text}",
                        detail=(ch.detail or "") + f" (case {case.case_id})",
                        source=str(path),
                    )
                )
            ident = case.identity
            if ident is None or ident.credential_created_at is None:
                continue
            if ident.status in ("deleted", "expired"):
                continue
            key = case.credential.key_id or ident.credential_id
            settled = proofs.get(key) if key else None
            if settled is not None and settled[0].verdict is Verdict.DEAD:
                continue
            due = ident.credential_created_at + max_age
            if due <= now:
                items.append(
                    DebtItem(
                        kind=DebtKind.TOO_OLD,
                        opened_at=due,
                        credential=cred,
                        title=f"Older than {max_age.days} days",
                        detail=f"created {ident.credential_created_at.date().isoformat()} "
                        f"(case {case.case_id})",
                        source=str(path),
                    )
                )
    else:
        debt.gaps.append("no cases folder: Explain children and credential ages weren't read")

    items.sort(key=lambda i: (i.opened_at, i.kind.value, i.credential, i.title))
    return debt


# -- Rendering --------------------------------------------------------------------------------

TITLES = {
    DebtKind.ALIVE: "ALIVE",
    DebtKind.NOT_PROVEN: "Not proven dead",
    DebtKind.LEFT_INACTIVE: "Left inactive",
    DebtKind.POLICY_LEFT: "Policy left",
    DebtKind.PLAYBOOK_OPEN: "Playbook open",
    DebtKind.CHILD: "Child",
    DebtKind.TOO_OLD: "Too old",
    DebtKind.SHORT_LIVED: "Short-lived path",
    DebtKind.ASK_OPEN: "Human step",
}


def _age(item: DebtItem, now: datetime) -> str:
    days = (now - item.opened_at).days
    return f"{days} d" if days >= 1 else "today"


def render_md(debt: Debt) -> str:
    now = debt.generated_at
    out = [
        "# Revocation debt",
        "",
        f"Generated {now.isoformat()}. {len(debt.items)} open item(s), oldest first.",
        "",
    ]
    if debt.alive:
        out += ["**An old credential still works.** Treat it as an open incident.", ""]
    if debt.items:
        out += [
            "| Open since | Age | What | Credential | Item | Detail |",
            "|---|---|---|---|---|---|",
        ]
        for i in debt.items:
            cells = [i.opened_at.date().isoformat(), _age(i, now), TITLES[i.kind], i.credential,
                     i.title, i.detail]  # fmt: skip
            out.append("| " + " | ".join(c.replace("|", "\\|") for c in cells) + " |")
    else:
        out.append("Nothing open in what was read.")
    out += ["", "## Read", ""]
    out += [f"- {s}" for s in debt.sources] or ["- nothing"]
    if debt.gaps:
        out += ["", "## Not read", ""]
        out += [f"- {g}" for g in debt.gaps]
        out += ["", "What wasn't read may hold more debt: a gap is never a clean bill."]
    return "\n".join(out) + "\n"


def render_html(debt: Debt) -> str:
    now = debt.generated_at
    esc = html.escape
    rows = "".join(
        f'<tr class="{esc(i.kind.value)}"><td>{esc(i.opened_at.date().isoformat())}</td>'
        f"<td>{esc(_age(i, now))}</td><td>{esc(TITLES[i.kind])}</td>"
        f"<td><code>{esc(i.credential)}</code></td><td>{esc(i.title)}</td>"
        f"<td>{esc(i.detail)}</td></tr>"
        for i in debt.items
    )
    table = (
        "<table><thead><tr><th>Open since</th><th>Age</th><th>What</th><th>Credential</th>"
        f"<th>Item</th><th>Detail</th></tr></thead><tbody>{rows}</tbody></table>"
        if debt.items
        else "<p>Nothing open in what was read.</p>"
    )
    alive = (
        '<p class="alert">An old credential still works. Treat it as an open incident.</p>'
        if debt.alive
        else ""
    )
    gaps = "".join(f"<li>{esc(g)}</li>" for g in debt.gaps)
    gaps_html = (
        f"<h2>Not read</h2><ul>{gaps}</ul><p>What wasn't read may hold more debt.</p>"
        if gaps
        else ""
    )
    read = "".join(f"<li>{esc(s)}</li>" for s in debt.sources) or "<li>nothing</li>"
    return f"""<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8"><title>Revocation debt</title>
<meta name="viewport" content="width=device-width, initial-scale=1">
<style>
body{{font:15px/1.5 system-ui,sans-serif;margin:2rem auto;max-width:72rem;padding:0 1rem;
color:#1b1f24}}
table{{border-collapse:collapse;width:100%}}
th,td{{border-bottom:1px solid #d0d7de;padding:.4rem .6rem;text-align:left;vertical-align:top}}
th{{background:#f6f8fa}}
code{{font-size:13px}}
.alert{{background:#ffebe9;border:1px solid #cf222e;padding:.6rem;font-weight:600}}
tr.alive td{{background:#ffebe9}}
</style></head><body>
<h1>Revocation debt</h1>
<p>Generated {esc(now.isoformat())}. {len(debt.items)} open item(s), oldest first.</p>
{alive}{table}
<h2>Read</h2><ul>{read}</ul>
{gaps_html}
</body></html>
"""


def write(debt: Debt, out: Path) -> tuple[Path, Path]:
    out.mkdir(parents=True, exist_ok=True)
    md, page = out / DEBT_MD, out / DEBT_HTML
    md.write_text(render_md(debt), encoding="utf-8", newline="\n")
    page.write_text(render_html(debt), encoding="utf-8", newline="\n")
    return md, page
