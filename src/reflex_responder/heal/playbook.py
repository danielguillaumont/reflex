"""The rotation playbook: ordered steps, printed commands, read-only checks (BUILD_PLAN 20.1,
goals 2 and 5).

Reflex runs none of the commands. A human creates, deploys and deletes; Reflex checks each step
from evidence it can read: the provider's inventory, the logs, v0.4's state folder and the
prove-dead result. A step is marked done only from evidence, and once done it stays done, with
the evidence that closed it."""

from __future__ import annotations

from collections.abc import Iterable
from datetime import datetime
from enum import StrEnum
from pathlib import Path
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field

from reflex_responder.heal.consumers import Consumer, group_key, is_reflex
from reflex_responder.heal.inventory import InventoryResult
from reflex_responder.heal.migrate import Migration, Recommendation, recommend
from reflex_responder.heal.prove import DEAD_INVENTORY, Inventory, ProveDead, Retest, Verdict
from reflex_responder.intake import CredentialKind, CredentialRef
from reflex_responder.ledger import Ledger, canonical
from reflex_responder.models import Event, Result
from reflex_responder.text import md_text

HEAL_FILE = "heal.json"
PLAYBOOK_FILE = "playbook.md"


class StepStatus(StrEnum):
    OPEN = "open"
    DONE = "done"


class Step(BaseModel):
    model_config = ConfigDict(extra="forbid")

    id: str
    title: str
    command: str | None = Field(None, description="What a human runs. Reflex never runs it.")
    check: str = Field(description="The read-only evidence that marks it done")
    status: StepStatus = StepStatus.OPEN
    evidence: str = ""
    checked_at: datetime | None = None


class HealPlan(BaseModel):
    model_config = ConfigDict(extra="forbid")

    schema_version: Literal[1] = 1
    credential: str = Field(description="Display form: first 4 and last 4 characters")
    fingerprint: str
    kind: str
    credential_id: str = Field(description="What the logs call it: key ID, keyId or hashed token")
    principal: str | None = None
    app_id: str | None = None
    started_at: datetime = Field(description="When rotation started: evidence counts from here")
    baseline_until: datetime | None = None
    consumers: list[Consumer] = Field(default_factory=list)
    steps: list[Step] = Field(default_factory=list)
    migrations: list[Recommendation] = Field(
        default_factory=list, description="Per consumer: the path off a long-lived secret (L3)"
    )

    @property
    def open_steps(self) -> list[Step]:
        return [s for s in self.steps if s.status is StepStatus.OPEN]

    def step(self, ident: str) -> Step:
        return next(s for s in self.steps if s.id == ident)


# -- Building ---------------------------------------------------------------------------------


def _aws_user(principal: str | None) -> str:
    if principal and ":user/" in principal:
        return principal.rsplit("/", 1)[-1]
    return "<user>"


def build(
    ref: CredentialRef,
    credential_id: str,
    *,
    principal: str | None,
    consumers: list[Consumer],
    started_at: datetime,
    baseline_until: datetime | None = None,
    app_id: str | None = None,
) -> HealPlan:
    kind = ref.kind
    steps: list[Step] = []
    verify = "reflex heal verify --stdin --probe"
    if kind is CredentialKind.AWS_ACCESS_KEY:
        user = _aws_user(principal)
        steps.append(
            Step(
                id="contain",
                title="Contain the old key",
                command=(
                    f"aws iam update-access-key --user-name {user} --access-key-id "
                    f"{credential_id} --status Inactive"
                ),
                check="A v0.4 action applied to this key, or the key listed as Inactive or gone",
            )
        )
        steps.append(
            Step(
                id="create",
                title="Create the replacement key",
                command=f"aws iam create-access-key --user-name {user}",
                check=(
                    "ListAccessKeys shows another Active key for the user, created after "
                    "rotation started. A user can hold two keys at most."
                ),
            )
        )
        delete = f"aws iam delete-access-key --user-name {user} --access-key-id {credential_id}"
        delete_check = "The old key is gone from ListAccessKeys"
    elif kind is CredentialKind.ENTRA_CLIENT_SECRET:
        app = app_id or "<app-id>"
        steps.append(
            Step(
                id="contain",
                title="Contain the old secret",
                command=None,
                check=(
                    "A v0.4 action applied to this app, or the secret listed as gone or "
                    "expired, or the app disabled. A disabled app also stops the new secret: "
                    "re-enable it (reflex undo) once the old secret is deleted."
                ),
            )
        )
        steps.append(
            Step(
                id="create",
                title="Create the replacement secret",
                # --append keeps the old secret: without it, az clears every credential.
                command=f'az ad app credential reset --id {app} --append --display-name "rotated"',
                check="The app lists another live secret, created after rotation started",
            )
        )
        delete = f"az ad app credential delete --id {app} --key-id {credential_id}"
        delete_check = "The old keyId is gone from the app's passwordCredentials"
        verify += f" --entra-tenant <tenant-id> --app-id {app} --key-id {credential_id}"
    else:
        # GitHub documents the fine-grained page's URL; for classic tokens only the menu path.
        page = (
            "Settings > Developer settings > Personal access tokens > Tokens (classic)"
            if kind is CredentialKind.GITHUB_CLASSIC_PAT
            else "https://github.com/settings/personal-access-tokens/new"
        )
        steps.append(
            Step(
                id="create",
                title="Create the replacement token",
                command=f"Create it at {page}, with the same scopes and an expiry date",
                check="The audit log shows the same account using another token",
            )
        )
        delete = (
            "Delete it in GitHub's token settings, or revoke it:\n"
            'curl -X POST https://api.github.com/credentials/revoke -H "Accept: '
            'application/vnd.github+json" -d \'{"credentials": ["<the old token>"]}\''
        )
        delete_check = "The retest is refused (reflex heal verify --probe)"

    for c in consumers:
        steps.append(
            Step(
                id=f"deploy:{c.id}",
                title=f"Deploy the replacement to {c.label}",
                command=None,
                check=(
                    f"The logs show {c.key} using another credential of the same owner, and "
                    "its latest use isn't the old one"
                ),
            )
        )
    steps.append(
        Step(
            id="watch",
            title="Watch until every consumer has switched",
            check=(
                "Every deploy step is done, and the logs show no successful use of the old "
                "credential after the last switch"
            ),
        )
    )
    steps.append(Step(id="delete", title="Delete the old credential", command=delete,
                      check=delete_check))  # fmt: skip
    steps.append(
        Step(
            id="prove",
            title="Prove the old credential dead",
            command=verify,
            check="reflex heal verify grades it DEAD",
        )
    )
    return HealPlan(
        credential=ref.display,
        fingerprint=ref.fingerprint,
        kind=kind.value,
        credential_id=credential_id,
        principal=principal,
        app_id=app_id,
        started_at=started_at,
        baseline_until=baseline_until,
        consumers=consumers,
        steps=steps,
        migrations=[
            recommend(kind.value, c, principal=principal, app_id=app_id) for c in consumers
        ],
    )


# -- Checking ---------------------------------------------------------------------------------


class Observations(BaseModel):
    """Everything a status run could read. None means that source wasn't read this time."""

    model_config = ConfigDict(arbitrary_types_allowed=True)

    now: datetime
    inventory: InventoryResult | None = None
    events: list[Event] | None = None
    react_applied: list[str] | None = Field(
        None, description="IDs of v0.4 actions applied to this credential"
    )
    proven: ProveDead | None = None


def _switch(plan: HealPlan, c: Consumer, events: list[Event]) -> tuple[str, datetime | None]:
    """("switched" | "old" | "unseen", when): the consumer's latest use since rotation began."""
    mine = sorted(
        (
            e
            for e in events
            if e.time >= plan.started_at
            and not is_reflex(e)
            and group_key(e) == (c.by, c.key)
            and (
                e.credential_id == plan.credential_id
                or (plan.principal is not None and e.principal == plan.principal)
            )
        ),
        key=lambda e: e.time,
    )
    if not mine:
        return "unseen", None
    last = mine[-1]
    if last.credential_id != plan.credential_id and last.result is Result.SUCCESS:
        first_new = next(e.time for e in mine if e.credential_id != plan.credential_id)
        return "switched", first_new
    return "old", last.time


def check(plan: HealPlan, seen: Observations, ledger: Ledger | None = None) -> HealPlan:
    """Re-check every open step. Done steps keep the evidence that closed them."""
    results: dict[str, str | None] = {}
    switched_at: list[datetime] = []
    deploys_open = False
    for c in plan.consumers:
        step = plan.step(f"deploy:{c.id}")
        if step.status is StepStatus.DONE:
            continue
        if seen.events is None:
            results[step.id] = None
            deploys_open = True
            continue
        state, when = _switch(plan, c, seen.events)
        if state == "switched" and when is not None:
            results[step.id] = f"switched at {when.isoformat()}"
            switched_at.append(when)
        else:
            results[step.id] = None
            deploys_open = True
            step.evidence = (
                f"still on the old credential at {when.isoformat()}"
                if state == "old" and when
                else "not seen in the logs since rotation started"
            )

    inv = seen.inventory
    for step in plan.open_steps:
        if step.id in results:
            continue
        evidence: str | None = None
        if step.id == "contain":
            if seen.react_applied:
                evidence = f"v0.4 action {', '.join(seen.react_applied)} applied"
            elif inv is not None and inv.state in DEAD_INVENTORY:
                evidence = f"listed as {inv.state.value} ({inv.source})"
        elif step.id == "create":
            evidence = _created(plan, seen)
        elif step.id == "watch":
            if not deploys_open and all(
                s.status is StepStatus.DONE or results.get(s.id)
                for s in plan.steps
                if s.id.startswith("deploy:")
            ):
                evidence = _quiet(plan, seen, switched_at)
        elif step.id == "delete":
            if plan.kind.startswith("github_"):
                if seen.proven is not None and seen.proven.retest is Retest.REFUSED:
                    evidence = "the retest was refused"
            elif inv is not None and inv.state is Inventory.GONE:
                evidence = f"gone from {inv.source}"
        elif step.id == "prove" and seen.proven is not None and seen.proven.verdict is Verdict.DEAD:
            evidence = "heal verify: DEAD"
        results[step.id] = evidence

    for step in plan.steps:
        if step.id not in results:
            continue
        evidence = results[step.id]
        step.checked_at = seen.now
        if evidence:
            step.status = StepStatus.DONE
            step.evidence = evidence
        if ledger is not None:
            ledger.append(
                f"heal:check:{step.id}",
                service="heal",
                params={"credential": plan.fingerprint, "step": step.id},
                response={"status": step.status.value, "evidence": step.evidence},
                status=step.status.value,
                mode="check",
                now=seen.now,
            )
    return plan


def _created(plan: HealPlan, seen: Observations) -> str | None:
    if plan.kind.startswith("github_"):
        if seen.events is None or plan.principal is None:
            return None
        newer = sorted(
            e.time
            for e in seen.events
            if e.time >= plan.started_at
            and e.principal == plan.principal
            and e.credential_id
            and e.credential_id != plan.credential_id
            and e.result is Result.SUCCESS
        )
        return f"another token in use from {newer[0].isoformat()}" if newer else None
    if seen.inventory is None:
        return None
    fresh = [i for i, made in seen.inventory.others if made is not None and made >= plan.started_at]
    return f"new credential {fresh[0]} listed" if fresh else None


def _quiet(plan: HealPlan, seen: Observations, switched: Iterable[datetime]) -> str | None:
    if seen.events is None:
        return None
    since = max([plan.started_at, *switched])
    late = [
        e
        for e in seen.events
        if e.credential_id == plan.credential_id
        and e.time >= since
        and e.result is Result.SUCCESS
        and not is_reflex(e)
    ]
    if late:
        return None
    return f"no successful use of the old credential since {since.isoformat()}"


# -- Files ------------------------------------------------------------------------------------


def save(plan: HealPlan, folder: Path) -> Path:
    folder.mkdir(parents=True, exist_ok=True)
    (folder / HEAL_FILE).write_text(
        canonical(plan.model_dump(mode="json")) + "\n", encoding="utf-8"
    )
    path = folder / PLAYBOOK_FILE
    path.write_text(render(plan), encoding="utf-8", newline="\n")
    return path


def load(folder: Path) -> HealPlan:
    return HealPlan.model_validate_json((folder / HEAL_FILE).read_text(encoding="utf-8"))


def render(plan: HealPlan) -> str:
    done = len(plan.steps) - len(plan.open_steps)
    out = [
        f"# Rotation playbook: {plan.credential}",
        "",
        f"- Kind: {plan.kind}",
        f"- Owner: {plan.principal or 'unknown'}",
        f"- Rotation started: {plan.started_at.isoformat()}",
        f"- Steps done: {done} of {len(plan.steps)}",
        "",
        "Reflex runs none of these commands. Run each one yourself, then `reflex heal status`",
        "checks it from read-only evidence.",
        "",
        "## Consumers",
        "",
    ]
    if plan.consumers:
        out += ["| Consumer | Networks | Seen | Events | Grade |", "|---|---|---|---|---|"]
        for c in plan.consumers:
            nets = ", ".join(c.networks) or "none"
            seen = f"{c.first_seen.date().isoformat()} to {c.last_seen.date().isoformat()}"
            out.append(
                f"| {md_text(c.key)} | {md_text(nets)} | {seen} | {c.events} | "
                f"{c.grade.value}: {md_text(c.why)} |"
            )
    else:
        out.append("None found in the logs given. A consumer that never ran in them is missing.")
    out += ["", "## Steps", ""]
    for n, s in enumerate(plan.steps, 1):
        mark = "x" if s.status is StepStatus.DONE else " "
        out.append(f"{n}. [{mark}] **{md_text(s.title)}**")
        if s.command:
            out += ["", "   ```", *(f"   {line}" for line in s.command.splitlines()), "   ```"]
        out.append(f"   - Check: {s.check}")
        if s.evidence:
            out.append(f"   - Evidence: {md_text(s.evidence)}")
        out.append("")
    out += render_migrations(plan)
    return "\n".join(out)


def render_migrations(plan: HealPlan) -> list[str]:
    if not plan.migrations:
        return []
    names = {c.id: c.key for c in plan.consumers}
    out = [
        "## Off long-lived secrets",
        "",
        "For each consumer, the replacement that removes the long-lived secret. Do it instead of",
        "the deploy step where it fits. Reflex creates none of it.",
        "",
    ]
    for m in plan.migrations:
        out += [
            f"### {names.get(m.consumer, m.consumer)}: {m.migration.value}",
            "",
            m.why + ".",
            "",
        ]
        for name, text in m.documents.items():
            out += [f"`{name}`:", "", "```json", text.rstrip("\n"), "```", ""]
        if m.commands:
            out += ["```", *m.commands, "```", ""]
        out += [f"- {note}" for note in m.notes]
        out.append("")
    if any(m.migration is Migration.ROTATE for m in plan.migrations):
        out += [
            "Rotating on a schedule is a recommendation for that consumer, never a default.",
            "",
        ]
    return out
