"""Rotate in waves, prove the end (BUILD_PLAN 25.2 goal 3, milestone E3).

A stolen credential that can read another one re-steals it the moment it is rotated: a GitHub
token with write access to a repository reads that repository's Actions secrets (by changing a
workflow), and an AWS key that can read Secrets Manager reads what is stored there. So readers
are rotated first. Credentials that read each other are rotated together, in one wave.

Files only: this module reads ``exposure.json``, the inventory and a reach file, and writes the
plan. ``status`` reads Heal's proofs and React's asks. Nothing here calls a provider."""

from __future__ import annotations

import fnmatch
import hashlib
import json
from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path
from typing import Any

import yaml
from pydantic import BaseModel, ConfigDict, Field, ValidationError

from reflex_responder.ai_keys import VENDORS
from reflex_responder.intake import CredentialKind
from reflex_responder.outbreak.scope import Inventory, Secret
from reflex_responder.sanitize import UnsafeFixture, check_no_secrets
from reflex_responder.text import defanged, md_text

SCHEMA = 1
PLAN_JSON = "plan.json"
PLAN_MD = "plan.md"
MARKS = "marks.jsonl"
EXPOSURE_JSON = "exposure.json"
EXPIRED_KINDS = frozenset({"github_actions_token"})  # gone when the job ended
GITHUB_KINDS = frozenset(
    {
        "github_classic_pat",
        "github_fine_grained_pat",
        "github_oauth_token",
        "github_user_to_server_token",
        "github_server_to_server_token",
        "github_refresh_token",
    }
)


class Reach(BaseModel):
    """What one credential can read, from ``reflex explain`` or the operator's own records."""

    model_config = ConfigDict(extra="forbid")

    credential: str
    write: list[str] = Field(
        default_factory=list, description="Repositories it can write (owner/repo; * matches)"
    )
    reads: list[str] = Field(
        default_factory=list,
        description="Stores it can read, as in an inventory's stored_in (prefix:ARN; * matches)",
    )


class ReachFile(BaseModel):
    model_config = ConfigDict(extra="forbid")

    reach: list[Reach] = Field(default_factory=list)


def read_reach(path: Path) -> ReachFile:
    text = path.read_text("utf-8")
    try:
        check_no_secrets(text, path.name)
    except UnsafeFixture:
        raise ValueError(
            f"{path.name} holds a secret value: give key IDs or fingerprints."
        ) from None
    try:
        return ReachFile.model_validate(yaml.safe_load(text) or {})
    except (yaml.YAMLError, ValidationError):
        raise ValueError(f"{path.name}: not a reach file (see docs/outbreak.md).") from None


@dataclass
class Node:
    credential: str
    kind: str
    label: str
    grade: str
    reads: set[str] = field(default_factory=set)  # credentials this one can read
    why: dict[str, str] = field(default_factory=dict)  # read credential -> how


def readers(
    exposures: list[dict[str, Any]], inventory: Inventory | None, reach: ReachFile | None
) -> dict[str, Node]:
    """The reader graph over exposed credentials that are still alive, and every inventory
    credential they can read (v5.0 E5): a value a stolen credential can read is at risk even if
    no poisoned job exposed it, so it is in the plan too, as Possible."""
    nodes = {
        e["credential"]: Node(e["credential"], e["kind"], e["label"], e["grade"])
        for e in exposures
        if e["kind"] not in EXPIRED_KINDS
    }
    if reach is None:
        return nodes
    exposed = set(nodes)
    stored = {e["credential"]: list(e.get("stored_in") or []) for e in exposures}
    for s in inventory.secrets if inventory else []:
        if s.credential and s.credential not in nodes:
            nodes[s.credential] = Node(
                s.credential, s.kind or "unknown", defanged(s.label or s.name), "possible"
            )
        if s.credential:
            stored.setdefault(s.credential, [])
            stored[s.credential] += [x for x in s.stored_in if x not in stored[s.credential]]
    # Where each credential sits: Actions secrets some repositories can read, and stores
    # holding a copy.
    held = {
        c: [s for s in inventory.secrets if s.credential == c] if inventory else [] for c in nodes
    }
    for r in reach.reach:
        node = nodes.get(r.credential)
        if node is None:
            continue
        for other in sorted(nodes):
            if other == node.credential:
                continue
            for s in held[other]:
                hit = next((w for w in r.write if _secret_in(s, w)), None)
                if hit:
                    node.reads.add(other)
                    node.why[other] = f"writes {hit}, which can read {s.name} ({_where(s)})"
                    break
            if other in node.reads:
                continue
            for place in stored.get(other, []):
                if any(fnmatch.fnmatchcase(place, pattern) for pattern in r.reads):
                    node.reads.add(other)
                    node.why[other] = f"reads {place}"
                    break
    # Keep what is exposed, and what something exposed can reach.
    keep, todo = set(exposed), sorted(exposed)
    while todo:
        for m in sorted(nodes[todo.pop()].reads):
            if m not in keep:
                keep.add(m)
                todo.append(m)
    for n in sorted(keep - exposed):
        by = sorted(x for x in keep if n in nodes[x].reads)
        nodes[n].label = f"{nodes[n].label} (at risk: {', '.join(by[:3])} can read it)"
    return {n: v for n, v in nodes.items() if n in keep}


def _secret_in(secret: Secret, pattern: str) -> bool:
    """Whether a repository matching ``pattern`` can read ``secret`` in some job."""
    if secret.scope in ("repo", "environment"):
        return fnmatch.fnmatchcase((secret.repo or "").lower(), pattern.lower())
    if secret.visibility == "selected":
        return any(fnmatch.fnmatchcase(r.lower(), pattern.lower()) for r in secret.repos)
    return True  # all or private repositories: a writable repository can read it


def _where(secret: Secret) -> str:
    if secret.scope == "environment":
        return f"{secret.repo}, environment {secret.environment}"
    if secret.scope == "repo":
        return str(secret.repo)
    return f"organization, {secret.visibility or 'all'} repositories"


def waves(nodes: dict[str, Node]) -> list[list[str]]:
    """Strongly connected components of the reader graph, in reader order: a reader is in an
    earlier wave than what it reads, or in the same one when they read each other. Each wave is
    as early as it can be, so credentials nobody reads all go first."""
    comp = _components(nodes)
    order: dict[int, set[int]] = {}  # component -> components that read it
    for n in nodes.values():
        for r in n.reads:
            if r in nodes and comp[r] != comp[n.credential]:
                order.setdefault(comp[r], set()).add(comp[n.credential])
    level: dict[int, int] = {}

    def depth(c: int) -> int:
        if c not in level:  # components form no cycle, so this recursion ends
            level[c] = 1 + max((depth(p) for p in order.get(c, ())), default=0)
        return level[c]

    out: dict[int, list[str]] = {}
    for cred in sorted(nodes):
        out.setdefault(depth(comp[cred]), []).append(cred)
    return [out[k] for k in sorted(out)]


def _components(nodes: dict[str, Node]) -> dict[str, int]:
    """Tarjan's algorithm, iterative, in sorted order so ids are stable."""
    index: dict[str, int] = {}
    low: dict[str, int] = {}
    on: set[str] = set()
    stack: list[str] = []
    comp: dict[str, int] = {}
    counter = 0
    for root in sorted(nodes):
        if root in index:
            continue
        work: list[tuple[str, list[str]]] = [(root, sorted(nodes[root].reads & nodes.keys()))]
        index[root] = low[root] = counter
        counter += 1
        stack.append(root)
        on.add(root)
        while work:
            v, todo = work[-1]
            if todo:
                w = todo.pop(0)
                if w not in index:
                    index[w] = low[w] = counter
                    counter += 1
                    stack.append(w)
                    on.add(w)
                    work.append((w, sorted(nodes[w].reads & nodes.keys())))
                elif w in on:
                    low[v] = min(low[v], index[w])
                continue
            work.pop()
            if work:
                low[work[-1][0]] = min(low[work[-1][0]], low[v])
            if low[v] == index[v]:
                c = len(set(comp.values()))
                while True:
                    w = stack.pop()
                    on.discard(w)
                    comp[w] = c
                    if w == v:
                        break
    return comp


def command(credential: str, kind: str) -> str:
    """What to run or do to rotate one credential. Reflex's own commands where it has them."""
    if kind == "aws_access_key":
        return (
            f"reflex heal plan --aws-key-id {credential}; rotate it; then reflex heal verify "
            "--probe with the old secret"
        )
    if kind in ("entra_client_secret",):
        return (
            "reflex heal plan --app-id <app> --key-id <keyId>; add a new secret, deploy it, "
            "remove the old one; then reflex heal verify --probe"
        )
    if kind in GITHUB_KINDS:
        return "revoke the token (owner's settings); then reflex heal verify --probe"
    # v6.0: a vendor's grants. TODO(verify): the console paths, before each release.
    if kind == "entra_app_grant":
        return (
            "outbreak mode disables its service principal (reflex undo restores it); by hand: "
            "Entra admin center, Enterprise applications, the app, Properties, Enabled for "
            "users to sign in: No. Then reflex outbreak mark it."
        )
    if kind == "github_app_installation":
        return (
            "org Settings, GitHub Apps, the app, Configure: Suspend (Unsuspend restores it) or "
            "Uninstall. Then reflex outbreak mark it."
        )
    if kind == "salesforce_connected_app":
        return (
            "Setup, Connected Apps OAuth Usage, the app: Block (revokes its tokens; Unblock "
            "allows new ones). Then reflex outbreak mark it."
        )
    if kind == "aws_role":
        return (
            "revoke the role's sessions issued before now (IAM console, the role, Revoke "
            "sessions), then mark it"
        )
    try:
        vendor = VENDORS[CredentialKind(kind)]
    except (ValueError, KeyError):
        return "rotate it where it was issued, then reflex outbreak mark it with how"
    return f"{vendor.revoke} Then reflex outbreak mark it."


def make(
    exposure: dict[str, Any], *, inventory: Inventory | None, reach: ReachFile | None
) -> dict[str, Any]:
    gaps = list(exposure.get("gaps") or [])
    if reach is None:
        gaps.append(
            "no reach file: who can read whom is unknown, so every credential is in one wave. "
            "Rotating one before a stolen reader of it lets the reader take the new value."
        )
    if (
        reach is not None
        and inventory is None
        and exposure.get("kind") not in ("vendor-scope", "agents-scope")
    ):
        gaps.append("no inventory: tokens that can write repositories aren't tied to secrets")
    exposures = list(exposure.get("exposures") or [])
    for e in exposures:
        if e["credential"].startswith("aws-role:"):
            e["kind"] = "aws_role"
    nodes = readers(exposures, inventory, reach)
    reached = {r.credential for r in reach.reach} if reach else set()
    unknown = sorted(c for c in nodes if c not in reached) if reach else []
    if unknown:
        gaps.append(f"{len(unknown)} credential(s) with no reach given: treated as reading nothing")
    comp = _components(nodes)
    plan_waves = []
    for n, wave in enumerate(waves(nodes), start=1):
        groups = sorted(
            {
                tuple(sorted(c for c in nodes if comp[c] == comp[a]))
                for a in wave
                if sum(comp[c] == comp[a] for c in nodes) > 1
            }
        )
        plan_waves.append(
            {
                "wave": n,
                "together": [list(g) for g in groups],
                "credentials": [
                    {
                        "credential": c,
                        "kind": nodes[c].kind,
                        "label": nodes[c].label,
                        "grade": nodes[c].grade,
                        "with": sorted(x for x in nodes if comp[x] == comp[c] and x != c),
                        "reads": [
                            {"credential": r, "how": defanged(nodes[c].why[r], 300)}
                            for r in sorted(nodes[c].reads)
                        ],
                        "command": command(c, nodes[c].kind),
                    }
                    for c in wave
                ],
            }
        )
    expired = [
        {"credential": e["credential"], "label": e["label"], "expires": e.get("expires") or ""}
        for e in exposures
        if e["kind"] in EXPIRED_KINDS
    ]
    return {
        "schema": SCHEMA,
        "name": str((exposure.get("ioc") or {}).get("name") or ""),
        "exposure_sha256": exposure.get("_sha256", ""),
        "gaps": gaps,
        "waves": plan_waves,
        "expired": expired,
    }


def render_md(plan: dict[str, Any]) -> str:
    lines = [f"# Outbreak plan: {md_text(plan.get('name') or 'unnamed')}", ""]
    total = sum(len(w["credentials"]) for w in plan["waves"])
    lines.append(
        f"{total} credential(s) to rotate in {len(plan['waves'])} wave(s). Finish a wave, "
        "prove it dead, then start the next: a credential still alive in an earlier wave can "
        "read the new values of the later ones."
    )
    if plan["gaps"]:
        lines += ["", "## Gaps", ""] + [f"- {md_text(g, 400)}" for g in plan["gaps"]]
    for w in plan["waves"]:
        lines += ["", f"## Wave {w['wave']}", ""]
        for c in w["credentials"]:
            lines.append(
                f"- **{md_text(c['label'])}** `{md_text(c['credential'])}` "
                f"({c['grade'].capitalize()})"
            )
            if c["with"]:
                others = ", ".join(f"`{md_text(x)}`" for x in c["with"])
                lines.append(f"  - Rotate at the same time as {others}: they read each other.")
            for r in c["reads"]:
                lines.append(f"  - reads `{md_text(r['credential'])}`: {md_text(r['how'], 300)}")
            lines.append(f"  - Do: {md_text(c['command'], 400)}")
    if plan["expired"]:
        lines += ["", "## Expired with the job", ""]
        lines.append(
            "Each job's token ended with the job. Nothing to rotate; check what it did "
            "while it lived (reflex sense on the audit log)."
        )
        lines.append("")
        lines += [f"- {md_text(e['label'])}" for e in plan["expired"]]
    lines += [
        "",
        "Then run `reflex outbreak status --heal heal --state state`: it exits 0 only when every "
        "credential is proven dead or marked rotated, and every foothold ask is done.",
        "",
    ]
    return "\n".join(lines)


def read_exposure(folder: Path) -> dict[str, Any]:
    path = folder / EXPOSURE_JSON
    try:
        raw = path.read_bytes()
        data = json.loads(raw)
    except (OSError, json.JSONDecodeError):
        raise ValueError(f"No {EXPOSURE_JSON} in {folder}: run reflex outbreak scope.") from None
    if not isinstance(data, dict) or data.get("schema") != 1:
        raise ValueError(f"{path.name}: not an outbreak scope (schema 1).")
    data["_sha256"] = hashlib.sha256(raw).hexdigest()
    return data


def write(plan: dict[str, Any], folder: Path) -> Path:
    folder.mkdir(parents=True, exist_ok=True)
    (folder / PLAN_JSON).write_text(
        json.dumps(plan, indent=2) + "\n", encoding="utf-8", newline="\n"
    )
    md = folder / PLAN_MD
    md.write_text(render_md(plan), encoding="utf-8", newline="\n")
    return md


def read_plan(folder: Path) -> dict[str, Any]:
    try:
        data = json.loads((folder / PLAN_JSON).read_text("utf-8"))
    except (OSError, json.JSONDecodeError):
        raise ValueError(f"No {PLAN_JSON} in {folder}: run reflex outbreak plan.") from None
    if not isinstance(data, dict) or data.get("schema") != SCHEMA:
        raise ValueError(f"{PLAN_JSON}: not an outbreak plan (schema {SCHEMA}).")
    return data


# -- Marks and status ----------------------------------------------------------------------------


def mark(
    folder: Path,
    credential: str,
    reason: str,
    now: datetime,
    *,
    out_of_order: bool,
    heal: Path | None = None,
) -> int:
    """Record that a credential was rotated some way Reflex can't prove. Returns its wave."""
    for text, what in ((credential, "the credential"), (reason, "the reason")):
        try:
            check_no_secrets(text, what)
        except UnsafeFixture:
            raise ValueError(
                f"{what.capitalize()} looks like a secret value: not recorded."
            ) from None
    if not reason.strip():
        raise ValueError("Say how it was rotated: --reason is required.")
    plan = read_plan(folder)
    where = {c["credential"]: w["wave"] for w in plan["waves"] for c in w["credentials"]}
    if credential not in where:
        raise ValueError("That credential isn't in the plan's waves.")
    if not out_of_order:
        done = set(_marked(folder)) | {c for c, v in _proofs(heal).items() if v == "dead"}
        early = [
            c["credential"]
            for w in plan["waves"]
            if w["wave"] < where[credential]
            for c in w["credentials"]
            if c["credential"] not in done
        ]
        if early:
            raise ValueError(
                f"Wave {where[credential]} comes after {len(early)} open credential(s) in "
                "earlier waves, which can read its new value. Finish those first, or pass "
                "--out-of-order."
            )
    row = {"credential": credential, "reason": one_reason(reason), "time": now.isoformat()}
    with (folder / MARKS).open("a", encoding="utf-8", newline="\n") as fh:
        fh.write(json.dumps(row) + "\n")
    return int(where[credential])


def one_reason(reason: str) -> str:
    return defanged(" ".join(reason.split()), 300)


def _marked(folder: Path) -> dict[str, dict[str, Any]]:
    out: dict[str, dict[str, Any]] = {}
    path = folder / MARKS
    if not path.exists():
        return out
    for line in path.read_text("utf-8").splitlines():
        if line.strip():
            row = json.loads(line)
            out[row["credential"]] = row
    return out


def _proofs(heal: Path | None) -> dict[str, str]:
    """Credential (ID or fingerprint) -> Heal's verdict."""
    out: dict[str, str] = {}
    if heal is None:
        return out
    for path in sorted(heal.glob("*/prove-dead.json")):
        try:
            data = json.loads(path.read_text("utf-8"))
        except (OSError, json.JSONDecodeError):
            continue
        verdict = str(data.get("verdict") or "")
        for key in (data.get("credential_id"), data.get("fingerprint")):
            if key:
                out[str(key)] = verdict
    return out


def _open_asks(state: Path | None, credentials: set[str]) -> list[dict[str, Any]]:
    if state is None:
        return []
    path = state / "asks.json"
    if not path.exists():
        return []
    data = json.loads(path.read_text("utf-8"))
    rows = data.values() if isinstance(data, dict) else data
    return [
        a
        for a in rows
        if isinstance(a, dict)
        and not a.get("done_at")
        and (a.get("credential") in credentials or a.get("parent") in credentials)
    ]


def _disabled(state: Path | None) -> dict[str, str]:
    """v6.0: Entra apps whose service principal React disabled and nobody re-enabled, by app
    ID -> the action's ID. Disabling is the end state for a vendor's grant."""
    if state is None or not (state / "actions.json").exists():
        return {}
    rows = json.loads((state / "actions.json").read_text("utf-8"))
    out: dict[str, str] = {}
    for a in rows if isinstance(rows, list) else []:
        if a.get("action") == "entra.disable_service_principal" and a.get("status") == "applied":
            app = (a.get("target") or {}).get("app_id")
            if app:
                out[str(app)] = str(a.get("id"))
    return out


def status(folder: Path, *, heal: Path | None, state: Path | None) -> dict[str, Any]:
    plan = read_plan(folder)
    proofs = _proofs(heal)
    marks = _marked(folder)
    disabled = _disabled(state)
    rows = []
    for w in plan["waves"]:
        for c in w["credentials"]:
            cred = c["credential"]
            verdict = proofs.get(cred)
            if verdict == "dead":
                state_ = "dead"
                how = "proven dead by reflex heal verify"
            elif verdict == "alive":
                state_ = "alive"
                how = "reflex heal verify proved the old value still works"
            elif c["kind"] == "entra_app_grant" and cred.split(":", 1)[-1] in disabled:
                state_ = "dead"
                how = f"service principal disabled by {disabled[cred.split(':', 1)[-1]]}"
            elif cred in marks:
                state_ = "marked"
                how = f"marked rotated: {marks[cred]['reason']}"
            else:
                state_ = "open"
                how = (
                    f"heal verify says {verdict}: not proven"
                    if verdict
                    else "not yet rotated or proven"
                )
            rows.append(
                {
                    "wave": w["wave"],
                    "credential": cred,
                    "label": c["label"],
                    "state": state_,
                    "how": how,
                }
            )
    every = {r["credential"] for r in rows} | {e["credential"] for e in plan["expired"]}
    asks = _open_asks(state, every)
    gaps = []
    if heal is None:
        gaps.append("no --heal folder: nothing can be proven dead, only marked")
    if state is None:
        gaps.append("no --state folder: foothold asks weren't checked")
    left = [r for r in rows if r["state"] != "dead" and r["state"] != "marked"]
    current = min((r["wave"] for r in left), default=None)
    return {
        "credentials": rows,
        "expired": plan["expired"],
        "asks": [{"id": a.get("id"), "action": defanged(str(a.get("action")), 120)} for a in asks],
        "gaps": gaps,
        "wave": current,
        "complete": not left and not asks,
        "dead": sum(r["state"] == "dead" for r in rows),
        "marked": sum(r["state"] == "marked" for r in rows),
        "alive": sum(r["state"] == "alive" for r in rows),
        "open": sum(r["state"] == "open" for r in rows),
    }
