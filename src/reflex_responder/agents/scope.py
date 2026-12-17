"""What an injection or an infected machine exposed (BUILD_PLAN 27.2 goal 2).

- A run of an injectable agent, in the incident window, started by someone who isn't an org
  member exposes everything the agent held: Confirmed when the incident names the run or the
  actor, Possible otherwise. Injection doesn't always work, and a run is not proof.
- A folder copied from an infected machine: every credential in its agent configs is
  Confirmed exposed, because the infostealer took the files.

The output is v5.0's exposure list, so ``reflex outbreak plan``, ``declare``, ``mark`` and
``status`` work unchanged. A workflow's ``GITHUB_TOKEN`` is left out: it expires when its job
ends.
"""

from __future__ import annotations

import json
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import yaml
from pydantic import BaseModel, ConfigDict, Field, ValidationError

from reflex_responder import __version__
from reflex_responder.agents import inventory as ai
from reflex_responder.outbreak.plan import ReachFile
from reflex_responder.outbreak.scope import Window, exposure_id, load_runs
from reflex_responder.sanitize import UnsafeFixture, check_no_secrets
from reflex_responder.text import defanged, md_text

SCHEMA = 1
CONFIRMED = ai.CONFIRMED
POSSIBLE = ai.POSSIBLE
REACH_FILE = "reach.yaml"


class Incident(BaseModel):
    """What the operator knows: a window, and the runs or accounts known to be the attack."""

    model_config = ConfigDict(extra="forbid")

    name: str
    window: Window
    runs: list[int | str] = Field(default_factory=list)
    actors: list[str] = Field(default_factory=list)


def _login(run: dict[str, Any]) -> str | None:
    for key in ("triggering_actor", "actor"):
        who = run.get(key)
        if isinstance(who, dict) and isinstance(who.get("login"), str):
            return str(who["login"])
    return None


def _when(run: dict[str, Any]) -> datetime | None:
    for key in ("run_started_at", "created_at"):
        raw = run.get(key)
        if isinstance(raw, str):
            try:
                t = datetime.fromisoformat(raw.replace("Z", "+00:00"))
            except ValueError:
                continue
            return t if t.tzinfo else t.replace(tzinfo=UTC)
    return None


def _repo(run: dict[str, Any]) -> str | None:
    repo = run.get("repository")
    if isinstance(repo, dict) and isinstance(repo.get("full_name"), str):
        return str(repo["full_name"])
    return None


def read_members(path: Path) -> set[str]:
    """``gh api orgs/ORG/members --paginate``: a list of users, or of logins."""
    data = json.loads(path.read_text("utf-8"))
    out: set[str] = set()
    for item in data if isinstance(data, list) else []:
        if isinstance(item, str):
            out.add(item.lower())
        elif isinstance(item, dict) and isinstance(item.get("login"), str):
            out.add(str(item["login"]).lower())
    return out


class _Rows:
    def __init__(self) -> None:
        self.rows: dict[str, dict[str, Any]] = {}

    def add(self, h: dict[str, Any], via: dict[str, Any]) -> None:
        cred = h["credential"]
        row = self.rows.get(cred)
        if row is None:
            row = self.rows[cred] = {
                "id": exposure_id(cred),
                "credential": defanged(cred),
                "kind": h["kind"],
                "label": defanged(h["label"]),
                "grade": via["grade"],
                "first_exposed": via["started"],
                "last_exposed": via["started"],
                "secrets": [],
                "stored_in": [],
                "expires": None,
                "note": None,
                "principal": defanged(h["principal"]) if h.get("principal") else None,
                "via": [],
            }
        if via["grade"] == CONFIRMED:
            row["grade"] = CONFIRMED
        row["first_exposed"] = min(row["first_exposed"], via["started"])
        row["last_exposed"] = max(row["last_exposed"], via["started"])
        if via not in row["via"]:
            row["via"].append(via)


def scope(
    agents: dict[str, Any],
    *,
    runs: list[dict[str, Any]] | None = None,
    members: set[str] | None = None,
    incident: Incident | None = None,
    host: dict[str, Any] | None = None,
    reach: ReachFile | None = None,
    now: datetime | None = None,
) -> tuple[dict[str, Any], dict[str, Any]]:
    """The exposure list and its reach file."""
    gaps = [f"agents: {g}" for g in agents.get("gaps") or []]
    start = incident.window.start if incident else None
    end = incident.window.end if incident else None
    stamp = (now or datetime.now(UTC)).isoformat()
    rows = _Rows()
    by_workflow: dict[str, list[dict[str, Any]]] = {}
    for a in agents.get("agents") or []:
        if a.get("source") == "workflow" and a.get("injectable"):
            by_workflow.setdefault(str(a["where"]), []).append(a)
    if runs is None:
        gaps.append("no workflow runs: no injection can be scoped")
    if members is None:
        gaps.append("no member list: every run counts as an outsider's, and none is Confirmed")
    if incident is None:
        gaps.append("no incident: every run is in the window, and none is Confirmed")
    named_runs = {str(r) for r in (incident.runs if incident else [])}
    named_actors = {x.lower() for x in (incident.actors if incident else [])}
    outsiders = 0
    for run in runs or []:
        repo, path, who, when = _repo(run), run.get("path"), _login(run), _when(run)
        if not repo or not isinstance(path, str) or when is None:
            continue
        path = path.split("@", 1)[0]  # TODO(verify): whether `path` carries a ref
        found = by_workflow.get(f"{repo}/{path}")
        if not found:
            continue
        if (start and when < start) or (end and when > end):
            continue
        if members is not None and who and who.lower() in members:
            continue
        outsiders += 1
        rid = str(run.get("id", "?"))
        named = rid in named_runs or (who or "").lower() in named_actors
        grade = CONFIRMED if named and members is not None else POSSIBLE
        why = (
            f"{run.get('event', 'a run')} by {who or 'unknown'}, "
            + ("not an org member" if members is not None else "membership unknown")
            + ("; the incident names it" if named else "; an injection may not have worked")
        )
        for a in found:
            for h in a["holds"]:
                if h["kind"] == "github_actions_token":
                    continue
                rows.add(
                    h,
                    {
                        "repo": defanged(repo),
                        "workflow": defanged(path),
                        "job": defanged(a["name"]),
                        "run": defanged(rid),
                        "started": when.isoformat(),
                        "grade": grade,
                        "why": defanged(why, 300),
                    },
                )
    if host is not None:
        for a in host.get("agents") or []:
            for h in a["holds"]:
                rows.add(
                    h,
                    {
                        "repo": "host",
                        "workflow": defanged(a["where"]),
                        "job": "config",
                        "run": "infected host",
                        "started": start.isoformat() if start else stamp,
                        "grade": CONFIRMED,
                        "why": defanged(
                            f"in {a['where']} on an infected machine ({h['how']})", 300
                        ),
                    },
                )
        gaps += [f"host: {g}" for g in host.get("gaps") or [] if not g.startswith("no ")]
    out = sorted(
        rows.rows.values(), key=lambda r: (r["grade"] != CONFIRMED, r["kind"], r["credential"])
    )
    for r in out:
        r["via"].sort(key=lambda v: (v["started"], v["run"]))
    given = {x.credential: x for x in (reach.reach if reach else [])}
    reach_rows = [
        {
            "credential": r["credential"],
            "write": list(given[r["credential"]].write) if r["credential"] in given else [],
            "reads": list(given[r["credential"]].reads) if r["credential"] in given else [],
        }
        for r in out
    ]
    if reach is None and out:
        gaps.append("no reach file: the plan can't tell which exposed credential reads another")
    exposure = {
        "schema": SCHEMA,
        "kind": "agents-scope",
        "reflex_version": __version__,
        "ioc": {
            "name": defanged(incident.name if incident else "agent exposure"),
            "from": start.isoformat() if start else None,
            "to": end.isoformat() if end else None,
        },
        "inputs": {
            "agents": len(agents.get("agents") or []),
            "runs": len(runs) if runs is not None else None,
            "members": members is not None,
            "incident": incident is not None,
            "host": host is not None,
        },
        "outsider_runs": outsiders,
        "gaps": sorted(set(gaps)),
        "notes": ["A workflow's GITHUB_TOKEN is left out: it expires when its job ends."],
        "affected": [],
        "exposures": out,
    }
    return exposure, {"reach": reach_rows}


def read_incident(path: Path) -> Incident:
    text = path.read_text("utf-8")
    try:
        check_no_secrets(text, path.name)
    except UnsafeFixture:
        raise ValueError(f"{path.name} holds a secret value.") from None
    try:
        return Incident.model_validate(yaml.safe_load(text) or {})
    except (yaml.YAMLError, ValidationError):
        raise ValueError(f"{path.name}: not an incident file (see docs/agents.md).") from None


def render_md(data: dict[str, Any]) -> str:
    ex = data["exposures"]
    confirmed = sum(e["grade"] == CONFIRMED for e in ex)
    ioc = data["ioc"]
    lines = [
        f"# Agent exposure: {md_text(ioc['name'])}",
        "",
        f"{ioc['from'] or 'any time'} to {ioc['to'] or 'now'}. {data['outsider_runs']} run(s) of "
        f"an injectable agent started by an outsider. {len(ex)} credential(s) exposed, "
        f"{confirmed} Confirmed and {len(ex) - confirmed} Possible.",
        "",
        "Next: `reflex outbreak plan --dir <this folder> --reach <this folder>/reach.yaml`.",
        "",
    ]
    if data["gaps"]:
        lines += ["## Gaps", "", *[f"- {md_text(g, 300)}" for g in data["gaps"]], ""]
    lines += ["## Exposed", "", "| ID | What | Kind | Grade | Why |", "|---|---|---|---|---|"]
    for e in ex:
        lines.append(
            f"| {e['id']} | {md_text(e['label'])} | {e['kind']} | {e['grade'].capitalize()} "
            f"| {md_text(e['via'][0]['why'], 300)} |"
        )
    lines += ["", *[f"> {md_text(n)}" for n in data["notes"]], ""]
    return "\n".join(lines)


def write(data: dict[str, Any], reach: dict[str, Any], out: Path) -> tuple[Path, Path, Path]:
    out.mkdir(parents=True, exist_ok=True)
    body = json.dumps(data, indent=2) + "\n"
    md = render_md(data)
    rtext = yaml.safe_dump(reach, sort_keys=False)
    for text, name in ((body, "exposure.json"), (md, "exposure.md"), (rtext, REACH_FILE)):
        check_no_secrets(text, name)
    js, mdp, rf = out / "exposure.json", out / "exposure.md", out / REACH_FILE
    js.write_text(body, encoding="utf-8", newline="\n")
    mdp.write_text(md, encoding="utf-8", newline="\n")
    rf.write_text(rtext, encoding="utf-8", newline="\n")
    return js, mdp, rf


__all__ = ["Incident", "load_runs", "read_incident", "read_members", "scope", "write"]
