"""Every agent, what it holds, and who can steer it (BUILD_PLAN 27.2 goal 1).

Two kinds of agent:
- A config on a machine: an MCP client config (a top-level ``mcpServers`` or ``servers``
  object) or an agent's ``.env`` file. Infostealers take these files, so a credential written
  into one is a standing risk.
- An agent step in a workflow: a job that ``uses:`` an action ``agents.yaml`` lists, or is
  given a secret it lists as a model key. Reflex never guesses an agent from its name. Its
  triggers say who can steer it: some run on text anyone can write.

Safety (27.4): config files hold real secrets in plain text. A matched value lives only in
memory, long enough to derive its identity; every output is checked for secrets before it is
written. Config text is hostile: names, commands and URLs are defanged, and nothing is run.
"""

from __future__ import annotations

import json
import re
from collections.abc import Iterator
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import yaml
from pydantic import BaseModel, ConfigDict, Field, ValidationError

from reflex_responder.intake import (
    LABELS,
    CredentialKind,
    _looks_like_aws_secret,
    find_all,
    fingerprint,
)
from reflex_responder.outbreak.plan import ReachFile, read_reach
from reflex_responder.outbreak.scope import Inventory, parse_workflow, read_inventory
from reflex_responder.sanitize import UnsafeFixture, check_no_secrets
from reflex_responder.text import defanged, md_text
from reflex_responder.vendor.loot import _derive

SCHEMA = 1
AGENTS_FILE = "agents.json"
CONFIRMED = "confirmed"
POSSIBLE = "possible"
# Triggers that run on text anyone can write (OWASP, Aikido, Wiz: docs/landscape-v7.md).
# TODO(verify): GitHub's docs on which events give a workflow secrets from a fork.
UNTRUSTED = (
    "issue_comment",
    "issues",
    "discussion",
    "discussion_comment",
    "pull_request_review",
    "pull_request_review_comment",
    "pull_request_target",
)
# A job condition on the commenter's standing gates it.
_GATE = re.compile(r"author_association", re.I)
_REF = re.compile(r"\$\{[^}]{1,200}\}")
_SECRET_NAME = re.compile(r"(?i)(token|key|secret|passw|pwd|auth|credential)")
_BEARER = re.compile(r"(?i)^\s*(bearer|token|basic)\s+")
_WRITE_SCOPES = (
    "contents",
    "pull-requests",
    "issues",
    "actions",
    "packages",
    "workflows",
    "discussions",
)
MAX_FILE = 2_000_000


class Markers(BaseModel):
    """``agents.yaml``: which workflow steps are agents. Reflex never guesses from a name."""

    model_config = ConfigDict(extra="forbid")

    actions: list[str] = Field(default_factory=list)  # `uses:` without @ref
    model_secrets: list[str] = Field(default_factory=list)  # secret names that are model keys


@dataclass
class Held:
    credential: str
    kind: str
    label: str
    display: str | None
    grade: str
    how: str
    principal: str | None = None
    literal: bool = False  # written into the file itself


@dataclass
class Agent:
    id: str
    source: str  # config, env or workflow
    name: str
    where: str
    repo: str | None = None
    triggers: list[str] = field(default_factory=list)
    gated: bool = False
    servers: list[dict[str, str]] = field(default_factory=list)
    holds: list[Held] = field(default_factory=list)
    refs: list[str] = field(default_factory=list)
    workflow_access: str | None = None  # GITHUB_TOKEN: write, read or default
    oidc: bool = False
    risks: list[dict[str, str]] = field(default_factory=list)
    aws_secrets: set[str] = field(default_factory=set)

    def hold(self, h: Held) -> None:
        for x in self.holds:
            if x.credential == h.credential:
                if h.grade == CONFIRMED:
                    x.grade = CONFIRMED
                x.literal = x.literal or h.literal
                return
        self.holds.append(h)

    @property
    def steered_by(self) -> str:
        if self.source != "workflow":
            return "whoever runs it on that machine"
        untrusted = [t for t in self.triggers if t in UNTRUSTED]
        if untrusted and not self.gated:
            return "anyone who can open an issue, comment or pull request"
        return "members"

    @property
    def injectable(self) -> bool:
        secrets = [h for h in self.holds if h.kind != "github_actions_token"]
        return self.steered_by.startswith("anyone") and (
            bool(secrets) or self.workflow_access == "write"
        )


# -- Configs on a machine -----------------------------------------------------------------------


def _label(kind: str) -> str:
    try:
        return LABELS[CredentialKind(kind)]
    except (ValueError, KeyError):
        return "a password or secret in a secret-named setting"


def _scan_value(agent: Agent, value: str, setting: str, where: str) -> None:
    refs = _REF.findall(value)
    agent.refs += [defanged(r, 120) for r in refs if defanged(r, 120) not in agent.refs]
    for kind, found in find_all(value):
        cred, fp, display = _derive(kind, found)
        agent.hold(
            Held(cred, kind.value, _label(kind.value), display, CONFIRMED, where, literal=True)
        )
        _ = fp
    if refs or find_all(value) or not _SECRET_NAME.search(setting):
        return
    literal = _BEARER.sub("", value).strip()
    if len(literal) >= 8 and not literal.startswith("$"):
        fp = fingerprint(literal)
        if _looks_like_aws_secret(literal):
            agent.aws_secrets.add(fp)
        agent.hold(Held(fp, "password", _label("password"), None, POSSIBLE, where, literal=True))


def _pair_aws(agent: Agent) -> None:
    """An AWS secret key is reported through its key ID when the key ID is in the same file."""
    if any(h.kind == "aws_access_key" and h.literal for h in agent.holds):
        agent.holds = [h for h in agent.holds if h.credential not in agent.aws_secrets]


def _servers(doc: Any, depth: int = 0) -> Iterator[tuple[str, dict[str, Any]]]:
    if depth > 4 or not isinstance(doc, dict):
        return
    for key in ("mcpServers", "servers"):
        block = doc.get(key)
        if isinstance(block, dict) and any(
            isinstance(v, dict) and ({"command", "url"} & set(v)) for v in block.values()
        ):
            for name, server in block.items():
                if isinstance(server, dict):
                    yield str(name), server
    for value in doc.values():
        if isinstance(value, dict):
            yield from _servers(value, depth + 1)


def _strings(value: Any, path: str) -> Iterator[tuple[str, str]]:
    if isinstance(value, str):
        yield path, value
    elif isinstance(value, list):
        for i, item in enumerate(value):
            yield from _strings(item, f"{path}[{i}]")
    elif isinstance(value, dict):
        for k, v in value.items():
            yield from _strings(v, f"{path}.{k}" if path else str(k))


def read_config(path: Path, rel: str) -> Agent | None:
    try:
        doc = json.loads(path.read_text("utf-8-sig"))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError):
        return None
    found = list(_servers(doc))
    if not found:
        return None
    agent = Agent(f"config:{rel}", "config", defanged(path.name, 80), defanged(rel, 200))
    for name, server in found:
        shown = defanged(name, 80)
        transport = "remote" if "url" in server else "local"
        what = server.get("url") if transport == "remote" else server.get("command")
        agent.servers.append({"name": shown, "transport": transport, "runs": defanged(what, 160)})
        for setting, value in _strings(server, ""):
            leaf = setting.rsplit(".", 1)[-1]
            _scan_value(agent, value, leaf, f"server {shown} ({defanged(setting, 80)})")
    _pair_aws(agent)
    return agent


def read_env(path: Path, rel: str) -> Agent | None:
    try:
        text = path.read_text("utf-8-sig")
    except (OSError, UnicodeDecodeError):
        return None
    agent = Agent(f"env:{rel}", "env", defanged(path.name, 80), defanged(rel, 200))
    for line in text.splitlines():
        line = line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, _, value = line.removeprefix("export ").partition("=")
        value = value.strip().strip("'\"")
        if value:
            _scan_value(agent, value, key.strip(), f"variable {defanged(key.strip(), 80)}")
    _pair_aws(agent)
    return agent if agent.holds or agent.refs else None


def read_configs(root: Path) -> tuple[list[Agent], list[str]]:
    agents: list[Agent] = []
    gaps: list[str] = []
    for path in sorted(p for p in root.rglob("*") if p.is_file()):
        rel = path.relative_to(root).as_posix()
        if path.stat().st_size > MAX_FILE:
            gaps.append(f"{defanged(rel, 200)}: too large to read")
            continue
        if path.suffix.lower() == ".json":
            agent = read_config(path, rel)
        elif path.name == ".env" or path.name.endswith(".env") or path.name.startswith(".env."):
            agent = read_env(path, rel)
        else:
            agent = None
        if agent is not None:
            agents.append(agent)
    return agents, gaps


# -- Agent steps in workflows -------------------------------------------------------------------


def _triggers(doc: dict[str, Any]) -> list[str]:
    raw: dict[Any, Any] = doc
    on = raw.get("on", raw.get(True))  # YAML 1.1 reads a bare `on` as True
    if isinstance(on, str):
        return [on]
    if isinstance(on, list):
        return [str(x) for x in on]
    if isinstance(on, dict):
        return [str(x) for x in on]
    return []


def _token(perms: Any) -> str | None:
    if perms is None:
        return None
    if perms == "write-all":
        return "write"
    if perms in ("read-all", {}):
        return "read"
    if isinstance(perms, dict):
        writes = [k for k in _WRITE_SCOPES if perms.get(k) == "write"]
        return "write" if writes else "read"
    return None


def _is_agent(job: dict[str, Any], uses: list[str], secrets: set[str], m: Markers) -> bool:
    names = {u.split("@", 1)[0] for u in uses}
    if names & set(m.actions):
        return True
    return bool(secrets & set(m.model_secrets))


def read_workflows(
    root: Path, markers: Markers, inv: Inventory | None
) -> tuple[list[Agent], list[str]]:
    agents: list[Agent] = []
    gaps: list[str] = []
    for owner in sorted(p for p in root.iterdir() if p.is_dir()):
        for repo_dir in sorted(p for p in owner.iterdir() if p.is_dir()):
            repo = f"{owner.name}/{repo_dir.name}"
            folder = repo_dir / ".github" / "workflows"
            if not folder.is_dir():
                gaps.append(f"{repo}: no current workflow files (.github/workflows)")
                continue
            files = sorted(folder.glob("*.y*ml"))
            local = {
                f.relative_to(repo_dir).as_posix(): yaml.safe_load(f.read_text("utf-8"))
                for f in files
            }
            for f in files:
                rel = f.relative_to(repo_dir).as_posix()
                doc = local[rel]
                if not isinstance(doc, dict) or not isinstance(doc.get("jobs"), dict):
                    continue
                triggers = _triggers(doc)
                for job in parse_workflow(doc, local=local):
                    raw = doc["jobs"].get(job.name) or {}
                    if not isinstance(raw, dict):
                        continue
                    secrets = set(job.secrets)
                    if not _is_agent(raw, job.uses, secrets, markers):
                        continue
                    perms = raw.get("permissions", doc.get("permissions"))
                    agent = Agent(
                        f"workflow:{repo}/{rel}#{job.name}",
                        "workflow",
                        defanged(job.name, 80),
                        defanged(f"{repo}/{rel}", 200),
                        repo=repo,
                        triggers=triggers,
                        gated=bool(_GATE.search(str(raw.get("if", "")))),
                        workflow_access=_token(perms) or "default",
                        oidc=job.oidc,
                    )
                    _hold_secrets(agent, job, secrets, inv, repo, gaps)
                    agent.hold(
                        Held(
                            f"github-token:{repo}",
                            "github_actions_token",
                            "the workflow's GITHUB_TOKEN",
                            None,
                            CONFIRMED,
                            f"GITHUB_TOKEN ({agent.workflow_access})",
                        )
                    )
                    agents.append(agent)
    return agents, gaps


def _hold_secrets(
    agent: Agent,
    job: Any,
    names: set[str],
    inv: Inventory | None,
    repo: str,
    gaps: list[str],
) -> None:
    names = {n for n in names if n != "GITHUB_TOKEN"}
    if inv is None:
        for n in sorted(names):
            agent.hold(
                Held(f"secret:{repo}:{n}", "unknown", "an Actions secret", None, POSSIBLE, n)
            )
        return
    found = inv.available(repo, job.environment) if job.all_secrets or job.inherit else []
    for n in sorted(names):
        s = inv.resolve(n, repo, job.environment)
        if s is None:
            gaps.append(f"{agent.id}: secret {n} is not in the inventory")
            agent.hold(
                Held(f"secret:{repo}:{n}", "unknown", "an Actions secret", None, POSSIBLE, n)
            )
        else:
            found.append(s)
    for s in found:
        if not s.credential:
            continue
        cred = s.credential
        display = f"{cred[:4]}…{cred[-4:]}" if cred.startswith(("AKIA", "ASIA")) else None
        agent.hold(
            Held(
                cred,
                s.kind or "unknown",
                s.label or _label(s.kind or ""),
                display,
                CONFIRMED,
                f"secret {s.name}",
                principal=s.principal,
            )
        )


# -- Risks and the inventory --------------------------------------------------------------------


def _reads(reach: ReachFile | None) -> dict[str, list[str]]:
    out: dict[str, list[str]] = {}
    for r in reach.reach if reach else []:
        what = [*r.reads, *(f"repo:{w}" for w in r.write)]
        if what:
            out[r.credential] = what
    return out


def risks(agents: list[Agent], reach: ReachFile | None) -> None:
    holders: dict[str, list[str]] = {}
    for a in agents:
        for h in a.holds:
            if h.kind != "github_actions_token":
                holders.setdefault(h.credential, []).append(a.id)
    reads = _reads(reach)
    for a in agents:
        r: list[dict[str, str]] = []
        secrets = [h for h in a.holds if h.kind != "github_actions_token"]
        if a.injectable:
            what = f"{len(secrets)} secret(s)" + (
                " and a write token" if a.workflow_access == "write" else ""
            )
            trig = ", ".join(t for t in a.triggers if t in UNTRUSTED)
            r.append(
                {
                    "kind": "injectable",
                    "text": f"runs on text anyone can write ({trig}) with {what}",
                }
            )
        elif (
            a.source == "workflow"
            and a.workflow_access == "default"
            and a.steered_by.startswith("any")
        ):
            r.append(
                {
                    "kind": "token",
                    "text": "runs on text anyone can write and doesn't set permissions: its "
                    "GITHUB_TOKEN may be able to write",
                }
            )
        literal = [h for h in a.holds if h.literal]
        if literal:
            r.append(
                {
                    "kind": "plaintext",
                    "text": f"{len(literal)} credential(s) written into the file in plain text: "
                    "infostealers take agent configs",
                }
            )
        for h in secrets:
            if h.kind == "aws_access_key" and a.source == "workflow" and not a.oidc:
                r.append(
                    {
                        "kind": "long-lived",
                        "text": f"an AWS access key ({h.display or h.credential}) where OIDC "
                        "would give a one-hour role",
                    }
                )
            if h.credential in reads:
                stores = ", ".join(defanged(x, 120) for x in reads[h.credential][:3])
                r.append(
                    {
                        "kind": "reader",
                        "text": f"{h.label} can read other secrets ({stores})",
                    }
                )
            others = [x for x in holders.get(h.credential, []) if x != a.id]
            if others:
                r.append(
                    {
                        "kind": "shared",
                        "text": f"{h.label} is also held by {len(others)} other agent(s)",
                    }
                )
        a.risks = r


def read_markers(path: Path) -> Markers:
    try:
        return Markers.model_validate(yaml.safe_load(path.read_text("utf-8")) or {})
    except (yaml.YAMLError, ValidationError):
        raise ValueError(f"{path.name}: not an agents.yaml (see docs/agents.md).") from None


def inventory(
    *,
    configs: Path | None = None,
    workflows: Path | None = None,
    markers: Markers | None = None,
    inv: Inventory | None = None,
    reach: ReachFile | None = None,
    now: datetime | None = None,
) -> dict[str, Any]:
    agents: list[Agent] = []
    gaps: list[str] = []
    if configs is not None:
        found, g = read_configs(configs)
        agents += found
        gaps += g
    else:
        gaps.append("no configs folder: agents on machines (MCP configs, .env) are not listed")
    if workflows is not None:
        if markers is None or not (markers.actions or markers.model_secrets):
            gaps.append("no agents.yaml: no workflow step can be called an agent")
        else:
            found, g = read_workflows(workflows, markers, inv)
            agents += found
            gaps += g
        if inv is None:
            gaps.append("no inventory: what each workflow secret holds is unknown")
    else:
        gaps.append("no workflows folder: agents in CI are not listed")
    if reach is None:
        gaps.append("no reach file: which held credentials read other secrets is unknown")
    risks(agents, reach)
    agents.sort(key=lambda a: (not a.injectable, -len(a.risks), a.id))
    return {
        "schema": SCHEMA,
        "kind": "agents",
        "made_at": (now or datetime.now(UTC)).isoformat(),
        "inputs": {
            "configs": configs is not None,
            "workflows": workflows is not None,
            "inventory": inv is not None,
            "reach": reach is not None,
        },
        "gaps": gaps,
        "agents": [_row(a) for a in agents],
    }


def _row(a: Agent) -> dict[str, Any]:
    return {
        "id": defanged(a.id, 300),
        "source": a.source,
        "name": a.name,
        "where": a.where,
        "repo": a.repo,
        "triggers": a.triggers,
        "gated": a.gated,
        "steered_by": a.steered_by,
        "injectable": a.injectable,
        "token": a.workflow_access,
        "oidc": a.oidc,
        "servers": a.servers,
        "holds": [
            {
                "credential": h.credential,
                "kind": h.kind,
                "label": h.label,
                "display": h.display,
                "grade": h.grade,
                "how": h.how,
                "principal": h.principal,
                "literal": h.literal,
            }
            for h in a.holds
        ],
        "refs": a.refs,
        "risks": a.risks,
    }


def render_md(data: dict[str, Any]) -> str:
    agents = data["agents"]
    inj = [a for a in agents if a.get("injectable")]
    lines = [
        "# Agents: what each holds, and who can steer it",
        "",
        f"{len(agents)} agent(s); {len(inj)} injectable: they run on text anyone can write and "
        "hold a secret or a write token. Values are never kept: only what identifies each one.",
        "",
        "Next: `reflex agents harden` for the change per agent; `reflex agents check` in CI.",
        "",
    ]
    if data["gaps"]:
        lines += ["## Gaps", "", *[f"- {md_text(g)}" for g in data["gaps"]], ""]
    for a in agents:
        lines += [
            f"## {md_text(a['where'])}" + (f" ({md_text(a['name'])})" if a["repo"] else ""),
            "",
        ]
        lines.append(f"- Steered by: {md_text(a['steered_by'])}")
        if a["triggers"]:
            lines.append(f"- Triggers: {md_text(', '.join(a['triggers']))}")
        for s in a["servers"]:
            lines.append(f"- Server {md_text(s['name'])} ({s['transport']}): {md_text(s['runs'])}")
        for h in a["holds"]:
            shown = h["display"] or h["credential"]
            lines.append(
                f"- Holds {md_text(h['label'])} {md_text(shown)} "
                f"({h['grade']}, {md_text(h['how'])})"
            )
        for r in a["refs"]:
            lines.append(f"- Reference {md_text(r)} (not a value)")
        for r in a["risks"]:
            lines.append(f"- **Risk ({r['kind']}):** {md_text(r['text'])}")
        lines.append("")
    return "\n".join(lines)


def write(data: dict[str, Any], out: Path) -> tuple[Path, Path]:
    out.mkdir(parents=True, exist_ok=True)
    body = json.dumps(data, indent=1) + "\n"
    md = render_md(data)
    for text, name in ((body, AGENTS_FILE), (md, "agents.md")):
        check_no_secrets(text, name)  # 27.4: no agent file may hold a secret
    js, mdp = out / AGENTS_FILE, out / "agents.md"
    js.write_text(body, encoding="utf-8", newline="\n")
    mdp.write_text(md, encoding="utf-8", newline="\n")
    return js, mdp


def read(folder: Path) -> dict[str, Any]:
    path = folder / AGENTS_FILE if folder.is_dir() else folder
    data: dict[str, Any] = json.loads(path.read_text("utf-8"))
    if data.get("kind") != "agents":
        raise ValueError(f"{path.name}: not an agents inventory (reflex agents inventory).")
    return data


__all__ = [
    "Markers",
    "UnsafeFixture",
    "inventory",
    "read",
    "read_inventory",
    "read_markers",
    "read_reach",
    "write",
]
