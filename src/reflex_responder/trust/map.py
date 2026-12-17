"""Every role and application a GitHub token can mint into (BUILD_PLAN 29.2, goals 1 and 2).

Inputs, all files:

- AWS: ``aws iam get-account-authorization-details --filter Role`` (``RoleDetailList``). A
  statement allowing ``sts:AssumeRoleWithWebIdentity`` to the OIDC provider
  ``token.actions.githubusercontent.com`` is a GitHub trust. Other federated trusts are
  listed, not graded.
- Entra: applications with their federated identity credentials, as ``{"value": [{"appId",
  "displayName", "federatedIdentityCredentials": [...]}]}`` (docs/trust.md builds it).
- Repositories (optional): the owner's repositories as GitHub's REST API returns them
  (``full_name``, ``id``, ``owner.id``, ``visibility``, ``default_branch``).
- CloudTrail and Entra sign-ins (optional): the exchanges each trust has seen.

Each GitHub trust gets a **reach** (``any``, ``owner``, ``repo``, ``unknown`` or ``exact``)
and **flags**: ``pull-request``, ``by-name``, ``dangling``, ``no-aud``, ``wildcard``. The
narrowed condition it prints only removes reach: every subject it allows, the trust already
allowed (tests/test_trust_map.py proves it for every fixture).
"""

from __future__ import annotations

import json
import re
import urllib.parse
from collections import defaultdict
from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path
from typing import Any

from reflex_responder import __version__
from reflex_responder.sanitize import check_no_secrets
from reflex_responder.text import defanged, md_text
from reflex_responder.trust import github as gh
from reflex_responder.trust.exchanges import Exchange

SCHEMA = 1
MAP_FILE = "trust.json"
ACTION = "sts:AssumeRoleWithWebIdentity"
AWS_AUDIENCE = "sts.amazonaws.com"
ENTRA_AUDIENCE = "api://AzureADTokenExchange"
FAILS = {gh.ANY, gh.OWNER}
FAIL_FLAGS = {"pull-request", "dangling"}
WARN_FLAGS = {"by-name", "no-aud", "wildcard"}

GAPS = {
    "entra": "no Entra federated credentials: applications are not mapped",
    "repos": "no repository inventory: which repositories a pattern reaches, and names that no "
    "longer exist, are Unknown",
    "logs": "no CloudTrail or Entra sign-ins: who has minted through each trust is Unknown",
}


def _obj(v: object) -> dict[str, Any]:
    return v if isinstance(v, dict) else {}


def _strs(v: object) -> list[str]:
    if isinstance(v, str):
        return [v]
    return [str(x) for x in v] if isinstance(v, list) else []


# -- Inventory ---------------------------------------------------------------------------


@dataclass(frozen=True)
class Repo:
    full_name: str
    id: str
    owner_id: str | None
    public: bool
    default_branch: str


class Inventory:
    def __init__(self, repos: list[Repo]) -> None:
        self.repos = repos
        self.by_name = {r.full_name.lower(): r for r in repos}
        self.by_id = {r.id: r for r in repos}
        self.owners = {r.full_name.split("/", 1)[0].lower() for r in repos}

    def find(self, p: gh.Parts) -> Repo | None:
        if p.repo_id:
            return self.by_id.get(p.repo_id)
        return self.by_name.get(p.full_name.lower())

    def matching(self, pattern: str | None) -> list[Repo]:
        """Repositories a ``sub`` pattern could name, by owner and repository."""
        if gh.reach(pattern) == gh.ANY:
            return list(self.repos)
        p = gh.parts(pattern or "")
        if p is None:
            return []
        owner, repo = gh.glob(p.owner_name.lower()), gh.glob(p.repo_name.lower())
        return [
            r
            for r in self.repos
            if owner.fullmatch(r.full_name.split("/", 1)[0].lower())
            and repo.fullmatch(r.full_name.split("/", 1)[1].lower())
        ]


def read_inventory(path: Path) -> Inventory:
    text = path.read_text("utf-8")
    try:
        data: Any = json.loads(text)
    except json.JSONDecodeError:
        data = [json.loads(line) for line in text.splitlines() if line.strip()]
    if isinstance(data, dict):
        data = data.get("repositories", [])
    rows = data if isinstance(data, list) else []
    repos = []
    for r in rows:
        if not isinstance(r, dict) or not r.get("full_name") or r.get("id") is None:
            continue
        owner = _obj(r.get("owner"))
        repos.append(
            Repo(
                full_name=str(r["full_name"]),
                id=str(r["id"]),
                owner_id=str(owner["id"]) if owner.get("id") is not None else None,
                public=r.get("visibility") == "public" or r.get("private") is False,
                default_branch=str(r.get("default_branch") or "main"),
            )
        )
    if not repos:
        raise ValueError(f"{path.name}: no repositories with full_name and id (see docs/trust.md).")
    return Inventory(repos)


# -- Conditions --------------------------------------------------------------------------


@dataclass
class Conditions:
    """What a statement's ``Condition`` says about GitHub's claims. Values under one key are
    ORed; keys and operators are ANDed."""

    sub: list[tuple[str, bool]] | None = None  # (pattern, is_glob); None: no sub condition
    aud: list[str] = field(default_factory=list)
    repository_id: list[str] = field(default_factory=list)
    repository_owner_id: list[str] = field(default_factory=list)
    negative: bool = False  # a StringNot… condition on a GitHub claim: it only narrows


def _operator(name: str) -> str:
    base = name.split(":", 1)[1] if ":" in name else name
    return base.removesuffix("IfExists")


def conditions(cond: object) -> Conditions:
    out = Conditions()
    for op, block in _obj(cond).items():
        base = _operator(str(op))
        for key, value in _obj(block).items():
            key_l = str(key).lower()
            if not key_l.startswith(gh.KEY):
                continue
            claim = key_l[len(gh.KEY) :]
            if base.startswith("StringNot"):
                out.negative = True
                continue
            if not base.startswith("String"):
                continue
            is_glob = base.startswith("StringLike")
            values = _strs(value)
            if claim == "sub":
                out.sub = (out.sub or []) + [(v, is_glob) for v in values]
            elif claim == "aud":
                out.aud += values
            elif claim == "repository_id" and not is_glob:
                out.repository_id += values
            elif claim == "repository_owner_id" and not is_glob:
                out.repository_owner_id += values
    return out


def _patterns(c: Conditions) -> list[str | None]:
    if c.sub is None:
        return [None]
    # StringEquals compares literally: a * in it is a character, not a wildcard, and no
    # GitHub subject contains one, so such a value matches nothing and is dropped.
    return [p for p, is_glob in c.sub if is_glob or not gh.wild(p)]


# -- Grading -----------------------------------------------------------------------------


def grade(
    patterns: list[str | None],
    *,
    repo_pins: list[str],
    owner_pins: list[str],
    inventory: Inventory | None,
) -> tuple[str, list[str], list[dict[str, Any]]]:
    reaches = []
    flags: set[str] = set()
    subjects = []
    for pattern in patterns:
        r = gh.reach(pattern)
        # Pinned IDs cap the reach: only those repositories, or that owner.
        if repo_pins and r in (gh.ANY, gh.OWNER):
            r = gh.REPO
        elif owner_pins and r == gh.ANY:
            r = gh.OWNER
        reaches.append(r)
        if gh.accepts_pull_requests(pattern):
            flags.add("pull-request")
        p = gh.parts(pattern or "")
        if p is not None and r != gh.ANY:
            owner_named = p.owner_id is None and not owner_pins
            repo_named = p.repo_id is None and not repo_pins
            if (r == gh.OWNER and owner_named) or (r in (gh.REPO, gh.EXACT) and repo_named):
                flags.add("by-name")
        row: dict[str, Any] = {"pattern": pattern, "reach": r, "repos": None}
        if inventory is not None:
            matched = inventory.matching(pattern)
            row["repos"] = len(matched)
            row["public_repos"] = sum(m.public for m in matched)
            if p is not None and not gh.wild(p.repo) and not gh.wild(p.owner):
                if p.owner_name.lower() not in inventory.owners:
                    row["note"] = "names an owner the inventory doesn't list"
                elif inventory.find(p) is None:
                    flags.add("dangling")
                    row["note"] = (
                        "names a repository that doesn't exist: anyone who takes the name can mint"
                    )
        subjects.append(row)
    return gh.widest(reaches), sorted(flags), subjects


# -- AWS ---------------------------------------------------------------------------------


def _policy(doc: object) -> dict[str, Any]:
    if isinstance(doc, str):  # the API URL-encodes it; the CLI decodes it
        doc = json.loads(urllib.parse.unquote(doc))
    return _obj(doc)


def _action_matches(actions: list[str]) -> bool:
    return any(gh.glob(a.lower()).fullmatch(ACTION.lower()) for a in actions)


def aws_trusts(
    auth: dict[str, Any], inventory: Inventory | None
) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    rows = auth.get("RoleDetailList")
    if not isinstance(rows, list):
        raise ValueError("not an IAM authorization details export (RoleDetailList is missing).")
    trusts, other = [], []
    for role in rows:
        if not isinstance(role, dict) or not role.get("Arn"):
            continue
        arn = str(role["Arn"])
        grants = [
            str(p.get("PolicyName"))
            for p in role.get("AttachedManagedPolicies") or []
            if isinstance(p, dict)
        ] + [
            str(p.get("PolicyName"))
            for p in role.get("RolePolicyList") or []
            if isinstance(p, dict)
        ]
        doc = _policy(role.get("AssumeRolePolicyDocument"))
        for n, st in enumerate(_policy_statements(doc)):
            if st.get("Effect") != "Allow" or not _action_matches(_strs(st.get("Action"))):
                continue
            for fed in _strs(_obj(st.get("Principal")).get("Federated")):
                if not fed.endswith("oidc-provider/" + gh.ISSUER_HOST):
                    other.append({"target": arn, "name": role.get("RoleName"), "provider": fed})
                    continue
                c = conditions(st.get("Condition"))
                reach, flags, subjects = grade(
                    _patterns(c),
                    repo_pins=c.repository_id,
                    owner_pins=c.repository_owner_id,
                    inventory=inventory,
                )
                if not c.aud:
                    flags = sorted({*flags, "no-aud"})
                trusts.append(
                    {
                        "id": f"aws:{arn}" + (f"#{n}" if n else ""),
                        "provider": "aws",
                        "target": arn,
                        "name": str(role.get("RoleName") or arn.rsplit("/", 1)[-1]),
                        "grants": grants,
                        "subjects": subjects,
                        "audiences": c.aud,
                        "pins": {
                            "repository_id": c.repository_id,
                            "repository_owner_id": c.repository_owner_id,
                        },
                        "reach": reach,
                        "flags": flags,
                    }
                )
    return trusts, other


def _policy_statements(doc: dict[str, Any]) -> list[dict[str, Any]]:
    st = doc.get("Statement")
    if isinstance(st, dict):
        return [st]
    return [s for s in st if isinstance(s, dict)] if isinstance(st, list) else []


# -- Entra -------------------------------------------------------------------------------

# Flexible federated identity credentials (preview): claims['sub'] matches 'repo:o/r:*' and
# claims['repository_id'] eq '123'. TODO(verify): the expression grammar against
# learn.microsoft.com/entra/workload-id/workload-identities-flexible-federated-identity-credentials
_CLAIM = re.compile(r"claims\[\s*'([a-z_]+)'\s*\]\s+(matches|eq)\s+'([^']*)'", re.IGNORECASE)


def entra_trusts(
    data: object, inventory: Inventory | None
) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    apps = _obj(data).get("value") if isinstance(data, dict) else data
    if not isinstance(apps, list):
        raise ValueError("not an Entra applications export (see docs/trust.md).")
    trusts, other = [], []
    for app in apps:
        if not isinstance(app, dict) or not app.get("appId"):
            continue
        app_id = str(app["appId"])
        for fic in app.get("federatedIdentityCredentials") or []:
            if not isinstance(fic, dict):
                continue
            issuer = str(fic.get("issuer") or "")
            name = f"{app.get('displayName') or app_id} / {fic.get('name') or fic.get('id')}"
            if issuer.rstrip("/") != gh.ISSUER:
                other.append({"target": app_id, "name": name, "provider": issuer})
                continue
            flags: set[str] = set()
            expr = _obj(fic.get("claimsMatchingExpression")).get("value")
            repo_pins: list[str] = []
            owner_pins: list[str] = []
            if expr:
                patterns: list[str | None] = []
                for claim, op, value in _CLAIM.findall(str(expr)):
                    claim = claim.lower()
                    if claim == "sub":
                        patterns.append(value)
                        if op.lower() == "matches" and gh.wild(value):
                            flags.add("wildcard")
                    elif claim == "repository_id":
                        repo_pins.append(value)
                    elif claim == "repository_owner_id":
                        owner_pins.append(value)
                if not patterns:
                    patterns = [None]
            else:
                patterns = [str(fic.get("subject") or "")]
            reach, more, subjects = grade(
                patterns, repo_pins=repo_pins, owner_pins=owner_pins, inventory=inventory
            )
            trusts.append(
                {
                    "id": f"entra:{app_id}:{fic.get('id') or fic.get('name')}",
                    "provider": "entra",
                    "target": app_id,
                    "credential_id": str(fic.get("id") or ""),
                    "name": name,
                    "grants": [],
                    "subjects": subjects,
                    "audiences": _strs(fic.get("audiences")),
                    "pins": {"repository_id": repo_pins, "repository_owner_id": owner_pins},
                    "expression": str(expr) if expr else None,
                    "reach": reach,
                    "flags": sorted(flags | set(more)),
                }
            )
    return trusts, other


# -- Seen and narrowed -------------------------------------------------------------------


def _seen(trust: dict[str, Any], exchanges: list[Exchange]) -> list[dict[str, Any]]:
    mine = [
        x
        for x in exchanges
        if x.provider == trust["provider"]
        and x.target == trust["target"]
        and ((x.provider == "aws" and x.github) or x.credential_id == trust.get("credential_id"))
    ]
    by: dict[str, list[Exchange]] = defaultdict(list)
    for x in mine:
        by[x.subject or "(not logged)"].append(x)
    return [
        {
            "subject": defanged(subject),
            "exchanges": sum(not x.refused for x in xs),
            "refused": sum(x.refused for x in xs),
            "first": min((x.at for x in xs if not x.refused), default=None),
            "last": max(x.at for x in xs).isoformat(),
            "networks": sorted({x.ip for x in xs if x.ip}),
        }
        for subject, xs in sorted(by.items())
    ]


def _allowed(trust: dict[str, Any], subject: str) -> bool:
    for row in trust["subjects"]:
        pattern = row["pattern"]
        if pattern is None or gh.allows(pattern, subject):
            return True
    return False


def narrowed(
    trust: dict[str, Any], inventory: Inventory | None, before: datetime | None = None
) -> dict[str, Any]:
    """The narrowest trust that keeps what deploys today: exact subjects the trust already
    allows (seen in the logs, or named exactly), no pull requests, pinned to repository IDs
    when the inventory gives them. With ``before`` (an incident's start), a subject first seen
    after it isn't kept: it may be the attacker's. Placeholders in capitals are for a person
    to fill in."""
    keep: list[str] = []
    for s in trust.get("seen", []):
        subj = s["subject"]
        exact = gh.reach(subj) == gh.EXACT and not gh.is_pull_request(subj)
        early = before is None or (s["first"] is not None and s["first"] < before)
        if s["exchanges"] and early and exact and _allowed(trust, subj) and subj not in keep:
            keep.append(subj)
    for row in trust["subjects"]:
        pat = row["pattern"]
        gone = str(row.get("note") or "").startswith("names a repository")
        exact = bool(pat) and row["reach"] == gh.EXACT and not gh.is_pull_request(pat)
        if exact and not gone and pat not in keep:
            keep.append(pat)
    todo = []
    if not keep:
        for row in trust["subjects"]:
            p = gh.parts(row["pattern"] or "")
            if row["reach"] == gh.REPO and p is not None:
                repo = inventory.find(p) if inventory else None
                branch = repo.default_branch if repo else "main"
                guess = f"repo:{p.owner}/{p.repo}:ref:refs/heads/{branch}"
                if gh.allows(row["pattern"], guess):
                    keep.append(guess)
                    todo.append(f"check that {guess} is the branch that deploys")
        if not keep and any(
            str(row.get("note") or "").startswith("names a repository") for row in trust["subjects"]
        ):
            todo.append(
                "delete this trust: the repository it names no longer exists, and whoever takes "
                "the name can mint"
            )
        elif not keep:
            todo.append("name the repositories and branches that deploy: nothing exact was seen")
    ids = []
    if inventory is not None:
        split = [gh.parts(s) for s in keep]
        found = [inventory.find(p) if p else None for p in split]
        if found and all(found):
            ids = sorted({r.id for r in found if r})
    out: dict[str, Any] = {"subjects": keep, "repository_id": ids, "todo": todo}
    if not keep:
        out["condition" if trust["provider"] == "aws" else "credentials"] = None
    elif trust["provider"] == "aws":
        aud = [a for a in trust["audiences"] if not gh.wild(a)] or [AWS_AUDIENCE]
        block: dict[str, Any] = {
            gh.KEY + "aud": aud[0] if len(aud) == 1 else aud,
            gh.KEY + "sub": keep[0] if len(keep) == 1 else keep,
        }
        if ids:
            block[gh.KEY + "repository_id"] = ids[0] if len(ids) == 1 else ids
        out["condition"] = {"StringEquals": block}
    else:
        out["credentials"] = [
            {
                "name": f"github-{i + 1}",
                "issuer": gh.ISSUER,
                "subject": s,
                "audiences": [ENTRA_AUDIENCE],
            }
            for i, s in enumerate(keep)
        ]
    return out


def failing(trust: dict[str, Any]) -> list[str]:
    out = []
    if trust["reach"] in FAILS:
        wide = (
            "any repository on GitHub"
            if trust["reach"] == gh.ANY
            else "every repository of an owner"
        )
        out.append(f"open to {wide}")
    for f in sorted(FAIL_FLAGS & set(trust["flags"])):
        out.append(FLAG_TEXT[f])
    return out


def warnings(trust: dict[str, Any]) -> list[str]:
    out = [FLAG_TEXT[f] for f in sorted(WARN_FLAGS & set(trust["flags"]))]
    if trust["reach"] == gh.UNKNOWN:
        out.append("a subject Reflex can't parse (customised?): graded Unknown, not benign")
    elif trust["reach"] == gh.REPO:
        out.append("any branch, tag or environment of the repository can mint")
    return out


FLAG_TEXT = {
    "pull-request": "accepts pull request runs",
    "dangling": "names a repository that no longer exists",
    "by-name": "names repositories by name, not ID: a recycled name inherits it",
    "no-aud": "no audience condition",
    "wildcard": "a wildcard in a flexible credential",
}


# -- The map -----------------------------------------------------------------------------


def build(
    *,
    aws: dict[str, Any] | None,
    entra: object | None,
    inventory: Inventory | None,
    exchanges: list[Exchange] | None,
    before: datetime | None = None,
) -> dict[str, Any]:
    trusts: list[dict[str, Any]] = []
    other: list[dict[str, Any]] = []
    gaps = []
    if aws is not None:
        found, rest = aws_trusts(aws, inventory)
        trusts += found
        other += rest
    if entra is not None:
        found, rest = entra_trusts(entra, inventory)
        trusts += found
        other += rest
    else:
        gaps.append(GAPS["entra"])
    if inventory is None:
        gaps.append(GAPS["repos"])
    if exchanges is None:
        gaps.append(GAPS["logs"])
    for t in trusts:
        t["name"] = defanged(t["name"])
        t["seen"] = _seen(t, exchanges or [])
        t["narrowed"] = narrowed(t, inventory, before)
        for s in t["seen"]:
            s["first"] = s["first"].isoformat() if s["first"] else None
        t["fails"] = failing(t)
        t["warns"] = warnings(t)
    for o in other:
        o["name"] = defanged(o["name"])
        o["provider"] = defanged(o["provider"])
    return {
        "kind": "trust-map",
        "schema": SCHEMA,
        "reflex": __version__,
        "trusts": trusts,
        "other": other,
        "gaps": gaps,
    }


def render_md(data: dict[str, Any]) -> str:
    lines = [
        "# What GitHub can mint into",
        "",
        f"Reflex {data['reflex']}. Read from exports: nothing was changed.",
        "",
    ]
    for gap in data["gaps"]:
        lines.append(f"- Gap: {md_text(gap)}")
    if data["gaps"]:
        lines.append("")
    lines += ["| Trust | Reach | Fails | Warns | Minted by |", "|---|---|---|---|---|"]
    for t in data["trusts"]:
        seen = ", ".join(md_text(s["subject"]) for s in t["seen"][:3]) or "nothing seen"
        lines.append(
            f"| {md_text(t['name'])} ({t['provider']}) | {t['reach']} | "
            f"{md_text('; '.join(t['fails']) or '-')} | {md_text('; '.join(t['warns']) or '-')} "
            f"| {seen} |"
        )
    for t in data["trusts"]:
        if not (t["fails"] or t["warns"]):
            continue
        lines += ["", f"## {md_text(t['name'])}", ""]
        for row in t["subjects"]:
            reached = "" if row["repos"] is None else f", {row['repos']} repositories"
            lines.append(
                f"- `{md_text(row['pattern'] or '(no sub condition)')}`: {row['reach']}{reached}"
            )
        n = t["narrowed"]
        fix = n.get("condition") or n.get("credentials")
        if fix:
            lines += ["", "The narrowed trust, for a person to apply:", "", "```json"]
            lines += [json.dumps(fix, indent=2), "```"]
        for todo in n["todo"]:
            lines.append(f"- To do: {md_text(todo)}")
    if data["other"]:
        lines += ["", "## Other federated trusts (listed, not graded)", ""]
        lines += [f"- {md_text(o['name'])}: {md_text(o['provider'])}" for o in data["other"]]
    return "\n".join(lines) + "\n"


def write(data: dict[str, Any], out: Path) -> tuple[Path, Path]:
    out.mkdir(parents=True, exist_ok=True)
    body = json.dumps(data, indent=2) + "\n"
    md = render_md(data)
    for text, name in ((body, MAP_FILE), (md, "trust.md")):
        check_no_secrets(text, name)
    js, mdp = out / MAP_FILE, out / "trust.md"
    js.write_text(body, encoding="utf-8", newline="\n")
    mdp.write_text(md, encoding="utf-8", newline="\n")
    return js, mdp


def read(folder: Path) -> dict[str, Any]:
    path = folder / MAP_FILE if folder.is_dir() else folder
    data = json.loads(path.read_text("utf-8"))
    if not isinstance(data, dict) or data.get("kind") != "trust-map":
        raise ValueError(f"{path.name}: not written by reflex trust map.")
    return data


__all__ = [
    "Inventory",
    "aws_trusts",
    "build",
    "conditions",
    "entra_trusts",
    "failing",
    "narrowed",
    "read",
    "read_inventory",
    "render_md",
    "warnings",
    "write",
]
