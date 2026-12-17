"""Scope an outbreak (BUILD_PLAN 25.2, goal 1): from an IOC and the operator's exports to the
credentials a poisoned action or package could have read.

What a compromised runner exposes follows GitHub's guidance on compromised runners: secrets a
workflow doesn't reference are scrubbed, but "the GITHUB_TOKEN and any referenced secrets can be
harvested". TODO(verify): re-read docs.github.com, "Compromised runners", before each release.

Grades, as everywhere in Reflex:
- **Confirmed:** the job ran in the window with the bad code (a bad commit, a tag the IOC lists
  as moved, a lockfile holding a bad version), the workflow read is the one at the run's commit,
  and the job references the secret.
- **Possible:** one link is not certain: a tag that may have been moved, no lockfile, a job with
  an ``if:`` that may have been skipped, a workflow read from today's snapshot rather than the
  run's commit, ``secrets: inherit``, or an AWS role the job could have assumed through OIDC.
- What wasn't given (no inventory, no trust policies, no runs) is a gap, named, never "nothing
  exposed".

Inputs are files the operator exports (docs/outbreak.md gives the commands). Nothing here calls
GitHub or AWS.
"""

from __future__ import annotations

import fnmatch
import hashlib
import json
import re
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import yaml
from pydantic import BaseModel, ConfigDict, Field, field_validator

from reflex_responder import __version__
from reflex_responder.sanitize import UnsafeFixture, check_no_secrets
from reflex_responder.text import defanged, md_text

SCHEMA = 1
CONFIRMED = "confirmed"
POSSIBLE = "possible"
_RANK = {CONFIRMED: 2, POSSIBLE: 1}
_SHA = re.compile(r"[0-9a-f]{40}")
_SECRET_REF = re.compile(
    r"secrets\s*(?:\.\s*([A-Za-z_][A-Za-z0-9_]*)|\[\s*['\"]([A-Za-z_][A-Za-z0-9_]*)['\"]\s*\])"
)
_ALL_SECRETS = re.compile(r"toJSON\s*\(\s*secrets\s*\)", re.I)
# Commands that install packages, by ecosystem. A job that runs one resolves dependencies.
INSTALLS = {
    "npm": re.compile(r"\b(?:npm\s+(?:ci|install|i)\b|yarn\b|pnpm\s+(?:install|i)\b|npx\b)"),
    "pypi": re.compile(r"\b(?:pip3?\s+install|uv\s+(?:sync|pip\s+install)|poetry\s+install)\b"),
}
OIDC = "token.actions.githubusercontent.com"
GITHUB_TOKEN = "GITHUB_TOKEN"  # noqa: S105 (a secret name, not a value)


# -- The IOC ------------------------------------------------------------------------------------


class Window(BaseModel):
    model_config = ConfigDict(extra="forbid", populate_by_name=True)

    start: datetime = Field(alias="from")
    end: datetime = Field(alias="to")

    def covers(self, t: datetime) -> bool:
        return self.start <= t <= self.end


class BadAction(BaseModel):
    model_config = ConfigDict(extra="forbid")

    uses: str  # owner/repo, or owner/repo/path
    bad: list[str] = Field(default_factory=list)  # full commit SHAs that ran the bad code
    moved_refs: list[str] = Field(default_factory=list)  # tags known to have pointed at them
    tags_moved: bool = False  # any other tag or branch may have pointed at them

    @field_validator("bad")
    @classmethod
    def _shas(cls, v: list[str]) -> list[str]:
        for sha in v:
            if not _SHA.fullmatch(sha):
                raise ValueError(f"bad commits must be full 40-character SHAs, not {sha!r}")
        return v


class BadPackage(BaseModel):
    model_config = ConfigDict(extra="forbid")

    ecosystem: str  # npm or pypi
    name: str
    versions: list[str]

    @field_validator("ecosystem")
    @classmethod
    def _eco(cls, v: str) -> str:
        if v not in INSTALLS:
            raise ValueError(f"ecosystem must be one of {sorted(INSTALLS)}")
        return v


class Ioc(BaseModel):
    model_config = ConfigDict(extra="forbid")

    name: str
    window: Window
    actions: list[BadAction] = Field(default_factory=list)
    packages: list[BadPackage] = Field(default_factory=list)


# -- The inventory ------------------------------------------------------------------------------


class Secret(BaseModel):
    """What one Actions secret holds. Never the value: a key ID or a fingerprint."""

    model_config = ConfigDict(extra="forbid")

    name: str
    scope: str = "repo"  # org, repo or environment
    repo: str | None = None
    environment: str | None = None
    visibility: str = "all"  # org secrets: all, private or selected
    repos: list[str] = Field(default_factory=list)  # org secrets with visibility: selected
    credential: str | None = None
    kind: str | None = None
    label: str | None = None
    stored_in: list[str] = Field(default_factory=list)
    # v5.0 E4: who owns the credential, so outbreak mode can contain it: the IAM user's ARN for
    # an AWS key, the app ID for an Entra secret.
    principal: str | None = None

    def available_to(self, repo: str, environment: str | None, private: bool = True) -> bool:
        if self.scope == "environment":
            return self.repo == repo and environment is not None and self.environment == environment
        if self.scope == "repo":
            return self.repo == repo
        if self.visibility == "selected":
            return repo in self.repos
        if self.visibility == "private":
            return private
        return True


class Inventory(BaseModel):
    model_config = ConfigDict(extra="forbid")

    secrets: list[Secret] = Field(default_factory=list)

    def resolve(self, name: str, repo: str, environment: str | None) -> Secret | None:
        """GitHub's precedence: an environment secret, then the repository's, then the org's."""
        order = {"environment": 0, "repo": 1, "org": 2}
        found = [s for s in self.secrets if s.name == name and s.available_to(repo, environment)]
        return min(found, key=lambda s: order.get(s.scope, 3)) if found else None

    def available(self, repo: str, environment: str | None) -> list[Secret]:
        names = sorted({s.name for s in self.secrets if s.available_to(repo, environment)})
        return [s for n in names if (s := self.resolve(n, repo, environment))]


# -- Workflows ----------------------------------------------------------------------------------


@dataclass
class Job:
    name: str
    uses: list[str]  # every `uses:` in its steps, and a reusable workflow it calls
    secrets: set[str]
    all_secrets: bool  # toJSON(secrets): every secret available to it
    inherit: bool  # calls a reusable workflow with secrets: inherit
    installs: set[str]  # ecosystems it installs from
    oidc: bool
    conditional: bool
    environment: str | None
    notes: list[str] = field(default_factory=list)


def _text(value: Any) -> str:
    # No key sorting: YAML reads a workflow's `on:` key as True, beside string keys.
    return json.dumps(value, default=str) if not isinstance(value, str) else value


def _permissions_oidc(perms: Any) -> bool | None:
    if perms == "write-all":
        return True
    if isinstance(perms, dict):
        return perms.get("id-token") == "write"
    return None


def parse_workflow(doc: Any, *, local: dict[str, Any] | None = None) -> list[Job]:
    """The jobs of one workflow file. ``local`` holds the repository's other workflow files by
    path, to follow a reusable workflow it calls (one level)."""
    if not isinstance(doc, dict):
        return []
    jobs = doc.get("jobs")
    if not isinstance(jobs, dict):
        return []
    top_oidc = _permissions_oidc(doc.get("permissions"))
    out = []
    for name, job in jobs.items():
        if not isinstance(job, dict):
            continue
        text = _text(job)
        uses: list[str] = []
        notes: list[str] = []
        for step in job.get("steps") or []:
            if isinstance(step, dict) and isinstance(step.get("uses"), str):
                uses.append(step["uses"])
        inherit = False
        called = job.get("uses")
        if isinstance(called, str):
            uses.append(called)
            inherit = job.get("secrets") == "inherit"
            if called.startswith("./") and local is not None:
                inner = local.get(called[2:].split("@", 1)[0])
                for j in parse_workflow(inner):
                    uses += j.uses
                    text += _text(inner)
            elif not called.startswith("./"):
                notes.append(
                    f"calls a reusable workflow from another repository ({called}): not followed"
                )
        env = job.get("environment")
        environment = env.get("name") if isinstance(env, dict) else env
        job_oidc = _permissions_oidc(job.get("permissions"))
        installs = {eco for eco, rx in INSTALLS.items() if rx.search(text)}
        out.append(
            Job(
                name=str(name),
                uses=uses,
                secrets={a or b for a, b in _SECRET_REF.findall(text)},
                all_secrets=bool(_ALL_SECRETS.search(text)),
                inherit=inherit,
                installs=installs,
                oidc=bool(job_oidc if job_oidc is not None else top_oidc),
                conditional="if" in job,
                environment=str(environment) if environment else None,
                notes=notes,
            )
        )
    return out


# -- Matching the IOC ---------------------------------------------------------------------------


@dataclass(frozen=True)
class Hit:
    grade: str
    why: str


def _split_uses(uses: str) -> tuple[str, str]:
    path, _, ref = uses.partition("@")
    return path.lower(), ref


def action_hit(uses: str, bad: BadAction) -> Hit | None:
    path, ref = _split_uses(uses)
    want = bad.uses.lower()
    if not (path == want or path.startswith(want + "/")):
        return None
    if _SHA.fullmatch(ref):
        if ref in bad.bad:
            return Hit(CONFIRMED, f"uses {bad.uses} at bad commit {ref[:12]}")
        return None  # pinned to a commit the IOC doesn't list
    if ref in bad.moved_refs:
        return Hit(CONFIRMED, f"uses {bad.uses}@{ref}, a ref the IOC lists as moved")
    if bad.tags_moved:
        return Hit(POSSIBLE, f"uses {bad.uses}@{ref}, a tag or branch that may have been moved")
    return None


def lockfile_versions(folder: Path | None, ecosystem: str, name: str) -> set[str] | None:
    """Versions of ``name`` the repository's lockfiles hold; None when there is no lockfile."""
    if folder is None or not folder.is_dir():
        return None
    files = {
        "npm": ("package-lock.json", "npm-shrinkwrap.json", "yarn.lock", "pnpm-lock.yaml"),
        "pypi": ("requirements.txt", "uv.lock", "poetry.lock", "Pipfile.lock"),
    }[ecosystem]
    found: set[str] = set()
    seen = False
    for fname in files:
        p = folder / fname
        if not p.is_file():
            continue
        seen = True
        text = p.read_text("utf-8", errors="replace")
        if fname.endswith(".json"):
            try:
                pkgs = json.loads(text).get("packages") or {}
            except (ValueError, AttributeError):
                pkgs = {}
            for key, info in pkgs.items():
                if key.endswith("node_modules/" + name) and isinstance(info, dict):
                    found.add(str(info.get("version")))
            continue
        q = re.escape(name)
        for rx in (
            rf"(?m)^{q}==([^\s;#]+)",  # requirements.txt
            rf'(?ms)^name = "{q}"\s*\nversion = "([^"]+)"',  # uv.lock, poetry.lock
            rf'(?m)^"?{q}@[^:\n]*:\s*\n\s+version:?\s+"?([^"\s]+)',  # yarn.lock
            rf"(?m)^\s+/?{q}[@/]([0-9][^:(\s]*)",  # pnpm-lock.yaml
        ):
            found.update(re.findall(rx, text))
    return found if seen else None


# -- Scoping ------------------------------------------------------------------------------------


@dataclass
class Via:
    repo: str
    workflow: str
    job: str
    run: str
    started: datetime
    grade: str
    why: str


@dataclass
class Exposure:
    key: str
    kind: str
    label: str
    secrets: set[str] = field(default_factory=set)
    stored_in: set[str] = field(default_factory=set)
    via: list[Via] = field(default_factory=list)
    expires: str | None = None
    note: str | None = None
    principal: str | None = None

    @property
    def grade(self) -> str:
        return max((v.grade for v in self.via), key=lambda g: _RANK[g])


def _when(run: dict[str, Any]) -> datetime | None:
    raw = run.get("run_started_at") or run.get("created_at")
    if not isinstance(raw, str):
        return None
    t = datetime.fromisoformat(raw.replace("Z", "+00:00"))
    return t if t.tzinfo else t.replace(tzinfo=UTC)


def load_runs(paths: list[Path]) -> list[dict[str, Any]]:
    """Workflow runs as GitHub's REST API lists them: a list, or ``{"workflow_runs": [...]}``,
    one file per repository or all in one. TODO(verify): the run object's ``path``,
    ``head_sha``, ``run_started_at`` and ``repository.full_name`` fields."""
    runs: list[dict[str, Any]] = []
    for p in paths:
        data = json.loads(p.read_text("utf-8"))
        items = data.get("workflow_runs", []) if isinstance(data, dict) else data
        runs += [r for r in items if isinstance(r, dict)]
    return runs


def _repo_of(run: dict[str, Any]) -> str | None:
    repo = run.get("repository")
    if isinstance(repo, dict) and isinstance(repo.get("full_name"), str):
        return str(repo["full_name"])
    return run.get("repo") if isinstance(run.get("repo"), str) else None


class Workflows:
    """Workflow files under ``DIR/<owner>/<repo>/``: at a run's commit in
    ``<sha>/.github/workflows/``, or today's snapshot in ``.github/workflows/``."""

    def __init__(self, root: Path) -> None:
        self.root = root
        self._cache: dict[Path, Any] = {}

    def _load(self, p: Path) -> Any:
        if p not in self._cache:
            self._cache[p] = yaml.safe_load(p.read_text("utf-8")) if p.is_file() else None
        return self._cache[p]

    def get(self, repo: str, sha: str | None, path: str) -> tuple[Any, dict[str, Any], bool]:
        """The workflow, its siblings by path, and whether it is the one at the run's commit."""
        for base, exact in ((self.root / repo / (sha or "-"), True), (self.root / repo, False)):
            p = base / path
            if p.is_file():
                siblings = {
                    q.relative_to(base).as_posix(): self._load(q)
                    for q in sorted((base / ".github" / "workflows").glob("*.y*ml"))
                }
                return self._load(p), siblings, exact
        return None, {}, False

    def count(self) -> int:
        return (
            sum(1 for _ in self.root.rglob(".github/workflows/*.y*ml")) if self.root.is_dir() else 0
        )


def subject_covers(pattern: str, repo: str) -> bool:
    """Whether an OIDC ``sub`` pattern (``repo:OWNER/REPO:...``, wildcards allowed) can match a
    token from ``repo``. Which ref or environment the job ran with isn't known, so any match on
    the repository counts."""
    if pattern == "*":
        return True
    if not pattern.startswith("repo:"):
        return False
    name = pattern[5:].split(":", 1)[0]
    return fnmatch.fnmatchcase(repo.lower(), name.lower())


def oidc_roles(trusts: list[dict[str, Any]], repo: str) -> list[tuple[str, str]]:
    """AWS roles whose trust policy accepts GitHub's OIDC tokens for ``repo``. Returns (ARN,
    note). TODO(verify): the trust condition keys in AWS's GitHub OIDC guide."""
    out = []
    for t in trusts:
        arn = str(t.get("arn") or t.get("Arn") or "")
        doc = t.get("trust") or t.get("AssumeRolePolicyDocument") or {}
        stmts = doc.get("Statement") or []
        for s in stmts if isinstance(stmts, list) else [stmts]:
            fed = (s.get("Principal") or {}).get("Federated") or ""
            if OIDC not in _text(fed) or s.get("Effect", "Allow") != "Allow":
                continue
            cond = s.get("Condition") or {}
            subs: list[str] = []
            for op in ("StringLike", "StringEquals", "ForAnyValue:StringLike"):
                v = (cond.get(op) or {}).get(f"{OIDC}:sub")
                subs += [v] if isinstance(v, str) else list(v or [])
            if not subs:
                out.append((arn, "its trust accepts any repository on GitHub"))
            elif any(subject_covers(sub, repo) for sub in subs):
                out.append((arn, "its trust accepts this repository's OIDC tokens"))
    return out


def scope(
    ioc: Ioc,
    *,
    workflows: Path | None,
    runs: list[dict[str, Any]] | None,
    inventory: Inventory | None,
    trusts: list[dict[str, Any]] | None,
    lockfiles: Path | None,
) -> dict[str, Any]:
    gaps: list[str] = []
    if workflows is None or not workflows.is_dir():
        gaps.append("no workflows given: no job could be checked")
    if runs is None:
        gaps.append("no workflow runs given: which jobs ran in the window is unknown")
    if inventory is None:
        gaps.append("no secret inventory: exposed secrets are named, not tied to credentials")
    if trusts is None:
        gaps.append("no AWS trust policies: roles reachable through OIDC are not listed")
    if ioc.packages and lockfiles is None:
        gaps.append("no lockfiles: a job that installs packages is Possible, not Confirmed")
    wf = Workflows(workflows) if workflows else None
    exposures: dict[str, Exposure] = {}
    affected: list[dict[str, Any]] = []
    notes: set[str] = set()
    missing: set[str] = set()

    def expose(key: str, kind: str, label: str, via: Via, **extra: Any) -> None:
        e = exposures.setdefault(key, Exposure(key, kind, label))
        e.via.append(via)
        for k, v in extra.items():
            if k == "secret":
                e.secrets.add(v)
            elif k == "stored_in":
                e.stored_in.update(v)
            else:
                setattr(e, k, v)

    for run in runs or []:
        started = _when(run)
        repo = _repo_of(run)
        path = run.get("path")
        if (
            started is None
            or repo is None
            or not isinstance(path, str)
            or not ioc.window.covers(started)
        ):
            continue
        if wf is None:
            continue
        path = path.split("@", 1)[0]
        doc, siblings, exact = wf.get(repo, run.get("head_sha"), path)
        if doc is None:
            missing.add(f"{repo}/{path}")
            continue
        for job in parse_workflow(doc, local=siblings):
            notes.update(f"{repo}: {n}" for n in job.notes)
            hits = [h for u in job.uses for b in ioc.actions if (h := action_hit(u, b))]
            for eco in job.installs:
                for pkg in (p for p in ioc.packages if p.ecosystem == eco):
                    have = lockfile_versions(lockfiles / repo if lockfiles else None, eco, pkg.name)
                    if have is None:
                        hits.append(
                            Hit(
                                POSSIBLE,
                                f"installs {eco} packages; no lockfile to show whether "
                                f"{pkg.name} {', '.join(pkg.versions)} was resolved",
                            )
                        )
                    elif bad := sorted(have & set(pkg.versions)):
                        hits.append(
                            Hit(CONFIRMED, f"its lockfile resolves {pkg.name} {', '.join(bad)}")
                        )
            if not hits:
                continue
            hit = max(hits, key=lambda h: _RANK[h.grade])
            grade, why = hit.grade, hit.why
            if not exact:
                grade, why = (
                    POSSIBLE,
                    why + "; workflow read from the snapshot, not the run's commit",
                )
            if job.conditional and grade == CONFIRMED:
                grade, why = POSSIBLE, why + "; the job has an if: and may have been skipped"
            run_id = str(run.get("id", "?"))
            affected.append(
                {
                    "repo": defanged(repo),
                    "workflow": defanged(path),
                    "job": defanged(job.name),
                    "run": run_id,
                    "started": started.isoformat(),
                    "grade": grade,
                    "why": defanged(why, 300),
                }
            )
            via = Via(repo, path, job.name, run_id, started, grade, why)
            # The job's own token: always readable from a compromised runner.
            expose(
                f"github-token:{repo}",
                "github_actions_token",
                f"GITHUB_TOKEN for {repo}",
                via,
                expires="when the job ends",
                note="short-lived: check what it did, nothing to rotate",
            )
            referenced = set(job.secrets) - {GITHUB_TOKEN}
            if job.all_secrets or job.inherit:
                every = inventory.available(repo, job.environment) if inventory else []
                g = grade if job.all_secrets else POSSIBLE
                how = (
                    "serialises every secret (toJSON(secrets))"
                    if job.all_secrets
                    else "passes secrets: inherit"
                )
                for s in every:
                    if s.name not in referenced:
                        _expose_secret(
                            expose,
                            s,
                            s.name,
                            repo,
                            Via(repo, path, job.name, run_id, started, g, f"{why}; it {how}"),
                        )
                if inventory is None:
                    gaps.append(
                        f"{repo}/{path} job {job.name} {how}: without an inventory, "
                        "which secrets is unknown"
                    )
            for name in sorted(referenced):
                found = inventory.resolve(name, repo, job.environment) if inventory else None
                _expose_secret(
                    expose,
                    found,
                    name,
                    repo,
                    Via(
                        repo,
                        path,
                        job.name,
                        run_id,
                        started,
                        grade,
                        f"{why}; it references secrets.{name}",
                    ),
                )
            if job.oidc:
                for arn, how in oidc_roles(trusts or [], repo):
                    expose(
                        f"aws-role:{arn}",
                        "aws_role",
                        arn,
                        Via(
                            repo,
                            path,
                            job.name,
                            run_id,
                            started,
                            POSSIBLE,
                            f"{why}; it may request an OIDC token, and {how}",
                        ),
                        note="a session minted during the job lasts until it expires",
                    )
    for m in sorted(missing):
        gaps.append(f"workflow {m} ran in the window but wasn't given")
    rows = sorted(exposures.values(), key=lambda e: (-_RANK[e.grade], e.kind, e.label))
    return {
        "schema": SCHEMA,
        "reflex_version": __version__,
        "ioc": {
            "name": defanged(ioc.name),
            "from": ioc.window.start.isoformat(),
            "to": ioc.window.end.isoformat(),
        },
        "inputs": {
            "workflows": wf.count() if wf else 0,
            "runs": len(runs or []),
            "inventory": inventory is not None,
            "trusts": trusts is not None,
            "lockfiles": lockfiles is not None,
        },
        "gaps": sorted(set(gaps)),
        "notes": sorted(notes),
        "affected": affected,
        "exposures": [_row(e) for e in rows],
    }


def _expose_secret(expose: Any, s: Secret | None, name: str, repo: str, via: Via) -> None:
    if s is None:
        expose(
            f"secret:{repo}:{name}",
            "unknown",
            f"secrets.{name} in {repo} (not in the inventory)",
            via,
            secret=f"{repo}:{name}",
        )
        return
    where = s.repo if s.scope != "org" else "org"
    key = s.credential or f"secret:{s.scope}:{where}:{s.environment or ''}:{s.name}"
    expose(
        key,
        s.kind or "unknown",
        s.label or f"secrets.{s.name}",
        via,
        secret=f"{s.scope}:{where}{':' + s.environment if s.environment else ''}:{s.name}",
        stored_in=s.stored_in,
        **({"principal": s.principal} if s.principal else {}),
    )


def exposure_id(key: str) -> str:
    return "RFX-E-" + hashlib.sha256(key.encode()).hexdigest()[:10]


def _row(e: Exposure) -> dict[str, Any]:
    vias = sorted(e.via, key=lambda v: (v.started, v.repo, v.job))
    return {
        "id": exposure_id(e.key),
        "credential": e.key,
        "kind": e.kind,
        "label": defanged(e.label),
        "grade": e.grade,
        "first_exposed": vias[0].started.isoformat(),
        "last_exposed": vias[-1].started.isoformat(),
        "secrets": sorted(e.secrets),
        "stored_in": sorted(e.stored_in),
        "expires": e.expires,
        "note": e.note,
        "principal": e.principal,
        "via": [
            {
                "repo": defanged(v.repo),
                "workflow": defanged(v.workflow),
                "job": defanged(v.job),
                "run": defanged(v.run),
                "started": v.started.isoformat(),
                "grade": v.grade,
                "why": defanged(v.why, 300),
            }
            for v in vias
        ],
    }


# -- Reading inputs and writing -----------------------------------------------------------------


def read_ioc(path: Path) -> Ioc:
    return Ioc.model_validate(yaml.safe_load(path.read_text("utf-8")))


def read_inventory(path: Path) -> Inventory:
    text = path.read_text("utf-8")
    try:
        check_no_secrets(text, str(path))
    except UnsafeFixture as e:
        raise ValueError(
            f"{path} looks like it holds a secret value. Keep only key IDs or fingerprints "
            "(sha256:...) in the inventory; treat that value as exposed too."
        ) from e
    return Inventory.model_validate(yaml.safe_load(text) or {})


def read_trusts(path: Path) -> list[dict[str, Any]]:
    data = json.loads(path.read_text("utf-8"))
    items = data.get("Roles", data) if isinstance(data, dict) else data
    out = []
    for r in items if isinstance(items, list) else []:
        if isinstance(r, dict):
            doc = r.get("AssumeRolePolicyDocument") or r.get("trust")
            if isinstance(doc, str):
                doc = json.loads(doc)
            out.append({"arn": r.get("Arn") or r.get("arn"), "trust": doc})
    return out


def render_md(data: dict[str, Any]) -> str:
    ex = data["exposures"]
    confirmed = sum(1 for e in ex if e["grade"] == CONFIRMED)
    lines = [
        f"# Outbreak scope: {md_text(data['ioc']['name'])}",
        "",
        f"Window {data['ioc']['from']} to {data['ioc']['to']}. "
        f"{len(data['affected'])} affected job run(s); {len(ex)} exposed credential(s), "
        f"{confirmed} Confirmed and {len(ex) - confirmed} Possible.",
        "",
    ]
    if data["gaps"]:
        lines += ["## Gaps", "", *[f"- {md_text(g, 300)}" for g in data["gaps"]], ""]
    lines += [
        "## Exposed",
        "",
        "| ID | Credential | Kind | Grade | First exposed | Where |",
        "|---|---|---|---|---|---|",
    ]
    for e in ex:
        where = ", ".join(sorted({f"{v['repo']} ({v['job']})" for v in e["via"]}))
        lines.append(
            f"| {e['id']} | {md_text(e['label'])} | {e['kind']} | {e['grade'].capitalize()} "
            f"| {e['first_exposed']} | {md_text(where, 300)} |"
        )
    lines += ["", "## Why", ""]
    for e in ex:
        lines.append(f"- **{e['id']}** {md_text(e['label'])}")
        for v in e["via"][:5]:
            lines.append(
                f"  - {md_text(v['repo'])} job {md_text(v['job'])}, run {md_text(v['run'])} "
                f"({v['grade'].capitalize()}): {md_text(v['why'], 300)}"
            )
        if len(e["via"]) > 5:
            lines.append(f"  - and {len(e['via']) - 5} more run(s): see exposure.json")
        if e.get("note"):
            lines.append(f"  - Note: {md_text(e['note'])}")
    if data["notes"]:
        lines += ["", "## Not followed", "", *[f"- {md_text(n, 300)}" for n in data["notes"]]]
    lines.append("")
    return "\n".join(lines)


def write(data: dict[str, Any], out: Path) -> tuple[Path, Path]:
    out.mkdir(parents=True, exist_ok=True)
    js, md = out / "exposure.json", out / "exposure.md"
    js.write_text(json.dumps(data, indent=2) + "\n", encoding="utf-8", newline="\n")
    md.write_text(render_md(data), encoding="utf-8", newline="\n")
    return js, md
