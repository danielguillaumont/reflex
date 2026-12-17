"""The trust race (BUILD_PLAN 29.2 goal 5): GitHub trusts at mixed reach, three ways in, four
responses. Simulated: the org, its roles and the attackers are made up, and nothing leaves this
machine.

Minutes over three days. The race works above the logs: when the new-subject and off-runner
alerts fire is
assumed from the rules they implement, not detected. Every race replays from its seed, and
every contender meets the same org, the same deploys and the same attacker.
"""

from __future__ import annotations

import hashlib
import json
import random
from dataclasses import dataclass, field
from typing import Any

from reflex_responder.sense.detectors import subject_grade
from reflex_responder.trust import github as gh

SCHEMA = 1
HOUR = 60
DAY = 24 * HOUR
HORIZON = 3 * DAY
TICK = 5

ORG = "example-org"
OLD = "old-example"  # the owner's name before a rename: free for anyone to register
SESSION = HOUR  # a role session lasts an hour (the default maximum)
RENEW = HOUR  # a workflow the attacker runs mints again every hour
RESCRAPE = 3 * HOUR  # the attacker's pull request runs again
ATTACK_AT = (6 * HOUR, 24 * HOUR)
FOOTHOLD_P = 0.5  # per role reached
FOOTHOLD_AFTER = (20, 120)
FOOTHOLDS = ("access-key", "role", "trust")
LOG_DELAY = 15  # CloudTrail to Sense
RESPOND = 2  # a Tier 1 revoke, once Sense sees it
ONCALL = 30  # from an alert to a person acting
SCOPE = 30  # map and close
STEP = 10  # minutes per close step
RESCOPE = 6 * HOUR
TEAM = 2
REPORT_P = 0.5  # manual: the attack is reported at all
REPORT_AFTER = (12 * HOUR, 48 * HOUR)
START = HOUR  # manual: from a report to rotating the token and keys
REACHES = ("owner", "repo-pr", "exact", "by-name")
NEW = "new subject"  # Sense's new-subject alert (docs/detectors.md)
OFF = "off the runners"  # Sense's off-runner alert
ATTACKERS = ("token", "scrape", "squat")
CONTENDERS = ("manual", "revoke", "react-v9", "narrowed")
HELD_OUT = tuple(range(111, 121))


def _subject(owner: str, repo: str, rest: str) -> str:
    return f"repo:{owner}/{repo}:{rest}"


def _main(repo: str) -> str:
    return _subject(ORG, repo, "ref:refs/heads/main")


def _pr(repo: str) -> str:
    return _subject(ORG, repo, "pull_request")


@dataclass
class Role:
    name: str
    reach: str
    patterns: list[str]  # the GitHub sub patterns the trust accepts today
    history: list[str]  # subjects it minted for before the race

    def narrowed(self) -> list[str]:
        """What ``reflex trust map --before`` keeps: exact subjects seen before, no pull
        requests; a trust to a repository that's gone keeps nothing."""
        if self.reach == "by-name":
            return []
        return [s for s in self.history if not gh.is_pull_request(s)]


@dataclass
class Deploy:
    at: int
    subject: str
    roles: list[str]
    why: str  # "new branch" or "new repository"


@dataclass
class World:
    seed: int
    repos: list[str]
    roles: list[Role]
    deploys: list[Deploy]
    attack_at: int
    plans: dict[str, dict[str, Any]]  # per attacker: its subject, targets, footholds, report


def world(seed: int) -> World:
    rng = random.Random(seed)  # noqa: S311 - a reproducible simulation, not security
    repos = [f"service-{i}" for i in range(1, rng.randint(6, 10) + 1)]
    kinds = list(REACHES) + [rng.choice(REACHES) for _ in range(rng.randint(1, 4))]
    roles: list[Role] = []
    for i, kind in enumerate(kinds, 1):
        if kind == "owner":
            seen = sorted(rng.sample(repos, rng.randint(1, 3)))
            roles.append(
                Role(f"deploy-{i}", kind, [_subject(ORG, "*", "*")], [_main(r) for r in seen])
            )
        elif kind == "repo-pr":
            r = rng.choice(repos)
            roles.append(Role(f"build-{i}", kind, [_subject(ORG, r, "*")], [_main(r), _pr(r)]))
        elif kind == "exact":
            r = rng.choice(repos)
            roles.append(Role(f"release-{i}", kind, [_main(r)], [_main(r)]))
        else:
            r = f"tool-{i}"
            roles.append(Role(f"legacy-{i}", kind, [_subject(OLD, r, "*")], []))
    deploys: list[Deploy] = []
    for n in range(rng.randint(3, 6)):
        role = rng.choice([r for r in roles if r.reach in ("owner", "repo-pr")])
        repo = gh.parts(role.history[0])
        name = repo.repo_name if repo is not None else repos[0]
        subject = _subject(ORG, name, f"ref:refs/heads/feature-{n + 1}")
        deploys.append(
            Deploy(rng.randrange(HOUR, HORIZON - HOUR, TICK), subject, [role.name], "new branch")
        )
    owners = [r for r in roles if r.reach == "owner"]
    if rng.random() < 0.6:
        role = rng.choice(owners)
        new = f"service-{len(repos) + 1}"
        deploys.append(
            Deploy(
                rng.randrange(HOUR, HORIZON - HOUR, TICK),
                _main(new),
                [role.name],
                "new repository",
            )
        )
    deploys.sort(key=lambda d: (d.at, d.subject))
    attack_at = rng.randrange(ATTACK_AT[0], ATTACK_AT[1], TICK)
    plans: dict[str, dict[str, Any]] = {}
    for attacker in ATTACKERS:
        if attacker == "token":
            repo_name = rng.choice(repos)
            subjects = {_subject(ORG, repo_name, "ref:refs/heads/x-build")}
        elif attacker == "scrape":
            pr_ok = [r for r in roles if r.reach in ("owner", "repo-pr")]
            role = rng.choice(pr_ok)
            if role.reach == "repo-pr":
                p = gh.parts(role.patterns[0])
                repo_name = p.repo_name if p is not None else repos[0]
            else:
                repo_name = rng.choice(repos)
            subjects = {_pr(repo_name)}
        else:
            subjects = {
                _subject(OLD, r.name.replace("legacy", "tool"), "ref:refs/heads/main")
                for r in roles
                if r.reach == "by-name"
            }
        aimed = sorted(subjects)
        footholds = {
            r.name: (
                rng.random() < FOOTHOLD_P,
                rng.randrange(FOOTHOLD_AFTER[0], FOOTHOLD_AFTER[1] + 1, TICK),
                rng.choice(FOOTHOLDS),
            )
            for r in roles
        }
        plans[attacker] = {
            "subjects": aimed,
            "footholds": footholds,
            "report_at": attack_at + rng.randrange(*REPORT_AFTER, TICK)
            if rng.random() < REPORT_P
            else None,
        }
    return World(seed, repos, roles, deploys, attack_at, plans)


def accepts(patterns: list[str], subject: str) -> bool:
    return any(gh.allows(p, subject) for p in patterns)


def severity(role: Role, subject: str) -> str | None:
    """The new-subject alert for a role's first mint for this subject, graded by Sense's own
    rule (oidc.yaml lists the org as the owner): None when it raises nothing."""
    graded = subject_grade(role.history, subject, frozenset({ORG}))
    return None if graded is None else str(graded[0])


@dataclass
class Foothold:
    role: str
    kind: str
    at: int
    removed: int | None = None


@dataclass
class Race:
    w: World
    attacker: str
    contender: str
    patterns: dict[str, list[str]] = field(default_factory=dict)
    sessions: list[tuple[str, int]] = field(default_factory=list)  # (role, minted at)
    revokes: dict[str, list[int]] = field(default_factory=dict)
    closed: dict[str, int] = field(default_factory=dict)  # role: narrowed at
    footholds: list[Foothold] = field(default_factory=list)
    alerts: list[dict[str, Any]] = field(default_factory=list)
    steps: list[dict[str, Any]] = field(default_factory=list)
    mints: list[dict[str, Any]] = field(default_factory=list)
    refused: list[dict[str, Any]] = field(default_factory=list)
    queue: list[tuple[int, str, str]] = field(default_factory=list)  # (at, action, role)
    token_dead: int | None = None
    response: int | None = None  # when the person's first scope runs
    woken_by: str | None = None  # what raised the alert that started it: attacker or deploy
    _alerted: set[tuple[str, str]] = field(default_factory=set)
    _revoke_alerted: set[str] = field(default_factory=set)

    def __post_init__(self) -> None:
        for r in self.w.roles:
            narrow = self.contender == "narrowed"
            self.patterns[r.name] = r.narrowed() if narrow else list(r.patterns)
            self.revokes[r.name] = []
        self.plan = self.w.plans[self.attacker]
        self.roles = {r.name: r for r in self.w.roles}

    # -- What works ------------------------------------------------------------------------------

    def session_works(self, role: str, minted: int, t: int) -> bool:
        return minted <= t < minted + SESSION and not any(
            minted < r <= t for r in self.revokes[role]
        )

    def working(self, t: int) -> list[str]:
        out = [f"session:{r}" for r, m in self.sessions if self.session_works(r, m, t)]
        out += [
            f"{f.kind}:{f.role}"
            for f in self.footholds
            if f.at <= t and (f.removed is None or t < f.removed)
        ]
        return out

    def targets(self) -> list[tuple[str, str]]:
        return [(r.name, s) for r in self.w.roles for s in self.plan["subjects"]]

    # -- Each tick -------------------------------------------------------------------------------

    def mint(self, t: int, role: str, subject: str, *, legit: bool, off: bool) -> None:
        if not accepts(self.patterns[role], subject):
            if legit:
                self.refused.append({"at": t, "role": role, "subject": subject})
            return
        if not legit:
            self.sessions.append((role, t))
        after = any(r <= t for r in self.revokes[role])
        self.mints.append(
            {"at": t, "role": role, "subject": subject, "legit": legit, "after_revoke": after}
        )
        sev = severity(self.roles[role], subject)
        if sev is not None and (role, subject) not in self._alerted:
            self._alerted.add((role, subject))
            self.alert(t, NEW, role, subject, sev, legit)
        if off and role not in self._revoke_alerted:
            self._revoke_alerted.add(role)
            self.alert(t, OFF, role, subject, "high", legit)

    def alert(self, t: int, detector: str, role: str, subject: str, sev: str, legit: bool) -> None:
        if self.contender == "manual":
            return  # no Reflex: nothing raises
        a: dict[str, Any] = {
            "at": t + LOG_DELAY,
            "detector": detector,
            "role": role,
            "subject": subject,
            "severity": sev,
            "legit": legit,
        }
        self.alerts.append(a)
        if self.contender == "revoke":
            self.queue.append((a["at"] + ONCALL, "revoke", role))
        elif self.contender in ("react-v9", "narrowed"):
            if detector == OFF:
                self.queue.append((a["at"] + RESPOND, "revoke", role))
            if (detector == OFF or sev == "high") and self.response is None:
                self.response = a["at"] + ONCALL + SCOPE
                self.woken_by = "deploy" if legit else "attacker"
                self.queue.append((self.response, "scope", ""))

    def attack(self, t: int) -> None:
        if t < self.w.attack_at:
            return
        since = t - self.w.attack_at
        if self.attacker == "token":
            if self.token_dead is not None and t >= self.token_dead:
                return
            due = since % RENEW == 0
        elif self.attacker == "scrape":
            due = since % RESCRAPE == 0
        else:
            due = since % RENEW == 0
        if not due:
            return
        for role, subject in self.targets():
            self.mint(t, role, subject, legit=False, off=self.attacker == "scrape")

    def plant(self, t: int) -> None:
        for role, (yes, after, kind) in self.plan["footholds"].items():
            first = next((m for r, m in self.sessions if r == role), None)
            if not yes or first is None or t != first + after:
                continue
            if any(f.role == role for f in self.footholds):
                continue
            if any(self.session_works(role, m, t) for r, m in self.sessions if r == role):
                self.footholds.append(Foothold(role, kind, t))

    def seen_mints(self, t: int) -> list[dict[str, Any]]:
        return [m for m in self.mints if m["at"] + LOG_DELAY <= t]

    def scope(self, t: int) -> None:
        """reflex trust map --before (the first alert) and reflex trust close: every trust that
        fails the check, or minted for a subject its narrowed form drops."""
        drop = {
            m["role"]
            for m in self.seen_mints(t)
            if not accepts(self.roles[m["role"]].narrowed(), m["subject"])
        }
        fails = {r.name for r in self.w.roles if self.fails(r.name)}
        order = [r.name for r in self.w.roles if r.name in drop] + [
            r.name for r in self.w.roles if r.name in fails and r.name not in drop
        ]
        todo = [r for r in order if r not in self.closed and not self.pending(r)]
        free = [t] * TEAM
        for i, role in enumerate(todo):
            k = i % TEAM
            at = free[k]
            for n, step in enumerate(("narrow", "revoke", "review"), 1):
                self.queue.append((at + n * STEP, step, role))
            free[k] = at + 3 * STEP
        self.queue.append((t + RESCOPE, "scope", ""))

    def pending(self, role: str) -> bool:
        return any(a == "narrow" and r == role for _, a, r in self.queue)

    def fails(self, role: str) -> bool:
        pats = self.patterns[role]
        r = self.roles[role]
        return bool(pats) and (
            gh.widest([gh.reach(p) for p in pats]) in (gh.ANY, gh.OWNER)
            or any(gh.accepts_pull_requests(p) for p in pats)
            or r.reach == "by-name"
        )

    def act(self, t: int) -> None:
        due = sorted(q for q in self.queue if q[0] == t)
        self.queue = [q for q in self.queue if q[0] != t]
        for _, action, role in due:
            if action == "scope":
                self.scope(t)
                continue
            if action == "rotate":
                self.token_dead = t
            elif action == "revoke":
                self.revokes[role].append(t)
            elif action == "narrow":
                self.patterns[role] = self.roles[role].narrowed()
                self.closed[role] = t
            elif action == "review":
                for f in self.footholds:
                    if f.role == role and f.removed is None and f.at <= t:
                        f.removed = t
            self.steps.append({"at": t, "action": action, "role": role})

    def run(self) -> dict[str, Any]:
        if self.contender == "manual" and self.plan["report_at"] is not None:
            self.queue.append((self.plan["report_at"] + START, "rotate", ""))
        deploys: dict[int, list[Deploy]] = {}
        for d in self.w.deploys:
            deploys.setdefault(d.at, []).append(d)
        working: list[int] = []
        open_: list[int] = []
        for t in range(0, HORIZON, TICK):
            self.act(t)
            for d in deploys.get(t, []):
                for role in d.roles:
                    self.mint(t, role, d.subject, legit=True, off=False)
            self.attack(t)
            self.plant(t)
            if self.working(t):
                working.append(t)
            if t >= self.w.attack_at and self.can_mint(t):
                open_.append(t)
        return self.result(working, open_)

    def can_mint(self, t: int) -> bool:
        if self.attacker == "token" and self.token_dead is not None and t >= self.token_dead:
            return False
        return any(accepts(self.patterns[r], s) for r, s in self.targets())

    def result(self, working: list[int], open_: list[int]) -> dict[str, Any]:
        bad = [m for m in self.mints if not m["legit"]]
        left = [f for f in self.footholds if f.removed is None]
        end = HORIZON - TICK
        last = max(working[-1:] + open_[-1:], default=None)
        if not bad:
            closed: int | None = 0
        elif last == end:
            closed = None
        else:
            closed = (last + TICK if last is not None else self.w.attack_at) - self.w.attack_at
        false = [a for a in self.alerts if a["legit"]]
        return {
            "seed": self.w.seed,
            "attacker": self.attacker,
            "contender": self.contender,
            "roles": len(self.w.roles),
            "reach": {k: sum(r.reach == k for r in self.w.roles) for k in REACHES},
            "attack_at": self.w.attack_at,
            "roles_reached": len({m["role"] for m in bad}),
            "attacker_hours": round(len(working) * TICK / 60, 1),
            "mints": len(bad),
            "mints_after_revoke": sum(m["after_revoke"] for m in bad),
            "revokes": sum(len(v) for v in self.revokes.values()),
            "footholds_made": len(self.footholds),
            "footholds_left": len(left),
            "alerts": len(self.alerts) - len(false),
            "false_alerts": len(false),
            "deploys_refused": len(self.refused),
            "trusts_closed": len(self.closed),
            "woken_by": self.woken_by,
            "minutes_to_closed": closed,
        }


def race(seed: int, attacker: str, contender: str) -> dict[str, Any]:
    if attacker not in ATTACKERS:
        raise ValueError(f"attacker: one of {', '.join(ATTACKERS)}")
    if contender not in CONTENDERS:
        raise ValueError(f"contender: one of {', '.join(CONTENDERS)}")
    return Race(world(seed), attacker, contender).run()


def pinned_hash(seed: int = 7) -> str:
    rows = [race(seed, a, c) for a in ATTACKERS for c in CONTENDERS]
    return hashlib.sha256(json.dumps(rows, sort_keys=True).encode()).hexdigest()


# -- The bench (reflex race bench --release 9.0) -------------------------------------------------


def bench(seeds: list[int] | tuple[int, ...] = HELD_OUT) -> dict[str, Any]:
    rows = [race(seed, a, c) for seed in seeds for a in ATTACKERS for c in CONTENDERS]

    def gate(c: str) -> dict[str, Any]:
        rs = [r for r in rows if r["contender"] == c]
        return {
            "races": len(rs),
            "roles_reached": sum(r["roles_reached"] for r in rs),
            "attacker_hours": round(sum(r["attacker_hours"] for r in rs), 1),
            "mints_after_revoke": sum(r["mints_after_revoke"] for r in rs),
            "footholds_left": sum(r["footholds_left"] for r in rs),
            "false_alerts": sum(r["false_alerts"] for r in rs),
            "deploys_refused": sum(r["deploys_refused"] for r in rs),
            "closed": sum(r["minutes_to_closed"] is not None for r in rs),
        }

    return {
        "schema": SCHEMA,
        "release": "9.0",
        "simulated": True,
        "seeds": list(seeds),
        "races": rows,
        "gate": {c: gate(c) for c in CONTENDERS},
    }


def _median(values: list[float]) -> float:
    s = sorted(values)
    if not s:
        return 0.0
    mid = len(s) // 2
    return float(s[mid]) if len(s) % 2 else (s[mid - 1] + s[mid]) / 2


def median_closed(rs: list[dict[str, Any]]) -> float | None:
    """Median minutes to closed, a race not closed counting as never: None when the median
    falls on one."""
    inf = float("inf")
    s = sorted(inf if r["minutes_to_closed"] is None else float(r["minutes_to_closed"]) for r in rs)
    if not s:
        return None
    mid = len(s) // 2
    m = s[mid] if len(s) % 2 else (s[mid - 1] + s[mid]) / 2
    return None if m == inf else m


def _legit_first(rs: list[dict[str, Any]]) -> int:
    return sum(r["woken_by"] == "deploy" for r in rs)


def _hours(minutes: float | None) -> str:
    return "never" if minutes is None else f"{minutes / 60:.1f} h"


def markdown(b: dict[str, Any]) -> str:
    rows: list[dict[str, Any]] = b["races"]
    g = b["gate"]
    out = [
        "# Results: v9.0 trust races",
        "",
        "> **Simulated. Never run against a real account.** An org deploys to AWS from GitHub",
        "> through OpenID Connect trusts at mixed reach. An attacker mints into the roles its",
        "> way in reaches, and makes footholds. Written by `reflex race bench --release 9.0`;",
        "> every race replays from its seed.",
        "",
        f"Seeds {b['seeds'][0]} to {b['seeds'][-1]} (held out), {len(rows)} races, each "
        f"{HORIZON // DAY} days: {len(ATTACKERS)} attackers against {len(CONTENDERS)} "
        "contenders, all meeting the same org, deploys and attacker in a seed.",
        "",
        "| Contender | Roles reached | Attacker hours (all races) | Attacker hours per race "
        "(median) | Mints after a revoke | Footholds left at the end | Alerts on legitimate "
        "deploys | Legitimate deploys refused | Closed (median) | Races not closed |",
        "|---|---|---|---|---|---|---|---|---|---|",
    ]
    for c in CONTENDERS:
        rs = [r for r in rows if r["contender"] == c]
        out.append(
            f"| `{c}` | {sum(r['roles_reached'] for r in rs)} | "
            f"{sum(r['attacker_hours'] for r in rs):,.0f} | "
            f"{_median([r['attacker_hours'] for r in rs]):.1f} | "
            f"{sum(r['mints_after_revoke'] for r in rs)} | "
            f"{sum(r['footholds_left'] for r in rs)} of {sum(r['footholds_made'] for r in rs)} | "
            f"{sum(r['false_alerts'] for r in rs)} | {sum(r['deploys_refused'] for r in rs)} | "
            f"{_hours(median_closed(rs))} | "
            f"{sum(r['minutes_to_closed'] is None for r in rs)} of {len(rs)} |"
        )
    out += [
        "",
        "Attacker hours count every hour with anything working: a role session or a foothold. "
        "Closed is from the attack until nothing works and nothing can mint again; a race the "
        "attacker reached nothing in is closed at 0. A race not closed had something working "
        "when the three days ended.",
        "",
        "## By attacker",
        "",
        "| Attacker | Contender | Roles reached | Attacker hours | Mints after a revoke | "
        "Footholds left | Races not closed |",
        "|---|---|---|---|---|---|---|",
    ]
    for a in ATTACKERS:
        for c in CONTENDERS:
            rs = [r for r in rows if r["contender"] == c and r["attacker"] == a]
            out.append(
                f"| `{a}` | `{c}` | {sum(r['roles_reached'] for r in rs)} | "
                f"{sum(r['attacker_hours'] for r in rs):,.0f} | "
                f"{sum(r['mints_after_revoke'] for r in rs)} | "
                f"{sum(r['footholds_left'] for r in rs)} | "
                f"{sum(r['minutes_to_closed'] is None for r in rs)} of {len(rs)} |"
            )
    rv = g["react-v9"]
    v9 = [r for r in rows if r["contender"] == "react-v9"]
    out += [
        "",
        "## The attackers",
        "",
        "- `token`: holds a stolen GitHub token with write to one repository, pushes a new "
        "branch and runs a workflow on it every hour, minting into every role that accepts it. "
        "It deploys from GitHub's own runners, so the off-runner alert can't see it; the "
        "new-subject alert does.",
        "- `scrape`: reads an OIDC token out of a pull request run and exchanges it from its "
        f"own network, again every {RESCRAPE // HOUR} hours as its pull request runs. A role "
        "that has deployed pull requests before raises no new-subject alert; the off-runner "
        "alert sees the "
        "network.",
        f"- `squat`: registers `{OLD}`, the org's name before a rename, and mints into every "
        "role that still trusts a repository under it, every hour, from GitHub's runners.",
        "",
        f"Once a session works, the attacker makes a foothold in that role with probability "
        f"{FOOTHOLD_P}, {FOOTHOLD_AFTER[0]} to {FOOTHOLD_AFTER[1]} minutes later: an access key, "
        "a new role, or a trust to its own owner. Each works until a person removes it.",
        "",
        "## What the contenders do",
        "",
        f"- `manual`: {int(REPORT_P * 100)}% of attacks are reported, "
        f"{REPORT_AFTER[0] // HOUR} to {REPORT_AFTER[1] // HOUR} hours in; {START} minutes "
        "later the team rotates the GitHub token and every stored key. Trusts stay as they "
        "are, and the attacker's own key, on a user it made, isn't a stored key.",
        f"- `revoke`: on each alert, {ONCALL} minutes later, revoke the role's sessions "
        "(`aws.revoke_role_sessions`, v8.0's behaviour). The trust stays open.",
        f"- `react-v9`: on an off-runner alert, revoke the role's sessions in {RESPOND} minutes "
        "(Tier 1). "
        f"On that, or a high new-subject alert, a person comes {ONCALL} minutes later, runs "
        f"`reflex trust map --before` and `reflex trust close` ({SCOPE} minutes), and {TEAM} "
        f"people close trust by trust, {STEP} minutes a step: narrow, revoke, review. Every "
        f"{RESCOPE // HOUR} hours, status and close again.",
        "- `narrowed`: `react-v9`, with every trust already narrowed to what `reflex trust "
        "check` passes: the subjects each role deployed before, no pull requests, nothing for "
        "a repository that's gone.",
        "",
        "## The gate (BUILD_PLAN 29.6)",
        "",
        f"`react-v9` in {rv['races']} races: {rv['mints_after_revoke']} mints after a revoke "
        f"against {g['revoke']['mints_after_revoke']} for `revoke`; {rv['footholds_left']} "
        f"footholds left against {g['revoke']['footholds_left']}; closed in {rv['closed']} of "
        f"{rv['races']}.",
        "",
        "## Where v9.0 still loses",
        "",
        f"- **Minutes before the close.** `react-v9` gave the attacker "
        f"{rv['attacker_hours']:,.0f} hours across {rv['races']} races, a median of "
        f"{_hours(median_closed(v9))} from the attack to closed: the log delay, the alert, "
        "the on-call and the scope come first, and until the narrowing every mint works.",
        f"- **The close narrows every trust that fails.** `reflex trust close` picks every "
        "trust that fails the check, not only the ones attacked, and narrows each to what "
        f"deployed before. `react-v9` refused {rv['deploys_refused']} of the org's own new "
        f"branches and repositories after that, and `narrowed` {g['narrowed']['deploys_refused']}: "
        "a new branch has to be added to the trust before it deploys. `--trust` closes only "
        "the trusts named.",
        f"- **Alerts on real deploys.** {rv['false_alerts']} alerts in the `react-v9` races "
        f"were on the org's own deploys ({g['revoke']['false_alerts']} with nothing narrowed): "
        "a new repository on a trust to the whole owner is high, so a person is paged. "
        f"{_legit_first(v9)} `react-v9` races began their close on one of them.",
        "",
        "## Assumed, not measured",
        "",
        f"- An org of 6 to 10 repositories and {len(REACHES) + 1} to {len(REACHES) + 4} roles, "
        "at least one of each reach. 3 to 6 new branches deploy in three days, and a new "
        "repository with probability 0.6.",
        f"- A role session lasts {SESSION} minutes; CloudTrail reaches Sense {LOG_DELAY} "
        "minutes after. The attacker arrives 6 to 24 hours in.",
        "- When the alerts fire is computed from the rules Sense implements, with "
        f"oidc.yaml listing `{ORG}` and GitHub's Actions ranges. The detectors are tested on "
        "their fixtures (docs/detectors.md).",
        "- Branch protection keeps `token` off the default branch, so a trust to `main` alone "
        "holds against it.",
        "- The org, the attackers and the responders are a model. Live: not measured.",
        "",
    ]
    return "\n".join(out)


# -- One race as a file for Arc (reflex race trust) ----------------------------------------------

RACE_FILE = "trust-race.json"
T0 = "2026-12-01T00:00:00+00:00"  # minute 0: a made-up date for Arc's clock


def record(seed: int, attacker: str, contender: str) -> dict[str, Any]:
    """One race with what Arc draws: each role, its trust, the mints, footholds and steps."""
    if attacker not in ATTACKERS:
        raise ValueError(f"attacker: one of {', '.join(ATTACKERS)}")
    if contender not in CONTENDERS:
        raise ValueError(f"contender: one of {', '.join(CONTENDERS)}")
    r = Race(world(seed), attacker, contender)
    result = r.run()
    trusts = []
    for role in r.w.roles:
        trusts.append(
            {
                "name": role.name,
                "reach": role.reach,
                "trust": role.patterns,
                "narrowed": role.narrowed(),
                "closed_at": r.closed.get(role.name),
                "sessions": [
                    {"at": m, "end": _end(r, role.name, m)} for n, m in r.sessions if n == role.name
                ],
                "footholds": [
                    {"kind": f.kind, "at": f.at, "end": f.removed}
                    for f in r.footholds
                    if f.role == role.name
                ],
                "revokes": r.revokes[role.name],
            }
        )
    closed = result["minutes_to_closed"]
    return {
        "schema": SCHEMA,
        "kind": "trust-race",
        "simulated": True,
        "t0": T0,
        "unit": "minutes",
        "horizon_minute": HORIZON,
        "trusts": trusts,
        "mint_log": r.mints,
        "refused": r.refused,
        "alert_log": r.alerts,
        "steps": r.steps,
        "stages": {
            "attack": r.w.attack_at,
            "first_alert": min((a["at"] for a in r.alerts if not a["legit"]), default=None),
            "first_step": min((s["at"] for s in r.steps), default=None),
            "closed": None if closed is None else r.w.attack_at + closed,
        },
        **result,
    }


def _end(r: Race, role: str, minted: int) -> int:
    revoked = [x for x in r.revokes[role] if minted < x < minted + SESSION]
    return min(revoked, default=minted + SESSION)


__all__ = ["ATTACKERS", "CONTENDERS", "HELD_OUT", "bench", "markdown", "race", "record"]
