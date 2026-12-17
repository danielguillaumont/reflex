"""The session race (BUILD_PLAN 28.2, goal 5): a device code phishing campaign against an org's
people, and what each response leaves behind. In minutes, over a week.

Simulated, like every race: nothing leaves this machine, and every number replays from its
seed. The race works above the logs: it doesn't run Reflex's detectors, it assumes when they
fire, and names every assumption in the results.

The org's people sign in to Entra; some also use GitHub and AWS (IAM Identity Center). A few use
device code sign-in for real. The attacker sends lures over half a day. A lure that works gives
it what the person approved:

- Entra: a refresh-token session. Within minutes it usually registers a device (whose token
  survives a revoke and a reset), sometimes adds an MFA method (which, with self-service
  password reset on, gets it back in after a reset), and through single sign-on may take a
  GitHub OAuth token and an Identity Center portal session.
- GitHub (a device flow lure): an OAuth token with workflow scope; it plants a workflow.
- AWS (an Identity Center device lure): a portal session, which hands out one-hour role
  sessions.

It uses whatever works, every few hours, all week.

Contenders, with the same people at the same pace:

- ``manual``: the person reports it, hours or days later, or never; the helpdesk resets the
  password.
- ``revoke``: on an alert or a report, revoke the person's sessions, then reset the password:
  the common playbook. A device left in place gets back in.
- ``react-v8``: on the first alert, scope the campaign by its network, then evict person by
  person in the order that holds (devices, methods, sessions, password; OAuth tokens and what
  they pushed; portal and role sessions), re-scoping every six hours.
- ``blocked``: ``react-v8`` with device code sign-in blocked in Entra by Conditional Access
  (``reflex sessions check``). GitHub and AWS lures still work; a person starting to use device
  code for real is blocked too, and that cost is counted.
"""

from __future__ import annotations

import hashlib
import json
import random
from dataclasses import dataclass, field
from typing import Any

SCHEMA = 1
CONTENDERS = ("manual", "revoke", "react-v8", "blocked")
MIN = 1
HOUR = 60
DAY = 24 * HOUR
HORIZON = 7 * DAY  # the race ends a week after it starts
TICK = 5  # minutes between looks at who still has access

PEOPLE = (40, 80)
GITHUB_P = 0.5  # a person also uses GitHub
AWS_P = 0.3  # a person also uses AWS through IAM Identity Center
VETERAN_P = 0.08  # a person who uses device code sign-in for real
NEW_DC = (0, 3)  # people who start using device code for real this week
FEDERATED_P = 0.6  # the org signs in to Identity Center through Entra
GITHUB_SSO_P = 0.5  # the org signs in to GitHub through Entra
SSPR_P = 0.5  # self-service password reset is on

CAMPAIGN_AT = (1 * HOUR, 1 * DAY)  # when the first lure lands
SPREAD = 12 * HOUR  # lures land over this long
TARGETS = (8, 20)
PHISH_P = 0.3  # a lure works
LURE_GITHUB_P = 0.25  # a lure is a GitHub device flow (to people who use GitHub)
LURE_AWS_P = 0.15  # a lure is an Identity Center device code (to people who use AWS)

DEVICE_P = 0.8
DEVICE_AFTER = (2, 15)
METHOD_P = 0.4
METHOD_AFTER = (5, 40)
GH_SSO_P = 0.3  # an Entra session is used to authorise a GitHub OAuth app
GH_AFTER = (30, 4 * HOUR)
AWS_SSO_P = 0.5  # an Entra session is used to sign in to the access portal
AWS_AFTER = (20, 3 * HOUR)
PLANT_P = 0.7  # a GitHub token is used to plant a workflow
PLANT_AFTER = (10, 60)
USE_FIRST = (5, 30)
USE_GAP = (30, 4 * HOUR)
PORTAL_TTL = 8 * HOUR  # TODO(verify): Identity Center's default session duration
ROLE_TTL = 1 * HOUR

REPORT_P = 0.5  # the person reports it at all this week
REPORT_AFTER = (6 * HOUR, 72 * HOUR)
SIGNIN_DELAY = 5  # minutes until a sign-in can be read
AUDIT_DELAY = 15  # minutes until an audit record can be read
LOG_DELAY = 15  # what scope can see lags the attacker by this much
ONCALL = 30  # from an alert to a person acting
START = 30  # from a report to the helpdesk acting
STEP = 10  # minutes per eviction step
SCOPE = 30  # minutes to scope and plan
RESCOPE = 6 * HOUR  # status and scope again
TEAM = 3  # people evicting at once

ORDER = (
    "delete-device",
    "remove-method",
    "revoke-sessions",
    "reset-password",
    "revoke-oauth",
    "review-pushes",
    "delete-portal-sessions",
    "end-role-sessions",
)


@dataclass
class Person:
    id: str
    github: bool
    aws: bool
    veteran: bool


@dataclass
class Victim:
    """What a working lure gives the attacker, all decided by the seed."""

    person: str
    lure: str  # entra, github, aws
    at: int
    device_at: int | None = None
    method_at: int | None = None
    gh_at: int | None = None  # entra: a GitHub token through single sign-on; github: the lure
    aws_at: int | None = None  # entra: the portal through single sign-on; aws: the lure
    plant_after: int | None = None
    uses: list[int] = field(default_factory=list)
    report_at: int | None = None


@dataclass
class World:
    seed: int
    people: list[Person]
    federated: bool
    github_sso: bool
    sspr: bool
    lures: list[tuple[int, str, str, bool]]  # (time, person, kind, works)
    victims: list[Victim]
    newcomers: list[tuple[int, str]]  # benign people starting device code


def world(seed: int) -> World:
    rng = random.Random(seed)  # noqa: S311 - a reproducible simulation, not security
    people = [
        Person(
            id=f"person-{n:02d}",
            github=rng.random() < GITHUB_P,
            aws=rng.random() < AWS_P,
            veteran=rng.random() < VETERAN_P,
        )
        for n in range(1, rng.randint(*PEOPLE) + 1)
    ]
    federated = rng.random() < FEDERATED_P
    github_sso = rng.random() < GITHUB_SSO_P
    sspr = rng.random() < SSPR_P
    start = rng.randint(*CAMPAIGN_AT)
    targets = rng.sample(people, min(len(people), rng.randint(*TARGETS)))
    lures = []
    victims = []
    for p in targets:
        at = start + rng.randint(0, SPREAD)
        roll = rng.random()
        kind = (
            "github"
            if p.github and roll < LURE_GITHUB_P
            else "aws"
            if p.aws and roll > 1 - LURE_AWS_P
            else "entra"
        )
        works = rng.random() < PHISH_P
        lures.append((at, p.id, kind, works))
        v = Victim(p.id, kind, at)
        # Every draw happens whether or not the lure works, so one seed is one world.
        device = rng.random() < DEVICE_P
        device_after = rng.randint(*DEVICE_AFTER)
        method = rng.random() < METHOD_P
        method_after = rng.randint(*METHOD_AFTER)
        gh = rng.random() < GH_SSO_P
        gh_after = rng.randint(*GH_AFTER)
        aws = rng.random() < AWS_SSO_P
        aws_after = rng.randint(*AWS_AFTER)
        plant = rng.random() < PLANT_P
        plant_after = rng.randint(*PLANT_AFTER)
        reports = rng.random() < REPORT_P
        report_after = rng.randint(*REPORT_AFTER)
        t = at + rng.randint(*USE_FIRST)
        uses = []
        while t < HORIZON:
            uses.append(t)
            t += rng.randint(*USE_GAP)
        if not works:
            continue
        v.uses = uses
        v.report_at = at + report_after if reports else None
        v.plant_after = plant_after if plant else None
        if kind == "entra":
            v.device_at = at + device_after if device else None
            v.method_at = at + method_after if method else None
            v.gh_at = at + gh_after if gh and p.github and github_sso else None
            v.aws_at = at + aws_after if aws and p.aws and federated else None
        elif kind == "github":
            v.gh_at = at
        else:
            v.aws_at = at
        victims.append(v)
    others = [p for p in people if not p.veteran and p not in targets]
    newcomers = sorted(
        (rng.randint(0, HORIZON - 1), p.id)
        for p in rng.sample(others, min(len(others), rng.randint(*NEW_DC)))
    )
    return World(
        seed, people, federated, github_sso, sspr, lures, sorted_victims(victims), newcomers
    )


def sorted_victims(vs: list[Victim]) -> list[Victim]:
    return sorted(vs, key=lambda v: (v.at, v.person))


class Access:
    """One victim's footholds, given the steps people took, and when each worked."""

    def __init__(self, v: Victim, steps: dict[str, list[int]], sspr: bool) -> None:
        self.v = v
        self.steps = steps
        self.sspr = sspr
        self.reentries: list[tuple[int, str]] = []
        first = {k: min(ts) if ts else None for k, ts in steps.items()}
        self.device_end = first.get("delete-device")
        self.method_end = first.get("remove-method")
        self.oauth_end = first.get("revoke-oauth")
        self.review = first.get("review-pushes")
        # The Entra session: each revoke or reset ends it, unless the device (or, after a reset,
        # the attacker's method with self-service reset) gets the attacker straight back in.
        self.session_end: int | None = None
        self.device_at = self.method_at = None
        if v.lure == "entra":
            kills = sorted(
                [(t, "revoke") for t in steps.get("revoke-sessions", [])]
                + [(t, "reset") for t in steps.get("reset-password", [])]
            )
            # The attacker registers a device or method only while its session works.
            ends = [t for t, _ in kills]
            first_kill = ends[0] if ends else None
            if v.device_at is not None and (first_kill is None or v.device_at < first_kill):
                self.device_at = v.device_at
            if v.method_at is not None and (first_kill is None or v.method_at < first_kill):
                self.method_at = v.method_at
            for t, kind in kills:
                if t < v.at:
                    continue
                if self.device(t):
                    self.reentries.append((t, f"the device got back in after the {kind}"))
                    continue
                if kind == "reset" and self.sspr and self.method(t):
                    self.reentries.append((t, "the attacker's method reset the password"))
                    continue
                self.session_end = t
                break
        # GitHub: a token from the lure, or from single sign-on while Entra worked.
        self.gh_at = v.gh_at if v.gh_at is not None and self._can_sso(v.gh_at) else None
        self.plant_at = (
            self.gh_at + v.plant_after
            if self.gh_at is not None
            and v.plant_after is not None
            and (self.oauth_end is None or self.gh_at + v.plant_after < self.oauth_end)
            else None
        )
        # AWS: portal sessions. Through Entra, the attacker signs in again at each use while
        # Entra works; from a lure, it has the one session until it ends.
        self.portals: list[tuple[int, int]] = []
        self.roles: list[tuple[int, int]] = []
        aws_at = v.aws_at if v.aws_at is not None and self._can_sso(v.aws_at) else None
        if aws_at is not None:
            deletes = sorted(steps.get("delete-portal-sessions", []))
            ends = sorted(steps.get("end-role-sessions", []))
            issues = [aws_at]
            if v.lure == "entra":
                issues += [u for u in v.uses if u > aws_at and self.entra(u)]
            for i in issues:
                if any(s for s in self.portals if s[0] <= i < s[1]):
                    continue
                end = min([i + PORTAL_TTL, *[d for d in deletes if d > i]])
                if any(d <= i for d in deletes):
                    self.reentries.append((i, "signed in to the portal again through Entra"))
                self.portals.append((i, end))
            for u in [aws_at + 2, *v.uses]:
                if u >= aws_at and self.portal(u):
                    self.roles.append((u, min([u + ROLE_TTL, *[e for e in ends if e > u]])))

    def _can_sso(self, t: int) -> bool:
        return self.v.lure != "entra" or self.entra(t)

    def device(self, t: int) -> bool:
        return (
            self.device_at is not None
            and self.device_at <= t
            and (self.device_end is None or t < self.device_end)
        )

    def method(self, t: int) -> bool:
        return (
            self.method_at is not None
            and self.method_at <= t
            and (self.method_end is None or t < self.method_end)
        )

    def session(self, t: int) -> bool:
        return (
            self.v.lure == "entra"
            and self.v.at <= t
            and (self.session_end is None or t < self.session_end)
        )

    def entra(self, t: int) -> bool:
        return self.session(t) or self.device(t)

    def oauth(self, t: int) -> bool:
        return (
            self.gh_at is not None
            and self.gh_at <= t
            and (self.oauth_end is None or t < self.oauth_end)
        )

    def portal(self, t: int) -> bool:
        return any(a <= t < b for a, b in self.portals)

    def role(self, t: int) -> bool:
        return any(a <= t < b for a, b in self.roles)

    def works(self, t: int) -> bool:
        return self.entra(t) or self.oauth(t) or self.portal(t) or self.role(t)

    def planted(self, t: int) -> bool:
        return (
            self.plant_at is not None
            and self.plant_at <= t
            and (self.review is None or t < self.review)
        )

    def left(self, t: int) -> list[str]:
        """Footholds still in place at ``t``."""
        out = [
            k
            for k, on in (
                ("device", self.device(t)),
                ("method", self.method(t)),
                ("session", self.session(t)),
                ("oauth-token", self.oauth(t)),
                ("workflow", self.planted(t)),
                ("portal-session", self.portal(t)),
                ("role-session", self.role(t)),
            )
            if on
        ]
        return out

    def made(self) -> list[tuple[str, int]]:
        out = [("session", self.v.at)] if self.v.lure == "entra" else []
        out += [
            (k, t)
            for k, t in (("device", self.device_at), ("method", self.method_at))
            if t is not None
        ]
        out += [("oauth-token", self.gh_at)] if self.gh_at is not None else []
        out += [("workflow", self.plant_at)] if self.plant_at is not None else []
        out += [("portal-session", a) for a, _ in self.portals[:1]]
        return out

    def end(self) -> int | None:
        """When nothing of this victim's works or stays planted, or None within the race."""
        last = None
        for t in range(self.v.at, HORIZON, TICK):
            if self.works(t) or self.planted(t) or self.method(t):
                last = t
        if last is None:
            return self.v.at
        return None if last + TICK >= HORIZON else last + TICK


class Race:
    def __init__(self, w: World, contender: str) -> None:
        self.w = w
        self.contender = contender
        self.victims = [v for v in w.victims if not (contender == "blocked" and v.lure == "entra")]
        self.steps: dict[str, dict[str, list[int]]] = {v.person: {} for v in self.victims}
        self.log: list[tuple[int, str, str]] = []
        self.alerts: list[tuple[int, str, str]] = []  # (time, person, what)

    def note(self, t: int, who: str, what: str) -> None:
        self.log.append((t, who, what))

    def take(self, person: str, kind: str, t: int) -> None:
        self.steps[person].setdefault(kind, []).append(t)
        self.note(t, person, kind)

    # -- What fires, and when (assumed, not detected) -------------------------------------------

    def phish_alerts(self) -> list[tuple[int, str, str]]:
        vet = {p.id for p in self.w.people if p.veteran}
        out = []
        for v in self.victims:
            if v.lure != "entra" or v.person in vet:
                continue  # a person who uses device code for real raises nothing new
            out.append((v.at + SIGNIN_DELAY, v.person, "phished sign-in"))
            if v.device_at is not None:
                out.append((v.device_at + AUDIT_DELAY, v.person, "device after a risky sign-in"))
        if self.contender != "blocked":
            out += [
                (t + SIGNIN_DELAY, p, "phished sign-in (their own)") for t, p in self.w.newcomers
            ]
        return sorted(out)

    # -- Responses -------------------------------------------------------------------------------

    def run(self) -> dict[str, Any]:
        if self.contender in ("revoke", "react-v8", "blocked"):
            self.alerts = self.phish_alerts()
        if self.contender == "manual":
            for v in self.victims:
                if v.report_at is not None and v.lure == "entra":
                    self.take(v.person, "reset-password", v.report_at + START)
        elif self.contender == "revoke":
            self.playbook()
        else:
            self.evict()
        return self.result()

    def playbook(self) -> None:
        """Revoke, then reset, per person, on that person's first alert or report."""
        first: dict[str, int] = {}
        for t, p, _ in self.alerts:
            first.setdefault(p, t + ONCALL)
        for v in self.victims:
            if v.report_at is not None:
                first[v.person] = min(first.get(v.person, HORIZON), v.report_at + START)
        for v in self.victims:
            at = first.get(v.person)
            if at is None or at >= HORIZON or v.lure != "entra":
                continue
            self.take(v.person, "revoke-sessions", at)
            self.take(v.person, "reset-password", at + STEP)

    def evict(self) -> None:
        """Scope the campaign by its network, then evict each person in order; re-scope."""
        real = [t for t, p, w in self.alerts if "their own" not in w]
        reports = [v.report_at + START for v in self.victims if v.report_at is not None]
        starts = [t + ONCALL for t in real[:1]] + reports
        if not starts or min(starts) >= HORIZON:
            return
        t0 = min(starts)
        self.note(t0, "team", "scope the campaign")
        free = [t0 + SCOPE] * TEAM
        done: dict[str, set[str]] = {v.person: set() for v in self.victims}
        look = t0
        while look < HORIZON:
            seen = look - LOG_DELAY
            for v in self.victims:
                if v.at > seen:
                    continue
                acc = Access(v, self.steps[v.person], self.w.sspr)
                todo = [k for k in self._needs(v, acc, seen) if k not in done[v.person]]
                if not todo:
                    continue
                i = min(range(TEAM), key=lambda n: free[n])
                t = max(free[i], look + (SCOPE if look == t0 else 0))
                for kind in todo:
                    if t >= HORIZON:
                        break
                    self.take(v.person, kind, t)
                    done[v.person].add(kind)
                    t += STEP
                free[i] = t
            look += RESCOPE
            # A reopened step (status saw it used again) is done again at the next look.
            for v in self.victims:
                acc = Access(v, self.steps[v.person], self.w.sspr)
                if acc.works(min(look, HORIZON - 1) - LOG_DELAY):
                    done[v.person] -= {
                        "revoke-sessions",
                        "reset-password",
                        "delete-portal-sessions",
                    }

    def _needs(self, v: Victim, acc: Access, seen: int) -> list[str]:
        """The steps scope would plan for this victim from what the logs show by ``seen``."""
        want: list[str] = []
        if v.lure == "entra":
            if acc.device_at is not None and acc.device_at <= seen:
                want.append("delete-device")
            if acc.method_at is not None and acc.method_at <= seen:
                want.append("remove-method")
            want += ["revoke-sessions", "reset-password"]
        if acc.gh_at is not None and acc.gh_at <= seen:
            want.append("revoke-oauth")
            if acc.plant_at is not None and acc.plant_at <= seen:
                want.append("review-pushes")
        if acc.portals and acc.portals[0][0] <= seen:
            want += ["delete-portal-sessions", "end-role-sessions"]
        return sorted(want, key=ORDER.index)

    # -- Results ---------------------------------------------------------------------------------

    def result(self) -> dict[str, Any]:
        rows: list[dict[str, Any]] = []
        for v in self.victims:
            acc = Access(v, self.steps[v.person], self.w.sspr)
            minutes = sum(TICK for t in range(v.at, HORIZON, TICK) if acc.works(t))
            reset = min(self.steps[v.person].get("reset-password", [HORIZON]))
            rows.append(
                {
                    "person": v.person,
                    "lure": v.lure,
                    "phished_at": v.at,
                    "attacker_minutes": minutes,
                    "uses": sum(acc.works(u) for u in v.uses),
                    "uses_after_reset": sum(acc.works(u) for u in v.uses if u > reset),
                    "reentries": len(acc.reentries),
                    "made": len(acc.made()),
                    "left": acc.left(HORIZON - 1),
                    "evicted_at": acc.end(),
                }
            )
        ends = [r["evicted_at"] for r in rows]
        first = min((v.at for v in self.victims), default=None)
        # Nobody phished: over before it began.
        over = (
            0
            if first is None
            else (
                max([e for e in ends if e is not None], default=first) - first
                if all(e is not None for e in ends)
                else None
            )
        )
        false = [a for a in self.alerts if "their own" in a[2]]
        return {
            "seed": self.w.seed,
            "contender": self.contender,
            "people": len(self.w.people),
            "lures": len(self.w.lures),
            "phished": len(self.victims),
            "phished_by": {
                k: sum(v.lure == k for v in self.victims) for k in ("entra", "github", "aws")
            },
            "phishes_blocked": sum(1 for v in self.w.victims if v.lure == "entra")
            if self.contender == "blocked"
            else 0,
            "first_alert": next((t for t, _, w in self.alerts if "their own" not in w), None),
            "attacker_hours": round(sum(r["attacker_minutes"] for r in rows) / 60, 1),
            "median_hours": round(_median([r["attacker_minutes"] / 60 for r in rows]), 1),
            "uses": sum(r["uses"] for r in rows),
            "uses_after_reset": sum(r["uses_after_reset"] for r in rows),
            "reentries": sum(r["reentries"] for r in rows),
            "footholds_made": sum(r["made"] for r in rows),
            "footholds_left": sum(len(r["left"]) for r in rows),
            "false_alerts": len(false),
            "false_evictions": len(false) if self.contender == "revoke" else 0,
            "blocked_benign": len(self.w.newcomers) if self.contender == "blocked" else 0,
            "minutes_to_all_evicted": over,
            "still_working": sum(bool(r["left"]) for r in rows),
            "victims": rows,
        }


def _median(values: list[float]) -> float:
    s = sorted(values)
    if not s:
        return 0.0
    mid = len(s) // 2
    return float(s[mid]) if len(s) % 2 else (s[mid - 1] + s[mid]) / 2


def race(seed: int, contender: str) -> dict[str, Any]:
    if contender not in CONTENDERS:
        raise ValueError(f"contender: one of {', '.join(CONTENDERS)}")
    return Race(world(seed), contender).run()


def pinned_hash(seed: int = 7) -> str:
    rows = [race(seed, c) for c in CONTENDERS]
    return hashlib.sha256(json.dumps(rows, sort_keys=True).encode()).hexdigest()


# -- The bench (reflex race bench --release 8.0) -------------------------------------------------

HELD_OUT = tuple(range(111, 121))
KEEP = (
    "seed",
    "contender",
    "people",
    "lures",
    "phished",
    "phished_by",
    "phishes_blocked",
    "first_alert",
    "attacker_hours",
    "median_hours",
    "uses",
    "uses_after_reset",
    "reentries",
    "footholds_made",
    "footholds_left",
    "false_alerts",
    "false_evictions",
    "blocked_benign",
    "minutes_to_all_evicted",
    "still_working",
)


def bench(seeds: list[int] | tuple[int, ...] = HELD_OUT) -> dict[str, Any]:
    races = [race(seed, c) for seed in seeds for c in CONTENDERS]
    rows = [{k: r[k] for k in KEEP} for r in races]

    def gate(c: str) -> dict[str, Any]:
        rs = [r for r in rows if r["contender"] == c]
        return {
            "races": len(rs),
            "phished": sum(r["phished"] for r in rs),
            "attacker_hours": round(sum(r["attacker_hours"] for r in rs), 1),
            "uses_after_reset": sum(r["uses_after_reset"] for r in rs),
            "reentries": sum(r["reentries"] for r in rs),
            "footholds_left": sum(r["footholds_left"] for r in rs),
            "false_alerts": sum(r["false_alerts"] for r in rs),
            "all_evicted": sum(r["minutes_to_all_evicted"] is not None for r in rs),
        }

    return {
        "schema": SCHEMA,
        "release": "8.0",
        "seeds": list(seeds),
        "races": rows,
        "gate": {c: gate(c) for c in CONTENDERS},
    }


def median_over(rs: list[dict[str, Any]]) -> float | None:
    """The median minutes to everyone evicted, a race not over counting as never: None when the
    median falls on a race that never ended."""
    inf = float("inf")
    s = sorted(
        inf if r["minutes_to_all_evicted"] is None else float(r["minutes_to_all_evicted"])
        for r in rs
    )
    if not s:
        return None
    mid = len(s) // 2
    m = s[mid] if len(s) % 2 else (s[mid - 1] + s[mid]) / 2
    return None if m == inf else m


def _hours(minutes: float) -> str:
    return f"{minutes / 60:.1f} h"


def markdown(b: dict[str, Any]) -> str:
    rows: list[dict[str, Any]] = b["races"]
    g = b["gate"]
    v8 = [r for r in rows if r["contender"] == "react-v8"]
    blocked = [r for r in rows if r["contender"] == "blocked"]
    out = [
        "# Results: v8.0 session races",
        "",
        "> **Simulated. Never run against a real account.** A device code phishing campaign",
        "> against an org's people: Entra, GitHub and IAM Identity Center. A person who approves",
        "> a code hands over a session; the attacker registers a device, adds a method, and",
        "> reaches GitHub and AWS through single sign-on. Written by",
        "> `reflex race bench --release 8.0`; every race replays from its seed.",
        "",
        f"Seeds {b['seeds'][0]} to {b['seeds'][-1]} (held out), {len(rows)} races, each "
        f"{HORIZON // DAY} days. {sum(r['lures'] for r in v8)} lures, "
        f"{g['react-v8']['phished']} people phished; with device code blocked in Entra, "
        f"{g['blocked']['phished']}.",
        "",
        "| Contender | People phished | Attacker hours (all people) | Attacker hours per "
        "person (median) | Uses after a password reset | Got back in after a revoke or reset | "
        "Footholds left at the end | Alerts on people's own device code | Everyone evicted "
        "(median of all races) | Races not over |",
        "|---|---|---|---|---|---|---|---|---|---|",
    ]
    for c in CONTENDERS:
        rs = [r for r in rows if r["contender"] == c]
        over = median_over(rs)
        out.append(
            f"| `{c}` | {sum(r['phished'] for r in rs)} | "
            f"{sum(r['attacker_hours'] for r in rs):,.0f} | "
            f"{_median([r['median_hours'] for r in rs]):.1f} | "
            f"{sum(r['uses_after_reset'] for r in rs)} | {sum(r['reentries'] for r in rs)} | "
            f"{sum(r['footholds_left'] for r in rs)} of {sum(r['footholds_made'] for r in rs)} | "
            f"{sum(r['false_alerts'] for r in rs)} | "
            f"{'never' if over is None else _hours(over)} | "
            f"{sum(r['minutes_to_all_evicted'] is None for r in rs)} of {len(rs)} |"
        )
    out += [
        "",
        "Attacker hours add up every phished person's hours with anything that worked: a "
        "session, a device, an OAuth token, a portal or role session. Everyone evicted is from "
        "the first phish until the last foothold ends; a race with nobody phished is over at "
        "0. A race not over had something still working, or planted, when the week ended.",
        "",
        "## What the contenders do",
        "",
        f"- `manual`: {int(REPORT_P * 100)}% of phished people report it, "
        f"{REPORT_AFTER[0] // HOUR} to {REPORT_AFTER[1] // HOUR} hours later; the helpdesk "
        f"resets the password {START} minutes after. Nobody looks at devices, methods, GitHub "
        "or AWS.",
        "- `revoke`: on a person's first alert or report, revoke their sign-in sessions, then "
        f"reset the password {STEP} minutes later: the common playbook. Each alert on a person "
        "using device code for real costs them a revoke and a reset too.",
        f"- `react-v8`: {ONCALL} minutes after the first alert (or a report), scope the "
        f"campaign by its network ({SCOPE} minutes), then {TEAM} people evict person by person "
        f"in the order that holds, {STEP} minutes a step: devices, methods, sessions, password; "
        "OAuth tokens, then what they pushed; portal sessions, then role sessions. Every "
        f"{RESCOPE // HOUR} hours, status and scope again: a foothold used after its step is "
        "evicted again, and newly found people are added.",
        "- `blocked`: `react-v8` with device code sign-in blocked in Entra by Conditional "
        "Access (`reflex sessions check`). Entra lures stop working. GitHub and Identity "
        "Center lures still work, and raise no Entra alert. A person who starts using device "
        "code for real this week is blocked too.",
        "",
        "## The gate (BUILD_PLAN 28.6)",
        "",
        f"`react-v8` in {g['react-v8']['races']} races: {g['react-v8']['uses_after_reset']} "
        f"uses after a reset against {g['revoke']['uses_after_reset']} for `revoke`; "
        f"{g['react-v8']['reentries']} times back in against {g['revoke']['reentries']}; "
        f"{g['react-v8']['footholds_left']} footholds left against "
        f"{g['revoke']['footholds_left']}; everyone evicted in {g['react-v8']['all_evicted']} "
        f"of {g['react-v8']['races']}.",
        "",
        "## Where v8.0 still loses",
        "",
        f"- **Hours before anyone acts.** `react-v8` gave the attacker "
        f"{g['react-v8']['attacker_hours']:,.0f} hours across {len(v8)} races. The alert, the "
        "on-call and the scope come first, and until the first step "
        "everything the attacker took works. Eviction itself is minutes a person.",
        f"- **Alerts on real users.** {g['react-v8']['false_alerts']} alerts were on people "
        "who started using device code for real. Scope by network leaves them out of the "
        "eviction, but someone has to look; `revoke` would revoke and reset each of them (counted, "
        "not modelled).",
        f"- **Blocking isn't everything.** With Entra's device code blocked, "
        f"{g['blocked']['phished']} people were still phished through GitHub and IAM "
        "Identity Center, which have no such switch; with no Entra alert, only a report "
        f"starts the response: races not over, "
        f"{sum(r['minutes_to_all_evicted'] is None for r in blocked)} of {len(blocked)}. "
        f"{sum(r['blocked_benign'] for r in blocked)} people who needed device code were "
        "blocked.",
        "",
        "## Assumed, not measured",
        "",
        f"- {TARGETS[0]} to {TARGETS[1]} of {PEOPLE[0]} to {PEOPLE[1]} people get a lure over "
        f"{SPREAD // HOUR} hours; a lure works with probability {PHISH_P}. "
        f"{int(VETERAN_P * 100)}% of people use device code for real; {NEW_DC[0]} to "
        f"{NEW_DC[1]} start this week.",
        f"- After an Entra lure the attacker registers a device with probability {DEVICE_P} "
        f"within {DEVICE_AFTER[0]} to {DEVICE_AFTER[1]} minutes, and adds a method with "
        f"probability {METHOD_P}. With self-service password reset on (half the orgs), that "
        "method resets the password back. A device's token survives a revoke and a reset: "
        "Microsoft's revoke documentation doesn't say it ends a Primary Refresh Token, and "
        "incident reports say it doesn't. TODO(verify).",
        f"- An Identity Center portal session lasts {PORTAL_TTL // HOUR} hours, a role session "
        f"{ROLE_TTL // HOUR}. TODO(verify): the defaults.",
        f"- Sign-ins can be read {SIGNIN_DELAY} minutes after, audit records {AUDIT_DELAY}. "
        "TODO(verify): Entra log latency.",
        "- This race works above the logs: it doesn't run Reflex's detectors. The two new "
        "detectors are tested on their fixtures (docs/detectors.md).",
        "- The org, its people, the attacker and the responders are a model. Live: not measured.",
        "",
    ]
    return "\n".join(out)


# -- One race as a file for Arc (reflex race sessions) -------------------------------------------

RACE_FILE = "session-race.json"
T0 = "2026-12-01T00:00:00+00:00"  # minute 0: a made-up date for Arc's clock
KINDS = ("session", "device", "method", "oauth-token", "workflow", "portal-session")


def _spans(acc: Access) -> list[dict[str, Any]]:
    """Each foothold, when it was made and when it stopped working (None: still at the end)."""
    on = {
        "session": acc.session,
        "device": acc.device,
        "method": acc.method,
        "oauth-token": acc.oauth,
        "workflow": acc.planted,
        "portal-session": acc.portal,
    }
    out = []
    for kind, at in acc.made():
        end = next((t for t in range(at, HORIZON, TICK) if not on[kind](t)), None)
        out.append({"kind": kind, "at": at, "end": end})
    return out


def record(seed: int, contender: str) -> dict[str, Any]:
    """One race with what Arc draws: each phished person, their footholds and the steps taken."""
    if contender not in CONTENDERS:
        raise ValueError(f"contender: one of {', '.join(CONTENDERS)}")
    r = Race(world(seed), contender)
    result = r.run()
    victims: list[dict[str, Any]] = []
    for v in r.victims:
        acc = Access(v, r.steps[v.person], r.w.sspr)
        victims.append(
            {
                "person": v.person,
                "lure": v.lure,
                "phished_at": v.at,
                "footholds": _spans(acc),
                "steps": sorted(
                    ({"kind": k, "at": t} for k, ts in r.steps[v.person].items() for t in ts),
                    key=lambda s: (s["at"], ORDER.index(s["kind"])),
                ),
                "reentries": [{"at": t, "how": how} for t, how in acc.reentries],
                "evicted_at": acc.end(),
            }
        )
    steps = [s["at"] for v in victims for s in v["steps"]]
    first = min((v["phished_at"] for v in victims), default=None)
    over = result["minutes_to_all_evicted"]
    return {
        "schema": SCHEMA,
        "kind": "session-race",
        "simulated": True,
        "t0": T0,
        "unit": "minutes",
        "horizon_minute": HORIZON,
        "org": {"federated": r.w.federated, "github_sso": r.w.github_sso, "sspr": r.w.sspr},
        "victims": victims,
        "alerts": [{"at": t, "person": p, "what": w} for t, p, w in r.alerts],
        "stages": {
            "first_phish": first,
            "first_alert": result["first_alert"],
            "first_step": min(steps, default=None),
            "all_evicted": None if over is None or first is None else first + over,
        },
        **{k: v for k, v in result.items() if k != "victims"},
    }
