"""The outbreak race (BUILD_PLAN 25.2 goal 5, milestone E5).

A simulated organisation: repositories, the credentials their Actions secrets hold, tokens that
can write repositories, AWS keys that can read Secrets Manager, and secrets kept there. A
poisoned action version runs in some repositories' jobs until the IOC is public; a worm takes
what each run exposes, pushes to every repository a stolen token can write (each push makes that
repository's next run expose its secrets too), and re-reads values through every reader still
alive: a rotated secret is re-stolen if anything stolen can still read it.

Three contenders work the same incident at the same human pace, one task every
``HUMAN_STEP``, starting when the IOC is public:

- ``manual``: rotates from a list in name order, and cleans repositories the worm pushed to.
- ``react-v3``: the same people, and v3.0's React, which contains an AWS key or Entra app once
  the worm uses it and an alert fires, one alert at a time under its caps.
- ``react-v5``: v5.0. Scope and plan; the people follow the waves, never rotating a credential
  while anything still live can read it; outbreak mode contains every Confirmed key it can,
  wave by wave, under ``caps.outbreak``; the spreading detector shows each push.

Simulated, like every race: nothing leaves this machine. Every number replays from its seed."""

from __future__ import annotations

import hashlib
import json
import random
from dataclasses import dataclass, field
from typing import Any

from reflex_responder.outbreak.plan import Node, waves

SCHEMA = 1
CONTENDERS = ("manual", "react-v3", "react-v5")
CONTAINABLE = frozenset({"aws_key", "entra_secret"})  # Tier 1 in React
HUMAN_STEP = 20  # minutes per task
START = 30  # minutes from the IOC to the first task: read the advisory, find the list
RATIFY = 15  # the example policy's ratify window
CAPS_V3 = (3, 10)  # per hour, per day: the example policy
CAPS_OUTBREAK = 20  # per hour
# Assumed, not computed: this race models the incident above the logs, so it doesn't run the
# detectors. Each is a delay the results page names.
DETECT = 2  # minutes from a stolen key's use to its alert (react-v3, react-v5)
SPREAD_SEEN = 5  # minutes from a push to the spreading alert (react-v5)
POLL = 30  # minutes between the worm's reads of a store
INFECTED_RUN = 60  # minutes between runs of a repository the worm pushed to
REPLAN = 120  # react-v5 scopes and plans again this often
HORIZON = 48 * 60  # minutes after the IOC that the race ends
SAMPLE = 30  # minutes between points of the spread series Arc draws
T0 = "2026-03-14T00:00:00Z"  # a fake clock for Arc: minute 0 of the race


@dataclass
class Cred:
    id: str
    kind: str  # aws_key, gh_token, npm_token, entra_secret
    held_in: set[str] = field(default_factory=set)  # repositories whose Actions secrets hold it
    stored: bool = False  # also kept in Secrets Manager
    write: set[str] = field(default_factory=set)  # gh_token: repositories it can write
    reads_store: bool = False  # aws_key: can read Secrets Manager


@dataclass
class World:
    seed: int
    repos: list[str]
    affected: set[str]  # repositories whose jobs ran the poisoned version
    creds: dict[str, Cred]
    runs: dict[str, list[int]]  # affected repository -> run times before the IOC
    ioc: int  # minutes after the first poisoned run that the IOC is public


def world(seed: int) -> World:
    """A fake org. Names are fake and every value is made up."""
    rng = random.Random(seed)  # noqa: S311 - a reproducible simulation
    repos = [f"example-org/r{n:02d}" for n in range(1, 21)]
    affected = {r for r in repos if rng.random() < 0.5}
    creds: dict[str, Cred] = {}

    def add(c: Cred) -> None:
        creds[c.id] = c

    for n, r in enumerate(repos, start=1):
        if rng.random() < 0.6:
            add(Cred(f"aws-key-{n:02d}", "aws_key", {r}, reads_store=rng.random() < 0.35))
    for n in range(1, 6):
        held = set(rng.sample(repos, rng.randint(1, 2)))
        add(
            Cred(f"gh-token-{n}", "gh_token", held, write=set(rng.sample(repos, rng.randint(2, 5))))
        )
    for n in range(1, 4):
        add(Cred(f"npm-token-{n}", "npm_token", set(rng.sample(repos, rng.randint(1, 3)))))
    for n in range(1, 5):
        add(
            Cred(
                f"entra-secret-{n}",
                "entra_secret",
                set(rng.sample(repos, 1)) if rng.random() < 0.6 else set(),
                stored=True,
            )
        )
    for c in creds.values():
        if c.kind == "gh_token" and rng.random() < 0.4:
            c.stored = True
    ioc = rng.randint(300, 480)
    runs: dict[str, list[int]] = {}
    for r in sorted(affected):
        t, times = rng.randint(0, 120), []
        while t < ioc:
            times.append(t)
            t += rng.randint(60, 240)
        runs[r] = times
    return World(seed, repos, affected, creds, runs, ioc)


def readers_of(w: World) -> dict[str, set[str]]:
    """Full reader graph over the org: node -> what it can read. Nodes are credentials and
    ``push:<repo>`` (the worm's change in a repository, live until cleaned)."""
    out: dict[str, set[str]] = {c: set() for c in w.creds}
    out.update({f"push:{r}": set() for r in w.repos})
    for c in w.creds.values():
        for r in sorted(c.write):
            out[c.id].add(f"push:{r}")
            out[c.id] |= {x.id for x in w.creds.values() if r in x.held_in and x.id != c.id}
        if c.reads_store:
            out[c.id] |= {x.id for x in w.creds.values() if x.stored and x.id != c.id}
    for r in w.repos:
        out[f"push:{r}"] = {x.id for x in w.creds.values() if r in x.held_in}
    return out


class Race:
    def __init__(self, w: World, contender: str) -> None:
        self.w = w
        self.c = contender
        self.rng = random.Random(f"{w.seed}:{contender}")  # noqa: S311
        self.graph = readers_of(w)
        self.version = dict.fromkeys(w.creds, 0)
        self.stolen: dict[str, set[int]] = {c: set() for c in w.creds}
        self.contained: set[str] = set()
        self.stolen_at: dict[str, int] = {}
        self.pushed: dict[str, int] = {}  # repository -> when; removed when cleaned
        self.pushed_ever: set[str] = set()
        self.push_due: dict[str, int] = {}
        self.uses: list[tuple[int, str, int]] = []  # (time, credential, version)
        self.alerted: set[tuple[str, int]] = set()
        self.queue: list[dict[str, Any]] = []  # React actions
        self.applied: list[tuple[int, bool]] = []  # (time, outbreak?)
        self.re_stolen = 0
        self.rotations = 0
        self.done: set[str] = set()  # human tasks finished (credential or push:<repo>)
        self.busy_until = w.ioc + START
        self.known: set[str] = set()  # react-v5: what scope, the plan and spreading alerts show
        self.last_plan = -REPLAN
        self.declared: set[str] = set()
        self.timeline: list[dict[str, Any]] = []
        self.all_dead_since: int | None = None
        self.pending: list[tuple[int, str]] = []  # (when, task) people are working on
        self.series: list[dict[str, int]] = []  # every SAMPLE minutes, for Arc; not in results
        self.alert_times: list[int] = []  # for Arc; not in results

    # -- The worm ---------------------------------------------------------------------------

    def live(self, cred: str) -> bool:
        return self.version[cred] in self.stolen[cred] and cred not in self.contained

    def steal(self, cred: str, t: int, how: str) -> None:
        v = self.version[cred]
        if v in self.stolen[cred] or cred in self.contained:
            return
        self.stolen[cred].add(v)
        self.stolen_at.setdefault(cred, t)
        if v > 0:
            self.re_stolen += 1
            self.timeline.append({"t": t, "what": "re-stolen", "credential": cred, "how": how})
        else:
            self.timeline.append({"t": t, "what": "stolen", "credential": cred, "how": how})
        kind = self.w.creds[cred].kind
        if kind in CONTAINABLE:
            self.uses.append((t + self.rng.randint(5, 20), cred, v))

    def expose(self, repo: str, t: int, how: str) -> None:
        for c in sorted(self.w.creds.values(), key=lambda x: x.id):
            if repo in c.held_in:
                self.steal(c.id, t, how)

    def worm(self, t: int) -> None:
        if t < self.w.ioc:
            for r, times in self.w.runs.items():
                if t in times:
                    self.expose(r, t, f"poisoned run in {r}")
        for r, since in sorted(self.pushed.items()):
            if (t - since) % INFECTED_RUN == 2:
                self.expose(r, t, f"pushed workflow in {r}")
        writers: dict[str, bool] = {}
        for c in self.w.creds.values():
            if c.kind == "gh_token" and self.live(c.id):
                for r in c.write:
                    writers[r] = True
        for r in sorted(writers):
            if r in self.pushed:
                continue
            due = self.push_due.setdefault(r, t + self.rng.randint(10, 40))
            if t >= due:
                self.pushed[r] = t
                self.pushed_ever.add(r)
                self.push_due.pop(r, None)
                self.timeline.append({"t": t, "what": "pushed", "repo": r})
        for r in [r for r in self.push_due if r not in writers]:
            del self.push_due[r]
        for c in self.w.creds.values():
            if c.reads_store and self.live(c.id) and (t - self.stolen_at[c.id]) % POLL == 0:
                for x in sorted(self.w.creds.values(), key=lambda x: x.id):
                    if x.stored:
                        self.steal(x.id, t, f"read from Secrets Manager with {c.id}")
                self.uses.append((t, c.id, self.version[c.id]))

    # -- React ------------------------------------------------------------------------------

    def react(self, t: int) -> None:
        if self.c == "manual":
            return
        for when, cred, v in self.uses:
            if when + DETECT == t and self.version[cred] == v and (cred, v) not in self.alerted:
                self.alerted.add((cred, v))
                self.alert_times.append(t)
                self.queue.append({"cred": cred, "due": t + RATIFY, "outbreak": False, "wave": 0})
        for a in sorted(self.queue, key=lambda a: (a["wave"], a["due"], a["cred"])):
            if a["due"] > t or a.get("status"):
                continue
            if a["cred"] in self.contained:
                a["status"] = "noop"
                continue
            if a["outbreak"]:
                earlier = [
                    b
                    for b in self.queue
                    if b["outbreak"] and not b.get("status") and b["wave"] < a["wave"]
                ]
                hour = sum(1 for x, ob in self.applied if ob and t - 60 < x <= t)
                if earlier or hour >= CAPS_OUTBREAK:
                    continue
            else:
                hour = sum(1 for x, ob in self.applied if not ob and t - 60 < x <= t)
                day = sum(1 for x, ob in self.applied if not ob and t - 1440 < x <= t)
                if hour >= CAPS_V3[0] or day >= CAPS_V3[1]:
                    continue
            a["status"] = "applied"
            self.contained.add(a["cred"])
            self.applied.append((t, a["outbreak"]))
            self.timeline.append(
                {
                    "t": t,
                    "what": "contained",
                    "credential": a["cred"],
                    "by": "outbreak mode" if a["outbreak"] else "alert",
                }
            )

    # -- People -----------------------------------------------------------------------------

    def _manual_list(self, t: int) -> list[str]:
        """What the people know to do: every secret the affected and pushed repositories hold,
        and every repository the worm pushed to, by name."""
        repos = self.w.affected | set(self.pushed)
        items = {c.id for c in self.w.creds.values() if c.held_in & repos}
        items |= {f"push:{r}" for r in self.pushed}
        return sorted(items - self.done)

    def _plan(self, t: int) -> None:
        """react-v5: scope (the poisoned runs), the spreading alert (each push), and the plan's
        reach: everything a known credential can read is at risk too."""
        known = {c.id for c in self.w.creds.values() if c.held_in & self.w.affected}
        known |= {f"push:{r}" for r in self.pushed_ever if t >= self.pushed_ever_at(r)}
        known |= {
            c.id
            for c in self.w.creds.values()
            if c.held_in & {r for r in self.pushed_ever if t >= self.pushed_ever_at(r)}
        }
        todo = sorted(known)
        while todo:  # reach: what a known credential can read is known at risk
            n = todo.pop()
            for m in self.graph[n]:
                if m not in known and not m.startswith("push:"):
                    known.add(m)
                    todo.append(m)
        self.known = known
        self.last_plan = t
        nodes = {n: Node(n, "", "", "") for n in known}
        for n in known:
            nodes[n].reads = self.graph[n] & known
        order = {n: i for i, wave in enumerate(waves(nodes), start=1) for n in wave}
        for n in sorted(known - self.declared):
            if n.startswith("push:") or self.w.creds[n].kind not in CONTAINABLE:
                continue
            if not self.w.creds[n].held_in & self.w.affected:
                continue  # outbreak mode contains Confirmed exposures only
            self.declared.add(n)
            self.queue.append({"cred": n, "due": t + RATIFY, "outbreak": True, "wave": order[n]})

    def pushed_ever_at(self, r: str) -> int:
        at = [e["t"] for e in self.timeline if e["what"] == "pushed" and e["repo"] == r]
        return min(at) + SPREAD_SEEN if at else 1 << 30

    def _possibly_live(self, n: str) -> bool:
        if n.startswith("push:"):
            return n.removeprefix("push:") in self.pushed
        return n in self.known and n not in self.done and n not in self.contained

    def _blocked(self, x: str) -> bool:
        """react-v5: something possibly live can still reach ``x`` in the reader graph."""
        seen, todo = set(), [n for n in self.graph if x in self.graph[n] and n != x]
        while todo:
            n = todo.pop()
            if n in seen:
                continue
            seen.add(n)
            if self._possibly_live(n) and not self._same_cycle(n, x):
                return True
            todo += [m for m in self.graph if n in self.graph[m] and m != x]
        return False

    def _same_cycle(self, a: str, b: str) -> bool:
        return self._reaches(a, b) and self._reaches(b, a)

    def _reaches(self, a: str, b: str) -> bool:
        seen, todo = {a}, [a]
        while todo:
            for m in self.graph[todo.pop()]:
                if m == b:
                    return True
                if m not in seen:
                    seen.add(m)
                    todo.append(m)
        return False

    def _v5_next(self, t: int) -> list[str]:
        """The next task: the first item, by wave, that nothing live can reach; a cycle goes
        together, as one task."""
        nodes = {n: Node(n, "", "", "") for n in self.known}
        for n in self.known:
            nodes[n].reads = self.graph[n] & self.known
        for wave in waves(nodes):
            for x in wave:
                if x in self.done or x in self.contained:
                    continue
                if x.startswith("push:") and x.removeprefix("push:") not in self.pushed:
                    continue
                if self._blocked(x):
                    continue
                group = [y for y in wave if y != x and self._same_cycle(x, y)]
                return [x, *[y for y in group if y not in self.done]]
        return []

    def people(self, t: int) -> None:
        if t < self.busy_until:
            return
        if self.c == "react-v5":
            if t - self.last_plan >= REPLAN or any(
                f"push:{r}" not in self.known and t >= self.pushed_ever_at(r) for r in self.pushed
            ):
                self._plan(t)
            task = self._v5_next(t)
        else:
            items = [
                i
                for i in self._manual_list(t)
                if not (self.c == "react-v3" and i in self.contained)
            ]
            task = items[:1]
        if not task:
            return
        self.busy_until = t + HUMAN_STEP * len(task)
        for x in task:
            self._finish_later(x, self.busy_until)

    def _finish_later(self, x: str, at: int) -> None:
        self.pending.append((at, x))

    def finish(self, t: int) -> None:
        for at, x in [p for p in self.pending if p[0] == t]:
            self.pending.remove((at, x))
            self.done.add(x)
            if x.startswith("push:"):
                r = x.removeprefix("push:")
                if self.pushed.pop(r, None) is not None:
                    self.timeline.append({"t": t, "what": "cleaned", "repo": r})
                continue
            if x in self.contained:
                continue
            self.version[x] += 1
            self.rotations += 1
            self.timeline.append({"t": t, "what": "rotated", "credential": x})

    # -- The race ---------------------------------------------------------------------------

    def anything_live(self) -> bool:
        return bool(self.pushed) or any(self.live(c) for c in self.w.creds)

    def run(self) -> dict[str, Any]:
        end = self.w.ioc + HORIZON
        for t in range(end + 1):
            self.finish(t)
            self.worm(t)
            self.react(t)
            if t % SAMPLE == 0:
                live = sum(self.live(c) for c in self.w.creds)
                ever = sum(bool(self.stolen[c]) for c in self.w.creds)
                self.series.append(
                    {"t": t, "stolen": ever, "live": live, "pushed": len(self.pushed)}
                )
            if t >= self.w.ioc:
                self.people(t)
                if self.anything_live():
                    self.all_dead_since = None
                elif self.all_dead_since is None:
                    self.all_dead_since = t
        stolen = sorted(c for c in self.w.creds if self.stolen[c])
        return {
            "seed": self.w.seed,
            "contender": self.c,
            "credentials": len(self.w.creds),
            "stolen": len(stolen),
            "re_stolen": self.re_stolen,
            "repos_infected": len(self.pushed_ever),
            "minutes_to_all_dead": (
                self.all_dead_since - self.w.ioc if self.all_dead_since is not None else None
            ),
            "still_working": sorted(c for c in self.w.creds if self.live(c)),
            "contained_by_outbreak_mode": sum(1 for _, ob in self.applied if ob),
            "contained_by_alerts": sum(1 for _, ob in self.applied if not ob),
            "rotations": self.rotations,
            "ioc_minute": self.w.ioc,
            "timeline": self.timeline,
        }


def race(seed: int, contender: str) -> dict[str, Any]:
    if contender not in CONTENDERS:
        raise ValueError(f"contender: one of {', '.join(CONTENDERS)}")
    return Race(world(seed), contender).run()


def pinned_hash(seed: int = 7) -> str:
    rows = [race(seed, c) for c in CONTENDERS]
    return hashlib.sha256(json.dumps(rows, sort_keys=True).encode()).hexdigest()


# -- The bench (reflex race bench --release 5.0) -------------------------------------------------

HELD_OUT = tuple(range(111, 121))
KEEP = (
    "seed",
    "contender",
    "credentials",
    "stolen",
    "re_stolen",
    "repos_infected",
    "minutes_to_all_dead",
    "still_working",
    "contained_by_outbreak_mode",
    "contained_by_alerts",
    "rotations",
    "ioc_minute",
)


def bench(seeds: list[int] | tuple[int, ...] = HELD_OUT) -> dict[str, Any]:
    races = [race(seed, c) for seed in seeds for c in CONTENDERS]
    rows = [{k: r[k] for k in KEEP} for r in races]
    example = {r["contender"]: r["timeline"] for r in races if r["seed"] == seeds[0]}
    v5 = [r for r in rows if r["contender"] == "react-v5"]
    return {
        "schema": SCHEMA,
        "release": "5.0",
        "seeds": list(seeds),
        "races": rows,
        "example": {"seed": seeds[0], "timelines": example},
        "gate": {
            "races": len(v5),
            "re_stolen": sum(r["re_stolen"] for r in v5),
            "still_working": sum(len(r["still_working"]) for r in v5),
            "all_dead": sum(r["minutes_to_all_dead"] is not None for r in v5),
        },
    }


def _median(values: list[int]) -> float:
    s = sorted(values)
    mid = len(s) // 2
    return float(s[mid]) if len(s) % 2 else (s[mid - 1] + s[mid]) / 2


def _hours(minutes: float) -> str:
    return f"{minutes / 60:.1f} h"


def markdown(b: dict[str, Any]) -> str:
    rows: list[dict[str, Any]] = b["races"]
    out = [
        "# Results: v5.0 outbreak races",
        "",
        "> **Simulated. Never run against a real account.** A poisoned action version runs in a",
        "> fake org's jobs until the IOC is public; a worm takes every secret those runs expose,",
        "> pushes to every repository a stolen token can write, and re-reads rotated values",
        "> through any reader still alive. Written by `reflex race bench --release 5.0`; every",
        "> race replays from its seed.",
        "",
        f"Seeds {b['seeds'][0]} to {b['seeds'][-1]} (held out), {len(rows)} races. Each contender "
        f"has the same people, one task every {HUMAN_STEP} minutes from {START} minutes after the "
        f"IOC; the race ends {HORIZON // 60} hours after it.",
        "",
        "| Contender | Stolen (median) | Re-stolen after rotation | Repositories pushed to "
        "(median) | All dead after the IOC (median) | Races not over in 48 h | Still working "
        "at the end |",
        "|---|---|---|---|---|---|---|",
    ]
    for c in CONTENDERS:
        rs = [r for r in rows if r["contender"] == c]
        dead = [r["minutes_to_all_dead"] for r in rs if r["minutes_to_all_dead"] is not None]
        out.append(
            f"| `{c}` | {_median([r['stolen'] for r in rs]):.0f} | "
            f"{sum(r['re_stolen'] for r in rs)} | "
            f"{_median([r['repos_infected'] for r in rs]):.0f} | "
            f"{_hours(_median(dead)) if dead else '-'} | "
            f"{sum(r['minutes_to_all_dead'] is None for r in rs)} of {len(rs)} | "
            f"{sum(len(r['still_working']) for r in rs)} |"
        )
    g = b["gate"]
    out += [
        "",
        "## What the contenders do",
        "",
        "- `manual`: rotates every secret the affected repositories hold, and cleans every "
        "repository the worm pushed to, in name order, once each.",
        "- `react-v3`: the same people, and v3.0's React: an AWS key or Entra app the worm uses "
        "raises an alert, and React contains it after the 15-minute ratify window, under the "
        "example policy's caps (3 an hour, 10 a day).",
        "- `react-v5`: v5.0. The people follow `reflex outbreak plan`: a credential is rotated "
        "only when nothing still live can read it, so readers (tokens that can write "
        "repositories, keys that can read Secrets Manager) and pushed repositories go first. "
        "Outbreak mode contains every Confirmed AWS key and Entra app, wave by wave, under "
        f"`caps.outbreak: {CAPS_OUTBREAK}`. The spreading alert shows each push.",
        "",
        "## The gate (BUILD_PLAN 25.6)",
        "",
        f"`react-v5` in {g['races']} races: re-stolen {g['re_stolen']} times; "
        f"{g['still_working']} stolen credentials still working at the end; every stolen "
        f"credential dead in {g['all_dead']} of {g['races']}.",
        "",
        "## What this doesn't show",
        "",
        "- The org, the worm and the people are a model, not a measurement. Live: not measured.",
        "- This race works above the logs: it doesn't run Reflex's detectors. It assumes an "
        f"alert {DETECT} minutes after the worm uses a stolen key, and the spreading alert "
        f"{SPREAD_SEEN} minutes after each push. The detectors themselves are tested on their "
        "fixtures, and the v1.0 to v3.0 races run them on logs.",
        "- `manual` and `react-v3` never learn that a value they rotated was taken again: they "
        "have no list of who can read what. That is the difference being measured.",
        "- Containment (deactivating a key) hands out no new value, so it can't be re-stolen. "
        "Rotation does, which is why the order matters.",
        "",
    ]
    return "\n".join(out)


# -- One race as a file for Arc (reflex race outbreak) -------------------------------------------

RACE_FILE = "outbreak-race.json"


def record(seed: int, contender: str) -> dict[str, Any]:
    """One race with what Arc draws: each credential's end state, the waves over everything
    stolen or at risk, and the spread over time. Simulated."""
    if contender not in CONTENDERS:
        raise ValueError(f"contender: one of {', '.join(CONTENDERS)}")
    w = world(seed)
    r = Race(w, contender)
    result = r.run()
    at_risk = {c for c in w.creds if r.stolen[c]} | {f"push:{x}" for x in r.pushed_ever}
    todo = sorted(at_risk)
    while todo:
        for m in sorted(r.graph[todo.pop()]):
            if m not in at_risk and not m.startswith("push:"):
                at_risk.add(m)
                todo.append(m)
    nodes = {n: Node(n, "", "", "") for n in at_risk}
    for n in at_risk:
        nodes[n].reads = r.graph[n] & at_risk
    order = waves(nodes)
    wave_of = {n: i for i, wv in enumerate(order, start=1) for n in wv}
    restolen: dict[str, int] = {}
    for e in r.timeline:
        if e["what"] == "re-stolen":
            restolen[e["credential"]] = restolen.get(e["credential"], 0) + 1

    def state(c: str) -> str:
        if r.live(c):
            return "live"
        if c in r.contained:
            return "contained"
        if r.stolen[c]:
            return "rotated" if r.version[c] > max(r.stolen[c]) else "dead"
        return "at risk" if c in at_risk else "never stolen"

    creds = [
        {
            "id": c.id,
            "kind": c.kind,
            "held_in": sorted(c.held_in),
            "stored": c.stored,
            "write": sorted(c.write),
            "reads_store": c.reads_store,
            "wave": wave_of.get(c.id),
            "stolen_at": r.stolen_at.get(c.id),
            "re_stolen": restolen.get(c.id, 0),
            "state": state(c.id),
        }
        for c in sorted(w.creds.values(), key=lambda x: x.id)
    ]
    first_run = min((t for times in w.runs.values() for t in times), default=0)
    firsts = {
        what: min((e["t"] for e in r.timeline if e["what"] == what), default=None)
        for what in ("stolen", "contained", "rotated")
    }
    contain = min(
        (x for x in (firsts["contained"], firsts["rotated"]) if x is not None), default=None
    )
    alert = min([w.ioc, *r.alert_times])
    # The series ends two hours after the last change, so the chart shows the incident, not the
    # quiet hours after it.
    last, prev = 0, None
    for pt in r.series:
        now = (pt["stolen"], pt["live"], pt["pushed"])
        if now != prev:
            last, prev = pt["t"], now
    series = [pt for pt in r.series if pt["t"] <= max(last + 120, w.ioc + 240)]
    return {
        "schema": SCHEMA,
        "kind": "outbreak-race",
        "simulated": True,
        "t0": T0,
        "seed": seed,
        "contender": contender,
        "ioc_minute": w.ioc,
        "horizon_minute": w.ioc + HORIZON,
        "repos": w.repos,
        "affected": sorted(w.affected),
        "pushed": sorted(r.pushed_ever),
        "credentials": creds,
        "waves": [list(wv) for wv in order],
        "series": series,
        "stages": {
            "first_run": first_run,
            "first_theft": firsts["stolen"],
            "ioc": w.ioc,
            "first_alert": alert,
            "first_contain": contain,
            "all_dead": r.all_dead_since,
        },
        "outcome": {k: result[k] for k in KEEP},
        "timeline": r.timeline[:2000],
    }
