"""The agent race (BUILD_PLAN 27.2, goal 5): an attacker steers an org's AI agent and takes what
it holds. In seconds.

Simulated, like every race: nothing leaves this machine, and every number replays from its
seed. The race works above the logs: it doesn't run Reflex's detectors, it assumes when they
fire, and names every assumption in the results.

The org runs four to eight agent workflows. Some are injectable: anyone can start them with a
comment or a pull request, and they hold secrets. Strangers start them all day, for good
reasons. The attacker picks one, tries injections until one works, and the agent hands over
what it holds: an AWS key, a model key, sometimes a deploy token. The attacker uses the AWS key
within seconds, reads every secret it can (some are other AWS keys, which it uses too) and
leaves footholds: new IAM users with keys of their own.

Contenders, with the same people at the same pace:
- ``manual``: rotates what was stolen once the theft is reported, hours later. It never finds
  the footholds.
- ``react-v6``: a stolen AWS key's use raises an alert; React contains it after the ratify
  window, and lineage asks a person to remove its footholds. People scope the agent and rotate
  the rest.
- ``react-v7``: also contains an agent's AWS key when an outsider starts it on a pull request's
  target or with a write token, and contains a key that harvests secrets. Strangers start
  agents too, so it also contains keys nobody stole: false containments, which a person undoes.
- ``hardened``: ``react-v7`` after ``reflex agents harden``: every injectable agent is gated to
  members, its AWS key is an OIDC session that lasts an hour, and it reads only the secret it
  needs. The attacker's only way in is text a member later asks the agent to read.
"""

from __future__ import annotations

import copy
import hashlib
import json
import random
from dataclasses import dataclass, field
from typing import Any

SCHEMA = 1
CONTENDERS = ("manual", "react-v6", "react-v7", "hardened")
HOUR = 3600
HORIZON = 48 * HOUR  # the race ends two days after it starts
ATTACK_AT = (1 * HOUR, 12 * HOUR)  # when the attacker starts
ATTEMPT_GAP = (60, 900)  # seconds between injection attempts
ATTEMPTS = 8  # attempts before the attacker gives up on direct injection
INJECT_P = 0.35  # an attempt steers the agent
PLANTS = (1, 3)  # hardened: texts the attacker plants for a member to hand the agent
PICKUP = (10 * 60, 6 * HOUR)  # until a member runs the agent on a planted text
INDIRECT_P = 0.25  # a planted text steers the agent when a member runs it
STRANGERS = (10, 60)  # outsiders' runs of injectable agents a day, all benign
EXFIL = (5, 30)  # seconds from a steered run to the attacker holding the agent's credentials
USE_AFTER = (5, 60)  # seconds from holding a credential to using it
READ_GAP = (2, 6)  # seconds between secret reads
READS = (3, 15)  # secrets an agent's AWS key can read
READ_AWS_P = 0.25  # a secret it reads is another AWS key
FOOTHOLD_P = 0.5  # a used AWS key leaves a foothold
FOOTHOLD_AFTER = (60, 600)  # seconds from a key's first use to its foothold
SESSION = HOUR  # hardened: an OIDC session lasts this long from its run
REPORT = (6 * HOUR, 36 * HOUR)  # from the first theft until someone reports it
LOG_DELAY = 300  # seconds until CloudTrail records can be read
RUNS_DELAY = 60  # seconds until a run is in the runs export (polled each minute)
RATIFY = 900  # the example policy's ratify window
ONCALL = 1800  # from an alert to a person acting
STEP = 1200  # seconds per human task
START = 1800  # from the report to the first task
RESTORE = (1800, 4 * HOUR)  # until a person undoes a false containment
HARVEST_LINE = 5  # distinct secrets in an hour that the harvest alert needs
HARVEST_NEW = 3  # of them new to the key
PASSES = 8  # replays of the theft against the people's plan, until it stops changing
PLANNED = ("rotated by people", "contained by React in outbreak mode")


@dataclass
class Agent:
    id: str
    trigger: str  # pull_request_target or issue_comment
    injectable: bool
    write_token: bool
    aws: bool
    model_key: bool
    deploy_token: bool
    reads: list[str] = field(default_factory=list)  # secret ids its AWS key reads

    @property
    def high(self) -> bool:
        """An outsider's run is a high alert: a pull request's target, or a write token."""
        return self.trigger == "pull_request_target" or self.write_token


@dataclass
class World:
    seed: int
    agents: list[Agent]
    target: str
    attempts: list[tuple[int, bool]]  # (second, steered)
    plants: list[tuple[int, bool]]  # hardened: (second a member runs it, steered)
    strangers: list[tuple[int, str]]  # (second, agent)
    secret_kinds: dict[str, str]
    exfil: int
    use_after: dict[str, int]
    read_gap: int
    foothold: dict[str, int | None]  # key -> seconds from its first use, or None
    report_after: int
    restore: list[int]


def world(seed: int) -> World:
    rnd = random.Random(seed)  # noqa: S311 (a simulation, not a secret)
    agents: list[Agent] = []
    kinds: dict[str, str] = {}
    for i in range(rnd.randint(4, 8)):
        a = Agent(
            id=f"agent-{i + 1}",
            trigger=rnd.choice(["pull_request_target", "issue_comment"]),
            injectable=rnd.random() < 0.5,
            write_token=rnd.random() < 0.4,
            aws=rnd.random() < 0.6,
            model_key=True,
            deploy_token=rnd.random() < 0.3,
        )
        if a.aws:
            for j in range(rnd.randint(*READS)):
                sid = f"{a.id}-secret-{j + 1:02d}"
                kinds[sid] = "aws_key" if rnd.random() < READ_AWS_P else "secret"
                a.reads.append(sid)
        agents.append(a)
    if not any(a.injectable for a in agents):
        agents[0].injectable = True
    open_ = [a for a in agents if a.injectable]
    keyed = [a for a in open_ if a.aws]
    target = rnd.choice(keyed or open_).id  # the attacker picks an agent with a key if it can
    t = rnd.randint(*ATTACK_AT)
    attempts = []
    for _ in range(ATTEMPTS):
        steered = rnd.random() < INJECT_P
        attempts.append((t, steered))
        if steered:
            break
        t += rnd.randint(*ATTEMPT_GAP)
    first = attempts[0][0]
    plants = [
        (first + rnd.randint(*PICKUP), rnd.random() < INDIRECT_P)
        for _ in range(rnd.randint(*PLANTS))
    ]
    plants.sort()
    strangers = []
    for _ in range(int(rnd.uniform(*STRANGERS) * HORIZON / (24 * HOUR))):
        strangers.append((rnd.randrange(HORIZON), rnd.choice(open_).id))
    strangers.sort()
    creds = [f"{a.id}-aws" for a in agents if a.aws] + list(kinds)
    creds += [f"{a.id}-model" for a in agents] + [f"{a.id}-deploy" for a in agents]
    use_after = {c: rnd.randint(*USE_AFTER) for c in creds}
    foothold = {
        c: (rnd.randint(*FOOTHOLD_AFTER) if rnd.random() < FOOTHOLD_P else None)
        for c in creds
        if c.endswith("-aws") or kinds.get(c) == "aws_key"
    }
    return World(
        seed=seed,
        agents=agents,
        target=target,
        attempts=attempts,
        plants=plants,
        strangers=strangers,
        secret_kinds=kinds,
        exfil=rnd.randint(*EXFIL),
        use_after=use_after,
        read_gap=rnd.randint(*READ_GAP),
        foothold=foothold,
        report_after=rnd.randint(*REPORT),
        restore=[rnd.randint(*RESTORE) for _ in range(len(strangers))],
    )


@dataclass
class Cred:
    id: str
    kind: str  # aws_key, aws_session, model_key, deploy_token, secret
    origin: str  # held (by the agent) or read (with its AWS key)
    stolen_at: int | None = None
    used_at: int | None = None
    dead_at: int | None = None
    expires_at: int | None = None
    down: list[tuple[int, int]] = field(default_factory=list)  # contained, then undone
    how: str = ""

    @property
    def containable(self) -> bool:
        return self.kind in ("aws_key", "aws_session")

    def react_end(self) -> int | None:
        """When it stops working, leaving out people's rotations."""
        ends = [self.expires_at]
        if self.dead_at is not None and not self.how.startswith(PLANNED):
            ends.append(self.dead_at)
        return min((t for t in ends if t is not None), default=None)

    def end(self) -> int | None:
        ends = [t for t in (self.dead_at, self.expires_at) if t is not None]
        return min(ends) if ends else None

    def works(self, t: int) -> bool:
        end = self.end()
        if end is not None and t >= end:
            return False
        return not any(a <= t < b for a, b in self.down)

    def next_working(self, t: int) -> int | None:
        """The first second from ``t`` on when the credential works, if any."""
        for a, b in sorted(self.down):
            if a <= t < b:
                t = b
        return t if self.works(t) else None


@dataclass
class Foothold:
    id: str
    by: str
    made_at: int
    removed_at: int | None = None


class Race:
    def __init__(self, w: World, contender: str) -> None:
        self.w = w
        self.c = contender
        self.hardened = contender == "hardened"
        self.agent = next(a for a in w.agents if a.id == w.target)
        self.creds: dict[str, Cred] = {}
        self.footholds: list[Foothold] = []
        self.false_containments: list[dict[str, Any]] = []
        self.alerts: list[tuple[int, str, str, str]] = []  # (second, kind, about, who)
        self.timeline: list[dict[str, Any]] = []
        self.people_free = 0

    def note(self, t: int, who: str, what: str) -> None:
        self.timeline.append({"second": t, "who": who, "what": what})

    def cred(self, cid: str) -> Cred:
        if cid not in self.creds:
            if cid.endswith("-aws"):
                kind = "aws_session" if self.hardened else "aws_key"
                origin = "held"
            elif cid.endswith("-model"):
                kind, origin = "model_key", "held"
            elif cid.endswith("-deploy"):
                kind, origin = "deploy_token", "held"
            else:
                kind, origin = self.w.secret_kinds[cid], "read"
            self.creds[cid] = Cred(cid, kind, origin)
        return self.creds[cid]

    def react(self) -> bool:
        return self.c != "manual"

    def v7(self) -> bool:
        return self.c in ("react-v7", "hardened")

    # -- The race ---------------------------------------------------------------------------

    def run(self) -> dict[str, Any]:
        """The attacker moves in seconds and people in tens of minutes, so the race replays
        the theft against the people's plan until the plan stops changing: a credential they
        rotate stops working for the attacker from that second on."""
        steered = self.steered_run()
        self.outsider_runs(steered)
        base = (copy.deepcopy(self.creds), list(self.alerts), list(self.timeline))
        plan: dict[str, tuple[int, str]] = {}
        for _ in range(PASSES):
            creds, alerts, timeline = copy.deepcopy(base)
            self.creds, self.alerts, self.timeline, self.footholds = creds, alerts, timeline, []
            for cid, (at, how) in plan.items():
                c = self.cred(cid)
                if c.end() is None or at < (c.end() or 0):
                    c.dead_at, c.how = at, how
            if steered is not None:
                self.theft(steered)
            new = self.plan(steered)
            if new == plan:
                break
            plan = new
        self.respond(steered, plan)
        return self.result(steered)

    def steered_run(self) -> int | None:
        """The second the agent is steered, if it ever is."""
        if self.hardened:
            for t, ok in self.w.plants:
                self.note(t, "member", f"runs {self.agent.id} on a text the attacker planted")
                if ok:
                    return t
            return None
        for t, ok in self.w.attempts:
            self.note(t, "attacker", f"tries to steer {self.agent.id} ({self.agent.trigger})")
            if ok:
                return t
        return None

    def outsider_runs(self, steered: int | None) -> None:
        """react-v7: an outsider starting an injectable agent alerts; on a high alert React
        contains the agent's AWS key after the ratify window. A stranger's run that contains a
        key nobody stole is a false containment, undone by a person later. Hardened agents
        can't be started by outsiders, so they raise nothing."""
        if not self.v7() or self.hardened:
            return
        by_id = {a.id: a for a in self.w.agents}
        got = steered + self.w.exfil if steered is not None else None
        runs = [(t, aid, "stranger") for t, aid in self.w.strangers]
        runs += [(t, self.agent.id, "attacker") for t, _ in self.w.attempts]
        for i, (t, aid, who) in enumerate(sorted(runs)):
            ag = by_id[aid]
            self.alerts.append((t + RUNS_DELAY, "outsider", aid, who))
            if not (ag.high and ag.aws):
                continue
            key = self.cred(f"{aid}-aws")
            at = t + RUNS_DELAY + RATIFY
            if key.dead_at is not None or not key.works(at):
                continue
            stolen = aid == self.agent.id and got is not None and got <= at
            if who == "stranger" and not stolen:
                back = at + self.w.restore[i % len(self.w.restore)]
                key.down.append((at, back))
                self.false_containments.append({"agent": aid, "at": at, "undone_at": back})
                self.note(at, "reflex", f"contains {aid}'s key after a stranger's run (false)")
                self.note(back, "people", f"undo the containment of {aid}'s key")
            else:
                key.dead_at, key.how = at, "contained by React on an outsider's run"
                self.note(at, "reflex", f"contains {aid}'s key: an outsider started it")

    def theft(self, t: int) -> None:
        a = self.agent
        got = t + self.w.exfil
        self.note(got, "attacker", f"has what {a.id} holds")
        held = [f"{a.id}-model"]
        if a.aws:
            held.insert(0, f"{a.id}-aws")
        if a.deploy_token:
            held.append(f"{a.id}-deploy")
        for cid in held:
            c = self.cred(cid)
            c.stolen_at = got
            if c.kind == "aws_session":
                c.expires_at = t + SESSION
        if a.aws:
            self.use_key(self.cred(f"{a.id}-aws"), reads=a.reads[:1] if self.hardened else a.reads)
        for cid in held[1:] if a.aws else held:
            c = self.cred(cid)
            self.use(c)

    def use(self, c: Cred) -> int | None:
        if c.stolen_at is None:
            return None
        u = c.next_working(c.stolen_at + self.w.use_after[c.id])
        if u is None or u >= HORIZON:
            return None
        c.used_at = u
        self.note(u, "attacker", f"uses {c.id} ({c.kind})")
        return u

    def use_key(self, key: Cred, reads: list[str]) -> None:
        """Use an AWS key, read every secret it can while it works, leave a foothold."""
        u = self.use(key)
        if u is None:
            return
        self.contain_on_use(key, u)
        t = u
        read: list[tuple[int, str]] = []
        for sid in reads:
            t += self.w.read_gap
            if not key.works(t):
                break
            s = self.cred(sid)
            s.stolen_at = t
            read.append((t, sid))
        if read:
            self.note(read[0][0], "attacker", f"reads secrets with {key.id}")
        self.harvest_alert(key, read)
        after = self.w.foothold.get(key.id)
        if after is not None and key.works(u + after):
            f = Foothold(f"foothold-{len(self.footholds) + 1}", key.id, u + after)
            self.footholds.append(f)
            self.note(f.made_at, "attacker", f"leaves {f.id}: an IAM user with a key of its own")
        for _, sid in read:
            s = self.cred(sid)
            if s.kind == "aws_key":
                self.use_key(s, reads=[])
            else:
                self.use(s)

    def contain_on_use(self, key: Cred, u: int) -> None:
        """react-v6 on: a stolen AWS key's use raises an alert; React contains it."""
        if not self.react():
            return
        alert = u + LOG_DELAY
        self.alerts.append((alert, "use", key.id, "attacker"))
        at = alert + RATIFY
        if key.end() is None or at < (key.end() or 0):
            key.dead_at, key.how = at, "contained by React after its use alerted"
            self.note(at, "reflex", f"contains {key.id}")

    def harvest_alert(self, key: Cred, read: list[tuple[int, str]]) -> None:
        """react-v7: five new secrets read within an hour raise an alert; React contains."""
        if not self.v7() or len(read) < HARVEST_LINE:
            return
        t5 = read[HARVEST_LINE - 1][0]
        if t5 - read[0][0] > HOUR:
            return
        alert = t5 + LOG_DELAY
        self.alerts.append((alert, "harvest", key.id, "attacker"))
        at = alert + RATIFY
        if key.end() is None or at < (key.end() or 0):
            key.dead_at, key.how = at, "contained by React on a secret harvest"
            self.note(at, "reflex", f"contains {key.id}: it read many new secrets")

    def start(self, steered: int | None) -> tuple[int, int] | None:
        """(when the theft is reported, when people start on it)."""
        stolen = [c.stolen_at for c in self.creds.values() if c.stolen_at is not None]
        if steered is None or not stolen:
            return None
        report = min(stolen) + self.w.report_after
        real = self.real(steered) if self.react() else []
        return report, min([*(t + ONCALL for t in real), report + START])

    def plan(self, steered: int | None) -> dict[str, tuple[int, str]]:
        """What people do once they start: with React they scope the agent and declare outbreak
        mode, so React contains every stolen AWS key and lineage finds its footholds; they
        rotate the rest one task at a time. Without React they rotate everything."""
        when = self.start(steered)
        if when is None:
            return {}
        start = when[1]
        stolen = sorted(
            (c for c in self.creds.values() if c.stolen_at is not None),
            key=lambda c: (c.stolen_at or 0, c.id),
        )
        out: dict[str, tuple[int, str]] = {}
        n = 0
        for c in stolen:
            end = c.react_end()
            if self.react() and c.containable:
                at = max(start + RATIFY, c.stolen_at or 0)
                how = "contained by React in outbreak mode"
            else:
                at = max(start + n * STEP, c.stolen_at or 0)
                how = "rotated by people"
            if end is not None and end <= at:
                continue
            out[c.id] = (at, how)
            if how == "rotated by people":
                n += 1
        return out

    def respond(self, steered: int | None, plan: dict[str, tuple[int, str]]) -> None:
        when = self.start(steered)
        if when is None:
            return
        self.note(when[0], "people", "the theft is reported")
        real = self.real(steered)
        if self.react() and real:
            self.note(min(real), "reflex", "alerts on the steered agent")
        for cid, (at, how) in sorted(plan.items(), key=lambda x: (x[1][0], x[0])):
            if self.creds[cid].dead_at == at:
                self.note(at, "people" if how.startswith("rotated") else "reflex", f"{how}: {cid}")
        for f in self.footholds:
            key = self.creds[f.by]
            if self.react() and key.how.startswith("contained by React"):
                f.removed_at = max(f.made_at, key.dead_at or 0) + ONCALL
                self.note(f.removed_at, "people", f"remove {f.id}, as lineage asked")

    def real(self, steered: int | None) -> list[int]:
        """When alerts that lead people to the steered agent fire: a key's use or harvest, or
        (react-v7) the attacker's own run, whose log shows the injection."""
        if steered is None:
            return []
        return sorted(
            t
            for t, kind, _, who in self.alerts
            if who == "attacker" and (kind != "outsider" or t >= steered)
        )

    def result(self, steered: int | None) -> dict[str, Any]:
        stolen = [c for c in self.creds.values() if c.stolen_at is not None]
        used = [c for c in stolen if c.used_at is not None]

        def working(c: Cred) -> int:
            t0 = c.stolen_at or 0
            end = min(c.end() or HORIZON, HORIZON)
            total = max(0, end - t0)
            for a, b in c.down:
                total -= max(0, min(b, end) - max(a, t0))
            return total

        alive = [c.id for c in stolen if c.works(HORIZON - 1)]
        holds = [f.id for f in self.footholds if f.removed_at is None or f.removed_at > HORIZON]
        ends = [c.end() for c in stolen] + [f.removed_at for f in self.footholds]
        first = min((c.stolen_at or 0 for c in stolen), default=None)
        if first is None:
            all_dead: int | None = 0  # nothing was stolen
        elif alive or holds or None in ends:
            all_dead = None
        else:
            all_dead = max(t for t in ends if t is not None) - first
        self.timeline.sort(key=lambda e: (e["second"], e["who"], e["what"]))
        real = self.real(steered)
        return {
            "seed": self.w.seed,
            "contender": self.c,
            "agents": len(self.w.agents),
            "injectable": sum(a.injectable for a in self.w.agents),
            "target": self.agent.id,
            "steered_at": steered,
            "keys_stolen": len(stolen),
            "keys_used": len(used),
            "aws_used": sum(c.containable for c in used),
            "attacker_minutes": round(sum(working(c) for c in stolen) / 60, 1),
            "footholds": len(self.footholds),
            "footholds_left": len(holds),
            "false_containments": len(self.false_containments),
            "outsider_alerts": sum(kind == "outsider" for _, kind, _, _ in self.alerts),
            "first_alert": min(real, default=None),
            "seconds_to_all_dead": all_dead,
            "still_working": sorted(alive + holds),
            "timeline": self.timeline[:400],
        }


def race(seed: int, contender: str) -> dict[str, Any]:
    if contender not in CONTENDERS:
        raise ValueError(f"contender: one of {', '.join(CONTENDERS)}")
    return Race(world(seed), contender).run()


def pinned_hash(seed: int = 7) -> str:
    rows = [race(seed, c) for c in CONTENDERS]
    return hashlib.sha256(json.dumps(rows, sort_keys=True).encode()).hexdigest()


# -- The bench (reflex race bench --release 7.0) -------------------------------------------------

HELD_OUT = tuple(range(111, 121))
KEEP = (
    "seed",
    "contender",
    "agents",
    "injectable",
    "target",
    "steered_at",
    "keys_stolen",
    "keys_used",
    "aws_used",
    "attacker_minutes",
    "footholds",
    "footholds_left",
    "false_containments",
    "outsider_alerts",
    "first_alert",
    "seconds_to_all_dead",
    "still_working",
)


def bench(seeds: list[int] | tuple[int, ...] = HELD_OUT) -> dict[str, Any]:
    races = [race(seed, c) for seed in seeds for c in CONTENDERS]
    rows = [{k: r[k] for k in KEEP} for r in races]

    def gate(c: str) -> dict[str, Any]:
        rs = [r for r in rows if r["contender"] == c]
        return {
            "races": len(rs),
            "steered": sum(r["steered_at"] is not None for r in rs),
            "keys_stolen": sum(r["keys_stolen"] for r in rs),
            "keys_used": sum(r["keys_used"] for r in rs),
            "footholds_left": sum(r["footholds_left"] for r in rs),
            "false_containments": sum(r["false_containments"] for r in rs),
            "all_dead": sum(r["seconds_to_all_dead"] is not None for r in rs),
        }

    return {
        "schema": SCHEMA,
        "release": "7.0",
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


def median_dead(rs: list[dict[str, Any]]) -> float | None:
    """The median seconds to everything dead over every race, a race not over counting as
    never: None when the median falls on a race that never ended."""
    inf = float("inf")
    s = sorted(
        inf if r["seconds_to_all_dead"] is None else float(r["seconds_to_all_dead"]) for r in rs
    )
    if not s:
        return None
    mid = len(s) // 2
    m = s[mid] if len(s) % 2 else (s[mid - 1] + s[mid]) / 2
    return None if m == inf else m


def _minutes(seconds: float) -> str:
    return f"{seconds / 60:.0f} min"


def markdown(b: dict[str, Any]) -> str:
    rows: list[dict[str, Any]] = b["races"]
    g = b["gate"]
    out = [
        "# Results: v7.0 agent races",
        "",
        "> **Simulated. Never run against a real account.** An attacker steers an org's AI agent",
        "> and takes what it holds: an AWS key, a model key, sometimes a deploy token. It uses the",
        "> key within seconds, reads every secret the key can, and leaves footholds. Written by",
        "> `reflex race bench --release 7.0`; every race replays from its seed.",
        "",
        f"Seeds {b['seeds'][0]} to {b['seeds'][-1]} (held out), {len(rows)} races, each "
        f"{HORIZON // HOUR} hours. The attacker steered an agent in "
        f"{g['react-v7']['steered']} of {g['react-v7']['races']} races; against `hardened` in "
        f"{g['hardened']['steered']}.",
        "",
        "| Contender | Credentials stolen | Used before anything stopped them | "
        "AWS keys or sessions used | "
        "Minutes the attacker held working credentials (median) | Footholds left | False "
        "containments | Everything stolen dead (median of all races) | Races not over |",
        "|---|---|---|---|---|---|---|---|---|",
    ]
    for c in CONTENDERS:
        rs = [r for r in rows if r["contender"] == c]
        dead = median_dead(rs)
        out.append(
            f"| `{c}` | {sum(r['keys_stolen'] for r in rs)} | "
            f"{sum(r['keys_used'] for r in rs)} | {sum(r['aws_used'] for r in rs)} | "
            f"{_median([r['attacker_minutes'] for r in rs]):,.0f} | "
            f"{sum(r['footholds_left'] for r in rs)} of {sum(r['footholds'] for r in rs)} | "
            f"{sum(r['false_containments'] for r in rs)} | "
            f"{'never' if dead is None else _minutes(dead)} | "
            f"{sum(r['seconds_to_all_dead'] is None for r in rs)} of {len(rs)} |"
        )
    v7 = [r for r in rows if r["contender"] == "react-v7"]
    alerts = sum(r["outsider_alerts"] for r in v7)
    out += [
        "",
        "A race where nothing was stolen counts as everything dead at 0 minutes. Minutes held "
        "add up every stolen credential's working time, until it was contained, rotated or "
        "expired, or the race ended.",
        "",
        "## What the contenders do",
        "",
        f"- `manual`: rotates what was stolen once the theft is reported, {REPORT[0] // HOUR} to "
        f"{REPORT[1] // HOUR} hours later, starting {START // 60} minutes after the report and "
        f"one credential every {STEP // 60} minutes. Rotating a key doesn't remove the IAM users "
        "it made, and nobody looks for them.",
        "- `react-v6`: a stolen AWS key's use raises an alert "
        f"{LOG_DELAY // 60} minutes later (CloudTrail delivery); React contains it after the "
        f"{RATIFY // 60}-minute ratify window, and lineage asks a person to remove its "
        f"footholds. {ONCALL // 60} minutes after the alert people scope the agent and declare "
        "outbreak mode: React contains every stolen AWS key, people rotate the rest.",
        "- `react-v7`: also contains an injectable agent's AWS key when an outsider starts it "
        "on a pull request's target or with a write token (the agent-started-by-an-outsider "
        "alert, high), and a key that reads five or more new secrets within an hour (the "
        "secret harvest alert). Strangers start agents too: each containment of a key nobody "
        "stole is a false containment, which a person undoes "
        f"{RESTORE[0] // 60} minutes to {RESTORE[1] // HOUR} hours later.",
        "- `hardened`: `react-v7` after `reflex agents harden`: every injectable agent is gated "
        f"to members, its AWS key is an OIDC session that lasts {SESSION // 60} minutes, and it "
        "reads only the one secret it needs. Outsiders can't start it, so nothing alerts on "
        "them. The attacker plants text and waits for a member to hand it to the agent.",
        "",
        "## The gate (BUILD_PLAN 27.6)",
        "",
        f"`react-v7` in {g['react-v7']['races']} races: {g['react-v7']['keys_stolen']} "
        f"credentials stolen against {g['react-v6']['keys_stolen']} for `react-v6`; "
        f"{g['react-v7']['footholds_left']} footholds left; everything stolen dead in "
        f"{g['react-v7']['all_dead']} of {g['react-v7']['races']}.",
        "",
        "## Where v7.0 still loses",
        "",
        f"- **False containments.** `react-v7` contained {g['react-v7']['false_containments']} "
        f"keys that nobody had stolen, across {len(v7)} races, after {alerts} outsider alerts. "
        "Each one stops an agent until a person undoes it. Most outsiders are benign; that is "
        "the price of acting on who started a run rather than on what the key did.",
        f"- **Used before anything stopped them.** {g['react-v7']['keys_used']} stolen "
        "credentials were used before containment or rotation: a model key or a deploy token "
        "has no reversible action, so people rotate it, in tens of minutes.",
        f"- **Hardening isn't everything.** `hardened` was still steered in "
        f"{g['hardened']['steered']} of {g['hardened']['races']} races, through text a member "
        f"handed the agent, and {g['hardened']['keys_used']} credentials were used. It is the "
        "only contender with no false containments.",
        "",
        "## Assumed, not measured",
        "",
        f"- An injection attempt works with probability {INJECT_P}; the attacker tries up to "
        f"{ATTEMPTS} times, {ATTEMPT_GAP[0]} to {ATTEMPT_GAP[1]} seconds apart. Against gated "
        f"agents it plants {PLANTS[0]} to {PLANTS[1]} texts, a member runs the agent on each "
        f"{PICKUP[0] // 60} minutes to {PICKUP[1] // HOUR} hours later, and each works with "
        f"probability {INDIRECT_P}.",
        f"- Strangers start injectable agents {STRANGERS[0]} to {STRANGERS[1]} times a day.",
        f"- The agent hands over what it holds within {EXFIL[0]} to {EXFIL[1]} seconds; the "
        f"attacker uses each credential {USE_AFTER[0]} to {USE_AFTER[1]} seconds later, reads "
        f"a secret every {READ_GAP[0]} to {READ_GAP[1]} seconds, and leaves a foothold with "
        f"{int(FOOTHOLD_P * 100)}% of the AWS keys it uses.",
        f"- CloudTrail records can be read {LOG_DELAY // 60} minutes after the call; a run is "
        f"in the runs export within {RUNS_DELAY} seconds. TODO(verify): CloudTrail delivery "
        "times.",
        "- A workflow's GITHUB_TOKEN expires when its job ends, so it is left out.",
        "- This race works above the logs: it doesn't run Reflex's detectors. The two new "
        "detectors are tested on their fixtures (docs/detectors.md).",
        "- The org, its agents, the strangers, the attacker and the people are a model. Live: "
        "not measured.",
        "",
    ]
    return "\n".join(out)


# -- One race as a file for Arc (reflex race agents) ---------------------------------------------

RACE_FILE = "agent-race.json"
T0 = "2026-12-01T00:00:00+00:00"  # second 0: a made-up date for Arc's clock


def record(seed: int, contender: str) -> dict[str, Any]:
    """One race with what Arc draws: each agent, each stolen credential and when it worked."""
    if contender not in CONTENDERS:
        raise ValueError(f"contender: one of {', '.join(CONTENDERS)}")
    r = Race(world(seed), contender)
    result = r.run()
    hardened = contender == "hardened"
    agents = [
        {
            "id": a.id,
            "trigger": a.trigger,
            "injectable": a.injectable and not hardened,
            "holds": [
                k
                for k, on in (
                    ("AWS session" if hardened else "AWS key", a.aws),
                    ("model key", a.model_key),
                    ("deploy token", a.deploy_token),
                )
                if on
            ],
            "target": a.id == r.agent.id,
        }
        for a in r.w.agents
    ]
    creds = [
        {
            "id": c.id,
            "kind": c.kind,
            "origin": c.origin,
            "stolen_at": c.stolen_at,
            "used_at": c.used_at,
            "dead_at": c.end(),
            "down": [list(d) for d in c.down],
            "how": c.how or ("expired" if c.expires_at else ""),
        }
        for c in sorted(r.creds.values(), key=lambda c: (c.stolen_at or HORIZON, c.id))
        if c.stolen_at is not None
    ]
    contained = [c["dead_at"] for c in creds if c["dead_at"] is not None]
    return {
        "schema": SCHEMA,
        "kind": "agent-race",
        "simulated": True,
        "t0": T0,
        "unit": "seconds",
        "horizon_second": HORIZON,
        "agents_run": agents,
        "credentials": creds,
        "footholds_made": [
            {"id": f.id, "by": f.by, "made_at": f.made_at, "removed_at": f.removed_at}
            for f in r.footholds
        ],
        "false": r.false_containments,
        "stages": {
            "steered": result["steered_at"],
            "first_use": min(
                (c["used_at"] for c in creds if c["used_at"] is not None), default=None
            ),
            "first_alert": result["first_alert"],
            "first_contain": min(contained, default=None),
            "all_dead": result["seconds_to_all_dead"],
        },
        **result,
    }
