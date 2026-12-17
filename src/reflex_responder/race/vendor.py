"""The vendor race (BUILD_PLAN 26.2, goal 5): a vendor is breached, and its tokens into a fake
company go with it.

Simulated, like every race: nothing leaves this machine, and every number replays from its
seed. The race models the incident above the logs: it doesn't run Reflex's detectors, it
assumes when they fire, and names every assumption in the results.

The company has one vendor's grants: a Salesforce connected app with several users' tokens,
often an Entra app that reads mail, sometimes a GitHub app. Its support cases hold credentials
staff pasted in. It gave the vendor a few secrets of its own.

The attacker holds the vendor's tokens. It sweeps them, then pulls Salesforce objects at a pace
meant to stay under API limits, searches each row as it arrives, and uses any key it finds within
minutes. It reads mail through the Entra app until it is disabled, and uses the secrets it took
from the vendor's own store within hours. Days later the vendor tells its customers and the
platform revokes the vendor's Salesforce tokens.

Contenders, with the same people at the same pace:
- ``manual``: acts on the vendor's notice: disables the vendor's apps, rotates what it gave the
  vendor. It never learns what was in the cases.
- ``react-v5``: the same, and v5.0's React: a stolen AWS key that is used raises an alert, and
  React contains it after the ratify window. It reads no Salesforce logs.
- ``react-v6``: v6.0. A bulk pull or token sweep in Salesforce's event logs raises an alert; the
  on-call person scopes the vendor, declares outbreak mode (React disables the Entra app), blocks
  the Salesforce and GitHub apps, runs loot over an export of the cases, and React contains the
  AWS keys it finds. The rest are rotated after the grant that read them is blocked.
"""

from __future__ import annotations

import hashlib
import json
import random
from dataclasses import dataclass, field
from typing import Any

SCHEMA = 1
CONTENDERS = ("manual", "react-v5", "react-v6")

# Assumed, not measured: every one is named on the results page.
PULL_RATE = (200, 800)  # rows a minute the attacker pulls, staying under API limits
MAIL_RATE = 60  # mail items a minute it reads through an Entra app
USE_AFTER = (1, 8)  # minutes from finding a key in a row to using it
SHARED_USE = (30, 360)  # minutes from the theft to using a secret from the vendor's store
SWEEP_AFTER = (20, 180)  # minutes from the theft to the sweep of this company's tokens
NOTICE = (2 * 1440, 5 * 1440)  # minutes from the theft to the vendor's notice
REVOKE_LAG = (0, 360)  # minutes from the notice to the platform revoking the vendor's tokens
LOG_DELAY = 60  # minutes until a Salesforce event log can be read (hourly files)
DETECT = 2  # minutes from a stolen AWS key's use to its alert
ONCALL = 30  # minutes from an alert to the on-call person acting
START = 30  # minutes from the notice to the first task: read it, find the vendor's apps
HUMAN_STEP = 20  # minutes per task
RATIFY = 15  # the example policy's ratify window
EXPORT = 45  # minutes to export the cases and run reflex vendor loot
PULL_LINE = 10_000  # rows in an hour that the bulk pull alert needs
SWEEP_LINE = 5  # tokens that the integration sweep alert needs
AFTER_NOTICE = 48 * 60  # the race ends this long after the notice
OBJECTS = ("User", "Case", "Opportunity", "Contact")  # the order the attacker pulls them


@dataclass
class Cred:
    id: str
    kind: str  # aws_key, github_token, openai_key, password
    origin: str  # loot or shared
    row: int | None = None  # loot: its row in the pull order
    stolen_at: int | None = None
    used_at: int | None = None
    dead_at: int | None = None
    how: str = ""

    @property
    def containable(self) -> bool:
        return self.kind == "aws_key"


@dataclass
class World:
    seed: int
    rows: dict[str, int]
    rate: int  # rows a minute
    users: int  # Salesforce users whose tokens the vendor holds
    entra: bool
    github: bool
    mailbox: int
    creds: list[Cred]
    sweep: int
    notice: int
    revoke: int
    use_after: dict[str, int] = field(default_factory=dict)

    @property
    def horizon(self) -> int:
        return self.notice + AFTER_NOTICE


def world(seed: int) -> World:
    rnd = random.Random(seed)  # noqa: S311 (a simulation, not a secret)
    rows = {
        "User": rnd.randint(2_000, 8_000),
        "Case": rnd.randint(40_000, 160_000),
        "Opportunity": rnd.randint(10_000, 60_000),
        "Contact": rnd.randint(20_000, 120_000),
    }
    case_start = rows["User"]
    creds = []
    for i in range(rnd.randint(3, 8)):
        kind = rnd.choices(["aws_key", "github_token", "password"], weights=[5, 3, 2])[0]
        creds.append(
            Cred(f"loot-{i + 1:02d}", kind, "loot", row=case_start + rnd.randrange(rows["Case"]))
        )
    for i in range(rnd.randint(1, 3)):
        creds.append(Cred(f"shared-{i + 1}", rnd.choice(["aws_key", "openai_key"]), "shared"))
    sweep = rnd.randint(*SWEEP_AFTER)
    notice = rnd.randint(*NOTICE)
    w = World(
        seed=seed,
        rows=rows,
        rate=rnd.randint(*PULL_RATE),
        users=rnd.randint(3, 8),
        entra=rnd.random() < 0.7,
        github=rnd.random() < 0.5,
        mailbox=rnd.randint(50_000, 250_000),
        creds=creds,
        sweep=sweep,
        notice=notice,
        revoke=notice + rnd.randint(*REVOKE_LAG),
    )
    for c in creds:
        w.use_after[c.id] = (
            rnd.randint(*USE_AFTER) if c.origin == "loot" else rnd.randint(*SHARED_USE)
        )
    return w


class Race:
    def __init__(self, w: World, contender: str) -> None:
        self.w = w
        self.c = contender
        self.creds = [Cred(x.id, x.kind, x.origin, x.row) for x in w.creds]
        self.dead: dict[str, int | None] = {}  # grant -> minute it stopped working
        self.timeline: list[dict[str, Any]] = []
        self.rotations: list[tuple[int, str]] = []

    def note(self, minute: int, who: str, what: str) -> None:
        self.timeline.append({"minute": minute, "who": who, "what": what})

    @property
    def pull_start(self) -> int:
        return self.w.sweep + 5

    def row_time(self, row: int) -> int:
        return self.pull_start + row // self.w.rate

    def run(self) -> dict[str, Any]:
        w = self.w
        self.note(0, "attacker", "takes the vendor's tokens")
        self.note(w.sweep, "attacker", f"tests {w.users} users' Salesforce tokens")
        self.note(self.pull_start, "attacker", "starts pulling User, Case, Opportunity, Contact")
        alert = self.respond()
        sf_dead = self.dead["salesforce"]
        total = sum(w.rows.values())
        end_pull = self.row_time(total)
        pulled = (
            total
            if sf_dead is None or sf_dead >= end_pull
            else max(0, (sf_dead - self.pull_start) * w.rate)
        )
        pulled = min(pulled, total)
        if pulled >= total:
            self.note(end_pull, "attacker", f"has every row: {total:,}")
        mail = 0
        if w.entra:
            start = w.sweep + 10
            stop = self.dead["entra"] if self.dead["entra"] is not None else w.horizon
            mail = min(w.mailbox, max(0, stop - start) * MAIL_RATE)
        for c in self.creds:
            if c.origin == "loot":
                if c.row is None or c.row >= pulled:
                    continue  # the grant was blocked before the attacker reached its row
                c.stolen_at = self.row_time(c.row)
            else:
                c.stolen_at = 0
            use = c.stolen_at + w.use_after[c.id]
            if c.dead_at is None or use < c.dead_at:
                c.used_at = use
                self.note(use, "attacker", f"uses {c.id} ({c.kind})")
                if self.c in ("react-v5", "react-v6") and c.kind == "aws_key":
                    contain = use + DETECT + RATIFY
                    if c.dead_at is None or contain < c.dead_at:
                        c.dead_at, c.how = contain, "contained by React after its use alerted"
                        self.note(contain, "reflex", f"contains {c.id}")
        stolen = [c for c in self.creds if c.stolen_at is not None]
        alive = [c.id for c in stolen if c.dead_at is None or c.dead_at > w.horizon]
        grants_alive = [g for g, t in self.dead.items() if t is None or t > w.horizon]
        last = [*self.dead.values(), *(c.dead_at for c in stolen)]
        all_dead = None if alive or grants_alive or None in last else max(t for t in last if t)
        order_ok = all(t > (sf_dead or 0) for t, _ in self.rotations) if sf_dead else False
        self.timeline.sort(key=lambda e: (e["minute"], e["who"], e["what"]))
        return {
            "seed": w.seed,
            "contender": self.c,
            "rows": total,
            "records_taken": pulled + mail,
            "rows_taken": pulled,
            "mail_taken": mail,
            "loot": sum(c.origin == "loot" for c in self.creds),
            "loot_stolen": sum(c.origin == "loot" for c in stolen),
            "loot_used": sum(c.origin == "loot" and c.used_at is not None for c in self.creds),
            "shared_used": sum(c.origin == "shared" and c.used_at is not None for c in self.creds),
            "first_alert": alert,
            "notice": w.notice,
            "salesforce_blocked": sf_dead,
            "minutes_to_all_dead": all_dead,
            "still_working": sorted(alive + grants_alive),
            "order_ok": order_ok,
            "timeline": self.timeline[:400],
        }

    # -- What each contender does ------------------------------------------------------------

    def respond(self) -> int | None:
        w = self.w
        self.dead = {"salesforce": w.revoke}
        if w.entra:
            self.dead["entra"] = None
        if w.github:
            self.dead["github"] = None
        self.note(w.notice, "vendor", "tells its customers")
        self.note(w.revoke, "platform", "revokes the vendor's Salesforce tokens")
        if self.c == "react-v6":
            alert = self.v6_alert()
            if alert is not None and alert < w.notice:
                self.v6(alert)
                return alert
        self.by_notice(w.notice + START)
        return None

    def task(self, t: int, n: int) -> int:
        return t + HUMAN_STEP * n

    def by_notice(self, t: int) -> None:
        """The notice route, for every contender: disable the vendor's apps, then rotate what
        the company gave the vendor."""
        n = 0
        for grant in ("entra", "github"):
            if grant in self.dead and self.dead[grant] is None:
                at = self.task(t, n)
                self.dead[grant] = at
                self.note(at, "people", f"disable the vendor's {grant} app")
                n += 1
        for c in self.creds:
            if c.origin == "shared" and c.dead_at is None:
                at = self.task(t, n)
                c.dead_at, c.how = at, "rotated after the notice"
                self.note(at, "people", f"rotate {c.id}")
                n += 1

    def v6_alert(self) -> int | None:
        sweep = self.w.sweep + LOG_DELAY if self.w.users >= SWEEP_LINE else None
        pull = self.row_time(PULL_LINE) + LOG_DELAY
        return min(t for t in (sweep, pull) if t is not None)

    def v6(self, alert: int) -> None:
        act = alert + ONCALL
        self.note(alert, "reflex", "alerts: an integration pull or token sweep in Salesforce")
        self.note(act, "people", "scope the vendor and declare outbreak mode")
        if "entra" in self.dead:
            self.dead["entra"] = act + RATIFY
            self.note(act + RATIFY, "reflex", "disables the vendor's Entra app")
        n = 1
        blocked = min(self.task(act, n), self.dead["salesforce"] or self.task(act, n))
        self.dead["salesforce"] = blocked
        self.note(blocked, "people", "block the Salesforce app")
        n += 1
        if "github" in self.dead:
            suspended = self.task(act, n)
            self.dead["github"] = suspended
            self.note(suspended, "people", "suspend the GitHub app")
            n += 1
        looted = act + EXPORT
        self.note(looted, "people", "export the cases and run reflex vendor loot")
        for c in sorted(self.creds, key=lambda x: (x.origin != "loot", x.id)):
            if c.dead_at is not None:
                continue
            if c.containable:
                at = max(looted, act) + RATIFY
                c.dead_at, c.how = at, "contained by React from loot or the shared list"
                self.note(at, "reflex", f"contains {c.id}")
                continue
            at = max(self.task(act, n), looted, blocked + 1)
            c.dead_at, c.how = at, "rotated after the grant that read it was blocked"
            self.rotations.append((at, c.id))
            self.note(at, "people", f"rotate {c.id}")
            n += 1


def race(seed: int, contender: str) -> dict[str, Any]:
    if contender not in CONTENDERS:
        raise ValueError(f"contender: one of {', '.join(CONTENDERS)}")
    return Race(world(seed), contender).run()


def pinned_hash(seed: int = 7) -> str:
    rows = [race(seed, c) for c in CONTENDERS]
    return hashlib.sha256(json.dumps(rows, sort_keys=True).encode()).hexdigest()


# -- The bench (reflex race bench --release 6.0) -------------------------------------------------

HELD_OUT = tuple(range(111, 121))
KEEP = (
    "seed",
    "contender",
    "rows",
    "records_taken",
    "rows_taken",
    "mail_taken",
    "loot",
    "loot_stolen",
    "loot_used",
    "shared_used",
    "first_alert",
    "notice",
    "salesforce_blocked",
    "minutes_to_all_dead",
    "still_working",
    "order_ok",
)


def bench(seeds: list[int] | tuple[int, ...] = HELD_OUT) -> dict[str, Any]:
    races = [race(seed, c) for seed in seeds for c in CONTENDERS]
    rows = [{k: r[k] for k in KEEP} for r in races]
    v6 = [r for r in rows if r["contender"] == "react-v6"]
    return {
        "schema": SCHEMA,
        "release": "6.0",
        "seeds": list(seeds),
        "races": rows,
        "gate": {
            "races": len(v6),
            "order_ok": sum(r["order_ok"] for r in v6),
            "loot_used": sum(r["loot_used"] for r in v6),
            "still_working": sum(len(r["still_working"]) for r in v6),
            "all_dead": sum(r["minutes_to_all_dead"] is not None for r in v6),
        },
    }


def _median(values: list[float]) -> float:
    s = sorted(values)
    if not s:
        return 0.0
    mid = len(s) // 2
    return float(s[mid]) if len(s) % 2 else (s[mid - 1] + s[mid]) / 2


def median_dead(rs: list[dict[str, Any]]) -> float | None:
    """The median time to everything dead over every race, a race not over counting as never:
    None when the median falls on a race that never ended."""
    inf = float("inf")
    s = sorted(
        inf if r["minutes_to_all_dead"] is None else float(r["minutes_to_all_dead"]) for r in rs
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
    out = [
        "# Results: v6.0 vendor races",
        "",
        "> **Simulated. Never run against a real account.** A vendor is breached and its tokens",
        "> into a fake company go with it. The attacker pulls Salesforce, reads mail, searches",
        "> what it took for keys and uses them within minutes. Written by `reflex race bench",
        "> --release 6.0`; every race replays from its seed.",
        "",
        f"Seeds {b['seeds'][0]} to {b['seeds'][-1]} (held out), {len(rows)} races. The race ends "
        f"{AFTER_NOTICE // 60} hours after the vendor's notice.",
        "",
        "| Contender | Records taken (median) | Keys from the loot used | Keys from the loot "
        "stolen | Everything dead after the theft (median of all races) | Races not over | "
        "Still working at the end |",
        "|---|---|---|---|---|---|---|",
    ]
    for c in CONTENDERS:
        rs = [r for r in rows if r["contender"] == c]
        dead = median_dead(rs)
        out.append(
            f"| `{c}` | {_median([r['records_taken'] for r in rs]):,.0f} | "
            f"{sum(r['loot_used'] for r in rs)} of {sum(r['loot'] for r in rs)} | "
            f"{sum(r['loot_stolen'] for r in rs)} | "
            f"{'never' if dead is None else _hours(dead)} | "
            f"{sum(r['minutes_to_all_dead'] is None for r in rs)} of {len(rs)} | "
            f"{sum(len(r['still_working']) for r in rs)} |"
        )
    v6 = [r for r in rows if r["contender"] == "react-v6"]
    alerts = [r["first_alert"] for r in v6 if r["first_alert"] is not None]
    g = b["gate"]
    out += [
        "",
        "## What the contenders do",
        "",
        "- `manual`: acts on the vendor's notice, "
        f"{START} minutes after it and one task every {HUMAN_STEP} minutes: disables the "
        "vendor's Entra and GitHub apps and rotates the secrets it gave the vendor. The platform "
        "revokes the vendor's Salesforce tokens. It never learns what was in the cases.",
        "- `react-v5`: the same, and v5.0's React: a stolen AWS key that is used raises an alert, "
        f"and React contains it after the {RATIFY}-minute ratify window.",
        "- `react-v6`: Salesforce event logs raise the bulk pull or integration sweep alert. "
        "The on-call person "
        "scopes the vendor and declares outbreak mode, so React disables the Entra app; people "
        "block the Salesforce and GitHub apps; `reflex vendor loot` runs over an export of the "
        "cases and React contains the AWS keys it finds; the rest are rotated after the grant "
        "that read them is blocked.",
        "",
        "## The gate (BUILD_PLAN 26.6)",
        "",
        f"`react-v6` in {g['races']} races: blocked the Salesforce grant before rotating what it "
        f"read in {g['order_ok']} of {g['races']}; every stolen credential and grant dead in "
        f"{g['all_dead']} of {g['races']}; {g['still_working']} still working at the end.",
        "",
        "## Where v6.0 still loses",
        "",
        f"`react-v6` first alerted a median {_hours(_median(alerts))} after the theft. By then "
        "the attacker had pulled the first rows and used any key it found in them: "
        f"{g['loot_used']} keys from the loot were used before Reflex could act, across "
        f"{g['races']} races. Event log files arrive hourly, and a script uses a key in minutes. "
        "Those are published as losses, not hidden.",
        "",
        "## Assumed, not measured",
        "",
        f"- The attacker pulls {PULL_RATE[0]} to {PULL_RATE[1]} rows a minute, reads "
        f"{MAIL_RATE} mail items a minute and uses a key {USE_AFTER[0]} to {USE_AFTER[1]} "
        "minutes after finding it; it uses a secret from the vendor's store "
        f"{SHARED_USE[0]} to {SHARED_USE[1]} minutes after the theft.",
        f"- The vendor's notice comes {NOTICE[0] // 1440} to {NOTICE[1] // 1440} days after the "
        f"theft; the platform revokes its Salesforce tokens up to {REVOKE_LAG[1] // 60} hours "
        "later.",
        f"- Salesforce event logs can be read {LOG_DELAY} minutes after the calls (hourly files); "
        f"the on-call person acts {ONCALL} minutes after an alert; an export and loot run takes "
        f"{EXPORT} minutes. TODO(verify): event log delivery times.",
        "- This race works above the logs: it doesn't run Reflex's detectors. The bulk pull and "
        "integration sweep detectors are tested on their fixtures (docs/detectors.md).",
        "- The company, the vendor, the attacker and the people are a model. Live: not measured.",
        "",
    ]
    return "\n".join(out)


# -- One race as a file for Arc (reflex race vendor) ---------------------------------------------

RACE_FILE = "vendor-race.json"


T0 = "2026-12-01T00:00:00+00:00"  # minute 0, the theft: a made-up date for Arc's clock
GRANT_NAMES = {
    "salesforce": "Salesforce connected app",
    "entra": "Entra app (reads mail)",
    "github": "GitHub app",
}


def record(seed: int, contender: str) -> dict[str, Any]:
    """One race with what Arc draws: each grant and key, and when each stopped working."""
    if contender not in CONTENDERS:
        raise ValueError(f"contender: one of {', '.join(CONTENDERS)}")
    r = Race(world(seed), contender)
    result = r.run()
    grants = [
        {"id": g, "name": GRANT_NAMES[g], "blocked_at": at} for g, at in sorted(r.dead.items())
    ]
    keys = [
        {
            "id": c.id,
            "kind": c.kind,
            "origin": c.origin,
            "stolen_at": c.stolen_at,
            "used_at": c.used_at,
            "dead_at": c.dead_at,
            "how": c.how,
        }
        for c in r.creds
    ]
    used = [c.used_at for c in r.creds if c.used_at is not None]
    alerts = [result["notice"]]
    if result["first_alert"] is not None:
        alerts.append(result["first_alert"])
    if contender != "manual":  # v5.0's React alerts on a stolen AWS key's use
        alerts += [c.used_at + DETECT for c in r.creds if c.used_at and c.kind == "aws_key"]
    dead = [t for t in [*r.dead.values(), *(c.dead_at for c in r.creds)] if t is not None]
    return {
        "schema": SCHEMA,
        "kind": "vendor-race",
        "simulated": True,
        "t0": T0,
        "horizon_minute": r.w.horizon,
        "grants": grants,
        "keys": keys,
        "stages": {
            "theft": 0,
            "first_use": min(used, default=None),
            "first_alert": min(alerts),
            "first_contain": min(dead, default=None),
            "all_dead": result["minutes_to_all_dead"],
        },
        **result,
    }
