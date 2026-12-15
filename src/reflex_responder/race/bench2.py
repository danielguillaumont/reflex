"""``reflex race bench --release 2.0`` (BUILD_PLAN 22.2 goal 6, 22.7): v2.0's contenders on both
leak routes, the public route's delays swept, and the v2 policy's benign cost.

v1.0's benchmark (``bench.py``) is unchanged and still reproduces ``results-v1.0.json``. Every
race here is published too, losses included."""

from __future__ import annotations

import hashlib
import json
import statistics
import tempfile
from collections import Counter
from collections.abc import Iterable
from dataclasses import replace
from datetime import timedelta
from pathlib import Path
from typing import Any

from reflex_responder.corpus.generate import generate
from reflex_responder.corpus.score import score
from reflex_responder.race import delivery
from reflex_responder.race.attack import SPEEDS
from reflex_responder.race.bench import (
    FIXTURE_T0,
    HELD_OUT,
    PINNED_SEED,
    _clock,
    _fixture_scenario,
    _median,
    _median_n,
    groups,
    reason_kind,
    settings_for,
)
from reflex_responder.race.engine import EXAMPLE, Race, Settings, policy_for, run
from reflex_responder.race.scenarios import PROFILES
from reflex_responder.sense.detectors import UP_TO_V2

SCHEMA = 1
CONTENDERS = ("react-v2", "react-v2-shrunk")
ROUTES = ("private", "public")
# BUILD_PLAN 22.4: push to report, push to first call; and the report's delivery, which has no
# published figure (CloudTrail's 5 min mean, or 1 min for an EventBridge-speed report).
SWEEP_REPORT = (timedelta(seconds=10), timedelta(minutes=1), timedelta(minutes=5))
SWEEP_FIRST_USE = (timedelta(seconds=45), timedelta(minutes=2), timedelta(minutes=5))
SWEEP_LOG_DELAY = (timedelta(minutes=1), timedelta(minutes=5))
SWEEP_ATTACKERS = ("aws-smash", "aws-llmjack")  # the only ones a public report can contain
KEEP = (
    "winner",
    "reasons",
    "stage_reached",
    "steps_ok",
    "seconds_to_alert",
    "seconds_to_contain",
    "seconds_to_dark",
    "seconds_to_objective",
    "objective_calls",
    "seconds_exposed",
    "survived_kinds",
    "contained_before_first_call",
    "objective_denied_by_shrink",
)


def settings_v2(
    seed: int,
    attacker: str,
    speed: str,
    contender: str,
    route: str,
    *,
    log_delay: timedelta = timedelta(minutes=5),
    report: timedelta = timedelta(seconds=10),
    first_use: timedelta = timedelta(minutes=2),
) -> Settings:
    s = settings_for(seed, attacker, speed, contender, log_delay=log_delay)
    if route == "private":
        return s
    return replace(s, route="public", expose_after=report, first_use=first_use)


def row(s: Settings, result: dict[str, Any]) -> dict[str, Any]:
    o = result["outcome"]
    out: dict[str, Any] = {
        "seed": s.seed,
        "attacker": s.attacker,
        "speed": s.speed,
        "contender": s.contender,
        "route": s.route,
        "log_delay": delivery.fmt(s.cloudtrail.mean),
    }
    if s.route == "public":
        out["report"] = delivery.fmt(s.expose_after)
        out["first_use"] = delivery.fmt(s.first_use)
    out.update({k: o[k] for k in KEEP if k in o})
    return out


def one(s: Settings) -> dict[str, Any]:
    with tempfile.TemporaryDirectory() as d:
        return row(s, run(s, Path(d)))


def matrix(seeds: Iterable[int]) -> list[dict[str, Any]]:
    return [
        one(settings_v2(seed, a, speed, c, route))
        for seed in seeds
        for a in PROFILES
        for speed in sorted(SPEEDS)
        for c in CONTENDERS
        for route in ROUTES
    ]


SWEEP_FIELDS = (
    "seed",
    "attacker",
    "log_delay",
    "report",
    "first_use",
    "winner",
    "seconds_to_alert",
    "seconds_to_contain",
    "contained_before_first_call",
    "objective_calls",
)


def sweep(seeds: Iterable[int]) -> list[dict[str, Any]]:
    """The public route at agentic speed against react-v2, over every swept delay."""
    out = []
    for seed in seeds:
        for a in SWEEP_ATTACKERS:
            for d in SWEEP_LOG_DELAY:
                for rep in SWEEP_REPORT:
                    for first in SWEEP_FIRST_USE:
                        s = settings_v2(
                            seed, a, "agentic", "react-v2", "public",
                            log_delay=d, report=rep, first_use=first,
                        )  # fmt: skip
                        r = one(s)
                        out.append({k: r[k] for k in SWEEP_FIELDS})
    return out


def pinned_hash() -> str:
    """Every attacker at agentic speed, both v2 contenders, both routes, seed 7: pinned in a test
    so Linux and Windows agree byte for byte."""
    rows = [
        one(settings_v2(PINNED_SEED, a, "agentic", c, route))
        for a in PROFILES
        for c in CONTENDERS
        for route in ROUTES
    ]
    return hashlib.sha256(json.dumps(rows, sort_keys=True).encode()).hexdigest()


def benign_corpus(seeds: Iterable[int]) -> list[dict[str, Any]]:
    """The v2 example policy over each held-out corpus's month (v0.3's replay)."""
    out = []
    for seed in seeds:
        with tempfile.TemporaryDirectory() as d:
            generate(seed, Path(d))
            rules = policy_for("react-v2", today=FIXTURE_T0.date())
            s = score(Path(d), policy=rules, policy_name=EXAMPLE.name, detectors=UP_TO_V2)
            benign = [x for x in s.decisions if x.verdict == "benign"]
            applied = [x for x in benign if x.decision.outcome == "would_act"]
            asked = [x for x in benign if x.decision.outcome == "would_ask"]
            out.append(
                {
                    "seed": seed,
                    "benign_credential_days": s.benign_days,
                    "false_alerts": len(s.false_positives),
                    "false_alerts_by_detector": dict(
                        sorted(Counter(d for f in s.false_positives for d in f.detectors).items())
                    ),
                    "applied": len(applied),
                    "applied_actions": sorted({x.decision.action for x in applied}),
                    "asked": len(asked),
                    "asked_actions": sorted({x.decision.action for x in asked}),
                }
            )
    return out


def benign_fixtures(paths: list[Path]) -> list[dict[str, Any]]:
    """The race loop over the v0.2 benign fixtures with react-v2: what Reflex did."""
    s = replace(Settings(seed=1, contender="react-v2"), duration=timedelta(days=2))
    with tempfile.TemporaryDirectory() as d:
        race = Race(s, Path(d), scenario=_fixture_scenario(paths), t0=FIXTURE_T0)
        race.run()
    whats = Counter(n["what"] for n in race.reflex)
    return [
        {
            "contender": "react-v2",
            "files": [p.name for p in paths],
            "events_examined": sum(1 for e in race.events if e.time >= race.since),
            "alerts": whats["alert"],
            "queued": whats["queued"],
            "applied": whats["applied"],
            "asked": whats["would_ask"],
        }
    ]


def bench(
    seeds: Iterable[int] = HELD_OUT,
    *,
    sweep_seeds: Iterable[int] = HELD_OUT,
    fixtures: list[Path] | None = None,
) -> dict[str, Any]:
    seeds, sweep_seeds = list(seeds), list(sweep_seeds)
    return {
        "schema": SCHEMA,
        "release": "2.0",
        "seeds": seeds,
        "sweep_seeds": sweep_seeds,
        "matrix": matrix(seeds),
        "sweep": sweep(sweep_seeds),
        "benign_corpus": benign_corpus(seeds),
        "benign_fixtures": benign_fixtures(fixtures) if fixtures else None,
    }


# -- Summary --------------------------------------------------------------------------------------


def _share(rs: list[dict[str, Any]], key: str) -> str:
    return f"{sum(bool(r.get(key)) for r in rs)}/{len(rs)}"


def markdown(b: dict[str, Any]) -> str:
    rows: list[dict[str, Any]] = b["matrix"]
    seeds = b["seeds"]
    out = [
        "# Results: v2.0 races",
        "",
        "> **Simulated. Never run against a real account.** As v1.0's race (docs/race.md), with",
        "> v2.0's contenders and leak routes. Written by `reflex race bench --release 2.0`; every",
        "> race is listed in `results-v2.0.json`.",
        "",
        f"Held-out seeds {seeds[0]} to {seeds[-1]} ({len(seeds)} per row). Times are from the",
        "attacker's first call, so a containment before it is negative. A median with a count is",
        "over the races where it happened; `-` means it never did.",
        "",
        "**Routes.** `private`: stolen, never reported (v1.0's race). `public`: pushed to a public",
        "repository 2 minutes before the attacker's first call; the provider's report is written",
        "10 seconds after the push and reaches Reflex after the log delay (5 minutes mean).",
        "AWS's report is its quarantine policy in CloudTrail; GitHub's is a secret scanning",
        "alert; Entra sends none Reflex reads.",
        "",
        "## Every race",
        "",
        "| Attacker | Speed | Contender | Route | Reflex wins | Ended | Before first call | Alert "
        "| Contained | Objective calls | Exposed |",
        "|---|---|---|---|---|---|---|---|---|---|---|",
    ]
    for (a, sp, c, rt), rs in sorted(
        groups(rows, "attacker", "speed", "contender", "route").items(),
        key=lambda kv: (
            PROFILES.index(kv[0][0]),
            kv[0][1],
            CONTENDERS.index(kv[0][2]),
            ROUTES.index(kv[0][3]),
        ),
    ):
        before = _share(rs, "contained_before_first_call") if rt == "public" else "-"
        out.append(
            f"| {a} | {sp} | {c} | {rt} | {sum(r['winner'] == 'reflex' for r in rs)}/{len(rs)} "
            f"| {sum(not r['survived_kinds'] for r in rs)}/{len(rs)} | {before} "
            f"| {_median(rs, 'seconds_to_alert')} | {_median(rs, 'seconds_to_contain')} "
            f"| {_median_n(rs, 'objective_calls')} "
            f"| {_clock(statistics.median(r['seconds_exposed'] for r in rs))} |"
        )
    out += [
        "",
        "Objective calls: the median that worked. Exposed: the median time the attacker held",
        "working access (6h00m is the whole race).",
        "",
        "## Ahead of the leak: the public route's delays",
        "",
        f"`react-v2`, agentic speed, seeds {b['sweep_seeds'][0]} to {b['sweep_seeds'][-1]}, "
        f"{' and '.join(SWEEP_ATTACKERS)} ({len(SWEEP_ATTACKERS) * len(b['sweep_seeds'])} races "
        "a cell). **Before first call**: the leaked key no longer worked when the attacker made",
        "its first call.",
        "",
        "| Log delay | Push to report | Push to first call | Before first call | Alert | Contained "
        "| Reflex wins |",
        "|---|---|---|---|---|---|---|",
    ]
    order = {
        "log_delay": [delivery.fmt(x) for x in SWEEP_LOG_DELAY],
        "report": [delivery.fmt(x) for x in SWEEP_REPORT],
        "first_use": [delivery.fmt(x) for x in SWEEP_FIRST_USE],
    }
    for (d, rep, first), rs in sorted(
        groups(b["sweep"], "log_delay", "report", "first_use").items(),
        key=lambda kv: tuple(order[k].index(v) for k, v in zip(order, kv[0], strict=True)),
    ):
        out.append(
            f"| {d} | {rep} | {first} | **{_share(rs, 'contained_before_first_call')}** "
            f"| {_median(rs, 'seconds_to_alert')} | {_median(rs, 'seconds_to_contain')} "
            f"| {sum(r['winner'] == 'reflex' for r in rs)}/{len(rs)} |"
        )
    out += [
        "",
        "## Why the attacker won",
        "",
        "| Attacker | Contender | Route | Reason | Races |",
        "|---|---|---|---|---|",
    ]
    for (a, c, rt), rs in sorted(
        groups(rows, "attacker", "contender", "route").items(),
        key=lambda kv: (
            PROFILES.index(kv[0][0]),
            CONTENDERS.index(kv[0][1]),
            ROUTES.index(kv[0][2]),
        ),
    ):
        counts = Counter(k for r in rs for k in {reason_kind(x) for x in r["reasons"]})
        for reason, k in sorted(counts.items(), key=lambda kv: (-kv[1], kv[0])):
            out.append(f"| {a} | {c} | {rt} | {reason} | {k}/{len(rs)} |")
    out += [
        "",
        "## What survived",
        "",
        "| Attacker | Contender | Credential | Races |",
        "|---|---|---|---|",
    ]
    for (a, c), rs in sorted(
        groups(rows, "attacker", "contender").items(),
        key=lambda kv: (PROFILES.index(kv[0][0]), CONTENDERS.index(kv[0][1])),
    ):
        counts = Counter(k for r in rs for k in set(r["survived_kinds"]))
        for kind, k in sorted(counts.items(), key=lambda kv: (-kv[1], kv[0])):
            out.append(f"| {a} | {c} | {kind} | {k}/{len(rs)} |")
    bc = b["benign_corpus"]
    by_det: Counter[str] = Counter()
    for x in bc:
        by_det.update(x["false_alerts_by_detector"])
    applied = sum(x["applied"] for x in bc)
    acts = sorted({a for x in bc for a in x["applied_actions"]})
    asks = sorted({a for x in bc for a in x["asked_actions"]})
    out += [
        "",
        "## Benign cost",
        "",
        f"The v2 example policy over the held-out corpora's benign traffic (seeds {seeds[0]} to",
        f"{seeds[-1]}, {sum(x['benign_credential_days'] for x in bc):,} benign credential-days).",
        "",
        f"- Applied to a credential never attacked: **{applied}**"
        + (f" ({', '.join(acts)})" if acts else ""),
        f"- Asks: {sum(x['asked'] for x in bc)}" + (f" ({', '.join(asks)})" if asks else ""),
        f"- False alerts: {sum(x['false_alerts'] for x in bc)} ("
        + ", ".join(f"{d} {n}" for d, n in sorted(by_det.items()))
        + ")",
    ]
    for fx in b.get("benign_fixtures") or []:
        out += [
            "",
            f"The race loop over the v0.2 benign fixtures with `{fx['contender']}`:",
            f"{fx['events_examined']} events examined, {fx['alerts']} alert(s), "
            f"{fx['queued']} queued, **{fx['applied']} applied**, {fx['asked']} ask(s).",
        ]
    out += ["", "## Live", "", "Not measured. There is no lab account yet.", ""]
    return "\n".join(out)
