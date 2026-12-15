"""``reflex race bench`` (BUILD_PLAN 21.1, goal 4): every attacker at both speeds against every
contender on held-out seeds, a sweep over the assumed delays, and the benign cost.

Every race is published, losses included. Medians are over the races where the thing happened,
and say how many that was."""

from __future__ import annotations

import hashlib
import json
import statistics
import tempfile
from collections import Counter
from collections.abc import Iterable
from dataclasses import replace
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

from reflex_responder.corpus.generate import generate
from reflex_responder.corpus.records import Logs
from reflex_responder.corpus.score import score
from reflex_responder.race import delivery
from reflex_responder.race.attack import SPEEDS, Held, Plan
from reflex_responder.race.engine import EXAMPLE, V1_CONTENDERS, Race, Settings, policy_for, run
from reflex_responder.race.scenarios import PROFILES, Scenario
from reflex_responder.race.world import EPOCH, World

SCHEMA = 1
# The contenders the published benchmark covers.
BENCH_CONTENDERS = V1_CONTENDERS
HELD_OUT = tuple(range(111, 121))
SWEEP_SEEDS = HELD_OUT[:5]
SWEEP_DELAYS = (timedelta(minutes=1), timedelta(minutes=5), timedelta(minutes=15))
SWEEP_PROPAGATION = (timedelta(0), timedelta(seconds=30), timedelta(minutes=5))
SWEEP_CONTENDERS = ("react-5m", "react-15m", "react-principal")
COST_CONTENDERS = ("react-15m", "react-principal")
FIXTURE_T0 = datetime(2026, 12, 10, tzinfo=UTC)  # the v0.2 benign fixtures run to 2026-12-11
PINNED_SEED = 7


def settings_for(
    seed: int,
    attacker: str,
    speed: str,
    contender: str,
    *,
    log_delay: timedelta = timedelta(minutes=5),
    propagation: timedelta = timedelta(seconds=30),
) -> Settings:
    def mean(d: delivery.Delay) -> delivery.Delay:
        return delivery.scaled(log_delay, d.source)

    return Settings(
        seed=seed,
        attacker=attacker,
        speed=speed,
        contender=contender,
        cloudtrail=mean(delivery.CLOUDTRAIL),
        entra=mean(delivery.ENTRA),
        github=mean(delivery.GITHUB),
        propagation=propagation,
    )


def row(s: Settings, result: dict[str, Any]) -> dict[str, Any]:
    o = result["outcome"]
    keep = (
        "winner",
        "reasons",
        "stage_reached",
        "steps_ok",
        "steps_tried",
        "seconds_to_alert",
        "seconds_to_contain",
        "seconds_to_dark",
        "seconds_to_objective",
        "objective_calls",
        "ok_after_alert",
        "seconds_exposed",
        "survived_kinds",
    )
    return {
        "seed": s.seed,
        "attacker": s.attacker,
        "speed": s.speed,
        "contender": s.contender,
        "log_delay": delivery.fmt(s.cloudtrail.mean),
        "propagation": delivery.fmt(s.propagation),
        **{k: o[k] for k in keep},
    }


def one(s: Settings) -> dict[str, Any]:
    with tempfile.TemporaryDirectory() as d:
        return row(s, run(s, Path(d)))


def matrix(seeds: Iterable[int]) -> list[dict[str, Any]]:
    return [
        one(settings_for(seed, a, speed, c))
        for seed in seeds
        for a in PROFILES
        for speed in sorted(SPEEDS)
        for c in BENCH_CONTENDERS
    ]


SWEEP_FIELDS = (
    "seed",
    "attacker",
    "speed",
    "contender",
    "log_delay",
    "propagation",
    "winner",
    "seconds_to_alert",
    "seconds_to_contain",
    "seconds_to_dark",
    "survived_kinds",
)


def _lean(r: dict[str, Any]) -> dict[str, Any]:
    """A sweep row with only what its table uses."""
    return {k: r[k] for k in SWEEP_FIELDS}


def sweep(seeds: Iterable[int]) -> list[dict[str, Any]]:
    return [
        _lean(one(settings_for(seed, a, "agentic", c, log_delay=d, propagation=p)))
        for seed in seeds
        for a in PROFILES
        for c in SWEEP_CONTENDERS
        for d in SWEEP_DELAYS
        for p in SWEEP_PROPAGATION
    ]


def pinned_hash() -> str:
    """Every attacker at agentic speed against every contender, seed 7: pinned in a test, so
    Linux and Windows must agree byte for byte."""
    rows = [
        one(settings_for(PINNED_SEED, a, "agentic", c)) for a in PROFILES for c in BENCH_CONTENDERS
    ]
    return hashlib.sha256(json.dumps(rows, sort_keys=True).encode()).hexdigest()


# -- Benign cost ---------------------------------------------------------------------------------


def benign_corpus(seeds: Iterable[int]) -> list[dict[str, Any]]:
    """The example react policy over each held-out corpus's month of traffic (v0.3's replay).
    With nobody to veto, every ``would_act`` on a benign credential is applied when its window
    ends; every ``would_ask`` on one is what ``react-oncall``'s person would carry out."""
    out = []
    for seed in seeds:
        with tempfile.TemporaryDirectory() as d:
            generate(seed, Path(d))
            for contender in COST_CONTENDERS:
                rules = policy_for(contender, today=FIXTURE_T0.date())
                s = score(Path(d), policy=rules, policy_name=EXAMPLE.name)
                benign = [x for x in s.decisions if x.verdict == "benign"]
                applied = [x for x in benign if x.decision.outcome == "would_act"]
                asked = [x for x in benign if x.decision.outcome == "would_ask"]
                out.append(
                    {
                        "seed": seed,
                        "contender": contender,
                        "benign_credential_days": s.benign_days,
                        "applied": len(applied),
                        "applied_actions": sorted({x.decision.action for x in applied}),
                        "asked": len(asked),
                        "asked_actions": sorted({x.decision.action for x in asked}),
                    }
                )
    return out


def _fixture_scenario(paths: list[Path]) -> Scenario:
    def history(logs: Logs, _rng: object, _start: datetime, _end: datetime) -> None:
        for p in paths:
            data: Any = json.loads(p.read_text(encoding="utf-8-sig"))
            if isinstance(data, dict) and "Records" in data:
                logs.cloudtrail.extend(data["Records"])
            elif isinstance(data, dict) and "value" in data:
                logs.signins.extend(data["value"])
            else:
                logs.audit.extend(data)

    def setup(_world: World, _start: datetime) -> None:
        return None

    nobody = Held("none", "aws_key", EPOCH)
    return Scenario("benign-fixtures", nobody, Plan(()), setup, history)


def benign_fixtures(paths: list[Path]) -> list[dict[str, Any]]:
    """The race loop itself, polling the v0.2 benign fixtures as they are delivered, with the
    eager contenders: react-oncall acts on every ask, react-principal switches off principals.
    Counts what Reflex did."""
    out = []
    for contender in ("react-oncall", "react-principal"):
        s = replace(Settings(seed=1, contender=contender), duration=timedelta(days=2))
        with tempfile.TemporaryDirectory() as d:
            race = Race(s, Path(d), scenario=_fixture_scenario(paths), t0=FIXTURE_T0)
            race.run()
        whats = Counter(n["what"] for n in race.reflex)
        out.append(
            {
                "contender": contender,
                "files": [p.name for p in paths],
                "events_examined": sum(1 for e in race.events if e.time >= race.since),
                "alerts": whats["alert"],
                "queued": whats["queued"],
                "applied": whats["applied"],
                "by_hand": whats["oncall"],
                "asked": whats["would_ask"],
            }
        )
    return out


# -- The whole benchmark -------------------------------------------------------------------------


def bench(
    seeds: Iterable[int] = HELD_OUT,
    *,
    sweep_seeds: Iterable[int] = SWEEP_SEEDS,
    fixtures: list[Path] | None = None,
) -> dict[str, Any]:
    seeds, sweep_seeds = list(seeds), list(sweep_seeds)
    return {
        "schema": SCHEMA,
        "seeds": seeds,
        "sweep_seeds": sweep_seeds,
        "matrix": matrix(seeds),
        "sweep": sweep(sweep_seeds),
        "benign_corpus": benign_corpus(seeds),
        "benign_fixtures": benign_fixtures(fixtures) if fixtures else None,
    }


# -- Summaries -----------------------------------------------------------------------------------


def _clock(seconds: float | None) -> str:
    if seconds is None:
        return "-"
    s = round(seconds)
    if s >= 3600:
        return f"{s // 3600}h{(s % 3600) // 60:02d}m"
    return f"{s // 60}m{s % 60:02d}s"


def _median(rows: list[dict[str, Any]], key: str) -> str:
    vals = [r[key] for r in rows if r[key] is not None]
    if not vals:
        return f"- (0/{len(rows)})"
    m = _clock(statistics.median(vals))
    return m if len(vals) == len(rows) else f"{m} ({len(vals)}/{len(rows)})"


def _median_n(rows: list[dict[str, Any]], key: str) -> str:
    return f"{statistics.median(r[key] for r in rows):g}"


def groups(rows: list[dict[str, Any]], *keys: str) -> dict[tuple[Any, ...], list[dict[str, Any]]]:
    out: dict[tuple[Any, ...], list[dict[str, Any]]] = {}
    for r in rows:
        out.setdefault(tuple(r[k] for k in keys), []).append(r)
    return out


def reason_kind(reason: str) -> str:
    """Reasons without the credential IDs in them, so they can be counted."""
    if reason.endswith("it was never contained"):
        return "something survived"
    return reason


def markdown(b: dict[str, Any]) -> str:
    rows: list[dict[str, Any]] = b["matrix"]
    seeds = b["seeds"]
    n = len(seeds)
    alone = groups([r for r in rows if r["contender"] == "unopposed"], "attacker", "speed")
    out = [
        "# Results: v1.0 The Race",
        "",
        "> **Simulated. Never run against a real account.** An emulated attacker acts against an",
        "> in-memory world; its log records reach Reflex after a delay; Reflex runs its real",
        "> pipeline (Sense, the example react policy, Shadow's decisions, React's queue and",
        "> executors). Delays are AWS's documented CloudTrail average or labelled assumptions",
        "> (docs/race.md). Written by `reflex race bench`; every race is listed in",
        "> `results-v1.0.json`.",
        "",
        f"Held-out seeds {seeds[0]} to {seeds[-1]} ({n} per row). Times are from the attacker's",
        "first call. A median with a count, such as `5m00s (7/10)`, is over the races where it",
        "happened. `-` means it never did.",
        "",
        "**Reflex wins** a race when the attacker never reaches its objective and nothing it",
        "holds still works at the end. **Ended** counts the races where nothing it holds still",
        "works at the end, whether or not it reached its objective first.",
        "",
        "## By contender",
        "",
        "Every attacker at both speeds.",
        "",
        "| Contender | Reflex wins | Ended | Alert | Dark | Exposed |",
        "|---|---|---|---|---|---|",
    ]
    for (c,), rs in sorted(
        groups(rows, "contender").items(), key=lambda kv: BENCH_CONTENDERS.index(kv[0][0])
    ):
        out.append(
            f"| {c} | {sum(r['winner'] == 'reflex' for r in rs)}/{len(rs)} "
            f"| {sum(not r['survived_kinds'] for r in rs)}/{len(rs)} "
            f"| {_median(rs, 'seconds_to_alert')} | {_median(rs, 'seconds_to_dark')} "
            f"| {_clock(statistics.median(r['seconds_exposed'] for r in rs))} |"
        )
    out += [
        "",
        "## Every race",
        "",
        "| Attacker | Speed | Contender | Reflex wins | Ended | Alert | Contained | Dark "
        "| Objective at | Objective calls | Exposed |",
        "|---|---|---|---|---|---|---|---|---|---|---|",
    ]
    for (a, sp, c), rs in sorted(
        groups(rows, "attacker", "speed", "contender").items(),
        key=lambda kv: (PROFILES.index(kv[0][0]), kv[0][1], BENCH_CONTENDERS.index(kv[0][2])),
    ):
        base = alone[(a, sp)]
        out.append(
            f"| {a} | {sp} | {c} | {sum(r['winner'] == 'reflex' for r in rs)}/{len(rs)} "
            f"| {sum(not r['survived_kinds'] for r in rs)}/{len(rs)} "
            f"| {_median(rs, 'seconds_to_alert')} | {_median(rs, 'seconds_to_contain')} "
            f"| {_median(rs, 'seconds_to_dark')} | {_median(rs, 'seconds_to_objective')} "
            f"| {_median_n(rs, 'objective_calls')} of {_median_n(base, 'objective_calls')} "
            f"| {_clock(statistics.median(r['seconds_exposed'] for r in rs))} |"
        )
    out += [
        "",
        "Objective calls: the median that worked, of the median that worked unopposed.",
        "Exposed: the median time the attacker held working access (6h00m is the whole race).",
        "",
        "## Why the attacker won",
        "",
        "| Attacker | Contender | Reason | Races |",
        "|---|---|---|---|",
    ]
    for (a, c), rs in sorted(
        groups([r for r in rows if r["contender"] != "unopposed"], "attacker", "contender").items(),
        key=lambda kv: (PROFILES.index(kv[0][0]), BENCH_CONTENDERS.index(kv[0][1])),
    ):
        counts = Counter(k for r in rs for k in {reason_kind(x) for x in r["reasons"]})
        for reason, k in sorted(counts.items(), key=lambda kv: (-kv[1], kv[0])):
            out.append(f"| {a} | {c} | {reason} | {k}/{len(rs)} |")
    out += [
        "",
        "## What survived",
        "",
        "Credentials still working when the race ended, across both speeds and every contender",
        "except `unopposed`.",
        "",
        "| Attacker | Credential | Races |",
        "|---|---|---|",
    ]
    opposed = [r for r in rows if r["contender"] != "unopposed"]
    for a in PROFILES:
        mine = [r for r in opposed if r["attacker"] == a]
        counts = Counter(k for r in mine for k in set(r["survived_kinds"]))
        for kind, k in sorted(counts.items(), key=lambda kv: (-kv[1], kv[0])):
            out.append(f"| {a} | {kind} | {k}/{len(mine)} |")
    sw = b["sweep"]
    out += [
        "",
        "## Sensitivity: log delay and propagation",
        "",
        f"Agentic speed, seeds {b['sweep_seeds'][0]} to {b['sweep_seeds'][-1]}, every attacker "
        f"({len(PROFILES) * len(b['sweep_seeds'])} races a cell). The delay is the mean for every",
        "log source; propagation is how long containment takes to take effect.",
        "",
        "| Contender | Log delay | Propagation | Alert | Contained | Ended | Dark | Reflex wins |",
        "|---|---|---|---|---|---|---|---|",
    ]
    for (c, d, p), rs in sorted(
        groups(sw, "contender", "log_delay", "propagation").items(),
        key=lambda kv: (
            SWEEP_CONTENDERS.index(kv[0][0]),
            [delivery.fmt(x) for x in SWEEP_DELAYS].index(kv[0][1]),
            [delivery.fmt(x) for x in SWEEP_PROPAGATION].index(kv[0][2]),
        ),
    ):
        out.append(
            f"| {c} | {d} | {p} | {_median(rs, 'seconds_to_alert')} "
            f"| {_median(rs, 'seconds_to_contain')} "
            f"| {sum(not r['survived_kinds'] for r in rs)}/{len(rs)} "
            f"| {_median(rs, 'seconds_to_dark')} "
            f"| {sum(r['winner'] == 'reflex' for r in rs)}/{len(rs)} |"
        )
    out += [
        "",
        "## Benign cost",
        "",
        f"Each policy over the held-out corpora's benign traffic (seeds {seeds[0]} to",
        f"{seeds[-1]}). With nobody to veto, every `would_act` is carried out when its window",
        "ends. Reflex never carries out an ask (Tier 2); `react-oncall`'s simulated person carries",
        "out every one, so each would have been done by hand.",
        "",
        "| Policy | Benign credential-days | Applied to a credential never attacked | Asks |",
        "|---|---|---|---|",
    ]
    for c in COST_CONTENDERS:
        bc = [x for x in b["benign_corpus"] if x["contender"] == c]
        days = sum(x["benign_credential_days"] for x in bc)
        applied = sum(x["applied"] for x in bc)
        acts = sorted({a for x in bc for a in x["applied_actions"]})
        asked = sum(x["asked"] for x in bc)
        asks = sorted({a for x in bc for a in x["asked_actions"]})
        out.append(
            f"| {c} | {days:,} | **{applied}** {'(' + ', '.join(acts) + ')' if acts else ''} "
            f"| {asked} {'(' + ', '.join(asks) + ')' if asks else ''} |"
        )
    for fx in b.get("benign_fixtures") or []:
        out += [
            "",
            f"The race loop itself over the v0.2 benign fixtures, with `{fx['contender']}`:",
            f"{fx['events_examined']} events examined, {fx['alerts']} alert(s), "
            f"{fx['queued']} queued, **{fx['applied']} applied**, {fx['asked']} ask(s), "
            f"{fx['by_hand']} done by hand.",
        ]
    out += [
        "",
        "## Live",
        "",
        "Not measured. There is no lab account yet.",
        "",
    ]
    return "\n".join(out)


def dump(b: dict[str, Any]) -> str:
    """JSON with one race per line: small, and readable in a diff."""
    parts = []
    for k in sorted(b):
        v = b[k]
        if isinstance(v, list) and v and all(isinstance(x, dict) for x in v):
            rows = ",\n".join(
                "  " + json.dumps(x, sort_keys=True, separators=(",", ":")) for x in v
            )
            parts.append(f" {json.dumps(k)}: [\n{rows}\n ]")
        else:
            parts.append(f" {json.dumps(k)}: {json.dumps(v, sort_keys=True)}")
    return "{\n" + ",\n".join(parts) + "\n}\n"
