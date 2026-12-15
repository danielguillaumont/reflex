"""The v3.0 contested benchmark (BUILD_PLAN 23.4): six adversaries who know Reflex, each against
`react-v2` (v2.0.0's behaviour) and `react-v3`, at both speeds, on the held-out seeds; v2.0's
attackers against both; and the benign cost of `react-v3`.

Simulated, like every race: nothing leaves this machine.
"""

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
from reflex_responder.race.attack import SPEEDS
from reflex_responder.race.bench import FIXTURE_T0, HELD_OUT, PINNED_SEED, _fixture_scenario
from reflex_responder.race.bench2 import KEEP, settings_v2
from reflex_responder.race.engine import EXAMPLE, MATURITY, Race, Settings, run
from reflex_responder.race.scenarios import ADVERSARIES, PROFILES
from reflex_responder.shadow.policy import load

SCHEMA = 1
CONTENDERS = ("react-v2", "react-v3")
RATIFY = timedelta(minutes=15)  # the example policy's window: a delay past it is the caps'
CONTESTED = (
    "hidden",
    "benign_actions",
    "leaked_alerted_after",
    "delay_alert_to_contain",
    "capped_real",
    "trail_stopped",
    "footholds_left",
    "footholds_asked",
)


def row(s: Settings, result: dict[str, Any]) -> dict[str, Any]:
    o = result["outcome"]
    out: dict[str, Any] = {
        "seed": s.seed,
        "attacker": s.attacker,
        "speed": s.speed,
        "contender": s.contender,
    }
    out.update({k: o[k] for k in KEEP if k in o})
    c = o.get("contested")
    if c is not None:
        out.update({k: c[k] for k in CONTESTED})
    return out


def one(s: Settings) -> dict[str, Any]:
    with tempfile.TemporaryDirectory() as d:
        return row(s, run(s, Path(d)))


def contested(seeds: Iterable[int]) -> list[dict[str, Any]]:
    return [
        one(settings_v2(seed, a, speed, c, "private"))
        for seed in seeds
        for a in ADVERSARIES
        for speed in sorted(SPEEDS)
        for c in CONTENDERS
    ]


def profiles(seeds: Iterable[int]) -> list[dict[str, Any]]:
    """v2.0's attackers against both: v3.0 must not lose what v2.0 had."""
    return [
        one(settings_v2(seed, a, speed, c, "private"))
        for seed in seeds
        for a in PROFILES
        for speed in sorted(SPEEDS)
        for c in CONTENDERS
    ]


def pinned_hash() -> str:
    """Every adversary at agentic speed against both contenders, seed 7: pinned in a test so
    Linux and Windows agree byte for byte."""
    rows = [
        one(settings_v2(PINNED_SEED, a, "agentic", c, "private"))
        for a in ADVERSARIES
        for c in CONTENDERS
    ]
    return hashlib.sha256(json.dumps(rows, sort_keys=True).encode()).hexdigest()


def benign_corpus(seeds: Iterable[int]) -> list[dict[str, Any]]:
    """The v3 example policy, every detector and baseline maturity over each held-out corpus."""
    out = []
    for seed in seeds:
        with tempfile.TemporaryDirectory() as d:
            generate(seed, Path(d))
            rules = load(EXAMPLE, today=FIXTURE_T0.date())
            s = score(Path(d), policy=rules, policy_name=EXAMPLE.name, maturity=MATURITY)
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
    """The race loop over the v0.2 benign fixtures with react-v3: what Reflex did."""
    s = replace(Settings(seed=1, contender="react-v3"), duration=timedelta(days=2))
    with tempfile.TemporaryDirectory() as d:
        race = Race(s, Path(d), scenario=_fixture_scenario(paths), t0=FIXTURE_T0)
        race.run()
    whats = Counter(n["what"] for n in race.reflex)
    return [
        {
            "contender": "react-v3",
            "files": [p.name for p in paths],
            "events_examined": sum(1 for e in race.events if e.time >= race.since),
            "alerts": whats["alert"],
            "queued": whats["queued"],
            "applied": whats["applied"],
            "asked": whats["would_ask"],
        }
    ]


def gate(rows: list[dict[str, Any]]) -> dict[str, Any]:
    """BUILD_PLAN 23.6, from the contested races."""

    def v3(attacker: str) -> list[dict[str, Any]]:
        return [r for r in rows if r["attacker"] == attacker and r["contender"] == "react-v3"]

    flood = v3("flooder")
    persist = v3("persister")
    return {
        "not_hidden": {
            a: sum(r["hidden"] for r in v3(a)) for a in ("camouflage", "blinder")
        },  # races with no alert: 0 wanted
        "not_framed": sum(r["benign_actions"] for r in v3("framer")),  # 0 wanted
        "not_starved": {
            "races": len(flood),
            "contained": sum(r["delay_alert_to_contain"] is not None for r in flood),
            "capped": sum(bool(r["capped_real"]) for r in flood),
            "decoys_still_working": sum(
                any("decoy" in k for k in r["survived_kinds"]) for r in flood
            ),
            "past_the_ratify_window": sum(
                (r["delay_alert_to_contain"] or 0) > (RATIFY + timedelta(minutes=2)).total_seconds()
                for r in flood
            ),
        },
        "footholds_seen": {
            "races": len(persist),
            "left": sum(len(r["footholds_left"]) for r in persist),
            "asked": sum(len(r["footholds_asked"]) for r in persist),
        },
    }


def bench(seeds: Iterable[int] = HELD_OUT, *, fixtures: list[Path] | None = None) -> dict[str, Any]:
    seeds = list(seeds)
    rows = contested(seeds)
    return {
        "schema": SCHEMA,
        "release": "3.0",
        "seeds": seeds,
        "contested": rows,
        "profiles": profiles(seeds),
        "gate": gate(rows),
        "benign_corpus": benign_corpus(seeds),
        "benign_fixtures": benign_fixtures(fixtures) if fixtures else None,
    }


# -- Summary --------------------------------------------------------------------------------------


def _med(values: list[int | None]) -> str:
    got = [v for v in values if v is not None]
    if not got:
        return "-"
    m = statistics.median(got)
    return f"{m / 60:.0f} min" if m >= 120 else f"{m:.0f} s"


def _n(rs: list[dict[str, Any]], key: str) -> str:
    return f"{sum(bool(r.get(key)) for r in rs)}/{len(rs)}"


def markdown(b: dict[str, Any]) -> str:
    rows: list[dict[str, Any]] = b["contested"]
    out = [
        "# Results: v3.0 contested races",
        "",
        "> **Simulated. Never run against a real account.** Six adversaries who have read",
        "> Reflex's source race `react-v2` (v2.0.0's behaviour) and `react-v3`. Written by",
        "> `reflex race bench --release 3.0`; every race replays from its seed.",
        "",
        f"Seeds {b['seeds'][0]} to {b['seeds'][-1]} (held out), both speeds, the private route: "
        f"{len(rows)} races.",
        "",
        "## Each adversary",
        "",
        "| Adversary | Contender | Races | No alert on it | Objective calls (median) | "
        "Actions on keys it never held | Alert to containment (median) | Capped (not decoys) | "
        "Footholds left / asked | Something it held still works |",
        "|---|---|---|---|---|---|---|---|---|---|",
    ]
    for a in ADVERSARIES:
        for c in CONTENDERS:
            rs = [r for r in rows if r["attacker"] == a and r["contender"] == c]
            left = sum(len(r["footholds_left"]) for r in rs)
            asked = sum(len(r["footholds_asked"]) for r in rs)
            out.append(
                f"| `{a}` | `{c}` | {len(rs)} | {_n(rs, 'hidden')} | "
                f"{statistics.median(r['objective_calls'] for r in rs):.0f} | "
                f"{sum(r['benign_actions'] for r in rs)} | "
                f"{_med([r['delay_alert_to_contain'] for r in rs])} | "
                f"{_n(rs, 'capped_real')} | {left} / {asked} | {_n(rs, 'survived_kinds')} |"
            )
    g = b["gate"]
    s = g["not_starved"]
    f = g["footholds_seen"]
    out += [
        "",
        "## The gate (BUILD_PLAN 23.6)",
        "",
        "| Check | `react-v3` |",
        "|---|---|",
        f"| Not hidden: races with no alert | camouflage {g['not_hidden']['camouflage']}, "
        f"blinder {g['not_hidden']['blinder']} |",
        f"| Not framed: actions on keys the framer never held | {g['not_framed']} |",
        f"| Not starved: flooder races contained / capped / past the ratify window | "
        f"{s['contained']} of {s['races']} / {s['capped']} / {s['past_the_ratify_window']} |",
        f"| Flooder races with decoy keys still working (capped, left to a human) | "
        f"{s['decoys_still_working']} of {s['races']} |",
        f"| Footholds seen: left / asked | {f['left']} / {f['asked']} |",
        "",
        "## v2.0's attackers (no regression)",
        "",
        "| Attacker | Contender | Races | Reflex won | Objective calls (median) | "
        "Time to alert (median) |",
        "|---|---|---|---|---|---|",
    ]
    for a in PROFILES:
        for c in CONTENDERS:
            rs = [r for r in b["profiles"] if r["attacker"] == a and r["contender"] == c]
            won = sum(r["winner"] == "reflex" for r in rs)
            out.append(
                f"| `{a}` | `{c}` | {len(rs)} | {won} | "
                f"{statistics.median(r['objective_calls'] for r in rs):.0f} | "
                f"{_med([r['seconds_to_alert'] for r in rs])} |"
            )
    corpus = b["benign_corpus"]
    by_det: Counter[str] = Counter()
    for c in corpus:
        by_det.update(c["false_alerts_by_detector"])
    out += [
        "",
        "## Benign cost of `react-v3`",
        "",
        f"Held-out corpora ({sum(c['benign_credential_days'] for c in corpus)} benign "
        f"credential-days): {sum(c['false_alerts'] for c in corpus)} false alerts "
        f"({', '.join(f'{k} {v}' for k, v in sorted(by_det.items()))}); "
        f"{sum(c['applied'] for c in corpus)} actions on never-attacked credentials; "
        f"{sum(c['asked'] for c in corpus)} asks.",
    ]
    if b.get("benign_fixtures"):
        fx = b["benign_fixtures"][0]
        out.append(
            f"The v0.2 benign fixtures through the race loop: {fx['alerts']} alerts, "
            f"{fx['applied']} actions, {fx['asked']} asks."
        )
    out.append("")
    return "\n".join(out)
