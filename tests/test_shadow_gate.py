"""The v0.3 release gate (BUILD_PLAN 18.8): held-out seeds 111 to 120, default policy pack.

Seeds 101 to 110 became tuning data (docs/results-v0.3.md), so 111 to 120 are the held-out
set. Generating and scoring them takes about a minute."""

from __future__ import annotations

import os
import re
from collections import Counter
from concurrent.futures import ProcessPoolExecutor
from datetime import date, timedelta
from pathlib import Path

import pytest

from reflex_responder.corpus.generate import generate
from reflex_responder.corpus.score import Score, score
from reflex_responder.sense.detectors import UP_TO_V1
from reflex_responder.shadow.policy import default_path, load

ROOT = Path(__file__).resolve().parents[1]
RESULTS = ROOT / "docs" / "results-v0.3.md"
HELD_OUT = range(111, 121)
TODAY = date(2026, 12, 12)
CAUSE_ROW = re.compile(
    r"^\| `(RFX-S-\d{3})` \| ([a-z-]+) \| (\d+) \| .*\| (fixed|accepted)\b", re.M
)


def measure(folder: Path, seed: int) -> Score:
    generate(seed, folder)
    policy = load(default_path(), today=TODAY)
    # v0.3's numbers, from v0.3's detectors: v2.0's are measured in docs/results-v2.0.md.
    return score(folder, policy=policy, policy_name="default.yaml", detectors=UP_TO_V1)


@pytest.fixture(scope="module")
def held_out(tmp_path_factory: pytest.TempPathFactory) -> Score:
    root = tmp_path_factory.mktemp("held-out")
    folders = [root / f"seed-{seed}" for seed in HELD_OUT]
    with ProcessPoolExecutor(max_workers=min(len(folders), os.cpu_count() or 1)) as pool:
        scores = list(pool.map(measure, folders, HELD_OUT))
    total = Score()
    for s in scores:  # in seed order, whatever finished first
        total = total.merge(s)
    return total


def test_gate_recall(held_out: Score) -> None:
    main = [a for a in held_out.attacks if not a.label.variant]
    assert len(main) == 60
    missed = [f"{a.seed} {a.label.id} {a.label.kind}" for a in main if not a.as_expected]
    assert missed == []


def test_gate_no_wrong_containment(held_out: Score) -> None:
    assert held_out.wrong_containments == []


def test_gate_alert_false_positives(held_out: Score) -> None:
    assert len(held_out.false_positives) <= held_out.benign_days / 100


def test_gate_every_false_positive_is_explained(held_out: Score) -> None:
    text = RESULTS.read_text(encoding="utf-8")
    documented = {(d, kind): int(n) for d, kind, n, _ in CAUSE_ROW.findall(text)}
    assert documented, "the causes table is missing from docs/results-v0.3.md"
    found = Counter((d, f.archetype) for f in held_out.false_positives for d in f.detectors)
    for f in held_out.false_positives:
        assert f.reason
    assert {k: v for k, v in documented.items() if v} == dict(found)


def test_gate_time_to_contain_is_reported(held_out: Score) -> None:
    window = timedelta(minutes=15)
    for a in held_out.attacks:
        if a.label.variant:
            continue
        assert a.outcomes, f"{a.seed} {a.label.kind} has no decision"
        if a.label.kind in ("github-leak", "entra-secret"):
            assert a.outcomes == ["would_ask"]  # irreversible actions: a human decides
            continue
        assert a.outcomes == ["would_act"]
        assert a.contained_at is not None
        assert a.lands_at == a.contained_at + window


def test_gate_results_doc_states_the_measured_numbers(held_out: Score) -> None:
    text = RESULTS.read_text(encoding="utf-8")
    fp = len(held_out.false_positives)
    assert f"**{100 * fp / held_out.benign_days:.2f}** ({fp} alerts)" in text
    assert f"**0** in {held_out.benign_days:,} benign credential-days" in text
