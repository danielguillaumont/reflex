"""The agent race (BUILD_PLAN 27.5 G5): published, pinned, and every race reproduces.
Simulated: the org, its agents and the attacker are made up and nothing leaves this machine."""

from __future__ import annotations

import json
import os
import subprocess
import sys
from pathlib import Path
from typing import Any

import pytest
from typer.testing import CliRunner

from reflex_responder.cli import app
from reflex_responder.race import agents as ra
from reflex_responder.race.bench import dump

ROOT = Path(__file__).resolve().parents[1]
PUBLISHED = ROOT / "docs" / "results-v7.0.json"
PINNED_V7 = "0a020243630515ae66ecb91f6c8f7c27cd75ff8859394999e698d828cd0e3349"
runner = CliRunner()


@pytest.fixture(scope="module")
def published() -> dict[str, Any]:
    data: dict[str, Any] = json.loads(PUBLISHED.read_text("utf-8"))
    return data


def test_the_pinned_race_reproduces() -> None:
    assert ra.pinned_hash() == PINNED_V7


def test_it_does_not_depend_on_the_hash_seed() -> None:
    code = "from reflex_responder.race.agents import pinned_hash; print(pinned_hash())"
    for seed in ("0", "12345"):
        env = {**os.environ, "PYTHONHASHSEED": seed}
        out = subprocess.run(  # noqa: S603 - this interpreter, a fixed script
            [sys.executable, "-c", code], capture_output=True, text=True, env=env, check=True
        )
        assert out.stdout.strip() == PINNED_V7


def test_the_published_results_reproduce(published: dict[str, Any]) -> None:
    assert dump(ra.bench(tuple(published["seeds"]))) == PUBLISHED.read_text("utf-8")
    assert published["seeds"] == list(ra.HELD_OUT)
    md = (ROOT / "docs" / "results-v7.0.md").read_text("utf-8")
    assert md == ra.markdown(published)
    assert "Simulated. Never run against a real account." in md
    assert "Live: not measured." in md


def test_every_contender_meets_the_same_attacker(published: dict[str, Any]) -> None:
    by = {(r["seed"], r["contender"]): r for r in published["races"]}
    for seed in ra.HELD_OUT:
        targets = {by[seed, c]["target"] for c in ra.CONTENDERS}
        assert len(targets) == 1
        steered = {by[seed, c]["steered_at"] for c in ("manual", "react-v6", "react-v7")}
        assert len(steered) == 1


def test_losses_and_false_containments_are_published(published: dict[str, Any]) -> None:
    g = published["gate"]
    md = (ROOT / "docs" / "results-v7.0.md").read_text("utf-8")
    assert g["react-v7"]["false_containments"] > 0
    assert f"contained {g['react-v7']['false_containments']} keys that nobody had stolen" in md
    assert f"{g['react-v7']['keys_used']} stolen credentials were used" in md
    assert "## Where v7.0 still loses" in md
    assert g["hardened"]["false_containments"] == 0
    assert g["react-v6"]["false_containments"] == 0


def test_the_others_are_measured_not_flattered(published: dict[str, Any]) -> None:
    g = published["gate"]
    assert g["manual"]["footholds_left"] > 0  # rotating a key leaves its IAM users
    assert g["react-v6"]["footholds_left"] == 0  # lineage asks a person to remove them
    assert g["react-v7"]["keys_stolen"] < g["react-v6"]["keys_stolen"]
    assert g["hardened"]["steered"] < g["react-v7"]["steered"]
    assert g["react-v7"]["all_dead"] == g["react-v7"]["races"]


@pytest.mark.parametrize("seed", ra.HELD_OUT)
def test_nothing_works_after_it_was_rotated(seed: int) -> None:
    for c in ra.CONTENDERS:
        r = ra.Race(ra.world(seed), c)
        r.run()
        for cred in r.creds.values():
            end = cred.end()
            if cred.used_at is not None and end is not None:
                assert cred.used_at < end, (c, cred.id)
            for a, b in cred.down:
                assert not (cred.used_at is not None and a <= cred.used_at < b), (c, cred.id)


def test_every_assumption_is_named() -> None:
    md = (ROOT / "docs" / "results-v7.0.md").read_text("utf-8")
    for value in (ra.INJECT_P, ra.INDIRECT_P, ra.ATTEMPTS, ra.STRANGERS[1], ra.RUNS_DELAY):
        assert str(value) in md
    for minutes in (ra.LOG_DELAY // 60, ra.RATIFY // 60, ra.ONCALL // 60, ra.STEP // 60):
        assert f"{minutes} minutes" in md or f"{minutes}-minute" in md


def test_the_race_names_no_detector_ids() -> None:
    text = (ROOT / "src" / "reflex_responder" / "race" / "agents.py").read_text("utf-8")
    assert "RFX-S-" not in text


def test_the_cli(tmp_path: Path) -> None:
    r = runner.invoke(app, ["race", "agents", "--seed", "112", "--out", str(tmp_path)])
    assert r.exit_code == 0, r.output
    data = json.loads((tmp_path / ra.RACE_FILE).read_text("utf-8"))
    assert (data["kind"], data["simulated"], data["unit"], data["contender"]) == (
        "agent-race",
        True,
        "seconds",
        "react-v7",
    )
    assert data["credentials"]
    assert all(c["stolen_at"] is not None for c in data["credentials"])
    assert any(a["target"] for a in data["agents_run"])
    r = runner.invoke(app, ["race", "agents", "--contender", "nobody", "--out", str(tmp_path)])
    assert r.exit_code != 0
    r = runner.invoke(
        app, ["race", "bench", "--release", "7.0", "--seeds", "111-112", "--out", str(tmp_path)]
    )
    assert r.exit_code == 0, r.output
    assert "8 agent races" in r.output
