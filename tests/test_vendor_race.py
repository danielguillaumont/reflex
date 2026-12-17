"""The vendor race (BUILD_PLAN 26.5 F5): published, pinned, and every race reproduces.
Simulated: the company, the vendor and the attacker are made up and nothing leaves this machine."""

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
from reflex_responder.race import vendor as rv
from reflex_responder.race.bench import dump

ROOT = Path(__file__).resolve().parents[1]
PUBLISHED = ROOT / "docs" / "results-v6.0.json"
PINNED_V6 = "bec003bca53a9b5ce3c5fe379a6cdb0fdcd6ffe28e52945ec2ad610eb44a6fad"
runner = CliRunner()


@pytest.fixture(scope="module")
def published() -> dict[str, Any]:
    data: dict[str, Any] = json.loads(PUBLISHED.read_text("utf-8"))
    return data


def test_the_pinned_race_reproduces() -> None:
    assert rv.pinned_hash() == PINNED_V6


def test_it_does_not_depend_on_the_hash_seed() -> None:
    code = "from reflex_responder.race.vendor import pinned_hash; print(pinned_hash())"
    for seed in ("0", "12345"):
        env = {**os.environ, "PYTHONHASHSEED": seed}
        out = subprocess.run(  # noqa: S603 - this interpreter, a fixed script
            [sys.executable, "-c", code], capture_output=True, text=True, env=env, check=True
        )
        assert out.stdout.strip() == PINNED_V6


def test_the_published_results_reproduce(published: dict[str, Any]) -> None:
    assert dump(rv.bench(tuple(published["seeds"]))) == PUBLISHED.read_text("utf-8")
    assert published["seeds"] == list(rv.HELD_OUT)
    md = (ROOT / "docs" / "results-v6.0.md").read_text("utf-8")
    assert md == rv.markdown(published)
    assert "Simulated. Never run against a real account." in md
    assert "Live: not measured." in md


def test_react_v6_blocks_the_grant_before_rotating(published: dict[str, Any]) -> None:
    v6 = [r for r in published["races"] if r["contender"] == "react-v6"]
    assert len(v6) == 10
    for r in v6:
        assert r["order_ok"], r["seed"]
        assert r["still_working"] == [], r["seed"]
        assert r["minutes_to_all_dead"] is not None, r["seed"]
        assert r["first_alert"] is not None, r["seed"]
        assert r["first_alert"] < r["notice"], r["seed"]


@pytest.mark.parametrize("seed", range(1, 41))
def test_no_v6_rotation_comes_before_the_block(seed: int) -> None:
    race = rv.Race(rv.world(seed), "react-v6")
    result = race.run()
    blocked = result["salesforce_blocked"]
    assert all(at > blocked for at, _ in race.rotations), seed
    for c in race.creds:
        if c.how.startswith("rotated"):
            assert c.dead_at is not None, (seed, c.id)
            assert c.dead_at > blocked, (seed, c.id)


def test_losses_are_published_not_hidden(published: dict[str, Any]) -> None:
    v6 = [r for r in published["races"] if r["contender"] == "react-v6"]
    used = sum(r["loot_used"] for r in v6)
    assert used > 0  # the model must be able to lose
    assert published["gate"]["loot_used"] == used
    md = (ROOT / "docs" / "results-v6.0.md").read_text("utf-8")
    assert f"{used} keys from the loot were used before Reflex could act" in md


def test_the_others_are_measured_not_flattered(published: dict[str, Any]) -> None:
    def total(contender: str, key: str) -> int:
        return sum(r[key] for r in published["races"] if r["contender"] == contender)

    assert total("manual", "loot_used") == total("manual", "loot")
    assert total("react-v6", "loot_stolen") < total("react-v5", "loot_stolen")
    manual = [r for r in published["races"] if r["contender"] == "manual"]
    assert all(r["still_working"] for r in manual)


def test_every_assumption_is_named(published: dict[str, Any]) -> None:
    md = (ROOT / "docs" / "results-v6.0.md").read_text("utf-8")
    for value in (rv.PULL_RATE[0], rv.MAIL_RATE, rv.LOG_DELAY, rv.ONCALL, rv.EXPORT, rv.RATIFY):
        assert str(value) in md


def test_the_cli(tmp_path: Path) -> None:
    r = runner.invoke(app, ["race", "vendor", "--seed", "111", "--out", str(tmp_path)])
    assert r.exit_code == 0, r.output
    data = json.loads((tmp_path / rv.RACE_FILE).read_text("utf-8"))
    assert (data["kind"], data["simulated"], data["contender"]) == (
        "vendor-race",
        True,
        "react-v6",
    )
    r = runner.invoke(app, ["race", "vendor", "--contender", "nobody", "--out", str(tmp_path)])
    assert r.exit_code != 0
    r = runner.invoke(
        app, ["race", "bench", "--release", "6.0", "--seeds", "111-112", "--out", str(tmp_path)]
    )
    assert r.exit_code == 0, r.output
    assert "6 vendor races" in r.output
