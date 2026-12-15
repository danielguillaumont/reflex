"""The v2.0 release gate (BUILD_PLAN 22.7), checked against the published benchmark
(docs/results-v2.0.json, written by ``reflex race bench --release 2.0``) and fresh runs."""

from __future__ import annotations

import hashlib
import json
from pathlib import Path
from typing import Any

import pytest

from reflex_responder import safety
from reflex_responder.catalogs import containment_actions
from reflex_responder.corpus.records import Logs
from reflex_responder.race import bench2
from reflex_responder.race.scenarios import PROFILES
from reflex_responder.race.world import World
from reflex_responder.react.executors import available
from reflex_responder.react.simulated import SimulatedGraph, SimulatedIam
from reflex_responder.react.state import State

ROOT = Path(__file__).resolve().parents[1]
DOCS = ROOT / "docs"
PUBLISHED = DOCS / "results-v2.0.json"
RACES = DOCS / "results-v2.0-races.md"
NOTES = DOCS / "release-notes" / "v2.0.0.md"
# bench2.pinned_hash() on seed 7: the same on Linux and Windows
PINNED_V2 = "6eddccd82229e0c0a1eaea32b363449946638cacdd4eb82db8a7c6e2587c090b"
# The allowlists as v1.0.0 shipped them: v2.0 adds no operation (22.3, 22.7).
ALLOWLISTS_V1 = "71f3b687bcc2564f49c9ca53ec80785eba8acfb7891e536aad52a64440511e9c"


@pytest.fixture(scope="module")
def published() -> dict[str, Any]:
    data: dict[str, Any] = json.loads(PUBLISHED.read_text("utf-8"))
    return data


def test_the_published_page_is_the_published_data(published: dict[str, Any]) -> None:
    assert bench2.markdown(published) == RACES.read_text("utf-8")


def test_every_race_is_published(published: dict[str, Any]) -> None:
    seeds = published["seeds"]
    assert seeds == list(range(111, 121))
    rows = published["matrix"]
    assert len(rows) == len(seeds) * len(PROFILES) * 2 * len(bench2.CONTENDERS) * 2
    cells = {(r["attacker"], r["speed"], r["contender"], r["route"]) for r in rows}
    assert len(cells) == len(PROFILES) * 2 * len(bench2.CONTENDERS) * len(bench2.ROUTES)
    assert any(r["winner"] == "attacker" for r in rows)  # losses are published too


# -- Ahead of the leak ---------------------------------------------------------------------------


def test_ahead_of_the_leak_is_published_at_every_swept_delay(published: dict[str, Any]) -> None:
    sweep = published["sweep"]
    combos = {(r["log_delay"], r["report"], r["first_use"]) for r in sweep}
    assert len(combos) == (
        len(bench2.SWEEP_LOG_DELAY) * len(bench2.SWEEP_REPORT) * len(bench2.SWEEP_FIRST_USE)
    )
    per = len(published["sweep_seeds"]) * len(bench2.SWEEP_ATTACKERS)
    assert len(sweep) == len(combos) * per
    assert all(isinstance(r["contained_before_first_call"], bool) for r in sweep)
    assert "## Ahead of the leak" in RACES.read_text("utf-8")


def test_public_races_say_whether_they_were_ahead(published: dict[str, Any]) -> None:
    for r in published["matrix"]:
        assert ("contained_before_first_call" in r) == (r["route"] == "public")


# -- Lineage ---------------------------------------------------------------------------------


def test_nothing_the_attacker_made_survives_react_v2(published: dict[str, Any]) -> None:
    survivors = [
        (r["seed"], r["attacker"], r["speed"], r["route"], k)
        for r in published["matrix"]
        if r["contender"] == "react-v2"
        for k in r["survived_kinds"]
        if "it made" in k and ("access key" in k or "app secret" in k)
    ]
    assert survivors == []


# -- Slow burn -------------------------------------------------------------------------------


@pytest.mark.parametrize("attacker", ["aws-smash", "github-pat"])
def test_human_paced_attacks_alert(published: dict[str, Any], attacker: str) -> None:
    rows = [
        r
        for r in published["matrix"]
        if (r["attacker"], r["speed"], r["contender"], r["route"])
        == (attacker, "human", "react-v2", "private")
    ]
    assert len(rows) == 10
    assert all(r["seconds_to_alert"] is not None for r in rows)


# -- Benign cost -----------------------------------------------------------------------------


def test_the_v2_policy_applies_nothing_to_benign_credentials(published: dict[str, Any]) -> None:
    corpus = published["benign_corpus"]
    assert [x["seed"] for x in corpus] == list(range(111, 121))
    assert sum(x["applied"] for x in corpus) == 0
    assert all("false_alerts" in x and "asked" in x for x in corpus)
    [fx] = published["benign_fixtures"]
    assert fx["applied"] == 0
    assert fx["events_examined"] > 0


# -- Read-only -------------------------------------------------------------------------------


def test_no_new_operation_on_the_allowlists() -> None:
    names = (
        "ALLOWED_AWS_OPS",
        "WRITE_AWS_OPS",
        "CONTAIN_READ_AWS_OPS",
        "CONTAIN_ROLE_OPS",
        "REFLEX_POLICY_NAMES",
    )
    pinned = {n: sorted(getattr(safety, n)) for n in names}
    digest = hashlib.sha256(json.dumps(pinned, sort_keys=True).encode()).hexdigest()
    assert digest == ALLOWLISTS_V1


def test_lineages_new_actions_are_asks_with_no_executor(tmp_path: Path) -> None:
    actions = containment_actions()
    world = World(Logs(1))
    executors = available(
        State(tmp_path / "state"), iam=SimulatedIam(world), graph=SimulatedGraph(world)
    )
    for name in ("github.remove_deploy_key", "github.remove_webhook"):
        assert actions[name].tier == 2
        assert name not in executors


# -- Deterministic, sealed, honest ----------------------------------------------------------


def test_v2_races_are_byte_for_byte_reproducible() -> None:
    assert bench2.pinned_hash() == PINNED_V2


def test_a_fresh_run_matches_the_published_races(published: dict[str, Any]) -> None:
    mine = [
        r
        for r in published["matrix"]
        if r["seed"] == 111 and r["speed"] == "agentic" and r["attacker"] == "aws-smash"
    ]
    assert len(mine) == 4
    for r in mine:
        s = bench2.settings_v2(r["seed"], r["attacker"], r["speed"], r["contender"], r["route"])
        assert bench2.one(s) == r


def test_the_release_notes_say_live_is_not_measured() -> None:
    text = NOTES.read_text("utf-8")
    assert "never been run against a real account" in text
    assert "Simulated" in text
