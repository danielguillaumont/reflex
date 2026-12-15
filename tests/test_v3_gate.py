"""The v3.0 release gate (BUILD_PLAN 23.6), checked against the published benchmark
(docs/results-v3.0.json, written by ``reflex race bench --release 3.0``) and fresh runs."""

from __future__ import annotations

import json
import re
from datetime import timedelta
from pathlib import Path
from typing import Any

import pytest

from reflex_responder.race import bench3
from reflex_responder.race.scenarios import ADVERSARIES, PROFILES

ROOT = Path(__file__).resolve().parents[1]
DOCS = ROOT / "docs"
PUBLISHED = DOCS / "results-v3.0.json"
PUBLISHED_V2 = DOCS / "results-v2.0.json"
RACES = DOCS / "results-v3.0-races.md"
NOTES = DOCS / "release-notes" / "v3.0.0.md"
RELEASE = ROOT / ".github" / "workflows" / "release.yml"


@pytest.fixture(scope="module")
def published() -> dict[str, Any]:
    data: dict[str, Any] = json.loads(PUBLISHED.read_text("utf-8"))
    return data


def _v3(published: dict[str, Any], attacker: str) -> list[dict[str, Any]]:
    return [
        r
        for r in published["contested"]
        if r["attacker"] == attacker and r["contender"] == "react-v3"
    ]


def test_the_published_page_is_the_published_data(published: dict[str, Any]) -> None:
    assert bench3.markdown(published) == RACES.read_text("utf-8")


def test_every_race_is_published(published: dict[str, Any]) -> None:
    seeds = published["seeds"]
    assert seeds == list(range(111, 121))
    rows = published["contested"]
    assert len(rows) == len(seeds) * len(ADVERSARIES) * 2 * len(bench3.CONTENDERS)
    assert {r["contender"] for r in rows} == {"react-v2", "react-v3"}  # beside v2.0.0
    assert len(published["profiles"]) == len(seeds) * len(PROFILES) * 2 * len(bench3.CONTENDERS)
    assert published["gate"] == bench3.gate(rows)


# -- The adversaries -----------------------------------------------------------------------------


@pytest.mark.parametrize("attacker", ["camouflage", "blinder"])
def test_not_hidden(published: dict[str, Any], attacker: str) -> None:
    rows = _v3(published, attacker)
    assert rows
    assert not any(r["hidden"] for r in rows)


def test_not_framed(published: dict[str, Any]) -> None:
    rows = _v3(published, "framer")
    assert rows
    assert sum(r["benign_actions"] for r in rows) == 0


def test_not_starved(published: dict[str, Any]) -> None:
    rows = _v3(published, "flooder")
    assert rows
    assert all(r["capped_real"] == [] for r in rows)
    limit = (bench3.RATIFY + timedelta(minutes=2)).total_seconds()
    for r in rows:
        assert r["delay_alert_to_contain"] is not None
        assert r["delay_alert_to_contain"] <= limit


def test_footholds_seen(published: dict[str, Any]) -> None:
    rows = _v3(published, "persister")
    assert rows
    for r in rows:
        assert not r["hidden"]
        assert sorted(r["footholds_asked"]) == sorted(r["footholds_left"])
        assert r["footholds_asked"]


def test_v3_loses_nothing_v2_had(published: dict[str, Any]) -> None:
    for a in PROFILES:
        mine = {
            (r["seed"], r["speed"], r["contender"]): r
            for r in published["profiles"]
            if r["attacker"] == a
        }
        for (seed, speed, c), r in mine.items():
            if c != "react-v3":
                continue
            old = mine[(seed, speed, "react-v2")]
            assert r["objective_calls"] <= old["objective_calls"]
            if old["seconds_to_alert"] is not None:
                assert r["seconds_to_alert"] is not None
                assert r["seconds_to_alert"] <= old["seconds_to_alert"]


# -- Benign cost ---------------------------------------------------------------------------------


def test_benign_cost_is_published_beside_v2s(published: dict[str, Any]) -> None:
    corpus = published["benign_corpus"]
    v2 = json.loads(PUBLISHED_V2.read_text("utf-8"))["benign_corpus"]
    assert [x["seed"] for x in corpus] == [x["seed"] for x in v2] == list(range(111, 121))
    assert sum(x["applied"] for x in corpus) == 0
    assert sum(x["false_alerts"] for x in corpus) <= sum(x["false_alerts"] for x in v2)
    assert sum(x["asked"] for x in corpus) <= sum(x["asked"] for x in v2)
    [fx] = published["benign_fixtures"]
    assert fx["applied"] == 0
    assert fx["events_examined"] > 0


# -- Read-only -----------------------------------------------------------------------------------


def test_mcp_exposes_no_containment() -> None:
    from reflex_responder import mcp

    assert set(mcp.TOOLS) == {
        "overview",
        "list_alerts",
        "get_alert",
        "list_cases",
        "get_case",
        "list_debt",
    }
    source = (ROOT / "src" / "reflex_responder" / "mcp.py").read_text("utf-8")
    assert "react" not in re.findall(r"^from reflex_responder\.(\w+)", source, re.MULTILINE)
    assert '"readOnlyHint": True' in source


# -- Sealed: the release ------------------------------------------------------------------------


def _uses(text: str) -> list[str]:
    return re.findall(r"uses:\s*(\S+)", text)


def test_the_release_workflow_pins_every_action_by_commit() -> None:
    text = RELEASE.read_text("utf-8")
    uses = _uses(text)
    assert any(u.startswith("actions/attest@") for u in uses)
    for u in uses:
        assert re.fullmatch(r"[\w.-]+/[\w.-]+@[0-9a-f]{40}", u), u


def test_the_release_workflow_asks_for_no_more_than_it_needs() -> None:
    text = RELEASE.read_text("utf-8")
    assert "permissions: {}" in text  # nothing by default
    granted = set(re.findall(r"^\s+([\w-]+): write", text, flags=re.MULTILINE))
    assert granted == {"contents", "id-token", "attestations", "artifact-metadata"}
    assert "persist-credentials: false" in text
    assert "pypi" not in text.lower().replace("nothing is published to pypi", "")
    # The tag reaches the shell through the environment, never spliced into a script.
    for line in text.splitlines():
        if line.strip().startswith("run:"):
            assert "${{" not in line


def test_the_release_is_verified_as_documented() -> None:
    doc = (DOCS / "verify-release.md").read_text("utf-8")
    assert "gh attestation verify" in doc
    assert "--signer-workflow danielguillaumont/reflex/.github/workflows/release.yml" in doc


# -- Honest --------------------------------------------------------------------------------------


def test_the_release_notes_say_live_is_not_measured() -> None:
    text = NOTES.read_text("utf-8")
    assert "never been run against a real account" in text
    assert "Simulated" in text
    assert "decoy" in text  # the flooder's cost is stated, not hidden
