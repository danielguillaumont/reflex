"""v7.0 G6: Arc's Agents view and the showroom's agent race (BUILD_PLAN 27.2 goal 6).
Simulated races and fake fixtures: nothing here is a real agent, key or account."""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any

import pytest

from reflex_responder.agents import inventory as ai
from reflex_responder.console.bundle import build
from reflex_responder.console.server import export, static
from reflex_responder.console.site import AGENT_SEED, agent_board
from reflex_responder.console.site import build as build_site
from reflex_responder.race import agents as ra
from tests import fakes

ROOT = Path(__file__).resolve().parents[1]
FIX = ROOT / "fixtures" / "agents" / "example"
RESULTS7 = ROOT / "docs" / "results-v7.0.json"


@pytest.fixture(scope="module")
def race_dir(tmp_path_factory: pytest.TempPathFactory) -> Path:
    out = tmp_path_factory.mktemp("ar") / "race"
    out.mkdir()
    (out / ra.RACE_FILE).write_text(json.dumps(ra.record(AGENT_SEED, "react-v7")), encoding="utf-8")
    return out


def _inventory(out: Path) -> Path:
    data = ai.inventory(
        configs=FIX / "configs",
        workflows=FIX / "workflows",
        markers=ai.read_markers(FIX / "agents.yaml"),
        inv=ai.read_inventory(FIX / "inventory.yaml"),
        reach=ai.read_reach(FIX / "reach.yaml"),
    )
    ai.write(data, out)
    return out


def test_an_agent_race_bundles_into_the_agents_view(race_dir: Path) -> None:
    b = build(race_dir)
    assert b["title"] == f"Agent race: react-v7, seed {AGENT_SEED}"
    assert b["simulated"] is True
    v: dict[str, Any] = b["agents"]
    assert v["source"] == "race"
    assert v["false"]  # published, drawn, never hidden
    assert all(c["stolen"] for c in v["credentials"])
    assert [a["stage"] for a in b["arc"]] == ["leak", "first use", "alert", "contain", "dark"]
    assert b["arc"][0]["at"] == v["steered"]
    assert b["vendor"] is None
    assert b["outbreak"] is None


def test_a_race_the_attacker_never_gets_into(tmp_path: Path) -> None:
    (tmp_path / ra.RACE_FILE).write_text(json.dumps(ra.record(111, "manual")), encoding="utf-8")
    b = build(tmp_path)
    assert b["agents"]["credentials"] == []
    assert b["arc"][0]["grade"] == "unknown"
    assert b["arc"][0]["note"] == "The attacker never steered an agent."


def test_an_inventory_bundles_with_its_risks(tmp_path: Path) -> None:
    b = build(_inventory(tmp_path / "agents"))
    v = b["agents"]
    assert v["source"] == "files"
    assert b["title"] == "Agents: 6 found"
    assert sum(a["injectable"] for a in v["agents"]) == 2
    kinds = {r["kind"] for a in v["agents"] for r in a["risks"]}
    assert kinds == {"injectable", "plaintext", "long-lived", "reader", "shared"}
    assert b["not_read"]  # its own SOURCES: an agents folder adds no Agents gap
    assert v["gaps"] == []


def test_a_folder_without_agents_gains_nothing(tmp_path: Path) -> None:
    (tmp_path / "alerts.jsonl").write_text("", encoding="utf-8")
    assert build(tmp_path)["agents"] is None


def test_hostile_text_in_an_inventory_stays_inert(tmp_path: Path) -> None:
    out = _inventory(tmp_path / "agents")
    data = json.loads((out / "agents.json").read_text("utf-8"))
    data["agents"][0]["where"] = "<script>alert(1)</script>‮ javascript:alert(2)"
    data["agents"][0]["risks"] = [{"kind": "x", "text": "<img src=x onerror=alert(3)>"}]
    (out / "agents.json").write_text(json.dumps(data), encoding="utf-8")
    text = json.dumps(build(out), ensure_ascii=False)
    assert "‮" not in text
    assert "javascript:" not in text
    page = export(out)
    assert "<script>alert(1)" not in page
    assert "<img src=x" not in page
    assert page.count("<script") == 2  # the JSON data block and the app


def test_no_value_reaches_the_page(tmp_path: Path) -> None:
    token = fakes.github_classic(97)
    (tmp_path / "c").mkdir()
    (tmp_path / "c" / ".env").write_text(f"GH_TOKEN={token}\n", encoding="utf-8")
    ai.write(ai.inventory(configs=tmp_path / "c"), tmp_path / "agents")
    page = export(tmp_path / "agents")
    assert token not in page
    assert "env:.env" in page


def test_the_view_is_there_and_the_page_stays_small(race_dir: Path) -> None:
    script = static("app.js").decode("utf-8")
    assert 'id: "agents", key: "9"' in script
    assert "viewAgents" in script
    assert "innerHTML" not in script
    page = export(race_dir)
    assert len(page.encode("utf-8")) < 150_000
    assert f"Agent race: react-v7, seed {AGENT_SEED}" in page


@pytest.fixture(scope="module")
def site(tmp_path_factory: pytest.TempPathFactory) -> Path:
    out = tmp_path_factory.mktemp("site")
    build_site(
        out,
        ROOT / "docs" / "results-v3.0.json",
        ROOT / "docs" / "results-v5.0.json",
        ROOT / "docs" / "results-v6.0.json",
        RESULTS7,
    )
    return out


def test_the_showroom_has_the_agent_race(site: Path) -> None:
    home = (site / "index.html").read_text("utf-8")
    assert "The agent race (v7.0)" in home
    assert "The vendor race (v6.0)" in home
    for c in ra.CONTENDERS:
        page = site / "races" / f"agents-{c}.html"
        assert page.exists()
        assert f'href="races/agents-{c}.html#agents"' in home
        text = page.read_text("utf-8")
        assert re.search(r"simulated", text, re.I)
        assert len(text.encode("utf-8")) < 150_000
        assert 'data-home="../index.html"' in text
    assert len(home.encode("utf-8")) < 150_000
    assert "<script" not in home


def test_the_agent_scoreboard_matches_the_published_results() -> None:
    results = json.loads(RESULTS7.read_text("utf-8"))
    board = {r["contender"]: r for r in agent_board(results)}
    g = results["gate"]
    for c in ra.CONTENDERS:
        assert board[c]["stolen"] == g[c]["keys_stolen"]
        assert board[c]["false"] == g[c]["false_containments"]
        assert board[c]["footholds_left"] == g[c]["footholds_left"]


def test_the_build_script_includes_the_agent_race() -> None:
    script = (ROOT / "scripts" / "build_site.py").read_text("utf-8")
    assert "results-v7.0.json" in script
