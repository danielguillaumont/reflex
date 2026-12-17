"""Arc's Outbreak view and the showroom's outbreak race (BUILD_PLAN 25.5 E6). Simulated races,
fake credentials, every string treated as hostile."""

from __future__ import annotations

import json
import re
from datetime import UTC, datetime
from pathlib import Path

import pytest

from reflex_responder.console.bundle import SOURCES, build, dumps
from reflex_responder.console.server import export, static
from reflex_responder.console.site import build as build_site
from reflex_responder.console.site import outbreak_board
from reflex_responder.outbreak import plan as op
from reflex_responder.outbreak import scope as sc
from reflex_responder.race import outbreak as ro

ROOT = Path(__file__).resolve().parents[1]
FIX = ROOT / "fixtures" / "outbreak" / "example"
RESULTS5 = ROOT / "docs" / "results-v5.0.json"


@pytest.fixture(scope="module")
def race_dir(tmp_path_factory: pytest.TempPathFactory) -> Path:
    out = tmp_path_factory.mktemp("ob") / "race"
    out.mkdir()
    (out / ro.RACE_FILE).write_text(json.dumps(ro.record(111, "react-v5")), encoding="utf-8")
    return out


def test_an_outbreak_race_bundles_into_the_outbreak_view(race_dir: Path) -> None:
    b = build(race_dir)
    assert b["simulated"] is True
    assert b["title"] == "Outbreak race: react-v5, seed 111"
    o = b["outbreak"]
    assert o["source"] == "race"
    assert o["outcome"]["re_stolen"] == 0
    assert o["tiles"]
    assert {t["state"] for t in o["tiles"]} <= {"contained", "rotated", "dead", "at risk"}
    assert [w["wave"] for w in o["waves"]] == list(range(1, len(o["waves"]) + 1))
    assert len(o["spread"]) > 2
    assert [s["stage"] for s in b["arc"]] == ["leak", "first use", "alert", "contain", "dark"]
    assert all(s["at"] for s in b["arc"])  # react-v5 reaches dark in this race
    assert b["not_read"] == list(SOURCES)  # outbreak files never add gaps to other views


def test_a_race_that_never_ends_says_so(tmp_path: Path) -> None:
    (tmp_path / ro.RACE_FILE).write_text(json.dumps(ro.record(111, "manual")), encoding="utf-8")
    b = build(tmp_path)
    dark = b["arc"][-1]
    assert dark["grade"] == "unknown"
    assert "still worked" in dark["note"]
    assert any(t["state"] == "live" for t in b["outbreak"]["tiles"])


def test_real_outbreak_files_bundle_with_their_gaps(tmp_path: Path) -> None:
    out = tmp_path / "outbreak"
    data = sc.scope(
        sc.read_ioc(FIX / "ioc.yaml"),
        workflows=FIX / "workflows",
        runs=sc.load_runs([FIX / "runs.json"]),
        inventory=sc.read_inventory(FIX / "inventory.yaml"),
        trusts=None,
        lockfiles=FIX / "lockfiles",
    )
    sc.write(data, out)
    op.write(
        op.make(
            op.read_exposure(out),
            inventory=sc.read_inventory(FIX / "inventory.yaml"),
            reach=op.read_reach(FIX / "reach.yaml"),
        ),
        out,
    )
    op.mark(
        out,
        "sha256:00000000000000a1",
        "revoked on npmjs.com",
        ro_now(),
        out_of_order=True,
    )
    b = build(out)
    o = b["outbreak"]
    assert o["source"] == "files"
    states = {t["id"]: t["state"] for t in o["tiles"]}
    assert states["sha256:00000000000000a1"] == "marked"
    assert states["AKIA000000051EXAMPLE"] == "open"
    assert any("no AWS trust policies" in g for g in o["gaps"])
    assert any("prove-dead.json" in g for g in o["gaps"])
    assert o["expired"]
    assert o["spread"][-1]["exposed"] >= 1


def ro_now() -> datetime:
    return datetime(2026, 3, 16, 9, 0, tzinfo=UTC)


def test_hostile_text_in_outbreak_files_stays_inert(tmp_path: Path) -> None:
    hostile = "<script>alert(1)</script> javascript:alert(1) ‮"
    plan = {
        "schema": 1,
        "name": hostile,
        "gaps": [hostile],
        "expired": [],
        "waves": [
            {
                "wave": 1,
                "together": [],
                "credentials": [
                    {
                        "credential": hostile,
                        "kind": "unknown",
                        "label": hostile,
                        "grade": "possible",
                        "with": [],
                        "reads": [],
                        "command": hostile,
                    }
                ],
            }
        ],
    }
    (tmp_path / "plan.json").write_text(json.dumps(plan), encoding="utf-8")
    text = dumps(build(tmp_path))
    assert "javascript:alert" not in text
    assert "\u202e" not in text
    page = export(tmp_path)
    assert "<script>alert(1)" not in page
    assert page.count("<script") == 2  # the JSON data block and the app


def test_the_view_is_there_and_the_page_stays_small(race_dir: Path) -> None:
    script = static("app.js").decode("utf-8")
    assert 'id: "outbreak", key: "7"' in script
    assert "viewOutbreak" in script
    assert "innerHTML" not in script
    page = export(race_dir)
    assert len(page.encode("utf-8")) < 150_000
    assert "Outbreak race: react-v5, seed 111" in page


@pytest.fixture(scope="module")
def site(tmp_path_factory: pytest.TempPathFactory) -> Path:
    out = tmp_path_factory.mktemp("site")
    build_site(out, ROOT / "docs" / "results-v3.0.json", RESULTS5)
    return out


def test_the_showroom_has_the_outbreak_race(site: Path) -> None:
    home = (site / "index.html").read_text("utf-8")
    assert "The outbreak race (v5.0)" in home
    for c in ro.CONTENDERS:
        page = site / "races" / f"outbreak-{c}.html"
        assert page.exists()
        assert f'href="races/outbreak-{c}.html"' in home
        text = page.read_text("utf-8")
        assert re.search(r"simulated", text, re.I)
        assert len(text.encode("utf-8")) < 150_000
        assert 'data-home="../index.html"' in text
    assert "<script" not in home


def test_the_outbreak_scoreboard_matches_the_published_results() -> None:
    rows = {r["contender"]: r for r in outbreak_board(json.loads(RESULTS5.read_text("utf-8")))}
    assert rows["react-v5"]["re_stolen"] == 0
    assert rows["react-v5"]["not_over"] == 0
    assert rows["react-v5"]["still_working"] == 0
    assert rows["manual"]["re_stolen"] > 0
    assert rows["manual"]["all_dead_hours"] is None
