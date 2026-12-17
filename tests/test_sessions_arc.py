"""v8.0 H6: Arc's Sessions view and the showroom's session race (BUILD_PLAN 28.2 goal 6).
Simulated races and fake fixtures: nothing here is a real person, session or account."""

from __future__ import annotations

import json
import re
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import pytest

from reflex_responder.console.bundle import build
from reflex_responder.console.server import export, static
from reflex_responder.console.site import SEED, session_board
from reflex_responder.console.site import build as build_site
from reflex_responder.race import sessions as rs
from reflex_responder.sessions import evict as ev
from reflex_responder.sessions import scope as ss
from reflex_responder.sessions import signins as si

ROOT = Path(__file__).resolve().parents[1]
FIX = ROOT / "fixtures" / "sessions" / "example"
RESULTS8 = ROOT / "docs" / "results-v8.0.json"
LOGS = [
    FIX / "entra-signins.json",
    FIX / "entra-audit.json",
    FIX / "github-audit.jsonl",
    FIX / "identity-center.cloudtrail.json",
]


@pytest.fixture(scope="module")
def race_dir(tmp_path_factory: pytest.TempPathFactory) -> Path:
    out = tmp_path_factory.mktemp("sr") / "race"
    out.mkdir()
    (out / rs.RACE_FILE).write_text(json.dumps(rs.record(SEED, "revoke")), encoding="utf-8")
    return out


def _scope(out: Path, *, plan: bool = True) -> Path:
    data = ss.scope(
        si.load(LOGS),
        people=ss.read_people(FIX / "users.json"),
        incident=ss.read_incident(FIX / "incident.yaml"),
    )
    ss.write(data, out)
    if plan:
        ev.write(ev.plan(data), out)
    return out


def test_a_session_race_bundles_into_the_sessions_view(race_dir: Path) -> None:
    b = build(race_dir)
    assert b["title"] == f"Session race: revoke, seed {SEED}"
    assert b["simulated"] is True
    v: dict[str, Any] = b["sessions"]
    assert v["source"] == "race"
    assert v["outcome"]["reentries"] > 0  # revoke leaves the device: drawn, never hidden
    assert any(x["reentries"] for x in v["victims"])
    assert [a["stage"] for a in b["arc"]] == ["leak", "first use", "alert", "contain", "dark"]
    assert b["arc"][0]["at"] == min(x["phished"] for x in v["victims"])
    assert b["arc"][-1]["grade"] == "unknown"  # never over
    assert b["agents"] is None
    assert b["vendor"] is None


def test_a_race_with_nobody_phished(tmp_path: Path) -> None:
    rec = rs.record(SEED, "blocked")
    rec["victims"], rec["stages"]["first_phish"] = [], None
    (tmp_path / rs.RACE_FILE).write_text(json.dumps(rec), encoding="utf-8")
    b = build(tmp_path)
    assert b["sessions"]["victims"] == []
    assert b["arc"][0]["note"] == "Nobody was phished."


def test_scope_and_plan_bundle_with_their_steps(tmp_path: Path) -> None:
    b = build(_scope(tmp_path / "s"))
    v = b["sessions"]
    assert v["source"] == "files"
    assert b["title"] == "Sessions: 4 people phished"
    assert v["planned"] is True
    assert [x["kind"] for x in v["steps"][:4]] == [
        "delete-device",
        "remove-method",
        "revoke-sessions",
        "reset-password",
    ]
    assert v["over"] is None  # no status yet
    assert v["incident"]["networks"] == ["203.0.113.0/24"]
    assert any("not in the users file" in g for g in v["gaps"])


def test_status_reaches_the_view(tmp_path: Path) -> None:
    out = _scope(tmp_path / "s")
    ev.mark(out, "1", "deleted (fake)", datetime(2026, 11, 26, 10, tzinfo=UTC))
    ev.status(out, si.load(LOGS[:1]))
    v = build(out)["sessions"]
    assert v["over"] is False
    assert any("before the last mark" in g for g in v["gaps"])


def test_scope_without_a_plan(tmp_path: Path) -> None:
    v = build(_scope(tmp_path / "s", plan=False))["sessions"]
    assert v["planned"] is False
    assert v["steps"] == []


def test_someone_elses_status_json_is_not_ours(tmp_path: Path) -> None:
    (tmp_path / "status.json").write_text(json.dumps({"over": True}), encoding="utf-8")
    assert build(tmp_path)["sessions"] is None
    out = _scope(tmp_path / "s")
    (out / "status.json").write_text(json.dumps({"kind": "other", "over": True}), "utf-8")
    assert build(out)["sessions"]["over"] is None


def test_hostile_text_in_a_scope_stays_inert(tmp_path: Path) -> None:
    out = _scope(tmp_path / "s")
    data = json.loads((out / "sessions.json").read_text("utf-8"))
    data["people"][0]["holds"][0]["what"] = "<script>alert(1)</script>‮ javascript:alert(2)"
    data["people"][0]["person"] = "<img src=x onerror=alert(3)>"
    (out / "sessions.json").write_text(json.dumps(data), encoding="utf-8")
    text = json.dumps(build(out), ensure_ascii=False)
    assert "‮" not in text
    assert "javascript:" not in text
    page = export(out)
    assert "<script>alert(1)" not in page
    assert "<img src=x" not in page
    assert page.count("<script") == 2  # the JSON data block and the app


def test_the_view_is_there_and_the_page_stays_small(race_dir: Path, tmp_path: Path) -> None:
    script = static("app.js").decode("utf-8")
    assert 'id: "sessions", key: "0"' in script
    assert "viewSessions" in script
    assert "innerHTML" not in script
    for folder in (race_dir, _scope(tmp_path / "s")):
        assert len(export(folder).encode("utf-8")) < 150_000


@pytest.fixture(scope="module")
def site(tmp_path_factory: pytest.TempPathFactory) -> Path:
    out = tmp_path_factory.mktemp("site")
    build_site(
        out,
        ROOT / "docs" / "results-v3.0.json",
        ROOT / "docs" / "results-v5.0.json",
        ROOT / "docs" / "results-v6.0.json",
        ROOT / "docs" / "results-v7.0.json",
        RESULTS8,
    )
    return out


def test_the_showroom_has_the_session_race(site: Path) -> None:
    home = (site / "index.html").read_text("utf-8")
    assert "The session race (v8.0)" in home
    assert "The agent race (v7.0)" in home
    for c in rs.CONTENDERS:
        page = site / "races" / f"sessions-{c}.html"
        assert page.exists()
        assert f'href="races/sessions-{c}.html#sessions"' in home
        text = page.read_text("utf-8")
        assert re.search(r"simulated", text, re.I)
        assert len(text.encode("utf-8")) < 150_000
        assert 'data-home="../index.html"' in text
    assert len(home.encode("utf-8")) < 150_000
    assert "<script" not in home


def test_the_session_scoreboard_matches_the_published_results() -> None:
    results = json.loads(RESULTS8.read_text("utf-8"))
    board = {r["contender"]: r for r in session_board(results)}
    g = results["gate"]
    for c in rs.CONTENDERS:
        assert board[c]["phished"] == g[c]["phished"]
        assert board[c]["reentries"] == g[c]["reentries"]
        assert board[c]["footholds_left"] == g[c]["footholds_left"]
        assert board[c]["races"] - board[c]["not_over"] == g[c]["all_evicted"]


def test_the_build_script_includes_the_session_race() -> None:
    script = (ROOT / "scripts" / "build_site.py").read_text("utf-8")
    assert "results-v8.0.json" in script
