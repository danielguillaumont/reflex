"""v9.0 K5: Arc's Trust view and the showroom's trust race (BUILD_PLAN 29.2 goal 6).
Simulated races and fake fixtures: nothing here is a real role, repository or account."""

from __future__ import annotations

import json
import re
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import pytest
from typer.testing import CliRunner

from reflex_responder.cli import app
from reflex_responder.console.bundle import build
from reflex_responder.console.server import export, static
from reflex_responder.console.site import SEED, TRUST_ATTACKER, trust_board
from reflex_responder.console.site import build as build_site
from reflex_responder.race import trust as rt
from reflex_responder.trust import close as tc

ROOT = Path(__file__).resolve().parents[1]
EX = ROOT / "fixtures" / "trust" / "example"
RESULTS9 = ROOT / "docs" / "results-v9.0.json"
run = CliRunner().invoke


@pytest.fixture(scope="module")
def race_dir(tmp_path_factory: pytest.TempPathFactory) -> Path:
    out = tmp_path_factory.mktemp("tr") / "race"
    out.mkdir()
    rec = rt.record(SEED, TRUST_ATTACKER, "revoke")
    (out / rt.RACE_FILE).write_text(json.dumps(rec), encoding="utf-8")
    return out


def _mapped(out: Path, *, close: bool = True) -> Path:
    args = ["--aws", str(EX / "roles.json"), "--entra", str(EX / "entra.json")]
    logs = [str(EX / "cloudtrail.json"), str(EX / "signins.json")]
    run(app, ["trust", "map", *logs, *args, "--repos", str(EX / "repos.json"), "--out", str(out)])
    if close:
        assert run(app, ["trust", "close", logs[0], "--dir", str(out)]).exit_code == 0
    return out


def test_a_trust_race_bundles_into_the_trust_view(race_dir: Path) -> None:
    b = build(race_dir)
    assert b["title"] == f"Trust race: {TRUST_ATTACKER} against revoke, seed {SEED}"
    assert b["simulated"] is True
    v: dict[str, Any] = b["trust"]
    assert v["source"] == "race"
    assert v["outcome"]["mints_after_revoke"] > 0  # revoke leaves the trust open: drawn
    assert any(t["after_revoke"] for t in v["trusts"])
    assert [a["stage"] for a in b["arc"]] == ["leak", "first use", "alert", "contain", "dark"]
    assert b["arc"][-1]["grade"] == "unknown"  # never closed
    assert b["sessions"] is None
    # back-to-back sessions are merged, so a long race stays small
    for t in v["trusts"]:
        ends = [w["end"] for w in t["working"]]
        starts = [w["at"] for w in t["working"]]
        assert all(e < s for e, s in zip(ends, starts[1:], strict=False))


def test_a_race_the_attacker_reached_nothing_in(tmp_path: Path) -> None:
    (tmp_path / rt.RACE_FILE).write_text(
        json.dumps(rt.record(SEED, "token", "narrowed")), encoding="utf-8"
    )
    b = build(tmp_path)
    assert b["trust"]["outcome"]["roles_reached"] == 0
    assert b["arc"][1]["note"] == "No trust accepted the attacker."


def test_a_map_and_close_bundle_with_their_steps(tmp_path: Path) -> None:
    b = build(_mapped(tmp_path / "t"))
    v = b["trust"]
    assert v["source"] == "files"
    assert re.fullmatch(r"Trust: \d+ GitHub trusts, \d+ too wide", b["title"])
    assert v["planned"] is True
    assert v["held"] is None
    assert any(t["fails"] for t in v["trusts"])
    kinds = [x["kind"] for x in v["steps"]]
    assert kinds.index("narrow-trust") < kinds.index("revoke-sessions")
    assert all(len(t["seen"]) >= 0 for t in v["trusts"])


def test_status_reaches_the_view(tmp_path: Path) -> None:
    out = _mapped(tmp_path / "t")
    tc.mark(out, "1", "narrowed (fake)", datetime(2026, 12, 9, tzinfo=UTC))
    run(app, ["trust", "status", str(EX / "cloudtrail.json"), "--dir", str(out)])
    v = build(out)["trust"]
    assert v["held"] is False
    assert any(x["done_at"] for x in v["steps"])


def test_a_map_without_a_close(tmp_path: Path) -> None:
    v = build(_mapped(tmp_path / "t", close=False))["trust"]
    assert v["planned"] is False
    assert v["steps"] == []


def test_someone_elses_files_are_not_ours(tmp_path: Path) -> None:
    (tmp_path / "trust.json").write_text(json.dumps({"trusts": []}), encoding="utf-8")
    (tmp_path / "trust-race.json").write_text(json.dumps({"kind": "other"}), "utf-8")
    assert build(tmp_path)["trust"] is None


def test_the_close_command_is_not_defanged(tmp_path: Path) -> None:
    out = _mapped(tmp_path / "t")
    md = (out / "close.md").read_text("utf-8")
    assert "file://trust-policy.json" in md
    assert "file[:]" not in md


def test_hostile_text_in_a_map_stays_inert(tmp_path: Path) -> None:
    out = _mapped(tmp_path / "t")
    data = json.loads((out / "trust.json").read_text("utf-8"))
    data["trusts"][0]["name"] = "<img src=x onerror=alert(3)>"
    data["trusts"][0]["seen"].append(
        {"subject": "<script>alert(1)</script>‮ javascript:alert(2)", "exchanges": 1}
    )
    (out / "trust.json").write_text(json.dumps(data), encoding="utf-8")
    text = json.dumps(build(out), ensure_ascii=False)
    assert "‮" not in text
    assert "javascript:" not in text
    page = export(out)
    assert "<script>alert(1)" not in page
    assert "<img src=x" not in page
    assert page.count("<script") == 2  # the JSON data block and the app


def test_the_view_is_there_and_the_page_stays_small(race_dir: Path, tmp_path: Path) -> None:
    script = static("app.js").decode("utf-8")
    assert 'id: "trust", key: "t"' in script
    assert "viewTrust" in script
    assert "innerHTML" not in script
    for folder in (race_dir, _mapped(tmp_path / "t")):
        assert len(export(folder).encode("utf-8")) < 150_000


@pytest.fixture(scope="module")
def site(tmp_path_factory: pytest.TempPathFactory) -> Path:
    out = tmp_path_factory.mktemp("site")
    build_site(
        out,
        ROOT / "docs" / "results-v3.0.json",
        sessions_path=ROOT / "docs" / "results-v8.0.json",
        trust_path=RESULTS9,
    )
    return out


def test_the_showroom_has_the_trust_race(site: Path) -> None:
    home = (site / "index.html").read_text("utf-8")
    assert "The trust race (v9.0)" in home
    assert "The session race (v8.0)" in home
    for c in rt.CONTENDERS:
        page = site / "races" / f"trust-{c}.html"
        assert page.exists()
        assert f'href="races/trust-{c}.html#trust"' in home
        text = page.read_text("utf-8")
        assert re.search(r"simulated", text, re.I)
        assert len(text.encode("utf-8")) < 150_000
        assert 'data-home="../index.html"' in text
    assert len(home.encode("utf-8")) < 150_000
    assert "<script" not in home


def test_the_trust_scoreboard_matches_the_published_results() -> None:
    results = json.loads(RESULTS9.read_text("utf-8"))
    board = {r["contender"]: r for r in trust_board(results)}
    g = results["gate"]
    for c in rt.CONTENDERS:
        assert board[c]["reached"] == g[c]["roles_reached"]
        assert board[c]["after_revoke"] == g[c]["mints_after_revoke"]
        assert board[c]["footholds_left"] == g[c]["footholds_left"]
        assert board[c]["refused"] == g[c]["deploys_refused"]
        assert board[c]["races"] - board[c]["not_closed"] == g[c]["closed"]


def test_the_build_script_includes_the_trust_race() -> None:
    script = (ROOT / "scripts" / "build_site.py").read_text("utf-8")
    assert "results-v9.0.json" in script
