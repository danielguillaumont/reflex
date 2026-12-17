"""The session race (BUILD_PLAN 28.5 H5): published, pinned, and every race reproduces.
Simulated: the org, its people and the campaign are made up and nothing leaves this machine."""

from __future__ import annotations

import json
import os
import re
import subprocess
import sys
from pathlib import Path
from typing import Any

import pytest
from typer.testing import CliRunner

from reflex_responder.cli import app
from reflex_responder.race import sessions as rs
from reflex_responder.race.bench import dump

ROOT = Path(__file__).resolve().parents[1]
PUBLISHED = ROOT / "docs" / "results-v8.0.json"
PINNED_V8 = "c99e324abb91ac3411af890ea9b4c14db44168e401f10ba1d5f2c64dbb02f9a6"
runner = CliRunner()


@pytest.fixture(scope="module")
def published() -> dict[str, Any]:
    data: dict[str, Any] = json.loads(PUBLISHED.read_text("utf-8"))
    return data


def test_the_pinned_race_reproduces() -> None:
    assert rs.pinned_hash() == PINNED_V8


def test_it_does_not_depend_on_the_hash_seed() -> None:
    code = "from reflex_responder.race.sessions import pinned_hash; print(pinned_hash())"
    for seed in ("0", "12345"):
        env = {**os.environ, "PYTHONHASHSEED": seed}
        out = subprocess.run(  # noqa: S603 - this interpreter, a fixed script
            [sys.executable, "-c", code], capture_output=True, text=True, env=env, check=True
        )
        assert out.stdout.strip() == PINNED_V8


def test_the_published_results_reproduce(published: dict[str, Any]) -> None:
    assert dump(rs.bench(tuple(published["seeds"]))) == PUBLISHED.read_text("utf-8")
    assert published["seeds"] == list(rs.HELD_OUT)
    md = (ROOT / "docs" / "results-v8.0.md").read_text("utf-8")
    assert md == rs.markdown(published)
    assert "Simulated. Never run against a real account." in md
    assert "Live: not measured." in md


def test_every_contender_meets_the_same_campaign(published: dict[str, Any]) -> None:
    by = {(r["seed"], r["contender"]): r for r in published["races"]}
    for seed in rs.HELD_OUT:
        assert len({by[seed, c]["lures"] for c in rs.CONTENDERS}) == 1
        assert len({by[seed, c]["phished"] for c in ("manual", "revoke", "react-v8")}) == 1
        assert by[seed, "blocked"]["phished"] <= by[seed, "react-v8"]["phished"]


def test_the_order_that_holds_wins(published: dict[str, Any]) -> None:
    g = published["gate"]
    assert g["revoke"]["reentries"] > 0  # a device left in place gets back in
    assert g["react-v8"]["reentries"] == 0
    assert g["react-v8"]["footholds_left"] == 0
    assert g["react-v8"]["all_evicted"] == g["react-v8"]["races"]
    assert g["react-v8"]["uses_after_reset"] < g["revoke"]["uses_after_reset"]
    assert g["react-v8"]["attacker_hours"] < g["revoke"]["attacker_hours"]


def test_losses_are_published(published: dict[str, Any]) -> None:
    g = published["gate"]
    md = (ROOT / "docs" / "results-v8.0.md").read_text("utf-8")
    assert "## Where v8.0 still loses" in md
    assert g["react-v8"]["false_alerts"] > 0
    assert f"{g['react-v8']['false_alerts']} alerts were on people" in md
    assert g["blocked"]["phished"] > 0  # GitHub and Identity Center have no switch
    assert f"{g['blocked']['phished']} people were still phished" in md
    assert sum(r["blocked_benign"] for r in published["races"]) > 0


@pytest.mark.parametrize("seed", rs.HELD_OUT)
def test_nothing_survives_its_step_unless_something_got_it_back(seed: int) -> None:
    r = rs.Race(rs.world(seed), "react-v8")
    r.run()
    for v in r.victims:
        acc = rs.Access(v, r.steps[v.person], r.w.sspr)
        for kind, check in (
            ("delete-device", acc.device),
            ("remove-method", acc.method),
            ("revoke-oauth", acc.oauth),
        ):
            for t in r.steps[v.person].get(kind, []):
                assert not check(t), (seed, v.person, kind)
        if acc.session_end is not None:
            assert not acc.session(acc.session_end)


def test_a_device_left_in_place_gets_back_in() -> None:
    w = rs.world(111)
    v = rs.Victim("person-x", "entra", 100, device_at=110, uses=[200, 400])
    revoked = rs.Access(v, {"revoke-sessions": [150], "reset-password": [160]}, w.sspr)
    assert revoked.reentries
    assert revoked.works(400)
    steps = {"delete-device": [140], "revoke-sessions": [150], "reset-password": [160]}
    evicted = rs.Access(v, steps, sspr=False)
    assert not evicted.reentries
    assert not evicted.works(400)


def test_the_attackers_method_resets_the_password_back() -> None:
    v = rs.Victim("person-x", "entra", 100, method_at=110, uses=[200])
    assert rs.Access(v, {"reset-password": [150]}, sspr=True).works(200)
    assert not rs.Access(v, {"reset-password": [150]}, sspr=False).works(200)
    assert not rs.Access(v, {"remove-method": [140], "reset-password": [150]}, True).works(200)


def test_every_assumption_is_named() -> None:
    md = (ROOT / "docs" / "results-v8.0.md").read_text("utf-8")
    for value in (rs.PHISH_P, rs.DEVICE_P, rs.METHOD_P, rs.TARGETS[1], rs.PEOPLE[1]):
        assert str(value) in md
    for minutes in (rs.ONCALL, rs.SCOPE, rs.STEP, rs.SIGNIN_DELAY, rs.AUDIT_DELAY):
        assert f"{minutes} minutes" in md
    assert "TODO(verify)" in md


def test_the_race_names_no_detector() -> None:
    text = (ROOT / "src" / "reflex_responder" / "race" / "sessions.py").read_text("utf-8")
    assert "RFX-S-" not in text
    assert not re.search(r"def \w*(burst|detect)", text)


def test_the_cli(tmp_path: Path) -> None:
    r = runner.invoke(app, ["race", "sessions", "--seed", "112", "--out", str(tmp_path)])
    assert r.exit_code == 0, r.output
    data = json.loads((tmp_path / rs.RACE_FILE).read_text("utf-8"))
    assert (data["kind"], data["simulated"], data["unit"], data["contender"]) == (
        "session-race",
        True,
        "minutes",
        "react-v8",
    )
    assert data["victims"]
    assert all(f["at"] >= v["phished_at"] for v in data["victims"] for f in v["footholds"])
    r = runner.invoke(app, ["race", "sessions", "--contender", "nobody", "--out", str(tmp_path)])
    assert r.exit_code != 0
    r = runner.invoke(
        app, ["race", "bench", "--release", "8.0", "--seeds", "111-112", "--out", str(tmp_path)]
    )
    assert r.exit_code == 0, r.output
    assert "8 session races" in r.output
