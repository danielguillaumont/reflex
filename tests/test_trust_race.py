"""The trust race (BUILD_PLAN 29.5 K4): published, pinned, and every race reproduces.
Simulated: the org, its roles and the attackers are made up and nothing leaves this machine."""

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
from reflex_responder.race import trust as rt
from reflex_responder.race.bench import dump
from reflex_responder.trust import github as gh

ROOT = Path(__file__).resolve().parents[1]
PUBLISHED = ROOT / "docs" / "results-v9.0.json"
PINNED_V9 = "3f0fb5fd7c82d9a854760caf09469c54b98366f03b72eef91c050a8fcbb5355f"
runner = CliRunner()


@pytest.fixture(scope="module")
def published() -> dict[str, Any]:
    data: dict[str, Any] = json.loads(PUBLISHED.read_text("utf-8"))
    return data


def test_the_pinned_race_reproduces() -> None:
    assert rt.pinned_hash() == PINNED_V9


def test_it_does_not_depend_on_the_hash_seed() -> None:
    code = "from reflex_responder.race.trust import pinned_hash; print(pinned_hash())"
    for seed in ("0", "12345"):
        env = {**os.environ, "PYTHONHASHSEED": seed}
        out = subprocess.run(  # noqa: S603 - this interpreter, a fixed script
            [sys.executable, "-c", code], capture_output=True, text=True, env=env, check=True
        )
        assert out.stdout.strip() == PINNED_V9


def test_the_published_results_reproduce(published: dict[str, Any]) -> None:
    assert dump(rt.bench(tuple(published["seeds"]))) == PUBLISHED.read_text("utf-8")
    assert published["seeds"] == list(rt.HELD_OUT)
    assert published["simulated"] is True
    md = (ROOT / "docs" / "results-v9.0.md").read_text("utf-8")
    assert md == rt.markdown(published)
    assert "Simulated. Never run against a real account." in md
    assert "Live: not measured." in md


def test_every_contender_meets_the_same_org_and_attack(published: dict[str, Any]) -> None:
    by = {(r["seed"], r["attacker"], r["contender"]): r for r in published["races"]}
    for seed in rt.HELD_OUT:
        for a in rt.ATTACKERS:
            rows = [by[seed, a, c] for c in rt.CONTENDERS]
            assert len({json.dumps((r["reach"], r["attack_at"])) for r in rows}) == 1
        # manual and revoke change no trust: the attacker reaches the same roles
        assert (
            by[seed, "token", "manual"]["roles_reached"]
            == (by[seed, "token", "revoke"]["roles_reached"])
        )


def test_the_gate(published: dict[str, Any]) -> None:
    g = published["gate"]
    v9, rv = g["react-v9"], g["revoke"]
    assert v9["mints_after_revoke"] < rv["mints_after_revoke"]
    assert v9["footholds_left"] < rv["footholds_left"]
    assert v9["attacker_hours"] < rv["attacker_hours"]
    assert v9["closed"] > rv["closed"]
    assert g["narrowed"]["roles_reached"] <= v9["roles_reached"]
    # honest: the costs are published, not hidden
    md = (ROOT / "docs" / "results-v9.0.md").read_text("utf-8")
    assert f"refused {v9['deploys_refused']}" in md
    assert f"{v9['false_alerts']} alerts" in md


def test_revoking_with_the_trust_open_is_minted_around() -> None:
    r = rt.race(111, "squat", "revoke")
    assert r["revokes"] > 0
    assert r["mints_after_revoke"] > 0
    assert r["minutes_to_closed"] is None


def test_the_close_goes_in_order() -> None:
    data = rt.record(113, "token", "react-v9")
    for role in data["trusts"]:
        steps = [s["action"] for s in data["steps"] if s["role"] == role["name"]]
        closing = [s for s in steps if s in ("narrow", "review")]
        if closing:
            assert closing[0] == "narrow"
            i = steps.index("narrow")
            assert "revoke" in steps[i:]
            assert steps.index("review") > steps.index("revoke", i)


def test_the_narrowed_trust_only_removes_reach() -> None:
    w = rt.world(117)
    for role in w.roles:
        for s in role.narrowed():
            assert rt.accepts(role.patterns, s)
            assert not gh.is_pull_request(s)
        if role.reach == "by-name":
            assert role.narrowed() == []


def test_the_cli(tmp_path: Path) -> None:
    r = runner.invoke(
        app, ["race", "trust", "--seed", "112", "--attacker", "scrape", "--out", str(tmp_path)]
    )
    assert r.exit_code == 0, r.output
    data = json.loads((tmp_path / rt.RACE_FILE).read_text("utf-8"))
    assert (data["kind"], data["simulated"], data["unit"], data["contender"]) == (
        "trust-race",
        True,
        "minutes",
        "react-v9",
    )
    assert data["trusts"]
    assert all(s["end"] > s["at"] for role in data["trusts"] for s in role["sessions"])
    r = runner.invoke(app, ["race", "trust", "--attacker", "nobody", "--out", str(tmp_path)])
    assert r.exit_code != 0
    r = runner.invoke(
        app, ["race", "bench", "--release", "9.0", "--seeds", "111-112", "--out", str(tmp_path)]
    )
    assert r.exit_code == 0, r.output
    assert "24 trust races" in r.output
