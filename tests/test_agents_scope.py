"""v7.0 G2: an injection or an infected machine becomes v5.0's outbreak list (BUILD_PLAN 27.2
goal 2). Every credential, run and account here is fake."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest
from typer.testing import CliRunner

from reflex_responder.agents import inventory as ai
from reflex_responder.agents import scope as asc
from reflex_responder.cli import app
from reflex_responder.outbreak import plan as op
from reflex_responder.outbreak.plan import read_reach
from reflex_responder.outbreak.scope import read_inventory
from tests import fakes

ROOT = Path(__file__).resolve().parents[1]
FIX = ROOT / "fixtures" / "agents" / "example"
TRUTH = json.loads((FIX / "scope_truth.json").read_text("utf-8"))
runner = CliRunner()


@pytest.fixture(scope="module")
def agents() -> dict[str, Any]:
    return ai.inventory(
        configs=FIX / "configs",
        workflows=FIX / "workflows",
        markers=ai.read_markers(FIX / "agents.yaml"),
        inv=read_inventory(FIX / "inventory.yaml"),
        reach=read_reach(FIX / "reach.yaml"),
    )


def _scope(agents: dict[str, Any], **kw: Any) -> dict[str, Any]:
    args: dict[str, Any] = {
        "runs": asc.load_runs([FIX / "runs.json"]),
        "members": asc.read_members(FIX / "members.json"),
        "incident": asc.read_incident(FIX / "incident.yaml"),
        "reach": read_reach(FIX / "reach.yaml"),
    }
    args.update(kw)
    data, _ = asc.scope(agents, **args)
    return data


def test_outsider_runs_expose_what_the_agent_held(agents: dict[str, Any]) -> None:
    data = _scope(agents)
    got = {e["credential"]: e["grade"] for e in data["exposures"]}
    assert got == TRUTH["exposed"]
    for cred in TRUTH["not_exposed"]:
        assert cred not in got
    assert data["outsider_runs"] == 2  # 9001 and 9002; a member, a gated agent, old runs: none
    assert data["gaps"] == []


def test_a_run_the_incident_does_not_name_is_never_confirmed(agents: dict[str, Any]) -> None:
    data = _scope(agents)
    for e in data["exposures"]:
        for v in e["via"]:
            assert (v["grade"] == "confirmed") is (v["run"] == "9001"), v
    data = _scope(agents, incident=None)
    assert {e["grade"] for e in data["exposures"]} == {"possible"}
    assert "no incident: every run is in the window, and none is Confirmed" in data["gaps"]
    runs = {v["run"] for e in data["exposures"] for v in e["via"]}
    assert runs == {"9001", "9002", "9005"}  # with no window, the older run counts too


def test_no_member_list_is_a_gap_and_nothing_is_confirmed(agents: dict[str, Any]) -> None:
    data = _scope(agents, members=None)
    assert {e["grade"] for e in data["exposures"]} == {"possible"}
    assert data["outsider_runs"] == 3  # the member's run 9004 counts as unknown
    assert any(g.startswith("no member list") for g in data["gaps"])


def test_an_infected_machine_exposes_every_config_credential(
    agents: dict[str, Any], tmp_path: Path
) -> None:
    host = ai.inventory(configs=FIX / "configs" / "laptop-dev")
    data = _scope(agents, runs=None, host=host)
    got = {e["credential"]: e["grade"] for e in data["exposures"]}
    assert got == TRUTH["host_exposed"]
    assert "no workflow runs: no injection can be scoped" in data["gaps"]
    (tmp_path / "h").mkdir()
    token = fakes.github_classic(81)
    (tmp_path / "h" / ".env").write_text(f"GH_TOKEN={token}\n", encoding="utf-8")
    data, reach = asc.scope(agents, host=ai.inventory(configs=tmp_path / "h"))
    asc.write(data, reach, tmp_path / "out")
    for name in ("exposure.json", "exposure.md", "reach.yaml"):
        assert token not in (tmp_path / "out" / name).read_text("utf-8")
    assert [e["kind"] for e in data["exposures"]] == ["github_classic_pat"]


def test_plan_orders_the_reader_first(agents: dict[str, Any], tmp_path: Path) -> None:
    data, reach = asc.scope(
        agents,
        runs=asc.load_runs([FIX / "runs.json"]),
        members=asc.read_members(FIX / "members.json"),
        incident=asc.read_incident(FIX / "incident.yaml"),
        reach=read_reach(FIX / "reach.yaml"),
    )
    asc.write(data, reach, tmp_path)
    exposure = op.read_exposure(tmp_path)
    plan = op.make(exposure, inventory=None, reach=read_reach(tmp_path / "reach.yaml"))
    first = plan["waves"][0]["credentials"]
    assert "AKIA000000091EXAMPLE" in [c["credential"] for c in first]


def test_the_cli_runs_from_inventory_to_status(tmp_path: Path) -> None:
    a, o = tmp_path / "agents", tmp_path / "outbreak"
    r = runner.invoke(
        app,
        [
            "agents", "inventory", "--out", str(a), "--workflows", str(FIX / "workflows"),
            "--agents", str(FIX / "agents.yaml"), "--inventory", str(FIX / "inventory.yaml"),
            "--configs", str(FIX / "configs"), "--reach", str(FIX / "reach.yaml"),
        ],
    )  # fmt: skip
    assert r.exit_code == 0, r.output
    r = runner.invoke(
        app,
        [
            "agents", "scope", "--agents", str(a), "--runs", str(FIX / "runs.json"),
            "--members", str(FIX / "members.json"), "--incident", str(FIX / "incident.yaml"),
            "--reach", str(FIX / "reach.yaml"), "--out", str(o),
        ],
    )  # fmt: skip
    assert r.exit_code == 5, r.output
    assert "3 credential(s) exposed: 2 Confirmed, 1 Possible." in r.output
    r = runner.invoke(app, ["outbreak", "plan", "--dir", str(o), "--reach", str(o / "reach.yaml")])
    assert r.exit_code == 0, r.output
    r = runner.invoke(app, ["outbreak", "status", "--dir", str(o)])
    assert r.exit_code == 9
