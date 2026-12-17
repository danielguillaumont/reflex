"""v7.0 G1: every agent, what it holds and who can steer it (BUILD_PLAN 27.2 goal 1, 27.4).
Every credential here is fake; configs with token-shaped values are built at test time."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest
from typer.testing import CliRunner

from reflex_responder.agents import inventory as ai
from reflex_responder.cli import app
from reflex_responder.intake import fingerprint, github_hashed_token
from reflex_responder.outbreak.plan import read_reach
from reflex_responder.outbreak.scope import read_inventory
from reflex_responder.sanitize import UnsafeFixture
from tests import fakes

ROOT = Path(__file__).resolve().parents[1]
FIX = ROOT / "fixtures" / "agents" / "example"
TRUTH = json.loads((FIX / "agents_truth.json").read_text("utf-8"))
runner = CliRunner()

GH = fakes.github_classic(71)
ENTRA = fakes.entra_secret(72)
AWS_SECRET = fakes.aws_secret(73)
KEY_ID = fakes.aws_key_id(74)
PLAIN = "Fake-Pass-" + "7" * 8  # fake, labelled
VALUES = [GH, ENTRA, AWS_SECRET, PLAIN]


def _all(configs: Path | None = FIX / "configs") -> dict[str, Any]:
    return ai.inventory(
        configs=configs,
        workflows=FIX / "workflows",
        markers=ai.read_markers(FIX / "agents.yaml"),
        inv=read_inventory(FIX / "inventory.yaml"),
        reach=read_reach(FIX / "reach.yaml"),
    )


def _hot_configs(root: Path) -> Path:
    """A machine's agent configs with fake values written in, as an infostealer finds them."""
    (root / "a").mkdir(parents=True)
    (root / "a" / ".mcp.json").write_text(
        json.dumps(
            {
                "mcpServers": {
                    "git": {
                        "command": "npx",
                        "args": ["-y", "example-git-mcp", "--token", GH],
                    },
                    "cloud": {
                        "command": "uvx",
                        "env": {"AWS_ACCESS_KEY_ID": KEY_ID, "AWS_SECRET_ACCESS_KEY": AWS_SECRET},
                    },
                    "directory": {
                        "type": "http",
                        "url": "https://mcp.example.com/dir",
                        "headers": {"Authorization": f"Bearer {ENTRA}"},
                    },
                }
            }
        ),
        encoding="utf-8",
    )
    (root / "a" / ".env").write_text(
        f"# FAKE\nexport DB_PASSWORD={PLAIN}\nMODEL_API_KEY=${{env:MODEL}}\nDEBUG=true\n",
        encoding="utf-8",
    )
    (root / "a" / "notes.json").write_text('{"servers": "not a config"}', encoding="utf-8")
    return root


def test_every_labelled_agent_is_found_with_what_it_holds() -> None:
    got = {a["id"]: a for a in _all()["agents"]}
    assert set(got) == set(TRUTH["agents"])
    for aid, want in TRUTH["agents"].items():
        a = got[aid]
        assert a["injectable"] is want["injectable"], aid
        assert sorted(h["credential"] for h in a["holds"]) == sorted(want["holds"]), aid
        assert sorted({r["kind"] for r in a["risks"]}) == sorted(want["risks"]), aid
    for aid in TRUTH["not_agents"]:
        assert aid not in got


def test_who_can_steer_each_agent() -> None:
    got = {a["id"]: a for a in _all()["agents"]}
    review = got["workflow:example-org/api/.github/workflows/review.yml#review"]
    assert review["steered_by"] == "anyone who can open an issue, comment or pull request"
    assert review["token"] == "write"
    triage = got["workflow:example-org/api/.github/workflows/triage.yml#triage"]
    assert triage["gated"] is True
    assert triage["steered_by"] == "members"
    plan = got["workflow:example-org/infra/.github/workflows/plan.yml#plan"]
    assert (plan["steered_by"], plan["oidc"]) == ("members", True)
    assert plan["holds"][0]["principal"] == "00000000-0000-4000-8000-0000000000f3"


def test_references_are_named_never_values() -> None:
    got = {a["id"]: a for a in _all()["agents"]}
    dev = got["config:laptop-dev/.mcp.json"]
    assert dev["refs"] == ["${env:AWS_SECRET_ACCESS_KEY}", "${input:search-token}"]
    assert [s["name"] for s in dev["servers"]] == ["cloud-tools", "search"]
    assert dev["servers"][1]["transport"] == "remote"


def test_secrets_written_into_a_config_are_found(tmp_path: Path) -> None:
    data = ai.inventory(configs=_hot_configs(tmp_path / "host"))
    got = {a["id"]: a for a in data["agents"]}
    assert set(got) == {"config:a/.mcp.json", "env:a/.env"}
    mcp = {h["credential"]: h for h in got["config:a/.mcp.json"]["holds"]}
    assert set(mcp) == {github_hashed_token(GH), KEY_ID, fingerprint(ENTRA)}
    assert all(h["literal"] and h["grade"] == "confirmed" for h in mcp.values())
    env = got["env:a/.env"]
    assert [(h["credential"], h["grade"], h["display"]) for h in env["holds"]] == [
        (fingerprint(PLAIN), "possible", None)
    ]
    assert env["refs"] == ["${env:MODEL}"]
    assert {r["kind"] for r in env["risks"]} == {"plaintext"}


def test_no_output_holds_a_value(tmp_path: Path) -> None:
    data = ai.inventory(configs=_hot_configs(tmp_path / "host"))
    ai.write(data, tmp_path / "out")
    for name in ("agents.json", "agents.md"):
        text = (tmp_path / "out" / name).read_text("utf-8")
        for value in VALUES:
            assert value not in text, name


def test_a_value_slipping_into_the_output_stops_the_write(tmp_path: Path) -> None:
    data = _all()
    data["agents"][0]["name"] = GH
    with pytest.raises(UnsafeFixture):
        ai.write(data, tmp_path / "out")
    assert not (tmp_path / "out" / "agents.json").exists()


def test_missing_inputs_are_gaps() -> None:
    data = ai.inventory(workflows=FIX / "workflows")
    assert data["agents"] == []
    assert data["gaps"] == [
        "no configs folder: agents on machines (MCP configs, .env) are not listed",
        "no agents.yaml: no workflow step can be called an agent",
        "no inventory: what each workflow secret holds is unknown",
        "no reach file: which held credentials read other secrets is unknown",
    ]
    data = ai.inventory(workflows=FIX / "workflows", markers=ai.read_markers(FIX / "agents.yaml"))
    review = next(a for a in data["agents"] if a["name"] == "review")
    assert {h["credential"] for h in review["holds"]} >= {
        "secret:example-org/api:AWS_ACCESS_KEY_ID",
        "secret:example-org/api:MODEL_API_KEY",
    }
    assert all(h["grade"] == "possible" for h in review["holds"] if h["kind"] == "unknown")


def test_hostile_config_text_is_inert(tmp_path: Path) -> None:
    hostile = "<script>alert(1)</script>‮ https://evil.example/x"
    (tmp_path / "c").mkdir()
    (tmp_path / "c" / "mcp.json").write_text(
        json.dumps({"mcpServers": {hostile: {"command": hostile, "env": {hostile: KEY_ID}}}}),
        encoding="utf-8",
    )
    data = ai.inventory(configs=tmp_path / "c")
    ai.write(data, tmp_path / "out")
    for name in ("agents.json", "agents.md"):
        text = (tmp_path / "out" / name).read_text("utf-8")
        assert "‮" not in text
        assert "https://evil" not in text
    assert "<script>" not in (tmp_path / "out" / "agents.md").read_text("utf-8")


def test_the_cli(tmp_path: Path) -> None:
    args = ["agents", "inventory", "--out", str(tmp_path)]
    args += ["--configs", str(FIX / "configs"), "--workflows", str(FIX / "workflows")]
    args += ["--agents", str(FIX / "agents.yaml"), "--inventory", str(FIX / "inventory.yaml")]
    args += ["--reach", str(FIX / "reach.yaml")]
    r = runner.invoke(app, args)
    assert r.exit_code == 0, r.output
    assert "6 agent(s): 2 injectable, 1 with a credential in plain text." in r.output
    assert ai.read(tmp_path)["kind"] == "agents"
