"""v7.0 G4: the change for every agent risk, and a pipeline check (BUILD_PLAN 27.2 goal 4).
The test applies the printed snippets to a copy of the fake fixtures: Reflex itself never
edits a file."""

from __future__ import annotations

import json
import shutil
from pathlib import Path
from typing import Any

import yaml
from typer.testing import CliRunner

from reflex_responder.agents import harden as ah
from reflex_responder.agents import inventory as ai
from reflex_responder.cli import EXIT_SIGNALS, app
from tests import fakes

ROOT = Path(__file__).resolve().parents[1]
FIX = ROOT / "fixtures" / "agents" / "example"
runner = CliRunner()


def _inventory(root: Path, out: Path) -> dict[str, Any]:
    r = runner.invoke(
        app,
        [
            "agents", "inventory", "--out", str(out), "--configs", str(root / "configs"),
            "--workflows", str(root / "workflows"), "--agents", str(FIX / "agents.yaml"),
            "--inventory", str(FIX / "inventory.yaml"), "--reach", str(FIX / "reach.yaml"),
        ],
    )  # fmt: skip
    assert r.exit_code == 0, r.output
    return ai.read(out)


def test_every_risk_has_a_change() -> None:
    data = ai.inventory(
        configs=FIX / "configs",
        workflows=FIX / "workflows",
        markers=ai.read_markers(FIX / "agents.yaml"),
        inv=ai.read_inventory(FIX / "inventory.yaml"),
        reach=ai.read_reach(FIX / "reach.yaml"),
    )
    kinds = set()
    for a in data["agents"]:
        for r in a["risks"]:
            what, lang, snippet = ah.change(a, r)
            assert snippet, r
            assert what != "No change is known for this risk.", r
            if lang == "yaml":
                for part in snippet.split("# Or, instead:"):
                    assert isinstance(yaml.safe_load(part), dict)
            kinds.add(r["kind"])
    assert kinds == {"injectable", "plaintext", "long-lived", "reader", "shared"}
    token = {"id": "workflow:o/r/.github/workflows/x.yml#j", "triggers": ["issues"]}
    assert "permissions: read-all" in ah.change(token, {"kind": "token", "text": ""})[2]


def test_check_fails_before_and_passes_once_the_changes_are_applied(tmp_path: Path) -> None:
    root = tmp_path / "estate"
    shutil.copytree(FIX / "workflows", root / "workflows")
    shutil.copytree(FIX / "configs", root / "configs")
    before = _inventory(root, tmp_path / "before")
    r = runner.invoke(app, ["agents", "check", "--agents", str(tmp_path / "before")])
    assert r.exit_code == EXIT_SIGNALS, r.output
    assert "FAIL injectable: example-org/api/.github/workflows/review.yml" in r.output
    assert "FAIL plaintext: laptop-dev/.mcp.json" in r.output
    r = runner.invoke(
        app, ["agents", "harden", "--agents", str(tmp_path / "before"), "--out", str(tmp_path)]
    )
    assert r.exit_code == 0, r.output
    printed = (tmp_path / "harden.md").read_text("utf-8")
    for a in before["agents"]:
        if not any(x["kind"] == "injectable" for x in a["risks"]):
            continue
        assert f"## {a['where']}" in printed
        # Apply the member gate as printed.
        snippet = yaml.safe_load(ah._gate(a))
        path = root / "workflows" / a["where"]
        doc = yaml.safe_load(path.read_text("utf-8"))
        job = str(a["id"]).rsplit("#", 1)[1]
        doc["jobs"][job].update(snippet["jobs"][job])
        if True in snippet:
            doc[True] = snippet[True]
        path.write_text(yaml.safe_dump(doc), encoding="utf-8")
    mcp = root / "configs" / "laptop-dev" / ".mcp.json"
    cfg = json.loads(mcp.read_text("utf-8"))
    cfg["mcpServers"]["cloud-tools"]["env"]["AWS_ACCESS_KEY_ID"] = "${input:aws-key-id}"
    mcp.write_text(json.dumps(cfg), encoding="utf-8")
    after = _inventory(root, tmp_path / "after")
    assert not any(a["injectable"] for a in after["agents"])
    r = runner.invoke(app, ["agents", "check", "--agents", str(tmp_path / "after")])
    assert r.exit_code == 0, r.output
    assert "OK: 6 agent(s), none injectable or in plain text." in r.output


def test_harden_never_prints_a_value(tmp_path: Path) -> None:
    token = fakes.github_classic(91)
    (tmp_path / "c").mkdir()
    (tmp_path / "c" / ".env").write_text(f"GITHUB_TOKEN={token}\n", encoding="utf-8")
    data = ai.inventory(configs=tmp_path / "c")
    path = ah.write(data, tmp_path / "out")
    text = path.read_text("utf-8")
    assert "**plaintext**" in text
    assert token not in text


def test_harden_edits_nothing(tmp_path: Path) -> None:
    root = tmp_path / "estate"
    shutil.copytree(FIX / "workflows", root / "workflows")
    files = {p: p.read_bytes() for p in root.rglob("*") if p.is_file()}
    data = ai.inventory(workflows=root / "workflows", markers=ai.read_markers(FIX / "agents.yaml"))
    ah.write(data, tmp_path / "out")
    assert {p: p.read_bytes() for p in root.rglob("*") if p.is_file()} == files
