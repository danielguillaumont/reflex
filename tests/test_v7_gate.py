"""The v7.0 release gate (BUILD_PLAN 27.6): Agents finds every agent, what it holds and who can
steer it, scopes an injection or an infected machine, alerts on both, prints the change that
removes each risk, and nothing earlier moved. Fake agents, fake credentials and documentation
values throughout."""

from __future__ import annotations

import ast
import hashlib
import json
import re
import shutil
import tomllib
from datetime import timedelta
from pathlib import Path
from typing import Any

import yaml

from reflex_responder import safety
from reflex_responder.agents import harden as ah
from reflex_responder.agents import inventory as ai
from reflex_responder.agents import scope as asc
from reflex_responder.console.bundle import build
from reflex_responder.console.site import build as build_site
from reflex_responder.outbreak.plan import read_reach
from reflex_responder.race import agents as ra
from reflex_responder.race import bench, bench2, bench3
from reflex_responder.race import outbreak as ro
from reflex_responder.race import vendor as rv
from reflex_responder.sense import detectors as d
from reflex_responder.sense.run import detect, run
from tests import fakes

ROOT = Path(__file__).resolve().parents[1]
AGENTS = ROOT / "src" / "reflex_responder" / "agents"
FIX = ROOT / "fixtures" / "agents" / "example"
NOTES = ROOT / "docs" / "release-notes" / "v7.0.0.md"
RESULTS7 = ROOT / "docs" / "results-v7.0.json"

# The same pins as the v1.0 to v6.0 gates, and v7.0's own.
ALLOWLISTS_V1 = "71f3b687bcc2564f49c9ca53ec80785eba8acfb7891e536aad52a64440511e9c"
PINNED_V1 = "9c5bc2eb5a4f2eac3a00e1bd08f30b1f95d2019b75984c578584d71fb29ad32f"
PINNED_V2 = "6eddccd82229e0c0a1eaea32b363449946638cacdd4eb82db8a7c6e2587c090b"
PINNED_V3 = "17b755e9eccf9f03f89b5114af5cbcae02373a244cc55a9b905c265d17e9ad99"
PINNED_V5 = "c2cea74cb6a984d2c3bb918246498c56cccd5c6dc5469ab84c77bc89de26aa23"
PINNED_V6 = "bec003bca53a9b5ce3c5fe379a6cdb0fdcd6ffe28e52945ec2ad610eb44a6fad"
PINNED_V7 = "0a020243630515ae66ecb91f6c8f7c27cd75ff8859394999e698d828cd0e3349"
RUNTIME_V3 = [
    "azure-identity>=1.27.1",
    "boto3>=1.44.23",
    "httpx>=0.29.0",
    "jinja2>=3.1.6",
    "pydantic>=2.14.4",
    "pyyaml>=6.0.4",
    "typer>=0.29.3",
]


def _inventory(configs: Path | None = FIX / "configs") -> dict[str, Any]:
    return ai.inventory(
        configs=configs,
        workflows=FIX / "workflows",
        markers=ai.read_markers(FIX / "agents.yaml"),
        inv=ai.read_inventory(FIX / "inventory.yaml"),
        reach=read_reach(FIX / "reach.yaml"),
    )


# -- Read-only ----------------------------------------------------------------------------------


def test_no_new_operation_on_the_allowlists() -> None:
    names = (
        "ALLOWED_AWS_OPS",
        "WRITE_AWS_OPS",
        "CONTAIN_READ_AWS_OPS",
        "CONTAIN_ROLE_OPS",
        "REFLEX_POLICY_NAMES",
    )
    pinned = {n: sorted(getattr(safety, n)) for n in names}
    digest = hashlib.sha256(json.dumps(pinned, sort_keys=True).encode()).hexdigest()
    assert digest == ALLOWLISTS_V1


def test_nothing_under_agents_can_reach_a_cloud_or_run_a_process() -> None:
    banned = {"providers", "react", "sources", "boto3", "botocore", "httpx", "requests"}
    banned |= {"urllib", "socket", "http", "azure", "safety", "subprocess", "multiprocessing"}
    files = sorted(AGENTS.rglob("*.py"))
    assert {p.name for p in files} >= {"inventory.py", "scope.py", "harden.py"}
    for path in files:
        for node in ast.walk(ast.parse(path.read_text("utf-8"))):
            names: list[str] = []
            if isinstance(node, ast.Import):
                names = [a.name for a in node.names]
            elif isinstance(node, ast.ImportFrom):
                names = [node.module or ""]
            for name in names:
                assert not set(name.split(".")) & banned, (path.name, name)
            if isinstance(node, ast.Attribute):  # os.system, os.popen, os.exec*, os.spawn*
                assert node.attr not in {"system", "popen", "startfile"}, (path.name, node.attr)
                assert not node.attr.startswith(("exec", "spawn")), (path.name, node.attr)


def test_no_new_runtime_dependency() -> None:
    project = tomllib.loads((ROOT / "pyproject.toml").read_text("utf-8"))["project"]
    assert project["dependencies"] == RUNTIME_V3


# -- Inventory ----------------------------------------------------------------------------------


def test_every_labelled_agent_credential_and_risk_is_found() -> None:
    truth = json.loads((FIX / "agents_truth.json").read_text("utf-8"))
    got = {a["id"]: a for a in _inventory()["agents"]}
    assert set(got) == set(truth["agents"])
    for aid, want in truth["agents"].items():
        assert sorted(h["credential"] for h in got[aid]["holds"]) == sorted(want["holds"])
        assert sorted({r["kind"] for r in got[aid]["risks"]}) == sorted(want["risks"])


def test_no_output_holds_a_planted_value(tmp_path: Path) -> None:
    planted = [fakes.github_classic(101), fakes.entra_secret(102), fakes.aws_secret(103)]
    (tmp_path / "c").mkdir()
    (tmp_path / "c" / ".mcp.json").write_text(
        json.dumps(
            {
                "mcpServers": {
                    "x": {
                        "command": "npx",
                        "env": {
                            "GITHUB_TOKEN": planted[0],
                            "AZURE_CLIENT_SECRET": planted[1],
                            "AWS_ACCESS_KEY_ID": fakes.aws_key_id(104),
                            "AWS_SECRET_ACCESS_KEY": planted[2],
                        },
                    }
                }
            }
        ),
        encoding="utf-8",
    )
    data = ai.inventory(configs=tmp_path / "c")
    assert len(data["agents"][0]["holds"]) == 3  # the AWS secret goes with its key ID
    ai.write(data, tmp_path / "agents")
    ah.write(data, tmp_path / "agents")
    scoped, reach = asc.scope(_inventory(), host=data)
    asc.write(scoped, reach, tmp_path / "outbreak")
    ai.write(data, tmp_path / "page")
    from reflex_responder.console.server import export

    outputs = [
        p
        for p in tmp_path.rglob("*")
        if p.is_file() and "c" not in p.relative_to(tmp_path).parts[:1]
    ]
    assert len(outputs) >= 6
    texts = [p.read_text("utf-8") for p in outputs]
    texts.append(export(tmp_path / "page"))
    for text in texts:
        for value in planted:
            assert value not in text


# -- Scope --------------------------------------------------------------------------------------


def test_every_labelled_confirmed_exposure_is_found() -> None:
    truth = json.loads((FIX / "scope_truth.json").read_text("utf-8"))
    data, _ = asc.scope(
        _inventory(),
        runs=asc.load_runs([FIX / "runs.json"]),
        members=asc.read_members(FIX / "members.json"),
        incident=asc.read_incident(FIX / "incident.yaml"),
        host=ai.inventory(configs=FIX / "configs" / "laptop-dev"),
    )
    got = {e["credential"]: e["grade"] for e in data["exposures"]}
    for cred, grade in {**truth["exposed"], **truth["host_exposed"]}.items():
        assert got.get(cred) == grade, cred
    assert not set(got) & set(truth["not_exposed"])


def test_a_run_the_incident_does_not_name_is_never_confirmed() -> None:
    incident = asc.read_incident(FIX / "incident.yaml")
    incident.runs = []
    data, _ = asc.scope(
        _inventory(),
        runs=asc.load_runs([FIX / "runs.json"]),
        members=asc.read_members(FIX / "members.json"),
        incident=incident,
    )
    assert data["exposures"]
    assert all(v["grade"] == "possible" for e in data["exposures"] for v in e["via"])


# -- Signals ------------------------------------------------------------------------------------


def test_fixtures_raise_both_and_benign_corpora_raise_neither(tmp_path: Path) -> None:
    from tests.test_agents_signals import SINCE, _logs

    agents = _inventory(configs=None)
    members = asc.read_members(FIX / "members.json")
    got = detect(
        run([_logs(tmp_path), FIX / "runs.json"], window=timedelta(days=1), since=SINCE),
        agents=agents,
        members=members,
    )
    assert {d.AGENT_RUN, d.SECRET_HARVEST} <= {s.detector for s in got}
    benign = sorted((ROOT / "fixtures" / "sense" / "benign").glob("*"))
    quiet = detect(
        run(benign, window=timedelta(days=2), since=SINCE), agents=agents, members=members
    )
    assert not [s for s in quiet if s.detector in {d.AGENT_RUN, d.SECRET_HARVEST}]


# -- Harden -------------------------------------------------------------------------------------


def test_every_risk_has_a_change_and_check_passes_once_applied(tmp_path: Path) -> None:
    before = _inventory()
    for a in before["agents"]:
        for r in a["risks"]:
            _, _, snippet = ah.change(a, r)
            assert snippet, r
    assert ah.failures(before)
    shutil.copytree(FIX / "workflows", tmp_path / "workflows")
    for a in before["agents"]:
        if not a["injectable"]:
            continue
        path = tmp_path / "workflows" / a["where"]
        doc = yaml.safe_load(path.read_text("utf-8"))
        job = str(a["id"]).rsplit("#", 1)[1]
        snippet = yaml.safe_load(ah._gate(a))
        doc["jobs"][job].update(snippet["jobs"][job])
        path.write_text(yaml.safe_dump(doc), encoding="utf-8")
    after = ai.inventory(
        workflows=tmp_path / "workflows",
        markers=ai.read_markers(FIX / "agents.yaml"),
        inv=ai.read_inventory(FIX / "inventory.yaml"),
    )
    assert ah.failures(after) == []


# -- Honest -------------------------------------------------------------------------------------


def test_false_containments_and_losses_are_published() -> None:
    published = json.loads(RESULTS7.read_text("utf-8"))
    g = published["gate"]
    md = (ROOT / "docs" / "results-v7.0.md").read_text("utf-8")
    assert g["react-v7"]["false_containments"] > 0
    assert f"contained {g['react-v7']['false_containments']} keys that nobody had stolen" in md
    assert f"{g['react-v7']['keys_used']} stolen credentials were used" in md
    assert "## Where v7.0 still loses" in md


def test_missing_inputs_are_gaps() -> None:
    data = ai.inventory()
    assert len(data["gaps"]) == 3
    scoped, _ = asc.scope(_inventory())
    assert "no workflow runs: no injection can be scoped" in scoped["gaps"]
    assert any(g.startswith("no member list") for g in scoped["gaps"])


def test_agent_races_and_pages_say_simulated(tmp_path: Path) -> None:
    (tmp_path / "race").mkdir()
    (tmp_path / "race" / ra.RACE_FILE).write_text(
        json.dumps(ra.record(112, "react-v7")), encoding="utf-8"
    )
    assert build(tmp_path / "race")["simulated"] is True
    md = (ROOT / "docs" / "results-v7.0.md").read_text("utf-8")
    assert "**Simulated. Never run against a real account.**" in md
    build_site(
        tmp_path / "site",
        ROOT / "docs" / "results-v3.0.json",
        ROOT / "docs" / "results-v5.0.json",
        ROOT / "docs" / "results-v6.0.json",
        RESULTS7,
    )
    for page in (tmp_path / "site").rglob("*.html"):
        assert re.search("simulated", page.read_text("utf-8"), re.I), page.name


# -- Deterministic ------------------------------------------------------------------------------


def test_v1_to_v6_results_still_reproduce_and_v7_is_pinned() -> None:
    assert bench.pinned_hash() == PINNED_V1
    assert bench2.pinned_hash() == PINNED_V2
    assert bench3.pinned_hash() == PINNED_V3
    assert ro.pinned_hash() == PINNED_V5
    assert rv.pinned_hash() == PINNED_V6
    assert ra.pinned_hash() == PINNED_V7


# -- Live ---------------------------------------------------------------------------------------


def test_the_release_notes_say_live_is_not_measured() -> None:
    text = NOTES.read_text("utf-8")
    assert "never been run against a real account" in text
    assert "Simulated" in text
    assert "Live: not measured" in text
    assert "claude" not in text.lower()
