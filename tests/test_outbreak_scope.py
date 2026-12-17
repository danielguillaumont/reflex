"""Scoping an outbreak (BUILD_PLAN 25.2 goal 1, milestone E1). The fixture org is fake: account
111111111111, key IDs ending EXAMPLE, fingerprints of nothing."""

from __future__ import annotations

import ast
import json
from pathlib import Path
from typing import Any

import pytest
from typer.testing import CliRunner

from reflex_responder.cli import app
from reflex_responder.outbreak import scope as sc

ROOT = Path(__file__).resolve().parents[1]
FIX = ROOT / "fixtures" / "outbreak" / "example"
TRUTH = json.loads((FIX / "ground_truth.json").read_text("utf-8"))
BAD = "bad0" * 10
GOOD = "600d" * 10


def _scope(**over: Any) -> dict[str, Any]:
    args: dict[str, Any] = {
        "workflows": FIX / "workflows",
        "runs": sc.load_runs([FIX / "runs.json"]),
        "inventory": sc.read_inventory(FIX / "inventory.yaml"),
        "trusts": sc.read_trusts(FIX / "trusts.json"),
        "lockfiles": FIX / "lockfiles",
    }
    args.update(over)
    return sc.scope(sc.read_ioc(FIX / "ioc.yaml"), **args)


def _grades(data: dict[str, Any]) -> dict[str, str]:
    return {e["credential"]: e["grade"] for e in data["exposures"]}


def test_every_labelled_exposure_is_found_at_its_grade() -> None:
    assert _grades(_scope()) == TRUTH["exposed"]


def test_nothing_unaffected_is_exposed() -> None:
    got = _grades(_scope())
    for key in TRUTH["not_exposed"]:
        assert key not in got, key


def test_a_job_pinned_to_a_good_commit_is_not_affected() -> None:
    bad = sc.BadAction(uses="example-org/changed-files", bad=[BAD], tags_moved=True)
    assert sc.action_hit(f"example-org/changed-files@{GOOD}", bad) is None
    hit = sc.action_hit(f"example-org/changed-files@{BAD}", bad)
    assert hit
    assert hit.grade == "confirmed"
    tag = sc.action_hit("example-org/changed-files@v1", bad)
    assert tag
    assert tag.grade == "possible"
    assert sc.action_hit("example-org/changed-files-two@v1", bad) is None  # another repo
    sub = sc.action_hit(f"Example-Org/changed-files/sub@{BAD}", bad)
    assert sub
    assert sub.grade == "confirmed"  # an action in a subfolder, any case


def test_environment_secrets_shadow_repository_secrets() -> None:
    inv = sc.read_inventory(FIX / "inventory.yaml")
    prod = inv.resolve("ENTRA_SECRET", "example-org/infra", "prod")
    assert prod
    assert prod.credential == "sha256:00000000000000c3"
    plain = inv.resolve("ENTRA_SECRET", "example-org/infra", None)
    assert plain
    assert plain.credential == "sha256:00000000000000c4"
    assert inv.resolve("NPM_TOKEN", "example-org/web", None) is None  # selected repos only


def test_missing_inputs_are_gaps_not_silence() -> None:
    data = _scope(inventory=None, trusts=None, lockfiles=None)
    gaps = " ".join(data["gaps"])
    assert "no secret inventory" in gaps
    assert "no AWS trust policies" in gaps
    assert "no lockfiles" in gaps
    # Without an inventory, a referenced secret is still named, as an unknown credential.
    assert "secret:example-org/api:AWS_ACCESS_KEY_ID" in _grades(data)
    none = sc.scope(
        sc.read_ioc(FIX / "ioc.yaml"),
        workflows=None,
        runs=None,
        inventory=None,
        trusts=None,
        lockfiles=None,
    )
    assert none["exposures"] == []
    assert any("no workflows" in g for g in none["gaps"])
    assert any("no workflow runs" in g for g in none["gaps"])


def test_a_workflow_that_ran_but_was_not_given_is_a_gap(tmp_path: Path) -> None:
    runs = sc.load_runs([FIX / "runs.json"])
    runs.append({**runs[0], "id": 1, "path": ".github/workflows/missing.yml"})
    data = _scope(runs=runs)
    assert any("missing.yml" in g for g in data["gaps"])


def test_oidc_subjects() -> None:
    assert sc.subject_covers("repo:example-org/infra:*", "example-org/infra")
    assert sc.subject_covers("repo:example-org/*", "example-org/infra")
    assert sc.subject_covers("repo:example-org/infra:ref:refs/heads/main", "example-org/infra")
    assert not sc.subject_covers("repo:other-org/*", "example-org/infra")
    assert not sc.subject_covers("repo:example-org/infra-old:*", "example-org/infra")
    open_trust = [
        {
            "arn": "arn:aws:iam::111111111111:role/open",
            "trust": {
                "Statement": [
                    {"Effect": "Allow", "Principal": {"Federated": sc.OIDC}, "Condition": {}}
                ]
            },
        }
    ]
    [(arn, why)] = sc.oidc_roles(open_trust, "example-org/x")
    assert arn.endswith("role/open")
    assert "any repository" in why


def test_lockfiles(tmp_path: Path) -> None:
    (tmp_path / "requirements.txt").write_text("example-lib==2.0.1\nother==1\n", encoding="utf-8")
    assert sc.lockfile_versions(tmp_path, "pypi", "example-lib") == {"2.0.1"}
    assert sc.lockfile_versions(tmp_path / "none", "pypi", "example-lib") is None
    yarn = tmp_path / "y"
    yarn.mkdir()
    (yarn / "yarn.lock").write_text(
        '"example-colors@^4.1.0":\n  version "4.1.1"\n  resolved "x"\n', encoding="utf-8"
    )
    assert sc.lockfile_versions(yarn, "npm", "example-colors") == {"4.1.1"}


def test_an_inventory_holding_a_secret_value_is_refused(tmp_path: Path) -> None:
    value = "ghp_" + "A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7r8"  # fake, labelled
    bad = tmp_path / "inventory.yaml"
    bad.write_text(f"secrets:\n  - {{name: X, credential: {value}}}\n", encoding="utf-8")
    with pytest.raises(ValueError, match="holds a secret value") as e:
        sc.read_inventory(bad)
    assert value not in str(e.value)


def test_hostile_workflow_text_is_inert_in_the_page(tmp_path: Path) -> None:
    hostile = "pwn<script>alert(1)</script>[x](https://evil.example)‮"
    wf = tmp_path / "wf" / "example-org" / "api" / ("1" * 40) / ".github" / "workflows"
    wf.mkdir(parents=True)
    (wf / "build.yml").write_text(
        "on: push\njobs:\n  "
        + json.dumps(hostile)
        + ":\n    steps:\n      - uses: example-org/changed-files@v35\n",
        encoding="utf-8",
    )
    data = _scope(workflows=tmp_path / "wf")
    page = sc.render_md(data)
    assert "<script>" not in page
    assert "](https://" not in page
    assert "‮" not in page
    assert "https://evil" not in json.dumps(data)


def test_cli_writes_both_files_and_exits_5(tmp_path: Path) -> None:
    out = tmp_path / "outbreak"
    result = CliRunner().invoke(
        app,
        [
            "outbreak",
            "scope",
            "--ioc",
            str(FIX / "ioc.yaml"),
            "--workflows",
            str(FIX / "workflows"),
            "--runs",
            str(FIX / "runs.json"),
            "--inventory",
            str(FIX / "inventory.yaml"),
            "--trusts",
            str(FIX / "trusts.json"),
            "--lockfiles",
            str(FIX / "lockfiles"),
            "--out",
            str(out),
        ],
    )
    assert result.exit_code == 5, result.output
    assert "5 Confirmed, 5 Possible" in result.output
    data = json.loads((out / "exposure.json").read_text("utf-8"))
    assert data["schema"] == 1
    assert (out / "exposure.md").read_text("utf-8").startswith("# Outbreak scope")


def test_outbreak_code_makes_no_network_call_and_reaches_no_cloud() -> None:
    banned = {"providers", "react", "sources", "boto3", "botocore", "httpx", "requests"}
    banned |= {"urllib", "socket", "http", "azure"}
    for path in (ROOT / "src" / "reflex_responder" / "outbreak").rglob("*.py"):
        for node in ast.walk(ast.parse(path.read_text("utf-8"))):
            names: list[str] = []
            if isinstance(node, ast.Import):
                names = [a.name for a in node.names]
            elif isinstance(node, ast.ImportFrom):
                names = [node.module or ""]
            for name in names:
                assert not set(name.split(".")) & banned, (path.name, name)
