"""v6.0 F1: every integration, its reach and its standing risks (BUILD_PLAN 26.2 goal 1).
Fake exports only: every ID, tenant and name is made up."""

from __future__ import annotations

import ast
import json
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import pytest
from typer.testing import CliRunner

from reflex_responder.cli import app
from reflex_responder.vendor import grants as vg

ROOT = Path(__file__).resolve().parents[1]
FIX = ROOT / "fixtures" / "vendor" / "example"
TRUTH = json.loads((FIX / "grants_truth.json").read_text("utf-8"))
NOW = datetime(2026, 12, 15, tzinfo=UTC)
HOSTILE = "<script>alert(1)</script> ‮javascript:alert(1) https://evil.example/x"
runner = CliRunner()


def _all() -> dict[str, Any]:
    return vg.inventory(
        entra=FIX / "entra",
        tenant=TRUTH["tenant"],
        github=FIX / "github-installations.json",
        salesforce=FIX / "salesforce-oauth.json",
        now=NOW,
    )


def test_every_labelled_grant_is_found_with_its_reach_and_owner() -> None:
    data = _all()
    got = {g["id"]: g for g in data["grants"]}
    assert set(got) == set(TRUTH["grants"])
    for gid, want in TRUTH["grants"].items():
        assert got[gid]["reach"] == want["reach"], gid
        assert got[gid]["owner"] == want["owner"], gid
        assert got[gid]["risks"] == want.get("risks", []), gid
    assert data["microsoft_apps"] == TRUTH["microsoft_apps"]


def test_delegated_and_application_permissions_are_both_read() -> None:
    chat = next(g for g in _all()["grants"] if g["name"] == "Example Chat")
    assert {"Mail.Read", "offline_access"} <= set(chat["permissions"])
    assert chat["consent"] == ["admin, as the app itself", "users"]
    assert chat["users"] == 2
    assert chat["refresh"] is True


def test_salesforce_tokens_roll_up_per_app() -> None:
    sf = {g["name"]: g for g in _all()["grants"] if g["platform"] == "salesforce"}
    assert sf["Example Chat for Salesforce"]["users"] == 3
    assert sf["Example Chat for Salesforce"]["last_used"] == "2026-12-14T09:30:00+00:00"
    assert sf["Legacy Survey"]["reach"] == "unknown"
    assert "assume it reads" in sf["Legacy Survey"]["reach_why"]


@pytest.mark.parametrize("missing", ["entra", "github", "salesforce"])
def test_a_platform_not_given_is_a_gap(missing: str) -> None:
    given: dict[str, Any] = {
        "entra": FIX / "entra",
        "github": FIX / "github-installations.json",
        "salesforce": FIX / "salesforce-oauth.json",
    }
    given[missing] = None
    data = vg.inventory(tenant=TRUTH["tenant"], now=NOW, **given)
    name = {"entra": "Entra", "github": "GitHub", "salesforce": "Salesforce"}[missing]
    assert f"no {name} export: its integrations are not listed" in data["gaps"]
    assert all(g["platform"] != missing for g in data["grants"])


def test_entra_without_a_tenant_or_side_files_says_what_is_unknown(tmp_path: Path) -> None:
    (tmp_path / "servicePrincipals.json").write_text(
        (FIX / "entra" / "servicePrincipals.json").read_text("utf-8"), encoding="utf-8"
    )
    data = vg.inventory(entra=tmp_path, now=NOW)
    gaps = " ".join(data["gaps"])
    assert "no Entra tenant ID" in gaps
    assert "delegated permissions are unknown" in gaps
    assert "application permissions are unknown" in gaps
    assert "last use of Entra apps is unknown" in gaps
    assert all(g["reach"] == "unknown" for g in data["grants"])  # never read as harmless


def test_hostile_names_are_inert(tmp_path: Path) -> None:
    inst = {
        "installations": [
            {
                "id": 1,
                "app_id": 2,
                "app_slug": HOSTILE,
                "app_owner": HOSTILE,
                "account": {"login": "acme-fake"},
                "repository_selection": "all",
                "permissions": {HOSTILE: "write"},
            }
        ]
    }
    path = tmp_path / "inst.json"
    path.write_text(json.dumps(inst), encoding="utf-8")
    data = vg.inventory(github=path, now=NOW)
    js, md = vg.write(data, tmp_path / "out")
    for text in (js.read_text("utf-8"), md.read_text("utf-8")):
        assert "\u202e" not in text  # bidi controls gone
        assert "https://evil" not in text  # links defanged
    assert "<script>" not in md.read_text("utf-8")  # Markdown escapes markup


def test_the_cli_writes_the_inventory(tmp_path: Path) -> None:
    r = runner.invoke(
        app,
        [
            "vendor", "grants", "--out", str(tmp_path),
            "--entra", str(FIX / "entra"), "--entra-tenant", TRUTH["tenant"],
            "--github", str(FIX / "github-installations.json"),
            "--salesforce", str(FIX / "salesforce-oauth.json"),
        ],
    )  # fmt: skip
    assert r.exit_code == 0, r.output
    assert "10 grant(s), 3 with admin reach" in r.output
    assert "Gap: GitHub OAuth apps are not listed" in r.output
    data = vg.read(tmp_path)
    assert data["kind"] == "vendor-grants"
    md = (tmp_path / "grants.md").read_text("utf-8")
    assert "## Standing risks" in md


def test_nothing_under_vendor_can_reach_a_network() -> None:
    banned = {"providers", "react", "sources", "boto3", "botocore", "httpx", "requests"}
    banned |= {"urllib", "socket", "http", "azure", "subprocess"}
    for path in sorted((ROOT / "src" / "reflex_responder" / "vendor").rglob("*.py")):
        for node in ast.walk(ast.parse(path.read_text("utf-8"))):
            names: list[str] = []
            if isinstance(node, ast.Import):
                names = [a.name for a in node.names]
            elif isinstance(node, ast.ImportFrom):
                names = [node.module or ""]
            for name in names:
                assert not set(name.split(".")) & banned, (path.name, name)
