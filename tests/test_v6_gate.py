"""The v6.0 release gate (BUILD_PLAN 26.6): Third Party finds what a vendor holds, what its
breach exposed and what was taken, blocks each grant before rotating what it read, and nothing
earlier moved. Fake grants, fake credentials and documentation values throughout."""

from __future__ import annotations

import ast
import hashlib
import json
import re
import tomllib
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from reflex_responder import safety
from reflex_responder.console.bundle import build
from reflex_responder.console.site import build as build_site
from reflex_responder.race import bench, bench2, bench3
from reflex_responder.race import outbreak as ro
from reflex_responder.race import vendor as rv
from reflex_responder.vendor import grants as vg
from reflex_responder.vendor import loot as vl
from reflex_responder.vendor import scope as vs
from tests import fakes

ROOT = Path(__file__).resolve().parents[1]
VENDOR = ROOT / "src" / "reflex_responder" / "vendor"
FIX = ROOT / "fixtures" / "vendor" / "example"
NOTES = ROOT / "docs" / "release-notes" / "v6.0.0.md"
RESULTS6 = ROOT / "docs" / "results-v6.0.json"
NOW = datetime(2026, 12, 15, tzinfo=UTC)

# The same pins as the v1.0 to v5.0 gates, and v6.0's own.
ALLOWLISTS_V1 = "71f3b687bcc2564f49c9ca53ec80785eba8acfb7891e536aad52a64440511e9c"
PINNED_V1 = "9c5bc2eb5a4f2eac3a00e1bd08f30b1f95d2019b75984c578584d71fb29ad32f"
PINNED_V2 = "6eddccd82229e0c0a1eaea32b363449946638cacdd4eb82db8a7c6e2587c090b"
PINNED_V3 = "17b755e9eccf9f03f89b5114af5cbcae02373a244cc55a9b905c265d17e9ad99"
PINNED_V5 = "c2cea74cb6a984d2c3bb918246498c56cccd5c6dc5469ab84c77bc89de26aa23"
PINNED_V6 = "bec003bca53a9b5ce3c5fe379a6cdb0fdcd6ffe28e52945ec2ad610eb44a6fad"
RUNTIME_V3 = [
    "azure-identity>=1.27.1",
    "boto3>=1.44.23",
    "httpx>=0.29.0",
    "jinja2>=3.1.6",
    "pydantic>=2.14.4",
    "pyyaml>=6.0.4",
    "typer>=0.29.3",
]


def _grants() -> dict[str, Any]:
    truth = json.loads((FIX / "grants_truth.json").read_text("utf-8"))
    return vg.inventory(
        entra=FIX / "entra",
        tenant=truth["tenant"],
        github=FIX / "github-installations.json",
        salesforce=FIX / "salesforce-oauth.json",
        now=NOW,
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


def test_nothing_under_vendor_can_reach_a_cloud() -> None:
    banned = {"providers", "react", "sources", "boto3", "botocore", "httpx", "requests"}
    banned |= {"urllib", "socket", "http", "azure", "safety", "subprocess"}
    files = sorted(VENDOR.rglob("*.py"))
    assert {p.name for p in files} >= {"grants.py", "scope.py", "hunt.py", "loot.py"}
    for path in files:
        for node in ast.walk(ast.parse(path.read_text("utf-8"))):
            names: list[str] = []
            if isinstance(node, ast.Import):
                names = [a.name for a in node.names]
            elif isinstance(node, ast.ImportFrom):
                names = [node.module or ""]
            for name in names:
                assert not set(name.split(".")) & banned, (path.name, name)


def test_no_new_runtime_dependency() -> None:
    project = tomllib.loads((ROOT / "pyproject.toml").read_text("utf-8"))["project"]
    assert project["dependencies"] == RUNTIME_V3


# -- Grants, scope and loot ---------------------------------------------------------------------


def test_every_labelled_grant_is_found_with_its_reach() -> None:
    truth = json.loads((FIX / "grants_truth.json").read_text("utf-8"))
    got = {g["id"]: g["reach"] for g in _grants()["grants"]}
    assert got == {gid: want["reach"] for gid, want in truth["grants"].items()}


def test_every_labelled_confirmed_exposure_is_found() -> None:
    truth = json.loads((FIX / "scope_truth.json").read_text("utf-8"))
    data, _ = vs.scope(
        vs.read_advisory(FIX / "advisory.yaml"),
        _grants(),
        shared=vs.read_shared(FIX / "shared.yaml"),
        loot=vs.read_loot(FIX),
    )
    got = {e["credential"]: e["grade"] for e in data["exposures"]}
    for cred, grade in truth["exposed"].items():
        assert got.get(cred) == grade, cred
    assert not set(got) & set(truth["not_exposed"])


def test_a_publisher_only_match_is_never_confirmed() -> None:
    adv = vs.read_advisory(FIX / "advisory.yaml")
    adv.apps.entra = []
    adv.apps.salesforce = []
    adv.apps.github = []
    data, _ = vs.scope(adv, _grants(), shared=None, loot=[])
    grants = [e for e in data["exposures"] if e["kind"] in vs.GRANT_KINDS.values()]
    assert grants
    assert all(e["grade"] == "possible" for e in grants)


def test_every_planted_fake_is_found_and_no_output_holds_one(tmp_path: Path) -> None:
    planted = [fakes.github_classic(61), fakes.aws_key_id(62), fakes.entra_secret(63)]
    secret = fakes.aws_secret(64)
    export = tmp_path / "export"
    export.mkdir()
    (export / "Case.csv").write_text(
        '"Id","Description"\n'
        + "".join(f'"500{i}","FAKE pasted: {v} {secret}"\n' for i, v in enumerate(planted)),
        encoding="utf-8",
    )
    data = vl.scan(export, "salesforce")
    kinds = {r["kind"] for r in data["found"]}
    assert kinds == {"github_classic_pat", "aws_access_key", "entra_client_secret"}
    vl.write(data, tmp_path / "out")
    for f in (tmp_path / "out").iterdir():
        text = f.read_text("utf-8")
        for value in [*planted[::2], secret]:  # the AWS key ID is an identifier, kept
            assert value not in text, f.name


# -- Order --------------------------------------------------------------------------------------


def test_react_v6_blocks_each_grant_before_rotating_in_every_published_race() -> None:
    published = json.loads(RESULTS6.read_text("utf-8"))
    v6 = [r for r in published["races"] if r["contender"] == "react-v6"]
    assert len(v6) == len(rv.HELD_OUT)
    assert all(r["order_ok"] for r in v6)
    for seed in published["seeds"]:
        race = rv.Race(rv.world(seed), "react-v6")
        result = race.run()
        assert all(at > result["salesforce_blocked"] for at, _ in race.rotations), seed


# -- Honest -------------------------------------------------------------------------------------


def test_missing_exports_are_gaps() -> None:
    data = vg.inventory(entra=FIX / "entra", tenant="00000000-0000-4000-8000-00000000a000", now=NOW)
    assert "no GitHub export: its integrations are not listed" in data["gaps"]
    assert "no Salesforce export: its integrations are not listed" in data["gaps"]


def test_loot_used_before_reflex_could_act_is_published_as_a_loss() -> None:
    published = json.loads(RESULTS6.read_text("utf-8"))
    used = published["gate"]["loot_used"]
    assert used > 0
    md = (ROOT / "docs" / "results-v6.0.md").read_text("utf-8")
    assert f"{used} keys from the loot were used before Reflex could act" in md
    assert "## Where v6.0 still loses" in md


def test_vendor_races_and_pages_say_simulated(tmp_path: Path) -> None:
    (tmp_path / "race").mkdir()
    (tmp_path / "race" / rv.RACE_FILE).write_text(
        json.dumps(rv.record(111, "react-v6")), encoding="utf-8"
    )
    assert build(tmp_path / "race")["simulated"] is True
    md = (ROOT / "docs" / "results-v6.0.md").read_text("utf-8")
    assert "**Simulated. Never run against a real account.**" in md
    build_site(
        tmp_path / "site",
        ROOT / "docs" / "results-v3.0.json",
        ROOT / "docs" / "results-v5.0.json",
        RESULTS6,
    )
    for page in (tmp_path / "site").rglob("*.html"):
        assert re.search("simulated", page.read_text("utf-8"), re.I), page.name


# -- Deterministic ------------------------------------------------------------------------------


def test_v1_to_v5_results_still_reproduce_and_v6_is_pinned() -> None:
    assert bench.pinned_hash() == PINNED_V1
    assert bench2.pinned_hash() == PINNED_V2
    assert bench3.pinned_hash() == PINNED_V3
    assert ro.pinned_hash() == PINNED_V5
    assert rv.pinned_hash() == PINNED_V6


# -- Live ---------------------------------------------------------------------------------------


def test_the_release_notes_say_live_is_not_measured() -> None:
    text = NOTES.read_text("utf-8")
    assert "never been run against a real account" in text
    assert "Simulated" in text
    assert "Live: not measured" in text
    assert "claude" not in text.lower()
