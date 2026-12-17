"""v9.0 K1: the trust map and check (BUILD_PLAN 29.2, goals 1 and 2)."""

from __future__ import annotations

import json
import urllib.parse
from pathlib import Path
from typing import Any

import pytest
from typer.testing import CliRunner

from reflex_responder.cli import app
from reflex_responder.trust import exchanges as tx
from reflex_responder.trust import github as gh
from reflex_responder.trust import map as tm

ROOT = Path(__file__).resolve().parents[1]
EX = ROOT / "fixtures" / "trust" / "example"
NARROWED = ROOT / "fixtures" / "trust" / "narrowed"


def load(name: str, folder: Path = EX) -> Any:
    return json.loads((folder / name).read_text("utf-8"))


@pytest.fixture(scope="module")
def mapped() -> dict[str, Any]:
    return tm.build(
        aws=load("roles.json"),
        entra=load("entra.json"),
        inventory=tm.read_inventory(EX / "repos.json"),
        exchanges=tx.load([EX / "cloudtrail.json", EX / "signins.json"]),
    )


def test_every_labelled_trust_is_at_its_reach_and_flags(mapped: dict[str, Any]) -> None:
    labels = load("labels.json")
    got = {t["id"]: t for t in mapped["trusts"]}
    assert set(got) == set(labels)
    for tid, want in labels.items():
        t = got[tid]
        assert t["reach"] == want["reach"], tid
        assert t["flags"] == want["flags"], tid
        assert bool(t["fails"]) == want["fails"], tid


def test_other_federated_trusts_are_listed_not_graded(mapped: dict[str, Any]) -> None:
    providers = {o["provider"] for o in mapped["other"]}
    assert providers == {"cognito-identity.amazonaws.com", "https[:]//gitlab.example.com"}
    assert all("ec2" not in t["target"] for t in mapped["trusts"])


def test_every_narrowing_only_removes_reach(mapped: dict[str, Any]) -> None:
    for t in mapped["trusts"]:
        n = t["narrowed"]
        for subject in n["subjects"]:
            assert any(
                row["pattern"] is None or gh.allows(row["pattern"], subject)
                for row in t["subjects"]
            ), (t["id"], subject)
            assert not gh.is_pull_request(subject)
            assert gh.reach(subject) == gh.EXACT
        if t["provider"] == "aws" and n["condition"]:
            block = n["condition"]["StringEquals"]
            assert block[gh.KEY + "aud"]
            assert not gh.wild(json.dumps(block[gh.KEY + "sub"]))


def test_the_narrowing_keeps_what_deploys(mapped: dict[str, Any]) -> None:
    by = {t["name"]: t["narrowed"] for t in mapped["trusts"]}
    assert by["deploy-org"]["subjects"] == [
        "repo:example-org/app:ref:refs/heads/main",
        "repo:example-org/infra:ref:refs/heads/trunk",
    ]
    assert by["deploy-org"]["repository_id"] == ["2222222", "4444444"]
    assert by["preview"]["subjects"] == ["repo:example-org/web:ref:refs/heads/main"]
    assert by["old-tool"]["condition"] is None
    assert "no longer exists" in by["old-tool"]["todo"][0]


def test_who_minted_is_read_from_the_logs(mapped: dict[str, Any]) -> None:
    preview = next(t for t in mapped["trusts"] if t["name"] == "preview")
    assert [s["subject"] for s in preview["seen"]] == [
        "repo:example-org/web:pull_request",
        "repo:example-org/web:ref:refs/heads/main",
    ]
    fic = next(t for t in mapped["trusts"] if t["id"].endswith("fic-0002"))
    assert fic["seen"][0]["subject"] == "(not logged)"  # Entra never logs the subject


def test_check_fails_on_the_fixtures_and_passes_narrowed(tmp_path: Path) -> None:
    run = CliRunner().invoke
    args = ["--aws", str(EX / "roles.json"), "--entra", str(EX / "entra.json")]
    first = run(
        app,
        ["trust", "map", *args, "--repos", str(EX / "repos.json"), "--out", str(tmp_path / "a")],
    )
    assert first.exit_code == 5, first.output
    check = run(app, ["trust", "check", "--dir", str(tmp_path / "a")])
    assert check.exit_code == 5
    assert "FAIL legacy-ci: open to any repository on GitHub" in check.output
    args = ["--aws", str(NARROWED / "roles.json"), "--entra", str(NARROWED / "entra.json")]
    second = run(
        app,
        ["trust", "map", *args, "--repos", str(EX / "repos.json"), "--out", str(tmp_path / "b")],
    )
    assert second.exit_code == 0, second.output
    check = run(app, ["trust", "check", "--dir", str(tmp_path / "b")])
    assert check.exit_code == 0, check.output
    assert "WARN" not in check.output


def test_a_missing_input_is_a_gap() -> None:
    data = tm.build(aws=load("roles.json"), entra=None, inventory=None, exchanges=None)
    assert data["gaps"] == [tm.GAPS["entra"], tm.GAPS["repos"], tm.GAPS["logs"]]
    old = next(t for t in data["trusts"] if t["name"] == "old-tool")
    assert "dangling" not in old["flags"]  # without an inventory it can't be known
    assert all(row["repos"] is None for t in data["trusts"] for row in t["subjects"])


def test_the_cli_needs_a_trust_export(tmp_path: Path) -> None:
    out = CliRunner().invoke(app, ["trust", "map", "--out", str(tmp_path)])
    assert out.exit_code == 1


@pytest.mark.parametrize(
    ("pattern", "reach"),
    [
        (None, gh.ANY),
        ("*", gh.ANY),
        ("repo:*", gh.ANY),
        ("repo:*/app:*", gh.ANY),
        ("repo:org/*", gh.OWNER),
        ("repo:org/app-*:ref:refs/heads/main", gh.OWNER),
        ("repo:org/app:*", gh.REPO),
        ("repo:org/app:ref:refs/heads/*", gh.REPO),
        ("repo:org/app:ref:refs/heads/main", gh.EXACT),
        ("repo:org@1/app@2:environment:prod", gh.EXACT),
        ("project_path:group/app:ref_type:branch", gh.UNKNOWN),
    ],
)
def test_reach(pattern: str | None, reach: str) -> None:
    assert gh.reach(pattern) == reach


def test_pull_requests_and_globs() -> None:
    assert gh.accepts_pull_requests("repo:org/app:*")
    assert gh.accepts_pull_requests("repo:org/app:pull_*")
    assert not gh.accepts_pull_requests("repo:org/app:ref:refs/heads/*")
    assert gh.glob("repo:o/a[b]:x").fullmatch("repo:o/a[b]:x")  # [ is not special in IAM
    assert gh.glob("a?c").fullmatch("abc")
    assert not gh.glob("a?c").fullmatch("abbc")


def test_immutable_ids_pin_and_string_equals_is_literal() -> None:
    p = gh.parts("repo:org@1111/app@2222:ref:refs/heads/main")
    assert p is not None
    assert (p.owner_id, p.repo_id, p.full_name) == ("1111", "2222", "org/app")
    c = tm.conditions({"StringEquals": {gh.KEY + "sub": "repo:org/*"}})
    assert c.sub == [("repo:org/*", False)]
    assert tm.grade(tm._patterns(c), repo_pins=[], owner_pins=[], inventory=None)[0] == gh.EXACT


def test_an_url_encoded_policy_is_read() -> None:
    roles = load("roles.json")
    for r in roles["RoleDetailList"]:
        r["AssumeRolePolicyDocument"] = urllib.parse.quote(
            json.dumps(r["AssumeRolePolicyDocument"])
        )
    trusts, _ = tm.aws_trusts(roles, None)
    assert len(trusts) == 7


def test_hostile_names_are_defanged(tmp_path: Path) -> None:
    roles = load("roles.json")
    roles["RoleDetailList"][0]["RoleName"] = "evil](https://example.com/x) <b>"
    data = tm.build(aws=roles, entra=None, inventory=None, exchanges=None)
    _, md = tm.write(data, tmp_path)
    text = md.read_text("utf-8")
    assert "](https://" not in text
    assert "<b>" not in text
