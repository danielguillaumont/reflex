"""v8.0 H4: is device code sign-in blocked? (BUILD_PLAN 28.2 goal 4). Fake policies."""

from __future__ import annotations

import json
from pathlib import Path

from typer.testing import CliRunner

from reflex_responder.cli import EXIT_ERROR, EXIT_SIGNALS, app
from reflex_responder.sessions import check as sc

FIX = Path(__file__).resolve().parents[1] / "fixtures" / "sessions" / "example"


def test_report_only_does_not_block() -> None:
    r = sc.check(sc.read(FIX / "ca-policies.json"))
    assert not r.ok
    assert r.report_only == ["Block device code flow"]
    text = "\n".join(r.lines())
    assert "report-only" in text
    assert "registersecurityinfo" in text
    assert "registerdevice" in text


def test_the_fixed_policies_pass_and_list_who_is_excluded() -> None:
    r = sc.check(sc.read(FIX / "ca-policies-fixed.json"))
    assert r.ok
    assert r.excluded == ["user 00000000-0000-4000-8000-0000000000ff"]
    assert r.info_protected == ["MFA to register security info"]
    assert r.device_protected == ["MFA to register devices"]
    assert not [x for x in r.lines() if x.startswith("FAIL")]


def test_a_policy_for_some_users_or_apps_is_not_enough() -> None:
    p = json.loads((FIX / "ca-policies-fixed.json").read_text("utf-8"))["value"][1]
    p["conditions"]["users"]["includeUsers"] = ["00000000-0000-4000-8000-0000000000a1"]
    assert not sc.check([p]).ok
    p["conditions"]["users"]["includeUsers"] = ["All"]
    p["conditions"]["applications"]["includeApplications"] = ["some-app"]
    assert not sc.check([p]).ok
    p["conditions"]["applications"]["includeApplications"] = ["All"]
    p["grantControls"]["builtInControls"] = ["mfa"]  # MFA doesn't stop device code phishing
    assert not sc.check([p]).ok


def test_both_transfer_methods_in_one_string() -> None:
    p = json.loads((FIX / "ca-policies-fixed.json").read_text("utf-8"))["value"][1]
    p["conditions"]["authenticationFlows"]["transferMethods"] = (
        "deviceCodeFlow,authenticationTransfer"
    )
    assert sc.check([p]).ok


def test_hostile_names_are_inert() -> None:
    p = json.loads((FIX / "ca-policies-fixed.json").read_text("utf-8"))["value"][1]
    p["displayName"] = "see https://203.0.113.9/x"
    assert "https://" not in "\n".join(sc.check([p]).lines())


def test_the_command(tmp_path: Path) -> None:
    run = CliRunner().invoke
    out = run(app, ["sessions", "check", "--ca", str(FIX / "ca-policies.json")])
    assert out.exit_code == EXIT_SIGNALS
    assert '"deviceCodeFlow"' in out.output  # the fix, printed
    out = run(app, ["sessions", "check", "--ca", str(FIX / "ca-policies-fixed.json")])
    assert out.exit_code == 0, out.output
    (tmp_path / "bad.json").write_text("{}", encoding="utf-8")
    assert run(app, ["sessions", "check", "--ca", str(tmp_path / "bad.json")]).exit_code == (
        EXIT_ERROR
    )
