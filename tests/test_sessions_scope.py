"""v8.0 H1: what a phished person's attacker holds (BUILD_PLAN 28.2 goal 1). Fake people, fake
IDs and documentation networks throughout."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest
from typer.testing import CliRunner

from reflex_responder.cli import EXIT_ERROR, EXIT_SIGNALS, app
from reflex_responder.sanitize import UnsafeFixture
from reflex_responder.sessions import scope as ss
from reflex_responder.sessions import signins as si
from tests import fakes

FIX = Path(__file__).resolve().parents[1] / "fixtures" / "sessions" / "example"
LOGS = [
    FIX / "entra-signins.json",
    FIX / "entra-audit.json",
    FIX / "github-audit.jsonl",
    FIX / "identity-center.cloudtrail.json",
]


def _scope(logs: list[Path] = LOGS, *, incident: bool = True, users: bool = True) -> dict[str, Any]:
    return ss.scope(
        si.load(logs),
        people=ss.read_people(FIX / "users.json") if users else None,
        incident=ss.read_incident(FIX / "incident.yaml") if incident else None,
    )


def _holds(data: dict[str, Any]) -> dict[str, str]:
    return {h["id"]: h["grade"] for p in data["people"] for h in p["holds"]}


def test_every_labelled_foothold_is_found_at_its_grade() -> None:
    truth = json.loads((FIX / "scope_truth.json").read_text("utf-8"))
    data = _scope()
    got = {p["person"]: p for p in data["people"]}
    assert set(got) == set(truth["people"])
    for person, want in truth["people"].items():
        assert got[person]["grade"] == want["grade"], person
        assert {h["id"]: h["grade"] for h in got[person]["holds"]} == want["holds"], person
    assert not set(_holds(data)) & set(truth["not_held"])
    assert not set(got) & set(truth["not_phished"])


def test_the_device_goes_first_and_shows_its_last_use() -> None:
    alice = next(p for p in _scope()["people"] if p["person"] == "alice@example.com")
    assert alice["holds"][0]["kind"] == "device"
    assert alice["holds"][0]["last_used"] == "2026-11-23T02:00:00+00:00"
    assert alice["holds"][0]["networks"] == ["203.0.113.0/24"]


def test_without_an_incident_nothing_is_confirmed() -> None:
    data = _scope(incident=False)
    assert data["people"]
    assert all(p["grade"] == "possible" for p in data["people"])
    assert set(_holds(data).values()) == {"possible"}
    assert any(g.startswith("no incident") for g in data["gaps"])
    # Device code sign-ins alone still find the people the campaign reached.
    assert {"alice@example.com", "bob@example.com"} <= {p["person"] for p in data["people"]}


def test_missing_sources_are_gaps() -> None:
    data = _scope([FIX / "entra-signins.json"])
    assert "no Entra audit records: devices and methods are not listed" in data["gaps"]
    assert "no GitHub audit log: OAuth tokens are not listed" in data["gaps"]
    assert any(g.startswith("no IAM Identity Center") for g in data["gaps"])
    assert not any(h.startswith("entra-device:") for h in _holds(data))


def test_without_a_users_file_identities_are_not_joined() -> None:
    data = _scope(users=False)
    names = {p["person"] for p in data["people"]}
    assert "github:erin-dev" in names
    assert any(g.startswith("no users file") for g in data["gaps"])


def test_an_apps_sign_in_and_a_failed_one_phish_nobody() -> None:
    records = si.load([FIX / "entra-signins.json"])
    assert all(s.user_id for s in records.signins)  # the build bot's sign-in isn't a person's
    dave = [s for s in records.signins if s.upn == "dave@example.com" and s.device_code]
    assert dave
    assert not dave[0].ok


def test_hostile_text_is_inert(tmp_path: Path) -> None:
    doc = json.loads((FIX / "entra-audit.json").read_text("utf-8"))
    doc["value"][0]["targetResources"][0]["displayName"] = "[x](https://203.0.113.9/a) <b>|"
    (tmp_path / "audit.json").write_text(json.dumps(doc), encoding="utf-8")
    data = _scope([FIX / "entra-signins.json", tmp_path / "audit.json"])
    ss.write(data, tmp_path / "out")
    text = (tmp_path / "out" / "sessions.json").read_text("utf-8")
    md = (tmp_path / "out" / "sessions.md").read_text("utf-8")
    assert "https://" not in text
    assert "](" not in md.replace("\\](", "")
    assert "<b>" not in md


def test_a_value_that_looks_like_a_secret_is_never_written(tmp_path: Path) -> None:
    doc = json.loads((FIX / "entra-audit.json").read_text("utf-8"))
    doc["value"][0]["targetResources"][0]["displayName"] = fakes.github_classic(81)
    (tmp_path / "audit.json").write_text(json.dumps(doc), encoding="utf-8")
    data = _scope([FIX / "entra-signins.json", tmp_path / "audit.json"])
    with pytest.raises(UnsafeFixture):
        ss.write(data, tmp_path / "out")
    assert not (tmp_path / "out" / "sessions.json").exists()


def test_the_command_writes_and_exits_5_on_a_confirmed_foothold(tmp_path: Path) -> None:
    args = ["sessions", "scope", *map(str, LOGS), "--users", str(FIX / "users.json")]
    args += ["--incident", str(FIX / "incident.yaml"), "--out", str(tmp_path / "s")]
    result = CliRunner().invoke(app, args)
    assert result.exit_code == EXIT_SIGNALS, result.output
    assert "4 person(s) phished" in result.output
    assert ss.read(tmp_path / "s")["kind"] == "sessions-scope"
    bad = CliRunner().invoke(app, ["sessions", "scope", str(FIX / "users.json")])
    assert bad.exit_code == EXIT_ERROR
    assert "not a sign-in, audit or CloudTrail log" in bad.output
