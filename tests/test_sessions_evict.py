"""v8.0 H3: eviction in an order that holds, and proof it is over (BUILD_PLAN 28.2 goal 3).
Fake people, fake IDs and documentation networks throughout."""

from __future__ import annotations

import json
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import pytest
from typer.testing import CliRunner

from reflex_responder.cli import EXIT_ERROR, EXIT_OUTBREAK_OPEN, app
from reflex_responder.sessions import evict as ev
from reflex_responder.sessions import scope as ss
from reflex_responder.sessions import signins as si

FIX = Path(__file__).resolve().parents[1] / "fixtures" / "sessions" / "example"
LOGS = [
    FIX / "entra-signins.json",
    FIX / "entra-audit.json",
    FIX / "github-audit.jsonl",
    FIX / "identity-center.cloudtrail.json",
]
DONE = datetime(2026, 11, 26, 10, tzinfo=UTC)
AFTER = "2026-11-27T09:00:00Z"
ALICE = "00000000-0000-4000-8000-0000000000a1"


@pytest.fixture
def folder(tmp_path: Path) -> Path:
    data = ss.scope(
        si.load(LOGS),
        people=ss.read_people(FIX / "users.json"),
        incident=ss.read_incident(FIX / "incident.yaml"),
    )
    ss.write(data, tmp_path / "s")
    ev.write(ev.plan(data), tmp_path / "s")
    return tmp_path / "s"


def _kinds(data: dict[str, Any], person: str, provider: str) -> list[str]:
    return [s["kind"] for s in data["steps"] if s["person"] == person and s["provider"] == provider]


def _signin(
    at: str, ip: str, *, device: str = "", session: str = "fake-session-alice-9"
) -> dict[str, Any]:
    return {
        "id": f"fake-after-{at}-{ip}",
        "createdDateTime": at,
        "userId": ALICE,
        "userPrincipalName": "alice@example.com",
        "appId": "00000000-0000-4000-8000-00000000f001",
        "appDisplayName": "Office 365 Exchange Online",
        "ipAddress": ip,
        "signInEventTypes": ["nonInteractiveUser" if device else "interactiveUser"],
        "authenticationProtocol": "oAuth2",
        "incomingTokenType": "primaryRefreshToken" if device else "none",
        "sessionId": session,
        "deviceDetail": {"deviceId": device},
        "status": {"errorCode": 0},
    }


def _after(tmp_path: Path, signins: list[dict[str, Any]]) -> list[Path]:
    """Logs from after the marks: every provider's reach past them."""
    (tmp_path / "after").mkdir(exist_ok=True)
    s = tmp_path / "after" / "signins.json"
    s.write_text(json.dumps({"value": signins}), encoding="utf-8")
    g = tmp_path / "after" / "github.jsonl"
    g.write_text(
        json.dumps(
            {
                "@timestamp": AFTER,
                "action": "git.clone",
                "actor": "dave-dev",
                "hashed_token": "fake-hash",
                "programmatic_access_type": "OAuth access token",
                "actor_ip": "198.51.100.81",
            }
        )
        + "\n",
        encoding="utf-8",
    )
    a = tmp_path / "after" / "sso.json"
    rec = json.loads((FIX / "identity-center.cloudtrail.json").read_text("utf-8"))["Records"][0]
    rec["eventTime"] = AFTER
    a.write_text(json.dumps({"Records": [rec]}), encoding="utf-8")
    return [s, g, a]


def _mark_all(folder: Path) -> None:
    for s in ev.read(folder)["steps"]:
        ev.mark(
            folder, s["id"], "done by the helpdesk (fake)", DONE + timedelta(minutes=int(s["id"]))
        )


def test_each_chain_is_in_the_order_that_holds(folder: Path) -> None:
    data = ev.read(folder)
    alice = "alice@example.com"
    assert _kinds(data, alice, "entra") == [
        "delete-device",
        "remove-method",
        "revoke-sessions",
        "reset-password",
    ]
    assert _kinds(data, alice, "github") == ["revoke-oauth", "review-pushes"]
    assert _kinds(data, alice, "aws") == ["delete-portal-sessions", "end-role-sessions"]
    assert _kinds(data, "erin@example.com", "entra") == []  # phished on GitHub only
    assert "Remove-MgDevice -DeviceId 'fake-device-0a1b'" in data["steps"][0]["how"]


def test_a_step_is_refused_while_an_earlier_one_is_open(folder: Path) -> None:
    with pytest.raises(ValueError, match=r"step 1 .* is still open"):
        ev.mark(folder, "3", "revoked", DONE)
    ev.mark(folder, "1", "deleted", DONE)
    ev.mark(folder, "2", "removed", DONE)
    ev.mark(folder, "3", "revoked", DONE)
    # Another provider's chain doesn't wait for this one.
    ev.mark(folder, "7", "deleted portal sessions", DONE)
    with pytest.raises(ValueError, match="no step"):
        ev.mark(folder, "99", "x", DONE)
    with pytest.raises(ValueError, match="--reason"):
        ev.mark(folder, "4", " ", DONE)


def test_nothing_marked_is_not_over(folder: Path, tmp_path: Path) -> None:
    s = ev.status(folder, si.load(_after(tmp_path, [_signin(AFTER, "198.51.100.23")])))
    assert not s["over"]
    assert len(s["open"]) == s["steps"]


def test_all_marked_and_quiet_after_is_over(folder: Path, tmp_path: Path) -> None:
    _mark_all(folder)
    logs = _after(tmp_path, [_signin(AFTER, "198.51.100.23")])  # alice's own sign-in
    s = ev.status(folder, si.load(logs), ss.read_people(FIX / "users.json"))
    assert s["over"], s
    assert (folder / "status.json").exists()


def test_a_device_used_after_its_deletion_reopens_its_chain(folder: Path, tmp_path: Path) -> None:
    _mark_all(folder)
    late = _signin(AFTER, "203.0.113.50", device="fake-device-0a1b")
    s = ev.status(
        folder,
        si.load(_after(tmp_path, [late])),
        ss.read_people(FIX / "users.json"),
    )
    assert not s["over"]
    reopened = {r["id"] for r in s["reopened"]}
    assert "1" in reopened
    data = ev.read(folder)
    assert {x["id"] for x in data["steps"] if x["reopened"]} >= {"1", "2", "3", "4"}
    # Mark it again (deleted for real this time): later steps still need doing again first.
    with pytest.raises(ValueError, match="still open"):
        ev.mark(folder, "3", "revoked again", DONE + timedelta(days=2))
    ev.mark(folder, "1", "deleted again", DONE + timedelta(days=2))


def test_a_provider_without_logs_after_its_marks_is_a_gap(folder: Path, tmp_path: Path) -> None:
    _mark_all(folder)
    logs = _after(tmp_path, [_signin(AFTER, "198.51.100.23")])[:1]  # Entra only
    s = ev.status(folder, si.load(logs), ss.read_people(FIX / "users.json"))
    assert not s["over"]
    assert any(g.startswith("no github-audit logs") for g in s["gaps"])
    early = _after(tmp_path, [_signin("2026-11-25T00:00:00Z", "198.51.100.23")])
    s = ev.status(folder, si.load(early), ss.read_people(FIX / "users.json"))
    assert any("before the last mark" in g for g in s["gaps"])


def test_the_commands(folder: Path, tmp_path: Path) -> None:
    run = CliRunner().invoke
    assert run(app, ["sessions", "plan", "--dir", str(folder)]).exit_code == 0
    out = run(app, ["sessions", "mark", "2", "--reason", "x", "--dir", str(folder)])
    assert out.exit_code == EXIT_ERROR
    assert "still open" in out.output
    out = run(app, ["sessions", "status", "--dir", str(folder)])
    assert out.exit_code == EXIT_OUTBREAK_OPEN
    for s in ev.read(folder)["steps"]:
        at = (DONE + timedelta(minutes=int(s["id"]))).isoformat()
        args = ["sessions", "mark", s["id"], "--reason", "done (fake)", "--at", at]
        assert run(app, [*args, "--dir", str(folder)]).exit_code == 0
    logs = [str(p) for p in _after(tmp_path, [_signin(AFTER, "198.51.100.23")])]
    args = ["sessions", "status", *logs, "--dir", str(folder), "--users", str(FIX / "users.json")]
    out = run(app, args)
    assert out.exit_code == 0, out.output
    assert "Over:" in out.output
