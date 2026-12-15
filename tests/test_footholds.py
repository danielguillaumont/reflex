"""v3.0 C3: footholds. Access a leaked credential leaves behind alerts, becomes a Tier 2 ask,
and stays on the debt page until someone marks it done (BUILD_PLAN 23).

Every record is fake: account 111111111111, documentation addresses, keys that can't work.
"""

from __future__ import annotations

import json
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import pytest
from typer.testing import CliRunner

from reflex_responder import cli
from reflex_responder.heal.debt import DebtKind, gather
from reflex_responder.models import Event, Severity
from reflex_responder.react.state import Ask, State
from reflex_responder.sense import detectors as d
from reflex_responder.sense.baseline import build
from reflex_responder.sense.logs import from_records
from tests import aws_fixture as fx
from tests.test_blindspots import ATTACKER, T0, _ct

EXAMPLE = Path(cli.__file__).parent / "react" / "example.yaml"


def _holds(records: list[dict[str, Any]], before: list[Event] | None = None) -> list[Any]:
    f = from_records("ct", records)
    window = [e for e in f.events if e.credential_id]
    return d.footholds(f.footholds, window, build(before or [], until=T0))


@pytest.mark.parametrize(
    ("op", "params", "target"),
    [
        ("iam:CreateUser", {"userName": "svc-backup"}, "svc-backup"),
        ("iam:CreateLoginProfile", {"userName": "dana"}, "dana"),
        ("iam:UpdateAssumeRolePolicy", {"roleName": "ci-deploy"}, "ci-deploy"),
        ("iam:CreateOpenIDConnectProvider", {"url": "https://203.0.113.9"}, "https://203.0.113.9"),
        ("rolesanywhere:CreateTrustAnchor", {"name": "anchor"}, "anchor"),
        ("kms:CreateGrant", {"keyId": "fake-key-1"}, "fake-key-1"),
        ("sso:CreateAccountAssignment", {"targetId": fx.ACCOUNT}, fx.ACCOUNT),
        ("lambda:AddPermission20150331v2", {"functionName": "fn"}, "fn"),
        (
            "ec2:ModifyInstanceAttribute",
            {"instanceId": "i-0f", "disableApiTermination": {"value": True}},
            "i-0f",
        ),
    ],
)
def test_each_aws_foothold_alerts(op: str, params: dict[str, Any], target: str) -> None:
    [s] = _holds([_ct(op, **params)])
    assert (s.detector, s.credential) == (d.FOOTHOLD, fx.KEY)
    assert s.severity is Severity.HIGH  # a credential with no history
    assert f"({target})" in s.reason
    assert "needs removing by a person" in s.reason


def test_what_isnt_a_foothold_is_ignored() -> None:
    records = [
        _ct(
            "ec2:ModifyInstanceAttribute",
            1,
            instanceId="i-0f",
            disableApiTermination={"value": False},
        ),
        _ct("iam:ListUsers", 2),
    ]
    denied = _ct("iam:CreateUser", 3, userName="svc-backup")
    denied["errorCode"] = "AccessDenied"
    assert _holds([*records, denied]) == []


def _seen(n: int, action: str, ip: str) -> Event:
    return Event(
        time=T0 - timedelta(days=n),
        source="cloudtrail",
        action=action,
        credential_id=fx.KEY,
        principal=fx.USER_ARN,
        ip=ip,
    )


def test_habit_is_medium_and_a_new_place_is_critical() -> None:
    before = [_seen(n, "iam:ListUsers", ATTACKER) for n in (2, 3, 4)]
    [s] = _holds([_ct("iam:CreateUser", userName="svc-ci")], before)
    assert s.severity is Severity.MEDIUM
    assert "confirm with its owner" in s.reason
    elsewhere = [_seen(n, "iam:ListUsers", "198.51.100.7") for n in (2, 3, 4)]
    [s] = _holds([_ct("iam:CreateUser", userName="svc-ci")], elsewhere)
    assert s.severity is Severity.CRITICAL


def test_burn_and_rotate_is_critical() -> None:
    before = [_seen(n, "iam:ListUsers", ATTACKER) for n in (2, 3, 4)]
    records = [
        _ct("iam:CreateUser", 0, userName="tmp-7f"),
        _ct("iam:DeleteUser", 600, userName="tmp-7f"),
    ]
    [s] = _holds(records, before)
    assert s.severity is Severity.CRITICAL
    assert "burn and rotate" in s.reason
    assert "tmp-7f (10 min)" in s.reason
    late = [
        _ct("iam:CreateUser", 0, userName="tmp-7f"),
        _ct("iam:DeleteUser", 4000, userName="tmp-7f"),
    ]
    [s] = _holds(late, before)
    assert "burn and rotate" not in s.reason


def _audit(
    activity: str, *, app: str | None = "00000000-0000-4000-8000-0000000000a1"
) -> dict[str, Any]:
    return {
        "id": "Directory_fake_1",
        "category": "ApplicationManagement",
        "activityDisplayName": activity,
        "activityDateTime": T0.isoformat().replace("+00:00", "Z"),
        "result": "success",
        "initiatedBy": {"app": {"appId": app, "displayName": "fake-app"}} if app else {"user": {}},
        "targetResources": [{"id": "sp-1", "displayName": "Graph API (fake)"}],
    }


def test_entra_footholds_made_by_an_app() -> None:
    f = from_records("audit", [_audit("Add app role assignment to service principal")])
    [hold] = f.footholds
    assert (hold.provider, hold.what) == ("entra", "granted an app role")
    [s] = d.footholds(f.footholds, [], build([], until=T0))
    assert s.source == "entra:directoryAudits"
    [child] = [m for m in f.made if m.kind == "entra-foothold"]
    assert child.parent == "00000000-0000-4000-8000-0000000000a1"
    assert from_records("audit", [_audit("Consent to application", app=None)]).footholds == []


def test_github_footholds() -> None:
    e = Event(
        time=T0,
        source="github:audit-log",
        action="github:org.register_self_hosted_runner",
        credential_id="hashed-token-fake",
        principal="dana-dev",
        target="reflex-lab",
    )
    [s] = d.footholds([d_hold for d_hold in [_gh_hold(e)] if d_hold], [e], build([], until=T0))
    assert "registered a self-hosted runner" in s.reason


def _gh_hold(e: Event) -> Any:
    from reflex_responder.sense.logs import github_foothold_signal

    return github_foothold_signal(e)


def test_a_foothold_is_a_lineage_ask_and_a_debt_item(tmp_path: Path) -> None:
    """The burst fixture's second key creates an IAM user. React asks a human to remove it,
    the ask is a debt item until `reflex done`, and the ledger records both."""
    from tests import sense_logs
    from tests.test_sense_gate import SENSE

    rules = tmp_path / "react.yaml"
    rules.write_text(EXAMPLE.read_text("utf-8"), encoding="utf-8")
    state = tmp_path / "state"
    out = CliRunner().invoke(
        cli.app,
        ["react", "--policy", str(rules), "--state", str(state), str(SENSE / sense_logs.AWS_FILE),
         "--out", str(tmp_path / "out")],
    )  # fmt: skip
    assert out.exit_code == 0, out.output
    assert "Needs a human: aws.remove_foothold on iam:CreateUs" in out.output
    [ask] = [k for k in State(state).asks.values() if k.action == "aws.remove_foothold"]
    assert ask.command is not None
    assert "Review and remove iam:CreateUser:svc-backup" in ask.command
    assert f"when done: reflex done {ask.id}" in out.output

    debt = gather(now=datetime.now(UTC), state=state)
    [item] = [
        i for i in debt.items if i.kind is DebtKind.ASK_OPEN and i.credential == ask.credential
    ]
    assert f"reflex done {ask.id}" in item.detail

    again = CliRunner().invoke(
        cli.app,
        ["react", "--policy", str(rules), "--state", str(state), str(SENSE / sense_logs.AWS_FILE),
         "--out", str(tmp_path / "out2")],
    )  # fmt: skip
    assert again.exit_code == 0
    assert len([k for k in State(state).asks.values() if k.action == "aws.remove_foothold"]) == 1

    done = CliRunner().invoke(
        cli.app, ["done", ask.id, "--reason", "deleted svc-backup", "--state", str(state)]
    )
    assert done.exit_code == 0, done.output
    debt = gather(now=datetime.now(UTC), state=state)
    assert not [i for i in debt.items if i.credential == ask.credential]
    events = [json.loads(x)["op"] for x in (state / "ledger.jsonl").read_text().splitlines()]
    assert "asked" in events
    assert "ask_done" in events
    twice = CliRunner().invoke(cli.app, ["done", ask.id, "--reason", "x", "--state", str(state)])
    assert twice.exit_code != 0


def test_an_ask_records_once(tmp_path: Path) -> None:
    k = Ask(
        id="RFX-K-0000000000",
        decision="RFX-D-0000000000",
        alert="RFX-A-0000000000",
        policy="p",
        action="aws.remove_foothold",
        credential="iam:CreateUser:x",
        asked_at=T0,
    )
    st = State(tmp_path / "state")
    assert st.ask(k, T0)
    assert not st.ask(k, T0)
