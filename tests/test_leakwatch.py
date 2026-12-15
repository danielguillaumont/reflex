"""A2, leak watch (BUILD_PLAN 22.2, goal 2): RFX-S-007 fires on a provider's exposure report,
before anyone uses the credential, and the example policy acts on it at once."""

from __future__ import annotations

import json
import random
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import pytest
from typer.testing import CliRunner

from reflex_responder.cli import app
from reflex_responder.corpus.org import fake_github_token
from reflex_responder.intake import github_hashed_token
from reflex_responder.react.queue import enqueue
from reflex_responder.react.state import State
from reflex_responder.sense.alerts import group
from reflex_responder.sense.baseline import build
from reflex_responder.sense.detectors import reported_exposed
from reflex_responder.sense.inputs import load_leaks
from reflex_responder.sense.logs import Exposure, from_records, quarantined
from reflex_responder.shadow.engine import decide
from reflex_responder.shadow.policy import Policy
from reflex_responder.shadow.policy import load as load_policy
from tests import aws_fixture as fx

ROOT = Path(__file__).resolve().parents[1]
SENSE = ROOT / "fixtures" / "sense"
BURST = SENSE / "burst-aws.cloudtrail.json"
EXAMPLE = ROOT / "src" / "reflex_responder" / "react" / "example.yaml"
REPORTED = datetime(2026, 12, 11, 10, 0, 10, tzinfo=UTC)  # before the burst at 10:09
TOKEN = fake_github_token(random.Random("leakwatch"))  # fake: random, can't work


def _alert(**over: Any) -> dict[str, Any]:
    a: dict[str, Any] = {
        "number": 42,
        "created_at": "2026-12-11T10:00:10Z",
        "state": "open",
        "resolution": None,
        "secret_type": "aws_access_key_id",
        "secret": fx.KEY,
        "publicly_leaked": True,
        "repository": {"full_name": "example-org/app", "private": False},
    }
    a.update(over)
    return a


def _health(**detail: Any) -> dict[str, Any]:
    d: dict[str, Any] = {
        "eventTypeCode": "AWS_RISK_CREDENTIALS_EXPOSED",
        "service": "RISK",
        "startTime": "Fri, 11 Dec 2026 10:00:10 GMT",
        "eventMetadata": {"publicKey": fx.KEY, "userName": fx.USER, "accountId": fx.ACCOUNT},
    }
    d.update(detail)
    return {
        "source": "aws.health",
        "detail-type": "AWS Health Event",
        "account": fx.ACCOUNT,
        "time": "2026-12-11T10:00:10Z",
        "resources": [],
        "detail": d,
    }


def _write(tmp_path: Path, name: str, data: Any) -> Path:
    path = tmp_path / name
    path.write_text(json.dumps(data), encoding="utf-8")
    return path


# -- Reading the reports -------------------------------------------------------------------------


def test_a_public_github_alert_is_a_leak_and_an_exposure(tmp_path: Path) -> None:
    report = load_leaks([_write(tmp_path, "alerts.json", [_alert()])])
    [leak] = report.leaks
    assert (leak.credential, leak.scanner) == (fx.KEY, "GitHub secret scanning")
    [x] = report.exposures
    assert (x.credential, x.at) == (fx.KEY, REPORTED)


def test_a_private_alert_is_only_a_leak(tmp_path: Path) -> None:
    alert = _alert(publicly_leaked=False, repository={"full_name": "o/r", "private": True})
    report = load_leaks([_write(tmp_path, "alerts.json", [alert])])
    assert len(report.leaks) == 1
    assert report.exposures == []


def test_resolved_and_hidden_alerts_are_skipped(tmp_path: Path) -> None:
    alerts = [_alert(state="resolved", resolution="revoked"), _alert(secret=None)]
    report = load_leaks([_write(tmp_path, "alerts.json", alerts)])
    assert (report.leaks, report.exposures, report.resolved, report.unmatchable) == ([], [], 1, 1)


def test_a_github_token_in_an_alert_is_kept_only_as_its_hash(tmp_path: Path) -> None:
    alert = _alert(secret_type="github_personal_access_token", secret=TOKEN)
    report = load_leaks([_write(tmp_path, "alerts.json", [alert])])
    assert report.exposures[0].credential == github_hashed_token(TOKEN)
    assert TOKEN not in repr(report)


def test_aws_health_names_the_key(tmp_path: Path) -> None:
    [x] = load_leaks([_write(tmp_path, "health.json", [_health()])]).exposures
    assert (x.credential, x.principal, x.at) == (fx.KEY, fx.USER_ARN, REPORTED)
    assert x.by == "AWS Health (AWS_RISK_CREDENTIALS_EXPOSED)"


def test_aws_health_key_from_affected_entities(tmp_path: Path) -> None:
    event = _health(eventMetadata={}, affectedEntities=[{"entityValue": fx.KEY}])
    [x] = load_leaks([_write(tmp_path, "health.json", [event])]).exposures
    assert x.credential == fx.KEY


def test_other_health_events_are_not_exposures(tmp_path: Path) -> None:
    report = load_leaks([_write(tmp_path, "health.json", [_health(eventTypeCode="AWS_EC2_X")])])
    assert report.exposures == []
    assert report.unmatchable == 1


def _attach(
    policy: str = "arn:aws:iam::aws:policy/AWSCompromisedKeyQuarantineV3",
) -> dict[str, Any]:
    return {
        "eventTime": "2026-12-11T10:00:10Z",
        "eventSource": "iam.amazonaws.com",
        "eventName": "AttachUserPolicy",
        "awsRegion": "us-east-1",
        "eventID": "00000000-0000-4000-8000-00000000a7a1",
        "recipientAccountId": fx.ACCOUNT,
        "userIdentity": {"type": "AWSService", "invokedBy": "iam.amazonaws.com"},
        "requestParameters": {"userName": fx.USER, "policyArn": policy},
        "responseElements": None,
    }


def test_the_quarantine_policy_in_cloudtrail_is_an_exposure() -> None:
    x = quarantined(_attach())
    assert x is not None
    assert (x.credential, x.principal, x.at) == (None, fx.USER_ARN, REPORTED)
    assert "AWSCompromisedKeyQuarantineV3" in x.by
    assert quarantined(_attach("arn:aws:iam::aws:policy/ReadOnlyAccess")) is None
    assert from_records("ct", [_attach()]).exposures == [x]


# -- The detector ----------------------------------------------------------------------------


def test_it_fires_on_the_report_with_no_use_at_all() -> None:
    x = Exposure(fx.KEY, None, REPORTED, "AWS Health")
    [s] = reported_exposed([], build([], until=REPORTED), [x])
    assert (s.detector, s.credential, s.time, s.source) == (
        "RFX-S-007",
        fx.KEY,
        REPORTED,
        "cloudtrail",
    )
    assert s.evidence == []
    assert s.exposed_at == REPORTED


def test_a_report_naming_a_user_covers_the_users_keys() -> None:
    events = from_records("burst", json.loads(BURST.read_text("utf-8"))["Records"]).events
    x = Exposure(None, fx.USER_ARN, REPORTED, "AWS (quarantine policy)")
    signals = reported_exposed(events, build([], until=REPORTED), [x])
    assert fx.KEY in {s.credential for s in signals}


def test_several_reports_make_one_signal_from_the_first() -> None:
    xs = [
        Exposure(fx.KEY, None, REPORTED + timedelta(seconds=30), "AWS Health"),
        Exposure(fx.KEY, None, REPORTED, "GitHub secret scanning", "example-org/app"),
    ]
    [s] = reported_exposed([], build([], until=REPORTED), xs)
    assert s.time == REPORTED
    assert "GitHub secret scanning reported" in s.reason
    assert "also AWS Health" in s.reason


def test_reports_before_the_window_are_ignored() -> None:
    x = Exposure(fx.KEY, None, REPORTED, "AWS Health")
    since = REPORTED + timedelta(minutes=1)
    assert reported_exposed([], build([], until=since), [x], since=since) == []


# -- The policy: at once ----------------------------------------------------------------------


def test_the_example_policy_acts_at_once(tmp_path: Path) -> None:
    rules = load_policy(EXAMPLE, today=REPORTED.date())
    x = Exposure(fx.KEY, fx.USER_ARN, REPORTED, "AWS Health")
    signals = reported_exposed([], build([], until=REPORTED), [x])
    for s in signals:
        s.principal = fx.USER_ARN
    [d] = decide(group(signals), rules, build([], until=REPORTED))
    assert (d.action, d.outcome, d.policy) == (
        "aws.deactivate_access_key",
        "would_act",
        "aws-key-reported-exposed",
    )
    assert d.lands_at == d.fires_at
    [a] = enqueue([d], rules, State(tmp_path / "state"), now=REPORTED)
    assert a.due_at == REPORTED


def test_a_rules_window_has_the_same_limit() -> None:
    raw = {
        "version": 1,
        "mode": "shadow",
        "policies": [
            {
                "name": "x",
                "when": {"detectors": ["RFX-S-007"], "provider": "aws"},
                "do": "aws.deactivate_access_key",
                "ratify_window": "2d",
            }
        ],
    }
    with pytest.raises(ValueError, match="24h"):
        Policy.model_validate(raw)


# -- End to end, and nothing raw kept ---------------------------------------------------------


def test_sense_raises_rfx_s_007_from_an_alert_and_keeps_no_secret(tmp_path: Path) -> None:
    alert = _alert(secret_type="github_personal_access_token", secret=TOKEN)
    leaks = _write(tmp_path, "alerts.json", [_alert(), alert])
    out = tmp_path / "out"
    result = CliRunner().invoke(
        app, ["sense", str(BURST), "--leaks", str(leaks), "--out", str(out)]
    )
    assert result.exit_code == 5, result.output
    assert "RFX-S-007" in result.output
    assert TOKEN not in result.output
    for path in out.rglob("*"):
        if path.is_file():
            assert TOKEN not in path.read_text(encoding="utf-8"), path.name


def _with_quarantine(tmp_path: Path) -> Path:
    records = json.loads(BURST.read_text("utf-8"))["Records"]
    return _write(tmp_path, "quarantined.cloudtrail.json", {"Records": [*records, _attach()]})


@pytest.mark.parametrize("source", ["github", "health", "cloudtrail"])
def test_each_source_raises_rfx_s_007(source: str, tmp_path: Path) -> None:
    logs, extra = BURST, []
    if source == "github":
        extra = ["--leaks", str(_write(tmp_path, "alerts.json", [_alert()]))]
    elif source == "health":
        extra = ["--leaks", str(_write(tmp_path, "health.json", [_health()]))]
    else:
        logs = _with_quarantine(tmp_path)
    out = tmp_path / "out"
    result = CliRunner().invoke(app, ["sense", str(logs), *extra, "--out", str(out)])
    assert result.exit_code == 5, result.output
    signals = [json.loads(x) for x in (out / "signals.jsonl").read_text("utf-8").splitlines()]
    exposed = {s["credential"] for s in signals if s["detector"] == "RFX-S-007"}
    # The quarantine policy names the user, not the key: every key of the user is covered.
    assert exposed == (
        {fx.KEY, "AKIA" + "000000002EXAMPLE"} if source == "cloudtrail" else {fx.KEY}
    )


def test_false_positive_alerts_are_skipped(tmp_path: Path) -> None:
    alert = _alert(state="resolved", resolution="false_positive")
    report = load_leaks([_write(tmp_path, "alerts.json", [alert])])
    assert (report.leaks, report.exposures, report.resolved) == ([], [], 1)
