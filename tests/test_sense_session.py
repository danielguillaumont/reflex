"""v0.2 S3: RFX-S-004 session used from elsewhere, and issuance tracking."""

from __future__ import annotations

import json
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

from reflex_responder.models import Event
from reflex_responder.sense import detectors as d
from reflex_responder.sense.logs import Issuance, issuance, load
from reflex_responder.sense.run import detect, run
from tests import aws_burst, sense_logs
from tests import aws_fixture as fx

ROOT = Path(__file__).resolve().parents[1]
SENSE = ROOT / "fixtures" / "sense"
DAY = timedelta(hours=24)


def _session_run() -> Any:
    return run([SENSE / sense_logs.SESSION_LOG], window=DAY)


def test_replayed_ci_session_is_caught_at_the_first_foreign_call() -> None:
    result = _session_run()
    [signal] = d.session_elsewhere(result.window, result.issued)
    assert signal.detector == d.SESSION
    assert signal.credential == sense_logs.CI_SESSION
    assert signal.networks == [sense_logs.THIEF_IP]
    assert signal.time == sense_logs.ISSUED_AT + timedelta(minutes=41)
    assert "AssumeRoleWithWebIdentity" in signal.reason
    assert sense_logs.CI_ROLE in signal.reason
    assert sense_logs.RUNNER_IP in signal.reason


def test_the_pipelines_own_fast_calls_are_not_a_burst() -> None:
    result = _session_run()
    assert d.new_place_burst(result.window, result.baseline, result.issued) == []
    # Without knowing where the session was issued, the same run would look like a burst.
    assert len(d.new_place_burst(result.window, result.baseline, {})) == 1


def test_only_the_session_signal_fires_on_the_session_log() -> None:
    signals = detect(_session_run())
    assert [(s.detector, s.credential) for s in signals] == [(d.SESSION, sense_logs.CI_SESSION)]


def test_web_identity_issuance_has_no_parent_key() -> None:
    result = _session_run()
    made = result.issued[sense_logs.CI_SESSION]
    assert (made.parent, made.ip, made.op) == (
        None,
        sense_logs.RUNNER_IP,
        "AssumeRoleWithWebIdentity",
    )
    # The issuing call itself names no access key, so it isn't an event of any credential.
    assert all(e.action != "sts:AssumeRoleWithWebIdentity" for e in result.window)


def test_burst_issuance_links_children_to_their_parent() -> None:
    log = load(SENSE / sense_logs.AWS_FILE)
    by_child = {i.child: i for i in log.issued}
    assert by_child[aws_burst.CHILD_KEY].parent == fx.KEY
    assert by_child[aws_burst.CHILD_KEY].op == "CreateAccessKey"
    assert by_child[aws_burst.SESSION_KEY].parent == fx.KEY
    assert by_child[aws_burst.SESSION_KEY].role_arn == fx.OPS_ROLE


def test_the_bursts_own_session_stays_on_the_attackers_network() -> None:
    result = run([SENSE / sense_logs.AWS_FILE], window=DAY)
    assert d.session_elsewhere(result.window, result.issued) == []


def _ts() -> datetime:
    return datetime(2026, 12, 11, 8, tzinfo=UTC)


def _issued(ip: str) -> dict[str, Issuance]:
    return {"ASIAEXAMPLE": Issuance("ASIAEXAMPLE", None, "AssumeRole", _ts(), ip)}


def _use(ip: str, cred: str = "ASIAEXAMPLE") -> list[Event]:
    t = datetime(2026, 12, 11, 9, tzinfo=UTC)
    return [Event(time=t, source="cloudtrail", action="s3:ListBuckets", ip=ip, credential_id=cred)]


def test_sessions_issued_to_an_aws_service_are_not_compared() -> None:
    assert d.session_elsewhere(_use("203.0.113.5"), _issued("ec2.amazonaws.com")) == []


def test_calls_made_through_an_aws_service_are_not_counted() -> None:
    assert d.session_elsewhere(_use("s3.amazonaws.com"), _issued("198.51.100.30")) == []


def test_long_term_keys_never_raise_the_session_signal() -> None:
    issued = {"AKIAEXAMPLE": Issuance("AKIAEXAMPLE", None, "CreateAccessKey", _ts(), "1.1.1.1")}
    assert d.session_elsewhere(_use("203.0.113.5", "AKIAEXAMPLE"), issued) == []


def test_failed_issuing_calls_create_nothing() -> None:
    raw: dict[str, Any] = json.loads(json.dumps(sense_logs.session_records()["Records"][0]))
    assert issuance(raw) is not None
    raw["errorCode"] = "AccessDenied"
    assert issuance(raw) is None
