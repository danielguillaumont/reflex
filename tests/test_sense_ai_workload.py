"""v0.2 S3: RFX-S-005 AI model spend and RFX-S-006 app signed in from a new network."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import pytest

from reflex_responder.models import Event, Result, Severity
from reflex_responder.sense import detectors as d
from reflex_responder.sense.baseline import Baseline, build
from reflex_responder.sense.run import detect, run
from tests import entra_burst, sense_logs

ROOT = Path(__file__).resolve().parents[1]
SENSE = ROOT / "fixtures" / "sense"
DAY = timedelta(hours=24)
T0 = datetime(2026, 12, 11, 6, tzinfo=UTC)


def _ev(action: str, n: int = 0, *, cred: str = "AKIAEXAMPLE", **kw: Any) -> Event:
    return Event(
        time=T0 + timedelta(minutes=n),
        source="cloudtrail",
        action=action,
        ip="203.0.113.5",
        credential_id=cred,
        raw_ref=f"r{n}{action}",
        **kw,
    )


def _history(*actions: str) -> Baseline:
    return build([_ev(a, -2000 + i) for i, a in enumerate(actions)], until=T0)


# -- RFX-S-005 AI model spend -----------------------------------------------------------------


def test_llmjacking_fixture_raises_only_the_ai_signal() -> None:
    signals = detect(run([SENSE / sense_logs.AI_LOG], window=DAY))
    [signal] = signals
    assert (signal.detector, signal.credential) == (d.AI_SPEND, sense_logs.AI_KEY)
    assert signal.severity is Severity.HIGH
    assert signal.networks == [sense_logs.AI_IP]
    assert "5 calls to invoke a model (1 failed)" in signal.reason
    assert "CreateFoundationModelAgreement" in signal.reason
    assert "no Bedrock use in its 7 earlier calls" in signal.reason


def test_stream_completion_records_are_not_counted_as_calls() -> None:
    result = run([SENSE / sense_logs.AI_LOG], window=DAY)
    streams = [e for e in result.window if e.action == "bedrock:InvokeModelWithResponseStream"]
    assert len(streams) == 4
    assert all(e.ip == sense_logs.AI_IP for e in streams)


def test_a_credential_that_already_uses_bedrock_is_left_alone() -> None:
    learned = _history("bedrock:InvokeModel")
    assert d.ai_spend([_ev("bedrock:Converse", 1)], learned) == []


@pytest.mark.parametrize(
    "actions",
    [
        ["bedrock:Converse"],
        ["bedrock-mantle:CreateInference"],
        ["bedrock:PutUseCaseForModelAccess"],
        ["bedrock:ListFoundationModels", "bedrock:GetModelInvocationLoggingConfiguration"],
    ],
)
def test_each_way_in_is_enough(actions: list[str]) -> None:
    evs = [_ev(a, i) for i, a in enumerate(actions)]
    [signal] = d.ai_spend(evs, _history("s3:ListBuckets"))
    assert signal.detector == d.AI_SPEND


def test_a_single_look_around_is_not_a_signal() -> None:
    evs = [_ev("bedrock:ListFoundationModels"), _ev("bedrock:ListFoundationModels", 1)]
    assert d.ai_spend(evs, _history("s3:ListBuckets")) == []


def test_turning_off_prompt_logging_is_critical() -> None:
    evs = [_ev("bedrock:DeleteModelInvocationLoggingConfiguration")]
    [signal] = d.ai_spend(evs, Baseline())
    assert signal.severity is Severity.CRITICAL
    assert "no history in these logs" in signal.reason


def test_failed_probes_are_counted() -> None:
    evs = [_ev("bedrock:InvokeModel", i, result=Result.ERROR) for i in range(3)]
    [signal] = d.ai_spend(evs, Baseline())
    assert "3 calls to invoke a model (3 failed)" in signal.reason


# -- RFX-S-006 App signed in from a new network -----------------------------------------------


def test_entra_fixture_flags_the_leaked_secret() -> None:
    result = run([SENSE / sense_logs.ENTRA_FILE], window=DAY)
    [signal] = d.workload_new_network(result.window, result.baseline)
    assert signal.credential == entra_burst.KEY_ID
    assert signal.severity is Severity.MEDIUM
    assert "never seen in its 5 earlier sign-ins" in signal.reason


def _signin(n: int, ip: str, cred: str = "key-1") -> Event:
    return Event(
        time=T0 + timedelta(hours=n),
        source="entra:signIns",
        action="entra:signIns",
        ip=ip,
        credential_id=cred,
        raw_ref=f"s{n}{ip}",
    )


def test_a_new_secret_has_too_little_history_to_judge() -> None:
    learned = build([_signin(-30, "198.51.100.30"), _signin(-20, "198.51.100.30")], until=T0)
    assert d.workload_new_network([_signin(1, "203.0.113.9")], learned) == []


def test_known_networks_are_quiet() -> None:
    learned = build([_signin(-30 + i, "198.51.100.30") for i in range(3)], until=T0)
    assert d.workload_new_network([_signin(1, "198.51.100.30")], learned) == []
    assert len(d.workload_new_network([_signin(1, "203.0.113.9")], learned)) == 1


def test_aws_keys_are_out_of_scope() -> None:
    learned = _history("s3:ListBuckets", "s3:ListBuckets", "s3:ListBuckets")
    evs = [
        Event(
            time=T0,
            source="cloudtrail",
            action="s3:ListBuckets",
            ip="203.0.113.250",
            credential_id="AKIAEXAMPLE",
        )
    ]
    assert d.workload_new_network(evs, learned) == []
