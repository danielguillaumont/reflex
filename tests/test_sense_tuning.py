"""v0.3 H4 tuning rules (docs/results-v0.3.md, "What was tuned"), one at a time."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta

import pytest

from reflex_responder.models import Event, Result, Severity
from reflex_responder.sense import detectors as d
from reflex_responder.sense.baseline import Baseline, build

T0 = datetime(2026, 12, 11, 9, tzinfo=UTC)
KEY = "AKIA" + "000000077EXAMPLE"  # fake, labelled
WHO = "arn:aws:iam::111111111111:user/ci-deployer"
CLI = "aws-cli/2.17.0 Python/3.12.6 Windows/11 exe/AMD64"
BOT = "Boto3/1.35.0 md/Botocore#1.35.0 ua/2.0 os/linux"


def _ev(
    t: datetime,
    action: str,
    ip: str,
    agent: str = BOT,
    result: Result = Result.SUCCESS,
) -> Event:
    return Event(
        time=t,
        source="cloudtrail",
        action=action,
        ip=ip,
        user_agent=agent,
        credential_id=KEY,
        principal=WHO,
        result=result,
        raw_ref=f"{t.isoformat()}-{action}-{ip}",
    )


def _learned(
    ips: list[str], actions: tuple[str, ...] = ("s3:PutObject",), agent: str = BOT
) -> Baseline:
    old = [
        _ev(T0 - timedelta(days=2, minutes=n), actions[n % len(actions)], ip, agent)
        for n, ip in enumerate(ips)
    ]
    return build(old, until=T0)


def _burst(
    ip: str,
    actions: tuple[str, ...] = ("s3:PutObject",),
    denied: int = 0,
    n: int = 12,
    agent: str = BOT,
) -> list[Event]:
    return [
        _ev(
            T0 + timedelta(seconds=i),
            actions[i % len(actions)],
            ip,
            agent,
            Result.DENIED if i < denied else Result.SUCCESS,
        )
        for i in range(n)
    ]


POOL = [f"198.51.100.{130 + i}" for i in range(d.ROAMER_NETWORKS)]


# -- Roaming credentials ----------------------------------------------------------------------


def test_a_roaming_credential_doing_its_usual_work_elsewhere_is_quiet() -> None:
    assert d.new_place_burst(_burst("198.51.100.170"), _learned(POOL)) == []


def test_a_fixed_credential_from_a_new_place_still_alerts_at_medium() -> None:
    [s] = d.new_place_burst(_burst("198.51.100.170"), _learned(POOL[:2]))
    assert s.severity == Severity.MEDIUM


@pytest.mark.parametrize(
    ("burst", "why"),
    [
        (_burst("203.0.113.9", ("s3:PutObject", "iam:ListUsers")), "new service(s) iam"),
        (_burst("203.0.113.9", denied=4), "4 denied"),
        (_burst("203.0.113.9", agent="python-requests/2.32"), "new user agent"),
    ],
)
def test_a_roaming_credential_doing_something_new_still_alerts(
    burst: list[Event], why: str
) -> None:
    [s] = d.new_place_burst(burst, _learned(POOL))
    assert why in s.reason


# -- Burst severity ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("burst", "severity"),
    [
        (_burst("203.0.113.9"), Severity.MEDIUM),
        (_burst("203.0.113.9", ("s3:PutObject", "iam:ListUsers")), Severity.HIGH),
        (_burst("203.0.113.9", denied=2, n=8), Severity.MEDIUM),  # 2 of 8: the odd denial
        (_burst("203.0.113.9", denied=3, n=15), Severity.MEDIUM),  # 3 of 15: under a quarter
        (_burst("203.0.113.9", denied=4, n=15), Severity.HIGH),
    ],
)
def test_burst_severity(burst: list[Event], severity: Severity) -> None:
    [s] = d.new_place_burst(burst, _learned(["198.51.100.10"]))
    assert s.severity == severity


# -- AI-spend severity ------------------------------------------------------------------------


def test_agent_family_ignores_versions() -> None:
    assert d.agent_family(CLI) == "aws-cli Python Windows exe"
    assert d.agent_family("aws-cli/2.22.0 Python/3.12.9 Windows/10 exe/AMD64") == d.agent_family(
        CLI
    )
    assert d.agent_family(BOT) != d.agent_family(CLI)


def _ai(ip: str, agent: str, extra: tuple[tuple[str, Result], ...] = ()) -> list[Event]:
    calls = [("bedrock:ListFoundationModels", Result.SUCCESS), *extra]
    calls += [("bedrock:InvokeModel", Result.SUCCESS)] * 3
    return [
        _ev(T0 + timedelta(minutes=i), action, ip, agent, result)
        for i, (action, result) in enumerate(calls)
    ]


HOME = "198.51.100.200"


@pytest.mark.parametrize(
    ("events", "severity"),
    [
        # The owner trying Bedrock after a CLI upgrade, from home: known network.
        (_ai(HOME, "aws-cli/2.22.0 Python/3.12.6 Windows/11 exe/AMD64"), Severity.MEDIUM),
        # From a new network, but with its usual tooling.
        (_ai("198.51.100.201", CLI), Severity.MEDIUM),
        # New network and new tooling.
        (_ai("203.0.113.9", BOT), Severity.HIGH),
        # Signs of abuse, even from home with its own tool.
        (
            _ai(HOME, CLI, (("bedrock:GetModelInvocationLoggingConfiguration", Result.SUCCESS),)),
            Severity.HIGH,
        ),
        (_ai(HOME, CLI, (("bedrock:PutUseCaseForModelAccess", Result.SUCCESS),)), Severity.HIGH),
        (_ai(HOME, CLI, (("bedrock:InvokeModel", Result.ERROR),)), Severity.HIGH),
        (
            _ai(
                HOME, CLI, (("bedrock:DeleteModelInvocationLoggingConfiguration", Result.SUCCESS),)
            ),
            Severity.CRITICAL,
        ),
    ],
)
def test_ai_spend_severity(events: list[Event], severity: Severity) -> None:
    baseline = _learned([HOME, "198.51.100.10"], ("s3:GetObject", "sts:GetCallerIdentity"), CLI)
    [s] = d.ai_spend(events, baseline)
    assert s.severity == severity
    if severity == Severity.MEDIUM:
        assert "no sign of abuse" in s.reason
