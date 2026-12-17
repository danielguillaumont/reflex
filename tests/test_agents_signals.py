"""v7.0 G3: an agent started by an outsider (RFX-S-017) and a secret harvest (RFX-S-018),
BUILD_PLAN 27.2 goal 3. Synthetic logs: every key, account and address is fake."""

from __future__ import annotations

import json
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import pytest
from typer.testing import CliRunner

from reflex_responder.agents import inventory as ai
from reflex_responder.agents.scope import read_members
from reflex_responder.cli import EXIT_SIGNALS, app
from reflex_responder.models import Severity
from reflex_responder.outbreak.plan import read_reach
from reflex_responder.outbreak.scope import read_inventory
from reflex_responder.sense import detectors as d
from reflex_responder.sense.logs import load
from reflex_responder.sense.run import detect, run
from reflex_responder.shadow.policy import load as load_policy

ROOT = Path(__file__).resolve().parents[1]
FIX = ROOT / "fixtures" / "agents" / "example"
BENIGN = sorted((ROOT / "fixtures" / "sense" / "benign").glob("*.json"))
ACCOUNT = "111111111111"
KEY = "AKIA" + "000000091EXAMPLE"  # fake, labelled: the review agent's key
SERVICE = "AKIA" + "000000093EXAMPLE"  # fake, labelled: a service that reads its secrets daily
SINCE = datetime(2026, 12, 14, tzinfo=UTC)
T0 = datetime(2026, 12, 14, 9, 30, tzinfo=UTC)
runner = CliRunner()


@pytest.fixture(scope="module")
def agents() -> dict[str, Any]:
    return ai.inventory(
        workflows=FIX / "workflows",
        markers=ai.read_markers(FIX / "agents.yaml"),
        inv=read_inventory(FIX / "inventory.yaml"),
        reach=read_reach(FIX / "reach.yaml"),
    )


def _ct(n: int, t: datetime, key: str, op: str, ip: str, **params: Any) -> dict[str, Any]:
    source = "ssm" if "Parameter" in op else "secretsmanager"
    return {
        "eventVersion": "1.11",
        "eventTime": t.strftime("%Y-%m-%dT%H:%M:%SZ"),
        "eventSource": f"{source}.amazonaws.com",
        "eventName": op,
        "awsRegion": "us-east-1",
        "sourceIPAddress": ip,
        "userAgent": "aws-cli/2.22.0",
        "eventID": f"00000000-0000-4000-9700-{n:012d}",
        "eventType": "AwsApiCall",
        "recipientAccountId": ACCOUNT,
        "userIdentity": {
            "type": "IAMUser",
            "arn": f"arn:aws:iam::{ACCOUNT}:user/review-bot",
            "accountId": ACCOUNT,
            "accessKeyId": key,
        },
        "requestParameters": params,
    }


def _logs(tmp: Path) -> Path:
    """Three days of a service reading the same six secrets every hour, one earlier read by
    the review key, then the review key harvesting twelve secrets in 40 minutes."""
    recs = []
    n = 0
    start = SINCE - timedelta(days=2)
    for h in range(72):
        for s in range(6):
            n += 1
            recs.append(
                _ct(
                    n,
                    start + timedelta(hours=h, minutes=s),
                    SERVICE,
                    "GetSecretValue",
                    "198.51.100.40",
                    secretId=f"prod/app/{s}",
                )
            )
    n += 1
    recs.append(_ct(n, SINCE - timedelta(hours=5), KEY, "GetSecretValue", "198.51.100.30",
                    secretId="ci/review-token"))  # fmt: skip
    names = [f"prod/db/{i}" for i in range(8)]
    for i, name in enumerate(names):
        n += 1
        recs.append(
            _ct(n, T0 + timedelta(minutes=5 * i), KEY, "GetSecretValue", "203.0.113.77",
                secretId=name)
        )  # fmt: skip
    n += 1
    recs.append(_ct(n, T0 + timedelta(minutes=41), KEY, "GetParameters", "203.0.113.77",
                    names=["/prod/a", "/prod/b"], withDecryption=True))  # fmt: skip
    n += 1
    recs.append(_ct(n, T0 + timedelta(minutes=42), KEY, "GetParametersByPath", "203.0.113.77",
                    path="/prod/api/", withDecryption=True))  # fmt: skip
    n += 1
    recs.append(_ct(n, T0 + timedelta(minutes=43), KEY, "GetParameter", "203.0.113.77",
                    name="/prod/plain", withDecryption=False))  # fmt: skip
    n += 1
    denied = _ct(n, T0 + timedelta(minutes=44), KEY, "GetSecretValue", "203.0.113.77",
                 secretId="prod/denied")  # fmt: skip
    denied["errorCode"] = "AccessDenied"
    recs.append(denied)
    path = tmp / "trail.json"
    path.write_text(json.dumps({"Records": recs}), encoding="utf-8")
    return path


def test_secret_reads_are_read_with_decryption_only(tmp_path: Path) -> None:
    f = load(_logs(tmp_path))
    mine = [r for r in f.secret_reads if r.credential == KEY and r.time >= T0]
    assert [r.action for r in mine] == ["secretsmanager:GetSecretValue"] * 8 + [
        "ssm:GetParameters",
        "ssm:GetParametersByPath",
    ]  # the plain GetParameter and the denied read are not reads of a value
    assert mine[-1].secrets == ("/prod/api/*",)


def test_a_harvest_is_critical_and_a_daily_reader_is_quiet(tmp_path: Path) -> None:
    signals = detect(run([_logs(tmp_path)], window=timedelta(days=1), since=SINCE))
    harvest = [s for s in signals if s.detector == d.SECRET_HARVEST]
    assert [s.credential for s in harvest] == [KEY]
    s = harvest[0]
    assert s.severity == Severity.CRITICAL  # 11 distinct secrets
    assert "11 secrets read within an hour" in s.reason
    assert "11 of them never read by this credential before" in s.reason
    assert s.time == T0 + timedelta(minutes=20)  # the fifth new secret
    assert s.networks == ["203.0.113.77"]


def test_harvest_thresholds() -> None:
    from reflex_responder.sense.logs import SecretRead

    def reads(names: list[str], cred: str = KEY, at: datetime = T0) -> list[SecretRead]:
        return [
            SecretRead(at + timedelta(minutes=i), cred, None, None, "x", (n,), f"r{i}")
            for i, n in enumerate(names)
        ]

    four = reads([f"s{i}" for i in range(4)])
    assert d.secret_harvest(four, since=SINCE) == []
    known = reads(["s0", "s1", "s2"], at=SINCE - timedelta(days=1))
    five = reads([f"s{i}" for i in range(5)])
    assert d.secret_harvest(known + five, since=SINCE) == []  # only 2 new
    six = reads([f"s{i}" for i in range(6)])
    got = d.secret_harvest(known + six, since=SINCE)
    assert [(s.severity, s.credential) for s in got] == [(Severity.HIGH, KEY)]
    slow = [
        SecretRead(T0 + timedelta(minutes=20 * i), KEY, None, None, "x", (f"s{i}",), None)
        for i in range(6)
    ]
    assert d.secret_harvest(slow, since=SINCE) == []  # 4 within any hour


def test_runs_read_from_the_rest_export() -> None:
    f = load(FIX / "runs.json")
    assert f.format == "github-runs"
    assert len(f.runs) == 7
    r = f.runs[0]
    assert (r.repo, r.path, r.event, r.actor) == (
        "example-org/api",
        ".github/workflows/review.yml",
        "pull_request_target",
        "drive-by-dev",
    )


def test_an_outsider_starting_an_injectable_agent(agents: dict[str, Any]) -> None:
    members = read_members(FIX / "members.json")
    signals = detect(
        run([FIX / "runs.json"], window=timedelta(days=1), since=SINCE),
        agents=agents,
        members=members,
    )
    got = {(s.credential, s.source, s.severity) for s in signals if s.detector == d.AGENT_RUN}
    review = "workflow:example-org/api/.github/workflows/review.yml#review"
    assist = "workflow:example-org/web/.github/workflows/assist.yml#assist"
    assert got == {
        (KEY, "aws:agent-run", Severity.HIGH),  # pull_request_target
        (review, "agent:run", Severity.HIGH),  # the model key, and a write token
        (assist, "agent:run", Severity.MEDIUM),  # an issue comment, a read token
    }
    # The member's run (9004), the gated triage agent (9003), the dispatch (9006), the push
    # (9007) and the run before the window (9005) raise nothing.
    evidence = {e for s in signals for e in s.evidence}
    assert evidence == {
        "github-run:example-org/api:9001",
        "github-run:example-org/web:9002",
    }
    assert not detect(run([FIX / "runs.json"], window=timedelta(days=1), since=SINCE))


def test_the_example_policy_contains_the_key_and_nothing_else(agents: dict[str, Any]) -> None:
    policy = load_policy(ROOT / "src" / "reflex_responder" / "react" / "example.yaml")
    signals = detect(
        run([FIX / "runs.json"], window=timedelta(days=1), since=SINCE),
        agents=agents,
        members=read_members(FIX / "members.json"),
    )
    acted = {(s.credential, r.do) for s in signals for r in policy.policies if r.matches(s)}
    assert acted == {(KEY, "aws.deactivate_access_key")}


def test_benign_logs_raise_neither() -> None:
    signals = detect(run(BENIGN, window=timedelta(days=2), since=SINCE))
    assert not [s for s in signals if s.detector in {d.AGENT_RUN, d.SECRET_HARVEST}]


def test_sense_cli(agents: dict[str, Any], tmp_path: Path) -> None:
    ai.write(agents, tmp_path / "agents")
    base = ["sense", str(FIX / "runs.json"), "--since", SINCE.isoformat()]
    r = runner.invoke(app, [*base, "--out", str(tmp_path / "a")])
    assert r.exit_code == 0, r.output
    assert "without --agents and --members" in r.output
    r = runner.invoke(
        app,
        [
            *base, "--out", str(tmp_path / "b"), "--agents", str(tmp_path / "agents"),
            "--members", str(FIX / "members.json"),
        ],
    )  # fmt: skip
    assert r.exit_code == EXIT_SIGNALS, r.output
    assert "RFX-S-017" in r.output
