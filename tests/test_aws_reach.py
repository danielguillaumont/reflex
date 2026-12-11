import json
from pathlib import Path
from typing import Any

import boto3
import pytest
from botocore.config import Config
from botocore.exceptions import ConnectTimeoutError, EndpointConnectionError
from typer.testing import CliRunner

from reflex_responder.cli import app
from reflex_responder.explain import Fixture, run_explain
from reflex_responder.ledger import Ledger, verify
from reflex_responder.models import Grade
from reflex_responder.providers.aws import AwsProvider
from reflex_responder.safety import ALLOWED_AWS_OPS, ReadOnlyViolation, install_aws_guard
from reflex_responder.sources.aws import AwsSource
from reflex_responder.sources.base import CallError, Recorded, ReplayMiss, ResponseStore
from tests import aws_burst
from tests import aws_fixture as fx


def _guarded_client(service: str) -> Any:
    client = boto3.client(  # type: ignore[call-overload]
        service,
        region_name="us-east-1",
        aws_access_key_id="test",
        aws_secret_access_key="test",  # noqa: S106 - never valid, never sent
        endpoint_url="http://127.0.0.1:9",
        config=Config(retries={"max_attempts": 1}, connect_timeout=1, read_timeout=1),
    )
    return install_aws_guard(client)


@pytest.mark.parametrize(
    ("service", "call", "kwargs"),
    [
        ("iam", "delete_user", {"UserName": "x"}),
        (
            "iam",
            "update_access_key",
            {"UserName": "x", "AccessKeyId": fx.KEY, "Status": "Inactive"},
        ),
        ("iam", "create_access_key", {"UserName": "x"}),
        ("cloudtrail", "stop_logging", {"Name": "x"}),
        ("ec2", "terminate_instances", {"InstanceIds": ["i-1"]}),
    ],
)
def test_guard_blocks_writes_before_the_network(
    service: str, call: str, kwargs: dict[str, object]
) -> None:
    client = _guarded_client(service)
    with pytest.raises(ReadOnlyViolation):
        getattr(client, call)(**kwargs)


def test_guard_lets_allowlisted_reads_through() -> None:
    client = _guarded_client("iam")
    # Allowed, so it reaches the (dead) endpoint instead of being blocked.
    with pytest.raises((EndpointConnectionError, ConnectTimeoutError)):
        client.get_user(UserName="x")


def test_allowlist_is_read_only() -> None:
    verbs = ("Get", "List", "Describe", "Lookup", "Simulate", "AssumeRole")
    for key in ALLOWED_AWS_OPS:
        assert key.split(":", 1)[1].startswith(verbs), key


def test_source_rejects_unlisted_op_in_replay() -> None:
    src = AwsSource(case_id="RFX-20261211-0a0a", replay=ResponseStore())
    with pytest.raises(ReadOnlyViolation):
        src.call("iam", "DeleteUser", UserName="x")


def test_source_only_assumes_the_responder_role() -> None:
    src = AwsSource(case_id="RFX-20261211-0a0a")
    with pytest.raises(ValueError, match="responder role"):
        src._assume("arn:aws:iam::111111111111:role/Admin")


def test_replay_miss_is_loud() -> None:
    src = AwsSource(case_id="RFX-20261211-0a0a", replay=ResponseStore())
    with pytest.raises(ReplayMiss):
        src.call("iam", "GetUser", UserName="nobody")


def _run(tmp_path: Path, store: ResponseStore | None = None):  # type: ignore[no-untyped-def]
    folder = aws_burst.write(tmp_path / "fixture")
    fixture = Fixture.load(folder)
    ledger = Ledger(tmp_path / "ledger.jsonl")
    src = AwsSource(case_id="RFX-20261211-0a0a", ledger=ledger, replay=store or fixture.store)
    case = run_explain(
        fixture.ref(), AwsProvider(src), fixture.ctx(), mode="replay", synthetic=True
    )
    return case, ledger


def test_identify(tmp_path: Path) -> None:
    case, _ = _run(tmp_path)
    ident = case.identity
    assert ident is not None
    assert (ident.account, ident.principal_name, ident.status) == (
        fx.ACCOUNT,
        fx.USER,
        "active",
    )
    assert ident.owners == ["owner=platform-team"]
    assert ident.credential_created_at is not None


def test_reach_grades(tmp_path: Path) -> None:
    case, _ = _run(tmp_path)
    by = {(g.permission, g.scope): g for g in case.grants}
    create = by[("iam:CreateAccessKey", "*")]
    assert (create.grade, create.tier0, create.via) == (Grade.CONFIRMED, True, "ci-self-service")
    secret = by[("secretsmanager:GetSecretValue", fx.SECRET_ARN)]
    assert secret.grade is Grade.POSSIBLE
    assert by[("s3:GetObject", "arn:aws:s3:::lab-bucket, arn:aws:s3:::lab-bucket/*")]
    ops = by[("sts:AssumeRole", fx.OPS_ROLE)]
    assert ops.grade is Grade.CONFIRMED
    assert ops.via == "trust policy (account) + ci-self-service"
    mfa = by[("sts:AssumeRole", fx.MFA_ROLE)]
    assert (mfa.grade, mfa.via) == (Grade.POSSIBLE, "trust policy names this user")
    assert not any("ec2-app" in g.scope for g in case.grants)
    assert any("SCPs" in n for n in case.notes)


def test_every_call_is_ledgered(tmp_path: Path) -> None:
    _, ledger = _run(tmp_path)
    result = verify(ledger.path)
    assert result.ok
    ops = [json.loads(line) for line in ledger.path.read_text(encoding="utf-8").splitlines()]
    assert len(ops) == result.count > len(fx.identify_reach_calls())
    for op in ops:
        assert f"{op['service'].split(':', 1)[1]}:{op['op']}" in ALLOWED_AWS_OPS


def test_next_moves_deactivate_not_delete(tmp_path: Path) -> None:
    case, _ = _run(tmp_path)
    joined = "\n".join(case.next_moves)
    assert f"--access-key-id {fx.KEY} --status Inactive" in joined
    assert "delete" not in joined.lower()


def test_unknown_key_is_reported_not_guessed(tmp_path: Path) -> None:
    store = ResponseStore(
        [
            Recorded(
                "aws",
                None,
                "us-east-1",
                "sts",
                "GetAccessKeyInfo",
                {"AccessKeyId": fx.KEY},
                None,
                {"Code": "AccessDenied", "Message": "no"},
            )
        ]
    )
    case, _ = _run(tmp_path, store)
    assert case.identity is None
    assert any("AccessDenied" in n for n in case.notes)
    assert case.grants == []


def test_call_error_carries_code() -> None:
    err = CallError("NoSuchEntity", "missing")
    assert err.code == "NoSuchEntity"


def test_cli_replay_end_to_end(tmp_path: Path) -> None:
    folder = aws_burst.write(tmp_path / "fixture")
    result = CliRunner().invoke(app, ["replay", str(folder), "--out", str(tmp_path / "cases")])
    assert result.exit_code == 0, result.output
    assert f"belongs to IAM user {fx.USER}" in result.output
    case_dir = tmp_path / "cases" / fx.META["case_id"]
    assert (case_dir / "report.html").exists()
    assert verify(case_dir / "ledger.jsonl").ok
