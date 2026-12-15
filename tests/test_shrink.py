"""A4, Shrink (BUILD_PLAN 22.2, goal 4): least privilege from logs, read-only."""

from __future__ import annotations

import ast
import json
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import pytest
from typer.testing import CliRunner

from reflex_responder.cli import app
from reflex_responder.corpus.generate import generate, log_files
from reflex_responder.models import Event, Grade, Grant, Result
from reflex_responder.race.engine import Settings, run
from reflex_responder.sense.logs import load_all
from reflex_responder.shrink import DOCUMENTED_KEYS, iam_action, identity_of, unused_grants, usage
from tests.builders import sample_case

ROOT = Path(__file__).resolve().parents[1]
T = datetime(2026, 12, 1, 9, tzinfo=UTC)
USER = "arn:aws:iam::111111111111:user/ci-deployer"
KEY = "AKIA" + "SHRINK0001EXAMPLE"


def _e(action: str, *, region: str = "us-east-1", **kw: Any) -> Event:
    fields: dict[str, Any] = {
        "time": T,
        "source": "cloudtrail",
        "action": action,
        "region": region,
        "credential_id": KEY,
        "principal": USER,
    }
    fields.update(kw)
    return Event.model_validate(fields)


@pytest.mark.parametrize(
    ("event", "action"),
    [
        ("s3:ListBuckets", "s3:ListAllMyBuckets"),
        ("s3:ListObjectsV2", "s3:ListBucket"),
        ("s3:PutObject", "s3:PutObject"),
        ("bedrock:Converse", "bedrock:InvokeModel"),
        ("lambda:UpdateFunctionCode20150331v2", "lambda:UpdateFunctionCode"),
        ("sts:GetCallerIdentity", None),
        ("dynamodb:Scan", "dynamodb:Scan"),
    ],
)
def test_event_names_become_iam_actions(event: str, action: str | None) -> None:
    assert iam_action(event) == action


def test_a_session_counts_for_its_role() -> None:
    e = _e("s3:PutObject", principal="arn:aws:sts::111111111111:assumed-role/deploy/run-7")
    assert identity_of(e) == "arn:aws:iam::111111111111:role/deploy"


def test_only_successful_calls_count() -> None:
    events = [
        _e("s3:PutObject"),
        _e("iam:CreateAccessKey", result=Result.DENIED),
        _e("sts:GetCallerIdentity"),
        _e("iam:GetAccessKeyLastUsed", responder=True),
    ]
    [u] = usage(events).values()
    assert list(u.actions) == ["s3:PutObject"]
    assert (u.calls, u.unneeded) == (2, 1)


def test_the_policy_uses_only_documented_keys_and_regions() -> None:
    events = [
        _e("s3:PutObject", region="eu-west-1"),
        _e("s3:PutObject"),
        _e("iam:ListRoles"),
        _e("dynamodb:Scan", region="us-west-2"),
    ]
    policy = usage(events)[USER].policy()
    assert json.loads(json.dumps(policy)) == policy
    assert set(policy) <= DOCUMENTED_KEYS
    by_sid = {s["Sid"]: s for s in policy["Statement"]}
    assert set(by_sid) == {"UsedDynamodb", "UsedIam", "UsedS3"}
    for st in policy["Statement"]:
        assert set(st) <= DOCUMENTED_KEYS
        assert st["Effect"] == "Allow"
        assert st["Sid"].isalnum()
    assert "Condition" not in by_sid["UsedIam"]  # global: no region condition
    assert by_sid["UsedS3"]["Condition"] == {
        "StringEquals": {"aws:RequestedRegion": ["eu-west-1", "us-east-1"]}
    }


def _allowed(policy: dict[str, Any], action: str | None, region: str | None) -> bool:
    """A small evaluator for the policies Shrink writes: Allow statements, StringEquals only."""
    if action is None:
        return True
    for st in policy["Statement"]:
        if action not in st["Action"]:
            continue
        regions = st.get("Condition", {}).get("StringEquals", {}).get("aws:RequestedRegion")
        if regions is None or region in regions:
            return True
    return False


def test_every_baseline_call_is_allowed_by_its_shrunk_policy(tmp_path: Path) -> None:
    """22.6 A4 done-when, on a tuning seed: a month of a whole organisation."""
    generate(1, tmp_path / "seed-1")
    events = [e for f in load_all(log_files(tmp_path / "seed-1")) for e in f.events]
    found = usage(events)
    assert len(found) > 20
    for who, u in found.items():
        policy = u.policy()
        assert json.loads(json.dumps(policy)) == policy
        mine = [
            e
            for e in events
            if identity_of(e) == who and e.source == "cloudtrail" and e.result == Result.SUCCESS
        ]
        refused = [e.action for e in mine if not _allowed(policy, iam_action(e.action), e.region)]
        assert refused == [], who
        assert all(u.allows(e.action, e.region) for e in mine)


def test_granted_and_unused() -> None:
    [u] = usage([_e("s3:GetObject"), _e("s3:PutObject")]).values()
    grants = [
        Grant(permission="s3:*", grade=Grade.CONFIRMED),
        Grant(permission="iam:CreateAccessKey", grade=Grade.CONFIRMED),
        Grant(permission="S3:GETOBJECT", grade=Grade.POSSIBLE),
    ]
    assert [g.permission for g in unused_grants(u, grants)] == ["iam:CreateAccessKey"]


def test_cli_writes_policies_and_lists_unused_grants(tmp_path: Path) -> None:
    case = tmp_path / "case"
    case.mkdir()
    (case / "case.json").write_text(sample_case().model_dump_json(), encoding="utf-8")
    logs = tmp_path / "ct.json"
    record = {
        "eventTime": "2026-12-01T09:00:00Z",
        "eventSource": "s3.amazonaws.com",
        "eventName": "ListBuckets",
        "awsRegion": "us-east-1",
        "eventID": "00000000-0000-4000-8000-00000000c0c0",
        "sourceIPAddress": "198.51.100.10",
        "userAgent": "aws-cli/2.30",
        "recipientAccountId": "111111111111",
        "userIdentity": {
            "type": "IAMUser",
            "arn": "arn:aws:iam::111111111111:user/legacy-ci-deployer",
            "accountId": "111111111111",
            "accessKeyId": "AKIA" + "000000001EXAMPLE",
            "userName": "legacy-ci-deployer",
        },
    }
    logs.write_text(json.dumps({"Records": [record]}), encoding="utf-8")
    out = tmp_path / "out"
    result = CliRunner().invoke(app, ["shrink", str(logs), "--case", str(case), "--out", str(out)])
    assert result.exit_code == 0, result.output
    assert "Nothing was changed" in result.output
    data = json.loads((out / "shrink.json").read_text("utf-8"))
    [entry] = data.values()
    assert entry["policy"]["Statement"][0]["Action"] == ["s3:ListAllMyBuckets"]
    assert "iam:CreateAccessKey" in entry["granted_unused"]
    assert "Granted and unused" in (out / "shrink.md").read_text("utf-8")


def test_shrink_never_imports_a_cloud_client() -> None:
    tree = ast.parse((ROOT / "src" / "reflex_responder" / "shrink.py").read_text("utf-8"))
    names: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            names |= {a.name for a in node.names}
        elif isinstance(node, ast.ImportFrom) and node.module:
            names.add(node.module)
    assert not {n for n in names if n.split(".")[0] in {"boto3", "botocore", "httpx"}}


# -- The race (22.6, A4 done-when) ---------------------------------------------------------------


def test_the_shrunk_world_denies_the_objective(tmp_path: Path) -> None:
    o = run(
        Settings(seed=111, attacker="aws-smash", speed="agentic", contender="react-v2-shrunk"),
        tmp_path / "shrunk",
    )["outcome"]
    assert o["objective_calls"] == 0
    assert o["objective_denied_by_shrink"] > 0
    assert o["denied_by_shrink"] >= o["objective_denied_by_shrink"]


def test_shrink_leaves_the_key_its_own_calls(tmp_path: Path) -> None:
    """The leaked key's normal deploy calls are what the shrunk policy allows."""
    r = run(
        Settings(seed=112, attacker="aws-llmjack", speed="human", contender="react-v2-shrunk"),
        tmp_path / "x",
    )
    assert r["outcome"]["objective_calls"] == 0


def test_only_shrunk_contenders_report_shrink(tmp_path: Path) -> None:
    o = run(
        Settings(seed=111, attacker="aws-smash", speed="agentic", contender="react-v2"),
        tmp_path / "plain",
    )["outcome"]
    assert "denied_by_shrink" not in o
