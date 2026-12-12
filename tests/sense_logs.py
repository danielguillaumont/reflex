"""The three synthetic bursts written out as the log files people export (v0.2 Sense, S1).

SYNTHETIC: built from the same builders as fixtures/burst-*, with fake accounts and
documentation IP ranges. Regenerate with scripts/make_fixtures.py.
"""

from __future__ import annotations

import json
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

from tests import aws_burst, entra_burst, github_burst
from tests import aws_fixture as fx

AWS_FILE = "burst-aws.cloudtrail.json"
GITHUB_FILE = "burst-github.audit-log.json"
ENTRA_FILE = "burst-entra.signins.json"
HONEY_LOG = "honey-aws.cloudtrail.json"
SESSION_LOG = "session-ci.cloudtrail.json"
AI_LOG = "llmjacking-aws.cloudtrail.json"
HONEY_LIST = "inputs/honey.yaml"
LEAKS = "inputs/leaks.gitleaks.json"

DECOY_KEY = "AKIA" + "000000009EXAMPLE"  # fake, labelled: listed only in honey.yaml
DECOY_IP, DECOY_UA = "203.0.113.99", "python-requests/2.32.3"
DECOY_AT = datetime(2026, 12, 11, 9, 30, tzinfo=UTC)

# A CI job's OIDC session, copied out of a build log and replayed from elsewhere.
CI_SESSION = "ASIA" + "000000004EXAMPLE"  # fake, labelled
CI_ROLE = f"arn:aws:iam::{fx.ACCOUNT}:role/ci-deploy"
RUNNER_IP, RUNNER_UA = "198.51.100.30", "aws-sdk-js/3.700.0 ci/github-actions"
THIEF_IP, THIEF_UA = "203.0.113.77", "aws-cli/2.22.0"
ISSUED_AT = datetime(2026, 12, 11, 8, 0, tzinfo=UTC)

# A reporting key that only ever read S3, found and used to run models at human speed.
AI_KEY = "AKIA" + "000000005EXAMPLE"  # fake, labelled
AI_USER = f"arn:aws:iam::{fx.ACCOUNT}:user/reports-exporter"
AI_IP, AI_UA = "203.0.113.120", "Boto3/1.35.0 md/Botocore#1.35.0 ua/2.0 os/linux"
AI_AT = datetime(2026, 12, 11, 7, 15, tzinfo=UTC)


def aws_records() -> dict[str, Any]:
    """CloudTrail as delivered to S3: {"Records": [...]}."""
    return {"Records": [e.cloudtrail(n) for n, e in enumerate(aws_burst.events(), start=1)]}


def github_export() -> list[dict[str, Any]]:
    """An org audit-log export: a JSON list of events, oldest first."""
    return sorted(github_burst.audit_events(), key=lambda e: e["@timestamp"])


def entra_signins() -> dict[str, Any]:
    """Service principal sign-ins in Graph's response shape."""
    return {"value": entra_burst.signins()}


def honey_records() -> dict[str, Any]:
    """Someone tries a decoy key planted in an old repo: three calls, then gives up."""
    calls = [
        ("sts", "GetCallerIdentity", None),
        ("s3", "ListBuckets", "AccessDenied"),
        ("iam", "ListUsers", "AccessDenied"),
    ]
    evs = [
        aws_burst.Ev(
            DECOY_AT + timedelta(seconds=4 * i),
            DECOY_KEY,
            "us-east-1",
            src,
            name,
            DECOY_IP,
            DECOY_UA,
            error=err,
        )
        for i, (src, name, err) in enumerate(calls)
    ]
    return {"Records": [e.cloudtrail(900 + n) for n, e in enumerate(evs)]}


def _ct(
    n: int, t: datetime, source: str, name: str, ip: str, ua: str, **extra: Any
) -> dict[str, Any]:
    return {
        "eventVersion": "1.11",
        "eventTime": t.strftime("%Y-%m-%dT%H:%M:%SZ"),
        "eventSource": f"{source}.amazonaws.com",
        "eventName": name,
        "awsRegion": "us-east-1",
        "sourceIPAddress": ip,
        "userAgent": ua,
        "eventID": f"00000000-0000-4000-9000-{n:012d}",
        "eventType": "AwsApiCall",
        "recipientAccountId": fx.ACCOUNT,
        **extra,
    }


def session_records() -> dict[str, Any]:
    """GitHub Actions gets an OIDC session, runs six fast deploy calls (not a signal: it's where
    the session was issued), then someone replays the session from another network."""
    session = {
        "type": "AssumedRole",
        "arn": f"arn:aws:sts::{fx.ACCOUNT}:assumed-role/ci-deploy/gha-run-4242",
        "accessKeyId": CI_SESSION,
        "accountId": fx.ACCOUNT,
        "sessionContext": {"sessionIssuer": {"type": "Role", "arn": CI_ROLE}},
    }
    records = [
        _ct(
            1,
            ISSUED_AT,
            "sts",
            "AssumeRoleWithWebIdentity",
            RUNNER_IP,
            RUNNER_UA,
            userIdentity={
                "type": "WebIdentityUser",
                "principalId": "token.actions.githubusercontent.com:sts.amazonaws.com:repo",
                "userName": "repo:reflex-lab/app:ref:refs/heads/main",
                "identityProvider": "token.actions.githubusercontent.com",
            },
            requestParameters={"roleArn": CI_ROLE, "roleSessionName": "gha-run-4242"},
            responseElements={
                "credentials": {
                    "accessKeyId": CI_SESSION,
                    "sessionToken": "[REDACTED]",
                    "expiration": "Dec 11, 2026, 9:00:00 AM",
                }
            },
        )
    ]
    deploy = [
        "GetCallerIdentity",
        "DescribeStacks",
        "DescribeStacks",
        "GetTemplate",
        "DescribeStackEvents",
        "DescribeStacks",
    ]
    for i, name in enumerate(deploy):
        source = "sts" if name == "GetCallerIdentity" else "cloudformation"
        t = ISSUED_AT + timedelta(seconds=5 + i)
        records.append(_ct(2 + i, t, source, name, RUNNER_IP, RUNNER_UA, userIdentity=session))
    stolen = ISSUED_AT + timedelta(minutes=41)
    for i, (source, name) in enumerate([("sts", "GetCallerIdentity"), ("s3", "ListBuckets")]):
        t = stolen + timedelta(seconds=30 * i)
        records.append(_ct(20 + i, t, source, name, THIEF_IP, THIEF_UA, userIdentity=session))
    return {"Records": records}


def ai_records() -> dict[str, Any]:
    """LLMjacking, after Sysdig's and Permiso's write-ups: check the key, check whether prompts
    are logged, probe a model with a bad request, accept the model terms, then stream. Every
    step is at least 10 s apart, so the burst rule stays quiet."""
    who = {
        "type": "IAMUser",
        "arn": AI_USER,
        "userName": "reports-exporter",
        "accessKeyId": AI_KEY,
        "accountId": fx.ACCOUNT,
    }
    records = []
    for day in range(7, 0, -1):  # a week of nightly exports from the office network
        t = datetime(2026, 12, 11, 1, 0, tzinfo=UTC) - timedelta(days=day)
        records.append(
            _ct(
                100 + day,
                t,
                "s3",
                "ListBuckets",
                "198.51.100.40",
                "aws-cli/2.22.0",
                userIdentity=who,
            )
        )
    model: dict[str, Any] = {"modelId": "anthropic.claude-fake-model-v1"}
    steps: list[tuple[str, str, dict[str, Any]]] = [
        ("sts", "GetCallerIdentity", {}),
        ("bedrock", "GetModelInvocationLoggingConfiguration", {}),
        ("bedrock", "ListFoundationModels", {}),
        (
            "bedrock",
            "InvokeModel",
            {
                "requestParameters": model,
                "errorCode": "ValidationException",
                "errorMessage": "synthetic: max_tokens out of range",
            },
        ),
        ("bedrock", "PutUseCaseForModelAccess", {}),
        ("bedrock", "CreateFoundationModelAgreement", {"requestParameters": model}),
    ]
    steps += [("bedrock", "InvokeModelWithResponseStream", {"requestParameters": model})] * 4
    for i, (source, name, extra) in enumerate(steps):
        t = AI_AT + timedelta(seconds=12 * i)
        records.append(_ct(200 + i, t, source, name, AI_IP, AI_UA, userIdentity=who, **extra))
        if name == "InvokeModelWithResponseStream":
            # The stream-completion record Bedrock adds: a service event, not the caller's call.
            done = _ct(
                300 + i,
                t + timedelta(seconds=3),
                source,
                name,
                "bedrock.amazonaws.com",
                "bedrock.amazonaws.com",
                userIdentity=who,
            )
            done["eventType"] = "AwsServiceEvent"
            records.append(done)
    return {"Records": records}


def honey_list() -> str:
    return f"# Decoy credentials: any use is an incident.\naws_key_ids:\n  - {DECOY_KEY}\n"


def gitleaks_report() -> list[dict[str, Any]]:
    """gitleaks found the Burst's key ID in a commit made at the leak time. An AWS key ID isn't
    a secret, so this report is safe to commit; GitHub tokens are only built in tests."""
    return [
        {
            "RuleID": "aws-access-token",
            "Description": "Identified a pattern that may indicate AWS credentials.",
            "StartLine": 3,
            "EndLine": 3,
            "StartColumn": 19,
            "EndColumn": 38,
            "Match": f"AWS_ACCESS_KEY_ID={fx.KEY}",
            "Secret": fx.KEY,
            "File": "deploy/.env",
            "SymlinkFile": "",
            "Commit": "0" * 39 + "a",
            "Entropy": 3.5,
            "Author": "Fake Dev",
            "Email": "fake@example.invalid",
            "Date": aws_burst.LEAK.strftime("%Y-%m-%dT%H:%M:%SZ"),
            "Message": "synthetic commit",
            "Tags": [],
            "Fingerprint": f"{'0' * 39}a:deploy/.env:aws-access-token:3",
        }
    ]


FILES: dict[str, Any] = {
    AWS_FILE: aws_records,
    GITHUB_FILE: github_export,
    ENTRA_FILE: entra_signins,
    HONEY_LOG: honey_records,
    SESSION_LOG: session_records,
    AI_LOG: ai_records,
    HONEY_LIST: honey_list,
    LEAKS: gitleaks_report,
}


def write(folder: Path) -> Path:
    folder.mkdir(parents=True, exist_ok=True)
    for name, build in FILES.items():
        data = build()
        text = data if isinstance(data, str) else json.dumps(data, indent=2, sort_keys=True) + "\n"
        path = folder / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8", newline="\n")
    return folder
