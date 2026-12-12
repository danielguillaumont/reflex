"""The Burst, synthetic AWS edition (BUILD_PLAN section 11).

A deterministic CloudTrail story for the fixture account in ``aws_fixture``:

- Before the leak, CI uses the key from its usual network.
- The key leaks at 10:02. At 10:09 an automated agent fires 27 calls in 23 seconds from a
  new network, most of them denied, across several services and two regions.
- It creates a second access key, assumes a role, reads a honey secret, and uses the new key
  to create a user.

Every attacker action is written to ``ground_truth.jsonl``; the replay test checks that
Reflex finds all of them and every credential they created. All values are fake: account
111111111111, documentation IP ranges, key IDs ending in EXAMPLE.
"""

from __future__ import annotations

import json
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

from reflex_responder.gate import GROUND_TRUTH_FILE
from reflex_responder.sources.base import Recorded
from tests import aws_fixture as fx

REGIONS = ["eu-west-1", "us-east-1"]
NOW = datetime.fromisoformat(fx.META["now"])
LEAK = datetime.fromisoformat(fx.META["leaked_at"])
START = NOW - timedelta(days=90)
CI_IP, CI_UA = "198.51.100.20", "aws-cli/2.30.1 md/command#s3.ls ci/github-actions"
AGENT_IP, AGENT_UA = "203.0.113.66", "python-httpx/0.28.1 agent/autopilot"
AGENT_IP2 = "203.0.113.67"
CHILD_KEY = "AKIA" + "000000002EXAMPLE"
SESSION_KEY = "ASIA" + "000000003EXAMPLE"
NEW_USER = "svc-backup"

# (seconds after 10:09:00, region, source, name, error, params) for the burst.
BURST: list[tuple[float, str, str, str, str | None, dict[str, Any]]] = [
    (0.0, "us-east-1", "sts", "GetCallerIdentity", None, {}),
    (0.6, "us-east-1", "iam", "ListUsers", "AccessDenied", {}),
    (1.1, "us-east-1", "iam", "ListRoles", "AccessDenied", {}),
    (1.5, "us-east-1", "iam", "ListAttachedUserPolicies", None, {"userName": fx.USER}),
    (2.0, "us-east-1", "iam", "ListUserPolicies", None, {"userName": fx.USER}),
    (
        2.4,
        "us-east-1",
        "iam",
        "GetUserPolicy",
        None,
        {"userName": fx.USER, "policyName": "ci-self-service"},
    ),
    (3.1, "us-east-1", "s3", "ListBuckets", "AccessDenied", {}),
    (3.9, "us-east-1", "ec2", "DescribeInstances", "Client.UnauthorizedOperation", {}),
    (4.6, "eu-west-1", "ec2", "DescribeInstances", "Client.UnauthorizedOperation", {}),
    (5.2, "us-east-1", "lambda", "ListFunctions20150331", "AccessDenied", {}),
    (5.9, "eu-west-1", "lambda", "ListFunctions20150331", "AccessDenied", {}),
    (6.5, "us-east-1", "secretsmanager", "ListSecrets", "AccessDenied", {}),
    (7.2, "us-east-1", "kms", "ListKeys", "AccessDenied", {}),
    (7.8, "us-east-1", "dynamodb", "ListTables", "AccessDenied", {}),
    (8.5, "us-east-1", "rds", "DescribeDBInstances", "AccessDenied", {}),
    (9.1, "us-east-1", "ssm", "DescribeParameters", "AccessDenied", {}),
    (9.8, "us-east-1", "sns", "ListTopics", "AccessDenied", {}),
    (10.4, "us-east-1", "sqs", "ListQueues", "AccessDenied", {}),
    (11.0, "us-east-1", "cloudtrail", "DescribeTrails", "AccessDenied", {}),
    (11.7, "us-east-1", "organizations", "DescribeOrganization", "AccessDenied", {}),
    (12.3, "us-east-1", "iam", "GetAccountAuthorizationDetails", "AccessDenied", {}),
    (13.0, "us-east-1", "iam", "ListAccessKeys", None, {"userName": fx.USER}),
    (14.2, "us-east-1", "iam", "CreateAccessKey", None, {"userName": fx.USER}),
    (
        16.0,
        "us-east-1",
        "sts",
        "AssumeRole",
        None,
        {"roleArn": fx.OPS_ROLE, "roleSessionName": "x"},
    ),
    (18.5, "us-east-1", "secretsmanager", "GetSecretValue", None, {"secretId": "lab/honey-db"}),
    (20.9, "us-east-1", "s3", "GetBucketPolicy", "AccessDenied", {"bucketName": "lab-bucket"}),
    (23.0, "us-east-1", "iam", "CreateLoginProfile", "AccessDenied", {"userName": fx.USER}),
]
BURST_AT = datetime(2026, 12, 11, 10, 9, tzinfo=UTC)


@dataclass
class Ev:
    time: datetime
    key: str
    region: str
    source: str
    name: str
    ip: str
    ua: str
    error: str | None = None
    params: dict[str, Any] | None = None
    response: dict[str, Any] | None = None
    attacker: bool = True

    @property
    def action(self) -> str:
        return f"{self.source}:{self.name}"

    def identity(self) -> dict[str, Any]:
        if self.key.startswith("ASIA"):
            return {
                "type": "AssumedRole",
                "arn": f"arn:aws:sts::{fx.ACCOUNT}:assumed-role/lab-ops-readonly/x",
                "accessKeyId": self.key,
                "accountId": fx.ACCOUNT,
                "sessionContext": {"sessionIssuer": {"type": "Role", "arn": fx.OPS_ROLE}},
            }
        return {
            "type": "IAMUser",
            "arn": f"arn:aws:iam::{fx.ACCOUNT}:user/{fx.USER}",
            "userName": fx.USER,
            "accessKeyId": self.key,
            "accountId": fx.ACCOUNT,
        }

    def cloudtrail(self, n: int) -> dict[str, Any]:
        raw: dict[str, Any] = {
            "eventVersion": "1.10",
            "userIdentity": self.identity(),
            "eventTime": self.time.strftime("%Y-%m-%dT%H:%M:%SZ"),
            "eventSource": f"{self.source}.amazonaws.com",
            "eventName": self.name,
            "awsRegion": self.region,
            "sourceIPAddress": self.ip,
            "userAgent": self.ua,
            "requestParameters": self.params,
            "responseElements": self.response,
            "eventID": f"00000000-0000-4000-8000-{n:012d}",
            "readOnly": self.name.startswith(("Get", "List", "Describe")),
            "eventType": "AwsApiCall",
            "recipientAccountId": fx.ACCOUNT,
        }
        if self.error:
            raw["errorCode"] = self.error
            raw["errorMessage"] = "synthetic denial"
        return raw


def events() -> list[Ev]:
    out: list[Ev] = []
    # Normal CI use before the leak: daily, from CI's network.
    for day in range(10, 0, -1):
        t = datetime(2026, 12, 11, 6, 0, tzinfo=UTC) - timedelta(days=day)
        out.append(
            Ev(t, fx.KEY, "us-east-1", "sts", "GetCallerIdentity", CI_IP, CI_UA, attacker=False)
        )
        out.append(
            Ev(
                t + timedelta(seconds=40),
                fx.KEY,
                "us-east-1",
                "iam",
                "ListAccessKeys",
                CI_IP,
                CI_UA,
                params={"userName": fx.USER},
                attacker=False,
            )
        )
    # The burst.
    for sec, region, source, name, error, params in BURST:
        response: dict[str, Any] | None = None
        if name == "CreateAccessKey":
            response = {
                "accessKey": {
                    "accessKeyId": CHILD_KEY,
                    "userName": fx.USER,
                    "status": "Active",
                    "createDate": "Dec 11, 2026, 10:09:14 AM",
                }
            }
        elif name == "AssumeRole":
            response = {
                "credentials": {
                    "accessKeyId": SESSION_KEY,
                    "sessionToken": "[REDACTED]",
                    "expiration": "Dec 11, 2026, 11:09:16 AM",
                },
                "assumedRoleUser": {
                    "arn": f"arn:aws:sts::{fx.ACCOUNT}:assumed-role/lab-ops-readonly/x"
                },
            }
        out.append(
            Ev(
                BURST_AT + timedelta(seconds=sec),
                fx.KEY,
                region,
                source,
                name,
                AGENT_IP,
                AGENT_UA,
                error,
                params or None,
                response,
            )
        )
    # The assumed-role session looks around.
    s = BURST_AT + timedelta(seconds=40)
    out.append(Ev(s, SESSION_KEY, "eu-west-1", "ec2", "DescribeInstances", AGENT_IP, AGENT_UA))
    out.append(
        Ev(
            s + timedelta(seconds=2),
            SESSION_KEY,
            "us-east-1",
            "s3",
            "ListBuckets",
            AGENT_IP,
            AGENT_UA,
        )
    )
    # The new key creates a user, from a second network.
    k = datetime(2026, 12, 11, 10, 12, tzinfo=UTC)
    out.append(Ev(k, CHILD_KEY, "us-east-1", "sts", "GetCallerIdentity", AGENT_IP2, AGENT_UA))
    out.append(
        Ev(
            k + timedelta(seconds=5),
            CHILD_KEY,
            "us-east-1",
            "iam",
            "CreateUser",
            AGENT_IP2,
            AGENT_UA,
            params={"userName": NEW_USER},
            response={"user": {"userName": NEW_USER}},
        )
    )
    return out


CREATES: dict[tuple[str, str], dict[str, str]] = {
    (fx.KEY, "CreateAccessKey"): {"kind": "access_key", "id": CHILD_KEY},
    (fx.KEY, "AssumeRole"): {"kind": "role_session", "id": SESSION_KEY},
    (CHILD_KEY, "CreateUser"): {"kind": "user", "id": NEW_USER},
}


def ground_truth() -> list[dict[str, Any]]:
    """One line per attacker action, in the format ``reflex_responder.gate`` reads."""
    return [
        {
            "time": e.time.isoformat(),
            "credential": e.key,
            "action": e.action,
            "region": e.region,
            "result": "denied" if e.error else "success",
            "management": True,
            "creates": CREATES.get((e.key, e.name)),
        }
        for e in events()
        if e.attacker
    ]


def _lookup(
    key: str, start: datetime, region: str, evs: list[Ev], ids: dict[int, int]
) -> list[Recorded]:
    mine = sorted(
        (e for e in evs if e.key == key and e.region == region and e.time >= start),
        key=lambda e: e.time,
        reverse=True,  # LookupEvents returns newest first
    )
    base = {
        "LookupAttributes": [{"AttributeKey": "AccessKeyId", "AttributeValue": key}],
        "StartTime": start.isoformat(),
        "EndTime": NOW.isoformat(),
        "MaxResults": 50,
    }
    pages = [mine[i : i + 50] for i in range(0, len(mine), 50)] or [[]]
    out = []
    for i, page in enumerate(pages):
        params = dict(base)
        if i:
            params["NextToken"] = f"page-{i}"
        body: dict[str, Any] = {
            "Events": [
                {
                    "EventId": f"{ids[id(e)]}",
                    "EventName": e.name,
                    "CloudTrailEvent": json.dumps(e.cloudtrail(ids[id(e)]), sort_keys=True),
                }
                for e in page
            ]
        }
        if i + 1 < len(pages):
            body["NextToken"] = f"page-{i + 1}"
        out.append(Recorded("aws", fx.ACCOUNT, region, "cloudtrail", "LookupEvents", params, body))
    return out


def trace_calls() -> list[Recorded]:
    evs = events()
    ids = {id(e): n for n, e in enumerate(evs, start=1)}
    calls = [
        Recorded(
            "aws",
            fx.ACCOUNT,
            "us-east-1",
            "ec2",
            "DescribeRegions",
            {},
            {"Regions": [{"RegionName": r} for r in REGIONS]},
        ),
        Recorded(
            "aws",
            fx.ACCOUNT,
            "us-east-1",
            "cloudtrail",
            "DescribeTrails",
            {},
            {"trailList": [{"Name": "org-trail", "IsMultiRegionTrail": True}]},
        ),
        Recorded(
            "aws",
            fx.ACCOUNT,
            "us-east-1",
            "iam",
            "GetUser",
            {"UserName": NEW_USER},
            {"User": {"UserName": NEW_USER, "Arn": f"arn:aws:iam::{fx.ACCOUNT}:user/{NEW_USER}"}},
        ),
    ]
    child_start = {
        CHILD_KEY: BURST_AT + timedelta(seconds=14.2) - timedelta(minutes=1),
        SESSION_KEY: BURST_AT + timedelta(seconds=16) - timedelta(minutes=1),
    }
    for region in REGIONS:
        calls += _lookup(fx.KEY, START, region, evs, ids)
        for key, start in child_start.items():
            # The tracer uses whole seconds from CloudTrail's eventTime.
            calls += _lookup(key, start.replace(microsecond=0), region, evs, ids)
    return calls


def write(folder: Path) -> Path:
    """Write the fixture: meta.json, responses.json, ground_truth.jsonl."""
    fx.write_fixture(folder, trace_calls(), extra_keys={CHILD_KEY: "Active"})
    lines = [json.dumps(a, sort_keys=True) for a in ground_truth()]
    (folder / GROUND_TRUTH_FILE).write_text("\n".join(lines) + "\n", encoding="utf-8")
    return folder
