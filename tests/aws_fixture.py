"""A synthetic AWS replay fixture built in code.

Account 111111111111, user legacy-ci-deployer, fake key IDs ending in EXAMPLE.
M4 adds CloudTrail responses on top of these.
"""

import json
from pathlib import Path
from typing import Any

from reflex_responder.catalogs import aws_actions
from reflex_responder.sources.base import Recorded, ResponseStore

ACCOUNT = "111111111111"
KEY = "AKIA" + "000000001EXAMPLE"
USER = "legacy-ci-deployer"
USER_ARN = f"arn:aws:iam::{ACCOUNT}:user/{USER}"
OPS_ROLE = f"arn:aws:iam::{ACCOUNT}:role/lab-ops-readonly"
MFA_ROLE = f"arn:aws:iam::{ACCOUNT}:role/break-glass-mfa"
SECRET_ARN = f"arn:aws:secretsmanager:us-east-1:{ACCOUNT}:secret:lab/honey-*"
REGION = "us-east-1"

META: dict[str, Any] = {
    "case_id": "RFX-20261211-0a0a",
    "now": "2026-12-11T10:40:00+00:00",
    "leaked_at": "2026-12-11T10:02:00+00:00",
    "since": "90d",
    "synthetic": True,
    "credential": {"kind": "aws_access_key", "key_id": KEY},
}

INLINE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [
        {"Effect": "Allow", "Action": "iam:CreateAccessKey", "Resource": "*"},
        {"Effect": "Allow", "Action": "secretsmanager:GetSecretValue", "Resource": SECRET_ARN},
        {
            "Effect": "Allow",
            "Action": ["s3:GetObject", "s3:ListBucket"],
            "Resource": ["arn:aws:s3:::lab-bucket", "arn:aws:s3:::lab-bucket/*"],
        },
        {"Effect": "Allow", "Action": "sts:AssumeRole", "Resource": OPS_ROLE},
    ],
}


def _trust(principal: Any, condition: dict[str, Any] | None = None) -> dict[str, Any]:
    st: dict[str, Any] = {"Effect": "Allow", "Principal": principal, "Action": "sts:AssumeRole"}
    if condition:
        st["Condition"] = condition
    return {"Version": "2012-10-17", "Statement": [st]}


def _acct(service: str, op: str, params: dict[str, Any], response: Any) -> Recorded:
    return Recorded("aws", ACCOUNT, REGION, service, op, params, response)


def identify_reach_calls(extra_keys: dict[str, str] | None = None) -> list[Recorded]:
    catalog = [a.action for a in aws_actions() if a.action != "sts:AssumeRole"]
    sim_results = [
        {
            "EvalActionName": a,
            "EvalResourceName": "*",
            "EvalDecision": "allowed" if a == "iam:CreateAccessKey" else "implicitDeny",
            "MatchedStatements": [{"SourcePolicyId": "ci-self-service"}]
            if a == "iam:CreateAccessKey"
            else [],
        }
        for a in catalog
    ]
    return [
        Recorded(
            "aws",
            None,
            REGION,
            "sts",
            "GetAccessKeyInfo",
            {"AccessKeyId": KEY},
            {"Account": ACCOUNT},
        ),
        _acct(
            "iam",
            "GetAccessKeyLastUsed",
            {"AccessKeyId": KEY},
            {
                "UserName": USER,
                "AccessKeyLastUsed": {
                    "LastUsedDate": "2026-12-11T10:09:00+00:00",
                    "ServiceName": "iam",
                    "Region": REGION,
                },
            },
        ),
        _acct(
            "iam",
            "GetUser",
            {"UserName": USER},
            {
                "User": {
                    "UserName": USER,
                    "UserId": "AIDA" + "000000000EXAMPLE",
                    "Arn": USER_ARN,
                    "CreateDate": "2025-11-01T09:00:00+00:00",
                    "Tags": [{"Key": "owner", "Value": "platform-team"}],
                }
            },
        ),
        _acct(
            "iam",
            "ListAccessKeys",
            {"UserName": USER},
            {
                "AccessKeyMetadata": [
                    {
                        "AccessKeyId": KEY,
                        "Status": "Active",
                        "CreateDate": "2025-11-01T09:05:00+00:00",
                    },
                    *(
                        {"AccessKeyId": k, "Status": s, "CreateDate": "2026-12-11T10:09:14+00:00"}
                        for k, s in (extra_keys or {}).items()
                    ),
                ]
            },
        ),
        _acct(
            "iam",
            "SimulatePrincipalPolicy",
            {"PolicySourceArn": USER_ARN, "ActionNames": catalog, "ResourceArns": ["*"]},
            {"EvaluationResults": sim_results, "IsTruncated": False},
        ),
        _acct(
            "iam",
            "ListAttachedUserPolicies",
            {"UserName": USER},
            {"AttachedPolicies": [], "IsTruncated": False},
        ),
        _acct(
            "iam",
            "ListUserPolicies",
            {"UserName": USER},
            {"PolicyNames": ["ci-self-service"], "IsTruncated": False},
        ),
        _acct(
            "iam",
            "GetUserPolicy",
            {"UserName": USER, "PolicyName": "ci-self-service"},
            {"PolicyDocument": INLINE_POLICY},
        ),
        _acct("iam", "ListGroupsForUser", {"UserName": USER}, {"Groups": [], "IsTruncated": False}),
        _acct(
            "iam",
            "ListRoles",
            {},
            {
                "Roles": [
                    {
                        "Arn": OPS_ROLE,
                        "AssumeRolePolicyDocument": _trust({"AWS": f"arn:aws:iam::{ACCOUNT}:root"}),
                    },
                    {
                        "Arn": f"arn:aws:iam::{ACCOUNT}:role/ec2-app",
                        "AssumeRolePolicyDocument": _trust({"Service": "ec2.amazonaws.com"}),
                    },
                    {
                        "Arn": MFA_ROLE,
                        "AssumeRolePolicyDocument": _trust(
                            {"AWS": USER_ARN}, {"Bool": {"aws:MultiFactorAuthPresent": "true"}}
                        ),
                    },
                ],
                "IsTruncated": False,
            },
        ),
        _acct(
            "iam",
            "SimulatePrincipalPolicy",
            {
                "PolicySourceArn": USER_ARN,
                "ActionNames": ["sts:AssumeRole"],
                "ResourceArns": [OPS_ROLE],
            },
            {
                "EvaluationResults": [
                    {
                        "EvalActionName": "sts:AssumeRole",
                        "EvalResourceName": OPS_ROLE,
                        "EvalDecision": "allowed",
                        "MatchedStatements": [{"SourcePolicyId": "ci-self-service"}],
                    }
                ],
                "IsTruncated": False,
            },
        ),
    ]


def store(
    extra: list[Recorded] | None = None, extra_keys: dict[str, str] | None = None
) -> ResponseStore:
    return ResponseStore([*identify_reach_calls(extra_keys), *(extra or [])])


def write_fixture(
    folder: Path,
    extra: list[Recorded] | None = None,
    extra_keys: dict[str, str] | None = None,
) -> Path:
    folder.mkdir(parents=True, exist_ok=True)
    (folder / "meta.json").write_text(json.dumps(META, indent=2) + "\n", encoding="utf-8")
    store(extra, extra_keys).save(folder)
    return folder
