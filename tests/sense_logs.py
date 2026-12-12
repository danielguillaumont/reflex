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
HONEY_LIST = "inputs/honey.yaml"
LEAKS = "inputs/leaks.gitleaks.json"

DECOY_KEY = "AKIA" + "000000009EXAMPLE"  # fake, labelled: listed only in honey.yaml
DECOY_IP, DECOY_UA = "203.0.113.99", "python-requests/2.32.3"
DECOY_AT = datetime(2026, 12, 11, 9, 30, tzinfo=UTC)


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
