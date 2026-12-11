"""A hand-written sample case used by report, findings and CLI tests.

Synthetic: account 111111111111, documentation IP ranges, invented names.
"""

from datetime import UTC, datetime, timedelta

from reflex_responder.models import (
    Case,
    Child,
    CredentialSummary,
    Event,
    Grade,
    Grant,
    Identity,
    Phase,
    Result,
    SourceCoverage,
)

T0 = datetime(2026, 12, 11, 10, 0, 0, tzinfo=UTC)
LEAK = T0 + timedelta(minutes=2)
HOME = "198.51.100.10"
ATTACKER = "203.0.113.77"
KEY = "AKIA" + "000000001EXAMPLE"  # AWS-docs style, ends in EXAMPLE


def _burst() -> list[Event]:
    services = ["iam", "s3", "ec2", "lambda", "secretsmanager", "kms"]
    events = []
    for i in range(12):
        svc = services[i % len(services)]
        events.append(
            Event(
                time=LEAK + timedelta(minutes=5, seconds=i * 2),
                source="cloudtrail",
                action=f"{svc}:List{i}",
                result=Result.DENIED if i % 3 else Result.SUCCESS,
                ip=ATTACKER,
                user_agent="python-requests/2.32",
                region="us-east-1",
                credential_id=KEY,
                phase=Phase.AFTER_LEAK,
                novel_network=True,
                novel_agent=True,
                burst_id=1,
                raw_ref=f"evt-burst-{i}",
            )
        )
    return events


def sample_case() -> Case:
    before = [
        Event(
            time=T0 + timedelta(seconds=10 * i),
            source="cloudtrail",
            action="s3:ListBuckets",
            ip=HOME,
            user_agent="aws-cli/2.30",
            region="us-east-1",
            credential_id=KEY,
            phase=Phase.BEFORE_LEAK,
            raw_ref=f"evt-before-{i}",
        )
        for i in range(2)
    ]
    after = [
        *_burst(),
        Event(
            time=LEAK + timedelta(minutes=7),
            source="cloudtrail",
            action="iam:CreateAccessKey",
            target="legacy-ci-deployer",
            ip=ATTACKER,
            user_agent="python-requests/2.32",
            credential_id=KEY,
            phase=Phase.AFTER_LEAK,
            novel_network=True,
            raw_ref="evt-child-key",
        ),
    ]
    responder = Event(
        time=LEAK + timedelta(minutes=30),
        source="cloudtrail",
        action="iam:GetAccessKeyLastUsed",
        ip="192.0.2.5",
        user_agent="Boto3/1.40 reflex/0.1 case/RFX-20261211-a1b2",
        responder=True,
    )
    return Case(
        case_id="RFX-20261211-a1b2",
        created_at=LEAK + timedelta(minutes=31),
        reflex_version="0.1.0.dev0",
        mode="replay",
        synthetic=True,
        credential=CredentialSummary(
            kind="aws_access_key",
            label="AWS access key",
            display=f"{KEY[:4]}…{KEY[-4:]}",
            fingerprint="sha256:0000000000000000",
            key_id=KEY,
        ),
        window_start=T0 - timedelta(days=90),
        window_end=LEAK + timedelta(minutes=31),
        leaked_at=LEAK,
        identity=Identity(
            provider="aws",
            account="111111111111",
            principal_id="AIDAEXAMPLE000000001",
            principal_name="legacy-ci-deployer",
            principal_type="IAM user",
            status="active",
            credential_id=KEY,
            credential_created_at=T0 - timedelta(days=400),
        ),
        grants=[
            Grant(
                permission="s3:GetObject", scope="arn:aws:s3:::lab-bucket/*", grade=Grade.POSSIBLE
            ),
            Grant(permission="iam:CreateAccessKey", grade=Grade.CONFIRMED, tier0=True),
            Grant(
                permission="sts:AssumeRole",
                scope="arn:aws:iam::111111111111:role/lab-ops-readonly",
                via="trust policy",
                grade=Grade.CONFIRMED,
                tier0=True,
            ),
        ],
        events=[*before, *after, responder],
        children=[
            Child(
                kind="access_key",
                id="AKIA" + "000000002EXAMPLE",
                created_at=LEAK + timedelta(minutes=7),
                created_by="iam:CreateAccessKey",
                still_exists=True,
            )
        ],
        coverage=[
            SourceCoverage(
                source="cloudtrail:LookupEvents",
                available=True,
                retention_days=90,
                window_start=T0 - timedelta(days=90),
                newest_event=LEAK + timedelta(minutes=7),
            ),
            SourceCoverage(
                source="cloudtrail:data-events",
                available=False,
                reason="No trail or Lake given; S3 object reads are unknown.",
            ),
        ],
        next_moves=[
            f"aws iam update-access-key --user-name legacy-ci-deployer --access-key-id {KEY} "
            "--status Inactive",
        ],
    )
