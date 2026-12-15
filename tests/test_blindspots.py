"""v3.0 C2: blind spots. Turning defences off is an alert, a quiet source is a gap, and an
export is checked against its CloudTrail digests (BUILD_PLAN 23).

Every record is fake: account 111111111111, documentation addresses, keys that can't work.
"""

from __future__ import annotations

import gzip
import hashlib
import json
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import pytest
from typer.testing import CliRunner

from reflex_responder.cli import EXIT_SIGNALS, app
from reflex_responder.models import Event, Severity
from reflex_responder.sense import detectors as d
from reflex_responder.sense.baseline import build
from reflex_responder.sense.integrity import verify
from reflex_responder.sense.logs import from_records
from reflex_responder.sense.run import quiet_sources
from tests import aws_fixture as fx

T0 = datetime(2026, 12, 11, 10, 0, tzinfo=UTC)
ATTACKER = "203.0.113.66"
BUCKET = "org-trail-logs-111111111111"


def _ct(op: str, n: int = 0, *, source: str | None = None, **params: Any) -> dict[str, Any]:
    service = source or op.split(":", 1)[0]
    return {
        "eventVersion": "1.10",
        "eventTime": (T0 + timedelta(seconds=n)).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "eventSource": f"{service}.amazonaws.com",
        "eventName": op.split(":", 1)[1],
        "awsRegion": "us-east-1",
        "sourceIPAddress": ATTACKER,
        "userAgent": "aws-cli/2.22.0",
        "eventID": f"00000000-0000-4000-8000-{n:012d}",
        "recipientAccountId": fx.ACCOUNT,
        "userIdentity": {
            "type": "IAMUser",
            "arn": fx.USER_ARN,
            "accountId": fx.ACCOUNT,
            "accessKeyId": fx.KEY,
            "userName": fx.USER,
        },
        "requestParameters": params or None,
        "responseElements": None,
    }


def _signals(records: list[dict[str, Any]], buckets: set[str] | None = None) -> list[Any]:
    f = from_records("ct", records)
    return d.defences_impaired(f.impairments, build([], until=T0), buckets or f.trail_buckets)


@pytest.mark.parametrize(
    ("name", "params"),
    [
        ("cloudtrail:StopLogging", {"name": "org-trail"}),
        ("cloudtrail:DeleteTrail", {"name": "org-trail"}),
        ("cloudtrail:PutEventSelectors", {"trailName": "org-trail"}),
        ("cloudtrail:UpdateTrail", {"name": "org-trail", "isMultiRegionTrail": False}),
        ("guardduty:DeleteDetector", {"detectorId": "d" * 32}),
        ("guardduty:UpdateDetector", {"detectorId": "d" * 32, "enable": False}),
        ("guardduty:CreateIPSet", {"detectorId": "d" * 32, "location": "s3://x/ips.txt"}),
        ("guardduty:CreateFilter", {"detectorId": "d" * 32, "action": "ARCHIVE"}),
        ("config:StopConfigurationRecorder", {"configurationRecorderName": "default"}),
        ("bedrock:DeleteModelInvocationLoggingConfiguration", {}),
        ("ec2:DeleteFlowLogs", {"flowLogIds": ["fl-0000"]}),
    ],
)
def test_each_impairment_alerts(name: str, params: dict[str, Any]) -> None:
    [s] = _signals([_ct(name, **params)])
    assert s.detector == d.IMPAIRED
    assert s.credential == fx.KEY
    assert s.severity is Severity.CRITICAL
    assert "gap, not quiet" in s.reason


def test_changes_that_dont_impair_are_ignored() -> None:
    records = [
        _ct("guardduty:UpdateDetector", 1, detectorId="d" * 32, enable=True),
        _ct("guardduty:CreateFilter", 2, detectorId="d" * 32, action="NOOP"),
        _ct("cloudtrail:StartLogging", 3, name="org-trail"),
        _ct("s3:PutBucketLifecycle", 4, bucketName="some-other-bucket"),
    ]
    assert _signals(records) == []


def test_a_trail_s_bucket_counts_once_it_is_known() -> None:
    lifecycle = _ct("s3:PutBucketLifecycle", 5, bucketName=BUCKET)
    assert _signals([lifecycle]) == []  # nobody said it was a trail's bucket
    [s] = _signals(
        [_ct("cloudtrail:CreateTrail", 1, name="org-trail", s3BucketName=BUCKET), lifecycle]
    )
    assert "lifecycle rule on a trail's bucket" in s.reason
    [given] = _signals([lifecycle], {BUCKET})
    assert given.credential == fx.KEY


def test_a_denied_attempt_is_high() -> None:
    record = _ct("cloudtrail:StopLogging", name="org-trail")
    record["errorCode"] = "AccessDenied"
    [s] = _signals([record])
    assert s.severity is Severity.HIGH
    assert "denied" in s.reason


def test_a_credential_that_administers_the_service_is_high() -> None:
    before = Event(
        time=T0 - timedelta(days=3),
        source="cloudtrail",
        action="cloudtrail:DescribeTrails",
        credential_id=fx.KEY,
        principal=fx.USER_ARN,
        ip="198.51.100.7",
    )
    f = from_records("ct", [_ct("cloudtrail:UpdateTrail", name="org-trail")])
    [s] = d.defences_impaired(f.impairments, build([before], until=T0), set())
    assert s.severity is Severity.HIGH
    assert "may be routine" in s.reason


def test_github_secret_scanning_turned_off() -> None:
    e = Event(
        time=T0,
        source="github:audit-log",
        action="github:secret_scanning_push_protection.disable",
        credential_id="hashed-token-fake",
        principal="dana-dev",
    )
    [s] = d.github_defences_impaired([e])
    assert (s.detector, s.severity) == (d.IMPAIRED, Severity.CRITICAL)


def test_the_cli_alerts_on_a_stopped_trail(tmp_path: Path) -> None:
    path = tmp_path / "stop.cloudtrail.json"
    path.write_text(json.dumps({"Records": [_ct("cloudtrail:StopLogging", name="org-trail")]}))
    result = CliRunner().invoke(app, ["sense", str(path), "--out", str(tmp_path / "out")])
    assert result.exit_code == EXIT_SIGNALS
    assert "RFX-S-010" in result.output


# -- Quiet sources ----------------------------------------------------------------------------


def _e(source: str, minutes: int) -> Event:
    return Event(time=T0 + timedelta(minutes=minutes), source=source, action="x")


def test_a_source_that_stops_early_is_a_gap() -> None:
    events = [
        _e("cloudtrail", 0),
        _e("cloudtrail", 30),
        _e("entra:signins", 0),
        _e("entra:signins", 400),
    ]
    [q] = quiet_sources(events)
    assert q.source == "cloudtrail"
    assert "Unknown, not quiet" in q.text
    assert quiet_sources([_e("cloudtrail", 0), _e("entra:signins", 60)]) == []


# -- Digest files -----------------------------------------------------------------------------

PREFIX = f"AWSLogs/{fx.ACCOUNT}"
DAY = f"{PREFIX}/CloudTrail/us-east-1/2026/12/11"
DIGESTS = f"{PREFIX}/CloudTrail-Digest/us-east-1/2026/12/11"


def _write_gz(path: Path, data: bytes) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(gzip.compress(data, mtime=0))


def _export(tmp_path: Path) -> tuple[Path, list[str]]:
    """Two hours of a trail: two log files an hour, and a digest for each hour chained to the
    one before."""
    root = tmp_path / "export"
    logs: list[str] = []
    prev: tuple[str, str] | None = None
    for hour in (10, 11):
        listed = []
        for part in (1, 2):
            stamp = f"20261211T{hour}{part:02d}Z"
            key = f"{DAY}/{fx.ACCOUNT}_CloudTrail_us-east-1_{stamp}_fake{part}.json.gz"
            body = json.dumps({"Records": [_ct("s3:ListBuckets", hour * 10 + part)]}).encode()
            _write_gz(root / key, body)
            listed.append({"s3Object": key, "hashValue": hashlib.sha256(body).hexdigest()})
            logs.append(key)
        name = f"CloudTrail-Digest_us-east-1_org-trail_us-east-1_20261211T{hour + 1}0000Z"
        digest_key = f"{DIGESTS}/{fx.ACCOUNT}_{name}.json.gz"
        digest: dict[str, Any] = {
            "awsAccountId": fx.ACCOUNT,
            "digestStartTime": f"2026-12-11T{hour}:00:00Z",
            "digestEndTime": f"2026-12-11T{hour + 1}:00:00Z",
            "digestS3Object": digest_key,
            "logFiles": listed,
        }
        if prev is not None:
            digest["previousDigestS3Object"] = prev[0]
            digest["previousDigestHashValue"] = prev[1]
        raw = json.dumps(digest).encode()
        _write_gz(root / digest_key, raw)
        prev = (digest_key, hashlib.sha256(raw).hexdigest())
    return root, logs


def test_a_whole_export_verifies(tmp_path: Path) -> None:
    root, logs = _export(tmp_path)
    result = verify(root)
    assert result.clean
    assert sorted(result.verified) == sorted(logs)
    out = CliRunner().invoke(app, ["logs", "verify", str(root)])
    assert out.exit_code == 0
    assert "digest chain is whole" in out.output


def test_a_removed_and_an_edited_log_file_are_found(tmp_path: Path) -> None:
    root, logs = _export(tmp_path)
    (root / logs[0]).unlink()
    _write_gz(root / logs[3], b'{"Records": []}')
    result = verify(root)
    assert result.missing == [logs[0]]
    assert result.altered == [logs[3]]
    out = CliRunner().invoke(app, ["logs", "verify", str(root)])
    assert out.exit_code == EXIT_SIGNALS
    assert "ALTERED" in out.output
    assert "MISSING" in out.output


def test_a_rewritten_or_missing_digest_breaks_the_chain(tmp_path: Path) -> None:
    root, _ = _export(tmp_path)
    first = sorted((root / PREFIX / "CloudTrail-Digest").rglob("*.gz"))[0]
    data = json.loads(gzip.decompress(first.read_bytes()))
    data["logFiles"] = data["logFiles"][:1]  # hide a log file by rewriting its digest
    _write_gz(first, json.dumps(data).encode())
    result = verify(root)
    assert len(result.chain_broken) == 1
    assert result.unlisted  # the hidden file is no longer vouched for
    first.unlink()
    assert len(verify(root).chain_gaps) == 1


def test_no_digests_is_a_gap_not_a_pass(tmp_path: Path) -> None:
    root, _ = _export(tmp_path)
    for p in (root / PREFIX / "CloudTrail-Digest").rglob("*.gz"):
        p.unlink()
    out = CliRunner().invoke(app, ["logs", "verify", str(root)])
    assert out.exit_code == EXIT_SIGNALS
    assert "gap, not a pass" in out.output
