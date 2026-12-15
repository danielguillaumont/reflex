"""v0.2 S1: log intake and baseline. Log files must parse into the events Explain sees."""

from __future__ import annotations

import gzip
import json
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import pytest
from typer.testing import CliRunner

from reflex_responder.cli import EXIT_ERROR, EXIT_SIGNALS, app
from reflex_responder.explain import Fixture, run_explain
from reflex_responder.models import Case, Event
from reflex_responder.providers.aws import AwsProvider
from reflex_responder.sense.baseline import Baseline, build, service
from reflex_responder.sense.logs import LogFormatError, load
from reflex_responder.sense.run import run, short
from reflex_responder.sources.aws import AwsSource
from tests import aws_burst, entra_burst, github_burst, sense_logs
from tests import aws_fixture as fx

ROOT = Path(__file__).resolve().parents[1]
SENSE = ROOT / "fixtures" / "sense"


def _key(e: Event) -> tuple[Any, ...]:
    return (e.time, e.action, e.ip, e.user_agent, e.result, e.credential_id)


def _write(tmp_path: Path, name: str, data: Any) -> Path:
    path = tmp_path / name
    path.write_text(json.dumps(data), encoding="utf-8")
    return path


@pytest.fixture(scope="module")
def aws_case(tmp_path_factory: pytest.TempPathFactory) -> Case:
    folder = aws_burst.write(tmp_path_factory.mktemp("burst"))
    fixture = Fixture.load(folder)
    src = AwsSource(case_id=fx.META["case_id"], replay=fixture.store)
    return run_explain(fixture.ref(), AwsProvider(src), fixture.ctx(), mode="replay")


def test_cloudtrail_file_matches_what_explain_traced(aws_case: Case) -> None:
    log = load(SENSE / sense_logs.AWS_FILE)
    assert log.format == "cloudtrail"
    explained = {_key(e) for e in aws_case.events if e.source == "cloudtrail"}
    sensed = {_key(e) for e in log.events}
    assert explained <= sensed
    # Everything Explain didn't trace is outside its 90-day window or from keys it wasn't given.
    assert all(e.credential_id for e in log.events)
    assert {e.principal for e in log.events if e.credential_id == fx.KEY} == {
        f"arn:aws:iam::{fx.ACCOUNT}:user/{fx.USER}"
    }


def test_github_export_parses_every_event() -> None:
    log = load(SENSE / sense_logs.GITHUB_FILE)
    assert log.format == "github-audit"
    assert len(log.events) == len(github_burst.audit_events())
    assert {e.credential_id for e in log.events} == {github_burst.REF.hashed_token}
    assert {e.principal for e in log.events} == {github_burst.LOGIN}


def test_entra_signins_keep_each_secret_apart() -> None:
    log = load(SENSE / sense_logs.ENTRA_FILE)
    assert log.format == "entra-signins"
    by_key = {e.credential_id for e in log.events}
    assert by_key == {entra_burst.KEY_ID, entra_burst.OTHER_KEY}
    assert {e.principal for e in log.events} == {entra_burst.APP_ID}


def test_gzip_and_lookup_events_and_json_lines(tmp_path: Path) -> None:
    records = sense_logs.aws_records()["Records"]
    gz = tmp_path / "trail.json.gz"
    gz.write_bytes(gzip.compress(json.dumps({"Records": records}).encode()))
    lookup = _write(
        tmp_path,
        "lookup.json",
        {"Events": [{"EventId": "1", "CloudTrailEvent": json.dumps(r)} for r in records]},
    )
    lines = tmp_path / "stream.jsonl"
    lines.write_text(
        "\n".join(json.dumps(e) for e in github_burst.audit_events()) + "\n", encoding="utf-8"
    )
    assert load(gz).format == "cloudtrail"
    assert len(load(gz).events) == len(load(lookup).events) == len(records)
    assert load(lookup).format == "cloudtrail-lookup"
    assert load(lines).format == "github-audit"


def test_reflex_timeline_is_read_back(aws_case: Case, tmp_path: Path) -> None:
    path = tmp_path / "timeline.jsonl"
    path.write_text(
        "\n".join(e.model_dump_json() for e in aws_case.events) + "\n", encoding="utf-8"
    )
    log = load(path)
    assert log.format == "reflex-timeline"
    assert {_key(e) for e in log.events} == {_key(e) for e in aws_case.events}


def test_records_without_a_credential_are_skipped(tmp_path: Path) -> None:
    good = sense_logs.aws_records()["Records"][0]
    service_event = {**good, "eventType": "AwsServiceEvent"}
    no_key = {**good, "userIdentity": {"type": "AWSService", "invokedBy": "ec2.amazonaws.com"}}
    person = {
        "createdDateTime": "2026-12-11T10:00:00Z",
        "appId": "x",
        "signInEventTypes": ["interactiveUser"],
    }
    log = load(_write(tmp_path, "mixed.json", {"Records": [good, service_event, no_key]}))
    assert (len(log.events), log.skipped) == (1, 2)
    assert load(_write(tmp_path, "people.json", {"value": [person]})).skipped == 1


@pytest.mark.parametrize(
    "content",
    ['{"hello": "world"}', "[1, 2]", "not json at all\n{", '{"Events": [{"EventId": "1"}]}'],
)
def test_unknown_files_are_refused_without_echoing_them(tmp_path: Path, content: str) -> None:
    path = tmp_path / "odd.json"
    path.write_text(content, encoding="utf-8")
    with pytest.raises(LogFormatError) as err:
        load(path)
    assert "odd.json" in str(err.value)
    assert "world" not in str(err.value)


def test_baseline_learns_only_before_the_window() -> None:
    log = load(SENSE / sense_logs.AWS_FILE)
    result = run([SENSE / sense_logs.AWS_FILE], window=timedelta(hours=24))
    learned = result.baseline.get(fx.KEY)
    assert learned is not None
    assert learned.networks == [aws_burst.CI_IP]
    assert aws_burst.AGENT_IP not in learned.networks
    assert set(learned.services) >= {"sts"}
    assert all(e.time >= result.since for e in result.window)
    assert len(result.window) + learned.events + len(result.responder) <= len(log.events)


def test_summary_flags_new_networks_and_agents() -> None:
    result = run([SENSE / sense_logs.AWS_FILE], window=timedelta(hours=24))
    row = next(r for r in result.summary() if r.credential == fx.KEY)
    assert row.new_networks == [aws_burst.AGENT_IP]
    assert row.learned > 0


def test_saved_baseline_is_used_and_merged(tmp_path: Path) -> None:
    first = run([SENSE / sense_logs.AWS_FILE], window=timedelta(hours=24))
    path = first.baseline.save(tmp_path)
    saved = Baseline.load(path)
    assert saved == first.baseline
    # Learning nothing new from the files, the saved baseline still knows the CI network.
    late = datetime(2026, 1, 1, tzinfo=UTC)
    again = run(
        [SENSE / sense_logs.AWS_FILE], window=timedelta(hours=1), since=late, baseline=saved
    )
    assert again.baseline.get(fx.KEY) is not None
    merged = saved.merge(saved)
    assert merged.credentials[fx.KEY].events == 2 * saved.credentials[fx.KEY].events
    assert merged.credentials[fx.KEY].networks == saved.credentials[fx.KEY].networks


def test_reflex_calls_are_never_learned() -> None:
    events = [
        Event(
            time=datetime(2026, 12, 1, tzinfo=UTC),
            source="cloudtrail",
            action="sts:GetCallerIdentity",
            ip="192.0.2.10",
            user_agent="reflex/0.2 case/x",
            credential_id="AKIAEXAMPLE",
            responder=True,
        )
    ]
    assert build(events, until=None).credentials == {}


def test_service_names() -> None:
    def ev(source: str, action: str) -> Event:
        return Event(time=datetime(2026, 1, 1, tzinfo=UTC), source=source, action=action)

    assert service(ev("cloudtrail", "iam:ListUsers")) == "iam"
    assert service(ev("github:audit-log", "github:repo.download_zip")) == "repo"
    assert service(ev("entra:signIns", "entra:ServicePrincipalSignIn")) == "ServicePrincipalSignIn"


def test_short_credential_display() -> None:
    assert short("AKIA000000001EXAMPLE") == "AKIA000000001EXAMPLE"
    assert short("x" * 44) == "xxxxxxxxxxxx…xxxx"


def test_cli_sense(tmp_path: Path) -> None:
    files = [str(p) for p in sorted(SENSE.glob("*.json"))]
    result = CliRunner().invoke(app, ["sense", *files, "--out", str(tmp_path)])
    assert result.exit_code == EXIT_SIGNALS, result.output  # the Burst is flagged (S2)
    assert "cloudtrail, 51 events" in result.output
    assert "1 new network(s)" in result.output
    # v3.0: the one call with Reflex's user agent came from the leaked GitHub token, not from
    # one of Reflex's identities, so it isn't set aside: it is flagged.
    assert "Set aside" not in result.output
    assert "RFX-S-009" in result.output
    assert (tmp_path / "baseline.json").exists()


def test_cli_sense_refuses_unknown_files(tmp_path: Path) -> None:
    odd = _write(tmp_path, "odd.json", {"hello": "world"})
    result = CliRunner().invoke(app, ["sense", str(odd), "--out", str(tmp_path)])
    assert result.exit_code == EXIT_ERROR
    assert "isn't a log format" in result.output


def test_sense_never_imports_a_cloud_source() -> None:
    """BUILD_PLAN 17.2: Sense reads files only. No module in it may reach the Source layer."""
    import ast

    package = ROOT / "src" / "reflex_responder" / "sense"
    for path in package.glob("*.py"):
        tree = ast.parse(path.read_text(encoding="utf-8"))
        names = [n.module or "" for n in ast.walk(tree) if isinstance(n, ast.ImportFrom)] + [
            a.name for n in ast.walk(tree) if isinstance(n, ast.Import) for a in n.names
        ]
        banned = [n for n in names if n.startswith(("reflex_responder.sources", "boto3", "httpx"))]
        assert not banned, f"{path.name} imports {banned}"


def test_github_export_with_created_at_only(tmp_path: Path) -> None:
    rows = []
    for e in github_burst.audit_events():
        row = {k: v for k, v in e.items() if k != "@timestamp"}
        rows.append({**row, "created_at": e["@timestamp"]})
    log = load(_write(tmp_path, "export.json", rows))
    assert log.format == "github-audit"
    assert len(log.events) == len(rows)


def test_duplicate_deliveries_are_counted_once(tmp_path: Path) -> None:
    once = run([SENSE / sense_logs.AWS_FILE], window=timedelta(hours=24))
    copy = tmp_path / "copy.json"
    copy.write_text((SENSE / sense_logs.AWS_FILE).read_text(encoding="utf-8"), encoding="utf-8")
    twice = run([SENSE / sense_logs.AWS_FILE, copy], window=timedelta(hours=24))
    assert len(twice.window) == len(once.window)
    assert twice.baseline == once.baseline
