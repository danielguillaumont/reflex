"""v0.2 S2: honey touch, known leak used, machine-speed burst from a new place."""

from __future__ import annotations

import json
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import pytest
from typer.testing import CliRunner

from reflex_responder.cli import EXIT_SIGNALS, app
from reflex_responder.intake import github_hashed_token
from reflex_responder.models import Event, Result
from reflex_responder.sense import detectors as d
from reflex_responder.sense.baseline import Baseline, build
from reflex_responder.sense.inputs import HoneyList, InputError, LeakReport, load_leaks
from reflex_responder.sense.run import detect, run
from tests import aws_burst, entra_burst, fakes, github_burst, sense_logs
from tests import aws_fixture as fx

ROOT = Path(__file__).resolve().parents[1]
SENSE = ROOT / "fixtures" / "sense"
LOGS = sorted(SENSE.glob("*.json"))
DAY = timedelta(hours=24)


def _ev(t: datetime, ip: str, *, cred: str = "AKIAEXAMPLE", ua: str = "cli", **kw: Any) -> Event:
    return Event(
        time=t,
        source="cloudtrail",
        action="iam:ListUsers",
        ip=ip,
        user_agent=ua,
        credential_id=cred,
        raw_ref=f"r{t.timestamp()}",
        **kw,
    )


def _run_cli(tmp_path: Path, *extra: str) -> Any:
    args = ["sense", *map(str, LOGS), "--out", str(tmp_path / "out"), *extra]
    return CliRunner().invoke(app, args)


def _trufflehog(tmp_path: Path, rows: list[dict[str, Any]]) -> Path:
    path = tmp_path / "trufflehog.jsonl"
    path.write_text("\n".join(json.dumps(r) for r in rows) + "\n", encoding="utf-8")
    return path


def _th(detector: str, raw: str, ts: str | None, **extra: Any) -> dict[str, Any]:
    git = {"commit": "f" * 40, "file": "app/config.py", "line": 7}
    if ts:
        git["timestamp"] = ts
    return {
        "SourceMetadata": {"Data": {"Git": git}},
        "SourceType": 16,
        "DetectorType": 2,
        "DetectorName": detector,
        "DecoderName": "PLAIN",
        "Verified": False,
        "Raw": raw,
        **extra,
    }


# -- Whole run on the committed fixtures -------------------------------------------------------


def test_fixtures_raise_exactly_the_expected_signals(tmp_path: Path) -> None:
    result = _run_cli(
        tmp_path,
        "--honey",
        str(SENSE / sense_logs.HONEY_LIST),
        "--leaks",
        str(SENSE / sense_logs.LEAKS),
    )
    assert result.exit_code == EXIT_SIGNALS, result.output
    lines = (tmp_path / "out" / "signals.jsonl").read_text(encoding="utf-8").splitlines()
    got = sorted((s["detector"], s["credential"]) for s in map(json.loads, lines))
    assert got == [
        (d.HONEY, sense_logs.DECOY_KEY),
        (d.LEAK, fx.KEY),
        (d.BURST, fx.KEY),
        (d.SESSION, sense_logs.CI_SESSION),
        (d.AI_SPEND, sense_logs.AI_KEY),
        (d.WORKLOAD, entra_burst.KEY_ID),
        # v3.0: the GitHub fixture's one call with Reflex's user agent was made with the leaked
        # token, not by one of Reflex's identities, so it is flagged (high: a single call).
        (d.POSING, github_hashed_token(github_burst.TOKEN)),
        # v3.0: footholds. The burst's second key created an IAM user; the GitHub token added
        # a webhook and a deploy key.
        (d.FOOTHOLD, aws_burst.CHILD_KEY),
        (d.FOOTHOLD, github_hashed_token(github_burst.TOKEN)),
    ]
    assert "27 calls in 23 s from 203.0.113.66" in result.output
    assert "19 denied" in result.output


def test_no_inputs_means_no_honey_or_leak_signals(tmp_path: Path) -> None:
    result = _run_cli(tmp_path)
    assert result.exit_code == EXIT_SIGNALS
    assert d.BURST in result.output
    assert d.HONEY not in result.output
    assert d.LEAK not in result.output


# -- RFX-S-003 burst --------------------------------------------------------------------------


def test_burst_fires_at_its_fifth_call() -> None:
    result = run([SENSE / sense_logs.AWS_FILE], window=DAY)
    [signal] = d.new_place_burst(result.window, result.baseline)
    burst = [e for e in result.window if e.credential_id == fx.KEY]
    assert signal.first_event == burst[0].time == aws_burst.BURST_AT
    assert signal.time == burst[4].time
    assert signal.networks == [aws_burst.AGENT_IP]
    assert len(signal.evidence) == 27


def test_fast_run_from_a_known_place_is_not_a_signal() -> None:
    t0 = datetime(2026, 12, 11, 6, tzinfo=UTC)
    learned = build([_ev(t0 - timedelta(days=1), "198.51.100.20")], until=t0)
    deploy = [_ev(t0 + timedelta(seconds=i), "198.51.100.20") for i in range(30)]
    assert d.new_place_burst(deploy, learned) == []


def test_slow_activity_from_a_new_place_is_not_a_burst() -> None:
    t0 = datetime(2026, 12, 11, 6, tzinfo=UTC)
    slow = [_ev(t0 + timedelta(seconds=6 * i), "203.0.113.5") for i in range(10)]
    assert d.new_place_burst(slow, Baseline()) == []


def test_burst_from_a_credential_with_no_history() -> None:
    t0 = datetime(2026, 12, 11, 6, tzinfo=UTC)
    fresh = [_ev(t0 + timedelta(seconds=i), "203.0.113.5", result=Result.DENIED) for i in range(6)]
    [signal] = d.new_place_burst(fresh, Baseline())
    assert "no history" in signal.reason
    assert "6 denied" in signal.reason


def test_a_new_user_agent_alone_is_enough() -> None:
    t0 = datetime(2026, 12, 11, 6, tzinfo=UTC)
    learned = build([_ev(t0 - timedelta(days=1), "198.51.100.20")], until=t0)
    run_ = [_ev(t0 + timedelta(seconds=i), "198.51.100.20", ua="curl/8.0") for i in range(5)]
    [signal] = d.new_place_burst(run_, learned)
    assert "new user agent 'curl/8.0'" in signal.reason


# -- RFX-S-001 honey --------------------------------------------------------------------------


def test_honey_matches_entra_apps_by_principal() -> None:
    result = run([SENSE / sense_logs.ENTRA_FILE], window=DAY)
    honey = HoneyList(principals={entra_burst.APP_ID})
    signals = d.honey_touch(result.window, honey)
    assert {s.credential for s in signals} == {entra_burst.KEY_ID, entra_burst.OTHER_KEY}


def test_honey_list_rejects_unknown_keys(tmp_path: Path) -> None:
    bad = tmp_path / "honey.yaml"
    bad.write_text("aws_keys: [x]\n", encoding="utf-8")
    with pytest.raises(InputError, match="unknown keys"):
        HoneyList.load(bad)


# -- RFX-S-002 known leak ---------------------------------------------------------------------


def test_leaked_github_token_is_matched_by_hash_and_never_written(tmp_path: Path) -> None:
    report = tmp_path / "gitleaks.json"
    finding = {
        "RuleID": "github-pat",
        "Secret": github_burst.TOKEN,
        "Match": f"token = {github_burst.TOKEN}",
        "File": "scripts/release.sh",
        "StartLine": 12,
        "Commit": "c" * 40,
        "Date": "2026-12-11T10:02:00Z",
    }
    report.write_text(json.dumps([finding]), encoding="utf-8")
    result = _run_cli(tmp_path, "--leaks", str(report))
    assert result.exit_code == EXIT_SIGNALS
    hashed = github_hashed_token(github_burst.TOKEN)
    lines = (tmp_path / "out" / "signals.jsonl").read_text(encoding="utf-8")
    assert {(s["detector"], s["credential"]) for s in map(json.loads, lines.splitlines())} >= {
        (d.LEAK, hashed)
    }
    for text in [result.output, lines, (tmp_path / "out" / "baseline.json").read_text("utf-8")]:
        assert github_burst.TOKEN not in text


def test_trufflehog_lines_aws_github_and_entra(tmp_path: Path) -> None:
    secret = fakes.aws_secret()
    rows = [
        _th(
            "AWS",
            fx.KEY,
            "2026-12-11 10:02:00 +0000",
            RawV2=f"{fx.KEY}:{secret}",
            SecretParts={"access_key_id": fx.KEY, "secret_access_key": secret},
        ),
        _th("Github", github_burst.TOKEN, "2026-12-11 02:02:00 -0800 PST"),
        _th("Azure", entra_burst.SECRET, None),
        _th("AWS", "REDACTED", None),
    ]
    report = load_leaks([_trufflehog(tmp_path, rows)])
    found = report.by_credential()
    assert set(found) == {fx.KEY, github_hashed_token(github_burst.TOKEN)}
    assert report.unmatchable == 2
    when = datetime(2026, 12, 11, 10, 2, tzinfo=UTC)
    assert {leak.found_at for leak in found.values()} == {when}
    assert all(leak.scanner == "trufflehog" for leak in found.values())
    for leak in found.values():
        assert secret not in repr(leak)
        assert github_burst.TOKEN not in repr(leak)


def test_leak_found_after_every_use_is_not_a_signal() -> None:
    result = run([SENSE / sense_logs.AWS_FILE], window=DAY)
    later = load_leaks([SENSE / sense_logs.LEAKS])
    moved = LeakReport(
        [
            type(leak)(leak.credential, leak.kind, datetime(2027, 1, 1, tzinfo=UTC), "x", "y")
            for leak in later.leaks
        ]
    )
    assert d.known_leak(result.window, moved) == []


def test_leak_without_a_date_counts_every_use() -> None:
    result = run([SENSE / sense_logs.AWS_FILE], window=DAY)
    report = load_leaks([SENSE / sense_logs.LEAKS])
    undated = LeakReport(
        [type(leak)(leak.credential, leak.kind, None, "x", "y") for leak in report.leaks]
    )
    [signal] = d.known_leak(result.window, undated)
    assert "date unknown" in signal.reason


def test_earliest_finding_wins() -> None:
    report = load_leaks([SENSE / sense_logs.LEAKS])
    leak = report.leaks[0]
    assert leak.found_at is not None
    early = type(leak)(leak.credential, leak.kind, leak.found_at - timedelta(days=3), "a", "b")
    both = LeakReport([leak, early])
    assert both.by_credential()[leak.credential].where == "a"


@pytest.mark.parametrize("content", ['{"x": 1}', "[1]", "garbage\n{"])
def test_bad_reports_are_refused_without_echoing_them(tmp_path: Path, content: str) -> None:
    path = tmp_path / "report.json"
    path.write_text(content, encoding="utf-8")
    with pytest.raises(InputError) as err:
        load_leaks([path])
    assert "report.json" in str(err.value)
    assert "garbage" not in str(err.value)


def test_gitleaks_null_report_is_empty(tmp_path: Path) -> None:
    path = tmp_path / "empty.json"
    path.write_text("null\n", encoding="utf-8")
    assert load_leaks([path]).leaks == []


def test_detect_orders_signals_by_time() -> None:
    result = run([SENSE / sense_logs.AWS_FILE, SENSE / sense_logs.HONEY_LOG], window=DAY)
    signals = detect(
        result,
        honey=HoneyList.load(SENSE / sense_logs.HONEY_LIST),
        leaks=load_leaks([SENSE / sense_logs.LEAKS]),
    )
    assert [s.time for s in signals] == sorted(s.time for s in signals)
    assert signals[0].detector == d.HONEY
