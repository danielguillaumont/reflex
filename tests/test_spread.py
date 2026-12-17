"""Spread (BUILD_PLAN 25.2 goal 2, milestone E2): npm and PyPI tokens at intake, a credential
spreading across repositories (RFX-S-013), many exposed at once (RFX-S-014). Every token here is
fake and built at runtime."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest
from typer.testing import CliRunner

from reflex_responder import ai_keys
from reflex_responder.cli import app
from reflex_responder.intake import (
    PLAYBOOK_KINDS,
    REGISTRY_KINDS,
    CredentialKind,
    classify,
)
from reflex_responder.models import Event, Severity
from reflex_responder.sanitize import UnsafeFixture, check_no_secrets
from reflex_responder.sense import detectors
from reflex_responder.sense.inputs import Leak, LeakReport
from reflex_responder.sense.logs import to_sense_event
from reflex_responder.sense.run import run as sense_run

ROOT = Path(__file__).resolve().parents[1]
NPM = "npm_" + "FAKEFAKEFAKEFAKEFAKEFAKEFAKEFAKE0000"  # fake: 36 characters after the prefix
PYPI = "pypi-" + "AgEIcHlwaS5vcmc" + "FAKE" * 20  # fake
T0 = datetime(2026, 3, 15, 12, 0, tzinfo=UTC)


# -- Registry tokens ----------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("value", "kind"), [(NPM, CredentialKind.NPM_TOKEN), (PYPI, CredentialKind.PYPI_TOKEN)]
)
def test_registry_tokens_are_identified(value: str, kind: CredentialKind) -> None:
    assert classify(f"token={value} rest")[0] == kind
    assert kind in REGISTRY_KINDS
    assert kind in PLAYBOOK_KINDS


def test_short_lookalikes_are_not_tokens() -> None:
    assert classify("npm_short")[0] == CredentialKind.UNKNOWN
    assert classify("pypi-short")[0] == CredentialKind.UNKNOWN


@pytest.mark.parametrize("value", [NPM, PYPI])
def test_explain_writes_a_registry_playbook_and_never_the_token(tmp_path: Path, value: str) -> None:
    result = CliRunner().invoke(app, ["explain", "--stdin", "--out", str(tmp_path)], input=value)
    assert result.exit_code == 5, result.output  # use is Unknown
    assert value not in result.output
    [folder] = list(tmp_path.iterdir())
    assert folder.name.startswith("registry-")
    page = (folder / ai_keys.REPORT_MD).read_text("utf-8")
    assert "Unknown" in page
    assert "trusted publish" in page.lower()
    for f in folder.iterdir():
        assert value not in f.read_text("utf-8")


@pytest.mark.parametrize("value", [NPM, PYPI])
def test_a_registry_token_in_a_file_meant_to_hold_none_is_caught(value: str) -> None:
    with pytest.raises(UnsafeFixture):
        check_no_secrets(f"credential: {value}\n", "inventory.yaml")


# -- RFX-S-013 Spreading ------------------------------------------------------------------------


def _ev(action: str, repo: str, minutes: int, cred: str = "tok-1") -> Event:
    return Event(
        time=T0 + timedelta(minutes=minutes),
        source="github:audit-log",
        action=f"github:{action}",
        target=repo,
        credential_id=cred,
        principal="worm-bot",
        ip="203.0.113.9",
        raw_ref=f"audit:{action}:{repo}:{minutes}",
    )


def test_three_repositories_in_an_hour_is_spreading() -> None:
    evs = [_ev("git.push", f"example-org/r{i}", i * 10) for i in range(3)]
    [s] = detectors.spreading(evs)
    assert s.detector == detectors.SPREADING
    assert s.severity == Severity.HIGH
    assert "3 repositories" in s.reason
    assert "reflex outbreak scope" in s.reason


def test_creating_repositories_and_flipping_visibility_is_critical() -> None:
    evs = [
        _ev("repo.create", "worm-bot/dump-1", 0),
        _ev("repo.access", "worm-bot/dump-1", 1),
        _ev("repo.create_actions_secret", "example-org/api", 5),
    ]
    [s] = detectors.spreading(evs)
    assert s.severity == Severity.CRITICAL
    assert "publishes what it stole" in s.reason


def test_ten_repositories_is_critical() -> None:
    evs = [_ev("git.push", f"example-org/r{i}", i) for i in range(10)]
    [s] = detectors.spreading(evs)
    assert s.severity == Severity.CRITICAL
    assert "and 5 more" in s.reason


@pytest.mark.parametrize(
    "evs",
    [
        [_ev("git.push", "example-org/a", 0), _ev("git.push", "example-org/b", 5)],  # two
        [_ev("git.push", f"example-org/r{i}", i * 90) for i in range(4)],  # spread out
        [_ev("git.push", "example-org/a", i) for i in range(20)],  # one repository
        [_ev("repo.archived", f"example-org/r{i}", i) for i in range(5)],  # not a spread action
        [_ev("git.push", f"example-org/r{i}", i, cred=f"tok-{i}") for i in range(5)],  # many tokens
        [_ev("repo.create", "example-org/new", 0)],  # one new repository, left as it was
        [_ev("repo.create", "example-org/a", 0), _ev("repo.access", "example-org/b", 1)],
    ],
)
def test_ordinary_work_is_not_spreading(evs: list[Event]) -> None:
    assert detectors.spreading(evs) == []


def test_a_github_audit_record_reaches_the_detector() -> None:
    record = {
        "action": "repo.create",
        "repo": "worm-bot/dump-1",
        "actor": "worm-bot",
        "hashed_token": "ZmFrZS1oYXNoZWQtdG9rZW4tbm90LXJlYWw=",
        "@timestamp": int(T0.timestamp() * 1000),
    }
    event = to_sense_event("github-audit", record)
    assert event
    assert event.action == "github:repo.create"
    assert event.target == "worm-bot/dump-1"


def test_benign_logs_raise_no_spread() -> None:
    benign = sorted((ROOT / "fixtures" / "sense" / "benign").glob("*.json"))
    result = sense_run(benign, window=timedelta(days=7))
    assert detectors.spreading(result.window) == []


# -- RFX-S-014 Mass exposure --------------------------------------------------------------------


def _leak(n: int, minutes: int, where: str = "example-org/api (alert {n})") -> Leak:
    return Leak(
        credential=f"AKIA00000000{n:04d}EXAMPLE"[:20],
        kind=CredentialKind.AWS_ACCESS_KEY,
        found_at=T0 + timedelta(minutes=minutes),
        where=where.format(n=n),
        scanner="GitHub secret scanning",
    )


def test_five_from_one_repository_in_an_hour_is_mass_exposure() -> None:
    report = LeakReport(leaks=[_leak(n, n * 5) for n in range(5)])
    signals = detectors.mass_exposure(report)
    assert len(signals) == 5
    assert {s.credential for s in signals} == {x.credential for x in report.leaks}
    for s in signals:
        assert s.detector == detectors.MASS_EXPOSURE
        assert "5 credentials exposed in example-org/api" in s.reason


def test_one_commit_counts_as_one_place() -> None:
    report = LeakReport(leaks=[_leak(n, n, where="f{n}.env:1 @ abc1234") for n in range(5)])
    [*signals] = detectors.mass_exposure(report)
    assert len(signals) == 5
    assert "commit abc1234" in signals[0].reason


@pytest.mark.parametrize(
    "leaks",
    [
        [_leak(n, n) for n in range(4)],  # four
        [_leak(n, n * 30) for n in range(5)],  # over two hours
        [_leak(n, n, where=f"example-org/r{n} (alert 1)") for n in range(5)],  # five places
    ],
)
def test_a_few_leaks_are_not_mass_exposure(leaks: list[Leak]) -> None:
    assert detectors.mass_exposure(LeakReport(leaks=leaks)) == []


def test_new_detectors_stay_out_of_older_contenders() -> None:
    for d in (detectors.SPREADING, detectors.MASS_EXPOSURE):
        assert d not in detectors.UP_TO_V2
