"""The v0.2 release gate (BUILD_PLAN 17.6), run on the synthetic fixtures through the CLI."""

from __future__ import annotations

import json
import socket
from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from pathlib import Path
from typing import Any

import pytest
from typer.testing import CliRunner

from reflex_responder.cli import EXIT_SIGNALS, app
from reflex_responder.intake import github_hashed_token
from reflex_responder.models import Event
from reflex_responder.sense import detectors as d
from reflex_responder.sense.alerts import Alert
from reflex_responder.sense.run import SenseRun, run
from tests import aws_burst, entra_burst, fakes, github_burst, sense_logs
from tests import aws_fixture as fx

ROOT = Path(__file__).resolve().parents[1]
SENSE = ROOT / "fixtures" / "sense"
BENIGN = sorted((SENSE / "benign").glob("*.json"))
DAY = timedelta(hours=24)
GITHUB_HASH = github_hashed_token(github_burst.TOKEN)


def _github_leak_report(folder: Path) -> Path:
    """Built at test time: a committed report would hold the fake token gitleaks flags."""
    path = folder / "github-leak.gitleaks.json"
    finding = {
        "RuleID": "github-pat",
        "Secret": github_burst.TOKEN,
        "File": "scripts/release.sh",
        "StartLine": 12,
        "Commit": "c" * 40,
        "Date": github_burst.LEAK.strftime("%Y-%m-%dT%H:%M:%SZ"),
    }
    path.write_text(json.dumps([finding]), encoding="utf-8")
    return path


def _first(
    cred: str, test: Callable[[Event], bool] = lambda e: True
) -> Callable[[SenseRun], datetime]:
    """When the alert should fire: the first window event of ``cred`` that passes ``test``."""

    def pick(result: SenseRun) -> datetime:
        return next(e.time for e in result.window if e.credential_id == cred and test(e))

    return pick


@dataclass
class Scenario:
    name: str
    logs: list[str]
    credential: str
    detectors: list[str]
    detect_by: Callable[[SenseRun], datetime]
    honey: bool = False
    aws_leaks: bool = False
    github_leaks: bool = False
    extra: list[str] = field(default_factory=list)


SCENARIOS = [
    Scenario(
        "aws-burst",
        [sense_logs.AWS_FILE],
        fx.KEY,
        [d.LEAK, d.BURST],
        _first(fx.KEY, lambda e: e.ip == "203.0.113.66"),
        aws_leaks=True,
    ),
    Scenario(
        "honey",
        [sense_logs.HONEY_LOG],
        sense_logs.DECOY_KEY,
        [d.HONEY],
        _first(sense_logs.DECOY_KEY),
        honey=True,
    ),
    Scenario(
        "github-leak",
        [sense_logs.GITHUB_FILE],
        GITHUB_HASH,
        # v3.0: the fixture's one call with Reflex's user agent came from the leaked token, not
        # from one of Reflex's identities, so RFX-S-009 joins the alert (high, one call).
        # v3.0: the token added a webhook and a deploy key (RFX-S-011)
        [d.FOOTHOLD, d.LEAK, d.POSING],
        _first(GITHUB_HASH, lambda e: e.time >= github_burst.LEAK),
        github_leaks=True,
    ),
    Scenario(
        "session-theft",
        [sense_logs.SESSION_LOG],
        sense_logs.CI_SESSION,
        [d.SESSION],
        _first(sense_logs.CI_SESSION, lambda e: e.ip == sense_logs.THIEF_IP),
    ),
    Scenario(
        "llmjacking",
        [sense_logs.AI_LOG],
        sense_logs.AI_KEY,
        [d.AI_SPEND],
        _first(sense_logs.AI_KEY, lambda e: e.action.startswith("bedrock:")),
    ),
    Scenario(
        "entra-secret",
        [sense_logs.ENTRA_FILE],
        entra_burst.KEY_ID,
        [d.WORKLOAD],
        _first(entra_burst.KEY_ID, lambda e: e.ip == "203.0.113.88"),
    ),
]


def _sense(tmp_path: Path, logs: list[Path], *extra: str) -> tuple[Any, list[Alert]]:
    out = tmp_path / "out"
    result = CliRunner().invoke(app, ["sense", *map(str, logs), "--out", str(out), *extra])
    path = out / "alerts.jsonl"
    alerts = [Alert.model_validate_json(x) for x in path.read_text("utf-8").splitlines()]
    return result, alerts


def _options(s: Scenario, tmp_path: Path) -> list[str]:
    opts = []
    if s.honey:
        opts += ["--honey", str(SENSE / sense_logs.HONEY_LIST)]
    if s.aws_leaks:
        opts += ["--leaks", str(SENSE / sense_logs.LEAKS)]
    if s.github_leaks:
        opts += ["--leaks", str(_github_leak_report(tmp_path))]
    return opts


# -- Detection and time to detect -------------------------------------------------------------


@pytest.mark.parametrize("s", SCENARIOS, ids=lambda s: s.name)
def test_gate_each_attack_raises_exactly_one_alert(s: Scenario, tmp_path: Path) -> None:
    logs = [SENSE / name for name in s.logs]
    result, alerts = _sense(tmp_path, logs, *_options(s, tmp_path))
    assert result.exit_code == EXIT_SIGNALS, result.output
    [alert] = [a for a in alerts if a.credential == s.credential]
    # v3.0: a credential the leaked one made may raise its own foothold alert (RFX-S-011).
    others = [a for a in alerts if a.credential != s.credential]
    assert all(a.detectors == [d.FOOTHOLD] for a in others), others
    assert alert.detectors == sorted(s.detectors)
    expected = s.detect_by(run(logs, window=DAY))
    assert alert.first_signal == expected, "time to detect"
    assert alert.next.startswith("reflex explain ")


def test_gate_burst_is_detected_by_its_fifth_call() -> None:
    result = run([SENSE / sense_logs.AWS_FILE], window=DAY)
    [signal] = d.new_place_burst(result.window, result.baseline, result.issued)
    attack = [e for e in result.window if e.credential_id == fx.KEY]
    assert signal.time <= attack[4].time


def test_gate_attacks_and_benign_together(tmp_path: Path) -> None:
    logs = sorted(SENSE.glob("*.json")) + BENIGN
    opts = [
        "--honey",
        str(SENSE / sense_logs.HONEY_LIST),
        "--leaks",
        str(SENSE / sense_logs.LEAKS),
        "--leaks",
        str(_github_leak_report(tmp_path)),
    ]
    result, alerts = _sense(tmp_path, logs, *opts)
    assert result.exit_code == EXIT_SIGNALS
    attacked = sorted(s.credential for s in SCENARIOS)
    assert sorted(a.credential for a in alerts if a.credential in attacked) == attacked
    # v3.0: aws-burst's second key created an IAM user, its own foothold alert
    extra = [a for a in alerts if a.credential not in attacked]
    assert [(a.credential, a.detectors) for a in extra] == [(aws_burst.CHILD_KEY, [d.FOOTHOLD])]


# -- False alerts -----------------------------------------------------------------------------


def test_gate_benign_corpus_raises_nothing(tmp_path: Path) -> None:
    result, alerts = _sense(tmp_path, BENIGN)
    assert result.exit_code == 0, result.output
    assert alerts == []
    assert "No alerts." in result.output
    assert "No alerts." in (tmp_path / "out" / "alerts.md").read_text("utf-8")


# -- Secret hygiene ---------------------------------------------------------------------------


def test_gate_no_scanner_secret_reaches_any_output(tmp_path: Path) -> None:
    aws_secret = fakes.aws_secret()
    rows = [
        {
            "DetectorName": "AWS",
            "Raw": fx.KEY,
            "RawV2": f"{fx.KEY}:{aws_secret}",
            "SourceMetadata": {"Data": {"Git": {"file": "a.env", "line": 1}}},
        },
        {
            "DetectorName": "Github",
            "Raw": github_burst.TOKEN,
            "SourceMetadata": {"Data": {"Git": {"file": "b.sh", "line": 2}}},
        },
        {
            "DetectorName": "Azure",
            "Raw": entra_burst.SECRET,
            "SourceMetadata": {"Data": {"Git": {"file": "c.json", "line": 3}}},
        },
    ]
    report = tmp_path / "trufflehog.jsonl"
    report.write_text("\n".join(json.dumps(r) for r in rows) + "\n", encoding="utf-8")
    logs = sorted(SENSE.glob("*.json"))
    result, alerts = _sense(tmp_path, logs, "--leaks", str(report))
    assert result.exit_code == EXIT_SIGNALS
    assert {a.credential for a in alerts} >= {fx.KEY, GITHUB_HASH}
    texts = [result.output] + [p.read_text("utf-8") for p in (tmp_path / "out").iterdir()]
    for secret in [aws_secret, github_burst.TOKEN, entra_burst.SECRET]:
        assert all(secret not in t for t in texts)


def test_gate_a_broken_report_never_echoes_its_secret(tmp_path: Path) -> None:
    report = tmp_path / "broken.json"
    report.write_text(f'[{{"Secret": "{github_burst.TOKEN}"', encoding="utf-8")
    result = CliRunner().invoke(
        app, ["sense", str(SENSE / sense_logs.AWS_FILE), "--leaks", str(report)]
    )
    assert result.exit_code != 0
    assert github_burst.TOKEN not in result.output
    assert github_burst.TOKEN not in repr(result.exception)


# -- No cloud calls ---------------------------------------------------------------------------


def test_gate_sense_opens_no_network_connection(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    def refuse(*args: object, **kwargs: object) -> None:
        raise AssertionError("reflex sense tried to open a network connection")

    monkeypatch.setattr(socket.socket, "connect", refuse)
    monkeypatch.setattr(socket, "create_connection", refuse)
    monkeypatch.setattr(socket, "getaddrinfo", refuse)
    result, alerts = _sense(
        tmp_path,
        sorted(SENSE.glob("*.json")) + BENIGN,
        "--honey",
        str(SENSE / sense_logs.HONEY_LIST),
        "--leaks",
        str(SENSE / sense_logs.LEAKS),
    )
    assert result.exit_code == EXIT_SIGNALS, result.output
    assert alerts
