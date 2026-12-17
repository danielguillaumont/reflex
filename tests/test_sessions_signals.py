"""v8.0 H2: RFX-S-019 phished sign-in and RFX-S-020 foothold after a risky sign-in
(BUILD_PLAN 28.2 goal 2). Fake people, fake IDs and documentation networks throughout."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta
from pathlib import Path

from typer.testing import CliRunner

from reflex_responder.cli import EXIT_SIGNALS, app
from reflex_responder.models import Severity
from reflex_responder.sense import detectors as d
from reflex_responder.sense.run import detect, run
from reflex_responder.sense.signals import Signal
from reflex_responder.sessions import signins as si
from reflex_responder.shadow.policy import load as load_policy

ROOT = Path(__file__).resolve().parents[1]
FIX = ROOT / "fixtures" / "sessions" / "example"
BENIGN = ROOT / "fixtures" / "sessions" / "benign"
SINCE = datetime(2026, 11, 20, tzinfo=UTC)
LOGS = [FIX / "entra-signins.json", FIX / "entra-audit.json", FIX / "github-audit.jsonl"]
LINKS = {"alice-dev": "alice@example.com", "bob-dev": "bob@example.com"}


def _signals(paths: list[Path], links: dict[str, str] | None = LINKS) -> list[Signal]:
    return detect(run(paths, window=timedelta(days=7), since=SINCE), links=links)


def _by(signals: list[Signal], detector: str) -> dict[str, list[Signal]]:
    out: dict[str, list[Signal]] = {}
    for s in signals:
        if s.detector == detector:
            out.setdefault(s.credential, []).append(s)
    return out


def test_a_first_device_code_sign_in_is_a_phished_sign_in() -> None:
    hits = _by(_signals(LOGS), d.PHISHED_SIGNIN)
    assert set(hits) == {"person:alice@example.com", "person:bob@example.com"}
    alice = hits["person:alice@example.com"][0]
    assert alice.severity == Severity.HIGH
    assert "203.0.113.50" in alice.networks
    # carol used device code before the window; dave's failed: neither is raised.


def test_a_device_method_and_token_after_it_are_footholds() -> None:
    hits = _by(_signals(LOGS), d.PERSON_FOOTHOLD)
    alice = sorted(hits["person:alice@example.com"], key=lambda s: s.time)
    assert [s.title.split(" ")[0] for s in alice] == ["Device", "Security", "New"]
    assert [s.severity for s in alice] == [Severity.HIGH, Severity.HIGH, Severity.MEDIUM]
    assert alice[2].source == d.PERSON_GITHUB
    assert len(hits["person:bob@example.com"]) == 1  # registering and adding an owner: one
    assert "person:dave@example.com" not in hits  # a new phone with no risky sign-in


def test_without_users_a_github_token_is_not_joined() -> None:
    hits = _by(_signals(LOGS, links=None), d.PERSON_FOOTHOLD)
    assert all(s.source == d.PERSON_SOURCE for v in hits.values() for s in v)


def test_a_device_code_sign_in_to_an_ordinary_app_is_medium() -> None:
    t = SINCE + timedelta(hours=1)
    people = si.Records(
        signins=[
            si.SignIn(
                t,
                "u1",
                "x@example.com",
                "app",
                "App",
                "198.51.100.7",
                True,
                True,
                "none",
                "s1",
                None,
                True,
            )
        ]
    )
    (s,) = d.phished_signin(people, since=SINCE)
    assert s.severity == Severity.MEDIUM
    # Used from another network within the hour, it is high.
    people.signins.append(
        si.SignIn(
            t + timedelta(minutes=2),
            "u1",
            "x@example.com",
            "app",
            "App",
            "203.0.113.8",
            False,
            False,
            "refreshToken",
            "s1",
            None,
            True,
        )
    )
    (s,) = d.phished_signin(people, since=SINCE)
    assert s.severity == Severity.HIGH
    assert s.time == t + timedelta(minutes=2)


def test_people_never_become_credential_events() -> None:
    result = run(
        [FIX / "entra-signins.json", FIX / "entra-audit.json"],
        window=timedelta(days=7),
        since=SINCE,
    )
    # People's sign-ins are skipped as events, as since v0.2; the build bot's app sign-in isn't.
    assert [e.raw_ref for e in result.window] == ["signin:fake-signin-sp"]
    assert result.people.signins


def test_benign_people_raise_neither() -> None:
    paths = sorted(p for p in BENIGN.iterdir() if p.name.startswith("people."))
    from reflex_responder.sessions.scope import read_people

    links = {p.github: p.name for p in read_people(BENIGN / "users.json").people if p.github}
    found = {s.detector for s in _signals(paths, links)}
    assert not found & {d.PHISHED_SIGNIN, d.PERSON_FOOTHOLD}
    corpus = sorted((ROOT / "fixtures" / "sense" / "benign").glob("*.json"))
    found = {s.detector for s in _signals(corpus)}
    assert not found & {d.PHISHED_SIGNIN, d.PERSON_FOOTHOLD}


def test_the_example_policy_asks_a_person() -> None:
    policy = load_policy(ROOT / "src" / "reflex_responder" / "react" / "example.yaml")
    signals = [s for s in _signals(LOGS) if s.detector in (d.PHISHED_SIGNIN, d.PERSON_FOOTHOLD)]
    acted = {r.do for s in signals for r in policy.policies if r.matches(s)}
    assert acted == {"entra.evict_person", "github.evict_person"}


def test_sense_cli(tmp_path: Path) -> None:
    args = ["sense", *map(str, LOGS), "--since", "2026-11-20T00:00:00Z"]
    result = CliRunner().invoke(app, [*args, "--out", str(tmp_path / "a")])
    assert result.exit_code == EXIT_SIGNALS, result.output
    assert "can't be joined to its person" in result.output
    assert "reflex sessions scope" in (tmp_path / "a" / "alerts.md").read_text("utf-8")
    result = CliRunner().invoke(
        app, [*args, "--users", str(FIX / "users.json"), "--out", str(tmp_path / "b")]
    )
    assert result.exit_code == EXIT_SIGNALS
    assert "can't be joined" not in result.output
