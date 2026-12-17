"""v9.0 K2: RFX-S-021 (new subject) and RFX-S-022 (off the runners)."""

from __future__ import annotations

import ipaddress
import json
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest
from typer.testing import CliRunner

from reflex_responder.cli import app
from reflex_responder.corpus.generate import START, generate
from reflex_responder.sense import detectors as d
from reflex_responder.sense.run import detect, run
from reflex_responder.shadow.policy import load as load_policy
from reflex_responder.trust.oidc import OidcConfig
from reflex_responder.trust.oidc import load as load_oidc

ROOT = Path(__file__).resolve().parents[1]
SIG = ROOT / "fixtures" / "trust" / "signals"
SINCE = datetime(2026, 12, 7, tzinfo=UTC)
TRUST = {d.NEW_SUBJECT, d.OFF_RUNNERS}


def _found(oidc: OidcConfig | None) -> list[list[str]]:
    got = detect(run([SIG / "cloudtrail.json"], window=timedelta(days=1), since=SINCE), oidc=oidc)
    return [
        [s.detector, (s.principal or "").split("/")[1], s.reason.split(" minted")[0], s.severity]
        for s in got
        if s.detector in TRUST
    ]


def test_the_fixtures_raise_exactly_the_labelled_signals() -> None:
    want = json.loads((SIG / "labels.json").read_text("utf-8"))
    assert sorted(_found(load_oidc(SIG / "oidc.yaml"))) == sorted(want)


def test_without_oidc_yaml_only_a_known_roles_new_subjects_raise() -> None:
    got = _found(None)
    assert {g[0] for g in got} == {d.NEW_SUBJECT}
    assert all(g[1] == "deploy-app" for g in got)  # a role with no history stays quiet


def test_the_signal_is_the_session_and_its_role() -> None:
    got = detect(
        run([SIG / "cloudtrail.json"], window=timedelta(days=1), since=SINCE),
        oidc=load_oidc(SIG / "oidc.yaml"),
    )
    off = next(s for s in got if s.detector == d.OFF_RUNNERS)
    assert off.credential.startswith("ASIA")
    assert off.principal == "arn:aws:sts::111111111111:assumed-role/deploy-web/GitHubActions"
    assert off.networks == ["198.51.100.7"]


def test_the_baseline_learns_each_roles_subjects(tmp_path: Path) -> None:
    result = run([SIG / "cloudtrail.json"], window=timedelta(days=1), since=SINCE)
    role = "arn:aws:iam::111111111111:role/deploy-app"
    assert result.baseline.subjects[role] == ["repo:example-org/app:ref:refs/heads/main"]
    path = result.baseline.save(tmp_path)
    again = type(result.baseline).load(path)
    assert again.merge(result.baseline).subjects == result.baseline.subjects


def test_the_policy_revokes_off_the_runners_and_asks_on_a_new_subject() -> None:
    for name in ("react/example.yaml", "shadow/default.yaml"):
        rules = load_policy(ROOT / "src" / "reflex_responder" / name)
        acts = {r.do for r in rules.policies if set(r.when.detectors) & TRUST}
        assert acts == {"aws.revoke_role_sessions", "aws.close_trust"}, name


def test_sense_names_the_gap_without_runner_ranges(tmp_path: Path) -> None:
    out = CliRunner().invoke(
        app,
        [
            "sense",
            str(SIG / "cloudtrail.json"),
            "--since",
            "2026-12-07T00:00:00Z",
            "--out",
            str(tmp_path),
        ],
    )
    assert out.exit_code == 5
    assert "RFX-S-022) can't be told" in out.output
    out = CliRunner().invoke(
        app,
        [
            "sense",
            str(SIG / "cloudtrail.json"),
            "--since",
            "2026-12-07T00:00:00Z",
            "--oidc",
            str(SIG / "oidc.yaml"),
            "--out",
            str(tmp_path),
        ],
    )
    assert "RFX-S-022" in out.output
    assert "can't be told" not in out.output


@pytest.mark.parametrize("seed", [111])
def test_a_benign_corpus_raises_neither(seed: int, tmp_path: Path) -> None:
    generate(seed, tmp_path, days=14)
    files = sorted((tmp_path / "cloudtrail").glob("*.json"))
    oidc = OidcConfig(
        owners=frozenset({"reflex-lab"}),
        runners=(ipaddress.ip_network("198.51.100.0/25"),),
        actions=(ipaddress.ip_network("198.51.100.128/26"),),
        has_ranges=True,
    )
    result = run(files, window=timedelta(days=7), since=START + timedelta(days=7))
    assert result.exchanges
    assert not {s.detector for s in detect(result, oidc=oidc)} & TRUST


def test_oidc_yaml_refuses_unknown_keys(tmp_path: Path) -> None:
    bad = tmp_path / "oidc.yaml"
    bad.write_text("owners: [a]\nrunner: [10.0.0.0/8]\n", encoding="utf-8")
    with pytest.raises(ValueError, match="unknown key"):
        load_oidc(bad)
