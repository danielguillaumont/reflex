"""v0.3 H1: the synthetic organisation, its attacks and the day-by-day scorer."""

from __future__ import annotations

import ast
import ipaddress
import json
import time
from pathlib import Path
from typing import Any

import pytest
from typer.testing import CliRunner

from reflex_responder.cli import EXIT_SIGNALS, app
from reflex_responder.corpus.generate import generate, load_labels, log_files
from reflex_responder.corpus.score import Score, markdown, score
from reflex_responder.sense.inputs import HoneyList, load_leaks
from reflex_responder.sense.logs import load_all

ROOT = Path(__file__).resolve().parents[1]
DOC_NETS = [ipaddress.ip_network("198.51.100.0/24"), ipaddress.ip_network("203.0.113.0/24")]
TUNING_SEED = 1  # BUILD_PLAN 18.6: tests use tuning seeds; held-out seeds are for results only


@pytest.fixture(scope="module")
def month(tmp_path_factory: pytest.TempPathFactory) -> Path:
    folder = tmp_path_factory.mktemp("corpus") / f"seed-{TUNING_SEED}"
    generate(TUNING_SEED, folder)
    return folder


@pytest.fixture(scope="module")
def scored(month: Path) -> Score:
    return score(month)


def _files(folder: Path) -> dict[str, bytes]:
    return {
        p.relative_to(folder).as_posix(): p.read_bytes() for p in folder.rglob("*") if p.is_file()
    }


def _records(folder: Path) -> list[dict[str, Any]]:
    out: list[dict[str, Any]] = []
    for p in sorted((folder / "cloudtrail").glob("*.json")):
        out += json.loads(p.read_text(encoding="utf-8"))["Records"]
    return out


# -- Generation -------------------------------------------------------------------------------


def test_same_seed_gives_identical_bytes(tmp_path: Path) -> None:
    generate(7, tmp_path / "a", days=14)
    generate(7, tmp_path / "b", days=14)
    assert _files(tmp_path / "a") == _files(tmp_path / "b")


def test_different_seeds_differ(tmp_path: Path) -> None:
    generate(7, tmp_path / "a", days=14)
    generate(8, tmp_path / "b", days=14)
    assert _files(tmp_path / "a") != _files(tmp_path / "b")


def test_too_short_is_refused(tmp_path: Path) -> None:
    with pytest.raises(ValueError, match="at least 14 days"):
        generate(1, tmp_path, days=10)


def test_everything_is_fake(month: Path) -> None:
    """CLAUDE.md: fake keys ending in EXAMPLE, documentation addresses, account 111111111111."""
    for r in _records(month):
        who = r["userIdentity"]
        if "accessKeyId" in who:
            assert who["accessKeyId"].endswith("EXAMPLE")
        assert r["recipientAccountId"] == "111111111111"
        ip = r["sourceIPAddress"]
        if not ip.endswith(".amazonaws.com"):
            assert any(ipaddress.ip_address(ip) in n for n in DOC_NETS), ip
    signins = json.loads((month / "entra-signins.json").read_text(encoding="utf-8"))["value"]
    audit = [json.loads(x) for x in (month / "github-audit.json").read_text("utf-8").splitlines()]
    for ip in [s["ipAddress"] for s in signins] + [a["actor_ip"] for a in audit]:
        assert any(ipaddress.ip_address(ip) in n for n in DOC_NETS), ip
    meta = json.loads((month / "corpus.json").read_text(encoding="utf-8"))
    assert "Synthetic" in meta["note"]


def test_the_month_has_the_planned_shape(month: Path) -> None:
    meta = json.loads((month / "corpus.json").read_text(encoding="utf-8"))
    assert meta["days"] == 30
    assert meta["events"] > 10_000
    creds = json.loads((month / "credentials.json").read_text(encoding="utf-8"))
    kinds = {c["archetype"] for c in creds}
    assert {"person", "job", "saas", "bedrock-app", "entra-app", "ci-session"} <= kinds
    assert {"github-bot", "github-person", "person-new-to-bedrock", "decoy"} <= kinds
    long_lived = [c for c in creds if c["archetype"] not in ("ci-session", "decoy")]
    assert 40 <= len(long_lived) <= 100


def test_labels_point_at_real_events(month: Path) -> None:
    labels = load_labels(month)
    assert [lb.kind for lb in labels] == [
        "aws-leak-burst",
        "honey",
        "github-leak",
        "session-theft",
        "llmjacking",
        "entra-secret",
        "slow-attacker",
        "inside-runner-range",
    ]
    refs = {e.raw_ref for f in load_all(log_files(month)) for e in f.events}
    for lb in labels:
        assert lb.events, lb.kind
        assert set(lb.events) <= refs, lb.kind
        assert lb.start <= lb.end
        assert lb.variant == (lb.kind in ("slow-attacker", "inside-runner-range"))


def test_inputs_match_the_attacks(month: Path) -> None:
    labels = {lb.kind: lb for lb in load_labels(month)}
    honey = HoneyList.load(month / "inputs" / "honey.yaml")
    assert labels["honey"].credential in honey.credentials
    assert len(honey.credentials) == 3  # two decoys stay untouched
    leaks = load_leaks([month / "inputs" / "leaks.gitleaks.json"]).by_credential()
    assert set(leaks) == {labels["aws-leak-burst"].credential, labels["github-leak"].credential}
    for kind in ("aws-leak-burst", "github-leak"):
        lb = labels[kind]
        assert lb.exposed_at == leaks[lb.credential].found_at
        assert lb.exposed_at is not None
        assert lb.exposed_at < lb.start


# -- Scoring ----------------------------------------------------------------------------------


def test_score_finds_every_v02_style_attack_on_a_tuning_seed(scored: Score) -> None:
    s = scored
    main = [a for a in s.attacks if not a.label.variant]
    assert len(main) == 6
    missed = [(a.label.kind, a.label.expected, a.detectors) for a in main if not a.as_expected]
    assert not missed
    assert s.benign_days > 500
    assert s.events > 10_000


def test_score_counts_false_positives_with_their_causes(scored: Score) -> None:
    s = scored
    for f in s.false_positives:
        assert f.detectors
        assert f.reason
        assert f.archetype != "unknown"
    text = markdown(s)
    assert "## False positives" in text
    assert "## Every false positive" in text
    assert text.count("\n| 1 | A") == 8  # one row per attack


def test_no_fake_secret_reaches_the_score(month: Path, scored: Score) -> None:
    leaks = json.loads((month / "inputs" / "leaks.gitleaks.json").read_text(encoding="utf-8"))
    token = next(f["Secret"] for f in leaks if f["RuleID"] == "github-pat")
    assert token not in markdown(scored)


def test_a_compromised_credential_is_not_counted_after_its_attack(scored: Score) -> None:
    s = scored
    hits = {a.label.credential for a in s.attacks}
    for f in s.false_positives:
        if f.credential in hits:
            lb = next(a.label for a in s.attacks if a.label.credential == f.credential)
            assert f.day < (lb.exposed_at or lb.start).date().isoformat()


# -- CLI and speed ----------------------------------------------------------------------------


def test_cli_generate_and_score(tmp_path: Path) -> None:
    runner = CliRunner()
    folder = tmp_path / "seed-2"
    result = runner.invoke(
        app, ["corpus", "generate", "--seed", "2", "--days", "14", "--out", str(folder)]
    )
    assert result.exit_code == 0, result.output
    assert "8 attacks over 14 days" in result.output
    table = tmp_path / "score.md"
    result = runner.invoke(app, ["corpus", "score", str(folder), "--out", str(table)])
    assert result.exit_code == 0, result.output
    assert "benign credential-days" in result.output
    assert table.read_text(encoding="utf-8").startswith("# Corpus score")


def test_cli_score_refuses_a_folder_that_isnt_a_corpus(tmp_path: Path) -> None:
    result = CliRunner().invoke(app, ["corpus", "score", str(tmp_path)])
    assert result.exit_code != 0
    assert "isn't a corpus folder" in result.output


def test_sense_reads_a_month_in_under_a_minute(month: Path, tmp_path: Path) -> None:
    """BUILD_PLAN 18.7 H1: Sense runs on a 30-day corpus in under 60 s."""
    started = time.perf_counter()
    result = CliRunner().invoke(
        app, ["sense", *map(str, log_files(month)), "--out", str(tmp_path / "out")]
    )
    elapsed = time.perf_counter() - started
    assert result.exit_code in (0, EXIT_SIGNALS), result.output
    assert elapsed < 60, f"{elapsed:.1f} s"


def test_corpus_never_imports_a_cloud_client() -> None:
    package = ROOT / "src" / "reflex_responder" / "corpus"
    for path in package.glob("*.py"):
        tree = ast.parse(path.read_text(encoding="utf-8"))
        names = [n.module or "" for n in ast.walk(tree) if isinstance(n, ast.ImportFrom)] + [
            a.name for n in ast.walk(tree) if isinstance(n, ast.Import) for a in n.names
        ]
        banned = [n for n in names if n.startswith(("reflex_responder.sources", "boto3", "httpx"))]
        assert not banned, f"{path.name} imports {banned}"
