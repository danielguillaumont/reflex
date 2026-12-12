"""Committed fixtures match their builders and pass the release gate through the CLI."""

from pathlib import Path

import pytest
from typer.testing import CliRunner

from reflex_responder.cli import app
from tests import aws_burst, entra_burst, github_burst, sense_logs

ROOT = Path(__file__).resolve().parents[1]
FIXTURES = {
    "burst-aws": aws_burst.write,
    "burst-entra": entra_burst.write,
    "burst-github": github_burst.write,
}
DRIFT = {**FIXTURES, "sense": sense_logs.write}


@pytest.mark.parametrize("name", sorted(DRIFT))
def test_committed_fixture_matches_builder(name: str, tmp_path: Path) -> None:
    fresh = DRIFT[name](tmp_path / name)
    committed = ROOT / "fixtures" / name
    for f in sorted(p.relative_to(fresh).as_posix() for p in fresh.rglob("*") if p.is_file()):
        assert (committed / f).read_text(encoding="utf-8") == (fresh / f).read_text(
            encoding="utf-8"
        ), f"fixtures/{name}/{f} drifted; run scripts/make_fixtures.py"


@pytest.mark.parametrize("name", sorted(FIXTURES))
def test_replay_passes_the_gate(name: str, tmp_path: Path) -> None:
    result = CliRunner().invoke(
        app, ["replay", str(ROOT / "fixtures" / name), "--out", str(tmp_path)]
    )
    assert result.exit_code == 0, result.output
    assert "Trace recall" in result.output
    assert "FAIL" not in result.output


def test_sanitize_cli(tmp_path: Path) -> None:
    (tmp_path / "meta.json").write_text('{"account": "123456789012"}', encoding="utf-8")
    result = CliRunner().invoke(app, ["sanitize", str(tmp_path)])
    assert result.exit_code == 0, result.output
    assert "1 account(s)" in result.output
