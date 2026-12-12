import sys
from importlib.metadata import version
from pathlib import Path

import pytest
from typer.testing import CliRunner

from reflex_responder import __version__, cli
from reflex_responder.cli import EXIT_ERROR, EXIT_REFUSED, app
from tests import fakes

runner = CliRunner()


def test_version_matches_installed_package() -> None:
    result = runner.invoke(app, ["--version"])
    assert result.exit_code == 0
    assert result.output.strip() == f"reflex {version('reflex-responder')}"
    assert __version__ == version("reflex-responder")


def test_help_lists_every_command() -> None:
    result = runner.invoke(app, ["--help"])
    assert result.exit_code == 0
    for command in ["explain", "replay", "verify", "doctor", "sanitize"]:
        assert command in result.output


def test_doctor_reports_a_failure_instead_of_crashing() -> None:
    # Live calls are blocked in tests, so AWS can't connect: reported, exit 1.
    result = runner.invoke(app, ["doctor"])
    assert result.exit_code == EXIT_ERROR
    assert "fail" in result.output
    assert "Overall: fail" in result.output


@pytest.mark.parametrize(
    "make", [fakes.github_classic, fakes.github_fine_grained, fakes.entra_secret]
)
def test_explain_from_stdin_never_prints_the_secret(make: object) -> None:
    assert callable(make)
    secret: str = make()
    result = runner.invoke(app, ["explain", "--stdin"], input=secret + "\n")
    assert secret not in result.output
    assert f"{secret[:4]}…{secret[-4:]}" in result.output
    # Entra needs --entra-tenant and GitHub needs --github-org: both are usage errors here.
    assert result.exit_code == 2


def test_explain_from_file(tmp_path: Path) -> None:
    secret = fakes.github_classic()
    path = tmp_path / "leak.txt"
    path.write_text(f"token: {secret}\n", encoding="utf-8")
    result = runner.invoke(app, ["explain", "--from-file", str(path)])
    assert "GitHub classic personal access token" in result.output
    assert secret not in result.output


def test_explain_aws_key_id_without_secret(tmp_path: Path) -> None:
    key_id = fakes.aws_key_id()
    result = runner.invoke(
        app, ["explain", "--aws-key-id", key_id, "--out", str(tmp_path / "cases")]
    )
    assert "AWS access key" in result.output
    # The live call is blocked in tests (conftest), and the error is reported cleanly.
    assert result.exit_code == EXIT_ERROR
    assert "LiveCallBlocked" in result.output


def test_explain_needs_exactly_one_source() -> None:
    assert runner.invoke(app, ["explain"]).exit_code == 2
    assert runner.invoke(app, ["explain", "--stdin", "--aws-key-id", "x"]).exit_code == 2


def test_explain_rejects_unknown_input_without_echoing_it() -> None:
    result = runner.invoke(app, ["explain", "--stdin"], input="my-private-notes\n")
    assert result.exit_code == EXIT_ERROR
    assert "my-private-notes" not in result.output


def test_explain_reports_out_of_scope_kinds() -> None:
    result = runner.invoke(app, ["explain", "--stdin"], input=fakes.github_oauth())
    assert result.exit_code == EXIT_ERROR
    assert "isn't supported" in result.output


def test_run_refuses_a_secret_in_argv(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    secret = fakes.github_classic()
    monkeypatch.setattr(sys, "argv", ["reflex", "explain", secret])
    with pytest.raises(SystemExit) as exc:
        cli.run()
    assert exc.value.code == EXIT_REFUSED
    err = capsys.readouterr().err
    assert "shell history" in err
    assert secret not in err


def test_verify_ok_and_broken(tmp_path: Path) -> None:
    from reflex_responder.ledger import Ledger

    folder = tmp_path / "RFX-20261211-a1b2"
    led = Ledger(folder / "ledger.jsonl")
    led.append("GetUser", service="iam")
    led.append("ListAccessKeys", service="iam")
    ok = runner.invoke(app, ["verify", str(folder)])
    assert ok.exit_code == 0
    assert "OK: 2 entries" in ok.output

    path = folder / "ledger.jsonl"
    path.write_text(path.read_text(encoding="utf-8").replace("GetUser", "GetUsr"), "utf-8")
    broken = runner.invoke(app, ["verify", str(folder)])
    assert broken.exit_code == EXIT_ERROR
    assert "BROKEN at line 1" in broken.output


def test_verify_missing_case(tmp_path: Path) -> None:
    result = runner.invoke(app, ["verify", str(tmp_path / "nope")])
    assert result.exit_code == EXIT_ERROR


def test_explain_entra_live_fails_cleanly_without_the_secret(tmp_path: Path) -> None:
    secret = fakes.entra_secret()
    result = runner.invoke(
        app,
        [
            "explain",
            "--stdin",
            "--entra-tenant",
            "00000000-0000-4000-8000-0000000000a0",
            "--out",
            str(tmp_path),
        ],
        input=secret + "\n",
    )
    assert result.exit_code == EXIT_ERROR
    assert "LiveCallBlocked" in result.output
    assert secret not in result.output
