from importlib.metadata import version

import pytest
from typer.testing import CliRunner

from reflex_responder import __version__
from reflex_responder.cli import NOT_BUILT, app

runner = CliRunner()

COMMANDS = ["explain", "replay", "doctor", "verify"]


def test_version_matches_installed_package() -> None:
    result = runner.invoke(app, ["--version"])
    assert result.exit_code == 0
    assert result.output.strip() == f"reflex {version('reflex-responder')}"
    assert __version__ == version("reflex-responder")


def test_help_lists_every_command() -> None:
    result = runner.invoke(app, ["--help"])
    assert result.exit_code == 0
    for command in COMMANDS:
        assert command in result.output


@pytest.mark.parametrize("command", COMMANDS)
def test_unbuilt_commands_fail_loudly(command: str) -> None:
    result = runner.invoke(app, [command])
    assert result.exit_code == NOT_BUILT
    assert "Not built yet" in result.output
