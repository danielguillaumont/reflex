"""Command-line entry point.

Exit codes:
    0  success
    1  error (bad input, unreadable file, out-of-scope credential)
    2  usage error (from Click)
    3  refused: a secret was passed on the command line
    4  not built yet: the command arrives in a later milestone
"""

import sys
from pathlib import Path
from typing import Annotated, NoReturn

import typer

from reflex_responder import __version__
from reflex_responder.case import LEDGER_FILE, resolve_case_dir
from reflex_responder.intake import (
    Intake,
    IntakeError,
    read_aws_key_id,
    read_credential,
    read_file,
    read_limited,
    secret_in_argv,
)

EXIT_ERROR = 1
EXIT_REFUSED = 3
NOT_BUILT = 4

ARGV_REFUSAL = (
    "Refused: that looks like a secret on the command line. It is now in your shell history, "
    "so treat it as leaked as well. Pass secrets with --stdin or --from-file instead."
)

app = typer.Typer(
    name="reflex",
    help=(
        "Reflex: contain in seconds, explain in minutes. "
        "An open-source responder for leaked and stolen cloud credentials."
    ),
    no_args_is_help=True,
    add_completion=False,
)


def run() -> None:
    """Console entry point. Checks the raw command line before Click parses it."""
    if secret_in_argv(sys.argv[1:]):
        typer.echo(ARGV_REFUSAL, err=True)
        raise SystemExit(EXIT_REFUSED)
    app()


def _print_version(value: bool) -> None:
    if value:
        typer.echo(f"reflex {__version__}")
        raise typer.Exit()


@app.callback()
def main(
    version: Annotated[
        bool,
        typer.Option(
            "--version",
            callback=_print_version,
            is_eager=True,
            help="Show the version and exit.",
        ),
    ] = False,
) -> None:
    """Reflex: contain in seconds, explain in minutes."""


def _not_built(milestone: str) -> NoReturn:
    typer.echo(f"Not built yet: arrives in {milestone}. See BUILD_PLAN.md.", err=True)
    raise typer.Exit(code=NOT_BUILT)


def _fail(message: str) -> NoReturn:
    typer.echo(f"Error: {message}", err=True)
    raise typer.Exit(code=EXIT_ERROR)


def read_input(
    *, stdin: bool, from_file: Path | None, aws_key_id: str | None, app_id: str | None
) -> Intake:
    chosen = sum([stdin, from_file is not None, aws_key_id is not None])
    if chosen != 1:
        raise typer.BadParameter("Give exactly one of --stdin, --from-file or --aws-key-id.")
    try:
        if aws_key_id is not None:
            return read_aws_key_id(aws_key_id)
        text = read_file(from_file) if from_file is not None else read_limited(sys.stdin)
        return read_credential(text, app_id=app_id)
    except IntakeError as exc:
        _fail(str(exc))


@app.command()
def explain(
    stdin: Annotated[
        bool, typer.Option("--stdin", help="Read the credential from standard input.")
    ] = False,
    from_file: Annotated[
        Path | None,
        typer.Option("--from-file", help="Read the credential from a file.", dir_okay=False),
    ] = None,
    aws_key_id: Annotated[
        str | None,
        typer.Option("--aws-key-id", help="An AWS access key ID. The secret isn't needed."),
    ] = None,
    app_id: Annotated[
        str | None,
        typer.Option("--app-id", help="Entra application (client) ID, if known."),
    ] = None,
) -> None:
    """Explain one credential: whose it is, what it can reach, what it did, what it created."""
    intake = read_input(stdin=stdin, from_file=from_file, aws_key_id=aws_key_id, app_id=app_id)
    ref = intake.ref
    typer.echo(f"Credential: {ref.label} {ref.display} ({ref.fingerprint})")
    if not ref.in_scope:
        _fail(f"{ref.label} isn't supported in v0.1.")
    _not_built("M3 to M7")


@app.command()
def replay() -> None:
    """Run a full explanation offline from a recorded fixture."""
    _not_built("M3")


@app.command()
def doctor() -> None:
    """Show which log sources Reflex can see, before you need them."""
    _not_built("M8")


@app.command()
def verify(
    case: Annotated[str, typer.Argument(help="Case folder, or a case ID under ./cases")],
) -> None:
    """Check a case folder's hash-chained ledger."""
    from reflex_responder.ledger import verify as verify_ledger

    try:
        folder = resolve_case_dir(case)
    except FileNotFoundError:
        _fail(f"No case folder found for {case!r}.")
    path = folder / LEDGER_FILE
    if not path.exists():
        _fail(f"{path} doesn't exist.")
    result = verify_ledger(path)
    if result.ok:
        typer.echo(f"OK: {result.count} entries, head {result.head}")
        return
    typer.echo(f"BROKEN at line {result.first_bad_line}: {result.reason}", err=True)
    raise typer.Exit(code=EXIT_ERROR)
