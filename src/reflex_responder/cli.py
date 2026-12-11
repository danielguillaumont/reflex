"""Command-line entry point.

M0 ships the shape of the CLI only. Each command says which milestone builds it
and exits with NOT_BUILT, so scripts can't mistake a stub for a result.
"""

from typing import Annotated, NoReturn

import typer

from reflex_responder import __version__

NOT_BUILT = 2

app = typer.Typer(
    name="reflex",
    help=(
        "Reflex: contain in seconds, explain in minutes. "
        "An open-source responder for leaked and stolen cloud credentials."
    ),
    no_args_is_help=True,
    add_completion=False,
)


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


@app.command()
def explain() -> None:
    """Explain one credential: whose it is, what it can reach, what it did, what it created."""
    _not_built("M1 to M7")


@app.command()
def replay() -> None:
    """Run a full explanation offline from a recorded fixture."""
    _not_built("M3")


@app.command()
def doctor() -> None:
    """Show which log sources Reflex can see, before you need them."""
    _not_built("M8")


@app.command()
def verify() -> None:
    """Check a case folder's hash-chained ledger."""
    _not_built("M2")
