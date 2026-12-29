"""The provefence command line."""

from importlib.metadata import version
from typing import Annotated

import typer

app = typer.Typer(no_args_is_help=True)


def show_version(value: bool) -> None:
    """Print the installed version, then stop."""
    if value:
        typer.echo(f"provefence {version('provefence')}")
        raise typer.Exit()


@app.callback()
def main(
    show: Annotated[
        bool,
        typer.Option(
            "--version",
            callback=show_version,
            is_eager=True,
            help="Show the version and exit.",
        ),
    ] = False,
) -> None:
    """Attack your AI agent, fix the hole, prove it's closed."""
