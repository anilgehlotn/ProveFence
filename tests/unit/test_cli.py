"""Tests for the provefence command line."""

import subprocess
import sys
import tomllib
from pathlib import Path

from typer.testing import CliRunner

from provefence.cli import app

PYPROJECT = Path(__file__).parents[2] / "pyproject.toml"


def expected_output() -> str:
    """Build the expected line from the one place that stores the version."""
    project = tomllib.loads(PYPROJECT.read_text(encoding="utf-8"))["project"]
    return f"provefence {project['version']}"


def test_version_option_prints_the_version() -> None:
    result = CliRunner().invoke(app, ["--version"])

    assert result.exit_code == 0
    assert result.output.strip() == expected_output()


def test_installed_command_prints_the_version() -> None:
    command = Path(sys.executable).parent / "provefence"

    result = subprocess.run(
        [str(command), "--version"], capture_output=True, text=True, timeout=60, check=False
    )

    assert result.returncode == 0, result.stderr
    assert result.stdout.strip() == expected_output()


def test_unknown_option_is_an_error() -> None:
    result = CliRunner().invoke(app, ["--not-an-option"])

    assert result.exit_code == 2
