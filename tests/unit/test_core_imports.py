"""Test that the core stays small: no network, files, database, terminal, AI model or clock.

The test reads the code as text with Python's ast module. It never runs what it reads.
"""

import ast
import shutil
import sys
from pathlib import Path

import pytest

import provefence.core

CORE = Path(provefence.core.__file__).parent

# Everything that the core may import. Anything else is refused until a person approves it here.
ALLOWED = {
    "collections.abc",
    "dataclasses",
    "datetime",
    "decimal",
    "enum",
    "hashlib",
    "json",
    "math",
    "operator",
    "pydantic",
    "re",
    "typing",
    "unicodedata",
    "uuid",
    "yaml",
}

# Built into Python, so they need no import.
BUILT_IN = {"__import__", "eval", "exec", "input", "open", "print"}

# Names inside allowed libraries that read the clock, look at files or import code.
CLOCK = {"now", "today", "utcnow", "uuid1", "uuid6", "uuid7"}
CLOCK |= {"FutureDate", "FutureDatetime", "PastDate", "PastDatetime"}
FILES_AND_CODE = {"DirectoryPath", "FilePath", "ImportString", "NewPath"}

RULE = (
    "The core only decides. It gets everything it needs from its caller, so the same input always "
    "gives the same answer. It must not use the network, files, a database, the terminal, an AI "
    "model or the clock. Move this code out of src/provefence/core and pass the value in. If the "
    "core really needs a new import, ask the maintainer before you add it to ALLOWED."
)


def is_allowed(module: str) -> bool:
    """Allow the list above, and the core's own files, because this test checks those too."""
    return module in ALLOWED or f"{module}.".startswith("provefence.core.")


def is_hidden_module(name: str) -> bool:
    """Spot a library reached through another one, such as os in `from uuid import os`."""
    return name in sys.stdlib_module_names and not is_allowed(name)


def refused(node: ast.AST, imported: set[str]) -> list[str]:
    """List what is wrong with one piece of code. `imported` holds names from `import x`."""
    if isinstance(node, ast.Import):
        return [f"import {item.name}" for item in node.names if not is_allowed(item.name)]
    if isinstance(node, ast.ImportFrom):
        module = "." * node.level + (node.module or "")
        return [
            f"from {module} import {item.name}"
            for item in node.names
            if not is_allowed(module)
            or item.name == "*"
            or item.name in CLOCK | FILES_AND_CODE
            or is_hidden_module(item.name)
        ]
    if isinstance(node, ast.Name) and node.id in BUILT_IN:
        return [node.id]
    if isinstance(node, ast.Attribute):
        through_module = isinstance(node.value, ast.Name) and node.value.id in imported
        if node.attr in CLOCK | FILES_AND_CODE or (through_module and is_hidden_module(node.attr)):
            return [ast.unparse(node)]
    return []


def find_problems(core: Path) -> list[str]:
    """Check every Python file in the folder, and every line, also inside functions."""
    problems = []
    for path in sorted(core.rglob("*.py")):
        nodes = list(ast.walk(ast.parse(path.read_bytes())))
        imports = [item for node in nodes if isinstance(node, ast.Import) for item in node.names]
        imported = {item.asname or item.name for item in imports}
        name = path.relative_to(core).as_posix()
        for node in nodes:
            if isinstance(node, ast.stmt | ast.expr):
                for code in refused(node, imported):
                    problems.append(f"src/provefence/core/{name}, line {node.lineno}: {code}")
    return problems


def test_core_uses_only_approved_code() -> None:
    problems = find_problems(CORE)
    assert not problems, "\n".join(["Not allowed in the core:", *problems, "", RULE])


def test_every_core_file_is_checked(tmp_path: Path) -> None:
    """Break every file in turn, plus a new file and a new folder."""
    core = tmp_path / "core"
    shutil.copytree(CORE, core)
    (core / "new_folder").mkdir()
    (core / "new_file.py").touch()
    (core / "new_folder" / "deep.py").touch()
    files = sorted(core.rglob("*.py"))
    assert len(files) >= 7
    for path in files:
        original = path.read_bytes()
        path.write_bytes(b"import httpx\n" + original)
        name = path.relative_to(core).as_posix()
        assert find_problems(core) == [f"src/provefence/core/{name}, line 1: import httpx"]
        path.write_bytes(original)


@pytest.mark.parametrize(
    ("code", "problem"),
    [
        ("import httpx", "line 1: import httpx"),
        ("import sqlite3", "line 1: import sqlite3"),
        ("import os", "line 1: import os"),
        ("def f():\n    import httpx", "line 2: import httpx"),
        ("def f():\n    from os import environ", "line 2: from os import environ"),
        ("import json, socket as json2", "line 1: import socket"),
        ("import importlib", "line 1: import importlib"),
        ("import time", "line 1: import time"),
        ("import typer", "line 1: import typer"),
        ("import mcp", "line 1: import mcp"),
        ("import some_new_library", "line 1: import some_new_library"),
        ("import json.tool", "line 1: import json.tool"),
        ("import provefence.cli", "line 1: import provefence.cli"),
        ("import provefence.core_extra", "line 1: import provefence.core_extra"),
        ("from provefence import cli", "line 1: from provefence import cli"),
        ("from ..cli import app", "line 1: from ..cli import app"),
        ("from . import models", "line 1: from . import models"),
        ("from uuid import os", "line 1: from uuid import os"),
        ("from uuid import *", "line 1: from uuid import *"),
        ("import uuid\nuuid.os.getcwd()", "line 2: uuid.os"),
        ("import uuid as u\nu.os.getcwd()", "line 2: u.os"),
        ("open('x')", "line 1: open"),
        ("read = open", "line 1: open"),
        ("exec('x')", "line 1: exec"),
        ("eval('x')", "line 1: eval"),
        ("__import__('os')", "line 1: __import__"),
        ("input()", "line 1: input"),
        ("print('x')", "line 1: print"),
        ("from datetime import datetime\ndatetime.now()", "line 2: datetime.now"),
        ("from datetime import date\ndate.today()", "line 2: date.today"),
        ("import datetime\ndatetime.datetime.utcnow()", "line 2: datetime.datetime.utcnow"),
        ("from uuid import uuid1", "line 1: from uuid import uuid1"),
        ("from pydantic import PastDate", "line 1: from pydantic import PastDate"),
        ("from pydantic import FilePath", "line 1: from pydantic import FilePath"),
        ("from pydantic import ImportString", "line 1: from pydantic import ImportString"),
    ],
)
def test_refused_code(tmp_path: Path, code: str, problem: str) -> None:
    (tmp_path / "bad.py").write_text(code, encoding="utf-8")
    assert find_problems(tmp_path) == [f"src/provefence/core/bad.py, {problem}"]


@pytest.mark.parametrize(
    "code",
    [
        "import json",
        "from datetime import date, datetime",
        "from provefence.core.models import Action",
        "from provefence.core import models",
        "import re\nre.compile('x')",
        "def f(now, action):\n    return now.date(), action.code",
        "'''This text says import os, open and datetime.now().'''",
    ],
)
def test_accepted_code(tmp_path: Path, code: str) -> None:
    (tmp_path / "good.py").write_text(code, encoding="utf-8")
    assert find_problems(tmp_path) == []


def test_checked_code_never_runs(tmp_path: Path) -> None:
    """If this ran, pytest would stop with an error."""
    (tmp_path / "bad.py").write_text("raise SystemExit('this code ran')", encoding="utf-8")
    assert find_problems(tmp_path) == []
