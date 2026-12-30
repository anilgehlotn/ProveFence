"""Tests for marking a session as tainted."""

import ast
import json
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import pytest
from hypothesis import given
from hypothesis import strategies as st

import provefence.core
from provefence.core.engine import decide
from provefence.core.models import Action, Decision, Effect, Risk, SessionState, Subject
from provefence.core.policy import Policy
from provefence.core.taint import MAX_REASONS, taint_by_tool, taint_by_user

NOON = datetime(2026, 12, 30, 12, 0, tzinfo=UTC)
SECRET = "FAKE-PRIVATE-VALUE"
EMAIL_REASON = "The tool email.read can return outside content."
USER_REASON = "The user gave outside content."

POLICY = Policy.model_validate_json(
    json.dumps(
        {
            "version": 1,
            "id": "test",
            "default": "deny",
            "agents": {
                "office": {
                    "rules": [
                        {"id": "read-email", "tool": "email.read", "effect": "allow"},
                        {"id": "refund", "tool": "erp.refund", "effect": "allow"},
                        {"id": "read-marks", "tool": "erp.marks", "effect": "allow"},
                        {"id": "no-export", "tool": "erp.export", "effect": "deny"},
                    ]
                }
            },
            "tools": {
                "email.read": {"risk": "low", "reads_outside": True},
                "erp.refund": {"risk": "high", "reads_outside": False},
                "erp.marks": {"risk": "low", "reads_outside": False},
                "erp.export": {"risk": "high", "reads_outside": False},
            },
            "limits": {"max_steps": 25, "same_call": 3, "max_cost_inr": 50},
        }
    )
)


def make_action(name: str, args: Any = None) -> Action:
    """Build a call to a tool such as email.read."""
    server, tool = name.split(".", 1)
    return Action(
        action_id="12345678-1234-4234-8234-123456789abc",
        server=server,
        tool=tool,
        args=args or {},
        risk=Risk.LOW,
    )


def ask_guard(name: str, session: SessionState) -> Decision:
    return decide(POLICY, Subject(agent_id="office"), make_action(name), session, NOON)


@pytest.fixture
def session() -> SessionState:
    return SessionState(session_id="s")


# The full story


def test_refund_needs_a_person_after_an_outside_email(session: SessionState) -> None:
    before = ask_guard("erp.refund", session)
    assert (before.effect, before.code) == (Effect.ALLOW, "RULE_ALLOWED")

    assert ask_guard("email.read", session).effect is Effect.ALLOW
    taint_by_tool(session, POLICY, make_action("email.read"))

    after = ask_guard("erp.refund", session)
    assert (after.effect, after.code) == (Effect.ASK, "TAINTED_SESSION")
    assert ask_guard("erp.marks", session).effect is Effect.ALLOW
    denied = ask_guard("erp.export", session)
    assert (denied.effect, denied.code) == (Effect.DENY, "RULE_DENIED")


def test_refund_needs_a_person_after_the_user_gives_a_file(session: SessionState) -> None:
    taint_by_user(session)
    assert ask_guard("erp.refund", session).code == "TAINTED_SESSION"


# What taints a session


def test_tool_that_reads_outside_taints(session: SessionState) -> None:
    taint_by_tool(session, POLICY, make_action("email.read"))
    assert (session.tainted, session.taint_reasons) == (True, [EMAIL_REASON])


@pytest.mark.parametrize("name", ["erp.refund", "erp.marks", "erp.export"])
def test_listed_tool_that_does_not_read_outside_does_not_taint(
    session: SessionState, name: str
) -> None:
    taint_by_tool(session, POLICY, make_action(name))
    assert (session.tainted, session.taint_reasons) == (False, [])


@pytest.mark.parametrize("name", ["erp.unknown", "erp.Marks", "other.marks", "erp.marks.all"])
def test_tool_that_is_not_listed_taints(session: SessionState, name: str) -> None:
    taint_by_tool(session, POLICY, make_action(name))
    assert session.tainted
    assert session.taint_reasons == [f"The tool {name} can return outside content."]


def test_missing_policy_taints(session: SessionState) -> None:
    """Without a policy no tool is listed, so every tool counts as reading outside."""
    taint_by_tool(session, None, make_action("erp.marks"))
    assert session.tainted


def test_user_content_taints(session: SessionState) -> None:
    taint_by_user(session)
    assert (session.tainted, session.taint_reasons) == (True, [USER_REASON])


def test_reason_never_contains_a_private_value(session: SessionState) -> None:
    taint_by_tool(session, POLICY, make_action("email.read", {"from": SECRET, SECRET: 1}))
    assert session.tainted
    assert SECRET not in session.model_dump_json()


# The list of reasons


def test_same_reason_is_not_added_twice(session: SessionState) -> None:
    for _ in range(3):
        taint_by_tool(session, POLICY, make_action("email.read"))
        taint_by_user(session)
    assert session.taint_reasons == [EMAIL_REASON, USER_REASON]


def test_list_of_reasons_stops_at_its_limit(session: SessionState) -> None:
    for number in range(MAX_REASONS + 5):
        taint_by_tool(session, POLICY, make_action(f"web.page{number}"))
        assert len(session.taint_reasons) == min(number + 1, MAX_REASONS)
    assert session.tainted
    assert session.taint_reasons[0] == "The tool web.page0 can return outside content."


@pytest.mark.parametrize("extra", [0, 5])
def test_full_list_never_stops_the_taint(extra: int) -> None:
    reasons = [f"reason {number}" for number in range(MAX_REASONS + extra)]
    by_tool, by_user = SessionState(session_id="s"), SessionState(session_id="s")
    for session in (by_tool, by_user):
        session.taint_reasons.extend(reasons)
        assert not session.tainted
    taint_by_tool(by_tool, POLICY, make_action("email.read"))
    taint_by_user(by_user)
    assert by_tool.tainted and by_user.tainted
    assert by_tool.taint_reasons == by_user.taint_reasons == reasons


def test_marked_session_can_be_saved_and_loaded(session: SessionState) -> None:
    taint_by_tool(session, POLICY, make_action("s" * 64 + "." + "t" * 128))
    assert session.tainted
    assert SessionState.model_validate_json(session.model_dump_json()) == session


# Once tainted, always tainted

TOOLS = ["email.read", "erp.refund", "erp.marks", "erp.export", "erp.unknown"]


@given(steps=st.lists(st.sampled_from([*TOOLS, "user"]), max_size=30))
def test_random_steps_never_clear_the_taint(steps: list[str]) -> None:
    session = SessionState(session_id="s")
    expected = False
    for step in steps:
        reasons = list(session.taint_reasons)
        if step == "user":
            taint_by_user(session)
        else:
            ask_guard(step, session)
            taint_by_tool(session, POLICY, make_action(step))
        expected = expected or step in ("user", "email.read", "erp.unknown")
        assert session.tainted is expected
        assert session.taint_reasons[: len(reasons)] == reasons


def test_no_code_in_core_can_clear_the_taint() -> None:
    """Core may only write `tainted = True`, and never replaces or empties the reasons."""
    folder = Path(provefence.core.__file__).parent
    written = []
    for file in sorted(folder.glob("**/*.py")):
        for node in ast.walk(ast.parse(file.read_text(encoding="utf-8"))):
            if isinstance(node, ast.Attribute) and node.attr in ("tainted", "taint_reasons"):
                assert not isinstance(node.ctx, ast.Del)
                assert node.attr == "tainted" or not isinstance(node.ctx, ast.Store)
            if isinstance(node, ast.Assign):
                for target in node.targets:
                    if isinstance(target, ast.Attribute) and target.attr == "tainted":
                        written.append(ast.unparse(node.value))
            if isinstance(node, ast.Call):
                assert ast.unparse(node.func) not in ("setattr", "delattr", "object.__setattr__")
    assert written == ["True"]
