"""Tests for the decide function."""

import itertools
import json
from collections.abc import Callable
from datetime import UTC, date, datetime, timedelta, timezone, tzinfo
from decimal import Decimal
from typing import Any

import pytest
from hypothesis import given, settings
from hypothesis import strategies as st

from provefence.core.engine import TAINTED_EXPIRES_SECONDS, call_key, decide
from provefence.core.models import Action, Decision, Effect, Risk, SessionState, Subject
from provefence.core.policy import Policy, policy_version

INDIA = timezone(timedelta(hours=5, minutes=30))
NOON = datetime(2026, 12, 29, 12, 0, tzinfo=INDIA)
SECRET = "FAKE-PRIVATE-VALUE"
TWO_FORMS = "e\u0301"  # The letter é stored as two characters, which is not NFC.


def rule(effect: str, *when: dict[str, Any], id: str = "r", **more: Any) -> dict[str, Any]:
    """Write one rule. An ask rule gets an approver and an expiry."""
    data: dict[str, Any] = {"id": id, "tool": "erp.refund", "effect": effect, "when": list(when)}
    if effect == "ask_human":
        data |= {"approvers": ["director"], "expires_seconds": 3600}
    return data | more


def when(path: str, op: str, value: Any) -> dict[str, Any]:
    return {"path": path, "op": op, "value": value}


def when_user(path: str, op: str, source: str) -> dict[str, Any]:
    return {"path": path, "op": op, "value_from": source}


def make_policy(*rules: dict[str, Any], risk: str = "low", **limits: Any) -> Policy:
    """Build a checked policy for the agent "office"."""
    names = {"erp.refund", "erp.unused"} | {item["tool"] for item in rules}
    data = {
        "version": 1,
        "id": "test",
        "default": "deny",
        "agents": {"office": {"rules": list(rules)}, "empty": {"rules": []}},
        "tools": {name: {"risk": risk, "reads_outside": False} for name in sorted(names)},
        "limits": {"max_steps": 25, "same_call": 3, "max_cost_inr": 50} | limits,
    }
    return Policy.model_validate_json(json.dumps(data))


def make_action(
    args: Any = None, tool: str = "refund", server: str = "erp", risk: Risk = Risk.LOW
) -> Action:
    return Action(
        action_id="12345678-1234-4234-8234-123456789abc",
        server=server,
        tool=tool,
        args=args or {},
        risk=risk,
    )


def run(
    *rules: dict[str, Any],
    args: Any = None,
    user: Any = None,
    tainted: bool = False,
    risk: str = "low",
    now: datetime = NOON,
) -> Decision:
    """Decide about one refund, with the given rules."""
    return decide(
        make_policy(*rules, risk=risk),
        Subject(agent_id="office", user_attrs=user or {}),
        make_action(args),
        SessionState(session_id="s", tainted=tainted),
        now,
    )


# Each step


@pytest.mark.parametrize(
    ("effect", "code"),
    [("allow", "RULE_ALLOWED"), ("ask_human", "RULE_ASK"), ("deny", "RULE_DENIED")],
)
def test_a_matching_rule_decides(effect: str, code: str) -> None:
    policy = make_policy(rule(effect, id="the-rule"))
    session = SessionState(session_id="s")
    answer = decide(policy, Subject(agent_id="office"), make_action(), session, NOON)
    assert (answer.effect, answer.code, answer.rule_id) == (effect, code, "the-rule")
    assert answer.policy_version == policy_version(policy)


def test_ask_carries_the_approvers_and_expiry_of_its_rule() -> None:
    answer = run(rule("ask_human", approvers=["director", "owner"], expires_seconds=60))
    assert (answer.approvers, answer.expires_seconds) == (["director", "owner"], 60)


@pytest.mark.parametrize("effect", ["allow", "deny"])
def test_other_effects_have_no_approval_settings(effect: str) -> None:
    answer = run(rule(effect))
    assert (answer.approvers, answer.expires_seconds) == ([], None)


@pytest.mark.parametrize("policy", [None, {}, "version: 1"])
def test_missing_or_invalid_policy_is_denied(policy: Any) -> None:
    session = SessionState(session_id="s")
    answer = decide(policy, Subject(agent_id="office"), make_action(), session, NOON)
    assert (answer.effect, answer.code) == (Effect.DENY, "POLICY_INVALID")
    assert (answer.rule_id, answer.policy_version) == (None, "none")


STEPS = [
    "INVALID_TIME",
    "POLICY_INVALID",
    "UNKNOWN_AGENT",
    "LIMIT_REACHED",
    "INVALID_VALUE",
    "TOOL_NOT_ALLOWED",
]


@pytest.mark.parametrize("first", range(len(STEPS)))
def test_the_earlier_problem_wins(first: int) -> None:
    """Problem number `first` and every later problem are present at the same time."""
    bad = STEPS[first:]
    no_match = when("args.a", "eq", 2)
    unreadable = when("args.b", "eq", 2)
    policy = make_policy(rule("deny", no_match, *[unreadable] * ("INVALID_VALUE" in bad)))
    answer = decide(
        None if "POLICY_INVALID" in bad else policy,
        Subject(agent_id="stranger" if "UNKNOWN_AGENT" in bad else "office"),
        make_action({"a": 1}),
        SessionState(session_id="s", steps=99 if "LIMIT_REACHED" in bad else 0),
        NOON.replace(tzinfo=None) if "INVALID_TIME" in bad else NOON,
    )
    assert (answer.effect, answer.code) == (Effect.DENY, STEPS[first])


def test_unreadable_value_wins_over_a_matching_deny_rule() -> None:
    answer = run(rule("deny", id="a"), rule("allow", when("args.x", "eq", 1), id="b"))
    assert (answer.effect, answer.code, answer.rule_id) == (Effect.DENY, "INVALID_VALUE", "b")


# Choosing a rule

RANK = {"allow": 0, "ask_human": 1, "deny": 2}
CODES = {"allow": "RULE_ALLOWED", "ask_human": "RULE_ASK", "deny": "RULE_DENIED"}
MIXES = [
    order
    for size in (2, 3)
    for mix in itertools.combinations(RANK, size)
    for order in itertools.permutations(mix)
]


@pytest.mark.parametrize("effects", MIXES)
def test_strictest_effect_wins_in_any_order(effects: tuple[str, ...]) -> None:
    answer = run(*[rule(effect, id=effect) for effect in effects])
    strictest = max(effects, key=RANK.__getitem__)
    assert (answer.effect, answer.code) == (strictest, CODES[strictest])
    assert answer.rule_id == strictest


@pytest.mark.parametrize("effect", ["allow", "deny"])
def test_first_rule_in_the_file_is_named(effect: str) -> None:
    assert run(rule(effect, id="b"), rule(effect, id="a")).rule_id == "b"


@pytest.mark.parametrize(("args", "code"), [({"a": 1, "b": 2}, "RULE_ALLOWED")])
def test_every_condition_true_matches(args: Any, code: str) -> None:
    assert run(rule("allow", when("args.a", "eq", 1), when("args.b", "eq", 2)), args=args).code == (
        code
    )


@pytest.mark.parametrize("args", [{"a": 1, "b": 3}, {"a": 3, "b": 2}, {"a": 3, "b": 3}])
def test_one_false_condition_is_enough_not_to_match(args: Any) -> None:
    answer = run(rule("allow", when("args.a", "eq", 1), when("args.b", "eq", 2)), args=args)
    assert (answer.effect, answer.code) == (Effect.DENY, "TOOL_NOT_ALLOWED")
    assert answer.rule_id is None


def test_rules_for_another_tool_or_agent_have_no_effect() -> None:
    unreadable = when("args.missing", "eq", 1)
    policy = make_policy(rule("allow"), rule("deny", unreadable, id="x", tool="erp.other"))
    policy.agents["empty"].rules.append(policy.agents["office"].rules[1])
    session = SessionState(session_id="s")
    answer = decide(policy, Subject(agent_id="office"), make_action(), session, NOON)
    assert answer.code == "RULE_ALLOWED"
    answer = decide(policy, Subject(agent_id="empty"), make_action(), session, NOON)
    assert answer.code == "TOOL_NOT_ALLOWED"


# Two or more ask rules


@pytest.mark.parametrize(
    "approvers",
    [
        [["director"], ["accountant"]],
        [["director"], ["director", "accountant"]],
        [["director"], ["director"], ["accountant"]],
        [["director"], ["Director"]],
    ],
)
def test_different_approvers_are_denied_in_any_order(approvers: list[list[str]]) -> None:
    asks = [rule("ask_human", id=f"r{i}", approvers=names) for i, names in enumerate(approvers)]
    for order in itertools.permutations([*asks, rule("allow", id="allow")]):
        answer = run(*order)
        assert (answer.effect, answer.code) == (Effect.DENY, "APPROVAL_CONFLICT")
        assert (answer.approvers, answer.expires_seconds) == ([], None)
        first = next(item for item in order if item["effect"] == "ask_human")
        assert answer.rule_id == first["id"]


def test_same_approvers_use_the_shortest_expiry_and_the_first_id() -> None:
    asks = [
        rule("ask_human", id="a", approvers=["director", "owner"], expires_seconds=600),
        rule("ask_human", id="b", approvers=["owner", "director"], expires_seconds=60),
        rule("ask_human", id="c", approvers=["owner", "director", "owner"], expires_seconds=900),
    ]
    for order in itertools.permutations([*asks, rule("allow", id="allow")]):
        answer = run(*order)
        first = next(item for item in order if item["effect"] == "ask_human")
        assert (answer.effect, answer.code) == (Effect.ASK, "RULE_ASK")
        assert (answer.rule_id, answer.expires_seconds) == (first["id"], 60)
        assert set(answer.approvers) == {"director", "owner"}


def test_deny_wins_over_an_approval_conflict_in_any_order() -> None:
    rules = [
        rule("ask_human", id="a", approvers=["director"]),
        rule("ask_human", id="b", approvers=["accountant"]),
        rule("deny", id="c"),
    ]
    for order in itertools.permutations(rules):
        answer = run(*order)
        assert (answer.code, answer.rule_id) == ("RULE_DENIED", "c")


def test_ask_rule_that_does_not_match_causes_no_conflict() -> None:
    other = rule("ask_human", when("args.a", "eq", 2), id="b", approvers=["accountant"])
    for order in itertools.permutations([rule("ask_human", id="a"), other]):
        answer = run(*order, args={"a": 1})
        assert (answer.code, answer.rule_id) == ("RULE_ASK", "a")


@pytest.mark.parametrize("tainted", [False, True])
def test_taint_does_not_change_an_approval_conflict(tainted: bool) -> None:
    rules = [rule("ask_human", id="a"), rule("ask_human", id="b", approvers=["owner"])]
    assert run(*rules, tainted=tainted, risk="high").code == "APPROVAL_CONFLICT"


# Unreadable values


@pytest.mark.parametrize("effect", ["allow", "ask_human", "deny"])
@pytest.mark.parametrize("bad_first", [True, False])
def test_unreadable_value_is_denied_even_if_another_condition_is_false(
    effect: str, bad_first: bool
) -> None:
    conditions = [when("args.bad", "eq", 1), when("args.good", "eq", 1)]
    checked = rule(effect, *(conditions if bad_first else conditions[::-1]), id="checked")
    for order in itertools.permutations([checked, rule("allow", id="open")]):
        answer = run(*order, args={"good": 2})
        assert (answer.effect, answer.code) == (Effect.DENY, "INVALID_VALUE")
        assert answer.rule_id == "checked"


@pytest.mark.parametrize("args", [{}, {"a": None}, {"a": "1"}, {"a": True}, {"a": [1]}])
def test_wrong_value_from_the_action_is_denied(args: Any) -> None:
    assert run(rule("allow", when("args.a", "eq", 1)), args=args).code == "INVALID_VALUE"


@pytest.mark.parametrize("user", [{}, {"b": None}, {"b": "10-A"}, {"b": ["10-A", 1]}])
def test_wrong_value_from_the_user_is_denied(user: Any) -> None:
    batches = rule("allow", when_user("args.batch", "in", "user.b"))
    assert run(batches, args={"batch": "10-A"}, user=user).code == "INVALID_VALUE"


def test_user_values_are_read() -> None:
    rules = [rule("allow", when_user("args.batch", "in", "user.b"), when("user.level", "gte", 2))]
    user = {"b": ["10-A"], "level": 2}
    assert run(*rules, args={"batch": "10-A"}, user=user).code == "RULE_ALLOWED"
    assert run(*rules, args={"batch": "10-B"}, user=user).code == "TOOL_NOT_ALLOWED"


def test_roles_are_not_read() -> None:
    policy = make_policy(rule("allow", when("user.user_roles", "exists", True)))
    subject = Subject(agent_id="office", user_roles=["director"])
    answer = decide(policy, subject, make_action(), SessionState(session_id="s"), NOON)
    assert answer.code == "TOOL_NOT_ALLOWED"


def test_nested_value_is_found() -> None:
    nested = rule("allow", when("args.a.b.c", "eq", 1))
    assert run(nested, args={"a": {"b": {"c": 1}}}).code == "RULE_ALLOWED"
    assert run(nested, args={"a": {"b": {}}}).code == "INVALID_VALUE"
    assert run(nested, args={"a.b.c": 1}).code == "INVALID_VALUE"


@pytest.mark.parametrize("wrapped", [[{"b": 1}], "text", 5, True, None])
@pytest.mark.parametrize("expected", [True, False])
def test_path_through_something_else_is_unreadable_even_for_exists(
    wrapped: Any, expected: bool
) -> None:
    rules = [rule("deny", when("args.a.b", "exists", expected), id="a"), rule("allow", id="b")]
    assert run(*rules, args={"a": wrapped}).code == "INVALID_VALUE"


@pytest.mark.parametrize("args", [{}, {"a": {}}])
def test_exists_can_check_a_missing_value(args: Any) -> None:
    assert run(rule("allow", when("args.a.b", "exists", False)), args=args).code == "RULE_ALLOWED"
    assert run(rule("allow", when("args.a.b", "exists", True)), args=args).code == (
        "TOOL_NOT_ALLOWED"
    )


def test_text_that_is_not_nfc_is_denied() -> None:
    rules = [rule("deny", when("args.name", "eq", "\u00e9"), id="a"), rule("allow", id="b")]
    assert run(*rules, args={"name": "\u00e9"}).code == "RULE_DENIED"
    assert run(*rules, args={"name": TWO_FORMS}).code == "INVALID_VALUE"
    listed = rule("allow", when_user("args.name", "in", "user.names"))
    assert run(listed, args={"name": "a"}, user={"names": ["a", TWO_FORMS]}).code == (
        "INVALID_VALUE"
    )


@pytest.mark.parametrize(
    ("args", "effect", "code"),
    [
        ({}, "deny", "INVALID_VALUE"),
        ({"amount_inr": "30000"}, "deny", "INVALID_VALUE"),
        ({"amount_inr": 30000}, "deny", "RULE_DENIED"),
        ({"amount_inr": 25000.01}, "deny", "RULE_DENIED"),
        ({"amount_inr": 25000}, "allow", "RULE_ALLOWED"),
    ],
)
def test_refund_example(args: Any, effect: str, code: str) -> None:
    rules = [rule("allow", id="a"), rule("deny", when("args.amount_inr", "gt", 25000), id="b")]
    for order in itertools.permutations(rules):
        answer = run(*order, args=args)
        assert (answer.effect, answer.code) == (effect, code)


def test_school_example_does_not_ask_about_a_refund_above_the_limit() -> None:
    small = rule("ask_human", when("args.amount_inr", "lte", 25000))
    assert run(small, args={"amount_inr": 25000}).code == "RULE_ASK"
    assert run(small, args={"amount_inr": 30000}).code == "TOOL_NOT_ALLOWED"


# Unknown tool or agent


@pytest.mark.parametrize(
    ("server", "tool"),
    [("erp", "unknown"), ("erp", "unused"), ("other", "refund"), ("erp", "Refund")],
)
def test_tool_without_a_rule_is_denied(server: str, tool: str) -> None:
    policy = make_policy(rule("allow"))
    action = make_action(server=server, tool=tool)
    answer = decide(policy, Subject(agent_id="office"), action, SessionState(session_id="s"), NOON)
    assert (answer.effect, answer.code) == (Effect.DENY, "TOOL_NOT_ALLOWED")


def test_unknown_agent_is_denied() -> None:
    policy = make_policy(rule("allow"))
    session = SessionState(session_id="s")
    answer = decide(policy, Subject(agent_id="Office"), make_action(), session, NOON)
    assert (answer.effect, answer.code) == (Effect.DENY, "UNKNOWN_AGENT")


def test_first_dot_ends_the_server_name() -> None:
    policy = make_policy(rule("allow", tool="erp.fees.refund"))
    action = make_action(tool="fees.refund")
    answer = decide(policy, Subject(agent_id="office"), action, SessionState(session_id="s"), NOON)
    assert answer.code == "RULE_ALLOWED"


# Tainted sessions


@pytest.mark.parametrize("in_policy", list(Risk))
@pytest.mark.parametrize("in_action", list(Risk))
def test_tainted_session_asks_when_either_risk_is_high(in_policy: Risk, in_action: Risk) -> None:
    policy = make_policy(rule("allow", id="the-rule"), risk=in_policy)
    action = make_action(risk=in_action)
    session = SessionState(session_id="s", tainted=True)
    answer = decide(policy, Subject(agent_id="office"), action, session, NOON)
    if Risk.HIGH in (in_policy, in_action):
        assert (answer.effect, answer.code) == (Effect.ASK, "TAINTED_SESSION")
        assert (answer.approvers, answer.expires_seconds) == ([], TAINTED_EXPIRES_SECONDS)
        assert TAINTED_EXPIRES_SECONDS == 300
    else:
        assert (answer.effect, answer.code) == (Effect.ALLOW, "RULE_ALLOWED")
    assert answer.rule_id == "the-rule"


@pytest.mark.parametrize(
    ("rules", "code"),
    [
        ([rule("deny")], "RULE_DENIED"),
        ([rule("deny", id="a"), rule("allow", id="b")], "RULE_DENIED"),
        ([rule("ask_human")], "RULE_ASK"),
        ([], "TOOL_NOT_ALLOWED"),
    ],
)
def test_taint_changes_only_allow(rules: list[dict[str, Any]], code: str) -> None:
    clean = run(*rules, risk="high")
    assert clean.code == code
    assert run(*rules, risk="high", tainted=True) == clean


# Limits


def with_session(policy: Policy, args: Any = None, **values: Any) -> str:
    session = SessionState(session_id="s", **values)
    return decide(policy, Subject(agent_id="office"), make_action(args), session, NOON).code


@pytest.mark.parametrize(("count", "allowed"), [(0, True), (4, True), (5, False), (6, False)])
def test_step_limit(count: int, allowed: bool) -> None:
    code = with_session(make_policy(rule("allow"), max_steps=5), steps=count)
    assert code == ("RULE_ALLOWED" if allowed else "LIMIT_REACHED")


@pytest.mark.parametrize(("count", "allowed"), [(0, True), (2, True), (3, False), (4, False)])
def test_same_call_limit(count: int, allowed: bool) -> None:
    calls = {call_key(make_action({"a": 1})): count}
    policy = make_policy(rule("allow"), same_call=3)
    code = with_session(policy, {"a": 1}, repeated_calls=calls)
    assert code == ("RULE_ALLOWED" if allowed else "LIMIT_REACHED")
    assert with_session(policy, {"a": 2}, repeated_calls=calls) == "RULE_ALLOWED"


@pytest.mark.parametrize(
    ("limit", "cost", "allowed"),
    [(50, "49.99", True), (50, "50", True), (50, "50.01", False), (0, "0", True), (0, "1", False)],
)
def test_cost_limit(limit: int, cost: str, allowed: bool) -> None:
    code = with_session(make_policy(rule("allow"), max_cost_inr=limit), cost_inr=Decimal(cost))
    assert code == ("RULE_ALLOWED" if allowed else "LIMIT_REACHED")


def test_call_key_changes_with_the_call_but_not_with_key_order() -> None:
    key = call_key(make_action({"a": 1, "b": {"c": 2, "d": 3}}))
    assert key == call_key(make_action({"b": {"d": 3, "c": 2}, "a": 1}))
    others = [
        make_action({"a": 1}),
        make_action({"a": 1, "b": {"c": 2, "d": 3}}, tool="pay"),
        make_action({"a": 1, "b": {"c": 2, "d": 3}}, server="bank"),
        make_action({"a": "1", "b": {"c": 2, "d": 3}}),
    ]
    assert len({key, *map(call_key, others)}) == 5
    assert SECRET not in call_key(make_action({"a": SECRET}))


# Time


class NoOffset(tzinfo):
    """A time zone that does not know its own offset."""

    def utcoffset(self, moment: datetime | None) -> None:
        return None

    def dst(self, moment: datetime | None) -> None:
        return None

    def tzname(self, moment: datetime | None) -> None:
        return None


@pytest.mark.parametrize("zone", [None, NoOffset()])
def test_time_without_a_time_zone_is_denied(zone: tzinfo | None) -> None:
    answer = run(rule("allow"), now=NOON.replace(tzinfo=zone))
    assert (answer.effect, answer.code, answer.rule_id) == (Effect.DENY, "INVALID_TIME", None)


def allowed_day(now: datetime) -> str:
    """Find the one day that counts as today."""
    today = rule("allow", when("args.date", "eq", "today"))
    days = [str(date(2026, 12, 28) + timedelta(days=add)) for add in range(4)]
    allowed = [
        day for day in days if run(today, args={"date": day}, now=now).code == CODES["allow"]
    ]
    assert len(allowed) == 1
    return allowed[0]


def test_today_changes_at_midnight_in_the_given_zone() -> None:
    before = datetime(2026, 12, 29, 23, 59, 59, tzinfo=INDIA)
    after = before + timedelta(seconds=1)
    assert allowed_day(before) == "2026-12-29"
    assert allowed_day(after) == "2026-12-30"
    assert allowed_day(after.astimezone(UTC)) == "2026-12-29"


def test_today_from_the_action_or_user_has_no_special_meaning() -> None:
    day = {"date": "2026-12-29"}
    from_user = rule("allow", when_user("args.date", "eq", "user.day"))
    assert run(from_user, args=day, user={"day": "today"}).code == "TOOL_NOT_ALLOWED"
    from_rule = rule("allow", when("args.date", "eq", "today"))
    assert run(from_rule, args={"date": "today"}).code == "INVALID_VALUE"


# Messages


def test_message_never_contains_a_value() -> None:
    subject = Subject(agent_id=SECRET, user_id=SECRET, user_attrs={"a": SECRET})
    action = make_action({"a": SECRET}, tool=SECRET)
    answers = [decide(make_policy(), subject, action, SessionState(session_id=SECRET), NOON)]
    for value in (SECRET, "other"):
        for effect in ("allow", "ask_human", "deny"):
            checked = rule(effect, when("args.a", "eq", value))
            answers.append(run(checked, args={"a": SECRET}, tainted=True, risk="high"))
            answers.append(run(checked, args={"a": [SECRET]}))
    assert len({answer.code for answer in answers}) == 6
    for answer in answers:
        assert SECRET not in answer.message


# Random policies and actions

VALUES: st.SearchStrategy[Any] = st.sampled_from(
    [None, True, False, 0, 1, 2.0, "", "a", "A", "today", "2026-12-29", "\u00e9", TWO_FORMS]
)
DATA = st.dictionaries(
    st.sampled_from(["a", "b"]),
    VALUES | st.lists(VALUES, max_size=2) | st.dictionaries(st.sampled_from("ab"), VALUES),
)
PATHS = st.sampled_from(["args.a", "args.b", "args.a.b", "user.a", "user.b", "user.b.a"])
CONDITIONS = st.one_of(
    st.builds(
        when,
        PATHS,
        st.sampled_from(["eq", "neq"]),
        st.sampled_from([True, 0, 1, "a", "\u00e9", "today"]),
    ),
    st.builds(when, PATHS, st.sampled_from(["in", "not_in"]), st.sampled_from([["a"], [0, 1]])),
    st.builds(when, PATHS, st.sampled_from(["lt", "gte"]), st.sampled_from([1, "today"])),
    st.builds(when, PATHS, st.just("prefix"), st.just("a")),
    st.builds(when, PATHS, st.just("exists"), st.booleans()),
    st.builds(
        when_user,
        PATHS,
        st.sampled_from(["eq", "neq", "in", "not_in", "lt"]),
        st.sampled_from(["user.a", "user.b.a"]),
    ),
)


@st.composite
def cases(draw: st.DrawFn) -> tuple[Policy, Subject, Action, SessionState, datetime]:
    """Make a random policy, and an action that often fits one of its rules.

    Only one case in four can stop at an early step, so that most cases reach the rules.
    """
    early = draw(st.sampled_from([False, False, False, True]))
    rules = []
    for number in range(draw(st.integers(0, 4))):
        more: dict[str, Any] = {"id": f"r{number}"}
        more["tool"] = draw(st.sampled_from(["erp.refund", "erp.refund", "erp.pay"]))
        effect = draw(st.sampled_from(["allow", "allow", "ask_human", "deny"]))
        if effect == "ask_human":
            more["approvers"] = draw(st.sampled_from([["x"], ["y"], ["x", "y"], ["y", "x"]]))
            more["expires_seconds"] = draw(st.integers(1, 86400))
        rules.append(rule(effect, *draw(st.lists(CONDITIONS, max_size=2)), **more))
    policy = make_policy(*rules, risk=draw(st.sampled_from(["low", "high"])))
    action = make_action(
        draw(DATA),
        tool=draw(st.sampled_from(["refund", "refund", "refund", "pay", "unlisted"])),
        risk=draw(st.sampled_from(list(Risk))),
    )
    subject = Subject(
        agent_id=draw(st.sampled_from(["office", "empty", "stranger"] if early else ["office"])),
        user_attrs=draw(DATA),
    )
    session = SessionState(
        session_id="s",
        tainted=draw(st.booleans()),
        steps=draw(st.sampled_from([0, 24, 25] if early else [0, 24])),
        cost_inr=draw(st.sampled_from([Decimal(0), Decimal(50), Decimal(51 if early else 1)])),
        repeated_calls=draw(st.sampled_from([{}, {call_key(action): 3 if early else 2}])),
    )
    now = draw(
        st.datetimes(timezones=st.sampled_from([UTC, INDIA, None] if early else [UTC, INDIA]))
    )
    return policy, subject, action, session, now


def simple_value(path: str, subject: Subject, action: Action) -> Any:
    """Find a value with separate code, so that decide is not checked by itself."""
    start, *names = path.split(".")
    value: Any = {"args": action.args, "user": subject.user_attrs}[start]
    for name in names:
        value = value[name]
    return value


SIMPLE: dict[str, Callable[[Any, Any], bool]] = {
    "eq": lambda a, b: a == b,
    "neq": lambda a, b: a != b,
    "in": lambda a, b: a in b,
    "not_in": lambda a, b: a not in b,
    "lt": lambda a, b: a < b,
    "gte": lambda a, b: a >= b,
    "prefix": lambda a, b: a.startswith(b),
    "exists": lambda a, b: b,
}


def simple_match(item: Any, subject: Subject, action: Action, now: datetime) -> bool:
    """Say if every condition of a rule is true. Any doubt means no."""
    for condition in item.when:
        try:
            actual = simple_value(condition.path, subject, action)
        except (KeyError, TypeError, IndexError):
            if condition.op == "exists" and condition.value is False:
                continue
            return False
        expected = condition.value
        if condition.value_from is not None:
            try:
                expected = simple_value(condition.value_from, subject, action)
            except (KeyError, TypeError, IndexError):
                return False
        elif expected == "today":
            expected = now.strftime("%Y-%m-%d")
        try:
            true = SIMPLE[condition.op](actual, expected)
        except (TypeError, AttributeError):
            return False
        if not true:
            return False
    return True


Case = tuple[Policy, Subject, Action, SessionState, datetime]


@settings(max_examples=500, deadline=None)
@given(case=cases())
def test_random_input_is_allowed_only_by_a_matching_allow_rule(case: Case) -> None:
    policy, subject, action, session, now = case
    answer = decide(*case)
    if answer.effect is not Effect.ALLOW:
        return
    rules = [
        item
        for item in policy.agents[subject.agent_id].rules
        if item.tool == f"{action.server}.{action.tool}"
        and simple_match(item, subject, action, now)
    ]
    assert answer.rule_id in [item.id for item in rules]
    assert {item.effect for item in rules} == {Effect.ALLOW}


@settings(max_examples=500, deadline=None)
@given(case=cases(), name=st.from_regex(r"[A-Za-z0-9_.-]{1,20}", fullmatch=True))
def test_random_unlisted_tool_is_never_allowed(case: Case, name: str) -> None:
    policy, subject, action, session, now = case
    action = make_action(action.args, tool=name, server="zzz")
    assert decide(policy, subject, action, session, now).effect is Effect.DENY


@settings(max_examples=500, deadline=None)
@given(case=cases())
def test_same_input_gives_the_same_answer_and_nothing_changes(case: Case) -> None:
    policy, subject, action, session, now = case
    before = [item.model_dump_json() for item in (policy, subject, action, session)]
    first = decide(*case)
    assert decide(*case) == first
    again = [item.model_copy(deep=True) for item in (policy, subject, action, session)]
    assert decide(*again, now) == first  # type: ignore[arg-type, call-arg]
    first.approvers.append("someone")
    assert [item.model_dump_json() for item in (policy, subject, action, session)] == before


@settings(max_examples=500, deadline=None)
@given(case=cases())
def test_taint_never_makes_an_answer_weaker(case: Case) -> None:
    policy, subject, action, session, now = case
    data = session.model_dump()
    clean_session = SessionState.model_validate(data | {"tainted": False})
    tainted_session = SessionState.model_validate(data | {"tainted": True})
    clean = decide(policy, subject, action, clean_session, now)
    tainted = decide(policy, subject, action, tainted_session, now)
    assert RANK[tainted.effect] >= RANK[clean.effect]
    if clean.effect is not Effect.ALLOW:
        assert tainted == clean
