"""Tests for loading the policy file and comparing values."""

import builtins
import hashlib
import io
import json
import os
import time
from collections.abc import Callable
from datetime import date
from decimal import Decimal
from pathlib import Path
from typing import Any

import pytest
import yaml
from hypothesis import given
from hypothesis import strategies as st
from pydantic import JsonValue

from provefence.core.models import Effect, Risk
from provefence.core.policy import (
    MAX_BYTES,
    MISSING,
    Match,
    Missing,
    Op,
    Policy,
    PolicyError,
    compare,
    compare_today,
    load_policy,
    policy_version,
)

SPEC = Path(__file__).parents[2] / "docs" / "SPEC.md"
FILE = "school.yaml"
SECRET = "FAKE-PRIVATE-VALUE"
REMOVED = object()

GOOD: dict[str, Any] = {
    "version": 1,
    "id": "example-school-office",
    "default": "deny",
    "agents": {
        "office-assistant": {
            "rules": [
                {
                    "id": "attendance-today",
                    "tool": "erp.mark_attendance",
                    "effect": "allow",
                    "when": [
                        {"path": "args.date", "op": "eq", "value": "today"},
                        {"path": "args.batch", "op": "in", "value_from": "user.batches"},
                    ],
                },
                {
                    "id": "refund-needs-director",
                    "tool": "erp.refund_fee",
                    "effect": "ask_human",
                    "when": [{"path": "args.amount_inr", "op": "lte", "value": 25000}],
                    "approvers": ["director"],
                    "expires_seconds": 3600,
                },
                {"id": "never-export", "tool": "erp.export_students", "effect": "deny"},
            ]
        }
    },
    "tools": {
        "erp.mark_attendance": {"risk": "medium", "reads_outside": False},
        "erp.refund_fee": {"risk": "high", "reads_outside": False},
        "erp.export_students": {"risk": "high", "reads_outside": False},
        "email.read": {"risk": "low", "reads_outside": True},
    },
    "limits": {"max_steps": 25, "same_call": 3, "max_cost_inr": 50},
}

RULES = ("agents", "office-assistant", "rules")
ALLOW, ASK, DENY = (*RULES, 0), (*RULES, 1), (*RULES, 2)
CONDITION = (*ASK, "when", 0)

Place = tuple[str | int, ...]


def changed(place: Place, value: Any, start: dict[str, Any] = GOOD) -> dict[str, Any]:
    """Copy the good policy and change, add or remove one value."""
    data: dict[str, Any] = json.loads(json.dumps(start))
    target: Any = data
    for step in place[:-1]:
        target = target[step]
    if value is REMOVED:
        del target[place[-1]]
    else:
        target[place[-1]] = value
    return data


def to_yaml(data: Any) -> str:
    text: str = yaml.safe_dump(data, sort_keys=False, allow_unicode=True)
    return text


def load(data: Any) -> Policy:
    return load_policy(to_yaml(data), FILE)


def refused(text: str) -> str:
    """Check that the text is refused, and return the error."""
    with pytest.raises(PolicyError) as error:
        load_policy(text, FILE)
    message = str(error.value)
    assert all(line.startswith(f"{FILE}: ") for line in message.splitlines())
    return message


def with_condition(**condition: Any) -> dict[str, Any]:
    return changed(CONDITION, {"path": "args.x", **condition})


def with_plain_value(text: str) -> str:
    """Write a condition value exactly as given, without adding quotes."""
    return to_yaml(with_condition(op="eq", value="PLACE")).replace("PLACE", text)


# Loading a good policy


def test_example_in_the_spec_loads() -> None:
    blocks = SPEC.read_text(encoding="utf-8").split("```yaml\n")[1:]
    example = next(block for block in blocks if "id: example-school-office" in block)
    assert load_policy(example.split("```")[0], FILE) == load(GOOD)


def test_every_value_is_read_correctly() -> None:
    policy = load(GOOD)
    attendance, refund, export = policy.agents["office-assistant"].rules

    assert (policy.version, policy.id, policy.default) == (1, "example-school-office", "deny")
    assert (attendance.id, attendance.effect) == ("attendance-today", Effect.ALLOW)
    assert attendance.when[0].path == "args.date"
    assert attendance.when[0].op is Op.EQ
    assert attendance.when[0].value == "today"
    assert attendance.when[1].value is None
    assert attendance.when[1].value_from == "user.batches"
    assert (refund.tool, refund.effect) == ("erp.refund_fee", Effect.ASK)
    assert refund.when[0].value == 25000
    assert (refund.approvers, refund.expires_seconds) == (["director"], 3600)
    assert (export.when, export.approvers, export.expires_seconds) == ([], [], None)
    assert policy.tools["email.read"].risk is Risk.LOW
    assert policy.tools["email.read"].reads_outside is True
    assert (policy.limits.max_steps, policy.limits.same_call) == (25, 3)
    assert policy.limits.max_cost_inr == Decimal(50)


@pytest.mark.parametrize(("place", "value"), [(("agents",), {}), (RULES, [])])
def test_no_agents_or_no_rules_is_accepted(place: Place, value: Any) -> None:
    load(changed(place, value))


# The same thing twice


@pytest.mark.parametrize(
    ("old", "new", "name"),
    [
        ("default: deny\n", "default: deny\ndefault: deny\n", "default"),
        ("default: deny\n", 'default: deny\n"default": deny\n', "default"),
        ("  effect: deny\n", "  effect: deny\n      effect: allow\n", "never-export"),
        ("value: 25000\n", "value: 25000\n        value: 99999\n", "refund-needs-director"),
        ("  risk: low\n", "  risk: low\n    risk: high\n", "email.read"),
        ("limits:\n", "limits:\n  same_call: 9\n", "same_call"),
        ("tools:\n", "tools:\n  email.read: {risk: high, reads_outside: true}\n", "email.read"),
    ],
)
def test_repeated_key_is_refused(old: str, new: str, name: str) -> None:
    text = to_yaml(GOOD)
    assert text.count(old) == 1
    message = refused(text.replace(old, new))
    assert "twice" in message
    assert "line " in message
    assert name in message


def test_repeated_rule_id_is_refused_in_one_agent() -> None:
    message = refused(to_yaml(changed((*DENY, "id"), "attendance-today")))
    assert 'rule "attendance-today": id' in message


def test_repeated_rule_id_is_refused_across_agents() -> None:
    other = {"rules": [GOOD["agents"]["office-assistant"]["rules"][2]]}
    message = refused(to_yaml(changed(("agents", "second-agent"), other)))
    assert 'rule "never-export": id' in message


# Size, depth, aliases and tags


def test_largest_file_is_accepted_and_one_more_byte_is_refused() -> None:
    text = to_yaml(GOOD) + "# "
    text += "फ" * ((MAX_BYTES - len(text.encode())) // 3)
    text += "x" * (MAX_BYTES - len(text.encode()))
    assert len(text.encode()) == MAX_BYTES
    load_policy(text, FILE)
    assert refused(text + "x") == f"{FILE}: must not be larger than 256 KB"


@pytest.mark.parametrize(("start", "end"), [("[", "]"), ("{k: ", "}")])
def test_depth_limit(start: str, end: str) -> None:
    def nested(levels: int) -> str:
        return start * levels + "1" + end * levels

    assert "levels" not in refused(nested(16))
    assert "16 levels" in refused(nested(17))

    started = time.perf_counter()
    assert "16 levels" in refused(nested(10_000))
    assert time.perf_counter() - started < 5


@pytest.mark.parametrize(
    ("text", "word"),
    [
        ("a: &name 1\n", "anchor"),
        ("a: &name [1]\n", "anchor"),
        ("a: *name\n", "alias"),
        ("a: {<<: {b: 1}}\n", "quotes"),
        ("a: !!str 1\n", "tag"),
        ("a: ! 1\n", "tag"),
        ("a: !!python/object/apply:os.getcwd []\n", "tag"),
        ("a: 1\n---\nb: 2\n", "one document"),
    ],
)
def test_aliases_tags_and_second_documents_are_refused(text: str, word: str) -> None:
    assert word in refused(text)


def test_alias_bomb_is_refused_quickly() -> None:
    text = "a: &a [x, x, x, x, x, x, x, x, x, x]\n"
    for before, name in zip("abcdefgh", "bcdefghi", strict=True):
        text += f"{name}: &{name} [{', '.join(['*' + before] * 10)}]\n"
    started = time.perf_counter()
    assert "anchor" in refused(text)
    assert time.perf_counter() - started < 5


# Values that YAML would change

CHANGED_BY_YAML = """
no yes on off No True TRUE False 010 0x10 0b1 0o17 1_000 1:30 +5 1e3 1.0e+3 1. .5 .nan .inf -.inf ~
null NULL 2026-12-29 2026-02-30 = << 0.12345678901234567890123
""".split()


@pytest.mark.parametrize("value", [*CHANGED_BY_YAML, "", "9" * 5000, "9" * 400 + ".0"])
def test_value_that_yaml_changes_is_refused(value: str) -> None:
    message = refused(with_plain_value(value))
    assert 'rule "refund-needs-director": condition 1: value: ' in message


@pytest.mark.parametrize("value", ["no", "2026-12-29", "010", "1e3", "true", "~"])
def test_quoted_value_stays_text(value: str) -> None:
    for quote in "'\"":
        policy = load_policy(with_plain_value(f"{quote}{value}{quote}"), FILE)
        assert policy.agents["office-assistant"].rules[1].when[0].value == value


@pytest.mark.parametrize(
    ("text", "value"),
    [
        ("25000", 25000),
        ("-5", -5),
        ("0", 0),
        ("50.5", 50.5),
        ("true", True),
        ("10-A", "10-A"),
        ("9" * 1000, 10**1000 - 1),
    ],
)
def test_plain_value_is_read_exactly(text: str, value: object) -> None:
    policy = load_policy(with_plain_value(text), FILE)
    read = policy.agents["office-assistant"].rules[1].when[0].value
    assert read == value
    assert type(read) is type(value)


@pytest.mark.parametrize("key", ["no", "1", "true", "1.5", "2026-12-29", "~", "[a]", "{a: b}"])
def test_key_that_is_not_text_is_refused(key: str) -> None:
    refused(f"{to_yaml(GOOD)}? {key}\n: 1\n")


def test_key_without_a_value_is_named() -> None:
    message = refused(to_yaml(GOOD).replace("version: 1", "version:"))
    assert message == f"{FILE}: line 1: version: has no value"


# The top level


@pytest.mark.parametrize(
    "text", ["", "\n", "# only a comment\n", "- a\n- b\n", "hello", "a: b: c\n", "a: [1\n", "{"]
)
def test_file_that_is_not_a_set_of_keys_is_refused(text: str) -> None:
    refused(text)


@pytest.mark.parametrize(
    ("field", "value"),
    [
        ("default", "allow"),
        ("default", "ask_human"),
        ("default", "Deny"),
        ("default", ""),
        ("default", False),
        ("version", 2),
        ("version", 0),
        ("version", "1"),
        ("version", True),
        ("version", 1.0),
        ("id", ""),
        ("id", 5),
        ("agents", []),
        ("tools", []),
        ("limits", []),
    ],
)
def test_bad_top_level_value_is_refused(field: str, value: Any) -> None:
    assert f"{FILE}: {field}: " in refused(to_yaml(changed((field,), value)))


# Missing and unknown keys


@pytest.mark.parametrize(
    "place",
    [
        ("version",),
        ("id",),
        ("default",),
        ("agents",),
        ("tools",),
        ("limits",),
        ("limits", "max_steps"),
        ("limits", "same_call"),
        ("limits", "max_cost_inr"),
        ("tools", "email.read", "risk"),
        ("tools", "email.read", "reads_outside"),
        RULES,
        (*DENY, "id"),
        (*DENY, "tool"),
        (*DENY, "effect"),
        (*CONDITION, "path"),
        (*CONDITION, "op"),
    ],
)
def test_missing_key_is_refused(place: Place) -> None:
    message = refused(to_yaml(changed(place, REMOVED)))
    assert f"{place[-1]}: is missing" in message


@pytest.mark.parametrize(
    "place",
    [(), ("agents", "office-assistant"), DENY, CONDITION, ("tools", "email.read"), ("limits",)],
)
def test_unknown_key_is_refused(place: Place) -> None:
    message = refused(to_yaml(changed((*place, "surprise"), 1)))
    assert "surprise: is not a known key" in message


# Rules


@pytest.mark.parametrize(
    ("place", "value", "field"),
    [
        ((*ASK, "approvers"), REMOVED, "approvers"),
        ((*ASK, "approvers"), [], "approvers"),
        ((*ASK, "approvers"), [""], "approvers"),
        ((*ASK, "approvers"), "director", "approvers"),
        ((*ASK, "expires_seconds"), REMOVED, "expires_seconds"),
        ((*ASK, "expires_seconds"), 0, "expires_seconds"),
        ((*ASK, "expires_seconds"), -1, "expires_seconds"),
        ((*ASK, "expires_seconds"), 86401, "expires_seconds"),
        ((*ASK, "expires_seconds"), "60", "expires_seconds"),
        ((*ASK, "expires_seconds"), 60.5, "expires_seconds"),
        ((*ASK, "effect"), "maybe", "effect"),
        ((*ASK, "when"), {}, "when"),
    ],
)
def test_bad_ask_rule_is_refused(place: Place, value: Any, field: str) -> None:
    message = refused(to_yaml(changed(place, value)))
    assert f'{FILE}: rule "refund-needs-director": {field}: ' in message


@pytest.mark.parametrize("seconds", [1, 86400])
def test_expiry_limits_are_accepted(seconds: int) -> None:
    load(changed((*ASK, "expires_seconds"), seconds))


@pytest.mark.parametrize(("rule", "name"), [(ALLOW, "attendance-today"), (DENY, "never-export")])
@pytest.mark.parametrize(
    ("field", "value"), [("approvers", ["director"]), ("approvers", []), ("expires_seconds", 60)]
)
def test_approval_settings_on_other_rules_are_refused(
    rule: Place, name: str, field: str, value: Any
) -> None:
    assert f'rule "{name}": {field}: ' in refused(to_yaml(changed((*rule, field), value)))


# Tool names

BAD_TOOLS = ["*", "erp.*", "*.read", "erp", ".read", "erp.", "", "erp.a b", "erp.a/b", "erp.फीस"]


@pytest.mark.parametrize("tool", [*BAD_TOOLS, "e" * 65 + ".a", "erp." + "a" * 129])
def test_bad_tool_name_is_refused(tool: str) -> None:
    in_rule = refused(to_yaml(changed((*DENY, "tool"), tool)))
    assert 'rule "never-export": tool: ' in in_rule
    assert ("wildcard" in in_rule) == ("*" in tool)

    info = {"risk": "low", "reads_outside": False}
    assert f"{FILE}: tools: " in refused(to_yaml(changed(("tools", tool), info)))


@pytest.mark.parametrize("tool", ["erp.fees.refund", "e" * 64 + "." + "a" * 128])
def test_good_tool_name_is_accepted(tool: str) -> None:
    data = changed(("tools", tool), {"risk": "low", "reads_outside": False})
    load(changed((*DENY, "tool"), tool, data))


def test_rule_for_a_tool_that_is_not_listed_is_refused() -> None:
    message = refused(to_yaml(changed((*DENY, "tool"), "erp.export_student")))
    assert 'rule "never-export": tool: ' in message
    assert "tools" in message


# Paths


@pytest.mark.parametrize("path", ["args.x", "args.a.b", "user.level", "args." + "a." * 7 + "a"])
def test_good_path_is_accepted(path: str) -> None:
    load(changed((*CONDITION, "path"), path))


@pytest.mark.parametrize(
    "path",
    [
        "",
        "args",
        "args.",
        ".args.x",
        "args..x",
        "args.x.",
        "session.steps",
        "ARGS.x",
        "args.x[0]",
        "args.a b",
        "args.*",
        "args." + "a." * 8 + "a",
        5,
    ],
)
def test_bad_path_is_refused(path: Any) -> None:
    message = refused(to_yaml(changed((*CONDITION, "path"), path)))
    assert 'rule "refund-needs-director": condition 1: path: ' in message


# Which values fit which operator

TEXT, NUMBER, TRUE = "abc", 5, True
TEXTS, NUMBERS = ["a", "b"], [1, 2.5]
ORDER = ["lt", "lte", "gt", "gte"]


@pytest.mark.parametrize(
    ("ops", "values"),
    [
        (["eq", "neq"], [TEXT, NUMBER, 2.5, TRUE, False, "today"]),
        (["in", "not_in"], [TEXTS, NUMBERS, ["a"]]),
        (ORDER, [NUMBER, 2.5, -1, "today"]),
        (["prefix"], [TEXT]),
        (["exists"], [TRUE, False]),
    ],
)
def test_right_kind_of_value_is_accepted(ops: list[str], values: list[Any]) -> None:
    for op in ops:
        for value in values:
            load(with_condition(op=op, value=value))


@pytest.mark.parametrize(
    ("ops", "values"),
    [
        (["eq", "neq"], [TEXTS, [], {"a": 1}]),
        (
            ["in", "not_in"],
            [TEXT, NUMBER, TRUE, [], ["a", 1], [True], [["a"]], {"a": 1}, "today", ["today"]],
        ),
        (ORDER, [TEXT, "5", "2026-12-29", TRUE, NUMBERS, {"a": 1}]),
        (["prefix"], ["", "today", NUMBER, TRUE, TEXTS]),
        (["exists"], [TEXT, NUMBER, 1, TEXTS, "today"]),
    ],
)
def test_wrong_kind_of_value_is_refused(ops: list[str], values: list[Any]) -> None:
    for op in ops:
        for value in values:
            message = refused(to_yaml(with_condition(op=op, value=value)))
            assert 'rule "refund-needs-director": condition 1: value: ' in message


TODAY_SPELLINGS = [
    "Today",
    "TODAY",
    "to day",
    "t o d a y",
    " today",
    "today ",
    "ｔｏｄａｙ",
    "Ｔoday",
]


@pytest.mark.parametrize("word", TODAY_SPELLINGS)
def test_today_in_another_spelling_is_refused(word: str) -> None:
    for op in ["eq", "neq", "prefix", *ORDER]:
        assert "condition 1: value: " in refused(to_yaml(with_condition(op=op, value=word)))
    for op in ["in", "not_in"]:
        for words in ([word], ["a", word]):
            assert "condition 1: value: " in refused(to_yaml(with_condition(op=op, value=words)))


@pytest.mark.parametrize("text", ["today-10A", "todays", "yesterday"])
def test_text_that_only_contains_today_is_accepted(text: str) -> None:
    load(with_condition(op="eq", value=text))
    load(with_condition(op="in", value=[text]))


@pytest.mark.parametrize("text", ["e\u0301", "\u0958", "a" + "e\u0301"])
def test_text_that_is_not_nfc_is_refused(text: str) -> None:
    for op, value in [("eq", text), ("neq", text), ("prefix", text), ("in", ["a", text])]:
        message = refused(to_yaml(with_condition(op=op, value=value)))
        assert "condition 1: value: text must be in Unicode NFC form" in message
        assert text not in message


@pytest.mark.parametrize("text", ["\u00e9", "\u0915\u093c", "प्रिया"])
def test_text_that_is_nfc_is_accepted(text: str) -> None:
    load(with_condition(op="eq", value=text))


@pytest.mark.parametrize("op", ["equals", "==", "EQ", "", 5])
def test_unknown_operator_is_refused(op: Any) -> None:
    message = refused(to_yaml(with_condition(op=op, value=5)))
    assert "condition 1: op: " in message


@pytest.mark.parametrize("op", ["eq", "neq", "in", "not_in", *ORDER])
def test_value_from_is_accepted(op: str) -> None:
    load(with_condition(op=op, value_from="user.batches"))


@pytest.mark.parametrize(
    ("op", "source"),
    [
        ("exists", "user.batches"),
        ("prefix", "user.batches"),
        ("eq", "args.x"),
        ("eq", "user"),
        ("eq", "user."),
        ("eq", "batches"),
        ("eq", "today"),
        ("eq", ["user.batches"]),
    ],
)
def test_value_from_in_the_wrong_place_is_refused(op: str, source: Any) -> None:
    message = refused(to_yaml(with_condition(op=op, value_from=source)))
    assert "condition 1: value_from: " in message


def test_exactly_one_of_value_and_value_from_is_needed() -> None:
    both = refused(to_yaml(with_condition(op="eq", value=5, value_from="user.level")))
    neither = refused(to_yaml(with_condition(op="eq")))
    assert "condition 1: value: " in both
    assert "condition 1: value: " in neither


# Limits


ANY_BAD_LIMIT: list[Any] = ["5", True, float("nan"), float("inf"), float("-inf"), []]


@pytest.mark.parametrize(
    ("field", "value"),
    [
        *[(field, value) for field in ("max_steps", "same_call") for value in (0, -1, 2.5)],
        ("max_cost_inr", -1),
        ("max_cost_inr", -0.01),
        *[
            (field, value)
            for field in ("max_steps", "same_call", "max_cost_inr")
            for value in ANY_BAD_LIMIT
        ],
    ],
)
def test_bad_limit_is_refused(field: str, value: Any) -> None:
    assert f"limits: {field}: " in refused(to_yaml(changed(("limits", field), value)))


@pytest.mark.parametrize("cost", ["0", "50", "50.5", "0.1"])
def test_cost_limit_is_exact(cost: str) -> None:
    text = to_yaml(GOOD).replace("max_cost_inr: 50", f"max_cost_inr: {cost}")
    assert load_policy(text, FILE).limits.max_cost_inr == Decimal(cost)


# Hidden characters

HIDDEN = ["\n", "\t", "\x1b[2J", "\u200b", "\u202e"]


@pytest.mark.parametrize("hidden", HIDDEN)
@pytest.mark.parametrize(
    "place",
    [
        ("id",),
        (*DENY, "id"),
        (*ASK, "approvers", 0),
        (*ALLOW, "when", 0, "value"),
    ],
)
def test_hidden_character_in_a_value_is_refused(place: Place, hidden: str) -> None:
    data = changed(place, f"a{hidden}b")
    escaped = json.dumps(data)  # JSON writes these as codes, and is also valid YAML.
    assert hidden not in escaped
    assert all(line.isprintable() for line in refused(escaped).splitlines())


@pytest.mark.parametrize("hidden", ["\t", "\x1b", "\u200b", "\u202e", "\ufeff", "\r", "\ud800"])
def test_hidden_character_anywhere_in_the_file_is_refused(hidden: str) -> None:
    message = refused(f"{to_yaml(GOOD)}# a comment {hidden} here\n")
    assert f"line {to_yaml(GOOD).count(chr(10)) + 1}: " in message


def test_byte_order_mark_at_the_start_is_refused() -> None:
    assert "line 1: " in refused("\ufeff" + to_yaml(GOOD))


def test_hindi_is_accepted_in_names_values_and_comments() -> None:
    data = changed((*ALLOW, "when", 0, "value"), "दसवीं कक्षा")
    load_policy(to_yaml(changed((*ASK, "approvers"), ["प्रिया शर्मा"], data)) + "# टिप्पणी\n", FILE)


# Errors


@pytest.mark.parametrize(
    "data",
    [
        changed(("default",), SECRET),
        changed((*DENY, "tool"), f"{SECRET} x"),
        changed((*DENY, "effect"), SECRET),
        changed((*DENY, "tool"), f"erp.{SECRET}"),
        changed((*CONDITION, "path"), SECRET),
        changed((*CONDITION, "op"), SECRET),
        changed((*CONDITION, "value"), SECRET),
        changed((*CONDITION, "value"), [SECRET, 1]),
        changed(("limits", "max_steps"), SECRET),
        changed(("limits", "max_cost_inr"), SECRET),
        changed((*ASK, "approvers"), [f"{SECRET}\n"]),
        changed((*DENY, "id"), f"{SECRET}\n"),
    ],
)
def test_error_never_shows_a_value(data: dict[str, Any]) -> None:
    assert SECRET not in refused(to_yaml(data))


@pytest.mark.parametrize(
    "text",
    [f"a: {SECRET}: b\n", f"a: [{SECRET}\n", f'a: "{SECRET}\n', f"a: *{SECRET}\n", f"- {SECRET}"],
)
def test_error_for_broken_yaml_gives_no_value(text: str) -> None:
    assert SECRET not in refused(text)


def test_error_for_broken_yaml_gives_the_line() -> None:
    assert f"{FILE}: line 2: " in refused("a: 1\nb: c: d\n")


@pytest.mark.parametrize("rule_id", [REMOVED, "", 5, "a\nb"])
def test_rule_without_a_good_id_is_named_by_its_position(rule_id: Any) -> None:
    message = refused(to_yaml(changed((*DENY, "id"), rule_id)))
    assert 'agent "office-assistant": rule number 3: id: ' in message


@pytest.mark.parametrize(
    "text",
    [
        "agents: {a: {rules: {abc: ~}}}",
        "agents: {a: {rules: {abc: {id: x, when: ~}}}}",
        "agents: {a: {rules: [{id: x, when: {abc: ~}}]}}",
        "agents: {a: {rules: {abc: 1}}}",
        "agents: {a: {rules: [{id: x, when: {abc: 1}}]}}",
    ],
)
def test_keys_in_place_of_a_list_give_a_normal_error(text: str) -> None:
    refused(text)


def test_every_problem_is_listed() -> None:
    data = changed((*DENY, "effect"), "maybe", changed(("default",), "allow"))
    message = refused(to_yaml(data))
    assert len(message.splitlines()) == 2


PIECES = [
    "a",
    "id",
    ": ",
    ":",
    "- ",
    "\n",
    "  ",
    "[",
    "]",
    "{",
    "}",
    ", ",
    "? ",
    "'",
    '"',
    "#",
    "&a ",
    "*a",
    "!",
    "|",
    ">",
    "%",
    "---",
    "...",
    "1",
    "1e3",
    "no",
    "@",
    "`",
    "\\x",
    "agents",
    "rules",
]


@given(text=st.lists(st.sampled_from(PIECES), max_size=30).map("".join) | st.text())
def test_random_text_never_gives_another_kind_of_error(text: str) -> None:
    refused(text)


# The policy version


def reversed_keys(value: Any) -> Any:
    if isinstance(value, dict):
        return {key: reversed_keys(item) for key, item in reversed(value.items())}
    if isinstance(value, list):
        return [reversed_keys(item) for item in value]
    return value


def test_version_ignores_how_the_file_is_written() -> None:
    text = to_yaml(GOOD)
    version = policy_version(load_policy(text, FILE))
    same = [
        to_yaml(reversed_keys(GOOD)),
        json.dumps(GOOD),
        "# A comment\n\n" + text.replace("default: deny", "default:   'deny'  # quoted"),
        text.replace("\n", "\r\n"),
        to_yaml(changed((*DENY, "when"), [])),
    ]
    assert to_yaml(reversed_keys(GOOD)) != text
    for other in same:
        assert policy_version(load_policy(other, FILE)) == version
    assert policy_version(load_policy(text, "another-name.yaml")) == version


@pytest.mark.parametrize(
    ("place", "value"),
    [
        (("id",), "other"),
        (("agents", "second-agent"), {"rules": []}),
        ((*DENY, "id"), "other"),
        ((*DENY, "tool"), "email.read"),
        ((*DENY, "effect"), "allow"),
        ((*DENY, "when"), [{"path": "args.x", "op": "eq", "value": 1}]),
        ((*CONDITION, "path"), "args.amount"),
        ((*CONDITION, "op"), "lt"),
        ((*CONDITION, "value"), 25001),
        ((*ALLOW, "when", 1, "value_from"), "user.classes"),
        ((*ASK, "approvers"), ["principal"]),
        ((*ASK, "expires_seconds"), 3601),
        (("tools", "email.read", "risk"), "high"),
        (("tools", "email.read", "reads_outside"), False),
        (("limits", "max_steps"), 26),
        (("limits", "same_call"), 4),
        (("limits", "max_cost_inr"), 50.5),
        (RULES, list(reversed(GOOD["agents"]["office-assistant"]["rules"]))),
    ],
)
def test_any_real_change_gives_a_new_version(place: Place, value: Any) -> None:
    assert policy_version(load(changed(place, value))) != policy_version(load(GOOD))


def test_version_is_the_hash_of_known_text() -> None:
    small = """
version: 1
id: दसवीं
default: deny
agents: {a: {rules: [{id: r, tool: s.t, effect: deny, when: [{path: args.x, op: eq, value: 1}]}]}}
tools: {s.t: {risk: low, reads_outside: false}}
limits: {max_steps: 1, same_call: 2, max_cost_inr: 0.5}
"""
    text = (
        '{"agents":{"a":{"rules":[{"approvers":[],"effect":"deny","expires_seconds":null,"id":"r",'
        '"tool":"s.t","when":[{"op":"eq","path":"args.x","value":1,"value_from":null}]}]}},'
        '"default":"deny","id":"दसवीं","limits":{"max_cost_inr":"0.5","max_steps":1,"same_call":2},'
        '"tools":{"s.t":{"reads_outside":false,"risk":"low"}},"version":1}'
    )
    expected = hashlib.sha256(text.encode("utf-8")).hexdigest()
    assert policy_version(load_policy(small, FILE)) == expected


# Core never opens a file


def test_loading_never_opens_a_file(monkeypatch: pytest.MonkeyPatch) -> None:
    text = to_yaml(GOOD)

    def blocked(*args: object, **kwargs: object) -> None:
        raise AssertionError("core tried to open a file")

    with monkeypatch.context() as patch:
        patch.setattr(builtins, "open", blocked)
        patch.setattr(io, "open", blocked)
        patch.setattr(os, "open", blocked)
        policy = load_policy(text, str(SPEC))
        version = policy_version(policy)

    assert version == policy_version(load(GOOD))


def test_path_of_a_real_file_is_not_opened(tmp_path: Path) -> None:
    path = tmp_path / "good.yaml"
    path.write_text(to_yaml(GOOD), encoding="utf-8")
    refused(str(path))


def test_open_file_and_bytes_are_refused(tmp_path: Path) -> None:
    path = tmp_path / "good.yaml"
    path.write_text(to_yaml(GOOD), encoding="utf-8")
    wrong: Callable[..., Policy] = load_policy
    with path.open(encoding="utf-8") as file, pytest.raises(PolicyError):
        wrong(file, FILE)
    with pytest.raises(PolicyError):
        wrong(path.read_bytes(), FILE)


# Comparing values

YES, NO, BAD = Match.YES, Match.NO, Match.UNREADABLE


@pytest.mark.parametrize(
    ("op", "actual", "expected", "result"),
    [
        (Op.EQ, "a", "a", YES),
        (Op.EQ, "a", "A", NO),
        (Op.EQ, 5, 5.0, YES),
        (Op.EQ, 5, 6, NO),
        (Op.EQ, True, True, YES),
        (Op.EQ, True, False, NO),
        (Op.EQ, True, 1, BAD),
        (Op.EQ, 1, True, BAD),
        (Op.EQ, "5", 5, BAD),
        (Op.EQ, 5, "5", BAD),
        (Op.EQ, None, 5, BAD),
        (Op.EQ, [5], 5, BAD),
        (Op.EQ, [5], [5], BAD),
        (Op.EQ, {"a": 1}, {"a": 1}, BAD),
        (Op.NEQ, "a", "b", YES),
        (Op.NEQ, "a", "a", NO),
        (Op.NEQ, 5, 5.0, NO),
        (Op.NEQ, "5", 5, BAD),
        (Op.NEQ, None, "a", BAD),
        (Op.IN, "a", ["a", "b"], YES),
        (Op.IN, "c", ["a", "b"], NO),
        (Op.IN, 2, [1, 2.0], YES),
        (Op.IN, 3, [1, 2], NO),
        (Op.IN, "a", [], NO),
        (Op.IN, "1", [1, 2], BAD),
        (Op.IN, True, [1, 2], BAD),
        (Op.IN, "a", "abc", BAD),
        (Op.IN, "10", "10-A", BAD),
        (Op.IN, "a", {"a": 1}, BAD),
        (Op.IN, "a", ["a", 1], BAD),
        (Op.IN, "a", ["a", None], BAD),
        (Op.IN, ["a"], ["a", "b"], BAD),
        (Op.IN, None, ["a"], BAD),
        (Op.NOT_IN, "c", ["a", "b"], YES),
        (Op.NOT_IN, "a", ["a", "b"], NO),
        (Op.NOT_IN, "a", [], YES),
        (Op.NOT_IN, "a", "bcd", BAD),
        (Op.NOT_IN, 1, ["a"], BAD),
        (Op.NOT_IN, "a", None, BAD),
        (Op.LT, 4, 5, YES),
        (Op.LT, 5, 5, NO),
        (Op.LT, "4", 5, BAD),
        (Op.LT, "a", "b", BAD),
        (Op.LTE, 5, 5, YES),
        (Op.LTE, 5.01, 5, NO),
        (Op.LTE, None, 5, BAD),
        (Op.GT, 6, 5, YES),
        (Op.GT, 5, 5, NO),
        (Op.GT, "30000", 25000, BAD),
        (Op.GT, True, 0, BAD),
        (Op.GTE, 5, 5.0, YES),
        (Op.GTE, 4.99, 5, NO),
        (Op.GTE, [6], 5, BAD),
        (Op.GTE, 10**999, 0.5, YES),
        (Op.GT, float("nan"), 5, BAD),
        (Op.PREFIX, "abc", "ab", YES),
        (Op.PREFIX, "abc", "b", NO),
        (Op.PREFIX, "ab", "abc", NO),
        (Op.PREFIX, 123, "1", BAD),
        (Op.PREFIX, None, "a", BAD),
        (Op.PREFIX, "abc", "", BAD),
        (Op.EXISTS, "a", True, YES),
        (Op.EXISTS, None, True, YES),
        (Op.EXISTS, "a", False, NO),
        (Op.EXISTS, MISSING, True, NO),
        (Op.EXISTS, MISSING, False, YES),
        (Op.EXISTS, "a", "yes", BAD),
        (Op.EXISTS, "a", 1, BAD),
    ],
)
def test_compare(
    op: Op, actual: JsonValue | Missing, expected: JsonValue | Missing, result: Match
) -> None:
    assert compare(op, actual, expected) is result


@pytest.mark.parametrize("op", [op for op in Op if op is not Op.EXISTS])
def test_missing_value_is_unreadable(op: Op) -> None:
    others: list[JsonValue] = ["a", 5, True, ["a"]]
    for other in others:
        assert compare(op, MISSING, other) is BAD
        assert compare(op, other, MISSING) is BAD
    assert compare_today(op, MISSING, date(2026, 12, 29)) is BAD


@pytest.mark.parametrize(
    ("op", "before", "same", "after"),
    [
        (Op.EQ, NO, YES, NO),
        (Op.NEQ, YES, NO, YES),
        (Op.LT, YES, NO, NO),
        (Op.LTE, YES, YES, NO),
        (Op.GT, NO, NO, YES),
        (Op.GTE, NO, YES, YES),
    ],
)
def test_compare_today(op: Op, before: Match, same: Match, after: Match) -> None:
    today = date(2026, 12, 29)
    assert compare_today(op, "2026-12-28", today) is before
    assert compare_today(op, "2026-12-29", today) is same
    assert compare_today(op, "2027-01-01", today) is after


@pytest.mark.parametrize(
    "actual",
    [
        "2026-02-30",
        "2026-99-99",
        "2026-1-5",
        "29-12-2026",
        "20261229",
        "2026-W53-2",
        "2026-12-29T00:00:00",
        " 2026-12-29",
        "2026-12-29\n",
        "२०२६-१२-२९",
        "0000-01-01",
        "today",
        "",
        20261229,
        None,
        True,
        ["2026-12-29"],
    ],
)
def test_value_that_is_not_an_exact_date_is_unreadable(actual: JsonValue) -> None:
    for op in (Op.EQ, Op.NEQ, Op.LT, Op.LTE, Op.GT, Op.GTE):
        assert compare_today(op, actual, date(2026, 12, 29)) is BAD


@pytest.mark.parametrize("op", [Op.IN, Op.NOT_IN, Op.PREFIX, Op.EXISTS])
def test_other_operators_cannot_use_today(op: Op) -> None:
    assert compare_today(op, "2026-12-29", date(2026, 12, 29)) is BAD


@pytest.mark.parametrize("text", ["e\u0301", "\u0958"])
def test_text_that_is_not_nfc_is_unreadable(text: str) -> None:
    for op in (Op.EQ, Op.NEQ):
        assert compare(op, text, "a") is BAD
        assert compare(op, "a", text) is BAD
        assert compare(op, text, text) is BAD
    for op in (Op.IN, Op.NOT_IN):
        assert compare(op, text, ["a"]) is BAD
        assert compare(op, "a", ["a", text]) is BAD
    assert compare(Op.PREFIX, "a" + text, "a") is BAD
    assert compare(Op.EXISTS, text, True) is YES
