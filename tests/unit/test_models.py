"""Tests for the core data models."""

import json
from decimal import Decimal
from enum import StrEnum
from typing import Any
from uuid import UUID

import pytest
from hypothesis import given
from hypothesis import strategies as st
from pydantic import BaseModel, ValidationError

from provefence.core.models import Action, Decision, Effect, Risk, SessionState, Source, Subject

ACTION_ID = "12345678-1234-4678-9234-56781234abcd"

# One filled-in example of each model. All values are fake.
FULL: dict[type[BaseModel], dict[str, Any]] = {
    Subject: {
        "tenant_id": "example-school",
        "agent_id": "office-assistant",
        "user_id": "user-1",
        "user_roles": ["teacher"],
        "user_attrs": {"batches": ["10-A", "दसवीं"], "level": 2, "active": True},
    },
    Action: {
        "action_id": ACTION_ID,
        "server": "erp",
        "tool": "fees.refund",
        "args": {"amount_inr": 1500.5, "note": None, "items": [{"id": 1}, [], {}]},
        "risk": Risk.HIGH,
    },
    SessionState: {
        "session_id": "session-1",
        "tainted": True,
        "taint_reasons": ["email.read"],
        "steps": 3,
        "cost_inr": Decimal("1.50"),
        "repeated_calls": {"erp.refund_fee": 2},
    },
    Decision: {
        "effect": Effect.ASK,
        "code": "RULE_ASK",
        "message": "A director must approve this refund.",
        "rule_id": "refund-needs-director",
        "policy_version": "abc123",
        "approvers": ["director"],
        "expires_seconds": 3600,
    },
}

REQUIRED: dict[type[BaseModel], list[str]] = {
    Subject: ["agent_id"],
    Action: ["action_id", "server", "tool", "args", "risk"],
    SessionState: ["session_id"],
    Decision: ["effect", "code", "message", "rule_id", "policy_version"],
}

MODELS = list(FULL)
REQUIRED_FIELDS = [(model, field) for model, fields in REQUIRED.items() for field in fields]
JSON_OBJECTS = [(Action, "args"), (Subject, "user_attrs")]


def to_json(data: dict[str, Any]) -> str:
    """Turn test data into JSON text, with exact costs saved as text."""
    return json.dumps(data, default=str)


def assert_refused(model: type[BaseModel], data: dict[str, Any], field: str) -> None:
    """Check that the data is refused because of this field, from Python and from JSON."""
    with pytest.raises(ValidationError) as from_python:
        model.model_validate(data)
    with pytest.raises(ValidationError) as from_json:
        model.model_validate_json(to_json(data))

    assert {error["loc"][0] for error in from_python.value.errors()} == {field}
    assert {error["loc"][0] for error in from_json.value.errors()} == {field}


# Correct values


@pytest.mark.parametrize("model", MODELS)
def test_full_model_keeps_every_value(model: type[BaseModel]) -> None:
    assert model.model_validate(FULL[model]).model_dump() == FULL[model]


def test_defaults_are_filled_in() -> None:
    subject = Subject(agent_id="office-assistant")
    assert subject.tenant_id == "local"
    assert subject.user_id is None
    assert subject.user_roles == []
    assert subject.user_attrs == {}

    session = SessionState(session_id="session-1")
    assert session.tainted is False
    assert session.taint_reasons == []
    assert session.steps == 0
    assert session.cost_inr == Decimal("0")
    assert session.repeated_calls == {}

    decision = Decision(
        effect=Effect.DENY, code="UNKNOWN_AGENT", message="No.", rule_id=None, policy_version="none"
    )
    assert decision.approvers == []
    assert decision.expires_seconds is None


@pytest.mark.parametrize(
    ("enum", "values"),
    [
        (Risk, ["low", "medium", "high"]),
        (Effect, ["allow", "ask_human", "deny"]),
        (Source, ["developer", "user", "outside", "tool_result"]),
    ],
)
def test_enums_have_exactly_these_values(enum: type[StrEnum], values: list[str]) -> None:
    assert [member.value for member in enum] == values


# Missing, extra and wrong values


@pytest.mark.parametrize(("model", "field"), REQUIRED_FIELDS)
def test_missing_field_is_refused(model: type[BaseModel], field: str) -> None:
    data = {key: value for key, value in FULL[model].items() if key != field}
    assert_refused(model, data, field)


@pytest.mark.parametrize("model", MODELS)
def test_extra_field_is_refused(model: type[BaseModel]) -> None:
    assert_refused(model, FULL[model] | {"surprise": "value"}, "surprise")


@pytest.mark.parametrize(
    ("model", "field", "value"),
    [
        (Subject, "agent_id", 5),
        (Subject, "agent_id", None),
        (Subject, "user_roles", "teacher"),
        (Subject, "user_roles", [1]),
        (Subject, "user_attrs", ["10-A"]),
        (Action, "tool", 5),
        (Action, "args", None),
        (Action, "args", [1]),
        (Action, "risk", "extreme"),
        (Action, "risk", 1),
        (SessionState, "tainted", "yes"),
        (SessionState, "tainted", 1),
        (SessionState, "taint_reasons", [1]),
        (SessionState, "steps", "5"),
        (SessionState, "steps", 5.0),
        (SessionState, "steps", True),
        (SessionState, "cost_inr", True),
        (SessionState, "repeated_calls", {"erp.refund_fee": "2"}),
        (Decision, "effect", "maybe"),
        (Decision, "message", 5),
        (Decision, "approvers", "director"),
        (Decision, "expires_seconds", "60"),
        (Decision, "expires_seconds", 60.0),
    ],
)
def test_wrong_type_is_refused(model: type[BaseModel], field: str, value: object) -> None:
    assert_refused(model, FULL[model] | {field: value}, field)


@pytest.mark.parametrize(
    ("model", "field"),
    [
        (Subject, "tenant_id"),
        (Subject, "agent_id"),
        (Subject, "user_id"),
        (Action, "tool"),
        (SessionState, "session_id"),
        (Decision, "code"),
        (Decision, "message"),
        (Decision, "rule_id"),
        (Decision, "policy_version"),
    ],
)
def test_empty_text_is_refused(model: type[BaseModel], field: str) -> None:
    assert_refused(model, FULL[model] | {field: ""}, field)


@pytest.mark.parametrize(
    ("model", "field"),
    [(Subject, "user_id"), (Decision, "rule_id"), (Decision, "expires_seconds")],
)
def test_none_is_accepted_where_a_value_is_optional(model: type[BaseModel], field: str) -> None:
    made = model.model_validate(FULL[model] | {field: None})
    assert getattr(made, field) is None


# Numbers


@pytest.mark.parametrize("cost", ["-1", "-0.01", "NaN", "Infinity", "-Infinity"])
def test_bad_cost_is_refused(cost: str) -> None:
    data = {"session_id": "session-1", "cost_inr": Decimal(cost)}
    assert_refused(SessionState, data, "cost_inr")

    # The same value written as a JSON number instead of text.
    with pytest.raises(ValidationError):
        SessionState.model_validate_json(f'{{"session_id": "session-1", "cost_inr": {cost}}}')


@pytest.mark.parametrize("cost", ["0", "1.50"])
def test_good_cost_is_accepted(cost: str) -> None:
    session = SessionState(session_id="session-1", cost_inr=Decimal(cost))
    assert str(session.cost_inr) == cost


@pytest.mark.parametrize(
    ("field", "value"), [("steps", -1), ("repeated_calls", {"erp.refund_fee": -1})]
)
def test_negative_count_is_refused(field: str, value: object) -> None:
    assert_refused(SessionState, {"session_id": "session-1", field: value}, field)


def test_zero_counts_are_accepted() -> None:
    session = SessionState(session_id="session-1", steps=0, repeated_calls={"erp.refund_fee": 0})
    assert session.repeated_calls == {"erp.refund_fee": 0}


@pytest.mark.parametrize("seconds", [0, -1])
def test_expiry_below_one_second_is_refused(seconds: int) -> None:
    assert_refused(Decision, FULL[Decision] | {"expires_seconds": seconds}, "expires_seconds")


def test_expiry_of_one_second_is_accepted() -> None:
    assert Decision.model_validate(FULL[Decision] | {"expires_seconds": 1}).expires_seconds == 1


# Names and IDs


@pytest.mark.parametrize("server", ["", ".", "a.b", ".a", "a."])
def test_bad_server_name_is_refused(server: str) -> None:
    assert_refused(Action, FULL[Action] | {"server": server}, "server")


@pytest.mark.parametrize(
    "action_id",
    [
        "",
        "not-a-uuid",
        ACTION_ID[:-1],
        ACTION_ID.upper(),
        ACTION_ID.replace("-", ""),
        f"{{{ACTION_ID}}}",
        f"urn:uuid:{ACTION_ID}",
        f" {ACTION_ID}",
        f"{ACTION_ID}\n",
    ],
)
def test_bad_action_id_is_refused(action_id: str) -> None:
    assert_refused(Action, FULL[Action] | {"action_id": action_id}, "action_id")


def test_uuid_object_is_refused() -> None:
    with pytest.raises(ValidationError):
        Action.model_validate(FULL[Action] | {"action_id": UUID(ACTION_ID)})


# NaN and infinity inside args and user_attrs


@pytest.mark.parametrize(("model", "field"), JSON_OBJECTS)
@pytest.mark.parametrize("number", [float("nan"), float("inf"), float("-inf")])
@pytest.mark.parametrize("place", ["top", "list", "object", "deep"])
def test_nan_and_infinity_are_refused_at_every_level(
    model: type[BaseModel], field: str, number: float, place: str
) -> None:
    values: dict[str, dict[str, Any]] = {
        "top": {"a": number},
        "list": {"a": [1, number]},
        "object": {"a": {"b": number}},
        "deep": {"a": {"b": [1, {"c": [number]}]}},
    }
    assert_refused(model, FULL[model] | {field: values[place]}, field)


@pytest.mark.parametrize(("model", "field"), JSON_OBJECTS)
def test_huge_json_number_that_becomes_infinity_is_refused(
    model: type[BaseModel], field: str
) -> None:
    text = to_json(FULL[model] | {field: {"a": [12345]}}).replace("12345]", "1e999]")
    assert "1e999" in text
    with pytest.raises(ValidationError) as error:
        model.model_validate_json(text)
    assert error.value.errors()[0]["loc"] == (field,)


# Text that cannot be saved as UTF-8

BROKEN = "\ud800"  # Half of a special character, which Python allows but UTF-8 does not.


@pytest.mark.parametrize("text", [BROKEN, f"abc{BROKEN}"])
@pytest.mark.parametrize(
    ("model", "field"),
    [
        (Subject, "tenant_id"),
        (Subject, "agent_id"),
        (Subject, "user_id"),
        (Action, "action_id"),
        (Action, "server"),
        (Action, "tool"),
        (SessionState, "session_id"),
        (Decision, "code"),
        (Decision, "message"),
        (Decision, "rule_id"),
        (Decision, "policy_version"),
    ],
)
def test_broken_text_is_refused_in_text_fields(
    model: type[BaseModel], field: str, text: str
) -> None:
    assert_broken_text_refused(model, field, text)


@pytest.mark.parametrize(
    ("model", "field"),
    [(Subject, "user_roles"), (SessionState, "taint_reasons"), (Decision, "approvers")],
)
def test_broken_text_is_refused_in_list_items(model: type[BaseModel], field: str) -> None:
    assert_broken_text_refused(model, field, ["fine", BROKEN])


@pytest.mark.parametrize(("model", "field"), JSON_OBJECTS)
@pytest.mark.parametrize(
    "value",
    [
        {"a": BROKEN},
        {BROKEN: 1},
        {"a": [BROKEN]},
        {"a": {"b": BROKEN}},
        {"a": {BROKEN: 1}},
        {"a": [{"b": [{BROKEN: 1}]}]},
    ],
    ids=["value", "key", "list", "object value", "object key", "deep key"],
)
def test_broken_text_is_refused_inside_json_objects(
    model: type[BaseModel], field: str, value: dict[str, Any]
) -> None:
    assert_broken_text_refused(model, field, value)


def test_broken_text_is_refused_in_repeated_calls_keys() -> None:
    assert_broken_text_refused(SessionState, "repeated_calls", {BROKEN: 1})


def assert_broken_text_refused(model: type[BaseModel], field: str, value: object) -> None:
    """Check from Python and from JSON. In JSON, the whole text is refused before any field."""
    data = FULL[model] | {field: value}
    with pytest.raises(ValidationError) as error:
        model.model_validate(data)
    assert {item["loc"][0] for item in error.value.errors()} == {field}

    text = to_json(data)
    assert "\\ud800" in text
    with pytest.raises(ValidationError):
        model.model_validate_json(text)


# Safe names

NAME_FIELDS: list[tuple[type[BaseModel], str]] = [
    (Subject, "tenant_id"),
    (Subject, "agent_id"),
    (Subject, "user_id"),
    (SessionState, "session_id"),
    (Decision, "code"),
    (Decision, "rule_id"),
    (Decision, "policy_version"),
]
NAME_LISTS: list[tuple[type[BaseModel], str]] = [(Subject, "user_roles"), (Decision, "approvers")]
UNSAFE_NAMES = {
    "new line": "a\nb",
    "new line at the end": "a\n",
    "tab": "a\tb",
    "terminal command": "\x1b[2J",
    "only spaces": "   ",
    "space at the start": " a",
    "space at the end": "a ",
    "zero-width space": "a\u200bb",
    "zero-width joiner": "a\u200db",
    "right-to-left override": "a\u202eb",
    "text direction isolate": "a\u2066b",
    "line separator": "a\u2028b",
    "invisible Hangul letter": "a\u3164b",
    "blank Braille pattern": "a\u2800b",
    "variation selector": "a\ufe0fb",
}


@pytest.mark.parametrize(("model", "field"), NAME_FIELDS)
@pytest.mark.parametrize("name", UNSAFE_NAMES.values(), ids=UNSAFE_NAMES.keys())
def test_unsafe_name_is_refused(model: type[BaseModel], field: str, name: str) -> None:
    assert_refused(model, FULL[model] | {field: name}, field)


@pytest.mark.parametrize(("model", "field"), NAME_LISTS)
@pytest.mark.parametrize("name", UNSAFE_NAMES.values(), ids=UNSAFE_NAMES.keys())
def test_unsafe_name_in_a_list_is_refused(model: type[BaseModel], field: str, name: str) -> None:
    assert_refused(model, FULL[model] | {field: ["fine", name]}, field)


@pytest.mark.parametrize("name", ["प्रिया शर्मा", "दसवीं कक्षा", "José", "10-A", "a.b/c:d"])
def test_normal_names_are_accepted(name: str) -> None:
    for model, field in NAME_FIELDS:
        made = model.model_validate(FULL[model] | {field: name})
        assert getattr(made, field) == name
        assert model.model_validate_json(made.model_dump_json()) == made
    for model, field in NAME_LISTS:
        assert getattr(model.model_validate(FULL[model] | {field: [name]}), field) == [name]


@pytest.mark.parametrize(
    ("model", "field"),
    [(Subject, "user_roles"), (Decision, "approvers"), (SessionState, "taint_reasons")],
)
def test_empty_text_in_a_list_is_refused(model: type[BaseModel], field: str) -> None:
    assert_refused(model, FULL[model] | {field: ["fine", ""]}, field)


@pytest.mark.parametrize("field", ["server", "tool"])
@pytest.mark.parametrize(
    "name",
    ["a b", "a/b", "a,b", "a:b", "a\n", "\ta", "\x1b[2J", " ", "a\u200b", "\u202ea", "फीस", "é"],
)
def test_unsafe_server_or_tool_name_is_refused(field: str, name: str) -> None:
    assert_refused(Action, FULL[Action] | {field: name}, field)


@pytest.mark.parametrize(
    ("field", "name"),
    [
        ("server", "a"),
        ("server", "School_ERP-2"),
        ("server", "a" * 64),
        ("tool", "a"),
        ("tool", "admin.tools_list-V2"),
        ("tool", "a" * 128),
    ],
)
def test_safe_server_and_tool_names_are_accepted(field: str, name: str) -> None:
    assert getattr(Action.model_validate(FULL[Action] | {field: name}), field) == name


@pytest.mark.parametrize(("field", "length"), [("server", 65), ("tool", 129)])
def test_too_long_server_or_tool_name_is_refused(field: str, length: int) -> None:
    assert_refused(Action, FULL[Action] | {field: "a" * length}, field)


# Very large whole numbers


@pytest.mark.parametrize(("model", "field"), JSON_OBJECTS)
@pytest.mark.parametrize("sign", [1, -1])
def test_whole_number_with_1000_digits_is_accepted(
    model: type[BaseModel], field: str, sign: int
) -> None:
    number = sign * (10**1000 - 1)
    made = model.model_validate(FULL[model] | {field: {"a": [number]}})
    text = to_json(FULL[model] | {field: {"a": [number]}})

    assert getattr(made, field) == {"a": [number]}
    assert model.model_validate_json(text) == made
    assert model.model_validate_json(made.model_dump_json()) == made


@pytest.mark.parametrize(("model", "field"), JSON_OBJECTS)
@pytest.mark.parametrize("sign", [1, -1])
@pytest.mark.parametrize("digits", [1001, 5000])
def test_longer_whole_number_is_refused(
    model: type[BaseModel], field: str, sign: int, digits: int
) -> None:
    with pytest.raises(ValidationError):
        model.model_validate(FULL[model] | {field: {"a": [sign * 10 ** (digits - 1)]}})

    # Python will not write a 5,000-digit number as text, so build the JSON by hand.
    number = ("-" if sign < 0 else "") + "1" + "0" * (digits - 1)
    text = to_json(FULL[model] | {field: {"a": ["BIG"]}}).replace('"BIG"', number)
    assert number in text
    with pytest.raises(ValidationError):
        model.model_validate_json(text)


# Private values in error messages

SECRET = "FAKE-PRIVATE-VALUE"


@pytest.mark.parametrize(
    ("model", "field", "value"),
    [
        (Subject, "user_roles", SECRET),
        (Subject, "surprise", SECRET),
        (Subject, "user_attrs", {"phone": SECRET, "number": float("nan")}),
        (Action, "args", {"phone": SECRET, "number": float("nan")}),
        (Action, "args", {"phone": SECRET, "text": BROKEN}),
        (Action, "args", {"phone": SECRET, "cost": Decimal("1")}),
        (Action, "action_id", SECRET),
        (Action, "action_id", SECRET.ljust(32, "z")),
        (Action, "server", f"{SECRET}.erp"),
        (Action, "risk", SECRET),
        (Action, "tool", BROKEN + SECRET),
        (SessionState, "steps", SECRET),
        (Decision, "expires_seconds", SECRET),
    ],
)
def test_error_text_does_not_show_the_value(
    model: type[BaseModel], field: str, value: object
) -> None:
    data = FULL[model] | {field: value}
    with pytest.raises(ValidationError) as error:
        model.model_validate(data)

    assert field in str(error.value)
    assert SECRET not in str(error.value)
    assert SECRET not in repr(error.value)


def test_error_text_from_json_does_not_show_the_value() -> None:
    for text in (to_json(FULL[Action] | {"tool": [SECRET]}), f'{{"tool": "{SECRET}'):
        with pytest.raises(ValidationError) as error:
            Action.model_validate_json(text)
        assert SECRET not in str(error.value)


def test_error_text_after_a_bad_change_does_not_show_the_value() -> None:
    session = SessionState(session_id="session-1")
    with pytest.raises(ValidationError) as error:
        session.steps = SECRET  # type: ignore[assignment]
    assert SECRET not in str(error.value)


# How deep args and user_attrs may go


def nested(levels: int, kind: str) -> dict[str, Any]:
    """Build an object with this many levels. The outer object is level 1."""
    value: Any = 1
    for _ in range(levels - 1):
        value = [value] if kind == "list" else {"k": value}
    return {"k": value}


def nested_json(levels: int, kind: str) -> str:
    """Write the same object as JSON text. json.dumps cannot go this deep."""
    start, end = ("[", "]") if kind == "list" else ('{"k":', "}")
    return '{"k":' + start * (levels - 1) + "1" + end * (levels - 1) + "}"


def deep_json(model: type[BaseModel], field: str, levels: int, kind: str) -> str:
    """Write a whole model as JSON text, with one deep field."""
    text = to_json(FULL[model] | {field: "DEEP"})
    return text.replace('"DEEP"', nested_json(levels, kind))


@pytest.mark.parametrize(("model", "field"), JSON_OBJECTS)
@pytest.mark.parametrize("kind", ["list", "object"])
def test_32_levels_are_accepted(model: type[BaseModel], field: str, kind: str) -> None:
    data = FULL[model] | {field: nested(32, kind)}
    made = model.model_validate(data)

    assert getattr(made, field) == data[field]
    assert model.model_validate_json(deep_json(model, field, 32, kind)) == made
    assert model.model_validate_json(made.model_dump_json()) == made


@pytest.mark.parametrize(("model", "field"), JSON_OBJECTS)
@pytest.mark.parametrize("kind", ["list", "object"])
@pytest.mark.parametrize("levels", [33, 10_000])
def test_more_than_32_levels_are_refused(
    model: type[BaseModel], field: str, kind: str, levels: int
) -> None:
    with pytest.raises(ValidationError):
        model.model_validate(FULL[model] | {field: nested(levels, kind)})
    with pytest.raises(ValidationError):
        model.model_validate_json(deep_json(model, field, levels, kind))


# Saving and loading


@pytest.mark.parametrize("model", MODELS)
@pytest.mark.parametrize("only_required", [False, True])
def test_saving_and_loading_changes_nothing(model: type[BaseModel], only_required: bool) -> None:
    fields = REQUIRED[model] if only_required else list(FULL[model])
    made = model.model_validate({field: FULL[model][field] for field in fields})

    loaded = model.model_validate_json(made.model_dump_json())

    assert loaded == made
    assert loaded.model_dump_json() == made.model_dump_json()


JSON_VALUES = st.recursive(
    st.none()
    | st.booleans()
    | st.integers()
    | st.floats(allow_nan=False, allow_infinity=False)
    | st.text(),
    lambda inner: st.lists(inner, max_size=3) | st.dictionaries(st.text(), inner, max_size=3),
    max_leaves=10,
)


@given(args=st.dictionaries(st.text(), JSON_VALUES, max_size=3))
def test_random_args_survive_saving_and_loading(args: dict[str, Any]) -> None:
    action = Action.model_validate(FULL[Action] | {"args": args})
    loaded = Action.model_validate_json(action.model_dump_json())

    assert loaded == action
    assert loaded.model_dump_json() == action.model_dump_json()


# Changing values after creation


@pytest.mark.parametrize(
    ("model", "field"),
    [(model, field) for model in (Subject, Action, Decision) for field in FULL[model]],
)
def test_frozen_fields_cannot_be_replaced(model: type[BaseModel], field: str) -> None:
    made = model.model_validate(FULL[model])
    with pytest.raises(ValidationError):
        setattr(made, field, FULL[model][field])


def test_session_fields_can_change() -> None:
    session = SessionState(session_id="session-1")
    session.steps = 1
    session.tainted = True
    session.cost_inr = Decimal("2.25")
    assert (session.steps, session.tainted, session.cost_inr) == (1, True, Decimal("2.25"))


@pytest.mark.parametrize(
    ("field", "value"),
    [
        ("session_id", ""),
        ("steps", -1),
        ("steps", "5"),
        ("tainted", "no"),
        ("cost_inr", Decimal("NaN")),
        ("cost_inr", Decimal("-1")),
        ("repeated_calls", {"erp.refund_fee": -1}),
        ("surprise", 1),
    ],
)
def test_bad_new_session_value_is_refused_and_nothing_changes(field: str, value: object) -> None:
    session = SessionState.model_validate(FULL[SessionState])
    with pytest.raises(ValidationError):
        setattr(session, field, value)
    assert session == SessionState.model_validate(FULL[SessionState])


# No shared lists or dictionaries


def test_sessions_do_not_share_default_values() -> None:
    first = SessionState(session_id="session-1")
    second = SessionState(session_id="session-2")

    first.taint_reasons.append("email.read")
    first.repeated_calls["erp.refund_fee"] = 1

    assert second.taint_reasons == []
    assert second.repeated_calls == {}


def test_sessions_made_from_the_same_values_stay_separate() -> None:
    reasons = ["email.read"]
    calls = {"erp.refund_fee": 1}
    shared: dict[str, Any] = {"tainted": True, "taint_reasons": reasons, "repeated_calls": calls}
    first = SessionState(session_id="session-1", **shared)
    second = SessionState(session_id="session-2", **shared)

    first.taint_reasons.append("web.read")
    first.repeated_calls["erp.refund_fee"] = 9

    assert second.taint_reasons == reasons == ["email.read"]
    assert second.repeated_calls == calls == {"erp.refund_fee": 1}


def test_changing_the_original_args_does_not_change_the_action() -> None:
    args: dict[str, Any] = {"amount_inr": 100, "items": [{"id": 1}]}
    action = Action.model_validate(FULL[Action] | {"args": args})

    args["amount_inr"] = 99999
    args["items"][0]["id"] = 2

    assert action.args == {"amount_inr": 100, "items": [{"id": 1}]}


# The taint mark is permanent


def tainted_session() -> SessionState:
    return SessionState(session_id="session-1", tainted=True, taint_reasons=["reason"])


@pytest.mark.parametrize("value", [False, 0, None, "no"])
def test_taint_mark_cannot_be_removed(value: Any) -> None:
    session = tainted_session()
    with pytest.raises(ValueError):
        session.tainted = value
    assert session.tainted is True
    assert session == tainted_session()


@pytest.mark.parametrize("value", [[], ["reason"], ["other"], None])
@pytest.mark.parametrize("tainted", [True, False])
def test_taint_reasons_cannot_be_replaced(value: Any, tainted: bool) -> None:
    session = tainted_session() if tainted else SessionState(session_id="session-1")
    before = session.taint_reasons
    with pytest.raises(ValueError):
        session.taint_reasons = value
    assert session.taint_reasons is before
    assert session.taint_reasons == (["reason"] if tainted else [])
    assert session.tainted is tainted


@pytest.mark.parametrize("field", ["tainted", "taint_reasons"])
def test_taint_fields_cannot_be_deleted(field: str) -> None:
    session = tainted_session()
    with pytest.raises(ValueError):
        delattr(session, field)
    assert session == tainted_session()


def test_error_for_a_refused_taint_change_shows_no_value() -> None:
    session = tainted_session()
    with pytest.raises(ValueError) as error:
        session.taint_reasons = ["FAKE-PRIVATE-VALUE"]
    assert "FAKE-PRIVATE-VALUE" not in str(error.value)


def test_normal_session_changes_still_work() -> None:
    session = SessionState(session_id="session-1")
    session.tainted = False
    session.tainted = True
    session.tainted = True
    session.taint_reasons.append("reason")
    session.steps = 4
    session.cost_inr = Decimal("2.5")
    session.repeated_calls = {"key": 1}
    assert session.model_dump() == {
        "session_id": "session-1",
        "tainted": True,
        "taint_reasons": ["reason"],
        "steps": 4,
        "cost_inr": Decimal("2.5"),
        "repeated_calls": {"key": 1},
    }
    with pytest.raises(ValidationError):
        session.steps = -1


@pytest.mark.parametrize("extra", ['"tainted": false, ', ""])
def test_saved_session_with_reasons_but_no_mark_is_refused(extra: str) -> None:
    text = f'{{"session_id": "s", {extra}"taint_reasons": ["FAKE-PRIVATE-VALUE"]}}'
    with pytest.raises(ValidationError) as error:
        SessionState.model_validate_json(text)
    assert "taint_reasons needs tainted: true" in str(error.value)
    assert "FAKE-PRIVATE-VALUE" not in str(error.value)


@pytest.mark.parametrize(
    ("tainted", "reasons"), [(False, []), (True, []), (True, ["reason"]), (True, ["a", "b"])]
)
def test_good_session_is_the_same_after_saving_and_loading(
    tainted: bool, reasons: list[str]
) -> None:
    session = SessionState(
        session_id="s", tainted=tainted, taint_reasons=reasons, cost_inr=Decimal("1.50")
    )
    loaded = SessionState.model_validate_json(session.model_dump_json())
    assert loaded == session
    if tainted:
        with pytest.raises(ValueError):
            loaded.tainted = False
        assert loaded.tainted is True
