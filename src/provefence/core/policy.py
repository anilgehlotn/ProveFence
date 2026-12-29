"""Load and check the policy file, and compare the values in its conditions."""

import hashlib
import json
import math
import operator
import re
import unicodedata
from collections.abc import Callable, Iterator
from dataclasses import dataclass, field
from datetime import date
from decimal import Decimal
from enum import StrEnum
from typing import Annotated, Any, Literal, Self

import yaml
from pydantic import (
    AfterValidator,
    BeforeValidator,
    ConfigDict,
    Field,
    JsonValue,
    ValidationError,
    model_validator,
)

from provefence.core.models import INVISIBLE, Effect, Name, Risk, StrictModel, check_name

MAX_BYTES = 256 * 1024
MAX_LEVELS = 16
TODAY = "today"

TOOL = re.compile(r"[A-Za-z0-9_-]{1,64}\.[A-Za-z0-9_.-]{1,128}")
PATH = re.compile(r"(args|user)(\.[A-Za-z0-9_-]{1,64}){1,8}")
DATE = re.compile(r"[0-9]{4}-[0-9]{2}-[0-9]{2}")
RESOLVER = yaml.resolver.Resolver()  # Tells how YAML would read a value without quotes.
PLAIN_NUMBER = re.compile(r"-?(0|[1-9][0-9]{0,999})(\.[0-9]{1,1000})?")

Place = tuple[str | int, ...]  # Where something is, such as ("limits", "max_steps").


class PolicyError(ValueError):
    """The policy cannot be used. The text names the place, but never shows a value."""


# The parts of a policy


class Op(StrEnum):
    """How a condition compares two values."""

    EQ = "eq"
    NEQ = "neq"
    IN = "in"
    NOT_IN = "not_in"
    LT = "lt"
    LTE = "lte"
    GT = "gt"
    GTE = "gte"
    EXISTS = "exists"
    PREFIX = "prefix"


EQUAL = {Op.EQ, Op.NEQ}
LISTS = {Op.IN, Op.NOT_IN}
ORDER: dict[Op, Callable[[Any, Any], Any]] = {
    Op.LT: operator.lt,
    Op.LTE: operator.le,
    Op.GT: operator.gt,
    Op.GTE: operator.ge,
}


def check_tool(value: str) -> str:
    """Accept a server name, a dot and a tool name."""
    if "*" in value:
        raise ValueError("wildcards are not allowed")
    if not TOOL.fullmatch(value):
        raise ValueError("must be a server name, a dot and a tool name")
    return value


def check_path(value: str) -> str:
    """Accept args. or user. and then 1 to 8 names."""
    if not PATH.fullmatch(value):
        raise ValueError("must be args. or user. and then 1 to 8 names with dots between them")
    return value


def check_user_path(value: str) -> str:
    """Accept only a path to a value of the user."""
    if not value.startswith("user."):
        raise ValueError("must start with user.")
    return check_path(value)


def check_cost(value: object) -> Decimal:
    """Turn a number into an exact Decimal. Refuse text, true and false."""
    if isinstance(value, bool) or not isinstance(value, int | float | Decimal):
        raise ValueError("must be a number")
    return Decimal(str(value))


ToolKey = Annotated[str, AfterValidator(check_tool)]
Path = Annotated[str, AfterValidator(check_path)]
UserPath = Annotated[str, AfterValidator(check_user_path)]
Cost = Annotated[Decimal, BeforeValidator(check_cost), Field(ge=0, allow_inf_nan=False)]
AtLeastOne = Annotated[int, Field(ge=1)]


class PolicyPart(StrictModel):
    """Shared by every part of a policy: strict, and frozen after loading."""

    model_config = ConfigDict(frozen=True)


class Condition(PolicyPart):
    """One comparison, such as: args.amount_inr is at most 25000."""

    path: Path
    op: Op
    value: JsonValue = None
    value_from: UserPath | None = None

    @model_validator(mode="after")
    def check_value(self) -> Self:
        """Check that the operator and the value fit together."""
        if (self.value is None) == (self.value_from is None):
            raise ValueError("value: give either value or value_from, and not both")
        if self.value_from is not None:
            if self.op in (Op.EXISTS, Op.PREFIX):
                raise ValueError(f"value_from: cannot be used with {self.op}")
        elif problem := value_problem(self.op, self.value):
            raise ValueError(f"value: {problem}")
        return self


class Rule(PolicyPart):
    """What to do when an agent calls one tool and every condition is true."""

    id: Name
    tool: ToolKey
    effect: Effect
    when: list[Condition] = []
    approvers: list[Name] = []
    expires_seconds: int | None = Field(default=None, ge=1, le=86400)

    @model_validator(mode="after")
    def check_approval(self) -> Self:
        """Approval settings belong to ask_human, and only there."""
        if self.effect is Effect.ASK:
            if not self.approvers:
                raise ValueError("approvers: ask_human needs at least one approver")
            if self.expires_seconds is None:
                raise ValueError("expires_seconds: ask_human needs an expiry")
            return self
        for name in ("approvers", "expires_seconds"):
            if name in self.model_fields_set:
                raise ValueError(f"{name}: can only be used with ask_human")
        return self


class Agent(PolicyPart):
    """The rules for one agent."""

    rules: list[Rule]


class Tool(PolicyPart):
    """What the policy says about one tool."""

    risk: Risk
    reads_outside: bool


class Limits(PolicyPart):
    """The most that one session may use."""

    max_steps: AtLeastOne
    same_call: AtLeastOne
    max_cost_inr: Cost


class Policy(PolicyPart):
    """The whole policy file."""

    version: int = Field(ge=1, le=1)
    id: Name
    default: Literal["deny"]
    agents: dict[Name, Agent]
    tools: dict[ToolKey, Tool]
    limits: Limits

    @model_validator(mode="after")
    def check_rules(self) -> Self:
        """Check each rule against the rest of the file."""
        problems = []
        seen = set()
        for agent in self.agents.values():
            for rule in agent.rules:
                if rule.id in seen:
                    problems.append(f'rule "{rule.id}": id: is used more than once')
                if rule.tool not in self.tools:
                    problems.append(f'rule "{rule.id}": tool: is not listed under tools')
                seen.add(rule.id)
        if problems:
            raise ValueError("\n".join(problems))
        return self


# Comparing values


class Missing:
    """Marks a value that is not there. This is different from null."""


MISSING = Missing()


class Match(StrEnum):
    """The result of a comparison. UNREADABLE must always lead to a refusal."""

    YES = "yes"
    NO = "no"
    UNREADABLE = "unreadable"


def kind(value: object) -> str | None:
    """Name the kind of a simple value. Anything else has no kind."""
    if isinstance(value, str):
        return "text" if unicodedata.is_normalized("NFC", value) else None
    if isinstance(value, bool):  # Python counts true as a number, so check this first.
        return "true or false"
    if isinstance(value, int) or (isinstance(value, float) and math.isfinite(value)):
        return "number"
    return None


def list_kinds(values: list[JsonValue]) -> set[str | None]:
    """Name every kind of value in a list."""
    return {kind(item) for item in values}


def text_problem(text: str) -> str | None:
    """Say what is wrong with one text in a condition, or return None."""
    try:
        check_name(text)
    except ValueError as error:
        return str(error)
    if not unicodedata.is_normalized("NFC", text):
        return "text must be in Unicode NFC form"
    simple = "".join(unicodedata.normalize("NFKC", text).casefold().split())
    if simple == TODAY and text != TODAY:
        return "write today in small letters, without spaces"
    return None


def value_problem(op: Op, value: JsonValue) -> str | None:
    """Say what is wrong with a value written in the policy, or return None."""
    for item in value if isinstance(value, list) else [value]:
        if isinstance(item, str) and (problem := text_problem(item)):
            return problem
    if op in LISTS:
        if not isinstance(value, list) or list_kinds(value) not in ({"text"}, {"number"}):
            return f"{op} needs a list of only text or only numbers, and not an empty one"
        return "today cannot be used in a list" if TODAY in value else None
    if op in EQUAL and kind(value) is None:
        return f"{op} needs text, a number, true or false"
    if op in ORDER and kind(value) != "number" and value != TODAY:
        return f"{op} needs a number or today"
    if op is Op.PREFIX and (kind(value) != "text" or value in ("", TODAY)):
        return "prefix needs text that is not empty, and not today"
    if op is Op.EXISTS and not isinstance(value, bool):
        return "exists needs true or false"
    return None


def compare(op: Op, actual: JsonValue | Missing, expected: JsonValue | Missing) -> Match:
    """Compare a value from an action or a user with the value that a rule expects."""
    result = None
    if op is Op.EXISTS:
        if isinstance(expected, bool):
            result = (actual is not MISSING) == expected
    elif op in LISTS:
        if isinstance(expected, list) and kind(actual) in ("text", "number"):
            if list_kinds(expected) <= {kind(actual)}:
                result = (actual in expected) == (op is Op.IN)
    elif op is Op.PREFIX:
        if isinstance(actual, str) and isinstance(expected, str) and expected:
            if kind(actual) == kind(expected) == "text":
                result = actual.startswith(expected)
    elif kind(actual) is not None and kind(actual) == kind(expected):
        if op in EQUAL:
            result = (actual == expected) == (op is Op.EQ)
        elif kind(actual) == "number":
            result = ORDER[op](actual, expected)
    if result is None:
        return Match.UNREADABLE
    return Match.YES if result else Match.NO


def compare_today(op: Op, actual: JsonValue | Missing, today: date) -> Match:
    """Compare a date written exactly as YYYY-MM-DD with today."""
    if op not in EQUAL and op not in ORDER:
        return Match.UNREADABLE
    if not isinstance(actual, str) or not DATE.fullmatch(actual):
        return Match.UNREADABLE
    try:
        day = date.fromisoformat(actual)
    except ValueError:
        return Match.UNREADABLE
    return compare(op, day.toordinal(), today.toordinal())


# Reading the file


class Problem(Exception):
    """A mistake found before the values are built."""

    def __init__(self, line: int | None, place: Place, message: str) -> None:
        super().__init__(message)
        self.line = line
        self.place = place


@dataclass
class Level:
    """One open list or set of keys, while reading the file from top to bottom."""

    is_list: bool
    position: str | int | None = None  # The current key, or the number of the list item.
    keys: set[str] = field(default_factory=set)
    after_key: bool = False  # True when the next piece is the value of a key.


def check_characters(text: str) -> None:
    """Refuse a file that is too large or that has hidden characters."""
    if len(text) > MAX_BYTES or len(text.encode("utf-8", "surrogatepass")) > MAX_BYTES:
        raise Problem(None, (), "must not be larger than 256 KB")
    for number, line in enumerate(text.replace("\r\n", "\n").split("\n"), start=1):
        if not line.isprintable() or INVISIBLE.search(line):
            raise Problem(number, (), "has a tab, control or invisible character")


def plain_problem(text: str, must_be_text: bool) -> str | None:
    """Say why a value without quotes is refused, or return None."""
    if text == "":
        return "has no value"
    if not must_be_text and text in ("true", "false"):
        return None
    if not must_be_text and PLAIN_NUMBER.fullmatch(text):
        if "." in text and Decimal(text) != Decimal(str(float(text))):
            return "has more digits than can be stored exactly"
        return None
    tag = RESOLVER.resolve(yaml.ScalarNode, text, (True, False))  # type: ignore[no-untyped-call]
    if tag != "tag:yaml.org,2002:str" or looks_like_number(text):
        return "YAML could change this. Use a plain number, true or false, or put text in quotes"
    return None


def looks_like_number(text: str) -> bool:
    """Find text such as 1e3 and 0o17, which some programs read as a number."""
    for read in (float, lambda value: int(value, 0)):
        try:
            read(text)
        except ValueError:
            continue
        return True
    return False


def check_yaml(text: str, rule_ids: dict[Place, str]) -> None:
    """Read the file in small pieces, and refuse what safe_load would hide or change.

    Also note each rule's ID in rule_ids, so that errors can name the rule.
    """
    levels: list[Level] = []
    documents = 0
    for event in yaml.parse(text, Loader=yaml.SafeLoader):
        line = event.start_mark.line + 1 if event.start_mark else 1
        if isinstance(event, yaml.DocumentStartEvent):
            documents += 1
            if documents > 1:
                raise Problem(line, (), "only one document is allowed in the file")
        if isinstance(event, yaml.CollectionEndEvent):
            levels.pop()
        if not isinstance(event, yaml.NodeEvent):
            continue

        is_key = move_to_next(levels, event, line)
        place = tuple(level.position for level in levels if level.position is not None)
        if isinstance(event, yaml.AliasEvent):
            raise Problem(line, place, "an alias (*) is not allowed")
        if event.anchor is not None:
            raise Problem(line, place, "an anchor (&) is not allowed")
        if getattr(event, "tag", None) is not None:
            raise Problem(line, place, "a tag (!) is not allowed")
        if isinstance(event, yaml.ScalarEvent):
            quoted = event.style is not None
            if not quoted and (problem := plain_problem(event.value, must_be_text=is_key)):
                raise Problem(line, place, problem)
            if place[:1] == ("agents",) and place[2:3] == ("rules",) and place[4:] == ("id",):
                is_text = quoted or plain_problem(event.value, must_be_text=True) is None
                if not is_key and is_text and show(event.value) == event.value:
                    rule_ids[place[:4]] = event.value
        else:
            levels.append(Level(is_list=isinstance(event, yaml.SequenceStartEvent)))
            if len(levels) > MAX_LEVELS:
                raise Problem(line, (), f"must not be more than {MAX_LEVELS} levels deep")


def move_to_next(levels: list[Level], event: yaml.NodeEvent, line: int) -> bool:
    """Note the next list item or key. Return True if this piece is a key."""
    if not levels:
        return False
    level = levels[-1]
    if level.is_list:
        level.position = level.position + 1 if isinstance(level.position, int) else 0
        return False
    level.after_key = not level.after_key
    if not level.after_key:
        return False
    level.position = None
    place = tuple(item.position for item in levels if item.position is not None)
    if not isinstance(event, yaml.ScalarEvent):
        raise Problem(line, place, "a key must be text")
    level.position = event.value
    if event.value in level.keys:
        raise Problem(line, (*place, event.value), "the same key is used twice")
    level.keys.add(event.value)
    return True


# Writing errors


def show(name: str | int) -> str:
    """Make a name safe to print."""
    if isinstance(name, int):
        return f"item {name + 1}"
    if not name or len(name) > 200 or not name.isprintable() or INVISIBLE.search(name):
        return "(unusual name)"
    return name


def describe(place: Place, rule_ids: dict[Place, str]) -> Iterator[str]:
    """Turn a place into words, such as: rule "never-export", tool."""
    in_rules = place[:1] == ("agents",) and place[2:3] == ("rules",) and len(place) > 3
    if in_rules and isinstance(place[3], int):
        if place[:4] in rule_ids:
            yield f'rule "{rule_ids[place[:4]]}"'
        else:
            yield f'agent "{show(place[1])}"'
            yield f"rule number {place[3] + 1}"
        place = place[4:]
        if len(place) > 1 and place[0] == "when" and isinstance(place[1], int):
            yield f"condition {place[1] + 1}"
            place = place[2:]
    for name in place:
        if name != "[key]":  # Pydantic adds this when a key itself is wrong.
            yield show(name)


def join(*words: str) -> str:
    """Join the parts of an error with colons."""
    return ": ".join(words)


def explain(error: ValidationError, file: str, rule_ids: dict[Place, str]) -> str:
    """Write one line for each mistake that the models found, without any value."""
    simple = {"missing": "is missing", "extra_forbidden": "is not a known key"}
    lines = []
    for item in error.errors(include_input=False, include_context=False, include_url=False):
        place = list(describe(item["loc"], rule_ids))
        text = item["msg"].removeprefix("Value error, ").replace("Input should be", "must be")
        for line in simple.get(item["type"], text).splitlines():
            lines.append(join(file, *place, line))
    return "\n".join(lines)


# Used by the rest of the program


def load_policy(text: str, file: str = "policy") -> Policy:
    """Turn the text of a policy file into a checked policy.

    The file name is used only in errors. This function never opens a file.
    """
    file = show(file)
    if not isinstance(text, str):
        raise PolicyError(join(file, "the policy must be given as text"))
    rule_ids: dict[Place, str] = {}
    try:
        check_characters(text)
        check_yaml(text, rule_ids)
        data = yaml.safe_load(text)
    except Problem as error:
        words = [f"line {error.line}"] if error.line else []
        words += [*describe(error.place, rule_ids), str(error)]
        raise PolicyError(join(file, *words)) from None
    except yaml.YAMLError as error:
        mark = getattr(error, "problem_mark", None)
        words = [f"line {mark.line + 1}"] if mark else []
        raise PolicyError(join(file, *words, "is not valid YAML")) from None
    if not isinstance(data, dict):
        raise PolicyError(join(file, "the file must be a set of keys, such as version: 1"))
    try:
        return Policy.model_validate_json(json.dumps(data))
    except ValidationError as error:
        raise PolicyError(explain(error, file, rule_ids)) from None


def policy_version(policy: Policy) -> str:
    """Calculate a fingerprint that changes when any part of the policy changes."""
    data = policy.model_dump(mode="json")
    text = json.dumps(data, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    return hashlib.sha256(text.encode("utf-8")).hexdigest()
