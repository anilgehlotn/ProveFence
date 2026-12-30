"""The data that the core works with: who asks, what they want, and the answer."""

import math
import re
from decimal import Decimal
from enum import StrEnum
from typing import Annotated, Any, Self
from uuid import UUID

from pydantic import AfterValidator, BaseModel, ConfigDict, Field, JsonValue, model_validator

MAX_LEVELS = 32
TOO_LARGE = 10**1000  # The first whole number with more than 1,000 digits.

# Characters that look empty, but that Python's isprintable() accepts.
INVISIBLE = re.compile(
    "[\u034f\u115f\u1160\u17b4\u17b5\u180b-\u180f\u2800\u3164"
    "\ufe00-\ufe0f\uffa0\U000e0100-\U000e01ef]"
)


class Risk(StrEnum):
    """How much harm an action could do."""

    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"


class Effect(StrEnum):
    """What the policy says about an action."""

    ALLOW = "allow"
    ASK = "ask_human"
    DENY = "deny"


class Source(StrEnum):
    """Where a piece of text came from."""

    DEVELOPER = "developer"
    USER = "user"
    OUTSIDE = "outside"
    TOOL_RESULT = "tool_result"


def check_text(value: str) -> str:
    """Refuse text that cannot be saved as UTF-8, such as half of a special character."""
    try:
        value.encode("utf-8")
    except UnicodeEncodeError:
        raise ValueError("text must be valid UTF-8") from None
    return value


def check_name(value: str) -> str:
    """Refuse characters that could hide or change how a name looks on the screen."""
    if not value.isprintable() or INVISIBLE.search(value):
        raise ValueError("must not contain control or invisible characters")
    if value != value.strip():
        raise ValueError("must not start or end with a space")
    return value


def check_action_id(value: str) -> str:
    """Accept a UUID only in its normal form: lowercase, with dashes."""
    try:
        normal = str(UUID(value))
    except ValueError:
        normal = None  # Python's own message can repeat the value, so do not use it.
    if normal != value:
        raise ValueError("must be a lowercase UUID with dashes")
    return value


def check_level(value: JsonValue, level: int) -> None:
    """Check one value, then everything inside it."""
    if isinstance(value, str):
        check_text(value)
    if isinstance(value, float) and not math.isfinite(value):
        raise ValueError("NaN and infinity are not allowed")
    if isinstance(value, int) and abs(value) >= TOO_LARGE:
        raise ValueError("whole numbers must not have more than 1,000 digits")
    if not isinstance(value, dict | list):
        return
    if level > MAX_LEVELS:
        raise ValueError(f"must not be more than {MAX_LEVELS} levels deep")
    if isinstance(value, dict):
        for key in value:
            check_text(key)
        value = list(value.values())
    for item in value:
        check_level(item, level + 1)


def check_json_object(value: dict[str, JsonValue]) -> dict[str, JsonValue]:
    """Check a whole JSON object. The object itself is level 1."""
    check_level(value, 1)
    return value


SafeText = Annotated[str, AfterValidator(check_text)]
Text = Annotated[SafeText, Field(min_length=1)]
Name = Annotated[Text, AfterValidator(check_name)]
ServerName = Annotated[str, Field(pattern=r"^[A-Za-z0-9_-]{1,64}$")]
ToolName = Annotated[str, Field(pattern=r"^[A-Za-z0-9_.-]{1,128}$")]
Count = Annotated[int, Field(ge=0)]
ActionId = Annotated[str, AfterValidator(check_action_id)]
JsonObject = Annotated[dict[str, JsonValue], AfterValidator(check_json_object)]


class StrictModel(BaseModel):
    """Shared rules: exact types, no unknown fields, and no values in error text."""

    model_config = ConfigDict(strict=True, extra="forbid", hide_input_in_errors=True)


class Subject(StrictModel):
    """Who is asking: the agent, and the person it works for."""

    model_config = ConfigDict(frozen=True)

    tenant_id: Name = "local"
    agent_id: Name
    user_id: Name | None = None
    user_roles: list[Name] = []
    user_attrs: JsonObject = {}


class Action(StrictModel):
    """One tool call that the agent wants to make."""

    model_config = ConfigDict(frozen=True)

    action_id: ActionId
    server: ServerName
    tool: ToolName
    args: JsonObject
    risk: Risk


class SessionState(StrictModel):
    """What has happened in a session so far. Each new value is checked.

    The taint mark is permanent. A change that would remove it is refused before anything changes.
    """

    model_config = ConfigDict(validate_assignment=True)

    session_id: Name
    tainted: bool = False
    taint_reasons: list[Text] = []
    steps: Count = 0
    cost_inr: Decimal = Field(default=Decimal("0"), ge=0, allow_inf_nan=False)
    repeated_calls: dict[SafeText, Count] = {}

    @model_validator(mode="after")
    def check_taint(self) -> Self:
        """Refuse reasons without the mark, because a saved session may have been changed."""
        if self.taint_reasons and not self.tainted:
            raise ValueError("taint_reasons needs tainted: true")
        return self

    def __setattr__(self, name: str, value: Any) -> None:
        """Runs before a field changes. An "after" validator would be too late."""
        if name == "tainted" and self.tainted and value is False:
            raise ValueError("tainted cannot be removed")
        if name == "taint_reasons":
            raise ValueError("taint_reasons cannot be replaced")
        super().__setattr__(name, value)

    def __delattr__(self, name: str) -> None:
        """Deleting a field would also remove the mark."""
        if name in ("tainted", "taint_reasons"):
            raise ValueError(f"{name} cannot be deleted")
        super().__delattr__(name)


class Decision(StrictModel):
    """The answer to an action. The message is safe to show to the user."""

    model_config = ConfigDict(frozen=True)

    effect: Effect
    code: Name
    message: Text
    rule_id: Name | None
    policy_version: Name
    approvers: list[Name] = []
    expires_seconds: int | None = Field(default=None, ge=1)
