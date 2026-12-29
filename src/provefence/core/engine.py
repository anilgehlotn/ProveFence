"""Decide if an action may run. This is fixed code: no AI model, no files and no clock."""

import hashlib
import json
from datetime import date, datetime

from pydantic import JsonValue

from provefence.core.models import Action, Decision, Effect, Risk, SessionState, Subject
from provefence.core.policy import (
    MISSING,
    TODAY,
    Condition,
    Limits,
    Match,
    Missing,
    Policy,
    Rule,
    compare,
    compare_today,
    policy_version,
)

TAINTED_EXPIRES_SECONDS = 300
NO_VERSION = "none"  # Used when there is no valid policy to calculate a version from.

# One fixed sentence for each code, so a message can never show a private value.
MESSAGES = {
    "INVALID_TIME": "The current time has no time zone, so the action was refused.",
    "POLICY_INVALID": "The policy is missing or invalid, so the action was refused.",
    "UNKNOWN_AGENT": "The policy does not list this agent.",
    "LIMIT_REACHED": "This session has reached one of its limits.",
    "INVALID_VALUE": "A value that a rule needs is missing or cannot be read.",
    "TOOL_NOT_ALLOWED": "No rule allows this action.",
    "APPROVAL_CONFLICT": "Matching rules name different approvers, so the action was refused.",
    "RULE_DENIED": "A rule refuses this action.",
    "RULE_ASK": "A person must approve this action.",
    "RULE_ALLOWED": "A rule allows this action.",
    "TAINTED_SESSION": "This session has read outside content, so a person must approve this.",
}


def call_key(action: Action) -> str:
    """Name a call in repeated_calls. The same server, tool and args give the same key."""
    data = [action.server, action.tool, action.args]
    text = json.dumps(data, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def limit_reached(limits: Limits, action: Action, session: SessionState) -> bool:
    """Check the three limits. The counts hold earlier attempts, and not this one."""
    return (
        session.steps >= limits.max_steps
        or session.repeated_calls.get(call_key(action), 0) >= limits.same_call
        or session.cost_inr > limits.max_cost_inr
    )


def find(path: str, subject: Subject, action: Action) -> JsonValue | Missing:
    """Find the value for a path such as args.amount_inr or user.batches.

    Return UNREADABLE if the path goes through something that is not an object.
    """
    start, *names = path.split(".")
    value: JsonValue = action.args if start == "args" else subject.user_attrs
    for name in names:
        if not isinstance(value, dict):
            return Match.UNREADABLE
        if name not in value:
            return MISSING
        value = value[name]
    return value


def check(condition: Condition, subject: Subject, action: Action, today: date) -> Match:
    """Say if one condition is true, false or unreadable."""
    actual = find(condition.path, subject, action)
    expected: JsonValue | Missing = condition.value
    if condition.value_from is not None:
        expected = find(condition.value_from, subject, action)
    if actual is Match.UNREADABLE or expected is Match.UNREADABLE:
        return Match.UNREADABLE
    if condition.value == TODAY:
        return compare_today(condition.op, actual, today)
    return compare(condition.op, actual, expected)


def deny(code: str, version: str, rule: Rule | None = None) -> Decision:
    """Refuse the action."""
    return Decision(
        effect=Effect.DENY,
        code=code,
        message=MESSAGES[code],
        rule_id=rule.id if rule else None,
        policy_version=version,
    )


def ask(code: str, version: str, rule: Rule, approvers: list[str], seconds: int) -> Decision:
    """Send the action to a person."""
    return Decision(
        effect=Effect.ASK,
        code=code,
        message=MESSAGES[code],
        rule_id=rule.id,
        policy_version=version,
        approvers=approvers,
        expires_seconds=seconds,
    )


def ask_by_rules(rules: list[Rule], version: str) -> Decision:
    """Join the matching ask rules, or refuse if they do not name the same approvers."""
    first = rules[0]
    if any(set(rule.approvers) != set(first.approvers) for rule in rules):
        return deny("APPROVAL_CONFLICT", version, first)
    seconds = min(rule.expires_seconds for rule in rules if rule.expires_seconds is not None)
    return ask("RULE_ASK", version, first, first.approvers, seconds)


def decide(
    policy: Policy | None, subject: Subject, action: Action, session: SessionState, now: datetime
) -> Decision:
    """Allow, ask or deny. The same input always gives the same answer.

    Give None as the policy if it could not be loaded. The caller gives the time
    in the company's time zone, and adds to the session's counts after each attempt.
    """
    version = policy_version(policy) if isinstance(policy, Policy) else NO_VERSION
    if now.utcoffset() is None:
        return deny("INVALID_TIME", version)
    if not isinstance(policy, Policy):
        return deny("POLICY_INVALID", version)
    agent = policy.agents.get(subject.agent_id)
    if agent is None:
        return deny("UNKNOWN_AGENT", version)
    if limit_reached(policy.limits, action, session):
        return deny("LIMIT_REACHED", version)

    tool = f"{action.server}.{action.tool}"
    matching: list[Rule] = []
    for rule in agent.rules:
        if rule.tool != tool:
            continue
        results = [check(item, subject, action, now.date()) for item in rule.when]
        if Match.UNREADABLE in results:
            return deny("INVALID_VALUE", version, rule)
        if Match.NO not in results:
            matching.append(rule)
    if not matching:
        return deny("TOOL_NOT_ALLOWED", version)

    for rule in matching:
        if rule.effect is Effect.DENY:
            return deny("RULE_DENIED", version, rule)
    asks = [rule for rule in matching if rule.effect is Effect.ASK]
    if asks:
        return ask_by_rules(asks, version)

    rule = matching[0]
    if session.tainted and Risk.HIGH in (action.risk, policy.tools[tool].risk):
        return ask("TAINTED_SESSION", version, rule, [], TAINTED_EXPIRES_SECONDS)
    return Decision(
        effect=Effect.ALLOW,
        code="RULE_ALLOWED",
        message=MESSAGES["RULE_ALLOWED"],
        rule_id=rule.id,
        policy_version=version,
    )
