"""Mark a session as tainted after it reads outside content. Nothing here removes the mark."""

from provefence.core.models import Action, SessionState
from provefence.core.policy import Policy

MAX_REASONS = 20


def taint_by_tool(session: SessionState, policy: Policy | None, action: Action) -> None:
    """Mark the session if this tool can return outside content.

    A tool that the policy does not list counts as reading outside content.
    Call this before the agent gets anything that the tool returned.
    """
    name = f"{action.server}.{action.tool}"
    tool = policy.tools.get(name) if isinstance(policy, Policy) else None
    if tool is None or tool.reads_outside:
        mark(session, f"The tool {name} can return outside content.")


def taint_by_user(session: SessionState) -> None:
    """Mark the session because the user gave outside content, such as an uploaded file.

    There is no place for a file name, because it could be private.
    """
    mark(session, "The user gave outside content.")


def mark(session: SessionState, reason: str) -> None:
    """Mark the session first, then note the reason if it is new and there is room."""
    session.tainted = True
    if reason not in session.taint_reasons and len(session.taint_reasons) < MAX_REASONS:
        session.taint_reasons.append(reason)
