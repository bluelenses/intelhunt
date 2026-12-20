"""Minimal governance primitives. See docs/guardrails.md."""

from __future__ import annotations

import json
from dataclasses import asdict, dataclass
from datetime import datetime, timezone
from enum import IntEnum
from pathlib import Path


class AutonomyLevel(IntEnum):
    ADVISE = 0
    INVESTIGATE = 1
    PROPOSE = 2
    ACT_WITH_APPROVAL = 3
    ACT_WITHIN_LIMITS = 4


class ApprovalRequired(PermissionError):
    """Raised when an action needs a recorded human approval."""


def require_approval(agent_level: AutonomyLevel, action_level: AutonomyLevel, approver: str | None) -> None:
    """Block an action above the agent's autonomy level unless a named human approved it."""
    if action_level > agent_level and not approver:
        raise ApprovalRequired(
            f"Action needs autonomy level {action_level.name}; agent is {agent_level.name}. A human approval is required."
        )


@dataclass
class AuditEntry:
    timestamp: str
    agent: str
    action: str
    detail: dict
    approver: str | None = None


class AuditLog:
    """Append-only JSON Lines audit log."""

    def __init__(self, path: str | Path) -> None:
        self.path = Path(path)

    def record(self, agent: str, action: str, detail: dict, approver: str | None = None) -> AuditEntry:
        entry = AuditEntry(
            timestamp=datetime.now(timezone.utc).isoformat(timespec="seconds"),
            agent=agent,
            action=action,
            detail=detail,
            approver=approver,
        )
        self.path.parent.mkdir(parents=True, exist_ok=True)
        with self.path.open("a", encoding="utf-8") as f:
            f.write(json.dumps(asdict(entry)) + "\n")
        return entry
