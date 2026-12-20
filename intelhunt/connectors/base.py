"""Read-only connector interface for data platforms."""

from __future__ import annotations

from typing import Any, Protocol


class QueryConnector(Protocol):
    """A read-only connection to a security data platform."""

    name: str
    read_only: bool

    def run_query(self, query: str, *, timeframe: str = "7d") -> list[dict[str, Any]]:
        """Run a read-only query and return matching events."""
        ...


class SyntheticSiem:
    """In-memory SIEM over synthetic events, for demos and tests (v0.3)."""

    name = "synthetic-siem"
    read_only = True

    def __init__(self, events: list[dict[str, Any]] | None = None) -> None:
        self.events = events or []

    def run_query(self, query: str, *, timeframe: str = "7d") -> list[dict[str, Any]]:
        needle = query.lower()
        return [e for e in self.events if needle in " ".join(str(v) for v in e.values()).lower()]
