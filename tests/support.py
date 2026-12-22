"""Small helpers shared by the tests."""

from __future__ import annotations

import asyncio
import json
from collections.abc import Mapping
from pathlib import Path
from typing import Any

from scopemap.events import EventLog
from scopemap.scope import Scope, parse_scope

CASES: dict[str, Any] = json.loads(
    (Path(__file__).parent / "scope-cases.json").read_text(encoding="utf-8")
)

Event = Mapping[str, Any]


def conformance_scope() -> Scope:
    """The scope of the shared conformance cases: programmes alpha and beta."""
    return parse_scope(CASES["scope"])


def new_events() -> tuple[EventLog, list[Event]]:
    """An event log on the running loop's clock, and the list its events land in."""
    seen: list[Event] = []
    log = EventLog(clock=asyncio.get_running_loop().time)
    log.subscribe(seen.append)
    return log, seen


def of_type(events: list[Event], name: str) -> list[Event]:
    return [event for event in events if event["event"] == name]
