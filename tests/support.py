"""Small helpers shared by the tests."""

from __future__ import annotations

import asyncio
import contextlib
import inspect
import json
import random
from collections.abc import AsyncIterator, Awaitable, Callable, Mapping, Sequence
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import httpx

from scopemap.events import EventLog
from scopemap.gate import Gate, GateSettings
from scopemap.ratelimit import Throttle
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


NOW = datetime(2026, 12, 22, 12, 0, 0, tzinfo=UTC)

Handler = Callable[[httpx.Request, bool], httpx.Response | Awaitable[httpx.Response]]


class Net:
    """A stand-in for the network that records every request the tool lets out."""

    def __init__(self, handler: Handler) -> None:
        self._handler = handler
        self.requests: list[httpx.Request] = []
        self.times: list[float] = []
        self.verify: list[bool] = []

    def transports(self, verify: bool) -> httpx.AsyncBaseTransport:
        async def handle(request: httpx.Request) -> httpx.Response:
            self.requests.append(request)
            self.times.append(asyncio.get_running_loop().time())
            self.verify.append(verify)
            result = self._handler(request, verify)
            if inspect.isawaitable(result):
                return await result
            return result

        return httpx.MockTransport(handle)

    @property
    def urls(self) -> list[str]:
        return [str(request.url) for request in self.requests]

    @property
    def hosts(self) -> set[str]:
        return {request.url.host for request in self.requests}


@contextlib.asynccontextmanager
async def open_gate(
    net: Net,
    *,
    scope: Scope | None = None,
    settings: GateSettings | None = None,
    addresses: Callable[[str], Sequence[str]] | None = None,
) -> AsyncIterator[tuple[Gate, list[Event]]]:
    """A gate over the stand-in network, on the conformance scope unless told otherwise."""
    events, seen = new_events()
    gate = Gate(
        scope if scope is not None else conformance_scope(),
        net.transports,
        Throttle(jitter=0.0),
        events,
        settings=settings if settings is not None else GateSettings(),
        rng=random.Random(11),
        wall_now=lambda: NOW,
        addresses=addresses,
    )
    try:
        yield gate, seen
    finally:
        await gate.aclose()
