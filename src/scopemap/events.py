"""The JSON Lines event stream of a run.

The exact fields are published in schemas/events.schema.json. Each emitter
below builds one event type, so that a call site cannot invent a field.
"""

from __future__ import annotations

import json
from collections import Counter
from collections.abc import Callable, Mapping, Sequence
from datetime import datetime
from importlib import resources
from typing import Any, Literal, TextIO

from scopemap._meta import NAME, VERSION
from scopemap.scope import Scope
from scopemap.text import writable

STREAM_VERSION = 1

Mode = Literal["passive", "active"]
Listener = Callable[[Mapping[str, Any]], None]


def schema_text() -> str:
    """The JSON Schema of the event stream, as shipped with the package."""
    schema = resources.files(__name__.rpartition(".")[0]) / "schemas" / "events.schema.json"
    return schema.read_text(encoding="utf-8")


class EventLog:
    """Writes events as JSON Lines and hands each one to any listeners."""

    def __init__(
        self,
        *,
        clock: Callable[[], float],
        sink: TextIO | None = None,
        wall_clock: Callable[[], datetime] | None = None,
    ) -> None:
        self._clock = clock
        self._start = clock()
        self._sink = sink
        self._wall_clock = wall_clock
        self._listeners: list[Listener] = []
        self.counts: Counter[str] = Counter()

    def subscribe(self, listener: Listener) -> None:
        self._listeners.append(listener)

    def elapsed_ms(self) -> int:
        return max(0, round((self._clock() - self._start) * 1000))

    def _emit(self, event: str, fields: dict[str, Any]) -> None:
        record: dict[str, Any] = {"t": self.elapsed_ms(), "event": event}
        if self._wall_clock is not None:
            record["ts"] = self._wall_clock().isoformat(timespec="milliseconds")
        record.update(fields)
        self.counts[event] += 1
        if self._sink is not None:
            line = json.dumps(record, ensure_ascii=False, separators=(",", ":"))
            self._sink.write(writable(line) + "\n")
            self._sink.flush()
        for listener in self._listeners:
            listener(record)

    def run_start(self, *, mode: Mode, run: int | None) -> None:
        self._emit(
            "run.start",
            {"tool": NAME, "version": VERSION, "stream": STREAM_VERSION, "mode": mode, "run": run},
        )

    def scope_loaded(self, scope: Scope) -> None:
        described = scope.describe()
        self._emit(
            "scope.loaded",
            {
                "sha256": described["sha256"],
                "programmes": described["programmes"],
                "warnings": list(scope.warnings),
            },
        )

    def source_start(
        self, *, source: str, query: str, subdomains: bool, authenticated: bool
    ) -> None:
        self._emit(
            "source.start",
            {
                "source": source,
                "query": query,
                "subdomains": subdomains,
                "authenticated": authenticated,
            },
        )

    def source_result(
        self, *, source: str, query: str, names: int, urls: int, requests: int, truncated: bool
    ) -> None:
        self._emit(
            "source.result",
            {
                "source": source,
                "query": query,
                "names": names,
                "urls": urls,
                "requests": requests,
                "truncated": truncated,
            },
        )

    def source_error(
        self, *, source: str, query: str, error: str, status: int | None, detail: str
    ) -> None:
        self._emit(
            "source.error",
            {"source": source, "query": query, "error": error, "status": status, "detail": detail},
        )

    def source_skipped(self, *, source: str, reason: str) -> None:
        self._emit("source.skipped", {"source": source, "reason": reason})

    def name_found(self, *, name: str, in_scope: bool, programme: str | None, source: str) -> None:
        self._emit(
            "name.found",
            {"name": name, "in_scope": in_scope, "programme": programme, "source": source},
        )

    def name_skipped(self, *, name: str, reason: str, source: str) -> None:
        self._emit("name.skipped", {"name": name, "reason": reason, "source": source})

    def dns_resolved(
        self,
        *,
        name: str,
        status: str,
        addresses: Sequence[str],
        cname: Sequence[str],
        wildcard: bool,
    ) -> None:
        self._emit(
            "dns.resolved",
            {
                "name": name,
                "status": status,
                "addresses": list(addresses),
                "cname": list(cname),
                "wildcard": wildcard,
            },
        )

    def dns_wildcard(self, *, domain: str, addresses: Sequence[str], cname: Sequence[str]) -> None:
        self._emit(
            "dns.wildcard",
            {"domain": domain, "addresses": list(addresses), "cname": list(cname)},
        )

    def http_probed(self, fields: Mapping[str, Any]) -> None:
        self._emit("http.probed", dict(fields))

    def cname_candidate(self, *, name: str, cname: Sequence[str]) -> None:
        self._emit(
            "cname.candidate",
            {
                "name": name,
                "cname": list(cname),
                "target": cname[-1],
                "reason": "target_nxdomain",
                "review": "manual",
            },
        )

    def ratelimit_backoff(
        self,
        *,
        host: str,
        kind: Literal["target", "source"],
        reason: Literal["rate_limited", "unavailable", "transport_error"],
        status: int | None,
        retry_after: float | None,
        wait: float,
        attempt: int,
        gave_up: bool,
    ) -> None:
        self._emit(
            "ratelimit.backoff",
            {
                "host": host,
                "kind": kind,
                "reason": reason,
                "status": status,
                "retry_after": retry_after,
                "wait_ms": max(0, round(wait * 1000)),
                "attempt": attempt,
                "gave_up": gave_up,
            },
        )

    def run_summary(self, fields: Mapping[str, Any]) -> None:
        self._emit("run.summary", dict(fields))
