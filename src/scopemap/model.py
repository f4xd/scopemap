"""The result of a run, as plain data.

A Snapshot is what a run produces, what the SQLite state stores and returns,
and what the report, the diff and the exports read.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Literal

RunStatus = Literal["running", "complete", "interrupted", "failed"]


@dataclass(frozen=True, slots=True)
class RunInfo:
    id: int | None
    started_at: str
    finished_at: str | None
    mode: str
    status: str
    tool_version: str
    scope: dict[str, Any]
    summary: dict[str, Any]

    @property
    def label(self) -> str:
        number = f"run {self.id}" if self.id is not None else "run"
        return f"{number} ({self.mode}, {self.started_at})"


@dataclass(frozen=True, slots=True)
class NameRow:
    name: str
    in_scope: bool
    programme: str | None
    skipped: str | None
    sources: tuple[str, ...]


@dataclass(frozen=True, slots=True)
class DnsRow:
    name: str
    status: str
    addresses: tuple[str, ...]
    cname: tuple[str, ...]
    wildcard: bool
    dangling: bool


@dataclass(frozen=True, slots=True)
class WildcardRow:
    domain: str
    addresses: tuple[str, ...]
    cname: tuple[str, ...]


@dataclass(frozen=True, slots=True)
class UrlRow:
    url: str
    host: str
    in_scope: bool
    programme: str | None
    kind: str
    sources: tuple[str, ...]


@dataclass(frozen=True, slots=True)
class SourceRow:
    source: str
    query: str
    status: str
    names: int = 0
    urls: int = 0
    requests: int = 0
    truncated: bool = False
    error: str | None = None
    detail: str | None = None


@dataclass(frozen=True, slots=True)
class BackoffRow:
    host: str
    kind: str
    reason: str
    status: int | None
    wait_ms: int
    attempt: int
    gave_up: bool


@dataclass(frozen=True, slots=True)
class Snapshot:
    run: RunInfo
    names: tuple[NameRow, ...] = ()
    dns: tuple[DnsRow, ...] = ()
    wildcards: tuple[WildcardRow, ...] = ()
    http: tuple[dict[str, Any], ...] = ()
    urls: tuple[UrlRow, ...] = ()
    sources: tuple[SourceRow, ...] = ()
    backoffs: tuple[BackoffRow, ...] = ()

    @property
    def active(self) -> bool:
        return self.run.mode == "active"

    def names_in_scope(self) -> list[NameRow]:
        return [row for row in self.names if row.in_scope]

    def not_touched(self) -> list[NameRow]:
        return [row for row in self.names if row.skipped is not None]

    def candidates(self) -> list[DnsRow]:
        return [row for row in self.dns if row.dangling]

    def js_urls(self) -> list[str]:
        return sorted(row.url for row in self.urls if row.in_scope and row.kind == "js")
