"""SQLite state: one file per workspace, one snapshot per run."""

from __future__ import annotations

import json
import sqlite3
from pathlib import Path
from types import TracebackType
from typing import Any

from scopemap._meta import VERSION
from scopemap.model import (
    BackoffRow,
    DnsRow,
    NameRow,
    RunInfo,
    Snapshot,
    SourceRow,
    UrlRow,
    WildcardRow,
)
from scopemap.scope import Scope
from scopemap.text import writable

STATE_FILE = "state.sqlite3"
SCHEMA_VERSION = 1

_SCHEMA = """
CREATE TABLE runs (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    started_at TEXT NOT NULL,
    finished_at TEXT,
    mode TEXT NOT NULL CHECK (mode IN ('passive', 'active')),
    status TEXT NOT NULL CHECK (status IN ('running', 'complete', 'interrupted', 'failed')),
    tool_version TEXT NOT NULL,
    scope_json TEXT NOT NULL,
    summary_json TEXT NOT NULL DEFAULT '{}'
);
CREATE TABLE names (
    run_id INTEGER NOT NULL REFERENCES runs (id) ON DELETE CASCADE,
    name TEXT NOT NULL,
    in_scope INTEGER NOT NULL,
    programme TEXT,
    skipped TEXT,
    sources TEXT NOT NULL,
    PRIMARY KEY (run_id, name)
) WITHOUT ROWID;
CREATE TABLE dns (
    run_id INTEGER NOT NULL REFERENCES runs (id) ON DELETE CASCADE,
    name TEXT NOT NULL,
    status TEXT NOT NULL,
    addresses TEXT NOT NULL,
    cname TEXT NOT NULL,
    wildcard INTEGER NOT NULL,
    dangling INTEGER NOT NULL,
    PRIMARY KEY (run_id, name)
) WITHOUT ROWID;
CREATE TABLE wildcards (
    run_id INTEGER NOT NULL REFERENCES runs (id) ON DELETE CASCADE,
    domain TEXT NOT NULL,
    addresses TEXT NOT NULL,
    cname TEXT NOT NULL,
    PRIMARY KEY (run_id, domain)
) WITHOUT ROWID;
CREATE TABLE http (
    run_id INTEGER NOT NULL REFERENCES runs (id) ON DELETE CASCADE,
    url TEXT NOT NULL,
    host TEXT NOT NULL,
    status INTEGER,
    title TEXT,
    server TEXT,
    probe_json TEXT NOT NULL,
    PRIMARY KEY (run_id, url)
) WITHOUT ROWID;
CREATE TABLE urls (
    run_id INTEGER NOT NULL REFERENCES runs (id) ON DELETE CASCADE,
    url TEXT NOT NULL,
    host TEXT NOT NULL,
    in_scope INTEGER NOT NULL,
    programme TEXT,
    kind TEXT NOT NULL,
    sources TEXT NOT NULL,
    PRIMARY KEY (run_id, url)
) WITHOUT ROWID;
CREATE TABLE sources (
    run_id INTEGER NOT NULL REFERENCES runs (id) ON DELETE CASCADE,
    position INTEGER NOT NULL,
    source TEXT NOT NULL,
    query TEXT NOT NULL,
    status TEXT NOT NULL,
    names INTEGER NOT NULL,
    urls INTEGER NOT NULL,
    requests INTEGER NOT NULL,
    truncated INTEGER NOT NULL,
    error TEXT,
    detail TEXT,
    PRIMARY KEY (run_id, position)
) WITHOUT ROWID;
CREATE TABLE backoffs (
    run_id INTEGER NOT NULL REFERENCES runs (id) ON DELETE CASCADE,
    position INTEGER NOT NULL,
    host TEXT NOT NULL,
    kind TEXT NOT NULL,
    reason TEXT NOT NULL,
    status INTEGER,
    wait_ms INTEGER NOT NULL,
    attempt INTEGER NOT NULL,
    gave_up INTEGER NOT NULL,
    PRIMARY KEY (run_id, position)
) WITHOUT ROWID;
"""


class StateError(Exception):
    """The state file cannot be used."""


def _dump(value: Any) -> str:
    return writable(json.dumps(value, ensure_ascii=False, separators=(",", ":")))


def _text(value: str | None) -> str | None:
    return None if value is None else writable(value)


def _strings(text: str) -> tuple[str, ...]:
    return tuple(str(item) for item in json.loads(text))


class State:
    """The runs of one workspace."""

    def __init__(self, path: Path | str) -> None:
        self.path = Path(path)
        try:
            self._db = sqlite3.connect(self.path)
        except sqlite3.Error as exc:
            raise StateError(f"cannot open {self.path} ({exc})") from exc
        try:
            self._prepare()
        except BaseException:
            self._db.close()
            raise

    def _prepare(self) -> None:
        try:
            self._db.execute("PRAGMA foreign_keys = ON")
            version = self._db.execute("PRAGMA user_version").fetchone()[0]
            if version == 0:
                tables = self._db.execute("SELECT count(*) FROM sqlite_master").fetchone()[0]
                if tables:
                    raise StateError(f"{self.path} is not a state file of this tool")
                self._db.executescript(_SCHEMA)
                self._db.execute(f"PRAGMA user_version = {SCHEMA_VERSION}")
                self._db.commit()
            elif version != SCHEMA_VERSION:
                raise StateError(
                    f"{self.path} has state format {version}; this version reads {SCHEMA_VERSION}"
                )
        except sqlite3.Error as exc:
            raise StateError(f"cannot open {self.path} ({exc})") from exc

    def close(self) -> None:
        self._db.close()

    def __enter__(self) -> State:
        return self

    def __exit__(
        self,
        exc_type: type[BaseException] | None,
        exc: BaseException | None,
        traceback: TracebackType | None,
    ) -> None:
        self.close()

    def begin_run(self, *, mode: str, scope: Scope, started_at: str) -> int:
        """Reserve the next run number."""
        with self._db:
            cursor = self._db.execute(
                "INSERT INTO runs (started_at, mode, status, tool_version, scope_json)"
                " VALUES (?, ?, 'running', ?, ?)",
                (started_at, mode, VERSION, _dump(scope.describe())),
            )
        if cursor.lastrowid is None:
            raise StateError("the state file did not hand out a run number")
        return cursor.lastrowid

    def abandon_run(self, run_id: int) -> None:
        """Mark a run that never got to store anything as failed."""
        with self._db:
            self._db.execute(
                "UPDATE runs SET status = 'failed' WHERE id = ? AND status = 'running'", (run_id,)
            )

    def finish_run(self, snapshot: Snapshot) -> None:
        """Store everything a run found, in one transaction."""
        run = snapshot.run
        if run.id is None:
            raise StateError("a snapshot without a run number cannot be stored")
        run_id = run.id
        with self._db:
            updated = self._db.execute(
                "UPDATE runs SET finished_at = ?, status = ?, summary_json = ? WHERE id = ?",
                (run.finished_at, run.status, _dump(run.summary), run_id),
            )
            if updated.rowcount != 1:
                raise StateError(f"run {run_id} is not in {self.path}")
            for table in ("names", "dns", "wildcards", "http", "urls", "sources", "backoffs"):
                self._db.execute(f"DELETE FROM {table} WHERE run_id = ?", (run_id,))  # noqa: S608
            self._db.executemany(
                "INSERT INTO names VALUES (?, ?, ?, ?, ?, ?)",
                [
                    (
                        run_id,
                        _text(n.name),
                        int(n.in_scope),
                        n.programme,
                        n.skipped,
                        _dump(n.sources),
                    )
                    for n in snapshot.names
                ],
            )
            self._db.executemany(
                "INSERT INTO dns VALUES (?, ?, ?, ?, ?, ?, ?)",
                [
                    (
                        run_id,
                        _text(d.name),
                        d.status,
                        _dump(d.addresses),
                        _dump(d.cname),
                        int(d.wildcard),
                        int(d.dangling),
                    )
                    for d in snapshot.dns
                ],
            )
            self._db.executemany(
                "INSERT INTO wildcards VALUES (?, ?, ?, ?)",
                [
                    (run_id, w.domain, _dump(w.addresses), _dump(w.cname))
                    for w in snapshot.wildcards
                ],
            )
            self._db.executemany(
                "INSERT INTO http VALUES (?, ?, ?, ?, ?, ?, ?)",
                [
                    (
                        run_id,
                        _text(probe["url"]),
                        _text(probe["host"]),
                        probe["status"],
                        _text(probe["title"]),
                        _text(probe["server"]),
                        _dump(probe),
                    )
                    for probe in snapshot.http
                ],
            )
            self._db.executemany(
                "INSERT INTO urls VALUES (?, ?, ?, ?, ?, ?, ?)",
                [
                    (
                        run_id,
                        _text(u.url),
                        _text(u.host),
                        int(u.in_scope),
                        u.programme,
                        u.kind,
                        _dump(u.sources),
                    )
                    for u in snapshot.urls
                ],
            )
            self._db.executemany(
                "INSERT INTO sources VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                [
                    (
                        run_id,
                        position,
                        s.source,
                        s.query,
                        s.status,
                        s.names,
                        s.urls,
                        s.requests,
                        int(s.truncated),
                        s.error,
                        _text(s.detail),
                    )
                    for position, s in enumerate(snapshot.sources)
                ],
            )
            self._db.executemany(
                "INSERT INTO backoffs VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
                [
                    (
                        run_id,
                        position,
                        b.host,
                        b.kind,
                        b.reason,
                        b.status,
                        b.wait_ms,
                        b.attempt,
                        int(b.gave_up),
                    )
                    for position, b in enumerate(snapshot.backoffs)
                ],
            )

    @staticmethod
    def _run_info(row: tuple[Any, ...]) -> RunInfo:
        run_id, started_at, finished_at, mode, status, tool_version, scope_json, summary_json = row
        return RunInfo(
            id=run_id,
            started_at=started_at,
            finished_at=finished_at,
            mode=mode,
            status=status,
            tool_version=tool_version,
            scope=json.loads(scope_json),
            summary=json.loads(summary_json),
        )

    def runs(self) -> list[RunInfo]:
        rows = self._db.execute(
            "SELECT id, started_at, finished_at, mode, status, tool_version, scope_json,"
            " summary_json FROM runs ORDER BY id"
        ).fetchall()
        return [self._run_info(row) for row in rows]

    def latest(self) -> int | None:
        """The newest run that finished."""
        row = self._db.execute(
            "SELECT max(id) FROM runs WHERE status IN ('complete', 'interrupted')"
        ).fetchone()
        return None if row[0] is None else int(row[0])

    def previous(self, run_id: int) -> int | None:
        """The newest complete run before the given one."""
        row = self._db.execute(
            "SELECT max(id) FROM runs WHERE status = 'complete' AND id < ?", (run_id,)
        ).fetchone()
        return None if row[0] is None else int(row[0])

    def snapshot(self, run_id: int) -> Snapshot:
        row = self._db.execute(
            "SELECT id, started_at, finished_at, mode, status, tool_version, scope_json,"
            " summary_json FROM runs WHERE id = ?",
            (run_id,),
        ).fetchone()
        if row is None:
            raise StateError(f"there is no run {run_id} in {self.path}")
        db = self._db
        names = tuple(
            NameRow(name, bool(in_scope), programme, skipped, _strings(sources))
            for name, in_scope, programme, skipped, sources in db.execute(
                "SELECT name, in_scope, programme, skipped, sources FROM names"
                " WHERE run_id = ? ORDER BY name",
                (run_id,),
            )
        )
        dns = tuple(
            DnsRow(name, status, _strings(addresses), _strings(cname), bool(wild), bool(dangling))
            for name, status, addresses, cname, wild, dangling in db.execute(
                "SELECT name, status, addresses, cname, wildcard, dangling FROM dns"
                " WHERE run_id = ? ORDER BY name",
                (run_id,),
            )
        )
        wildcards = tuple(
            WildcardRow(domain, _strings(addresses), _strings(cname))
            for domain, addresses, cname in db.execute(
                "SELECT domain, addresses, cname FROM wildcards WHERE run_id = ? ORDER BY domain",
                (run_id,),
            )
        )
        http = tuple(
            json.loads(probe)
            for (probe,) in db.execute(
                "SELECT probe_json FROM http WHERE run_id = ? ORDER BY url", (run_id,)
            )
        )
        urls = tuple(
            UrlRow(url, host, bool(in_scope), programme, kind, _strings(sources))
            for url, host, in_scope, programme, kind, sources in db.execute(
                "SELECT url, host, in_scope, programme, kind, sources FROM urls"
                " WHERE run_id = ? ORDER BY url",
                (run_id,),
            )
        )
        sources = tuple(
            SourceRow(source, query, status, n, u, requests, bool(truncated), error, detail)
            for source, query, status, n, u, requests, truncated, error, detail in db.execute(
                "SELECT source, query, status, names, urls, requests, truncated, error, detail"
                " FROM sources WHERE run_id = ? ORDER BY position",
                (run_id,),
            )
        )
        backoffs = tuple(
            BackoffRow(host, kind, reason, status, wait_ms, attempt, bool(gave_up))
            for host, kind, reason, status, wait_ms, attempt, gave_up in db.execute(
                "SELECT host, kind, reason, status, wait_ms, attempt, gave_up FROM backoffs"
                " WHERE run_id = ? ORDER BY position",
                (run_id,),
            )
        )
        return Snapshot(
            run=self._run_info(row),
            names=names,
            dns=dns,
            wildcards=wildcards,
            http=http,
            urls=urls,
            sources=sources,
            backoffs=backoffs,
        )
