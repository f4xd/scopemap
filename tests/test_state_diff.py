"""SQLite state and the comparison of runs."""

from __future__ import annotations

import json
import sqlite3
from dataclasses import replace
from pathlib import Path
from typing import Any

import pytest

from scopemap.diff import compare, render_text
from scopemap.fixtures import FixtureWorld
from scopemap.model import DnsRow, NameRow, RunInfo, Snapshot, UrlRow
from scopemap.scope import load_scope
from scopemap.state import SCHEMA_VERSION, State, StateError
from tests.support import EXAMPLE_SCOPE, FIXTURES, STARTED, Ran, run_example

SCOPE = load_scope(EXAMPLE_SCOPE)


@pytest.fixture(scope="module")
def active() -> Ran:
    return run_example(active=True, run_id=None)


@pytest.fixture(scope="module")
def passive() -> Ran:
    return run_example(active=False, run_id=None)


def stored(state: State, snapshot: Snapshot, mode: str | None = None) -> int:
    """Store a snapshot as the next run of a workspace and return its number."""
    run_id = state.begin_run(mode=mode or snapshot.run.mode, scope=SCOPE, started_at=STARTED)
    state.finish_run(replace(snapshot, run=replace(snapshot.run, id=run_id)))
    return run_id


def test_a_run_survives_a_round_trip(tmp_path: Path, active: Ran) -> None:
    path = tmp_path / "state.sqlite3"
    with State(path) as state:
        run_id = stored(state, active.snapshot)
        assert run_id == 1
    with State(path) as state:
        loaded = state.snapshot(1)
    expected = replace(active.snapshot, run=replace(active.snapshot.run, id=1))
    assert loaded.run == expected.run
    assert loaded.names == expected.names
    assert loaded.dns == expected.dns
    assert loaded.wildcards == expected.wildcards
    assert loaded.http == expected.http
    assert loaded.urls == expected.urls
    assert loaded.sources == expected.sources
    assert loaded.backoffs == expected.backoffs
    assert loaded == expected


def test_runs_are_numbered_and_listed(tmp_path: Path, active: Ran, passive: Ran) -> None:
    with State(tmp_path / "state.sqlite3") as state:
        assert state.runs() == []
        assert state.latest() is None
        first = stored(state, passive.snapshot)
        second = stored(state, active.snapshot)
        running = state.begin_run(mode="active", scope=SCOPE, started_at=STARTED)
        assert (first, second, running) == (1, 2, 3)
        runs = state.runs()
        assert [(run.id, run.mode, run.status) for run in runs] == [
            (1, "passive", "complete"),
            (2, "active", "complete"),
            (3, "active", "running"),
        ]
        assert runs[1].summary["names_in_scope"] == 16
        assert runs[2].summary == {}
        assert runs[0].scope["sha256"] == SCOPE.sha256
        # A run that never finished is not "the latest" and nothing is compared with it.
        assert state.latest() == 2
        assert state.previous(3) == 2
        assert state.previous(2) == 1
        assert state.previous(1) is None


def test_a_run_that_stored_nothing_can_be_marked_failed(tmp_path: Path, active: Ran) -> None:
    with State(tmp_path / "state.sqlite3") as state:
        finished = stored(state, active.snapshot)
        running = state.begin_run(mode="passive", scope=SCOPE, started_at=STARTED)
        state.abandon_run(running)
        state.abandon_run(finished)
        assert [(run.id, run.status) for run in state.runs()] == [(1, "complete"), (2, "failed")]
        assert state.latest() == 1


def test_interrupted_runs_are_kept_but_not_used_as_a_baseline(tmp_path: Path, active: Ran) -> None:
    with State(tmp_path / "state.sqlite3") as state:
        stored(state, active.snapshot)
        partial = replace(active.snapshot, run=replace(active.snapshot.run, status="interrupted"))
        stored(state, partial)
        assert state.latest() == 2
        assert state.previous(3) == 1
        assert state.snapshot(2).run.status == "interrupted"


def test_storing_a_run_twice_replaces_it(tmp_path: Path, active: Ran, passive: Ran) -> None:
    with State(tmp_path / "state.sqlite3") as state:
        run_id = stored(state, active.snapshot)
        again = replace(passive.snapshot, run=replace(passive.snapshot.run, id=run_id))
        state.finish_run(again)
        assert state.snapshot(run_id).http == ()
        assert len(state.snapshot(run_id).names) == len(passive.snapshot.names)


def test_header_values_never_reach_the_state_file(tmp_path: Path, active: Ran) -> None:
    path = tmp_path / "state.sqlite3"
    with State(path) as state:
        stored(state, active.snapshot)
    raw = path.read_bytes()
    assert b"X-Research" in raw
    assert b"example-handle" not in raw


def test_state_errors(tmp_path: Path, active: Ran) -> None:
    with State(tmp_path / "state.sqlite3") as state:
        with pytest.raises(StateError, match="no run 9"):
            state.snapshot(9)
        with pytest.raises(StateError, match="without a run number"):
            state.finish_run(active.snapshot)
        with pytest.raises(StateError, match="run 9 is not in"):
            state.finish_run(replace(active.snapshot, run=replace(active.snapshot.run, id=9)))

    foreign = tmp_path / "other.sqlite3"
    connection = sqlite3.connect(foreign)
    connection.execute("CREATE TABLE unrelated (x)")
    connection.commit()
    connection.close()
    with pytest.raises(StateError, match="not a state file"):
        State(foreign)

    newer = tmp_path / "newer.sqlite3"
    with State(newer):
        pass
    connection = sqlite3.connect(newer)
    connection.execute(f"PRAGMA user_version = {SCHEMA_VERSION + 1}")
    connection.commit()
    connection.close()
    with pytest.raises(StateError, match="state format"):
        State(newer)

    garbage = tmp_path / "garbage.sqlite3"
    garbage.write_bytes(b"this is not a database at all, not even close" * 20)
    with pytest.raises(StateError, match="cannot open"):
        State(garbage)


def test_deleting_a_run_removes_its_rows(tmp_path: Path, active: Ran) -> None:
    path = tmp_path / "state.sqlite3"
    with State(path) as state:
        stored(state, active.snapshot)
    connection = sqlite3.connect(path)
    connection.execute("PRAGMA foreign_keys = ON")
    connection.execute("DELETE FROM runs WHERE id = 1")
    connection.commit()
    for table in ("names", "dns", "wildcards", "http", "urls", "sources", "backoffs"):
        assert connection.execute(f"SELECT count(*) FROM {table}").fetchone()[0] == 0  # noqa: S608
    connection.close()


# Comparison -----------------------------------------------------------------


def numbered(snapshot: Snapshot, run_id: int, **changes: Any) -> Snapshot:
    return replace(snapshot, run=replace(snapshot.run, id=run_id), **changes)


def test_two_identical_runs_have_no_differences(active: Ran) -> None:
    diff = compare(numbered(active.snapshot, 1), numbered(active.snapshot, 2))
    assert diff.empty
    assert diff.notes == ()
    assert render_text(diff).endswith("No changes.\n")
    assert diff.to_json()["changed"] is False


def changed_world() -> FixtureWorld:
    """The example world a while later: things appeared, changed and went away."""
    data = json.loads((FIXTURES / "fixtures.json").read_text(encoding="utf-8"))
    http: dict[str, list[dict[str, Any]]] = {}
    for entry in data["http"]:
        url = entry.pop("url")
        http[url] = entry.pop("sequence", None) or [entry]
    dns = data["dns"]

    # Gone: the dangling CNAME was cleaned up and the wildcard zone removed.
    del dns["shop.example.com"]
    del dns["*.dev.example.com"]
    # Changed: a new address, a new page title and server, an API that now answers 403.
    dns["www.example.com"] = {"a": ["192.0.2.11"]}
    home = http["https://www.example.com/"][0]
    home["body_file"] = "bodies/busy-home.html"
    home["headers"]["server"] = "ExampleServer/2.6"
    http["https://www.example.com/favicon.ico"] = [{"status": 404}]
    http["https://api.example.com/"][0]["status"] = 403
    # New: a host appears in certificate transparency and answers; another now dangles.
    crtsh = http["https://crt.sh/?q=%25.example.com&output=json"][0]
    crtsh.pop("body_file")
    crtsh["body"] = json.dumps(
        [{"name_value": "www.example.com\napi.example.com\nnew.example.com\nmail.example.com"}]
    )
    dns["new.example.com"] = {"a": ["192.0.2.90"]}
    http["https://new.example.com/"] = [
        {
            "body": "<title>New</title><script src='/n.js'></script>",
            "headers": {"content-type": "text/html"},
        }
    ]
    http["http://new.example.com/"] = [{"error": "connect"}]
    http["https://new.example.com/favicon.ico"] = [{"status": 404}]
    dns["mail.example.com"] = {"cname": ["mx.vendor.example"], "status": "nxdomain"}
    return FixtureWorld(http, dns, base=FIXTURES)


def test_new_changed_and_gone(active: Ran) -> None:
    later = run_example(active=True, world=changed_world(), run_id=None)
    assert later.world.unmatched == []
    diff = compare(numbered(active.snapshot, 1), numbered(later.snapshot, 2))
    assert not diff.empty
    assert diff.notes == ()

    assert diff.names_new == ("new.example.com",)
    assert diff.names_gone == ("legacy.example.com",)
    assert diff.not_touched_new == ()
    assert diff.not_touched_gone == ("cdn.example.net", "vpn.corp.example.com")
    assert diff.candidates_new == ("mail.example.com",)
    assert diff.candidates_gone == ("shop.example.com",)
    assert diff.wildcards_gone == ("dev.example.com",)
    assert diff.wildcards_new == ()
    assert diff.http_new == ("https://new.example.com/",)
    assert diff.http_gone == ("http://ci.dev.example.com/", "https://ci.dev.example.com/")
    assert diff.js_new == ("https://new.example.com/n.js",)
    assert diff.js_gone == (
        "https://ci.dev.example.com/build/bundle.js",
        "https://www.example.com/static/vendor.js?v=4",
    )

    dns = {
        change.key: {name: (old, new) for name, old, new in change.fields}
        for change in diff.dns_changed
    }
    assert dns["www.example.com"] == {"addresses": (["192.0.2.10", "2001:db8::10"], ["192.0.2.11"])}
    assert dns["shop.example.com"]["cname"] == (["shop.vendor.example"], [])
    assert dns["ci.dev.example.com"] == {
        "status": ("ok", "nxdomain"),
        "addresses": (["192.0.2.30"], []),
        "wildcard": (True, False),
    }
    assert dns["mail.example.com"]["status"] == ("nodata", "nxdomain")

    http = {
        change.key: {name: (old, new) for name, old, new in change.fields}
        for change in diff.http_changed
    }
    assert http["https://www.example.com/"] == {
        "title": ("Example Shop: home", "Example Reports"),
        "server": ("ExampleServer/2.4", "ExampleServer/2.6"),
        "favicon": (131303136, None),
    }
    assert http["https://api.example.com/"] == {"status": (401, 403)}

    text = render_text(diff)
    assert text.startswith(f"Changes from run 1 (active, {STARTED}) to run 2 (active, {STARTED})\n")
    assert "Names in scope: 1 new, 1 gone" in text
    assert "  + new.example.com" in text
    assert "  - legacy.example.com" in text
    assert "  ~ https://api.example.com/" in text
    assert "      status: 401 -> 403" in text
    assert "      addresses: 192.0.2.10, 2001:db8::10 -> 192.0.2.11" in text
    assert "      favicon: 131303136 -> none" in text

    data = diff.to_json()
    assert (data["from"], data["to"], data["changed"]) == (1, 2, True)
    assert data["names"]["new"] == ["new.example.com"]
    assert data["candidates"] == {
        "new": ["mail.example.com"],
        "gone": ["shop.example.com"],
        "changed": [],
    }
    changed = {change["key"]: change["fields"] for change in data["http"]["changed"]}
    assert changed["https://api.example.com/"] == {"status": {"before": 401, "after": 403}}
    json.dumps(data)


def test_passive_and_active_runs_are_only_compared_where_they_can_be(
    active: Ran, passive: Ran
) -> None:
    diff = compare(numbered(passive.snapshot, 1), numbered(active.snapshot, 2))
    assert diff.notes == ("run 1 was passive, so DNS and HTTP are not compared",)
    assert diff.names_new == ("db.example.com", "intranet.example.com")
    assert diff.not_touched_new == ("cdn.example.net", "db.example.com", "sso.example.net")
    assert diff.dns_changed == ()
    assert diff.http_new == ()
    assert diff.candidates_new == ()
    assert len(diff.js_new) == 3
    both = compare(numbered(passive.snapshot, 1), numbered(passive.snapshot, 2))
    assert both.notes == ("run 1 and run 2 were passive, so DNS and HTTP are not compared",)
    assert both.empty


def test_notes_about_scope_status_and_sources(active: Ran) -> None:
    base = numbered(active.snapshot, 1)
    other_scope = numbered(active.snapshot, 2)
    other_scope = replace(
        other_scope,
        run=replace(other_scope.run, scope={**other_scope.run.scope, "sha256": "0" * 64}),
    )
    assert compare(base, other_scope).notes == ("the scope file changed between the two runs",)

    partial = numbered(active.snapshot, 2)
    partial = replace(partial, run=replace(partial.run, status="interrupted"))
    assert compare(base, partial).notes == ("run 2 was interrupted, so it may be missing results",)

    fewer = numbered(active.snapshot, 2, sources=active.snapshot.sources[:3])
    assert compare(base, fewer).notes == (
        "the two runs did not hear from the same passive sources",
    )


def test_minimal_snapshots() -> None:
    def snapshot(run_id: int, names: tuple[str, ...], js: tuple[str, ...]) -> Snapshot:
        return Snapshot(
            run=RunInfo(run_id, STARTED, STARTED, "active", "complete", "0", {"sha256": "x"}, {}),
            names=tuple(NameRow(name, True, "p", None, ("scope",)) for name in names),
            dns=tuple(DnsRow(name, "ok", ("192.0.2.1",), (), False, False) for name in names),
            urls=tuple(UrlRow(url, "a.example.com", True, "p", "js", ("page",)) for url in js),
        )

    old = snapshot(1, ("a.example.com", "b.example.com"), ("https://a.example.com/1.js",))
    new = snapshot(2, ("b.example.com", "c.example.com"), ("https://a.example.com/2.js",))
    diff = compare(old, new)
    assert (diff.names_new, diff.names_gone) == (("c.example.com",), ("a.example.com",))
    assert (diff.js_new, diff.js_gone) == (
        ("https://a.example.com/2.js",),
        ("https://a.example.com/1.js",),
    )
    assert diff.dns_changed == ()
