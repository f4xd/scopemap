"""The event stream against its published JSON Schema."""

from __future__ import annotations

import io
import json
from datetime import UTC, datetime
from typing import Any

import pytest
from jsonschema import Draft202012Validator
from jsonschema.exceptions import best_match

from scopemap.events import STREAM_VERSION, EventLog, schema_text
from tests.support import EXAMPLES, REPO, Event, run_example

SCHEMA: dict[str, Any] = json.loads(schema_text())
VALIDATOR = Draft202012Validator(SCHEMA)
EVENT_TYPES = [reference["$ref"].removeprefix("#/$defs/") for reference in SCHEMA["oneOf"]]


def problem(event: Event) -> str | None:
    error = best_match(VALIDATOR.iter_errors(dict(event)))
    return None if error is None else f"{event.get('event')}: {error.message}"


def test_the_schema_itself_is_valid() -> None:
    Draft202012Validator.check_schema(SCHEMA)
    assert SCHEMA["$schema"] == "https://json-schema.org/draft/2020-12/schema"
    assert f"version {STREAM_VERSION}" in SCHEMA["title"]
    on_disk = REPO / "src" / "scopemap" / "schemas" / "events.schema.json"
    assert on_disk.read_text(encoding="utf-8") == schema_text()


def test_the_schema_covers_the_events_the_specification_asks_for() -> None:
    required = {
        "run.start",
        "scope.loaded",
        "source.start",
        "source.result",
        "source.error",
        "name.found",
        "name.skipped",
        "dns.resolved",
        "dns.wildcard",
        "http.probed",
        "cname.candidate",
        "ratelimit.backoff",
        "run.summary",
    }
    assert required <= set(EVENT_TYPES)
    assert set(EVENT_TYPES) - required == {"source.skipped"}
    for name in EVENT_TYPES:
        definition = SCHEMA["$defs"][name]
        assert definition["additionalProperties"] is False
        assert definition["properties"]["event"] == {"const": name}
        assert set(definition["required"]) == set(definition["properties"]) - {"ts"}
        assert definition["description"]


@pytest.mark.parametrize("active", [True, False], ids=["active", "passive"])
def test_every_event_of_a_run_is_valid(active: bool) -> None:
    ran = run_example(active=active)
    problems = [found for found in map(problem, ran.events) if found is not None]
    assert problems == []


def test_an_active_run_on_the_fixtures_exercises_every_event_type() -> None:
    ran = run_example(active=True)
    assert {event["event"] for event in ran.events} == set(EVENT_TYPES)


def test_the_recorded_example_is_valid_and_complete() -> None:
    lines = (EXAMPLES / "recorded-run.jsonl").read_text(encoding="utf-8").splitlines()
    events = [json.loads(line) for line in lines]
    assert [found for found in map(problem, events) if found is not None] == []
    assert {event["event"] for event in events} == set(EVENT_TYPES)
    assert events[0]["event"] == "run.start"
    assert events[-1]["event"] == "run.summary"
    assert [event["t"] for event in events] == sorted(event["t"] for event in events)
    # A recording meant to be shared carries no wall-clock time.
    assert all("ts" not in event for event in events)
    # One object per line, compact, in the documented key order.
    assert all(line.startswith('{"t":') and '"event":"' in line[:30] for line in lines)


def test_the_schema_rejects_what_it_should() -> None:
    ran = run_example(active=True)
    by_type = {event["event"]: dict(event) for event in ran.events}
    for name, event in by_type.items():
        assert problem(event) is None
        assert problem({**event, "extra": 1}) is not None, name
        for field in event:
            if field == "t":
                continue
            without = {key: value for key, value in event.items() if key != field}
            assert problem(without) is not None, (name, field)
    found = by_type["name.found"]
    assert problem({**found, "in_scope": "yes"}) is not None
    assert problem({**found, "t": -1}) is not None
    assert problem({**found, "t": 1.5}) is not None
    assert problem({**found, "event": "name.invented"}) is not None
    assert problem({**by_type["run.start"], "mode": "stealth"}) is not None
    assert problem({**by_type["name.skipped"], "reason": "because"}) is not None
    assert problem({**by_type["cname.candidate"], "review": "automatic"}) is not None
    probe = by_type["http.probed"]
    assert problem({**probe, "chain": [{"url": "https://www.example.com/"}]}) is not None
    assert problem({**probe, "error": "exploded"}) is not None


def test_wall_clock_timestamps_are_optional_and_valid() -> None:
    sink = io.StringIO()
    moment = datetime(2026, 12, 22, 12, 0, 0, 123000, tzinfo=UTC)
    ticks = iter([10.0, 10.0, 10.25, 11.5])
    log = EventLog(clock=lambda: next(ticks), sink=sink, wall_clock=lambda: moment)
    log.run_start(mode="passive", run=None)
    log.name_found(name="www.example.com", in_scope=True, programme="p", source="scope")
    log.source_skipped(source="virustotal", reason="no_api_key")
    events = [json.loads(line) for line in sink.getvalue().splitlines()]
    assert [event["t"] for event in events] == [0, 250, 1500]
    assert all(event["ts"] == "2026-12-22T12:00:00.123+00:00" for event in events)
    assert all(datetime.fromisoformat(event["ts"]) == moment for event in events)
    assert [found for found in map(problem, events) if found is not None] == []
    assert log.counts == {"run.start": 1, "name.found": 1, "source.skipped": 1}
    assert list(events[1]) == ["t", "event", "ts", "name", "in_scope", "programme", "source"]


def test_events_are_one_compact_json_object_per_line() -> None:
    sink = io.StringIO()
    log = EventLog(clock=lambda: 0.0, sink=sink)
    log.http_probed({"title": "line one\nline two \N{SNOWMAN}", "url": "https://www.example.com/"})
    text = sink.getvalue()
    assert text.count("\n") == 1
    assert "\\n" in text
    assert "\N{SNOWMAN}" in text
    assert json.loads(text)["title"] == "line one\nline two \N{SNOWMAN}"
