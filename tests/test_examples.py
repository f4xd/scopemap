"""The files in examples/ and docs/ are what the code produces and what the spec says."""

from __future__ import annotations

import hashlib
import importlib.util
import json
from pathlib import Path
from types import ModuleType

import pytest

from scopemap.fixtures import FixtureWorld
from scopemap.scope import load_scope
from tests.support import EXAMPLE_SCOPE, EXAMPLES, FIXTURES, REPO

# docs/scope-file.md is a verbatim copy of the reference shared with the
# JavaScript analyzer. Change it in both repositories, then update this hash.
SCOPE_REFERENCE_SHA256 = "7e24c232e41e8fc4ae06b23ec45dfd25f1567c28764374ea27549df359095015"

RESERVED_SUFFIXES = (
    ".example.com",
    ".example.org",
    ".example.net",
    ".example",
    ".test",
    ".invalid",
)
RESERVED_NAMES = {"example.com", "example.org", "example.net"}
SOURCE_HOSTS = {
    "crt.sh",
    "api.certspotter.com",
    "web.archive.org",
    "index.commoncrawl.org",
    "urlscan.io",
}


def load_script(name: str) -> ModuleType:
    spec = importlib.util.spec_from_file_location(name, REPO / "scripts" / f"{name}.py")
    assert spec is not None
    assert spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def test_the_recorded_example_is_up_to_date(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    script = load_script("record_example")
    assert script.record(tmp_path) == 0
    assert script.stale(tmp_path) == [], "run scripts/record_example.py to refresh the examples"
    assert capsys.readouterr().out == ""


def test_the_example_scope_and_fixtures_load() -> None:
    scope = load_scope(EXAMPLE_SCOPE)
    assert [programme.name for programme in scope.programmes] == [
        "example-programme",
        "second-programme",
    ]
    assert scope.warnings == ()
    FixtureWorld.load(FIXTURES)


def reserved(host: str) -> bool:
    if host in RESERVED_NAMES or host.endswith(RESERVED_SUFFIXES):
        return True
    return host.startswith(("192.0.2.", "198.51.100.", "203.0.113.", "2001:db8:"))


def test_fixtures_only_use_reserved_names() -> None:
    data = json.loads((FIXTURES / "fixtures.json").read_text(encoding="utf-8"))
    for name, record in data["dns"].items():
        assert reserved(name.removeprefix("*.")), name
        for address in [*record.get("a", []), *record.get("aaaa", [])]:
            assert reserved(address), address
        for target in record.get("cname", []):
            assert reserved(target), target
    for entry in data["http"]:
        host = entry["url"].split("/")[2]
        assert host in SOURCE_HOSTS or reserved(host), host


def test_the_recorded_run_only_names_reserved_hosts() -> None:
    lines = (EXAMPLES / "recorded-run.jsonl").read_text(encoding="utf-8").splitlines()
    for event in map(json.loads, lines):
        for key in ("name", "domain", "host"):
            value = event.get(key)
            if isinstance(value, str) and event["event"] != "ratelimit.backoff":
                assert reserved(value), (event["event"], value)
        if event["event"] == "ratelimit.backoff":
            assert event["host"] in SOURCE_HOSTS or reserved(event["host"])


def test_the_scope_reference_is_the_shared_one() -> None:
    reference = REPO / "docs" / "scope-file.md"
    assert hashlib.sha256(reference.read_bytes()).hexdigest() == SCOPE_REFERENCE_SHA256
