"""The README says what the code does: names, fields and settings are checked against it."""

from __future__ import annotations

import importlib.util
import json
import re
from typing import Any

import pytest
import yaml

from scopemap.cli import DEFAULT_WORKSPACE, build_parser
from scopemap.events import schema_text
from scopemap.gate import DEFAULT_USER_AGENT, GateSettings
from scopemap.probe import MAX_REDIRECTS, TECHNOLOGY_HEADERS
from scopemap.ratelimit import Backoff
from scopemap.runner import RunConfig
from scopemap.scope import (
    CLIENT_OWNED_HEADERS,
    SPOOFING_ENDINGS,
    SPOOFING_NAMES,
    SPOOFING_PART,
    parse_scope,
)
from scopemap.sources import SOURCE_CLASSES
from tests.support import REPO

README = (REPO / "README.md").read_text(encoding="utf-8")
SCHEMA: dict[str, Any] = json.loads(schema_text())
TICK = chr(96)
EMOJI = re.compile(f"[{chr(0x1F300)}-{chr(0x1FAFF)}{chr(0x2600)}-{chr(0x27BF)}]")


def code(text: str) -> str:
    """The text as inline code in Markdown."""
    return f"{TICK}{text}{TICK}"


def section(title: str) -> str:
    """The text of one second-level section of the README."""
    match = re.search(rf"^## {re.escape(title)}\n(.*?)(?=^## |\Z)", README, re.M | re.S)
    assert match is not None, title
    return match.group(1)


def test_the_notice_comes_first() -> None:
    lines = [line for line in README.splitlines() if line.strip()]
    assert lines[0] == "# scopemap"
    assert lines[1].startswith(
        "> For systems you are authorised to test, within the programme's rules."
    )


def test_the_sections_the_specification_asks_for_are_there() -> None:
    titles = re.findall(r"^## (.+)$", README, re.M)
    assert titles == [
        "Quick start",
        "What it will and will not do",
        "Scope file reference",
        "Passive sources and what each one is asked",
        "Active mode and what it sends",
        "Output",
        "Event stream",
        "Fixtures",
        "Limits and non-goals",
        "Development",
        "Licence",
    ]
    assert "pipx install git+https://github.com/f4xd/scopemap" in section("Quick start")
    assert "pipx install ." in section("Quick start")
    assert "make check" in section("Development")


def test_no_emoji_and_no_hype() -> None:
    assert not EMOJI.search(README)
    lowered = README.lower()
    for word in ("blazing", "powerful", "cutting-edge", "world-class", "revolutionary", "stealth"):
        assert word not in lowered


def test_yaml_examples_are_valid_scope_files() -> None:
    fence = TICK * 3
    blocks = re.findall(rf"{fence}yaml\n(.*?){fence}", README, re.S)
    assert len(blocks) == 2
    for block in blocks:
        scope = parse_scope(block)
        assert scope.check("www.example.com").in_scope
        assert not scope.check("status.example.com").in_scope
        yaml.safe_load(block)


def test_every_event_and_field_is_documented() -> None:
    text = section("Event stream")
    for reference in SCHEMA["oneOf"]:
        name = reference["$ref"].removeprefix("#/$defs/")
        definition = SCHEMA["$defs"][name]
        start = text.index(f"#### {code(name)}")
        end = text.find("\n#### ", start + 1)
        part = text[start : end if end != -1 else len(text)]
        assert definition["description"] in part
        for field, schema in definition["properties"].items():
            if field in ("t", "ts", "event"):
                continue
            assert f"| {code(field)} |" in part, (name, field)
            assert schema["description"] in part, (name, field)
    for name in ("programme", "hop", "stopped", "tls", "favicon"):
        assert f"#### The {name} object" in text
        for field, schema in SCHEMA["$defs"][name]["properties"].items():
            assert f"| {code(field)} | " in text
            assert schema["description"] in text
    assert "--wall-clock" in text
    assert "scopemap schema" in text


def test_the_event_reference_is_generated_from_the_schema() -> None:
    spec = importlib.util.spec_from_file_location(
        "render_event_reference", REPO / "scripts" / "render_event_reference.py"
    )
    assert spec is not None
    assert spec.loader is not None
    script = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(script)
    assert script.updated(README) == README, "run scripts/render_event_reference.py"
    assert script.render() in README
    assert script.sample() in README


def test_every_schema_field_has_a_description() -> None:
    for name, definition in SCHEMA["$defs"].items():
        for field, schema in definition.get("properties", {}).items():
            if field in ("t", "ts", "event"):
                continue
            assert schema.get("description"), (name, field)


def test_every_source_is_documented_with_its_host_and_key() -> None:
    text = section("Passive sources and what each one is asked")
    for source in SOURCE_CLASSES:
        row = next(
            line for line in text.splitlines() if line.startswith(f"| {code(source.name)} |")
        )
        assert source.kind in row
        for host in source.hosts:
            assert code(host) in row
        if source.key_env is None:
            assert row.rstrip(" |").endswith("none")
        else:
            assert source.key_env in row
            assert ("required" in row) is source.key_required
    assert DEFAULT_USER_AGENT.split("/")[0] + "/<version>" in text


def test_refused_headers_are_listed() -> None:
    text = section("Scope file reference").lower()
    for header in SPOOFING_NAMES | CLIENT_OWNED_HEADERS:
        assert code(header) in text, header
    # Rule 7 is a pattern: the part and the endings it names are given as well.
    for piece in (SPOOFING_PART, *SPOOFING_ENDINGS):
        assert code(piece) in text, piece


def test_documented_defaults_match_the_code() -> None:
    active = " ".join(section("Active mode and what it sends").split())
    config = RunConfig()
    gate = GateSettings()
    backoff = Backoff()
    assert gate.max_body == 256 * 1024
    assert "At most 256 KiB of a page is read" in active
    assert MAX_REDIRECTS == 5
    assert "at most five hops" in active
    assert config.depth == 1
    assert "(default 1)" in active
    assert config.concurrency == gate.concurrency == 8
    assert "across the whole run (default 8)" in active
    assert config.max_backoff == gate.max_backoff == 60.0
    assert "seconds (default 60)" in active
    assert backoff.max_strikes == 3
    assert "After three such answers in a row" in active
    assert config.dns_rate == 20.0
    assert "At most 20 lookups a second" in active
    assert config.retries == backoff.retries == 2
    for header in TECHNOLOGY_HEADERS:
        if header != "server":
            assert code(header) in active.lower(), header
    assert code(f"{DEFAULT_WORKSPACE}/") in section("Quick start")


def test_every_command_and_option_in_the_readme_exists() -> None:
    parser = build_parser()
    subparsers = next(action for action in parser._actions if action.choices)
    commands: dict[str, Any] = dict(subparsers.choices or {})
    fence = TICK * 3
    shell = "\n".join(re.findall(rf"{fence}sh\n(.*?){fence}", README, re.S))
    used = re.findall(r"^scopemap ([a-z]+)", shell, re.M)
    used += re.findall(rf"{TICK}scopemap ([a-z]+)", README)
    assert set(used) == {"run", "check", "sources", "runs", "diff", "report", "export", "schema"}
    for command in used:
        assert command in commands, command
    known = {
        option
        for command in commands.values()
        for action in command._actions
        for option in action.option_strings
    }
    known |= {"--format", "--scope", "--run", "--output", "--workspace"}
    for option in set(re.findall(rf"{TICK}(--[a-z][a-z-]+)", README)):
        assert option in known, option


@pytest.mark.parametrize(
    "path", ["docs/scope-file.md", "docs/fixtures.md", "LICENSE", "examples/report.html"]
)
def test_linked_files_exist(path: str) -> None:
    assert (REPO / path).is_file()
    assert path in README


def test_the_sample_events_are_lines_of_the_recorded_run() -> None:
    fence = TICK * 3
    (block,) = re.findall(rf"{fence}json\n(.*?){fence}", README, re.S)
    recorded = (REPO / "examples" / "recorded-run.jsonl").read_text(encoding="utf-8").splitlines()
    sample = block.strip().splitlines()
    assert len(sample) == 7
    for line in sample:
        assert line in recorded, line
