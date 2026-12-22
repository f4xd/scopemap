"""A run against sources and hosts that answer with rubbish must still finish and save."""

from __future__ import annotations

import asyncio
import base64
import json
from pathlib import Path
from typing import Any

from jsonschema import Draft202012Validator

from scopemap.events import EventLog, schema_text
from scopemap.fixtures import FixtureWorld
from scopemap.model import Snapshot
from scopemap.report import render_report
from scopemap.runner import RunConfig, Runner, fixture_network
from scopemap.scope import parse_scope
from scopemap.state import State
from scopemap.text import writable
from scopemap.urls import split_url
from scopemap.virtualtime import run_virtual
from tests.support import NOW, STARTED
from tests.test_report import assert_self_contained

HALF_SURROGATE = chr(0xD800)
ESCAPED_HALF = "\\" + "ud800"
ESCAPED_NUL = "\\" + "u0000"
RIGHT_TO_LEFT = chr(0x202E)
NASTY = [
    HALF_SURROGATE + ".example.com",
    "sur" + chr(0xDFFF) + "rogate.example.com",
    "a b.example.com",
    "tab\there.example.com",
    "nul\x00.example.com",
    "esc\x1b[31m.example.com",
    "*.*.example.com",
    "-.example.com",
    "..example.com",
    ".",
    "",
    "x" * 5000 + ".example.com",
    "xn--" + chr(0xFC) + ".example.com",
    chr(0x1F600) + ".example.com",
    RIGHT_TO_LEFT + "moc.elpmaxe.example.com",
    "<script>alert(1)</script>.example.com",
    '"><img src=x onerror=alert(1)>',
    "someone@example.com",
    "http://scheme.example.com/",
    "port.example.com:443",
    "[::1]",
    "0x7f.0.0.1",
    "2130706433",
    "EXAMPLE.COM.",
    "ok.example.com",
]
NASTY_URLS = [
    "https://www.example.com/" + HALF_SURROGATE,
    "https://www.example.com/?q=" + chr(0xDFFF),
    "https://www.example.com/a b",
    "https://www.example.com/" + "a" * 5000,
    "https://www.example.com/" + RIGHT_TO_LEFT + "gpj.exe",
    "https://www.example.com/<script>alert(1)</script>.js",
    "https://www.example.com/x.js?'\"><svg onload=alert(1)>",
    "javascript:alert(1)",
    "data:text/html,<script>alert(1)</script>",
    "https://[::1/",
    "https://exa mple.com/",
    "//www.example.com/relative",
    "https://www.example.com\\@other.example.net/",
    "https://www.example.com/fine.js",
    "",
]
HOSTILE_PAGE = (
    "<html><head><title>T\x00itle \x1b[2J<script>alert(1)</script> " + "x" * 3000 + "</title>"
    '<base href="javascript:alert(1)">'
    '<link rel="icon" href="javascript:alert(2)">'
    '<link rel="icon" href="https://cdn.example.net/icon.png">'
    + "".join(f'<script src="{url}"></script>' for url in NASTY_URLS)
    + "<script src='/app.js'></script><title>second</title></head><body><<<>>>"
)
CDX = (
    "https://web.archive.org/cdx/search/cdx?url=example.com&matchType=domain"
    "&output=json&fl=original&collapse=urlkey&limit=5000"
)


def hostile_world() -> FixtureWorld:
    rows: list[Any] = [{"name_value": "\n".join(NASTY[:12]), "common_name": 7}]
    rows += [{"name_value": name} for name in NASTY]
    names = json.dumps(rows)
    # ensure_ascii writes the half surrogates as escapes, which is how a source
    # could really deliver them.
    assert ESCAPED_HALF in names
    captures = json.dumps([["original"], *[[url] for url in NASTY_URLS], [None], "junk", []])
    page_headers = {
        "content-type": "text/html; charset=utf-8",
        "server": "srv [31m" + chr(0xFF) + "y" * 600,
        "x-powered-by": "<script>alert(1)</script>",
        "via": "1.1 " + chr(0xE9) + "dge",
    }
    # The page as the bytes a server could send: the half surrogates become
    # byte sequences that are not valid UTF-8.
    page = base64.b64encode(HOSTILE_PAGE.encode("utf-8", "surrogatepass")).decode("ascii")
    certificate = {
        "names": [
            "www.example.com",
            "*.*.example.com",
            "-bad-.example.com",
            "a..example.com",
            "ok2.example.com",
            "192.0.2.300",
        ],
        "subject": "<b>subject</b>",
        "issuer": "</td><script>alert(1)</script>",
    }
    return FixtureWorld(
        http={
            "https://crt.sh/?q=%25.example.com&output=json": [{"body": names}],
            CDX: [{"body": captures}],
            "https://www.example.com/": [
                {"body_base64": page, "headers": page_headers, "tls": certificate}
            ],
            "http://www.example.com/": [
                {"status": 302, "headers": {"location": "https://www.example.com/" + chr(0xFF)}}
            ],
            "https://www.example.com/%C3%BF": [{"status": 204}],
            "https://www.example.com/favicon.ico": [
                {"body": "<html>not an icon</html>", "headers": {"content-type": "text/html"}}
            ],
            "https://ok.example.com/": [
                {"status": 301, "headers": {"location": "//" + "a" * 300 + ".example.com/"}}
            ],
            "http://ok.example.com/": [
                {
                    "body_base64": "H4sIAAAAAAAA",
                    "headers": {"content-encoding": "gzip", "content-type": "text/html"},
                }
            ],
            "https://example.com/": [
                {
                    "headers": {"content-type": "text/html; charset=utf-7"},
                    "body": "+ADw-title+AD4-seven+ADw-/title+AD4-",
                }
            ],
            "http://example.com/": [{"status": 429, "headers": {"retry-after": "soon"}}],
            "https://example.com/favicon.ico": [{"status": 500}],
            "http://ok.example.com/favicon.ico": [{"error": "reset"}],
        },
        dns={
            "www.example.com": {"a": ["192.0.2.10"]},
            "ok.example.com": {
                "a": ["192.0.2.11"],
                "cname": ["Weird.Example.NET", "x.example.net"],
            },
            "example.com": {"a": ["192.0.2.12"]},
        },
    )


def test_rubbish_from_sources_and_hosts_cannot_stop_or_spoil_a_run(tmp_path: Path) -> None:
    scope = parse_scope(
        "version: 1\nprogrammes:\n  - name: p\n    include: ['example.com', '*.example.com']\n"
    )
    world = hostile_world()
    events_path = tmp_path / "events.jsonl"

    async def main() -> Snapshot:
        with events_path.open("w", encoding="utf-8", newline="\n") as sink:
            events = EventLog(clock=asyncio.get_running_loop().time, sink=sink)
            runner = Runner(
                scope,
                RunConfig(active=True, sources=("crtsh", "wayback"), seed=3),
                fixture_network(world),
                events,
                run_id=1,
                started_at=STARTED,
                wall_now=lambda: NOW,
            )
            return await runner.run()

    snapshot = run_virtual(main())
    assert snapshot.run.status == "complete"

    # The stream is valid JSON Lines and every event fits the schema.
    validator = Draft202012Validator(json.loads(schema_text()))
    lines = events_path.read_text(encoding="utf-8").splitlines()
    assert len(lines) > 20
    for line in lines:
        event = json.loads(line)
        assert list(validator.iter_errors(event)) == [], event

    # Only well-formed names were kept, and only hosts in scope were contacted.
    names = {row.name for row in snapshot.names}
    assert {"example.com", "www.example.com", "ok.example.com", "ok2.example.com"} <= names
    for name in names:
        assert name == name.strip().lower()
        assert all(33 <= ord(char) < 127 for char in name), name
        assert "<" not in name
        assert len(name) <= 253
    targets = {"www.example.com", "ok.example.com", "example.com", "ok2.example.com"}
    assert world.hosts_contacted() <= {"crt.sh", "web.archive.org"} | targets
    assert all(scope.check(name).in_scope for name in world.lookups)

    # Only well-formed URLs were kept.
    for row in snapshot.urls:
        assert split_url(row.url) is not None
        assert row.url.isascii()
    assert "https://www.example.com/fine.js" in snapshot.js_urls()

    # What was read from the hostile page is clean text of bounded length.
    probes = {probe["url"]: probe for probe in snapshot.http}
    home = probes["https://www.example.com/"]
    assert home["title"].startswith("T itle [2J")
    assert len(home["title"]) == 200
    assert ESCAPED_NUL not in json.dumps(home)
    assert len(home["server"]) == 200
    assert home["tls"]["issuer"] == "</td><script>alert(1)</script>"
    assert home["favicon"] is None
    assert probes["http://www.example.com/"]["status"] == 204
    assert probes["https://ok.example.com/"]["stopped"]["reason"] == "invalid_location"
    assert probes["http://ok.example.com/"]["title"] is None
    # A page cannot ask to be decoded with a codec that is not a web character set.
    assert probes["https://example.com/"]["status"] == 200
    assert probes["https://example.com/"]["title"] is None
    assert probes["http://example.com/"]["status"] == 429

    # It can be stored, read back and reported.
    with State(tmp_path / "state.sqlite3") as state:
        assert state.begin_run(mode="active", scope=scope, started_at=STARTED) == 1
        state.finish_run(snapshot)
        assert state.snapshot(1).http == snapshot.http
    document = writable(render_report(snapshot))
    assert_self_contained(document)
    assert "<script" not in document.lower()
    (tmp_path / "report.html").write_text(document, encoding="utf-8")


def test_half_surrogates_can_always_be_written(tmp_path: Path) -> None:
    text = "before " + HALF_SURROGATE + " after " + chr(0x1F600)
    safe = writable(text)
    assert safe == "before " + ESCAPED_HALF + " after " + chr(0x1F600)
    (tmp_path / "out.txt").write_text(safe, encoding="utf-8")
    assert writable("plain") == "plain"


def test_a_url_with_half_a_surrogate_pair_is_not_a_url() -> None:
    assert split_url("https://www.example.com/" + HALF_SURROGATE) is None
    assert split_url("https://www.example.com/?q=" + chr(0xDFFF)) is None
