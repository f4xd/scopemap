"""The JavaScript URL export that feeds the JavaScript analyzer."""

from __future__ import annotations

import json

from scopemap.export import js_urls, render_urls
from scopemap.model import RunInfo, Snapshot, UrlRow
from scopemap.scope import load_scope, parse_scope
from tests.support import EXAMPLE_SCOPE, STARTED, run_example

EXPECTED = [
    "https://api.example.net/v1/client.js",
    "https://app.example.org/assets/chunk-settings.mjs",
    "https://app.example.org/assets/main.js",
    "https://ci.dev.example.com/build/bundle.js",
    "https://dev.example.com/build/bundle.js",
    "https://www.example.com/static/app.js",
    "https://www.example.com/static/vendor.js?v=3",
    "https://www.example.com/static/vendor.js?v=4",
]


def test_export_is_sorted_and_in_scope_only() -> None:
    ran = run_example(active=True)
    urls = js_urls(ran.snapshot)
    # From the archives and from the pages that were probed, without duplicates.
    assert urls == EXPECTED
    # The page also loads a script from a host out of scope. It is known, and left out.
    known = {row.url: row for row in ran.snapshot.urls}
    assert known["https://cdn.example.net/lib/widget.js"].kind == "js"
    assert known["https://cdn.example.net/lib/widget.js"].in_scope is False
    assert "https://cdn.example.net/lib/widget.js" not in urls
    # Other kinds of URL are not exported.
    assert known["https://www.example.com/checkout"].kind == "other"
    assert all(url.split("?")[0].endswith((".js", ".mjs")) for url in urls)


def test_output_formats() -> None:
    lines = render_urls(EXPECTED, "lines")
    assert lines.splitlines() == EXPECTED
    assert lines.endswith("\n")
    records = [json.loads(line) for line in render_urls(EXPECTED, "jsonl").splitlines()]
    assert records == [{"url": url} for url in EXPECTED]
    assert render_urls([], "lines") == ""
    assert render_urls([], "jsonl") == ""


def test_a_scope_file_given_at_export_time_is_respected() -> None:
    ran = run_example(active=True)
    same = load_scope(EXAMPLE_SCOPE)
    assert js_urls(ran.snapshot, same) == EXPECTED
    tighter = parse_scope(
        """
version: 1
programmes:
  - name: tighter
    include: ["*.example.com"]
    exclude: ["*.dev.example.com", "dev.example.com"]
"""
    )
    assert js_urls(ran.snapshot, tighter) == [
        "https://www.example.com/static/app.js",
        "https://www.example.com/static/vendor.js?v=3",
        "https://www.example.com/static/vendor.js?v=4",
    ]
    # A wider scope file never adds what the run itself judged out of scope.
    wider = parse_scope(
        """
version: 1
programmes:
  - name: wider
    include: ["*.example.com", "*.example.net", "*.example.org", "api.example.net"]
"""
    )
    assert js_urls(ran.snapshot, wider) == EXPECTED


def test_unusable_rows_are_dropped_on_recheck() -> None:
    snapshot = Snapshot(
        run=RunInfo(1, STARTED, STARTED, "passive", "complete", "0", {}, {}),
        urls=(
            UrlRow("https://www.example.com/a.js", "www.example.com", True, "p", "js", ("x",)),
            UrlRow("not a url", "www.example.com", True, "p", "js", ("x",)),
        ),
    )
    assert js_urls(snapshot) == ["https://www.example.com/a.js", "not a url"]
    assert js_urls(snapshot, load_scope(EXAMPLE_SCOPE)) == ["https://www.example.com/a.js"]
