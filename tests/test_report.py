"""The HTML report: self-contained, safe with hostile input, and complete."""

from __future__ import annotations

import base64
import hashlib
from dataclasses import replace
from html.parser import HTMLParser
from typing import Any

import pytest

from scopemap.diff import compare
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
from scopemap.report import MAX_URLS_PER_HOST, render_report
from tests.support import EXAMPLES, STARTED, Ran, run_example

ALLOWED_TAGS = {
    "html", "head", "meta", "title", "style", "body", "header", "main", "footer", "section",
    "nav", "a", "h1", "h2", "h3", "p", "dl", "dt", "dd", "div", "span", "strong", "code", "br",
    "table", "thead", "tbody", "tr", "th", "td", "details", "summary", "ul", "li",
}  # fmt: skip
ALLOWED_ATTRIBUTES = {
    "lang", "charset", "http-equiv", "content", "name", "class", "id", "href", "scope", "open",
}  # fmt: skip


class Audit(HTMLParser):
    """Reads a report the way a browser would and notes everything that matters."""

    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.tags: list[str] = []
        self.attributes: list[tuple[str, str, str | None]] = []
        self.ids: set[str] = set()
        self.links: list[str] = []
        self.meta: dict[str, str] = {}
        self.style = ""
        self.text: list[str] = []
        self._in_style = False

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        self.tags.append(tag)
        values = dict(attrs)
        for name, value in attrs:
            self.attributes.append((tag, name, value))
        if values.get("id"):
            self.ids.add(str(values["id"]))
        if tag == "a":
            self.links.append(str(values.get("href")))
        if tag == "meta":
            key = values.get("http-equiv") or values.get("name") or "charset"
            self.meta[str(key)] = str(values.get("content") or values.get("charset"))
        self._in_style = tag == "style"

    def handle_endtag(self, tag: str) -> None:
        if tag == "style":
            self._in_style = False

    def handle_data(self, data: str) -> None:
        if self._in_style:
            self.style += data
        else:
            self.text.append(data)


def audit(document: str) -> Audit:
    parser = Audit()
    parser.feed(document)
    parser.close()
    return parser


def flat(page: Audit) -> str:
    """The visible text of a page on one line."""
    return " ".join("".join(page.text).split())


def assert_self_contained(document: str) -> Audit:
    """The checks that make the report safe to open offline and to pass around."""
    page = audit(document)
    assert set(page.tags) <= ALLOWED_TAGS, set(page.tags) - ALLOWED_TAGS
    names = {name for _, name, _ in page.attributes}
    assert names <= ALLOWED_ATTRIBUTES, names - ALLOWED_ATTRIBUTES
    assert not any(name.startswith("on") for name in names)
    # The only links are to places inside the page itself.
    assert page.links
    for link in page.links:
        assert link.startswith("#"), link
        assert link[1:] in page.ids, link
    # Nothing in any attribute can name another resource.
    for tag, name, value in page.attributes:
        text = (value or "").lower()
        assert "//" not in text, (tag, name, value)
        assert "javascript:" not in text
        assert "data:" not in text
    lowered = page.style.lower()
    for forbidden in ("url(", "@import", "http", "expression(", "@font-face", "//"):
        assert forbidden not in lowered, forbidden
    # And the browser is told to refuse every load, in case anything was missed.
    policy = page.meta["Content-Security-Policy"]
    digest = base64.b64encode(hashlib.sha256(page.style.encode("utf-8")).digest()).decode("ascii")
    assert policy == (
        f"default-src 'none'; style-src 'sha256-{digest}'; base-uri 'none'; form-action 'none'"
    )
    assert page.meta["referrer"] == "no-referrer"
    assert document.startswith("<!doctype html>")
    assert document.count("<style>") == 1
    return page


@pytest.fixture(scope="module")
def active() -> Ran:
    return run_example(active=True)


@pytest.fixture(scope="module")
def passive() -> Ran:
    return run_example(active=False)


def test_the_report_has_no_external_references(active: Ran, passive: Ran) -> None:
    assert_self_contained(render_report(active.snapshot))
    assert_self_contained(render_report(passive.snapshot))
    with_diff = compare(passive.snapshot, active.snapshot)
    assert_self_contained(render_report(active.snapshot, with_diff))
    assert_self_contained((EXAMPLES / "report.html").read_text(encoding="utf-8"))


def test_what_an_active_report_says(active: Ran) -> None:
    document = render_report(active.snapshot)
    page = assert_self_contained(document)
    text = flat(page)
    assert "Active run." in text
    assert "DNS lookups and HTTP requests were sent to hosts in scope" in text
    assert page.ids == {
        "scope", "web", "names", "candidates", "wildcards", "javascript", "urls", "not-touched",
        "failed",
    }  # fmt: skip
    # What was found.
    assert "Example Shop: home" in text
    assert "https://www.example.com/" in text
    assert "www.example.com, example.com" in text
    assert "131303136" in text
    assert "ExampleFramework 7" in text
    assert "matches wildcard DNS" in text
    assert "not trusted: self-signed certificate" in text
    assert "https://app.example.org/assets/chunk-settings.mjs" in text
    # What was seen and not touched.
    assert "Seen, not touched (6)" in text
    assert "sso.example.net" in text
    assert "not listed in the scope file" in text
    assert "excluded by the scope file" in text
    assert "the next hop is out of scope and was not requested" in text
    assert "https://sso.example.net/auth?client=example-shop" in text
    # Manual review only.
    assert "Dangling CNAME candidates for manual review (1)" in text
    assert "The tool did not try to register or claim anything" in text
    assert "shop.vendor.example" in text
    # What failed.
    assert "What failed" in text
    assert "not asked: no API key" in text
    assert "no answer in time" in text
    assert "http://busy.example.com/" in text
    assert "Gave up on the host" in text
    # The scope, without header values.
    assert "X-Research" in text
    assert "example-handle" not in document
    assert "For systems you are authorised to test" in text


def test_what_a_passive_report_says(passive: Ran) -> None:
    document = render_report(passive.snapshot)
    page = assert_self_contained(document)
    text = flat(page)
    assert "Passive run." in text
    assert "Nothing was sent to the hosts in scope." in text
    assert "Active run." not in text
    assert page.ids == {"scope", "names", "javascript", "urls", "not-touched", "failed"}
    assert "Names in scope (14)" in text
    assert "URLs that answer" not in text


def test_partial_runs_are_marked(active: Ran) -> None:
    partial = replace(active.snapshot, run=replace(active.snapshot.run, status="interrupted"))
    text = flat(audit(render_report(partial)))
    assert "This run was interrupted." in text
    assert "The results below are partial." in text
    assert "This run was" not in flat(audit(render_report(active.snapshot)))


def test_changes_since_the_previous_run(active: Ran, passive: Ran) -> None:
    older = replace(passive.snapshot, run=replace(passive.snapshot.run, id=1))
    newer = replace(active.snapshot, run=replace(active.snapshot.run, id=2))
    page = assert_self_contained(render_report(newer, compare(older, newer)))
    text = flat(page)
    assert "changes" in page.ids
    assert "Changes since the previous run" in text
    assert f"Compared with run 1 (passive, {STARTED})." in text
    assert "+ intranet.example.com" in text
    assert "run 1 was passive, so DNS and HTTP are not compared" in text
    same = flat(audit(render_report(newer, compare(newer, newer))))
    assert "Nothing changed." in same


def test_the_report_is_reproducible(active: Ran) -> None:
    assert render_report(active.snapshot) == render_report(active.snapshot)


HOSTILE = [
    "<script>alert(1)</script>",
    '"><img src=x onerror=alert(1)>',
    "</style><script src=https://evil.example.net/x.js></script>",
    "</title><svg onload=alert(1)>",
    "'-alert(1)-'",
    "<a href=javascript:alert(1)>click</a>",
    "<!-- --><iframe src=//evil.example.net></iframe>",
    "&lt;b&gt; &amp; \x00\x1b[2J",
]


def hostile_snapshot(payload: str) -> Snapshot:
    """A snapshot with the payload in every place that text from outside can reach."""
    probe: dict[str, Any] = {
        "url": f"https://www.example.com/{payload}",
        "host": "www.example.com",
        "programme": payload,
        "status": 200,
        "final_url": f"https://www.example.com/{payload}",
        "chain": [{"url": payload, "status": 302}, {"url": payload, "status": 200}],
        "stopped": {"reason": payload, "url": payload},
        "title": payload,
        "server": payload,
        "headers": {payload: payload, "server": payload},
        "content_type": payload,
        "tls": {
            "verified": False,
            "verify_error": payload,
            "version": payload,
            "subject": payload,
            "issuer": payload,
            "names": [payload],
            "not_before": payload,
            "not_after": payload,
            "sha256": payload,
        },
        "favicon": {"url": payload, "mmh3": payload, "sha256": payload, "bytes": 1},
        "scripts": 1,
        "error": None,
        "detail": None,
    }
    failed = {
        **probe,
        "url": "http://www.example.com/",
        "status": None,
        "error": payload,
        "detail": payload,
    }
    scope = {
        "sha256": payload,
        "programmes": [
            {
                "name": payload,
                "include": [payload],
                "exclude": [payload],
                "requests_per_second": 2,
                "concurrency": 4,
                "user_agent": payload,
                "header_names": [payload],
            }
        ],
    }
    return Snapshot(
        run=RunInfo(
            1, payload, payload, "active", payload, payload, scope, {"names_in_scope": payload}
        ),
        names=(
            NameRow(payload, True, payload, None, (payload,)),
            NameRow(f"x{payload}", False, None, payload, (payload,)),
        ),
        dns=(DnsRow(payload, payload, (payload,), (payload,), True, True),),
        wildcards=(WildcardRow(payload, (payload,), (payload,)),),
        http=(probe, failed),
        urls=(UrlRow(payload, payload, True, payload, "js", (payload,)),),
        sources=(SourceRow(payload, payload, "error", error=payload, detail=payload),),
        backoffs=(BackoffRow(payload, payload, payload, None, 1000, 1, True),),
    )


@pytest.mark.parametrize("payload", HOSTILE)
def test_text_from_the_network_cannot_become_markup(payload: str) -> None:
    snapshot = hostile_snapshot(payload)
    document = render_report(snapshot, compare(snapshot, hostile_snapshot("other")))
    page = assert_self_contained(document)
    # The payload is on the page as text, exactly as it came.
    assert payload in "".join(page.text)
    # And it never ended an element or started one.
    assert "<script" not in document.lower()
    assert "<img" not in document.lower()
    assert "<iframe" not in document.lower()
    assert "<svg" not in document.lower()
    assert document.lower().count("</style>") == 1
    assert document.lower().count("</title>") == 1


def test_long_lists_are_cut_with_a_pointer_to_the_state_file() -> None:
    urls = tuple(
        UrlRow(f"https://www.example.com/page/{n}", "www.example.com", True, "p", "other", ("x",))
        for n in range(MAX_URLS_PER_HOST + 50)
    )
    snapshot = Snapshot(
        run=RunInfo(3, STARTED, STARTED, "passive", "complete", "0.1.0", {"programmes": []}, {}),
        names=(NameRow("www.example.com", True, "p", None, ("x",)),),
        urls=urls,
    )
    page = assert_self_contained(render_report(snapshot))
    text = flat(page)
    assert "50 more are in the state file." in text
    assert f"Known URLs ({MAX_URLS_PER_HOST + 50})" in text
    assert text.count("https://www.example.com/page/") == MAX_URLS_PER_HOST


def test_an_empty_run_still_makes_a_report() -> None:
    empty = Snapshot(
        run=RunInfo(None, STARTED, None, "active", "complete", "0.1.0", {"programmes": []}, {})
    )
    page = assert_self_contained(render_report(empty))
    text = flat(page)
    assert "No URL answered." in text
    assert "No name in scope was found." in text
    assert "Every source that was asked answered." in text
