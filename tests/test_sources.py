"""Passive sources against hand-written answers. Nothing here leaves the process."""

from __future__ import annotations

import asyncio
import json
import random
from collections.abc import Callable
from datetime import UTC, datetime
from typing import Any

import httpx
import pytest

from scopemap.ratelimit import Throttle
from scopemap.sources import (
    SOURCE_NAMES,
    AllowlistTransport,
    Findings,
    Query,
    Source,
    SourceError,
    SourceHostError,
    SourceHttp,
    all_sources,
    source_hosts,
)
from scopemap.sources.base import USER_AGENT
from scopemap.sources.certspotter import CertSpotter
from scopemap.sources.commoncrawl import CommonCrawl
from scopemap.sources.crtsh import CrtSh
from scopemap.sources.urlscan import UrlScan
from scopemap.sources.virustotal import VirusTotal
from scopemap.sources.wayback import Wayback
from scopemap.virtualtime import run_virtual
from tests.support import Event, new_events, of_type

NOW = datetime(2026, 12, 22, 12, 0, 0, tzinfo=UTC)
PLACEHOLDER_KEY = "test-key-placeholder"

Handler = Callable[[httpx.Request], httpx.Response]


class Asked:
    """What happened when a source was asked one or more questions."""

    def __init__(self) -> None:
        self.requests: list[httpx.Request] = []
        self.times: list[float] = []
        self.events: list[Event] = []
        self.results: list[Findings | SourceError] = []
        self.count = 0

    @property
    def urls(self) -> list[str]:
        return [str(request.url) for request in self.requests]

    @property
    def findings(self) -> Findings:
        result = self.results[-1]
        assert isinstance(result, Findings), result
        return result

    @property
    def error(self) -> SourceError:
        result = self.results[-1]
        assert isinstance(result, SourceError), result
        return result


def ask(
    source: Source,
    handler: Handler,
    *queries: Query,
    key: str | None = None,
    max_urls: int = 5000,
) -> Asked:
    asked = Asked()

    def recording(request: httpx.Request) -> httpx.Response:
        asked.requests.append(request)
        asked.times.append(asyncio.get_running_loop().time())
        return handler(request)

    async def main() -> None:
        events, seen = new_events()
        asked.events = seen
        http = SourceHttp(
            source,
            AllowlistTransport(source_hosts(), httpx.MockTransport(recording)),
            Throttle(jitter=0.0),
            events,
            key=key,
            max_urls=max_urls,
            rng=random.Random(5),
            wall_now=lambda: NOW,
        )
        for query in queries or (Query("example.com", True),):
            try:
                asked.results.append(await source.fetch(query, http))
            except SourceError as error:
                asked.results.append(error)
        asked.count = http.requests

    run_virtual(main())
    return asked


def json_response(data: Any, status: int = 200) -> httpx.Response:
    return httpx.Response(status, json=data)


def test_registry() -> None:
    assert SOURCE_NAMES == (
        "crtsh",
        "certspotter",
        "wayback",
        "commoncrawl",
        "urlscan",
        "virustotal",
    )
    sources = all_sources()
    assert [source.name for source in sources] == list(SOURCE_NAMES)
    assert source_hosts() == {
        "crt.sh",
        "api.certspotter.com",
        "web.archive.org",
        "index.commoncrawl.org",
        "urlscan.io",
        "www.virustotal.com",
    }
    for source in sources:
        assert source.asks
        assert source.kind
        assert not source.key_required or source.key_env
    assert [source.name for source in sources if source.key_required] == ["virustotal"]


# crt.sh ----------------------------------------------------------------


def test_crtsh_question_and_answer() -> None:
    rows = [
        {
            "issuer_ca_id": 1,
            "common_name": "www.example.com",
            "name_value": "www.example.com\n*.dev.example.com\nexample.com",
        },
        {"common_name": "Example Device", "name_value": "admin@example.com"},
        {"name_value": 7},
        "not a row",
    ]
    asked = ask(CrtSh(), lambda request: json_response(rows))
    assert asked.urls == ["https://crt.sh/?q=%25.example.com&output=json"]
    assert asked.requests[0].headers["user-agent"] == USER_AGENT
    assert asked.findings.names == {
        "www.example.com",
        "*.dev.example.com",
        "example.com",
        "Example Device",
        "admin@example.com",
    }
    assert asked.findings.urls == set()


@pytest.mark.parametrize(
    "response",
    [
        httpx.Response(200, text="<html>crt.sh is busy</html>"),
        httpx.Response(200, json={"error": "nope"}),
        httpx.Response(200, text=""),
    ],
)
def test_crtsh_answers_that_are_not_a_list(response: httpx.Response) -> None:
    asked = ask(CrtSh(), lambda request: response)
    assert asked.error.kind == "invalid_response"


# Cert Spotter ------------------------------------------------------------


def certspotter_pages(request: httpx.Request) -> httpx.Response:
    after = request.url.params.get("after")
    pages: dict[str | None, list[dict[str, Any]]] = {
        None: [
            {"id": "101", "dns_names": ["www.example.com", "example.com"]},
            {"id": "102", "dns_names": ["api.example.com"], "not_after": "2027-01-01"},
        ],
        "102": [{"id": "205", "dns_names": ["*.stage.example.com"]}, {"id": "206"}],
        "206": [],
    }
    return json_response(pages[after])


def test_certspotter_follows_pages_until_empty() -> None:
    asked = ask(CertSpotter(), certspotter_pages)
    assert asked.urls == [
        "https://api.certspotter.com/v1/issuances?domain=example.com&include_subdomains=true&expand=dns_names",
        "https://api.certspotter.com/v1/issuances?domain=example.com&include_subdomains=true&expand=dns_names&after=102",
        "https://api.certspotter.com/v1/issuances?domain=example.com&include_subdomains=true&expand=dns_names&after=206",
    ]
    assert asked.findings.names == {
        "www.example.com",
        "example.com",
        "api.example.com",
        "*.stage.example.com",
    }
    assert asked.findings.truncated is False
    assert all("authorization" not in request.headers for request in asked.requests)


def test_certspotter_stops_after_a_fixed_number_of_pages() -> None:
    counter = iter(range(1000))

    def endless(request: httpx.Request) -> httpx.Response:
        n = next(counter)
        return json_response([{"id": str(n), "dns_names": [f"h{n}.example.com"]}])

    asked = ask(CertSpotter(), endless)
    assert len(asked.requests) == 5
    assert asked.findings.truncated is True
    assert len(asked.findings.names) == 5


def test_certspotter_uses_the_key_only_in_its_header() -> None:
    asked = ask(CertSpotter(), certspotter_pages, key=PLACEHOLDER_KEY)
    assert all(
        request.headers["authorization"] == f"Bearer {PLACEHOLDER_KEY}"
        for request in asked.requests
    )
    assert all(PLACEHOLDER_KEY not in url for url in asked.urls)
    assert PLACEHOLDER_KEY not in json.dumps(asked.events)


# Wayback -----------------------------------------------------------------


def test_wayback_question_for_a_domain_and_for_a_host() -> None:
    table = [
        ["original"],
        ["http://www.example.com:80/"],
        ["https://www.example.com/static/app.js?v=3"],
        ["https://status.example.com/"],
        [],
        "junk",
        [5],
    ]
    asked = ask(
        Wayback(),
        lambda request: json_response(table),
        Query("example.com", True),
        Query("api.example.net", False),
        max_urls=250,
    )
    assert asked.urls == [
        "https://web.archive.org/cdx/search/cdx?url=example.com&matchType=domain&output=json&fl=original&collapse=urlkey&limit=250",
        "https://web.archive.org/cdx/search/cdx?url=api.example.net&matchType=host&output=json&fl=original&collapse=urlkey&limit=250",
    ]
    assert asked.findings.urls == {
        "http://www.example.com:80/",
        "https://www.example.com/static/app.js?v=3",
        "https://status.example.com/",
    }
    assert asked.findings.truncated is False


def test_wayback_empty_answers_and_truncation() -> None:
    assert ask(Wayback(), lambda request: json_response([])).findings.urls == set()
    assert ask(Wayback(), lambda request: httpx.Response(200, text="\n")).findings.urls == set()
    full = [["original"], *[[f"https://www.example.com/{n}"] for n in range(3)]]
    asked = ask(Wayback(), lambda request: json_response(full), max_urls=3)
    assert asked.findings.truncated is True
    assert ask(Wayback(), lambda request: json_response({"a": 1})).error.kind == "invalid_response"


# Common Crawl --------------------------------------------------------------

COLLECTIONS = [
    {
        "id": "CC-MAIN-2026-48",
        "name": "November 2026 Index",
        "cdx-api": "https://index.commoncrawl.org/CC-MAIN-2026-48-index",
    },
    {
        "id": "CC-MAIN-2026-44",
        "name": "October 2026 Index",
        "cdx-api": "https://index.commoncrawl.org/CC-MAIN-2026-44-index",
    },
]


def commoncrawl_handler(body: str, status: int = 200) -> Handler:
    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/collinfo.json":
            return json_response(COLLECTIONS)
        return httpx.Response(status, text=body)

    return handler


def test_commoncrawl_asks_the_newest_index_once_per_run() -> None:
    body = (
        '{"urlkey": "com,example)/", "timestamp": "20261101000000", "url": "https://www.example.com/"}\n'
        '{"url": "https://www.example.com/js/main.js"}\n'
        "\n"
        "not json\n"
        '{"no_url": true}\n'
    )
    asked = ask(
        CommonCrawl(),
        commoncrawl_handler(body),
        Query("example.com", True),
        Query("api.example.net", False),
        max_urls=100,
    )
    assert asked.urls == [
        "https://index.commoncrawl.org/collinfo.json",
        "https://index.commoncrawl.org/CC-MAIN-2026-48-index?url=example.com&matchType=domain&output=json&fl=url&limit=100",
        "https://index.commoncrawl.org/CC-MAIN-2026-48-index?url=api.example.net&matchType=host&output=json&fl=url&limit=100",
    ]
    assert asked.findings.urls == {
        "https://www.example.com/",
        "https://www.example.com/js/main.js",
    }


def test_commoncrawl_no_captures_and_unreadable_answers() -> None:
    none = ask(CommonCrawl(), commoncrawl_handler('{"message": "No Captures found"}', 404))
    assert none.findings.urls == set()
    broken = ask(CommonCrawl(), commoncrawl_handler("<html>overloaded</html>"))
    assert broken.error.kind == "invalid_response"

    def no_collections(request: httpx.Request) -> httpx.Response:
        return json_response([])

    assert ask(CommonCrawl(), no_collections).error.kind == "invalid_response"


def test_commoncrawl_never_follows_an_index_on_another_host() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        return json_response([{"id": "x", "cdx-api": "https://index.example.net/CC-index"}])

    asked = ask(CommonCrawl(), handler)
    assert asked.error.kind == "refused"
    assert asked.urls == ["https://index.commoncrawl.org/collinfo.json"]


# urlscan -------------------------------------------------------------------


def test_urlscan_question_and_answer() -> None:
    data = {
        "results": [
            {
                "task": {"url": "http://example.com/", "domain": "example.com"},
                "page": {"url": "https://www.example.com/", "domain": "www.example.com"},
                "_id": "0001",
                "sort": [1, "a"],
            },
            {"task": {"url": 5}, "page": "odd"},
            {"page": {"domain": "login.example.com", "url": "https://login.example.com/sso"}},
            "odd",
        ],
        "total": 3,
        "has_more": False,
    }
    asked = ask(UrlScan(), lambda request: json_response(data))
    assert asked.urls == ["https://urlscan.io/api/v1/search?q=page.domain%3Aexample.com&size=100"]
    assert "api-key" not in asked.requests[0].headers
    assert asked.findings.names == {"example.com", "www.example.com", "login.example.com"}
    assert asked.findings.urls == {
        "http://example.com/",
        "https://www.example.com/",
        "https://login.example.com/sso",
    }
    assert asked.findings.truncated is False


def test_urlscan_key_truncation_and_bad_answers() -> None:
    keyed = ask(UrlScan(), lambda request: json_response({"results": []}), key=PLACEHOLDER_KEY)
    assert keyed.requests[0].headers["api-key"] == PLACEHOLDER_KEY
    more = ask(UrlScan(), lambda request: json_response({"results": [], "has_more": True}))
    assert more.findings.truncated is True
    assert ask(UrlScan(), lambda request: json_response([])).error.kind == "invalid_response"
    assert (
        ask(UrlScan(), lambda request: json_response({"results": 3})).error.kind
        == "invalid_response"
    )


# VirusTotal ----------------------------------------------------------------


def test_virustotal_needs_a_key_and_follows_the_cursor() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.params.get("cursor") == "next-1":
            return json_response({"data": [{"id": "b.example.com", "type": "domain"}], "meta": {}})
        return json_response(
            {
                "data": [{"id": "a.example.com", "type": "domain"}, {"id": 7}, "odd"],
                "meta": {"cursor": "next-1", "count": 2},
            }
        )

    asked = ask(VirusTotal(), handler, key=PLACEHOLDER_KEY)
    assert asked.urls == [
        "https://www.virustotal.com/api/v3/domains/example.com/subdomains?limit=40",
        "https://www.virustotal.com/api/v3/domains/example.com/subdomains?limit=40&cursor=next-1",
    ]
    assert all(request.headers["x-apikey"] == PLACEHOLDER_KEY for request in asked.requests)
    assert asked.findings.names == {"a.example.com", "b.example.com"}

    without = ask(VirusTotal(), handler)
    assert without.error.kind == "refused"
    assert without.requests == []
    assert ask(VirusTotal(), lambda r: json_response([]), key="k").error.kind == "invalid_response"


# The HTTP layer every source shares ----------------------------------------


def test_one_request_a_second_per_source() -> None:
    asked = ask(CertSpotter(), certspotter_pages)
    assert asked.times == [0.0, 1.0, 2.0]
    assert asked.count == 3


def test_rate_limited_source_is_retried_once_after_the_wait_it_asks_for() -> None:
    answers = iter(
        [
            httpx.Response(429, headers={"retry-after": "7"}),
            json_response([{"name_value": "a.example.com"}]),
        ]
    )
    asked = ask(CrtSh(), lambda request: next(answers))
    assert asked.findings.names == {"a.example.com"}
    assert asked.times == [0.0, 7.0]
    (backoff,) = of_type(asked.events, "ratelimit.backoff")
    assert backoff["host"] == "crt.sh"
    assert backoff["kind"] == "source"
    assert backoff["reason"] == "rate_limited"
    assert backoff["status"] == 429
    assert backoff["retry_after"] == 7.0
    assert backoff["wait_ms"] == 7000
    assert backoff["attempt"] == 1
    assert backoff["gave_up"] is False


def test_a_source_that_keeps_failing_is_given_up_on() -> None:
    asked = ask(CrtSh(), lambda request: httpx.Response(503))
    assert asked.error.kind == "http_status"
    assert asked.error.status == 503
    assert len(asked.requests) == 2
    assert [event["gave_up"] for event in of_type(asked.events, "ratelimit.backoff")] == [
        False,
        True,
    ]
    assert 2.0 <= asked.times[1] <= 2.5


def test_a_long_retry_after_is_not_waited_for() -> None:
    asked = ask(CrtSh(), lambda request: httpx.Response(429, headers={"retry-after": "3600"}))
    assert asked.error.kind == "rate_limited"
    assert len(asked.requests) == 1
    (backoff,) = of_type(asked.events, "ratelimit.backoff")
    assert backoff["gave_up"] is True
    assert backoff["retry_after"] == 3600.0


def answering(status: int) -> Handler:
    return lambda request: httpx.Response(status)


def test_other_statuses_are_errors_without_a_retry() -> None:
    for status in (400, 401, 403, 404, 500):
        asked = ask(CrtSh(), answering(status))
        assert (asked.error.kind, asked.error.status) == ("http_status", status)
        assert len(asked.requests) == 1


def test_transport_failures_become_source_errors() -> None:
    def timeout(request: httpx.Request) -> httpx.Response:
        raise httpx.ReadTimeout("slow", request=request)

    def refused(request: httpx.Request) -> httpx.Response:
        raise httpx.ConnectError("connection refused", request=request)

    assert ask(CrtSh(), timeout).error.kind == "timeout"
    network = ask(CrtSh(), refused)
    assert network.error.kind == "network"
    assert network.error.detail == "ConnectError: connection refused"


def test_a_key_that_cannot_be_sent_is_never_quoted_in_the_error() -> None:
    # A key with a line break in it is refused by the HTTP layer, whose message
    # quotes the header. That message must not reach the events.
    bad_key = "placeholder\nX-Injected: 1"

    def quoting(request: httpx.Request) -> httpx.Response:
        raise httpx.LocalProtocolError(f"Illegal header value {bad_key!r}")

    asked = ask(CertSpotter(), quoting, key=bad_key)
    assert asked.error.kind == "network"
    assert asked.error.detail == "LocalProtocolError"
    assert "placeholder" not in json.dumps(asked.events)


def test_redirects_stay_on_the_source() -> None:
    def same_host(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/api/v1/search":
            return httpx.Response(301, headers={"location": "/api/v1/search/?q=moved"})
        return json_response({"results": []})

    followed = ask(UrlScan(), same_host)
    assert followed.urls[1] == "https://urlscan.io/api/v1/search/?q=moved"
    assert followed.findings.names == set()

    def elsewhere(request: httpx.Request) -> httpx.Response:
        return httpx.Response(302, headers={"location": "https://www.example.com/landing"})

    refused = ask(UrlScan(), elsewhere)
    assert refused.error.kind == "refused"
    assert len(refused.requests) == 1

    def downgrade(request: httpx.Request) -> httpx.Response:
        return httpx.Response(302, headers={"location": "http://urlscan.io/api/v1/search"})

    assert ask(UrlScan(), downgrade).error.kind == "refused"

    def loop(request: httpx.Request) -> httpx.Response:
        return httpx.Response(302, headers={"location": "/api/v1/search"})

    looping = ask(UrlScan(), loop)
    assert looping.error.kind == "invalid_response"
    assert len(looping.requests) == 4


def test_oversized_answers_are_refused(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr("scopemap.sources.base.MAX_RESPONSE_BYTES", 1000)
    asked = ask(CrtSh(), lambda request: httpx.Response(200, text="[" + " " * 5000 + "]"))
    assert asked.error.kind == "invalid_response"


def test_allowlist_transport_blocks_everything_else() -> None:
    reached: list[str] = []

    def handler(request: httpx.Request) -> httpx.Response:
        reached.append(str(request.url))
        return httpx.Response(200)

    async def main() -> None:
        transport = AllowlistTransport(source_hosts(), httpx.MockTransport(handler))
        async with httpx.AsyncClient(transport=transport, trust_env=False) as client:
            assert (await client.get("https://crt.sh/")).status_code == 200
            for url in (
                "https://www.example.com/",
                "http://crt.sh/",
                "https://crt.sh.example.net/",
                "https://sub.crt.sh/",
            ):
                with pytest.raises(SourceHostError):
                    await client.get(url)

    run_virtual(main())
    assert reached == ["https://crt.sh/"]


def test_each_source_has_its_own_timeout() -> None:
    timeouts = {source.name: source.timeout for source in all_sources()}
    assert timeouts == {
        "crtsh": 45.0,
        "certspotter": 30.0,
        "wayback": 45.0,
        "commoncrawl": 60.0,
        "urlscan": 30.0,
        "virustotal": 30.0,
    }

    async def slow(request: httpx.Request) -> httpx.Response:
        await asyncio.sleep(1000.0)
        return httpx.Response(200, json=[])

    seen: dict[str, Any] = {}

    def recording(request: httpx.Request) -> Any:
        seen.update(request.extensions["timeout"])
        return slow(request)

    asked = ask(CrtSh(), recording)
    assert asked.error.kind == "timeout"
    assert seen["read"] == 45.0
    assert seen["connect"] == 10.0
    # The whole exchange is cut off after three times the source's timeout.
    assert asked.times == [0.0]
