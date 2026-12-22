"""HTTP probing: what is read from a host and how redirects are handled."""

from __future__ import annotations

import hashlib
from collections.abc import Callable
from typing import Any

import httpx
import pytest

from scopemap.favicon import favicon_mmh3
from scopemap.fixtures import build_certificate, make_response
from scopemap.gate import DEFAULT_USER_AGENT
from scopemap.probe import Prober, ProbeResult, Stopped, redirect_target
from scopemap.urls import SplitUrl
from scopemap.virtualtime import run_virtual
from tests.support import CASES, Net, conformance_scope, open_gate

ICON = b"\x00\x00\x01\x00\x01\x00" + bytes(range(200))
HOME = """<!doctype html>
<html><head>
  <meta charset="utf-8">
  <title>  Example
     Home </title>
  <link rel="icon" href="/img/icon.png">
  <script src="/static/app.js"></script>
  <script src="https://cdn.example.net/lib.js"></script>
</head><body>hello</body></html>"""

Route = Callable[[httpx.Request], httpx.Response]


def routes(table: dict[str, Any]) -> Callable[[httpx.Request, bool], httpx.Response]:
    """Serve canned answers by URL. Anything not listed refuses the connection."""

    def handler(request: httpx.Request, verify: bool) -> httpx.Response:
        answer = table.get(str(request.url))
        if answer is None:
            raise httpx.ConnectError("connection refused", request=request)
        if isinstance(answer, BaseException):
            raise answer
        if callable(answer):
            result = answer(request)
            assert isinstance(result, httpx.Response)
            return result
        assert isinstance(answer, tuple)
        return make_response(*answer)

    return handler


def redirect(location: str, status: int = 302) -> tuple[int, dict[str, str]]:
    return (status, {"location": location})


def probe_all(
    net: Net, *urls: str, max_redirects: int = 5
) -> tuple[list[ProbeResult], list[tuple[str, str]]]:
    observed: list[tuple[str, str]] = []

    async def main() -> list[ProbeResult]:
        async with open_gate(net) as (gate, _):
            prober = Prober(
                gate,
                conformance_scope(),
                observer=lambda url, source: observed.append((url, source)),
                max_redirects=max_redirects,
            )
            return [await prober.probe(url) for url in urls]

    return run_virtual(main()), observed


def test_a_page_is_read() -> None:
    der = build_certificate(["www.example.com", "*.example.com"], subject="www.example.com")

    def home(request: httpx.Request) -> httpx.Response:
        headers = {
            "content-type": "text/html; charset=utf-8",
            "server": "ExampleServer/2.4",
            "x-powered-by": "ExampleFramework 7",
            "via": "1.1 edge-3",
            "x-request-id": "abc123",
            "set-cookie": "s=1",
        }
        return make_response(200, headers, HOME, der=der)

    net = Net(
        routes(
            {
                "https://www.example.com/": home,
                "https://www.example.com/img/icon.png": (200, {"content-type": "image/png"}, ICON),
            }
        )
    )
    (result,), observed = probe_all(net, "https://www.example.com/")
    assert result.to_json() == {
        "url": "https://www.example.com/",
        "host": "www.example.com",
        "programme": "alpha",
        "status": 200,
        "final_url": "https://www.example.com/",
        "chain": [{"url": "https://www.example.com/", "status": 200}],
        "stopped": None,
        "title": "Example Home",
        "server": "ExampleServer/2.4",
        "headers": {
            "server": "ExampleServer/2.4",
            "x-powered-by": "ExampleFramework 7",
            "via": "1.1 edge-3",
        },
        "content_type": "text/html; charset=utf-8",
        "tls": {
            "verified": True,
            "verify_error": None,
            "version": "TLSv1.3",
            "subject": "www.example.com",
            "issuer": "Fixture Test CA",
            "names": ["www.example.com", "*.example.com"],
            "not_before": "2026-01-01",
            "not_after": "2027-01-01",
            "sha256": hashlib.sha256(der).hexdigest(),
        },
        "favicon": {
            "url": "https://www.example.com/img/icon.png",
            "mmh3": favicon_mmh3(ICON),
            "sha256": hashlib.sha256(ICON).hexdigest(),
            "bytes": len(ICON),
        },
        "scripts": 2,
        "error": None,
        "detail": None,
    }
    assert net.urls == ["https://www.example.com/", "https://www.example.com/img/icon.png"]
    assert observed == [
        ("https://www.example.com/static/app.js", "page"),
        ("https://cdn.example.net/lib.js", "page"),
        ("https://www.example.com/img/icon.png", "page"),
    ]


def test_favicon_falls_back_to_the_default_path_and_is_fetched_once() -> None:
    net = Net(
        routes(
            {
                "https://www.example.com/": (
                    200,
                    {"content-type": "text/html"},
                    "<title>a</title>",
                ),
                "http://www.example.com/": redirect("https://www.example.com/", 301),
                "https://www.example.com/favicon.ico": (
                    200,
                    {"content-type": "image/x-icon"},
                    ICON,
                ),
            }
        )
    )
    (secure, plain), _ = probe_all(net, "https://www.example.com/", "http://www.example.com/")
    assert secure.favicon is not None
    assert secure.favicon.url == "https://www.example.com/favicon.ico"
    assert plain.favicon == secure.favicon
    # Three requests in all: the redirect target and the icon are not asked again.
    assert net.urls == [
        "https://www.example.com/",
        "https://www.example.com/favicon.ico",
        "http://www.example.com/",
    ]
    assert [hop.status for hop in plain.chain] == [301, 200]
    assert plain.last.url == "https://www.example.com/"
    assert plain.tls is None


@pytest.mark.parametrize(
    "icon_answer",
    [
        (404, {"content-type": "text/html"}, "<title>Not found</title>"),
        (200, {"content-type": "text/html"}, "<html><title>Soft 404</title></html>"),
        (200, {"content-type": "image/x-icon"}, b""),
        (200, {}, b"<!doctype html><html></html>"),
        httpx.ConnectError("refused"),
    ],
)
def test_things_that_are_not_an_icon_are_not_hashed(icon_answer: Any) -> None:
    net = Net(
        routes(
            {
                "https://www.example.com/": (
                    200,
                    {"content-type": "text/html"},
                    "<title>a</title>",
                ),
                "https://www.example.com/favicon.ico": icon_answer,
            }
        )
    )
    (result,), _ = probe_all(net, "https://www.example.com/")
    assert result.favicon is None
    assert result.status == 200


def test_an_icon_on_a_host_out_of_scope_is_not_fetched() -> None:
    page = '<link rel="icon" href="https://cdn.example.net/icon.png"><title>a</title>'
    net = Net(
        routes(
            {
                "https://www.example.com/": (200, {"content-type": "text/html"}, page),
                "https://www.example.com/favicon.ico": (
                    200,
                    {"content-type": "image/x-icon"},
                    ICON,
                ),
            }
        )
    )
    (result,), observed = probe_all(net, "https://www.example.com/")
    assert "cdn.example.net" not in net.hosts
    assert ("https://cdn.example.net/icon.png", "page") in observed
    assert result.favicon is not None
    assert result.favicon.url == "https://www.example.com/favicon.ico"


def test_redirects_inside_scope_are_followed_hop_by_hop() -> None:
    net = Net(
        routes(
            {
                "http://example.com/": redirect("https://example.com/", 301),
                "https://example.com/": redirect("//www.example.com/start"),
                "https://www.example.com/start": redirect("home?lang=en", 307),
                "https://www.example.com/home?lang=en": (
                    200,
                    {"content-type": "text/html"},
                    "<title>Home</title>",
                ),
            }
        )
    )
    (result,), observed = probe_all(net, "http://example.com/")
    assert result.to_json()["chain"] == [
        {"url": "http://example.com/", "status": 301},
        {"url": "https://example.com/", "status": 302},
        {"url": "https://www.example.com/start", "status": 307},
        {"url": "https://www.example.com/home?lang=en", "status": 200},
    ]
    assert result.stopped is None
    assert result.last.page.title == "Home"
    assert [url for url, source in observed if source == "redirect"] == [
        "https://example.com/",
        "https://www.example.com/start",
        "https://www.example.com/home?lang=en",
    ]


@pytest.mark.parametrize("case", CASES["redirects"], ids=lambda case: case["to"])
def test_shared_redirect_cases(case: dict[str, Any]) -> None:
    net = Net(
        routes(
            {
                case["from"]: redirect(case["to"]),
                case["to"]: (200, {"content-type": "text/html"}, "<title>landed</title>"),
            }
        )
    )
    (result,), observed = probe_all(net, case["from"])
    assert (case["to"] in net.urls) is case["follow"]
    assert (case["to"], "redirect") in observed
    if case["follow"]:
        assert result.stopped is None
        assert result.last.url == case["to"]
        assert result.status == 200
    else:
        assert result.stopped is not None
        assert (result.stopped.reason, result.stopped.url) == ("out_of_scope", case["to"])
        assert result.status == 302
        assert net.urls == [case["from"]]
        assert result.favicon is None


def test_a_hop_into_another_programme_uses_that_programme_settings() -> None:
    net = Net(
        routes(
            {
                "https://www.example.com/a": redirect("https://app.example.org/b"),
                "https://app.example.org/b": (
                    200,
                    {"content-type": "text/html"},
                    "<title>b</title>",
                ),
            }
        )
    )
    (result,), _ = probe_all(net, "https://www.example.com/a")
    first, second = net.requests[:2]
    assert first.headers["x-research"] == "tester"
    assert first.headers["user-agent"] == "conformance/1.0"
    assert "x-research" not in second.headers
    assert second.headers["user-agent"] == DEFAULT_USER_AGENT
    assert result.programme == "alpha"


def test_redirect_loops_and_long_chains_end() -> None:
    table: dict[str, Any] = {
        "https://www.example.com/a": redirect("/b"),
        "https://www.example.com/b": redirect("/a"),
    }
    for n in range(20):
        table[f"https://app.example.org/{n}"] = redirect(f"/{n + 1}")
    net = Net(routes(table))
    (loop, long), _ = probe_all(net, "https://www.example.com/a", "https://app.example.org/0")
    assert loop.stopped is not None
    assert (loop.stopped.reason, loop.stopped.url) == ("loop", "https://www.example.com/a")
    assert len(loop.chain) == 2
    assert long.stopped is not None
    assert (long.stopped.reason, long.stopped.url) == ("max_redirects", "https://app.example.org/6")
    assert len(long.chain) == 6
    assert len(net.requests) == 8

    short = Net(routes(table))
    (limited,), _ = probe_all(short, "https://app.example.org/0", max_redirects=1)
    assert len(limited.chain) == 2
    assert len(short.requests) == 2


@pytest.mark.parametrize(
    ("location", "reason"),
    [
        ("ftp://files.example.com/pub", "unsupported_scheme"),
        ("javascript:alert(1)", "unsupported_scheme"),
        ("mailto:someone@example.com", "unsupported_scheme"),
        ("https://exa mple.com/", "invalid_location"),
        ("https://[bad/", "invalid_location"),
        ("https://www.example.com:99999/", "invalid_location"),
        ("https://0x7f.0.0.1/", "invalid_location"),
    ],
)
def test_locations_that_cannot_be_followed(location: str, reason: str) -> None:
    net = Net(routes({"https://www.example.com/": redirect(location)}))
    (result,), _ = probe_all(net, "https://www.example.com/")
    assert result.stopped is not None
    assert result.stopped.reason == reason
    assert len(net.requests) == 1


def test_credentials_in_a_location_are_dropped() -> None:
    userinfo = ":".join(["someone", "placeholder"])
    net = Net(
        routes(
            {
                "https://www.example.com/": redirect(f"https://{userinfo}@www.example.com/in"),
                "https://www.example.com/in": (200, {}, "ok"),
            }
        )
    )
    (result,), _ = probe_all(net, "https://www.example.com/")
    assert result.last.url == "https://www.example.com/in"
    assert all("authorization" not in request.headers for request in net.requests)
    assert all("placeholder" not in url for url in net.urls)


def test_a_redirect_without_a_location_is_a_final_answer() -> None:
    net = Net(routes({"https://www.example.com/": (302, {}, "")}))
    (result,), _ = probe_all(net, "https://www.example.com/")
    assert result.stopped is None
    assert result.status == 302
    assert len(result.chain) == 1


def test_failures_are_recorded_not_raised() -> None:
    net = Net(
        routes(
            {
                "https://www.example.com/": redirect("https://api.example.com/"),
                "https://api.example.com/": httpx.ConnectTimeout("no answer"),
            }
        )
    )
    (refused, chained), _ = probe_all(net, "http://www.example.com/", "https://www.example.com/")
    assert refused.to_json()["chain"] == [{"url": "http://www.example.com/", "status": None}]
    assert (refused.last.error, refused.status) == ("connect", None)
    assert refused.favicon is None
    assert chained.to_json()["chain"] == [
        {"url": "https://www.example.com/", "status": 302},
        {"url": "https://api.example.com/", "status": None},
    ]
    assert chained.last.error == "timeout"
    assert chained.to_json()["final_url"] == "https://api.example.com/"


def test_untrusted_text_is_cleaned_before_it_is_kept() -> None:
    page = "<title>line one\r\nline two\x00\x1b[31m " + "A" * 400 + "</title>"
    headers = {"content-type": "text/html", "server": "srv\t1.0   (x)", "x-powered-by": "P" * 500}
    net = Net(routes({"https://www.example.com/": (200, headers, page)}))
    (result,), _ = probe_all(net, "https://www.example.com/")
    title = result.last.page.title
    assert title is not None
    assert title.startswith("line one line two [31m AAAA")
    assert len(title) == 200
    assert result.last.server == "srv 1.0 (x)"
    assert len(dict(result.last.headers)["x-powered-by"]) == 200


def test_only_html_gives_a_title() -> None:
    net = Net(
        routes(
            {
                "https://www.example.com/": (
                    200,
                    {"content-type": "application/json"},
                    '{"title": "<title>not a page</title>"}',
                ),
                "https://app.example.org/": (200, {}, "<html><title>Sniffed</title></html>"),
                "https://api.example.net/": (200, {}, b"\x89PNG\r\n\x1a\n<title>no</title>"),
            }
        )
    )
    results, _ = probe_all(
        net, "https://www.example.com/", "https://app.example.org/", "https://api.example.net/"
    )
    assert [result.last.page.title for result in results] == [None, "Sniffed", None]


def test_error_pages_keep_their_title_but_get_no_icon_request() -> None:
    net = Net(
        routes(
            {
                "https://www.example.com/": (
                    403,
                    {"content-type": "text/html", "server": "edge"},
                    "<title>Access denied</title>",
                )
            }
        )
    )
    (result,), _ = probe_all(net, "https://www.example.com/")
    assert (result.status, result.last.page.title) == (403, "Access denied")
    assert net.urls == ["https://www.example.com/"]


def test_probe_refuses_targets_out_of_scope() -> None:
    net = Net(routes({}))
    for url in ("https://example.net/", "not a url", "ftp://www.example.com/"):
        with pytest.raises(ValueError, match="not a probe target"):
            probe_all(net, url)
    assert net.requests == []


def test_redirect_target_helper() -> None:
    target = redirect_target("https://www.example.com/a/b", "../c?x=1#frag")
    assert isinstance(target, SplitUrl)
    assert target.url == "https://www.example.com/c?x=1"
    padded = redirect_target("https://www.example.com/", "  /padded  ")
    assert isinstance(padded, SplitUrl)
    assert padded.url == "https://www.example.com/padded"
    assert isinstance(redirect_target("https://www.example.com/", "ftp://x.example.com/"), Stopped)
