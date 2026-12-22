"""The gate: scope enforcement, programme settings, pacing and backoff for target requests."""

from __future__ import annotations

import asyncio
import gzip
import json
import zlib

import h11
import httpx
import pytest

from scopemap.errors import OutOfScopeError
from scopemap.fixtures import BodyStream, build_certificate, certificate_error, make_response
from scopemap.gate import (
    DEFAULT_USER_AGENT,
    FetchError,
    GateSettings,
    ScopeTransport,
    read_capped,
    real_transport,
)
from scopemap.ratelimit import Backoff
from scopemap.scope import SPOOFING_HEADERS, Scope, parse_scope
from scopemap.urls import split_url
from scopemap.virtualtime import run_virtual
from tests.support import Net, conformance_scope, of_type, open_gate

OK = "<html><title>ok</title></html>"


def ok(request: httpx.Request, verify: bool) -> httpx.Response:
    return make_response(200, {"content-type": "text/html"}, OK)


def test_programme_settings_are_applied_per_host() -> None:
    net = Net(ok)

    async def main() -> None:
        async with open_gate(net) as (gate, _):
            await gate.get("https://www.example.com/")
            await gate.get("https://app.example.org/")
            assert gate.requests == 2

    run_virtual(main())
    alpha, beta = net.requests
    assert alpha.headers["user-agent"] == "conformance/1.0"
    assert alpha.headers["x-research"] == "tester"
    assert alpha.headers["accept"] == "*/*"
    assert alpha.headers["accept-encoding"] == "gzip"
    # The second programme sets nothing: it gets the defaults and none of the
    # first programme's headers.
    assert beta.headers["user-agent"] == DEFAULT_USER_AGENT
    assert "x-research" not in beta.headers
    for request in net.requests:
        assert not SPOOFING_HEADERS & set(request.headers)
        assert "cookie" not in request.headers
        assert "authorization" not in request.headers
        assert request.method == "GET"


def test_user_agent_setting_wins_over_a_user_agent_header() -> None:
    scope = parse_scope(
        """
version: 1
programmes:
  - name: p
    include: ["www.example.com"]
    request:
      user_agent: "from-setting/1.0"
      headers: { "User-Agent": "from-header/1.0", "Accept": "text/html", "X-Team": "blue" }
"""
    )
    net = Net(ok)

    async def main() -> None:
        async with open_gate(net, scope=scope) as (gate, _):
            await gate.get("https://www.example.com/")

    run_virtual(main())
    headers = net.requests[0].headers
    assert headers.get_list("user-agent") == ["from-setting/1.0"]
    assert headers.get_list("accept") == ["text/html"]
    assert headers["x-team"] == "blue"


@pytest.mark.parametrize(
    "url",
    [
        "https://status.example.com/",
        "https://vpn.corp.example.com/",
        "https://example.net/",
        "https://example.com.evil.test/",
        "https://203.0.113.5/",
        "https://192.0.2.16/",
        "https://localhost/",
    ],
)
def test_out_of_scope_urls_are_never_requested(url: str) -> None:
    net = Net(ok)

    async def main() -> None:
        async with open_gate(net) as (gate, _):
            with pytest.raises(OutOfScopeError):
                await gate.get(url)
            assert gate.requests == 0

    run_virtual(main())
    assert net.requests == []


def test_other_refusals() -> None:
    net = Net(ok)

    async def main() -> None:
        async with open_gate(net) as (gate, _):
            with pytest.raises(OutOfScopeError):
                await gate.get("ftp://www.example.com/")
            userinfo = ":".join(["someone", "placeholder"])
            with pytest.raises(ValueError, match="credentials"):
                await gate.get(f"https://{userinfo}@www.example.com/")
            await gate.get("https://192.0.2.1/")
            await gate.get("https://www.example.com:8443/")

    run_virtual(main())
    assert net.urls == ["https://192.0.2.1/", "https://www.example.com:8443/"]


def test_scope_transport_is_a_second_check_below_the_gate() -> None:
    reached: list[str] = []

    def handler(request: httpx.Request) -> httpx.Response:
        reached.append(str(request.url))
        return httpx.Response(200)

    async def main() -> None:
        transport = ScopeTransport(conformance_scope(), httpx.MockTransport(handler))
        async with httpx.AsyncClient(transport=transport, trust_env=False) as client:
            assert (await client.get("https://www.example.com/")).status_code == 200
            for url in (
                "https://status.example.com/",
                "https://example.net/",
                "https://198.51.100.8/",
            ):
                with pytest.raises(OutOfScopeError):
                    await client.get(url)
            # Even a redirect followed by the client itself cannot leave scope.
            with pytest.raises(OutOfScopeError):
                await client.get("https://cdn.example.net/x.js", follow_redirects=True)

    run_virtual(main())
    assert reached == ["https://www.example.com/"]


def test_the_gate_keeps_no_cookies_and_follows_no_redirects() -> None:
    def handler(request: httpx.Request, verify: bool) -> httpx.Response:
        if request.url.path == "/login":
            headers = {"set-cookie": "session=abc; Path=/", "location": "/home"}
            return make_response(302, headers)
        return make_response(200, body=OK)

    net = Net(handler)

    async def main() -> None:
        async with open_gate(net) as (gate, _):
            first = await gate.get("https://www.example.com/login")
            assert first.status == 302
            assert first.headers["location"] == "/home"
            await gate.get("https://www.example.com/home")

    run_virtual(main())
    assert net.urls == ["https://www.example.com/login", "https://www.example.com/home"]
    assert "cookie" not in net.requests[1].headers


def test_real_transport_ignores_the_environment(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("HTTPS_PROXY", "http://proxy.example.net:3128")
    monkeypatch.setenv("ALL_PROXY", "http://proxy.example.net:3128")
    monkeypatch.setenv("SSL_CERT_FILE", "/nonexistent/bundle.pem")
    for verify in (True, False):
        transport = real_transport(verify)
        assert isinstance(transport, httpx.AsyncHTTPTransport)
        # A direct connection pool, not a proxy pool.
        assert type(transport._pool).__name__ == "AsyncConnectionPool"


def test_only_the_expected_headers_leave() -> None:
    net = Net(ok)

    async def main() -> None:
        async with open_gate(net) as (gate, _):
            await gate.get("https://app.example.org/path?q=1")

    run_virtual(main())
    assert dict(net.requests[0].headers) == {
        "host": "app.example.org",
        "user-agent": DEFAULT_USER_AGENT,
        "accept": "*/*",
        "accept-encoding": "gzip",
    }


def test_requests_to_a_host_follow_its_programme_rate() -> None:
    net = Net(ok)

    async def main() -> None:
        async with open_gate(net) as (gate, _):
            await asyncio.gather(
                *(gate.get(f"https://www.example.com/{n}") for n in range(3)),
                *(gate.get(f"https://app.example.org/{n}") for n in range(3)),
            )

    run_virtual(main())
    by_host: dict[str, list[float]] = {}
    for request, when in zip(net.requests, net.times, strict=True):
        by_host.setdefault(request.url.host, []).append(when)
    # alpha allows one request a second, beta the default of two.
    assert by_host == {"www.example.com": [0.0, 1.0, 2.0], "app.example.org": [0.0, 0.5, 1.0]}


def test_names_that_resolve_to_one_address_share_its_pace() -> None:
    net = Net(ok)
    addresses = {"a.example.org": ["192.0.2.50"], "b.example.org": ["192.0.2.50", "192.0.2.51"]}

    async def main() -> None:
        async with open_gate(net, addresses=lambda host: addresses.get(host, [])) as (gate, _):
            await asyncio.gather(
                gate.get("https://a.example.org/"),
                gate.get("https://b.example.org/"),
                gate.get("https://c.example.org/"),
            )

    run_virtual(main())
    assert dict(zip([r.url.host for r in net.requests], net.times, strict=True)) == {
        "a.example.org": 0.0,
        "c.example.org": 0.0,
        "b.example.org": 0.5,
    }


def test_programme_concurrency_is_respected() -> None:
    in_flight = 0
    peak = 0

    async def slow(request: httpx.Request, verify: bool) -> httpx.Response:
        nonlocal in_flight, peak
        in_flight += 1
        peak = max(peak, in_flight)
        await asyncio.sleep(3.0)
        in_flight -= 1
        return make_response(200, body=OK)

    net = Net(slow)

    async def main() -> None:
        async with open_gate(net) as (gate, _):
            await asyncio.gather(*(gate.get(f"https://h{n}.example.com/") for n in range(6)))

    run_virtual(main())
    # alpha: concurrency 2.
    assert peak == 2
    assert net.times == [0.0, 0.0, 3.0, 3.0, 6.0, 6.0]


def test_run_wide_concurrency_cap() -> None:
    async def slow(request: httpx.Request, verify: bool) -> httpx.Response:
        await asyncio.sleep(2.0)
        return make_response(200, body=OK)

    net = Net(slow)

    async def main() -> None:
        settings = GateSettings(concurrency=3)
        async with open_gate(net, settings=settings) as (gate, _):
            await asyncio.gather(
                *(gate.get(f"https://h{n}.example.com/") for n in range(2)),
                *(gate.get(f"https://h{n}.example.org/") for n in range(4)),
            )

    run_virtual(main())
    assert sorted(net.times) == [0.0, 0.0, 0.0, 2.0, 2.0, 2.0]


def test_rate_limited_host_is_left_alone_for_as_long_as_it_asks() -> None:
    def handler(request: httpx.Request, verify: bool) -> httpx.Response:
        if request.url.host == "busy.example.org" and len(busy) < 1:
            busy.append(1)
            return make_response(429, {"retry-after": "20"})
        return make_response(200, body=OK)

    busy: list[int] = []
    net = Net(handler)

    async def main() -> list[dict[str, object]]:
        async with open_gate(net) as (gate, events):
            results = await asyncio.gather(
                gate.get("https://busy.example.org/"),
                gate.get("https://calm.example.org/"),
                gate.get("https://calm.example.org/again"),
            )
            assert [fetched.status for fetched in results] == [200, 200, 200]
            return [dict(event) for event in of_type(events, "ratelimit.backoff")]

    (backoff,) = run_virtual(main())
    timeline = [
        (request.url.host, when) for request, when in zip(net.requests, net.times, strict=True)
    ]
    assert timeline == [
        ("busy.example.org", 0.0),
        ("calm.example.org", 0.0),
        ("calm.example.org", 0.5),
        ("busy.example.org", 20.0),
    ]
    assert backoff == {
        "t": 0,
        "event": "ratelimit.backoff",
        "host": "busy.example.org",
        "kind": "target",
        "reason": "rate_limited",
        "status": 429,
        "retry_after": 20.0,
        "wait_ms": 20000,
        "attempt": 1,
        "gave_up": False,
    }


def test_a_host_that_keeps_blocking_is_given_up_on() -> None:
    net = Net(lambda request, verify: make_response(429))

    async def main() -> list[bool]:
        async with open_gate(net) as (gate, events):
            fetched = await gate.get("https://busy.example.org/")
            assert fetched.status == 429
            assert gate.abandoned("busy.example.org")
            assert not gate.abandoned("calm.example.org")
            with pytest.raises(FetchError) as caught:
                await gate.get("https://busy.example.org/other")
            assert caught.value.kind == "backed_off"
            assert gate.requests == 3
            return [bool(event["gave_up"]) for event in of_type(events, "ratelimit.backoff")]

    assert run_virtual(main()) == [False, False, True]
    assert len(net.requests) == 3
    # Exponential waits between the three attempts: about one, then about two seconds.
    assert 1.0 <= net.times[1] - net.times[0] <= 1.25
    assert 2.0 <= net.times[2] - net.times[1] <= 2.5


def test_a_wait_longer_than_the_limit_is_not_served() -> None:
    net = Net(lambda request, verify: make_response(503, {"retry-after": "900"}))

    async def main() -> None:
        async with open_gate(net) as (gate, events):
            fetched = await gate.get("https://busy.example.org/")
            assert fetched.status == 503
            (event,) = of_type(events, "ratelimit.backoff")
            assert (event["reason"], event["retry_after"], event["gave_up"]) == (
                "unavailable",
                900.0,
                True,
            )
            assert gate.abandoned("busy.example.org")

    run_virtual(main())
    assert len(net.requests) == 1


def test_retry_after_as_a_date() -> None:
    answers = iter(
        [
            make_response(429, {"retry-after": "Tue, 22 Dec 2026 12:00:45 GMT"}),
            make_response(200, body=OK),
        ]
    )
    net = Net(lambda request, verify: next(answers))

    async def main() -> None:
        async with open_gate(net) as (gate, _):
            assert (await gate.get("https://busy.example.org/")).status == 200

    run_virtual(main())
    assert net.times == [0.0, 45.0]


def test_strikes_are_forgotten_after_a_good_answer() -> None:
    statuses = iter([429, 200, 429, 200, 429, 200])
    net = Net(lambda request, verify: make_response(next(statuses), {"retry-after": "1"}))

    async def main() -> None:
        async with open_gate(net) as (gate, events):
            for _ in range(3):
                assert (await gate.get("https://busy.example.org/")).status == 200
            assert [event["attempt"] for event in of_type(events, "ratelimit.backoff")] == [1, 1, 1]
            assert not gate.abandoned("busy.example.org")

    run_virtual(main())


def test_requests_waiting_on_a_host_stop_when_it_is_given_up_on() -> None:
    net = Net(lambda request, verify: make_response(429, {"retry-after": "600"}))

    async def main() -> list[object]:
        async with open_gate(net) as (gate, _):
            results = await asyncio.gather(
                gate.get("https://busy.example.org/a"),
                gate.get("https://busy.example.org/b"),
                gate.get("https://busy.example.org/c"),
                return_exceptions=True,
            )
            return list(results)

    first, second, third = run_virtual(main())
    assert getattr(first, "status", None) == 429
    assert isinstance(second, FetchError)
    assert isinstance(third, FetchError)
    assert len(net.requests) == 1


def test_transient_failures_are_retried_with_backoff() -> None:
    attempts = 0

    def flaky(request: httpx.Request, verify: bool) -> httpx.Response:
        nonlocal attempts
        attempts += 1
        if attempts < 3:
            raise httpx.ReadTimeout("slow", request=request)
        return make_response(200, body=OK)

    net = Net(flaky)

    async def main() -> list[tuple[object, object, object]]:
        async with open_gate(net) as (gate, events):
            assert (await gate.get("https://www.example.com/")).status == 200
            return [
                (event["reason"], event["attempt"], event["status"])
                for event in of_type(events, "ratelimit.backoff")
            ]

    assert run_virtual(main()) == [("transport_error", 1, None), ("transport_error", 2, None)]
    assert len(net.requests) == 3
    assert 1.0 <= net.times[1] <= 1.25
    assert 2.0 <= net.times[2] - net.times[1] <= 2.5


@pytest.mark.parametrize(
    ("error", "kind", "attempts"),
    [
        (httpx.ConnectError("connection refused"), "connect", 1),
        (httpx.ConnectTimeout("no route"), "timeout", 1),
        (httpx.ReadTimeout("slow"), "timeout", 3),
        (httpx.RemoteProtocolError("bad chunk"), "protocol", 3),
        (httpx.ReadError("reset"), "protocol", 3),
        (httpx.UnsupportedProtocol("odd"), "other", 1),
    ],
)
def test_failures_end_as_fetch_errors(error: Exception, kind: str, attempts: int) -> None:
    def failing(request: httpx.Request, verify: bool) -> httpx.Response:
        raise error

    net = Net(failing)

    async def main() -> None:
        async with open_gate(net) as (gate, _):
            with pytest.raises(FetchError) as caught:
                await gate.get("https://www.example.com/")
            assert caught.value.kind == kind

    run_virtual(main())
    assert len(net.requests) == attempts


def test_a_slow_answer_hits_the_overall_deadline() -> None:
    async def dripping(request: httpx.Request, verify: bool) -> httpx.Response:
        await asyncio.sleep(120.0)
        return make_response(200, body=OK)

    net = Net(dripping)

    async def main() -> float:
        async with open_gate(net) as (gate, _):
            with pytest.raises(FetchError) as caught:
                await gate.get("https://www.example.com/")
            assert caught.value.kind == "timeout"
            return asyncio.get_running_loop().time()

    assert run_virtual(main()) == 30.0
    assert len(net.requests) == 1


def tls_handler(request: httpx.Request, verify: bool) -> httpx.Response:
    if verify:
        raise certificate_error("self-signed certificate")
    der = build_certificate(
        ["self.example.com", "intranet.example.com"], subject="self.example.com"
    )
    return make_response(200, body=OK, der=der)


def test_untrusted_certificate_is_noted_and_the_request_repeated_without_verification() -> None:
    net = Net(tls_handler)

    async def main() -> None:
        async with open_gate(net) as (gate, _):
            fetched = await gate.get("https://self.example.com/")
            assert fetched.tls is not None
            assert fetched.tls.verified is False
            assert fetched.tls.verify_error == "self-signed certificate"
            assert fetched.tls.names == ("self.example.com", "intranet.example.com")
            # Later requests to that host do not try to verify again.
            await gate.get("https://self.example.com/other")
            trusted = await gate.get("http://self.example.com/")
            assert trusted.tls is None

    run_virtual(main())
    assert net.verify == [True, False, False, False]


def test_strict_tls_sends_nothing_over_an_untrusted_connection() -> None:
    net = Net(tls_handler)

    async def main() -> None:
        async with open_gate(net, settings=GateSettings(strict_tls=True)) as (gate, _):
            with pytest.raises(FetchError) as caught:
                await gate.get("https://self.example.com/")
            assert (caught.value.kind, caught.value.detail) == ("tls", "self-signed certificate")

    run_virtual(main())
    assert net.verify == [True]


def test_trusted_certificate_names_are_read() -> None:
    der = build_certificate(["www.example.com", "*.example.com"], subject="www.example.com")
    net = Net(lambda request, verify: make_response(200, body=OK, der=der))

    async def main() -> None:
        async with open_gate(net) as (gate, _):
            fetched = await gate.get("https://www.example.com/")
            assert fetched.tls is not None
            assert (fetched.tls.verified, fetched.tls.verify_error) == (True, None)
            assert fetched.tls.names == ("www.example.com", "*.example.com")

    run_virtual(main())
    assert net.verify == [True]


def test_bodies_are_cut_at_the_limit_and_reading_stops() -> None:
    big = make_response(200, body=b"<title>big</title>" + b"x" * 2_000_000, chunk_size=10_000)
    stream = big.stream
    assert isinstance(stream, BodyStream)
    net = Net(lambda request, verify: big)

    async def main() -> None:
        async with open_gate(net, settings=GateSettings(max_body=50_000)) as (gate, _):
            fetched = await gate.get("https://www.example.com/")
            assert len(fetched.body) == 50_000
            assert fetched.truncated is True
            assert fetched.body.startswith(b"<title>big</title>")

    run_virtual(main())
    assert stream.closed
    assert stream.delivered <= 70_000


def test_gzip_is_decoded_with_a_bound() -> None:
    page = b"<title>zipped</title>" + b"y" * 100_000
    bomb = gzip.compress(b"\x00" * 50_000_000, mtime=0)
    assert len(bomb) < 60_000
    bodies = {
        "/page": gzip.compress(page, mtime=0),
        "/bomb": bomb,
        "/deflate": zlib.compress(page),
        "/broken": b"\x1f\x8b" + b"not gzip at all",
        "/brotli": b"\x1b\x00\x00",
    }
    encodings = {"/deflate": "deflate", "/brotli": "br"}

    def handler(request: httpx.Request, verify: bool) -> httpx.Response:
        path = request.url.path
        headers = {"content-encoding": encodings.get(path, "gzip")}
        return make_response(200, headers, bodies[path], chunk_size=4096)

    net = Net(handler)

    async def main() -> None:
        async with open_gate(net, settings=GateSettings(max_body=200_000)) as (gate, _):
            assert (await gate.get("https://www.example.com/page")).body == page
            exploded = await gate.get("https://www.example.com/bomb")
            assert len(exploded.body) == 200_000
            assert exploded.truncated is True
            assert (await gate.get("https://www.example.com/deflate")).body == page
            assert (await gate.get("https://www.example.com/broken")).body == b""
            # An encoding the tool did not ask for is passed through untouched.
            assert (await gate.get("https://www.example.com/brotli")).body == b"\x1b\x00\x00"

    run_virtual(main())


def test_redirect_and_block_answers_are_not_read() -> None:
    answers = {
        "/moved": make_response(301, {"location": "/"}, b"m" * 10_000),
        "/busy": make_response(503, {"retry-after": "9999"}, b"b" * 10_000),
    }
    streams = [response.stream for response in answers.values()]
    net = Net(lambda request, verify: answers[request.url.path])

    async def main() -> None:
        async with open_gate(net) as (gate, _):
            assert (await gate.get("https://www.example.com/moved")).body == b""
            assert (await gate.get("https://app.example.org/busy")).body == b""

    run_virtual(main())
    for stream in streams:
        assert isinstance(stream, BodyStream)
        assert stream.delivered == 0
        assert stream.closed

    plain = make_response(200, body=b"p" * 10_000)
    plain_stream = plain.stream
    unread = Net(lambda request, verify: plain)

    async def no_body() -> None:
        async with open_gate(unread) as (gate, _):
            assert (await gate.get("https://www.example.com/", max_body=0)).body == b""

    run_virtual(no_body())
    assert isinstance(plain_stream, BodyStream)
    assert plain_stream.delivered == 0


def test_read_capped_accepts_a_body_that_is_already_in_memory() -> None:
    async def main() -> tuple[bytes, bool]:
        return await read_capped(httpx.Response(200, content=b"0123456789"), 4)

    assert run_virtual(main()) == (b"0123", True)


def test_backoff_settings_are_used() -> None:
    net = Net(lambda request, verify: make_response(429))
    settings = GateSettings(backoff=Backoff(base=10.0, factor=3.0, max_strikes=2), max_backoff=20.0)

    async def main() -> None:
        async with open_gate(net, settings=settings) as (gate, _):
            assert (await gate.get("https://busy.example.org/")).status == 429

    run_virtual(main())
    assert len(net.requests) == 2
    assert 10.0 <= net.times[1] <= 12.5


def test_an_unexpected_failure_inside_a_request_is_reported_not_raised() -> None:
    def broken(request: httpx.Request, verify: bool) -> httpx.Response:
        raise RuntimeError("something nobody planned for")

    net = Net(broken)

    async def main() -> None:
        async with open_gate(net) as (gate, _):
            with pytest.raises(FetchError) as caught:
                await gate.get("https://www.example.com/")
            assert caught.value.kind == "other"
            assert "something nobody planned for" in caught.value.detail
            # The gate is still usable for the next host.
            with pytest.raises(FetchError):
                await gate.get("https://app.example.org/")

    run_virtual(main())
    assert len(net.requests) == 2


def test_a_url_httpx_cannot_parse_is_a_fetch_error() -> None:
    net = Net(ok)

    async def main() -> None:
        async with open_gate(net) as (gate, _):
            with pytest.raises(FetchError) as caught:
                await gate.get("https://www.example.com/\x00")
            assert caught.value.kind == "other"

    run_virtual(main())
    assert net.requests == []


UNSENDABLE = (
    "version: 1\nprogrammes:\n"
    "  - name: broken\n    include: ['www.example.com']\n"
    '    request:\n      headers: { "X-Research": "handle\\r\\nX-Injected: yes" }\n'
    "  - name: fine\n    include: ['app.example.org']\n"
)


def test_a_programme_whose_header_cannot_be_sent_gets_no_request_at_all() -> None:
    scope = parse_scope(UNSENDABLE)
    assert scope.programmes[0].request.unsendable == ("X-Research",)
    assert dict(scope.programmes[0].request.headers)["X-Research"] == "handle\r\nX-Injected: yes"
    net = Net(ok)

    async def main() -> None:
        async with open_gate(net, scope=scope) as (gate, events):
            with pytest.raises(FetchError) as caught:
                await gate.get("https://www.example.com/")
            assert caught.value.kind == "protocol"
            assert "X-Research cannot be sent as written" in caught.value.detail
            # The name of the header is reported. Its value never is.
            assert "X-Injected" not in caught.value.detail
            assert "handle" not in caught.value.detail
            assert gate.requests == 0
            assert events == []
            # Another programme in the same file is not affected.
            assert (await gate.get("https://app.example.org/")).status == 200

    run_virtual(main())
    assert net.urls == ["https://app.example.org/"]


def header_scope(value: str) -> Scope:
    """A scope file whose one programme sends X-A with the given value."""
    return parse_scope(
        "version: 1\nprogrammes:\n  - name: a\n    include: ['example.com']\n"
        f"    request:\n      headers: {{ 'X-A': {json.dumps(value)} }}\n"
    )


def test_what_can_be_written_into_a_request_is_decided_before_anything_is_sent() -> None:
    # The reference accepts any string as a header value. The HTTP library
    # refuses to write a line break or a NUL into a request, but it would write
    # other control characters. The reader marks every one of them, and the
    # gate sends nothing for a programme that has one.
    def write(value: str) -> None:
        raw: list[tuple[bytes, bytes]] = [
            (b"Host", b"www.example.com"),
            (b"X-A", value.encode("utf-8")),
        ]
        h11.Request(method="GET", target="/", headers=raw)

    for value in ("line\r\nX-Injected: yes", "line\nbreak", "nul\x00byte", "form\x0cfeed"):
        with pytest.raises(h11.LocalProtocolError):
            write(value)
        assert header_scope(value).programmes[0].request.unsendable == ("X-A",)
    for value in ("bell\x07", "escape\x1b[31m", "del\x7f", "back\x08space"):
        write(value)
        assert header_scope(value).programmes[0].request.unsendable == ("X-A",)
    for value in ("tab\tinside", "caf\xe9", "plain", ""):
        write(value)
        assert header_scope(value).programmes[0].request.unsendable == ()


def test_an_error_while_writing_a_request_never_quotes_a_header() -> None:
    def quoting(request: httpx.Request, verify: bool) -> httpx.Response:
        raise httpx.LocalProtocolError("Illegal header value b'placeholder-value'")

    net = Net(quoting)

    async def main() -> None:
        async with open_gate(net) as (gate, _):
            with pytest.raises(FetchError) as caught:
                await gate.get("https://www.example.com/")
            assert caught.value.kind == "protocol"
            assert "placeholder-value" not in caught.value.detail

    run_virtual(main())
    assert len(net.requests) == 1


def test_connection_headers_the_reference_allows_are_sent_as_written() -> None:
    scope = parse_scope(
        """
version: 1
programmes:
  - name: p
    include: ["www.example.com"]
    request:
      headers: { "Expect": "100-continue", "TE": "trailers", "X-One": "a", "x-one": "b" }
"""
    )
    net = Net(ok)

    async def main() -> None:
        async with open_gate(net, scope=scope) as (gate, _):
            await gate.get("https://www.example.com/")

    run_virtual(main())
    headers = net.requests[0].headers
    assert headers["expect"] == "100-continue"
    assert headers["te"] == "trailers"
    assert headers.get_list("x-one") == ["b"]


def test_a_mapped_address_is_only_ever_requested_as_its_ipv4_address() -> None:
    net = Net(ok)

    async def main() -> None:
        async with open_gate(net) as (gate, _):
            # 192.0.2.0/28 is in scope, so the mapped spelling of 192.0.2.1 is too.
            # URLs are normalised before they reach the gate, and the normal form
            # of that host is the IPv4 address.
            parts = split_url("https://[::ffff:192.0.2.1]:8443/a")
            assert parts is not None
            assert parts.url == "https://192.0.2.1:8443/a"
            assert (await gate.get(parts.url)).status == 200
            # The gate takes hosts in their normal form only, so the mapped
            # spelling itself is never put on the wire.
            for url in ("https://[::ffff:192.0.2.1]/", "https://[::ffff:203.0.113.5]/"):
                with pytest.raises(OutOfScopeError):
                    await gate.get(url)

    run_virtual(main())
    assert net.urls == ["https://192.0.2.1:8443/a"]


def test_an_address_written_two_ways_is_paced_as_one_address() -> None:
    net = Net(ok)
    addresses = {
        "a.example.org": ["192.0.2.50"],
        "b.example.org": ["::ffff:192.0.2.50", "::FFFF:C000:232"],
        "c.example.org": ["2001:db8::50"],
        "d.example.org": ["2001:DB8:0:0::50", "not an address"],
    }

    async def main() -> None:
        async with open_gate(net, addresses=lambda host: addresses.get(host, [])) as (gate, _):
            await asyncio.gather(*(gate.get(f"https://{host}/") for host in addresses))

    run_virtual(main())
    assert dict(zip([r.url.host for r in net.requests], net.times, strict=True)) == {
        "a.example.org": 0.0,
        "c.example.org": 0.0,
        "b.example.org": 0.5,
        "d.example.org": 0.5,
    }


def test_a_value_that_is_not_ascii_is_sent_as_utf8() -> None:
    scope = parse_scope(
        "version: 1\nprogrammes:\n  - name: p\n    include: ['www.example.com']\n"
        "    request:\n      user_agent: 'r\xe9sum\xe9/1.0'\n"
        "      headers: { 'X-Research': 'caf\xe9 \N{SNOWMAN}' }\n"
    )
    assert scope.programmes[0].request.unsendable == ()
    assert len(scope.warnings) == 2
    net = Net(ok)

    async def main() -> None:
        async with open_gate(net, scope=scope) as (gate, _):
            assert (await gate.get("https://www.example.com/")).status == 200

    run_virtual(main())
    raw = {name.lower(): value for name, value in net.requests[0].headers.raw}
    assert raw[b"x-research"] == "caf\xe9 \N{SNOWMAN}".encode()
    assert raw[b"user-agent"] == "r\xe9sum\xe9/1.0".encode()
