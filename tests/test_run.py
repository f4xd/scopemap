"""Whole runs on the fixture world: what is sent, to whom, and what comes out."""

from __future__ import annotations

import asyncio
import itertools
from typing import Any

import httpx
import pytest

from scopemap.errors import OutOfScopeError
from scopemap.fixtures import FixtureWorld
from scopemap.gate import DEFAULT_USER_AGENT
from scopemap.runner import RunConfig, Runner, fixture_network
from scopemap.scope import SPOOFING_HEADERS, load_scope, parse_scope
from scopemap.sources import SOURCE_NAMES, source_hosts
from scopemap.sources.base import USER_AGENT
from scopemap.sources.crtsh import CrtSh
from scopemap.virtualtime import run_virtual
from tests.support import EXAMPLE_SCOPE, FIXTURES, NOW, STARTED, new_events, run_example

SCOPE = load_scope(EXAMPLE_SCOPE)
OUT_OF_SCOPE = {
    "status.example.com",
    "vpn.corp.example.com",
    "old.example.org",
    "cdn.example.net",
    "sso.example.net",
    "shop.vendor.example",
    "api.edge.example.net",
}
PASSIVE_NAMES = {
    "example.com",
    "www.example.com",
    "api.example.com",
    "dev.example.com",
    "ci.dev.example.com",
    "shop.example.com",
    "mail.example.com",
    "legacy.example.com",
    "cdn.example.com",
    "busy.example.com",
    "login.example.com",
    "app.example.org",
    "www.example.org",
    "api.example.net",
}


# Passive mode ---------------------------------------------------------------


def test_passive_mode_sends_nothing_to_targets() -> None:
    ran = run_example(active=False)
    # Asserted on the transport: every request went to a passive source.
    assert ran.world.sent
    assert ran.world.hosts_contacted() <= source_hosts()
    assert ran.world.hosts_contacted() == {
        "crt.sh",
        "api.certspotter.com",
        "web.archive.org",
        "index.commoncrawl.org",
        "urlscan.io",
    }
    for request in ran.world.sent:
        assert not SCOPE.check(request.host).in_scope
        assert request.url.startswith("https://")
    # No DNS lookup at all: resolving a name would already touch the target.
    assert ran.world.lookups == []
    assert ran.world.unmatched == []

    summary = ran.snapshot.run.summary
    assert summary["mode"] == "passive"
    assert summary["status"] == "complete"
    assert summary["target_requests"] == 0
    assert summary["dns_lookups"] == 0
    assert summary["probed"] == 0
    assert summary["source_requests"] == len(ran.world.sent) == 16
    assert not ran.snapshot.dns
    assert not ran.snapshot.http
    kinds = {event["event"] for event in ran.events}
    assert not {name for name in kinds if name.startswith(("dns.", "http.", "cname."))}
    assert ran.events[0]["mode"] == "passive"


def test_passive_findings() -> None:
    ran = run_example(active=False)
    in_scope = {row.name for row in ran.snapshot.names_in_scope()}
    assert in_scope == PASSIVE_NAMES
    untouched = {row.name: row.skipped for row in ran.snapshot.not_touched()}
    assert untouched == {
        "status.example.com": "excluded",
        "vpn.corp.example.com": "excluded",
        "old.example.org": "excluded",
    }
    by_name = {row.name: row for row in ran.snapshot.names}
    assert by_name["www.example.com"].sources == (
        "urlscan",
        "crtsh",
        "wayback",
        "certspotter",
        "commoncrawl",
    )
    assert by_name["example.com"].sources[0] == "scope"
    assert by_name["api.example.net"].programme == "second-programme"
    assert by_name["www.example.com"].programme == "example-programme"
    assert ran.snapshot.js_urls() == [
        "https://api.example.net/v1/client.js",
        "https://app.example.org/assets/main.js",
        "https://dev.example.com/build/bundle.js",
        "https://www.example.com/static/app.js",
        "https://www.example.com/static/vendor.js?v=3",
    ]
    urls = {row.url: row for row in ran.snapshot.urls}
    assert urls["http://www.example.com/"].sources == ("wayback",)
    assert urls["https://status.example.com/"].in_scope is False
    assert urls["http://old.example.org/login"].in_scope is False
    # An address from a certificate's e-mail field is not a host and is dropped.
    assert not any("@" in row.name for row in ran.snapshot.names)


def test_what_each_source_is_asked() -> None:
    ran = run_example(active=False)
    asked = [
        (event["source"], event["query"], event["subdomains"]) for event in ran.of("source.start")
    ]
    assert sorted(asked) == sorted(
        [
            ("crtsh", "example.com", True),
            ("crtsh", "example.org", True),
            ("certspotter", "example.com", True),
            ("certspotter", "example.org", True),
            ("wayback", "example.com", True),
            ("wayback", "example.org", True),
            ("wayback", "api.example.net", False),
            ("commoncrawl", "example.com", True),
            ("commoncrawl", "example.org", True),
            ("commoncrawl", "api.example.net", False),
            ("urlscan", "example.com", True),
            ("urlscan", "example.org", True),
            ("urlscan", "api.example.net", False),
        ]
    )
    assert all(event["authenticated"] is False for event in ran.of("source.start"))
    assert [(e["source"], e["reason"]) for e in ran.of("source.skipped")] == [
        ("virustotal", "no_api_key")
    ]
    for request in ran.world.sent:
        assert request.headers["user-agent"] == USER_AGENT
        # Programme headers are for the programme's own hosts, never for third parties.
        assert "x-research" not in request.headers
        assert "example-researcher" not in request.headers["user-agent"]


def test_a_failing_source_is_reported_and_the_run_goes_on() -> None:
    ran = run_example(active=False)
    (error,) = ran.of("source.error")
    assert (error["source"], error["query"], error["error"]) == (
        "urlscan",
        "example.org",
        "timeout",
    )
    # The same source is still asked its next question, and the others are unaffected.
    results = {(event["source"], event["query"]) for event in ran.of("source.result")}
    assert ("urlscan", "api.example.net") in results
    assert len(results) == 12
    rows = {(row.source, row.query): row for row in ran.snapshot.sources}
    assert rows[("urlscan", "example.org")].status == "error"
    assert rows[("crtsh", "example.com")].names == 9
    assert rows[("wayback", "example.com")].urls == 7
    assert rows[("virustotal", "")].status == "skipped"
    assert ran.snapshot.run.summary["sources_failed"] == 1
    assert ran.snapshot.run.summary["sources_ok"] == 12


def test_a_source_that_fails_twice_in_a_row_is_left_alone() -> None:
    world = FixtureWorld.load(FIXTURES)
    scope = parse_scope(
        """
version: 1
programmes:
  - name: many
    include: ["*.a.example", "*.b.example", "*.c.example", "*.d.example"]
"""
    )
    ran = run_example(active=False, world=world, scope=scope, sources=("crtsh",))
    # No fixture exists for these questions, so every request fails to connect.
    assert [event["query"] for event in ran.of("source.error")] == ["a.example", "b.example"]
    assert len(world.sent) == 2
    assert ran.snapshot.run.summary["status"] == "complete"


def test_a_source_that_breaks_unexpectedly_does_not_stop_the_run(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    async def broken(self: CrtSh, query: Any, http: Any) -> Any:
        raise RuntimeError("bug in the source")

    monkeypatch.setattr(CrtSh, "fetch", broken)
    ran = run_example(active=False)
    internal = [event for event in ran.of("source.error") if event["error"] == "internal"]
    assert [(event["source"], event["detail"]) for event in internal] == [
        ("crtsh", "RuntimeError"),
        ("crtsh", "RuntimeError"),
    ]
    assert ("wayback", "example.com") in {
        (e["source"], e["query"]) for e in ran.of("source.result")
    }
    assert ran.snapshot.run.summary["status"] == "complete"


def test_source_selection() -> None:
    ran = run_example(active=False, sources=("wayback",))
    assert ran.world.hosts_contacted() == {"web.archive.org"}
    assert {event["source"] for event in ran.of("source.start")} == {"wayback"}
    none = run_example(active=False, sources=())
    assert none.world.sent == []
    assert {row.name for row in none.snapshot.names} == {"example.com", "api.example.net"}


def test_api_keys_come_from_the_environment_mapping_and_are_never_recorded() -> None:
    world = FixtureWorld.load(FIXTURES)
    secret = "placeholder-key-for-this-test"

    async def main() -> list[Any]:
        events, seen = new_events()
        network = fixture_network(world)
        keyed = type(network)(
            source_transport=network.source_transport,
            target_transport=network.target_transport,
            resolver=network.resolver,
            environ={"CERTSPOTTER_API_KEY": f"  {secret}  ", "URLSCAN_API_KEY": "   "},
        )
        runner = Runner(
            SCOPE,
            RunConfig(sources=("certspotter", "urlscan"), seed=1),
            keyed,
            events,
            run_id=None,
            started_at=STARTED,
            wall_now=lambda: NOW,
        )
        snapshot = await runner.run()
        return [seen, snapshot]

    events, snapshot = run_virtual(main())
    certspotter = [request for request in world.sent if request.host == "api.certspotter.com"]
    assert certspotter
    assert all(request.headers["authorization"] == f"Bearer {secret}" for request in certspotter)
    assert all("api-key" not in r.headers for r in world.sent if r.host == "urlscan.io")
    authenticated = {
        event["source"]: event["authenticated"]
        for event in events
        if event["event"] == "source.start"
    }
    assert authenticated == {"certspotter": True, "urlscan": False}
    assert secret not in repr(events)
    assert secret not in repr(snapshot)
    assert all(secret not in request.url for request in world.sent)


def test_the_fixture_network_never_reads_keys() -> None:
    assert fixture_network(FixtureWorld()).environ == {}


# Active mode ----------------------------------------------------------------


def test_active_mode_is_stated_and_only_touches_hosts_in_scope() -> None:
    ran = run_example(active=True)
    assert ran.events[0]["event"] == "run.start"
    assert ran.events[0]["mode"] == "active"
    assert ran.snapshot.run.mode == "active"
    assert ran.world.unmatched == []

    targets = [request for request in ran.world.sent if request.host not in source_hosts()]
    assert targets
    for request in targets:
        assert SCOPE.check(request.host).in_scope, request.url
        assert request.method == "GET"
        assert not SPOOFING_HEADERS & set(request.headers)
        assert "cookie" not in request.headers
    assert not OUT_OF_SCOPE & ran.world.hosts_contacted()
    for name in ran.world.lookups:
        assert SCOPE.check(name).in_scope, name
    assert not OUT_OF_SCOPE & set(ran.world.lookups)
    assert ran.snapshot.run.summary["target_requests"] == len(targets) == 35
    assert ran.snapshot.run.summary["dns_lookups"] == len(ran.world.lookups) == 21


def test_out_of_scope_names_are_recorded_as_seen_not_touched() -> None:
    ran = run_example(active=True)
    untouched = {row.name: (row.skipped, row.sources) for row in ran.snapshot.not_touched()}
    assert untouched == {
        "status.example.com": ("excluded", ("crtsh", "wayback")),
        "vpn.corp.example.com": ("excluded", ("crtsh",)),
        "old.example.org": ("excluded", ("crtsh", "wayback")),
        "cdn.example.net": ("not_listed", ("page",)),
        "sso.example.net": ("not_listed", ("redirect",)),
        "db.example.com": ("depth_limit", ("tls-cert",)),
    }
    skipped = {event["name"]: event["reason"] for event in ran.of("name.skipped")}
    assert skipped == {name: reason for name, (reason, _) in untouched.items()}
    found = {event["name"]: event["in_scope"] for event in ran.of("name.found")}
    assert found["status.example.com"] is False
    assert found["sso.example.net"] is False
    assert found["www.example.com"] is True
    assert len(found) == len(ran.snapshot.names) == 21
    summary = ran.snapshot.run.summary
    assert (summary["names_in_scope"], summary["names_out_of_scope"], summary["not_touched"]) == (
        16,
        5,
        6,
    )


def test_programme_settings_reach_every_target_request() -> None:
    ran = run_example(active=True)
    first = [r for r in ran.world.sent if r.host.endswith("example.com")]
    second = [r for r in ran.world.sent if r.host.endswith(("example.org", "api.example.net"))]
    assert first
    assert second
    for request in first:
        assert request.headers["user-agent"] == "example-researcher/1.0 (+security@example.org)"
        assert request.headers["x-research"] == "example-handle"
    for request in second:
        assert request.headers["user-agent"] == DEFAULT_USER_AGENT
        assert "x-research" not in request.headers


def test_no_host_is_asked_faster_than_its_programme_allows() -> None:
    ran = run_example(active=True)
    by_host: dict[str, list[float]] = {}
    for request in ran.world.sent:
        if request.host not in source_hosts():
            by_host.setdefault(request.host, []).append(request.time)
    assert len(by_host) == 12
    for host, times in by_host.items():
        for earlier, later in itertools.pairwise(times):
            assert later - earlier >= 0.5 - 1e-9, host
    # Two names on one address are paced as one host.
    shared = sorted(by_host["dev.example.com"] + by_host["ci.dev.example.com"])
    assert all(later - earlier >= 0.5 - 1e-9 for earlier, later in itertools.pairwise(shared))
    # Passive sources get one request a second each.
    for source in ("crt.sh", "web.archive.org", "urlscan.io"):
        times = [request.time for request in ran.world.sent if request.host == source]
        assert all(later - earlier >= 1.0 - 1e-9 for earlier, later in itertools.pairwise(times))


def test_dns_results_wildcards_and_candidates() -> None:
    ran = run_example(active=True)
    dns = {row.name: row for row in ran.snapshot.dns}
    assert dns["www.example.com"].addresses == ("192.0.2.10", "2001:db8::10")
    assert dns["api.example.com"].cname == ("api.edge.example.net",)
    assert dns["mail.example.com"].status == "nodata"
    assert dns["legacy.example.com"].status == "nxdomain"
    assert dns["legacy.example.com"].dangling is False
    assert "db.example.com" not in dns

    assert [row.domain for row in ran.snapshot.wildcards] == ["dev.example.com"]
    assert dns["ci.dev.example.com"].wildcard is True
    assert dns["dev.example.com"].wildcard is False
    assert [(e["domain"], e["addresses"]) for e in ran.of("dns.wildcard")] == [
        ("dev.example.com", ["192.0.2.30"])
    ]

    assert [row.name for row in ran.snapshot.candidates()] == ["shop.example.com"]
    (candidate,) = ran.of("cname.candidate")
    assert candidate["name"] == "shop.example.com"
    assert candidate["target"] == "shop.vendor.example"
    assert candidate["review"] == "manual"
    # A candidate is only ever reported: nothing is sent to it or to its target.
    assert "shop.example.com" not in ran.world.hosts_contacted()
    assert "shop.vendor.example" not in ran.world.lookups


def test_probe_results() -> None:
    ran = run_example(active=True)
    probes = {probe["url"]: probe for probe in ran.snapshot.http}
    assert len(probes) == 24

    home = probes["https://www.example.com/"]
    assert (home["status"], home["title"], home["server"]) == (
        200,
        "Example Shop: home",
        "ExampleServer/2.4",
    )
    assert home["headers"] == {"server": "ExampleServer/2.4", "x-powered-by": "ExampleFramework 7"}
    assert home["tls"]["names"] == ["www.example.com", "example.com"]
    assert home["tls"]["verified"] is True
    assert home["favicon"]["url"] == "https://www.example.com/favicon.png"
    assert home["scripts"] == 3

    apex = probes["http://example.com/"]
    assert [(hop["url"], hop["status"]) for hop in apex["chain"]] == [
        ("http://example.com/", 301),
        ("https://example.com/", 301),
        ("https://www.example.com/", 200),
    ]
    assert apex["tls"] is None
    assert apex["favicon"] == home["favicon"]

    login = probes["https://login.example.com/"]
    assert login["status"] == 302
    assert login["stopped"] == {
        "reason": "out_of_scope",
        "url": "https://sso.example.net/auth?client=example-shop",
    }

    intranet = probes["https://intranet.example.com/"]
    assert intranet["title"] == "Intranet sign-in"
    assert intranet["tls"]["verified"] is False
    assert intranet["tls"]["verify_error"] == "self-signed certificate"
    assert intranet["tls"]["names"] == ["intranet.example.com", "db.example.com"]

    assert probes["https://api.example.com/"]["status"] == 401
    assert probes["http://api.example.com/"]["error"] == "connect"
    assert probes["http://busy.example.com/"]["error"] == "timeout"
    assert probes["https://api.example.net/"]["programme"] == "second-programme"
    # Each URL is requested once, however many probes pass through it.
    sent = [request.url for request in ran.world.sent]
    assert sent.count("https://www.example.com/") == 1
    assert sent.count("https://www.example.com/favicon.png") == 1


def test_rate_limited_and_unavailable_hosts() -> None:
    ran = run_example(active=True)
    backoffs = [
        (e["host"], e["kind"], e["reason"], e["gave_up"]) for e in ran.of("ratelimit.backoff")
    ]
    assert backoffs == [
        ("api.certspotter.com", "source", "rate_limited", False),
        ("www.example.org", "target", "unavailable", False),
        ("busy.example.com", "target", "rate_limited", False),
        ("www.example.org", "target", "unavailable", False),
        ("www.example.org", "target", "unavailable", True),
    ]
    probes = {probe["url"]: probe for probe in ran.snapshot.http}
    # busy.example.com asked for three seconds, got them, and then answered.
    assert probes["https://busy.example.com/"]["status"] == 200
    busy = [r.time for r in ran.world.sent if r.url == "https://busy.example.com/"]
    assert len(busy) == 2
    assert busy[1] - busy[0] >= 3.0
    # www.example.org kept answering 503: three attempts, then nothing more.
    assert probes["https://www.example.org/"]["status"] == 503
    assert probes["http://www.example.org/"]["error"] == "backed_off"
    assert [r.url for r in ran.world.sent if r.host == "www.example.org"] == [
        "https://www.example.org/"
    ] * 3
    assert len(ran.snapshot.backoffs) == ran.snapshot.run.summary["backoffs"] == 5
    assert ran.snapshot.backoffs[-1].gave_up is True
    assert ran.snapshot.backoffs[-1].wait_ms == 0


def test_names_learnt_while_probing_are_followed_up_to_the_depth_limit() -> None:
    default = run_example(active=True)
    assert "intranet.example.com" in default.world.lookups
    assert "db.example.com" not in default.world.lookups

    shallow = run_example(active=True, depth=0)
    assert "intranet.example.com" not in shallow.world.lookups
    untouched = {row.name: row.skipped for row in shallow.snapshot.not_touched()}
    assert untouched["intranet.example.com"] == "depth_limit"

    deep = run_example(active=True, depth=2)
    assert "db.example.com" in deep.world.lookups
    assert all(row.skipped != "depth_limit" for row in deep.snapshot.names)


def test_strict_tls_sends_nothing_over_an_untrusted_connection() -> None:
    ran = run_example(active=True, strict_tls=True)
    probes = {probe["url"]: probe for probe in ran.snapshot.http}
    intranet = probes["https://intranet.example.com/"]
    assert (intranet["error"], intranet["detail"]) == ("tls", "self-signed certificate")
    assert intranet["status"] is None
    attempts = [r for r in ran.world.sent if r.url == "https://intranet.example.com/"]
    assert [request.verify for request in attempts] == [True]
    # Without the certificate, the name in it is never learnt.
    assert "db.example.com" not in {row.name for row in ran.snapshot.names}


def test_extra_names_are_checked_like_any_other() -> None:
    ran = run_example(
        active=True,
        sources=(),
        extra_names=("WWW.Example.com.", "evil.example.net", "not a name", "vpn.corp.example.com"),
    )
    names = {row.name: row for row in ran.snapshot.names}
    assert names["www.example.com"].sources[0] == "names-file"
    assert names["evil.example.net"].skipped == "not_listed"
    assert names["vpn.corp.example.com"].skipped == "excluded"
    assert "www.example.com" in ran.world.lookups
    assert not {"evil.example.net", "vpn.corp.example.com"} & set(ran.world.lookups)
    assert not {"evil.example.net", "vpn.corp.example.com"} & ran.world.hosts_contacted()


def test_listed_addresses_are_probed_without_dns_and_ranges_are_not_swept() -> None:
    scope = parse_scope(
        """
version: 1
programmes:
  - name: addresses
    include: ["192.0.2.77", "2001:db8::7", "198.51.100.0/24"]
"""
    )
    world = FixtureWorld(
        http={
            "https://192.0.2.77/": [
                {"body": "<title>By address</title>", "headers": {"content-type": "text/html"}}
            ],
            "http://192.0.2.77/": [{"status": 301, "headers": {"location": "https://192.0.2.77/"}}],
            "https://192.0.2.77/favicon.ico": [{"status": 404}],
            "https://[2001:db8::7]/": [{"status": 204}],
            "https://[2001:db8::7]/favicon.ico": [{"status": 404}],
            "http://[2001:db8::7]/": [{"error": "connect"}],
        }
    )
    ran = run_example(active=True, world=world, scope=scope)
    assert world.lookups == []
    assert world.unmatched == []
    assert world.hosts_contacted() == {"192.0.2.77", "2001:db8::7"}
    probes = {probe["url"]: probe["status"] for probe in ran.snapshot.http}
    assert probes == {
        "https://192.0.2.77/": 200,
        "http://192.0.2.77/": 200,
        "https://[2001:db8::7]/": 204,
        "http://[2001:db8::7]/": None,
    }
    assert not any(request.host.startswith("198.51.100.") for request in world.sent)


def test_a_redirect_to_an_address_is_judged_by_the_address_rules() -> None:
    scope = parse_scope(
        """
version: 1
programmes:
  - name: p
    include: ["www.example.com", "192.0.2.0/28"]
"""
    )
    world = FixtureWorld(
        dns={"www.example.com": {"a": ["192.0.2.3"]}},
        http={
            "https://www.example.com/": [
                {"status": 302, "headers": {"location": "https://192.0.2.5/in"}}
            ],
            "https://192.0.2.5/in": [
                {"status": 302, "headers": {"location": "https://192.0.2.99/out"}}
            ],
            "http://www.example.com/": [{"error": "connect"}],
        },
    )
    ran = run_example(active=True, world=world, scope=scope, depth=0)
    (probe,) = [p for p in ran.snapshot.http if p["url"] == "https://www.example.com/"]
    assert [hop["url"] for hop in probe["chain"]] == [
        "https://www.example.com/",
        "https://192.0.2.5/in",
    ]
    assert probe["stopped"] == {"reason": "out_of_scope", "url": "https://192.0.2.99/out"}
    assert "192.0.2.99" not in world.hosts_contacted()
    assert {row.name: row.skipped for row in ran.snapshot.not_touched()} == {
        "192.0.2.99": "not_listed",
        "192.0.2.5": "depth_limit",
    }


def test_names_that_only_point_at_local_addresses_are_left_alone() -> None:
    dns = {
        "www.example.com": {"a": ["192.0.2.10"]},
        "localdev.example.com": {"a": ["127.0.0.1"]},
        "router.example.com": {"a": ["192.168.1.1"]},
        "metadata.example.com": {"a": ["169.254.169.254"]},
        "internal.example.com": {"a": ["10.20.30.40"], "aaaa": ["fd00::40"]},
        "mixed.example.com": {"a": ["10.20.30.41", "192.0.2.41"]},
        "v6local.example.com": {"aaaa": ["::1"]},
    }
    answers = {"body": "<title>hello</title>", "headers": {"content-type": "text/html"}}
    http: dict[str, list[dict[str, Any]]] = {}
    for name in dns:
        http[f"https://{name}/"] = [answers]
        http[f"http://{name}/"] = [{"error": "connect"}]
        http[f"https://{name}/favicon.ico"] = [{"status": 404}]
    scope = parse_scope("version: 1\nprogrammes:\n  - name: p\n    include: ['*.example.com']\n")
    world = FixtureWorld(http, dns)
    ran = run_example(active=True, world=world, scope=scope, sources=(), extra_names=tuple(dns))
    # Every name was looked up, but only the ones with a public address were sent anything.
    assert set(dns) <= set(world.lookups)
    assert world.hosts_contacted() == {"www.example.com", "mixed.example.com"}
    untouched = {row.name: row.skipped for row in ran.snapshot.not_touched()}
    assert untouched == {
        "localdev.example.com": "local_address",
        "router.example.com": "local_address",
        "metadata.example.com": "local_address",
        "internal.example.com": "local_address",
        "v6local.example.com": "local_address",
    }
    skipped = {event["name"]: event["reason"] for event in ran.of("name.skipped")}
    assert skipped == untouched
    assert {row.name: row.addresses for row in ran.snapshot.dns}["router.example.com"] == (
        "192.168.1.1",
    )
    assert ran.snapshot.run.summary["not_touched"] == 5

    # Listing the address in the scope file is how to say it is the target.
    listed = parse_scope(
        "version: 1\nprogrammes:\n  - name: p\n"
        "    include: ['*.example.com', '10.20.0.0/16', '127.0.0.0/8']\n"
    )
    again = FixtureWorld(http, dns)
    allowed = run_example(
        active=True, world=again, scope=listed, sources=(), extra_names=tuple(dns)
    )
    assert again.hosts_contacted() == {
        "www.example.com",
        "mixed.example.com",
        "internal.example.com",
        "localdev.example.com",
    }
    assert {row.name for row in allowed.snapshot.not_touched()} == {
        "router.example.com",
        "metadata.example.com",
        "v6local.example.com",
    }


def test_a_redirect_or_icon_on_a_local_or_unresolved_name_is_not_requested() -> None:
    page = {"content-type": "text/html"}
    dns: dict[str, dict[str, Any]] = {
        "www.example.com": {"a": ["192.0.2.10"]},
        "gone.example.com": {"a": ["192.0.2.11"]},
        "icons.example.com": {"a": ["192.0.2.12"]},
        "next.example.com": {"a": ["192.0.2.13"]},
        "localdev.example.com": {"a": ["127.0.0.1"]},
        "printer.example.com": {"a": ["192.168.1.20"]},
    }
    http: dict[str, list[dict[str, Any]]] = {
        # A public page that sends visitors to a name on this machine.
        "https://www.example.com/": [
            {"status": 302, "headers": {"location": "http://localdev.example.com:8080/admin"}}
        ],
        "http://www.example.com/": [{"error": "connect"}],
        # One that sends them to a name that does not exist.
        "https://gone.example.com/": [
            {"status": 301, "headers": {"location": "https://nowhere.example.com/"}}
        ],
        "http://gone.example.com/": [{"error": "connect"}],
        # One whose icon lives on a printer in somebody's office.
        "https://icons.example.com/": [
            {
                "headers": page,
                "body": '<link rel="icon" href="https://printer.example.com/i.png"><title>i</title>',
            }
        ],
        "http://icons.example.com/": [{"error": "connect"}],
        "https://icons.example.com/favicon.ico": [{"body_base64": "AAECAw=="}],
        # And one that redirects to an ordinary name, which is looked up first.
        "https://next.example.com/": [
            {"status": 302, "headers": {"location": "https://late.example.com/"}}
        ],
        "http://next.example.com/": [{"error": "connect"}],
        "https://late.example.com/": [{"headers": page, "body": "<title>late</title>"}],
        "https://late.example.com/favicon.ico": [{"status": 404}],
        "http://late.example.com/": [{"error": "connect"}],
    }
    dns["late.example.com"] = {"a": ["192.0.2.14"]}
    scope = parse_scope("version: 1\nprogrammes:\n  - name: p\n    include: ['*.example.com']\n")
    world = FixtureWorld(http, dns)
    seeds = ("www.example.com", "gone.example.com", "icons.example.com", "next.example.com")
    ran = run_example(active=True, world=world, scope=scope, sources=(), extra_names=seeds)
    assert world.unmatched == []
    probes = {probe["url"]: probe for probe in ran.snapshot.http}

    local = probes["https://www.example.com/"]
    assert local["stopped"] == {
        "reason": "local_address",
        "url": "http://localdev.example.com:8080/admin",
    }
    assert [hop["url"] for hop in local["chain"]] == ["https://www.example.com/"]
    missing = probes["https://gone.example.com/"]
    assert missing["stopped"] == {"reason": "not_resolved", "url": "https://nowhere.example.com/"}
    icons = probes["https://icons.example.com/"]
    assert icons["favicon"]["url"] == "https://icons.example.com/favicon.ico"
    followed = probes["https://next.example.com/"]
    assert followed["stopped"] is None
    assert [hop["url"] for hop in followed["chain"]] == [
        "https://next.example.com/",
        "https://late.example.com/",
    ]

    # The names were looked up before anything could be sent, and nothing was sent
    # to the ones that turned out to be local or missing.
    for name in ("localdev.example.com", "nowhere.example.com", "printer.example.com"):
        assert name in world.lookups
        assert name not in world.hosts_contacted()
    assert world.lookups.index("late.example.com") < len(world.lookups)
    untouched = {row.name: row.skipped for row in ran.snapshot.not_touched()}
    assert untouched == {
        "localdev.example.com": "local_address",
        "printer.example.com": "local_address",
    }
    lookups = {event["name"]: event["status"] for event in ran.of("dns.resolved")}
    assert lookups["nowhere.example.com"] == "nxdomain"
    assert lookups["late.example.com"] == "ok"


def test_a_programme_with_a_header_that_cannot_be_sent_is_mapped_without_requests() -> None:
    scope = parse_scope(
        "version: 1\nprogrammes:\n"
        "  - name: broken\n    include: ['www.example.com']\n"
        '    request:\n      headers: { "X-Research": "handle\\r\\nX-Injected: yes" }\n'
        "  - name: fine\n    include: ['app.example.org']\n"
    )
    world = FixtureWorld(
        http={
            "https://app.example.org/": [{"body": "<title>fine</title>"}],
            "https://app.example.org/favicon.ico": [{"status": 404}],
            "http://app.example.org/": [{"error": "connect"}],
        },
        dns={"www.example.com": {"a": ["192.0.2.10"]}, "app.example.org": {"a": ["192.0.2.20"]}},
    )
    ran = run_example(active=True, world=world, scope=scope, sources=())
    assert world.unmatched == []
    # The file loads, as the shared reference says it must, and says what is wrong with it.
    (warning,) = ran.events[1]["warnings"]
    assert "the value of 'X-Research' contains a control character and cannot be sent" in warning
    # Nothing is sent to the programme that needs the header. The other one is mapped as usual.
    assert world.hosts_contacted() == {"app.example.org"}
    probes = {probe["url"]: probe for probe in ran.snapshot.http}
    for url in ("https://www.example.com/", "http://www.example.com/"):
        assert probes[url]["status"] is None
        assert probes[url]["error"] == "protocol"
        assert "X-Research cannot be sent as written" in probes[url]["detail"]
    assert probes["https://app.example.org/"]["status"] == 200
    assert ran.snapshot.run.summary["target_requests"] == 3
    # The header's value is in no event and in no stored row.
    assert "X-Injected" not in repr(ran.events)
    assert "X-Injected" not in repr(ran.snapshot)


# Cross-cutting --------------------------------------------------------------


def test_event_order_and_clock() -> None:
    ran = run_example(active=True)
    assert [ran.events[0]["event"], ran.events[1]["event"]] == ["run.start", "scope.loaded"]
    assert ran.events[-1]["event"] == "run.summary"
    times = [event["t"] for event in ran.events]
    assert times == sorted(times)
    assert all("ts" not in event for event in ran.events)
    assert ran.events[-1]["duration_ms"] == times[-1]
    programme = ran.events[1]["programmes"][0]
    assert programme["header_names"] == ["X-Research"]
    assert "example-handle" not in repr(ran.events)


def test_runs_are_reproducible() -> None:
    first = run_example(active=True)
    again = run_example(active=True)
    assert first.events == again.events
    assert first.snapshot == again.snapshot
    other_seed = run_example(active=True, seed=8)
    assert [e["t"] for e in other_seed.events] != [e["t"] for e in first.events]

    # Another seed changes the jitter, and so the timing, but not what is found.
    def found(ran: Any) -> dict[str, tuple[bool, list[str]]]:
        return {row.name: (row.in_scope, sorted(row.sources)) for row in ran.snapshot.names}

    assert found(other_seed) == found(first)
    assert other_seed.snapshot.http == first.snapshot.http
    assert other_seed.snapshot.dns == first.snapshot.dns


def test_an_interrupted_run_keeps_what_it_found_and_sends_nothing_more() -> None:
    world = FixtureWorld.load(FIXTURES)

    async def main() -> tuple[Runner, list[Any]]:
        events, seen = new_events()
        runner = Runner(
            SCOPE,
            RunConfig(active=True, seed=7),
            fixture_network(world),
            events,
            run_id=4,
            started_at=STARTED,
            wall_now=lambda: NOW,
        )
        task = asyncio.create_task(runner.run())
        await asyncio.sleep(7.6)
        task.cancel()
        with pytest.raises(asyncio.CancelledError):
            await task
        # Nothing is left running: on the same loop, with time passing, not
        # one more request or lookup goes out.
        sent, lookups = len(world.sent), len(world.lookups)
        await asyncio.sleep(300.0)
        assert (len(world.sent), len(world.lookups)) == (sent, lookups)
        assert len(asyncio.all_tasks()) == 1
        return runner, seen

    runner, events = run_virtual(main())
    snapshot = runner.snapshot
    assert snapshot is not None
    assert snapshot.run.status == "interrupted"
    assert snapshot.run.id == 4
    assert events[-1]["event"] == "run.summary"
    assert events[-1]["status"] == "interrupted"
    assert 0 < len(snapshot.http) < 24
    assert len(snapshot.names_in_scope()) >= 14


def test_a_bug_that_reaches_out_of_scope_stops_the_run(monkeypatch: pytest.MonkeyPatch) -> None:
    # If some future change asked the gate for a host out of scope, the run
    # must stop with an error rather than carry on.
    from scopemap import probe

    async def careless(self: probe.Prober, url: str) -> Any:
        return await self._gate.get("https://status.example.com/")

    monkeypatch.setattr(probe.Prober, "probe", careless)
    world = FixtureWorld.load(FIXTURES)
    with pytest.raises(OutOfScopeError):
        run_example(active=True, world=world)
    assert "status.example.com" not in world.hosts_contacted()


def test_default_configuration() -> None:
    config = RunConfig()
    assert config.active is False
    assert config.sources == SOURCE_NAMES
    assert config.depth == 1
    assert config.concurrency == 8
    assert isinstance(fixture_network(FixtureWorld()).source_transport(), httpx.AsyncBaseTransport)
