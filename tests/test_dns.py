"""DNS: the dnspython adapter, wildcard detection and dangling CNAME candidates."""

from __future__ import annotations

import random
from typing import Any

import dns.asyncresolver
import dns.exception
import dns.message
import dns.name
import dns.rdataclass
import dns.rdatatype
import dns.resolver
import pytest

from scopemap.dns import DnsAnswer, DnsMapper, ScopedResolver, SystemResolver, sort_addresses
from scopemap.errors import OutOfScopeError
from scopemap.fixtures import FixtureWorld
from scopemap.ratelimit import Throttle
from scopemap.virtualtime import run_virtual
from tests.support import conformance_scope, new_events, of_type

# dnspython's exception constructors carry no type hints.
NxDomain: Any = dns.resolver.NXDOMAIN
LifetimeTimeout: Any = dns.resolver.LifetimeTimeout
NoNameservers: Any = dns.resolver.NoNameservers
FormError: Any = dns.exception.FormError


def response(question: str, rdtype: str, answer_lines: str = "", rcode: str = "NOERROR") -> Any:
    text = (
        f"id 1\nopcode QUERY\nrcode {rcode}\nflags QR RD RA\n;QUESTION\n{question}. IN {rdtype}\n"
    )
    if answer_lines:
        text += ";ANSWER\n" + answer_lines
    return dns.message.from_text(text)


def answer(question: str, rdtype: str, answer_lines: str = "") -> dns.resolver.Answer:
    message = response(question, rdtype, answer_lines)
    return dns.resolver.Answer(
        dns.name.from_text(question), dns.rdatatype.from_text(rdtype), dns.rdataclass.IN, message
    )


def nxdomain(question: str, answer_lines: str = "") -> Any:
    qname = dns.name.from_text(question)
    message = response(question, "A", answer_lines, rcode="NXDOMAIN")
    return NxDomain(qnames=[qname], responses={qname: message})


class CannedDns:
    """Replaces dnspython's network call with canned answers and records the questions."""

    def __init__(self, monkeypatch: pytest.MonkeyPatch, table: dict[tuple[str, str], Any]) -> None:
        self.table = table
        self.asked: list[tuple[str, str, dict[str, Any]]] = []
        canned = self

        async def resolve(
            self: Any, qname: Any, rdtype: Any = "A", *args: Any, **kwargs: Any
        ) -> dns.resolver.Answer:
            assert isinstance(qname, dns.name.Name)
            assert qname.is_absolute()
            kind = dns.rdatatype.to_text(rdtype)
            name = qname.to_text(omit_final_dot=True)
            canned.asked.append((name, kind, kwargs))
            result = canned.table[(name, kind)]
            if isinstance(result, BaseException):
                raise result
            assert isinstance(result, dns.resolver.Answer)
            return result

        monkeypatch.setattr(dns.asyncresolver.Resolver, "resolve", resolve)


def system_resolve(name: str) -> DnsAnswer:
    return run_virtual(SystemResolver(["192.0.2.53"]).resolve(name))


def test_adapter_reads_addresses_and_the_cname_chain(monkeypatch: pytest.MonkeyPatch) -> None:
    lines = (
        "www.example.com. 300 IN CNAME edge.example.net.\n"
        "edge.example.net. 300 IN CNAME pop7.edge.example.net.\n"
    )
    canned = CannedDns(
        monkeypatch,
        {
            ("www.example.com", "A"): answer(
                "www.example.com",
                "A",
                lines
                + "pop7.edge.example.net. 60 IN A 192.0.2.11\n"
                + "pop7.edge.example.net. 60 IN A 192.0.2.10\n",
            ),
            ("www.example.com", "AAAA"): answer(
                "www.example.com",
                "AAAA",
                lines + "pop7.edge.example.net. 60 IN AAAA 2001:db8::10\n",
            ),
        },
    )
    result = system_resolve("www.example.com")
    assert result == DnsAnswer(
        "www.example.com",
        "ok",
        ("192.0.2.10", "192.0.2.11", "2001:db8::10"),
        ("edge.example.net", "pop7.edge.example.net"),
    )
    assert [(name, kind) for name, kind, _ in canned.asked] == [
        ("www.example.com", "A"),
        ("www.example.com", "AAAA"),
    ]
    # The search list of the machine must never be applied to a target name.
    assert all(kwargs["search"] is False for _, _, kwargs in canned.asked)
    assert all(kwargs["raise_on_no_answer"] is False for _, _, kwargs in canned.asked)


def test_adapter_reports_a_dangling_chain_on_nxdomain(monkeypatch: pytest.MonkeyPatch) -> None:
    canned = CannedDns(
        monkeypatch,
        {
            ("shop.example.com", "A"): nxdomain(
                "shop.example.com", "shop.example.com. 300 IN CNAME Gone.Vendor.Example.\n"
            ),
        },
    )
    assert system_resolve("shop.example.com") == DnsAnswer(
        "shop.example.com", "nxdomain", (), ("gone.vendor.example",)
    )
    assert len(canned.asked) == 1


def test_adapter_statuses(monkeypatch: pytest.MonkeyPatch) -> None:
    CannedDns(
        monkeypatch,
        {
            ("none.example.com", "A"): nxdomain("none.example.com"),
            ("empty.example.com", "A"): answer("empty.example.com", "A"),
            ("empty.example.com", "AAAA"): answer("empty.example.com", "AAAA"),
            ("slow.example.com", "A"): LifetimeTimeout(timeout=6.0, errors=[]),
            ("slow.example.com", "AAAA"): LifetimeTimeout(timeout=6.0, errors=[]),
            ("lame.example.com", "A"): NoNameservers(
                request=dns.message.make_query("lame.example.com.", "A"), errors=[]
            ),
            ("lame.example.com", "AAAA"): NoNameservers(
                request=dns.message.make_query("lame.example.com.", "A"), errors=[]
            ),
            ("odd.example.com", "A"): FormError("bad"),
            ("odd.example.com", "AAAA"): OSError("network is unreachable"),
            ("half.example.com", "A"): answer(
                "half.example.com", "A", "half.example.com. 60 IN A 192.0.2.20\n"
            ),
            ("half.example.com", "AAAA"): LifetimeTimeout(timeout=6.0, errors=[]),
            ("v6.example.com", "A"): answer("v6.example.com", "A"),
            ("v6.example.com", "AAAA"): answer(
                "v6.example.com", "AAAA", "v6.example.com. 60 IN AAAA 2001:db8::6\n"
            ),
        },
    )
    assert system_resolve("none.example.com") == DnsAnswer("none.example.com", "nxdomain")
    assert system_resolve("empty.example.com") == DnsAnswer("empty.example.com", "nodata")
    assert system_resolve("slow.example.com").status == "timeout"
    assert system_resolve("lame.example.com").status == "servfail"
    odd = system_resolve("odd.example.com")
    assert odd.status == "error"
    assert odd.detail is not None
    assert odd.detail.startswith("FormError")
    assert system_resolve("half.example.com") == DnsAnswer(
        "half.example.com", "ok", ("192.0.2.20",)
    )
    assert system_resolve("v6.example.com") == DnsAnswer("v6.example.com", "ok", ("2001:db8::6",))


def test_sort_addresses() -> None:
    mixed = ["2001:db8::2", "192.0.2.10", "192.0.2.9", "2001:db8::1", "192.0.2.10"]
    assert sort_addresses(mixed) == ("192.0.2.9", "192.0.2.10", "2001:db8::1", "2001:db8::2")


def test_scoped_resolver_refuses_names_outside_scope() -> None:
    world = FixtureWorld(dns={"www.example.com": {"a": ["192.0.2.10"]}})
    resolver = ScopedResolver(conformance_scope(), world.resolver())

    async def main() -> None:
        assert (await resolver.resolve("www.example.com")).status == "ok"
        for name in (
            "status.example.com",
            "vpn.corp.example.com",
            "example.net",
            "WWW.example.com",
        ):
            with pytest.raises(OutOfScopeError):
                await resolver.resolve(name)

    run_virtual(main())
    assert world.lookups == ["www.example.com"]
    assert resolver.lookups == 1


WILDCARD_WORLD: dict[str, dict[str, Any]] = {
    "www.example.com": {"a": ["192.0.2.10"]},
    "*.wild.example.com": {"a": ["192.0.2.99", "192.0.2.98"]},
    "real.wild.example.com": {"a": ["192.0.2.50"]},
    "*.cdn.example.com": {"cname": ["lb.example.net"], "a": ["198.51.100.30"]},
    "asset.cdn.example.com": {"cname": ["lb.example.net"], "a": ["198.51.100.31"]},
    "shop.example.com": {"cname": ["shop.vendor.example"], "status": "nxdomain"},
    "old.example.com": {"cname": ["a.example.net", "b.example.net"], "status": "nxdomain"},
    "mail.example.com": {"status": "nodata"},
    "alias.example.com": {"cname": ["www.example.com"], "a": ["192.0.2.10"]},
}


def mapped(names: list[str], world: FixtureWorld) -> tuple[DnsMapper, list[Any]]:
    async def main() -> tuple[DnsMapper, list[Any]]:
        events, seen = new_events()
        mapper = DnsMapper(
            world.resolver(),
            conformance_scope(),
            events,
            Throttle(jitter=0.0),
            rng=random.Random(3),
        )
        for name in names:
            await mapper.lookup(name)
        return mapper, seen

    return run_virtual(main())


def test_wildcard_domains_are_detected_and_matches_flagged() -> None:
    world = FixtureWorld(dns=WILDCARD_WORLD)
    mapper, events = mapped(
        [
            "www.example.com",
            "anything.wild.example.com",
            "deep.er.wild.example.com",
            "real.wild.example.com",
            "asset.cdn.example.com",
        ],
        world,
    )
    assert mapper.records["www.example.com"].wildcard is False
    assert mapper.records["anything.wild.example.com"].wildcard is True
    assert mapper.records["deep.er.wild.example.com"].wildcard is True
    # Same zone, but its own record with its own address: not a wildcard match.
    assert mapper.records["real.wild.example.com"].wildcard is False
    # Different address, same CNAME target as the wildcard: still a match.
    assert mapper.records["asset.cdn.example.com"].wildcard is True

    wildcard_events = {event["domain"]: event for event in of_type(events, "dns.wildcard")}
    # er.wild.example.com answers for any name too, but only because of the
    # wildcard above it, which is the one that is reported.
    assert set(wildcard_events) == {"wild.example.com", "cdn.example.com"}
    assert wildcard_events["wild.example.com"]["addresses"] == ["192.0.2.98", "192.0.2.99"]
    assert wildcard_events["cdn.example.com"]["cname"] == ["lb.example.net"]
    assert set(mapper.wildcards) == set(wildcard_events)
    flagged = {event["name"] for event in of_type(events, "dns.resolved") if event["wildcard"]}
    assert flagged == {
        "anything.wild.example.com",
        "deep.er.wild.example.com",
        "asset.cdn.example.com",
    }


def test_each_parent_is_probed_once_with_throwaway_names() -> None:
    world = FixtureWorld(dns=WILDCARD_WORLD)
    names = [f"h{n}.wild.example.com" for n in range(6)]
    mapper, events = mapped(names, world)
    probes = [name for name in world.lookups if name not in names]
    # Two random labels under wild.example.com and two under example.com.
    assert len(probes) == 4
    assert sorted(probe.split(".", 1)[1] for probe in probes) == [
        "example.com",
        "example.com",
        "wild.example.com",
        "wild.example.com",
    ]
    assert all(len(probe.split(".", 1)[0]) == 16 for probe in probes)
    assert len(set(probes)) == 4
    assert len(of_type(events, "dns.wildcard")) == 1
    assert mapper.lookups == len(world.lookups) == 10


def test_wildcard_probes_stay_in_scope() -> None:
    # *.corp.example.com is excluded: a name next to it must not make the tool
    # look up a random name under corp.example.com.
    world = FixtureWorld(dns={"corp.example.com": {"a": ["192.0.2.60"]}})
    mapped(["corp.example.com"], world)
    assert all(not name.endswith(".corp.example.com") for name in world.lookups)
    # api.example.net is in scope as an exact name only: no probe is possible.
    other = FixtureWorld(dns={"api.example.net": {"a": ["192.0.2.61"]}})
    mapped(["api.example.net"], other)
    assert other.lookups == ["api.example.net"]


def test_dangling_cname_is_flagged_for_manual_review() -> None:
    world = FixtureWorld(dns=WILDCARD_WORLD)
    mapper, events = mapped(
        [
            "shop.example.com",
            "old.example.com",
            "mail.example.com",
            "alias.example.com",
            "gone.example.com",
        ],
        world,
    )
    assert mapper.records["shop.example.com"].dangling is True
    assert mapper.records["old.example.com"].dangling is True
    assert mapper.records["mail.example.com"].dangling is False
    assert mapper.records["alias.example.com"].dangling is False
    assert mapper.records["gone.example.com"].dangling is False
    assert mapper.records["gone.example.com"].answer.status == "nxdomain"
    candidates = of_type(events, "cname.candidate")
    assert [
        (event["name"], event["cname"], event["target"], event["reason"], event["review"])
        for event in candidates
    ] == [
        (
            "shop.example.com",
            ["shop.vendor.example"],
            "shop.vendor.example",
            "target_nxdomain",
            "manual",
        ),
        (
            "old.example.com",
            ["a.example.net", "b.example.net"],
            "b.example.net",
            "target_nxdomain",
            "manual",
        ),
    ]
    # The target of the chain is read from the answer. It is never looked up.
    assert "shop.vendor.example" not in world.lookups
    assert "b.example.net" not in world.lookups


def test_lookups_are_cached_and_paced() -> None:
    world = FixtureWorld(dns={"www.example.com": {"a": ["192.0.2.10"]}})

    async def main() -> float:
        import asyncio

        events, _ = new_events()
        mapper = DnsMapper(
            world.resolver(),
            conformance_scope(),
            events,
            Throttle(jitter=0.0),
            rng=random.Random(1),
            rate=4.0,
        )
        first = await mapper.lookup("www.example.com")
        again = await mapper.lookup("www.example.com")
        assert first is again
        return asyncio.get_running_loop().time()

    elapsed = run_virtual(main())
    # One name and two wildcard probes at four lookups a second.
    assert len(world.lookups) == 3
    assert elapsed == 0.5


def test_a_name_asked_about_twice_at_once_is_looked_up_once() -> None:
    world = FixtureWorld(dns={"www.example.com": {"a": ["192.0.2.10"], "delay_ms": 500}})

    async def main() -> list[Any]:
        import asyncio

        events, seen = new_events()
        mapper = DnsMapper(
            world.resolver(),
            conformance_scope(),
            events,
            Throttle(jitter=0.0),
            rng=random.Random(1),
        )
        records = await asyncio.gather(*(mapper.lookup("www.example.com") for _ in range(4)))
        assert all(record is records[0] for record in records)
        return seen

    events = run_virtual(main())
    assert world.lookups.count("www.example.com") == 1
    assert len(of_type(events, "dns.resolved")) == 1
