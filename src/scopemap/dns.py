"""Active-mode DNS: resolution, wildcard detection and dangling CNAME candidates.

Lookups go to the configured recursive resolver, and only for names that are in
scope. A CNAME target outside scope is read from the answer and never looked
up on its own.
"""

from __future__ import annotations

import asyncio
import ipaddress
import random
import string
from collections.abc import Sequence
from dataclasses import dataclass
from typing import Any, Literal, Protocol

import dns.asyncresolver
import dns.exception
import dns.message
import dns.name
import dns.rdatatype
import dns.resolver
import dns.rrset

from scopemap.errors import OutOfScopeError, UsageError
from scopemap.events import EventLog
from scopemap.hostnames import parent_domains
from scopemap.ratelimit import Throttle
from scopemap.scope import Scope
from scopemap.text import clean_text

DnsStatus = Literal["ok", "nodata", "nxdomain", "servfail", "timeout", "error"]

DNS_GROUP = "dns"
_LABEL_ALPHABET = string.ascii_lowercase + string.digits


@dataclass(frozen=True, slots=True)
class DnsAnswer:
    name: str
    status: DnsStatus
    addresses: tuple[str, ...] = ()
    cname: tuple[str, ...] = ()
    detail: str | None = None


@dataclass(frozen=True, slots=True)
class Wildcard:
    domain: str
    addresses: tuple[str, ...]
    cname: tuple[str, ...]


@dataclass(frozen=True, slots=True)
class DnsRecord:
    """A resolved in-scope name with what the tool concluded about it."""

    answer: DnsAnswer
    wildcard: bool = False
    dangling: bool = False

    @property
    def name(self) -> str:
        return self.answer.name


class Resolver(Protocol):
    async def resolve(self, name: str) -> DnsAnswer:
        """Look up the A and AAAA records of a name and report the CNAME chain."""
        ...


def sort_addresses(addresses: Sequence[str]) -> tuple[str, ...]:
    def key(text: str) -> tuple[int, int]:
        address = ipaddress.ip_address(text)
        return (address.version, int(address))

    return tuple(sorted(set(addresses), key=key))


def _chain(rrsets: Sequence[dns.rrset.RRset]) -> tuple[str, ...]:
    targets: list[str] = []
    for rrset in rrsets:
        for rdata in rrset:
            targets.append(rdata.target.to_text(omit_final_dot=True).lower())
            break
    return tuple(targets)


class SystemResolver:
    """Resolver backed by dnspython and the recursive resolvers of this machine."""

    def __init__(
        self, nameservers: Sequence[str] = (), *, timeout: float = 3.0, lifetime: float = 6.0
    ) -> None:
        try:
            self._resolver = dns.asyncresolver.Resolver(configure=not nameservers)
        except dns.resolver.NoResolverConfiguration as exc:
            raise UsageError(
                "no DNS resolver is configured on this machine; pass one with --resolver"
            ) from exc
        if nameservers:
            self._resolver.nameservers = list(nameservers)
        self._resolver.timeout = timeout
        self._resolver.lifetime = lifetime

    async def resolve(self, name: str) -> DnsAnswer:
        qname = dns.name.from_text(name)
        addresses: list[str] = []
        cname: tuple[str, ...] = ()
        failure: DnsAnswer | None = None
        for rdtype in (dns.rdatatype.A, dns.rdatatype.AAAA):
            try:
                answer = await self._resolver.resolve(
                    qname, rdtype, raise_on_no_answer=False, search=False
                )
            except dns.resolver.NXDOMAIN as exc:
                return DnsAnswer(name, "nxdomain", cname=_nxdomain_chain(exc))
            except dns.resolver.LifetimeTimeout:
                failure = failure or DnsAnswer(name, "timeout")
                continue
            except dns.resolver.NoNameservers:
                failure = failure or DnsAnswer(name, "servfail")
                continue
            except (dns.exception.DNSException, OSError) as exc:
                detail = clean_text(f"{type(exc).__name__}: {exc}", 160)
                failure = failure or DnsAnswer(name, "error", detail=detail)
                continue
            cname = cname or _chain(answer.chaining_result.cnames)
            if answer.rrset is not None:
                addresses.extend(rdata.address for rdata in answer.rrset)
        if addresses:
            return DnsAnswer(name, "ok", sort_addresses(addresses), cname)
        if failure is not None:
            return failure
        return DnsAnswer(name, "nodata", cname=cname)


def _nxdomain_chain(exc: dns.resolver.NXDOMAIN) -> tuple[str, ...]:
    responses: dict[Any, Any] = exc.kwargs.get("responses", {})
    for response in responses.values():
        if not isinstance(response, dns.message.QueryMessage):
            continue
        try:
            chain = _chain(response.resolve_chaining().cnames)
        except dns.exception.DNSException:
            continue
        if chain:
            return chain
    return ()


class ScopedResolver:
    """Last line of defence for DNS: refuses any name the scope does not allow."""

    def __init__(self, scope: Scope, inner: Resolver) -> None:
        self._scope = scope
        self._inner = inner
        self.lookups = 0

    async def resolve(self, name: str) -> DnsAnswer:
        decision = self._scope.check(name)
        if not decision.in_scope or decision.host != name:
            raise OutOfScopeError(name)
        self.lookups += 1
        return await self._inner.resolve(name)


class DnsMapper:
    """Resolves in-scope names, spots wildcard domains and flags dangling CNAMEs."""

    def __init__(
        self,
        resolver: Resolver,
        scope: Scope,
        events: EventLog,
        throttle: Throttle,
        *,
        rng: random.Random,
        rate: float = 20.0,
        concurrency: int = 8,
        wildcard_probes: int = 2,
    ) -> None:
        self._scope = scope
        self._resolver = ScopedResolver(scope, resolver)
        self._events = events
        self._throttle = throttle
        self._rng = rng
        self._rate = rate
        self._concurrency = concurrency
        self._wildcard_probes = wildcard_probes
        self._wildcards: dict[str, asyncio.Future[Wildcard | None]] = {}
        self.records: dict[str, DnsRecord] = {}
        self.wildcards: dict[str, Wildcard] = {}

    @property
    def lookups(self) -> int:
        return self._resolver.lookups

    async def _ask(self, name: str) -> DnsAnswer:
        async with self._throttle.slot(
            keys=[DNS_GROUP], rate=self._rate, limits={DNS_GROUP: self._concurrency}
        ):
            return await self._resolver.resolve(name)

    async def lookup(self, name: str) -> DnsRecord:
        """Resolve one in-scope name once, and record what was learnt."""
        known = self.records.get(name)
        if known is not None:
            return known
        answer = await self._ask(name)
        wildcard = False
        if answer.status == "ok" or answer.cname:
            wildcard = await self._matches_wildcard(answer)
        dangling = answer.status == "nxdomain" and bool(answer.cname)
        record = DnsRecord(answer=answer, wildcard=wildcard, dangling=dangling)
        if name in self.records:
            return self.records[name]
        self.records[name] = record
        self._events.dns_resolved(
            name=name,
            status=answer.status,
            addresses=answer.addresses,
            cname=answer.cname,
            wildcard=wildcard,
        )
        if dangling:
            self._events.cname_candidate(name=name, cname=answer.cname)
        return record

    async def _matches_wildcard(self, answer: DnsAnswer) -> bool:
        # From the highest ancestor down, so that one wildcard near the top is
        # reported once and not again for every level below it.
        for parent in reversed(parent_domains(answer.name)):
            wildcard = await self._wildcard_of(parent)
            if wildcard is None:
                continue
            if set(answer.addresses) & set(wildcard.addresses):
                return True
            if answer.cname and wildcard.cname and answer.cname[-1] == wildcard.cname[-1]:
                return True
        return False

    async def _wildcard_of(self, domain: str) -> Wildcard | None:
        pending = self._wildcards.get(domain)
        if pending is None:
            pending = asyncio.ensure_future(self._detect_wildcard(domain))
            self._wildcards[domain] = pending
        return await asyncio.shield(pending)

    async def _detect_wildcard(self, domain: str) -> Wildcard | None:
        addresses: list[str] = []
        cname: tuple[str, ...] = ()
        answered = False
        for _ in range(self._wildcard_probes):
            label = "".join(self._rng.choices(_LABEL_ALPHABET, k=16))
            probe = f"{label}.{domain}"
            if not self._scope.check(probe).in_scope:
                return None
            answer = await self._ask(probe)
            if answer.status == "ok" or answer.cname:
                answered = True
                addresses.extend(answer.addresses)
                cname = cname or answer.cname
        if not answered:
            return None
        wildcard = Wildcard(domain, sort_addresses(addresses), cname)
        self.wildcards[domain] = wildcard
        self._events.dns_wildcard(domain=domain, addresses=wildcard.addresses, cname=cname)
        return wildcard
