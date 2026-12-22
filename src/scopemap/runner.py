"""One run, start to finish: passive sources first, then active mapping if asked for."""

from __future__ import annotations

import asyncio
import random
from collections.abc import Callable, Mapping
from dataclasses import dataclass, field
from datetime import datetime
from typing import Any

import httpx

from scopemap._meta import VERSION
from scopemap.dns import DnsMapper, Resolver, SystemResolver
from scopemap.events import EventLog
from scopemap.fixtures import FixtureWorld
from scopemap.gate import Gate, GateSettings, TransportFactory, real_transport
from scopemap.hostnames import is_local_address, parse_host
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
from scopemap.probe import Prober, ProbeResult
from scopemap.ratelimit import Backoff, Throttle
from scopemap.scope import Root, Scope
from scopemap.sources import (
    SOURCE_NAMES,
    AllowlistTransport,
    Query,
    Source,
    SourceError,
    SourceHttp,
    all_sources,
    source_hosts,
)
from scopemap.urls import split_url

WORKERS = 32
MAX_SOURCE_FAILURES = 2


@dataclass(frozen=True, slots=True)
class RunConfig:
    active: bool = False
    sources: tuple[str, ...] = SOURCE_NAMES
    extra_names: tuple[str, ...] = ()
    depth: int = 1
    max_urls: int = 5000
    concurrency: int = 8
    timeout: float = 10.0
    retries: int = 2
    max_backoff: float = 60.0
    strict_tls: bool = False
    dns_rate: float = 20.0
    seed: int | None = None


@dataclass(frozen=True, slots=True)
class Network:
    """Where requests really go. Fixtures replace all of it in tests and with --fixtures."""

    source_transport: Callable[[], httpx.AsyncBaseTransport]
    target_transport: TransportFactory
    resolver: Callable[[], Resolver]
    environ: Mapping[str, str] = field(default_factory=dict)


def real_network(
    environ: Mapping[str, str], nameservers: tuple[str, ...] = (), *, active: bool = False
) -> Network:
    """The real network. For an active run the resolver is set up now, so that a
    machine without one is reported before anything else happens."""
    if active:
        resolver = SystemResolver(nameservers)
        return Network(
            source_transport=lambda: real_transport(True),
            target_transport=real_transport,
            resolver=lambda: resolver,
            environ=environ,
        )
    return Network(
        source_transport=lambda: real_transport(True),
        target_transport=real_transport,
        resolver=lambda: SystemResolver(nameservers),
        environ=environ,
    )


def fixture_network(world: FixtureWorld) -> Network:
    """A network made of recorded answers. API keys are never read in this mode."""
    return Network(
        source_transport=world.transport,
        target_transport=world.transport,
        resolver=world.resolver,
    )


@dataclass(slots=True)
class _Name:
    name: str
    in_scope: bool
    programme: str | None
    skipped: str | None
    sources: list[str]


@dataclass(slots=True)
class _Url:
    url: str
    host: str
    in_scope: bool
    programme: str | None
    kind: str
    sources: list[str]


class Inventory:
    """Every name and URL seen in a run, each judged against the scope exactly once."""

    def __init__(self, scope: Scope, events: EventLog) -> None:
        self._scope = scope
        self._events = events
        self.names: dict[str, _Name] = {}
        self.urls: dict[str, _Url] = {}

    def add_name(self, raw: str, source: str) -> _Name | None:
        """Record a candidate name. Returns None for anything that is not a host."""
        text = raw.strip().lower()
        while text.startswith("*."):
            text = text[2:]
        if not text or "@" in text:
            return None
        decision = self._scope.check(text)
        if decision.host is None:
            return None
        entry = self.names.get(decision.host)
        if entry is not None:
            if source not in entry.sources:
                entry.sources.append(source)
            return entry
        skipped = None if decision.in_scope else decision.reason
        entry = _Name(decision.host, decision.in_scope, decision.programme_name, skipped, [source])
        self.names[decision.host] = entry
        self._events.name_found(
            name=entry.name, in_scope=entry.in_scope, programme=entry.programme, source=source
        )
        if skipped is not None:
            self._events.name_skipped(name=entry.name, reason=skipped, source=source)
        return entry

    def add_url(self, raw: str, source: str) -> None:
        """Record a URL and the host it is on."""
        parts = split_url(raw)
        if parts is None:
            return
        name = self.add_name(parts.host, source)
        if name is None:
            return
        entry = self.urls.get(parts.url)
        if entry is not None:
            if source not in entry.sources:
                entry.sources.append(source)
            return
        kind = "js" if parts.is_javascript else "other"
        self.urls[parts.url] = _Url(
            parts.url, name.name, name.in_scope, name.programme, kind, [source]
        )

    def leave_untouched(self, name: str, reason: str) -> None:
        entry = self.names[name]
        if entry.skipped is None:
            entry.skipped = reason
            self._events.name_skipped(name=name, reason=reason, source=entry.sources[0])


class Runner:
    def __init__(
        self,
        scope: Scope,
        config: RunConfig,
        network: Network,
        events: EventLog,
        *,
        run_id: int | None,
        started_at: str,
        wall_now: Callable[[], datetime],
    ) -> None:
        self._scope = scope
        self._config = config
        self._network = network
        self._events = events
        self._run_id = run_id
        self._started_at = started_at
        self._wall_now = wall_now
        self._rng = random.Random(config.seed)
        self._throttle = Throttle(rng=self._rng)
        self._inventory = Inventory(scope, events)
        self._source_rows: list[SourceRow] = []
        self._source_https: list[SourceHttp] = []
        self._backoffs: list[BackoffRow] = []
        self._source_transport: httpx.AsyncBaseTransport | None = None
        self._dns: DnsMapper | None = None
        self._gate: Gate | None = None
        self._probes: dict[str, ProbeResult] = {}
        self._addresses: dict[str, tuple[str, ...]] = {}
        self.snapshot: Snapshot | None = None
        events.subscribe(self._on_event)

    def _on_event(self, event: Mapping[str, Any]) -> None:
        if event["event"] == "ratelimit.backoff":
            self._backoffs.append(
                BackoffRow(
                    host=event["host"],
                    kind=event["kind"],
                    reason=event["reason"],
                    status=event["status"],
                    wait_ms=event["wait_ms"],
                    attempt=event["attempt"],
                    gave_up=event["gave_up"],
                )
            )

    @property
    def mode(self) -> str:
        return "active" if self._config.active else "passive"

    async def run(self) -> Snapshot:
        """Run to the end. The snapshot is also kept on the runner if this is interrupted."""
        self._events.run_start(
            mode="active" if self._config.active else "passive", run=self._run_id
        )
        self._events.scope_loaded(self._scope)
        status = "failed"
        try:
            for host in self._scope.seed_hosts():
                self._inventory.add_name(host, "scope")
            for name in self._config.extra_names:
                self._inventory.add_name(name, "names-file")
            await self._passive()
            if self._config.active:
                await self._active()
            status = "complete"
        except asyncio.CancelledError:
            status = "interrupted"
            raise
        finally:
            await self._close()
            summary = self._summary(status)
            self._events.run_summary(summary)
            self.snapshot = self._build_snapshot(status, summary)
        return self.snapshot

    async def _close(self) -> None:
        if self._gate is not None:
            await self._gate.aclose()
        if self._source_transport is not None:
            await self._source_transport.aclose()

    # Passive phase -------------------------------------------------------

    def _key(self, source: Source) -> str | None:
        if source.key_env is None:
            return None
        return self._network.environ.get(source.key_env, "").strip() or None

    async def _passive(self) -> None:
        roots = self._scope.roots()
        selected = [source for source in all_sources() if source.name in self._config.sources]
        if not selected or not roots:
            return
        transport = AllowlistTransport(source_hosts(), self._network.source_transport())
        self._source_transport = transport
        jobs = []
        for source in selected:
            key = self._key(source)
            if source.key_required and key is None:
                self._events.source_skipped(source=source.name, reason="no_api_key")
                self._source_rows.append(SourceRow(source.name, "", "skipped", error="no_api_key"))
                continue
            http = SourceHttp(
                source,
                transport,
                self._throttle,
                self._events,
                key=key,
                max_urls=self._config.max_urls,
                rng=self._rng,
                wall_now=self._wall_now,
            )
            self._source_https.append(http)
            jobs.append(self._ask(source, http, roots))
        await _gather(jobs)

    async def _ask(self, source: Source, http: SourceHttp, roots: list[Root]) -> None:
        failures = 0
        for root in roots:
            if source.subdomains_only and not root.subdomains:
                continue
            if failures >= MAX_SOURCE_FAILURES:
                # A source that fails twice in a row is left alone for the rest of the run.
                break
            before = http.requests
            self._events.source_start(
                source=source.name,
                query=root.domain,
                subdomains=root.subdomains,
                authenticated=http.key is not None,
            )
            try:
                findings = await source.fetch(Query(root.domain, root.subdomains), http)
            except SourceError as exc:
                failures += 1
                self._source_failed(source, root, http.requests - before, exc.kind, exc)
                continue
            except Exception as exc:
                failures += 1
                error = SourceError("internal", type(exc).__name__)
                self._source_failed(source, root, http.requests - before, "internal", error)
                continue
            failures = 0
            names: set[str] = set()
            for candidate in sorted(findings.names):
                entry = self._inventory.add_name(candidate, source.name)
                if entry is not None:
                    names.add(entry.name)
            urls: set[str] = set()
            for candidate in sorted(findings.urls):
                parts = split_url(candidate)
                if parts is not None:
                    urls.add(parts.url)
                    self._inventory.add_url(candidate, source.name)
            requests = http.requests - before
            self._events.source_result(
                source=source.name,
                query=root.domain,
                names=len(names),
                urls=len(urls),
                requests=requests,
                truncated=findings.truncated,
            )
            self._source_rows.append(
                SourceRow(
                    source.name,
                    root.domain,
                    "ok",
                    len(names),
                    len(urls),
                    requests,
                    findings.truncated,
                )
            )

    def _source_failed(
        self, source: Source, root: Root, requests: int, kind: str, error: SourceError
    ) -> None:
        self._events.source_error(
            source=source.name,
            query=root.domain,
            error=kind,
            status=error.status,
            detail=error.detail,
        )
        self._source_rows.append(
            SourceRow(
                source.name,
                root.domain,
                "error",
                requests=requests,
                error=kind,
                detail=error.detail,
            )
        )

    # Active phase --------------------------------------------------------

    async def _active(self) -> None:
        self._dns = DnsMapper(
            self._network.resolver(),
            self._scope,
            self._events,
            self._throttle,
            rng=self._rng,
            rate=self._config.dns_rate,
        )
        self._gate = Gate(
            self._scope,
            self._network.target_transport,
            self._throttle,
            self._events,
            settings=GateSettings(
                timeout=self._config.timeout,
                connect_timeout=min(5.0, self._config.timeout),
                total_timeout=self._config.timeout * 3,
                concurrency=self._config.concurrency,
                strict_tls=self._config.strict_tls,
                backoff=Backoff(retries=self._config.retries),
                max_backoff=self._config.max_backoff,
            ),
            rng=self._rng,
            wall_now=self._wall_now,
            addresses=lambda host: self._addresses.get(host, ()),
        )
        dns = self._dns
        prober = Prober(
            self._gate,
            self._scope,
            observer=self._inventory.add_url,
            clearance=lambda host: self._clearance(host, dns),
        )
        done: set[str] = set()
        for _ in range(self._config.depth + 1):
            batch = sorted(
                name
                for name, entry in self._inventory.names.items()
                if entry.in_scope and name not in done
            )
            if not batch:
                break
            done.update(batch)
            todo = iter(batch)

            async def worker(todo: Any = todo) -> None:
                for name in todo:
                    await self._map(name, dns, prober)

            await _gather([worker() for _ in range(min(WORKERS, len(batch)))])
        # Names first seen in the last round were found too late to be mapped.
        for name, entry in sorted(self._inventory.names.items()):
            if entry.in_scope and name not in done:
                self._inventory.leave_untouched(name, "depth_limit")

    async def _clearance(self, host: str, dns: DnsMapper) -> str | None:
        """Why nothing may be sent to an in-scope host, or None when requests may go.

        A name must have been looked up and must have an address that is not
        local, unless a local address it points at is itself in scope. A listed
        address needs no lookup.
        """
        if parse_host(host).ip is not None:
            self._addresses[host] = (host,)
            return None
        record = await dns.lookup(host)
        if record.answer.status != "ok":
            return "not_resolved"
        if not self._reachable(record.answer.addresses):
            return "local_address"
        self._addresses[host] = record.answer.addresses
        return None

    async def _map(self, name: str, dns: DnsMapper, prober: Prober) -> None:
        """Resolve one in-scope name and, if it has an address, probe it over HTTPS and HTTP."""
        refusal = await self._clearance(name, dns)
        if refusal == "local_address":
            # The name only points at this machine or its own network.
            # That is not the target, so nothing is sent there.
            self._inventory.leave_untouched(name, "local_address")
        if refusal is not None:
            return
        netloc = f"[{name}]" if ":" in name else name
        for scheme in ("https", "http"):
            result = await prober.probe(f"{scheme}://{netloc}/")
            self._probes[result.url] = result
            self._events.http_probed(result.to_json())
            if result.tls is not None:
                for certificate_name in result.tls.names:
                    self._inventory.add_name(certificate_name, "tls-cert")

    def _reachable(self, addresses: tuple[str, ...]) -> bool:
        """Whether a name with these addresses may be probed.

        It may when at least one address is public, or when a local address it
        points at is itself listed in the scope file.
        """
        if any(not is_local_address(address) for address in addresses):
            return True
        return any(self._scope.check(address).in_scope for address in addresses)

    # Results -------------------------------------------------------------

    def _summary(self, status: str) -> dict[str, Any]:
        names = self._inventory.names.values()
        urls = self._inventory.urls.values()
        records = self._dns.records.values() if self._dns is not None else []
        resolved = sum(1 for record in records if record.answer.status == "ok")
        return {
            "mode": self.mode,
            "status": status,
            "duration_ms": self._events.elapsed_ms(),
            "names_in_scope": sum(1 for entry in names if entry.in_scope),
            "names_out_of_scope": sum(1 for entry in names if not entry.in_scope),
            "not_touched": sum(1 for entry in names if entry.skipped is not None),
            "urls_in_scope": sum(1 for entry in urls if entry.in_scope),
            "js_urls": sum(1 for entry in urls if entry.in_scope and entry.kind == "js"),
            "sources_ok": sum(1 for row in self._source_rows if row.status == "ok"),
            "sources_failed": sum(1 for row in self._source_rows if row.status == "error"),
            "source_requests": sum(http.requests for http in self._source_https),
            "dns_lookups": self._dns.lookups if self._dns is not None else 0,
            "resolved": resolved,
            "unresolved": len(records) - resolved,
            "wildcard_domains": len(self._dns.wildcards) if self._dns is not None else 0,
            "cname_candidates": sum(1 for record in records if record.dangling),
            "probed": len(self._probes),
            "responded": sum(1 for probe in self._probes.values() if probe.status is not None),
            "target_requests": self._gate.requests if self._gate is not None else 0,
            "backoffs": len(self._backoffs),
        }

    def _build_snapshot(self, status: str, summary: dict[str, Any]) -> Snapshot:
        finished = self._wall_now().isoformat(timespec="seconds")
        dns_rows: list[DnsRow] = []
        wildcard_rows: list[WildcardRow] = []
        if self._dns is not None:
            dns_rows = [
                DnsRow(
                    name,
                    record.answer.status,
                    record.answer.addresses,
                    record.answer.cname,
                    record.wildcard,
                    record.dangling,
                )
                for name, record in sorted(self._dns.records.items())
            ]
            wildcard_rows = [
                WildcardRow(domain, wildcard.addresses, wildcard.cname)
                for domain, wildcard in sorted(self._dns.wildcards.items())
            ]
        return Snapshot(
            run=RunInfo(
                id=self._run_id,
                started_at=self._started_at,
                finished_at=finished,
                mode=self.mode,
                status=status,
                tool_version=VERSION,
                scope=self._scope.describe(),
                summary=summary,
            ),
            names=tuple(
                NameRow(e.name, e.in_scope, e.programme, e.skipped, tuple(e.sources))
                for _, e in sorted(self._inventory.names.items())
            ),
            dns=tuple(dns_rows),
            wildcards=tuple(wildcard_rows),
            http=tuple(probe.to_json() for _, probe in sorted(self._probes.items())),
            urls=tuple(
                UrlRow(e.url, e.host, e.in_scope, e.programme, e.kind, tuple(e.sources))
                for _, e in sorted(self._inventory.urls.items())
            ),
            sources=tuple(self._source_rows),
            backoffs=tuple(self._backoffs),
        )


async def _gather(jobs: list[Any]) -> None:
    """Run jobs together. If one fails the others are cancelled and its error is raised."""
    try:
        async with asyncio.TaskGroup() as group:
            for job in jobs:
                group.create_task(job)
    except BaseExceptionGroup as failed:
        raise failed.exceptions[0] from None
