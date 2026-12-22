"""Passive sources: one small module each, behind one interface.

A source answers a single question about a domain or host and never touches
the target itself. The only way it reaches the network is the SourceHttp it is
handed, which is limited to that source's own hosts.
"""

from __future__ import annotations

import asyncio
import json
import random
from abc import ABC, abstractmethod
from collections.abc import Callable, Mapping
from dataclasses import dataclass, field
from datetime import datetime
from typing import Any, ClassVar, Literal

import httpx

from scopemap._meta import HOMEPAGE, NAME, VERSION
from scopemap.events import EventLog
from scopemap.ratelimit import Backoff, Throttle, parse_retry_after
from scopemap.text import clean_text

USER_AGENT = f"{NAME}/{VERSION} (+{HOMEPAGE})"
MAX_RESPONSE_BYTES = 32 * 1024 * 1024
MAX_SOURCE_REDIRECTS = 3
RETRY_STATUSES = {429: "rate_limited", 502: "unavailable", 503: "unavailable", 504: "unavailable"}

ErrorKind = Literal[
    "timeout", "network", "http_status", "rate_limited", "invalid_response", "refused", "internal"
]


class SourceError(Exception):
    """A source could not answer. Reported, and the run goes on without it."""

    def __init__(self, kind: ErrorKind, detail: str, status: int | None = None) -> None:
        self.kind: ErrorKind = kind
        self.detail = clean_text(detail, 200)
        self.status = status
        super().__init__(f"{kind}: {self.detail}")


class SourceHostError(Exception):
    """A request was aimed at a host that is not one of the passive sources."""


@dataclass(frozen=True, slots=True)
class Query:
    """What a source is asked: one domain with everything under it, or one host."""

    domain: str
    subdomains: bool


@dataclass(slots=True)
class Findings:
    """Raw candidates from a source. They are cleaned and scope-checked by the caller."""

    names: set[str] = field(default_factory=set)
    urls: set[str] = field(default_factory=set)
    truncated: bool = False


@dataclass(frozen=True, slots=True)
class SourceResponse:
    status: int
    body: bytes

    @property
    def text(self) -> str:
        return self.body.decode("utf-8", errors="replace")

    def json(self) -> Any:
        try:
            return json.loads(self.body)
        except ValueError as exc:
            raise SourceError("invalid_response", "the answer is not JSON", self.status) from exc


class AllowlistTransport(httpx.AsyncBaseTransport):
    """Lets requests through to the passive sources over HTTPS and to nothing else."""

    def __init__(self, allowed: frozenset[str], inner: httpx.AsyncBaseTransport) -> None:
        self._allowed = allowed
        self._inner = inner

    async def handle_async_request(self, request: httpx.Request) -> httpx.Response:
        host = request.url.raw_host.decode("ascii", "replace")
        if request.url.scheme != "https" or host not in self._allowed:
            raise SourceHostError(f"refusing to contact {host!r}: not a passive source")
        return await self._inner.handle_async_request(request)

    async def aclose(self) -> None:
        await self._inner.aclose()


class SourceHttp:
    """HTTP for one source: its own hosts only, paced, with one polite retry.

    Requests go straight to the transport. There is no client object, so there
    are no cookies and no settings read from the environment.
    """

    def __init__(
        self,
        source: Source,
        transport: httpx.AsyncBaseTransport,
        throttle: Throttle,
        events: EventLog,
        *,
        key: str | None,
        max_urls: int,
        rng: random.Random,
        wall_now: Callable[[], datetime],
        rate: float = 1.0,
        backoff: Backoff | None = None,
        max_wait: float = 30.0,
    ) -> None:
        self._source = source
        self._transport = transport
        timeout = source.timeout
        self._timeouts = httpx.Timeout(timeout, connect=min(timeout, 10.0)).as_dict()
        self._deadline = timeout * 3
        self._throttle = throttle
        self._events = events
        self._rng = rng
        self._wall_now = wall_now
        self._rate = rate
        self._backoff = backoff if backoff is not None else Backoff(retries=1, base=2.0)
        self._max_wait = max_wait
        self.key = key
        self.max_urls = max_urls
        self.requests = 0

    def _check(self, url: httpx.URL) -> str:
        host = url.raw_host.decode("ascii", "replace")
        if url.scheme != "https" or host not in self._source.hosts:
            raise SourceError("refused", f"{self._source.name} may not contact {host}")
        return host

    async def get(
        self,
        url: str,
        *,
        params: Mapping[str, str] | None = None,
        headers: Mapping[str, str] | None = None,
        accept: tuple[int, ...] = (200,),
    ) -> SourceResponse:
        """GET a URL on one of the source's hosts and return the whole (bounded) body."""
        try:
            target = httpx.URL(url, params=dict(params)) if params else httpx.URL(url)
        except httpx.InvalidURL as exc:
            raise SourceError(
                "invalid_response", "the source named a URL that cannot be used"
            ) from exc
        attempt = 0
        redirects = 0
        while True:
            host = self._check(target)
            group = f"source:{self._source.name}"
            try:
                async with self._throttle.slot(keys=[group], rate=self._rate, limits={group: 1}):
                    self.requests += 1
                    status, body, response_headers = await self._send(target, headers)
            except (httpx.TimeoutException, TimeoutError) as exc:
                raise SourceError("timeout", "no answer in time") from exc
            except httpx.TransportError as exc:
                raise SourceError("network", _network_detail(exc)) from exc

            if status in (301, 302, 307, 308) and "location" in response_headers:
                redirects += 1
                if redirects > MAX_SOURCE_REDIRECTS:
                    raise SourceError("invalid_response", "too many redirects", status)
                try:
                    target = target.join(response_headers["location"])
                except httpx.InvalidURL as exc:
                    raise SourceError("invalid_response", "unusable redirect", status) from exc
                continue
            if status in accept:
                return SourceResponse(status, body)
            reason = RETRY_STATUSES.get(status)
            if reason is None:
                raise SourceError("http_status", f"answered with status {status}", status)

            attempt += 1
            asked = parse_retry_after(response_headers.get("retry-after"), now=self._wall_now())
            wait = asked if asked is not None else self._backoff.delay(attempt, self._rng)
            gave_up = attempt > self._backoff.retries or wait > self._max_wait
            self._events.ratelimit_backoff(
                host=host,
                kind="source",
                reason="rate_limited" if status == 429 else "unavailable",
                status=status,
                retry_after=asked,
                wait=0.0 if gave_up else wait,
                attempt=attempt,
                gave_up=gave_up,
            )
            if gave_up:
                kind: ErrorKind = "rate_limited" if status == 429 else "http_status"
                raise SourceError(kind, f"answered with status {status}", status)
            self._throttle.hold(group, wait)

    async def _send(
        self, target: httpx.URL, headers: Mapping[str, str] | None
    ) -> tuple[int, bytes, httpx.Headers]:
        merged = httpx.Headers(
            {
                "User-Agent": USER_AGENT,
                "Accept": "application/json, text/plain, */*",
                "Accept-Encoding": "gzip",
            }
        )
        merged.update(dict(headers or {}))
        request = httpx.Request(
            "GET", target, headers=merged, extensions={"timeout": self._timeouts}
        )
        async with asyncio.timeout(self._deadline):
            response = await self._transport.handle_async_request(request)
            try:
                response.request = request
                body = bytearray()
                async for chunk in response.aiter_bytes():
                    body += chunk
                    if len(body) > MAX_RESPONSE_BYTES:
                        raise SourceError(
                            "invalid_response", "the answer is larger than the tool accepts"
                        )
                return response.status_code, bytes(body), response.headers
            except httpx.DecodingError as exc:
                raise SourceError("invalid_response", "the answer could not be decoded") from exc
            finally:
                await response.aclose()


def _network_detail(exc: httpx.TransportError) -> str:
    """What went wrong on the way to a source, in words that are safe to keep.

    A protocol error raised on this side can quote a request header, and a
    request header can hold an API key, so only its type is reported.
    """
    name = type(exc).__name__
    if isinstance(exc, httpx.LocalProtocolError) or not str(exc):
        return name
    return f"{name}: {exc}"


class Source(ABC):
    """One passive source."""

    name: ClassVar[str]
    kind: ClassVar[str]
    hosts: ClassVar[tuple[str, ...]]
    asks: ClassVar[str]
    key_env: ClassVar[str | None] = None
    key_required: ClassVar[bool] = False
    subdomains_only: ClassVar[bool] = False
    # Seconds one request to this source may take before it counts as failed.
    timeout: ClassVar[float] = 30.0

    @abstractmethod
    async def fetch(self, query: Query, http: SourceHttp) -> Findings:
        """Ask the source one question. Raises SourceError when it cannot answer."""


def rows(value: Any, what: str) -> list[Any]:
    """The value as a list, or a SourceError naming what was expected."""
    if not isinstance(value, list):
        raise SourceError("invalid_response", f"expected {what}")
    return value
