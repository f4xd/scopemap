"""The only door to target hosts.

Every request to a host in scope goes through Gate.get(). It checks the scope
again, applies the owning programme's user agent, headers and pace, and backs
off when a host says so. Underneath, ScopeTransport refuses anything that is
out of scope even if a caller forgot to ask.

The gate hands single requests straight to the transport. There is no HTTP
client object in between, so there are no cookies, no automatic redirects, no
proxy settings and no credentials read from the environment.
"""

from __future__ import annotations

import asyncio
import random
import ssl
import zlib
from collections.abc import Callable, Sequence
from dataclasses import dataclass, field
from datetime import datetime

import httpx

from scopemap._meta import HOMEPAGE, NAME, VERSION
from scopemap.errors import OutOfScopeError
from scopemap.events import EventLog
from scopemap.hostnames import address_key
from scopemap.ratelimit import Backoff, Throttle, parse_retry_after
from scopemap.scope import Programme, Scope
from scopemap.text import clean_text
from scopemap.tls import TlsInfo, tls_info, verification_failure

DEFAULT_USER_AGENT = f"{NAME}/{VERSION} (+{HOMEPAGE})"
REDIRECT_STATUSES = frozenset({301, 302, 303, 307, 308})
BLOCK_STATUSES = {429: "rate_limited", 503: "unavailable"}
RUN_GROUP = "run"

_RETRYABLE = (
    httpx.ReadTimeout,
    httpx.WriteTimeout,
    httpx.ReadError,
    httpx.WriteError,
    httpx.RemoteProtocolError,
)

TransportFactory = Callable[[bool], httpx.AsyncBaseTransport]


def real_transport(verify: bool) -> httpx.AsyncBaseTransport:
    """A direct connection: no proxy, no environment settings, no automatic retries."""
    return httpx.AsyncHTTPTransport(verify=verify, trust_env=False, retries=0)


class ScopeTransport(httpx.AsyncBaseTransport):
    """Last line of defence for HTTP: refuses any request to a host out of scope."""

    def __init__(self, scope: Scope, inner: httpx.AsyncBaseTransport) -> None:
        self._scope = scope
        self._inner = inner

    async def handle_async_request(self, request: httpx.Request) -> httpx.Response:
        host = request.url.raw_host.decode("ascii", "replace")
        if request.url.scheme not in ("http", "https") or not self._scope.check(host).in_scope:
            raise OutOfScopeError(host)
        return await self._inner.handle_async_request(request)

    async def aclose(self) -> None:
        await self._inner.aclose()


class FetchError(Exception):
    """A request to a target host produced no response."""

    def __init__(self, kind: str, detail: str) -> None:
        self.kind = kind
        self.detail = clean_text(detail, 160)
        super().__init__(f"{kind}: {self.detail}")


@dataclass(frozen=True, slots=True)
class Fetched:
    url: str
    status: int
    headers: httpx.Headers
    body: bytes
    truncated: bool
    tls: TlsInfo | None


@dataclass(frozen=True, slots=True)
class GateSettings:
    timeout: float = 10.0
    connect_timeout: float = 5.0
    total_timeout: float = 30.0
    max_body: int = 262_144
    concurrency: int = 8
    strict_tls: bool = False
    backoff: Backoff = field(default_factory=Backoff)
    max_backoff: float = 60.0


@dataclass(slots=True)
class _HostState:
    strikes: int = 0
    abandoned: bool = False
    verify_error: str | None = None


async def read_capped(response: httpx.Response, limit: int) -> tuple[bytes, bool]:
    """Read at most 'limit' bytes of the decoded body, then stop reading.

    gzip and deflate are decoded here with a bound on the output, so that a
    small compressed answer cannot expand without limit.
    """
    if response.is_stream_consumed:
        content = response.content
        return content[:limit], len(content) > limit
    encoding = response.headers.get("content-encoding", "").strip().lower()
    decoder = None
    if encoding in ("gzip", "x-gzip", "deflate"):
        decoder = zlib.decompressobj(wbits=zlib.MAX_WBITS | 32)
    body = bytearray()
    async for chunk in response.aiter_raw():
        if decoder is None:
            body += chunk
        else:
            try:
                body += decoder.decompress(chunk, limit + 1 - len(body))
            except zlib.error:
                break
        if len(body) > limit:
            return bytes(body[:limit]), True
    return bytes(body), False


def _failure(exc: BaseException) -> tuple[str, str]:
    reason = verification_failure(exc)
    if reason is not None:
        return "tls", reason
    if isinstance(exc, httpx.LocalProtocolError):
        # Raised on this side while writing the request. Its text can quote a
        # request header, and header values are never kept.
        return "protocol", "the request could not be written as the scope file asks"
    detail = str(exc) or type(exc).__name__
    if isinstance(exc, httpx.TimeoutException | TimeoutError):
        return "timeout", type(exc).__name__
    seen: set[int] = set()
    current: BaseException | None = exc
    while current is not None and id(current) not in seen:
        seen.add(id(current))
        if isinstance(current, ssl.SSLError):
            return "tls", detail
        current = current.__cause__ or current.__context__
    if isinstance(exc, httpx.ConnectError):
        return "connect", detail
    if isinstance(exc, httpx.ProtocolError | httpx.NetworkError):
        return "protocol", detail
    return "other", detail


class Gate:
    def __init__(
        self,
        scope: Scope,
        transports: TransportFactory,
        throttle: Throttle,
        events: EventLog,
        *,
        settings: GateSettings,
        rng: random.Random,
        wall_now: Callable[[], datetime],
        addresses: Callable[[str], Sequence[str]] | None = None,
    ) -> None:
        self._scope = scope
        self._transports = transports
        self._throttle = throttle
        self._events = events
        self._settings = settings
        self._rng = rng
        self._wall_now = wall_now
        self._addresses = addresses if addresses is not None else lambda host: ()
        self._open: dict[bool, ScopeTransport] = {}
        self._hosts: dict[str, _HostState] = {}
        self._timeouts = httpx.Timeout(settings.timeout, connect=settings.connect_timeout).as_dict()
        self.requests = 0

    def _transport(self, verify: bool) -> ScopeTransport:
        transport = self._open.get(verify)
        if transport is None:
            transport = ScopeTransport(self._scope, self._transports(verify))
            self._open[verify] = transport
        return transport

    async def aclose(self) -> None:
        for transport in self._open.values():
            await transport.aclose()
        self._open.clear()

    def abandoned(self, host: str) -> bool:
        state = self._hosts.get(host)
        return state is not None and state.abandoned

    @staticmethod
    def request_headers(programme: Programme) -> httpx.Headers:
        """What is sent to a programme's hosts: three defaults, then the programme's own."""
        headers = httpx.Headers(
            {"User-Agent": DEFAULT_USER_AGENT, "Accept": "*/*", "Accept-Encoding": "gzip"}
        )
        for name, value in programme.request.headers:
            headers[name] = value
        if programme.request.user_agent is not None:
            headers["User-Agent"] = programme.request.user_agent
        return headers

    async def get(self, url: str, *, max_body: int | None = None) -> Fetched:
        """GET one URL on an in-scope host. Raises FetchError when no response arrives."""
        try:
            target = httpx.URL(url)
        except httpx.InvalidURL as exc:
            raise FetchError("other", "the URL cannot be used") from exc
        host = target.raw_host.decode("ascii", "replace")
        decision = self._scope.check(host)
        programme = decision.programme
        if programme is None or decision.host != host or target.scheme not in ("http", "https"):
            raise OutOfScopeError(host)
        if target.userinfo:
            raise ValueError("a URL with credentials is never requested")
        if programme.request.unsendable:
            # The scope file sets something for this programme that cannot be
            # put on the wire. Its hosts are not contacted without it.
            names = ", ".join(programme.request.unsendable)
            raise FetchError(
                "protocol",
                f"programme {programme.name}: {names} cannot be sent as written, "
                "so no request is made",
            )

        state = self._hosts.setdefault(host, _HostState())
        backoff = self._settings.backoff
        rate = programme.request.rate_limit.requests_per_second
        limits = {
            f"programme:{programme.name}": programme.request.rate_limit.concurrency,
            RUN_GROUP: self._settings.concurrency,
        }
        headers = self.request_headers(programme)
        limit = self._settings.max_body if max_body is None else max_body
        gave_up = FetchError(
            "backed_off", "the host asked the tool to slow down earlier in this run"
        )
        retries = 0
        while True:
            if state.abandoned:
                raise gave_up
            verify = state.verify_error is None
            # Two names that resolve to one address share its pace, however the
            # address is written.
            shared = dict.fromkeys(f"addr:{address_key(a)}" for a in self._addresses(host))
            keys = [f"host:{host}", *shared]
            try:
                async with self._throttle.slot(keys=keys, rate=rate, limits=limits):
                    if state.abandoned:
                        raise gave_up
                    self.requests += 1
                    fetched = await self._send(target, headers, verify, state.verify_error, limit)
            except (OutOfScopeError, FetchError):
                raise
            except Exception as exc:
                # Whatever goes wrong with one request, it is that request that
                # fails and is reported. The run goes on.
                reason = verification_failure(exc)
                if reason is not None and verify and not self._settings.strict_tls:
                    # The certificate is not trusted. Note why, then ask again
                    # without verification so the host still appears on the map.
                    state.verify_error = reason
                    continue
                if isinstance(exc, _RETRYABLE) and retries < backoff.retries:
                    retries += 1
                    wait = backoff.delay(retries, self._rng)
                    self._throttle.hold(f"host:{host}", wait)
                    self._events.ratelimit_backoff(
                        host=host,
                        kind="target",
                        reason="transport_error",
                        status=None,
                        retry_after=None,
                        wait=wait,
                        attempt=retries,
                        gave_up=False,
                    )
                    continue
                kind, detail = _failure(exc)
                raise FetchError(kind, detail) from exc

            if fetched.status not in BLOCK_STATUSES:
                state.strikes = 0
                return fetched
            state.strikes += 1
            asked = parse_retry_after(fetched.headers.get("retry-after"), now=self._wall_now())
            wait = asked if asked is not None else backoff.delay(state.strikes, self._rng)
            state.abandoned = (
                state.strikes >= backoff.max_strikes or wait > self._settings.max_backoff
            )
            self._events.ratelimit_backoff(
                host=host,
                kind="target",
                reason="rate_limited" if fetched.status == 429 else "unavailable",
                status=fetched.status,
                retry_after=asked,
                wait=0.0 if state.abandoned else wait,
                attempt=state.strikes,
                gave_up=state.abandoned,
            )
            if state.abandoned:
                return fetched
            self._throttle.hold(f"host:{host}", wait)

    async def _send(
        self,
        target: httpx.URL,
        headers: httpx.Headers,
        verify: bool,
        verify_error: str | None,
        limit: int,
    ) -> Fetched:
        request = httpx.Request(
            "GET", target, headers=headers, extensions={"timeout": self._timeouts}
        )
        async with asyncio.timeout(self._settings.total_timeout):
            response = await self._transport(verify).handle_async_request(request)
            try:
                response.request = request
                tls = None
                if target.scheme == "https":
                    tls = tls_info(response, verified=verify, verify_error=verify_error)
                body, truncated = b"", False
                status = response.status_code
                if limit > 0 and status not in REDIRECT_STATUSES and status not in BLOCK_STATUSES:
                    body, truncated = await read_capped(response, limit)
                return Fetched(
                    url=str(target),
                    status=status,
                    headers=response.headers,
                    body=body,
                    truncated=truncated,
                    tls=tls,
                )
            finally:
                await response.aclose()
