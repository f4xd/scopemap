"""Active-mode HTTP probing of one URL: status, title, headers, redirects, icon.

A probe sends plain GET requests through the gate and nothing else. Redirects
are followed by hand, one hop at a time, and a hop that leaves scope is
recorded and not requested.
"""

from __future__ import annotations

from collections.abc import Awaitable, Callable
from dataclasses import dataclass, field
from functools import partial
from typing import Any
from urllib.parse import urljoin, urlsplit

from scopemap.favicon import Favicon, hash_favicon
from scopemap.gate import REDIRECT_STATUSES, FetchError, Gate
from scopemap.htmlparse import Page, decode_body, is_html, parse_page
from scopemap.once import Once
from scopemap.scope import Scope
from scopemap.text import clean_optional, clean_text
from scopemap.tls import TlsInfo
from scopemap.urls import SplitUrl, split_url

MAX_REDIRECTS = 5
MAX_FAVICON_BYTES = 524_288

# Response headers that say what is running. Their values are recorded as they
# come; the tool draws no conclusions from them.
TECHNOLOGY_HEADERS = (
    "server",
    "x-powered-by",
    "x-generator",
    "x-aspnet-version",
    "x-aspnetmvc-version",
    "x-runtime",
    "x-backend-server",
    "x-served-by",
    "x-varnish",
    "x-cache",
    "via",
)

Observer = Callable[[str, str], None]
# Asked before a request goes to a host other than the one being probed. It
# answers None to let the request go, or the reason it must not be sent.
Clearance = Callable[[str], Awaitable[str | None]]


@dataclass(frozen=True, slots=True)
class Hop:
    url: str
    status: int | None


@dataclass(frozen=True, slots=True)
class Stopped:
    reason: str
    url: str | None


@dataclass(frozen=True, slots=True)
class PageFacts:
    """What one request told the tool. Kept per URL so that no URL is asked twice."""

    url: str
    status: int | None = None
    location: str | None = None
    server: str | None = None
    headers: tuple[tuple[str, str], ...] = ()
    content_type: str | None = None
    page: Page = field(default_factory=Page)
    tls: TlsInfo | None = None
    error: str | None = None
    detail: str | None = None


@dataclass(frozen=True, slots=True)
class ProbeResult:
    url: str
    host: str
    programme: str
    chain: tuple[Hop, ...]
    stopped: Stopped | None
    last: PageFacts
    tls: TlsInfo | None
    favicon: Favicon | None

    @property
    def status(self) -> int | None:
        return self.last.status

    def to_json(self) -> dict[str, Any]:
        return {
            "url": self.url,
            "host": self.host,
            "programme": self.programme,
            "status": self.last.status,
            "final_url": self.last.url,
            "chain": [{"url": hop.url, "status": hop.status} for hop in self.chain],
            "stopped": (
                {"reason": self.stopped.reason, "url": self.stopped.url}
                if self.stopped is not None
                else None
            ),
            "title": self.last.page.title,
            "server": self.last.server,
            "headers": dict(self.last.headers),
            "content_type": self.last.content_type,
            "tls": self.tls.to_json() if self.tls is not None else None,
            "favicon": self.favicon.to_json() if self.favicon is not None else None,
            "scripts": len(self.last.page.scripts),
            "error": self.last.error,
            "detail": self.last.detail,
        }


def redirect_target(current: str, location: str) -> SplitUrl | Stopped:
    """Where a Location header points, or why it cannot be followed."""
    try:
        joined = urljoin(current, location.strip())
        scheme = urlsplit(joined).scheme.lower()
    except ValueError:
        return Stopped("invalid_location", None)
    if scheme not in ("http", "https"):
        return Stopped("unsupported_scheme", clean_optional(joined, 200))
    target = split_url(joined)
    if target is None:
        return Stopped("invalid_location", None)
    return target


class Prober:
    def __init__(
        self,
        gate: Gate,
        scope: Scope,
        *,
        observer: Observer | None = None,
        clearance: Clearance | None = None,
        max_redirects: int = MAX_REDIRECTS,
    ) -> None:
        self._gate = gate
        self._scope = scope
        self._observer = observer if observer is not None else lambda url, source: None
        self._clearance = clearance
        self._max_redirects = max_redirects
        self._pages: Once[PageFacts] = Once()
        self._icons: Once[Favicon | None] = Once()

    async def page(self, url: str) -> PageFacts:
        """The facts of one URL, requested at most once in a run."""
        return await self._pages.get(url, lambda: self._load(url))

    async def _load(self, url: str) -> PageFacts:
        try:
            fetched = await self._gate.get(url)
        except FetchError as exc:
            return PageFacts(url=url, error=exc.kind, detail=exc.detail)
        headers = fetched.headers
        content_type = headers.get("content-type")
        location = headers.get("location") if fetched.status in REDIRECT_STATUSES else None
        page = Page()
        if fetched.body and is_html(content_type, fetched.body):
            page = parse_page(decode_body(fetched.body, content_type), url)
        technology = tuple(
            (name, clean_text(headers[name], 200)) for name in TECHNOLOGY_HEADERS if name in headers
        )
        return PageFacts(
            url=url,
            status=fetched.status,
            location=location,
            server=clean_optional(headers.get("server"), 200),
            headers=technology,
            content_type=clean_optional(content_type, 120),
            page=page,
            tls=fetched.tls,
        )

    async def probe(self, url: str) -> ProbeResult:
        """Probe one URL of an in-scope host and follow its redirects while they stay in scope."""
        start = split_url(url)
        decision = self._scope.check(start.host) if start is not None else None
        if start is None or decision is None or decision.programme is None:
            raise ValueError(f"not a probe target: {url!r}")

        chain: list[Hop] = []
        stopped: Stopped | None = None
        current = start.url
        while True:
            facts = await self.page(current)
            chain.append(Hop(current, facts.status))
            if facts.status not in REDIRECT_STATUSES or facts.location is None:
                break
            target = redirect_target(current, facts.location)
            if isinstance(target, Stopped):
                stopped = target
                break
            self._observer(target.url, "redirect")
            if not self._scope.check(target.host).in_scope:
                stopped = Stopped("out_of_scope", target.url)
                break
            if any(hop.url == target.url for hop in chain):
                stopped = Stopped("loop", target.url)
                break
            if len(chain) > self._max_redirects:
                stopped = Stopped("max_redirects", target.url)
                break
            refusal = await self._refusal(target.host, start.host)
            if refusal is not None:
                stopped = Stopped(refusal, target.url)
                break
            current = target.url

        first = await self.page(start.url)
        for script in facts.page.scripts:
            self._observer(script, "page")
        favicon = None
        if facts.status is not None and facts.status < 400 and stopped is None:
            favicon = await self._favicon(facts)
        return ProbeResult(
            url=start.url,
            host=start.host,
            programme=decision.programme.name,
            chain=tuple(chain),
            stopped=stopped,
            last=facts,
            tls=first.tls,
            favicon=favicon,
        )

    async def _refusal(self, host: str, probed: str) -> str | None:
        """Why a request to another host than the probed one must not be sent, if so."""
        if host == probed or self._clearance is None:
            return None
        return await self._clearance(host)

    async def _favicon(self, facts: PageFacts) -> Favicon | None:
        """Hash the icon of a page that answered: the one it declares, else /favicon.ico."""
        origin = split_url(facts.url)
        if origin is None:
            return None
        declared = facts.page.icons[:1]
        for declared_url in declared:
            self._observer(declared_url, "page")
        for candidate in dict.fromkeys([*declared, f"{origin.origin}/favicon.ico"]):
            parts = split_url(candidate)
            if parts is None or not self._scope.check(parts.host).in_scope:
                continue
            if await self._refusal(parts.host, origin.host) is not None:
                continue
            icon = await self._icons.get(candidate, partial(self._load_icon, candidate))
            if icon is not None:
                return icon
        return None

    async def _load_icon(self, url: str) -> Favicon | None:
        try:
            fetched = await self._gate.get(url, max_body=MAX_FAVICON_BYTES)
        except FetchError:
            return None
        if fetched.status != 200 or not fetched.body or fetched.truncated:
            return None
        if is_html(fetched.headers.get("content-type"), fetched.body):
            return None
        return hash_favicon(url, fetched.body)
