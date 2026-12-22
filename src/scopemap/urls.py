"""URL handling for discovered URLs: strict parsing and one canonical form."""

from __future__ import annotations

import re
from dataclasses import dataclass
from urllib.parse import quote, urlsplit

from scopemap.hostnames import InvalidHostError, parse_host

MAX_URL_LENGTH = 2048
DEFAULT_PORTS = {"http": 80, "https": 443}

_REJECT = re.compile(r"[\s\x00-\x1f\x7f\\]")
_PATH_SAFE = "/%:@!$&'()*+,;=~-._"
_QUERY_SAFE = _PATH_SAFE + "?"
_JS_SUFFIXES = (".js", ".mjs")


@dataclass(frozen=True, slots=True)
class SplitUrl:
    """An http(s) URL reduced to the parts the tool uses. No userinfo, no fragment."""

    scheme: str
    host: str
    port: int | None
    path: str
    query: str

    @property
    def netloc(self) -> str:
        host = f"[{self.host}]" if ":" in self.host else self.host
        return host if self.port is None else f"{host}:{self.port}"

    @property
    def origin(self) -> str:
        return f"{self.scheme}://{self.netloc}"

    @property
    def url(self) -> str:
        query = f"?{self.query}" if self.query else ""
        return f"{self.origin}{self.path}{query}"

    @property
    def is_javascript(self) -> bool:
        segment = self.path.rsplit("/", 1)[-1].split(";", 1)[0].lower()
        return segment.endswith(_JS_SUFFIXES)


def split_url(raw: str) -> SplitUrl | None:
    """Parse an absolute http(s) URL, or return None when it is not one.

    The host is normalised exactly as for scope matching. Anything doubtful
    (control characters, backslashes, a host that is not a plain name or
    address, an over-long URL) is rejected instead of being repaired.
    """
    text = raw.strip()
    if not text or len(text) > MAX_URL_LENGTH or _REJECT.search(text):
        return None
    try:
        # Text decoded from JSON can hold half a surrogate pair, which is not a
        # character and cannot be written anywhere.
        text.encode("utf-8")
    except UnicodeEncodeError:
        return None
    try:
        parts = urlsplit(text)
        port = parts.port
        hostname = parts.hostname
    except ValueError:
        return None
    scheme = parts.scheme.lower()
    if scheme not in DEFAULT_PORTS or not hostname:
        return None
    try:
        host = parse_host(hostname, allow_port=False)
    except InvalidHostError:
        return None
    if port == DEFAULT_PORTS[scheme]:
        port = None
    if port == 0:
        return None
    path = quote(parts.path or "/", safe=_PATH_SAFE)
    if not path.startswith("/"):
        return None
    query = quote(parts.query, safe=_QUERY_SAFE)
    return SplitUrl(scheme=scheme, host=host.name, port=port, path=path, query=query)


def normalise_url(raw: str) -> str | None:
    """Canonical text of an http(s) URL, or None when it is not acceptable."""
    parts = split_url(raw)
    return parts.url if parts is not None else None
