"""Scope file: loading, validation and matching.

The format is fixed by the shared reference in docs/scope-file.md. Loading is
strict on purpose: a typo must stop the run, not change what is in scope.
"""

from __future__ import annotations

import hashlib
import ipaddress
import math
import re
from collections.abc import Hashable, Iterator
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Literal

import yaml

from scopemap.hostnames import Host, InvalidHostError, format_ip, parse_host

SCOPE_VERSION = 1
MAX_SCOPE_BYTES = 1_048_576

DEFAULT_REQUESTS_PER_SECOND = 2.0
DEFAULT_CONCURRENCY = 4

# Refused by the shared reference because they spoof origin or identity.
SPOOFING_HEADERS = frozenset(
    {
        "x-forwarded-for",
        "x-forwarded-host",
        "x-real-ip",
        "x-originating-ip",
        "x-client-ip",
        "x-remote-ip",
        "x-remote-addr",
        "forwarded",
        "true-client-ip",
        "cf-connecting-ip",
        "via",
    }
)
# Refused by this tool as well: the HTTP client sets these itself. A Host
# header in particular would send a request somewhere other than the host that
# was checked against scope.
CLIENT_OWNED_HEADERS = frozenset(
    {
        "host",
        "content-length",
        "transfer-encoding",
        "connection",
        "keep-alive",
        "upgrade",
        "te",
        "trailer",
        "expect",
        "proxy-authorization",
        "proxy-connection",
    }
)

_HEADER_NAME = re.compile(r"[!#$%&'*+\-.^_\x60|~0-9A-Za-z]+")
_UNPRINTABLE = re.compile(r"[^\x20-\x7e]")

PatternKind = Literal["host", "wildcard", "ip", "cidr"]
Reason = Literal["included", "excluded", "not_listed", "invalid"]


class ScopeError(Exception):
    """The scope file is missing, unreadable or not valid."""

    def __init__(self, problems: list[str], origin: str = "scope file") -> None:
        self.problems = list(problems)
        self.origin = origin
        super().__init__(self._render())

    def _render(self) -> str:
        if len(self.problems) == 1:
            return f"{self.origin}: {self.problems[0]}"
        lines = "\n".join(f"  - {problem}" for problem in self.problems)
        return f"{self.origin}: {len(self.problems)} problems\n{lines}"


@dataclass(frozen=True, slots=True)
class Pattern:
    """One include or exclude entry."""

    raw: str
    kind: PatternKind
    name: str | None = None
    network: ipaddress.IPv4Network | ipaddress.IPv6Network | None = None

    def matches(self, host: Host) -> bool:
        if self.network is not None:
            ip = host.ip
            return ip is not None and ip.version == self.network.version and ip in self.network
        if host.ip is not None or self.name is None:
            return False
        if self.kind == "wildcard":
            return host.name.endswith("." + self.name)
        return host.name == self.name

    def __str__(self) -> str:
        if self.network is not None:
            address = format_ip(self.network.network_address)
            return address if self.kind == "ip" else f"{address}/{self.network.prefixlen}"
        return f"*.{self.name}" if self.kind == "wildcard" else str(self.name)


@dataclass(frozen=True, slots=True)
class RateLimit:
    requests_per_second: float = DEFAULT_REQUESTS_PER_SECOND
    concurrency: int = DEFAULT_CONCURRENCY


@dataclass(frozen=True, slots=True)
class RequestSettings:
    user_agent: str | None = None
    headers: tuple[tuple[str, str], ...] = ()
    rate_limit: RateLimit = field(default_factory=RateLimit)


@dataclass(frozen=True, slots=True)
class Programme:
    name: str
    include: tuple[Pattern, ...]
    exclude: tuple[Pattern, ...] = ()
    request: RequestSettings = field(default_factory=RequestSettings)

    def includes(self, host: Host) -> bool:
        return any(pattern.matches(host) for pattern in self.include)

    def excludes(self, host: Host) -> bool:
        return any(pattern.matches(host) for pattern in self.exclude)


@dataclass(frozen=True, slots=True)
class Decision:
    """The answer to "may the tool send anything to this host?"."""

    raw: str
    host: str | None
    in_scope: bool
    programme: Programme | None = None
    reason: Reason = "not_listed"
    excluded_by: str | None = None

    @property
    def programme_name(self) -> str | None:
        return self.programme.name if self.programme is not None else None


@dataclass(frozen=True, slots=True)
class Root:
    """Something to ask the passive sources about."""

    domain: str
    subdomains: bool
    programme: str


@dataclass(frozen=True, slots=True)
class Scope:
    programmes: tuple[Programme, ...]
    sha256: str = ""
    origin: str = "scope file"
    warnings: tuple[str, ...] = ()

    def check(self, host: str) -> Decision:
        """Decide whether a host (a name or IP, with or without a port) is in scope."""
        try:
            parsed = parse_host(host)
        except InvalidHostError:
            return Decision(raw=host, host=None, in_scope=False, reason="invalid")
        excluded_by: str | None = None
        for programme in self.programmes:
            if not programme.includes(parsed):
                continue
            if programme.excludes(parsed):
                excluded_by = excluded_by or programme.name
                continue
            return Decision(
                raw=host, host=parsed.name, in_scope=True, programme=programme, reason="included"
            )
        if excluded_by is not None:
            return Decision(
                raw=host,
                host=parsed.name,
                in_scope=False,
                reason="excluded",
                excluded_by=excluded_by,
            )
        return Decision(raw=host, host=parsed.name, in_scope=False)

    def programme(self, name: str) -> Programme:
        for programme in self.programmes:
            if programme.name == name:
                return programme
        raise KeyError(name)

    def seed_hosts(self) -> list[str]:
        """Exact names and single addresses that are listed and in scope."""
        seeds: list[str] = []
        for programme in self.programmes:
            for pattern in programme.include:
                if pattern.kind not in ("host", "ip"):
                    continue
                text = str(pattern)
                if self.check(text).in_scope and text not in seeds:
                    seeds.append(text)
        return seeds

    def roots(self) -> list[Root]:
        """What the passive sources are asked about, without overlaps.

        A wildcard entry asks about a domain and everything under it. An exact
        name asks about that one host, unless a wildcard already covers it.
        Address entries are never sent to a passive source.
        """
        wild = [
            Root(pattern.name, True, programme.name)
            for programme in self.programmes
            for pattern in programme.include
            if pattern.kind == "wildcard" and pattern.name is not None
        ]
        kept: list[Root] = []
        for root in sorted(wild, key=lambda r: (r.domain.count("."), r.domain)):
            if not any(_covers(other.domain, root.domain) for other in kept):
                kept.append(root)
        exact: list[Root] = []
        for programme in self.programmes:
            for pattern in programme.include:
                if pattern.kind != "host" or pattern.name is None:
                    continue
                covered = any(_covers(root.domain, pattern.name) for root in kept)
                known = any(root.domain == pattern.name for root in exact)
                if not covered and not known and self.check(pattern.name).in_scope:
                    exact.append(Root(pattern.name, False, programme.name))
        return kept + exact

    def describe(self) -> dict[str, Any]:
        """A JSON-ready description for events and state. Header values are left out."""
        return {
            "sha256": self.sha256,
            "programmes": [
                {
                    "name": programme.name,
                    "include": [str(pattern) for pattern in programme.include],
                    "exclude": [str(pattern) for pattern in programme.exclude],
                    "requests_per_second": programme.request.rate_limit.requests_per_second,
                    "concurrency": programme.request.rate_limit.concurrency,
                    "user_agent": programme.request.user_agent,
                    "header_names": [name for name, _ in programme.request.headers],
                }
                for programme in self.programmes
            ],
        }


def _covers(domain: str, name: str) -> bool:
    return name == domain or name.endswith("." + domain)


class _StrictLoader(yaml.SafeLoader):
    """SafeLoader that refuses duplicate keys instead of keeping the last one."""

    def construct_mapping(self, node: yaml.MappingNode, deep: bool = False) -> dict[Hashable, Any]:
        seen: set[Hashable] = set()
        for key_node, _ in node.value:
            if key_node.tag == "tag:yaml.org,2002:merge":
                continue
            key = self.construct_object(key_node, deep=True)
            if not isinstance(key, Hashable):
                continue
            if key in seen:
                raise yaml.constructor.ConstructorError(
                    None, None, f"duplicate key {key!r}", key_node.start_mark
                )
            seen.add(key)
        return super().construct_mapping(node, deep)


def load_scope(path: Path | str) -> Scope:
    """Read and validate a scope file. Raises ScopeError."""
    path = Path(path)
    origin = f"scope file {path}"
    try:
        with path.open("rb") as handle:
            data = handle.read(MAX_SCOPE_BYTES + 1)
    except OSError as exc:
        raise ScopeError([f"cannot be read ({exc.strerror or exc})"], origin) from exc
    if len(data) > MAX_SCOPE_BYTES:
        raise ScopeError([f"larger than {MAX_SCOPE_BYTES} bytes"], origin)
    try:
        text = data.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise ScopeError(["not valid UTF-8"], origin) from exc
    return parse_scope(text, origin=origin)


def parse_scope(text: str, *, origin: str = "scope file") -> Scope:
    """Validate scope-file text. Raises ScopeError listing every problem found."""
    try:
        data = yaml.load(text, Loader=_StrictLoader)  # noqa: S506 - a SafeLoader subclass
    except yaml.YAMLError as exc:
        detail = " ".join(str(exc).split())
        raise ScopeError([f"not valid YAML: {detail}"], origin) from exc
    if not isinstance(data, dict):
        raise ScopeError(
            ["the top level must be a mapping with 'version' and 'programmes'"], origin
        )

    problems: list[str] = []
    warnings: list[str] = []
    _reject_unknown_keys(data, {"version", "programmes"}, "top level", problems)

    if "version" not in data:
        problems.append(f"'version' is missing (this tool reads version {SCOPE_VERSION})")
    elif type(data["version"]) is not int or data["version"] != SCOPE_VERSION:
        problems.append(
            f"unsupported version {data['version']!r} (this tool reads version {SCOPE_VERSION})"
        )

    programmes: list[Programme] = []
    raw_programmes = data.get("programmes")
    if "programmes" not in data:
        problems.append("'programmes' is missing")
    elif not isinstance(raw_programmes, list) or not raw_programmes:
        problems.append("'programmes' must be a non-empty list")
    else:
        for index, raw in enumerate(raw_programmes):
            programme = _parse_programme(raw, f"programmes[{index}]", problems, warnings)
            if programme is not None:
                programmes.append(programme)
        names = [programme.name for programme in programmes]
        problems.extend(
            f"programme name {name!r} is used more than once"
            for name in sorted({name for name in names if names.count(name) > 1})
        )

    if problems:
        raise ScopeError(problems, origin)
    digest = hashlib.sha256(text.encode("utf-8")).hexdigest()
    return Scope(tuple(programmes), sha256=digest, origin=origin, warnings=tuple(warnings))


def _reject_unknown_keys(
    mapping: dict[Any, Any], allowed: set[str], where: str, problems: list[str]
) -> None:
    for key in mapping:
        if key not in allowed:
            expected = ", ".join(sorted(allowed))
            problems.append(f"{where}: unknown key {key!r} (expected one of: {expected})")


def _parse_programme(
    raw: Any, where: str, problems: list[str], warnings: list[str]
) -> Programme | None:
    if not isinstance(raw, dict):
        problems.append(f"{where}: must be a mapping")
        return None
    before = len(problems)
    _reject_unknown_keys(raw, {"name", "include", "exclude", "request"}, where, problems)

    name = raw.get("name")
    if not isinstance(name, str) or not name.strip():
        problems.append(f"{where}: 'name' is missing or empty")
        name = ""
    elif any(not char.isprintable() for char in name):
        problems.append(f"{where}: 'name' contains a control character")
    name = name.strip()
    label = f"{where} ({name})" if name else where

    include: tuple[Pattern, ...] = ()
    if not isinstance(raw.get("include"), list) or not raw["include"]:
        problems.append(f"{label}: 'include' must list at least one pattern")
    else:
        include = tuple(_parse_patterns(raw["include"], f"{label}.include", problems, warnings))
    exclude: tuple[Pattern, ...] = ()
    if "exclude" in raw:
        exclude = tuple(_parse_patterns(raw["exclude"], f"{label}.exclude", problems, warnings))
    request = RequestSettings()
    if "request" in raw:
        request = _parse_request(raw["request"], f"{label}.request", problems)

    if len(problems) > before:
        return None
    return Programme(name=name, include=include, exclude=exclude, request=request)


def _parse_patterns(
    raw: Any, where: str, problems: list[str], warnings: list[str]
) -> Iterator[Pattern]:
    if not isinstance(raw, list):
        problems.append(f"{where}: must be a list of patterns (use [] for none)")
        return
    for index, entry in enumerate(raw):
        if not isinstance(entry, str):
            problems.append(f"{where}[{index}]: pattern {entry!r} must be a quoted string")
            continue
        try:
            pattern = parse_pattern(entry)
        except ValueError as exc:
            problems.append(f"{where}[{index}]: {exc}")
            continue
        if pattern.kind == "wildcard" and pattern.name is not None and "." not in pattern.name:
            warnings.append(f"{where}[{index}]: {entry!r} covers a whole top-level domain")
        yield pattern


def parse_pattern(raw: str) -> Pattern:
    """Parse one include or exclude entry. Raises ValueError with a readable reason."""
    text = raw.strip()
    if not text or text != raw:
        raise ValueError(f"pattern {raw!r} is empty or has surrounding whitespace")
    if "*" in text:
        if not text.startswith("*.") or "*" in text[2:]:
            raise ValueError(
                f"pattern {raw!r}: '*' is only allowed as the whole leftmost label, as in "
                "'*.example.com'"
            )
        try:
            base = parse_host(text[2:], allow_port=False)
        except InvalidHostError as exc:
            raise ValueError(f"pattern {raw!r}: {exc}") from exc
        if base.ip is not None:
            raise ValueError(f"pattern {raw!r}: a wildcard cannot be put in front of an IP address")
        return Pattern(raw=raw, kind="wildcard", name=base.name)
    if "/" in text:
        try:
            network = ipaddress.ip_network(text, strict=True)
        except ValueError as exc:
            raise ValueError(f"pattern {raw!r} is not a valid CIDR range ({exc})") from exc
        return Pattern(raw=raw, kind="cidr", network=network)
    try:
        host = parse_host(text, allow_port=False)
    except InvalidHostError as exc:
        raise ValueError(f"pattern {raw!r}: {exc}") from exc
    if host.ip is not None:
        return Pattern(raw=raw, kind="ip", network=ipaddress.ip_network(host.ip))
    return Pattern(raw=raw, kind="host", name=host.name)


def _parse_request(raw: Any, where: str, problems: list[str]) -> RequestSettings:
    if not isinstance(raw, dict):
        problems.append(f"{where}: must be a mapping")
        return RequestSettings()
    _reject_unknown_keys(raw, {"user_agent", "headers", "rate_limit"}, where, problems)

    user_agent: str | None = None
    if "user_agent" in raw:
        value = raw["user_agent"]
        if not isinstance(value, str) or not value.strip():
            problems.append(f"{where}.user_agent: must be a non-empty string")
        elif _UNPRINTABLE.search(value):
            problems.append(f"{where}.user_agent: must be printable ASCII on one line")
        else:
            user_agent = value.strip()

    headers: list[tuple[str, str]] = []
    if "headers" in raw:
        headers = _parse_headers(raw["headers"], f"{where}.headers", problems)

    rate_limit = RateLimit()
    if "rate_limit" in raw:
        rate_limit = _parse_rate_limit(raw["rate_limit"], f"{where}.rate_limit", problems)
    return RequestSettings(user_agent=user_agent, headers=tuple(headers), rate_limit=rate_limit)


def _parse_headers(raw: Any, where: str, problems: list[str]) -> list[tuple[str, str]]:
    if not isinstance(raw, dict):
        problems.append(f"{where}: must be a mapping of header names to values")
        return []
    headers: list[tuple[str, str]] = []
    seen: set[str] = set()
    for name, value in raw.items():
        if not isinstance(name, str) or not _HEADER_NAME.fullmatch(name):
            problems.append(f"{where}: {name!r} is not a valid header name")
            continue
        lowered = name.lower()
        if lowered in SPOOFING_HEADERS:
            problems.append(f"{where}: header {name!r} is refused (it spoofs origin or identity)")
            continue
        if lowered in CLIENT_OWNED_HEADERS:
            problems.append(f"{where}: header {name!r} is refused (the HTTP client sets it)")
            continue
        if lowered in seen:
            problems.append(f"{where}: header {name!r} is given more than once")
            continue
        seen.add(lowered)
        if not isinstance(value, str):
            problems.append(f"{where}: the value of {name!r} must be a quoted string")
            continue
        if _UNPRINTABLE.search(value):
            problems.append(f"{where}: the value of {name!r} must be printable ASCII on one line")
            continue
        headers.append((name, value.strip()))
    return headers


def _parse_rate_limit(raw: Any, where: str, problems: list[str]) -> RateLimit:
    if not isinstance(raw, dict):
        problems.append(f"{where}: must be a mapping")
        return RateLimit()
    _reject_unknown_keys(raw, {"requests_per_second", "concurrency"}, where, problems)

    rate = DEFAULT_REQUESTS_PER_SECOND
    if "requests_per_second" in raw:
        value = raw["requests_per_second"]
        if _is_positive_number(value):
            rate = float(value)
        else:
            problems.append(
                f"{where}.requests_per_second: must be a positive number, got {value!r}"
            )

    concurrency = DEFAULT_CONCURRENCY
    if "concurrency" in raw:
        value = raw["concurrency"]
        if _is_positive_number(value) and float(value).is_integer():
            concurrency = int(value)
        else:
            problems.append(f"{where}.concurrency: must be a positive whole number, got {value!r}")
    return RateLimit(requests_per_second=rate, concurrency=concurrency)


def _is_positive_number(value: Any) -> bool:
    if isinstance(value, bool) or not isinstance(value, int | float):
        return False
    return math.isfinite(value) and value > 0
