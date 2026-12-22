"""Scope file: loading, validation and matching.

The format is fixed by the shared reference in docs/scope-file.md, and both
tools that read it must accept and refuse exactly the same files. Loading is
strict on purpose: a typo must stop the run, not change what is in scope.
Whatever the reference accepts is accepted here too; where that deserves a
second look, the file loads with a warning.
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
from scopemap.text import clean_text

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
# Refused by the shared reference because the HTTP client owns them. A Host
# header in particular would send a request somewhere other than the host that
# was checked against scope.
CLIENT_OWNED_HEADERS = frozenset({"host", "content-length", "transfer-encoding", "connection"})
# Accepted by the reference. They act on the connection more than on the
# request, so the file loads with a warning.
CONNECTION_HEADERS = frozenset(
    {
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
# What cannot be put into a header on the wire: control characters other than
# a tab. A value that holds one is accepted when the file is loaded, as the
# reference says, and requests that would carry it are not sent.
_UNSENDABLE = re.compile(r"[\x00-\x08\x0a-\x1f\x7f]")
_MAPPED_IPV4 = ipaddress.IPv6Network("::ffff:0:0/96")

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
    # Names of the settings that cannot be sent as written ("user_agent" or a
    # header name). Never their values.
    unsendable: tuple[str, ...] = ()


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
        """A JSON-ready description for events and state.

        Header values are left out, and a user agent that does not print as it
        is written is given in a form that does.
        """
        return {
            "sha256": self.sha256,
            "programmes": [
                {
                    "name": programme.name,
                    "include": [str(pattern) for pattern in programme.include],
                    "exclude": [str(pattern) for pattern in programme.exclude],
                    "requests_per_second": programme.request.rate_limit.requests_per_second,
                    "concurrency": programme.request.rate_limit.concurrency,
                    "user_agent": _shown(programme.request.user_agent or "") or None,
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
    elif not _is_number(data["version"]) or data["version"] != SCOPE_VERSION:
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
        # Names are compared as they are written, before any cleaning for display.
        written: list[str] = []
        for index, raw in enumerate(raw_programmes):
            programme = _parse_programme(raw, f"programmes[{index}]", problems, warnings, written)
            if programme is not None:
                programmes.append(programme)
        problems.extend(
            f"programme name {name!r} is used more than once"
            for name in sorted({name for name in written if written.count(name) > 1})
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


def _shown(text: str) -> str:
    """Text from the scope file as it is shown and stored: untouched when it prints as it is."""
    return text if text.isprintable() else clean_text(text)


def _parse_programme(
    raw: Any, where: str, problems: list[str], warnings: list[str], written: list[str]
) -> Programme | None:
    if not isinstance(raw, dict):
        problems.append(f"{where}: must be a mapping")
        return None
    before = len(problems)
    _reject_unknown_keys(raw, {"name", "include", "exclude", "request"}, where, problems)

    name = raw.get("name")
    if not isinstance(name, str) or not _shown(name.strip()):
        # A name made only of whitespace or control characters is no name.
        problems.append(f"{where}: 'name' is missing or empty")
        name = ""
    name = name.strip()
    if name:
        written.append(name)
    # The name is a label for output and nothing else, so it is kept in a form
    # that is safe to print.
    shown = _shown(name)
    label = f"{where} ({clean_text(shown, 60)})" if shown else where
    if shown != name:
        warnings.append(
            f"{label}: 'name' contains a character that does not print; it is used as {shown!r}"
        )
    name = shown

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
        request = _parse_request(raw["request"], f"{label}.request", problems, warnings)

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
        if isinstance(pattern.network, ipaddress.IPv6Network) and pattern.network.overlaps(
            _MAPPED_IPV4
        ):
            warnings.append(
                f"{where}[{index}]: {entry!r} does not cover IPv4-mapped addresses: "
                "those are matched as IPv4 addresses"
            )
        yield pattern


def parse_pattern(raw: str) -> Pattern:
    """Parse one include or exclude entry. Raises ValueError with a readable reason."""
    text = raw.strip()
    if not text or text != raw:
        raise ValueError(f"pattern {raw!r} is empty or has surrounding whitespace")
    if "[" in text or "]" in text:
        raise ValueError(f"pattern {raw!r}: write the address bare, without square brackets")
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
        prefix = text.partition("/")[2]
        if not (prefix.isascii() and prefix.isdigit()):
            # A netmask after the slash is not CIDR notation, and a path is not a range.
            raise ValueError(
                f"pattern {raw!r} is not a host, an address or a CIDR range such as 192.0.2.0/28"
            )
        try:
            network = ipaddress.ip_network(text, strict=True)
        except ValueError as exc:
            raise ValueError(f"pattern {raw!r} is not a valid CIDR range ({exc})") from exc
        return Pattern(raw=raw, kind="cidr", network=_unmapped(network))
    try:
        host = parse_host(text, allow_port=False)
    except InvalidHostError as exc:
        raise ValueError(f"pattern {raw!r}: {exc}") from exc
    if host.ip is not None:
        return Pattern(raw=raw, kind="ip", network=ipaddress.ip_network(host.ip))
    return Pattern(raw=raw, kind="host", name=host.name)


def _unmapped(
    network: ipaddress.IPv4Network | ipaddress.IPv6Network,
) -> ipaddress.IPv4Network | ipaddress.IPv6Network:
    """A range of IPv4-mapped IPv6 addresses as the IPv4 range it stands for (rule 15)."""
    if isinstance(network, ipaddress.IPv6Network) and network.subnet_of(_MAPPED_IPV4):
        address = int(network.network_address) & 0xFFFFFFFF
        return ipaddress.IPv4Network((address, network.prefixlen - 96))
    return network


def _parse_request(
    raw: Any, where: str, problems: list[str], warnings: list[str]
) -> RequestSettings:
    if not isinstance(raw, dict):
        problems.append(f"{where}: must be a mapping")
        return RequestSettings()
    _reject_unknown_keys(raw, {"user_agent", "headers", "rate_limit"}, where, problems)

    unsendable: list[str] = []
    user_agent: str | None = None
    if "user_agent" in raw:
        value = raw["user_agent"]
        if not isinstance(value, str) or not value.strip():
            problems.append(f"{where}.user_agent: must be a non-empty string")
        else:
            user_agent = value.strip()
            if _check_sendable(user_agent, f"{where}.user_agent", "it", warnings):
                unsendable.append("user_agent")

    headers: list[tuple[str, str]] = []
    if "headers" in raw:
        headers = _parse_headers(raw["headers"], f"{where}.headers", problems, warnings)
        unsendable.extend(name for name, text in headers if _UNSENDABLE.search(text))

    rate_limit = RateLimit()
    if "rate_limit" in raw:
        rate_limit = _parse_rate_limit(raw["rate_limit"], f"{where}.rate_limit", problems)
    return RequestSettings(
        user_agent=user_agent,
        headers=tuple(headers),
        rate_limit=rate_limit,
        unsendable=tuple(unsendable),
    )


def _check_sendable(value: str, where: str, what: str, warnings: list[str]) -> bool:
    """Warn about a header value that is odd on the wire. True when it cannot be sent at all."""
    if _UNSENDABLE.search(value):
        warnings.append(
            f"{where}: {what} contains a control character and cannot be sent; "
            "no HTTP request will be made to this programme's hosts"
        )
        return True
    if not value.isascii():
        warnings.append(f"{where}: {what} is not ASCII and is sent as UTF-8")
    return False


def _parse_headers(
    raw: Any, where: str, problems: list[str], warnings: list[str]
) -> list[tuple[str, str]]:
    if not isinstance(raw, dict):
        problems.append(f"{where}: must be a mapping of header names to values")
        return []
    headers: dict[str, tuple[str, str]] = {}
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
        if not isinstance(value, str):
            problems.append(f"{where}: the value of {name!r} must be a quoted string")
            continue
        if lowered in CONNECTION_HEADERS:
            warnings.append(
                f"{where}: header {name!r} acts on the connection itself; it is sent as written"
            )
        if lowered in headers:
            # Two spellings of one header name. The reference allows it; a
            # request can only carry one of them, and that is the last.
            earlier = headers.pop(lowered)[0]
            warnings.append(
                f"{where}: header {name!r} is also given as {earlier!r}; the last one is used"
            )
        headers[lowered] = (name, value.strip())
    for name, text in headers.values():
        _check_sendable(text, where, f"the value of {name!r}", warnings)
    return list(headers.values())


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


def _is_number(value: Any) -> bool:
    """An integer or a float. YAML's true and false are not numbers."""
    return isinstance(value, int | float) and not isinstance(value, bool)


def _is_positive_number(value: Any) -> bool:
    return _is_number(value) and math.isfinite(value) and value > 0
