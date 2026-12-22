"""Scope file: loading, validation and matching.

The format is fixed by the shared reference in docs/scope-file.md, and both
tools that read it must accept and refuse exactly the same files. Loading is
strict on purpose: a typo must stop the run, not change what is in scope.
The file is read as it was written (see yamltree), because the reference also
fixes how a value may be written: which words may stand without quotes, and
that numbers stand plainly and within bounds.
"""

from __future__ import annotations

import hashlib
import ipaddress
import re
from collections import Counter
from collections.abc import Iterator
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Literal

from scopemap.hostnames import Host, InvalidHostError, format_ip, parse_host
from scopemap.text import ELLIPSIS, clean_text
from scopemap.yamltree import (
    Map,
    Node,
    Scalar,
    Seq,
    TreeError,
    is_plain_word,
    is_reserved_word,
    read_tree,
)

SCOPE_VERSION = 1
MAX_SCOPE_BYTES = 1_048_576
MAX_NAME_LENGTH = 100

DEFAULT_REQUESTS_PER_SECOND = 2.0
DEFAULT_CONCURRENCY = 4
MAX_REQUESTS_PER_SECOND = 1000
MAX_CONCURRENCY = 1000

# Rule 7: a header is refused when proxies use its name to say where a request
# came from or where it should go, because sending it would spoof origin or
# identity. The rule is a pattern, not a list: these names, every name that
# contains "forwarded", and every name with one of these endings.
SPOOFING_NAMES = frozenset(
    {
        "via",
        "forwarded",
        "x-host",
        "x-original-host",
        "x-http-host-override",
        "x-original-url",
        "x-rewrite-url",
        "x-http-method-override",
        "x-http-method",
        "x-method-override",
    }
)
SPOOFING_PART = "forwarded"
SPOOFING_ENDINGS = ("-ip", "-addr", "clientip")
# Refused by the shared reference because the HTTP client owns them or because
# they change how the connection behaves. A Host header in particular would
# send a request somewhere other than the host that was checked against scope.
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
# Rule 16: a header value or a user agent holds printable ASCII and tabs, is
# not empty and has no blank at either end. Nothing that passes can break out
# of its header line.
_HEADER_VALUE = re.compile(r"[\x21-\x7e](?:[\x20-\x7e\t]*[\x21-\x7e])?")
# Rule 20: numbers stand in plain decimal digits, without a leading zero. A
# rate has at most four digits before the point and three after it, a
# concurrency at most four digits.
_RATE = re.compile(r"(?:0|[1-9][0-9]{0,3})(?:\.[0-9]{1,3})?")
_COUNT = re.compile(r"[1-9][0-9]{0,3}")
# Rule 22: the white space taken off both ends of a programme name. These are
# the code points the rule lists, which is what Unicode calls white space, and
# nothing else: not U+001C to U+001F, which Python's own strip() would take,
# and not the byte order mark, which trim() takes in JavaScript.
_SURROUNDING = "".join(
    chr(code)
    for code in (
        *range(0x09, 0x0E),
        *(0x20, 0x85, 0xA0, 0x1680),
        *range(0x2000, 0x200B),
        *(0x2028, 0x2029, 0x202F, 0x205F, 0x3000),
    )
)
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


def is_spoofing_header(name: str) -> bool:
    """True for a header name that rule 7 refuses, in any capitalisation."""
    lowered = name.lower()
    return (
        lowered in SPOOFING_NAMES or SPOOFING_PART in lowered or lowered.endswith(SPOOFING_ENDINGS)
    )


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
    # Rule 22 holds for text as it does for a file: at most 1 MiB as UTF-8.
    if len(text) > MAX_SCOPE_BYTES or len(text.encode("utf-8", "surrogatepass")) > MAX_SCOPE_BYTES:
        raise ScopeError([f"larger than {MAX_SCOPE_BYTES} bytes"], origin)
    try:
        root = read_tree(text)
    except TreeError as exc:
        raise ScopeError(exc.problems, origin) from exc
    if not isinstance(root, Map):
        raise ScopeError(
            ["the top level must be a mapping with 'version' and 'programmes'"], origin
        )

    problems: list[str] = []
    warnings: list[str] = []
    _reject_unknown_keys(root, {"version", "programmes"}, "top level", problems)

    version = root.get("version")
    if version is None:
        problems.append(f"'version' is missing (this tool reads version {SCOPE_VERSION})")
    elif not (isinstance(version, Scalar) and version.plain and version.text == str(SCOPE_VERSION)):
        problems.append(
            f"unsupported version {_written(version)} (this tool reads version {SCOPE_VERSION}, "
            f"written as a bare {SCOPE_VERSION})"
        )

    programmes: list[Programme] = []
    listed = root.get("programmes")
    if listed is None:
        problems.append("'programmes' is missing")
    elif not isinstance(listed, Seq) or not listed.items:
        problems.append("'programmes' must be a non-empty list")
    else:
        names: list[str] = []
        for index, item in enumerate(listed.items):
            programme = _parse_programme(item, f"programmes[{index}]", problems, warnings, names)
            if programme is not None:
                programmes.append(programme)
        problems.extend(
            f"programme name {name!r} is used more than once"
            for name, times in sorted(Counter(names).items())
            if times > 1
        )

    if problems:
        raise ScopeError(problems, origin)
    digest = hashlib.sha256(text.encode("utf-8")).hexdigest()
    return Scope(tuple(programmes), sha256=digest, origin=origin, warnings=tuple(warnings))


def _reject_unknown_keys(mapping: Map, allowed: set[str], where: str, problems: list[str]) -> None:
    for key, _ in mapping.entries:
        shown = clean_text(key.text, 60)
        if key.style == "block":
            # Rule 19: a key of the format is a plain word or stands in quotes.
            problems.append(
                f"{where}: the key {shown!r} is a block scalar (| or >); write it plainly"
            )
        elif key.text not in allowed:
            expected = ", ".join(sorted(allowed))
            problems.append(f"{where}: unknown key {shown!r} (expected one of: {expected})")


def _written(node: Node) -> str:
    """A value as it stands in the file, in a form that is safe to put into a message."""
    if isinstance(node, Seq):
        return "a list"
    if isinstance(node, Map):
        return "a mapping"
    if node.plain:
        return clean_text(node.text, 60) or "nothing"
    return repr(node.text) if len(node.text) <= 60 else repr(node.text[:60]) + ELLIPSIS


def _string(node: Node, where: str, problems: list[str], *, echo: bool = True) -> str | None:
    """The text at a place where the format expects a string (rule 19).

    A string stands on one line, in single or double quotes or as a plain
    word. Returns None after noting the problem. With echo off the message
    does not repeat the value: header values are never shown.
    """
    if not isinstance(node, Scalar):
        problems.append(f"{where}: must be a string, not {_written(node)}")
        return None
    if node.style == "block":
        problems.append(
            f"{where}: a block scalar (| or >) is not allowed; write the value on one line, "
            "in quotes"
        )
        return None
    if not node.one_line:
        problems.append(f"{where}: must be written on one line")
        return None
    if node.plain and not is_plain_word(node.text):
        if not node.text:
            problems.append(f"{where}: has no value")
            return None
        shown = f"unquoted {clean_text(node.text, 60)}" if echo else "the unquoted value"
        if is_reserved_word(node.text):
            reason = "is a word YAML may read as something else"
        else:
            reason = (
                "is not a plain word (ASCII letters, digits, dots, hyphens and underscores, "
                "starting with a letter)"
            )
        problems.append(f"{where}: {shown} {reason}; put it in quotes")
        return None
    return node.text


def _parse_programme(
    node: Node, where: str, problems: list[str], warnings: list[str], names: list[str]
) -> Programme | None:
    if not isinstance(node, Map):
        problems.append(f"{where}: must be a mapping")
        return None
    before = len(problems)
    _reject_unknown_keys(node, {"name", "include", "exclude", "request"}, where, problems)

    name = _parse_name(node.get("name"), where, problems)
    if name:
        names.append(name)
    label = f"{where} ({name})" if name else where

    include: tuple[Pattern, ...] = ()
    listed = node.get("include")
    if not isinstance(listed, Seq) or not listed.items:
        problems.append(f"{label}: 'include' must list at least one pattern")
    else:
        include = tuple(_parse_patterns(listed, f"{label}.include", problems, warnings))
    exclude: tuple[Pattern, ...] = ()
    excluded = node.get("exclude")
    if excluded is not None:
        exclude = tuple(_parse_patterns(excluded, f"{label}.exclude", problems, warnings))
    request = RequestSettings()
    asked = node.get("request")
    if asked is not None:
        request = _parse_request(asked, f"{label}.request", problems)

    if len(problems) > before:
        return None
    return Programme(name=name, include=include, exclude=exclude, request=request)


def _parse_name(node: Node | None, where: str, problems: list[str]) -> str:
    """A programme name by rule 22, or "" after noting what is wrong with it."""
    if node is None or (isinstance(node, Scalar) and node.plain and not node.text):
        problems.append(f"{where}: 'name' is missing or empty")
        return ""
    text = _string(node, f"{where}.name", problems)
    if text is None:
        return ""
    name = text.strip(_SURROUNDING)
    if not name:
        problems.append(f"{where}: 'name' is missing or empty")
    elif len(name) > MAX_NAME_LENGTH:
        problems.append(f"{where}: 'name' is longer than {MAX_NAME_LENGTH} characters")
    elif not name.isprintable():
        problems.append(f"{where}: 'name' contains a character that does not print")
    else:
        return name
    return ""


def _parse_patterns(
    node: Node, where: str, problems: list[str], warnings: list[str]
) -> Iterator[Pattern]:
    if not isinstance(node, Seq):
        problems.append(f"{where}: must be a list of patterns (use [] for none)")
        return
    for index, item in enumerate(node.items):
        entry = _string(item, f"{where}[{index}]", problems)
        if entry is None:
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
    if not text.isascii():
        raise ValueError(
            f"pattern {raw!r} is not ASCII; for a name with other letters write its xn-- form"
        )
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
        if isinstance(network, ipaddress.IPv6Network) and network.subnet_of(_MAPPED_IPV4):
            plain = ipaddress.IPv4Network(
                (int(network.network_address) & 0xFFFFFFFF, network.prefixlen - 96)
            )
            raise ValueError(
                f"pattern {raw!r} is a range of IPv4-mapped IPv6 addresses; write the IPv4 "
                f"range, {plain}"
            )
        return Pattern(raw=raw, kind="cidr", network=network)
    try:
        host = parse_host(text, allow_port=False)
    except InvalidHostError as exc:
        raise ValueError(f"pattern {raw!r}: {exc}") from exc
    if host.ip is None:
        return Pattern(raw=raw, kind="host", name=host.name)
    if text.endswith("."):
        raise ValueError(
            f"pattern {raw!r} is an address followed by a dot; write the address, {host.name}"
        )
    if ":" in text and host.ip.version == 4:
        # parse_host has already turned it into the IPv4 address (rule 15). As
        # an entry it has to be written that way in the first place (rule 18).
        raise ValueError(
            f"pattern {raw!r} is an IPv4-mapped IPv6 address; write the IPv4 address, {host.name}"
        )
    return Pattern(raw=raw, kind="ip", network=ipaddress.ip_network(host.ip))


def _parse_request(node: Node, where: str, problems: list[str]) -> RequestSettings:
    if not isinstance(node, Map):
        problems.append(f"{where}: must be a mapping")
        return RequestSettings()
    _reject_unknown_keys(node, {"user_agent", "headers", "rate_limit"}, where, problems)

    user_agent: str | None = None
    agent = node.get("user_agent")
    if agent is not None:
        text = _string(agent, f"{where}.user_agent", problems, echo=False)
        if text is not None:
            wrong = _value_problem(text)
            if wrong is None:
                user_agent = text
            else:
                problems.append(f"{where}.user_agent: {wrong}")

    headers: tuple[tuple[str, str], ...] = ()
    listed = node.get("headers")
    if listed is not None:
        headers = _parse_headers(listed, f"{where}.headers", problems)

    rate_limit = RateLimit()
    limits = node.get("rate_limit")
    if limits is not None:
        rate_limit = _parse_rate_limit(limits, f"{where}.rate_limit", problems)
    return RequestSettings(user_agent=user_agent, headers=headers, rate_limit=rate_limit)


def _value_problem(text: str) -> str | None:
    """Why a header value or a user agent breaks rule 16. None when it does not."""
    if not text:
        return "must not be empty"
    if text[0] in " \t" or text[-1] in " \t":
        return "must not begin or end with a space or a tab"
    if not _HEADER_VALUE.fullmatch(text):
        return "may only hold printable ASCII characters and tabs"
    return None


def _parse_headers(node: Node, where: str, problems: list[str]) -> tuple[tuple[str, str], ...]:
    if not isinstance(node, Map):
        problems.append(f"{where}: must be a mapping of header names to values")
        return ()
    headers: list[tuple[str, str]] = []
    spellings: dict[str, str] = {}
    for key, value in node.entries:
        name = _string(key, f"{where}: a header name", problems)
        if name is None:
            continue
        if not _HEADER_NAME.fullmatch(name):
            problems.append(f"{where}: {name!r} is not a valid header name")
            continue
        lowered = name.lower()
        if is_spoofing_header(name):
            problems.append(f"{where}: header {name!r} is refused (it spoofs origin or identity)")
            continue
        if lowered in CLIENT_OWNED_HEADERS:
            problems.append(
                f"{where}: header {name!r} is refused (the HTTP client owns it, or it changes "
                "how the connection behaves)"
            )
            continue
        if lowered in spellings:
            problems.append(
                f"{where}: header {name!r} is also given as {spellings[lowered]!r}; names that "
                "differ only in case are the same header"
            )
            continue
        spellings[lowered] = name
        text = _string(value, f"{where}: the value of {name!r}", problems, echo=False)
        if text is None:
            continue
        wrong = _value_problem(text)
        if wrong is not None:
            problems.append(f"{where}: the value of {name!r} {wrong}")
            continue
        headers.append((name, text))
    return tuple(headers)


def _parse_rate_limit(node: Node, where: str, problems: list[str]) -> RateLimit:
    if not isinstance(node, Map):
        problems.append(f"{where}: must be a mapping")
        return RateLimit()
    _reject_unknown_keys(node, {"requests_per_second", "concurrency"}, where, problems)

    rate = DEFAULT_REQUESTS_PER_SECOND
    written = node.get("requests_per_second")
    if written is not None:
        digits = _digits(written, _RATE)
        if digits is not None and 0 < float(digits) <= MAX_REQUESTS_PER_SECOND:
            rate = float(digits)
        else:
            problems.append(
                f"{where}.requests_per_second: must be a number from 0.001 to "
                f"{MAX_REQUESTS_PER_SECOND} in plain digits, with at most three decimals, such "
                f"as 2 or 0.5, got {_written(written)}"
            )

    concurrency = DEFAULT_CONCURRENCY
    written = node.get("concurrency")
    if written is not None:
        digits = _digits(written, _COUNT)
        if digits is not None and int(digits) <= MAX_CONCURRENCY:
            concurrency = int(digits)
        else:
            problems.append(
                f"{where}.concurrency: must be a whole number from 1 to {MAX_CONCURRENCY} in "
                f"plain digits, such as 4, got {_written(written)}"
            )
    return RateLimit(requests_per_second=rate, concurrency=concurrency)


def _digits(node: Node, pattern: re.Pattern[str]) -> str | None:
    """The text of a number that is written plainly (rule 20), or None."""
    if isinstance(node, Scalar) and node.plain and pattern.fullmatch(node.text):
        return node.text
    return None
