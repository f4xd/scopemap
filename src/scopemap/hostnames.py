"""Host normalisation.

Every host the tool handles goes through parse_host() before it is compared
with the scope, stored or used in a request, so that the form that was checked
is the form that is used. A host is taken as it is written (rules 1, 23 and 24
of the scope reference): only a port and then one trailing dot are taken off,
nothing is trimmed, nothing is converted from Unicode, and an IPv4 address in
any notation but the usual one is no host at all.
"""

from __future__ import annotations

import ipaddress
import re
from dataclasses import dataclass

MAX_HOST_LENGTH = 253

IPAddress = ipaddress.IPv4Address | ipaddress.IPv6Address

# Addresses that lead back to this machine or its own network, not to a target
# on the internet: loopback, private, link-local, carrier-grade NAT, multicast
# and reserved space. Documentation ranges are deliberately not in this list.
_LOCAL_NETWORKS = tuple(
    ipaddress.ip_network(network)
    for network in (
        "0.0.0.0/8",
        "10.0.0.0/8",
        "100.64.0.0/10",
        "127.0.0.0/8",
        "169.254.0.0/16",
        "172.16.0.0/12",
        "192.168.0.0/16",
        "224.0.0.0/3",
        "::/127",
        "fc00::/7",
        "fe80::/10",
        "ff00::/8",
    )
)

_LABEL = re.compile(r"[a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9_])?")
_PORT = re.compile(r"[0-9]{1,5}")
_NUMERIC_LABEL = re.compile(r"[0-9]+|0x[0-9a-f]*")
# Characters that never belong in a host: whitespace, control characters, URL
# delimiters, userinfo, percent-encoding and IPv6 zone identifiers.
_FORBIDDEN = re.compile(r"[\s\x00-\x1f\x7f/\\?#@%]")


class InvalidHostError(ValueError):
    """The text is not a host name or IP address the tool is willing to handle."""


@dataclass(frozen=True, slots=True)
class Host:
    """A normalised host: lower-case ASCII name or canonical IP text."""

    name: str
    ip: IPAddress | None = None

    def __str__(self) -> str:
        return self.name


def format_ip(ip: IPAddress) -> str:
    """Canonical text of an address, identical on every supported Python version.

    IPv6 follows RFC 5952 on the 16-bit groups. An IPv4-mapped address is not
    given the mixed notation, because str() changed its mind about that
    between Python versions. Hosts and scope entries never arrive here in that
    form: parse_host() turns them into the IPv4 address first.
    """
    if isinstance(ip, ipaddress.IPv4Address):
        return str(ip)
    packed = ip.packed
    groups = [int.from_bytes(packed[i : i + 2], "big") for i in range(0, 16, 2)]
    best_start, best_len = -1, 0
    start, length = -1, 0
    for index, group in enumerate(groups):
        if group == 0:
            if start == -1:
                start, length = index, 0
            length += 1
            if length > best_len:
                best_start, best_len = start, length
        else:
            start, length = -1, 0
    hextets = [f"{group:x}" for group in groups]
    if best_len >= 2:
        head = ":".join(hextets[:best_start])
        tail = ":".join(hextets[best_start + best_len :])
        return f"{head}::{tail}"
    return ":".join(hextets)


def unmapped(address: IPAddress) -> IPAddress:
    """The IPv4 address inside an IPv4-mapped IPv6 address; any other address as it is."""
    if isinstance(address, ipaddress.IPv6Address) and address.ipv4_mapped is not None:
        return address.ipv4_mapped
    return address


def address_key(text: str) -> str:
    """One spelling per address, so that two notations of it are paced as one.

    Text that is not an address is returned as it came.
    """
    try:
        address: IPAddress = ipaddress.ip_address(text)
    except ValueError:
        return text
    return format_ip(unmapped(address))


def _check_port(text: str) -> None:
    if not _PORT.fullmatch(text) or int(text) > 65535:
        raise InvalidHostError(f"invalid port {text!r}")


def _ipv6(text: str) -> Host:
    try:
        address = ipaddress.IPv6Address(text)
    except ValueError as exc:
        raise InvalidHostError(f"invalid IPv6 address {text!r}") from exc
    # Rule 15 of the scope reference: an IPv4-mapped IPv6 address is the IPv4
    # address it wraps, for matching and for everything after it.
    plain = unmapped(address)
    return Host(format_ip(plain), plain)


def parse_host(raw: str, *, allow_port: bool = True) -> Host:
    """Normalise a host as the scope rules require.

    Case is folded and a trailing dot and a port are dropped. Nothing else is
    changed: white space is not trimmed, a name that is not ASCII is not
    converted, and a label that starts with xn-- is kept as it is written,
    neither decoded nor checked. Raises InvalidHostError for anything that is
    not a plain host name or IP address.
    """
    text = raw
    if not text:
        raise InvalidHostError("empty host")
    if not text.isascii():
        raise InvalidHostError(f"host {raw!r} is not ASCII (write the xn-- form of the name)")
    if _FORBIDDEN.search(text):
        raise InvalidHostError(f"invalid character in host {raw!r}")

    if text.startswith("["):
        end = text.find("]")
        if end == -1:
            raise InvalidHostError(f"unterminated IPv6 literal {raw!r}")
        rest = text[end + 1 :]
        if rest:
            if not allow_port or not rest.startswith(":"):
                raise InvalidHostError(f"unexpected text after IPv6 literal in {raw!r}")
            _check_port(rest[1:])
        return _ipv6(text[1:end])

    colons = text.count(":")
    if colons >= 2:
        return _ipv6(text)
    if colons == 1:
        if not allow_port:
            raise InvalidHostError(f"a port is not allowed here: {raw!r}")
        text, _, port = text.partition(":")
        _check_port(port)

    text = text.lower().removesuffix(".")
    if not text or len(text) > MAX_HOST_LENGTH:
        raise InvalidHostError(f"empty or over-long host {raw!r}")

    labels = text.split(".")
    for label in labels:
        if not _LABEL.fullmatch(label):
            raise InvalidHostError(f"invalid label {label!r} in host {raw!r}")

    if _NUMERIC_LABEL.fullmatch(labels[-1]):
        # A name that ends in a number is an IPv4 address in four decimal parts
        # or nothing (rules 23 and 24): no other notation of an address passes
        # as a name, and none is translated. A number is a label of digits, or
        # 0x followed by hexadecimal digits or by nothing, because some
        # resolvers read a name that ends in one as an address.
        try:
            address = ipaddress.IPv4Address(text)
        except ValueError as exc:
            raise InvalidHostError(f"not a valid IPv4 address: {raw!r}") from exc
        return Host(format_ip(address), address)
    return Host(text)


def parent_domains(name: str) -> list[str]:
    """Ancestors of a host name from the nearest up, without the top-level label."""
    labels = name.split(".")
    return [".".join(labels[i:]) for i in range(1, len(labels) - 1)]


def is_local_address(text: str) -> bool:
    """True for an address on this machine or its own network, false for a public one."""
    try:
        address: IPAddress = ipaddress.ip_address(text)
    except ValueError:
        return False
    address = unmapped(address)
    return any(
        address.version == network.version and address in network for network in _LOCAL_NETWORKS
    )
