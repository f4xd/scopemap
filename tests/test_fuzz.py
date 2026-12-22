"""Text from outside never makes a parser raise anything but its own error.

A small, fixed-seed run of the kind of fuzzing that found a real fault during
development (half a surrogate pair in a URL from a web archive).
"""

from __future__ import annotations

import contextlib
import random
from datetime import UTC, datetime

from scopemap.hostnames import InvalidHostError, is_local_address, parse_host
from scopemap.htmlparse import decode_body, is_html, parse_page
from scopemap.probe import redirect_target
from scopemap.ratelimit import parse_retry_after
from scopemap.scope import ScopeError, parse_pattern, parse_scope
from scopemap.text import clean_text, writable
from scopemap.tls import certificate_info
from scopemap.urls import split_url

PIECES = [
    *"abcxyzABC0123456789.-_:/[]%@*\\ \t\n\r\x00\x1f\x7f?#&=+~!$'(),",
    chr(0xFC),
    chr(0x3002),
    chr(0xFF0E),
    chr(0x200D),
    chr(0x202E),
    chr(0x1F600),
    chr(0x0301),
    chr(0xD800),
    chr(0xDFFF),
    chr(0xFFFD),
    chr(0x130),
    chr(0xDF),
    "xn--",
    "example",
    ".com",
    "http://",
    "https://",
    "//",
    "::",
    "192.0.2.",
    "0x7f",
]
MARKUP = [
    "<", ">", "title", "script", " src=", "'", '"', "/", "link", " rel=icon", " href=", "base",
    "svg", "!--", "-->", "&amp;", "&#x", ";", "=", "\n", "a", "http://x.example/", "[::1",
    chr(0xD800), chr(0x1F600), "<![CDATA[", "]]>", "meta charset=", "\x00",
]  # fmt: skip
CHARSETS = [
    None, "text/html", "x; charset=utf-16", "x; charset=utf-7", "x; charset=idna",
    "x; charset=punycode", "x; charset=unicode_escape", "x; charset=undefined", "x; charset=hex",
    "x; charset=bz2", "x; charset=rot13", "x; charset=", "x; charset=\x00",
]  # fmt: skip
MOMENT = datetime(2026, 12, 22, tzinfo=UTC)


def text(rng: random.Random, pieces: list[str], longest: int) -> str:
    return "".join(rng.choice(pieces) for _ in range(rng.randint(0, longest)))


def test_host_url_and_header_parsers() -> None:
    rng = random.Random(1234)
    for _ in range(4000):
        value = text(rng, PIECES, 40)
        try:
            host = parse_host(value)
        except InvalidHostError:
            pass
        else:
            # Whatever is accepted is already in its final form, and is safe to write.
            assert parse_host(host.name).name == host.name
            assert writable(host.name) == host.name
        for candidate in (value, "https://" + value, "https://www.example.com/" + value):
            parts = split_url(candidate)
            if parts is not None:
                assert split_url(parts.url) == parts
                assert parts.url.isascii()
        with contextlib.suppress(ValueError):
            parse_pattern(value)
        assert "\n" not in clean_text(value)
        writable(clean_text(value)).encode("utf-8")
        redirect_target("https://www.example.com/a", value)
        parse_retry_after(value, now=MOMENT)
        is_local_address(value)


def test_page_body_and_certificate_parsers() -> None:
    rng = random.Random(4321)
    for _ in range(1500):
        page = parse_page(text(rng, MARKUP, 80), "https://www.example.com/app/")
        for url in (*page.scripts, *page.icons):
            assert split_url(url) is not None
        raw = bytes(rng.randrange(256) for _ in range(rng.randint(0, 120)))
        decoded = decode_body(raw, rng.choice(CHARSETS))
        parse_page(decoded, "https://www.example.com/")
        is_html(text(rng, PIECES, 10), raw)
        assert certificate_info(raw, verified=False).names == ()


def test_scope_files_made_of_rubbish_are_refused_cleanly() -> None:
    rng = random.Random(99)
    yaml_pieces = [*PIECES, "\n", ": ", "- ", "  "]
    for _ in range(400):
        entries = ", ".join(repr(text(rng, PIECES, 12)) for _ in range(3))
        document = f"version: 1\nprogrammes:\n  - name: a\n    include: [{entries}]\n"
        try:
            scope = parse_scope(document)
        except ScopeError:
            pass
        else:
            scope.check(text(rng, PIECES, 20))
        with contextlib.suppress(ScopeError):
            parse_scope(text(rng, yaml_pieces, 60))
