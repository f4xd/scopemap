from __future__ import annotations

import codecs

import pytest

from scopemap.htmlparse import decode_body, is_html, parse_page

BASE = "https://www.example.com/app/index.html"


@pytest.mark.parametrize(
    ("html", "expected"),
    [
        ("<html><head><title>Example</title></head></html>", "Example"),
        ("<title>\n  Sign   in \t to Example\n</title>", "Sign in to Example"),
        ("<title>Tom &amp; Jerry &#8211; home</title>", "Tom & Jerry \N{EN DASH} home"),
        ("<title>first</title><title>second</title>", "first"),
        ("<svg><title>icon</title></svg><title>page</title>", "page"),
        ("<TITLE>Upper</TITLE>", "Upper"),
        ("<title>never closed", "never closed"),
        ("<title></title>", None),
        ("<title>   </title>", None),
        ("<p>no title here</p>", None),
        ("", None),
        ("<title>a\x00b\x1fc</title>", "a b c"),
    ],
)
def test_title(html: str, expected: str | None) -> None:
    assert parse_page(html, BASE).title == expected


def test_title_is_bounded() -> None:
    title = parse_page("<title>" + "x" * 5000 + "</title>", BASE).title
    assert title is not None
    assert len(title) == 200
    assert title.endswith("\N{HORIZONTAL ELLIPSIS}")


def test_markup_in_a_title_stays_text() -> None:
    page = parse_page('<title>a<script src="/evil.js"></script>b</title><p>x</p>', BASE)
    assert page.scripts == ()
    assert page.title is not None
    assert page.title.startswith("a")
    assert page.title.endswith("b")


def test_scripts_are_resolved_and_deduplicated() -> None:
    html = """
    <html><head>
      <script src="/static/app.js"></script>
      <script src="vendor.js?v=3"></script>
      <script src="//cdn.example.net/lib.js"></script>
      <script src="https://API.example.com:443/sdk.js#frag"></script>
      <script src="/static/app.js"></script>
      <script>var inline = 1;</script>
      <script src=""></script>
      <script src="javascript:alert(1)"></script>
      <script src="data:text/javascript,alert(1)"></script>
      <link rel="modulepreload" href="/static/chunk.mjs">
      <link rel="preload" as="script" href="/static/early.js">
      <link rel="preload" as="style" href="/static/site.css">
      <link rel="stylesheet" href="/static/site.css">
    </head></html>
    """
    assert parse_page(html, BASE).scripts == (
        "https://www.example.com/static/app.js",
        "https://www.example.com/app/vendor.js?v=3",
        "https://cdn.example.net/lib.js",
        "https://api.example.com/sdk.js",
        "https://www.example.com/static/chunk.mjs",
        "https://www.example.com/static/early.js",
    )


def test_base_href_is_used() -> None:
    html = '<base href="https://static.example.com/v2/"><script src="main.js"></script>'
    assert parse_page(html, BASE).scripts == ("https://static.example.com/v2/main.js",)
    odd = '<base href="ftp://files.example.com/"><script src="main.js"></script>'
    assert parse_page(odd, BASE).scripts == ("https://www.example.com/app/main.js",)


def test_icons() -> None:
    html = """
    <link rel="icon" href="/img/favicon.png">
    <link rel="SHORTCUT ICON" href="fav.ico">
    <link rel="apple-touch-icon" href="/img/touch.png">
    <link rel="icon">
    """
    assert parse_page(html, BASE).icons == (
        "https://www.example.com/img/favicon.png",
        "https://www.example.com/app/fav.ico",
    )


def test_the_number_of_links_is_bounded() -> None:
    html = "".join(f'<script src="/s/{n}.js"></script>' for n in range(1000))
    assert len(parse_page(html, BASE).scripts) == 300


def test_broken_markup_does_not_raise() -> None:
    for html in ("<", "<<<>>>", "<script src=", "<title><![CDATA[", "<!--", "</title></svg>" * 50):
        parse_page(html, BASE)
    assert parse_page('<script src="http://[::1/x.js"></script>', BASE).scripts == ()


@pytest.mark.parametrize(
    ("body", "content_type", "expected"),
    [
        (b"caf\xc3\xa9", "text/html; charset=utf-8", "caf\xe9"),
        (b"caf\xe9", "text/html; charset=ISO-8859-1", "caf\xe9"),
        (b"caf\xe9", 'text/html; charset="latin-1"', "caf\xe9"),
        (b"caf\xc3\xa9", "text/html", "caf\xe9"),
        (b"caf\xc3\xa9", None, "caf\xe9"),
        (codecs.BOM_UTF8 + b"hi", None, "hi"),
        ("hi".encode("utf-16"), None, "hi"),
        (
            b'<meta charset="windows-1252"><p>caf\xe9',
            "text/html",
            '<meta charset="windows-1252"><p>caf\xe9',
        ),
        (b"plain", "text/html; charset=no-such-charset", "plain"),
        (b"plain", "text/html; charset=zlib", "plain"),
        # Codecs that are not character sets of web pages are not honoured.
        (b"+ADw-b+AD4-", "text/html; charset=utf-7", "+ADw-b+AD4-"),
        (b"\\x41\\p", "text/html; charset=unicode_escape", "\\x41\\p"),
        (b"xn--bcher-kva", "text/html; charset=idna", "xn--bcher-kva"),
        (b'<meta charset="utf-7">+ADw-', None, '<meta charset="utf-7">+ADw-'),
        (
            b"\x93quoted\x94",
            "text/html; charset=windows-1252",
            "\N{LEFT DOUBLE QUOTATION MARK}quoted\N{RIGHT DOUBLE QUOTATION MARK}",
        ),
        (
            b"\x82\xb1\x82\xf1",
            "text/html; charset=Shift_JIS",
            "\N{HIRAGANA LETTER KO}\N{HIRAGANA LETTER N}",
        ),
    ],
)
def test_decode_body(body: bytes, content_type: str | None, expected: str) -> None:
    assert decode_body(body, content_type) == expected


def test_undecodable_bytes_are_replaced() -> None:
    assert (
        decode_body(b"\xff\xfeabc\xff", "text/html; charset=utf-8").count(
            "\N{REPLACEMENT CHARACTER}"
        )
        == 3
    )


@pytest.mark.parametrize(
    ("content_type", "body", "expected"),
    [
        ("text/html; charset=utf-8", b"", True),
        ("application/xhtml+xml", b"", True),
        ("application/json", b"<html>", False),
        ("image/png", b"<html>", False),
        (None, b"<!DOCTYPE html><html>", True),
        (None, b"  <HTML>", True),
        (None, b'{"a": 1}', False),
        (None, b"", False),
    ],
)
def test_is_html(content_type: str | None, body: bytes, expected: bool) -> None:
    assert is_html(content_type, body) is expected
