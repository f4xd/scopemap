from __future__ import annotations

import pytest

from scopemap.urls import normalise_url, split_url

# Put together here so that the file holds nothing that looks like a URL with a password in it.
USERINFO = ":".join(["someone", "placeholder"])


@pytest.mark.parametrize(
    ("raw", "expected"),
    [
        ("https://www.example.com", "https://www.example.com/"),
        ("HTTPS://WWW.Example.COM/Path?Q=1", "https://www.example.com/Path?Q=1"),
        ("http://www.example.com:80/a", "http://www.example.com/a"),
        ("https://www.example.com:443/a", "https://www.example.com/a"),
        ("https://www.example.com:8443/a", "https://www.example.com:8443/a"),
        ("http://www.example.com:443/a", "http://www.example.com:443/a"),
        ("https://www.example.com./a", "https://www.example.com/a"),
        (f"https://{USERINFO}@www.example.com/a", "https://www.example.com/a"),
        ("https://www.example.com/a#section", "https://www.example.com/a"),
        ("https://www.example.com/a?x=1&y=2#z", "https://www.example.com/a?x=1&y=2"),
        ("  https://www.example.com/a  ", "https://www.example.com/a"),
        ("https://XN--Bcher-KVA.example/", "https://xn--bcher-kva.example/"),
        ("https://www.example.com/caf\xe9?q=\xfc", "https://www.example.com/caf%C3%A9?q=%C3%BC"),
        ("https://www.example.com/a%20b", "https://www.example.com/a%20b"),
        ("http://[2001:DB8::1]:8080/x", "http://[2001:db8::1]:8080/x"),
        ("http://192.0.2.5/admin", "http://192.0.2.5/admin"),
        ("https://www.example.com?x=1", "https://www.example.com/?x=1"),
    ],
)
def test_normalise_url(raw: str, expected: str) -> None:
    assert normalise_url(raw) == expected
    assert normalise_url(expected) == expected


@pytest.mark.parametrize(
    "raw",
    [
        "",
        "www.example.com/path",
        "/relative/path",
        "//www.example.com/x",
        "ftp://www.example.com/file",
        "javascript:alert(1)",
        "data:text/html,hi",
        "mailto:someone@example.com",
        "https://",
        "https:///path",
        "https://exa mple.com/",
        "https://www.example.com/a b",
        "https://www.example.com/a\tb",
        "https://www.example.com\\@other.example/",
        "https://ex%61mple.com/",
        "https://www.example.com:notaport/",
        "https://www.example.com:99999/",
        "https://www.example.com:0/",
        "https://[2001:db8::1/",
        "https://0x7f.0.0.1/",
        "https://127.1/",
        "https://www.example.com/" + "a" * 2100,
        "https://*.example.com/",
        # A host that is not ASCII is not converted: the URL is left alone.
        "https://b\xfccher.example/",
        "https://www\N{IDEOGRAPHIC FULL STOP}example.com/",
        "https://3221225985/",
        "https://0xc0.0.2.1/",
        "https://192.0.2.01/",
    ],
)
def test_unacceptable_urls(raw: str) -> None:
    assert split_url(raw) is None
    assert normalise_url(raw) is None


def test_parts() -> None:
    parts = split_url("https://www.example.com:8443/a/b.js?v=1")
    assert parts is not None
    assert parts.scheme == "https"
    assert parts.host == "www.example.com"
    assert parts.port == 8443
    assert parts.path == "/a/b.js"
    assert parts.query == "v=1"
    assert parts.origin == "https://www.example.com:8443"
    assert parts.netloc == "www.example.com:8443"


@pytest.mark.parametrize(
    ("url", "expected"),
    [
        ("https://www.example.com/app.js", True),
        ("https://www.example.com/static/app.min.JS?v=5", True),
        ("https://www.example.com/module.mjs", True),
        ("https://www.example.com/a.js;jsessionid=1", True),
        ("https://www.example.com/app.json", False),
        ("https://www.example.com/app.js.map", False),
        ("https://www.example.com/js/", False),
        ("https://www.example.com/app.jsp", False),
        ("https://www.example.com/page?file=app.js", False),
        ("https://www.example.com/", False),
    ],
)
def test_is_javascript(url: str, expected: bool) -> None:
    parts = split_url(url)
    assert parts is not None
    assert parts.is_javascript is expected
