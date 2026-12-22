"""Every shared conformance case, run against this implementation.

The cases file is shared with the JavaScript analyzer, and both tools must
accept and refuse exactly the same files. All four lists are run: the hosts to
match, the files that must be refused, the files that must load, and the
redirects.
"""

from __future__ import annotations

import hashlib
import json
import re
from pathlib import Path
from typing import Any

import pytest

from scopemap.scope import (
    _SURROUNDING,
    CLIENT_OWNED_HEADERS,
    MAX_CONCURRENCY,
    MAX_REQUESTS_PER_SECOND,
    SPOOFING_ENDINGS,
    SPOOFING_NAMES,
    SPOOFING_PART,
    ScopeError,
    is_spoofing_header,
    parse_scope,
)
from scopemap.urls import split_url
from scopemap.yamltree import is_plain_word, is_reserved_word

CASES_FILE = Path(__file__).parent / "scope-cases.json"
REFERENCE = Path(__file__).parent.parent / "docs" / "scope-file.md"
CASES: dict[str, Any] = json.loads(CASES_FILE.read_text(encoding="utf-8"))
SCOPE = parse_scope(CASES["scope"])

# The file is shared with the JavaScript analyzer and must stay identical in
# both repositories. Change it in both places, then update this hash.
SHARED_SHA256 = "a4c0d53bb3f46e1272938806cc7a8b47cad632c4aeaed01886d5732a73b4ac33"


def test_shared_cases_file_is_unchanged() -> None:
    assert hashlib.sha256(CASES_FILE.read_bytes()).hexdigest() == SHARED_SHA256


def test_every_list_of_cases_is_run() -> None:
    assert set(CASES) == {
        "description",
        "scope",
        "match",
        "invalid_files",
        "valid_files",
        "redirects",
    }
    assert len(CASES["match"]) == 65
    assert len(CASES["invalid_files"]) == 154
    assert len(CASES["valid_files"]) == 29
    assert len(CASES["redirects"]) == 3
    # No file is expected to be both refused and accepted.
    assert not {case["scope"] for case in CASES["invalid_files"]} & {
        case["scope"] for case in CASES["valid_files"]
    }


@pytest.mark.parametrize("case", CASES["match"], ids=lambda case: case["host"] or "<empty>")
def test_match(case: dict[str, Any]) -> None:
    decision = SCOPE.check(case["host"])
    assert decision.in_scope is case["in_scope"]
    assert decision.programme_name == case.get("programme")


@pytest.mark.parametrize("case", CASES["invalid_files"], ids=lambda case: case["why"])
def test_invalid_file_is_refused(case: dict[str, Any]) -> None:
    with pytest.raises(ScopeError):
        parse_scope(case["scope"])


@pytest.mark.parametrize("case", CASES["valid_files"], ids=lambda case: case["why"])
def test_valid_file_loads(case: dict[str, Any]) -> None:
    # The whole requirement: the file loads without an error.
    scope = parse_scope(case["scope"])
    assert scope.programmes


def test_what_the_valid_files_mean() -> None:
    by_reason = {case["why"]: parse_scope(case["scope"]) for case in CASES["valid_files"]}
    assert len(by_reason) == 29
    for why in (
        "next-line characters (U+0085) around a name are white space and are removed",
        "a no-break space, a line separator and an ideographic space around a name are removed",
    ):
        assert by_reason[why].programmes[0].name == "abc"
    # None of them is odd enough for this tool to warn about.
    assert {scope.warnings for scope in by_reason.values()} == {()}

    limit = by_reason["fractional rate is allowed"].programmes[0].request.rate_limit
    assert (limit.requests_per_second, limit.concurrency) == (0.5, 1)
    limit = by_reason["fractional rate with integer concurrency"].programmes[0].request.rate_limit
    assert (limit.requests_per_second, limit.concurrency) == (2.5, 4)

    single = by_reason["single IP address"]
    assert single.check("198.51.100.7").in_scope
    assert not single.check("198.51.100.8").in_scope
    assert single.seed_hosts() == ["198.51.100.7"]
    range_ = by_reason["IPv6 CIDR"]
    assert range_.check("2001:db8::1").in_scope
    assert range_.check("[2001:db8:ffff::1]:443").in_scope
    assert not range_.check("2001:db9::1").in_scope
    assert range_.seed_hosts() == []

    (plain,) = by_reason["unquoted name and entries that are plain words"].programmes
    assert plain.name == "example-programme"
    assert [str(pattern) for pattern in plain.include] == ["example.com", "api.example.org"]
    assert [str(pattern) for pattern in plain.exclude] == ["status.example.com"]

    tabbed = by_reason["tab inside a header value"].programmes[0].request
    assert tabbed.headers == (("X-Research", "a\tb"),)
    punctuated = by_reason["punctuation in a header value and a user agent"].programmes[0].request
    assert punctuated.user_agent == "tool/1.0 (+https://example.org/contact; research)"
    assert punctuated.headers == (("X-Research", "handle_01; team=red, id=7"),)
    assert by_reason["name with spaces inside"].programmes[0].name == "Example programme 2026"

    # An xn-- label is neither decoded nor checked. It is compared as written.
    undecodable = by_reason["xn-- label that does not decode"]
    assert [str(pattern) for pattern in undecodable.programmes[0].include] == ["xn--a.example"]
    assert undecodable.check("XN--A.example").in_scope
    assert by_reason["underscore in a label"].check("a_b.example.com").in_scope
    names = by_reason["single-label names"]
    assert names.check("localhost").in_scope
    assert names.check("com").in_scope
    assert not names.check("example.com").in_scope
    assert names.seed_hosts() == ["localhost", "com"]

    limit = by_reason["largest rate and concurrency"].programmes[0].request.rate_limit
    assert (limit.requests_per_second, limit.concurrency) == (1000.0, 1000)
    limit = by_reason["smallest rate"].programmes[0].request.rate_limit
    assert (limit.requests_per_second, limit.concurrency) == (0.001, 1)
    limit = by_reason["rate with three decimals"].programmes[0].request.rate_limit
    assert limit.requests_per_second == 999.999

    plain = by_reason["plain word with dots, hyphens and underscores"].programmes[0]
    assert plain.name == "example_programme-2.v1"
    for why in (
        "byte order mark at the start",
        "carriage return and line feed line ends",
        "byte order mark inside a comment",
        "tab inside a comment",
        "comment after a space",
        "file written as JSON",
    ):
        assert by_reason[why].check("example.com").in_scope
        assert by_reason[why].programmes[0].name == "a"

    assert by_reason["tab inside a quoted user agent"].programmes[0].request.user_agent == "a\tb"
    assert by_reason["hash inside a quoted name"].programmes[0].name == "a#c"
    listed = by_reason["comment after a comma and a space"].programmes[0].include
    assert [str(pattern) for pattern in listed] == ["example.com", "a.example"]
    listed = (
        by_reason["last label that only starts like a hexadecimal number"].programmes[0].include
    )
    assert [str(pattern) for pattern in listed] == ["a.0xg", "a.0x1g", "0x1f.example.com"]
    resembling = by_reason["header names that only resemble refused ones"].programmes[0].request
    assert [name for name, _ in resembling.headers] == [
        "X-Zip",
        "X-Membership",
        "X-Hostname",
        "X-Bug-Bounty",
        "X-Address",
    ]
    # The longest name a wildcard may stand in front of has 253 characters, so
    # no host under it is short enough to be a host.
    (longest,) = by_reason["longest wildcard entry"].programmes[0].include
    assert longest.kind == "wildcard"
    assert longest.name is not None
    assert len(longest.name) == 253
    assert by_reason["longest wildcard entry"].check(f"a.{longest.name}").reason == "invalid"


@pytest.mark.parametrize("case", CASES["redirects"], ids=lambda case: case["to"])
def test_redirect_target_decision(case: dict[str, Any]) -> None:
    source = split_url(case["from"])
    target = split_url(case["to"])
    assert source is not None
    assert target is not None
    assert SCOPE.check(source.host).in_scope
    assert SCOPE.check(target.host).in_scope is case["follow"]


def test_conformance_scope_settings() -> None:
    alpha, beta = SCOPE.programmes
    assert alpha.name == "alpha"
    assert alpha.request.user_agent == "conformance/1.0"
    assert alpha.request.headers == (("X-Research", "tester"),)
    assert alpha.request.rate_limit.requests_per_second == 1
    assert alpha.request.rate_limit.concurrency == 2
    assert beta.request.user_agent is None
    assert beta.request.headers == ()
    assert beta.request.rate_limit.requests_per_second == 2
    assert beta.request.rate_limit.concurrency == 4
    assert SCOPE.warnings == ()


def rule(number: int) -> str:
    """The text of one numbered rule of the shared reference."""
    text = REFERENCE.read_text(encoding="utf-8")
    match = re.search(rf"^{number}\. (.+)$", text, re.M)
    assert match is not None, number
    return match.group(1)


def test_the_refused_headers_are_exactly_those_the_reference_names() -> None:
    # Rule 7 is a pattern: two names, a part, three endings, then eight more names.
    named = quoted_in(rule(7))
    assert len(named) == 14
    assert named[:2] == ["Via", "Forwarded"]
    assert named[2] == SPOOFING_PART
    assert tuple(named[3:6]) == SPOOFING_ENDINGS
    assert {name.lower() for name in named[:2] + named[6:]} == SPOOFING_NAMES
    assert len(SPOOFING_NAMES) == 10
    assert all(is_spoofing_header(name) for name in named)
    owned = {name.lower() for name in quoted_in(rule(13))}
    assert owned == CLIENT_OWNED_HEADERS
    assert len(owned) == 11
    assert not any(is_spoofing_header(name) for name in owned)


def test_the_reference_has_twenty_six_rules() -> None:
    assert rule(16).startswith("A header value and the user agent hold printable ASCII")
    assert rule(19).startswith("A string (a name, an entry, a header name or value, the user")
    assert rule(23).startswith("Entries are ASCII.")
    assert rule(25).startswith("Besides tab, line feed and carriage return")
    assert rule(26).startswith("A tab may stand inside a quoted string or inside a comment")
    text = REFERENCE.read_text(encoding="utf-8")
    assert re.search(r"^27\. ", text, re.M) is None


def quoted_in(text: str) -> list[str]:
    """What a rule of the reference gives in backticks."""
    tick = chr(96)
    return re.findall(f"{tick}([^{tick}]+){tick}", text)


def test_the_reserved_words_are_the_ones_rule_19_names() -> None:
    words = quoted_in(rule(19).split("read as something else:")[1].split("in any capital")[0])
    assert words == ["y", "n", "yes", "no", "on", "off", "true", "false", "null"]
    for word in words:
        for spelling in (word, word.upper(), word.capitalize(), word[:-1] + word[-1].upper()):
            assert is_reserved_word(spelling)
            bare = f"version: 1\nprogrammes:\n  - name: {spelling}\n    include: ['x.test']\n"
            with pytest.raises(ScopeError, match="put it in quotes"):
                parse_scope(bare)
            quoted = bare.replace(f"name: {spelling}", f"name: '{spelling}'")
            assert parse_scope(quoted).programmes[0].name == spelling
    # The two addresses the rule gives as examples of what must be quoted.
    for address in quoted_in(rule(19).split("Everything else must be quoted")[1])[:2]:
        assert address in ("192.0.2.1", "2001:db8::1")
        assert not is_plain_word(address)
        bare = f"version: 1\nprogrammes:\n  - name: a\n    include:\n      - {address}\n"
        with pytest.raises(ScopeError, match="put it in quotes"):
            parse_scope(bare)
        assert parse_scope(bare.replace(address, f'"{address}"')).check(address).in_scope


def test_the_white_space_around_a_name_is_exactly_what_rule_22_lists() -> None:
    listed = rule(22).split("white space:")[1].split("and nothing else")[0]
    codes: set[int] = set()
    for first, last in re.findall(r"U\+([0-9A-F]{4})(?: to U\+([0-9A-F]{4}))?", listed):
        codes.update(range(int(first, 16), int(last or first, 16) + 1))
    assert len(codes) == 25
    assert {ord(char) for char in _SURROUNDING} == codes
    # What the rule names as not white space, and the zero width space of the cases.
    assert not codes & {0x1C, 0x1D, 0x1E, 0x1F, 0x200B, 0xFEFF}
    for code in sorted(codes):
        name = json.dumps(chr(code) + "abc" + chr(code))
        text = f"version: 1\nprogrammes:\n  - name: {name}\n    include: ['x.test']\n"
        assert parse_scope(text).programmes[0].name == "abc", hex(code)
    for code in (0x1C, 0x1D, 0x1E, 0x1F, 0x200B, 0xFEFF):
        for name in (json.dumps(chr(code) + "abc"), json.dumps("abc" + chr(code))):
            text = f"version: 1\nprogrammes:\n  - name: {name}\n    include: ['x.test']\n"
            with pytest.raises(ScopeError, match="does not print"):
                parse_scope(text)


def test_the_bounds_are_the_ones_rule_20_gives() -> None:
    text = rule(20)
    assert "greater than zero and at most 1000" in text
    assert "from 1 to 1000" in text
    assert (MAX_REQUESTS_PER_SECOND, MAX_CONCURRENCY) == (1000, 1000)


def test_the_addresses_rule_24_names_are_never_in_scope() -> None:
    everything = parse_scope(
        "version: 1\nprogrammes:\n  - name: all\n    include: ['0.0.0.0/0', '*.com', 'com']\n"
    )
    examples = quoted_in(rule(24))
    assert examples == ["127.1", "0x7f.0.0.1", "010.0.0.1", "3221225985"]
    for example in examples:
        decision = everything.check(example)
        assert (decision.in_scope, decision.reason, decision.host) == (False, "invalid", None)
        as_entry = f"version: 1\nprogrammes:\n  - name: a\n    include: ['{example}']\n"
        with pytest.raises(ScopeError):
            parse_scope(as_entry)
    assert everything.check("127.0.0.1").in_scope
