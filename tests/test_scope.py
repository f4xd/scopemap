"""Scope loading and matching beyond the shared conformance cases."""

from __future__ import annotations

import ipaddress
import json
from pathlib import Path

import pytest

from scopemap.hostnames import (
    InvalidHostError,
    address_key,
    format_ip,
    is_local_address,
    parent_domains,
    parse_host,
)
from scopemap.scope import (
    CLIENT_OWNED_HEADERS,
    MAX_SCOPE_BYTES,
    SPOOFING_NAMES,
    ScopeError,
    is_spoofing_header,
    load_scope,
    parse_pattern,
    parse_scope,
)

MINIMAL = """
version: 1
programmes:
  - name: demo
    include: ["example.com", "*.example.com"]
"""


def scope_with(extra: str) -> str:
    return MINIMAL + extra


def problems_of(text: str) -> list[str]:
    with pytest.raises(ScopeError) as caught:
        parse_scope(text)
    return caught.value.problems


def test_defaults_apply_when_request_block_is_absent() -> None:
    scope = parse_scope(MINIMAL)
    (programme,) = scope.programmes
    assert programme.exclude == ()
    assert programme.request.user_agent is None
    assert programme.request.headers == ()
    assert programme.request.rate_limit.requests_per_second == 2.0
    assert programme.request.rate_limit.concurrency == 4
    assert scope.warnings == ()
    assert len(scope.sha256) == 64


def test_load_scope_reads_a_file(tmp_path: Path) -> None:
    path = tmp_path / "scope.yaml"
    path.write_text(MINIMAL, encoding="utf-8")
    scope = load_scope(path)
    assert scope.check("www.example.com").in_scope
    assert str(path) in scope.origin


def test_missing_file_is_a_scope_error(tmp_path: Path) -> None:
    with pytest.raises(ScopeError, match="cannot be read"):
        load_scope(tmp_path / "nope.yaml")


def test_oversized_and_non_utf8_files_are_refused(tmp_path: Path) -> None:
    big = tmp_path / "big.yaml"
    big.write_bytes(b"#" * 1_048_577)
    with pytest.raises(ScopeError, match="larger than"):
        load_scope(big)
    binary = tmp_path / "bin.yaml"
    binary.write_bytes(b"\xff\xfe\x00version: 1")
    with pytest.raises(ScopeError, match="UTF-8"):
        load_scope(binary)


def test_text_is_held_to_the_same_size_as_a_file(tmp_path: Path) -> None:
    # Rule 22 counts the bytes of the UTF-8 form, for text as for a file.
    assert MAX_SCOPE_BYTES == 1_048_576
    for comment in ("# " + "x" * MAX_SCOPE_BYTES, "# " + "\xe9" * 600_000):
        text = MINIMAL + comment + "\n"
        assert len(text.encode("utf-8")) > MAX_SCOPE_BYTES
        assert problems_of(text) == ["larger than 1048576 bytes"]
        path = tmp_path / "scope.yaml"
        path.write_text(text, encoding="utf-8")
        with pytest.raises(ScopeError, match="larger than 1048576 bytes"):
            load_scope(path)
    # The second of them has fewer characters than the limit, and more bytes.
    assert len(MINIMAL + "# " + "\xe9" * 600_000) < MAX_SCOPE_BYTES
    # Text that cannot be UTF-8 at all is counted without an error of its own.
    lone = chr(0xD800)
    assert problems_of(lone * 400_000) == ["larger than 1048576 bytes"]
    assert problems_of(MINIMAL + f"# {lone}\n")[0].startswith("not valid YAML: ")


@pytest.mark.parametrize(
    "text",
    ["", "- a\n- b\n", "just a string", "version: 1\nprogrammes: [\n", "42"],
)
def test_not_a_mapping_or_not_yaml(text: str) -> None:
    with pytest.raises(ScopeError):
        parse_scope(text)


def test_every_problem_is_reported_at_once() -> None:
    found = problems_of(
        """
version: 3
extra: true
programmes:
  - name: one
    include: ["exa mple.com", "*.example.com"]
    excludes: []
  - include: ["example.org"]
"""
    )
    joined = "\n".join(found)
    assert "unsupported version 3" in joined
    assert "unknown key 'extra'" in joined
    assert "unknown key 'excludes'" in joined
    assert "exa mple.com" in joined
    assert "'name' is missing or empty" in joined
    assert len(found) == 5


@pytest.mark.parametrize(
    "version",
    [
        '"1"',
        "'1'",
        "true",
        "null",
        "~",
        "[1]",
        "{}",
        "0",
        "2",
        "1.5",
        "-1",
        ".inf",
        "1.0",
        "+1",
        "01",
        "0x1",
        "0o1",
        "1e0",
        "1_",
        "1:0",
        "one",
        "|-\n  1",
    ],
)
def test_version_must_be_a_bare_one(version: str) -> None:
    text = f"version: {version}\nprogrammes:\n  - name: a\n    include: ['example.com']\n"
    (problem,) = problems_of(text)
    assert "unsupported version" in problem
    assert "written as a bare 1" in problem


def test_version_with_a_comment_or_as_a_quoted_key() -> None:
    for text in (
        "version: 1 # the only one there is\nprogrammes:\n  - name: a\n    include: ['x.test']\n",
        '{"version": 1, "programmes": [{"name": "a", "include": ["x.test"]}]}',
    ):
        assert parse_scope(text).check("x.test").in_scope


def test_duplicate_keys_are_refused() -> None:
    text = """
version: 1
programmes:
  - name: a
    include: ["*.example.com"]
    exclude: ["status.example.com"]
    exclude: []
"""
    assert problems_of(text) == ["line 7: key 'exclude' is already given on line 6"]


def test_duplicate_programme_names_are_refused() -> None:
    text = """
version: 1
programmes:
  - name: same
    include: ["example.com"]
  - name: same
    include: ["example.org"]
"""
    assert problems_of(text) == ["programme name 'same' is used more than once"]


@pytest.mark.parametrize(
    "block",
    [
        "    exclude:\n",
        "    exclude: status.example.com\n",
        "    exclude: [1.5]\n",
        "    exclude: [true]\n",
        "    request: []\n",
        "    request:\n      headers: ['X-A']\n",
        "    request:\n      rate_limit: 2\n",
        "    request:\n      rate_limit: {burst: 5}\n",
        "    request:\n      user_agent: ''\n",
        "    request:\n      user_agent: 7\n",
        "    request:\n      timeout: 3\n",
    ],
)
def test_wrong_shapes_are_refused(block: str) -> None:
    assert problems_of(scope_with(block))


@pytest.mark.parametrize(
    "pattern",
    [
        "",
        " example.com",
        "example.com ",
        "https://example.com",
        "example.com/path",
        "example.com:8443",
        "*.example.com:443",
        "exa mple.com",
        "*.*.example.com",
        "a.*",
        "**.example.com",
        "*.192.0.2.1",
        "192.0.2.5/28",
        "192.0.2.0/33",
        "2001:db8::/129",
        "-bad-.example.com",
        "a..example.com",
        "127.1",
        "0x7f.0.0.1",
        "user@example.com",
        "user:secret@example.com",
        "[2001:db8::1]",
        "[192.0.2.1]",
        "[2001:db8::]/32",
        "example.com?x=1",
        "example.com#top",
        "exam\tple.com",
        "192.0.2.1/28",
        "::ffff:192.0.2.1/124",
        "::ffff:192.0.2.1",
        "::FFFF:C000:201",
        "0:0:0:0:0:ffff:c000:201",
        "::ffff:192.0.2.0/124",
        "::ffff:0:0/96",
        # An address or a range followed by a dot (rule 18).
        "192.0.2.1.",
        "192.0.2.0/28.",
        "192.0.2.0./28",
        "2001:db8::1.",
        "2001:db8::/32.",
        "*.192.0.2.1.",
        "*.2001:db8::1",
        "192.0.2.0/255.255.255.240",
        "192.0.2.0/0.0.0.15",
        "192.0.2.0/",
        "192.0.2.0/28/",
        "192.0.2.0/+28",
        "/28",
        "example.com/",
        # Entries are ASCII (rule 23).
        "b\xfccher.example",
        "*.b\xfccher.example",
        "\N{FULLWIDTH DIGIT ZERO}.example.com",
        "example\N{IDEOGRAPHIC FULL STOP}com",
        "example.com\N{NO-BREAK SPACE}",
        "xn--.example",
        "a.b.c.1",
        # What the README lists as entries that cannot name a host.
        "a-.example.com",
        "exa!mple.com",
        "example.123",
        "fe80::1%eth0",
        "a" * 64 + ".example.com",
        ".".join(["a" * 60] * 5),
    ],
)
def test_bad_patterns(pattern: str) -> None:
    with pytest.raises(ValueError, match=r".+"):
        parse_pattern(pattern)


def test_pattern_kinds_and_text() -> None:
    assert parse_pattern("Example.COM.").kind == "host"
    assert str(parse_pattern("Example.COM.")) == "example.com"
    assert str(parse_pattern("*.Example.com")) == "*.example.com"
    assert parse_pattern("192.0.2.7").kind == "ip"
    assert str(parse_pattern("192.0.2.7")) == "192.0.2.7"
    assert str(parse_pattern("192.0.2.0/28")) == "192.0.2.0/28"
    assert str(parse_pattern("2001:db8::/32")) == "2001:db8::/32"
    assert str(parse_pattern("2001:DB8::1")) == "2001:db8::1"
    # An xn-- label is kept as it is written: lower-cased, never decoded or checked.
    assert str(parse_pattern("xn--bcher-kva.example")) == "xn--bcher-kva.example"
    assert str(parse_pattern("XN--A.Example")) == "xn--a.example"
    assert str(parse_pattern("*.xn--zz.example")) == "*.xn--zz.example"
    # Carrying an IPv4 address in an IPv6 one in any other way than the mapped
    # form is an IPv6 address like every other.
    assert str(parse_pattern("::192.0.2.7")) == "::c000:207"
    assert str(parse_pattern("64:ff9b::192.0.2.7")) == "64:ff9b::c000:207"


def test_ipv6_matching_and_names_in_their_xn_form() -> None:
    scope = parse_scope(
        """
version: 1
programmes:
  - name: v6
    include: ["2001:db8::/48", "*.xn--bcher-kva.example", "2001:db8:ffff::1"]
"""
    )
    assert scope.check("2001:db8::1").in_scope
    assert scope.check("[2001:db8::1]:8443").in_scope
    assert scope.check("2001:DB8:0:0::5").in_scope
    assert not scope.check("2001:db8:1::1").in_scope
    assert scope.check("2001:db8:ffff::1").in_scope
    assert scope.check("shop.xn--bcher-kva.example").in_scope
    assert scope.check("Shop.XN--BCHER-KVA.Example.").in_scope
    assert not scope.check("xn--bcher-kva.example").in_scope
    # The Unicode form of the same name is not converted: it is never in scope.
    unicode_form = scope.check("shop.b\xfccher.example")
    assert (unicode_form.in_scope, unicode_form.reason, unicode_form.host) == (
        False,
        "invalid",
        None,
    )


def test_an_ipv4_mapped_address_is_its_ipv4_address() -> None:
    scope = parse_scope(
        """
version: 1
programmes:
  - name: mapped
    include: ["192.0.2.0/24", "198.51.100.7", "2001:db8::/32"]
    exclude: ["192.0.2.66"]
"""
    )
    # Hosts: every spelling of the wrapped address is the IPv4 address.
    for spelling in ("192.0.2.9", "::ffff:192.0.2.9", "::FFFF:C000:209", "[::ffff:192.0.2.9]:8443"):
        decision = scope.check(spelling)
        assert decision.in_scope, spelling
        assert decision.host == "192.0.2.9"
    assert scope.check("::ffff:198.51.100.7").in_scope
    assert not scope.check("::ffff:192.0.3.9").in_scope
    # An exclusion of the IPv4 address covers its mapped spelling too.
    assert scope.check("::ffff:192.0.2.66").reason == "excluded"
    assert scope.warnings == ()
    # Other ways of carrying an IPv4 address in an IPv6 one are left alone.
    assert not scope.check("::192.0.2.9").in_scope
    assert not scope.check("64:ff9b::192.0.2.9").in_scope
    assert not scope.check("2002:c000:209::1").in_scope


@pytest.mark.parametrize(
    ("entry", "hint"),
    [
        ("::ffff:192.0.2.1", "write the IPv4 address, 192.0.2.1"),
        ("::FFFF:C000:201", "write the IPv4 address, 192.0.2.1"),
        ("::ffff:192.0.2.0/124", "write the IPv4 range, 192.0.2.0/28"),
        ("::ffff:0:0/96", "write the IPv4 range, 0.0.0.0/0"),
        ("[2001:db8::1]", "without square brackets"),
        ("[192.0.2.1]", "without square brackets"),
        ("192.0.2.0/255.255.255.240", "a CIDR range such as 192.0.2.0/28"),
        ("2001:db8::/ffff:ffff::", "a CIDR range such as 192.0.2.0/28"),
        ("*.192.0.2.1", "a wildcard cannot be put in front of an IP address"),
        ("*.2001:db8::1", "a wildcard cannot be put in front of an IP address"),
    ],
)
def test_an_entry_is_written_in_its_plain_form(entry: str, hint: str) -> None:
    included = MINIMAL.replace('"example.com"', json.dumps(entry))
    excluded = scope_with(f"    exclude: [{json.dumps(entry)}]\n")
    for text in (included, excluded):
        (problem,) = problems_of(text)
        assert hint in problem


def test_an_ipv6_range_wider_than_the_mapped_block_gets_a_warning() -> None:
    scope = parse_scope(MINIMAL.replace('"example.com"', '"::/0"'))
    assert scope.check("2001:db8::1").in_scope
    # The mapped spelling is an IPv4 address, and no IPv4 entry lists it.
    assert not scope.check("::ffff:192.0.2.9").in_scope
    assert not scope.check("192.0.2.9").in_scope
    (warning,) = scope.warnings
    assert "'::/0' does not cover IPv4-mapped addresses" in warning


def test_a_hostname_never_matches_an_address_entry() -> None:
    scope = parse_scope(MINIMAL.replace('"example.com"', '"192.0.2.0/24"'))
    assert not scope.check("192.0.2.1.example.net").in_scope
    assert not scope.check("192.0.2").in_scope
    assert not scope.check("192.0.2.300").in_scope


def test_decision_reasons() -> None:
    scope = parse_scope(scope_with('    exclude: ["status.example.com"]\n'))
    assert scope.check("www.example.com").reason == "included"
    excluded = scope.check("status.example.com")
    assert (excluded.reason, excluded.excluded_by, excluded.host) == (
        "excluded",
        "demo",
        "status.example.com",
    )
    assert scope.check("example.net").reason == "not_listed"
    invalid = scope.check("exa mple.com")
    assert (invalid.reason, invalid.host, invalid.in_scope) == ("invalid", None, False)


def test_a_later_programme_can_own_a_host_an_earlier_one_excludes() -> None:
    scope = parse_scope(
        """
version: 1
programmes:
  - name: first
    include: ["*.example.com"]
    exclude: ["api.example.com"]
  - name: second
    include: ["api.example.com"]
"""
    )
    assert scope.check("api.example.com").programme_name == "second"
    assert scope.check("www.example.com").programme_name == "first"


REFUSED_BY_RULE_7 = [
    # The names the rule gives one by one.
    *sorted(SPOOFING_NAMES),
    # Every name that contains "forwarded".
    "X-Forwarded-For",
    "X-Forwarded-Host",
    "X-Forwarded-Proto",
    "X-Forwarded",
    "Forwarded-For",
    "Forwardedness",
    "x-my-FORWARDED-thing",
    "XforwardedX",
    # Every name that ends in -ip, -addr or clientip.
    "X-Real-IP",
    "X-Originating-IP",
    "X-Client-IP",
    "X-Remote-IP",
    "True-Client-IP",
    "CF-Connecting-IP",
    "Fastly-Client-IP",
    "X-ProxyUser-Ip",
    "-ip",
    "X-Remote-Addr",
    "X-Custom-Addr",
    "-addr",
    "X-Azure-ClientIP",
    "ClientIP",
]


@pytest.mark.parametrize("name", [*REFUSED_BY_RULE_7, *sorted(CLIENT_OWNED_HEADERS)])
def test_refused_headers_in_any_case(name: str) -> None:
    for variant in (name, name.upper(), name.lower(), name.title()):
        text = scope_with(f"    request:\n      headers: {{ '{variant}': 'x' }}\n")
        assert "is refused" in problems_of(text)[0]
        assert is_spoofing_header(variant) is (name in REFUSED_BY_RULE_7)


@pytest.mark.parametrize(
    "name",
    [
        "X-Zip",
        "X-Membership",
        "X-Hostname",
        "X-Bug-Bounty",
        "X-Address",
        "IP",
        "Addr",
        "X-Tip",
        "X_IP",
        "X.Addr",
        "X-IP-Country",
        "X-Addr-Book",
        "Client-IP-Hint",
        "ClientIPs",
        "X-Viaduct",
        "Via-Point",
        "X-Forward",
        "X-Forwarder",
        "Forward-ed",
        "X-Hosts",
        "X-Original-URLs",
        "X-HTTP-Methods",
    ],
)
def test_header_names_that_only_resemble_refused_ones(name: str) -> None:
    for variant in (name, name.upper(), name.lower()):
        text = scope_with(f"    request:\n      headers: {{ '{variant}': 'x' }}\n")
        assert parse_scope(text).programmes[0].request.headers == ((variant, "x"),)
        assert not is_spoofing_header(variant)


@pytest.mark.parametrize(
    "headers",
    [
        "{ 'X Bad': 'x' }",
        "{ 'X-A': 5 }",
        "{ 'X-A': true }",
        "{ 'X-A': null }",
        "{ 'X-A': ['a'] }",
        "{ 'X:A': 'x' }",
        "{ '': 'x' }",
        "{ 1: 'x' }",
        "{ on: 'x' }",
        "{ null: 'x' }",
        "{ 2026-01-01: 'x' }",
        "{ X-A: yes }",
        "{ X-A: 7 }",
        "{ X-A: ~ }",
        "{ X-A: }",
        "{ X-A: 2026-01-01 }",
        "{ 'X-A': {} }",
        "{ [X-A]: 'x' }",
        "{ 'X-A': '' }",
        "{ 'X-A': ' x' }",
        "{ 'X-A': 'x ' }",
        "{ 'X-A': 'caf\xe9' }",
        '{ "X-A": "line\\nbreak" }',
        "{ 'X-A': 'one', 'x-a': 'two' }",
    ],
)
def test_bad_headers(headers: str) -> None:
    assert problems_of(scope_with(f"    request:\n      headers: {headers}\n"))


def test_headers_keep_their_order_and_case() -> None:
    scope = parse_scope(
        scope_with(
            "    request:\n"
            "      headers: { 'X-Research': 'me', x-team: blue-team, \"X-Tab\": \"a\\tb\" }\n"
        )
    )
    assert scope.programmes[0].request.headers == (
        ("X-Research", "me"),
        ("x-team", "blue-team"),
        ("X-Tab", "a\tb"),
    )


NOT_A_NUMBER_IN_PLAIN_DIGITS = [
    "0",
    "-1",
    "'2'",
    '"4"',
    "true",
    ".inf",
    ".nan",
    "null",
    "~",
    "[2]",
    "{}",
    "+2",
    "1e1",
    "010",
    "00",
    "0x4",
    "0o7",
    "0b1",
    "1_0",
    "1:30",
    "2.",
    ".5",
    "0.0",
    "0.000",
    "00.5",
    "1,5",
    "two",
    "|-\n          2",
    # The bounds of rule 20.
    "1001",
    "1000.001",
    "9999",
    "10000",
    "99999999999999999999",
    "1" + "0" * 400,
    "0.0001",
    "1.0000",
]


@pytest.mark.parametrize("value", NOT_A_NUMBER_IN_PLAIN_DIGITS)
def test_bad_rates(value: str) -> None:
    text = scope_with(f"    request:\n      rate_limit:\n        requests_per_second: {value}\n")
    (problem,) = problems_of(text)
    assert "rate_limit.requests_per_second: must be a number from 0.001 to 1000 in plain" in problem
    assert len(problem) < 250


@pytest.mark.parametrize("value", [*NOT_A_NUMBER_IN_PLAIN_DIGITS, "3.0", "2.5", "0.5", "4.00"])
def test_bad_concurrencies(value: str) -> None:
    text = scope_with(f"    request:\n      rate_limit:\n        concurrency: {value}\n")
    (problem,) = problems_of(text)
    assert "rate_limit.concurrency: must be a whole number from 1 to 1000 in plain" in problem
    assert len(problem) < 250


@pytest.mark.parametrize(
    ("written", "rate"),
    [
        ("2", 2.0),
        ("0.5", 0.5),
        ("2.50", 2.5),
        ("10", 10.0),
        ("0.001", 0.001),
        ("0.010", 0.01),
        ("999.999", 999.999),
        ("1000", 1000.0),
        ("1000.0", 1000.0),
        ("1000.000", 1000.0),
    ],
)
def test_rates_in_plain_digits(written: str, rate: float) -> None:
    text = scope_with(f"    request:\n      rate_limit: {{ requests_per_second: {written} }}\n")
    limit = parse_scope(text).programmes[0].request.rate_limit
    assert limit.requests_per_second == rate
    assert isinstance(limit.requests_per_second, float)
    assert limit.concurrency == 4


@pytest.mark.parametrize("written", ["1", "3", "4", "100", "999", "1000"])
def test_concurrency_in_plain_digits(written: str) -> None:
    text = scope_with(
        f"    request:\n      rate_limit:\n        concurrency: {written} # in flight\n"
    )
    limit = parse_scope(text).programmes[0].request.rate_limit
    assert limit.concurrency == int(written)
    assert limit.requests_per_second == 2.0


def test_every_rate_and_concurrency_the_bounds_allow() -> None:
    # Rule 20, digit by digit: at most four before the point and three after
    # it, no leading zero, above zero and at most 1000.
    def loads(key: str, written: str) -> bool:
        text = scope_with(f"    request:\n      rate_limit: {{ {key}: {written} }}\n")
        try:
            parse_scope(text)
        except ScopeError:
            return False
        return True

    for whole in ("0", "1", "9", "10", "99", "100", "999", "1000", "1001", "9999", "01", "00"):
        for fraction in ("", ".0", ".5", ".001", ".999", ".0001", ".", ".000"):
            written = whole + fraction
            digits_ok = not (len(whole) > 1 and whole.startswith("0")) and len(fraction) in (
                0,
                2,
                4,
            )
            value = float(written) if digits_ok else 0.0
            assert loads("requests_per_second", written) == (digits_ok and 0 < value <= 1000)
            assert loads("concurrency", written) == (
                fraction == "" and digits_ok and 1 <= int(whole) <= 1000
            )


def test_many_programmes_are_checked_for_duplicates_in_one_pass() -> None:
    lines = ["version: 1", "programmes:"]
    for index in range(3_000):
        lines += [f"  - name: p{index}", f"    include: [h{index}.example.com]"]
    scope = parse_scope("\n".join(lines) + "\n")
    assert len(scope.programmes) == 3_000
    lines += ["  - name: p7", "    include: [again.example.com]"]
    assert problems_of("\n".join(lines) + "\n") == ["programme name 'p7' is used more than once"]


def test_whole_tld_wildcard_is_a_warning_not_an_error() -> None:
    scope = parse_scope(MINIMAL.replace('"*.example.com"', '"*.example"'))
    assert len(scope.warnings) == 1
    assert "top-level domain" in scope.warnings[0]


def test_describe_leaves_header_values_out() -> None:
    scope = parse_scope(
        scope_with(
            "    request:\n      user_agent: 'demo/1.0'\n"
            "      headers: { 'X-Programme-Token': 'placeholder-value-for-the-test' }\n"
        )
    )
    described = scope.describe()
    assert "placeholder-value" not in repr(described)
    assert described["programmes"][0]["header_names"] == ["X-Programme-Token"]
    assert described["programmes"][0]["user_agent"] == "demo/1.0"
    assert described["programmes"][0]["include"] == ["example.com", "*.example.com"]


def test_seed_hosts_and_roots() -> None:
    scope = parse_scope(
        """
version: 1
programmes:
  - name: one
    include: ["example.com", "*.example.com", "*.dev.example.com", "192.0.2.0/28", "198.51.100.7"]
    exclude: ["old.example.com"]
  - name: two
    include: ["api.example.net", "old.example.com", "*.example.org", "www.example.org"]
"""
    )
    assert scope.seed_hosts() == [
        "example.com",
        "198.51.100.7",
        "api.example.net",
        "old.example.com",
        "www.example.org",
    ]
    roots = [(root.domain, root.subdomains, root.programme) for root in scope.roots()]
    assert roots == [
        ("example.com", True, "one"),
        ("example.org", True, "two"),
        ("api.example.net", False, "two"),
    ]


@pytest.mark.parametrize(
    ("raw", "expected"),
    [
        ("EXAMPLE.com.", "example.com"),
        ("example.com:443", "example.com"),
        ("WWW.Example.COM.:8443", "www.example.com"),
        ("192.0.2.1:8080", "192.0.2.1"),
        ("[2001:DB8::1]", "2001:db8::1"),
        ("[2001:db8::1]:443", "2001:db8::1"),
        ("2001:db8:0:0:0:0:0:1", "2001:db8::1"),
        ("::ffff:192.0.2.1", "192.0.2.1"),
        ("::FFFF:C000:201", "192.0.2.1"),
        ("[::ffff:192.0.2.1]:8443", "192.0.2.1"),
        ("::192.0.2.1", "::c000:201"),
        ("_dmarc.example.com", "_dmarc.example.com"),
        ("xn--bcher-kva.example", "xn--bcher-kva.example"),
        ("XN--A.example", "xn--a.example"),
        ("a_b._c.example.com", "a_b._c.example.com"),
        ("a.b.c.1x", "a.b.c.1x"),
        ("1.example", "1.example"),
        ("localhost", "localhost"),
        ("com", "com"),
    ],
)
def test_parse_host(raw: str, expected: str) -> None:
    assert parse_host(raw).name == expected


@pytest.mark.parametrize(
    "raw",
    [
        "",
        " ",
        ".",
        "example..com",
        "exa mple.com",
        "example.com/",
        "user@example.com",
        "example.com:",
        "example.com:99999",
        "example.com:80:80",
        "example.com:http",
        "[2001:db8::1",
        "[2001:db8::1]x",
        "[192.0.2.1]",
        "fe80::1%eth0",
        "ex%61mple.com",
        "*.example.com",
        "a" * 64 + ".example.com",
        ".".join(["a" * 60] * 5),
        "0x7f.0.0.1",
        "127.1",
        "2130706433",
        "010.0.0.1",
        "1.2.3.4.5",
        "example.com\x00",
        "-a.example.com",
        "xn--\xfc.example",
        # Nothing is trimmed (rule 24).
        " example.com",
        "example.com ",
        " example.com ",
        "\texample.com",
        "example.com\n",
        "example.com\N{NO-BREAK SPACE}",
        # Nothing is converted from Unicode.
        "b\xfccher.example",
        "a\N{IDEOGRAPHIC FULL STOP}example.com",
        "\N{FULLWIDTH LATIN SMALL LETTER W}ww.example.com",
        "\N{FULLWIDTH DIGIT ONE}92.0.2.1",
        "192.0.2.\N{ARABIC-INDIC DIGIT ONE}",
        # No unusual notation of an IPv4 address is translated.
        "3221225985",
        "0xc0.0.2.1",
        "0xC0000201",
        "192.0.2.01",
        "192.0.513",
        "0300.0.2.1",
        "192.0.2.1.5",
        "192.0.2",
        "192.0.2.256",
        # A last label that is a hexadecimal number makes the name an address
        # to some resolvers (rule 23).
        "0x7f.0.0.0x1",
        "example.0x1f",
        "example.0X1F",
        "a.0x",
    ],
)
def test_parse_host_rejects(raw: str) -> None:
    with pytest.raises(InvalidHostError):
        parse_host(raw)


def test_port_can_be_forbidden() -> None:
    with pytest.raises(InvalidHostError):
        parse_host("example.com:443", allow_port=False)
    with pytest.raises(InvalidHostError):
        parse_host("[2001:db8::1]:443", allow_port=False)
    assert parse_host("[2001:db8::1]", allow_port=False).name == "2001:db8::1"


def test_format_ip_is_stable() -> None:
    cases = {
        "::": "::",
        "::1": "::1",
        "2001:db8::": "2001:db8::",
        "2001:db8:0:1:0:0:0:1": "2001:db8:0:1::1",
        "2001:0:0:1:0:0:1:1": "2001::1:0:0:1:1",
        "2001:db8:0:1:1:1:1:1": "2001:db8:0:1:1:1:1:1",
        "0:0:1:0:0:1:0:0": "::1:0:0:1:0:0",
        "::ffff:192.0.2.1": "::ffff:c000:201",
    }
    for text, expected in cases.items():
        assert format_ip(ipaddress.ip_address(text)) == expected
        assert format_ip(ipaddress.ip_address(expected)) == expected
    assert format_ip(ipaddress.ip_address("192.0.2.1")) == "192.0.2.1"


def test_parent_domains() -> None:
    assert parent_domains("a.b.example.com") == ["b.example.com", "example.com"]
    assert parent_domains("example.com") == []
    assert parent_domains("localhost") == []


@pytest.mark.parametrize(
    "address",
    [
        "127.0.0.1",
        "127.5.5.5",
        "10.0.0.5",
        "172.16.0.1",
        "172.31.255.255",
        "192.168.1.1",
        "169.254.169.254",
        "100.64.0.1",
        "0.0.0.0",
        "224.0.0.1",
        "255.255.255.255",
        "::1",
        "::",
        "fe80::1",
        "fd00::1",
        "ff02::1",
        "::ffff:10.0.0.5",
        "::ffff:127.0.0.1",
    ],
)
def test_local_addresses(address: str) -> None:
    assert is_local_address(address)


@pytest.mark.parametrize(
    "address",
    [
        "192.0.2.10",
        "198.51.100.7",
        "203.0.113.5",
        "2001:db8::10",
        "::ffff:192.0.2.10",
        "not an address",
        "",
    ],
)
def test_addresses_that_are_not_local(address: str) -> None:
    assert not is_local_address(address)


def test_the_list_of_local_networks_is_exactly_this() -> None:
    from scopemap import hostnames

    assert {str(network) for network in hostnames._LOCAL_NETWORKS} == {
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
    }


# Rules 16 to 22 of the reference: how a value may be written ---------------------


def header_with(value: str) -> str:
    """A scope file whose one header has this value, written as a double-quoted string."""
    return scope_with(f"    request:\n      headers: {{ 'X-Research': {json.dumps(value)} }}\n")


def agent_with(value: str) -> str:
    return scope_with(f"    request:\n      user_agent: {json.dumps(value)}\n")


@pytest.mark.parametrize(
    "value",
    [
        "a",
        "a b",
        "a\tb",
        "a  \t  b",
        "!~",
        "handle_01; team=red, id=7",
        "tool/1.0 (+https://example.org/contact; research)",
        "{[\"'#:,]}",
        "x" * 500,
    ],
)
def test_values_that_rule_16_allows(value: str) -> None:
    assert parse_scope(header_with(value)).programmes[0].request.headers == (("X-Research", value),)
    assert parse_scope(agent_with(value)).programmes[0].request.user_agent == value


@pytest.mark.parametrize(
    ("value", "reason"),
    [
        ("", "must not be empty"),
        (" ", "must not begin or end with a space or a tab"),
        ("\t", "must not begin or end with a space or a tab"),
        (" a", "must not begin or end with a space or a tab"),
        ("a ", "must not begin or end with a space or a tab"),
        ("\ta", "must not begin or end with a space or a tab"),
        ("a\t", "must not begin or end with a space or a tab"),
        ("a\nb", "may only hold printable ASCII characters and tabs"),
        ("a\r\nX-Injected: 1", "may only hold printable ASCII characters and tabs"),
        ("a\x00b", "may only hold printable ASCII characters and tabs"),
        ("a\x01b", "may only hold printable ASCII characters and tabs"),
        ("a\x1fb", "may only hold printable ASCII characters and tabs"),
        ("a\x7fb", "may only hold printable ASCII characters and tabs"),
        ("a\x85b", "may only hold printable ASCII characters and tabs"),
        ("a\xa0b", "may only hold printable ASCII characters and tabs"),
        ("caf\xe9", "may only hold printable ASCII characters and tabs"),
        ("\N{SNOWMAN}", "may only hold printable ASCII characters and tabs"),
        ("a\nb ", "must not begin or end with a space or a tab"),
    ],
)
def test_values_that_rule_16_refuses(value: str, reason: str) -> None:
    (problem,) = problems_of(header_with(value))
    assert problem.endswith(f"request.headers: the value of 'X-Research' {reason}")
    (problem,) = problems_of(agent_with(value))
    assert problem.endswith(f"request.user_agent: {reason}")


def test_rule_16_character_by_character() -> None:
    for code in [*range(0x300), 0x2028, 0x2029, 0xFEFF, 0x1F600]:
        value = f"a{chr(code)}b"
        allowed = code == 0x09 or 0x20 <= code <= 0x7E
        for text in (header_with(value), agent_with(value)):
            if allowed:
                parse_scope(text)
            else:
                assert len(problems_of(text)) == 1, hex(code)


def test_a_refused_value_is_never_repeated_in_the_message() -> None:
    for text in (
        header_with("placeholder-value\r\nX-Injected: 1"),
        agent_with("placeholder-value\x07"),
    ):
        (problem,) = problems_of(text)
        assert "placeholder-value" not in problem
        assert "X-Injected" not in problem
    # Nor is a value that would have to stand in quotes and does not.
    for block in (
        "    request:\n      headers:\n        X-Research: 20261222\n",
        "    request:\n      user_agent: 20261222\n",
        "    request:\n      headers:\n        X-Research: placeholder value\n",
        "    request:\n      user_agent: yes\n",
    ):
        (problem,) = problems_of(scope_with(block))
        assert "20261222" not in problem
        assert "placeholder" not in problem
        assert "the unquoted value is" in problem
        assert problem.endswith("; put it in quotes")


def test_header_names_that_differ_only_in_case_are_duplicates() -> None:
    (problem,) = problems_of(
        scope_with(
            "    request:\n      headers: { 'X-Team': 'a', 'X-Other': 'b', 'x-team': 'c' }\n"
        )
    )
    assert "header 'x-team' is also given as 'X-Team'" in problem
    # The very same spelling twice is a key given twice.
    (problem,) = problems_of(
        scope_with("    request:\n      headers: { 'X-Team': 'a', \"X-Team\": 'c' }\n")
    )
    assert "key 'X-Team' is already given" in problem


RESERVED_WORDS = [
    *("y", "Y", "n", "N", "yes", "Yes", "YES", "yES", "no", "No", "NO", "nO"),
    *("on", "On", "ON", "oN", "off", "Off", "OFF", "oFf", "true", "True", "TRUE", "tRuE"),
    *("false", "False", "FALSE", "fALSE", "null", "Null", "NULL", "nuLL"),
]
NOT_PLAIN_WORDS = [
    "~",
    "0",
    "7",
    "123",
    "-1",
    "+1",
    "010",
    "08",
    "0o17",
    "0x1f",
    "1_000",
    "09_",
    "1.5",
    ".5",
    "5.",
    "1e3",
    "1:30",
    "0:30",
    "+0o7",
    ".inf",
    ".nan",
    "2026-01-01",
    "2026-1-1",
    "=",
    "<<",
    "192.0.2.7",
    "192.0.2.0/28",
    "2001:db8::1",
    "1.2.3",
    "_dmarc.example.com",
    "-a",
    ".",
    "--",
    "a/b",
    "a+b",
    "a#b",
    "x=1",
    "a,b",
    "a b",
    "team red",
    "tool/1.0",
    "\xe9",
    "caf\xe9",
]


@pytest.mark.parametrize("word", RESERVED_WORDS + NOT_PLAIN_WORDS)
def test_what_may_not_stand_without_quotes(word: str) -> None:
    if word in RESERVED_WORDS:
        reason = "is a word YAML may read as something else; put it in quotes"
    else:
        reason = (
            "is not a plain word (ASCII letters, digits, dots, hyphens and underscores, "
            "starting with a letter); put it in quotes"
        )
    named = f"version: 1\nprogrammes:\n  - name: {word}\n    include: ['example.com']\n"
    listed = f"version: 1\nprogrammes:\n  - name: a\n    include:\n      - {word}\n"
    excluded = scope_with(f"    exclude:\n      - {word}\n")
    agent = scope_with(f"    request:\n      user_agent: {word}\n")
    value = scope_with(f"    request:\n      headers:\n        X-Research: {word}\n")
    name = scope_with(f"    request:\n      headers:\n        {word}: 'x'\n")
    for text in (named, listed, excluded):
        (problem,) = problems_of(text)
        assert problem.endswith(f": unquoted {word} {reason}")
    (problem,) = problems_of(name)
    if word == "<<":
        assert "a merge key (<<) is not allowed" in problem
    else:
        assert problem.endswith(f"request.headers: a header name: unquoted {word} {reason}")
    for text in (agent, value):
        (problem,) = problems_of(text)
        assert problem.endswith(f": the unquoted value {reason}")
    # In quotes it is the string it looks like.
    for quote in ("'", '"'):
        quoted = f"version: 1\nprogrammes:\n  - name: {quote}{word}{quote}\n    include: [x.test]\n"
        assert parse_scope(quoted).programmes[0].name == word
    if word.isascii():
        request = (
            parse_scope(
                scope_with(
                    f"    request:\n      user_agent: '{word}'\n"
                    f'      headers:\n        X-Research: "{word}"\n'
                )
            )
            .programmes[0]
            .request
        )
        assert (request.user_agent, request.headers) == (word, (("X-Research", word),))


@pytest.mark.parametrize(
    "word",
    [
        "a",
        "A",
        "example-programme",
        "example_programme-2.v1",
        "v1",
        "a1",
        "a.b",
        "a_b",
        "a-",
        "a.",
        "yess",
        "nope",
        "truthy",
        "Nul",
        "none",
        "y2k",
        "NaN",
        "inf",
        "Infinity",
        "no-reply",
        "on-call",
        "x" * 100,
    ],
)
def test_a_plain_word_needs_no_quotes(word: str) -> None:
    text = (
        f"version: 1\nprogrammes:\n  - name: {word}\n    include: ['example.com']\n"
        f"    request:\n      user_agent: {word}\n      headers:\n        {word}: {word}\n"
    )
    (programme,) = parse_scope(text).programmes
    assert programme.name == word
    assert programme.request.user_agent == word
    assert programme.request.headers == ((word, word),)


def test_plain_words_need_no_quotes_anywhere() -> None:
    scope = parse_scope(
        "version: 1\n"
        "programmes:\n"
        "  - name: example-programme\n"
        "    include: [example.com, api.example.org, Localhost, xn--bcher-kva.example]\n"
        "    exclude:\n"
        "      - status.example.com\n"
        "      - a_b.example.com.\n"
        "    request:\n"
        "      user_agent: research-tool\n"
        "      headers:\n"
        "        X-Research: handle_01\n"
        "      rate_limit: { requests_per_second: 2, concurrency: 4 }\n"
    )
    (programme,) = scope.programmes
    assert [str(pattern) for pattern in programme.include] == [
        "example.com",
        "api.example.org",
        "localhost",
        "xn--bcher-kva.example",
    ]
    assert [str(pattern) for pattern in programme.exclude] == [
        "status.example.com",
        "a_b.example.com",
    ]
    assert programme.request.user_agent == "research-tool"
    assert programme.request.headers == (("X-Research", "handle_01"),)


def test_addresses_and_wildcards_stand_in_quotes() -> None:
    # A wildcard without quotes is not even YAML: the star starts an alias.
    (problem,) = problems_of(MINIMAL.replace('"*.example.com"', "*.example.com"))
    assert problem.startswith("not valid YAML: line 5")
    for entry in ("192.0.2.7", "192.0.2.0/28", "2001:db8::1", "2001:db8::/32", "::1"):
        bare = f"version: 1\nprogrammes:\n  - name: a\n    include:\n      - {entry}\n"
        (problem,) = problems_of(bare)
        assert f"include[0]: unquoted {entry} is not a plain word" in problem
        quoted = bare.replace(f"- {entry}", f"- '{entry}'")
        assert [str(pattern) for pattern in parse_scope(quoted).programmes[0].include] == [entry]


@pytest.mark.parametrize("style", ["|", "|-", "|+", ">", ">-", "|2"])
def test_a_block_scalar_is_an_error_wherever_a_string_is_expected(style: str) -> None:
    indent = "  " if style == "|2" else ""
    named = (
        f"version: 1\nprogrammes:\n  - name: {style}\n      {indent}block\n"
        "    include: ['example.com']\n"
    )
    listed = (
        f"version: 1\nprogrammes:\n  - name: a\n    include:\n      - {style}\n"
        f"        {indent}example.com\n"
    )
    agent = scope_with(f"    request:\n      user_agent: {style}\n        {indent}tool\n")
    value = scope_with(
        f"    request:\n      headers:\n        X-Research: {style}\n          {indent}handle\n"
    )
    for text in (named, listed, agent, value):
        (problem,) = problems_of(text)
        assert "a block scalar (| or >) is not allowed; write the value on one line" in problem
    # Where a number is expected it is no better.
    (problem,) = problems_of(
        scope_with(f"    request:\n      rate_limit:\n        concurrency: {style}\n          4\n")
    )
    assert "must be a whole number from 1 to 1000 in plain digits" in problem


def test_a_string_stands_on_one_line() -> None:
    named = 'version: 1\nprogrammes:\n  - name: "two\n      lines"\n    include: [x.test]\n'
    plain = "version: 1\nprogrammes:\n  - name: two\n      lines\n    include: [x.test]\n"
    listed = "version: 1\nprogrammes:\n  - name: a\n    include:\n      - 'x.\n        test'\n"
    agent = scope_with('    request:\n      user_agent: "tool\n        1.0"\n')
    value = scope_with("    request:\n      headers:\n        X-Research: 'a\n          b'\n")
    for text in (named, plain, listed, agent, value):
        (problem,) = problems_of(text)
        assert problem.endswith(": must be written on one line")
    # An escaped line end inside quotes is on one line. The value then has a
    # line break in it, which a name, a header value and an entry may not have.
    for text in (
        'version: 1\nprogrammes:\n  - name: "two\\nlines"\n    include: [x.test]\n',
        scope_with('    request:\n      headers: { X-Research: "a\\nb" }\n'),
        MINIMAL.replace('"example.com"', '"example\\n.com"'),
    ):
        (problem,) = problems_of(text)
        assert "one line" not in problem


def test_the_keys_of_the_format_may_be_quoted() -> None:
    # Rule 19 speaks of names, entries, header names and values and the user
    # agent. The keys of the format itself are plain words; in quotes they are
    # the same keys, which is what a file written as JSON has.
    scope = parse_scope(
        '{"version": 1, "programmes": [{"name": "a", "include": ["x.test"], '
        '"request": {"user_agent": "tool/1.0", "rate_limit": {"concurrency": 3}}}]}'
    )
    assert scope.check("x.test").in_scope
    assert scope.programmes[0].request.rate_limit.concurrency == 3


@pytest.mark.parametrize(
    ("text", "expected"),
    [
        (MINIMAL.replace("include: [", "include: &hosts ["), "an anchor (&hosts) is not allowed"),
        (
            "version: 1\nprogrammes:\n  - name: a\n    include: &hosts ['example.com']\n"
            "  - name: b\n    include: *hosts\n",
            "line 6: an alias (*hosts) is not allowed",
        ),
        (
            MINIMAL.replace("name: demo", "name: !!str demo"),
            "line 4: a tag (tag:yaml.org,2002:str) is not allowed",
        ),
        (MINIMAL.replace("name: demo", "name: !label demo"), "a tag (!label) is not allowed"),
        (MINIMAL.replace("name: demo", "name: ! demo"), "a tag (!) is not allowed"),
        (MINIMAL.replace("include: [", "include: !!seq ["), "a tag (tag:yaml.org,2002:seq)"),
        (MINIMAL.replace("  - name", "  - !!map\n    name"), "a tag (tag:yaml.org,2002:map)"),
        (MINIMAL + "---\nversion: 1\n", "the file holds 2 YAML documents; only one is allowed"),
        (
            "version: 1\nprogrammes:\n  - name: a\n    include: ['example.com']\n"
            "    <<: { exclude: ['status.example.com'] }\n",
            "line 5: a merge key (<<) is not allowed",
        ),
        (
            "version: 1\nprogrammes:\n  - name: a\n    include: ['example.com']\n"
            "    ? [a, b]\n    : c\n",
            "line 5: a key must be one word or one quoted string",
        ),
    ],
)
def test_yaml_that_the_reference_does_not_allow(text: str, expected: str) -> None:
    assert any(expected in problem for problem in problems_of(text))


@pytest.mark.parametrize(
    "block",
    [
        "    request:\n",
        "    request: ~\n",
        "    request: null\n",
        "    request:\n      headers:\n",
        "    request:\n      rate_limit:\n",
        "    request:\n      user_agent:\n",
        "    request:\n      rate_limit:\n        concurrency:\n",
    ],
)
def test_a_key_with_no_value_is_an_error(block: str) -> None:
    assert len(problems_of(scope_with(block))) == 1


@pytest.mark.parametrize(
    "block",
    [
        "    request: {}\n",
        "    request:\n      headers: {}\n",
        "    request:\n      rate_limit: {}\n",
        "    exclude: []\n",
    ],
)
def test_an_empty_block_is_not_a_missing_value(block: str) -> None:
    (programme,) = parse_scope(scope_with(block)).programmes
    assert programme.exclude == ()
    assert programme.request.headers == ()
    assert programme.request.rate_limit.concurrency == 4


def named(name: str) -> str:
    """A scope file whose one programme has this name, written as a double-quoted string."""
    return f"version: 1\nprogrammes:\n  - name: {json.dumps(name)}\n    include: ['x.test']\n"


@pytest.mark.parametrize(
    ("written", "name"),
    [
        ("a", "a"),
        ("  padded  ", "padded"),
        ("\ta\n", "a"),
        ("\xa0a\xa0", "a"),
        # U+0085 is white space, and so are the line and paragraph separators.
        ("a\x85", "a"),
        ("\x85a\x85", "a"),
        ("\N{LINE SEPARATOR}a\N{PARAGRAPH SEPARATOR}", "a"),
        ("\x0b\x0ca\N{OGHAM SPACE MARK}\N{MEDIUM MATHEMATICAL SPACE}", "a"),
        ("\N{IDEOGRAPHIC SPACE}a\N{EM SPACE}", "a"),
        ("Example programme 2026", "Example programme 2026"),
        ("two  spaces", "two  spaces"),
        ("caf\xe9 \N{GREEK SMALL LETTER ALPHA}", "caf\xe9 \N{GREEK SMALL LETTER ALPHA}"),
        ("a" * 100, "a" * 100),
        (" " + "a" * 100 + " ", "a" * 100),
    ],
)
def test_programme_names_that_rule_22_allows(written: str, name: str) -> None:
    scope = parse_scope(named(written))
    assert scope.programmes[0].name == name
    assert scope.check("x.test").programme_name == name
    assert scope.warnings == ()


@pytest.mark.parametrize(
    ("written", "reason"),
    [
        ("", "'name' is missing or empty"),
        ("   ", "'name' is missing or empty"),
        ("\t\n", "'name' is missing or empty"),
        ("\xa0", "'name' is missing or empty"),
        ("\x85", "'name' is missing or empty"),
        ("a" * 101, "'name' is longer than 100 characters"),
        ("a\x07b", "'name' contains a character that does not print"),
        ("a\tb", "'name' contains a character that does not print"),
        ("a\nb", "'name' contains a character that does not print"),
        ("a\x7fb", "'name' contains a character that does not print"),
        ("a\x85b", "'name' contains a character that does not print"),
        ("a\xa0b", "'name' contains a character that does not print"),
        # Not white space: at the edge of a name they stay, and they do not print.
        ("\x1fa", "'name' contains a character that does not print"),
        ("\x1ca", "'name' contains a character that does not print"),
        ("a\x1d", "'name' contains a character that does not print"),
        ("a\x1e", "'name' contains a character that does not print"),
        ("\N{ZERO WIDTH NO-BREAK SPACE}a", "'name' contains a character that does not print"),
        ("a\N{ZERO WIDTH NO-BREAK SPACE}", "'name' contains a character that does not print"),
        ("\N{ZERO WIDTH NO-BREAK SPACE}", "'name' contains a character that does not print"),
        ("a\N{ZERO WIDTH SPACE}", "'name' contains a character that does not print"),
        ("a\N{ZERO WIDTH SPACE}b", "'name' contains a character that does not print"),
        ("a\N{RIGHT-TO-LEFT OVERRIDE}b", "'name' contains a character that does not print"),
    ],
)
def test_programme_names_that_rule_22_refuses(written: str, reason: str) -> None:
    assert problems_of(named(written)) == [f"programmes[0]: {reason}"]


@pytest.mark.parametrize("name", ["", "~", "[a]", "{}", "7", "yes"])
def test_a_name_that_is_no_string_is_no_name(name: str) -> None:
    text = f"version: 1\nprogrammes:\n  - name: {name}\n    include: ['example.com']\n"
    assert len(problems_of(text)) == 1
    without = "version: 1\nprogrammes:\n  - include: ['example.com']\n"
    assert problems_of(without) == ["programmes[0]: 'name' is missing or empty"]


def test_names_that_are_equal_after_trimming_are_duplicates() -> None:
    def two(first: str, second: str) -> str:
        return (
            f"version: 1\nprogrammes:\n  - name: {json.dumps(first)}\n    include: ['x.test']\n"
            f"  - name: {json.dumps(second)}\n    include: ['y.test']\n"
        )

    for first, second in (("a", " a "), ("a", "a"), ("a b", "\ta b\xa0"), ("abc", "abc\x85")):
        assert problems_of(two(first, second)) == [
            f"programme name {first!r} is used more than once"
        ]
    for first, second in (("a", "A"), ("a b", "a  b"), ("e\N{COMBINING ACUTE ACCENT}", "\xe9")):
        assert len(parse_scope(two(first, second)).programmes) == 2
    # The same name twice is reported whatever else is wrong with the file.
    problems = problems_of(two("a", "a").replace("['y.test']", "[]"))
    assert "programme name 'a' is used more than once" in problems
    assert any("'include' must list at least one pattern" in problem for problem in problems)


def test_a_file_that_two_yaml_versions_would_split_differently_is_refused() -> None:
    # A YAML 1.1 reader takes the entry after the comment for an entry, a YAML
    # 1.2 reader for more of the comment. Rule 25 keeps the character out.
    for char in ("\x85", "\N{LINE SEPARATOR}", "\N{PARAGRAPH SEPARATOR}"):
        text = (
            "version: 1\nprogrammes:\n  - name: a\n    include:\n      - example.com\n"
            f"      # not yet{char}      - '*.example.net'\n"
        )
        assert problems_of(text) == [
            f"line 6: the character U+{ord(char):04X} is not allowed anywhere in the file, "
            "comments included"
        ]


def test_no_control_character_anywhere_in_the_file() -> None:
    for code in (0x00, 0x01, 0x07, 0x08, 0x0B, 0x0C, 0x0E, 0x1B, 0x1F, 0x7F, 0x80, 0x9F):
        for text in (
            f"# a note{chr(code)}\n" + MINIMAL,
            MINIMAL.replace("name: demo", f'name: "de{chr(code)}mo"'),
            MINIMAL + f"# the end{chr(code)}",
        ):
            (problem,) = problems_of(text)
            assert f"the character U+{code:04X} is not allowed anywhere in the file" in problem
    # A tab and both kinds of line end are not among them.
    text = MINIMAL.replace("\n", "\r\n") + "# a\ttab\r\n"
    assert parse_scope(text).check("www.example.com").in_scope


def test_a_byte_order_mark_and_windows_line_ends_are_fine() -> None:
    text = "\N{ZERO WIDTH NO-BREAK SPACE}" + MINIMAL.lstrip("\n").replace("\n", "\r\n")
    assert parse_scope(text).check("www.example.com").in_scope


@pytest.mark.parametrize(
    ("text", "expected"),
    [
        ("192.0.2.1", "192.0.2.1"),
        ("::ffff:192.0.2.1", "192.0.2.1"),
        ("::FFFF:C000:201", "192.0.2.1"),
        ("0:0:0:0:0:ffff:c000:0201", "192.0.2.1"),
        ("2001:DB8:0:0::1", "2001:db8::1"),
        ("::192.0.2.1", "::c000:201"),
        ("www.example.com", "www.example.com"),
        ("not an address", "not an address"),
        ("", ""),
    ],
)
def test_address_key(text: str, expected: str) -> None:
    assert address_key(text) == expected


def test_a_mapped_local_address_is_a_local_address() -> None:
    assert is_local_address("::ffff:127.0.0.1")
    assert is_local_address("::ffff:10.0.0.1")
    assert not is_local_address("::ffff:192.0.2.1")


# Rules 23 and 24: a host is taken as it is written -------------------------------

EVERYTHING = """
version: 1
programmes:
  - name: everything
    include: ["*.com", "*.example", "com", "example", "localhost", "0.0.0.0/0", "::/0"]
"""


@pytest.mark.parametrize(
    "host",
    [
        # White space is not trimmed.
        " www.example.com",
        "www.example.com ",
        "\twww.example.com",
        "www.example.com\n",
        "www.exa mple.com",
        "www.example.com\N{NO-BREAK SPACE}",
        # A name that is not ASCII is not converted.
        "b\xfccher.example.com",
        "www.b\xdcCHER.example",
        "www\N{IDEOGRAPHIC FULL STOP}example\N{IDEOGRAPHIC FULL STOP}com",
        "\N{FULLWIDTH LATIN SMALL LETTER W}ww.example.com",
        "\N{FULLWIDTH DIGIT ONE}92.0.2.1",
        # An IPv4 address in any notation but the usual one is not translated.
        "3221225985",
        "0xc0.0.2.1",
        "0xC0000201",
        "192.0.2.01",
        "192.0.513",
        "0300.0.2.1",
        "127.1",
        "0x7f.0.0.1",
        "010.0.0.1",
        "192.0.2",
        "192.0.2.1.5",
        "192.0.2.256",
        # Characters that no entry can have.
        "www.example.com/",
        "http://www.example.com",
        "someone@www.example.com",
        "www.example.com?x",
        "www.example.com#x",
        "ex%61mple.com",
        "exa!mple.com",
        "www.example.com\\",
        "*.example.com",
        "[www.example.com]",
        "fe80::1%eth0",
        # A dot after an IPv6 address.
        "2001:db8::1.",
        "[2001:db8::1].",
        "",
    ],
)
def test_hosts_that_are_never_in_scope(host: str) -> None:
    # The file lists every name under two top-level labels and every address.
    scope = parse_scope(EVERYTHING)
    assert scope.check("www.example.com").in_scope
    assert scope.check("192.0.2.1").in_scope
    assert scope.check("2001:db8::1").in_scope
    decision = scope.check(host)
    assert (decision.in_scope, decision.reason, decision.host) == (False, "invalid", None)


@pytest.mark.parametrize(
    ("host", "normal"),
    [
        ("www.example.com", "www.example.com"),
        ("WWW.Example.COM", "www.example.com"),
        ("www.example.com.", "www.example.com"),
        ("www.EXAMPLE.com.:8443", "www.example.com"),
        ("a_b.example.com", "a_b.example.com"),
        ("xn--a.example", "xn--a.example"),
        ("XN--Zz.Example", "xn--zz.example"),
        ("192.0.2.1", "192.0.2.1"),
        ("192.0.2.1:8080", "192.0.2.1"),
        ("192.0.2.1.", "192.0.2.1"),
        ("[2001:DB8::1]:443", "2001:db8::1"),
        ("2001:db8:0:0::1", "2001:db8::1"),
        ("::ffff:192.0.2.1", "192.0.2.1"),
    ],
)
def test_hosts_are_matched_as_written(host: str, normal: str) -> None:
    decision = parse_scope(EVERYTHING).check(host)
    assert (decision.in_scope, decision.host) == (True, normal)


@pytest.mark.parametrize(
    "entry",
    [
        "example.com",
        "EXAMPLE.Com.",
        "a_b.example.com",
        "_dmarc.example.com",
        "a_.example.com",
        "a--b.example.com",
        "r3---sn-a5m7.example.com",
        "xn--a.example",
        "xn--bcher-kva.example",
        "xn--not-punycode-at-all.example",
        "1.example",
        "123.example.com",
        "a.b.c.1x",
        "localhost",
        "com",
        "a" * 63 + ".example",
        ".".join(["a" * 63] * 3 + ["a" * 61]),
        ".".join(["a" * 63] * 3 + ["a" * 61]) + ".",
        # A last label that only starts like a hexadecimal number.
        "a.0xg",
        "a.0x1g",
        "a.x0",
        "0x1f.example.com",
    ],
)
def test_host_name_entries_that_rule_23_allows(entry: str) -> None:
    scope = parse_scope(MINIMAL.replace('"example.com"', json.dumps(entry)))
    pattern = scope.programmes[0].include[0]
    assert (pattern.kind, str(pattern)) == ("host", entry.lower().removesuffix("."))
    assert scope.check(entry).in_scope
    assert scope.check(entry.upper()).in_scope


@pytest.mark.parametrize(
    "entry",
    [
        "b\xfccher.example",
        "\N{FULLWIDTH DIGIT ZERO}.example.com",
        "a" * 64 + ".example",
        ".".join(["a" * 63] * 3 + ["a" * 62]),
        "-a.example.com",
        "a-.example.com",
        "xn--.example",
        "a..example.com",
        ".example.com",
        "example.com..",
        "exa!mple.com",
        "example.123",
        "1.2.3",
        "127.1",
        "0x7f.0.0.1",
        "010.0.0.1",
        "3221225985",
        # A last label that is a number: digits, or 0x and hexadecimal digits or nothing.
        "0x7f.0.0.0x1",
        "example.0x1f",
        "example.0X1F",
        "a.0x",
        "*.a.0x7f",
    ],
)
def test_host_name_entries_that_rule_23_refuses(entry: str) -> None:
    for text in (
        MINIMAL.replace('"example.com"', json.dumps(entry)),
        scope_with(f"    exclude: [{json.dumps(entry)}]\n"),
    ):
        assert len(problems_of(text)) == 1
    # What cannot be written as an entry is never in scope as a host (rule 24).
    assert parse_scope(EVERYTHING).check(entry).reason == "invalid"


def test_an_ipv6_zone_is_refused_although_no_rule_names_it() -> None:
    # A zone names an interface of this machine. It is not taken as an entry,
    # and a host that has one is never in scope.
    entry = "fe80::1%eth0"
    assert len(problems_of(MINIMAL.replace('"example.com"', json.dumps(entry)))) == 1
    assert parse_scope(EVERYTHING).check(entry).reason == "invalid"


def test_an_address_followed_by_a_dot_is_a_host_and_not_an_entry() -> None:
    # Rule 18 for the entry, rule 1 for the host that is being checked.
    for text in (
        MINIMAL.replace('"example.com"', '"192.0.2.1."'),
        scope_with('    exclude: ["192.0.2.1."]\n'),
    ):
        (problem,) = problems_of(text)
        assert problem.endswith(
            "pattern '192.0.2.1.' is an address followed by a dot; write the address, 192.0.2.1"
        )
    scope = parse_scope(MINIMAL.replace('"example.com"', '"192.0.2.1"'))
    for host in ("192.0.2.1", "192.0.2.1.", "192.0.2.1.:8443"):
        assert scope.check(host).host == "192.0.2.1"
        assert scope.check(host).in_scope
    for host in ("192.0.2.1..", "192.0.2.1:8443."):
        assert scope.check(host).reason == "invalid"


def test_a_block_scalar_is_an_error_as_a_key_of_the_format_too() -> None:
    # Rule 19: block scalars are errors. One can only be a key in the explicit form.
    explicit = "? version\n: 1\n? 'programmes'\n:\n  - name: a\n    include: ['example.com']\n"
    assert parse_scope(explicit).check("example.com").in_scope
    for style in ("|-", ">-"):
        assert problems_of(explicit.replace("? version", f"? {style}\n  version")) == [
            "top level: the key 'version' is a block scalar (| or >); write it plainly"
        ]
    nested = explicit + "    request:\n      ? |-\n        rate_limit\n      : { concurrency: 2 }\n"
    assert problems_of(nested) == [
        "programmes[0] (a).request: the key 'rate_limit' is a block scalar (| or >); "
        "write it plainly"
    ]


def test_a_comment_needs_a_space_before_it() -> None:
    # Rule 26. The include list of MINIMAL stands on line 5.
    spaced = MINIMAL.replace('"*.example.com"]', '"*.example.com"] # both')
    assert parse_scope(spaced).check("www.example.com").in_scope
    assert problems_of(spaced.replace("] #", "]#")) == [
        "line 5: a comment starts at the beginning of a line or after a space; "
        'put a space before the "#"'
    ]


def test_an_xn_label_is_compared_as_written_and_never_decoded() -> None:
    scope = parse_scope(
        MINIMAL.replace('"example.com"', '"xn--bcher-kva.example", "xn--a.example"')
    )
    assert scope.check("xn--bcher-kva.example").in_scope
    assert scope.check("XN--BCHER-KVA.EXAMPLE").in_scope
    assert scope.check("xn--a.example").in_scope
    # The name those letters stand for is another string, and not ASCII.
    assert scope.check("b\xfccher.example").reason == "invalid"
    # A different spelling of the same label is a different label.
    assert not scope.check("xn--bcher-kvb.example").in_scope
