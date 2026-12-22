"""Scope loading and matching beyond the shared conformance cases."""

from __future__ import annotations

import ipaddress
from pathlib import Path

import pytest

from scopemap.hostnames import (
    InvalidHostError,
    format_ip,
    is_local_address,
    parent_domains,
    parse_host,
)
from scopemap.scope import (
    CLIENT_OWNED_HEADERS,
    SPOOFING_HEADERS,
    ScopeError,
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


@pytest.mark.parametrize("version", ['"1"', "1.0", "true", "null", "[1]", "0"])
def test_version_must_be_the_integer_one(version: str) -> None:
    text = f"version: {version}\nprogrammes:\n  - name: a\n    include: ['example.com']\n"
    assert any("version" in problem for problem in problems_of(text))


def test_duplicate_keys_are_refused() -> None:
    text = """
version: 1
programmes:
  - name: a
    include: ["*.example.com"]
    exclude: ["status.example.com"]
    exclude: []
"""
    assert "duplicate key 'exclude'" in problems_of(text)[0]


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
        '    request:\n      user_agent: "bad\\nagent"\n',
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
    assert str(parse_pattern("b\xfccher.example")) == "xn--bcher-kva.example"


def test_ipv6_and_idn_matching() -> None:
    scope = parse_scope(
        """
version: 1
programmes:
  - name: v6
    include: ["2001:db8::/48", "*.b\xfccher.example", "2001:db8:ffff::1"]
"""
    )
    assert scope.check("2001:db8::1").in_scope
    assert scope.check("[2001:db8::1]:8443").in_scope
    assert scope.check("2001:DB8:0:0::5").in_scope
    assert not scope.check("2001:db8:1::1").in_scope
    assert scope.check("2001:db8:ffff::1").in_scope
    assert scope.check("shop.B\xdcCHER.example").in_scope
    assert scope.check("shop.xn--bcher-kva.example").in_scope
    assert not scope.check("xn--bcher-kva.example").in_scope
    # An IPv4-mapped address is not the IPv4 address for scope purposes.
    mapped = parse_scope(MINIMAL.replace('"example.com"', '"192.0.2.0/24"'))
    assert mapped.check("192.0.2.9").in_scope
    assert not mapped.check("::ffff:192.0.2.9").in_scope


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


@pytest.mark.parametrize("name", sorted(SPOOFING_HEADERS | CLIENT_OWNED_HEADERS))
def test_refused_headers_in_any_case(name: str) -> None:
    for variant in (name, name.upper(), name.title()):
        text = scope_with(f"    request:\n      headers: {{ '{variant}': 'x' }}\n")
        assert "is refused" in problems_of(text)[0]


@pytest.mark.parametrize(
    "headers",
    [
        "{ 'X Bad': 'x' }",
        "{ 'X-A': 5 }",
        "{ 'X-A': true }",
        '{ "X-A": "line\\nbreak" }',
        "{ 'X-A': 'caf\xe9' }",
        "{ 'X-A': 'one', 'x-a': 'two' }",
        "{ 1: 'x' }",
    ],
)
def test_bad_headers(headers: str) -> None:
    assert problems_of(scope_with(f"    request:\n      headers: {headers}\n"))


def test_headers_keep_their_order_and_case() -> None:
    scope = parse_scope(
        scope_with("    request:\n      headers: { 'X-Research': 'me', 'X-Team': ' blue ' }\n")
    )
    assert scope.programmes[0].request.headers == (("X-Research", "me"), ("X-Team", "blue"))


@pytest.mark.parametrize("value", ["0", "-1", "'2'", "true", ".inf", ".nan", "null", "[2]"])
def test_bad_rates(value: str) -> None:
    for key in ("requests_per_second", "concurrency"):
        text = scope_with(f"    request:\n      rate_limit: {{ {key}: {value} }}\n")
        assert problems_of(text)


def test_fractional_rates_and_whole_concurrency() -> None:
    scope = parse_scope(
        scope_with(
            "    request:\n      rate_limit: { requests_per_second: 0.5, concurrency: 3.0 }\n"
        )
    )
    limit = scope.programmes[0].request.rate_limit
    assert (limit.requests_per_second, limit.concurrency) == (0.5, 3)
    assert problems_of(scope_with("    request:\n      rate_limit: { concurrency: 2.5 }\n"))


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
        (" example.com ", "example.com"),
        ("192.0.2.1:8080", "192.0.2.1"),
        ("[2001:DB8::1]", "2001:db8::1"),
        ("[2001:db8::1]:443", "2001:db8::1"),
        ("2001:db8:0:0:0:0:0:1", "2001:db8::1"),
        ("::ffff:192.0.2.1", "::ffff:c000:201"),
        ("_dmarc.example.com", "_dmarc.example.com"),
        ("xn--bcher-kva.example", "xn--bcher-kva.example"),
        ("a\N{IDEOGRAPHIC FULL STOP}example.com", "a.example.com"),
        ("localhost", "localhost"),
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
