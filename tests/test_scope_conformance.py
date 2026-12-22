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

from scopemap.scope import CLIENT_OWNED_HEADERS, SPOOFING_HEADERS, ScopeError, parse_scope
from scopemap.urls import split_url

CASES_FILE = Path(__file__).parent / "scope-cases.json"
REFERENCE = Path(__file__).parent.parent / "docs" / "scope-file.md"
CASES: dict[str, Any] = json.loads(CASES_FILE.read_text(encoding="utf-8"))
SCOPE = parse_scope(CASES["scope"])

# The file is shared with the JavaScript analyzer and must stay identical in
# both repositories. Change it in both places, then update this hash.
SHARED_SHA256 = "ec54f98454b055472efaf5c47d089d3a3e65447b717ac74a4c410925273a3400"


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
    assert len(CASES["match"]) == 31
    assert len(CASES["invalid_files"]) == 30
    assert len(CASES["valid_files"]) == 3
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
    # None of them is odd enough for this tool to warn about.
    assert [scope.warnings for scope in by_reason.values()] == [(), (), ()]
    limit = by_reason["fractional rate is allowed"].programmes[0].request.rate_limit
    assert (limit.requests_per_second, limit.concurrency) == (0.5, 1)
    single = by_reason["single IP address"]
    assert single.check("198.51.100.7").in_scope
    assert not single.check("198.51.100.8").in_scope
    assert single.seed_hosts() == ["198.51.100.7"]
    range_ = by_reason["IPv6 CIDR"]
    assert range_.check("2001:db8::1").in_scope
    assert range_.check("[2001:db8:ffff::1]:443").in_scope
    assert not range_.check("2001:db9::1").in_scope
    assert range_.seed_hosts() == []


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
    assert alpha.request.unsendable == ()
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
    tick = chr(96)
    named = re.compile(f"{tick}([A-Za-z-]+){tick}")
    spoofing = {name.lower() for name in named.findall(rule(7))}
    owned = {name.lower() for name in named.findall(rule(13))}
    assert spoofing == SPOOFING_HEADERS
    assert owned == CLIENT_OWNED_HEADERS
    assert len(spoofing) == 11
    assert owned == {"host", "content-length", "transfer-encoding", "connection"}


def test_the_reference_has_fifteen_rules() -> None:
    assert rule(15).startswith("An IPv4-mapped IPv6 address")
    text = REFERENCE.read_text(encoding="utf-8")
    assert re.search(r"^16\. ", text, re.M) is None
