"""Every shared conformance case, run against this implementation."""

from __future__ import annotations

import hashlib
import json
from pathlib import Path
from typing import Any

import pytest

from scopemap.scope import ScopeError, parse_scope

CASES_FILE = Path(__file__).parent / "scope-cases.json"
CASES: dict[str, Any] = json.loads(CASES_FILE.read_text(encoding="utf-8"))
SCOPE = parse_scope(CASES["scope"])

# The file is shared with the JavaScript analyzer and must stay identical in
# both repositories. Change it in both places, then update this hash.
SHARED_SHA256 = "9a76233aaa11f58826c41fbb94764fa2500791eb60fd2a90117eb87ebc28b02b"


def test_shared_cases_file_is_unchanged() -> None:
    assert hashlib.sha256(CASES_FILE.read_bytes()).hexdigest() == SHARED_SHA256


def test_case_counts() -> None:
    assert len(CASES["match"]) == 28
    assert len(CASES["invalid_files"]) == 14
    assert len(CASES["redirects"]) == 3


@pytest.mark.parametrize("case", CASES["match"], ids=lambda case: case["host"] or "<empty>")
def test_match(case: dict[str, Any]) -> None:
    decision = SCOPE.check(case["host"])
    assert decision.in_scope is case["in_scope"]
    assert decision.programme_name == case.get("programme")


@pytest.mark.parametrize("case", CASES["invalid_files"], ids=lambda case: case["why"])
def test_invalid_file_is_refused(case: dict[str, Any]) -> None:
    with pytest.raises(ScopeError):
        parse_scope(case["scope"])


@pytest.mark.parametrize("case", CASES["redirects"], ids=lambda case: case["to"])
def test_redirect_target_decision(case: dict[str, Any]) -> None:
    from scopemap.urls import split_url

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
