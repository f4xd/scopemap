"""Corners that the other tests do not reach."""

from __future__ import annotations

import asyncio
import ssl
from dataclasses import replace
from pathlib import Path
from typing import Any

import dns.asyncresolver
import dns.exception
import dns.message
import dns.name
import dns.resolver
import httpx
import pytest

from scopemap import cli, probe, runner
from scopemap.cli import main
from scopemap.diff import compare
from scopemap.dns import SystemResolver
from scopemap.errors import UsageError
from scopemap.fixtures import (
    FakeNetworkStream,
    FakeTlsObject,
    FixtureError,
    FixtureWorld,
    build_certificate,
    make_response,
)
from scopemap.gate import FetchError
from scopemap.htmlparse import parse_page
from scopemap.model import Snapshot
from scopemap.report import render_report
from scopemap.scope import ScopeError, parse_scope
from scopemap.state import State, StateError
from scopemap.tls import certificate_info, tls_info
from scopemap.virtualtime import run_virtual
from tests.support import EXAMPLE_SCOPE, FIXTURES, STARTED, Net, open_gate, run_example
from tests.test_report import assert_self_contained, flat
from tests.test_sources import PLACEHOLDER_KEY, ask
from tests.test_state_diff import changed_world

RUN = ["run", "--scope", str(EXAMPLE_SCOPE), "--fixtures", str(FIXTURES), "--virtual-time"]


# Scope files ------------------------------------------------------------------


def test_yaml_anchors_and_merges_are_refused() -> None:
    with pytest.raises(ScopeError) as caught:
        parse_scope(
            """
version: 1
programmes:
  - &first
    name: first
    include: ["*.example.com"]
    exclude: ["status.example.com"]
  - <<: *first
    name: second
    include: ["*.example.org"]
"""
        )
    assert caught.value.problems == [
        "line 4: an anchor (&first) is not allowed",
        "line 8: an alias (*first) is not allowed",
        "line 8: a merge key (<<) is not allowed",
    ]


@pytest.mark.parametrize(
    "text",
    [
        "version: 1\nprogrammes:\n  - ? [a, b]\n    : c\n",
        "version: 1\nprogrammes: ['just a string']\n",
        "version: 1\nprogrammes:\n  - [nested]\n",
        "version: 1\nprogrammes:\n  - name: 7\n    include: ['example.com']\n",
        "version: 1\nprogrammes:\n  - name: a\n    include: 'example.com'\n",
        "version: 1\nprogrammes:\n  - name: a\n    include: [example.com]\n    request: {a: 5}\n",
    ],
)
def test_more_scope_files_that_are_refused(text: str) -> None:
    with pytest.raises(ScopeError):
        parse_scope(text)


# Certificates -------------------------------------------------------------------


def test_connections_without_a_usable_certificate() -> None:
    no_tls_object = httpx.Response(200, extensions={"network_stream": FakeNetworkStream(None)})
    assert tls_info(no_tls_object, verified=True) is None
    empty = httpx.Response(
        200, extensions={"network_stream": FakeNetworkStream(FakeTlsObject(b"", "TLSv1.2"))}
    )
    info = tls_info(empty, verified=False, verify_error="self-signed certificate")
    assert info is not None
    assert (info.names, info.sha256, info.version) == ((), None, "TLSv1.2")
    nameless = certificate_info(build_certificate(["a.example.com"]), verified=True)
    assert nameless.subject is None
    assert nameless.names == ("a.example.com",)


# Pages ----------------------------------------------------------------------------


def test_a_base_that_cannot_be_joined_is_ignored() -> None:
    page = parse_page(
        '<base href="http://[::1"><script src="app.js"></script>', "https://www.example.com/a/"
    )
    assert page.scripts == ("https://www.example.com/a/app.js",)


# DNS ------------------------------------------------------------------------------


def test_a_machine_without_a_resolver_is_a_usage_error(monkeypatch: pytest.MonkeyPatch) -> None:
    def refuse(*args: Any, **kwargs: Any) -> Any:
        raise dns.resolver.NoResolverConfiguration

    monkeypatch.setattr(dns.asyncresolver, "Resolver", refuse)
    with pytest.raises(UsageError, match="--resolver"):
        SystemResolver()


def test_odd_nxdomain_answers_give_no_chain(monkeypatch: pytest.MonkeyPatch) -> None:
    qname = dns.name.from_text("odd.example.com.")
    answered = dns.message.from_text(
        "id 1\nopcode QUERY\nrcode NXDOMAIN\nflags QR RD RA\n;QUESTION\nodd.example.com. IN A\n"
        ";ANSWER\nodd.example.com. 60 IN A 192.0.2.1\n"
    )
    not_a_message: Any = "nothing useful"
    make: Any = dns.resolver.NXDOMAIN
    for responses in ({qname: not_a_message}, {qname: answered}, {}):
        error = make(qnames=[qname], responses=responses)

        async def resolve(self: Any, *args: Any, error: Any = error, **kwargs: Any) -> Any:
            raise error

        monkeypatch.setattr(dns.asyncresolver.Resolver, "resolve", resolve)
        result = run_virtual(SystemResolver(["192.0.2.53"]).resolve("odd.example.com"))
        assert (result.status, result.cname) == ("nxdomain", ())


# Fixtures ---------------------------------------------------------------------------


def test_fixture_mistakes_are_reported(tmp_path: Path) -> None:
    async def fetch(world: FixtureWorld, url: str = "https://www.example.com/") -> None:
        await world.transport().handle_async_request(httpx.Request("GET", url))

    bad_date = FixtureWorld(http={"https://www.example.com/": [{"tls": {"not_after": "soon"}}]})
    bad_base64 = FixtureWorld(http={"https://www.example.com/": [{"body_base64": "***"}]})
    no_directory = FixtureWorld(http={"https://www.example.com/": [{"body_file": "x.html"}]})
    missing_file = FixtureWorld(
        http={"https://www.example.com/": [{"body_file": "x.html"}]}, base=tmp_path
    )
    bad_error = FixtureWorld(http={"https://www.example.com/": [{"error": "explode"}]})
    for world, message in (
        (bad_date, "bad date"),
        (bad_base64, "not valid base64"),
        (no_directory, "needs a fixture directory"),
        (missing_file, "cannot read"),
        (bad_error, "unknown error kind"),
    ):
        with pytest.raises(FixtureError, match=message):
            run_virtual(fetch(world))
    with pytest.raises(FixtureError, match="no response given"):
        FixtureWorld(http={"https://www.example.com/": []})


# Sources ----------------------------------------------------------------------------


def test_source_answers_that_cannot_be_used() -> None:
    from scopemap.sources.certspotter import CertSpotter
    from scopemap.sources.commoncrawl import CommonCrawl
    from scopemap.sources.urlscan import UrlScan
    from scopemap.sources.virustotal import VirusTotal

    def odd_index(request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, json=[{"cdx-api": "https://index.commoncrawl.org/\x00bad"}])

    assert ask(CommonCrawl(), odd_index).error.kind == "invalid_response"

    def odd_redirect(request: httpx.Request) -> httpx.Response:
        return httpx.Response(302, headers={"location": "https://urlscan.io/\x00"})

    assert ask(UrlScan(), odd_redirect).error.kind == "invalid_response"

    def not_gzip(request: httpx.Request) -> httpx.Response:
        return make_response(200, {"content-encoding": "gzip"}, b"this is not gzip at all")

    assert ask(UrlScan(), not_gzip).error.kind == "invalid_response"

    def loose_issuances(request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, json=["junk", {"dns_names": ["a.example.com"]}, {"id": 5}])

    loose = ask(CertSpotter(), loose_issuances)
    assert loose.findings.names == {"a.example.com"}
    assert len(loose.requests) == 1

    pages = iter(range(100))

    def endless(request: httpx.Request) -> httpx.Response:
        n = next(pages)
        return httpx.Response(
            200, json={"data": [{"id": f"h{n}.example.com"}], "meta": {"cursor": f"c{n}"}}
        )

    many = ask(VirusTotal(), endless, key=PLACEHOLDER_KEY)
    assert (len(many.requests), many.findings.truncated, len(many.findings.names)) == (5, True, 5)


# The gate ---------------------------------------------------------------------------


def test_a_tls_failure_that_is_not_about_trust_is_a_tls_error() -> None:
    def handshake(request: httpx.Request, verify: bool) -> httpx.Response:
        error = httpx.ConnectError("handshake failure")
        error.__cause__ = ssl.SSLError(1, "[SSL: SSLV3_ALERT_HANDSHAKE_FAILURE] handshake failure")
        raise error

    net = Net(handshake)

    async def main_() -> None:
        async with open_gate(net) as (gate, _):
            with pytest.raises(FetchError) as caught:
                await gate.get("https://www.example.com/")
            assert caught.value.kind == "tls"

    run_virtual(main_())
    assert net.verify == [True]


def test_requests_already_waiting_are_dropped_when_the_host_is_given_up_on() -> None:
    async def slow_block(request: httpx.Request, verify: bool) -> httpx.Response:
        await asyncio.sleep(0.2)
        return make_response(429, {"retry-after": "600"})

    net = Net(slow_block)

    async def main_() -> list[object]:
        async with open_gate(net) as (gate, _):
            results = await asyncio.gather(
                gate.get("https://busy.example.org/a"),
                gate.get("https://busy.example.org/b"),
                return_exceptions=True,
            )
            return list(results)

    first, second = run_virtual(main_())
    assert getattr(first, "status", None) == 429
    assert isinstance(second, FetchError)
    assert second.kind == "backed_off"
    assert len(net.requests) == 1


# The report -------------------------------------------------------------------------


def test_the_report_shows_what_changed_and_long_failure_lists() -> None:
    before = run_example(active=True, run_id=1)
    after = run_example(active=True, world=changed_world(), run_id=2)
    page = assert_self_contained(
        render_report(after.snapshot, compare(before.snapshot, after.snapshot))
    )
    text = flat(page)
    assert "~ https://api.example.com/ status: 401" in text
    assert "addresses: 192.0.2.10, 2001:db8::10" in text
    assert "favicon: 131303136" in text
    assert "none" in text

    failing = [
        {**before.snapshot.http[0], "url": f"http://h{n}.example.com/", "status": None,
         "final_url": f"http://h{n}.example.com/", "error": "connect", "detail": "refused"}
        for n in range(30)
    ]  # fmt: skip
    crowded = replace(before.snapshot, http=tuple(failing))
    assert "Show 30 requests" in flat(assert_self_contained(render_report(crowded)))


def test_the_report_marks_names_on_local_addresses() -> None:
    scope = parse_scope("version: 1\nprogrammes:\n  - name: p\n    include: ['*.example.com']\n")
    world = FixtureWorld(dns={"router.example.com": {"a": ["192.168.1.1"]}})
    ran = run_example(
        active=True, world=world, scope=scope, sources=(), extra_names=("router.example.com",)
    )
    text = flat(assert_self_contained(render_report(ran.snapshot)))
    assert "local address, not probed" in text
    assert "in scope, but it only resolves to local or private addresses" in text


# The command line ---------------------------------------------------------------------


def test_an_interrupted_run_is_kept_and_reported(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    class Interrupted(runner.Runner):
        async def run(self) -> Snapshot:
            task = asyncio.current_task()
            assert task is not None
            asyncio.get_running_loop().call_later(7.6, task.cancel)
            return await super().run()

    monkeypatch.setattr(cli, "Runner", Interrupted)
    workspace = tmp_path / "ws"
    assert main([*RUN, "--active", "--seed", "7", "--workspace", str(workspace)]) == 130
    assert "interrupted: what was found so far has been kept" in capsys.readouterr().err
    with State(workspace / "state.sqlite3") as state:
        (run,) = state.runs()
        assert run.status == "interrupted"
        assert 0 < len(state.snapshot(1).names) < 22
    assert "This run was interrupted." in (workspace / "run-0001.html").read_text(encoding="utf-8")
    lines = (workspace / "run-0001.jsonl").read_text(encoding="utf-8").splitlines()
    assert '"status":"interrupted"' in lines[-1]


def test_a_run_that_breaks_is_stored_as_failed(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    class Broken(runner.Runner):
        async def _active(self) -> None:
            raise RuntimeError("a bug nobody planned for")

    monkeypatch.setattr(cli, "Runner", Broken)
    workspace = tmp_path / "ws"
    with pytest.raises(RuntimeError, match="nobody planned for"):
        main([*RUN, "--active", "--workspace", str(workspace), "--quiet"])
    with State(workspace / "state.sqlite3") as state:
        (run,) = state.runs()
        assert run.status == "failed"
        assert run.summary["names_in_scope"] == 14
        assert state.latest() is None
    capsys.readouterr()
    for command in (["report"], ["diff"], ["export", "js-urls"]):
        assert main([*command, "--workspace", str(workspace)]) == 2
        assert "holds no finished run" in capsys.readouterr().err


def test_the_last_line_check_ends_the_run_with_a_clear_message(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    async def careless(self: probe.Prober, url: str) -> Any:
        return await self._gate.get("https://status.example.com/")

    monkeypatch.setattr(probe.Prober, "probe", careless)
    status = main([*RUN, "--active", "--workspace", str(tmp_path / "ws"), "--quiet"])
    assert status == 1
    error = capsys.readouterr().err
    assert "internal error: refusing to contact 'status.example.com': not in scope" in error
    assert "Nothing was sent to it." in error


def test_ctrl_c_outside_a_run(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    def interrupt(args: Any) -> int:
        raise KeyboardInterrupt

    monkeypatch.setattr(cli, "_cmd_sources", interrupt)
    assert main(["sources"]) == 130
    assert "interrupted" in capsys.readouterr().err


def test_verbose_output_of_an_active_run(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    assert main([*RUN, "--active", "--verbose", "--workspace", str(tmp_path / "ws")]) == 0
    progress = capsys.readouterr().err
    assert "dns: www.example.com: 192.0.2.10, 2001:db8::10" in progress
    assert "dns: legacy.example.com: nxdomain" in progress
    assert "no answer from http://api.example.com/ (connect)" in progress
    assert "seen, not touched: db.example.com (depth limit)" in progress


def test_a_plan_with_nothing_to_ask(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    scope = tmp_path / "addresses.yaml"
    scope.write_text(
        "version: 1\nprogrammes:\n  - name: a\n    include: ['192.0.2.7', '198.51.100.0/24']\n",
        encoding="utf-8",
    )
    assert main(["run", "--scope", str(scope), "--dry-run", "--active"]) == 0
    plan = capsys.readouterr().out
    assert "Passive sources that would be asked:\n  none\n" in plan
    assert "would be mapped even if no source knows them: 192.0.2.7" in plan
    assert main(["run", "--scope", str(EXAMPLE_SCOPE), "--dry-run", "--no-passive"]) == 0
    assert "Passive sources that would be asked:\n  none\n" in capsys.readouterr().out


def test_an_empty_workspace_and_an_unusable_one(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    workspace = tmp_path / "ws"
    workspace.mkdir()
    with State(workspace / "state.sqlite3"):
        pass
    assert main(["runs", "--workspace", str(workspace)]) == 0
    assert capsys.readouterr().out == "no runs yet\n"
    with pytest.raises(StateError, match="cannot open"):
        State(tmp_path)
    assert (
        main(
            [
                "run",
                "--scope",
                str(EXAMPLE_SCOPE),
                "--fixtures",
                str(FIXTURES),
                "-w",
                "ws/state.sqlite3",
            ]
        )
        == 1
    )
    assert "error:" in capsys.readouterr().err
    assert STARTED
