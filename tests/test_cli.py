"""The command line, run in-process on the fixture world."""

from __future__ import annotations

import json
import sqlite3
from pathlib import Path
from typing import Any

import pytest

from scopemap import __version__, cli, runner
from scopemap.cli import main
from scopemap.fixtures import FixtureWorld
from scopemap.sources import SOURCE_NAMES
from tests.support import EXAMPLE_SCOPE, FIXTURES

RUN = ["run", "--scope", str(EXAMPLE_SCOPE), "--fixtures", str(FIXTURES), "--virtual-time"]


class Cli:
    """Runs the CLI and keeps what it printed."""

    def __init__(self, capsys: pytest.CaptureFixture[str]) -> None:
        self._capsys = capsys
        self.out = ""
        self.err = ""

    def __call__(self, *argv: str) -> int:
        try:
            status = main(list(argv))
        except SystemExit as exit_:
            status = int(exit_.code or 0)
        captured = self._capsys.readouterr()
        self.out, self.err = captured.out, captured.err
        return status


@pytest.fixture
def run_cli(capsys: pytest.CaptureFixture[str]) -> Cli:
    return Cli(capsys)


@pytest.fixture
def no_real_network(monkeypatch: pytest.MonkeyPatch) -> None:
    """Fail loudly if a command so much as builds the real network."""

    def refuse(*args: Any, **kwargs: Any) -> Any:
        raise AssertionError("the real network must not be used here")

    monkeypatch.setattr(cli, "real_network", refuse)
    monkeypatch.setattr(runner, "real_transport", refuse)


# Refusing to run -------------------------------------------------------------


@pytest.mark.parametrize("command", [["run"], ["run", "--active"], ["run", "--dry-run"], ["check"]])
def test_nothing_runs_without_a_scope_file(
    run_cli: Cli,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    no_real_network: None,
    command: list[str],
) -> None:
    monkeypatch.chdir(tmp_path)
    assert run_cli(*command) == 2
    assert "a scope file is required" in run_cli.err
    assert "does not run without one" in run_cli.err
    assert run_cli.out == ""
    # Not even a workspace is created.
    assert list(tmp_path.iterdir()) == []


def test_a_missing_or_invalid_scope_file_stops_the_run(
    run_cli: Cli, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, no_real_network: None
) -> None:
    monkeypatch.chdir(tmp_path)
    assert run_cli("run", "--scope", "nowhere.yaml") == 2
    assert "cannot be read" in run_cli.err

    bad = tmp_path / "bad.yaml"
    bad.write_text(
        "version: 1\nprogrammes:\n  - name: a\n    include: ['*.example.com']\n"
        "    excludes: ['status.example.com']\n",
        encoding="utf-8",
    )
    assert run_cli("run", "--scope", str(bad), "--active") == 2
    assert "unknown key 'excludes'" in run_cli.err
    assert [path.name for path in tmp_path.iterdir()] == ["bad.yaml"]

    empty = tmp_path / "empty.yaml"
    empty.write_text("", encoding="utf-8")
    assert run_cli("run", "--scope", str(empty)) == 2


def test_no_command_prints_help(run_cli: Cli) -> None:
    assert run_cli() == 2
    assert "usage:" in run_cli.err
    assert run_cli("export") == 2
    assert "js-urls" in run_cli.err


def test_help_and_version(run_cli: Cli) -> None:
    assert run_cli("--help") == 0
    assert "authorised to test" in " ".join(run_cli.out.split())
    for command in ("run", "check", "sources", "runs", "diff", "report", "export", "schema"):
        assert command in run_cli.out
    assert run_cli("--version") == 0
    assert run_cli.out.strip() == f"scopemap {__version__}"
    assert run_cli("run", "--help") == 0
    assert "--active" in run_cli.out
    assert "--scope" in run_cli.out


# check, sources, schema --------------------------------------------------------


def test_check(run_cli: Cli, no_real_network: None) -> None:
    assert run_cli("check", "--scope", str(EXAMPLE_SCOPE)) == 0
    assert "is valid" in run_cli.out
    assert (
        "example-programme: 3 include, 2 exclude, 2 requests a second per host, 4 in flight"
        in run_cli.out
    )

    hosts = [
        "www.example.com",
        "status.example.com",
        "example.net",
        "192.0.2.3",
        "bad host",
        "API.example.net:443",
    ]
    assert run_cli("check", "--scope", str(EXAMPLE_SCOPE), *hosts) == 0
    assert run_cli.out.splitlines() == [
        "www.example.com: in scope (example-programme)",
        "status.example.com: out of scope (excluded by example-programme)",
        "example.net: out of scope (not listed)",
        "192.0.2.3: in scope (example-programme)",
        "bad host: out of scope (not a valid host)",
        "API.example.net:443: in scope (second-programme)",
    ]


def test_scope_warnings_are_shown(run_cli: Cli, tmp_path: Path) -> None:
    scope = tmp_path / "scope.yaml"
    scope.write_text(
        "version: 1\nprogrammes:\n  - name: a\n    include: ['*.example']\n", encoding="utf-8"
    )
    assert run_cli("check", "--scope", str(scope)) == 0
    assert "warning:" in run_cli.err
    assert "top-level domain" in run_cli.err


def test_sources_lists_what_each_is_asked(run_cli: Cli, no_real_network: None) -> None:
    assert run_cli("sources") == 0
    for name in SOURCE_NAMES:
        assert f"{name} (" in run_cli.out
    assert "contacts: crt.sh" in run_cli.out
    assert "needs VIRUSTOTAL_API_KEY" in run_cli.out
    assert "no key needed; CERTSPOTTER_API_KEY is used when set" in run_cli.out
    assert run_cli.out.count("is asked:") == len(SOURCE_NAMES)


def test_schema_prints_the_event_schema(run_cli: Cli) -> None:
    assert run_cli("schema") == 0
    schema = json.loads(run_cli.out)
    assert schema["title"].startswith("scopemap event stream")
    assert "run.start" in schema["$defs"]


# run -------------------------------------------------------------------------


def test_dry_run_prints_the_plan_and_sends_nothing(
    run_cli: Cli, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, no_real_network: None
) -> None:
    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv("VIRUSTOTAL_API_KEY", "placeholder-not-a-key")
    assert run_cli("run", "--scope", str(EXAMPLE_SCOPE), "--dry-run") == 0
    plan = run_cli.out
    assert "Mode: passive. Nothing would be sent to the hosts in scope." in plan
    assert "include: example.com, *.example.com, 192.0.2.0/28" in plan
    assert "exclude: status.example.com, *.corp.example.com" in plan
    assert "user agent: example-researcher/1.0 (+security@example.org)" in plan
    assert "extra headers: X-Research" in plan
    assert "example-handle" not in plan
    assert "crtsh at crt.sh:" in plan
    assert "about example.com and everything under it" in plan
    assert "about api.example.net only" in plan
    assert "virustotal at www.virustotal.com (with the key in VIRUSTOTAL_API_KEY)" in plan
    assert "placeholder-not-a-key" not in plan
    assert plan.rstrip().endswith("This was a dry run. Nothing was sent.")
    assert list(tmp_path.iterdir()) == []

    monkeypatch.delenv("VIRUSTOTAL_API_KEY")
    assert (
        run_cli(
            "run",
            "--scope",
            str(EXAMPLE_SCOPE),
            "--dry-run",
            "--active",
            "--skip-sources",
            "wayback",
        )
        == 0
    )
    assert "Mode: ACTIVE." in run_cli.out
    assert "virustotal: not asked, it needs VIRUSTOTAL_API_KEY" in run_cli.out
    assert "wayback" not in run_cli.out
    assert "send GET / over https and http" in run_cli.out
    assert "Address ranges are used to decide scope. They are never swept." in run_cli.out
    assert list(tmp_path.iterdir()) == []


def test_a_passive_run_writes_state_events_and_report(
    run_cli: Cli, tmp_path: Path, no_real_network: None
) -> None:
    workspace = tmp_path / "ws"
    assert run_cli(*RUN, "--workspace", str(workspace), "--seed", "1") == 0
    assert "passive mode, nothing is sent to the hosts in scope" in run_cli.err
    assert "0 requests sent to targets" in run_cli.err
    assert run_cli.out == ""
    assert sorted(path.name for path in workspace.iterdir()) == [
        "run-0001.html",
        "run-0001.jsonl",
        "state.sqlite3",
    ]
    assert (workspace.stat().st_mode & 0o777) == 0o700
    events = [json.loads(line) for line in (workspace / "run-0001.jsonl").read_text().splitlines()]
    assert events[0]["mode"] == "passive"
    assert events[0]["run"] == 1
    assert events[-1]["target_requests"] == 0
    assert "Passive run." in (workspace / "run-0001.html").read_text(encoding="utf-8")
    connection = sqlite3.connect(workspace / "state.sqlite3")
    assert connection.execute("SELECT mode, status FROM runs").fetchall() == [
        ("passive", "complete")
    ]
    connection.close()


def test_active_mode_needs_the_flag_and_says_so(
    run_cli: Cli, tmp_path: Path, no_real_network: None
) -> None:
    workspace = tmp_path / "ws"
    assert run_cli(*RUN, "--workspace", str(workspace), "--active", "--seed", "1") == 0
    assert "ACTIVE mode, DNS and HTTP requests go to hosts in scope" in run_cli.err
    assert '200 https://www.example.com/ "Example Shop: home"' in run_cli.err
    assert (
        "CNAME candidate for manual review: shop.example.com -> shop.vendor.example" in run_cli.err
    )
    assert "wildcard DNS under dev.example.com" in run_cli.err
    assert "busy.example.com: rate limited, waiting 3 s" in run_cli.err
    assert "www.example.org: unavailable, leaving it alone" in run_cli.err
    assert "16 names in scope, 6 seen and not touched" in run_cli.err
    assert "35 requests sent to targets" in run_cli.err
    assert "Active run." in (workspace / "run-0001.html").read_text(encoding="utf-8")


def test_runs_diff_report_and_export(run_cli: Cli, tmp_path: Path, no_real_network: None) -> None:
    workspace = str(tmp_path / "ws")
    assert run_cli(*RUN, "--workspace", workspace, "--seed", "1", "--quiet") == 0
    assert run_cli.err == ""
    assert run_cli(*RUN, "--workspace", workspace, "--seed", "1", "--quiet", "--active") == 0
    assert run_cli(*RUN, "--workspace", workspace, "--seed", "1", "--quiet", "--active") == 0

    assert run_cli("runs", "--workspace", workspace) == 0
    lines = run_cli.out.splitlines()
    assert lines[0].split() == [
        "run",
        "started",
        "mode",
        "status",
        "in",
        "scope",
        "resolve",
        "answer",
    ]
    assert [line.split()[0::2][:2] for line in lines[1:]] == [
        ["1", "passive"],
        ["2", "active"],
        ["3", "active"],
    ]
    assert lines[2].split()[-3:] == ["16", "12", "19"]

    # The latest run against the one before: two identical active runs.
    assert run_cli("diff", "--workspace", workspace, "--exit-code") == 0
    assert "Changes from run 2 (active" in run_cli.out
    assert run_cli.out.endswith("No changes.\n")

    assert run_cli("diff", "--workspace", workspace, "--from", "1", "--to", "2", "--exit-code") == 1
    assert "note: run 1 was passive, so DNS and HTTP are not compared" in run_cli.out
    assert "  + intranet.example.com" in run_cli.out
    assert (
        run_cli("diff", "--workspace", workspace, "--from", "1", "--to", "2", "--format", "json")
        == 0
    )
    data = json.loads(run_cli.out)
    assert (data["from"], data["to"], data["changed"]) == (1, 2, True)
    assert data["names"]["new"] == ["db.example.com", "intranet.example.com"]

    # The report written with a run shows what changed since the run before.
    second = (tmp_path / "ws" / "run-0002.html").read_text(encoding="utf-8")
    assert "Changes since the previous run" in second
    third = (tmp_path / "ws" / "run-0003.html").read_text(encoding="utf-8")
    assert "Nothing changed." in third

    target = tmp_path / "again.html"
    assert run_cli("report", "--workspace", workspace, "--run", "2", "--output", str(target)) == 0
    assert target.read_text(encoding="utf-8") == second
    assert run_cli("report", "--workspace", workspace, "--output", "-") == 0
    assert run_cli.out == third

    assert run_cli("export", "js-urls", "--workspace", workspace) == 0
    urls = run_cli.out.splitlines()
    assert len(urls) == 8
    assert urls == sorted(urls)
    assert "https://www.example.com/static/app.js" in urls
    assert (
        run_cli("export", "js-urls", "--workspace", workspace, "--run", "1", "--format", "jsonl")
        == 0
    )
    assert [json.loads(line)["url"] for line in run_cli.out.splitlines()] == [
        "https://api.example.net/v1/client.js",
        "https://app.example.org/assets/main.js",
        "https://dev.example.com/build/bundle.js",
        "https://www.example.com/static/app.js",
        "https://www.example.com/static/vendor.js?v=3",
    ]
    tighter = tmp_path / "tighter.yaml"
    tighter.write_text(
        "version: 1\nprogrammes:\n  - name: t\n    include: ['api.example.net']\n", encoding="utf-8"
    )
    out_file = tmp_path / "urls.txt"
    assert (
        run_cli("export", "js-urls", "-w", workspace, "--scope", str(tighter), "-o", str(out_file))
        == 0
    )
    assert out_file.read_text(encoding="utf-8") == "https://api.example.net/v1/client.js\n"
    assert run_cli.out == ""


def test_run_output_options(run_cli: Cli, tmp_path: Path, no_real_network: None) -> None:
    workspace = tmp_path / "ws"
    events = tmp_path / "out" / "events.jsonl"
    report = tmp_path / "out" / "report.html"
    status = run_cli(
        *RUN, "--workspace", str(workspace), "--seed", "1", "--events", str(events),
        "--report", str(report), "--wall-clock", "--verbose", "--sources", "crtsh,wayback",
    )  # fmt: skip
    assert status == 0
    assert events.is_file()
    assert report.is_file()
    assert sorted(path.name for path in workspace.iterdir()) == ["state.sqlite3"]
    lines = [json.loads(line) for line in events.read_text(encoding="utf-8").splitlines()]
    assert all(line["ts"].startswith("2026-01-01T00:00:") for line in lines)
    assert {line["source"] for line in lines if line["event"] == "source.start"} == {
        "crtsh",
        "wayback",
    }
    assert "in scope: www.example.com (crtsh)" in run_cli.err
    assert "seen, not touched: status.example.com (excluded)" in run_cli.err

    assert (
        run_cli(*RUN, "--workspace", str(workspace), "--events", "-", "--no-report", "--no-passive")
        == 0
    )
    stream = [json.loads(line) for line in run_cli.out.splitlines()]
    assert stream[0]["event"] == "run.start"
    assert stream[0]["run"] == 2
    assert stream[-1]["event"] == "run.summary"
    assert not any(event["event"].startswith("source.") for event in stream)
    assert not (workspace / "run-0002.html").exists()
    assert not (workspace / "run-0002.jsonl").exists()


def test_names_file(run_cli: Cli, tmp_path: Path, no_real_network: None) -> None:
    names = tmp_path / "names.txt"
    names.write_text(
        "# extra candidates\nnew.example.com\n\nevil.example.net  # not ours\n", encoding="utf-8"
    )
    workspace = str(tmp_path / "ws")
    assert (
        run_cli(*RUN, "-w", workspace, "--no-passive", "--names", str(names), "--events", "-") == 0
    )
    found = {
        e["name"]: e["in_scope"]
        for e in map(json.loads, run_cli.out.splitlines())
        if e["event"] == "name.found"
    }
    assert found == {
        "example.com": True,
        "api.example.net": True,
        "new.example.com": True,
        "evil.example.net": False,
    }
    assert run_cli(*RUN, "-w", workspace, "--names", str(tmp_path / "missing.txt")) == 2
    assert "--names: cannot read" in run_cli.err


@pytest.mark.parametrize(
    ("arguments", "message"),
    [
        (["--sources", "crtsh,nosuch"], "unknown source nosuch"),
        (["--skip-sources", "wayback,bogus"], "unknown source bogus"),
        (["--fixtures", "/nonexistent/fixtures"], "cannot read"),
    ],
)
def test_bad_run_arguments(
    run_cli: Cli, tmp_path: Path, no_real_network: None, arguments: list[str], message: str
) -> None:
    status = run_cli(*RUN, "--workspace", str(tmp_path / "ws"), *arguments)
    assert status in (1, 2)
    assert message in run_cli.err
    assert not (tmp_path / "ws").exists()


def test_virtual_time_is_only_for_fixtures(
    run_cli: Cli, tmp_path: Path, no_real_network: None
) -> None:
    status = run_cli(
        "run", "--scope", str(EXAMPLE_SCOPE), "--virtual-time", "-w", str(tmp_path / "ws")
    )
    assert status == 2
    assert "--virtual-time only works with --fixtures" in run_cli.err
    assert not (tmp_path / "ws").exists()


@pytest.mark.parametrize(
    "arguments",
    [
        ["--concurrency", "0"],
        ["--timeout", "0"],
        ["--timeout", "inf"],
        ["--retries", "-1"],
        ["--depth", "-1"],
        ["--max-urls", "0"],
        ["--max-backoff", "-5"],
    ],
)
def test_numbers_are_validated(run_cli: Cli, arguments: list[str]) -> None:
    assert run_cli(*RUN, *arguments) == 2
    assert "error" in run_cli.err


def test_without_fixtures_the_real_network_is_what_gets_built(
    run_cli: Cli, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    # The only test that goes down the real-network path. It stops at the door:
    # building the network is replaced, so nothing is resolved or sent.
    built: list[tuple[Any, ...]] = []

    def record(environ: Any, nameservers: tuple[str, ...] = (), *, active: bool = False) -> Any:
        built.append((dict(environ).get("CERTSPOTTER_API_KEY"), nameservers, active))
        return runner.fixture_network(FixtureWorld())

    monkeypatch.setattr(cli, "real_network", record)
    monkeypatch.setenv("CERTSPOTTER_API_KEY", "placeholder")
    status = run_cli(
        "run", "--scope", str(EXAMPLE_SCOPE), "-w", str(tmp_path / "ws"), "--no-passive",
        "--resolver", "192.0.2.53", "--quiet",
    )  # fmt: skip
    assert status == 0
    assert built == [("placeholder", ("192.0.2.53",), False)]

    assert run_cli("run", "--scope", str(EXAMPLE_SCOPE), "--resolver", "dns.example.net") == 2
    assert "--resolver: 'dns.example.net' is not an IP address" in run_cli.err
    assert len(built) == 1
    assert not Path("scopemap-workspace").exists()


def test_an_active_run_sets_up_its_resolver_before_anything_else(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    made: list[tuple[str, ...]] = []

    class Recording:
        def __init__(self, nameservers: tuple[str, ...] = ()) -> None:
            made.append(tuple(nameservers))

    monkeypatch.setattr(runner, "SystemResolver", Recording)
    passive = runner.real_network({}, ("192.0.2.53",))
    assert made == []
    active = runner.real_network({}, ("192.0.2.53",), active=True)
    assert made == [("192.0.2.53",)]
    assert active.resolver() is active.resolver()
    assert passive.environ == {}


# Commands that read a workspace ----------------------------------------------


def test_reading_commands_need_a_workspace_with_runs(run_cli: Cli, tmp_path: Path) -> None:
    missing = str(tmp_path / "nothing-here")
    for command in (["runs"], ["diff"], ["report"], ["export", "js-urls"]):
        assert run_cli(*command, "--workspace", missing) == 2
        assert "there is no state file" in run_cli.err
    assert not (tmp_path / "nothing-here").exists()

    workspace = str(tmp_path / "ws")
    assert run_cli(*RUN, "--workspace", workspace, "--quiet", "--no-passive") == 0
    assert run_cli("diff", "--workspace", workspace) == 2
    assert "no complete run before run 1" in run_cli.err
    assert run_cli("report", "--workspace", workspace, "--run", "7") == 1
    assert "there is no run 7" in run_cli.err
    assert (
        run_cli("export", "js-urls", "--workspace", workspace, "--scope", str(tmp_path / "x.yaml"))
        == 2
    )


def test_module_entry_point() -> None:
    import runpy

    with pytest.raises(SystemExit) as exit_:
        runpy.run_module("scopemap", run_name="__main__", alter_sys=True)
    assert exit_.value.code in (0, 2)


def test_a_run_that_cannot_write_its_events_is_marked_failed(
    run_cli: Cli, tmp_path: Path, no_real_network: None
) -> None:
    workspace = tmp_path / "ws"
    blocker = tmp_path / "a-file"
    blocker.write_text("not a directory", encoding="utf-8")
    status = run_cli(*RUN, "--workspace", str(workspace), "--events", str(blocker / "events.jsonl"))
    assert status == 1
    assert "error:" in run_cli.err
    assert run_cli("runs", "--workspace", str(workspace)) == 0
    assert run_cli.out.splitlines()[1].split()[3] == "failed"
    # The next run is not compared with it and works as usual.
    assert run_cli(*RUN, "--workspace", str(workspace), "--quiet") == 0
    assert run_cli("diff", "--workspace", str(workspace)) == 2
    assert "no complete run before run 2" in run_cli.err


# A file the reference accepts and this tool warns about -------------------------

ODD_SCOPE = (
    "version: 1.0\n"
    "programmes:\n"
    '  - name: "first\\e[2J\\aprogramme"\n'
    '    include: ["example.com", "*.example.com", "::ffff:192.0.2.0/124"]\n'
    '    exclude: ["status.example.com", "*.corp.example.com"]\n'
    "    request:\n"
    '      user_agent: "agent\\e[31m/1.0"\n'
    "      headers:\n"
    '        X-Research: "handle\\r\\nX-Injected: yes"\n'
    "  - name: second-programme\n"
    '    include: ["*.example.org", "api.example.net"]\n'
    '    exclude: ["old.example.org"]\n'
    "    request:\n"
    '      headers: { "X-Team": "one", "x-team": "caf\xe9", "Expect": "100-continue" }\n'
)


def control_characters(text: str) -> set[str]:
    return {char for char in text if (ord(char) < 32 and char != "\n") or ord(char) == 127}


def test_an_odd_scope_file_loads_warns_and_prints_cleanly(
    run_cli: Cli, tmp_path: Path, no_real_network: None
) -> None:
    scope = tmp_path / "scope.yaml"
    scope.write_text(ODD_SCOPE, encoding="utf-8")

    hosts = ["www.example.com", "::ffff:192.0.2.3", "[::ffff:192.0.2.4]:8443", "192.0.2.16"]
    assert run_cli("check", "--scope", str(scope), *hosts) == 0
    assert run_cli.out.splitlines() == [
        "www.example.com: in scope (first [2J programme)",
        "::ffff:192.0.2.3: in scope (first [2J programme)",
        "[::ffff:192.0.2.4]:8443: in scope (first [2J programme)",
        "192.0.2.16: out of scope (not listed)",
    ]
    warnings = [line for line in run_cli.err.splitlines() if line.startswith("warning: ")]
    assert len(warnings) == 6
    assert "'name' contains a character that does not print" in warnings[0]
    assert "request.user_agent: it contains a control character" in warnings[1]
    assert "the value of 'X-Research' contains a control character" in warnings[2]
    assert "header 'x-team' is also given as 'X-Team'; the last one is used" in warnings[3]
    assert "header 'Expect' acts on the connection itself" in warnings[4]
    assert "the value of 'x-team' is not ASCII and is sent as UTF-8" in warnings[5]
    assert control_characters(run_cli.out + run_cli.err) == set()
    assert "X-Injected" not in run_cli.out + run_cli.err

    assert run_cli("run", "--scope", str(scope), "--active", "--dry-run") == 0
    plan = run_cli.out
    assert "  first [2J programme\n" in plan
    assert "include: example.com, *.example.com, 192.0.2.0/28\n" in plan
    assert "user agent: agent [31m/1.0\n" in plan
    assert (
        "no HTTP request would be sent to these hosts: user_agent, X-Research cannot be sent "
        "as written\n" in plan
    )
    assert "extra headers: x-team, Expect\n" in plan
    assert plan.count("no HTTP request would be sent") == 1
    assert control_characters(plan + run_cli.err) == set()
    assert "X-Injected" not in plan + run_cli.err


def test_a_run_on_an_odd_scope_file_sends_only_what_can_be_sent(
    run_cli: Cli, tmp_path: Path, no_real_network: None
) -> None:
    scope = tmp_path / "scope.yaml"
    scope.write_text(ODD_SCOPE, encoding="utf-8")
    workspace = tmp_path / "ws"
    arguments = ["run", "--scope", str(scope), "--fixtures", str(FIXTURES), "--virtual-time"]
    assert run_cli(*arguments, "--workspace", str(workspace), "--active", "--seed", "1") == 0
    assert control_characters(run_cli.out + run_cli.err) == set()

    text = (workspace / "run-0001.jsonl").read_text(encoding="utf-8")
    events = [json.loads(line) for line in text.splitlines()]
    loaded = next(event for event in events if event["event"] == "scope.loaded")
    assert [programme["name"] for programme in loaded["programmes"]] == [
        "first [2J programme",
        "second-programme",
    ]
    assert loaded["programmes"][0]["user_agent"] == "agent [31m/1.0"
    assert loaded["programmes"][0]["header_names"] == ["X-Research"]
    assert len(loaded["warnings"]) == 6

    # Every probe of the first programme's hosts stopped before a request was made.
    probes = [event for event in events if event["event"] == "http.probed"]
    first = [probe for probe in probes if probe["host"].endswith("example.com")]
    second = [probe for probe in probes if not probe["host"].endswith("example.com")]
    assert first
    assert second
    assert {probe["status"] for probe in first} == {None}
    assert {probe["error"] for probe in first} == {"protocol"}
    assert all("cannot be sent as written" in probe["detail"] for probe in first)
    assert any(probe["status"] == 200 for probe in second)
    summary = events[-1]
    assert summary["event"] == "run.summary"
    assert 0 < summary["target_requests"] < 35

    # Nothing from the file reaches a terminal, a browser or the state file unescaped,
    # and the header values reach none of them at all.
    report = (workspace / "run-0001.html").read_text(encoding="utf-8")
    assert control_characters(report) == set()
    assert control_characters(text) == set()
    state = (workspace / "state.sqlite3").read_bytes()
    for stored in (text.encode(), report.encode(), state):
        assert b"X-Injected" not in stored
        assert b"handle" not in stored
        assert "caf\xe9".encode() not in stored
        assert b"\x1b[" not in stored
