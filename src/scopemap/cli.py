"""Command line interface."""

from __future__ import annotations

import argparse
import asyncio
import contextlib
import ipaddress
import json
import os
import sys
from collections.abc import Iterator, Mapping, Sequence
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any, TextIO

from scopemap._meta import HOMEPAGE, NAME, VERSION
from scopemap.diff import Diff, compare, render_text
from scopemap.errors import OutOfScopeError, UsageError
from scopemap.events import EventLog, schema_text
from scopemap.export import js_urls, render_urls
from scopemap.fixtures import FixtureError, FixtureWorld
from scopemap.model import Snapshot
from scopemap.report import render_report
from scopemap.runner import RunConfig, Runner, fixture_network, real_network
from scopemap.scope import Scope, ScopeError, load_scope
from scopemap.sources import SOURCE_CLASSES, SOURCE_NAMES
from scopemap.state import STATE_FILE, State, StateError
from scopemap.text import clean_text, writable
from scopemap.virtualtime import VirtualTimeLoop

EXIT_OK = 0
EXIT_ERROR = 1
EXIT_USAGE = 2
EXIT_INTERRUPTED = 130

DEFAULT_WORKSPACE = f"{NAME}-workspace"
# Fixture runs on the virtual clock start at a fixed moment, so that their
# output is the same every time.
FIXTURE_EPOCH = datetime(2026, 1, 1, tzinfo=UTC)

NOTICE = "For systems you are authorised to test, within the programme's rules."


def _out(text: str) -> None:
    sys.stdout.write(text)


def _err(text: str) -> None:
    sys.stderr.write(text + "\n")


def _positive_int(text: str) -> int:
    value = int(text)
    if value < 1:
        raise argparse.ArgumentTypeError("must be 1 or more")
    return value


def _non_negative_int(text: str) -> int:
    value = int(text)
    if value < 0:
        raise argparse.ArgumentTypeError("must be 0 or more")
    return value


def _positive_float(text: str) -> float:
    value = float(text)
    if not 0 < value < float("inf"):
        raise argparse.ArgumentTypeError("must be a positive number")
    return value


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog=NAME,
        description=(
            "Scope-first reconnaissance mapper. Passive by default; DNS and HTTP are only sent "
            f"to hosts in scope, and only with --active. {NOTICE}"
        ),
        epilog=f"Documentation: {HOMEPAGE}",
    )
    parser.add_argument("--version", action="version", version=f"{NAME} {VERSION}")
    commands = parser.add_subparsers(dest="command", metavar="<command>")

    run = commands.add_parser(
        "run",
        help="map what a scope file exposes (passive unless --active)",
        description=(
            "Ask the passive sources about the scope and, with --active, resolve and probe the "
            "in-scope names that were found. Nothing runs without a scope file."
        ),
    )
    run.add_argument("-s", "--scope", metavar="FILE", help="the scope file (required)")
    run.add_argument(
        "-w",
        "--workspace",
        metavar="DIR",
        default=DEFAULT_WORKSPACE,
        help=f"where state, events and reports are kept (default: {DEFAULT_WORKSPACE})",
    )
    run.add_argument(
        "--active",
        action="store_true",
        help="also send DNS lookups and HTTP requests to hosts in scope",
    )
    run.add_argument(
        "--sources",
        metavar="LIST",
        help=f"passive sources to ask, comma-separated (default: all of {', '.join(SOURCE_NAMES)})",
    )
    run.add_argument("--skip-sources", metavar="LIST", help="passive sources to leave out")
    run.add_argument("--no-passive", action="store_true", help="ask no passive source at all")
    run.add_argument(
        "--names",
        metavar="FILE",
        help="extra candidate names, one per line; each is checked against the scope",
    )
    run.add_argument(
        "--depth",
        type=_non_negative_int,
        default=1,
        metavar="N",
        help="active mode: rounds of follow-up for names found while probing (default: 1)",
    )
    run.add_argument(
        "--max-urls",
        type=_positive_int,
        default=5000,
        metavar="N",
        help="most URLs to take from one archive question (default: 5000)",
    )
    run.add_argument(
        "--concurrency",
        type=_positive_int,
        default=8,
        metavar="N",
        help="most requests to targets in flight across all programmes (default: 8)",
    )
    run.add_argument(
        "--timeout",
        type=_positive_float,
        default=10.0,
        metavar="SECONDS",
        help="time allowed for one target to answer (default: 10)",
    )
    run.add_argument(
        "--retries",
        type=_non_negative_int,
        default=2,
        metavar="N",
        help="retries after a request fails in transit (default: 2)",
    )
    run.add_argument(
        "--max-backoff",
        type=_positive_float,
        default=60.0,
        metavar="SECONDS",
        help="longest wait a host may ask for before the tool gives up on it (default: 60)",
    )
    run.add_argument(
        "--strict-tls",
        action="store_true",
        help="send nothing over TLS to a host whose certificate is not trusted",
    )
    run.add_argument(
        "--resolver",
        action="append",
        default=[],
        metavar="IP",
        help="DNS resolver to use instead of the system's (repeatable)",
    )
    run.add_argument(
        "--events", metavar="FILE", help="where to write the event stream ('-' for standard output)"
    )
    run.add_argument("--report", metavar="FILE", help="where to write the HTML report")
    run.add_argument("--no-report", action="store_true", help="do not write the HTML report")
    run.add_argument(
        "--wall-clock", action="store_true", help="add wall-clock timestamps to the event stream"
    )
    run.add_argument(
        "--dry-run", action="store_true", help="print what would be asked and sent, then stop"
    )
    run.add_argument(
        "--fixtures",
        metavar="DIR",
        help="answer every lookup and request from recorded fixtures; nothing is sent",
    )
    run.add_argument(
        "--virtual-time",
        action="store_true",
        help="with --fixtures: jump over waits so the run finishes at once, reproducibly",
    )
    run.add_argument("--seed", type=int, metavar="N", help="seed for jitter and throwaway labels")
    run.add_argument("-q", "--quiet", action="store_true", help="print nothing but errors")
    run.add_argument("-v", "--verbose", action="store_true", help="print every name as it is seen")
    run.set_defaults(handler=_cmd_run)

    check = commands.add_parser(
        "check",
        help="validate a scope file; with hosts, say whether each is in scope",
        description="Validate a scope file. Sends nothing.",
    )
    check.add_argument("-s", "--scope", metavar="FILE", help="the scope file (required)")
    check.add_argument("hosts", nargs="*", metavar="HOST", help="hosts to test against the scope")
    check.set_defaults(handler=_cmd_check)

    sources = commands.add_parser("sources", help="list the passive sources and what each is asked")
    sources.set_defaults(handler=_cmd_sources)

    runs = commands.add_parser("runs", help="list the runs kept in a workspace")
    _workspace_argument(runs)
    runs.set_defaults(handler=_cmd_runs)

    diff = commands.add_parser(
        "diff",
        help="show what is new, changed or gone between two runs",
        description="Compare two runs of a workspace. By default, the latest with the one before.",
    )
    _workspace_argument(diff)
    diff.add_argument("--from", dest="old", type=_positive_int, metavar="RUN", help="older run")
    diff.add_argument("--to", dest="new", type=_positive_int, metavar="RUN", help="newer run")
    diff.add_argument("--format", choices=("text", "json"), default="text")
    diff.add_argument(
        "--exit-code", action="store_true", help="exit with status 1 when something changed"
    )
    diff.set_defaults(handler=_cmd_diff)

    report = commands.add_parser("report", help="write the HTML report of a stored run again")
    _workspace_argument(report)
    report.add_argument("--run", type=_positive_int, metavar="RUN", help="default: the latest")
    report.add_argument("-o", "--output", metavar="FILE", help="'-' for standard output")
    report.set_defaults(handler=_cmd_report)

    export = commands.add_parser("export", help="export data from a stored run")
    kinds = export.add_subparsers(dest="kind", metavar="<what>")
    js = kinds.add_parser(
        "js-urls",
        help="the in-scope JavaScript URLs of a run",
        description="Write the in-scope JavaScript URLs found by a run, sorted, one per line.",
    )
    _workspace_argument(js)
    js.add_argument("--run", type=_positive_int, metavar="RUN", help="default: the latest")
    js.add_argument("--format", choices=("lines", "jsonl"), default="lines")
    js.add_argument(
        "-s",
        "--scope",
        metavar="FILE",
        help="check every URL against this scope file again before writing it",
    )
    js.add_argument("-o", "--output", metavar="FILE", help="default: standard output")
    js.set_defaults(handler=_cmd_export_js)
    export.set_defaults(handler=lambda args: _usage(export))

    schema = commands.add_parser("schema", help="print the JSON Schema of the event stream")
    schema.set_defaults(handler=_cmd_schema)

    parser.set_defaults(handler=lambda args: _usage(parser))
    return parser


def _workspace_argument(parser: argparse.ArgumentParser) -> None:
    parser.add_argument(
        "-w",
        "--workspace",
        metavar="DIR",
        default=DEFAULT_WORKSPACE,
        help=f"the workspace to read (default: {DEFAULT_WORKSPACE})",
    )


def _usage(parser: argparse.ArgumentParser) -> int:
    parser.print_help(sys.stderr)
    return EXIT_USAGE


def main(argv: Sequence[str] | None = None) -> int:
    """Entry point. Returns the process exit status."""
    args = build_parser().parse_args(argv)
    try:
        return int(args.handler(args))
    except ScopeError as exc:
        _err(f"error: {exc}")
        return EXIT_USAGE
    except UsageError as exc:
        _err(f"error: {exc}")
        return EXIT_USAGE
    except (FixtureError, StateError, OSError) as exc:
        _err(f"error: {exc}")
        return EXIT_ERROR
    except OutOfScopeError as exc:
        # The last-line check fired. Nothing was sent, and the run stops here.
        _err(f"internal error: {exc}. Nothing was sent to it. Please report this as a bug.")
        return EXIT_ERROR
    except KeyboardInterrupt:
        _err("interrupted")
        return EXIT_INTERRUPTED


# Scope handling shared by the commands ---------------------------------------


def _require_scope(path: str | None) -> Scope:
    if not path:
        raise UsageError(
            "a scope file is required: pass --scope FILE. This tool does not run without one."
        )
    scope = load_scope(path)
    for warning in scope.warnings:
        _err(f"warning: {warning}")
    return scope


def _selected_sources(args: argparse.Namespace) -> tuple[str, ...]:
    if args.no_passive:
        return ()

    def parse(text: str | None, option: str) -> list[str]:
        names = [name.strip() for name in (text or "").split(",") if name.strip()]
        unknown = [name for name in names if name not in SOURCE_NAMES]
        if unknown:
            raise UsageError(
                f"{option}: unknown source {', '.join(unknown)} (known: {', '.join(SOURCE_NAMES)})"
            )
        return names

    wanted = parse(args.sources, "--sources") or list(SOURCE_NAMES)
    skipped = parse(args.skip_sources, "--skip-sources")
    return tuple(name for name in SOURCE_NAMES if name in wanted and name not in skipped)


def _extra_names(path: str | None) -> tuple[str, ...]:
    if path is None:
        return ()
    try:
        lines = Path(path).read_text(encoding="utf-8", errors="replace").splitlines()
    except OSError as exc:
        raise UsageError(f"--names: cannot read {path} ({exc.strerror or exc})") from exc
    names = [line.split("#", 1)[0].strip() for line in lines]
    return tuple(name for name in names if name)


def _resolvers(values: Sequence[str]) -> tuple[str, ...]:
    for value in values:
        try:
            ipaddress.ip_address(value)
        except ValueError as exc:
            raise UsageError(f"--resolver: {value!r} is not an IP address") from exc
    return tuple(values)


def _config(args: argparse.Namespace) -> RunConfig:
    return RunConfig(
        active=args.active,
        sources=_selected_sources(args),
        extra_names=_extra_names(args.names),
        depth=args.depth,
        max_urls=args.max_urls,
        concurrency=args.concurrency,
        timeout=args.timeout,
        retries=args.retries,
        max_backoff=args.max_backoff,
        strict_tls=args.strict_tls,
        seed=args.seed,
    )


# run -------------------------------------------------------------------------


def render_plan(scope: Scope, config: RunConfig, environ: Mapping[str, str]) -> str:
    """What a run with these settings would ask and send. Building it sends nothing."""
    lines = [f"Plan for {scope.origin} (SHA-256 {scope.sha256[:16]})", ""]
    if config.active:
        lines.append("Mode: ACTIVE. DNS lookups and HTTP requests would be sent to hosts in scope.")
    else:
        lines.append("Mode: passive. Nothing would be sent to the hosts in scope.")
    lines += ["", "Programmes:"]
    for programme in scope.programmes:
        request = programme.request
        lines.append(f"  {clean_text(programme.name)}")
        lines.append(f"    include: {', '.join(str(p) for p in programme.include)}")
        if programme.exclude:
            lines.append(f"    exclude: {', '.join(str(p) for p in programme.exclude)}")
        lines.append(
            f"    pace: {request.rate_limit.requests_per_second:g} requests a second per host, "
            f"{request.rate_limit.concurrency} in flight"
        )
        if request.user_agent:
            lines.append(f"    user agent: {clean_text(request.user_agent)}")
        if request.headers:
            lines.append(f"    extra headers: {', '.join(name for name, _ in request.headers)}")
        if request.unsendable:
            lines.append(
                f"    no HTTP request would be sent to these hosts: "
                f"{', '.join(request.unsendable)} cannot be sent as written"
            )

    roots = scope.roots()
    lines += ["", "Passive sources that would be asked:"]
    asked = False
    for source in SOURCE_CLASSES if roots else ():
        if source.name not in config.sources:
            continue
        key = environ.get(source.key_env or "", "").strip() if source.key_env else ""
        if source.key_required and not key:
            lines.append(f"  {source.name}: not asked, it needs {source.key_env}")
            asked = True
            continue
        questions = [
            f"{root.domain} and everything under it" if root.subdomains else f"{root.domain} only"
            for root in roots
            if root.subdomains or not source.subdomains_only
        ]
        if not questions:
            continue
        asked = True
        keyed = f" (with the key in {source.key_env})" if key else ""
        lines.append(f"  {source.name} at {', '.join(source.hosts)}{keyed}: {source.asks}")
        lines.extend(f"    about {question}" for question in questions)
    if not asked:
        lines.append("  none")

    lines.append("")
    if config.active:
        seeds = scope.seed_hosts()
        lines += [
            "Active mode would then, for every in-scope name found:",
            "  look up its A and AAAA records through the configured resolver",
            "  look up two random names under each parent domain, to spot wildcard DNS",
            "  send GET / over https and http to each name that resolves, following redirects",
            "    only while every hop stays in scope",
            "  fetch one favicon from each host that answers",
            f"Listed hosts that would be mapped even if no source knows them: "
            f"{', '.join(seeds) if seeds else 'none'}",
            "Address ranges are used to decide scope. They are never swept.",
        ]
    else:
        lines.append("Add --active to also resolve and probe the in-scope names that are found.")
    lines += ["", "This was a dry run. Nothing was sent."]
    return "\n".join(lines) + "\n"


class Progress:
    """Prints the run as it happens, one short line per event worth reading."""

    def __init__(self, stream: TextIO, verbose: bool) -> None:
        self._stream = stream
        self._verbose = verbose

    def __call__(self, event: Mapping[str, Any]) -> None:
        for line in self._lines(event):
            self._stream.write(f"[{event['t'] / 1000:8.1f}s] {line}\n")
        self._stream.flush()

    def _lines(self, event: Mapping[str, Any]) -> Iterator[str]:
        kind = event["event"]
        if kind == "run.start":
            run = f"run {event['run']}" if event["run"] is not None else "run"
            if event["mode"] == "active":
                yield f"{run}: ACTIVE mode, DNS and HTTP requests go to hosts in scope"
            else:
                yield f"{run}: passive mode, nothing is sent to the hosts in scope"
        elif kind == "scope.loaded":
            names = ", ".join(clean_text(programme["name"]) for programme in event["programmes"])
            yield f"scope: {len(event['programmes'])} programme(s): {names}"
        elif kind == "source.result":
            more = " (the source has more)" if event["truncated"] else ""
            yield (
                f"{event['source']}: {event['query']}: "
                f"{event['names']} names, {event['urls']} URLs{more}"
            )
        elif kind == "source.error":
            status = f" {event['status']}" if event["status"] is not None else ""
            yield (
                f"{event['source']}: {event['query']}: failed "
                f"({event['error']}{status}) {event['detail']}"
            )
        elif kind == "source.skipped":
            yield f"{event['source']}: not asked ({event['reason'].replace('_', ' ')})"
        elif kind == "name.found" and self._verbose and event["in_scope"]:
            yield f"in scope: {event['name']} ({event['source']})"
        elif kind == "name.skipped" and self._verbose:
            reason = event["reason"].replace("_", " ")
            yield f"seen, not touched: {event['name']} ({reason})"
        elif kind == "dns.resolved" and self._verbose:
            answer = ", ".join(event["addresses"]) or event["status"]
            yield f"dns: {event['name']}: {answer}"
        elif kind == "dns.wildcard":
            yield f"wildcard DNS under {event['domain']}"
        elif kind == "cname.candidate":
            yield f"CNAME candidate for manual review: {event['name']} -> {event['target']}"
        elif kind == "http.probed":
            if event["status"] is not None:
                title = f' "{event["title"]}"' if event["title"] else ""
                moved = f" -> {event['final_url']}" if len(event["chain"]) > 1 else ""
                stopped = ""
                if event["stopped"] is not None:
                    stopped = f" (stopped: {event['stopped']['reason'].replace('_', ' ')})"
                yield f"{event['status']} {event['url']}{moved}{title}{stopped}"
            elif self._verbose:
                yield f"no answer from {event['url']} ({event['error']})"
        elif kind == "ratelimit.backoff":
            if event["gave_up"]:
                yield f"{event['host']}: {event['reason'].replace('_', ' ')}, leaving it alone"
            else:
                yield (
                    f"{event['host']}: {event['reason'].replace('_', ' ')}, "
                    f"waiting {event['wait_ms'] / 1000:g} s"
                )
        elif kind == "run.summary":
            yield (
                f"{event['status']}: {event['names_in_scope']} names in scope, "
                f"{event['not_touched']} seen and not touched, "
                f"{event['js_urls']} JavaScript URLs"
            )
            if event["mode"] == "active":
                yield (
                    f"{event['resolved']} names resolve, {event['responded']} URLs answer, "
                    f"{event['cname_candidates']} CNAME candidates, "
                    f"{event['target_requests']} requests sent to targets"
                )
            else:
                yield "0 requests sent to targets"


@contextlib.contextmanager
def _sink(target: str) -> Iterator[TextIO]:
    if target == "-":
        yield sys.stdout
        return
    path = Path(target)
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("w", encoding="utf-8", newline="\n") as handle:
        yield handle


def _cmd_run(args: argparse.Namespace) -> int:
    scope = _require_scope(args.scope)
    config = _config(args)
    if args.virtual_time and not args.fixtures:
        raise UsageError("--virtual-time only works with --fixtures")
    world = FixtureWorld.load(args.fixtures) if args.fixtures else None
    environ: Mapping[str, str] = {} if world is not None else os.environ
    if args.dry_run:
        _out(render_plan(scope, config, environ))
        return EXIT_OK
    if world is not None:
        network = fixture_network(world)
    else:
        network = real_network(environ, _resolvers(args.resolver), active=config.active)

    workspace = Path(args.workspace)
    workspace.mkdir(mode=0o700, parents=True, exist_ok=True)
    virtual = bool(args.virtual_time)
    started = FIXTURE_EPOCH if virtual else datetime.now(UTC)
    mode = "active" if config.active else "passive"

    with State(workspace / STATE_FILE) as state:
        run_id = state.begin_run(
            mode=mode, scope=scope, started_at=started.isoformat(timespec="seconds")
        )
        events_target = args.events or str(workspace / f"run-{run_id:04d}.jsonl")

        async def execute() -> tuple[Snapshot, bool]:
            loop = asyncio.get_running_loop()
            origin = loop.time()

            def wall_now() -> datetime:
                if virtual:
                    return started + timedelta(seconds=loop.time() - origin)
                return datetime.now(UTC)

            with _sink(events_target) as sink:
                events = EventLog(
                    clock=loop.time, sink=sink, wall_clock=wall_now if args.wall_clock else None
                )
                if not args.quiet:
                    events.subscribe(Progress(sys.stderr, args.verbose))
                runner = Runner(
                    scope,
                    config,
                    network,
                    events,
                    run_id=run_id,
                    started_at=started.isoformat(timespec="seconds"),
                    wall_now=wall_now,
                )
                try:
                    return await runner.run(), False
                except asyncio.CancelledError:
                    if runner.snapshot is None:
                        raise
                    return runner.snapshot, True
                except BaseException:
                    if runner.snapshot is not None:
                        state.finish_run(runner.snapshot)
                    raise

        try:
            with asyncio.Runner(loop_factory=VirtualTimeLoop if virtual else None) as loop_runner:
                snapshot, interrupted = loop_runner.run(execute())
        except BaseException:
            # Nothing could be stored for this run. Do not leave it marked as running.
            state.abandon_run(run_id)
            raise
        state.finish_run(snapshot)
        previous = state.previous(run_id)
        diff = compare(state.snapshot(previous), snapshot) if previous is not None else None

    report_path: Path | None = None
    if not args.no_report:
        report_path = Path(args.report) if args.report else workspace / f"run-{run_id:04d}.html"
        report_path.parent.mkdir(parents=True, exist_ok=True)
        report_path.write_text(
            writable(render_report(snapshot, diff)), encoding="utf-8", newline="\n"
        )
    if not args.quiet:
        _err(f"state:  {workspace / STATE_FILE} (run {run_id})")
        if events_target != "-":
            _err(f"events: {events_target}")
        if report_path is not None:
            _err(f"report: {report_path}")
    if interrupted:
        _err("interrupted: what was found so far has been kept")
        return EXIT_INTERRUPTED
    return EXIT_OK


# The other commands ----------------------------------------------------------


def _cmd_check(args: argparse.Namespace) -> int:
    scope = _require_scope(args.scope)
    if not args.hosts:
        _out(f"{scope.origin} is valid\n")
        for programme in scope.programmes:
            limit = programme.request.rate_limit
            _out(
                f"  {clean_text(programme.name)}: {len(programme.include)} include, "
                f"{len(programme.exclude)} exclude, {limit.requests_per_second:g} requests a "
                f"second per host, {limit.concurrency} in flight\n"
            )
        return EXIT_OK
    for host in args.hosts:
        decision = scope.check(host)
        if decision.in_scope:
            verdict = f"in scope ({clean_text(decision.programme_name or '')})"
        elif decision.reason == "excluded":
            verdict = f"out of scope (excluded by {clean_text(decision.excluded_by or '')})"
        elif decision.reason == "invalid":
            verdict = "out of scope (not a valid host)"
        else:
            verdict = "out of scope (not listed)"
        _out(f"{host}: {verdict}\n")
    return EXIT_OK


def _cmd_sources(args: argparse.Namespace) -> int:
    for source in SOURCE_CLASSES:
        if source.key_env is None:
            key = "no key"
        elif source.key_required:
            key = f"needs {source.key_env}"
        else:
            key = f"no key needed; {source.key_env} is used when set"
        _out(f"{source.name} ({source.kind}; {key})\n")
        _out(f"  contacts: {', '.join(source.hosts)}\n")
        _out(f"  is asked: {source.asks}\n")
    return EXIT_OK


def _open_state(workspace: str) -> State:
    path = Path(workspace) / STATE_FILE
    if not path.is_file():
        raise UsageError(f"there is no state file in {workspace} (expected {path})")
    return State(path)


def _stored(state: State, run_id: int | None) -> Snapshot:
    chosen = run_id if run_id is not None else state.latest()
    if chosen is None:
        raise UsageError(f"{state.path} holds no finished run")
    return state.snapshot(chosen)


def _cmd_runs(args: argparse.Namespace) -> int:
    with _open_state(args.workspace) as state:
        runs = state.runs()
    if not runs:
        _out("no runs yet\n")
        return EXIT_OK
    _out(f"{'run':>4}  {'started':<25}  {'mode':<7}  {'status':<11}  in scope  resolve  answer\n")
    for run in runs:
        summary = run.summary
        _out(
            f"{run.id:>4}  {run.started_at:<25}  {run.mode:<7}  {run.status:<11}  "
            f"{summary.get('names_in_scope', 0):>8}  {summary.get('resolved', 0):>7}  "
            f"{summary.get('responded', 0):>6}\n"
        )
    return EXIT_OK


def _stored_diff(state: State, old: int | None, new: int | None) -> Diff:
    newer = new if new is not None else state.latest()
    if newer is None:
        raise UsageError(f"{state.path} holds no finished run")
    older = old if old is not None else state.previous(newer)
    if older is None:
        raise UsageError(f"there is no complete run before run {newer} to compare it with")
    return compare(state.snapshot(older), state.snapshot(newer))


def _cmd_diff(args: argparse.Namespace) -> int:
    with _open_state(args.workspace) as state:
        diff = _stored_diff(state, args.old, args.new)
    if args.format == "json":
        _out(json.dumps(diff.to_json(), ensure_ascii=False, indent=2) + "\n")
    else:
        _out(render_text(diff))
    return EXIT_ERROR if args.exit_code and not diff.empty else EXIT_OK


def _cmd_report(args: argparse.Namespace) -> int:
    with _open_state(args.workspace) as state:
        snapshot = _stored(state, args.run)
        run_id = snapshot.run.id
        previous = state.previous(run_id) if run_id is not None else None
        diff = compare(state.snapshot(previous), snapshot) if previous is not None else None
    text = writable(render_report(snapshot, diff))
    if args.output == "-":
        _out(text)
        return EXIT_OK
    path = Path(args.output or Path(args.workspace) / f"run-{run_id:04d}.html")
    path.write_text(text, encoding="utf-8", newline="\n")
    _err(f"report: {path}")
    return EXIT_OK


def _cmd_export_js(args: argparse.Namespace) -> int:
    scope = load_scope(args.scope) if args.scope else None
    with _open_state(args.workspace) as state:
        snapshot = _stored(state, args.run)
    text = render_urls(js_urls(snapshot, scope), args.format)
    if args.output in (None, "-"):
        _out(text)
    else:
        Path(args.output).write_text(text, encoding="utf-8", newline="\n")
    return EXIT_OK


def _cmd_schema(args: argparse.Namespace) -> int:
    _out(schema_text())
    return EXIT_OK
