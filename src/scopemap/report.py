"""The HTML report: one self-contained file that makes no requests.

Everything that came from the network is escaped, nothing is a link to
anywhere but the page itself, there is no script, and a Content-Security-Policy
in the page forbids every kind of load. The file can be opened offline and
passed around without it ever touching a host.
"""

from __future__ import annotations

import base64
import hashlib
import html
from collections.abc import Iterable, Sequence
from typing import Any

from scopemap._meta import NAME, VERSION
from scopemap.diff import Diff
from scopemap.model import DnsRow, NameRow, Snapshot

MAX_LISTED_URLS = 5000
MAX_URLS_PER_HOST = 200
SHORT_VALUE = 48

_SKIP_REASONS = {
    "not_listed": "not listed in the scope file",
    "excluded": "excluded by the scope file",
    "depth_limit": "in scope, but found too late in this run to be mapped",
    "local_address": "in scope, but it only resolves to local or private addresses",
}
_STOP_REASONS = {
    "out_of_scope": "the next hop is out of scope and was not requested",
    "not_resolved": "the next hop is a name without an address and was not requested",
    "local_address": "the next hop only resolves to local addresses and was not requested",
    "max_redirects": "too many redirects",
    "loop": "the redirects loop",
    "unsupported_scheme": "the next hop is not http or https",
    "invalid_location": "the Location header could not be used",
}

_STYLE = """
:root {
  color-scheme: light dark;
  --bg: #fbfbfa; --panel: #ffffff; --text: #1c1e21; --muted: #5d6470; --line: #dfe2e7;
  --accent: #0b57d0; --ok: #18794e; --info: #0b57d0; --warn: #8a5a00; --bad: #c62828;
  --chip: #eef1f5;
}
@media (prefers-color-scheme: dark) {
  :root {
    --bg: #0f1115; --panel: #161a21; --text: #e6e8eb; --muted: #9aa3b2; --line: #2a303b;
    --accent: #8ab4ff; --ok: #5fd39a; --info: #8ab4ff; --warn: #f0c060; --bad: #ff8a80;
    --chip: #222834;
  }
}
* { box-sizing: border-box; }
body {
  margin: 0; background: var(--bg); color: var(--text);
  font: 15px/1.5 system-ui, -apple-system, "Segoe UI", Roboto, sans-serif;
}
header, main, footer { max-width: 1180px; margin: 0 auto; padding: 0 20px; }
header { padding-top: 28px; }
h1 { font-size: 1.6rem; margin: 0 0 4px; }
h2 { font-size: 1.15rem; margin: 0 0 4px; }
h3 { font-size: 1rem; margin: 18px 0 6px; }
p { margin: 6px 0; }
code, .mono { font-family: ui-monospace, "SF Mono", Menlo, Consolas, monospace; font-size: 0.9em; }
code { overflow-wrap: anywhere; }
code.s, .nw { white-space: nowrap; }
.muted { color: var(--muted); }
.meta { color: var(--muted); margin: 0; }
.notice {
  margin: 14px 0 0; padding: 10px 14px; border: 1px solid var(--line);
  border-left: 4px solid var(--accent); background: var(--panel); border-radius: 6px;
}
.notice.active { border-left-color: var(--warn); }
.notice.partial { border-left-color: var(--bad); }
nav { margin: 16px 0 0; display: flex; flex-wrap: wrap; gap: 6px 14px; }
nav a { color: var(--accent); text-decoration: none; }
nav a:hover, nav a:focus { text-decoration: underline; }
.tiles {
  display: grid; grid-template-columns: repeat(auto-fill, minmax(165px, 1fr));
  gap: 10px; margin: 18px 0 0; padding: 0;
}
.tile { background: var(--panel); border: 1px solid var(--line); border-radius: 8px; padding: 10px 14px; }
.tile dt { color: var(--muted); font-size: 0.85rem; }
.tile dd { margin: 0; font-size: 1.5rem; font-weight: 600; }
section { margin: 30px 0 0; }
.count { color: var(--muted); font-weight: 400; }
.wrap { overflow-x: auto; border: 1px solid var(--line); border-radius: 8px; background: var(--panel); }
table { border-collapse: collapse; width: 100%; }
th, td { text-align: left; vertical-align: top; padding: 7px 10px; border-bottom: 1px solid var(--line); }
th { font-size: 0.8rem; text-transform: uppercase; letter-spacing: 0.04em; color: var(--muted); white-space: nowrap; }
tr:last-child td { border-bottom: 0; }
td { overflow-wrap: anywhere; }
td.wide { min-width: 22rem; }
.label { color: var(--muted); font-size: 0.8rem; text-transform: uppercase; letter-spacing: 0.04em; }
.chip {
  display: inline-block; padding: 0 7px; border-radius: 10px; background: var(--chip);
  font-size: 0.8rem; white-space: nowrap; margin: 0 4px 2px 0;
}
.ok { color: var(--ok); } .info { color: var(--info); } .warn { color: var(--warn); } .bad { color: var(--bad); }
.status { font-weight: 600; }
.empty { color: var(--muted); padding: 10px 14px; margin: 0; }
details { margin: 8px 0; }
summary { cursor: pointer; color: var(--accent); }
ul.plain { list-style: none; margin: 6px 0; padding: 0; }
ul.plain li { padding: 2px 0; overflow-wrap: anywhere; }
.add { color: var(--ok); } .del { color: var(--bad); } .chg { color: var(--warn); }
footer { color: var(--muted); padding-top: 28px; padding-bottom: 40px; font-size: 0.85rem; }
"""


def e(value: object) -> str:
    """Escape anything for use as HTML text or inside a quoted attribute."""
    return html.escape(str(value), quote=True)


def _code(value: object) -> str:
    """A value in monospace. Short values are kept on one line; long ones may wrap."""
    text = str(value)
    if len(text) <= SHORT_VALUE:
        return f'<code class="s">{e(text)}</code>'
    return f"<code>{e(text)}</code>"


def _codes(values: Iterable[object], separator: str = "<br>") -> str:
    return separator.join(_code(value) for value in values)


def _chips(values: Iterable[object]) -> str:
    return "".join(f'<span class="chip">{e(value)}</span>' for value in values)


def _table(
    headers: Sequence[str], rows: Sequence[Sequence[str]], empty: str, wide_last: bool = False
) -> str:
    """A table from cells that are already HTML."""
    if not rows:
        return f'<div class="wrap"><p class="empty">{e(empty)}</p></div>'
    head = "".join(f'<th scope="col">{e(header)}</th>' for header in headers)
    last = len(headers) - 1 if wide_last else -1
    body = "".join(
        "<tr>"
        + "".join(
            f'<td class="wide">{cell}</td>' if index == last else f"<td>{cell}</td>"
            for index, cell in enumerate(row)
        )
        + "</tr>"
        for row in rows
    )
    return f'<div class="wrap"><table><thead><tr>{head}</tr></thead><tbody>{body}</tbody></table></div>'


def _section(anchor: str, title: str, count: int | None, *parts: str) -> str:
    counted = f' <span class="count">({count})</span>' if count is not None else ""
    return f'<section id="{e(anchor)}"><h2>{e(title)}{counted}</h2>{"".join(parts)}</section>'


def _status_class(status: int | None) -> str:
    if status is None:
        return "bad"
    if status < 300:
        return "ok"
    if status < 400:
        return "info"
    if status < 500:
        return "warn"
    return "bad"


def _status(status: int | None) -> str:
    text = "no answer" if status is None else str(status)
    return f'<span class="status {_status_class(status)}">{e(text)}</span>'


def _failure_count(snapshot: Snapshot) -> int:
    """Source questions, DNS lookups and HTTP requests that got no usable answer."""
    sources = sum(1 for row in snapshot.sources if row.status == "error")
    lookups = sum(1 for row in snapshot.dns if row.status in ("timeout", "servfail", "error"))
    requests = sum(1 for probe in snapshot.http if probe["error"] is not None)
    return sources + lookups + requests


def _summary(snapshot: Snapshot) -> str:
    summary = snapshot.run.summary
    tiles = [("Names in scope", summary.get("names_in_scope", 0))]
    if snapshot.active:
        tiles += [
            ("Names that resolve", summary.get("resolved", 0)),
            ("URLs that answer", summary.get("responded", 0)),
            ("CNAME candidates", summary.get("cname_candidates", 0)),
        ]
    tiles += [
        ("JavaScript URLs", summary.get("js_urls", 0)),
        ("Seen, not touched", len(snapshot.not_touched())),
        ("Things that failed", _failure_count(snapshot)),
    ]
    cells = "".join(
        f'<div class="tile"><dt>{e(label)}</dt><dd>{e(value)}</dd></div>' for label, value in tiles
    )
    return f'<dl class="tiles">{cells}</dl>'


def _changes(diff: Diff | None) -> str:
    if diff is None:
        return ""
    parts = [f'<p class="muted">Compared with {e(diff.old.label)}.</p>']
    parts += [f'<p class="muted">Note: {e(note)}.</p>' for note in diff.notes]
    if diff.empty:
        parts.append('<div class="wrap"><p class="empty">Nothing changed.</p></div>')
        return _section("changes", "Changes since the previous run", None, *parts)
    for title, new, gone, changed in diff.sections():
        if not (new or gone or changed):
            continue
        items = [f'<li class="add">+ {_code(item)}</li>' for item in new]
        items += [f'<li class="del">&minus; {_code(item)}</li>' for item in gone]
        for change in changed:
            fields = "; ".join(
                f"{e(name)}: {_code(_plain(old))} &rarr; {_code(_plain(value))}"
                for name, old, value in change.fields
            )
            items.append(
                f'<li class="chg">~ {_code(change.key)} <span class="muted">{fields}</span></li>'
            )
        parts.append(f'<h3>{e(title)}</h3><ul class="plain">{"".join(items)}</ul>')
    return _section("changes", "Changes since the previous run", None, *parts)


def _plain(value: Any) -> str:
    if value is None:
        return "none"
    if isinstance(value, list):
        return ", ".join(str(item) for item in value) or "none"
    return str(value)


def _scope(snapshot: Snapshot) -> str:
    rows = []
    for programme in snapshot.run.scope.get("programmes", []):
        pace = f"{programme['requests_per_second']:g} requests a second per host, {programme['concurrency']} in flight"
        rows.append(
            [
                _code(programme["name"]),
                _codes(programme["include"]),
                _codes(programme["exclude"]) or '<span class="muted">none</span>',
                e(pace),
                _code(programme["user_agent"])
                if programme["user_agent"]
                else '<span class="muted">default</span>',
                _chips(programme["header_names"]) or '<span class="muted">none</span>',
            ]
        )
    table = _table(
        ["Programme", "Include", "Exclude", "Pace", "User agent", "Extra headers"],
        rows,
        "No programmes.",
    )
    digest = f'<p class="muted">Scope file SHA-256: {_code(snapshot.run.scope.get("sha256", ""))}. Header values are never stored.</p>'
    return _section("scope", "Scope", None, table, digest)


def _chain(probe: dict[str, Any]) -> str:
    hops = probe["chain"]
    parts = []
    if len(hops) > 1:
        parts.append(
            " &rarr; ".join(f"{_status(hop['status'])} {_code(hop['url'])}" for hop in hops)
        )
    stopped = probe["stopped"]
    if stopped is not None:
        reason = _STOP_REASONS.get(stopped["reason"], stopped["reason"])
        target = f" {_code(stopped['url'])}" if stopped["url"] else ""
        parts.append(f'<span class="warn">Stopped: {e(reason)}.</span>{target}')
    return "<br>".join(parts)


def _tls(probe: dict[str, Any]) -> str:
    tls = probe["tls"]
    if tls is None:
        return ""
    parts = [_codes(tls["names"], ", ")] if tls["names"] else []
    if tls["issuer"]:
        parts.append(f'<span class="muted">issued by {e(tls["issuer"])}</span>')
    if tls["not_after"]:
        parts.append(f'<span class="muted">valid until {e(tls["not_after"])}</span>')
    if not tls["verified"]:
        parts.append(
            f'<span class="warn">not trusted: {e(tls["verify_error"] or "unknown reason")}</span>'
        )
    return "; ".join(parts)


def _labelled(label: str, content: str) -> str:
    return f'<div><span class="label">{e(label)}</span> {content}</div>' if content else ""


def _web(snapshot: Snapshot) -> str:
    rows = []
    answered = [probe for probe in snapshot.http if probe["status"] is not None]
    for probe in sorted(answered, key=lambda p: (p["host"], p["url"].startswith("http://"))):
        technology = [f"{name}: {value}" for name, value in probe["headers"].items()]
        favicon = probe["favicon"]
        details = (
            _labelled("Headers", _codes(technology, ", "))
            + _labelled("Redirects", _chain(probe))
            + _labelled("Certificate", _tls(probe))
            + _labelled("Favicon hash", _code(favicon["mmh3"]) if favicon else "")
        )
        rows.append(
            [
                _code(probe["url"]),
                _status(probe["status"]),
                e(probe["title"]) if probe["title"] else '<span class="muted">none</span>',
                details,
            ]
        )
    table = _table(["URL", "Status", "Title", "Details"], rows, "No URL answered.", wide_last=True)
    return _section("web", "URLs that answer", len(rows), table)


def _name_flags(row: NameRow, dns: DnsRow | None) -> str:
    flags = []
    if dns is not None and dns.wildcard:
        flags.append('<span class="chip warn">matches wildcard DNS</span>')
    if dns is not None and dns.dangling:
        flags.append('<span class="chip bad">CNAME candidate</span>')
    if row.skipped == "depth_limit":
        flags.append('<span class="chip">not mapped in this run</span>')
    if row.skipped == "local_address":
        flags.append('<span class="chip warn">local address, not probed</span>')
    return "".join(flags)


def _names(snapshot: Snapshot) -> str:
    dns = {row.name: row for row in snapshot.dns}
    rows = []
    for row in snapshot.names_in_scope():
        cells = [_code(row.name), e(row.programme or ""), _chips(row.sources)]
        if snapshot.active:
            record = dns.get(row.name)
            if record is None:
                cells += ['<span class="nw muted">not looked up</span>', "", ""]
            else:
                status_class = "ok" if record.status == "ok" else "muted"
                cells += [
                    f'<span class="nw {status_class}">{e(record.status)}</span>',
                    _codes(record.addresses),
                    _codes(record.cname, " &rarr; "),
                ]
            cells.append(_name_flags(row, record))
        rows.append(cells)
    headers = ["Name", "Programme", "Seen in"]
    if snapshot.active:
        headers += ["DNS", "Addresses", "CNAME chain", "Notes"]
    return _section(
        "names",
        "Names in scope",
        len(rows),
        _table(headers, rows, "No name in scope was found."),
    )


def _candidates(snapshot: Snapshot) -> str:
    if not snapshot.active:
        return ""
    rows = [
        [
            _code(row.name),
            _codes(row.cname, " &rarr; "),
            "the last name in the chain does not exist",
        ]
        for row in snapshot.candidates()
    ]
    note = (
        '<p class="muted">Names whose CNAME chain ends at a name that does not exist. '
        "They are leads for a person to look at. The tool did not try to register or claim "
        "anything, and it never will.</p>"
    )
    table = _table(["Name", "CNAME chain", "Why it is listed"], rows, "None found.")
    return _section(
        "candidates", "Dangling CNAME candidates for manual review", len(rows), note, table
    )


def _wildcards(snapshot: Snapshot) -> str:
    if not snapshot.active:
        return ""
    rows = [
        [_code(row.domain), _codes(row.addresses), _codes(row.cname, " &rarr; ")]
        for row in snapshot.wildcards
    ]
    note = (
        '<p class="muted">A random name under each of these domains resolved, so any name '
        "under them does. A name marked as a wildcard match may not exist as such.</p>"
    )
    table = _table(["Domain", "Answers with", "CNAME"], rows, "None found.")
    return _section("wildcards", "Wildcard DNS", len(rows), note, table)


def _url_list(urls: Sequence[str], limit: int) -> str:
    shown = "".join(f"<li>{_code(url)}</li>" for url in urls[:limit])
    more = ""
    if len(urls) > limit:
        more = f'<p class="muted">{len(urls) - limit} more are in the state file.</p>'
    return f'<ul class="plain">{shown}</ul>{more}'


def _javascript(snapshot: Snapshot) -> str:
    urls = snapshot.js_urls()
    if not urls:
        body = '<div class="wrap"><p class="empty">None found.</p></div>'
    else:
        body = f"<details open><summary>Show or hide the list</summary>{_url_list(urls, MAX_LISTED_URLS)}</details>"
    note = '<p class="muted">In scope only. The same list is written by <code>export js-urls</code>.</p>'
    return _section("javascript", "JavaScript URLs", len(urls), note, body)


def _urls(snapshot: Snapshot) -> str:
    by_host: dict[str, list[str]] = {}
    for row in snapshot.urls:
        if row.in_scope:
            by_host.setdefault(row.host, []).append(row.url)
    total = sum(len(urls) for urls in by_host.values())
    parts = []
    for host in sorted(by_host):
        urls = sorted(by_host[host])
        parts.append(
            f'<details><summary>{_code(host)} <span class="count">({len(urls)})</span></summary>'
            f"{_url_list(urls, MAX_URLS_PER_HOST)}</details>"
        )
    body = "".join(parts) or '<div class="wrap"><p class="empty">None found.</p></div>'
    note = '<p class="muted">URLs on hosts in scope, from web archives and from the pages that were probed.</p>'
    return _section("urls", "Known URLs", total, note, body)


def _not_touched(snapshot: Snapshot) -> str:
    rows = [
        [
            _code(row.name),
            e(_SKIP_REASONS.get(row.skipped or "", row.skipped or "")),
            _chips(row.sources),
        ]
        for row in snapshot.not_touched()
    ]
    note = (
        '<p class="muted">Names that turned up during the run and that the tool sent nothing to. '
        "A name out of scope is recorded here and left alone.</p>"
    )
    parts = [note, _table(["Name", "Why nothing was sent", "Seen in"], rows, "Nothing.")]
    left = [
        [_code(probe["url"]), _code(probe["stopped"]["url"] or "")]
        for probe in snapshot.http
        if probe["stopped"] is not None and probe["stopped"]["reason"] == "out_of_scope"
    ]
    if left:
        parts.append("<h3>Redirects that left scope</h3>")
        parts.append(_table(["Probed URL", "Next hop, not requested"], left, ""))
    return _section("not-touched", "Seen, not touched", len(rows), *parts)


def _failed(snapshot: Snapshot) -> str:
    parts = []
    sources = [
        [
            _code(row.source),
            _code(row.query) if row.query else "",
            e("not asked: no API key" if row.status == "skipped" else row.error or ""),
            e(row.detail or ""),
        ]
        for row in snapshot.sources
        if row.status != "ok"
    ]
    parts.append("<h3>Passive sources</h3>")
    parts.append(
        _table(
            ["Source", "Asked about", "Problem", "Detail"],
            sources,
            "Every source that was asked answered.",
        )
    )
    if snapshot.active:
        dns = [
            [_code(row.name), e(row.status)]
            for row in snapshot.dns
            if row.status in ("timeout", "servfail", "error")
        ]
        http = [
            [_code(probe["final_url"]), e(probe["error"]), e(probe["detail"] or "")]
            for probe in snapshot.http
            if probe["error"] is not None
        ]
        backoffs = [
            [
                _code(row.host),
                e(row.reason.replace("_", " ")),
                e(row.status if row.status is not None else ""),
                e(f"{row.wait_ms / 1000:g} s"),
                e("yes" if row.gave_up else "no"),
            ]
            for row in snapshot.backoffs
        ]
        parts.append("<h3>DNS lookups</h3>")
        parts.append(_table(["Name", "Problem"], dns, "Every lookup got an answer."))
        parts.append("<h3>HTTP requests without an answer</h3>")
        table = _table(["URL", "Problem", "Detail"], http, "Every request got an answer.")
        if len(http) > 25:
            table = f"<details><summary>Show {len(http)} requests</summary>{table}</details>"
        parts.append(table)
        parts.append("<h3>Backing off</h3>")
        parts.append(
            _table(
                ["Host", "Why", "Status", "Waited", "Gave up on the host"],
                backoffs,
                "No host asked the tool to slow down.",
            )
        )
    return _section("failed", "What failed", _failure_count(snapshot), *parts)


def render_report(snapshot: Snapshot, diff: Diff | None = None) -> str:
    """The whole report as one HTML document."""
    run = snapshot.run
    number = f"run {run.id}" if run.id is not None else "run"
    if snapshot.active:
        notice = (
            '<p class="notice active"><strong>Active run.</strong> DNS lookups and HTTP requests '
            "were sent to hosts in scope, at the pace the scope file sets.</p>"
        )
    else:
        notice = (
            '<p class="notice"><strong>Passive run.</strong> Only the passive sources were '
            "contacted. Nothing was sent to the hosts in scope.</p>"
        )
    if run.status != "complete":
        notice += (
            f'<p class="notice partial"><strong>This run was {e(run.status)}.</strong> '
            "The results below are partial.</p>"
        )
    sections = [
        _changes(diff),
        _scope(snapshot),
        _web(snapshot) if snapshot.active else "",
        _names(snapshot),
        _candidates(snapshot),
        _wildcards(snapshot),
        _javascript(snapshot),
        _urls(snapshot),
        _not_touched(snapshot),
        _failed(snapshot),
    ]
    links = [
        ("changes", "Changes"),
        ("scope", "Scope"),
        ("web", "URLs that answer"),
        ("names", "Names in scope"),
        ("candidates", "CNAME candidates"),
        ("wildcards", "Wildcard DNS"),
        ("javascript", "JavaScript URLs"),
        ("urls", "Known URLs"),
        ("not-touched", "Seen, not touched"),
        ("failed", "What failed"),
    ]
    body = "".join(sections)
    nav = "".join(
        f'<a href="#{anchor}">{e(label)}</a>' for anchor, label in links if f'id="{anchor}"' in body
    )
    digest = base64.b64encode(hashlib.sha256(_STYLE.encode("utf-8")).digest()).decode("ascii")
    policy = f"default-src 'none'; style-src 'sha256-{digest}'; base-uri 'none'; form-action 'none'"
    return (
        "<!doctype html>\n"
        '<html lang="en">\n<head>\n<meta charset="utf-8">\n'
        f'<meta http-equiv="Content-Security-Policy" content="{e(policy)}">\n'
        '<meta name="viewport" content="width=device-width, initial-scale=1">\n'
        '<meta name="referrer" content="no-referrer">\n'
        '<meta name="robots" content="noindex">\n'
        f"<title>{e(NAME)} report: {e(number)}</title>\n"
        f"<style>{_STYLE}</style>\n</head>\n<body>\n"
        f"<header><h1>{e(NAME)} report</h1>"
        f'<p class="meta">{e(number.capitalize())} &middot; {e(run.mode)} mode &middot; '
        f"started {e(run.started_at)} &middot; {e(NAME)} {e(run.tool_version)}</p>"
        f"{notice}{_summary(snapshot)}<nav>{nav}</nav></header>\n"
        f"<main>{body}</main>\n"
        f"<footer><p>Written by {e(NAME)} {e(VERSION)}. This file is self-contained and makes no "
        "network requests. For systems you are authorised to test, within the programme's rules."
        "</p></footer>\n</body>\n</html>\n"
    )
