"""What is new, changed or gone between two runs."""

from __future__ import annotations

from dataclasses import dataclass, replace
from typing import Any

from scopemap.model import RunInfo, Snapshot


@dataclass(frozen=True, slots=True)
class Change:
    """One thing present in both runs whose facts differ."""

    key: str
    fields: tuple[tuple[str, Any, Any], ...]

    def to_json(self) -> dict[str, Any]:
        return {
            "key": self.key,
            "fields": {name: {"before": old, "after": new} for name, old, new in self.fields},
        }


@dataclass(frozen=True, slots=True)
class Diff:
    old: RunInfo
    new: RunInfo
    notes: tuple[str, ...] = ()
    names_new: tuple[str, ...] = ()
    names_gone: tuple[str, ...] = ()
    not_touched_new: tuple[str, ...] = ()
    not_touched_gone: tuple[str, ...] = ()
    dns_changed: tuple[Change, ...] = ()
    wildcards_new: tuple[str, ...] = ()
    wildcards_gone: tuple[str, ...] = ()
    candidates_new: tuple[str, ...] = ()
    candidates_gone: tuple[str, ...] = ()
    http_new: tuple[str, ...] = ()
    http_gone: tuple[str, ...] = ()
    http_changed: tuple[Change, ...] = ()
    js_new: tuple[str, ...] = ()
    js_gone: tuple[str, ...] = ()

    def sections(self) -> list[tuple[str, tuple[str, ...], tuple[str, ...], tuple[Change, ...]]]:
        """Title, new, gone and changed entries of every part of the comparison."""
        return [
            ("Names in scope", self.names_new, self.names_gone, ()),
            ("Seen, not touched", self.not_touched_new, self.not_touched_gone, ()),
            ("DNS", (), (), self.dns_changed),
            ("Wildcard domains", self.wildcards_new, self.wildcards_gone, ()),
            ("CNAME candidates", self.candidates_new, self.candidates_gone, ()),
            ("URLs that answer", self.http_new, self.http_gone, self.http_changed),
            ("JavaScript URLs", self.js_new, self.js_gone, ()),
        ]

    @property
    def empty(self) -> bool:
        return not any(new or gone or changed for _, new, gone, changed in self.sections())

    def to_json(self) -> dict[str, Any]:
        result: dict[str, Any] = {
            "from": self.old.id,
            "to": self.new.id,
            "notes": list(self.notes),
            "changed": not self.empty,
        }
        keys = ("names", "not_touched", "dns", "wildcards", "candidates", "http", "js_urls")
        for key, (_, new, gone, changed) in zip(keys, self.sections(), strict=True):
            result[key] = {
                "new": list(new),
                "gone": list(gone),
                "changed": [change.to_json() for change in changed],
            }
        return result


def _split(old: set[str], new: set[str]) -> tuple[tuple[str, ...], tuple[str, ...]]:
    return tuple(sorted(new - old)), tuple(sorted(old - new))


def _changes(old: dict[str, dict[str, Any]], new: dict[str, dict[str, Any]]) -> tuple[Change, ...]:
    found: list[Change] = []
    for key in sorted(old.keys() & new.keys()):
        fields = tuple(
            (name, old[key][name], value)
            for name, value in new[key].items()
            if old[key][name] != value
        )
        if fields:
            found.append(Change(key, fields))
    return tuple(found)


def _dns_facts(snapshot: Snapshot) -> dict[str, dict[str, Any]]:
    return {
        row.name: {
            "status": row.status,
            "addresses": list(row.addresses),
            "cname": list(row.cname),
            "wildcard": row.wildcard,
        }
        for row in snapshot.dns
    }


def _http_facts(snapshot: Snapshot) -> dict[str, dict[str, Any]]:
    facts: dict[str, dict[str, Any]] = {}
    for probe in snapshot.http:
        if probe["status"] is None:
            continue
        tls = probe.get("tls") or {}
        favicon = probe.get("favicon") or {}
        facts[probe["url"]] = {
            "status": probe["status"],
            "final_url": probe["final_url"],
            "title": probe["title"],
            "server": probe["server"],
            "certificate_names": sorted(tls.get("names", [])),
            "favicon": favicon.get("mmh3"),
        }
    return facts


def compare(old: Snapshot, new: Snapshot) -> Diff:
    """Compare two runs of one workspace. Sections that cannot be compared are left empty."""
    notes: list[str] = []
    if old.run.scope.get("sha256") != new.run.scope.get("sha256"):
        notes.append("the scope file changed between the two runs")
    notes.extend(
        f"run {run.id} was {run.status}, so it may be missing results"
        for run in (old.run, new.run)
        if run.status != "complete"
    )
    old_sources = {row.source for row in old.sources if row.status == "ok"}
    new_sources = {row.source for row in new.sources if row.status == "ok"}
    if old_sources != new_sources:
        notes.append("the two runs did not hear from the same passive sources")

    names_new, names_gone = _split(
        {row.name for row in old.names_in_scope()}, {row.name for row in new.names_in_scope()}
    )
    untouched_new, untouched_gone = _split(
        {row.name for row in old.not_touched()}, {row.name for row in new.not_touched()}
    )
    js_new, js_gone = _split(set(old.js_urls()), set(new.js_urls()))
    diff = Diff(
        old=old.run,
        new=new.run,
        names_new=names_new,
        names_gone=names_gone,
        not_touched_new=untouched_new,
        not_touched_gone=untouched_gone,
        js_new=js_new,
        js_gone=js_gone,
    )
    if not (old.active and new.active):
        passive = [f"run {run.id}" for run in (old.run, new.run) if run.mode != "active"]
        verb = "were" if len(passive) > 1 else "was"
        notes.append(f"{' and '.join(passive)} {verb} passive, so DNS and HTTP are not compared")
        return replace(diff, notes=tuple(notes))

    old_http, new_http = _http_facts(old), _http_facts(new)
    http_new, http_gone = _split(set(old_http), set(new_http))
    wild_new, wild_gone = _split(
        {row.domain for row in old.wildcards}, {row.domain for row in new.wildcards}
    )
    cand_new, cand_gone = _split(
        {row.name for row in old.candidates()}, {row.name for row in new.candidates()}
    )
    return replace(
        diff,
        notes=tuple(notes),
        dns_changed=_changes(_dns_facts(old), _dns_facts(new)),
        wildcards_new=wild_new,
        wildcards_gone=wild_gone,
        candidates_new=cand_new,
        candidates_gone=cand_gone,
        http_new=http_new,
        http_gone=http_gone,
        http_changed=_changes(old_http, new_http),
    )


def _show(value: Any) -> str:
    if value is None:
        return "none"
    if isinstance(value, list):
        return ", ".join(str(item) for item in value) or "none"
    return str(value)


def render_text(diff: Diff) -> str:
    """The comparison as plain text, one finding per line."""
    lines = [f"Changes from {diff.old.label} to {diff.new.label}"]
    lines.extend(f"  note: {note}" for note in diff.notes)
    if diff.empty:
        lines.append("No changes.")
        return "\n".join(lines) + "\n"
    for title, new, gone, changed in diff.sections():
        if not (new or gone or changed):
            continue
        counts = [
            f"{len(items)} {word}"
            for items, word in ((new, "new"), (gone, "gone"), (changed, "changed"))
            if items
        ]
        lines.append(f"{title}: {', '.join(counts)}")
        lines.extend(f"  + {item}" for item in new)
        lines.extend(f"  - {item}" for item in gone)
        for change in changed:
            lines.append(f"  ~ {change.key}")
            lines.extend(
                f"      {name}: {_show(old)} -> {_show(value)}"
                for name, old, value in change.fields
            )
    return "\n".join(lines) + "\n"
