"""Exports for other tools."""

from __future__ import annotations

import json
from typing import Literal

from scopemap.model import Snapshot
from scopemap.scope import Scope
from scopemap.urls import split_url

ExportFormat = Literal["lines", "jsonl"]


def js_urls(snapshot: Snapshot, scope: Scope | None = None) -> list[str]:
    """The JavaScript URLs of a run that are in scope, sorted.

    A URL is exported when the run judged it in scope. When a scope file is
    given as well, every URL is checked against it again and dropped if that
    file no longer allows its host, so a tightened scope is respected.
    """
    urls = snapshot.js_urls()
    if scope is None:
        return urls
    kept: list[str] = []
    for url in urls:
        parts = split_url(url)
        if parts is not None and scope.check(parts.host).in_scope:
            kept.append(url)
    return kept


def render_urls(urls: list[str], fmt: ExportFormat) -> str:
    """One URL per line, or JSON Lines with a 'url' field."""
    if fmt == "jsonl":
        return "".join(json.dumps({"url": url}, ensure_ascii=False) + "\n" for url in urls)
    return "".join(url + "\n" for url in urls)
