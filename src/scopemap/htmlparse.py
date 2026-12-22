"""The few things the tool reads from a page: its title, scripts and icon."""

from __future__ import annotations

import codecs
import contextlib
import re
from dataclasses import dataclass
from html.parser import HTMLParser
from urllib.parse import urljoin

from scopemap.text import clean_optional
from scopemap.urls import normalise_url

MAX_LINKS = 300
MAX_TITLE = 200

_HEADER_CHARSET = re.compile(r"charset\s*=\s*[\"']?([A-Za-z0-9_.:\-]+)", re.IGNORECASE)
_META_CHARSET = re.compile(rb"<meta[^>]{0,200}?charset\s*=\s*[\"']?\s*([A-Za-z0-9_.:\-]+)", re.I)
_LOOKS_LIKE_HTML = re.compile(
    rb"(?:\xef\xbb\xbf)?\s*<(?:!doctype\s+html|html|head|title|body|!--)", re.IGNORECASE
)


@dataclass(frozen=True, slots=True)
class Page:
    title: str | None = None
    scripts: tuple[str, ...] = ()
    icons: tuple[str, ...] = ()


def is_html(content_type: str | None, body: bytes) -> bool:
    if content_type:
        lowered = content_type.lower()
        return "html" in lowered or "xml" in lowered
    return _LOOKS_LIKE_HTML.match(body[:2048]) is not None


def decode_body(body: bytes, content_type: str | None) -> str:
    """Decode a page with the charset it declares, falling back to UTF-8. Never raises."""
    charset: str | None = None
    if content_type:
        match = _HEADER_CHARSET.search(content_type)
        if match:
            charset = match.group(1)
    if charset is None:
        if body.startswith(codecs.BOM_UTF8):
            charset = "utf-8-sig"
        elif body.startswith((codecs.BOM_UTF16_LE, codecs.BOM_UTF16_BE)):
            charset = "utf-16"
        else:
            meta = _META_CHARSET.search(body[:4096])
            charset = meta.group(1).decode("ascii") if meta else "utf-8"
    try:
        return body.decode(charset, errors="replace")
    except (LookupError, ValueError):
        return body.decode("utf-8", errors="replace")


class _PageParser(HTMLParser):
    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.title: str | None = None
        self.scripts: list[str] = []
        self.icons: list[str] = []
        self.base: str | None = None
        self._title_parts: list[str] | None = None
        self._svg_depth = 0

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        if self._title_parts is not None:
            # A title holds text only. Older html.parser versions still report
            # tags inside it, so they are ignored here.
            return
        values: dict[str, str] = {}
        for name, value in attrs:
            if name not in values and value is not None:
                values[name] = value.strip()
        if tag == "svg":
            self._svg_depth += 1
        elif tag == "title":
            if self.title is None and self._svg_depth == 0:
                self._title_parts = []
        elif tag == "script":
            if values.get("src"):
                self.scripts.append(values["src"])
        elif tag == "link" and values.get("href"):
            rel = values.get("rel", "").lower().split()
            if "icon" in rel:
                self.icons.append(values["href"])
            elif "modulepreload" in rel or (
                "preload" in rel and values.get("as", "").lower() == "script"
            ):
                self.scripts.append(values["href"])
        elif tag == "base" and self.base is None and values.get("href"):
            self.base = values["href"]

    def handle_endtag(self, tag: str) -> None:
        if tag == "svg" and self._svg_depth:
            self._svg_depth -= 1
        elif tag == "title":
            self.finish_title()

    def handle_data(self, data: str) -> None:
        if self._title_parts is not None and sum(map(len, self._title_parts)) < 4 * MAX_TITLE:
            self._title_parts.append(data)

    def finish_title(self) -> None:
        if self._title_parts is not None:
            self.title = "".join(self._title_parts)
            self._title_parts = None


def _absolute(base: str, references: list[str]) -> tuple[str, ...]:
    found: list[str] = []
    for reference in references:
        try:
            joined = urljoin(base, reference)
        except ValueError:
            continue
        url = normalise_url(joined)
        if url is not None and url not in found:
            found.append(url)
        if len(found) >= MAX_LINKS:
            break
    return tuple(found)


def parse_page(html: str, base_url: str) -> Page:
    """Extract the title, script URLs and icon URLs. Relative references are resolved."""
    parser = _PageParser()
    # html.parser has raised odd things on hostile input in the past. Whatever
    # was read before a failure is still used.
    with contextlib.suppress(Exception):
        parser.feed(html)
        parser.close()
    parser.finish_title()
    base = base_url
    if parser.base is not None:
        try:
            candidate = normalise_url(urljoin(base_url, parser.base))
        except ValueError:
            candidate = None
        if candidate is not None:
            base = candidate
    title = clean_optional(parser.title, MAX_TITLE)
    return Page(
        title=title, scripts=_absolute(base, parser.scripts), icons=_absolute(base, parser.icons)
    )
