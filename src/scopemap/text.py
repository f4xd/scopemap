"""Cleaning of text that comes from the network before it is stored or shown."""

from __future__ import annotations

import re

_CONTROL = re.compile(r"[\x00-\x1f\x7f-\x9f\N{LINE SEPARATOR}\N{PARAGRAPH SEPARATOR}]")
ELLIPSIS = "\N{HORIZONTAL ELLIPSIS}"


def clean_text(value: str, limit: int = 200) -> str:
    """One printable line: no control characters, collapsed whitespace, bounded length."""
    text = value.encode("utf-8", "replace").decode("utf-8")
    text = " ".join(_CONTROL.sub(" ", text).split())
    if len(text) > limit:
        text = text[: limit - 1].rstrip() + ELLIPSIS
    return text


def clean_optional(value: str | None, limit: int = 200) -> str | None:
    """clean_text() that keeps None and turns an empty result into None."""
    if value is None:
        return None
    return clean_text(value, limit) or None
