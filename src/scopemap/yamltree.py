"""A YAML document as it was written.

The scope reference fixes more than what a file says. A value that one YAML
version reads as a string and another as a boolean or a number is an error
until it is quoted; numbers are written plainly; anchors, aliases, tags, merge
keys and second documents are not allowed. None of that can be seen once a
YAML loader has turned the text into Python values, so this module stops one
step earlier: it gives a tree of mappings, lists and scalars in which every
scalar still knows whether it was quoted.
"""

from __future__ import annotations

import re
from dataclasses import dataclass

import yaml

from scopemap.text import clean_text

# A scope file is five collections deep at most: the file, its programmes, a
# programme, its request block, the headers. Text nested deeper than this is
# not read further. No file that could load is turned away by it, and the YAML
# scanner, which slows down with every level, never gets to see the rest.
MAX_DEPTH = 16

# YAML 1.1 ends a line at these three characters and YAML 1.2 does not. After
# a "#" that decides whether the rest of the line is still a comment, so the
# same file would hold one more entry for a YAML 1.1 reader than for a YAML 1.2
# reader. No rule of the reference speaks of them; a file that holds one is
# refused here, because nothing else keeps it from meaning two things.
_LINE_BREAK_IN_YAML_1_1_ONLY = re.compile("[\x85\N{LINE SEPARATOR}\N{PARAGRAPH SEPARATOR}]")


@dataclass(frozen=True, slots=True)
class Scalar:
    """One value as written: its text, and whether it stood there without quotes."""

    text: str
    plain: bool
    line: int


@dataclass(frozen=True, slots=True)
class Seq:
    """A list."""

    items: tuple[Node, ...]
    line: int


@dataclass(frozen=True, slots=True)
class Map:
    """A mapping. Its keys are scalars and no key is given twice."""

    entries: tuple[tuple[Scalar, Node], ...]
    line: int

    def get(self, key: str) -> Node | None:
        for name, value in self.entries:
            if name.text == key:
                return value
        return None


Node = Scalar | Seq | Map


class TreeError(Exception):
    """The text is not YAML, or it uses YAML that the scope reference does not allow."""

    def __init__(self, problems: list[str]) -> None:
        self.problems = list(problems)
        super().__init__("; ".join(self.problems))


# What an unquoted scalar can be other than a string, in YAML 1.1 or YAML 1.2.
# The patterns follow the two type sets (the YAML 1.1 type repository and the
# YAML 1.2 core schema) and are read generously: a word that any common YAML
# reader takes for one of these is not a word that every reader takes for a
# string, and rule 19 of the scope reference asks for it to be quoted.
_NULL = re.compile(r"~|null|Null|NULL|")
_BOOLEAN = re.compile(
    r"y|Y|yes|Yes|YES|n|N|no|No|NO|true|True|TRUE|false|False|FALSE|on|On|ON|off|Off|OFF"
)
_NUMBER = re.compile(
    r"""
      [-+]?0b[01_]+                                    # binary
    | [-+]?0o?[0-7_]+                                  # octal: 010 in YAML 1.1, 0o10 in YAML 1.2
    | [-+]?0x[0-9a-fA-F_]+                             # hexadecimal
    | [-+]?[0-9][0-9_]*(?::[0-5]?[0-9])+(?:\.[0-9_]*)? # sexagesimal: 1:30
    | [-+]?(?:[0-9][0-9_]*(?:\.[0-9_]*)?|\.[0-9][0-9_]*)(?:[eE][-+]?[0-9]+)?  # decimal
    | [-+]?\.(?:inf|Inf|INF)
    | [-+]?\.(?:nan|NaN|NAN)
    """,
    re.VERBOSE,
)
_DATE = re.compile(
    r"""
    [0-9]{4}-[0-9]{1,2}-[0-9]{1,2}
    (?:
        (?:[Tt]|[ \t]+)[0-9]{1,2}:[0-9]{2}:[0-9]{2}(?:\.[0-9]*)?
        (?:[ \t]*(?:Z|[-+][0-9]{1,2}(?::[0-9]{2})?))?
    )?
    """,
    re.VERBOSE,
)
# YAML 1.1 reads these two as a merge key and as a "value" sign.
_SIGNS = frozenset({"<<", "="})


def reads_as(text: str) -> str | None:
    """What YAML 1.1 or YAML 1.2 makes of an unquoted scalar, when that is not a string."""
    if _NULL.fullmatch(text):
        return "a null"
    if _BOOLEAN.fullmatch(text):
        return "a boolean"
    if _NUMBER.fullmatch(text):
        return "a number"
    if _DATE.fullmatch(text):
        return "a date"
    if text in _SIGNS:
        return "a sign of its own"
    return None


def read_tree(text: str) -> Node | None:
    """Parse one YAML document into a tree. None for a document with nothing in it.

    Raises TreeError for text that is not YAML, and for YAML with an anchor,
    an alias, a tag, a merge key, a key given twice or a second document. Text
    that YAML 1.1 and YAML 1.2 split into lines differently is refused as well.
    """
    found = _LINE_BREAK_IN_YAML_1_1_ONLY.search(text)
    if found is not None:
        line = text.count("\n", 0, found.start()) + 1
        raise TreeError(
            [
                f"line {line}: the character U+{ord(found.group()):04X} ends a line in YAML 1.1 "
                "and not in YAML 1.2, so the file could be read in two ways; remove it"
            ]
        )
    problems: list[str] = []
    documents = 0
    root: Node | None = None
    # The collections that are still open: where each began, and what it holds so far.
    still_open: list[tuple[int, list[Node]]] = []

    def place(node: Node) -> None:
        nonlocal root
        if still_open:
            still_open[-1][1].append(node)
        elif documents == 1:
            root = node

    try:
        for event in yaml.parse(text, Loader=yaml.SafeLoader):
            line = event.start_mark.line + 1 if event.start_mark is not None else 0
            if isinstance(event, yaml.DocumentStartEvent):
                documents += 1
            elif isinstance(event, yaml.AliasEvent):
                problems.append(f"line {line}: an alias (*{event.anchor}) is not allowed")
                place(Scalar("", True, line))
            elif isinstance(event, yaml.ScalarEvent):
                _refuse_extras(event, line, problems)
                place(Scalar(event.value, event.style is None, line))
            elif isinstance(event, yaml.SequenceStartEvent | yaml.MappingStartEvent):
                _refuse_extras(event, line, problems)
                if len(still_open) == MAX_DEPTH:
                    raise TreeError([f"line {line}: nested deeper than a scope file ever is"])
                still_open.append((line, []))
            elif isinstance(event, yaml.SequenceEndEvent):
                start, items = still_open.pop()
                place(Seq(tuple(items), start))
            elif isinstance(event, yaml.MappingEndEvent):
                start, items = still_open.pop()
                place(_mapping(items, start, problems))
    except yaml.YAMLError as exc:
        raise TreeError([f"not valid YAML: {_describe(exc)}"]) from exc
    if documents > 1:
        problems.append(f"the file holds {documents} YAML documents; only one is allowed")
    if problems:
        raise TreeError(problems)
    return root


def _refuse_extras(
    event: yaml.ScalarEvent | yaml.SequenceStartEvent | yaml.MappingStartEvent,
    line: int,
    problems: list[str],
) -> None:
    if event.anchor is not None:
        problems.append(f"line {line}: an anchor (&{event.anchor}) is not allowed")
    if event.tag is not None:
        problems.append(f"line {line}: a tag ({clean_text(event.tag, 40)}) is not allowed")


def _mapping(items: list[Node], line: int, problems: list[str]) -> Map:
    entries: list[tuple[Scalar, Node]] = []
    first_seen: dict[str, int] = {}
    for key, value in zip(items[0::2], items[1::2], strict=True):
        if not isinstance(key, Scalar):
            problems.append(f"line {key.line}: a key must be one word or one quoted string")
        elif key.plain and key.text == "<<":
            problems.append(f"line {key.line}: a merge key (<<) is not allowed")
        elif key.text in first_seen:
            problems.append(
                f"line {key.line}: key {key.text!r} is already given on line {first_seen[key.text]}"
            )
        else:
            first_seen[key.text] = key.line
            entries.append((key, value))
    return Map(tuple(entries), line)


def _describe(exc: yaml.YAMLError) -> str:
    """Where and why the text is not YAML, without quoting the line it happened on.

    PyYAML's own message shows the offending line, and that line could be the
    one that holds a header value.
    """
    if isinstance(exc, yaml.MarkedYAMLError) and exc.problem is not None:
        mark = exc.problem_mark or exc.context_mark
        where = f"line {mark.line + 1}, column {mark.column + 1}: " if mark is not None else ""
        context = f" ({exc.context})" if exc.context else ""
        return clean_text(f"{where}{exc.problem}{context}", 300)
    if isinstance(exc, yaml.reader.ReaderError):
        return clean_text(f"position {exc.position}: {exc.reason}", 300)
    return type(exc).__name__
