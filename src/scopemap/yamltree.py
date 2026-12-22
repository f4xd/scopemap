"""A YAML document as it was written.

The scope reference fixes more than what a file says. A string stands in
quotes unless it is a plain word that no YAML version could read as anything
else; numbers are written plainly; anchors, aliases, tags, merge keys, block
scalars and second documents are not allowed. None of that can be seen once a
YAML loader has turned the text into Python values, so this module stops one
step earlier: it gives a tree of mappings, lists and scalars in which every
scalar still knows how it was written. It also holds the text to rule 26 of
the reference, which says where a tab and a comment may stand.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Literal

import yaml

from scopemap.text import clean_text

# A scope file is five collections deep at most: the file, its programmes, a
# programme, its request block, the headers. Text nested deeper than this is
# not read further. No file that could load is turned away by it, and the YAML
# scanner, which slows down with every level, never gets to see the rest.
MAX_DEPTH = 16

# Rule 25: besides tab, line feed and carriage return the file holds no control
# character, and no line or paragraph separator. YAML 1.1 ends a line at some
# of these and YAML 1.2 does not, which after a "#" decides whether the rest
# of the line is still a comment.
_NOT_ALLOWED_ANYWHERE = re.compile(
    "[\x00-\x08\x0b\x0c\x0e-\x1f\x7f-\x9f\N{LINE SEPARATOR}\N{PARAGRAPH SEPARATOR}]"
)

# Rule 26: a tab stands inside a quoted string or a comment, and a comment
# starts at the beginning of a line or after a space.
_TAB_OR_HASH = re.compile("[\t#]")
_LINE_END = re.compile("[\r\n]")
_LINE_BREAK = re.compile("\r\n|\r|\n")
_BYTE_ORDER_MARK = "\N{ZERO WIDTH NO-BREAK SPACE}"

# Rule 19: what may stand without quotes where a string is expected.
_PLAIN_WORD = re.compile(r"[A-Za-z][A-Za-z0-9._-]*")
_RESERVED_WORDS = frozenset({"y", "n", "yes", "no", "on", "off", "true", "false", "null"})

Style = Literal["plain", "quoted", "block"]


@dataclass(frozen=True, slots=True)
class Scalar:
    """One value as written: its text, in which style, and whether on one line.

    The style is "plain" for a value without quotes, "quoted" for one in single
    or double quotes and "block" for a block scalar (| or >).
    """

    text: str
    style: Style
    line: int
    one_line: bool = True

    @property
    def plain(self) -> bool:
        return self.style == "plain"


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


def is_plain_word(text: str) -> bool:
    """True for text that rule 19 lets stand without quotes where a string is expected.

    A plain word starts with an ASCII letter and goes on with ASCII letters,
    digits, dots, hyphens and underscores. Nine words are left out in every
    capitalisation, because a YAML reader may take them for a boolean or a null.
    """
    return _PLAIN_WORD.fullmatch(text) is not None and text.lower() not in _RESERVED_WORDS


def is_reserved_word(text: str) -> bool:
    """True for one of the nine words that rule 19 never lets stand unquoted."""
    return text.lower() in _RESERVED_WORDS


def read_tree(text: str) -> Node | None:
    """Parse one YAML document into a tree. None for a document with nothing in it.

    Raises TreeError for text that is not YAML, and for YAML with an anchor,
    an alias, a tag, a merge key, a key given twice or a second document. A
    character that rule 25 keeps out of the file is refused before any parsing,
    and a tab or a comment where rule 26 does not allow one is refused after it.
    """
    found = _NOT_ALLOWED_ANYWHERE.search(text)
    if found is not None:
        line = text.count("\n", 0, found.start()) + 1
        raise TreeError(
            [
                f"line {line}: the character U+{ord(found.group()):04X} is not allowed "
                "anywhere in the file, comments included"
            ]
        )
    problems: list[str] = []
    documents = 0
    directives_end = 0
    scalars: list[tuple[int, int]] = []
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
                if documents == 1 and event.explicit and event.end_mark is not None:
                    directives_end = event.end_mark.index
            elif isinstance(event, yaml.AliasEvent):
                problems.append(f"line {line}: an alias (*{event.anchor}) is not allowed")
                place(Scalar("", "plain", line))
            elif isinstance(event, yaml.ScalarEvent):
                _refuse_extras(event, line, problems)
                last = event.end_mark.line + 1 if event.end_mark is not None else line
                place(Scalar(event.value, _style(event.style), line, last == line))
                if event.start_mark is not None and event.end_mark is not None:
                    scalars.append((event.start_mark.index, event.end_mark.index))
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
    problems.extend(_out_of_place(text, scalars, directives_end))
    if documents > 1:
        problems.append(f"the file holds {documents} YAML documents; only one is allowed")
    if problems:
        raise TreeError(problems)
    return root


def _out_of_place(text: str, scalars: list[tuple[int, int]], directives_end: int) -> list[str]:
    """Every tab and every comment that stands where rule 26 does not allow it.

    PyYAML follows YAML 1.1. It refuses a tab between two tokens by itself,
    but it takes a "#" directly after a quoted value, a bracket, a comma or a
    colon for a comment, which YAML 1.2 does not, and it does not look into
    the line of a directive it does not know. So the text outside the scalars
    is read once more here. The scalars are given by where they start and end,
    in the order of the file; what a scalar holds is judged by rule 19. Up to
    directives_end the text is directives, where a "#" that follows no space
    belongs to a parameter.
    """
    problems: list[str] = []
    spans = iter(scalars)
    span = next(spans, None)
    line, counted_to, position = 1, 0, 0
    while (found := _TAB_OR_HASH.search(text, position)) is not None:
        at = found.start()
        while span is not None and span[1] <= at:
            span = next(spans, None)
        if span is not None and span[0] <= at:
            position = span[1]
            continue
        before = text[at - 1] if at else "\n"
        tab = found.group() == "\t"
        comment = not tab and (before in " \r\n" or (at == 1 and before == _BYTE_ORDER_MARK))
        if not tab and not comment and at < directives_end:
            position = at + 1
            continue
        if not comment:
            line += len(_LINE_BREAK.findall(text, counted_to, at))
            counted_to = at
            problems.append(
                f"line {line}: a tab may only stand inside quotes or in a comment"
                if tab
                else f"line {line}: a comment starts at the beginning of a line or after a "
                'space; put a space before the "#"'
            )
        # Nothing in the rest of the line is looked at: it is a comment, or the
        # line has been named already.
        line_end = _LINE_END.search(text, at)
        position = line_end.start() if line_end is not None else len(text)
    return problems


def _style(written: str | None) -> Style:
    if written is None:
        return "plain"
    return "block" if written in ("|", ">") else "quoted"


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
        # PyYAML follows YAML 1.1, which does not take a tab for white space
        # between two tokens. YAML 1.2 does, so the message says what to do.
        hint = (
            "; a tab may only stand inside quotes or in a comment" if "'\\t'" in exc.problem else ""
        )
        return clean_text(f"{where}{exc.problem}{context}{hint}", 300)
    if isinstance(exc, yaml.reader.ReaderError):
        return clean_text(f"position {exc.position}: {exc.reason}", 300)
    return type(exc).__name__
