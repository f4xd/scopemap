"""The YAML tree: what was written, and what YAML would have made of it."""

from __future__ import annotations

import itertools
import re
import time
from typing import Any

import pytest
import yaml

from scopemap.yamltree import (
    MAX_DEPTH,
    Map,
    Scalar,
    Seq,
    TreeError,
    _describe,
    read_tree,
    reads_as,
)


def problems_of(text: str) -> list[str]:
    with pytest.raises(TreeError) as caught:
        read_tree(text)
    return caught.value.problems


def test_a_tree_keeps_how_each_value_was_written() -> None:
    tree = read_tree(
        "plain: word\n"
        "single: 'word'\n"
        'double: "wo\\x72d"\n'
        "literal: |-\n  word\n"
        "folded: >-\n  word\n"
        "number: 010\n"
        "empty:\n"
        "list: [a, 'b']\n"
        '"quoted key": { inner: 1 }\n'
    )
    assert isinstance(tree, Map)
    assert tree.line == 1
    written = {key.text: value for key, value in tree.entries}
    assert written["plain"] == Scalar("word", True, 1)
    assert written["single"] == Scalar("word", False, 2)
    assert written["double"] == Scalar("word", False, 3)
    assert written["literal"] == Scalar("word", False, 4)
    assert written["folded"] == Scalar("word", False, 6)
    # A number is kept as the text it was, not as the eight that YAML 1.1 reads.
    assert written["number"] == Scalar("010", True, 8)
    assert written["empty"] == Scalar("", True, 9)
    assert written["list"] == Seq((Scalar("a", True, 10), Scalar("b", False, 10)), 10)
    inner = written["quoted key"]
    assert isinstance(inner, Map)
    assert inner.get("inner") == Scalar("1", True, 11)
    assert inner.get("absent") is None
    assert [key.plain for key, _ in tree.entries] == [True] * 8 + [False]


@pytest.mark.parametrize("text", ["", "\n\n", "# only a comment\n", "  \n# a\n\n# b\n"])
def test_a_file_with_nothing_in_it(text: str) -> None:
    assert read_tree(text) is None


def test_a_document_that_is_marked_and_empty_is_an_empty_value() -> None:
    for text in ("---\n", "--- \n...\n"):
        tree = read_tree(text)
        assert isinstance(tree, Scalar)
        assert (tree.text, tree.plain) == ("", True)


def test_one_document_may_have_its_markers_and_a_directive() -> None:
    for text in ("---\na: 1\n", "a: 1\n...\n", "%YAML 1.1\n---\na: 1\n", "# first\n---\na: 1\n"):
        tree = read_tree(text)
        assert isinstance(tree, Map)
        assert tree.get("a") == Scalar("1", True, text.count("\n", 0, text.index("a:")) + 1)


def test_a_scalar_or_a_list_at_the_top() -> None:
    assert read_tree("just words") == Scalar("just words", True, 1)
    assert read_tree("- a\n- b\n") == Seq((Scalar("a", True, 1), Scalar("b", True, 2)), 1)


@pytest.mark.parametrize(
    ("text", "problems"),
    [
        ("a: &x 1\n", ["line 1: an anchor (&x) is not allowed"]),
        ("a: &x [1]\n", ["line 1: an anchor (&x) is not allowed"]),
        ("&x a: 1\n", ["line 1: an anchor (&x) is not allowed"]),
        (
            "a: &x {b: 1}\nc: *x\n",
            ["line 1: an anchor (&x) is not allowed", "line 2: an alias (*x) is not allowed"],
        ),
        ("a: *nowhere\n", ["line 1: an alias (*nowhere) is not allowed"]),
        ("a: !!str 1\n", ["line 1: a tag (tag:yaml.org,2002:str) is not allowed"]),
        ("a: !!int '1'\n", ["line 1: a tag (tag:yaml.org,2002:int) is not allowed"]),
        ("a: !local 1\n", ["line 1: a tag (!local) is not allowed"]),
        ("a: ! 1\n", ["line 1: a tag (!) is not allowed"]),
        ("a: !!seq []\n", ["line 1: a tag (tag:yaml.org,2002:seq) is not allowed"]),
        ("!!map {a: 1}\n", ["line 1: a tag (tag:yaml.org,2002:map) is not allowed"]),
        (
            "a: !<tag:example.org,2026:x> 1\n",
            ["line 1: a tag (tag:example.org,2026:x) is not allowed"],
        ),
        ("a: 1\n---\nb: 2\n", ["the file holds 2 YAML documents; only one is allowed"]),
        ("a: 1\n---\n---\n", ["the file holds 3 YAML documents; only one is allowed"]),
        ("a: 1\nb: 2\na: 3\n", ["line 3: key 'a' is already given on line 1"]),
        ("a: 1\n'a': 3\n", ["line 2: key 'a' is already given on line 1"]),
        ("{a: 1, a: 2, a: 3}\n", ["line 1: key 'a' is already given on line 1"] * 2),
        ("a:\n  <<: {b: 1}\n", ["line 2: a merge key (<<) is not allowed"]),
        ("? [a, b]\n: 1\n", ["line 1: a key must be one word or one quoted string"]),
        ("? {a: 1}\n: 1\n", ["line 1: a key must be one word or one quoted string"]),
    ],
)
def test_yaml_that_is_not_allowed(text: str, problems: list[str]) -> None:
    assert problems_of(text) == problems


def test_a_quoted_merge_sign_is_an_ordinary_key() -> None:
    tree = read_tree("a:\n  '<<': 1\n")
    assert isinstance(tree, Map)
    inner = tree.get("a")
    assert isinstance(inner, Map)
    assert inner.get("<<") == Scalar("1", True, 2)


@pytest.mark.parametrize(
    "text",
    [
        "a: [1, 2\n",
        "a: 'unclosed\n",
        "a: b: c\n",
        "\ta: 1\n",
        "a: 1\n b: 2\n",
        "a: \x07\n",
        "{a: 1}}\n",
        "a: *.example.com\n",
        "- a\nb: 1\n",
        "%YAML 2.0\n---\na: 1\n",
    ],
)
def test_text_that_is_not_yaml(text: str) -> None:
    (problem,) = problems_of(text)
    assert problem.startswith("not valid YAML: ")
    assert "\n" not in problem


def test_a_syntax_error_does_not_quote_the_line_it_is_on() -> None:
    text = "request:\n  headers:\n    X-Token: 'placeholder-value-for-the-test\n"
    (problem,) = problems_of(text)
    assert problem.startswith("not valid YAML: line ")
    assert "placeholder" not in problem
    assert "X-Token" not in problem
    # PyYAML's own message does show it, which is why it is not passed on.
    with pytest.raises(yaml.YAMLError, match="placeholder"):
        yaml.safe_load(text)


@pytest.mark.parametrize(
    ("char", "code"),
    [("\x85", "U+0085"), ("\N{LINE SEPARATOR}", "U+2028"), ("\N{PARAGRAPH SEPARATOR}", "U+2029")],
)
def test_a_line_break_that_only_yaml_1_1_knows_is_refused(char: str, code: str) -> None:
    # To PyYAML, a YAML 1.1 reader, the entry after the comment is a line of
    # its own. To a YAML 1.2 reader it is the rest of the comment.
    text = f"include:\n  - example.com\n  # a note{char}  - example.net\n"
    assert yaml.safe_load(text) == {"include": ["example.com", "example.net"]}
    assert problems_of(text) == [
        f"line 3: the character {code} ends a line in YAML 1.1 and not in YAML 1.2, so the "
        "file could be read in two ways; remove it"
    ]
    for elsewhere in (f"a: 'b{char}c'\n", f"a: b # c{char}\n", f"{char}a: b\n", f"a: b{char}"):
        (problem,) = problems_of(elsewhere)
        assert f"line 1: the character {code} ends a line in YAML 1.1" in problem
    # Written as an escape it is the same character to every reader.
    escaped = {"\x85": "\\N", "\N{LINE SEPARATOR}": "\\L", "\N{PARAGRAPH SEPARATOR}": "\\P"}[char]
    assert read_tree(f'a: "b{escaped}c"\n') == Map(
        ((Scalar("a", True, 1), Scalar(f"b{char}c", False, 1)),), 1
    )


def test_an_error_without_a_position_is_named_and_nothing_more() -> None:
    assert _describe(yaml.YAMLError("placeholder-value")) == "YAMLError"
    assert _describe(yaml.MarkedYAMLError(problem=None, note="placeholder")) == "MarkedYAMLError"


def test_deep_nesting_is_not_read_to_the_end() -> None:
    depth = MAX_DEPTH
    deepest = read_tree("[" * depth + "]" * depth)
    for _ in range(depth - 1):
        assert isinstance(deepest, Seq)
        (deepest,) = deepest.items
    assert deepest == Seq((), 1)
    assert problems_of("[" * (depth + 1) + "]" * (depth + 1)) == [
        "line 1: nested deeper than a scope file ever is"
    ]
    mappings = "".join(f"{'  ' * level}a:\n" for level in range(depth + 1))
    assert problems_of(mappings) == [f"line {depth + 1}: nested deeper than a scope file ever is"]
    # The YAML scanner takes longer for every level it is inside of. A megabyte
    # of opening brackets would keep it busy for hours; it is never shown them.
    started = time.perf_counter()
    for text in ("[" * 1_000_000, "{a: " * 250_000, "- " * 500_000):
        assert problems_of(text) == ["line 1: nested deeper than a scope file ever is"]
    assert time.perf_counter() - started < 5


# What YAML reads an unquoted word as -------------------------------------------

# The core schema of YAML 1.2, as section 10.3.2 of the specification gives it.
YAML_1_2_CORE = [
    ("a null", re.compile(r"null|Null|NULL|~|")),
    ("a boolean", re.compile(r"true|True|TRUE|false|False|FALSE")),
    ("a number", re.compile(r"[-+]?[0-9]+")),
    ("a number", re.compile(r"0o[0-7]+")),
    ("a number", re.compile(r"0x[0-9a-fA-F]+")),
    ("a number", re.compile(r"[-+]?(\.[0-9]+|[0-9]+(\.[0-9]*)?)([eE][-+]?[0-9]+)?")),
    ("a number", re.compile(r"[-+]?(\.inf|\.Inf|\.INF)")),
    ("a number", re.compile(r"\.nan|\.NaN|\.NAN")),
]
# The stubs leave resolve() untyped.
PYYAML: Any = yaml.resolver.Resolver()
PYYAML_KINDS = {
    "tag:yaml.org,2002:null": "a null",
    "tag:yaml.org,2002:bool": "a boolean",
    "tag:yaml.org,2002:int": "a number",
    "tag:yaml.org,2002:float": "a number",
    "tag:yaml.org,2002:timestamp": "a date",
    "tag:yaml.org,2002:merge": "a sign of its own",
    "tag:yaml.org,2002:value": "a sign of its own",
    "tag:yaml.org,2002:str": None,
}


def yaml_1_1(word: str) -> str | None:
    """What PyYAML, a YAML 1.1 reader, resolves an unquoted word to."""
    tag = PYYAML.resolve(yaml.ScalarNode, word, (True, False))
    return PYYAML_KINDS[tag]


def yaml_1_2(word: str) -> str | None:
    """What the core schema of the YAML 1.2 specification resolves an unquoted word to."""
    for kind, pattern in YAML_1_2_CORE:
        if pattern.fullmatch(word):
            return kind
    return None


WORDS_WITH_A_MEANING = [
    *("yes", "Yes", "YES", "no", "No", "NO", "on", "On", "ON", "off", "Off", "OFF"),
    *("true", "True", "TRUE", "false", "False", "FALSE", "y", "Y", "n", "N"),
    *("null", "Null", "NULL", "~", "=", "<<"),
    *(".inf", ".Inf", ".INF", "-.inf", "+.inf", ".nan", ".NaN", ".NAN"),
    *("0b101", "0b_1", "0o17", "017", "0x1F", "0x_f", "1_000", "1_000.5"),
    *("190:20:30", "190:20:30.15", "1:30", "6.02e+23", "1E3", "1e3", "1.e3", ".5e-3"),
    *("12e03", "-0.0", "+12", "2026-01-01", "2026-01-01T10:20:30Z"),
    *("2001-12-14t21:59:43.10-05:00", "2001-12-14 21:59:43.10 -5", "2001-12-15 2:59:43.10"),
]


def candidates() -> list[str]:
    """Every word of up to four characters from the alphabet numbers and dates are made of."""
    alphabet = "019+-.:_eExobT "
    words = {
        "".join(letters)
        for size in range(5)
        for letters in itertools.product(alphabet, repeat=size)
    }
    return sorted(words | set(WORDS_WITH_A_MEANING))


def test_whatever_either_yaml_version_reads_as_something_else_is_caught() -> None:
    words = candidates()
    assert len(words) > 50_000
    quoted_for_nothing: set[str] = set()
    for word in words:
        ours = reads_as(word)
        theirs = {yaml_1_1(word), yaml_1_2(word)} - {None}
        if theirs:
            # Not a string to one of them: it has to be caught, and named as one of the things
            # they take it for.
            assert ours in theirs, word
        elif ours is not None:
            quoted_for_nothing.add(word)
    # What this reader asks to have quoted although PyYAML and the YAML 1.2
    # core schema both read it as a string: the YAML 1.1 type list goes further
    # than PyYAML does (y and n are booleans there), and other YAML 1.1 readers
    # are looser about numbers and dates.
    assert {"y", "Y", "n", "N"} <= quoted_for_nothing
    assert all(reads_as(word) in {"a boolean", "a number", "a date"} for word in quoted_for_nothing)
    numbers = {word for word in quoted_for_nothing if reads_as(word) == "a number"}
    assert numbers
    assert all(re.search(r"[0-9]", word) or "nan" in word.lower() for word in numbers)


@pytest.mark.parametrize(
    "word",
    [
        "a",
        "word",
        "two words",
        "example.com",
        "192.0.2.7",
        "192.0.2.0/28",
        "2001:db8::1",
        "::1",
        "v1",
        "1.2.3",
        "1a",
        "a1",
        "e5",
        "1e",
        "0x",
        "0b",
        "0o",
        "0o8",
        "_1",
        "-",
        "+",
        ".",
        "..",
        "--",
        "-a",
        "1-2",
        "12:60",
        "1:2:x",
        "2026-01",
        "2026-Q1",
        "NaN",
        "inf",
        "nil",
        "None",
        "truthy",
        "yess",
        "nope",
        "Nul",
        "<",
        "<<<",
        "==",
        "x=1",
        "0x1g",
        "1__a",
        "#",
        "caf\xe9",
    ],
)
def test_words_that_every_yaml_version_reads_as_a_string(word: str) -> None:
    assert reads_as(word) is None
    assert yaml_1_1(word) is None
    assert yaml_1_2(word) is None
