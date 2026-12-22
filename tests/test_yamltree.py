"""The YAML tree: what was written, and how."""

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
    is_plain_word,
    is_reserved_word,
    read_tree,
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
        "number: 010\n"
        "empty:\n"
        "list: [a, 'b']\n"
        '"quoted key": { inner: 1 }\n'
        "literal: |-\n  word\n"
        "folded: >-\n  word\n"
        'two lines: "first\n  second"\n'
        "plain lines: first\n  second\n"
    )
    assert isinstance(tree, Map)
    assert tree.line == 1
    written = {key.text: value for key, value in tree.entries}
    assert written["plain"] == Scalar("word", "plain", 1)
    assert written["single"] == Scalar("word", "quoted", 2)
    assert written["double"] == Scalar("word", "quoted", 3)
    # A number is kept as the text it was, not as the eight that YAML 1.1 reads.
    assert written["number"] == Scalar("010", "plain", 4)
    assert written["empty"] == Scalar("", "plain", 5)
    assert written["list"] == Seq((Scalar("a", "plain", 6), Scalar("b", "quoted", 6)), 6)
    inner = written["quoted key"]
    assert isinstance(inner, Map)
    assert inner.get("inner") == Scalar("1", "plain", 7)
    assert inner.get("absent") is None
    for key, style in (("literal", "block"), ("folded", "block")):
        value = written[key]
        assert isinstance(value, Scalar)
        assert (value.text, value.style, value.plain) == ("word", style, False)
    # A value that goes on over a line end is one value, and says so.
    assert written["two lines"] == Scalar("first second", "quoted", 12, one_line=False)
    assert written["plain lines"] == Scalar("first second", "plain", 14, one_line=False)
    assert [key.style for key, _ in tree.entries] == ["plain"] * 6 + ["quoted"] + ["plain"] * 4
    assert written["plain"].plain
    assert not written["single"].plain


@pytest.mark.parametrize("text", ["", "\n\n", "# only a comment\n", "  \n# a\n\n# b\n"])
def test_a_file_with_nothing_in_it(text: str) -> None:
    assert read_tree(text) is None


def test_a_document_that_is_marked_and_empty_is_an_empty_value() -> None:
    for text in ("---\n", "--- \n...\n"):
        tree = read_tree(text)
        assert isinstance(tree, Scalar)
        assert (tree.text, tree.style) == ("", "plain")


def test_one_document_may_have_its_markers_and_a_directive() -> None:
    for text in ("---\na: 1\n", "a: 1\n...\n", "%YAML 1.1\n---\na: 1\n", "# first\n---\na: 1\n"):
        tree = read_tree(text)
        assert isinstance(tree, Map)
        line = text.count("\n", 0, text.index("a:")) + 1
        assert tree.get("a") == Scalar("1", "plain", line)


def test_a_scalar_or_a_list_at_the_top() -> None:
    assert read_tree("just words") == Scalar("just words", "plain", 1)
    assert read_tree("- a\n- b\n") == Seq((Scalar("a", "plain", 1), Scalar("b", "plain", 2)), 1)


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
    assert inner.get("<<") == Scalar("1", "plain", 2)


@pytest.mark.parametrize(
    "text",
    [
        "a: [1, 2\n",
        "a: 'unclosed\n",
        "a: b: c\n",
        "\ta: 1\n",
        "a: 1\n b: 2\n",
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


@pytest.mark.parametrize(
    "text",
    [
        "a: b\t\n",
        "a: 'b'\t\n",
        "a:\tb\n",
        "a: b\t# c\n",
        "-\ta\n",
        "a: [\tb ]\n",
        "a: b\n\t\n",
        "a:\n\t- b\n",
    ],
)
def test_a_tab_between_two_tokens_is_refused(text: str) -> None:
    # Rule 26: a tab stands inside a quoted string or a comment and nowhere
    # else. PyYAML, which follows YAML 1.1, refuses the others by itself; a
    # YAML 1.2 reader would take them for white space.
    (problem,) = problems_of(text)
    assert problem.startswith("not valid YAML: line ")
    assert "found character '\\t' that cannot start any token" in problem
    assert problem.endswith("; a tab may only stand inside quotes or in a comment")


def test_a_tab_inside_quotes_or_in_a_comment_is_fine() -> None:
    tree = read_tree("a: 'b\tc' # d\te\n\"f\tg\": h #\t\n")
    assert tree == Map(
        (
            (Scalar("a", "plain", 1), Scalar("b\tc", "quoted", 1)),
            (Scalar("f\tg", "quoted", 2), Scalar("h", "plain", 2)),
        ),
        1,
    )


def test_a_syntax_error_does_not_quote_the_line_it_is_on() -> None:
    text = "request:\n  headers:\n    X-Token: 'placeholder-value-for-the-test\n"
    (problem,) = problems_of(text)
    assert problem.startswith("not valid YAML: line ")
    assert "placeholder" not in problem
    assert "X-Token" not in problem
    # PyYAML's own message does show it, which is why it is not passed on.
    with pytest.raises(yaml.YAMLError, match="placeholder"):
        yaml.safe_load(text)


def test_an_error_without_a_position_is_named_and_nothing_more() -> None:
    assert _describe(yaml.YAMLError("placeholder-value")) == "YAMLError"
    assert _describe(yaml.MarkedYAMLError(problem=None, note="placeholder")) == "MarkedYAMLError"
    reader = yaml.reader.ReaderError("name", 7, 0xFFFE, "unicode", "special characters")
    assert _describe(reader) == "position 7: special characters"


# Rule 26: where a comment may start ---------------------------------------------

TIGHT = 'a comment starts at the beginning of a line or after a space; put a space before the "#"'
BOM = "\N{ZERO WIDTH NO-BREAK SPACE}"


@pytest.mark.parametrize(
    ("text", "line"),
    [
        ('a: ["b"]# c\n', 1),
        ('a: "b"#c\n', 1),
        ("a: 'b'#c\n", 1),
        ("a: {}#c\n", 1),
        ('a: ["b",# c\n  "d"]\n', 1),
        ('a: [# c\n  "b"]\n', 1),
        ("a: {# c\n  }\n", 1),
        ('{"a":# c\n  "b"}\n', 1),
        ("'a'# c\n", 1),
        ('--- "a"#c\n', 1),
        ("a: 1\nb: 'c'# d\n", 2),
        ("a: 1\r\nb: 'c'# d\r\n", 2),
        ("a: 1\rb: 'c'# d\r", 2),
        ("# c\n\n# d\na: ['#', \"#\"]#\n", 4),
        (BOM + "a: 'b'#c\n", 1),
    ],
)
def test_a_comment_directly_after_a_value_a_bracket_or_a_comma_is_refused(
    text: str, line: int
) -> None:
    # PyYAML takes each of these for a comment. A YAML 1.2 reader does not.
    assert yaml.safe_load(text) is not None
    assert problems_of(text) == [f"line {line}: {TIGHT}"]
    # With a space in front, the same text is fine.
    assert read_tree(text.replace("#", " #")) is not None


def test_each_line_with_such_a_comment_is_named_once() -> None:
    text = "a: ['b'#c 'd'#e\n  ]\nf: 'g' # fine\nh: 'i'#j\n"
    assert problems_of(text) == [f"line 1: {TIGHT}", f"line 4: {TIGHT}"]


@pytest.mark.parametrize(
    "text",
    [
        "# c\na: b\n",
        "a: b # c\n",
        "a: b  ## c #d\n",
        "a: 'b' # c\n",
        'a: ["b", # c\n  "d"] # e\n',
        "a: [ # c\n  b ]\n",
        "a: # c\n  b\n",
        "- # c\n  a: b\n",
        "a: b\n  # c\n#d\n",
        "a: b\r# c\r",
        BOM + "# c\na: b\n",
        "--- # c\na: b\n",
        "%YAML 1.1 # c\n---\na: b\n",
        # Inside quotes a "#" is a character like any other.
        "a: 'b#c'\n",
        'a: "#b"\n',
        "'#': b\n",
        "a: 'b\n  #c'\n",
        'a: ["b#", "#"]\n',
    ],
)
def test_comments_and_hashes_that_rule_26_allows(text: str) -> None:
    assert read_tree(text) is not None


def test_a_hash_inside_an_unquoted_value_is_left_to_rule_19() -> None:
    # It is part of the value to every YAML reader, and no plain word has one.
    assert read_tree("a: b#c\n") == Map(((Scalar("a", "plain", 1), Scalar("b#c", "plain", 1)),), 1)
    assert read_tree("a#b: [c#d, e#]\n") == Map(
        (
            (
                Scalar("a#b", "plain", 1),
                Seq((Scalar("c#d", "plain", 1), Scalar("e#", "plain", 1)), 1),
            ),
        ),
        1,
    )
    assert not is_plain_word("b#c")


def test_the_line_of_a_directive_is_held_to_rule_26_as_well() -> None:
    # PyYAML does not look into the line of a directive it does not know. A
    # "#" that follows no space belongs to a parameter there, and a tab is a
    # tab outside quotes and comments.
    for text in ("%FOO x#c\n---\na: b\n", "%FOO x # c\td\n---\na: b\n", "%FOO\n--- # c\na: b\n"):
        assert isinstance(read_tree(text), Map)
    for text in ("%FOO x\ty\n---\na: b\n", "%FOO x#c\td\n---\na: b\n"):
        assert yaml.safe_load(text) == {"a": "b"}
        assert problems_of(text) == ["line 1: a tab may only stand inside quotes or in a comment"]
    # After the directives a comment is a comment again.
    assert problems_of("%FOO x#c\n---\na: 'b'#c\n") == [f"line 3: {TIGHT}"]


def test_a_megabyte_of_tabs_and_hashes_is_read_promptly() -> None:
    # The reading for rule 26 stops at every tab and every "#". However many
    # there are, it passes over the text once.
    started = time.perf_counter()
    assert read_tree("%FOO " + "#" * 1_000_000 + "\n---\na: b\n") is not None
    assert read_tree("a: b\n" + "#\n" * 500_000) is not None
    assert read_tree("a: b # " + "#\t" * 500_000) is not None
    assert read_tree("a: '" + "#\t" * 500_000 + "'\n") is not None
    assert len(problems_of("a: [\n" + "'b'#\n,\n" * 30_000 + "]\n")) == 30_000
    assert time.perf_counter() - started < 20


# Rule 25: characters that are not allowed anywhere in the file -----------------


def not_allowed(code: int) -> bool:
    control = code <= 0x1F or 0x7F <= code <= 0x9F
    return (control and code not in (0x09, 0x0A, 0x0D)) or code in (0x2028, 0x2029)


def test_rule_25_character_by_character() -> None:
    for code in [*range(0x100), 0x2027, 0x2028, 0x2029, 0x202A, 0xFEFF, 0x1F600]:
        char = chr(code)
        for text in (f"a: b # c{char}\n", f"#{char}\na: b\n", f"# c\n# d\na: b #{char}"):
            line = 3 if text.startswith("# c") else 1
            if not_allowed(code):
                assert problems_of(text) == [
                    f"line {line}: the character U+{code:04X} is not allowed anywhere in the "
                    "file, comments included"
                ], hex(code)
            else:
                assert isinstance(read_tree(text), Map), hex(code)


def test_a_line_break_that_only_yaml_1_1_knows_would_change_what_the_file_says() -> None:
    # To PyYAML, a YAML 1.1 reader, the entry after the comment is a line of
    # its own. To a YAML 1.2 reader it is the rest of the comment.
    for char in ("\x85", "\N{LINE SEPARATOR}", "\N{PARAGRAPH SEPARATOR}"):
        text = f"include:\n  - example.com\n  # a note{char}  - example.net\n"
        assert yaml.safe_load(text) == {"include": ["example.com", "example.net"]}
        (problem,) = problems_of(text)
        assert problem.startswith(f"line 3: the character U+{ord(char):04X} is not allowed")


def test_what_rule_25_leaves_alone() -> None:
    # A tab, both line ends, and a byte order mark at the very start.
    bom = "\N{ZERO WIDTH NO-BREAK SPACE}"
    for text in ("a: 'b\tc' # d\te\n", "a: b\r\n", "a: b\r", bom + "a: b\n", "# \xa0\n" + "a: b\n"):
        tree = read_tree(text)
        assert isinstance(tree, Map)
        assert [key.text for key, _ in tree.entries] == ["a"]
    # Inside quotes it is refused just the same: the rule is about the file.
    for char in ("\x00", "\x07", "\x1b", "\x7f", "\x85", "\x9f", "\N{LINE SEPARATOR}"):
        for text in (f"a: 'b{char}c'\n", f'a: "b{char}c"\n', f"a: b{char}c\n"):
            (problem,) = problems_of(text)
            assert problem.startswith(f"line 1: the character U+{ord(char):04X} is not allowed")
    # Written as an escape, a control character is in the value and not in the file.
    for escape, char in (("\\N", "\x85"), ("\\L", "\N{LINE SEPARATOR}"), ("\\a", "\x07")):
        assert read_tree(f'a: "b{escape}c"\n') == Map(
            ((Scalar("a", "plain", 1), Scalar(f"b{char}c", "quoted", 1)),), 1
        )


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


# Rule 19: what may stand without quotes -----------------------------------------

RESERVED = ["y", "n", "yes", "no", "on", "off", "true", "false", "null"]


@pytest.mark.parametrize(
    "word",
    [
        "a",
        "Z",
        "example.com",
        "api.example.org",
        "example-programme",
        "example_programme-2.v1",
        "X-Research",
        "v1",
        "a.",
        "a-",
        "a_",
        "a..b",
        "nope",
        "yess",
        "nulls",
        "none",
        "nil",
        "truthy",
        "offline",
        "online",
        "noon",
        "ya",
        "ny",
        "inf",
        "NaN",
        "x" * 300,
    ],
)
def test_plain_words(word: str) -> None:
    assert is_plain_word(word)
    assert not is_reserved_word(word)


@pytest.mark.parametrize(
    "text",
    [
        "",
        "~",
        "1",
        "123",
        "1a",
        "_a",
        "-a",
        ".a",
        "a b",
        "a,b",
        "a#b",
        "a/b",
        "a:b",
        "a=b",
        "a+b",
        "a@b",
        "\xe9",
        "caf\xe9",
        "192.0.2.1",
        "2001:db8::1",
        "*.example.com",
        "=",
        "<<",
        "0:30",
        "2026-1-1",
        "+0o7",
        "09_",
        " a",
        "a ",
        "a\tb",
        "a\n",
        "\N{FULLWIDTH LATIN SMALL LETTER A}",
    ],
)
def test_what_is_not_a_plain_word(text: str) -> None:
    assert not is_plain_word(text)
    assert not is_reserved_word(text)


def test_the_reserved_words_in_every_capitalisation() -> None:
    spellings = {
        "".join(letters)
        for word in RESERVED
        for letters in itertools.product(*((char.lower(), char.upper()) for char in word))
    }
    assert len(spellings) == 2 + 2 + 8 + 4 + 4 + 8 + 16 + 32 + 16
    for spelling in spellings:
        assert is_reserved_word(spelling)
        assert not is_plain_word(spelling)


# The core schema of YAML 1.2, as section 10.3.2 of the specification gives it.
YAML_1_2_CORE = [
    re.compile(r"null|Null|NULL|~|"),
    re.compile(r"true|True|TRUE|false|False|FALSE"),
    re.compile(r"[-+]?[0-9]+"),
    re.compile(r"0o[0-7]+"),
    re.compile(r"0x[0-9a-fA-F]+"),
    re.compile(r"[-+]?(\.[0-9]+|[0-9]+(\.[0-9]*)?)([eE][-+]?[0-9]+)?"),
    re.compile(r"[-+]?(\.inf|\.Inf|\.INF)"),
    re.compile(r"\.nan|\.NaN|\.NAN"),
]
# The stubs leave resolve() untyped.
PYYAML: Any = yaml.resolver.Resolver()


def a_string_to_every_reader(word: str) -> bool:
    """True when PyYAML (YAML 1.1) and the YAML 1.2 core schema both read a string."""
    tag = PYYAML.resolve(yaml.ScalarNode, word, (True, False))
    return tag == "tag:yaml.org,2002:str" and not any(p.fullmatch(word) for p in YAML_1_2_CORE)


def test_no_plain_word_is_anything_but_a_string_to_a_yaml_reader() -> None:
    # Every word of up to three characters from the letters of the reserved
    # words, a digit and the three signs a plain word may hold.
    alphabet = "yYnNeEsSoOfFtTrRuUaAlL0.-_"
    words = {
        "".join(letters)
        for size in range(1, 4)
        for letters in itertools.product(alphabet, repeat=size)
    }
    words |= {"true", "True", "TRUE", "false", "False", "FALSE", "null", "Null", "NULL", "tRuE"}
    assert len(words) > 18_000
    plain = [word for word in words if is_plain_word(word)]
    assert len(plain) > 14_000
    assert all(a_string_to_every_reader(word) for word in plain)
    # The other way round the rule is wider than it has to be: it also keeps
    # out words that both readers take for strings, such as "nO" or "yES".
    kept_out = [word for word in words if word[0].isalpha() and not is_plain_word(word)]
    assert any(a_string_to_every_reader(word) for word in kept_out)
    assert all(is_reserved_word(word) for word in kept_out)
