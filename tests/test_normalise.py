"""Token-level normalisation and the relocatable body hash.

These properties are load-bearing for the fingerprint study: the proposed
contract hashes a normalised function body, so the hash must survive exactly
the edits the study classifies as non-fixing, and must not survive a fix.
"""

from __future__ import annotations

import pytest

from src.analysis.ir import body_hash, canonical_digest
from src.analysis.normalise import normalise_source, source_tokens

PY_BASE = "def f(x):\n    y = x + 1\n    return y\n"
JS_BASE = "function f(x) {\n  const y = x + 1;\n  return y;\n}\n"


def py_hash(code: str) -> str:
    return body_hash(code, "python")


def js_hash(code: str) -> str:
    return body_hash(code, "javascript")


# -- invariance under non-fixing edits -------------------------------------

def test_blank_lines_do_not_change_the_hash():
    assert py_hash(PY_BASE) == py_hash("def f(x):\n\n    y = x + 1\n\n    return y\n")


def test_comments_do_not_change_the_hash():
    assert py_hash(PY_BASE) == py_hash(
        "def f(x):\n    # explanatory comment\n    y = x + 1\n    return y\n"
    )


def test_intra_line_spacing_does_not_change_the_hash():
    # This is what a formatter run (black, prettier) changes.
    assert py_hash(PY_BASE) == py_hash("def f(x):\n    y=x+1\n    return y\n")


def test_js_block_and_line_comments_do_not_change_the_hash():
    assert js_hash(JS_BASE) == js_hash(
        "function f(x) {\n  /* block */\n  const y = x + 1; // trailing\n"
        "  return y;\n}\n"
    )


def test_js_reformatting_does_not_change_the_hash():
    assert js_hash(JS_BASE) == js_hash(
        "function f(x){const y=x+1;return y;}\n"
    )


# -- sensitivity to real changes -------------------------------------------

def test_changed_operand_changes_the_hash():
    assert py_hash(PY_BASE) != py_hash("def f(x):\n    y = x + 2\n    return y\n")


def test_renamed_local_changes_the_hash():
    assert py_hash(PY_BASE) != py_hash("def f(x):\n    z = x + 1\n    return z\n")


def test_the_sql_fix_is_visible_to_the_hash():
    concatenated = 'def q(cur, uid):\n    cur.execute("SELECT * FROM t WHERE id = " + uid)\n'
    parameterised = 'def q(cur, uid):\n    cur.execute("SELECT * FROM t WHERE id = ?", (uid,))\n'
    assert py_hash(concatenated) != py_hash(parameterised)


def test_string_literal_content_is_preserved():
    # Literals must survive normalisation: a changed query string is a change.
    assert py_hash('q = "SELECT a"\n') != py_hash('q = "SELECT b"\n')


# -- quote-style invariance ------------------------------------------------
#
# Regression: black rewrites 'x' to "x" and prettier does the same. The
# delimiter leaked into the hash, so the proposed contract churned on a pure
# reformat -- the exact edit it exists to survive. Found by the T3 cell of the
# fpstudy selftest, which the original unit tests missed because they all
# used double quotes.

def test_python_quote_style_does_not_change_the_hash():
    assert py_hash("x = 'a'\n") == py_hash('x = "a"\n')


def test_js_quote_style_does_not_change_the_hash():
    assert js_hash("const x = 'a';\n") == js_hash('const x = "a";\n')


def test_triple_quote_style_does_not_change_the_hash():
    assert py_hash("d = '''doc'''\n") == py_hash('d = """doc"""\n')


def test_literal_prefix_is_still_significant():
    # An f-string interpolates; a plain string does not. They must differ.
    assert py_hash('x = f"a{b}"\n') != py_hash('x = "a{b}"\n')


def test_quote_style_change_does_not_hide_a_content_change():
    assert py_hash("q = 'SELECT a'\n") != py_hash('q = "SELECT b"\n')


def test_canonical_literal_preserves_prefix_and_bare_delimiters():
    from src.analysis.normalise import canonical_literal

    assert canonical_literal('r"abc"') == 'r"abc"'
    assert canonical_literal("R'abc'") == 'r"abc"'
    assert canonical_literal("f'") == 'f"'
    assert canonical_literal("'") == '"'
    assert canonical_literal("b'data'") == 'b"data"'
    # Not a literal at all: returned unchanged.
    assert canonical_literal("execute") == "execute"


# -- tokeniser behaviour ---------------------------------------------------

def test_python_tokeniser_drops_comments_and_layout():
    tokens = source_tokens("x = 1  # note\n", "python")
    assert "#" not in " ".join(tokens)
    assert tokens == ["x", "=", "1"]


def test_indented_region_still_tokenises():
    # A function body extracted from a class body arrives already indented.
    tokens = source_tokens("    def m(self):\n        return 1\n", "python")
    assert "def" in tokens and "return" in tokens


def test_unparseable_python_falls_back_without_raising():
    tokens = source_tokens("def broken(:\n", "python")
    assert tokens, "fallback must still produce tokens"


def test_unknown_language_falls_back_to_whitespace_split():
    assert source_tokens("a  b\tc", "cobol") == ["a", "b", "c"]


def test_normalise_is_idempotent():
    once = normalise_source(PY_BASE, "python")
    assert normalise_source(once, "python") == once


# -- canonical digest ------------------------------------------------------

def test_canonical_digest_ignores_key_order():
    assert canonical_digest({"a": 1, "b": 2}) == canonical_digest({"b": 2, "a": 1})


def test_canonical_digest_distinguishes_values():
    assert canonical_digest({"a": 1}) != canonical_digest({"a": 2})


class TestFormatterLeaksFoundOnTheCorpus:
    """Two normalisation leaks the real corpus exposed that the fixtures missed.

    Both made the proposed contract churn under T3 -- the one transformation
    normalisation exists to survive -- so both were inflating the repair's
    measured churn rather than telling us anything about the scheme.
    """

    def test_docstring_reindentation_does_not_change_the_hash(self):
        """black re-indents a docstring's interior when a function moves."""
        shallow = (
            'def f(p):\n'
            '    """\n'
            '    Writes `content` to `p`.\n'
            '    """\n'
            '    return open(p)\n'
        )
        deep = (
            'def f(p):\n'
            '    """\n'
            '            Writes `content` to `p`.\n'
            '        """\n'
            '    return open(p)\n'
        )
        assert normalise_source(shallow, "python") == normalise_source(deep, "python")

    def test_a_changed_docstring_word_is_still_visible(self):
        """Indentation is presentation; the words are content."""
        one = 'def f():\n    """Writes the file."""\n    return 1\n'
        two = 'def f():\n    """Deletes the file."""\n    return 1\n'
        assert normalise_source(one, "python") != normalise_source(two, "python")

    def test_single_quoted_leading_whitespace_is_preserved(self):
        """Only triple-quoted interiors are canonicalised."""
        one = "x = '  padded'\n"
        two = "x = 'padded'\n"
        assert normalise_source(one, "python") != normalise_source(two, "python")

    def test_js_semicolon_insertion_does_not_change_the_hash(self):
        """prettier's default `semi: true` writes ASI semicolons in."""
        without = "const a = 1\nconst b = f(a)\n"
        with_semis = "const a = 1;\nconst b = f(a);\n"
        assert normalise_source(without, "javascript") == normalise_source(
            with_semis, "javascript"
        )

    def test_js_object_key_quoting_does_not_change_the_hash(self):
        """prettier's `quoteProps: "as-needed"` removes unneeded key quotes.

        This one is why canonicalising each delimiter was not enough: the
        *number* of delimiter leaves changes.
        """
        quoted = 'const o = {"alpha": 1, "beta": 2}\n'
        bare = "const o = {alpha: 1, beta: 2}\n"
        assert normalise_source(quoted, "javascript") == normalise_source(
            bare, "javascript"
        )

    def test_js_quote_style_does_not_change_the_hash(self):
        assert normalise_source("f('x')\n", "javascript") == normalise_source(
            'f("x")\n', "javascript"
        )

    def test_a_changed_js_string_is_still_visible(self):
        assert normalise_source('q("SELECT a")\n', "javascript") != normalise_source(
            'q("SELECT b")\n', "javascript"
        )

    def test_trailing_comma_does_not_change_the_hash(self):
        """black's magic trailing comma and prettier's `trailingComma: all`."""
        flat = "f(a, b)\n"
        exploded = "f(\n    a,\n    b,\n)\n"
        assert normalise_source(flat, "python") == normalise_source(
            exploded, "python"
        )

    def test_trailing_comma_drop_does_not_change_arity(self):
        """Only a comma before a closer is dropped, never a separator."""
        assert normalise_source("f(a, b)\n", "python") != normalise_source(
            "f(a)\n", "python"
        )
        assert source_tokens("f(a, b)\n", "python").count(",") == 1

    def test_js_trailing_comma_does_not_change_the_hash(self):
        assert normalise_source("f(a, b)\n", "javascript") == normalise_source(
            "f(\n  a,\n  b,\n)\n", "javascript"
        )

    def test_arrow_parameter_parens_do_not_change_the_hash(self):
        """prettier rewrites `x => x` as `(x) => x`."""
        assert normalise_source("const g = x => x + 1\n", "javascript") == (
            normalise_source("const g = (x) => x + 1\n", "javascript")
        )

    def test_grouping_parens_are_still_significant(self):
        """Only parameter-list parens are dropped; grouping must survive."""
        assert normalise_source("y = (a + b) * c\n", "javascript") != (
            normalise_source("y = a + b * c\n", "javascript")
        )


class TestStructuralDigest:
    """``body_hash`` is parse-shaped, so formatting cannot reach it.

    The flat token stream survived whitespace, comments and quote style, but
    not parenthesis changes: formatters add and remove them freely, and parens
    cannot be dropped from a flat stream without losing grouping. In a parse
    tree the grouping is carried by nesting, so the wrapper can go. Measured
    on the corpus, parenthesis churn was the dominant residual under T3.
    """

    FORMATTING_ONLY = [
        (
            "python trailing comma and redundant parens",
            "def f():\n    return (\n        g(\n            a,\n            b,\n        )\n    )\n",
            "def f():\n    return g(a, b)\n",
            "python",
        ),
        (
            "python docstring re-indent",
            'def f():\n    """\n        Doc.\n    """\n    return 1\n',
            'def f():\n    """\n    Doc.\n    """\n    return 1\n',
            "python",
        ),
        ("python quote style", "def f():\n    return 'x'\n", 'def f():\n    return "x"\n', "python"),
        ("python comment", "def f():\n    # note\n    return 1\n", "def f():\n    return 1\n", "python"),
        (
            "js arrow parens, semicolon, quotes, trailing comma",
            'const g = x => f("a",);\n',
            "const g = (x) => f('a')\n",
            "javascript",
        ),
        ("js redundant parens", "const y = (a) + (b);\n", "const y = a + b\n", "javascript"),
        ("ts trailing comma", "f(\n  a,\n  b,\n)\n", "f(a, b)\n", "typescript"),
    ]

    REAL_CHANGES = [
        ("python identifier", "def f():\n    return g(a)\n", "def f():\n    return g(b)\n", "python"),
        (
            "python sql string",
            'def f():\n    q = "SELECT a"\n    return q\n',
            'def f():\n    q = "SELECT b"\n    return q\n',
            "python",
        ),
        ("python arity", "def f():\n    return g(a, b)\n", "def f():\n    return g(a)\n", "python"),
        ("js grouping", "y = (a + b) * c\n", "y = a + b * c\n", "javascript"),
        ("js arity", "const g = (x, y) => f(x)\n", "const g = (x) => f(x)\n", "javascript"),
        ("js callee", "fs.readFile(p)\n", "fs.unlink(p)\n", "javascript"),
    ]

    @pytest.mark.parametrize("label,one,two,language", FORMATTING_ONLY)
    def test_formatting_only_changes_are_invisible(self, label, one, two, language):
        assert body_hash(one, language) == body_hash(two, language), label

    @pytest.mark.parametrize("label,one,two,language", REAL_CHANGES)
    def test_real_changes_are_still_visible(self, label, one, two, language):
        assert body_hash(one, language) != body_hash(two, language), label

    def test_unparseable_region_falls_back_to_tokens(self):
        """A region that will not parse alone must still yield a digest."""
        fragment = "    x = f(a)\n    return x\n"
        assert body_hash(fragment, "python")

    def test_tsx_is_parsed_rather_than_whitespace_split(self):
        """`.jsx`/`.tsx` both map to "tsx", which had no tokeniser at all."""
        assert source_tokens("const g = (x) => x + 1", "tsx") != (
            "const g = (x) => x + 1".split()
        )
        assert body_hash("const g = x => x + 1;\n", "tsx") == body_hash(
            "const g = (x) => x + 1\n", "tsx"
        )
