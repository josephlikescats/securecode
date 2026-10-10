"""Token-level source normalisation.

The study's T3 transformation runs a formatter (black, prettier) over a file.
If the normalised-body hash changed under reformatting, the proposed repair
would churn for the same reason the shipped contract does, and the comparison
would be meaningless. So normalisation is defined on the *token stream*, not
on text: formatting cannot alter tokens, and a genuine edit must.

Comments are dropped: editing a comment is a non-fixing edit by definition.
String and numeric literals are kept verbatim -- a SQL string changing from
concatenation to a placeholder IS the fix we need to detect.
"""

from __future__ import annotations

import io
import textwrap
import tokenize
from functools import lru_cache
from typing import Optional

_SINGLE_QUOTES = ("'", '"')
_TRIPLE_QUOTES = ("'" * 3, '"' * 3)
_CANONICAL_SINGLE = '"'
_CANONICAL_TRIPLE = '"' * 3


def canonical_literal(text: str) -> str:
    """Canonicalise a string literal's *delimiter*, keeping its content.

    A formatter rewrites quote style -- black turns 'x' into "x" -- without
    changing what the string means. If the delimiter reached the hash, the
    proposed contract would churn on a pure reformat, which is exactly the
    non-fixing edit it exists to survive.

    The content between the delimiters is left untouched: a changed query
    string is a real change and must stay visible.

    Any prefix (f, r, b) is preserved, lowercased, because it changes what the
    literal does. Bare delimiters are handled as well: on Python 3.12+ an
    f-string tokenises into FSTRING_START / MIDDLE / END, so the opening "f'"
    and the closing "'" arrive as separate tokens.
    """
    index = 0
    while index < len(text) and (text[index].isalpha() or text[index] == "_"):
        index += 1
    prefix, rest = text[:index].lower(), text[index:]
    if not rest:
        return text
    if rest in _SINGLE_QUOTES:
        return prefix + _CANONICAL_SINGLE
    if rest in _TRIPLE_QUOTES:
        return prefix + _CANONICAL_TRIPLE
    for quote in _TRIPLE_QUOTES + _SINGLE_QUOTES:
        if (
            rest.startswith(quote)
            and rest.endswith(quote)
            and len(rest) >= 2 * len(quote)
        ):
            inner = rest[len(quote) : -len(quote)]
            canonical = _CANONICAL_TRIPLE if len(quote) == 3 else _CANONICAL_SINGLE
            if len(quote) == 3:
                inner = _canonical_block_interior(inner)
            return prefix + canonical + inner + canonical
    return prefix + rest


def _canonical_block_interior(inner: str) -> str:
    """Strip per-line indentation inside a triple-quoted literal.

    black re-indents the *interior* of a docstring to match its enclosing
    scope, so moving a function or reformatting a file rewrites the literal's
    leading whitespace without changing a word of it. That reached the body
    hash and made the proposed contract churn on T3 -- the one transformation
    normalisation exists to survive. Measured on the corpus before this fix:
    T3 churned the repair on 18 of 26 evaluable cells.

    Only whitespace at line boundaries is touched. Interior words, and
    single-quoted literals (where leading whitespace is far more likely to be
    meaningful), are left exactly as they are.
    """
    lines = inner.splitlines()
    if len(lines) <= 1:
        return inner
    canonical = [line.strip() for line in lines]
    while canonical and not canonical[0]:
        canonical.pop(0)
    while canonical and not canonical[-1]:
        canonical.pop()
    return "\n".join(canonical)


#: Tokens a JavaScript formatter adds or removes at will, so their presence
#: is a formatting choice rather than a property of the code.
#:
#: * ``;`` -- JavaScript has automatic semicolon insertion, and prettier's
#:   default ``semi: true`` writes them in explicitly.
#: * quote delimiters -- prettier's default ``quoteProps: "as-needed"``
#:   *removes* quotes from object keys that do not need them, so the number
#:   of delimiter leaves changes. Canonicalising each delimiter is therefore
#:   not enough; they have to be dropped. The cost is that the literal
#:   ``"foo"`` and the identifier ``foo`` normalise alike, which is a small
#:   loss of discrimination in exchange for surviving a reformat.
_DROP_JS_TOKENS = frozenset({";", '"', "'", "`"})


_SKIP_PY = {
    tokenize.COMMENT,
    tokenize.NL,
    tokenize.NEWLINE,
    tokenize.INDENT,
    tokenize.DEDENT,
    tokenize.ENDMARKER,
    tokenize.ENCODING,
}


_CLOSERS = frozenset({")", "]", "}"})


def _drop_trailing_commas(tokens: list[str]) -> list[str]:
    """Remove a comma that sits immediately before a closing bracket.

    Both formatters control these: black's "magic trailing comma" adds one
    when it explodes a call across lines, and prettier's default
    ``trailingComma: "all"`` does the same. A trailing comma never separates
    two arguments, so dropping it cannot change arity -- unlike dropping
    commas in general, which would conflate ``f(a, b)`` with something else.

    Found on the corpus: 19 of the T3 body-hash differences were exactly this.
    """
    out: list[str] = []
    for index, token in enumerate(tokens):
        if token == ",":
            following = tokens[index + 1] if index + 1 < len(tokens) else None
            if following in _CLOSERS:
                continue
        out.append(token)
    return out


def _python_tokens(text: str) -> Optional[list[str]]:
    """Token strings for a Python region, or None if it will not tokenise."""
    for candidate in (text, textwrap.dedent(text)):
        try:
            toks = [
                canonical_literal(tok.string)
                for tok in tokenize.generate_tokens(io.StringIO(candidate).readline)
                if tok.type not in _SKIP_PY and tok.string.strip()
            ]
            return _drop_trailing_commas(toks)
        except (tokenize.TokenError, IndentationError, SyntaxError):
            continue
    return None


@lru_cache(maxsize=4)
def _ts_parser(language: str):
    """A cached tree-sitter parser, or None when the grammar is unavailable."""
    from tree_sitter import Language, Parser

    if language == "javascript":
        import tree_sitter_javascript as grammar

        return Parser(Language(grammar.language()))
    if language == "typescript":
        import tree_sitter_typescript as grammar

        return Parser(Language(grammar.language_typescript()))
    if language == "tsx":
        import tree_sitter_typescript as grammar

        return Parser(Language(grammar.language_tsx()))
    return None


def _ts_tokens(text: str, language: str) -> Optional[list[str]]:
    """Leaf tokens from a tree-sitter parse, comments dropped."""
    try:
        parser = _ts_parser(language)
    except Exception:
        return None
    if parser is None:
        return None

    data = text.encode("utf-8")
    root = parser.parse(data).root_node
    toks: list[str] = []
    stack = [root]
    # Explicit stack, in reverse, to keep left-to-right source order.
    while stack:
        node = stack.pop()
        if node.type in ("comment", "html_comment"):
            continue
        if node.child_count == 0:
            if node.type == "ERROR":
                continue
            raw = data[node.start_byte : node.end_byte].decode("utf-8", "replace")
            # prettier writes `x => x` as `(x) => x`, so the parentheses around
            # a parameter list are a formatting choice. Only these are dropped:
            # parentheses elsewhere carry grouping and must be kept.
            parent = node.parent
            if raw in ("(", ")") and parent is not None and parent.type in (
                "formal_parameters", "parameters"
            ):
                continue
            if raw.strip() and raw not in _DROP_JS_TOKENS:
                toks.append(canonical_literal(raw))
            continue
        stack.extend(reversed(node.children))
    return _drop_trailing_commas(toks)


def _fallback_tokens(text: str) -> list[str]:
    """Whitespace split, used only when no tokeniser applies."""
    return text.split()


def source_tokens(text: str, language: str) -> list[str]:
    if language == "python":
        toks = _python_tokens(text)
    elif language in ("javascript", "typescript", "tsx"):
        # tsx used to fall through to the whitespace fallback, which is not
        # formatting-invariant in any sense -- and .jsx/.tsx both map to it.
        toks = _ts_tokens(text, language)
    else:
        toks = None
    if toks is None:
        toks = _fallback_tokens(text)
    return toks


def normalise_source(text: str, language: str) -> str:
    """Formatting-invariant, comment-invariant rendering of a code region."""
    return " ".join(source_tokens(text, language))

# --------------------------------------------------------------------------
# Structural digest
# --------------------------------------------------------------------------

#: Parse-tree wrappers that exist only because someone typed a bracket.
#: Safe to drop from a *tree* rendering, unlike dropping the paren tokens from
#: a flat stream: the grouping they express is carried by the nesting that
#: remains. ``(a + b) * c`` stays distinct from ``a + b * c`` because the
#: binary nodes nest differently.
_TS_TRANSPARENT = frozenset({
    "parenthesized_expression",
    "parenthesized_type",
    # prettier rewrites `x => e` as `(x) => e`, which changes the tree shape
    # from `arrow_function(identifier)` to
    # `arrow_function(formal_parameters(identifier))`. Dropping the wrapper
    # label keeps the parameters in order and nested under their function, so
    # arity and position stay distinguishable.
    "formal_parameters",
    # TypeScript/TSX parse `(x) =>` as `required_parameter(x)` because a
    # parameter there may carry an annotation, while `x =>` is a bare
    # identifier. The wrapper is transparent; a type annotation inside it is
    # still rendered, because that is real code.
    #
    # `optional_parameter` is deliberately NOT here: `x?` differs from `x`.
    "required_parameter",
})
_TS_IGNORED = frozenset({"comment", "html_comment", ";", ",", "(", ")"})


def _python_structure(text: str) -> Optional[str]:
    """A formatting-invariant rendering of a Python region, via the AST.

    Strictly better than the token stream for this job: the AST does not
    record whitespace, comments, quote style, trailing commas, or redundant
    parentheses, so none of them can reach the digest. A formatter cannot
    change it; an edit to the code must.

    Docstrings are dropped. ``black`` re-indents their interior, and a
    docstring cannot affect a taint flow.
    """
    import ast

    for candidate in (text, textwrap.dedent(text)):
        try:
            tree = ast.parse(candidate)
        except (SyntaxError, ValueError):
            continue
        for node in ast.walk(tree):
            body = getattr(node, "body", None)
            if not isinstance(body, list) or not body:
                continue
            first = body[0]
            if (
                isinstance(first, ast.Expr)
                and isinstance(first.value, ast.Constant)
                and isinstance(first.value.value, str)
            ):
                body.pop(0)
        try:
            return ast.dump(tree, annotate_fields=False, include_attributes=False)
        except Exception:
            return None
    return None


def _ts_structure(text: str, language: str) -> Optional[str]:
    """Tree-shaped rendering for JS/TS/TSX, parenthesis wrappers removed."""
    try:
        parser = _ts_parser(language)
    except Exception:
        return None
    if parser is None:
        return None

    data = text.encode("utf-8")
    root = parser.parse(data).root_node
    parts: list[str] = []

    def emit(node) -> None:
        if node.type in _TS_IGNORED:
            return
        if node.type == "ERROR":
            return
        if node.type in _TS_TRANSPARENT:
            for child in node.named_children:
                emit(child)
            return
        if node.child_count == 0:
            raw = data[node.start_byte : node.end_byte].decode("utf-8", "replace")
            if raw.strip():
                parts.append(canonical_literal(raw))
            return
        parts.append("(" + node.type)
        for child in node.named_children:
            emit(child)
        parts.append(")")

    emit(root)
    return " ".join(parts)


def structural_source(text: str, language: str) -> Optional[str]:
    """Parse-shaped normalisation, or ``None`` when the region will not parse."""
    if language == "python":
        return _python_structure(text)
    if language in ("javascript", "typescript", "tsx"):
        return _ts_structure(text, language)
    return None
