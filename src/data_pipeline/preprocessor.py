"""Code preprocessing.

Labels and tokens come from the real analysers, not from pattern matching:

* **Vulnerability labels** come from :func:`src.analysis.engine.scan_source`
  and :func:`src.analysis.secrets.scan_secrets`. The pattern table this module
  used to carry flagged ``os.system(`` and ``subprocess.run(`` as command
  injection wherever they appeared, with no notion of whether attacker-
  controlled data reached them, and flagged ``requests.get(`` as SSRF -- so it
  labelled most well-behaved code vulnerable.
* **Tokens** come from :func:`src.analysis.normalise.source_tokens`, which
  uses the Python ``tokenize`` module or a tree-sitter grammar. The previous
  ``_tokenize`` split on whitespace and then kept only words that looked like
  identifiers, so ``query=f"..."`` collapsed to nothing.
* **Comment stripping** is :func:`src.analysis.normalise.normalise_source`.
  The previous ``_remove_comments`` located lines with ``code.index(line)`` --
  the first occurrence of that text *anywhere* in the file -- then sliced
  around it and ``break``-ed after one comment, which corrupted the source.
* **Function and class extraction** uses ``ast`` for Python and tree-sitter
  for JavaScript/TypeScript, so a nested or decorated definition is found and
  its real extent is known. The previous version matched ``def name(...):``
  textually and then guessed the body was the next 20 lines.

Only Python, JavaScript and TypeScript can be analysed. For any other
language this module reports no label rather than guessing one, and says so
in ``analysis_note`` -- an unanalysed file is not a clean file.

Nothing outside this package currently consumes ``CodePreprocessor``: it
served the ML training path that the taint-engine rebuild replaced. It is kept
and corrected rather than deleted so that a caller is not silently removed,
but it is a candidate for deletion.
"""

from __future__ import annotations

import ast
import logging
from dataclasses import dataclass, field
from pathlib import Path
from typing import Optional

from src.analysis.engine import language_for, scan_source
from src.analysis.normalise import normalise_source, source_tokens
from src.analysis.secrets import scan_secrets

logger = logging.getLogger(__name__)

#: Languages the analysers actually parse.
ANALYSABLE = ("python", "javascript", "typescript", "tsx")

#: Engine CWE to the label vocabulary this module has always published.
#: Mapping by CWE rather than by category keeps SQL injection and command
#: injection distinct, which the engine's shared "injection" category does not.
CWE_LABELS = {
    "CWE-89": "sql_injection",
    "CWE-78": "command_injection",
    "CWE-95": "code_injection",
    "CWE-94": "code_injection",
    "CWE-79": "xss",
    "CWE-22": "path_traversal",
    "CWE-502": "deserialization",
    "CWE-918": "ssrf",
    "CWE-601": "open_redirect",
    "CWE-798": "hardcoded_secret",
}

#: Preferred when a file carries several findings, so the label is stable
#: rather than dependent on scan order.
LABEL_PRIORITY = (
    "sql_injection", "command_injection", "code_injection", "deserialization",
    "path_traversal", "xss", "ssrf", "open_redirect", "hardcoded_secret",
)


@dataclass
class ProcessedCode:
    """Processed code with metadata.

    ``vulnerability_type`` is ``None`` both when nothing was found and when
    the language could not be analysed; ``analysis_note`` distinguishes them.
    """

    original_code: str
    tokens: list[str]
    language: str
    file_path: Optional[str] = None
    line_count: int = 0
    has_vulnerability: bool = False
    vulnerability_type: Optional[str] = None
    labels: list[str] = field(default_factory=list)
    analysis_note: str = ""


class CodePreprocessor:
    """Preprocesses code, using the project's analysers for every judgement."""

    #: Retained because callers map extensions to display names with it. It
    #: names languages this project cannot analyse; ``preprocess`` says so
    #: rather than treating them as Python, which the old default did.
    LANGUAGE_MAP = {
        ".py": "python", ".js": "javascript", ".ts": "typescript",
        ".jsx": "javascript", ".tsx": "typescript", ".mjs": "javascript",
        ".cjs": "javascript", ".java": "java", ".go": "go", ".rs": "rust",
        ".c": "c", ".cpp": "cpp", ".cs": "csharp", ".rb": "ruby", ".php": "php",
    }

    def __init__(self, max_length: int = 512):
        self.max_length = max_length

    # ----------------------------------------------------------------

    def preprocess(
        self,
        code: str,
        language: str = "python",
        file_path: Optional[str] = None,
    ) -> ProcessedCode:
        """Tokenise ``code`` and label it from a real scan."""
        analysable = language in ANALYSABLE
        note = "" if analysable else f"{language} is not analysed by this project"

        if analysable:
            try:
                clean = normalise_source(code, language)
            except Exception as exc:  # a parse failure must not lose the file
                logger.debug("normalise failed for %s: %s", file_path or language, exc)
                clean = code
            tokens = source_tokens(clean, language)[: self.max_length]
            labels = self._labels(code, language, file_path)
        else:
            tokens = []
            labels = []

        label = next((name for name in LABEL_PRIORITY if name in labels), None)
        return ProcessedCode(
            original_code=code,
            tokens=tokens,
            language=language,
            file_path=file_path,
            line_count=len(code.splitlines()),
            has_vulnerability=label is not None,
            vulnerability_type=label,
            labels=sorted(labels),
            analysis_note=note,
        )

    def _labels(
        self, code: str, language: str, file_path: Optional[str]
    ) -> set[str]:
        """Every label the analysers support for this file."""
        path = file_path or f"<buffer>.{language}"
        labels: set[str] = set()

        outcome = scan_source(code, path, language)
        if outcome.error:
            logger.debug("scan error for %s: %s", path, outcome.error)
        for finding in outcome.findings:
            if not finding.is_reported:
                continue  # sanitised flows are not vulnerabilities
            mapped = CWE_LABELS.get(finding.cwe)
            if mapped:
                labels.add(mapped)

        for finding in scan_secrets(code, path, language):
            if finding.is_reported:
                labels.add("hardcoded_secret")

        return labels

    # ----------------------------------------------------------------

    def extract_functions(self, code: str, language: str = "python") -> list[dict]:
        """Function definitions with their real line extents."""
        if language == "python":
            return self._python_definitions(
                code, (ast.FunctionDef, ast.AsyncFunctionDef)
            )
        if language in ("javascript", "typescript", "tsx"):
            return self._js_definitions(
                code, language,
                ("function_declaration", "method_definition", "arrow_function",
                 "function_expression", "generator_function_declaration"),
            )
        logger.debug("no parser for %s; no functions extracted", language)
        return []

    def extract_classes(self, code: str, language: str = "python") -> list[dict]:
        """Class definitions with their real line extents."""
        if language == "python":
            return self._python_definitions(code, (ast.ClassDef,))
        if language in ("javascript", "typescript", "tsx"):
            return self._js_definitions(
                code, language, ("class_declaration", "class"),
            )
        logger.debug("no parser for %s; no classes extracted", language)
        return []

    @staticmethod
    def _python_definitions(code: str, kinds: tuple) -> list[dict]:
        try:
            tree = ast.parse(code)
        except SyntaxError as exc:
            logger.debug("python parse failed: %s", exc)
            return []
        lines = code.splitlines()
        found = []
        for node in ast.walk(tree):
            if not isinstance(node, kinds):
                continue
            start = node.lineno
            end = getattr(node, "end_lineno", start) or start
            found.append({
                "name": node.name,
                "start_line": start,
                "end_line": end,
                "code": "\n".join(lines[start - 1 : end]),
            })
        found.sort(key=lambda item: item["start_line"])
        return found

    @staticmethod
    def _js_definitions(code: str, language: str, kinds: tuple) -> list[dict]:
        # Imported lazily: the grammar is optional, and a missing grammar must
        # degrade to "not extracted", never to a textual guess.
        from src.analysis.normalise import _ts_parser

        parser = _ts_parser(language)
        if parser is None:
            logger.debug("tree-sitter grammar for %s unavailable", language)
            return []
        raw = code.encode("utf-8")
        tree = parser.parse(raw)
        lines = code.splitlines()
        found = []

        def name_of(node) -> str:
            for field_name in ("name", "property"):
                child = node.child_by_field_name(field_name)
                if child is not None:
                    return raw[child.start_byte : child.end_byte].decode(
                        "utf-8", "replace"
                    )
            return "<anonymous>"

        stack = [tree.root_node]
        while stack:
            node = stack.pop()
            if node.type in kinds:
                start = node.start_point[0] + 1
                end = node.end_point[0] + 1
                found.append({
                    "name": name_of(node),
                    "start_line": start,
                    "end_line": end,
                    "code": "\n".join(lines[start - 1 : end]),
                })
            stack.extend(node.children)
        found.sort(key=lambda item: item["start_line"])
        return found

    # ----------------------------------------------------------------

    def load_and_preprocess_file(self, file_path: str) -> ProcessedCode:
        """Load a file and preprocess it."""
        path = Path(file_path)
        if not path.exists():
            raise FileNotFoundError(f"File not found: {file_path}")
        language = language_for(str(path)) or self._detect_language(path.suffix)
        code = path.read_text(encoding="utf-8", errors="replace")
        return self.preprocess(code, language, file_path=str(path))

    def _detect_language(self, extension: str) -> str:
        """Display name for an extension.

        Unknown extensions return ``"unknown"``. The previous default was
        ``"python"``, which silently handed non-Python files to a Python
        parser.
        """
        return self.LANGUAGE_MAP.get(extension.lower(), "unknown")


__all__ = ["CodePreprocessor", "ProcessedCode", "CWE_LABELS"]
