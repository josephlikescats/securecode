"""Security regression test generation.

Turns a taint-engine finding into a test that **fails while the vulnerability
is present and passes once it is closed**. That property is the whole point: a
generated test that cannot fail carries no information.

Design notes, because the previous implementation got each of these wrong:

* **The test asserts closure, not runtime behaviour.** We know the flow the
  engine found -- its rule, CWE, sink callee and tainted argument position --
  so we can re-run the engine over the file and assert that *this* flow is no
  longer reported. That is mechanically checkable and needs nothing from the
  developer. What we cannot know is how to construct the enclosing object and
  drive the sink at runtime, so we do not pretend to: a payload-driving test
  is emitted only as an explicitly skipped scaffold naming what a human must
  supply.
* **Nothing undefined is ever referenced.** The old templates called
  ``module.Class().method(...)`` and asserted ``SQLInjectionError`` -- a
  module, class, method and exception that exist nowhere in the project, so
  every generated test raised ``NameError`` before asserting anything.
* **No test asserts a property of the standard library.** The old XSS template
  called ``html.escape`` on a literal and asserted the result was escaped,
  which passes whether or not the application is vulnerable.
* **No regexes.** The old "secret scanning" template embedded four regexes and
  pointed them at a hardcoded placeholder path inside
  ``except FileNotFoundError: pass``, so it scanned nothing and always passed.
  Credential detection belongs in :mod:`src.analysis.secrets`, which works
  from the parse tree.

The generated tests are pytest modules regardless of the scanned file's
language, because the analyser is Python: a finding in a ``.js`` file is still
checked by calling the Python engine on that file.
"""

from __future__ import annotations

import ast
import logging
import os
import shutil
import subprocess
from dataclasses import dataclass, field
from datetime import datetime
from typing import Optional

from src.models.vulnerability_detector import (
    VulnerabilityCategory,
    VulnerabilityFinding,
)

logger = logging.getLogger(__name__)


#: Attack strings per CWE, used as test data and in the scaffold's docstring.
#: Data, not detection logic -- these are never matched against source text.
PAYLOADS: dict[str, list[str]] = {
    "CWE-89": ["' OR '1'='1", "'; DROP TABLE users; --", "1 UNION SELECT NULL"],
    "CWE-78": ["; id", "$(id)", "| cat /etc/passwd", "&& whoami"],
    "CWE-79": [
        "<script>alert(1)</script>",
        "<img src=x onerror=alert(1)>",
        "javascript:alert(1)",
    ],
    "CWE-22": ["../../etc/passwd", "..\\\\..\\\\windows\\\\win.ini", "/etc/shadow"],
    "CWE-95": ["__import__('os').system('id')", "1+1 and __import__('sys')"],
    "CWE-502": ["!!python/object/apply:os.system ['id']"],
    "CWE-918": ["http://169.254.169.254/latest/meta-data/", "http://localhost:22"],
    "CWE-601": ["//evil.example", "https://evil.example/login"],
}

#: Fallback payloads by OWASP category, for findings with no CWE recorded.
CATEGORY_PAYLOADS: dict[VulnerabilityCategory, str] = {
    VulnerabilityCategory.INJECTION: "CWE-89",
    VulnerabilityCategory.XSS: "CWE-79",
    VulnerabilityCategory.DESERIALIZATION: "CWE-502",
}


def payloads_for(finding: VulnerabilityFinding) -> list[str]:
    """Attack strings appropriate to this finding, or an empty list."""
    if finding.cwe_id and finding.cwe_id in PAYLOADS:
        return PAYLOADS[finding.cwe_id]
    mapped = CATEGORY_PAYLOADS.get(finding.category)
    return PAYLOADS.get(mapped, []) if mapped else []


@dataclass
class GeneratedTest:
    """A generated security test.

    ``runnable`` records whether the test can assert anything on its own. A
    test generated without a target file path is a skipped scaffold, and
    saying so here keeps a caller from reporting it as coverage.
    """

    id: str
    name: str
    description: str
    test_code: str
    vulnerability_id: str
    language: str
    created_at: datetime = field(default_factory=datetime.now)
    passes: Optional[bool] = None
    error_message: Optional[str] = None
    kind: str = "closure"
    runnable: bool = True
    skip_reason: str = ""


def _identifier(text: str, fallback: str = "finding") -> str:
    """A safe Python identifier fragment built from ``text``."""
    kept = [character if character.isalnum() else "_" for character in text.lower()]
    cleaned = "".join(kept).strip("_")
    while "__" in cleaned:
        cleaned = cleaned.replace("__", "_")
    if not cleaned or cleaned[0].isdigit():
        cleaned = f"{fallback}_{cleaned}" if cleaned else fallback
    return cleaned


def _relative(file_path: Optional[str]) -> Optional[str]:
    """A repo-relative POSIX path, so the generated test is portable."""
    if file_path is None:
        return None
    path = file_path.replace("\\", "/")
    if os.path.isabs(path):
        try:
            path = os.path.relpath(path, os.getcwd()).replace("\\", "/")
        except ValueError:  # different drive on Windows
            return path
    return path.lstrip("./") or path


class SecurityTestGenerator:
    """Generates one security regression test per finding."""

    async def generate_tests(
        self,
        findings: list[VulnerabilityFinding],
        language: str = "python",
        file_path: Optional[str] = None,
    ) -> list[GeneratedTest]:
        """One test per finding.

        ``file_path`` is the file the findings came from. Without it a closure
        test has nothing to re-scan, so the generated tests are skipped
        scaffolds that say so rather than silently passing.
        """
        tests = []
        for finding in findings:
            test = await self._generate_test(finding, language, file_path)
            if test is not None:
                tests.append(test)
        return tests

    async def _generate_test(
        self,
        finding: VulnerabilityFinding,
        language: str,
        file_path: Optional[str],
    ) -> GeneratedTest:
        slug = _identifier(
            f"{finding.cwe_id or finding.category.value}_"
            f"{finding.sink_callee or finding.category.value}_{finding.line_number}"
        )
        code = self._render(finding, language, _relative(file_path), slug)
        test = GeneratedTest(
            id=f"test_{finding.id}",
            name=f"test_{slug}",
            description=(
                f"Regression test for {finding.title} "
                f"({finding.cwe_id or finding.category.value}) at line "
                f"{finding.line_number}"
            ),
            test_code=code,
            vulnerability_id=finding.id,
            language=language,
            runnable=file_path is not None,
            skip_reason="" if file_path else "no target file path supplied",
        )
        valid, error = await self.validate_test(test)
        test.passes = None
        test.error_message = None if valid else error
        if not valid:
            # A generated test that does not parse is a defect in this
            # generator, so it is logged rather than quietly returned.
            logger.error("generated test %s is not valid Python: %s", test.name, error)
        return test

    # ----------------------------------------------------------------
    # Rendering
    # ----------------------------------------------------------------

    def _render(
        self,
        finding: VulnerabilityFinding,
        language: str,
        file_path: Optional[str],
        slug: str,
    ) -> str:
        if file_path is None:
            return self._render_scaffold(finding, slug)
        return self._render_closure(finding, language, file_path, slug)

    def _render_closure(
        self,
        finding: VulnerabilityFinding,
        language: str,
        file_path: str,
        slug: str,
    ) -> str:
        """A test that re-scans the file and asserts this flow is gone."""
        payload_block = "\n".join(
            f"    {payload!r}," for payload in payloads_for(finding)
        )
        # Match on the facts that survive a cosmetic edit. Line numbers are
        # deliberately excluded: a blank line above the sink would otherwise
        # make this test pass without anything being fixed.
        predicates = [f'finding.cwe == {(finding.cwe_id or "")!r}']
        if finding.sink_callee:
            predicates.append(f"finding.sink_callee == {finding.sink_callee!r}")
        if finding.sink_arg_index is not None:
            predicates.append(
                f"finding.sink_arg_index == {finding.sink_arg_index!r}"
            )
        if finding.rule_id:
            predicates.append(f"finding.rule_id == {finding.rule_id!r}")
        condition = "\n            and ".join(predicates)

        scaffold = self._payload_scaffold(finding, slug)
        return f'''"""Security regression test for {finding.title}.

Generated by SecurityTestGenerator from a taint-engine finding:

    rule        {finding.rule_id or "(unrecorded)"}
    cwe         {finding.cwe_id or "(unrecorded)"}
    source      {finding.source_symbol or "(unrecorded)"} at line {finding.source_line or "?"}
    sink        {finding.sink_callee or "(unrecorded)"} argument {finding.sink_arg_index if finding.sink_arg_index is not None else "?"} at line {finding.sink_line or finding.line_number}
    function    {finding.function_name or "(module scope)"}

This test FAILS while the flow is reachable and PASSES once it is closed. It
matches on rule, CWE, sink callee and argument position -- never on line
number -- so moving the code does not make it pass.
"""

import pathlib

import pytest

from src.analysis.engine import scan_file


def _repo_root() -> pathlib.Path:
    """Locate the project root by marker, not by counting directories.

    The generated test may be saved anywhere, so a fixed ``parents[n]`` walk
    would break as soon as it moved.
    """
    here = pathlib.Path(__file__).resolve()
    for parent in (here, *here.parents):
        if (parent / "pyproject.toml").exists():
            return parent
    return here.parent


TARGET = _repo_root() / {file_path!r}

#: Attack strings for this vulnerability class. Test data for the scaffold
#: below; never matched against source text.
PAYLOADS = [
{payload_block}
]


def test_{slug}_flow_is_closed():
    """The tainted flow this test was generated for is no longer reported."""
    assert TARGET.exists(), f"target file not found: {{TARGET}}"

    outcome = scan_file(str(TARGET))
    assert outcome.error is None, f"scan failed: {{outcome.error}}"

    offending = [
        finding
        for finding in outcome.findings
        if finding.is_reported
        and {condition}
    ]

    assert not offending, "unfixed flow still reported: " + "; ".join(
        f"{{finding.source_symbol}} -> {{finding.sink_callee}}"
        f" (line {{finding.sink.line}})"
        for finding in offending
    )


{scaffold}
'''

    def _payload_scaffold(self, finding: VulnerabilityFinding, slug: str) -> str:
        """An explicitly skipped runtime test naming what a human must supply.

        Skipped, never vacuous. Driving the sink needs a call expression we
        cannot infer -- the enclosing function's signature, how to build its
        receiver, and what it does on rejection are all unknown here. Emitting
        a passing test instead would be a false negative by construction.
        """
        target = finding.function_name or "(module scope)"
        return f'''@pytest.mark.skip(
    reason=(
        "Needs one line from a human: how to call "
        "{target} so the payload reaches "
        "{finding.sink_callee or 'the sink'}. The generator knows the flow but not "
        "the function's signature or how it signals rejection, so it will not "
        "guess and report a green test."
    )
)
def test_{slug}_rejects_payloads():
    """Each PAYLOADS entry should be rejected or neutralised, not executed."""
    for payload in PAYLOADS:
        raise NotImplementedError(
            f"call the vulnerable path with {{payload!r}} and assert it is "
            "rejected, escaped or parameterised"
        )'''

    def _render_scaffold(self, finding: VulnerabilityFinding, slug: str) -> str:
        """Used when no file path was supplied, so nothing can be re-scanned."""
        payload_block = "\n".join(
            f"    {payload!r}," for payload in payloads_for(finding)
        )
        return f'''"""Security regression test scaffold for {finding.title}.

No target file path was supplied with this finding, so there is nothing for a
closure test to re-scan. This module is therefore skipped rather than passing
vacuously. Re-generate with the file path to get a test that can fail.

    rule        {finding.rule_id or "(unrecorded)"}
    cwe         {finding.cwe_id or "(unrecorded)"}
    sink        {finding.sink_callee or "(unrecorded)"} at line {finding.line_number}
"""

import pytest

PAYLOADS = [
{payload_block}
]


@pytest.mark.skip(reason="no target file path was supplied with this finding")
def test_{slug}_flow_is_closed():
    """Cannot assert closure without knowing which file to scan."""
    raise NotImplementedError("re-generate this test with the target file path")
'''

    # ----------------------------------------------------------------
    # Validation
    # ----------------------------------------------------------------

    async def validate_test(self, test: GeneratedTest) -> tuple[bool, Optional[str]]:
        """Does the generated test parse?

        Generated tests are Python whatever the scanned language, so this
        parses Python. It reports what it actually checked: parsing is not
        evidence the test can run, and the previous implementation returned
        ``True`` for code referencing undefined names.
        """
        try:
            ast.parse(test.test_code)
            return True, None
        except SyntaxError as exc:
            return False, f"{exc.msg} at line {exc.lineno}"

    async def validate_javascript(
        self, source: str
    ) -> tuple[Optional[bool], Optional[str]]:
        """Syntax-check JavaScript with ``node --check`` if node is present.

        Returns ``(None, reason)`` when node is unavailable -- an unperformed
        check is reported as unperformed, not as a pass.
        """
        node = shutil.which("node")
        if node is None:
            return None, "node not installed; JavaScript syntax not checked"
        try:
            completed = subprocess.run(
                [node, "--check", "-"],
                input=source,
                capture_output=True,
                text=True,
                timeout=20,
            )
        except (OSError, subprocess.SubprocessError) as exc:
            return None, f"node --check failed to run: {exc}"
        if completed.returncode == 0:
            return True, None
        return False, (completed.stderr or "").strip()[:400]


__all__ = ["GeneratedTest", "SecurityTestGenerator", "PAYLOADS", "payloads_for"]
