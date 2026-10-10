"""Tests for generated security tests and credential detection.

The property that matters is the one the previous implementation did not have:
a generated test must **fail while the vulnerability is present and pass once
it is fixed**. It is checked here by actually running the generated test, not
by parsing it -- the old ``validate_test`` returned ``True`` for code that
raised ``NameError`` on its first line, so parsing proves nothing.
"""

from __future__ import annotations

import shutil
import subprocess
import sys
from pathlib import Path

import pytest

from src.models.secret_detector import SecretDetector, redact
from src.models.test_generator import (
    PAYLOADS,
    GeneratedTest,
    SecurityTestGenerator,
    payloads_for,
)
from src.models.vulnerability_detector import (
    VulnerabilityCategory,
    VulnerabilityDetector,
    VulnerabilityFinding,
    VulnerabilitySeverity,
)

REPO_ROOT = Path(__file__).resolve().parents[1]

VULNERABLE = '''import sqlite3


def get_user(request, conn):
    uid = request.args.get("id")
    query = "SELECT * FROM users WHERE id = " + uid
    return conn.cursor().execute(query)
'''

FIXED = '''import sqlite3


def get_user(request, conn):
    uid = request.args.get("id")
    query = "SELECT * FROM users WHERE id = ?"
    return conn.cursor().execute(query, (uid,))
'''

# Same flow, cosmetically moved: the sink's line number changes, the flow
# does not. A generated test keyed on line numbers would wrongly pass here.
COSMETIC = '''import sqlite3


def get_user(request, conn):
    uid = request.args.get("id")

    # fetch the row for this user
    query = "SELECT * FROM users WHERE id = " + uid

    return conn.cursor().execute(query)
'''


async def _generate_for(source: str, target: Path) -> GeneratedTest:
    target.write_text(source, encoding="utf-8")
    relative = target.relative_to(REPO_ROOT).as_posix()
    findings = await VulnerabilityDetector().detect(
        source, "python", file_path=relative
    )
    assert findings, "fixture should produce a finding"
    tests = await SecurityTestGenerator().generate_tests(
        findings, "python", file_path=relative
    )
    return tests[0]


def _run_pytest(path: Path) -> subprocess.CompletedProcess:
    return subprocess.run(
        [sys.executable, "-m", "pytest", str(path), "-q", "-p", "no:cacheprovider"],
        cwd=REPO_ROOT, capture_output=True, text=True, timeout=180,
    )


@pytest.fixture
def workspace(tmp_path_factory):
    """A directory inside the repo, so the generated test can import ``src``."""
    base = REPO_ROOT / "tests" / "_generated_tmp"
    base.mkdir(exist_ok=True)
    yield base
    shutil.rmtree(base, ignore_errors=True)


class TestGeneratedTestBehaviour:
    """The generated test must be able to fail, and must fail for the right reason."""

    @pytest.mark.asyncio
    async def test_fails_while_vulnerable_and_passes_once_fixed(self, workspace):
        target = workspace / "subject.py"
        generated = await _generate_for(VULNERABLE, target)

        test_file = workspace / "test_generated_closure.py"
        test_file.write_text(generated.test_code, encoding="utf-8")

        vulnerable_run = _run_pytest(test_file)
        assert vulnerable_run.returncode != 0, (
            "generated test passed against vulnerable code:\n" + vulnerable_run.stdout
        )
        assert "unfixed flow still reported" in vulnerable_run.stdout

        # Same generated test, genuinely fixed subject.
        target.write_text(FIXED, encoding="utf-8")
        fixed_run = _run_pytest(test_file)
        assert fixed_run.returncode == 0, (
            "generated test failed against fixed code:\n" + fixed_run.stdout
        )

    @pytest.mark.asyncio
    async def test_a_cosmetic_edit_does_not_make_it_pass(self, workspace):
        """The test keys on the flow, never on the line number."""
        target = workspace / "subject.py"
        generated = await _generate_for(VULNERABLE, target)
        test_file = workspace / "test_generated_cosmetic.py"
        test_file.write_text(generated.test_code, encoding="utf-8")

        target.write_text(COSMETIC, encoding="utf-8")
        run = _run_pytest(test_file)
        assert run.returncode != 0, (
            "a blank line and a comment made the security test pass:\n" + run.stdout
        )

    @pytest.mark.asyncio
    async def test_generated_code_references_nothing_undefined(self, workspace):
        """Regression guard for the placeholder templates.

        The previous generator emitted ``module.Class().method(...)`` and
        ``assertRaises(SQLInjectionError)`` -- none of which exist anywhere in
        the project, so every generated test raised ``NameError``.
        """
        target = workspace / "subject.py"
        generated = await _generate_for(VULNERABLE, target)
        code = generated.test_code

        for ghost in (
            "module.Class", "self.target.method", "SQLInjectionError",
            "XSSError", "SecretFoundError", "DeserializationError",
        ):
            assert ghost not in code, f"generated test references undefined {ghost}"

    @pytest.mark.asyncio
    async def test_real_flow_facts_reach_the_test(self, workspace):
        """The finding's actual sink and rule are used, not a placeholder."""
        target = workspace / "subject.py"
        generated = await _generate_for(VULNERABLE, target)
        assert "conn.cursor.execute" in generated.test_code
        assert "py-sqli" in generated.test_code
        assert "CWE-89" in generated.test_code

    @pytest.mark.asyncio
    async def test_without_a_path_the_test_is_skipped_not_vacuous(self):
        """No file to re-scan means an honest skip, never a green test."""
        finding = VulnerabilityFinding(
            id="f1", category=VulnerabilityCategory.INJECTION,
            severity=VulnerabilitySeverity.HIGH, title="SQL Injection",
            description="d", code_snippet="q = 'SELECT ' + uid",
            line_number=3, cwe_id="CWE-89",
        )
        tests = await SecurityTestGenerator().generate_tests([finding], "python")
        assert len(tests) == 1
        assert tests[0].runnable is False
        assert tests[0].skip_reason
        assert "pytest.mark.skip" in tests[0].test_code

    @pytest.mark.asyncio
    async def test_generated_code_always_parses(self, workspace):
        """Every category we have payloads for must render valid Python."""
        generator = SecurityTestGenerator()
        for category in VulnerabilityCategory:
            finding = VulnerabilityFinding(
                id=f"f_{category.value}", category=category,
                severity=VulnerabilitySeverity.HIGH, title=f"{category.value} issue",
                description="d", code_snippet="x = 1", line_number=2,
                cwe_id=None,
            )
            tests = await generator.generate_tests(
                [finding], "python", file_path="samples/does_not_matter.py"
            )
            valid, error = await generator.validate_test(tests[0])
            assert valid, f"{category.value}: {error}"
            assert tests[0].error_message is None


class TestPayloads:
    def test_payload_table_covers_the_engine_cwes(self):
        """Payloads exist for the CWEs the taint engine has rules for."""
        for cwe in ("CWE-22", "CWE-78", "CWE-79", "CWE-89", "CWE-95", "CWE-502"):
            assert PAYLOADS.get(cwe), f"no payloads for {cwe}"

    def test_unknown_cwe_yields_no_payloads_rather_than_wrong_ones(self):
        finding = VulnerabilityFinding(
            id="f", category=VulnerabilityCategory.LOGGING,
            severity=VulnerabilitySeverity.LOW, title="t", description="d",
            code_snippet="", line_number=1, cwe_id="CWE-532",
        )
        assert payloads_for(finding) == []


class TestSecretDetectorAdapter:
    """The adapter must not reintroduce what the regex version got wrong."""

    @pytest.mark.asyncio
    async def test_detects_a_high_entropy_assignment(self):
        code = 'API_KEY = "sk-9f2b7c1a4e8d6f0b3a5c7e9d1f4b6a8c"\n'
        findings = await SecretDetector().detect_secrets(code, "config.py")
        assert findings
        assert findings[0].cwe_id == "CWE-798"

    @pytest.mark.asyncio
    async def test_evidence_never_contains_the_secret(self):
        secret = "sk-9f2b7c1a4e8d6f0b3a5c7e9d1f4b6a8c"
        findings = await SecretDetector().detect_secrets(
            f'API_KEY = "{secret}"\n', "config.py"
        )
        assert findings
        for finding in findings:
            assert secret not in finding.evidence
            assert secret not in finding.message

    @pytest.mark.asyncio
    async def test_placeholders_are_not_reported(self):
        code = (
            'PASSWORD = "changeme"\n'
            'API_KEY = "your-api-key-here"\n'
            'TOKEN = os.environ["TOKEN"]\n'
        )
        findings = await SecretDetector().detect_secrets(code, "settings.py")
        assert findings == [], [f.message for f in findings]

    @pytest.mark.asyncio
    async def test_a_comment_is_not_a_secret(self):
        """The regex version matched inside comments; the parse tree does not."""
        code = '# password = "hunter2hunter2hunter2"\nx = 1\n'
        findings = await SecretDetector().detect_secrets(code, "notes.py")
        assert findings == []

    @pytest.mark.asyncio
    async def test_unsupported_language_reports_nothing_rather_than_guessing(self):
        findings = await SecretDetector().detect_secrets(
            'password = "literal-looking-value"', "config.yaml"
        )
        assert findings == []

    @pytest.mark.asyncio
    async def test_confidence_is_graded_not_always_one(self):
        strong = await SecretDetector().detect_secrets(
            'AWS = "AKIAIOSFODNN7EXAMPLE"\n', "a.py"
        )
        weak = await SecretDetector().detect_secrets(
            'password = "abc12345"\n', "b.py"
        )
        assert strong and weak
        assert strong[0].confidence > weak[0].confidence

    def test_redact_keeps_shape_not_content(self):
        assert redact("supersecretvalue").startswith("su")
        assert redact("supersecretvalue").endswith("ue")
        assert "persecretval" not in redact("supersecretvalue")
        assert redact("abcd") == "****"
        assert redact("") == ""
