from src.models.attack_fingerprint import AttackFingerprintGenerator
from src.models.vulnerability_detector import (
    VulnerabilityCategory,
    VulnerabilityFinding,
    VulnerabilitySeverity,
)


def test_sql_fingerprint_is_deterministic_and_has_controls():
    finding = VulnerabilityFinding(
        id="sql_1",
        category=VulnerabilityCategory.INJECTION,
        severity=VulnerabilitySeverity.HIGH,
        title="SQL Injection Vulnerability",
        description="Query construction uses untrusted input.",
        code_snippet="query = f'SELECT * FROM users WHERE id = {user_id}'",
        line_number=12,
        cwe_id="CWE-89",
    )
    generator = AttackFingerprintGenerator()

    first = generator.generate(finding)
    second = generator.generate(finding)

    assert first.fingerprint_id == second.fingerprint_id
    assert first.attack_type == "sql_injection"
    assert first.malicious_inputs
    assert first.benign_inputs
    assert "valid lookups" in first.expected_safe_behavior


def test_command_injection_uses_command_specific_fingerprint():
    finding = VulnerabilityFinding(
        id="cmd_1",
        category=VulnerabilityCategory.INJECTION,
        severity=VulnerabilitySeverity.HIGH,
        title="Command Injection Vulnerability",
        description="Shell command uses untrusted input.",
        code_snippet="os.system(command)",
        line_number=9,
        cwe_id="CWE-78",
    )

    fingerprint = AttackFingerprintGenerator().generate(finding)

    assert fingerprint.attack_type == "command_injection"
    assert "; id" in fingerprint.malicious_inputs


def test_patch_context_changes_signature_and_fingerprint_id():
    finding = VulnerabilityFinding(
        id="sql_1",
        category=VulnerabilityCategory.INJECTION,
        severity=VulnerabilitySeverity.HIGH,
        title="SQL Injection Vulnerability",
        description="Query construction uses untrusted input.",
        code_snippet="query = f'SELECT * FROM users WHERE id = {user_id}'",
        line_number=1,
    )
    original = finding.code_snippet
    patched = "query = 'SELECT * FROM users WHERE id = %s'"
    generator = AttackFingerprintGenerator()

    first = generator.generate(
        finding,
        code=patched,
        file_path="users.py",
        original_code=original,
        patched_code=patched,
    )
    second = generator.generate(
        finding,
        code=patched,
        file_path="users.py",
        original_code=original,
        patched_code=patched,
    )
    without_patch = generator.generate(finding, code=original, file_path="users.py")

    assert first.fingerprint_id == second.fingerprint_id
    assert first.fingerprint_id != without_patch.fingerprint_id
    assert first.patch_diff_signature.startswith("sha256:")
    assert first.finding_id == finding.id
    assert first.source_location["file_path"] == "users.py"
    assert first.sink_location["line"] == 1
    assert "must remain query data" in first.security_invariant
    assert "malicious inputs are blocked" in first.expected_post_patch_behavior
