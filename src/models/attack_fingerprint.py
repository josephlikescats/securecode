"""Deterministic attack-input fingerprints derived from scanner findings.

Fingerprints are test artefacts, not exploit payloads: they pair a bounded set
of representative malicious inputs with benign controls and expected behaviour
that a repair can be verified against.
"""

import difflib
import json
from dataclasses import asdict, dataclass
from hashlib import sha256
from typing import Optional

from src.models.vulnerability_detector import VulnerabilityCategory, VulnerabilityFinding


@dataclass
class AttackFingerprint:
    """A reproducible verification contract for one vulnerability finding."""

    fingerprint_id: str
    vulnerability_id: str
    finding_id: str
    source_location: dict
    sink_location: dict
    data_flow_path: list[str]
    vulnerability_type: str
    security_invariant: str
    patch_diff_signature: str
    attack_type: str
    malicious_inputs: list[str]
    benign_inputs: list[str]
    expected_pre_patch_behavior: str
    expected_post_patch_behavior: str
    expected_safe_behavior: str
    verification_steps: list[str]
    confidence: float

    def to_dict(self) -> dict:
        return asdict(self)


class AttackFingerprintGenerator:
    """Maps findings to deterministic, patch-aware verification contracts."""

    def generate(
        self,
        finding: VulnerabilityFinding,
        code: Optional[str] = None,
        file_path: Optional[str] = None,
        original_code: Optional[str] = None,
        patched_code: Optional[str] = None,
        patch_diff: Optional[str] = None,
    ) -> AttackFingerprint:
        attack_type, malicious, benign, expected = self._template_for(finding)
        source_location, sink_location, data_flow_path = self._data_flow(finding, code, file_path)
        invariant = self._invariant(finding, attack_type)
        diff_signature = self._patch_signature(original_code, patched_code, patch_diff)
        pre_patch = self._pre_patch_behavior(attack_type)
        post_patch = self._post_patch_behavior(expected, diff_signature)
        payload = {
            "finding_id": finding.id,
            "source_location": source_location,
            "sink_location": sink_location,
            "data_flow_path": data_flow_path,
            "vulnerability_type": attack_type,
            "security_invariant": invariant,
            "patch_diff_signature": diff_signature,
            "malicious_inputs": malicious,
            "benign_inputs": benign,
            "expected_pre_patch_behavior": pre_patch,
            "expected_post_patch_behavior": post_patch,
        }
        digest = sha256(json.dumps(payload, sort_keys=True, separators=(",", ":")).encode()).hexdigest()
        return AttackFingerprint(
            fingerprint_id=f"af_{digest[:16]}",
            vulnerability_id=finding.id,
            finding_id=finding.id,
            source_location=source_location,
            sink_location=sink_location,
            data_flow_path=data_flow_path,
            vulnerability_type=attack_type,
            security_invariant=invariant,
            patch_diff_signature=diff_signature,
            attack_type=attack_type,
            malicious_inputs=malicious,
            benign_inputs=benign,
            expected_pre_patch_behavior=pre_patch,
            expected_post_patch_behavior=post_patch,
            expected_safe_behavior=expected,
            verification_steps=[
                "Run the vulnerable path with every malicious input and verify it is rejected or neutralized.",
                "Run the same path with every benign input and verify its expected result is preserved.",
                "Re-scan the patched code and confirm the invariant holds and this finding is absent.",
            ],
            confidence=0.9 if finding.category in self._templates() else 0.55,
        )

    @staticmethod
    def _data_flow(finding, code, file_path):
        location = {"file_path": file_path, "line": finding.line_number}
        snippet = finding.code_snippet.strip() or "reported finding"
        source = {**location, "description": "untrusted input represented by the finding"}
        sink = {**location, "description": snippet}
        path = [
            f"source: untrusted input near {file_path or '<input>'}:{finding.line_number}",
            f"propagation: {snippet}",
            f"sink: {finding.title} at {file_path or '<input>'}:{finding.line_number}",
        ]
        if code:
            for index, line in enumerate(code.splitlines(), 1):
                if line.strip() == snippet:
                    sink["line"] = index
                    break
        return source, sink, path

    @staticmethod
    def _patch_signature(original_code, patched_code, patch_diff):
        if patch_diff is None and original_code is not None and patched_code is not None:
            patch_diff = "\n".join(difflib.unified_diff(
                original_code.splitlines(), patched_code.splitlines(),
                fromfile="original", tofile="patched", lineterm=""
            ))
        if not patch_diff:
            return "unavailable"
        return f"sha256:{sha256(patch_diff.encode()).hexdigest()}"

    @staticmethod
    def _invariant(finding, attack_type):
        if attack_type == "sql_injection":
            return "Untrusted input must remain query data and must not alter SQL structure."
        if attack_type == "command_injection":
            return "Untrusted input must not be interpreted as shell syntax or commands."
        if attack_type == "cross_site_scripting":
            return "Untrusted input must be escaped before it reaches an HTML or script sink."
        return f"Input associated with {finding.title} must be validated or neutralized before reaching its sink."

    @staticmethod
    def _pre_patch_behavior(attack_type):
        return f"A malicious {attack_type} input reaches the vulnerable sink and may be interpreted unsafely."

    @staticmethod
    def _post_patch_behavior(expected, diff_signature):
        patch_state = "the supplied patch" if diff_signature != "unavailable" else "a future patch"
        return f"After {patch_state}, malicious inputs are blocked or neutralized; benign inputs remain valid. {expected}"

    def _template_for(self, finding: VulnerabilityFinding) -> tuple[str, list[str], list[str], str]:
        templates = self._templates()
        if finding.category == VulnerabilityCategory.INJECTION and "command" in finding.title.lower():
            return templates["command_injection"]
        return templates.get(
            finding.category,
            (
                "generic_security_input",
                ["unexpected-security-test-input"],
                ["normal-user-input"],
                "Reject unsafe input while preserving the normal request flow.",
            ),
        )

    @staticmethod
    def _templates() -> dict:
        return {
            VulnerabilityCategory.INJECTION: (
                "sql_injection",
                ["' OR '1'='1", "'; DROP TABLE users; --"],
                ["42", "alice@example.com"],
                "Treat input as data: no additional query clauses execute and valid lookups still work.",
            ),
            "command_injection": (
                "command_injection",
                ["; id", "$(whoami)"],
                ["report-2026", "backup_01"],
                "Reject shell metacharacters or invoke a fixed executable without shell interpretation.",
            ),
            VulnerabilityCategory.XSS: (
                "cross_site_scripting",
                ["<script>alert(1)</script>", "<img src=x onerror=alert(1)>"],
                ["Welcome, Alice", "<b>Approved text</b>"],
                "Render untrusted content as escaped text; harmless content remains readable.",
            ),
            VulnerabilityCategory.SENSITIVE_DATA: (
                "secret_exposure",
                ["scan for committed credential value"],
                ["environment-provided configuration"],
                "No credential literal is present in source; configuration resolves from an approved secret store or environment.",
            ),
            VulnerabilityCategory.BROKEN_ACCESS: (
                "path_traversal",
                ["../../etc/passwd", "..\\..\\Windows\\win.ini"],
                ["profile/avatar.png", "reports/summary.pdf"],
                "Constrain resolved paths to the approved base directory while allowing valid in-directory files.",
            ),
            VulnerabilityCategory.DESERIALIZATION: (
                "unsafe_deserialization",
                ["!!python/object/apply:os.system ['id']"],
                ['{"theme":"dark"}'],
                "Reject executable object payloads and accept only validated data formats.",
            ),
            VulnerabilityCategory.COMPONENTS: (
                "predictable_randomness",
                ["repeat token generation under a known seed"],
                ["normal token generation request"],
                "Security-sensitive values use a cryptographically secure randomness source while normal requests succeed.",
            ),
        }
