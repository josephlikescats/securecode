

# Patch-aware semantic security fingerprint.
#
# This file is the RESEARCH SUBJECT of the fpstudy half of the project. It is
# left functionally unmodified on purpose: the measured instability of the
# identifier it produces is the result being reported, so "fixing" anything
# here would mean the study no longer measures the system that was shipped.
# tests/test_fpstudy.py asserts that the payload below can be reconstructed
# exactly, and will fail loudly if this file's hashed fields ever change.
#
# Comments were added for the viva. They change no behaviour: the digest is
# taken over field VALUES, never over this source text.

import difflib
import json
from dataclasses import asdict, dataclass
from hashlib import sha256
from typing import Optional

from src.models.vulnerability_detector import VulnerabilityCategory, VulnerabilityFinding


@dataclass
class AttackFingerprint:
    """A reproducible verification contract for one vulnerability finding."""

    # The identifier itself: "af_" plus the first 16 hex characters of a
    # SHA-256 over the canonical JSON payload built in generate() below.

    fingerprint_id: str
    vulnerability_id: str
    finding_id: str

    # The two fields the paper describes as a source/sink PAIR. In practice
    # _data_flow() fills both from the same finding.line_number, so they hold
    # the same line. This is contract gap number one.
    source_location: dict
    sink_location: dict

    # Described in the paper as an analysed data-flow path. In practice three
    # formatted strings built from the finding's title and snippet; no
    # propagation is computed anywhere in this file. Contract gap number two.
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
        # asdict() walks the dataclass recursively, so the API can serialise a
        # fingerprint straight to JSON without a hand-written encoder.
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
        # Each piece of the contract is produced separately, then hashed
        # together. Read the payload dict below first: it is the part that
        # decides the identifier, and everything above it is just filling it.
        attack_type, malicious, benign, expected = self._template_for(finding)
        source_location, sink_location, data_flow_path = self._data_flow(finding, code, file_path)
        invariant = self._invariant(finding, attack_type)
        diff_signature = self._patch_signature(original_code, patched_code, patch_diff)
        pre_patch = self._pre_patch_behavior(attack_type)
        post_patch = self._post_patch_behavior(expected, diff_signature)
        # THE PAYLOAD. Count how many of these keys carry the sink's line
        # number, because that count is the project's headline research
        # finding:
        #   1. finding_id        -- literally f"{rule}_{line}" from the detector
        #   2. source_location   -- {"file": ..., "line": ...}
        #   3. sink_location     -- the same line again, plus the snippet text
        #   4. data_flow_path    -- strings of the form "file:line"
        # Four independent carriers. Removing any one leaves churn unchanged at
        # 78.05%; removing all four together drops it to 0.0%. That is why no
        # single-field repair to this contract can work.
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
        # sort_keys makes the digest independent of dict insertion order, and
        # the tight separators remove whitespace, so the same contract always
        # hashes identically. This is the "deterministic" part of the claim --
        # and it holds. What does not hold is stability under edits that change
        # nothing about the vulnerability.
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
        # The twenty lines the research half is about.
        #
        # The paper describes source and sink as file-and-line PAIRS. What
        # actually happens: ONE location is built from finding.line_number and
        # handed to both. Measured on a real fixture, the taint engine resolves
        # source line 13 and sink line 16; this records 16 and 16.
        location = {"file_path": file_path, "line": finding.line_number}
        snippet = finding.code_snippet.strip() or "reported finding"
        source = {**location, "description": "untrusted input represented by the finding"}
        sink = {**location, "description": snippet}
        # The "data-flow path": three f-strings. Note that each embeds
        # "file:line", which is the fourth independent carrier of the sink line
        # into the digest.
        path = [
            f"source: untrusted input near {file_path or '<input>'}:{finding.line_number}",
            f"propagation: {snippet}",
            f"sink: {finding.title} at {file_path or '<input>'}:{finding.line_number}",
        ]
        # Undocumented behaviour worth knowing about. The recorded sink is
        # rewritten to the FIRST line in the file whose stripped text equals
        # the snippet. So adding an identical line earlier in the file silently
        # relocates the sink, and therefore changes the identifier, with no
        # change to the vulnerability at all.
        if code:
            for index, line in enumerate(code.splitlines(), 1):
                if line.strip() == snippet:
                    sink["line"] = index
                    break
        return source, sink, path

    @staticmethod
    def _patch_signature(original_code, patched_code, patch_diff):
        # A patch signature is only available when a caller supplies a diff or
        # both versions of the file. During an ordinary scan nothing does, so
        # this returns "unavailable" and the field is constant across every
        # finding -- which is why ablating it alone changes nothing.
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
        # The paper calls this a per-finding semantic invariant. It is a lookup
        # on the category, so every finding of a category shares one string.
        # Contract gap number three.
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
        # Picks the attack template for a finding's category. Command injection
        # has no category of its own in the enum, so it is detected by looking
        # for "command" in the title -- a string test standing in for a type.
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
        # Fixed attack/benign input pairs per category. These are test inputs
        # for a generated regression test, never executed by the scanner.
        #
        # Note the XSS entry contains a literal "<script>" payload. That string
        # is real data in this project and it broke the code learner's first
        # build by closing its HTML script tag early -- a live example of the
        # exact bug class this rule describes.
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
