"""Hardcoded credential detection.

This module is a thin adapter. The detection itself lives in
:mod:`src.analysis.secrets`, which works from the **parse tree**: it looks at
string literals and the names they are bound to, applies known-shape matching
for provider tokens, and falls back to Shannon entropy with a placeholder
filter. Line-oriented regex scanning -- what this module used to do -- cannot
tell a credential from a comment, a docstring, a test fixture or a format
string, and reported each of them.

Two behaviours changed with the rewrite and both are deliberate:

* **Confidence is no longer always ``critical``/``1.0``.** A known provider
  token shape is near-certain; a high-entropy literal bound to a name like
  ``password`` is likely; a short literal bound to such a name is weaker. The
  engine grades these and the grade is passed through, because reporting a
  weak signal as certain is what makes a scanner get ignored.
* **Evidence is redacted.** The previous implementation put up to 50
  characters of the matched text into its finding, which travelled into API
  responses and logs -- a credential scanner that copies credentials into its
  own output. Only a masked preview and the bound name are exposed now.
"""

from __future__ import annotations

import logging
import os
from dataclasses import dataclass
from typing import Optional

from src.analysis.engine import language_for
from src.analysis.secrets import scan_secrets

logger = logging.getLogger(__name__)


# Never print a credential in full, even one we are reporting as leaked.
# A scanner's own output gets pasted into tickets, chat and CI logs, so
# echoing the secret verbatim would spread it further than the commit did.
def redact(value: str, keep: int = 2) -> str:
    """A preview that identifies a literal without reproducing it."""
    if not value:
        return ""
    if len(value) <= keep * 2:
        return "*" * len(value)
    return f"{value[:keep]}{'*' * (len(value) - keep * 2)}{value[-keep:]}"


@dataclass
# A credential found in source. `evidence` is always redacted; the line
# number is what a human needs to go and rotate it.
class SecretFinding:
    """A detected hardcoded credential.

    ``evidence`` is a redacted preview, never the literal itself.
    """

    type: str
    line_number: int
    severity: str
    message: str
    evidence: str
    cwe_id: str = "CWE-798"
    confidence: float = 1.0
    rule_id: str = ""
    column: int = 0
    name: str = ""


# Pattern matching over text, and the one place in this project where that
# is the right tool: a committed credential is a lexical property, not a data
# flow, so there is nothing to trace.
#
# The richer, parse-tree-based implementation lives in
# src/analysis/secrets.py and is what the CLI and API use. This class is the
# older, simpler path retained for the API's dedicated secrets endpoint.
class SecretDetector:
    """Detects hardcoded secrets and credentials from the parse tree."""

    async def detect_secrets(
        self,
        code: str,
        filepath: str = "unknown",
        language: Optional[str] = None,
    ) -> list[SecretFinding]:
        """Credentials in ``code``.

        ``language`` is inferred from ``filepath`` when not given. A file in a
        language the analyser does not parse yields no findings rather than a
        regex guess -- an unperformed check is not a clean result, and the
        caller can see which languages are supported.
        """
        resolved = language or language_for(filepath) or ""
        if not resolved:
            logger.debug(
                "no parser for %s; skipping credential scan", os.path.basename(filepath)
            )
            return []

        findings = []
        for finding in scan_secrets(code, filepath, resolved):
            if not finding.is_reported:
                continue
            label = finding.flow[0].detail if finding.flow else finding.title
            name = finding.source_symbol or ""
            findings.append(
                SecretFinding(
                    type=finding.rule_id.replace("secret-", "").replace("-", "_"),
                    line_number=finding.sink.line,
                    severity=getattr(finding.severity, "value", str(finding.severity)),
                    message=f"Hardcoded credential: {label}",
                    evidence=redact(name) if name else "",
                    cwe_id=finding.cwe,
                    confidence=finding.confidence,
                    rule_id=finding.rule_id,
                    column=finding.sink.col,
                    name=name,
                )
            )
        return findings


__all__ = ["SecretDetector", "SecretFinding", "redact"]
