"""The model layer: triage, gap discovery and verified repair.

Everything here is additive to the taint engine and none of it can fail a
build on its own. That is a design constraint, not a limitation of the
implementation: a security gate has to be reproducible, and a model's answer
to the same question can differ between runs. So the deterministic engine
owns the verdict, and the model does the three jobs a static analyser is bad
at -- judging whether a flow is reachable in practice, looking for classes
the catalogue has no rule for, and writing a patch.

The repair pass is the part worth reading: the engine is used as an oracle.
A proposed patch is applied to a copy, re-scanned, and accepted only if the
finding is gone, the file still parses, and no new finding appeared. The
model proposes; the analyser decides.
"""

from src.agent.client import (
    AgentUnavailable,
    BudgetExhausted,
    ClaudeClient,
    ModelRefused,
    Usage,
)

__all__ = [
    "ClaudeClient",
    "AgentUnavailable",
    "BudgetExhausted",
    "ModelRefused",
    "Usage",
]
