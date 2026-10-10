"""Machine-readable scan reports for CI consumption.

One module per format, each a pure function from a :class:`ScanReport` to
text. Nothing here reaches the network, reads configuration or exits the
process -- a report writer that can fail in its own right is a report writer
that will one day break a pipeline for a reason that has nothing to do with
the code being scanned.
"""

from src.report.model import Finding, ScanReport, SEVERITY_ORDER, gate_severity

__all__ = ["Finding", "ScanReport", "SEVERITY_ORDER", "gate_severity"]
