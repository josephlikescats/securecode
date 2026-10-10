"""Dependency vulnerability checking against the OSV database.

What this replaces matters more than what it is. The previous implementation
carried a dictionary of four packages, commented "simplified example", and
was wired into the live scan path. It reported a clean bill of health for
every dependency vulnerability in existence except four, which is worse than
reporting nothing: an empty result reads as "no problems found".

This version queries OSV (https://osv.dev), the same database the study
corpus was mined from, over its public batched API. Three properties follow
from that and are deliberate:

* **An unknown answer is never rendered as a clean one.** If the lookup
  fails, or a dependency is unpinned so no version can be checked, the
  result says so through ``DependencyReport.status`` and ``skipped``.
  Callers that ignore the status still cannot mistake an error for safety,
  because ``status`` is not ``"ok"``.
* **Only pinned versions are queried.** OSV matches a concrete version
  against affected ranges. ``requests>=2.0`` names no version, so it is
  recorded as skipped with a reason rather than guessed at.
* **Parsing is structural where a parser exists.** ``package.json`` is JSON
  and is parsed as JSON. Requirements files have no formal grammar and are
  parsed line-wise against PEP 508's shape, with anything unrecognised
  skipped and reported rather than silently dropped.
"""

from __future__ import annotations

import asyncio
import json
import logging
import re
from dataclasses import dataclass, field
from typing import Iterable, Optional

import httpx

logger = logging.getLogger(__name__)

OSV_BATCH_URL = "https://api.osv.dev/v1/querybatch"
OSV_VULN_URL = "https://api.osv.dev/v1/vulns/"

#: OSV ecosystem names. These are the exact strings OSV expects; a wrong one
#: silently returns no matches, which is the failure mode this module exists
#: to avoid, so they are not constructed dynamically.
ECOSYSTEM_PYPI = "PyPI"
ECOSYSTEM_NPM = "npm"

#: A requirement line we can act on: name, a pin operator, and a version.
#: Only ``==`` and ``===`` pin a single version; every other operator
#: describes a range, which OSV cannot match against.
_REQUIREMENT = re.compile(
    r"""^
    (?P<name>[A-Za-z0-9][A-Za-z0-9._-]*)      # PEP 508 name
    \s*(?:\[[^\]]+\])?                         # optional extras
    \s*(?P<op>===|==|>=|<=|~=|!=|>|<)
    \s*(?P<version>[^\s;,#]+)
    """,
    re.VERBOSE,
)

#: npm version specifiers that pin exactly one version.
_EXACT_NPM = re.compile(r"^\s*v?(?P<version>\d+\.\d+\.\d+(?:[-+][0-9A-Za-z.-]+)?)\s*$")

_SEVERITY_ORDER = ("low", "medium", "high", "critical")


@dataclass
class DependencyVulnerability:
    """One advisory affecting one pinned dependency."""

    package: str
    version: str
    vulnerability_id: str
    severity: str
    description: str
    fixed_version: Optional[str] = None
    ecosystem: str = ""
    aliases: list[str] = field(default_factory=list)
    references: list[str] = field(default_factory=list)


@dataclass
class DependencyReport:
    """The outcome of checking a manifest, including what was *not* checked.

    ``status`` is the field callers must not ignore:

    * ``ok``        - every pinned dependency was checked against OSV.
    * ``degraded``  - some were checked; others were skipped or errored.
    * ``unavailable`` - OSV could not be reached. ``vulnerabilities`` is
      empty because nothing is known, **not** because nothing was found.
    """

    vulnerabilities: list[DependencyVulnerability] = field(default_factory=list)
    checked: int = 0
    skipped: list[tuple[str, str]] = field(default_factory=list)
    status: str = "ok"
    detail: str = ""

    def __iter__(self):
        # Callers that treat the report as a list of findings keep working.
        return iter(self.vulnerabilities)

    def __len__(self) -> int:
        return len(self.vulnerabilities)

    def to_dict(self) -> dict:
        return {
            "status": self.status,
            "detail": self.detail,
            "checked": self.checked,
            "skipped": [{"dependency": d, "reason": r} for d, r in self.skipped],
            "vulnerabilities": [
                {
                    "package": v.package,
                    "version": v.version,
                    "id": v.vulnerability_id,
                    "severity": v.severity,
                    "description": v.description,
                    "fixed_version": v.fixed_version,
                    "ecosystem": v.ecosystem,
                    "aliases": v.aliases,
                    "references": v.references,
                }
                for v in self.vulnerabilities
            ],
        }


def _severity_from_osv(record: dict) -> str:
    """Best available severity, preferring an explicit database rating.

    OSV records carry severity inconsistently: GitHub-sourced advisories put
    a word in ``database_specific``, others carry a CVSS vector, many carry
    nothing. Returning ``"unknown"`` for the last case is deliberate -- it is
    not the same as low.
    """
    specific = record.get("database_specific") or {}
    label = str(specific.get("severity") or "").strip().lower()
    if label in _SEVERITY_ORDER:
        return label

    for entry in record.get("severity") or []:
        score = str(entry.get("score") or "")
        # CVSS v3 vector; derive a band from the base score when present.
        match = re.search(r"/(?:CVSS:3\.[01]/)?.*?$", score)
        if match and score.startswith("CVSS:"):
            # Without a CVSS calculator we cannot derive a band faithfully.
            # Say so rather than inventing one.
            return "unknown"
    return "unknown"


def _normalise(name: str, ecosystem: str) -> str:
    """Compare package names the way the ecosystem does.

    PyPI names are case-insensitive and treat runs of ``-``, ``_`` and ``.``
    as equivalent (PEP 503), so a requirements file saying ``Django`` and an
    OSV record saying ``django`` name the same package. Comparing them
    literally silently loses every fix version, which is how this was first
    written.
    """
    if ecosystem == ECOSYSTEM_PYPI:
        return re.sub(r"[-_.]+", "-", name).lower()
    return name


def _fixed_version(record: dict, ecosystem: str, package: str) -> Optional[str]:
    """The first 'fixed' version OSV lists for this package, if any."""
    target = _normalise(package, ecosystem)
    for affected in record.get("affected") or []:
        pkg = affected.get("package") or {}
        if (_normalise(str(pkg.get("name") or ""), ecosystem) != target
                or pkg.get("ecosystem") != ecosystem):
            continue
        for rng in affected.get("ranges") or []:
            for event in rng.get("events") or []:
                if "fixed" in event:
                    return str(event["fixed"])
    return None


def parse_requirements(content: str) -> tuple[list[tuple[str, str]], list[tuple[str, str]]]:
    """``(pinned, skipped)`` from a requirements file.

    ``pinned`` is ``(name, version)``; ``skipped`` is ``(line, reason)``.
    Nothing is dropped silently -- a caller can always account for every
    non-empty line.
    """
    pinned: list[tuple[str, str]] = []
    skipped: list[tuple[str, str]] = []

    for raw in content.splitlines():
        line = raw.split("#", 1)[0].strip()
        if not line:
            continue
        if line.startswith("-"):
            skipped.append((line, "option or include line, not a requirement"))
            continue
        if line.lower().startswith(("http://", "https://", "git+", "file:")):
            skipped.append((line, "direct URL requirement names no version"))
            continue

        match = _REQUIREMENT.match(line)
        if not match:
            skipped.append((line, "unrecognised requirement syntax"))
            continue
        if match.group("op") not in ("==", "==="):
            skipped.append(
                (line, f"version range '{match.group('op')}' pins no single "
                       f"version; OSV matches a concrete version")
            )
            continue
        version = match.group("version").strip().rstrip(",")
        if version.endswith(".*"):
            skipped.append((line, "wildcard pin names no single version"))
            continue
        pinned.append((match.group("name"), version))

    return pinned, skipped


def parse_package_json(content: str) -> tuple[list[tuple[str, str]], list[tuple[str, str]]]:
    """``(pinned, skipped)`` from a package.json, parsed as JSON."""
    pinned: list[tuple[str, str]] = []
    skipped: list[tuple[str, str]] = []
    try:
        data = json.loads(content)
    except ValueError as exc:
        return [], [("package.json", f"not valid JSON: {exc}")]
    if not isinstance(data, dict):
        return [], [("package.json", "top level is not an object")]

    for section in ("dependencies", "devDependencies", "optionalDependencies"):
        block = data.get(section)
        if not isinstance(block, dict):
            continue
        for name, spec in block.items():
            text = str(spec)
            match = _EXACT_NPM.match(text)
            if not match:
                skipped.append(
                    (f"{name}@{text}",
                     "specifier is a range; a lockfile is required to resolve "
                     "the installed version")
                )
                continue
            pinned.append((str(name), match.group("version")))

    return pinned, skipped


class DependencyChecker:
    """Checks pinned dependencies against OSV."""

    def __init__(self, timeout: float = 20.0, client: Optional[httpx.AsyncClient] = None):
        self._timeout = timeout
        self._client = client

    async def _post(self, client: httpx.AsyncClient, url: str, payload: dict) -> dict:
        response = await client.post(url, json=payload, timeout=self._timeout)
        response.raise_for_status()
        return response.json()

    async def _detail(self, client: httpx.AsyncClient, vuln_id: str) -> Optional[dict]:
        try:
            response = await client.get(OSV_VULN_URL + vuln_id, timeout=self._timeout)
            response.raise_for_status()
            return response.json()
        except (httpx.HTTPError, ValueError) as exc:
            logger.warning("OSV detail fetch failed for %s: %s", vuln_id, exc)
            return None

    async def check(
        self, pinned: Iterable[tuple[str, str]], ecosystem: str
    ) -> DependencyReport:
        """Query OSV for every pinned ``(name, version)``."""
        items = list(pinned)
        report = DependencyReport(checked=len(items))
        if not items:
            report.status = "ok"
            report.detail = "no pinned dependencies to check"
            return report

        queries = [
            {"package": {"name": name, "ecosystem": ecosystem}, "version": version}
            for name, version in items
        ]

        owns_client = self._client is None
        client = self._client or httpx.AsyncClient()
        try:
            batch = await self._post(client, OSV_BATCH_URL, {"queries": queries})
        except (httpx.HTTPError, ValueError) as exc:
            report.status = "unavailable"
            report.detail = (
                f"OSV could not be reached ({type(exc).__name__}). No "
                f"conclusion about these dependencies is available; this is "
                f"not a clean result."
            )
            logger.warning("OSV batch query failed: %s", exc)
            if owns_client:
                await client.aclose()
            return report

        try:
            results = batch.get("results") or []
            wanted: list[tuple[str, str, str]] = []
            for (name, version), result in zip(items, results):
                for vuln in result.get("vulns") or []:
                    vuln_id = vuln.get("id")
                    if vuln_id:
                        wanted.append((name, version, vuln_id))

            details = await asyncio.gather(
                *(self._detail(client, vuln_id) for _n, _v, vuln_id in wanted)
            )
        finally:
            if owns_client:
                await client.aclose()

        failed = 0
        for (name, version, vuln_id), record in zip(wanted, details):
            if record is None:
                failed += 1
                report.skipped.append(
                    (f"{name}=={version}", f"advisory {vuln_id} could not be fetched")
                )
                continue
            report.vulnerabilities.append(
                DependencyVulnerability(
                    package=name,
                    version=version,
                    vulnerability_id=vuln_id,
                    severity=_severity_from_osv(record),
                    description=(record.get("summary")
                                 or record.get("details")
                                 or "No description supplied by OSV."),
                    fixed_version=_fixed_version(record, ecosystem, name),
                    ecosystem=ecosystem,
                    aliases=list(record.get("aliases") or []),
                    references=[r.get("url", "") for r in (record.get("references") or [])
                                if r.get("url")],
                )
            )

        if failed or report.skipped:
            report.status = "degraded"
            report.detail = (
                f"{report.checked} dependencies queried; "
                f"{len(report.skipped)} could not be resolved."
            )
        else:
            report.status = "ok"
            report.detail = f"{report.checked} pinned dependencies checked against OSV."
        return report

    async def check_requirements(self, content: str) -> DependencyReport:
        """Check a Python requirements file."""
        pinned, skipped = parse_requirements(content)
        report = await self.check(pinned, ECOSYSTEM_PYPI)
        report.skipped = skipped + report.skipped
        if skipped and report.status == "ok":
            report.status = "degraded"
            report.detail = (
                f"{report.checked} pinned dependencies checked against OSV; "
                f"{len(skipped)} unpinned or unparsable and therefore not checked."
            )
        return report

    async def check_package_json(self, content: str) -> DependencyReport:
        """Check an npm manifest.

        Only exact versions are checked. Most ``package.json`` files use
        ranges, so for real coverage a lockfile is required; the skipped
        list says so for each one rather than implying they were cleared.
        """
        pinned, skipped = parse_package_json(content)
        report = await self.check(pinned, ECOSYSTEM_NPM)
        report.skipped = skipped + report.skipped
        if skipped and report.status == "ok":
            report.status = "degraded"
            report.detail = (
                f"{report.checked} exact versions checked against OSV; "
                f"{len(skipped)} use ranges and need a lockfile to resolve."
            )
        return report
