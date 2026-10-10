"""Dependency checking against OSV.

The property worth protecting here is not "does it find CVEs" -- OSV is
responsible for that -- but "can a failure to check ever look like a clean
result". The module this replaced answered yes, by carrying four packages in
a dict and returning an empty list for everything else.

These tests do not touch the network.
"""

from __future__ import annotations

import asyncio

import httpx
import pytest

from src.models.dependency_checker import (
    ECOSYSTEM_NPM,
    ECOSYSTEM_PYPI,
    DependencyChecker,
    _fixed_version,
    _normalise,
    _severity_from_osv,
    parse_package_json,
    parse_requirements,
)


def run(coro):
    return asyncio.get_event_loop_policy().new_event_loop().run_until_complete(coro)


# -- parsing ---------------------------------------------------------------

def test_only_exact_pins_are_queried():
    pinned, skipped = parse_requirements(
        "Django==3.2.4\nrequests>=2.0\nflask~=2.0\nurllib3===1.26.4\n"
    )
    assert pinned == [("Django", "3.2.4"), ("urllib3", "1.26.4")]
    reasons = {line: reason for line, reason in skipped}
    assert "requests>=2.0" in reasons
    assert "pins no single version" in reasons["requests>=2.0"]


def test_nothing_is_dropped_without_a_reason():
    content = "# comment\n\n-r base.txt\nhttps://example.invalid/x.whl\n??not-a-req\n"
    pinned, skipped = parse_requirements(content)
    assert pinned == []
    # Every non-empty, non-comment line is accounted for.
    assert len(skipped) == 3
    assert all(reason for _line, reason in skipped)


def test_comments_and_markers_do_not_break_the_version():
    pinned, _ = parse_requirements("urllib3==1.26.4  # pinned for CI\n")
    assert pinned == [("urllib3", "1.26.4")]


def test_package_json_is_parsed_as_json_not_scraped():
    pinned, skipped = parse_package_json(
        '{"dependencies":{"lodash":"4.17.19","express":"^4.18.0"},'
        ' "devDependencies":{"jest":"29.0.0"}}'
    )
    assert ("lodash", "4.17.19") in pinned
    assert ("jest", "29.0.0") in pinned
    assert any("express" in line for line, _r in skipped), "ranges need a lockfile"


def test_malformed_package_json_is_reported_not_swallowed():
    pinned, skipped = parse_package_json("{not json")
    assert pinned == []
    assert skipped and "not valid JSON" in skipped[0][1]


# -- the property that matters --------------------------------------------

def test_unreachable_osv_is_not_a_clean_result():
    """An empty finding list plus status 'ok' would be a lie."""

    async def boom(request):
        raise httpx.ConnectError("no network")

    client = httpx.AsyncClient(transport=httpx.MockTransport(boom))
    checker = DependencyChecker(client=client)
    report = run(checker.check([("django", "3.2.4")], ECOSYSTEM_PYPI))

    assert report.vulnerabilities == []
    assert report.status == "unavailable", (
        "a failed lookup must not report the same status as a successful one "
        "that found nothing"
    )
    assert "not a clean result" in report.detail
    run(client.aclose())


def test_a_successful_empty_check_is_distinguishable_from_a_failure():
    def ok(request):
        if request.url.path == "/v1/querybatch":
            return httpx.Response(200, json={"results": [{}]})
        return httpx.Response(404)

    client = httpx.AsyncClient(transport=httpx.MockTransport(ok))
    report = run(DependencyChecker(client=client).check(
        [("django", "4.2.0")], ECOSYSTEM_PYPI))
    assert report.status == "ok"
    assert report.vulnerabilities == []
    assert report.checked == 1
    run(client.aclose())


def test_unpinned_dependencies_downgrade_the_status():
    def ok(request):
        return httpx.Response(200, json={"results": [{}]})

    client = httpx.AsyncClient(transport=httpx.MockTransport(ok))
    report = run(DependencyChecker(client=client).check_requirements(
        "django==4.2.0\nrequests>=2.0\n"))
    assert report.status == "degraded", (
        "a manifest where something could not be checked is not 'ok'"
    )
    assert any("requests" in line for line, _r in report.skipped)
    run(client.aclose())


# -- record interpretation -------------------------------------------------

def test_pypi_names_are_normalised_before_comparison():
    """PEP 503: Django, django and DJANGO are one package."""
    assert _normalise("Django", ECOSYSTEM_PYPI) == "django"
    assert _normalise("zope.interface", ECOSYSTEM_PYPI) == "zope-interface"
    assert _normalise("Foo_Bar", ECOSYSTEM_PYPI) == "foo-bar"
    # npm names are case-sensitive and must not be mangled.
    assert _normalise("Lodash", ECOSYSTEM_NPM) == "Lodash"


def test_fixed_version_survives_a_name_case_mismatch():
    """OSV stores 'django'; a requirements file may say 'Django'."""
    record = {
        "affected": [{
            "package": {"name": "django", "ecosystem": ECOSYSTEM_PYPI},
            "ranges": [{"events": [{"introduced": "0"}, {"fixed": "3.2.18"}]}],
        }]
    }
    assert _fixed_version(record, ECOSYSTEM_PYPI, "Django") == "3.2.18"


def test_absent_severity_is_unknown_not_low():
    assert _severity_from_osv({}) == "unknown"
    assert _severity_from_osv({"database_specific": {"severity": "HIGH"}}) == "high"


def test_report_is_iterable_for_existing_callers():
    def ok(request):
        return httpx.Response(200, json={"results": [{}]})

    client = httpx.AsyncClient(transport=httpx.MockTransport(ok))
    report = run(DependencyChecker(client=client).check([], ECOSYSTEM_PYPI))
    assert list(report) == []
    assert len(report) == 0
    run(client.aclose())
