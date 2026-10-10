"""The model layer, exercised end to end with no network.

Every test here runs the real :class:`ClaudeClient`, the real pipeline, the
real prompts and the real taint engine. Only the HTTP transport is replaced,
by a callable that returns what a model would have returned. That seam
exists in the client for exactly this reason: a test that mocked the
pipeline instead would assert that the test's own idea of the passes is
self-consistent, which is worth nothing.

What is being pinned down, in one sentence each:

* a model verdict annotates a finding and cannot remove one unless the
  operator asked for that, and even then the verdict is still in the report;
* a proposed finding that cannot be located in the file is discarded;
* a proposed patch is only reported as accepted when the engine re-scan
  agrees, and the three ways of faking a fix are each rejected;
* a budget, a refusal and a missing SDK each degrade the run and say so,
  and none of them changes the exit code or loses the work already done.
"""

from __future__ import annotations

import json
import os

import pytest

from src.agent.client import (
    AgentUnavailable,
    BudgetExhausted,
    ClaudeClient,
    ModelRefused,
    Response,
)
from src.agent.oracle import Window, splice, verify, window_for
from src.agent.pipeline import run_model_passes
from src.agent.prompts import DISCOVERY_SYSTEM, REPAIR_SYSTEM, TRIAGE_SYSTEM
from src.report import sarif, table
from src.scan.runner import run_scan

VULNERABLE = '''import sqlite3

from flask import request


def lookup(conn):
    uid = request.args.get("id")
    query = "SELECT * FROM users WHERE id=" + uid
    cur = conn.cursor()
    cur.execute(query)
    return cur.fetchall()
'''

#: A real fix: the value is bound as a parameter, so the engine sees taint in
#: argument 1 and reports nothing. The imports are kept deliberately -- see
#: ``test_a_patch_that_deletes_the_import_is_rejected``.
PARAMETERISED = '''import sqlite3

from flask import request


def lookup(conn):
    uid = request.args.get("id")
    query = "SELECT * FROM users WHERE id=?"
    cur = conn.cursor()
    cur.execute(query, (uid,))
    return cur.fetchall()
'''

#: Three ways to make a finding go away without fixing anything.
BY_DELETION = '''def lookup(conn):
    return []
'''

BY_BREAKING = '''def lookup(conn:
'''

BY_DROPPING_THE_IMPORT = '''def lookup(conn):
    uid = request.args.get("id")
    query = "SELECT * FROM users WHERE id=" + uid
    cur = conn.cursor()
    cur.execute(query)
    return cur.fetchall()
'''

USAGE = {
    "input_tokens": 1200,
    "output_tokens": 300,
    "cache_read_input_tokens": 0,
    "cache_creation_input_tokens": 0,
}


class FakeTransport:
    """A model, as far as the client can tell.

    Dispatches on the system prompt, which is how the three passes are told
    apart without the pipeline having to announce itself. A handler may be a
    dict (the reply), a list (one reply per call, in order), or a callable
    taking the request -- that last form is what lets a test assert on what
    the pipeline actually sent.
    """

    def __init__(self, *, triage=None, discovery=None, repair=None, usage=None):
        self.handlers = {
            TRIAGE_SYSTEM: triage,
            DISCOVERY_SYSTEM: discovery,
            REPAIR_SYSTEM: repair,
        }
        self.requests: list[dict] = []
        self.usage = usage or USAGE

    def __call__(self, request: dict) -> Response:
        self.requests.append(request)
        system = request["system"][0]["text"]
        handler = self.handlers.get(system)
        if handler is None:
            raise AssertionError(
                f"the pipeline sent an unexpected system prompt: {system[:60]!r}"
            )
        if isinstance(handler, list):
            handler = handler.pop(0)
        if callable(handler) and not isinstance(handler, dict):
            handler = handler(request)
        if isinstance(handler, BaseException):
            raise handler
        return Response(text=json.dumps(handler), usage=dict(self.usage))

    def sent_to(self, system: str) -> list[str]:
        return [
            r["messages"][-1]["content"]
            for r in self.requests
            if r["system"][0]["text"] == system
        ]


@pytest.fixture
def tree(tmp_path):
    """A one-file repository the engine reports one critical finding in."""
    path = tmp_path / "app.py"
    path.write_text(VULNERABLE, encoding="utf-8")
    return str(tmp_path), str(path)


@pytest.fixture
def report(tree):
    root, path = tree
    scanned = run_scan([path], root)
    assert len(scanned.findings) == 1, "fixture must yield exactly one finding"
    assert scanned.findings[0].taint.rule_id == "py-sqli"
    return scanned


def client_with(transport, **kwargs):
    kwargs.setdefault("cache_dir", None)
    kwargs.setdefault("budget_usd", 10.0)
    return ClaudeClient(transport=transport, **kwargs)


# -- triage ---------------------------------------------------------------


def test_triage_annotates_the_finding_and_never_removes_it(report, tree):
    root, _ = tree
    fake = FakeTransport(
        triage={
            "verdict": "exploitable",
            "confidence": 0.95,
            "reason": "request.args is attacker-controlled at line 7.",
            "evidence_lines": [7, 10],
        },
        discovery={"findings": []},
    )
    usage = run_model_passes(
        report, root=root, mode="hybrid", client=client_with(fake)
    )

    finding = report.findings[0]
    assert finding.triage_verdict == "exploitable"
    assert finding.triage_confidence == pytest.approx(0.95)
    assert "line 7" in finding.triage_reason
    assert len(report.gating("high")) == 1, "triage must not empty the gate"
    assert usage["passes"]["triage"]["examined"] == 1
    assert usage["passes"]["triage"]["verdicts"] == {"exploitable": 1}


def test_not_exploitable_still_gates_unless_the_operator_opts_in(report, tree):
    root, _ = tree
    fake = FakeTransport(
        triage={
            "verdict": "not_exploitable",
            "confidence": 0.99,
            "reason": "the id is validated by the framework.",
        },
        discovery={"findings": []},
    )
    run_model_passes(report, root=root, mode="hybrid", client=client_with(fake))

    finding = report.findings[0]
    assert finding.triage_verdict == "not_exploitable"
    assert "--triage-suppress was not passed" in finding.triage_reason
    assert len(report.gating("high")) == 1


def test_triage_suppress_removes_it_from_the_gate_but_not_from_the_report(
    report, tree
):
    root, _ = tree
    fake = FakeTransport(
        triage={
            "verdict": "not_exploitable",
            "confidence": 0.99,
            "reason": "the parameter is an enum validated at the route.",
        },
        discovery={"findings": []},
    )
    usage = run_model_passes(
        report,
        root=root,
        mode="hybrid",
        triage_suppress=True,
        client=client_with(fake),
    )

    finding = report.findings[0]
    assert finding.triage_verdict == "suppressed"
    # The verdict the model actually gave survives in the reason, so no
    # report can show the suppression without showing the claim behind it.
    assert "not_exploitable" in finding.triage_reason
    assert "0.99" in finding.triage_reason
    assert report.gating("high") == []
    assert finding in report.findings
    assert usage["passes"]["triage"]["removed_from_gate"] == 1
    assert any("--triage-suppress" in w for w in report.warnings)


def test_a_hedged_not_exploitable_is_not_enough_to_suppress(report, tree):
    root, _ = tree
    fake = FakeTransport(
        triage={
            "verdict": "not_exploitable",
            "confidence": 0.5,
            "reason": "probably fine.",
        },
        discovery={"findings": []},
    )
    run_model_passes(
        report,
        root=root,
        mode="hybrid",
        triage_suppress=True,
        client=client_with(fake),
    )
    assert report.findings[0].triage_verdict == "not_exploitable"
    assert len(report.gating("high")) == 1


def test_uncertain_carries_what_the_model_would_have_needed(report, tree):
    root, _ = tree
    fake = FakeTransport(
        triage={
            "verdict": "uncertain",
            "confidence": 0.4,
            "reason": "the caller is not in this file.",
            "needed": "the route that calls lookup()",
        },
        discovery={"findings": []},
    )
    run_model_passes(report, root=root, mode="hybrid", client=client_with(fake))
    assert "the route that calls lookup()" in report.findings[0].triage_reason


def test_triage_is_shown_the_flow_and_the_numbered_source(report, tree):
    root, _ = tree
    fake = FakeTransport(
        triage={"verdict": "uncertain", "confidence": 0.3, "reason": "."},
        discovery={"findings": []},
    )
    run_model_passes(report, root=root, mode="hybrid", client=client_with(fake))

    sent = fake.sent_to(TRIAGE_SYSTEM)[0]
    assert "py-sqli" in sent and "CWE-89" in sent
    assert "argument 0 of `cur.execute`" in sent
    assert "10 |     cur.execute(query)" in sent, "needs numbered source"


# -- discovery ------------------------------------------------------------


def test_a_located_proposal_enters_the_report_and_never_gates(report, tree):
    root, _ = tree
    fake = FakeTransport(
        triage={"verdict": "exploitable", "confidence": 0.9, "reason": "."},
        discovery={
            "findings": [
                {
                    "title": "Missing authorisation check on the lookup",
                    "line": 7,
                    "code": 'uid = request.args.get("id")',
                    "cwe": "CWE-862",
                    "severity": "high",
                    "confidence": "likely",
                    "rationale": "No check of who is asking before the query.",
                    "fix": "Check the caller owns the row.",
                }
            ]
        },
    )
    usage = run_model_passes(
        report, root=root, mode="hybrid", client=client_with(fake)
    )

    proposed = [f for f in report.findings if f.provenance == "model"]
    assert len(proposed) == 1
    found = proposed[0]
    assert found.taint.rule_id == "model-cwe-862"
    assert found.taint.cwe == "CWE-862"
    assert found.severity == "high"
    # Two independent reasons it cannot gate: provenance, and a source that
    # is marked unresolved because none was analysed.
    assert found.taint.unresolved_source
    assert found not in report.gating("low")
    assert report.counts()["llm_proposed"] == 1
    assert usage["passes"]["discovery"]["confirmed"] == 1
    assert usage["passes"]["discovery"]["dropped_unlocatable"] == 0


def test_a_proposal_that_cannot_be_located_is_discarded_and_counted(report, tree):
    root, _ = tree
    fake = FakeTransport(
        triage={"verdict": "exploitable", "confidence": 0.9, "reason": "."},
        discovery={
            "findings": [
                {
                    "title": "Hardcoded credential",
                    "line": 3,
                    "code": 'PASSWORD = "hunter2"',
                    "cwe": "CWE-798",
                    "severity": "critical",
                    "confidence": "certain",
                    "rationale": "A literal password.",
                },
                {
                    "title": "Out of range entirely",
                    "line": 9000,
                    "code": "whatever",
                    "cwe": "CWE-20",
                    "severity": "low",
                    "confidence": "uncertain",
                    "rationale": "Nothing is there.",
                },
            ]
        },
    )
    usage = run_model_passes(
        report, root=root, mode="hybrid", client=client_with(fake)
    )

    assert [f for f in report.findings if f.provenance == "model"] == []
    assert usage["passes"]["discovery"]["proposed"] == 2
    assert usage["passes"]["discovery"]["dropped_unlocatable"] == 2
    assert any("could not be found at the line" in w for w in report.warnings)


def test_a_proposal_a_couple_of_lines_off_is_kept_and_says_so(report, tree):
    root, _ = tree
    fake = FakeTransport(
        triage={"verdict": "exploitable", "confidence": 0.9, "reason": "."},
        discovery={
            "findings": [
                {
                    "title": "Query built by concatenation",
                    "line": 9,
                    "code": 'query = "SELECT * FROM users WHERE id=" + uid',
                    "cwe": "CWE-89",
                    "severity": "high",
                    "confidence": "certain",
                    "rationale": "Concatenated SQL.",
                }
            ]
        },
    )
    run_model_passes(report, root=root, mode="hybrid", client=client_with(fake))

    proposed = [f for f in report.findings if f.provenance == "model"][0]
    assert "line(s) from the reported line" in proposed.taint.flow[0].detail


def test_hybrid_discovery_is_told_what_the_engine_already_found(report, tree):
    root, _ = tree
    fake = FakeTransport(
        triage={"verdict": "exploitable", "confidence": 0.9, "reason": "."},
        discovery={"findings": []},
    )
    run_model_passes(report, root=root, mode="hybrid", client=client_with(fake))

    sent = fake.sent_to(DISCOVERY_SYSTEM)[0]
    assert "Do not re-report them" in sent
    assert "py-sqli" in sent


def test_llm_mode_is_an_independent_arm_and_disables_the_gate(report, tree):
    root, _ = tree
    fake = FakeTransport(discovery={"findings": []})
    usage = run_model_passes(
        report, root=root, mode="llm", client=client_with(fake)
    )

    # No triage: there is nothing to annotate in an arm that is meant to be
    # independent of the engine's answers.
    assert fake.sent_to(TRIAGE_SYSTEM) == []
    sent = fake.sent_to(DISCOVERY_SYSTEM)[0]
    assert "No analyser findings are provided" in sent
    assert "py-sqli" not in sent, "the independent arm must not be shown them"

    assert report.mode == "llm"
    assert report.gating("low") == [], "llm mode never gates"
    assert len(report.findings) == 1, "the engine's findings are still reported"
    assert usage["mode"] == "llm"
    assert any("the gate is disabled" in w for w in report.warnings)


def test_discovery_reads_files_the_engine_found_nothing_in(tmp_path):
    clean = tmp_path / "clean.py"
    clean.write_text("def add(a, b):\n    return a + b\n", encoding="utf-8")
    scanned = run_scan([str(clean)], str(tmp_path))
    assert scanned.findings == []

    fake = FakeTransport(discovery={"findings": []})
    usage = run_model_passes(
        scanned,
        root=str(tmp_path),
        files=[str(clean)],
        mode="llm",
        client=client_with(fake),
    )
    assert usage["passes"]["discovery"]["files_examined"] == 1


def test_a_capped_discovery_run_says_how_much_it_did_not_read(tmp_path):
    paths = []
    for i in range(4):
        path = tmp_path / f"m{i}.py"
        path.write_text("def f():\n    return 1\n", encoding="utf-8")
        paths.append(str(path))
    scanned = run_scan(paths, str(tmp_path))

    fake = FakeTransport(discovery={"findings": []})
    usage = run_model_passes(
        scanned,
        root=str(tmp_path),
        files=paths,
        mode="llm",
        max_discovery_files=2,
        client=client_with(fake),
    )
    assert usage["passes"]["discovery"]["files_examined"] == 2
    assert usage["passes"]["discovery"]["files_eligible"] == 4
    assert any("2 of 4 analysable files" in w for w in scanned.warnings)


# -- repair ---------------------------------------------------------------


def test_a_verified_patch_is_reported_with_a_diff_and_is_not_applied(report, tree):
    root, path = tree
    before = open(path, encoding="utf-8").read()
    fake = FakeTransport(
        repair={
            "replacement": PARAMETERISED,
            "explanation": "Bind the id as a query parameter.",
            "behaviour_change": False,
        }
    )
    usage = run_model_passes(
        report, root=root, mode="engine", repair=True, client=client_with(fake)
    )

    repair = report.findings[0].repair
    assert repair["accepted"] is True
    assert repair["applied"] is False
    assert repair["attempts"] == 1
    assert "cur.execute(query, (uid,))" in repair["diff"]
    assert repair["verified_by"] == "engine re-scan of the patched file"
    assert usage["passes"]["repair"] == {
        "eligible": 1,
        "attempted": 1,
        "accepted": 1,
        "rejected": 0,
        "verified_by": "engine re-scan of the patched file",
    }
    assert open(path, encoding="utf-8").read() == before, "must not touch the tree"


@pytest.mark.parametrize(
    "replacement, expected",
    [
        (BY_DELETION, "lost more than half its lines"),
        (BY_BREAKING, "does not parse"),
        (BY_DROPPING_THE_IMPORT, "that were not there before"),
    ],
    ids=["by-deletion", "by-breaking-the-file", "by-dropping-the-import"],
)
def test_a_fake_fix_is_rejected_with_the_reason(report, tree, replacement, expected):
    root, _ = tree
    fake = FakeTransport(
        repair=[
            {"replacement": replacement, "explanation": "Fixed."},
            {"replacement": replacement, "explanation": "Fixed again."},
        ]
    )
    usage = run_model_passes(
        report, root=root, mode="engine", repair=True, client=client_with(fake)
    )

    repair = report.findings[0].repair
    assert repair["accepted"] is False
    assert "diff" not in repair, "a rejected patch must not be offered as a diff"
    assert any(expected in reason for reason in repair["reasons"])
    assert usage["passes"]["repair"]["rejected"] == 1


def test_a_rejection_is_fed_back_and_the_second_attempt_can_succeed(report, tree):
    root, _ = tree
    fake = FakeTransport(
        repair=[
            {"replacement": BY_DELETION, "explanation": "Removed the function."},
            {"replacement": PARAMETERISED, "explanation": "Parameterised it."},
        ]
    )
    usage = run_model_passes(
        report, root=root, mode="engine", repair=True, client=client_with(fake)
    )

    repair = report.findings[0].repair
    assert repair["accepted"] is True
    assert repair["attempts"] == 2
    second = fake.sent_to(REPAIR_SYSTEM)[1]
    assert "The analyser rejected that patch" in second
    assert "lost more than half its lines" in second
    assert usage["passes"]["repair"]["accepted"] == 1


def test_repair_skips_a_finding_triage_called_not_exploitable(report, tree):
    root, _ = tree
    fake = FakeTransport(
        triage={
            "verdict": "not_exploitable",
            "confidence": 0.95,
            "reason": "constrained to an enum.",
        },
        discovery={"findings": []},
        repair={"replacement": PARAMETERISED, "explanation": "."},
    )
    usage = run_model_passes(
        report,
        root=root,
        mode="hybrid",
        repair=True,
        triage_suppress=True,
        client=client_with(fake),
    )
    assert fake.sent_to(REPAIR_SYSTEM) == []
    assert usage["passes"]["repair"]["eligible"] == 0
    assert report.findings[0].repair is None


def test_an_accepted_patch_is_a_sarif_fix_and_a_rejected_one_is_not(report, tree):
    root, _ = tree
    fake = FakeTransport(
        repair={"replacement": PARAMETERISED, "explanation": "Parameterised."}
    )
    run_model_passes(
        report, root=root, mode="engine", repair=True, client=client_with(fake)
    )
    document = json.loads(sarif.render(report))
    result = document["runs"][0]["results"][0]
    assert result["fixes"][0]["artifactChanges"][0]["replacements"][0][
        "insertedContent"
    ]["text"] == PARAMETERISED
    assert "verified by" in result["fixes"][0]["description"]["text"]

    report.findings[0].repair = {"accepted": False, "reasons": ["nope"], "attempts": 2}
    document = json.loads(sarif.render(report))
    assert "fixes" not in document["runs"][0]["results"][0]


def test_the_table_prints_the_patch_and_the_rejection(report, tree):
    root, _ = tree
    fake = FakeTransport(
        repair={
            "replacement": PARAMETERISED,
            "explanation": "Bind the id.",
            "notes": "needs no new import",
            "behaviour_change": True,
        }
    )
    run_model_passes(
        report, root=root, mode="engine", repair=True, client=client_with(fake)
    )
    rendered = table.render(report, "high")
    assert "patch: accepted" in rendered
    assert "changes behaviour" in rendered
    assert "needs no new import" in rendered
    assert rendered.isascii(), "the table reaches cp1252 consoles"

    report.findings[0].repair = {
        "accepted": False,
        "attempts": 2,
        "reasons": ["the finding is still reported after the patch"],
    }
    rendered = table.render(report, "high")
    assert "patch: not accepted after 2 attempt(s)" in rendered
    assert "still reported after the patch" in rendered


# -- degradation ----------------------------------------------------------


def test_a_missing_sdk_degrades_the_run_and_names_the_remedy(report, tree):
    root, _ = tree
    # No transport, so the client takes the live path and tries to import a
    # package this environment does not have. That is the default experience
    # of running --mode hybrid without installing the extra.
    usage = run_model_passes(
        report,
        root=root,
        mode="hybrid",
        cache_dir=None,
        client=ClaudeClient(cache_dir=None),
    )

    assert report.findings[0].triage_verdict is None
    assert len(report.gating("high")) == 1, "the engine's verdict still stands"
    assert usage["halted"]
    assert any("pip install anthropic" in w for w in report.warnings)


def test_an_exhausted_budget_keeps_the_work_already_done(tmp_path):
    files = []
    for name in ("a.py", "b.py"):
        path = tmp_path / name
        path.write_text(VULNERABLE, encoding="utf-8")
        files.append(str(path))
    scanned = run_scan(files, str(tmp_path))
    assert len(scanned.findings) == 2

    fake = FakeTransport(
        triage={"verdict": "exploitable", "confidence": 0.9, "reason": "."},
        usage={
            "input_tokens": 1_000_000,
            "output_tokens": 0,
            "cache_read_input_tokens": 0,
            "cache_creation_input_tokens": 0,
        },
    )
    # One call at a million input tokens costs $4.00 on the default model, so
    # the second call is refused by the budget, not by the transport.
    usage = run_model_passes(
        scanned,
        root=str(tmp_path),
        mode="hybrid",
        client=client_with(fake, budget_usd=1.0),
    )

    verdicts = [f.triage_verdict for f in scanned.findings]
    assert verdicts.count("exploitable") == 1
    assert verdicts.count(None) == 1
    assert usage["passes"]["triage"] == {
        "examined": 1,
        "eligible": 2,
        "verdicts": {"exploitable": 1},
        "removed_from_gate": 0,
    }
    assert usage["cost_usd"] == pytest.approx(4.0)
    assert any("budget ran out" in w for w in scanned.warnings)
    assert len(scanned.gating("high")) == 2, "both findings still gate"


def test_a_refusal_is_counted_and_the_pass_carries_on(tmp_path):
    files = []
    for name in ("a.py", "b.py"):
        path = tmp_path / name
        path.write_text(VULNERABLE, encoding="utf-8")
        files.append(str(path))
    scanned = run_scan(files, str(tmp_path))

    fake = FakeTransport(
        triage=[
            ModelRefused("declined by safety classifiers"),
            {"verdict": "exploitable", "confidence": 0.9, "reason": "."},
        ],
        discovery={"findings": []},
    )
    usage = run_model_passes(
        scanned, root=str(tmp_path), mode="hybrid", client=client_with(fake)
    )

    assert usage["passes"]["refusals"] == 1
    assert usage["passes"]["triage"]["examined"] == 1
    assert [f.triage_verdict for f in scanned.findings].count("exploitable") == 1
    assert any("declined by safety" in w for w in scanned.warnings)


def test_credentials_rejected_mid_pass_stops_cleanly(report, tree):
    root, _ = tree
    fake = FakeTransport(triage=AgentUnavailable("Claude rejected the credentials"))
    usage = run_model_passes(
        report, root=root, mode="hybrid", client=client_with(fake)
    )
    assert "became unavailable" in usage["halted"]
    assert len(report.gating("high")) == 1


def test_an_unpriced_model_reports_null_cost_rather_than_a_guess(report, tree):
    root, _ = tree
    fake = FakeTransport(
        triage={"verdict": "exploitable", "confidence": 0.9, "reason": "."},
        discovery={"findings": []},
    )
    usage = run_model_passes(
        report,
        root=root,
        mode="hybrid",
        client=client_with(fake, model="claude-not-a-real-model"),
    )
    assert usage["cost_usd"] is None
    assert any("spend is reported as null" in note for note in usage["notes"])


# -- the cache ------------------------------------------------------------


def test_a_rerun_replays_from_cache_without_calling_the_model(tmp_path, tree):
    root, path = tree
    cache = str(tmp_path / "cache")
    reply = {"verdict": "exploitable", "confidence": 0.9, "reason": "line 7."}

    first_fake = FakeTransport(triage=reply, discovery={"findings": []})
    first = run_scan([path], root)
    run_model_passes(
        first,
        root=root,
        mode="hybrid",
        client=ClaudeClient(transport=first_fake, cache_dir=cache, budget_usd=10.0),
    )
    calls = len(first_fake.requests)
    assert calls == 2  # one triage, one discovery

    # A transport that refuses to answer: if the second run reaches it at all,
    # the cache did not do its job.
    def explode(_request):
        raise AssertionError("the cache should have answered this")

    second_fake = FakeTransport(triage=explode, discovery=explode)
    second = run_scan([path], root)
    usage = run_model_passes(
        second,
        root=root,
        mode="hybrid",
        client=ClaudeClient(transport=second_fake, cache_dir=cache, budget_usd=10.0),
    )

    assert second_fake.requests == []
    assert usage["cached_calls"] == calls
    assert usage["calls"] == 0
    assert usage["cost_usd"] == 0.0
    assert second.findings[0].triage_verdict == "exploitable"
    assert os.path.isdir(cache)


def test_a_corrupt_cache_entry_is_a_miss_not_a_failure(tmp_path, tree):
    root, path = tree
    cache = tmp_path / "cache"
    cache.mkdir()
    (cache / "deadbeef.json").write_text("{not json", encoding="utf-8")

    fake = FakeTransport(
        triage={"verdict": "uncertain", "confidence": 0.3, "reason": "."},
        discovery={"findings": []},
    )
    scanned = run_scan([path], root)
    usage = run_model_passes(
        scanned,
        root=root,
        mode="hybrid",
        client=ClaudeClient(transport=fake, cache_dir=str(cache), budget_usd=10.0),
    )
    assert usage["calls"] == 2


# -- the oracle, directly -------------------------------------------------


def test_the_window_spans_source_to_sink(report):
    finding = report.findings[0].taint
    window = window_for(VULNERABLE, finding, pad=2)
    assert window.start <= finding.source.line
    assert window.end >= finding.sink.line
    assert "request.args" in window.text and "cur.execute" in window.text


def test_splice_keeps_the_original_line_endings():
    """A CRLF file must not come back LF.

    Not cosmetic: converting the file would put every line of it in the
    diff, which buries the one line that is the security fix.
    """
    crlf = VULNERABLE.replace("\n", "\r\n")
    window = Window(start=1, end=1, text="import sqlite3")
    patched = splice(crlf, window, "import sqlite3  # noqa")
    assert patched.startswith("import sqlite3  # noqa\r\n")
    assert "\n" not in patched.replace("\r\n", "")
    assert patched.count("\r\n") == crlf.count("\r\n")


def test_an_empty_replacement_is_rejected_before_anything_is_scanned(report):
    finding = report.findings[0].taint
    window = window_for(VULNERABLE, finding)
    verdict = verify(VULNERABLE, "app.py", finding, window, "   \n  ", "python")
    assert verdict.accepted is False
    assert "empty" in verdict.reasons[0]
