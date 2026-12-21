"""Rehearse the demo against the real project; never execute scanned source.

Run from any directory with the project's .venv Python. API calls use an
in-process TestClient and a separate SQLite file. No model calls or spend.
Only demo/workspace and demo/evidence are written.
"""
from __future__ import annotations

import asyncio
import json
import os
from pathlib import Path
import subprocess
import sys
from datetime import datetime
from zoneinfo import ZoneInfo

ROOT = Path(__file__).resolve().parents[2]
DEMO = ROOT / "demo"
FIXTURES = DEMO / "fixtures"
EVIDENCE = DEMO / "evidence"
WORKSPACE = DEMO / "workspace"
sys.path.insert(0, str(ROOT))
os.environ["PYTHONUTF8"] = "1"
WORKSPACE.mkdir(parents=True, exist_ok=True)
EVIDENCE.mkdir(parents=True, exist_ok=True)
os.environ["SECURECODE_HISTORY_DB"] = str(WORKSPACE / "verification-history.db")

from fastapi.testclient import TestClient
from src.api.main import app, scan_history
from src.analysis.engine import scan_source
from src.agent.oracle import verify, window_for
from src.models.test_generator import SecurityTestGenerator
from src.models.vulnerability_detector import VulnerabilityDetector

checks: list[dict] = []
transcript: list[str] = []


def save(name: str, value) -> None:
    (EVIDENCE / name).write_text(json.dumps(value, indent=2) + "\n", encoding="utf-8")


def check(name: str, passed: bool, observed=None) -> None:
    checks.append({"name": name, "passed": bool(passed), "observed": observed})
    print(f"{'PASS' if passed else 'FAIL'} {name}: {observed}")


def source(relative: str) -> str:
    return (FIXTURES / relative).read_text(encoding="utf-8")


def command(args: list[str], expected: int, label: str, cwd=ROOT):
    result = subprocess.run(args, cwd=cwd, capture_output=True, text=True,
                            encoding="utf-8", errors="replace", timeout=90)
    display = " ".join(args).replace(str(ROOT), "<project>").replace(sys.executable, "python")
    transcript.extend([f"\n$ {display}", result.stdout, result.stderr,
                       f"exit: {result.returncode}; expected: {expected}\n"])
    check(label, result.returncode == expected, result.returncode)
    return result


def cli(arguments: list[str], expected: int, label: str):
    return command([sys.executable, "-m", "src.cli.main", *arguments], expected, label)


def scan(client, relative: str, language: str, name: str):
    payload = {"code": source(relative), "language": language,
               "file_path": "demo/fixtures/" + relative}
    response = client.post("/api/v1/scan", json=payload)
    check(name + " HTTP", response.status_code == 200, response.status_code)
    data = response.json()
    save(name + ".json", {"request": payload, "response": data})
    return data


def main() -> int:
    catalogue = command([sys.executable, "-m", "src.cli.main", "rules", "--format", "json"],
                        0, "rule catalogue")
    rules = json.loads(catalogue.stdout)
    save("rule-catalog.json", rules)
    # Deliberately not a fixed number. The catalogue is meant to grow -- it went
    # 29 -> 41 on 20 December -- and a rehearsal that fails because the tool got
    # better teaches the team to ignore a red check. Assert the shape instead:
    # every rule unique, every one carrying the fields a finding is built from.
    ids = [r["id"] for r in rules]
    complete = all(r.get("cwe") and r.get("patterns") and r.get("argument_indices") is not None
                   for r in rules)
    check(f"{len(rules)} sink rules, all unique and complete",
          len(ids) == len(set(ids)) and complete and len(rules) >= 29, len(rules))
    # Explicitly clear only this rehearsal's dedicated database.
    scan_history.clear()
    with TestClient(app) as client:
        health = client.get("/health")
        save("health.json", health.json())
        check("API health", health.status_code == 200 and health.json()["engine"] == "taint-ast")
        cases = [
            ("python/sql_vulnerable.py", "python", "api-sql-vulnerable", "py-sqli", 1),
            ("python/sql_fixed.py", "python", "api-sql-fixed", None, 0),
            ("python/command_vulnerable.py", "python", "api-command-vulnerable", "py-cmdi-system", 1),
            ("python/command_fixed.py", "python", "api-command-fixed", None, 0),
            ("javascript/xss_vulnerable.js", "javascript", "api-js-vulnerable", "js-xss-dom", 1),
            ("javascript/xss_fixed.js", "javascript", "api-js-fixed", None, 0),
            ("react/xss_vulnerable.tsx", "tsx", "api-react-vulnerable", "js-xss-react", 1),
            ("react/xss_fixed.tsx", "tsx", "api-react-fixed", None, 0),
            ("python/secret_literal.py", "python", "api-secret-literal", "secret-named-assign", 1),
            ("python/secret_fixed.py", "python", "api-secret-fixed", None, 0),
        ]
        sql = None
        for relative, language, name, rule, count in cases:
            data = scan(client, relative, language, name)
            findings = data.get("findings", [])
            check(name + " result", data.get("parse_ok") is True and len(findings) == count
                  and (rule is None or findings[0].get("rule_id") == rule),
                  {"findings": len(findings), "rules": [f.get("rule_id") for f in findings]})
            if name == "api-sql-vulnerable":
                sql = data
        sanitized = scan(client, "python/sql_sanitized.py", "python", "api-sanitized")
        check("sanitizer retained as suppressed", not sanitized["findings"] and sanitized["suppressed"] > 0,
              sanitized["suppressed"])
        invalid = client.post("/api/v1/scan", json={"code": source("python/parse_error.py.txt"),
                              "language": "python", "file_path": "broken.py"})
        save("api-parse-error.json", invalid.json())
        check("parse failure is explicit in API", invalid.status_code == 200 and not invalid.json()["parse_ok"],
              {"status": invalid.status_code, "parse_ok": invalid.json().get("parse_ok")})
        fix = client.post("/api/v1/fix/suggest", json={"code": source("python/sql_vulnerable.py"),
                          "language": "python", "file_path": "demo/fixtures/python/sql_vulnerable.py"})
        save("api-remediation.json", fix.json())
        check("deterministic remediation", fix.status_code == 200 and fix.json()["count"] == 1
              and fix.json()["suggestions"][0]["kind"] == "rewrite", fix.json().get("by_kind"))
        proposed = fix.json()["suggestions"][0]["fixed_source"]
        outcome = scan_source(proposed, "fixed.py", "python") if proposed else None
        check("suggested SQL fix rescans clean", outcome is not None and outcome.parse_ok
              and not [f for f in outcome.findings if f.is_reported])
        generated = client.post("/api/v1/tests/generate", json={"findings": sql["findings"],
                                "language": "python", "file_path": "demo/fixtures/python/sql_vulnerable.py"})
        save("api-generated-tests.json", generated.json())
        check("API test generation", generated.status_code == 200 and generated.json()["count"] == 1)
        fingerprint_request = {"findings": sql["findings"], "original_code": source("python/sql_vulnerable.py"),
                               "patched_code": source("python/sql_fixed.py"),
                               "file_path": "demo/fixtures/python/sql_vulnerable.py"}
        fingerprints = client.post("/api/v1/attack-fingerprints", json=fingerprint_request)
        save("api-patch-fingerprints.json", {"request": fingerprint_request, "response": fingerprints.json()})
        check("patch signature present", fingerprints.status_code == 200 and
              fingerprints.json()["fingerprints"][0]["patch_diff_signature"].startswith("sha256:"))
        unavailable = client.post("/api/v1/fix/apply", json={"fix_id": "demo-fix"})
        save("api-apply-not-implemented.json", unavailable.json())
        check("apply reports not implemented", unavailable.status_code == 501, unavailable.status_code)
        # File and batch endpoints are different paths, and do not record history.
        before = client.get("/api/v1/stats").json()["total_scans"]
        upload = client.post("/api/v1/scan/file", files={"file": ("sql.py", source("python/sql_vulnerable.py"), "text/plain")})
        batch = client.post("/api/v1/scan/batch", json={"files": [{"code": source("python/sql_vulnerable.py"), "language": "python", "file_path": "sql.py"}]})
        check("direct upload and batch respond", upload.status_code == batch.status_code == 200)
        after = client.get("/api/v1/stats").json()["total_scans"]
        check("direct upload and batch do not add history", before == after, {"before": before, "after": after})
        save("api-history.json", client.get("/api/v1/history").json())
        save("api-stats.json", client.get("/api/v1/stats").json())
        save("api-findings.json", client.get("/api/v1/findings").json())
        client.post("/api/v1/scan", json={"code": source("python/sql_fixed.py"), "language": "python",
                    "file_path": "demo/fixtures/python/sql_vulnerable.py"})
        historical = client.get("/api/v1/findings").json()
        check("findings history retains older issue after clean rescan",
              any(f.get("file_path") == "demo/fixtures/python/sql_vulnerable.py" for f in historical["findings"]))
        # Inspect the actual attack-contract discrepancy, without executing inputs.
        finding, contract = sql["findings"][0], sql["fingerprints"][0]
        save("identity-comparison.json", {"engine_source_line": finding["source_line"],
             "engine_sink_line": finding["sink_line"], "api_finding_id": finding["id"],
             "attack_fingerprint": contract})
        check("legacy contract uses sink location for source", finding["source_line"] != finding["sink_line"]
              and contract["source_location"]["line"] == finding["sink_line"])
    # These demonstrate build gates; a failing scan is an expected success of the demo.
    sql_path = "demo/fixtures/python/sql_vulnerable.py"
    cli(["scan", sql_path], 1, "CLI vulnerable SQL gate")
    cli(["scan", "demo/fixtures/python/sql_fixed.py"], 0, "CLI fixed SQL gate")
    cli(["scan", "demo/fixtures/python/unresolved.py"], 0, "unresolved does not gate by default")
    cli(["scan", "demo/fixtures/python/unresolved.py", "--include-unresolved"], 1, "unresolved opt-in gate")
    cli(["scan", "demo/fixtures/cross_file/vulnerable", "--format", "json", "-o", "demo/evidence/cross-file.json"], 1, "cross-file gate")
    cross = json.loads((EVIDENCE / "cross-file.json").read_text(encoding="utf-8"))
    check("cross-file has confirmed flow spanning files", any(not f["unresolved_source"] and
          f["source"]["file"] != f["sink"]["file"] for f in cross["findings"]))
    cli(["scan", "demo/fixtures/cross_file/vulnerable", "--no-whole-program", "--format", "json", "-o", "demo/evidence/per-file.json"], 0, "per-file loses confirmed cross-file flow")
    cli(["scan", "demo/fixtures/cross_file/fixed"], 0, "fixed cross-file gate")
    for fmt, suffix in [("json", "json"), ("sarif", "sarif"), ("junit", "xml"), ("gitlab", "gitlab.json")]:
        cli(["scan", sql_path, "--format", fmt, "-o", f"demo/evidence/sql-report.{suffix}"], 1, fmt + " report")
    cli(["scan", sql_path, "--write-baseline", "demo/evidence/baseline.json"], 0, "baseline creation")
    cli(["scan", sql_path, "--baseline", "demo/evidence/baseline.json", "--baseline-audit"], 0, "baseline suppresses gate")
    moved = WORKSPACE / "renamed_sql.py"
    moved.write_text("# Added banner\n\n" + source("python/sql_vulnerable.py"), encoding="utf-8")
    cli(["scan", str(moved), "--baseline", "demo/evidence/baseline.json", "--baseline-audit"], 0, "baseline survives file rename and line shift")
    invalid_path = WORKSPACE / "parse_error.py"
    invalid_path.write_text(source("python/parse_error.py.txt"), encoding="utf-8")
    cli(["scan", str(invalid_path), "--format", "json", "-o", "demo/evidence/cli-parse-error.json"], 0, "parse error currently returns CLI zero")
    bad_report = json.loads((EVIDENCE / "cli-parse-error.json").read_text(encoding="utf-8"))
    check("CLI zero still carries parse error", bool(bad_report["scope"]["files_with_errors"]))
    cli(["scan", "demo/workspace/no-such-file.py"], 2, "missing target is scan error")
    cli(["scan", sql_path, "--baseline", "demo/workspace/no-such-baseline.json"], 2, "missing baseline is scan error")
    # Secrets were an API-only feature until 20 December; they now run in the CLI
    # too, so this asserts the new behaviour. A committed credential is CWE-798 at
    # critical, which gates: the expected exit code is 1, not 0.
    cli(["scan", "demo/fixtures/python/secret_literal.py", "--format", "json",
         "-o", "demo/evidence/cli-secret.json", "--no-dependencies"], 1,
        "CLI reports literal secrets and gates on them")
    secret_report = json.loads((EVIDENCE / "cli-secret.json").read_text(encoding="utf-8"))
    check("CLI secret finding is CWE-798",
          any(f["cwe"] == "CWE-798" for f in secret_report["findings"]),
          [f["cwe"] for f in secret_report["findings"]])
    # Isolated git repository demonstrates --diff-base without editing this project's history.
    diff_repo = WORKSPACE / "diff-repo"
    diff_repo.mkdir(exist_ok=True)
    if not (diff_repo / ".git").exists():
        command(["git", "init"], 0, "demo git init", diff_repo)
        (diff_repo / "app.py").write_text(source("python/sql_fixed.py"), encoding="utf-8")
        command(["git", "add", "app.py"], 0, "demo git stage", diff_repo)
        command(["git", "-c", "user.name=SecureCode Demo", "-c", "user.email=demo@example.invalid",
                 "commit", "-m", "Demo clean base"], 0, "demo git commit", diff_repo)
    (diff_repo / "app.py").write_text(source("python/sql_vulnerable.py"), encoding="utf-8")
    cli(["scan", str(diff_repo), "--diff-base", "HEAD", "--format", "json", "-o", "demo/evidence/diff-report.json"], 1, "diff-scoped gate")
    # Demonstrate oracle mechanics locally with a human-written replacement. No LLM.
    original = source("python/sql_vulnerable.py")
    taint = next(f for f in scan_source(original, "sql.py", "python").findings if f.is_reported)
    window = window_for(original, taint)
    accepted = verify(original, "sql.py", taint, window, source("python/sql_fixed.py"), "python")
    rejected = verify(original, "sql.py", taint, window, window.text, "python")
    save("oracle-verdicts.json", {"origin": "human-written demo replacements; no model called",
                                "fixed": accepted.to_dict(), "unchanged": rejected.to_dict()})
    check("oracle accepts closed flow", accepted.accepted, accepted.reasons)
    check("oracle rejects unchanged flow", not rejected.accepted, rejected.reasons)
    # Exercise generated regression tests: they must fail before and pass after a real edit.
    target = WORKSPACE / "regression_target.py"
    target.write_text(original, encoding="utf-8")
    detector = VulnerabilityDetector()
    findings = asyncio.run(detector.detect(original, "python", "demo/workspace/regression_target.py"))
    tests = asyncio.run(SecurityTestGenerator().generate_tests(findings, "python", "demo/workspace/regression_target.py"))
    generated_path = WORKSPACE / "test_generated_closure.py"
    generated_path.write_text(tests[0].test_code, encoding="utf-8")
    (EVIDENCE / "generated-closure-test.py.txt").write_text(tests[0].test_code, encoding="utf-8")
    command([sys.executable, "-m", "pytest", str(generated_path), "-q"], 1, "generated closure test fails before fix")
    target.write_text(source("python/sql_fixed.py"), encoding="utf-8")
    command([sys.executable, "-m", "pytest", str(generated_path), "-q"], 0, "generated closure test passes after fix")
    revision = subprocess.run(["git", "rev-parse", "HEAD"], cwd=ROOT, capture_output=True, text=True).stdout.strip()
    try:
        verified_at = datetime.now(ZoneInfo("Asia/Shanghai")).isoformat()
    except Exception:
        verified_at = "2026-10-11 (client date; timezone database unavailable)"
    result = {"verified_at": verified_at, "git_revision": revision, "python": sys.version,
              "api_transport": "in-process TestClient; dedicated history DB",
              "model_calls": 0, "checks": checks, "all_passed": all(c["passed"] for c in checks)}
    save("verification.json", result)
    (EVIDENCE / "terminal-transcript.txt").write_text("\n".join(transcript), encoding="utf-8")
    print(f"\n{sum(c['passed'] for c in checks)}/{len(checks)} checks passed. Evidence: {EVIDENCE}")
    return 0 if result["all_passed"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
