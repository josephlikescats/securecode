# Verification record

## Re-verified 21 December 2026, revision `b2031a1`

The engine changed materially after the October rehearsal below: the sink
catalogue grew from 29 rules to 41, the secret and dependency detectors were
wired into the CLI, the gate learned to refuse a result it could not produce,
and detection recall was measured against the 39-repository CVE corpus for the
first time. These checks were re-run on the current revision.

| Check | Observed result |
| --- | --- |
| `python -m pytest tests/ -q` | **478 passed**, 20.00 seconds |
| `python -m src.cli.main rules` | **41 sink rules** (29 builtin, 9 authored, 3 codeql-mad) across **12 CWE classes** |
| `python -m fpstudy.selftest` | **OK** |
| `npm run build` in `src/web` | TypeScript check and Vite production build passed, 34.48 s |
| `scan demo/fixtures/python/sql_vulnerable.py --fail-on high` | exit **1**, as expected |
| `scan src api --fail-on medium` | exit **0**; 22 findings, none gating |
| Detection recall, 39 real CVEs | **35.9%** of fixes had a finding in a changed file; 17.9% matched the advisory CWE; 12.8% would have gated the build |
| `python demo/scripts/verify_demo.py` | **61/61 checks passed**, evidence regenerated |
| Live model calls | **0**. The model layer has still never run against a live model |

`rule-catalog.json` in this directory was regenerated from the current
catalogue and now lists all 41 rules with their `provenance` field.

Two checks in the rehearsal asserted behaviour that the 20 December changes
reversed, and both were corrected rather than tolerated:

- The catalogue check asserted `len(rules) == 29`. A fixed count fails every
  time the tool gets better, which teaches a team to ignore a red check. It now
  asserts the shape instead: every rule unique, every one carrying the fields a
  finding is built from, and at least as many as before.
- The secrets check asserted that the CLI *omitted* literal secrets. It now
  asserts the opposite, because the CLI reports them, and that a committed
  credential is CWE-798 and gates the build.

What was **not** re-run: the fingerprint stability study. Its figures remain
pinned to revision `226114a` and are still accurate for the behaviour they
record.

## Original rehearsal

Verified locally on **11 October 2026 (Asia/Shanghai)**, starting from source
revision `226114afe7898887bb45560091a9b102ee17cbf8`.

| Check | Observed result |
| --- | --- |
| `python -m pytest tests -q` | **436 passed**, 17.05 seconds |
| `npm run build` in `src/web` | TypeScript check and Vite production build passed |
| `python -m fpstudy.selftest` | Passed; synthetic fixture only |
| `python demo/scripts/verify_demo.py` / `run-demo.ps1` | First complete run **61/61**; final expanded rehearsal **60/60** (existing git setup reused) |
| `demo/scripts/start-api.ps1` | Started local Uvicorn on 8000 with isolated demo history |
| `demo/scripts/start-web.ps1` | Started Vite on 3000 with strict port selection |
| `demo/scripts/api-demo.ps1` | Live HTTP scan, suggestion, test generation and stats succeeded |
| HTTP `GET http://127.0.0.1:3000/scan` | 200; frontend source delivery checked |
| Browser visual/click verification | Not available: computer-use browser inventory returned no enabled browsers |
| Live model calls | **0**; oracle demonstration uses human-written replacements |
| Live GitHub/OSV lookups | Not performed; controlled-response product tests cover logic |
| Docker/Compose/Kubernetes/hosted services | Not executed; source inspection found deployment defects |

Environment: Windows PowerShell, Python 3.13.1, Node 22.13.1. Exact small runtime
versions are in `../requirements-demo.txt`. Frontend build emitted a nonfatal Vite
CJS deprecation warning. UI walkthroughs were derived from the current React
source, API behavior and successful build; they are not claimed as browser click
test results.

## Evidence files

- `verification.json`: per-scenario pass/fail, timestamp, Python/version/revision and no-model provenance.
- `rule-catalog.json`: current 41 unique sink rules with provenance, invariants, severity, argument indices and matching options.
- `terminal-transcript.txt`: real CLI/report/baseline/diff and generated-test output with expected exit codes.
- `api-*.json`: real API requests/responses using an in-process FastAPI TestClient.
- `health.json`: real API engine/language/ML metadata.
- `sql-report.json`, `.sarif`, `.xml`, `.gitlab.json`: actual generated output formats.
- `baseline.json`: baseline for the SQL demo, not a repair.
- `cross-file.json`, `per-file.json`: confirmed vs unresolved analysis of the same three-file example.
- `diff-report.json`: selected changes in an isolated local git demo repository.
- `cli-parse-error.json`: recorded parse error with CLI exit zero. **Superseded 20 Dec:**
  a missing parser now voids the gate and exits 2. A syntax error in the scanned
  project is still reported as not analysed rather than failing the build.
- `cli-secret.json`: the CLI's former omission of the secret rule family. **Superseded
  20 Dec:** the CLI now runs it by default.
- `oracle-verdicts.json`: local oracle accepts fixed replacement and rejects unchanged source.
- `identity-comparison.json`: actual finding locations vs templated legacy attack contract.
- `generated-closure-test.py.txt`: generated pytest source saved as a non-collected text artifact.

The rehearsal database is isolated under `demo/workspace/`. The live demo uses
`demo/runtime/`. Normal user history in `data/` was not cleared. Product source,
workflows and deployment files were not changed by this demo task.

Rerunning the rehearsal regenerates evidence, timestamps and scan IDs. When its
isolated git repository already exists, its three setup steps are omitted, so
the number of checks may be smaller while the scenarios remain the same.
