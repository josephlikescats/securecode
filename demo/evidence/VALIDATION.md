# Verification record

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
- `rule-catalog.json`: current 29 unique sink rules, invariants, severity, argument indices and matching options.
- `terminal-transcript.txt`: real CLI/report/baseline/diff and generated-test output with expected exit codes.
- `api-*.json`: real API requests/responses using an in-process FastAPI TestClient.
- `health.json`: real API engine/language/ML metadata.
- `sql-report.json`, `.sarif`, `.xml`, `.gitlab.json`: actual generated output formats.
- `baseline.json`: baseline for the SQL demo, not a repair.
- `cross-file.json`, `per-file.json`: confirmed vs unresolved analysis of the same three-file example.
- `diff-report.json`: selected changes in an isolated local git demo repository.
- `cli-parse-error.json`: recorded parse error despite CLI exit zero.
- `cli-secret.json`: current CLI omission of the separate secret rule family.
- `oracle-verdicts.json`: local oracle accepts fixed replacement and rejects unchanged source.
- `identity-comparison.json`: actual finding locations vs templated legacy attack contract.
- `generated-closure-test.py.txt`: generated pytest source saved as a non-collected text artifact.

The rehearsal database is isolated under `demo/workspace/`. The live demo uses
`demo/runtime/`. Normal user history in `data/` was not cleared. Product source,
workflows and deployment files were not changed by this demo task.

Rerunning the rehearsal regenerates evidence, timestamps and scan IDs. When its
isolated git repository already exists, its three setup steps are omitted, so
the number of checks may be smaller while the scenarios remain the same.
