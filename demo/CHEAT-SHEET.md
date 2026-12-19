# Presenter cheat sheet

**Say this:** "SecureCode statically traces untrusted data into known dangerous
uses. It explains the flow, suggests selected changes and exports CI evidence."

**Stack:** React/TypeScript/Vite -> Axios -> FastAPI/Pydantic -> Python AST or
JS/TS/TSX tree-sitter -> rules + taint findings -> SQLite history and API results.
CLI -> selection -> Python whole-program summaries/per-file JS -> ScanReport ->
baseline/provenance/severity gate -> reports. Optional model layer is CLI-only.

## Start from the project root

```powershell
.\demo\scripts\run-demo.ps1        # rehearsal, no server/key/model required
.\demo\scripts\start-api.ps1       # terminal 1
.\demo\scripts\start-web.ps1       # terminal 2
.\demo\scripts\api-demo.ps1        # terminal 3, optional live API demonstration
```

Browser: `http://127.0.0.1:3000/scan`. API docs:
`http://127.0.0.1:8000/docs`. Settings API URL: `http://127.0.0.1:8000`.

## Main example

Python SQL fixture: **source line 6**, **sink line 8**, **argument 0**, CWE-89,
critical. Bound parameters change the dangerous use; `execute` stays present.
Vulnerable = 1 finding; fixed = 0. Expand the card for flow and suggested diff.
Keep the same UI filename for before/after.

JavaScript DOM XSS: high `js-xss-dom`, line 4. React TSX: high `js-xss-react`,
line 3. Fixed text/JSX rendering = 0. Use `props.body`, not destructuring.

## CLI commands

```powershell
.\.venv\Scripts\python.exe -m src.cli.main scan demo/fixtures/cross_file/vulnerable
$LASTEXITCODE   # 1, confirmed Python cross-file flow
.\.venv\Scripts\python.exe -m src.cli.main scan demo/fixtures/cross_file/vulnerable --no-whole-program
$LASTEXITCODE   # 0, unresolved finding remains but default gate excludes it
.\.venv\Scripts\python.exe -m src.cli.main scan demo/fixtures/cross_file/fixed
$LASTEXITCODE   # 0
.\.venv\Scripts\python.exe -m src.cli.main scan demo/fixtures/python/sql_vulnerable.py --baseline demo/evidence/baseline.json --baseline-audit
$LASTEXITCODE   # 0, accepted backlog; not repaired
```

## Facts to remember

- 29 unique sink rules; 15 Python, 14 JS/TS, 11 CWEs. Literal secrets are separate.
- Python cross-file = CLI only today. Browser/GitHub batch paths are per-file.
- Current detector = deterministic; model-assisted triage/discovery/repair = optional CLI.
- Fix suggestions are not applied; `/fix/apply` returns 501.
- Generated tests re-scan source; runtime payload scaffolds remain skipped.
- API `af_` contract path is templated; actual evidence is `finding.flow`.
- Dashboard counts stored history; fixed scans do not resolve old rows automatically.
- CLI literal secrets omitted; invalid-only CLI scan can exit 0 with report errors.
- API raw secret snippets can leak literal values: use fabricated demo values only.
- Passing a scan/test is bounded analyzer evidence, not proof of application security.
- 436 product tests passed, frontend build passed, scripted scenario rehearsal passed.
- No live model/GitHub/OSV evaluation was done by this kit; no browser was available for click QA.

## Fallback files

`evidence/terminal-transcript.txt`, `sql-report.sarif`, `api-sql-vulnerable.json`,
`api-remediation.json`, `cross-file.json`, `oracle-verdicts.json`,
`generated-closure-test.py.txt`. Say "recorded rehearsal output" if showing these.

**Finish with:** "The prototype demonstrates detection, explanation, reviewed
repair proposals and CI reporting. Coverage, identity consistency, deployment
and runtime verification are the next areas to strengthen."
