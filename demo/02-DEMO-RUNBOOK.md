# Live demo: actions, explanations and expected results

## Before the audience arrives

From the project root run `demo/scripts/run-demo.ps1`. It should finish with all
checks passing. The first run includes three isolated git setup checks; reruns
omit those, so the total check count can be smaller. An intentional failing
scan/test is recorded as a passing rehearsal check when its exit code is expected.

Start the API and web launchers in two terminals as described in the README.
Open four tabs/windows: `/scan`, `/dashboard`, `/findings`, and API `/docs`.
Open the fixture files in your editor. Keep a third PowerShell terminal at the
project root for CLI commands. Increase terminal/editor font size before starting.

Use `/settings` to save `http://127.0.0.1:8000` as the API URL if this browser has
an older URL saved. Do a health check:

```powershell
Invoke-RestMethod http://127.0.0.1:8000/health
```

Expect `status=healthy`, `engine=taint-ast`, and `ml_enabled=false`. The health
endpoint's language list does not test whether the JS grammar packages are
installed; the rehearsal's JS/TSX scans do.

For a fresh visual history without deleting anything, start the API in a new
terminal with a new database filename before importing the app:

```powershell
$env:SECURECODE_HISTORY_DB = Join-Path (Get-Location) 'demo\runtime\presentation-02.db'
.\.venv\Scripts\python.exe -m uvicorn src.api.main:app --host 127.0.0.1 --port 8000
```

Stop the existing demo API first with Ctrl+C. The launcher always selects its
own `demo-history.db`; use the direct command above when choosing another DB.
Never clear the normal history for presentation preparation.

## Recommended 15-minute sequence

| Time | Show | Point you should make |
| --- | --- | --- |
| 0:00-1:00 | Problem and architecture diagram | This scanner follows values to known dangerous uses |
| 1:00-4:00 | Python SQL before/fix/after in browser | Source, propagation, sink argument, proposed diff, rescan |
| 4:00-5:30 | JavaScript or React XSS | Different syntax, same security model |
| 5:30-8:00 | Three-file Python CLI scan | Function summaries cross module boundaries |
| 8:00-10:00 | CLI gate and baseline | Findings, policy and identity have different roles |
| 10:00-12:00 | Swagger test/fingerprint endpoints and evidence | Regression checks and verification contracts have limits |
| 12:00-13:00 | Dashboard and findings | Real persisted history, with historical aggregation caveat |
| 13:00-15:00 | Optional model architecture, research, limitations | Separate measured capabilities from planned/optional work |

## Demo 1: SQL injection, fix and rescan

1. Open `/scan`, select **Paste code**, choose **Python**.
2. Set filename to `sql_case.py` and paste `fixtures/python/sql_vulnerable.py`.
3. Click the scan button. Expect **one critical SQL injection finding**, CWE-89,
   rule `py-sqli`, source `input()` on line **6**, sink `cursor.execute` on line
   **8**, dangerous argument **0**.
4. Expand the finding row. Show the analyzed path and the **Suggested fix** diff.
   The deterministic suggestion changes the concatenation into `?` plus a
   `(user_id,)` bound parameter tuple.
5. Say: "The request value is allowed to reach the database as data. The
   vulnerability is letting it change SQL structure. The analyzer tracks which
   argument receives it."
6. Copy/paste `fixtures/python/sql_fixed.py`, keeping filename `sql_case.py`,
   and scan again. Expect **zero findings**, with a successful parse.
7. Say: "I reviewed and changed the code, then rescanned it. The UI's fix is a
   suggestion; it has not automatically written to a repository."

The inline SQL shape was deliberately chosen because the rewriter supports it.
If you move the query construction to a separate variable, it may return
advisory guidance. That is a supported limitation, not a reason to improvise a
fake patch during the presentation.

**Do not use the dashboard's count to prove closure.** It retains historical
findings even after a clean scan. The clean response in `/scan` and the regression
test are your evidence for this particular modeled flow.

## Demo 2: two XSS shapes

JavaScript: filename `preview.js`, language JavaScript, paste
`fixtures/javascript/xss_vulnerable.js`. Expect one high finding, CWE-79,
`js-xss-dom`, on line 4. Expand it, then replace with `xss_fixed.js` and rescan.
Expect zero: `textContent` treats the value as text instead of markup.

React: filename `Preview.tsx`, language TSX / React, paste
`fixtures/react/xss_vulnerable.tsx`. Expect one high `js-xss-react` finding on
line 3. Replace with `xss_fixed.tsx`, expect zero. Explain that React's ordinary
JSX text rendering escapes the text; `dangerouslySetInnerHTML` opts into HTML.
The vulnerable component uses `props.body` because destructured parameter tracking
is a known miss. Do not rewrite it as `function Preview({body})` for this demo.

These are analysis fixtures rather than complete applications. The JS fixture
uses an Express-shaped request source and a DOM sink to make the modeled path
small; it does not represent a deployable server/browser program.

## Demo 3: cross-file analysis

Show `routes.py`, `service.py`, `repository.py` in
`fixtures/cross_file/vulnerable`. Narrate input -> service -> repository -> SQL.
The files do not need to be executed to establish the static flow.

```powershell
.\.venv\Scripts\python.exe -m src.cli.main scan demo/fixtures/cross_file/vulnerable
$LASTEXITCODE
```

Expect one critical finding, a confirmed source in `routes.py:6`, sink in
`repository.py:6`, and exit **1**. The report's flow is a summarized path: it
does not necessarily print every internal service hop even though summary
propagation crosses that module.

```powershell
.\.venv\Scripts\python.exe -m src.cli.main scan demo/fixtures/cross_file/vulnerable --no-whole-program
$LASTEXITCODE
```

Expect an unresolved parameter-sourced repository finding and exit **0** under
the default gate. Explain: "Per-file analysis can see a suspicious callee but
cannot confirm the separate input caller. Whole-program summaries connect it."
Do not say per-file always has zero findings; here it loses the **confirmed** flow.

```powershell
.\.venv\Scripts\python.exe -m src.cli.main scan demo/fixtures/cross_file/fixed
$LASTEXITCODE
```

Expect exit **0**, with the query parameterized. This feature is Python-only
across files today; single-file JS function summaries are a separate capability.

## Demo 4: CI gate, reports and baselines

```powershell
.\.venv\Scripts\python.exe -m src.cli.main scan demo/fixtures/python/sql_vulnerable.py --fail-on high
$LASTEXITCODE   # 1
.\.venv\Scripts\python.exe -m src.cli.main scan demo/fixtures/python/sql_fixed.py --fail-on high
$LASTEXITCODE   # 0
.\.venv\Scripts\python.exe -m src.cli.main scan demo/fixtures/python/sql_vulnerable.py --format sarif -o demo/evidence/live.sarif
$LASTEXITCODE   # 1; writing a report does not turn off the gate
```

Open `evidence/sql-report.sarif`. Show `ruleId`, source/sink `codeFlows`, and
`partialFingerprints`. SARIF makes scanner evidence consumable by CI/code-scanning
tools; generating it locally does not prove a live GitHub upload ran.

```powershell
.\.venv\Scripts\python.exe -m src.cli.main scan demo/fixtures/python/sql_vulnerable.py --write-baseline demo/evidence/live-baseline.json
$LASTEXITCODE   # 0 because baseline creation intentionally accepts the current backlog
.\.venv\Scripts\python.exe -m src.cli.main scan demo/fixtures/python/sql_vulnerable.py --baseline demo/evidence/live-baseline.json --baseline-audit
$LASTEXITCODE   # 0, finding remains visible as baselined
```

Say: "A baseline is an acknowledgment of existing findings. It changes policy,
not the source code. It must not be described as a security fix."

After the rehearsal, demonstrate rename/line-shift stability using its generated
copy:

```powershell
.\.venv\Scripts\python.exe -m src.cli.main scan demo/workspace/renamed_sql.py --baseline demo/evidence/baseline.json --baseline-audit
```

For diff scope, use the isolated repo created by the rehearsal:

```powershell
.\.venv\Scripts\python.exe -m src.cli.main scan demo/workspace/diff-repo --diff-base HEAD
```

Expect one changed vulnerable file, exit 1. Say that a clean diff-scoped result
only covers selected changed files. A diff may omit unchanged modules needed for
full cross-file confirmation. Avoid changing this project's own git history live.

## Demo 5: tests and patch contracts using Swagger

Swagger's primary scan schema is `/api/v1/scan`. You can paste the `request`
object from `evidence/api-sql-vulnerable.json` into **Try it out**. The saved
file wraps a request and response; do not paste the whole wrapper as a request.

The easiest live walkthrough is:

```powershell
.\demo\scripts\api-demo.ps1
```

It posts source to the running API, displays real metadata and a suggested diff,
generates tests and prints stats. It adds scans to the demo API's history.

In Swagger, show `/api/v1/tests/generate` with `findings` copied from a scan,
`language=python` and `file_path=demo/fixtures/python/sql_vulnerable.py`.
Returned code contains a scanner-closure test and explicitly skipped runtime
payload scaffolds. The browser has no button for this endpoint.

For the actual fail-before/pass-after proof, open
`evidence/terminal-transcript.txt` at **generated closure test**. The rehearsal
saved a generated test, ran it on a vulnerable **workspace copy** (exit 1), replaced
that copy with the fixed source, and reran the same test (exit 0). The checked-in
fixtures were not edited. The final passing test can be rerun:

```powershell
.\.venv\Scripts\python.exe -m pytest demo/workspace/test_generated_closure.py -q
```

For `/api/v1/attack-fingerprints`, use the `request` object from
`evidence/api-patch-fingerprints.json`. Show patch signature, malicious/benign
test inputs, invariant and verification steps. They are **generated expectations**,
not recorded exploit outcomes. The API does not execute these inputs.

Open `evidence/identity-comparison.json` and explain why actual finding metadata
has distinct source/sink lines while the legacy fingerprint contract uses the
sink line for its source. This is also the motivation for the separate study.

## Supporting demonstrations

- **Command injection:** upload `python/command_vulnerable.py` in the browser.
  Expect one critical CWE-78 flow across a function call. Upload the fixed file,
  expect zero. The fix uses direct filesystem operations rather than a shell.
- **Sanitization:** scan `python/sql_sanitized.py`. Expect no reported findings
  and `suppressed=1` in the JSON. Parameter binding is still the clearer SQL fix.
- **Unresolved source:** CLI scan `python/unresolved.py` exits 0 by default;
  add `--include-unresolved` to get 1. It is a gate choice, not disappearance.
- **Fabricated secret:** scan `python/secret_literal.py` through the API/browser,
  expect CWE-798. The fixed environment lookup has no finding. The CLI currently
  misses the literal secret. Do not use a real credential: API snippets/contracts
  can include the literal value despite redaction in some detector metadata.
- **Parse failure:** paste `python/parse_error.py.txt` with filename `broken.py`
  and language Python. The UI should say it was not analyzed, not clean.
  `evidence/cli-parse-error.json` shows the CLI error list despite an exit of 0.
- **Oracle:** open `evidence/oracle-verdicts.json`. A human-written fixed replacement
  was accepted and an unchanged replacement rejected. This proves the local
  verification logic, not a live model's performance.

## Optional model segment

Use the diagram and oracle verdict evidence for the main presentation. No model
credential is needed. If you independently choose to demonstrate live model usage,
install the SDK, configure a supported model and credentials, then use a tiny scope:

```powershell
# Optional, network-dependent, sends source to a model provider and may incur cost.
.\.venv\Scripts\python.exe -m pip install anthropic
.\.venv\Scripts\python.exe -m src.cli.main scan demo/fixtures/python/sql_vulnerable.py --mode hybrid --repair --model YOUR_SUPPORTED_MODEL_ID --budget-usd 0.10 --cache-dir demo/runtime/model-cache
```

Replace the model placeholder. The budget is checked between calls, not a
guarantee of an exact dollar ceiling. Treat outputs/costs from that run as
separate evidence. This kit made **zero model calls**. Do not claim the dashboard
fixes are model-generated or that oracle acceptance proves runtime correctness.

## GitHub and dependency checks

Keep GitHub scanning optional. It needs internet, git, an accessible public repo
and enough time for cloning; its current path is per-file and does not populate
scan history. A repo like `octocat/Hello-World` is an access smoke check, not a
guaranteed vulnerable demo. Prefer your saved local fixtures for reliable findings.

If showing dependencies, explain exact pinned versions and inspect each returned
dependency `status`. An unavailable lookup or skipped ranges are not clean bills
of health. No live OSV/GitHub result was prevalidated by this kit.

## If something fails live

| Symptom | Action |
| --- | --- |
| Cannot reach API | Check API terminal and `/health`; save the correct API URL in Settings |
| Port is already in use | Use `start-api.ps1 -Port 8001`, save 8001 in Settings, and pass it to `api-demo.ps1 -ApiUrl http://127.0.0.1:8001` |
| Web port occupied | Use `start-web.ps1 -Port 3001`; add that origin to `CORS_ALLOWED_ORIGINS` before API startup |
| JS scan says parser unavailable | Install `demo/requirements-demo.txt`; do not interpret zero findings as success |
| UI findings count stays high after fix | Explain historical aggregation; show the individual clean scan response |
| No rewrite available | Explain `advisory`/`guarded`; use the verified inline SQL fixture for the rewrite segment |
| Network or model fails | Continue with local engine, CLI, saved API responses and reports |
| Exit 1 from scan | Expected for a vulnerable fixture; show `$LASTEXITCODE` and explain gating |
| Exit 0 with parse errors | Inspect report coverage; state the current CLI limitation |

If the UI is unavailable, run the CLI and show the architecture/code tour. If
everything is unavailable, use saved JSON, SARIF, oracle verdicts and the terminal
transcript and explicitly label them **recorded rehearsal output**. Never present
a saved result as a fresh live scan.

## Five-minute cut

Spend 45 seconds explaining the architecture, 2 minutes on SQL before/fix/after,
1 minute on CLI exits and the SARIF artifact, and 75 seconds on limits and the
optional model architecture. Keep cross-file, fingerprint research and supporting
examples for questions.
