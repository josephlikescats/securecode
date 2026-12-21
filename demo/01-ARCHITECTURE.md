# How the project works, from start to finish

## 1. The problem it solves

An injection vulnerability is about where a value comes from and how it is used.
`cursor.execute(...)` alone is not evidence of SQL injection. SecureCode asks
whether an untrusted value reaches the SQL statement argument, or whether it is
passed separately as data. The same question applies to shell commands, HTML,
file paths, network destinations and other dangerous operations.

This is **static application security testing (SAST)**: it parses source without
starting the scanned application. It produces evidence of a modeled flow, not
proof that an attacker successfully exploited a running application.

The product has three entry points: a browser UI, an HTTP API, and a command-line
scanner. The browser and CLI share language analysis code but use different
wrappers and report contracts. This distinction explains several feature gaps.

## 2. Current runtime architecture

```mermaid
flowchart TD
    U[Presenter or developer] --> W[React dashboard]
    W --> A[Axios API client]
    A --> F[FastAPI endpoints]
    F --> V[VulnerabilityDetector compatibility wrapper]
    V --> E[scan_source dispatch]
    E --> P[Python ast adapter]
    E --> J[JS / TS / TSX tree-sitter adapter]
    R[Source / sink / sanitizer rule catalogue] --> P
    R --> J
    V --> S[Literal secret detection]
    P --> IR[TaintFinding intermediate representation]
    J --> IR
    IR --> V
    V --> F
    F --> AF[Legacy attack fingerprint generator]
    F --> DB[SQLite scan history]
    F --> FIX[Deterministic fix suggestions]
    F --> TG[Regression test generator]
    F --> W
    C[CLI] --> SEL[File selection / optional git diff]
    SEL --> RUN[Scan runner]
    RUN --> WP[Python whole-program summaries]
    WP --> P
    RUN --> E
    RUN --> REP[ScanReport]
    REP --> G[Severity / baseline / provenance gate]
    REP --> OUT[Table / JSON / SARIF / JUnit / GitLab]
    REP -. optional .-> LLM[Model triage / discovery / repair]
    LLM --> OR[Engine oracle for proposed patches]
    OR --> E
```

No PostgreSQL, Redis, message broker, classifier training, or background worker
is needed by this running path. Those names remain in older configuration files.
The API's SQLite store is the actual persistence layer.

## 3. A browser scan, step by step

1. You open `/scan`. `ScanPage.tsx` holds the selected mode, language, filename,
   source text, loading state, results and fixes.
2. Pasted source is already text. A browser upload is read with `file.text()`;
   its extension selects a language. This single-file upload uses the **same
   JSON scan endpoint** as pasted code, not `/scan/file`.
3. Axios sends `{code, language, file_path}` to `POST /api/v1/scan`.
4. FastAPI validates `ScanRequest` with Pydantic. Source must be nonempty and
   is limited to 1,000,000 characters for this JSON endpoint.
5. `VulnerabilityDetector.scan()` chooses a language, calls `scan_source`, then
   runs literal secret detection separately. A recognized filename extension
   takes precedence over the supplied language. Choose matching names/languages.
6. The language adapter parses, computes function summaries, tracks tainted
   values, checks sink rules and returns a `ScanOutcome`.
7. The wrapper converts reported IR findings into `VulnerabilityFinding`
   objects. Sanitizer-suppressed flows become a count. Timing uses a monotonic
   performance clock; the scan gets a UUID.
8. The endpoint serializes actual flow steps and also derives a separate legacy
   attack verification contract for each finding.
9. `ScanHistory.record()` stores the response JSON and finding count metadata
   in SQLite. Storage failures are logged rather than breaking a successful scan.
10. The response returns findings, fingerprints, timing, lines, parse status,
    error information, function count and suppressed count.
11. The UI displays the result, stores a copy in session storage, and then requests
    `/api/v1/fix/suggest` with the source. A fix request failing does not discard
    the scan. The fix is shown inside the finding's expanded card.

`/dashboard` queries health, statistics, recent history and grouped findings.
`/findings` queries grouped historical findings. These are API-backed views;
React Query handles fetching and caching. Charts use Recharts; UI widgets use
Material UI; routing uses React Router; motion uses Framer Motion.

## 4. The analysis vocabulary

| Term | Meaning in this project | Example |
| --- | --- | --- |
| Source | A modeled origin of untrusted data | `input()`, request data, environment input |
| Taint | An abstract marker carried with a value | User input stored in `user_id` |
| Propagation | A step that carries the marker onward | Assignment, concatenation, format, argument passing |
| Sink | A modeled dangerous operation and argument | Argument 0 of `cursor.execute` |
| Sanitizer | A recognized transformation that neutralizes specific CWE paths | `int()` for modeled numeric SQL input |
| Function summary | A description of which parameters are returned or reach sinks | `fetch_user` puts its first parameter into SQL |
| Confirmed source | The analyzer sees an actual modeled source feeding the sink | `input()` -> `fetch_user` -> `execute` |
| Unresolved source | A parameter/unbound value is modeled as external without a visible confirmed caller | `run_task(command)` with no call site |
| Invariant | The security property the rule says should hold | User input remains query data |
| CWE | A weakness class, distinct from a specific CVE advisory | CWE-89 SQL injection |

## 5. What happens inside a language adapter

Python uses standard-library `ast`. JavaScript, TypeScript and TSX use
tree-sitter grammars. The parser supplies actual syntax structure, so a comment
mentioning `os.system` is not a call.

The adapter indexes functions and resolves known imports/access paths. It
maintains an abstract environment from variable names to `TaintValue` objects.
Those values carry origin, flow steps, parameter dependencies and sanitizer
information. Assignments update the environment; strings and selected calls
propagate taint; branch environments are merged conservatively.

Functions are summarized over bounded rounds. A summary records which parameter
indices flow into returns or sinks. A caller can use a summary instead of
executing the callee. Python also models selected constructor-based receiver
types and the parameter shift for bound methods: a caller does not explicitly
pass `self`.

When a sink matches, the analyzer examines the dangerous argument specified by
the rule. It emits a finding when that argument carries taint. It retains a
finding with `suppressed_by` when a recognized sanitizer blocks the relevant
weakness. No model is involved in this detection path.

The rules are handcrafted, not learned from the CVE data pipeline. The current
catalogue has **41 unique sink rules spanning 12 CWEs** -- 29 built in, 9 hand-authored
and 3 imported from CodeQL's Models-as-Data rows (credited in `NOTICE`). `securecode rules`
prints the breakdown with an `origin` column.
The secret detector is a separate rule family for CWE-798, and since 20 December it
runs inside `securecode scan` as well as in the API (`--no-secrets` turns it off).
Dependency advisories are a third detector on the same footing. All three feed one
exit code. Run `python -m src.cli.main rules` for the actual sink catalogue.

For SQL, these two calls have different meanings:

```python
cursor.execute("SELECT name FROM users WHERE id = " + user_id)  # taint in arg 0
cursor.execute("SELECT name FROM users WHERE id = ?", (user_id,))  # taint in arg 1
```

The second still receives user input, but the statement structure is constant.
The fix removes a modeled flow into the dangerous argument. It does not merely
hide a keyword from a textual search.

## 6. Intermediate representation and identities

`src/analysis/ir.py` is the shared language-neutral representation. A
`TaintFinding` contains rule/CWE/severity/title, distinct source and sink
`Location` objects, actual `FlowStep`s, sink callee, argument index, source symbol,
language, invariant, confidence, unresolved status and sanitizer status.

Locations carry both file/line/column and enclosing-function coordinates. Token
normalization and structural body hashes support the study. These coordinates
do not mean the running product has adopted every experimental identity scheme.

**Four different identities must stay separate in your explanation:**

| Identity | Built from | What it is used for |
| --- | --- | --- |
| Scan UUID | A fresh random UUID | Looking up one scan response |
| API finding `rule_line` | Rule identifier and sink line | API compatibility, linking findings/fixes |
| CLI `stable_key` / report `key` | Rule, callee, argument, function, source symbol, flow kind/symbol chain | Baselines and report fingerprints; excludes file/line |
| Legacy `af_...` | Canonical JSON of finding id, templated locations/path, invariant, patch signature, example inputs, expected behaviors | Attack verification contract and fingerprint research |

The `af_` generator **does not read the real analyzed source/sink/flow fields**.
Its source defaults to the sink line and its path is templated from the finding.
Use `finding.flow` to explain the real taint path; do not use
`fingerprint.data_flow_path` as equivalent evidence. The rehearsal saves an
identity comparison that shows the discrepancy.

Stable keys are also not perfect: equivalent flows can share a key, and renaming
tainted symbols can change one. A baseline can cover multiple findings with the
same key; `--baseline-audit` reports that multiplicity.

## 7. A CLI run and CI gate

`src/cli/main.py` parses options and asks `select_files` for the scope. Full
directory scans use supported extensions and skip generated/vendor directories.
Single-file scans only select recognized extensions. Diff mode uses git
merge-base and diffs, also including staged, unstaged and untracked files.
Unsupported changed files are counted in a warning.

`run_scan` runs whole-program analysis by default. **That whole-program driver
currently covers Python only.** JS/TS/TSX still get per-file analysis. It builds
an unambiguous module index, publishes parameter/return/sink summaries under
global keys, records which keys callers consulted, and revisits affected callers.
The outer fixpoint is bounded at **4 rounds**; the per-language function-summary
loops are bounded at **3 rounds**. Python parameter sink lists are capped at 8.
Ambiguous imports are refused and counted, and an exhausted global cap is noted.

The runner wraps IR findings as a `ScanReport`. Baseline matches, optional model
annotations, warnings, parse errors, scope metadata and report statistics belong
to this run layer, not the detector's security rules.

`ScanReport.gating()` considers severity, baseline match, provenance, unresolved
status and explicit triage suppression. By default a high/critical **engine**
finding with a confirmed source fails the gate. Model-proposed findings never
gate. `llm` mode disables gating even though engine findings remain available
for comparison. `--triage-suppress` is the explicit exception allowing model
triage to reduce an engine gate; it requires a confident verdict.

Reports: terminal table, JSON, SARIF with code-flow locations, JUnit XML, and
GitLab report JSON. The CLI does not write API scan history or create `af_`
contracts. It currently also does not call the literal secret detector.

Exit codes are intended as 0=pass, 1=gating findings, 2=scan invocation failure.
Missing paths/baselines and failed git references produce 2. **Per-file parse
failures are currently recorded in the report but do not by themselves produce
2**; an invalid-only scan returns 0. Consumers must inspect coverage/error fields.
This is a real implementation limitation, verified in the demo.

## 8. Remediation and test generation

The dashboard uses `src/analysis/remediate.py`, a deterministic source rewriter.
It identifies the sink expression and offers `rewrite`, `guarded` or `advisory`.
Inline SQL concatenation is a good rewrite demo. A query built in a variable
elsewhere may produce advisory guidance instead. Guards need application-specific
values; advisory items need manual work. Returned diffs have `applied=false`.

The UI label "Ready to apply" describes a proposed rewrite. There is no automatic
application path: `/fix/apply` returns HTTP 501. You manually review/edit code and
rescan it. Deterministic suggestion is distinct from the CLI model repair oracle;
the API suggestion endpoint does not run that oracle.

`SecurityTestGenerator` produces **Python pytest code even for JS/TS target
source**, because the scanner itself runs in Python. With a target file path it
generates a test that rescans the file and asserts matching CWE/sink facts no
longer appear. Without a target path it returns a skipped scaffold. Runtime
attack-input tests remain skipped until a human supplies the application's
actual calling harness.

The API hydrates incoming findings using only legacy fields, losing optional
rule/callee/argument/flow metadata. Consequently API-generated matching can be
broader than direct generator usage. The rehearsal uses the direct full-metadata
generator for its fail-before/pass-after demonstration and also saves the API
result, so the distinction is visible.

Passing such a generated test means this analyzer no longer sees that modeled
flow in that file. It is not a general runtime correctness test, and a per-file
generated test cannot establish closure of every cross-file flow.

## 9. Optional CLI model layer

`engine` is offline. `hybrid` adds model triage and discovery. `llm` is an advisory
comparison arm; the code still runs the engine first. `--repair` adds proposed
patches even when the initial mode is engine. The API/UI do not invoke this layer.

`ClaudeClient` lazily imports the optional Anthropic SDK, snapshots request
messages, hashes request content/settings for caching, and records usage.
Its price table estimates dollars from response token usage at stored rates;
unknown model IDs yield null cost. The budget is checked **between requests**,
so it is not an exact prepaid cap: one request can exceed the remaining budget,
and an unpriced model prevents a priced-spend comparison. The configured default
model string is not evidence the provider supports it; choose a confirmed model
if demonstrating a live call.

Triage is capped at 40 findings, discovery at 12 files, repair at 10 findings
with 2 attempts each; discovery source is capped at 48,000 characters per file.
Counters and warnings explain partial work. Missing SDK/credentials, refusals
or exhausted budgets degrade the result rather than invalidating the engine.
Live model behavior was not exercised for this demo; tests use replacement
transports. Source is sent to the external provider when model mode is used.

Repair replaces a window in an in-memory copy, then `oracle.verify` checks:
parse success, target stable key absent, no new keys, no unrelated keys lost,
function name still present, and no loss of more than half the window's nonempty
lines. The name check is textual and deletion checks are heuristic. Verification
uses per-file `scan_source`, not whole-program analysis. An accepted patch is a
proposal under this analyzer's model, not proof of semantic equivalence or exploit
closure. Nothing is written to the scanned working tree.

## 10. Persistence and browser connection

SQLite tables: `scans` stores one JSON response plus metadata per scan;
`findings` stores severity/category/CWE rows linked to the scan; `counters` stores
generator/activity counters. WAL mode, foreign keys and a write lock support
local usage. History retains up to 500 scans; totals describe retained scans.
`tests_generated` counts generation **requests**, not individual generated tests.

`/findings` deduplicates recent historical findings by file, line, CWE, category
and title, retaining occurrence counts. A later clean scan does **not** mark an
older finding resolved or remove it. Therefore UI "Open findings" is historical
aggregation, not a complete issue-state tracker.

Axios base URL precedence: browser `securecode.apiUrl` in localStorage, then
build-time `VITE_API_URL`, then same-origin when served on 8000, otherwise
`http://127.0.0.1:8000`. `/settings` changes that browser-local connection.
FastAPI CORS defaults allow localhost/127.0.0.1 on 3000, 4173 and 5173.
The repo's dev script actually serves on 3000. A Vite `/api` proxy exists but the
default absolute Axios URL talks to the backend directly.

## 11. GitHub, dependencies and deployment

The GitHub endpoint shallow-clones a public repository with git into a temporary
directory, inventories it and reads candidate source/manifests. It analyzes
each file separately, adds a separate secret scan, queries OSV for supported
dependency manifests, and attempts cleanup. It does not use the CLI Python
whole-program driver or record API history. Token configuration does not add an
authenticated token to the actual clone URL/command; do not claim private-repo
cloning works because a `GITHUB_TOKEN` field exists.

Only concrete pinned versions are queried by the dependency checker. Requirements
with ranges and npm versions with `^`/`~` are skipped rather than guessed.
Statuses distinguish `ok`, `degraded`, and `unavailable`; no pinned versions is
not proof a whole dependency tree is safe. Root manifests are the ones handled
by the current endpoint; nested manifests/lockfile resolution are not comprehensive.
GitHub secret checks overlap the wrapper's secret checks and may duplicate rows.
The GitHub scan response has less complete parse coverage than the primary scan.

The checked-in GitHub workflow is real configuration, but differs from the newer
CLI: it scans per-file via the compatibility wrapper, generates `af_` contracts,
and fails on critical findings. GitLab/Jenkins helper classes mostly generate
templates; their trigger/result methods return placeholders. Demonstrate the
CLI report formats locally, not a fabricated live CI service integration.

Docker/Compose/Kubernetes/Render/Vercel files describe deployment scaffolding.
The backend Dockerfile references a missing `config/` folder; it also installs
before source is copied. Browser URLs in Compose/Kubernetes use internal service
names, and `VITE_API_URL` must be set at frontend build time. SQLite needs durable
storage if deployed; replicated API instances do not automatically share one
consistent history store. These files are not a verified production deployment.

## 12. What sits outside the runtime

`src/data_pipeline` fetches NVD/GitHub vulnerability records and preprocesses
code. It is historical/auxiliary tooling, not training a live detector.
`fpstudy` measures identity churn under transformations and upstream edits.
`paper` builds a research PDF from study artifacts. `patent` builds draft filing
material and contains a prior-art blocker memo. None is called by a normal UI
scan. See the code tour and research guide for this separate lifecycle.
