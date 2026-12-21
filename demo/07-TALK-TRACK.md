# Talk track and presentation outline

## Opening: approximately 45 seconds

"SecureCode is a source-code security scanner designed to fit into development
and CI. Its central question is whether untrusted data reaches a dangerous use.
For example, a database call is not automatically SQL injection: it matters
whether user input changes the statement or is passed as a bound parameter.

"The current detector uses static taint analysis, so it can work locally without
running the target program or calling a model. I can access it through a React
dashboard, a FastAPI API, or a CLI. I'll show one vulnerability, explain its
flow, review a suggested fix, and rescan the changed code. Then I'll show how
the same evidence becomes a CI report and gate."

## Architecture explanation: approximately 90 seconds

"The browser holds code and scan controls. It sends JSON through Axios to
FastAPI. The API validates the request and passes source to a compatibility
wrapper around the actual analyzer. Python is parsed with `ast`; JavaScript,
TypeScript and TSX use tree-sitter.

"Both adapters use source, sink and sanitizer rules and emit the same kind of
finding: a source location, sink location, propagation steps, argument index,
weakness class and severity. The API adds legacy verification contracts and
records the response in SQLite. The dashboard reads real stored scan history.

"The CLI uses the same analysis code with a repository selection layer and a
report/policy layer. Its Python whole-program pass connects function summaries
across files. Baselines, diff scope, severity and source confidence determine
what gates a build. It emits JSON, SARIF, JUnit or GitLab formats.

"An optional CLI model layer can triage, discover advisory gaps and propose
patches. It does not replace the default detector. Proposed patches are rescanned
in memory and still require human review."

## While showing the SQL finding

"This `input()` is the untrusted source. Assignment carries it into `user_id`.
Concatenation puts it into the SQL statement, and argument zero of `execute`
interprets that string as SQL. The finding includes that path, rather than just
pointing at a function name. The fix changes the query to a constant statement
and supplies the user value separately. On rescan, the dangerous-argument flow
is gone."

## While showing cross-file analysis

"The input is in a route module, the call goes through a service, and the query
is in the repository module. Summaries describe parameter behavior; a global
module index connects calls to those summaries. When I switch to per-file mode,
the repository still looks suspicious, but its input caller is unconfirmed and
the default gate changes. Cross-file confirmation is a Python CLI capability
in the current version."

## While showing the baseline

"The finding is still visible. The baseline accepts it as existing backlog and
therefore excludes it from the build gate. This is a policy decision, not a fix.
Its key excludes lines and filenames, which is why the demo rename/banner edit
keeps the match. Audit reports where one key covers multiple findings."

## While showing generated tests and research

"The generated test checks that this scanner's modeled flow is gone from the
target file; the recorded rehearsal fails before the edit and passes after it.
Runtime payload tests remain explicit scaffolds. The legacy verification
contract supplies inputs and expectations, but its hash is not proof of closure.
That distinction motivates the fingerprint study: edits can churn identities
without fixing a vulnerability."

## Closing: approximately 30 seconds

"The demonstrated result is local detection with explainable flow evidence,
selected fix proposals, regression re-scanning and CI reporting. The product
suite and demo scenarios pass in this environment. Its limits include incomplete
source/sink coverage, bounded analysis, historical finding aggregation and some
CLI/API differences. The model layer and research artifacts are separate
extensions; I have not presented them as measured live model performance or a
cleared patent claim."

## Suggested 10-slide outline

This is an outline to build slides from, not a generated PowerPoint deck.

| Slide | Show | Speaker focus |
| --- | --- | --- |
| 1. Problem | Vulnerable vs parameterized SQL | Dangerous use of untrusted input |
| 2. Scope and stack | Python/JS/TS/TSX, CLI/API/UI, SQLite | What runs today |
| 3. Architecture | Diagram from architecture guide | Entry points, analyzer and report boundaries |
| 4. Detection mechanics | Source -> assign -> concat -> sink | Argument-sensitive rules and summaries |
| 5. Live SQL demo | Browser before/diff/after | Evidence and reviewed repair |
| 6. Cross-file demo | Three Python modules | Global summary propagation and unresolved difference |
| 7. CI policy | Exit 1/0, SARIF, baseline | Finding vs policy vs identity |
| 8. Verification | Generated test and oracle verdicts | Analyzer closure vs runtime proof |
| 9. Research | Transformation pipeline | Churn, correspondence, ablations and provenance |
| 10. Validation and limits | 478 tests, build, measured recall on 39 CVEs | Honest capabilities and next steps |

## Study plan before your presentation

1. Trace the SQL fixture manually and explain every flow term without reading notes.
2. Trace the API request from `ScanPage` to `scan_code` to the language adapter.
3. Run the full rehearsal and locate each supporting artifact.
4. Explain every identity in the architecture guide and why a baseline is not repair.
5. Rehearse the 15-minute sequence with a timer; cut supporting demos if needed.
6. Answer the Q&A aloud, especially AI usage, completeness, generated tests and limits.
7. Keep the short talk track and saved evidence available during the live session.
