# SecureCode: explanation and demo kit

Prepared from the actual repository on **11 October 2026** and re-verified on
**21 December 2026** at revision `b2031a1`. This folder explains the current
implementation, including places where older project documentation overstates it.
See `evidence/VALIDATION.md` for what was re-run and what was not.

**Your one-sentence explanation:** SecureCode statically follows untrusted
values through Python and JavaScript/TypeScript code to known dangerous operations,
explains the resulting flows, suggests selected fixes, and provides reports and
build gates; an optional CLI model layer adds advice and proposed patches.

## Start here for the external review

Added 18 December 2026 for the major-project review, which asks for a one-sheet
write-up, a team presentation, cross-question readiness and a working
demonstration.

| What | Where | Use it for |
| --- | --- | --- |
| **Study guide** | [learner/index.html](learner/index.html) | Learning the whole system from zero. 18 modules, a step-through flow tracer, a text-search-versus-parse-tree comparison, and 24 cross-question drills with progress tracking. Open it in a browser. |
| **One-sheet write-up** | [WRITEUP-SHEET.md](WRITEUP-SHEET.md) | Title, abstract, introduction, methodology, results, conclusion and the diagram, sized for a single side. |
| **Code learner** | [codelearner/SecureCode-Code-Learner.zip](codelearner/SecureCode-Code-Learner.zip) | Walking the source itself: 304 units across 15 files, in teaching order, with the real code and a written explanation on the ones that carry the ideas. Contains an .exe and a standalone .html. |
| **Live GitHub demonstration** | [scenario/](scenario/) | Push a feature branch, watch the pipeline refuse it, fix it in one line, watch it pass. Runbook in the study guide, module 11. |

The CI workflow at `.github/workflows/security-scan.yml` now drives the real
CLI: it scopes to changed files on a pull request, uploads SARIF to the Security
tab with the full taint path, posts and updates one pull-request comment, and
lets the CLI's own gate decide the build.

## Read in this order

1. [Architecture and full lifecycle](01-ARCHITECTURE.md): understand the system from input to output.
2. [Live demo runbook](02-DEMO-RUNBOOK.md): commands, clicks, timing, expected results, fallback plan.
3. [Code tour](03-CODE-TOUR.md): where each feature lives and which code to show.
4. [Questions and answers](04-QUESTIONS-AND-ANSWERS.md): prepare for a viva or technical review.
5. [Feature truth table and limitations](05-FEATURES-AND-LIMITS.md): avoid unsupported claims.
6. [Research and fingerprint study](06-RESEARCH.md): explain the separate experimental work.
7. [Talk track](07-TALK-TRACK.md): opening, architecture explanation, and a slide-by-slide outline.
8. [Verification record](evidence/VALIDATION.md): what was actually checked here.

Keep [the one-page cheat sheet](CHEAT-SHEET.md) open while presenting.

## What is included

| Folder | Purpose |
| --- | --- |
| `fixtures/python/` | Vulnerable/fixed SQL and command flows, sanitization, unresolved caller, fabricated secret, parse failure |
| `fixtures/javascript/` | DOM XSS before and after a change to text output |
| `fixtures/react/` | React `dangerouslySetInnerHTML` before and after normal JSX rendering |
| `fixtures/cross_file/` | Three Python modules with a route -> service -> repository flow, plus fixed counterparts |
| `scripts/` | API/frontend launchers, live API walkthrough, automated rehearsal |
| `evidence/` | Actual requests/responses, reports, baseline, oracle verdicts, generated regression test, terminal transcript |
| `workspace/` | Generated rehearsal files, isolated git repository and rehearsal DB; ignored by git |
| `runtime/` | Demo server's separate SQLite database; ignored by git |

These vulnerable fixtures are **source to scan**, not applications to run. Their
imports, tables, request objects and UI context are deliberately minimal. None
of the rehearsal commands executes a scanned program or an attack payload.
The command fix removes shell interpretation; it does not implement a filesystem
access policy. Other checks remain the application's responsibility.

## Start here on this Windows machine

From `C:\Users\rachi\DevSecOps`:

```powershell
# Rehearse first. No running server, internet, key or model required.
.\demo\scripts\run-demo.ps1
```

In **terminal 1**:

```powershell
.\demo\scripts\start-api.ps1
```

In **terminal 2**:

```powershell
.\demo\scripts\start-web.ps1
```

Open `http://127.0.0.1:3000/scan` and `http://127.0.0.1:8000/docs`.
Use Ctrl+C in each terminal to stop its process. The API launcher uses
`demo/runtime/demo-history.db`, leaving the normal `data/scan_history.db` alone.
The rehearsal uses a different DB in `demo/workspace/`; it does **not** seed the
live dashboard. Seed that with the browser scans or `scripts/api-demo.ps1`.

If PowerShell blocks a script under your organization's execution policy, run
the equivalent Python/npm commands in the runbook. No global policy change is
required by this kit.

## Fresh-machine setup

The current machine already has a working `.venv` and frontend dependencies.
On a new checkout, from the project root:

```powershell
python -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r demo/requirements-demo.txt
Push-Location src\web
npm.cmd ci
Pop-Location
.\demo\scripts\run-demo.ps1
```

The exact Python dependency versions were verified with Python **3.13.1**;
the project declares Python 3.11+, but this dependency snapshot has not been
tested on every supported Python version. The frontend was built with Node
**22.13.1**. Dependency installation requires network access; the core demo after
installation does not. JS/TS need the tree-sitter packages: the root dependency
files currently omit them. This small demo requirements file includes them.

The root `pyproject.toml` still includes obsolete heavyweight dependencies and
has a package-layout mismatch. For the demo, run `python -m src.cli.main` from
the project root, using the checked-out source.

## The five demonstrations you should prioritize

1. Python SQL injection: source -> concatenation -> query execution; then bound parameters remove the finding.
2. JavaScript/React XSS: HTML interpretation -> ordinary text rendering; compare the findings.
3. Python cross-file flow: CLI whole-program analysis confirms a flow that per-file analysis cannot confirm.
4. CI behavior: vulnerable exits 1, fixed exits 0, baseline changes gating without repairing code.
5. Explanation and verification: flow metadata, suggested diff, generated regression test, and recorded limitations.

For a five-minute presentation use the first and fourth. For a 15-minute
presentation follow the full runbook. Use the API docs for advanced capabilities;
the dashboard does not expose every backend endpoint.

**Do not scan the entire `demo/` folder and expect it to pass.** It contains
intentional vulnerabilities and both versions of the same examples. Scan one
fixture or one of the cross-file directories at a time. Adding this demo folder
also gives full repository security scans additional intentional findings.
