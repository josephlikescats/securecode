<div align="center">

# SecureCode

**A security scanner that follows the data, not the pattern.**

Static taint analysis for Python and JavaScript/TypeScript — real source→sink flows,
argument-position aware, with an optional Claude layer that proposes patches
your analyser has to approve.

[![CI](https://github.com/josephlikescats/codesec/actions/workflows/ci.yml/badge.svg)](https://github.com/josephlikescats/codesec/actions/workflows/ci.yml)
[![Python](https://img.shields.io/badge/python-3.11%2B-blue.svg)](https://www.python.org/)
[![Tests](https://img.shields.io/badge/tests-360%20passing-brightgreen.svg)](#testing)
[![SARIF](https://img.shields.io/badge/output-SARIF%202.1.0-informational.svg)](#ci-integration)
[![License](https://img.shields.io/badge/license-MIT-lightgrey.svg)](#license)

[Quick start](#quick-start) ·
[CLI](#command-line) ·
[Model layer](#optional-model-layer) ·
[How detection works](#how-detection-works) ·
[CI](#ci-integration) ·
[API & dashboard](#api--dashboard)

</div>

---

## What it does

```console
$ python -m src.cli.main scan sample_repos/demo-scan-repo --fail-on high

[CRIT] OS command injection  [CWE-78 py-cmdi-system]
       vulnerable.py:4 in run_command
         line     8  source       input  -- Process stdin
         line     8  assign       user  -- assignment
         line     9  arg_pass     run_command  -- passed to run_command as argument 0
         line     4  sink         os.system  -- argument 0 of os.system
       sink: argument 0 of os.system   confidence 0.90
       fix: Untrusted input must not be interpreted as shell syntax or commands.

scanned     1 files, 12 lines in 0.00s
findings    1  (1 critical)
gate        1 finding(s) at or above high -- failing
```

Note the shape of that finding. The untrusted value enters at line 8, crosses a
function boundary at line 9, and reaches the sink at line 4 — in a different
function, *above* the line where the input appeared. That is a flow, not a
match. No regular expression finds it, and a classifier reading 40-line chunks
cannot tell you where it came from.

## Why it works this way

|  | Pattern matching | Chunked ML | **SecureCode** |
| --- | :---: | :---: | :---: |
| Tells `execute(sql)` from `execute(sql, params)` | ✗ | ✗ | **✓** argument positions |
| Follows a value across functions | ✗ | ✗ | **✓** interprocedural summaries |
| Follows it across files and modules | ✗ | ✗ | **✓** whole-program fixpoint |
| Follows it into a method on an object | ✗ | ✗ | **✓** receiver typing |
| Knows a sanitizer closed the path | ✗ | ✗ | **✓** tracked and reported |
| Distinguishes a credential from a docstring | ✗ | ~ | **✓** literals from the parse tree |
| Survives reformatting the file | ✗ | ✗ | **✓** position-free identity |
| Says what it could *not* read | ✗ | ✗ | **✓** in every report format |

The last row matters more than it looks. "No findings" and "no findings in the
four files I could parse" are different claims, and only one of them is safe to
merge on. Parse errors, diff-restricted scope, skipped languages and an
exhausted model budget all travel with the result in every output format.

**29 sink rules** across **11 CWEs** (15 Python, 14 JavaScript/TypeScript):
injection (SQL, OS command, dynamic code, LDAP, XXE, server-side template),
path traversal, SSRF, XSS including `dangerouslySetInnerHTML`, unsafe
deserialization and open redirect.

## Quick start

```bash
git clone https://github.com/josephlikescats/codesec.git
cd codesec
python -m venv .venv && source .venv/bin/activate   # Windows: .\.venv\Scripts\Activate.ps1
pip install -r requirements.txt

python -m src.cli.main scan . --fail-on high
```

No network, no API key and no model are needed for that — and never are, unless
you explicitly ask for the model layer.

## Command line

```bash
python -m src.cli.main scan <path> --fail-on high          # exit 0, 1 or 2
python -m src.cli.main scan . --diff-base origin/main      # only what changed
python -m src.cli.main scan . --format sarif -o out.sarif  # SARIF 2.1.0
python -m src.cli.main scan . --write-baseline base.json   # accept the backlog
python -m src.cli.main scan . --baseline base.json         # fail only on new
python -m src.cli.main rules                               # the catalogue
```

| Flag | What it does |
| --- | --- |
| `--fail-on` | Lowest severity that fails the build. Default `high`. |
| `--format` | `table`, `json`, `sarif`, `junit`, `gitlab`. |
| `--diff-base REF` | Scan only files changed since the fork point with `REF`. A clean result then means clean *in the changed files*, and the report says so. |
| `--baseline` / `--write-baseline` | Accept an existing backlog, fail only on new findings. |
| `--baseline-audit` | Report what the baseline matched, what is stale, and where one entry covers several findings. |
| `--no-whole-program` | Analyse each file on its own. Faster, but a flow whose source and sink are in different modules cannot be found at all. |
| `--include-unresolved` | Let findings sourced at a parameter with no visible caller fail the build. They are reported either way. |
| `--exit-zero` | Always exit 0 when the scan completed, whatever it found. |

**Exit codes have one meaning each:** `0` nothing at or above `--fail-on`,
`1` something is, `2` the scan could not be performed. A scan that failed never
looks like a scan that passed — a bad baseline, an unresolvable git ref and an
unwritable output file are all `2`.

**Baselines are keyed on identity, not position.** The key is built from the
rule, the sink callee, the argument index, the enclosing function, the source
symbol and the chain of tainted symbols — no file path, no line number. An
entry survives reformatting, inserted code above it, and renaming the file.
Where one key covers more than one finding, the report says so rather than
hiding it.

## Optional model layer

The default is deterministic. The model layer is strictly additive, and **no
model output can fail a build** — by construction, not by convention.

```bash
pip install anthropic                            # optional extra

python -m src.cli.main scan . --mode hybrid      # engine + triage + gap discovery
python -m src.cli.main scan . --repair           # propose patches, engine verifies them
python -m src.cli.main scan . --mode llm         # the model alone, as a comparison arm
```

| Mode | What runs | Can it gate? |
| --- | --- | :---: |
| `engine` *(default)* | Taint analysis only. No network, no key, no SDK. | **yes** — this is the gate |
| `hybrid` | Engine findings, plus model triage and a search for classes the rule catalogue has no rule for. | only the engine's findings |
| `llm` | The model alone, not shown what the engine found. | **no** — the gate is disabled |

### The repair pass proposes; the analyser decides

A language model asked to fix a vulnerability produces something that looks
like a fix every time, and looking like a fix is worth nothing. So a patch is
applied to a copy of the file and the engine re-reads it. It is reported as
**accepted** only if all four hold:

1. the file still parses,
2. the finding being repaired is gone,
3. no new finding appeared,
4. no unrelated finding changed state.

Plus two guards against the cheapest trick in the book — a model that deletes
the function passes 1–4 trivially. The enclosing function must still exist, and
the patched region must not have lost more than half its substantive lines.

Everything else is reported as **rejected, with the reason**, which is usually
information about the finding rather than about the model: a flow that cannot be
fixed inside its own window is telling you where the real repair belongs.
Accepted patches are emitted as a diff and as a SARIF `fixes` entry. **Nothing
is ever written to your working tree.**

### The rest of the guarantees

- **A proposed finding must be locatable.** The discovery pass may only report
  what it can point at — a line number and the code on that line. A proposal
  whose quoted code is not in the file is discarded and counted, because a
  finding that cannot be located is indistinguishable from an invention.
- **A model verdict cannot silence a finding** unless you pass
  `--triage-suppress`. Even then the finding stays in the report with the
  verdict, the confidence and the reason.
- **Spend is measured, not estimated** — from each response's own usage figures
  against a published price table. An unknown model id reports null rather than
  a guess, and the budget is checked before every call.
- **Re-scans are free and replay exactly.** Responses are cached by request, so
  scanning the same commit twice costs nothing the second time.
- **Failure degrades, never crashes.** A missing SDK, a rejected credential, a
  safety refusal or an exhausted budget drops the run back to the engine's
  result with a warning in every report format.

## How detection works

Detection is static taint analysis. There is no ML classifier in the detection
path and no regular expressions over raw lines.

- **Parsing** — Python through the standard library `ast`; JavaScript,
  TypeScript and TSX through tree-sitter. A file that does not parse is
  reported as an error, never as clean.
- **Flows** — the engine resolves an untrusted source, each propagation step,
  and the sink, so a finding carries a real source→sink pair instead of a
  single line.
- **Across the whole program** — a value read in a route module, handed to a
  service and used in a query three imports away is one finding with the path
  across all three files. Function summaries are published under a
  program-wide key and propagated to a fixpoint, so the chain can be any depth
  rather than one call. Pass `--no-whole-program` to analyse each file alone.
- **Into methods** — `self.repo.find(order_id)` only names a callee once
  `self.repo` has a class, so the engine tracks constructor assignments,
  `self.x = C()` attributes and module-level singletons. A bound method's
  `self` is accounted for when lining a call's arguments up against the
  callee's parameters, which is what most of real Python needs.
- **Argument positions** — sink rules name the *dangerous argument*. That is
  what separates `cur.execute(query)` (taint in argument 0 → reported) from
  `cur.execute(sql, (uid,))` (taint in argument 1 → not reported), and it is
  why a real fix is detectable and a cosmetic edit is not.
- **Sanitizers** — a flow neutralised by a recognised sanitizer is suppressed
  *and retained*, then reported as a count. "Sanitised" and "not found" are
  different claims about the code.
- **Unconfirmed sources** — a flow starting at a function parameter with no
  visible caller is real but unproven. Reported at reduced confidence and kept
  out of the gate unless you opt in.
- **Credentials** — matched against literals taken from the parse tree, never
  lines of text, and redacted in the output. A security tool must not copy
  secrets into its own reports.

| Module | Role |
| --- | --- |
| [src/analysis/ir.py](src/analysis/ir.py) | Language-neutral findings, locations in absolute *and* function-relative coordinates |
| [src/analysis/rules.py](src/analysis/rules.py) | Sources, sinks and sanitizers, matched on resolved access paths |
| [src/analysis/engine.py](src/analysis/engine.py) | Scan dispatch and repository walking |
| [src/analysis/normalise.py](src/analysis/normalise.py) | Token-level normalisation, so formatting cannot change an identity |
| [src/analysis/secrets.py](src/analysis/secrets.py) | Credential detection from the parse tree |
| [src/analysis/remediate.py](src/analysis/remediate.py) | Deterministic fixes: `rewrite`, `guarded` or `advisory` — and the caller can always tell which |
| [src/agent/oracle.py](src/agent/oracle.py) | The engine used to judge model output |

## CI integration

```yaml
- name: Security scan
  run: |
    pip install -r requirements.txt
    python -m src.cli.main scan . \
      --diff-base origin/${{ github.base_ref }} \
      --baseline .securecode-baseline.json \
      --format sarif --output results.sarif \
      --fail-on high

- uses: github/codeql-action/upload-sarif@v3
  if: always()
  with:
    sarif_file: results.sarif
```

SARIF carries the flow as `codeFlows`, the identity as `partialFingerprints`
(so an alert is not re-opened by a reformat), suppressions with their
justification for baselined and unconfirmed findings, and accepted patches as
`fixes`. JUnit output drops into any test reporter; GitLab output goes straight
into a Code Quality or SAST report artifact.

## API & dashboard

```bash
uvicorn src.api.main:app --reload --host 127.0.0.1 --port 8000   # http://127.0.0.1:8000/docs
cd src/web && npm ci && npm run dev                              # http://127.0.0.1:3000
```

The FastAPI app is the single API surface; the React dashboard talks to it and
renders the taint path, not just the line. Scan history is kept in SQLite, and
`/api/v1/stats` is computed from real scans.

- `POST /api/v1/scan` — `{ "code": "...", "language": "python" }` → findings, each with its flow, plus one verification fingerprint per finding.
- `GET  /api/v1/history` — previous scans.
- `GET  /api/v1/stats` — aggregate counts.
- `GET  /health` — liveness.

Full schema at `/docs` (Swagger) or `/redoc`.

### Verification fingerprints

Each finding also yields a deterministic verification contract: the source and
sink it was found at, the security invariant it breaks, a patch signature when
before/after code is supplied, and bounded malicious and benign inputs for a
regression test. The API never executes attacker inputs — build a sandboxed
harness and review payloads before running them. See
[docs/patch-aware-security-fingerprint-guide.txt](docs/patch-aware-security-fingerprint-guide.txt).

## Project layout

```
src/
  analysis/     the taint engine: parsing, rules, flows, sanitizers, secrets
  agent/        optional model layer: client, prompts, oracle, pipeline
  cli/          the scan gate: exit codes, formats, baselines, diff scope
  report/       one report object -> table, JSON, SARIF, JUnit, GitLab
  scan/         file selection and the scan runner
  api/          FastAPI surface and scan history
  web/          React + Vite dashboard
tests/          360 tests
```

## Testing

```bash
python -m pytest -q          # 360 passing
```

The model layer is covered without a network or an API key: the HTTP transport
is replaced, while the real client, prompts, pipeline, oracle and taint engine
all run. Tests assert the things that matter — that a fake fix is rejected
three different ways, that an unlocatable proposal is dropped, and that a
missing SDK, a refusal and an exhausted budget each degrade the run without
touching the exit code.

## Docker

```bash
docker compose up --build
```

## Troubleshooting

- **`No module named 'anthropic'` in `--mode hybrid`** — that is the optional
  extra: `pip install anthropic`. The scan still completes on the engine's
  result and says why the model pass did not run.
- **Nothing reported in a file you expected findings in** — check the
  `errors` and `unconfirmed` lines in the summary. A parse failure and a
  parameter-sourced flow are both reported, and neither is a clean result.
- **Encoding errors on Windows** — files are read as UTF-8 with replacement.
  Terminal output is deliberately ASCII-only, because the Windows console
  codepage raises on characters like `→`.

## License

MIT
