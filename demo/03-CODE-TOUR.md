# Code tour: where everything lives

Use this as a map during preparation. Show only the decisive code in a live
presentation; explaining every utility function on screen will obscure the system.

## Product source map

| Module | Read/show | Responsibility and boundary |
| --- | --- | --- |
| `src/web/src/App.tsx` | `App` routes/providers | Router, theme, React Query; landing vs application shells |
| `src/web/src/api/client.ts` | baseURL selection, `setApiBaseUrl` | localStorage -> build env -> localhost; Axios transport |
| `src/web/src/pages/ScanPage.tsx` | `scanCode`, `loadFixes`, `onUpload`, `scanRepo` | Source submission, separate fix request, upload-as-text, GitHub flattening |
| `src/web/src/pages/Dashboard.tsx` | health/stats/history/open queries | API-backed metrics, severity/chart presentation; no trained detector |
| `src/web/src/pages/FindingsPage.tsx` | findings query and filters | Grouped historical finding view |
| `src/web/src/pages/SettingsPage.tsx` | `save` | Browser-local API URL only; not server administration |
| `src/web/src/components/Layout.tsx` | navigation/GitHub dialog | Application shell and an additional GitHub scan path |
| `src/web/src/components/MarketingLayout.tsx` | layout | Public landing-page shell |
| `src/web/src/components/FileUpload.tsx` | multipart `/scan/project` | Separate component; not mounted by the current App routes |
| `src/web/src/components/findings/FindingCard.tsx` | `FindingCard`, `DiffBlock` | Expand/collapse analyzed flow and proposed diff; clipboard copy |
| `src/web/src/components/viz/TaintFlow.tsx` | `TaintFlow` | Flow visualization from API steps |
| `src/web/src/components/viz/Charts.tsx` and `Primitives.tsx` | chart components | Statistical presentation, not detection |
| `src/web/src/design/`, `viz/tokens.ts`, `theme.ts`, `index.css` | tokens/theme | Design system, motion and styling |
| `src/api/main.py` | `ScanRequest`, `scan_code`, `suggest_fixes` | Validation, endpoint orchestration, API serialization |
| `src/api/history.py` | schema, `record`, `stats`, `recent` | Actual SQLite persistence and aggregation |
| `src/models/vulnerability_detector.py` | `scan`, `to_api_finding` | Compatibility/API facade over taint engine, plus secret detection |
| `src/analysis/engine.py` | `scan_source`, `scan_file`, `iter_source_files` | Language dispatch, extensions, size/walk limits, study bridge |
| `src/analysis/rules.py` | `SourceRule`, `SinkRule`, Python SQL sink, sanitizers | Modeled source/sink/sanitizer catalogue and argument positions |
| `src/analysis/ir.py` | `Location`, `TaintFinding`, `stable_key` | Shared evidence shape and position-free correspondence key |
| `src/analysis/languages/python_adapter.py` | `TaintValue`, `Summary`, `PythonAnalyzer.scan`, `_check_call_summary` | Python AST abstract interpretation, summaries, method receiver handling |
| `src/analysis/languages/js_adapter.py` | `_parser`, `JsAnalyzer.scan`, `_assignment_sink`, `_jsx_attribute_sink` | Tree-sitter JS/TS/TSX analysis, DOM assignment and React sink shapes |
| `src/analysis/program.py` | `ModuleIndex`, `ProgramIndex`, `scan_program` | Python import resolution, global summaries, bounded worklist/fixpoint |
| `src/analysis/normalise.py` | token/structural normalization | Formatting-resistant representations; not a runtime detector |
| `src/analysis/secrets.py` | literal classifiers and scan functions | Known token shapes, credential names and entropy over parse literals |
| `src/analysis/remediate.py` | `Fix`, `suggest`, SQL rewrite | Deterministic concrete/guarded/advisory proposals |
| `src/models/remediation_suggester.py` | suggestion facade | Older public interface delegates to actual analysis/remediation |
| `src/models/test_generator.py` | `_render_closure`, validation | Pytest re-scan tests, explicitly skipped runtime payload scaffolds |
| `src/models/secret_detector.py` | `detect_secrets` | Compatibility adapter to literal secret detection |
| `src/models/attack_fingerprint.py` | `generate`, `_data_flow`, `_patch_signature` | Legacy `af_` contract; distinguish templated path from actual evidence |
| `src/models/dependency_checker.py` | parsers, `check`, `DependencyReport` | Exact-version OSV queries and explicit availability/skip status |
| `src/cli/main.py` | `cmd_scan`, final returns | User-facing scanner, options, modes and exit code policy |
| `src/scan/select.py` | `select_files`, `changed_files` | Full/diff file selection; git invocation errors |
| `src/scan/runner.py` | `run_scan` | Turns engine outcomes into ScanReport, records coverage/errors |
| `src/report/model.py` | `Finding`, `ScanReport.gating` | Run annotations and central gate policy |
| `src/report/baseline.py` | `Baseline.apply`, `audit` | Existing-backlog acknowledgment by stable key |
| `src/report/table.py`, `sarif.py`, `junit.py`, `gitlab.py` | `render` | Different exports of one report object |
| `src/agent/client.py` | `ask`, SDK loading, request hashing | Optional provider calls, local cache, recorded usage and priced-spend checks |
| `src/agent/prompts.py` | triage/discovery/repair prompts | Explicit tasks and uncertainty; no classifier training |
| `src/agent/pipeline.py` | `run_model_passes`, caps | Advisory triage/discovery and verified patch proposal orchestration |
| `src/agent/oracle.py` | `verify`, `confirm_proposed_finding` | Local patch checks and source-location checks; not exploit execution |

## Exact HTTP surface

| Endpoint | Purpose | Demo/status detail |
| --- | --- | --- |
| `GET /`, `/health`, `/docs`, `/redoc` | Welcome, liveness, schemas | Health does not exhaustively prove analysis capability |
| `POST /api/v1/scan` | One source document | Full parse metadata, fingerprints, stored history |
| `POST /api/v1/scan/batch` | Multiple supplied strings | Per-file; no whole-program analysis/history; reduced parse reporting |
| `GET /api/v1/scan/{scan_id}` | Stored response lookup | Durable SQLite; some old error wording still says process-local |
| `GET /api/v1/history` | Recent scan summaries | Default 20, API bounded to 100 |
| `GET /api/v1/findings` | Recent historical findings | Grouped by default, not a resolution ledger |
| `GET /api/v1/stats` | Retained scan totals | SQL aggregates; generation-request counter |
| `POST /api/v1/scan/file` | Multipart single-file scan | Separate from browser single-file upload; no durable history |
| `POST /api/v1/scan/project` | Multipart collection scan | Per-file; no durable history or whole-program join |
| `POST /api/v1/scan/github` | Clone/read/analyze public repository | Per-file, secrets, OSV root manifests; network-dependent |
| `POST /api/v1/scan/github/info` | Repository inventory | Reads repo metadata/files; not a full taint report |
| `POST /api/v1/tests/generate` | Generate regression-test source | File path needed for runnable re-scan; no execution by endpoint |
| `GET /api/v1/tests/{test_id}` | Test lookup placeholder | Does not retrieve a persisted generated test artifact |
| `POST /api/v1/attack-fingerprints` | Verification contract generation | Patch-aware digest and bounded example inputs |
| `POST /api/v1/fix/suggest` | Deterministic remediation | Source required; nothing applied |
| `POST /api/v1/fix/apply` | Application placeholder | Explicit HTTP 501 |
| `GET /api/v1/fix/history` | Application history placeholder | Explicit not-implemented status |

`RepositoryAnalysisRequest` is declared, but a declaration is not proof that an
arbitrary repo URL/branch endpoint exists. Use the actual decorated routes above.

## Auxiliary tools and deployment map

| Path | Purpose | Explanation to give |
| --- | --- | --- |
| `src/data_pipeline/cve_fetcher.py` | NVD record client | Historical acquisition tooling; no live rule-training loop |
| `src/data_pipeline/github_scraper.py` | GitHub advisory client | Historical advisory acquisition tooling |
| `src/data_pipeline/preprocessor.py` | Parsing, tokens, engine-derived labels | Corrected legacy preprocessing; unused by current API detector |
| `src/integrations/github_repo_scanner.py` | Real git clone/inventory/read/cleanup | Actual GitHub API scan preparation; synchronous subprocess/file work in async methods |
| `src/integrations/github_actions.py` | Workflow template generation | Trigger/results helpers are placeholders |
| `src/integrations/gitlab_ci.py` | GitLab template generation | Live trigger/results helpers are placeholders |
| `src/integrations/jenkins_plugin.py` | Jenkinsfile/job XML generation | Live trigger/results helpers are placeholders |
| `.github/workflows/ci.yml` | Backend tests and frontend build | Ruff command has `|| true`, so lint is advisory there |
| `.github/workflows/security-scan.yml` | Actual checked-in security workflow | Per-file wrapper scan, `af_` output, critical-only final gate; not identical to CLI |
| `pyproject.toml`, `requirements.txt` | Dependency/project metadata | Fixed 19 Dec 2026: tree-sitter and pytest-asyncio were undeclared in both, so a clean install could not parse JavaScript and CI failed; the model stack moved to the `ml` extra; `src` is now the installed package, with `securecode` and `securecode-install-hook` entry points |
| `.env.example` | Configuration template | Some settings are historical; only code-read settings actually affect behavior |
| `Dockerfile`, `docker-compose.yml` | Container scaffolding | Current backend build references missing config directory |
| `src/web/Dockerfile` | Frontend container | Inspect build-time API URL and served port before using |
| `k8s/deployment.yaml` | Deployment/service templates | Not exercised; replicated SQLite history needs a design |
| `render.yaml` | Backend hosting recipe | Not a demonstrated active deployment |
| `api/index.py` | Vercel FastAPI entrypoint | Reexports app; serverless history storage is not established |
| `src/web/vercel.json` | Frontend build and SPA rewrites | Build artifact configuration, not proof of a working hosted API |
| `start-securecode.ps1` | Older hidden-process launcher | Demo kit uses visible foreground terminals for clear logs and Ctrl+C |
| `data/` | Normal local SQLite state | Ignored by git; demo uses separate databases |
| `sample_repos/demo-scan-repo/` | Earlier tiny scan fixture | README mentions a JS file that is absent; new kit supplies actual JS/TSX examples |
| `samples/vulnerable-repo/` | Local sample location | No ordinary demo source was present when inspected |
| `VULNERABLE_CODE_EXAMPLES.md`, root ad hoc test scripts | Earlier demonstrations/manual scripts | Prefer verified new fixtures for presentation |

## Test map

The verified suite contains 478 tests. Main groups cover Python/JS taint,
cross-file resolution and methods, rule coverage and known misses, parse failures,
normalization, secret literals, remediation, generated tests, dependency handling,
API contracts/history/grouping, model orchestration with fake transports,
fingerprint-study behavior, corpus utilities and patent artifact generation.

`tests/conftest.py` redirects history to a temporary database before API import,
so suite cleanup does not erase the developer's real scan history. Passing these
tests establishes checked behavior, not scanner precision/recall on all real code.

## A seven-stop source walkthrough

1. `ScanPage.scanCode`: explain the HTTP boundary.
2. `scan_code` -> `VulnerabilityDetector.scan`: explain orchestration and wrappers.
3. Python SQL rule's `arg_indices`: explain the dangerous argument.
4. `TaintFinding` and `stable_key`: explain evidence vs run identity.
5. `scan_program`: explain global function summaries and worklist.
6. `ScanReport.gating`: explain policy and provenance.
7. `oracle.verify`: explain why a proposed patch is checked, and what its checks cannot prove.

The imports/folders called `models` are historical naming. Showing that name is
not evidence a neural model is detecting vulnerabilities today.
