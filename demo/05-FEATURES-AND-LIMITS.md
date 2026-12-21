# What you can claim, what to qualify, and what is missing

This table describes the inspected source and demo evidence, not a generic
security-product checklist. It is useful for rehearsing an honest presentation.

| Capability | Current state | How to present it |
| --- | --- | --- |
| Python taint analysis | Implemented/tested | AST, flow-sensitive local tracking and bounded summaries |
| JS/TS/TSX taint analysis | Implemented/tested | Tree-sitter; needs separately installed grammars |
| Python cross-file flows | Implemented/tested | CLI global summaries, not API uploads/GitHub scan |
| JS/TS cross-file flows | Not implemented in global driver | Per-file function propagation only |
| Selected Python methods | Implemented/tested | Receiver typing/shift supports modeled constructor-based cases |
| Sink catalogue | 41 unique rules across 12 CWEs (29 builtin, 9 authored, 3 CodeQL MaD) | Still the binding limit on recall -- see the measurement below |
| React HTML sink | Implemented/tested | `props.body` case works; destructured parameters are a known miss |
| Literal credential detection | Implemented in API wrapper | AST/CST literals; CLI omission and output-redaction gap |
| Code paste/browser single upload | Implemented/tested through JSON path | Both store primary scan history |
| Multipart file/project/batch API | Implemented with reduced coverage metadata | Per-file and no durable history; avoid clean-result claims for unreadable files |
| GitHub public scan | Implemented code path, not live-tested by this kit | Real shallow git clone; network/cleanup/coverage caveats |
| Private GitHub clone from token | Not established | Token field exists but clone command is unauthenticated |
| Dependency lookup | Implemented and unit-tested with controlled responses | OSV exact versions; ranges skipped; no live advisory claim here |
| Deterministic remediation | Implemented and checked on demo SQL | Rewrite/guarded/advisory; proposed only |
| Fix application | Not implemented | HTTP 501, no applied-fix history |
| Test generation | Implemented/tested | Re-scan regression test; runtime scaffolds skipped |
| Test lookup/storage | Placeholder | Do not present lookup as artifact retrieval |
| Attack contracts | Implemented legacy generator | Deterministic templates, not observed exploit results or real taint path |
| SQLite scan history | Implemented/tested | Primary JSON scans persisted, retained history capped |
| Grouped findings | Implemented/tested | Historical deduplication; no resolved/open state reconciliation |
| CLI severity gate | Implemented/tested | Baselines/unresolved/provenance affect eligibility |
| Parse errors | Implemented/tested | A file that will not parse is reported as not analysed |
| Missing parser | Implemented/tested | Gate prints `VOID` and exits **2**; it never passes a build it could not check |
| Secret detection (CLI) | Implemented/tested | Wired into `scan` on 20 Dec; `--no-secrets` disables |
| Dependency advisories (CLI) | Implemented/tested | OSV lookup over discovered manifests; `--no-dependencies` disables; says `NOT CHECKED` when unreachable |
| CLI reports | Implemented/tested | Table, JSON, SARIF, JUnit, GitLab |
| Baselines | Implemented/tested | Position-free identity, possible multiplicity, audit |
| Diff-scoped scan | Implemented/tested | Changed selection including working-tree files, limited context |
| Optional model triage/discovery/repair | Implemented, controlled-transport tests | CLI-only; zero live calls in this kit |
| Model gate protection | Implemented/tested | Proposals never gate; opt-in triage can suppress engine gate |
| Model spend limit | Inter-request check | Can overshoot one call; null cost for unknown price entries |
| Model repair acceptance | Local analyzer predicate | Per-file oracle plus heuristic deletion guards; human review needed |
| Trained ML detector | Removed from current live path | Old deps/flags/branding remain |
| Continuous learning | Not connected | Do not claim feedback retrains anything |
| Postgres/Redis/broker | Not used by demonstrated runtime | Historical configuration |
| GitHub workflow | Checked-in configuration | Different per-file critical-only path; no live run shown |
| GitLab/Jenkins live services | Placeholder calls | Templates/report generation only |
| Containers/hosted deployment | Unverified scaffolding with concrete defects | Demo locally; do not claim Compose deployment passed |
| Auth/JWT/RBAC | Not implemented despite env names | Local API has no authentication layer |
| Research PDFs/patent bundles | Existing/generated artifacts | Drafts/artifacts, not acceptance, filing or grant evidence |

## Analysis limitations you should understand

- **Catalogue coverage:** a real ORM/framework API may not match one of the known
  sinks. Resolving a call across files cannot detect a sink the catalogue lacks.
- **Bounded propagation:** local rounds, global rounds, loop approximations and
  parameter-sink caps can miss longer or unusual flows.
- **Field-insensitive containers:** taint on one element can contaminate the
  modeled container; this can over-report unrelated elements.
- **Guard handling:** an application allowlist guard may not be interpreted,
  leaving a reported flow even when runtime code rejects it.
- **Dynamic behavior:** reflection, monkey-patching, dynamic imports and complex
  receiver types are not modeled comprehensively.
- **JS-specific gaps:** destructured parameters, NoSQL queries, options objects
  constructed away from a call, and version-sensitive `js-yaml` behavior have
  known misses documented in tests.
- **Summary evidence:** the printed cross-file flow is summarized; it is not a
  full instruction-by-instruction execution trace.
- **Identity collisions:** two equivalent-looking flows can share a stable key;
  baselining one may cover both. Distinct source-symbol chains help but do not
  eliminate every ambiguity.
- **Coverage mismatch:** primary API preserves parse metadata; several other
  endpoints only consume `detect()`'s findings, losing those errors. Health
  language declarations and collection counts are not evidence every file parsed.
- **File size:** local engine files over 1,500,000 bytes are skipped with errors.
  Upload endpoint limits are not uniform with the primary JSON limit.

## Practical demo traps

1. Do not use Docker Compose as your first launch path: the backend Dockerfile
   references missing `config/`; frontend containers also use the dev script bound
   to 127.0.0.1, and internal API names are unsuitable browser destinations.
2. Do not expect `pip install -e .` alone to provide a portable installed CLI:
   package discovery exposes names differently from `src.*` imports, and grammar
   dependencies are missing. Use checked-out source with the demo requirements.
3. Do not promise a full project upload proves Python cross-file detection; show
   the CLI directory scan instead.
4. Do not call historical dashboard rows "currently unresolved vulnerabilities"
   without qualification. A clean rescan currently leaves older rows present.
5. Do not describe secret redaction as end-to-end complete or test it with a real
   credential. The kit's credential literal is fabricated.
6. Do not run broad repository scans expecting a clean gate after adding this
   kit: it intentionally adds vulnerable source fixtures.
7. Do not count the automated rehearsal's 61 checks as 61 new product unit tests.
   They are scenario/evidence checks; the independent product suite has 478 tests.
8. Do not quote old headline study numbers as current measurements. Their stored
   source revision/hash and case population differ from current code.

## A precise closing statement

"The demonstrated capabilities are deterministic detection and evidence,
selected remediation proposals, regression re-scanning and CI reporting. The
prototype has known coverage and interface gaps. The optional model layer and
the fingerprint study are separate extensions, with their own evaluation limits."
