# Questions you should be ready to answer

## What exactly did you build?

"A source-code security scanner with a browser interface, an HTTP API and a CI
command-line gate. Its detector uses static taint analysis. It explains modeled
flows from untrusted input into known dangerous operations, suggests selected
code changes and exports reports. I also built a separate study of vulnerability
identity stability and an optional model-assisted CLI layer."

## Where is the AI? Is it trained on the CVE dataset?

"The current detector is deterministic AST/tree-sitter analysis. The optional
CLI layer calls a model for triage, gap discovery and patch proposals. The data
pipeline is auxiliary acquisition/preprocessing tooling; it is not training a
classifier used by the current scan. The older AI/ML branding and configuration
should not be taken as the current detection mechanism."

## Why not just search for dangerous function names?

"A dangerous function may receive a constant or a safely bound value. The
scanner models the source, propagation and the dangerous argument. My SQL demo
keeps `execute` in both versions; only the use of untrusted data changes."

Avoid claiming other scanners cannot do taint analysis. Many do. Explain your
implementation and its limits without unsupported competitor comparisons.

## What is the backend/frontend/database stack?

"FastAPI and Pydantic expose the Python analysis code. React/TypeScript/Vite
renders it, with Axios and React Query for data fetching. SQLite stores scan
responses and aggregate metadata. PostgreSQL/Redis appear in old templates but
are not used in the live demo path."

## Why static analysis rather than executing payloads?

"It can run before deployment and without starting the target application.
The tradeoff is incomplete knowledge of runtime behavior and attacker
reachability. I report modeled source-to-sink flows, not demonstrated exploits.
Runtime attack tests require an application harness and are separate work."

## How do functions and files connect?

"A function summary records which parameters reach sinks or return values.
Calls reuse those summaries. For Python repositories, a module index and global
summary table connect imports. A bounded worklist revisits callers when their
consulted summaries change. JavaScript/TypeScript currently get per-file
summaries, not the cross-module driver."

## Is the analysis complete or mathematically sound?

"It is a bounded practical approximation, not a proof system. The source/sink
catalogue, import/receiver resolution and supported syntax determine what can
be found. Loops and interprocedural propagation are bounded; guards and dynamic
behavior are not fully modeled. I demonstrate tested capabilities and report
coverage rather than claim no vulnerability can be missed."

## Why does an unresolved finding not fail the build?

"The analyzer sees a parameter reach a sink but has not connected a confirmed
input caller. It reports that evidence with reduced confidence. The default gate
excludes those findings to avoid treating unknown reachability as confirmed;
`--include-unresolved` opts into stricter gating."

## What does the confidence percentage mean?

"It is assigned from analysis rules/source assumptions and flow handling. It
is not a calibrated probability from a learned classifier or an empirical
precision estimate. Severity is a separate policy value attached to the rule."

## How do you know a fix works?

"For the demo, I rescan the changed source and show that the targeted modeled
flow disappears. A generated regression test fails before the edit and passes
afterward. For model proposals the oracle also checks parsing, new/lost findings
and deletion heuristics. Those checks do not prove runtime equivalence or cover
every vulnerability, so application tests and human review still matter."

## Does the tool automatically apply fixes?

"No. It produces reviewable diffs and labels rewrite/guarded/advisory proposals.
The apply endpoint explicitly returns 501. Model repair similarly checks an
in-memory copy and emits a proposal. I manually change and rescan the demo."

## Do generated tests actually execute attacks?

"The runnable part rescans a source file and checks closure of a modeled
weakness. Runtime payload tests are skipped scaffolds until someone connects
them to the application. The generation endpoint does not execute them."

## What is an attack fingerprint?

"A deterministic contract containing a weakness type, templated locations/path,
an invariant, example malicious/benign inputs, expected behaviors and a patch
signature. Its `af_` ID hashes those fields. It organizes verification work; a
hash change alone cannot prove a vulnerability was repaired."

## Why are there multiple identifiers?

"A scan UUID identifies an event. An API rule/line ID links UI findings and
fixes. The CLI position-free stable key supports baselines. The legacy `af_`
ID describes a verification contract and is the subject of the research study.
Their inputs and purposes differ, so their stability properties differ."

## Can a baseline hide a real problem?

"Yes: it explicitly acknowledges existing backlog and removes covered findings
from the gate without fixing them. It remains visible in reports. One key can
cover several equivalent flows; baseline audit reports multiplicity/stale entries.
Baseline review is therefore part of policy management."

## Why does the dashboard still show an issue after the fixed scan?

"The findings endpoint aggregates stored history and groups repeated rows; it
does not reconcile issue resolution from later clean scans. I use the individual
clean scan to demonstrate closure, and I label dashboard counts as historical."

## How do you integrate with CI?

"The CLI supplies machine-readable reports and exit codes. SARIF carries flow
locations and stable partial fingerprints; JUnit/GitLab formats support other
consumers. The checked-in GitHub workflow currently uses a separate per-file
wrapper scan with a critical-only gate. GitLab/Jenkins helper live-service calls
are placeholders, so I demonstrate exports without claiming live integration."

## What does exit code zero prove?

"Only that no selected finding met the active gate. Baselines, unresolved-source
policy, LLM mode and thresholds affect the gate. Currently a parse-only failure
can also return zero while recording errors. Coverage/error fields must be
checked before interpreting a passing gate as a successful complete analysis."

## Does dependency scanning cover all packages?

"The OSV checker queries exact concrete versions from supported manifests.
Ranges and unresolved records are explicitly skipped. The GitHub endpoint only
handles certain root manifest paths; comprehensive transitive lockfile coverage
is not implemented. Unavailable/degraded status means the result is partial."

## Can it scan Java, Go, Rust or Solidity?

"The current analyzer supports Python, JavaScript, TypeScript and TSX/JSX parsing.
Some upload/repository collection code recognizes additional extensions, but no
corresponding taint adapter exists. Collecting a file is not analyzing it. Solidity
is out of scope for the fingerprint study."

## Is it production-ready? Does it authenticate users?

"This is an alpha/local research prototype. Current routes have no implemented
authentication/authorization middleware, and SQLite/history, synchronous scan
work, parser coverage and deployment templates need further work for hosted
multi-user use. CORS is a browser access policy, not authentication."

## Are secrets redacted?

"The detector's finding construction avoids carrying the credential in some
metadata, but the API wrapper includes the raw source-line snippet and the legacy
contract can copy it. I use a fabricated unit-test value in the demo. End-to-end
redaction is a remaining gap. The CLI does now run the secret detector -- that was
wired in on 20 December, along with dependency advisories -- so the omission I would
have described here no longer applies. The leak risk is in the API snippet field."

## What performance/accuracy numbers can you claim?

"The local backend suite passed 478 tests, the frontend built, and the demo
rehearsal checks passed. Timing shown in an individual response is that run's
measurement. These are not precision/recall, runtime exploit coverage, MTTR
improvement, or live-model quality measurements. I would need a labeled,
versioned evaluation protocol to claim those."

## What is the research contribution?

"A reproducible study of how vulnerability identifiers churn under non-fixing
edits, with correspondence checks, separate lost/skipped/error outcomes, field
ablations and patch provenance. The study exposes that identity change can
mislead issue tracking. I do not claim a hash or an LLM call alone is novel."

## What would you implement next?

"First make failure/coverage semantics and identity/secret serialization
consistent across CLI/API/UI. Then strengthen framework sink coverage, JS module
resolution, source modeling and regression verification. For hosted use add
authentication, job isolation and durable storage, and correct the packaging and
deployment files. Evaluate a live model separately with measured outcomes."

## How good is the detector, actually? Give me a number

"35.9 per cent. We took 39 open-source projects with published CVEs, checked each
one out at the commit just before its official fix, and asked whether we reported
anything in a file that fix went on to change. We did in 14 of the 39. In 7 the
weakness class we named matched the advisory, and in 5 the finding was confirmed
rather than unresolved, so a build would actually have failed. Those are the three
numbers, weakest to strongest: 35.9, 17.9, 12.8 per cent.

I would rather give you that than a precision figure, because we also measured
what we get wrong: on 38 files of our own source the engine reports 22 findings
and zero of them are confirmed false positives, but 38 files is too small a sample
to publish a precision number from, so we do not."

## Why is recall only a third? What is actually stopping it?

"The catalogue, not the analysis. We tested that rather than assuming it. We grew
the sink catalogue from 29 rules to 41 and re-ran the whole measurement: path
traversal went from 55.6 to 66.7 per cent, and cross-site scripting -- the largest
class in the corpus, and the one we had written jQuery, Angular and Django rules
specifically for -- moved by nothing at all. Zero points.

That tells us where the limit is. Those XSS flows run through a framework's own
rendering path, so there is no named call for a sink rule to match. Separately we
read the 32 cases we missed: 14 have no source we recognise in the changed file,
and at least one, flask-admin CVE-2018-16516, is a weak-validator bug with no
source-to-sink flow at all -- no taint engine of any design can express it.

We also tested whether depth would help: whole-program analysis found exactly zero
additional findings at 1.9 times the runtime. So the honest answer is that breadth
of the catalogue is the ceiling, and we can show the measurement either way."

## Where did the extra rules come from? Is that your own work?

"Nine of the 41 we wrote by hand. Three are imported from CodeQL's Models-as-Data
files, which are MIT licensed, and they are credited in `NOTICE` at the repository
root. `securecode rules` prints an `origin` column so you can see which is which.

We also evaluated Semgrep's rule set and did not use it. Its licence permits
internal use but forbids redistributing the rules or any portion of them, and our
repository is public, so importing them would have been a licence violation. That
decision is recorded in `NOTICE` too, because the absence of something is not
self-evident from a file listing."

## What happens if the scanner cannot do its job?

"It exits 2 and the gate prints `VOID` instead of passing. That matters more than
it sounds: before 20 December, if the JavaScript parser was not installed, we
scanned the Python, found nothing, and exited 0 -- a green build on a repository
we had barely read. We found that by noticing our own recall number fall when only
the scoring changed. Now a language we cannot parse voids the whole result.

A file that will not parse because the project's own source is broken is a
different thing, and is reported as not analysed rather than failing the build."
