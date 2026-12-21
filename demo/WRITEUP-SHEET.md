# The one sheet

Everything the review asks for — title, abstract, introduction, methodology,
conclusion, one diagram — sized for a single side of A4. Copy the text below as
it stands. Layout suggestion at the foot.

Every figure here traces to something runnable in the repository. If you change
a number, change it here and in `demo/learner/index.html` together.

---

## Title

**SecureCode: Taint-Analysis Security Gating in CI/CD, with an Empirical Study
of Finding-Identifier Stability**

---

## Abstract

Injection vulnerabilities share one shape: untrusted input reaches a context
where it is interpreted as code. Pattern-matching scanners cannot distinguish a
dangerous call from a mention of one, and cannot tell a repaired call from an
unrepaired one, so their output is either noisy or wrong. We present SecureCode,
a static analyser that parses Python with the standard-library AST and
JavaScript, TypeScript and TSX with tree-sitter, then propagates taint from 11
source rules to 41 sink rules across 12 CWE classes, tracking which *argument*
of a call the untrusted value reaches. That distinction lets the analyser report
a parameterised query as safe while the dangerous call itself remains present.
Findings carry the full source-to-sink path and are emitted as SARIF, JUnit and
JSON, so a pipeline can refuse a merge on evidence a reviewer can argue with. We
additionally measure the stability of the system's own finding identifier over
39 vulnerable open-source repositories under eight behaviour-preserving edits,
and show by cumulative field ablation that its instability is over-determined by
four independently location-bearing contract fields, so no single-field
correction suffices.

*(186 words.)*

---

## Introduction

Injection defects persist despite decades of published guidance because the
defect is a property of *data flow*, not of syntax: the dangerous line is
ordinary, and the value that makes it dangerous arrives from somewhere else.
Code review is therefore an unreliable control — a reviewer reading a diff sees
the call, not the three functions or two files between it and the request that
fed it. Any control that depends on a person remembering to run it is not a
control at all.

The check must therefore be automated, placed in the pipeline where it runs on
every push without being chosen, and it must emit evidence rather than a score:
a reviewer has to be able to agree or disagree with a specific claim about a
specific route through the code.

This project contributes an argument-position-sensitive taint analyser for two
language families, a CI gate with baseline and diff scoping built on it, and an
empirical study of the stability of the system's own finding identifier,
including a structural diagnosis of why that identifier fails.

---

## Methodology

1. **Parse.** Python through the standard-library `ast`; JavaScript, TypeScript
   and TSX through tree-sitter, chosen for error tolerance and JSX support. A
   call is recognised by the grammar, so a sink named in a comment, a string or
   a log message is not a finding.
2. **Resolve.** Imports and aliases are reduced to access paths, so a rule
   matches what a call actually targets rather than how it happens to be spelled.
3. **Propagate.** Taint flows from source to sink: flow-sensitive within a
   function, and across functions and modules by per-function summaries
   recording which parameters reach a sink and which are returned. Sanitisers
   are scoped per CWE. Sink rules are keyed on **argument index** and on
   required or safe keywords (`shell=True`, `Loader=SafeLoader`).
4. **Decide.** A severity threshold, baseline matching on a line-independent
   stable key, and diff scoping against the base branch. Findings whose source
   is a parameter with no visible caller are reported but do not gate.
5. **Evaluate.** A corpus of 39 repositories drawn from OSV advisories, each
   with a CVE alias and exactly one referenced fix commit (ambiguous advisories
   were discarded, not guessed), sampled uniformly from 963 eligible advisories
   under seed 20261009. Eight behaviour-preserving transformations are applied
   per finding; detection is re-run mechanically after each, and a finding the
   detector loses is recorded separately from one whose identifier merely
   changed.

---

## Results

| Measure | Value |
| --- | --- |
| Sink rules / CWE classes | 41 / 12 (29 builtin, 9 authored, 3 CodeQL MaD) |
| Languages | Python, JavaScript, TypeScript, TSX |
| Tests passing | 478 |
| Self-scan of this project | 75 files, 17,824 lines, 2.5 s |
| Study corpus | 39 repositories, 19,339 files, 109 qualifying cases |
| Matrix cells | 19,265 |
| Detection recall, 39 real CVEs | 35.9% finding in a changed file; 17.9% CWE match; 12.8% confirmed |
| Confirmed false positives, 38 project files | 0 of 22 findings |
| Shipped identifier changed by a non-fixing edit | 78.05% |
| Same, with all four location-bearing fields removed | 0.0% |

Removing any **single** field left churn unchanged at 78.05%; only removing all
four together reduced it to zero. The sink's line number reaches the identifier
through four independent routes, so the instability is over-determined.

Detection recall was measured separately, by checking out each of the 39
repositories at the parent of its official fix commit and asking whether the
scanner reported anything in a file that commit changed. It did for 14 of 39
(35.9%); the advisory's weakness class matched in 7 (17.9%); the finding was
confirmed rather than unresolved, and so would have failed a build, in 5 (12.8%).

Growing the catalogue from 29 rules to 41 and re-running the measurement isolated
the binding constraint. Path traversal improved from 55.6% to 66.7%. Cross-site
scripting, the largest class in the corpus and the target of the newly authored
jQuery, Angular and Django rules, did not move at all: those flows pass through a
framework's rendering path and expose no named call for a sink rule to match.
Whole-program analysis, measured on the same corpus, produced zero additional
findings at 1.9x the runtime. The ceiling is catalogue breadth, not analysis depth,
and that is a measured conclusion rather than an assumption.

Study figures are pinned to engine revision `226114a` (re-run 18 December 2026).
The matrix was first run at `ac5e93d`; a subsequent method-call fix moved 46
further flows into the population, taking 63 cases to 109 and 11,118 cells to
19,265, and the headline churn moved only from 78.03% to 78.05%.

---

## Contributions

Three measurements, none a claim to have invented a mechanism. Each traces to
rows in `fpstudy/out/results.csv` at engine revision `226114a`.

1. **A counter-example to a published industrial claim.** GitLab states that
   with their improved fingerprint, "adding a comment or reformatting a file no
   longer changes the fingerprint." Measured over 109 cases against a faithful
   **reimplementation** of that scheme, adding a comment changed the identifier
   in 41.8% of cells and running a production formatter changed it in 58.1%.
   Their normalisation removes comments and blank lines; a real formatter also
   rewraps lines and moves delimiters.
2. **The instability is over-determined.** Removing any single field from our
   own identifier leaves churn at 78.05%; removing all four location-bearing
   fields together drops it to 0.0%. A structural diagnosis, not a tuning
   result.
3. **The identifier cannot signal closure.** The intended comparison between
   fixes and cosmetic edits is undefined, because a real fix removes the
   finding and leaves no second identifier to compare.

We additionally report a negative result about our own proposal: the repair we
evaluated did not beat the reimplemented industrial scheme overall (40.5%
against 35.1% churn), winning decisively on blank-line insertion (3.7% against
100%) and losing on local renaming and block extraction.

---

## Conclusion

SecureCode detects injection-class flows in Python and JavaScript with a traced,
reviewable path and gates a pipeline on them, distinguishing repaired from
unrepaired calls by argument position rather than by the presence of a call. Its
own finding identifier, measured over 39 vulnerable repositories, changes under
the majority of behaviour-preserving edits; cumulative ablation shows the cause
to be four independently location-bearing fields, so no single-field correction
suffices. Coverage is bounded by the sink catalogue rather than by analysis
depth — whole-program analysis found no additional findings on three real
applications at 1.9× the runtime — which identifies dependency-derived sink
inference as the next work.

---

## Diagram

Use the pipeline diagram from the study guide (module 10). Drawn by hand it is
five boxes left to right, with two feeding in from below:

```
 source files -> parse (ast / tree-sitter) -> TAINT ANALYSIS -> ScanReport -> gate -> SARIF
                                                    ^                           |     JSON/JUnit
                                              rule catalogue                    +---> exit 1
                                           (41 sinks, 11 sources,
                                             12 sanitisers)

        entry points: CLI / CI / FastAPI / React      [optional model layer -- never gates]
```

Label the taint box with "source -> propagation -> sink, per argument". The two
dashed boxes matter: where rules enter, and that the model layer sits outside
the decision path.

---

## Suggested layout for the sheet

| Position | Content |
| --- | --- |
| Top band | Title, team names, one-line descriptor |
| Upper left | Abstract |
| Upper right | Introduction, trimmed to three short paragraphs |
| Middle, full width | The diagram, about one third of the page height |
| Lower left | Methodology, as the five numbered steps |
| Lower right | Results table |
| Foot band | Conclusion |

Do not reproduce the submitted paper's reference list on this sheet. If
references are required, cite only entries you have personally resolved and
checked against the real record — an audit found serious citation defects in the
submitted version, and that is a research-integrity issue, not a formatting one.
