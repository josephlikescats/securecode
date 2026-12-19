# The separate fingerprint-study lifecycle

The repository contains a security product and a research pipeline. A normal
scan does not run a study or rebuild a paper/patent artifact.

## The research question

If an issue tracker keys a vulnerability on a fingerprint, cosmetic edits can
make the old ID disappear and a new one appear. That can look like closure even
though the vulnerable flow survives. The study asks how much identifiers churn
under non-fixing edits, what fields cause churn, and how real upstream file edits
affect still-reported findings.

A fingerprint changing after a fix is not sufficient evidence of closure.
When a finding actually disappears, there may be no post-fix ID to compare.

## Pipeline and modules

```mermaid
flowchart LR
    C[Corpus acquisition and pinned versions] --> B[Build confirmed taint-flow cases]
    B --> T[Apply non-fixing transformations]
    T --> R[Rescan and match correspondence]
    R --> S[Compare identity schemes and field ablations]
    F[Upstream post-fix file versions] --> S
    S --> O[results.csv and summary.json with provenance]
    O --> P[Paper figures and PDF]
```

| Module | Responsibility |
| --- | --- |
| `fpstudy/corpus.py` | Acquisition, repository/commit metadata, pre/post-fix files, corpus inventory |
| `fpstudy/model.py` | Case, outcome and tally vocabulary |
| `fpstudy/harness.py` | Build cases, transform/rescan/match, outcome cells and fix-arm provenance |
| `fpstudy/transforms.py` | Eight edits and formatter discovery |
| `fpstudy/scopes.py` | Python/tree-sitter function regions, token offsets/body hashes |
| `fpstudy/schemes.py` | Shipped `af_`, reimplemented scope/offset, proposed normalized function scheme, ablations |
| `fpstudy/run.py` | Matrix execution, CSV/JSON, source/version/formatter provenance |
| `fpstudy/selftest.py` | Small synthetic exercise; sanity check rather than population evaluation |
| `fpstudy/refaudit.py`, `REFERENCE_AUDIT.md` | Bibliography verification tooling and local audit record |
| `paper/numbers.py` | Read quoted figures from study artifacts instead of handwritten numbers |
| `paper/figure.py`, `pdfkit.py`, `build_paper.py` | Figure/layout/PDF generation |
| `patent/spec_text.py`, `build_patent.py` | Draft specification and artifact building |

Eight transformations: blank line above sink, comment banner, formatter run,
rename unrelated local, move function within file, move to new file, rename file,
and extract an adjacent block. Some transformations are language-restricted;
unsupported cases must be skipped explicitly.

The correspondence key is the engine's `stable_key`, distinct from the schemes
being evaluated. Cells distinguish stable/churned, lost, skipped, error and
ambiguity, with separate fix outcomes. A lost finding under a supposedly
non-fixing transformation is a detector/correspondence failure; it must not be
silently counted as fingerprint churn.

Churn is churned/evaluable, with denominators and excluded outcomes beside it.
When there are no evaluable cells, the rate is null/undefined rather than zero.
Upstream and generated fixes must retain separate provenance.

## What the existing artifacts actually establish

`fpstudy/out/summary.json` records generation on **9 October 2026**, git revision
`ac5e93d86d0ecc88289571b1bb01666954bbaeca`, 39 acquired repositories and formatter
availability. Its provenance also says the git revision **does not cover the
study source** and supplies a source hash/untracked-path record. A revision
alone is therefore not sufficient to recreate that run.

`FINDINGS.md` and `ROADMAP.md` contain historical results and development notes;
some statements differ from later code/artifacts. The current demo source is at
a later revision, and the method/receiver/cross-file changes alter which cases
are considered confirmed. The historical corpus matrix has **not** been rerun
for this demo. Quote the artifact's provenance and denominators if discussing
it; do not describe its figures as a current-engine evaluation.

The verified current synthetic selftest demonstrates that the legacy generator
can record the same source/sink line while the analyzer resolves two distinct
lines, and that non-fixing edits can churn its ID. It is a single fixture,
not a fresh 39-repository result or a scanner accuracy benchmark.

## Safe commands for a presentation

```powershell
.\.venv\Scripts\python.exe -m fpstudy.selftest
# Optional small local matrix. Keep it separate from the stored corpus output.
.\.venv\Scripts\python.exe -m fpstudy.run --roots sample_repos --limit 1 --out demo/workspace/study
```

The selftest was run and passed for this kit. The optional small matrix command
is supplied for exploration, not preclaimed as a verified run. Black/Prettier
availability affects formatting cells. Never overwrite the stored corpus output
just to show a small demo.

## Paper and patent material

Existing PDFs are local artifacts, not evidence of publication acceptance or a
filed/granted patent. `patent/PRIOR_ART_BLOCKER.md` documents an unresolved
prior-art/novelty concern in the repository. State that the draft is not cleared
for a novelty claim; this kit does not reverify legal status or make a legal
conclusion. No publication, filing, distribution or external submission was done.

Do not claim a developer study, measured MTTR reduction, general classifier
accuracy, a new live model benchmark, or exclusive novelty from these artifacts.
Explain the reproducible experimental method and clearly label its current
measurement boundary.
