# Section 13 implementation checkpoint — 3 November 2026

Section 13 combines an engineering audit and an ongoing research direction.
Later workflow entries already deliver schema-driven contract/timing controls,
operation and observation choices, keyset pagination with server search,
complete selected-policy replay and local query/load measurements. They are not
reimplemented or counted as new work in this checkpoint.

## Additional engineering work completed

Timing form session-count limits, observation/outcome counts, evidence-reference
lengths and recovery-safety choices/default now come from authenticated backend
schemas. Metadata is checked before submission; there is no operation-choice or
safety-choice fallback in the live form. Presentation labels and implemented
provider semantics remain code-defined, not arbitrary user-configurable behavior.

Assessment list queries defer frozen contracts, bounds and coverage. Job queries
defer saved parameter documents and retrieve only the evidence-analysis ID via
a database JSON expression when needed. Detail/worker accesses still load their
original documents on demand. No schema migration or evidence rewriting occurs.

A generated SQLite benchmark creates 1,001 assessments and 1,001 jobs, each with
64 KiB padding per heavy field. Five runs compare identical 50-row summaries
with and without eager loading of the saved inputs. All rows remain reachable
through cursor pages. Median measured peak Python allocation is 135,429 versus
19,782,215 bytes for assessments and 165,428 versus 6,640,265 bytes for jobs.
Median query/view times are 3.43 versus 12.41 ms and 3.50 versus 6.08 ms,
respectively. Database JSON extraction still reads job content internally; this
measurement concerns Python materialization, not eliminating all database I/O.
The generated payload distribution is not a real customer workload, and these
figures are not a PostgreSQL, sustained-load or production-capacity claim.

[Reproducible query measurements](../artifacts/validation/summary-queries-20261103.json)
retain all samples, inputs' dimensions and source fingerprints. Run
`python scripts/benchmark_summary_queries.py --output <new-report.json>` to repeat.
Fixtures use a disposable database and never populate normal application data.

## Remaining acceptance boundaries

The engineering additions are complete when the regression/build results below
pass. This does not mark all of section 13's research direction complete:
independent broader authority-mutation coverage, implementation refinement,
useful general selective proof updates, distinguishing closest-work experiments
and originality remain bounded by the later workflow evidence. Browser acceptance
is separately recorded in [the browser checkpoint](browser-acceptance-20261103.md)
and was not rerun here because local browser access was disabled. No cloud calls,
paid services or normal-workspace test records are introduced.

## Final checks

4,085 backend tests passed; 11 optional PostgreSQL cases skipped. All 70 frontend
tests passed and TypeScript/Vite production build succeeded. The normal local
service was started with cloud access disabled; its HTML/assets match the build
and all ten user-data tables remain empty. No browser visual acceptance is claimed.
[Retained delivery record](../artifacts/validation/section13-acceptance-20261103.json).
