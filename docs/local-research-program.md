# Local research program — updated 7 November 2026

## Objective and completion boundary

Build a complete local research workbench for containment that preserves
executable recovery. Ordinary use requires the user's computer and the installed
open-source dependencies, with no AWS account, paid model API, hosted database,
subscription, or deployment destination. Initial dependency installation and
literature retrieval need network access; subsequent local analysis does not.
Hardware, electricity and optional external services are outside this software
cost claim.

The original 18 gates mix research, software and live-cloud qualification. Keep
that historical checklist, including its 12 completed gates, as a record of the
broader claims. The [5 November gate reconciliation](gate-reconciliation-20261105.md)
maps current evidence to all six open items and confirms that each still has
an unmet requirement. It is not the acceptance checklist for this local deliverable.
Real AWS correspondence, real customer restores and hosted qualification are
separate future evidence tracks. They must never block an otherwise valid local
experiment or be silently counted as established by one.

Local completion still requires usable inputs, a reproducible experiment,
meaningful baseline comparisons and usable evidence presentation. A large test
count alone does not establish research quality or an excellent interface.

## What the project does

A response can stop an attacker yet remove the permissions or keys needed to
restore a workload. Recovery can then reverse containment by enabling a shared
key or restoring authority to a still-held attacker role. CloudSentinel-X models
those intermediate states and asks whether one executable response policy works
across every declared attacker move, delayed effect and observed outcome.

Mode A checks recovery capability after assumed containment. Mode B synthesizes
containment under adversarial interleavings; its optional joint recovery phase
continues through restoration and application validation inside the finite model.
A complete selected-policy certificate records the branches for independent
replay. Saved evidence reviews decide whether original assumptions are still
qualified without resetting the original recovery deadline.

## End-to-end local pipeline

```mermaid
flowchart TD
    A[User-supplied inventory and evidence] --> B[Schema preflight and explicit gaps]
    B --> C[Immutable saved inventory]
    C --> D[Versioned recovery contract]
    D --> E[Freeze inputs, bounds and assumptions]
    E --> F[Durable local job and isolated solver]
    F --> G[Authority and dependency model]
    G --> H[Containment and common recovery policy]
    H --> I[Independent selected-policy replay]
    I --> J[Evidence views, counterexamples and export]
    J --> K[Freshness and drift review]
    K -->|changed relevant facts| E
    L[Isolated generated research cases] --> F
    L --> M[Reference checks and matched ablations]
```

Generated benchmark cases are research inputs in isolated runs. They do not
become authentic cloud observations and are never automatically inserted into
the normal workspace. Schema success verifies a document's shape; evidence
coverage, supported semantics and strategy validity are separate checks.

The chosen stack is already sufficient: React/TypeScript, FastAPI/Pydantic,
SQLite, SQLAlchemy/Alembic, a durable local worker, finite-state exploration and
Z3 for weighted hardening. Local PostgreSQL and containers are optional validation
paths. Adding an LLM or a remote service is not needed for the core research
question.

## Current implementation and remaining local acceptance

| Area | Existing implementation/evidence | Local acceptance still needed |
| --- | --- | --- |
| Local runtime | Loopback app, SQLite, durable worker, migrations, backup/restore; cloud access now off by default | Keep startup and offline behavior under regression checks |
| Evidence intake | Import, resource/policy/dependency explorer; authoritative schema download and read-only preflight added in this pass | Guided authoring or conversion for users without a compatible export remains a separate UX extension |
| Recovery intent | Versioned contracts, explicit roles, alternatives, RPO/RTO, validation declarations and selected-inventory reference readiness | Observe a new user's end-to-end task completion; do not infer usability from tests |
| Solver | Mode A, atomic/timed Mode B, common recovery, shared keys, held sessions, hardening | Preserve exact supported-fragment declarations and unknown outcomes |
| Independent evidence | Numeric references, certificate replay and mutation tests, 42 agreeing PRISM cases, 30 agreeing update comparisons, 7,196 matching local obligations, separate conditional reuse/composition theorems, scoped projection closure and local key-transition correspondence | Discharge reuse trace-completeness/purity and broader composition refinement premises; extend transition correspondence and matched external coverage |
| UI | Six workspace sections, eight assessment tabs, downloads and retained-policy explorer; browser checks now cover edit invalidation, readiness, navigation, downloaded bundle replay, keyboard, responsive widths and failure/reset behavior | Safari and Firefox, from-scratch contract/assessment workflow and the remaining accessibility/device coverage in the browser report |
| Research evaluation | Implemented branch-dependency reuse, conditional argument and 480 agreeing frozen paired attempts; measured warm metadata benefit on larger tested graphs | Broader held-out change families, update sequences, matched resynthesis context and resource measurements; preparation and slower timing-edit costs remain explicit |
| Reproducibility | Scripts, lockfiles, persisted inputs, reports, source fingerprints and unified ten-suite runner; progress retention for the new comparison | Preserve separate validation for any stronger future extension and distinguish corrected replications from unseen data |

The [research positioning review](research-positioning-20261025.md) defines
nearest work, the stronger proposed extension and falsifiable acceptance tests.
The [30 October prototype](policy-requalification-20261030.md) implements
conservative same-process predicate reuse with complete branch replay. The
later [branch-dependency method](branch-recheck-soundness.md) now reuses whole
local proofs when the complete incoming token and recorded model dependencies
match. The [4 November benchmark](branch-recheck-benchmark-20261104.md) establishes
a warm metadata benefit within its tested scope. The earlier slower predicate
results remain historical evidence, and broader usefulness is still under
evaluation.

## Stronger candidate research contribution

The implemented core is inventory-bound recovery-safe containment with shared
physical dependencies, retained authority, explicit timing/observation limits,
and independently replayable selected policies. Generic game-based response,
recovery planning, model checking and dashboards are established prior work.

The implemented candidate contribution is dependency-scoped requalification of these
policies when evidence changes: identify which proof obligations actually depend
on the changed facts, recheck those obligations, and retain unrelated work only
when a sound dependency argument allows it. Unknown coverage or changed global
authority must trigger full replay/reanalysis. Time continues from the original
deadline. An explicit [conditional theorem](dependency-reuse-theorem.md),
implementation-premise mapping and scoped performance evidence now exist.
Originality and general performance remain hypotheses requiring the wider
evaluation below.

The separate [containment/recovery composition theorem](containment-recovery-composition-theorem.md)
now proves winning-set decomposition and the resulting strategy guarantee,
with a conditional transfer argument and implementation obligations R1–R7.
Its 1,282 focused checks include ten new boundary tests. These results do not
discharge all refinement obligations or complete the closest-work novelty
assessment, so historical gate 17 remains open.

The [projection-closure follow-up](conservative-projection-refinement.md)
now establishes the scoped known-key argument and numeric key-effect mapping.
It corrected conservative acceptance of unknown unused keys without effective
attacker denial. Its final matrix passes all 2,560 state comparisons, 7,168
closure pairs and 9,216 repair-effect checks. Full backend validation passes
4,427 tests, with 11 optional PostgreSQL checks skipped. Full joint refinement
and provider correspondence remain open.

The [delivery/observation refinement](delivery-observation-refinement-20261107.md)
adds 540 agreeing one-tick comparisons against an independent committed-time
kernel, including stale observations, possible failures and unavailable
observation credentials. All 653 focused tests pass. This supports a bounded
part of transition refinement; full joint-model correspondence remains open.

The [complete-policy refinement experiment](full-policy-refinement-20261107.md)
adds a separate interpreter for a small active-containment family. All eight
production policies agree with it and the existing replay checker, covering
338 nodes and 538 observation branches. Both checkers reject all 32 damaged
policies. Five semantic omission controls produce false approvals under
weakened assumptions and are rejected by the new interpreter; the existing
checker rejects four and reports the unused-key fixture unsupported. All 1,386
focused tests pass, including 57 new tests. This extends scoped evidence to
complete selected policies, with explicit source-mapping and correspondence
premises; general refinement, novelty and provider qualification remain open.

The [source/state correspondence follow-up](policy-state-correspondence-20261107.md)
adds a separate strict decoder for the closed input family and direct comparison
with states captured from real synthesis. All 338 selected hidden beliefs agree,
including histories and pending commitments. All 27 unsupported source mutations
are refused and five deliberately faulty projections are detected. All 1,453
focused tests pass, including 67 new tests. This strengthens input and selected-
state evidence without establishing a general abstraction or closing gate 17.

Compare exact full replay, full resynthesis, and the proposed method on identical
inputs and deadlines. Include unsafe raw-hash reuse as a negative control. Hold
out combinations of shared dependencies, role/trust/boundary changes, delayed
observations and evidence age. Report verdict agreement, false approvals,
unnecessary refusals, unknowns, replayed obligations, runtime, memory and proof
size with explicit denominators. Do not call a difference significant or faster
without repeated paired measurements.

## Interface quality contract

A user should be able to import or inspect their input, see precise field errors,
understand the next required declaration, queue/cancel work, inspect why a policy
wins or fails, independently check it and download a reproducible bundle. Editing
an input invalidates its preflight result. Late responses cannot approve a newer
draft. Model validity, evidence freshness and actual-world verification have
separate labels. Keyboard access, error recovery, responsive layout and meaningful
empty states are acceptance requirements, not optional visual decoration.

The normal workspace remains user-owned and empty until the user supplies data.
Research fixtures and test accounts belong only to explicitly isolated test
workspaces. No canned winning result substitutes for computation.

[One-command research reproduction](research-reproduction.md) packages the
established validators and the new prototype comparison with source/report
hashes. The later branch benchmark, local dependency audit and
[PRISM comparison](external-recovery-prism-20261104.md) have their own reproduction
commands and retained source hashes. The [browser follow-up](browser-acceptance-followup-20261104.md)
records the observed checks and remaining interaction gaps.
