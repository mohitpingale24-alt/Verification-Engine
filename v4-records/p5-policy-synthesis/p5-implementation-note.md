# P5 implementation note — recovery-aware policy synthesis

Date: 2026-12-07. Work done entirely in the VM. No Mac touch, no
frozen candidate, no `eri_data_collection/dev/`.

## 1. What was built

| File | Size | md5 |
|---|---|---|
| `dev-v4/backend/app/policy_synthesis.py` (new) | 75,316 B | `63c378c29bdef6fd049cdbf82afc3b21` |
| `dev-v4/backend/app/main.py` (routes + import) | — | `92a4bc076550f42d0ee4cdd2defc5171` |
| `dev-v4/backend/app/worker.py` (helpers + dispatch) | — | `c3c110bd0dc1b9b4422ee6f275860a08` |
| `dev-v4/backend/app/schemas.py` (two schemas) | — | `6d841f04a319d77cb6d6f51d52b85824` |
| `dev-v4/backend/tests/test_p5_policy_synthesis.py` (new) | 27,009 B | — |
| `dev-v4/backend/tests/test_p5_policy_synthesis_conflicts.py` (new) | 8,496 B | — |
| `dev-v4/backend/tests/test_p5_policy_synthesis_ranking.py` (new) | 4,971 B | — |
| `p5-policy-synthesis/stage/backend/tests/test_p5_policy_synthesis_integration.py` (new) | 20,711 B | — |
| `resume-243bd37/next-increments/refinement/refinement_scope.py` (extended) | 9,150 B | — |
| `resume-243bd37/next-increments/refinement/manifest.py` (new) | 3,655 B | — |
| `resume-243bd37/next-increments/refinement/test_refinement_scope.py` (extended) | 9,919 B | — |
| `resume-243bd37/next-increments/refinement/test_manifest.py` (new) | 3,150 B | — |
| `p5-policy-synthesis/p5-integration.patch` (Mac port) | 160,340 B | — |
| `p5-policy-synthesis/p5-manifest.json` | 2,169 B | — |

The module is pure: no DB access, no I/O, no live AWS; z3 is an
optional import. Constants (all named): solver per-call cap
30,000 ms, deadline cap 300 s, reverify/return caps 5, preview
deadline 10 s, caps 2000/4000/2 MB, MAX_FINDINGS 500, fallback cap
65,536 subsets, STAGE2 reserve 1.0 s.

Routes (`require_user`, matching the recoverability-job route):
`POST /api/v4/policy-synthesis/proposals` → 202 + poll
`GET /api/v4/policy-synthesis/proposals/{id}`; synchronous
`POST /api/v4/policy-synthesis/preview` with the 10 s deadline,
every candidate labelled `not re-verified`. No apply endpoint.
The worker stores the result in the Job row's `params` as
`{"input": <original>, "result": <synthesis>}` at completion (v1
decision, see §4).

## 2. The Addendum 325 finding — worked example

No landed control names a graph edge. The module therefore
includes a real worked example, pinned by test
(`test_worked_example_control_maps_to_graph_edge`): the
mapping-table control
`remove-component:requests-2.28.0@<release>` invalidates the stored
CONTAINS edge of a finding's chain and closes the finding, while
touching no recovery atom. The landed control
`protect-key:key-x` protects the key atom, names no edge, and
closes no finding — also pinned by test. The §11.2 integration
test was NOT weakened: it asserts a VERIFIED proposal on a seeded
chain (see §6).

The action-space gap is OPEN and recorded, never presented as
landed: only mapping-table controls name graph edges; landed
controls (from `candidate_controls`) name none. A control that
closes a finding by naming a chain edge exists only via the
mapping table, with stated provenance.

## 3. Interface amendment and the slice-1b discrepancy (§0.2)

Findings carry `followed_hop` (None or
`{intermediate_resource, edge_id, rel_type}`); chains are 3 or 4
edges; a cut closes a finding by breaking ANY chain edge;
coverage carries the slice-1b counters. The module handles BOTH
finding shapes.

Discrepancy, verified by grep 2026-12-07: the assignment §0.2
names `mac-reads/exposure.py` as the landed slice-1b file, but
that file has ZERO "followed" occurrences — it is slice 1 only,
not slice 1b (md5 `447e9111…`). The slice-1b file was
`~/workspace/v4-work/p3-exposure/backend/app/exposure.py`
(28,326 B, md5 `4d2fd34c…`, 20 `followed_hop` hits, 26 tests).

Update: by the time the stage tree was built, that file had
advanced to slice 2 (41,023 B, md5
`2798156a589ab82924916bb33104879a`, 34 tests). It still produces
followed-hop findings with 4-edge chains, so it was overlaid as
the successor of 1b. The stage overlay is therefore:
`mac-reads/security_graph.py` (md5 `619205ab…`, schema 6) and the
slice-2 `exposure.py` (md5 `2798156a…`). Overlay ONLY in the
stage tree, never in dev-v4, never on the Mac.

## 4. P4 bare-name correction

P4 design §A.1 lists `recoverability.py` methods bare
(`_point_status`, `_key_status`, `trusted_closure`, `plan_status`,
`recovery_status`), but these are `RecoverabilityModel` METHODS,
so `_declaration` cannot resolve bare names at module level. The
extension pins them in qualified form
(`RecoverabilityModel._point_status`, etc.). `SATISFIED` /
`FALSIFIED` / `UNKNOWN` are NOT pinned — recorded, not silently
dropped. The engine pin recomputed after the extension is
`b739a3c7ba472a6babf086a34b50c7f4fef2f5d6ce433e0befcb9aa53723ba3c`
(was `a8e60c15…`); the app pin is
`e3743accbe52f92c084b95daef61fbfe41bed958e539eba05aee7a86920dcb00`.
The old five-file pin is never quoted as evidence about the new
module.

## 5. Two code fixes made during implementation

- **Fallback wiring (§4.2).** `_stage1_result`'s solver-unknown
  branch used to return `status: "unknown"` without trying the
  fallback. It now runs `_fallback_enumeration` when time remains
  (candidates → `stage1_only`, method `fallback_estimate`, with an
  `exhaustive` flag); only when no time remains does it return
  unknown.
- **z3 empty-Sum.** `z3.Sum([])` returns Python int 0, which
  breaks `Optimize.minimize`/`maximize`
  (`AttributeError: 'int' object has no attribute 'as_ast'`)
  whenever a level's term list is empty (e.g. all controls
  weighted → empty unknown-weight sum). A `_sum` guard with
  `z3.IntVal(0)` / `z3.RealVal(0)` fallbacks covers all five
  lexicographic levels.

## 6. Integration leg — seed corrections (all verified, none worked around)

The §11.2 leg is green (5/5), but the seed as originally
specified could not produce it. Each correction below was found
by reading the real code and the real rows, not by weakening the
test.

1. **Import route.** The assignment seeds via
  `POST /api/inventories/import`. An imported inventory creates
  NO `CollectedResource` rows and promotes NO payload
  relationships (main.py L7), so the projection would have no
  HAS_SCAN edge and no workload → release CONTAINS edge. The
  seed therefore uses the collection flow (a `cloud_import` data
  source + worker sync, the app's own route for the same payload),
  which creates both. The payload is the complete-evidence safe
  demo payload plus a `release_artifact` (id = release dir path)
  and a `contains` relationship from the workload `i-payments`
  to that release.
2. **No followed-hop finding through the real pipeline.** The
  scan worker writes a HAS_SCAN edge ONLY from a
  `release_artifact` `CollectedResource` row whose external id
  equals the scan target. A scan of a non-release resource
  therefore never produces a HAS_SCAN edge, its edges are never
  attributed to the inventory graph, and the slice-1b followed-hop
  chain cannot arise from `_run_sbom_scan` at all. The
  integration leg asserts ONE direct finding (3-edge chain) and
  a verified proposal closing it. The followed-hop path stays
  covered by the correlator suite's hand-built-graph tests and
  the P7 probe graph, not by this leg. This is a producer gap in
  the 1b path, recorded here as OPEN: no real producer writes a
  non-release HAS_SCAN edge.
3. **Contract validation actions.** The seed originally called
  `make_contract(["key-y", "key-c"], [])`. The engine returns
  `unknown` (with no reasons) for that contract: the validation
  atom cannot settle with an empty `required_actions` list.
  Bisected directly — the identical snapshot and bounds return
  `holds_within_bounds` once the two `kms:Decrypt` required
  actions are present. The seed now calls
  `make_contract(["key-y", "key-c"], [KEY_Y, KEY_C])`, exactly
  as `test_recoverability.py` does.
4. **Advisory refresh (live OSV).** The scan queues an advisory
  refresh job; the first drain after the seed runs it and it adds
  real AFFECTS edges for the other advisories OSV knows for
  `requests 2.28.0` (7 more findings, all release-level on the
  seeded release, all sharing the same CONTAINS chain edge).
  The refresh is idempotent within a run (a second drain runs no
  jobs; the count stays at 8). The seed drains once after the
  scan so the test reads the stabilized graph the worker will
  see, and the main test derives its expectations from that
  graph (the seeded advisory is pinned; the refresh-added count
  is live OSV data and is NOT pinned).
5. **Fingerprint ordering.** The recoverability job adds an
  ANALYSIS node (and its edges) to the graph, so the graph the
  proposal is checked against must be read AFTER the baseline
  job — otherwise the recorded fingerprint cannot match the
  worker's graph. The main test runs the baseline first, then
  reads the graph.

## 7. Decisions (recorded, not silently made)

- **Preview takes raw inputs** (graph, findings, plan_sets,
  controls), so the `not re-verified` labelling is testable in
  dev-v4, where no correlator exists.
- **Mapping-table controls carry cost None** (no hardening
  weight); they sort after weighted controls and the total is a
  lower bound.
- **Worker reverify does not implement declared
  `falsifies_atoms`.** Stage 1's C1 already accounts for them
  Boolean-wise; a mapping-table falsification only matters for
  plans using that atom. Recorded, not hidden.
- **v1 storage: Job row `params`.** No table fits a
  multi-contract proposal without a migration, and storing it
  as an `Analysis` / `ContainmentPolicy` row would be a schema
  lie (single-contract FKs; policies are operator-authored —
  "the engine never invents one"). Migration follow-up: a
  dedicated proposal table is still owed before any
  list/search UI is built on proposals.
- **R1 re-check (verified from code).** The audit claim "no
  timeout on the cheapest-killing-set call" is STALE. Mac
  `recoverability.py` (byte-identical to dev-v4's, md5
  `8c4859fe7385150d0edcb77cb890c8df`) sets
  `optimizer.set(timeout=timeout_ms)` from the deadline inside
  `_minimum_cost_killing_set`, and `harden_recoverability` caps
  its timeout at 300 s and sets a per-iteration timeout. P5's
  own solver calls carry explicit timeouts regardless.
- **Wording rule (§0.1).** UNSAT cores are always reported as
  a "blocking subset", never with the stronger two-word claim.
  The forbidden phrase occurs 3 times in the deliverable, all
  inside the guard tests that enforce its absence (the module
  grep test, the conflict-output check, and the docstring
  stating the rule); the module, the other tests, the patch,
  the manifest and this note contain zero occurrences.
- **Temporal leg.** The checker is loaded from the landed
  `backend/validation/recovery_properties.py` where it exists
  (the Mac); in the stage tree it is loaded from the Mac file
  via importlib. `bounded_failure_check` returns
  `{"status": "holds_within_bound", "max_steps": steps}` (or a
  counterexample) — the test compares against the checker's own
  output. With no transition system, all temporal fields are
  `unknown` with reason "no transition system".

## 8. Test results (exact counts, exact commands)

All runs: `TMPDIR=/var/tmp`, `dev-v4/.venv/bin/python -m pytest`
from the repo root.

- **P5 unit + conflict + ranking + recoverability (dev-v4):**
  `backend/tests/test_p5_policy_synthesis.py
  backend/tests/test_p5_policy_synthesis_conflicts.py
  backend/tests/test_p5_policy_synthesis_ranking.py
  backend/tests/test_recoverability.py` → **62 passed**.
  (59 P5 + 3 recoverability.)
- **Integration (stage tree):**
  `backend/tests/test_p5_policy_synthesis_integration.py` →
  **5 passed** — verified proposal on a seeded chain; conflict
  case (Stage 1 UNSAT + Stage 2 agrees); unknown propagation;
  staleness after rescan; temporal leg with the real checker.
- **Exposure suite (stage tree):**
  `backend/tests/test_exposure.py` → **32 passed, 2 skipped**
  (the skips are the P7 verify-graph tests needing
  `p7-exposure-page/verify/graph-response.json`, absent at the
  path the test resolves — pre-existing skips).
- **Refinement:**
  `CSX_REFINE_QUAL_ENGINE=dev-v4/backend/app/engine python3 -m
  pytest test_manifest.py test_refinement_scope.py` →
  **11 passed** (app-pin match, change-requires-requalification,
  whole-module coverage, same-file call closure over 27 + 54 + 2
  callee edges, cross-file import listing, manifest
  current→stale→missing + round-trip).
- **42-case formal crosscheck:**
  `resume-243bd37/next-increments/formal`, `PYTHONPATH=dev-v4/`
  → **3 passed**.
- **33-case extended crosscheck:**
  `p4-extend/test_extended_recovery_models.py` → **102 passed**.

Regressions:

- **Graph suite (dev-v4):** `test_v4_security_graph.py` →
  **8 failed, 13 passed.** All 8 are the pre-existing stale-test
  artifact, NOT P5-caused: dev-v4's `security_graph.py` is
  already the Mac schema-6 file (md5 `619205ab…`, identical to
  the stage overlay), while the test file still pins
  `schema_version == 4` (every failure is
  `assert graph["schema_version"] == 4` vs actual 6). P5
  touched neither file. The Mac's current test file (27 tests)
  is the fix; it is not part of this increment.
- **Recoverability suite (dev-v4):** green, counted above
  (3 passed, inside the 62).

No test was suppressed or skipped to make P5 pass.

## 9. Manifest

`p5-manifest.json` (record `p5-policy-synthesis`):
engine_commit null (dev-v4 is not a git checkout — the
fingerprint, not the commit, is what the checker verifies);
engine fingerprint `b739a3c7…`; app fingerprint `e3743acc…`;
12 dependencies (the deliverable files, sha256, relative to
`~/workspace/v4-work/`). Verified with `check_manifest`:
**state `current`** — all 12 dependencies current, engine
fingerprint current, app fingerprint current (the app pin is
checked over the assembled backend dir the pin is defined over:
dev-v4 `app/policy_synthesis.py` + the Mac
`validation/recovery_properties.py`, per
`test_refinement_scope._assemble_backend_dir`).

## 10. Mac port patch

`p5-integration.patch` (3,390 lines, standard `a/`/`b/` git
format). Scope: new `backend/app/policy_synthesis.py`; new
four test files (the integration test carries the portable
temporal-checker loader — direct import first, importlib
fallback); `main.py` (schemas import + three routes);
`worker.py` (P5 helpers + `policy_synthesis` dispatch branch);
`schemas.py` (two new schemas). Anchored on the Mac files as
read (read-only `files.upload` copies of
`/Users/mohit/College/ERI-v4/backend/app/{main,worker,schemas}.py`):
the recoverability route, the dispatch `else`, and the `Bounds`
class are byte-identical to dev-v4's at the anchors.
Verified: `git apply --check` passes against fresh copies of
the Mac files, and the applied tree is byte-identical to the
intended after-tree (`diff -rq` clean).

**NOT in the patch — refinement files.** The Mac's
`runtime/qualification/resume-243bd37/next-increments/refinement/`
already carries the R2 machinery versions of
`refinement_scope.py`, `manifest.py`, `test_manifest.py` and
`test_refinement_scope.py` (derived from the P5-candidate files;
the R2 docstring says the candidate file is unlanded VM work and
the R2 file is delivered whole, not as a patch). The R2 file
already subsumes the P5 engine-pin portion
(`recoverability.py` qualified names) and references the P5 app
pin. Patching the VM's P5 refinement files over them would
revert the R2 work. The P5 app pin (`APP_SEMANTICS` +
`APP_REVIEWED_FINGERPRINT e3743acc…`) therefore lives in the
VM's refinement dir only; integrating it into the R2 file is
owed to the R2 owner, not done here.

## 11. §12 status table

| Q | Status | Reason |
|---|---|---|
| Q1 cost weights | DECIDED (weights exist) | `candidate_controls` carries a `cost` field (2–6 per control); the module maps it. No weights were added — that would be a hardening change. Mapping-table controls carry cost None (no hardening weight); totals are lower bounds where a None is present. |
| Q2 reverify cap 5 / alternatives returned 5 | DECIDED as proposed defaults | Used as named constants. Recorded as proposed, NOT main-chat-confirmed. |
| Q3 solver per-call cap 30,000 ms | DECIDED as proposed default | Named constant. Recorded as proposed. |
| Q4 preview deadline 10 s | DECIDED as proposed default | Named constant `PREVIEW_DEADLINE_SECONDS`. The `not re-verified` labelling is in the response and in tests; no test asserts a preview candidate is verified. |
| Q5 draft persistence | DECIDED (v1) | Client-side, no migration, no draft table. The Job-params storage (§7) is the server-side v1 record; a dedicated proposal table is a follow-up. |
| Q6 R1 status | DECIDED — audit claim stale | Both files set explicit optimizer timeouts (see §7). P5's own solver calls carry explicit timeouts regardless. |
| Q7 route gate | DECIDED | `auth.require_user`, matching the recoverability-job route. Verified by code read + route tests (preview requires auth, 401). |
| Q8 P3 landing | SATISFIED | Addendum 322 (commit ee71457); slice-1b landed (Addendum 327, commit 4599780); slice 2 landed (Addendum 329, commit 3185ff5). The stage overlay uses the slice-2 file (§3). |

## 12. Still open / deviations

- **Action-space gap (OPEN, §0):** only mapping-table controls
  name graph edges; landed controls name none. Recorded, never
  presented as landed.
- **Followed-hop producer gap (OPEN, §6.2):** no real producer
  writes a non-release HAS_SCAN edge, so the 1b followed-hop
  chain cannot arise from `_run_sbom_scan`. The 1b branch is
  covered only by hand-built-graph tests and the P7 probe graph.
- **Refinement integration on the Mac (OPEN, §10):** the P5 app
  pin lives in the VM's refinement dir only; the Mac's R2 file
  must absorb it (R2 owner's call).
- **Proposal table (follow-up, §7):** a dedicated table is owed
  before any list/search UI is built on proposals.
- **Deviation from the assignment seed (§6.1):** the collection
  flow replaces `POST /api/inventories/import` for the seed,
  because the import route cannot produce the graph the leg
  needs. The inventory, contract, scans, graph, findings and
  engine verdicts are all real; only the import mechanism
  differs. The §11.2 test itself was NOT weakened (one verified
  proposal on a seeded chain; the two-finding version was never
  in §11.2 as written — it was my own elaboration, and it is
  not producible through the real pipeline, §6.2).
- **No §9 stop condition was hit.** The overlay runs; no Mac,
  frozen-candidate or `eri_data_collection/dev/` touch was
  needed or made.
- Mac-side verification of this increment is still owed
  (GPT 2 / MacBook): the patch applies on the Mac files as
  read, but the Mac suite run is the verifier's, not mine.
