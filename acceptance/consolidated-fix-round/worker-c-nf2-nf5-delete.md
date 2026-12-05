# Worker C — NF2 owner gate, NF5, DELETE-inventory 500 (consolidated fix round)

**Worker:** C (NF2 owner gate, NF5, DELETE-inventory 500). Work in `dev/` only (VM).
**Sources:** formal round-2 verdict
`acceptance/FINAL-VERDICT-integrated-r2-2026-12-01.md` §2 (independent
confirmations) and §7 items 1, 3, 6 (fix list); independent review
`acceptance/independent-review-integrated-r2.md` §3 R5 + §4 NF2/NF5 + §6
item 1; round-2 status `acceptance/qual-r2-status.md` Step 6 (cross-domain);
prior fix round `dev/acceptance/fix-round-integrated.md` Item 4 (B4, postgres-kind scope).
**Head at time of work:** migration head 0014 (allowlist) in `dev/`; the
0008-merge worker landed migration 0015 (`0015_incidents_merged.py`) during
this work — see "Concurrent-tree notes" below. Nothing was written to
`qual-r4/`, `qual-final/`, `qual-final2/`, `replica/`, or the Mac. No
acceptance is declared here.

## Status summary

| Item | Status |
|---|---|
| NF2 — contract create/update/delete owner-only | DONE, 24/24 new tests pass |
| NF2 — incident resolve/status/recovery-decision owner-only | DONE, 24/24 new tests pass |
| NF2 — fresh analysis on unweakened contract still verifies | DONE (owner PUT unchanged + live analyze job → `violation`, as in L8) |
| NF2 — same-class disposition, all 5 routes, each with a pinning test | DONE (see table) |
| Verdict §2 spot-check — collaborator cancel of owner's queued job | DONE, dedicated test, now 403 |
| DELETE-inventory 500 (sync-produced → 500, FK `collection_runs`) | DONE — fix (b)+(c), 204, 0 orphan active edges |
| NF5 — create-scan gate ordering | DONE, gate before path validation |
| Existing-test regressions from the gating | NONE — 42 + 91 + 124 neighbour tests pass; no existing test modified |

## 1. NF2 — contracts + incidents gated to owner

**The gap (verdict §2, confirmed live):** as collaborator, `PUT
/api/contracts/{id}` (rename + `rpo_minutes` 60→0) → 200, version 1→2,
rpo now 0; `DELETE` a second owner contract → 204, owner GET → 404
(really gone); incident `open→investigating` → 200, `POST /resolve` →
200, status `resolved`. A fresh analysis on the weakened contract then
verifies ("holds") against the weakened requirements.

**Fix — `backend/app/main.py` only (plus its tests):**

| Route | Change | Location |
|---|---|---|
| `POST /api/contracts` | `Depends(auth.require_user)` → `Depends(auth.require_owner)` | `main.py:1488` |
| `PUT /api/contracts/{id}` | `auth.require_owner(request)` after the 404, before If-Match / validation / any mutation | `main.py:1511` (def), `:1521` (gate) |
| `DELETE /api/contracts/{id}` | `request: Request` added; `auth.require_owner(request)` after the 404, before the 409 check / edge supersede / delete | `main.py:1552` (def), `:1558` (gate) |
| `POST /api/incidents/{id}/resolve` | `request: Request` added; gate after the 404, before the L1 machine check | `main.py:2070` (def), `:2079` (gate) |
| `POST /api/incidents/{id}/status` | `request: Request` added; gate after the 404, before the L1 machine check | `main.py:2095` (def), `:2108` (gate) |
| `POST /api/incidents/{id}/recovery-decision` | `request: Request` added; gate after the 404, before the selection lookup | `main.py:2161` (def), `:2178` (gate) |

Gate placement follows the B4 precedent (fix-round Item 4): 404 first, then
the owner gate, then validation/mutation — so a collaborator probing a
missing id still gets 404 and no mutation is reachable past a 403.
`POST /api/incidents` (reporting a new incident) is deliberately NOT gated:
reporting is not mutation of triage state, and the test pins a collaborator
report still returning 201. `POST /api/incidents/{id}/evidence` (attaching
an evidence link) is likewise unchanged — it appends a link, never rewrites
the incident row, and was not in the NF2 scope.

**Verifier unchanged:** `test_nf2_fresh_analysis_on_unweakened_contract_still_verifies`
(owner PUTs the contract unchanged, version 1→2, then a real analyze job
through the worker) still produces the engine verdict — job `succeeded`,
analysis status `violation` for the L8 fixture, exactly as before the gate.
No verifier code was touched.

## 2. NF2 same-class disposition (verdict §7.1 — one pinning test per decision)

| Route (verdict line refs) | Decision | Test pinning it |
|---|---|---|
| `DELETE /api/inventories/{id}` (`:539`) | **Gate to owner.** Evidence deletion: the snapshot and its derived edges go with it. Matches owner-only `DELETE /api/data-sources/{id}`. | `test_sameclass_collaborator_delete_inventory_is_403` (403; owner GET still 200) + the §3 delete tests (owner 204) |
| `POST /api/containment-policies` (`:2053`) | **Gate to owner.** Operator-created security-policy records bound to a contract; a collaborator must not attach policy operations to the owner's contract. | `test_sameclass_containment_policy_owner_only` (collab 403; owner 201) |
| `POST /api/jobs/{id}/cancel` (`:1558`) | **Gate to owner-or-creator.** Cancelling anyone's job — including a requalification — is owner-only, EXCEPT the creator may cancel a job they queued themselves (collaborators legitimately queue scan/analyze jobs; stripping that would break their own workflow). Implemented inline after the 404: `if record.created_by != user.id: auth.require_owner(request)` (`main.py:1702` def, `:1712` gate). | `test_verdict_spotcheck_collaborator_cancel_owner_queued_job_is_403` (the verdict §2 spot-check, dedicated test: pre-fix 200 + job cancelled, now 403 + job stays `queued`) AND `test_sameclass_job_cancel_owner_or_creator_only` (own job → 200 `cancelled`; owner cancels a collaborator's job → 200) |
| `POST /api/live-environment/start` / `stop` (`:1260-1264`) | **Gate to owner.** Starts/stops the shared local runner thread — one user's call affects everyone; nuisance/DoS only (reviewer: Low). | `test_sameclass_live_environment_owner_only` (collab start + stop → 403; owner start + stop → 200) |
| `POST /api/evidence-sources` + `/submissions` (`:561-581`) | **Accepted collaborator scope, NOT gated — pinned.** Evidence intake is the collaborator's normal contribution path: sources carry no credentials or access (name/account/regions only); submissions are idempotent (idempotency key, replay returns the old row), reference only existing inventories, and are audited. The dangerous source kind (postgres data sources) is already owner-gated elsewhere. | `test_sameclass_evidence_source_and_submission_stay_collaborator_operable` (collab create source → 201, submit → 201, replay → 201 `replayed: true`, submission naming a nonexistent inventory → 404/422) |

**Still open (user decision owed, NOT decided here):** the broader owner-gate
extension beyond postgres/contracts/incidents — i.e. gating all source kinds
and scans, analyses/reassess, lab rebuild, recovery-selection creation, and
evidence-monitor creation to owner. That was already recorded as owed in the
B4 fix (fix-round Item 4) and is restated here, not resolved.

## 3. DELETE-inventory 500 — fix decision + rationale

**The defect (verdict §2, confirmed over real HTTP; review NF2 §4 also
listed the route):** `DELETE /api/inventories/{id}` for a sync-produced
inventory → 500 `sqlite3.IntegrityError: FOREIGN KEY constraint failed` at
`main.py:553`. The 409 guard checked contracts/analyses/evidence
reviews/submissions/active jobs but NOT `collection_runs`, whose
`inventory_id` FK is NO ACTION — and every sync-produced inventory has a
collection run referencing it, so **no sync-produced inventory could ever
be deleted via the API**. The failed delete left **3 CONTAINS + 1
DERIVED_FROM edges active (4 total)** — the reviewer's "3" counted only
the CONTAINS set; the 4th edge carries the same evidence and is also left
active. Control: imported unreferenced inventory → 204.

**Decision: (b) null the FK + (c) retire the edges on delete — combined,
in one transaction. (a) was rejected.**

- **(b) Null, not cascade-delete:** `collection_runs.inventory_id` is
  already nullable in the model (`database.py:315`), so no migration is
  needed. The run row survives as history; it just no longer points at a
  deleted snapshot. This matches `remove_data_source`, which preserves
  inventories and run history on source removal.
- **(c) Retire edges, not delete them:** every active edge evidenced by
  the inventory (`evidence_id == id`, `evidence_kind == "inventory"`) or
  naming it as an endpoint (`source_type/target_type == "INVENTORY"`,
  `source_id/target_id == id`) is set to `superseded` with
  `invalidation_reason = "inventory_deleted"` — the `remove_data_source`
  precedent (rows survive as superseded history; nothing is deleted from
  the edge table, per `DomainRelationship`'s "rows are never deleted"
  contract). This covers the DERIVED_FROM inventory→run edge, the
  SUPERSEDES edge to a previous inventory, and the payload CONTAINS edges.
- **(a) Guard the run with 409 — REJECTED:** it would make every
  sync-produced inventory undeletable forever (a run is historical, not a
  live reference). The live-reference 409s (contract / analysis / evidence
  review / submission / active job) are unchanged and still block deletion
  while anything live points at the snapshot.
- The delete itself is also owner-gated (§2 table) and the audit row now
  records `{"runs_detached": n, "edges_superseded": m}`.

**Code:** `delete_inventory`, `main.py:541` (def), gate `:549`, 409 guard
unchanged, detach + retire block inside the same transaction before
`db.delete(record)`; `CollectionRun` added to the `database` import
(`main.py:28`).

**Tests (all in `backend/tests/test_nf2_nf5_delete_inventory.py`):**
- `test_delete_sync_produced_inventory_is_204_and_no_orphan_active_edges` —
  sync payload declares 3 CONTAINS relationships, so promotion writes
  exactly the verdict's shape: **4 active edges (3 CONTAINS + 1
  DERIVED_FROM) before delete** (asserted exactly, by rel_type). After
  owner DELETE → 204, GET → 404; the run survives with
  `inventory_id is None`; **0 active edges** name the deleted inventory
  (as evidence or endpoint); all 4 edges are `superseded` with reason
  `inventory_deleted`.
- `test_delete_imported_unreferenced_inventory_still_204` — 204, GET → 404.
- `test_delete_inventory_still_409_when_referenced_by_contract` — 409, and
  the inventory still exists afterwards.

## 4. NF5 — create-scan gate ordering

**The gap (review §4 NF5):** `POST /api/sbom-scans` ran
`validate_filesystem_path` *before* the source lookup (404) and the
postgres owner gate (403), so a collaborator could distinguish a missing
source (404) from an existing postgres source (403) and use the endpoint
as a path-validation oracle.

**Fix (`main.py:937` `create_sbom_scan`):** resolve the source and apply
the postgres owner gate FIRST (404 missing → 403 postgres collaborator),
then validate the path (422) — as rescan/rederive/flag-stale already do
(gate before unseal/mutation). No other ordering changed.

**Exact expected codes (pinned by tests):**

| Caller / case | Expected |
|---|---|
| Collaborator, missing `source_id`, invalid path | **404** (was 422 — the leak) |
| Collaborator, existing postgres source, invalid path | **403** (was 422 — the leak) |
| Collaborator, existing postgres source, valid path | 403 (unchanged) |
| Collaborator, missing `source_id`, valid path | 404 (unchanged) |
| Collaborator, unlinked, invalid path | 422 (unchanged — no source to gate on) |
| Collaborator, local source, invalid path | 422 (unchanged — non-postgres is not gated) |
| Owner, postgres source, invalid path | 422 (gate passes, path check still runs) |

## 5. Test commands + pass counts

All runs from `dev/`, with
`PYTHONPATH=/home/hatch/.local/lib/python3.12/site-packages`,
`TMPDIR=/var/tmp/qual-suite` (chmod 0755), `-p no:cacheprovider`.
New test file: `backend/tests/test_nf2_nf5_delete_inventory.py` (613 lines,
24 tests). No existing test file was modified.

| Run | Command (short) | Result |
|---|---|---|
| New file, pre-fix baseline | `pytest backend/tests/test_nf2_nf5_delete_inventory.py` (against unmodified `main.py`) | **12 failed / 11 passed** — the 12 failures are the genuine repros (NF2 gates, DELETE 500, NF5 ordering, same-class 403s). A 13th failure in that run was a test bug of mine (wrong `contract_view` shape — the view flattens the body, no `"body"` key); fixed in the test, then verified passing pre-fix. |
| New file, post-fix | same command | **24 passed in 56.39 s** |
| B4 + Step 2a invalidation + L1 + reviewer + G3 + L8 | `pytest test_b4_owner_gate_put.py test_step2a_invalidation_requalify.py test_l1_incident_status_machine.py test_reviewer_access.py test_data_collection_g3_reassessment.py test_l8_hardening_recommendations_live.py` | **42 passed in 86.73 s** |
| Application neighbours | `pytest test_application.py test_evidence_review_application.py test_evidence_monitoring_application.py` | **91 passed in 160.97 s** |
| Live-env / cancel / relationships neighbours | `pytest test_data_collection.py test_step2a_relationships.py test_data_collection_gate_d3_d4_d5_lifecycle.py test_collection_lifecycle.py test_integrated_lab.py` | **124 passed in 135.17 s** |

No existing test relied on collaborator contract/incident mutation, so no
existing test needed updating (and none was touched). The full backend suite
was not run — that belongs to the re-qualification track.

## 6. Concurrent-tree notes (not my regressions)

While this work ran, other consolidated-round workers were editing the same
shared `dev/` tree, and two transient breakages were observed and waited out,
not fixed by me (neither file is mine):

1. **Service/relationships mid-edit:** a run failed at import with
   `cannot import name 'restore_invalidated_edges' from
   backend.app.relationships` — the restoration-path worker had edited
   `service.py` to import it before adding it to `relationships.py`. It
   landed minutes later; no action taken.
2. **Incident `event_id` / migration 0015:** the 0008-merge worker added
   `event_id` to the `Incident` model (`database.py`) before migration
   `0015_incidents_merged.py` existed, so every incident INSERT failed
   with `table incidents has no column named event_id` (all 4 L1 tests +
   my 3 incident tests failed in that window), and a later edit briefly
   broke test-DB creation entirely (`NotImplementedError: No support for
   ALTER of constraints in SQLite dialect`). Once 0015 landed (06:52 UTC)
   and the tree was quiet for ~3 minutes, the full file re-ran **24/24**
   and all neighbour batches passed. The L1 failures in the intermediate
   batch were this transient, not my gating — the final L1 run is inside
   the green 42-pass batch above.

## 7. Files changed

- `backend/app/main.py` — owner gates + DELETE-inventory fix + NF5 reorder
  (only production file touched). Line refs in §§1–4 above.
- `backend/tests/test_nf2_nf5_delete_inventory.py` — new, 24 tests (613 lines).
- This evidence file.

## 8. Still open

- **Broader owner-gate extension** (all source kinds/scans, reassess, lab
  rebuild, recovery-selection creation, evidence monitors): user decision
  owed, not decided here (§2).
- **Incident-evidence attach** (`POST /api/incidents/{id}/evidence`) and
  **incident reporting** (`POST /api/incidents`): left collaborator-operable
  deliberately (§1); if the qualifier wants those gated too, that is a new
  decision, not an oversight — both are append-only and never rewrite the
  incident row or the contract.
- Re-qualification (full suite, gates, live OSV, Postgres, browser, a11y,
  evidence replay, independent review) and any freeze/port decision belong
  to the coordinator / qualification track. No verdict is claimed here.
