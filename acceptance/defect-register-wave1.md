# Wave-1 Defect Register — eleven confirmed defects (item-6 verification)

Source: `dev/acceptance/task-final-pages-18.md` §6 (verified live on an isolated
integrated/ copy, head 0022, port 8131; GPT 2 Addendum 255, 2026-12-05 ~13:31 IST).
All 11 defects were reproduced live, referred, none fixed in place. Severities are
the main chat's assessment from the evidence; GPT 2 confirms or corrects.
Ownership is GPT 2 Addendum 256 (2026-12-05 ~13:32 IST). Fixes land in dev/ only;
each fix is verified on an isolated integrated/ copy with the fix copied in
(F1–F4 pattern), then filed with GPT 2. Report per group is named in the table.
Never qual-final4/, never the Mac.

## Summary table

| ID | Severity | Page | Defect | Root cause (verified) | Owner (group / worker / port) |
|---|---|---|---|---|---|
| A1 | High | data-sources | Remove a source with reviewed findings → HTTP 500 | `remove_data_source` deletes findings before their reviews; FK constraint fails | 2 / Sun Burn / 8137 |
| A2 | Medium | data-sources | Collection-root Remove has no confirm | `removeRoot` deletes immediately, no modal | 2 / Sun Burn / 8137 |
| A3 | Medium | data-sources | Collaborator mutations render ENABLED, all 403 | UI does not gate; API enforces (owner-only, main.py:666) | 1 / Green Peas / 8136 |
| A4 | Medium | inventories | Import/Delete/Define render ENABLED for collaborator AND reviewer, all 403 | Inventories-page gating gap (Import main.py:536, delete :557–566, contract create :1581) | 1 / Green Peas / 8136 |
| A5 | Low | settings | Your-account panel shows the owner as "collaborator" | Panel shows raw `users.role`; team list / API say owner | 1 / Green Peas / 8136 |
| B1 | Medium | assessments | Detail `?tab=jobs`: no jobs tab rendered | `Assessments.tsx:396` returns `<RecoverabilityDetail>` for 2.0 before any tab renders | 3 / Mocktail / 8138 |
| B2 | Medium | assessments | Detail `?tab=reviews`: no reviews tab rendered | Same cause as B1 | 3 / Mocktail / 8138 |
| B3 | Medium | hardening | Hardening column shows "Not Evaluated" for every row | `analysis_view()` (main.py:142-148) includes `result` only when `detail=True`; list payload never carries it, `hardeningStatus()` (App.tsx:326-330) always sees undefined | 4 / Prestige / 8139 |
| C1 | Medium | dependencies | Component rows listed per SBOM scan, no distinguishing scan info | Table renders `scan_target`, identical across rescans; `scan_id` is in the row types but not shown | 5 / Mayonnaise / 8140 |
| C2 | Medium | vulnerabilities | Duplicate advisory rows after rescan (GHSA-8q59-q68h-6hv4 ×3) | Same underlying cause as C1; old-scan row Reviewed, new-scan row Unreviewed | 5 / Mayonnaise / 8140 |
| C3 | Medium | evidence | "Save evidence review" stays ENABLED for the read-only reviewer | UI does not gate; API 403s | 1 / Green Peas / 8136 |

Group reports: 1 `task-final-item6-role-gating.md`, 2 `task-final-item6-datasource-delete.md`,
3 `task-final-item6-assessment-tabs.md`, 4 `task-final-item6-hardening-payload.md`,
5 `task-final-item6-scan-listing.md`. Evidence per group:
`~/workspace/final-acceptance-work/item6-fix-<group>/`.

## A1 — data-sources — Remove a source with reviewed findings → HTTP 500 (High)
- **Reproduce:** seed a data source, run a scan so it has vulnerability findings,
  review at least one finding, then click Remove on the source and confirm.
  `DELETE /api/data-sources/<id>` returns 500.
- **Expected:** the delete removes the source and its dependents (as the confirm
  modal promises) or returns a clean 4xx.
- **Actual:** `sqlite3.IntegrityError: FOREIGN KEY constraint failed` on
  `DELETE FROM vulnerability_findings WHERE scan_id IN (…)` —
  `vulnerability_finding_reviews` rows are not deleted first
  (`service.py remove_data_source`). The seed source is intact (transaction failed).
  Deleting a source WITHOUT reviewed findings succeeds (204, verified).
- **Fix constraint (Mohit's brief):** preserve reviewed findings, historical evidence,
  audit history and referential integrity. Do NOT delete historical records merely
  to avoid the exception. The deletion must be the modal-promised scope (the source
  and its own dependents) in FK-safe order inside the transaction, audited; audit
  history and unrelated records stay untouched. If that scope cannot be kept safely,
  return a clean 4xx instead.
- **Evidence:** server log line 539 + traceback; `evidence-A/D-remove-source-confirm.png`.

## A2 — data-sources — collection-root Remove has no confirm (Medium)
- **Reproduce:** on the data-sources page, click Remove on a collection root.
- **Expected:** a confirm step before a destructive delete (as data-source Remove has).
- **Actual:** clicking Remove deletes the root immediately (`removeRoot`, no modal).
  A harness double-click deleted the seeded scan-target root; restored via UI Add root.
- **Fix:** add a confirm step matching data-source Remove.

## A3 — data-sources — collaborator mutations render ENABLED but all 403 (Medium)
- **Reproduce:** sign in as collaborator; open data-sources. Add / Test / Sync /
  Configure / Remove / Stop all render enabled. Click Test: `POST …/test → 403`.
- **Expected:** gated controls refuse or hide for the wrong role (the page says only
  the owner may do them).
- **Actual:** all render enabled; API enforces everywhere (team/pg-destinations/roots/
  data-source create+delete+test/live-stop all 403; create is owner-only per Task 4B,
  `main.py:666`). UI-only presentation gap, not an API gap. Backend authorization
  must remain enforced; only the presentation changes.

## A4 — inventories — Import/Delete/Define render ENABLED for collaborator AND reviewer, all 403 (Medium)
- **Reproduce:** sign in as collaborator or reviewer; open inventories. Import /
  Delete / Define (contract create) all render enabled; every attempt 403s.
- **Expected:** gated controls refuse or hide for the wrong role.
- **Actual:** all render enabled for both non-owner roles; all 403 server-side (Import
  owner-only, `main.py:536`; delete owner-only, `:557–566`; contract create owner-only,
  `:1581`). Reviewer data-sources controls are correctly disabled, so this is an
  Inventories-page gating gap, not a systemic one. No UI-only gate (hidden-but-API-allows)
  found anywhere.

## A5 — settings — Your account shows the owner as "collaborator" (Low)
- **Reproduce:** sign in as the owner; open settings, Your-account panel.
- **Expected:** the panel shows the signed-in user's real role.
- **Actual:** team list / API say `role: owner`; the panel shows the raw `users.role`
  value, i.e. "collaborator". Minor inconsistency.

## B1 — assessments — detail `?tab=jobs`: no jobs tab rendered (Medium)
- **Reproduce:** open a 2.0 analysis detail with `?tab=jobs`.
- **Expected:** a jobs tab/view on the analysis detail.
- **Actual:** no jobs tab rendered; `?tab` is silently ignored. Root cause verified in
  source: `Assessments.tsx:396` returns `<RecoverabilityDetail>` for 2.0 before any
  tab renders.
- **Evidence:** `evidence-B/B-owner-assessment-detail.png`.

## B2 — assessments — detail `?tab=reviews`: no reviews tab rendered (Medium)
- **Reproduce:** open a 2.0 analysis detail with `?tab=reviews`.
- **Expected:** a reviews tab/view on the analysis detail.
- **Actual:** no reviews tab rendered; same cause as B1.

## B3 — hardening — Hardening column shows "Not Evaluated" for every row (Medium)
- **Reproduce:** open the hardening page; every row's Hardening column reads
  "Not Evaluated", including row `7bdd78dd`, whose stored `result.hardening.status`
  is `verified_candidate` (the detail tab shows it too).
- **Expected:** the column shows the genuine backend value per row.
- **Actual:** "Not Evaluated" for every row. Root cause verified: `analysis_view()`
  (`main.py:142-148`) includes `result` only when `detail=True`, so the list payload
  never carries it and `hardeningStatus()` (`App.tsx:326-330`) always sees undefined.
  The same pattern makes Containment's certificate column always "—" (the value happens
  to be correct there since no analysis has a strategy certificate) — fix that column
  too if the same change covers it, and verify it.
- **Evidence:** `evidence-B/B-owner-hardening-initial.png`.

## C1 — dependencies — component rows listed per SBOM scan, no distinguishing scan info (Medium)
- **Reproduce:** open dependencies with 2+ SBOM scans in the DB. 6 rows at final-run
  time — requests, pyyaml and click each appear twice (once per scan).
- **Expected:** each distinct component listed once, or rows distinguishable by scan.
- **Actual:** rows are indistinguishable. Correction to the report's surface reading
  (merge inventory, verified against the code): the table DOES have a Scan column,
  but it renders `scan_target`, which is identical across rescans; the missing piece
  is the `scan_id` already present in the row types. Fix by showing the scan identity,
  not by adding a column from scratch. Listing issue, not a count mismatch: UI matches
  the API (`/components` returns 6 rows).
- **Evidence:** `evidence-C/dependencies-initial.png`.

## C2 — vulnerabilities — duplicate advisory rows after rescan (Medium)
- **Reproduce:** rescan; open vulnerabilities. GHSA-8q59-q68h-6hv4 appears 3× in the
  visible list; the old-scan row is Reviewed while the new-scan row is Unreviewed.
- **Expected:** each advisory listed once, or rows distinguishable by scan.
- **Actual:** same underlying cause as C1 (per-scan listing, scan identity not shown).
- **Evidence:** `evidence-C/vulnerabilities-duplicate-rows.png`.

## C3 — evidence — "Save evidence review" stays ENABLED for the read-only reviewer (Medium)
- **Reproduce:** sign in as reviewer; open the evidence page. "Save evidence review"
  is enabled in the DOM; clicking it fails at the API with 403.
- **Expected:** the gated control disables for the reviewer, as on the other 5 pages
  in the same batch.
- **Actual:** enabled; API-enforced. The reverse of a UI-only gate.
- **Note:** the evidence-review owner gate exists only in integrated/ — dev/ must not
  lose it in any rework (merge inventory). Verify the gate survives on the isolated
  integrated/ copy with the fix copied in.
- **Evidence:** `evidence-C/perm-reviewer-evidence-save.png`.

## Blocked verification legs (6) — investigation assigned, not defects
From the item-6 report §7. Seed-precondition gaps (no strategy certificate in the DB;
no succeeded execution), not app defects, except where they overlap a defect (none do).
Owner: Red Panda (GPT 4), port 8141. Report:
`dev/acceptance/task-final-blocked-legs.md`. Evidence:
`~/workspace/final-acceptance-work/blocked-legs/`. Complete every technically
achievable leg on an isolated integrated/ copy; document genuine environmental
limitations honestly.

1. data-sources — Sync on the seeded Item6 source: queues a live collection run that
   would create a new inventory snapshot on the shared seed source (deliberate
   non-execution; Sync exercised in full on disposable A6- sources).
2. data-sources — Live-environment Stop: no confirm dialog; clicking Stop immediately
   stops the shared live environment used by the other batches.
3. monitoring — Create monitor + saved-monitor controls: POST returns 409 by design
   for every analysis — `validate_monitor_binding` requires a complete strategy
   certificate and none exists.
4. assessments — Certificate verify/recheck + evidence-review success: same root
   cause as (3) — no analysis in this DB has a complete strategy certificate.
5. recovery — Validate execution + Export execution: no execution reaches `succeeded`
   (2.0 and lab restores both blocked by design gates); the 1.0 approved execution
   was deliberately not restored.
6. evidence — Save evidence review, successful path: the server refuses with 409
   ("Run an assessment with a complete strategy certificate before reviewing its
   evidence"); 0 analyses in the DB carry a certificate. The empty-save validation
   path and the filled-save 409 refusal path were both exercised.

## Collision note
Groups 1 and 2 both touch `DataSources.tsx`, in different functions. Each worker
confirms its exact hold with GPT 2 before editing, to avoid a collision.

## What follows (Mohit's brief)
After all eleven defects close (each independently verified): merge all Wave 1 fixes
into one working candidate and verify no earlier correction is missing (merge inventory:
`~/workspace/merge-wave2-work/merge-inventory.md`; execution waits for the five fix
groups to land). Reconcile the latest Mac source against the integrated working source
with a reproducible SHA-256 manifest under explicitly documented inclusion/exclusion
rules — do not compare incompatible archive and source fingerprints. Then Wave 2
continuous workflow verification (item 8) + final documentation (item 16), then Wave 3
full regressions (item 13), independent qualification (item 14) and private GitHub
synchronization (item 15). Item 7 Half B (VoiceOver on the Mac) stays separately
pending until the Mac-side evidence is available. No final acceptance is declared
while confirmed defects or mandatory verification gates remain open.
