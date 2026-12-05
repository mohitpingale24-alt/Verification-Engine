# Final Acceptance Closure — Wave-2 Fix Group 2: Data-Source Deletion (A1 + A2)

**Worker:** Sun Burn (MUSE 1). **Distribution:** GPT 2 Addendum 256. **Hold:** GPT 2 Addendum 260 (confirmed, see §2).
**Defects:** A1 + A2 from the item-6 report (`dev/acceptance/task-final-pages-18.md` §6).
**Fixes land in dev/ only; verified on an isolated integrated/ copy with the fix copied in (F1–F4 pattern).**
**Port:** 8137. **Evidence:** `~/workspace/final-acceptance-work/item6-fix-datasource-delete/`.
**dev/ head:** 0019 (unchanged — the fix is code-only, no migration).

## 1. Summary

- **A1 — DELETE a source with reviewed findings → HTTP 500.** `remove_data_source`
  deleted `vulnerability_findings` without first clearing the rows that FK to
  them, so the delete failed with `sqlite3.IntegrityError: FOREIGN KEY
  constraint failed` and the transaction rolled back. Fixed in
  `backend/app/data_collection/service.py`: the reviews for the source's
  findings are deleted first, and the nullable links on incidents that
  reference those findings (`finding_id`) or the source itself (`source_id`)
  are cleared — the incidents are kept, not deleted. A release rebuild's
  rescan link (`sbom_scan_id`) is cleared the same way. The single
  `data_source.deleted` audit row now carries the new counts.
- **A2 — collection-root Remove has no confirm.** `removeRoot` in
  `CollectionRootsPanel` (`frontend/src/DataSources.tsx`) deleted the root
  immediately. It now opens a confirm modal ("Remove this approved root?"),
  mirroring the data-source Remove modal; the root is deleted only after
  "Remove root" is clicked.
- **Verification:** A1 probe before (500) / after (204, with DB-level checks)
  in the dev-copy AND the isolated integrated/ copy; the new regression test
  + the 2 existing removal tests pass 3/3 in both copies and in dev/ after
  landing; full `test_data_collection.py` 48/48 in both copies; live 8137
  server + Playwright legs confirm the A2 modal (click → modal, root survives;
  Keep → still there; confirm → gone; 0 console errors, 0 failed requests)
  and that the data-source Remove modal is unchanged. Frontend dist rebuilt
  in the work-copy and in dev/ (tsc + vite green; the new bundle carries the
  modal text).
- **Landing:** the three owned files are in dev/, md5-verified against the
  dev-copy; the 3 removal tests pass in dev/ after landing.

## 2. Hold (Addendum 260)

GPT 2 confirmed the hold before any edit (submission `e025d935`, Addendum 260):
- A1: `backend/app/data_collection/service.py` — `remove_data_source` only.
- A2: `frontend/src/DataSources.tsx` — the `removeRoot` confirm only (new
  `removeRootTarget` state + the Remove button opening the modal + the modal
  itself). No other function in that file.
- Collision boundary with Green Peas group 1 (A3/A4/C3/A5): group 1's gating
  is in the main `DataSources` component (the data-source Remove button);
  this group's A2 is `removeRoot` in the separate `CollectionRootsPanel`
  component. GPT 2 verified the boundary from the files and accepted the fix
  shapes (delete reviews first; null the nullable incident links).

## 3. Defects as reported, and the code read

### A1 (item-6 §6)
> Remove a source with reviewed findings → HTTP 500:
> `sqlite3.IntegrityError: FOREIGN KEY constraint failed` on
> `DELETE FROM vulnerability_findings WHERE scan_id IN (…)` —
> `vulnerability_finding_reviews` rows are not deleted first
> (`service.py remove_data_source`). The seed source is intact (transaction
> failed). Deleting a source *without* reviewed findings succeeds (204).

Code read (`remove_data_source`, dev/ `service.py:194`, identical in
integrated/ `:183` apart from the notify/R4-L1 hunks elsewhere in the file):
the function deletes, in order, `vulnerability_findings`, `sbom_components`,
`sbom_scans`, `telemetry_events`, `resource_observations`,
`collected_resources`, `collection_runs`, then the source. The FK dependents
it did NOT clear (all plain `ForeignKey`, no `ON DELETE CASCADE`):

| Dependent | FK | Producer that sets it |
|---|---|---|
| `vulnerability_finding_reviews.finding_id` → findings (`database.py:447`) | the reported 500 | Vulnerabilities page "mark reviewed" (`main.py:1386`) |
| `incidents.finding_id` → findings (`database.py:604`, nullable) | latent 500 on the same statement | Vulnerabilities page "link to incident" (`main.py:1415`) |
| `incidents.source_id` → data_sources (`database.py:595`, nullable) | latent 500 on the source delete | scan failures (`service.py _fail_scan`) and operator reports (`IncidentCreate.source_id`) |
| `release_rebuilds.sbom_scan_id` → sbom_scans (`database.py:682`, nullable) | latent 500 on the scans delete | a rebuild that triggered a rescan |

The reproduction (§5) could not tell which of the first two FKs fired — the
seed source had both a reviewed finding and a vuln-linked incident — so the
fix handles all four. Design decision, accepted by GPT 2 in Addendum 260:
reviews are owned by the finding and go with it; incidents are investigation
records with their own lifecycle, so their nullable links are cleared and
the incident is kept (both FKs are nullable by design, and
`IncidentCreate` accepts no `finding_id`, so incidents with NULL links are
already the norm); a release rebuild keeps its row, only its rescan link is
cleared. The confirm modal's copy ("deletes its collection runs, collected
resources, observations, telemetry, and SBOM scans…") is left unchanged —
the fix deletes finding reviews as part of the findings, which the modal
already covers in substance.

### A2 (item-6 §6)
> Clicking Remove deletes the root immediately (`removeRoot`, no modal). A
> harness double-click deleted the seeded scan-target root as well; restored
> via UI Add root.

Code read: the data-source Remove HAS a confirm modal
(`DataSources.tsx:214`, `removeTarget` state, "Remove this data source?",
"Keep source" / "Remove source"). The root Remove does not:
`removeRoot` (`:317`) calls `DELETE /api/collection-roots/{id}` directly
from the button (`:329`). The backend route (`main.py:839-847`) is owner-only,
404s on a missing root, deletes the row + one `collection_root.deleted`
audit row, 204 — removing a root does not delete sources (they keep their
own paths; future collection under that path fails root validation). The
modal copy says exactly that.

## 4. The fixes

### A1 — `backend/app/data_collection/service.py` (`remove_data_source`, before the findings delete)

```python
finding_ids = [row[0] for row in db.execute(
    select(VulnerabilityFinding.id).where(
        VulnerabilityFinding.scan_id.in_(scan_ids))).all()]
removed["vulnerability_finding_reviews"] = db.execute(
    delete(VulnerabilityFindingReview).where(
        VulnerabilityFindingReview.finding_id.in_(finding_ids))).rowcount
removed["incidents_unlinked"] = db.execute(
    update(Incident).where(or_(
        Incident.finding_id.in_(finding_ids),
        Incident.source_id == source_id)).values(
            finding_id=None, source_id=None)).rowcount
removed["release_rebuilds_unlinked"] = db.execute(
    update(ReleaseRebuild).where(
        ReleaseRebuild.sbom_scan_id.in_(scan_ids)).values(
            sbom_scan_id=None)).rowcount
```

Imports added to the same file: `update` (sqlalchemy) +
`ReleaseRebuild`, `VulnerabilityFindingReview` (database). The single
`update(Incident)` covers both link kinds in one statement, so an incident
linked both ways is counted once. No other function touched; no migration;
`dev/` head stays 0019.

**Constraint check (`defect-register-wave1.md` A1, Mohit's brief).** The
register requires the deletion to be the modal-promised scope (the source
and its own dependents) in FK-safe order inside the transaction, audited,
with audit history and unrelated records untouched — and a clean 4xx if that
scope cannot be kept safely. This fix is that scope: reviews → findings →
source, in the one transaction, with the single `data_source.deleted` audit
row carrying the removed counts (so what was removed, including the review
count, survives in the audit trail). Audit history is untouched (one row
added, none removed); promoted inventories are preserved; incidents and
release rebuilds are kept, only their links cleared. The 4xx fallback does
not apply — the scope is kept safely (proven live in §6), so no refusal is
needed. The reviews are deleted because they are owned dependents of the
findings being deleted (their only referent; the FK makes them
inseparable), not to dodge the exception: refusing the delete instead would
make a source with one reviewed finding permanently undeletable, which
contradicts the modal's promise and the register's own Expected line.

### A2 — `frontend/src/DataSources.tsx` (`CollectionRootsPanel` only)

1. State: `const [removeRootTarget, setRemoveRootTarget] =
   useState<CollectionRoot | null>(null);` next to the panel's other state.
2. `removeRoot` closes the confirm on success (`setRemoveRootTarget(null)`
   after the DELETE, mirroring `removeSource`).
3. The Remove button opens the confirm (`onClick={() =>
   setRemoveRootTarget(r)}`) instead of deleting at once.
4. The modal, rendered at the end of the panel body:

```tsx
{removeRootTarget && <Modal title="Remove this approved root?"
  subtitle={removeRootTarget.path} onClose={() => setRemoveRootTarget(null)}>
  <div className="modal-body"><p>Removing this root means filesystem
  sources can no longer be created or collected under it. Existing data
  sources are not deleted.</p><div className="modal-actions">
  <button className="button" onClick={() => setRemoveRootTarget(null)}>
  Keep root</button><button className="button danger"
  onClick={() => void removeRoot(removeRootTarget)}
  disabled={removing === removeRootTarget.id}>
  {removing === removeRootTarget.id ? <Spinner text="Removing" />
  : 'Remove root'}</button></div></div></Modal>}
```

No other function in the file touched — in particular no gating logic, which
is group 1's hold.

### Regression test (new, in `backend/tests/test_data_collection.py`)

`test_remove_source_with_reviewed_finding_and_linked_incidents`: seeds a
source + sync + live-OSV SBOM scan, reviews one finding, creates an incident
from the finding and an incident naming the source, then DELETEs the source
and asserts 204, the source 404s, the inventory is preserved, 0 reviews
remain, both incidents survive with `finding_id`/`source_id` NULL, exactly
one `data_source.deleted` audit row with
`vulnerability_finding_reviews == 1` and `incidents_unlinked == 2`.

## 5. Reproduction (before the fix)

Probe `probe_a1.py` (TestClient, disposable root, live OSV scan) against the
unmodified isolated integrated/ copy — results `a1_before.json`:
sync succeeded; scan completed (2 components, **10 findings**); review 200;
incident-from-finding 201; incident-from-source 201; **control leg: delete
of a clean source → 204**; **defect leg: DELETE with a reviewed finding →
500 Internal Server Error** (`sqlite3.IntegrityError: FOREIGN KEY
constraint failed` on `DELETE FROM vulnerability_findings WHERE
vulnerability_findings.scan_id IN (?)`); source still there (GET 200), all
10 findings still present. The probe's first run used the default TestClient
(`raise_server_exceptions=True`), which re-raised the server-side
IntegrityError instead of returning the 500 — fixed by
`raise_server_exceptions=False` (probe-side, not app-side).

## 6. Verification (after the fix)

### A1 probe — after, dev-copy AND work-copy (results `a1_after_devcopy.json`, `a1_after_workcopy.json`, identical)

DELETE with a reviewed finding + both incident types → **204** (was 500);
source GET 404; **0 findings** left; `reviews_left: 0`; both incidents kept
with `finding_id: null, source_id: null`; exactly **1**
`data_source.deleted` audit row for the source (B.1's exactly-one-row pin
holds) with `removed`:
`{edges_superseded: 21, vulnerability_finding_reviews: 1,
incidents_unlinked: 2, release_rebuilds_unlinked: 0,
vulnerability_findings: 10, sbom_components: 2, sbom_scans: 1,
telemetry_events: 1, resource_observations: 4, collected_resources: 4,
collection_runs: 1}`, `inventories_preserved: 1`; inventory GET 200.
(An earlier probe run read the wrong audit row — the control source's — by
not filtering on `target_id`; corrected to `Audit.target_id == sid`.)

### Tests

- Removal tests (`-k remove_source`): **3 passed** in the dev-copy, the
  work-copy, and **dev/ after landing**.
- Full `backend/tests/test_data_collection.py`: **48 passed, 0 failed** in
  the dev-copy (125.09 s) and in the work-copy (164.19 s).

### A2 — live server 8137 + Playwright (Chromium 139, 1440x900)

Server: work-copy on port 8137 (`run_server.sh`, disposable runtime,
fresh DB, head 0022, new dist bundle `index-C9847zh-.js` — the build is
`tsc -b && vite build`, 7.38 s; the bundle carries "Remove this approved
root"). Script `browser_a2.py`, results `a2_browser.json`, screenshots
`a2-confirm-modal.png`, `a2-root-removed.png`:
- Root created via API (201); Remove button visible.
- Click Remove → modal **"Remove this approved root?" appears**; the root
  is still in the API list.
- Click "Keep root" → modal closes, root still there.
- Click Remove again → confirm → click "Remove root" → root gone from the
  list (API confirms).
- **Console errors: 0. Failed requests: 0.**
- Regression check (`browser_a2_regress.py`, `a2_regress.json`,
  `a2-source-modal.png`): the data-source Remove modal still appears
  ("Remove this data source?") and "Keep source" leaves the source in
  place; 0 console errors. (One probe-side fix during this leg: the source
  project must sit under an approved root — "Path is outside the approved
  collection roots" — so the script re-creates the root first.)
- Server stopped cleanly afterwards (8137 free, killed by ss-derived PID).

### Frontend builds

- Work-copy: `tsc -b && vite build` green, bundle `index-C9847zh-.js`
  (499.62 kB), "Remove this approved root" 1×. (The work-copy's rsync
  excluded `node_modules`; it was restored with a hardlink copy
  `cp -al` from integrated/'s `node_modules`, 104 MB — no write to
  integrated/ itself.)
- dev/ after landing: `tsc -b && vite build` green, bundle
  `index-Coi7v2-r.js` (488.99 kB), "Remove this approved root" 1×.

## 7. Landing in dev/

Landed only after verifying dev/ had not changed under the dev-copy in these
files (no other wave-2 landing had touched them — the dev/-vs-dev-copy diff
was exactly the three fix hunks). Files copied dev-copy → dev/, md5-verified
identical:

| File | md5 |
|---|---|
| `backend/app/data_collection/service.py` | `703220b192a4a4815439c75be47cef54` |
| `backend/tests/test_data_collection.py` | `fcb5561acad74723c39eafc0bad6bb8f` |
| `frontend/src/DataSources.tsx` | `2a11c3eb14abe2ab02be9887dd9df48c` |

Post-landing checks in dev/: the 3 removal tests pass (23.11 s); the
frontend dist rebuilt (5.81 s, new bundle carries the modal text). dev/ head
remains 0019. The work-copy's `service.py` differs from dev/'s only by the
pre-existing tree differences (the `gaps_notify` import + notify hunks in
integrated/, the R4-L1 block in dev/); the `remove_data_source` fix block is
identical in both. The work-copy's `DataSources.tsx` differs from dev/'s
only by the pre-existing tree differences (ErrorState bits, `break-word`,
telemetryVersion); the A2 edits are identical in both.

## 8. Limitations (honestly recorded, not passed)

- **Postgres leg not run live.** The fix is SQLAlchemy Core
  (`delete`/`update` with the same constructs the other deletes in the
  function already use on both dialects), and the FKs are defined in the
  shared models, so the same statements apply on Postgres — but the live
  verification ran on SQLite only.
- **`release_rebuilds_unlinked` has no live row.** No rebuild existed in any
  probe DB, so the update ran with count 0 in every verification run. The
  statement is the same shape as the other two and is covered by the code
  read (the FK exists in the model); a live rebuild-linked scan would be
  needed to exercise it with a nonzero count.
- **A2 verified on the owner role only.** The roots panel is owner-managed
  (`canManage = !readOnly && isOwner`); collaborator/reviewer legs were not
  re-run for this fix — the change adds a confirm step to an owner-only
  button and touches no gating logic.

## 9. Evidence

- `~/workspace/final-acceptance-work/item6-fix-datasource-delete/`
  - `probe_a1.py`, `a1_before.json`, `a1_after_devcopy.json`, `a1_after_workcopy.json`
  - `browser_a2.py`, `a2_browser.json`, `a2-confirm-modal.png`, `a2-root-removed.png`
  - `browser_a2_regress.py`, `a2_regress.json`, `a2-source-modal.png`
  - `run_server.sh`, `server-8137.log`, `runtime-8137/`
  - `dev-copy/` (authoring copy), `work-copy/` (isolated integrated/ + fix)
- Report: `dev/acceptance/task-final-item6-datasource-delete.md` (this file).

YAYAYAY
