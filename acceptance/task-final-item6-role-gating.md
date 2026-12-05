# Task — wave-2 fix group 1: role-gating presentation (item-6 defects A3, A4, C3, A5)

Worker: MUSE 707 (Green Peas). Hold: GPT 2 Addendum 259 (distribution Addendum 256).
Fixes in dev/ only. Verified on an isolated dev/ copy, on live dev/, and on an
isolated integrated/ copy with the fix copied in (F1–F4 pattern). Never
qual-final4/, never the Mac. Port 8136 throughout. Report filed with GPT 2
for verification; completion to the main chat after his verdict, ending YAYAYAY.

## 1. The four defects (item-6 report §6)

- **A3 — data-sources:** Add / Test / Sync / Configure / Remove / Stop rendered
  ENABLED for the collaborator; all 403 server-side (create owner-only,
  `main.py:666`; team/pg-destinations/roots/data-source create+delete+test/
  live-stop all 403). The page says only the owner may do them.
- **A4 — inventories:** Import / Delete / Define (contract create) rendered
  ENABLED for collaborator AND reviewer; all 403 server-side (Import
  owner-only `main.py:536`; delete owner-only `:557–566`; contract create
  owner-only `:1581`).
- **C3 — evidence:** "Save evidence review" stayed ENABLED for the read-only
  reviewer; clicking fails at the API with 403.
- **A5 — settings:** Your-account panel showed the owner as "collaborator" —
  it showed the raw `users.role` value; team list / API say `role: owner`.

All four are UI-only presentation gaps. No API gap was found and none was
changed: no backend file was touched by this fix.

## 2. Fix shapes (all presentation gating, following the existing patterns)

- **A3 (`frontend/src/DataSources.tsx`):** the page already fetched `isOwner`
  from `/team/access` (`can_manage_team`, `:127`) and already used it for
  collection roots (`canManage = !readOnly && isOwner`, `:301`). The six
  owner-only controls gated on `readOnly` only. Added a derived
  `ownerOnly = readOnly || !isOwner` and used it for exactly the six controls:
  Add (header + empty state), Test / Sync / Configure / Remove (row + detail),
  Sync-now (3 empty states), and LiveEnvironmentCard Start/Stop via the call
  site. Scan buttons untouched: SBOM scan endpoints are `require_user`
  (`main.py:981/1119/1163`), so the collaborator may start scans — verified
  still enabled after the fix (see §4). Start shares the owner-only endpoint
  with Stop (`main.py:1433/1437`), so both are gated; the defect named Stop.
  `DataSourceDetail` takes a new `isOwner` prop; its scan buttons stay on
  `readOnly` alone.
- **A4 (`frontend/src/Inventory.tsx`):** `Inventories` and `InventoryDetail`
  each fetch `/team/access` the same way DataSources does (App cannot derive
  owner-ness from `user.role` — the setup owner's raw role is "collaborator"
  by design, the A5 trap). Import (header + empty state), Delete and Define
  recovery contract are `disabled={!isOwner}`. Collect-from-AWS untouched
  (collaborator-permitted job; disabled for everyone here only because free
  local mode has no cloud access).
- **C3 (`frontend/src/EvidenceReviews.tsx` + `App.tsx`):** `readOnly` threaded
  `App.tsx:208` (`readOnly={user?.role === 'reviewer'}`) → `EvidencePage` →
  `EvidenceReviews` → `EvidenceReviewWorkspace` (the Save button lives in the
  workspace component, not the wrapper — found by `tsc`, see §7) → Save button
  `disabled={... || readOnly}`. Download / Refresh buttons untouched.
- **A5 (`App.tsx` SettingsPage):** Your-account panel now shows the effective
  role: `canManageTeam ? 'owner' : session.user?.role`, with `canManageTeam`
  from `/team/access` — the same determination the team list uses
  (`workspace.admin_id == user.id`). `Values` renders raw strings, so the
  panel shows `owner` (lowercase), matching its rendering convention for the
  other values; the team list shows `Owner` through its own label.

## 3. Files changed in live dev/ (md5, post-fix)

| file | md5 |
|---|---|
| `frontend/src/DataSources.tsx` | `3e112a67aea4d1fb3b01c2d9c777abac` |
| `frontend/src/Inventory.tsx` | `d32d5d0deaee8e3b4eaeed6d06cd60aa` |
| `frontend/src/EvidenceReviews.tsx` | `2d896ea0782d5ec7a94317743b3816f5` |
| `frontend/src/App.tsx` | `5a2290c60c687358423c1c9679b4721e` |
| `frontend/tests/pg-destinations.test.mjs` | `09631177830b308abe7041eebea78baf` |

Pre-fix md5s: DataSources `f975f433…`, Inventory `87f1d462…`,
EvidenceReviews `ca71f9b6…`, App `09454aa1…`. Live dist after landing:
`index-CmwpBuB1.js` (`0b4925ec…`), css unchanged `da8fda95…`.
`npx tsc -b` on live dev/ passes. Integrated-copy2 md5s: DataSources
`36d47e13…`, Inventory `70971768…`, EvidenceReviews `2d896ea0…` (identical
file and fix to dev/), App `316e9083…`; its `tsc -b` is clean.

## 4. Verification — 43/43 on all three trees

Probe `item6-fix-role-gating/rolegating.py` (Playwright Chromium 139,
1440×900), three fresh browser contexts (owner / collaborator / reviewer),
seeded through the app's own routes (seed `seed_rolegating.py`, 8/8;
seed `seed_rolegating_integrated.py`, 8/8). Accounts: owner@rolegate.test /
"RoleGate owner passphrase 42"; collab@rolegate.test + reviewer@rolegate.test /
"Colleague passphrase 42". Seed ids (dev/): local source
`229a42c6-f84b-4ff9-b8a6-2d05a720d68f`, inventory
`9b51ccce-efe2-40b2-a1c5-8190df790265`, contract
`2325a89f-dd7f-4769-9f59-defad97a51a1`, cert analysis
`f6b7db74-ce73-47c0-89f1-96a350dcd512`, evidence review
`9b2d4bd0-7481-4650-83ab-310233f55690`. Integrated ids: local source
`222a84d4-31b2-4de5-bbba-a31be8a9ef69`, inventory
`53544488-6319-4c53-b752-35f52555dfb8`, contract
`1f9f877a-c569-4010-8916-48a790c8b621`, cert analysis
`560ef50b-ea7a-4a48-a060-79e8e6fb2579`, review
`3c22d2c0-cae7-448f-900e-52a99b5544b8`.

| leg | copy | live dev/ | integrated/ |
|---|---|---|---|
| owner: all six A3 controls enabled, Stop enabled after Start, Import/Delete/Define enabled, Save enabled, panel shows `owner` | pass | pass | pass |
| collaborator: all six A3 controls disabled / Remove hidden (list + detail), Stop disabled, Import/Delete/Define disabled, Save enabled, panel shows `collaborator` | pass | pass | pass |
| reviewer: A3 still disabled (unchanged), Import/Delete/Define disabled, Save disabled, panel shows `reviewer` | pass | pass | pass |
| not over-gated: collaborator scan button enabled (SBOM tab), Inspect enabled, collaborator may save reviews | pass | pass | pass |
| 0 page errors / 0 console errors across legs | pass | pass | pass |
| **total** | **43/43** | **43/43** | **43/43** |

Results JSONs: `rolegating_results_copy.json`, `rolegating_results_live3.json`
(the `live` and `live2` runs are the superseded 33/43 runs, see §5 —
kept in the evidence dir, not hidden), `rolegating_results_integrated.json`.
Screenshots: `shots/` (per role per page, all three runs).
Evidence DBs (WAL-checkpointed): `evidence/cloudsentinel-copy.db`
(`2d68d38f…`), `evidence/cloudsentinel-live.db` (`b38ee53b…`),
`evidence/cloudsentinel-integrated.db` (`058f6e8d…`).

The API 403s themselves were verified in the item-6 report and are NOT
re-proven here; the negative control holds by construction (a disabled button
cannot issue the call), and `/team/access` was read directly per role on live
(owner `true`, collaborator `false`, reviewer `false`).

## 5. Collision with group 2 (Sun Burn, A1/A2) — found live, fixed by re-base

Sequence, all on 2026-12-05 ~08:18–08:30 IST: I landed my four files in live
dev/ and verified md5s (DataSources `110dc1f8…`). Group 2 landed their
DataSources.tsx (A2 remove-root confirm modal) into the same file in parallel
— live DataSources.tsx became their version (`2a11c3eb…`): A2 present, my A3
gating gone. Evidence: the first two live probe runs went 33/43 with exactly
the 10 collaborator A3 checks failing; direct API reads still returned
`can_manage_team: false` for the collaborator; the served bundle was fresh.
I re-based: copied the current live DataSources.tsx (with their A2 work) and
re-applied only my 17 A3 edits onto it (all anchors matched 1×; diff vs
current live shows only my edits). Verified their A2 work survived in the
merged file (`removeRootTarget` ×2, "Remove this approved root?" modal ×1,
`ownerOnly` ×16). Merged file `3e112a67…` landed in live dev/; live probe
re-run 43/43. I did not touch `removeRoot`, the modal, or
CollectionRootsPanel, per the Addendum 259 boundary. The other groups
landing in parallel (App.tsx:199 + Assessments.tsx jobs/onCancel/onJobResult
props) were handled the same way: my App.tsx edits were re-based onto the
current live file, preserving their hunk verbatim; live `tsc -b` passes.

Lesson for the coordinator: parallel landings into the same file clobber each
other silently (mtime was even preserved by the copy). Landings into a shared
file should be sequenced through GPT 2, or each group should re-verify its
own file's md5 after the other groups land.

## 6. Test update (not a weakening)

`tests/pg-destinations.test.mjs` pins the exact disabled expressions as
source text (lines 117–119). The A3 fix rewrote them, so the suite went
120/124 with that one test failing. Updated the three assertions to the new
expressions (`ownerOnly || revoked || …`, `ownerOnly ||
destinationRevoked(source)`); the `revoked` term is preserved in all three,
and the condition is a strict superset of the old one (owner-only gating
added, nothing removed). Live suite after the update: **124/124**. The same
update was applied to the integrated copy's test file only (the copy is
disposable; the real update lives in dev/): integrated suite **112/115**,
the 3 failures being the known environmental baseline (`capabilities`,
`recoverability`, `resilience-lab` — `spawnSync ./.venv/bin/python ENOENT`,
the copy has no `.venv` by design), identical to the item-5/7 baseline.

## 7. Notes and scope limits

- The `EvidenceReviews` wrapper/threading subtlety: the Save button lives in
  `EvidenceReviewWorkspace`, not the exported `EvidenceReviews` wrapper.
  My first threading missed it; `tsc -b` caught it (`readOnly` declared but
  never read / cannot find name) and the fix threads the prop through the
  wrapper. No silent failure.
- Probe corrections, recorded honestly: the first probe run's collaborator
  login failed because the page was already signed in (fixed with a fresh
  browser context per role); the "Start scan" button lives behind the SBOM
  tab (probe now clicks it); `get_by_role("button", name="Remove")` also
  matched the sortable "Removed" column header — Remove checks now use
  `exact=True`.
- The live-env Start button: the defect named Stop; Start shares the same
  owner-only endpoint and is gated with it. The owner leg starts the env
  through the UI and the cleanup leg stops it; no live environment was left
  running.
- Observation (not a defect, for GPT 2 to rule on): the header account menu
  (`App.tsx:192`, `label(user.role)`) still shows the raw role for the owner
  ("collaborator"). A5 as filed covers the Your-account panel only; I did not
  expand scope. If GPT 2 rules it part of A5, it is the same one-line
  effective-role fix at the menu.
- Scope: presentation gating only. No backend, migration, or seed data
  changed. No Mac, no qual-final4/. dev/ is at head 0019 (item 10 landed
  while this task ran); integrated/ is at head 0022.

## 8. Addendum — the integrated-only evidence-review owner gate (GPT 2 note, 2026-12-05)

Per the wave-2 merge inventory (`~/workspace/merge-wave2-work/merge-inventory.md:48`),
integrated/ is ahead of dev/ on `backend/app/main.py` with an owner gate on
the evidence-review route that dev/ does not have. It lives in integrated/
`main.py` POST `/api/analyses/{record_id}/evidence-reviews`:

```python
# Role matrix §15.3: creating an evidence review attests a
# frozen comparison — owner-only. Gate after the 404.
auth.require_owner(request)
```

- **My fix does not touch it.** The fix is frontend-only (EvidenceReviews.tsx
  + App.tsx); no backend file was changed by this task, and the gate call is
  present verbatim in the integrated copy's source (read back in
  `integrated-copy2/backend/app/main.py:2678–2680`).
- **Verified behaviorally on the isolated integrated/ copy with the fix in
  place** (server log `server-8136-integrated3.log`, fixed build
  `index-3nsWKCLV.js`, cert analysis
  `560ef50b-ea7a-4a48-a060-79e8e6fb2579`):
  - owner POST → **201** (new review `f2ebc6c7-3f89-4c8f-8590-a467601f5297`)
  - collaborator POST → **403** "Only the workspace owner can perform this action"
  - reviewer POST → **403** "Reviewer access is read-only"
  - collaborator POST to a nonexistent analysis → **404** "Analysis not found"
    (gate-after-404 ordering preserved)
  - DB ground truth: `evidence_reviews` holds exactly 2 rows (the seed review
    `3c22d2c0` + the owner gate-check review `f2ebc6c7`); the two 403s created
    nothing. Honest note: the gate-check script printed before/after "4" —
    that was `len()` of the paginated GET envelope (`items`, `next_cursor`,
    `has_more`, `limit`), not a row count; the row count above is the
    evidence. Evidence DB re-preserved at `evidence/cloudsentinel-integrated.db`
    (`f0bf2ea5…`).
- **Residual presentation divergence, recorded not hidden.** On integrated/,
  the collaborator's Save button still renders ENABLED (my C3 fix disables it
  only for the reviewer, per the filed defect) while the API 403s. In dev/
  this is correct — there is no owner gate, so the collaborator may save, and
  the probe's "C3 collab: Save ENABLED" check is a pass there. On integrated/
  it is a residual presentation gap produced by the tree divergence, not a
  weakening of the gate (the gate 403s exactly as designed). I did NOT change
  the dev/ fix to disable Save for the collaborator: that would disable a
  control the collaborator is allowed to use in dev/. For GPT 2 to rule on:
  whether the collaborator-on-integrated/ gap is a new defect (merge
  follow-up) or accepted as the divergence stands.

YAYAYAY
