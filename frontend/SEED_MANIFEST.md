# CloudSentinel-X frontend — seed manifest

- **Source (read-only):** `/Users/mohit/College/ERI/frontend` on Mac device `bf8a046c-fc9f-40d7-1cc1-81a829cf20ae` ("Mohit's MacBook Air")
- **Seeded to:** `~/workspace/eri_redesign/frontend/` (relative paths preserved: `src/...`, `tests/...`, config files at frontend root)
- **Seeded:** 2026-11-29 ~13:22–13:35 IST (07:52–08:05 UTC) via `files.upload` per file, then `mv` into place
- **Method:** verbatim copy, no edits. `node_modules/` and `dist/` deliberately NOT copied.
- **Result: 44 files, 464,357 bytes total.** Every copied size matches the Mac size exactly (verified with `wc -c` on the VM).
- **Mid-sync re-check:** after the pull, `src/` and `tests/` were re-listed on the Mac (modified_desc). All 2026-11-29 mtimes/sizes were unchanged — **no file changed during the pull**.
- **Note:** the Mac `frontend/dist/` was modified 2026-11-29T07:37:56Z (a rebuild by the other sync agent) and `tsconfig.tsbuildinfo` (619 bytes, modified 2026-11-29T07:37:55Z) also exists on the Mac. Neither was in scope and neither was copied.

## Flags

- `⚑ 2026-11-29` = file created or modified on 2026-11-29 during the active sync — mid-sync risk; treat as the freshest, least-settled content. 6 files flagged.
- All other files are pre-2026-11-29 and stable.

## src/ — 25 files, 322,114 bytes

| File | Mac path | Mac size (bytes) | Mac modified_at | VM destination | Copied size (bytes) | Flag |
|---|---|---|---|---|---|---|
| api.ts | /Users/mohit/College/ERI/frontend/src/api.ts | 3272 | 2026-10-13T12:38:46Z | frontend/src/api.ts | 3272 | |
| App.tsx | /Users/mohit/College/ERI/frontend/src/App.tsx | 27170 | 2026-11-29T07:32:54Z | frontend/src/App.tsx | 27170 | ⚑ 2026-11-29 |
| Assessments.tsx | /Users/mohit/College/ERI/frontend/src/Assessments.tsx | 52212 | 2026-11-22T09:02:10Z | frontend/src/Assessments.tsx | 52212 | |
| Auth.tsx | /Users/mohit/College/ERI/frontend/src/Auth.tsx | 3393 | 2026-10-11T06:07:52Z | frontend/src/Auth.tsx | 3393 | |
| capabilities.ts | /Users/mohit/College/ERI/frontend/src/capabilities.ts | 10309 | 2026-11-03T11:48:41Z | frontend/src/capabilities.ts | 10309 | |
| components.tsx | /Users/mohit/College/ERI/frontend/src/components.tsx | 6378 | 2026-10-11T06:07:52Z | frontend/src/components.tsx | 6378 | |
| ContractReadiness.tsx | /Users/mohit/College/ERI/frontend/src/ContractReadiness.tsx | 12519 | 2026-10-25T08:27:08Z | frontend/src/ContractReadiness.tsx | 12519 | |
| Contracts.tsx | /Users/mohit/College/ERI/frontend/src/Contracts.tsx | 28934 | 2026-10-25T08:22:37Z | frontend/src/Contracts.tsx | 28934 | |
| EvidenceMonitoring.tsx | /Users/mohit/College/ERI/frontend/src/EvidenceMonitoring.tsx | 23014 | 2026-10-19T08:51:45Z | frontend/src/EvidenceMonitoring.tsx | 23014 | |
| EvidenceReviews.tsx | /Users/mohit/College/ERI/frontend/src/EvidenceReviews.tsx | 10074 | 2026-10-17T09:13:50Z | frontend/src/EvidenceReviews.tsx | 10074 | |
| Inventory.tsx | /Users/mohit/College/ERI/frontend/src/Inventory.tsx | 23385 | 2026-10-25T08:08:03Z | frontend/src/Inventory.tsx | 23385 | |
| InventoryImport.tsx | /Users/mohit/College/ERI/frontend/src/InventoryImport.tsx | 11280 | 2026-10-25T08:08:03Z | frontend/src/InventoryImport.tsx | 11280 | |
| main.tsx | /Users/mohit/College/ERI/frontend/src/main.tsx | 225 | 2026-10-11T05:52:00Z | frontend/src/main.tsx | 225 | |
| ModelChanges.tsx | /Users/mohit/College/ERI/frontend/src/ModelChanges.tsx | 3745 | 2026-11-03T11:45:37Z | frontend/src/ModelChanges.tsx | 3745 | |
| ModelEditor.tsx | /Users/mohit/College/ERI/frontend/src/ModelEditor.tsx | 4082 | 2026-11-03T11:43:36Z | frontend/src/ModelEditor.tsx | 4082 | |
| pagination.tsx | /Users/mohit/College/ERI/frontend/src/pagination.tsx | 3777 | 2026-10-23T06:16:54Z | frontend/src/pagination.tsx | 3777 | |
| PasswordSettings.tsx | /Users/mohit/College/ERI/frontend/src/PasswordSettings.tsx | 1286 | 2026-10-20T12:05:51Z | frontend/src/PasswordSettings.tsx | 1286 | |
| PolicyExplorer.tsx | /Users/mohit/College/ERI/frontend/src/PolicyExplorer.tsx | 16202 | 2026-10-25T08:17:13Z | frontend/src/PolicyExplorer.tsx | 16202 | |
| PolicyRecheck.tsx | /Users/mohit/College/ERI/frontend/src/PolicyRecheck.tsx | 6674 | 2026-11-03T11:45:37Z | frontend/src/PolicyRecheck.tsx | 6674 | |
| RecheckEvidence.tsx | /Users/mohit/College/ERI/frontend/src/RecheckEvidence.tsx | 2617 | 2026-11-03T11:45:10Z | frontend/src/RecheckEvidence.tsx | 2617 | |
| Recoverability.tsx | /Users/mohit/College/ERI/frontend/src/Recoverability.tsx | 12064 | 2026-11-29T07:23:03Z | frontend/src/Recoverability.tsx | 12064 | ⚑ 2026-11-29 |
| ResilienceLab.tsx | /Users/mohit/College/ERI/frontend/src/ResilienceLab.tsx | 8484 | 2026-11-29T07:37:48Z (created 2026-11-29T07:32:54Z) | frontend/src/ResilienceLab.tsx | 8484 | ⚑ 2026-11-29 |
| styles.css | /Users/mohit/College/ERI/frontend/src/styles.css | 38724 | 2026-11-04T05:35:01Z | frontend/src/styles.css | 38724 | |
| TeamAccess.tsx | /Users/mohit/College/ERI/frontend/src/TeamAccess.tsx | 4742 | 2026-10-20T12:07:58Z | frontend/src/TeamAccess.tsx | 4742 | |
| types.ts | /Users/mohit/College/ERI/frontend/src/types.ts | 7552 | 2026-11-29T07:33:57Z | frontend/src/types.ts | 7552 | ⚑ 2026-11-29 |

## tests/ — 14 files, 77,566 bytes

| File | Mac path | Mac size (bytes) | Mac modified_at | VM destination | Copied size (bytes) | Flag |
|---|---|---|---|---|---|---|
| capabilities.test.mjs | /Users/mohit/College/ERI/frontend/tests/capabilities.test.mjs | 6659 | 2026-11-03T11:48:57Z | frontend/tests/capabilities.test.mjs | 6659 | |
| certificate.test.mjs | /Users/mohit/College/ERI/frontend/tests/certificate.test.mjs | 7447 | 2026-10-17T08:32:46Z | frontend/tests/certificate.test.mjs | 7447 | |
| collection.test.mjs | /Users/mohit/College/ERI/frontend/tests/collection.test.mjs | 2000 | 2026-10-13T12:40:16Z | frontend/tests/collection.test.mjs | 2000 | |
| contract-readiness.test.mjs | /Users/mohit/College/ERI/frontend/tests/contract-readiness.test.mjs | 9871 | 2026-10-25T08:27:08Z | frontend/tests/contract-readiness.test.mjs | 9871 | |
| evidence-monitoring.test.mjs | /Users/mohit/College/ERI/frontend/tests/evidence-monitoring.test.mjs | 11364 | 2026-10-19T08:51:45Z | frontend/tests/evidence-monitoring.test.mjs | 11364 | |
| evidence-reviews.test.mjs | /Users/mohit/College/ERI/frontend/tests/evidence-reviews.test.mjs | 10619 | 2026-10-17T09:12:24Z | frontend/tests/evidence-reviews.test.mjs | 10619 | |
| inventory-import.test.mjs | /Users/mohit/College/ERI/frontend/tests/inventory-import.test.mjs | 4646 | 2026-10-25T08:10:29Z | frontend/tests/inventory-import.test.mjs | 4646 | |
| navigation-accessibility.test.mjs | /Users/mohit/College/ERI/frontend/tests/navigation-accessibility.test.mjs | 2075 | 2026-11-03T12:04:53Z | frontend/tests/navigation-accessibility.test.mjs | 2075 | |
| pagination.test.mjs | /Users/mohit/College/ERI/frontend/tests/pagination.test.mjs | 1270 | 2026-10-23T06:00:50Z | frontend/tests/pagination.test.mjs | 1270 | |
| policy-explorer.test.mjs | /Users/mohit/College/ERI/frontend/tests/policy-explorer.test.mjs | 9686 | 2026-10-25T08:18:42Z | frontend/tests/policy-explorer.test.mjs | 9686 | |
| policy-recheck.test.mjs | /Users/mohit/College/ERI/frontend/tests/policy-recheck.test.mjs | 2748 | 2026-11-03T11:43:54Z | frontend/tests/policy-recheck.test.mjs | 2748 | |
| recoverability.test.mjs | /Users/mohit/College/ERI/frontend/tests/recoverability.test.mjs | 2752 | 2026-11-29T07:25:13Z (created 2026-11-29T07:24:32Z) | frontend/tests/recoverability.test.mjs | 2752 | ⚑ 2026-11-29 |
| recovery-safety.test.mjs | /Users/mohit/College/ERI/frontend/tests/recovery-safety.test.mjs | 4058 | 2026-11-03T11:51:51Z | frontend/tests/recovery-safety.test.mjs | 4058 | |
| resilience-lab.test.mjs | /Users/mohit/College/ERI/frontend/tests/resilience-lab.test.mjs | 2371 | 2026-11-29T07:36:27Z (created 2026-11-29T07:36:27Z) | frontend/tests/resilience-lab.test.mjs | 2371 | ⚑ 2026-11-29 |

## Config files at frontend root — 5 files, 64,677 bytes

| File | Mac path | Mac size (bytes) | Mac modified_at | VM destination | Copied size (bytes) | Flag |
|---|---|---|---|---|---|---|
| package.json | /Users/mohit/College/ERI/frontend/package.json | 589 | 2026-10-11T06:08:55Z | frontend/package.json | 589 | |
| package-lock.json | /Users/mohit/College/ERI/frontend/package-lock.json | 62821 | 2026-10-11T06:08:55Z | frontend/package-lock.json | 62821 | |
| tsconfig.json | /Users/mohit/College/ERI/frontend/tsconfig.json | 532 | 2026-10-11T05:52:00Z | frontend/tsconfig.json | 532 | |
| vite.config.ts | /Users/mohit/College/ERI/frontend/vite.config.ts | 274 | 2026-10-11T05:52:00Z | frontend/vite.config.ts | 274 | |
| index.html | /Users/mohit/College/ERI/frontend/index.html | 461 | 2026-10-11T05:52:00Z | frontend/index.html | 461 | |

## Gaps / failures

**None.** All 44 files uploaded and size-verified. No pull failures, no mtime changes detected during the pull. No file contents were guessed — every file is a byte-verified copy.
