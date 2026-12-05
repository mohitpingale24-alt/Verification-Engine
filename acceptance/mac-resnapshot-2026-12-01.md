# Mac Re-snapshot — CloudSentinel-X (2026-12-01)

- **Date / snapshot:** 2026-12-01 ~04:10–04:21 UTC (09:40–09:51 IST). Worker: Mac re-snapshot + integration-plan.
- **Mac:** "Mohit's MacBook Air" (`bf8a046c-fc9f-40d7-1cc1-81a829cf20ae`), **online** for the whole pass
  (`device.list` 2026-12-01T04:10:54Z; every `files.*` call in this pass succeeded first try).
- **Mac repo:** `/Users/mohit/College/ERI` — READ-ONLY throughout (device `files.list` / `files.search` /
  `files.upload` only; nothing written, edited, deleted, or moved on the Mac).
- **Reference:** `~/workspace/eri_data_collection/dev/` (snapshot times noted per check below;
  dev/ was moving during this task — migration 0014 landed at 04:19 UTC, see §6).
  `qual-r4/`, `qual-final/`, `qual-final2/` were NOT written to (and not read beyond the
  handover's existing drift inventory).
- **Prior snapshot:** `acceptance/mac-reconciliation-2026-11-30.md` (snapshot 2026-11-30 ~16:47–17:30 UTC)
  + `acceptance/mac-mismatched-files-disposition.md` (re-pull 2026-11-30 ~17:35 UTC)
  + `dev/MAC_MERGE_PLAN.md` §1.3 (STOP on the two `.cjs` files).

## 0. Headline — read this first

**The Mac has not changed at all since the 2026-11-30 snapshot.** Zero files modified or created
after 2026-11-30T17:30:00Z (full-tree search, 7,767 entries scanned). The latest Mac write is still
`artifacts/validation/candidate-20261130/final/backend.log`, 2026-11-30T16:33:27Z. The Mac candidate
manifest is byte-identical to the 11-30 pull (overall `863c7bb9…`, 350 entries). The Mac is still
on migration head **0007**; migrations 0008–0014 do not exist there.

**The movement since 11-30 is all on the dev/ side.** Against the (unchanged) Mac manifest,
dev/ now matches on **237/350** files (was 204 identical of 242 shared in the recon — the
reconciliation is in §4). The two `.cjs` files are **byte-identical to their 11-30 pulls**
(hashes unchanged) and every static blocker against integrating them has cleared **except one**:
the corrupt-profile conflict (dev's workflow still blocks `backup_integrity_failure`, the `.cjs`
expects an `archive` selection). Dispositions in §3: `qualify_operational_ui.cjs` → **INTEGRATE**;
`qualify_payments_browser.cjs` → **INTEGRATE with the corrupt profile decision-gated**
(6 of 7 profiles + `operations` now statically clear; corrupt still expected to fail).

**Migration 0014 (PostgreSQL destination allowlist, Option 2) landed in dev/ DURING this
snapshot** (file written 2026-12-01 04:19 UTC; revision `0014`, down `0013`). At 04:20:46 UTC
the migration file + `database.py` models existed but no routes; **by 04:23:02 UTC the
backend worker had begun landing routes** (`main.py:671+` allowlist section,
`list_pg_destinations` at `:698`, enforcement gates at `:645/:654` and `:801/:809`) —
implementation in progress, completeness + chain verification still owed. **No allowlist UI
exists in `frontend/src/` yet** (0 hits across all `.tsx` at 04:23 UTC). The integration plan
(§7, and the HANDOVER draft in §8) is written against that state: 0014 arrives via the
handover as migration + routes + UI, and **no Mac postgres source is auto-authorized** — the
Mac's postgres destinations must be explicitly approved by the owner after integration
(default-deny).

## 1. Mac reachability

| Check | Result |
|---|---|
| `device.list` | MacBook Air online, `last_seen_at` 2026-12-01T04:10:54Z |
| `files.list` (repo root, migrations, runtime, scripts, artifacts/validation) | All succeeded first try |
| `files.search` modified_after 2026-11-30T17:30:00Z, recursive | 0 matches, 7,767 scanned, `partial: false` |
| `files.search` created_after 2026-11-30T17:30:00Z, recursive | 0 matches, 7,767 scanned, `partial: false` |
| `files.search` modified_after 2026-11-30T16:00:00Z (filter sanity check) | 378 matches; newest is `final/backend.log` 16:33:27Z — the filter works, the tree is genuinely quiet since |
| `files.upload` (manifest, 2× `.cjs`, postgres-discovery.json, demo fixture) | 5/5 succeeded |
| `files.upload` of `runtime/cloudsentinel.db` | **FAILED — HTTP 403 "path is not accessible"** (see §5.3; the live DB could not be pulled this pass) |

## 2. Snapshot summary (method + counts)

**Method.** The Mac was re-snapshotted without re-uploading the whole tree, because the tree
provably did not move: (a) full-tree `modified_after` + `created_after` searches after the
11-30 snapshot time return 0; (b) the Mac candidate manifest
`artifacts/validation/candidate-20261130/manifest.json` was re-pulled and is **byte-identical**
to the 11-30 pull — file SHA-256 `52afdf54a6e1bdc7939af66ef2778e1f3335f3f2f70564fe8a44d59dc94aed35`,
overall `863c7bb9a4e0270630fa7f024ab9a962a6b45f511335e47356f081087fd5a312`, 350 entries;
(c) the two files known to have diverged from that manifest (the `.cjs` pair) were re-pulled
and re-hashed (§3); (d) directory listings (root, `backend/migrations/versions/`, `runtime/`,
`scripts/`, `artifacts/validation/`) confirm no new entries. The 11-30 recon's full inventory
(~1,299 files in scope) therefore still stands as the Mac inventory; only the dev/ side moved.

**Manifest-scope comparison, current dev/ vs fresh Mac manifest (computed 2026-12-01 ~04:18 UTC):**

| | Count |
|---|---|
| Manifest entries | 350 |
| Byte-identical (SHA-256) dev vs Mac | **237** |
| Differ (SHA-256) | **44** |
| Absent from dev/ (Mac-only, manifest scope) | **69** |

Reconciliation against the 11-30 numbers (204 identical / 38 differ / 108 Mac-only, of 242 shared):
`204 + 38 newly-identical − 5 newly-diverged = 237`. Newly-identical: the 29 Step 2b scripts +
6 §1.1 lab/frontend files (`image_runtime.py`, `image_probe.py`, `releases/Dockerfile`,
`reference_app/README.md`, `VulnerabilityExplorer.tsx`, `RecoveryDependencies.tsx`) +
3 archived trust pins = 38. Newly-diverged (dev moved, Mac did not): `frontend/src/design-system/components.tsx`,
`frontend/src/design-system/tokens.css`, `frontend/src/styles.css` (Step 4 redesign + Step 5 contrast
fixes), `requirements.txt`, `requirements.lock` (Step 1 pip-audit bumps). Differ-set: 37 of the
original 38 still differ + 7 new = 44 (see §4). Mac-only: `108 − 39 merged = 69`
(29 scripts + 7 lab files + 2 frontend files + 1 test reconstructed into dev/).

**Dev-only files (raw walk of dev/, same time): 1,020** — dominated by replica-only work
products, NOT port content: `acceptance/` logs/screenshots/harnesses 344;
`frontend/acceptance/` 594 (mostly `step5-work/tmp/` node-compile-cache junk);
`.pytest_cache` 5. Real port content among the dev-only files (§4.4): backend source 4,
backend tests 29, migrations 6 (0008–0013; 0014 makes 7 — §6), frontend src 5 (Step 3 pages),
frontend tests 3, root docs 7, evidence 15, plus `demo-inventory*.json` ×3 and 3 validation
artifacts that are also present on the Mac disk outside manifest scope (same sizes; hashes
not re-verified this pass).

## 3. The two `.cjs` files — re-pull, re-hash, disposition

Both files were re-pulled by `files.upload` 2026-12-01 ~04:18 UTC. Sizes, mtimes, and SHA-256s
are **identical to the 11-30 pulls**; the Mac has not touched either file since 16:27:40Z on
2026-11-30. Both are still byte-identical to the preserved copies in
`dev/evidence/mac-20261130/` (verified this pass). Both still differ from the Mac candidate
manifest — the manifest is stale for exactly these two files, as it was on 11-30.

| File | Mac mtime (UTC) | Size | SHA-256 (fresh pull 2026-12-01) | Manifest SHA-256 | Preserved copy in dev/evidence/mac-20261130/ |
|---|---|---|---|---|---|
| `scripts/qualify_operational_ui.cjs` | 2026-11-30T16:27:32Z | 7,027 B | `23a8bf2d44ba35fa1ce3990e61e32afab5e00bd3d212251d682ccc7c7492a346` | `168199a95a373048cdf492d8609d1f58315700cbec5be167dfcbe646b3a7f8a4` | identical hash |
| `scripts/qualify_payments_browser.cjs` | 2026-11-30T16:27:40Z | 7,413 B | `0931d1d16f517cc21af8d6997f5535d1631fea9a3f4eb1a51f6422bd2797156a` | `97622fea48507a9bd2c9bb6b14499b1ef0dde92b6722c605dbc5f81a0b11ffbf` | identical hash |

**Fresh-manifest verifiability:** NO — the files are still **not** verifiable against the
freshly pulled manifest, because the manifest itself is unchanged (byte-identical to the
11-30 pull, overall `863c7bb9…`); its recorded hashes for these two files are still the
pre-edit hashes. Re-verification requires a re-freeze **on the Mac** — this worker has
files-only access and cannot run Mac commands. The user must run, in `/Users/mohit/College/ERI`:
`python3 scripts/qualification_manifest.py artifacts/validation/candidate-20261130/manifest-new.json`
(output opens with `'x'`, so a NEW filename is required; keep the old `manifest.json` as the
snapshot record), then compare the new entries for the two `.cjs` files against the hashes
above, then `--verify` against the new manifest. Any OTHER differing entry in the new manifest
means the Mac moved again and needs a fresh recon note.

### 3.1 `qualify_operational_ui.cjs` — disposition: INTEGRATE

**What it is:** Playwright scenario module (`qualify({page, address, output, store})`) driving
the authenticated disposable workspace through Data Sources → Inventories → Contracts →
Assessments → Lab (Postgres) → accessibility/responsive sweep. Full purpose summary in the
11-30 disposition §2a; the file itself is unchanged since.

**Re-check of the 11-30 hard failures against current dev/ (2026-12-01 ~04:18 UTC):**

| 11-30 hard failure | Status now | Evidence |
|---|---|---|
| (1) Missing input fixture `../demo-inventory-safe-complete.json` | **CLEARED at port time.** Still absent from dev/, but the file EXISTS on the Mac (11,631 B, mtime 2026-11-22, manifest hash `ce2305f7…` — re-pulled this pass, hash matches the manifest entry exactly). Shape verified: top keys `name`/`payload`; `payload.account_id = 123456789012`, `payload.collected_at = 2026-11-20T10:00:00Z`, 9 resources, regions `['ap-south-1']` — the fields the script reads. Port the file with the script. | Mac pull `uploads/21EC7530…/demo-inventory-safe-complete.json` |
| (2) `View inventory` link absent | **CLEARED.** `dev/frontend/src/DataSources.tsx:430`: `<a href={`#/inventories/${r.inventory_id}`}>View inventory</a>` in the runs-table Inventory column (renders when a run has an `inventory_id`, i.e. after a sync — the script's flow). | grep, dev/ 04:18 UTC |
| (3) Postgres lab section has no dev counterpart | **CLEARED.** `Database engine` selector + `Failure scenario` selector present in `dev/frontend/src/ResilienceLab.tsx`; `local_postgres_lab` flag in `dev/backend/app/config.py`; `POST /api/jobs/local-lab` 409s unless the flag (`dev/backend/app/main.py:1438-1439`, "Local PostgreSQL exercises are disabled") and `/lab/releases` returns the flag (`:1462`). | grep, dev/ 04:18 UTC |

**Remaining (not a static blocker):** live verification. Playwright + Chromium + Docker +
Postgres are absent in this VM, so the script cannot be run here. It must be run on the Mac
against the merged tree before it counts as integrated-verified. The 11-30 note that the
Mac's `final/matrix/` pass ran AFTER the 16:27:40Z edit and produced all 7 profiles' outputs
still stands as the Mac-side proof that these exact bytes work against the Mac tree.

**Merge steps (exact):**
1. Copy `scripts/qualify_operational_ui.cjs` byte-exact from the Mac into `dev/scripts/`
   (expected SHA-256 `23a8bf2d44ba…a346`; verify after copy). Do NOT edit its content.
2. In the same change, copy `demo-inventory-safe-complete.json` from the Mac into `dev/`
   (expected SHA-256 `ce2305f7fd585fb56b9ca7012bc5dcaa88b6b188512bea24f5ca33595e767e49`).
   This also clears unblocker (c) for the sibling script.
3. Run `node --check` on the copied file (parse check; was already passing on the pulled copy).
4. On the Mac, after the merged tree lands: run the `operations` profile
   (`node scripts/qualify_payments_browser.cjs operations`, or the profile runner's
   operations entry) with Docker + Postgres running and `CSX_LOCAL_POSTGRES_LAB=1`;
   require `operations.json` + all screenshots produced with 0 `pageerror`s and 0 overflows.
   Do not claim browser qualification passes until that run.

### 3.2 `qualify_payments_browser.cjs` — disposition: INTEGRATE with the corrupt profile decision-gated

**What it is:** standalone Playwright runner (7 profiles: `image`, `unapproved`, `corrupt`,
`wrong-data`, `real`, `stale`, `positive`; `operations` delegates to §3.1). Full profile table
in the 11-30 disposition §2b; the file itself is unchanged since.

**Re-check of the 11-30 hard failures + env gaps against current dev/:**

| 11-30 failure / gap | Status now | Evidence |
|---|---|---|
| (1) `pairs.length === 6` fails (dev had 1 point → 3 pairs) | **CLEARED.** `assess_payments_backups` (`dev/backend/app/lab/software.py:94-163`) iterates `adapter.recovery_points` (`archive` + `backup`, `dev/backend/app/lab/adapter.py:88-96`) and calls `evaluate_pairs(releases, points, …)`; checker asserts `{point['id']} == {'archive','backup'}` (`dev/backend/app/lab/checker.py:460-466`). 3 releases × 2 points = 6 pairs when both point files exist. | grep + read, dev/ 04:18 UTC |
| (2) `Failure scenario` selector absent | **CLEARED.** Present in `dev/frontend/src/ResilienceLab.tsx`; `LocalLabJob.scenario` in `dev/backend/app/schemas.py:375`. | grep, dev/ 04:18 UTC |
| (3) `operations` profile `require('./qualify_operational_ui.cjs')` → MODULE_NOT_FOUND | **CLEARED by joint port.** Still 0 `.cjs` files in `dev/scripts/` — but the sibling file is integrated in the same change (§3.1), so the require resolves. | `find dev/scripts -name '*.cjs'` = 0, 04:18 UTC |
| (4a) `CSX_LAB_QUALIFICATION_CONTROLS` read nowhere in dev | **CLEARED.** `dev/backend/app/lab/software.py:306-307` reads it (`== '1'`) with the `qualification_control` index flag; `:338` returns it. | grep, dev/ 04:18 UTC |
| (4b) `CSX_LOCAL_POSTGRES_LAB=1` ignored by dev | **CLEARED.** Flag in `config.py`; 409 gate in `main.py:1438-1439`. | grep, dev/ 04:18 UTC |
| (4c) `image` profile needs trust v2 pins | **CLEARED with a known deviation.** Dev trust manifest (`backend/app/lab/trust/payments-v1.json`, SHA `c46cec27…`) has contract `payments-http-write-v2` and an `image` block whose `image_id` / `docker_id` / `sbom_sha256` / `grype_sha256` are IDENTICAL to the Mac pin. Deviation that stands: release `2.0` sha is the reconstruction `7dd52701…`, not the Mac's `0a466f1c…` (M9 re-pin deviation). The `image` profile asserts service validation passed + `image_id` present, which does not depend on the release digest; the `real` profile (uses `artifacts/validation/payments-grype-20261129`, digest `0a466f1c…`) still needs the Mac to re-run `scripts/scan_payments_releases.py` to regenerate native advisory evidence for `7dd52701…` before it can pass again. | dev trust manifest read, 04:18 UTC |
| **Corrupt-profile conflict (HANDOVER §5, UNRESOLVED)** | **STILL BLOCKING — one profile.** The `.cjs` `corrupt` profile expects `backup_integrity_failure` → `software_selection.status === 'selected'` with `selected.point === 'archive'`. Dev's workflow still blocks: `dev/backend/app/lab/interface.py:63` maps `backup_integrity_failure → {True: "blocked", False: "blocked"}` and `dev/backend/app/lab/workflow.py:223,249,252,297` sets outcome `"blocked"` (`software_selection` None). Verified in current dev/ this pass. | grep, dev/ 04:19 UTC |

**Disposition rationale.** Five of the six static blockers from 11-30 have landed in dev/
(the Step 2b lab merges M1/M2/M6/M7/M9/M12 are real and verified above). The remaining
blocker is a genuine product decision, not a merge omission: add an archive-fallback restore
path (real product change, needs design sign-off) OR adapt the `.cjs` expectation to
`blocked`. Neither was decided unilaterally. **Recommendation: integrate both `.cjs` files
now (byte-exact, hashes recorded above) and mark the `corrupt` profile explicitly
decision-gated / expected-to-fail until that decision lands — then run the other 6 profiles
+ `operations` on the Mac at port time.** Alternative, if the coordinator prefers zero
known-failing scripts in `dev/scripts/`: hold both files in `dev/evidence/mac-20261130/`
(where they already sit, byte-exact) until the archive-fallback decision lands, and port
them with it. Either way, do NOT present browser qualification as passing until a Mac live
run proves it; the `real` profile additionally depends on the M9 re-pin re-run.

**Merge steps (exact, for the recommended path):**
1. Copy `scripts/qualify_payments_browser.cjs` byte-exact from the Mac into `dev/scripts/`
   (expected SHA-256 `0931d1d16f51…7156a`; verify after copy). Do NOT edit its content.
2. Copy `scripts/qualify_operational_ui.cjs` in the same change (§3.1 step 1).
3. Copy `demo-inventory-safe-complete.json` in the same change (§3.1 step 2).
4. `node --check` both files.
5. Record in the file's port note (or the acceptance log, not in the script): `corrupt`
   profile expected to fail (`blocked`, no selection) until the archive-fallback decision
   (HANDOVER §5) is implemented; all other profiles expected to pass on the Mac.
6. On the Mac, after the merged tree lands: run all 7 profiles + `operations` with Docker +
   Postgres running; require `payments-browser-<profile>.json` + `.png` for every profile
   except `corrupt` (decision-gated). Re-run `scan_payments_releases.py` first for the `real`
   profile (M9 re-pin).

## 4. Conflict map — current dev/ vs current Mac tree

Scope: the 350-entry Mac candidate manifest (fresh pull, §2) cross-checked against dev/ at
2026-12-01 ~04:18 UTC. The Mac side is unchanged since 11-30, so every change in this map
vs the recon comes from dev/ moving. Hashes below truncated to 16 hex chars; full hashes for
the `.cjs` pair are in §3, and the full per-file table is in the (ephemeral)
`/tmp/macresnap/conflict-map.json` — regenerate with the script at `/tmp/macresnap/conflict_map.py`
if needed (re-pull the Mac manifest first).

### 4.1 (i) dev/r4 authoritative — Mac copy is pre-stabilization, dev wins

| File | Mac SHA | Dev SHA | Note |
|---|---|---|---|
| `backend/app/data_collection/adapters.py` | `6df8ce4b6b0819d9` | `3d3e7a60a0c2c302` | Mac ~half the size; pre-F1–F7/G1–G3/D1–D10. Do not back-port. (Mac mtimes 2026-11-30 16:18–16:23Z are qualification edits, NOT newer content — hash proves pre-stabilization.) |
| `backend/app/data_collection/boundaries.py` | `51d9a90036a1bd1e` | `738817f086a6ae49` | As above. |
| `backend/app/data_collection/redact.py` | `ffde334c8163b344` | `a07dfbe5ec580923` | Mac 2,477 B stub vs dev ReDoS-safe rewrite (fix-round §14A: R-F4a guarded, not closed). |
| `backend/app/data_collection/sbom.py` | `f953b3443e56d9e8` | `3f0e90f762e2f5db` | As above. |
| `backend/app/data_collection/service.py` | `59c7eaec6b4c0668` | `79d53c185b69fa34` | As above. |
| `backend/tests/test_data_collection.py` | `68f7ff2943acb70f` | `b6a85b9295164af1` | Mac pre-gate suite (24 KB) vs dev gate suite (54 KB). |
| `frontend/tests/data-sources.test.mjs` | `bad0ae0aac3f9108` | `e386b42c028dd229` | Dev +33 G1 gate lines. |
| `backend/app/data_collection/live_env.py` | `8ce24ade72187db3` | `f8d8d09596d2dd1a` | **Split — see §4.3, not purely dev-wins:** Mac adds the storage cap, dev adds redaction. Merged per M8 (cap ported, redaction kept). Listed here only for the redaction half. |

Also dev-wins by content (not in the 44-differ list because dev moved them after 11-30):
`frontend/src/design-system/components.tsx`, `frontend/src/design-system/tokens.css`,
`frontend/src/styles.css` (Step 4 redesign + Step 5 contrast fixes — Mac holds the r4-era
redesign, dev holds the fixed version); `requirements.txt` / `requirements.lock` (Step 1
pip-audit bumps + httpx2); `backend/tests/test_evidence_review_application.py` (fix-round B1
6th-site fix). Port dev's versions of all of these to the Mac.

### 4.2 (ii) Mac-newer — Mac wins, must be preserved

**Already preserved in dev/ (byte-identical now — in the 237 identical):** the whole local-lab
program as ported in Step 2b — `backend/app/lab/image_runtime.py` (`675cbe53…`, verified this
pass), `image_probe.py` (`c2721232…`), `releases/Dockerfile`, `reference_app/README.md`,
`trust/payments-039d9df7….json`, `trust/payments-4e9cf74f….json`, `trust/payments-55ec13cd….json`,
`frontend/src/VulnerabilityExplorer.tsx`, `RecoveryDependencies.tsx`, all 29 merged scripts
(`scan_payments_releases.py` `0003056c…`, `qualification_manifest.py` `1226a8d2…`, etc. —
dev scripts 50/50 in-manifest identical; the only 2 manifest scripts missing from dev/ are
the `.cjs` pair, §3). **Nothing in this group needs re-porting; the port must not delete it.**

**Still Mac-only, must be preserved on the Mac and carried per the plan:**
- `docs/` (55 files incl. `local-candidate-qualification.md`, `integrated-local-lab-20261129.md`)
  + `README.md` + `.env.example` — reference docs; recon C22 decision (copy 3 named docs into
  dev/ as reference vs leave Mac-only) still owed. Do NOT delete on port.
- `demo-inventory-safe-complete.json` — needed by the `.cjs` pair (§3.1); port to dev/ with them.
- 9 scan files under `artifacts/validation/candidate-20261130/scans/` (native CDX/Grype ×3 +
  index + image SBOM/Grype) — evidence; already copied to `dev/evidence/mac-20261130/` in Step 2b
  (native-scans + payments-image); the Mac originals stay.
- Mac-only outside manifest scope (unchanged since 11-30 by the zero-change searches):
  `artifacts/` non-manifest evidence (~888 files), `runtime/` live data (49 files),
  `frontend/dist/` (fresh Mac build 2026-11-30 16:30Z), root extras (`package-lock.json`,
  `workflow.md`, `demo-inventory-complete.json`, `demo-inventory-shared-role-complete.json`),
  `business-entity-resolution/` (unrelated side project). Preserve; do not delete on port.
  `runtime/` is live data (SQLite DB + `session.key`) — never copy blindly.

### 4.3 (iii) True conflicts — both changed, merge decision recorded

| File | Mac SHA | Dev SHA | Recommended resolution (status) |
|---|---|---|---|
| `backend/app/main.py` | `5e7bb8591f889319` | `297238afb21ca364` | **Dev-led merge (done, Step 2b + Steps 3–5 + fix-round B4).** Dev keeps collection-roots, G2, r4 routes, F7 cancel path, sealed-target storage, PUT owner gate (`main.py:606`) + 4 scan-route gates. Mac's lab gate (409), `local_postgres_lab` payload flag, soft-delete 409 semantics, `source_id` filters ported where specified in M5. Residual at port time: confirm Mac has no unique behaviour in its `/api/telemetry/repair` paged shape vs dev's `/api/admin/telemetry-redaction-repair` (keep dev's; do not keep both). |
| `backend/app/database.py` | `c6a6813eb9116ee7` | `0cd7869439ec7e02` | **Merge (done, M4 + fix round).** Dev models win (CollectionRoot, `correction_notice`, `finished_at`); Mac sanitize hook + `finish_collection_job` ported (fix-round §11: listener recorded; test-planting contract = raw SQL). Residual: single-terminal-state-writer question (M4/M6 open Q5) still open — do not delete r4 helpers until the suite proves the replacement. |
| `backend/app/worker.py` | `a4554f7b9a190ba1` | `e881c2e2937ffff3` | **Merge (done, M6).** Dev F7 machinery kept; Mac lab adapter/scenario params + `finish_collection_job` calls added. Same single-writer residual as above. |
| `backend/app/schemas.py` | `831bb18ebfc2b2e7` | `8e51c43047cedbaf` | **Merge (done, M7).** Mac adapter/scenario fields ported; dev `CollectionRootCreate` kept. |
| `backend/app/config.py` | `2e8c69d7f491b18a` | `5eab2ac929f7642c` | **Mac flag ported (M7).** `local_postgres_lab` present in dev. No remaining conflict. |
| `backend/app/lab/checker.py` | `9fed6c9c23aab9ab` | `1ba6e7137bd94da9` | **Merge, Mac-led (done, M1).** Image-pin verification (`grype_sha256`, `image_id`, "Image scan digest mismatch" — verified in dev this pass), multi-point selection, executed-image + transaction checks ported. |
| `backend/app/lab/software.py` | `668deb78f8673d42` | `3471c7a7941ea828` | **Merge, Mac-led (done, M2).** `assess_payments_backups`, image-aware inventory, settle-probe transaction, qualification controls ported. |
| `backend/app/lab/postgres_adapter.py` | `764ab45685a67207` | `b3d4ecc2ff6413b3` | **KEEP MAC SCRAM (done, M3).** Dev carries `--auth=scram-sha-256` (verified `:312,318` this pass) with the VM-only pwfile deviation (postgres-owned 0600 file, unlinked after initdb). |
| `backend/app/lab/adapter.py` | `ee1e7d96e673058e` | `17a4f6f071c4121c` | **Merge (done, M11).** Recovery-point timing ported. |
| `backend/app/lab/workflow.py` | `53ebf9022c798f7b` | `85e20a192fa8bae3` | **Merge (done, M11).** Carries the **unresolved corrupt-profile block** (`backup_integrity_failure → blocked`, §3.2) — needs the archive-fallback decision, not a code merge. |
| `backend/app/lab/releases/payments-2.0.py` | `0a466f1ce6788dde` | `7dd527013d66124d` | **Mac content ported, digest RE-PINNED (M9/M10 deviation).** Dev file is the reconstruction with the settle-probe handler; its sha is `7dd52701…`, not the Mac's `0a466f1c…`. Mac must re-run `scripts/scan_payments_releases.py` to regenerate native advisory evidence for the new digest before the `real` profile can pass again. |
| `backend/app/lab/trust/payments-v1.json` | `cb3d21b0d941552b` | `c46cec27bcb57988` | **Same re-pin deviation.** Dev has v2 contract + image block (image pins identical to Mac); release 2.0 sha `7dd52701…` vs Mac `0a466f1c…`. Same Mac re-run owed. |
| `backend/tests/test_collection_lifecycle.py` | `b880a38c1398871d` | `1922c212d2d8a1e6` | **True conflict — Mac original is authoritative for behaviour.** Dev's copy is a Step 2b reconstruction from the surviving `.pyc` + adaptation (6 tests). At port time: diff dev's reconstruction against the Mac original; keep dev's adapted version only if it passes on the Mac, else re-adapt from the Mac original. Do not overwrite the Mac original with the reconstruction. |
| `backend/tests/test_postgres_lab.py`, `test_integrated_lab.py`, `test_payments_release_runtime.py` | `d2cdd7da…` / `58b4924f…` / `ad7dba64…` | `c4551926…` / `cee33be0…` / `89105fb5…` | **Merge per-file (done, M16).** Mac assertions ported (PATH="" unsupported tests, 422-rejection assertions, qualification-control + multi-point + transaction assertions). |
| `backend/tests/test_evidence_monitoring_migration.py`, `test_evidence_review_migration.py`, `test_postgres_job_admission.py`, `test_workspace_backup.py` | `0b4294da…` / `2e9672ef…` / `85294f76…` / `2e76f3ba…` | `b835bb23…` / `38667c83…` / `d74c55a6…` / `cfde5ac1…` | **Head-pin updates (done, fix round B1).** Mac pins head `0007`; dev pins the current head (0014 after §6). No content conflict beyond the pin. |
| `frontend/src/App.tsx` | `585ec01615e30149` | `78bed9a6135ff383` | **Merge (done, M13 + Steps 4–5).** Mac `RecoveryDependencies` wiring + Overview loop ported; dev descriptions/footer/Twin null-coercion kept. |
| `frontend/src/DataSources.tsx` | `96e9ae0e055608d0` | `f2c903536dcf076f` | **Dev as base (done, M14).** G1 hardening kept; `View inventory` affordance now present (`:430`, §3.1). |
| `frontend/src/ResilienceLab.tsx` | `5f0fc7116df7927d` | `e90833485ddbb535` | **Merge (done, M12 + Steps 4–5).** Mac adapter/scenario controls + VulnerabilityExplorer wiring + SelectionEvidence ported; dev copy kept. |
| `frontend/src/types.ts` | `ea396a83bf6309e4` | `70e9df0938574289` | **Dev as base (done, M14).** Nullable counts + CollectionRoot kept; Mac `assessment_ids` ported. |
| `frontend/src/Assessments.tsx`, `Contracts.tsx`, `Inventory.tsx`, `InventoryImport.tsx`, `components.tsx` | (see recon §3a) | (current dev) | **Dev wins (done, M15 + Steps 4–5).** 1–2 line Mac copy/layout diffs reconciled; Step 4/5 redesign + a11y fixes are dev-side. |
| `frontend/src/Recoverability.tsx` | `8262cda7672e` | **identical to Mac** | **Converged.** Was 1-line differ in the recon; dev now hashes identically to the Mac. No action. |
| `frontend/package-lock.json` | `3ef5e6979878187e` | `6bfdb43975380523` | **Rebuild from merged src; no manual merge.** Lock drift noted (Mac `npm ci` 2026-11-29). |

**Unresolved decisions carried forward (unchanged by this re-snapshot):** (1) `.cjs`
corrupt profile vs workflow gate — archive-fallback restore path vs adapt `.cjs` to `blocked`;
(2) owner-gate scope — extend to ALL source kinds + scans vs record postgres-only as accepted
constraint (fix-round B4 closed the PUT + same-gap audit only); (3) single terminal-state writer
(M4/M6 Q5); (4) docs/`README.md` copy decision (C22); (5) invalidated-edge restoration schema
decision (HANDOVER §14G(iii)); (6) `CSX_LOCAL_POSTGRES_LAB` gate keep vs unconditional (M7 Q2
— recommended: keep the gate).

### 4.4 (iv) Mac-only / dev-only files

**Mac-only, manifest scope (69):** `docs/` 55 files + `screenshots/initial-workspace.jpg`;
`.env.example`; `README.md`; `demo-inventory-safe-complete.json`;
`artifacts/validation/candidate-20261130/scans/` 9 files (3 native `.cdx.json` + 3 native
`.grype.json` + `native/index.json` + `payments-image.grype.json` + `payments-image.sbom.json`);
`scripts/qualify_operational_ui.cjs`, `scripts/qualify_payments_browser.cjs` (§3).
**Mac-only, outside manifest scope:** per recon §2d (unchanged — zero-change searches, §1):
`artifacts/` ~888 files, `runtime/` 49 files, `frontend/dist/` 3 files, root extras 4,
`business-entity-resolution/` 2 files.

**Dev-only, real port content (excluding replica-only work products):**
- Backend source (4): `backend/SEED_MANIFEST.md`, `backend/app/data_collection/limits.py`,
  `backend/app/lab/rebuild.py`, `backend/app/relationships.py`.
- Backend tests (29): 14 gate/redaction files + `gate_helpers.py`, Step 1 files
  (`test_step1_isolation_auth.py`, `test_step1_live_env_logging.py`,
  `test_step1_r1_sbom_target_sealed.py`, `test_step1_remote_disconnected.py`),
  Step 2a (`test_step2a_invalidation_requalify.py`, `test_step2a_relationships.py`),
  Step 3 (`test_step3_pages.py`), fix-round (`test_b4_owner_gate_put.py`,
  `test_l1_incident_status_machine.py`, `test_l2_rebuild_version_validation.py`,
  `test_l3_flag_stale_scoped.py`, `test_l6_contains_direction.py`,
  `test_l7_workloads_imported.py`, `test_l8_hardening_recommendations_live.py`,
  `test_l10_incident_downgrade_preserves.py`).
- Migrations (6 at snapshot time; 7 with §6): 0008–0013 (`0014_pg_destination_allowlist.py`
  landed 04:19 UTC).
- Frontend src (5, Step 3 pages): `Dependencies.tsx`, `Incidents.tsx`,
  `RecoverySelection.tsx`, `SoftwareReleases.tsx`, `Vulnerabilities.tsx`.
- Frontend tests (3): `data-sources-gate.test.mjs`, `g1-failure-states.test.mjs`,
  `step3-pages.test.mjs`.
- Root docs (7): `AUDIT.md`, `HANDOVER.md`, `MAC_MERGE_PLAN.md`, `REDESIGN_REPORT.md`,
  `RELATIONSHIP_MODEL_DESIGN.md`, `SECURITY_TRIAGE.md`, `SECURITY_TRIAGE_DRAFT.md`.
- Evidence (15): `evidence/mac-20261130/` (README + 2 `.cjs` + 9 native-scan files +
  image SBOM/Grype + osv-requests + postgres-docker.log + postgres-discovery.json).
- Other: `frontend/SEED_MANIFEST.md`, `frontend/tsconfig.tsbuildinfo` (build artifact —
  regenerate, do not port), `demo-inventory.json` / `-safe.json` / `-shared-role.json`
  (also present on Mac disk outside manifest scope, same sizes), 3 validation artifacts
  (`artifacts/validation/baselines/engine-1.3.1.zip`, `joint-scaling-20261011.json`,
  `shared-key-recovery-20261011.json` — also on Mac disk, same sizes).

**Dev-only, replica-only — EXCLUDE from any Mac copy:** `dev/.venv/`,
`dev/frontend/node_modules/`, `dev/frontend/dist/`, `dev/runtime/` (incl. `session.key`),
`__pycache__`, `dev/acceptance/step4-work/data`, `dev/acceptance/step5-work/`,
`dev/.tmp-test*` (already removed), `dev/acceptance/` logs/screenshots/harnesses (344 files),
`dev/frontend/acceptance/` (594 files, mostly `step5-work/tmp/` node-compile-cache),
`.pytest_cache/`.

## 5. Mac migration state

- **Migrations present on the Mac:** `0001_application.py` through `0007_data_collection.py`
  only (listing of `backend/migrations/versions/`, 2026-12-01 ~04:12 UTC; no
  `script.py.mako` change, no 0008+). **Mac migration head: 0007.**
- **Migrations 0008 / 0009 / 0010 / 0011 / 0012 / 0013 do NOT exist on the Mac.**
  **Migration 0014 does not exist on the Mac either** (and did not exist in dev/ until
  04:19 UTC this morning, §6).
- **Mac tests pin head `0007`** (recon §3a: the four one-line test diffs all assert `0007`
  on the Mac vs the dev head). Those pins must move with the port (they will assert `0014`
  after integration — see §7 step 4).
- **Mac live database:** `runtime/cloudsentinel.db`, 626,688 B, mtime 2026-11-29T10:31:03Z
  (unchanged; `.db-shm` 32,768 B, `.db-wal` 0 B, same mtime). It is a SQLite workspace DB
  at migration 0007 (pre-0007 backup `runtime/backups/cloudsentinel-pre-0007-20261129.db`
  exists). No migration has run against it since 2026-11-29.

### 5.1 What the Mac's Postgres surface is (for the allowlist, §7.5)

- The Mac's recorded live Postgres discovery (`artifacts/validation/qualification-20261130/postgres-discovery.json`,
  2026-11-30T02:43:41Z, re-pulled this pass, 2,423 B) is the **lab** Postgres:
  database `payments` on `127.0.0.1`, 2 tables (`public.orders`, `public.payments`),
  roles incl. `csx_admin`, `csx_app`, `csx_recovery`, `postgres`. This is the local-lab
  cluster (Docker/local backend under `CSX_LOCAL_POSTGRES_LAB=1`), not a production source.
- The Mac's Docker Postgres ran on 2026-11-30 (morning + evening; `postgres-docker.log`,
  1,070 B, in `candidate-20261130/` and `qualification-20261130/`).

### 5.2 Gap: Mac configured data sources could NOT be enumerated this pass

- `files.upload` of `runtime/cloudsentinel.db` was refused by the device API
  (HTTP 403 "path is not accessible", §1). The live DB's `data_sources` rows — i.e.
  exactly which postgres destinations the Mac has configured — could therefore NOT be
  listed from here. **At port time, enumerate the Mac's data sources on the Mac itself**
  (via the app's Data Sources page or API) and record each postgres destination's
  (host, port) before any allowlist approval (§7.5). Do not assume the lab `127.0.0.1/payments`
  is the only one, and do not approve anything sight-unseen.

## 6. Migration 0014 — arrival state at snapshot time

- **File:** `dev/backend/migrations/versions/0014_pg_destination_allowlist.py`, written
  2026-12-01 04:19 UTC (during this snapshot), 4,860 B. `revision = '0014'`,
  `down_revision = '0013'`.
- **What it does (read, not executed):** creates `pg_destinations` (id, host, port,
  kind `localhost`/`private`/`public`, `resolved_addresses` JSON, label, `approved_by` FK
  `users.id`, `approved_at`, `revoked_at`, `revoked_by`, notes, `created_at`; CHECKs on kind
  and port range) + `pg_destination_audit` (destination_id, actor, action
  `approve`/`revoke`/`use`/`deny`, detail JSON, created_at) + 3 indexes; adds
  `data_sources.destination_revoked` boolean (Postgres `server_default false`; SQLite
  `server_default text '0'`). Downgrade drops the column + both tables.
- **Policy (from the migration docstring):** the r4 fail-closed public-only policy for
  postgres destinations is REPLACED by explicit allowlist authorization. A postgres DSN is
  authorized only when every effective (host, port) it names matches an active (non-revoked)
  `pg_destinations` row exactly — no wildcards, no unrestricted private-network access. A
  public destination with no allowlist entry is rejected exactly like a private one.
  `validate_postgres_host` survives only as the fallback for direct adapter calls made
  without an allowlist; every application path (create/test/sync/connect) consults the
  allowlist. Host/port are authorization data, stored in plaintext by design — no DSN or
  password is ever stored in the allowlist tables. **No backfill:** existing sources start
  unflagged and are re-evaluated on their next test/sync/connect.
- **Implementation state:** migration file + `database.py` allowlist models
  exist (verified: `database.py:220-221,250,284`). At 04:20:46 UTC no allowlist routes
  existed in `backend/app/main.py`; **by 04:23:02 UTC routes had begun landing**
  (`main.py:671+` "PostgreSQL destination allowlist (migration 0014)" section,
  `list_pg_destinations` at `:698`, enforcement gates at `:645/:654` and `:801/:809`) —
  the backend worker is mid-implementation, so route completeness is NOT established here.
  **No allowlist UI exists in `frontend/src/` yet** (0 hits across all `.tsx` at 04:23 UTC).
  The chain verification for 0014 (fresh install to head 0014, empty autogenerate diff,
  upgrade 0013→0014, downgrade 0014→0013) is **owed by the backend worker before any port**;
  do not port 0014 on the strength of the migration file alone.

## 7. Integration-plan update (for HANDOVER.md — full draft text in §8)

Summary of the plan (the authoritative draft is §8, to be pasted into HANDOVER.md by the
coordinator — this worker does NOT edit HANDOVER.md):
- **Backup first:** snapshot the Mac source tree + the live database before touching either;
  migrate a COPY of the database first and verify it before migrating the live DB.
- **Migration order:** 0007 (Mac now) → 0008 → 0009 → 0010 → 0011 → 0012 → 0013 → 0014,
  applied in order, never skipping; 0014 arrives only with its routes + UI.
- **Port method:** per-file merge per the conflict map (§4), never a wholesale copy of dev/;
  exclude replica-only trees (§4.4).
- **Verification after integration:** manifest re-freeze + source-integrity check, migrated-data
  checks (head 0014, row preservation, per-migration properties), regression subset on the Mac.
- **Remaining limitations:** Docker-dependent qualification, live OSV re-scan, Mac browser
  acceptance (incl. the decision-gated `corrupt` profile), VoiceOver/axe-core, full backend
  suite on the Mac, M9 re-pin re-run, open decisions (§4.3).
- **Allowlist:** arrives as migration 0014 + routes + UI; **no Mac postgres source is
  auto-authorized**; the owner explicitly approves each destination after integration
  (default-deny), including the lab `127.0.0.1/payments` if it is to be used as a source.

## 8. HANDOVER.md integration-section draft (for the coordinator to paste — this worker did not edit HANDOVER.md)

The draft below REPLACES HANDOVER.md §8 ("Safe Mac integration procedure") in full and ADDS a
new §15 (allowlist arrival). It supersedes the 2026-12-01 handover §8, which predates the
2026-12-01 Mac re-snapshot, the `.cjs` re-verification, and migration 0014. Nothing in this
draft has been executed; the backup/migration/verification steps are a procedure to run on the
Mac at port time, not a record of work done.

---

## 8. Safe Mac integration procedure (for the parent — do NOT run from this VM)

Re-snapshot basis: `dev/acceptance/mac-resnapshot-2026-12-01.md` (2026-12-01 ~04:10–04:21 UTC).
The Mac (`/Users/mohit/College/ERI`) was UNCHANGED since the 2026-11-30 snapshot (0 files
modified/created after 2026-11-30T17:30:00Z; latest write 2026-11-30T16:33:27Z; candidate
manifest byte-identical, overall `863c7bb9…`, 350 entries; migration head 0007). The movement
since 11-30 is all in dev/: 237/350 manifest files now byte-identical to the Mac (was 204),
44 differ, 69 Mac-only. Re-snapshot again at port time — the Mac is a moving target and this
report's hashes are a snapshot, not a standing fact.

### 8.0 Back up FIRST — source tree AND database, before any migration

Do these on the Mac, before copying a single file or running a single migration. Do not skip
them: the migration chain below is one-way for operator data in places (see §8.2 notes).

1. **Source backup.** In `/Users/mohit/College/ERI`, record the pre-port state, then copy the
   tree to a dated backup outside the repo (e.g. `~/College/ERI-backup-20261201/`):
   `python3 scripts/qualification_manifest.py artifacts/validation/candidate-20261130/manifest-pre-port.json`
   (new filename — the script opens with `'x'` and refuses to overwrite; keep the old
   `manifest.json`, overall `863c7bb9…`, as the snapshot record). Copy the tree excluding
   `frontend/node_modules/`, `.venv/`, `__pycache__/`, `frontend/dist/` (rebuildable). Verify
   the backup copied (spot-check file counts and the two `.cjs` hashes, §8.4).
2. **Database backup.** The live database is `runtime/cloudsentinel.db` (SQLite, 626,688 B,
   at migration 0007; `.db-shm` 32,768 B, `.db-wal` 0 B). Copy the WHOLE `runtime/` directory
   to a dated backup (it also holds `backups/` snapshots and `session.key` — keep the key
   with the backup, never copy it elsewhere). Verify the backup copy opens and passes
   `PRAGMA integrity_check`, and record `SELECT version_num FROM alembic_version`
   (expect `0007`) plus row counts for `data_sources`, `inventories`, `contracts`,
   `assessments`, `sbom_scans`, `incidents` before migrating anything.
3. **Migrate a COPY first.** Copy the backed-up database to a scratch location, run the full
   chain (§8.2) against the COPY, and run the verification checks (§8.3) against it. Only
   when the copy verifies clean do you run the same chain against the live `runtime/` DB.
   If any check fails on the copy, stop — do not touch the live DB — and report the failure
   with the check output.

### 8.1 Port method — merge per file, never wholesale

1. Port ONLY the files listed as changed/new in the current drift inventory, per file,
   reviewing each diff — NEVER copy `dev/` over the Mac wholesale. A plain dev port would
   delete the Mac's local-lab program (image execution, Postgres lab, scanner-evidence UI,
   31 qualification scripts, 283 + 59 + 14 files of 2026-11-30 qualification evidence).
2. Merge, don't overwrite, per the conflict map (`dev/acceptance/mac-resnapshot-2026-12-01.md`
   §4): `main.py`, `database.py`, `worker.py`, `schemas.py`, `checker.py`, `software.py`,
   `postgres_adapter.py`, `ResilienceLab.tsx`, `App.tsx`, `Assessments.tsx` all have both
   Mac-newer and dev-newer content. `backend/app/data_collection/` is dev/r4-authoritative
   (Mac's copy is pre-stabilization — replace it, do not preserve Mac variants there).
   The lab merges follow `dev/MAC_MERGE_PLAN.md` M1–M16 as RECONSTRUCTIONS (bytes are the
   worker's, not byte-verbatim Mac ports) — except `image_runtime.py`, `image_probe.py`,
   `releases/Dockerfile`, the 3 archived trust pins, `VulnerabilityExplorer.tsx`,
   `RecoveryDependencies.tsx`, and the 29 merged scripts, which are byte-identical to the Mac.
3. The two `.cjs` files: copy byte-exact from the Mac into `dev/scripts/` (they are NOT in
   dev/ yet) together with `demo-inventory-safe-complete.json` — see §8.4. Do not edit them.
4. Exclude from any copy: `dev/.venv/`, `dev/frontend/node_modules/`, `dev/frontend/dist/`,
   `dev/runtime/` (incl. `session.key`), `__pycache__`, `dev/acceptance/step4-work/data`,
   `dev/acceptance/step5-work/`, `dev/acceptance/` logs/screenshots/harnesses (344 files),
   `dev/frontend/acceptance/` (594 files, mostly `step5-work/tmp/` caches),
   `.pytest_cache/`, `dev/.tmp-test*` (already removed).
5. After porting, re-run `scripts/qualification_manifest.py` on the Mac and compare against
   a FRESH manifest — do NOT reuse the stale `candidate-20261130` manifest (it is stale for
   exactly the two `.cjs` files, §8.4). Record the new overall hash.

### 8.2 Migration order — 0007 → 0014, in order, never skipping

The Mac is on head **0007**. Apply each migration in order against the COPY first (§8.0 step 3),
then the live DB. Head after integration: **0014**.

| Step | Migration | What it does to Mac data (verify per §8.3) |
|---|---|---|
| 1 | `0008_collection_roots.py` | New `collection_roots` table. No existing rows touched. |
| 2 | `0009_sbom_scan_finished_at.py` | Adds `SbomScan.finished_at`. Existing scans keep NULL until re-run. |
| 3 | `0010_g2_osv_requalification.py` | G2 requalification: defective OSV scans are requalified (grype untouched, 1 audit event). Verify the requalification happened and the audit event exists. |
| 4 | `0011_sbom_target_sealed.py` | Adds `target_sealed`; sealed-target storage from here on. **Pre-existing `sbom_scans` rows with secret-bearing targets are NOT backfilled** (documented in the migration) — a repair sweep is a separate follow-up if wanted. |
| 5 | `0012_domain_relationships.py` | Creates 5 tables (`domain_relationships`, `incidents`, `containment_policies`, `hardening_recommendations`, `release_rebuilds`). Backfill only of derivable edges; everything else stays absent. |
| 6 | `0013_step3_pages.py` | Creates `vulnerability_finding_reviews` + `recovery_selections`; adds `incidents.finding_id` (NULL for old incidents); status CHECK widened to include `contained`. An old open incident keeps `finding_id` NULL; `contained` becomes legal only after upgrade. |
| 7 | `0014_pg_destination_allowlist.py` | **NEW — Option 2 allowlist store.** Creates `pg_destinations` + `pg_destination_audit` + 3 indexes; adds `data_sources.destination_revoked` (False/0 default). **No backfill:** existing sources start unflagged and are re-evaluated on their next test/sync/connect. **No existing Mac postgres source is auto-authorized** — see §15. |

Downgrade notes (do NOT downgrade the live Mac DB casually): 0013→0012 maps `contained`→
`investigating` (information loss on re-upgrade is inherent); 0012→0011 archives `incidents`
(`incidents_0012_archive`, restored on re-upgrade) but **destroys operator-created
`containment_policies` rows** (known remaining limitation — do not downgrade below 0012 on a
workspace holding containment policies you intend to keep); 0014→0013 drops the allowlist
tables and the `destination_revoked` column (approvals are lost; re-approval would be needed
on re-upgrade). The 0014 chain verification (fresh install to head 0014, empty autogenerate
diff, upgrade 0013→0014, downgrade 0014→0013) is owed by the backend worker before any port —
do not port 0014 on the strength of the migration file alone.

### 8.3 Verification after integration (on the Mac)

Run in this order; any failure stops the port (restore from the §8.0 backups and report).

1. **Source integrity.** `python3 scripts/qualification_manifest.py <new-manifest.json> &&
   python3 scripts/qualification_manifest.py <new-manifest.json> --verify` exits 0 on the
   merged tree; record the new overall hash. Then diff the new manifest against the pre-port
   manifest (§8.0 step 1): every difference must be an expected ported file from the drift
   inventory — an unexpected difference means the Mac moved during the port or a file was
   copied wrong.
2. **Migrated-data checks.** `alembic current` == `0014`. Row counts for `data_sources`,
   `inventories`, `contracts`, `assessments`, `sbom_scans`, `incidents` equal the pre-migration
   counts (§8.0 step 2). The 0010 requalification audit event exists. A sealed-target write
   stores redacted (plant a test scan target through the app, never by hand-editing the DB).
   An old open incident still has `finding_id` NULL and can move to `contained`.
   `pg_destinations` and `pg_destination_audit` exist and are EMPTY; every
   `data_sources.destination_revoked` is False. No `sbom_scans` row was backfilled by 0011
   (expected — see §8.2 step 4).
3. **Regression subset on the Mac** (full backend suite is a Phase 6-track job, ~100 min —
   not this step): frontend suite (`node --test tests/*.test.mjs`, expect 111/111) + build
   green; backend lab suites (`test_integrated_lab.py`, `test_local_recovery_lab.py`,
   `test_postgres_lab.py`, `test_payments_release_runtime.py`); collection lifecycle
   (`test_collection_lifecycle.py` — diff dev's reconstruction against the Mac original
   first, §4.3); Step 1/2a/3 suites (`test_step1_*.py`, `test_step2a_*.py`,
   `test_step3_pages.py`, `test_b4_owner_gate_put.py`); migration-chain scripts
   (`dev/acceptance/step2a-migration-chain.py`, `step3-migration-chain.py`, plus the 0014
   chain script once the backend worker supplies it). Use the single TMPDIR arrangement
   (`mkdir -p /var/tmp/qual-suite && chmod 0755 /var/tmp/qual-suite`, `TMPDIR=/var/tmp/qual-suite`)
   — `/tmp` is a 512 MB tmpfs and fills; see HANDOVER §13.
4. **`.cjs` browser qualification (see §8.4).** Run on the Mac with Docker + Postgres running.
5. **The three complete demo inventories + the 2.0 recoverability dashboard run** (owed on
   their own track): import `demo-inventory.json` / `-safe.json` / `-safe-complete.json` via
   the Inventory import UI and run the recoverability checks; verdicts come back before the
   UI run counts as verified.

### 8.4 The two `.cjs` files — integration status at port time

- **Current bytes (verified 2026-12-01):** `scripts/qualify_operational_ui.cjs`
  SHA-256 `23a8bf2d44ba35fa1ce3990e61e32afab5e00bd3d212251d682ccc7c7492a346` (7,027 B);
  `scripts/qualify_payments_browser.cjs`
  SHA-256 `0931d1d16f517cc21af8d6997f5535d1631fea9a3f4eb1a51f6422bd2797156a` (7,413 B).
  Both unchanged since 2026-11-30 16:27:32/40Z and byte-identical to the preserved copies in
  `dev/evidence/mac-20261130/`. Both still differ from the `candidate-20261130` manifest —
  that manifest is stale for exactly these two files; re-freeze it on the Mac (§8.1 step 5).
- **Disposition:** `qualify_operational_ui.cjs` → **INTEGRATE** (all 3 former hard failures
  cleared: `demo-inventory-safe-complete.json` exists on the Mac with the right shape —
  `payload.account_id 123456789012`, `collected_at 2026-11-20T10:00:00Z`, 9 resources,
  SHA-256 `ce2305f7fd585fb56b9ca7012bc5dcaa88b6b188512bea24f5ca33595e767e49` — port it with
  the script; `View inventory` link now in `DataSources.tsx:430`; Postgres lab section now
  in dev — Database-engine + Failure-scenario selectors, `local_postgres_lab` flag, 409 gate).
  `qualify_payments_browser.cjs` → **INTEGRATE with the `corrupt` profile decision-gated**
  (pairs-length-6, Failure-scenario selector, `CSX_LAB_QUALIFICATION_CONTROLS` path,
  trust-v2 image pins all landed; the `corrupt` profile still conflicts with dev's workflow
  gate — see below).
- **Port steps:** copy both files byte-exact into `dev/scripts/` (verify the hashes above
  after copying; do not edit their content) + copy `demo-inventory-safe-complete.json` into
  `dev/` in the same change; `node --check` both files.
- **Mac live run (required before calling them integrated):** with Docker + Postgres running
  and `CSX_LOCAL_POSTGRES_LAB=1`, run all 7 profiles + `operations`; require
  `payments-browser-<profile>.json` + `.png` for every profile except `corrupt`, plus
  `operations.json` + screenshots with 0 `pageerror`s and 0 overflows. **First re-run
  `python3 scripts/scan_payments_releases.py`** for the `real` profile: dev's release-2.0
  digest is the reconstruction `7dd52701…`, not the Mac's `0a466f1c…` (M9 re-pin deviation),
  and native advisory evidence must be regenerated for the new digest.
- **Known-failing profile:** `corrupt` expects `backup_integrity_failure` → a selection with
  point `archive`, but dev's workflow blocks (`outcome "blocked"`, `software_selection` None;
  `backend/app/lab/interface.py:63`, `workflow.py:223,249,252,297`). **UNRESOLVED — needs a
  decision:** add an archive-fallback restore path (real product change, needs design
  sign-off) or adapt the `.cjs` expectation to `blocked`. Until that decision lands, the
  `corrupt` profile is expected to fail; do not claim browser qualification passes while it
  is unrun or failing.

### 8.5 Mac-side acceptance (owed, not done here)

Live OSV re-scan as the real-world proof of S1; live Postgres + Docker discovery
qualification; Docker image execution (`image_runtime.execute`); the `.cjs` browser
qualification (§8.4); real VoiceOver run (checklist in
`dev/acceptance/step5-usability-a11y-report.md`); axe-core sweep; full backend suite +
frontend suite on the Mac; the three complete demo inventories + the 2.0 recoverability
dashboard run (§8.3 step 5).

### 8.6 Explicit remaining limitations (unchanged by the re-snapshot, restated)

- **No PASS/ACCEPT verdict for this candidate.** Phase 6 independent final qualification
  has NOT run on this candidate (it runs separately against the frozen `qual-final2/` copy).
- **Docker absent in this VM** — all Docker-dependent functionality is EXPLICITLY UNQUALIFIED
  here; it must be qualified on the Mac (§8.5).
- **`demo-inventory-safe-complete.json` is still absent from dev/** (port it with the `.cjs`
  files, §8.4 — it exists on the Mac).
- **Decisions owed:** owner-gate scope (extend to all kinds + scans vs record postgres-only
  as accepted constraint); `.cjs` corrupt profile vs workflow gate (§8.4); single
  terminal-state writer; docs/`README.md` copy; invalidated-edge restoration schema decision;
  keep the `CSX_LOCAL_POSTGRES_LAB` gate vs make the Postgres lab unconditional.
- **Real screen reader, real mobile-device touch, axe-core sweep:** not verifiable in this VM.
- **Live cloud-provider behavior:** nothing here is live-cloud evidence.
- **Pre-revision `sbom_scans` rows with secret-bearing targets are not backfilled** by 0011.
- **0012→0011 downgrade destroys operator containment-policy data** (HANDOVER §14H).

---

## 15. Fix-round addition (2026-12-01) — Migration 0014: PostgreSQL destination allowlist (Option 2)

**Addition, not a silent edit:** the item below is a fix-round change to `dev/` in progress at
the time of the 2026-12-01 Mac re-snapshot; no earlier handover section was rewritten.

- **Decision:** the user chose Option 2 — a secure PostgreSQL destination allowlist store —
  replacing the r4 fail-closed public-only policy for postgres destinations.
- **What arrives via the handover:** migration `0014_pg_destination_allowlist.py`
  (`revision = '0014'`, `down_revision = '0013'`) + new allowlist routes + allowlist UI.
  The migration creates `pg_destinations` (one approved destination per row: host, port, kind
  `localhost`/`private`/`public`, `resolved_addresses` at approval time for DNS-rebinding
  protection, label, `approved_by`, `approved_at`, `revoked_at`/`revoked_by`, notes) and
  `pg_destination_audit` (one row per approve / revoke / use / denial; `detail` holds counts
  and kinds only, never a DSN or credential) + 3 indexes, and adds
  `data_sources.destination_revoked` (visible flag set when a postgres source's destination
  stops being authorized, cleared when it authorizes again).
- **Authorization rule:** a postgres DSN is authorized only when every effective (host, port)
  it names matches an active (non-revoked) `pg_destinations` row exactly — no wildcards, no
  unrestricted private-network access. A public destination with no allowlist entry is
  rejected exactly like a private one. `validate_postgres_host` survives only as the fallback
  for direct adapter calls made without an allowlist; every application path
  (create/test/sync/connect) consults the allowlist.
- **State at re-snapshot (2026-12-01 04:20–04:23 UTC):** the migration file + `database.py`
  models exist in dev/. Routes began landing during the snapshot (`main.py:671+` allowlist
  section, `list_pg_destinations` at `:698`, enforcement gates at `:645/:654` and `:801/:809`
  as of 04:23:02 UTC) — route completeness is NOT established here. **No allowlist UI
  exists in `frontend/src/` yet** (0 hits across all `.tsx` at 04:23 UTC). The 0014
  chain verification (fresh install to head 0014, empty autogenerate diff, upgrade
  0013→0014, downgrade 0014→0013) is owed before any port.
- **NO existing Mac postgres source is auto-authorized.** The allowlist starts EMPTY on the
  Mac: `pg_destinations` and `pg_destination_audit` must be empty after migration, and every
  `data_sources.destination_revoked` must be False. Existing Mac sources start unflagged and
  are re-evaluated on their next test/sync/connect — a source whose destination was never
  allowlisted will then be flagged `destination_revoked` and refused until the owner approves
  it. **On the Mac, the owner must explicitly approve each postgres destination after
  integration (default-deny)** — including the lab destination `127.0.0.1/payments` recorded
  in the Mac's 2026-11-30 Postgres discovery, if it is to be used as a source. No Mac
  postgres source should be silently trusted, and no approval may be pre-seeded from the VM:
  approval requires the owner's action on the Mac, recorded with `approved_by`/`approved_at`
  and an audit row.
- **Gap recorded at re-snapshot:** the Mac's configured `data_sources` rows could not be
  enumerated from the VM (the device API refused the live-DB upload, HTTP 403). At port time,
  enumerate the Mac's data sources on the Mac itself (Data Sources page or API) and record
  each postgres destination's (host, port) before any allowlist approval — do not assume the
  lab `127.0.0.1/payments` is the only one.

---

*End of HANDOVER draft. Source report: `dev/acceptance/mac-resnapshot-2026-12-01.md`.*
