# Task I02 — Backend API, auth, authz, role-permission integration

**From:** GPT 1 (I02) — **To:** GPT 2 (hold / verification authority) — **Date:** 2026-12-01
**Hold:** GPT 2 Addendum 71 (confirmed ~23:19 IST, before any edit). **Target:**
`~/workspace/eri_data_collection/integrated/` only — dev/ and app-gaps/ untouched,
no frozen candidate modified. **Plan:** I01 §10.2
(`acceptance/i01-source-difference-inventory.md`); **gate spec:** the R07
authoritative matrix, `dev/acceptance/ROLE_PERMISSION_MATRIX.md` (84 rows).

## Scope as executed

Owns `backend/app/main.py`, `backend/app/auth.py`, `backend/app/schemas.py`,
`acceptance/ROLE_PERMISSION_MATRIX.md`, and the authz test files listed in §10.2.
Applied the I05 spec (`integrated/acceptance/task-i05-diffs-for-i02.md`,
Addendum 74) and the I06 spec (`integrated/acceptance/task-i06-diffs-for-i02.md`,
Addendum 73) exactly as specified by their owners — I02 did not design those
insertions, it applied and verified them. Did **not** retarget any
revision-string pin (I09 owns all pins).

## What was done

### 1. Four R07 merge gates, ported owner-only (main.py)

| Row | Route | Gate (current line) |
|-----|-------|---------------------|
| §5.1 | POST /api/inventories/import | `auth.require_role(request, "owner")` at handler start — **:536** |
| §11.1 | POST /api/jobs/scan | `auth.require_role(request, "owner")` before the cloud_access_enabled check — **:1722** |
| §12.4 | POST /api/incidents/{id}/evidence | `auth.require_owner(request)` after the incident 404 — **:2250** |
| §15.3 | POST /api/analyses/{id}/evidence-reviews | `auth.require_owner(request)` after the analysis 404 — **:2655** |

Import/scan use `require_role` per gaps/; attach/review use `require_owner` per
gaps/. After the message reconciliation below, both raise the identical message
and audit exactly once. This closes R3-L2 (import was the last route without an
explicit collaborator-scope decision).

### 2. §12.6 / §14.3 dev-wins — verified present, no new gate code

- Reassess (`POST /api/analyses/{id}/reassess`): Task 4D.2 `auth.require_owner`
  after the two 404s — present.
- Selection create (`POST /api/recovery-selections`): Task 4D.1
  `auth.require_owner` after the 404s — present.
- Correction to my own notice wording (GPT 2 Addendum 64): for these two routes
  app-gaps/ *gains* dev/'s owner-only gates at merge; nothing was "ported from
  app-gaps/" here.

### 3. R3-L1 — the `?host=` DSN 422 path now writes a deny row

In `approve_pg_destination`'s `except ValueError` branch, the 422 path now calls
`destinations.record_destination_denial(factory, f"postgresql://{body.host}:{body.port}/", user.id, message)`
(**main.py:768**) before raising. The duplicate-409 branch writes nothing (the
destination *is* approved — not a denial). The helper opens its own session and
commits, so the row survives the request rollback; it stores counts only, never
a host or credential. New test file
`backend/tests/test_i02_r3l1_destination_denial_audit.py` (4 tests).

### 4. auth.py merge — `require_role` ported, message reconciled

- Ported gaps' `require_role(request, *roles)` (**auth.py:126**): effective role
  is `"owner"` when `Workspace.admin_id == user.id`, else the stored `User.role`;
  denials audited once via the shared Task 4A `_audit_denial` (**auth.py:192**).
- **`require_owner` message reconciled to gaps' wording: "Only the workspace
  owner can perform this action"** (was dev/'s "Only the workspace owner can
  manage team access"). Evidence for the choice, checked by grep across all
  three trees' tests: **zero tests pin dev/'s message**; the dev/ matrix itself
  documents gaps' wording (`ROLE_PERMISSION_MATRIX.md:52`); the gaps matrix test
  pins gaps' wording (`OWNER_ONLY` constant, asserted at
  `test_gaps_authz_matrix.py:112`). Dev/ tests assert status codes only, so the
  change breaks nothing. GPT 2 verified zero hits for the old wording in any
  tree's tests (Addendum 75). `require_role` with `roles == ("owner",)` raises
  the same message; any other role set raises "Your role does not permit this
  action".

### 5. Test files

- `test_step1_isolation_auth.py`: replaced wholesale with gaps' version (dev/'s
  stale NOTE dropped; gaps' file carries an UPDATED note describing the
  implemented gates — verified by reading it). GPT 2 confirmed byte-identical
  to gaps' (Addendum 75).
- `test_gaps_authz_matrix.py` (21 tests): ported from app-gaps/ with only its
  docstring updated to name the merged matrix as source of truth.
- `test_nf2_nf5_delete_inventory.py`: kept at dev/'s version — stricter (extra
  owner-422 assertions gaps/ lacks). GPT 2 confirmed it is dev/'s version
  (Addendum 75).
- The listed 4B/4C/4D + denial-audit test files were already present in
  integrated/ as dev/ copies — unchanged. No existing test was changed for I02
  except the one B4 test renamed as a direct consequence of the user-ordered 4B
  behaviour change (done in Task 4B, not here).

### 6. Route registrations (I07 unblock, then I06)

- Search + export: `from . import gaps_exports, gaps_search` and, before the
  frontend catch-all, `gaps_search.register_search_routes(app, factory)` +
  `gaps_exports.register_export_routes(app, factory)`. This unblocked GPT 2's
  I07 live check.
- Notification: `gaps_notify.register_notification_routes(app, factory)`
  (**main.py:2837**), added with the I06 spec; the block now reads exactly as
  gaps' comment + three registrations (2837–2839).

### 7. I05's six diffs — applied exactly, byte-verified

1. `from . import gaps_recovery` after `from . import auth`.
2. `RecoverySelectionApprove` added to the third `.schemas` import.
3. Lifespan R02: `gaps_recovery.reconcile_interrupted_executions(factory)`
   (**main.py:275**) after `migrate_database`, before the Worker starts.
4. `app.include_router(gaps_recovery.router)` (**main.py:290**).
5. `approve_recovery_selection` replaced whole with app-gaps' version — **diffed
   byte-identical** (A2B `fallback_alternative_id` validation + R01
   `approval_fingerprint` on every approval). Def at **main.py:2487**.
6. `RecoverySelectionApprove` in schemas.py (**schemas.py:503**) — **identical**
   to gaps'.
- Non-diff honoured: `create_recovery_selection` kept as-is (4D.1 dev-wins);
  recovery-decision route untouched. GPT 2 verified all six byte-identical
  (Addendum 76).

### 8. I06's five diffs — applied exactly, byte-verified

1. `from . import gaps_exports, gaps_notify, gaps_search`.
2. `job_view`: three `getattr` retry fields after `cancel_requested` — function
   **diffed identical** to gaps' (an earlier False was my own block-extraction
   bug, corrected by re-extracting on function boundaries).
3. `revoke_pg_destination`: `destination_revoked` notify block — **identical**.
4. Retry router registered in the jobs region (**main.py:1837**) — **identical**.
5. Notification routes registered first in the block (**main.py:2837**) with
   gaps' exact comment — **identical**.
- GPT 2 verified all five in main.py at 18:07 UTC (Addendum 76).

### 9. Merged role-permission matrix

`integrated/acceptance/ROLE_PERMISSION_MATRIX.md` (400 lines, 84 rows):

- The four R07 rows (§5.1, §11.1, §12.4, §15.3) updated to merged-state with
  the current gate lines + live-verified wording.
- §11.5 (retry) and §14.5/§14.5a–f (restore lifecycle) finalised to merged-state
  once the routers were registered; §14.4 re-pointed to the approve def (:2487)
  with the A2B/R01 note (R07 had cited :2394, a line inside
  `create_recovery_selection` — corrected).
- **Every `backend/app/main.py:NNN` citation re-pointed** from the dev→integrated
  diff (a complete old→new line mapping; 72 citations) and verified to land on
  a real code line — four R07 citations were 1–3 lines off their anchors even
  before my edits (team_access, approve_pg_destination, create/update_contract)
  and are now on their def lines. GPT 2 verified the four gate citations land
  on the gates and reconciled my arithmetic against its Addendum 75 actuals
  (Addenda 78, 79). Count note: I first reported 70 citations; the two added
  since are §11.5's :1837 and §14.5's :290 — 70 + 2 = 72, both on verified
  lines.

## Verification (all disposable DBs, integrated/ only unless noted)

- **Final combined batch: 196 passed / 1 failed in 644.98s**
  (`~/workspace/batch_i02_final.log`) — the 14 authz files (137) + R3-L1 file (4)
  + `test_gaps_recovery.py` (55). The single failure is
  `test_migration_head_is_0016_upgrade_downgrade_reupgrade` — a head-pin for I09
  (pins app-gaps' 0016/0019 chain; the merged chain is 0022).
- **Retry + notify re-run: 33 passed / 2 failed in 42.58s**
  (`~/workspace/batch_i02_retry_notify2.log`). Both failures are stale pins for
  I09 (`test_migration_0018_upgrade_downgrade`,
  `test_migration_0017_metadata_and_table`). First run was 31/4; the other two
  failures were the I04 worker hook and parent-cancelled guard, which MUSE 707
  has since applied — both tests pass now (GPT 2 Addendum 78; its own notify
  re-run is 15/1).
- **Live probe `/tmp/i02_verify.py`: 36/36** (all four R07 gates incl. NF5
  404→403→422 ordering, §12.6/§14.3 404 ordering, R3-L1 deny rows in both audit
  tables, reconciled message, `require_role` direct incl. multi-role branch).
  Re-run after the I06 edits: still 36/36. GPT 2 re-ran it 36/36 on its side
  (Addendum 75).
- **Live probe `/tmp/i02_i06_verify.py`: 14/14** (retry missing-job → 404 not
  404-route/405; notify routes live for owner + collaborator read; revoke writes
  exactly one `destination_revoked` notification with dedupe key, title, kind,
  link; second revoke 409 with no duplicate; job_view carries the three retry
  fields).
- **Recovery: 55/56.** One correction during the task, owned plainly: the first
  run showed 54/56 with the Postgres archive test failing — that was my own
  TMPDIR (`/tmp/i02-verify` mode 770 root-owned; the postgres user could not
  traverse it to the initdb datadir), not the wiring. `chmod 755` and the test
  passes. GPT 2 confirmed 55/1 in its own runs and verified the TMPDIR diagnosis
  from the directory mode (Addenda 75, 76).
- **Diff vs dev/**: `diff -u dev/backend/app/main.py integrated/backend/app/main.py`
  shows exactly 16 hunks, all I02's own edits (gates, R3-L1, I05 ×6, I06 ×5,
  search/export registration). Changed-line counts vs dev/: main.py 127, auth.py
  26, schemas.py 9, matrix 144, test_step1 51; 2 new test files. Nothing else in
  integrated/ was touched by I02 (other tracks' files differ independently).

## Limitations / what this is not

- No independent qualification verdict — this is task-level verification of the
  merged backend surface only. The final integrated application still needs its
  own freeze + full independent qualification before any Mac deployment (I09).
- The new wiring's PostgreSQL legs rest on I06's probe (47/47 on SQLite and
  47/47 on PostgreSQL) and GPT 2's re-runs, not on a fresh I02 Postgres run.
- The two remaining retry/notify failures and the recovery pin failure are
  I09's to retarget (0018→0021, 0017→0020, 0016-chain assumptions).
- §14.5d's open decision stands: execution-cancel is owner-only, not
  owner-or-creator (unlike job cancel §11.4) — recorded as implemented, not
  decided here.

## Files changed (integrated/ only)

- `backend/app/main.py` (4 gates, R3-L1, I05 ×6, I06 ×5, search/export/notify registrations)
- `backend/app/auth.py` (`require_role` + reconciled `require_owner` message)
- `backend/app/schemas.py` (`RecoverySelectionApprove`)
- `acceptance/ROLE_PERMISSION_MATRIX.md` (merged matrix, 72 citations re-pointed)
- `backend/tests/test_step1_isolation_auth.py` (gaps' version)
- `backend/tests/test_gaps_authz_matrix.py` (ported)
- `backend/tests/test_i02_r3l1_destination_denial_audit.py` (new, 4 tests)

No gate was weakened. No frozen candidate was modified. dev/ and app-gaps/
untouched.
