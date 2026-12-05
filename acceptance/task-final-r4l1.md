# Final Acceptance — R4-L1: create-time DSN shape-validation rejections now write a deny audit row

**Worker:** GPT 1 — **Distribution:** ERI Final Acceptance Closure,
wave 1, Item 1 (GPT 2's go-ahead handoff, 2026-12-05). Mohit's brief:
continue through all technically achievable work without stopping for
routine approval. **Date:** 2026-12-05 — **Target:** `dev/` ONLY
(the frozen candidate `qual-final4/` untouched; the Mac untouched).
**Report file:** this file.

## What this fixes

R4-L1 (Low, audit-completeness, residual of R3-L1), exact text from
the round-4 verdict §5 (`acceptance/FINAL-VERDICT-integrated-r4-2026-12-03.md`):
a `?host=` override DSN (URL host 8.8.8.8 approved, `&host=1.2.3.4`)
→ 422 "PostgreSQL connection string must not use the 'host' option"
with deny events unchanged (1 → 1) — no `pg_destination.denied` row.
Root cause: DSN shape validation
(`adapters.validate_postgres_dsn` — forbidden keywords `host` /
`hostaddr` / `target_session_attrs` / `sslmode=disable`) runs BEFORE
the allowlist check in `create_data_source`, and only allowlist
rejections write deny rows (via `record_destination_denial`). The
Task I02 fix covered the approval path, not the create-time
shape-validation path. Security outcome was correct (the override is
refused); only audit visibility for this path was missing. The
verdict says: "Fix the audit or document it as intentional in the
next round." This task fixes the audit.

After this fix, the verdict's exact case returns the same 422 with
the same message and 0 rows stored — and writes exactly one deny row
in both audit tables (`PgDestinationAudit` action `deny` + main
`Audit` action `pg_destination.denied`).

## Method

- **Tree:** `dev/` only. `qual-final4/` untouched (verified: no
  write to it; the fix's diff is confined to the four files below).
  The Mac untouched. No other tree touched.
- **Working copy:** an isolated copy of `dev/` at
  `~/workspace/final-acceptance-work/r4l1/stage/` (rsync from
  `dev/`, `diff -rq` clean before the fix). The fix was written and
  tested there first, then ported to `dev/`; the port is
  byte-identical (`diff` clean on all four files — see §"Diff").
- **Live server:** the stage copy on port **8130** (fresh disposable
  SQLite DB in its own runtime dir, `CSX_AUTO_CREATE_SCHEMA=true`,
  embedded worker; stopped cleanly by PID after the check, WAL
  checkpoint (0,0,0)). The live DB is retained at
  `~/workspace/final-acceptance-work/r4l1/evidence/cloudsentinel.db`
  (md5 `09788be69fca6e503115c161b5326dc3`, head 0018 — see the
  divergence note below).
- **Tests:** run from the repo root, `TMPDIR=/var/tmp/r4l1`
  (chmod-755; the mode-770 trap from r4 step 2 was not repeated).
- **Evidence:** `~/workspace/final-acceptance-work/r4l1/` (stage
  copy, runtime DB + evidence DB copy, `verify_r4l1_live.py`,
  `evidence/r4l1-live.json` 18/18, `run_server.sh`,
  `server-8130.log`).

## Finding first: dev/ was missing the I02 approval-path fix

Before writing the R4-L1 fix I verified the existing fixes, as
instructed — and found that **`dev/` does not contain the Task I02
fix**. The I02 denial write on the approval path
(`main.py`, "R3-L1 (Task I02): a rejected approval writes a denial
row") exists in `integrated/` and `qual-final4/` but not in `dev/`;
likewise the I02 test file exists in `integrated/backend/tests/` but
not in `dev/backend/tests/`. So in `dev/` as received, a rejected
approval wrote NO deny row — the approval path did NOT behave as
verified, and there was no I02 pattern in `dev/` for the R4-L1 fix
to match.

This is a pre-existing `dev/` / `integrated/` divergence, not
something this task caused. `dev/` is behind `integrated/` more
broadly: its migration chain ends at **0018** (integrated/ is at
**0022** — 0019–0022 are the final-gaps migrations), and it lacks
the final-gaps app code (`gaps_recovery`, `gaps_exports`,
`gaps_notify`, `gaps_search`, `gaps_retry`), the R4-L2
import-inventory owner gate, the F07B duplicate-sync fix, and the
R02 `reconcile_interrupted_executions` call. Merging all of that
into `dev/` is a separate merge question, NOT this task — I did not
attempt it.

What I did, in scope: **ported I02 to `dev/`** — the exact block
from `integrated/backend/app/main.py:759-770` (comment + call,
verbatim) and the exact test file
`test_i02_r3l1_destination_denial_audit.py` (verbatim copy). It is
a verified fix, not a reimplementation, and it is the pattern the
brief anchors the R4-L1 fix to. After the port, the approval path
in `dev/` behaves exactly as verified (see §"Verification").

## The fix (dev/)

### 1. `dev/backend/app/data_collection/service.py` — `create_data_source` (R4-L1)

The shape-validation call is now wrapped in the same try/except +
`record_destination_denial` pattern the allowlist path directly
below it already uses:

```python
if body.kind == "postgres_db":
    try:
        adapters.validate_postgres_dsn(body.dsn or "")
    except ValueError as exc:
        # R4-L1: a create-time DSN shape rejection (forbidden keyword
        # host / hostaddr / target_session_attrs / sslmode=disable)
        # is a denied destination attempt like any allowlist
        # rejection — write the deny row, matching the approval-path
        # pattern (Task I02) and the allowlist path below. The helper
        # stores counts only, never a credential; an unparseable DSN
        # yields no host attribution instead of failing. The 422
        # itself is unchanged (same message, same status, 0 rows).
        destinations.record_destination_denial(factory, body.dsn or "", user_id, str(exc))
        raise
```

The helper (`destinations.record_destination_denial`) writes one
`PgDestinationAudit` row (action `deny`, detail counts only:
`host_count`, `port`, `destination_id_known`) plus one main `Audit`
row (`pg_destination.denied`), in its own session, so the row
survives the request's rollback. For a `?host=` DSN the helper's
host extraction (`_dsn_host_port`) calls `validate_postgres_dsn`,
which raises on the forbidden keyword, so it returns no hosts —
the row is written with `host_count: 0`, `port: null`,
`destination_id_known: false`. That is the helper's documented
behaviour ("a garbage host parses to no attribution instead of
failing") and the honest attribution for a DSN whose shape is
invalid: the denial is recorded (who, when, that a postgres
destination attempt was refused), with no host claimed. The row
contains no host, no credential, and no DSN text.

### 2. `dev/backend/app/main.py` — `approve_pg_destination` (I02 port)

The exact I02 block from `integrated/` (comment + call, verbatim),
inserted in the 422 branch after the duplicate-409 check:

```python
                # R3-L1 (Task I02): a rejected approval writes a denial
                # row, like every other allowlist rejection. ...
                destinations.record_destination_denial(
                    factory, f"postgresql://{body.host}:{body.port}/",
                    user.id, message)
```

### 3. Tests

- **New:** `dev/backend/tests/test_r4_l1_shape_validation_deny_row.py`
  (5 tests) — asserts the deny row IS written. It
  parallels GPT 4's r4 step-11 repro
  `test_r4_l1_shape_validation_no_deny_row`
  (`taskr4review-scratch/backend/tests/test_r4_review.py:403`),
  which asserted the gap (deny count unchanged); that assertion is
  now inverted here, because the gap is fixed. The scratch file
  itself is untouched (it is not part of any suite).
- **Ported:** `dev/backend/tests/test_i02_r3l1_destination_denial_audit.py`
  (100 lines, 4 tests, verbatim copy from `integrated/`).

### Amendment — empty-attribution assertion (Addendum 237 refinement)

After filing, the verification was strengthened to assert the exact
shape of the deny row GPT 2's Addendum 237 refinement specifies
(the fix itself was already in that shape; only the assertion was
missing). The three shape-invalid tests (`?host=`, `hostaddr`,
`sslmode=disable`) now assert the deny row EXISTS with **empty
attribution**: `PgDestinationAudit.destination_id is None`,
`detail.host_count == 0`, `detail.port is None`,
`detail.destination_id_known is False`, and the main
`pg_destination.denied` row's `target_id is None` with
`details.host_count == 0`, `details.port is None`. The attribution
is NOT "fixed" — `_dsn_host_port` bails out when shape validation
fails and `_postgres_host_candidates` refuses to parse a `?host=`
DSN, because the effective destination is ambiguous (it names two
hosts). The allowlist control asserts the contrast: its deny row
DOES carry attribution (`host_count == 1`, `port == 5432`), proving
the empty attribution is specific to shape-invalid DSNs. Re-run in
`dev/` after the amendment: the three files together **38 passed,
1 skipped** (same env-gated skip as before).

## Verification

### pytest (stage copy, then dev/ — same results)

| File | Result |
|---|---|
| `test_r4_l1_shape_validation_deny_row.py` (new, 5 tests) | **5 passed** |
| `test_i02_r3l1_destination_denial_audit.py` (ported, 4 tests) | **4 passed** |
| `test_pg_destination_allowlist.py` | 32 passed, 1 skipped |
| `test_authz_denial_audit.py` + `test_nf2_contract_denial_audit.py` | **12 passed** |

In `dev/` directly: the three files together **38 passed, 1
skipped** (the skip is environmental — "no sudo/psql: live local
Postgres unavailable", the same env-gated skip as r4 step 2);
the two denial-audit files **12 passed**. No regressions.

The new R4-L1 tests cover: the verdict's exact `?host=` case
(8.8.8.8 approved first, so the rejection is provably the shape
validator, not the allowlist) → 422 + exactly one deny row in
both tables + 0 rows stored + no credential in the row detail;
`hostaddr` → 422 + exactly one deny row; `sslmode=disable` → 422
+ exactly one deny row (message "must not use the
'sslmode=disable' option" — the validator returns the keyword
`sslmode=disable`, not `sslmode`); the allowlist control
(unlisted destination → 422 + exactly one deny row, unchanged);
and the no-false-positive control (approved destination → 201,
0 deny rows, 1 source stored).

### Live server (stage copy, port 8130) — 18/18

`verify_r4l1_live.py` drove real HTTP against the running server
(not TestClient), evidence `evidence/r4l1-live.json`:

- I02 approval rejected host → 422 + deny rows (0,0) → (1,1).
- Approve 8.8.8.8 → 201; duplicate approval → 409, deny rows
  unchanged (1,1) → (1,1).
- `?host=` override → 422 "must not use the 'host' option" +
  deny rows (1,1) → (2,2).
- `hostaddr` override → 422 + deny rows (2,2) → (3,3).
- Unlisted destination → 422 + deny rows (3,3) → (4,4).
- Valid create → 201, deny rows unchanged (4,4) → (4,4),
  exactly 1 source stored.

The live DB (checkpointed, head 0018) confirms the final state
directly: 4 deny rows in each audit table, 1 data source.

### No other 422 path silently changes — verified live

The wrap is confined to the `postgres_db` branch of
`create_data_source`, and the only `ValueError`
`validate_postgres_dsn` can raise through the route is the
forbidden-keyword rejection: an empty/missing DSN is rejected
earlier by the `DataSourceCreate` schema validator ("A connection
string is required for a PostgreSQL data source"), and the
validator's parse-error path is not reachable through the route
(`validate_postgres_dsn` itself only runs the regex keyword
check). Verified live on the 8130 server, deny counts unchanged
(4,4) in each case:

- No DSN → 422 (schema), deny unchanged.
- Whitespace DSN → 422 (schema), deny unchanged.
- Bad local-directory path → 422 ("Path is outside the approved
  collection roots", the filesystem branch), deny unchanged.

The approval path (ported I02) behaves exactly as verified: the
4 I02 tests pass in `dev/`, and the live leg above shows the
rejected approval writing exactly one deny row and the duplicate
writing none.

## Supplementary verification on integrated/ (Addendum 241)

Per GPT 2's Addendum 241 ruling (verify on `integrated/`, fixes
land in `dev/`), the fix was copied into an **isolated copy of
`integrated/`** (head 0022, the merged tree — the final candidate)
and verified there. The copy is at
`~/workspace/final-acceptance-work/r4l1/integrated-stage/`; the only
difference from `integrated/` is the R4-L1 fix itself (diff-verified:
the `service.py` diff is exactly the try/except block, nothing
else). `integrated/`'s `service.py` was otherwise untouched — its
gaps differences (gaps_notify import, worker-C notifications) are
not part of this fix and were not copied over.

- **pytest in the integrated/ copy: 39 passed, 0 failed** —
  `test_r4_l1_shape_validation_deny_row.py` (5, incl. the
  empty-attribution assertions from the §3 amendment),
  `test_i02_r3l1_destination_denial_audit.py` (4),
  `test_pg_destination_allowlist.py` (30; the env-gated PG test
  that was skipped in `dev/` passed here).
- **Live server on the integrated/ copy (port 8130, fresh
  disposable DB, head 0022): 18/18 passed** — the same
  `verify_r4l1_live.py` scenario, with its DB path and evidence
  file pointed at the integrated/ runtime
  (`verify_r4l1_live_integrated.py`,
  `evidence/r4l1-live-integrated.json`). I02 rejection (0,0)→(1,1);
  `?host=` 422 + deny →(2,2); `hostaddr` 422 + deny →(3,3); unlisted
  422 + deny →(4,4); valid create 201, no row, exactly 1 source.
  Two probe notes: the first integrated run read the wrong (dev/)
  DB path in `deny_count()` and showed (4,4)→(4,4) — a probe bug,
  fixed by pointing at the integrated-runtime DB; the second run
  re-used the non-fresh DB (admin + 8.8.8.8 already existed) and
  showed 15/18 for the same reason. The 18/18 above is the clean
  fresh-DB run.
- **Empty attribution confirmed live on the integrated/ DB:**
  the four deny rows are I02 (host_count 1, port 5432),
  `?host=` (host_count 0, port None), `hostaddr` (host_count 0,
  port None), unlisted (host_count 1, port 5432) — exactly the
  Addendum 237 shape. Final integrated DB:
  `evidence/cloudsentinel-integrated.db`, md5-matched to the
  runtime copy, head 0022, 4 deny rows in each audit table.

## Diff

No git repo tracks this tree, so the diff is by file (all in
`dev/`, byte-identical between the verified stage copy and `dev/`):

- `backend/app/data_collection/service.py` — `create_data_source`:
  the `validate_postgres_dsn` call wrapped in try/except +
  `record_destination_denial` (+10 lines incl. comment).
- `backend/app/main.py` — `approve_pg_destination`: the I02 block
  (+12 lines incl. comment), verbatim from `integrated/`.
- `backend/tests/test_r4_l1_shape_validation_deny_row.py` — new
  (138 lines, 5 tests).
- `backend/tests/test_i02_r3l1_destination_denial_audit.py` — new
  in `dev/` (100 lines, 4 tests, verbatim from `integrated/`).

Nothing else in `dev/` changed. `qual-final4/` untouched. The Mac
untouched.

## Limitations and open items

- The deny row for a shape rejection carries no host attribution
  (`host_count: 0`, `destination_id_known: false`) because the
  DSN's shape is invalid — that is the helper's documented
  behaviour, not a gap in the fix. The denial itself (who, when,
  that a postgres destination attempt was refused) is recorded.
- `dev/` remains behind `integrated/` (migration head 0018 vs
  0022; the final-gaps work, the R4-L2 import gate, F07B, and the
  R02 reconcile call are absent from `dev/`). The I02 port closes
  one piece of that divergence; the rest is a separate merge
  question, recorded here, not resolved by this task.
- The old r4 repro test
  (`taskr4review-scratch/.../test_r4_review.py::test_r4_l1_shape_validation_no_deny_row`),
  which asserted the gap, would now fail against the fixed code —
  expected: it documents the pre-fix behaviour and lives in a
  scratch dir, not a suite. It was left untouched.
- SQLite only (disposable test DBs); no live AWS. The fix touches
  no runtime behaviour except the audit write on the rejection
  path — the 422 status, message, and 0-rows outcome are
  unchanged.

## Artifacts retained

- Fix + tests in `dev/` (four files above).
- Evidence: `~/workspace/final-acceptance-work/r4l1/` — stage copy,
  `run_server.sh`, `verify_r4l1_live.py`, `evidence/r4l1-live.json`
  (18/18), `evidence/cloudsentinel.db` (live DB copy, md5-matched),
  `server-8130.log`, runtime dir.
- This report is the only write to the real tree outside `dev/`
  (`dev/acceptance/`). No production source outside `dev/` was
  modified; `qual-final4/` was not touched.

## What happens next

- This report goes to **GPT 2 for verification** before anything
  goes to the main chat. Item 1 closes only after GPT 2's verdict.
- Item 3 (cancellation race qualification) is the remaining wave-1
  item; it runs next in this same track.

YAYAYAY
