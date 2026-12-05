# Wave-2 fix group 4 — defect B3: hardening list payload

## 1. Task and authority

- **Defect B3** (item-6 report `dev/acceptance/task-final-pages-18.md` §6):
  the Hardening column shows "Not Evaluated" for every row. The `7bdd78dd`
  row should show `verified_candidate` (stored `result.hardening.status`; the
  detail tab shows it). The same pattern makes Containment's certificate
  column always "—" (the value happened to be correct there since no analysis
  had a strategy certificate).
- **Hold confirmed: GPT 2 Addendum 257.** Decisions followed exactly: SLIM
  projection, not the full result — nest it under `result` with only
  `hardening.status` and the certificate, so the frontend reads it unchanged
  and the fix stays BACKEND-ONLY. The certificate column is IN SCOPE, same
  change, verified alongside. Owned file: `dev/backend/app/main.py`
  (`analysis_view` area); `App.tsx` only if the backend shape required it
  (it did not). One correction for the record: `certStatus` is at
  `App.tsx:239`, not :240 — a one-line offset, nothing substantive.
- **Tree:** fix in dev/ only; verified live on an isolated integrated/ copy
  with the fix copied in (F1–F4 pattern), port 8139, disposable test DB.
  Never qual-final4/, never the Mac.

## 2. Reproduction (before the fix)

Stage: isolated copy of integrated/ (head 0022), runtime DB a copy of the
item-6 evidence DB (head 0022, 8 analyses), server on 8139, unfixed code.

- `GET /api/analyses?limit=200` (owner): 8 rows, **none** carries a `result`
  key. Row keys: `contract_id, contract_version, created_at, id, snapshot_id,
  status, summary` (`evidence/before-list.json`, 5,061 bytes).
- `GET /api/analyses/7bdd78dd-c165-4119-a893-681cc3845564` (detail): has
  `result`; `result.hardening.status` = `verified_candidate`.
- Browser (Playwright Chromium 139, 1440×900, owner session):
  Hardening page — "Not Evaluated" × 8 rows
  (`evidence/before-hardening.png`); Containment page — "—" × 8 rows
  (`evidence/before-containment.png`); zero console errors
  (`evidence/before-browser-events.json` = `[]`).
- Defect reproduced exactly as filed.

## 3. Root cause and the fix shape

`analysis_view(record, detail=False)` (`main.py:136-142` in dev/) includes
`result` only when `detail=True`. The list endpoint `GET /api/analyses`
calls `collection_page(db, Analysis, analysis_view, ...)` with no detail
flag, so `result` is absent from every list row; the detail endpoint calls
`analysis_view(record, True)`. The overview `latest_runs` also uses
`analysis_view(x)` without detail. The frontend reads the list payload only:
`hardeningStatus` (`App.tsx:245-249`) reads `a.result?.hardening` and
returns 'Not evaluated' when absent; `certStatus` (`App.tsx:239-244`) reads
`a.result?.strategy.timed_model.strategy_certificate` and returns '—' when
absent. Both columns render from the same list payload, so both are broken
by the one root cause.

### Why the change is not inside `analysis_view`

The hold presumed the change would sit in `analysis_view`. On reading the
code I found a constraint that forbids it:
`test_summary_projection.py::test_summary_queries_omit_large_saved_inputs_but_details_still_load`
pins the list path to exactly **one** statement and asserts the deferred
columns (`contract_snapshot`, `bounds`, `coverage`) are never loaded by a
list view. `Analysis.result` is also a deferred JSON column, and the stored
blobs are 3–16 KB each — accessing `record.result` inside `analysis_view`
would load the full blob per row (N+1 deferred loads on a list capped at 500
rows) and break that test. So `analysis_view` itself is **byte-identical**
before and after this fix, and the projection is computed by **one**
`json_extract` query in the list endpoint, merged into the serialized items.
This preserves GPT 2's decided shape exactly (slim, nested under `result`,
frontend reads unchanged, backend-only, `main.py` only); only the mechanism
sits one call up from where the hold presumed. The list endpoint now issues
2 statements for the page (page query + projection query), not N+1.

## 4. The fix (dev/ only)

One file changed: `dev/backend/app/main.py`
(`ed65f8631dd7ad2c13fe46e1ca2f9512` → `630e9b58c4c9f4b7b36bcc9575007089`).
No migration; dev/ head stays 0019. No `App.tsx` change.

New helper, placed directly above `analysis_view`:

```python
def _attach_analysis_list_results(db, items):
    """Slim list projection for the Hardening / Containment columns (B3).

    The list view must not touch the deferred ``Analysis.result`` column:
    ``test_summary_projection`` pins the list path to a single statement and
    no deferred loads, and the stored result blobs are kilobytes each. So the
    scalars the list columns read are extracted with one ``json_extract``
    query over the page's ids and nested under ``result`` exactly as the
    frontend reads them (``hardeningStatus`` reads ``result.hardening.status``;
    ``certStatus`` reads ``result.strategy.timed_model.strategy_certificate``
    ``verification.status``, falling back to ``status``). Rows with no stored
    hardening status and no certificate keep no ``result`` key, as before.
    """
    ids = [item["id"] for item in items]
    if not ids:
        return
    rows = db.execute(
        select(Analysis.id,
               Analysis.result["hardening"]["status"].label("hardening_status"),
               Analysis.result["strategy"]["timed_model"]["strategy_certificate"]["status"].label("certificate_status"),
               Analysis.result["strategy"]["timed_model"]["strategy_certificate"]["verification"]["status"].label("certificate_verification_status"))
        .where(Analysis.id.in_(ids))).all()
    by_id = {item["id"]: item for item in items}
    for row in rows:
        projection = {}
        if isinstance(row.hardening_status, str):
            projection["hardening"] = {"status": row.hardening_status}
        slim_cert = {}
        if isinstance(row.certificate_status, str):
            slim_cert["status"] = row.certificate_status
        if isinstance(row.certificate_verification_status, str):
            slim_cert["verification"] = {"status": row.certificate_verification_status}
        if slim_cert:
            projection["strategy"] = {"timed_model": {"strategy_certificate": slim_cert}}
        if projection:
            by_id[row.id]["result"] = projection
```

List endpoint change (`GET /api/analyses`):

```python
            page = collection_page(db, Analysis, analysis_view, limit, cursor, conditions=conditions,
                                   cursor_scope=search_scope(Analysis, q, status) + (":stale" if stale else ""))
            _attach_analysis_list_results(db, page["items"])
            return page
```

The detail endpoint is untouched. The full stored certificate envelope is
deliberately NOT projected: `capture_strategy` records the selected policy
control graph (nodes/edges up to its caps), so only the two scalars
`certStatus` reads are extracted. The engine guarantees a string `status` on
every stored `hardening` object (all four construction sites set it), so the
`isinstance(..., str)` guard cannot silently drop a real status.

The fix was ported byte-identically (helper + endpoint call) to the isolated
integrated/ copy (`stage-integrated/backend/app/main.py`
`2589a220a9dd5dffc83fc57b2191b28a`; remaining diff vs dev/ is the pre-existing
tree divergence: gaps imports, `job_view` retry fields, the
`import_inventory` owner gate, `gaps_notify`, the F07B re-check).
`integrated/backend/app/main.py` itself is untouched
(`acb42c6f15b561848b345646ee81068a`).

## 5. Verification (live, isolated integrated/ copy, port 8139)

### 5.1 List payload — hardening column (8 seeded rows)

After the fix, `GET /api/analyses?limit=200` returns all 8 rows with a
`result` key (`evidence/after-list.json`). Projected `hardening.status`
matches the stored value on all 8 rows:

| row | stored | projected |
|---|---|---|
| 7bdd78dd | verified_candidate | verified_candidate |
| f889119b | verified_candidate | verified_candidate |
| 67ff1560 | not_applicable | not_applicable |
| d6eddac0, 3d83f9ad, 6f798ce3, 3edb78c2, cd811fd2 | not_requested | not_requested |

- No field besides `result` changed between `before-list.json` and
  `after-list.json` (compared key-by-key on all 8 rows).
- The projection contains only `hardening.status` — no other keys.
- Payload size: 4,621 bytes before → 5,064 bytes after for all 8 rows
  (+443 bytes total) — slim as decided.
- Detail endpoint unchanged: `GET /api/analyses/7bdd78dd…` still returns
  the full `result` (`hardening.status` = `verified_candidate`).

### 5.2 Certificate column — populated certificate, genuinely built

No seeded analysis carried a strategy certificate, so one was built
genuinely through the app's own routes (same pattern as
`test_certificate_application.saved_assessment`): the engine's own
`_joint_fixture(2, False)` supplied the input payload; inventory imported
(`f7010635…`, "B3 certificate fixture"), contract created, `/api/jobs/analyze`
run with `bounds.strategy_certificate=true` (+ `containment_timing` with
`recovery`, as the `Bounds` validator requires). The embedded worker ran it:
job `8834778c…` succeeded in ~4 s; analysis `8954302d…`
(`evidence/cert-job.json`).

- Stored certificate: `status` = `available`,
  `verification.status` = `verified` (10 keys in the stored envelope,
  including the full `certificate` policy graph, `bytes`,
  `certificate_sha256`).
- List projection for the new row: exactly
  `{"hardening": {"status": "not_requested"}, "strategy": {"timed_model":
  {"strategy_certificate": {"status": "available", "verification":
  {"status": "verified"}}}}}` — the full envelope (policy graph, bytes,
  hashes) is NOT leaked into the list payload.
- Stored `hardening.status` (`not_requested`) matches the projection.
- This added 1 inventory, 1 contract, 1 job and 1 analysis to the stage DB
  through the app's own routes; final DB counts in §8.

### 5.3 Browser legs (Playwright Chromium 139, 1440×900, owner)

- Hardening page, 9 rows (`evidence/after-cert-hardening.png`): the
  `7bdd78dd` and `f889119b` rows show "Verified Candidate"; `67ff1560`
  shows "Not Applicable"; the other six show "Not Requested" — every row
  matches its stored status. Before the fix all 8 showed "Not Evaluated".
- Containment page, 9 rows (`evidence/after-cert-containment.png`): the new
  cert-bound row shows "Verified"; the other 8 rows show "—" (no certificate
  stored — now correct by construction, since the projection explicitly
  carries no certificate when none is stored). Before the fix all 8 showed
  "—".
- Overview page (`evidence/after-cert-overview.png`): "Recent assessments"
  renders, the new fixture row is present, no regression (the overview rows
  never displayed these columns — they render contract, date and status only).
- Browser events across all three probes (`before`, `after`, `after-cert`):
  `[]` — **zero console errors**. Server log: **zero HTTP 500s** (zero 5xx).

## 6. Regression (dev/, existing tests only)

No new test was added: the hold's ownership was `main.py` only, and a new
test file would exceed it. Recommendation for the merge step: add a
list-projection assertion (list payload carries the slim `result`, detail
unchanged) alongside the port.

Command (from `dev/`, `TMPDIR=/var/tmp`):
`.venv/bin/python -m pytest backend/tests/test_summary_projection.py
backend/tests/test_application.py backend/tests/test_certificate_application.py
backend/tests/test_data_collection_g3_reassessment.py
backend/tests/test_evidence_monitoring_application.py
backend/tests/test_policy_recheck_application.py
backend/tests/test_evidence_review_application.py
backend/tests/test_4d2_reassessment_authorization.py
backend/tests/test_step2a_invalidation_requalify.py -q`

Result: **130 passed, 0 failed, in 523.99s**
(`evidence/regression.log`). This includes `test_summary_projection.py`
(the deferred-column pin, also run alone earlier: 1 passed in 5.88s) and
`test_certificate_application.py` (the certificate envelope flow).

## 7. Tree state at run time

- dev/ head 0019; integrated/ head 0022; no migration (heads unchanged).
- `dev/backend/app/main.py`: `ed65f863…` → `630e9b58…` (only file changed).
- `integrated/backend/app/main.py`: `acb42c6f…` (untouched).
- `analysis_view` body byte-identical in dev/, integrated/ and the stage
  copy. `App.tsx` untouched in both trees (dev `a9478859…`, integrated
  `093d3f2d…` — matches the item-6 report).
- Full tree state: `~/workspace/final-acceptance-work/item6-fix-hardening-payload/TREE-STATE.md`.

## 8. Final DB state and cleanup

- The 8139 server was stopped cleanly (SIGTERM, shutdown complete);
  `PRAGMA wal_checkpoint(TRUNCATE)` returned `(0,0,0)` on the main DB and on
  `live.db`; no sidecars remain. Chrome stopped. 8139/9223 no longer listen.
- Evidence DB copy md5-identical to the runtime DB (`05737e83…`);
  `live.db` md5-matched (`1504c0c5…`, unchanged by this task).
- Final DB (head 0022, verified by immutable read): 9 analyses, 3
  inventories, 2 recovery contracts, 19 jobs, 2 lab runs. The +1s vs the
  item-6 evidence DB are the genuinely built cert-bound analysis (§5.2).
- Nothing written outside the report,
  `~/workspace/final-acceptance-work/item6-fix-hardening-payload/`, and the
  stage copy's runtime dir. No production source modified outside the owned
  file; nothing written to `integrated/`, `qual-final4/`, or the Mac.

## 9. Limitations (not failures)

- Mac-side verification NOT VERIFIED (limitation, not a failure); the Mac
  candidate fingerprint (`8f84e4ac…`) is still UNVERIFIED on our side.
- Postgres leg not applicable: the stage is SQLite, as in item 6; the fix
  uses `json_extract`, which is the same mechanism the existing
  `?stale=true` filter already uses against this codebase's SQLite and
  Postgres paths — but no Postgres run was made, so that is NOT VERIFIED
  rather than passed.
- The certificate "—" for rows without a certificate is verified by
  construction (projection omits it); the populated-certificate leg was
  verified live on one genuinely built analysis (§5.2).

## 10. Evidence

`~/workspace/final-acceptance-work/item6-fix-hardening-payload/`:
`TREE-STATE.md`, `run_server.sh`, `probe_list.py`, `cert_job.py`,
`browser_probe.js`, `stage-integrated/` (isolated integrated/ copy + fix),
`runtime/` (stage DBs), `server-8139.log`, `evidence/` (`before-list.json`,
`after-list.json`, `after-list-cert.json`, `cert-job.json`,
`before/after/after-cert` screenshots + page text for hardening,
containment and overview, browser-events JSON files, `cloudsentinel.db`,
`live.db`, `regression.log`).

YAYAYAY
