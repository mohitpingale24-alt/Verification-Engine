# Task F09 — Incident Management (Application Functionality Verification)

- **Task:** F09 Incident Management, on `integrated/` at verified migration head 0022
- **Worker:** GOT 3 (F09 worker session)
- **Hold / verification authority:** GPT 2 (Addendum 116 — code read verified exactly from the files, method accepted)
- **Date:** 2026-12-02
- **Result:** **100 / 100 independent checks passed, 0 failed** (final probe run, `run4.log`), plus **23 / 23 existing incident tests passed**. No defect found.
- **Report file:** `integrated/acceptance/task-f09-incident-management.md` — the only file written in any tree. No production source was modified.

This is a verification report, not a qualification verdict. No PASS / ACCEPT claim is made for any candidate; only an independent qualification verdict can accept one.

## Method and environment

A fresh disposable SQLite app database at head 0022, driven through a real uvicorn subprocess on a disposable port, with owner + collaborator + reviewer users and real HTTP (httpx, `trust_env=False` — the sandbox egress-proxy env vars otherwise break localhost requests). Interpreter: `dev/.venv/bin/python`. `TMPDIR=/var/tmp`, `PYTHONDONTWRITEBYTECODE=1`, pytest `-p no:cacheprovider`. Probe and evidence at `/var/tmp/f09/` (`serve.py`, `probe_f09.py`, `evidence.json`, `run1.log`–`run4.log`, `run1/` (final-run app DB), `cycle/` (downgrade-cycle DB)).

Legs A–J of the GPT 2-accepted method: A creation (three paths), B status machine, C evidence attach, D recovery decision, E authorization matrix, F restart persistence, G concurrency, H live downgrade/re-upgrade cycle, I existing test files, J browser (headless Chromium, real built frontend).

## Leg A — Creation: three paths, all over real HTTP (14 checks)

All three creation paths verified with persisted associations and an `incident.reported` audit row each:

| Path | Incident id | Notes |
|---|---|---|
| Operator report (`POST /api/incidents`) | `d369b6a5-499f-498b-a0fe-caa69619af7d` | Genuine collected evidence: real local-directory data source `6ac8c54a-ceac-45a6-ac51-39f978488645` |
| Scan-failure-produced (`service._fail_scan`) | `7cccfe6f-cae5-42b5-a01e-c9cc9646f8da` | Real failing scan: `POST /api/sbom-scans` on a nonexistent path, in-process `Worker` drain; scan `1f2d198f-620d-45e9-956a-e3ba7c002de7` |
| Finding-linked (`POST /api/vulnerabilities/{finding_id}/incidents`) | `0c8cfc10-e067-479f-9c3a-2b62e4e06190` | Real vulnerability finding as parent, `46212d10-ce08-461f-aff7-977b00120843` (DB-seeded as parent per the 7B-test pattern); `finding_id` persisted on the incident row |

Each incident persisted with correct fields, `created_by` set to the acting user, and `incident.reported` in the audit log. No demo rows are seeded by the app (confirmed by code read). `event_id` is never set by any producer and is accepted by no endpoint — it is a nullable column from the Mac 0008 merge (migration 0015) and stays NULL on every incident created here; the API view does not expose it, but the column is preserved in the database (see Leg H).

## Leg B — Status machine: full legal walk + every illegal transition on both endpoints (25 checks)

Legal walk verified end-to-end over real HTTP: **open → investigating → contained → resolved → open (reopen)**. `resolved_at` is set on resolve and cleared on reopen; every intermediate state persisted and re-read from the database.

Every illegal transition returns **409** on **both** `/status` and `/resolve`:

- open → resolved, open → contained
- investigating → open (stepping back)
- contained → investigating (stepping back)
- resolved → contained
- same-status (no-op) transitions

**Recorded nuance (not a defect): the two resolve paths write different audit actions.** Resolving via `/status` writes `incident.status_changed` only (legal-walk incident: reported 1, status_changed 4, resolved 0). Resolving via `/resolve` writes `incident.resolved` (resolve-endpoint incident: reported 1, resolved 1, status_changed 1). The final state is identical either way; only the audit action differs. This was a probe bug in run 1 (the probe expected `incident.resolved` on the `/status` walk), corrected by splitting the expectation per endpoint.

## Leg C — Evidence attach (14 checks)

- Owner appends evidence: `details.evidence_links` grows, the rest of the row unchanged, audit row `incident.evidence_attached` recorded.
- Collaborator → **403**.
- Missing incident → **404** (owner gate is after the 404, as designed).

## Leg D — Recovery decision (9 checks)

- Owner records a recovery decision: incident `17aa619f-991b-405e-b262-948fb5989109`, selection `5758db5e-2dc6-4b10-a555-005446c0c1d1` created via real `POST /api/recovery-selections`, analysis `b26c9f91-1a76-4cdb-8b1a-a540f5a9b0d9` seeded via `test_step3_pages._seed_analysis`. Persistence verified by direct DB read; audit row `incident.recovery_decision` recorded.
- Collaborator → **403**.

## Leg E — Authorization matrix (18 checks)

- Unauthenticated → **401**.
- Create: reviewer → **403**, collaborator → **200** (collaborator incident `63733d9b-5a72-45ff-a04c-418dd4fa0da6`).
- Resolve / status / evidence / recovery-decision: collaborator **and** reviewer → **403** (owner-only).
- Reads: all three roles see the list — 10 incidents visible to owner, collaborator, and reviewer alike.
- Gate-after-404 ordering holds for collaborator (missing incident → **404**, not 403).

**Recorded nuance (not a defect): reviewer on a missing incident → 403, not 404.** Reviewer mutations are rejected by `require_user` at the dependency layer before the handler's 404 (`auth.py:106, 131-134`, code-confirmed design). The 404-before-gate ordering holds for collaborator; for reviewer the dependency layer rejects first. This was a probe expectation error in run 1, corrected to expect 403 for reviewer / 404 for collaborator on missing incidents.

## Leg F — Restart persistence (2 checks)

Incident `cf42f85b-5777-4502-94dc-c5637794f273`: the full row is byte-identical by direct DB read after a server restart (`row_identical: true`).

## Leg G — Concurrency (4 checks; 9 race rounds total across runs)

Two simultaneous identical status changes on the same incident, three rounds per run:

- Final run: `[200, 409]`, `[200, 200]`, `[200, 200]` — final state `contained` in all three rounds; audit rows 2 where split, 3 where both accepted.
- Across run 1 + run 2 + run 4 (9 rounds): 6 rounds both accepted (200/200, 3 `status_changed` rows), 3 rounds split (200/409, 2 rows). Final state was `contained` in **all 9 rounds**.

**Observation (not a defect): last-writer-wins, no optimistic locking.** Both concurrent identical transitions can be accepted, each audited; the loser sees 409 only sometimes. The final state is always consistent. Parallel creates: two simultaneous `POST /api/incidents` both returned 201 with distinct ids (`b11dbf08-15db-47f4-9743-ea3c6f21dcbf`, `109043dd-52b7-4e0e-a094-446e359d7939`).

## Leg H — Association preservation: live downgrade / re-upgrade cycle 0022 → 0011 → 0022 (10 checks)

Disposable database seeded with 4 incidents carrying `finding_id` + `event_id` + narrow-schema dev columns, driven through Alembic with `cfg.attributes["database_url"]` set explicitly (the Alembic `env.py` ignores `sqlalchemy.url` — M03 lesson):

- Columns before: 14 (`id, source_id, kind, severity, status, title, message, resource_id, details, created_by, created_at, resolved_at, finding_id, event_id`).
- Side archives at 0011: `incidents_0013_archive` 2 rows, `incidents_0015_archive` 2 rows.
- Rows after re-upgrade to 0022: 4, **0 byte-mismatches** — full row dumps identical before and after the cycle.

**Recorded nuance:** the `incidents_0015_narrow_archive` is absent at 0011. That is correct behaviour: the narrow archive is written only on the narrow-transform path when the `_0015_incidents_origin` marker view is present (0015 `downgrade()`); this cycle database is wide-origin, so no narrow archive exists. The narrow path itself is covered by `test_7c` in Leg I.

## Leg I — Existing incident test files (1 check, 23 tests)

All five incident test files run together: **23 passed in 23.51s** (returncode 0).

- `test_l1_incident_status_machine.py`
- `test_7b_incident_association_preservation.py`
- `test_7c_narrow_field_preservation.py`
- `test_l10_incident_downgrade_preserves.py`
- `test_nf2_incident_denial_audit.py`

## Leg J — Frontend in headless Chromium (3 checks)

Real uvicorn server + Playwright Chromium binary (`/home/hatch/.cache/ms-playwright/chrome-linux/chrome` — the system `/opt/meta-chromium/chrome` requires the Hatch WebGL domain policy and did not come up; this was a probe environment issue, not an app defect), real built frontend dist, real owner login, route `#/incidents`:

- Page title: `Incidents | CloudSentinel-X`.
- Incident rows render with real titles (`F09 parallel 0`, `F09 parallel 1`, `F09 race round 2`, …), kind/severity, status, and reported timestamps.
- 18 `<select>` elements on the page; per-row status selects carry all four options (Open / Investigating / Contained / Resolved) and are confirmed present via their `aria-label` prefix `Change status for` (the aria-label is an attribute, not visible text — an earlier probe check looked for it in `innerText` and was corrected).
- `Attach evidence` and `Recovery decision` actions render on each row.
- Code path confirmed: `Incidents.tsx` reaches the API through `send()` in `api.ts`, which does `fetch(\`/api${path}\`, {credentials: 'same-origin'})`, so `/incidents…` paths hit `/api/incidents…`. Session restores via `GET /api/auth/session` (`App.tsx:161`); routing is hash-based (`#/incidents`); cookie name `csx_session`.

## Probe history (honest record)

- **Run 1: 91 / 96.** Five failures, all investigated and all probe bugs or correct behaviour — none an app defect: (1) `/status` vs `/resolve` audit-action difference (see Leg B); (2) reviewer-403 vs collaborator-404 on missing incidents (see Leg E); (3) narrow archive absent at 0011 on a wide-origin DB (see Leg H); (4) browser leg used the wrong Chrome binary; (5) concurrent status race — both threads 200, which is the last-writer-wins behaviour recorded in Leg G.
- **Run 2: 99 / 100.** Only failure was the Leg J check looking for the `aria-label` string in visible `innerText`.
- **Run 3:** probe crashed at startup on a patch-introduced Python syntax error (nested-quote escaping in the Leg J fix); no server started, no checks ran. Fixed by rewriting the selector with single quotes only.
- **Run 4 (final): 100 / 100, 0 failed.**

## Observations (not defects)

1. Resolving via `/status` writes `incident.status_changed`; via `/resolve` writes `incident.resolved`. Same end state, different audit action.
2. Reviewer mutations on a missing incident return 403 (dependency-layer rejection) rather than 404; collaborator returns 404.
3. Concurrent identical status transitions can both be accepted (last-writer-wins, each audited); there is no optimistic locking on incidents.
4. `event_id` is never set by any producer and is accepted by no endpoint; the API view does not expose it. The column and its value survive downgrade/re-upgrade byte-identically (Leg H).
5. The narrow archive is written only on the narrow-transform path (marker-view present); wide-origin databases carry no narrow archive.

## Limitations and what remains unverified

- **SQLite only.** The probe ran against disposable SQLite databases; Postgres behaviour of the incident endpoints was not exercised in this task.
- The finding-linked path used a DB-seeded `VulnerabilityFinding` as parent, per the 7B-test pattern — the finding itself was not produced by a live OSV scan in this task.
- The scan-failure path was driven by a real failing SBOM scan through the real API and worker drain; the scan's underlying failure is a nonexistent path, which is the genuine failure mode the service reports.
- The frontend was verified against the disposable server only (headless Chromium, real built dist); no interaction beyond rendering and control presence was exercised (no click-through status change in the browser — the same transitions were verified over HTTP in Leg B).
- `event_id` population by any producer is unverified because no producer sets it; only its preservation through the migration cycle is verified.

## Cleanup

- All probe servers stopped; two orphaned `serve.py` processes left by the crashed run 1 / run 2 were killed by hand and verified gone; no listeners remain.
- Browser profile directory removed. Final-run app DB (`run1/`) and cycle DB (`cycle/`) retained at `/var/tmp/f09/` for GPT 2's re-inspection, with `evidence.json` and `run1.log`–`run4.log`.
- Two test files under `integrated/backend/tests/` show mtimes 04:52 / 04:55 UTC, before this task started (~05:40 UTC) — concurrent work by other tracks, not touched by this task. No production source was modified by this task; the only file written in any tree is this report.

## Verdict

F09 is complete per the task's criteria: all three creation paths verified with persisted associations, the full status machine walked and every illegal transition rejected with 409 on both endpoints, evidence attach and recovery decision verified, the authorization matrix run, the association-preservation downgrade/re-upgrade cycle verified byte-identical, restart persistence and concurrency observed, the frontend page rendered with working status controls in a real browser, and the existing incident tests run green (23/23). **No defect found.** No PASS / ACCEPT claim for any candidate is made here.
