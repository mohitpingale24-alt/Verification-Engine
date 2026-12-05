# Task F03 — Global Search

**Worker:** GPT 1 — **Hold:** GPT 2 Addendum 106 (confirmed before any run) —
**Date:** 2026-12-02 — **Target:** `~/workspace/eri_data_collection/integrated/`
at verified migration head **0022**.
**Report file:** this file, `integrated/acceptance/task-f03-global-search.md`.

## Verdict

**Global search works for real: 107 live checks, 0 failures.** Every one of
the ten search types returns genuine seeded and application-generated
records; exact, partial and case-insensitive matching behave as documented;
pagination walks to exhaustion with no duplicates and no missing rows;
validation, authorization, secret redaction and injection handling all hold.
No defect found. One documentation gap (the role-permission matrix has no
row for `/api/search`) and two coverage limitations are recorded below.

## Method

- **Read-only except for the report.** One driver script,
  `/tmp/f03_verify.py` (log `/tmp/f03_run.log`, results
  `/var/tmp/f03/f03_results.json`), against a disposable SQLite app DB
  at `/var/tmp/f03/data/workspace.db`, migrated by the app's own lifespan
  to head **0022** (verified from `alembic_version` before seeding).
  No production source changed; no shared Postgres, no shared runtime.
- **Seeding.** One row per search type carrying the marker token `f03qx`
  (the suite's own seed pattern), plus a pagination corpus (25 `f03nav`
  incidents + 60 `f03bulk` incidents), case rows, an exact-value row,
  LIKE-wildcard rows, and fabricated-secret rows. Application-generated
  records were created through the real paths, not the DB: a data source
  via `POST /api/data-sources` (201), an incident via `POST /api/incidents`
  (201), and a real local-lab job (`POST /api/jobs/local-lab` → 202 →
  drained → `succeeded`, producing a genuine analysis + job, both
  searchable by id prefix / kind).
- **Regression.** The existing file
  `backend/tests/test_gaps_notify_search_exports.py`: **16 passed** in
  18.67 s. Authz regression (`test_gaps_authz_matrix.py` +
  `test_i02_r3l1_destination_denial_audit.py`): **25 passed** in 146.90 s.

## Code read (verified from the files before running)

- Route `GET /api/search` (`backend/app/gaps_search.py`, 200 lines),
  registered at `main.py:2838`, gated by `Depends(auth.require_user)` —
  any authenticated user (owner, collaborator, reviewer; a GET, so the
  reviewer read-only rule does not bite). Ten types in `SEARCH_TYPES`:
  resources, vulnerabilities, incidents, releases, dependencies,
  data-sources, assessments, recovery-contracts, jobs, evidence.
- Matching is `icontains(q, autoescape=True)` on each type's indexed
  text columns only (LIKE `%q%`, case-insensitive; user text is never a
  wildcard or SQL). Results carry six allowlisted fields only (type, id,
  title, link, snippet, created_at) through `redact_obj`; unindexed
  blobs (payloads, JSON bodies, sealed configs) are never scanned.
- Bounds: q min 2 / max 200 (Query validation + strip + explicit 422
  under 2); limit default 20, ge 1, le 50; keyset cursor
  `[scope, created_at, id]` with `scope = f"search:{type}:{q}"` — invalid
  cursor 422, cursor with a multi-type search 422.
- Frontend: `App.tsx` debounces palette input 250 ms, calls
  `/search?q=…&limit=8`, flattens the groups into `serverResults`,
  merges them after the local results with dedup by page/id, caps the
  display at 8, and on failure leaves the local results standing. The
  shipped bundle (`frontend/dist/assets/*.js`) contains the same
  `/search?q=…&limit=8` call. Palette input is
  `aria-label="Search workspace"` with ArrowUp/Down, Enter and Escape
  handling and a listbox of options.

## Results

### Matching — all pass

- All ten types return ≥ 1 seeded row for the shared token; every item
  carries exactly the six allowlisted fields; every link starts with `#/`;
  the query is echoed back.
- Exact: searching the full title `f03exact` finds the row. Partial:
  middle (`xact`), prefix (`f03ex`) and suffix (`exact`) substrings all
  find it. Case: `F03CASE`, `f03case`, `F03Case`, `f03CaSe` each find all
  three case rows (`F03CASE Upper`, `f03case lower`, `F03Case Mixed`).
- Application-generated records are searchable: the API-created incident
  and data source by their names, the lab-generated analysis by its id
  prefix, the lab job by kind `local_lab`.
- Type filter: `type=incidents` returns exactly one group; `type=all`
  and no `type` param both return all ten.
- No fabricated results: a nonexistent term returns 200 with every
  group empty, `has_more` false, `next_cursor` null.

### Pagination and result navigation — all pass

- 25 `f03nav` rows walk in 3 pages of 10/10/5 (limit=10), no
  duplicates, and the walked id set equals the DB's id set exactly.
- Default limit returns 20 with `has_more` true; limit=50 with 25 rows
  returns all 25 with `has_more` false; limit=50 with 60 rows caps at
  50 with `has_more` true. A limit=1 walk over the 3 case rows takes 3
  pages and finds 3 distinct rows.
- Cursor binding: a cursor from another query → 422; a cursor from
  incidents used on jobs → 422; a cursor with `type=all` → 422; a
  garbage cursor → 422; a valid-base64 wrong-scope cursor → 422; a
  forged cursor for another query → 422; a cursor longer than 1024
  chars → 422.

### Validation — all pass

1-char, spaces-only and 201-char queries → 422; a 200-char query is
accepted (200); unknown type → 422; limit 0, 51 and −1 → 422; limit=1
accepted; missing `q` → 422.

### Authorization and workspace isolation — all pass

- Unauthenticated search → 401. Collaborator → 200 and finds rows.
  Reviewer → 200 and finds rows. A collaborator creating a team member
  → 403 (owner-only, as designed).
- **Foreign-workspace user:** a second `Workspace` row (`other`) was
  added naming a collaborator as its admin, and that user searched.
  Result: 200, and they see the primary workspace's rows — exactly as
  every other read route behaves (the same user sees primary incidents
  via `GET /api/incidents` too). This is the app's single-workspace
  design, not a search-specific leak: `User` carries no `workspace_id`
  at all, the searchable models carry none either (only
  `DomainRelationship` has one, default `"primary"`, filtered only on
  the twin routes), and no list route filters by workspace. A finding
  would only arise if search behaved differently from the other read
  routes; it does not. Isolation in this app rests on authentication
  (401 without a session), not on per-workspace row filtering.

### Secret leakage — all pass

- Fabricated secrets seeded: a password + DSN in a data-source config,
  a DSN as an incident title, an AKIA-style key in a job message.
  None of the secret values — nor the word "password" — appears anywhere
  in any search response. The redacted incident title is returned as
  `postgres://ops:[redacted]@db.internal/x` (shape kept, secret masked).
  Searching by a secret prefix returns no secret value.
- Mechanism, verified from the code and the stored rows: search output
  is redacted at **read** time (`redact_obj` on the result dict) — the
  DSN and config are stored verbatim in the DB and masked on output.
  `Job.message`/`details` are redacted at **write** time instead
  (`database.py:373-377`, a model listener), so the AKIA key never
  persisted in the jobs table at all. Both layers hold.

### Injection, concurrency, determinism — all pass

- LIKE wildcards are literal: `a%c` matches only the `a%c literal`
  row (not `abc plain`); `a_c` matches only the `a_c literal` row
  (not `axc plain`). `' OR '1'='1`, `'; DROP TABLE incidents; --`,
  `%%`, `__` and `\\` all return 200 with no dump; the incidents table
  is intact afterwards (≥ 90 rows).
- 12 parallel searches (8 identical + 4 different) return no errors;
  the 8 identical ones agree exactly. Identical queries return
  identical JSON (stateless, no caching).

## My probe corrections (all mine, none a defect)

Six first-run failures, all root-caused from the code/evidence and
re-run green (107/107):

1. I created the API data source with kind `local_directory` and no
   path — the `DataSourceCreate` validator requires a path for that
   kind. Retried with kind `vuln_intel` (no path required) → 201.
2. I asserted a collaborator creating a team member would succeed —
   it is owner-only by design (403). Reframed as the 403 check it is.
3. I asserted single-character `%`, `_`, `\` injection queries would
   return 200 — they are 1-char queries, so 422 by the length rule is
   correct. Retested with the 2-char forms (`%%`, `__`, `\\`) → 200,
   no dump.
4. My first drain also ran the DB-seeded `f03qxjob` (queued,
   unknown kind) and the worker correctly failed it with KeyError.
   The seed now uses status `succeeded`, as the suite's own seed
   avoids draining.

## Documentation gap (not a defect)

`ROLE_PERMISSION_MATRIX.md` has **no row for `/api/search`** (grep:
zero hits). The route's gate is `require_user` — any authenticated
user, including reviewer and collaborator — which the live checks
confirm. The matrix should gain a row stating that; no code change
is implied.

## Limitations

- **SQLite only.** The probe ran on the disposable SQLite app DB.
  The search queries are plain SQLAlchemy `icontains` over indexed
  columns (engine-agnostic), but no Postgres leg was run for F03.
- **Frontend verified at code level + shipped bundle**, not by a live
  browser palette test. The wiring (debounce, `/search?q=…&limit=8`,
  merge + dedup, keyboard nav, failure fallback) is read from
  `App.tsx` and confirmed present in the built `dist` bundle; I08
  already browser-passed all 18 pages in headless Chromium.
- **Single-workspace design** (see the isolation section): search
  cannot demonstrate per-workspace row filtering because no such
  filtering exists anywhere in the app; isolation is authentication
  plus the one-workspace model.
- The lab job used the qualification-control advisory fixture from
  O01 (read-only reuse of `~/workspace/o01-work/legA/fixture-advisories`),
  exactly as O01/O05 did.

## Files changed

- `integrated/acceptance/task-f03-global-search.md` — this report.
  **No production source file was changed.** No test file was changed.

## Evidence (retained for GPT 2's verification of this record)

- `/tmp/f03_verify.py` (the driver), `/tmp/f03_run.log` (full observed
  output, 107 PASS / 0 FAIL), `/var/tmp/f03/f03_results.json` (all 107
  checks with per-check detail).
- `/var/tmp/f03/data/workspace.db` (the disposable app DB, head 0022,
  all seeded + application-generated rows intact).
