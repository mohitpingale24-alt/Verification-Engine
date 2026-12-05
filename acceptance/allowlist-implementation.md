# CloudSentinel-X — PostgreSQL Destination Allowlist Store: Implementation Report

**Date:** 2026-12-01 ~05:10 IST. **Decision:** Option 2 (user, main chat 2026-12-01 ~09:45 IST).
**Work area:** `~/workspace/eri_data_collection/dev/` only, migration head **0014** (single head).
**Status:** implemented, tested, browser-verified. **No PASS/ACCEPT verdict is claimed here** —
the independent re-qualification track freezes and judges; this report is evidence only.
**Preservation:** `qual-r4/` re-verified **273/273 manifest files match, 0 missing, 0 mismatched**
after all work. `qual-final/` and `qual-final2/` untouched. Nothing written to the Mac.

## 1. Policy change (recorded)

The r4 fail-closed **public-only policy is REPLACED by allowlist authorization for postgres
destinations**. A postgres DSN is authorized only when every effective (host, port) it names
matches an active `pg_destinations` row exactly — no wildcards, no unrestricted
private-network access. **A public destination with no allowlist entry is rejected exactly
like a private one.** `validate_postgres_host` survives only as the fallback for direct
adapter calls made without an allowlist; every application path (create/test/sync/connect)
consults the allowlist. The allowlist starts empty — no existing source is auto-authorized.

## 2. What was built

### Backend (migration 0014)
- **Migration** `backend/migrations/versions/0014_pg_destination_allowlist.py` (down 0013):
  `pg_destinations` (host, port, kind localhost|private|public, `resolved_addresses` snapshot
  at approval for DNS-rebinding protection, label, approved_by/at, revoked_at/by, notes) +
  `pg_destination_audit` (approve|revoke|use|deny; detail holds counts/kinds only, never a
  DSN or credential) + 5 indexes + `data_sources.destination_revoked` column.
  Verified: fresh install → head 0014; upgrade 0009→0014; downgrade 0014→0013 (tables +
  column removed); re-upgrade → 0014; `alembic check` clean (caught 2 missing `created_at`
  indexes, fixed in the migration). Single head 0014.
- **`backend/app/data_collection/destinations.py`** (234 lines): approval (resolves host,
  derives kind, snapshots addresses, duplicate → 409), revocation (immediate, row kept),
  denial/use audit (+ main-audit `pg_destination.*` events), `check_postgres_source`
  (sets/clears the `destination_revoked` flag, writes denial audit). No DSN/password is ever
  stored, logged, or returned; stored DSNs stay Fernet-sealed (`config_sealed`).
- **`adapters.py`**: `servicefile` added to forbidden DSN keywords; allowlist block
  (`validate_postgres_destination`, `_pg_effective_parts`, `_pg_kind_of`, `_pg_resolver`,
  `_postgres_clean_env`); `_postgres_db` loads the allowlist when a factory is present;
  `_postgres_query` re-validates with re-resolution at connect time and enforces TLS on
  both paths. Env bypass closed by scrubbing every PG* var from the process env around
  psycopg connect and around the psql spawn (validated values only). `_run` signature
  unchanged (D9 stubs depend on it).
- **Enforcement at every layer:** creation (422, 0 rows, denial audit), configuration
  (PUT re-enable refused while revoked), testing, synchronization (refused at queue time
  with 422), and actual connection execution (psycopg + psql-fallback paths).
- **Revocation flag sync (follow-up fix):** revoke/approve now immediately flip
  `destination_revoked` on all matching postgres sources in the same transaction
  (`_sync_destination_revoked_flags`, same `validate_postgres_destination` matching —
  no re-implemented string comparison). Found because the flag was previously flipped
  only on test/sync attempts, so a bare revoke left the UI showing the source as
  authorized. No audit rows for the flip itself (the approve/revoke row records it).
- **Routes** (`main.py` ~671–738): `POST/GET /api/pg-destinations`, `GET /{id}`,
  `POST /{id}/revoke`, `GET /{id}/audit`. Mutations owner-only; reads any signed-in user;
  audit owner-only. Reviewer can list; collaborator + reviewer cannot approve/revoke (403).
- **TLS:** required (sslmode=require or stronger) for remote (non-loopback) destinations;
  localhost exception precisely documented: loopback is not network-exposed; sslmode is
  still set to prefer/require where the server supports it (see `destinations.py` /
  `adapters.py` TLS block + tests for the exact behavior).

### UI
- **New** `frontend/src/PgDestinations.tsx`: compact table (host:port, label, kind, resolved
  addresses, Active/Revoked badge, approved date), filter input with "N of M shown", approve
  form (host + port default 5432, label/notes; kind derived server-side), revoke confirm
  dialog stating the consequence, per-destination audit dialog. One-line policy subtitle:
  "Only listed destinations are authorized; unlisted destinations are rejected." Owner
  gating via the same `can_manage_team` pattern as collection roots. Lives in Settings
  (`#/settings`, Admin group) with a link line from Data Sources. Follows Step 4 design
  tokens; no new CSS, no decorative copy.
- **Revocation surfacing** (`DataSources.tsx`, `types.ts`): "Destination revoked" badge on
  the list; `role="alert"` banner + disabled Test/Sync on detail (including empty-state
  "Sync now" buttons); API remains the backstop (422).
- **Stale-detail fix** (found by browser acceptance): `DataSourceDetail` loaded once on
  mount and kept its snapshot. `loadSource` gained a silent mode (replaces source on
  success, never touches `loading`, overlap guard); refetch on 5s interval (visible tab
  only), window `focus`, and `hashchange`. Tab/scroll/test-sync state preserved.

### Residuals O4 / O2 / T1 / T2 — FIXED (full report: `acceptance/residuals-o2-o4-t1-t2-report.md`)
- **O4** (dead-DB scan zombie): expired-lease sweep already existed and works after
  recovery; new orphan-scan sweep in `Worker.claim()` fails `queued` scans older than a
  60s grace period with no live job (+ audit row). Also closes a second trigger found
  while tracing: 429 queue-full after the scan row commits leaves a jobless scan.
  Narrowed residual: while the DB is down nothing can persist; reconciliation happens
  after recovery + a running worker's next claim cycle.
- **O2**: failing cache reads in the `ConnectionError` fallback now degrade to the same
  terminal handling as the primary failure (3 sites in `service.py`).
- **T1** (cache upsert race): single `INSERT … ON CONFLICT DO UPDATE` via
  `_advisory_cache_upsert_stmt`; old code fails the 2-thread hammer 24/25 rounds, fixed
  code passes 25/25. Postgres leg compile-verified only — **live Postgres qualification
  of the upsert is owed on the Mac**.
- **T2**: S2 guard now runs before dedupe; a malformed duplicate copy raises instead of
  being silently skipped. (A malformed duplicate now fails the whole scan to `unknown` —
  by design, same as a single malformed copy.)
- **RemoteDisconnected — Step 1 V1 fix VERIFIED (holds):** 3/3 exact-type tests + new
  end-to-end proof (seeded cache, connection drops mid-response → scan ends `unknown`,
  `finished_at` set, 1 finding from cache; never propagated/zombie/false-clean).
  Verdict-correction note confirmed accurate and copied into
  `dev/acceptance/verdict-correction-remote-disconnected.md`. No migration for any of
  the above; head stays 0014.

### Mac re-snapshot (full report: `dev/acceptance/mac-resnapshot-2026-12-01.md`)
- Mac reachable, **unchanged** since 2026-11-30 (0 files modified/created; manifest
  byte-identical, overall `863c7bb9…`, 350 entries; head 0007). dev now matches the Mac
  manifest on 237/350 files (was 204); 44 differ, 69 Mac-only.
- `.cjs` dispositions: `qualify_operational_ui.cjs` → **INTEGRATE** (all 3 former hard
  failures cleared); `qualify_payments_browser.cjs` → **INTEGRATE with the `corrupt`
  profile decision-gated** (archive-fallback decision unresolved; `real` profile needs
  `scan_payments_releases.py` re-run — dev release-2.0 digest is a reconstruction).
- **Gap:** Mac `data_sources` rows could not be enumerated from the VM (device API
  refused the live-DB upload, HTTP 403) — port-time enumeration on the Mac is required.
- `dev/HANDOVER.md` §8 replaced with the full safe-integration procedure and §15 added
  for the allowlist (default-deny: no Mac Postgres source auto-authorized).

## 3. Test results (final tree state, re-run by the coordinator)

| Suite | Result |
|---|---|
| Allowlist backend `test_pg_destination_allowlist.py` (30 tests, incl. live localhost discovery) | **30 passed** |
| D9 gate `test_data_collection_gate_d9_network_dsn.py` | **18 passed** |
| Residuals `test_residuals_o2_o4_t1_t2.py` (14 tests, each verified to fail pre-fix) | **14 passed** |
| RemoteDisconnected `test_step1_remote_disconnected.py` | **3 passed** |
| Combined focused run (above 4 files) | **65 passed** |
| Postgres lab `test_postgres_lab.py` | **19 passed** |
| Residuals focused suites (gates + lifecycle + Step 1/2a/3) | **259 passed, 1 skipped** (live OSV by design) |
| Frontend suite `node --test tests/*.test.mjs` | **121 passed, 0 failed** (111 pre-existing + 9 allowlist UI + 1 stale-detail gate test) |
| Frontend typecheck / production build | Clean / clean, 1608 modules, JS 486.27 kB |
| Browser acceptance (real Playwright Chromium, :8047 scratch server) | **47/47 checks, 0 pageerrors** (see §4) |
| Stale-detail live probe (Playwright, rebuilt dist) | **23/23, 0 pageerrors** |

Negative cases covered (all 422/403 with 0 rows stored where applicable): unlisted
localhost, unlisted private 10.x/192.168.x, link-local 169.254.x, wrong port/address,
duplicate-host, hostaddr override, multi-host with one unauthorized, URL `?host=`
override, `service=`/`servicefile=`, remote-TLS-required, DNS-rebinding via flipping
stub resolver, PGHOST/PGPORT/PGSERVICE/PGOPTIONS/PGSSLMODE neutralization on both
psql and psycopg paths, revoked destination (create/test/sync/connect refuse),
non-owner approval (403), re-approve re-authorizes, no credential in any DB/API response.

Existing-test updates (not weakenings — same assertions, allowlist approval added
first): `test_data_collection.py` (3 postgres sources), `test_b4_owner_gate_put.py`,
`test_step1_isolation_auth.py`, D9 `test_d9_password_never_observable`; head-pin
maintenance 0013→0014 in the migration-head tests + G2 + step2a-relationships.

## 4. Browser acceptance (evidence: `dev/acceptance/allowlist-browser/`)
Real headless Chromium (Playwright 1.65.2) drove the real dev server against a fresh
scratch DB. Harness `allowlist-browser-check.py`, `results.json`, `CHECKLIST.md`,
11 screenshots (light + dark).
- Settings allowlist 13/13; revoke + audit 3/3; revoked enforcement 13/13; negatives
  6/6; visual 12/12 (no overflow at 1440/820/390 either theme; contrast spot-checks
  ≥ 4.5:1; no placeholder text). 30 console.error, 0 pageerrors — all expected HTTP
  responses (401 role-switching, 422 intentional negatives, 403 intentional denials,
  409 intentional duplicates).
- **Live Postgres discovery (browser):** re-approve → create → test 200 `ok`
  ("PostgreSQL database postgres with 0 tables", discovered 1) → sync 202 → job
  succeeded 100% → 1 resource (`postgres_database`, `127.0.0.1/postgres`) → 2 `use`
  audit rows (`live-discovery.json`).
- **Stale-detail probe:** banner + disabled Test/Sync in 1.02 s via poll after API-side
  revoke; cleared in 0.26 s after re-approval; reappeared in 0.26 s after re-revoke;
  tab + scroll preserved. Screenshot confirms banner + greyed buttons.

## 5. Environment notes / blockers encountered and resolved
- PostgreSQL binaries were wiped by a VM restart; the runtime OS-intent replay held
  the apt/dpkg lock for hours (pids 838 → 817 shell → 6512/5574). No apt run was made
  concurrently with the replay. The replay eventually installed postgresql-16 (16.15);
  cluster `16 main` started and left **online** on :5432.
- Live-discovery test first failed on auth, not the allowlist: stock Ubuntu pg_hba
  requires scram-sha-256 for TCP; the test assumed trust/peer auth. Fixed by having
  the test set a throwaway password on the local postgres role and use it in the DSN
  (docstring corrected). The allowlist had authorized correctly — the failure was
  purely lab auth. **Lab-auth flake (environmental):** the `postgres` role password
  stopped authenticating once mid-run and worked again immediately after re-setting,
  with no cluster restart; cause undetermined. Mac-side live qualification should
  verify auth immediately before the run.
- Docker still absent in this VM — Docker-dependent functionality remains explicitly
  unqualified here; Mac-side procedures are in HANDOVER §8.5.
- Scratch servers used by workers (:8047, detail-refresh) were stopped; scratch DBs
  remain under `/tmp/allowlist-browser/`.

## 6. Observations (not failures)
- Settings allowlist table's rightmost columns (Approved date, Audit/Revoke) need
  in-container scrolling at 1440px.
- Pre-existing, out of scope: Settings "Your account" shows `Role: collaborator` for
  the owner (role comes from `users.role`; owner-ness from `workspace.admin_id`).
- `destination_revoked` for hostname (non-IP) destinations re-resolves DNS at
  revoke/approve time, exactly as `check_postgres_source` already does at test/sync.
- T2: a malformed duplicate copy now fails the whole scan to `unknown` (by design).
- Real VoiceOver / real mobile touch / axe-core unavailable in this VM (same as
  Step 5); `.cjs` profiles are a separate track; Mac-side acceptance not done here.

## 7. What is owed (for the parent / re-qualification track)
- **No freeze and no verdict from this program** — the independent re-qualification
  track freezes and judges the candidate (round-2 verdict pending separately).
- Live Postgres qualification of the T1 upsert on the Mac (compile-verified only here).
- Mac-side acceptance per HANDOVER §8.5 (live OSV re-scan, live Postgres + Docker
  discovery, Docker image execution, `.cjs` browser qualification, VoiceOver, axe-core,
  full suites on the Mac, three demo inventories + 2.0 dashboard run).
- Decisions still owed: owner-gate scope (postgres-only vs all kinds + scans); `.cjs`
  `corrupt` profile vs workflow-gate archive fallback; `demo-inventory-safe-complete.json`
  port; single terminal-state writer; `CSX_LOCAL_POSTGRES_LAB` gate vs unconditional.
- The round-2 re-qualification verdict, when it lands, becomes a fix list for this
  coordinator (fix-round coordinator role).

## 8. Evidence index
- `dev/backend/migrations/versions/0014_pg_destination_allowlist.py`
- `dev/backend/app/data_collection/destinations.py`, `adapters.py`, `service.py`
- `dev/backend/app/database.py`, `main.py`, `schemas.py`
- `dev/backend/tests/test_pg_destination_allowlist.py` (30 tests)
- `dev/backend/tests/test_residuals_o2_o4_t1_t2.py` (14 tests)
- `dev/frontend/src/PgDestinations.tsx`, `dev/frontend/tests/pg-destinations.test.mjs`
- `dev/acceptance/allowlist-browser/` (harness, results, checklist, screenshots, live-discovery.json, probes)
- `dev/acceptance/mac-resnapshot-2026-12-01.md`
- `dev/acceptance/residuals-o2-o4-t1-t2-report.md`
- `dev/acceptance/verdict-correction-remote-disconnected.md`
- `dev/HANDOVER.md` (§8 replaced, §15 allowlist addition)
