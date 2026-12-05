# Step 2a verification summary (2026-11-30, final code)

Work in `~/workspace/eri_data_collection/dev/` only. Nothing written to
`qual-r4/` or to the Mac. Full backend suite NOT run (Phase 6 owns it).

## New tests (final code, full re-run)

- `backend/tests/test_step2a_relationships.py` + `backend/tests/test_step2a_invalidation_requalify.py`:
  **29 passed** in 500.82s (19 + 10). Covers: writer uniqueness/upsert/version,
  workspace isolation (writer + read paths), provenance-required, G3 canonical
  identity (both spellings, rejection of empty/`://` ids, `aws_s3_bucket`
  acceptance per the pre-existing G3 pin), component identity across scans,
  closed enum/triples, self-edge, contract edges + eligibility, AFFECTS
  freshness, impact single-hop + unknown legs + depth=2 422, no-string-matching
  HAS_SCAN, discovery dedup, restart persistence, source-removal no-orphans,
  Twin stored edges, backfill counts + idempotency, fresh head-0012 schema;
  scan-finding invalidation (+ no-link negative), requalify auth + edge
  invalidation, advisory-refresh propagation, reassessment dedupe + loop
  prevention, reassess endpoint, release rebuild unsupported + independent
  approval, SBOM from local directory, incidents/containment/workloads/identities.

## Affected suites (final code)

- A split (`test_data_collection.py` + `test_data_collection_gate_d3_d4_d5_lifecycle.py`):
  **59 passed** in 59.62s.
- B split (`test_data_collection_g2_osv_correctness.py`,
  `test_data_collection_g3_reassessment.py`,
  `test_data_collection_gate_original_defects.py`,
  `test_evidence_monitoring_migration.py`, `test_evidence_review_migration.py`,
  `test_workspace_backup.py`, `test_step1_isolation_auth.py`,
  `test_step1_r1_sbom_target_sealed.py`): **109 passed, 1 skipped**
  (live-OSV check, needs `CSX_LIVE_OSV=1`) in 1454.07s.
- Frontend: `node --test tests/*.mjs` **105 passed**; `npm run build` (tsc + vite) green.

## Migration chain (script `dev/acceptance/step2a-migration-chain.py`, log `step2a-migration-chain.log`)

Fresh install head 0012 + 5 tables + empty autogenerate diff: PASS.
0009 -> 0010 (defective OSV scan requalified, grype untouched, 1 audit event):
PASS. 0010 -> 0011 (`target_sealed` present): PASS. 0011 sealed-target via
app (secret-bearing target stored redacted, real path sealed): PASS.
0011 -> 0012 (head 0012, no backfill audit row — exact preservation): PASS.
Downgrade 0012 -> 0011, 0011 -> 0010, re-upgrade to head 0012: PASS.

## Environment notes

- PostgreSQL 16 cluster `main` was DOWN at the start of the session and was
  restarted. Mid-session the VM was replaced (runtime restart): PostgreSQL was
  entirely absent afterwards; reinstalled via `apt-get update && apt-get
  install -y postgresql` (16.15) and started — cluster online on 5432, fresh
  install with no prior databases/roles. All Step 2a tests use SQLite and do
  not depend on Postgres.
- A runtime restart interrupted the first B-split re-run at ~85% (no result
  recorded); the split was re-run from scratch afterwards (109 passed).
- Two tests failed in an early parallel run (symlink-escape, collection-roots)
  but pass uncontended and in the final A split (59/59); treated as
  contention flakes under two parallel suites on 1.5 shared CPUs, not code
  defects — no test was weakened.

## Bugs found by the affected suites and fixed (all in dev/)

1. `_reassessment_contracts` edge-first query was lossy (missed contracts
   whose changed resource is a required key, not on PROTECTS/BACKS_UP legs)
   — reverted to the exact payload intersection (G3 tests failed before, pass now).
2. `canonical_resource_id` rejected kinds outside the closed set — broke the
   pre-existing G3 `aws_s3_bucket` pin; kind validation is now the writer's
   endpoint-resolution job.
3. `GET /api/relationships` leaked cross-workspace rows (writer already
   rejected them) — list + single-GET now filter `workspace_id = 'primary'`.
4. `_fail_scan` Incident insert violated the `created_by -> users` FK
   (D3 tests use literal `"test-user"`) and broke the scan-failed marking —
   incident is now best-effort in its own session after the failed commit.
5. `remove_data_source` added a second audit row, breaking B.1's audit +1 pin
   — supersede count folded into the existing `data_source.deleted` audit.
6. 0012 backfill wrote a `relationship.backfilled` audit row, breaking the
   migration tests' exact-preservation pin — backfill now writes no audit row
   (counts derivable from the edge table + deterministic re-run).
7. Backfill `runs_by_inventory` keyed by `source_id` instead of
   `inventory_id` (DERIVED_FROM never fired); backfill also wrote a
   monitor -> DATA_SOURCE leg from an EvidenceSource id (fabricated link) —
   removed. `remove_data_source` missed edges whose endpoint IS a deleted
   run/scan/source (DERIVED_FROM inventory -> run is evidenced by the
   inventory) — now superseded too.
