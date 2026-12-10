# P1 increments 0/1/2 drift check — current Mac files

**Date:** 2026-12-08 ~15:30 IST. **Mac HEAD:** d905c69 (codex/cloudsentinel-v4).
**Verified state:** Addendum 321 PASS, landed 5ecc15d, 42 graph tests at that time.
**Method:** pulled the 8 current Mac graph files fresh (files-only read, no Mac
edits), diffed against `p1-closeout-fixes/patched/`, checked every P1 marker in
code, and ran the graph set in a VM replica overlay (dev-v4 base + current Mac
graph files + current Mac database.py + migrations 0023–0028).

## Verdict: NO DRIFT

All P1 markers intact in the current Mac files:

- F-A: `_NODE_TYPES` has DATA_SOURCE + EVIDENCE_REVIEW; the two FK lookups
  (`collection_run`, `evidence_review`) and both backing queries present.
- F-B: `classify_provenance` returns `"unknown"` when `run_source_kind is
  None` (code + the two-deviation docstring intact).
- F-D: stale "not projected yet" sentence gone; COVERAGE_NOTES says all 14
  node types project.
- F-J: `Principal.arn` has `Field(max_length=2048)` + `arn_valid`; the
  Addendum 378 segment tightening is present (stricter, not weaker).
- F-H: both role-matrix tests present.
- Increment 0: F1–F6 markers all present. Increment 1: 14 node types
  (13 + SERVICE_IDENTITY). Increment 2: PROVENANCE_CLASSES present.
- F-C deviation stands as recorded: no `reattributed` flag anywhere.

## Files changed since the verified state (later legitimate work, not drift)

- 6 of 8 changed; `test_v4_security_graph_entity.py` and
  `test_v4_graph_evidence_sources.py` are byte-identical to the verified
  patched files. Test count 42 → 44 (+2 P5 followed-hop tests).
- Changes are P2 SERVICE_IDENTITY (schema 6→7, 14th type), P5 followed-hop
  attribution + proposals table, P9 lab job, Addendum 378 ARN segment rule,
  Mac collectors, P3 cut-sets/counterfactual, `begin_projection_read` (F-G).

## Replica test run: 41 passed / 3 failed (44 tests, 211 s)

All 5 P1 close-out tests pass (F-A, F-B, F-J, both F-H). The 3 failures are
proven replica-base limits — the old dev-v4 base lacks Mac-side writer logic:

1. P5 followed-hop test — replica's old `service.py` writes HAS_SCAN only
   for a release_artifact target; the Mac's writer (service.py ~1832) also
   writes it from a non-release resource with a stored CONTAINS hop.
2. Stale grype test — replica's old writer treats stale as only "too old";
   the Mac's `sbom.py:759 external_advisory_is_fresh` requires
   `0 <= now - timestamp`, so a future fetched_at is stale → "unknown".
3. Monitor test — known pre-existing hybrid-tree limit from the fixes note
   (needs the Mac's Increment 5 writer).

Scope: replica run, not a Mac run — the Mac run is what qualifies it. The
code inspection is on the actual current Mac files.
