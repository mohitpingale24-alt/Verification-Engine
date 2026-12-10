# Integration record — resume directive 2026-12-07 11:39 IST

Branch codex/cloudsentinel-v4, commit 17524095, migration head 0023, graph schema 6.

## Checksums verified (VM, sha256sum -c)
- next-increments/SHA256SUMS: 15/15 OK (interfaces, directory, refinement, formal).
- resume-243bd37/SHA256SUMS: 6/6 OK (interrupted-attribution.patch + 5 scanner files).
  (The two .log entries in that manifest were not re-verified; they are run logs, not integration inputs.)

## Integrated by Muse (Mac writes, byte-for-byte)
- Interface patch then directory patch, in order, to adapters.py, service.py,
  schemas.py, DataSources.tsx. Dry-run OK for both; py_compile OK; adapters.py
  pull-back byte-identical to the patched VM copy (sha256 11ebd3b6...).
- New: backend/app/data_collection/mac_interfaces.py + backend/tests/test_mac_interfaces.py
  (2,812 / 2,374 bytes); backend/app/data_collection/mac_local_directory.py +
  backend/tests/test_mac_local_directory.py (3,628 / 2,881 bytes).
- Formal checker to backend/validation/: recovery_properties.py (7,957),
  validate_recovery_properties.py (2,102), test_recovery_properties.py (2,714).
  Preserved evidence property-crosscheck.json: 42 cases, all matched, 3.03 s.
- Refinement fingerprint to backend/validation/: refinement_scope.py (2,587),
  test_refinement_scope.py (1,135). Engine dir is backend/app/engine
  (analysis, containment, policy, timed, common_recovery all present).

## Already present in commit 17524095 — no change made
- Migration-head correction: test_9_migration_reconciliation.py asserts 0023
  (8 places), byte-identical to the disposable tree's copy; 0023 migration file present.
- Scanner corrections: scanner/adapters.py byte-identical to the Mac's pre-patch
  adapters.py; scanner test files match the Mac's current sizes.
- Attribution patch (schema 5 -> 6): already in security_graph.py (schema 6).
  The register records the deviation: no per-edge reattributed flag — the preceding
  binding is explicitly unknown. Muse's earlier Increment 6 draft (VM only, never
  ported to the Mac) is superseded by this.

## Pending (needs Mohit on the Mac, one command at a time)
1. Collector tests: pytest backend/tests/test_mac_interfaces.py backend/tests/test_mac_local_directory.py -q
2. Migration test: pytest backend/tests/test_9_migration_reconciliation.py -q
3. Formal test: PYTHONPATH=backend/validation python -m pytest backend/validation/test_recovery_properties.py -q
   (top-level import needs the validation dir on the path)
4. Refinement test: CSX_REFINE_QUAL_ENGINE=backend/app/engine PYTHONPATH=backend/validation python -m pytest backend/validation/test_refinement_scope.py -q
5. Validator re-run: python backend/validation/validate_recovery_properties.py (expect 42 matched)
Then GPT 2 (MacBook) independent verification, then update the register.
