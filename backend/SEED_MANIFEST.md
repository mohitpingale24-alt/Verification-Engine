# CloudSentinel-X backend seed manifest

Point-in-time copy of the Mac backend into `~/workspace/eri_redesign/`, read-only on the Mac (device `files.search` enumeration + `files.upload` per file, then `mv` into place).

- Mac source root: `/Users/mohit/College/ERI` (device: Mohit's MacBook Air, `bf8a046c-fc9f-40d7-1cc1-81a829cf20ae`)
- Snapshot enumerated: 2026-11-29 ~07:51 UTC; pull completed 2026-11-29 ~07:54 UTC.
- No seeded file was edited after copying. The test suite was NOT run (coordinator runs it).
- Excluded by scope: `__pycache__` / `*.pyc`, `runtime/`, `artifacts/`, DB files, `backend/migrations/`, `backend/validation/`, `frontend/` (another agent owns it), `~/workspace/eri_2_0` (never touched).
- `scripts/`: only `scripts/start.py` was copied. The Mac `scripts/` folder holds ~47 other `.py` files (benchmarks / validators); they were listed but NOT copied — out of scope for this seed.

## Totals

- Files seeded: **119**
- `.py` files: **113** (112 under `backend/app` + `backend/tests` counting `backend/__init__.py` — breakdown: `backend/app` 32, `backend/tests` 79, `backend/__init__.py` 1; plus `scripts/start.py` 1)
- Total bytes (Mac): **1190363**; total bytes (VM copy): **1190363**
- `.py` bytes: **1186030**
- Test functions (`grep -r "def test_" backend/tests`): **725**
- Size mismatches Mac vs VM: **0**
- Files modified on 2026-11-29 (mid-sync risk flag): **19**

## Mid-sync check

The Mac was being edited by another sync agent during this pull (files in `backend/app/lab/*`, `main.py`, `database.py`, `schemas.py`, `worker.py`, `recoverability.py` modified 2026-11-29 ~07:23–07:40 UTC). After the pull, `files.search` was re-run for both `backend/app` and `backend/tests` filtered to `modified_after 2026-11-29T00:00:00Z`: all 19 flagged files returned the SAME `modified_at` and `size_bytes` as the initial snapshot — **no file changed during the pull**. Latest Mac mtime among seeded files is 2026-11-29T07:38:26Z, ~13 minutes before the pull started, so the snapshot looks stable, but it is still a point-in-time capture: re-seed before trusting it against a later Mac state.

Flagged files (modified 2026-11-29): `backend/app/lab/__init__.py`, `adapter.py`, `checker.py`, `execution.py`, `validation.py`, `workflow.py`, `backend/app/database.py`, `main.py`, `schemas.py`, `worker.py`, `backend/app/engine/local_recovery.py`, `recoverability.py`, `backend/tests/test_application.py`, `test_evidence_monitoring_migration.py`, `test_evidence_review_migration.py`, `test_integrated_lab.py`, `test_local_recovery_lab.py`, `test_recoverability.py`, `test_workspace_backup.py`.

## Pull failures / gaps

- None. All 119 files uploaded and moved successfully; every VM size matches its Mac size.
- Inconsistency noted, not a failure: `backend/tests/__init__.py` is 0 bytes on the Mac (empty file) and was copied as 0 bytes. `backend/app/lab/` is a NEW package created 2026-11-29 (all six of its files date from the mid-sync window) — it did not exist in earlier snapshots of this project.

## Files

| Mac path | Mac size (bytes) | Mac modified_at (UTC) | VM destination | Copied size (bytes) | Size match | Modified 2026-11-29 |
|---|---|---|---|---|---|---|
| `/Users/mohit/College/ERI/Dockerfile` | 994 | 2026-10-23T06:16:54Z | `~/workspace/eri_redesign/Dockerfile` | 994 | yes | no |
| `/Users/mohit/College/ERI/alembic.ini` | 611 | 2026-10-11T06:08:53Z | `~/workspace/eri_redesign/alembic.ini` | 611 | yes | no |
| `/Users/mohit/College/ERI/backend/__init__.py` | 29 | 2026-10-11T05:51:48Z | `~/workspace/eri_redesign/backend/__init__.py` | 29 | yes | no |
| `/Users/mohit/College/ERI/backend/app/__init__.py` | 22 | 2026-10-11T05:51:48Z | `~/workspace/eri_redesign/backend/app/__init__.py` | 22 | yes | no |
| `/Users/mohit/College/ERI/backend/app/auth.py` | 4413 | 2026-10-20T12:07:58Z | `~/workspace/eri_redesign/backend/app/auth.py` | 4413 | yes | no |
| `/Users/mohit/College/ERI/backend/app/aws_collector.py` | 40203 | 2026-10-11T12:11:52Z | `~/workspace/eri_redesign/backend/app/aws_collector.py` | 40203 | yes | no |
| `/Users/mohit/College/ERI/backend/app/aws_cost_guard.py` | 7512 | 2026-10-11T12:11:28Z | `~/workspace/eri_redesign/backend/app/aws_cost_guard.py` | 7512 | yes | no |
| `/Users/mohit/College/ERI/backend/app/capabilities.py` | 941 | 2026-10-25T07:59:09Z | `~/workspace/eri_redesign/backend/app/capabilities.py` | 941 | yes | no |
| `/Users/mohit/College/ERI/backend/app/config.py` | 2328 | 2026-10-25T07:59:09Z | `~/workspace/eri_redesign/backend/app/config.py` | 2328 | yes | no |
| `/Users/mohit/College/ERI/backend/app/database.py` | 12747 | 2026-11-29T07:31:50Z | `~/workspace/eri_redesign/backend/app/database.py` | 12747 | yes | YES |
| `/Users/mohit/College/ERI/backend/app/engine/__init__.py` | 264 | 2026-11-22T09:02:10Z | `~/workspace/eri_redesign/backend/app/engine/__init__.py` | 264 | yes | no |
| `/Users/mohit/College/ERI/backend/app/engine/analysis.py` | 51530 | 2026-10-17T08:27:05Z | `~/workspace/eri_redesign/backend/app/engine/analysis.py` | 51530 | yes | no |
| `/Users/mohit/College/ERI/backend/app/engine/certificates.py` | 5921 | 2026-10-17T08:27:05Z | `~/workspace/eri_redesign/backend/app/engine/certificates.py` | 5921 | yes | no |
| `/Users/mohit/College/ERI/backend/app/engine/common_recovery.py` | 24535 | 2026-10-17T08:04:24Z | `~/workspace/eri_redesign/backend/app/engine/common_recovery.py` | 24535 | yes | no |
| `/Users/mohit/College/ERI/backend/app/engine/containment.py` | 18089 | 2026-10-17T08:02:51Z | `~/workspace/eri_redesign/backend/app/engine/containment.py` | 18089 | yes | no |
| `/Users/mohit/College/ERI/backend/app/engine/hardening.py` | 13326 | 2026-10-11T07:33:28Z | `~/workspace/eri_redesign/backend/app/engine/hardening.py` | 13326 | yes | no |
| `/Users/mohit/College/ERI/backend/app/engine/inventory.py` | 6949 | 2026-10-11T08:06:53Z | `~/workspace/eri_redesign/backend/app/engine/inventory.py` | 6949 | yes | no |
| `/Users/mohit/College/ERI/backend/app/engine/local_recovery.py` | 2376 | 2026-11-29T07:33:57Z | `~/workspace/eri_redesign/backend/app/engine/local_recovery.py` | 2376 | yes | YES |
| `/Users/mohit/College/ERI/backend/app/engine/policy.py` | 17619 | 2026-10-11T08:05:38Z | `~/workspace/eri_redesign/backend/app/engine/policy.py` | 17619 | yes | no |
| `/Users/mohit/College/ERI/backend/app/engine/recoverability.py` | 40763 | 2026-11-29T07:25:13Z | `~/workspace/eri_redesign/backend/app/engine/recoverability.py` | 40763 | yes | YES |
| `/Users/mohit/College/ERI/backend/app/engine/timed.py` | 34101 | 2026-11-05T06:13:50Z | `~/workspace/eri_redesign/backend/app/engine/timed.py` | 34101 | yes | no |
| `/Users/mohit/College/ERI/backend/app/evidence_monitoring.py` | 18613 | 2026-10-20T06:11:22Z | `~/workspace/eri_redesign/backend/app/evidence_monitoring.py` | 18613 | yes | no |
| `/Users/mohit/College/ERI/backend/app/evidence_reviews.py` | 19536 | 2026-10-17T09:12:16Z | `~/workspace/eri_redesign/backend/app/evidence_reviews.py` | 19536 | yes | no |
| `/Users/mohit/College/ERI/backend/app/import_validation.py` | 1015 | 2026-10-25T07:59:09Z | `~/workspace/eri_redesign/backend/app/import_validation.py` | 1015 | yes | no |
| `/Users/mohit/College/ERI/backend/app/job_admission.py` | 597 | 2026-10-20T06:11:22Z | `~/workspace/eri_redesign/backend/app/job_admission.py` | 597 | yes | no |
| `/Users/mohit/College/ERI/backend/app/lab/__init__.py` | 75 | 2026-11-29T07:24:06Z | `~/workspace/eri_redesign/backend/app/lab/__init__.py` | 75 | yes | YES |
| `/Users/mohit/College/ERI/backend/app/lab/adapter.py` | 5126 | 2026-11-29T07:30:36Z | `~/workspace/eri_redesign/backend/app/lab/adapter.py` | 5126 | yes | YES |
| `/Users/mohit/College/ERI/backend/app/lab/checker.py` | 10158 | 2026-11-29T07:37:18Z | `~/workspace/eri_redesign/backend/app/lab/checker.py` | 10158 | yes | YES |
| `/Users/mohit/College/ERI/backend/app/lab/execution.py` | 3681 | 2026-11-29T07:25:23Z | `~/workspace/eri_redesign/backend/app/lab/execution.py` | 3681 | yes | YES |
| `/Users/mohit/College/ERI/backend/app/lab/validation.py` | 1435 | 2026-11-29T07:30:36Z | `~/workspace/eri_redesign/backend/app/lab/validation.py` | 1435 | yes | YES |
| `/Users/mohit/College/ERI/backend/app/lab/workflow.py` | 4306 | 2026-11-29T07:37:18Z | `~/workspace/eri_redesign/backend/app/lab/workflow.py` | 4306 | yes | YES |
| `/Users/mohit/College/ERI/backend/app/main.py` | 58167 | 2026-11-29T07:31:50Z | `~/workspace/eri_redesign/backend/app/main.py` | 58167 | yes | YES |
| `/Users/mohit/College/ERI/backend/app/schemas.py` | 14462 | 2026-11-29T07:33:57Z | `~/workspace/eri_redesign/backend/app/schemas.py` | 14462 | yes | YES |
| `/Users/mohit/College/ERI/backend/app/secrets.py` | 599 | 2026-10-11T05:54:26Z | `~/workspace/eri_redesign/backend/app/secrets.py` | 599 | yes | no |
| `/Users/mohit/College/ERI/backend/app/worker.py` | 17774 | 2026-11-29T07:31:50Z | `~/workspace/eri_redesign/backend/app/worker.py` | 17774 | yes | YES |
| `/Users/mohit/College/ERI/backend/tests/__init__.py` | 0 | 2026-10-11T06:03:45Z | `~/workspace/eri_redesign/backend/tests/__init__.py` | 0 | yes | no |
| `/Users/mohit/College/ERI/backend/tests/test_application.py` | 23010 | 2026-11-29T07:24:32Z | `~/workspace/eri_redesign/backend/tests/test_application.py` | 23010 | yes | YES |
| `/Users/mohit/College/ERI/backend/tests/test_authority_mutation_reference.py` | 973 | 2026-10-23T06:04:11Z | `~/workspace/eri_redesign/backend/tests/test_authority_mutation_reference.py` | 973 | yes | no |
| `/Users/mohit/College/ERI/backend/tests/test_authority_recovery_edges.py` | 9871 | 2026-10-11T13:00:30Z | `~/workspace/eri_redesign/backend/tests/test_authority_recovery_edges.py` | 9871 | yes | no |
| `/Users/mohit/College/ERI/backend/tests/test_authority_recovery_validation.py` | 7322 | 2026-10-11T13:04:26Z | `~/workspace/eri_redesign/backend/tests/test_authority_recovery_validation.py` | 7322 | yes | no |
| `/Users/mohit/College/ERI/backend/tests/test_aws_collector.py` | 19336 | 2026-10-11T12:11:28Z | `~/workspace/eri_redesign/backend/tests/test_aws_collector.py` | 19336 | yes | no |
| `/Users/mohit/College/ERI/backend/tests/test_aws_cost_guard.py` | 12573 | 2026-10-11T12:11:52Z | `~/workspace/eri_redesign/backend/tests/test_aws_cost_guard.py` | 12573 | yes | no |
| `/Users/mohit/College/ERI/backend/tests/test_branch_requalification.py` | 5074 | 2026-11-04T05:47:21Z | `~/workspace/eri_redesign/backend/tests/test_branch_requalification.py` | 5074 | yes | no |
| `/Users/mohit/College/ERI/backend/tests/test_branch_reuse_assumptions.py` | 8126 | 2026-11-05T05:50:32Z | `~/workspace/eri_redesign/backend/tests/test_branch_reuse_assumptions.py` | 8126 | yes | no |
| `/Users/mohit/College/ERI/backend/tests/test_capabilities.py` | 2320 | 2026-10-23T05:52:09Z | `~/workspace/eri_redesign/backend/tests/test_capabilities.py` | 2320 | yes | no |
| `/Users/mohit/College/ERI/backend/tests/test_certificate_application.py` | 8269 | 2026-10-17T10:00:11Z | `~/workspace/eri_redesign/backend/tests/test_certificate_application.py` | 8269 | yes | no |
| `/Users/mohit/College/ERI/backend/tests/test_certificate_authority.py` | 22290 | 2026-10-17T10:57:37Z | `~/workspace/eri_redesign/backend/tests/test_certificate_authority.py` | 22290 | yes | no |
| `/Users/mohit/College/ERI/backend/tests/test_certificate_authority_application.py` | 17667 | 2026-10-17T10:38:24Z | `~/workspace/eri_redesign/backend/tests/test_certificate_authority_application.py` | 17667 | yes | no |
| `/Users/mohit/College/ERI/backend/tests/test_certificate_capture_edges.py` | 9027 | 2026-10-17T08:33:21Z | `~/workspace/eri_redesign/backend/tests/test_certificate_capture_edges.py` | 9027 | yes | no |
| `/Users/mohit/College/ERI/backend/tests/test_certificate_cli.py` | 11127 | 2026-10-17T10:00:11Z | `~/workspace/eri_redesign/backend/tests/test_certificate_cli.py` | 11127 | yes | no |
| `/Users/mohit/College/ERI/backend/tests/test_certificate_combined.py` | 23080 | 2026-10-17T10:54:50Z | `~/workspace/eri_redesign/backend/tests/test_certificate_combined.py` | 23080 | yes | no |
| `/Users/mohit/College/ERI/backend/tests/test_certificate_combined_application.py` | 19905 | 2026-10-17T10:54:49Z | `~/workspace/eri_redesign/backend/tests/test_certificate_combined_application.py` | 19905 | yes | no |
| `/Users/mohit/College/ERI/backend/tests/test_certificate_delayed_application.py` | 11612 | 2026-10-17T10:00:33Z | `~/workspace/eri_redesign/backend/tests/test_certificate_delayed_application.py` | 11612 | yes | no |
| `/Users/mohit/College/ERI/backend/tests/test_certificate_delayed_validation.py` | 15296 | 2026-10-17T10:53:51Z | `~/workspace/eri_redesign/backend/tests/test_certificate_delayed_validation.py` | 15296 | yes | no |
| `/Users/mohit/College/ERI/backend/tests/test_certificate_mutations.py` | 7540 | 2026-10-17T10:01:25Z | `~/workspace/eri_redesign/backend/tests/test_certificate_mutations.py` | 7540 | yes | no |
| `/Users/mohit/College/ERI/backend/tests/test_certificate_shared_application.py` | 16003 | 2026-10-17T10:27:19Z | `~/workspace/eri_redesign/backend/tests/test_certificate_shared_application.py` | 16003 | yes | no |
| `/Users/mohit/College/ERI/backend/tests/test_certificate_shared_keys.py` | 20404 | 2026-10-17T10:53:51Z | `~/workspace/eri_redesign/backend/tests/test_certificate_shared_keys.py` | 20404 | yes | no |
| `/Users/mohit/College/ERI/backend/tests/test_certificate_verifier.py` | 14317 | 2026-10-17T10:00:11Z | `~/workspace/eri_redesign/backend/tests/test_certificate_verifier.py` | 14317 | yes | no |
| `/Users/mohit/College/ERI/backend/tests/test_cloud_qualification.py` | 7538 | 2026-11-07T17:28:12Z | `~/workspace/eri_redesign/backend/tests/test_cloud_qualification.py` | 7538 | yes | no |
| `/Users/mohit/College/ERI/backend/tests/test_collection_pagination.py` | 5696 | 2026-10-23T05:59:52Z | `~/workspace/eri_redesign/backend/tests/test_collection_pagination.py` | 5696 | yes | no |
| `/Users/mohit/College/ERI/backend/tests/test_common_recovery.py` | 11737 | 2026-10-11T11:36:55Z | `~/workspace/eri_redesign/backend/tests/test_common_recovery.py` | 11737 | yes | no |
| `/Users/mohit/College/ERI/backend/tests/test_composition_contract.py` | 7399 | 2026-11-05T05:58:43Z | `~/workspace/eri_redesign/backend/tests/test_composition_contract.py` | 7399 | yes | no |
| `/Users/mohit/College/ERI/backend/tests/test_delivery_refinement.py` | 3629 | 2026-11-07T06:45:15Z | `~/workspace/eri_redesign/backend/tests/test_delivery_refinement.py` | 3629 | yes | no |
| `/Users/mohit/College/ERI/backend/tests/test_engine.py` | 31290 | 2026-10-11T07:47:26Z | `~/workspace/eri_redesign/backend/tests/test_engine.py` | 31290 | yes | no |
| `/Users/mohit/College/ERI/backend/tests/test_evidence_monitoring_application.py` | 29901 | 2026-10-20T05:46:20Z | `~/workspace/eri_redesign/backend/tests/test_evidence_monitoring_application.py` | 29901 | yes | no |
| `/Users/mohit/College/ERI/backend/tests/test_evidence_monitoring_capacity.py` | 10422 | 2026-10-20T05:49:37Z | `~/workspace/eri_redesign/backend/tests/test_evidence_monitoring_capacity.py` | 10422 | yes | no |
| `/Users/mohit/College/ERI/backend/tests/test_evidence_monitoring_core.py` | 20381 | 2026-10-19T08:51:21Z | `~/workspace/eri_redesign/backend/tests/test_evidence_monitoring_core.py` | 20381 | yes | no |
| `/Users/mohit/College/ERI/backend/tests/test_evidence_monitoring_migration.py` | 10696 | 2026-11-29T07:38:26Z | `~/workspace/eri_redesign/backend/tests/test_evidence_monitoring_migration.py` | 10696 | yes | YES |
| `/Users/mohit/College/ERI/backend/tests/test_evidence_review_application.py` | 20429 | 2026-10-17T10:00:11Z | `~/workspace/eri_redesign/backend/tests/test_evidence_review_application.py` | 20429 | yes | no |
| `/Users/mohit/College/ERI/backend/tests/test_evidence_review_migration.py` | 10413 | 2026-11-29T07:38:26Z | `~/workspace/eri_redesign/backend/tests/test_evidence_review_migration.py` | 10413 | yes | YES |
| `/Users/mohit/College/ERI/backend/tests/test_evidence_reviews.py` | 20507 | 2026-10-17T10:00:11Z | `~/workspace/eri_redesign/backend/tests/test_evidence_reviews.py` | 20507 | yes | no |
| `/Users/mohit/College/ERI/backend/tests/test_external_recovery_model.py` | 2001 | 2026-11-04T05:57:29Z | `~/workspace/eri_redesign/backend/tests/test_external_recovery_model.py` | 2001 | yes | no |
| `/Users/mohit/College/ERI/backend/tests/test_finite_composition.py` | 1346 | 2026-10-20T12:21:00Z | `~/workspace/eri_redesign/backend/tests/test_finite_composition.py` | 1346 | yes | no |
| `/Users/mohit/College/ERI/backend/tests/test_hardening_validation.py` | 6171 | 2026-10-11T07:46:52Z | `~/workspace/eri_redesign/backend/tests/test_hardening_validation.py` | 6171 | yes | no |
| `/Users/mohit/College/ERI/backend/tests/test_import_validation.py` | 3665 | 2026-10-25T08:02:52Z | `~/workspace/eri_redesign/backend/tests/test_import_validation.py` | 3665 | yes | no |
| `/Users/mohit/College/ERI/backend/tests/test_integrated_lab.py` | 7835 | 2026-11-29T07:37:18Z | `~/workspace/eri_redesign/backend/tests/test_integrated_lab.py` | 7835 | yes | YES |
| `/Users/mohit/College/ERI/backend/tests/test_inventory_indexing.py` | 8868 | 2026-10-11T08:15:19Z | `~/workspace/eri_redesign/backend/tests/test_inventory_indexing.py` | 8868 | yes | no |
| `/Users/mohit/College/ERI/backend/tests/test_joint_cache_validation.py` | 8112 | 2026-10-11T13:08:00Z | `~/workspace/eri_redesign/backend/tests/test_joint_cache_validation.py` | 8112 | yes | no |
| `/Users/mohit/College/ERI/backend/tests/test_joint_recovery_edges.py` | 14204 | 2026-10-11T12:35:59Z | `~/workspace/eri_redesign/backend/tests/test_joint_recovery_edges.py` | 14204 | yes | no |
| `/Users/mohit/College/ERI/backend/tests/test_joint_recovery_metamorphic.py` | 4439 | 2026-10-11T12:37:49Z | `~/workspace/eri_redesign/backend/tests/test_joint_recovery_metamorphic.py` | 4439 | yes | no |
| `/Users/mohit/College/ERI/backend/tests/test_joint_recovery_validation.py` | 11841 | 2026-10-11T12:41:45Z | `~/workspace/eri_redesign/backend/tests/test_joint_recovery_validation.py` | 11841 | yes | no |
| `/Users/mohit/College/ERI/backend/tests/test_local_defaults.py` | 963 | 2026-10-25T08:02:52Z | `~/workspace/eri_redesign/backend/tests/test_local_defaults.py` | 963 | yes | no |
| `/Users/mohit/College/ERI/backend/tests/test_local_recovery_lab.py` | 2101 | 2026-11-29T07:25:55Z | `~/workspace/eri_redesign/backend/tests/test_local_recovery_lab.py` | 2101 | yes | YES |
| `/Users/mohit/College/ERI/backend/tests/test_local_research_runner.py` | 2103 | 2026-10-30T12:29:12Z | `~/workspace/eri_redesign/backend/tests/test_local_research_runner.py` | 2103 | yes | no |
| `/Users/mohit/College/ERI/backend/tests/test_owner_recovery.py` | 1767 | 2026-10-23T06:14:20Z | `~/workspace/eri_redesign/backend/tests/test_owner_recovery.py` | 1767 | yes | no |
| `/Users/mohit/College/ERI/backend/tests/test_password_management.py` | 2826 | 2026-10-20T12:05:51Z | `~/workspace/eri_redesign/backend/tests/test_password_management.py` | 2826 | yes | no |
| `/Users/mohit/College/ERI/backend/tests/test_performance_validation.py` | 2163 | 2026-10-11T08:14:58Z | `~/workspace/eri_redesign/backend/tests/test_performance_validation.py` | 2163 | yes | no |
| `/Users/mohit/College/ERI/backend/tests/test_policy_correspondence.py` | 7478 | 2026-11-07T17:16:58Z | `~/workspace/eri_redesign/backend/tests/test_policy_correspondence.py` | 7478 | yes | no |
| `/Users/mohit/College/ERI/backend/tests/test_policy_recheck_application.py` | 4242 | 2026-11-03T12:03:05Z | `~/workspace/eri_redesign/backend/tests/test_policy_recheck_application.py` | 4242 | yes | no |
| `/Users/mohit/College/ERI/backend/tests/test_policy_refinement.py` | 7707 | 2026-11-07T06:57:27Z | `~/workspace/eri_redesign/backend/tests/test_policy_refinement.py` | 7707 | yes | no |
| `/Users/mohit/College/ERI/backend/tests/test_policy_resource_index.py` | 1714 | 2026-10-11T08:05:38Z | `~/workspace/eri_redesign/backend/tests/test_policy_resource_index.py` | 1714 | yes | no |
| `/Users/mohit/College/ERI/backend/tests/test_postgres_job_admission.py` | 16863 | 2026-10-23T05:59:52Z | `~/workspace/eri_redesign/backend/tests/test_postgres_job_admission.py` | 16863 | yes | no |
| `/Users/mohit/College/ERI/backend/tests/test_predicate_dependencies.py` | 6502 | 2026-11-03T11:36:07Z | `~/workspace/eri_redesign/backend/tests/test_predicate_dependencies.py` | 6502 | yes | no |
| `/Users/mohit/College/ERI/backend/tests/test_projection_refinement.py` | 4279 | 2026-11-05T06:16:29Z | `~/workspace/eri_redesign/backend/tests/test_projection_refinement.py` | 4279 | yes | no |
| `/Users/mohit/College/ERI/backend/tests/test_recoverability.py` | 11456 | 2026-11-29T07:24:32Z | `~/workspace/eri_redesign/backend/tests/test_recoverability.py` | 11456 | yes | YES |
| `/Users/mohit/College/ERI/backend/tests/test_recovery_closure_application.py` | 5065 | 2026-10-17T08:12:32Z | `~/workspace/eri_redesign/backend/tests/test_recovery_closure_application.py` | 5065 | yes | no |
| `/Users/mohit/College/ERI/backend/tests/test_recovery_closure_edges.py` | 10550 | 2026-10-17T08:04:14Z | `~/workspace/eri_redesign/backend/tests/test_recovery_closure_edges.py` | 10550 | yes | no |
| `/Users/mohit/College/ERI/backend/tests/test_recovery_closure_validation.py` | 8541 | 2026-10-17T08:07:48Z | `~/workspace/eri_redesign/backend/tests/test_recovery_closure_validation.py` | 8541 | yes | no |
| `/Users/mohit/College/ERI/backend/tests/test_recovery_performance.py` | 16243 | 2026-10-11T13:02:45Z | `~/workspace/eri_redesign/backend/tests/test_recovery_performance.py` | 16243 | yes | no |
| `/Users/mohit/College/ERI/backend/tests/test_recovery_timing_schema.py` | 7604 | 2026-10-11T11:31:31Z | `~/workspace/eri_redesign/backend/tests/test_recovery_timing_schema.py` | 7604 | yes | no |
| `/Users/mohit/College/ERI/backend/tests/test_recovery_validation.py` | 5294 | 2026-10-11T11:35:45Z | `~/workspace/eri_redesign/backend/tests/test_recovery_validation.py` | 5294 | yes | no |
| `/Users/mohit/College/ERI/backend/tests/test_reference_validation.py` | 5012 | 2026-10-11T07:35:45Z | `~/workspace/eri_redesign/backend/tests/test_reference_validation.py` | 5012 | yes | no |
| `/Users/mohit/College/ERI/backend/tests/test_release_package.py` | 1292 | 2026-11-03T11:21:33Z | `~/workspace/eri_redesign/backend/tests/test_release_package.py` | 1292 | yes | no |
| `/Users/mohit/College/ERI/backend/tests/test_requalification.py` | 10429 | 2026-10-30T12:24:03Z | `~/workspace/eri_redesign/backend/tests/test_requalification.py` | 10429 | yes | no |
| `/Users/mohit/College/ERI/backend/tests/test_requalification_cli.py` | 7739 | 2026-10-30T12:25:21Z | `~/workspace/eri_redesign/backend/tests/test_requalification_cli.py` | 7739 | yes | no |
| `/Users/mohit/College/ERI/backend/tests/test_requalification_evaluation.py` | 8133 | 2026-10-30T12:26:16Z | `~/workspace/eri_redesign/backend/tests/test_requalification_evaluation.py` | 8133 | yes | no |
| `/Users/mohit/College/ERI/backend/tests/test_reviewer_access.py` | 3431 | 2026-10-20T12:09:44Z | `~/workspace/eri_redesign/backend/tests/test_reviewer_access.py` | 3431 | yes | no |
| `/Users/mohit/College/ERI/backend/tests/test_shared_key_recovery_validation.py` | 13978 | 2026-10-11T13:02:30Z | `~/workspace/eri_redesign/backend/tests/test_shared_key_recovery_validation.py` | 13978 | yes | no |
| `/Users/mohit/College/ERI/backend/tests/test_summary_projection.py` | 1691 | 2026-11-03T11:49:25Z | `~/workspace/eri_redesign/backend/tests/test_summary_projection.py` | 1691 | yes | no |
| `/Users/mohit/College/ERI/backend/tests/test_team_access.py` | 2840 | 2026-10-20T12:01:39Z | `~/workspace/eri_redesign/backend/tests/test_team_access.py` | 2840 | yes | no |
| `/Users/mohit/College/ERI/backend/tests/test_timed_containment.py` | 10826 | 2026-10-11T10:08:19Z | `~/workspace/eri_redesign/backend/tests/test_timed_containment.py` | 10826 | yes | no |
| `/Users/mohit/College/ERI/backend/tests/test_timed_refinement.py` | 2080 | 2026-10-23T06:41:47Z | `~/workspace/eri_redesign/backend/tests/test_timed_refinement.py` | 2080 | yes | no |
| `/Users/mohit/College/ERI/backend/tests/test_timing_validation.py` | 5229 | 2026-10-11T10:07:59Z | `~/workspace/eri_redesign/backend/tests/test_timing_validation.py` | 5229 | yes | no |
| `/Users/mohit/College/ERI/backend/tests/test_workspace_backup.py` | 4507 | 2026-11-29T07:38:26Z | `~/workspace/eri_redesign/backend/tests/test_workspace_backup.py` | 4507 | yes | YES |
| `/Users/mohit/College/ERI/compose.yml` | 1633 | 2026-10-25T07:59:09Z | `~/workspace/eri_redesign/compose.yml` | 1633 | yes | no |
| `/Users/mohit/College/ERI/pyproject.toml` | 102 | 2026-10-11T06:02:25Z | `~/workspace/eri_redesign/pyproject.toml` | 102 | yes | no |
| `/Users/mohit/College/ERI/requirements.lock` | 785 | 2026-10-11T06:05:03Z | `~/workspace/eri_redesign/requirements.lock` | 785 | yes | no |
| `/Users/mohit/College/ERI/requirements.txt` | 208 | 2026-10-11T05:54:26Z | `~/workspace/eri_redesign/requirements.txt` | 208 | yes | no |
| `/Users/mohit/College/ERI/scripts/start.py` | 508 | 2026-10-11T06:05:02Z | `~/workspace/eri_redesign/scripts/start.py` | 508 | yes | no |

Manifest generated 2026-11-29 (UTC) by the backend seed subagent. Size mismatches: 0; flagged 2026-11-29 files: 19.
