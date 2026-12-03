# Recoverability integration and first local execution slice — 29 November 2026

Existing uncommitted Recoverability 2.0 implementation, integration changes and demo inventories were present at intake. They were preserved and extended directly; no reset, checkout, commit or cloud operation was performed.

## Integration fixes

- React now consumes `exploration.attack_states`, `plans[].requirements`, `initial_status` and `falsifiable_within_bound`, matching the actual engine response. Unknown requirements are not displayed as false.
- Worker timeout responses supply exploration and plan metadata needed for rendering.
- Witnesses explicitly record replay verification; hardening identifies the 2.0 verifier. The UI distinguishes summed individual falsification costs from executable attack costs.
- Composed witnesses exceeding the attack-depth bound are rejected. Failed or budget-limited witness replay cannot produce a successful verdict.
- Exploration now increments the shared state budget and retains limit reasons. Missing atom witnesses do not yield an unkillable-plan UI claim for unknown results.
- The existing scenario script is now collected by pytest without exiting the test process. Its shared-key, separated-key, shared-role, hardening and incomplete-evidence checks are retained.

## Actual execution

Run from the repository root:

```sh
.venv/bin/python scripts/run_local_recovery_lab.py
```

The allowlisted workflow creates a private temporary directory and a SQLite payments workload, uses SQLite's online backup API, deletes only its own newly created workload records, restores the backup to a separate database, and checks the result through a separate read-only business validator. The validator checks exact orders, settlements, revenue and absence of orphan payments, plus database integrity. The expected business contract is fixed independently of backup contents. All database resources are removed on exit. JSON output retains the observed timeline, backup hash, validation checks and recovery duration.

There is no caller-supplied target, SQL, shell command, Docker socket, AWS request or production connection. Filesystem isolation is for a cooperative local experiment, not execution of hostile code. Existing workspace backup tooling is intentionally not used to restore the application's account/session database: the lab workload is separate and disposable.

The retained run in `artifacts/validation/local-recovery-lab-20261129.json` observed failed business checks after deletion despite valid SQLite integrity, then successful restoration of two orders and their payments totaling 4,000 cents. The reported time is one tiny local measurement, not an RTO guarantee. Zero lost orders applies only to this quiescent fixture, with no post-backup writes.

## Boundaries and remaining work

This is a CLI execution slice, not yet a dashboard lab job or a service/container workload. Its prediction is an explicit fixed lab contract; it does not translate AWS recovery plans into SQLite operations. No AWS behavior, production recovery, hostile-process containment or network/service restart was verified. Multi-step trusted repair completeness, killing-set enumeration completeness, and general Recoverability 2.0 semantics still require a dedicated independent acceptance review. The bounded no-Z3 killing-set fallback offers a candidate estimate, not an exact minimum certificate. Browser interaction/visual acceptance and PostgreSQL deployment checks were not performed in this change.

## Validation

Current results are recorded below after command completion. Historic README totals are not used as evidence for this change.

- `.venv/bin/python -m pytest -q`: **5,126 passed, 11 skipped**, one existing Starlette/httpx deprecation warning, 129.17 seconds. The skipped tests require `CSX_TEST_POSTGRES_URL` pointing to an explicitly disposable PostgreSQL database. This broader run started before the final corrupted-restore test was added; that test is included in the final targeted run below.
- `.venv/bin/python -m pytest backend/tests/test_recoverability.py backend/tests/test_local_recovery_lab.py backend/tests/test_application.py -q`: **27 passed**, one existing deprecation warning. Includes real API queue/worker/persistence/export flow, bound enforcement, actual restore, rejection of incorrect restored payments, and preservation of existing destination files.
- `npm run build` in `frontend`: **passed** (TypeScript and Vite).
- `node --test tests/*.test.mjs` in `frontend`: **74 passed**. Includes rendering actual Python engine output and incomplete timeout evidence.
- `.venv/bin/python scripts/run_local_recovery_lab.py`: **passed**, with observed evidence retained in the JSON report.
- `git diff --check`: **passed**.

Logs: `artifacts/validation/backend-20261129.log`, `recoverability-targeted-20261129.log`, and `frontend-20261129.log` in that directory.

Files edited in this change: `backend/app/engine/recoverability.py`, `backend/app/worker.py`, `frontend/src/Recoverability.tsx`, `backend/tests/test_recoverability.py`, `backend/tests/test_application.py`, and `README.md`. New execution code: `backend/app/lab/{__init__,execution,validation}.py`, `scripts/run_local_recovery_lab.py`; new tests: `backend/tests/test_local_recovery_lab.py`, `frontend/tests/recoverability.test.mjs`; this note and the evidence files above. Pre-existing changes to `main.py`, `schemas.py`, `engine/__init__.py`, `Assessments.tsx`, and all demo inventories were left intact.
