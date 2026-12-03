# Integrated local Resilience Lab — 29 November 2026

## User workflow

Open **Resilience Lab** in the CloudSentinel-X sidebar. Explicitly authorize the disposable exercise, optionally select the protected-backup comparison, and launch. The existing durable job queue runs the exercise. Queued and running jobs can be cancelled. Completed jobs open saved evidence with resource bindings, dependencies, model prediction, observed degradation, writer revocation, restoration, business checks, timing and data loss. Download the evidence bundle and load it into **Independently replay exported evidence** on the same page. No backend script is needed for this workflow.

A baseline run grants the cooperative exercise actor writable connections to its workload and backup. A second, explicitly selected hardening experiment creates a fresh workload with a read-only backup connection. Discovery probes that actual connection's write capability with a no-row update and reads backup validity. The graph describes the adapter's known owned resources and their restore relationships; it is not general host/container discovery.

The baseline loses two orders after both databases' records are deleted. The protected experiment denies deletion through the backup connection, revokes both actor handles, restores to a distinct database, and validates both orders and settlements totaling 4,000 cents. SQLite structural integrity alone passes even for the emptied baseline database, so it is insufficient for business acceptance.

## Model and runtime boundary

`backend/app/engine/local_recovery.py` adds a local finite model alongside the existing AWS models. It explores the two allowlisted destructive operations at depth two, over workload/backup validity, and supplies the supported revoke-writers/restore/validate policy. The executor accepts only that policy and binds its operations to adapter-owned objects. Closing the exercise actor's actual connections and testing rejected commands establishes containment of those handles. Restoration never gives that actor a new connection.

This is deliberately **not** an AWS resource translation, not a new claim about Recoverability 2.0 cloud semantics, and not general containment synthesis. The local model's supported policy is fixed. The hardening experiment evaluates one explicit candidate (read-only backup access); it does not claim a global or weighted optimum. Model predictions and actual business outcomes remain separate, with agreement, critical discrepancy, overly restrictive model, and inconclusive classifications. Missing final observations remain inconclusive.

The common runtime adapter interface exposes discovery, observation, backup, failure injection, containment, restore and validation. Its only current implementation is SQLite payments. It never accepts external target paths, caller SQL, arbitrary shell commands, Docker sockets, cloud credentials or production connections. All databases are newly created inside a private temporary directory. Cancellation checkpoints run before destructive operations and between stages; normal completion, exceptions and cooperative cancellation remove the owned directory. Abrupt process termination can leave private temporary lab files; automatic crash-residue reclamation is not yet implemented.

## Persistence and authorization

New migration `0006` stores `lab_runs` separately from AWS inventories, contracts and assessments. Existing workspace rows are preserved. Lab jobs use existing queue admission, claims, progress, cancellation, worker ownership checks, audit events and final transactional publication. Authentication, CSRF protection and read-only reviewer restrictions apply. The authorization field must be literal JSON `true`; extra fields and caller targets are rejected. Completed bundles are immutable through the API. History uses the existing paginated list controls.

Endpoints: `POST /api/jobs/local-lab`, existing job status/cancel endpoints, `GET /api/lab/runs`, `GET /api/lab/runs/{id}`, `GET /api/lab/runs/{id}/export`, and `POST /api/lab/verify`.

## Evidence checking

The exported bundle contains configuration, discovered bindings, finite-model transitions and witness, ordered runtime observations, raw business records, validation checks, measurements, cleanup status and a SHA-256 content digest. `backend/app/lab/checker.py` imports neither producer planner nor adapter. It independently enumerates bounded sequences, checks the supported policy and complete transition set, recomputes business checks from raw rows, checks observed outcomes and comparisons, and rejects missing or inconsistent evidence even if its digest is recomputed. A digest is an integrity aid, not authentication. A consistently forged bundle remains possible without authenticated observation provenance.

Offline replay is also available:

```sh
.venv/bin/python scripts/verify_local_lab.py artifacts/validation/integrated-lab-browser-20261129.json
```

Recovery duration is measured from the start of this small failure exercise to business validation, including containment and instrumentation. It is one observation, not an RTO guarantee. Lost-order measurement concerns two fixed pre-backup orders, with no post-backup writes; it is not a production RPO claim.

## Browser acceptance

A fresh temporary workspace on loopback port 8035 was used; the existing user workspace was not used or reset. Through the browser: created a disposable test account, confirmed launch was disabled until explicit authorization, selected the paired experiment, launched through the dashboard, inspected both observed outcomes and dependency graphs, downloaded the bundle, and re-uploaded it for successful independent replay. The downloaded artifact is retained at `artifacts/validation/integrated-lab-browser-20261129.json` and also passes the offline checker. No browser console errors were observed. Final pagination controls and saved result access were checked after the final frontend rebuild. Cancellation was checked through API/worker tests, including an active cancellation during failure injection, and at all twelve workflow checkpoints.

## Remaining scope

This completes a narrow dashboard-to-runtime SQLite loop, not the full proposed 3.0 milestone. The workload is a disposable database business fixture, not a persistent network application or multi-service environment. Broader application behavior, hostile-process/OS isolation, arbitrary runtime discovery, AWS model-to-runtime refinement, general containment synthesis, optimized hardening, PostgreSQL/container adapters, authenticated evidence provenance and abrupt-crash cleanup remain open. PostgreSQL regression checks require an explicitly disposable configured database; no such access was assumed. Existing AWS verification and cloud access restrictions are unchanged.

## Changed implementation files

- Runtime/model: `backend/app/engine/local_recovery.py`; `backend/app/lab/adapter.py`, `workflow.py`, `checker.py`, `validation.py`.
- Integration: `backend/app/database.py`, `main.py`, `schemas.py`, `worker.py`; `backend/migrations/versions/0006_lab_runs.py`.
- Dashboard: `frontend/src/ResilienceLab.tsx`, `App.tsx`, `types.ts`.
- Checks: `backend/tests/test_integrated_lab.py`; `frontend/tests/resilience-lab.test.mjs`; current revision expectations in the existing evidence-review migration, evidence-monitoring migration and workspace-backup tests.
- Replay/documentation: `scripts/verify_local_lab.py`, this report, README and retained validation artifacts.

All pre-existing uncommitted work was preserved. No commit or production deployment was performed.

## Validation results

- Full backend regression: **5,164 passed, 11 skipped**, 134.80 seconds. The skipped PostgreSQL job-admission tests require `CSX_TEST_POSTGRES_URL` for an explicitly disposable PostgreSQL database. One existing Starlette/httpx deprecation warning remains.
- Final application/recoverability/lab targeted run: **64 passed**.
- Migration, workspace backup and integrated-lab checks after revision expectation updates: **81 passed**. Includes Alembic schema comparison, upgrading from `0005`, preserved existing rows, active cancellation and no result publication after cancellation.
- Frontend production build: **passed** (TypeScript and Vite).
- Frontend tests: **77 passed**, including rendering actual paired runtime evidence and disabled launch/reviewer controls.
- Browser execution, download and upload/replay: **passed**, with exported evidence retained.
- Offline independent replay of that browser download: **passed**, both normally and under optimized Python (`-O`); verification does not rely on Python assertions.
- `git diff --check`: **passed**.

Retained logs are `artifacts/validation/integrated-lab-{backend,targeted,migration,frontend}-20261129.log`. The first full regression exposed three tests still asserting old migration revision `0005`; their current-head expectations were updated to `0006` without removing preservation assertions, and the complete suite was rerun successfully.

## Payments software and backup qualification

The dashboard evaluated three executable payments releases against two SQLite backup points. The real Syft/Grype run returned 81 advisory matches per release for the shared runtime inventory. Policy rejected all six combinations. The fixture-backed positive control started the pinned service on the selected restored database and validated a new payment through HTTP and an independent database query.

Six browser runs produced screenshots and exports under `artifacts/validation/payments-browser-*`. Missing approval and stale advisory evidence yielded inconclusive results. A corrupt primary backup fell back to the archive. Wrong business data failed service validation. All six exports passed offline replay under optimized Python. Replay checks internal evidence consistency and does not authenticate the machine that recorded it.

Backend regression recorded 5,201 passes, 14 skips and one deprecation warning. Frontend tests recorded 85 passes from the frontend directory. TypeScript and Vite production build passed. The advisory store and manifest approval are local trust boundaries. Positive execution with independently collected policy-passing advisory evidence, hostile-code containment, and browser qualification of modification races and worker interruption remain outstanding.
