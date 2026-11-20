# PostgreSQL job admission

Manual analysis, hardening and scan requests and scheduled evidence reviews share
one transaction reservation before counting active jobs. The existing admission
limit counts both queued and running jobs. Terminal jobs do not occupy capacity.
A manual request at capacity returns HTTP 429; a due monitor records its waiting
message and retries after its configured interval.

On SQLite, the reservation uses `BEGIN IMMEDIATE`. On PostgreSQL it uses
`LOCK TABLE jobs IN SHARE ROW EXCLUSIVE MODE`. The transaction holds the lock
through count, insertion and commit or rollback. Scheduled reviews acquire it
before reading or updating monitor rows, consistent with worker completion,
cancellation and expired-lease cleanup acquiring job writes before monitor writes.

Application PostgreSQL connections explicitly use `READ COMMITTED`. Analysis and
hardening requests can read their input records before waiting for admission.
Under a server default of `REPEATABLE READ`, a count after the wait could otherwise
reuse the earlier transaction snapshot and miss a newly committed job.

The lock is scoped to the database table and does not depend on a process-local
mutex or a particular worker identity. Its PostgreSQL conflict and transaction
lifetime semantics are documented in the
[PostgreSQL 16 locking reference](https://www.postgresql.org/docs/16/explicit-locking.html).
It also blocks worker writes while the scheduling transaction runs; large
snapshots, throughput, heartbeat delays and deployment-specific timeout behavior
still need capacity and soak qualification. This is a correctness mechanism,
not a throughput measurement or a guarantee for arbitrary direct database writers.

## Reproducing the local checks

The opt-in tests use `CSX_TEST_POSTGRES_URL`, pointing to an explicitly selected
local test database with schema-creation permission. Every test creates a random
schema, migrates it and loads generated test inputs there. It drops only that
schema afterward. Without this variable, PostgreSQL integration tests skip.
The ordinary application database and AWS are not used.

Run `python -m pytest backend/tests/test_postgres_job_admission.py -q` from the
repository root after setting that variable. The regular backend suite continues
to exercise SQLite behavior. Local PostgreSQL evidence does not qualify hosted
deployment, team access, actual cloud observations or provider restore semantics.

## Retained validation — 20 October 2026

The [validation record](../artifacts/validation/postgres-job-admission-20261020.json)
retains source hashes and test logs. All 3,933 existing backend tests and 11
additional PostgreSQL 16.15 cases pass. They cover migrations, the isolation
override, public manual requests after input reads, scheduler/manual competition
at capacity, distinct-monitor competition, deduplication, rollback release and
an actual worker reviewing generated evidence at a controlled test time.

Two temporary pytest plugins remove one protection at a time without modifying
production files. Without the table lock, both distinct monitors take the last
slot. Without the isolation override, both analysis/analysis and
analysis/hardening requests take it. These expected failures demonstrate that
the tests detect the defects the change addresses.

All temporary schemas are removed and the isolated PostgreSQL server is stopped.
The normal application has been restarted with the tested source; all ten user
data collections remain empty. Existing dashboard assets match their prior build
and HTTP responses. No new browser or frontend build result is claimed.
Overlapping worker completion/heartbeat contention is not directly exercised by
this matrix; the lock-order argument is code review evidence.
