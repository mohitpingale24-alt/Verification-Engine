# Scheduled review of submitted evidence

Implemented 20 October 2026. CloudSentinel can retain named evidence sources,
accept explicit inventory submissions and schedule local reviews of a saved
assessment. It uses the existing evidence reviewer and certificate verifier
1.4.0; analysis engine 1.5.0 and its model semantics are unchanged.

## Using it

Open an assessment and select **Evidence monitoring**. Choose an actual saved
inventory to declare a source's account and complete region set, then name the
source. Submit an explicitly selected saved inventory to it. Creating a source
does not submit evidence or connect to AWS.

Choose the source, review interval and maximum inventory age for a monitor.
These choices start blank; scheduled reviews start only when explicitly enabled.
The interval admits whole seconds from 10 to 31,536,000, and maximum age from
1 to 31,536,000. These are software admission limits, not freshness or response
recommendations. Source scope must match the original assessment inventory.

The embedded worker reviews due monitors while the app runs. The separate
worker can also process them. No review runs when all workers are stopped;
after restart, a missed period produces at most one queued review per monitor.
The worker does not manufacture intermediate observations or backfill every
missed interval. An empty source waits without selecting another inventory.

Pausing stops future scheduling. A job already queued or running retains its
captured inputs and finishes unless cancelled through the existing job controls.
Settings changes require the saved revision, so an older edit cannot silently
overwrite newer settings. Run history includes queued, failed, interrupted and
cancelled work as well as complete review conclusions and their exports.

## Submission order and provenance

A source is an explicit administrator-declared account and region scope.
Submissions reference immutable saved inventories and retain their whole payload
hash, submitting user and server acceptance time. Both stored inventory columns
and raw payload scope must match. Collection timestamps are never rewritten.

Each accepted submission gets the next source sequence using a conditional
update. Its idempotency key is unique within that source. Retrying the same key
and inventory returns the original submission without advancing the head or
changing its acceptance time. Rebinding the key to another inventory fails.
An old retry cannot roll the source head back after a later accepted update.
Concurrent losers can retry with the same key.

The latest accepted sequence selects the source head. It does not select by
newest claimed collection timestamp, by global inventory order or by a generated
example. A later submission can contain older or future-dated declarations;
the reviewer still applies its original freshness and future-time rules.

The submitter has an authenticated workspace session and CSRF protection.
This authenticates the application user making the submission, not the cloud
facts, collection timestamp, completeness or origin of an exported inventory.
No AWS collection, email, webhook, cloud operation or paid service is initiated
by monitoring. External acquisition and independently authenticated observation
provenance remain separate work.

## Frozen queue facts and execution time

Scheduling freezes the original certificate, original inventory, frozen recovery
contract and analysis bounds, plus the selected source submission, comparison
inventory, then-current contract body/version and monitor policy revision.
Whole queued input hashes bind these facts; they are content checks, not
signatures. Later source submissions, contract edits or monitor edits do not
substitute facts into an already queued review.

The actual review captures a new server UTC time when the worker executes it.
Queue time cannot conceal an expired original recovery or credential window.
Every review replays the original policy against original facts instead of
trusting its earlier verification flag. It checks complete raw input equality,
ages, contract versions and the original elapsed window using the existing
[evidence-review rules](evidence-reviews.md).

A completed result is `evidence_matches`, `reanalysis_required` or `unknown`.
A job that successfully records `unknown` is a completed job, not a verified
assessment. A matching result describes the captured evidence and execution-time
review; it is not an atomic observation of the cloud or a continuing guarantee
that no later source/contract update occurred. Nothing resets the original
assessment's clock, rewrites its result, synthesizes a replacement policy or
authorizes execution.

## Durability and concurrency

Migration **0003** adds `evidence_sources`, `evidence_submissions`,
`evidence_monitors` and `evidence_monitor_runs`. Foreign keys retain referenced
inventories, submissions, assessments, jobs and reviews. Old records and their
original verifier versions are preserved.

Each due slot is reserved by monitor revision, prior due time and active-job
identity before queuing. Only one queued/running review is allowed per monitor.
Already active monitors are excluded before applying the scheduling batch limit,
so a busy monitor cannot occupy every candidate slot. Jobs still use existing
worker claims, leases, heartbeats and cancellation.

Review insertion, job completion, run-to-review linkage and active-job release
share one transaction guarded by worker ownership and cancellation state.
Failure, cancellation and expired leases cannot publish a partial review.
There is no automatic retry of an interrupted job as if it completed; later due
reviews are new runs with their own captured facts.

Manual producers and schedulers share a transaction reservation before checking
the existing 50-active-job admission threshold. SQLite reserves write access;
PostgreSQL locks the jobs table through commit or rollback and explicitly uses
READ COMMITTED isolation so a waiting producer sees newly committed jobs.
At capacity a monitor records a waiting message and retries at its declared
interval. SQLite and bounded local PostgreSQL concurrency are tested; hosted
deployment and production load/soak qualification remain open.
[PostgreSQL admission checks](postgres-job-admission.md) describe the lock,
isolation and worker-write tradeoffs. The interval is a review cadence, not a
promised response-time bound.

## API

All routes require a signed-in session; mutations also require CSRF.
Collections use scoped cursor pagination with limits from 1 to 500:

- `GET /api/evidence-sources` and `POST /api/evidence-sources` with
  `{name,account_id,regions}`.
- `GET /api/evidence-sources/{id}/submissions` and `POST` to the same path with
  `{inventory_id,idempotency_key}`. POST returns the submission and `replayed`.
- `GET /api/analyses/{id}/evidence-monitors` and `POST` to the same path with
  `{source_id,interval_seconds,max_snapshot_age_seconds,enabled}`.
- `PUT /api/evidence-monitors/{id}` with
  `{interval_seconds,max_snapshot_age_seconds,enabled}` and `If-Match` containing
  the current numeric revision. Missing revision returns 428, malformed revision
  400, and a stale revision 409. The bound source and assessment cannot be edited.
- `GET /api/evidence-monitors/{id}/runs` returns complete run history with job
  state, captured policy, submission reference and optional saved review.

Existing `/api/jobs/{id}/cancel` handles cancellation. Completed reviews appear
in existing assessment review history and use its full input/export routes.
Client-supplied clocks, claimed results, active-job pointers and source sequences
are rejected as extra input fields. Inventories referenced by submissions cannot
be deleted.

## Evidence and remaining work

Generated inputs remain isolated from the normal workspace. The
[retained local integration](../artifacts/validation/evidence-monitoring-integration-20261020.json)
checks actual background-worker scheduling, repeated source updates, stable
submission retries, review exports and independent reproduction, pausing, the
unchanged original assessment and the elapsed original deadline. Exact final
suite counts, migration/runtime checks and source fingerprints are retained in
the [build record](../artifacts/validation/evidence-monitoring-build-20261020.json).

The dashboard build and component tests are checked. Work browser access was
previously disabled and is not retried; no new browser/visual validation is
claimed, and no personal browser is used. No cloud request or paid service is
used by this milestone.

The [workflow](../workflow.md) remains 12/18 gates. This completes durable local
intake and periodic review of submitted evidence. It does not complete continuous
live cloud acquisition, observation authenticity, provider conformance, actual
restores, general refinement, research novelty assessment or production
qualification.


Final validation passes **3,933 backend tests** and **30 frontend checks**,
including 120 new monitoring backend tests and ten new frontend checks.
TypeScript checking and the production dashboard build pass. The normal service
runs migration 0003 with all ten workspace collections empty; the isolated QA
service is stopped. All nine engine files, five earlier numeric references and
the existing reviewer/verifier retain their previous hashes.
