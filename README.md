# CloudSentinel-X

A persistent cloud security application for examining containment decisions while preserving executable recovery. It imports cloud configuration or collects permitted AWS role metadata, records reviewed recovery requirements, explores bounded attacks and repair/restore paths, and proposes costed hardening with complete candidate rechecking.

The application starts empty. Inventories and results come from AWS collection or user-imported configuration. There are no seeded accounts, cloud resources, canned findings, fabricated restore evidence, or automatically applied controls. AWS operation semantics are explicit supported rules; uncollected and unsupported evidence stays unknown.

The project requires no paid AI API, hosted database, or new subscription. Local analysis uses the installed open-source stack. Live collection permits only an exact list of IAM role reads and STS identity/session requests: AWS documents IAM and STS as offered at no additional charge. EC2, Backup and KMS requests are blocked because an unconditional zero request cost was not established; skipped evidence remains unknown. There is no production bypass for full collection. Imports retain the existing offline analysis coverage. [AWS service cost information](https://docs.aws.amazon.com/IAM/latest/UserGuide/introduction.html), [connection policy](docs/aws-connection.md).

The connector never creates cloud resources, executes restores or applies controls. `CSX_CLOUD_ACCESS_ENABLED=false` blocks all live collection, including queued scans; enabling it retains the fixed request policy. Existing AWS resources and separately configured logging can still incur charges, so the policy does not guarantee a zero bill for an entire account. [CloudTrail pricing](https://aws.amazon.com/cloudtrail/pricing/). The owner has no AWS account; no actual connection or cloud operation has been performed.

## Current project direction

The active target is a fully local research workbench with no paid runtime
services. See the [local research program](docs/local-research-program.md) for
the complete pipeline, existing capabilities, UI acceptance criteria and
remaining research work. Fresh local and Compose configurations disable cloud
access by default; restricted collection requires an explicit opt-in.

The [local policy-rechecking prototype](docs/policy-requalification-20261030.md)
can replay an exported policy against edited model inputs. It preserves the
original time window, checks every branch and reports whether any trusted
calculations were reused. It is a research tool; it does not refresh evidence
qualification or authorize an action. The [reproduction command](docs/research-reproduction.md)
runs ten local research suites, including its fixed 60-case comparison.

## Run locally

Requires Python 3.12 and Node.js 24.

```sh
python3.12 -m venv .venv
.venv/bin/python -m pip install -r requirements.lock
cd frontend
npm ci
npm run build
cd ..
.venv/bin/python scripts/start.py
```

Open [CloudSentinel-X](http://127.0.0.1:8020). Create your administrator account, import an export or collect permitted AWS role metadata using existing credentials, define a recovery contract, and run an assessment. The default database and generated session secret live in `runtime/`, which is excluded from version control. Restarting the service retains inventories, contracts, jobs, reports, and audit events.

For frontend development, run `npm run dev` in `frontend`; its API proxy connects to the backend on port 8020. The built dashboard and API share one origin in the normal local service.

## What is implemented

- React and TypeScript dashboard: workspace overview, scan/import, resource/policy/dependency explorer, versioned contract editor, analysis and job views, hardening proposals, JSON evidence export, audit log, and account session controls.
- FastAPI service with strict request validation, scrypt password storage, opaque HttpOnly sessions, origin and CSRF checks, request limits, and no credential submission fields.
- Persisted SQLAlchemy models, database constraints, Alembic migrations, SQLite local storage, and PostgreSQL deployment configuration. [Shared queue admission](docs/postgres-job-admission.md) is checked with competing manual and scheduled producers on local PostgreSQL. List/count queries do not load complete inventory and evidence documents.
- Durable worker claims, cancellation, leases, interrupted-job detection, process-isolated analysis, deadline enforcement, frozen job inputs, and sanitized failures.
- Explicit evidence sources, idempotent inventory submissions and optional periodic local reviews with saved run history, frozen source heads/policies and revision-protected pause controls. [Monitoring workflow](docs/evidence-monitoring.md).
- Live boto3 collection restricted to documented-free IAM role metadata and explicit STS identity/role requests, with pagination and retained cost/permission gaps. EC2/EBS, Backup and KMS SDK parsers remain covered by offline checks; their live requests are blocked.
- Resource-aware bounded EBS Backup recovery analysis, current/derived authority, selected policy-changing attacks, disabled/pending-deletion key repair, freshness requirements, restore-role prerequisites, and separate observed timing evidence.
- Computed bounded containment policies: each defender action must be authorized, preserve repair/restore capability, and survive every modeled attacker move or wait. The exported graph records actual principals, targets, guards, and branches.
- Optional delayed containment with explicit operation-delay intervals, timestamped stale observations and a common response across possible hidden states. Timing assumptions are frozen with each assessment and exported beside the computed policy.
- Optional common recovery after containment: delayed role/key repair, asynchronous restore completion, application validation, credential lifetime and an absolute deadline. Every supplied outcome must succeed under one observation-compatible policy.
- Finite weighted Z3 hardening synthesis with full candidate re-verification and required-operation preservation. Results include proposed boundary changes and deployment conditions; they do not install policies.
- Indexed inventory relationships and exact permission reuse; internal recovery guards accept one fully verified alternative while preserving every initial plan and complete failure/unknown evidence. Paired benchmarks and archived-engine comparisons verify the performance changes.

## Scope and evidence

`holds_within_bounds` concerns the supported finite **post-containment recovery model**. It is not a claim that a live AWS restore succeeded or that a containment strategy is winning. The computed containment policy separately reports `atomic_model_status`: winning within the finite atomic model, no winning strategy in that model, or unknown. Actual AWS containment remains unverified until propagation, session, independent authority, and observation evidence is reviewed. A model winner is never promoted to a verified live-cloud winner.

Engine 1.5.0 reports `strategy.timed_model.model_status` when an explicit timing profile is supplied. It checks every modeled propagation/attacker/observation branch using one response per observation-consistent set of states. An optional `recovery` profile extends the goal to observed completed restoration and passed application validation by a deadline measured from inventory collection. Joint handoff additionally requires authority to remain contained when modeled keys are repaired; a disabled key cannot hide an attacker action that enabling would reopen. The default uses a conservative condition across all repairable keys, including unused alternatives. An explicit `recovery_containment: strategy_specific` choice instead checks containment through every actual recovery effect prefix and can leave an unused dangerous key untouched. See [recovery safety](docs/recovery-safety.md). Model recovery/deadline flags can become true only for a completed joint strategy. Actual AWS verification remains false. Independent checkers agree on 83 containment cases, 60 asynchronous recovery cases and 194 wider joint cases; see [timing and recovery scope](docs/timed-containment.md) and [conditional composition obligations](docs/joint-composition.md).

EC2 AMI lifecycle, general IAM policy mutation, Organizations SCP/RCP, arbitrary KMS grants, multi-region keys, cross-account/cross-region restore, full provider-conformant timed recovery, and application health extraction are not fully modeled. Missing relevant evidence returns unknown. A supplied measured duration supports an observed timing assessment, never an AWS timing guarantee.

Two extensions of the independent joint checker now add 105 acquired-attacker-role
cases and 151 supported shared-key comparisons; all agree. Four shared-key
structural refusals remain separate. The extensions share the earlier independent
graph and are not another independent solver implementation. Engine 1.3.2 also
fixes bounded permission-view retention: all 24 local joint measurements complete,
including three direct-solver 1,000-distinct-key runs near 2.31 seconds under the
unchanged three-second limit. The app admits at most 100 selected backups;
this larger generated solver measurement does not establish app capacity.
See [account-free evidence](docs/account-free-validation.md) and
[scalability limits](docs/scalability.md).

The initial full application replaces the deleted synthetic command-line project. Tests use fixtures and SDK stubs solely to validate behavior; test data is never inserted into a normal workspace. Live AWS collection and isolated restore experiments must still validate provider correspondence. See [verification scope](docs/verification.md), [AWS connection](docs/aws-connection.md), [implementation status](docs/implementation-status.md), and [research workflow](workflow.md).

An AWS account is not required to develop or run the local verification tools. The current owner has no AWS account, so independent model checks, exhaustive cost checks and local scaling measurements proceed separately from pending cloud evidence. See [account-free validation](docs/account-free-validation.md) for the commands, reports and their limits.

## Deployment

`Dockerfile` builds the dashboard and runs the backend as a non-root user. `compose.yml` separates PostgreSQL, migration, API, and worker services. Copy `.env.example` to `.env`, create random hexadecimal secrets of at least 32 characters, then:

```sh
docker compose up --build -d
```

Compose binds port 8020 to the host's loopback interface. For hosted use, configure an HTTPS reverse proxy, the exact `CSX_ALLOWED_ORIGINS`, and `CSX_SECURE_COOKIES=true`. The deployment refuses a short or missing application secret. AWS authentication accepts existing static environment/shared-file/profile credentials and an optional explicit existing STS role; automatic credential processes, SSO, web identity, instance/container metadata and profile role chains are rejected. Only commercial AWS HTTPS endpoints are permitted. Credentials are not included in the image. Do not expose first-account setup before claiming the workspace.

For an existing standalone database, use `CSX_DATABASE_URL` and run `.venv/bin/python -m alembic upgrade head`. Production disables automatic schema creation. Keep the application secret stable across API/worker instances and restarts. Rotate it deliberately: existing sessions and queued assumed-role external IDs depend on it.

## Checks

```sh
.venv/bin/python -m pytest
.venv/bin/python -m alembic check
cd frontend
npm run build
```

The test suite covers the fixed AWS request policy, SDK pagination and failure gaps, IAM/KMS/service semantics, repair planning, bounded search, hardening, authentication, CSRF, request limits, contract version freezing, persistence, worker claims and leases, cancellation, secret handling, and report integrity. SDK checks for blocked services run offline. Local checks are separate from live AWS validation and deployment/load testing.


## Current review

The [13 October project audit](docs/project-audit-20261013.md) records hardcoding
findings, the pagination correction and remaining full-project acceptance work.
The [research gap](docs/research-gap.md) compares primary prior art and defines
falsifiable milestones; originality and production readiness are not yet proved.


Engine 1.5.0 can capture complete selected containment/recovery policies and replay
all their opposing branches in an independent closed-fragment model. Saved
assessments provide raw certificates and input bundles; the offline verifier
supports separately pinned facts. The retained experiment verifies 25 policies
and rejects 559 deliberate corruptions. This does not authenticate the producer
or verify actual cloud behavior. [Usage, limits and evidence](docs/strategy-certificates.md).


Saved certificate assessments also support on-demand evidence reviews against an
explicit comparison inventory and declared maximum age. Reviews detect complete
input/contract drift, preserve the original deadline and retain immutable history
and reproducible exports. They never approve cloud execution. [Evidence reviews](docs/evidence-reviews.md).


Certificate verifier 1.1.0 also checks delayed application validation under the
existing completion-only observation semantics. It preserves all pending-event,
opposing-branch and deadline obligations without changing the production planner.
[New scope and retained validation](docs/delayed-validation.md).


Certificate verifier 1.2.0 also supports two backups sharing one physical key.
It checks that common dependency once while retaining each backup's separate
deletion and restore state. [Shared-key scope and evidence](docs/shared-key-certificates.md).


Verifier 1.3.0 checks acquired attacker-role sessions, including hidden/chained
acquisition and sessions that remain after their source role is denied. Original
input binding, safe recovery prefixes and deadlines remain required.
[Authority scope and evidence](docs/authority-certificates.md).


Verifier 1.4.0 checks shared encryption keys and acquired attacker roles together.
It preserves each backup's deletion state and every held attacker session while
checking the complete selected policy against original saved facts.
[Combined scope and validation](docs/combined-certificates.md).


Scheduled evidence review is now available under an assessment's **Evidence
monitoring** tab. It follows explicitly submitted saved inventories; source,
interval and maximum age start blank, and enabling is explicit. It does not
collect from AWS or authenticate imported facts. Migration 0003 retains source,
submission, monitor and run history without changing old assessments.
[Behavior, API, durability and limits](docs/evidence-monitoring.md).


Team access in Workspace settings supports owner-created collaborators and
read-only reviewers, account revocation/restoration, and personal password
changes. See [team permissions and lifecycle](docs/team-access.md). Accounts and
roles are explicit user inputs; no example users are installed.

Use the [workspace backup and recovery tool](docs/workspace-backup.md) to preserve
SQLite assessments/evidence and restore into a new local directory. Restored
copies start with sessions cleared, pending jobs cancelled and monitors paused.

## Local release — 23 October 2026

Shared schema-driven forms, indexed server search and paged lists are available.
The corrected ARM64 container builds with the pinned solver, and isolated
PostgreSQL/worker/restart/backup checks pass. Offline SQLite owner-password recovery
is available with `scripts/recover_workspace_owner.py`; stop and back up the app
before using it. [Release validation and remaining limits](docs/local-release-20261023.md)
records the 3,960 backend, 11 PostgreSQL and 39 frontend passing checks, bounded
load measurements and independent finite-model results. Real AWS/restore evidence,
full research refinement and browser visual QA remain unverified.

Further local evidence: [timed transition refinement](docs/timed-refinement-20261023.md) and [pinned research-artifact reproduction](docs/closest-work-artifact-20261023.md).

[25 October local intake release](docs/local-direction-20261025.md): offline defaults, authoritative inventory schema download, validation before import and refreshed research acceptance criteria.

Reproduce all nine finite research suites with the [local research runner](docs/research-reproduction.md). Every run preserves a separate manifest, reports and logs.

## Local delivery walkthrough

See [the local delivery guide](docs/local-delivery-guide.md) for the complete
import-to-assessment workflow, independent rechecking commands, reproducible
experiments and explicit acceptance limits. Selective predicate reuse is an
opt-in research feature; measured workloads do not establish a speed advantage.

## Disposable local recovery exercise

Run `.venv/bin/python scripts/run_local_recovery_lab.py` for an opt-in SQLite
payments exercise with actual backup, deletion of its own lab records, separate
restore and read-only business validation. It creates and removes only fresh
private temporary databases; it does not seed the normal workspace or use AWS
or Docker. [Implementation, observed evidence and limits](docs/local-recovery-implementation-20261129.md).

The **Resilience Lab** sidebar now provides the integrated SQLite workflow:
explicit authorization, durable jobs and cancellation, baseline/protected-backup
experiments, bounded local predictions, observed containment and recovery,
persisted evidence export, and independent evidence replay. See the
[integrated lab report](docs/integrated-local-lab-20261129.md) for the exact scope,
acceptance results and remaining isolation/application work. Migration `0006`
adds lab evidence storage without modifying existing assessments.

Local payments image and PostgreSQL setup, scanner inputs and browser qualification are documented in [Local recovery and collection](docs/local-candidate-qualification.md).
