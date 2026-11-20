# Implementation and validation status

Updated 20 October 2026. Current engine: **1.5.0**; current follow-up verification is recorded below. The earlier synthetic CLI source, scenario library, saved reports, and prototype documentation were removed at the user's request. The replacement is a persistent web application with actual AWS and import inputs. No normal workspace contains test data.

| Area | Delivered behavior | Validation boundary |
|---|---|---|
| API and persistence | Authenticated contracts, inventory, jobs, analysis, export, audit | Local SQLite integration tests; PostgreSQL migrations, concurrent job admission and evidence-worker persistence checked |
| AWS | Fixed IAM/STS request allowlist with paginated role metadata; EC2/Backup/KMS live requests blocked and recorded as gaps | Offline policy/SDK checks; broader service parsers tested only offline; live account scan pending |
| Recovery engine | EBS Backup dependency/authority, attacks, repair/restore planning | 42 independently checked configurations in a closed fragment; provider sandbox replay pending |
| Hardening | Finite weighted proposals and complete bounded candidate checks | Eight cost cases checked against all 40 subsets; proposed policies are not deployed |
| Containment and common recovery | Atomic game, delayed containment and common hidden-state recovery with durable repair handoff, asynchronous restore completion, observed validation and absolute deadline | Atomic oracle agrees on 42 cases, timing oracle on 83, recovery oracle on 60, wider joint oracle on 194, and its extensions on 105 authority cases and 151 supported shared-key comparisons. Four shared-key refusals remain separate. Actual AWS correspondence, arbitrary authority mutations and live restore/deadline evidence pending |
| Dashboard | Real API workflows and persistent results | Build and browser checks recorded below when completed |
| Selected-policy certificates | Optional complete capture, independent replay, saved downloads, externally pinned API rechecks and offline verification | 25 valid policies and 559 rejected corruptions in a closed fragment; provider behavior, authenticity and general formal refinement remain unproved |
| Submitted evidence monitoring | Explicit source scope, idempotent accepted inventories, periodic frozen-input reviews, revisioned pause controls and complete run history | SQLite migrations/concurrency, actual isolated background-worker/API/export checks and component/build checks; live acquisition and browser QA remain separate |
| Deployment | Non-root container, PostgreSQL, migration, separate worker | Local PostgreSQL migration, queue concurrency and evidence worker checked; container, hosted deployment and load qualification pending |
| Local scaling | Indexed relationships, exact permission reuse with bounded LRU retention and existential recovery guards; generated inventory/depth sweeps in fresh processes | Version 1.3.2 completes 24 joined fresh-process runs; 1,000-distinct-key solver runs complete near 2.31 seconds within the unchanged three-second bound. Public contracts admit at most 100 backups; production capacity unqualified |

Missing cloud evidence prevents a positive safety conclusion. A bounded negative result does not mean permanent real-world irrecoverability. A successful local test does not establish a live restore, research novelty, a formal composition theorem, or production capacity.

The owner has no AWS account. Local independent model checks, cost checks and scaling measurements therefore proceed without an account or purchase. The connection feature now permits only documented-free IAM and STS requests using existing static credentials or an explicit existing STS role. EC2, Backup and KMS collection is skipped because zero request cost was not established; a live role scan cannot supply their recovery dependencies. There is no production full-collector cost bypass. Genuine imports retain full supported offline coverage. [Connection policy and evidence](aws-connection.md).

Live inventory, a reviewed real application contract, provider semantic checks and restore experiments remain pending. No AWS connection, resource creation or restore was performed. Existing account resources and separately configured logging can still incur charges. Local delayed containment now composes with optional common recovery under hidden state, asynchronous restore completion and an absolute deadline. Independent joint coverage now includes 194 original cases, 105 acquired-role cases and 151 supported shared-key comparisons; arbitrary authority changes, provider correspondence, implementation refinement of the conditional composition lemma and PostgreSQL deployment qualification remain pending. The workflow remains 12 of 18 gates complete.

## Earlier checks retained (11 October 2026)

- 2,185 backend tests passed. Coverage includes 421 original joint-reference checks, 228 acquired-role checks, 341 shared-key checks, 37 new authority/dependency regressions, 479 complete-output/archive checks and the permission-cache eviction guard, 35 earlier joint edge regressions, nine input relabeling/order/display checks and 19 application integrations. The 68 targeted collector/request-policy checks verify operation and pagination refusal, blocked service client creation, credential-provider restrictions and endpoint/partition limits without contacting AWS. Application tests include persisted/exported durable handoff success and refusal, frozen cost policies, malformed/changed queued-policy refusal, process-isolated analysis, frozen timing inputs, stale-edit rejection, and a free-local mode that blocks queued cloud jobs while allowing local verification.
- All 42 generated reference configurations across 14 families agree for both Mode A and atomic Mode B, with no disagreement or unknown in that comparison suite. Unsupported-fragment refusals and twelve hand-checked obligations are tested separately. This covers a single-backup, single-key, three-role fragment, not the entire engine.
- All eight finite-cost cases agree with exhaustive enumeration of 40 control subsets. This validates optimizer selection using shared property semantics; it is not a separate AWS oracle. A cheaper unknown subset prevents a verified minimum.
- All 83 generated timing configurations across nine families agree with an independent numeric belief-graph/backwards-table oracle, including 35 atomic wins that become losses under delayed effects. Separate regressions cover hidden role acquisition, compromised recovery authority, wait/deadline accounting and belief exhaustion. Timing profiles remain explicit assumptions; no cloud behavior or common recovery strategy is thereby established.
- All 60 generated asynchronous recovery configurations across 12 families agree with an independent numeric checker, including conditional model flags, with zero false wins. It checks an already-contained one-key/one-backup fragment, exact and mixed delays, stale validation, deadlines, credential/read assumptions and declared failures. Separate regressions cover common hidden-state repair, delayed role availability and shared containment/recovery budgets. [The retained report](../artifacts/validation/recovery-20261011.json) records source/input fingerprints and scope.
- All 194 wider joint configurations across 17 families agree with an independent numeric world/event model and backwards belief table, including hand-derived labels and conditional flags, with zero false wins in this matrix. There are 81 two-alternative cases, 81 delayed-helper cases, 69 that explore nonzero containment handoffs and 38 hidden-belief cases; these counts overlap. Six conclusions are deliberately unknown. The audit uncovered and corrected a premature handoff that let key repair reopen attacker authority. Strict unsupported-fragment refusals and source/report hashes preserve the boundary. [Joint report](../artifacts/validation/joint-recovery-20261011.json), [account-free scope](account-free-validation.md) and [conditional composition note](joint-composition.md).
- The acquired-role extension agrees on 105 cases across 11 families, with 30 hidden-belief cases, zero false wins and matching conditional/provider flags. It keeps already acquired sessions after source-role denial, models hidden/chained acquisition and effective target denial, and leaves protected-role overlap and ambiguous direct-trust routes unknown. The shared-key extension has 155 hand-derived cases across eight families; all 151 supported comparisons agree, while four unsupported structural refusals are separate. One refusal has an informational application win through a fully known distinct alternative. These extensions reuse the prior independent graph and validators; they are not another independent graph implementation. [Authority report](../artifacts/validation/authority-recovery-20261011.json), [shared-key report](../artifacts/validation/shared-key-recovery-20261011.json) and [scope](account-free-validation.md).
- Historical 1.3.2 joint scaling retains 24 fresh-process measurements and 24 matched archived/current inputs and bounds. All current cases complete with every initial plan retained, including 1,000 distinct-key runs at 2.307–2.318 seconds versus archived unknowns. A bounded permission-view LRU fixes repeated rebuilding without changing policy-state keys or branches. The generated profile has zero delays, complete observations and successful outcomes; direct solver inputs above the app's 100-backup admission limit do not establish end-to-end capacity. Sequential batches and differing completed work do not support a speedup ratio. [Current measurements](../artifacts/validation/joint-scaling-20261011.json), [comparison](../artifacts/validation/joint-scaling-comparison-20261011.json) and [scaling scope](scalability.md).
- The 1.3.1/1.3.2 cache conservation comparison matches all 460 full outputs after omitting only the engine version and three process-duration fields. It retains 194 joint, 155 shared-key, 105 acquired-role and six generated size cases, including 20 identical timed unknowns. Every other field, input and provider flag is unchanged; full raw outputs and source/input/archive hashes are retained. Both engines use the same current hashed schema because the baseline archive contains engine files only. This is regression evidence, not an independent oracle. [Conservation report](../artifacts/validation/joint-cache-conservation-20261011.json).
- Historical version 1.1.3 scaling evidence retains 33 fresh-process measurements with source/input fingerprints, elapsed time, process peak memory, bounds, query accounting and initial-plan counts. Its three 1,000-alternative runs complete, cover 1,001 attack prefixes and export 1,000 initial plans. Paired 1.1.2/1.1.3 measurements use identical inputs and bounds. These measurements do not qualify the new delayed model's capacity. See [scalability evidence](scalability.md).
- Historical 1.1.3 preservation checks against the archived 1.1.2 engine match 76 full recovery cases, 76 existential-query/cache-isolation cases, 15,936 permission decisions, 12 typed-context guards and 12 full analysis/containment policies. Both limit-refusal guards pass. The 11 October 1.3.2 reference, cost, containment-timing, recovery and joint reports identify their own sources; prior independent reports were archived before refresh. Regression evidence remains separate from the independent oracle and live AWS validation.
- TypeScript and Vite 6.4.4 production build passed; dependency installation audit reported zero known vulnerabilities at that check.
- Fresh SQLite migration and Alembic metadata comparison passed. Docker Compose configuration validated; Docker daemon was unavailable, so container and PostgreSQL runtime checks were not performed.
- Local HTTP health and dashboard returned success. Browser checks covered sign-in, empty-workspace navigation, collection/import forms, and saved assessment evidence in an isolated QA database. Its fixture data is not in the main workspace.
- The new timing form and saved strategy were checked in the Codex in-app browser against an isolated temporary database: blank timing fields, actual inventory role choices, incomplete-interval rejection, successful submission with unused key delays omitted, completed job, conditional result/metrics and evidence download. The result layout was visually checked and [a screenshot retained](../artifacts/validation/timed-ui-20261011.jpg). The temporary service was stopped; the normal workspace still contains zero users, inventories, contracts, analyses and jobs. [The UI verification record](../artifacts/validation/timed-ui-20261011.json) records the exact scope and source fingerprints.
- The common recovery form/result was checked in the Codex in-app browser using another isolated temporary database: all 14 recovery numbers blank initially, unchecked observations/outcomes, incomplete-delay rejection, unused repair/role intervals omitted, submitted job completion, readable goal and recovery count, model recovery/deadline flags and an explicit AWS-unverified notice. The saved API export matches the result and its hash passes; browser download buttons were visible but not clicked in this check. [The screenshot](../artifacts/validation/recovery-ui-20261011.png) and [verification record](../artifacts/validation/recovery-ui-20261011.json) retain the exact scope. Test data remains outside the normal workspace.
- The free AWS mode was checked in the Codex in-app browser against an isolated temporary database: server-derived allowed/blocked services, blank region and actual profile choices, exclusion gaps, account-billing limits and settings health. No collection was submitted. The normal service now reports `free_aws_metadata` with the fixed policy; its workspace remains empty. [Verification record](../artifacts/validation/free-aws-policy-20261011.json), [collection screen](../artifacts/validation/free-aws-ui-20261011.png) and [settings screen](../artifacts/validation/free-aws-settings-20261011.png) retain the scope and source fingerprints.
- The durable-handoff correction was checked through persisted API jobs, report exports/hashes and the Codex in-app browser using another isolated temporary database. With no containment permission the repaired key would reopen attacker authority, so the joined result is rejected; with permission the selected policy denies the attacker before repair and succeeds within the declared deadline. The dashboard shows the conservative condition and keeps actual AWS flags unverified. [UI record](../artifacts/validation/joint-durability-ui-20261011.json), [accepted policy screen](../artifacts/validation/joint-durability-ui-20261011.png) and [rejected policy screen](../artifacts/validation/joint-durability-rejected-ui-20261011.png) retain this scope. Earlier browser records retain their historical source versions.
- The host's default AWS chain has no configured profiles, region, or available credentials. No live AWS scan, resource creation, restore, or policy mutation was performed.

The local application runs at `http://127.0.0.1:8020`; the isolated QA service was stopped. Its normal workspace starts at first-administrator setup with no cloud data. No payment, paid subscription, or paid AI API flow was added.

The [current build verification](../artifacts/validation/joint-authority-build-20261011.json)
records the final 2,185-test suite, retained report hashes, unchanged engine
sources, local service restart and empty normal database. This change did not
alter dashboard source or repeat browser validation; earlier UI evidence keeps
its historical versions. The current dashboard bytes and HTTP health were
checked after restarting engine 1.3.2 with the fixed free-request policy.

Engine version 1.4.0 retains the earlier authorization fixes, relationship/resource indexes, exact context-aware permission reuse and internal existential recovery guards. Every initial and failed/unknown recovery report remains complete. It includes optional recovery timing, delayed credentials/repairs, autonomous restore completion, universal outcomes, observation-compatible validation and an absolute deadline without resetting elapsed time or response/search budgets. The default joint handoff retains the conservative all-repairable-keys projection, including unused alternatives; explicit strategy-specific mode instead guards containment at every actual recovery prefix. Submission permissions and runtime dependencies are checked separately. Incident-to-snapshot elapsed time is included when comparing a declared deadline with a requested RTO. Actual AWS containment and restoration remain unverified. Commands and retained inputs/results are linked in [account-free validation](account-free-validation.md) and [timing/recovery model](timed-containment.md).


## 13 October follow-up

Reviewed production hardcoding and current research overlap. Fixed silent
collection caps with authenticated, validated keyset pagination across inventory,
contracts, jobs, analyses and audit; the frontend follows pages and rejects
partial loads. Contract ordering is now stable creation order. Full backend suite:
2,192 passed (one dependency deprecation warning); frontend pagination: three
checks passed; TypeScript/Vite production build passed. HTTP health, API schema
and dashboard bytes were checked after restart; no new browser check was made.
The normal workspace remains empty and the documented-free request policy stays
active. See [audit](project-audit-20261013.md), [research plan](research-gap.md)
and [verification record](../artifacts/validation/project-audit-20261013.json).


## 17 October recovery safety

Engine 1.4.0 adds explicit strategy-specific recovery containment, with conservative
legacy behavior preserved. Every actual recovery effect prefix must keep the
attacker contained, independent of the remaining attack budget. Failed recovery
handoffs can lead to further containment search. The API, persisted jobs,
evidence exports and dashboard record the selected rule. New check counters do
not claim work occurred when recovery was never evaluated.

- **2,619 backend tests passed** (one installed test-client deprecation warning).
  This includes 392 independent extension checks, 25 recovery-safety edge checks,
  ten schema/persistence/export checks and the earlier 479 full-output/archive
  checks. The 460 legacy default output comparisons still match after excluding
  only the documented version/runtime fields.
- All six frontend checks pass, including three new actual-component render
  checks. TypeScript/Vite production build passes.
- The [independent finite experiment](../artifacts/validation/recovery-closure-20261017.json)
  retains 78 inputs across eight families: 74 supported inputs, 148 agreeing
  objective comparisons and four separately reported source refusals. All 234
  hand-derived reference comparisons agree. Thirteen deliberately constructed
  safe admissions avoid hypothetical unused-key repair; 18 unsafe current-only
  ablation positives are rejected. The extension shares the prior independent
  graph; these are not real-world error rates or an originality proof.
- An isolated API/browser check verified the conservative default, blank timing
  evidence, explicit selection, sparse unused-operation intervals, submitted-job
  completion, saved criterion/scope/counters and AWS-unverified notice. Three
  saved exports match their hashes. [UI record](../artifacts/validation/recovery-closure-ui-20261017.json)
  and [screenshot](../artifacts/validation/recovery-closure-ui-20261017.png) retain
  the scope. Test data stays in a temporary database outside the normal workspace.

[Exact behavior and exclusions](recovery-safety.md) and the extended
[conditional composition obligation](joint-composition.md) distinguish finite
model checks from implementation refinement, complete certificates and provider
correspondence. The workflow remains **12/18 gates**. No AWS request, purchase,
resource mutation or real restore was performed.


## Selected-policy certificates — 17 October 2026

Engine **1.5.0** adds complete selected-policy capture as an explicit joint-recovery
option. Independent replay reconstructs beliefs, executability, every opposing
observation successor, time/action budgets, safe recovery effects and observed
validated completion. It never synthesizes a replacement policy. Capture and
replay have separate limits and explicit unavailable, incomplete, unsupported,
invalid or unknown results; no partial capture is promoted to a certificate.

Saved assessments expose authenticated certificate/bundle downloads and CSRF
protected rechecks bound to server-held frozen facts. The offline verifier accepts
separately pinned facts and reports whether its anchor is external or bundled.
Content hashes establish binding, not authenticity or evidence freshness. The
independent verifier reuses the prior numeric reference, restricts its structural
fragment and refuses nonzero application-validation delays in version 1.0.0.

- All **2,875 backend tests** pass, including 256 certificate-focused checks.
- All **12 frontend checks** and the TypeScript/Vite production build pass.
- The retained experiment verifies **25 policies** across seven families and
  rejects **559 corruptions** across 23 mutation families; nine policies branch
  on observations. These are generated finite-model results, not provider data.
- Isolated Codex in-app browser QA checks explicit selection, the saved Verified
  card and an actual verification-bundle download. The CLI verifies that download
  against both bundled facts and separately read saved database facts. A mutated
  policy is rejected through the API without changing the original saved result.
- The normal app is restarted with engine 1.5.0, unchanged documented-free request
  restrictions and an empty workspace. The temporary QA service is stopped.

[Behavior and exclusions](strategy-certificates.md),
[experiment](../artifacts/validation/strategy-certificates-20261017.json),
[browser record](../artifacts/validation/strategy-certificates-ui-20261017.json)
and [build record](../artifacts/validation/strategy-certificates-build-20261017.json)
retain the exact scope. Earlier reports retain their historical source versions.
The workflow remains **12/18 gates**. Formal refinement, broader authority and
freshness coverage, provider conformance, real restore and production deployment
qualification remain open. No AWS requests, purchases or paid APIs were used.


## Persisted evidence reviews — 17 October 2026

Reviewer 1.0.0 extends engine 1.5.0 assessments with on-demand collection-age and
complete input/contract drift checks. It independently replays original policies,
retains the original deadline, freezes the server clock and preserves separate
immutable review history. Full expected-input exports reproduce the saved check;
no result authorizes cloud execution or claims current live observations.

The 48-case retained rules experiment has 48 agreements: four matching, 35
reanalysis and nine unknown results across 13 families. The 64 pure qualification
tests, 36 API integrations, six migration checks and eight new frontend checks
cover exact hashes, age/window boundaries, invalid/unsupported policies, frozen
contract races, history/export, full pagination and referential protection.
The final complete-suite count, hashes and empty-workspace restart are in the
[build record](../artifacts/validation/evidence-reviews-build-20261017.json).
The [browser record](../artifacts/validation/evidence-reviews-ui-20261017.json)
checks the actual saved form result and downloaded reproducible export against
isolated generated data. [Behavior and exclusions](evidence-reviews.md).

The workflow remains **12/18 gates**. Continuous evidence acquisition, authenticity,
broader authority semantics, formal refinement, real provider/restore evidence
and production runtime qualification remain open. No AWS request or paid service
was used. Historical certificate/model reports keep their original source hashes.


Final verification for this milestone: **2,981 backend tests**, **20 frontend
checks** and the production build pass. Migration 0002 is active in the normal
local app; users, inventories, contracts, analyses, jobs and evidence reviews all
remain at zero. The isolated QA service and its browser tab are closed.


## Delayed validation replay — 17 October 2026

Certificate verifier **1.1.0** supports nonzero/uncertain application-validation
delays with independently computed completion-only observations and unchanged
pending queues, outcomes, branch coverage and deadlines. Production engine
**1.5.0** and the historical numeric references are unchanged. Old verification
results remain historical; new worker checks, explicit rechecks, offline replay
and evidence reviews use the current verifier.

The final backend suite passes **3121 tests**, including 132 new verifier and
eight application checks. The retained experiment verifies 77 policies (52
nonzero-delay, 25 zero-delay) and rejects 1747 corruptions; eight negative inputs
remain six losing/two unknown with no winning certificate. An actual isolated
saved job/API/CLI check verifies delay1–3/lag1 and rejects an invented observation
without rewriting the original result. Browser access was disabled, so no new
visual check was performed. The normal workspace remains empty and no cloud
request or paid service is used. [Scope and evidence](delayed-validation.md).
Workflow completion stays **12/18 gates**.


## Shared physical-key certificate replay — 17 October 2026

Verifier **1.2.0** composes strict shared-dependency validation with existing
recovery-prefix safety and completion-only events. One physical key can support
two backups; repair/attack state is shared, backup deletion remains separate.
All **224 new verifier tests**, **11 new application tests** and the full
**3356-test backend suite** pass. The retained experiment attempts 99 policies
(74 shared, 25 prior baselines), with exact mutation, negative and structural
refusal counts in the [build record](../artifacts/validation/shared-key-certificates-build-20261017.json).
The actual isolated job/API/CLI integration verifies a 39-node/66-edge policy
and rejects an invented key. [Behavior and evidence](shared-key-certificates.md).

Production engine 1.5.0 and earlier numeric references remain unchanged. The
normal workspace stays empty; no AWS call or paid service is used. Dashboard
source is unchanged and browser access remained disabled, so no new visual
check is claimed. The workflow remains **12/18 gates**.


Final shared-key evidence: **99 verified policies**, **2527 rejected corruptions**
across 28 mutation families, eight negative cases (seven losing/one unknown) and
six unsupported structural/authority cases. The 74 externally rebound alternate
topologies remain separate, including two legitimately verified policies on
changed facts. The original saved-input API binding is unchanged.


## Acquired attacker-role certificates — 17 October 2026

Verifier **1.3.0** independently tracks retained attacker sessions, additional
role acquisition and hidden/chained authority through selected containment and
recovery policies. Exact target denials, prefix safety, observed completion and
original budgets remain checked. Protected trusted-role overlap and unresolved
acquisition cannot be pruned into positive evidence. Existing complete validators
and the authority validator inspect original facts under one remaining deadline.
Combined shared-key/acquired-role checking was unsupported at this 1.3.0
milestone; version 1.4.0 adds the bounded combination below.

The actual isolated saved assessment verifies a 27-node/40-edge policy with five
tracked roles and three initially held attacker sessions. Worker, API/export and
separately pinned CLI checks pass; erasing derived sessions is rejected without
rewriting the original assessment. [Semantics and exact final evidence](authority-certificates.md).
Production engine 1.5.0 and earlier numeric references retain their hashes. The
normal workspace remains empty; no AWS call, paid service or new visual check is
used. Workflow completion remains **12/18 gates**.


Final authority experiment: 155 policies verify (124 authority, 25 distinct-key,
six shared-key), 4001 corruptions across 29 families are rejected, twelve
negative cases remain eight losing/four unknown and six source/guard probes are
unsupported. Separate trust rebindings keep all 100 valid/24 invalid outcomes
rather than calling valid changed-input policies corruptions. There are 320 new
verifier checks and 15 new application tests. Exact full-suite counts and
source/runtime fingerprints are in the [build record](../artifacts/validation/authority-certificates-build-20261017.json).


The final authority milestone passes **3691 backend tests** and **20 frontend
checks** at that milestone. Verifier 1.3.0 was running in the normal local app; all six workspace
collections remain empty. The isolated QA service is stopped. All nine engine
files, five earlier numeric references and dashboard assets retain their hashes.


## Combined shared-key and acquired-role certificates — 17 October 2026

Verifier **1.4.0** checks shared physical-key state and acquired attacker-role
authority together. It keeps one key slot for two mapped backups, separate
backup-deletion bits and every held role after its source is denied. The strict
original authority validator and complete shared-resource validator compose under
one remaining local deadline. No partial source projection, dropped opposing
branch or timeout fallback can establish verification.

The retained experiment verifies **99/99 policies**: 60 combined cases,
25 distinct-key, six shared-key and eight acquired-role baselines. All
**2791/2791 corruptions across 34 families** are rejected. Twelve negative
inputs retain nine losing and three unknown outcomes, and six source probes are
unsupported. All 120 alternate-input rebindings are separate: 56 policies remain
valid under their supplied facts and 64 fail; 116 change raw facts, while four
leave empty trust unchanged. These are bounded model checks, not provider or
originality evidence. [Complete scope and exact validation](combined-certificates.md).

The isolated saved assessment checks a **29-node/44-edge** policy with five
tracked roles, three held attacker sessions and one key mapped to both backups.
Worker, API, export hashing and separately pinned CLI verification pass. Altered
held-session observations are rejected, and the original elapsed deadline still
requires reanalysis. The normal service runs verifier 1.4.0, the temporary service
is stopped, and all six normal-workspace collections remain empty. Dashboard
source and assets, all nine engine files and five earlier references are
unchanged. No new browser validation, AWS request or paid service is used.
The workflow remains **12/18 gates**.


Final combined-milestone checks pass **3813 backend tests** and **20 frontend
checks**, with **106 new verifier tests** and **16 new application tests**.
All source/input/policy hashes and corruption/rebinding reproductions pass.
The restarted normal workspace is empty, and the isolated QA service is stopped.


## Submitted evidence and scheduled reviews — 20 October 2026

Migration 0003 retains explicit evidence sources, immutable idempotent inventory
submissions, revisioned monitor settings and persistent run history. The worker
freezes a selected source head and original inputs/current contract/policy at
queue time, then uses execution time for independent review. Missed intervals
coalesce, active jobs block duplicate scheduling, and existing job ownership,
cancellation and lease rules prevent partial review publication. Pausing stops
future jobs without changing already captured work.

The dashboard uses actual sources, submissions, settings and complete histories.
An isolated background-worker flow follows two accepted source updates, checks
export hashes and reproduces both review conclusions, preserves the original
assessment and deadline, and pauses the monitor. No AWS request, paid service
or generated normal-workspace input is used. Work browser access remains
disabled and is not retried; component/build evidence is separate from visual QA.
[Full behavior and validation](evidence-monitoring.md).

This is durable local submitted-evidence monitoring, not authenticated continuous
cloud acquisition. The existing reviewer, verifier 1.4.0, engine 1.5.0 and earlier
numeric references are unchanged. Workflow completion remains **12/18 gates**.
SQLite concurrency is checked; PostgreSQL runtime/global queue reservation,
provider conformance, real restores, refinement and production load remain open.


Final monitoring verification passes **3933 backend tests** and **30 frontend
checks**, including 120 new backend cases and ten new frontend checks. The
production dashboard build passes. Migration 0003 is active in the normal
service; all ten workspace collections remain empty, and the isolated QA service
is stopped. The SQLite manual-producer queue race is fixed and tested, including
a negative control that detects removal of the reservation. Engine/reference
and original reviewer/verifier hashes are unchanged.

## PostgreSQL queue admission — 20 October 2026

Manual jobs and scheduled reviews now hold a shared transaction reservation
through counting, insertion and commit. PostgreSQL connections explicitly use
READ COMMITTED to avoid stale counts after waiting, including when a request
read its input before admission. SQLite retains its write reservation.

All **3933 existing backend tests** pass, together with **11 new local PostgreSQL
16.15 cases** covering migration 0003, competing public API producers and
schedulers at capacity, deduplication, rollback release and a real evidence
worker. Each PostgreSQL test uses a separate temporary schema and generated
facts; no normal application data or AWS service is used.
[Admission details](postgres-job-admission.md) and the
[retained validation](../artifacts/validation/postgres-job-admission-20261020.json)
record the scope. Hosted/container deployment, team access and sustained
load/soak qualification remain open. The workflow remains **12/18 gates**.

## Team access — 20 October 2026

[Owner-managed collaborator accounts](team-access.md) are available in Workspace
settings. The original owner can create accounts and revoke their access while
preserving work and audit history. Collaborators share existing read/write
workspace permissions and cannot manage accounts. 21 focused application/team
tests, 30 existing frontend checks and the production build pass. The running
local workspace remains empty. Hosted deployment, granular permissions and
account recovery remain open.


## Team password lifecycle — 20 October 2026

Personal password changes and owner-managed collaborator resets/restoration are
available in Workspace settings. Session invalidation, stable account identity
and audit attribution accompany both flows. 23 focused backend checks, 30
existing frontend checks and the production build pass. Forgotten-owner recovery
and owner transfer remain open; see [team lifecycle](team-access.md).


## Read-only reviewers — 20 October 2026

New team accounts can be assigned the Reviewer role. The shared server
permission dependency rejects every shared mutation for these accounts while
allowing reads, existing exports, personal password changes and sign-out.
Migration 0004 preserves existing collaborator access. Account reset/restoration
retains the assigned role. Team settings and the workspace banner describe the
permissions. Per-record restrictions and changing existing account roles remain
open. See [team permissions](team-access.md).

## Local workspace recovery — 20 October 2026

[SQLite workspace backup and restore](workspace-backup.md) now preserves saved
records with integrity/checksum checks, private file permissions and refusal to
overwrite existing directories. Restores clear sessions, cancel pending jobs and
pause monitors. Six dedicated tests and an actual local CLI round trip pass.
This is operational application-data recovery; AWS restore and PostgreSQL disaster
recovery are not claimed. The normal workspace and running app remain unchanged.
