# Task E05 — Investigate vulnerabilities and incidents

**Worker:** GOT 3 (Prestige) — **Distribution:** GPT 2's go-ahead handoff
(Addendum 217; hold confirmed, E04 verified + closed, Addendum 216)
**Tree:** `qual-final4/` (frozen — NEVER edited; stage copy diff clean)
**Stage:** copy of frozen `qual-final4/` on port 8114, seeded from a copy of
E04's final DB — **Report:** `integrated/acceptance/task-e05-investigate-vulnerabilities-incidents.md`
**Evidence:** `~/workspace/e05-work/` (`e05-incidents.json`,
`evidence/e05-checks.json`, final DB copy)

## 1. Entry condition

E05's entry condition as restated by GPT 2 (Addendum 216): a vulnerability
is reachable from a resource through the twin — **MET** (18 findings reach
the SBOM inventory via CONTAINS/AFFECTS; `e04-edges.json`,
`vulnerabilities_reachable_through_twin`). The literal HAS_SCAN reading
is NOT met (0 HAS_SCAN edges) — that is CORRECT behaviour, not a defect:
the code creates HAS_SCAN only when a scan's target exactly matches a
collected release_artifact, and E03's targets were directories/files. No
release-artifact scan was ordered, and none was run here.

Entry state, verified on the seeded DB before any write: head 0022,
28 inventories, 13 sources, 5 scans, 24 findings, 14 components,
167 edges, **0 incidents, 0 reviews, 0 analyses, 0 lab runs,
0 recovery selections**. All 18 reachable finding ids from
`e04-edges.json` existed in the DB.

## 2. Method and code read

Stage copy of `qual-final4/` into `~/workspace/e05-work/stage`, own
runtime dir, own DB seeded from a COPY of E04's final DB (the evidence
copy, md5 `6ba67c9f…`, not the live runtime DB — E04's runtime DB still
carried a 37 KB WAL from its running 8113 server). Owner login
(`admin@example.test`, the E01 working owner account). Every httpx
client used `trust_env=False`. E04's 8113 server (and 8053, 8111) left
alone throughout.

Endpoints used (frozen tree, `qual-final4/backend/app/main.py`):
review :1407 (`VulnerabilityReview {note}`; one review per finding,
re-review replaces note + reviewer, audit `vulnerability.reviewed`);
link :1437 (`VulnerabilityIncidentCreate`, 201, creates the incident
through the real Incident model with `finding_id` set);
POST /api/incidents :2182 (201; `title=redact_text(body.title)`,
`message=redact_text(body.message)`, `details=redact_obj(body.details)`
— the U06B D1 redaction shape is in the creation path itself);
resolve :2199; status :2226; evidence :2259; recovery-decision :2297;
evidence-reviews GET :2659, POST :2669.

Two code facts shaped the run:

- **Status machine** (`main.py:67-72`): open → investigating →
  contained → resolved, resolved → open (reopen). `/resolve` refuses an
  open incident (illegal skip, 409) and an already-resolved one (409).
- **Recovery decision precondition** (`main.py:2297-2330`): the decision
  requires an EXISTING `RecoverySelection` with matching
  `alternative_id` + `source`, and creating a selection
  (`main.py:2438-2500`) requires an Analysis with a recovery plan or a
  LabRun with a software-selection pair. The chain held 0 analyses,
  0 lab runs, 0 contracts, 0 selections — so the decision could not be
  set from chain state. The probe therefore queued one genuine
  disposable sqlite local-lab job (`POST /api/jobs/local-lab`,
  `authorize_disposable_failure: true`, scenario `data_deletion` —
  the same genuine exercise the O-series ran), waited for its LabRun,
  and selected a REAL pair from its result. No analysis or lab run was
  fabricated.

## 3. Reviews — all 18 reachable findings

Each of the 18 reachable findings was reviewed via
`POST /api/vulnerabilities/{finding_id}/review` with a real note grounded
in the finding row (advisory, component@version, severity, fixed
version; the critical PyYAML finding's note names CVE-2020-14343,
arbitrary code execution via unsafe `yaml.load`, and the upgrade as the
blocking action). Critical GHSA-8q59-q68h-6hv4 (PyYAML 5.3.1) first,
then the requests advisories. All 18 returned 200 with `reviewed_by`
set and the note stored verbatim.

- 18 review rows in `vulnerability_finding_reviews`; 19
  `vulnerability.reviewed` audit events (18 + one re-review).
- Re-review check: reviewing the critical finding a second time replaced
  the note and reviewer and left exactly ONE review row for it
  (one review per finding, as documented).
- Every review verified by GET + direct DB read, not just the POST
  response.

## 4. Incidents and the redaction check (U06B D1)

Two incidents, both created through the link endpoint (real
`finding_id`, advisory/component/scan in `details`):

**Incident A — redaction test** (`0622e5ff-7f40-4c85-8455-c977e0a2e4fa`,
created 2026-12-03T10:49:41Z, still open): linked to the critical
finding (GHSA-8q59-q68h-6hv4, PyYAML 5.3.1). Its submitted title
deliberately carried a FAKE test-only secret-shaped string —
`ghp_` + a 36-char synthetic run (40 chars total, repeating pattern,
never a real credential) — inside the sentence "PyYAML RCE triage —
leaked token … in build log (FAKE, test-only)".

- Stored title (direct DB read): `PyYAML RCE triage — leaked token
  [redacted] in build log (FAKE, test-only)`. The raw token is absent
  from the stored title.
- The API returns the redacted title, not the raw token.
- The raw token appears in NEITHER the main DB file NOR the WAL file
  bytes (checked over both files; see §9 for why the follow-up
  re-ran this check).
- **U06B's D1 fix holds live:** titles carrying a secret-shaped string
  ARE redacted at creation, in the stored row.

**Incident B — lifecycle driver** (`0405cea7-db29-4560-9b45-f87ef7c91cd8`,
created 2026-12-03T10:49:41Z): linked to GHSA-9hjg-9r4m-mvj7
(requests 2.32.3). Title: "Requests 2.32.3 carries GHSA-9hjg-9r4m-mvj7
— upgrade to 2.32.4 before next release" (fixed version taken from the
finding row). `details` carries advisory_id, component_name,
component_version, scan_id (S1).

## 5. Lifecycle of incident B — create → evidence → decision → status → resolve

| Step | Time (UTC) | Result |
|---|---|---|
| create (open) | 10:49:41.09 | 201, `finding_id` set, `incident.reported` audited |
| evidence: sbom_scan S1 | 10:49:41.13 | 200, link 1/3 (`incident.evidence_attached`) |
| evidence: telemetry event | 10:49:41.16 | 200, link 2/3 |
| evidence: triage note | 10:49:41.19 | 200, link 3/3 |
| resolve from open | 10:49:41 | **409, illegal skip** (negative probe — state unchanged) |
| status → investigating | 10:49:41.23 | 200 |
| local-lab job queued | 10:49:41.31 | 202 (see §6) |
| recovery decision | 10:56:32.06 | 200, `selection_id` recorded (see §6) |
| status → contained | 10:56:32.11 | 200 |
| resolve | 10:56:32.15 | 200, status `resolved`, `resolved_at` set |
| second resolve | 10:56:32 | **409, already resolved** (negative probe) |

DB confirms: B is `resolved` with `resolved_at` set; A is still `open`
(only B was driven). Audit trail: `incident.reported` ×2,
`incident.evidence_attached` ×3, `incident.recovery_decision` ×1,
`incident.status_changed` ×2, `incident.resolved` ×1 — every step
audited. Evidence references were verified, never free-text claims:
the sbom_scan reference is E03's S1 scan id, the telemetry reference
is a real E01 lab log event id.

## 6. Lab run and recovery selection — the genuine precondition

- Job `fc4bd0ec-ac78-40a1-8a84-ecbab835585d` (`local_lab`, sqlite,
  `data_deletion`): queued 10:49:41, **succeeded** 10:49:42
  (~1.25 s; consistent with the O-series recovery timings).
- LabRun `fc4bd0ec…`, status **verified**, result carries **6 real
  software-selection pairs** (releases 1.0/2.0/3.0 × archive/backup).
- Selection `dabaeb6c-1fd2-4cca-9319-b2c8dbe200f2`: source `lab`,
  `alternative_id` `1.0@archive`, status `selected`, created
  10:56:32.01.
- Recovery decision on B: `alternative_id` `1.0@archive`, source
  `lab`, `selection_id` dabaeb6c…, rationale recorded, decided
  10:56:32.06.

**Observation (not a defect):** none of the 6 lab pairs carries an
`accepted` decision — 4 are `rejected` (schema + migration
requirements failed) and 2 are `inconclusive`; `manifest_approval` is
`unknown` on all 6 (the lab manifest was never approved in this chain,
and the run proceeded without approval — the code permits it). The
selection therefore references a pair the lab itself marked
`rejected`; the API permits selecting any recorded pair, and the
decision records the selection honestly (`selection_status:
selected`, not the lab's recommendation). E06 should note the lab run
produced no accepted alternative — the recovery contract it generates
cannot lean on this run's pairs as lab-endorsed.

## 7. Scan evidence review (in place of an analysis review)

0 analyses exist in the chain, so there is no analysis evidence to
review. The E03 scan evidence was reviewed instead: GET each of the
5 scans — all `completed`, components/findings matching E03's manifest
exactly (S1 3/6, S2 3/6, S3 3/6, S4 2/0, S1-rescan 3/6), advisory ids
identical to E03's filing.

## 8. Deferral — analysis evidence reviews to E08

**DEFERRED to E08's re-run, recorded explicitly.** 0 analyses exist in
the chain, so `POST /api/analyses/{id}/evidence-reviews` has no
subject. Verified live: the endpoint 404s on a missing analysis id
(valid `EvidenceReviewRequest` body sent). No analysis was fabricated
to satisfy the endpoint. E08's re-run — after E06/E07 create analyses
— is the first stage that can exercise it.

## 9. Checks — 63/63 merged

Main probe run 1: 38 checks, 38 passed, through the local-lab queue.
Follow-up probe: 25 checks, 25 passed (8 re-verifications of run-1
outcomes with fresh reads + the 17 remaining legs). **Merged: 63/63,
0 failed.** Full check list in `evidence/e05-checks.json`.

Two probe bugs, both recorded honestly (same presentation as E02's
133/135 and E03's 45/50):

1. **Wrong terminal job status (run 1).** Run 1 polled the local-lab
   job for status `completed`; the Job status enum is
   `('pending','running','succeeded','failed','unsupported')`
   (`database.py:692`). The job had already succeeded in ~1.25 s, so
   run 1 spun until killed. No work was lost — the follow-up
   re-verified every run-1 outcome with fresh reads and completed the
   run from the unchanged state (2 incidents, 18 reviews, lab run
   `verified`, job `succeeded`).
2. **Main-file-only byte check (run 1).** Run 1's "raw token appears
   nowhere in the DB file bytes" check read only the main DB file
   while the server was running and the row lived in the WAL. The
   DB-read check (stored title redacted) was always the meaningful one
   and was correct; the follow-up re-ran the byte check over the main
   file AND the WAL file — the token is in neither.

## 10. Evidence and final DB

- `e05-incidents.json` — per finding: review record (18, with notes);
  per incident: full lifecycle with ids and timestamps, and the
  redaction check; lab run + selection; scan-evidence review;
  deferral; final counts; E06 entry record. (Copy also in
  `evidence/` for the handoff bundle.)
- `evidence/e05-checks.json` — all 63 checks (run 1 + follow-up).
- Final DB `~/workspace/e05-work/runtime/cloudsentinel.db`, evidence
  copy alongside. WAL lesson from E03 (Addendum 214) applied: the
  8114 server was stopped cleanly (SIGTERM, exited in <5 s, no
  kill -9), SQLite checkpointed on close (WAL + SHM gone), then
  `PRAGMA wal_checkpoint(TRUNCATE)` returned `(0, 0, 0)`. The copy
  was verified by read-only immutable open: head 0022,
  28 inventories / 24 findings / 5 scans / **2 incidents / 18 reviews /
  1 lab run / 1 recovery selection / 0 analyses** / 167 edges; both
  files 1,617,920 bytes, md5 `a757b3bad096989dadf414a9a1aa8423`
  identical. No sidecar files in either dir.
- Stage copy diff clean against frozen `qual-final4/` (excluding
  `__pycache__`); no production source modified; no file written
  outside the report, `~/workspace/e05-work/`, and the stage copy's
  runtime dir. 8114 stopped and left stopped (E06 seeds from the DB
  file, not a live server); 8113, 8111, 8053 untouched and still
  listening.

## 11. E06 handoff

- **Final DB (seed for E06):**
  `~/workspace/e05-work/runtime/cloudsentinel.db` (checkpointed;
  evidence copy md5-matched `a757b3ba…`). Head 0022, 37 tables,
  28 inventories, 13 sources, 5 scans, 24 findings, 14 components,
  167 edges, 2 incidents, 18 reviews, 1 lab run, 1 recovery selection,
  0 analyses.
- **Manifest:** `~/workspace/e05-work/e05-incidents.json` (copy in
  `evidence/`).
- **Incident ids:** B `0405cea7-db29-4560-9b45-f87ef7c91cd8` (resolved,
  linked to finding `0133ffac…`, GHSA-9hjg-9r4m-mvj7); A
  `0622e5ff-7f40-4c85-8455-c977e0a2e4fa` (open, redaction test, linked
  to finding `fe9bf366…`, GHSA-8q59-q68h-6hv4).
- **Reviewed finding ids:** all 18 from `e04-edges.json`
  `vulnerabilities_reachable_through_twin` (listed in full in the
  manifest).
- **E06 entry condition: MET** — ≥1 incident driven through resolve
  (B, resolved 2026-12-03T10:56:32Z) AND ≥1 reviewed finding linked
  to an incident (both A and B; all 18 findings reviewed).

## 12. Limitations (NOT VERIFIED, not failures)

- Postgres leg (SQLite only); Mac-side.
- Analysis evidence reviews: deferred to E08 (see §8) — no analysis
  exists yet in the chain.
- The lab run's pairs carry no `accepted` decision (see §6) — the
  recovery decision references a lab-`rejected` pair by operator
  choice, recorded honestly.
- No collaborator/role-matrix leg was run in E05 (owner-only gates
  were exercised only as the owner; the U-series already verified the
  matrix on this tree).

E05 is complete: 18 real findings reviewed, 2 real incidents created
with the redaction fix verified live by direct DB read, one incident
driven through the full lifecycle to resolved on a genuine lab-run
selection, the E03 scan evidence re-verified, and the analysis-review
deferral recorded explicitly. E06's entry condition is met.

YAYAYAY
