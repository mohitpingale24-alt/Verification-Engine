# Mac return verification — P10 second run (ERI-v4)

**Mac:** Mohit's MacBook Air (`bf8a046c-fc9f-40d7-1cc1-81a829cf20ae`).
**Window:** online briefly, last seen 2026-12-08T01:11:08Z (06:41 IST); verified 06:45–~06:50 IST,
then offline again (no wake-up path). Flag file set:
`~/workspace/v4-work/p10-research-evaluation/mac-back-20261207.flag`.
Read-only throughout: `files.list` / `files.upload` only. No Mac writes, no app start.
Two uploads failed when the Mac dropped mid-run (see §6).

**Second pass (same morning, ~06:47–06:55 IST):** the Mac came back online
(last seen 01:17:11Z = 06:47 IST) and the missing pulls succeeded sequentially:
`worker.py` (66,548 B), `main.py` (193,939 B), `policy_synthesis.py` (76,832 B),
`database.py` (50,074 B), `requalification.py` (38,986 B), `0027_p9_lab_runs.py`
(1,878 B), `csx-p9-pg-matrix.log`, `csx-0027-migrations-live.log`, trusted-recovery
`driver.log` + `SHA256SUMS` + `validated-execution.json`. Sections 3 and 6 below
are updated with what the second pass proved; §8–§11 are new.

## 1. Fix A — L5/L7 schema 7 stamp: MET

- `backend/app/operational_lab.py:713` — `_lab_policy_compute` passes
  `{"schema_version": 7, "scope": "vulnerability_exposure", "findings": findings}`
  to `_p5.synthesize`.
- `backend/app/operational_lab.py:561` — L1 records `"schema_version": graph.get("schema_version")`
  in its step output.

## 2. Fix B — finding reader in fetch_current_hashes: MET

- `backend/app/requalification.py:290` — `def fetch_current_hashes(session_factory, manifest_list)`.
- Kind readers include `elif kind in {"advisory", "finding"}:` — reads the
  `VulnerabilityFinding` row and hashes it via `advisory_finding_hash`
  (`requalification.py:270-287`: advisory_id, scan_id, component, version,
  severity, fixed_version).
- `backend/app/operational_lab.py:603-620` (L2 docstring + manifest build) — edge deps hash
  the stored row exactly as `fetch_current_hashes` does; inventory dep hashes the
  payload; scan dep hashes id + status.

## 3. Fix C — lab L5/L7 write Proposal rows: PRESENT (second pass corrects the first)

The first pass could not pull `worker.py` (Mac dropped) and left this
"NOT FULLY CONFIRMED". The second pass pulled it, and Fix C IS in the Mac code.
Mocktail's inference ("NO mention anywhere in HANDOVER; almost certainly NOT
in the Mac worker") was wrong — the HANDOVER was stale (21:25 IST, before the
21:48/21:55 landings); the code is there.

- `backend/app/operational_lab.py:722-768` (`_lab_policy_trial`) — creates a
  `Job(kind="policy_synthesis", status="succeeded", ...)` (line 743); if rejected,
  inserts a `Proposal(..., status="rejected", ...)` row directly (lines 748-754,
  `cost_total=excessive["cost"]` = 1); otherwise calls
  `persist_proposal(db, job, params, synthesis)` (line 757) and raises unless
  the row exists with status `"verified"` (lines 758-760). Returns evidence
  with the row's id, job_id, status, verification, graph_fingerprint,
  cost_total, cost_is_lower_bound.
- `backend/app/worker.py:386` — `def persist_proposal(db, job, params, result)`;
  `:445` builds `Proposal(...)`; `:1033` the worker's own policy-synthesis
  branch calls it. **The writer exists on the Mac.**
- `backend/app/operational_lab.py:1274-1300` (driver) — after `_l5_over_contain()`,
  calls `_lab_policy_trial(..., rejected=True)`, then after `_l6_reject` calls
  `_lab_policy_trial(..., rejected=False)` and `_l7_preserve(l2, result, closest, proposal, ...)`.
  Both job_ids land in the lab run's step outputs (L5 `output.proposal.job_id`,
  L7 `output.proposal.job_id`) — the D9 pull path works.
- `backend/app/database.py:754` — `class Proposal(Base)`; line 766 —
  `__tablename__ = "proposals"`. Proposal model present; all D9-required fields
  present (id, job_id, graph_fingerprint, status, cut_ids, findings_closed,
  advisories_closed, cost_total nullable, cost_is_lower_bound default False,
  verification, contract_ids, created_by, created_at).
- `backend/app/main.py:1897` POST `/api/v4/policy-synthesis/proposals` (202);
  `:1918` GET `.../proposals/{record_id}`; `:1936` GET `.../proposals` (list);
  `:1974` GET `.../proposals/by-id/{proposal_id}`. `main.py:145-155`
  `proposal_view` returns every D9-required field (created_at as ISO string).
- MacBook has NOT ruled Fix C yet (no Addendum). Code presence is verified;
  the ruling is outstanding. **No Butter/Mocktail coordination is needed to
  establish whether Fix C is in the code — it is.** Coordination is still
  owed for MacBook's ruling, not for the code question.

Note: `_l5_over_contain` itself (line 770) and `_l7_preserve` itself (line 846)
do not write rows — the writes happen in `_lab_policy_trial`, which the driver
runs between them. The L7 step is named `"synthesize + persist_proposal"`
(`operational_lab.py:857`).

## 4. Lab run record / export: 2.0 exercise only — NO P9 L1–L11 run found

- `runtime/v4-validation-20261207/trusted-recovery-9e1c758/result/` holds
  `validated-execution.json`, `validated-lab-bundle.json`, `source-lab.json`,
  `uvicorn.log`, `workflow.json`, `trust-refresh.json`, replay JSONs.
- `validated-execution.json`: `detail.lab_report` is the 2.0 exercise
  (`schema_version: local-lab-bundle-v1`, scenario `data_deletion`, adapter
  `sqlite`; two runs, protect False → `recovery_failed`, protect True →
  `recovered`). No `proposal` / L5 / L7 content in it.
- `validated-lab-bundle.json` (120,975 B) could NOT be uploaded (Mac dropped);
  per `uvicorn.log` the only lab export fetched was
  `GET /api/lab/runs/7acf8ab6-bddb-44da-8490-d74cc7ee563e/export` (the 2.0 job).
- `runtime/` top level (7 entries): `cloudsentinel.db` (last modified
  2026-12-07T11:56:45Z = 17:26 IST), `session.key`, `csx-srb-mac-20261207/`,
  `qualification/`, `v4-validation-20261207/`. No P9 lab-run export zip.
- No P9 operational-lab (L1–L11) run record found on the Mac.

## 5. Genuine-recovery evidence: CONFIRMED, with a correction

Handoff said "2.0@backup, 0.430 s, 0 orders lost". The files say **0.610 s**, not 0.430 s.
Three files agree:

- `runtime/v4-validation-20261207/trusted-recovery-9e1c758/driver.log`:
  `9e1c758: recovered and validated 2.0@backup in 0.610s with zero lost orders`
- `.../result/validated-execution.json`: `data_loss.selected_release: 2.0`,
  `selected_point: backup`, `measured_duration_ms: 609`, `measured_rows_lost: 0`,
  `validation.passed: true`, business validation passed (2 orders, 2 payments),
  `started_at 2026-12-07T16:23:00Z`, `status: succeeded`.
- `.../result/workflow.json`: `alternative: 2.0@backup`,
  `measured_recovery_seconds: 0.6095868330448866`, `lost_order_ids: []`,
  `validation.passed: true`, `result: succeeded`.
- Separate pg-matrix evidence, `runtime/v4-validation-20261207/csx-p9-pg-matrix.log`:
  `data_deletion/postgres/protect=True` → recovered, 0.9467708750162274 s, 0 rows lost;
  `compromised_app_identity/postgres` → recovered, 0.9200964169576764 s, 0 rows lost;
  `verdict: holds_within_bounds`, `total recovered orders lost: 0`.
  (Alembic in that log runs to 0027 on both adapters; it predates the 0028 landing.)

## 6. App on port 8021: DOWN (second pass)

- No `computer.control` command exists on this device, so the
  `http://127.0.0.1:8021` browser check could not be run.
- No 8021 server log in `runtime/`. The only server log found,
  `.../trusted-recovery-9e1c758/result/uvicorn.log`, shows a disposable server on
  `http://127.0.0.1:50532` (migrations to 0027 at startup, lab job `7acf8ab6`
  served 21:52–21:53 IST) that has shut down
  (`Finished server process [43528]`).
- `runtime/cloudsentinel.db` last modified 17:26 IST, 2026-12-07.
- Second pass, `environment.describe` (refreshed): running apps are Finder,
  Docker Desktop, Preview only. No Terminal, no Python/uvicorn. The app is
  down. Report to Max; do NOT start it (per instruction).

## 7. Already-known facts (not re-verified, per brief)

Migrations 0027 (21:48 IST) + 0028 (21:55 IST) on disk; backend suite at d905c69 =
6,308 passed / 1 failed (`test_filesystem_layer_is_the_only_reader`, sbom.py) /
5 skipped; Mac HANDOVER.md is the 21:25 IST copy (through Addendum 370, stale).

## Bottom line for Green Peas (updated by second pass)

Fix A MET, Fix B MET, **Fix C PRESENT in the Mac code** (lab driver + Proposal
model + `worker.persist_proposal` all verified — the first pass's gap is closed).
Genuine recovery CONFIRMED at 2.0@backup, **0.610 s** (handoff's 0.430 s is wrong),
0 orders lost. No P9 L1–L11 run record on the Mac; **app on 8021 is DOWN**.
Second run still blocked: app start + lab run + MacBook verification (see §11).

## 8. D2 ordering — IMPLEMENTED on the Mac, CONFIRMED by Mohit 2026-12-08 06:53 IST

- `backend/app/policy_synthesis.py:633` —
  `CONTROL_PREFERENCE = {"upgrade_component": 0, "remove_component": 1, "undeploy": 2}`.
- `:636-645` — `_ranking_key`: findings closed desc, advisories closed desc,
  cuts asc, cost asc (unknown last), then the kind-preference sum, then sorted
  cut-id list (lexicographic). Unknown kinds default to 1.
- CONFIRMED by Mohit 2026-12-08 06:53 IST: Upgrade > Remove component >
  Undeploy, applied only among candidates satisfying security, feasibility,
  recovery and the established optimization requirements. (Correction
  recorded by Max — this section previously said the confirmation was
  still not given.)
- D2(c) tie label (MANDATORY per Addendum 366): NOT found in
  `policy_synthesis.py` or `main.py` — no "tie" flag on the result or the
  proposal view. Real gap; MacBook rules.
- Effect on D9: the Mac's L7 alternative may differ from the dry run's
  lexicographically-first pick if a tied upgrade alternative exists on the lab
  chain. The D9 measurement reads the recorded rows either way; the dry-run
  expectations are to re-check, not copy.

## 9. Mocktail flags resolved by the second pass

- `input_fingerprints` HAS a writer: `worker.py:328,352,374` —
  `proposal_input_fingerprints(snapshot, contracts)` →
  `result["input_fingerprints"] = fingerprints`. Validity is not always unknown.
- `Proposal.job_id unique=True` confirmed (`database.py:768`) — a GPT Agent
  addition, not in Beta's patch; compare_metadata re-check owed.
- `P9LabRun` model (`database.py:251-273`) matches migration 0027 column for
  column (see §10). The Mac is self-consistent; "differs from Red Panda's
  copy" is a VM-copy question.
- Re-pin owed: `policy_synthesis.py` on the Mac is 76,832 B (md5 `986d64c9…`)
  vs the 75,316 B the re-pin (c7c727d1…) covered — Stage-2 verdict fix
  (~line 1510, verdicts replaced in place) + D2 ordering + upgrade plumbing.
  App pin state to check on return.

## 10. Migrations — 0027 applied live, 0028 on disk but not applied

- `backend/migrations/versions/0027_p9_lab_runs.py` (1,878 B): revision 0027,
  down 0026; `p9_lab_runs` table matches the `P9LabRun` model exactly.
- `csx-0027-migrations-live.log` (1,182 B): 73 passed, 6 skipped in 34.29 s
  (4 R03 PG-URL skips + 2 M02 merged-chain skips).
- 0028 is on disk but NOT yet applied to any DB: the pg-matrix log runs
  migrations only to 0027 (it ran 21:48 IST, before 0028 landed 21:55 IST),
  and the main app DB was last modified 17:26 IST. 0028 applies when the app
  starts / the lab runs its workspace migrations.
- Fix B latent inconsistency (not a blocker): the run-record manifest
  (`operational_lab.py:1358`) keys its finding dep `finding:GHSA-8q59-q68h-6hv4`
  (advisory id, not row id). L10 consumes the L2 manifest (row-id keys), so
  the lab flow is unaffected — flag for MacBook.

## 11. MacBook verification + second-run status

- Register now 1,934 lines. Addendum 371 (~22:44 IST): takeover accepted,
  staged frontend verified sound; backend 6,308/1/5; integrity 0001→0028 clean
  both dialects; CSX-SRB replay 42+33 agree; pins c7c727d1 / a8e60c15 / a951bc8f.
  Addendum 372 (~22:49 IST): sbom.py blocker recorded (Mayonnaise owns the fix;
  real pytest owed against Mac files).
- Addendum 385 (2026-12-08, MacBook): Fix A/B/C all PRESENT in the Mac
  code — Green Peas' confirmation recorded. The P9 lab landing ruling
  as a whole is STILL OWED (no L1–L11 run exists yet; app down on 8021).
  Genuine recovery confirmed 0.610 s at 2.0@backup, 0 orders lost
  (three files agree, not the handoff's 0.430 s); pg-matrix 0.9467 s /
  0.9201 s, 0 rows lost. Rulings: (a) D2 tie label OWED, NOT a blocker
  — ordering confirmed and verified, but no flag when a tie was broken
  by preference; the design made it mandatory, so it needs implementing
  as a follow-up. (b) Fix B run-record manifest keying (finding:GHSA-…
  with an advisory id) — follow-up, NOT a blocker; L10 uses the L2
  manifest (row-id keys), so the lab flow is unaffected; the run-record
  manifest should use the same row-id keying. Both follow-ups are
  Mac-code work for the design owners, not Green Peas.
- NO Addendum yet verifies the P9 lab landing as a whole or the
  proposals implementation. Prerequisites P1/P4 (landed +
  MacBook-verified) are NOT met by code presence alone.
- Second run BLOCKED on: (1) app down on 8021 — needs starting (Max/Mohit
  decision); (2) no lab run on the Mac yet — needs driving (MacBook/Mohit)
  once the app is up; (3) MacBook verification of the landings; (4) 0028 not
  yet applied — applies when the app/lab runs; (5) D2 tie label still owed
  (Addendum 385 ruling — follow-up, not a blocker) and the run-record
  manifest keying fix (Addendum 385 ruling — follow-up, not a blocker).
- NOT blocking: Fix A/B/C code (confirmed by Addendum 385), proposals table/model/endpoints/writer, D2
  ordering implementation, genuine-recovery evidence — all present and
  verified above. The eval-tree rebuild (P6) still needs the current Mac
  checkout files; do it after the lab run, from the fresh pull.
- Harness stays ready: 11/11 (checked 2026-12-07 22:41 IST). No report
  writing this session; measurements + raw records only when the run starts.

## 12. App up + csx-srb-results.json hash check (2026-12-08 ~07:37 IST)

- App UP on 8021: Mohit started it (venv python — system python3 has no
  fastapi; old PID 36244 was holding 8021, killed; fresh start;
  migrations already at head 0028; Uvicorn on 127.0.0.1:8021). Max
  corroborated: runtime/cloudsentinel.db modified 07:35:08 IST, -shm
  and -wal present — the database is open. Blocker (1) app down and
  blocker (4) 0028 unapplied are both CLEARED. The lab run is still
  gated: MacBook's P9 lab landing ruling as a whole is owed (Addendum
  385); Max gives the go when MacBook rules.
- csx-srb-results.json hash check — DONE, and Beta's expectation in
  eval-tree-staging-20261208.md was a misreading. The Mac file lives
  at the checkout root (/Users/mohit/College/ERI-v4/csx-srb-results.json,
  3,462 B, modified 2026-12-07T12:38:10Z) — not under
  runtime/csx-srb-mac-20261207/. Its sha256 is
  093ce9bf9c3427a740c486a485dfdd918b6d9f9c6a4fd6bc8af67c656e36136a —
  exactly its PINNED hash from the Addendum 355 landing. CONFIRMED.
  It does NOT hash d88aa83e… — that is reference-benchmark.json, a
  separate artifact (an earlier reference run on the same Mac). The two
  files agree on every count/structure field (dataset, input
  classification, environment Darwin arm64 / Python 3.12.10 / Z3 5.1.0,
  agreement 42/42 + 33/33, graph/state control counts, traced bytes)
  and differ ONLY in timing (runner_seconds, median_seconds) — the
  expected "compare counts, never bytes/times" rule. The tree's
  reference-benchmark.json (d88aa83e…) stands; no re-examination needed.
  This open item is CLOSED.
- Round-2 watch flag (mac-back-20261208-r2.flag) set by Green Peas
  after doing the check — the watch's purpose is fulfilled; its runs
  stay silent from here.
