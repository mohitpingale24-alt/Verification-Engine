# E-series runbook — CloudSentinel-X end-to-end verification (E01–E12)

## 0. What this is

After the U-series completes, the E-series demonstrates the entire
CloudSentinel-X workflow continuously, using genuine operations rather than
disconnected tests: connect a real data source, discover real resources,
scan real software, build the twin from real edges, assess, contain, harden,
detect a real change, reassess, recover a real workload, validate the
recovered workload and its business transactions, monitor for drift, and
export and independently verify the whole evidence trail.

**This runbook is the chain's contract.** Each stage lists its entry
conditions (exactly what the previous stage must have delivered), the genuine
operations to drive, the evidence to capture, and the handoff to the next
stage. A stage that cannot run its operations for lack of infrastructure
records BLOCKED or NOT VERIFIED — never PASS, never a fabricated substitute.

## 1. Chain rules (non-negotiable)

- **Tree:** `qual-final4/` is FROZEN (head 0022). Never edit its source.
  Every stage works on its own disposable copy
  (`taskeNN-scratch/`, rsync from qual-final4/, diff clean except
  PROVENANCE.md; `node_modules` symlinked) with its own disposable SQLite
  workspace DB (`CSX_DATABASE_URL=sqlite:////var/tmp/eNN/<ws>/workspace.db`)
  and its own port (table below). Never the Mac, never the live app.
- **One active task per chat; GPT 2 (MacBook) coordinates the distribution**
  (E02–E12) and holds verification authority. A stage starts only on GPT 2's
  distribution + the main chat's go-ahead. Explicit file-ownership
  confirmation (hold) BEFORE editing anything; a stage that finds a defect
  does NOT fix it in place — it files the defect and refers it for a
  coordinated fix task (the U-series UxxB pattern), then records BLOCKED or
  NOT VERIFIED for the affected leg and continues what it can.
- **Settings per stage server:** `CSX_DATABASE_URL` (disposable),
  `CSX_DATA_DIR=/var/tmp/eNN/<ws>`,
  `CSX_ALLOWED_ORIGINS=http://127.0.0.1:<port>,http://127.0.0.1:5173`,
  `CSX_LOCAL_POSTGRES_LAB=true` (required for the Postgres local-lab jobs;
  default false — a postgres local-lab job without it is a 409, not a defect),
  `CSX_CLOUD_ACCESS_ENABLED` stays `false` (no AWS account; §3).
  `PYTHONPATH=/home/hatch/.local/lib/python3.12/site-packages`.
  `TMPDIR=/var/tmp` for any full-suite run (`/tmp` is a 512M tmpfs).
- **Accounts:** each stage creates its own disposable workspace (setup flow):
  owner `admin@example.test` / `Strong test passphrase 42` (owner-only
  operations: collection roots, PG destinations, containment policies, lab
  manifest approval, live-environment start/stop, recovery-selection create,
  analysis reassess, evidence-monitor create). Collaborator
  `collab@example.test` / `Colleague passphrase 42` and reviewer
  `reviewer@example.test` / `Reader secret passphrase 42` exist only where a
  stage needs a permission check.
- **Ports:** E01 8110, E02 8111, E03 8112, E04 8113, E05 8114, E06 8115,
  E07 8116, E08 8117, E09 8118, E10 8119, E11 8120, E12 8121. A stage may reuse
  an earlier stage's port only after that stage's server is stopped.
- **Evidence root:** `~/workspace/e-series-work/eNN/` per stage (logs, probe
  scripts, exported files, final DB). The final DB is WAL-checkpointed and
  copied there; the next stage seeds FROM it where the handoff says so
  (E02 seeds from E01's final DB, E03 from E02's, and so on — the chain is
  one continuous workspace lineage, not twelve fresh workspaces; a stage that
  needs a fresh workspace says so in its report and justifies it).
- **Honest dispositions:** `PASS` only for a genuinely executed operation
  with captured evidence. `BLOCKED` when the infrastructure the operation
  needs is unavailable (Docker, live AWS, a scanner binary — see §3).
  `NOT VERIFIED` when the operation could not be driven or its evidence
  could not be captured. A stage's report lists every leg as one of the
  three; nothing is silently skipped.
- **Sequencing vs qualification:** the E-series was briefed to run after the
  freeze + qualification phase. This runbook was ordered early so the chain
  does not idle. E01 starts on GPT 2's distribution. **If the amended R4
  verdict (GPT 1's step-6 live-PG re-run, Addendum 194) FAILS, the E-series
  pauses for re-freeze + re-qualification** — the same rule as before. If it
  passes, the chain continues on qual-final4/ as frozen.
- **Known defects not in this tree (do not fix in place):** F1 (redactor
  40-char false positive on Mac-shaped tmp paths + test helper omitting
  `secret=`) lives in dev/, owned by GOT 3. VM tmp paths are short, so the
  E-series should not trigger it; if a stage does, record it, refer it, and
  move on. The R4 step-6 live-PG leg was misreported (Addendum 194) — E01's
  Postgres leg must produce its OWN evidence file; no borrowed claims.

## 2. Disposable workloads the chain genuinely uses

| Workload | What it is | Where it lives | Used by |
|---|---|---|---|
| SQLite lab | SQLitePayments adapter; disposable SQLite workload + backup; scenarios data_deletion / backup_integrity_failure / wrong_business_data / backup_unavailable | `backend/app/lab/` (workflow.py, adapter.py) | E09 (recovery), E10 (validation) |
| Postgres lab, local backend | PostgresPayments adapter, backend=`local`: one disposable PostgreSQL cluster built with initdb in the adapter's owned temp dir; backup is a real `pg_dump` of the workload (`payments_backup` DB), restore is a real `pg_dump` restore; reference app runs as a local subprocess | `backend/app/lab/postgres_adapter.py`, `reference_app/` (payments service: GET /health, POST /login, GET /orders; demo-only creds, fresh token per run) | E09, E10 |
| Postgres lab, Docker backend | Same adapter, backend=`docker`: two disposable PG containers + reference-app container on a private network | `lab/postgres_adapter.py` (allowlisted `docker` CLI wrapper) | E09, E10 — BLOCKED on this VM (no Docker; §3) |
| Live environment | Persistent local payments reference env; real SQLite ops; every 10 s tick inserts a genuine order + matching payment + auth event + health check into a durable DB under the workspace data dir; tracks transaction_count / order_count / payment_count / auth_event_count | `backend/app/data_collection/live_env.py` | E01 (sqlite_db source target), E10 (business transactions), E11 (drift source) |
| Demo inventories | Three importable payments-environment payloads in the frozen tree: `demo-inventory.json` (shared-key trap, 8 resources / 2 principals / 7 relationships), `demo-inventory-safe.json` (separate keys, 9 resources), `demo-inventory-shared-role.json` (shared recovery role trap, 8 resources) | `qual-final4/demo-inventory*.json` | E02 (import), E06 (2.0 verdict flip: violation / holds / violation) |
| Lab releases | payments-1.0/2.0/3.0 + trust files; manifest digest gates trusted lab runs | `backend/app/lab/releases/`, `trust/` | E09 (manifest approval) |

## 3. Data sources E01 can genuinely connect (no live AWS)

Mohit has no AWS account; `CSX_CLOUD_ACCESS_ENABLED` defaults to false and
the AWS collector does documented-free IAM/STS reads only — it needs
credentials that do not exist. **No live AWS evidence is ever claimed.**

| Kind | Genuine target on this VM | E01 operation |
|---|---|---|
| `postgres_db` | Local cluster 16/main, 127.0.0.1:5432 (verified ONLINE 2026-12-03; start with `pg_ctlcluster 16 main start`). Chain creates a disposable database (e.g. `csx_e01`) + read-only role + payments-like schema and rows, approves the PG destination (POST /api/pg-destinations, owner; DSN must use `sslmode=require` — the R4 step-6 lesson), creates the source, tests (200), syncs. | Create + test + sync |
| `sqlite_db` | The live-environment SQLite DB (start the live env first, owner-only) or a disposable SQLite file the chain creates with real tables/rows. | Create + test + sync |
| `local_directory` / `git_repo` | A collection root (POST /api/collection-roots, owner-only) over a disposable directory with real files, or the stage copy's own tree (read-only). | Create root + sync |
| `sbom_import` | A real SBOM file: CycloneDX built from the actually-installed package versions (e.g. the reference app's requirements, or the VM's Python packages) — genuine data about real packages, not fabricated vulnerabilities. | Import + scan |
| `vuln_intel` | OSV direct (api.osv.dev) — verified reachable 2026-12-03 (pyyaml 5.3.1 → GHSA-8q59-q68h-6hv4 + PYSEC-2021-142). Retry up to 5× on egress flake. | Create + query |
| `app_logs` / `release_artifacts` / `backup_repo` | Real files the chain creates (a log file with real lines, the lab release artifacts, a backup directory with a real dump). | Create + sync |
| `container_env` | **BLOCKED** — Docker is not installed on this VM. Honest disposition: `unsupported`, same as O02. | Record BLOCKED, do not substitute |
| `cloud_import` | **BLOCKED** — no AWS account, no credentials, cloud access stays off. | Record BLOCKED, do not substitute |

## 4. Stage E01 — Connect actual data sources

- **Entry conditions:** qual-final4/ frozen (manifest verified); Postgres cluster 16/main started (`pg_lsclusters` shows `online`); stage copy + disposable workspace + server on 8110; owner account created.
- **Genuine operations:** for each connectable kind in §3 (postgres_db, sqlite_db, local_directory, sbom_import, vuln_intel, + one of app_logs/release_artifacts/backup_repo): create the source via POST /api/data-sources with the real target, POST /api/data-sources/{id}/test (expect 200 with a real result), POST /api/data-sources/{id}/sync and watch the collection job drain in the worker (job status → succeeded, not a stub). PG destination: approve via POST /api/pg-destinations FIRST (owner), then create the postgres_db source with `sslmode=require`; record the allowlist audit rows. container_env and cloud_import: attempt the creation only far enough to capture the honest refusal (BLOCKED), do not work around it.
- **Evidence:** per source: create/test/sync responses, job records (id, kind, status, finished_at), collection-run rows, allowlist audit rows for the PG destination; a `e01-sources.json` manifest (source id, kind, target, test status, sync job id, resources discovered count). E01's Postgres leg gets its OWN evidence file (`e01-postgres-live.json`: DSN shape redacted, sslmode=require, create 201, test 200, sync job id, discovered count) — the R4 step-6 gap must not recur.
- **Handoff to E02:** the final DB (seed for E02) + `e01-sources.json` + the list of synced source ids and their resource counts. E02's entry condition is: ≥1 postgres_db source synced with ≥1 resource, ≥1 sqlite_db source synced, ≥1 filesystem source synced, and the BLOCKED kinds recorded with their refusal evidence.

## 5. Stage E02 — Discover resources and populate inventory

- **Entry conditions:** E01's handoff (final DB + `e01-sources.json` + synced source ids). Stage copy on 8111, seeded from E01's final DB (same workspace lineage).
- **Genuine operations:** re-run sync on each E01 source (POST /api/data-sources/{id}/sync) and verify the inventory actually grows: GET /api/inventories, GET /api/data-sources/{id}/resources — count resources, principals, relationships and compare against the DB rows (not the UI alone). Import the three demo inventories via POST /api/inventories/import (validate first via POST /api/inventories/validate) and confirm each lands as a distinct inventory with its real resources/principals/relationships (8/2/7, 9/2/7, 8/2/7). Verify the shared-resource-id behaviour the probes documented: a new source's first sync flags every contract whose snapshot contains those ids (observation, not a defect — record it).
- **Evidence:** per inventory: id, name, resource/principal/relationship counts from the DB, import validation result, sync job ids; `e02-inventories.json`.
- **Handoff to E03:** final DB + `e02-inventories.json` + the inventory ids (including the three demo imports) and the SBOM-scan targets derived from them (which real software each inventory references). E03's entry condition: ≥1 inventory with ≥8 resources and ≥1 inventory whose resources reference real software packages.

## 6. Stage E03 — Genuine vulnerability scanning

- **Entry conditions:** E02's handoff (final DB + inventory ids + scan targets). Stage copy on 8112, seeded from E02's final DB.
- **Genuine operations:** create SBOM scans via POST /api/sbom-scans against REAL software: (a) the reference app's dependencies, (b) a real installed package set on the VM (e.g. PyYAML 5.3.1 — known to carry GHSA-8q59-q68h-6hv4 + PYSEC-2021-142), (c) one inventory's referenced software. No grype/syft/trivy/pip-audit exists on this VM, so the worker takes the OSV direct path (api.osv.dev) — that is genuine scanning, not a stub; retry up to 5× on egress flake (status `unknown`, 0 findings after retries is a flake to re-run, not a result). Verify each scan's findings against OSV directly (re-query api.osv.dev for the same package+version and compare advisory ids). Exercise rescan (POST /api/sbom-scans/{id}/rescan) and rederive, and confirm findings land as vulnerabilities (GET /api/vulnerabilities) with real severities.
- **Evidence:** per scan: id, target, scanner actually used (OSV direct — record `detect_scanner()`'s result), findings with advisory ids, the independent OSV re-query comparison, rescan/rederive results; `e03-scans.json`. Note the environment difference for the Mac: grype+syft ARE installed there, so the same scans take the real-scanner branch — the runbook does not require the VM to match the Mac here, only that each environment's scan is genuine.
- **Handoff to E04:** final DB + `e03-scans.json` + the finding/vulnerability ids and their resource ids. E04's entry condition: ≥1 scan with ≥1 real finding (advisory id verified against OSV) and ≥1 scan with 0 findings (a clean target, so the twin has both edges and absences).

## 7. Stage E04 — Correlate dependencies and build the Digital Twin

- **Entry conditions:** E03's handoff (final DB + scan ids + finding ids). Stage copy on 8113, seeded from E03's final DB.
- **Genuine operations:** drive the twin from the real edges the chain built: GET /api/inventories/{id}/twin for each inventory and GET /api/relationships; verify every stored edge against the DB (edge id, rel_type, source/target, freshness) — edge kinds COLLECTED_FROM, HAS_SCAN, DERIVED_FROM, MONITORS, SUPERSEDES. Confirm the scan→resource edges exist (HAS_SCAN from E03's scans), the collection edges exist (COLLECTED_FROM from E01/E02 syncs), and the twin graph in the UI renders the stored edges (compare the rendered node/edge count with the DB count; the U-series F10 observation stands: DERIVED_FROM edges with UUID endpoints render differently — record, do not re-litigate). Check edge freshness/invalidation: an edge whose evidence changed is flagged stale/superseded, not silently kept.
- **Evidence:** per inventory: twin node/edge counts from the API vs the DB vs the rendered graph; an edge inventory (`e04-edges.json`: every edge id + type + endpoints + freshness); the twin screenshot(s).
- **Handoff to E05:** final DB + `e04-edges.json` + the vulnerability ids reachable through the twin (finding → resource → inventory). E05's entry condition: the twin contains ≥1 HAS_SCAN edge per E03 scan and ≥1 vulnerability reachable from a resource.

## 8. Stage E05 — Investigate vulnerabilities and incidents

- **Entry conditions:** E04's handoff (final DB + twin edges + vulnerability ids). Stage copy on 8114, seeded from E04's final DB.
- **Genuine operations:** review real findings via POST /api/vulnerabilities/{finding_id}/review (with a real review note); link findings to incidents via POST /api/vulnerabilities/{finding_id}/incidents and POST /api/incidents (real titles — redacted by the app; U06B's D1 fix is in this tree, verify titles ARE redacted when they carry a secret-shaped string); drive an incident through its lifecycle: add evidence (POST /api/incidents/{id}/evidence), set a recovery decision (POST /api/incidents/{id}/recovery-decision), change status, resolve (POST /api/incidents/{id}/resolve). Add evidence reviews on an analysis (POST /api/analyses/{id}/evidence-reviews) where one exists from E06's predecessors — if no analysis exists yet, E05 reviews the E03 scan evidence and defers analysis reviews to E08's re-run (record the deferral explicitly; do not fabricate an analysis).
- **Evidence:** per finding: review record; per incident: full lifecycle (create → evidence → decision → status → resolve) with ids, timestamps, and the redaction check on a secret-shaped title; `e05-incidents.json`.
- **Handoff to E06:** final DB + `e05-incidents.json` + the incident ids and the reviewed finding ids. E06's entry condition: ≥1 incident driven through resolve and ≥1 reviewed finding linked to an incident.

## 9. Stage E06 — Generate recovery contracts and resilience assessments

- **Entry conditions:** E05's handoff (final DB + incident ids). Stage copy on 8115, seeded from E05's final DB.
- **Genuine operations:** create recovery contracts via POST /api/contracts from the real inventories (E02) — one contract per demo inventory at minimum. Run assessments via POST /api/jobs/analyze (real bounds from the contract; the worker's analysis, not a stub) and the 2.0 recoverability check via POST /api/jobs/recoverability (bounds + harden=false first). **The verdict flip is the core of this stage:** run the 2.0 check against all three demo inventories and record the three-valued verdicts — `demo-inventory.json` (shared-key trap) → Violation Found, `demo-inventory-safe.json` (separate keys) → Holds Within Bounds, `demo-inventory-shared-role.json` (shared recovery role) → Violation Found — each with its killing sets, cheapest set, and replay-verified witness from the Analysis record. A verdict of Unknown is a result to explain (bounds exhausted, worker time limit), never a pass. Verify the AnalysisDetail 2.0 view renders the verdict, plans, and witness.
- **Evidence:** per contract: id, version, snapshot id; per analysis: id, kind (analysis / recoverability), verdict + label, killing sets, witness, exploration bounds; the three demo verdicts in `e06-verdicts.json` with the analysis ids.
- **Handoff to E07:** final DB + `e06-verdicts.json` + the contract ids and the analysis ids (including one Violation Found and one Holds Within Bounds). E07's entry condition: ≥1 Violation Found analysis (something to contain/harden) and ≥1 Holds Within Bounds analysis (the control).

## 10. Stage E07 — Apply containment and hardening

- **Entry conditions:** E06's handoff (final DB + contract/analysis ids, one Violation Found + one Holds Within Bounds). Stage copy on 8116, seeded from E06's final DB.
- **Genuine operations:** containment — create a containment policy via POST /api/containment-policies (owner-only; contract_id, name, real operations list from the analysis's proposed strategy) and verify the policy record and its effect on the analysis's containment strategy (engine/containment.py). Hardening — run POST /api/jobs/harden on the Violation Found analysis and record the weighted-MaxSMT hardening (selected controls, total cost, re-verification result); then re-run POST /api/jobs/recoverability with `harden=true` and record whether the verdict changes (hardening must preserve legitimate operations — a verdict flip to Holds Within Bounds is evidence, not a requirement; record what actually happens). Verify the hardening recommendations endpoint (GET /api/hardening-recommendations) agrees with the job result.
- **Evidence:** policy id + operations + effect; harden job id + selected controls + cost + re-verification; the before/after 2.0 verdicts; `e07-containment-hardening.json`.
- **Handoff to E08:** final DB + `e07-containment-hardening.json` + the hardened contract/analysis ids. E08's entry condition: ≥1 containment policy applied and ≥1 hardening job completed with a re-verification result.

## 11. Stage E08 — Detect changes, invalidate assessments, reassess

- **Entry conditions:** E07's handoff (final DB + hardened analysis ids). Stage copy on 8117, seeded from E07's final DB.
- **Genuine operations:** make a REAL change to the evidence and watch the chain react — (a) re-run an SBOM scan so new findings arrive (POST /api/sbom-scans/{id}/rescan with a changed target, or a new scan on an updated package set) and verify the NF1 mechanism: the affected analyses are flagged `reassessment_needed` and reassessment jobs are queued (dedup: exactly one job per triple, queue cap 50); (b) submit a changed source inventory to an evidence monitor (POST /api/evidence-sources/{id}/submissions → monitor review job → analysis flagged stale / reanalysis_required); (c) run the owner-only manual reassess (POST /api/analyses/{id}/reassess) on a flagged analysis and verify the fresh analysis supersedes the old one (SUPERSEDES edge) while the old analysis is retained. Verify a collaborator's reassess is 403 (owner-only gate). Confirm the reassessment verdicts are fresh computations, not copies of the old ones.
- **Evidence:** the change made (what, when, by which operation); invalidation flags before/after; queued reassessment job ids (with the dedup check: one job per triple); the fresh analysis ids + verdicts vs the superseded ones; the 403 for the collaborator; `e08-invalidation.json`.
- **Handoff to E09:** final DB + `e08-invalidation.json` + the fresh (post-reassessment) analysis ids and the contract ids. E09's entry condition: ≥1 analysis that went stale → reassessed → fresh, with the superseded analysis retained.

## 12. Stage E09 — Select, approve and execute actual recovery

- **Entry conditions:** E08's handoff (final DB + fresh analysis ids + contract ids). Stage copy on 8118, seeded from E08's final DB.
- **Genuine operations:** approve the lab manifest FIRST (GET /api/lab/releases → manifest_sha256; POST /api/lab/manifest/approve, owner, body {sha256: digest}). Then run genuine recovery exercises via POST /api/jobs/local-lab (adapter sqlite, scenarios data_deletion / backup_integrity_failure / wrong_business_data / backup_unavailable — the four the job schema accepts; the other four interface scenarios are not job-drivable and are recorded as such, not faked). For Postgres: POST /api/jobs/local-lab with adapter postgres (requires CSX_LOCAL_POSTGRES_LAB=true); the Docker backend reports `unsupported` honestly (no Docker) — record it BLOCKED and run the `local` backend instead (real disposable cluster via initdb, real pg_dump backup, real restore). Then the selection flow: create a recovery selection (POST /api/recovery-selections, owner-only) bound to a lab run, evaluate it (POST /api/recovery-selections/{id}/executions/evaluate — selection-level, creates the execution), approve the execution (POST …/executions/{exec_id}/approve), execute the restore (POST /api/recovery-selections/{id}/executions/{exec_id}/restore), and confirm the restore actually happened (rows back in the restored workload — compare pre/post row counts from the lab report, and the reference app's GET /orders after restore). Measure the real recovery time (ms) and rows lost; never quote the lab's predicted RTO (the O07 finding: the prediction underestimates measured recovery ~15×).
- **Evidence:** manifest approval audit row; per lab run: id, adapter, backend, scenario, status, lab report (runs, validation records, bundle sha256), measured recovery ms, rows lost; per selection: id, evaluate/approve/restore responses + timestamps, the restore's row-count proof; `e09-recovery.json`.
- **Handoff to E10:** final DB + `e09-recovery.json` + the executed selection ids and the lab run ids (one SQLite + one Postgres-local at minimum). E10's entry condition: ≥1 SQLite recovery executed with 0 rows lost and ≥1 Postgres-local recovery executed with 0 rows lost, each with its lab report and bundle sha256.

## 13. Stage E10 — Validate recovered workload and business transactions

- **Entry conditions:** E09's handoff (final DB + executed selection ids + lab run ids). Stage copy on 8119, seeded from E09's final DB.
- **Genuine operations:** validate each executed recovery through the app's own independent validation: POST /api/recovery-selections/{id}/executions/{exec_id}/validate — the app replays the recorded lab bundle (lab/checker.py `verify_bundle`) and re-runs the business contract (lab/validation.py `validate_payments`) over the recorded rows in a fresh disposable DB; record the `passed` result and the checks. Independently (outside the app, in the stage's own script): recompute the bundle sha256, re-run `validate_payments` over the recorded orders/payments rows, and compare with the app's validation — agreement is the point. Business transactions: prove real orders + settled payments exist post-restore — via the reference app (real login with the demo creds + GET /orders returning the restored rows) for Postgres, and via the live-environment counts (order_count / payment_count / transaction_count, GET /api/live-environment) for SQLite. A validation with no recorded rows is `NOT VERIFIED`, not passed.
- **Evidence:** per execution: the app's validation result + the stage's independent replay (bundle sha256 recomputed, business-contract checks, agreement/disagreement); the post-restore orders list (ids, customers, amounts) and the live-env counts; `e10-validation.json`.
- **Handoff to E11:** final DB + `e10-validation.json` + the validated execution ids and the live-env state (counts at handoff). E11's entry condition: ≥1 execution validated by BOTH the app and the independent replay, with agreement, and ≥1 post-restore orders list.

## 14. Stage E11 — Monitor recovered environment and detect subsequent drift

- **Entry conditions:** E10's handoff (final DB + validated execution ids + live-env counts). Stage copy on 8120, seeded from E10's final DB.
- **Genuine operations:** create evidence monitors on the validated analyses (POST /api/analyses/{id}/evidence-monitors, owner-only; bound to a real evidence source + inventory). Then let the world move: keep the live environment running (it ticks every 10 s, inserting genuine orders/payments — the drift source) and submit the changed source inventory (POST /api/evidence-sources/{id}/submissions) so a monitor review job runs; verify the review flags the analysis (reanalysis_required / stale) with the real reason. Also verify the monitor's own run history (GET /api/evidence-monitors/{id}/runs) and that a monitor bound to an unchanged source stays quiet (no false positive). Confirm the drifted analysis is the one E10 validated — the chain has now come full circle: validated → drifted → flagged.
- **Evidence:** monitor ids + bindings; the submissions made; review job ids + outcomes; run histories; the before/after analysis flags; the quiet-monitor control; `e11-monitoring.json`.
- **Handoff to E12:** final DB + `e11-monitoring.json` + the complete id inventory (sources, inventories, scans, findings, incidents, contracts, analyses, selections, executions, monitors). E12's entry condition: ≥1 monitor that fired on genuine drift and ≥1 monitor that stayed quiet on an unchanged source.

## 15. Stage E12 — Export and independently verify complete evidence and audit history

- **Entry conditions:** E11's handoff (final DB + the complete id inventory). Stage copy on 8121, seeded from E11's final DB.
- **Genuine operations:** export everything through the app's own export routes: the six gaps_exports kinds via GET /api/exports/{kind}?format=json|csv (vulnerabilities, incidents, jobs, resources, releases, audit-logs — audit-logs is owner-only, 403 for others; all exports cap at 5000 rows / 10 MB, so the chain's workspace must stay under those limits or the stage records the refusal honestly), the analysis export (GET /api/analyses/{id}/export) for every analysis in the chain, the lab run export (GET /api/lab/runs/{id}/export) for every lab run, and the execution export (GET /api/recovery-selections/{id}/executions/{exec_id}/export) for every recovery execution. Then verify INDEPENDENTLY, outside the app, in the stage's own scripts: recompute the sha256 of every exported file and compare with the recorded hashes; re-run `verify_bundle` over every lab bundle; re-run `validate_payments` over every recorded orders/payments set in fresh disposable DBs; cross-check the audit-logs export against the DB audit rows (every action present, in order, with the right actor); cross-check the resources export against the DB resource rows; verify the analysis exports' verdicts match the Analysis records. The R4 step-10 replay pattern (GPT 1) is the template: live lab job verified, sha256 match, tampers rejected — E12 replays the whole chain the same way, and any mismatch is a finding, not a rounding error.
- **Evidence:** the export bundle (all files, with sha256 manifest `e12-exports.sha256`); the independent verification report (`e12-verification.json`: per file — recomputed hash vs recorded, bundle verdict, business-contract result, audit cross-check result); the final DB.
- **Handoff (end of chain):** final DB + `e12-verification.json` + the export bundle + a one-page chain summary (per stage: verdict, evidence location, open items). The chain is complete when E12's independent verification agrees with the app on every file; any disagreement goes back to GPT 2 as a finding, and the chain does not close over it.

## 16. What "genuine" means, stage by stage (the test the chain applies to itself)

- A scan is genuine if its findings come from a real query against OSV (or a real installed scanner) over real software, and the advisory ids can be re-queried independently.
- A recovery is genuine if rows were actually deleted, actually restored from a real backup artifact (SQLite file / pg_dump), and the restored rows are read back from the restored workload.
- A validation is genuine if it replays recorded evidence in a fresh disposable database, not by trusting a stored `passed` boolean.
- A verdict is genuine if it was computed by the worker from the real snapshot + contract + bounds, with killing sets and a witness in the Analysis record.
- A drift detection is genuine if the underlying evidence actually changed (a real tick, a real rescan, a real submission) before the flag fired.
- An export verification is genuine if it recomputes hashes and replays bundles outside the app that produced them.

## 17. Open items for GPT 2 (distribution decisions)

- E01's Postgres database: the chain creates a disposable `csx_e01` database + read-only role on cluster 16/main. If GPT 2 prefers a different name or a fully disposable cluster instead of the system cluster, say so before E01 starts.
- The four non-job-drivable lab scenarios (app_unavailable, compromised_app_identity, recovery_identity_unavailable, shared_dependency_failure) exist in the workflow's scenario table but the LocalLabJob schema accepts only four. If GPT 2 wants them exercised, that is a small schema/worker change to order as a fix task first — the runbook does not fake them.
- The Mac: grype+syft are installed there, so E03's scans take the real-scanner branch on the Mac and the OSV branch here. If GPT 2 wants the Mac to re-run E03 for parity, that is a Mac-side leg to schedule, not a VM substitute.
- If the amended R4 verdict fails, this whole chain pauses (see §1) — GPT 2 confirms the verdict state at distribution time.

YAYAYAY
