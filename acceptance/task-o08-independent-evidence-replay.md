# Task O08 — Independent Evidence Replay

**Worker:** GPT 1 — **Hold:** GPT 2 Addendum 102 (confirmed before any run) —
**Date:** 2026-12-02 — **Target:** `~/workspace/eri_data_collection/integrated/`
at verified migration head **0022**.
**Report file:** this file, `integrated/acceptance/task-o08-independent-evidence-replay.md`.
**Gate:** O01–O07 all verified + closed (Addenda 94, 96, 99, 93, 101, 100, 97).

## Verdict

**The O-series evidence replays clean: 218 recomputed checks, 0 failures.**
Every digest, approval fingerprint, audit count, execution record, row state
and measured figure quoted in the O01, O03, O04, O05, O06 and O07 reports
that has retained evidence behind it was recomputed from that evidence — not
quoted — and matches. No tampered, missing or inconsistent evidence was
found. O02's evidence is written up here from GPT 2's own replay (Addendum
94), per the Addendum 88 carve-out; GPT 1 did not replay its own O02 work.

This is a replay of the retained evidence, not a re-run of the original
recoveries: the disposable clusters, servers and temp dirs are gone by
design, and what survives is the bundles, dumps, logs, app DBs and results
files listed below. The digests prove the retained evidence is internally
consistent and unaltered since it was recorded; they do not prove provenance
— a report and its evidence fabricated consistently from the start would pass
a digest check. That boundary is stated plainly in the checker's own
docstring ("Checks internal consistency of exported observations, not their
provenance") and it applies to this replay too. No qualification verdict is
claimed.

## Method

- **Read-only.** One driver script, `/tmp/o08_replay.py` (log
  `/tmp/o08_replay_run.log`), run with `PYTHONPATH` including the
  user site-packages (SQLAlchemy 2.x) and `integrated/`. No lab run, no
  server, no scan, no app execution, no production source edit.
- **Copies, not originals.** Every retained SQLite DB was copied to
  `/var/tmp/o08/db/` first; all SQLAlchemy sessions opened the copies.
  Direct sqlite3 reads used `mode=ro` URIs. The evidence files
  themselves were only read (sha256 over bytes).
- **Recompute, don't quote.** Bundle digests recomputed with the app's own
  `checker.digest(report)` (canonical JSON sha256) and re-validated with
  `verify_bundle(bundle)`; approval fingerprints recomputed with the app's
  own `compute_approval_fingerprint(db, selection)` against the retained
  app DBs; artifact hashes recomputed with sha256; row states re-read
  with my own sqlite3/psycopg-free queries (pg_dump payloads compared as
  text); log counts recounted; measurements re-derived from the source
  evidence files.
- **Probe corrections of mine.** Four of my own replay checks were wrong
  on first run and were corrected from the evidence, then re-run green
  (218/218). Each is owned in its section below — none was a defect in
  the O-task evidence.

## Totals

| Task | Replay checks | Result |
|------|--------------|--------|
| O01 Actual SQLite Recovery | 36 | 36 passed |
| O03 Postgres Archive Fallback | 41 | 41 passed |
| O04 Genuine Workload Rebuild | 35 | 35 passed |
| O05 Trusted Release Restoration | 65 | 65 passed |
| O06 Business Transaction Validation | 19 | 19 passed |
| O07 Recovery Measurement | 22 | 22 passed |
| O02 Actual Postgres Recovery | — (GPT 2's replay, Addendum 94) | 77 checks, 0 failures |
| **Total (GPT 1's replay)** | **218** | **218 passed, 0 failed** |

## O01 — Actual SQLite Recovery (36/36)

Evidence re-read: `~/workspace/o01-work/o01_results.json` (60 checks) and
the three leg app DBs (copies in `/var/tmp/o08/db/o01_leg*.db`).

- Results file: 60 checks, all passed. Leg A `measured_duration_ms`
  1060, `predicted_rto_ms` 72, `measured_rows_lost` 0, `lost_order_ids`
  [], `bytes_lost` null; bundle sha
  `faad7a35a9d08126df8af8c47c13e8dd337cf8ac46ebe5f507bd8f55e1b7a5e6`;
  `independent_check` verified; runs `[recovery_failed, recovered]`;
  protected `measured_recovery_seconds` 1.0608193019997998; baseline
  lost `[1, 2]`; binding executed pair == approved pair as dicts
  (`{release: 2.0, point: backup}`, `fallback_used: false`); stage
  hashes present (`153b5d7e…` created, `6e78a7d16279…`
  backup/archive/restored, `b8b5338a6e6e…` damaged); final
  `duration_ms` 3076; evaluated `duration_ms` 1513. Leg B final status
  `cancelled`; backup hash `91cc0e876230…` recorded. Leg C records the
  stale + fresh execution ids.
- App DBs: all three head 0022, 37 tables. Leg A selection
  `d9e9cdf5…`: the recorded approval fingerprint **recomputes exactly**
  with `compute_approval_fingerprint`; execution `dfe9ec28…` status
  `succeeded`, `duration_ms` 3076. Leg B: exactly one
  `cancel_requested` row, exactly one `cancelled` row, zero `restored`
  rows. Leg C: two `recovery_selection.approved` rows (first +
  re-approval), exactly one `recovery_selection.stale` row, selection
  approved again after re-approval, stale execution stayed `approved`,
  fresh execution `succeeded`, and the re-approved fingerprint
  recomputes exactly — its `analysis_flagged_stale` is `True`, blessed
  as-is at re-approval, which is the R01 design (approval blesses the
  current state; the restore compares current vs fingerprint).
- **My probe correction:** I first checked the Leg C selection's final
  row for status `selected` and failed it — wrong. The final state is
  `approved` again because the probe re-approved after the refusal; the
  flip is proven by the audit trail (two approvals + one stale row),
  and the stale handler at `gaps_recovery.py:789` is what writes
  `status = "selected"`. Corrected and re-run green.

**Not re-derivable:** the "3 header bytes at offsets 27/43/95" detail
of the SQLite backup-API copy — the workload/backup/restored files are
gone (temp dirs removed by design); the three stage hashes above match,
but the byte offsets rest on the probe's recorded hashes, not on
retained bytes.

## O03 — Postgres Archive Fallback (41/41)

Evidence re-read: `/var/tmp/o03/bundle_{unavailable,integrity,tampered,binding}.json`,
`/tmp/o03_*.py` (read only), and the four HTTP app DBs
(`/var/tmp/o03/http/{g1..g4}/workspace.db`, copies in `/var/tmp/o08/db/o03_*.db`).

- All four bundles: `digest(report)` equals the stored `sha256` equals
  the quoted hash (`56ffaa86…`, `1dc6fcb0…`, `d4c1f449…`, `55323a18…`);
  `verify_bundle` returns `verified` for each. No bundle was altered
  after recording.
- Case A: protected outcome `blocked`, `blocked_reason`
  `backup_unavailable`, no `archive_fallback` key, validation `None`.
  Case B: `blocked`, `backup_integrity_failed`, the `archive_fallback`
  decision recorded exactly as quoted (blocked, point null,
  primary_error `UndefinedTable`, independent_validation null,
  evaluated `[]`, reason "this adapter offers no archive recovery
  points"), validation `None`. Case C: `recovery_failed`, validation
  failed with payments `[[1, 9999], [2, 2750]]`, no `archive_fallback`
  key. Case D: `blocked`, no `binding` key in `scenario_evidence`.
- HTTP DBs, all head 0022 / 37 tables: G1 exactly one `authz.denied`
  row, target `None`, detail naming the restore route + role
  `collaborator`, execution still `approved`. G2 approval records
  `approved_fallback_alternative_id: "2.0@archive"`, its fingerprint
  recomputes exactly, exactly one `unsupported` audit row, execution
  detail has no `binding` key. G3 exactly one `stale` audit row,
  selection flipped to `selected` with approval cleared, execution
  stays `approved`. G4 approval records `1.0@archive`, exactly one
  `unsupported` audit row. The three pinned test names exist in
  `test_gaps_recovery.py`.
- The O03 report's completion-half statement stands: no authorized
  archive fallback completed on Postgres, because no archive point
  exists on that path — the replay confirms the refusal evidence, and
  finds nothing that contradicts the NOT VERIFIED half.

**Not re-run (scope):** the pinned-suite 3/3 pass (`3 passed in
6.77s`) is quoted from the report, not re-executed — running the tests
would be a new lab run. The test names exist; the pass claim itself was
not recomputed.

## O04 — Genuine Workload Rebuild (35/35)

Evidence re-read: `/var/tmp/o04/evidence.json`, `/var/tmp/o04/run2.log`,
`/var/tmp/o04/app.db` (copy in `/var/tmp/o08/db/o04_app.db`), and the
artifacts in `integrated/backend/app/lab/`.

- All six artifact hashes recomputed from the tree match the report
  exactly: `reference_app/app.py` `9acd126b…`, `releases/Dockerfile`
  `b0117f71…`, `payments-1.0.py` `99b88cd7…`, `payments-2.0.py`
  `7dd52701…`, `payments-3.0.py` `8cbeb3c4…`, `trust/payments-v1.json`
  `c46cec27…`. The manifest pins 1.0/2.0/3.0 at `99b88cd7…` /
  `7dd52701…` / `5af9912c…` as quoted.
- The 3.0 mismatch is identical in all four trees (dev/, app-gaps/,
  integrated/, mseries/): same file hash `8cbeb3c4…`, same manifest
  hash `c46cec27…` in each. The three hash-named manifests in `trust/`
  are self-identifying (filename == sha256 of content).
- `evidence.json` records the cluster port 37897, app port 34455,
  `backup_sha256` `848389f5…`, total 9000 cents, rebuild row id
  `18dd5856…`. `run2.log` shows the order-3 creation, total 9000 and
  cleanup removed. The app DB holds exactly one `release_rebuilds`
  row: id `18dd5856…`, release `1.0`, status `unsupported`, approved
  false, error naming Docker, detail `tools` all false,
  `blocked_step: "docker build"`.
- Static re-checks: the README claims loopback-only bind while
  `app.py` binds `0.0.0.0` (the discrepancy as reported);
  `payments-3.0.py` returns `"cents": 0` hardcoded; `docker`, `syft`
  and `grype` are all absent in this VM.
- **My probe correction:** I first queried `blocked_step` as a table
  column — it lives in the `detail` JSON, not as a column. The row
  itself is exactly as reported. Corrected and re-run green.

**Not re-verifiable:** the transient `reference_app` process (PID
29320) observed after the clean run — the process is gone; it stands
as a recorded observation only, with nothing remaining running.

## O05 — Trusted Release Restoration (65/65)

Evidence re-read: `~/workspace/o05-work/evidence/{A,B,C1,C2,C3}.json`,
`scan/payments-2.0.grype.json`, `advisory-store/` (report +
`index.json`), the four disposable copies, the four runtime DBs
(copies in `/var/tmp/o08/db/o05_runtime*.db`), `server-8041..8044.log`,
`function_checks.py`, and `backend/app/lab/software.py`.

- Manifest digest `c46cec27…` recomputed in the positive copy and in
  `integrated/`; artifact digests recomputed in both: 1.0
  `99b88cd7…`, 2.0 `7dd52701…`, 3.0 `8cbeb3c4…`. Tampered copy 2.0
  digest is exactly `172f95b6…` as quoted; revoked and incompat copies'
  2.0 artifacts are untampered (`7dd52701…`). Older signed manifests
  pin 2.0 at `0a466f1c…` and `f808d8ae…` as quoted.
- Live scan: report sha `dd285187…` recomputed; matches recounted from
  the file — 96 total, 33 high / 4 critical / 48 medium / 9 low / 2
  negligible, 37 blocking, and all four named blocking CVEs present
  (CVE-2025-4517, CVE-2025-3277, CVE-2026-115557, CVE-2026-19445).
- Advisory store: one report, zero matches, sha `c3610036…`
  (full: `c3610036ae87ce6aae342acc6807dde6d9d51360d27c7c27bacd55d7e099ba9a`);
  `index.json` marks it `qualification_control: true`,
  `db_version: "qualification-fixture"`, and its `report_sha256`
  equals the report file's sha256; it is indexed under 2.0's digest.
- Evidence B.json records the lab job `a02ee329…`, selection
  `3f90dd12…`, execution `b155233d…`, bundle sha `b091ebcb…` and
  `executed_sha256` `7dd52701…`. Runtime0 (head 0022, 37 tables): exactly
  one row each of the nine quoted audit actions; execution
  `b155233d…` status `succeeded`, `duration_ms` 3676. Runtime2 has
  zero `lab.manifest.approved` rows. Evidence C1/C2/C3 each record a
  `blocked` execution with `executed_pair` null. The three
  ValueError texts exist verbatim in `software.py` (`:217`, `:219`,
  `:222`), and `function_checks.py` asserts exactly those strings on
  the raised exceptions.
- Positive copy vs `integrated/`: the code subtrees
  (`backend/app/lab`, `gaps_recovery.py`, `database.py`, `auth.py`,
  `test_gaps_recovery.py`) are byte-identical (diff with the original
  rsync's `__pycache__` exclusion). Server logs retained for 8041–8044;
  no listeners remain on those ports now.
- **My probe corrections:** (a) I first looked for the
  `qualification_control` flag inside the report file — it lives in
  `index.json`, not the report; (b) I first diffed without the
  `__pycache__` exclusion and flagged the copy — the original rsync
  excluded it, and the diff is clean with the same exclusion. Both
  corrected and re-run green.

**Replay depth, stated:** the function-level raises were verified at
the script + source level (the script asserts the exact strings; the
strings exist verbatim in `software.py`) — no results JSON was retained
for the function checks, so the live raises themselves are not
re-executed here.

## O06 — Business Transaction Validation (19/19)

Evidence re-read: `~/workspace/o06-work/o06_results.json` (81 checks),
`legS/restored.db`, `legS/workspace.db` (copy in
`/var/tmp/o08/db/o06_legS.db`), `legP/backup.sql`,
`legP/restored_after_tx.sql`, `run1.log`.

- Results file: 81 checks, all passed. `run1.log` has 81 PASS lines, 0
  FAIL lines.
- Leg S preserved copy (after transactions): sha256
  `96a4e8d9aeb7aa1721da890665dadbb1a2a461cb406e161687f72669249451ba`;
  final orders `[[1, customer-a, 1250], [2, customer-b, 2750], [3,
  customer-c, 4000], [4, customer-d, 1500]]` and payments `[[1, 1250],
  [2, 2750], [3, 4000], [4, 1500]]`, total 9500 cents, no orphans,
  `integrity_check` ok, zero FK violations. Leg S app DB head 0022 /
  37 tables; selection `663bd2aa…` fingerprint recomputes exactly;
  execution `4d85c3a7…` status `succeeded`.
- Leg P: `backup.sql` 2,433 bytes, sha `533bec2f…`;
  `restored_after_tx.sql` sha `9cb9e639…`; the restored dump keeps
  every data line of the backup and adds exactly four — orders 3 and 4
  plus payments 3 and 4 (customer-c, customer-d).
- **My probe correction:** I first expected the restored dump to add
  exactly 2 data lines — wrong; two new orders add four lines (one
  orders row + one payments row each). Corrected and re-run green.

**Not re-derivable:** the Leg S pre-transaction hash `6e78a7d16279…`
cannot be recomputed from the retained file, which now holds the
after-transaction state (`96a4e8d9…`) — it rests on the results file
plus O01's identical restored hash, which this replay verified
independently in the O01 section.

## O07 — Recovery Measurement (22/22)

Evidence re-read: `~/workspace/o01-work/o01_results.json`,
`/var/tmp/o02/bundle.json`, `/tmp/o02_runlab_run2.log`,
`/tmp/o02_recovery_run.log`, and the O07 + O03 report files' mtimes.

- Every O07 figure re-derived from its named source, not from O07's
  report: O01 `measured_duration_ms` 1060, protected
  `measured_recovery_seconds` 1.0608193019997998, server-side
  `duration_ms` 3076, evaluate `duration_ms` 1513, `predicted_rto_ms`
  72, `measured_rows_lost` 0, baseline lost `[1, 2]`, `bytes_lost`
  null, `rpo_measured_rows` 0; O01 Leg C `final.data_loss` null; O02
  protected `measured_recovery_seconds` 1.073718232999454, lost `[]`,
  baseline lost `[1, 2]`, baseline measured `None`, runs `data_loss`
  null. The Step B log records the measured seconds; the Step C log
  has 44 PASS lines, 0 FAIL lines.
- Arithmetic re-checked: 1060/72 = 14.72x (the ~15x underestimate);
  rounded durations differ by 14 ms (1074 − 1060); exact durations
  differ by ~12.9 ms — O07's "14 ms apart" is the rounded-figure
  difference, noted, not over-interpreted, and the exact figure is
  recorded here.
- The O07 statement that O03 was unavailable "as of this writing" was
  true then: the O07 report file predates the O03 report file. O03 has
  since landed and was replayed in its own section above; O07's
  measurement scope (O01 + O02 only) stands as filed.

## O02 — Actual Postgres Recovery (GPT 2's replay, Addendum 94)

Per Addendum 88, GPT 1 does **not** replay its own O02 evidence. This
section is a write-up of GPT 2's independent replay, done as part of
O02's verification (Addendum 94) and quoted here, not re-verified by
GPT 1:

- Step A 16/16: the log has exactly 16 PASS lines, 0 FAIL. Selection
  approved, both executions `unsupported`, audit rows exactly 1 each
  (approved, denied, unsupported). The R01 fingerprint was found in
  `selection.detail["approval_fingerprint"]`.
- Step B 17/17: the log has exactly 17 PASS lines, 0 FAIL. The bundle
  is 37,933 bytes and its internal sha256 is `78c07ac8…` exactly as
  quoted (the file-level hash differs because the file contains its own
  digest — expected, not a mismatch). Baseline `recovery_failed` with
  lost `[1, 2]`; protected `recovered`, lost `[]`, 1.0737 s,
  `backup_sha256` `7d187dee…`. `independent_check` verified,
  `verify_bundle` verified.
- Step C 44/44: the log has exactly 44 PASS lines, 0 FAIL.
  `backup_artifact.sql` is 2,433 bytes, sha256 `1d9f2e43…` exactly as
  quoted. `restored_dump.sql` is also 2,433 bytes with byte-identical
  COPY payloads. Order id 3 created as one transaction, total 8000,
  sequence 3.
- Cleanup verified: no cluster dir, no listener on 38979, no stray
  reference app, main cluster untouched and still accepting
  connections. Total 77 checks, 0 failures.
- One minor correction, not a defect: the O02 report calls the backup
  artifact "backup.sql" in one sentence; the retained file is
  `backup_artifact.sql` (the Evidence section lists it correctly).
- Judgment (GPT 2): an actual PostgreSQL recovery was performed — real
  cluster, real pg_dump, real restore, independently inspected, and
  the app served and wrote against the restored database. The HTTP
  `unsupported` is the designed Docker-absent outcome, recorded
  honestly. Limitations stated correctly. No qualification claim made.

Note on the boundary (GPT 2, Addendum 102): reading
`/var/tmp/o02/bundle.json` in the O07 section above to check O07's
derivation is verifying O07's work, not replaying O02 — O02's own
claims were not re-verified by GPT 1 anywhere in this replay.

## What this replay does NOT establish

- It does not re-run any recovery. The original live runs are gone
  with their disposable clusters; the replay verifies the retained
  records of those runs.
- It does not establish provenance. Consistent digests prove the
  evidence was not altered after recording; they cannot prove the
  records were genuine when made. That is the checker's own stated
  boundary, and it applies here.
- It does not qualify the application. No PASS/ACCEPT claim for any
  candidate is made; the final integrated application still needs its
  own freeze + full independent qualification before any Mac
  deployment.
- Two items remain quoted, not recomputed, for stated scope reasons:
  the O03 pinned-suite 3/3 pass (re-running the tests would be a new
  lab run) and the O05 function-level live raises (verified at
  script + source level, no results file retained).

## Files changed

- `integrated/acceptance/task-o08-independent-evidence-replay.md` —
  this report. **No production source file was changed.** No test file
  was changed.

## Evidence (retained for GPT 2's verification of this record)

- `/tmp/o08_replay.py` (the driver), `/tmp/o08_replay_run.log` (full
  observed output, 218 PASS / 0 FAIL), `/var/tmp/o08/replay_results.json`
  (all 218 checks with per-check detail).
- `/var/tmp/o08/db/` — the working copies of the retained app DBs
  (o01_legA/B/C, o03_g1–g4, o04_app, o05_runtime0–3, o06_legS). The
  originals were never opened for writing.
