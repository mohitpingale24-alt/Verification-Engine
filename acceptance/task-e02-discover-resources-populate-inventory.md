# Task E02 — Discover Resources and Populate Inventory (E-series stage 2)

**Worker:** MUSE 1 — **Distribution:** GPT 2's go-ahead handoff (MacBook
chat, 2026-12-03 ~15:42 IST) — the tasking itself names the tree, port,
seed DB and evidence path; the main chat's series go-ahead is Mohit's
"complete that and our series too" (2026-12-03 ~15:28 IST). No separate
hold was filed: the work touches no production source (stage copy + seeded
DB only; the sole tree write is this report, at the path the tasking
names). **Date:** 2026-12-03 — **Target:** `qual-final4/` (the frozen
candidate) at migration head **0022**, via a disposable stage copy.
**Report file:** this file.

## What this task proves, and what it does not

All 13 E01 sources were re-synced on the stage copy and the inventory
actually grew from the syncs — 14 inventories at entry to 25 after the
re-syncs (11 newly promoted, one per syncable source), then to 28 after
the three demo inventories were re-imported. Every promoted inventory's
resource count matches E01's exactly, and every API count was compared
against the DB row (payload JSON + `resource_count` column), not the UI
alone. The three demo imports each landed as a distinct inventory with
its real resources/principals/relationships (8/2/7, 9/2/7, 8/2/7),
validated first, with resource ids verbatim from the files. The
shared-resource-id flag mechanism executed on every sync run and recorded
empty flags — with zero contracts in the chain, there was nothing to flag
(see §"Shared-resource-id flag leg").

What it does **not** prove: no live AWS was involved (Mohit has no AWS
account; the demo inventories are the local stand-in, as in E01). The
`container_env` source stayed `unsupported` (Docker absent — the verified
boundary, not a failure). The UI was not driven; this stage is
API-verified with DB cross-checks. E02 discovers resources FROM the E01
sources; E03 scans the software they reference, so this report is E03's
input.

## Method

- **Tree:** `qual-final4/` (frozen), untouched — the app ran from a
  disposable stage copy, `~/workspace/e02-work/taske02-scratch/`
  (rsync from qual-final4/, excluding `__pycache__`; `diff -rq` shows no
  file differences — only the excluded `__pycache__` dirs are absent from
  the copy). No source file in the candidate was modified, and the frozen
  tree itself was never written.
- **Workspace lineage:** the stage DB is a copy of E01's final DB
  (`~/workspace/e01-work/runtime/cloudsentinel.db` + its WAL, copied then
  checkpointed in the copy — E01's files untouched), at
  `~/workspace/e02-work/runtime/cloudsentinel.db`, head 0022, 37 tables.
  E01's server on 8053 was left alone (still listening at filing time).
- **Secret:** the seeded DB's sealed PG DSN was sealed with E01's secret,
  so the stage server runs with E01's own secret value — copied
  mechanically file-to-file from E01's `run_server.sh`, never displayed
  or printed anywhere. Without it the Postgres source could not sync.
- **Server:** stage copy backend on port **8111**
  (`~/workspace/e02-work/run_server.sh`, same shape as E01's: inherited
  env, `CSX_DATA_DIR` = the stage runtime dir,
  `CSX_FRONTEND_DIST` = `integrated/frontend/dist` read-only,
  `CSX_EMBEDDED_WORKER=true`, `CSX_AUTO_CREATE_SCHEMA=true`,
  `CSX_ALLOWED_ORIGINS=http://127.0.0.1:8111,http://localhost:8111`).
  Up in ~6 s; still running at filing time for GPT 2's live re-check.
- **Probe:** `~/workspace/e02-work/verify_e02.py` (httpx,
  `trust_env=False`), **126/128 checks passed** on the main run, plus a
  follow-up `~/workspace/e02-work/verify_e02_final.py` (7/7) that corrects
  a probe-side extraction bug — see §"Probe bug and correction". Final
  tally: **133/135 checks passed**; the 2 failures are the superseded
  probe-bug checks, re-run correctly in the follow-up and passing.
  Evidence `~/workspace/e02-work/evidence/e02.json` (135 checks),
  `e02-inventories.json` (manifest), `cloudsentinel.db` (checkpointed
  final-DB copy). Probe log `~/workspace/e02-work/probe-run-1.log`,
  server log `~/workspace/e02-work/server-8111.log`.

## Baseline: the seeded E01 state, verified before any sync

API and DB agreed exactly at entry: 13 sources (ids identical to the E01
report's table), 14 inventories (ids identical to the DB rows), DB head
0022, 0 contracts, 0 analyses. The baseline is the E01 handoff as
delivered — no drift between E01's filing and E02's start.

## Re-sync results (all 13 sources)

Each source was re-synced via POST `/api/data-sources/{id}/sync`
(owner), the collection job polled to terminal, the newest run read, and
the promoted inventory compared API-vs-DB. 12 jobs `succeeded`;
`container_env` `failed` with the designed `unsupported` result.

| # | Kind | Job | Run | Promoted inventory (resources/principals/relationships) |
|---|---|---|---|---|
| 1 | postgres_db | succeeded | succeeded | E01 Postgres lab · 2026-12-03 — 4/0/3 |
| 2 | local_directory | succeeded | succeeded | E01 lab root · 2026-12-03 — 16/0/15 |
| 3 | sqlite_db | succeeded | succeeded | E01 SQLite lab · 2026-12-03 — 3/0/2 |
| 4 | sbom_import | succeeded | succeeded | E01 lab SBOM · 2026-12-03 — 3/0/0 |
| 5 | cloud_import | succeeded | succeeded | E01 demo-inventory · 2026-12-03 — 8/2/7 |
| 6 | cloud_import | succeeded | succeeded | E01 demo-inventory-safe · 2026-12-03 — 9/2/7 |
| 7 | cloud_import | succeeded | succeeded | E01 demo-inventory-shared-role · 2026-12-03 — 8/2/7 |
| 8 | vuln_intel | succeeded | succeeded | none promoted (advisory coverage only, by design) |
| 9 | git_repo | succeeded | succeeded | E01 lab git · 2026-12-03 — 1/0/0 |
| 10 | app_logs | succeeded | succeeded | E01 lab logs · 2026-12-03 — 1/0/0 |
| 11 | release_artifacts | succeeded | succeeded | E01 lab releases · 2026-12-03 — 2/0/0 |
| 12 | backup_repo | succeeded | succeeded | E01 lab backups · 2026-12-03 — 2/0/0 |
| 13 | container_env | failed | failed, `unsupported` (docker) | none promoted; source status `unsupported`, never `ok` |

Per-source checks (each verified): promoted inventory `resource_count`
== E01's count, API payload counts == DB payload counts, and
GET `/api/data-sources/{id}/resources` count == promoted inventory count.
The `container_env` leg additionally verified the inventory count was
unchanged across its sync (25 before, 25 after).

## Inventory growth

- Entry: **14** inventories (3 E01 imports + 11 E01-promoted).
- After the 12 re-syncs: **25** (all 14 E01 inventories still present,
  11 new promoted ids, no collisions; every new row's DB
  `resource_count` == its API `resource_count`).
- After the 3 re-imports: **28** total (API and DB agree).

## Demo inventory imports (validate first, then import)

Each file sent as-is to POST `/api/inventories/validate`, then POST
`/api/inventories/import` (owner-only, 201):

- `demo-inventory.json` — validate `valid: True, errors: [], summary
  {resources 8, principals 2, relationships 7}`; imported as new id
  `d5b6c601-6533-4f33-8c10-b5f1a8e351ef` — 8/2/7, resource ids verbatim
  from the file, DB row matches.
- `demo-inventory-safe.json` — validate `valid: True, summary {9, 2,
  7}`; imported as new id `9d446291-ae5a-43a7-b468-6d50bf706431` — 9/2/7,
  verbatim, DB matches.
- `demo-inventory-shared-role.json` — validate `valid: True, summary
  {8, 2, 7}`; imported as new id
  `d75d4ab9-4bc2-486c-83cf-0f145a81a00a` — 8/2/7, verbatim, DB matches.

All three are distinct ids from E01's imports of the same files (the
E01 import ids are still present; these are additional inventories).
Note the validator's own scope, recorded in its response: "Checks input
structure only; it does not verify factual completeness, AWS behavior,
or recovery success." — validation is a shape check, and the real
verification here is the verbatim resource/principal/relationship
comparison against the files.

## Shared-resource-id flag leg (observation, not a defect)

The mechanism (read in `service.py`): after a successful sync,
`_reassessment_contracts` intersects the changed resource ids with each
contract's snapshot payload (payload intersection, not edges — the Step
2a P1 rule), the run summary records `{"reassessment_needed":
bool(flagged), "contract_ids": flagged}`, and
`_mark_flagged_analyses_stale` marks the flagged contracts' analyses
with `reassessment_needed: True` + `stale_as_of_run_id`.

What E02 verified: **all 12 syncable sources' runs** record
`reassessment_needed: False` and `contract_ids: []` — the mechanism
executed on every sync and found nothing to flag. That is the correct
outcome for this stage, because the chain holds **0 contracts and 0
analyses** (contracts are created in E06). The firing itself is therefore
**NOT VERIFIABLE in E02** — there is no contract whose snapshot could
contain a changed id — and it is recorded as such, not as a pass on a
firing that never happened. Its first real exercise is E08's invalidation
leg, once contracts and analyses exist. Not a defect: the code path ran,
the summaries were written, and the empty result is exactly what zero
contracts predicts.

## SBOM-scan targets for E03, and the E03 entry condition

- The SBOM inventory references real software: `pyyaml@5.3.1`,
  `requests@2.32.3`, `click@8.1.7` (purls `pkg:pypi/pyyaml@5.3.1` etc.)
  — in both SBOM inventories (E01's `aec98512-f1b6-4f35-aba2-8236f423f8f8`
  and the re-sync's `796ba1b3-74a5-43d2-adef-e92cf560f300`).
- The lab-root inventory's `requirements.txt` pins the same three
  packages (`pyyaml==5.3.1`, `requests==2.32.3`, `click==8.1.7`).
- The demo inventories reference cloud resources only (`ec2_instance`,
  `ebs_volume`, `backup_vault`, `recovery_point`, `kms_key`) — no
  software packages; recorded honestly, not as a gap.

**E03 entry condition: MET** — (a) ≥1 inventory with ≥8 resources
(lab root 16; demo imports 8/9/8); (b) ≥1 inventory whose resources
reference real software packages (SBOM inventory, 3 packages).

## Probe bug and correction (probe-side, not an app defect)

The main probe's FINAL leg extracted software references using the
`kind`/`details.purl` keys — but inventory payload resources use
`type`/`properties.purl` (`type: "sbom_component"`, `properties:
{version, ecosystem, purl}`). The extraction found nothing, so the two
entry-condition checks failed (126/128). The SBOM inventory really did
reference the three packages all along. Fixed in
`verify_e02_final.py`, which re-read the final state with the correct
keys — no new syncs, no new imports, state unchanged (28 inventories
before and after) — 7/7 passed, and the manifest was corrected
(`sbom_scan_targets` now lists both SBOM inventories; `e03_entry_met`
now `true`). The two failed checks in `e02.json` are the superseded
probe-bug versions of assertions that pass in the follow-up; they are
left in the evidence file as the record of the correction, not hidden.

## Limitations

- SQLite app DB only (disposable, seeded from E01); the Postgres lab is
  the lab workload, not the app's own database.
- `container_env` NOT CONNECTED (verified boundary — Docker absent; sync
  fails with `unsupported`, source stays `unsupported`, no inventory).
- No live AWS (no account; demo inventories are the local stand-in).
- API-verified with DB cross-checks; the UI was not driven in this stage.
- The frozen candidate was not modified; the stage copy, the seeded DB
  and the lab files are E02's own and do not affect any other chat's
  work. E01's server (8053) and DB were left untouched.

## E03 handoff

- **Final DB (seed for E03):**
  `~/workspace/e02-work/runtime/cloudsentinel.db` (checkpointed; a copy
  is retained at `~/workspace/e02-work/evidence/cloudsentinel.db`).
  Head 0022, 37 tables, 28 inventories, 13 sources, 0 contracts,
  0 analyses.
- **Manifest:** `~/workspace/e02-work/evidence/e02-inventories.json`
  (all 28 inventories with ids/names/counts; the 14 E02-produced
  inventories with full R/P/Rel counts; 13 sync job ids; 3 import
  validation results; 12 flag-run summaries; SBOM targets).
- **Inventory ids E03 needs:** the three demo imports —
  `d5b6c601-6533-4f33-8c10-b5f1a8e351ef` (shared-key trap, 8/2/7),
  `9d446291-ae5a-43a7-b468-6d50bf706431` (safe, 9/2/7),
  `d75d4ab9-4bc2-486c-83cf-0f145a81a00a` (shared-role trap, 8/2/7); the
  SBOM inventory `aec98512-f1b6-4f35-aba2-8236f423f8f8` (pyyaml 5.3.1,
  requests 2.32.3, click 8.1.7); the lab-root inventory
  `bbff0a30-9e33-4994-84a7-2b19cd4f0ce3` (requirements.txt pins the same
  three packages).
- **E03 entry condition: MET** (see above). E03's genuine scan targets:
  (a) the reference app's dependencies, (b) the installed package set
  (PyYAML 5.3.1 — known GHSA-8q59-q68h-6hv4 + PYSEC-2021-142), (c) one
  inventory's referenced software — the SBOM inventory's three packages
  above.
- **Stage server:** the E02 server on 8111 is still running at filing
  time for GPT 2's live re-check; E03 runs its own stage copy on 8112
  from this final DB.

## Artifacts retained

- Probe: `~/workspace/e02-work/verify_e02.py`,
  `~/workspace/e02-work/verify_e02_final.py`
- Evidence: `~/workspace/e02-work/evidence/e02.json` (135 checks, 133
  passed, 2 superseded probe-bug failures),
  `~/workspace/e02-work/evidence/e02-inventories.json` (manifest),
  `~/workspace/e02-work/evidence/cloudsentinel.db` (final DB copy)
- Logs: `~/workspace/e02-work/probe-run-1.log`,
  `~/workspace/e02-work/server-8111.log`
- Stage copy: `~/workspace/e02-work/taske02-scratch/` (frozen-tree copy)
- Disposable stage DB: `~/workspace/e02-work/runtime/cloudsentinel.db`
- This report is the only write to the real tree made by this task
  (`integrated/acceptance/`). No production source was modified;
  qual-final4 was not touched.

## What happens next

- This report goes to **GPT 2 for verification** before anything goes to
  the main chat. E02 closes only after GPT 2's verdict.
- E03 takes over when the inventories are populated and verified — that
  is this report, once verified.
