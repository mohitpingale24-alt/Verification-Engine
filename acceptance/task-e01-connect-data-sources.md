# Task E01 — Connect Actual Data Sources (E-series stage 1)

**Worker:** MATATA — **Hold:** sent to GPT 2 (submission 4b170b73) before the
run; the main chat's go-ahead ("complete that and our series too",
2026-12-03 ~15:28 IST) is the authority to start. The hold flagged the one
open question (read-only reuse of `integrated/frontend/dist` as the frontend
for the qual-final4 backend — see Method); no GPT 2 objection had arrived
before the run. **Date:** 2026-12-03 — **Target:** `qual-final4/` (the frozen
candidate) at migration head **0022**. **Report file:** this file.

## What this task proves, and what it does not

Thirteen genuine data sources were connected through the app's own API on a
live run of the frozen candidate, and each one was verified live: `/test`
returned `ok` with a real discovered count, `/sync` ran to `succeeded`,
`/resources` lists the real discovered items, and the promoted inventories
reflect the sources (14 inventories: 3 imports + 11 promoted). The sources
read real content built for this task — a live PostgreSQL lab database, a
real project directory, a real SQLite database, a real SBOM, real demo
inventory files, a real git repo, real logs, real release artifacts and real
backups — not fixtures staged to look connected.

What it does **not** prove: no live AWS was connected (Mohit has no AWS
account; free local mode blocks live AWS calls by design — recorded as NOT
VERIFIED, not as a defect). No Docker container source was connected (Docker
is absent in this VM; the adapter returns `unsupported` by design — recorded
as a verified boundary, not a failure). E01 connects sources; E02 discovers
resources FROM these sources, so this report is E02's input.

## Method

- **Tree:** `qual-final4/` (frozen), read-only — no source file in the
  candidate was modified. The app ran from the frozen tree with a disposable
  SQLite app DB (`~/workspace/e01-work/runtime/cloudsentinel.db`, migrated
  0001→0022 on startup) on its own port **8053**.
- **Frontend:** qual-final4 ships no `frontend/dist` (excluded at freeze), so
  `CSX_FRONTEND_DIST` pointed read-only at `integrated/frontend/dist` — the
  build from the same source the freeze verified (`index-D6TGHS7U.js`; the
  freeze diff was 0). No writes to qual-final4, no writes to integrated/.
  E01 is API-verified; the dist reuse is noted here for GPT 2's ruling.
- **Approvals first (owner-only, as the app requires):** collection root
  `~/workspace/e01-work/lab-root` (POST /api/collection-roots, 201) and a
  second root `~/workspace/eri_data_collection/integrated` (201) — file
  sources must sit under an approved root, and the demo inventories live in
  integrated/. PG destination `127.0.0.1:5432` approved (POST
  /api/pg-destinations, 201) before the Postgres source was created.
- **Probe:** `~/workspace/e01-work/verify_e01.py` (httpx, `trust_env=False`),
  final API run: **85/85 checks passed**. Evidence
  `~/workspace/e01-work/evidence/e01.json` (85 checks, 0 failed), log
  `~/workspace/e01-work/probe-run-2.log`, server log
  `~/workspace/e01-work/server-8053.log`. Two earlier attempts failed only
  on probe/method errors, both fixed and re-run — see §"Earlier attempts".
- **UI verification:** after the API run, the sources and inventories were
  verified in the UI as well (Playwright, Chromium 139, 1440×900, signed in
  as the owner via the API session cookie; read-only viewing, no UI
  mutations). Probe `~/workspace/e01-work/verify_e01_ui.py`, **6/6 checks
  passed**, evidence `~/workspace/e01-work/evidence/e01-ui.json`, log
  `~/workspace/e01-work/probe-ui-run-3.log`, screenshots
  `evidence/ui-data-sources.png` and `evidence/ui-inventories.png`. See
  §"UI verification".
- **Lab credentials:** the Postgres lab uses a disposable test-only role
  password (`e01_lab`, created for this task). The DSN is sealed by the app
  (`config_sealed` set; the password is absent from the stored config —
  verified by a direct DB read). The password is not printed in this report.

## The lab (what the sources read)

All lab content was built for E01 and verified independently of the app
before any source was created:

- **PostgreSQL lab** — the local PG16 cluster (already running on
  `127.0.0.1:5432`, clean slate: only `postgres`/`template` DBs existed).
  Role + database `e01_lab`, schema `customers` / `orders` / `payments`,
  verified by direct `psql`: **3 customers, 4 orders, 3 payments, 39,748
  cents total** — the same rows as the SQLite lab. DSN:
  `postgresql://e01_lab:[redacted]@127.0.0.1:5432/e01_lab`.
- **Lab root** `~/workspace/e01-work/lab-root` — a real small project:
  `app.py` (a ledger that reads `lab.sqlite`), `README.md`, `config.yaml`,
  `orders.csv` (the same four orders), `requirements.txt`
  (`pyyaml==5.3.1`, `requests==2.32.3`, `click==8.1.7`), `lab.sqlite`,
  `sbom.cdx.json`, three demo-payload extractions (below), `logs/app.log`,
  `releases/`, `backups/`. It is also a real git repo: branch `main`, 2
  commits (`b1b1a6e`, `7b11a0c`), clean tree.
- **SQLite lab** `lab-root/lab.sqlite` — tables `customers` (3 rows) and
  `orders` (4 rows); `PRAGMA integrity_check` → `ok`; `app.py` prints
  "3 customers, 4 orders, 39748 cents".
- **SBOM** `lab-root/sbom.cdx.json` — CycloneDX 1.5 for the three pinned
  packages (PyPI purls).
- **Logs** `lab-root/logs/app.log` — 5 lines: the real `app.py` output plus
  INFO/WARN/ERROR lines (ERROR 1, WARN 1, INFO 2).
- **Releases** `lab-root/releases/` — a real tarball
  `ledger-1.0.0.tar.gz` (sha256 `bc4f06c0…`) + its `.sha256` file.
- **Backups** `lab-root/backups/` — a real `pg_dump` of `e01_lab`
  (`e01_lab-20261203.sql`, 3,282 bytes) + a copy of the SQLite DB
  (`lab.sqlite.bak`).
- **Demo inventories** — `integrated/demo-inventory.json` (8 resources),
  `demo-inventory-safe.json` (9), `demo-inventory-shared-role.json` (8),
  account `123456789012`, region `ap-south-1`. Each file is an
  ImportInventory document (`{name, payload}`); the `cloud_import` sources
  read the verbatim payload extractions
  (`lab-root/demo-*-payload.json` — `doc["payload"]` dumped unchanged),
  and the import endpoint reads the files as-is.

## Sources connected (13)

All created via POST /api/data-sources (owner-only, 201). Every one below
was verified live: `/test` → `ok` (or the designed `unsupported` for the
container source), `/sync` → job `succeeded`, `/runs` → a succeeded run,
`/resources` → the real items. IDs are the live rows in the disposable DB.

| # | Kind | Name | ID | Exposes (verified) |
|---|---|---|---|---|
| 1 | postgres_db | E01 Postgres lab | 9d0c6c0c-0ec7-456b-9041-0d88c200037e | DB + 3 tables: `public.customers`, `public.orders`, `public.payments`; table_count 3 |
| 2 | local_directory | E01 lab root | 3adc487a-39ff-40e7-9b38-2ed929980d69 | Dir + 15 files incl. `app.py` (sha256), `lab.sqlite`, `sbom.cdx.json`, the 3 payload files; 16 resources |
| 3 | sqlite_db | E01 SQLite lab | 4f4cb21b-171f-4f9a-9797-ffd8f8b79380 | DB (integrity `ok`) + `customers` (3 rows) + `orders` (4 rows) |
| 4 | sbom_import | E01 lab SBOM | 70865f87-23d0-4ba7-9b14-0e3e4c0fea7a | 3 components: `click`, `pyyaml`, `requests` |
| 5 | cloud_import | E01 demo-inventory | fee0fe2c-a1da-4a63-994d-58a760322917 | 8 resources, count matches the file |
| 6 | cloud_import | E01 demo-inventory-safe | 80c2a688-7cf0-436f-b5bd-f86c6af63f18 | 9 resources, count matches the file |
| 7 | cloud_import | E01 demo-inventory-shared-role | 3237b12c-bfad-4362-99db-22e5c684e8c6 | 8 resources, count matches the file |
| 8 | vuln_intel | E01 vuln intel | 7859a9bd-4995-473f-bc4f-2866070e5694 | OSV probe reachable (live); sync succeeded; 0 resources (advisory coverage only — no inventory promoted, by design) |
| 9 | git_repo | E01 lab git | 5ab9e7ef-ed6d-4d0d-b3c9-76fe9b1e9505 | Repo, branch `main`, 2 recent commits, clean |
| 10 | app_logs | E01 lab logs | f154fe33-73cb-4722-b6fb-6f7c654e89c7 | `app.log`, 5 lines, ERROR 1 / WARN 1 / INFO 2 |
| 11 | release_artifacts | E01 lab releases | d4383546-6007-4260-b308-8a066246372a | `ledger-1.0.0.tar.gz` (sha256 `bc4f06c0…`) + checksum file |
| 12 | backup_repo | E01 lab backups | 24d460bd-32db-454d-844e-2f80cabc6125 | `e01_lab-20261203.sql` + `lab.sqlite.bak` |
| 13 | container_env | E01 container env | bb84e079-d3e5-4da3-b284-3ea4d482dcc9 | Test → `unsupported`: "the docker command is not available" (verified boundary; status `never_synced`, never claimed connected) |

Source statuses after the run: 12 × `ok`, 1 × `never_synced`
(container_env, by design).

## Demo inventories imported (3)

POST /api/inventories/import (owner-only, 201), files sent as-is:

- `Demo import - payments environment with shared-key trap` — 8 resources.
- `Demo import - payments environment, recovery survives (separate keys)` — 9 resources.
- `Demo import - payments environment, shared recovery role trap` — 8 resources.

Resource counts match the files exactly.

## Inventory reflects the connected sources

GET /api/inventories (14 rows): the 3 imports above + 11 promoted by the
syncs, one per synced source, named `{source name} · 2026-12-03`:

- `E01 Postgres lab · 2026-12-03` — 4 resources (DB + 3 tables), gaps 1
  (the adapter's own role-grants gap, by design).
- `E01 lab root · 2026-12-03` — 16 resources.
- `E01 SQLite lab · 2026-12-03` — 3 resources.
- `E01 lab SBOM · 2026-12-03` — 3 resources.
- `E01 demo-inventory · 2026-12-03` — 8; `…-safe …` — 9;
  `…-shared-role …` — 8.
- `E01 lab git · 2026-12-03` — 1; `E01 lab logs · 2026-12-03` — 1;
  `E01 lab releases · 2026-12-03` — 2; `E01 lab backups · 2026-12-03` —
  2 resources, gaps 2 (backup verification gaps on the dump file, by
  design).
- `vuln_intel` promoted no inventory (0 resources discovered — advisory
  coverage only, by design).

## UI verification

The same connected sources and inventories were checked in the UI (the
reused dist renders them — GPT 2 Addendum 200 noted the dist reuse lets
the sources be verified in the UI as well as the API):

- **Data Sources page (`#/data-sources`):** all 13 source names visible;
  the container source shows its never-synced state (not claimed live).
- **Inventory page (`#/inventories`):** all 14 inventory names visible
  with their resource counts (the three imports 8/9/8, the PG-promoted
  inventory 4). Counts render as bare numbers in their own cell, not as
  "8 resources" — the first UI run's count check looked for the wrong
  string and was corrected (probe bug, not an app defect).
- **No page errors, no failed responses** during the UI pass.

## Not connected, and why (honest, not defects)

- **Live AWS / live cloud discovery — NOT VERIFIED.** Mohit has no AWS
  account, and free local mode blocks live AWS calls by design ("Import an
  existing inventory to analyze it locally"). The demo inventories are the
  local stand-in, connected as files above. Nothing here is presented as
  live AWS evidence.
- **Container environment — NOT CONNECTED (verified boundary).** Docker is
  absent in this VM (`which docker` → not found); the adapter returns
  `unsupported` and the source stays `never_synced`. The boundary was
  verified live through the source's own `/test`, not assumed.

## Earlier attempts (probe/method errors, not app defects)

Two earlier attempts failed on my errors, not the app's. Both were fixed
in the probe and the full probe re-ran clean (final run, 85/85):

1. **First attempt — crashed at the first `cloud_import` creation.** The
   demo files live in `integrated/`, outside the approved lab root, so
   creating the source returned 422 "Path is outside the approved
   collection roots". That is the app's boundary working as designed. Fix:
   approve `integrated/` as a second collection root (owner-only), then
   re-run from a fresh disposable DB.
2. **Second attempt — 67/82.** All 15 failures were the wrapper/payload
   shape (12 CLOUD + 3 IMPORT): the demo files are ImportInventory
   documents (`{name, payload}`), but my probe sent the whole file as the
   `payload` (re-wrapped) and pointed `cloud_import` at the wrapper file,
   so validation failed with 7 errors. Fix: the import endpoint sends the
   file as-is; `cloud_import` reads the verbatim payload extraction. No
   file content was edited — the payloads were dumped unchanged from the
   demo files. (Note: this attempt's log overwrote `probe-run-1.log`; the
   final run's log is `probe-run-2.log`.)

## Limitations

- SQLite app DB only (disposable); the Postgres lab is the lab workload,
  not the app's own database.
- The frontend was served from `integrated/frontend/dist` read-only (see
  Method). The UI was verified read-only (sources + inventories visible,
  §"UI verification"); no sources were created, edited or synced through
  the UI — all connections went through the API.
- The lab is small by design (3–4 rows per table, 15 files); it proves
  genuine connectivity and discovery, not scale.
- `vuln_intel` proves OSV reachability + a successful sync; it discovers
  no resources on its own (advisories attach to SBOM scans).
- The frozen candidate was not modified; the disposable DB, lab files and
  the `e01_lab` Postgres role/database are E01's own and do not affect any
  other chat's work. The PG16 cluster was already running; only the
  `e01_lab` role/database were created in it.

## E02 handoff

E02 discovers resources FROM these sources. The live source IDs are in the
table above (disposable DB `~/workspace/e01-work/runtime/cloudsentinel.db`;
the server on 8053 is still running at filing time). The richest discovery
targets: the Postgres lab (3 tables with real rows + roles), the lab root
(15 files with hashes), and the three demo inventories (8/9/8 resources,
account `123456789012`, region `ap-south-1`). The `container_env` source
and live AWS are the known gaps — E02 should not expect resources from
either.

## Artifacts retained

- Probe: `~/workspace/e01-work/verify_e01.py` (final run 2),
  `~/workspace/e01-work/verify_e01_ui.py` (UI pass)
- Evidence: `~/workspace/e01-work/evidence/e01.json` (85 checks, 0 failed),
  `~/workspace/e01-work/evidence/e01-ui.json` (6 checks, 0 failed),
  `~/workspace/e01-work/evidence/ui-data-sources.png`,
  `~/workspace/e01-work/evidence/ui-inventories.png`
- Logs: `~/workspace/e01-work/probe-run-2.log` (final API run),
  `~/workspace/e01-work/probe-ui-run-3.log` (final UI run),
  `~/workspace/e01-work/server-8053.log`
- Lab: `~/workspace/e01-work/lab-root/` (project, SQLite DB, SBOM, git
  repo, logs, releases, backups, demo-payload extractions)
- Disposable app DB: `~/workspace/e01-work/runtime/cloudsentinel.db`
- Postgres lab: role + database `e01_lab` on the local PG16 cluster
  (127.0.0.1:5432)
- This report is the only write to the real tree made by this task
  (`integrated/acceptance/`). No production source was modified; qual-final4
  was not touched.

## What happens next

- This report goes to **GPT 2 for verification** before anything goes to the
  main chat. E01 closes only after GPT 2's verdict.
- E02 takes over when the sources are connected and verified live — that is
  this report, once verified.
