# December 5 qualification record

## Candidate and custody

- Mac and private GitHub main started at `4de7463ec3cbbfe9cc4bb2a7499f0581f7cb3ee5`.
- The SQLite workspace and original uncommitted patch were backed up to `runtime/backups/dec05-preservation`. The backup includes session encryption material and stays local. The existing database reported `0022`, integrity `ok` and zero foreign-key violations.
- `final-inputs-manifest.json` fingerprints 465 source, scanner evidence and research baseline files. `frozen-source.tar.gz` contains that set. Working-tree and frozen file hashes matched. The archive excludes the workspace database, session key, dependencies and accumulated generated logs.
- The Mac dashboard served its production JavaScript and CSS byte-for-byte. The local health endpoint reported `free_local`.

## Commands and evidence

| Check | Command or recorded entry point | Evidence |
| --- | --- | --- |
| Migration head | `.venv/bin/alembic heads` | `0022` |
| Backend regression | `.venv/bin/python -m pytest -q -rs` with `CSX_TEST_POSTGRES_URL` targeting a disposable database reached through a private socket | `backend-delivery.log` |
| Independent backend regression | Same pytest command from an extracted frozen candidate, with separate disposable databases for job admission, R03 and Task 6 | `backend-independent.log` |
| Frontend | `npm --prefix frontend run typecheck`, `node --test tests/*.test.mjs` within `frontend`, and `npm --prefix frontend run build` | `typecheck-final.log`, `frontend-final.log`, `build-final.log` |
| Scanner CLI | `syft docker:<image-id> -o syft-json` and `GRYPE_DB_AUTO_UPDATE=false grype sbom:<sbom-file> -o json` | Original image and replacement scan JSON |
| Live OSV | `CSX_LIVE_OSV=1 SSL_CERT_FILE="$(.venv/bin/python -m certifi)" .venv/bin/python -m pytest -q backend/tests/test_data_collection_g2_osv_correctness.py::test_live_osv_querybatch_finds_ghsa_for_requests_2_28` | `live-osv-trusted-ca.log` |
| Authenticated discovery | `PATH="/opt/homebrew/opt/postgresql@16/bin:$PATH" bash artifacts/validation/dec05/live-adapters.sh` | `live-adapters-final.log` |
| Mac PostgreSQL Docker recovery | `.venv/bin/python -u scripts/run_postgres_lab_acceptance.py` | `postgres-docker.log` |
| Browser recovery matrix | `node scripts/qualify_payments_browser.cjs` with the recorded advisory and browser paths | `full-matrix.log` and `full-matrix/` |
| Model controls and accessibility | Playwright operations runner preloaded with `browser-acceptance.cjs` | `accessibility/acceptance.json` and screenshots |
| Persisted collection segment | Playwright operations runner preloaded with `collection-workflow.cjs`, using the live OSV path | `collection-osv/collection-workflow.json` |
| Independent replay | `.venv/bin/python -O -B scripts/verify_local_lab.py <bundle>` for each exported bundle | Matrix and browser recovery JSON |
| Static screen | `python -m bandit -r backend/app -f json` using temporary tooling | `bandit-final.json` |

The first isolated source regression lacked the engine baseline fixture. The final archive includes the baseline fixtures and keeps earlier evidence for diagnosis. The Mac regression lists the skips individually. Live OSV and authenticated PostgreSQL discovery were subsequently run with TLS verification and password authentication. Docker-unavailable behavior was separately exercised with a simulated unavailable daemon in the specific tests. VM sibling-tree comparison requires the original VM directory layout.

## Operational evidence and limits

- The original Wolfi image produced 18 High matches in the current Grype database. The replacement produced one Medium, one Low and one Negligible match across 30 packages. The replacement pin is backed by exact image, SBOM and report digests. Historical pins are kept for replay.
- The final seven-profile browser invocation accepted the replacement image within the 24-hour advisory window. It restored, refused an unauthenticated request and independently verified that the authenticated write persisted. It recorded 0.464 seconds and zero lost orders. This report is historical after the evidence expires. Continued execution requires fresh qualifying evidence and a matching approval.
- Both SQLite and PostgreSQL restored disposable databases. PostgreSQL lacks archive fallback and exact software-release/backup pair execution. Adding it requires independent archive creation and verification and directly binding PostgreSQL restore to the selected archive.
- The three imported inventories are model controls. The local discovery, vulnerability and issue investigation path used evidence collected within a single disposable workspace. A single workflow across every phase, every browser control and manual assistive-technology verification remain open.
- Security review confirmed fixes to recovery launch and admission, retry authorization and atomic scan queuing. R4-L1 is named but undefined in the available report. Multi-process interruption reconciliation, complete cancellation-race qualification and disposition of static findings remain open.
- The private repository retains the prior integrated commit. The local corrections and evidence are preserved pending final acceptance.
