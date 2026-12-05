# Local recovery and collection

Use Python 3.12, Node.js 24 and the locked dependencies from the ERI checkout. Run these commands from the repository root.

```sh
python3.12 -m venv .venv
.venv/bin/python -m pip install -r requirements.lock
npm --prefix frontend ci
npm --prefix frontend run build
.venv/bin/python scripts/start.py
```

Open http://127.0.0.1:8020 and create the workspace owner account. Local mode supports collection, assessment, and recovery without an AWS account. PostgreSQL exercises require the PostgreSQL server and client programs on the worker's PATH. Set `CSX_LOCAL_POSTGRES_LAB=true` on both the API and worker before startup. Each such exercise creates a password-authenticated cluster in its own temporary directory on loopback.

For the payments image exercise, provision the image identified by `docker_id` in `backend/app/lab/trust/payments-v1.json` on the local Docker engine. The worker runs this exact identifier with pulling disabled. Image admission also checks the pinned SBOM and Grype report hashes. A rebuild or advisory refresh requires review of a new manifest revision. The dashboard's owner-only approval applies to the active revision.

```sh
export CSX_PAYMENTS_IMAGE_EVIDENCE="$PWD/artifacts/validation/candidate-20261130/scans"
export CSX_APPROVED_ADVISORY_DIR="$CSX_PAYMENTS_IMAGE_EVIDENCE/native"
```

The retained scanner data is dated November 30, 2026. Image selection requires a database build within 24 hours at evaluation time. Preserve old manifests and reports for historical replay. Refresh an expired assessment by inventorying the exact image with Syft, scanning that inventory with Grype, and reviewing the resulting policy decision and digests. Keep `CSX_LAB_QUALIFICATION_CONTROLS` unset for ordinary use.

Use `CSX_COLLECTION_ROOTS` to allow specific directories for approved inputs and `CSX_COLLECTION_POSTGRES_DESTINATIONS` for numeric database endpoints. The collection API seals the owner-supplied database credential. For approved Git directories the collector reads HEAD, refs, and the local reflog directly. Working tree cleanliness is unknown. This avoids executing repository-defined filters or hooks during discovery.

The qualification browser uses Playwright and a local Chrome/Chromium executable. Set `NODE_PATH` to a directory containing Playwright, `CHROMIUM_EXECUTABLE` to the browser binary and `CSX_BROWSER_RESULTS` to a new result directory. With the scanner paths above, run:

```sh
node scripts/qualify_payments_browser.cjs
node scripts/qualify_payments_browser.cjs operations
.venv/bin/python -O scripts/verify_local_lab.py "$CSX_BROWSER_RESULTS/payments-browser-image.json"
```

The first command runs seven profiles in fresh workspaces. The second exercises source collection, scanning, a labeled cloud-model control, disposable PostgreSQL recovery and the primary navigation pages at three viewport sizes in two themes. Evidence replay checks the recorded observations and policy decisions. Independent host attestation and a third-party security assessment require a separate trust authority.
