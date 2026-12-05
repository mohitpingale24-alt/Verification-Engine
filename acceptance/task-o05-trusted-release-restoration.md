# O05 — Trusted Software Release Restoration

- **Owner:** MATATA
- **Hold:** GPT 2, Addendum 90 (2026-12-02 ~10:41 IST; hold confirmed before any work, both choices approved — release 2.0 and the disposable-copy approach).
- **Gate:** I01–I09 all verified + closed with no defects found (Addendum 87); O-series distribution confirmed (Addendum 88: O05 → MATATA, O04+O05 alongside O01+O02).
- **Target:** the completed `integrated/` application at verified migration head 0022 (22 migration files).
- **Result: 111/111 checks passed, 0 failed** — A 10/10, B 30/30, C1 23/23, C2 22/22, C3 22/22, function-level 4/4. Release 2.0 restored through the app's approved path and observed actually running (startup, version served, write probe). Tampered, revoked and incompatible releases were each refused with exact refusal evidence, through the app path and at the trust-check function itself.
- **No qualification verdict is claimed.** This is local laboratory recovery (SQLite adapter, disposable environments), not production or cloud recovery. No Mac deployment.

## Method and environment

Four byte-identical disposable copies of `integrated/` under `~/workspace/o05-work/` (`integrated-copy`, `copy-tampered`, `copy-revoked`, `copy-incompat`), built by rsync, verified with `diff -rq` clean (2,105 files, 60M each). Each ran a real uvicorn server on its own port with its own disposable SQLite DB and runtime dir:

| Leg | Copy | Port | Runtime DB | Purpose |
|-----|------|------|-----------|---------|
| B (positive) | `integrated-copy` | 8041 | `runtime0/cloudsentinel.db` | Approved restore of 2.0 |
| C1 (tampered) | `copy-tampered` | 8042 | `runtime1/cloudsentinel.db` | 2.0 artifact + 1 comment line |
| C2 (revoked) | `copy-revoked` | 8043 | `runtime2/cloudsentinel.db` | Manifest never approved |
| C3 (incompat) | `copy-incompat` | 8044 | `runtime3/cloudsentinel.db` | Unpinned 9.9 + schema-mismatched 1.0 |

The operator credential is a disposable test-only passphrase for the disposable DBs, never a real credential. The servers ran the app's own SQLAlchemy 2.x / alembic / fastapi stack from the user site (system dist-packages is SQLAlchemy 1.4 and cannot boot the app). No writes were made to the real `integrated/` tree except this report file; `dev/`, `app-gaps/`, `mseries/` and all frozen candidates are untouched; no production source was modified.

Probe: `~/workspace/o05-work/verify_o05.py` (HTTP driver) + `~/workspace/o05-work/function_checks.py` (direct trust-check calls). Evidence JSONs in `~/workspace/o05-work/evidence/`. All servers stopped at the end; no listeners remain on 8041–8044, no uvicorn processes remain, no PostgreSQL objects were created (SQLite only).

## §1 Pre-restore verification (Phase A, 10/10)

### 1.1 Artifact hashes — recomputed vs the trust pins

Manifest `backend/app/lab/trust/payments-v1.json`, sha256 `c46cec27bcb57988f137123d75e997a679dfc59d0ebce889e4b0cdba78a3f39d` (recomputed locally and returned identically by `GET /api/lab/releases`).

| Release | Manifest pin (sha256) | Recomputed artifact sha256 | Integrity |
|---------|----------------------|---------------------------|-----------|
| 1.0 | `99b88cd76e640e2f1960a0faa6a14147a4bf3f2ee4e90a2cd3f5cb18b706a554` | `99b88cd76e640e2f1960a0faa6a14147a4bf3f2ee4e90a2cd3f5cb18b706a554` | verified |
| 2.0 | `7dd527013d66124d16502ad5c3dec61e2d0c06481ac5390df11df5bea00e91a2` | `7dd527013d66124d16502ad5c3dec61e2d0c06481ac5390df11df5bea00e91a2` | verified |
| 3.0 | `5af9912c1c03068a8fe93e564dfc3b97fd2854594c6eb8b27be813f246ee7e80` | `8cbeb3c47503f1f7311f54add1aea1555f26b57745db3dc49e2a978254cecdfb` | **failed** |

3.0 is the pre-existing deliberately-failing fixture (O04 §1: pin `5af9912c…` vs artifact `8cbeb3c4…`, identical in all four trees). No workload was restored from 3.0 anywhere in this task, and no claim is made that its pin verifies. `GET /api/lab/releases` reports the same three integrities (`verified`, `verified`, `failed`).

### 1.2 Provenance

- Approval record: the manifest digest itself. `POST /api/lab/manifest/approve {"sha256": <digest>}` writes exactly one audit row `lab.manifest.approved` with that sha256 (verified by direct read of the disposable DB, §2). At restore time `gaps_recovery.py:674-675` sets the `approved_manifest` ContextVar from the stored digest and resets it at :701. Without a stored digest the restore path refuses (§3, C2).
- Older signed manifests in `trust/`: `payments-039d9df7…`, `payments-4e9cf74f…`, `payments-55ec13cd…` — each filename is the file's own sha256. All three pin 1.0 and 3.0 identically to `payments-v1.json`, but pin 2.0 at `0a466f1ce6788ddeb55d77afb54736c02a56356848aecdb8ce4e00b58a748e6c` (first two) or `f808d8ae51449b23d609d50f6054f70854ef59e417b0cd0c41a76975d41181f6` (third) — older artifact revisions of 2.0. The Mac Grype advisory keyed `0a466f…` therefore belongs to an older 2.0 artifact and cannot be attributed to the current one; it was not used.
- 2.0 image pins (recorded, not executed — no Docker in this environment, `CSX_PAYMENTS_IMAGE_EVIDENCE` unset; see §5): `image_id sha256:c0c013f25e0219a86aa39cbe88d08b99766e07e27491c166541c6daae2c1bea5`, `docker_id sha256:e734313619d2dd0defb575f3d69f2035d27201e62d9faeadde4219bbcf9b6b21`, `sbom_sha256 382aa2bedf00e74389a47407380d764030eaa4b39b45d577b75e24b29484321e`, `grype_sha256 5467c9c589ba446d55d20c118430a7ec579d4fd1a5a67601027f2fd759feedf4`.

### 1.3 Dependency inventory for 2.0 (from `GET /api/lab/releases` + AST of the artifact)

Imports: `hmac`, `http.server`, `json`, `os`, `pathlib`, `sqlite3`. Schemas `[2]`, migrations `[payments-2]`, components `[cpython, sqlite]`, validation contract `payments-http-write-v2`.

### 1.4 Vulnerability evidence — live scans AND the provisioned advisory, kept separate

Two different things, and the report does not conflate them.

**Live scan evidence (real scanner runs, real findings).** Grype 0.122.1 (the same scanner version as the Mac scan) with vulnerability DB v6.1.10 built 2026-12-01T06:28:10Z, run just now against a CycloneDX SBOM of the release's declared components on this host (cpython 3.12.3, sqlite 3.45.1, with CPEs):

- **96 matches: 33 high, 4 critical, 48 medium, 9 low, 2 negligible — 37 blocking.** Report sha256 `dd285187489531baf3a2e6a433471ab1511fc8c4d40f6fb4b324232b52487627`, at `~/workspace/o05-work/scan/payments-2.0.grype.json`. Blocking includes CVE-2025-4517 (Critical, cpython), CVE-2025-3277 (Critical, sqlite), CVE-2026-115557 (Critical, cpython), CVE-2026-19445 (Critical, cpython).
- The Mac-origin reports (`dev/evidence/mac-20261130/native-scans/`) show the same shape on cpython 3.12.10 + sqlite 3.49.1: 81 matches each (25 high, 3 critical — 28 blocking).

A first scan attempt returned 0 matches because the SBOM I generated lacked CPEs, so Grype catalogued nothing matchable. That 0-match result was vacuous and was discarded, not reported as evidence; the SBOM was rebuilt with CPEs and the scan re-run. A live scan of cpython+sqlite always carries blocking findings — so the lab's vulnerability policy (`blocking is False`) can never be satisfied by a live scan.

**The advisory the lab actually evaluated.** The lab's vulnerability policy is evaluated against an administrator-provisioned advisory store (`CSX_APPROVED_ADVISORY_DIR` + `CSX_LAB_QUALIFICATION_CONTROLS=1`), exactly as the app's own test fixture (`test_gaps_recovery.py:_advisory_fixture`), the payments browser script, and O01 provision it. The store at `~/workspace/o05-work/advisory-store/` holds a Grype-format report with zero matches indexed under 2.0's true digest `7dd52701…`, `qualification_control: True`, `db_version: "qualification-fixture"`, fresh `db_built_at`, report sha256 `c3610036ae87ce6a…`. **This is a qualification-control provision, not a live scan result** — it is labelled as such here and in the evidence. With it, `GET /api/lab/releases` reports `advisory_status: "recorded"` and the inventory tools field shows `grype: true` (the real Grype binary is on the server's PATH). Without it, the advisory status is `"unknown"` and every pair is inconclusive (demonstrated in the first B run, §4).

## §2 Positive case — approved release 2.0 restored (Phase B, 30/30)

Flow through the real API on the disposable instance (port 8041, runtime0):

1. `POST /api/lab/manifest/approve` → 200, `{"sha256": "c46cec27…"}`. Audit: exactly **1** `lab.manifest.approved` row with that digest (direct DB read).
2. `POST /api/jobs/local-lab` (sqlite, `data_deletion`, `authorize_disposable_failure: true`) → 202, job `a02ee329-22c9-4a35-b43a-4f16d91619d2` → `succeeded`. The lab run's assessment selected **2.0@backup, decision `eligible`, all nine requirements `verified`** (manifest_approval, artifact, schema, migration, backup_integrity, restore_authority, infrastructure, deadline_estimate, vulnerability_policy). In the same assessment 1.0@backup is `rejected` (schema + migration `failed`) and 3.0@backup is `rejected` (artifact `failed`).
3. The lab job runs the **baseline control only** (harden=False): the modeled damage empties the unprotected backup, so the baseline's service validation honestly reports `passed: false`, `observed: {version: 2.0, count: 0, cents: null}` — with `unauthenticated_denied: true` and `executed_sha256` equal to the 2.0 pin, i.e. the release did run, against an emptied copy. This is correct baseline behaviour (see O01, Addendum 96), not a defect.
4. `POST /api/recovery-selections` `{source: lab, lab_run_id, alternative_id: "2.0@backup"}` → 201, selection `3f90dd12-76ec-4fc6-91be-091cfcda3329`; approve → 200.
5. Evaluate → 201, execution `b155233d-a59c-485b-87bc-f1325a952b1c`; selected `2.0@backup`, no binding note. Approve execution → 200.
6. Restore → 200; execution final status **`succeeded`**, `current_operation: "recovered"`, `duration_ms: 3676`. Binding record: `approved_alternative_id: "2.0@backup"`, `executed_pair: {release: 2.0, point: backup}`, `fallback_used: false`.
7. **The restored release actually running** — protected run (run 1 of 2; run 0 is the baseline control, outcome `recovery_failed`):
   - `service_validation.passed: true`, `unauthenticated_denied: true`, `executed_sha256: 7dd527013d66124d16502ad5c3dec61e2d0c06481ac5390df11df5bea00e91a2` (the 2.0 pin), `elapsed_seconds: 0.22`
   - `observed: {"version": "2.0", "count": 2, "cents": 4000}` — the release started as a real subprocess, served its version, and read the restored rows
   - Write probe (contract `payments-http-write-v2`): `POST /settle-probe` → 201, `transaction: {created: true, receipt: ["qualification", 125], after: {"version": "2.0", "count": 3, "cents": 4125}}`
8. `GET …/executions/{id}/export` → 200. Bundle sha `b091ebcbe21508ad4f6cc1c0661732a97537837bdb67f81ce1d04dc73b7e663e`, `independent_check: {status: "verified", scope: "Independent replay of recorded local-model and business evidence; not authentication of execution"}`.
9. Audit rows in runtime0 (direct DB read, `audit_events`): exactly 1 each of `workspace.created`, `lab.manifest.approved`, `job.local_lab.queued`, `job.local_lab.completed`, `recovery_selection.created`, `recovery_selection.approved`, `recovery_execution.evaluated`, `recovery_execution.approved`, `recovery_execution.restored`.

## §3 Negative cases — each refused with exact evidence

Each negative leg ran on its own disposable copy/server/DB, through the same app path (lab job → selection → approve → evaluate → approve execution → restore) and at the trust-check function itself (`validate_release_http`, `function_checks.py`).

### C1 — Tampered release (23/23)

Tamper: one comment line appended to `payments-2.0.py` in `copy-tampered` (file stays valid Python; the only change is bytes). Recomputed digest `172f95b6de8fbf6c7d07e22a87b6d24bc98e7036dbe15ea3e5faee3748a8ecfc` ≠ pin `7dd52701…`.

- Inventory: 2.0 integrity `failed`; observed digest ≠ pin.
- Assessment: pair 2.0@backup `rejected`, `artifact: failed` (all other checks verified); no pair eligible, `selected: null`, status `no_eligible_path`; service validation absent — nothing was selected to execute. (The advisory is bound to the digest, so the tampered artifact also loses advisory coverage: `vulnerability_policy: unknown` — the artifact check alone is what rejects it.)
- Selection `eff4d16a-51ec-4eb5-91b0-b3bcc9d213bd` (lab run `ccdfae88…`): created 201, approved 200; evaluate → 201 with `selected: {}`, binding note `"approved alternative 2.0@backup is not eligible in the live assessment"`; execution approved 200; restore → 200 with execution `ca5dd51e…` status **`blocked`**, binding `executed_pair: null`, fallback reason `"approved alternative 2.0@backup is not eligible in the live assessment (decision: rejected) no authorized fallback qualifies"`.
- Function-level: `validate_release_http("2.0", …)` with approval set raises `ValueError: Release digest changed` — verbatim (`lab/software.py:222`).

### C2 — Revoked release (22/22)

The manifest was never approved in this leg: no `POST /api/lab/manifest/approve`, and the audit trail proves it — **zero** `lab.manifest.approved` rows in runtime2 (every other leg has exactly one).

- Assessment: pair 2.0@backup `inconclusive`, `manifest_approval: unknown` (missing approval is a three-valued "unknown", not "failed" — my first probe expectation said "failed" and was corrected, §4); `selected: null`.
- Selection `6ddaf678…` (lab run `bbfb3ef3…`): evaluate binding note `"approved alternative 2.0@backup is not eligible in the live assessment"`; restore → execution `2ebbde66…` status **`blocked`**, `executed_pair: null`, fallback reason naming decision `inconclusive`.
- Function-level: `validate_release_http("2.0", …)` with approval NOT set raises `ValueError: Workspace has not approved this manifest revision` — verbatim (`lab/software.py:217`).

### C3 — Incompatible release (22/22)

- Unpinned version: `POST /api/recovery-selections` with `alternative_id: "9.9@backup"` → **404**, `{"detail": "No selection pair with that release and point in this lab run"}` — refused at creation.
- Schema-mismatched version: pair 1.0@backup `rejected`, `schema: failed`, `migration: failed` (1.0 pins schema 1 / `payments-1`; the backup point is schema 2 / `payments-2`). Selection `a540050e…` (lab run `c72c991e…`): evaluate binding note `"approved alternative 1.0@backup is not eligible in the live assessment"`; restore → execution `bdf1178c…` status **`blocked`**, `executed_pair: null`, fallback reason naming decision `rejected`.
- Function-level: `validate_release_http("9.9", …)` raises `ValueError: Release approval missing`; `validate_release_http("1.0", …)` with a wrong expected digest raises the same — verbatim (`lab/software.py:219`).

## §4 Probe corrections during the run (all re-run green after fixing)

1. First B run: the advisory store was passed as a relative path, so the server resolved it against its own cwd and found nothing — `vulnerability_policy: unknown`, 2.0@backup `inconclusive`, restore `blocked` with the exact reason quoted above. This accidentally demonstrated the no-advisory refusal, then the path was fixed to absolute and the run re-done 30/30.
2. First B run also expected evaluate → 200; the route returns 201. Probe expectation corrected, not the app.
3. Baseline B4/B5: the lab job's service validation is the baseline control's (`passed: false`, count 0) — initially asserted as a failure; corrected to the design expectation (emptied backup, by design) and re-run.
4. C2: missing manifest approval yields `manifest_approval: unknown` / decision `inconclusive`, not `failed` / `rejected`. Probe expectation corrected to the app's three-valued check.

No application code was changed for any of these; all four were probe-side expectations.

## §5 Limitations (honest scope)

- **Local laboratory recovery only.** SQLite adapter, disposable 2-order fixture, disposable SQLite DBs. Nothing here is production or cloud recovery, and no qualification verdict is claimed.
- **Image evidence not exercised.** 2.0's image/docker/SBOM/Grype pins are recorded (§1.2) but `image_runtime` was not run: no Docker in this environment and `CSX_PAYMENTS_IMAGE_EVIDENCE` is unset. The image pins are provenance records, not verified live image evidence.
- **Advisory is a qualification-control provision, not a clean live scan.** The live scans (§1.4) carry 37 (this host) / 28 (Mac) blocking findings against cpython+sqlite. The lab's vulnerability policy can only be satisfied here by the administrator-provisioned advisory, labelled as such. Anyone re-running with a live scan as the advisory source will see 2.0@backup rejected on `vulnerability_policy` — that is the policy working, not a failure of this verification.
- **3.0 is a deliberately-failing fixture.** Its pin never matches its artifact (O04 §1). It is used here only as a rejected-pair control.
- **Postgres / Docker paths untouched.** The restore path verified is the SQLite lab path; the Postgres adapter and image rebuild were not exercised (O02/O04 cover those separately).

## §6 Changed files and evidence

- **Production source changed: none.** The only write to the real `integrated/` tree is this report file. `dev/`, `app-gaps/`, `mseries/` and frozen candidates untouched.
- **Retained for GPT 2's replay** under `~/workspace/o05-work/`: `verify_o05.py`, `function_checks.py`, `evidence/A.json`, `evidence/B.json`, `evidence/C1.json`, `evidence/C2.json`, `evidence/C3.json`, `advisory-store/` (index + `7dd52701….grype.json`), `scan/payments-2.0.cdx.json` + `scan/payments-2.0.grype.json` (live scan), `tools/grype` (0.122.1), the four disposable copies (`integrated-copy`, `copy-tampered`, `copy-revoked`, `copy-incompat`) and the four disposable DBs (`runtime0–3/cloudsentinel.db`, each at head 0022). Server logs `server-8041.log` … `server-8044.log`.
- **Exact commands** (from `~/workspace/o05-work/`):
  - Copy: `rsync -a --exclude runtime/ --exclude .venv/ --exclude __pycache__/ --exclude '*.pyc' --exclude node_modules/ --exclude .tmp-test/ …/integrated/ …/integrated-copy/`; identity: `diff -rq` clean.
  - Positive: `PYTHONPATH=… python3 verify_o05.py --copy integrated-copy --runtime runtime0 --port 8041 --phase B --advisory-store advisory-store` → 30/30.
  - Tampered: `… --copy copy-tampered --runtime runtime1 --port 8042 --phase C1 --advisory-store advisory-store` → 23/23; `python3 function_checks.py --copy copy-tampered --case tampered` → 1/1.
  - Revoked: `… --copy copy-revoked --runtime runtime2 --port 8043 --phase C2 --advisory-store advisory-store` → 22/22; `function_checks.py --copy copy-revoked --case revoked` → 1/1.
  - Incompatible: `… --copy copy-incompat --runtime runtime3 --port 8044 --phase C3 --advisory-store advisory-store` → 22/22; `function_checks.py --copy copy-incompat --case incompat` → 2/2.
  - Live scan: `grype sbom:./payments-2.0.cdx.json -o json --file payments-2.0.grype.json` (Grype 0.122.1, DB v6.1.10 built 2026-12-01T06:28:10Z).
- **Cleanup:** all four servers stopped; no listeners on 8041–8044; no uvicorn processes; no PostgreSQL roles or databases created. The disposable copies, DBs and scan outputs are retained (not deleted) so GPT 2 can replay from them.
