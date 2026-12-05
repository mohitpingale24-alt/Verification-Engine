# Mac Merge Plan — CloudSentinel-X complete-application program

- **Author:** Mac lab-reconciliation worker, 2026-11-30 ~22:28–23:15 IST (16:58–17:45 UTC).
- **Source of truth:** `../acceptance/mac-reconciliation-2026-11-30.md` (Step 0 recon).
  Every Mac file pulled in this pass was SHA-256-verified against the Mac's own
  candidate manifest (`artifacts/validation/candidate-20261130/manifest.json`,
  overall `863c7bb9a4e0270630fa7f024ab9a962a6b45f511335e47356f081087fd5a312`,
  350 files). **All 32 source files and all 9 in-manifest evidence files
  matched the manifest exactly.** Two files did NOT match (see §1.3) and were
  NOT added. No file hash differed from the recon report's recorded hash
  except those two `.cjs` files.
- **Scope rule enforced:** `qual-r4/` was never written to (verified: no
  `image_*` files under `qual-r4/backend/app/lab/`). Nothing was written to
  the Mac (read-only `files.upload` pulls only). No dev/r4 file was overwritten
  wholesale with a Mac file. `dev/backend/app/main.py`, `database.py` and
  `worker.py` were NOT touched by this worker at all.
- **IMPORTANT — dev/ has already drifted from qual-r4:** a concurrent Step 1
  worker is editing `dev/` (observed 2026-11-30 17:00:53–17:00:57 UTC):
  `backend/app/main.py` (SbomScan.target storage, ~line 731) and
  `backend/app/database.py` (`target_sealed` column + migration
  `0011_sbom_target_sealed.py`, "R1"). Merge against **current dev/**, not
  r4, and coordinate with the Step 1 worker on `main.py` / `database.py`.
  Verified at end of this pass: `worker.py`, `lab/checker.py`,
  `lab/software.py`, `lab/postgres_adapter.py`, `lab/trust/payments-v1.json`,
  `frontend/src/ResilienceLab.tsx`, `frontend/src/App.tsx` in dev/ are still
  byte-identical to qual-r4; only `main.py` / `database.py` differ (Step 1 R1
  work, not this worker's).
- **Line numbers below:** "Mac L<nn>" = line in the Mac file as pulled this
  session (staging copies under `/tmp/macmerge/mac/`, diffs under
  `/tmp/macmerge/diffs/`); "dev L<nn>" = line in current dev/ file.
  Recommendation key: **KEEP MAC** = port Mac content into dev;
  **KEEP DEV** = r4 wins, Mac version superseded; **MERGE** = combine both.

## 1. Files added to dev/ in this pass (SHA-256 verified)

All hashes below are the full SHA-256 of the file as now present in dev/,
identical to the Mac file and to the Mac candidate manifest entry.

### 1.1 Lab program core (new — no dev equivalent existed)

| Mac path → dev path (same relative path) | SHA-256 |
|---|---|
| `backend/app/lab/image_runtime.py` | `675cbe53b0b5a0c36fdbe29ffc63a92361d6e7144bd38c8b0592a08d46c0acc9` |
| `backend/app/lab/image_probe.py` | `c27212326af033b6cb2979b173c6b5618ab9bf67aa09d6d9504e60a0d5ce2c79` |
| `backend/app/lab/releases/Dockerfile` | `b0117f71e8d05465aee8719c2d62ff9e24f80c9b25459246c9122bc586bc2fb7` |
| `backend/app/lab/reference_app/README.md` | `54a876a10e6ac76b7e4a34f7fc5d5207cb17e35d0293ef10d12b3a227beebaf2` |
| `frontend/src/VulnerabilityExplorer.tsx` | `e2bdb277c10611c9efd64b3a0e682bef6307c669d95353997945c4ff0becb99b` |
| `frontend/src/RecoveryDependencies.tsx` | `3ad8913e58d69d1f8c4030205ba8e95e45473374577cd60f5c8ab16583bb3725` |

### 1.2 Trust pins (archived — new files; see note)

| Mac path → dev path | SHA-256 |
|---|---|
| `backend/app/lab/trust/payments-039d9df716d5580352daad5186d5f44edb068f94d7fa9edd1bf6ca4537d23dbf.json` (852 B) | `039d9df716d5580352daad5186d5f44edb068f94d7fa9edd1bf6ca4537d23dbf` |
| `backend/app/lab/trust/payments-4e9cf74fed4b2ee65301913596dabe68c595420a1979cf8e048b0e12669a6b66.json` (1,239 B) | `4e9cf74fed4b2ee65301913596dabe68c595420a1979cf8e048b0e12669a6b66` |
| `backend/app/lab/trust/payments-55ec13cdbb273f902e7a26de03ae258581d51da348438f199de5301b8b8f1ece.json` (846 B) | `55ec13cdbb273f902e7a26de03ae258581d51da348438f199de5301b8b8f1ece` |

Note: the `payments-55ec13cd…` pin is **byte-identical to dev's existing
`backend/app/lab/trust/payments-v1.json`** (same SHA-256) — i.e. dev/r4's
current v1 manifest IS the Mac's archived pin for the old v1 contract
(release 2.0 sha `f808d8ae…`, `payments-http-v1`, no image block). The
`payments-4e9cf74f…` pin has the same content as the Mac's current
`payments-v1.json` except `grype_sha256` (`60f9a127…` vs `5467c9c5…`) — it is
the pre-re-scan pin. The Mac's current `payments-v1.json` was NOT copied
(shared file — see §2, M9).

### 1.3 Scripts (29 of the 31 Mac-only scripts added; 2 STOPPED on hash mismatch)

Added (all manifest-verified; full hashes as in dev/ now):

| File | SHA-256 |
|---|---|
| `scripts/scan_payments_releases.py` | `0003056c65633ed2d7905a2523017a2858cff93eb53ffff2798f1735fdf87e0e` |
| `scripts/verify_local_lab.py` | `a97df2e6e5847bae7cd86934711b00d02dd0ddb93a75aea5feb5979a2620ed38` |
| `scripts/run_local_recovery_lab.py` | `e5aaf7a5593fe931aea8ca8461098c15c9938b5f4736324ccb7df4cb6cbc5109` |
| `scripts/qualify_local_runtime.py` | `a0eedf0b09964dd97e839d4672755cc1925f95b8ffc8627d2231687f0f8f362e` |
| `scripts/qualification_manifest.py` | `1226a8d2a9447f8f6014e158ddd26a1bf1c359400ac05d416f2a227b977490af` |
| `scripts/audit_branch_dependencies.py` | `b6c208e4b9db52b22c6a7b8b03d735676be25b548ad43c84f58e97ef214a7a39` |
| `scripts/benchmark_branch_recheck.py` | `ad92c8d8591fae3e8cf232c55a71eb768090675ea16c2c4fecf97205cdd35f80` |
| `scripts/benchmark_summary_queries.py` | `7374333ccdd1ec35ddf24790126c396b01d763c880553b1a6bee306fefecba0d` |
| `scripts/benchmark_update_sequences.py` | `40c6d5239c21c5c97879d1b0a6aaa6bfe01c0d2d5a9dde717f02fbeb32712efa` |
| `scripts/benchmark_workspace.py` | `d0adfcda9b8afe21b7d3e2ef0e953c47252faea4c302bfe5cd24d8e3861cd57d` |
| `scripts/compare_engine.py` | `ca7179e2eaecaa8c7a2469a54d628e8904f2baa67bf32bf82c5b5b702611f371` |
| `scripts/compare_joint_scaling.py` | `bd9ed9d937b9f30b275e70eeb9e687164c8eecacae90e213ec48fe006420be2c` |
| `scripts/compare_scalability.py` | `334315892a5611e0c870133085d32cd56835534addfa6a4d587e7d475b0b5ccf` |
| `scripts/prepare_ui_qa.py` | `83303fce9117246122acc5d3fdf6b5031706d033847e2cde226a7cfec78950b8` |
| `scripts/profile_requalification.py` | `277cfdbe30db20d022dfcd72ba2b8ca8c2985cf017ab5e49115e55ee7db430cf` |
| `scripts/qualify_cloud_evidence.py` | `cd10ff8469de311bfbfd61dc9670c76a67d8b1823b78a9de321b58ec8db3564c` |
| `scripts/validate_authority_certificates.py` | `9645ba96e0546e41a0bf10f8031134cc2844e908efab7ff2c94718a4ad5548f7` |
| `scripts/validate_authority_recovery.py` | `36ac4a7ffcbf48824c620901daff7881d45afc5d55998b7a0116b79276535939` |
| `scripts/validate_combined_certificates.py` | `da1e0cfb44bc2628c8b2fe0fe9b8bb7a984b951aaa8111e5fb541256f9b5ee18` |
| `scripts/validate_delayed_validation.py` | `34072ccda2c1f6f9eb18aab8b3f541c5366cff36d4caf1a69a4236fc14e73e3e` |
| `scripts/validate_evidence_reviews.py` | `ffe1f18ab1564b4d5e8230abcc2ead59eb6d1971f2106f5060dc0ac6dc59632b` |
| `scripts/validate_external_recovery.py` | `6459edc88c687e9402976d29b13b09f456aa63cb21eb18b7aed1d3e09a4393e4` |
| `scripts/validate_hardening.py` | `088c32154e04c67fb249a33658f39e9c69d8b98e3f2f4b0d27fd955b283c6c6a` |
| `scripts/validate_joint_recovery.py` | `df5732b38f90ff32bc360eea49c237fa53a60bdb35cb441ccfbaa2b1751f53c1` |
| `scripts/validate_recovery.py` | `308382c284095d13176f2ee03f18495cb880be314e3c32b56cfe1d5ae3a1ec39` |
| `scripts/validate_recovery_closure.py` | `78a4c0fe2be69cfb7ba980612a325c5cf66be65c00a05a82d03926f5b3e6725b` |
| `scripts/validate_reference.py` | `499ca303ee78499658e2dfb2ed78484fe8a64ff216f2e2dbc7594a5c51cc34cf` |
| `scripts/validate_shared_key_certificates.py` | `720e170b1acf44969244b2af27b95700c1b56059609a82e484082a6493171c9a` |
| `scripts/validate_timing.py` | `790e3c2bd3d18113cf420bc7c6a92ca4c3609a6edc3c7fc4f8a04fa663ab00fa` |

**STOPPED — hash mismatch vs the Mac candidate manifest (Mac moved after the
manifest snapshot; NOT added to dev/, per the merge rule):**

| File | Observed SHA-256 (upload 2026-11-30 ~17:20 UTC) | Manifest SHA-256 | Mac mtime (UTC) |
|---|---|---|---|
| `scripts/qualify_operational_ui.cjs` (7,027 B) | `23a8bf2d44ba…` (full: see upload `E889ED96-6BDC-4896-924E-B089151AFCB8`) | `168199a95a37…` | 2026-11-30T16:27:32Z |
| `scripts/qualify_payments_browser.cjs` (7,413 B) | `0931d1d16f51…` (full: see upload `88FED5CD-15E7-4F9C-BBAC-AFCFEA02F3EC`) | `97622fea4850…` | 2026-11-30T16:27:40Z |

Both files were edited on the Mac at 16:27:32/40Z, after the candidate
manifest's snapshot of the tree — the manifest is stale for exactly these
two files. Action for the parent/Step 1: re-run
`scripts/qualification_manifest.py` on the Mac (or re-pull these two files
after the Mac settles) and re-verify before adding. Do NOT copy the
staging uploads blindly — their content is post-manifest and unverified
against any Mac-side fingerprint.

### 1.4 Adaptations made while adding

**None to file contents.** Zero adaptations were needed:
- `image_runtime.py` / `image_probe.py`: stdlib only; `image_runtime`
  loads its sibling `image_probe.py` via `Path(__file__).with_name(...)`,
  so the dev tree path is identical to the Mac path.
- `VulnerabilityExplorer.tsx` imports only `./components` (`Panel`);
  `RecoveryDependencies.tsx` imports only `./api`, `./components`
  (`DependencyGraph`, `ErrorBanner`, `Panel`, `GraphNode`) and
  `./pagination` (`useCollectionPage`, `PageControls`) — all exist in dev/
  with those exports (verified by grep before copying).
- The 5 lab scripts import `backend.app.lab.checker.verify_bundle`,
  `backend.app.lab.software.ROOT`, `backend.app.lab.execution.run_disposable_recovery`
  — all exist in dev/ (verified). `qualify_local_runtime.py` additionally
  needs `httpx` (present in the VM site-packages) and Docker/Compose at
  runtime (absent in VM — see §5).
- `qualification_manifest.py`'s `INPUTS` tuple references paths that do not
  exist in dev/ (`docs/`, `.env.example`, `README.md`,
  `demo-inventory-safe-complete.json`,
  `artifacts/validation/candidate-20261130/scans`). It uses `git ls-files`,
  so in dev/ it silently fingerprints only the paths that exist — no code
  change was made; the consequence is that a manifest produced in dev/ is
  not comparable to the Mac's manifest until those inputs exist. Recorded
  here, not "fixed", because the inputs question belongs to the Step 1
  decision on `docs/`/`README.md` (§4).
- `scan_payments_releases.py` needs `syft` + `grype` binaries at runtime
  (absent in VM); `qualify_local_runtime.py` needs Docker + Compose +
  Playwright at runtime (absent in VM). Both were added as code only;
  their runtime paths are unqualified in-VM (§5).

### 1.5 Files deliberately NOT added (staged only, in `/tmp/macmerge/mac/`)

| File | Mac SHA-256 (verified) | Why not added |
|---|---|---|
| `frontend/src/ResilienceLab.tsx` | `5f0fc7116df7927d626f8737cdd8ffbf3f7d91ae4fcdb4d7ba26e2d54d62a5fb` | **Shared file, not new.** The task list named it under "new files", but the recon report (§3a) proves dev/ already has it (14,170 B, SHA `5a09a8be…`). Overwriting wholesale is forbidden. It is a merge target — see M12. |
| `backend/app/lab/trust/payments-v1.json` | `cb3d21b0d941552b8845791c6eb7a99a1a8ab9a431bbe61c419fb46cf1790188` | **Shared file, not new.** Dev has v1 (`55ec13cd…`, see §1.2 note). The Mac file is the v2 trust manifest — merge target M9, not an overwrite. |
| `backend/tests/test_collection_lifecycle.py` | `b880a38c1398871d9cb0d1667c60db3b9a33ac336a1c1f5d3857e517ac214e41` | **Trialled, failed, not added.** Mac-only test (4,396 B, 6 tests). Trial run in dev/: **1 passed / 5 failed** (log `../acceptance/macmerge-test-collection-lifecycle.log`). It imports pre-r4 APIs that r4 renamed/removed. See M16 for the per-test adaptation notes. The trial file was removed from dev/ after the run. |
| `scripts/qualify_operational_ui.cjs`, `scripts/qualify_payments_browser.cjs` | see §1.3 | Hash mismatch vs manifest — STOPPED. |

## 2. Shared-file merge plans (DO NOT EDIT yet — plan only)

For each file: what the Mac adds (function + Mac line ranges), where it
belongs in dev/, the conflict with dev/r4 code, and the recommended
resolution. Diffs are preserved in `/tmp/macmerge/diffs/` (VM-ephemeral;
regenerate with `diff -u dev/<path> /tmp/macmerge/mac/<path>` while the
staging copies exist, or re-pull from the Mac).

### M1 — `backend/app/lab/checker.py` — Mac SHA `9fed6c9c23aab9ab1372b305b5904eb8f8b131b09cab0b03e4b6ffffd3e529a7`

Mac-only additions, all inside `_verify_software()` (Mac L408–~500;
dev anchor: `dev/backend/app/lab/checker.py:408` `def _verify_software`):
1. **Archived-manifest fallback** (Mac ~L416–424): if the selection's
   `manifest_sha256` does not match current `trust/payments-v1.json`, scan
   `trust/payments-*.json` for a historical file with that hash and verify
   against it; only raise `Unrecognized manifest revision` if none matches.
   *Depends on the archived pins added in §1.2.*
2. **Multi-point selection** (Mac ~L427–438): accept `point_observations`
   (plural) with points `{archive, backup}` and objective
   `freshest_backup`; single-point selections keep `{backup}` /
   `shortest_restore`. Adds a per-row `backup_timestamp` check against the
   point's `created_at`.
3. **Image-pin verification** (Mac ~L441–455): when an advisory observation
   carries `image_id`, verify the Grype report digest against the pin's
   `grype_sha256`, the recorded findings against the report's `matches`,
   the Grype DB `built` time against `collected_at`, `userInput` against
   the pin's `docker_id`, and `image_id` / `report_sha256` / `sbom_sha256` /
   `blocking` against the pin. Raises `Image scan digest mismatch` /
   `Image scan evidence mismatch` / `Image assessment mismatch`.
4. **Winner key** (Mac ~L474): `min(winners, key=(-backup_timestamp,
   restore_seconds, release, point))` — freshest backup first (was:
   lowest release string).
5. **Executed-image checks** (Mac ~L481–488): if the winner's service
   validation passed and an image was approved, require
   `service.isolation == {active_interfaces:['lo'], root_read_only:True,
   uid:65532, docker_socket_visible:False}` and
   `service.image_id == approved_image`; else `Image isolation observation
   mismatch` / `Executed image mismatch`.
6. **Transaction check** (Mac ~L490–494): for the `payments-http-write-v2`
   contract, require `service.transaction == {after:{version, count:3,
   cents:4125}, receipt:['qualification',125], created:True}`.

Conflicts: **none with dev/r4 logic** — dev's `_verify_software` is the
same function without these blocks; the Mac blocks are purely additive and
guarded by new fields (`point_observations`, `image_id`,
`payments-http-write-v2`) that dev's current `software.py` never emits.
Recommendation: **KEEP MAC (port all six blocks verbatim)** into dev's
`_verify_software`, together with M8 (software.py, which emits the new
fields) and M9 (trust v2, which the pins refer to). Order: M8 + M9 first,
then M1, then run `test_payments_release_runtime.py` with the Mac's
multi-point assertions (M16).

### M2 — `backend/app/lab/software.py` — Mac SHA `668deb78f8673d4251446e353ff28f3d77b32d3c19933d6d349511b65fd240aa`

Mac-only additions (dev anchors in `dev/backend/app/lab/software.py`):
1. **Image-aware release inventory** — `release_inventory()` (dev L20;
   Mac L24–60): imports `os`, `SubprocessError`, and `from . import
   image_runtime` (Mac L7–11). When `CSX_PAYMENTS_IMAGE_EVIDENCE` is set
   and the pin has an `image` block and the release digest matches,
   replaces the native advisory with `image_runtime.assessment(pin['image'])`
   and builds a `runtime_comparison` list (`Host CPython and SQLite` vs
   `Pinned image filesystem`: matches, high/critical, report SHA, DB built
   time). `advisory_status` becomes `recorded` when any release has an
   advisory (was always `unknown` unless… — dev always reports `unknown`).
   *Depends on §1.1 `image_runtime.py` (added) and M9 (image pins).*
2. **`assess_payments_backups(adapter)` REPLACES `assess_restored_payments(adapter, elapsed)`**
   (dev L45; Mac L62–145, +101 lines net): iterates
   `adapter.recovery_points` (dict of `{name: (path, estimate)}`) instead
   of the single `adapter.restored`/`adapter.backup_path`; each point gets
   its own schema/migration/integrity/authorized/restore_seconds/created_at
   (uses `adapter.point_creation[name]`); `DatabaseError` on a corrupt
   point yields `integrity: False` instead of raising. In image mode
   (`CSX_PAYMENTS_IMAGE_EVIDENCE` set) the native advisory for an imaged
   release is replaced by `image_runtime.assessment()`. Passes
   `objective="freshest_backup"` to `evaluate_pairs()` and emits
   `point_observations` (plural) instead of `point_observation`;
   `backup_sha256` is `None` when `adapter.backup_path` does not exist
   (was unconditional read). Service validation: copies the selected
   point's DB to `adapter.root / 'selected-release.db'` via
   `execution._backup()`, then — in image mode with an imaged pin —
   re-checks image admission (assessment present, not blocking, ≤24h old,
   manifest digest == approved, release digest == pin) and runs
   `image_runtime.execute()`; otherwise falls back to
   `validate_release_http()` on the copied DB. Catches
   `(OSError, ValueError, RuntimeError, SubprocessError,
   sqlite3.DatabaseError)`.
3. **`validate_release_http()` settle-probe transaction** (dev L100; Mac
   L146–~215): after the existing unauthenticated-401 + read check, if the
   release passes and its contract is `payments-http-write-v2`, POSTs
   `/settle-probe`, re-reads, and reads the SQLite receipt
   (`SELECT customer, amount_cents … WHERE orders.id=3`); `passed`
   requires `committed and receipt == ('qualification',125) and after ==
   {version, count:3, cents:4125}`. Returns `transaction: {after,
   receipt, created}` (new key; `None` for v1 contracts).
4. **`read_offline_advisory()` qualification-control + findings**
   (dev L163; Mac L221–~270): new `CSX_LAB_QUALIFICATION_CONTROLS=1`
   control path — when the index entry has `qualification_control is
   True` and the env flag is set, the runtime-version and Grype-DB
   freshness checks are skipped; otherwise they are enforced as before.
   Unknown severities no longer return `{}` immediately (flagged
   `unclassified`); the advisory is returned only if `blocking` is true
   or the entry is a qualification control — otherwise `{}` with the
   comment that the native inventory covers two components, not the full
   environment. Return value gains `findings` (list of
   `{id, severity, component, installed, fixed_versions, source_url}`),
   `report_sha256`, `qualification_control`.

Conflicts: dev's `assess_restored_payments` + its manifest-approval
plumbing (`trust_source: 'packaged payments-v1.json'`,
`workspace_approved_manifest`, `manifest_sha256`) are **preserved in the
Mac version** — the Mac function is a strict superset except for the
rename and the single-point → multi-point change. The rename is the one
real conflict: **callers must move together**. Known callers of
`assess_restored_payments`: `backend/app/lab/workflow.py` /
`execution.py` (check at merge time — the recon did not flag them as
differing, so dev's callers currently call the dev name). Recommendation:
**MERGE, Mac-led.** Port M2 items 1–4; rename the function to
`assess_payments_backups` and update all callers in the same change; keep
dev's manifest-approval plumbing (already present in Mac code — verify no
line is dropped in the port). Do NOT port the Mac's `read_offline_advisory`
control path without the Mac test assertions (M16) — the control exists
so qualification runs can use synthetic advisory evidence, and the test
pins the gate (`CSX_LAB_QUALIFICATION_CONTROLS` must be `1`).

### M3 — `backend/app/lab/postgres_adapter.py` — Mac SHA `764ab45685a67207e1ef3965fb067f1f50a29330167ea79fc60ba11dcfee1443`

Mac-only additions (dev anchors: `dev/backend/app/lab/postgres_adapter.py:265`
`_LocalBackend`, `:299` initdb):
1. **SCRAM auth for the local backend** (Mac L272, L296–301): `_LocalBackend.__init__(self, password)`
   stores the password; `initdb` uses `--auth=scram-sha-256
   --pwfile=/dev/stdin` with `(password + "\n")` on stdin, replacing
   dev's `--auth=trust`. The password passed in is the adapter's
   already-generated per-run superuser password (`self._super_password =
   secrets.token_hex(16)`, Mac L437 — same generation in dev), so **no new
   secret storage is introduced**; the password lives only in memory for
   the run and is never written to disk.
2. **Backend wiring** (Mac L456): `_LocalBackend(self._super_password)`
   instead of `_LocalBackend()`.
3. **Cleanup on failed start** (Mac L465): `__enter__` failure path calls
   `self.cleanup()` instead of `self.stack.close()`.
4. **Role creation on the restore server** (Mac L493–498): when the
   restore server differs from the workload server (two-server Docker
   case), `APP_ROLE` and `RECOVERY` roles are created on the restore
   server too, with the same per-run passwords (previously only the
   workload server got them — a restore-server login would fail).

Conflicts: **none in code structure** — dev's file is identical except
these four hunks (10 Mac-only / 4 dev-only lines). The conflict is a
**policy decision, not a code conflict**: dev's `--auth=trust` means any
local process can connect as `postgres` to the lab cluster without a
password; Mac's SCRAM requires the per-run password for every connection.
Recommendation: **KEEP MAC (SCRAM)** — strictly stronger, and the lab
creates real clusters that hold restored payment data; trust auth is only
defensible while the cluster is single-user and short-lived, and the Mac
has already proven the SCRAM path end-to-end (Docker Postgres ran on the
Mac 2026-11-30 morning and evening; `postgres-docker.log` in §5). The
one cost: any dev/VM test or script that connects to a lab cluster
without a password must pass the superuser password instead — check
`backend/tests/test_postgres_lab.py` and
`scripts/run_postgres_lab_acceptance.py` at merge time (the Mac's own
test file already accommodates this — see M16). **Parent decision needed
only if there is a reason to keep trust auth; default is Mac's SCRAM.**

### M4 — `backend/app/database.py` — Mac SHA `c6a6813eb9116ee7d5194c1cd40700b8cf76617ac501ab6f9703f6c843903531`

Mac-only additions (dev anchors: `dev/backend/app/database.py:418` `audit`,
`:424` `migrate_database`):
1. **Write-time telemetry sanitization** (Mac L291–295): `@event.listens_for(TelemetryEvent, "before_insert")` +
   `"before_update"` → `sanitize_telemetry()` redacts `message` via
   `redact_text` and `details` via `redact_obj` on every write. This closes
   the **write path**; r4's F5 is view (read) redaction only.
2. **`finish_collection_job(db, job, status)`** (Mac L405–415): for
   `sbom_scan` jobs sets the scan row `status` + `error` ("Job interrupted"
   / "Job cancelled"); for `collection` jobs sets the run row `status` +
   `finished_at`. Note the Mac version does **not** set `finished_at` on
   the scan row — dev's migration 0009 added `SbomScan.finished_at`, so
   the merged version should set it (see below).
3. **`audit()` one-liner** (Mac ~L418): `redact_obj(details or {})` —
   behaviourally identical to dev's `redact_obj(details) if details else
   {}`; cosmetic only.

Conflicts (Mac is **pre-r4** here — the diff is dominated by dev-only
content that must be kept): Mac **lacks** `CollectionRoot` (migration
0008), `SbomScan.correction_notice` + `finished_at` (G2 / migration
0010), and the changed audit-details handling. **KEEP DEV for all model
definitions.** Recommendation: **MERGE — port only items 1–2.**
- Port the sanitize hook verbatim, but verify it composes with the
  Step 1 worker's concurrent R1 work (`target_sealed` on `SbomScan`,
  migration 0011) — the hook touches only `TelemetryEvent`, so no direct
  interaction, but both changes land in the same file; coordinate the
  edit order with the Step 1 worker.
- Port `finish_collection_job` with one fix: set `scan.finished_at =
  time.time()` for `sbom_scan` jobs too (dev's 0009 column exists; the
  Mac version predates it). Reconcile with r4's F7 terminal-state handling
  (dev `worker.py` `_fail_orphaned_collection_rows` + `_mark_scan_cancelled`
  in `service.py`): `finish_collection_job` must be the **single**
  terminal-state writer used by both the lease-expiry path (M6) and the
  cancel path (M5) — do not leave two competing implementations.

### M5 — `backend/app/main.py` — Mac SHA `5e7bb8591f88931978bcdff0bb340543637bb7e7c6cafb23abbb64e191576b1d`

**Do not edit until the Step 1 worker's SbomScan.target change (~line 731)
lands and is verified** — it is editing this file now. Merge after, against
current dev/.

Mac-only additions (line numbers are Mac-file lines):
1. **Data-source list filter** (Mac ~L524): list excludes
   `status == "removed"`.
2. **Data-source create** (Mac ~L527–540): validates `body.path` via
   `boundaries.approved_path` and postgres DSNs via
   `approved_postgres` *before* owner check ordering changes; calls
   `create_data_source(...)` without `settings=` (pre-r4 signature).
3. **Data-source delete** (Mac ~L567–585): soft-delete — checks job
   admission (`reserve_job_admission`), 404s on missing/removed, 409s if
   an active collection job exists for the source, then sets
   `status="removed"`, `enabled=False`, clears `config_sealed`, zeroes
   schedule, audits `data_source.deleted`. **Replaces dev's
   `remove_data_source` + `SourceRemovalConflict` path and dev's three
   `/api/collection-roots` endpoints (Mac has no collection-roots
   endpoints at all).**
4. **Data-source test/sync** (Mac ~L587–625): 404 on removed, 409 if
   paused, `reserve_job_admission` on sync; sync no longer returns the
   existing job (always creates a new one). Drops dev's per-kind
   `postgres_db` owner checks on test/sync (Mac checks owner only at
   create for postgres).
5. **POST `/api/telemetry/repair`** (Mac L635–652, owner-only): re-redacts
   stored telemetry in cursor pages (`after`, `limit` ≤ 500), returns
   `{examined, changed, next_cursor}`. **Dev's equivalent is POST
   `/api/admin/telemetry-redaction-repair`** (full-scan, returns
   `{scanned, repaired}`) — same purpose, different shape.
6. **Telemetry + SBOM-scan `source_id` filters** (Mac ~L660–710): `GET
   /api/telemetry?source_id=…` and `GET /api/sbom-scans?source_id=…`
   with cursor scoping.
7. **SBOM-scan create** (Mac ~L693–710): validates via `approved_path`
   (pre-r4), audits the **raw** `body.target` (pre-r4 redaction gap —
   dev audits `redact_text(body.target)`; the Step 1 R1 change seals it
   at storage — do NOT port the raw audit), creates the job in the same
   session (no separate `save_job` session).
8. **Local-lab gate + flag** (Mac L874, L897): `POST /api/jobs/local-lab`
   409s unless `settings.local_postgres_lab` when `adapter == "postgres"`;
   `GET /api/lab/releases` returns `local_postgres_lab` in the payload.
9. **Job-cancel finalization** (Mac ~L1047–1052): on cancel, calls
   `finish_collection_job(db, record, "cancelled")` (M4 item 2) instead
   of dev's F7 `_mark_scan_cancelled` for queued SBOM scans.

Conflicts: this is the highest-conflict file (277 dev-only vs ~60
Mac-only lines). **KEEP DEV** for: collection-roots endpoints + model
(r4 migration 0008), G2 requalification endpoints, r4 data-collection
routes, the F7 queued-scan cancel path (`_mark_scan_cancelled`), the
`redact_text(body.target)` audit / R1 sealed storage, `settings=` /
`on_cancel` service signatures. **KEEP MAC** for: items 1, 6, 8, and the
soft-delete *semantics* of item 3 (409 on active job) — but implemented
through dev's `remove_data_source` (check whether dev's version already
409s; if not, add the active-job check there rather than replacing the
endpoint). **MERGE with care** for: items 2, 4 (Mac's `approved_path` /
`approved_postgres` pre-validation vs dev's F2/F3 create-time rejection —
dev's is the r4-correct one; port only the `removed`/`paused` guards),
item 5 (keep ONE repair endpoint: dev's `/api/admin/telemetry-redaction-repair`
is the r4 shape — add cursor pagination to it if the Mac's paged shape is
wanted, do not keep both), item 7 (keep dev's flow; port only the
same-session job creation if it fixes a real race — verify first), item 9
(unify on `finish_collection_job` per M4, but keep dev's F7
`_mark_scan_cancelled` behaviour for the queued-scan case until the
unified function is proven to cover it — the Mac version does not set
`finished_at` on scans, see M4).
Recommendation: **MERGE, dev-led, endpoint by endpoint, with a
line-diff in hand** — several Mac "additions" may already exist in dev
under different code (e.g. SBOM list filtering) and only look Mac-only
textually. Do this merge last among the backend files, after M4/M6/M7.

### M6 — `backend/app/worker.py` — Mac SHA `a4554f7b9a190ba18ed26b2a02da20fb1bc09087977f24122aec998507ef6f3c`

Mac-only additions (dev anchors: `dev/backend/app/worker.py` `claim()`,
lab branch, `run_once` cancel path):
1. **Lab adapter/scenario params** (Mac L222–226): reads
   `params.get("adapter", "sqlite")`, 409-style `ValueError("Unsupported
   local recovery adapter")` unless sqlite, or postgres with
   `self.settings.local_postgres_lab`; calls `run_lab(..., adapter=adapter,
   backend="local" if adapter == "postgres" else None, scenario=params.get("scenario", "data_deletion"))`.
   *Depends on M7 (config flag) + schemas M7-equivalent (LocalLabJob
   adapter/scenario fields).*
2. **`finish_collection_job` calls** (Mac L109–111 in `claim()` lease-expiry
   path with `"failed"`; Mac L319–320 in the cancel path with
   `"cancelled"`). *Depends on M4 item 2.*
3. **`job_id=` plumbing** (Mac ~L274–295): `run_collection(..., job_id=job_id)`
   and `run_sbom_scan(..., job_id=job_id)` — the Mac service uses the job
   id for progress/cancel; dev's r4 service uses `settings=` +
   `on_cancel=self._should_cancel(job_id)` instead.

Conflicts: **Mac deletes dev's r4 F7 machinery** — `_should_cancel()`
(throttled cancel check) and `_fail_orphaned_collection_rows()` are
absent from the Mac file, and the Mac's `run_collection`/`run_sbom_scan`
calls drop `settings=` and `on_cancel=`. The Mac is pre-r4 here; its
`finish_collection_job` calls are the *older, simpler* version of the
same idea. Recommendation: **MERGE — keep ALL of dev's F7 machinery
(`_should_cancel`, `_fail_orphaned_collection_rows`, `settings=`,
`on_cancel=`), and ADD Mac items 1–2 only.** For item 2, decide once
whether lease-expiry/cancel finalization goes through
`finish_collection_job` (M4) or stays in `_fail_orphaned_collection_rows`
+ `_mark_scan_cancelled`: the two overlap, and the merged code must have
exactly one writer per row/state. Recommended: route both paths through
the (fixed, M4) `finish_collection_job`, and delete
`_fail_orphaned_collection_rows` only after the backend suite proves the
replacement covers the orphan cases. For item 3, do NOT port the Mac
`job_id=` call shape — dev's `on_cancel` mechanism is the r4-correct one;
check whether dev's service needs `job_id` for anything the Mac test
relies on (see M16) before deciding.

### M7 — `backend/app/config.py` + `backend/app/schemas.py` — Mac SHAs `2e8c69d7f491b18a3230203b47daf19912da0c56c91c55c0339384a601daa227` / `831bb18ebfc2b2e74b44c8ce7d4aa704370a35f8a29ad2d4fec842b3825de630`

- **config.py** (Mac L21, L53): `local_postgres_lab: bool = False`, set
  from `CSX_LOCAL_POSTGRES_LAB == "1"`. Dev has no such flag. **KEEP MAC
  (port both lines verbatim).** This flag gates the entire Postgres lab
  (M3/M5/M6); without it the Mac lab program cannot run against dev code.
  Open question (parent): keep the gating, or make the Postgres lab
  unconditional? Default recommendation: keep the gate — it is the Mac's
  tested shape, and the VM/Postgres qualification needs an explicit
  opt-in while Docker is absent.
- **schemas.py** `LocalLabJob` (Mac L367–369): add `adapter:
  Literal["sqlite", "postgres"] = "sqlite"` and `scenario:
  Literal["data_deletion", "backup_integrity_failure",
  "wrong_business_data", "backup_unavailable"] = "data_deletion"`.
  **KEEP MAC (port both fields).** Conflict: Mac **lacks** dev's
  `CollectionRootCreate` (r4, at the end of the file) — **KEEP DEV** for
  that class; add the two fields above it. Note the Mac file also drops
  the trailing `CollectionRootCreate` — do not reproduce that deletion.

### M8 — `backend/app/data_collection/live_env.py` — Mac SHA `8ce24ade72187db356138524463f299483108fcfa093f13756eb0a8b001ccc97`

Mac-only addition (Mac L64–71, in the tick path; dev anchor:
`dev/backend/app/data_collection/live_env.py` tick function): storage
cap — `CSX_LIVE_MAX_TRANSACTIONS` (default 100000) and
`CSX_LIVE_MAX_BYTES` (default 256 MiB); when count or on-disk size is
reached, the env stops with `health = {"status": "storage_limit", ...}`
and the tick returns `None`. **KEEP MAC (port the cap).**
Conflict: the Mac file **removes dev's redaction** — it drops the
`from .redact import redact_obj, redact_text` import and logs raw
`message`/`details` (customer/operator values in plaintext). That is a
pre-r4 redaction gap (r4 F5), and the Mac's own write-time hook (M4
item 1) would re-redact on write — but relying on the hook to clean up
after a deliberately unredacted write is fragile. Recommendation:
**MERGE — port the storage cap, keep dev's `redact_text`/`redact_obj`
calls exactly as they are.** Do not port the Mac's redaction removal.

### M9 — `backend/app/lab/trust/payments-v1.json` — Mac SHA `cb3d21b0d941552b8845791c6eb7a99a1a8ab9a431bbe61c419fb46cf1790188`

Mac changes vs dev (`55ec13cd…`): release `2.0` sha `f808d8ae…` →
`0a466f1ce6788ddeb55d77afb54736c02a56356848aecdb8ce4e00b58a748e6c`,
`validation_contract` `payments-http-v1` → `payments-http-write-v2`,
plus an `image` block: `image_id`
`sha256:c0c013f25e0219a86aa39cbe88d08b99766e07e27491c166541c6daae2c1bea5`,
`docker_id`
`sha256:e734313619d2dd0defb575f3d69f2035d27201e62d9faeadde4219bbcf9b6b21`,
`sbom_sha256`
`382aa2bedf00e74389a47407380d764030eaa4b39b45d577b75e24b29484321e`,
`grype_sha256`
`5467c9c589ba446d55d20c118430a7ec579d4fd1a5a67601027f2fd759feedf4`.
Releases `1.0` (`99b88cd7…`) and `3.0` (`5af9912c…`) are unchanged.
**KEEP MAC (replace the file content with the Mac version)** — the v2 pins
are what today's scanner evidence (§5) is built against; dev's v1 manifest
is stale for the image program. Preconditions: M1/M2 (checker/software)
must land in the same change, because dev's current `software.py` /
`checker.py` do not understand the `image` block or the `write-v2`
contract — replacing the manifest alone would break
`release_inventory()` / `verify_bundle()` expectations (dev's
`payments-2.0.py` fixture is the old 1,130 B file without the settle-probe
endpoint; the Mac's is 1,775 B with `do_POST /payments/settle-probe` —
see M10). **The archived pins added in §1.2 are what make this safe:**
Mac's checker falls back to archived pins for old manifest revisions,
so bundles verified against the old manifest stay verifiable after the
swap. Verify after the swap: `release_inventory()` reports `2.0` as
`verified`, and the existing lab tests still pass.

### M10 — `backend/app/lab/releases/payments-2.0.py` (differing, NOT pulled as new)

Mac adds `do_POST /payments/settle-probe` (+645 B; Mac 1,775 B vs dev
1,130 B; Mac SHA `0a466f1ce6788ddeb55d77afb54736c02a56356848aecdb8ce4e00b58a748e6c`
— note this digest IS the release sha pinned in the Mac trust manifest).
**KEEP MAC (port the settle-probe handler).** No conflict: dev's file is
the same fixture without the endpoint. This is a precondition for M9
(the v2 contract requires the settle transaction) and for M1 item 6 /
M2 item 3. Note the fixture contains demo-only credentials by design
(see the reference-app README added in §1.1) — the lab overrides the
token per run.

### M11 — `backend/app/lab/adapter.py`, `backend/app/lab/workflow.py` (differing, small)

- `adapter.py` (Mac SHA `ee1e7d96e673…`, 8 Mac-only lines): recovery-point
  timing additions. **MERGE** — port the timing lines; no conflict found
  in the recon diff.
- `workflow.py` (Mac 33 bytes smaller; not line-diffed in recon):
  **eyeball the diff in Step 1** before deciding; likely trivial.
  Both files were pulled to `/tmp/macmerge/mac/` for the diff; the Step 1
  worker should re-pull them fresh (the Mac is a moving target).

### M12 — `frontend/src/ResilienceLab.tsx` — Mac SHA `5f0fc7116df7927d626f8737cdd8ffbf3f7d91ae4fcdb4d7ba26e2d54d62a5fb`

Mac-only additions (dev anchor: `dev/frontend/src/ResilienceLab.tsx`):
1. **VulnerabilityExplorer wiring** (Mac L1, ~L131): imports
   `VulnerabilityExplorer, type RuntimeComparison` and renders
   `<VulnerabilityExplorer releases={software.releases} />` under the
   Payments releases panel. *Depends on §1.1 (file added) and M2 item 1
   (`runtime_comparison` / `advisory` in the release payload).*
2. **`SelectionEvidence` component** (Mac ~L22–49): replaces dev's inline
   software-selection table in both the partial-evidence and full-evidence
   branches — shows selected release + point, qualification-control note,
   per-pair Backup column, service/transaction evidence (`<details>` with
   unauthenticated denial, initial payments, after-write counts, DB
   receipt, Grype report SHA). Also widens the `Run` type
   (`selected?: {release, point, observed_sha256}`,
   `advisory_observations`, `service_validation.transaction`,
   `pairs[].point`).
3. **Adapter/scenario launch controls** (Mac ~L94–125): `adapter` /
   `scenario` state, `Database engine` select (SQLite/PostgreSQL, shown
   only when `software.local_postgres_lab` is true), `Failure scenario`
   select (4 scenarios), and `launch()` POSTs `{..., scenario, adapter}`.
   The `Release` type gains `runtime_comparison?` / `advisory?`; the
   `/lab/releases` state gains `local_postgres_lab?`.
4. **Copy changes**: `PageHeading` loses `eyebrow` + `description`
   (Mac L~128); "Observed recovery" → "Observed recovery (database)" (2
   places); the long "Each run creates fresh private databases…" paragraph
   is removed; per-release advisory `<details>` (findings count, Grype
   version/date, findings list) added inside the digests cell.

Conflicts: dev adds 67 lines of r4-era lab UI changes (keep). The
`PageHeading` description removal and the paragraph removal are Mac-side
copy edits from the 2026-11-30 02:34Z touch — **do not port the copy
removals blindly**; the redesign-era descriptions in dev are intentional.
Recommendation: **MERGE — port items 1–3 verbatim; for item 4 port only
the per-release advisory details; keep dev's PageHeading copy and the
disclaimer paragraph** (they are dev-side content, not conflicts).
Preconditions: M2 item 1 (payload fields), M5 item 8 (`local_postgres_lab`
in `/lab/releases`), M7 schemas (adapter/scenario accepted by the API).

### M13 — `frontend/src/App.tsx` — Mac SHA `585ec01615e30149975b2ee6a03b50a01149637b3474d14de3a435e07894a1ed`

Mac-only additions:
1. `import { RecoveryDependencies } from './RecoveryDependencies'` and
   rendering `<RecoveryDependencies />` on the Digital Twin page.
   *Depends on §1.1 (file added).*
2. Overview compact-stat loop: all 8 stats (Inventory snapshots,
   Inventory resources, Recovery contracts, Saved assessments, Data
   sources, Telemetry events, SBOM findings, Live transactions) rendered
   from one array with `'Unavailable'` fallback — this **already combines**
   dev's 4 hardcoded metrics + 4 Stat rows, so the Mac's Overview is a
   strict superset in content.
3. PageHeading `description` props removed from Containment / Recovery /
   Hardening / Monitoring / Evidence / Digital Twin pages; workspace
   footer removed; Twin null-array coercion (G1) removed.

Conflicts: dev's Overview stats + footer are r4 redesign content; Mac's
Twin code is pre-G1 (removes the null-array guards — **do NOT port that
removal**; dev's G1 hardening stays). Recommendation: **MERGE — port
items 1–2; keep dev's PageHeading descriptions, footer, and Twin
null-coercion.** The Overview loop (item 2) is safe to adopt as written
because it renders the same 8 values dev already shows.

### M14 — `frontend/src/types.ts` + `frontend/src/DataSources.tsx`

- **types.ts** (Mac SHA `ea396a83bf6309e4d1b1508c724bfd31119bf71a5d313d8f74e00bfe9a46146f`):
  Mac's only genuine addition is `summary.assessment_ids?: string[]` in
  `CollectionRun.summary`. Everything else in the Mac diff is pre-G1
  (non-nullable `number` counts, no `CollectionRoot` interface). **KEEP
  DEV as base; port only `assessment_ids`** — and only if the API still
  emits it (check against the Mac `service.py` summary shape in Step 1;
  the Mac file was not pulled for this — re-pull if needed).
- **DataSources.tsx** (Mac SHA `96e9ae0e055608d0340a1434469adc88908ee95eb09fbdd9d3db66db8c9d9617`):
  dev adds 171 lines of G1 hardening (nullable-count helpers,
  remove-source modal, `CollectionRoot` import, add/test/remove flows);
  Mac's 50 lines are pre-G1 variants. **KEEP DEV as base.** Eyeball the
  Mac-only lines in Step 1; none looked like a genuine feature in the
  recon diff (mostly older non-nullable variants).

### M15 — Small frontend diffs (`Assessments.tsx`, `Contracts.tsx`, `Inventory.tsx`, `Recoverability.tsx`, `components.tsx`, `InventoryImport.tsx`)

1–2 line copy/layout diffs each (2026-11-30 02:34Z touch). **KEEP DEV;**
eyeball the diffs in Step 1 before dismissing (they are small enough to
reconcile by hand). Note `components.tsx` in the recon's identical list
refers to the design-system file; the differing `components.tsx` here is
`frontend/src/components.tsx` (2-line diff).

### M16 — Tests (merge per-file; small diffs)

- **`backend/tests/test_postgres_lab.py`** (Mac SHA `d2cdd7da7f8245b53d1b2c1080f42920070c66f64d29cc80f78590d71d8c3b0c`):
  Mac replaces the two `@pytest.mark.skipif(docker_available(), …)` guards
  with `monkeypatch.setenv("PATH", "")` (forces the docker lookup to
  fail) for `test_postgres_adapter_reports_unsupported_without_docker`
  and `test_workflow_postgres_reports_unsupported_without_docker`. **KEEP
  MAC** — the monkeypatch version runs the negative path on every machine
  instead of skipping where Docker exists. Requires M3 (the adapter must
  raise `PostgresUnsupported` for the docker backend when the binary is
  absent — verify dev's adapter does this).
- **`backend/tests/test_integrated_lab.py`** (Mac SHA `58b4924fc937e1d5f81cc83e9ff82cb43262f7ac726a6b36d886d3b28cf74aad`):
  Mac adds 422-rejection assertions for client-supplied lab-job fields
  (`artifact`, `image_id`, `approved_manifest`, `advisories`, `command`,
  `mounts`, `network`) — i.e. the API must reject any attempt to inject
  lab internals. **KEEP MAC (port the 3 added lines).** This is a
  security assertion worth having regardless of the merge.
- **`backend/tests/test_payments_release_runtime.py`** (Mac SHA `ad7dba6482680da131c967af3333da21bf1ebc9eb70558cc6fec39a78cdf0064`):
  Mac adds the `qualification_control: True` index entry + the
  `CSX_LAB_QUALIFICATION_CONTROLS` gate assertions (control off → advisory
  is `{}`; on → bundle runs), multi-point assertions (`{p['point'] for p
  in protected['pairs'] if p['decision'] == 'eligible'} ==
  {'archive','backup'}`, `protected['selected']['point'] == 'backup'`),
  and the transaction receipt assertion
  (`service_validation['transaction']['receipt'] == ['qualification',125]`).
  **KEEP MAC (port all)** — but only together with M1/M2/M9/M10, which
  produce the fields being asserted.
- **`backend/tests/test_collection_lifecycle.py`** (Mac SHA `b880a38c1398871d9cb0d1667c60db3b9a33ac336a1c1f5d3857e517ac214e41`):
  **NOT added — needs adaptation first.** Trial run in dev/ this session:
  **1 passed / 5 failed** (log
  `../acceptance/macmerge-test-collection-lifecycle.log`). The passing
  test is `test_interrupted_scan_is_terminal_after_restart`. Failures:
  1. `test_promotion_failure_rolls_back_discovery` — after the monkeypatched
     `_promote_inventory` raises, a `CollectedResource` row still exists
     (r4's `run_collection` does not roll back already-promoted rows the
     way the Mac's did). Adaptation: decide the r4-correct rollback
     semantics first; do not just weaken the assertion.
  2. `test_pause_after_queue_prevents_discovery` — expects `DELETE
     /api/data-sources/{id}` → 409 with a queued job; dev returns 204
     (dev's `remove_data_source` path does not check for active jobs).
     Adaptation: add the active-job 409 to dev's delete path (see M5
     item 3), then this test should pass.
  3. `test_cancel_running_scanner_terminates_owned_process` —
     `AttributeError: module 'backend.app.data_collection.boundaries' has
     no attribute 'checkpoint'` (r4 renamed/removed it). Adaptation:
     find the r4 equivalent (or re-add a checkpoint hook) and update the
     test's import/call.
  4. `test_collector_excludes_credential_files_and_redacts_log_blocks` —
     `ImportError: cannot import name '_read_log_lines' from
     'backend.app.data_collection.adapters'` (r4 renamed it). Adaptation:
     find the r4 log-reading helper name and update the test.
  5. `test_postgres_request_checks_operator_gate` — expects `POST
     /api/jobs/local-lab` with a postgres adapter → 409; dev returns 422
     (dev's `LocalLabJob` has no `adapter` field, so Strict validation
     rejects it). **This one should pass once M7 (schemas) + M5 item 8
     (gate) land — no test change needed.**
  Owner for the adaptation: Step 1 (per recon open question 4).

## 3. Verification performed in this pass

| Check | Result | Log |
|---|---|---|
| Mac reachability | Mac online for the whole pass; last device call ~17:45 UTC succeeded | — |
| Hash verification (32 source files) | 32/32 MATCH vs Mac candidate manifest (full SHA-256) | §1 tables |
| Hash verification (9 scan evidence files) | 9/9 MATCH vs manifest; content cross-checked against Mac trust pin (image_id, docker_id, sbom/grype SHA, Grype DB valid, 6 matches, no ignoredMatches, 30 SBOM artifacts incl. `sqlite-libs` + `python-3.15-runtime`) | `dev/evidence/mac-20261130/README.md` |
| Hash verification (3 non-manifest evidence files) | Hashes recorded at copy time (no manifest cross-check exists): osv-requests `1806b80d…`, postgres-docker.log `fa464480…`, postgres-discovery `6e461270…` | `dev/evidence/mac-20261130/README.md` |
| Frontend suite (`node --test tests/*.test.mjs`, dev/frontend) | **105/105 pass** — identical to the qual-r4 baseline run (105/105) done this session for comparison | `../acceptance/macmerge-frontend.log` |
| Backend lab suites (`test_integrated_lab.py`, `test_local_recovery_lab.py`, `test_postgres_lab.py`, `test_payments_release_runtime.py`) | **64 passed, 0 failed** (58.82 s) | `../acceptance/macmerge-backend-lab.log` |
| `image_runtime.assessment()` vs copied evidence + Mac pin | Returns dict: 6 findings (Low/Medium/Negligible), `blocking: False`, `image_id` matches pin, `covered_components: ['cpython','sqlite']`. Fail-closed: `None` with no `CSX_PAYMENTS_IMAGE_EVIDENCE`, `None` with tampered `grype_sha256` | `../acceptance/macmerge-image-runtime.log` |
| `image_runtime.execute()` | `FileNotFoundError: 'docker'` — Docker absent in VM; **unqualified in-VM, expected** (§5) | `../acceptance/macmerge-image-runtime.log` |
| `tsc --noEmit` (dev/frontend) | Clean, exit 0, no errors mention the new files | `../acceptance/macmerge-tsc.log` |
| `py_compile` all added .py files (lab + 29 scripts) | All compile OK | — |
| Script import checks | `checker.verify_bundle`, `software.ROOT`, `execution.run_disposable_recovery` import OK in dev; `scripts/verify_local_lab.py --help` prints usage | — |
| `test_collection_lifecycle.py` trial | 1 passed / 5 failed → NOT added (see M16) | `../acceptance/macmerge-test-collection-lifecycle.log` |
| Full backend suite | **Not run** (task scope: focused suites only) | — |
| qual-r4 untouched | Verified: no `image_*` files under `qual-r4/backend/app/lab/`; shared-file hashes re-checked at end of pass | §0 |

Test-infrastructure notes (replica-only, not Mac content): `dev/frontend`
had no `node_modules` (the r4 run used `qual-r4/frontend/node_modules`),
so `npm ci` was run in `dev/frontend` (72 packages, 3 s, lockfile
unchanged) and the replica-only `.venv` shim (`dev/.venv/bin/python`,
byte-identical to `qual-r4/.venv/bin/python`, labelled "NOT part of the
Mac repo, do not port") was created so the 3 test files that spawn
`.venv/bin/python` can run. Without the shim the frontend suite showed
96 pass / 3 file-level failures (`spawnSync .venv/bin/python ENOENT`);
with it, 105/105. Neither artifact changes application behaviour.

## 4. Open questions / decisions for the parent (not blockers for this pass)

1. **Postgres-lab auth (M3): keep Mac's SCRAM or dev's trust?** Recommended:
   Mac's SCRAM (strictly stronger; already proven on the Mac). Default to
   Mac unless a reason to keep trust emerges.
2. **Keep the `CSX_LOCAL_POSTGRES_LAB=1` gate (M7) or make the Postgres lab
   unconditional?** Recommended: keep the gate (tested shape; explicit
   opt-in while Docker is absent in some environments).
3. **Copy `docs/` (55 files) + `README.md` + `demo-inventory-*-complete.json`
   into dev/ as reference, or leave Mac-only?** Recon C22 recommended
   copying `README.md` + `docs/local-candidate-qualification.md` +
   `docs/integrated-local-lab-20261129.md` as reference. Not done in this
   pass (out of the lab-files scope); the two `.cjs` STOP files (§1.3)
   also belong to this decision round.
4. **Who adapts `test_collection_lifecycle.py` (M16)?** Recon open
   question 4 — needs an owner in Step 1.
5. **Single terminal-state writer (M4/M6):** `finish_collection_job` vs
   dev's `_fail_orphaned_collection_rows` + `_mark_scan_cancelled` — pick
   one writer per row/state in the merge; recommended: route through the
   fixed `finish_collection_job` and prove it with the backend suite
   before deleting the r4 helpers.
6. **`qualification_manifest.py` INPUTS in dev/ (§1.4):** harmless as-is
   (skips missing paths), but a dev-produced manifest is not comparable
   to the Mac's until the docs/README/demo inputs exist — ties to
   question 3.

## 5. Docker / scanner evidence inventory (P7)

### 5.1 What the Mac proves (from the recon report §4, re-verified where copied)

| Mac path | Size | Mtime (UTC) | What it proves | Copied to dev/? |
|---|---|---|---|---|
| `backend/app/lab/image_runtime.py` | 4,705 B | 2026-11-29T12:40:05Z | Policy-compliant Docker execution: `assessment(pin)` validates pinned Syft SBOM + Grype report; `execute()` runs `docker create --pull=never --network=none --read-only --cap-drop=ALL --security-opt=no-new-privileges --pids-limit=20 --memory=128m --cpus=1 --user=65532:65532`, bind-mounts only a run-owned SQLite copy, verifies the settle transaction (order 3, 125¢, count 3, 4,125¢) | **Yes (§1.1)** |
| `backend/app/lab/image_probe.py` | 2,349 B | 2026-11-29T12:36:25Z | Runs inside the image: `/payments.py` digest, isolation (only `lo`, root read-only, non-root uid, no docker socket), 401 unauthenticated, authenticated read, settle-probe | **Yes (§1.1)** |
| `backend/app/lab/releases/Dockerfile` | 226 B | 2026-11-29T12:36:25Z | Pinned Chainguard base `cgr.dev/chainguard/python@sha256:996a…`, non-root `USER 65532:65532`, `ENTRYPOINT python -I -B` | **Yes (§1.1)** |
| `backend/app/lab/trust/payments-v1.json` | 1,239 B | 2026-11-30T16:19:36Z | Trust manifest v2: `payments-http-write-v2`, image pins (see M9) | **No — shared file (M9)** |
| `artifacts/validation/candidate-20261130/scans/payments-image.sbom.json` | 1,460,295 B | 2026-11-30T16:18:58Z | Syft SBOM of the payments image, re-inventoried today | **Yes — `dev/evidence/mac-20261130/payments-image/`** |
| `artifacts/validation/candidate-20261130/scans/payments-image.grype.json` | 42,127 B | 2026-11-30T16:19:00Z | Grype report for the payments image, today (6 B larger than the 2026-11-29 copy — a re-scan, not a copy) | **Yes — same dir** |
| `artifacts/validation/candidate-20261130/scans/native/*.cdx.json` (3) | 1,056 B each | 2026-11-30T16:19:01–03Z | CycloneDX SBOMs for 3 release digests (`0a466f1c…`, `8cbeb3c4…`, `99b88cd7…`) | **Yes — `dev/evidence/mac-20261130/native-scans/`** |
| `artifacts/validation/candidate-20261130/scans/native/*.grype.json` (3) | 259,750–259,751 B each | 2026-11-30T16:19:02–05Z | Grype reports for the same 3 digests, today | **Yes — same dir** |
| `artifacts/validation/candidate-20261130/scans/native/index.json` | 1,697 B | 2026-11-30 | Index of the native scans | **Yes — same dir** |
| `artifacts/validation/qualification-20261130/osv-requests.json` | 1,455 B | 2026-11-30T02:41:49Z | Only `*osv*` file on the Mac — recorded live OSV requests, morning run | **Yes — `dev/evidence/mac-20261130/`** |
| `artifacts/validation/candidate-20261130/postgres-docker.log` | 1,070 B | 2026-11-30T16:28:20Z | Docker Postgres ran on the Mac this evening (also `qualification-20261130/postgres-docker.log` 02:46:33Z and `candidate-20261130/final/postgres-docker.log` 16:32:01Z — same 1,070 B content) | **Yes — `dev/evidence/mac-20261130/`** (candidate copy) |
| `artifacts/validation/qualification-20261130/postgres-discovery.json` | 2,423 B | 2026-11-30T02:43:41Z | Live Postgres discovery result, morning run | **Yes — `dev/evidence/mac-20261130/`** |
| `artifacts/validation/candidate-20261130/surfaces2/postgres-browser.json` | 37,130 B | 2026-11-30T16:29:13Z | Browser evidence of Postgres surfaces | No — referenced by path only (browser evidence; Mac-side) |
| `artifacts/validation/candidate-20261130/final/native-advisory-impact.json` | 166,204 B | 2026-11-30T16:31:36Z | Advisory-impact analysis, final pass today | No — generated analysis output, not a raw scanner report; path only |
| `artifacts/validation/payments-grype-20261129/` (7 files) | — | 2026-11-29 | Grype + CycloneDX for the 3 digests (2026-11-29) | No — superseded by today's scans; path only |
| `artifacts/validation/payments-python314-assessment/` (7 files) | — | 2026-11-29T12:26Z | Same 3 digests under Python 3.14 | No — superseded; path only |
| `artifacts/validation/payments-image.sbom.json` / `.grype.json` | 1,460,295 / 42,121 B | 2026-11-29 | 2026-11-29 Syft/Grype pair | No — superseded by today's pair; path only |
| `artifacts/validation/qualification-20261130/runtime.syft.json` / `runtime.grype.json` | 1,460,295 / 42,121 B | 2026-11-30T02:40:50–53Z | Syft/Grype from the morning qualification | No — same content family as today's pair; path only |
| `artifacts/validation/local-release-20261023/docker-build.log` | 3,268 B | 2026-10-23 | Docker build evidence (2026-10-23) | No — old; path only |
| `artifacts/validation/container-build-20261107.log`, `container-integration-20261023.json` | — | 2026-11-07 / 2026-10-23 | Container build/integration evidence | No — path only |
| `docs/local-candidate-qualification.md` | 3,085 B | 2026-11-30T16:25:55Z | Candidate operating doc: `CSX_LOCAL_POSTGRES_LAB=1`, image by `docker_id`, pulling disabled, pinned SBOM/Grype hashes, 24-hour DB freshness, Playwright browser qualification | No — docs decision (§4 Q3); path only |
| **No Trivy evidence** | — | — | Name search for `trivy` returns nothing on the Mac. Scanners are **Syft + Grype + OSV only** | — |

Provenance for every copied file (source Mac path, date, SHA-256, and the
honesty label "Mac-produced, not VM-produced; Docker claims unqualified
in-VM") is in `dev/evidence/mac-20261130/README.md`.

### 5.2 What is NOT qualified in this VM

- **Docker is absent in this VM** (`which docker` → nothing). Nothing
  Docker-dependent was run here: `image_runtime.execute()` fails with
  `FileNotFoundError: 'docker'` (verified, §3); the Postgres Docker
  backend, `qualify_local_runtime.py`, and any `docker build/create/run`
  path are **explicitly unqualified in-VM**. Do not claim otherwise.
- `image_runtime.assessment()` **was** verified in-VM against the copied
  evidence (§3) — that validates the pin-checking logic, not Docker
  execution.
- No fresh Syft/Grype/OSV scan was run in this VM (no `syft`/`grype`
  binaries here). All scanner evidence is Mac-produced and labelled as
  such.

## 6. Mac-side acceptance-test checklist (to run on the Mac — NOT run here)

Run on the Mac in `/Users/mohit/College/ERI` (or the merged tree once the
port lands), with Docker running. Expected outputs are what the Mac's own
qualification produced; anything else is a failure to investigate, not a
pass. **Do not claim any of these passed until they are actually run on
the Mac.**

### 6.1 Preconditions (Mac)
- [ ] `docker info` succeeds; `docker images` shows the pinned payments
      image (`docker_id sha256:e7343136…` from the trust manifest).
- [ ] `python3 --version` is 3.12+; `syft --version` and `grype --version`
      print versions; Grype DB is present and dated (check
      `grype --version` DB output or the `descriptor.db.status.built`
      field in a fresh report).
- [ ] `scripts/qualification_manifest.py --verify` passes against the
      manifest, OR a fresh manifest is generated and its overall hash
      recorded (the Mac moved after the 2026-11-30 manifest — see §1.3;
      re-snapshot before trusting any hash).
- [ ] `CSX_LOCAL_POSTGRES_LAB=1` is exported for the Postgres-lab checks.

### 6.2 Image admission + execution (the Docker path)
- [ ] `CSX_PAYMENTS_IMAGE_EVIDENCE=<dir with payments-image.sbom.json +
      payments-image.grype.json> python3 -c "import json; from
      backend.app.lab.image_runtime import assessment; pin =
      json.load(open('backend/app/lab/trust/payments-v1.json'))['2.0']['image'];
      print(assessment(pin)['blocking'])"` → prints `False`, with 6
      findings (Low/Medium/Negligible only).
- [ ] `python3 scripts/scan_payments_releases.py <fresh-output-dir>` →
      exits 0; new dir contains per-digest `.cdx.json` + `.grype.json` +
      `index.json`; the fresh Grype report for digest `0a466f1c…` hashes
      to the pin's `grype_sha256` only if the image/DB are unchanged —
      otherwise the pin must be re-issued (do not hand-edit the pin).
- [ ] Full lab run with the image path: `python3
      scripts/run_local_recovery_lab.py` (or the app's
      `POST /api/jobs/local-lab` with `adapter: "sqlite"`,
      `scenario: "data_deletion"`) with `CSX_PAYMENTS_IMAGE_EVIDENCE` set
      → run status `passed`; `service_validation.passed` is true;
      `service_validation.transaction == {after: {version: '2.0', count:
      3, cents: 4125}, receipt: ['qualification', 125], created: true}`;
      `verify_bundle` on the exported bundle → `status: "verified"`
      (`python3 scripts/verify_local_lab.py <bundle.json>` → exit 0).
- [ ] Negative control: run with `CSX_PAYMENTS_IMAGE_EVIDENCE` unset →
      image assessment is skipped (native advisory path); run with a
      tampered `grype_sha256` in a *copy* of the pin (never edit the real
      manifest) → `assessment()` returns `None` and the run does not
      select the image path.

### 6.3 Postgres lab (local + Docker backends)
- [ ] `python3 scripts/run_postgres_lab_acceptance.py` → passes (this
      script is identical in dev/r4 and on the Mac).
- [ ] Local backend (SCRAM, M3): `POST /api/jobs/local-lab` with
      `adapter: "postgres"`, `scenario: "data_deletion"` and
      `CSX_LOCAL_POSTGRES_LAB=1` → 202, run completes, Postgres cluster
      was created with `--auth=scram-sha-256` (check the lab logs / that
      a passwordless `psql -U postgres` against the lab cluster fails).
- [ ] Same request with `CSX_LOCAL_POSTGRES_LAB` unset → 409
      ("Local PostgreSQL exercises are disabled").
- [ ] Docker backend: same request with the Docker backend selected (per
      `postgres_adapter.py` backend selection) → run completes;
      `artifacts/validation/.../postgres-docker.log` records a `[PASS]
      lifecycle` line as in the 2026-11-30 Mac logs.
- [ ] `pytest backend/tests/test_postgres_lab.py -q` → all pass on the
      Mac (incl. the two `PATH=""` unsupported-without-Docker tests, M16).

### 6.4 Scanner evidence freshness
- [ ] Re-run the Grype scan for the payments image on the Mac; confirm
      the Grype DB `built` time is within 24 hours of the run (the
      image-admission path enforces a 24-hour freshness rule per
      `docs/local-candidate-qualification.md`).
- [ ] `python3 scripts/qualification_manifest.py <new-manifest.json> &&
      python3 scripts/qualification_manifest.py --verify` → passes on
      the merged tree; record the new overall hash.

### 6.5 Frontend (after M12/M13 land)
- [ ] `npm ci && npm run build` in `frontend/` → build passes.
- [ ] `node --test tests/*.test.mjs` → 105/105 (same as this pass's
      dev/ result).
- [ ] Browser pass: Resilience Lab page shows the adapter/scenario
      selectors (PostgreSQL select only when `local_postgres_lab` is
      true), the VulnerabilityExplorer panel, and the Recovery
      Dependencies graph on the Digital Twin page renders from
      `/lab/runs` evidence.

## 7. Staging / evidence locations (VM-ephemeral unless noted)

- Mac file copies + diffs: `/tmp/macmerge/mac/` (32 files),
  `/tmp/macmerge/diffs/` (17 unified diffs). Ephemeral — regenerate by
  re-pulling from the Mac; do not rely on them after a VM reset.
- Added to dev/ (durable): §1.1–1.3 files + `dev/evidence/mac-20261130/`
  (12 evidence files + README) + this plan (`dev/MAC_MERGE_PLAN.md`).
- Logs (durable): `../acceptance/macmerge-frontend.log` (105/105),
  `../acceptance/macmerge-backend-lab.log` (64 passed),
  `../acceptance/macmerge-image-runtime.log` (assessment/execute checks),
  `../acceptance/macmerge-tsc.log` (clean),
  `../acceptance/macmerge-test-collection-lifecycle.log` (1 passed /
  5 failed — trial only).
- Reconciliation source: `../acceptance/mac-reconciliation-2026-11-30.md`.
