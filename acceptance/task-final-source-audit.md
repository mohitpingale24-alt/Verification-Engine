# Final acceptance — source audit (ITEM 11)

**Scope (verified tree):** isolated copy `taskfinal-int-scratch/` of
`integrated/` (migration head 0022), production source `backend/app` +
`frontend/src`. The audit ran in two parts: a full audit of the shared
code (as `dev/`, head 0018 at audit time) and a delta audit of everything
integrated/ adds or changes — the five gaps modules in full (2,062 lines)
and the changed regions of 13 backend + 17 frontend files (2,167 diff
lines). Fixes land in `dev/` (head 0019 at report time); the frozen
candidate `qual-final4/` was never touched, and nothing was written to
the Mac.

**Method:** greps for TODO/FIXME/XXX/HACK/lorem/placeholder/mock/stub/fake/
hardcoded, password/passwd/secret/token/api_key/AKIA/sk-/Bearer/example.com,
demo/sample/seed, and numeric literals; every hit read in context with
callers checked; pattern greps over all added lines as a backstop.
`__pycache__` excluded. The baseline audit and the delta audit were each
produced by an independent read-only review; the parent agent spot-checked
the load-bearing claims in the source (the `predicted_rows_lost` labelling,
the autoescaped search, the live-env delta, the R4-L1 tree difference,
the UI `predicted` suffixes) and verified the reference-app identity by
direct diff.

## Summary

| Verdict | Count |
|---|---|
| GENUINE (needs a fix) | **2** — both Low, both in the lab reference-app fixture (G1, G2) |
| GENUINE in the integrated/ delta | **0** |
| FALSE POSITIVE (documented reason) | 60 grouped hits (baseline) + all delta hits |
| Verdict changes vs the baseline draft | **none** |

No fabricated operational data, no hardcoded results/metrics presented as
measured, no seeded demo data reachable from a production path, no silent
mock/stub branch, and no secret in the main application source were found.
The old "72 ms" predicted-RTO literal is gone (no `72` literal remains in
`backend/app`). The 2.0 verdicts, OSV severities, lab timings and RTO are
all computed or measured, with explicit `unknown` fallbacks.

## Genuine findings — G1 and G2 (both Low, both FIXED)

### G1 — Static demo login credentials guard a live endpoint (Low)

- **Files:** `backend/app/lab/reference_app/app.py:27-29`
  (`DEMO_USER = os.environ.get("DEMO_USER", "demo")`,
  `DEMO_PASSWORD = os.environ.get("DEMO_PASSWORD", "demo-only")`,
  `DEMO_TOKEN` default `"demo-token-csx-lab"`), `:109-110` (`POST /login`
  returns `DEMO_TOKEN` on matching user/password).
- **Why genuine:** the credentials are hardcoded defaults in source, and
  `/login` is a live endpoint during every Postgres lab run. The adapter
  randomises `DEMO_TOKEN` per run (`postgres_adapter.py:460`, passed via
  env in both backends' `start_app`), but the static `demo` / `demo-only`
  login returns that randomised token to anyone who knows the documented
  defaults — the token randomisation is defeated by the static login.
  Nothing in the lab itself calls `/login` (only `/health` is probed;
  `validate()` uses a direct DB connection), so the endpoint exists only
  as documented surface. The app binds `0.0.0.0` (see G2), so in the
  local backend the endpoint is LAN-reachable on an ephemeral port for
  the run's duration.
- **Mitigation (severity Low, not a false positive):** the data is synthetic
  and disposable, the port is ephemeral, the run is short-lived, the
  Docker backend publishes the port loopback-only
  (`127.0.0.1:%d:8000`), and the README documents the credentials as
  demo-only. No real data is at risk.

### G2 — README "binds loopback only" contradicts the code (Low, misleading security doc)

- **Files:** `backend/app/lab/reference_app/README.md:22` ("It binds loopback
  only (`127.0.0.1`)") vs `backend/app/lab/reference_app/app.py`
  `__main__` (`ThreadingHTTPServer(("0.0.0.0", APP_PORT), …)`), with the
  comment explaining Docker port publishing needs the all-interfaces bind.
- **Why genuine:** a security-relevant documentation claim is false for the
  code as written. In the Docker backend the claim is effectively true on
  the host (port published `127.0.0.1:%d:8000`), but in the local backend
  the app runs as a host subprocess bound to `0.0.0.0`, i.e. LAN-reachable
  — exactly the "leave the disposable lab network" case the README says
  must never happen.

### The fix (applied in the isolated integrated/ copy; lands in `dev/`)

Four files, following the existing per-run-random pattern:

1. `backend/app/lab/postgres_adapter.py` — `PostgresPayments.__init__` now
   also generates `self.demo_user = "demo-user-" + secrets.token_hex(8)`
   and `self.demo_password = "demo-pass-" + secrets.token_hex(12)` (next
   to `self.demo_token`); `_app_env()` returns `demo_user`/`demo_password`;
   Docker `start_app` passes `-e DEMO_USER=`, `-e DEMO_PASSWORD=`,
   `-e BIND_HOST=0.0.0.0`; local `start_app` passes `DEMO_USER`/
   `DEMO_PASSWORD` in the app env (no `BIND_HOST` → loopback default).
2. `backend/app/lab/reference_app/app.py` — `__main__` reads
   `BIND_HOST = os.environ.get("BIND_HOST", "127.0.0.1")` and binds
   `(BIND_HOST, APP_PORT)`; docstring updated (the adapter supplies
   per-run random values; static defaults only for standalone hand-runs).
3. `backend/app/lab/reference_app/README.md` — credential paragraph
   corrected (adapter supplies fresh random values for all three; static
   defaults standalone-only); bind sentence corrected per backend (local
   = loopback default; Docker = `0.0.0.0` inside the container, port
   published `127.0.0.1:<port>:8000` on the host).
4. `backend/tests/test_postgres_lab.py:143` — the login test now uses
   `adapter.demo_user` / `adapter.demo_password` instead of the static
   literals (it was the only test using them; verified by grep).

The diff `integrated/` vs the fix-bearing copy contains ONLY these four
files; the diff `dev/` vs the fix-bearing dev/ copy likewise. The
integrated/ copy preserves integrated/'s extra `restore_from_point`
method (`postgres_adapter.py:679-684`) untouched.

### Verification of the fix

- **Standalone reference app (fix-bearing copy):** default bind is now
  `127.0.0.1` (`ss` shows `127.0.0.1:18931`); `/login` with the static
  defaults still returns 200 + `demo-token-csx-lab` (standalone fallback
  unchanged); wrong password → 401. With env creds set +
  `BIND_HOST=0.0.0.0`: binds `0.0.0.0`, static creds → **401**, env creds
  → 200 + the env token.
- **Adapter unit check (fix-bearing copy):** `_app_env()` returns keys
  `[app_password, demo_password, demo_token, demo_user, log_path]`; values
  are per-run random (`demo_user` len 26, `demo_password` len 34), never
  the static defaults; two adapters differ.
- **Bandit re-run (fix-bearing copy):** B104 gone — 55 findings, 15 MEDIUM
  / 40 LOW (see the ITEM 2 report).
- **Full lab test (integrated/ copy, fix in):**
  `test_postgres_lab.py::test_app_login_and_orders_after_restore_local`
  **1 passed in 5.01s** (re-run for the log: 1 passed in 12.69s); the full
  file **19 passed in 105.18s** — the adapter generates per-run random
  demo credentials, starts the app through the real local PostgreSQL 16
  backend, and the test logs in with `adapter.demo_user` /
  `adapter.demo_password`. PostgreSQL was lost in a VM replacement
  (no `/usr/lib/postgresql/`, no `postgres` user); `apt-get update &&
  apt-get install -y postgresql` succeeded once but a runtime restart wiped
  the install, and the reinstall (PostgreSQL 16.15) was started and verified
  online before the run. Log:
  `~/workspace/final-acceptance-work/security-audit/logs/lab-test-integrated-after-fix.log`.
  Docker is not installed on this VM, so the Docker-backend leg remains
  honestly `unsupported` here, as in every earlier stage.
- **Port to `dev/` proven:** the same login test in `dev/` after the port
  **1 passed in 6.66s**; Bandit re-run on `dev/` after the port:
  **55 findings, 15 MEDIUM / 40 LOW, B104 gone** (log
  `bandit-dev-after-port.json`).

## Cross-cutting verifications (no hit — checked and clean)

- **Demo inventories:** `demo-inventory.json`, `demo-inventory-safe.json`, `demo-inventory-shared-role.json`
  (dev root) are referenced only by `backend/tests/test_recoverability.py`, `frontend/tests/recoverability.test.mjs`,
  `scripts/qualification_manifest.py`, and docs (`AUDIT.md`, `REDESIGN_REPORT.md`, `MAC_MERGE_PLAN.md`,
  `HANDOVER.md`, `evidence/mac-20261130/qualify_operational_ui.cjs`). No reference from `backend/app` or
  `frontend/src`; nothing in production imports `scripts/`. Test/qualification fixtures only.
- **Lab scenarios:** `lab/interface.py` SCENARIOS has **10** entries (not 8 as the runbook brief said):
  data_deletion, app_unavailable, backup_unavailable, compromised_app_identity,
  recovery_identity_unavailable, backup_integrity_failure, shared_dependency_failure,
  wrong_business_data, deadline_exceeded, interrupted_recovery. `LocalLabJob` (`schemas.py:367-376`)
  accepts only 4 (data_deletion, backup_integrity_failure, wrong_business_data, backup_unavailable);
  the other 6 are unreachable via the API (422) and, when driven programmatically, adapters return
  `{'supported': False, 'reason': …}` and the workflow records outcome `"unsupported"` and stops
  (`workflow.py`, `_StopRun`) — never faked as run. `deadline_exceeded` is measured from `monotonic()`;
  `interrupted_recovery` propagates cancellation. Honest throughout.
- **2.0 recoverability:** verdict is computed by the engine (`engine/recoverability.py:608-612` selects
  `violation_found` / `holds_within_bounds` / `unknown` from the exploration result); the label strings
  (`:655-658`) are display text for the computed verdict. No hardcoded verdict.
- **OSV scan:** `_severity_of` (`data_collection/sbom.py:397-410`) computes the band from the fetched
  OSV detail (numeric score, CVSS 3.0/3.1 vector → computed base score, or the advisory's own
  `database_specific.severity` word); unsettled records stay `"unknown"` — CVSS_V4/V2 are explicitly
  not scored. `fetcher`/`detail_fetcher` are test seams; the production caller (`worker.py:395`)
  passes neither, so production always hits the live OSV API. The "old stub shape" comment (`:397`)
  refers to a legacy numeric-score shape, not a production stub.
- **Lab timings:** `point_estimates` are measured (`monotonic() - started`, `lab/adapter.py:119,141`);
  `measured_recovery_seconds` / `measured_attempt_seconds` are monotonic measurements
  (`lab/workflow.py`); `lost_order_ids` is computed from the actual validation records;
  `live_cloud_verified: False` is explicit. No predicted-RTO literal remains.
- **RTO honesty:** `engine/analysis.py:550` — RTO requires actual restore-and-validation duration and
  its artifact, otherwise status `"unknown"`; repair durations come from the contract's recorded
  evidence (`:556-561`); durations are measured (`:801`, `evidence_reviews.py:334`).
- **AWS collector:** every uncollected area is recorded as an explicit gap with "remains unknown"
  (`aws_collector.py:186,192,205-256,286,477-485,529,601,606-610`). No coverage is invented.
- **Live env:** `live_env.py` is a labelled reference workload ("Reference payments environment",
  docstring "Real SQLite operations with synthetic business records"); auth events carry
  `"synthetic_demo_event": True` (`:118`); tick amounts/schedule are deterministic by design for a
  reproducible reference workload. The UI panel title is "Live environment" (`DataSources.tsx:99`)
  while the source row is named "Reference payments environment" — see observation O1 below.
- **No secrets in main-app source:** `config.py` takes `CSX_SECRET` from env, auto-generates a random
  `session.key` (0600) in dev, and requires ≥32 chars in production; `auth.py` uses scrypt
  (n=131072, r=8, p=1, 16-byte salt) + `secrets.token_urlsafe(48)` sessions + HMAC CSRF;
  `secrets.py` is Fernet seal/unseal; DSNs/passwords are sealed at rest and passed to `psql` via
  env, never argv (`data_collection/adapters.py:832,964-966`).

## Observation (not a defect)

- **O1 — Live-env panel title doesn't repeat "Reference".** `frontend/src/DataSources.tsx:99` titles
  the panel "Live environment"; the source itself is named "Reference payments environment" and the
  docstring labels the records synthetic. Nothing claims real customers, but a reader who only sees
  the panel + "Live payment recorded" telemetry could misread it as real traffic. Optional wording
  tightening only (e.g. "Reference live environment"); not a defect, no fix required.

## Baseline disposition list (shared code)

Line numbers below are as audited in `dev/` (head 0018). Files unchanged
between `dev/` and `integrated/` carry identical numbers; changed files
are re-dispositioned with integrated/ line numbers in the delta section
that follows. Groups: SEC = secrets/credentials, DEMO = demo/seeded data,
METRIC = hardcoded results/metrics, STUB = mock/stub branches,
PLACE = placeholders shown to users.

## Full disposition list

Format: file:line | pattern | verdict | reason. Groups: SEC = secrets/credentials, DEMO = demo/seeded
data, METRIC = hardcoded results/metrics, STUB = mock/stub branches, PLACE = placeholders shown to users.

### SEC — secrets / credentials

| File:line | Hit | Verdict | Reason |
|---|---|---|---|
| `lab/reference_app/app.py:27-29` | `DEMO_USER`/`DEMO_PASSWORD`/`DEMO_TOKEN` static defaults | **GENUINE (G1, Low)** | See G1 above. |
| `lab/reference_app/app.py:89,115` | `Bearer DEMO_TOKEN` checks | FP (follows from G1) | Auth check itself is correct (`!=` comparison on a per-run random token in the lab); the defect is the static login that issues it, covered by G1. |
| `lab/reference_app/app.py:109-110` | `/login` returns token on static creds | **GENUINE (G1, Low)** | See G1. Endpoint is unused by the lab itself. |
| `lab/reference_app/README.md:9-14` | Demo-only credentials documented | FP | Explicitly labelled demo-only, "never guard real data, never leave the disposable lab network, never be reused". The labelling is honest; the bind sentence is not (G2). |
| `lab/reference_app/README.md:22` | "binds loopback only" | **GENUINE (G2, Low)** | See G2. |
| `lab/postgres_adapter.py:458-460` | `secrets.token_hex(16)` passwords, `demo-token-` + `token_hex(12)` | FP | Random per run; correct. |
| `lab/postgres_adapter.py:515,524` | `CREATE ROLE … PASSWORD '%s'` | FP | Values are generated hex (charset `[0-9a-f]`), no injection; SQL built from generated secrets only. |
| `lab/postgres_adapter.py:303-306,320` | superuser pw via 0600 file / stdin | FP | Correct handling: 0600 file removed after read, or stdin pipe. |
| `lab/postgres_adapter.py:168,201,207,225,360,389,426` | `PGPASSWORD=` env for psql/pg_dump | FP | Password passed via child env, never argv; env is scrubbed of parent `PG*` vars (see step-11 review). |
| `lab/releases/payments-1.0.py:11`, `payments-2.0.py:11,26`, `payments-3.0.py:11` | `Bearer os.environ["PAYMENTS_TOKEN"]`, `hmac.compare_digest` | FP | Token from env, random per run (`software.py:227`); constant-time compare. |
| `lab/software.py:227,250-259` | `secrets.token_urlsafe(32)` per run | FP | Random per validation run; never stored. |
| `lab/image_runtime.py:63` | `secrets.token_urlsafe(32)` | FP | Same, per image-execution run. |
| `lab/image_probe.py:33` | `Bearer os.environ['PAYMENTS_TOKEN']` | FP | Env-provided random token; no literal. |
| `auth.py:19` | `REVOKED_PASSWORD = "!access-revoked"` | FP | Revocation sentinel, not a credential; verified in step-11 review. |
| `auth.py:24-36,47-48,74,81,91` | scrypt, CSRF HMAC, `token_urlsafe(48)` | FP | Correct crypto; no literals. |
| `config.py:31-44` | `CSX_SECRET` env; random `session.key` 0600; prod ≥32 chars | FP | No hardcoded secret; dev auto-generates a random key. |
| `secrets.py:7-19` | Fernet seal/unseal | FP | Key derived from the service secret; no literals. |
| `data_collection/redact.py:45-47,52,60,349,375-378` | redaction patterns; `FAKE_AWS_SECRET` comment | FP | The redactor itself; the comment refers to the redaction *tests'* fixture constant. No secret. |
| `data_collection/adapters.py:395,832,856-877,964-966,1020` | `PGPASSWORD` handling, "DSN must never appear in argv" | FP | Correct: DSN in child env, never argv; `_AUTH_WORDS` is a log-scrub regex. |
| `data_collection/service.py:27,52-60,137-163,286-299,555-593,1494-1503,1563-1584` | `seal`/`unseal` plumbing, `secret` param | FP | Sealing at rest, unseal at run time only; no literals. |
| `data_collection/destinations.py:14,27,91-201,271-292` | `unseal(source.config_sealed, secret)` | FP | Same; docstring states no DSN/password is stored here. |
| `main.py:306,331,342,361-409,437,459,658,698,737,772,843,864,990-996,1104-1129,1688` | password hashing, guarded updates, sealed targets | FP | Passwords hashed (scrypt), never echoed; sealed values only. |
| `schemas.py:18,31,38-46` | password fields with length bounds | FP | Validation schema only; no values. |
| `worker.py:149,334,381,395` | `token_hex(8)` identity, `unseal` | FP | Random identity; unseal at run time only. |
| `aws_collector.py:152` | `aws_secret_access_key=credentials[…]` | FP | Real credentials from the boto3 session (server env); passed to the SDK, never stored or logged. |
| `live_env.py:101` | `"invalid_password"` outcome label | FP | Label on a synthetic auth event flagged `synthetic_demo_event: True`. |
| `database.py:32,262,294,385-390` | `password_hash` column; "no credential material" docstrings | FP | Column holds scrypt hashes; docstrings describe the no-storage rule. |
| `frontend/src/Auth.tsx:8,13,22`, `PasswordSettings.tsx:7-15`, `TeamAccess.tsx:8-50` | password form fields | FP | User-entered values only; no literals. |
| `frontend/src/PgDestinations.tsx:58` | placeholder `db.example.com or 10.0.0.4` | FP | Input hint with an example host; not a credential. |
| `frontend/src/App.tsx:394` | "Sign-in uses a server-managed HttpOnly session cookie" | FP | Accurate description of the auth mechanism. |

### DEMO — demo / seeded / sample data

| File:line | Hit | Verdict | Reason |
|---|---|---|---|
| `demo-inventory.json`, `demo-inventory-safe.json`, `demo-inventory-shared-role.json` (dev root) | demo fixture files | FP | Referenced only by tests + `scripts/qualification_manifest.py` + docs; no production path (verified: no import/reference from `backend/app` or `frontend/src`). |
| `live_env.py:53-56` | `Demo customer A`–`E`, `Demo operator 1/2` seeded users | FP | Labelled reference workload ("Reference payments environment"); synthetic records, docstring explicit. See O1 for the panel-title wording note. |
| `live_env.py:66-76` | deterministic tick amounts `1000 + ((count*137)%9000)`, failed auth every 7th tick | FP | Deterministic by design for a reproducible reference workload; real SQLite inserts, real counts. Not presented as real customer traffic. |
| `database.py:592` | "No demo rows are ever seeded" | FP | Docstring assertion; verified — no seeding code in any production path. |
| `engine/analysis.py:3` | "never seeded scenarios" | FP | Design statement; verified — the engine operates on imported/collected facts. |
| `lab/adapter.py:112-113`, `lab/execution.py:41-42` | seed `orders (1,'customer-a',1250),(2,'customer-b',2750)` | FP | Fixed two-order fixture, labelled in `rpo_scope` ("Fixed quiescent two-order workload"); the fixture seeds exactly what validation expects. |
| `lab/validation.py:31-33,52-54` | expected orders/payments/revenue 4000 | FP | Validation reads the actual DB and compares against the fixture spec; a mismatch fails the check. |
| `lab/checker.py:_business`, `_verify_software` | expected `[[1,'customer-a',1250],[2,'customer-b',2750]]`, `count:2, cents:4000`, transaction `count:3, cents:4125, receipt:['qualification',125]` | FP | Independent-replay expectations against the fixture spec; the 125-cent write is a real executed settle-probe transaction verified against actual DB state. Checker scope is stated: "internal consistency of exported observations, not their provenance". |
| `lab/workflow.py` | `lost_order_ids` from `{1,2}`, `rpo_scope` | FP | Computed from actual validation records; scope string labels the fixture. |
| `lab/software.py:104-118` | `restore_seconds: estimate` | FP | `estimate` is the measured `point_estimates` value (`monotonic() - started`, `adapter.py:119,141`); default `0.0` only when unrecorded. |
| `lab/software.py:123-153` | `advisory_status`, pins, `evaluate_pairs` | FP | Real grype/SBOM evidence verified against sha256 pins; `unknown` when absent. |
| `lab/image_runtime.py:15-44` | image assessment from files, `covered_components: ['cpython','sqlite']` | FP | Reads real grype/SBOM files, verifies sha256 pins and image IDs, returns `None` on any mismatch; covered components match every pin's `components` in `trust/payments-v1.json`. |
| `lab/trust/payments-v1.json` | pinned digests, `components: ["cpython","sqlite"]` | FP | Trust manifest; digests are pins, not data. |
| `lab/releases/payments-*.py` | release scripts under test | FP | The app under test; token from env, binds `127.0.0.1`, reads the real DB. |
| `lab/interface.py` SCENARIOS (10) vs `schemas.py:367-376` (4) | 6 non-job-drivable scenarios | FP | Unreachable via API (422); programmatic use returns `supported: False` → outcome `"unsupported"`. See cross-cutting notes. |

### METRIC — hardcoded results / metrics

| File:line | Hit | Verdict | Reason |
|---|---|---|---|
| `engine/recoverability.py:608-612,655-658` | three-valued verdict + labels | FP | Verdict computed by the engine; labels are display text for the computed verdict. |
| `engine/local_recovery.py:13-42` | BFS prediction, `bound: 2` | FP | Computed over the finite model with `unknown` fallbacks; scope string states the bound. |
| `engine/timed.py:485` | `example_environment_outcomes` | FP | Actual traces from the model exploration, not invented outcomes. |
| `engine/analysis.py:550,556-561,647,712,801` | RTO handling, `duration_seconds` | FP | RTO requires actual restore duration + artifact, else `"unknown"`; durations measured (`monotonic()`). No `72` literal anywhere in `backend/app`. |
| `evidence_reviews.py:334` | `duration_seconds = round(monotonic() - started, 6)` | FP | Measured. |
| `data_collection/sbom.py:397-410` | `_severity_of`, "old stub shape" | FP | Band computed from the fetched OSV detail; `"unknown"` when unsettled; V4/V2 explicitly unscored. Comment only. |
| `lab/workflow.py` | `measured_recovery_seconds`, `measured_attempt_seconds` | FP | Monotonic measurements; `None` when not recovered. |
| `lab/checker.py` | `live_cloud_verified is not False` → mismatch | FP | The checker *requires* the bundle to declare `live_cloud_verified: False`. |
| `frontend/src/ResilienceLab.tsx:63-66,79,86` | model prediction / observed recovery / duration Stats | FP | All values come from the lab bundle; `null` duration renders "Not recovered". |
| `frontend/src/DataSources.tsx:104-108,444-447` | live-env + coverage Stats | FP | API counts; `Never` / `Unknown` fallbacks when absent. |
| `frontend/src/App.tsx:394` | health `status`/`version`/`mode` | FP | From `GET /api/health`; `__version__ = "1.0.0"` (`backend/app/__init__.py`) is the package version; "Not reported by server" fallback. |
| `frontend/src/PolicyRecheck.tsx:69` | "Selective reuse has not demonstrated a speed advantage" | FP (see O-note) | Hedged negative claim; mode labelled "Experimental selective reuse"; each recheck result records its own measured `duration_seconds`. No number invented. |
| `frontend/src/Assessments.tsx:35` | "Results reflect recorded configuration, modeled actions, and declared bounds" | FP | Honest framing notice; no metric claimed. |
| `frontend/src/Inventory.tsx:28` | free-local-mode / free-metadata notices | FP | Accurate mode descriptions. |
| `evidence_monitoring.py:52-56` | interval/age bounds 10–31536000 / 1–31536000 | FP | User-declared policy bounds with validation; UI states "No interval is assumed" / "No age policy is assumed". |
| `capabilities.py` | catalog from pydantic schemas | FP | Derived from the live schemas; scope labelled "not evidence of provider conformance". |
| `aws_collector.py:186,192,205-256,286,477-485,529,601,606-610` | gap messages | FP | Uncollected areas recorded as explicit gaps ("remains unknown"); nothing invented. |

### STUB — mock / stub branches

| File:line | Hit | Verdict | Reason |
|---|---|---|---|
| `lab/postgres_adapter.py:20` | "real PostgreSQL, not a mock" | FP | Design statement; the adapter uses real Postgres (local or Docker). |
| `lab/rebuild.py:16` | "Nothing is faked as succeeded" | FP | Design statement; rebuild failures record `unsupported`/failure, verified by F4. |
| `database.py:672` | "a rebuild is never faked as succeeded" | FP | Same, Docker-absent comment. |
| `aws_cost_guard.py:130` | "tests use botocore Stubber" | FP | Comment about tests; production uses the real cost-policy gate. |
| `data_collection/sbom.py` `fetcher`/`detail_fetcher` params | test seams | FP | Production caller (`worker.py:395`) passes neither; production always queries live OSV. |
| `lab/adapter.py:235-263` | `supported: False` hooks (SQLite) | FP | Honest unsupported reporting, not a silent stub; workflow stops with outcome `"unsupported"`. |
| `lab/adapter.py:6-8` | "A scenario an adapter cannot perform reports `supported: False` instead of pretending" | FP | The stated rule, implemented. |
| `engine/analysis.py:691-704`, `hardening.py:154-215` | `counterexample_count`, `counterexamples_retained` | FP | Computed from the actual counterexample lists (`len(...)`, `[:4]`, `[:12]` slices). |

### PLACE — placeholders shown to users

| File:line | Hit | Verdict | Reason |
|---|---|---|---|
| All `placeholder="…"` in `frontend/src` (`InventoryImport.tsx:118,121`, `ModelChanges.tsx:27`, `PolicyExplorer.tsx:151`, `VulnerabilityExplorer.tsx:33`, `App.tsx:184,373`, `Contracts.tsx:108`, `DataSources.tsx:245-247,249,332,507`, `Inventory.tsx:48,109,123`, `SoftwareReleases.tsx:100`, `Dependencies.tsx:37`, `Vulnerabilities.tsx:64,85,91,93`, `Incidents.tsx:91,111-112,119-120,127-128`, `RecoverySelection.tsx:139`, `PgDestinations.tsx:23,58,60,63`, `design-system/components.tsx:72,76`) | input placeholder attributes | FP | UI input hints (search prompts, example formats like `arn:aws:iam::…:role/…`, `1.0@point-a`, `db.example.com`); none is presented as data. |
| `frontend/src/PolicyExplorer.tsx:39,46` | "Shape and graph checks for safe browsing only. This does not replay or verify the policy." + 20,000-node limit | FP | Honest scope labelling; no partial graph is displayed past the limit. |
| `frontend/src/PolicyRecheck.tsx` | "This is a hypothetical review. Your saved inventory and assessment remain unchanged." | FP | Explicitly labelled hypothetical; result text states "No cloud action was performed". |
| `backend/app/auth.py:139` | "matched route (placeholders, never concrete ids)" | FP | Comment: audit rows use path templates, never concrete ids/credentials. |

## Integrated/ delta (gaps modules + changed regions)

The delta audit read the ORIGINAL `integrated/` tree (not the fix-bearing
copy), so the G1/G2 fix is not mistaken for pre-existing code. Reference
app byte-identical between the trees (`diff -r` empty) — G1/G2 carry over
verbatim. `backend/tests/test_postgres_lab.py` is also byte-identical.
Result: **0 genuine findings in the delta; no baseline row flips verdict.**

## New files — full audit (gaps modules, 2,062 lines)

### gaps_notify.py (245 lines) — FP, all rows

| File:line | Hit | Verdict | Reason |
|---|---|---|---|
| `gaps_notify.py:1-40` | Module docstring: "A notification is never invented… There is no seeder and no synthetic alert" | FP | Design statement, verified: every `notify()` call site passes an event's real values (job id, advisory id, counts from the actual scan/bundle, real exception type names); `notify()` never raises and never commits. |
| `gaps_notify.py:118-142` | `notify()` redaction + truncation (`_MAX_TITLE` 200, `_MAX_BODY` 1000) | FP | Safety bounds on real event text, not fabricated content. |
| `gaps_notify.py:144-172` | `notify_lab_outcome`: `title="Recovery failed in the resilience lab"`, `body=(f"The {scenario} exercise ran but its restore did not recover ({len(failed)} of {len(runs)} run(s) failed). …")` | FP | Counts (`len(failed)`, `len(runs)`) and scenario come from the actual lab bundle; fires only when a run's outcome is literally `"recovery_failed"`. A recovered run notifies nothing. |
| `gaps_notify.py:174-208` | `record_live_env_tick_failure`: `title="Live environment tick failed"`, body names `type(exc).__name__` | FP | Real exception type from a real failed tick; deduped daily; audit row written in the same session. |
| `gaps_notify.py:210-245` | Notification list/read routes; `{"marked_read": len(unread)}` | FP | Real counts of real rows; no invented content. |

### gaps_exports.py (218 lines) — FP, all rows

| File:line | Hit | Verdict | Reason |
|---|---|---|---|
| `gaps_exports.py:1-27` | Docstring: caps (5,000 rows / 10 MB), CSV formula-injection protection, allowlisted columns | FP | Safety rules; verified in the code (`MAX_EXPORT_ROWS`, `MAX_EXPORT_BYTES`, `_csv_cell` quote-prefix). |
| `gaps_exports.py:60-130` | `_rows()`: allowlisted column sets per kind, `redact_obj()` second layer | FP | Rows built from real DB rows; no DSN/token/secret column selected (`SbomScan.target` deliberately not an export kind). |
| `gaps_exports.py:176-178` | `writer.writerow(["(no rows)"])` for an empty CSV | FP | Honest empty marker, not fabricated data. |
| `gaps_exports.py:180-186` | `_to_json`: `{"kind", "count": len(rows), "exported_at": iso(...)}` | FP | Real row count; real timestamp. |
| `gaps_exports.py:146-152` | 413 messages naming the real row count and the 5,000-row limit | FP | Real count vs a stated policy cap. |

### gaps_search.py (200 lines) — FP, all rows

| File:line | Hit | Verdict | Reason |
|---|---|---|---|
| `gaps_search.py:1-24` | Docstring: LIKE with `autoescape=True`, allowlisted fields, bounded 20/50 | FP | Verified in the code; user text is never a wildcard or SQL. |
| `gaps_search.py:29-120` | `SEARCH_TYPES` title/link/snippet lambdas (e.g. `f"{r.advisory_id} · {r.component_name} {r.component_version}"`, `f"severity {r.severity}"`) | FP | Display strings built from the matched row's own real fields after the match; never part of the WHERE clause; all results pass through `redact_obj`. No value is invented. |
| `gaps_search.py:122-152` | `_decode_cursor` 422 on invalid cursor | FP | Honest refusal; no data. |

### gaps_retry.py (354 lines) — FP, all rows

| File:line | Hit | Verdict | Reason |
|---|---|---|---|
| `gaps_retry.py:74-76` | `MAX_RETRY_DEPTH = 3`, `MAX_RETRIES_PER_ROOT = 3`, `QUEUE_CAPACITY = 50` | FP | Policy constants (retry cap, queue cap), not presented metrics; enforced server-side with honest 409/429 refusals naming the real reason. |
| `gaps_retry.py:83-96` | `SUPPORTED_KINDS` / `KNOWN_WORKER_KINDS` / `OWNER_ONLY_KINDS` sets | FP | Allow/deny lists for a real gate; every refusal message names the real job kind and status. |
| `gaps_retry.py:189-228` | `_revalidated_params` 409 messages ("no longer exists", "is disabled", "no longer stale; nothing to reassess") | FP | Honest refusals derived from live DB reads; params are refreshed from the current contract/snapshot, never invented. |
| `gaps_retry.py:236-331` | `retry_job` duplicate/loop/queue checks, atomic `retry_count` increment, `{"retried_from_job_id", "retry_depth", **notes}` audit | FP | Real counts from real rows; `notes` records only `snapshot_refreshed` / `contract_refreshed` when the refresh actually happened. |

### gaps_recovery.py (1,045 lines) — FP, all rows

| File:line | Hit | Verdict | Reason |
|---|---|---|---|
| `gaps_recovery.py:1-60` | Module docstring honesty bounds (disposable lab resources only; Postgres+Docker-absent → `unsupported`, never substituted; `bytes_lost` stays null, "no byte count is invented") | FP | Design statements, verified in the code throughout (see rows below). |
| `gaps_recovery.py:56` | `_RPO_SCOPE = "Fixed quiescent two-order workload; no post-backup writes"` | FP | Scope label for the fixture the lab actually runs; attached to predictions/measurements as context, not a metric. |
| `gaps_recovery.py:537-548` | `"predicted_rows_lost": 0` with the comment "This is a prediction, not a measurement" + quiescent-workload justification | FP | Explicitly labelled prediction (0 rows lost is what the quiescent fixture implies), never presented as measured. The measured counterpart (`measured_rows_lost`, from the run's actual `lost_order_ids`) is recorded separately at restore time. |
| `gaps_recovery.py:534-536` | `predicted_rto_ms = int(selected["restore_seconds"] * 1000)` | FP | Derived from the assessment's measured `restore_seconds` estimate; labelled `predicted_` in the stored `data_loss` and rendered with a `~… ms predicted` suffix in the UI (see frontend delta). |
| `gaps_recovery.py:553-556` | `_postgres_unavailable_reason()`: "Docker is unavailable in this environment; the Postgres adapter refuses to substitute anything…" | FP | Honest refusal text; the execution is recorded `unsupported`, never papered over. |
| `gaps_recovery.py:558-622` | `_validate_recorded_business` / `_independent_validation`: replay of the recorded bundle + fresh business-contract run over recorded rows | FP | Replays recorded evidence rather than trusting the stored `passed` boolean; malformed/missing records fail closed (`"recorded validation rows are malformed"`, `"no validation records in the execution evidence"`). |
| `gaps_recovery.py:876-884` | Restore outcome mapping (`recovered→succeeded`, `recovery_failed→failed`, `deadline_exceeded→failed`, `blocked→blocked`, `unsupported→unsupported`, default `failed`) | FP | Status mapping from the run's real outcome; unknown outcomes fail closed to `failed`, never to success. |
| `gaps_recovery.py:885-910` | `measured_duration_ms`, `measured_rows_lost`, `lost_order_ids`, `bytes_lost: None` + `bytes_note` ("The lab measures lost rows, not bytes; no byte count is claimed.") | FP | Measured from the run (`measured_recovery_seconds` / `lost_order_ids`); the null byte count is explicit, not invented. |
| `gaps_recovery.py:917-921` | `deadline_exceeded` error text ("no success is claimed") | FP | Honest failure reason; an interrupted run never publishes success. |
| `gaps_recovery.py:960-1000` | `reconcile_interrupted_executions`: leftover `running` rows → `failed` with "interrupted: the process stopped while the restore was running; no success is claimed" | FP | Fail-closed reconciliation; the single-process limitation is stated in the docstring. |

## Changed backend files — delta audit (hunks + context)

| File | Delta | Verdict | Reason |
|---|---|---|---|
| `auth.py` | `require_role()` added; 403 message "Only the workspace owner can perform this action" | FP | Authz gate; message names the real gate. No data. |
| `data_collection/live_env.py` | Storage-cap stop now audited + notified (`live_env_unhealthy`, real `transaction_count` / `stored_bytes` in the audit row); tick failures recorded via `record_live_env_tick_failure` (audit + notification, deduped daily) | FP | Real values from the actual storage check / real exception; the stop was previously silent in the DB. The "reference payments environment" labelling is as in the dev/ draft (O1 panel-title note stands unchanged). |
| `data_collection/service.py` | `notify()` calls with real values (`summary["stale_reason"]`, real advisory/component/severity, `target[:120]`, real counts, `_new_findings` capped at 25) | FP | Every notification body is built from the event's real values; the 25-per-scan cap is a stated anti-storm bound. |
| `data_collection/service.py` | **Known delta, NOT an ITEM 11 finding:** integrated/ LACKS dev/'s R4-L1 fix — the `validate_postgres_dsn` shape-validation path has no `record_destination_denial` try/except (dev/ added it 2026-12-05). The shape path still writes no deny row here. | Noted, not genuine | Audit-completeness difference owned by wave-1 item 1 (GPT 1, Addendum 237 fix shape); the 422 refusal itself is unchanged and correct. Recorded so the final report states the tree difference; not a fabrication/secret/stub issue. |
| `database.py` | Five `index=True` additions; Incident docstring +1 producer line | FP | Schema indexes; docstring states the real producer set. |
| `evidence_monitoring.py` | `collector_stale` notification with real `monitor.analysis_id` + `monitor.last_error`, deduped daily | FP | Real values from the blocked monitor run. |
| `lab/adapter.py` | `restore_from_point()` (refuses unknown points, never substitutes); `_restore_point = "backup"` default | FP | Fail-closed selection; no silent substitution. |
| `lab/checker.py` | Archive-fallback expectation derived from the run's own `archive_fallback` evidence; `fallback['point'] == 'backup'` → mismatch | FP | Expectation computed from recorded evidence; a fallback from the failed primary is rejected. |
| `lab/interface.py` | Comment only (archive-fallback expectation note) | FP | Comment; the 10-entry SCENARIOS table is unchanged (dev/ draft's count correction stands). |
| `lab/postgres_adapter.py` | `restore_from_point()` raising `ValueError` ("Postgres adapter offers no named recovery point") | FP | Explicit refusal, never substituted. (The demo-credential lines are identical to dev/ — G1/G2 carry over.) |
| `lab/workflow.py` | Archive-fallback machinery (`_select_archive_fallback`, `_independent_archive_validation`, `_decide_bound_point`, binding record); SQLite `?mode=ro` re-read, integrity + pin + requirement re-checks, fail-closed | FP | All decisions computed from live assessments and direct re-reads; a missing backup never falls back; every block names the rejected requirement. No hardcoded outcome. |
| `main.py` | Owner gates (`require_role` import/scan, `require_owner` evidence-attach/review); incident title/message redaction; severity filter lower-casing; `q` param on incidents; If-Match-required 400; retry fields in `job_view`; destination-revoked + F07B re-check + A2B approval/fingerprint code | FP | Authz/redaction/validation changes; all displayed values are real record fields. The `destination_revoked` notification title uses the real `{host}:{port}`. No fabricated data. |
| `schemas.py` | `RecoverySelectionApprove` (`fallback_alternative_id`, `'release@point'`) | FP | Validation schema only; no values. |
| `worker.py` | `notify()` calls with real job/kind/message values; `retry_parent_cancelled` guard | FP | Event-backed notifications; `body=job_message if 'job_message' in dir() else "Completed"` uses the real job message when bound. No invented content. |

Pattern-grep backstop over ALL backend added lines (TODO/FIXME/mock/stub/fake/
demo/seed/password/secret/token/api_key/AKIA/sk-/lorem/hardcod/placeholder +
numeric-literal claims): **zero hits**. The only `72`-adjacent literals in the
delta files are `scrypt n=131072` (`auth.py:26`, 2^17) and `9223372036854775807`
(`main.py:1546`, int64 max) — unrelated constants, not metrics.

## Changed frontend files — delta audit (hunks + context)

| File | Delta | Verdict | Reason |
|---|---|---|---|
| `App.tsx` | Notification centre (bell, unread count from `/api/notifications`, `99+` display cap) + server search results; `parseLink` | FP | Counts/titles/bodies come from the API; the `99+` cap is a display cap on a real count. Bell empty state: "No notifications yet. Job failures, scan results, reassessments, stale evidence and revocations will appear here." — honest description of what will appear. |
| `App.tsx` | `placeholder="Search workspace"` (topbar search input) | FP | Input hint, not data (same class as the dev/ draft PLACE rows). |
| `Assessments.tsx` | Comment: "A done analysis can carry an empty or partial result (the U01 seed analysis is done with result {})…" + ErrorBanner path | FP | Code comment referencing the known U01 seed fixture (the U09B crash guard); not user-facing text. |
| `DataSources.tsx` | Owner-only note ("Only the workspace owner can add, test, sync, or change data sources…"); `ErrorState` on load failure; empty-state gating | FP | Accurate permission/mode text; error state shows the real server error. No new claim. |
| `Dependencies.tsx` | Empty-state gating (`!query && !ecosystem && !staleOnly`) | FP | Correct empty vs no-match distinction; no data. |
| `Incidents.tsx` | Empty-state gating (`!query && !status`) | FP | Same as above. |
| `Inventory.tsx` | Mode notices ("Checking the local workspace connection mode", "Free AWS metadata only…", "Live collection is enabled by server configuration…", "Free local mode: live cloud collection is disabled…") + `notify('AWS inventory collection queued.')` / `notify('Inventory imported successfully.')` | FP | Accurate mode descriptions of the real connection state; toasts fire only after the real action completes. |
| `Inventory.tsx` | `placeholder="Search all names, IDs, or accounts"` | FP | Input hint, not data. |
| `InventoryImport.tsx` | `aria-label="Choose an inventory export file"` on the file input | FP | Accessibility label; no data. |
| `RecoverySelection.tsx` | Executions table: "Restore time" shows measured ms, else `~<n> ms predicted`; "Rows lost" shows measured count, else `<n> predicted`; empty state "Evaluate this selection to record its predicted restore time and data loss"; restore dialog "Restore executed against a disposable lab resource. See the measured duration and data loss below." | FP | Measured values shown as measured; predictions explicitly suffixed `predicted` (and `~` for time). The disposable-lab-resource statement matches the backend's actual behaviour. |
| `ResilienceLab.tsx` | `className="break-word"` on the manifest SHA-256 line | FP | Layout class; the digest is the real recorded value. |
| `SoftwareReleases.tsx` | `className="break-word"` on the manifest SHA-256 line | FP | Same as above. |
| `Vulnerabilities.tsx` | Severity lower-casing in the query path; empty-state gating | FP | U03B fix; no data. |
| `components.tsx` | `h3` → `h2` in `EmptyState` | FP | Heading level; no data. |
| `design-system/components.tsx` | (9 lines; nav/panel classes — see styles row) | FP | Layout/CSS only. |
| `design-system/tokens.css` | Contrast-token comments ("2.63:1 on it in light theme", "nav token equals it here…") | FP | Comments recording measured contrast ratios; no user-facing claim. |
| `pagination.tsx` | U08C focus-preservation (`refreshing` state, "Refreshing…" status) | FP | UI state text for a real fetch state; no data. |
| `styles.css` | Layout classes (`.bell-header`, `.nav-group-toggle`, …) + D1-fix comment | FP | CSS only. |
| `types.ts` | `RecoveryExecutionRow` interface | FP | Type shape; no values. |

Pattern-grep backstop over ALL frontend added lines for the same patterns:
**6 hits total**, all FP as tabled above (2 input placeholders, the U01-seed
comment, 2 CSS comments, the D1-fix comment). No `mock`/`stub`/`fake`/
`TODO`/`FIXME`/`secret`/`password`/`AKIA` hits in any added frontend line.

## What the delta changes vs the dev/ draft

- **Verdicts: nothing changes.** The delta adds 0 genuine findings; no dev/
  draft row flips verdict. G1/G2 (reference app) and O1 (live-env panel
  title) carry over unchanged — the reference app is byte-identical and the
  live-env panel title was not touched in the delta.
- **Coverage added:** 5 new gaps modules (fully audited above) + the changed
  regions of 13 backend files and 17 frontend files (all dispositioned
  above). The gaps modules are bandit-clean and audit-clean; their
  user-facing strings are event-backed templates over real values.
- **Known tree difference recorded (not a finding):** integrated/ lacks dev/'s
  R4-L1 deny-row fix in `data_collection/service.py` (item 1's work, landing
  in dev/). The final report should state the tree state at run time.
- **Scenario-count note (dev/ draft §notes-2) stands:** `lab/interface.py`
  SCENARIOS still has 10 entries; the integrated/ diff only adds a comment.


## Tree state and notes

- `integrated/` head 0022; `dev/` head 0019 at report time (0019
  `gaps_recovery_executions` landed during wave 1). The baseline audit ran
  when `dev/` was head 0018; nothing in the 0019 landing touches the
  audited files' dispositions.
- **Known tree difference (not a finding):** integrated/ lacks `dev/`'s
  R4-L1 deny-row fix in `data_collection/service.py` — the shape-validation
  path has no `record_destination_denial` try/except there (one call site
  vs two in `dev/`). Item 1's work (GPT 1, Addendum 237 fix shape); the
  422 refusal itself is unchanged and correct.
- **Scenario-count correction:** the runbook brief says the workflow
  scenario table has 8 entries; `lab/interface.py` SCENARIOS actually has
  10 (the 4 job-drivable + `app_unavailable`,
  `compromised_app_identity`, `recovery_identity_unavailable`,
  `shared_dependency_failure`, `deadline_exceeded`,
  `interrupted_recovery`). All 6 non-job-drivable ones are handled
  honestly (422 via the API, `supported: False` → `"unsupported"`).
- **PostgreSQL on this VM:** the cluster present on 2026-12-03 was gone
  after a VM replacement (no `/usr/lib/postgresql/`, no `postgres` user).
  `apt-get update && apt-get install -y postgresql` succeeded once
  (72 MB fetched, postgresql 16 installed) but a runtime restart wiped
  the install before the cluster could be started; the reinstall completed
  (PostgreSQL 16.15, cluster online, verified with `psql`) and the full lab
  test ran against it (log:
  `~/workspace/final-acceptance-work/security-audit/logs/apt-postgresql-reinstall.log`).
  Docker is not installed here, so the Docker-backend leg of the lab test
  remains honestly `unsupported` on this VM, as in every earlier stage.
- **O1** (live-env panel title) is wording only — no fix required, recorded
  for completeness.

## Evidence index

- This report: `dev/acceptance/task-final-source-audit.md`
- Baseline disposition draft (read-only review):
  `~/workspace/final-acceptance-work/security-audit/source-audit-dispositions-draft.md`
- Integrated/ delta draft (read-only review):
  `~/workspace/final-acceptance-work/security-audit/source-audit-delta-integrated-draft.md`
- Bandit logs: `~/workspace/final-acceptance-work/security-audit/logs/`
- Tree state at report time:
  `~/workspace/final-acceptance-work/security-audit/logs/tree-state-20261205.txt`
- Apt reinstall log:
  `~/workspace/final-acceptance-work/security-audit/logs/apt-postgresql-reinstall.log`


YAYAYAY
