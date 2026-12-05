# Security Triage — FINAL (Step 1, 2026-11-30)

> **Status:** FINAL. This document started as the P6 draft
> (`SECURITY_TRIAGE_DRAFT.md`, kept alongside for the audit trail) and
> was finalized by the Step 1 security-closure worker. The full
> disposition tables (§4), accepted-constraints list (§6) and
> not-confirmed checks (§7) are carried over unchanged from the draft;
> only this header, §7 (V1/V2 now FIXED), §8 (pip-audit after) and the
> new §11 (Step 1 close-out) are new or changed. Nothing in
> `qual-r4/` was touched. No code was changed merely to silence the
> scanner: the only code changes are the two confirmed-vulnerability
> fixes (V1, V2) and the Step 1 items cross-referenced in §11.

## 0. Step 1 close-out summary

| Item | Outcome |
|---|---|
| V1 — RemoteDisconnected contract gap (LOW) | **FIXED** — `backend/app/data_collection/sbom.py`: `http.client` import (+1 line); subclass-first `RemoteDisconnected → ConnectionError` handlers in `_osv_vuln_detail` (fetcher + urlopen branches) and `osv_query` (fetcher + urlopen branches); urlopen tuple at `osv_query` also names `RemoteDisconnected`. Tests: `backend/tests/test_step1_remote_disconnected.py` (3/3 pass). See §7 V1 and `acceptance/verdict-correction-remote-disconnected.md` (the r4 verdict sentence on this residual was wrong — see §11). |
| V2 — live-env silent exception swallow (LOW) | **FIXED** — `backend/app/data_collection/live_env.py:13-14,118-126`: module logger + `logger.exception("live-env tick failed")` before `continue`. Bandit B112 finding at `live_env.py:118` is gone in the after-scan. Tests: `backend/tests/test_step1_live_env_logging.py` (2/2 pass). Log growth: ~1 record per failed tick, ticks 10 s apart — no cap needed. See §7 V2. |
| R1 — SbomScan.target stored raw | **FIXED** (not a bandit item) — sealed-or-redacted at storage like data-source paths: `backend/app/main.py:731-740`, `backend/app/database.py:308-310` (`target_sealed` column), `backend/migrations/versions/0011_sbom_target_sealed.py`, `backend/app/data_collection/service.py:693-703` (`scan_target()` unseal at run time). Tests: `backend/tests/test_step1_r1_sbom_target_sealed.py` (3/3 pass). Pre-revision rows are NOT backfilled (see migration docstring). |
| R-F4a — bare redact_text line-unsafe for PEM | **CLOSED BY CONTRACT + GUARD** — guard docstring on `redact_text` (`backend/app/data_collection/redact.py:268-282`) + AST regression test `test_rf4a_no_bare_per_line_redact_text_callers` (in `backend/tests/test_data_collection_redaction.py`, 34/34 pass). Choice documented in the test: the safe path was NOT made the only path — `redact_text` must stay a pure whole-value function and `PemLineRedactor` is stateful by design — so the close is a contract plus a static test that fails if a line-by-line caller is introduced. |
| Bandit re-run | Before (P6 draft scan): 0 HIGH, 25 MEDIUM, 3,873 LOW (3,898 total). After (Step 1, same file universe): 0 HIGH, 25 MEDIUM, 3,877 LOW (3,902 total) — delta is +4 LOW B101 asserts from the 3 new R-F4a tests; MEDIUM unchanged; non-assert LOW unchanged at 136; B112 (V2) gone. Raw after-scan totals are higher (28 MEDIUM / 3,976 LOW) ONLY because 13 files were merged into dev/ by the concurrent Mac-reconciliation worker during Step 1 — see the drift note below. Full JSON: `acceptance/bandit-dev-2026-11-30-after-step1.json`. |
| pip-audit | Before: 5 records in 3 packages (certifi PYSEC-2026-4320 ×2, cryptography PYSEC-2026-3552 ×2, opentelemetry-api CVE-2026-126360 ×1). After: **0 records, exit 0, "No known vulnerabilities found"** — certifi 2026.10.19, cryptography 50.0.0, opentelemetry-api 1.45.2. Caveat: pip-audit 2.10.1 silently drops `opentelemetry-api==1.45.2` (and the new `httpx2`/`httpcore2`/`truststore` pins) from its report — verified independently via direct OSV API queries (§8). |
| Deprecation warning (Starlette testclient wants httpx2) | **FIXED, no revert needed** — `httpx2==2.17.0` (+ `httpcore2==2.17.0`, `truststore==0.10.5`) added to `requirements.lock`; `httpx2>=2,<3` added to `requirements.txt`. Focused D1 run: `StarletteDeprecationWarning` gone, 12/12 pass. All three new pins OSV-clean (§8). No app code changed. |
| Isolation re-tests | PASS — bare `ghp_` (36- and 20-char) in telemetry/resources redacts to 0 occurrences; `~/.ssh` rejected (422 at API, `ValueError` from both validators); `my.ssh` lookalike not falsely rejected. Tests: `backend/tests/test_step1_isolation_auth.py` (6/6 pass, incl. reviewer read-only, owner-only, 50-job cap 429, session/CSRF/origin). |
| Worker lifecycle / restart recovery | PASS, no mechanism changes — D3/D4/D5 + combined-failures (incl. restart tests C5, C12): 26/26 pass. |

### Concurrent-drift note (read before comparing bandit counts)

A separate Mac-reconciliation worker merged Mac-newer files into
`dev/` **during** Step 1 (timestamps 2026-11-30 17:00–17:05 UTC; see
`dev/MAC_MERGE_PLAN.md`). 13 files present in the after-scan were not
in the before-scan: `backend/app/lab/image_probe.py`,
`backend/app/lab/image_runtime.py`,
`scripts/benchmark_summary_queries.py`,
`scripts/benchmark_workspace.py`, `scripts/prepare_ui_qa.py`,
`scripts/qualification_manifest.py`,
`scripts/qualify_local_runtime.py`,
`scripts/scan_payments_releases.py`,
`scripts/validate_external_recovery.py`, plus the 4 new Step 1 test
files. Those 9 non-test merged files contribute 39 bandit findings
(3 MEDIUM, 36 LOW — 25 non-assert + 11 B101) that are **NOT triaged in this document** — they
belong to the merge worker's files and post-date the P6 draft. The
before/after comparison above is computed on the pre-existing file
universe only, so it is the honest Step 1 delta. The merged files'
findings are listed verbatim in §11 for the coordinator to route.
No merged file overwrote a file Step 1 touched (manifest re-check:
exactly 7 mismatches, all Step 1 files; 0 missing).

## 1. Scan provenance

| Item | Value |
|---|---|
| Tool | bandit 1.9.4 (`python3 -m bandit`, Python 3.12.3) |
| Install note | `bandit` was not installed; installed via `python3 -m pip install --user --break-system-packages bandit`. The VM's `python3` does not put `~/.local/lib/python3.12/site-packages` on `sys.path`, so the scan ran with `PYTHONPATH=/home/hatch/.local/lib/python3.12/site-packages`. |
| Command | `cd ~/workspace/eri_data_collection/dev && PYTHONPATH=/home/hatch/.local/lib/python3.12/site-packages python3 -m bandit -r backend scripts -f json -o ~/workspace/eri_data_collection/acceptance/bandit-dev-2026-11-30.json` |
| Date | 2026-11-30 ~16:47 UTC (22:17 IST) |
| Scope | `dev/backend` + `dev/scripts` (the r4 scan covered `backend` only — see §2) |
| Total LOC (bandit `metrics._totals.loc`) | 38,184 (r4 scan: 35,201) |
| Raw output | `~/workspace/eri_data_collection/acceptance/bandit-dev-2026-11-30.json` |
| Dependency audit | `pip-audit 2.10.1` against `dev/requirements.lock` (see §8) |

### Counts (fresh scan, before any fix)

| Severity | Count | Confidence split |
|---|---|---|
| HIGH | 0 | — |
| MEDIUM | 25 | HIGH 7 (all B310), MEDIUM 13 (B108 9, B104 2, B608 2), LOW 5 (B608 5) |
| LOW | 3,873 | HIGH 3,807 (incl. all 3,737 B101), MEDIUM 66 (all non-assert), LOW 0 |
| **Total** | **3,898** | |

By test id: B101 `assert_used` 3,737 (all LOW); B105 52; B603 37; B404 19; B106 11; B607 10; B108 9; B608 7; B310 7; B107 2; B110 2; B104 2; B112 1; B606 1; B311 1.

## 2. Scope reconciliation vs the r4 numbers in the brief

The brief asked for 24 MEDIUM + 126 non-assert LOW = **150 findings**. The fresh
scan reproduces those 150 exactly in `backend/` scope:

| Scope | MEDIUM | Non-assert LOW | Subtotal |
|---|---|---|---|
| `backend/app` (production) | 13 | 24 | 37 |
| `backend/tests` | 11 | 102 | 113 |
| **Backend subtotal (= the brief's 150)** | **24** | **126** | **150** |
| `scripts/` (operator/validation scripts, not covered by the r4 scan) | 1 | 10 | 11 |
| **Grand total triaged** | **25** | **136** | **161** |

So the "+1 MEDIUM / +10 LOW" vs r4 is entirely the added `scripts/` scope, not
new app findings. The app-code counts are **identical** to the r4 survey
(13 MEDIUM + 24 LOW). The 33 `B101` asserts in `scripts/` likewise come from
the added scope (r4: 3,704 asserts, all in tests; now: 3,737 = 3,704 tests + 33
scripts). All 161 non-B101 findings are triaged below; the 3,737 B101 asserts
are counted in §6 as explicitly-counted pattern groups (outside the 150/161
universe, recorded for completeness — app code contains **zero** B101 asserts).

### The cited "11 medium / 32 low"

Matches nothing in this workspace. No bandit run (r4 or this one), no severity ×
confidence slice, and no per-directory slice yields 11 MEDIUM / 32 LOW. The
closest real numbers are 13 MEDIUM in app code, 24 MEDIUM in backend scope,
25 MEDIUM overall. Treat "11 / 32" as coming from a different tool, a different
scope, or a stale/misremembered run — it is not reproduced here and no fix
should be sized against it.

### Verification of the survey claim ("all 13 app mediums look like false positives / intentional 0.0.0.0 bind")

**Mostly true, but incomplete.** Of the 13 app MEDIUMs: 7 × B608 are genuine
false positives (constant-only SQL, §4A), 3 × B310 are accepted
(fixed localhost/OSV-probe URLs with timeouts), 1 × B104 is the intentional
0.0.0.0 bind (lab reference app). **But 2 × B310 (sbom.py:358, :612) carry a
real, already-named LOW residual: the `RemoteDisconnected` contract gap**
(§7, V1). The survey missed it. The verdict's LOW residual stands, with the
Phase-1 correction applied: behaviour is safe via the callers, only the
documented exception contract is violated.

## 3. Summary counts table (severity × disposition)

Dispositions: **TEST-ONLY** (test file / test helper / lab-acceptance script —
cannot affect production), **FALSE POSITIVE** (scanner misread; code is safe as
written), **ACCEPTED DESIGN CONSTRAINT** (real pattern, intentional and bounded),
**CONFIRMED VULNERABILITY** (real issue — see §7).

| Severity | TEST-ONLY | FALSE POSITIVE | ACCEPTED CONSTRAINT | CONFIRMED | Total |
|---|---|---|---|---|---|
| MEDIUM | 11 | 7 | 5 | 2 | 25 |
| LOW (non-assert) | 104 | 12 | 19 | 1 | 136 |
| **Total (161)** | **115** | **19** | **24** | **3 findings / 2 vulns** | **161** |

Backend-only subtotal (the brief's 150): TEST-ONLY 113, FALSE POSITIVE 15,
ACCEPTED 19, CONFIRMED 3 findings. Scripts-only extra (11): TEST-ONLY 2,
FALSE POSITIVE 4, ACCEPTED 5, CONFIRMED 0.

## 4. Triage tables

Paths are relative to `~/workspace/eri_data_collection/dev/`. "Code" is the
flagged line (truncated). Every finding below is one of the 161; pattern groups
list every member file:line.

### 4A. MEDIUM — app code (13, individual)

| # | File:line | Test | Flagged code | Disposition + reasoning |
|---|---|---|---|---|
| M1 | `backend/app/data_collection/adapters.py:509` | B608 hardcoded_sql_expressions | `"SELECT name, sql FROM sqlite_master ... " f"ORDER BY name LIMIT {MAX_SQLITE_TABLES + 1}"` | **FALSE POSITIVE.** Only interpolation is `MAX_SQLITE_TABLES + 1`, a module-level int constant. No user input reaches the SQL; the table names come from `sqlite_master`, never from the query string. |
| M2 | `backend/app/data_collection/adapters.py:535` | B608 | `db.execute(f"PRAGMA table_info({_quote_ident(name)})")` | **FALSE POSITIVE.** `name` comes from `sqlite_master` (the DB's own catalogue), and `_quote_ident()` (adapters.py:557-558) wraps it in double quotes doubling embedded `"` — correct SQLite identifier quoting. `COUNT(*)` on the next line uses the same quoting. No injection path. |
| M3 | `backend/app/data_collection/adapters.py:567` | B608 | `"SELECT table_schema, table_name FROM information_schema.tables ... " f"LIMIT {MAX_POSTGRES_TABLES + 1}"` | **FALSE POSITIVE.** Only interpolation is int constant `MAX_POSTGRES_TABLES + 1`. Query is a fixed string; executed via `_postgres_query()` with `params=()` (psycopg path) or as a fixed `-c` string to `psql` (adapters.py:662-710). |
| M4 | `backend/app/data_collection/adapters.py:569` | B608 | `f"LIMIT {MAX_POSTGRES_TABLES + 1}"` on `pg_class` query | **FALSE POSITIVE.** Same as M3 — int-constant LIMIT only. |
| M5 | `backend/app/data_collection/adapters.py:571` | B608 | `f"LIMIT {MAX_POSTGRES_ROLES + 1}"` on `pg_roles` query | **FALSE POSITIVE.** Same as M3 — int-constant LIMIT only. |
| M6 | `backend/app/lab/postgres_adapter.py:621` | B608 | `"REVOKE CONNECT ON DATABASE %s FROM PUBLIC" % BACKUP_DB` (also `... % (WORKLOAD_DB, ACTOR)` lines 618-619, `pg_terminate_backend ... usename = '%s' % ACTOR` line 621-622) | **FALSE POSITIVE.** All interpolated values are module constants: `WORKLOAD_DB = "payments"` (:55), `BACKUP_DB = "payments_backup"` (:56), `ACTOR = "csx_admin"` (:59). No user/caller input reaches these strings; `_exec()` runs them on a disposable lab server. |
| M7 | `backend/app/lab/postgres_adapter.py:762` | B608 | `"REVOKE CONNECT ON DATABASE %s FROM %s" % (BACKUP_DB, RECOVERY)` (and `(WORKLOAD_DB, RECOVERY)`, `usename = '%s' % RECOVERY`) | **FALSE POSITIVE.** Same as M6; `RECOVERY = "csx_recovery"` (:61) is a constant. |
| M8 | `backend/app/data_collection/sbom.py:358` | B310 `urllib` | `with urllib.request.urlopen(request, timeout=15) as handle:` in `_osv_vuln_detail()` — `request` is `OSV_VULN_URL.format(vuln_id=...)`, `OSV_VULN_URL = "https://api.osv.dev/v1/vulns/{vuln_id}"` (:22) | **CONFIRMED (V1, LOW)** — see §7. The URL itself is safe (fixed https host, timeout 15, response capped at `MAX_SCAN_OUTPUT_BYTES`). The defect is the `except (URLError, TimeoutError, ValueError)` at :366: it does not convert `http.client.RemoteDisconnected` (raised raw by `handle.read()` on a dropped connection) into the documented `ConnectionError`. |
| M9 | `backend/app/data_collection/sbom.py:612` | B310 | `with urllib.request.urlopen(request, timeout=15) as handle:` in `osv_query()` batch POST to `OSV_URL = "https://api.osv.dev/v1/querybatch"` (:21) | **CONFIRMED (V1, LOW)** — see §7. Same gap as M8: `except (URLError, TimeoutError)` at :614 misses `RemoteDisconnected` from `handle.read()`. |
| M10 | `backend/app/data_collection/sbom.py:635` | B310 | `with urllib.request.urlopen(request, timeout=10) as handle:` in `osv_probe()` (fixed OSV querybatch POST, reads 64 bytes) | **ACCEPTED DESIGN CONSTRAINT.** Fixed https URL, timeout 10, tiny read, broad `except Exception` returning `(False, ...)` — a probe, not a data path. Bound: constant URL + timeout + no secret in payload. |
| M11 | `backend/app/lab/postgres_adapter.py:117` | B310 | `with urllib.request.urlopen(url, timeout=5) as response:` in `_wait_http()` | **ACCEPTED DESIGN CONSTRAINT.** `url` is always a `http://127.0.0.1:<free-port>/health` URL built inside the lab adapter (`start_app()` :369-375); timeout 5; broad `except Exception` → retry/silent `None`. Bound: loopback-only, lab-only, timeout present. |
| M12 | `backend/app/lab/postgres_adapter.py:128` | B310 | `with urllib.request.urlopen(url + "/health", timeout=5) as response:` in `_app_health()` | **ACCEPTED DESIGN CONSTRAINT.** Same as M11; `url` is the lab reference-app URL on 127.0.0.1; failure returns `{"healthy": False, ...}`. Bound: loopback-only, lab-only, timeout present. |
| M13 | `backend/app/lab/reference_app/app.py:142` | B104 hardcoded_bind_all_interfaces | `ThreadingHTTPServer(("0.0.0.0", APP_PORT), Handler).serve_forever()` | **ACCEPTED DESIGN CONSTRAINT.** Intentional and documented in the comment above it: the reference app runs inside a Docker container (or a disposable local lab process) and Docker port publishing cannot reach a loopback-only server. This is the lab demo app, not the main server (which binds `127.0.0.1`, see `scripts/start.py:10-11`). Bound: lab-only disposable app; no real data (seeded `customer-a/b` orders); never the production entrypoint. |

### 4B. MEDIUM — tests (11) and scripts (1)

| Group | Test | Members (file:line) | Disposition + reasoning |
|---|---|---|---|
| B-M1 | B108 `hardcoded_tmp_directory` | `backend/tests/test_data_collection.py:1067` (×2 — two `/tmp/...` literals on one line), `backend/tests/test_data_collection_g2_osv_correctness.py:315`, `backend/tests/test_data_collection_gate_d2_budgets.py:246` (×2), `backend/tests/test_data_collection_gate_d3_d4_d5_lifecycle.py:246` (×2), `backend/tests/test_data_collection_gate_original_defects.py:140`, `backend/tests/test_integrated_lab.py:95` — **9 findings** | **TEST-ONLY.** All are string literals passed as *fake* paths to code under test (`run_external_scan("grype", "/tmp/sbom.json", "/tmp", ...)` expecting timeout/over-limit/`Cancelled`; `SbomScan(target="/tmp/fake", ...)` as a DB fixture row; `"/tmp/../etc/passwd"` as a *denied-path test vector* in `test_b5_sensitive_paths_rejected_at_create`; `'/tmp/external.db'` as a disposable-failure request body). No production code writes to these paths; the tests assert failure/rejection. |
| B-M2 | B104 `hardcoded_bind_all_interfaces` | `backend/tests/test_data_collection_gate_d9_network_dsn.py:166` — **1 finding** | **TEST-ONLY.** `"0.0.0.0"` appears in a tuple of host strings fed to the DSN validator to assert rejection (`test_d9_reserved_multicast_and_unspecified_rejected`). It is test input, not a bind. |
| B-M3 | B310 `urllib` | `backend/tests/test_postgres_lab.py:34` — **1 finding** | **TEST-ONLY.** `_http()` test helper: `urlopen(request, timeout=10)` against the lab reference app on 127.0.0.1. Test helper only. |
| B-M4 | B310 `urllib` | `scripts/run_postgres_lab_acceptance.py:53` — **1 finding** | **ACCEPTED DESIGN CONSTRAINT.** Same `_http()` helper in the operator-run lab acceptance script: `urlopen(request, timeout=10)` to the disposable lab app on 127.0.0.1. Bound: script-only (not shipped app code), loopback-only, timeout present. |

### 4C. LOW — app code, non-assert (24, individual)

| # | File:line | Test | Flagged code | Disposition + reasoning |
|---|---|---|---|---|
| L1 | `backend/app/auth.py:16` | B105 hardcoded_password_string | `REVOKED_PASSWORD = "!access-revoked"` | **FALSE POSITIVE.** Not a credential: a sentinel stored in the `password_hash` column to mark revoked members (main.py:382 sets it; main.py:332/348 compare against it). `password_matches()` (auth.py:29-37) splits on `"$"` inside `try/except (ValueError, TypeError) → False`; `"!access-revoked"` has no `"$"`, so it can never authenticate and never crashes. No login path accepts it. |
| L2 | `backend/app/data_collection/adapters.py:10` | B404 blacklist | `import subprocess` | **FALSE POSITIVE.** An import is inert. The only use is `_run()` (:63-84, see L3) — list argv, timeout, bounded output. |
| L3 | `backend/app/data_collection/adapters.py:84` | B603 subprocess_without_shell | `process = subprocess.Popen(command, stdout=PIPE, stderr=PIPE, env=...)` in `_run()` | **ACCEPTED DESIGN CONSTRAINT.** No shell; `command` is always a fixed template built inside this module: `git -C <root> ...` (:464-470, 477), `psql -At ... -c <fixed SQL>` (:703), `docker ps/images --format ...` (:721, 733). Callers pass only a validated path (`root`) or fixed strings as single argv elements. Bounds: list argv, `timeout=20` default, 64 KiB chunked reads under a selector with a 1 MiB output cap and kill-on-exceed (D2, docstring :64-80); DSN never in argv (credentials via child env, comment :696-701). |
| L4 | `backend/app/data_collection/live_env.py:118` | B112 try_except_continue | `except Exception: continue` in `_Runner._loop()` | **CONFIRMED (V2, LOW)** — see §7. The background live-env tick loop swallows every exception silently: a persistently failing `_tick_once()` spins forever with no log, no metric, no alert. |
| L5 | `backend/app/data_collection/sbom.py:14` | B404 blacklist | `import subprocess` | **FALSE POSITIVE.** Import only; uses are L6/L7 (list argv + timeout). |
| L6 | `backend/app/data_collection/sbom.py:306` | B603 | `subprocess.run([binary, "--version"], capture_output=True, text=True, timeout=15)` in `detect_scanner()` | **ACCEPTED DESIGN CONSTRAINT.** `binary` is `shutil.which(tool)` for `tool` in the fixed tuple `("grype", "trivy", "pip-audit", "syft")` (:300-304); argv is `[resolved-path, "--version"]`; timeout 15. Bound: fixed tool set, PATH-resolved binary, fixed args, timeout. |
| L7 | `backend/app/data_collection/sbom.py:703` | B603 | `process = subprocess.Popen(command, stdout=PIPE, stderr=PIPE, text=True)` in `run_external_scan()` | **ACCEPTED DESIGN CONSTRAINT.** `command` is one of three fixed templates (:688-698): `["grype", f"sbom:{sbom_path}", "-o", "json"]`, `["trivy", "sbom", "--format", "json", "--output", "-", str(sbom_path)]`, `["pip-audit", "-r", str(requirements), "--format", "json"]`. `sbom_path`/`requirements` are paths under the scan target, passed as single argv elements (no shell, no splitting). Bounds: fixed tool templates, no shell, poll loop with `timeout_seconds` deadline + `kill()` (:704-713), output capped at `MAX_SCAN_OUTPUT_BYTES`. |
| L8 | `backend/app/data_collection/service.py:1090` | B107 hardcoded_password_default | `def run_sbom_scan(factory, scan_id, user_id, secret: str = "", ...)` | **CORRECTED 2026-12-01 (worker H, L5(c)) — the Step 1 entry below was STALE and is superseded by this row.** The `secret` parameter is LIVE, not dead: `run_sbom_scan()` passes `secret=` through to `_run_sbom_scan()` (:1092), which calls `scan_target(scan, secret)` (:1102) → `unseal(scan.target_sealed, secret)` (:1086). `unseal()` (`backend/app/secrets.py:15-19`) raises `RuntimeError` on a wrong secret (`InvalidToken`); a sealed target cannot be read without the service secret. The `""` default is therefore NOT a usable credential — it only matches targets sealed with the empty secret (i.e. secret-free targets, which have no `target_sealed` copy). Disposition: **NOT A FINDING** (default empty string is a no-secret sentinel for secret-free targets, never a credential). ~~Stale Step 1 text (wrong — do not rely on it): "FALSE POSITIVE. The `secret` parameter is dead: `run_sbom_scan()` does not pass it to `_run_sbom_scan()` (:693-697) and nothing in the module reads it. `""` is never used as a credential anywhere."~~ |
| L9 | `backend/app/lab/postgres_adapter.py:40` | B404 blacklist | `import subprocess` | **FALSE POSITIVE.** Import only; uses are L10-L18 (list argv + timeouts). |
| L10 | `backend/app/lab/postgres_adapter.py:83` | B607 start_process_with_partial_path + B603 (same call, 2 findings) | `subprocess.run(["docker", "info"], ..., timeout=10, check=True)` in `docker_available()` | **ACCEPTED DESIGN CONSTRAINT (×2 findings, one call).** Fixed argv `["docker", "info"]`, timeout 10, output discarded. Partial path is intentional: docker's location varies by install; the lab refuses to run if `shutil.which("docker")` is None (:81). Bound: lab-only, fixed command, timeout. |
| L11 | `backend/app/lab/postgres_adapter.py:98` | B603 | `subprocess.run(("docker",) + tuple(str(a) for a in args), ..., timeout=timeout)` in `_docker()` | **ACCEPTED DESIGN CONSTRAINT.** First arg is allowlisted against `_DOCKER_COMMANDS = {"info", "network", "run", "exec", "rm", "build", "stop", "inspect"}` (:92-97); docstring states only fixed templates built inside this module are executed. Verified callers (:158-240) pass only fixed flags, `self._owned(...)` container/network names (lab-owned `csx-…` names), and generated passwords via `-e PGPASSWORD=…` env (not shell). Bound: allowlist + internal-only callers + timeout (default 60). |
| L12 | `backend/app/lab/postgres_adapter.py:117` | — (B310 is M11, §4A) | — | See M11. |
| L13 | `backend/app/lab/postgres_adapter.py:128` | — (B310 is M12, §4A) | — | See M12. |
| L14 | `backend/app/lab/postgres_adapter.py:260` | B110 try_except_pass | `except Exception: pass` in `_pg_bindir()` pgserver fallback | **FALSE POSITIVE.** The `pass` is the fallback path: if the optional `pgserver` import/bundle lookup fails, execution falls through to `raise PostgresUnsupported(...)` (:262). Nothing is silently dropped — failure is reported by the explicit raise. |
| L15 | `backend/app/lab/postgres_adapter.py:285` | B607 + B603 (same call, 2 findings) | `subprocess.run(["su", "postgres", "-s", "/bin/sh", "-c", "exec " + command], **kwargs)` in `_LocalBackend._run()` | **ACCEPTED DESIGN CONSTRAINT (×2 findings, one call).** Root-only path (`self._as_root`, :276): the lab drops to the `postgres` user for a disposable local cluster. `command` is `" ".join(shlex.quote(str(a)) for a in args)` (:284) — every element is shell-quoted, and `args` are built inside this module only (bindir from the fixed candidate list in `_pg_bindir()`, pgdata under the owned temp dir). `su`/`/bin/sh` are fixed strings; `exec` replaces the shell. Bound: lab-only, root-only, shlex-quoted, internal-only args. Hardening option (not required): absolute `/usr/bin/su`. |
| L16 | `backend/app/lab/postgres_adapter.py:287` | B603 | `return subprocess.run(args, **kwargs)` (non-root branch of `_LocalBackend._run()`) | **ACCEPTED DESIGN CONSTRAINT.** Same method as L15; when not root, `args` pass through unchanged — they are the same internally-built lists (initdb/pg_ctl/pg_isready/pg_dump/psql with fixed flags and 127.0.0.1). No caller input reaches `args`. Bound: lab-only, internal-only args, timeouts at every call site (10-120s). |
| L17 | `backend/app/lab/postgres_adapter.py:317` | B603 | `subprocess.run([self.bindir + "/pg_isready", "-h", "127.0.0.1", "-p", str(self.port)], ..., timeout=10)` | **ACCEPTED DESIGN CONSTRAINT.** Fixed binary path (from `_pg_bindir()` fixed candidates), fixed flags, loopback host, int port, timeout 10. Bound: lab-only, fixed argv, timeout. |
| L18 | `backend/app/lab/postgres_adapter.py:343` | B603 | `subprocess.run([self.bindir + "/pg_dump", "-h", "127.0.0.1", "-p", str(self.port), "-U", user, "-d", dbname, "-O", "-x"], ..., env=self._env(password), timeout=120, check=True)` | **ACCEPTED DESIGN CONSTRAINT.** Fixed flags; password travels via child env `PGPASSWORD` (`_env()`, :338-341), never argv; `user`/`dbname` are lab-internal values. Timeout 120. Bound: lab-only, fixed argv, env-only credentials, timeout. |
| L19 | `backend/app/lab/postgres_adapter.py:351` | B603 | `subprocess.run([self.bindir + "/psql", "-h", "127.0.0.1", "-p", str(self.port), "-U", user, "-d", dbname, "-v", "ON_ERROR_STOP=1", "-q"], input=dump, ..., timeout=120, check=True)` | **ACCEPTED DESIGN CONSTRAINT.** Same as L18; stdin is the byte dump produced by `pg_dump` (:343), not user input. Bound: lab-only, fixed argv, env-only credentials, timeout. |
| L20 | `backend/app/lab/postgres_adapter.py:369` | B603 | `self.app_proc = subprocess.Popen([sys.executable, str(APP_DIR / "app.py")], env=app_env, stdout=log, stderr=log)` in `start_app()` | **ACCEPTED DESIGN CONSTRAINT.** Fixed interpreter + fixed script path (`APP_DIR` is `backend/app/lab/reference_app`, :63); env carries generated passwords (`PGPASSWORD`, `DEMO_TOKEN` from `env`, :364-368); log file is under the owned temp dir. Bound: lab-only, fixed argv, generated credentials only. |
| L21 | `backend/app/lab/postgres_adapter.py:395` | B603 | `subprocess.run([self.bindir + "/pg_isready", "-h", "127.0.0.1", "-p", str(self.port)], ..., timeout=10)` in `server_running()` | **ACCEPTED DESIGN CONSTRAINT.** Same as L17. |
| L22 | `backend/app/lab/postgres_adapter.py:478` | B110 try_except_pass | `except Exception: pass` around `conn.close()` in `cleanup()` finally-block | **FALSE POSITIVE.** Swallowing close-errors during cleanup is standard; the `finally` guarantees `self.stack.close()` runs regardless, and `cleanup_record` reports removal status. No error information is needed from a close. |
| L23 | `backend/app/lab/software.py:106` | B404 blacklist | `import subprocess` | **FALSE POSITIVE.** Import only; use is L24. |
| L24 | `backend/app/lab/software.py:131` | B603 | `subprocess.Popen([sys.executable, '-I', '-B', '-'], stdin=verified, cwd=owned, env={'PAYMENTS_DB': ..., 'PAYMENTS_TOKEN': token}, ...)` | **ACCEPTED DESIGN CONSTRAINT.** Runs the staged `payments.py` release that was just digest-verified twice (SHA-256 checked at :120 and re-checked from the opened file at :127-129) inside a fresh `TemporaryDirectory` (`owned`, :121) with `0o400` perms; `-I` (isolated) + `-B`; stdin is the verified file object, not a shell string; `token` is generated (`secrets`, above :131); readiness gated by a selector timeout. Bound: digest-verified code only, isolated interpreter, no shell, timeout. |

Note on L12/L13: they are the B310 findings M11/M12 already triaged in §4A; they
are not additional LOW findings. The 24 LOW app findings are L1-L11, L14-L24
(22 rows) + the two B607/B603 double-counted calls at L10/L15 already included
— count check: B105 1 + B404 4 + B603 13 + B607 2 + B112 1 + B107 1 + B110 2 = 24. ✓

### 4D. LOW — tests, non-assert (102, pattern groups)

All TEST-ONLY. The pattern and the reason it cannot affect production are the
same within each group; every member file:line is listed.

| Group | Test | Members | Why test-only |
|---|---|---|---|
| D1 | B105 hardcoded_password_string — **49** | `gate_helpers.py:44,75,90`; `test_application.py:34,62,73,85,268,389`; `test_data_collection.py:40,55,325,380,383,875,976`; `test_data_collection_gate_combined_failures.py:335`; `test_data_collection_gate_d1_redaction.py:113,114,222`; `test_data_collection_gate_d8_audit.py:77`; `test_data_collection_gate_d9_network_dsn.py:207,208`; `test_data_collection_redaction.py:27`; `test_evidence_review_migration.py:41,43`; `test_owner_recovery.py:16`; `test_password_management.py:12,24,27,29,30,32,34,36,38`; `test_postgres_lab.py:143,147`; `test_reviewer_access.py:10,13,29,30,32,42,51,54`; `test_team_access.py:11,43,48` (all under `backend/tests/`) | Passwords are test fixtures: passphrases posted to the test app's own `/api/auth/*` and `/api/team` endpoints (`"Reader secret passphrase 42"`, `"Initial password for person …"`, …), fake values asserted to be redacted (`FAKE_PG_PASSWORD = "gate-fake-pg-password-9"`, `FAKE_AWS_SECRET = "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY"` — the AWS documentation example key), and demo creds (`"demo-only"`, `"wrong"`) for the disposable lab app. They exist only in test processes against throwaway DBs; none is a real credential and none is read by production code. |
| D2 | B106 hardcoded_password_funcarg — **11** | `test_aws_collector.py:37,257,293`; `test_aws_cost_guard.py:20,219,240,249`; `test_evidence_monitoring_capacity.py:204`; `test_evidence_monitoring_core.py:32`; `test_postgres_job_admission.py:100,345` | Fake credentials passed to test doubles: `boto3.Session(aws_access_key_id="test", aws_secret_access_key="test", …)` and `Settings(secret="…-test-only", …)` / `password_hash="test only"`. Never leave the test process; the AWS clients are stubbed/mocked. |
| D3 | B107 hardcoded_password_default — **1** | `test_data_collection.py:762` | `fake_run_sbom_scan(..., secret="", ...)` — a test fake mirroring the app signature (see L8). Test helper only. |
| D4 | B404 blacklist (`import subprocess`) — **12** | `test_certificate_authority_application.py:11`; `test_certificate_cli.py:6`; `test_certificate_combined_application.py:11`; `test_certificate_delayed_application.py:10`; `test_certificate_shared_application.py:11`; `test_data_collection.py:6`; `test_data_collection_gate_d10_boundaries.py:112`; `test_data_collection_gate_d2_budgets.py:226`; `test_data_collection_gate_d3_d4_d5_lifecycle.py:6`; `test_data_collection_gate_original_defects.py:6`; `test_policy_recheck_application.py:55`; `test_requalification_cli.py:6` | Import statements in test files; the uses are group D5 (fixed argv, tmp dirs). |
| D5 | B603 subprocess_without_shell — **21** | `test_certificate_authority_application.py:201,211`; `test_certificate_cli.py:42,227,234`; `test_certificate_combined_application.py:230,239`; `test_certificate_delayed_application.py:171,179`; `test_certificate_shared_application.py:173,186`; `test_data_collection.py:146,147,148,150,151`; `test_data_collection_gate_d10_boundaries.py:113,114,115`; `test_policy_recheck_application.py:65`; `test_requalification_cli.py:32` | Tests invoking the repo's own CLIs (`[sys.executable, str(CLI), "--bundle", str(path), …]`, timeouts present) or `git init/add/commit` in a `tmp_path` repo. Fixed argv, no shell, test temp dirs only. |
| D6 | B607 start_process_with_partial_path — **8** | `test_data_collection.py:146,147,148,150,151`; `test_data_collection_gate_d10_boundaries.py:113,114,115` | Same `git` calls as D5 — `"git"` resolved via PATH inside tests. Test-only. |

Count check: 49 + 11 + 1 + 12 + 21 + 8 = 102. ✓

### 4E. LOW — scripts, non-assert (10, individual/small groups)

| # | File:line | Test | Flagged code | Disposition + reasoning |
|---|---|---|---|---|
| S1 | `scripts/benchmark_engine.py:19` | B404 | `import subprocess` | **FALSE POSITIVE.** Import only; use is S2. |
| S2 | `scripts/benchmark_engine.py:227` | B603 | `subprocess.Popen(command, cwd=ROOT, env=environment, stdout=PIPE, stderr=PIPE, text=True)` in `run_case()` | **ACCEPTED DESIGN CONSTRAINT.** `command` is a self re-exec: `[sys.executable, <this file>, "--worker-case", json.dumps(case), "--account-id", ..., "--region", ...]` (:222-225); `communicate(timeout=wall_limit)` with kill-on-timeout (:229-234). Bound: operator-run benchmark script, fixed argv, timeout, no shell. |
| S3 | `scripts/benchmark_joint_recovery.py:17` | B404 | `import subprocess` | **FALSE POSITIVE.** Import only; use is S4. |
| S4 | `scripts/benchmark_joint_recovery.py:113` | B603 | `subprocess.run(command, cwd=ROOT, capture_output=True, text=True, timeout=case["bounds"]["timeout_seconds"] + 5)` in `run_case()` | **ACCEPTED DESIGN CONSTRAINT.** Same self re-exec pattern as S2 (`[sys.executable, <this file>, "--worker-case", ...]`, :110-112), timeout from the case bounds + 5s. Bound: operator-run benchmark script, fixed argv, timeout, no shell. |
| S5 | `scripts/run_local_research.py:15` | B404 | `import subprocess` | **FALSE POSITIVE.** Import only; use is S6. |
| S6 | `scripts/run_local_research.py:64` | B603 | `subprocess.run(command, cwd=ROOT, env=env, stdout=stream, stderr=STDOUT, timeout=timeout, check=False)` in `execute()` | **ACCEPTED DESIGN CONSTRAINT.** `command = [sys.executable, '-c', BOOTSTRAP, str(script), '--output', str(output)]` (:60); `script` is a validator path under `ROOT` chosen by the operator running the script; timeout enforced. Bound: operator-run research script, fixed argv shape, timeout, no shell. |
| S7 | `scripts/run_postgres_lab_acceptance.py:116` | B105 | `body={"username": "demo", "password": "demo-only"}` | **TEST-ONLY.** Demo credentials for the disposable lab reference app, used by the operator-run acceptance script to assert login succeeds (and :119 `"wrong"` to assert 401). Lab-only, localhost-only, throwaway. |
| S8 | `scripts/run_postgres_lab_acceptance.py:119` | B105 | `body={"username": "demo", "password": "wrong"}` | **TEST-ONLY.** Same as S7 (negative case). |
| S9 | `scripts/start.py:10` | B606 start_process_with_no_shell | `os.execv(sys.executable, [sys.executable, "-m", "uvicorn", "backend.app.main:app", "--host", "127.0.0.1", "--port", os.getenv("CSX_PORT", "8020"), "--no-server-header"])` | **ACCEPTED DESIGN CONSTRAINT.** Fixed argv; the only variable part is the port from env `CSX_PORT` (default 8020) and the host is hardcoded loopback. Bound: operator start script, fixed argv, loopback bind. |
| S10 | `scripts/validate_composition.py:79` | B311 blacklist (`random`) | `rng = random.Random(seed)` in `cases()` | **FALSE POSITIVE.** Seeded deterministic RNG generating validation test cases (graph shapes); no security use — no tokens, no secrets, no shuffling of anything sensitive. Reproducibility is the point. |

### 4F. B101 `assert` — explicitly counted pattern groups (outside the 150/161)

| Group | Count | Members | Disposition |
|---|---|---|---|
| F1 | 3,704 | All `backend/tests/**/*.py` asserts | **TEST-ONLY (by construction).** Bandit B101 flags every `assert` in test code. Asserts are the test mechanism; they cannot affect production. No action. |
| F2 | 33 | `scripts/run_postgres_lab_acceptance.py:92,93,94,95,96,97,99,100,102,103,104,105,117,120,122,126,128,134,145,146,163,167,170,179,184,186,187,189` (28); `scripts/package_local_release.py:31` (1); `scripts/validate_delivery_refinement.py:78,83,84` (3); `scripts/validate_timed_refinement.py:68` (1). Total 28+1+3+1 = 33. ✓ | **Operator-script checks (not production).** See note below. |

These asserts are the pass/fail checks of operator-run validation/acceptance
scripts — intentional, not production code. Minor observation (not a finding):
if any of these scripts were ever run under `python -O`, their checks would be
stripped; they are currently run with plain `python3`, so this is a non-issue
today. No change recommended to silence the scanner.

**App code contains zero B101 asserts** — no `assert` in `backend/app/`.

## 5. Confirmed-vulnerability list — see §7 (numbered V1–V2)

## 6. Accepted-constraints list (with the bound that justifies each)

| # | Finding(s) | Pattern | Bound that makes it acceptable |
|---|---|---|---|
| C1 | L3 (adapters `_run`) | subprocess, list argv | Fixed internal templates only; timeout 20 default; 1 MiB output cap + kill; credentials via child env, never argv. |
| C2 | L6 (sbom `detect_scanner`) | subprocess `[binary, "--version"]` | Fixed 4-tool tuple, `shutil.which` resolution, fixed args, timeout 15. |
| C3 | L7 (sbom `run_external_scan`) | subprocess scanner templates | Fixed tool templates; paths as single argv elements; deadline + kill; output capped. |
| C4 | L10/L11 (postgres_adapter `docker info`, `_docker`) | subprocess `docker …` | Fixed argv / first-arg allowlist; internal-only callers; timeouts 10–60. |
| C5 | L15/L16 (postgres_adapter `su postgres`, passthrough `_run`) | subprocess via `su -c` | Lab-only, root-only branch; `shlex.quote` on every element; internal-only args. |
| C6 | L17/L21 (pg_isready ×2) | subprocess pg binaries | Fixed bindir path + flags; 127.0.0.1; timeout 10. |
| C7 | L18/L19 (pg_dump / psql) | subprocess pg binaries | Fixed flags; password via child env only; timeout 120; dump bytes via stdin. |
| C8 | L20 (start_app Popen) | subprocess reference app | Fixed interpreter + script path; generated credentials only; lab-only. |
| C9 | L24 (software.py staged release) | subprocess digest-verified code | Double SHA-256 verification; isolated interpreter (`-I -B`); temp dir, `0o400`; timeout. |
| C10 | M10 (osv_probe), M11/M12 (lab `_wait_http`/`_app_health`) | `urlopen` | Fixed URLs (api.osv.dev https / 127.0.0.1 loopback); timeouts 5–10; failures return safe defaults. |
| C11 | M13 (reference_app 0.0.0.0) | bind all interfaces | Lab-only disposable demo app in a container; seeded fake data; main server binds 127.0.0.1. |
| C12 | S2/S4/S6 (benchmark/research scripts) | subprocess self re-exec | Operator-run scripts; fixed argv; timeouts; no shell. |
| C13 | S9 (start.py `os.execv`) | exec uvicorn | Fixed argv; loopback host hardcoded; port from env only. |
| C14 | B-M4 (acceptance-script `_http`) | `urlopen` | Operator script; loopback-only; timeout 10. |

## 7. Confirmed vulnerabilities (numbered, with trigger + minimal fix)

### V1 — OSV fetchers do not convert `http.client.RemoteDisconnected` into the documented `ConnectionError` (LOW, known r4 residual) — FIXED in Step 1

- **Findings:** M8 `backend/app/data_collection/sbom.py:358` (`_osv_vuln_detail`, GET `/v1/vulns/{id}`) and M9 `backend/app/data_collection/sbom.py:612` (`osv_query`, POST `/v1/querybatch`). Same defect at two sites.
- **Code:** `:357-368` — `except (urllib.error.URLError, TimeoutError, ValueError) as exc: raise ConnectionError(...)`; `:609-616` — `except (urllib.error.URLError, TimeoutError) as exc: raise ConnectionError(...)`. Both `try` blocks cover `handle.read()`.
- **Trigger:** the OSV server (or a middlebox) drops the connection mid-response. `handle.read()` then raises `http.client.RemoteDisconnected` raw. It is *not* wrapped in `URLError` (that wrapping happens only during `urlopen()` itself, not during the later read), and it is not `TimeoutError`/`ValueError`, so it escapes `osv_query`/`_osv_vuln_detail` unconverted. Verified: no occurrence of `RemoteDisconnected` anywhere in `backend/` — the name is never imported or handled.
- **Impact (bounded — this is why it stays LOW):** `RemoteDisconnected` is a subclass of builtin `ConnectionError` (`http.client.RemoteDisconnected → ConnectionResetError → OSError → ConnectionError`), so both production callers still behave safely: `refresh_advisories()` (`service.py:663-668`) catches `ConnectionError` and falls back to cached advisories, and `_run_sbom_scan()` (`service.py:760`) catches broad `Exception` and fails the scan cleanly. No crash, no false-clean result, no secret exposure. The defect is a **contract violation only**: `_osv_vuln_detail`'s docstring promises "Any failure is a ConnectionError so the caller treats the advisory as unverified, never as absent" — a future caller that catches only the documented `ConnectionError` *raised by these functions*… would in fact still catch it, since the raw exception *is* a `ConnectionError` subclass. The remaining real risk is narrow: a caller that distinguishes `ConnectionError` raised *by* the OSV layer from transport-level `ConnectionError`s, or logging/metrics that key on the exception type, would misclassify this path. The r4 verdict's LOW rating stands; the Phase-1 correction (RemoteDisconnected ⊂ builtin ConnectionError) is confirmed by the class hierarchy and by the two callers' handlers.
- **Minimal fix (Step 1 worker):** in `sbom.py`, add `http.client.RemoteDisconnected` (import `http.client` at top) to the `except` tuples at :366 and :614, re-raising as `ConnectionError` with the existing message format — i.e. make the documented contract literally true. Two lines changed, no behaviour change for current callers. Alternatively catch builtin `ConnectionError` in those tuples (RemoteDisconnected is a subclass) — equivalent, one word. Do not widen to bare `Exception` (would mask programming errors).
- **Live re-test for Step 1:** stub `urlopen` to raise `RemoteDisconnected` mid-read and assert `osv_query`/`_osv_vuln_detail` raise `ConnectionError` (not raw `RemoteDisconnected`).
- **FIXED in Step 1 (2026-11-30).** `sbom.py`: added `import http.client`
  and a subclass-first `except http.client.RemoteDisconnected` handler
  (re-raising as `ConnectionError`) in `_osv_vuln_detail` (fetcher
  branch and urlopen branch) and in `osv_query` (fetcher branch);
  the `osv_query` urlopen tuple also names `RemoteDisconnected`.
  Subclass-first ordering is load-bearing, not stylistic: a plain
  tuple addition was tried first and a test caught that it is
  unreachable at `_osv_vuln_detail`, because the preceding
  `except ConnectionError: raise` catches the subclass first and
  re-raises it raw. Regression tests:
  `backend/tests/test_step1_remote_disconnected.py` (3/3 pass;
  exact-type assertions + `refresh_advisories` cache fallback).
  Bandit still flags the three `urlopen` call sites (B310 is
  pattern-based on `urlopen` use); that is expected and unchanged.
  Verdict correction (the r4 sentence was wrong — handlers DO catch
  it; "(observed live)" has no corroboration):
  `acceptance/verdict-correction-remote-disconnected.md`.


### V2 — Live-env monitor loop swallows all exceptions silently (LOW, robustness) — FIXED in Step 1

- **Finding:** L4 `backend/app/data_collection/live_env.py:118`.
- **Code:** `_Runner._loop()` (:114-119): `while not self.stop_event.wait(TICK_SECONDS): try: _tick_once(self.factory, self.settings) except Exception: continue`.
- **Trigger:** any exception inside `_tick_once()` — e.g. a DB error, a malformed live-env record, a transient I/O failure. The loop is a daemon thread (`:112`), so there is no other observer.
- **Impact:** a persistently failing tick spins forever with no log line, no metric, and no alert; the live-env monitor looks alive while doing nothing. No data corruption (the tick is read-only observation + append to a local log), no secret exposure — impact is observability only, hence LOW.
- **Minimal fix:** log before continuing, e.g. `except Exception: logger.exception("live-env tick failed"); continue` (add a module `logging.getLogger(__name__)` if absent; check what logging the module already uses first). Optionally add a consecutive-failure counter that stops the thread after N failures — not required; logging alone closes the hole. Do not remove the `try/except` (the loop must survive transient tick failures).
- **Live re-test for Step 1:** make `_tick_once` raise once, assert one log record appears and the loop continues on the next tick.
- **FIXED in Step 1 (2026-11-30).** `live_env.py`: module logger
  (`logging.getLogger(__name__)`) + `logger.exception("live-env tick
  failed")` before `continue` in `_Runner._loop()`. The `try/except`
  is kept (the loop must survive transient tick failures). Bandit B112
  at `live_env.py:118` is gone in the after-scan. Regression tests:
  `backend/tests/test_step1_live_env_logging.py` (2/2 pass — one
  failing tick logged with traceback and loop continues; repeated
  failures each logged). Log growth: ~1 record per failed tick at
  10 s tick intervals, no cap needed.


### Not confirmed (explicitly checked, no finding)

- No `shell=True`, `os.system`, or `os.popen` anywhere in `backend/` or `scripts/`.
- No `pickle`, `eval(`, or builtin `exec(` anywhere in `backend/` or `scripts/` (including tests).
- No weak hashes (`hashlib.md5/sha1`) anywhere in `backend/app` or `scripts/`; password hashing is scrypt (`auth.py:21-25`, n=131072, r=8, p=1, 16-byte salt, `hmac.compare_digest`); tokens/CSRF use SHA-256 HMAC (`auth.py:38-44`).
- No hardcoded production passwords: the only B105 in app code is the `"!access-revoked"` sentinel (L1, false positive); the only `password = "..."`-shaped line in app code is the `PGPASSWORD=` env construction for the lab docker exec (generated password, not hardcoded).
- No SQL string formatting with user input: all B608 sites interpolate int constants, module constants, or `_quote_ident()`-escaped catalogue names (§4A). The psycopg path uses `cursor.execute(sql, params)` with `params=()`; the psql path passes fixed SQL via `-c`.
- No `requests` library use at all; every `urlopen` call site in app code carries an explicit `timeout=` (5/10/15s) — verified by grep (no `urlopen(` without `timeout`).

## 8. Dependency audit (pip-audit, recorded not installed-heavy)

- Tool: `pip-audit 2.10.1`, command: `PYTHONPATH=~/.local/lib/python3.12/site-packages python3 -m pip_audit -r requirements.lock --format json` (exit 1 = vulnerabilities found; full JSON was inspected, not persisted — this section is the record).
- Result: **5 vulnerability records in 3 packages** (31 dependencies audited):

| Package (pinned) | Advisory | Fix version | Summary |
|---|---|---|---|
| `certifi==2026.7.22` | PYSEC-2026-4320 (×2 records, same id) | `2026.10.18` | Bundled CA store includes the `emSign ECC Root CA - G3` root; eight eMudhra intermediates chaining to it have compromised private keys (revoked by the CA). An attacker holding a compromised key could issue certificates trusted by this store. |
| `cryptography==49.0.0` | PYSEC-2026-3552 (×2 records, same id) | `50.0.0` | `pkcs7_decrypt_der/pem/smime` leak the recovered RSA length through distinguishable error paths (oracle). |
| `opentelemetry-api==1.45.1` | CVE-2026-126360 | `1.45.2` | ReDoS in `TraceContextTextMapPropagator.extract()` on a crafted `traceparent` value (long whitespace run). |

- Applicability to this app (read-only check, no runtime test): no app code
  imports `opentelemetry`, `certifi`, or `cryptography.pkcs7` (grep over
  `backend/app` + `scripts/` — only unrelated "certificate" hits in the engine's
  strategy-certificate code). So the `cryptography` oracle and the OTel ReDoS
  are **not reachable from app code** as written. The `certifi` CA issue is the
  only one with a live trust path (boto3/httpx use certifi's bundle for TLS),
  and only if the app ever negotiates TLS with a host presenting a cert from a
  compromised eMudhra intermediate — narrow, but it is a trust-store defect,
  so the recommended action is the same for all three: **bump the lock**
  (`certifi>=2026.10.18`, `cryptography>=50.0.0`, `opentelemetry-api>=1.45.2`),
  re-run the test suite, and re-run pip-audit. These are dependency bumps, not
  bandit findings, and are listed here so Step 1 can close them in one pass.
  (Note: `requirements.lock` pins `cryptography==49.0.0` while the lock file
  itself lists 45 lines / 31 audited deps; `requirements.txt` does not pin
  these three directly — the bumps belong in the lock.)
- **After (Step 1, 2026-11-30): 0 records, exit 0.** `requirements.lock`:
  `certifi==2026.10.19` (advisory says upgrade to 2026.10.19 or later;
  2026.10.18 is the minimum fix, 2026.10.19 restores the unaffected
  emSign roots), `cryptography==50.0.0`, `opentelemetry-api==1.45.2`.
  `requirements.txt`: `cryptography>=44,<50` relaxed to `>=44,<51`
  (the old bound blocked the fix version). Full JSON:
  `acceptance/step1-pip-audit-after.json` (before:
  `acceptance/step1-pip-audit-before.json`). Focused suites re-run
  after the bumps (gate D-files, new Step 1 tests, redaction,
  data-collection): see `acceptance/step1-focused-suites.log` — no
  bump broke anything, no revert needed.
- **pip-audit 2.10.1 quirk (recorded, not hidden):** the after-run
  silently drops `opentelemetry-api==1.45.2` from its audited list
  (31 deps before → 30 after, with the package absent, not listed
  clean; the same happens for the new `httpx2`/`httpcore2`/`truststore`
  pins). Verified independently instead, via direct OSV API queries
  (`POST https://api.osv.dev/v1/query`): `opentelemetry-api 1.45.2`
  → `{}` (no vulns; control: 1.45.1 returns `GHSA-mf5v-w3w3-f6cg`,
  the CVE-2026-126360 alias), `certifi 2026.10.19` → `{}`,
  `cryptography 50.0.0` → `{}`, `httpx2 2.17.0` → `[]`,
  `httpcore2 2.17.0` → `[]`, `truststore 0.10.5` → `[]`. So the
  "0 records" conclusion holds per-package, but it rests on the OSV
  direct queries for the dropped packages, not on pip-audit alone.
- **Deprecation warning (Step 1 (g)):** `StarletteDeprecationWarning:
  Using httpx with starlette.testclient is deprecated; install httpx2
  instead` reproduced in a focused D1 run before the fix, gone after
  installing `httpx2==2.17.0` (12/12 pass, no warnings). Added to
  `requirements.lock`: `httpx2==2.17.0`, `httpcore2==2.17.0`,
  `truststore==0.10.5`; to `requirements.txt`: `httpx2>=2,<3`. No app
  code changed. No revert needed; not known-benign — fixed.


## 9. Isolation-code verification (read-only, for the Step 1 worker's live re-test)

### 9a. Bare-`ghp_` token in telemetry — fixing code PRESENT in dev/

- `backend/app/data_collection/redact.py:37`: `re.compile(r"ghp_[A-Za-z0-9]{20,}")` — a **bare-token** pattern: it matches a GitHub personal-access token anywhere in the text, with no `key:`/`token=` prefix required. Sibling patterns cover `gho_`, `ghu_`, `ghs_`, `ghr_` (:38-41) and `github_pat_` (:42).
- `redact.py:268-281` `redact_text()` applies **all** `_PATTERNS` in order (plus `_redact_unterminated_pem` first and `_redact_dsns` at the DSN position), so a bare `ghp_…` token is replaced wherever `redact_text` runs.
- Telemetry path: `backend/app/data_collection/adapters.py:58-60` `_telemetry()` redacts both `message` (`redact_text`) and `details` (`redact_obj`); `_resource()` (:47-49) and `_gap()` (:53-55) do the same for names/details/messages. Every telemetry/resource/gap string emitted by the adapters therefore passes through the `ghp_` pattern. (Also `service.py:128` redacts stored scan targets, `:158-159` redacts paths in configs.)
- Step 1 live re-test: feed a bare `ghp_` + 36-char token through `_telemetry()` / `_resource()` and assert the token does not appear in the output (and that a 20–35-char `ghp_` string is also caught, per the `{20,}` bound). Known related residual from Phase 1 (not re-verified here, flagged for Step 1): R-F4a — bare `redact_text` is line-unsafe for PEM in some paths and only `PemLineRedactor` (`redact.py:171`) closes it; check the telemetry path uses the right redactor for multi-line values.

### 9b. `~/.ssh` boundary — enforcing code PRESENT in dev/

- `backend/app/data_collection/boundaries.py:46`: `_DENIED_COMPONENTS = {".ssh", ".aws", ".gnupg", ".kube", ".docker"}`.
- `boundaries.py:66-77` `sensitive_reason(resolved)`: rejects any resolved path with a `.ssh` **component** anywhere in it (`for part in resolved.parts: if part in _DENIED_COMPONENTS`), plus credential filenames (`is_credential_filename`, :54-61: `id_rsa`/`id_ed25519` prefixes, `.pem`/`.key`/`.p12`/`.pfx` suffixes, `.netrc`, `session.key`).
- Enforcement points: `validate_filesystem_path()` (:116-131) calls `sensitive_reason()` at :121 and raises `ValueError` — this gates source paths; `validate_collection_root()` (:133-145) calls `denied_reason()` at :140 (which adds the system prefixes `/etc`, `/private`, `/System`, `/proc`, `/sys`, `/dev`, :45) — this gates new approved roots. Both raise before any read/write.
- Step 1 live re-test: `validate_filesystem_path(str(Path.home() / ".ssh" / "id_rsa"))` and `"/tmp/../etc/passwd"` must raise `ValueError` (this is exactly what `test_b5_sensitive_paths_rejected_at_create` asserts — `test_data_collection_gate_original_defects.py:140-142`); also verify a path *named* e.g. `my.ssh` (not a component) is not falsely rejected, and that `~/.ssh` as a proposed collection root is rejected by `validate_collection_root()`.

## 10. Notes for the Step 1 worker

1. **Do not "fix" the FALSE POSITIVE or TEST-ONLY items.** In particular: do not
   rename `REVOKED_PASSWORD`, do not add `# nosec` comments to the 3,704 test
   asserts, do not replace the `0.0.0.0` lab bind with loopback (it would break
   the Docker lab), and do not remove the `secret=""` parameter by inventing a
   secret — if removed at all, delete the parameter.
2. **V1 fix is 2 lines** (two `except` tuples in `sbom.py`). V2 fix is ~2 lines
   (log in `live_env.py`). Both need the live re-tests in §7, not just a
   re-run of bandit.
3. **Dependency bumps** (§8) are separate from the bandit findings; bump, run
   the suite, re-run pip-audit.
4. **Re-run bandit after the fixes** with the §1 command and confirm: 0 HIGH,
   MEDIUM 25 → 25 (V1/V2 are LOW; counts by severity do not change — the
   findings disappear only if the worker adds `# nosec` with justification,
   which is optional), LOW non-assert unchanged except any dead-code removal.
   Do not chase a zero-finding bandit run: 115 TEST-ONLY + 19 FALSE POSITIVE +
   24 ACCEPTED findings are expected to remain.
5. **Open question (not a finding):** `scripts/` was outside the r4 scan scope.
   If the program wants `scripts/` in the standing scan scope, the baseline
   becomes 25 MEDIUM / 136 non-assert LOW as recorded here; if not, the
   baseline stays 24 / 126 and the 11 script findings live in this draft only.

## 11. Step 1 close-out detail (2026-11-30)

### 11a. Bandit before/after (comparable universe only)

Re-run command (same as §1):
`cd dev && PYTHONPATH=/home/hatch/.local/lib/python3.12/site-packages python3 -m bandit -r backend scripts -f json -o acceptance/bandit-dev-2026-11-30-after-step1.json`

| Scope | HIGH | MEDIUM | LOW | Total | Non-assert LOW |
|---|---|---|---|---|---|
| Before (P6 draft, 2026-11-30 16:47 UTC) | 0 | 25 | 3,873 | 3,898 | 136 |
| After — pre-existing files only | 0 | 25 | 3,877 | 3,902 | 136 |
| After — merged-in files only (NOT triaged here) | 0 | 3 | 99 | 102 | — |
| After — raw totals (both universes) | 0 | 28 | 3,976 | 4,004 | — |

Step 1 delta on the comparable universe: **+4 LOW, all B101 asserts**
from the 3 new R-F4a regression tests in
`test_data_collection_redaction.py`. MEDIUM unchanged (25), non-assert
LOW unchanged (136). V2's B112 is gone; V1's three B310 sites remain
flagged at their shifted lines (`sbom.py:365, :630, :655`) because B310
is pattern-based on `urlopen` use — the fix converts the exception, it
does not remove the call, so no change is expected there. No code was
changed to silence the scanner.

### 11b. Findings in files merged during Step 1 (NOT triaged — route to the merge worker)

9 non-test files merged by the concurrent Mac-reconciliation worker
(17:00–17:05 UTC, `dev/MAC_MERGE_PLAN.md`) carry 39 findings
(3 MEDIUM, 36 LOW — 25 non-assert + 11 B101 asserts). Listed verbatim
from the after-scan JSON for routing; no disposition is asserted here.
(The other 63 findings in the raw after-vs-before delta are the 4 new
Step 1 test files' own B101/B105/etc. — test-only by construction.)

MEDIUM (3): `backend/app/lab/image_probe.py:29, :35, :40` — B310
`urlopen` (3 sites).

LOW, non-assert (22): `backend/app/lab/image_probe.py:7` B404,
`:25` B603; `backend/app/lab/image_runtime.py:10` B404, `:69, :71,
:84` B603, `:71, :84` B607; `scripts/benchmark_summary_queries.py:27`
B106; `scripts/benchmark_workspace.py` has no non-assert finding
(3× B101 only); `scripts/prepare_ui_qa.py:24` B105; `scripts/qualification_manifest.py:6`
B404, `:15` B603, `:15` B607; `scripts/qualify_local_runtime.py:10`
B404, `:40, :122` B603, `:122` B607, `:66, :78, :81` B105;
`scripts/scan_payments_releases.py:14` B404, `:26` B603;
`scripts/validate_external_recovery.py:11` B404, `:129, :157` B603.
(The remaining 77 are B101 asserts in the merged test/validation
scripts; counts by file are in the after-scan JSON.)

Note: the merged scripts were NOT in the P6 draft's scope, so the
draft's "11 script findings" baseline does not cover them either.

### 11c. Authorization findings (NOT fixed — flagged for the coordinator)

From the new Step 1 auth tests (`test_step1_isolation_auth.py`,
6/6 pass — they pin behaviour as implemented, they do not add
enforcement):

1. **Owner gate on data sources is postgres-only.** `main.py`
   gates create/test/sync on `kind == "postgres_db"`. A collaborator
   CAN create (201), test (200), sync (202) and update (PUT 200)
   non-postgres sources. Bounded by design (sources read only under
   owner-approved collection roots; boundary validators still apply),
   but the pre-existing `test_postgres_test_and_sync_require_owner`
   only probed a postgres source, so the distinction was invisible.
   Product decision whether to extend the gate; do not silently add.
2. **Collaborators can create SBOM scans** (`require_user` only) and
   so consume the shared 50-job queue. Same category as (1).
3. Everything else probed enforces what it claims: reviewer
   read-only on all mutations, delete/roots/repair owner-only,
   50-job cap → 429, session/CSRF/origin checks as documented.

### 11d. Residuals and non-fixes carried forward

- R1: pre-revision `sbom_scans` rows with a secret-bearing target
  stored verbatim are NOT backfilled by migration 0011 (see its
  docstring). A repair sweep for pre-revision rows is a separate
  follow-up if wanted.
- O4/O2/T1/T2 and R-F6a/R-F2a/R-F1a from Phase 1 are untouched by
  Step 1 (out of scope; no change).
- `runtime/session.key` appeared in `dev/` during Step 1
  (2026-11-30 17:00:08 UTC) — not created by this worker (Step 1
  tests use tmp_path workspaces only). Flagged for the coordinator:
  confirm its provenance; it is not in the r4 manifest.
- A `.venv/` was created inside `dev/` during Step 1, also not by
  this worker. Same flag as above.

## 12. Fix-round triage — the verdict's 16 untriaged findings (worker H, 2026-12-01)

Source: Phase 6 verdict §4 L5. Baseline is the verdict's
`acceptance/bandit-integrated-2026-12-01.json` (0 HIGH / 29 MED / 4,294
LOW, 4,323 total, loc 47,216). Re-run command (same scope as the
baseline — `backend` + `scripts`):
`cd dev && PYTHONPATH=/home/hatch/.local/lib/python3.12/site-packages python3 -m bandit -r backend scripts -f json -o acceptance/bandit-worker-h-2026-12-01.json`
Current totals: **0 HIGH / 31 MED / 4,496 LOW, 4,527 total, loc 48,558**
(MED +2, LOW +202, loc +1,342 vs baseline).

Composition of the delta: B101 asserts +205 (4,117 → 4,322 — all in
fix-round test files, covered by pattern group F1, test-only by
construction); the two new MEDIUMs are both in worker H's own new test
files and are triaged below (H-17, H-18). The remaining non-B101 delta
is line shifts from fix-round edits, not new findings. **No confirmed
vulnerability was added by the fix round; no HIGH exists.**

### 12A. The verdict's 16, dispositioned

| # | File:line (current) | Test | Flagged code | Disposition + reasoning |
|---|---|---|---|---|
| H-1 | `backend/tests/test_step2a_relationships.py:44` | B108 MEDIUM | `config={"path": "/tmp"}` in a `DataSource` seed | **TEST-ONLY.** A local-directory source pointing at /tmp inside a test workspace; the test reads only files it wrote. Same pattern as the nine Step 1 B108s (§4A). No production path. |
| H-2 | `backend/app/data_collection/service.py` (was :1209) | B110 LOW | `except: pass` around flagging after scan completion | **FIXED (not a residual).** L5(a): a `logger.exception(...)` line was added, so the failed flagging now leaves a trace in the service log. Bandit no longer flags this site — it is absent from the 2026-12-01 re-run. |
| H-3 | `backend/app/data_collection/service.py` (was :1258) | B110 LOW | `except: pass` around incident insert in `_fail_scan` | **FIXED (not a residual).** Same L5(a) fix as H-2; also absent from the re-run. |
| H-4 | `backend/app/lab/rebuild.py` (was :148) | B110 LOW | `except: pass` around flagging after rebuild rescan | **FIXED (not a residual).** Same defect class, same L5(a) fix (`logger.exception` added, `backend/app/lab/rebuild.py` logger `cloudsentinel.lab.rebuild`); absent from the re-run. |
| H-5 | `backend/app/lab/rebuild.py:28` | B404 LOW | `import subprocess` | **FALSE POSITIVE.** Import only; the uses are H-11–H-13 (fixed argv, internal-only, timeouts). |
| H-6 | `backend/app/lab/software.py:10` | B404 LOW | `from subprocess import SubprocessError` | **FALSE POSITIVE.** Import only (the exception class, not a call); the module's Popen use is the already-triaged L24 (digest-verified staged code, isolated interpreter, no shell). |
| H-7 | `backend/tests/test_collection_lifecycle.py:77` | B404 LOW | `import subprocess` | **TEST-ONLY.** Import in a test file; the uses are test-local subprocess calls on tmp dirs (group D4/D5 pattern). |
| H-8 | `backend/app/lab/rebuild.py:137` | B603 + B607 LOW (same call, 2 findings) | `subprocess.run(["docker", "build", "-t", image_tag, ...])` | **ACCEPTED DESIGN CONSTRAINT (×2 findings, one call).** Fixed argv template; the only variable part is `image_tag = f"cloudsentinel-payments:{version}"`, and `version` is now containment-validated by `validate_release_version()` (L2: `^[A-Za-z0-9][A-Za-z0-9._-]{0,39}$`, rejects `..`, separators, empty, >40 chars; route maps violations to 422). No shell; timeout present. Partial path is intentional (docker's location varies). Bound: lab-only, validated version, fixed template, timeout. |
| H-9 | `backend/app/lab/rebuild.py:142` | B603 + B607 LOW (same call, 2 findings) | `subprocess.run(["docker", "images", ...])` | **ACCEPTED DESIGN CONSTRAINT (×2 findings, one call).** Fixed argv, no variable parts at all, timeout present. Same bound as H-8. |
| H-10 | `backend/app/lab/rebuild.py:195` | B603 + B607 LOW (same call, 2 findings) | `subprocess.run(["syft", image_tag, ...])` | **ACCEPTED DESIGN CONSTRAINT (×2 findings, one call).** Fixed argv template; `image_tag` is the same L2-validated value as H-8. No shell; timeout present. Bound: lab-only, validated image tag, fixed template, timeout. |
| H-11 | `backend/tests/test_step2a_invalidation_requalify.py:239` | B105 LOW | `'Reviewer passphrase 42'` | **TEST-ONLY.** Fake passphrase posted to the test app's own `/api/team` endpoint. Never leaves the test process. Same pattern as D1. |
| H-12 | `backend/tests/test_step2a_relationships.py:691` | B105 LOW | `'Strong test passphrase 42'` | **TEST-ONLY.** Fake passphrase for a test login (`/api/auth/login`); same pattern as D1. |
| H-13 | `backend/tests/test_step2a_relationships.py:781` | B105 LOW | `'h'` (fake password hash seed) | **TEST-ONLY.** A one-character fake hash in a test DB seed; not a credential. Same pattern as D1. |

Count check: 1 MEDIUM (H-1) + 15 LOW = 16. ✓ The 15 LOW are 3 B110
(H-2–H-4) + 3 B404 (H-5–H-7) + 6 subprocess flags (H-8–H-10: three
calls, each flagged twice — once B603, once B607) + 3 B105 (H-11–H-13).
Of the 16: 3 FIXED (H-2–H-4, the B110s — gone from the re-run) and 13
dispositioned as test-only / false positive / accepted constraint
(H-1, H-5–H-13 as rows; H-8–H-10 contribute 6 findings, not 3).

### 12B. New findings from worker H's own new test files (2 MEDIUM)

| # | File:line (current) | Test | Flagged code | Disposition + reasoning |
|---|---|---|---|---|
| H-17 | `backend/tests/test_l7_workloads_imported.py:63` | B108 MEDIUM | `config={"path": "/tmp"}` in a `DataSource` seed | **TEST-ONLY.** Same pattern as H-1: a local-directory source at /tmp inside the test workspace, reading only files the test wrote. |
| H-18 | `backend/tests/test_l10_incident_downgrade_preserves.py:50` | B608 MEDIUM | f-string SQL `f"SELECT ... FROM {table}"` | **TEST-ONLY.** `table` is one of two literals chosen by the test itself (`"incidents"` / `"incidents_0012_archive"`); no user input, no request data, no variable from outside the test reaches the string. No injection path. |

These two are the whole MEDIUM delta (29 → 31). No new MEDIUM exists
in production code.

### 12C. Line shifts in pre-existing triaged findings (no re-triage needed)

Fix-round edits moved the flagged lines of findings already triaged in
§4; the dispositions stand, only the line numbers moved. Verified
present in the 2026-12-01 re-run at the new lines:

- B310 `sbom.py` ×3 (M8/M9/M10): `:365, :630, :655` (verdict) → `:452, :717, :742` (L9 added the CVSS vector scorer above them).
- B603 `sbom.py` ×2 (L6/L7): `:307, :723` → `:367, :810` (same L9 shift).
- B107 `service.py` ×2 (L8 — see the CORRECTED row in §4C): `:988, :994` → `:1090, :1096` (L5/L6/L7 edits above them).
- B105 `test_data_collection_gate_combined_failures.py` (D1): `:335` → `:338`.
- B310 `scripts/run_postgres_lab_acceptance.py:53` (B-M4): unchanged at :53.

The two B110s in `backend/app/lab/postgres_adapter.py:260, :502`
(L14/L22) are unchanged and still triaged as FALSE POSITIVE there.

### 12D. L8 correction (see §4C)

The Step 1 L8 entry ("the `secret` parameter is dead") was wrong. The
§4C row has been corrected in place (marked CORRECTED 2026-12-01):
`run_sbom_scan()` passes `secret=` to `_run_sbom_scan()` (`service.py:1092`),
which calls `scan_target(scan, secret)` (:1102) → `unseal(scan.target_sealed, secret)`
(:1086); `unseal()` (`backend/app/secrets.py:15-19`) raises `RuntimeError`
on a wrong secret. The `""` default is a no-secret sentinel for
secret-free targets, never a credential. Disposition: NOT A FINDING.
