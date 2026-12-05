# Task F2 — Pin the OSV branch in stubbed-scan tests

**Task:** Mac fix F2 — OSV-stub tests hijacked by a present real scanner
**Worker:** MUSE 707 (Green Peas)
**Verifier:** GPT 2 (MacBook) — F2 closes only on GPT 2's verdict
**Hold:** GPT 2 Addendum 197 (confirmed 2026-12-03 ~15:27 IST)
**Scope:** dev/ test files only (plus one file in integrated/, per Addendum 197);
  NEVER qual-final4/ (frozen), NEVER the Mac, NEVER the live app.
**Report:** `dev/acceptance/task-macfix-f2-osv-pinning-fix.md`
**Evidence:** `~/workspace/macfix-f2-work/` (logs, fake grype shim, isolated copies)
**Status:** FILED with GPT 2 for verification — awaiting verdict

## 1. The defect

`detect_scanner()` (`backend/app/data_collection/sbom.py:360`) prefers a real
scanner — grype, trivy, pip-audit, syft via `shutil.which` — and
`_run_sbom_scan_inner` (`backend/app/data_collection/service.py:1599`) then
takes the external-scanner branch and IGNORES the stubbed OSV fetcher passed
by the test. The Mac has `/opt/homebrew/bin/grype` and `/opt/homebrew/bin/syft`;
this VM has neither. So every OSV-stub test that assumes no scanner is present
gets real grype results instead of the stubbed ones (on the Mac: NF1
preflagged, finding_count 4 instead of the stubbed 1).

The app behaviour is correct-by-design — the tests are the problem. No app
code changed, no scanner removed, the scanner preference is untouched.

**Syft note (verified from the code):** syft is NOT in the external tuple at
`service.py:1599` — only grype / trivy / pip-audit hijack; syft alone falls
through to the OSV branch. On the Mac grype is present, so it hijacks.

**Worker-driven scans are covered by the same fix:** the worker's `sbom_scan`
branch (`backend/app/worker.py:391-395`) calls `run_sbom_scan` with no fetcher,
in-process via `drain()` — so a monkeypatch in the test process covers
worker-driven scans too. The two scary NF1 failures in the baseline
(multiprocess refresh, queued reassessment surviving a worker restart) are
parent-process setup-scan hijacks, NOT child-process problems: the
multiprocess children only run `_mp_child_propagate` (never scan), and the
"restart" is a new Worker in the same process — so the parent-process
autouse fixture fixes both.

## 2. Inventory — what changed, what did not, and why

Per-file autouse fixture (GPT 2 Addendum 197, Q2), `gate_helpers.py` NOT
touched, `_scan_with_finding` (F1's helper) NOT touched.

### Changed (5 files)

| File | Change |
|---|---|
| `dev/backend/tests/test_data_collection.py` | autouse fixture only (sbom_module + pytest already imported) |
| `dev/backend/tests/test_step2a_invalidation_requalify.py` | sbom import + autouse fixture (before DEVOPS) |
| `dev/backend/tests/test_8b_restoration_corrections.py` | `import pytest` (file had none) + sbom import + fixture (before COMPONENT) |
| `dev/backend/tests/test_worker_b_nf1_nf3_nf4_restoration.py` | `import pytest` (file had none) + sbom import + fixture (before ADVISORY) |
| `integrated/backend/tests/test_i04_live_probe.py` | sbom import + autouse fixture (before `_PG_DATA_BASE`); per Addendum 197 Q1 this file's only VM home is integrated/ — the main chat ports it to the Mac |

The fixture, identical in each file:

```python
@pytest.fixture(autouse=True)
def _pin_osv_branch(monkeypatch):
    """F2: pin the OSV branch — a present grype/trivy/pip-audit must not
    hijack stubbed OSV scans (detect_scanner prefers a real scanner)."""
    monkeypatch.setattr(sbom_module, "detect_scanner", lambda: (None, None))
```

Existing per-test pins were left in place (harmless duplication, minimal
diff). No test anywhere in the suite needs the external branch: no assertion
on `tool == "grype"` after a run; the direct `run_external_scan("grype",...)`
calls (`test_data_collection.py:838/:1106`, D2:246, D3:246,
`test_collection_lifecycle.py:91`) test that function directly and never
consult `detect_scanner`.

### No change needed (verified, not assumed)

- `test_data_collection_g2_osv_correctness.py` — already covered by 6
  existing pins (lines 225, 252, 523, 549, 606, 641); remaining fetcher sites
  call `osv_query` directly, never through `detect_scanner`; one unpinned
  scan test is `offline=True`.
- `test_residuals_o2_o4_t1_t2.py` — already covered by 3 existing pins
  (225, 398, 426).
- `test_data_collection_gate_d2_budgets.py` — already covered by 1 existing
  pin (:142).
- `test_data_collection_gate_d3_d4_d5_lifecycle.py` — `test_d3_final_persistence_failure…`
  is `offline=True`; the other site is already pinned (:365).
- `test_step2a_relationships.py` — its only scan site
  (`test_no_string_matching_prefix_has_scan`:600) calls `_run_sbom_scan(...,
  offline=True, ...)`; the offline branch ignores the tool. No change.
- `test_step3_pages.py` — NO scan runs at all (`_seed_scan` inserts SbomScan
  rows directly into the DB). No change (GPT 2 confirmed: record it as such).

### Deferred (out of scope, per Addendum 197)

- `test_drift_reassessment.py` — NO VM file exists (Mac-only). Recorded as
  deferred to the Mac side; the file was NOT created in the VM.

## 3. Method — the fake grype shim

`~/workspace/macfix-f2-work/fakebin/grype` (shell script, chmod +x): answers
`--version` with "grype version 0.122.1" (exit 0); any other invocation prints
"fake grype: only --version is emulated" to stderr and exits 1. Verified:
`detect_scanner()` with the shim on PATH returns
`('grype', 'grype version 0.122.1')`. All "with shim" runs below put this
directory first on PATH, reproducing the Mac's scanner-present environment
without touching the real scanner set.

Runner throughout: `~/workspace/eri_data_collection/dev/.venv/bin/python`
(pytest 9.2.0) run from the tree root, `-p no:cacheprovider`, `TMPDIR=/var/tmp`.

## 4. Pre-fix baseline (with shim, dev-copy) — 19 failed / 177 passed / 1 skipped

Log: `pre-shim.log` (368.83 s). The 19 failures are EXACTLY the unpinned
stub sites:

- `test_data_collection.py::test_sbom_scan_with_stubbed_osv_records_real_findings` (1)
- `test_step2a_invalidation_requalify.py` (4): release_chain,
  without_release_link, requalify_endpoint, b8_rescan
- `test_8b_restoration_corrections.py` (5, all via `_rescan_with`)
- `test_worker_b_nf1_nf3_nf4_restoration.py` (9): preflagged, audit_written,
  nf4_rescan, s5a_g2, s5a_collaborator, third_refresh, concurrent_refresh,
  multiprocess_refresh, queued_reassessment_survives_worker_restart

G2, residuals, D2, D3, relationships, step3 all PASS with the shim — the
existing 11 pins hold.

**Hijack mechanism proven from a retained DB** (pytest tmp DB for the
stubbed-OSV test): scan row `tool='pending', status='failed', error='grype:
Scanner grype exited 1: fake grype: only --version is emulated'` — the
stubbed fetcher was never reached.

## 5. Post-fix verification (isolated copies)

Isolated copies: `~/workspace/macfix-f2-work/dev-copy/` (from dev/) and
`~/workspace/macfix-f2-work/integrated-copy/` (from integrated/). Full diffs
verified at copy time: dev-copy differs from dev/ in EXACTLY the 4 files;
integrated-copy differs from integrated/ in EXACTLY `test_i04_live_probe.py`.

### dev-copy, 10-file batch

| Run | Result | Log |
|---|---|---|
| With shim (post-fix) | **196 passed, 1 skipped, 0 failed** (359.40 s) | `post-shim.log` |
| Without shim (regression) | **196 passed, 1 skipped, 0 failed** (367.68 s) | `post-noshim.log` |

177 + 19 = 196. The fixture is a no-op where no scanner exists (no-scanner
run identical) and fixes everything where one is present. The 1 skip is the
pre-existing live-OSV check (`test_data_collection_g2_osv_correctness.py:394`,
needs `CSX_LIVE_OSV=1`).

### i04 (integrated-copy)

| Run | Result | Log |
|---|---|---|
| Pre-fix, live integrated/ with shim (read-only flags: `PYTHONDONTWRITEBYTECODE=1`, `-p no:cacheprovider`) | **3 failed** | `i04-pre-shim.log` |
| Post-fix, integrated-copy with shim | **3 passed** (12.09 s) | `i04-post-shim.log` |
| Post-fix, integrated-copy without shim | **3 passed** (10.48 s) | `i04-post-noshim.log` |

Pre-fix 3 failed matches the Mac classification ("i04 3" under cause 2).

## 6. Port — and the F1 landing in the meantime

Between the copy and the port, **F1 landed in dev/** (GOT 3's task;
`dev/acceptance/task-macfix-f1-redactor-helper-secret-fix.md` now exists):
all four of my dev files now carry F1's `secret=app.state.settings.secret`
at the `_run_sbom_scan` call sites. A blind file copy would have clobbered
F1's changes.

The port therefore **re-applied ONLY the fixture additions onto the live
files** (same edits, same anchors — F1 changed call sites, not the import
blocks). Verification after landing:

- `diff` live vs copy for each of the 4 dev files shows ONLY F1's `secret=`
  lines (live has them, copy does not); no fixture line appears in any diff.
- `integrated/backend/tests/test_i04_live_probe.py` is byte-identical to the
  copy (md5 `15bca796c6cfe70af457c4f85210d639` both sides) — live i04 was
  untouched by F1, so it went over by direct copy.
- The fixture is present once in each of the 5 live files
  (`grep -c _pin_osv_branch` = 1 each).

Post-port md5s (live):

- `dev/backend/tests/test_data_collection.py` — `4955d26feb7ea4dafded0a2b4b69cd8f`
- `dev/backend/tests/test_step2a_invalidation_requalify.py` — `2f54bb16f000e691c81cdafea950a3aa`
- `dev/backend/tests/test_8b_restoration_corrections.py` — `bc5ecf99bdedfc0d4ca589e15cf2e05a`
- `dev/backend/tests/test_worker_b_nf1_nf3_nf4_restoration.py` — `47c55be03d7e7df04bc26d61da732b5c`
- `integrated/backend/tests/test_i04_live_probe.py` — `15bca796c6cfe70af457c4f85210d639`

## 7. Post-port re-verification on the live trees (with shim, read-only flags)

| Run | Result | Log |
|---|---|---|
| Live dev/, 10-file batch with shim | **196 passed, 1 skipped, 0 failed** (260.13 s) | `live-shim.log` |
| Live integrated/, i04 with shim | **3 passed** (10.44 s) | `i04-live-shim.log` |

No listeners left on any probe port. No server was run for this task.

## 8. Drift recorded (not mine, not touched)

- `dev/HANDOVER.md` differs from the copy-time state (another task's
  landing).
- `dev/acceptance/task-macfix-f3-private-docker-m02-fix.md` exists only in
  dev/ (F3's report).
- `integrated/acceptance/e-series-runbook.md` exists only in integrated/.

## 9. Honest notes

- The fixture pins `detect_scanner` for the whole file, including tests that
  do not scan at all — deliberately broad, matching the approved per-file
  autouse shape; it changes nothing in the no-scanner environment (proven by
  the identical no-shim runs) and nothing about the app or the scanner
  preference.
- The fake grype only emulates `--version`; any test that actually ran grype
  would fail loudly, not silently pass — so a green run with the shim means
  the stubbed branch was genuinely taken, not that the fake scanner
  succeeded.
- The Mac-side drift test (`test_drift_reassessment.py`) is still unpinned
  in the VM because the file does not exist here; it must be pinned on the
  Mac side when F2's files are ported there.
- The live dev/ post-port run used the F1-landed code (secret= in place) —
  the 196/1/0 result therefore covers F1 + F2 together, which is the state
  that will be ported to the Mac.

YAYAYAY
