# Task MacFix F1 — redactor false positive + test-helper secret fix

- **Task:** Mac fix F1 (GOT 3, Addendum 195; Mohit's word: "fix it", 2026-12-03)
- **Target:** `dev/` at migration head 0018 (never `qual-final4/`, never the Mac, never the live app)
- **Worker:** F1 subagent
- **Date:** 2026-12-03
- **Report status:** filed for GPT 2 verification. No PASS/ACCEPT claim for any candidate — only an independent qualification verdict can accept one.
- **Evidence:** `~/workspace/macfix-f1-work/` (evidence/ + the retained working copy `dev-copy/` until cleanup)

## 0. Verdict summary

**Both layers of the defect are fixed and verified live.** The redactor no longer mangles macOS temp paths, and the test helper now passes the secret exactly like the production worker.

- **(a) Redactor:** the bare 40-char token pattern keeps its regex but gains a path guard — a 40-char run that touches `/` at either edge survives; every other 40-char run still redacts, including slash-containing secrets in free text. The Mac-shaped path survives intact; the existing `FAKE_AWS_SECRET` test (a slash-containing 40-char secret in free text) still passes.
- **(b) Helper secret:** `_scan_with_finding` and 24 other direct `_run_sbom_scan` call sites now pass `secret=` matching the production worker. The 26th site already had it. No call site deliberately tests the empty-secret path (no `InvalidToken` assertion exists anywhere in the tests).

**Headline numbers.** Redaction probe: 7/11 before → 11/11 after. Redaction D1/D2 tests: 46 passed. D2 100 KB perf test: 1 passed in 1.41 s. Helper probe (deliberately sealed target): 3/3, plus the negative control proving the helper fix is what makes it work. NF1 file under a Mac-shaped TMPDIR: 13 failed / 1 passed before → **14 passed / 0 failed after** — the before-failure is exactly `RuntimeError: Encrypted connection context cannot be read with the configured service secret` from `secrets.py:19`. Regression on the 12 owned files: **227 passed, 1 skipped** (the live-OSV check, needs `CSX_LIVE_OSV=1`), 0 failed, in 357.62 s. Post-landing re-verification in `dev/` itself: probe 11/11, redaction tests 46 passed, NF1 14 passed under the Mac-shaped TMPDIR.

## 1. The defect (verified live on the Mac, reproduced on the VM)

Two layers, both real:

1. **Redactor false positive.** The Mac tmp path `/var/folders/sb/<31-char hash>/T/pytest-of-mohit/...` forms exactly a 40-char `[A-Za-z0-9/+]` run (hash + `/T/pytest`). `redact_text`'s bare-40 pattern (`redact.py:53`, `re.compile(r"\b(?![0-9a-f]{40}\b)[A-Za-z0-9/+]{40}\b")`) mangled it to `[redacted]`. At scan creation (`main.py:996`) a redacted target means the real path is sealed with the test secret into `target_sealed`.
2. **Helper secret.** `_scan_with_finding` (`test_step2a_invalidation_requalify.py:71`) called `_run_sbom_scan(..., settings=app.state.settings)` with no `secret=` (default `""`, signature `service.py:1569`), while the production worker passes the real secret (`worker.py:395`). `scan_target` (`service.py:1494-1504`) unseals `target_sealed` with the passed secret; with `""` the Fernet unseal raises `InvalidToken`, and `secrets.py:19` turns it into `RuntimeError: Encrypted connection context cannot be read with the configured service secret`. VM tmp paths are short and plain, so nothing seals there — the failure only shows on the Mac (or under a Mac-shaped TMPDIR on the VM, as reproduced below).

## 2. Fix (a) — the redactor path guard

### 2.1 Why the first candidate shape was rejected

The hold proposed excluding `/` from the bare-40 class (`[A-Za-z0-9+]{40}`) as the primary shape. Reading the tests before implementing killed it: `test_data_collection_redaction.py:27` defines `FAKE_AWS_SECRET = "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY"` — a 40-char token containing two `/` — and `test_bare_tokens_are_redacted` asserts it redacts in free text. Excluding `/` from the class would leave that token untouched and break the test. Shape 1 violates the brief's own requirement ("real 40-char secret detection keeps working") in the test suite itself, so it was rejected in favour of the alternative.

### 2.2 The shape chosen: path-adjacency guard

The pattern is unchanged. It is named `_BARE40_RE` and keeps its position in `_PATTERNS` (count still 28, `_DSN_POSITION` still 27). `redact_text` gives it its own substitution function, `_redact_bare40`, and every other pattern still uses `_redact_value`. The guard: a 40-char run containing `/` is left untouched iff it touches `/` at either edge — the run itself starts or ends with `/`, or the character directly before or after it is `/`. Otherwise it redacts exactly as before.

Why the edge rule covers the Mac defect: the exact Mac shape (31-char hash) forms the run `hash + "/T/pytest"`, preceded by `/` (after `sb/`). With a longer hash the 40-char window the regex finds starts with the `/` before the hash (the window `/` + hash-prefix), because `/` is in the class and the window can start at a word boundary after `sb`. Both shapes touch `/` at an edge. The first version of the guard checked only the outside neighbours and missed the longer-hash window — the probe caught it (case 6 failed), and the guard was strengthened to include the run's own first/last character. All 11 probe cases pass after the fix.

D2: the guard is O(1) per match (a few character comparisons on a 40-char string); the pattern is untouched, so no new backtracking. The D2 100 KB perf test passes in 1.41 s (see §4.3).

### 2.3 Trade-off, stated plainly

A genuine secret that touches `/` at an edge — e.g. a bare 40-char secret sitting as a URL path segment — is now missed by this one pattern. Keyword-anchored patterns (`secret=` / `password=` / `api_key=`) still catch it when a label is present (probe case 10). The D1 path test (`test_d1_secret_in_path_is_redacted_from_test_detail`, gate D1:248) is unaffected: its `FAKE_GHP` is caught by the `ghp_` pattern (redact.py:37), which runs before the bare-40 pattern — and the 40-char `FAKE_GHP` could never match bare-40 anyway (it contains `_`, which the class excludes, so the longest run is 36 chars). The exact diff is in `evidence/landing_diff_owned_files.txt` (redact.py section).

### 2.4 The exact change (redact.py only)

- `_BARE40_RE = re.compile(r"\b(?![0-9a-f]{40}\b)[A-Za-z0-9/+]{40}\b")` defined before `_PATTERNS`; the inline compile in the list replaced by the name.
- `redact_text` loop: `sub = _redact_bare40 if pattern is _BARE40_RE else _redact_value`.
- New `_redact_bare40(match)` (see §2.2) with the full rationale in its docstring.
- `redact.py` md5 `9f7ef13e…` → `e7dbfe3e…`. No migration, head stays 0018. No other production file changed.

## 3. Fix (b) — the `secret=` audit

All 26 direct `_run_sbom_scan` call sites omitting `secret=` were audited (the 27th grep hit is the `fake_run_sbom_scan` mock definition in `test_data_collection.py:795`, not a call site). Every site runs a scan created via the API (or a rescan) from a tmp_path-derived runtime target — i.e. a target that CAN be sealed (it IS sealed on the Mac before fix (a), and the rescan rows inherit the original's sealing). No site deliberately tests the empty-secret path: there is no `InvalidToken` assertion anywhere in the tests. No site creates its scan row directly in the DB with a hardcoded plain target.

**Added `secret=` (25 sites, one keyword argument each, no restructuring):**

| File | Sites | Secret expression |
|---|---|---|
| `test_8b_restoration_corrections.py` | :61 (`_rescan_with`) | `app.state.settings.secret` |
| `test_data_collection.py` | :265, :746 | `app.state.settings.secret`, `settings.secret` |
| `test_data_collection_g2_osv_correctness.py` | :232, :263, :304, :530, :560, :613, :648 | `settings.secret` (×7) |
| `test_data_collection_gate_d2_budgets.py` | :159 | `settings.secret` |
| `test_data_collection_gate_d3_d4_d5_lifecycle.py` | :348, :387 (failing factories) | `settings.secret` (×2) |
| `test_residuals_o2_o4_t1_t2.py` | :232, :251, :405, :437 | `settings.secret` (×4) |
| `test_step2a_invalidation_requalify.py` | :81 (`_scan_with_finding`), :200, :210, :262, :317, :381 | `app.state.settings.secret`, `settings.secret` (×5) |
| `test_step2a_relationships.py` | :626 | `settings.secret` |
| `test_worker_b_nf1_nf3_nf4_restoration.py` | :433 (rescan) | `app.state.settings.secret` |

**Left alone (1 site):** `test_step1_r1_sbom_target_sealed.py:64` (`test_sealed_target_scan_still_runs_offline`) already passes `secret=settings.secret` — the deliberately-sealed-target test that proves the mechanism. Nothing else was left alone: every other site's scan can be sealed, and passing the secret is what the production worker does, so the additions are production parity, not speculative hardening. The per-site application log is `evidence/apply_secret_fix.log` (25/25 applied, each asserted exactly once).

Shared-file note: the `secret=` audit spans 10 files that F2 also touches for pinning. Each addition is a single keyword argument on an existing call; no line was restructured, so the merge stays clean. Exact files touched are the 10 above (9 test files + `redact.py`).

## 4. Verification

All verification ran in the isolated copy (`~/workspace/macfix-f1-work/dev-copy/`, verified byte-identical to `dev/` for the owned files before editing), with `dev/.venv/bin/python`, pytest from the repo root, `-p no:cacheprovider`. The Mac-shaped TMPDIR used throughout is `/tmp/216b033aee44cdf125ac7863dc52b2a/T` (31-char segment, `sha256("macfix-f1")` hex truncated), so pytest's `tmp_path` is `/tmp/<31-char>/T/pytest-of-root/...` and the string `<31-char>/T/pytest` — the exact 40-char run — appears in every scan target.

### 4.1 Redaction probe (before/after)

`evidence/probe_redact_f1.py` — 11 cases: Mac paths with 31/38/50-char hashes, slash and non-slash 40-char secrets in free text, SHA1 hex, ghp token, relative path segment, URL-path-segment secret (known trade-off), keyword-anchored slash secret, plain `/tmp` path.

- Before (original `dev/`): **7/11** — the 31- and 38-char Mac paths, the relative path segment, and the URL-path secret (which redacts before the fix) fail. Log: `evidence/probe_redact_before.log`.
- After (copy): **11/11**. Log: `evidence/probe_redact_after.log`.

### 4.2 Helper probe — deliberately sealed target (before/after in one run)

Temporary probe file `test_f1_probe_tmp.py` (3 tests, run in the copy, deleted before landing — it is not an owned file and was never landed):

1. Helper unseals a deliberately sealed target (FAKE_GHP directory name seals at creation via the `ghp_` pattern on any platform): scan completes, `component_count == 1`.
2. Negative control: `_run_sbom_scan` WITHOUT `secret=` on the same sealed scan raises `RuntimeError: Encrypted connection context cannot be read with the configured service secret` — proving the helper fix (not the redactor fix) is what makes test 1 work.
3. Mac-shaped tmp_path end-to-end: a secret-free target under a Mac-shaped tmp_path is stored raw (`target == str(root)`, `target_sealed is None`) and the helper scan completes.

- Plain TMPDIR: **3 passed**. Log: `evidence/pytest_probe_plain_tmpdir.log`.
- Mac-shaped TMPDIR: **3 passed**. Log: `evidence/pytest_probe_mac_tmpdir.log`.

### 4.3 Redaction tests + D2 performance

- `test_data_collection_redaction.py` + `test_data_collection_gate_d1_redaction.py` (includes the D1 path test `test_d1_secret_in_path_is_redacted_from_test_detail`): **46 passed in 37.78 s**. Log: `evidence/pytest_redaction_after.log`.
- `test_d2_long_log_line_redaction_is_bounded` (100 KB line, 10 s alarm): **1 passed in 1.41 s**. Log: `evidence/pytest_d2_perf.log`.

### 4.4 NF1 file under a Mac-shaped TMPDIR (the Mac proof, reproduced)

`backend/tests/test_worker_b_nf1_nf3_nf4_restoration.py`, same Mac-shaped TMPDIR both runs:

- Before (original `dev/`): **13 failed, 1 passed in 32.80 s**. One failure's error captured verbatim (`evidence/nf1_before_one_failure.txt`): `RuntimeError: Encrypted connection context cannot be read with the configured service secret` from `secrets.py:19` — the defect as described. Log: `evidence/pytest_nf1_mac_tmpdir_before.log`.
- After (copy): **14 passed, 0 failed in 67.65 s**. Log: `evidence/pytest_nf1_mac_tmpdir_after.log`.

On the Mac the same file went 13 failed → 3 failed with `TMPDIR=/tmp`; the remaining 3 there are the grype cause (real grype preferred over the stubbed OSV fetcher), out of scope here. The VM has no grype/syft, so all 14 pass here.

### 4.5 Regression on the owned files

The 12 owned test files in the copy, one run, `TMPDIR=/var/tmp`, pytest from the repo root: **227 passed, 1 skipped, 0 failed, in 357.62 s** (`evidence/pytest_regression_owned_after.log`). The 1 skipped is the live-OSV check in G2 (`test_data_collection_g2_osv_correctness.py:394`, needs `CSX_LIVE_OSV=1`) — expected, not a failure. Files: `test_data_collection_redaction.py`, `test_data_collection_gate_d1_redaction.py`, `test_data_collection_gate_d2_budgets.py`, `test_step2a_invalidation_requalify.py`, `test_data_collection_g2_osv_correctness.py`, `test_data_collection.py`, `test_data_collection_gate_d3_d4_d5_lifecycle.py`, `test_residuals_o2_o4_t1_t2.py`, `test_8b_restoration_corrections.py`, `test_step2a_relationships.py`, `test_worker_b_nf1_nf3_nf4_restoration.py`, `test_step1_r1_sbom_target_sealed.py`.

### 4.6 Landing check (verified in `dev/` itself)

The 10 owned files were copied from the working copy into `dev/` only after the copy was verified and after a fresh diff confirmed no concurrent task had touched any of them (the diffs were exactly this task's edits; the concurrent landings observed — F3's report, `HANDOVER.md`, `test_4d3_rebuild_authorization.py`, `test_data_collection_gate_combined_failures.py`, `test_data_collection_gate_d10_boundaries.py`, `test_data_collection_gate_d8_audit.py` — were left untouched). All 10 md5s match the verified copy byte-for-byte; `redact.py` is `e7dbfe3e…`. Post-landing re-verification in `dev/` itself: redaction probe **11/11** (`evidence/probe_redact_landed.log`), redaction D1/D2 tests **46 passed in 22.87 s** (`evidence/pytest_redaction_landed.log`), NF1 under the Mac-shaped TMPDIR **14 passed in 43.14 s** (`evidence/pytest_nf1_mac_tmpdir_landed.log`).

## 5. What was NOT done (out of scope, recorded honestly)

- The grype/syft cause (Mac failures remaining after the redaction fix): app behaviour is correct-by-design (real scan beats stubbed OSV); the fix shape is tests pinning the OSV branch. Not touched — that is F2's scope.
- The `/private` cause (D10/C11/D8), the Docker cause (4d3), the m02 workspace-layout cause, and the timing-cache staleness: classified separately, not touched.
- No other file was modified. In particular the concurrent landings observed during the run (F3's report in `dev/acceptance/`, plus changes to `HANDOVER.md`, `test_4d3_rebuild_authorization.py`, `test_data_collection_gate_combined_failures.py`, `test_data_collection_gate_d10_boundaries.py`, `test_data_collection_gate_d8_audit.py`) were left untouched; the landing diff for the 10 owned files was verified to contain only this task's edits, so landing cannot clobber them.

## 6. Probe-bug history (honestly recorded; all fixed, none a product defect)

- The first guard version checked only the characters directly outside the match and missed the longer-hash window, where the 40-char window starts with the `/` before the hash — probe case 6 caught it and the guard was strengthened to the edge-touching rule.
- The first probe's "no-slash 40-char secret" string was 38 chars, not 40 — corrected to a true 40-char token.
- The keyword-anchored probe expectation was wrong (`secret=[redacted]` vs the actual `secret[redacted]`); the existing test asserts the latter, so the probe was corrected, not the code.
- The `cat >>` append to `~/MEMORY.md` failed with "Operation not permitted" from the shell (the parent recorded the F1 entry via the file tool instead) — environment quirk, unrelated to the fix.

## 7. Limitations and what remains unverified

- **Mac-side verification: NOT VERIFIED.** All legs ran on the VM (SQLite only). The Mac-shaped TMPDIR reproduces the Mac tmp-path shape exactly, but the real Mac suite re-run after re-port is still owed.
- **Postgres leg: NOT VERIFIED** (SQLite only, same as the other fix tasks).
- The full backend suite was not re-run — regression covers the 12 owned files only (see §4.5).
- The trade-off in §2.3 stands: a bare 40-char secret touching `/` at an edge is missed by this one pattern.

## 8. Artifacts

`~/workspace/macfix-f1-work/`:

- `evidence/probe_redact_f1.py`, `probe_redact_before.log` (7/11), `probe_redact_after.log` (11/11)
- `evidence/apply_secret_fix.py`, `apply_secret_fix.log` (25/25)
- `evidence/pytest_redaction_after.log` (46 passed), `evidence/pytest_d2_perf.log` (1 passed)
- `evidence/pytest_probe_plain_tmpdir.log` (3 passed), `evidence/pytest_probe_mac_tmpdir.log` (3 passed)
- `evidence/pytest_nf1_mac_tmpdir_before.log` (13 failed / 1 passed), `evidence/pytest_nf1_mac_tmpdir_after.log` (14 passed), `evidence/nf1_before_one_failure.txt` (verbatim RuntimeError)
- `evidence/pytest_regression_owned_after.log` (227 passed, 1 skipped, 0 failed)
- `evidence/probe_redact_landed.log` (11/11), `evidence/pytest_redaction_landed.log` (46 passed), `evidence/pytest_nf1_mac_tmpdir_landed.log` (14 passed)
- `evidence/landing_diff_owned_files.txt` (the 10 owned files, dev/ vs copy)
- `dev-copy/` (the isolated working copy; removed at cleanup after the landing was verified in `dev/`)

## 9. Cleanup

- No servers were started by this task (no app server needed; all legs are pytest + unit probes).
- The Mac-shaped TMPDIR (`/tmp/216b033aee44cdf125ac7863dc52b2a/T`) was removed at cleanup; the working copy `dev-copy/` was removed after the landing was verified in `dev/` (its md5s match the landed files).
- Other chats' servers untouched. No file written outside the 10 owned files (landed into `dev/`), this report (`dev/acceptance/`), and `~/workspace/macfix-f1-work/`.

## 10. Conclusion

Both layers of the defect are fixed and verified live. The redactor no longer mangles macOS temp paths — the NF1 file goes from 13 failed / 1 passed to 14 passed / 0 failed under a Mac-shaped TMPDIR, with the before-failure captured verbatim as the exact `RuntimeError` from the defect report — while real 40-char secret detection keeps working (the slash-containing `FAKE_AWS_SECRET` still redacts, and the redaction suite is 46/46). The helper now passes the secret exactly like the production worker at all 25 audited call sites, proven by a deliberately sealed target that the helper unseals and the direct call without a secret fails on. The fix is landed in `dev/` (10 files, md5-verified) and re-verified there. **F1 is complete subject to GPT 2's verification of this report.**

YAYAYAY
