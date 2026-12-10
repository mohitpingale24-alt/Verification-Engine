# P6 threat-intel wiring — implementation note

Design: `p6-threat-intel-design.md` §8 (VERIFIED PASS, Addendum 323);
implementation: `threat_intel/` package (VERIFIED PASS, Addendum 328).
Work dir: `~/workspace/v4-work/p6-threat-intel/wiring/`. VM only,
no Mac touch, no live AWS. Standard library only, OSV conventions.

## What was built

New files (deliverables — the `backend/` paths mirror the Mac tree):

| file | bytes | sha256 (first 16) | what it does |
|---|---|---|---|
| `backend/migrations/versions/0024_threat_intel_cache.py` | 2,180 | `c137b0ea3631598e` | migration 0024: creates `threat_intel_cache` (source, key, payload JSON, fetched_at, source_version, sha256; PK (source, key); index on fetched_at). 0023 untouched. Downgrade drops the table — derived rows only, re-fetchable (the 0012 rule). |
| `backend/app/threat_intel/models.py` | 997 | `3f20093a1a9a15db` | `ThreatIntelCache` ORM model (mirrors AdvisoryCache), in its own module per the final-gaps pattern. |
| `backend/app/threat_intel/refresh.py` | 16,844 | `cb4cdfb6ec6e8a09` | the refresh job: one bounded job per source, store-only-after-validation, per-source sessions, per-CVE commits for NVD/CVE.org, failure audit in a fresh session, NVD pacer, ATT&CK pin. |
| `backend/app/threat_intel/routes.py` | 11,471 | `4f5bb7397c666eda` | APIRouter: GET enrichment by CVE id, GET by advisory id, POST refresh trigger (owner-only, 202 + job view), GET status. No merged score, no risk score, ever. |
| `backend/app/threat_intel/reachability.py` | 3,916 | `02d28ded0bf6f4cc` | light reachability check (HEAD, 1-byte Range GET fallback, one retry on transient failure) for all five sources. |
| `tests/test_p6_wiring.py` | 28,407 | `ceff675a592a1c58` | 25 tests (22 unit + 3 live). |
| `patches/main.py.patch` | 1,404 | `3cf20cd94926bb27` | include the router (2 lines + import, next to gaps_recovery). Regenerated per Addendum 334 — see below. |
| `patches/worker.py.patch` | 1,775 | `915a18875252865` | dispatch `threat_intel_refresh` in the worker (requalification shape: progress + service call + `record = None` + `job_message`). Regenerated per Addendum 334 — see below. |
| `patches/env.py.patch` | 545 | `c7ee95220ae5bc7d` | import the model for bare-CLI alembic (same reason as the gaps modules). Regenerated per Addendum 334 — see below. |
| `patches/test_evidence_monitoring_migration.py.patch` | 611 | `ad99442c116e27d2` | head-pin `0022` → `0024` (one line). Added per Addendum 334 — see below. |
| `patches/test_evidence_review_migration.py.patch` | 662 | `b448c7b18da0e164` | head-pin `0022` → `0024` (one line). Added per Addendum 334 — see below. |
| `pytest.ini` | 90 | | registers the `live` mark. |

`base/` holds read-only copies of the Mac files this was written
against (0022, 0023, env.py, database.py, main.py, worker.py, auth.py,
config.py, job_admission.py, gaps_recovery.py). `verify/` is the test
harness: the real database.py + auth.py + redact.py + the landed
threat_intel package + the new modules, so the tests run against the
real app modules, not shims. The standalone `threat_intel/cache.py`
is NOT used by the wiring — the wiring stores through the ORM model;
cache.py stays the prototype. The landed package itself was not
modified.

Landing: copy the five `backend/` files to their Mac paths, apply the
five patches, run `alembic upgrade head` (0023 → 0024). MacBook
verifies before anything lands.

## How it works (decisions worth knowing)

- **Cache scoping.** KEV stores the full catalog in one row (any CVE
  resolves). EPSS stores the bulk metadata row plus per-CVE score
  rows for the advisories the app knows (AdvisoryCache +
  VulnerabilityFinding distinct ids); the 419,895-row table is not
  one row. ATT&CK stores one row keyed by commit sha with the parsed
  compact index (techniques by T-id, mitigations, counts) — never
  the 49 MB raw bundle. NVD / CVE.org store one row per CVE.
- **Failure behaviour.** Each source runs in its own session:
  fetch + validate first, store only after, commit on success. A
  failed source stores nothing; last-good rows survive and go stale
  by age. A per-CVE failure (NVD/CVE.org) is listed in the result
  and does not abort the other CVEs; the source is "failed" only
  when nothing was stored at all. The failure audit is written in a
  fresh session so it survives the source's rollback. One source's
  failure never aborts the others.
- **NVD rate.** Unauthenticated 5 requests / 30 s, enforced by a
  pacer (6.0 s between calls); with a free key (CSX_NVD_API_KEY,
  never hardcoded) 50 / 30 s (0.6 s). NVD timeout 30 s, KEV 15 s +
  3-attempt retry, ATT&CK 180 s (Addendum 328).
- **ATT&CK pin.** The bundle is fetched at pinned commit
  `e79c7c53d13c08cc21ba3ad77d4f8f49bf64ff07` (ATT&CK 20.1,
  2026-11-05), never floating master; the row records the commit
  sha and the bundle sha256. Bump it by reading the latest commit
  for the bundle path from the GitHub API, verifying the bundle
  sha256, and updating the constant (`CSX_TI_ATTACK_PIN` overrides
  it). `verify_attack_pin` re-fetches at the pin and compares.
- **Read route.** Unknown CVE → 200 with unknown blocks, not 404
  (the route cannot know whether the CVE exists in the world).
  Malformed CVE id → 422. ATT&CK attaches only where a technique
  is named. The advisory route resolves a CVE-shaped id directly,
  otherwise through the advisory's CVE alias, otherwise all-unknown
  with the reason — never a guessed CVE. The refresh trigger is
  owner-only and reuses the save_job admission + queue cap (50 →
  429). Job kind is `threat_intel_refresh` — exactly 20 chars,
  the `jobs.kind` column width, asserted in a test.
- **Route order matters.** FastAPI matches in definition order, so
  `/status` is defined before `/{cve_id}` — "status" was being
  swallowed as a CVE id and 422ing. Caught by the status tests.

## What was verified live (2026-12-07, this VM)

- **Reachability** (HEAD, timeout 30 s, one retry on transient
  failure): KEV 200 in 3.91 s, EPSS 200 in 1.9 s, ATT&CK 200 in
  0.51 s, NVD 200 in 5.76 s, CVE.org 200 in 0.6 s — all five
  reachable. The check initially had no retry and flaked twice on
  a transient spike; the retry is the fix, not a weakening.
- **Refresh run** (live test): KEV refreshed (1 row, catalog
  2026.12.04, Log4Shell entry present), EPSS refreshed (bulk row +
  per-CVE row, 0.99999), NVD refreshed (1 row, CVSS 3.1 base 10.0).
- **ATT&CK pin** (live test): refresh at the pin stored the compact
  index (T1055.011 resolves, 26,698 objects); `verify_attack_pin`
  matched — fetched sha256 `f92e8ec8…` equals the stored sha256 and
  the pinned constant. The bundle at the pin is byte-identical to
  the master download (verified by curl earlier the same day).
- **Tests: 25 passed in 46.42 s** (22 unit with stubbed fetchers +
  3 live). Unit coverage: migration up/down (table, columns,
  composite PK, index, downgrade drops), 0023 untouched (hash),
  failed source keeps last-good (byte-identical, marked stale,
  failure audit written), invalid payload stores nothing, one
  source's failure does not abort the others, per-CVE NVD failure
  listed not fatal, NVD pacer spacing (6.0 s unauthenticated,
  0.6 s keyed) + spacing math, ATT&CK compact index from a stubbed
  bundle, pin-mismatch detection, CVE collection skips GHSA ids,
  route by CVE (known / unknown / malformed / stale-marked),
  route by advisory (alias / 404 / no-CVE), status (populated /
  empty), refresh trigger (202 + Job row + queued audit, 422s).

## Still unknown / not done

- **No UI.** The routes serve JSON; no page consumes them yet.
- **Full Alembic chain on the Mac.** The unit test proves 0024's
  up/down semantics offline (bound Operations object — the global
  `op` proxy is only live inside `context.run_migrations()`).
  The real `alembic upgrade head` 0023 → 0024 runs on the Mac at
  landing; MacBook verifies it there.
- **Reachability on the Mac.** The deployment host is the Mac and
  the job must NOT assume this VM's proxy-path behaviour (urllib
  through the VM's egress proxy is slow to NVD: 6–8 s, occasional
  >15 s spikes; the Mac has no such proxy). Re-run
  `reachability.check_all()` on the Mac before relying on a source;
  when a source is unreachable the job fails closed (unknown /
  stale, never clean) and records host + error.
- **No NVD API key.** Unauthenticated is fine for one-off lookups;
  a refresh over many CVEs takes ~6 s per CVE. The free-key path
  (CSX_NVD_API_KEY) is documented in the code and the status route.
- **No scheduler.** The refresh is queued by an owner via the
  route; daily KEV/EPSS/CVE and weekly ATT&CK cadence (design §8)
  is an operator decision, not wired here.
- **KEV count moved again is expected.** The catalog is a living
  feed; the refresh stores whatever version it fetches, with the
  version recorded on the row.

## Addendum 334 fix (2026-12-07) — patches regenerated, head-pin patches added

MacBook Addendum 334: PASS with findings — the code is verified, the
patches are not. The three wiring patches had bare `@@` hunk headers
with no line ranges; neither `patch` nor `git apply` accepts them.
MacBook verified the content is correct by manually applying all
three, and each resulting file parses cleanly.

- **Regenerated, same content, valid unified diffs.** Each patch was
  regenerated with `diff -u` against the Mac base files (`base/`),
  with correct `@@ -a,b +c,d @@` ranges and full 3-line context:
  `main.py.patch` (2 hunks: `@@ -25,6 +25,7 @@`,
  `@@ -326,6 +327,8 @@`), `worker.py.patch` (1 hunk:
  `@@ -429,6 +429,28 @@`), `env.py.patch` (1 hunk:
  `@@ -17,6 +17,12 @@`). The old files are replaced, not
  amended — the added lines are byte-identical to what MacBook
  manually applied.
- **Verified, both tools.** Each regenerated patch passes
  `git apply --check` and `patch --dry-run` against fresh copies of
  the Mac base files; `git apply` then produces files byte-identical
  to the intended after-trees (`fix334/after/`), and all three
  applied files pass `py_compile`.
- **Head-pin patches added.** P6's landing must update the two
  head-pin test assertions, which still say `0022` and are already
  stale against the Mac's own 0023 head:
  `backend/tests/test_evidence_monitoring_migration.py:74` and
  `backend/tests/test_evidence_review_migration.py:121` — each one
  line asserting the `alembic_version` is `"0022"` after
  `migrate_database`. The new patches change each to `"0024"`.
  Only these two: `test_m02_merged_chain.py` and
  `test_9_migration_reconciliation.py` also mention 0022, but they
  test the frozen 3.0 dev//app-gaps/ chain (VM-workspace trees, head
  0022 by design) and must not move. Both head-pin patches pass
  `git apply --check` + `patch --dry-run` + byte-identical
  application + `py_compile`.
- **Note on P8's equivalent patches.** P8 wrote the same two
  head-pin patches (0022 → 0024) for its own 0024 claim. P6's are
  the same change, but they are NOT copies of P8's: P8's patches
  trim the trailing context line without adjusting the header
  (header claims 7 lines per side, body supplies 6), so
  `git apply --check` rejects both with "corrupt patch" (GNU patch
  accepts them — it ignores the counts). P6's carry the full 3-line
  context with correct counts and pass both tools.
- **Landing order.** P6 / P8 / SERVICE_IDENTITY all claim 0024;
  the order is decided in the main chat (first takes 0024, second
  0025, third 0026). The patches in this delivery are written for
  the **0024 case** (P6 lands first). The earlier record had P6
  first with P8 renumbering to 0025 after the T1 verdict; that
  stands unless the main chat decides otherwise. If P6 lands
  **second**: the migration file renumbers to 0025
  (`revision = "0025"`, `down_revision = "0024"`), the head-pin
  patches become `0024` → `0025`, and the "(migration 0024)"
  comments in the three wiring patches say 0025. If P6 lands
  **third**: migration 0026 (`down_revision = "0025"`), head-pin
  patches `0025` → `0026`, comments say 0026. The wiring code
  itself does not change in either case.

