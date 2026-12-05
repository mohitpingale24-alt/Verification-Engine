# Fix round — integrated candidate (Phase 6 verdict FAIL, 2026-12-01)

Fixes for §9 of `acceptance/FINAL-VERDICT-integrated-2026-12-01.md`, applied in
`dev/` (migration head 0013). `qual-r4/` and `qual-final/` were never touched.
Each worker appends its own per-item entry; never overwrite another entry.

---

## Item 2 — B2: D6/D7 repair tests broken by unrecorded sanitize_telemetry listener (worker B, 2026-12-01 ~00:57 IST)

- **Change (one test file):** `dev/backend/tests/test_data_collection_gate_d6_d7_telemetry_repair.py` — helper `_plant_telemetry_rows_raw` added at line 32 (literal SQL `INSERT INTO telemetry_events ...`, bypassing the ORM `sanitize_telemetry` mapper event; imports added: `time`, `uuid`, `text`). Three tests re-planted raw (`test_d6_repair_is_idempotent` line 111, `test_d7_repair_selects_use_bounded_batches` line 147, `test_d7_repair_reports_progress` line 183); assertions unchanged; no tests deleted; listener kept intact (`backend/app/database.py:299-310`).
- **Tests:** baseline before fix 3 failed / 4 passed (exactly the three named tests); after fix **7 passed** (run twice, final run 20.09 s). Repair counts nonzero as asserted (3/5/7) — repair path genuinely exercised.
- **Raw-SQL proof reproduced** (standalone `/var/tmp/b2_proof.py`, fresh workspaces): first repair `{scanned: 5, repaired: 5}`, second run `{scanned: 5, repaired: 0}`; 250 rows → `{scanned: 250, repaired: 5}` with 4 telemetry SELECTs, all `LIMIT`-bounded (≥3 required).
- **Handover:** new clearly-labelled "Fix-round correction / addition (2026-12-01)" section at `dev/HANDOVER.md:346` documenting the listener (file:line, what it does, why it exists, fix, raw-SQL planting contract). No earlier handover section edited.
- **Verdict:** FIXED.

---

## Item 8 — B9: dark-theme contrast defects (worker C, 2026-12-01 ~01:00 IST)

**Status: DONE.** All named defects fixed to ≥ 4.5:1 in both themes; no pair in
the audit relies on the 3:1 large-text/UI-component allowance. No test was
weakened (no test file touched); backend suite not run (out of scope for this item).

### Design decision — separate fill tokens, not darker text tokens

Dark `--accent` (#6ea8d8) and `--bad` (#e07a6a) are *text* colours: as text on
`--surface` they measure 6.34:1 / 5.50:1 and must stay light. A single token
cannot also be a fill under white text at ≥ 4.5:1 (text needs luminance ≳ 0.28,
a white-text fill needs ≲ 0.183 — mutually exclusive), so darkening `--accent`
would have broken its text uses. The fix therefore introduces dedicated fill
tokens used only by the button rules; `--accent` / `--accent-strong` / `--bad`
keep their exact values and all Step 5 F1 text pairs still pass unchanged.

### Files changed (2 files, CSS only)

`frontend/src/design-system/tokens.css`
- Light block: added `--accent-fill: #1668b4`, `--accent-fill-hover: #0f4f8c`,
  `--bad-fill: #a83226` (identical to the previous fills — light theme
  visually unchanged); `--nav-active-bar: #5b9bd5` → `#7fb2dd` (extra find E1).
- Dark block: added `--accent-fill: #2769a9`, `--accent-fill-hover: #1d5a92`,
  `--bad-fill: #b53428`. `--accent` / `--accent-strong` / `--bad` unchanged.
- Comment at each addition records the B9 rationale.

`frontend/src/styles.css`
- Line 42–43: `.button.primary` now `background/border: var(--accent-fill)`;
  `:hover` now `var(--accent-fill-hover)` (hover deepens, as in light theme —
  previously hover was *lighter* than base, 1.98:1).
- Line 45: `.button.danger` now `background/border: var(--bad-fill)`.
- Line 89 (`.path-divider`) and line 374 (`.ds-crumb-sep`): `color` now
  `var(--faint)` instead of `var(--border-strong)`.

### Measured contrast, before → after (WCAG ratios, computed from the actual token values)

Checker: `dev/acceptance/b9-contrast-check.py` — parses `tokens.css` and the
live `var()` references in `styles.css`; audits 31 pairs × 2 themes. Before log
`b9-contrast-BEFORE.log` (exit 1), after log `b9-contrast-AFTER.log` (exit 0,
all 31 pairs PASS in both themes).

| Pair | Light before → after | Dark before → after |
|---|---|---|
| D1 primary fill vs white text (`.button.primary`) | 5.72:1 → 5.72:1 | **2.54:1 → 5.71:1** (`#fff` on `#2769a9`) |
| D1 primary hover fill vs white text | 8.34:1 → 8.34:1 | **1.98:1 → 7.17:1** (`#fff` on `#1d5a92`) |
| D2 danger fill vs white text (`.button.danger`) | 6.67:1 → 6.67:1 | **2.93:1 → 6.02:1** (`#fff` on `#b53428`) |
| D3 breadcrumb sep vs surface (`.ds-crumb-sep`) | **1.53:1 → 4.97:1** (`#5f7284` on `#ffffff`) | **1.74:1 → 5.41:1** (`#8498a9` on `#16222e`) |
| D3 path divider vs surface (`.path-divider`, same defect class) | **1.53:1 → 4.97:1** | **1.74:1 → 5.41:1** |

### Extra finds from the same-token sweep (fixed in this item, reported)

- **E1 — light `--nav-active-bar` icon pairs below 4.5:1.** Brand-symbol icon
  (`#5b9bd5` on `--nav-bg-soft`) 4.32:1; active-nav icon (`#5b9bd5` on
  `--nav-active-bg`) 3.63:1. Both are Lucide SVG icons (verified in
  `App.tsx:166,171` — no text glyphs), so WCAG 1.4.11's 3:1 icon criterion was
  met, but per the item's "prefer not to rely on 3:1" the light bar was
  brightened to `#7fb2dd`: brand-symbol 5.67:1, active-nav icon 4.77:1, toast
  icon 6.66:1. Dark bar `#6ea8d8` already passed (5.16:1 worst) and is unchanged.
- **E2 — `.path-divider` (topbar `/`, `styles.css:89`)** had the identical
  D3 defect (border token as text, 1.53:1 / 1.74:1); fixed alongside
  `.ds-crumb-sep` (see table above).
- Sweep covered all other fill/text pairs sharing these tokens (nav active bg
  vs white 10.76:1 / 13.13:1, brand 15.01:1 / 18.52:1, toast text, all
  accent/bad/good/warn/info text-on-soft and text-on-surface pairs, muted/faint,
  nav-ink/nav-ink-dim). Thinnest passing margins after the fix: dark
  `--nav-ink-dim` 4.55:1 (unchanged, pre-existing), light `--faint` on `--bg`
  4.59:1 (unchanged). No other pair was below 4.5:1. Remaining `--accent` /
  `--bad` fills carry no text (`.progress-track span`, `.ds-progress span`,
  `.pulse-dot`) and were left alone.

### Verification

- Contrast checker: before exit 1 (9 failing pairs) → after exit 0 (0 failing
  pairs). Logs: `dev/acceptance/b9-contrast-BEFORE.log`,
  `dev/acceptance/b9-contrast-AFTER.log`; checker:
  `dev/acceptance/b9-contrast-check.py`.
- Frontend suite: `node --test tests/*.test.mjs` — **111/111 pass, 0 fail**
  (baseline before the fix was also 111/111). Log:
  `dev/acceptance/b9-frontend-tests.log`.
- Production build: `npm run build` — exit 0 (1,607 modules; new token values
  present in `dist/assets/*.css`). Log: `dev/acceptance/b9-frontend-build.log`.
- Typecheck: `npm run typecheck` (`tsc -b`) — exit 0. Log:
  `dev/acceptance/b9-frontend-typecheck.log`.
- Screenshots (headless Chromium from the Playwright cache, static fixture
  rendering the real `styles.css` + `tokens.css` with `.button.primary`,
  `.button.danger`, `.ds-crumbs`, `.topbar-path`, brand symbol, in both
  themes; `/opt/meta-chromium/chrome` refuses to start in this VM — "Hatch
  WebGL domain policy is required" — so the `~/.cache/ms-playwright`
  binary was used): `dev/acceptance/b9-screenshots/b9-before-{light,dark}.png`,
  `dev/acceptance/b9-screenshots/b9-after-{light,dark}.png`. Before-dark shows
  the washed-out pale-blue/salmon buttons and near-invisible separators;
  after-dark shows deep-blue primary (white text legible), deep-red danger,
  visible separators. After-light is visually identical to before-light for
  the buttons. Screenshots are of the fixture, not the live app (no backend
  was booted for this item); the computed ratios above are the verification,
  the shots are visual confirmation only.
- Fixture files and the scratch HTTP server were removed after the shots; no
  scratch files remain in `frontend/src/`. Nothing written to the Mac.

---

## Item 4 — B4: Owner gate worse than disclosed — PUT route + same-gap scan audit (worker E, 2026-12-01 ~06:30 IST)

**Status: FIXED at the postgres-kind scope.** Verdict §2 B4 / independent review F2: a
collaborator could `PUT`-disable the owner's postgres source (200, `enabled:false`) because
`PUT /api/data-sources/{id}` had no kind check at all. Controls verified in the verdict
(collaborator postgres create → 403, requalify → 403, owner postgres create → 201) all still hold.

### Fix 1 — PUT route (the B4 defect itself)

`backend/app/main.py:600` (`update_data_source`), gate added at `:613`: after the 404 check,
if the stored source's `kind == "postgres_db"`, call `auth.require_owner(request)` — the same
check the create/test/sync routes already use (`main.py:583/684/694`). The gate runs before any
field is mutated, so a 403 leaves the row untouched. Owner PUT on any kind still works;
collaborator PUT on non-postgres kinds is unchanged.

### Fix 2 — same-gap audit of all other mutation routes

Every POST/PUT/DELETE route in `main.py` that mutates a data source, scan, rebuild, or
requalification was enumerated. Four routes had the SAME missing-kind-check gap (they resolve
a stored postgres-kind target and mutate it with no gate) and were fixed the same way —
gate only when the target is postgres-kind:

| Route (main.py:line) | Gate before fix | Gap / fix |
|---|---|---|
| POST `/api/data-sources` :580 | `postgres_db` → `require_owner` (:583) | None — already gated |
| PUT `/api/data-sources/{id}` :600 | none | **FIXED** — postgres kind → `require_owner` (:613) |
| DELETE `/api/data-sources/{id}` :626 | `require_owner` (all kinds) | None — already owner-only |
| POST `/api/data-sources/{id}/test` :676 | `postgres_db` → `require_owner` (:684) | None — already gated |
| POST `/api/data-sources/{id}/sync` :687 | `postgres_db` → `require_owner` (:694) | None — already gated |
| POST `/api/collection-roots` :646, DELETE `:666` | `require_owner` (all kinds) | None — already owner-only |
| POST `/api/sbom-scans` :787 | `require_user` only | **FIXED** — `source_id` pointing at a postgres source → `require_owner` (:806); unlinked / non-postgres scans unchanged |
| POST `/api/sbom-scans/{id}/rescan` :918 | `require_user` only | **FIXED** — original scan's `source_id` is postgres → `require_owner` (:941), checked before unsealing the target; unlinked / non-postgres scans unchanged |
| POST `/api/sbom-scans/{id}/rederive` :964 | `require_user` only | **FIXED** — scan's `source_id` is postgres → `require_owner` (:986), checked before any component/edge rewrite; unlinked / non-postgres scans unchanged |
| POST `/api/sbom-scans/{id}/components/{id}/flag-stale` :1055 | `require_user` only | **FIXED** — scan's `source_id` is postgres → `require_owner` (:1079), checked before any edge invalidation; unlinked / non-postgres scans unchanged |
| POST `/api/admin/sbom-scans/requalify` :1721 | `require_owner` | None — already owner-only |
| POST `/api/analyses/{id}/reassess` :1729 | `require_user` only | No fix — no postgres-kind target (analysis → contract); collaborator-operable remains as disclosed |
| POST `/api/lab/releases/{version}/rebuild` :2134 | `require_user` only | No fix — no postgres-kind target (local release file); collaborator-operable rebuild remains as disclosed |
| POST `/api/lab/releases/{version}/approve` `:2142`, `/reject` `:2157` | `require_owner` | None — already owner-only |

No route was gated beyond postgres-kind targets. The broader "extend the owner gate to all
source kinds + scans" (verdict §8 decision 1) is NOT implemented here — it remains a USER
decision owed, recorded in `dev/HANDOVER.md` §12.

### Regression tests

New file `backend/tests/test_b4_owner_gate_put.py` (14 tests, **14 passed** in 82 s,
`TMPDIR=/tmp`, `PYTHONPATH=/home/hatch/.local/lib/python3.12/site-packages`, `-p no:cacheprovider`):

- `test_b4_collaborator_put_disable_owner_postgres_source_is_403_and_stays_enabled` — 403, and the source still reads `enabled:true` afterwards
- `test_b4_collaborator_put_rename_owner_postgres_source_is_403`
- `test_b4_owner_put_disable_own_postgres_source_is_200`
- `test_b4_collaborator_put_on_local_source_unchanged` — rename → 200, disable → 200
- `test_b4_put_on_missing_source_is_404_for_collaborator`
- `test_b4_collaborator_create_scan_linked_to_postgres_source_is_403`
- `test_b4_owner_create_scan_linked_to_postgres_source_is_201`
- `test_b4_collaborator_create_unlinked_scan_unchanged` — unlinked → 201, local-linked → 201
- `test_b4_collaborator_rescan_postgres_linked_scan_is_403` (owner rescan → 201 in the same test)
- `test_b4_collaborator_rescan_unlinked_scan_unchanged` — 201
- `test_b4_collaborator_rederive_postgres_linked_scan_is_403` (owner rederive → 200, 1 component)
- `test_b4_collaborator_rederive_unlinked_scan_unchanged` — 200
- `test_b4_collaborator_flag_stale_postgres_linked_scan_is_403` (owner flag-stale → 200)
- `test_b4_collaborator_flag_stale_unlinked_scan_unchanged` — 200

No legitimate existing test was modified. Existing suites re-run with the same invocation:
`test_step1_isolation_auth.py` + `test_data_collection_gate_d9_network_dsn.py` +
`test_step3_pages.py` = **42 passed**; combined
`test_step2a_invalidation_requalify.py` + `test_reviewer_access.py` = 10 passed, 3 failed.
The 3 failures are `test_scan_finding_flags_dependent_analysis_via_release_chain`,
`test_scan_finding_without_release_link_flags_nothing`, and
`test_requalify_endpoint_auth_and_edge_invalidation` — pre-existing per verdict §4
(scan-`failed` in the frozen suite run). Confirmed NOT a regression: the same 3 tests fail on
the unmodified frozen `qual-final/` tree run from a `/var/tmp` copy (baseline, same 3
failures); the tests create unlinked scans as the owner and never touch a route this item
changed (the only shared route, `POST /api/sbom-scans`, gates only when `source_id` is set
to a postgres source). The `/var/tmp` baseline copy was removed after the run.

### Handover

New clearly-labelled §12 in `dev/HANDOVER.md` ("Fix-round addition (2026-12-01) — B4 owner
gate…"), recording the PUT fix, the four audited scan-route fixes, the checked-and-unchanged
routes, and the still-owed broader-extension decision. No earlier handover section edited.
`qual-r4/` and `qual-final/` never touched; nothing written to the Mac; full backend suite
not run (out of scope for this item).

---

## Item 1 + 3 — B1: 6 stale migration head pins; B3: C4 stale expectation (worker A, 2026-12-01 ~06:25–06:40 IST)

**Status: FIXED.** All 6 pin sites + the B.6 grep-check + the C4 test pass. No assertion
weakened or deleted; every pin updated to the true head `0013` at the same assertion strength.

### B1 — head pins (6 sites, all `0012` → `0013`)

| File:line | Change |
|---|---|
| `backend/tests/test_data_collection_g2_osv_correctness.py:388` (`test_migration_0010_requalifies_stored_defective_scan`) | `alembic_version == "0012"` → `"0013"` |
| `backend/tests/test_data_collection_gate_original_defects.py:189,193` (`test_b6_migration_head_is_0009_upgrade_downgrade_reupgrade`) | head asserts → `"0013"`; downgrade step is now `0013 → 0012` (one step back, as before: was `0012 → 0011`); docstring updated to "head is 0013 (Step 3 operator-action tables); downgrade to 0012" |
| `backend/tests/test_evidence_monitoring_migration.py:74` | `== "0012"` → `== "0013"` |
| `backend/tests/test_evidence_review_migration.py:121` | `== "0012"` → `== "0013"` |
| `backend/tests/test_workspace_backup.py:33` | `manifest['migration_revision'] == '0012'` → `'0013'` |
| `backend/tests/test_evidence_review_application.py:234` (`test_contract_edits_do_not_rewrite_prior_review_history_or_exports`) | **Not a head pin — verdict §3 mislabels it.** No `0012` string exists in that file. The real failure (reproduced solo with `-vv`): after the contract update, `GET /api/analyses/{id}` gains exactly three summary keys — `reassessment_needed: True`, `stale_as_of_run_id: "contract-update:<contract_id>"`, `stale_reason: "The recovery contract was updated to a new version after this assessment; reassess before relying on this result."` — added deliberately by Step 2a (`main.py:1325-1332` → `_mark_flagged_analyses_stale`, `service.py:437-457`, which leaves the analysis row/status/result/contract snapshot untouched). The test's strict `GET == saved` predates that wiring. Fix keeps full equality and pins the annotation exactly: the three keys are popped with exact-value asserts, then `fetched == saved` (so any other added/changed key still fails). Line 176's identical-looking assertion in `test_new_collection_time_does_not_rebase_certificate_or_deadline` was left untouched (no contract update there; verified passing). |

### B.6 grep-check (the stale-pin enforcer, same file as the B.6 head test)

`backend/tests/test_data_collection_gate_original_defects.py:204,212-214`
(`test_b6_migration_tests_expect_0009`): docstring `expect "0012"` → `"0013"`;
assert now requires `"0013"` in each of the three migration test files and
additionally requires `"0012"` absent from them (same pattern as the existing
`"0006"`-absence check, which is kept). No other `0012` head pin exists anywhere
in the dev tree — whole-tree grep for `"0012"`/`'0012'` in `backend/tests/`,
`backend/app/`, `scripts/` finds only: the migration file `0012_*.py` itself,
`0013`'s `down_revision = '0012'`, legitimate "migration 0012" docstring
references (`service.py:1286`, `database.py:454`, `relationships.py:4`,
`RELATIONSHIP_MODEL_DESIGN.md`), `_load_migration_0012()` in
`test_step2a_relationships.py:561,690`, and the B.6 downgrade target/absence
check above. (`test_postgres_job_admission.py:155` pins `"0005"` — a downgrade
target in its own scenario, not a head pin; untouched. `test_step2a_relationships.py:664,720`
already pin `0013`.)

### B3 — C4 stale expectation

`backend/tests/test_data_collection_gate_combined_failures.py:132-150`
(`test_c4_concurrent_sync_and_config_change`): run assertion
`"succeeded"` → `"cancelled"`, with the reason recorded in the docstring and
an inline comment citing the Step 2b pause-cancel behaviour change
(`service.py:539-542` raises `Cancelled()` when a queued job finds its source
disabled). The pause-still-sticks assert and the second-sync-409 assert are
unchanged; the assertion accepts only `cancelled`, not either outcome.

### Verification (all `PYTHONPATH=/home/hatch/.local/lib/python3.12/site-packages`, `TMPDIR=/tmp`, `-p no:cacheprovider`, from `dev/`)

- Targeted: 6 pin-site tests **6 passed**; C4 + 6th-site + neighbouring line-176 test **3 passed**.
- Full affected files (`test_data_collection_g2_osv_correctness.py`,
  `test_data_collection_gate_original_defects.py`,
  `test_evidence_monitoring_migration.py`, `test_evidence_review_migration.py`,
  `test_workspace_backup.py`, `test_evidence_review_application.py`,
  `test_data_collection_gate_combined_failures.py`): **142 passed, 1 skipped**
  (live-OSV test, skipped without `CSX_LIVE_OSV=1`), 264.59 s.
- Migration chain (`acceptance/step3-migration-chain.py`; needed the
  `dev/.tmp-test/` scratch dir created first — the script expects it):
  **ALL MIGRATION CHAIN CHECKS PASSED** — fresh install head `0013`, `0012 → 0013`
  upgrade, `0013 → 0012` downgrade, re-upgrade to head.
- Full backend suite NOT run (out of scope for this item). `qual-r4/` and
  `qual-final/` never touched; nothing written to the Mac.

---

## Items 5–6 — B5: invalidation resurrection; B6: stale advisory renders as "no link"; B8: rescan supersedes its own AFFECTS edges (worker F, 2026-12-01 ~06:25–07:10 IST)

**Status: FIXED.** All three in/around `backend/app/relationships.py`. No production
code outside that file touched; no service.py queueing behaviour touched (B7 is
worker G's); no security policy weakened; full backend suite NOT run (out of scope).

### Contract decisions (how supersede vs invalidate interact now)

- **Invalidation is one-way and terminal for the key (B5, design §8.3).**
  `write_relationships` looks up the row its unique key already holds before
  upserting; a row with `status == "invalidated"` is skipped outright — never
  re-activated, never cleared — whatever the new evidence is. The skipped edge
  is excluded from the returned list and from the audit `edges` count, and the
  audit records `skipped_invalidated` / `skipped_superseded_same_evidence`.
- **Superseded is re-activatable only by genuinely new evidence (design §8.3).**
  A `superseded` row re-activates only when the re-write carries a different
  `evidence_id` (a rescan, a new collection run). A same-evidence re-write
  (e.g. re-deriving an old scan after a newer scan superseded it) leaves it as
  history. `active` rows re-verify as before.
- **Re-verification refreshes provenance (B8).** The upsert's `DO UPDATE` now
  also sets `evidence_id`, `evidence_kind`, `producer`, `producer_ref`
  (previously it refreshed only `last_verified_at` / `verified_by` /
  `stale_after_seconds` / `detail`). This is what keeps a rescan's own AFFECTS
  edges alive: the rescan-completion step in `service.py` supersedes prior
  scans' edges matched by `evidence_id`, so a shared (advisory, component) row
  still pointing at the old scan was superseded by the rescan that had just
  re-verified it. With the refresh, the row points at the rescan and the
  supersede step spares it. No change to the supersede step itself was needed.
- **Known limitation, flagged for the coordinator (not silently resolved).**
  Under `uq_domain_relationship` a second row for the same key cannot exist, so
  a genuinely new evidence-backed edge for an *invalidated* key cannot be
  created as a fresh row — the invalidated row stays the record for that key.
  Restoring such a link (e.g. rescan after a g2 requalification) needs a
  coordinator decision (schema change), not a writer resurrection. This does
  not affect B8 (those edges were active/superseded, not invalidated).
- **Stale is not clean (B6, design §7 rule 5).** In `impact_for` the
  `advisory_stale=True` assignment now happens when freshness is computed,
  BEFORE any filtering, and the stale-skip is removed: stale edges are ALWAYS
  reported at default parameters, labelled `"freshness": "stale"`, with the
  affected neighbour still listed, and a stale AFFECTS edge sets top-level
  `"advisory_freshness": "stale"`. `include_stale` is retained for API
  compatibility and no longer filters anything.

### Files changed

`backend/app/relationships.py`
- `write_relationships` docstring `:329-337` — one-way-invalidation /
  evidence-gate / provenance-refresh contract.
- Guard `:394-416` — pre-select by unique key; skip invalidated rows and
  superseded-with-same-evidence rows (`skipped_invalidated` /
  `skipped_superseded` counters).
- Upsert `set_` `:438-448` — refreshes `evidence_id`, `evidence_kind`,
  `producer`, `producer_ref` (B8); audit `:450-454` records the skip counts.
- `impact_for` docstring `:611-619` and loop `:639-647` — freshness computed
  first, stale edges reported, not dropped (B6).

`backend/tests/test_step2a_relationships.py`
- `test_affects_edge_freshness_stale_after_ttl:330` — the `hidden` (default
  query) assertion is CHANGED, with reason recorded inline: it pinned the old
  stale-dropping behaviour the verdict found (default → no edges). It now
  asserts the new contract (default → 1 stale edge, `advisory_freshness ==
  "stale"`, component still listed). This is a contract change, not a
  weakening: the stale state must now be visible without asking for it. No
  other assertion in that test changed.
- New `test_b5_invalidated_edge_not_resurrected_by_identical_rewrite:380` —
  qualifier's repro exactly (active → invalidated via
  `invalidate_edges_by_evidence`, reason `g2_requalification` → identical
  re-write → still invalidated, `invalidated_at`/reason/evidence preserved,
  re-write returns `[]`); contrast half: superseded + same evidence stays
  superseded, superseded + new evidence (third scan) reactivates with
  `evidence_id` refreshed.
- New `test_b6_stale_advisory_visible_at_default_impact:501` — qualifier's
  case (8-day-old AFFECTS edge, past the 7-day TTL): default query returns
  the stale edge with `advisory_freshness == "stale"` and the component
  listed; `include_stale=true` returns the same edge.
- `test_no_string_matching_prefix_has_scan:626` — `settings=settings` added
  to the `_run_sbom_scan` call (see §4 note below). No assertion changed.

`backend/tests/test_step2a_invalidation_requalify.py`
- New `test_b8_rescan_keeps_active_affects_edges_for_own_findings:170` — S1
  scan with 10 stubbed-OSV findings on one component, then a rescan (new scan
  row, same target, same 10 findings): asserts 10 ACTIVE AFFECTS edges with
  `evidence_id ==` the rescan, then `requalify_osv_scans` touches them (all
  10 become `invalidated`, reason `g2_requalification`).
- `_scan_with_finding:64` — `settings=app.state.settings` added (see §4 note
  below); `test_advisory_refresh_...:255` offline `_run_sbom_scan` call — same.
  No assertion changed in either.

### §4 scan-`failed` tests — attribution corrected, not environmental

Worker E's Item 4 entry records the three invalidation-file §4 tests as
"pre-existing per verdict §4 (scan-`failed` in the frozen suite run)" and
confirmed them failing on a qual-final baseline. Re-running them solo here
they fail DETERMINISTICALLY with scan error `Path is outside the approved
collection roots`. Root cause (test-helper defect, not environment/load): the
helpers call `_run_sbom_scan` without `settings=`, so
`validate_filesystem_path` sees `settings=None` and the approved roots shrink
to the repo root only (`boundaries.py:90-106`); a `tmp_path` target is then
rejected. Production does not have this path: the worker passes
`settings=self.settings` (`worker.py:347-350`). Fix is test-only — pass
`settings=` exactly as production does (files above). No production code
touched, no assertion weakened. This entry does not edit worker E's entry;
it records the corrected attribution alongside it.

### Verification (from `dev/`, `PYTHONPATH=/home/hatch/.local/lib/python3.12/site-packages`, `TMPDIR=/tmp`, `-p no:cacheprovider`)

- Targeted new/changed: `test_b5_...`, `test_b6_...`,
  `test_affects_edge_freshness_stale_after_ttl` — **3 passed**;
  `test_b8_...` + the three §4 invalidation-file tests — **4 passed**.
- Full files: `test_step2a_relationships.py` +
  `test_step2a_invalidation_requalify.py` — **32 passed in 38.30 s**.
- Neighbouring files: `test_requalification.py` +
  `test_data_collection_gate_d6_d7_telemetry_repair.py` — **45 passed**.
- One failure seen during development was a TEST bug, not production: the
  first B5 draft re-queried a row in the same session that had loaded it as
  superseded; the factory uses `expire_on_commit=False`
  (`database.py:658`), so the identity-mapped instance stayed stale after the
  Core upsert. Fixed by verifying each state transition in a fresh session
  (noted inline in the test); the production upsert was correct throughout.
- `qual-r4/` and `qual-final/` never touched; nothing written to the Mac.

---

## Item 7 — B7: reassessment fan-out (worker G, 2026-12-01 ~07:10 IST)

**Status: FIXED.** One vuln-intel refresh surfacing 76 advisories now queues
exactly 1 reassessment job (was 76), 1 analysis job (was 17+ duplicates in
the qualifier's observation), and never saturates the 50-job cap.

### Root cause (caller-level, as the verdict states)

`_propagate_refreshed_findings` looped `queue_reassessment` once per
advisory. The queue-level dedupe key is `(analysis, advisory, version)`,
so a second advisory for the same analysis is a *different* triple and
queues a second job — the dedupe could never collapse the fan-out. Each
reassessment job then queued its own analysis job for the same contract.
Worker no-self-loop behaviour and queue mechanics were correct and are
unchanged; the 50-job cap value is unchanged.

### Fix — `dev/backend/app/data_collection/service.py` (only production file touched)

- `REASSESSMENT_QUEUE_CAP = 50` (line 767) — mirrors the cap enforced by
  `main.save_job` (HTTP job creation, 429 at 50 queued/running). The cap
  value is not changed; the refresh path now honours the same bound.
- `_queued_or_running_job_count(factory)` (line 770) — current queued +
  running jobs across all kinds.
- `_existing_reassessment_job_id(factory, analysis_id)` (line 777) —
  queued/running reassessment for the analysis under *any* advisory /
  version, or None.
- `_propagate_refreshed_findings` tail rewritten (lines ~858–912): collect
  the affected analyses first (`flagged_by_analysis`, keyed by analysis
  id, advisories + scans merged across scans), then per analysis in
  deterministic sorted-id order:
  1. already has a queued/running reassessment → skip (`already_queued`);
  2. queue at capacity → skip (`skipped_queue_full`);
  3. else queue exactly ONE reassessment with the deterministically-first
     advisory as representative trigger and all contributing scans in the
     trigger chain. The queue-level per-triple dedupe still applies
     underneath, so a repeat refresh returns the existing job id.
  4. `queue_reassessment` returning None (analysis vanished between
     flagging and queueing) → `skipped_unavailable`.
- Disposition is never silent: when any analysis was flagged, one audit
  row `advisory.refresh.reassessments` records `queued` /
  `already_queued` / `skipped_queue_full` / `skipped_unavailable`, the
  `cap` (50), `queued_or_running_after`, and the reason for skipped
  analyses ("Job queue at capacity; analysis stays flagged stale
  (pending) and is retried by a later advisory refresh"). A skipped
  analysis stays flagged `reassessment_needed` (its row is untouched),
  so a later refresh retries it; the refresh itself never 429s into a
  half-done state. No existing test asserted the per-advisory queueing
  behaviour, so no test contract had to be changed — the single-advisory
  propagation test's assertion (1 job) is unchanged and still passes.
- `relationships.py` NOT modified (worker F's one-way invalidation /
  evidence_id refresh read for consistency; no interaction with this fix).
- Worker no-self-loop, queue-level dedupe mechanics, and the 50-job cap
  are unchanged. `main.py` untouched.

### Regression tests — `dev/backend/tests/test_step2a_invalidation_requalify.py`

- `test_b7_advisory_refresh_queues_one_reassessment_per_analysis` —
  live path: real vuln-intel sync (stubbed `osv_query` returning 76
  distinct advisories on requests 2.28.0) + real drain. Asserts 76
  findings persisted, exactly 1 reassessment job, exactly 1 analysis
  job with `reassessment_of == analysis_id`. A second identical refresh
  queues no duplicate for the same analysis (total 2 jobs — the second
  is for the distinct fresh analysis row the first reassessment created,
  still one per analysis).
- `test_b7_propagate_respects_queue_cap_and_stays_pending` — direct
  `_propagate_refreshed_findings` call, queue topped up to 49/50 with
  two affected analyses: exactly 1 reassessment queued (lowest analysis
  id first), total queued hits exactly 50, audit row
  `advisory.refresh.reassessments` records `skipped_queue_full ==
  [other analysis]` with `cap == 50`, skipped analysis stays flagged
  stale; a repeat refresh queues nothing new.
- Shared helper `_make_analysis` gained an optional `bounds` kwarg
  (default `{}` — no existing test's behaviour changed); the B7 tests
  pass realistic Bounds defaults (`B7_BOUNDS`, timeout 60 s). This was
  required, not cosmetic: a `bounds={}` fixture analysis makes the
  reassessment's analysis job fail in the worker (`_analyze` reads
  `bounds["timeout_seconds"]` → KeyError), a pre-existing fixture
  artifact the older dedupe test never surfaced because it only asserts
  the analysis job exists, never that it succeeds. Production bounds
  always carry `timeout_seconds` (schema default 60). No production
  code was changed for this; noted here so the next worker does not
  mistake the KeyError for a B7 regression.
- Before-fix counts (new live test run against unfixed code): **76
  reassessment jobs for 76 advisories** (assertion `76 == 1` failed).
  After fix: **1 reassessment job, 1 analysis job**. During the fix one
  self-inflicted failure occurred (`func.count().select_from(...)` is
  not valid SQLAlchemy — must be `select(func.count()).select_from(...)`)
  in both the service and the test; fixed, no production behaviour
  changed by it.

### Verification (from `dev/`, `PYTHONPATH=/home/hatch/.local/lib/python3.12/site-packages`, `TMPDIR=/tmp`, `-p no:cacheprovider`)

- `test_step2a_invalidation_requalify.py` — **13 passed** (11 pre-existing
  + 2 new B7 tests).
- Affected neighbour files — `test_step2a_relationships.py` +
  `test_data_collection_g3_reassessment.py` +
  `test_data_collection_g2_osv_correctness.py` +
  `test_data_collection.py` — **107 passed, 1 skipped** (live-OSV check,
  pre-existing skip).
- Full backend suite NOT run (out of scope for this item).
- `qual-r4/` and `qual-final/` never touched; nothing written to the Mac.

---

## Items 9 + 10 — B10: one TMPDIR arrangement for the whole backend suite; §4 solo re-runs of the 4 scan-failed tests (worker D, 2026-12-01 ~06:25–07:15 IST)

**Status: ESTABLISHED (single arrangement) + §4 CONFIRMED FIXED by worker F's test-only settings fix. No production code touched by this item. Full backend suite NOT run (out of scope — the re-qualification track runs it). `qual-r4/` and `qual-final/` never touched; nothing written to the Mac. No Postgres reinstall (cluster 16 main was ONLINE on :5432 throughout; `pg_isready` confirmed at start).**

### The established single arrangement (use for the full suite re-qualification)

```bash
mkdir -p /var/tmp/qual-suite && chmod 0755 /var/tmp/qual-suite
cd ~/workspace/eri_data_collection/dev
PYTHONPATH=/home/hatch/.local/lib/python3.12/site-packages TMPDIR=/var/tmp/qual-suite \
  python3 -m pytest backend/tests/ -p no:cacheprovider -q
```

One TMPDIR, whole suite. The `chmod 0755` is load-bearing (see root cause 1 below) and must be
re-applied whenever the directory is recreated — `umask 0007` in this VM makes a fresh
`mkdir` come out `0770 root:root`, which breaks the lab file. `/var/tmp` is a 2.0 GB tmpfs
(3% used at the end of this work); `/tmp` must NOT be used for the full suite (512 MB tmpfs —
the first Phase 6 run filled it to 100%).

### Root cause 1 — B10: why the lab file failed under `/var/tmp/qual-suite` (NOT a filesystem/chown defect)

- The suite re-run's initdb failures are `initdb: error: could not open file
  ".../csx-pg-exercise-*/superuser-password" for reading: Permission denied`
  (reproduced standalone, `/var/tmp/repro_initdb.py` + `/var/tmp/repro2.py` — scripts removed
  after use; the stderr is invisible in the suite log because pytest only prints the
  `CalledProcessError` line).
- Mechanism: pytest runs as root, so `_LocalBackend` (`postgres_adapter.py:278-317`) runs
  initdb via `su postgres` and hands the superuser password in a postgres-owned 0600 file.
  The password file and its temp root are correctly owned (`root` dir chowned to postgres,
  `0700`), but the *parent* `/var/tmp/qual-suite` was `drwxrwx--- root root` (created under
  `umask 0007`), so the postgres user could not traverse into it at all. Verified directly:
  `su postgres -c 'cat <pwfile>'` → Permission denied with the parent at 0770, reads fine
  after `chmod 0755` on the parent; initdb then succeeds (rc 0). `os.chown` on tmpfs works
  fine — the task's "disk fs denies os.chown" hypothesis is disproved.
- Leftover found and cleaned: `/var/tmp/qual-suite` still held 548 MB of `pytest-of-root`
  debris from the failed re-run; removed before the runs below. The re-qualification run
  should start from an empty `/var/tmp/qual-suite`.

### Root cause 2 — §4: why the 4 scan tests failed (NOT environmental; worker F fixed it test-only)

- Solo re-runs per the original brief (`TMPDIR=/tmp`) on the pre-fix tree: **all 4 FAILED**
  in ~4–6 s each. Debug probe (temporary test file, removed after use) showed the scan row:
  `status: "failed", tool: "pending", component_count: 0, error: "Path is outside the
  approved collection roots"`. The scan never ran — it failed the approved-roots gate.
- Mechanism: the Step 2a helpers call `_run_sbom_scan(...)` WITHOUT `settings=`, so
  `validate_filesystem_path` (`boundaries.py:99-131`) sees `settings=None` and the approved
  roots shrink to the repo root only (plus DB `CollectionRoot` rows, of which a fresh
  workspace has none). The scan target lives under pytest's `tmp_path`, outside the repo
  root → rejected. Production is unaffected (the worker passes `settings=self.settings`,
  `worker.py:347-350`). The "contended VM" attribution in verdict §4 is therefore wrong for
  these 4 tests: deterministic, TMPDIR-dependent, and reproducible solo.
- Pre-fix workaround proven by this worker: with a repo-rooted TMPDIR
  (`dev/.tmp-worker-d`, since removed) all 4 passed solo (19–22 s each) and the full Step 2a
  files passed 32/32 — but the lab file then FAILS under that TMPDIR (initdb exit 1 in
  1.14 s: postgres cannot traverse the `2770` ancestors `/home/hatch`, `/home/hatch/workspace`,
  `.../eri_data_collection`, `dev/`). So pre-fix, NO single TMPDIR existed; the split
  invocation would have been required.
- Worker F fixed it test-only (no production code, no assertion changed): `_scan_with_finding`
  and the three other direct `_run_sbom_scan` calls in the two Step 2a files now pass
  `settings=` exactly as production does. This worker did NOT re-apply the fix. Audit by this
  worker: every other direct `_run_sbom_scan` call in the tree already passes `settings=`
  (`test_data_collection.py`, `test_data_collection_g2_osv_correctness.py`,
  `test_data_collection_gate_d2_budgets.py`, `test_data_collection_gate_d3_d4_d5_lifecycle.py`,
  `test_step1_r1_sbom_target_sealed.py` — two apparent exceptions found by a naive grep,
  `g2_osv_correctness.py:232` and `gate_d3_d4_d5_lifecycle.py:387`, both in fact end in
  `settings=settings)` on a continuation line). No other test file needs the fix.

### Measured results (all from `dev/`, `PYTHONPATH=/home/hatch/.local/lib/python3.12/site-packages`, `-p no:cacheprovider`)

| Run | TMPDIR | Result |
|---|---|---|
| `test_postgres_lab.py` (19 tests) | `/var/tmp/qual-suite` (chmod 0755) | **19 passed, 93 s** |
| `test_postgres_lab.py` (19 tests) | `/tmp` | **19 passed, 156 s**; peak `/tmp` use 446/512 MB — unsafe for the full suite |
| `test_postgres_lab.py::test_protected_lifecycle_local` | repo-rooted `dev/.tmp-worker-d` | **FAILED** (initdb exit 1, 1.14 s) — proves no single pre-fix arrangement |
| §4 tests, 4 solo, pre-fix tree | `/tmp` | **4 failed** (finding_count 0 / scan `failed`, tool `pending`) |
| §4 tests, 4 solo, pre-fix tree | repo-rooted `dev/.tmp-worker-d` | **4 passed** (19.17 / 20.67 / 18.51 / 21.22 s) |
| Step 2a files (`test_step2a_invalidation_requalify.py` + `test_step2a_relationships.py`), pre-fix tree | repo-rooted | **32 passed, 586 s** |
| §4 tests, 4 solo, current tree (F's fix) | `/tmp` | **4 passed: 4.17 / 3.63 / 2.12 / 2.09 s** |
| Step 2a files, current tree (F's fix) | `/var/tmp/qual-suite` | **34 passed, 38 s** (2 more tests than the earlier 32 — the invalidation file gained 2 tests from concurrent fix work between the runs, mtime 01:10 UTC) |

### Conclusion for the re-qualification track

- **Single arrangement established (post-F-fix): `TMPDIR=/var/tmp/qual-suite` (0755) for the
  whole backend suite** — it is the only TMPDIR under which both the lab file (19/19) and
  the Step 2a files (34/34) pass. The split invocation is NOT needed anymore; the handover
  §7 guidance ("Step 2a SBOM-scan tests need a repo-rooted TMPDIR, Postgres lab tests need
  `/var/tmp/step2b` — never combine them in one invocation") is superseded — see the new
  §13 in `dev/HANDOVER.md`. This item proves the arrangement on the two TMPDIR-sensitive
  slices only; the full-suite green is the re-qualification track's to establish (~100 min,
  deliberately not run here).
- **§4 verdict: CONFIRMED FIXED by worker F's test-only settings fix, not environmental.**
  All 4 tests pass solo under `/tmp` on the current tree. No genuine failure remains in
  these 4 tests; no further fix needed for them.
- Caveats: (a) if `/var/tmp/qual-suite` is recreated, re-apply `chmod 0755` (umask 0007);
  (b) start the suite run with the directory empty (548 MB of stale debris was found);
  (c) `/tmp` must stay out of the suite invocation (peak 446/512 MB for the lab file alone);
  (d) the repo-rooted-TMPDIR route is dead for the lab file and must not be revived
  (postgres cannot traverse the `2770` home ancestors; fixing that would mean changing
  home-directory permissions — out of scope, not attempted).
- Logs: `/var/tmp/worker-d-lab-vartmp.log` (19 passed), `/var/tmp/worker-d-lab-tmp.log`
  (19 passed), `/var/tmp/worker-d-step2a-slice.log` (32 passed, repo-rooted),
  `/var/tmp/worker-d-step2a-vartmp.log` (34 passed), `/var/tmp/worker-d-solo1.log`
  (pre-fix solo failure traceback), `/var/tmp/worker-d-debug.log` (pre-fix scan JSON with
  the approved-roots error). Scratch dirs `dev/.tmp-worker-d` and the repro scripts were
  removed; no scratch remains in `dev/`.

## Items 11–12 — §4 lows L1–L11 + handover corrections (worker H, 2026-12-01 ~07:15–08:30 IST)

Last worker of the fix round. All §4 lows are FIXED except L4 (docs-only
by instruction) and the L10 sibling-table residual (recorded below).
No security policy weakened; one verdict-identified stale expectation
changed (L1 resolve flow, recorded). Full backend suite NOT run (per
brief); neighbouring files run per item.

### L1 — Incident status machine enforced (FIXED)

- Machine defined explicitly in `backend/app/main.py` (module-level
  `ALLOWED_INCIDENT_TRANSITIONS`, after `logger`): open→investigating;
  investigating→contained|resolved; contained→resolved;
  resolved→open (documented reopen, clears `resolved_at`). Anything
  else → 409 naming the allowed next states. Enforced in both
  `change_incident_status` and `resolve_incident`.
- The verdict's "resolved→open 200" is NOT a defect — it is the
  documented reopen (`test_incident_status_lifecycle`); open→resolved
  is now 409. Frontend `Incidents.tsx` uses only the /status dropdown
  (illegal choice surfaces as the 409 error) — no frontend change.
- Stale expectation changed (verdict-identified): the existing
  `test_step2a_invalidation_requalify.py::test_incidents_containment_workloads_identities`
  now moves open→investigating before `/resolve`, with a comment citing
  L1. Reason: the test resolved a fresh (open) incident, which the
  machine now correctly rejects.
- Test: `backend/tests/test_l1_incident_status_machine.py` (4 tests).
  Verification: L1 file + the updated step2a test pass.

### L2 — Rebuild `version` containment validation (FIXED)

- `backend/app/lab/rebuild.py`: `validate_release_version()` (regex
  `^[A-Za-z0-9][A-Za-z0-9._-]{0,39}$`, rejects `..`, empty, separators,
  >40 chars) + `release_file()` validates and asserts the resolved path
  stays inside `RELEASES_DIR` (`is_relative_to`). Route
  `POST /api/lab/releases/{version}/rebuild` in `main.py` maps
  ValueError→422. Real versions are 1.0/2.0/3.0.
- Note: TestClient/httpx normalises `..` and `%2F` away → 405 (the
  verdict's probe observation stands); route-level 422 is proven with
  single-segment bad versions (`....`, `1..0`, `1.0;rm`, 41 chars).
- Test: `backend/tests/test_l2_rebuild_version_validation.py`
  (22 passed).

### L3 — `flag_component_stale` scoped to this scan (FIXED)

- `flag_component_stale` in `main.py` now adds
  `DomainRelationship.evidence_id == record_id` to the invalidation
  query. Rationale: AFFECTS rows are keyed (advisory, component) and
  shared across scans; the scan that last verified a row owns it via
  `evidence_id`.
- Test: `backend/tests/test_l3_flag_stale_scoped.py` (2 passed): two
  scans, same component, different advisories; flagging scan 1
  invalidates only scan 1's edge.

### L4 — R-F4a "CLOSED" overstates the guard (DOCS ONLY, per brief)

- No code or test changed. Handover §14A (new §14 in `dev/HANDOVER.md`)
  corrects §2 Step 1: the AST guard
  (`test_rf4a_no_bare_per_line_redact_text_callers`,
  `test_data_collection_redaction.py:184`) catches only
  `redact_text`/`redact_prefix` inside `for … in ….splitlines()` loops;
  bare `redact_text` on one line still leaks PEM body lines, pinned by
  `test_rf4a_per_line_redact_text_leaks_pem_body_lines` (:151, asserts
  `FAKE_PEM_BODY in leaked[1]`); scope PRIVATE KEY only
  (`redact.py:54-55,155-156`); CERTIFICATE blocks not redacted, by
  design.

### L5 — Bandit triage gap (FIXED + TRIAGED)

- (a) Log lines added to all three silent `except: pass` sites: the two
  verdict sites in `backend/app/data_collection/service.py` (flagging
  after scan completion; `_fail_scan` incident insert) plus the same
  defect class in `backend/app/lab/rebuild.py:148` (flagging after
  rebuild rescan). Loggers: `cloudsentinel.data_collection.service`
  (new, `service.py`) and `cloudsentinel.lab.rebuild` (new,
  `rebuild.py`). Bandit re-run confirms all three B110s are GONE.
- (b) Triage: new §12 in `dev/SECURITY_TRIAGE.md`. Re-run (same scope
  as the verdict baseline, `backend` + `scripts`,
  `acceptance/bandit-worker-h-2026-12-01.json`): 0 HIGH / 31 MED / 4,496
  LOW, 4,527 total, loc 48,558 (baseline 0/29/4,294, 4,323 total, loc
  47,216). Delta: B101 asserts +205 (4,117→4,322, all fix-round test
  files, group F1 test-only); the two new MEDIUMs are both in worker H's
  own new test files, triaged test-only in §12B (B108
  `test_l7_workloads_imported.py:63`; B608
  `test_l10_incident_downgrade_preserves.py:50`). The verdict's 16 are
  dispositioned in §12A: 3 FIXED (the B110s), 13 test-only / false
  positive / accepted constraint (1 MEDIUM B108 test-only; B404×3;
  rebuild.py subprocess calls B603×3+B607×3 accepted constraint with the
  L2 version validation as an additional bound on the image tag; B105×3
  test-only). No confirmed vulnerability added; no HIGH exists. §12C
  records line shifts in pre-existing triaged findings (B310/B603
  `sbom.py`, B107 `service.py`, B105 combined-failures, B310 acceptance
  script) — dispositions stand, lines moved.
- (c) Stale L8 triage text FIXED: the §4C L8 row is corrected in place
  (marked CORRECTED 2026-12-01). The `secret` parameter is LIVE:
  `run_sbom_scan()` passes `secret=` to `_run_sbom_scan()`
  (`service.py:1092`) → `scan_target(scan, secret)` (:1102) →
  `unseal(scan.target_sealed, secret)` (:1086); `unseal()`
  (`backend/app/secrets.py:15-19`) raises `RuntimeError` on a wrong
  secret. The `""` default is a no-secret sentinel for secret-free
  targets, never a credential. Disposition: NOT A FINDING.

### L6 — Twin CONTAINS edges inverted (FIXED)

- `_build_inventory_payload` (`service.py`): for `kind == "contains"`,
  emit source=parent (target_id), target=child; other kinds
  (depends_on/encrypted_by/stored_in) NOT flipped — the engine reads
  them child→dependency (e.g. `related(backup, "encrypted_by")` →
  keys). Adapters attach "contains" to the child (3 sites:
  `adapters.py:448` file→directory, `:544` sqlite_table→db, `:596`
  postgres_table→db); design §4.2 + writer tests already pin
  directory→file; the Twin renders payload relationships and stored
  edges, both now parent→child. Cloud import keeps its DECLARED
  direction (pass-through by design §2.3) — recorded asymmetry.
- Test: `backend/tests/test_l6_contains_direction.py` (1 passed,
  local_directory discovery → payload + stored edges directory→file, no
  inverted edge).

### L7 — `GET /api/workloads` returns imported inventories (FIXED)

- Rewrote the endpoint in `main.py`: merges CollectedResource workload
  rows (ec2_instance/ebs_volume, cap 500) + imported-inventory payload
  resources of workload kinds (newest 200 inventories, mirroring
  `/api/identities`), deduped by canonical id (collected wins).
  Contract ids resolve through the same PROTECTS edges (target_id is
  canonical). Inventory-derived items carry
  `provenance: "imported_inventory"`, `inventory_id`, `id`/`external_id`
  = snapshot resource id, `source_id: None`, `details` = properties,
  first/last_seen_at = inventory created_at. Cursor accepted but
  ignored (merged first page, `next_cursor: None`, like
  `/api/identities`); `has_more` from len > limit. Nothing fabricated —
  only resources the inventory actually contains.
- Test: `backend/tests/test_l7_workloads_imported.py` (2 passed,
  including dedupe of a collected + imported duplicate). Neighbour
  `test_step2a_invalidation_requalify.py::test_incidents_containment_workloads_identities`
  also passes.

### L8 — HardeningRecommendation rows produced live (FIXED)

- Demonstrated end to end, nothing fabricated. Input: the
  `test_engine` hardening fixture (attacker with `kms:PutKeyPolicy` +
  `backup:DeleteRecoveryPoint`, unlocked vault) — `synthesize_hardening`
  selects `protect-key:{KEY}` + `protect-backup:{RP}`, total cost 7.
  Path: import inventory → create contract → `POST /api/jobs/analyze`
  → worker `run_once` (violation) → `POST /api/jobs/harden` → worker
  `run_once` → `GET /api/hardening-recommendations` asserts 2 rows with
  the exact engine-selected control ids, status `proposed`, costs
  {4.0, 3.0}. The baseline analysis still has no rows (rows attach to
  the hardening run that selected them).
- Test: `backend/tests/test_l8_hardening_recommendations_live.py`
  (1 passed).

### L9 — OSV finding severity populated (FIXED)

- Root cause (confirmed against live OSV 2026-12-01): real `/v1/vulns`
  records carry the score as a VECTOR STRING
  (`"CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:U/C:H/I:N/A:N"` for
  GHSA-9hjg-9r4m-mvj7, plus `database_specific.severity: "MODERATE"`);
  `_severity_of` (`sbom.py:331`) did `float(vector)` → ValueError →
  `"unknown"` for every advisory even though the detail fetch worked.
- Fix in `backend/app/data_collection/sbom.py`: `_severity_of` now
  resolves (1) numeric score string → `_band`; (2) CVSS:3.0/3.1 vector
  → computed base score (new `_cvss3_base_score`, FIRST-spec tables +
  Roundup; verified 9.8 / 5.3 / 5.6 / 10.0 / 0.0 against known vectors)
  → `_band`; (3) `database_specific.severity` word
  (CRITICAL/HIGH/MODERATE/LOW → critical/high/medium/low);
  (4) `"unknown"`, never invented. CVSS_V4/V2 vectors are NOT scored
  (different formulas; a hand-rolled V4 scorer would be unverified
  arithmetic) — a V4/V2 record without a `database_specific` word
  honestly stays unknown. `_band` unchanged. Persistence uses finding
  severity at `service.py:1198` and `:831`, so the fix covers all paths.
- Limitation recorded: full-affected querybatch objects are not
  detail-fetched (pre-existing G2 design), so their severity comes only
  from the object itself.
- Tests: added to
  `backend/tests/test_data_collection_g2_osv_correctness.py` (stubbed
  real-shape detail — no live-OSV dependence): GHSA-9hjg-9r4m-mvj7 →
  medium, GHSA-9wx4-h78v-vm56 → medium; CVSS 3.x vector parametrised
  cases; fallback-rule cases. Whole G2 file: 78 passed, 1 skipped (live
  OSV check, needs `CSX_LIVE_OSV=1`).

### L10 — 0012→0011 downgrade preserves incidents (FIXED, with residual)

- `backend/migrations/versions/0012_domain_relationships.py`:
  downgrade renames `incidents` → `incidents_0012_archive`
  (`op.rename_table`) instead of dropping it; upgrade renames the
  archive back if present (restoring the rows) instead of creating an
  empty table, and skips the incidents indexes in that case (a
  renamed-back table keeps its indexes — recreating them would fail).
  Module docstring corrected ("drops the five tables" was wrong).
  Note: the archived table at 0012 schema has no `finding_id`
  (0013→0012 already dropped it), so re-upgrade 0012→0013 adds it
  normally.
- Test: `backend/tests/test_l10_incident_downgrade_preserves.py`
  (1 passed: fresh DB → upgrade 0012 → insert incident → downgrade
  0011 → archive holds the row, `incidents` gone → upgrade 0012 → row
  back in `incidents`, indexes intact).
- Neighbour: `acceptance/step3-migration-chain.py` — ALL MIGRATION
  CHAIN CHECKS PASSED (fresh install, 0012→0013, 0013→0012, re-upgrade).
- KNOWN REMAINING LIMITATION (also in handover §14H): the other four
  0012 tables are still dropped. `domain_relationships` (derived edges),
  `hardening_recommendations` and `release_rebuilds` (re-derivable by
  re-running jobs) are accepted; but `containment_policies` rows are
  OPERATOR-CREATED and are lost on a 0012→0011 downgrade. Operator
  warning: do not downgrade below 0012 on a workspace holding
  containment policies you intend to keep.

### L11 + item 12 — handover corrections (FIXED, docs)

- New §14 in `dev/HANDOVER.md` (nothing above silently edited):
  §14A R-F4a (see L4); §14B no 1 MB cap on /lab/verify (only the global
  25 MB cap, `main.py:284-290` → 413; 1.13 MB bundle verified);
  §14C `.cjs` disposition stale (4 of 5 blockers landed in dev; still
  blocking: missing `demo-inventory-safe-complete.json` + the
  corrupt-profile conflict, §5 unresolved); §14D "Step 2a 29/29" /
  Step 3 "ALL PASSED" not reproducible from the frozen tree (B1);
  §14E invalid bundles return HTTP 200 with `status:"invalid"` in the
  body (`checker.py:381-405`, `lab_verify` returns it directly —
  clients MUST branch on the body's `status`); §14F false "47/47 head
  updates" claim (B1, 6 pin sites, fixed by worker A); §14G verdict
  corrections from the fix-round workers — (i) "contended VM"
  attribution for the 4 scan-failed tests is WRONG (deterministic:
  helpers called `_run_sbom_scan` without `settings=`; fixed test-only
  by worker F, confirmed by worker D's solo re-runs); (ii) the verdict's
  6th head-pin site (evidence-review application test) was mislabelled
  (no `'0012'` pin; real cause was the Step 2a 3-key summary annotation,
  fixed by worker A with exact-value asserts); (iii) worker F's open
  design limitation — under the unique-key constraint a genuinely new
  evidence-backed edge for an INVALIDATED key cannot be created as a
  fresh row; restoring such a link needs a schema decision (open
  decision for re-qualification, no schema change invented).
  §14H records the L10 sibling-table residual (above).

### Files changed (worker H)

- `backend/app/main.py` — L1 machine + resolve/status enforcement; L2
  route 422; L3 `evidence_id` scoping; L7 workloads rewrite.
- `backend/app/lab/rebuild.py` — L2 `validate_release_version` +
  `release_file` containment; L5 logger + log line.
- `backend/app/data_collection/service.py` — L5 logger + 2 log lines;
  L6 "contains" flip in `_build_inventory_payload`.
- `backend/app/data_collection/sbom.py` — L9 `_severity_of` + CVSS 3.x
  scorer (`_cvss3_base_score`, `_cvss3_roundup`, tables).
- `backend/migrations/versions/0012_domain_relationships.py` — L10
  archive/restore + docstring.
- `dev/SECURITY_TRIAGE.md` — new §12 (16 + 2 triage entries, line-shift
  notes) + corrected L8 row in §4C.
- `dev/HANDOVER.md` — new §14 (handover + verdict corrections).
- `dev/acceptance/bandit-worker-h-2026-12-01.json` — fresh bandit run
  (backend + scripts scope).
- New tests: `test_l1_incident_status_machine.py`,
  `test_l2_rebuild_version_validation.py`,
  `test_l3_flag_stale_scoped.py`, `test_l6_contains_direction.py`,
  `test_l7_workloads_imported.py`,
  `test_l8_hardening_recommendations_live.py`,
  `test_l10_incident_downgrade_preserves.py`; L9 tests appended to
  `test_data_collection_g2_osv_correctness.py`.
- Edited test (verdict-identified stale expectation, L1):
  `test_step2a_invalidation_requalify.py` (resolve flow only).

### Verification (from `dev/`, `PYTHONPATH=/home/hatch/.local/lib/python3.12/site-packages`, `TMPDIR=/tmp`, `-p no:cacheprovider`)

- L1/L2/L3/L6 files: all pass (4 + 22 + 2 + 1 tests).
- L7 file (2) + neighbour step2a invalidation test: 3 passed.
- L8 file: 1 passed.
- L9: G2 file 78 passed, 1 skipped (live OSV); L9 subset 8 passed.
- L10 file: 1 passed; `acceptance/step3-migration-chain.py`: ALL PASSED.
- Neighbours: `test_step2a_relationships.py` + `test_step3_pages.py` +
  G2: 78 passed, 1 skipped; `test_data_collection.py` + L1/L2/L3/L6
  files: 76 passed.
- Full backend suite NOT run (per brief). PostgreSQL cluster 16 main
  stayed online throughout; no reinstall needed; no VM reboot observed.
- Fix-round file integrity: all prior entries verified present before
  appending (Items 1+3, 2, 4, 5–6, 7, 8, 9+10); nothing missing,
  nothing restored.

---

## Coordinator close-out (2026-12-01 ~08:35 IST)

All 8 workstreams complete. No worker is still running. Coordinator-verified after all work:

- `qual-r4/` — **273/273 manifest files intact** (re-checked after the fix round).
- `qual-final/` — **2,140/2,140 manifest files intact, 0 missing, 0 mismatched** (full re-hash against `acceptance/manifest-integrated-2026-12-01.md`). Never patched.
- `dev/` — migration head still **0013**; scratch `dev/.tmp-test/` (migration-chain temp DBs) removed.
- Fix-round file — all 8 entries present (Items 1+3, 2, 4, 5–6, 7, 8, 9+10, 11–12). One mid-round append race (worker C overwrote worker B's entry) was caught by the coordinator and restored from the handoff report; all later appends verified intact.
- No Postgres reinstall needed during the fix round (cluster 16 main stayed online throughout). Docker remains absent — Docker-dependent functionality stays explicitly unqualified, not faked.
- **No full backend suite run in this track** (per brief — ~100 min; the independent re-qualification track runs it). Every item was verified with focused suites + frontend suite/build/typecheck where applicable.

### Per-item verdicts

| Item | Verdict | Evidence |
|---|---|---|
| 1 — B1 head pins | FIXED | 5 genuine pins 0012→0013 + B.6 grep-check; 7 affected files 142 passed, 1 skipped; migration chain ALL PASSED |
| 2 — B2 repair tests | FIXED | 3 tests re-planted via raw SQL; 7 passed; raw-SQL proof reproduced (5→5→0; 250→5, 4 LIMIT SELECTs); listener recorded in HANDOVER §11 |
| 3 — B3 C4 expectation | FIXED | Asserts `cancelled` per Step 2b pause-cancel contract; covered in the 142-pass run |
| 4 — B4 owner gate | FIXED | PUT gate + 4 same-gap scan routes gated (postgres-kind only); 14 new tests pass; 42 no-regression pass; broader extension recorded as still owed (HANDOVER §12) |
| 5 — B5 one-way invalidation | FIXED | Invalidated rows never resurrected; superseded reactivates only on new evidence; qualifier repro test passes; 32 + 45 passed |
| 6 — B6 stale advisory flag | FIXED | Freshness computed before filtering; stale edges visible at default; qualifier case test passes |
| 7 — B7 fan-out | FIXED | 76 advisories → 1 reassessment job, 1 analysis job (was 76 jobs); cap test exact; 13 + 107 passed |
| 8 — B8 rescan edges | FIXED | Upsert refreshes evidence_id; S1 rescan → 10 ACTIVE AFFECTS edges, requalify touches all 10 |
| 9 — B9 contrast | FIXED | Primary dark 2.54→5.71, hover 1.98→7.17, danger 2.93→6.02, breadcrumb 1.53→4.97 / 1.74→5.41; frontend 111/111, build + typecheck green |
| 10 — B10 TMPDIR | FIXED | Single arrangement: TMPDIR=/var/tmp/qual-suite, chmod 0755 (parent traversability was the root cause); lab 19/19 under it and under /tmp |
| §4 solo re-runs | FIXED (test-only) | All 4 pass solo on current tree; root cause was the missing `settings=` in test helpers, not VM contention |
| 11 — L1–L11 lows | FIXED (all 11) | See per-low table in Item 11–12 entry; L4 docs-only per brief; L10 with residual (containment_policies rows still lost on 0012→0011 downgrade) |
| 12 — Handover corrections | FIXED | HANDOVER §14 corrects all L11 items + false "47/47" claim + R-F4a overstatement + 3 verdict corrections |

### Verdict corrections established by this round (recorded in HANDOVER §14)

1. Verdict §4 "contended VM" attribution for the 4 scan-failed tests is WRONG — deterministic test-helper bug (missing `settings=`), fixed test-only.
2. The verdict's 6th head-pin site was mislabelled — the evidence-review application test contained no `0012` pin; its real cause was the Step 2a 3-key summary annotation.
3. Verdict's RemoteDisconnected sentence was already corrected in the prior round; this round also records that the r4 verdict's RemoteDisconnected consequence was wrong (separate note, unaffected here).

### Open decisions / residuals for re-qualification (not decided unilaterally)

- **Invalidated-edge restoration needs a schema decision** (worker F): under the unique-key constraint, a genuinely new evidence-backed edge for an INVALIDATED key cannot be created as a fresh row. Restoring such a link (e.g. rescan after g2 requalification) needs a schema decision, not a writer resurrection.
- **Owner gate broader extension** (verdict §8 decision 1): still owed — postgres-only gate extended to PUT + same-gap scan routes, but not to all kinds/scans.
- **L10 residual:** `containment_policies` rows (operator-created) are still lost on a 0012→0011 downgrade; only `incidents` is now archived/renamed.
- **`.cjs` corrupt-profile vs workflow-gate archive fallback** (verdict §8 decision 2): still unresolved.
- **`demo-inventory-safe-complete.json` port** (verdict §8 decision 3): still blocked (Mac offline during Step 2b).
- **r4 residuals carried forward:** O4/O2 dead-DB scan zombie, T1 cache upsert race, T2 S2-guard ordering; D2 `PytestUnhandledThreadExceptionWarning` (worker heartbeat DB-locked under load, watch item).
- **Pre-0011 `sbom_scans` rows with secret-bearing targets are NOT backfilled** (documented; repair sweep is a separate follow-up if wanted).

### What this track does NOT claim

- No PASS/ACCEPT verdict on the candidate — that belongs to the independent re-qualification track, which must re-freeze with a new manifest and run the full suite, gates, OSV, Postgres, browser, a11y, evidence replay, and independent review.
- No full-suite green claimed (not run here). Focused-suite evidence per item is in the entries above.
- No live-app browser verification of the B9 contrast fix (static-fixture screenshots + computed ratios only); the live-app check belongs to re-qualification.
- No Docker qualification (Docker absent in this VM).
