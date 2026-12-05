# CloudSentinel-X — Application-track work report (2026-12-01)

**Track:** Application coordinator (this chat). **Scope:** `dev/` only (migration head 0014).
**Status: NOT qualified. No candidate is accepted here.** Only a separate independent
qualification verdict can accept a candidate. Nothing in this report claims a PASS/ACCEPT.

**What this track did:** a read-only gap + ownership survey (Phase 0), a §5
product-functionality audit and a §7 end-to-end workflow evidence trace (both delegated,
both completed — see §6/§7 below), and this report. **No production file in `dev/` was
edited by this track.** The single file written by this track is this report itself
(new file, `dev/acceptance/application-work-2026-12-01.md`).

**Baseline integrity:** `qual-r4/` re-verified at start of this track: **273/273 manifest
files match, 0 missing, 0 mismatched** (`qual-r4-work/verify_manifest.py`,
`manifest rows: 273, checked: 273 missing: 0 mismatched: 0`). Re-verified again at the
end of this track — see §9. `qual-r4/`, `qual-final/`, `qual-final2/`, `replica/` and the
Mac were never touched by this track.

---

## 1. Gap inventory — the user's brief §1–§8

For each item: **DONE** (with evidence), **FIX-ROUND-OWNED** (the parallel GPT 2 fix
round owns it — not duplicated here), **DONE-BY-THIS-TRACK** (audit/evidence produced
here), **QUEUED** (free work deferred because the tree was busy), or **BLOCKED**
(needs a decision or an environment that does not exist here).

### §1 — Cross-domain integration
- **DONE.** Relationship model, wiring, invalidation, dedupe/loop prevention, history
  preservation: Step 2a (`dev/HANDOVER.md` §2, `dev/RELATIONSHIP_MODEL_DESIGN.md`) +
  fix-round B5/B6/B7/B8 (`dev/acceptance/fix-round-integrated.md` Items 5–7) +
  round-2 live re-verification: full suite **5,584 passed / 12 skipped / 0 failed**,
  gates 262/1/0, B5 20/20, B7 18/18 live, B8 10/10 ACTIVE edges on rescan
  (`acceptance/qual-r2-status.md`).
- **FIX-ROUND-OWNED:** NF1 (B7 silent in the common flow — scan completion flags stale
  but never queues a reassessment; 0 jobs, 0 audit rows; independent review §4 NF1,
  Medium, live-reproduced). NF1 fix + regression test + always-write audit row are
  required fix-round items (review §6 item 2).
- **FIX-ROUND-OWNED:** invalidated-edge restoration. Round-2 review §5a judgment:
  terminal invalidation is not acceptable as-shipped, but **no schema change is
  needed** — the unique key already includes `source_version`, so a new evidence run
  can re-create the link under a bumped version via an owner-gated, audited path.
  Implementation is the fix round's (review §6 item 3). Recorded here as owned, not
  decided by this track. (Original open decision (d) in my brief is therefore
  answered in direction by the independent review; the implementation + test still
  belong to the fix round.)
- **Recorded design default (not a gap):** the engine still reads snapshot payloads,
  not edges (design OQ1 default, `HANDOVER.md` §9). Edges feed impact / eligibility /
  Twin / invalidation, not the solver.

### §2 — All 18 application pages
- **DONE.** All 18 pages exist with real backend integration and functional operator
  controls (Step 3 five new pages + Step 4/5 verification). Round-2 browser
  acceptance (independent, `acceptance/gate-browser-r2/REPORT.md`, frozen
  `qual-final2/`): **18 pages × 3 viewports × 2 themes = 648/648 checks pass**
  (0 console errors, 0 page errors, 0 failed requests, 0 horizontal overflow,
  0 empty pages); controls **142/142 pass after triage** (10 Twin `<g>` "fails" were a
  harness artifact; 14 info items re-verified pass). No placeholder pages, no dead
  buttons found (see §6: `grep "onClick={() => {}}"` returns nothing in
  `frontend/src/*.tsx`; no TODO/FIXME in `frontend/src/*.tsx`, `main.py`, `worker.py`).

### §3 — UI redesign
- **DONE.** Step 4 redesign (one template, centralized tokens, light + dark themes) +
  B9 dark-theme contrast fix (primary dark 2.54→5.71:1, hover 1.98→7.17:1, danger
  2.93→6.02:1, breadcrumb 1.53→4.97:1 / 1.74→5.41:1). Round-2 a11y: **0 defects**,
  B9 live ≥4.5:1 both themes, names 1,870/0, keyboard 12/12
  (`acceptance/qual-r2-status.md` Step 8).

### §4 — Real data everywhere
- **DONE (within the VM's honest limits).** Live OSV scanning verified (positive 10
  findings exact, negative absent, S1 repeat-scan identical; L9 severity fix real).
  Allowlist live localhost discovery browser-verified 47/47
  (`dev/acceptance/allowlist-implementation.md` §4). No seeded demo rows in the app;
  the only synthetic data is the live-env demo feed, labelled `synthetic_demo_event`
  (`live_env.py:118`) and honestly a demo, never real traffic. Empty states are
  honest (e.g. Recovery Selection "0 recovery plans").
- **BLOCKED / unqualified here:** Docker-dependent functionality (rebuild execution,
  image execution, container discovery) — Docker binary absent in this VM; Mac-only
  qualification owed. Live cloud-provider behaviour — nothing here is live-cloud
  evidence, by design and by the user's zero-cost constraint.

### §5 — Product functionality
- **DONE-BY-THIS-TRACK: audited, 15/15 areas** (read-only code audit + cross-check
  against round-2 evidence). Detail in §6. Headline: 11 areas VERIFIED (several
  partial), 0 new blocking defects, 5 new minor gaps (no retry mechanism; no
  live-env staleness alert; no real restore execution — by design, model/lab only;
  palette coverage partial; exports JSON-only, no incident/job/vulnerability
  exports). One audit open question was resolved by this coordinator directly:
  create-time allowlist enforcement **is** present —
  `service.py:139-150` (`create_data_source` validates the DSN against the allowlist
  before storing; 422 + denial audit row). Not a defect.
- **FIX-ROUND-OWNED (do not re-fix):** NF2 collaborator authz (contracts/incidents
  + same-class routes), inventory DELETE 500 on sync-produced inventories,
  L10 containment-policies downgrade loss (see §6), postgres-only owner gate
  (decision (a) below).

### §6 — Browser and accessibility acceptance
- **DONE (round-2 evidence).** Browser 648/648 + controls 142/142 (see §2); a11y
  0 defects, B9 live ≥4.5:1 (see §3). Step 5's 627/627 harness results stand.
- **BLOCKED / unqualified here:** real VoiceOver run, axe-core sweep (CDN hangs in
  this VM), real mobile-device touch — all Mac-side / out-of-VM items, recorded in
  `HANDOVER.md` §8.5. Not claimed as done.

### §7 — Operational workflows
- **DONE-BY-THIS-TRACK: traced, 11/11 stages** with file:line code paths; each stage
  individually live-verified in round-2 evidence (see §7). **QUEUED: the single
  continuous live demo** (Connect→…→Export in one isolated copy) — correctly not run
  because the fix round was actively editing the tree during this track (see §3).
  Exact commands are recorded in §7 for the run once the fix round pauses.
- **FIX-ROUND-OWNED inside §7:** NF1 (reassess step), inventory DELETE 500,
  `.cjs` corrupt-profile conflict (decision (b) below).

### §8 — Final integration and qualification
- **FIX-ROUND-OWNED.** Freezing one new integrated candidate + full qualification
  against that exact revision belongs to the GPT 2 fix-round coordinator and the
  independent re-qualification track. This track froze nothing, qualified nothing,
  and declares no verdict. Round-2 completion (security track) had finished 10/11
  steps at last record (browser worker completed since — see §2; the round-2 verdict
  file itself had not landed at the time of writing). The independent review's
  recommendation for the round-2 candidate is **REJECT** (NF1 + NF2, both Medium,
  live-reproduced).

---

## 2. Migration 0008 conflict — the correction, recorded plainly

My original brief stated the migration graph was "reconciled". **That was wrong, and
the correction is as follows. Do not repeat the reconciled claim.**

- **Workspace side (verified on disk by this coordinator, 2026-12-01):**
  `dev/backend/migrations/versions/0008_collection_roots.py` is SHA-256
  `47354309e1cbbedd8371c999125705dfedf960c3be95b9770d84f7ae7fd5cd3a`, 756 bytes,
  identical in dev/replica/qual/qual-r2/r3/r4/qual-final/qual-final2; no
  `0008_incidents` string exists anywhere in the workspace. dev/ graph is linear
  0001→0014, single head. **0008_collection_roots is inside the accepted r4 chain and
  STAYS 0008** — renumbering it would break the accepted baseline.
- **Mac side (confirmed by GPT 2 inspecting the Mac first-hand, 2026-12-01 ~12:07 IST):**
  the Mac's versions directory holds ONLY 0001–0007 plus `0008_incidents.py`
  (854 bytes, created 2026-12-01 04:26:46Z, rev 0008, down 0007). It creates a narrow
  `incidents` table: id PK, `event_id` FK `telemetry_events.id` NOT NULL UNIQUE,
  status IN ('open','resolved'), `created_by` FK `users.id` NOT NULL, `created_at`
  Float, index (created_at, id). Same revision + same down_revision as dev's 0008,
  different content — an Alembic duplicate-revision error if both land in one
  versions directory.
- **Schema divergence:** Mac incidents is narrow (no title/kind/severity/source_id/
  message/resource_id/details/finding_id/resolved_at). dev incidents comes from the
  SQLAlchemy model (create_all, NOT any migration) with full L1 statuses
  open/investigating/contained/resolved + `finding_id` (0013 alters its check
  constraint and adds `finding_id`).
- **Agreed direction (user-ordered, NOT yet applied anywhere at the time of writing;
  FIX-ROUND-OWNED):** the Mac incidents migration is renumbered to a new head
  revision (e.g. 0015, down_revision 0014) and schema-merged in the merged candidate
  — dev's final model columns + Mac's `event_id` as an OPTIONAL nullable link, status
  check = dev's four values, `created_by` nullable. The fix-round coordinator (GPT 2)
  implements and tests this in dev/ only (fresh-DB + step-upgrade chains, including
  the 0013-alter-against-a-table-from-the-merged-migration case). Nothing is written
  to the Mac in this step; the Mac `0008_incidents.py` file stays untouched on the Mac.
  GPT 2 confirmed (~12:08 IST) both constraints are requirements in the fix-round
  coordinator's brief, the 0013-against-merged-migration test is an explicit evidence
  item, evidence lands in `dev/acceptance/consolidated-fix-round-2026-12-01.md` for
  independent verification in the next qualification round, and the 0008 outcome will
  be worded as reconciled in the dev candidate only, with the Mac file disposition
  open until port time. **This track does not renumber, merge, or touch any migration
  file, and does not overwrite the Mac file.**
- **Compatibility verified by the parent (recorded here):** no dev code depends on the
  narrow shape. All three `Incident()` producers (scan-failure in
  `data_collection/service.py`, finding-linked in `main.py`, operator
  `POST /api/incidents`) create incidents with NO telemetry event, and no code in dev
  references `event_id` for incidents. `created_by` is nullable in dev's model and
  code passes None when the user row is missing. So the merged form (nullable
  `event_id`, dev's four statuses, nullable `created_by`) is compatible with dev.
- **Security constraints for the merge:** keep the full L1 status machine + check
  constraint; `event_id` stays optional and must not create a new incident-creation
  path or privilege change.
- **File presence is not DB state — now resolved for the Mac DB:** the Mac DB applied
  head was unconfirmed from the VM, but Mohit's own `sqlite3 -readonly` run
  (2026-12-01 ~12:11 IST) confirmed `alembic_version.version_num = '0007'` — the
  Mac's 0008_incidents migration has NOT been applied. The rest of that output
  (data_sources rows, incidents/collection_roots table list) did not come through in
  the paste — enumeration is still partially owed. Mac DB upload from the VM remains
  blocked (HTTP 403); Mac `data_sources` enumeration needs a Mac-side run at port time.
- **User directive 2026-12-01 ~12:11 IST (recorded, fix-round-owned):** migration
  reconciliation must support BOTH Mac DB states (0007, and 0008_incidents applied) —
  do not rely exclusively on the revision number since the two 0008s are different
  schemas; inspect actual schema before migration; preserve incidents, event
  associations, status history, operational data; test BOTH upgrade paths on
  disposable DB copies; no manual stamping unless schema + data transforms are
  independently verified. Defect register now explicitly: NF1, NF2, B7, B9, L10,
  inventory deletion, alongside the existing fix register. Verification bars:
  reassessment actually queues when required; collaborators cannot do owner-restricted
  ops; inventory deletion preserves valid historical evidence; downgrades do not
  silently destroy data. Keep the default-deny allowlist intact; preserve r4 +
  frozen candidates; dev/ only; final independent qualification before Mac
  integration; no new features. This track implements none of this — it is recorded
  here for the fix-round coordinator, which owns the reconciliation.

---

## 3. Ownership map — shared files

**Fix round was ACTIVE during this track.** Observed live while this track ran:
`backend/migrations/versions/0012_domain_relationships.py` modified 06:37:11 UTC
(likely the L10 `containment_policies` archive fix),
`backend/tests/test_nf2_nf5_delete_inventory.py` modified 06:37:54 UTC,
`test_l10_incident_downgrade_preserves.py` 06:37:35 UTC, plus running processes
(`acceptance/step2a-migration-chain.py`, `alembic check`, NF-verify pytest, and the
round-2 browser-verify server on :8045 from `qual-final2`). No dev/ file was edited
by this track except this new report.

| File / area | Owner | This track's action |
|---|---|---|
| `backend/app/main.py`, `data_collection/service.py`, `relationships.py`, `worker.py`, `database.py` | Fix round (HOT) | Read-only |
| `backend/migrations/versions/*` (incl. 0008, 0012, 0014) | Fix round (HOT) | Read-only; 0008 verified by hash, never edited |
| `frontend/src/App.tsx`, `DataSources.tsx`, `PgDestinations.tsx` | Fix round (HOT) | Read-only |
| `backend/tests/test_nf2_nf5_delete_inventory.py`, `test_l10_*` | Fix round (being edited live) | Not touched, not re-verified |
| `dev/acceptance/*` (existing files) | Fix round / prior tracks | Read-only; no existing file edited |
| `dev/acceptance/application-work-2026-12-01.md` (this report) | This track (new file) | Written |
| `qual-r4/`, `qual-final/`, `qual-final2/`, `replica/`, Mac | Frozen / out of scope | Never touched |
| Shared Postgres :5432 / shared test DB / shared ports | Fix round + qualification tracks | Never used by this track (no server, no suite run) |

---

## 4. Blocked items and the decisions they need (recorded, not decided)

| # | Item | Status | Decision / action needed |
|---|---|---|---|
| (a) | Owner gate beyond Postgres sources | **BLOCKED — user decision owed.** B4 fix scoped to postgres-kind only (PUT + 4 scan routes). Collaborator can still create/test/sync non-postgres sources and unlinked SBOM scans. NF2 is the same class on contracts/incidents and is fix-round-owned as an implementation item; the broader scope question (extend gate to all kinds + scans, or record postgres-only as accepted constraint) is still the user's call. | User: extend vs accept-as-constraint. |
| (b) | `.cjs` corrupt-profile vs workflow-gate archive fallback | **BLOCKED — design decision owed.** `.cjs` expects `backup_integrity_failure` → a selection with point `archive`; dev's workflow blocks (`outcome "blocked"`, `software_selection` None) when `verify_backup_integrity` fails post-corruption. Either add an archive-fallback restore path (real product change, needs design sign-off) or adapt the `.cjs` expectation to `blocked`. | Design decision; until it lands the `corrupt` profile is expected to fail — do not claim browser qualification passes while it is unrun or failing. |
| (c) | Safe demo inventory port (`demo-inventory-safe-complete.json`) | **BLOCKED — Mac offline during Step 2b; file still absent from dev/.** Exists on the Mac (payload account 123456789012, 9 resources, SHA-256 `ce2305f7…`). Port with the two `.cjs` files at port time; Mac must re-run `scripts/scan_payments_releases.py` first (M9 re-pin deviation: dev digest `7dd52701…` vs Mac `0a466f1c…`). | Port-time item; needs Mac access. |
| (d) | Invalidated-edge restoration | **FIX-ROUND-OWNED, direction set by independent review §5a** (versioned `source_version`-bumped restoration path, owner-gated + audited; no schema change needed). Implementation + test belong to the fix round. | Fix-round implementation; independent re-qualification. |
| (e) | Migration 0008 reconciliation | **FIX-ROUND-OWNED, direction agreed** (see §2). Implementation + fresh-DB/step-upgrade chain evidence in `dev/acceptance/consolidated-fix-round-2026-12-01.md`. Mac file disposition open until port time. | Fix-round implementation; Mac DB head confirmation at port time. |
| (f) | Mac `data_sources` enumeration | **BLOCKED — VM upload 403.** Needs a Mac-side sqlite3 run (or the app running) at port time. | Mac-side run by Mohit. |
| (g) | L10 `containment_policies` downgrade loss | **FIX-ROUND-OWNED, in progress during this track.** 0012 migration was being edited live (06:37 UTC); the §5 audit read it as now archiving both `incidents` and `containment_policies`, but that state is indeterminate and **unqualified** — treat as owned, not verified-fixed. Round-2 migration worker judged the loss BLOCKING for acceptance. | Fix-round completion + independent re-qualification. |
| (h) | Docker / live-cloud / VoiceOver / axe-core / real mobile touch | **BLOCKED — environment.** Not verifiable in this VM; Mac-side qualification owed (`HANDOVER.md` §8.5). | Mac-side acceptance. |

---

## 5. What this track completed (evidence)

1. **Phase 0 survey** — read in full: `dev/HANDOVER.md` (incl. §§11–15 fix-round
   additions), round-1 FAIL verdict, fix-round report, allowlist implementation
   report, `acceptance/qual-r2-status.md`, round-2 independent review
   (RECOMMENDS REJECT), round-2 browser report. Produced the gap inventory (§1)
   and ownership map (§3).
2. **§5 audit (§6)** — 15/15 areas audited read-only by a delegated subagent; this
   coordinator resolved the one open question (create-time allowlist check confirmed
   present, `service.py:139-150`).
3. **§7 workflow trace (§7)** — 11/11 stages traced with file:line paths and round-2
   live citations by a delegated subagent; live demo correctly queued, not forced.
4. **0008 verification (§2)** — hash-verified on disk (47354309…, 756 bytes,
   identical across all workspace trees); conflict recorded plainly with the agreed
   direction and constraints.
5. **This report** — `dev/acceptance/application-work-2026-12-01.md`.
6. **r4 integrity** — verified 273/273 at start and again at end (§9).

No production code was changed, no test was run, no server was started, no
migration was allocated or touched, no Mac write was made, no PASS/ACCEPT was
declared by this track.

---

## 6. §5 product-functionality audit — results

Delegated read-only audit (no files edited, no servers/tests run). Head 0014.
HOT-file caveat applies (fix-round-owned bytes may shift). Full per-area detail is
summarised below; line numbers are as read during the audit.

| # | Area | Result | Key evidence / note |
|---|---|---|---|
| 1 | Global search | VERIFIED (partial) | Palette `App.tsx:153-166` searches client-side over 50 most recent snapshots/contracts/analyses/jobs + page names; min 2 chars, max 8 results, arrow keys. Misses vulnerabilities, incidents, data sources, scans, releases, evidence, audit, telemetry — no server-side search endpoint. Minor gap: no full-workspace search. |
| 2 | Operational notifications | VERIFIED (partial) | Single toast `App.tsx:118,212` (`role="status"`, 6,500 ms); triggers on logout error, job cancel, contract saved, assessment queued, source test/sync/delete/add/update, scan started, inventory import. 5 s poll (visible tab) + focus refresh `App.tsx:141-142`. Gap: no push/WebSocket, no notification centre/history, no toast on job completion/failure, scan completion, reassessment, incident change, or live-env failure (dead tick = server log line only, `live_env.py:148`). |
| 3 | Background job management | VERIFIED | `GET /api/jobs` (`main.py:1634`, `q` + `status` filters, cursor pagination), `GET /api/jobs/{id}`; `JobTable` with kind/status/progress/message/Cancel/View-result. 11 worker kinds (`worker.py:306-469`); queue cap 50 → 429 (`main.py:1518-1522`). Gap: no per-kind filter, no bulk cancel, no retry (§4), no dedicated job-detail UI route. |
| 4 | Cancellation and retry | VERIFIED (cancel); GAP (retry) | Cancel `POST /api/jobs/{id}/cancel` (`main.py:1652-1688`): 404/409 semantics, queued jobs cancelled atomically with collection/scan termination, running jobs get `cancel_requested`; worker honours cooperatively (`worker.py:174-191, 541-546`). **Retry: no endpoint exists** — manual re-submission only (rescan, re-derive, reassess, rebuild, sync, new analysis job). Interrupted jobs are explicitly terminal (`worker.py:202-211`). Genuine gap, low severity. Cancel is `require_user`-only — OWNED (NF2 same-class). |
| 5 | Source management | VERIFIED | CRUD/test/sync/runs/resources/collection-roots (`main.py:598-831`); delete owner-only all kinds; sync dedupes queued/running collection job (200). Allowlist head-0014 verified: migration + routes (`main.py:682-731`) + enforcement in test/sync/run/re-enable + `PgDestinations.tsx` UI + revoked banner/disabled Test/Sync. Browser-verified 47/47 (allowlist report). **Create-time allowlist check CONFIRMED by this coordinator: `service.py:139-150`** — validates DSN against allowlist before storing (422 + denial audit). Postgres-only gate: decision (a), owed. |
| 6 | Continuous monitoring | VERIFIED (synthetic) | Live env start/stop (`main.py:1350-1358`), 10 s ticks (`live_env.py:29, 138-149`), storage cap stops env (`:73-95`), tick failures logged, loop survives (V2). Due monitors/collections coalesce (`worker.py:309-312`, `evidence_monitoring.py:233-275`). Gap: **no staleness threshold or alert** on `last_tick_at`/health — a dead env is only visible by reading the health field. Live env is synthetic demo data, labelled `synthetic_demo_event` (`live_env.py:118`) — honest, not real traffic. |
| 7 | Incident investigation | VERIFIED (except OWNED NF2) | L1 machine `ALLOWED_INCIDENT_TRANSITIONS` (`main.py:65`) enforced in resolve + status (409 naming allowed next states; 409 if unchanged); evidence attach 404/422; recovery decision requires an existing `RecoverySelection` (`:2098`). Live-verified in r2. OWNED: all incident routes `require_user`-only (NF2). Minor: no incident delete route, no assignment/escalation fields. |
| 8 | Software release management | VERIFIED; Docker UNTESTABLE-HERE | Releases/rebuilds/approve/reject (`main.py:1552, 2320-2361`); L2 version validation → 422; approve/reject owner-only, 409 unless SUCCEEDED. `SoftwareReleases.tsx:51` honestly reports "unsupported — nothing is faked as succeeded". Real rebuild needs Docker + syft/grype (absent here); Docker-absent path returns `unsupported` (`rebuild.py:120-131`). Mac-side Docker qualification owed. |
| 9 | Vulnerability remediation | VERIFIED | List + `reviewed` filter (`main.py:1257`); mark reviewed — one review per finding, re-review replaces (`:1292`); link-to-incident creates a real `Incident` with `finding_id` (`:1322`); rescan/re-derive/flag-stale (L3-scoped, `:1172`); L9 CVSS severity; B6 stale visibility. Gap (minor): no bulk-review, no ticket/assignment workflow, no auto re-derive on new advisories. PYSEC-2023-74 honestly stays `unknown` (live OSV carries no severity). |
| 10 | Recovery execution | VERIFIED (model/lab only); GAP (no real restore) | Selection create validates the alternative exists (`main.py:2203/2232`); approve owner-only, 409 if already approved (`:2298`); lab verify recomputes without executing (`:1583`). **No endpoint executes an actual restore** — approval selects a modelled plan; engine/lab are local model exercises. UI states the workbench "does not apply [controls] to AWS" (`Assessments.tsx:35`). By design — flagged so no one claims live restores work. |
| 11 | Assessment comparison | VERIFIED (partial); GAP OWNED (NF1) | `?stale=true` (`main.py:1689`), stale summary keys (`service.py:473-499`), banner/filter/Reassess (`Assessments.tsx:30-35`); reassess queues a fresh analysis job with `reassessment_of`, history preserved. Evidence-review comparison freezes snapshot + contract version and compares (`main.py:2397`, export `:2458`). OWNED NF1: scan completion only flags; pre-flagged analysis + later refresh → 0 jobs, 0 audit rows. Minor: no side-by-side analysis diff view or dedicated compare endpoint. |
| 12 | Evidence exports | VERIFIED | JSON exports with `Content-Disposition: attachment`: analysis (`:2377`), evidence-review (`:2458`), strategy certificate (`:2485`), verification bundle (`:2497`), certificate verify (`:2515`), policy recheck (`:2542`), lab-run export with `independent_check` (`:1573`), audit list (`:2572`). R2 replay: live bundle sha256 matched independently; 7 tamper variants rejected; hand re-derivation matched. Gap (minor): JSON only — no PDF/CSV; no exports for jobs, incidents, vulnerabilities, or audit lists; no per-bundle size cap (only global 25 MB request cap). |
| 13 | Workspace permissions | VERIFIED (structure); GAP OWNED (NF2) | `require_user` / `require_owner` (`auth.py:100, 109`); owner-only: team mgmt, delete data source, collection roots, pg-destination approve/revoke/audit, telemetry repair, requalify, recovery-selection approve, release approve/reject, lab-manifest approve. B4 postgres-kind gates fixed. OWNED NF2: collaborator can rewrite/delete contracts, resolve incidents, create containment policies, cancel jobs, start/stop live env (`main.py:1470, 1505, 2015, 2035, 2148, 1652, 1355, 1359`). Broader gate extension = decision (a). |
| 14 | Backup and restoration | VERIFIED (CLI-only) | `scripts/workspace_backup.py` — `backup()` (`:63`, SQLite online backup incl. WAL, manifest with sha256 + `migration_revision`, 0600 perms) and `restore()` (`:91`, format/file-set/checksum/revision checks, clears sessions, cancels queued/running jobs, pauses monitors, writes `restore-report.json`). Gap: **no HTTP route and no UI control** — operator CLI only, SQLite only (Postgres via native tools). No scheduled/automatic backup. Downgrade limits verified in code (0014→0013 loses allowlist approvals; 0013→0012 drops review/selection tables, `contained`→`investigating` irreversible; 0011 does not backfill pre-revision secret-bearing targets). L10: 0012 migration read as now archiving both `incidents` and `containment_policies` — OWNED/unqualified (see §4(g)). Small open check: `test_workspace_backup.py` 0014 pin status not re-checked in this audit. |
| 15 | Error handling and restart persistence | VERIFIED | `ErrorBanner` (`components.tsx:24`), per-page error state, 422 without echoing passwords (`main.py:~305`), 25 MB cap → 413, unknown API path → 404, consistent 401/403/404/409/429, job errors persisted + shown. Lifespan migrates + resumes (`main.py:263-272`); all state DB-durable; worker `claim()` fails expired-lease jobs + orphan-scan reaper (`worker.py:202-260`). R2: restart persistence byte-identical (9 edges before/after). Gap (minor): interrupted jobs never auto-retried (§4); `Worker.stop()` joins only 3 s (`worker.py:157-160`); fate of a `multiprocessing` analysis subprocess mid-stop not verified in this read; non-fatal worker-heartbeat DB-locked warning noted in r2 gates (test passed). |

**Dead buttons / placeholders / fake data — none found.** `grep "onClick={() => {}}"`
and `grep "() => {}"` return nothing in `frontend/src/*.tsx`; no TODO/FIXME in
`frontend/src/*.tsx`, `main.py`, `worker.py`. No seeded demo rows in the app; Step 4/5
harness seed data lives only under `dev/acceptance/step4-work/` and `step5-work/`
(throwaway test DBs); `demo-inventory*.json` are explicit user-imported fixtures.

**New genuine defects found by this audit (not fix-round-owned):**
1. No retry mechanism (§4) — every job kind lacks retry; manual re-submission only.
   Low severity (workaround exists).
2. No live-env staleness alert (§6) — a dead tick loop surfaces nowhere in the UI. Low.
3. No real restore execution (§10) — by design, model/lab only; flagged so no one
   claims live restores work.
4. Palette coverage (§1) and export coverage (§12) partial — minor.
5. (Resolved by coordinator — see §5 table, area 5: create-time allowlist check
   confirmed present, not a defect.)

**OWNED / already-known (not re-fixed here):** NF1 (§11), NF2 (§7, §13), inventory
DELETE 500 (`main.py:540-556` guard checks contracts/analyses/evidence/jobs but NOT
`collection_runs`; `database.py:315` FK is `NO ACTION` — still present in this tree),
L10 (appears fixed in dev migration, unqualified), postgres-only owner gate
(decision (a)).

---

## 7. §7 end-to-end workflow evidence — Connect → … → Export

Delegated trace (static code trace + round-2 live citations). **Live demo QUEUED, not
run** — the tree was actively being edited during this track (0012 migration
06:37:11 UTC, NF test files 06:37:35–06:37:54 UTC, migration-chain/alembic/NF-verify
processes running); copying mid-edit would snapshot a half-written migration. The
exact commands for the run once the fix round pauses are recorded below.

| # | Stage | Real code path | Live-verified in round 2, or trace-only |
|---|---|---|---|
| 1 | Connect | `POST /api/data-sources` `main.py:604` → `service.py:136` → allowlist `destinations.validate_source_dsn` (`:139-147`, 422 + 0 rows + denial audit if unlisted); test `main.py:782` → `service.py:285`; sync `main.py:794` | **Live.** Allowlist browser acceptance: approve → create → test 200 → sync 202 → job succeeded → 1 resource + 2 `use` audit rows. Gates B4 22/22. |
| 2 | Discover | Worker `collection` `worker.py:377` → `run_collection` `service.py:554` → adapters `discover()` → `_promote_inventory` `:364` → `write_relationships` `:428, 713` | **Live.** xdomain-r2: Twin edges exactly equal stored DB rows, CONTAINS all directory→file; lab 19/19. Honest fixtures: `demo-inventory.json` (8 resources), `demo-inventory-safe.json` (9 resources). |
| 3 | Scan | `POST /api/sbom-scans` `main.py:904` (B4-gated `:806` when postgres-linked) → worker `worker.py:391` → `service.py:1188` → `sbom.py:305` (CycloneDX; syft/grype `:790`) → `osv_query` `:665` → persist + edges + `flag_analyses_for_scan` `:1423` | **Live.** osv-r2: positive 10 findings exact incl. GHSA-9hjg-9r4m-mvj7, negative absent, S1 repeat-scan identical, severities real (L9; one honest `unknown` PYSEC-2023-74). Suite 5,584/12/0. |
| 4 | Correlate | `relationships.py: write_relationships` `:318` (one-way invalidation, evidence refresh), `impact_for` `:604` (stale reported at default); `GET /api/impact` `main.py:1748`, `GET /api/relationships` `:1719` | **Live.** xdomain-r2: B5/B6/B8 via requalify (80 edges invalidated, 0 resurrected; rescan owns 76/76 active edges); gates B5 20/20, B7 18/18. |
| 5 | Investigate | `GET /api/vulnerabilities` `:1257`, review `:1292`, link-to-incident `:1322`, `GET /api/components` `:991`, Twin `:1763`, `?stale=true` `:1689`, incidents `:1986-2098` (L1 machine) | **Live.** xdomain-r2: L1 enforced (illegal transitions 409/422), evidence attach + recovery-decision gating + audit rows; all 5 Step 3 pages' actions persist; a11y-r2 0 defects. |
| 6 | Assess | `POST /api/jobs/analyze` `main.py:1602` → worker `_analyze` `worker.py:264` → `engine/analysis.py:701` → `Analysis` row + `write_analysis_edges` `worker.py:111` | **Live.** xdomain invalidation flags the dependent analysis; `?stale=true` lists exactly it; L8 hardening rows produced live (2 rows). Caveat (design, not hidden): engine reads snapshot payloads, not edges (OQ1 default). |
| 7 | Remediate | `POST /api/jobs/harden` `main.py:1623` → `engine/hardening.py:108` → `persist_hardening_recommendations` `worker.py:73`; containment `POST /api/containment-policies` `:2147`; rebuild `POST /api/lab/releases/{version}/rebuild` `:2330` → `lab/rebuild.py:99` (L2 validation `:52`); approve `:2344` / reject `:2359` (409 unless SUCCEEDED) | **Live, except Docker.** xdomain-r2: release lifecycle with honest Docker block (rebuild `unsupported`/`vm_blocked`, no artifact/scan/approval), approve/reject 409s correct; L8 live (2 real rows, costs {4.0, 3.0}). Docker rebuild execution unqualified in this VM — Mac-only. |
| 8 | Reassess | `POST /api/analyses/{id}/reassess` `main.py:1855` → `analysis` job with `reassessment_of`; refresh `_refresh_advisories_for_known_components` `service.py:785` → `_propagate_refreshed_findings` `:843` (B7: one job per analysis, 50-cap, audit `:954`) → `queue_reassessment` `:1006` → worker `reassessment` `worker.py:415` | **Live on the refresh path; KNOWN GAP on the scan-completion path (NF1, fix-round-owned).** Gates B7 18/18: 76 advisories → exactly 1 reassessment + 1 analysis job; xdomain dedup at 88-advisory scale: exactly 1 job. |
| 9 | Recover | `POST /api/recovery-selections` `main.py:2232` (alternative must exist on its source) → approve `:2298` owner-only, independent of solver; `engine/recoverability.py:576`; incident recovery-decision `:2098` (requires an existing `RecoverySelection`) | **Live.** Evidence-replay-r2: live lab bundle verified, 7 tamper variants rejected, hand re-derivation matches both runs; postgres-recovery-r2: mandatory `data_deletion` gate PASSES; xdomain recovery-decision gating + audit rows PASS. Unresolved by design: `.cjs` corrupt-profile vs workflow-gate (decision (b)). |
| 10 | Validate | `POST /api/lab/verify` `main.py:1583` → `lab/checker.py:381`; `POST /api/admin/sbom-scans/requalify` `main.py:1847` (owner-only) → `service.py:1502` → `invalidate_edges_by_evidence` `relationships.py:517`; certificate verify `:2515`, bundle `:2497`, recheck `:2542` | **Live.** Evidence-replay-r2 complete; osv-r2 requalification reset 3 scans, invalidated 16 edges; gates 262/1/0. Note L11(d): invalid bundles return HTTP 200 with `status:"invalid"` in the body — clients must branch on the body's `status`. |
| 11 | Export | `GET /api/analyses/{record_id}/export` `main.py:2377` (full analysis JSON + `report_sha256`, attachment), certificate bundle `:2497`, lab-run export `:1573`, evidence-review export `:2458`, audit `GET /api/audit` `:2572` | **Live.** Evidence-replay-r2: export 24,781 bytes, top-level sha256 independently recomputed MATCH. |

**Genuine defects — none new.** The trace found no new defect (static trace only;
"nothing new visible" is not a live clean bill). Re-confirmed by code read, all
fix-round-owned: (1) inventory DELETE 500 — `delete_inventory` (`main.py:540-555`)
guards contracts/analyses/evidence-reviews/submissions/queued jobs but NOT
`collection_runs` (`database.py:315`, FK `NO ACTION`); every sync-produced inventory
DELETEs 500 before derived-edge cleanup (3 edges left as active orphans), while an
imported unreferenced inventory DELETEs 204. The fix-round test for it
(`test_nf2_nf5_delete_inventory.py`) was being edited during this track — do not
re-verify until that lands. (2) NF1 silent B7 skip — `queue_reassessment`
(`service.py:1006`) has exactly one caller, `_propagate` (`:940`);
`flag_analyses_for_scan` (`:967`) only flags. (3) NF2 — `PUT/DELETE /api/contracts/{id}`
(`main.py:1469, 1504`), incident resolve (`:2014`) and status (`:2034`) all
`require_user`, not `require_owner`.

**Queued live-demo commands (exact — run once the fix round pauses):**
```bash
ss -tln | grep -E '8091|8045'            # confirm 8091 free, note 8045 occupant
D=/var/tmp/appwork-e2e-2026-12-01
mkdir -p $D && chmod 0755 $D
rsync -a --exclude node_modules --exclude dist --exclude .venv \
  --exclude __pycache__ --exclude runtime --exclude '.tmp-test*' \
  ~/workspace/eri_data_collection/dev/ $D/dev/
export TMPDIR=$D CSX_DATA_DIR=$D/data PYTHONPATH=/home/hatch/.local/lib/python3.12/site-packages
cd $D/dev && python3 -m alembic upgrade head   # fresh SQLite DB, head 0014
python3 -m uvicorn backend.app.main:app --host 127.0.0.1 --port 8091 &   # scratch port only
# then, via curl with an owner session: POST /api/auth/setup; POST /api/inventories/import
# (demo-inventory.json); POST /api/data-sources (local_directory, repo-rooted temp dir);
# POST /api/data-sources/{id}/sync + drain worker; POST /api/sbom-scans (same dir);
# GET /api/impact?entity_type=ADVISORY…; POST /api/contracts; POST /api/jobs/analyze;
# POST /api/jobs/harden; POST /api/analyses/{id}/reassess; POST /api/recovery-selections
# + approve; POST /api/lab/verify; GET /api/analyses/{id}/export. Stop after one cycle.
# Kill server; never touch ~/workspace/eri_data_collection/dev, shared Postgres, or dev/runtime.
```
Rules for that run (already briefed to the worker): isolated copy only, own SQLite DB
+ TMPDIR + scratch port, never the shared Postgres test DB, never `dev/runtime`,
honest data only (demo-inventory imports, app's own lab paths), no fabricated
findings, no weakening of security policy; a step honestly returning
`unsupported`/`vm_blocked` (e.g. Docker rebuild) is recorded as the honest outcome.

**What remains unproven:** the single continuous end-to-end run itself; Docker paths
(Mac-only); live Postgres discovery inside the §7 chain (allowlist discovery was
browser-verified standalone, not as a chain step; T1 upsert live-Postgres
qualification is Mac-owed); Mac paths (`.cjs` browser qualification, live OSV
re-scan, VoiceOver/axe-core, full suites, three demo inventories + 2.0 dashboard run).

---

## 8. Delivery prep — startup instructions delta + remaining limitations

Startup instructions are `dev/HANDOVER.md` §7 (VM replica) and §8 (Mac integration
procedure) — this track changes neither. Deltas since the handover worth stating
plainly for whoever starts the app next:

- **Migration head is now 0014** (allowlist). Fresh install: migrate empty DB to head
  0014; chain verified fresh-install + 0013→0014 + 0014→0013 + re-upgrade +
  `alembic check` clean (allowlist worker; see `dev/acceptance/allowlist-implementation.md`).
- **Postgres allowlist is default-deny and starts EMPTY.** After integration the owner
  must explicitly approve each postgres destination (Settings → Pg Destinations, or
  `POST /api/pg-destinations`, owner-only) — including the lab destination
  `127.0.0.1/payments` if it is to be used as a source. No approval may be pre-seeded
  from the VM. A source whose destination was never allowlisted is flagged
  `destination_revoked` and refused on its next test/sync/connect until approved.
- **Postgres auth:** cluster 16 main online :5432; TCP requires scram-sha-256 (lab
  tests set their own throwaway password). The `postgres` role password flaked once
  mid-run for an undetermined reason — verify auth immediately before any Mac-side run.
- **Full backend suite arrangement (established, do not improvise):**
  `mkdir -p /var/tmp/qual-suite && chmod 0755 /var/tmp/qual-suite`, then
  `PYTHONPATH=/home/hatch/.local/lib/python3.12/site-packages TMPDIR=/var/tmp/qual-suite
  python3 -m pytest backend/tests/ -p no:cacheprovider -q`. `/tmp` is a 512 MB tmpfs
  and must NOT be used for the suite. This track ran no suite.
- **Do not port anything to the Mac on this track's work.** No candidate is accepted
  here; the round-2 independent review recommends REJECT; the Mac integration
  procedure (`HANDOVER.md` §8) applies only after an independent verdict accepts a
  candidate — including the §8.0 backup-first steps, the per-file merge (never
  wholesale copy), and the 0008 handling in §2 above.

**Remaining limitations (restated, unchanged in substance by this track):**
No PASS/ACCEPT for this candidate; Docker absent in this VM (all Docker-dependent
functionality explicitly unqualified); `demo-inventory-safe-complete.json` still
absent from dev/; decisions (a)–(c) owed; real screen reader / real mobile-device
touch / axe-core sweep not verifiable here; live cloud-provider behaviour is not
evidenced here; pre-0011 `sbom_scans` rows with secret-bearing targets are not
backfilled; 0012→0011 downgrade operator-data risk (L10, fix in progress, see
§4(g)); engine reads snapshot payloads (OQ1 default); invalid bundles return HTTP
200 with `status:"invalid"` in the body (clients must branch on `status`).

---

## 9. End-of-track integrity re-check

- `qual-r4/` re-verified at the end of this track (after this report was written):
  **273/273 manifest files match, 0 missing, 0 mismatched**
  (`qual-r4-work/verify_manifest.py`: `manifest rows: 273, checked: 273 missing: 0
  mismatched: 0, total_size: 9077268`; the 6,011 "extra files on disk" are
  `__pycache__`/`.venv` artifacts, as at the start of the track). Same result as the
  start-of-track check — r4 intact throughout.
- This track wrote exactly one file: this report. No other dev/ file was created,
  edited, moved, or deleted by this track. `qual-r4/`, `qual-final/`,
  `qual-final2/`, `replica/`, and the Mac were never touched.

---

## 10. What is queued for after the fix round lands

1. **§7 single continuous live demo** — exact commands in §7; run once the fix round
   pauses and the tree is quiescent; then record the transcript as evidence (or as a
   defect, if a stage fails honestly).
2. **Re-verify the fix-round-owned items once they land** (NF1, NF2 + same-class
   routes, inventory DELETE 500, L10 containment-policies archive, 0008 renumber +
   schema-merge incl. the 0013-alter case, invalidated-edge restoration path) — by
   independent re-qualification against the newly frozen candidate, not by this
   track asserting them fixed.
3. **Small open checks from the §5 audit:** `test_workspace_backup.py` 0014 pin
   status; `Worker.stop()` 3 s join vs a mid-stop `multiprocessing` analysis
   subprocess (unverified in this read).
4. **Decisions (a)–(c) in §4** — user/design calls; nothing here implements them.
5. **Mac-side acceptance** (`HANDOVER.md` §8.5) — only after an independent verdict
   accepts a candidate.

**Final statement: NOT qualified. No candidate accepted here. The round-2 candidate
was independently recommended REJECT (NF1 + NF2); the fix round's round-2 extras
were still being edited while this track ran; nothing in this report is a verdict.**
