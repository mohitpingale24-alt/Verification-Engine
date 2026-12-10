# Security review — everything landed on codex/cloudsentinel-v4 since the last review (2026-12-07)

**Date:** 2026-12-07 (reviewed evening IST). **Reviewer:** Red Panda (read-only).
**Branch:** `codex/cloudsentinel-v4`. **Head:** `e91ee6d` (per the status
report + register refresh; see the basis note below — the Mac was offline,
so the head was not confirmed by a fresh `git` read). **Base for comparison:**
the last review (`security-review-20261207`, 611 lines, 2 Medium + 11 Low,
covering commits 4efc8f3, 6ebe5c2, 1691755, a635dfe, 5ecc15d).

## Basis — read this first, it changes what this review can claim

**The Mac was offline for the whole of this review** (last seen
2026-12-07T13:16:29Z; both the device and its connection-recovery entry
show offline; a direct read attempt returned `node_offline`). No file was
read fresh from the Mac in this review, and no Mac file was modified. The
files reviewed are the freshest VM copies, each verified byte-identical to
the Mac at a recorded time:

- The P11 mac-frontend copies (`~/workspace/v4-work/p11-page-inventory/mac-frontend/`,
  read from the Mac 2026-12-07 ~18:13–18:25 IST, md5s in §7) — Exposure,
  Identity, Threat Intel, Security Posture (pre-header-fix), Blast Radius,
  Network Topology, Assessments (pre-fix), pagination (pre-fix), App.
- The Assessments fix copies (`p11-assessments-focus/fix/src/`):
  Assessments.tsx 59,837 B and pagination.tsx 5,494 B — **exactly** the
  sizes the Mac's ~19:30 IST listing reported for the landed files, so the
  fix was reviewed from the landed bytes by size (md5 not re-confirmed
  against the Mac).
- The Microsegmentation landing copy
  (`p7-microsegmentation-landing/Microsegmentation.tsx`, 61,143 B,
  md5 `14906dbf…`, identical to the page copy) — exactly the size the Mac's
  ~19:30 IST listing reported for the landed file.
- The Mac's backend files as read 2026-12-07 ~18:37–18:50 IST
  (`p9-operational-lab/mac-current/`: main.py 181,165 B, worker.py,
  database.py, manifests.py, requalification.py, change_detection.py,
  policy_synthesis.py, three tests, migration 0026) and the R2 Mac-backend
  mirror (`p4-extend/r2-obligations-mac/mac-backend/`, the copy applied to
  the Mac and pull-back verified before the re-pin).
- The status report (`STATUS-REPORT-20261207.txt`, 33,334 B, applied to
  the Mac + pull-back verified) and the register refresh
  (`register-refresh/cloudsentinel-v4-implementation.md`, 58,549 B,
  applied to the Mac + pull-back verified).
- The CSX-SRB landing package (`csx-srb-landing/`, hashes verified
  against the landed SHA256SUMS) and the dataset work dir
  (`csx-srb-dataset/`). The CSX-SRB section (§6) was delegated to a review
  agent and integrated below.

**What this review therefore cannot confirm:** the exact current bytes of
the Mac's SecurityPosture.tsx (29,481 B — the +17 B "header fix" landed
after the P11 read; the copy reviewed here is the 29,464 B pre-fix file),
the Mac's test_mac_service_identity.py (326 lines; the newest VM copy is
300 lines), the Mac's p4-r2-r3-design.md, the Mac's SHA256SUMS, and the
head `e91ee6d` itself. Those are flagged UNVERIFIED in §5, not claimed.
MacBook verifies before anything lands — and this review's file-level
claims should be re-checked against the Mac when it returns, starting
with the UNVERIFIED items.

**Method.** Code review only — no test was executed, no script was run,
no live behaviour was observed. Findings are rated Critical / High /
Medium / Low. Every finding names the file, the evidence, and the fix.

**Verdict in one line:** 1 Medium, 12 new Low, 7 carried Low still open,
4 closed (both Mediums and 2 Lows), 2 unverified for lack of a fresh Mac
read. The R2 machinery closes the two Mediums; the new Medium is the
V-2 class applied to the base benchmark run record (it pins nothing
internally); the new Lows are staleness, redaction-consistency, and
fetcher/manifest-hygiene issues, not live bypasses; the P7 pages and the
new routes are tight.

---

## 1. New findings

### S-1 (Low) — The Mac's landed dataset manifest is stale: it predates the SNAP terms review

**Files:** `datasets/` on the Mac (manifest `csx-srb-dataset-v1`,
sha256 `a488dacc50a49e21…`); VM rebuilt manifest
`~/workspace/v4-work/csx-srb-dataset/manifests/dataset-manifest.json`
(sha256 `c11808f0e6a04658a7b57de2f49d4352e9d5a6b9c31a72656230540d8b3839f8`).

The SNAP terms review (Alpha, 2026-12-07, CLOSED, reference-only) rebuilt
the dataset manifest VM-only: same manifest_id `csx-srb-dataset-v1`, new
SHA-256 `c11808f0…`. The Mac still carries the original manifest
(`a488dacc…`, verified by pull-back), and its landed `build_manifest.py`
carries the old SNAP reason. The status report itself discloses this
("the Mac's datasets/ should be refreshed to the current manifest +
build_manifest.py before P11 cites the Mac copies as the dataset
evidence"). The delegated CSX-SRB review (§6, L-7) verified the
difference is exactly one reason string — same 12 artifacts, same
hashes, same verdicts, same manifest_id/version (landed: "terms review
pending"; current: terms review complete 2026-12-07, no explicit
licence, BSD covers the library only). So the staleness is a record
lag, not a data change — but until the refresh lands, the Mac's dataset
evidence is the pre-terms-review record: it does not reflect the SNAP
verdict (reference-only, collection + per-dataset citations required if
ever incorporated, datasets kept local, never committed).

**Fix:** apply the rebuilt manifest (`c11808f0…`) + updated
`build_manifest.py` to the Mac's `datasets/` under a numbered hold after
MacBook verifies the SNAP review (the status report already lists it as
pending). P11 must not cite the Mac's dataset copies as the dataset
evidence until then.

### S-2 — Promoted to M-1 (§6)

The `reference-benchmark.json` self-pinning gap found here (no runner or
dataset hash inside the record) is the fuller finding M-1 in §6, rated
Medium as the V-2 class applied to the base run record. It is listed
there, not twice.

### D-1 (Low, pre-existing, widened by one page) — The snapshot detail endpoint returns the unredacted payload to any signed-in user; the graph redacts, the snapshot doesn't

**File:** `backend/app/main.py:592-598`
(`GET /api/inventories/{record_id}`, `require_user`) → `inventory_view(
record, True)` (`main.py:118-126`: `if detail: result["payload"] =
record.payload` — the full stored payload, no redaction).

The inventory security-graph endpoint deliberately redacts principal
ARNs (the last review treats the graph's redaction as the privacy
layer). The snapshot detail endpoint does not: any signed-in user —
including reviewer and collaborator — receives the full payload,
including every principal's full ARN (account id embedded) and every
resource's full properties. The twin endpoint does the same
(`main.py:2181+`: `"id": p.get("arn")` for principals). This is
pre-existing, not introduced by this landing — App.tsx:419,
Assessments.tsx:135, Contracts.tsx:24/75 and Inventory.tsx already
fetch the full snapshot — and the Microsegmentation page is the newest
consumer (`Microsegmentation.tsx:727`: `/inventories/{id}` for the
stored collector resources). The page itself renders only
network_interface + service rows (via `deriveNetworkEvidence`) and no
principal data, so the page adds no *rendered* leak; the exposure is
that the full payload now sits in the browser's JS memory on one more
page, for any signed-in role.

**Fix:** redact principals in `inventory_view(detail=True)` (the same
redaction the graph applies), or gate the detail view on `require_owner`.
Either change must be checked against the existing consumers (App,
Assessments, Contracts, Inventory, Microsegmentation) — they all fetch
the full payload today, so the fix needs a migration of those callers
or a narrower endpoint, not a silent break. MacBook rules the approach.

---

## 2. P7 pages — checked

### Exposure Management (Mac, 77,106 B) — E-1 CLOSED, E-2 still open, DefensivePreview clean

- **E-1 CLOSED.** The stale "does not cover" paragraph is gone. The
  section (`ExposureManagement.tsx:1094-1095`) now reads: "The
  'assumption' provenance class is unpopulated — no edge in the store
  carries it, and it is never backfilled by guessing. Multi-hop attack
  paths and a blast radius beyond one hop do not exist yet (P3); the
  impact panel on a finding is single-hop only. A finding is a detected
  exposure over stored evidence, not a verified modeled attack path."
  That is accurate against the landed code and no longer contradicts the
  server's `COVERAGE_NOTES` on the same screen.
- **E-2 STILL OPEN.** `window.setInterval(refresh, 5000)` is still at
  line 915 — every open Exposure tab re-projects the full graph every
  5 s. Same fix as before: lengthen the interval, refresh on focus +
  explicit Refresh only, or skip the timer when the projection hash is
  unchanged.
- **DefensivePreview (`:1105-1145`, the +1,776 B) — clean.** Gated on
  `can_manage_team` (fetches `/team/access`; on failure the button is
  hidden — fail-closed). POSTs only server-generated chain edge ids to
  `/v4/inventories/{id}/defensive-counterfactual`. The route
  (`main.py:2077-2094`) is owner-only, snapshot-isolated
  (`begin_projection_read`), runs a read-only computation
  (`counterfactual(graph, remove_edge_ids=…, add_edges=[])` — no writes),
  and caps the response at `MAX_RESPONSE_BYTES`. The schema
  (`DefensiveCounterfactual`: `remove_edge_ids: list[str]`, 1–50 items,
  each 1–36 chars) and the module (`counterfactuals.py:47-48,151-193`)
  cap the delta at 500 edges, reject non-string/empty ids, and reject
  any removed id not stored in *this* graph (foreign ids → 422, not
  silent application). The page renders counts only, labelled "Modeled
  findings across this inventory" — modelled data is not presented as
  observed.

### Identity Security (Mac, 41,566 B) — Services tab clean

The Mac diff (+1,112 B) is `serviceIdentityEvidence` (`:326-342`): it
filters SERVICE_IDENTITY nodes and COLLECTED_FROM edges whose
`provenance.evidence_kind === 'collection_run'`, and renders each
service with its source label + freshness, or "Evidence unavailable".
No new endpoint — the tab renders only what the security-graph endpoint
already returns to any signed-in user. The header comment's old claim
("No SERVICE_IDENTITY nodes") is corrected in the Mac copy. No leak,
no invented data.

### Threat Intelligence (Mac, 46,207 B) — diffs clean, counting more honest

The Mac diff (+165 B) is three changes, all in the fail-closed
direction: (a) the stale/unknown counting now counts a block as stale
even when its status is unknown, and adds a "Membership unknown" KEV
label for evidence that is neither true nor false (previously "Not in
the catalog" — a false negative); (b) request counters
(`enrichmentRequest`, `graphRequest`) reject stale responses, so a slow
earlier fetch cannot overwrite a newer one. The page's endpoints are
unchanged (status / enrichment / graph / inventories; refresh POST
owner-only — see §3). No new surface.

### Microsegmentation (landed, 61,143 B) — clean

- Fetches only the security-graph, the inventory snapshot, `/team/access`
  and `/inventories?limit=50`. No mutation anywhere: zones, ALLOWS
  declarations and rules are client-side drafts (D7); nothing applies a
  rule, writes a firewall rule, edits a contract, or reconfigures a
  system — the header comment states this explicitly.
- The honest limits are enforced in code, not just documented: a deny
  rule with no edge is refused as vacuous; a rule naming an unstored
  edge is refused; absence of ALLOWS is unknown, never deny (D3); an
  unzoned listener is shown with its reason, never assigned by guess.
- The App wiring (landing App.tsx vs the P11 copy) is exactly 4 hunks:
  the `Layers` icon, the import, the nav entry, and the route render
  with `readOnly={user?.role === 'reviewer'}`. The Mac's current App.tsx
  is byte-identical to the landing patch (md5 `adef9162…` per the
  status report).
- One pre-existing surface the page widens: it fetches the full snapshot
  (see D-1). The page renders only network_interface + service rows;
  no principal data is rendered.
- D8 stays open (the `mac_listeners` read mechanism is the collection
  process's own listeners only) — a coverage limit, not a security
  defect; the page builds against the collector as it exists and says so.

### Assessments fix (landed) — clean, with a documented freshness tradeoff

The diff (pre-fix → fixed) is exactly the designed fix, two files:
`pagination.tsx` gains `listRef` + "skip the tick while focus is
inside the list" (`:32-34, :55-65`) and returns `listRef`;
`Assessments.tsx:58` wraps the list + PageControls in
`<div ref={page.listRef}>`. Nothing else changed. The fix introduces a
deliberate tradeoff, stated in the code comment: while focus is inside
the list the poll pauses, so the list can go stale under the user's
fingers (a newly-stale assessment won't show until focus leaves or the
user hits Refresh list). That is a freshness tradeoff for keyboard
reachability, not a security defect — the operator can always refresh —
and it is recorded here so the next reviewer does not re-open it as a
finding.

### Blast Radius / Network Topology — verification transfers by byte-identity

- BlastRadius.tsx: Mac copy md5 `3cea792e…` = VM deliverable
  `3cea792e…`. NetworkTopology.tsx: Mac copy `d0dd4b53…` = VM verified
  copy `d0dd4b53…`. Both fetch only the standard graph + single-hop
  impact endpoints. Their Addendum 350/352/353 verifications transfer.
- SecurityPosture.tsx: the inventory's byte-identity claim is now stale
  — the Mac's file changed after the P11 read (29,464 → 29,481 B, the
  "header fix" per the status report). The copy reviewed here is the
  29,464 B pre-fix file; the +17 B change is UNVERIFIED by content
  (Mac offline). It is described as a header fix and is 17 bytes; the
  next review should diff it when the Mac returns.

---

## 3. New routes since the last review — checked

`main.py` is 3,132 lines / 181,165 B (was 3,012), 124 routes. New since
the last review:

- **P5 policy synthesis** (`main.py:1821-1869`): `POST
  /api/v4/policy-synthesis/proposals` (202, `require_user`) validates
  the inventory exists and every contract is on that inventory, then
  queues a job — the synthesis runs async, not synchronously. There is
  no apply endpoint: a proposal is a draft, never an installed policy.
  `GET /proposals/{record_id}` reads one. `POST
  /api/v4/policy-synthesis/preview` is synchronous Z3 with the deadline
  clamped to `PREVIEW_DEADLINE_SECONDS` (10 s; the body's
  `deadline_seconds` is capped at 0.1–10 s and min'd with the constant),
  and every candidate is labelled `not re-verified`. The preview body's
  graph/findings/plan_sets/controls carry no Pydantic size caps — but
  the app's `security` middleware (`main.py:338-360`) rejects any
  POST/PUT/PATCH body over 25 MB with 413, the module caps the graph at
  2,000 nodes / 4,000 edges / 500 findings, and the deadline caps the
  solver. Three layers; verified clean, not a finding.
- **Defensive counterfactual** — §2, clean.
- **P8 requalification reads** (`GET /api/v4/requalification/history/{result_id}`,
  `GET /api/v4/requalification/runs`, `main.py:2140-2164`): read-only,
  cursor-bounded (`limit` 1–100). Clean.
- **Threat-intel router** (`app/threat_intel/routes.py`): status /
  by-CVE / by-advisory are `require_user`; CVE ids are normalized by
  regex (422 on malformed), technique ids validated by regex (422),
  advisory lookup is by exact equality with aliases resolved through
  `normalize_cve_id` (unknown → "unknown" blocks, not an error leak).
  Refresh (`POST /api/v4/threat-intel/refresh`, 202) is owner-only,
  double-enforced (`require_user` on the dependency, `require_owner`
  inside), sources whitelisted, CVE ids capped at `MAX_CVES = 20`,
  queue cap 50, single active refresh (409 otherwise), audited. The NVD
  key comes from `CSX_NVD_API_KEY` only and is never hardcoded
  (`refresh.py:72-74`); rate limits are 5/30 s unauthenticated,
  50/30 s keyed. Clean.
- **Formal Verification router** (`app/formal_verification.py`,
  prefix `/api/v4/formal`, all `require_user`): `GET /models` lists the
  75 bundled reference models (cached); `GET /models/{id}/check?steps=`
  (0–32) runs the explicit checker + Z3 bounded check with a 4 s
  deadline behind a non-blocking single-slot lock (429 if busy);
  `model_id` matches bundled models only (404 otherwise) — no arbitrary
  model input. `POST /models/{id}/replay` replays a caller-supplied
  counterexample (`states: list[int]`, 1–4,096 items); the replay
  functions validate strictly (type, bounds, goal exclusion, edge
  checks). Clean. One mild surface: a single user can hold the FV
  check slot for up to 4 s; concurrent users get 429, not a hang.
- **Other new routes** (`POST /api/admin/sbom-scans/requalify`, owner-only;
  `POST /api/analyses/{id}/reassess`, 202): same job-queue pattern as
  the existing routes. Clean.

**Middleware, verified clean:** the `security` middleware
(`main.py:338-360`) caps POST/PUT/PATCH bodies at 25 MB (413), sets
`nosniff` / `same-origin` referrer / `X-Frame-Options: DENY` / a
`default-src 'self'` CSP with `frame-ancestors 'none'`, and `no-store`
on `/api/`. The validation-error handler returns only `loc`/`msg`/`type`
— it does not echo passwords or request contents in 422 diagnostics.

---

## 4. Re-pin verification

The app pin re-pin is done: `validate_graph`'s docstring now says
"(schema 7)" at `policy_synthesis.py:201` (confirmed by a fresh Mac
read 2026-12-07 ~19:26 IST, before the Mac went offline; the file is
otherwise unchanged at 75,316 B / 1,620 lines). The register records the
new pin in full (`c7c727d1b5dcfd220199625f3934432ceca456b9d2b6466fe8a0e3e11b347c57`,
state reviewed, old pin gone) and the R2 obligations module references
it (`refinement_obligations.py:8`). One verification gap: **no full
backend suite has run since the re-pin** — the status report lists the
post-re-pin full suite as blocked until Mohit returns (he runs the
commands). The last full suite is 6,305 passed / 0 failed / 34 skipped
at Hold 10, before the re-pin. The re-pin is a one-character docstring
change inside the pinned AST dump, and the doc-fixes delivery verified
the recompute + pull-back — but the suite is the check that the pin
test passes against the new recorded value, and it has not run yet.
Observation, not a finding.

---

## 5. Previous findings — status

| Finding | Last review | Now | Evidence |
|---|---|---|---|
| V-1 (Medium) fingerprint doesn't cover the engine / R1 fix | Open | **CLOSED** (pending MacBook verification of the landing) | `EXTENDED_SEMANTICS` in the Mac mirror's `refinement_scope.py:89-130` now pins `app/engine/analysis.py` incl. `Model._plan_backup` (`:91`), `app/engine/hardening.py`, and `app/engine/recoverability.py` incl. `_minimum_cost_killing_set` (`:128`) — the R1 fix's function. Extended pin REVIEWED `a951bc8f…` (`:168`). The original 5-file table is untouched (`a8e60c15…`). The register records "R2 machinery landed (b419435); R2 obligations checker applied, Hold 9, committed in e91ee6d". |
| V-2 (Medium) 42-case record pins nothing | Open | **CLOSED** (pending MacBook verification) | The rebased `property-crosscheck.manifest.json` now lists `backend/validation/external_recovery_model.py` (`9c8d8e40…`) among its dependencies, plus the checker + validator hashes. Note: the pinning lives in the manifest JSON, which the checker enforces — the Mac's SHA256SUMS itself was not re-read (Mac offline; the VM copy still lacks the entry). The manifest's `app_fingerprint` is null (rebased before the re-pin); the app pin is covered separately by the pin test. |
| V-3 (Low) manifest checker doc-only | Open | **CLOSED** (pending MacBook verification) | The checker exists in the Mac mirror (`validation/qualification_manifest.py: check_manifest`) and is wired into a test (`tests/test_v4_app_refinement_pin.py: test_app_pin_and_qualification_manifest_detect_changed_synthesis` — it asserts a changed synthesis trips the manifest). |
| E-1 (Low) Exposure stale coverage paragraph | Open | **CLOSED** | §2 — the paragraph is gone, replaced by accurate text. |
| E-2 (Low) Exposure 5 s re-projection | Open | **Still open** | `ExposureManagement.tsx:915`, unchanged. |
| A-1 (Low) `Principal.arn` accepts empty path segments | Open | **Still open** | `schemas.py:105-115` in the newest Mac mirror still uses `[\w+=,.@/-]+` — `user//`, `role/x/` still pass. Cosmetic (a stored `user//` is inert); tighten next time the validator is touched. |
| C-1 (Low) no global deadline on the N+1 launchctl loop | Open | **Still open** | `adapters.py:1044` still discloses it ("no global deadline is imposed by _run"); the per-label loop (`:1055-1057`) still has per-call `timeout=5` only. Worst case 512 × 5 s ≈ 43 min for one collection job, heartbeat renewing the lease. |
| C-2 (Low) interface name has no length cap | Open | **Still open** | `mac_interfaces.py:9,18-27` — `_INTERFACE` still `([A-Za-z0-9]+)` with no length check on `name`. Blast radius unchanged (the 2048-char `Resource.id` cap bounds it; a longer name fails the whole collection fail-closed). |
| C-3 (Low) vacuous token assertion | Open | **UNVERIFIED** (partial progress in the VM copy) | The newest VM copy (300 lines; the Mac's file is 326) now has a parseable fixture line (`EXAMPLE_INSTALLATION_TOKEN=<redacted>`, `:37`), so the `EXAMPLE_INSTALLATION_TOKEN not in str(seen)` assertion (`:107`) finally has power — but the `SECRET-TOKEN-123` assertion (`:106`) is now vacuous the other way (that string no longer appears in the fixture), so no test drops a real token *value*. The Mac's 326-line file was not re-read (Mac offline). The register itself records the vacuity (`register:192`). |
| V-4 (Low) validation tests can't be collected by the repo's pytest config | Open | **Still open** | `test_recovery_properties.py:5` still imports `recovery_properties` top-level with no `sys.path` adjustment; `test_extended_recovery_models.py:30` still inserts the VM-only `../resume-243bd37/next-increments/formal` path. |
| V-5 (Low) uncaught ValueError in the 33-case validator's symbolic loop | Open | **Still open** | `validate_extended_recovery_models.py:74` — `bounded_failure_check(...)` in the symbolic loop is still called unguarded. Latent crash instead of a reported mismatch on a future case with an unreachable dangling transition. |
| V-6 (Low, observation) overlapping goal/failure labels silently resolved | Open | **Still open** | `recovery_properties.py` — no `goal ∩ failure = ∅` enforcement found; case X1 still pins the silent resolution. |
| V-7 (Low) design doc stale vs the Mac tree | Open | **UNVERIFIED** | The VM doc (`p4-extend/p4-r2-r3-design.md:245`) still says "R1 (solver timeout). The unbounded `_minimum_cost_killing_set`…" — but the Mac's copy was not re-read (Mac offline), and the R2/doc-fixes deliveries may have updated it. Do not claim it stale or fixed without a Mac read. |
| Session-expiry message never shown (FV/Auth first checks, runbook gap 7) | Open (found after the last review) | **Still open on the Mac** | The fix exists VM-only (`p11-session-expiry-fix/`, 2 files, 5 lines: `Auth.tsx` `notice` prop + the `refresh` overwrite fix) and is wired-verified in the VM; NOT landed — MacBook verifies before it lands. |

**Counts:** this review closes 4 (V-1, V-2, V-3, E-1), carries 7 Lows
still open (E-2, A-1, C-1, C-2, V-4, V-5, V-6), adds 1 new Medium
(M-1, §6) and 12 new Lows (S-1, D-1 in §1; L-1–L-6, L-8–L-11 in §6),
and leaves 2 unverified (C-3, V-7) plus the SecurityPosture header fix
by content.

---

## 6. CSX-SRB scripts + dataset — delegated review

**Reviewer:** subagent for Red Panda. **Basis:** VM landing/work copies
only — the Mac is offline, so nothing was read fresh from the Mac and
nothing was executed (code review only). All hashes below were verified
with `sha256sum`.

**Files reviewed:** `csx-srb-landing/` (CSX-SRB.md, SHA256SUMS,
reference-benchmark.json, runbook.md, scripts/benchmark_csx_srb.py);
`csx-srb-benchmark-landing/` (csx_srb_benchmark.py,
csx_srb_manifest.py, test_csx_srb_manifest.py, gitignore);
`csx-srb-benchmark/` (note, manifest-scheme, provenance-versioning,
reference-models, verify-run-1-manifest/results, gitignore-and-evidence);
`csx-srb-dataset/` (acquire.py, acquire_records.py, acquire_zoo.py,
build_manifest.py, adapters ×7, manifests/, dataset-register.md,
snap-terms-review.md, refetch-check-20261207.md,
refetch-reproducibility.md, epss-all-recommendation.md,
p11-verification-pack/, notes/acquisition-log.md);
`csx-srb-dataset-landing/` (the landed package — diffed against the
work dir); the P6 fetchers/validators the scripts reuse
(`p6-threat-intel/threat_intel/core.py`, `kev.py`, `attack.py`,
`cve_records.py`, `fetch_epss.py`).

**Verdict for this section:** 1 Medium, 10 Low. The manifest machinery
is sound and the V-2 gap is closed in the extended runner's manifests,
but the *base* run record still pins nothing internally; the shared
fetcher follows redirects without restriction (the EPSS 301 is followed
silently, live); and the dataset manifest pins the raw bytes but not
the normalized outputs or the adapters that produce them.

### M-1 (Medium) — The base run record pins nothing internally; a changed implementation silently produces a new record

**Files:** `csx-srb-landing/reference-benchmark.json`;
`csx-srb-landing/SHA256SUMS` (3 entries).

`reference-benchmark.json` contains timings, counts, and environment
(python 3.12.10, Darwin arm64, z3 5.1.0) — but no `runner_sha256`, no
implementation hashes, no input hashes. It names nothing about what
code produced it. The landing SHA256SUMS pins three files externally
(runner `14c2553a…`, doc `7bb3d828…`, results `d88aa83e…` — all three
verified OK), but no `backend/validation/` or `backend/app/` file. The
base runner *executes* `backend.app.exposure.correlate_exposure`,
`backend.validation.recovery_properties` (both checkers), and the two
reference drivers plus their two models (`benchmark_csx_srb.py:15-16,
36-37`). If any of those changes, the runner hash stays `14c2553a…`,
the results change, SHA256SUMS is re-recorded, and nothing in the
record signals it. This is the V-2 class from the last review ("the
42-case record pins nothing at all"), narrowed to the base run: the
42-case driver's output still has no self-pin
(`csx-srb-benchmark/reference-models.md:61` says so explicitly), and
the base runner does not add one.

The extended runner already implements the fix pattern: its run
manifest pins the runner, the base runner, six implementation modules,
the four reference driver/model files (including
`external_recovery_model.py` — V-2 closed for its runs), and the
reference-driver output hashes (`csx_srb_benchmark.py`,
`implementation` + `inputs` + `reference_outputs`). The base run is the
accepted definition and the cited evidence (the Mac run output
`csx-srb-results.json` is pinned as `093ce9bf…` per the runbook — that
file is on the Mac, not in the reviewed set, so the hash could not be
verified from the VM; see O-2), so its record should carry the same
binding.

**Fix:** record `runner_sha256` + the six implementation file hashes +
the four reference file hashes inside the base runner's output JSON
(same fields the extended manifest uses), or retire
`reference-benchmark.json` as the evidence record in favour of a run
manifest built by `csx_srb_manifest.py`. Do not just add more files to
the landing SHA256SUMS — the binding must live *in* the results record,
so a changed implementation makes the record stale by hash.

### L-1 (Low) — The shared fetcher follows redirects without restriction (any scheme, any host, including `file://` and loopback)

**Files:** `p6-threat-intel/threat_intel/core.py:60`
(`urllib.request.urlopen(request, timeout=timeout)` — default opener,
no redirect handler, no custom opener);
`p6-threat-intel/fetch_epss.py:60-64` (same pattern);
`p6-threat-intel/threat_intel/cve_records.py:184` (`cve_org_record`,
same pattern). Inherited by all three CSX-SRB acquisition scripts,
which reuse these fetchers.

`urllib.request.urlopen` with the default opener follows redirects
silently to any scheme — the default opener includes `FileHandler`, so
a `302` to `file:///etc/passwd` would be read as the body, and a
redirect to `http://127.0.0.1:<port>/…` would be followed too. This is
not theoretical in this codebase: the EPSS endpoint returns a 301 that
urllib follows silently (`csx-srb-dataset/notes/acquisition-log.md` §4;
`refetch-check-20261207.md`: "the EPSS 301 is followed silently by
urllib") — the scripts *depend* on redirect-following working. The
realistic impact is bounded: every caller validates the body as JSON
against a specific schema before writing it (`kev.validate_catalog`,
`attack.parse_bundle`, `validate_nvd_record`'s id-match check, etc.),
so a redirected body that is not the expected feed fails loudly and
nothing is persisted. Exploitation needs a compromised upstream (or a
TLS MITM — mitigated by HTTPS on the initial URL) *plus* a body that
passes validation. But the fetcher is shared P6 infrastructure also
used by the app's live threat-intel refresh, so the weakness is not
confined to these scripts.

**Fix:** build the opener with a redirect handler that follows only
`https` redirects to the same host (or an explicit allowlist covering
the EPSS redirect target — find the target first, since the fetch
depends on it), and exclude `FileHandler` from the opener. Do not
disable redirects outright — the EPSS fetch would break.

### L-2 (Low) — `gzip.decompress` without a streaming cap in `acquire.py` (the 50 MB cap is checked after full decompression)

**File:** `csx-srb-dataset/acquire.py`, `acquire_epss()`:
`raw = fetch_epss.fetch_bytes()` → `text =
gzip.decompress(raw).decode()` → `parsed = fetch_epss.validate(text)`.

The gz itself is capped at 10 MB (`fetch_epss.py:41`,
`MAX_GZ_BYTES`), but `gzip.decompress` materialises the entire
decompressed stream before `validate()` runs — and the 50 MB
decompressed cap (`fetch_epss.py:42`, `MAX_DECOMPRESSED_BYTES`,
checked at `:79-80`) is enforced only *after* that. A 10 MB gz of
highly compressible data expands ~1000×, so a crafted response could
allocate gigabytes before the cap is ever consulted. The real EPSS file
is 2.9 MB gz → 12.8 MB decompressed (measured,
`epss-all-recommendation.md` §1), so this needs a compromised upstream
or TLS MITM, not a normal feed. Note the normalizer already does it
right: `adapters/normalize_epss.py:59` streams with
`gzip.open(..., "rt")`.

**Fix:** stream-decompress with a running byte count (as
`normalize_epss.py` does) and abort over `MAX_DECOMPRESSED_BYTES`,
instead of `gzip.decompress` + a post-hoc check.

### L-3 (Low) — Unvalidated data-driven URL interpolation in `acquire_records.py`

**File:** `csx-srb-dataset/acquire_records.py`: `cve_ids` is derived
from OSV aliases (`alias.startswith("CVE-")`, no format check), then
interpolated into `f"{cve_records.NVD_URL}?cveId={cve_id}"`
(`nvd_lookup`) and `cve_records.CVE_ORG_URL.format(cve_id=cve_id)`
(`cve_org_lookup`). A crafted alias (e.g. containing `/`, `?`, or
`..`) would alter the request path/query. Fail-closed downstream:
`validate_nvd_record` / `validate_cve_org_record` require the returned
record's id to equal the requested id (`cve_records.py:38-39,
139-140`), so a wrong record raises `SchemaError` and nothing is
persisted. But the request itself goes to an attacker-influenced URL on
a trusted host. The P6 module already has the validator for this —
`_check_cve_id` (`cve_records.py:23-25`, `_CVE_RE`) — it is just not
called on this path (only inside `nvd_record`/`cve_org_record`, which
`acquire_records.py` does not use; it calls `fetch_bytes` directly).

**Fix:** validate each alias with `_CVE_RE` / `_check_cve_id` before
interpolating it into a URL.

### L-4 (Low) — `_existing_raw` resume trusts existing bytes, and OSV resume validation is only `"id" in data`

**File:** `csx-srb-dataset/acquire_records.py`: `_existing_raw`
returns an already-downloaded file's bytes; the caller then validates
and records `fetched_at` from the file's mtime with no marker that it
was resumed. For OSV the only validation is `if "id" not in data`
(`osv_lookup`) — a tampered `osv-*.json` carrying an `id` key would be
reused and its hash recorded in the summary as if freshly fetched.
NVD/CVE.org get the full P6 validators on the resume path, so this is
OSV-only. The refetch check used a disposable dir, so it genuinely
re-fetched and did not exercise resume.

**Fix:** record `"resumed": true` in the summary when reusing a file,
and apply the id-match check on the resume path too (the record's `id`
must equal the requested advisory id, as the validators do for
NVD/CVE.org).

### L-5 (Low) — The dataset manifest pins the raw bytes but not the normalized outputs or the adapters

**Files:** `csx-srb-dataset/build_manifest.py` (entries cover `raw/`
only); `csx-srb-dataset/manifests/dataset-manifest.json` (12 artifact
entries, no `normalized/` entries);
`csx-srb-dataset/manifests/SHA256SUMS` (13 lines: 12 artifacts +
manifest — verified 13/13 OK).

The actual benchmark inputs are the 2,532 normalized records in
`normalized/*.jsonl`, produced by the 7 adapters from the raw files.
Neither the normalized files nor the adapter scripts are hashed
anywhere. A changed adapter, or an edited `normalized/kev.jsonl`, is
undetectable from the manifest — each record carries the *raw* file's
sha256, never its own. This is mitigated, not closed: the outputs are
reproducible from pinned raw + the adapters (the refetch check
demonstrated it — same counts in all 7 sources, 9/12 byte-identical
raw), and no consumer reads `normalized/` yet (Beta's runner uses
generated inputs only; the register says "What Beta consumes" as a
plan, not a current read). It is latent until a consumer arrives.

**Fix:** record the sha256 of each `normalized/*.jsonl` and each
adapter file in the dataset manifest (or a `NORMALIZED_SHA256SUMS`),
and re-verify it when the manifest is rebuilt.

### L-6 (Low) — The run manifest does not pin its own builder, `scripts/csx_srb_manifest.py`

**File:** `csx-srb-benchmark-landing/csx_srb_benchmark.py`, `main()`:
the `implementation` dict pins six modules (`exposure.py`,
`cut_sets.py`, `blast_radius.py`, `policy_synthesis.py`,
`manifests.py`, `recovery_properties.py`) and `inputs` pins the four
reference files plus the generated-cases model hash — but
`scripts/csx_srb_manifest.py`, the module that builds and validates
the manifest itself, appears nowhere. A change to the manifest
builder/validator (its validation rules, its state machine) would not
make any recorded run stale.

**Fix:** add `scripts/csx_srb_manifest.py` to the `implementation`
section (it is code the run depends on, same as the six modules).

### L-7 — Merged into S-1 (§1)

The landed dataset manifest on the Mac being one reason-string behind
("terms review pending" vs the current terms-review-complete text) is
the S-1 finding in §1, with the fuller evidence there. It is listed
once, not twice.

### L-8 (Low) — `_frozen_tree` takes the lexicographic max of revision strings as the migration head, and resolves `git` via PATH

**File:** `csx-srb-benchmark-landing/csx_srb_benchmark.py`,
`_frozen_tree()`: `migration_head = max(heads)` over `revision =
"..."` lines scraped from `backend/migrations/versions/*.py`. That is
a string max, not the true head (the revision with no child). It works
today only because revisions are `0022`–`0027`. It also runs `git
rev-parse HEAD` via the PATH-resolved `git` (fixed argv, timeout 10,
returncode checked — the invocation is safe; only the resolution is
loose).

**Fix:** compute the true head from the `down_revision` chain, and
resolve git via `shutil.which` with an absolute path (or record the
failure honestly as `uncommitted-tree`, which the code already does).

### L-9 (Low, latent) — `check_run_manifest` keys implementation entries by bare path while inputs use `file:` dep ids

**File:** `csx-srb-benchmark-landing/csx_srb_manifest.py`,
`check_run_manifest()`: the `implementation` loop looks up
`current_hashes.get(path)` with bare paths like
`backend/app/exposure.py`, while `inputs`/`reference_outputs` use dep
ids like `file:backend/app/exposure.py`. A caller that builds
`current_hashes` keyed by dep id would miss every implementation entry
and report `unknown`. No caller builds `current_hashes` yet except the
tests (which use bare paths correctly), so this is latent.

**Fix:** document the key rule in the `check_run_manifest` docstring,
or key implementation entries as `file:<path>` for consistency.

### L-10 (Low) — Both runners use `assert` for control expectations; under `python -O` the checks vanish

**Files:** `csx-srb-landing/scripts/benchmark_csx_srb.py`
(`state_controls`, `graph_controls`: `assert explicit["status"] ==
...`, `assert not result["findings"]`);
`csx-srb-benchmark-landing/csx_srb_benchmark.py` (every family asserts
its hand-computed expectation). The runners are documented to run with
normal python, not `-O`, but a benchmark runner whose job is to fail
loudly should not depend on assertions being enabled.

**Fix:** replace the control assertions with explicit checks that raise
`RuntimeError` naming the case.

### L-11 (Low) — Topology Zoo is fetched from the GitHub mirror, not the canonical figshare DOI

**File:** `csx-srb-dataset/acquire_zoo.py`: `BASE_URL =
"https://raw.githubusercontent.com/mroughan/InternetTopologyZoo/master/gml"`.
The manifest pins the fetched bytes, so mirror drift is *detectable*
on re-fetch (the hash moves), but the DOI attribution
(10.25909/30153949.v1) rests on the mirror being faithful. The register
is honest about it ("The GitHub long-term mirror carries no licence
assertion; the figshare record is the licence source").

**Fix:** prefer the canonical figshare source, or record the mirror's
commit in the zoo summary so a re-fetch can attribute what it got.

### Observations (not findings)

- **O-1 — The dataset ↔ run binding is defined but not yet exercised.**
  The contract (`provenance-versioning.md` §6, `beta-contract.md`) says
  run manifests reference the dataset as `manifest:csx-srb-dataset-v1`
  + hash with input hashes inline. No run manifest in the reviewed set
  does so yet — the VM verify run's inputs are the four reference files
  + the generated-cases model only. The binding is a documented plan,
  not a demonstrated one.
- **O-2 — The Mac run's manifest and results hash could not be verified
  from the VM.** `csx-srb-benchmark-manifest.json` and
  `csx-srb-results.json` are gitignored by design, so they live on the
  Mac, not in the repo. The runbook pins the Mac base-run output as
  `093ce9bf…`; that file is not in the reviewed set (grep for `093ce9bf`
  across all CSX-SRB dirs: no hits). MacBook should confirm the Mac
  run's manifest recorded the real frozen tree (commit, migration head,
  R2 pins) per Beta note §6, and that its hash is recorded externally
  per the scheme.
- **O-3 — EPSS `--all` would write ~334 MB of JSONL; the recommendation
  is DO NOT RUN.** Measured (`epss-all-recommendation.md` §1: 419,895
  rows, decompressed 12.8 MB, `--all` output ~334 MB). No consumer
  exists (Beta's runner has no EPSS use); the adapter supports `--all`
  with no disk-space check. Operator-invoked and documented — not a
  finding.
- **O-4 — NVD byte-identical reproduction is impossible by design.**
  Every NVD response carries an envelope `timestamp` (8 bytes differ per
  re-fetch; record content identical — all 12 record fields compared,
  refetch-reproducibility §2.2). Content equality is the documented
  rule, never hash equality. Honest, not a defect.
- **O-5 — The GML parser is safe.** `adapters/normalize_zoo.py:36`
  uses `json.loads(token)` as a string unescaper — that is JSON parsing,
  not `eval`; deep nesting would raise `RecursionError` (fail-closed,
  no output). Fine.

### Verified clean (CSX-SRB)

- **Hashes (all verified with `sha256sum`):** landing SHA256SUMS 3/3 OK
  — runner `14c2553a2917ef79981fff92b8ef2caf7f475000b014e90a19edba72ef903de5`,
  doc `7bb3d828…`, results `d88aa83e…`. Dataset SHA256SUMS 13/13 OK (12
  artifacts + manifest). Landed dataset manifest `a488dacc50a49e21…`;
  current VM manifest `c11808f0e6a04658…` (diff: the single SNAP reason
  line only). Extended runner `3c2e25c99695…`, manifest module
  `7ffc8648b8ff…`, manifest tests `418e36196fd5…` — all match the
  recorded landed hashes, and the landing copies are byte-identical to
  the work-dir copies. Landed acquisition scripts byte-identical to the
  VM work dir (`acquire.py`, `acquire_records.py`, `acquire_zoo.py`;
  `build_manifest.py` differs only in the SNAP reason line; all six
  adapters identical — confirmed by diff, and by the refetch doc's
  Mac-md5 table).
- **Execution surface:** no `shell=True` anywhere; subprocess argv is
  fixed (`[sys.executable, "-m", module, "--timeout", "60"]` with the
  module from a hardcoded tuple; `["git", "rev-parse", "HEAD"]`), with
  timeouts (70 s / 10 s) and `check=True`. No `eval` / `exec` /
  `compile` / `__import__` / dynamic import / `pickle` in any reviewed
  file. No archive extraction (no tar/zip — only JSON, CSV.gz, and GML).
  No credentials, tokens, or API keys anywhere in the reviewed files.
- **Fetch bounds:** `fetch_bytes` — timeout, 3 attempts with backoff,
  byte cap, empty-body rejection, 429 with Retry-After
  (`core.py:41-80`). Per-module caps: KEV 5 MB / 60 s, ATT&CK 100 MB /
  180 s (real bundle 49 MB), EPSS gz 10 MB, NVD/CVE.org 5 MB, Zoo 5 MB,
  OSV read capped at 5 MB + 1. NVD rate-limited with a 7 s sleep (5 req
  / 30 s unauthenticated). Fail-closed on every failure path (non-zero
  exit, nothing saved for a failed record).
- **Manifest integrity:** `build_manifest.py` recomputes every artifact
  hash from disk and refuses on mismatch (a summary is a claim; the file
  is the evidence). Neither the dataset manifest nor the run manifest
  pins itself (hash recorded externally in SHA256SUMS). The V-2 gap is
  closed in the extended runner's manifests —
  `external_recovery_model.py` is pinned as an input, and the 33-case
  driver self-pins (`checker_sha256` + `models_sha256` in its output).
  The manifest module's state machine is fail-closed (malformed →
  `unknown`, never `current`); 13 test functions read, covering
  build/validate/check, stale/deleted/unreadable, and the no-self-hash
  rule (the delivery note records 13/13 passing in the VM — not re-run
  here per the brief).
- **Dataset content:** public advisory/catalog data only. No PII, no real
  credentials, no real customer data (grep over all reviewed files: the
  only "password"/"token" hits are CVE description text inside the
  public KEV catalog; the only ARN is the synthetic
  `arn:aws:iam::123456789012` placeholder in the benchmark runner). No
  SNAP bytes exist anywhere in the work dir (only the terms-review doc)
  — the SNAP verdict is `reference_only` with a complete terms review.
- **Terms/licensing:** SNAP reference-only with a complete, primary-source
  terms review (no explicit licence on the collection; BSD covers the
  library only; sole explicit licence is per-dataset telecom-graph CC
  BY-NC-SA 4.0). OSV per-record licences carried (GHSA/PyPI CC BY 4.0
  for the two incorporated records; the register states the rule that
  unlicensed records are reference-only). KEV CC0, EPSS usage agreement
  with attribution, ATT&CK terms with attribution, Zoo CC BY 4.0, PRISM/QComp
  CC BY 4.0 reference-only, BEEM no licence and not fetched. The
  register's licence table matches the manifest's `sources` verdicts
  (7 incorporate + 4 reference_only).
- **Refetch:** the procedure reproduces — 9/12 artifacts byte-identical,
  EPSS moved with the daily feed (new score date, +590 rows, pinned
  probabilities unchanged), NVD timestamp-only; record counts identical
  in all 7 sources (2,532 total); the re-fetch manifest is internally
  consistent (13/13 OK). Feed movement is reported, never hidden.
- **Independence:** the 42 + 33 expected verdicts are computed from
  scenario parameters / hand-written, not generated by the code under
  test; neither reference driver has a write/update mode; the six
  extended families assert hand-computed expectations before recording
  measurements; the runners state their limits in the output (Stage 1
  only, pure functions not the live app, 42 + 33 is finite evidence,
  Gate 17 open).

---

## 7. What was checked, what was not

**Checked (VM copies, basis in the header):**
- Frontend (mac-frontend copies + landing/fix copies): ExposureManagement
  (77,106 B), IdentitySecurity (41,566 B), ThreatIntelligence
  (46,207 B), SecurityPosture (29,464 B, pre-fix), BlastRadius
  (3cea792e…), NetworkTopology (d0dd4b53…), Assessments (59,812 B
  pre-fix + 59,837 B fixed), pagination (4,726 B pre-fix + 5,494 B
  fixed), Microsegmentation (61,143 B, 14906dbf…), App (wiring diff),
  FormalVerification (fetches only).
- Backend (mac-current + R2 mac-backend mirror): main.py (3,132 lines,
  181,165 B — full route inventory, the `security` middleware, the
  defensive-counterfactual route, the P5 routes, the requalification
  reads), policy_synthesis.py (75,316 B — re-pin confirmation),
  requalification.py, schemas.py (arn validator, P5 schemas),
  counterfactuals.py (delta caps + validation), threat_intel/routes.py
  + enrich.py + refresh.py (routes, CVE/technique validation, NVD key),
  formal_verification.py (all three routes), validation/
  refinement_scope.py (SEMANTICS + EXTENDED_SEMANTICS), manifests.py +
  qualification_manifest.py + the rebased crosscheck manifests,
  test_v4_app_refinement_pin.py (checker wiring), data_collection/
  adapters.py + mac_interfaces.py (C-1, C-2), validation/
  validate_extended_recovery_models.py (V-5) + recovery_properties.py
  (V-6) + test_recovery_properties.py + test_extended_recovery_models.py
  (V-4).
- Docs: STATUS-REPORT-20261207.txt (33,334 B), register refresh
  (58,549 B) — no secrets, no PII (no emails, no 12-digit account ids);
  the register's old-pin mentions are explicitly marked superseded.
- CSX-SRB: landing SHA256SUMS (all three entries verified against the
  VM files), reference-benchmark.json (walked for hash fields — none),
  dataset manifest (sha256 `c11808f0…` — the rebuilt one; the Mac
  carries `a488dacc…`); the delegated review is integrated in full as
  §6 (M-1 + L-1–L-11, observations O-1–O-5, verified-clean list).
- Secrets sweep over the review set: no hardcoded passwords, API keys,
  secrets, or bearer tokens.

**Not checked:**
- No test execution (code review only, per the brief).
- No fresh Mac reads at all (Mac offline — see the basis note). In
  particular: the Mac's SecurityPosture.tsx (29,481 B) by content, the
  Mac's test_mac_service_identity.py (326 lines), the Mac's
  p4-r2-r3-design.md, the Mac's SHA256SUMS, the Mac's refinement_scope.py
  after the re-pin, and the head `e91ee6d` itself.
- No PostgreSQL behaviour, no live Mac behaviour (launchctl, Docker,
  filesystem reads).
- The `sbom.py` change (outside the reviewed commits, noted in the last
  review) is still outside this review.
- The P11 live-click harness (in flight, not landed), the Exposure
  Chains page (building, not landed), the Gate 17 discharge work (in
  flight), and the P9 lab (VM only, not landed) are not in this review.
- Frontend `components.tsx` / `DependencyGraph` / `JsonView` internals
  were not re-audited (shared, pre-existing).

---

*Reviewer note on the record:* the two Mediums from the last review
are closed in code by the R2 machinery, and the closure is verifiable
from the Mac mirror + the register — but both closures are marked
"pending MacBook verification" because the landing itself (Hold 9,
committed in e91ee6d) has not had MacBook's verdict yet. Nothing in
this review should be read as a landing claim.

---

YAYAYAY
