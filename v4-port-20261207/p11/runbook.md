# P11 final qualification — execution runbook

Status: **PLAN ONLY.** Nothing in this runbook has been executed, no
app file has been changed, nothing has been landed. This is the
execution plan for the P11 checklist: for each gap and each
final-qualification requirement, the method, the evidence to collect,
the acceptance criterion, and the order. MacBook reviews this
runbook as part of the checklist landing; a leg counts only when its
evidence exists and MacBook has re-run or re-read it and ruled in an
Addendum. A builder's own run is a measurement, never a verification.

Checklist source: `~/workspace/v4-work/p11-page-inventory/p11-page-inventory.md`
(42,431 B; 30 pages, 25 nav routes, 578 controls across 36 files,
9 gaps — 8 open + 1 closed). MacBook is verifying the re-update now
(Addendum pending); the inventory becomes the checklist when that
verification lands. If the frontend moves after this runbook is
written, re-run the extractor (`extract_controls.py`) at P11 time and
record the fresh count — the click test uses the fresh count, not the
snapshot's 578.

Work dir for this runbook: `~/workspace/v4-work/p11-final-qualification/`
(this dir). Evidence lands in `evidence/` under it, one file per leg,
each with its SHA-256 recorded in `evidence/SHA256SUMS`.

## 0. Preconditions — the rules every leg obeys

- **VM only for builds, Mac for runs.** All P11 work that changes
  code is built in the VM and landed on the Mac under a numbered
  hold + Mohit's explicit go-ahead, one touch at a time. No Mac edit
  without a hold. Mac runs are Mohit pasting commands, one at a time
  (python3, never bare python; no `#` comments; literal runnable
  commands).
- **No live AWS, ever.** Mohit has no AWS account. No live
  connection, restore, or policy change has ever been performed.
  Local checks are never presented as live AWS evidence.
- **Measured seconds only.** The predicted 72 ms RTO is never quoted
  as recovery time. Measured recovery is seconds, from a run.
- **Gate 17 stays open.** The 42+33 case agreement is finite
  evidence, not a general correctness proof. No originality,
  publication-readiness, or patentability claim is made by P11.
- **ML never touches a verdict, a label, or a restore-time
  estimate.** ML is excluded from the initial evaluation (P10 D9).
- **Mac and VM measurements are separate, never averaged, never
  merged.** A VM pass does not transfer to the Mac when the Mac file
  differs (the inventory §5 lesson).
- **No number without a re-run or a re-read.** Self-reported
  completion is not verification. Every count in the final report
  names its run, its machine, its inputs, and its worker.
- **Branch discipline.** Qualification happens on branch
  `codex/cloudsentinel-v4`. Main (r6, commit `508b047`,
  `qual-final6/`) is never touched by P11. The frozen candidate is a
  commit on the 4.0 branch, never a merge into main, never a
  replacement of r6 (§B13).

## 1. Order map — what must close before what

```
Phase 0 — NOW
  inventory re-update verified (MacBook, Addendum pending)
    -> the inventory becomes the checklist
    -> this runbook is the execution plan for it

Phase 1 — PREREQUISITES (parallel; each gates a Phase 2/3 leg)
  (a) Assessments fix lands (gap 2) ............. gates the re-walk (gap 8)
  (b) P9 rebase lands (findings A+B fixed) ....... gates P10 D7/D10 + req. 3/6 on the Mac
  (c) FV + Auth first checks DONE (Sun Burn, 39 + 23 checks, 0 failed)
      — the live-Mac legs + the expiry-message fix remain (gaps 6/7)
  (d) Click-test harness ready (Mocktail) ........ gates gap 1
  (e) P10 Mac re-run ready (MacBook, D4) ......... gates req. 4/7 on the Mac

Phase 2 — LIVE LEGS (on the Mac, in this order)
  frontend suite + build (gaps 3/4)
    -> click test, all 578 controls (gap 1)
    -> P-14/15/16 as shipped (gap 5)
    -> FV + Auth live (gaps 6/7)
    -> re-walk all 18 pages (gap 8; AFTER (a))

Phase 3 — MEASUREMENT (on the Mac)
  P10 Mac re-run (D4) -> D7/D10 once P9 is on the Mac
  live OSV re-scan + genuine collection/scan (req. 5)
  dataset re-fetch + CSX-SRB reproduce (req. 7)
  full backend suite on the Mac (req. 8)
  fresh security review over the frozen candidate (req. 9)

Phase 4 — FREEZE + FINAL
  freeze the candidate -> documentation complete
    -> MacBook independent acceptance (Addendum, req. 10)
    -> private GitHub synchronised (req. 11)
    -> Mohit's explicit approval (req. 14)
  No leg in Phase 4 starts before every Phase 2/3 leg it depends on
  is closed with its evidence + Addendum.
```

A leg that depends on a landing does not start early on the VM copy
and call it done: the VM run is preparation, the Mac run is the leg.

## Part A — the 9 inventory gaps

### Gap 1 — Live click test for every control (578 controls)

- **State:** OPEN. The harness exists in outline only:
  `~/workspace/v4-work/p11-live-click-p7/list_controls.py` (Mocktail,
  1,676 B) enumerates controls per file from the extractor's scanner
  (buttons, selects, inputs, forms, textareas, links, onClick
  elements, prop callbacks). The click test itself has not run.
  The count to test is the fresh extractor count at P11 time (578 in
  the snapshot; re-run first).
- **Method:** Playwright Chromium 139.0.7258.5
  (`/home/hatch/.cache/ms-playwright/chrome-linux/chrome`,
  `--no-sandbox --headless=new --remote-debugging-port=9222
  --user-data-dir=/var/tmp/<leg>/chrome --disable-gpu --no-first-run
  --window-size=1440,900`) for the VM copy; the Mac legs run through
  Mohit's Chrome via the installed extension. The app runs on
  127.0.0.1:8021 (4.0) with the frozen candidate's build. For each
  control in `controls.json` (fresh run) + `list_controls.py`
  enumeration: navigate to its page, click/fill/submit it, record the
  outcome. Owner role first, then reviewer role wherever the page
  gates on role (`readOnly` / owner-only controls — the inventory §3
  lists the gated pages). Display-only elements are not controls and
  are not counted; anything the extractor counted that turns out to
  be display-only is recorded as such with the reason, not silently
  dropped. The four new P7 pages (Blast Radius, Security Posture,
  Network Topology) plus Exposure are Mocktail's live-click leg —
  its enumeration is the input, its click log is the evidence.
- **Evidence:** `evidence/gap1-click-log.json` — one record per
  control: page, control label, role, action taken, outcome
  (works / fails / blocked + reason), the request/response or error
  it produced, and a screenshot on every failure. Plus
  `evidence/gap1-summary.md` with the per-page table. SHA-256 of
  both in `evidence/SHA256SUMS`.
- **Acceptance:** every actionable control attempted; 0 unattempted;
  0 failures. A failure is closed only by a filed fix + a re-run of
  that control (the fix itself goes through the normal hold +
  MacBook verification). A control that cannot be exercised live
  (e.g. it needs a live AWS account) is recorded as blocked with the
  exact reason and the runbook's §0 rule — it is not counted as
  working.
- **Order:** after gaps 3/4 (the suite + build must be green first —
  a click test on a broken build proves nothing) and after the
  Phase 1 landings that touch the pages under test. Before gap 8
  (the re-walk re-checks reachability; the click test proves
  operation).

### Gap 2 — Close the P-06/P-07 walk FAIL (Assessments)

- **State:** DIAGNOSED, FIX FILED, awaiting MacBook verification.
  Mocktail's diagnosis:
  `~/workspace/v4-work/p11-assessments-focus/assessments-focus-diagnosis.md`
  (9,365 B) + `assessments-focus-fix.patch` (10,234 B, 50 lines,
  2 files) + `walk-result-fixed.json` (VM re-run). Root cause: the
  5-second auto-refresh poll in `useCollectionPage`
  (`pagination.tsx:24-60`) replaces the list rows under a Tab pass,
  destroying keyboard focus; with 50 rows ahead of them, the
  PageControls (Previous / Next / Refresh list) sit last and are
  never reached. U08B 2026-12-02: expected 140 focusables, missing
  `button|Next` and `button|Refresh list`, 7 passes, 6 drops,
  naturalEnds 0/7. Fix: `useCollectionPage` gains a `listRef` and
  the interval skips a tick while focus is inside the list; the
  Assessments list wraps in `<div ref={page.listRef}>`. Deliberate
  tradeoff: list data can go stale while focus rests inside it
  until focus leaves or Refresh list is pressed manually.
  Filed with MacBook (submission
  `01a250a0-36c4-7c77-b96a-18a5ef38a7ce`).
- **Method:** (1) MacBook verifies the diagnosis + patch (Addendum).
  (2) Landing hold + Mohit's go-ahead; land the two-file patch on
  the Mac. (3) Re-run the U08B Assessments leg on the Mac with the
  harness in `~/workspace/u08-work/` (`u08_legs_ab.js`, leg
  `assessments`; `u08_core.js` for the focusables/pass/drop
  accounting). Mohit runs the Mac leg; the VM re-run
  (`walk-result-fixed.json`) is preparation, not the leg.
- **Evidence:** the Mac re-run's walk log + the leg's JSON record
  (`evidence/gap2-assessments-rewalk.json`), the landing commit,
  and MacBook's verification Addendum for the patch.
- **Acceptance:** `missing=0` with natural ends > 0 on the Mac leg
  (VM fixed run: `missing=0`, `naturalEnds=5/5`, every pass
  full-length 113). If it still fails, the next suspect is App's
  poll or a data-driven row removal — say so, do not re-blame the
  buttons.
- **Order:** the fix must land BEFORE gap 8 (the re-walk includes
  the fixed Assessments leg). Nothing else depends on it.

### Gap 3 — Re-run the frontend suite as it stands (128 tests)

- **State:** OPEN. 128 `test()` calls in 21 files
  (`frontend/tests/`); last recorded run 124/124 on 2026-12-06 —
  before the 4 tests added 2026-12-07
  (`threat-intelligence.test.mjs`, 3 tests;
  `service-identity.test.mjs`, 1 test). The current 128 have NOT
  been re-run.
- **Method:** on the Mac, `node --test` over the `.mjs` files in
  `frontend/tests/` (Mohit runs it — `package.json` has no test
  script; the scripts are `dev`, `build`, `typecheck`, `preview`).
  Run from the frozen candidate's checkout. Record the full output,
  not just the tail.
- **Evidence:** `evidence/gap3-frontend-suite.log` (full output) +
  `evidence/gap3-frontend-suite.md` (counts per file, the 4 new
  tests named individually). SHA-256 in `evidence/SHA256SUMS`.
- **Acceptance:** 128/128 passed, 0 failed. Any failure is a defect
  to fix (hold + MacBook verification) and the suite is re-run whole
  afterwards — a partial re-run does not close the gap.
- **Order:** before gap 1 (same reason: the click test needs a green
  suite first). Independent of gaps 2/5/6/7.

### Gap 4 — Re-run `tsc -b` + `vite build` and record it

- **State:** OPEN. `dist/` was rebuilt 2026-12-07 12:47:04Z
  (18:17 IST) after the orphan removal (bundle
  `index-NkUcEr6Z.js` 691,720 B, `index-JP7oj6X9.css` 43,441 B —
  Addendum 360a), but no build log was read in the inventory, so a
  fresh recorded run is still owed.
- **Method:** on the Mac, from the frozen candidate's checkout:
  `npm run typecheck` (`tsc -b --pretty false`) then `npm run
  build` (`tsc -b && vite build`). Mohit runs it, one command at a
  time. Save the full output of both.
- **Evidence:** `evidence/gap4-build.log` (both commands' full
  output) + `evidence/gap4-build.md` (tsc error count, vite module
  count + time, the output bundle name + size + SHA-256).
- **Acceptance:** `tsc -b` 0 errors; `vite build` completes clean;
  the bundle hash is recorded. (The "1,615 modules" count from the
  earlier landings rests on Max's report, not a re-check — this leg
  re-establishes the count from its own log.)
- **Order:** before gap 1, alongside gap 3. After any frontend
  landing that touches the build (the Assessments fix, any P7
  landing) — the build is re-run, not assumed.

### Gap 5 — Verify P-14, P-15, P-16 as shipped (§5 drift)

- **State:** OPEN. The three Mac files differ behaviourally from
  their VM-verified copies, so the VM numbers (Exposure derivation
  102/102, browser 49/49, wired 9/9; Identity 32/32, 31/31, 11/11;
  Threat Intel 72/72, 43/43, 11/11) do NOT transfer:
  - ExposureManagement.tsx (77,106 B): adds the DefensivePreview
    component (39 lines) posting the slice-5 counterfactual
    endpoint. The endpoint EXISTS (Mac `backend/app/main.py`
    line 2077, POST
    `/api/v4/inventories/{id}/defensive-counterfactual`; backend
    test covers 401 unauthenticated / 200 authenticated / graph
    unchanged — Addendum 356), so the control is verifiable live.
  - IdentitySecurity.tsx (41,566 B): adds the whole Services tab
    (`serviceIdentityEvidence` helper) over SERVICE_IDENTITY nodes.
  - ThreatIntelligence.tsx (46,207 B): stale/unknown counting
    changed, KEV gains "Membership unknown", request race guards
    added.
- **Method:** (1) Run the Mac's own helper tests first:
  `threat-intelligence.test.mjs` (3 tests) and
  `service-identity.test.mjs` (1 test) — they assert the CURRENT
  Mac files' helpers (part of gap 3's 128, but named here because
  they are the first check on the drift). (2) Then the live
  controls on the Mac, as part of gap 1's click test, with the
  drift named per control: the DefensivePreview POST against the
  real endpoint (verify the counterfactual result matches the
  slice-5 pure function on the same inputs); the Services tab
  against the landed SERVICE_IDENTITY projection (0026); the
  Threat Intel stale/unknown counts and KEV labels against the
  live status routes.
- **Evidence:** the two helper-test results (inside gap 3's log,
  cited by name) + `evidence/gap5-shipped-pages.md` (per-page:
  the drift, the live check for each drifted control, the result).
- **Acceptance:** helper tests pass; every drifted control verified
  live on the Mac against the real endpoint/data. The VM numbers
  are never quoted as the Mac's.
- **Order:** after gaps 3/4; inside gap 1's click test (the drifted
  controls are clicked there, with the extra checks above).

### Gap 6 — First verification of P-23 (Formal Verification)

- **State:** FIRST CHECKS DONE (Sun Burn, VM only) — not yet live
  on the Mac. Sun Burn's check work:
  `~/workspace/v4-work/p11-formal-auth-checks/` — `verify-formal/`
  (`check_formal.py`, `formal-models.json`, screenshots
  formal-results light/dark, formal-replay light,
  formal-readonly light), `verify-wired/` (`check_wired.py`,
  `mock_backend_8020.py`, `wired-formal-verification.png`), and
  `formal-check-sync-restore-failure.json`. Result: Formal
  Verification 39 checks + Auth 23 checks, both 0 failed / 0 console
  errors, light+dark; wired formal 10/10; wired expiry 3/3.
  Evidence is real, not mocked transport alone: the probe runs the
  Mac's validation modules (75 models, 42+33;
  sync_restore_failure steps=4 possible True / inevitable False /
  bounded counterexample, lasso [0,1,3] replays valid, tampered
  invalid). ONE FINDING, not fixed (checks-only): the
  session-expiry message is set in App.tsx:177 but never shown
  (the Auth branch returns before the shell that renders loadError)
  — expiry lands on a bare Sign in form. The render harness
  mounts the Mac's page with mocked fetch; the live-Mac leg below
  is still owed.
- **Method:** consume Sun Burn's report (the check scripts +
  screenshots above; re-run `check_formal.py` / `check_wired.py`
  from `p11-formal-auth-checks/` if a re-run is needed). Then the
  live leg: every control live on the Mac; the verify/replay
  results checked against the REAL engine and the REAL backend
  (the mock backend in `verify-wired/` is a harness stand-in, and
  a mock-only result is not evidence). The expiry-message finding
  must be fixed (hold + MacBook verification) or explicitly
  accepted with a recorded rationale before this gap closes — a
  user whose session expires must be told why.
- **Evidence:** `evidence/gap6-formal-verification.md` (Sun Burn's
  checks cited by file + counts, the live-Mac leg's output, the
  expiry finding's disposition) + the screenshots. The page's
  verify output for a known model, with the expected result stated
  before the run.
- **Acceptance:** all 5 controls verified live on the Mac; a verify
  run on a known model returns the engine's real result; the
  expiry finding is fixed or explicitly accepted. No Addendum
  exists yet for this page — MacBook rules on this leg in its own
  Addendum.
- **Order:** after gaps 3/4. Independent of gaps 2/5/8.

### Gap 7 — First recorded check of P-01 (Auth)

- **State:** FIRST CHECK DONE (Sun Burn, VM only) — not yet live
  on the Mac. Sun Burn's check work:
  `~/workspace/v4-work/p11-formal-auth-checks/verify-auth/`
  (`check_auth.py`, screenshots auth-setup dark/light,
  auth-signin light, auth-wrong-password light). Result: Auth 23
  checks, 0 failed / 0 console errors, light+dark. The render
  harness mounts the Mac's Auth.tsx with mocked fetch (one
  accepted credential pair, anything else a 401 with the backend's
  wrong-password detail); it covers the sign-in form, the
  first-account setup form, the wrong-password path with retry, and
  the native guards (required fields, 12-character setup password).
  The live-Mac leg below is still owed — and the expiry finding
  from gap 6 (the message is set but never shown) belongs to this
  gap's expired-session path.
- **Method:** consume Sun Burn's report (the check script +
  screenshots; re-run `check_auth.py` if a re-run is needed). Then
  the live leg, all on the Mac: (1) sign in with correct
  credentials; (2) sign out; (3) wrong password (error shown, no
  session); (4) first-account setup on a FRESH workspace (setup
  name + email + password → first account created). Plus the
  expired-session path (a session past its expiry returns to Auth
  — and must SHOW the expiry message once the gap-6 finding is
  fixed). The fresh-workspace setup runs against a disposable
  workspace, never the real one.
- **Evidence:** `evidence/gap7-auth.md` (Sun Burn's checks cited by
  file + counts, the live-Mac leg's output) + the four screenshots
  (or fresh ones from the live run).
- **Acceptance:** all four paths pass live (+ expired session once
  the message is shown); the wrong-password path leaves no session;
  the setup path creates exactly one first account on the
  disposable workspace.
- **Order:** after gaps 3/4. Independent of gaps 2/5/6/8. The Auth
  leg is also the entry point for the reviewer-role legs (gap 1's
  reviewer pass signs in as reviewer).

### Gap 8 — Re-walk all 18 U08B pages

- **State:** OPEN. The 2026-12-02 walk (18 legs, 17 PASS + 1 FAIL)
  predates the current files (DataSources, App.tsx and others
  changed 2026-12-06/07); the focusable counts in the inventory §4
  are the old walk's, not the current files'.
- **Method:** the U08B harness in `~/workspace/u08-work/`
  (`u08_core.js` — `focusables()`, pass/drop accounting,
  natural-ends counting; `u08_legs_ab.js`, `u08_legs_c.js`,
  `u08_legs_c3.js`, `u08_legs_c4.js`, `u08_legs_d.js`,
  `u08_legs_e.js`, `u08_legs_f.js`, `u08_legs_g.js`,
  `u08_legs_h.js`, `u08_twin.js`). Re-run all 18 legs on the Mac
  against the frozen candidate's build, through Mohit's Chrome.
  One leg per page; each leg records expected/end/missing,
  passes/drops, cycle, natural ends, console exceptions, HTTP
  500s. The Assessments leg is the fixed one from gap 2 — it is
  re-run here as part of the set, not separately.
- **Evidence:** `evidence/gap8-rewalk/` — one JSON log per leg +
  `evidence/gap8-rewalk.md` (the 18-leg table: expected, walked,
  missing, natural ends, verdict). SHA-256 of every log in
  `evidence/SHA256SUMS`.
- **Acceptance:** 18/18 legs PASS; 0 missing focusables on any leg;
  natural ends > 0 on every leg. A leg that fails is a defect
  (hold + fix + re-run of that leg).
- **Order:** AFTER gap 2 lands (the Assessments leg would fail
  otherwise) and after every other frontend landing that touches a
  walked page. Last of the Phase 2 legs.

### Gap 9 — Orphaned modules — CLOSED

- **State:** CLOSED 2026-12-07. Mohit decided to remove the
  orphaned modules as dead code; OperationalPages.tsx,
  IncidentRelationships.tsx and ScanRemediation.tsx were removed
  from `frontend/src/` (trashed, recoverable). Build evidence:
  `dist/` rebuilt 18:17 IST after the removal (bundle
  `index-NkUcEr6Z.js` 691,720 B — Addendum 360a). No required
  functionality was lost (no importer in 36 frontend files + 21
  test files; VulnerabilityExplorer survives via ResilienceLab).
- **Method:** none. The only remaining action is the extractor
  re-run at P11 time (§0): confirm 578 controls / 36 files, or
  record the fresh count if the frontend moved.
- **Evidence:** already recorded (Addenda 360/360a; inventory §6).
- **Acceptance:** already met. Do not re-open.

## Part B — the final-qualification requirements

Each requirement names the method, the evidence, the acceptance
criterion, and what it depends on. None is closed by a VM-only run
unless stated.

### B1 — All 30 pages genuinely operational

- **Method:** the per-page verdict table, built from gaps 1, 5, 6,
  7 and Mocktail's live-click leg for the four new P7 pages
  (Blast Radius, Security Posture, Network Topology + Exposure).
  A page is operational when every one of its controls works live
  on the Mac (gap 1) and its data comes from the real backend
  (not fixtures, not mocks) — the P7 pages' derivation numbers
  transfer only where the Mac file is byte-identical to the
  verified VM copy (P-28/29/30); P-14/15/16 are verified as
  shipped (gap 5); P-23 and P-01 are verified for the first time
  (gaps 6/7).
- **Evidence:** `evidence/b1-pages.md` — the 30-row table (page,
  route, controls counted, controls working, verdict), citing the
  gap evidence per row.
- **Acceptance:** 30/30 operational. A page with a failing control
  is not operational, whatever its render/walk record says.
- **Depends on:** gaps 1, 5, 6, 7.

### B2 — Every actionable control working

- **Method:** gap 1's click test, owner + reviewer roles.
- **Evidence:** gap 1's log + summary.
- **Acceptance:** the fresh extractor count attempted in full; 0
  unattempted; 0 failures (each failure fixed + re-run). A
  control blocked by a missing live dependency (e.g. live AWS)
  is recorded as blocked with the reason, never as working.
- **Depends on:** gaps 1, 3, 4.

### B3 — The data-integration pipeline end to end

- **Method:** run the §14 workflow end to end on the disposable
  chain: Collection → Inventory → Security Graph → Vulnerability
  Scanning → Exposure Analysis → Attack Paths → Blast Radius →
  Formal Verification → Policy Synthesis → Recovery Verification
  → Monitoring → Evidence Export. The executable form is the P9
  lab's L1–L11 series (built VM only;
  `~/workspace/v4-work/p9-operational-lab/`; MacBook verifies the
  build; the rebase plan is written) plus the 3.0 local lab and the
  demo-inventory runs. On the Mac, after the P9 rebase lands.
- **Evidence:** the P9 run record + export zip (hashes verified,
  cover page, Gate 17 open) in `evidence/b3-pipeline/`; the 3.0
  lab's run record alongside.
- **Acceptance:** L1–L11 `holds_within_bounds` on the Mac; measured
  recovery seconds only (72 ms RTO never quoted); 0 rows lost;
  the export's hashes verify. The P9 lab's known limits carry
  over: L11 is same-process (D8 independent replay still owed
  separately) and L6 checks the v1 empty enforced list.
- **Depends on:** P9 rebase landed (findings A+B fixed, MacBook
  verified). Until then this requirement is OPEN, not failed.

### B4 — Mathematically correct results

- **Method:** the P10 evaluation, re-run on the Mac by MacBook
  (D4 — independent verification). Harness + runbook:
  `~/workspace/v4-work/p10-research-evaluation/runbook.md`;
  acceptance criteria:
  `~/workspace/v4-work/p10-research-evaluation/acceptance-criteria.md`
  (SHA-256 `9fdcf8849f22f07d…`). First run done VM only (Green
  Peas, `p10-evaluation-report-run-20261207-vm1.md`, run
  `run-20261207-vm1`, OVERALL NOT CLAIMED): D1 75/75 match rate,
  42/42 + 33/33, replay validity 93/93; D2 status agreement
  72/72; D3 explicit complete to 4,096 states, `unknown` first at
  4,097; CSX-SRB reference agreement 42/42 + 33/33, matching the
  Mac reference exactly. The P4 crosschecks (42/42 + 33/33) and
  the P8 soundness experiment are the same evidence chain.
- **Evidence:** the Mac re-run's records in `evidence/b4-p10-mac/`
  (per-dimension JSON, same filenames as the VM run) + MacBook's
  Addendum ruling on each dimension.
- **Acceptance:** every measured dimension's counts reproduced
  exactly on the Mac (counts and structure, never bytes — timings
  differ by machine); D7/D10 measured once P9 is on the Mac (they
  read `awaiting` in the VM run, which is correct, not a failure);
  the literature review ruled complete by MacBook (produced
  2026-12-07, `literature-review.md` 43,301 B, 26 references;
  two DOIs recorded unresolved). Pass = measured + reproduced, no
  numeric thresholds, no aggregate score.
- **Depends on:** P10 Mac re-run (MacBook); P9 on the Mac (for
  D7/D10); literature-review ruling.

### B5 — Genuine scanning / collection

- **Method:** a live scan + collection run on the Mac against the
  frozen candidate's code. The scanner binaries (grype, syft)
  exist on the Mac, not in the VM — this leg is Mac-only. Run a
  live OSV re-scan (the 3.0 acceptance recorded 10 findings) and
  a collection from a real source (the demo inventories are
  fixtures, not this leg's input). Record tool names + versions,
  the scanned tree's hash, and the findings.
- **Evidence:** `evidence/b5-live-scan.md` (tool versions, tree
  hash, findings list with severities, the scan log).
- **Acceptance:** the scan runs against the current code and
  returns real findings (count stated, not asserted to be any
  particular number); the collection populates a real inventory
  that the graph then projects. A fixture-only scan does not close
  this requirement.
- **Depends on:** the frozen candidate (the scan must be of the
  frozen tree, or it is re-run after the freeze).

### B6 — Independently verified recovery-aware recommendations

- **Method:** the P5 policy synthesis, verified on the Mac
  checkout. Chain: design VERIFIED PASS (Addendum 325);
  implementation verified; followed-hop producer gap closed
  (Addendum 348, landed Hold 10); the P9 lab's L5 (over-contain),
  L6 (reject) and L7 (preserve) on the Mac after the rebase —
  L5's killing set must be exactly `recovery_authority:rp-a/b/c`
  on the denied control, L7 must keep at least one plan alive.
  MacBook re-runs the synthesis on the Mac and rules.
- **Evidence:** MacBook's Addendum on the synthesis + the Mac P9
  run's L5/L6/L7 records (in `evidence/b6-synthesis/`).
- **Acceptance:** MacBook-verified synthesis results on the Mac
  checkout; L5/L6/L7 pass on the Mac P9 run. The open action-space
  gap is recorded as open, not hidden — it does not block this
  requirement unless MacBook says it does.
- **Depends on:** P9 rebase landed; MacBook's synthesis re-run.

### B7 — Reproducible public datasets / benchmarks

- **Method:** (1) Re-fetch the dataset through the landed scripts
  and verify it: Alpha's dataset landed (Addendum 359;
  `datasets/` root on the Mac, manifest `csx-srb-dataset-v1`
  `a488dacc50a49e21…`, SHA256SUMS 13/13 OK, 7 adapters,
  acquisition scripts; bulk data stays in the VM work dir and is
  re-fetchable via the landed scripts —
  `~/workspace/v4-work/csx-srb-dataset/`). (2) Re-run the CSX-SRB
  benchmark on the Mac: runner landed (Addendum 355, Hold 14;
  `scripts/benchmark_csx_srb.py` + `scripts/CSX-SRB.md`) and the
  extended runner landed (Addendum 358); reference agreement
  42/42 + 33/33, reference JSON pinned SHA-256 `093ce9bf…`.
  (3) The P10 first run (VM only) is re-run on the Mac (B4).
- **Evidence:** `evidence/b7-datasets/` — the re-fetch log
  (SHA256SUMS 13/13 OK on re-fetch), the Mac CSX-SRB run record,
  the P10 Mac run records.
- **Acceptance:** the dataset re-fetches and verifies 13/13; the
  CSX-SRB run reproduces 42/42 + 33/33 on the Mac; the P10
  dimensions that depend on the dataset are measured, not
  awaiting. (Note: the later VM manifest `c11808f0…` remains
  pending/not shown landed — it is not the landed manifest and
  must not be cited as such.)
- **Depends on:** the frozen candidate (the re-run is against the
  frozen tree); P10 Mac re-run.

### B8 — Complete backend / frontend regressions

- **Method — backend:** the full backend suite on the Mac, run
  fresh at qualification time from the frozen candidate's
  checkout (Mohit runs it; `TMPDIR=/var/tmp` — `/tmp` is a 512M
  tmpfs a full run fills; `chmod 755` the TMPDIR for the
  postgres tests). Last recorded counts (6,305 passed / 0 failed
  / 34 skipped after the P5 producer-gap landing) are STALE and
  must NOT be reused — landings since then (re-pin, Microsegmentation
  page, P9 rebase) change the tree. The VM baseline for reference:
  5,457 passed / 29 skipped / 29 failed / 460 errors of 5,975,
  all 489 classified, none an app defect; frontend 124/124
  (2026-12-06).
- **Method — frontend:** gap 3 (128/128).
- **Evidence:** `evidence/b8-backend-suite.log` (full output) +
  `evidence/b8-backend-suite.md` (counts, the classified
  non-passes if any); gap 3's log for the frontend.
- **Acceptance:** backend 0 failed / 0 errors; frontend 128/128.
  Every non-pass is classified, and none is an app defect (the
  classification is MacBook's, not the builder's).
- **Depends on:** the frozen candidate (the suite must be of the
  frozen tree).

### B9 — No blocking security defects

- **Method:** a fresh security review over the frozen candidate,
  same method as `~/workspace/v4-work/security-review-20261207/security-review-20261207.md`
  (611 lines; 2 Medium, 11 Low, no Critical/High). Baseline for
  reference: Mediums V-1 (fingerprint doesn't cover the
  engine/R1 fix) and V-2 (the 42-case record pins nothing);
  R2 work since addresses detection, but closure needs fresh
  evidence, not the old review's word.
- **Evidence:** `evidence/b9-security-review.md` (the fresh review,
  per-finding verdicts, the Mediums' closure evidence or acceptance
  rationale).
- **Acceptance:** no Critical, no High. The 2 Mediums are either
  closed (with evidence) or explicitly accepted with a recorded
  rationale by MacBook + Mohit. All Lows recorded. A new Medium
  found by the fresh review is a defect to fix (hold + re-review),
  not a footnote.
- **Depends on:** the frozen candidate.

### B10 — Frozen candidate independently accepted and verified on the Mac

- **Method:** freeze the candidate (see §2 below), then MacBook's
  independent acceptance on the frozen tree: the full backend
  suite (B8), the 2.0 demo run, a live OSV re-scan (B5), Postgres
  discovery, and the remaining Mac-side acceptance items (the
  deferred admin password reset stays deferred and recorded as
  such; item 7 Half B VoiceOver awaits Mohit). MacBook re-runs or
  re-reads each one and rules in an Addendum. The frozen
  candidate is the 4.0 equivalent of `qual-final6/` (head 0022)
  for 3.0.
- **Evidence:** MacBook's acceptance Addendum, naming the frozen
  commit hash, in `evidence/b10-acceptance.md` (the Addendum cited
  by number + the commit hash).
- **Acceptance:** MacBook Addendum PASS on the frozen commit. A
  PASS on any other commit does not close this requirement.
- **Depends on:** B8, B5, B9, and every Phase 2/3 leg.

### B11 — Private GitHub synchronised

- **Method:** from the Mac, on branch `codex/cloudsentinel-v4`:
  the frozen commit is pushed to the private repo; verify with
  `git ls-remote` against the local HEAD and `git status` (clean
  at freeze, except the frozen tree's own records). The repo stays
  Private until a provisional patent filing; the college IPR cell
  is consulted before further public disclosure.
- **Evidence:** `evidence/b11-github.md` (local HEAD hash, the
  ls-remote hash, `git status` output, the push record).
- **Acceptance:** Mac HEAD == pushed HEAD; the frozen commit is on
  the remote; `git status` clean at freeze. No force-push over
  main, no public exposure.
- **Depends on:** the freeze (B10's candidate).

### B12 — Complete documentation

- **Method:** assemble and check the doc set against the 3.0 final
  report's table of contents (21 pp.,
  `~/workspace/goals/eri-cloudsentinel-x-recovery-safe-containment-research/files/eri-final-acceptance-report/eri-final-acceptance-report.pdf`):
  the final report in the 3.0 form (P10 D5 — report in the 3.0
  form, pass = measured + reproduced, no numeric thresholds);
  the implementation register
  (`docs/cloudsentinel-v4-implementation.md`) current to the
  frozen commit; every design doc + its Addendum (P1–P11, CSX-SRB,
  P9 lab notes + rebase plan, P10 design amended + first report,
  this runbook); the security review (B9); the evidence pack
  (§3) with SHA256SUMS.
- **Evidence:** `evidence/b12-docs.md` (the doc inventory: file,
  size, SHA-256, status) + MacBook's confirmation.
- **Acceptance:** MacBook confirms the doc set is complete against
  the 3.0 report's table of contents; no design doc without its
  Addendum; no Addendum without its evidence file.
- **Depends on:** every other requirement's evidence (the docs
  describe the evidence).

### B13 — No merge into main, no replacement of r6

- **Method:** branch discipline, verified by git, not by
  assertion: `git log main` must still end at `508b047`
  (r6, `qual-final6/`); `git log --merges main` must show no
  merge from the 4.0 branch; the frozen candidate lives on
  `codex/cloudsentinel-v4` (a separate commit/tag, never
  force-pushed over main).
- **Evidence:** `evidence/b13-branch.md` (the two git outputs +
  the frozen candidate's branch + commit).
- **Acceptance:** main's HEAD is `508b047`, unchanged; no merge
  into main; r6 untouched. Any deviation is a stop — the runbook
  does not proceed past it.
- **Depends on:** the freeze (checked at freeze and again at the
  final gate).

### B14 — No completion declaration without independent final qualification and Mohit's explicit approval

- **Method:** the final gate, in this order: (1) every B1–B13
  requirement closed with its evidence + Addendum; (2) MacBook's
  independent final qualification Addendum (PASS) on the frozen
  candidate — the same bar as 3.0's Addendum 309 (PASS / ACCEPT
  on `qual-final6/`); (3) Mohit's explicit approval, in his own
  words, in the main chat. Only then is any completion declared.
- **Evidence:** `evidence/b14-final-gate.md` (the per-requirement
  closure table, MacBook's final Addendum number, Mohit's approval
  quoted with its message id).
- **Acceptance:** both (2) and (3) recorded. The all-files-complete
  sign-off word is "kuala" — it is used only here, for the whole
  programme, never for a single leg (a leg's report ends YAYAYAY).
  No completion is declared before this gate, whatever the counts
  say.
- **Depends on:** everything.

## 2. The freeze — how the candidate is chosen and held

1. **Freeze proposal:** when Phases 2–3 are closed, the main chat
   proposes a commit on `codex/cloudsentinel-v4` as the frozen
   candidate, with the suite + build already green on it.
2. **Freeze check:** `git status` clean (except the freeze's own
   records); `git log main` still ends at `508b047`; the commit is
   pushed to the private repo (B11) and `ls-remote` matches.
3. **Freeze rule:** after the freeze, no code changes except
   MacBook-directed fixes, each under its own hold + go-ahead, each
   re-verified by MacBook, each recorded against the frozen hash.
   A fix that changes the tree re-opens B8 (full suite re-run) and
   B9 (the affected review scope) on the new hash — the frozen hash
   moves only by a recorded re-freeze, never silently.
4. **Freeze record:** `evidence/freeze.md` (commit hash, branch,
   date, the freeze-check outputs, the list of what was green on
   it).

## 3. The evidence pack — what the final report stands on

`evidence/` under this work dir, one file per leg, named by its
section (`gap1-click-log.json`, `gap2-assessments-rewalk.json`,
`gap3-frontend-suite.log`, `gap4-build.log`, `gap5-shipped-pages.md`,
`gap6-formal-verification.md`, `gap7-auth.md`, `gap8-rewalk/`,
`b1-pages.md`, `b3-pipeline/`, `b4-p10-mac/`, `b5-live-scan.md`,
`b6-synthesis/`, `b7-datasets/`, `b8-backend-suite.log`,
`b9-security-review.md`, `b10-acceptance.md`, `b11-github.md`,
`b12-docs.md`, `b13-branch.md`, `b14-final-gate.md`,
`freeze.md`). Every file's SHA-256 is recorded in
`evidence/SHA256SUMS` (re-generated whenever a file is added — the
manifest lists every file, and a file without a hash entry does not
count as evidence).

The final report follows the 3.0 form (P10 D5): claims with stated
limits, each reproducible by independent re-run, no aggregate score,
Gate 17 stated open, the 72 ms RTO never quoted as recovery time.

## 4. Roles and gates

| Role | Owns | Never does |
|---|---|---|
| Mohit | go-aheads (one per Mac touch), the freeze proposal, the final approval, runs on the Mac (one command at a time) | — |
| MacBook (GPT 2, verifier) | independent verification of every leg (Addendum per leg), the final qualification Addendum, rulings on findings A/B (P9), the Assessments patch, the FV/Auth legs | build or land (verification only) |
| Red Panda (this chat) | this runbook; the P9 build + rebase plan (done) | Mac touches without a hold |
| Mocktail | the Assessments diagnosis + patch (filed); the live click test for the four new P7 pages (in progress) | land without MacBook verification |
| Sun Burn | the FV + Auth first checks (done, 39 + 23, 0 failed); the live-Mac legs consume them | land without MacBook verification |
| Green Peas | the P10 harness + first run (done, VM only); the evaluation harness re-runs | claim a pass (first run: NOT CLAIMED) |
| Prestige | the P11 inventory + refresh + re-update (done; MacBook verifying) | — |
| Alpha / Beta | the dataset pack (landed, Addendum 359) / the benchmark runner (landed, Addenda 355/358) | — |
| Butter | the re-pin (in flight); the R2 obligations (done) | — |

Every leg's evidence is filed with MacBook for verification before
its Addendum. A leg without an Addendum is not closed. The runbook
itself is reviewed by MacBook as part of the checklist landing.

## 5. What this runbook does not do

- It does not run anything. It is the plan; the legs are the work.
- It does not change the inventory's numbers. The inventory is the
  checklist; this runbook executes it.
- It does not decide the P9 findings A/B fixes, the Assessments
  patch landing, or the landing order for the 0027 collision — those
  are MacBook's rulings (recorded in the P9 rebase plan and the
  Assessments diagnosis).
- It does not claim any leg is closed. Every "OPEN" above stays open
  until its evidence + Addendum exist.
