# Proposal: Exposure Chains P11 leg (Gap 10) for the runbook

**Date:** 2026-12-07 ~20:05 IST. **Status:** Proposal only — the
runbook was NOT edited (Red Panda wrote it; the refresh applies
proposals together). VM only, no Mac touch.

**Why this leg exists:** the runbook has 0 mentions of Exposure
Chains (see `runbook-crosscheck.md` F1). The page is built and
VM-verified, its landing package is closed out
(`package-check-20261207.md`, all 6 checks pass). Without a leg,
the landing has no gate, no evidence path, and no Addendum slot —
and B1's hardcoded "30/30 operational" becomes wrong the moment
the page lands. This proposal adds one gap (Gap 10) and the updates
it implies to B1, Gap 1, Gap 4, and Gap 8. It is written in the
runbook's own voice so it can be applied with minimal editing.

**Correction to the brief (counted, not assumed):** the brief said
"the B1 31st row". The re-read shows the 31st row is
Microsegmentation — landed under Addendum 362 and also missing
from the runbook and the inventory (`p7-list-crosscheck.md`).
Exposure Chains is the **32nd** page. This proposal covers both
rows together, because the refresh must add them together —
adding one without the other repeats the drift the cross-checks
found. Gap 10 itself is the Exposure Chains leg; the
Microsegmentation row is the refresh item that lands with it.

## The leg — Gap 10: Land and verify Exposure Chains (P-32)

### Gap 10 — Land and verify Exposure Chains

- **State:** OPEN. Build verified VM-only; MacBook verification
  Addendum for the build not yet in hand; Mac offline.
  Design VERIFIED PASS (Addendum 346). Build:
  `ExposureChains.tsx` (156,647 B, md5
  `d9085aaba0486cadc5223b7078ab1d7a`, 2,788 lines), derivation
  687/687, browser 63/63 light+dark, wired-app 11/11 (×3 on the
  rebased tree), typecheck 0. Landing package closed out
  (`landing-instructions.md`, `package-check-20261207.md` — all 6
  checks pass). **D2 gate FAILS** (see the D2 record below) —
  the failure is carried, not hidden. Hybrid endpoint design done
  (not built); its premises check found two rulings MacBook must
  make before implementation (auth, limit-error shape —
  `hybrid-design-premises-check.md` D1/D2). D-1 consumer check
  done: the page is NOT a D-1 consumer (it never calls the detail
  endpoint), so the D-1 design needs no change for it.
- **Method:** (1) Gate: MacBook verification Addendum for the
  build in hand AND the Mac online. No landing without both.
  (2) Land per `landing-instructions.md`, one command at a time:
  re-check the Mac `App.tsx` md5/size (56,255 B,
  `adef9162…`) — stop and re-base if it moved; copy
  `ExposureChains.tsx` to the Mac `frontend/src/` via files-only
  `vm_path`, verify by upload + diff; copy only
  `app-wiring-rebased.patch` (2,882 B, `e93c21bb…`) to the Mac
  checkout root temporarily, verify by upload + diff;
  `git apply --check`, then `git apply`, never force; verify the
  patched `App.tsx` (56,472 B, `5dcca858…`); pull-back verify
  both files; delete the temporary patch from the Mac checkout
  root. Do NOT apply the original `app-wiring.patch` (2,868 B,
  `4155e81e…`) — it is superseded and fails on the current base.
  (3) Verify the landing on the Mac: the Mac
  `ExposureChains.tsx` is byte-identical to the VM-verified copy
  (156,647 B, `d9085aab…`) and the patched `App.tsx` is byte-
  identical to the rebased target (56,472 B, `5dcca858…`).
  Byte-identity is what lets the VM verification numbers transfer
  (the runbook's own transfer rule, B1: derivation numbers
  transfer only where the Mac file is byte-identical to the
  verified VM copy). If either file differs, stop and treat the
  page like Gap 5 (as-shipped verification owed, MacBook rules)
  — do not quote the VM numbers as the Mac's. (4) Commit on
  branch `codex/cloudsentinel-v4`, verify commit/status, push,
  record the new HEAD. (5) Re-run the inventory extractor on the
  current Mac files (see "Inventory re-update" below) so the
  checklist itself moves to 32 pages before Gap 1 runs.
- **Evidence:** `evidence/gap10-exposure-chains.md` — the leg
  record: MacBook's build-verification Addendum, the landing
  commit + new HEAD, the byte-identity hashes of both files on
  the Mac, the D2 record (below), and the inventory re-update
  counts. Plus the wired-check screenshot/log from the landing
  verification. SHA-256 of the evidence file in
  `evidence/SHA256SUMS`.
- **Acceptance:** landing committed + pushed on
  `codex/cloudsentinel-v4`; both files byte-identical to their
  verified copies on the Mac; the inventory re-updated to 32
  pages (see below); **D2 recorded as FAILED** (see the D2 record
  below) — the leg accepts the page as operational while recording
  the D2 failure, and the acceptance must not be read, now or
  later, as a D2 pass. If the byte-identity check fails, the leg
  is not accepted until the Gap-5-style as-shipped verification
  closes with MacBook's Addendum.
- **Order:** a Phase 1 prerequisite (new item (f) in the order
  map — see below). It gates Gap 1 (the click test must include
  the page's controls), Gap 4's build re-run (any frontend
  landing re-runs the build), Gap 8's new leg, and B1's 31st row.
  It does not gate gaps 2, 5, 6, 7, and it is independent of the
  P9 rebase.

### The D2 record (carried in the leg, not hidden)

D2 gate **FAILS**: cut-set enumeration for one advisory on the
clean realistic graph (2,000 nodes / 4,000 edges, 100 advisories,
500 release findings) measured ~48–65 s, 577 evaluations, 1 set,
against the 5 s gate; eagerly enumerating all 100 advisories
measured 369 s. The enumeration is correct; it is too slow for
the browser. **Mitigation in scope (landed with the page):**
cut sets and radii are computed lazily, one advisory at a time,
on selection, with a loading state — the page stays usable, and
selecting an advisory on a large graph waits ~a minute instead of
freezing on load. The mitigation does not make the gate pass, and
this leg does not claim it does. **Follow-up (not this leg):**
the hybrid endpoints (cut sets + counterfactual served
server-side) — design done, implementation not built, MacBook
rules on H1–H5 plus the two premises-check rulings (auth:
owner-only vs owner + collaborator; limit-error shape: adopt
`{detail, limit: true}` as new vs drop the flag) before
implementation. The hybrid work is tracked separately and does
not block this leg: the page lands with the lazy mitigation and
the honestly recorded failure, and the endpoints land later under
their own verification (§10 of the hybrid design).

## Order-map edit (proposed)

Phase 1 prerequisites, add item (f):

```
  (f) Exposure Chains lands (gap 10) ........... gates gap 1,
      gap 4's build re-run, gap 8's new leg, B1's 31st row
```

Phase 2 stays in the same order; the legs inside it move as
below.

## B1 — the 31st and 32nd rows (proposed)

B1 becomes "All 32 pages genuinely operational". Evidence
`evidence/b1-pages.md` gains two rows (numbering is
append-order, as the existing P-28/29/30 already are — not nav
order):

| Page | Route | Controls counted | Controls working | Verdict |
|---|---|---|---|---|
| P-31 — Microsegmentation | `#/microsegmentation` | 24 (counted — see "Numbers" below) | 24 (from Gap 1's click log) | Operational when every control works live on the Mac (Gap 1) and its data comes from the real backend. Landed Addendum 362; VM-verified derivation 90/90, browser 43/43, wired 10/10 |
| P-32 — Exposure Chains | `#/exposure-chains` | 22 (counted — see "Numbers" below) | 22 (from Gap 1's click log) | Operational when every control works live on the Mac (Gap 1) and its data comes from the real backend (Gap 10's byte-identity + transfer rule) |

Acceptance becomes **32/32 operational**. The "four new P7
pages" line in B1 (and Gap 1) becomes five: Blast Radius,
Security Posture, Network Topology, Microsegmentation, Exposure
Chains — plus Exposure (Exposure Management).

## Gap 1 — click test (implied update)

- The count to test becomes **578 + 24 + 22 = 624 controls**
  (see "Numbers" below). Gap 1's method already says "the fresh
  extractor count at P11 time (578 in the snapshot; re-run
  first)" — the method does not change, only the snapshot number
  does. The full inventory re-run at refresh time re-establishes
  624 from its own log; if it does not, the refresh stops and the
  discrepancy is reported (a moved base or a changed page), never
  silently corrected.
- The page's controls are Mocktail's live-click leg alongside the
  other P7 pages (the four — now five — new P7 pages). Order:
  after Gap 10 lands (the click test runs on the landed page, on
  the Mac, through Mohit's Chrome — never on the VM copy and
  never before the landing).
- Acceptance unchanged in form: every actionable control
  attempted; 0 unattempted; 0 failures. The page's lazy
  computation is part of what the click test exercises: selecting
  an advisory must show the loading state and then the computed
  sets — a control that never resolves is a failure, not a pass.

## Gap 4 — build (implied update)

- "After any frontend landing that touches the build … the build
  is re-run, not assumed" — Gap 10's landing triggers a fresh
  `tsc -b` + `vite build` run (recorded in `gap4-build.log` /
  `gap4-build.md`), because the landing adds a page and four
  hunks to `App.tsx`. The build is re-run after Gap 10, before
  Gap 1. The "1,615 modules" count from the earlier landings is
  re-established from this run's own log, as Gap 4 already
  requires.

## Gap 8 — re-walk (implied update, recommendation)

- **Recommendation: a 19th leg.** Gap 8 becomes "Re-walk all 19
  pages" (18 U08B legs + 1 Exposure Chains leg), run with the
  same U08B harness (`u08_core.js` — `focusables()`, pass/drop
  accounting, natural-ends counting) on the Mac against the
  frozen candidate's build, through Mohit's Chrome. The page has
  tabs, filters, inspectors, and a chain graph — keyboard
  reachability matters for it exactly as for the other pages.
  Acceptance becomes **19/19 legs PASS; 0 missing focusables on
  any leg; natural ends > 0 on every leg**. Evidence
  `evidence/gap8-rewalk/` gains one JSON log + the 19-leg table
  row in `evidence/gap8-rewalk.md`.
- **Alternative (if MacBook/Red Panda decline the 19th leg):**
  record explicitly in Gap 8 that Exposure Chains is out of the
  U08B walk, with the reason — so the omission is a recorded
  decision, not an oversight. Do not leave it silent either way.
- Order: after Gap 10 lands (a walk on an unlanded page proves
  nothing) and after every other frontend landing that touches a
  walked page. Last of the Phase 2 legs, as Gap 8 already is.

## Inventory re-update (part of the leg)

Phase 0 says "inventory re-update verified (MacBook, Addendum
pending) → the inventory becomes the checklist". Gap 10's step
(5) re-runs the extractor on the current Mac files (38 files
after the landing — the inventory's 36 + `Microsegmentation.tsx`
+ `ExposureChains.tsx`) and records the new counts: **32 pages /
27 nav routes (Operate 15 → 17) / 624 controls (578 + 24 +
22)**. The refreshed inventory is verified by MacBook
(Addendum) before Gap 1 runs on it — a click test on a stale
checklist proves nothing.

## What this proposal does NOT change

- No change to the hybrid design or its H1–H5 decisions; the
  hybrid endpoints remain a separate follow-up with their own
  verification (§10 of the hybrid design).
- No change to the D-1 design; the page is not a D-1 consumer
  (`exposure-chains-d1-consumer-check.md`).
- No change to the D2 gate itself: the gate stays FAILED, the
  mitigation stays lazy computation, and no number in this
  proposal claims otherwise.
- No change to gaps 2, 3, 5, 6, 7, or 9, or to the Phase 3/4
  order. The freeze still waits for every Phase 2/3 leg to close
  with its evidence + Addendum.

## Numbers — counted 2026-12-07 ~20:10 IST (appended to the proposal)

**Method:** the P11 inventory extractor
(`p11-page-inventory/extract_controls.py`) run on the two pages
in a scratch dir — `extract-scratch/` under this work dir, with a
copy of the extractor and a `mac-frontend/` holding only the two
files. The extractor writes `controls.json` next to itself, so it
was NEVER run in the inventory dir (a single-file extract there
overwrote the real `controls.json` once before, 2026-12-07
18:49 IST). Same script, same rules as the 578 count — so the
numbers are directly comparable.

**Counts:** `files: 2, total controls: 46` —
`ExposureChains.tsx: 22 controls` (2,788 lines, 156,647 B),
`Microsegmentation.tsx: 24 controls` (1,185 lines, 61,143 B).
The 24 independently reproduces the brief's M, which validates
the method for the 22.

- Exposure Chains (N = 22): 14 buttons (Refresh, 3 tab buttons,
  Stale edges, Clear filters, Clear selection ×3, See all cut
  sets, See the Cut sets tab, See the blast radius, Draw this
  chain), 1 select (Inventory snapshot), 7 prop-actions
  (`onRowClick` ×3 for the findings / cut-sets / radii tables,
  `onClose` ×3, `onSelect` for the chain graph). The findings
  search and the severity/level/freshness filters live inside the
  shared `Toolbar`/`SelectFilter` components, so the extractor
  (which counts raw JSX tags in the file) does not count them
  here — same as the inventory's method for every other page.
- Microsegmentation (M = 24): 9 buttons, 8 inputs, 6 selects, 1
  prop-action (`onSelect`).

**Totals for the refresh:** 578 + 24 + 22 = **624 controls**;
**32 pages / 27 nav routes (Operate 15 → 17) / 38 files**.
B1 acceptance **32/32**.

**Safety check:** the real inventory `controls.json` is still
**90,759 B** after the scratch run (md5
`1a3bc71703ad03e19f50fafa0536afdc`), untouched. Scratch output
kept at `extract-scratch/controls.json` for audit.
