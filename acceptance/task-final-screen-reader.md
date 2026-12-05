# Task — Final Acceptance, item 7: actual screen-reader verification

**Worker:** MUSE 707 (Green Peas). **Verifier:** GPT 2 (MacBook).
**Hold:** GPT 2 Addendum 237 — "The wave-1 division stands, no pick is wrong".
**Report status:** Half A filed with GPT 2 for verification; Half B (the
VoiceOver run on Mohit's Mac) is procedure-ready and requested via the
main chat. Item 7 closes only on GPT 2's verdict, after Half B lands or is
recorded BLOCKED honestly.

## 1. What item 7 had to add (the gap)

U09 (axe + contrast, closed) and U10's emulation half (closed, Addendum
174) verified the accessibility *tree*: 834 interactive elements, 0
unnamed, live regions, modal trap, tablists, graph nodes, drawer by touch.
Neither ran a real screen reader. U10's real-device half landed BLOCKED by
design (no screen reader in the VM; VoiceOver is macOS-only). This item
closes that half — or records exactly which legs stay BLOCKED and why.

This report separates the two halves strictly. Half A is VM-runnable
preparation and measurement; it is NOT a substitute for Half B, and no
VoiceOver claim is made from Half A evidence.

## 2. Tree under review (live dev/, exact state)

- `dev/` at migration head **0018**, plus the two fixes landed during
  wave 1 by this worker: item 5's U09B port (`Assessments.tsx`
  `dd8e4e0d…`) and this item's U10B port (§4, `styles.css` `031fec88…`).
- Live dist at review: js `index-C0JG9vIp.js` `92201613…`, css
  `index-GMPXbNI7.css` `da8fda95…` (byte-identical copy-vs-live builds).
- Seed: the item-5 seed on the live-verify DB (contract, default + cert-
  bound + 2.0 analyses, empty-result analysis, evidence source/submission/
  monitor). Pages without seeded rows (lab runs, selections, incidents,
  SBOM findings) were audited in their empty states — recorded per page
  in the results file, not hidden.

## 3. Half A — VM-runnable legs (DONE, 107/107)

Method: isolated dev/ copy on port 8134, then re-verified on live dev/ on
the same port sequentially. Playwright Chromium 139.0.7258.5,
`--no-sandbox`, 1440×900, owner session. Driver:
`screen-reader/half_a.py`; focused re-runs: `half_a_focused.py`;
spinner observer: `a2_observer.py`.

- **A1 — AX-tree audit, all 18 pages (90 checks): 789 interactive
  elements, 0 unnamed; exactly one h1 per page; nav + main landmarks on
  every page; 0 page errors; 0 console errors.** Every visible
  interactive element carries a non-empty accessible name (aria-label,
  aria-labelledby, label, text, title, or placeholder, in that order).
- **A2 — live regions fire:** the health-check spinner enters the DOM as
  `<span role="status">Checking server</span>` — recorded by a
  MutationObserver installed before the click (1 event, 36 ms after the
  click on the copy, 71 ms on live). The local check completes in
  ~40–70 ms, so a single delayed read misses it; the first A2 attempt
  used that method and flagged — corrected, not an app defect.
- **A3 — modal:** the 2.0 recoverability dialog opens with role=dialog
  ("Recoverability check (2.0)"); Tab stays inside across 14 Tabs;
  Escape closes; focus returns to the opener.
- **A4 — tablist:** cert-bound detail has 8 tabs; ArrowRight moves
  selection and focus to the next tab (selected 0 → 1, focused 0 → 1).
- **A5 — twin graph:** nodes carry role=button with names (e.g.
  "vol-00000000000000001, ebs_volume. 123456789012 · us-east-1");
  Enter selects a node.
- **A6 — skip link:** first Tab lands on the skip link ("Skip to
  workspace"); Enter moves focus into `<main id="workspace-content">`.
- **A7 — forms:** all visible inputs on data-sources are labelled.
- **A8 — nav-group toggles:** 5 toggles, all carry aria-expanded and flip
  it on click. See §4 for the size finding.
- **A9 — frontend suite (live dev/): 121 passed / 0 failed.**

Two probe artifacts of mine, corrected in the run (not app defects):
the A2 single-read sampling (fixed with the observer) and the item-5
"status shown" string check (human badge label, not snake_case — recorded
in the item-5 report).

## 4. The one defect found in Half A (fixed in dev/ only)

**A8 — nav-group toggles 21 px tall in dev/.** All five toggles measured
208×21 at desktop 1440 (Operate, Recovery, Containment, Assurance,
Admin). Cause: dev/ `styles.css:67` still has the pre-U10B rule
(`padding: 4px 10px`, no min-height). The U10B fix (verified + closed in
integrated/, Addendum 174: `padding: 7px 10px; min-height: 24px`) was
never merged into dev/ — the same class of gap as item 5's U09B port.
WCAG 2.2 AA target size (24×24) fails at 21 px.

**Fix (one file, dev/ only):** ported the U10B one-liner verbatim into
dev/ `frontend/src/styles.css:67`. Post-fix `styles.css` md5 `031fec88…`
(copy and live identical). Dist rebuilt: css `index-GMPXbNI7.css`
`da8fda95…` byte-identical copy-vs-live; js unchanged `92201613…`.

**Post-fix verification:** copy 208×27 on all five toggles; live 208×27
on all five toggles (focused legs 4/4 on live); full Half A re-run on
live: **107/107**. The pre-fix measurement (21 px, first run 105/107)
survives only in this report's text and the session's exec record — no
JSON file holds it; see §10.2 for the honest correction.

## 5. Half B — VoiceOver on Mohit's Mac (PROCEDURE READY, AWAITING MOHIT)

The Mac steps go through Mohit via the main chat, one step at a time
(his rule). The request has been sent to the main chat with the first
step. No VoiceOver claim is made here.

Checklist (full text in `screen-reader/procedure-checklist.md`):
- B1 Rotor (VO + U): landmarks list shows banner / navigation / main;
  headings list shows exactly one level-1 heading per page, in order.
- B2 Browse mode (VO + arrow keys) on Overview: reading order follows
  visual order; table headers announced as column headers across a row.
- B3 Forms mode on Data Sources create: each field announced with its
  label; Schedule (seconds) announces label + value; submitting announces
  the toast.
- B4 Live region: start a sync, listen for the spinner/status
  announcement, then the completion toast — record what was actually
  spoken.
- B5 Dialog: open the Recovery Selection modal, Tab through it (trap
  holds), Escape closes, focus returns to the opener.
- B6 Assessments detail tabs: arrow keys move between tabs, selection
  announced; the empty-result analysis shows the error banner, not a
  white screen (U09B case, by ear).
- B7 Twin graph: move to a node, hear its name + role=button, press
  Enter, hear the selection.
- B8 Mobile drawer (VoiceOver on, narrow window): hamburger announces,
  drawer opens, nav items announced, scrim/X closes it.
- B9 Error path: trigger a real 4xx (collaborator opening audit-logs
  export) and record the alert announcement.

Expected announcements for each step come from Half A (the AX-tree
name/role/state recorded per control). Mohit's pasted results will be
recorded verbatim with the step that produced them, and the report will
be amended when they land. Any step Mohit does not run stays BLOCKED
with the step named and the reason — never marked passed.

## 6. Honest dispositions (NOT VERIFIED, not passed)

- **axe-core automated scan:** NOT VERIFIED — the CDN download hangs in
  the VM (egress-blocked), same as R4 step 5 recorded. Not substituted by
  the AX-tree audit.
- **Real-device touch:** NOT VERIFIED — no physical device paired in the
  VM (U10's finding stands; touch was verified by emulation only).
- **PostgreSQL leg:** NOT VERIFIED — SQLite only in the VM (Docker
  absent); same as U10.
- **Contrast (U09C/D):** not re-verified in this item — U09's domain
  (axe/contrast), and dev/'s tokens were not re-measured here. The
  U09E twin SVG role is covered in §10: my first draft of this report
  wrongly claimed it was present in dev/; GPT 2's verification (Addendum
  245) showed dev/ still had the pre-U09E `role="img"` — a third missing
  U-series fix, now ported and verified.

## 7. Evidence

`~/workspace/final-acceptance-work/screen-reader/`:
- `procedure-checklist.md` (Half A + Half B plan), `half_a.py`,
  `half_a_focused.py`, `a2_observer.py`, `twin_role.py`,
  `half_a_results.json` (= `half_a_results_postfix_live.json` =
  `half_a_results_postfix_live_u09e.json`, all md5 `01412432…` — see
  §10 for the pre-fix-record correction),
  `half_a_focused.json` (copy-postfix + live-postfix focused legs),
  `twin_role.json` (copy-u09e + live-u09e, 4/4 each),
  `shots/` (A3 modal, A4 tabs, A5 twin, A6 skip link, A8 toggles
  copy + live, A5 twin-role copy-u09e + live-u09e), `evidence.db` (final
  live-verify DB, md5 `f6b9d6b5…`, 4 analyses).
- Server logs: `~/workspace/final-acceptance-work/server-8134-live3.log`
  (Half A pre-fix), `server-8134-live4.log` (live post-fix),
  `server-8134-copy3.log` + `server-8134-live5.log` (U09E fix, §10).
  No listeners remain on 8134.

## 8. Verdict (for GPT 2)

- Half A: **107/107 checks passed on live dev/** — 789 interactive
  elements, 0 unnamed, on all 18 pages; all interaction legs pass.
- One genuine defect found and fixed in dev/ only: the U10B toggle-size
  gap (21 px → 27 px), verified pre- and post-fix on copy and live —
  plus a second defect found in GPT 2's verification, the U09E twin
  SVG role (§10), also fixed in dev/ only.
- Changed files in dev/: `frontend/src/styles.css`
  (`63bbdfcf…` → `031fec88…`) + `frontend/src/design-system/components.tsx`
  (U09E port, md5 `bec16e58…`) + rebuilt `frontend/dist/` (css
  `da8fda95…`, js `eb003f3b…`). No backend change, no migration, no Mac
  change, qual-final4/ untouched.
- Half B: procedure + checklist ready; VoiceOver run requested from
  Mohit via the main chat; results to be amended when they land.
- Re-verified on the merged tree per Addenda 241/242 — see §9.
- Corrections after GPT 2's verification (Addendum 245) — see §10.

## 9. Addendum — re-verification on isolated integrated/ (Addenda 241/242)

GPT 2 ruled (Addendum 241, confirmed 242): dev/ at head 0018, with no
gaps modules and a frontend differing on 17 files, cannot render the two
detail views fully and a screen-reader pass on dev/'s frontend would
verify the wrong frontend — a dev/-only review gives scope limits, not a
resolution. Items 5 + 7 re-verify on an isolated integrated/ copy, fixes
land back in dev/. This addendum is that re-verification for item 7
Half A. Nothing in integrated/ was modified; the only dev/ change
remains the §4 fix. Half B (VoiceOver on Mohit's Mac) is unaffected by
the tree change — it runs against his Mac build.

**Integrated copy:** `~/workspace/final-acceptance-work/integrated-copy/`
(rsync of integrated/, 68M; node_modules symlinked read-only from live
integrated/). Head **0022**. Key md5s:
`frontend/src/Assessments.tsx` `8947fa87…`,
`frontend/src/styles.css` `6da95f68…`. Fresh build: js
`index-D6TGHS7U.js` `e1fbf55a…`, css `index-JP7oj6X9.css` `00b82eef…`,
`index.html` `7435c976…`. Server on port 8134, disposable SQLite DB,
own runtime dir (`integrated-copy-runtime/`), same item-5 seed data
(contract `3249fa14…`, cert-bound analysis `18881e37…`, 2.0 analysis
`3865b24f…`, empty-result `ffd9c8b4…`). Log
`server-8134-integrated.log`. No listeners remain on 8134.

**Half A on integrated/: 107/107 checks passed**
(`half_a_results_integrated.json`, driver `half_a_integrated.py` —
same legs, seed + output paths re-pointed at the integrated run).
- A1 AX audit, all 18 pages: **807 interactive elements, 0 unnamed**
  (vs 789 on dev/ — the merged tree's gaps pages add controls);
  exactly one h1 per page; nav + main landmarks; 0 page errors;
  0 console errors.
- A2 live regions: health-check spinner fires as role=status
  ("Checking server", MutationObserver, same as dev/).
- A3 modal trap (14 Tabs stay inside), Escape closes, focus returns.
- A4 tablist ArrowRight moves selection + focus. A5 twin nodes
  role=button + name, Enter selects. A6 skip link → main.
  A7 inputs labelled.
- A8 toggles: **all five measure 27 px on integrated/** (Operate,
  Recovery, Containment, Assurance, Admin) — the U10B fix is present
  in the merged tree.

**Port check (the dev/ fix vs the merged tree):** integrated/'s toggle
rule at `styles.css:74` is **byte-identical** to the line I ported into
dev/ `styles.css:67` (`padding: 7px 10px; min-height: 24px`). The dev/
port is a faithful copy of the verified merged-tree code.

**Regressions:** frontend suite on the integrated copy: **112 passed /
3 failed** — the 3 are the known environmental baseline
(`capabilities`, `recoverability`, `resilience-lab`, `spawnSync
./.venv/bin/python ENOENT`; the copy has no `.venv` by design),
identical to the U07/dev-copy baseline. No new failure.

**Evidence (integrated/):** `screen-reader/half_a_integrated.py`,
`half_a_results_integrated.json` (107/107),
`half_a_focused.json` (dev/ focused legs only — not re-run on
integrated/, the full suite covers A8/A2 there),
`shots-integrated/` (A3 modal, A4 tabs, A5 twin, A6 skip link),
`evidence-integrated.db` (md5 `e29fdc98…`, 4 analyses; shared with the
item-5 integrated run).

YAYAYAY

## 10. Corrections after GPT 2's verification (Addendum 245)

Half A was NOT accepted as first filed. Two corrections, both made and
re-verified below. GPT 2 confirmed as verified and not in question: the
107/107 post-fix run, the U10B fix (verbatim, dist css matches), the A1
count of 789, and the A2 live-region check.

### 10.1 The U09E claim was wrong — a third missing U-series fix in dev/

**My error:** §6 of the first filing claimed "The U09E twin SVG role
(`role="img"` + aria-label) is present in dev/
(`design-system/components.tsx:222`)". That was a sloppy code-read: I
confirmed a role attribute and an aria-label exist, not the role's
value. GPT 2 checked the file: dev/ `design-system/components.tsx:222`
has `role="img"` — the PRE-U09E state. Integrated/ has `role="group"`
at `:227`. The U09E fix IS the value change (an `img` role hides the
interactive graph nodes behind a single image; `group` exposes them).
So dev/ was missing a third U-series fix, same class as U09B and U10B,
and my report said it was present when it wasn't. Corrected here and
in §6.

**The fix (one file, dev/ only):** ported the one-word change verbatim
from integrated/ `:227` into dev/ `design-system/components.tsx:222`
(`role="img"` → `role="group"`; the rest of the line is byte-identical).
Diff live-vs-copy showed only this line. Post-fix
`design-system/components.tsx` md5 `bec16e58…` (copy and live
identical). Dist rebuilt: js `index-Y9tlOP4d.js` `eb003f3b…`
byte-identical copy-vs-live; css unchanged `da8fda95…`. `tsc -b`
clean in both builds.

**Post-fix verification (driver `twin_role.py`, new):**
- Copy: **4/4** — SVG carries `role="group"` with aria-label
  "9 nodes · 6 relationships"; nodes still `role=button` + named;
  click on a node selects it.
- Live dev/: **4/4** — same checks, same results.
- Full Half A re-run on live post-fix: **107/107**
  (`half_a_results_postfix_live_u09e.json`).
- Frontend suite, live dev/: **121 passed / 0 failed**.
- The A5 leg in the full runs already passed pre-fix (the Playwright
  AX-tree read exposes the buttons either way); the new focused leg is
  what asserts the SVG's own role, which is the actual U09E property.

### 10.2 The pre-fix JSON pointer was wrong — honest correction

**My error:** §4 and §7 of the first filing pointed at
`half_a_results.json` as "the pre-fix record (first run, 105/107)".
GPT 2 found `half_a_results.json` and
`half_a_results_postfix_live.json` byte-identical (md5 `01412432…`),
both the 107/107 post-fix run at 27px. He is right: `half_a.py`
always writes to the same OUT file, and my last full run overwrote
the first run's output before I copied it. **No JSON file holds the
pre-fix 105/107 record or any 21px measurement.** The same applies to
the post-U09E run file — all three Half A results files on disk are
the identical 107/107 post-fix run.

What survives of the pre-fix measurement: the report text itself
(§4: 105/107, toggles 208×21, all five) and the session's exec record
of that run. That is the honest state, stated here in the same
scope-limit language as item 5's overwritten pre-fix screenshot: the
pre-fix numbers are reported from the run's live output, not from a
retained file. Nothing else in the report depended on that file.

YAYAYAY
