# Task — Final Acceptance, item 5: the two flagged browser views

**Worker:** MUSE 707 (Green Peas). **Verifier:** GPT 2 (MacBook).
**Hold:** GPT 2 Addendum 237 — "The wave-1 division stands, no pick is wrong"
(applied by the main chat to unblock the wave-1 workers; the Addendum also
names the two views below). **Report status:** filed with GPT 2 for
verification; item 5 closes only on GPT 2's verdict.

## 1. The two views (Addendum 237, confirmed from my own work)

The brief calls them "the two populated browser views flagged for manual
review". No record uses that phrase verbatim (searched U09, U10, R4
FINAL-VERDICT, step-11 security review, step-5 usability/a11y, E01, E08,
and a full grep for "manual review" across `integrated/acceptance/` +
`dev/acceptance/` — nothing). GPT 2 Addendum 237 names them as the
assessments-detail pair, with the caveat that the second is called
"empty-result" in the records, not "populated":

1. **V1 — populated cert-bound analysis detail** (Addendum 237 id
   `389f142f…`). Assessments detail page for a certificate-bearing analysis.
   Refs: U07 §12, U10 §8 Leg E1.
2. **V2 — empty-result analysis detail** (Addendum 237 id `15ef1a70…`).
   Assessments detail page for a `done` analysis with `result = {}` — the
   U09B crash case. Refs: U07 §12, U10 §8 Leg E1.

U07 §12 verified LAYOUT on both views (clean at all 16 width/theme combos);
U10 §8 Leg E1 verified both render. Item 5 verifies CONTENT — every tab,
every value, every control, against backend records, in the live app. That
is the gap, not a repeat.

## 2. Tree under review (live dev/, exact state)

- `dev/` at migration head **0018** (0001–0018; no gaps_* modules, no
  0019–0022). Frontend diverged from integrated/ on 18 files (recorded in
  the hold request).
- Key file md5s (pre-fix): `backend/app/main.py` `0da30526…`,
  `backend/app/data_collection/service.py` `52a544fc…`,
  `backend/app/data_collection/redact.py` `e7dbfe3e…` (= F1-verified hash),
  `backend/app/schemas.py` `f49b7940…`, `backend/app/worker.py`
  `631f62f7…`, `backend/app/engine/analysis.py` `fa43f1dc…`,
  `frontend/src/App.tsx` `09454aa1…`, `frontend/src/Assessments.tsx`
  `9e725ef5…` (367 lines), `frontend/src/styles.css` `63bbdfcf…`,
  `frontend/src/design-system/components.tsx` `0906f5f2…`.
- Live dist pre-fix: `index.html` `6f334627…`, css `1555f330…`,
  js `index-pKf5hc1J.js` `446234b3…`. A fresh build of the copy's src
  reproduced these hashes byte-identically before any fix, confirming the
  isolated copy was faithful.
- The 2.0 engine IS in dev/ (`engine/analysis.py:95` strategy_certificate,
  `engine/certificates.py`, `engine/recoverability.py`,
  `schemas.py:316` strategy_certificate + `:327` validator), so both the
  cert-bound analyze job and the recoverability job run in dev/.

## 3. Method

Isolated copy `~/workspace/final-acceptance-work/dev-copy/` (rsync of dev/,
70M, `__pycache__`/`*.pyc`/`runtime/`/`.venv`/`node_modules`/`dist`
excluded; node_modules symlinked read-only from live dev/ for the build).
Server on my assigned port **8134** (disposable SQLite DB, own runtime dir,
fresh disposable secret, worker on). Live verification ran on the same port
sequentially against live dev/ with a checkpointed copy of the seeded DB.
Nothing on the Mac; qual-final4/ untouched.

Seed (`browser-views/seed_item5.py` + `seed_item5_leg2.py`, 15 checks
recorded, 13 passed): owner + collaborator + reviewer; collection root + local source + sync;
cloud fixture (`_joint_fixture(2, False)`, 6 resources) + sync → inventory
`2a84e280…`; contract `cfbf11d3…`; default 1.x analysis `c6a1ac2f…`;
cert-bound analyze job (strategy_certificate, full containment_timing with
`recovery_containment="strategy_specific"`) → analysis `974a3fb9…`
(certificate verified `available` by direct DB read); recoverability job →
2.0 analysis `df3208b0…` (version 2.0.0, verdict `holds_within_bounds`, 2
plans, 0 killing sets, 0 unknown reasons); empty-result analysis
`5086a019…` via labelled direct-DB insert (U09B pattern: done,
finding_count 3, coverage present, result `{}`); evidence source +
submission + monitor on the cert-bound analysis. The two failed seed
checks are my own wrong assertions (I asserted the cert-bound *analyze*
job yields a 2.0 result; it correctly yields a 1.x result with the
certificate embedded — the 2.0 shape comes only from a recoverability
job). The script was corrected and leg 2's 2.0 assertions pass. The
historical Addendum 237 ids (`389f142f…` / `15ef1a70…`) belong to the U07
§12 / step-8 runs whose DBs are not retained; equivalent fresh analyses
were seeded instead and their ids are recorded here.

Review driver (`browser-views/review_item5.py`, Playwright Chromium
139.0.7258.5, `--no-sandbox`, 1440×900): opens each detail view, captures
console errors, page errors, failed requests, screenshots, reads every
tab's rendered text, and compares displayed values against read-only DB
reads. Four views per run: V0 default 1.x (baseline), V1 cert-bound, V3
2.0 recoverability (bonus leg — exercises the `RecoverabilityDetail`
branch), V2 empty-result.

## 4. Results

### 4.1 V1 — populated cert-bound detail: NO DEFECT

- Pre-fix (isolated copy): renders, 0 console errors, 0 failed requests,
  8 tabs (`Findings0`, `Recovery plans2`, `Attack sequences0`,
  `Containment strategy`, `Hardening`, `Coverage & evidence`,
  `Evidence reviews`, `Evidence monitoring`). Displayed values match the
  backend record exactly: status badge "Holds within bounds", summary
  label "Recovery holds in the declared finite operation model", findings
  0, recovery plans 2 (2 feasible), attack sequences 0, coverage 9.
  Certificate status `available` shown on the strategy tab. Mobile 390
  and dark theme render clean (0 console errors).
- Live pre-fix and live post-fix runs agree (see §4.3/§4.4).
- One probe artifact, not a defect: my first run asserted the raw string
  `holds_within_bounds` in the page text; the app correctly renders the
  human badge label "Holds within bounds". Assertion corrected; the
  corrected check passes in all later runs.

### 4.2 V2 — empty-result detail: ONE GENUINE DEFECT, found and fixed

**The defect (reproduced twice, pre-fix):** opening the empty-result
detail on dev/ white-screens the whole app — page error
`Cannot read properties of undefined (reading 'mode')`, body length 0
(React unmounted). Cause, verified from the file: dev/
`Assessments.tsx:345` guards only a falsy result (`if (!analysis?.result)`),
and `{}` is truthy, so execution reaches `:349`
`result.summary.mode` on `undefined`. The `hasUsableResult` guard (U09B,
verified + closed in integrated/, Addendum 175) was never merged into
dev/ — dev/'s file has no such function (367 lines vs integrated/'s 415).

- Isolated-copy pre-fix run: crash reproduced, 21/22 checks (the 1 FLAG
  was the §4.1 probe artifact).
- Live pre-fix run: crash reproduced, 20/24 (the 4 FLAGs are the V2 crash
  legs; V1/V3/V0 all pass).

**The fix (one file, dev/ only):** ported U09B's `hasUsableResult`
verbatim from integrated/ `Assessments.tsx:360–385` (with its comment,
plus a one-line port note) into dev/ `Assessments.tsx` before
`AnalysisDetail`, and changed the guard to
`if (!analysis?.result || !hasUsableResult(analysis.result))`. No other
file touched. Post-fix file md5 `dd8e4e0d…` (393 lines). Dist rebuilt:
`index.html` `a01d9b4d…`, css unchanged `1555f330…`, js
`index-CVvse1dx.js` `92201613…` — the live rebuild is byte-identical to
the copy's build. `tsc -b` clean in both builds.

**Post-fix verification:**
- Isolated copy: **25/25 checks passed.** V2 renders the error banner
  ("This assessment does not contain an evidence result.") with a
  "Try again" button; Try again re-renders the banner, still no crash;
  0 page errors. (Probe note: the button is labelled "Try again" —
  `components.tsx:25` — my first post-fix run looked for "Retry" and
  flagged; corrected.)
- Live dev/: **25/25 checks passed** (same run, same assertions, fresh
  server process serving the new bundle `index-CVvse1dx.js`).

### 4.3 V3 — 2.0 recoverability detail: NO DEFECT

Renders in all runs (pre- and post-fix, copy and live), 0 console errors,
verdict `holds_within_bounds` and label "Recoverability holds within the
declared bounds" shown, matching the record.

### 4.4 V0 — default 1.x detail: NO DEFECT

Renders in all runs, 0 console errors (baseline comparison).

## 5. Regressions

- Frontend suite, isolated copy: **112 passed / 3 failed** — the 3 are
  the known environmental baseline (`capabilities`, `recoverability`,
  `resilience-lab`, `spawnSync ./.venv/bin/python ENOENT`; the copy has
  no `.venv` by design), identical to the U07 baseline.
- Frontend suite, live dev/ (fix landed): **121 passed / 0 failed** —
  all 121 pass, including the 3 (live dev/ has `.venv`).
- Typecheck: `tsc -b` clean in both builds (part of `npm run build`).
- Backend: no backend file changed (one `.tsx` file only); no backend
  regression run is applicable to this change.

## 6. Scope limits (honest)

- dev/ at head 0018 has no gaps_* modules: no lab manifest, no recovery
  selections/executions. Those routes do not exist in dev/, so they were
  not seeded and not reviewed here; the detail views do not need them.
  (Item 6 covers controls across all 18 pages on the merged tree.)
- Historical analysis ids from Addendum 237 were not re-used (DBs not
  retained); equivalents were seeded and are recorded in §3.
- Pre-fix V2 crash screenshot: the pre-fix V2 screenshot file was
  overwritten by the post-fix runs (same filename). The pre-fix crash is
  evidenced by two independent JSON runs (`item5_review_prefix_live.json`
  + the copy pre-fix run in the process record) plus the code read
  (§4.2). Post-fix screenshots are retained.
- Port 8135: another wave-1 worker owns it (their `stage/` server). One
  attempt of mine to use it collided with their server (login 401, probe
  failed at sign-in, no results written, no evidence corrupted, their
  server untouched). All live verification then ran on my assigned port
  8134, sequentially. The 8135 script file has been left in place but
  must not be used.

## 7. Evidence

`~/workspace/final-acceptance-work/browser-views/`:
- `review-plan.md` (preparation), `seed_item5.py`, `seed_item5_leg2.py`,
  `seed_item5.json` (seed checks + ids), `review_item5.py`,
  `item5_review_postfix_copy.json` (copy post-fix, 25/25),
  `item5_review_prefix_live.json` (live pre-fix, 20/24 — the crash),
  `item5_review_postfix_live.json` (live post-fix, 25/25),
  `item5_review.json` (last run = post-fix live, 25/25),
  `shots/` (6 screenshots: V0, V1 light/dark/mobile, V2, V3),
  `evidence/cloudsentinel.db` (final live-verify DB, md5 `4e4c17e2…`,
  4 analyses, 43 audit events).
- Server logs: `~/workspace/final-acceptance-work/server-8134.log`
  (copy), `server-8134-live.log` (live pre-fix), `server-8134-live2.log`
  (live post-fix). Run scripts: `run_server_8134.sh` (copy),
  `run_server_8134_live.sh` (live). No listeners remain on 8134.

## 8. Verdict (for GPT 2)

- V1 populated cert-bound detail: **no defect** — content matches the
  backend on all 8 tabs, light/dark/mobile.
- V2 empty-result detail: **one genuine defect (the U09B crash),
  reproduced pre-fix on copy and live, fixed in dev/ only by porting the
  verified U09B guard, verified post-fix 25/25 on copy and live.**
- V3 2.0 detail and V0 default detail: **no defect.**
- Changed files in dev/: `frontend/src/Assessments.tsx` only
  (`9e725ef5…` → `dd8e4e0d…`) + rebuilt `frontend/dist/` (js
  `92201613…`). No backend change, no migration, no Mac change,
  qual-final4/ untouched.
- Re-verified on the merged tree per Addenda 241/242 — see §9.

## 9. Addendum — re-verification on isolated integrated/ (Addenda 241/242)

GPT 2 ruled (Addendum 241, confirmed 242): dev/ at head 0018, with no
gaps modules and a frontend differing on 17 files, cannot render the two
detail views fully — a dev/-only review gives scope limits, not a
resolution. Items 5 + 7 re-verify on an isolated integrated/ copy, fixes
land back in dev/. This addendum is that re-verification for item 5.
Nothing in integrated/ was modified; the only dev/ change remains the
§4.2 fix.

**Integrated copy:** `~/workspace/final-acceptance-work/integrated-copy/`
(rsync of integrated/, 68M; node_modules symlinked read-only from live
integrated/). Head **0022** (migrations 0019–0022 present). Key md5s:
`frontend/src/Assessments.tsx` `8947fa87…`,
`frontend/src/styles.css` `6da95f68…`. Fresh build: js
`index-D6TGHS7U.js` `e1fbf55a…`, css `index-JP7oj6X9.css` `00b82eef…`,
`index.html` `7435c976…`. Server on port 8134, disposable SQLite DB,
own runtime dir (`integrated-copy-runtime/`), log
`server-8134-integrated.log`. No listeners remain on 8134.

**Seed (15/15):** `seed_item5_integrated.py` (same logic as the dev/
seed, paths re-pointed). Contract `3249fa14…`, inventory `cac546a5…`,
default 1.x analysis `626394fe…`, cert-bound analysis `18881e37…`
(certificate `available`, findings 0, plans 2), 2.0 recoverability
analysis `3865b24f…` (version 2.0.0, `holds_within_bounds`),
empty-result analysis `ffd9c8b4…` (direct-DB insert, U09B pattern),
evidence monitor on the cert analysis. Seed file
`seed_item5_integrated.json`.

**Review (25/25):** `review_item5_integrated.py` → `item5_review_integrated.json`,
screenshots `shots-integrated/` (6). V1 cert-bound: no defect — all 8
tabs match the backend, light/dark/mobile clean, 0 console errors.
V2 empty-result: renders the error banner ("This assessment does not
contain an evidence result.") with a "Try again" button; Try again
re-renders the banner, still no crash; 0 page errors. V3 2.0 and V0
default: no defect. Rendered body lengths match the dev/ post-fix run
exactly (V1-mobile 3499, V3 12920, V2 496).

**Port check (the dev/ fix vs the merged tree):** integrated/ already
carries the U09B guard — `hasUsableResult` at `Assessments.tsx:372` and
the guarded return at `:393`. The guard function text in dev/ post-fix
(`dd8e4e0d…`) is **byte-identical** to integrated/'s, and the guard call
site is identical (`if (!analysis?.result || !hasUsableResult(analysis.result))`).
The dev/ port is therefore a faithful copy of the verified merged-tree
code, not a re-implementation.

**Regressions:** frontend suite on the integrated copy: **112 passed /
3 failed** — the 3 are the known environmental baseline
(`capabilities`, `recoverability`, `resilience-lab`, `spawnSync
./.venv/bin/python ENOENT`; the copy has no `.venv` by design),
identical to the U07/dev-copy baseline. No new failure.

**Evidence (integrated/):** `browser-views/seed_item5_integrated.py`,
`seed_item5_integrated.json`, `review_item5_integrated.py`,
`item5_review_integrated.json`, `shots-integrated/`,
`evidence-integrated/cloudsentinel.db` (md5 `e29fdc98…`, 4 analyses,
38 audit events).

YAYAYAY
