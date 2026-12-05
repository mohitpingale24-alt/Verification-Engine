# Wave-2 follow-up fix — 1.0 analysis detail: invalid `?tab` falls back to Findings

GPT 1 (Mocktail) — follow-up to wave-2 fix group 3 (B1/B2), from the group-3
report line 62 and GPT 2's Addendum 264. Hold confirmed — Addendum 266.
Fixes in dev/ only; verified on an isolated integrated/ copy with the fix
copied in; separate test DBs/runtimes; port 8142. qual-final4/ untouched,
the Mac untouched.

## 1. The defect

On a 1.0 analysis detail, `?tab=jobs` renders an empty panel: the tab bar
shows no active tab and the panel body is empty. Any other invalid `?tab`
value (`?tab=bogus`) does the same. The 1.0 tab list has no jobs entry and no
jobs branch, so the tab state points at a tab that does not exist.

Code read (verified from the files, confirmed by GPT 2 in Addendum 266):

- `AnalysisDetail`, `dev/frontend/src/Assessments.tsx:366`:
  `useState(initialTab ?? 'findings')` — any `?tab` value is accepted
  verbatim. With `?tab=jobs`, tab is `'jobs'`, but the tabs array (`:377`)
  has only the 8 keys findings/recovery/attacks/strategy/hardening/
  evidence/reviews/monitoring, and there is no `tab === 'jobs'` branch.
- The two sibling consumers already guard by allowlist: the Assessments
  list (`:20`, `initialTab === 'jobs' ? 'jobs' : 'results'`) and the 2.0
  detail (`Recoverability.tsx:90`, the group-3 fix,
  `initialTab === 'jobs' || initialTab === 'reviews' ? initialTab :
  'results'`). The 1.0 detail was the only unguarded one — `initialTab`
  reaches exactly three places.
- `App.tsx:199` passes `route.tab` straight through and
  `key={route.id-route.tab}` remounts the detail on tab change, so the
  `useState` initial value is the whole mechanism; no sync effect is needed.

## 2. The fix (one line, dev/ only)

`dev/frontend/src/Assessments.tsx:366` only:

```tsx
// Tab fallback (wave-2 follow-up to B1/B2): an unknown ?tab value falls back
// to findings instead of rendering an empty panel. The two sibling views
// already guard by allowlist (Assessments list, RecoverabilityDetail); the
// 1.0 detail was the only unguarded one. No jobs tab is added here.
const [tab, setTab] = useState<string>(['findings', 'recovery', 'attacks', 'strategy', 'hardening', 'evidence', 'reviews', 'monitoring'].includes(initialTab ?? '') ? initialTab ?? 'findings' : 'findings'), [hardening, setHardening] = useState(false);
```

The URL keeps the invalid value; the page renders the default tab — the
same behaviour as the two guarded siblings. **No jobs tab is added to the
1.0 detail** (B1/B2 as filed are 2.0-only); this is the tab-fallback scope
only.

## 3. Verification

### 3.1 Typecheck + frontend suite

- dev/: `tsc -b` exit 0; `node --test tests/*.test.mjs` **124/124**
  (121 pre-existing + the 3 group-3 tests).
- Isolated integrated/ copy with the fix copied in: `tsc -b` exit 0;
  suite **124/124** (the copy's own 121 tests plus the group-3 test file,
  which is part of the group-3 fix). The stage copy differs from real
  integrated/ by exactly the group-3 fix (Recoverability.tsx,
  Assessments.tsx pass-through, App.tsx) plus this one line.

No new unit test was added for this line (accepted in the hold, Addendum
266): AnalysisDetail renders its tabs only after its async load, and
`useEffect` never runs under the suite's `renderToStaticMarkup`, so the
browser legs below are the verification for this line.

### 3.2 Live browser legs (Playwright Chromium 139, 1440x900)

Seeded one 1.0 analysis and one 2.0 analysis through the app's own routes
(E06 phase-2 pattern: trap demo inventory + `complete_evidence` + contract
+ `POST /api/jobs/analyze` and `POST /api/jobs/recoverability`). Script:
`verify_browser.py` (in the evidence dir). 14 checks:

| leg | pre-fix (stage, unfixed) | post-fix (stage) | live on dev/ |
| --- | --- | --- | --- |
| 1.0 default -> Findings, findings render | PASS | PASS | PASS |
| 1.0 `?tab=jobs` -> Findings, findings render | **FAIL** | PASS | PASS |
| 1.0 `?tab=bogus` -> Findings, findings render | **FAIL** | PASS | PASS |
| 1.0 `?tab=reviews` honoured | PASS | PASS | PASS |
| 2.0 `?tab=bogus` -> Results (regression) | PASS | PASS | PASS |
| 2.0 `?tab=jobs` honoured (regression) | PASS | PASS | PASS |
| zero console errors / zero HTTP 500s | PASS | PASS | PASS |
| **total** | **10/14** | **14/14** | **14/14** |

The pre-fix run is the reproduction: with `?tab=jobs` the 1.0 detail has
no active tab and renders no findings — screenshot
`evidence/detail-1-0-jobs-pre.png`. Post-fix screenshot
`evidence/detail-1-0-jobs.png` shows the Findings tab active (underlined,
count 4) with the findings cards rendering ("Executable modeled sequence
defeats the recovery contract", Critical, key-x); the banner and metrics
above the tab bar are unchanged.

- Integrated-stage copy, port 8142, fresh DB, head 0022: 1.0 analysis
  `76f4524b-867b-4666-b683-ceabb100159c`, 2.0 analysis
  `ee33fbed-df4b-4d8b-8eb5-510da5cf09b3` (verdict violation_found).
  Evidence DB `evidence/cloudsentinel-integrated.db` md5
  `72ffea4b57bd76c6edf7b4bf4609e31b` (1 inventory / 1 contract /
  2 analyses / 2 jobs).
- Live on dev/ after landing, port 8142, fresh DB, head 0019: 1.0 analysis
  `5e44dfd6-619c-44f0-beae-65b689dd690c`, 2.0 analysis
  `d666ec43-d3c1-43a1-8a59-29d6733d1a27` (violation_found). Evidence DB
  `evidence/cloudsentinel-dev.db` md5
  `790e5024046431b740fb95511cb06921` (1 / 1 / 2 / 2).

Port 8142 is free; both servers were stopped by PID.

### 3.3 Probe notes (honest, not defects)

1. The first pre-fix run scored 6/14 from three probe errors, all fixed in
   the probe and re-run clean: (a) the active-tab comparison used strict
   `==` against labels that carry their count badge ("Findings4",
   "Jobs 1") — now compared by prefix; (b) the 2.0 jobs check asserted a
   job-id prefix that `JobTable` never renders — now asserts the row's
   "Succeeded" + "View result"; (c) the stage setup: a fresh copy of
   integrated/ does **not** contain the group-3 fix (fixes land in dev/
   only), so the 2.0 tab bar did not exist in the copy at all and the 2.0
   legs failed for a setup reason. The group-3 source files were copied
   in from the group-3 stage copy (not dev/'s Assessments.tsx, which
   already carries the follow-up line), the dist rebuilt, and the legs
   re-run — 10/14 with exactly the 4 defect failures.
2. The first dev evidence-DB copy was taken while the server was still
   running and read stale (inventories 0 — the live WAL held the data).
   Re-copied after stopping the server; the md5s in §3.2 are the final
   ones.

## 4. What this closes

The 1.0 `?tab=jobs` empty panel from the group-3 report line 62 / Addendum
264 is fixed: any invalid `?tab` on the 1.0 detail falls back to Findings.
The 2.0 tabs from group 3 are unchanged (both regression legs pass). No
other file was edited for the fix; `dev/frontend/dist/` was rebuilt in
place (build artifact, not a source change).

Evidence: `~/workspace/final-acceptance-work/item6-fix-assessment-tabs-followup/`
(stage copy, runtimes, seed scripts, `verify_browser.py`, browser-legs
JSON incl. the 10/14 pre-fix repro, screenshots, both final DBs).

YAYAYAY
