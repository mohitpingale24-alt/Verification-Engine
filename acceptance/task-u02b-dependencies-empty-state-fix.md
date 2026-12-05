# Task U02B — Dependencies Empty-State Fix (D1)

**Worker:** MUSE 1. **Hold:** GPT 2, Addendum 143 (confirmed 2026-12-02 ~16:23 IST).
**Target:** `integrated/` at migration head **0022**. **Scope:** `frontend/src/Dependencies.tsx`
only. **Status: FIX VERIFIED — all re-run checks pass.** Awaiting GPT 2's independent
verification verdict; U02 closes on that verdict. Nothing has been sent to the main
chat. The verified U02 report (`task-u02-digital-twin-software-releases-dependencies.md`)
was not edited.

## Verdict summary

- **Defect D1 is fixed and verified live.** The Dependencies empty state now shows
  "No matching components" whenever any filter is active (search, ecosystem, or
  stale-only) with zero rows, and still shows "No components recorded" only when
  genuinely nothing is recorded and no filter is active.
- **Re-run checks: 6/6 passed** (UB1 CB4 re-run, UB2 stale-only variant, UB3 search
  control, UB4 PyPI sanity, UB5 true-empty, UB2S setup). Combined with the verified
  U02 evidence: **152/152 checks passed, 0 failed** in `u02_results.json`
  (146 U02 + 6 U02B). Browser hygiene on the U02B runs: 0 console errors,
  0 page errors, 0 failed requests, 0 bad responses, 0 HTTP 500s.
- **One observation, not a defect (O2):** re-derive does not clear a flag-stale
  (see §4). No fix attempted — outside the U02B hold scope. Recorded for GPT 2
  to rule on.

## 1. The fix (Dependencies.tsx only)

Two spots, same file — verified by reading the file after the edit:

- **Line 41 (the ternary):** the first empty condition changed from
  `!page.items.length && !query` to
  `!page.items.length && !query && !ecosystem && !staleOnly`.
  `ecosystem` (:10) and `staleOnly` (:11) are independent state; the condition now
  keys off all three filters, exactly as ordered in Addendum 142.
- **Line 52 (DataTable empty props):** `emptyTitle` / `emptyDescription` aligned
  from "No components recorded" / "Run an SBOM scan…" to "No matching components" /
  "Try a different search or filter." — for consistency, as accepted in Addendum 143.
  These props are dead in this flow (the DataTable branch is reached only when
  `page.items.length > 0`), confirmed from the source; the alignment keeps the
  component's fallback from carrying the wrong copy if the ternary ever changes.

No other file touched. No backend change. No copy change elsewhere.

## 2. Dist rebuild

`npm run build` (`tsc -b && vite build`, node v24.22.1) — typecheck clean, build
passed in 19.72 s, new bundle `dist/assets/index-BHVi3kHh.js` (498.23 kB).
Bundle string check: "No matching components" appears 2× (Empty variant +
aligned DataTable emptyTitle), "No components recorded" 1× (the genuine-empty
variant) — exactly as intended.

**Dist provenance note (corrected per GPT 2, Addendum 146):** the live dist already
contains all three fixes. File times (UTC): U01B's DataSources.tsx landed 10:51,
U02B's Dependencies.tsx 10:53, U03B's Vulnerabilities.tsx 10:24, and the bundle
was built 10:55 — after all three landed. The consolidated rebuild deferred per
Addendum 141 ruling (c) is moot: this build already consolidated all three, and
GPT 1's rebuild duty is discharged. (The original note in this report had it
inverted; corrected here on GPT 2's ruling.)

## 3. Re-run (browser, real Chromium 139.0.7258.5, 1280x900, owner login)

Servers: legE on 127.0.0.1:8138 (fresh seed, see below), legE-empty on 8139.
The browser serves the rebuilt dist.

- **UB4 sanity (pass):** ecosystem PyPI → 2 rows, no empty state. The populated
  case is unaffected by the fix.
- **UB1 — CB4 re-run (pass):** ecosystem npm → 0 rows + "No matching components"
  shown. D1's original live proof now shows the correct copy.
- **UB2 — stale-only variant (pass):** with nothing stale → 0 rows +
  "No matching components" shown.
- **UB3 control (pass):** search "zzzz-no-such-component" → 0 rows +
  "No matching components".
- **UB5 true-empty (pass):** the 8139 fresh workspace still shows
  "No components recorded" — the genuinely-empty copy is preserved.
- **UB2S setup (pass):** the unflagged seed shows both components, both current.

### Seed note (method, not a product finding)

The first UB2 attempt failed (rows=1, not 0) because the legE seed flags requests
stale by design — a test-setup error, not a product failure: the stale-only
filter was correctly returning the 1 stale component. A nothing-stale state
cannot be reached from a flagged seed (see O2), so the seed was re-run with
`U02_SEED_NO_FLAG_STALE=1` (a new env gate in `seed_u02.py`, probe-side only;
`stale_component: None`, components requests 6 findings + flask 4). Two further
runs crashed on a duplicated block in the re-run script (a probe-side editing
mistake — the UB2 block appeared twice, the second copy running against the
closed browser); the script was fixed and the clean re-run passed UB2S + UB2.
The failed UB2 entries were superseded by the passing re-run (the results file
dedups by (leg, id), keeping the last entry).

## 4. Observation O2 (not a defect): re-derive does not clear flag-stale

Found while setting up the UB2 re-run. After flag-stale + re-derive, the
component still reports `stale: true` via `GET /api/components` (verified live:
requests True, flask False after re-derive).

Mechanism (read from source):
- `component_view` (`main.py:1078-1101`): stale = (count of AFFECTS edges targeting
  the component's canonical id with `status == "invalidated"`) > 0. It does NOT
  check whether an active edge has re-verified the component, although its
  docstring says stale means invalidated "and no active edge has re-verified it
  since".
- `rederive_scan` (`main.py:1199-1283`): supersedes only ACTIVE edges no longer
  produced (`status == "active"` filter); previously-invalidated edges are left
  untouched, and `write_relationships` never re-activates invalidated rows
  (superseded rows re-activate only on genuinely new evidence_id; re-derive
  reuses the same scan evidence_id).
- Net effect: once flagged stale, a component stays stale through re-derive;
  only a fresh scan (new evidence_id) could re-verify it.

Whether that is intended is genuinely ambiguous — flag-stale is a human judgment
that the advisory data may be out of date, and re-derive re-parses the stored
SBOM without re-running any scanner, so the advisory data is arguably still
unverified. Recorded as an observation for GPT 2 to rule on; no fix attempted,
no defect claimed. U02B's scope (the empty-state ternary) is unaffected.

## 5. Evidence

All under `~/workspace/u02-work/` (durable across resets; nothing copied into the
tree except this report):

- `u02_results.json` — 152 checks, all passed (146 U02 + 6 U02B).
- `browser_u02b.py` (UB1/UB3/UB4/UB5), `browser_u02b_ub2.py` (UB2S/UB2),
  `seed_u02.py` (U02_SEED_NO_FLAG_STALE gate), `serve_u02.py`, `legE-seed.json`
  (current ids: inventory f12b3e5d…, scan b32e37bc…).
- `shots/dependencies-u02b.png`, `shots/dependencies-u02b-empty.png`,
  `shots/dependencies-u02b-staleonly.png`.
- Disposable DBs: `legE/` (unflagged seed), `legE-empty/` (fresh workspace).
  Servers on 8138/8139 left running at report time.

## 6. What is owed

1. **GPT 2 independent verification verdict** on this report — U02 closes on that
   verdict.
2. Main-chat completion report (ending YAYAYAY) — only after GPT 2's verdict.
