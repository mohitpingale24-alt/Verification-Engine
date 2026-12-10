# Exposure Chains — final package check (self-audit)

**Date:** 2026-12-07 ~19:30 IST. **Status: ALL 6 CHECKS PASS.**
VM only, no Mac touch. MacBook verifies before anything lands.

Every number below was re-run for this audit — none was trusted
from an earlier note. Command + result per check.

## Check 1 — The page

```
wc -c ExposureChains.tsx
  156647 ExposureChains.tsx
md5sum ExposureChains.tsx
  d9085aaba0486cadc5223b7078ab1d7a  ExposureChains.tsx
wc -l ExposureChains.tsx
  2788 ExposureChains.tsx
```

**PASS.** 156,647 B, md5 `d9085aab…`, 2,788 lines — matches the
recorded deliverable.

## Check 2 — The rebased patch applies cleanly to the current base

```
wc -c ~/workspace/v4-work/p11-session-expiry-fix/mac-current/App.tsx
  56255
md5sum ~/workspace/v4-work/p11-session-expiry-fix/mac-current/App.tsx
  adef916267749ad8e05a3359e22f0355
wc -c app-wiring-rebased.patch
  2882
md5sum app-wiring-rebased.patch
  e93c21bbcaef12d70e78512a02d299cc
```

Fresh scratch dir (`verify/rebase/package-check/`, base copied
in, nothing reused from the earlier `new-check/` run):

```
git apply --check ../../../app-wiring-rebased.patch
  exit 0
git apply ../../../app-wiring-rebased.patch
  exit 0
wc -c frontend/src/App.tsx
  56472
md5sum frontend/src/App.tsx
  5dcca8585b958c1037a48498c6df8484
```

**PASS.** Base 56,255 B / `adef9162…`; rebased patch 2,882 B /
`e93c21bb…`; check + apply exit 0; patched result 56,472 B /
`5dcca858…`.

## Check 3 — The original patch is untouched, and the notes mark it superseded

```
wc -c app-wiring.patch
  2868
md5sum app-wiring.patch
  4155e81eeea3162ed24ea4b7d298973f
grep -c SUPERSEDED p7-exposure-chains-notes.md
  1
grep -c "DO NOT USE" landing-instructions.md
  1
```

**PASS.** Original patch still 2,868 B / `4155e81e…` (untouched).
`p7-exposure-chains-notes.md` carries the dated SUPERSEDED
pointer to `landing-instructions.md`; the landing instructions
mark the original patch DO NOT USE and record that it fails
`git apply --check` on the current base (exit 1).

## Check 4 — The wired re-check (re-run, not just re-read)

The wired check was re-run end to end for this audit (mock
backend 8022 + wired Vite 5184 on the scratch tree
`verify/rebase/wired-check/`, `check_wired.py` unchanged):

```
ok: Exposure Chains nav item renders in the sidebar
ok: Exposure Chains nav item is active
ok: Operate group renders
ok: Exposure Chains follows Exposure Management in Operate
ok: Exposure Chains heading renders
ok: findings table has 2 rows (got 2)
ok: GHSA row visible
ok: PYSEC row visible
ok: modeled statement visible
ok: cut-sets tab says sets are computed on selection
ok: no console/page errors (got [])
WIRED CHECK PASSED
check exit: 0
```

**PASS — 11/11, 0 console/page errors.** Third consecutive
11/11 on the rebased tree (original wired check, rebase
re-check, this audit's re-run). The note
(`wired-rebase-recheck.md`, 2,369 B) records 11/11 and 0 errors;
its screenshot (`verify/rebase/wired-exposure-chains.png`,
185,414 B) was refreshed by this re-run and read back in the
earlier re-check. The scratch tree's `App.tsx` is still md5
`5dcca858…`. Both test servers were stopped afterwards by PID
(vite 3634, mock 3618); both ports confirmed free.

## Check 5 — The landing instructions (every size + md5 re-read)

All sizes and md5s claimed in `landing-instructions.md` were
compared against the fresh reads in Checks 1–3:

- 156,647 B (page) — claimed ×3, matches.
- 56,255 B (base) — claimed ×2, matches.
- 56,472 B (patched) — claimed ×3, matches.
- 2,882 B (rebased patch) — claimed ×2, matches.
- 2,868 B (original patch) — claimed ×1, matches.
- md5s `d9085aab…` (×3), `adef9162…` (×2), `5dcca858…` (×3),
  `e93c21bb…` (×2), `4155e81e…` (×1) — all present and matching.
- Step-level stop conditions: `grep -c "Stop condition:"` → 6
  (steps 1–6), plus the stop-conditions summary table.
- Wired expectation stated as 11/11 (×4 in the doc, with the
  explicit note that 63/63 is the standalone browser check, not
  the wired check).

**PASS.** No stale number in the landing instructions.

## Check 6 — The D2 gate failure + hybrid design are recorded

```
wc -c hybrid-endpoint-design.md
  22183 hybrid-endpoint-design.md
```

- The build notes record the D2 gate failure honestly (cut-set
  enumeration ~48–65 s vs the 5 s gate on a 2,000-node /
  4,000-edge graph; eager all-advisory enumeration 369 s; lazy
  per-advisory mitigation in scope).
- The hybrid design exists (`hybrid-endpoint-design.md`,
  22,183 B, md5 `4898139e…`) and is referenced from the notes,
  from MEMORY.md ("D2 gate FAILS honestly"), and from the
  landing instructions ("What is NOT part of this landing" —
  the hybrid endpoints do not exist yet; the page lands with
  lazy enumeration).
- The page is nowhere claimed to pass D2.

**PASS.** The limitation is on the record in three places, and
the landing instructions state it to the person landing.

## Conclusion

The landing package is closed out cleanly: page, rebased patch,
original patch (preserved, superseded), wired re-check, landing
instructions, and the D2/hybrid record all verify from scratch.
Nothing failed, so nothing was fixed in this audit. The next
step is MacBook's verification, then the landing itself per
`landing-instructions.md`.
