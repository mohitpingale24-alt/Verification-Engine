# Next commit — staging checklist (for the end of the session)
# Updated as verified increments land on the Mac. Mohit runs the git commands on his return.
# HEAD: e91ee6d (pushed 19:05 IST). Do NOT use `git add -A`.
# Updated 2026-12-07 ~20:21 IST real time (file mtime) (Prestige). The Mac is offline — nothing below is applied until it returns.

## Already uncommitted on the Mac (after e91ee6d)
- STATUS-REPORT-20261207.txt — the 18:54 revision (33,334 B, md5 d47af148) is on the Mac, uncommitted. It will be OVERWRITTEN by the LATEST revision (round 4, ~20:21 IST real time, 118,797 B, md5 772d0486, VM only) when the Mac returns — apply the latest once + pull-back verify, then commit that. (The 19:05 revision, 46,286 B, md5 3ad4748e, was superseded in the VM and never reached the Mac; the 19:35 revision, 70,601 B, md5 49011beb, and the round-3 revision, 95,978 B, md5 1104553d, were superseded in the VM the same way.)
- docs/cloudsentinel-v4-implementation.md — register refresh ~19:01 IST, 58,549 B, md5 64955122 (applied to the Mac, pull-back verified), uncommitted. Newer VM-only revisions, uncommitted: the 19:44 refresh (92,267 B, md5 5a1e5d91), the round-3 refresh (113,264 B, md5 80466a46), the corrected round-3 refresh (116,750 B, md5 5576714c), and the round-4 refresh (~20:21 IST real time, 135,950 B, md5 a516aa29, VM only). Apply the LATEST revision once when the Mac returns, then pull-back verify.

## Verified increments waiting to land (verify on disk first, add when each lands)
- Re-pin — Addendum 368 VERIFIED PASS (app pin c7c727d1…, engine a8e60c15… + extended a951bc8f… at re-pin time, scope state reviewed; R2 15 passed + model tests 105 passed + validators 42/42 + 33/33; VM files match the earlier pull-back md5s ba305890… / ec061a2b…). Fresh Mac pull-back OWED when the Mac returns (re-read policy_synthesis.py + refinement_scope.py, confirm md5s ba305890… / ec061a2b…, recompute the app pin from the pulled-back module, confirm scope state still reviewed; also run the timed-out files.search for a stray 657eec52). The re-pin counts as landed only after that pull-back. (The VM extended pin has since moved to 9c818f48…, 127 decls, VM only — the Gate 17 discharge work, not landed.)
- frontend/src/ExposureChains.tsx + App.tsx wiring — Exposure Chains page (Mayonnaise, BUILD DONE, VM only, 156,647 B; D2 gate FAILS — cut-set enumeration ~48–65 s vs the 5 s gate, hybrid endpoint design DONE; re-base DONE — use ONLY the rebased patch, 2,882 B, md5 e93c21bb…, patched App.tsx md5 5dcca858…). Lands only after MacBook PASS. MacBook verification queued (after session-expiry fix).
- frontend/src/App.tsx + Auth.tsx — session-expiry fix (Sun Burn, DONE, VM only, 2 files, 5 lines; render 12/12, wired expiry 6/6, wired login 5/5). Lands only after MacBook PASS. MacBook verification queued (after literature review).
- Gate 17 discharge work (Butter, VM only) — bounded items DONE + T2 pin DONE (extended pin a951bc8f… → 14004fbc… → 9c818f48…, 127 decls; closure clean 0 violations / 0 unresolvable for the first time; O3 finding 3 closes; 126 tests passed + validators 42/42 + 33/33) + O3 findings 1/2/4 CLOSED (133 tests) + O2-P2 forced-timeout measurement DONE (guard trips, answer always correct, but the timeout is NOT a reliable wall-clock bound — a decision for Mohit/MacBook) + R3 conditional restatement proposal DONE + O2 evidence-standard proposal DONE + Gate 17 closure checklist DONE + hard-bound mechanism design DONE (work fully done, parked). Lands only after MacBook PASS. MacBook verification owed. (O2-P3 is conditional on MacBook verifying the one line formal/external_recovery_model.py, 9c8d8e40…, against the live Mac file.)
- evidence/csx-srb/dataset-manifests/dataset-manifest.json + SHA256SUMS + datasets/build_manifest.py + datasets/acquire_records.py — rebuilt manifest c11808f0… + refreshed scripts (Alpha, package ASSEMBLED and ready, 7 files in ~/workspace/v4-work/csx-srb-dataset/mac-refresh-package/, package-SHA256SUMS 6/6): datasets/build_manifest.py (12,721 B, md5 19df5658…, new SNAP reason + record_sha256 helper + _entry() extension), datasets/acquire_records.py (9,571 B, md5 45513f03…, nvd_lookup() storing record_sha256), datasets/manifests/dataset-manifest.json + SHA256SUMS (manifest c11808f0…, md5 b0fa79d6…), the same manifest copy for evidence/csx-srb/dataset-manifests/, landing note (6,835 B). Landing order per the note: scripts → manifests → evidence copy + evidence/csx-srb/SHA256SUMS update (replacing the old a488dacc… entry if present). Pull-back verification: per-file size + md5, SHA256SUMS 13/13 from datasets/, and the record_sha256 one-liner against the Mac's raw NVD files (ba2ef0e72c14… + e950643b533c…) — no manifest rebuild in this landing. Lands only after MacBook verifies the SNAP review (active in queue) + when the Mac returns. The P11 pack records it as pending (mac-refresh-package-note.md, pack-SHA256SUMS 9/9).
- P5 proposals table (migration 0028) — implementation DONE (Beta, VM only — migration 0028 + table + list/by-id endpoints, worked example reproduces, 414 passed / 5 skipped / 0 failed, patch proposals-0028.patch verified applies cleanly); lands after MacBook verifies the implementation, rebase after P9. (Green Peas' compat check DONE, FULLY COMPATIBLE; Beta's D9 live pull DONE, exit 0, "not comparable", NULL never 0.)
- P9 lab (migration 0027) — rebase + L5/L7/L10 fixes start only after MacBook verifies the build + rules on fix options. MacBook verification queued (after SNAP review).

## In progress (not for this commit yet)
- P9 lab rebase + fixes (awaiting MacBook build verification + fix-option ruling; Beta is drafting Fix C for the lab — design only)
- M-1, D-1, L-1, L-2, L-3, L-4, L-5, L-6, L-8, L-9 and L-10 fix designs DONE (Red Panda / Mayonnaise, design only); L-11 fix design in progress (Red Panda, design only); hybrid endpoint design H1–H5 (Mayonnaise, design only, MacBook rules; hybrid premises check DONE — 2 drifts)
- D9 comparison script DONE (Green Peas, harness/measure_d09_policy_pair.py, 9,623 B; harness 11/11) + D9 live pull DONE (Beta, exit 0, "not comparable", NULL never 0) + D9 compat check DONE (Green Peas, FULLY COMPATIBLE) — VM only; P10 harness README DONE
- Dataset README DONE (Alpha, 18,705 B); README re-fetch check FAILED TWICE and stopped (persistent reachability problem for cisa.gov + NVD from this sandbox; shipped dataset unaffected; no further retries without a main-chat decision)
- Live click test for the remaining pages DONE (Sun Burn, 83/83 — Exposure 24/24, Identity 20/20, Threat Intelligence 26/26, Formal Verification 8/8, Auth 5/5; MacBook verifies). Gap item 1 now closes for all 9 pages (373/373), pending MacBook verification.

## NOT for this commit (VM-only, never on the Mac repo)
- The fixture refreshes — DONE as schema-7 (both correlator-response.json now schema 7, md5 94a0a625…) — VM work dirs only
- Beta's dataset re-fetch check, Green Peas' P9-gated dry run, Alpha's EPSS --cve-file — VM work dirs only
- The CSX-SRB refetch dirs (csx-srb-refetch/, refetch-check-20261207/) and the P11 verification pack work files — VM only
- The P10 harness / dry-run / draft / plan / D12 re-run files — VM only

## Do NOT add (not approved)
- backend/validation/refinement_obligations.py — docstring correction patch is READY (obligations-docstring-correction.patch, 2,951 B + note 4,917 B, NOT applied); do not add it to the commit until MacBook clears it. (The same docstring still describes T2 as open and carries the old "9 + wait" Lemma 3 counting; both corrections are owed through MacBook verification.)

## Blocked until Mohit returns (he runs the commands)
- The commit + push (this checklist becomes the `git add` list)
- Apply the LATEST status report revision to the Mac + pull-back verify (Prestige's task — closes first)
- Fresh Mac pull-back for the re-pin (md5s ba305890… / ec061a2b… + the stray-657eec52 search)
- Frontend suite re-run (128 tests): cd /Users/mohit/College/ERI-v4/frontend && node --test tests/*.test.mjs
- CSX-SRB first Mac run (extended runner): .venv/bin/python -m scripts.csx_srb_benchmark > csx-srb-benchmark-results.json
- Full backend suite re-run (post re-pin)
- U08B assessments leg re-run (needs the app running)
- Live OSV re-scan

## MacBook verification queue (the gate for every landing)
SNAP review (active) → P9 build → literature review → session-expiry fix → Exposure Chains → U08B leg re-run. Beta's proposals implementation joins the queue after the P9 build (P10's real second run needs P9 verified first, then proposals verified + landed) — do not pile a second brief onto MacBook.
Closed so far: 361 (app-pin rename), 362 (Microsegmentation), 363 (Assessments fix), 364 (P10 first run), 364a (corrections), 365 (P11 re-update), 366 (P5 design), 367 (live click test), 368 (re-pin).
