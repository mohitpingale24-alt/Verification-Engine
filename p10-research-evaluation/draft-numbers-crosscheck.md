# P10 draft report — numbers crosscheck

Crosscheck of `p10-evaluation-report-draft.md` (745 lines,
34,847 B) against its sources, 2026-12-07 evening. Green Peas,
VM only, no Mac touch, no run. Report only — the draft is a
record; a correction needs MacBook's ruling. The draft was NOT
edited.

**Verdict: ONE mismatch, one loose label, one staleness.
Everything else checked matches.**

## Mismatch 1 — §8, line 720: "Eleven of twelve dimensions are measured"

Draft line 720: "**Verdict: OVERALL P10: NOT CLAIMED (draft).**
Eleven of twelve dimensions are measured and reproduced on the
Mac (D9 partial); D7 and D10 await the real second run..."

- The design defines **twelve dimensions, D1–D12**. The
  amended design contains no "D0" and repeats "the twelve
  dimensions" (lines 336, 423, 426, 617, 659); dimension 12
  is "the evaluation evaluating itself" (line 110).
- **D0 (CSX-SRB benchmark run) is a source measurement, not a
  dimension** — the first-run report's own D0 header says
  "(source measurement)" (line 32).
- Among D1–D12, measured = D1, D2, D3, D4, D5, D6, D8, D9
  (partial), D11, D12 = **10**. Awaiting = D7, D10 = 2.
  10 + 2 = 12.
- The draft counts D0 as a dimension, giving 11 measured —
  but then 11 + 2 = 13, contradicting its own §1 ("Twelve
  dimensions").
- **Correct: "Ten of twelve dimensions are measured and
  reproduced on the Mac (D9 partial)".**
- This phrasing is the draft's own, not inherited: the
  first-run report contains no "eleven of" / "ten of".

## Loose label — §2.1, line 94: "Dimensions measured (VM only): D0, ..."

Draft line 94 lists D0 among "Dimensions measured". The list
is accurate as record sets (11 record sets including D0, plus
D7/D10 awaiting) and is copied verbatim from the first-run
report line 20 — but the label is loose: D0 is a source
measurement, not a dimension. Same root cause as mismatch 1,
inherited from the first-run report. The list itself needs no
number change; the label does.

## Staleness — header line 24 and §2.1 line 92: "ten checks, 10/10"

Draft line 24 ("Harness: `harness/` — ten checks, 10/10
passed on the first run...") and line 92 ("Harness checks
10/10") were true when written (the draft was written
~19:09–19:13 IST; the 11th check was added in the D9
comparison-script task, received 19:16:34 IST). The harness
now has **11 checks** (verified 11/11 in the state check,
`p10-state-20261207.md`). A reader now would think the
harness has 10 checks. Not a false number at write time;
record it as stale.

## Verified matching (compact)

- Header: first-run report 32,773 B, sha `07ce454e…` ✓;
  literature review 867 lines, 43,301 B, sha `aa2e121c…`,
  26 references ✓; amended design sha `3255ad0b…` ✓;
  acceptance-criteria sha `9fdcf884…` ✓.
- §1 baselines: 3.0 backend 5,939 passed, frontend 124/124,
  1,002 gates, PG 19/19, OSV 10, browser 648/648 — all in the
  3.0 final acceptance report (§3.4/§2.2, headline counts) ✓;
  4.0 VM baseline 5,457 / 29 / 29 / 460 of 5,975, 489
  classified (29 failed + 460 errors) ✓; Mac HEAD `e91ee6d`
  (34 files) in the register line 907 ✓; VM Python 3.12.3 /
  Z3 5.4.1, Mac Python 3.12.10 / Z3 5.1.0 ✓.
- §2.1: eval tree 35 files, 2 adaptations ✓ (first-run
  report line 227; provenance.json has 35 files); measured
  list + awaiting D7/D10 + failed none ✓ (as record sets).
- §2.2 (Addendum 364, register line 949): 37-file eval
  tree, runner hash `14c2553a…`, D0 42/42 + 33/33, D1 75/75
  replay 93/93, D2 72/72, D3 4,096 / 4,097, D4 250 = 2,000 /
  1,500 / 500 at cap, D5 3 verdicts 8 calls all
  `z3_optimal` 0 timeouts, D7/D10 awaiting, D8 2 release →
  2 instance 4 cut sets each minimal, D9 partial
  `[key:key-x]` cost 1, D11 6/6 `V_i == V_c'`, D12 35/46
  (76.1%), report + harness 10/10 at the time ✓; D3 peak RSS
  noise 11.5–26.4 MiB and the `counterfactuals.py` note ✓
  (register line 953).
- §2.3: lab run `70a855bd…`, export `aa6dba05…`,
  byte-identical excluding `__pycache__` ✓ (dry-run report
  lines 15, 16, 27, 191).
- §2.4: D12 re-run 39/50 (78.0%), 11/50 (22.0%), excluded
  318/339/341/342, register sha `ca4cf003…`, 981 lines ✓
  (re-run record).
- §2.5: literature review numbers ✓ (§4 below).
- D0: 42/42 + 33/33, runner wall 11.385 s, peak RSS 63.9
  MiB, state controls complete 16/64/256/1,024/4,096,
  `unknown` 4,097, bounded SMT 4/16/32, graph controls
  10 → 2,000 nodes medians of 3 ✓; "42-case runner 7.998 s
  VM vs 1.850 s Mac" ✓ (d00 notes; reference JSON
  `runner_seconds` 1.850149); method `python -m
  scripts.benchmark_csx_srb`, venv python, `--timeout 60`
  ✓ (runner line 38; measure_csx_srb.py line 55).
- D1: 75/75 (42/42 + 33/33), replay 93/93, wall 8.951 s ✓.
- D2: 72/72 (100.0%), denominator excludes 3
  expected-error cases, path length differs 10 of 24,
  medians 0.051167 / 0.003927 s ✓; "prior record: 13 of 24
  on the Mac records" ✓ (first-run report line 68).
- D3: complete to 4,096, `unknown` first at 4,097, limits
  4,096 / 32,768, bounded SMT 4/16/32, peak RSS
  15.48046875 MiB ✓; Mac noise 11.5–26.4 MiB ✓.
- D4: 250 replicas = 2,000 nodes / 1,500 edges / 500
  findings at cap; correlate 0.1065 s (0.106503),
  cut_sets 0.7739 s (0.773895), radius 0.0977 s
  (0.097725); replica sizes 1/10/50/100/250 ✓; P8 point
  780 entries, 139 results, cap 10,000, headroom 12.8× ✓.
- D5: 42 Z3 calls, median 51.113 ms, max 1,696.225 ms;
  explicit median 0.081 ms, max 3.074 ms; killing-set
  calls 8, all `z3_optimal`, timeouts 0, fallback 0;
  hardening `verified_candidate`, cost 4.0,
  `["protect-key:key-x"]`; cap 30,000 ms; guard
  `engine/recoverability.py:497-500`; demo verdicts trap
  `violation_found`, safe `holds_within_bounds`,
  shared-role `violation_found` ✓.
- D6: peaks 64.1, 56.9, 64.2, 58.9, 28.2 MiB ✓.
- D7: awaiting, precedent none ✓. Dry-run evidence (labelled
  dry-run, never as measurements): killing set
  `[rp-a, rp-b, rp-c]`, step 0.129 s; preserving 3 surviving
  plans, 2 findings closed, step 0.008 s ✓ (dry-run D7
  record; dry-run report line 63 confirms the preserving
  row).
- D8: before 2 release (P7 correlator-response: 2 release /
  0 instance), after 2 instance (record
  `findings_after_levels` ["instance"]), count stays 2;
  GHSA 4, PYSEC 4, all size 1, all eliminate + minimal +
  re-run matches; e1 collateral, e2 (GHSA) and e3 (PYSEC)
  no collateral ✓.
- D9: measured half — cost model, trap `["key:key-x"]`
  cost 1 `z3_optimal`, composed witness verified true,
  shared-role same, safe null; counts trap 1, safe 0,
  shared-role 3; verdicts as stated ✓. Awaiting half —
  no `Proposal` model, no proposals migration (verified by
  search in the dry run) ✓; "both carry cost 1 in the
  runner source" ✓ (dry-run report line 135).
- D10: precedent SQLite ~1,060 ms / Postgres ~1,074 ms, 0
  rows lost, PG lab 19/19, predicted RTO 72 ms, ~15× ✓
  (first-run d10 record). Dry-run evidence (labelled):
  3 recovered runs, rows lost 0, all 10 outcomes
  expected == observed, all 3 recovered runs validated;
  `data_deletion` protect=True sqlite 0.0044 s
  (0.0044327…), postgres 2.942 s (2.9422515…);
  `compromised_app_identity` postgres 1.199 s
  (1.1985935…), sqlite unsupported; `backup_integrity_failure`
  blocked both; `data_deletion` protect=False and
  `wrong_business_data` recovery_failed both; L8 step
  60.354 s; "2.942 s vs 1.409 s" ✓ (P9 build notes line
  25) and "L8 60.4 s vs 41.1 s" ✓ (P9 build notes line 23:
  "L8 alone 41.1 s").
- D11: pytest 6 passed in 0.25 s, `V_i == V_c'` every
  case, ratios 0.002 / 0.005 / 0.693 / 1.135, no-op noise,
  negative control fails closed ✓.
- D12: first run 35/46 (76.1%), 11/46 (23.9%), excluded
  318/339/341/342, caught 11 as listed ✓; re-run 39/50
  (78.0%), 11/50 (22.0%), four new rows 361–364 ✓;
  judgment calls (362 header, 363 probe sentence) ✓;
  "if MacBook rules otherwise, the count becomes 38/50"
  ✓ (39 − 1 = 38).
- §4 literature review: 867 lines, 43,301 B, sha
  `aa2e121c…`, 26 references ✓; named contents
  spot-checked present in the review (TNSM 2021, Zonouz,
  SECRYPT, NetPlumber, NIST SP 800-34, Rouland, Sheyner,
  Phillips) ✓; Chiu DOI / Benabdelhafid DOI caveats as
  stated ✓.
- §5 benchmarks: CSX-SRB runner + doc PASS Addendum 355
  ✓ (register line 520); Beta extended runner PASS
  Addendum 358, landed ✓ (line 583); Alpha dataset PASS
  Addendum 359, landed, 2,532 records ✓ (lines 636, 702).
- §6: re-pin app pin `c7c727d1…` awaits MacBook
  verification ✓; Mac head `e91ee6d` (34 files) ✓.
- §8: D7/D10 await the real second run, D9 policy-pair
  awaits the proposals table, literature review produced
  but completeness awaits, D12 re-run count 39/50 awaits
  MacBook's ruling ✓ — except the "Eleven of twelve"
  count above.

## Sources read

Draft (745 lines) in full; `runs/run-20261207-vm1/` all 13
dimension records + 2 evidence files; first-run report
(32,773 B); `runs/dry-run-20261207-vm1/` D7/D10/D9-readiness
records; `p9-gated-dry-run.md`; `runs/d12-rerun-20261207/`
record; `literature-review.md`; `p10-design-amended.md`;
`p9-operational-lab/p9-lab-notes.md`; the 3.0 final
acceptance report source; the register (Addenda 355, 358,
359, 364, 364a; HEAD e91ee6d); the P7 fixture notes +
correlator response (D8 before levels); the CSX-SRB runner
and reference JSON.
