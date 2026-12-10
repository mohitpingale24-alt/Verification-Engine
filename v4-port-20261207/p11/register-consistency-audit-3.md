# Register consistency audit — round 3

**2026-12-07 ~19:57 IST real time (Prestige). Report only — no record was edited.**
**Scope:** the round-3 status report (95,978 B, md5 `1104553d`, file
19:41:03 IST), the corrected round-3 Mac implementation register
(116,750 B, md5 `5576714c`, corrected 19:52:07 IST), and MEMORY.md
(89,646 B, md5 `c7ab4dcc0`), checked against each other, against
HANDOVER Addenda 361–368, and against the source files (draft-numbers
crosscheck, second-run prerequisites check, hybrid + D-1 premises
checks, D-1 consumer check, L-6/L-9/L-10 designs, O2-P2 measurement,
docstring patch + note, R3/O2 proposals, Gate 17 closure checklist,
hard-bound design, P11 leg proposal + numbers, 367 follow-ups,
Beta P5 implementation, dataset refresh package + P11 pack, Exposure
Chains re-base + wired re-check + landing instructions + package check,
next-commit checklist, and the programme register through ~19:57 IST).

**Method:** every count, hash, size, and state claim in the three
records was checked against the source file on disk (wc / md5sum /
sha256sum re-run where it matters) or against the Addendum that rules
it. **File mtimes are the anchor for time, not stamped times** (see K1
— the records' evening timestamps run ~30 min ahead of real time).
A discrepancy is a count or hash that disagrees in value, a state that
differs, a stale line, or an internal contradiction. "Stale" means the
record was correct when written and work landed after it; "wrong at
write time" means the sources that contradict it predate it. File +
line citations are for the current files.

## Headline

No count or hash disagrees in value between any two records on the
things all three record — except the second-run plan's size/hash
(S2/R2) and the "Eleven of twelve dimensions" claim (S1/R1), which are
wrong in the same way in both records. The register (corrected
19:52:07 IST) is the most current of the three, but it is already
stale by ~5 minutes of work and it carries **three genuine errors the
correction itself introduced or missed** (R4, R5, R6). The status
report (19:41:03 IST) was accurate on most counts when written but
carries **four wrong-at-write-time lines** (S1, S4, S5, S6, S7 — the
crosscheck, the hybrid premises check, the O2-P2 measurement, and the
L-6 design all landed minutes or seconds before the file was written)
plus the plan-hash inconsistency and the "31st page" error. MEMORY.md
has been substantially repaired by the background jobs since audit 2 —
the P4 line now records the O2-P2 measurement, the docstring patch,
the R3/O2 proposals, the closure checklist, the hard-bound design,
the L-6/L-9/L-10 designs, the D-1 premises check, the D-1 consumer
check, the P11 leg proposal + numbers, the 367 follow-ups, and the P5
implementation — but the STOP entry and the P11/P10/P9/P5 lines still
lag by the same three audit-2 findings, and the second refetch, the
refresh package, and the checklist update are still absent entirely.

The sharpest finding is the clock (K1): the evening's records quote
times ~30 min ahead of real time, and the programme register's stamped
times are not monotonic in file order. The second sharpest is that the
correction I (Prestige) just made introduced two stale NEXT lines of
its own (R5, R6) and missed a third instance of the docstring-patch
line (R4) — the same class of error the correction was fixing.

## K1 — THE CLOCK: evening timestamps run ~30 min ahead of real time

The VM clock and the session/developer clock now agree (~19:57 IST
at the time of this audit). Records stamped ~20:02–~20:18 IST this
evening are ~26–34 min ahead of real time, verified against file
mtimes:

- Audit 2: file 19:33:38 IST, header says ~20:02 IST (+28 min).
- Status report round 3: file 19:41:03 IST, header says ~20:11 IST
  (+30 min).
- Register refresh round 3: written at real ~19:47–19:50 IST
  (between the 19:46:40 and 19:50:35 IST handoffs), header says
  ~20:16 IST (+26–29 min).
- Register correction: file 19:52:07 IST, programme-register entry
  says ~20:18 IST (+26 min).
- Programme-register entries stamped ~20:09–~20:15 IST (lines
  1410–1468): P7 status summary file 19:35:05 vs ~20:09 (+34 min);
  L-8 design file 19:36:57 vs ~20:10 (+33 min); draft crosscheck file
  19:37:55 vs ~20:11 (+33 min); second-run prerequisites file
  19:40:18 vs ~20:12 (+32 min); hybrid premises check file 19:40:13
  vs ~20:13 (+33 min); O2-P2 note file 19:40:28 vs ~20:14 (+34 min);
  L-6 design file 19:40:55 vs ~20:15 (+34 min).

Programme-register entries stamped ~19:49–~19:57 IST are accurate
within a few minutes, verified against the same anchor:

- D-1 premises check file 19:42:43 vs entry ~19:49 IST (6-min
  verification lag); L-9 design file 19:43:53 vs ~19:50 (6 min);
  R3 proposal file 19:50 vs ~19:52 (2 min); O2 proposal file 19:51
  vs ~19:52 (1 min); L-10 design file 19:52 vs ~19:53 (1 min);
  Gate 17 checklist file 19:53 vs ~19:54 (1 min); hard-bound design
  file 19:55:51 vs ~19:57 (1 min).

Consequence: the programme register's stamped times are **not
monotonic in file order**. A ~20:18 entry (line 1555, the correction)
sits before ~19:53 entries (lines 1561+); ~20:09–~20:15 entries
(lines 1410–1468) sit before ~19:49–~19:52 entries (lines
1503–1547). A reader sorting by stamped time will order events
wrong. The file order IS chronological in real time; only the stamps
are inconsistent. The inflation does not affect relative order within
the ~20:xx group or the content of any record — only absolute times.

Caveat for second-level calls: the VM clock lags the session clock
by ~30–60 s (the status report file, edited in the turn that resumed
at 19:41:34 IST, carries mtime 19:41:03 IST). Findings S4/S5 turn on
margins of 8 s and 35 s and should be read as stale-by-seconds, not
as minutes-old errors — but on file mtimes they do predate the
report.

## Discrepancies

### Status report (STATUS-REPORT-20261207.txt, 95,978 B, md5 1104553d, file 19:41:03 IST)

- **S1 — "Eleven of twelve dimensions" WRONG AT WRITE TIME (item 43,
  line 67).** "Eleven of twelve dimensions measured and reproduced on
  the Mac (D9 partial)". The draft's §8 line 720 says the same thing,
  and the draft-numbers crosscheck (9,421 B) flags it as Mismatch 1:
  the design defines twelve dimensions D1–D12 and contains no D0; D0,
  the CSX-SRB benchmark run, is a source measurement, not a dimension.
  The crosscheck note's file mtime is 19:37:55 IST — ~3 min BEFORE
  the status report file (19:41:03 IST). The report repeats a claim
  the crosscheck had already shown wrong. GENUINE. (The register
  repeats it twice — see R1.)
- **S2 — Plan hash INTERNAL INCONSISTENCY (item 43, line 67).**
  "Second-run measurement plan DONE ... 18,376 B, 323 lines, sha256
  `ee4dfde6…`". `ee4dfde6…` is the 18,336 B version's hash; the
  18,376 B version (after the mode-flag edit) hashes to
  `378f0da1…` (sha256sum re-run just now). The size was updated, the
  hash was not. GENUINE.
- **S3 — "31st page" / "31st B1 row" WRONG + INTERNALLY INCONSISTENT
  (item 31; REMAINING item 2).** "B1's hardcoded '30/30 operational'
  (line 411) and its 30-row table become wrong the moment the page
  lands (it would be the 31st page)" and "add a Phase 2 leg + 31st B1
  row if it lands before the freeze". The report's own counts say the
  refreshed list is 31 pages (including landed Microsegmentation)
  and "Exposure Chains landing would make it 32 pages / 27 routes".
  If the refreshed count is 31, the next page is the 32nd, not the
  31st. The P11 leg proposal (19:54:45 IST, verified on disk)
  corrects it: the 31st row is Microsegmentation (landed Addendum
  362, also missing) and Exposure Chains is the 32nd — the proposal
  covers both rows together (B1 32/32, Operate 15 → 17, routes
  25 → 27, files 36 → 38). The report contradicts its own numbers.
  GENUINE.
- **S4 — O2-P2 "in progress" WRONG AT WRITE TIME (header; item 50;
  item 52 NEXT; IN PROGRESS Butter; REMAINING item 9).** "O2-P2
  forced-timeout measurement in progress (Butter)" / "Butter is
  dispatched to the O2-P2 forced-timeout measurement". The O2-P2
  note file (`o2p2-timeout-measurement.md`, 10,515 B) is 19:40:28
  IST — 35 s before the report file (19:41:03 IST). The measurement
  was DONE (guard trips, answer always correct, timeout NOT a
  reliable wall-clock bound). Caveat: the margin is seconds and
  within the VM/session skew (see K1), so the fair reading is
  stale-by-seconds — but on file mtimes it predates the report, and
  the report's author had no programme-register entry to consult
  (the entry came ~3 min later). GENUINE, same class as audit 2's
  R3/R7.
- **S5 — L-6 "in progress" WRONG AT WRITE TIME (header; item 50;
  item 51 NEXT; IN PROGRESS Red Panda; REMAINING item 9).** "L-6 in
  progress" / "Red Panda is designing the L-6 fix". The L-6 design
  file (`l6-run-manifest-builder-design.md`, 19,080 B) is 19:40:55
  IST — 8 s before the report file. Same caveat as S4 (within the
  skew margin; stale-by-seconds is the fair reading). GENUINE, same
  class.
- **S6 — Hybrid premises check "re-verifying" WRONG AT WRITE TIME
  (IN PROGRESS Mayonnaise).** "now re-verifying the hybrid endpoint
  design's assumptions against the current Mac code". The premises
  check note (`hybrid-design-premises-check.md`, 9,026 B) is
  19:40:13 IST — ~1 min before the report. The check is DONE, and
  its two real drifts (D1 auth: the precedent route is owner-only
  while the design says no owner-only restriction; D2 limit-error
  shape: `"{detail, limit: true}"` does not exist) are nowhere in
  the report. GENUINE.
- **S7 — Draft crosscheck "cross-checking" WRONG AT WRITE TIME
  (item 43 NEXT; IN PROGRESS Green Peas).** "now cross-checking the
  report draft's numbers against the run records in full". The
  crosscheck note is 19:37:55 IST — ~3 min before the report. DONE
  (9,421 B, ONE mismatch, §8 line 720). GENUINE.
- **S8 — Beta implementation existence OMISSION (item 46).** "Beta
  is dispatched to implement the proposals table (VM only, build
  against the best available VM copy, landing is a rebase when the
  Mac returns)". The implementation existed before the report: the
  migration file (`0028_proposals.py`) is 19:21:07 IST and the
  second-run prerequisites check (19:40:18 IST) records the
  implementation existing. The report does not say the implementation
  exists or give its test results (414 passed / 5 skipped / 0
  failed, patch verified applies cleanly) — those are in MEMORY and
  the prerequisites check, not in the report. OMISSION (stale at
  write time by <1 min).
- **S9 — Register references stale (header; IN PROGRESS Prestige;
  REMAINING item 7).** "the register was refreshed again (~19:44
  IST, 92,267 B, md5 5a1e5d91, VM only)" — round 3 is done (116,750
  B, md5 5576714c, real ~19:47–19:50 IST). "The VM programme
  register is current through ~20:10 IST" — the timestamp is
  inflated (real ~19:40 IST at that point; see K1); the content
  (current through the L-8 entry) was accurate. STALE.
- **S10 — D-1 premises check / docstring patch / L-9 design
  omissions (header; item 50; item 51).** All three landed after
  the report file: docstring patch 19:42:28, D-1 premises check
  19:42:43, L-9 design 19:43:53 vs report 19:41:03 IST. STALE (by
  1–3 min). Note: the correction handoff said these were "DONE
  before you started the refresh" — true for the REGISTER refresh
  (real ~19:47 IST), not for the status report (19:41:03 IST). The
  report's omission is staleness, not wrong-at-write-time.
- **S11 — P11 leg proposal + numbers missing (item 31; REMAINING
  item 2).** The proposal (19:54:45 IST) corrects "31st" → "32nd"
  and gives the numbers (578+24+22 = 624 controls; 32 pages / 27
  routes / 38 files; B1 32/32). Postdates the report. STALE
  (omission). The report's "578 → 578 + N (N counted fresh, not
  guessed)" is now superseded — N is 22, total 624.
- **S12 — 367 follow-ups missing (item 49).** Empty-state "Refresh
  graph" 8/8 PASS on Blast Radius + 8/8 on Network Topology; mock
  log now per-run, verified by Blast Radius full re-run 62/62 with
  a log holding only that run (18 lines, all 200). Note file
  19:55:15 IST. Postdates the report. STALE (omission).
- **S13 — Gate 17 proposals missing (item 52; PHASE SUMMARY P4).**
  R3 conditional restatement proposal (19:50 IST, 9,495 B), O2
  evidence-standard proposal (19:51 IST, 11,678 B), Gate 17 closure
  checklist (19:53 IST, 14,532 B), hard-bound mechanism design
  (19:55:51 IST, 15,703 B). Postdate the report. STALE (omission).
  The report's "Still open: O2 core, O2-P2 measurement, R3
  restatement" is stale — O2-P2 is measured, and R3 + O2 are now
  proposed (the rulings are still open).
- **S14 — Docstring patch omission (item 50; REMAINING item 9).**
  "The refinement_obligations.py docstring fix ... is NOT approved
  yet — do not add it to the commit until MacBook clears it." Still
  true (MacBook has not cleared it), but the patch file exists
  (READY, 19:42:28 IST, 85 s after the report) and the report does
  not mention it. STALE (omission, by ~1.5 min).

### Register (register-refresh/cloudsentinel-v4-implementation.md, 116,750 B, md5 5576714c, corrected 19:52:07 IST)

- **R1 — "Eleven of twelve dimensions" WRONG AT WRITE TIME (lines
  587, 1039).** Same as S1 — the crosscheck (19:37:55 IST) predates
  the refresh (real ~19:47–19:50 IST) by ~10 min. The register
  carries the wrong claim twice. GENUINE.
- **R2 — Plan size INTERNAL INCONSISTENCY (lines 591/592 + 1043 vs
  line 1074).** Lines 591/592 and 1043 cite the plan as "18,336 B,
  323 lines, sha256 `ee4dfde6…`" while line 1074 says "The
  second-run plan is now 18,376 B (was 18,336 B — the +40 B is the
  mode-flag edit)". The register contradicts itself on the plan
  size, and no line gives the new hash (`378f0da1…`). GENUINE.
- **R3 — "31st page" / "31st B1 row" WRONG + INTERNALLY
  INCONSISTENT (runbook cross-check section).** Same as S3 — the
  register says "it would be the 31st page" and "add a Phase 2 leg
  + 31st B1 row" while its own counts say "Exposure Chains landing
  would make it 32 pages / 27 routes". The P11 leg proposal
  corrects it (Microsegmentation is the 31st, Exposure Chains the
  32nd). GENUINE.
- **R4 — Docstring patch "being prepared" MISSED BY THE CORRECTION
  (closing "still open" list, line 1426).** "the obligations-module
  docstring correction patch is being prepared as a file, ready once
  MacBook clears it — do NOT apply it to the module". The patch was
  READY at 19:42:28 IST — ~10 min before the round-3 refresh was
  written. The correction fixed the O2-P2 paragraph's instance but
  not this one, so the corrected register still contains a "being
  prepared" line. GENUINE (wrong at write time; the correction's
  own miss).
- **R5 — "NEXT: Butter is drafting the R3 conditional restatement"
  WRONG AT WRITE TIME (line 1026, docstring paragraph — written by
  the correction).** The R3 proposal file is 19:50 IST, ~2 min
  before the correction (19:52:07 IST). The proposal is DONE
  (9,495 B; "guaranteed eventual recovery" → "the recovery
  workflow wins over the declared outcome set within the declared
  bounds"). GENUINE (the correction introduced this stale line).
- **R6 — "NEXT: Mayonnaise is checking whether the Exposure Chains
  page consumes the D-1 surface" WRONG AT WRITE TIME (line 1313,
  D-1 premises paragraph — written by the correction).** The
  consumer check file is 19:49:59 IST, ~2 min before the
  correction. The check is DONE (4,342 B; Exposure Chains is NOT a
  sixth D-1 consumer — it calls only the inventory list and the
  security graph, never the detail or twin endpoint). GENUINE (the
  correction introduced this stale line).
- **R7 — "L-10 in progress" STALE (line 1413, closing queue).** The
  L-10 design file is 19:52 IST — the same minute as the correction
  (19:52:07 IST). The design is DONE (20,944 B; 22 assert sites,
  inline RuntimeError replacement). STALE (by minutes; essentially
  simultaneous).
- **R8 — Beta implementation "in progress" OMISSION (line 1410,
  Current state).** "implementation in progress (Beta, VM only —
  Green Peas is checking it against the D9 script's expectations)".
  The implementation exists (migration 19:21:07 IST, patch
  19:44:58 IST, prerequisites check 19:40:18 IST); the register
  does not record that it exists or its test results (414/5/0).
  The Green Peas check is genuinely in progress (no DONE entry).
  OMISSION.
- **R9 — Post-correction work missing (omission).** The register
  (corrected 19:52:07 IST) does not record: the L-10 design DONE
  (19:52 IST), the Gate 17 closure checklist DONE (19:53 IST), the
  P11 leg proposal + numbers (19:54:45 IST; 624 controls, 32/27,
  B1 32/32), the 367 follow-ups DONE (19:55:15 IST; 8/8 + 8/8,
  per-run log), the hard-bound design DONE (19:55:51 IST; 15,703 B),
  the Beta D9 live-run dispatch (~19:54 IST), or Mayonnaise's
  578+M+N dispatch (now DONE). STALE (omissions, by minutes). The
  D-1 consumer check (19:49:59 IST) and the R3/O2 proposals
  (19:50/19:51 IST) also postdate the refresh's content freeze but
  predate the correction — the correction was scoped to the two
  stale lines and did not fold them in. STALE.
- **R10 — "578 → 578 + N controls (N counted fresh, not guessed)"
  STALE (runbook cross-check + P7 list cross-check).** N is now
  known (22), total 624. The numbers are in the P11 leg proposal
  (19:54:45 IST). STALE.

### MEMORY.md (89,646 B, md5 c7ab4dcc0)

- **M1 — STOP entry status report stale.** "REFRESHED 2026-12-07
  ~19:35 IST ... 70,601 B, md5 49011beb" → round 3 (95,978 B, md5
  1104553d). STILL OPEN (audit 2's M1).
- **M2 — STOP entry register stale.** "REFRESHED 2026-12-07 ~19:01
  IST ... 58,549 B, md5 64955122" → round 3 (116,750 B, md5
  5576714c). STILL OPEN (now two revisions behind).
- **M3 — STOP entry queue stale.** "MacBook queue: re-pin (active),
  then SNAP review..." → re-pin closed (368); queue is SNAP review
  (active) → P9 build → literature review → session-expiry fix →
  Exposure Chains → U08B leg re-run. STILL OPEN (audit 2's M2).
- **M4 — STOP entry D9 script stale.** "D9 comparison script being
  written" → DONE (9,623 B, harness 11/11). STILL OPEN (audit 2's
  M3).
- **M5 — STOP entry pins stale.** "re-pin DONE 2026-12-07, MacBook
  verifies" → 368 VERIFIED PASS; extended pin now 9c818f48… (127
  decls, VM only). STILL OPEN (audit 2's M5).
- **M6 — STOP entry vs P4 line Gate 17 internal inconsistency.**
  STOP entry says "extended pin → 14004fbc…, 126 tests" while the
  P4 line records T2 pin (→ 9c818f48…, 127 decls) + O3 closure (133
  tests) + O2-P2 measurement. STILL OPEN (audit 2's M4).
- **M7 — P4 line "Still open" internally contradicted (NEW).**
  "Still open: O2 core, O2-P2 measurement, R3 restatement, T2 pin
  (closure done, pin next)" — the same line later records "T2 pin
  DONE" and "O2-P2 forced-timeout measurement DONE". The background
  memory job appended the DONE records without updating the "Still
  open" clause. INTERNAL INCONSISTENCY (new).
- **M8 — P11 line register revision stale.** "REFRESHED 2026-12-07
  ~18:22 IST ... (47,872 B, md5 b3d47ee9)" → round 3 (116,750 B,
  md5 5576714c). STILL OPEN (audit 2's M6, now three revisions
  behind).
- **M9 — P11 line inventory stale.** "MacBook verifies the re-update
  before it counts as landed" → 365 verified, it IS the checklist.
  STILL OPEN (audit 2's M10).
- **M10 — P10 line queue stale.** "MacBook has the P10 first-run
  verification queued LAST..." → 364 PASSED. STILL OPEN (audit 2's
  M9).
- **M11 — P9 rebase plan line "Beta's proposals table is
  design-only"** → design verified (366) + implementation DONE.
  STILL OPEN (audit 2's M7).
- **M12 — P5 line "OPEN: action-space gap, proposal table."** →
  design verified + implementation DONE. STILL OPEN (audit 2's M8).
- **M13 — Second refetch missing (grep `f26a077c` = 0).** STILL OPEN
  (audit 2's M11).
- **M14 — Refresh package missing (grep "refresh package" = 0).**
  STILL OPEN (audit 2's M12).
- **M15 — Checklist update missing (grep "next-commit checklist" =
  0).** STILL OPEN (audit 2's M13).
- **M16 — Security Posture size stale by 17 B (P7 Security Posture
  line: "29,464 B" vs Mac file 29,481 B).** STILL OPEN (audit 2's
  M15). Same class, new instances: P7 Exposure line (75,330 B vs
  Mac 77,106 B), Identity line (40,454 B vs Mac 41,566 B), Threat
  Intel line (46,042 B vs Mac 46,207 B) — VM build sizes, not
  current Mac sizes.
- **M17 — Header comment stale (meta).** "file is ~25,200 B
  (2026-12-07)" vs actual 89,646 B. The budget comment is 3.5×
  out of date. MINOR.

Repaired since audit 2 (noted, not findings): the P4 line now
records the O2-P2 measurement, the docstring patch READY, the R3/O2
proposals, the Gate 17 closure checklist, the hard-bound design, the
L-6/L-9/L-10 designs, the D-1 premises check, the D-1 consumer
check, the P11 leg proposal + numbers (624), the 367 follow-ups, and
the P5 implementation (414/5/0). The background memory jobs have
folded in most of the post-19:35 work — but the STOP entry and the
P11/P10/P9/P5 lines still lag, and M13/M14/M15 (refetch, refresh
package, checklist) are still absent entirely.

### Next-commit checklist (next-commit-checklist.md, 7,054 B, file 19:22:40 IST, stamped ~19:42 IST)

- **C1 — "patch base is STALE" (line 12).** STILL OPEN (audit 2's
  C1; the re-base is DONE — rebased patch only, patched App.tsx
  md5 5dcca858…).
- **C2 — Pin wording misleading (re-pin line).** "extended
  a951bc8f… unchanged" — the extended pin has since moved (VM only)
  to 9c818f48…. STILL OPEN (audit 2's C2).
- **C3 — Register refresh missing (omission).** The checklist does
  not record the 19:44 register refresh (92,267 B, md5 5a1e5d91),
  the round-3 refresh (116,750 B, md5 5576714c), or the round-3
  status report (95,978 B, md5 1104553d) as VM-only items to apply
  + commit when the Mac returns. STILL OPEN (audit 2's C3, now
  worse).
- **C4 — Timestamp inflated (NEW).** "Updated 2026-12-07 ~19:42
  IST" vs file mtime 19:22:40 IST (real ~19:23 IST). The checklist
  is ~19 min older than its stamp. (See K1.)
- **C5 — "P5 proposals table (migration 0028) — implementation IN
  PROGRESS".** The migration file existed at 19:21:07 IST (~90 s
  before the checklist was written). STALE (by minutes; the
  implementation was being built as the checklist was written).

## Source-level findings (not record discrepancies)

- **F1 — L-1 design has a known gap (fourth urlopen site).**
  Audit 2's F1, still open. The L-4 entry records: osv_lookup
  fetches with a direct urlopen, a fourth inline site the L-1
  design did not name. The L-1 design named three urlopen sites;
  the OSV fetch is a fourth, so the L-1 redirect policy does not
  cover it. A one-line follow-up to L-1 is owed. (Recorded in
  MEMORY's L-4 line and the status report's item 51; not fixed.)
- **F2 — Mode flag (audit 2's F2) — CLOSED.** The mode flag is DONE
  and verified (harness 11/11, dry-mode rerun, real-mode test
  against a throwaway export with a synthetic stub proposals
  table). The "do not run the real second run until the mode flag
  exists" blocker is closed. The real run still awaits the
  verified/landed P9 lab and proposals table.
- **F3 — P11 leg proposal line 241 typo — CLOSED.** The proposal
  said ExposureChains.tsx is 2,789 lines; the file is 2,788
  (wc -l; md5 d9085aab… unchanged). Caught by Max, fixed (proposal
  now 13,889 B, line 241 reads 2,788).
- **F4 — O2-P2 soft-timeout qualification (programme finding, not a
  record discrepancy).** The guard returns the fallback but not
  necessarily within the deadline (usually ~52 ms, sometimes 9–15
  s, once 300 s vs a 50 ms deadline). The hard-bound design
  (15,703 B) shows a true wall-clock bound IS possible without
  changing verdict semantics — because the killing set is advisory
  (the verdict is computed before the call), a kill can only change
  minimum_block, never the verdict — and recommends Mechanisms 5 +
  6 together. Whether a hard bound is required at all is the
  soft-timeout ruling (Mohit/MacBook). The records state this
  correctly; no correction is owed to them.

## Verified agreements (checked, no discrepancy)

- HEAD `e91ee6d`, 34 files, +7,173 / −261, pushed ~19:05 IST, 45
  objects, 137.21 KiB — all three records + programme register.
- Status report 95,978 B, md5 `1104553d`; register 116,750 B, md5
  `5576714c` — md5sum re-run just now.
- Full backend suite 6,305 passed / 0 failed / 34 skipped in
  780.93 s (post-Hold-10) — all three records + Addendum 348.
- Full suite at 7cce5b0: 6,298 passed / 0 failed / 34 skipped in
  896.73 s — register + Addendum 345.
- App pin `c7c727d1b5dcfd220199625f3934432ceca456b9d2b6466fe8a0e3e11b347c57`;
  engine `a8e60c15…`; extended `a951bc8f…` at 368 time — Addendum
  368, register, status report.
- R2 suite 15 passed + model tests 105 passed + validators 42/42 +
  33/33 (368) — Addendum 368, register.
- Live click test 290/290 (Blast Radius 62, Security Posture
  27+18+25, Network Topology 68, Microsegmentation 90), 0 failures,
  0 console/page errors — Addendum 367, status report, register,
  MEMORY.
- D12 re-run 39/50 (78.0%), correction 11/50 (22.0%) — status
  report, register, MEMORY.
- Pins now: engine `a8e60c15…`, extended `9c818f48…` (127 decls, VM
  only), app `c7c727d1…` — status report, register, MEMORY (P4
  line).
- L-6 design 19,080 B; L-9 design 20,616 B; L-10 design 20,944 B;
  D-1 premises check 9,278 B; docstring patch 2,951 B + note
  4,917 B; R3 proposal 9,495 B; O2 proposal 11,678 B; Gate 17
  checklist 14,532 B; hard-bound design 15,703 B; P11 leg proposal
  13,889 B; D-1 consumer check 4,342 B; follow-ups note 3,774 B +
  empty_state_click.py 7,482 B — all verified by wc.
- Crosscheck 9,421 B; prerequisites check 5,893 B; hybrid premises
  check 9,026 B — verified by wc.
- ExposureChains.tsx 156,647 B, 2,788 lines, md5 `d9085aab…`;
  rebased patch 2,882 B, md5 `e93c21bb…`; patched App.tsx 56,472 B,
  md5 `5dcca858…`; wired re-check 11/11 × 3; landing instructions
  8,772 B; package check 6/6 PASS — verified.
- Dataset: 2,532 records (1814/3/706/2/2/2/3); manifest
  `c11808f0…`; SHA256SUMS 13/13; pack 11 files / pack-SHA256SUMS
  10/10; final dataset state check 6/6 PASS — verified.
- 624 controls (578+24+22); 32 pages / 27 routes / 38 files; B1
  32/32 — P11 leg proposal (verified: extractor run in a scratch
  dir, controls.json still 90,759 B).
- MacBook queue: SNAP review (active) → P9 build → literature
  review → session-expiry fix → Exposure Chains → U08B leg re-run
  — status report, register (the STOP entry in MEMORY is stale on
  this).

## What the next refresh must fold in (not done here — report only)

1. Fix the "Eleven of twelve dimensions" claim in both records (the
   design defines twelve dimensions D1–D12; D0 is a source
   measurement, not a dimension). The draft's §8 line 720 is the
   source; do not copy it.
2. Fix the plan hash in the status report (`378f0da1…` for the
   18,376 B plan) and the plan size in the register (lines 591/1043
   say 18,336 B; line 1074 says 18,376 B — reconcile to 18,376 B +
   hash `378f0da1…`).
3. Fix "31st page" / "31st B1 row" in both records → 32nd
   (Microsegmentation is P-31, Exposure Chains is P-32; B1 32/32).
   Record the numbers (624 controls, 32 pages, 27 routes, 38
   files).
4. Fix the register's three stale lines (R4, R5, R6): the docstring
   patch is READY (line 1426), the R3 proposal is DONE (line
   1026), the D-1 consumer check is DONE — NOT a sixth consumer
   (line 1313). Update the closing queue (L-10 DONE, Red Panda on
   L-11).
5. Fold in the post-refresh work: L-10 design, Gate 17 closure
   checklist, P11 leg proposal + numbers, 367 follow-ups (8/8 +
   8/8, per-run log), hard-bound design, R3/O2 proposals, D-1
   consumer check, Beta's D9 live-run dispatch.
6. Record the Beta implementation as existing (migration 0028 +
   table + list/by-id endpoints, 414 passed / 5 skipped / 0
   failed, patch verified applies cleanly) in both records; the
   Green Peas check is the in-progress item, not the implementation.
7. Record the hybrid premises check's 2 drifts (D1 auth, D2
   limit-error shape) in both records; the hybrid design's H1–H5
   rulings now have premises-check input.
8. Reconcile MEMORY: the STOP entry (status report → round 3,
   register → round 3, queue → SNAP review active, D9 script →
   DONE, pins → 368 VERIFIED PASS + extended 9c818f48…, Gate 17 →
   T2/O3/O2-P2 done); the P4 line's "Still open" clause (remove T2
   pin + O2-P2 measurement); the P11 line's register revision (→
   round 3) and inventory (→ 365 verified, it IS the checklist);
   the P10 line's queue (→ 364 PASSED); the P9 rebase plan line
   ("design-only" → implemented); the P5 line ("OPEN" →
   implemented); add the second refetch (`f26a077c…`), the refresh
   package, and the checklist update; fix the header comment
   (89,646 B, not ~25,200 B).
9. Update the checklist: the re-base (done, rebased patch only),
   the 19:44 + round-3 register refreshes and the round-3 status
   report (VM-only items to apply + commit), the extended-pin
   wording (9c818f48… VM only), and the P5 implementation (exists,
   awaiting MacBook verification).
10. Date the next refresh by real time (file mtime), not by the
    inflated ~20:xx clock. The programme register's timestamps need
    a note that the ~20:02–~20:18 IST stamps are ~30 min ahead of
    real time.
