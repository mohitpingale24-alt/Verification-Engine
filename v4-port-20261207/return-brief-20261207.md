# Return brief — 2026-12-07 evening (prepared 20:29 IST, for Mohit's return ~21:00 IST)

## Evening in one line
Addenda 361–368 closed. Live click 373/373 across 9 pages. Exposure Chains built (D2 fails honestly; hybrid design done). Gate 17 discharge work done, still open on 3 rulings. Security review 20261207b + 11 fix designs (L-11 pending). P9 build + rebase plan + fix designs done. P10 first run verified.

## Decisions owed — yours
1. **Alpha dataset re-run** — cisa.gov + NVD timed out twice from this sandbox (14:12, 14:33 UTC). Options: wait and re-run later / run it from the Mac / accept the two failed runs as current evidence and leave the README as is. Nothing blocked — the shipped dataset is unaffected.
2. **Gate 17 rulings** — O2 evidence standard A (independent 2.0 reference checker) / B (finite agreement, no independence) / C (keep O2 open); soft-timeout sufficiency — the guard trips but not within deadline (usually ~52 ms, sometimes 9–15 s, once 300 s vs a 50 ms deadline); R3 conditional restatement proposal.
3. **Hybrid endpoint H1–H5 + D1 auth + D2 error shape** — MacBook to rule (briefed in the designs).
4. **L-1 fourth urlopen site (osv_lookup)** — one-line follow-up to the L-1 design.
5. **Advisory reader fix** — same hold as Fix B or separate (MacBook rules).
6. Older, still open: who edited 12 Mac files 2026-12-05 ~11:13–11:41 IST; recovery-execution cancel owner-only vs owner-or-creator; r6 Mac reconciliation paused at 54/390 files.

## Mac steps when you're back (from next-commit-checklist.md, updated 20:21 IST)
1. Apply the LATEST status report once (round 4, 118,797 B, md5 772d0486…) + register (135,950 B, md5 a516aa29…), pull-back verify.
2. Fresh Mac pull-back for the re-pin (Addendum 368): md5s ba305890… / ec061a2b…, recompute the app pin, stray-657eec52 search.
3. Commit + push (HEAD e91ee6d; never `git add -A` — use the checklist as the add list).
4. Frontend suite (128 tests), full backend suite, CSX-SRB first Mac run, U08B leg re-run, live OSV re-scan.

## Still blocked
- Mac was offline at last check (last seen 18:46 IST) — the pull-back, commit and all Mac runs wait on it.
- Red Panda L-11 design: 36 min silent (last message L-10, 14:22 UTC; previous ten designs took 2–9 min each). Main agent is checking the chat.
- MacBook SNAP review: dispatched 13:48 UTC, no verdict yet at ~21:00 IST (~71 min). MacBook reports on completion, so this is a watch item, not a confirmed stall — check if it passes 2 hours.

Sources: ~/workspace/v4-work/next-commit-checklist.md; ~/workspace/v4-work/STATUS-REPORT-20261207.txt; ~/workspace/v4-work/register-refresh/cloudsentinel-v4-implementation.md.
