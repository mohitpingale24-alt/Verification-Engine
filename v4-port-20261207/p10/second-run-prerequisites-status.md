# P10 real second run — prerequisites status

Checked 2026-12-07 evening against `second-run-plan.md` §0
(the 7 prerequisites) and the current state: the register
(1,428 lines at check time), the P9 rebase plan + fix designs,
the P5 proposals implementation on disk, the D9 comparison
script, the mode-flag note, and the Mac status as recorded in
the register. VM only, no Mac touch, no run. Report only — the
plan was NOT edited.

**Verdict: 1 of 7 met, 1 in progress, 5 blocked. The real
second run cannot start.**

| # | Prerequisite | Status | Evidence |
|---|---|---|---|
| P1 | P9 lab landed on the Mac and verified by MacBook | **BLOCKED** | Register line 1236: "P9 lab (awaiting MacBook build verification + fix-option ruling)". Line 1258: "rebase + L5/L7/L10 fixes start only after MacBook verifies the build + rules on fix options." MacBook queue (lines 1239, 1262, 1320): SNAP review (active) → P9 build → literature review → session-expiry fix → Exposure Chains → U08B leg re-run. Closed: 361–368. No Addendum 369+ exists in the register — the P9 build verification has not started. The lab is built (VM only, Red Panda) and not landed. |
| P2 | Fix A applied — L5/L7 stamp schema 7 | **BLOCKED** | Designs only. `p9-operational-lab/fix-designs.md` §A (25,338 B) is the design; it is not applied: `p9-operational-lab/work/backend/app/operational_lab.py` lines 731 and 763 still stamp `"schema_version": 6` in `_p5_graph_from_projection` / `_p5_findings`. Application starts only after MacBook verifies the build + rules on fix options (register line 1258) — see P1. |
| P3 | Fix B applied as MacBook ruled it — L10 finding reader | **BLOCKED** | Designs only. `fix-designs.md` §B is the design; MacBook has not ruled on the fix option (queued behind SNAP review, see P1). The reader does not exist: `operational_lab.py` line 644 still comments that the L2 manifest's `finding:` dependency is "NOT readable by fetch_current_hashes (no \"finding\" kind...)". The side finding (advisory reader broken similarly) also awaits MacBook's ruling on fixing it in the same hold. |
| P4 | Proposals table (migration 0028) landed and verified | **IN PROGRESS** | Design verified PASS (Addendum 366 — register lines 1199, 1301, 1318), so the plan's sub-condition (design verified before implementation) is met. Implementation in progress (Beta, VM only): `p5-proposals-implementation/build/backend/migrations/versions/0028_proposals.py` exists ("0028: P5 dedicated proposals table (Addendum 366, D5)") plus `proposals-0028.patch`. NOT landed: the Mac migration head is still 0026 (register line 1320: "migration head 0026 (0027 P9, 0028 P5 proposals in progress)"). MacBook has not verified the implementation (register line 1258: "lands after MacBook verifies the implementation"). |
| P5 | Mac online, app running on 8021 | **BLOCKED** | Mac offline. Last recorded status ~19:44 IST: register line 1299–1300, "Mac implementation register REFRESHED again — VM copy only, Mac application PENDING (Mac offline)". No return recorded through the newest register entry (~20:11 IST, line 1424). Lines 1321 and 1408: "The status report + register Mac applications still close first when the Mac returns." No Mac touch was made for this check (register evidence only). |
| P6 | Eval tree rebuilt fresh from the current Mac checkout | **BLOCKED** | The current `eval-tree/` is the first-run tree: 35 files, provenance sources are VM work trees (e.g. `/home/hatch/workspace/v4-work/p9-operational-lab/work/backend/__init__.py`). It has not been rebuilt from the current Mac checkout (HEAD `e91ee6d`, register line 1320). It cannot be rebuilt while the Mac is offline (P5), and it must be rebuilt after the lab + proposals land, since the tree must include the landed files. |
| P7 | D9 comparison code written and verified | **MET** (plan evidence) | `harness/measure_d09_policy_pair.py` exists (9,623 B), follows the §4 spec (NULL cost never 0; lower bound never compared as a total), and passes `harness/test_harness.py` — 11/11, verified in the state check (`p10-state-20261207.md`). Caveat, stated plainly: the plan's evidence is the harness checks; MacBook has NOT independently verified the script — no Addendum exists for it and it is not in MacBook's queue. Its verification will in practice come with the second run, when MacBook re-runs the comparison and rules in an Addendum (D4). |

## What blocks the run, in order

1. **The Mac returns** (P5) — everything Mac-side waits on it.
2. **SNAP review closes, then MacBook verifies the P9 build and
   rules on the fix options** (P1, P2, P3) — the P9 build
   verification is second in MacBook's queue, after the active
   SNAP review.
3. **Fix A + Fix B applied and the lab landed** (P1, P2, P3) —
   application starts only after the ruling.
4. **Beta's proposals implementation verified by MacBook and
   landed** (P4) — the migration file exists on the VM; the
   landing + verification are owed.
5. **Eval tree rebuilt fresh from the current Mac checkout**
   (P6) — a run-time step, after the landings.
6. **Run** — P7 is the only prerequisite already met (per the
   plan's evidence), with MacBook's independent verification of
   the comparison script coming with the run's ruling.

## Staleness in the plan (not a failure, recorded)

- P7's evidence says "passes `harness/test_harness.py`
  (10/10)" — the harness now has **11 checks** (the 11th was
  added in the D9 comparison-script task, after the plan was
  written). The script passes 11/11; the plan's "10/10" is
  stale, same as the draft's.
- The plan's §1 says "The D12 re-run (`d12-rerun-20261207`,
  39/50) is the last count" — still true, but the register has
  grown to 1,428 lines since, so the run-time D12 count will
  differ. The plan already requires re-running D12 at run time,
  so this is handled, not a gap.
