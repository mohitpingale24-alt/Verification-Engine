# v4-port-20261207 — what this folder is

Ported to the Mac on 2026-12-07 ~21:1x IST, on Mohit's direction ("port everything to mac asap").
69 files, copied byte-for-byte from the VM work directory. Staging only.

## What is landed vs what is staged

LANDED IN THE CHECKOUT (already applied + pull-back verified this evening):
- `STATUS-REPORT-20261207.txt` — round 4, 118,797 B, md5 772d0486… (was the 18:54 revision, d47af148…)
- `docs/cloudsentinel-v4-implementation.md` — register round 4, 135,950 B, md5 a516aa29… (was 58,549 B, md5 64955122…)
- Re-pin pull-back: `backend/app/policy_synthesis.py` 75,316 B md5 ba305890…, `backend/validation/refinement_scope.py` 18,326 B md5 ec061a2b… — recomputed app pin c7c727d1…, state "reviewed". Old pin 657eec52 appears exactly once, line 372, history sentence.

STAGED HERE (on the Mac, NOT in the checkout — nothing in this folder is committed):
- `p7/` — Exposure Chains page + rebased wiring patch + landing instructions + hybrid endpoint design + D-1 redaction design + runbook leg proposal + session-expiry fix patch.
- `p5/` — P5 proposals implementation (note + 0028 patch), Fix C proposal, D9 live-pull check, action-space design.
- `p9/` — P9 lab rebase plan + fix designs + the v1 lab build (operational_lab.py).
- `p10/` — P10 evaluation report draft, second-run plan, literature review, D9 comparison script + notes.
- `gate17/` — Gate 17 discharge analysis + work + T2 pin + O3 closure + O2-P2 measurement + docstring patch + R3/O2 proposals + closure checklist + hard-bound design.
- `security/` — security review 20261207b + all 12 fix designs (M-1, L-1–L-11). L-11 finished after a stall nudge: the figshare DOI does NOT serve the GML files directly (archives + presigned S3, unreachable from the sandbox); the design carries the fallback.
- `dataset/` — Mac dataset refresh package (scripts + manifest c11808f0… + landing note) + SNAP terms review + reproducibility policy + record_sha256 note + README + state check + re-fetch check (failed twice — cisa.gov + NVD unreachable from the sandbox; shipped dataset unaffected).
- `p11/` — final qualification runbook + live-click notes (531 checks, 0 failed, 19 pages) + consistency audit round 3.
- Root — `register.md` (the programme register), `return-brief-20261207.md`, `mac-return-application-runbook.md`, `next-commit-checklist.md`.

## What gates landing

Nothing staged here lands until MacBook verifies it (Addendum) and Mohit rules where a ruling is owed:
- MacBook queue: SNAP review (active) → P9 build → literature review → session-expiry fix → Exposure Chains → U08B Assessments leg re-run → P5 proposals implementation → Fix C → security designs → Gate 17 items.
- Gate 17 stays open on three rulings: O2 evidence standard (A/B/C), soft-timeout sufficiency, R3 conditional restatement.
- P10 second run is blocked on the P9 lab landing + proposals landing + a lab/plan decision (L5/L7 must produce Proposal rows — Fix C proposes how).
- The dataset README re-fetch failed twice (sandbox cannot reach cisa.gov/NVD right now); re-run later or from the Mac, or accept the two failed runs as evidence. No further retries without Mohit's decision.
- HEAD was NOT directly verified (the file API cannot read dotfiles, so .git/HEAD was unreadable). The file-state pre-checks matched exactly (status report d47af148…, register 64955122…), so the port proceeded. Confirm HEAD with one command before the final commit: `git rev-parse HEAD` — expected `e91ee6d`.

## Verify this folder

`cd /Users/mohit/College/ERI-v4/v4-port-20261207 && shasum -a 256 -c SHA256SUMS`

## Do not commit this folder

It is staging, like `v4-records/` and `muse-handoff-20261206/`. Never `git add -A`. The next-commit checklist is the add list.
