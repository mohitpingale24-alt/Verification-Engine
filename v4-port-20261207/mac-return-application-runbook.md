# Mac-return application runbook — ERI CloudSentinel-X 4.0

**Status: PREPARATION ONLY. Do not run now — the Mac is offline.**
Drafted 2026-12-07 ~20:29 IST real time (file mtime) by Prestige (Max).
Sources: status report round 4 + register round 4 (both ~20:21 IST real time),
the re-pin note (`p4-extend/doc-fixes/doc-fixes-note.md`), Addendum 368.

## What this is

The moment the Mac is back, there is one ordered list to work through:

1. Apply the latest status report once + pull-back verify.
2. Apply the latest register refresh once + pull-back verify.
3. Fresh pull-back for the re-pin (the two Mac files, expected md5s, plus the
   stray-`657eec52` search that timed out twice before).

Nothing else is applied by this runbook. No commits, no other files, no
server or test runs, no change to MacBook's queue (SNAP review is active).

## Preconditions (check before step 1)

- The Mac is back online. Last seen 2026-12-07T13:16:29Z (18:46 IST,
  Addendum 368); offline since the evening of 2026-12-07.
- Max's files access to the Mac works (list/read/write). If a `files.write`
  times out, do NOT assume it landed — re-read the Mac file first (the
  re-pin had exactly this: the first write timed out and did NOT land,
  confirmed by re-reading; the retry landed cleanly).
- No other Mac work is in flight on these three files. If MacBook or Mohit
  changed any of them while the Mac was offline, the pre-check md5s below
  will not match — that is a STOP, not a reason to overwrite.
- Each step's pull-back verify must PASS before the next step starts.
  Apply each file ONCE. If the pull-back already matches the expected
  md5, the file is already applied — do not re-apply it.

## Step 1 — Status report (apply once + pull-back verify)

Source (VM): `~/workspace/v4-work/STATUS-REPORT-20261207.txt`
Destination (Mac): `/Users/mohit/College/ERI-v4/STATUS-REPORT-20261207.txt`

1. Pre-check — read the Mac file first.
   Expected now (the 18:54 revision): md5 `d47af148…` (33,334 B).
   If the md5 is anything else, STOP. Something changed on the Mac while
   it was offline, or this is the wrong file. Report it; do not overwrite.
2. Apply — copy the VM file to the Mac path (Max: device `files.write`
   with `vm_path`). One write, no edits to the content.
3. Pull-back verify — read the Mac file back and compare.
   Expected after application: **118,797 B,
   md5 `772d04864c22895fbae3bcdc172e3ed9`** (status report round 4,
   ~20:21 IST real time).
   If size or md5 does not match, STOP. Re-read the Mac file once to
   rule out a stale read; if it still does not match, retry the write
   once; if it still does not match, STOP and report. Do not proceed
   to step 2 with an unverified status report.

## Step 2 — Register refresh (apply once + pull-back verify)

Source (VM): `~/workspace/v4-work/register-refresh/cloudsentinel-v4-implementation.md`
Destination (Mac): `/Users/mohit/College/ERI-v4/docs/cloudsentinel-v4-implementation.md`

1. Pre-check — read the Mac file first.
   Expected now (the 19:01 revision): **58,549 B,
   md5 `64955122…`** (applied and pull-back verified at 19:01).
   If the md5 is anything else, STOP. Same rule as step 1.
2. Apply — copy the VM file to the Mac path (Max: device `files.write`
   with `vm_path`). One write, no edits to the content.
3. Pull-back verify — read the Mac file back and compare.
   Expected after application: **135,950 B,
   md5 `a516aa297290803a84091aa6e0c092ea`** (register round 4,
   ~20:21 IST real time).
   If size or md5 does not match, STOP. Same retry rule as step 1
   (re-read once, retry the write once, then STOP and report).
   Do not proceed to step 3 with an unverified register.

## Step 3 — Fresh pull-back for the re-pin (verify only, nothing applied)

The re-pin itself is already on the Mac (applied + pull-back verified at
the time, Addendum 368 VERIFIED PASS). This step re-confirms it from
fresh Mac reads, because the Mac has been offline since and the re-pin
counts as landed only after a fresh pull-back confirms both Mac files.

### 3a. Pull back the two files and compare md5s

File 1 (Mac): `/Users/mohit/College/ERI-v4/backend/app/policy_synthesis.py`
Expected: **75,316 B, md5 `ba305890cfe58c70b15fed894d027a89`**
(line 201 reads `"Validate an inventory security-graph response
(schema 7)."` — the diff is exactly one line, `schema 6` → `schema 7`).

File 2 (Mac): `/Users/mohit/College/ERI-v4/backend/validation/refinement_scope.py`
Expected: **18,326 B, md5 `ec061a2bd6791d1423223b478f899440`**
(`APP_REVIEWED_FINGERPRINT` =
`c7c727d1b5dcfd220199625f3934432ceca456b9d2b6466fe8a0e3e11b347c57`).

Reference copies in the VM (byte-identical at application time):
`~/workspace/v4-work/p4-extend/doc-fixes/fixed-policy_synthesis.py`
(75,316 B, md5 `ba305890cfe58c70b15fed894d027a89`) and
`~/workspace/v4-work/p4-extend/doc-fixes/repinned-refinement_scope.py`
(18,326 B, md5 `ec061a2bd6791d1423223b478f899440`).

If either Mac file's size or md5 does not match, STOP. Do not edit the
Mac files to force a match, and do not re-apply the re-pin from the VM
copies without a main-chat go-ahead — a mismatch means the Mac files
changed while offline, and that needs a ruling first.

### 3b. Recompute the app pin from the pulled-back files (Max, in the VM)

Load the pulled-back `refinement_scope.py` and recompute the app pin
(the same procedure as the Addendum 368 verification).
Expected: app pin
`c7c727d1b5dcfd220199625f3934432ceca456b9d2b6466fe8a0e3e11b347c57`,
scope state `"reviewed"`. Engine pin `a8e60c15…` and extended pin
`a951bc8f…` unchanged by the re-pin (the VM extended pin has since
moved to `9c818f48…` under Gate 17 work — VM only, not landed, not
part of this check).
If the recompute gives any other value, or the state is not
`"reviewed"`, STOP and report.

### 3c. Stray-`657eec52` search (Mohit's terminal, one command at a time)

Background: the old app pin `657eec52…` was replaced by `c7c727d1…`.
Two `files.search` calls for a stray `657eec52` reference both timed
out at the gateway, so the check was never run. A local grep on the Mac
is the right tool — it is fast there, and the earlier timeout was in
the files API, not in a local search. Scope is `backend/` Python files
only: the pin value lives in code, and the register's own history
prose mentions the old value legitimately (docs are out of scope).

Mohit runs one command, pastes the output, then Max sends the next.
No command block, no placeholders, `python3` is not involved here.

Command 1:

```
cd /Users/mohit/College/ERI-v4 && grep -rn "657eec52" backend/ --include="*.py"
```

Expected output — exactly one line:

```
backend/validation/refinement_scope.py:372:    (schema 6 → 7, Addendum 358) moved the pin from ``657eec52...``;
```

That one hit is the docstring's history sentence in
`refinement_scope.py` and is EXPECTED, not stray. Any other hit is a
live code reference to the old pin — STOP, report the file and line,
do not edit it. Zero hits is also a STOP (the history sentence should
be there; its absence means the file is not the re-pinned one — go
back to 3a).

## After all three steps pass

- The re-pin counts as LANDED (fresh pull-back confirms both Mac files,
  recompute matches, stray search clean).
- Record it: a programme-register entry in
  `~/workspace/v4-work/register.md` (date by real time / file mtime)
  with the pull-back md5s and the search result.
- Update MEMORY.md (STOP entry + P4 line): re-pin LANDED, fresh
  pull-back done, stray search clean.
- Report to the main chat, ending YAYAYAY for the application only.

## What this runbook does NOT cover

- Anything beyond these three files. The P9 build, Exposure Chains,
  session-expiry fix, dataset refresh package, and all other VM-only
  work stay VM-only until their own MacBook verification + landing
  instructions say otherwise.
- No `git` commands. The status report and register are file copies,
  not commits; Mohit decides on commits.
- If the Mac comes back with a different HEAD than `e91ee6d`, STOP
  before step 1 and re-check — the pre-check md5s assume that HEAD.
