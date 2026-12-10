# Exposure Chains — landing instructions (single pass)

**Status:** Landing package ready. NOT landed. No Mac touched yet.
**Gate:** MacBook verifies the page first (numbered Addendum — fill
its number in step 0), and the Mac is back online. Nothing below
happens before that gate.

**Supersedes:** the "Landing instructions" section of
`p7-exposure-chains-notes.md`, which cites the old patch and the
old base (55,984 B, md5 `c45ca4ce`). Do not follow that section —
follow this file. The old patch must NOT be used on the current
base.

## File inventory — sizes + md5s (all re-read 2026-12-07)

| File | Size | md5 | Role |
|---|---|---|---|
| `ExposureChains.tsx` (VM deliverable, `~/workspace/v4-work/p7-attack-paths-page/`) | 156,647 B | `d9085aaba0486cadc5223b7078ab1d7a` | The page. Copy to the Mac. |
| `app-wiring-rebased.patch` (same dir) | 2,882 B | `e93c21bbcaef12d70e78512a02d299cc` | **The patch to apply.** 4 hunks. |
| `app-wiring.patch` (same dir) | 2,868 B | `4155e81eeea3162ed24ea4b7d298973f` | **DO NOT USE.** Old base only; kept for the record. Fails `git apply --check` on the current base (exit 1). |
| Mac `App.tsx` BEFORE landing (base) | 56,255 B | `adef916267749ad8e05a3359e22f0355` | Re-check at step 1. |
| Mac `App.tsx` AFTER landing (patched) | 56,472 B | `5dcca8585b958c1037a48498c6df8484` | Verify at step 5. |

Mac checkout: `/Users/mohit/College/ERI-v4`, branch
`codex/cloudsentinel-v4`. Target dir: `frontend/src/`.

## Steps — in order, one command at a time

Mohit pastes commands one at a time and Max sends the next only
after the output. Every step states its expected output; any other
output is a stop.

### Step 0 — Gate (no command)

- MacBook's verification Addendum for this build is in hand
  (number: ______ — fill at landing time).
- The Mac is back online and the checkout is on branch
  `codex/cloudsentinel-v4` with a clean status.
- If either is not true: stop. Do not start.

### Step 1 — Re-check the base md5 on the Mac (stop condition)

Command (one at a time):

```
md5 /Users/mohit/College/ERI-v4/frontend/src/App.tsx
```

Expected output: `adef916267749ad8e05a3359e22f0355`.
Then:

```
wc -c /Users/mohit/College/ERI-v4/frontend/src/App.tsx
```

Expected output: `56255`.

**Stop condition:** any other md5 or size means the Mac's
`App.tsx` has moved since the re-base. **Do not land on a moved
base. Do not force the patch.** Stop and report — the patch must
be re-based again on the new base first (same procedure as
`app-wiring-rebase-note.md`: hand-build the target, diff it,
`git apply --check`, byte-identical).

### Step 2 — Copy the page to the Mac

Max copies the VM file to the Mac with files-only access
(`device files.write`, `vm_path`), byte-for-byte:

- From: `~/workspace/v4-work/p7-attack-paths-page/ExposureChains.tsx`
- To: `/Users/mohit/College/ERI-v4/frontend/src/ExposureChains.tsx`

Then verify by uploading the Mac file back to the VM and diffing
(no command for Mohit to paste — Max does the upload + diff):

- Size: 156,647 B. md5: `d9085aaba0486cadc5223b7078ab1d7a`.
- The uploaded copy must be byte-identical to the VM deliverable.

**Stop condition:** any size/md5 mismatch means the copy is
corrupt or incomplete. Stop, re-copy, re-verify. Do not proceed
to the patch with an unverified page file in place.

### Step 3 — Copy the rebased patch to the Mac

Max copies the patch file to the Mac the same way:

- From: `~/workspace/v4-work/p7-attack-paths-page/app-wiring-rebased.patch`
- To: `/Users/mohit/College/ERI-v4/app-wiring-rebased.patch`
  (checkout root, temporary — it is deleted at step 6).

Verify by upload + diff: 2,882 B, md5
`e93c21bbcaef12d70e78512a02d299cc`.

**Do not copy `app-wiring.patch`.** It is the old-base patch and
must never be applied to this base.

### Step 4 — Apply the rebased patch (two commands, one at a time)

```
cd /Users/mohit/College/ERI-v4 && git apply --check app-wiring-rebased.patch
```

Expected output: no output, exit 0.

```
cd /Users/mohit/College/ERI-v4 && git apply app-wiring-rebased.patch
```

Expected output: no output, exit 0.

**Stop condition:** any error from `--check` or from `apply`
means the base moved or the patch file is wrong. **Do not force
it** (`--reject`, `--whitespace=fix`, and hand-editing the patch
are all forbidden here). Stop and report — go back to step 1 and
re-base.

### Step 5 — Verify the patched App.tsx on the Mac

```
md5 /Users/mohit/College/ERI-v4/frontend/src/App.tsx
```

Expected output: `5dcca8585b958c1037a48498c6df8484`.

```
wc -c /Users/mohit/College/ERI-v4/frontend/src/App.tsx
```

Expected output: `56472`.

**Stop condition:** any other md5 or size means the patch did
not apply as verified. Stop and report. Do not typecheck or
commit a wrongly-patched `App.tsx`.

### Step 6 — Pull-back verify (Max, no Mac command)

Max uploads both Mac files back to the VM and compares:

- `frontend/src/ExposureChains.tsx`: 156,647 B, md5
  `d9085aaba0486cadc5223b7078ab1d7a`.
- `frontend/src/App.tsx`: 56,472 B, md5
  `5dcca8585b958c1037a48498c6df8484`.

Both must be byte-identical to the VM deliverables (the page)
and the hand-built target (the patched App). Then delete the
temporary patch file from the Mac checkout root:

```
rm /Users/mohit/College/ERI-v4/app-wiring-rebased.patch
```

**Stop condition:** any mismatch means the Mac files are not
what was verified. Stop and report — do not run the wired check
or commit until the pull-back matches.

### Step 7 — Wired check on the VM with the pulled-back files

On the VM (not the Mac): refresh the scratch wired tree
(`verify/rebase/wired-check/`) with the pulled-back Mac files —
`App.tsx` (patched) + `Microsegmentation.tsx` (Mac-current) +
`ExposureChains.tsx` — then re-run the wired check exactly as in
`wired-rebase-recheck.md` (mock backend on 8022, wired Vite on
5184, `verify/check_wired.py`, Chromium 1440×900).

Expected result: **11/11, WIRED CHECK PASSED, exit 0, 0
console/page errors** — nav active in Operate immediately after
Exposure Management, 2 P7 findings, GHSA + PYSEC visible.

**Stop condition:** any other count, or any console/page error,
means the landing does not reproduce the verified state. Stop
and report — do not commit. (The count is 11/11, not 63/63:
63/63 is the standalone browser check on the page alone;
11/11 is the wired-app check on the patched App.)

Stop both test servers afterwards (mock 8022, Vite 5184) and
confirm both ports are free. Kill by PID, not by `pkill -f`
(the pattern matches the invoking shell — see
`wired-rebase-recheck.md`).

### Step 8 — Commit on the Mac

Only after steps 1–7 all pass:

```
cd /Users/mohit/College/ERI-v4 && git add frontend/src/ExposureChains.tsx frontend/src/App.tsx
```

```
cd /Users/mohit/College/ERI-v4 && git commit -m "P7: land Exposure Chains page (Addendum NNN)"
```

(Replace NNN with MacBook's verification Addendum number from
step 0. Message wording follows the repo's landing-commit
convention; MacBook/Mohit confirm it at the time.)

Then verify the commit and push, as with the previous landings
(`git log` shows the new commit; `git status` is clean; push to
the branch). Record the new HEAD and the commit hash in the
status report and in MEMORY.md.

## What is NOT part of this landing

- The hybrid endpoint work (D2(c): serve `cut_sets` +
  `counterfactual` from endpoints) does **not** exist yet. The
  page lands with lazy per-advisory enumeration and the honestly
  recorded D2 gate failure (~48–65 s for one advisory on a
  2,000-node / 4,000-edge graph vs the 5 s gate). The hybrid
  design is filed (`hybrid-endpoint-design.md`); building it needs
  its own MacBook verification, then the page can consume it.
- The counterfactual mirror is built and verified, but v1 calls
  no counterfactual (D3: no what-if view).
- The original `app-wiring.patch` is never applied.
- No backend change, no migration, no schema change. The landing
  is two files: one new page + four wiring insertions in App.tsx.

## Stop conditions — summary

| Situation | Action |
|---|---|
| Base md5/size is not `adef9162…` / 56,255 B | Stop. Re-base the patch first. Never land on a moved base. |
| Page copy md5/size mismatch | Stop. Re-copy and re-verify. |
| `git apply --check` or `git apply` errors | Stop. Never force. Go back to step 1. |
| Patched md5/size is not `5dcca858…` / 56,472 B | Stop. Do not typecheck or commit. |
| Pull-back mismatch | Stop. Do not run the wired check or commit. |
| Wired check is not 11/11, or any console/page error | Stop. Do not commit. Report. |

In every stop case: report the step, the expected value, and the
observed value to the main chat. Do not work around a failed
check by editing the patch, the page, or the base on the Mac.
