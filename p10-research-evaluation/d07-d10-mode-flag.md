# measure_d07_d10.py dry-run/real-run mode flag — note

Added 2026-12-07 (Green Peas, VM only, no real run, no Mac
touch). This closes the blocker found in the header-fix note
(`d07-d10-docstring-fix.md`): the script wrote false dry-run
claims into real-run records.

## The flag — and why it is a CLI argument, not the run id

`--mode dry|real`, required, no default, validated loudly
(missing or invalid → `measure_d07_d10: FAIL: Usage: ...`,
exit 1, before any record is written).

It is an explicit CLI argument, NOT derived from the run id.
The run id is a free-form label chosen at run time: a real run
id could start with "dry-run-" (or a dry run could use another
id), and the mode would then be silently wrong — writing false
dry-run claims into real-run records (or the reverse), the
exact defect this flag fixes. An explicit flag cannot be
silently wrong: a missing flag fails, a typo'd value fails, and
the call site states the mode in plain words.

Usage: `python3 harness/measure_d07_d10.py <work-dir> <run-id>
<export-zip> <lab-tree> --mode dry|real`

## What the flag sets, per run

- `dry_run` in the D7, D10 and D9-readiness record values:
  `mode == "dry"` (True in dry mode, False in real mode).
- The record tree name: dry → "disposable copy of the VM P9
  build"; real → "landed Mac P9 lab (read-only copy pulled to
  the VM)".
- The verification string: dry → "MacBook rules on the lab run
  in an Addendum once the lab is verified and landed (D4). This
  dry run is not verification."; real → "MacBook rules on the
  lab run in an Addendum (D4)."
- The D9 readiness status: it follows the EVIDENCE, not the
  mode — `measured` when the proposals table exists in the lab
  tree (code evidence), `awaiting` when it does not. In dry
  mode the VM build has no table, so it is awaiting; in the
  real run the table exists, so it is measured. A real run
  whose lab still lacked the table would correctly stay
  awaiting. The value's `status` is `ready` when the table
  exists, `awaiting` otherwise; `missing` names what this
  record could not verify (when the table exists: the two
  policy rows and the comparison — the comparison script's
  check, not this record's).
- The D9 readiness method / limits / notes strings: dry mode
  keeps the original strings verbatim; real mode uses new
  strings naming the landed Mac lab files (read-only copy),
  the table present or absent as found.
- The print lines name the mode: "D7: measured (dry run) — …"
  vs "(real run)"; "D9 policy-pair: ready — proposals table
  present" when found.

Dry mode reproduces the old script's records: the D7/D10
limits and notes are the neutral strings from the header fix,
and the D9 readiness verification gained one true sentence
("This dry run is not verification.") — everything else in dry
mode is byte-identical to the old output except timestamps.

The docstring was updated (Input line, Usage line, `--mode`
description) and `tree_inputs`'s docstring is now
mode-neutral. The measurement logic is untouched: the D7/D10
measured values are identical in both modes for the same
export (verified below).

## Verification (all three, 2026-12-07)

1. **Harness checks:** `python3 harness/test_harness.py .
   run-20261207-vm1` → **11/11 harness checks passed**, exit 0.
   `py_compile` clean.
2. **Dry mode re-run:** `python3 harness/measure_d07_d10.py .
   dry-run-20261207-vm1 runs/dry-run-20261207-vm1/exports/
   aa6dba05-b793-4d76-a824-6a6adac6d5a5.zip
   runs/dry-run-20261207-vm1/lab-tree --mode dry` → exit 0.
   Diffed against pre-run copies (excluding
   started_at/finished_at): all three records still say
   `dry_run` True, statuses unchanged (D7/D10 measured, D9
   awaiting), tree still "disposable copy of the VM P9 build",
   all measured values identical. The only differences are the
   intended string changes (D7/D10 limits + notes from the
   header fix; D9 verification + one sentence).
3. **Real mode test:** a throwaway run dir
   `runs/mode-flag-test/` (copy of the dry-run export +
   lab-run-summary + a copy of the dry-run lab tree) with a
   SYNTHETIC proposals table added to the copied tree only —
   a stub migration `0028_proposals_table.py` mentioning
   "proposals" and a `Proposal` stub comment in `database.py`,
   both marked as test stubs in the files. This proves the
   code path, not a real proposals table. Ran with `--mode
   real` → exit 0. D7/D10: `dry_run` False, tree "landed Mac
   P9 lab (read-only copy pulled to the VM)", verification
   "MacBook rules on the lab run in an Addendum (D4).". D9
   readiness: status `measured`, value status `ready`,
   `proposals_table_exists` True, notes "Readiness check
   against the landed Mac lab files (read-only copy):
   proposals table present." The D7/D10 measured values are
   identical to the dry run's (excluding `dry_run`) — the
   measurement logic is mode-independent. Fail-loudly checks:
   missing `--mode` → exit 1 with the Usage message; `--mode
   maybe` → exit 1 with the Usage message; both before any
   record is written. The throwaway run dir and its scratch
   files were removed after the test; `runs/` holds only the
   three real dirs again.

## Docs updated

- `harness/README.md`: the dry-run and real-run
  `measure_d07_d10.py` commands now carry `--mode dry` /
  `--mode real`; the script table row names the flag; the
  "Known quirk" paragraph now points here (mode flag exists).
- `second-run-plan.md` step 5: the real-run command now
  carries `--mode real`.

## Known limits (not fixed here)

- The D7/D10 record trees hardcode `chain_id`:
  "p9-lab-chain-v1" without verifying it from the export. The
  real run's plan step 2 covers the chain-fingerprint check
  manually; the script does not check it.
- The D10 limits still say "Postgres runs on the local initdb
  backend, not the Docker backend" — true for the VM dry run;
  the real run's backend is the Mac's, and the record should
  name it. That sentence is environment-specific and was left
  alone; the mode flag's job is the mode, not the backend.
- The real-mode test used a synthetic stub table. The first
  real run against the landed Mac lab is the first true
  exercise of the real-mode path, and MacBook rules on it.
