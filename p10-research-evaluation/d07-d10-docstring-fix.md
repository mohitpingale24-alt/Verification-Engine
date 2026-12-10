# measure_d07_d10.py docstring fix — note

Fixed 2026-12-07 (Green Peas, VM only, no run, no Mac touch).

**The fix:** `harness/measure_d07_d10.py` line 37. The docstring
Usage line listed three arguments (`<work-dir> <run-id>
<export-zip>`) but `main()` reads a fourth (`sys.argv[4]`, the
lab tree). It now lists all four, with a one-line description
of the lab tree:

`Usage: python3 measure_d07_d10.py <work-dir> <run-id> <export-zip> <lab-tree>`
`(<lab-tree> is the lab tree the export came from — the disposable VM copy for a dry run, a read-only copy of the Mac's landed lab files for the real run; the D9 readiness check scans its database.py + migrations/versions for the proposals table.)`

Docstring-only change: no code, no behaviour, no record
affected. The `harness/README.md` "Known quirk" paragraph was
updated in place (the quirk is now marked fixed).

**Re-verified:** `python3 harness/test_harness.py .
run-20261207-vm1` → **11/11 harness checks passed**, exit 0.

**Known remaining staleness (not fixed here):** the script's
header still says "DRY RUN ONLY until the lab is verified and
landed — these records are marked dry_run and live under
runs/dry-run-*, never under a P10 run id". That is now wrong on
both halves: the script also serves the real run (second-run
plan), whose records live under a P10 run id. One-line
follow-up for the next touch — proposed replacement: "Serves
the dry run and the real run — what differs is which lab
produced the export, not the script (see harness/README.md)."

---

## "DRY RUN ONLY" header fix — appended 2026-12-07

Fixed 2026-12-07 (Green Peas, VM only, no run, no Mac touch).

**The fix (string-only, no code, no behaviour, no existing
record touched):**

- Header (docstring, lines 2–4): the "DRY RUN ONLY until the lab
  is verified and landed — these records are marked dry_run and
  live under runs/dry-run-*, never under a P10 run id" is gone,
  replaced with the proposed sentence verbatim: "Serves the dry
  run and the real run — what differs is which lab produced the
  export, not the script (see harness/README.md)."
- D7 record limits (line ~175): it carried the same staleness
  ("DRY RUN ONLY — the lab is built but not verified or landed…"
  plus "neither is a persisted proposal and neither cost is in
  the lab run record" — also false for the real run, where the
  policies ARE persisted as proposals). It did NOT get the
  verbatim script-level sentence — that sentence belongs to the
  script, not to a record's limits field. It got a
  limits-appropriate rewording that holds for both runs: "One
  chain, one finding pair, one snapshot. The policies are
  synthesised in-process by the P5 module during the lab run;
  their costs are the D9 record's subject, not this one's (see
  the D9 readiness / comparison record)."
- Same staleness, same pattern, fixed in the same pass (the task
  named line 2 and line 175; these carry the identical false
  assertion): D10 record limits (first sentence → "One lab run,
  on the chain and scenarios named in the record's inputs."),
  D7 record notes and D10 record notes ("Dry run of the D7/D10
  measurement code against the VM P9 build." → "Measurement of
  the D7/D10 code against the lab export."). The rest of the D10
  limits (rows-lost derivation, postgres backend, L8 run time)
  is scope that holds in both runs and was left alone.

**Re-verified:** `python3 harness/test_harness.py .
run-20261207-vm1` → **11/11 harness checks passed**, exit 0.
`py_compile` clean. The `harness/README.md` "Known quirk"
paragraph was updated in place (header now marked fixed).

**Remaining blocker — the script needs a dry-run/real-run mode
before the real run (NOT fixed here, behaviour change):**
reading the whole file found the same staleness deeper than
strings. The D7, D10 and D9-readiness records hardcode
`"dry_run": True` in their values (lines 141, 245, 344); the
record trees are named "disposable copy of the VM P9 build";
the D9 readiness record's limits and notes still say
"DRY RUN ONLY" / "Dry run of the D9 readiness check against
the VM P9 build" (lines 355, 367); and the D9 readiness record
hardcodes status `awaiting` — in the real run the table exists,
so the half is not awaiting. Run as-is against the landed Mac
lab, the script would write false dry-run claims into
real-run records. The fix is a mode flag (e.g. derived from the
run id or a CLI argument) that sets the value, tree name,
status and strings per run — that is code, so it was left out
of this string-only fix. Do not run the real second run with
this script until the mode flag exists and is verified.
