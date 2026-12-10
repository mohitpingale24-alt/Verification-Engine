# README re-fetch check — FAILED twice, stopped (Alpha), 2026-12-07 ~19:26 + ~19:53 IST

**Result: FAILED on both runs — stopped, per the task rule.
No README change was made, nothing was fixed silently.**

The README (`datasets-README.md`) is the document MacBook,
Mohit, and P11 will follow to re-fetch and verify the dataset.
This check followed its re-fetch commands exactly, in a
disposable dir — twice. Both runs failed on the same two
network timeouts. Per the task rule ("if any command fails or
any number moves, say so plainly and stop"), the runs stopped
there: the adapters never ran, no record count was produced,
and the verification commands were not attempted in either
disposable dir. The re-run section below records the second
run; the first run's record follows it unchanged.

## Re-run (one, authorised) — same failure, ~19:53 IST

The main chat authorised **one** re-run, same procedure,
fresh disposable dir, no changes to the README or the
scripts. It failed **identically**:

| # | Command | Exit | Outcome |
|---|---|---|---|
| 1 | `python3 acquire.py` | **1** | **FAILED** — same KEV error: cisa.gov unreachable after 3 attempts (timed out). Nothing saved. |
| 2 | `python3 acquire_records.py` | **1** | **FAILED** — OSV both OK (same byte counts), then same NVD error: CVE-2020-14343 unreachable after 3 attempts (timed out). CVE.org never reached. |
| 3 | `python3 acquire_zoo.py` | **0** | **OK** — same 3 graphs, same hashes. |
| 4 | `python3 build_manifest.py` | **1** | **FAILED** — same consequential `FileNotFoundError: raw/kev-summary.json`. |

Run took ~285 s (same timeout budget as the first run).
Partial `raw/` at deletion: the same 2 OSV records +
summary and the same 3 Zoo graphs + summary. Disposable dir
deleted afterwards (confirmed).

**What two identical failures mean.** The first run could be
read as one-off flakiness. Two consecutive runs, ~25 minutes
apart, failing on the *same two hosts* (cisa.gov KEV,
services.nvd.nist.gov) with 3-attempt timeouts each time,
while OSV and Zoo succeed on both runs, is a persistent
reachability problem from this sandbox for those two hosts
right now — not a one-off flake, and not a README error.
(The earlier successful runs were ~12:11–13:34 UTC; both
failed runs were ~13:51–14:23 UTC.) No cause is claimed
here: the sandbox's egress filtering has blocked hosts
before, but that is a hypothesis, not a measurement. The
shipped dataset is unaffected (manifest `c11808f0…`,
SHA256SUMS 13/13, re-verified in `dataset-state-20261207.md`).

**No further retries without a decision from the main chat.**
The authorised re-run is spent. The runtime approval for
continuing was not answered in time on either run, so any
further attempt also needs an explicit go-ahead. Options for
the main chat: wait and re-run later (the hosts may recover),
run from a different network (e.g. the Mac, which fetched
these sources before), or accept the two failed runs as the
current evidence and leave the README as is — its commands
are correct and its failure-mode documentation is confirmed
accurate twice over.

## First run (~19:26 IST) — record as written at the time

`~/workspace/v4-work/readme-refetch-check/` — the 3
acquisition scripts + `build_manifest.py` + `adapters/`
copied from the work dir, no data carried over. Deleted after
the run (confirmed: no `readme-refetch-check` entry remains
under `~/workspace/v4-work/`).

## Commands run, exactly as the README lists them

Run from the disposable dir, 2026-12-07 ~19:21–19:26 IST
(the run took ~285 s, almost all of it timeouts).

| # | Command (README §"How to re-fetch") | Exit | Outcome |
|---|---|---|---|
| 1 | `python3 acquire.py` | **1** | **FAILED** — `acquire: KEV FAILED: https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json unreachable after 3 attempts: <urlopen error timed out>`. Fail-closed: nothing saved for KEV; no EPSS/ATT&CK files, no summaries written. |
| 2 | `python3 acquire_records.py` | **1** | **FAILED** — OSV both OK (GHSA 2,647 B, PYSEC 2,473 B, aliases as expected), then `acquire_records: NVD CVE-2020-14343 FAILED: https://services.nvd.nist.gov/rest/json/cves/2.0?cveId=CVE-2020-14343 unreachable after 3 attempts: <urlopen error timed out>`. CVE.org never reached (the loop returns 1 on the NVD failure). |
| 3 | `python3 acquire_zoo.py` | **0** | **OK** — Noel 19 nodes / 25 edges, 4,460 B, sha256 `5e917850c07cdf66…`; Cernet 41 / 59, 13,486 B, `80d08006bf0b0551…`; Cogentco 197 / 245, 46,885 B, `7bb74d02a384ecc0…`. All byte-identical sizes to the manifest. |
| 4 | `python3 build_manifest.py` | **1** | **FAILED** — consequential, not independent: `FileNotFoundError: raw/kev-summary.json` (command 1 wrote no summaries, so the builder has nothing to load). |

**Not reached:** the 7 adapter commands, the 2,532-record
count, and the verification commands (manifest hash,
SHA256SUMS, `record_sha256` values). No numbers were produced
to compare, so nothing is claimed about them here.

Partial state at deletion: `raw/` held only the 2 OSV
records + `osv-p7-summary.json` and the 3 Zoo graphs +
`zoo-summary.json`. No KEV/EPSS/ATT&CK/NVD/CVE.org files.

## What this failure is — and is not

- **It is the README's own documented intermittent failure
  modes, hitting on the same run.** KEV slowness (the README
  records 19.7 s measured for HTTP 200; the scripts use a 60
  s KEV timeout) and NVD flakiness (CVE-2023-32681 timed out
  3× at 30 s during acquisition; the README says the script
  exits non-zero and saves nothing — fail-closed, correct —
  and a re-run fetches only the missing records). Both
  earlier re-fetch runs (Beta's ~13:29 UTC, Alpha's 13:33
  UTC) succeeded first try with no retries; this run hit
  both timeouts. The failures are in the public sources'
  reachability from this sandbox right now, not in the
  commands' wording: the commands ran exactly as written.
- **It is not a README error.** No command was mistyped, no
  flag was wrong, no file was missing from the procedure.
  The Zoo command ran clean and its numbers matched the
  manifest exactly. The two failures are the timeouts the
  README already warns about.
- **It is not a dataset defect.** The shipped dataset, its
  manifest (`c11808f0…`), and its SHA256SUMS (13/13) were
  untouched by this run and were re-verified in the state
  check (`dataset-state-20261207.md`) minutes earlier.

## What happens next — needs a decision, not a silent retry

The README's own guidance for both failures is to re-run
(the scripts resume: existing raw files are revalidated, only
missing records are fetched). A retry will very likely succeed
— both earlier runs did. **But this run was not retried:**
the task rule says stop on a failed command, and the runtime
approval for continuing the run was not answered in time, so
a retry still needs an explicit go-ahead. The next step is a
decision from the main chat: re-run the README commands in a
fresh disposable dir (same procedure, no changes), or accept
this run as evidence that the documented flakiness is live
and leave the README as is. Either way, the README itself
needs no edit from this run — its commands are correct; its
failure-mode documentation is confirmed accurate.
