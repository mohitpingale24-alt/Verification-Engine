# Verdict correction — RemoteDisconnected (r4 verdict sentence)

**Date:** 2026-11-30 (Step 1 security closure)
**Corrects:** `acceptance/FINAL-VERDICT-stab-20261129-r4.md`, residual
"RemoteDisconnected (new LOW, backend r4 worker)" (§ residuals, lines
~117–122). The r4 verdict file itself is **not** edited — it is the
accepted record; this note stands beside it.

## The sentence as written (wrong)

> "`osv_query`'s querybatch fetch catches only `(URLError,
> TimeoutError)`, so `http.client.RemoteDisconnected` escapes unwrapped
> (observed live). Scan-level handlers still terminate scans safely,
> but `refresh_advisories` (ConnectionError-only catch) would propagate
> it instead of falling back to cache."

## What is wrong with it

Two errors, both established by the class hierarchy and by the code,
not by a live observation:

1. **Handlers DO catch it.** `http.client.RemoteDisconnected` subclasses
   builtin `ConnectionError` (`RemoteDisconnected` →
   `ConnectionResetError` → `OSError` → `ConnectionError`), so every
   `except ConnectionError` handler in the path already caught it:
   `refresh_advisories()` (`service.py`, `except ConnectionError` →
   falls back to cached advisories) and `_run_sbom_scan()` (broad
   `except Exception` → fails the scan cleanly). The sentence's claim
   that `refresh_advisories` "would propagate it instead of falling
   back to cache" is false. Behaviour was safe in r4.
2. **"Observed live" has no corroboration.** No log, test, or trace in
   the r4 qualification record shows a `RemoteDisconnected` escaping
   `osv_query` at runtime. The defect was identified by code reading
   (the `except` tuple names only `URLError`/`TimeoutError`, and
   `URLError` wrapping happens only inside `urlopen()` itself, not
   during the later `handle.read()`), not by a live observation. The
   "(observed live)" parenthetical is withdrawn.

## What the residual actually was

A **contract violation only**, LOW, no behaviour impact in r4:
`_osv_vuln_detail`'s docstring promises "any failure is a
ConnectionError", and `osv_query`'s contract is the same — but a
`RemoteDisconnected` raised by `handle.read()` on a dropped connection
escaped as its raw subclass type instead of the `ConnectionError`
these functions raise themselves. The remaining real risk was narrow:
a caller distinguishing `ConnectionError` raised *by* the OSV layer
from transport-level `ConnectionError`s, or logging/metrics keyed on
the exception type, would misclassify this path. The r4 verdict's LOW
rating and its PASS/ACCEPT stand unchanged.

## Fix (Step 1, dev/ only)

`backend/app/data_collection/sbom.py` — `http.client.RemoteDisconnected`
is now converted to the documented `ConnectionError` at all four
transport sites: `_osv_vuln_detail` (urlopen branch and
detail-fetcher branch) and `osv_query` (urlopen branch and fetcher
branch). One subtlety the fix had to respect, proved by a failing
test before the fix landed: because `RemoteDisconnected` IS a
`ConnectionError` subclass, a plain addition to the `except` tuple
was unreachable at `_osv_vuln_detail` — the preceding
`except ConnectionError: raise` caught it first and re-raised it raw.
The subclass handler therefore comes **first** in each chain.
Regression tests:
`backend/tests/test_step1_remote_disconnected.py` — exact-type
assertions (`type(exc) is ConnectionError`, since `isinstance` would
pass even unfixed) for both fetchers, plus a `refresh_advisories`
cache-fallback test on the dropped-connection path. 3/3 pass.

## Verdict impact

None. The r4 PASS / ACCEPT is unaffected: the residual was LOW,
behaviour was already safe, and the fix is a contract correction, not
a behaviour change for current callers.
