# Addendum 367 follow-ups — empty-state "Refresh graph" + per-run mock log (Mocktail, 2026-12-07)

VM only. No page code changed, nothing touched on the Mac. MacBook verifies.

## 1. Empty-state "Refresh graph" — PASS on both pages

| Page | Result |
|---|---|
| Blast Radius | **8/8 PASS** (`empty_state_click.py blast`) |
| Network Topology | **8/8 PASS** (`empty_state_click.py topology`) |

Per page, all of: empty state renders ("No security graph for this
inventory"); the "Refresh graph" button renders (exactly 1) and is
focusable (U08B walk selector); the empty state persists across a
failing re-fetch; the mock flips to serving the graph; the click
triggers a re-fetch within 2 s (Blast 0.10 s, Topology 0.09 s); the
graph renders after the click (Blast: GHSA row + 2 advisory rows;
Topology: 8 graph nodes incl. deployer); no console/page errors
beyond the expected 404s (see below).

### How it was driven

- `mock_backend.py`: `CLICK_EMPTY_GRAPH=1` fails every security-graph
  request with 404 until flipped off via `POST /__mock/graph-fail
  {"fail": false}` (GET reads the flag). The flip simulates the
  backend recovering; the click is the trigger under test.
- Both pages also refetch the graph on a silent 5 s interval, so the
  click had to be separated from the interval: the test waits for an
  interval tick, then flips and clicks immediately — the next tick is
  ~5 s away while the click's re-fetch is asserted within 2 s. A
  re-fetch in that window can only be the click's (graphVersion bump).
- The deliberate 404s log browser console errors; the script counts
  the 404 responses and asserts every one is a security-graph fetch
  (3 per run, 0 others) before discounting them — a 404 anywhere else
  would still fail the run.

### Honest limit

The button is an immediate retry, not the only retry: with the mock
failing, the page stays in the empty state, but once the backend
recovers the 5 s interval would heal it on the next tick even without
a click. What this test proves is the button itself works — it
re-fetches at once and the graph renders — which is what the
unexercised control claimed to do.

## 2. Per-run mock log — VERIFIED

`mock_backend.py` now truncates the log at mock start (mode `"w"`,
with a `# mock run started <iso> pid=<pid> empty_graph=… stale=…
non_owner=…` header line) and `CLICK_LOG_FILE` may point it at a
per-run file. The old append mode is what let one stray 404/422 pair
from an earlier session sit in the 521-line log.

- Blast Radius full re-run (`blast_radius_click.py`, default log, no
  `CLICK_LOG_FILE`): **62/62 PASS**, and `mock-backend.log` holds
  only that run — 18 lines (header + 17 requests), all 200, zero
  404/422, zero stray `/api/session`. It was 521 lines before the run.
- Empty-state runs, separate files: `mock-backend.empty-blast.log`
  (30 lines, 3× security-graph 404 then 1× 200) and
  `mock-backend.empty-topology.log` (same shape, different pid /
  timestamp). Neither contains the other's requests or the old stray
  pair; the rerun log's 3 `/impact` calls appear in neither empty log.
- The pre-follow-up 521-line log is preserved as
  `mock-backend.log.pre-followup-20261207` (md5-identical to the
  existing `mock-backend.log.mocktail-20261207`).

## Files

- Changed (harness only): `mock_backend.py` — per-run log +
  empty-graph mode + `/__mock/graph-fail` control endpoint.
- New: `empty_state_click.py` (usage: `python3 empty_state_click.py
  blast|topology`, mock in empty-graph mode, Vite on :5173).
- Logs: `mock-backend.log` (blast rerun), `mock-backend.empty-blast.log`,
  `mock-backend.empty-topology.log`.

## What remains

MacBook verifies before anything lands. No code was changed on the
pages; this is a test report, not a patch.
