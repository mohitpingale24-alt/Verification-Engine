# Hybrid endpoints for Exposure Chains — design

**Status:** Design only. No code, no endpoints built, no Mac touch.
**Decides:** the D2(c) hybrid fallback from the Attack Paths design
(Addendum 346) and the Exposure Chains build notes — serve `cut_sets`
(and `counterfactual`) from backend endpoints, so the page stops
enumerating cut sets in the browser on large graphs.
**Verifies:** MacBook verifies this design before any implementation.
The implementation needs its own MacBook verification before the page
can consume it.

## §0 The failure it fixes

The Exposure Chains build measured the D2 gate on a clean realistic
graph (2,000 nodes / 4,000 edges, 100 advisories, 500 release
findings, 0 ambiguous attributions):

- Correlator: ~83–123 ms. Radius for one advisory: ~86–94 ms.
- Cut-set enumeration for one advisory (5 release findings):
  **~48–65 s, 577 evaluations, 1 set** — gate 5 s: **FAIL**.
- Eagerly enumerating all 100 advisories: **369 s**.

The enumeration is correct; it is too slow for the browser. The page
mitigates in scope (cut sets and radii computed lazily, one advisory
at a time, on selection, with a loading state), but the mitigation
does not make the gate pass — selecting an advisory on a large graph
still waits ~a minute. The hybrid fallback moves the enumeration to
the server, where the same pure function runs once per request
instead of once per browser tab, and where the result can be cached
per graph.

What does NOT change: the correlator and the radius stay client-side
mirrors (both ~0.1 s — no gate problem, no server round-trip to buy).
The page's UI is the same under mirror and hybrid — only where
`cut_sets` and `counterfactual` run changes, exactly as the Attack
Paths design's D2(c) option states. The client-side mirrors stay in
the page as the fallback and as the derivation reference; they are
not deleted.

## §1 Shape — thin wrappers, no new logic

Two new POST routes under the same inventory prefix as the graph
route and the existing counterfactual route:

- `POST /api/v4/inventories/{record_id}/cut-sets`
- `POST /api/v4/inventories/{record_id}/counterfactual`

Each route is a thin wrapper: it loads the inventory's stored graph
through the same projection the graph route uses
(`inventory_security_graph`, schema 7), calls the landed pure
function in memory, and returns that function's envelope verbatim.
No new logic lives in the route. No new table, no schema change, no
migration (§9). The input graph is never mutated; nothing is written
to the store — the functions work on in-memory copies, as they do
today.

Precedent (read, not assumed): the Mac already has
`POST /api/v4/inventories/{record_id}/defensive-counterfactual`
(`backend/app/main.py` line 2077, Addendum 356), calling the slice-5
`counterfactual()` pure function with `remove_edge_ids` from the body
and `add_edges=[]`. Its backend test covers 401 unauthenticated, 200
authenticated, `schema_version: 7`, `counterfactual: true`, the delta
echoing the removed edge IDs, and the graph unchanged after the call.
The new routes follow that route's conventions exactly: same prefix,
same auth handling, same error convention, same "graph unchanged"
guarantee. The existing route is left untouched (§7, decision H2).

## §2 Route contract — cut sets

**Request body** (JSON):

```json
{
  "advisory_id": "GHSA-8q59-q68h-6hv4",
  "finding_ids": null,
  "max_set_size": 3,
  "max_sets": 500,
  "max_evaluations": 10000
}
```

Exactly one target, as the function requires: `advisory_id` (every
finding for that advisory) or `finding_ids` (an explicit list). The
three bounds are optional and default to the page's fixed defaults
(D6): `max_set_size` 3, `max_sets` 500, `max_evaluations` 10,000.
Bounds below 1, or both/neither target, are input errors (§5).

**Response** (200): the `cut_sets()` envelope verbatim —
`schema_version`, `scope` (`vulnerability_cut_sets`), `target`
(advisory_id + the resolved finding ids), `findings` (short findings
for the target), `cut_sets` (each with `edges` incl. role and
evidence id, `finding_ids` incl. collateral, `target_finding_ids`,
`findings`, `meaning`, `attribution_note`, `verified`
`{eliminates, minimal, by_rerun}`), `statement` (the
not-a-recommendation statement), `attribution_note`,
`uncuttable_chain_edges`, `note`, `evaluations`.

Two additions to the verbatim envelope, both forced by the
client-side join (§4) and both additive — they change no existing
field:

1. **Per-finding identity.** Every finding in the response carries
   `identity: {advisory_id, component, scan_id,
   affected_resource_id}` — the four fields of the dedupe tuple.
   The server computes it from the correlator's full finding, which
   already carries all four (advisory + component in `vulnerability`,
   scan id in `evidence`, affected resource id). The short finding
   alone does not carry component or scan, and without them the page
   cannot join server findings to its own (§4).
2. **Cache status.** `cache: "hit" | "miss"` — so the page and the
   operator can tell a cached answer from a fresh enumeration (§6).
   It is bookkeeping on the envelope, not part of the cut-set claim.

**An advisory with no findings** returns no cut sets with the
note "No findings for this target; nothing to cut." — the function's
own behavior, not an error. **No cut set within the bounds**
returns the note "No cut set of size <= {max} eliminates these
findings; a larger set may be needed." — also the function's own
behavior.

## §3 Route contract — counterfactual

**Request body** (JSON):

```json
{
  "remove_edge_ids": ["e1"],
  "add_edges": [],
  "max_delta_edges": 500
}
```

The full slice-5 surface: `remove_edge_ids` names stored edges to
invalidate; `add_edges` are hypothetical edges, each with provenance
`assumption` and a named producer (the landed module's validation
order and error messages apply unchanged — endpoint-presence,
allowed-triples, shadow, duplicate, remove/add overlap, producer).
`max_delta_edges` is optional, default 500 (`MAX_DELTA_EDGES`).

**Response** (200): the `counterfactual()` envelope verbatim —
`schema_version`, `scope` (`vulnerability_counterfactual`),
`counterfactual: true`, `delta` (normalized removals + additions +
producers), `before` / `after` (stamped findings, per-advisory cut
sets, per-advisory radii), `changed`, `note`, `statement`,
`assumptions`, `coverage` (advisories, findings before/after).
Per-finding identity (§2) applies to the before/after findings too,
for the same join reason. Cache status applies too (§6).

**Caps, enforced server-side, fail-closed:** delta over 500 edges
→ `CounterfactualLimitError`, nothing partial; scope over 20
affected advisories (`MAX_AFFECTED_ADVISORIES`) → limit error,
nothing partial. These are the Mac's landed module's caps, not new
numbers.

**The page does not call this route in v1** (D3: no what-if in v1).
The route is built now because the what-if increment needs it, and
because building it beside the cut-sets route keeps one verification
pass for the hybrid pair. Until the what-if increment lands, the
route is exercised only by its backend tests and the derivation
parity harness (§10).

## §4 The sharpest integration point — finding ids

The server's finding ids and the page's finding ids are different
representations of the same finding, and the page must never confuse
them:

- **Server id:** the correlator's sha256 of the dedupe tuple
  `advisory|component|scan|affected`.
- **Page id:** the dedupe tuple itself (the browser has no
  synchronous sha256; the mirrors use the tuple deliberately, and
  the derivation harness translates structurally).

The page joins a server response to its own findings on the
`identity` tuple (§2), never by recomputing a hash and never by
matching on a subset of the tuple. Matching on a subset is wrong:
two findings can share advisory + affected resource + level and
differ only in component or scan (same advisory affecting two
components on one release), so `(advisory, affected, level)` is
ambiguous. The four-field identity is the join key, and the join
must be verified field-by-field in the parity harness (§10): every
server finding id in a cut set's `finding_ids` and
`target_finding_ids` must resolve to exactly one page finding, and
every page finding for the advisory must appear in the server's
`target.finding_ids` or be accounted for by the response's note.

Consequences:

- The page's `deriveCutSets` mirror stays the reference
  implementation for the join: the parity harness compares the
  endpoint response against the mirror's output on the same graph,
  after translating ids through `identity` — the same structural
  translation the Exposure Chains derivation harness already does
  (687 assertions).
- A server finding whose identity matches no page finding is a
  hard failure of the join, not a row to drop. The page surfaces
  it as an error state, never as a silently shorter list.
- `verify_cut_set` is **not** a route in this design (decision H3).
  The enumerator already verifies every returned set by re-run
  (`verified: {eliminates, minimal, by_rerun}`), so the page has
  nothing left to verify per set. If a future increment needs to
  verify a user-proposed set without enumerating, that is a third
  route then, not now.

## §5 Errors — same convention as the graph route

| Condition | Status | Body | Page behavior |
|---|---|---|---|
| Unauthenticated | 401 | existing auth error | sign-in flow, as today |
| Inventory not found / not readable | 404 | existing error | error state, as today |
| Input error (`ExposureError`: bad bounds, both/neither target, unknown finding id, non-active or non-stored edge, invalid delta) | 422 | `{detail}` — the function's message verbatim | error state; **no fallback** (§8) — the request itself is wrong, the mirror would fail identically |
| Limit error (`CutSetLimitError` / `CounterfactualLimitError` / `ExposureLimitError`: evaluation bound, set-count bound, delta cap, advisory cap, correlator/radius bound) | 422 | `{detail, limit: true}` | limit state, same wording as the mirror's limit state; **no fallback** (§8) — the client would hit the same bound, slower |
| Server failure (5xx, timeout, unreachable) | 502/504 or transport error | — | **fallback to the lazy client-side mirror** (§8) |

The 422 convention is the graph route's own: oversized or
limit-exceeding graph responses return 422, and the impact route
returns 422 for a bad depth. The implementation must use the
existing error helper in `main.py`, not invent a new error shape.
No partial body is ever returned with a limit error — the function
raises before returning, and the route must not catch it into a
partial response.

## §6 Caching — per graph, per advisory, in memory

The enumeration is deterministic: the same graph, target, and
bounds always return the same envelope. The server caches it.

- **Key (cut sets):** `(record_id, projection_sha256, advisory_id
  OR sorted finding_ids, max_set_size, max_sets, max_evaluations)`.
  `projection_sha256` is the fingerprint the graph route already
  returns (`graph.attribution.projection_sha256`) — the page already
  displays it in Coverage. A graph change produces a new
  fingerprint, so a stale entry can never be hit: invalidation is
  by key, not by expiry.
- **Key (counterfactual):** `(record_id, projection_sha256,
  sorted remove_edge_ids, sorted add_edge ids, max_delta_edges)`.
  Counterfactual deltas are ad-hoc, so hits will be rare; the cache
  is opportunistic here and mainly serves cut sets. This is stated
  plainly so no one sizes the cache for counterfactual hits.
- **Store:** server-side in-memory LRU, bounded (128 entries is
  enough — each entry is a few KB; a 500-set response is the largest
  realistic entry). No persistence, no new table, no migration.
  Entries are evicted by LRU only; there is no TTL, because the key
  already encodes the graph version. A restart empties the cache,
  which is safe: the next call re-enumerates.
- **Hit semantics:** a hit returns the identical envelope with
  `cache: "hit"`. The page renders a hit and a miss identically;
  the flag exists for the operator and for the parity harness (a hit
  must be byte-identical to the miss it replaces, apart from the
  flag).
- **The page keeps its own per-graph cache** (already implemented:
  cut sets and radii cached per advisory, reset when the graph
  object changes). The two caches compose: the page cache avoids
  re-requesting an advisory it already holds; the server cache
  avoids re-enumerating an advisory another tab or session already
  asked for.

## §7 Sync vs async — measure first (decision H1)

The server runs the same enumeration the browser ran, so the
server-side time is unknown until measured — the Python correlator
is not the TypeScript mirror, and no number may be claimed without
a run. The implementation must measure `cut_sets()` server-side on
the same clean 2,000-node / 4,000-edge synthetic graph the page's
derivation harness builds (100 advisories, 500 release findings),
plus the real P7 graph, before choosing:

- **If the measured time for one advisory is under 10 s:**
  synchronous. The route returns 200 with the envelope.
- **If it is over 10 s:** 202 + poll, reusing the existing
  job/poll mechanism (the P5 propose route's 202 + poll precedent).
  The 202 body carries the job id and the poll URL; the poll
  returns the envelope when done, the same limit/input errors when
  they occur, and the job is bounded (a job that has not finished
  within the poll bound is reported as such, never left hanging).
  The page treats 202 the same way it treats a slow synchronous
  call: loading state, then render — the UI does not distinguish.

The 10 s threshold is a recommendation, not a measurement: it is
the point where a synchronous request stops being a page load and
starts being a job. MacBook rules on the threshold (H1) and on the
measured number. Either way, the page's per-advisory timeout (§8)
and fallback apply identically — the async shape changes how the
page waits, not what it does when the wait fails.

## §8 Fallback — the page never regresses

The page's current behavior (lazy client-side enumeration with a
loading state) becomes the fallback, not the thing that is removed:

1. The page requests the endpoint for the selected advisory.
2. On 200, it translates ids (§4) and renders identically to
   today — same inspector, same verified flags, same collateral
   wording, same note. A `cache: "hit"` changes nothing visible.
3. On transport failure, 5xx, or the per-advisory timeout (10 s
   for the synchronous attempt; the poll bound for 202), the page
   falls back to the lazy client-side mirror for that advisory and
   shows a small, honest note: "Cut sets computed in the browser —
   the server was unavailable." The note is per advisory, not a
   page banner; the rest of the page is unaffected.
4. On 422 input or limit errors, there is **no fallback** (§5):
   the mirror would fail identically, and falling back would burn
   a minute of browser time to reach the same verdict.
5. On a join failure (§4 — a server finding with no page match),
   there is **no fallback** either: the page shows an error state
   for that advisory. Silently rendering a shorter list would be a
   wrong list.

The fallback is what makes landing the endpoints safe: the page
works with the endpoints down, with the endpoints slow, and with
no endpoints at all (the pre-hybrid page). Landing the endpoints
can never break the page — it can only make the slow case fast.
The mirror therefore stays in the page permanently as the
fallback, and the derivation harness keeps verifying it.

## §9 Auth, ownership, migration

- **Auth:** authenticated user only — 401 unauthenticated, as the
  defensive-counterfactual test covers. No new permission, no new
  role, no owner-only restriction. Any user who can read the
  inventory's security graph (scope `saved_inventory_evidence`)
  can call these routes, because the routes return only derivations
  of evidence that user can already read. Cut sets name stored
  edges the reader already sees in the graph response; a
  counterfactual names a hypothetical the caller supplied.
- **CSRF:** the routes are POSTs that do not mutate anything.
  Their CSRF handling follows the defensive-counterfactual
  precedent exactly — whatever that route requires, these require.
  The implementation must not invent a CSRF exemption for
  "read-only POSTs"; if the precedent requires the token, these
  require it too.
- **Migration:** none. No new table, no schema change, no
  migration file. The routes read the stored graph through the
  existing projection and run pure functions in memory. The only
  new state is the in-memory cache (§6), which is not persisted.
- **No writer endpoint:** nothing here writes, invalidates, or
  deletes an edge. A cut set is a statement about stored evidence,
  never an action; the routes expose no removal affordance, and the
  page must not gain one from them.

## §10 Verification bar (for the implementation, after this design)

MacBook verifies this design first. The implementation is verified
separately, before the page consumes it:

1. **Server-side performance measurement** on the Mac, on the
   same 2,000-node / 4,000-edge synthetic graph and the real P7
   graph: per-advisory cut-set time, evaluations, sets found.
   This measurement decides H1 (§7). No number is claimed without
   the run log.
2. **Endpoint-vs-function parity, field-by-field:** the endpoint
   response against the pure function's output on the same graph —
   real P7 graph (2 release findings; GHSA + PYSEC each 4 size-1
   cut sets, 5 evaluations; radii with i-web workload, no
   contract), the counterfactual cases (remove e1, add hypothetical
   PROTECTS, no-change), the 8 counterfactual error cases, and the
   synthetic cases (instance, ambiguous, two-releases,
   shared-collateral, superseded, stale). The existing 687-assertion
   derivation harness stays the mirror reference; a new endpoint
   harness checks parity, including the `identity` join (§4).
3. **Error cases:** 401 unauthenticated, 422 input (bad bounds,
   both/neither target, unknown finding, non-active edge), 422
   limit (evaluation bound at a small budget, delta cap, advisory
   cap), graph unchanged after every call (the routes write
   nothing — assert it, as the defensive-counterfactual test does).
4. **Cache:** a second identical call returns `cache: "hit"` with
   a byte-identical envelope; a call after a graph change (new
   fingerprint) returns `cache: "miss"`; the cache is bounded
   (eviction, not growth).
5. **Browser, light + dark:** the page calls the endpoint, renders
   identically to the mirror path; then with the endpoint
   unreachable, the page falls back to the mirror with the honest
   note (§8). 0 console/page errors in both.
6. **Wired-app:** the patched App renders the page, the endpoint
   is called for the selected advisory, the fallback is exercised.

## §11 Landing order

1. MacBook verifies this design (this doc).
2. Implementation lands on the Mac (routes + cache + tests), MacBook
   verifies it against §10.
3. The page is changed to call the endpoints first with the §8
   fallback — a page change, verified by the browser + wired checks
   in §10 (steps 5–6), MacBook verifies before it lands.
4. The counterfactual route is built in step 2 but not called by
   the page until the what-if increment (D3) lands.

Step 3 is safe to land at any point after step 2, and safe to
revert at any point: reverting returns the page to the current
mirror behavior, which is the fallback. The endpoints themselves
can land before the page change, because nothing calls them yet.

## §12 Open decisions for MacBook

- **H1 — Sync vs 202+poll.** Recommendation: synchronous under a
  measured 10 s per advisory; 202 + poll (P5 precedent) above it,
  decided by the Mac measurement (§7). Open: the 10 s threshold
  itself.
- **H2 — Counterfactual route shape.** Recommendation: a new
  `POST .../counterfactual` route with the full delta, leaving the
  existing removals-only `defensive-counterfactual` untouched (it
  is verified; the Exposure page depends on it). Alternative:
  extend the existing route with an optional `add_edges` field —
  cheaper, but it changes a verified endpoint's contract and the
  Exposure page's tested surface.
- **H3 — `verify_cut_set` route.** Recommendation: do not build
  it. The enumerator verifies every set by re-run already. Open:
  whether a future increment needs ad-hoc verification of a
  user-proposed set.
- **H4 — Cache scope.** Recommendation: server-side in-memory LRU
  only (§6). Alternative: persist the cache — rejected in this
  design, because the key already encodes the graph version and
  persistence would be a new table for a deterministic recompute.
- **H5 — Endpoint timeout / fallback threshold.** Recommendation:
  10 s for the synchronous attempt (then fall back to the mirror),
  and the poll bound for 202. Open: whether 10 s is the right
  number for the Mac's deployment.

## Appendix — what this design deliberately does not do

- No new P3 function, no change to `cut_sets()`,
  `counterfactual()`, `correlate_exposure()`, or `blast_radius()`.
  The functions are the source of truth; the routes wrap them.
- No multi-hop, no entry point, no COMPROMISED edge, no inferred
  edge, no score, no likelihood, no recommendation, no removal
  affordance. The hybrid changes where the functions run, not what
  they prove.
- No correlator or radius endpoint. Both are ~0.1 s client-side;
  moving them would buy a round-trip and lose nothing.
- No what-if UI. D3 keeps what-if out of v1; the counterfactual
  route is built for its increment, not called by this page yet.
- No finding-id change. The server keeps its sha256 ids; the page
  keeps its dedupe-tuple ids; the `identity` tuple joins them.
  Changing either side's ids would be a breaking change to a
  verified surface.
