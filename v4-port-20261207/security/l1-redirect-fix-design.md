# L-1 fix design — restrict the shared P6 fetcher's redirect handling

**Finding:** L-1 (security review 20261207b, §6) — the shared P6 fetcher
follows redirects without restriction. `urllib.request.urlopen` with
the default opener follows 301/302/303/307/308 to any scheme and any
host, silently: a `302` to `file:///etc/passwd` would be read as the
body, a redirect to `http://127.0.0.1:<port>/…` would be followed.
This is live, not theoretical: the EPSS endpoint returns a 301 that
urllib follows silently today. The realistic impact is bounded (every
caller validates the body against a schema before writing it, so a
redirected body that is not the expected feed fails loudly), but the
fetcher is shared P6 infrastructure also used by the app's live
threat-intel refresh — the weakness is not confined to the scripts.

**Design only.** No code, no fetcher changes, no Mac touch. MacBook
verifies this design before any implementation.

## 1. The fetcher — three `urlopen` sites, one policy

There is one shared fetcher and two inline copies. All three must use
the same restricted opener; fixing only the shared one would leave two
holes with the same weakness.

### 1.1 The shared fetcher (the primary fix site)

**File:** `threat_intel/core.py`, function `fetch_bytes(url, *, timeout,
max_attempts, max_bytes, headers)` — line 60 today:

```python
request = urllib.request.Request(url, headers=merged_headers)
with urllib.request.urlopen(request, timeout=timeout) as handle:
    body = handle.read(max_bytes + 1)
```

`urlopen` here uses the **default opener**: `build_opener()` with
`UnknownHandler`, `HTTPHandler`, `HTTPDefaultErrorHandler`,
`HTTPRedirectHandler`, `FTPHandler`, `FileHandler`,
`HTTPErrorProcessor`. `HTTPRedirectHandler` follows 301/302/303/307/308
with no restriction on scheme or host, and the default opener also
carries `FileHandler` — so a `Location: file:///etc/passwd` is followed
and read as the body. Nothing in `fetch_bytes` ever sees the redirect:
the status after following is 200, and the caller receives the final
body as if it came from the requested URL.

**Callers that inherit the fix** (no change needed in any of them):
`kev.fetch_catalog` (KEV), `epss.fetch_bulk` (EPSS bulk) and
`epss.fetch_one` (EPSS API), `attack` (ATT&CK bundle),
`cve_records.nvd_record` (via `fetch_json` → `fetch_bytes`), the
app's live threat-intel refresh (`refresh.py`, which calls those
modules), and the CSX-SRB acquisition scripts (`acquire.py`,
`acquire_records.py`, `acquire_zoo.py` — all call `core.fetch_bytes`
directly). Fixing `core.fetch_bytes` fixes all of these at once.

### 1.2 The two inline sites (same policy, same opener)

| Site | Today | Fix |
|---|---|---|
| `threat_intel/cve_records.py::cve_org_record`, line 186 | Inline `urllib.request.urlopen(request, timeout=15)` — its own opener, same silent-follow weakness | Use the restricted opener from `core` (import it). Keep its own error handling: HTTP 404 is "no record" (`return None`), not an error — that behaviour is unchanged, only the opener changes. |
| `fetch_epss.py::fetch_bytes()`, line 60 | Inline `urllib.request.urlopen(request, timeout=TIMEOUT_SECONDS)` — its own opener, same weakness | Use the same restricted opener. The script is standalone-runnable *and* imported by `acquire.py` (which already inserts the P6 dir into `sys.path` before `import fetch_epss`); the script imports the opener builder from `threat_intel.core` with the same `sys.path` setup it already relies on. Do **not** duplicate the policy in the script — two copies would drift. |

## 2. The mechanism — where the restriction hooks in

`urllib`'s redirect handling lives in `HTTPRedirectHandler`: its
`http_error_301` / `302` / `303` / `307` / `308` (and the `https_*`
aliases) all call `redirect_request(req, fp, code, msg, headers,
newurl)`, which resolves the `Location` header (relative URLs via
`urljoin`) and returns a new `Request` — or `None` to stop. The default
`max_redirections` is 10, after which urllib raises an `HTTPError`
("redirect error that would lead to an infinite loop").

The fix subclasses `HTTPRedirectHandler` and overrides
`redirect_request` to enforce the policy (§3) **before** following:
parse the target URL, decide allow/refuse, log the decision (§5), and
either return the new request (allowed) or raise `FetchError` (refused).
Overriding `redirect_request` covers all five status codes and both
schemes, because every `http_error_*` / `https_error_*` funnels
through it.

The opener is built explicitly — only the handlers the fetcher needs,
no `FileHandler`, no `FTPHandler`:

```python
urllib.request.build_opener(
    RestrictedRedirectHandler,   # the policy (§3)
    urllib.request.HTTPHandler,
    urllib.request.HTTPSHandler,
    urllib.request.HTTPErrorProcessor,
)
```

`UnknownHandler` is deliberately **not** included: an unknown scheme
then fails closed (a `URLError`, retried as a transient failure and
then reported as unreachable) instead of being handed to a handler
that might read it. The opener is built fresh per `fetch_bytes` call
(a module-level factory, called per invocation) — no shared mutable
handler state, and the redirect count resets per request, which is the
unit the chain cap (§3.3) applies to.

## 3. The redirect policy

Three rules, in order. The allowlist lives in `core.py` as a
module-level constant (one place to audit), not scattered in callers.

### Rule 1 — Default: same origin, https only

A redirect is allowed only if the target has scheme `https` **and**
the same origin as the request: same host (case-insensitive) and same
port (default 443 counts as 443). Anything else falls through to Rule
2, then Rule 3.

This covers the ordinary cases: a trailing-slash or
`http`→`https` upgrade on the same host, a same-host path move. It
refuses: `http` downgrades, cross-host hops, `file://`, `ftp://`,
`data:` and any other scheme.

### Rule 2 — Named exception: the EPSS 301 (§4)

Exactly one named exception exists: the EPSS bulk file's 301 from
`epss.cyentia.com` to the `empiricalsecurity.com` host. It is allowed
only in the exact shape of §4. Every other cross-host redirect is
refused under Rule 3. If a future feed is found to rely on a cross-host
redirect, it gains a named entry here with the same treatment — it is
never silently allowed by widening Rule 1.

### Rule 3 — Refused: exact error, no retry

A refused redirect raises `FetchError` immediately, with the message
in the module's existing style (`f"{url} …"`):

```
redirect refused: <from_url> -> <to_url> (<reason>)
```

where `<reason>` is one of:

- `non-https scheme` — the target scheme is not `https`
  (e.g. `file:///etc/passwd`, `http://…`, `ftp://…`)
- `cross-host redirect not allowlisted` — the target host differs and
  no allowlist entry matches
- `redirect target does not match the allowlisted pattern` — the
  target is on an allowlisted host but the path/shape is wrong
  (e.g. the EPSS exception matched the host but not the dated-file
  pattern)
- `too many redirects` — the chain exceeded the cap (§3.3)

A refused redirect is **not** a transient failure: `fetch_bytes`
must raise at once, like a 4xx (other than 429), and must **not**
retry it 3 times. This holds by construction today — the retry loop
catches only `URLError`, `TimeoutError`, and `ConnectionError`, and
`FetchError` is none of those, so a `FetchError` raised by the handler
propagates out of `urlopen` unretried — but the design states it
explicitly because a future refactor of the retry loop must preserve
it. (A refused redirect on the app's refresh path therefore fails
that source's refresh with the audit entry the refresh already writes
for fetch failures — no new audit path is needed.)

### 3.3 Chain cap: 3 redirects per request

The handler refuses after 3 redirects in one `urlopen` call
(`too many redirects`). Rationale: the known case needs exactly 1 hop
(the EPSS 301); 3 leaves headroom for a feed to add a hop without
silently allowing a long chain. This is stricter than urllib's default
10 — the default is a loop guard, not a policy, and 10 silent hops is
10 chances to land somewhere unexpected. The cap counts hops in one
request (one `urlopen` call); each retry attempt gets a fresh opener,
so the count resets per attempt, which is the correct unit (the cap
bounds a single redirect chain, not the fetch's total attempts).

## 4. The EPSS 301 — the one redirect that must keep working

### 4.1 What it is

`GET https://epss.cyentia.com/epss_scores-current.csv.gz` returns **301**
to a host under `empiricalsecurity.com` (acquisition log §4: "curl to
the cyentia.com URL returns 301 (redirect to the empiricalsecurity.com
host). urllib follows redirects, so the P6 fetcher was unaffected.").
The `current` file is FIRST/Cyentia's stable entry point; the 301
points it at the dated file — the pinned source the dataset records
(`epss_scores-<YYYY-MM-DD>.csv.gz`, the file whose `score_date` the
validators read and whose sha256 the manifest pins). The fetch
*depends* on the redirect working: disabling redirects outright would
break the EPSS fetch, and the EPSS fetch is the dataset's pinned
source and the app's live refresh input.

### 4.2 The exception entry

The allowlist gains exactly one entry, in this shape:

| Field | Value |
|---|---|
| From | `https://epss.cyentia.com/epss_scores-current.csv.gz` (exact) |
| To host | `empiricalsecurity.com` or a subdomain of it |
| To path | `^/epss_scores-\d{4}-\d{2}-\d{2}\.csv\.gz$` (the dated file, nothing else) |
| Scheme | `https` only |
| Hops | 1 — the target must then serve the body; a further redirect from the target is refused unless it satisfies Rule 1 on the new host |

### 4.3 The observation step — the entry is written from an observed redirect, not guessed

**The exact `Location` header value is not recorded anywhere in the
reviewed set** — the acquisition log records only that the target host
is `empiricalsecurity.com`, and the refetch doc records only that "the
EPSS 301 is followed silently by urllib". The dated-file path pattern
above is the EPSS naming convention, not an observed value. So the
implementation must, **before** writing the allowlist entry, observe
the actual redirect:

1. `curl -I https://epss.cyentia.com/epss_scores-current.csv.gz`
   (or the existing live test, §7.3) and record the `Location` header
   verbatim — host, path, and any query.
2. Write the allowlist entry from that observed value. If the observed
   host or path differs from §4.2's shape, the entry follows the
   observation and this design's table is corrected in the same change
   (the design's table is a specification of the *shape*, the observed
   value is the authority).
3. If the target cannot be observed (no network at implementation
   time), the implementation does **not** land a guessed entry: it
   lands the policy with the EPSS entry marked unconfirmed, and the
   entry is confirmed by the live test (§7.3) before the change is
   cited as complete.

### 4.4 What happens at fetch time

For each of the three EPSS call sites — the app's `epss.fetch_bulk`
(via `core.fetch_bytes`), `acquire.py`'s `fetch_epss.fetch_bytes`,
and the standalone `python3 fetch_epss.py` — the 301 is allowed under
the exception, logged (§5), and the body is then validated exactly as
today (the gz cap, the decompressed cap, the `#model_version:…,
score_date:…` header, the `cve,epss,percentile` columns, the row
bounds). The redirect policy does not weaken body validation: an
allowed redirect to a wrong body still fails loudly at validation, and
nothing is persisted. The exception is about *where* the fetch may go,
not about *what* it may accept.

## 5. Logging — a redirect is logged, not silent

Today the 301 is invisible: no log line, no record in the summary, the
caller cannot tell the body came from a different host. After the fix
every redirect decision is logged.

- **Allowed redirect** — INFO, via a module logger in `core.py`
  (`logging.getLogger(__name__)`; the app's refresh already routes
  `cloudsentinel.threat_intel` logs, so these lines appear in the
  app's existing log stream with no new wiring):
  ```
  redirect followed: <from_url> -> <to_url> (HTTP <code>)
  ```
  The line carries both URLs and the status code. For the EPSS case
  this is the audit trail that the dated file came from the
  allowlisted hop.
- **Refused redirect** — WARNING, same logger:
  ```
  redirect refused: <from_url> -> <to_url> (<reason>)
  ```
  The message is identical to the `FetchError` message (§3.3) — one
  string, logged and raised, so the log and the error can never
  disagree.
- **The standalone script** (`fetch_epss.py`) has no logger; it prints
  to stderr in its existing format (`fetch_epss: FAILED: …`). Its
  redirect lines go to stderr in the same format:
  `fetch_epss: redirect followed: <from> -> <to> (HTTP 301)` /
  `fetch_epss: redirect refused: <from> -> <to> (<reason>)`.
  The script's summary JSON is unchanged (the `url` field still
  records the requested `EPSS_URL`, not the redirect target — the
  target is in the stderr log, not the summary; changing the summary's
  `url` would break the manifest's record of which URL was requested).

## 6. What does NOT change

- **Bounds and retries:** timeout 15 s, 3 attempts with backoff
  (2 s, 4 s), byte caps (5 MB default in `core`, 10 MB gz in
  `fetch_epss`), empty-body rejection, 429 handling with Retry-After
  — all unchanged. The restricted opener is a change to *where* a
  request may go, not to *how much* it may cost.
- **Body validation:** every caller still validates the body against
  its schema before writing it (`kev.validate_catalog`,
  `attack.parse_bundle`, `validate_nvd_record` / `validate_cve_org_record`
  id-match, EPSS `validate`). The redirect policy is a second layer,
  not a replacement for validation.
- **`cve_org_record`'s 404:** HTTP 404 is still "no record"
  (`return None`). Only the opener changes.
- **The feeds' URLs:** no feed URL changes. In particular the EPSS
  entry point stays `epss_scores-current.csv.gz` — the design does
  **not** switch the fetcher to requesting the dated file directly,
  because the dated file changes daily and the `current` URL is the
  stable entry point whose 301 is the mechanism that resolves it.
- **The `User-Agent` and headers:** unchanged.

## 7. Verification

Three tests. The first two are unit tests (no network, run under
`-m "not live"`); the third is the existing live test, which becomes
the regression check for the real 301.

### 7.1 Policy unit tests — no network

A new test module, `tests/test_redirect_policy.py` (a new file, so the
redirect tests stay together instead of being scattered through the
validator tests in `test_threat_intel.py`). It tests the policy
decision directly — the handler's allow/refuse function on synthetic
`(from_url, location)` pairs, with no sockets involved:

| Case | Expected |
|---|---|
| Same-host https redirect (`https://a.example/x` → `https://a.example/y`) | Allowed |
| Same-host with a different port | Refused (`cross-host redirect not allowlisted` — the port is part of the origin) |
| Cross-host https (`https://a.example/x` → `https://b.example/x`) | Refused (`cross-host redirect not allowlisted`) |
| `http` downgrade (`https://a.example/x` → `http://a.example/x`) | Refused (`non-https scheme`) |
| `file://` target | Refused (`non-https scheme`) |
| `ftp://` / `data:` target | Refused (`non-https scheme`) |
| EPSS exception, exact shape (`https://epss.cyentia.com/epss_scores-current.csv.gz` → `https://<host>.empiricalsecurity.com/epss_scores-2026-12-07.csv.gz`) | Allowed |
| EPSS exception, wrong path (same host, `…/epss_scores-current.csv.gz` or a non-dated path) | Refused (`redirect target does not match the allowlisted pattern`) |
| EPSS exception, wrong host (`…/epss_scores-2026-12-07.csv.gz` on any other host) | Refused (`cross-host redirect not allowlisted`) |
| Fourth redirect in one chain | Refused (`too many redirects`) |

Each refused case also asserts the `FetchError` message names the
from URL, the to URL, and the reason (§3.3) — the message is part of
the contract, not an implementation detail.

### 7.2 Local-server integration test — stdlib only, no external network

Two in-process `http.server.ThreadingHTTPServer` instances on
127.0.0.1 (stdlib only, matching the codebase's stdlib-only rule):

- **Same-host redirect, followed:** server A returns 301 to a path on
  server A; `fetch_bytes` returns the body. Asserts the fetch works
  and the INFO log line was emitted (via `caplog` — the "not silent"
  requirement is tested, not just asserted).
- **Cross-host redirect, refused:** server A (requested as
  `http://localhost:<port>/…`) returns 301 to
  `http://127.0.0.1:<other-port>/…` — a different host string on the
  same machine. `fetch_bytes` raises `FetchError` naming both URLs
  and the reason, and does **not** retry (assert the second server saw
  zero requests — the refusal is immediate, not after 3 attempts).
- **`file://` redirect, refused:** server A returns 301 to
  `file:///etc/passwd`; `fetch_bytes` raises `FetchError`. (The test
  must use a path that exists on the test machine, so a follow would
  have succeeded — otherwise the test cannot distinguish "refused" from
  "followed and failed".)

Note the servers run on `http`, not `https` — the policy requires
`https` targets, so the local-server test exercises the *host* rule
with the scheme rule relaxed for the test harness: the design's test
must construct the opener with the test's own scheme allowance, or the
policy function must take the required scheme as a parameter the test
can set. The design specifies the latter: the policy is a pure
function of (from URL, to URL, allowlist, max hops) with the
`https`-only requirement as its default, and the integration test
passes the local scheme through — the *production* callers always use
the default. The unit tests in §7.1 test the default.

### 7.3 Live regression — the real EPSS 301

The existing test `test_live_epss_bulk_and_cross_check`
(`tests/test_threat_intel.py`, `@pytest.mark.live`) already exercises
the real 301 end to end: `epss.fetch_bulk()` fetches the bulk file
through the 301 and asserts `rows > 100_000`, a model version, and
`CVE-2021-44228`'s EPSS score `> 0.99`, then cross-checks it against
the API. After the fix it becomes the regression check for the EPSS
exception: it must pass with `-m live`, and its pass proves the
exception entry matches the real redirect. If the observed `Location`
(§4.3) changes — FIRST moves the file to a new host — this test is
what fails first, and its failure names the redirect, not the data.
(The test asserts on the live shape and on values that must hold, never
on exact counts, so a daily feed move does not break it spuriously.)

## 8. What this design does NOT do

- No code changes (design only; MacBook verifies before implementation).
- No change to any feed URL, and no new feed.
- No change to the L-2 fix (streaming `gzip.decompress` cap) or the
  L-3 fix (CVE-id validation before URL interpolation): both are
  separate findings in the same files, and neither is folded in here.
- No per-feed allowlist entries beyond EPSS: if implementation finds
  another feed relying on a cross-host redirect, that feed gains a
  named entry by a follow-up change with its own observation step
  (§4.3), not by widening Rule 1.
- No Mac touch. No change to the app's refresh, the routes, or the
  audit entries — the refresh inherits the fix through the modules it
  already calls, and a refused redirect surfaces through the failure
  audit the refresh already writes.

## 9. How MacBook checks this design

1. **The three sites are all named** (§1.1, §1.2) with file and line:
   `core.py:60`, `cve_records.py:186`, `fetch_epss.py:60`. The test:
   grep the three files for `urlopen` after implementation and confirm
   no default-opener call remains.
2. **The policy is complete:** every redirect is either same-origin
   https (Rule 1), the named EPSS exception (Rule 2), or refused with
   an exact error and no retry (Rule 3). There is no fourth case, and
   no silent path.
3. **The EPSS exception is honest about what is unknown:** §4.3 names
   the observation step and forbids landing a guessed entry. The test:
   the implementation's allowlist entry must cite the observed
   `Location` header (recorded in the change), not the design's
   pattern.
4. **The "not silent" requirement is testable:** §5 names the exact
   log lines, and §7.2 asserts one is emitted (via `caplog`). A
   redirect with no log line fails the test.
5. **The verification covers both directions:** §7.1/§7.2 prove a
   cross-host redirect is refused, §7.3 proves the EPSS 301 is still
   followed. A fix that only does one half fails the other half's test.
