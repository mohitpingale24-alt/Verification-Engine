# Security review — everything landed on codex/cloudsentinel-v4 since 17524095

**Date:** 2026-12-07 (reviewed 13:08–13:5x IST). **Reviewer:** Red Panda (read-only).
**Branch:** `codex/cloudsentinel-v4`. **Commits reviewed:** 4efc8f3, 6ebe5c2, 1691755,
a635dfe, 5ecc15d (all pushed). **Base for comparison:** 17524095 (reported commit;
Mac files read directly, not the VM copies).

**Method.** Current Mac files were read directly from `/Users/mohit/College/ERI-v4`
via files access; the files under review were copied byte-for-byte to the VM
(`~/workspace/v4-work/security-review-20261207/mac/`, md5s in §7) and read/grepped
there. No file on the Mac was modified. No test was executed — this is a code
review, not a run. Two areas were delegated in parallel to review agents (same
read-only constraints): the three new collectors (§4) and the P4 validation/Z3
code (§5). Their findings are integrated below.

**Verdict in one line:** No Critical or High findings — 2 Medium, 11 Low.
The P1 fixes land exactly as Addendum 321 ruled them; the Exposure page leaks
nothing the graph redacts but carries one stale coverage paragraph that now
contradicts the server's own notes on the same screen; the collectors are
tight except for an unbounded N+1 loop and two small gaps; the P4 code is
sound as a checker, but the fingerprint still does not cover the engine it
is meant to guard, and the 42-case record pins nothing at all.

---

## 1. Findings

### E-1 (Low) — Exposure page's hardcoded "does not cover" paragraph is now false on three counts

**File:** `frontend/src/ExposureManagement.tsx:602-603` (Coverage & assumptions tab).

The page hardcodes:

> "COLLECTED_FROM and DATA_SOURCE legs need collection-run evidence and are not
> projected yet. Evidence-review and evidence-monitor legs need their own
> evidence kinds and are not projected yet."

All three halves are wrong against the landed code:

- **DATA_SOURCE / COLLECTED_FROM legs DO project** in the inventory scope since
  5ecc15d (F-A): `backend/app/security_graph.py:229-233` (`_NODE_TYPES` now
  includes `DATA_SOURCE` and `EVIDENCE_REVIEW`), `:582-596` (backing queries for
  both), `:348` (DATA_SOURCE `_cross_domain_node` branch, live in inventory
  scope), and `:246-256` (`collection_run` evidence is the promoting run).
- **Evidence-review legs DO project** since the same fix (`:251-256`
  `evidence_review` evidence via `comparison_snapshot_id`; `:360` branch).
- **Evidence-monitor legs were never unprojected** — they project in inventory
  scope (`:215`, `:529`, and the evidence-source test proves both MONITORS legs);
  this is the same false claim F-D corrected in `COVERAGE_NOTES`.

The same screen displays the server's corrected `COVERAGE_NOTES`
(`security_graph.py:64-78`, "All 13 node types project in this scope") one
section above the stale paragraph, so the page contradicts itself in front of
the operator. An operator who believes the paragraph will under-trust the graph
— treating present collection/review/monitor evidence as absent.

**Fix:** delete the hardcoded paragraph and render the server's `coverage_notes`
(the page already fetches and displays them), or derive the "does not cover"
list live from the coverage counts. Do not hand-maintain a second copy of
coverage truth in the frontend; F-D already showed that a second copy rots.

### E-2 (Low) — Exposure page re-projects the full graph every 5 seconds while visible

**File:** `frontend/src/ExposureManagement.tsx:437`
(`window.setInterval(refresh, 5000)`), with the same interval on `focus`.

Every open Exposure tab re-runs the full inventory projection (up to 2000 nodes
/ 4000 edges / 4000 backing rows, then redaction and a 2 MiB budget check —
`security_graph.py:37-51, 451-465`) every 5 s, plus a refetch on every window
focus. The app has no per-user GET rate limit (standing observation from the P1
security review). One tab is a steady background load; several tabs, or a tab
left open on a large inventory, multiply it. The pattern is copied from the App
overview refresh, but the graph endpoint is far heavier than the overview.

**Fix:** lengthen the interval (30–60 s), refresh on focus and on explicit
Refresh only, or skip the timer when the tab's inventory is unchanged
(the projection carries `as_of` + `projection_sha256` for exactly this).

### A-1 (Low, observation) — `Principal.arn` validator accepts empty path segments

**File:** `backend/app/schemas.py:105-115` (`Principal.arn_valid`).

The accepted family is otherwise exactly right (see §2): `user//`,
`role/x/` and similar empty-segment forms pass because the path class
`[\w+=,.@/-]+` admits `/` anywhere. A stored `user//` is inert — the graph
redacts it like any id and nothing resolves ARNs by string search — so this is
cosmetic, not a bypass. Worth a one-character-class tightening (`[\w+=,.@-]+`
with explicit `/` separators, or a post-check rejecting `//` and a trailing
`/`) the next time the validator is touched. Do not reject real paths:
`user/path/to/name` and `assumed-role/path/to/role/session` are legitimate and
currently accepted.

### A-2 (Observation, no finding) — sibling principal-ARN fields are unvalidated, but transitively protected

**File:** `backend/app/schemas.py:197-198`
(`compromised_principal_arn`, `recovery_principal_arn`,
`independent_recovery_principal_arn`); `backend/app/main.py:246-249`.

These are bare `str` fields with no format validator, the same shape F-J
fixed for `Principal.arn`. Checked and clean: the contract route validates
each by exact membership in the snapshot payload's principal set
(`main.py:246-249`, "Select principals from this inventory"), and that set is
now format-validated at import by `arn_valid`. A malformed ARN can only fail
the membership check (422); it cannot smuggle a principal into an edge, and
`_contract_edges` (`main.py:257-285`) resolves endpoints by exact equality,
never by search. No change needed; noted so the next reviewer does not
re-open it.

### P1 close-out fixes (5ecc15d) — no finding; all Addendum 321 rulings honoured

Verified against the landed Mac files (detail in §2). F-A, F-B, F-D, F-H, F-J
all present as specified; F-C remains unimplemented as the recorded deviation
(no `reattributed` string anywhere in the graph modules); Ruling 2 honoured
(no `principal_count` column — only the comment at
`security_graph.py:428`).

---

## 2. P1 fixes vs Addendum 321 — line-by-line check (commit 5ecc15d)

| Item | Ruling / expectation | Landed code | Result |
|---|---|---|---|
| F-A | DATA_SOURCE + EVIDENCE_REVIEW project in inventory scope | `security_graph.py:229-233` (`_NODE_TYPES`, 13/13); `:246-256` (`collection_run` + `evidence_review` evidence, fixed FK lookups); `:582-596` (backing queries); `:348`, `:360` (`_cross_domain_node` branches live) | PASS |
| F-B | Ruling 1: no-run-link → `unknown`; "never written" = never persisted/stored | `classify_provenance`, `security_graph.py:123-187`: `run_source_kind is None` → `"unknown"` (`:186-187`); docstring (`:165-183`) records the deviation, cites Addendum 316, and states the amendment explicitly | PASS |
| F-B test | Post-deletion case pinned in both scopes | `test_v4_security_graph_workspace.py:100-140` (`test_provenance_agrees_across_scopes_after_source_deletion`): fetches inventory AND workspace graphs before/after source deletion; asserts `observed` in both before, `unknown` in both after, identical edge-id sets | PASS |
| F-C | Recorded deviation: digest-only, no per-edge flag | `grep reattributed` over `security_graph.py`, `workspace_graph.py`, `relationships.py`: 0 hits. Increment 6 remains digest-only (`with_current_attribution`, `:405-420`) | Open as recorded, not a new finding |
| F-D | COVERAGE_NOTES corrected | `security_graph.py:64-78`: names evidence_monitor among attributed kinds and states "All 13 node types project in this scope" | PASS |
| F-G | (Addendum 318) one snapshot per request | `begin_projection_read` (`security_graph.py:396-403`) called in all three routes (`main.py:2006`, `:2031`, `:2051`); REPEATABLE READ on Postgres, explicit BEGIN on SQLite | PASS |
| F-H | W/E role-matrix test | `test_v4_security_graph_workspace.py:142` and `test_v4_security_graph_entity.py:109`: reviewer + collaborator both read 200, mirroring the inventory test | PASS |
| F-J | `Principal.arn` format validation | `schemas.py:85-115` (see ARN family check below) | PASS |
| Ruling 2 | `principal_count` accepted control, no column | No column anywhere; only the comment at `security_graph.py:428` | PASS |
| F1 (Increment 0) | Build-time byte budget, not post-serialization only | `security_graph.py:451-465`: estimate raises `GraphLimitError` (→ 422, no partial graph) as soon as it exceeds `MAX_RESPONSE_BYTES`; the route's post-serialization check (`main.py:2013-2016`, `:2037-2039`, `:2057-2059`) is a second gate | PASS |

**ARN validator accepted family** (`schemas.py:105-115`). Pattern:
`arn:(aws|aws-us-gov|aws-cn):(iam::<12 digits>:(root|user/<path>|role/<path>|group/<path>|federated-user/<path>)|sts::<12 digits>:assumed-role/<role>/<session>)`,
`re.fullmatch`, field `max_length=2048`. Checked:
- Accepts the real principal families the collectors and contracts store,
  including nested IAM paths (`user/path/to/name`,
  `assumed-role/path/to/role/session`) and all three partitions.
- Rejects non-principals (`instance-profile/`, `policy/`, `mfa/`,
  `saml-provider/`, `oidc-provider/`, bare strings, short accounts) and any
  other service — correct, they are not principals.
- AssumeRoot sessions act as the root user and carry
  `arn:aws:iam::<account>:root` (AWS docs; no separate `assumed-root` ARN
  form exists), which the `root` branch accepts. No false rejection there.
- No ReDoS risk: linear pattern, no nested quantifiers; `fullmatch` on a
  2048-capped string.
- Enforced at the import boundary (`InventoryPayload.principals`), so every
  stored principal passes through it; the projection's redaction is a second
  layer, not the only one.
- Only nit is A-1 above (empty path segments).

**Unchanged files confirm the fix scope:** `workspace_graph.py` md5
`3cde9ad01…` and `relationships.py` md5 `09543f71…` are identical to the
close-out audit base — the F-B fix correctly touched only
`security_graph.py` (workspace scope already returned `unknown`).

**`with_current_attribution` change** (`security_graph.py:405-420`): the digest
payload now excludes `"attribution"` as well as `"as_of"`, and the attribution
block (with `projection_sha256`) is set after. This makes the fingerprint
idempotent — calling it twice yields the same digest instead of chaining —
and is sound: the digest fingerprints the redacted projection, not its own
metadata.

---

## 3. Exposure page (commit 1691755) — checked clean except E-1/E-2

**File:** `frontend/src/ExposureManagement.tsx` (668 lines), wired in
`frontend/src/App.tsx:16,38,290` (Operate group, after Vulnerabilities; no
mutation, so no `readOnly` prop needed).

- **No redaction leak.** The page renders only what the graph API returns.
  Node ids, labels and ARNs are already redacted server-side; the page adds no
  endpoint that returns unredacted data — it fetches `/inventories?limit=50`
  (metadata only; the page uses `id`/`name`/`created_at`), the inventory
  security-graph endpoint (`encodeURIComponent` on the id), and single-hop
  `/impact` with server-generated advisory ids and `depth=1` (enforced
  server-side with 422). The evidence inspector's `JsonView` shows the
  redacted node/edge objects only.
- **No injection.** No `dangerouslySetInnerHTML` / `innerHTML` anywhere in the
  page; rendering goes through React and the shared components. All graph
  fields route through the `safe*` helpers (G1 hardening); a malformed graph
  renders "unknown" instead of unmounting.
- **No modeled data presented as observed.** No risk score; severity comes
  from the advisory node; "no protecting contract in this graph" (never
  "unprotected"); stale/superseded/invalidated edges shown with their status,
  never dropped; unknown impact legs surfaced in their own section; the empty
  state says "nothing is exposed through a recorded advisory here. That is a
  statement about this graph, not a clean bill of health."
- **Role access is consistent with the backend.** The page performs no
  mutation; the three graph routes allow any signed-in user (`require_user`,
  `main.py:2001-2060`), and the F-H tests pin reviewer/collaborator reads.
- **Inventory selector covers only the first 50 inventories**
  (`/inventories?limit=50`); beyond 50 the rest are silently unreachable from
  this page. Minor UX, not security.
- Findings: E-1 (stale coverage paragraph) and E-2 (5 s re-projection).

---

## 4. Collectors (commits 4efc8f3 + 6ebe5c2) — delegated review, spot-verified by Red Panda

Review agent's full write-up: `collectors/findings.md`; Mac files it reviewed are
byte-for-byte uploads under `collectors/mac/`. I re-read the three finding sites
and the worker/payload code they rest on before integrating; the LOW-2 blast
radius below is corrected from the agent's first draft (the 2048-char
`Resource.id` cap bounds it — see the note).

### C-1 (Low) — No global deadline on the N+1 launchctl loop

**File:** `backend/app/data_collection/adapters.py:1033-1073`
(`_mac_service_identity`); per-label call at `:1056-1057`.

429 services observed live means 430 subprocess spawns per collection, each
capped at `timeout=5`. Worst case is 512 (MAX_SERVICES,
`mac_service_identity.py:48`) × 5 s ≈ 43 minutes for one collection job if
per-record prints hang. The code discloses it (`adapters.py:1044-1046`: "no
global deadline is imposed by _run, so a large service set takes
proportionally longer — MAX_SERVICES bounds the count, not the wall time").
Verified: the deadline at `backend/app/worker.py:287` lives inside `_analyze`
(`:281`, separate process, deadline = bounds timeout + 5 s); the collection
path (`worker.py:394-398`) calls `run_collection` in-process with no deadline,
and the heartbeat (`worker.py:204-208`) renews the 60 s lease while the job
runs, so a wedged collection is never reclaimed mid-run and other jobs queue
behind it.

**Fix:** a monotonic total budget inside the per-label loop (fail the run
after e.g. 60 s elapsed), or a job-level timeout for collection jobs in
`run_once`.

### C-2 (Low) — Interface name has no length cap

**File:** `backend/app/data_collection/mac_interfaces.py:9`
(`_INTERFACE = re.compile(r"([A-Za-z0-9]+):\s+flags=...")`); no length check
on `name` in `parse_interfaces` (`:18-27`), unlike the other two parsers
(label ≤ 256, program ≤ 1024, directory names ≤ 128).

A malformed `ifconfig` header could yield a very long name, which flows into
the resource external_id `mac-collector/<name>` (`adapters.py:1089`).
`_resource` (`adapters.py:49-52`) truncates the display name to 500 chars but
not the external_id.

**Blast radius, corrected on verification:** the payload is validated by
`InventoryPayload.model_validate` before anything persists
(`service.py:418`, D2 all-or-nothing), and `Resource.id` is capped at 2048
chars (`schemas.py:71`), with the id built as `local://<kind>/<external_id>`
(`service.py:375`). So a name longer than ~2025 chars fails the whole
collection (fail-closed, nothing committed), and the worst persisting case is
a ~2 KB junk name in both id and `properties` (which carry the full record).
Real macOS names are ≤ 16 chars (IFNAMSIZ), and reaching this at all needs a
compromised `/sbin/ifconfig` output, so the realistic impact is small — but
the inconsistency with the sibling parsers is real.

**Fix:** reject interface names longer than 16 chars in `parse_interfaces`.

### C-3 (Low) — Landed service-identity test still carries the vacuous token assertion

**File:** `backend/tests/test_mac_service_identity.py:103-106`.

The fixture line (`:39`, inside the `environment = {` block) is
`EXAMPLE_INSTALLATION_TOKEN=SECRET-TOKEN-123 =>` — the token sits in the
*key* side with no ` = ` separator, so it cannot parse as a `key = value`
scalar. The environment block is dropped wholesale by the depth-skip, so the
assertion passes whether or not environment values are actually dropped. The
follow-up note (`~/workspace/v4-work/p2-service-identity/followup-token-assertion.md`)
said to strengthen it next time the file is touched — the file WAS touched for
the live Mac fixes (pe/jt tokens, arrow blocks, `type` vs `kind` key) and it
wasn't strengthened. The property itself holds (GPT 2 proved it in Addendum
319 with a parseable token line); only the test's power is weak.

**Fix:** put a parseable `KEY = <token>` line inside the `environment = {`
block of `FULL_RECORD` and keep the assertion.

### Observations (not findings)

- **O1 — Mid-collection unload fails the whole run.** A service unloading
  between enumeration and its per-label print fails the entire collection
  (`adapters.py:1058-1059`). Documented as a deliberate fail-closed choice;
  the next scheduled run retries. Acceptable.
- **O2 — Negative uids/gids pass validation.**
  `mac_local_directory.py:23-31` accepts `-(2**31) <= value < 2**32`; macOS
  uids are unsigned, so a negative value would be a dscl anomaly, not a live
  input. Tighten to `0 <= value < 2**32` if the parser is ever touched.
- **O3 — "Malformed line" branch is correctly fail-closed.**
  `mac_service_identity.py:228-232` raises on a depth-1 line with balanced
  braces containing `=`; no live record shape hits it (the 429-service live
  run passed).
- **O4 — Confusingly similar kind names.** `local_directory` (path walk) vs
  `mac_local_directory` (dscl) differ only by the `mac_` prefix, but the API
  distinguishes by exact kind string and the schema forbids path/dsn for
  mac_* kinds, so no misrouting is possible. Naming only.

### Verified clean (collectors)

- **Subprocess:** fixed argv, absolute paths (`/bin/launchctl`,
  `/sbin/ifconfig`, `/usr/bin/dscl`), no shell, no user input in argv
  (handlers ignore `config`; schema forbids path/dsn for these kinds,
  `schemas.py:412,434`, and `Strict` forbids extra fields). Per-call
  `timeout=5`, 1 MiB output cap, kill-on-timeout, non-zero exit → failed with
  redacted stderr (`adapters.py:65-130`, `_run`).
- **Label injection:** labels validated by `_LABEL`, re-checked against the
  record header, and the adapter rejects a record whose label differs from
  the enumerated label (`adapters.py:1060-1061`). A label is a single argv
  element, so no argument injection.
- **Secrets:** environment blocks dropped by the depth-skip (depth ≥ 2 lines
  skipped, including parseable `KEY = token` lines); arguments beyond the
  first dropped; pid/runs/exit code/sockets dropped; dscl restricted to the
  four requested attributes; ifconfig `ether` lines skipped. All error paths
  redact; `discover()` converts exceptions to failed results and re-raises
  `Cancelled`.
- **Bounds:** MAX_SERVICES 512, MAX_LABEL_LEN 256, MAX_PROGRAM_LEN 1024,
  MAX_ACCOUNT_LEN 128; MAX_INTERFACES 128, MAX_ADDRESSES 128; MAX_RECORDS
  512, MAX_MEMBERSHIPS 4096; MAX_RESOURCES 5000 (`boundaries.py:31`),
  truncation reported as gaps.
- **Fail-closed:** all three parsers raise typed errors on malformed input; a
  failed discover marks the run failed with an audit row and persists no
  inventory (`service.py:656-673`); the D2 all-or-nothing check validates the
  payload before persisting (`service.py:675-683`, `:418`).
- **Diffs vs VM references:** `mac_interfaces.py` and `mac_local_directory.py`
  are byte-identical to the preserved candidates
  (`resume-243bd37/next-increments/interfaces/` + `directory/`);
  `mac_service_identity.py` differs from the VM work copy only in the three
  documented live-Mac fixes; the test file adds exactly three tests plus the
  `type`/`kind` key fix. Test counts reconcile: 33 cases in the
  service-identity file, matching the live Mac run of 33 passed.

---

## 5. P4 validation / Z3 (commits 4efc8f3 + a635dfe) — delegated review, spot-verified by Red Panda

Review agent's full write-up: `p4-validation/findings.md`; Mac files it reviewed
are byte-for-byte uploads under `p4-validation/mac/`. I re-read the fingerprint
table, the engine timeout sites, the SHA256SUMS manifest, the test imports,
the validator's symbolic loop, and the design-doc diff before integrating;
every finding below was confirmed against the Mac files.

### V-1 (Medium) — Fingerprint still does not cover the 2.0 engine or the R1 fix; the demonstrated gaps are live in the landed tree

**File:** `backend/validation/refinement_scope.py:8-14` (SEMANTICS table).

The table pins 5 files / 15 declarations; `recoverability.py` is not among
them, and neither is `_plan_backup`. The Mac's `engine/analysis.py:592` still
holds the exact line from the design doc's demonstrated experiment 1
(`if status == "holds" and len(steps) + 3 <= self.bounds["recovery_depth"]:`),
and `_plan_backup` (`analysis.py:566`) is unpinned. Meanwhile the Mac's
`engine/recoverability.py` `_minimum_cost_killing_set` **does** now set a
solver timeout (`:482`, `:497-500`: `optimizer.set(timeout=timeout_ms)`,
non-sat/non-proven → fallback labelled `"bounded_enumeration"`, caller
records `"method"` and `"estimated_cost"` at `:629-640`) — i.e. the R1 code
fix is present, but entirely outside the fingerprint, so a future edit
removing the timeout would not trip the pin. Design doc §A.1 lists the
required extension (add `recoverability.py`, `hardening.py`, `analysis.py`
additions incl. `_plan_backup`, plus a call-closure test); none of it exists
in code. This is the same gap class the P4 remainder demonstrated, now
carrying a landed fix it cannot see.

**Fix:** implement the §A.1 extension, recompute and re-record the pin, and
add a regression test asserting the Optimize call carries a timeout.

### V-2 (Medium) — The 42-case record and its manifest do not pin the case generator; the 42-case record pins nothing at all

**Files:**
`runtime/qualification/resume-243bd37/next-increments/SHA256SUMS`;
`formal/property-crosscheck.json`.

SHA256SUMS lists `formal/property-crosscheck.json`,
`formal/recovery_properties.py`, `formal/test_recovery_properties.py`,
`formal/validate_recovery_properties.py` — but **not**
`formal/external_recovery_model.py`, the file that generates the 42 cases
(delays, outcomes, deadlines, and the analytical `expected` formula). And
`property-crosscheck.json` itself has top-level keys only `cases`,
`duration_seconds`, `scope` — no checker/model/generator hash fields at all
(verified: the VM formal copy's sha256 matches the hash in the Mac's
SHA256SUMS exactly, so the Mac copy is the same content). A change to
`generated_scenarios()` or to `RecoveryScenario.expected` would leave every
hash matching while the record's meaning changed. The 33-case record does
self-pin (verified: its hashes match the Mac files byte-for-byte), so only
the 42-case leg has this hole. Design doc §A.2 already documents this gap;
it persists in the landed state.

**Fix:** add `external_recovery_model.py` to SHA256SUMS and add self-pinning
hashes (generator + checker + validator) to `property-crosscheck.json`, as
§A.2 prescribes.

### V-3 (Low) — Requalification triggers and the manifest checker are doc-only; nothing in code enforces staleness

**File:** `backend/validation/p4-r2-r3-design.md` §§A.2–A.3 (design text only).

The doc says triggers are "checked by the fingerprint test, the manifest
checker, and the test suite — not by inspection", but no manifest-checker
code exists in `backend/validation/` (directory listing verified; no
`manifest*.py`), and no test enforces T2–T7. The only staleness enforcement
in code is the JSON self-pins (33-case record only) and the fingerprint test.
A stale record can be cited without any code objecting. Note: the P8
monitoring design recorded the same day covers per-result manifests and
triggers M1–M10 + P4 T1–T7 — design only, no code yet — so this gap has a
planned owner but no implementation as of this landing.

**Fix:** implement the §A.2 manifest checker (or at minimum a test that
fails when a record's pinned hashes no longer match the current files).

### V-4 (Low) — Validation test files cannot be collected by the repo's own pytest configuration on the Mac; docstrings reference VM-only paths

**Files:** `backend/validation/test_recovery_properties.py`,
`test_extended_recovery_models.py`, `test_refinement_scope.py`;
`pyproject.toml`.

`test_recovery_properties.py` imports `recovery_properties` top-level with
no `sys.path` adjustment at all; `test_extended_recovery_models.py:30`
inserts `../resume-243bd37/next-increments/formal`, which does not exist on
the Mac, so it is a no-op there. The Mac `pyproject.toml` is
`testpaths = ["backend/tests"]`, `pythonpath = [".", "backend"]`, and there
is no `conftest.py` anywhere in the repo. Neither `sys.path` entry contains
`backend/validation/`, so a repo-root `pytest backend/validation/` fails
collection on the top-level imports. The docstrings say "Run from
p4-extend/" and "PYTHONPATH=../resume-243bd37/next-increments/formal" — VM
paths that do not exist on the Mac. The working invocation on the Mac is
`cd backend/validation && python3 -m pytest ...` (cwd on `sys.path`), which
is undocumented for the Mac layout. `test_refinement_scope.py:7`
additionally requires the `CSX_REFINE_QUAL_ENGINE` env var (`KeyError` at
import if unset; nothing in the repo sets it). The validator scripts
themselves ARE runnable as landed: 42-case via
`python3 -m backend.validation.validate_recovery_properties` from the repo
root (both imports are absolute package imports), 33-case as a direct script
(`sys.path[0]` is its own directory). Collection was NOT verified by running
pytest (code review only); the conclusion is from the import statements plus
config.

**Fix:** convert the top-level imports to package imports
(`from backend.validation.recovery_properties import ...`) or add
`"backend/validation"` to `pythonpath`; document the Mac invocation; set
`CSX_REFINE_QUAL_ENGINE` in a conftest or in the test docstring.

### V-5 (Low) — Uncaught ValueError in the 33-case validator's symbolic loop (and test): latent crash instead of a reported mismatch

**File:** `backend/validation/validate_extended_recovery_models.py`
(symbolic loop); `backend/validation/test_extended_recovery_models.py`
(`test_extended_case_symbolic_agrees`).

The explicit call is wrapped in try/except ValueError, but
`bounded_failure_check(...)` in the symbolic loop is called unguarded.
`bounded_failure_check` (`recovery_properties.py:140-141`) raises ValueError
for ANY out-of-range transition target, including UNREACHABLE ones — which
the explicit BFS never visits and therefore never rejects. A future case
with an unreachable dangling transition would crash the validator with a
traceback and no JSON record instead of reporting a mismatch. No current
case triggers it (case I1's out-of-range target is reachable, so the
explicit check raises first and the symbolic checks are skipped). Same
latent path in the test. Separately, `validate_recovery_properties.py` has
no try/except around either checker call; no crash path is reachable from
the validated generator (deadlines 1–16, validated in
`RecoveryScenario.__post_init__`; `build_transition_system` only emits
agenda indices), so that half is robustness-only.

**Fix:** wrap the `bounded_failure_check` call in the same try/except and
record the error as a mismatch.

### V-6 (Low, observation) — Overlapping goal/failure labels are silently resolved, not rejected

**File:** `backend/validation/recovery_properties.py`
(`check_recovery_properties`).

Nothing enforces `goal ∩ failure = ∅`. Case X1 in
`extended_recovery_models.py:290` (`X1_state_is_both_goal_and_failure`)
pins the current behaviour: a state labelled both is winning for AF and
refuting for AG. A labelling error in a future model could yield a "holds"
on one leg that misleads a reader. Design doc §B.3 already flags this as
future work ("a future checker change should reject overlapping labels
instead of resolving them silently").

**Fix:** raise ValueError on overlapping labels (or at least record a
warning in the result).

### V-7 (Low, observation) — The landed design doc is stale relative to the Mac tree in two places

**File:** `backend/validation/p4-r2-r3-design.md` (Mac copy).

(a) §A.4 states R1 is open ("The unbounded `_minimum_cost_killing_set`
optimizer … is a code fact no fingerprint detects") — but the Mac engine now
sets the timeout (`engine/recoverability.py:497-500`). The statement was
accurate for dev-v4 but is stale against the Mac tree. The live gap is
narrower: the fix exists but is unpinned (see V-1). (b) The Mac copy lacks
the Addenda 320/320a witness-canonicity corrections present in the VM copy
(diff verified: T4 row, "Canonical witnesses" row, §D.3 "Two different 13s"
clarification). The doc's "No file outside `~/workspace/v4-work/p4-extend/`
was written by this work" is also stale now that the files are landed in
`backend/validation/`.

**Fix:** update §A.4 (R1 code-fixed, still unpinned) and sync the 320/320a
corrections into the Mac copy.

### Verified clean (P4 validation)

- **Z3 usage in the new code:** exactly ONE solver call site —
  `bounded_failure_check` (`recovery_properties.py:142`, `z3.Solver()`),
  with `solver.set(timeout=budget)` at `:153` where budget is the remaining
  milliseconds to the caller deadline; `unknown` verdict on solver
  timeout/unknown (`:155-156`); `solver.model()` extracted only after `sat`
  (`:160`); every returned counterexample path is replayed through
  `replay_failure` before being reported (`:165-166`). No `z3.Optimize` in
  the new files. No `eval`/`exec`/`compile`/`__import__`/dynamic import
  anywhere in the new files (grep verified; the one `eval` hit is
  `solver.model().eval()`, Z3's own API, not Python `eval`).
- **Finiteness enforced in code, not assumed:** MAX_STATES=4096 /
  MAX_TRANSITIONS=32768 caps return "unknown", never a weaker verdict; steps
  bound 0–32; symbolic formula size capped at 65,536 (steps × pairs);
  deadlines checked at every loop head; BFS, least-fixed-point, and lasso
  walk all terminate over the finite state set. Generated scenarios validate
  their own parameters (`RecoveryScenario.__post_init__`: delays 0–4,
  deadlines 1–16, outcomes from fixed enums) and `build_transition_system`
  is finite by construction.
- **Crosscheck independence is real (within its stated scope):** the 42-case
  analytical `expected` is computed from scenario parameters without
  building the graph; the explicit checker (BFS + fixed point) and the
  symbolic checker (Z3 bounded path) are genuinely different engines; both
  replay counterexamples through independent replay functions; the 33-case
  validator asserts exact dict equality against hand-computed expectations.
  The shared trust point is the model construction itself (a
  specification-level assumption, not a code path) — the design doc states
  this honestly ("Agreement on 42 cases — or on 42 + 33 cases — is not a
  general correctness proof").
- **Fingerprint mechanics:** ast.dump without attributes (comments/positions
  ignored); exactly-one-declaration requirement; missing/unparseable files →
  fingerprint None + `"requalification_required"` (fail-closed); the three
  open obligations are listed on EVERY run including matches. Pin-match to
  the Mac engine established by byte-identity of the five pinned files vs
  dev-v4 plus the design doc's recorded computation (§D.1); the computation
  itself was not re-run.
- **33-case record verified:** 33/33 matched, hashes match the Mac files
  byte-for-byte, scope/note honestly scoped ("Finite evidence only").
- **No API attack surface from this landing:** `main.py` has zero references
  to any new validation module and no z3 usage; the checkers are offline
  tooling, not reachable from any route. The only Z3 call sites reachable
  from the app are the two pre-existing Optimize calls in
  `engine/recoverability.py`, both timeout-guarded on the Mac (killing-set
  `:497-500`; hardening loop `:777`, per-iteration
  `set(timeout=max(1, int(remaining() * 1000)))` with non-sat → "unknown"
  reason).
- **Error handling:** resource limits → "unknown" (never a false verdict);
  invalid states → ValueError from the explicit checker; replay functions
  validate certificates strictly (type checks, bounds, goal exclusion, edge
  checks, closing edge) and return False rather than raising.
- **R1 fix quality (engine, Mac):** timeout derived from the remaining
  deadline, `< 1` guard returns the fallback, non-sat and non-proven-optimum
  both return the fallback, and the caller preserves the distinction
  (`"method"`, `"estimated_cost"` — never presented as a proven minimum).

---

## 6. Routes and schemas — new surface check

- **No new routes** in `main.py` (3012 lines) from these five commits: no
  `mac_*` or `exposure` route exists. The only routes the new code touches are
  the three pre-existing graph routes, all `require_user`, all calling
  `begin_projection_read` first, all mapping `GraphLimitError` → 422.
- **New schema surface** (`schemas.py`): `ResourceKind` gains
  `local_process_identity`, `docker_network`, `docker_endpoint`,
  `network_interface`, `local_user`, `local_group`; `DataSourceKind` gains
  `mac_listeners`, `mac_process_identity`, `mac_docker_network`,
  `mac_interfaces`, `mac_local_directory`, `mac_service_identity`. Both are
  additive literals; no existing kind changed meaning.
- **`docker_network_id`** (`schemas.py:420`): `min_length=64, max_length=64,
  pattern=^[a-f0-9]{64}$`, with an XOR model validator (required iff kind is
  `mac_docker_network`; `path`/`dsn` forbidden for all the new pathless kinds).
  The form (`DataSources.tsx:247,263`) mirrors the pattern client-side
  (`pattern="[0-9a-f]{64}"`, `maxLength={64}`) and sends the field only for
  that kind. A 64-hex id cannot carry shell metacharacters; the server is the
  enforcing layer and the form is consistent with it.
- **Local usernames/groups are now inventory data** (`mac_local_directory`
  reads user/group records; `local_user`/`local_group` resource kinds). They
  are identity facts, like principal names already were, and are visible to
  any signed-in user through the graph. Not a finding — recorded so the
  privacy surface is explicit.

---

## 7. What was checked, what was not

**Checked (Mac files, read in full or by targeted grep, byte-for-byte copies
in `mac/`):**
- `backend/app/security_graph.py` (687 lines, md5 `619205ab…`), `workspace_graph.py`
  (358, `3cde9ad01…`), `relationships.py` (916, `09543f71…`),
  `schemas.py` (540, `50450cda…`), `main.py` (3012, `ae35912e…` — graph routes,
  contract ARN checks, route inventory).
- `frontend/src/ExposureManagement.tsx` (668, `90d17313…`), `App.tsx` (485,
  `f796a4d2…` — wiring only), `DataSources.tsx` (558, `fee86bbb…` — new-kind
  form only), `api.ts` (3,272 B), `types.ts`.
- Graph tests: `test_v4_security_graph.py` (27 tests), `test_v4_security_graph_workspace.py`
  (8), `test_v4_security_graph_entity.py` (5) — counts and the F-B/F-H tests read;
  total 42 with the evidence-source tests, matching the commit message.
- Diffed against Butter's `p1-closeout-fixes/patched/` (security_graph,
  workspace_graph, schemas, tests) and the Mayonnaise `p7-exposure-page/`
  copy (ExposureManagement.tsx identical).

**Not checked:**
- No test execution (per the brief — code review only). All "test" claims
  mean "a test in the base files asserts this"; the 42-green claim rests on
  the commit message and Addendum 321, not a re-run here.
- No PostgreSQL behaviour (reads were of code only; the snapshot/isolation
  claim rests on code + the reported Mac verification, not a live PG run).
- No live Mac behaviour (launchctl output, Docker, filesystem reads) — the
  collectors' runtime behaviour is covered by the delegated review in §4,
  from code only.
- The `sbom.py` change (modified 05:51 UTC, scanner corrections) is outside
  the five named commits and was not reviewed here.
- Frontend `components.tsx` / `DependencyGraph` / `JsonView` internals were
  not re-audited (shared, pre-existing); the page's use of them was checked.

---

- P4 validation and collectors were reviewed by delegated agents and
  spot-verified by Red Panda against the Mac files (see §§4–5 for exactly
  what each checked and did not check).

---

YAYAYAY
