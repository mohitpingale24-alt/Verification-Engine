# P2 — mac_service_identity collector: implementation assignment

## Task
Implement the next P2 collector, `mac_service_identity` — read-only macOS
service-account observations (launchd service records: label, program, the
user/group the service runs as). Bounded, fail-closed, no secrets, no process
inspection beyond the service record itself, no invented data — report only
what the OS call returns.

## Hard boundaries
- Work ONLY in `~/workspace/v4-work/p2-service-identity/`. Deliverables go
  there (see below).
- Base files are READ-ONLY, do not edit them. Do NOT edit the Mac tree
  (`/Users/mohit/College/ERI-v4`) and do NOT touch
  `~/workspace/eri_data_collection/dev/` (stale).
- No live AWS, no paid services, no fabricated findings, no hardcoded
  verdicts.
- No source edits anywhere outside the three deliverable files + the patch
  file. The integration patch is a diff, not an applied edit.

## Base files (recorded before dispatch — verify these md5s match before you start)
- `~/workspace/v4-work/patch-check/backend/app/data_collection/adapters.py`
  md5 `82f1d558af0fce958a940eda74c0be0d`
- `~/workspace/v4-work/patch-check/backend/app/data_collection/service.py`
  md5 `a38abc38d59d4e1530fc87077a95be6d`
- `~/workspace/v4-work/patch-check/backend/app/schemas.py`
  md5 `abaa05ced2ecb544984b2d5f459aa27d`
- `~/workspace/v4-work/patch-check/frontend/src/DataSources.tsx`
  md5 `8cdb9c720bf22a0935b398413af011b5`

These already include the integrated `mac_interfaces` and
`mac_local_directory` collectors (commit 17524095, migration head 0023,
graph schema 6). Your patch is generated against THESE files.

## Reference pattern — read first, same shape as yours must follow
- `~/workspace/v4-work/resume-243bd37/next-increments/interfaces/mac_interfaces.py`
  + `test_mac_interfaces.py` + `interface-integration.patch`
- `~/workspace/v4-work/resume-243bd37/next-increments/directory/mac_local_directory.py`
  + `test_mac_local_directory.py` + `directory-integration.patch`
- Adapter helpers in the base `adapters.py`: `_run` (returns
  `(output, _, _)`; output None on failure; default timeout 20 — the
  reference handlers pass `timeout=5`), `_resource(kind, external_id,
  name, details=None, relationships=None)`, `_result(status, detail,
  resources=None, gaps=None)`, `_gap(service, operation, message)`.
  Read them in the base file; do not guess their signatures.

## Grounded facts about launchctl (verified before this brief — do not re-derive, do cite)
- `launchctl list` prints `PID  Status  Label` per loaded job — no program,
  no user/group. Enumeration source only.
- `launchctl print <domain>/<label>` prints one job as a brace-delimited
  dict, e.g. `gui/501/local.example = { active count = 0; path = ...;
  type = LaunchAgent; state = spawn scheduled; program = /bin/sh;
  arguments = { ... }; ...; domain = gui/501 [100019]; ... }`. Source:
  https://getlaunchmon.com/guides/launchctl-print-output-explained
  (real output, macOS 26 field names). The man page warns this format
  "does not constitute an API" — the parser must be fail-closed on
  anything unrecognized.
- Printing a system-domain job does NOT need sudo
  (`launchctl print system/com.example.daemon`). Printing the whole domain
  may need sudo (one guide says so) — do NOT rely on a domain dump.
- The plist keys `UserName` / `GroupName` are "the account under which
  [the service] runs" (see
  https://4macos.com/how-to-inspect-a-launchagent-or-launchdaemon-on-a-mac/).
- `properties = keepalive | inferred program` means there is no `Program`
  key, so launchd took the program from the first item of
  `ProgramArguments`.

## OPEN QUESTION — resolve with evidence before you write the parser
No published sample shows `user =` / `group =` lines in `launchctl print`
output. The user/group carrier is therefore NOT established by the print
format alone. Before implementing:
1. Determine, from the man page / Apple docs / a real sample, whether
   per-job `launchctl print system/<label>` carries user/group lines.
2. If it does, parse them (numbers as returned; omit when absent — never
   default to root/wheel) and cite the sample.
3. If it does not, use the minimal honest second source and justify it:
   the job's plist at the `path =` the print record itself reports, read
   through the read-only `launchctl plist <path>` call (preferred — every
   byte still comes from a launchctl call) for `UserName` / `GroupName`
   only. A plist file read directly is acceptable only if you show why
   the launchctl call cannot serve (e.g. it does not exist on the target
   macOS); never read the file when the call can answer.
4. If NO documented read-only call carries user/group, say so plainly in
   your report and do NOT ship a collector that silently omits its
   headline field — report the finding and stop at the parser design.
   Do not invent a carrier.

## Design requirements
- Scope: system domain ONLY (`system/<label>`). gui/user domains are
  per-user agents, not service accounts — out of scope, document it.
- Enumeration: one `launchctl list` call (timeout 5). Then one
  `launchctl print system/<label>` per label (timeout 5 each), plus the
  user/group source per the decision above. Cap the label count
  (MAX_SERVICES, same order as the reference caps: 512) — over cap fails
  closed with a clear error, it does not truncate silently. Document the
  total-call behaviour plainly (N+1 calls; each bounded; no global
  deadline is imposed by `_run` — say so, do not pretend otherwise).
- Parser module `mac_service_identity.py` (stdlib only, pure functions):
  a `parse_*` function for the print record and one for the user/group
  source if it is separate, raising `ServiceIdentityError(ValueError)`
  on anything malformed. Parse ONLY these fields: `label`, `program`,
  `state`, `type`, `path` (plist path), `domain`, `user`, `group`.
  `program` comes from `program =` when present, else the first
  `arguments` item (record it as inferred, matching launchd's own
  "inferred program" property); a record with neither is malformed.
  NEVER retain: environment blocks (all three — they can carry secrets),
  arguments beyond the first item, pid, runs, last exit code, sockets,
  memory/scheduling blocks, stdout/stderr paths. The module docstring
  must state exactly which fields are kept and which are dropped and why.
  Validate: label non-empty, bounded length, reverse-DNS shape (mirror
  the interfaces name regex approach); program non-empty, bounded
  length, printable; user/group exactly as returned (uid/gid numbers
  from print, or name strings from a plist — record which form in the
  docstring; do NOT resolve names to ids or ids to names).
- Handler `_mac_service_identity(config, probe, settings=None,
  factory=None, on_cancel=None)` in the patch (same signature shape as
  `_mac_interfaces` / `_mac_local_directory`): non-darwin → "unsupported";
  unreadable output → "failed"; parse error → "failed" with the error
  message. Resources: type `"service"` (already in the schemas.py
  Resource Literal — no change needed there), external id
  `mac-collector/<label>`, name = label, properties = the parsed record
  + `"scope": "local_configuration"` + `"evidence_source":
  "system_launchctl"` (extend the value to name the plist call too if
  one is used). NO relationships — there is no user resource in this
  inventory to point at; state that in the handler comment. NO gaps
  unless a real unresolved count exists (do not invent a gaps category).
- The collector must not depend on any other collector's inventory
  (no cross-inventory reads).

## Deliverables (all inside ~/workspace/v4-work/p2-service-identity/)
1. `backend/app/data_collection/mac_service_identity.py` — the parser module.
2. `backend/tests/test_mac_service_identity.py` — tests (below).
3. `mac-service-identity-integration.patch` — unified diff against the
   four base files above, in the exact shape of the reference patches:
   adapters.py (handler + dispatch entry `"mac_service_identity":
   _mac_service_identity`), service.py (KINDS += "mac_service_identity"),
   schemas.py (DataSourceKind += "mac_service_identity"; pathless set +=
   it — the Resource Literal already contains "service", do NOT touch
   it), DataSources.tsx (label entry + one hint line). Verify the patch
   applies cleanly to a pristine copy of the base files
   (`patch --dry-run` or `git apply --check`) and report the result.
   The patch's `a/` side must match the base files byte-for-byte.

## Tests (in the delivered test file, reference shape)
- Parser unit tests on realistic samples in the confirmed print format:
  a system daemon record with program + state + path + type + domain;
  a record with user/group present (in whatever form the chosen carrier
  returns); a record with program inferred from arguments; a record with
  optional fields absent (no user/group lines) — asserting the record is
  still reported with exactly the fields present, nothing invented.
- Fail-closed cases (parametrized like the interfaces tests): malformed
  header, duplicate label, over-cap input, truncated block, empty
  program, unparseable user/group value, a record whose environment
  block contains a secret-looking value — assert the secret never
  appears in the parsed output.
- One macOS-only live test (`@pytest.mark.skipif(sys.platform !=
  "darwin", ...)`), mirroring the reference live tests: 422 for path /
  dsn targets on kind `mac_service_identity`; `make_source` +
  `sync_and_drain`; run succeeded; inventory payload contains service
  resources; graph contains service nodes; assert structural properties
  (every service node has label + program) and ONE named daemon only if
  you are confident it exists in the system domain on stock macOS — if
  unsure, assert `len(service_nodes) >= 1` and the shape, not a name.
- This VM is Linux with no runnable tree (patch-check is app + frontend
  only, no backend/tests). Run the parser + fail-closed tests HERE by
  stubbing ONLY the unavailable test-helper imports (`backend.tests.
  gate_helpers`) in a scratch runner — the live test must skip on
  non-darwin. Do NOT edit the delivered test file to make it run here;
  the delivered file stays the Mac-runnable reference shape. Report the
  exact pass/skip counts from the VM run.

## Report back
Exact file sizes (bytes) of the three deliverables; the user/group
carrier decision with its evidence (source + sample); the VM test
counts; the patch dry-run result; any deviation from this brief and why.
End the report with YAYAYAY.
