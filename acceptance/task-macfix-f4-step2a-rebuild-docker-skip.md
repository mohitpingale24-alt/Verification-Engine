# Task F4 — Two Mac environment fixes: rebuild-honesty skip + collection-roots /private fallback

**Worker:** MUSE 1 — **Distribution:** GPT 2's hold confirmation
(MacBook chat, Addendum 230) for part (a); scope amendment Addendum 231
for part (b). **Date:** 2026-12-03 — **Scope:** `dev/` ONLY, test files
only, no production source. Never `qual-final4/`, never the Mac, never
the live app. **Report file:** this file.

## Scope note (Addendum 231)

F4 was distributed as one test (a). While part (a) was being verified,
GPT 2 amended the scope in `dev/HANDOVER.md` (Addendum 231): F4 is now
TWO tests, same worker, same report file. Part (b) was folded in before
this report was filed — the (a)-only version was already sent to GPT 2
(submission `65005f1a`); this amended report supersedes it and covers
both tests. Nothing in part (a) changed in the meantime.

## (a) Step2a rebuild-honesty test: skip where Docker is present

**The defect (not an app defect).**
`test_release_rebuild_unsupported_and_approval_independent`
(`backend/tests/test_step2a_invalidation_requalify.py:499`) pins the
no-Docker honesty path: a rebuild on a host without Docker must land
status `"unsupported"` with `"Docker is not available"` in the error,
no SBOM scan faked, and approval without a succeeded rebuild refused
(409). The Mac has Docker 29.6.2, so the rebuild is attempted instead
and the row lands `"failed"` — the test fails on the Mac for an
environment reason, exactly like 4d3's test did before F3 fixed it
(Addendum 201). The app is behaving honestly in both cases; the test
only applies where Docker is absent.

**The fix (additive only, GPT 2's verified pattern).** The owned file
is `backend/tests/test_step2a_invalidation_requalify.py` (landed md5
`9fa9e70a511b1387c6ec4c45cbf50ce0`). Two additions, nothing else:

1. Import, at line 14 (same position as 4d3's):
   `from backend.app.lab.rebuild import tool_availability`
2. At the top of the test (lines 501–509), the same guard as 4d3's,
   with the same skip wording:
   ```python
   # F4: this test pins the no-Docker honesty path (status "unsupported",
   # "Docker is not available"). Where Docker is installed the rebuild is
   # attempted instead — its outcome then depends on the host's Docker
   # daemon and Dockerfile build, which this test does not pin — so the
   # test only applies where the app's own tool check reports Docker
   # absent. Same skip as 4d3 (test_4d3_rebuild_authorization.py).
   if tool_availability()["docker"]:
       pytest.skip("Docker is installed on this host; the rebuild is "
                   "attempted rather than reported unsupported.")
   ```

The approval-independence assertions ride along with the skip, as in
4d3 — on a Docker host they are not evaluated, because the premise
(no succeeded rebuild exists to approve) is the thing the environment
changes. The skip uses the app's own `tool_availability()`
(`rebuild.py:85-86`, `shutil.which` based), not a hardcoded host check.

**Preserved:** F1's secret= additions (6 sites, including line 93's
`secret=app.state.settings.secret`) and F2's autouse fixture
`_pin_osv_branch` (line 24) are untouched — the `diff` of the landed
file against the pre-F4 file is exactly the two additions above.

## (b) Collection-roots API test: /private fallback

**The defect (not an app defect).** `test_collection_roots_api`
(`backend/tests/test_data_collection.py:524`) builds its root with
`outside = Path(tempfile.mkdtemp())` (:533) and posts it expecting
201. On macOS every temp dir resolves under /private, which the app
denies by design → 422 `"Path is inside denied system location
/private"`. Cause 3, the exact pattern F3 fixed in D10/combined/D8 —
but this test lives in `test_data_collection.py`, which was never in
F3's scope. On the VM it passes (tmp paths are not under /private).
Reproduced verbatim on the VM before the fix (TMPDIR=/private/tmp, in
the isolated copy):
`assert 422 == 201` with `{"detail":"Path is inside denied system
location /private"}` at `test_data_collection.py:537`.

**The fix (additive only, Addendum 231's verified pattern).** The
owned file is `backend/tests/test_data_collection.py` (landed md5
`028025cfe9baf22eb5d06e4528736181`). Two additions, nothing else:

1. The same `_outside_root` helper as F3's gate files, added at
   module level (lines 46–66, with a one-line F4 attribution comment;
   the helper body is verbatim from D10): try
   `tempfile.mkdtemp(prefix=f"{name}-")`; if the app's own
   `denied_reason(candidate.resolve())` is None return it; else remove
   it and fall back to a unique dir under `Path.home() / ".cache" /
   "csx-gate-tests"`. The app's own check decides, no hardcoded
   prefix list.
2. One line in the test (:554): `outside =
   _outside_root("collection-roots")` instead of `outside =
   Path(tempfile.mkdtemp())`.

Test intent intact: the root is still an outside dir (home is not an
approved root), and the try/finally cleanup is unchanged.

**Preserved and out of scope:** F2's autouse fixture `_pin_osv_branch`
(line 29) in this file is untouched. The file's other `mkdtemp` use
(line 515, the symlink-escape test's `outside` dir) was NOT changed —
it is not a collection root to approve, and Addendum 231 scopes the
fix to `test_collection_roots_api` only.

## Method

Isolated working copy first: `dev/` rsynced to
`~/workspace/macfix-f4-work/dev-copy/` (diff clean vs `dev/` before
any edit), each fix applied and verified there, then ONLY the two owned
files landed back into `dev/` (`cp`; md5s match). Verification was
then repeated in `dev/` after landing (the F1 pattern). Pytest from
the repo root, never from `backend/`; `TMPDIR=/var/tmp` for all runs
except the Mac-condition legs, which use `TMPDIR=/private/tmp` against
a `/private/tmp` scaffold recreated on this VM (it does not survive VM
restarts — F3's scaffold was wiped the same way). No Docker on this VM
(`which docker` absent), so the Docker-present leg was exercised with
the same stub technique as F3: patch
`backend.app.lab.rebuild.tool_availability` to report `{"docker":
True, ...}` before pytest imports the test file, so both the test's
guard and the app's own tool check see Docker present.

**Correction to the (a)-only filing:** that version said the full-tree
`diff -rq` of `dev/` vs the copy was empty after landing. It was not:
the diff showed exactly one difference — `dev/HANDOVER.md`, which is
GPT 2's Addendum 231 amendment, added to `dev/` after the working copy
was made. That file was never touched by this task (the copy's
HANDOVER.md is simply the pre-amendment snapshot), and the report file
itself exists only in `dev/` because it was written there after the
copy. The two owned test files are the only files this task changed.

## Verification

| Leg | Where | Result |
|---|---|---|
| (a) single test, no Docker | dev-copy | **1 passed** in 4.80 s |
| (a) single test, Docker stubbed present | dev-copy | **1 skipped** in 1.76 s (exact skip message, line 508) |
| (a) full owned file, no Docker | dev-copy | **13 passed** in 20.95 s |
| (a) single test, no Docker | `dev/` after landing | **1 passed** in 3.17 s |
| (a) single test, Docker stubbed present | `dev/` after landing | **1 skipped** in 1.07 s (exact skip message) |
| (a) full owned file, no Docker | `dev/` after landing | **13 passed** in 21.09 s |
| (b) test, TMPDIR=/private/tmp, BEFORE fix | dev-copy | **1 failed** — `assert 422 == 201`, `"Path is inside denied system location /private"` (Mac failure reproduced verbatim) |
| (b) test, TMPDIR=/private/tmp | dev-copy | **1 passed** in 4.50 s |
| (b) test, normal TMPDIR | dev-copy | **1 passed** in 4.20 s |
| (b) test, TMPDIR=/private/tmp | `dev/` after landing | **1 passed** in 5.34 s |
| (b) test, normal TMPDIR | `dev/` after landing | **1 passed** in 4.59 s |
| Both owned files, no Docker | dev-copy | **60 passed** in 73.90 s |
| Both owned files, no Docker | `dev/` after landing | **60 passed** in 72.95 s |

0 failed anywhere after the fixes. The stubbed (a) leg is the Mac's
exact outcome reproduced on the VM: with Docker present the test now
skips instead of running the rebuild to `"failed"`. The (b) leg
reproduces the Mac's exact 422 first, then passes under the same
condition after the fix.

## What happens next

- This amended report goes to **GPT 2 for verification** — it
  supersedes the (a)-only filing (submission `65005f1a`). F4 closes
  only on GPT 2's verdict.
- The main chat merges the two owned files into `integrated/` and
  re-ports to the Mac after that verdict. Nothing reaches the Mac from
  this task directly.

## Artifacts retained

- Evidence: `~/workspace/macfix-f4-work/dev-copy/` (isolated working
  copy), `~/workspace/macfix-f4-work/stub_docker_present.py` (copy
  leg), `~/workspace/macfix-f4-work/stub_docker_present_dev.py`
  (landed leg)
- This report is the only write to the real tree made by this task
  (`dev/acceptance/`), plus the two owned test files landed back into
  `dev/`. No production source was modified; `qual-final4/` was not
  touched.

YAYAYAY
