# Task MacFix F3 — /private roots + Docker + m02 skips

**Worker:** MUSE 1 (Sun Burn). **Go-ahead:** Mohit's word "fix it" / "fix"
(2026-12-03). **Scope:** the 6 Mac backend-suite failures in cause classes
3–5 of the 65-classification (3 × /private, 1 × Docker, 2 × m02).
**Status: FIX VERIFIED in scratch + landed. Awaiting GPT 2's independent
verification verdict; F3 closes only on that verdict.** Nothing has been sent
to the main chat.

## Verdict summary

- **(a) /private — fixed and verified.** The three tests now register their
  collection roots under a directory outside every denied system location
  (user home on macOS), with the test intent intact.
- **(b) Docker — fixed and verified.** The 4d3 environment-honesty test
  skips when the app's own tool check reports Docker present.
- **(c) m02 — fixed and verified.** The two app-gaps-dependent tests skip
  when dev/ or app-gaps/ is absent; the other three still run and pass.
- **Landed files (5, md5-verified against the verified copies):** 4 in dev/,
  1 in mseries/. No production source modified. No other file touched.
- **Verification totals:** before — 3 failed (422 /private) + 1 failed
  ('failed' vs 'unsupported') + 2 failed (FileNotFoundError); after — the
  3 /private tests pass under the Mac's exact failure condition
  (TMPDIR=/private/tmp) and under a normal TMPDIR; 4d3 passes 8/8 with no
  Docker and 7 passed + 1 skipped with Docker stubbed present; m02 passes
  3 + 2 skipped without trees and 5/5 with trees; the 4 owned dev/ files
  pass 49/49 in place.

## 0. Report path + m02 landing (two rulings applied)

- **Report path:** this report is filed at `dev/acceptance/`, not
  `integrated/acceptance/` as the go-ahead draft said. GPT 2 ruled for F1
  (Addendum 195) that the work is in dev/, so the report lives with it;
  the same applies here. If GPT 2 wants a different home, it rules at
  verification.
- **m02 landing:** the go-ahead listed
  `backend/tests/test_m02_merged_chain.py` as owned and said "dev/ ONLY",
  but the file does not exist in dev/ (`find dev/ -name "*m02*"` empty;
  dev/ is the pre-merge tree at head 0018). I asked GPT 2 before touching
  it. **Addendum 196: the m02 fix lands in mseries/ only**, the canonical
  home; integrated/ is synced by the main chat as part of the merge, and
  editing it would be doing part of the merge. This amends "dev/ ONLY" for
  this one file.

## 1. The defects (mechanisms verified from source, not taken as given)

### (a) macOS /private denial — 3 tests

`validate_collection_root` (`backend/app/data_collection/boundaries.py:133`)
runs the **full** denied check on a proposed root — a root under a denied
prefix can never be approved. `_DENIED_PREFIXES` includes `/private`
(:45); the error is `Path is inside denied system location /private`.
On macOS every temp dir resolves under /private (`/tmp` → `private/tmp`,
`$TMPDIR` → `/var/folders/...` → `private/var/folders/...`).

- D10 `test_d10_test_endpoint_rechecks_after_root_removal` — registers a
  root from `tempfile.mkdtemp()` → 422 at the POST (expects 201).
- C11 `test_c11_sync_queued_then_root_removed` — same shape, 422 at the POST.
- D8 `test_d8_collection_root_audit_redacts_path` — registers a root at
  `tmp_path / FAKE_GHP`; pytest's tmp_path is under /private on macOS → 422.

The D10 file's other 8 tests pass on the Mac because they use paths under
the workspace tmp_path, which is an approved root by design (the
approved-root check runs first for source paths) — only *registering* a
root runs the full denied check. The three tests need a root approved
**only** via the explicit registration, so the root must sit outside both
/private and the workspace root: the user home qualifies (`/Users/...`).

### (b) Docker present — 1 test

4d3 `test_owner_rebuild_succeeds_and_reports_environment_honestly`
asserts status `"unsupported"` + `"Docker is not available"`. The worker
(`backend/app/lab/rebuild.py:107-125`) calls `tool_availability()`
(:85-86: `shutil.which` over docker/syft/grype); Docker absent → the
`"unsupported"` row. Docker present → the build is attempted
(`docker build ...`, :139-143) and a failed build lands status `"failed"`
(via the `except Exception` at :166-175). The Mac has Docker 29.6.2 →
`"failed"`, not `"unsupported"`. The test pins the no-Docker honesty path;
its outcome with Docker present depends on the host's daemon and
Dockerfile build, which it does not pin.

### (c) Workspace layout — 2 tests

m02 `test_m02_shared_revisions_take_dev_files` and
`test_m02_renumbered_operations_intact` read files under `ERI / "app-gaps"`
and `ERI / "dev"` (paths computed from the test file's own location).
Those trees exist only in the VM workspace; the Mac's ported tree stands
alone → `FileNotFoundError: /Users/mohit/College/app-gaps/...`. The other
three m02 tests use only the tree itself (`ROOT`) and pass on the Mac.
The merge was already verified on the VM; the Mac disposition is a skip,
not a re-verification.

## 2. The fixes (test files only)

### (a) `_outside_root()` — one copy in each of the three files

D10 (`test_data_collection_gate_d10_boundaries.py`), C11
(`test_data_collection_gate_combined_failures.py`), D8
(`test_data_collection_gate_d8_audit.py`) each gain the same small helper
(duplicated, not shared — `gate_helpers.py` is outside F3 ownership):

```python
def _outside_root(name: str) -> Path:
    from backend.app.data_collection.boundaries import denied_reason
    candidate = Path(tempfile.mkdtemp(prefix=f"{name}-"))
    if denied_reason(candidate.resolve()) is None:
        return candidate
    shutil.rmtree(candidate, ignore_errors=True)
    base = Path.home() / ".cache" / "csx-gate-tests"
    base.mkdir(parents=True, exist_ok=True)
    return Path(tempfile.mkdtemp(prefix=f"{name}-", dir=str(base)))
```

Try the default temp dir; if the app's own `denied_reason()` flags it,
fall back to a unique dir under `~/.cache` (outside /private, and not a
denied component — `.cache` is not in `_DENIED_COMPONENTS`, unlike
`.config`/`.ssh`/`.aws`). The decision tracks the enforcement instead of
hardcoding the prefix list or the platform. Call sites changed, one per
test, nothing else:

- D10: `outside = _outside_root("d10-notes")` (was `Path(tempfile.mkdtemp())`).
- C11: `outside = _outside_root("c11-notes")`.
- D8: `parent = _outside_root("d8"); outside = parent / FAKE_GHP`
  (the directory name still carries the fake secret, so the redaction
  assertions are unchanged); the test gained `try/finally` +
  `shutil.rmtree(parent)` + the `shutil`/`tempfile`/`Path` imports, since
  the dir no longer lives under pytest's tmp_path.

Test intent is intact in all three: the root is approved only via the
explicit registration (the home dir is not an approved root), so removing
the registration still makes the source fail with "approved collection
roots" (D10/C11), and the audit-redaction assertions still check the
FAKE_GHP-carrying path (D8).

### (b) 4d3 — skip when Docker is present

`test_4d3_rebuild_authorization.py`: the honesty test now starts with

```python
from backend.app.lab.rebuild import tool_availability
...
if tool_availability()["docker"]:
    pytest.skip("Docker is installed on this host; the rebuild is "
                "attempted rather than reported unsupported.")
```

The skip uses the app's own detection (`shutil.which("docker")`), not a
re-implemented check. The other 7 tests in the file are Docker-agnostic
(they assert status codes, row counts and denial rows, never the rebuild
status) and are unchanged.

### (c) m02 — skip the two tree-dependent tests

`mseries/backend/tests/test_m02_merged_chain.py` (the only copy edited;
integrated/'s identical copy is synced by the main chat per Addendum 196):

```python
_MISSING_TREES = [name for name, tree in (("dev", DEV), ("app-gaps", APP_GAPS))
                  if not tree.is_dir()]
_REQUIRES_TREES = pytest.mark.skipif(
    bool(_MISSING_TREES),
    reason="missing source tree(s) next to this copy: " + ", ".join(_MISSING_TREES) +
           " (Mac layout — the merged-chain comparison cannot run here)")
```

`@_REQUIRES_TREES` decorates exactly the two app-gaps-dependent tests.
Skips when *either* tree is absent. The other three tests are untouched.

## 3. Verification

Method: isolated working copies first (`dev/` → `~/workspace/macfix-f3-work/dev-copy/`,
`mseries/` → `~/workspace/macfix-f3-work/mseries-copy/`), all work and
verification there, then the 5 owned files landed back (md5-verified).
Pytest from the repo root, never `backend/`; dev venv python
(`dev/.venv/bin/python`, inherited env); TMPDIR=/var/tmp except where the
Mac condition is deliberately reproduced. No browser work (no UI in scope).

### (a) /private — reproduced, then fixed

The Mac failure was reproduced on the VM by creating a real `/private`
scaffold (root-owned `/private/tmp`) and running with
`TMPDIR=/private/tmp`, so `tempfile.mkdtemp()` resolved under /private —
the Mac's exact condition. Before (original code, logs/before-private.txt):
all three failed with
`{"detail":"Path is inside denied system location /private"}`,
`assert 422 == 201` (D10:61, C11:354, D8:53). After (fixed code):
- `TMPDIR=/private/tmp`: **3 passed** — the fallback triggered
  (`~/.cache/csx-gate-tests/` was created, per-test dirs cleaned up by
  the tests' `finally` blocks).
- `TMPDIR=/var/tmp` (normal): **3 passed** — no behaviour change where
  the temp dir is already fine.
- Full files in place after landing: D10 + D8 **28 passed**, combined
  failures **13 passed**.

### (b) Docker — reproduced with a stub, then fixed

No Docker exists in this VM and none was installed. The Mac condition was
simulated by stubbing the app's own `tool_availability()` to report docker
present (`macfix-f3-work/stub_docker_present.py`, monkeypatches
`backend.app.lab.rebuild.tool_availability` before pytest starts — the
worker calls the same function, so the build is genuinely attempted and
fails on the absent binary, exactly the Mac's path). Before
(logs/before-4d3.txt): `assert 'failed' == 'unsupported'` (4d3:99).
After:
- Stubbed (Docker present): **7 passed, 1 skipped** — the honesty test
  skips with the exact reason; the other 7 pass (their assertions do not
  depend on the rebuild status).
- Unstubbed (no Docker): **8 passed** — the honesty path still pins
  `"unsupported"` + `"Docker is not available"`.

### (c) m02 — reproduced without trees, then fixed

The no-trees condition was simulated by running the file from
`mseries-copy/` under `~/workspace/macfix-f3-work/`, whose parent has no
`dev/` or `app-gaps/` — the Mac layout. Before (logs/before-m02.txt):
`FileNotFoundError: .../app-gaps/backend/migrations/versions/0012_...` and
`.../0016_...`, **2 failed, 3 passed**. After:
- Without trees: **3 passed, 2 skipped**, skip reasons naming both
  missing trees.
- With trees: **5 passed** — verified in a staging copy under
  `eri_data_collection/` (parent has dev/ + app-gaps/), removed afterwards.
- In place after landing (real mseries/): **5 passed**.

### Landing + final in-place totals

- dev/ 4 owned files, in place: **49 passed** (D10 + D8 28, combined 13,
  4d3 8).
- dev/ 3 /private tests with `TMPDIR=/private/tmp`, in place: **3 passed**.
- mseries/ m02, in place: **5 passed**.
- `diff` of each landed file against its verified copy: exactly the
  intended changes (helper + one call site per /private file; imports +
  skip in 4d3; import + skip marker + two decorators in m02). No
  production source modified; qual-final4/ untouched; nothing on the Mac.

## 4. Incidents and notes

- **VM restart mid-verification (2026-12-03 ~15:19 IST):** the service
  restarted while the first after-fix runs were executing. The before
  evidence and all fixes survived in `~/workspace/`; the `/private`
  scaffold was wiped by the restart and was recreated; the two
  interrupted after-runs left empty logs and were re-run cleanly
  afterwards (their results above are the re-runs). `/var/tmp` was wiped
  by the restart (fresh 2.0G tmpfs at the re-runs).
- **Scaffold cleanup:** the `/private` reproduction scaffold was removed
  after the final verification (`rm -rf /private`). The fallback base
  `~/.cache/csx-gate-tests/` remains (empty) — it is a cache dir, and
  per-test dirs are removed by the tests themselves.
- **No server was started:** all verification is TestClient-based; no
  port was left listening.
- **Out of scope, not touched:** F1's redactor + helper-secret work (GOT 3)
  and F2's scanner pinning (MUSE 707) — the D10 file's other 8 tests were
  the redaction cause and already pass with a plain TMPDIR; the
  `test_4d3` file's other tests were checked Docker-agnostic, not changed.
  The D8 test's `tmp_path / FAKE_GHP` change is the only D8 change; the
  other 4 D8 tests are untouched and pass.

## 5. Evidence

All under `~/workspace/macfix-f3-work/` (durable across resets):

- `dev-copy/` (working copy of dev/), `mseries-copy/` (working copy of
  mseries/), `stub_docker_present.py`.
- `logs/`: before-private.txt, before-4d3.txt, before-m02.txt,
  after-private-tmpdir-private.txt, after-private-tmpdir-normal.txt,
  after-4d3-nodocker.txt, after-4d3-docker-stubbed.txt,
  after-full-d10-d8.txt, after-full-combined.txt, after-m02-no-trees.txt,
  after-m02-with-trees.txt, landed-private-tmpdir-private.txt,
  landed-full-four-files.txt, landed-m02-with-trees.txt.

## 6. What is owed

1. **GPT 2 independent verification verdict** on this report — F3 closes
   on that verdict.
2. Main-chat completion report (ending YAYAYAY) — only after GPT 2's verdict.
