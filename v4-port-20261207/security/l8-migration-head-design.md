# L-8 fix design — replace the lexicographic-max migration head with the true head from the `down_revision` chain

**Finding:** L-8 (security review 20261207b, §6) — `_frozen_tree`
takes the lexicographic max of revision strings as the migration head,
and resolves `git` via PATH. `csx_srb_benchmark.py::_frozen_tree()`
scrapes `revision = "..."` lines from `backend/migrations/versions/*.py`
and takes `migration_head = max(heads)`. That is a string max, not the
true head (the revision with no child). It works today only because
revisions are `0022`–`0028` and the chain happens to be linear and
numerically ordered. It also runs `git rev-parse HEAD` via the
PATH-resolved `git` (fixed argv, timeout 10, returncode checked — the
invocation is safe; only the resolution is loose).

**Design only.** No code, no migration changes, no Mac touch. MacBook
verifies this design before any implementation.

## 1. The site — `_frozen_tree()` in the benchmark runner

**File:** `csx-srb-benchmark-landing/csx_srb_benchmark.py`,
`_frozen_tree()`, lines 484–514. The same file exists in three places
and the three copies are byte-identical (md5 `a58c5ffa…`):
`csx-srb-benchmark/csx_srb_benchmark.py` (working copy),
`csx-srb-benchmark-landing/csx_srb_benchmark.py` (the landed copy the
review names), and `csx-srb-benchmark/verify-tree/scripts/csx_srb_benchmark.py`
(the frozen reference). The fix lands in all three, and the
implementation verifies the three md5s match afterwards — the
verify-tree copy is the frozen reference, and if it differs from the
landed copy the verification is meaningless.

The runner runs from the checkout root (`main()` asserts
`backend/validation/recovery_properties.py` exists — "Run from the
checkout root"), so `Path("backend/migrations/versions")` is the
checkout's versions dir. `_frozen_tree()` builds the run record's
identity pin — `{"commit": …, "migration_head": …, "graph_schema": …,
"engine_fingerprint": …, "extended_fingerprint": …,
"app_fingerprint": …}` — which the run manifest records (the M-1
finding's class: a record that pins the tree). A wrong head is
recorded as if true.

The current code, in full:

```python
def _frozen_tree():
    commit = "uncommitted-tree"
    try:
        done = subprocess.run(["git", "rev-parse", "HEAD"],
                              capture_output=True, text=True, timeout=10)
        if done.returncode == 0 and done.stdout.strip():
            commit = done.stdout.strip()
    except Exception:
        pass
    migration_head = None
    versions = Path("backend/migrations/versions")
    if versions.is_dir():
        heads = []
        for path in versions.glob("*.py"):
            text = path.read_text(errors="ignore")
            for line in text.splitlines():
                line = line.strip()
                if line.startswith("revision"):
                    heads.append(line.split("=", 1)[1].strip().strip("\"'"))
        if heads:
            migration_head = max(heads)
    ...
    return {"commit": commit, "migration_head": migration_head, ...}
```

Two distinct weaknesses in one function:

1. **The head is a string max, not the chain's head.** `max(heads)`
   picks the lexicographically largest revision id. That is the head
   only if the chain is linear *and* the ids are assigned in chain
   order. The moment a revision id is assigned out of order — a
   backported migration, two developers both creating "the next"
   migration, a renumbering — the max is a mid-chain revision, and
   the run record pins the wrong tree. The chain's head is defined by
   the graph (the revision no other revision points to), not by the
   ids' sort order.
2. **The scrape is a raw-text prefix match, not a parse.** `line.startswith("revision")`
   matches any line beginning with that word — including prose. This
   is not theoretical: running the scrape verbatim against the
   dev-v4 tree's versions dir **crashes with `IndexError: list index
   out of range`**, because `0015_incidents_merged.py:103` reads
   `revision (status flips, new rows, deleted rows) are kept: new rows`
   — a docstring line starting with "revision" and containing no `=`,
   so `line.split("=", 1)[1]` has no element. (The Mac's 0015 file
   may differ — the Mac is offline and the file was not re-read — but
   the class is verified live on the VM tree: any checkout whose
   versions dir contains such a line crashes `_frozen_tree()`.) The
   fix must parse assignments, not prefix-match raw lines.
3. **`git` is resolved via PATH.** `["git", "rev-parse", "HEAD"]`
   lets the PATH decide which `git` runs. The argv is fixed, the
   timeout is 10 s, and the returncode is checked — so a hostile
   `git` cannot inject arguments — but a shadowing `git` earlier in
   PATH could print a different commit, and the record would pin it
   as if true. The resolution is the loose part, not the invocation.

## 2. What replaces it — the true head from the `down_revision` chain

### 2.1 The mechanism: walk the chain, do not sort the ids

Scrape **both** `revision` and `down_revision` from each version
file, build the map `revision → down_revision`, and define the head
as Alembic defines it: **the revision that is not any other
revision's `down_revision`** — the revision with no child. Then walk
from the head back to the base (following `down_revision` links) to
validate the chain (§4). If exactly one head exists and the walk
reaches a revision whose `down_revision` is `None` having visited
every revision exactly once, that head is the migration head.

Why the chain and not the alternatives:

- **Why not an explicit recorded head id** (a constant in the script,
  or a file naming the head)? It is a second source of truth that
  must be updated on every migration landing — and it will be
  forgotten, exactly the drift the manifest work exists to prevent.
  The chain *is* the record; deriving the head from it cannot drift,
  because there is only one record. A recorded head also cannot
  detect a broken chain (a branch, a dangling parent, a cycle) — it
  would just name the id it was told to name.
- **Why not import Alembic and use `ScriptDirectory.get_heads()`?**
  Alembic computes heads exactly this way (it walks the revision
  graph). But the runner is deliberately stdlib-only — it must run
  from the checkout root without the app's dependencies (that is why
  it scrapes the version files instead of importing the migration
  environment). Importing Alembic would tie the benchmark runner to
  the app's installed packages and break that independence. The fix
  keeps the scrape and makes it correct: a better scrape plus a
  chain walk, not a new dependency.
- **Why the chain is the right definition:** the head is a property
  of the graph, not of the ids. Two revisions can have any ids at
  all — `0028` and `0030` — and the head is whichever one nothing
  points to. Sorting ids answers a different question ("which id is
  largest?") that only coincides with the head while ids happen to
  be assigned in chain order.

### 2.2 The parse: anchored assignment regexes, not prefix matching

The scrape is replaced with two anchored regexes, applied per line:

```python
_REVISION = re.compile(r"""^revision\s*=\s*["']([^"']+)["']""")
_DOWN = re.compile(r"""^down_revision\s*=\s*(?:["']([^"']+)["']|None)""")
```

- The `^…\s*=` anchor is what fixes the crash: a prose line such as
  `revision (status flips, …) are kept: new rows` has no `=` after
  the word, so it does not match — and neither does the `0028`
  file's comment line `down_revision 0027 (Addendum 366 rules the
  P9 collision: …)`. Both are ignored, as they should be.
- Both quote styles are accepted: the tree's files use `"` (0001,
  0002, 0003, 0022, 0027, 0028) and `'` (0004–0021) interchangeably.
- `down_revision` may be `None` (the base, 0001) or a quoted id.
  A file with no `revision = …` line contributes nothing (it is not
  a migration); a file with a `revision` but no `down_revision` line
  is a broken file and fails the chain validation (§4) rather than
  being silently treated as a base.

The rest of the function's shape is unchanged: it still reads the
files from `Path("backend/migrations/versions")`, still returns
`migration_head = None` when the dir does not exist or holds no
revision files (an empty tree is not a broken chain — that is the
existing behaviour, kept), and still returns the same dict shape.

### 2.3 The `git` resolution: `shutil.which`, absolute path, honest fallback

```python
import shutil
git_path = shutil.which("git")
if git_path is not None:
    done = subprocess.run([git_path, "rev-parse", "HEAD"],
                          capture_output=True, text=True, timeout=10)
    if done.returncode == 0 and done.stdout.strip():
        commit = done.stdout.strip()
# else: commit stays "uncommitted-tree"
```

`shutil.which("git")` resolves `git` once, and the absolute path it
returns is the argv[0] — so a shadowing `git` earlier in PATH is
still the one `which` finds (that is what `which` does), but the
resolution is explicit and testable (§5.5), and the failure mode is
honest: if `which` returns `None` (no `git` on the machine), the
commit stays `"uncommitted-tree"`, which the code already does and
already means ("the tree is not identified by a commit"). The
invocation is unchanged (fixed argv, timeout 10, returncode checked,
`try/except` around it). The fix changes the *resolution*, not the
invocation — the invocation was already safe.

## 3. The current chain — what the new method must find

The chain in the tree that holds the latest migrations is linear,
`0001 → 0002 → … → 0022 → 0023 → 0024 → 0025 → 0026 → 0027 → 0028`,
with head **0028** (`0028_proposals.py`: `revision = "0028"`,
`down_revision = "0027"`; `0027_p9_lab_runs.py`: `revision = "0027"`,
`down_revision = "0026"`). The 0028 file is Beta's P5 proposals
migration (Addendum 366: P9 takes 0027, proposals takes 0028 if P9
lands first). The new method must return `"0028"` on this chain —
that is the regression test (§5.2). (The dev-v4 tree's chain ends at
0022; the new method returns `"0022"` there — the same method, the
same answer the old method gave on that tree, because that chain is
also linear and ordered. The difference between the methods only
shows when the ids stop being ordered — which is §5.1's test.)

## 4. What happens on a broken chain — the exact errors, and the run refuses

A broken chain is a property of the tree, not of the run — and the
runner must not paper over it by picking a head. On any of these,
`_frozen_tree()` **raises**, `main()` does not catch it, the script
exits non-zero, and **no run record is written**:

| Broken chain | Exact error |
|---|---|
| **Multiple heads (a branch):** two or more revisions have no child | `ValueError(f"migration chain is branched: multiple heads {sorted(heads)} — resolve the branch before running")` — the message names both (or all) heads, so the operator can see the branch. |
| **Dangling `down_revision`:** a revision's parent names an id with no file | `ValueError(f"migration {rev} has down_revision {parent} but no such revision file — the chain is broken")` |
| **Cycle:** the walk from the head revisits a revision, or never reaches a `down_revision = None` | `ValueError(f"migration chain has a cycle at {rev} — the chain is broken")` |
| **A file with a `revision` but no `down_revision` line** | Treated as a dangling parent (the file's parent is unknown) — the same `ValueError` shape, naming the file. |

The walk itself is the cycle check: starting at the head, follow
`down_revision` links, marking each revision visited; if a link
points to a revision already visited, it is a cycle; if the walk ends
without reaching a `down_revision = None`, the chain is broken; if
the walk visits fewer revisions than the map holds, some revision is
disconnected from the head (a second chain — which is the branch case
in another form, and fails the same way).

**Why refuse rather than record `migration_head: null`:** the
frozen tree is the run record's identity pin. Recording `null` with a
warning would let a branched or broken chain produce a record that
looks complete but pins a tree whose head is unknown — the M-1 class
of failure (a record that pins nothing, presented as if it pins
something). A run that cannot identify its tree cannot be a valid
benchmark run, so the run does not happen. The operator fixes the
chain (merges the branch, restores the missing parent, breaks the
cycle) and re-runs. This is the same fail-loud discipline as the
manifest builder's "Refusing." — a refused run is visible; a guessed
head is silent.

**What is not a broken chain:** the versions dir does not exist, or
holds no revision files — `migration_head` stays `None`, as today.
An empty tree has no head to be wrong about.

## 5. Verification

The tests live with the benchmark's tests (a new test module next to
the runner, stdlib pytest, no network, no database). Every test
builds a scratch versions dir (a `tmp_path` with hand-written
migration files in the real shape — `revision = "…"`,
`down_revision = "…"` / `None`) and calls the head-resolution
function on it. The function is extracted from `_frozen_tree()` so
it is testable without running a benchmark (the extraction is part
of the implementation: `_migration_head(versions_dir)` returning the
head string or `None`, raising `ValueError` on a broken chain).

### 5.1 The mid-chain high-id test — the old method picks it, the new method does not

A scratch versions dir with a linear chain whose head is `0028` but
whose mid-chain revision is `0030` — the realistic case (an id
assigned out of order, a backported migration):

```
0022 → 0023 → … → 0027 → 0030 → 0028   (head: 0028)
```

i.e. the `0030` file has `down_revision = "0027"` and the `0028`
file has `down_revision = "0030"`. Assert:

- The old method (`max` over the revision ids) returns `"0030"` —
  proving the test actually exercises the bug (if the old method
  returned the right answer, the test would prove nothing).
- The new method returns `"0028"`.

### 5.2 The real-head test — the current head 0028 is still found

Run the new function against the checkout's real versions dir and
assert it returns `"0028"`. On the Mac checkout (where the head is
0028 per §3) that is the assertion; in the VM, the same test runs
against the tree that holds 0027 + 0028 (the p5-proposals build tree)
and asserts `"0028"`, and against the dev-v4 tree and asserts
`"0022"` — the same method, the same correct answer on each tree.
This is the regression test that the fix does not change the answer
on a healthy chain.

### 5.3 The broken-chain tests — each failure refuses, naming the cause

Three scratch dirs, one per failure mode (§4), each asserting the
function raises `ValueError` and that the message names the cause:

- **Branch:** two files with no child (e.g. `0028` with
  `down_revision = "0027"` and `0029` with `down_revision = "0027"`)
  → `ValueError` naming both `0028` and `0029`.
- **Dangling parent:** a file with `down_revision = "0099"` and no
  `0099` file → `ValueError` naming the revision and `0099`.
- **Cycle:** `0027` with `down_revision = "0028"` and `0028` with
  `down_revision = "0027"` → `ValueError` naming the cycle.

Each also asserts that a run record is **not** written (the test
calls the function, not the whole runner, so this is the
`ValueError` itself — the function's contract is that it raises
instead of returning a guessed head).

### 5.4 The prose-line test — the verified crash is gone

A scratch file containing the exact lines that crash the current
scraper — the 0015 docstring line `revision (status flips, new rows,
deleted rows) are kept: new rows` and the 0028 comment line
`down_revision 0027 (Addendum 366 rules the P9 collision: …)` —
alongside a well-formed `revision = "0015"` / `down_revision =
"0014"` pair. Assert the new parser returns the right revision, does
not crash, and does not invent a revision from the prose. This is the
regression test for the verified `IndexError` (§1).

### 5.5 The `git` test — the absolute path is used, and its absence is honest

- With `shutil.which` stubbed to return `"/usr/bin/git"`, assert the
  subprocess argv starts with `"/usr/bin/git"` (the resolved path,
  not the bare `"git"`).
- With `shutil.which` stubbed to return `None`, assert the commit is
  `"uncommitted-tree"` and the migration head is still computed (the
  git failure does not block the head computation — the two are
  independent).

## 6. What does NOT change

- **The run record's shape:** `frozen_tree` still returns
  `{"commit": …, "migration_head": …, "graph_schema": …,
  "engine_fingerprint": …, "extended_fingerprint": …,
  "app_fingerprint": …}`. No field is added, removed, or renamed.
- **The fingerprints:** the `refinement_scope.py` scrape (engine /
  extended / app fingerprint regexes) is unchanged — it is a
  different pin in the same function, and it is not part of this
  finding.
- **The migration files themselves:** no revision is renumbered, no
  `down_revision` is changed, no migration is added or removed. The
  chain is read, not rewritten.
- **The runner's stdlib-only independence:** no Alembic import is
  added (§2.1). The fix is a better scrape plus a chain walk.
- **The empty-tree behaviour:** a missing or empty versions dir
  still yields `migration_head = None` (§4).
- **The `git` invocation:** fixed argv, timeout 10, returncode
  checked, `try/except` around it — unchanged. Only the resolution
  changes (§2.3).

## 7. What this design does NOT do

- No code changes (design only; MacBook verifies before implementation).
- No change to any migration, any `down_revision`, or the chain's
  shape.
- No change to the L-1 fix (redirect policy), the L-2 fix (streaming
  gzip cap), the L-3 fix (CVE-id validation), the L-4 fix (OSV resume
  verification), or the L-5 fix (manifest pins): all separate
  findings, none folded in here.
- No new verifier program — the verification is the tests in §5.
- No Mac touch.

## 8. How MacBook checks this design

1. **The site is named exactly:** `csx_srb_benchmark.py::_frozen_tree()`,
   lines 484–514, in all three byte-identical copies (§1). The test:
   after implementation, the three copies' md5s still match each
   other.
2. **The replacement is the chain, not a sort and not a recorded
   id:** §2.1 names the mechanism (the revision with no child, plus
   a validating walk) and rejects both alternatives with reasons.
   The test: §5.1 — a mid-chain `0030` must not be picked, and §5.2
   — the real head `0028` must still be found.
3. **The broken-chain behaviour is exact and refusing:** §4 names
   the four `ValueError` messages and the rule that no run record is
   written. The test: §5.3 — each broken chain raises, naming the
   cause.
4. **The scrape crash is fixed, not just the max:** §1 verifies the
   `IndexError` live on the dev-v4 tree, and §2.2 fixes it with
   anchored assignment regexes. The test: §5.4 — the prose lines are
   ignored.
5. **The `git` fix changes the resolution, not the invocation:** §2.3
   names `shutil.which` + the absolute path + the honest
   `"uncommitted-tree"` fallback. The test: §5.5 — the argv starts
   with the resolved path, and its absence still yields an honest
   fallback.
