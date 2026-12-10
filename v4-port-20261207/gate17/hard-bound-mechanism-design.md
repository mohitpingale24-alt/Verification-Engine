# Hard-bound mechanism for the solver call — design only

**Work dir:** `~/workspace/v4-work/p4-extend/gate17-discharge-work/`.
**2026-12-07. Design only — no code, no Mac touch, no module,
pin, or manifest changed.** MacBook verifies before any
implementation.

This designs the alternative the soft-timeout ruling needs on
the table. The O2-P2 measurement showed z3's Optimize timeout
is soft: the solver call usually returns in ~52 ms and
sometimes takes 9-15 s (once 300 s in the instrumented probe)
against a 50 ms deadline. A hard bound needs an external
mechanism. This note names the candidates, their exact
semantics, what each guarantees and costs, and recommends one.

## 0. The fact that makes a hard bound possible

**A true wall-clock bound on the solver call IS possible
without changing the verdict semantics.** The reason is the
shape of the engine: `verify_recoverability` computes the
verdict from the exploration *before* the killing-set pass
(`recoverability.py:611-619`), and `_minimum_cost_killing_set`
only fills the advisory `minimum_block` (with its `method`
recorded). The killing set never determines the verdict. So
killing the solver call — or skipping it — can only change
`minimum_block` (from a proven optimum to an estimate, or to
`None`), never the verdict. A hard bound on the call cannot
produce a false holds or a false violation. That is the finding
this design rests on; without it, no hard bound would be safe.

The corollary: the bound's cost is paid in `minimum_block`
quality, not in verdict correctness. Every mechanism below is
judged on that trade.

## 1. The engine's shape (what the mechanism must fit)

- `verify_recoverability` is **synchronous** (plain `def`,
  `time.monotonic()`, no asyncio). `_minimum_cost_killing_set`
  is called synchronously inside it, after the verdict.
- The solver call's deadline is the shared `model.deadline`
  (started + `timeout_seconds`, clamped 0.01-300 s). The
  remaining time at the call is often small (tens of ms) because
  the exploration has already consumed most of the budget.
- **Call sites and their existing bounds:**

  | Caller | Runs where | Hard bound today? |
  |---|---|---|
  | Worker `_analyze` → `_analysis_entry` (kinds recoverability / analysis / hardening) | Spawned child process (`multiprocessing.get_context("spawn")`, daemon, Pipe for the result); parent polls with deadline `timeout_seconds + 5`, returns `unknown` ("Worker time limit; no completed verification") and kills the child (terminate → join 2 s → kill → join 1 s) | **Yes, at the job level** — the whole verification (including the solver call) is capped at `timeout_seconds + 5` + kill latency |
  | Worker `run_policy_synthesis` (P5) → `verify_recoverability` | In-process, in the worker parent | **No** — a solver overrun blocks the worker |
  | Worker `run_p8_requalification` → `execute_rerun` → `verify_recoverability` | In-process, in the worker parent | **No** — a solver overrun blocks the worker |
  | Validation scripts, P9 lab | Same-process, no watchdog | **No** |

  So the system already has a hard bound at the job level for
  the main paths — the gap is (a) the solver call *itself*
  (it can overrun its own deadline by seconds, up to the
  job-level kill), and (b) the two worker paths that run
  `verify_recoverability` in-process with no bound at all.

## 2. Candidate mechanisms

### Mechanism 1 — Per-call subprocess with a wall-clock kill

**Exact semantics.** The parent (the `verify_recoverability`
caller) sends `(family, atom_costs, candidates, timeout_ms)`
to a spawned child process (`multiprocessing` "spawn", daemon,
Pipe for the result — the same pattern `_analyze` already
uses). The child builds the z3 model, sets the z3 timeout,
calls `check()`, and sends back `(set, method)` — or nothing,
if it is killed. The parent waits until
`deadline + grace` (grace ~100 ms, to cover IPC and kill
latency). If the child has not returned by then, the parent
kills it (SIGTERM, then SIGKILL if still alive after 1 s),
reaps it, and returns the fallback with method
`"bounded_enumeration"`.

**Guarantee.** A true wall-clock bound on the solver call:
`deadline + grace + kill latency`. The child cannot ignore
SIGKILL. The bound is enforced by the parent, not by z3.

**Cost.** Process-spawn overhead **per call** — a fresh Python
interpreter + imports (~0.5-2 s), which dwarfs a 50 ms
deadline. That makes it wasteful when the solver would have
finished in ~52 ms (the common case): every call pays seconds
to bound a call that usually takes milliseconds. IPC pickling
of the family/candidates is cheap (sets of strings). The child
needs its own z3 context (the existing `_analysis_entry`
docstring already states "Each solver job gets its own process
and Z3 context", so this is established practice, not a new
idea). The parent must reap the child (no zombies); a daemon
child dies if the parent dies.

**Verdict honesty.** The kill can only affect `minimum_block`
(advisory). The verdict is computed before the call, so it is
untouched. `minimum_block` becomes the fallback — a valid
hitting set, labelled `"bounded_enumeration"`, never a claimed
optimum. No false holds/violation possible.

**Interaction with the existing guard.** The z3 timeout stays
as the first line (it usually trips at ~52 ms, so the child
usually returns promptly and the parent never has to kill).
The subprocess kill is the second line, for when z3 ignores
its timeout. The fallback is the same one the guard returns —
the kill is just another way to reach it.

### Mechanism 2 — Persistent solver worker pool

**Exact semantics.** As Mechanism 1, but the child is a
long-lived pool worker (one per worker process, or a small
pool) that lives across calls. Each solver call is sent to a
pool worker via a Pipe/queue; the parent waits until
`deadline + grace`; on timeout it kills and respawns that
worker (a fresh z3 context on respawn) and returns the
fallback.

**Guarantee.** The same true wall-clock bound as Mechanism 1.

**Cost.** The spawn cost is amortized (paid once at pool
start, and once per kill+respawn) instead of per call — so the
common case (solver finishes in ~52 ms) costs only IPC, not a
spawn. The price is a persistent process and IPC plumbing to
manage: pool startup/shutdown, health checks, respawn on kill,
and a failure mode if the pool itself dies. More machinery
than Mechanism 1, and the most new code of any candidate.

**Verdict honesty.** Identical to Mechanism 1: only
`minimum_block` is affected, never the verdict.

**Interaction with the existing guard.** Identical to
Mechanism 1.

### Mechanism 3 — Watchdog thread + shared flag (rejected: not a hard bound)

**Exact semantics.** A watchdog thread sets a flag (or an
event) when the deadline passes; the solver call is supposed
to notice it and return the fallback.

**Why it is not a bound.** A thread cannot kill another thread
in Python, and a flag cannot interrupt a C call. z3's `check()`
is a long C call that does not check Python flags — the flag
would only be read *after* `check()` returns, which is exactly
the call that overruns. The watchdog can record that the
deadline passed (for logging), but it cannot stop the call.
**Verdict: rejected.** It gives the appearance of a bound with
none of the guarantee.

### Mechanism 4 — Signal-based interrupt (SIGALRM / setitimer) (rejected: not a reliable bound)

**Exact semantics.** Set a SIGALRM for the deadline; the
handler raises an exception in the main thread, which the
solver call catches and turns into the fallback.

**Why it is not a reliable bound.** Signals are only handled
between Python bytecodes, and only on the main thread, on
Unix. A long C call (`check()`) does not return to the
bytecode loop, so the handler does not run until the C call
returns — the same overrun, just with a signal pending. z3
does not reliably release the GIL during `check()`, so the
handler may not run at all until the call finishes. Worse,
the worker runs `verify_recoverability` in a child process
for some paths (where the main thread *is* the analysis
thread) and in the parent for others (where the main thread
is the job loop — a SIGALRM there would interrupt the wrong
thing). Fragile, platform-dependent, and unreliable.
**Verdict: rejected.**

### Mechanism 5 — Bounded-enumeration-only mode (skip the solver when a hard bound is required)

**Exact semantics.** The caller passes a flag (e.g.
`hard_bound=True`) to `_minimum_cost_killing_set`. When it is
set, the function returns the fallback immediately — no model
built, no solver invoked. `minimum_block.method` is
`"bounded_enumeration"` (honest: it *is* the bounded
enumeration). The fallback computation (minimum candidate by
cost/len/sorted) is O(candidates) and deadline-checked, so it
is bounded by construction.

**Guarantee.** A true wall-clock bound on the call — by
construction, because there is no solver call to overrun. The
call returns within the deadline (the fallback computation is
milliseconds).

**Cost.** The proven optimum is never returned in this mode —
`minimum_block` is always an estimate (in the measured
instance, cost 227 vs optimal 97). The verdict is unaffected
(advisory only). This is the simplest, cheapest mechanism, and
it is already half-built: the fallback exists, is correct, and
is honestly labelled. The only change is a flag that skips the
solver. The z3 timeout becomes dead code in this mode (it
stays as the guard for the soft mode).

**Verdict honesty.** Only `minimum_block` is affected, never
the verdict. The estimate is honestly labelled. No false
holds/violation possible.

**Interaction with the existing guard.** The guard is bypassed
in this mode; the fallback is the same one the guard returns.
No new process, no IPC, no kill.

### Mechanism 6 — Extend the existing job-level bound to the uncovered paths

**Exact semantics.** Route the two in-process paths —
`run_policy_synthesis` and `run_p8_requalification` — through
`_analyze` (or an equivalent spawned-child + watchdog
wrapper), so they get the same hard job-level bound the
recoverability/analysis/hardening jobs already have: the whole
verification runs in a spawned child; the parent polls with
deadline `timeout_seconds + 5`; on expiry it returns the
`unknown` result and kills the child.

**Guarantee.** A true wall-clock bound on the **whole
verification** (including the solver call), at the job level:
`timeout_seconds + 5` + kill latency. The system never hangs.

**Cost.** The same spawn + IPC cost `_analyze` already pays
for the main paths — extending it to two more job kinds is
incremental, not new machinery. But the bound is coarse: the
5-second grace means the bound is `timeout_seconds + 5`, not
`timeout_seconds`, and the kill discards the *whole*
verification, not just the solver call.

**Verdict honesty — the important distinction.** Unlike
Mechanisms 1/2/5, this kill **does** change the verdict: when
it fires, the parent returns `unknown` for the whole
verification, discarding whatever the child had computed. That
is honest (`unknown` means "the check did not complete", which
is true) and it can never produce a false holds/violation —
but it is lossy: a slow solver call can turn a would-be
holds/violation into `unknown`. So Mechanism 6 bounds the
job, not the solver call, and it answers "the system never
hangs" but not "the solver call returns within its deadline".
For O2-P2 (which is about the solver call), Mechanism 6 alone
is insufficient — it must be combined with a call-level
mechanism (1, 2, or 5) if the solver call itself needs a
bound.

## 3. Comparison

| Mechanism | True bound on the solver call? | Verdict when it fires | Cost |
|---|---|---|---|
| 1. Per-call subprocess + kill | Yes (deadline + grace + kill latency) | Unchanged (only `minimum_block` → fallback) | Spawn per call (~0.5-2 s) — dwarfs a 50 ms deadline |
| 2. Persistent solver pool | Yes (same) | Unchanged (only `minimum_block` → fallback) | Pool to manage (startup, respawn, health); no per-call spawn |
| 3. Watchdog thread + flag | **No** (cannot interrupt a C call) | — | None, and no guarantee — rejected |
| 4. SIGALRM | **No** (unreliable; wrong thread on some paths) | — | Fragile, platform-dependent — rejected |
| 5. Skip the solver (fallback only) | Yes (by construction — no solver call) | Unchanged (only `minimum_block` → estimate, always) | Proven optimum never returned in this mode |
| 6. Extend the job-level bound | No on the call; **yes on the whole job** (`timeout_seconds + 5`) | **Whole verification → `unknown`** (honest but lossy) | Reuses `_analyze`; incremental |

## 4. Recommendation

**Recommend Mechanisms 5 + 6 together.**

- **Mechanism 5** bounds the solver call itself, with zero
  new machinery: when a hard bound on the call is required,
  skip the solver and use the fallback that already exists and
  is already correct. It directly answers O2-P2's question
  ("does the solver call return within its deadline?") — yes,
  because there is no solver call in that mode. It costs the
  proven optimum, but the optimum is advisory-only (a tighter
  estimate for the report, not a correctness requirement), and
  the estimate is honestly labelled. This is the cheapest true
  bound, and the only one that bounds the call without a new
  process.
- **Mechanism 6** closes the real gap in the system: policy
  synthesis and requalification currently run
  `verify_recoverability` in-process with *no* hard bound at
  all. Routing them through the existing `_analyze` pattern
  reuses proven machinery (already in production for the main
  job kinds) and gives the whole verification a hard bound.
  It does not bound the solver call itself, but it bounds the
  job — which is what the system actually needs in order to
  never hang.

Together they give a true wall-clock bound at both levels —
the call (Mechanism 5) and the job (Mechanism 6) — with no new
process machinery beyond what already exists.

**The alternative, if the proven optimum is worth the
machinery:** Mechanism 2 (persistent solver pool). It is the
only candidate that gives a true bound on the call *and*
preserves the proven optimum when the solver finishes in time.
Choose it over Mechanism 5 only if Mohit/MacBook judge the
optimum (a tighter `minimum_block`) worth a persistent pool
process to manage. Mechanism 1 is the same idea without the
pool and is not recommended — the per-call spawn cost dwarfs
the deadline it is meant to enforce.

**What the recommendation does not do:** it does not make the
z3 timeout itself hard (nothing can — the timeout is a hint
z3 may ignore, as the measurement showed). It replaces reliance
on the timeout with mechanisms outside the solver. The z3
timeout stays as the first line (it usually trips at ~52 ms),
and Mechanisms 5 + 6 are the lines behind it.

## 5. What this design does not decide

- Whether a hard bound is required at all. That is the
  soft-timeout ruling (O2-P2 / R1): if Mohit/MacBook rule the
  soft timeout sufficient — because the job-level bound caps
  the total — then no mechanism here is built, and Mechanism 6
  is still worth doing on its own (it closes the unbounded
  paths). If they rule a hard bound required, Mechanisms 5 + 6
  are the work.
- The exact flag, grace, and kill-latency values (design
  decisions for the implementation, to be set when MacBook
  verifies it).
- Gate 17 stays open: the O2 standard ruling, the R3 ruling,
  the soft-timeout ruling, the P9 lab runs, and D8 remain.

## Deliverables (in this dir)

- `hard-bound-mechanism-design.md` — this note (design only).
