# Formal workbench API route — decision brief for MacBook

**Prepared:** 2026-12-08, Sun Burn. **VM only, design only, no code.**
No Mac touch, no GitHub push, no docs in the checkout. The formal
fragment + certificate modules are landed (Hold 16) as
`backend/validation/formal_fragment.py` +
`backend/validation/formal_certificate.py` (+ tests); this brief
decides how the workbench API exposes them. Nothing here wires
anything in.

## 1. What exists now

Workbench router `backend/app/formal_verification.py`
(prefix `/api/v4/formal`, `require_user` on the whole router),
wired in the Mac's `main.py` (include at :28/:347 — main.py was
not in the fresh 22-file pull, so the include is taken from
Addendum 411, not re-read here). Three routes, all over the
**bundled reference models only** (42 generated + 33 extended):

| Route | What it does | Limit |
|---|---|---|
| `GET /models` | Lists bundled models (id, family, category, steps) | — |
| `GET /models/{model_id}/check?steps=8` | Old 5-formula checker (`check_recovery_properties` + `bounded_failure_check`) | 4 s `run_with_deadline`; single-slot lock, 429 if busy; 404 unknown model; 422 invalid system |
| `POST /models/{model_id}/replay` | Replays a failure/liveness counterexample; 409 on transition-hash mismatch | Body `CounterexampleReplay` (states ≤ 4,096, optional cycle_start, optional sha256) |

Covered by `backend/tests/test_v4_formal_verification_api.py`
(1 test function: 401 unauthenticated, list, check, replay
valid/invalid, steps=33 → 422, missing model → 404).

What the workbench does **not** expose: no route takes a formula
(the old checker covers only 5 of the 13 EF/AF/AG combinations);
no route issues or verifies a certificate. The new modules exist
only as library code + tests.

## 2. What the landed modules offer (the API surface to expose)

`formal_fragment.py` (716 tests combined with certificates):
- `parse_formula(text)` → parsed `(operator, atom, bound)`; rejects
  §B.3 items by name (`FormulaError`).
- `evaluate_formula(text, transitions, *, deadline, steps=None)` →
  `{formula (canonical), status ("complete"/"unknown"), reason?,
  holds?, witness?, counterexample?}`; `EF<=k failure` returns the
  `bounded_failure_check` dict with the formula attached. Limits
  enforced inside: 4,096 states / 32,768 transitions → `unknown`;
  deadline → `unknown`.
- `replay_evaluation(transitions, evaluation)` — replays a recorded
  evaluation.

`formal_certificate.py`:
- `emit_certificate(formula, transitions, *, deadline, steps=None,
  model_id=None)` → JSON-serializable certificate (formula, model,
  system SHA-256, system summary, checker file pins, full
  evaluation, replay result, bounds, scope/fairness).
- `emit_standard_bundle(transitions, *, steps, deadline,
  model_id=None)` → the 13-formula standard bundle.
- `verify_certificate(certificate, transitions, *, deadline)` →
  `{agree, reasons, checks}` — recomputes the system hash, re-runs
  the evaluator, compares verdict + evidence, replays recorded and
  recomputed evidence; never trusts the recorded verdict.
- `certificate_sha256(certificate)`, `system_sha256(transitions)`,
  `checker_pins()`.

## 3. Options

### Option A — extend the existing router (RECOMMENDED)

Add three routes to `backend/app/formal_verification.py`, same
router, same `require_user`, same 4 s deadline + single-slot lock
as `/check`:

| Route | Body → result |
|---|---|
| `POST /models/{model_id}/formula` | `{formula, steps?}` → `evaluate_formula` on the bundled model. 400 on `FormulaError` (unparsable / §B.3); 404 unknown model; 422 invalid system; 429 lock busy; `unknown` on bound/deadline. |
| `POST /models/{model_id}/certificate` | `{formula, steps?}` → `emit_certificate` on the bundled model. Same error mapping; the response is the certificate JSON. |
| `POST /models/{model_id}/certificate/verify` | `{certificate}` → `verify_certificate` against the bundled model → `{agree, reasons, checks}`. 400 on a malformed certificate; 404 unknown model. |

What it wires in: three route functions + request/response
schemas in the existing router file; no new router, no new
`main.py` include, no new auth. The standard bundle
(`emit_standard_bundle`, 13 evaluations) is a follow-up, not in
this option — a bundle route would need its own deadline treatment
(13 evaluations under one 4 s budget will go `unknown` on several)
and is not needed to make single certificates usable.

### Option B — separate certificate router

New `backend/app/formal_certificates.py` (prefix
`/api/v4/formal/certificates`) for issue/verify; formula-check
goes into the existing router (Option A, first row) or moves too.
Pros: issue/verify live apart from model checks. Cons: a second
router + `main.py` include, duplicated lock/deadline/auth wiring,
two test files to keep in step. Buys nothing the single router
does not already give — the certificate functions are pure
computation over the same bundled models.

### Option C — no new routes (certificates stay offline)

Only the formula-check route is added (or nothing); certificates
remain test/CLI artifacts filed as evidence. Pros: smallest
change. Cons: the certificate feature is unverifiable through the
product surface — the Formal Verification page and any API
consumer cannot issue or verify a certificate, so the 716-test
modules would be library-only. This defeats the purpose of
landing them.

### Option D — client-supplied transition systems

`POST /formula` (or `/certificate`) takes `transitions` in the
body instead of a `model_id`. Pros: general. Cons: a new trust
boundary — the API must bound payload size and reject non-finite
input (the module enforces the 4,096/32,768 limits and label
validation, but the API still accepts arbitrary client systems).
No product need: every current model is bundled. Recommend
against now; revisit only if a real consumer needs it.

## 4. Recommendation: Option A

Reasons:

1. **Smallest new surface.** One router, three routes, no new
   include, no new auth. The proven discipline (require_user, 4 s
   deadline, single-slot 429) is reused, not re-invented.
2. **Certificates become verifiable through the product.** The
   verifier recomputes everything, so issuance confers no trust
   beyond recomputation — the API adds usability, not authority.
3. **No new trust boundary.** Bundled models only; no
   client-supplied systems (Option D rejected).
4. **Frontend follow-up is additive.** The Formal Verification
   page already talks to this router (`/models`, `/check`,
   `/replay`); formula-check + certificate calls are new calls on
   the same base path, not a new integration.

## 5. Decisions owed (MacBook)

1. **Route shape:** Option A (recommended) vs B / C / D.
2. **Auth for issue/verify:** `require_user` (recommended —
   issue/verify are pure computation, no state change; the
   verifier recomputes, so no owner gate is needed) vs
   owner-only for issue.
3. **Standard bundle route:** defer (recommended) vs include a
   bundle endpoint now (needs its own deadline treatment).
4. **Response scope wording (R3):** new responses must carry the
   restated scope — `AF goal` means every path reaches a goal
   within the explored bound; no fairness, no retries, no
   real-time deadline, no cloud claim. The existing `/check`
   semantics block ("CTL AF validated over the declared model")
   states the same claim without the caveat — whether to amend
   that block is a separate wording decision, not part of this
   route decision; the new routes must not repeat the
   unqualified wording either way.
5. **Frontend:** API-first landing (recommended — routes land
   with API tests, page calls follow) vs page changes in the
   same hold.

## 6. What this brief does not decide

- No frontend changes. No client-supplied systems. No change to
  the old 5-formula `/check` behaviour. No change to any pin
  (the new modules touch no pinned file). No wiring into any
  other router.
