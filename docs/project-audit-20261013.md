# Project audit — 13 October 2026

## Finding

CloudSentinel-X is a persistent application with a substantial bounded analysis
engine. It is not yet a fully validated production security system. The 12/18
workflow count measures completed checklist gates, not 67% of total engineering
work or proof that the research contribution is novel.

Production review covered `backend/app`, `frontend/src`, database-backed list
routes, contract inputs, engine scope and retained verification reports.
A keyword scan is supporting evidence, not a proof that every execution path
is free of embedded assumptions.

## Hardcoding assessment

| Category | Finding | Action |
| --- | --- | --- |
| Fake inventory, users, findings, restore outcomes | No production seed or fixture import found in reviewed paths. Normal SQLite workspace has zero users, inventories, contracts, analyses and jobs. | Preserve empty initial state and use actual imports/allowed collection. |
| Account IDs and AWS regions | No fixed example account or `us-east-1` found in reviewed production sources. Destination suggestions come from the selected inventory. | Treat suggestions as reviewed user inputs. |
| Silent collection cutoffs | Four API lists stopped at 200 rows; activity stopped at 100 by default without continuation. | Fixed with validated collection-scoped keyset pagination and frontend continuation. |
| Solver depth/time/state defaults | Explicit finite resource budgets, not fabricated answers. | Keep disclosed and configurable within validated bounds. Exhaustion stays unknown. |
| Supported operations and resource types | Explicit code-defined AWS semantics and finite action templates. | Do not replace them with arbitrary configuration that invents unsupported semantics. A versioned capability catalog shared by API/UI is still desirable. |
| Duplicated UI/schema limits and operation catalogs | Frontend repeats parts of backend types/defaults; public contract admits 100 backups. | Remaining engineering work: server-derived capabilities, schema parity checks and measured larger admission limits. |
| Policy graph export | Finite display/export caps disclose omitted nodes/edges. | A truncated graph is insufficient for complete independent replay. Add complete paged proof artifacts before claiming proof-carrying execution. |
| Contract assumptions | Timing, destination availability and validation are declarations unless evidence exists. Incident time currently defaults to current time in the editor. | Review these facts; future evidence provenance should distinguish confirmed values and suggestions. |

Pagination orders by immutable creation time and ID, including contracts. Editing
a contract no longer changes its pagination position. Pages are bounded to 500
records; that is a request limit, not a collection cap. Inserts newer than the
current cursor appear on a fresh traversal. Deletions do not shift later pages.
This does not provide an atomic snapshot across pages. The frontend currently
collects pages in memory; large-workspace server filtering and virtualized views
remain scale work. A failed page fails the complete load instead of publishing
an incomplete list as complete.

## Full-project acceptance work

1. Finish shared capability metadata, large-workspace query/search behavior and
   complete evidence export/replay. Test these through the public API, not only
   direct solver calls.
2. Independently check policy/trust/boundary transitions and uncertain delayed
   execution, including attacker control regained during repair.
3. Define and implement a strategy-specific recovery safety condition; compare
   it with the current conservative all-repairable-keys handoff gate. Preserve
   the current safe refusal until a replacement is validated.
4. Add evidence freshness and drift checks plus a complete strategy certificate
   verifier before any execution integration. Provider writes remain outside
   current authorization and cost boundaries.
5. Qualify PostgreSQL migrations, worker recovery/cancellation, concurrent users,
   deployment backup/restore and application-scale performance.
6. Obtain genuine configuration, reviewed application contracts and provider
   conformance/restore evidence when an authorized no-payment route exists.
   Generated inventories are software tests, not cloud validation substitutes.

Current research direction and falsifiable comparisons are in
[research-gap.md](research-gap.md). No new gate is marked complete by this audit.
