# Local release validation — 23 October 2026

The local application is running at http://127.0.0.1:8020 with cloud access
explicitly disabled. Its ten normal data collections remain empty. A private
pre-migration backup is retained under runtime/backups/before-local-release-20261023.
The complete research/production workflow remains 12/18 gates: local engineering
checks cannot substitute for real cloud evidence or a general refinement proof.

## Delivered local improvements

- Assessment timing, operation, observation and outcome choices come from the
  authenticated capability catalog. Invalid metadata blocks submission.
- Contract text, numeric and collection limits come from actual backend schemas.
  Repair-duration constraints are published in JSON Schema. A new incident time
  starts blank and must be explicitly declared. Existing contract times persist.
- Inventories, contracts, assessments, jobs and audit history use 50-row pages.
  Search runs on the server, across the complete collection. Continuations are
  bound to search/status filters; wildcard characters are literal. There is no
  silent collection cutoff. Previous/Next controls disclose the displayed page.
- Background overview refresh loads bounded context rather than every record.
  Full inventory/contract choices are loaded only when an editor opens. Those
  editor lists still occupy memory proportional to the available choices;
  unlimited-sized selector virtualization is not claimed.
- Migration 0005 adds creation-time/ID indexes while preserving records.
- The Linux ARM64 image now uses Debian Trixie: the pinned Z3 5.1.0.0 wheel needs
  glibc 2.38+, which the previous Bookworm base did not supply. The solver version
  and modeled operations are unchanged.
- An offline SQLite owner-password recovery utility preserves the owner and saved
  work, ends existing owner sessions and records an audit event. Stop the service
  and take a backup first. It does not create accounts or bypass filesystem access.

## Verification

| Check | Measured result |
| --- | --- |
| Complete backend suite | 3,960 passed; 11 opt-in PostgreSQL cases skipped in that run |
| Separate PostgreSQL suite | All 11 passed on isolated local PostgreSQL 16 |
| Frontend suite | 39 passed |
| TypeScript and production build | Passed |
| Container build | Passed on Linux ARM64 with pinned solver |
| Container integration | PostgreSQL migration, separate worker, saved combined assessment, independent API certificate replay and search passed |
| Restart persistence | API/worker restart preserved the exact exported assessment hash |
| PostgreSQL backup/restore | Native dump restored into a new isolated database; six retained tables match exactly at revision 0005 |
| Workspace load | 10,000 inventories and 10,000 jobs; all 10,001 inventories including the initial fixture traversed without loss |
| Bounded concurrent load | 60 seconds, four clients, 7,583 requests including 96 contract writes; zero HTTP failures; median 5.84 ms, p95 24.32 ms |
| Numeric authority reference | 4,096/4,096 transition-state agreements across 32 configurations; zero unresolved states |
| Independent composition algorithms | 2,064/2,064 agreements; two weakened-assumption false-win controls retained |
| Normal workspace | Backed up, migrated to 0005, ten collection counts unchanged; served HTML matches the build |

The load experiment uses TestClient and generated isolated SQLite data, not
network latency or production traffic. Its acceptance criteria were zero failures,
complete traversal, and p95 below 500 ms. It is a bounded concurrency measurement,
not an unlimited-capacity or long-duration soak guarantee.

The authority comparison is an exact generated fragment: trust addition, explicit
trust denial, boundary removal, derived-session retention, role denial and key
disable. It is an implementation-to-numeric-transition check, not independent
parsing of arbitrary IAM, full timed-game refinement, or provider conformance.
The graph composition comparison now uses different algorithms: a scan-based
fixed point and a reverse-edge worklist. Both still operate on the same declared
graph, and do not establish that all real provider events were represented.

Browser visual QA remains blocked by disabled local browser use in Work settings.
No screenshot or browser interaction success is claimed.

## Remaining work and boundaries

External evidence is unavailable by user confirmation: AWS account, actual
application restore environment and hosting destination. Live inventory/provider
semantics, real restoration and hosted qualification cannot be completed here.
General policy/trust/boundary/timing refinement and a full closest-work artifact
comparison remain research work beyond the validated finite fragments. Ownership
transfer, fine-grained per-resource roles, and unlimited-sized editor selectors
remain optional product extensions. These are not represented as completed.

## Reproduction

From the project directory:

```sh
.venv/bin/python -m pytest backend/tests -q
(cd frontend && npm run build && node --test tests/*.test.mjs)
.venv/bin/python scripts/validate_authority_mutations.py --output /tmp/authority-mutations.json
.venv/bin/python scripts/validate_composition.py --output /tmp/composition.json
.venv/bin/python scripts/benchmark_workspace.py --seconds 60 --records 10000 --output /tmp/workspace-capacity.json
CSX_CLOUD_ACCESS_ENABLED=false .venv/bin/python scripts/start.py
```

The PostgreSQL tests require CSX_TEST_POSTGRES_URL selecting an explicitly
isolated test database. Never use a real workspace as benchmark input. Generated
container test data was confined to the uniquely named validation Compose stack.
See the retained JSON reports in artifacts/validation for input and source hashes.
