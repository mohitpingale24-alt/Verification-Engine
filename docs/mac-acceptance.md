# CloudSentinel-X Mac operation

CloudSentinel-X collects infrastructure and software evidence, models recoverability, and validates supported recovery scenarios against disposable workloads. The local stack uses FastAPI, SQLAlchemy, Alembic, SQLite or PostgreSQL, Z3, React and TypeScript. Syft inventories software and Grype or OSV supplies vulnerability evidence.

```mermaid
flowchart LR
  UI[React dashboard] --> API[Authenticated FastAPI]
  API --> DB[(Workspace database)]
  DB --> W[Durable worker]
  W --> C[Collection adapters]
  W --> A[Bounded recoverability analysis]
  API --> R[Approved recovery execution]
  C --> DB
  A --> DB
  R --> E[Restore and independent validation]
  E --> DB
```

## Start

Use Python 3.12 and Node.js 24.

```sh
python3.12 -m venv .venv
.venv/bin/python -m pip install -r requirements.lock
npm --prefix frontend ci
npm --prefix frontend run build
CSX_CLOUD_ACCESS_ENABLED=false .venv/bin/python scripts/start.py
```

Open `http://127.0.0.1:8020`. The local launcher serves the compiled dashboard and runs the durable worker. Set `CSX_LOCAL_POSTGRES_LAB=true` before launch and put PostgreSQL server and client tools on PATH to enable the local PostgreSQL lab. Docker-backed recovery selection requires a running local Docker engine. Import demo inventories into a separate workspace and use names that identify them as controls.

## Pages

| Page | Operation |
| --- | --- |
| Overview | Follow recorded counts and recent assessments. |
| Data Sources | Approve roots or destinations, add a source, test connectivity, schedule collection and inspect runs or drift. |
| Inventory | Import or open an inventory and inspect its resources, principals, relationships and coverage gaps. |
| Digital Twin | Select an inventory and inspect its graph and evidence relationships. |
| Software Releases | Inspect release digests, rebuild evidence and approval status. |
| Dependencies | Trace dependency and recovery impact from recorded relationships. |
| Vulnerabilities | Filter findings and review scanner evidence or create investigations. |
| Incidents | Attach recorded evidence, record decisions and update investigation status. |
| Recovery Contracts | Record workload, backup, authority, destination, time and validation requirements. |
| Assessments | Run bounded recoverability checks and inspect plans, witnesses, controls and evidence. |
| Containment | Inspect the modeled effect of containment controls. |
| Resilience Lab | Run isolated database scenarios and download or replay their evidence. |
| Recovery Selection | Record an alternative, approve it, evaluate execution and restore within the approved binding. |
| Hardening | Compare evaluated controls and their effect on recoverability. |
| Monitoring | Inspect retained evidence monitors and reassessment activity. |
| Evidence | Review and export assessments and recorded evidence. |
| Audit Logs | Filter recorded actions and inspect their evidence. |
| Settings | Manage permitted workspace and account settings. |

## Evidence and limits

Recoverability verdicts depend on the saved inventory, recovery contract and configured search bounds. Plan requirements are conjunctive within each plan and alternative plans are disjunctive. Inspect the recorded coverage and witness before interpreting a result. The lab records actual local restoration and data validation. Cloud recovery requires separate provider-side verification. PostgreSQL archive fallback is unsupported.

The worker scans only approved targets and checks PostgreSQL destinations against the configured allowlist. Scan freshness and current release approval are separate gates. A new runtime digest or a report with blocking findings requires reevaluation before trusted execution. See the [role matrix](../acceptance/ROLE_PERMISSION_MATRIX.md), [implementation status](implementation-status.md) and [verification guide](verification.md).

Run `sqlite3 runtime/cloudsentinel.db 'PRAGMA integrity_check; PRAGMA foreign_key_check;'` when investigating the default database. A refused PostgreSQL connection requires a valid credential and matching approved host, port and database. Check collection and worker audit events for denied or interrupted requests.

Preserve a SQLite workspace with `.venv/bin/python scripts/workspace_backup.py backup --source runtime --destination /absolute/private/backup`. Restore with the same command and `restore` in place of `backup`, using a new destination directory and the backup as source. Keep the session encryption material private. PostgreSQL installations use the server's native backup tooling and `.venv/bin/python -m alembic upgrade head` for migrations.
