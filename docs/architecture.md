# Application architecture

```mermaid
flowchart LR
    U[React local workbench] --> V[Read-only import preflight]
    V --> A[FastAPI: sessions, contracts, inventory, evidence]
    A --> D[(SQLite or optional local PostgreSQL)]
    W[Durable worker] --> D
    W --> E[Isolated verification process]
    E --> P[Authorization and service-state rules]
    E --> R[Bounded containment and recovery]
    E --> H[Weighted controls and complete rechecking]
    R --> C[Selected-policy certificate]
    C --> I[Independent replay]
    I --> D
    D --> F[Freshness and drift reviews]
    W -. explicit optional opt-in .-> AWS[Restricted read-only AWS metadata]
```

The API is the only browser-facing boundary. Fresh configurations disable all live cloud collection; local import, schema preflight, analysis and evidence review need no cloud account. The schema preflight has no persistence side effects, and saving validates the same model again. The browser submits profile names, selected regions, recovery intent, and analysis bounds; it never receives AWS access keys. Only the worker resolves supported static AWS credentials. Its fixed request policy permits documented-free IAM/STS operations and rejects automatic credential programs, network credential providers and unverified endpoints. EC2, Backup and KMS live reads are skipped with evidence gaps. An optional external ID is encrypted in the queue with the service secret and excluded from API/audit job representations.

Inventory documents are immutable. Contract updates increment a version. Each queued analysis holds its contract body/version, inventory ID, and bounds. The database refuses deleting referenced inventory and contract rows. A report retains the frozen inputs, evidence hashes, scope, findings, plans, and coverage; its export checksum detects accidental modification, not malicious forgery.

Workers claim queued rows by an atomic compare-and-update. Running work renews a lease. Expired work is marked interrupted rather than silently replayed. Solver work runs in a separate process; cancellation and hard deadlines terminate that process. AWS scan cancellation is checked between collection calls, whose SDK timeouts bound waiting. Completed results and job status commit together.

The workspace owner manages collaborators and read-only reviewers, with server-enforced roles, revocation and password management. Organization tenancy, SSO, distributed rate limiting, high availability and production capacity qualification remain separate deployment work. Local bounded load, PostgreSQL/worker durability and backup restoration have retained validation evidence. The current database-backed application is a full development project, not an enterprise-readiness certification.

The [local research program](local-research-program.md) specifies the active free/local scope and keeps real provider/restore evidence separate from finite model results.
