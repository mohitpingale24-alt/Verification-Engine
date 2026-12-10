# Mac 4.0 transfer and listener increment

## Source and environment

The Mac worktree at `/Users/mohit/College/ERI-v4` and private `codex/cloudsentinel-v4` started at `78f723a84b6138e27bfcf87b9e874c270bd33075`. Stable r6 and private `main` were at `b7bc1161c6933312e70fb49121873ea563649b75`. The existing untracked `cloudsentinel-head-check.db` was excluded from development changes.

The tracked 43,069-byte `artifacts/validation/baselines/engine-1.3.1.zip` has SHA-256 `238d70eff42c150df009513ea1aa87d04c377b11ef342f7491341f4fc93ddbb5`. Archive integrity passed. The GitHub Contents API returned the same bytes from private main at the pinned commit. The archive is available to a GitHub identity with repository read access.

macOS application health returned 200 at `127.0.0.1:8021` with cloud access disabled. The running process had the 4.0 worktree as its working directory and opened that worktree's `runtime/cloudsentinel.db`. The development database and stable r6 database are distinct files. The development database passed SQLite quick check and foreign-key checks at revision 0022.

Observed development dependencies were Python 3.12.10, Node 24.18.0, FastAPI 0.143.0, SQLAlchemy 2.0.54, Alembic 1.20.0 and z3-solver 5.1.0.0.

## Initial Mac local service collector

`backend/app/data_collection/mac_listeners.py` reads Mac TCP listeners for an explicit bounded PID set. The fixed local system command uses numeric addresses and ports and never probes listener sockets. The module reuses collection subprocess bounds and cancellation checks. It rejects unselected PIDs and malformed endpoints, limits output to 256 unique socket observations, and distinguishes loopback, wildcard and specific binds. It reports listening metadata. Network reachability requires separate evidence. PID identities are transient and require snapshot-scoped attribution before persistence.

The real integration test opened a disposable loopback listener and observed its exact PID, address and port. A second observation of the running development process confirmed its TCP loopback bind on 8021. The graph and listener test files passed together, 10 tests total.

The new collector and its test are separate from the shared collector registry, graph and formal engine. The Mac work did not change F1–F6 or P4 files. Shared Data Collection registration, Docker topology, identity collection and UI integration require the coordinator's ownership map. The connected chat inventory did not expose a direct MUSE or Sun Burn endpoint at the time of this increment.

GPT 2 independently passed seven parser and bounds tests and found no blocker within this standalone scope. The separate genuine loopback check was included in the Mac run described above.
