# Mac service identity and migration 0026

The frontend failures reproduced in three files because their Python executable was missing in the isolated checkout. Linking the existing Python environment resolved those failures without changing the tests. The suite passed 125 checks, including a dedicated service evidence test. Type checking and the production build passed.

The migration and graph suite passed 217 tests with 5 skips on SQLite and disposable PostgreSQL. After restoring newer P8 files to the test checkout, 169 targeted tests passed with 3 skips. Independent review checked live launchd collection, typed projection, import provenance and deletion.

The inventory retains collector provenance after source removal. Workspace and entity projections require retained relationship evidence. Imported service-shaped IDs remain resources.
