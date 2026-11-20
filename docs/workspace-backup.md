# Local workspace backup and recovery

This operational tool protects CloudSentinel's SQLite application data: accounts,
inventories, contracts, assessments, evidence reviews, monitoring and audit history.
It does not restore AWS resources or validate application recovery contracts.
PostgreSQL backups and hosted deployment qualification remain separate work.

From the project root, choose a new backup directory:

```sh
.venv/bin/python scripts/workspace_backup.py backup \
  --source runtime --destination /path/to/new-backup
```

The SQLite online backup API includes committed WAL changes consistently while
the application is running. The tool checks database integrity and foreign keys,
retains the migration revision and writes a SHA-256 manifest. Backups contain the
database and `session.key`. Directories have owner-only permissions and files
have mode 0600. This is a private, unencrypted backup, not an encrypted vault;
treat it as sensitive account and evidence data. Checksums detect accidental
changes but do not authenticate a backup against someone able to replace its
manifest too.

The source must use the on-disk `session.key`. If a deployment overrides
`CSX_SECRET`, retain that secret separately and restore the same configuration;
the script cannot discover the environment of another running process. It does
not archive external credentials, environment files, uploaded files outside the
database, source code, or arbitrary files in the runtime directory.

Restore only into a new directory:

```sh
.venv/bin/python scripts/workspace_backup.py restore \
  --source /path/to/new-backup --destination /path/to/new-workspace
```

Restore verifies exact manifest members, copied file hashes, migration revision,
integrity and references before publication. Symlink payloads and existing
destinations are refused. Saved evidence and attribution survive; login sessions
are removed, queued/running jobs are cancelled, and monitors are paused. This
prevents replay of saved cloud-collection work or automatic review scheduling
while examining a restored copy. A restore report records the source manifest
hash and operational changes. A disk failure during publication can leave a
partial destination and is reported as failure; the command never overwrites it.

Use the same compatible application version to open the new workspace. Set
`CSX_DATA_DIR` to that directory and `CSX_DATABASE_URL` to its SQLite database;
start on a different local port if the original app is running. Sign in with an
existing account and inspect the saved work before enabling monitors or queuing
new jobs. Existing runtime environment settings, including cloud restrictions,
remain the operator's responsibility. Backups do not recover a forgotten password.

## Validation — 20 October 2026

Six checks cover preserved assessment content, stopped pending work, cleared
sessions, retained secret material, file permissions, committed WAL inclusion,
corruption refusal, no-overwrite behavior, symlink rejection and manifest path
restrictions. A real command-line round trip of the empty normal workspace into
a temporary directory passes integrity checks at migration 0004; the source was
read only and the normal service was not restarted or modified. Test data remains
isolated. [Retained results](../artifacts/validation/workspace-backup-20261020.json).

This is local backup/recovery functionality, not a hosted disaster-recovery SLA,
large-database capacity test, cryptographic authenticity proof, or cloud restore
experiment. The combined deployment gate remains open.
