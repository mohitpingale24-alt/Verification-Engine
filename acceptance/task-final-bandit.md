# Final acceptance — Bandit review (ITEM 2)

**Scope (verified tree):** isolated copy `taskfinal-int-scratch/` of
`integrated/` (migration head 0022), production source
`backend/app` recursive — 59 files scanned (53 shared with `dev/` plus
the five gaps modules `gaps_exports.py`, `gaps_notify.py`,
`gaps_recovery.py`, `gaps_retry.py`, `gaps_search.py`).
Fixes land in `dev/` (head 0019 at report time); the frozen candidate
`qual-final4/` was never touched, and nothing was written to the Mac.

**Tool:** Bandit 1.9.4. The brief's "available in `dev/.venv`" does not
hold on this VM — `dev/.venv` is the 126-byte python shim only — so
1.9.4 was installed from PyPI into the user site
(`~/.local/bin/bandit`, run with
`PYTHONPATH=/home/hatch/.local/lib/python3.12/site-packages`) and the
version matches the brief exactly.

**Config:** default. No `.bandit`, no `[tool.bandit]` in `pyproject.toml`,
no `setup.cfg` exists in the tree.

**Commands:**
```
PYTHONPATH=/home/hatch/.local/lib/python3.12/site-packages ~/.local/bin/bandit \
  -r backend/app -f json -o <evidence>/logs/bandit-integrated-backend-app.json
```
(run from the isolated integrated/ copy; exit 1 = findings present, as expected.)

## Counts reproduced

The brief's counts reproduce exactly on the merged candidate:
**0 HIGH / 16 MEDIUM / 40 LOW, 56 findings.** By test: B603 x20, B404 x8,
B310 x8, B608 x7, B607 x7, B107 x2, B110 x2, B105 x1, B104 x1.
Confidence: HIGH 45, MEDIUM 6, LOW 5. The same 56 sites are found on
`dev/backend/app` (head 0019) — the finding set is identical modulo line
numbers (B107 x2 and B608 x1 sit 6–11 lines lower in integrated/); the
five gaps modules contribute **zero** findings.

## Method

Every finding below was read at its file:line plus enough surrounding code
to judge data flow (where each argument/identifier/URL comes from, whether
it is user-controlled, validated, or a constant). Prior step-11
dispositions were re-verified fresh in the current tree, not copied: the
draft was produced by an independent read-only review of all 56 findings
and every row below was spot-checked by the parent agent against the code
(mechanical completeness check: the 56 JSON findings match the 56 draft
rows exactly on test + file + line; the load-bearing claims — the
`shlex.quote` shell use, the OSV constant host, the revocation sentinel,
the `_DOCKER_COMMANDS` allowlist, the release-version regex, the worker
passing the real secret — were each re-read in the source).

## Summary of verdicts

| Verdict | Count | Findings |
|---|---|---|
| FIXED by this task (G2) | **1** | B104 #53 (reference-app bind) — see below |
| FALSE POSITIVE | 54 | B404 x8, B603 x20, B310 x8, B608 x7, B607 x7, B107 x2, B110 #34, B105 #1 |
| ACCEPTED LIMITATION | 1 | B110 #43 (cleanup swallow) |
| GENUINE (unfixed) | **0** | — |

No finding is suppressed: no `# nosec` was added anywhere and no blanket
exclude exists. The one fixed finding (B104) was fixed by changing the
code, not by silencing the check — the re-run below proves it.

### The one fix — B104 (ITEM 11, G2)

The reference app bound `0.0.0.0` unconditionally. The fix (ITEM 11 G2,
in `dev/`): `app.py` reads a `BIND_HOST` env var (default `"127.0.0.1"`)
and binds `(BIND_HOST, APP_PORT)`; the Docker backend passes
`BIND_HOST=0.0.0.0` (it needs the container-network bind); the local
backend leaves the default (loopback). Verified live standalone: default
bind is `127.0.0.1:18931`; with `BIND_HOST=0.0.0.0` it binds `0.0.0.0`.
Bandit re-run on the isolated integrated/ copy with the fix in:
**55 findings, 15 MEDIUM / 40 LOW — B104 gone, every other count
identical** (log `bandit-integrated-after-fix.json`). After the fix was
ported to `dev/`, Bandit re-run on `dev/` gives the same **55 findings,
15 MEDIUM / 40 LOW, B104 gone** (log `bandit-dev-after-port.json`).

## Dispositions (one row per finding, integrated/ line numbers)

| # | Test | Location | Sev/Conf | Code | Verdict | Reason |
|---|---|---|---|---|---|---|
| 1 | B105 | backend/app/auth.py:19 | LOW/MEDIUM | 18 COOKIE = "csx_session"<br>19 REVOKED_PASSWORD = "!access-revoked"<br>20 _attempts = defaultdict(deque) | FALSE POSITIVE | Sentinel value, not a credential. Stored in `password_hash` to mark a revoked account (`main.py:459`). `password_matches()` splits the stored value on `$`; the sentinel has no `$`, so it raises `ValueError` → `False` (auth.py:33-41). Login additionally rejects the sentinel explicitly (auth.py:98). It can never authenticate. |
| 2 | B404 | backend/app/data_collection/adapters.py:10 | LOW/HIGH | 9 import sqlite3<br>10 import subprocess<br>11 import time | FALSE POSITIVE | Import audit only. Every call site in this module is reviewed separately (row 3 and the psql/docker/git callers): all use argv lists, `shell=False`, binaries via `shutil.which`, and the psql path scrubs `PG*` from the parent env. The import itself is not a flaw. |
| 3 | B603 | backend/app/data_collection/adapters.py:88 | LOW/HIGH | 87     try:<br>88         process = subprocess.Popen(command, stdout=subprocess.PIPE,<br>89                                    stderr=subprocess.PIPE,<br>90                                    env={**os.environ, **env} if env is not None else None)<br>91     except OSError as exc: | FALSE POSITIVE | `_run` takes a list and never uses a shell. All callers pass fixed argv templates: `git -C <root> …` (root is the `-C` value, from an approved collection root, not a flag position), `psql -At … -c <constant SQL>` (binary via `shutil.which`, DSN never in argv — credentials via child env, N6 comment), `docker ps/images` (binary via `shutil.which`). Output is capped at 1 MiB with a hard deadline. No user-controlled element can become a flag or a shell metacharacter. |
| 4 | B608 | backend/app/data_collection/adapters.py:726 | MEDIUM/MEDIUM | 725         tables = db.execute(<br>726             "SELECT name, sql FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%' "<br>727             f"ORDER BY name LIMIT {MAX_SQLITE_TABLES + 1}").fetchall()<br>728         page_count = db.execute("PRAGMA page_count").fetchone()[0] | FALSE POSITIVE | Interpolated value is the int constant `MAX_SQLITE_TABLES = 1000` (limits.py:76). No user input reaches the query. |
| 5 | B608 | backend/app/data_collection/adapters.py:752 | MEDIUM/MEDIUM | 751                 columns = [row[1] for row in db.execute(f"PRAGMA table_info({_quote_ident(name)})")]<br>752                 row_count = db.execute(f"SELECT COUNT(*) FROM {_quote_ident(name)}").fetchone()[0]<br>753             finally: | FALSE POSITIVE | `name` comes from `sqlite_master` of the inspected DB itself, and `_quote_ident` (line 769-770) is correct SQLite identifier quoting: `'"' + name.replace('"', '""') + '"'`. A hostile table name cannot break out of the quoted identifier. The DB is opened read-only via `guarded_sqlite_uri` (`?mode=ro`). |
| 6 | B608 | backend/app/data_collection/adapters.py:793 | MEDIUM/LOW | 792         ("SELECT current_database()", ()),<br>793         ("SELECT table_schema, table_name FROM information_schema.tables WHERE table_schema NOT IN ('pg_catalog', 'information_schema') AND table_type = 'BASE TABLE' ORDER BY 1, 2 "<br>794          f"LIMIT {MAX_POSTGRES_TABLES + 1}", ()),<br>795         ("SELECT relname, reltuples::bigint FROM pg_class WHERE relkind = 'r' AND relnamespace NOT IN (SELECT oid FROM pg_namespace WHERE nspname IN ('pg_catalog', 'information_schema')) ORDER BY 1 " | FALSE POSITIVE | Int constant `MAX_POSTGRES_TABLES = 5000` (limits.py:77). Fixed query text otherwise. |
| 7 | B608 | backend/app/data_collection/adapters.py:795 | MEDIUM/LOW | 794          f"LIMIT {MAX_POSTGRES_TABLES + 1}", ()),<br>795         ("SELECT relname, reltuples::bigint FROM pg_class WHERE relkind = 'r' AND relnamespace NOT IN (SELECT oid FROM pg_namespace WHERE nspname IN ('pg_catalog', 'information_schema')) ORDER BY 1 "<br>796          f"LIMIT {MAX_POSTGRES_TABLES + 1}", ()),<br>797         ("SELECT rolname, rolcanlogin, rolsuper FROM pg_roles ORDER BY 1 " | FALSE POSITIVE | Same as row 6. |
| 8 | B608 | backend/app/data_collection/adapters.py:797 | MEDIUM/LOW | 796          f"LIMIT {MAX_POSTGRES_TABLES + 1}", ()),<br>797         ("SELECT rolname, rolcanlogin, rolsuper FROM pg_roles ORDER BY 1 "<br>798          f"LIMIT {MAX_POSTGRES_ROLES + 1}", ()),<br>799     ], allowlist=allowlist) | FALSE POSITIVE | Int constant `MAX_POSTGRES_ROLES = 5000` (limits.py:78). Fixed query text otherwise. |
| 9 | B404 | backend/app/data_collection/sbom.py:15 | LOW/HIGH | 14 import shutil<br>15 import subprocess<br>16 import time | FALSE POSITIVE | Import audit only; call sites reviewed separately (rows 10, 14). |
| 10 | B603 | backend/app/data_collection/sbom.py:367 | LOW/HIGH | 366         try:<br>367             completed = subprocess.run([binary, "--version"], capture_output=True, text=True, timeout=15)<br>368             version = (completed.stdout or completed.stderr or "").strip().splitlines() | FALSE POSITIVE | `binary` comes from `shutil.which(tool)` over the fixed tuple `("grype", "trivy", "pip-audit", "syft")`; argv is the fixed `["--version"]`. No user input. |
| 11 | B310 | backend/app/data_collection/sbom.py:452 | MEDIUM/HIGH | 451     try:<br>452         with urllib.request.urlopen(request, timeout=15) as handle:<br>453             raw = handle.read(MAX_SCAN_OUTPUT_BYTES + 1) | FALSE POSITIVE | URL is the constant `OSV_VULN_URL = "https://api.osv.dev/v1/vulns/{vuln_id}"` (line 23); the host is fixed at `api.osv.dev` — no SSRF to an arbitrary host is possible. `vuln_id` comes from OSV's own querybatch response, and the fetched record is validated back (`record.get("id") != advisory_id` → `ConnectionError`, line 629). A crafted id could at most alter the path within `api.osv.dev`. |
| 12 | B310 | backend/app/data_collection/sbom.py:721 | MEDIUM/HIGH | 720             try:<br>721                 with urllib.request.urlopen(request, timeout=15) as handle:<br>722                     raw = handle.read(MAX_SCAN_OUTPUT_BYTES + 1) | FALSE POSITIVE | URL is the constant `OSV_URL = "https://api.osv.dev/v1/querybatch"` (line 22), POST with a JSON body. Host fixed; no user-controlled URL. |
| 13 | B310 | backend/app/data_collection/sbom.py:746 | MEDIUM/HIGH | 745             headers={"Content-Type": "application/json"})<br>746         with urllib.request.urlopen(request, timeout=10) as handle:<br>747             handle.read(64) | FALSE POSITIVE | Same constant `OSV_URL`; a fixed probe query for `requests`/PyPI. Host fixed. |
| 14 | B603 | backend/app/data_collection/sbom.py:814 | LOW/HIGH | 813     try:<br>814         process = subprocess.Popen(command, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)<br>815     except OSError as exc: | FALSE POSITIVE | `command` is one of three fixed argv templates keyed by a validated `tool` (`grype`/`trivy`/`pip-audit`, else `ValueError`). The SBOM path is a system-generated tempfile (service.py:1623 area); the `target` is used only as the value of pip-audit's `-r` flag (`Path(target)/"requirements.txt"`), never as a flag. Output is capped (`MAX_SCAN_OUTPUT_BYTES`), the process is killed on timeout/cancel. |
| 15 | B107 | backend/app/data_collection/service.py:1574 | LOW/MEDIUM | 1573 <br>1574 def run_sbom_scan(factory, scan_id: str, user_id: str, secret: str = "", progress=None,<br>1575                   offline=False, fetcher=None, detail_fetcher=None, settings=None, on_cancel=None) -> str:<br>1576     return _run_sbom_scan(factory, scan_id, user_id, secret=secret, fetcher=fetcher, detail_fetcher=detail_fetcher,<br>1577                           offline=offline, progress=progress, settings=settings, on_cancel=on_cancel)<br>1578 | FALSE POSITIVE | The empty default is a "no secret provided" sentinel, not a credential that grants access. The only production caller (worker.py:395) passes `self.settings.secret`. A sealed target with a wrong/empty secret fails closed: `unseal()` raises `RuntimeError` (`secrets.py:15-18`). Unsealed targets carry no secret, so the default changes nothing for them. |
| 16 | B107 | backend/app/data_collection/service.py:1580 | LOW/MEDIUM | 1579 <br>1580 def _run_sbom_scan(factory, scan_id: str, user_id: str, secret: str = "", fetcher=None, detail_fetcher=None, offline=False, progress=None,<br>1581                    settings=None, on_cancel=None) -> str:<br>1582     with factory() as db:<br>1583         scan = db.get(SbomScan, scan_id)<br>1584         if scan is None:<br>1585             return scan_id<br>1586         target, source_id = scan_target(scan, secret), scan.source_id<br>1587     if progress:<br>1588         try:<br>1589             progress(10, "Generating SBOM")<br>1590         except Cancelled:<br>1591             _cancel_scan(factory, scan_id, user_id)<br>1592             raise<br>1593     try:<br>1594         return _run_sbom_scan_inner(factory, scan_id, user_id, target, source_id, fetcher=fetcher,<br>1595                                     detail_fetcher=detail_fetcher,<br>1596                                     offline=offline, progress=progress, settings=settings, on_cancel=on_cancel)<br>1597     except Cancelled:<br>1598         _cancel_scan(factory, scan_id, user_id)<br>1599         raise<br>1600 | FALSE POSITIVE | Same as row 15 (the inner function the public wrapper forwards to). |
| 17 | B404 | backend/app/lab/image_probe.py:7 | LOW/HIGH | 6 import socket<br>7 import subprocess<br>8 import sys | FALSE POSITIVE | Import audit only; the single call site is row 18. |
| 18 | B603 | backend/app/lab/image_probe.py:25 | LOW/HIGH | 24         raise ValueError('Unexpected isolation configuration')<br>25     with subprocess.Popen([sys.executable,'-I','-B',str(app)],stdout=subprocess.PIPE) as process:<br>26         try: | FALSE POSITIVE | `app` is the fixed path `/payments.py` inside the container, and its sha256 is verified against `expected` before execution (`identity != expected` → raise). Fixed argv, no shell, no user input. |
| 19 | B310 | backend/app/lab/image_probe.py:29 | MEDIUM/HIGH | 28             try:<br>29                 urlopen(address,timeout=2).close()<br>30                 denied = False | FALSE POSITIVE | `address` is built in-module as `'http://127.0.0.1:%d/payments' % int(process.stdout.readline())` — host fixed loopback, port parsed as int from the digest-verified child app's own stdout (garbage → `ValueError`, fail-closed). No user-controlled URL. |
| 20 | B310 | backend/app/lab/image_probe.py:35 | MEDIUM/HIGH | 34             def read():<br>35                 with urlopen(Request(address,headers=headers),timeout=2) as response:<br>36                     return json.load(response) | FALSE POSITIVE | Same loopback `address` as row 19, plus a `Bearer` header from the run's own env token. |
| 21 | B310 | backend/app/lab/image_probe.py:40 | MEDIUM/HIGH | 39             if denied and before == {'version':'2.0','count':2,'cents':4000}:<br>40                 with urlopen(Request(address+'/settle-probe',data=b'',headers=headers),timeout=2) as response:<br>41                     created = response.status == 201 | FALSE POSITIVE | Same loopback `address` as row 19. |
| 22 | B404 | backend/app/lab/image_runtime.py:10 | LOW/HIGH | 9 import sqlite3<br>10 import subprocess<br>11 from tempfile import TemporaryDirectory | FALSE POSITIVE | Import audit only; call sites reviewed separately (rows 23-27). |
| 23 | B603 | backend/app/lab/image_runtime.py:69 | LOW/HIGH | 68                '--entrypoint=/usr/bin/python',pin['docker_id'],'-I','-B','-c',helper,expected]<br>69         container = subprocess.check_output(cmd, env={**os.environ,'PAYMENTS_TOKEN':token},timeout=15,text=True).strip()<br>70         try: | FALSE POSITIVE | Fixed argv template with `--network=none --read-only --cap-drop=ALL --security-opt=no-new-privileges --pids-limit=20 --memory=128m --cpus=1 --user=65532:65532`. `pin['docker_id']` comes from the packaged, hash-approved trust manifest (`trust/payments-v1.json`, `approved_manifest` check in software.py) and is cross-checked by `assessment()` (SBOM/Grype `userInput` and `imageID` must match the pin); a Docker image id cannot start with `-`. The bind source is a system-generated `TemporaryDirectory`; the token is a fresh `secrets.token_urlsafe(32)` per run. |
| 24 | B607 | backend/app/lab/image_runtime.py:71 | LOW/HIGH | 70         try:<br>71             output = subprocess.check_output(['docker','start','--attach',container],timeout=20)<br>72             evidence = json.loads(output) | FALSE POSITIVE | `container` is the id returned by the `docker create` in row 23 (Docker-generated, hex). Fixed argv; the `docker` binary is a documented lab prerequisite resolved via PATH (the operator's own environment — an attacker who controls PATH already has local execution). No shell. |
| 25 | B603 | backend/app/lab/image_runtime.py:71 | LOW/HIGH | 70         try:<br>71             output = subprocess.check_output(['docker','start','--attach',container],timeout=20)<br>72             evidence = json.loads(output) | FALSE POSITIVE | Same reason as row 24. |
| 26 | B607 | backend/app/lab/image_runtime.py:84 | LOW/HIGH | 83         finally:<br>84             subprocess.run(['docker','rm','-f',container],check=True,timeout=15,stdout=subprocess.DEVNULL) | FALSE POSITIVE | Same Docker-generated `container` id as row 24, in a `finally` cleanup. Fixed argv. |
| 27 | B603 | backend/app/lab/image_runtime.py:84 | LOW/HIGH | 83         finally:<br>84             subprocess.run(['docker','rm','-f',container],check=True,timeout=15,stdout=subprocess.DEVNULL) | FALSE POSITIVE | Same reason as row 26. |
| 28 | B404 | backend/app/lab/postgres_adapter.py:40 | LOW/HIGH | 39 import socket<br>40 import subprocess<br>41 import sys | FALSE POSITIVE | Import audit only; call sites reviewed separately (rows 29-42). |
| 29 | B607 | backend/app/lab/postgres_adapter.py:83 | LOW/HIGH | 82     try:<br>83         subprocess.run(["docker", "info"], stdout=subprocess.DEVNULL,<br>84                        stderr=subprocess.DEVNULL, timeout=10, check=True)<br>85         return True | FALSE POSITIVE | Fixed argv, preceded by a `shutil.which("docker")` check. PATH-resolved `docker` is the documented prerequisite (see row 24). |
| 30 | B603 | backend/app/lab/postgres_adapter.py:83 | LOW/HIGH | 82     try:<br>83         subprocess.run(["docker", "info"], stdout=subprocess.DEVNULL,<br>84                        stderr=subprocess.DEVNULL, timeout=10, check=True)<br>85         return True | FALSE POSITIVE | Same reason as row 29. |
| 31 | B603 | backend/app/lab/postgres_adapter.py:98 | LOW/HIGH | 97         raise ValueError("Docker command is not allowlisted")<br>98     result = subprocess.run(<br>99         ("docker",) + tuple(str(a) for a in args), input=input_bytes,<br>100         stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=timeout)<br>101     if check and result.returncode != 0: | FALSE POSITIVE | First arg is allowlisted (`_DOCKER_COMMANDS = {"info","network","run","exec","rm","build","stop","inspect"}`, else `ValueError`). All call sites pass fixed in-module templates; container/network names pass through `_owned()` (must start with the run's random `csx-lab-<hex>` prefix, so they cannot start with `-`); `-e PGPASSWORD=<password>` values are `secrets.token_hex(16)` (hex alphabet, no metacharacters) and travel as argv elements, never through a shell. The dump is passed via stdin (`input_bytes`), not argv. |
| 32 | B310 | backend/app/lab/postgres_adapter.py:117 | MEDIUM/HIGH | 116         try:<br>117             with urllib.request.urlopen(url, timeout=5) as response:<br>118                 return json.loads(response.read() or b"{}") | FALSE POSITIVE | Callers pass only the in-module app URL (`http://127.0.0.1:<free-port>`, e.g. lines 229/397 `url + "/health"`); host is fixed loopback, port is a free port chosen by the adapter. No user-controlled URL. |
| 33 | B310 | backend/app/lab/postgres_adapter.py:128 | MEDIUM/HIGH | 127     try:<br>128         with urllib.request.urlopen(url + "/health", timeout=5) as response:<br>129             body = json.loads(response.read() or b"{}") | FALSE POSITIVE | Same loopback app URL as row 32 (`_app_health(self.app_url)` at line 635). |
| 34 | B110 | backend/app/lab/postgres_adapter.py:260 | LOW/HIGH | 259             return str(bundled.parent)<br>260     except Exception:<br>261         pass<br>262     raise PostgresUnsupported("No local PostgreSQL installation found") | FALSE POSITIVE | The swallowed exception is the `pgserver` fallback import; control falls through immediately to `raise PostgresUnsupported("No local PostgreSQL installation found")`. No error is hidden from the caller — the outcome is identical with or without the fallback attempt. |
| 35 | B607 | backend/app/lab/postgres_adapter.py:286 | LOW/HIGH | 285             command = " ".join(shlex.quote(str(a)) for a in args)<br>286             return subprocess.run(["su", "postgres", "-s", "/bin/sh", "-c",<br>287                                    "exec " + command], **kwargs)<br>288         return subprocess.run(args, **kwargs) | FALSE POSITIVE | This is the one call site that genuinely uses a shell (`su … -c`), and it is fully neutralised: `command = " ".join(shlex.quote(str(a)) for a in args)` — every argument is individually `shlex.quote`d, so no argument can break out of the `exec` command. Callers pass only fixed in-module lists (`initdb`/`pg_ctl` with bindir paths, owned temp-dir paths, ports). The shell exists to drop to the `postgres` user when running as root; it is not reachable with unquoted input. |
| 36 | B603 | backend/app/lab/postgres_adapter.py:286 | LOW/HIGH | 285             command = " ".join(shlex.quote(str(a)) for a in args)<br>286             return subprocess.run(["su", "postgres", "-s", "/bin/sh", "-c",<br>287                                    "exec " + command], **kwargs)<br>288         return subprocess.run(args, **kwargs) | FALSE POSITIVE | Same reason as row 35. |
| 37 | B603 | backend/app/lab/postgres_adapter.py:288 | LOW/HIGH | 287                                    "exec " + command], **kwargs)<br>288         return subprocess.run(args, **kwargs)<br>289 | FALSE POSITIVE | Same fixed in-module argv lists as row 35, executed directly with no shell when not root. |
| 38 | B603 | backend/app/lab/postgres_adapter.py:341 | LOW/HIGH | 340         while time.monotonic() < deadline:<br>341             result = subprocess.run(<br>342                 [self.bindir + "/pg_isready", "-h", "127.0.0.1",<br>343                  "-p", str(self.port)],<br>344                 stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=10)<br>345             if result.returncode == 0: | FALSE POSITIVE | Fixed argv; `bindir` comes from `_pg_bindir()` (a `which()` result or a fixed versioned path, or the `pgserver` bundle); `port` is an int free port. No user input. |
| 39 | B603 | backend/app/lab/postgres_adapter.py:367 | LOW/HIGH | 366         # re-applies the least-privilege grants explicitly after restore.<br>367         result = subprocess.run(<br>368             [self.bindir + "/pg_dump", "-h", "127.0.0.1", "-p", str(self.port),<br>369              "-U", user, "-d", dbname, "-O", "-x"],<br>370             stdout=subprocess.PIPE, stderr=subprocess.PIPE,<br>371             env=self._env(password), timeout=120, check=True)<br>372         return result.stdout | FALSE POSITIVE | Fixed argv; password travels via the child env (`_env()`), never argv; host is fixed `127.0.0.1`, port an int. |
| 40 | B603 | backend/app/lab/postgres_adapter.py:375 | LOW/HIGH | 374     def restore(self, server_key, dbname, user, password, dump):<br>375         subprocess.run(<br>376             [self.bindir + "/psql", "-h", "127.0.0.1", "-p", str(self.port),<br>377              "-U", user, "-d", dbname, "-v", "ON_ERROR_STOP=1", "-q"],<br>378             input=dump, stdout=subprocess.PIPE, stderr=subprocess.PIPE,<br>379             env=self._env(password), timeout=120, check=True)<br>380 | FALSE POSITIVE | Fixed argv; dump via stdin; password via child env; same as row 39. |
| 41 | B603 | backend/app/lab/postgres_adapter.py:393 | LOW/HIGH | 392         log = open(env["log_path"], "ab")<br>393         self.app_proc = subprocess.Popen(<br>394             [sys.executable, str(APP_DIR / "app.py")],<br>395             env=app_env, stdout=log, stderr=log)<br>396         url = "http://127.0.0.1:%d" % app_port | FALSE POSITIVE | Fixed argv (the reference app next to this module); env is built in-module (`PGHOST`/`PGPORT`/`PGDATABASE`/`PGUSER`/`PGPASSWORD`/`DEMO_TOKEN`/`APP_PORT` from the run's own generated values). No user input. |
| 42 | B603 | backend/app/lab/postgres_adapter.py:419 | LOW/HIGH | 418     def server_running(self, server_key):<br>419         result = subprocess.run(<br>420             [self.bindir + "/pg_isready", "-h", "127.0.0.1",<br>421              "-p", str(self.port)],<br>422             stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=10)<br>423         return result.returncode == 0 | FALSE POSITIVE | Same as row 38. |
| 43 | B110 | backend/app/lab/postgres_adapter.py:502 | LOW/HIGH | 501                     conn.close()<br>502                 except Exception:<br>503                     pass<br>504             self.stack.close() | ACCEPTED LIMITATION | Deliberate teardown swallow: closing disposable connections of a lab run being torn down. A failed close has no recovery action and no security consequence (the server/containers are removed by `stop()` regardless, and `cleanup_record` reports only whether the owned temp dir was removed). The alternative — logging — is a nicety, not a fix; no data or credential is at stake. |
| 44 | B608 | backend/app/lab/postgres_adapter.py:656 | MEDIUM/LOW | 655               "REVOKE CONNECT ON DATABASE %s FROM PUBLIC" % BACKUP_DB,<br>656               "SELECT pg_terminate_backend(pid) FROM pg_stat_activity "<br>657               "WHERE usename = '%s'" % ACTOR)<br>658         for conn in self.writers.values(): | FALSE POSITIVE | Interpolated value is the module constant `ACTOR = "csx_admin"` (line ~50). No user input. (Adjacent `_exec` statements interpolate only module constants and `secrets.token_hex(16)` passwords — hex alphabet, cannot contain a quote — so the same holds for the `CREATE ROLE … PASSWORD '%s'` lines, which Bandit did not flag.) |
| 45 | B608 | backend/app/lab/postgres_adapter.py:803 | MEDIUM/LOW | 802               "REVOKE CONNECT ON DATABASE %s FROM %s" % (BACKUP_DB, RECOVERY),<br>803               "SELECT pg_terminate_backend(pid) FROM pg_stat_activity "<br>804               "WHERE usename = '%s'" % RECOVERY)<br>805         return {"supported": True, "revoked": RECOVERY} | FALSE POSITIVE | Interpolated value is the module constant `RECOVERY = "csx_recovery"`. Same as row 44. |
| 46 | B404 | backend/app/lab/rebuild.py:28 | LOW/HIGH | 27 import shutil<br>28 import subprocess<br>29 import time | FALSE POSITIVE | Import audit only; call sites reviewed separately (rows 47-52). |
| 47 | B607 | backend/app/lab/rebuild.py:137 | LOW/HIGH | 136         image_tag = f"cloudsentinel-payments:{version}"<br>137         build = subprocess.run(<br>138             ["docker", "build", "-t", image_tag, "-f", str(DOCKERFILE), str(RELEASES_DIR)],<br>139             capture_output=True, text=True, timeout=600)<br>140         if build.returncode != 0: | FALSE POSITIVE | `image_tag = f"cloudsentinel-payments:{version}"`; `version` is validated by `validate_release_version()` (regex `^[A-Za-z0-9][A-Za-z0-9._-]{0,39}$`, rejects `..`, `/`, `\`) — it cannot start with `-`, contain whitespace, or escape. The tag is the value of `-t`, not a flag position. `DOCKERFILE`/`RELEASES_DIR` are module constants. |
| 48 | B603 | backend/app/lab/rebuild.py:137 | LOW/HIGH | 136         image_tag = f"cloudsentinel-payments:{version}"<br>137         build = subprocess.run(<br>138             ["docker", "build", "-t", image_tag, "-f", str(DOCKERFILE), str(RELEASES_DIR)],<br>139             capture_output=True, text=True, timeout=600)<br>140         if build.returncode != 0: | FALSE POSITIVE | Same reason as row 47. |
| 49 | B607 | backend/app/lab/rebuild.py:142 | LOW/HIGH | 141             raise RuntimeError(f"docker build failed: {(build.stderr or build.stdout or '')[:500]}")<br>142         image_id = subprocess.run(<br>143             ["docker", "images", "-q", image_tag], capture_output=True, text=True,<br>144             timeout=60).stdout.strip().splitlines()<br>145         image_id = image_id[0] if image_id else None | FALSE POSITIVE | Same validated `image_tag` as row 47, as a value argument. |
| 50 | B603 | backend/app/lab/rebuild.py:142 | LOW/HIGH | 141             raise RuntimeError(f"docker build failed: {(build.stderr or build.stdout or '')[:500]}")<br>142         image_id = subprocess.run(<br>143             ["docker", "images", "-q", image_tag], capture_output=True, text=True,<br>144             timeout=60).stdout.strip().splitlines()<br>145         image_id = image_id[0] if image_id else None | FALSE POSITIVE | Same reason as row 49. |
| 51 | B607 | backend/app/lab/rebuild.py:195 | LOW/HIGH | 194     try:<br>195         syft = subprocess.run(["syft", image_tag, "-o", "cyclonedx-json"],<br>196                               capture_output=True, text=True, timeout=300)<br>197         if syft.returncode != 0: | FALSE POSITIVE | Same validated `image_tag` (starts `cloudsentinel-payments:`, cannot start with `-`) as a positional argument. |
| 52 | B603 | backend/app/lab/rebuild.py:195 | LOW/HIGH | 194     try:<br>195         syft = subprocess.run(["syft", image_tag, "-o", "cyclonedx-json"],<br>196                               capture_output=True, text=True, timeout=300)<br>197         if syft.returncode != 0: | FALSE POSITIVE | Same reason as row 51. |
| 53 | B104 | backend/app/lab/reference_app/app.py:142 | MEDIUM/MEDIUM | 141     # unreachable from the host even though the container is running.<br>142     ThreadingHTTPServer(("0.0.0.0", APP_PORT), Handler).serve_forever() | FIXED (G2) | Fixed by the ITEM 11 G2 change: app.py now binds BIND_HOST (default 127.0.0.1); 0.0.0.0 is passed only by the Docker backend inside the container, where the port is published loopback-only. Re-run with the fix: B104 gone (55 findings). |
| 54 | B404 | backend/app/lab/software.py:10 | LOW/HIGH | 9 from shutil import which<br>10 from subprocess import SubprocessError<br>11 | FALSE POSITIVE | Import audit only; the call site is row 56. |
| 55 | B404 | backend/app/lab/software.py:208 | LOW/HIGH | 207     import sqlite3<br>208     import subprocess<br>209     import sys | FALSE POSITIVE | Import audit only; the call site is row 56. |
| 56 | B603 | backend/app/lab/software.py:233 | LOW/HIGH | 232             started = monotonic()<br>233             process = subprocess.Popen([sys.executable, '-I', '-B', '-'], stdin=verified,<br>234                 cwd=owned, env={'PAYMENTS_DB': str(database.resolve()), 'PAYMENTS_TOKEN': token},<br>235                 stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, close_fds=True)<br>236             try: | FALSE POSITIVE | The executed code is the packaged release file, digest-verified twice (manifest pin `pins[version]['sha256']` + staged re-read, `hmac.compare_digest`, chmod 0400, owned temp dir) before the process starts. Env is a fresh minimal dict (`PAYMENTS_DB`, fresh random `PAYMENTS_TOKEN`); `close_fds=True`; stdout is read through a selector with a startup deadline. No user input reaches the command. |

## Notes

- The 8 B404s are import audits; every call site is covered by a B603/B607
  row in this table.
- The 20 B603s and 7 B607s are all fixed argv lists with no shell (the one
  shell use, `_LocalBackend._run`, quotes every argument with
  `shlex.quote`); binaries come from `shutil.which` or fixed paths; values
  that could look like flags are constants, validated
  (`validate_release_version`), Docker-generated ids, or values of a
  preceding flag.
- The 8 B310s are all constant-host URLs (`api.osv.dev`, or loopback lab
  URLs built in-module).
- The 7 B608s interpolate only int constants, module constants, hex
  passwords, or correctly-quoted identifiers from the DB's own schema.
- The 2 B107s are a "no secret provided" sentinel default; unseal fails
  closed on a wrong secret. Considered and NOT done: making `secret` a
  required argument of `run_sbom_scan`/`_run_sbom_scan`. No security
  effect (fail-closed either way) and it would churn the test call sites.
- B105 is a revocation sentinel that can never authenticate.
- B110 #34 falls through to an explicit raise; B110 #43 is the teardown
  swallow (accepted limitation: closing disposable connections of a lab run
  being torn down; a failed close has no recovery action and no security
  consequence).
- Tree state at run time: `integrated/` head 0022 (verified copy, fix
  copied in for the re-run); `dev/` head 0019 at report time (0019
  `gaps_recovery_executions` landed during wave 1; the R4-L1 deny-row fix
  is present in `dev/` only — integrated/ still carries one
  `record_destination_denial` call site vs two in `dev/`, item 1's work).
  The frozen candidate `qual-final4/` was never modified.

## Evidence index

- This report: `dev/acceptance/task-final-bandit.md`
- Bandit JSON (integrated/, before fix):
  `~/workspace/final-acceptance-work/security-audit/logs/bandit-integrated-backend-app.json`
- Bandit JSON (dev/, after port — 55 findings, B104 gone):
  `~/workspace/final-acceptance-work/security-audit/logs/bandit-dev-after-port.json`
- Bandit JSON (integrated/ copy, fix in):
  `~/workspace/final-acceptance-work/security-audit/logs/bandit-integrated-after-fix.json`
- Bandit JSON (dev/ baseline, before fix):
  `~/workspace/final-acceptance-work/security-audit/logs/bandit-backend-app.json`
- Full per-finding draft (read-only review):
  `~/workspace/final-acceptance-work/security-audit/bandit-dispositions-draft.md`
- Tree state at report time:
  `~/workspace/final-acceptance-work/security-audit/logs/tree-state-20261205.txt`

YAYAYAY
