# U08B Assessments re-walk — PREP (run when the Mac app is up on 8021)
Prepared: 2026-12-08 ~14:48 IST (Prestige, VM only). No Mac touch, no GitHub push.
The fix (Addendum 363 VERIFIED PASS) has landed on the Mac. This re-walk confirms closure.

## Background (why this leg failed)
U08 Leg B is the full tab-order walk (900 Tabs max, label-multiset coverage). The
Assessments leg failed: `missing: button|Next (expected 1, walked 0) ; button|Refresh
list (expected 1, walked 0) (passes=5, drops=4, cycle=true)`. Root cause: the
Assessments list hook returned FRESH ids on every fetch, so the walk lost its place —
the buttons were never broken, the re-render was. The fix stabilises the ids.
VM repro (p11-assessments-focus/repro/): baseline `missing=14, naturalEnds=0/13`;
fixed `missing=0, passes=5, drops=4, cycle=true, naturalEnds=5/5`.

## Part 1 — Start the Mac app (paste-ready, one command per step, python3, full paths)
Run these in a Mac terminal, one at a time, waiting for each to finish before the next.
Mohit pastes the output back; the next command goes only after the previous one lands.

### Command 1 — Build the frontend
```
cd /Users/mohit/College/ERI-v4/frontend && npm run build
```
Expected output: `tsc -b && vite build` runs, then vite reports the build — about
1,619 modules transformed, `dist/assets/index-*.js` ~743 kB, `dist/assets/index-*.css`
~43 kB, `✓ built in ~20-35s`, exit 0. (Verified in the VM replica on the fixed 4.0
tree: build clean, exit 0, 21.92 s, JS 743.12 kB, CSS 43.44 kB.) If it fails on a
missing `node_modules`, run `npm ci` first, then re-run this command.

### Command 2 — Start the server on 8021 (foreground — it blocks this terminal)
```
cd /Users/mohit/College/ERI-v4 && CSX_PORT=8021 python3 scripts/start.py
```
Expected output: uvicorn starts, Alembic migrations run (fast if the DB is already at
head 0028; up to ~1 min on a first start), then `Application startup complete.` and
`Uvicorn running on http://127.0.0.1:8021 (Press CTRL+C to quit)`. Leave this terminal
running. Open the app in a second terminal/browser at http://127.0.0.1:8021/ .
(Verified in the VM replica: `CSX_PORT=8021` + start.py starts uvicorn on 8021 and
serves HTTP 200. Note: the VM ran it with the replica's .venv python; on the Mac the
command uses `python3` per Mohit's rule. The 4.0 start.py is the same script pattern
as the replica's — it reads `CSX_PORT`, requires `frontend/dist/index.html` first,
then execs `uvicorn backend.app.main:app --host 127.0.0.1 --port $CSX_PORT`.)

### Command 3 — Confirm the app is up (second terminal)
```
curl -s -o /dev/null -w "HTTP %{http_code}\n" http://127.0.0.1:8021/
```
Expected output: `HTTP 200`. If it shows `HTTP 000` or a connection error, the server
is still starting (wait for the "Uvicorn running" line) or it failed — paste the
server log back instead of proceeding.

## Part 2 — Run the Assessments re-walk (Leg B, Assessments only)
The harness lives in the VM (`~/workspace/u08-work/`). It drives the browser by CDP
and must reach the app at `http://127.0.0.1:8021/` — so it runs where the app runs
(on the Mac, or via the Mac's browser). Do NOT point it at the VM's 8020 (that is
the 3.0 app, a different tree).

### Prep the harness for 8021 (do this once, before the walk)
The script hardcodes port 8020 in 3 nav URLs + the default base URL. Change 8020 → 8021:
- `u08_legs_ab.js:32` — `H.nav('http://127.0.0.1:8021/?u08=${pageKey}#/${pageKey}')`
- `u08_legs_ab.js:104` — `H.nav('http://127.0.0.1:8021/?u08=overview#overview')`
- `u08_legs_ab.js:115` — `H.nav('http://127.0.0.1:8021/?u08=overview2#overview')`
- `u08_core.js:149` — `H.init({ cookies, url = 'http://127.0.0.1:8021/' })`
  (or pass `url: 'http://127.0.0.1:8021/'` in the `H.init` call in legs_ab.js).
Session: `H.init` needs a cookies file. The VM file
`u08-work/cookies/cookies_u.txt` is for the 3.0 app on 8020 — it will NOT work for
the 4.0 app on 8021. The re-walk needs a valid 4.0 session: log in to the Mac app in
the browser first (so the session cookie exists), or supply a 4.0 cookie file for
the 8021 origin. If the walk redirects to login, stop — the session is the blocker,
not the page.

### Run the walk (Assessments leg only)
```
cd ~/workspace/u08-work && U08_PAGES=assessments node u08_legs_ab.js
```
(If the harness runs on the Mac, use the Mac path to the u08-work copy instead.)
The script also runs Leg A (skip link) on overview first, then Leg B on Assessments.
Output goes to the console + `logs/walk_ab.json`.

## Part 3 — Copy the harness to the Mac (addendum, MacBook-verified gap closed 2026-12-08)
The prep's walk command above uses a VM path. On the Mac the harness lives at
`/Users/mohit/u08-work/` (a home-relative mirror of the VM's `~/workspace/u08-work/`,
outside the ERI-v4 checkout so it does not pollute the repo). Prestige copies nothing;
MacBook verifies + ports under a numbered hold.

### Files to copy (2 — the minimal re-walk set)
| # | VM source | Mac destination | Size | md5 |
|---|-----------|-----------------|------|-----|
| 1 | ~/workspace/u08-work/u08_legs_ab.js | /Users/mohit/u08-work/u08_legs_ab.js | 8,334 B | b65cc4793dc7fb3b1fd7d05d4377aa2d |
| 2 | ~/workspace/u08-work/u08_core.js | /Users/mohit/u08-work/u08_core.js | 10,366 B | 39c343b742942d1ffb79ef0813183e9c |

NOT copied: the other legs (u08_legs_c/c3/c4/d/e/f/g/h), the diag scripts (u08_diag2–11),
u08_twin.js, u08_shots_d1.js, the old logs/dbs/downloads/screenshots, and the 3.0
cookies (cookies_u.txt will NOT authenticate to the 4.0 app — see below).

### Path edits to make in the copied files (before running)
The scripts hardcode VM paths. Change these 5 places (all 8020→8021 + VM→Mac paths):
1. `u08_legs_ab.js:100` — `H.init({ cookies: '/home/hatch/workspace/u08-work/cookies/cookies_u.txt' })` → `H.init({ cookies: '/Users/mohit/u08-work/cookies/cookies_4.txt', url: 'http://127.0.0.1:8021/' })`. (The `url` param overrides the 8020 default in u08_core.js:149.)
2. `u08_legs_ab.js:32` — nav URL `http://127.0.0.1:8020/?u08=${pageKey}#/${pageKey}` → `http://127.0.0.1:8021/?u08=${pageKey}#/${pageKey}`.
3. `u08_legs_ab.js:104` — nav URL `http://127.0.0.1:8020/?u08=overview#overview` → `http://127.0.0.1:8021/?u08=overview#overview`.
4. `u08_legs_ab.js:115` — nav URL `http://127.0.0.1:8020/?u08=overview2#overview` → `http://127.0.0.1:8021/?u08=overview2#overview`.
5. `u08_legs_ab.js:125` — `fs.writeFileSync('/home/hatch/workspace/u08-work/logs/walk_ab.json', …)` → `fs.writeFileSync('/Users/mohit/u08-work/logs/walk_ab.json', …)`.

### Prerequisites on the Mac (do these before the walk)
1. Create the dirs (the scripts do NOT create them; the write fails with ENOENT if `logs/` is missing):
   `mkdir -p /Users/mohit/u08-work/logs /Users/mohit/u08-work/cookies`
2. A valid 4.0 session cookie file at `/Users/mohit/u08-work/cookies/cookies_4.txt`,
   in the same Netscape cookies.txt format as the VM's cookies_u.txt. Log in to the
   Mac app in the browser first, then export that session's cookie. The 3.0
   cookies_u.txt will NOT work — if the walk redirects to login, the session is the
   blocker, not the page.
3. A CDP browser on port 9222. The harness connects to an EXISTING browser via
   `http://127.0.0.1:9222/json` (u08_core.js:6,16,19) — it does NOT launch Chrome.
   Launch Chrome with `--remote-debugging-port=9222` first (or use the Muse browser
   extension's Chrome if it exposes CDP on 9222 — MacBook to confirm the route).
4. Node.js 22+ on the Mac (u08_core.js uses the global `WebSocket`; the VM runs
   Node v24.22.1). Check with `node --version` before the walk.

### The exact walk command on the Mac
```
cd /Users/mohit/u08-work && U08_PAGES=assessments node u08_legs_ab.js
```
Output goes to the console + `/Users/mohit/u08-work/logs/walk_ab.json`.

### Expected result — PASS
The Assessments line reads like:
`[assessments] expected=N end=N missing=0 passes=X drops=Y cycle=true naturalEnds=K/N`
with **missing=0** and **naturalEnds > 0** (the VM repro fixed run was
`missing=0, passes=5, drops=4, cycle=true, naturalEnds=5/5`). The Leg B checks must
also pass: every pass follows DOM order (cyclic), focus visible on all stops, no
keyboard trap, no positive tabindex, zero console exceptions / HTTP 500s.
### FAIL — if it still fails
Record the exact `missing:` list + passes/drops/cycle/naturalEnds. Do NOT re-blame the
Next / Refresh buttons. Per Addendum 363, the next suspects are App's poll or a
data-driven row removal — say so and report the evidence, do not re-diagnose the
buttons.

## What was verified in the VM replica (for this prep)
- Frontend build: re-ran `npm run build` on the fixed 4.0 tree (`run/`) after the
  MonitorRecord export — clean, exit 0, 21.92 s, JS 743.12 kB, CSS 43.44 kB.
- Server start: started the replica's `scripts/start.py` with `CSX_PORT=8021` — uvicorn
  came up on 127.0.0.1:8021, `Application startup complete`, curl returned HTTP 200,
  then stopped cleanly. (Replica is the 3.0 tree, so this verifies the command
  mechanics — CSX_PORT → uvicorn on that port — not the 4.0 app itself. The 4.0
  backend is not in the VM.)
- The 8020 hardcoding in the harness was confirmed by reading the files
  (legs_ab.js:32/104/115, core.js:149). No Mac file was read or written for this prep.
