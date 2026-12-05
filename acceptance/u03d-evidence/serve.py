"""Disposable U03D server: fresh SQLite DB at head 0022, real uvicorn.
Usage: U03D_OWNER_PW=... python serve.py <port> <rundir>
"""
import os
import subprocess
import sys
import time
import urllib.request

PORT = int(sys.argv[1])
DATA = sys.argv[2]
BASE = f"http://127.0.0.1:{PORT}"
ROOT = os.path.expanduser("~/workspace/eri_data_collection/integrated")
os.makedirs(DATA, exist_ok=True)

env = dict(os.environ)
env["CSX_DATA_DIR"] = DATA
env["CSX_ALLOWED_ORIGINS"] = f"http://127.0.0.1:{PORT},http://localhost:{PORT}"
env["CSX_SECRET"] = "u03d-disposable-test-secret-0123456789"
env["PYTHONDONTWRITEBYTECODE"] = "1"
env["TMPDIR"] = "/var/tmp"

proc = subprocess.Popen(
    [os.path.expanduser("~/workspace/eri_data_collection/dev/.venv/bin/python"),
     "-m", "uvicorn", "backend.app.main:app", "--host", "127.0.0.1", "--port", str(PORT)],
    cwd=ROOT, env=env,
    stdout=open(os.path.join(DATA, "uvicorn.log"), "w"),
    stderr=subprocess.STDOUT,
)
for _ in range(60):
    try:
        urllib.request.urlopen(BASE + "/api/health", timeout=2)
        break
    except Exception:
        time.sleep(0.5)
else:
    print("server did not come up", file=sys.stderr)
    proc.terminate()
    sys.exit(1)
print(f"up pid={proc.pid} port={PORT}")
print(proc.pid, file=open(os.path.join(DATA, "server.pid"), "w"))
