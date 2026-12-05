"""Disposable U03 server entry. Serves integrated/ on a disposable port
against a disposable SQLite app DB. Nothing in any tree is touched."""
import sys

sys.path.insert(0, "/home/hatch/workspace/eri_data_collection/integrated")

from pathlib import Path

import uvicorn

from backend.app.config import Settings
from backend.app.main import create_app

ROOT = Path("/home/hatch/workspace/eri_data_collection/integrated")
DATA = Path("/var/tmp/u03/run1")
PORT = 8031

settings = Settings(
    data_dir=DATA,
    database_url=f"sqlite:///{DATA}/workspace.db",
    secret="u03-test-secret-" * 4,
    allowed_origins=(f"http://127.0.0.1:{PORT}", f"http://localhost:{PORT}"),
    frontend_dist=ROOT / "frontend" / "dist",
    cloud_access_enabled=True,
)
app = create_app(settings)

if __name__ == "__main__":
    uvicorn.run(app, host="127.0.0.1", port=PORT, log_level="warning")
