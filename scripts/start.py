"""Start the built local application with persistent storage."""
import os
from pathlib import Path
import sys

root = Path(__file__).resolve().parents[1]
os.chdir(root)
if not (root / "frontend/dist/index.html").is_file():
    raise SystemExit("Build the dashboard first: cd frontend && npm ci && npm run build")
os.execv(sys.executable, [sys.executable, "-m", "uvicorn", "backend.app.main:app", "--host", "127.0.0.1",
                        "--port", os.getenv("CSX_PORT", "8020"), "--no-server-header"])
