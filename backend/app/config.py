from __future__ import annotations

import os
import secrets
from dataclasses import dataclass
from pathlib import Path


@dataclass(frozen=True)
class Settings:
    data_dir: Path
    database_url: str
    secret: str
    allowed_origins: tuple[str, ...]
    secure_cookies: bool = False
    embedded_worker: bool = True
    frontend_dist: Path | None = None
    session_seconds: int = 28800
    auto_create_schema: bool = True
    cloud_access_enabled: bool = False
    # M7 (Mac merge): gates the Postgres recovery lab (local + Docker
    # backends). Opt-in while Docker is absent in some environments;
    # POST /api/jobs/local-lab with adapter="postgres" 409s without it.
    local_postgres_lab: bool = False
    p8_requalification_schedule: bool = False

    @classmethod
    def from_environment(cls) -> "Settings":
        root = Path(__file__).resolve().parents[2]
        data = Path(os.getenv("CSX_DATA_DIR", str(root / "runtime")))
        data.mkdir(parents=True, exist_ok=True, mode=0o700)
        secret = os.getenv("CSX_SECRET", "")
        production = os.getenv("CSX_ENV", "development") == "production"
        if production and len(secret) < 32:
            raise RuntimeError("Production requires CSX_SECRET containing at least 32 characters")
        if not secret:
            key = data / "session.key"
            if not key.exists():
                try:
                    fd = os.open(key, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
                    with os.fdopen(fd, "w") as out:
                        out.write(secrets.token_urlsafe(48))
                except FileExistsError:
                    pass
            secret = key.read_text().strip()
        port = os.getenv("CSX_PORT", "8020")
        allowed_origins = os.getenv("CSX_ALLOWED_ORIGINS")
        if allowed_origins is None:
            # The served dashboard posts from the app's own origin, so the
            # default follows the runtime port: a 4.0 app on 8021 must
            # accept its own 8021 origin without an env var set at launch.
            allowed_origins = (
                f"http://127.0.0.1:{port},http://localhost:{port},"
                "http://127.0.0.1:5173,http://localhost:5173"
            )
        return cls(
            data_dir=data,
            database_url=os.getenv("CSX_DATABASE_URL", f"sqlite:///{data / 'cloudsentinel.db'}"),
            secret=secret,
            allowed_origins=tuple(x.strip() for x in allowed_origins.split(",") if x.strip()),
            secure_cookies=os.getenv("CSX_SECURE_COOKIES", "true" if production else "false").lower() == "true",
            embedded_worker=os.getenv("CSX_EMBEDDED_WORKER", "true").lower() == "true",
            frontend_dist=Path(os.getenv("CSX_FRONTEND_DIST", str(root / "frontend" / "dist"))),
            auto_create_schema=os.getenv("CSX_AUTO_CREATE_SCHEMA", "false" if production else "true").lower() == "true",
            cloud_access_enabled=os.getenv("CSX_CLOUD_ACCESS_ENABLED", "false").lower() == "true",
            local_postgres_lab=os.getenv("CSX_LOCAL_POSTGRES_LAB", "false").lower() == "true",
            p8_requalification_schedule=os.getenv(
                "CSX_P8_REQUALIFICATION_SCHEDULE", "false").lower() == "true",
        )
