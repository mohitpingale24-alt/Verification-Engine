"""ThreatIntelCache ORM model (P6 wiring, migration 0024).

Mirrors AdvisoryCache (database.py): one cached payload per
(source, key). The model lives here — not in database.py — following
the final-gaps pattern (env.py imports this module for bare-CLI
alembic, so the metadata matches the migrated DB).
"""

from __future__ import annotations

import time

from sqlalchemy import Float, JSON, String
from sqlalchemy.orm import Mapped, mapped_column

from ..database import Base


class ThreatIntelCache(Base):
    __tablename__ = "threat_intel_cache"
    source: Mapped[str] = mapped_column(String(20), primary_key=True)
    key: Mapped[str] = mapped_column(String(128), primary_key=True)
    payload: Mapped[dict] = mapped_column(JSON, default=dict)
    fetched_at: Mapped[float] = mapped_column(Float, default=time.time, index=True)
    source_version: Mapped[str | None] = mapped_column(String(128), nullable=True)
    sha256: Mapped[str | None] = mapped_column(String(64), nullable=True)
