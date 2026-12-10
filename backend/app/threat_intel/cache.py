"""threat_intel_cache — SQLite cache following the AdvisoryCache shape.

One row per (source, key): the payload JSON, when it was fetched, the
source's own version/date, and the sha256 of the retrieved bytes.
Design §8: the table mirrors AdvisoryCache (advisory_id, ecosystem,
package, version, payload, fetched_at) with the source's version in
place of the package coordinates.

Last-good rule: callers store ONLY after a fetch validates. A failed
refresh therefore never touches the cache — the last good row stays,
and freshness() reports it stale once it ages past its TTL. Nothing
here deletes on failure.
"""

from __future__ import annotations

import json
import sqlite3
import time

from .core import fetched_now, freshness, sha256_hex

SCHEMA = """
CREATE TABLE IF NOT EXISTS threat_intel_cache (
    source TEXT NOT NULL,
    key TEXT NOT NULL,
    payload TEXT NOT NULL,
    fetched_at REAL NOT NULL,
    source_version TEXT,
    sha256 TEXT,
    PRIMARY KEY (source, key)
);
CREATE INDEX IF NOT EXISTS idx_threat_intel_cache_fetched
    ON threat_intel_cache (fetched_at);
"""

# TTLs per source (design §§1-4): KEV/EPSS/CVE 7 days (the advisory
# bound), ATT&CK 30 days (quarterly releases, weekly check).
TTL_SECONDS = {
    "kev": 7 * 24 * 3600,
    "epss": 7 * 24 * 3600,
    "nvd": 7 * 24 * 3600,
    "cve_org": 7 * 24 * 3600,
    "attack": 30 * 24 * 3600,
}


class ThreatIntelCache:
    """A threat_intel_cache SQLite database (one file, no server)."""

    def __init__(self, path: str):
        self.path = path
        self._conn = sqlite3.connect(path)
        self._conn.executescript(SCHEMA)
        self._conn.commit()

    def close(self) -> None:
        self._conn.close()

    def store(self, source: str, key: str, payload: dict,
              source_version: str | None = None,
              raw_bytes: bytes | None = None) -> dict:
        """Store a validated payload. Returns the stored row.

        Call only after the fetch validated — this is what keeps a
        failed refresh from clobbering the last good row.
        """
        row = {
            "source": source,
            "key": key,
            "payload": payload,
            "fetched_at": time.time(),
            "fetched_at_iso": fetched_now(),
            "source_version": source_version,
            "sha256": sha256_hex(raw_bytes) if raw_bytes is not None else None,
        }
        self._conn.execute(
            "INSERT OR REPLACE INTO threat_intel_cache "
            "(source, key, payload, fetched_at, source_version, sha256) "
            "VALUES (?, ?, ?, ?, ?, ?)",
            (source, key, json.dumps(payload), row["fetched_at"],
             source_version, row["sha256"]))
        self._conn.commit()
        return row

    def load(self, source: str, key: str) -> dict | None:
        """One cached row (payload parsed), or None when never stored."""
        cursor = self._conn.execute(
            "SELECT payload, fetched_at, source_version, sha256 "
            "FROM threat_intel_cache WHERE source = ? AND key = ?",
            (source, key))
        found = cursor.fetchone()
        if found is None:
            return None
        payload_json, fetched_at, source_version, digest = found
        from datetime import datetime, timezone

        return {
            "source": source,
            "key": key,
            "payload": json.loads(payload_json),
            "fetched_at": fetched_at,
            "fetched_at_iso": datetime.fromtimestamp(
                fetched_at, tz=timezone.utc).isoformat(),
            "source_version": source_version,
            "sha256": digest,
        }

    def freshness(self, source: str, key: str) -> str:
        """'fresh' | 'stale' | 'unknown' for one cached entry."""
        row = self.load(source, key)
        if row is None:
            return "unknown"
        ttl = TTL_SECONDS.get(source, 7 * 24 * 3600)
        return freshness(row["fetched_at_iso"], ttl)

    def sources(self) -> list[dict]:
        """One summary row per cached entry (no payloads)."""
        cursor = self._conn.execute(
            "SELECT source, key, fetched_at, source_version "
            "FROM threat_intel_cache ORDER BY source, key")
        from datetime import datetime, timezone

        return [{
            "source": source,
            "key": key,
            "fetched_at_iso": datetime.fromtimestamp(
                fetched_at, tz=timezone.utc).isoformat(),
            "source_version": source_version,
            "freshness": self.freshness(source, key),
        } for source, key, fetched_at, source_version in cursor.fetchall()]
