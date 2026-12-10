"""Threat-intel refresh job (P6 wiring, migration 0024).

One bounded job per source (daily KEV / EPSS / CVE, weekly ATT&CK),
reusing the worker / job-admission and audit conventions (design §8).
Each source runs in its own session: fetch + validate FIRST, store
only after validation, commit on success. A failed source stores
nothing — the last-good rows survive and go stale by age, never
clean, never partial — and a failure audit is written in a fresh
session so it survives the rollback.

Timeouts (Addendum 328): NVD 30 s per source call (measured 6-8 s
urllib latency here), KEV 15 s + 3-attempt retry, ATT&CK 180 s.
Standard library only — the fetchers live in the threat_intel
package; this module only wires them to the app database.

NVD rate (unauthenticated): 5 requests / 30 s, enforced by a pacer
(6.0 s between calls). With a free NVD API key the limit is 50 / 30 s
(0.6 s); the key comes from CSX_NVD_API_KEY and is never hardcoded.
The refresh job stays within the unauthenticated rate by default and
says so in the status route.

ATT&CK pin: the bundle is fetched at a pinned repo commit sha
(CSX_TI_ATTACK_PIN overrides the constant below), never at floating
master, and the stored row records both the commit sha and the bundle
sha256. Bump the pin by reading the latest commit for the bundle path
from the GitHub API, verifying the bundle sha256, and updating the
constant. The KEV row holds the full catalog (any CVE resolves);
the EPSS bulk row holds metadata only, with per-CVE score rows for
the advisories the app knows (the 419,895-row table is not one row).
"""

from __future__ import annotations

import hashlib
import json
import logging
import os
import time

from sqlalchemy import select

from ..database import AdvisoryCache, VulnerabilityFinding, audit
from . import attack, cve_records, epss, kev
from .core import FetchError, SchemaError, fetch_bytes
from .enrich import normalize_cve_id
from .models import ThreatIntelCache

logger = logging.getLogger("cloudsentinel.threat_intel")

JOB_KIND = "threat_intel_refresh"  # exactly 20 chars: jobs.kind is String(20)
SOURCES = ("kev", "epss", "attack", "nvd", "cve_org")

# ATT&CK 20.1, commit 2026-11-05T16:31:05Z ("chore(release): prepare
# ATT&CK 20.1"). Bundle at this commit verified byte-identical to the
# master download (sha256 f92e8ec8…, 49,257,997 bytes, 26,698 objects).
ATTACK_PINNED_COMMIT = "e79c7c53d13c08cc21ba3ad77d4f8f49bf64ff07"
ATTACK_PINNED_SHA256 = "f92e8ec8b0e6f56fa310063332ba8f7524330ef51286c1b7e5315f4d2ee0b042"
ATTACK_PINNED_OBJECTS = 26698

NVD_MIN_INTERVAL_SECONDS = 6.0   # unauthenticated: 5 requests / 30 s
NVD_MIN_INTERVAL_KEYED_SECONDS = 0.6  # with a free NVD API key: 50 / 30 s


def attack_pin() -> str:
    """The pinned ATT&CK commit sha (env override, else the constant)."""
    return os.environ.get("CSX_TI_ATTACK_PIN") or ATTACK_PINNED_COMMIT


def nvd_api_key() -> str | None:
    """Free NVD API key from the environment, or None (unauthenticated)."""
    return os.environ.get("CSX_NVD_API_KEY") or None


class Pacer:
    """Minimum spacing between calls (NVD rate limit).

    `clock` and `sleep` are injectable so tests can verify the spacing
    without waiting real seconds.
    """

    def __init__(self, min_interval_seconds: float, *,
                 clock=time.monotonic, sleep=time.sleep):
        self._interval = min_interval_seconds
        self._clock = clock
        self._sleep = sleep
        self._next_allowed = None

    def wait(self) -> None:
        now = self._clock()
        if self._next_allowed is None:
            self._next_allowed = now + self._interval
            return
        delay = self._next_allowed - now
        if delay > 0:
            self._sleep(delay)
            now = self._clock()
        self._next_allowed = max(now, self._next_allowed) + self._interval


def collect_cve_ids(db, extra=()) -> list[str]:
    """CVE ids the app knows: distinct advisory ids from the OSV cache
    and the vulnerability findings, plus any caller-supplied ids.
    Non-CVE ids (e.g. GHSA-…) are skipped — the threat-intel sources
    are keyed by CVE id."""
    found: set[str] = set()
    for (advisory_id,) in db.execute(select(AdvisoryCache.advisory_id).distinct()):
        found.add(advisory_id)
    for (advisory_id,) in db.execute(select(VulnerabilityFinding.advisory_id).distinct()):
        found.add(advisory_id)
    for cve_id in extra:
        found.add(cve_id)
    out: list[str] = []
    for raw in sorted(found):
        try:
            out.append(normalize_cve_id(str(raw)))
        except ValueError:
            continue
    return out


def _store(db, source: str, key: str, payload: dict,
           source_version: str | None = None,
           sha256: str | None = None) -> None:
    row = db.get(ThreatIntelCache, (source, key))
    if row is None:
        db.add(ThreatIntelCache(source=source, key=key, payload=payload,
                                fetched_at=time.time(),
                                source_version=source_version, sha256=sha256))
    else:
        row.payload = payload
        row.fetched_at = time.time()
        row.source_version = source_version
        row.sha256 = sha256


def _payload_sha256(payload: dict) -> str:
    return hashlib.sha256(
        json.dumps(payload, sort_keys=True).encode("utf-8")).hexdigest()


def _audit_failure(session_factory, actor, source: str, error: Exception) -> None:
    # Fresh session: the source's own session rolled back, so the
    # failure audit must not live in it.
    try:
        with session_factory() as db:
            audit(db, actor, "threat_intel.refresh.failed", source,
                  {"error": str(error)})
            db.commit()
    except Exception:  # noqa: BLE001 — the audit must never fail the job
        logger.exception("threat-intel failure audit failed for %s", source)


def _refresh_kev(session_factory, cve_ids, actor) -> dict:
    # Fetch + validate first (inside fetch_catalog); store only after.
    catalog = kev.fetch_catalog()
    stored = 0
    with session_factory() as db:
        _store(db, "kev", "catalog",
               {"catalog_version": catalog["catalog_version"],
                "date_released": catalog["date_released"],
                "count": catalog["count"],
                "entries": catalog["entries"]},
               source_version=catalog["catalog_version"],
               sha256=catalog["sha256"])
        stored += 1
        audit(db, actor, "threat_intel.refresh.completed", "kev",
              {"stored": stored, "source_version": catalog["catalog_version"],
               "sha256": catalog["sha256"]})
        db.commit()
    return {"status": "refreshed", "stored": stored,
            "source_version": catalog["catalog_version"],
            "sha256": catalog["sha256"], "fetched_at": catalog["fetched_at"]}


def _refresh_epss(session_factory, cve_ids, actor) -> dict:
    bulk = epss.fetch_bulk()
    stored = 0
    with session_factory() as db:
        _store(db, "epss", "bulk",
               {"model_version": bulk["model_version"],
                "score_date": bulk["score_date"],
                "rows": bulk["rows"],
                "gz_bytes": bulk["gz_bytes"],
                "sha256": bulk["sha256"]},
               source_version=bulk["model_version"],
               sha256=bulk["sha256"])
        stored += 1
        for cve_id in cve_ids:
            entry = bulk["scores"].get(cve_id)
            if entry is None:
                continue
            _store(db, "epss", cve_id,
                   {"epss": entry["epss"], "percentile": entry["percentile"]},
                   source_version=bulk["model_version"],
                   sha256=bulk["sha256"])
            stored += 1
        audit(db, actor, "threat_intel.refresh.completed", "epss",
              {"stored": stored, "source_version": bulk["model_version"],
               "sha256": bulk["sha256"]})
        db.commit()
    return {"status": "refreshed", "stored": stored,
            "source_version": bulk["model_version"],
            "sha256": bulk["sha256"], "fetched_at": bulk["fetched_at"]}


def _attack_compact_index(parsed: dict) -> dict:
    """One-pass compact index: techniques by T-id + mitigations by
    technique STIX id + counts. The raw 49 MB bundle is never stored."""
    mitigations: dict[str, list[str]] = {}
    for rel in parsed["relationships"]:
        if rel.get("relationship_type") != "mitigates":
            continue
        action = parsed["by_stix_id"].get(rel.get("source_ref", ""))
        if action is None or action.get("type") != "course-of-action":
            continue
        mitigations.setdefault(rel.get("target_ref", ""), []).append(
            action.get("name", ""))
    techniques = {}
    for external_id, obj in parsed["techniques"].items():
        techniques[external_id] = {
            "name": obj.get("name"),
            "tactics": attack.tactics(obj),
            "platforms": obj.get("x_mitre_platforms", []),
            "stix_id": obj.get("id"),
        }
    return {
        "spec_version": parsed["spec_version"],
        "bundle_id": parsed["bundle_id"],
        "objects": parsed["objects"],
        "by_type": parsed["by_type"],
        "revoked_excluded": parsed["revoked_excluded"],
        "deprecated_excluded": parsed["deprecated_excluded"],
        "techniques": techniques,
        "mitigations": mitigations,
    }


def _refresh_attack(session_factory, cve_ids, actor, pin: str | None = None) -> dict:
    pin = pin or attack_pin()
    url = (f"https://raw.githubusercontent.com/mitre/cti/{pin}/"
           "enterprise-attack/enterprise-attack.json")
    raw = fetch_bytes(url, timeout=180, max_bytes=100 * 1024 * 1024)
    digest = hashlib.sha256(raw).hexdigest()
    parsed = attack.parse_bundle(raw)
    index = _attack_compact_index(parsed)
    fetched_at = time.time()
    with session_factory() as db:
        _store(db, "attack", pin, index, source_version=pin, sha256=digest)
        audit(db, actor, "threat_intel.refresh.completed", "attack",
              {"stored": 1, "source_version": pin, "sha256": digest,
               "objects": parsed["objects"]})
        db.commit()
    return {"status": "refreshed", "stored": 1, "source_version": pin,
            "sha256": digest,
            "fetched_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(fetched_at))}


def verify_attack_pin(session_factory, pin: str | None = None) -> dict:
    """Re-fetch the bundle at the pinned commit and compare its sha256
    to the stored row. True only when the stored bundle is exactly the
    pinned commit's file."""
    pin = pin or attack_pin()
    url = (f"https://raw.githubusercontent.com/mitre/cti/{pin}/"
           "enterprise-attack/enterprise-attack.json")
    raw = fetch_bytes(url, timeout=180, max_bytes=100 * 1024 * 1024)
    digest = hashlib.sha256(raw).hexdigest()
    with session_factory() as db:
        row = db.get(ThreatIntelCache, ("attack", pin))
    stored = row.sha256 if row is not None else None
    return {"pin": pin, "fetched_sha256": digest, "stored_sha256": stored,
            "match": stored is not None and stored == digest,
            "expected_sha256": ATTACK_PINNED_SHA256 if pin == ATTACK_PINNED_COMMIT else None}


def _refresh_nvd(session_factory, cve_ids, actor, api_key=None,
                 pacer: Pacer | None = None) -> dict:
    if not cve_ids:
        return {"status": "skipped", "stored": 0, "reason": "no CVE ids known"}
    interval = (NVD_MIN_INTERVAL_KEYED_SECONDS if api_key
                else NVD_MIN_INTERVAL_SECONDS)
    pacer = pacer or Pacer(interval)
    stored = 0
    failed: list[dict] = []
    with session_factory() as db:
        for cve_id in cve_ids:
            pacer.wait()
            try:
                record = cve_records.nvd_record(cve_id, api_key=api_key)
            except (FetchError, SchemaError) as exc:
                failed.append({"cve": cve_id, "error": str(exc)})
                continue
            if record is None:
                continue  # no NVD record: unknown, not an error; store nothing
            payload = dict(record)
            _store(db, "nvd", cve_id, payload,
                   source_version=record.get("last_modified"),
                   sha256=_payload_sha256(payload))
            stored += 1
            db.commit()  # per CVE: an error later must not roll back these
        audit(db, actor, "threat_intel.refresh.completed", "nvd",
              {"stored": stored, "failed": len(failed),
               "rate": "50 requests / 30 s (keyed)" if api_key
                       else "5 requests / 30 s (unauthenticated)"})
        db.commit()
    if stored == 0 and failed:
        raise FetchError(f"NVD refresh stored nothing; first failure: {failed[0]}")
    result: dict = {"status": "refreshed", "stored": stored,
                    "rate": "50 requests / 30 s (keyed)" if api_key
                            else "5 requests / 30 s (unauthenticated)"}
    if failed:
        result["failed_cves"] = failed
    return result


def _refresh_cve_org(session_factory, cve_ids, actor) -> dict:
    if not cve_ids:
        return {"status": "skipped", "stored": 0, "reason": "no CVE ids known"}
    stored = 0
    failed: list[dict] = []
    with session_factory() as db:
        for cve_id in cve_ids:
            try:
                record = cve_records.cve_org_record(cve_id)
            except (FetchError, SchemaError) as exc:
                failed.append({"cve": cve_id, "error": str(exc)})
                continue
            if record is None:
                continue  # no CVE.org record: unknown, not an error
            payload = dict(record)
            _store(db, "cve_org", cve_id, payload,
                   source_version=record.get("date_updated"),
                   sha256=_payload_sha256(payload))
            stored += 1
            db.commit()  # per CVE, as in _refresh_nvd
        audit(db, actor, "threat_intel.refresh.completed", "cve_org",
              {"stored": stored, "failed": len(failed)})
        db.commit()
    if stored == 0 and failed:
        raise FetchError(f"CVE.org refresh stored nothing; first failure: {failed[0]}")
    result: dict = {"status": "refreshed", "stored": stored}
    if failed:
        result["failed_cves"] = failed
    return result


def refresh_all(session_factory, *, sources=SOURCES, cve_ids=(), actor=None,
                attack_pin_value: str | None = None,
                nvd_api_key_value: str | None = None,
                progress=None) -> dict:
    """Refresh each source; one source's failure never aborts the others.

    Returns {"sources": {name: result}, ...}. A result is "refreshed",
    "failed" (nothing stored, last-good survives) or "skipped" (no CVE
    ids for a per-CVE source). `cve_ids` are extra ids beyond the ones
    collected from the advisory cache and the findings.
    """
    wanted = tuple(sources or SOURCES)
    unknown = [s for s in wanted if s not in SOURCES]
    if unknown:
        raise ValueError(f"unknown threat-intel source(s): {unknown}")
    results: dict = {}
    cve_list: list[str] = []
    if any(s in ("epss", "nvd", "cve_org") for s in wanted):
        with session_factory() as db:
            cve_list = collect_cve_ids(db, extra=cve_ids)
    for index, source in enumerate(wanted):
        if progress is not None:
            progress(source, index, len(wanted), "starting")
        try:
            if source == "kev":
                result = _refresh_kev(session_factory, cve_list, actor)
            elif source == "epss":
                result = _refresh_epss(session_factory, cve_list, actor)
            elif source == "attack":
                result = _refresh_attack(session_factory, cve_list, actor,
                                         pin=attack_pin_value)
            elif source == "nvd":
                result = _refresh_nvd(session_factory, cve_list, actor,
                                      api_key=(nvd_api_key_value if nvd_api_key_value is not None
                                               else nvd_api_key()))
            elif source == "cve_org":
                result = _refresh_cve_org(session_factory, cve_list, actor)
            else:  # pragma: no cover — guarded by the check above
                raise ValueError(f"unknown threat-intel source: {source}")
        except (FetchError, SchemaError, ValueError, RuntimeError) as exc:
            result = {"status": "failed", "stored": 0, "error": str(exc)}
            _audit_failure(session_factory, actor, source, exc)
        results[source] = result
        if progress is not None:
            progress(source, index + 1, len(wanted), result["status"])
    return {"sources": results,
            "cve_count": len(cve_list),
            "finished_at": time.time()}
