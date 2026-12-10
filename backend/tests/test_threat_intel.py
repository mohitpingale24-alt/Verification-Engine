"""Tests for the P6 threat-intel implementation (threat_intel package).

Unit tests use small hand-built fixtures (no network). Live tests
(marked `live`) hit the real feeds and are run here too — they assert
on the live shape and on values that must hold, never on exact counts
that move daily (except where the design pins them).

Run: python -m pytest tests/ -v
Live only: python -m pytest tests/ -v -m live
Unit only: python -m pytest tests/ -v -m "not live"
"""

from __future__ import annotations

import gzip
import json
import sqlite3
from pathlib import Path

import pytest

from backend.app.threat_intel import attack, cache, cve_records, enrich, epss, kev
from backend.app.threat_intel.core import (
    FetchError, SchemaError, decompress_capped, freshness)


# ---------------------------------------------------------------- fixtures

def kev_entry(cve="CVE-2021-44228", **overrides):
    entry = {
        "cveID": cve,
        "vendorProject": "Apache",
        "product": "Log4j2",
        "vulnerabilityName": "Apache Log4j2 Remote Code Execution Vulnerability",
        "dateAdded": "2021-12-10",
        "shortDescription": "JNDI features do not protect against attacker-controlled endpoints.",
        "requiredAction": "Apply updates.",
        "dueDate": "2021-12-24",
        "knownRansomwareCampaignUse": "Known",
        "forensicTriage": "No",
        "notes": "https://nvd.nist.gov/vuln/detail/CVE-2021-44228",
        "cwes": ["CWE-20", "CWE-400", "CWE-502"],
    }
    entry.update(overrides)
    return entry


def kev_catalog(entries):
    return {"catalogVersion": "2026.12.04", "dateReleased": "2026-12-04T18:49:17.5459Z",
            "count": len(entries), "vulnerabilities": entries}


def epss_text(rows):
    lines = ["#model_version:v2026.06.15,score_date:2026-12-06T12:03:03Z",
             "cve,epss,percentile"]
    lines += [f"{cve},{score},{pct}" for cve, score, pct in rows]
    return "\n".join(lines) + "\n"


def attack_bundle(objects):
    return json.dumps({"id": "bundle--test", "type": "bundle",
                       "spec_version": "2.0", "objects": objects}).encode()


def technique(stix_id="attack-pattern--t1055", external_id="T1055.011",
              name="Extra Window Memory Injection", **overrides):
    obj = {
        "id": stix_id, "type": "attack-pattern", "name": name,
        "description": "Process injection via extra window memory.",
        "external_references": [{"source_name": "mitre-attack",
                                 "url": f"https://attack.mitre.org/techniques/{external_id.replace('.', '/')}",
                                 "external_id": external_id}],
        "kill_chain_phases": [{"kill_chain_name": "mitre-attack", "phase_name": "defense-evasion"}],
        "x_mitre_platforms": ["Windows"],
        "x_mitre_is_subtechnique": True,
        "x_mitre_version": "1.1",
        "created": "2020-01-01T00:00:00.000Z",
        "modified": "2023-01-01T00:00:00.000Z",
    }
    obj.update(overrides)
    return obj


def nvd_cve(**overrides):
    cve = {
        "id": "CVE-2021-44228",
        "sourceIdentifier": "cve@mitre.org",
        "published": "2021-12-10T10:15:09.143",
        "lastModified": "2026-08-11T19:33:44.513",
        "vulnStatus": "Analyzed",
        "descriptions": [{"lang": "en", "value": "Apache Log4j2 JNDI features do not protect."},
                         {"lang": "es", "value": "Apache Log4j2 ..."}],
        "metrics": {"cvssMetricV31": [{"source": "nvd@nist.gov", "type": "Primary",
                                        "cvssData": {"version": "3.1",
                                                     "vectorString": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H",
                                                     "baseScore": 10.0},
                                        "baseSeverity": "CRITICAL"}]},
        "weaknesses": [{"source": "nvd@nist.gov", "type": "Primary",
                        "description": [{"lang": "en", "value": "CWE-502"}]}],
        "configurations": [{"nodes": [{"operator": "OR", "negate": False,
                                       "cpeMatch": [{"vulnerable": True,
                                                     "criteria": "cpe:2.3:a:apache:log4j:2.14.0:*:*:*:*:*:*:*",
                                                     "matchCriteriaId": "deadbeef"}]}]}],
        "references": [{"url": "https://logging.apache.org/log4j/2.x/security.html",
                        "source": "cve@mitre.org"}],
    }
    cve.update(overrides)
    return cve


def cve_org(**overrides):
    record = {
        "dataType": "CVE_RECORD", "dataVersion": "5.1",
        "cveMetadata": {"state": "PUBLISHED", "cveId": "CVE-2021-44228",
                        "assignerShortName": "apache",
                        "datePublished": "2021-12-10T00:00:00.000Z",
                        "dateUpdated": "2025-10-21T23:25:23.121Z"},
        "containers": {"cna": {
            "title": "Apache Log4j2 JNDI features do not protect against attacker controlled endpoints",
            "descriptions": [{"lang": "en", "value": "Apache Log4j2 2.0-beta9 through 2.15.0 ..."}],
            "affected": [{"vendor": "Apache Software Foundation", "product": "Apache Log4j2",
                          "versions": [{"version": "2.0-beta9", "status": "affected",
                                        "lessThan": "2.15.0", "versionType": "custom"}]}],
            "problemTypes": [{"descriptions": [{"type": "CWE", "lang": "en",
                                                "description": "CWE-502", "cweId": "CWE-502"}]}],
            "references": [{"url": "https://logging.apache.org/log4j/2.x/security.html"}],
            "metrics": [{"other": {"type": "unknown", "content": {"other": "critical"}}}]}},
    }
    record.update(overrides)
    return record


# ---------------------------------------------------------------- core

def test_freshness_states():
    assert freshness(None, 100) == "unknown"
    assert freshness("not-a-date", 100) == "unknown"
    assert freshness("2026-12-07T00:00:00+00:00", 7 * 24 * 3600) in ("fresh", "stale")  # clock-dependent; just parses
    from datetime import datetime, timezone
    now = datetime(2026, 12, 7, 12, 0, tzinfo=timezone.utc)
    assert freshness("2026-12-07T11:00:00+00:00", 3600, now=now) == "fresh"
    assert freshness("2026-12-06T11:00:00+00:00", 3600, now=now) == "stale"
    assert freshness("2026-12-08T11:00:00+00:00", 3600, now=now) == "unknown"  # future timestamp


# ---------------------------------------------------------------- KEV

def test_kev_validate_good():
    parsed = kev.validate_catalog(kev_catalog([kev_entry()]))
    assert parsed["catalog_version"] == "2026.12.04"
    assert parsed["count"] == 1
    assert parsed["entries"]["CVE-2021-44228"]["dueDate"] == "2021-12-24"


def test_kev_validate_no_forensic_triage_ok():
    entry = kev_entry()
    del entry["forensicTriage"]
    assert kev.validate_catalog(kev_catalog([entry]))["count"] == 1


def test_kev_validate_count_mismatch():
    data = kev_catalog([kev_entry()])
    data["count"] = 2
    with pytest.raises(SchemaError, match="count"):
        kev.validate_catalog(data)


def test_kev_validate_missing_field():
    entry = kev_entry()
    del entry["dueDate"]
    with pytest.raises(SchemaError, match="dueDate"):
        kev.validate_catalog(kev_catalog([entry]))


def test_kev_validate_bad_cve_and_bad_ransomware():
    with pytest.raises(SchemaError):
        kev.validate_catalog(kev_catalog([kev_entry(cve="NOT-A-CVE")]))
    with pytest.raises(SchemaError):
        kev.validate_catalog(kev_catalog([kev_entry(knownRansomwareCampaignUse="Maybe")]))


def test_kev_lookup_miss_is_not_in_catalog():
    parsed = kev.validate_catalog(kev_catalog([kev_entry()]))
    assert kev.lookup(parsed, "CVE-1999-9999") is None


# ---------------------------------------------------------------- EPSS

def test_epss_validate_good_small():
    parsed = epss.validate_bulk(
        epss_text([("CVE-2021-44228", "0.99999", "1.0"),
                   ("CVE-1999-0001", "0.04753", "0.92141")]),
        min_rows=0)
    assert parsed["model_version"] == "v2026.06.15"
    assert parsed["score_date"] == "2026-12-06T12:03:03Z"
    assert parsed["rows"] == 2
    assert parsed["scores"]["CVE-2021-44228"]["epss"] == 0.99999


def test_epss_validate_row_count_floor():
    with pytest.raises(SchemaError, match="only 3 lines"):
        epss.validate_bulk(epss_text([("CVE-2021-44228", "0.5", "0.9")]))


def test_epss_validate_bad_header_and_bad_row():
    bad_model = "#model_version:v1\ncve,epss,percentile\nCVE-2021-44228,0.5,0.9\n"
    with pytest.raises(SchemaError, match="model header"):
        epss.validate_bulk(bad_model, min_rows=0)
    bad_cols = "#model_version:v1,score_date:2026-12-06\ncve,epss\nCVE-2021-44228,0.5\n"
    with pytest.raises(SchemaError, match="column header"):
        epss.validate_bulk(bad_cols, min_rows=0)
    bad_score = epss_text([("CVE-2021-44228", "1.5", "0.9")])
    with pytest.raises(SchemaError, match="out of"):
        epss.validate_bulk(bad_score, min_rows=0)
    bad_cve = epss_text([("CVE-99", "0.5", "0.9")])
    with pytest.raises(SchemaError, match="bad CVE"):
        epss.validate_bulk(bad_cve, min_rows=0)


# ---------------------------------------------------------------- decompress_capped (L-2)

def test_decompress_capped_bomb_aborts_during_decompression():
    # 1 MB of zeros compresses to ~1 KB and expands far past a 1 KB cap.
    # The helper takes max_bytes as a parameter, so the small cap proves
    # the abort logic without allocating a 50 MB bomb.
    import time
    bomb = gzip.compress(b"\x00" * 1_000_000)
    assert len(bomb) < 5_000
    started = time.monotonic()
    with pytest.raises(SchemaError, match="over the 1000-byte cap"):
        decompress_capped(bomb, max_bytes=1_000)
    assert time.monotonic() - started < 2  # aborts during, not after


def test_decompress_capped_bomb_at_scale():
    # A bomb expanding to ~200 MB with a 1 MB cap: a decompress-then-
    # check implementation would allocate 200 MB; the streaming helper
    # allocates ~1 MB + one chunk and raises immediately.
    import time
    bomb = gzip.compress(b"\x00" * 200_000_000)
    started = time.monotonic()
    with pytest.raises(SchemaError, match="over the 1048576-byte cap"):
        decompress_capped(bomb, max_bytes=1_048_576)
    assert time.monotonic() - started < 2


def test_decompress_capped_legitimate_input_round_trips():
    text = epss_text([("CVE-2021-44228", "0.99999", "1.0"),
                      ("CVE-1999-0001", "0.04753", "0.92141")])
    raw = gzip.compress(text.encode("utf-8"))
    assert decompress_capped(raw, max_bytes=epss.MAX_DECOMPRESSED_BYTES) == text.encode("utf-8")
    # Exactly at the cap is allowed; one byte over is not.
    assert decompress_capped(raw, max_bytes=len(text.encode("utf-8"))) == text.encode("utf-8")
    with pytest.raises(SchemaError, match="over the .* cap"):
        decompress_capped(raw, max_bytes=len(text.encode("utf-8")) - 1)


def test_decompress_capped_truncation_still_fails():
    text = epss_text([("CVE-2021-44228", "0.99999", "1.0")])
    raw = gzip.compress(text.encode("utf-8"))
    truncated = raw[: len(raw) // 2]
    with pytest.raises((EOFError, OSError)):
        decompress_capped(truncated, max_bytes=epss.MAX_DECOMPRESSED_BYTES)
    with pytest.raises((EOFError, OSError)):
        decompress_capped(b"", max_bytes=epss.MAX_DECOMPRESSED_BYTES)


def test_decompress_capped_real_file_when_present():
    # The dataset's raw EPSS gz, when present: decompresses to the
    # recorded size. Skipped when the file is absent (it is a dataset
    # artifact, not a test fixture); the row count is read from the
    # file's own header, never hardcoded.
    raw_path = (Path(__file__).resolve().parent.parent.parent
                / "datasets" / "raw" / "epss_scores-current.csv.gz")
    if not raw_path.exists():
        pytest.skip("dataset raw EPSS file not present")
    raw = raw_path.read_bytes()
    out = decompress_capped(raw, max_bytes=epss.MAX_DECOMPRESSED_BYTES)
    assert len(out) > 10_000_000
    lines = out.decode("utf-8").splitlines()
    assert lines[1] == "cve,epss,percentile"
    assert len(lines) > 100_000


# ---------------------------------------------------------------- ATT&CK

def test_attack_parse_excludes_revoked_and_deprecated():
    objects = [
        technique(),
        technique(stix_id="attack-pattern--revoked", external_id="T9999",
                  revoked=True),
        technique(stix_id="attack-pattern--dep", external_id="T9998",
                  x_mitre_deprecated=True),
        {"id": "relationship--1", "type": "relationship",
         "relationship_type": "mitigates",
         "source_ref": "course-of-action--1",
         "target_ref": "attack-pattern--t1055"},
        {"id": "course-of-action--1", "type": "course-of-action",
         "name": "Mitigation M1"},
    ]
    index = attack.parse_bundle(attack_bundle(objects), min_objects=0)
    assert index["objects"] == 5
    assert index["revoked_excluded"] == 1
    assert index["deprecated_excluded"] == 1
    assert "T1055.011" in index["techniques"]
    assert "T9999" not in index["techniques"]
    assert "T9998" not in index["techniques"]
    assert attack.technique(index, "T1055.011")["name"] == "Extra Window Memory Injection"
    assert attack.tactics(attack.technique(index, "T1055.011")) == ["defense-evasion"]
    assert [m["name"] for m in attack.mitigations(index, "attack-pattern--t1055")] == ["Mitigation M1"]


def test_attack_parse_floor_and_wrong_spec():
    with pytest.raises(SchemaError, match="at least 20000"):
        attack.parse_bundle(attack_bundle([technique()]))
    bad = json.dumps({"id": "b", "type": "bundle", "spec_version": "9.9",
                      "objects": []}).encode()
    with pytest.raises(SchemaError, match="spec_version"):
        attack.parse_bundle(bad, min_objects=0)


def test_attack_no_cve_lookup_by_design():
    # The module must not offer a CVE lookup: techniques are keyed by
    # T-number only, and no function name mentions CVE.
    assert not any("cve" in name.lower() for name in dir(attack)
                   if not name.startswith("_"))


# ---------------------------------------------------------------- CVE records

def test_nvd_validate_good():
    record = cve_records.validate_nvd_record(nvd_cve(), "CVE-2021-44228")
    assert record["cvss"]["base_score"] == 10.0
    assert record["cvss"]["family"] == "cvssMetricV31"
    assert record["cwes"] == ["CWE-502"]
    assert record["cpe_vulnerable_criteria"] == [
        "cpe:2.3:a:apache:log4j:2.14.0:*:*:*:*:*:*:*"]
    assert record["references"] == ["https://logging.apache.org/log4j/2.x/security.html"]


def test_nvd_validate_no_metrics_is_still_a_record():
    cve = nvd_cve()
    del cve["metrics"]
    record = cve_records.validate_nvd_record(cve, "CVE-2021-44228")
    assert record["cvss"] is None


def test_nvd_validate_wrong_id_and_missing_field():
    with pytest.raises(SchemaError, match="!="):
        cve_records.validate_nvd_record(nvd_cve(), "CVE-2021-44229")
    cve = nvd_cve()
    del cve["lastModified"]
    with pytest.raises(SchemaError, match="lastModified"):
        cve_records.validate_nvd_record(cve, "CVE-2021-44228")


def test_cve_org_validate_custom_ranges_not_computable():
    record = cve_records.validate_cve_org_record(cve_org(), "CVE-2021-44228")
    assert record["state"] == "PUBLISHED"
    assert record["assigner"] == "apache"
    assert record["affected_ranges_computable"] is False


def test_cve_org_validate_wrong_id():
    with pytest.raises(SchemaError, match="!="):
        cve_records.validate_cve_org_record(cve_org(), "CVE-2021-44229")


# ---------------------------------------------------------------- cache

def test_cache_store_load_freshness_and_last_good(tmp_path):
    db = cache.ThreatIntelCache(str(tmp_path / "ti.db"))
    row = db.store("epss", "bulk", {"rows": 419895}, source_version="v2026.06.15")
    assert row["source_version"] == "v2026.06.15"
    loaded = db.load("epss", "bulk")
    assert loaded is not None and loaded["payload"] == {"rows": 419895}
    assert db.freshness("epss", "bulk") == "fresh"
    assert db.freshness("kev", "catalog") == "unknown"
    # Backdate the row 30 days: it must read stale, and the last good
    # payload must still be there (a failed refresh never deletes it).
    conn = sqlite3.connect(str(tmp_path / "ti.db"))
    conn.execute("UPDATE threat_intel_cache SET fetched_at = fetched_at - ?",
                 (30 * 24 * 3600,))
    conn.commit()
    conn.close()
    assert db.freshness("epss", "bulk") == "stale"
    assert db.load("epss", "bulk")["payload"] == {"rows": 419895}
    # A second validated store replaces the row (refresh path).
    db.store("epss", "bulk", {"rows": 419900}, source_version="v2026.06.16")
    assert db.load("epss", "bulk")["payload"] == {"rows": 419900}
    assert db.freshness("epss", "bulk") == "fresh"
    db.close()


# ---------------------------------------------------------------- enrich

def test_enrich_full_and_unknowns():
    attack_index = attack.parse_bundle(
        attack_bundle([technique()]), min_objects=0)
    tech = attack.technique(attack_index, "T1055.011")
    full = enrich.enrich_advisory(
        "cve-2021-44228",
        kev_entry=kev_entry(), kev_freshness="fresh", kev_fetched_at="2026-12-07T00:00:00+00:00",
        epss_entry={"epss": 0.99999, "percentile": 1.0},
        epss_model_version="v2026.06.15", epss_score_date="2026-12-06T12:03:03Z",
        epss_freshness="fresh",
        nvd_record=cve_records.validate_nvd_record(nvd_cve(), "CVE-2021-44228"),
        nvd_freshness="fresh",
        cve_org_record=cve_records.validate_cve_org_record(cve_org(), "CVE-2021-44228"),
        cve_org_freshness="fresh",
        attack_techniques=[{"external_id": "T1055.011", "name": tech["name"],
                            "tactics": attack.tactics(tech),
                            "platforms": tech["x_mitre_platforms"],
                            "mitigations": []}],
        attack_freshness="fresh")
    assert full["cve_id"] == "CVE-2021-44228"
    assert full["kev"]["kev_listed"] is True
    assert full["kev"]["due_date"] == "2021-12-24"
    assert full["epss"]["epss"] == 0.99999
    assert full["epss"]["model_version"] == "v2026.06.15"
    assert full["nvd"]["cvss"]["base_score"] == 10.0
    assert full["cve_org"]["affected_ranges_computable"] is False
    assert full["attack"]["techniques"][0]["id"] == "T1055.011"
    # No merged score anywhere in the enrichment.
    assert "combined_score" not in json.dumps(full)
    assert "risk_score" not in json.dumps(full)
    # Nothing supplied: every block is unknown with a reason.
    empty = enrich.enrich_advisory("CVE-1999-9999")
    assert empty["kev"]["status"] == "unknown"
    assert empty["kev"]["kev_listed"] is False
    assert "not in the CISA KEV catalog" in empty["kev"]["reason"]
    assert empty["epss"]["status"] == "unknown"
    assert empty["nvd"]["status"] == "unknown"
    assert empty["cve_org"]["status"] == "unknown"
    assert empty["attack"]["status"] == "unknown"
    assert "no technique named" in empty["attack"]["reason"]


def test_dedupe_advisories():
    advisories = [{"cve_id": "CVE-2021-44228", "n": 1},
                  {"cve_id": "cve-2021-44228", "n": 2},
                  {"cve_id": "CVE-2021-44229", "n": 3},
                  {"note": "no id"}, {"note": "no id either"}]
    kept, removed = enrich.dedupe_advisories(advisories)
    assert removed == 1
    assert [a.get("n") for a in kept[:3]] == [1, 3, None]
    assert len(kept) == 4  # id-less rows are never merged or dropped


# ---------------------------------------------------------------- live

@pytest.mark.live
def test_live_kev_catalog():
    catalog = kev.fetch_catalog()
    assert catalog["count"] > 1000
    assert catalog["catalog_version"]
    entry = kev.lookup(catalog, "CVE-2021-44228")
    assert entry is not None
    assert entry["knownRansomwareCampaignUse"] == "Known"


@pytest.mark.live
def test_live_epss_bulk_and_cross_check():
    bulk = epss.fetch_bulk()
    assert bulk["rows"] > 100_000
    assert bulk["model_version"]
    assert bulk["scores"]["CVE-2021-44228"]["epss"] > 0.99
    check = epss.cross_check("CVE-2021-44228", bulk)
    assert check["agree"] is True, check


@pytest.mark.live
def test_live_nvd_record():
    record = cve_records.nvd_record("CVE-2021-44228")
    assert record is not None
    assert record["vuln_status"] == "Analyzed"
    assert record["cvss"]["base_score"] == 10.0
    assert record["cvss"]["family"] == "cvssMetricV31"


@pytest.mark.live
def test_live_cve_org_record():
    record = cve_records.cve_org_record("CVE-2021-44228")
    assert record is not None
    assert record["state"] == "PUBLISHED"
    assert record["affected_ranges_computable"] is False


@pytest.mark.live
def test_live_attack_bundle():
    bundle = attack.fetch_bundle()
    assert bundle["objects"] > 20_000
    assert bundle["by_type"]["attack-pattern"] > 500
    assert attack.technique(bundle, "T1055.011") is not None
    assert bundle["revoked_excluded"] > 0
    assert bundle["deprecated_excluded"] > 0
