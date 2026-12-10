"""Advisory enrichment — attribution by CVE id, dedupe, provenance.

The join key everywhere is the CVE id. Each source contributes its own
block carrying its values plus fetched_at, freshness, and the source's
own version/date — or an explicit unknown block with a reason. There
is no merged score: KEV membership, EPSS probability, CVSS, and
ATT&CK context are four different kinds of fact, shown side by side.

ATT&CK attaches only where a technique id is already named (passed in
as technique_ids, resolved through the attack index). No name matching,
no keyword matching, no technique inferred from a CVE.
"""

from __future__ import annotations

import re

_CVE_RE = re.compile(r"^CVE-\d{4}-\d{4,7}$", re.IGNORECASE)


def normalize_cve_id(cve_id: str) -> str:
    """Upper-case, stripped CVE id; raises ValueError when malformed."""
    normalized = (cve_id or "").strip().upper()
    if not _CVE_RE.match(normalized):
        raise ValueError(f"bad CVE id {cve_id!r}")
    return normalized


def dedupe_advisories(advisories: list[dict]) -> tuple[list[dict], int]:
    """Dedupe advisory dicts by CVE id (case-insensitive), keeping first.

    Returns (deduped list, duplicates removed). An advisory without a
    usable CVE id is kept once under its own position — it is never
    silently dropped, and it is never merged with another id-less row.
    """
    seen: set[str] = set()
    kept: list[dict] = []
    removed = 0
    for advisory in advisories:
        raw = advisory.get("cve_id") or advisory.get("id") or ""
        try:
            key = normalize_cve_id(str(raw))
        except ValueError:
            kept.append(advisory)
            continue
        if key in seen:
            removed += 1
            continue
        seen.add(key)
        kept.append(advisory)
    return kept, removed


def _unknown(reason: str) -> dict:
    return {"status": "unknown", "reason": reason}


def enrich_advisory(cve_id: str, *, kev_entry: dict | None = None,
                    kev_freshness: str = "unknown",
                    kev_fetched_at: str | None = None,
                    epss_entry: dict | None = None,
                    epss_model_version: str | None = None,
                    epss_score_date: str | None = None,
                    epss_freshness: str = "unknown",
                    epss_fetched_at: str | None = None,
                    nvd_record: dict | None = None,
                    nvd_freshness: str = "unknown",
                    cve_org_record: dict | None = None,
                    cve_org_freshness: str = "unknown",
                    attack_techniques: list[dict] | None = None,
                    attack_freshness: str = "unknown") -> dict:
    """Enrich one advisory (by CVE id) with the four sources' blocks.

    A source argument of None means "no data for this CVE" — the block
    says unknown with the reason, it never invents a value. In
    particular, kev_entry None means "not in the catalog", and the
    block says exactly that.
    """
    cve = normalize_cve_id(cve_id)
    if kev_entry is None:
        kev_block: dict = {**_unknown("not in the CISA KEV catalog"),
                           "kev_listed": False}
    else:
        kev_block = {
            "status": "known",
            "kev_listed": True,
            "date_added": kev_entry.get("dateAdded"),
            "due_date": kev_entry.get("dueDate"),
            "known_ransomware_campaign_use": kev_entry.get("knownRansomwareCampaignUse"),
            "vendor_project": kev_entry.get("vendorProject"),
            "product": kev_entry.get("product"),
            "cwes": kev_entry.get("cwes", []),
        }
    kev_block.update({"freshness": kev_freshness, "fetched_at": kev_fetched_at})
    if epss_entry is None:
        epss_block: dict = {**_unknown("no EPSS score for this CVE")}
    else:
        epss_block = {
            "status": "known",
            "epss": epss_entry["epss"],
            "percentile": epss_entry["percentile"],
            "model_version": epss_model_version,
            "score_date": epss_score_date,
        }
    epss_block.update({"freshness": epss_freshness, "fetched_at": epss_fetched_at})
    if nvd_record is None:
        nvd_block: dict = {**_unknown("no NVD record for this CVE"),
                           "freshness": nvd_freshness}
    else:
        nvd_block = {
            "status": "known",
            "published": nvd_record.get("published"),
            "last_modified": nvd_record.get("last_modified"),
            "vuln_status": nvd_record.get("vuln_status"),
            "description": nvd_record.get("description"),
            "cvss": nvd_record.get("cvss"),
            "cwes": nvd_record.get("cwes", []),
            "cpe_vulnerable_criteria": nvd_record.get("cpe_vulnerable_criteria", []),
            "freshness": nvd_freshness,
        }
    if cve_org_record is None:
        cve_org_block: dict = {**_unknown("no CVE.org record for this CVE"),
                               "freshness": cve_org_freshness}
    else:
        cve_org_block = {
            "status": "known",
            "state": cve_org_record.get("state"),
            "assigner": cve_org_record.get("assigner"),
            "date_published": cve_org_record.get("date_published"),
            "date_updated": cve_org_record.get("date_updated"),
            "title": cve_org_record.get("title"),
            "description": cve_org_record.get("description"),
            "affected_ranges_computable": cve_org_record.get("affected_ranges_computable"),
            "freshness": cve_org_freshness,
        }
    if not attack_techniques:
        attack_block: dict = {**_unknown("no technique named for this finding"),
                              "freshness": attack_freshness}
    else:
        attack_block = {
            "status": "known",
            "techniques": [{
                "id": t.get("external_id"),
                "name": t.get("name"),
                "tactics": t.get("tactics", []),
                "platforms": t.get("platforms", []),
                "mitigations": t.get("mitigations", []),
            } for t in attack_techniques],
            "freshness": attack_freshness,
        }
    return {
        "cve_id": cve,
        "kev": kev_block,
        "epss": epss_block,
        "nvd": nvd_block,
        "cve_org": cve_org_block,
        "attack": attack_block,
    }
