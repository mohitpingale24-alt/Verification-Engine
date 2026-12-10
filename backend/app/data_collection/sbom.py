"""Real SBOM generation and vulnerability scanning.

Generation parses manifests and installed dist-info metadata with the standard
library only. Scanning prefers an installed scanner (grype, trivy, pip-audit)
and otherwise queries the OSV API with a local advisory cache. A scan that
cannot obtain advisory data reports status unknown, never clean.
"""
from __future__ import annotations

import hashlib
import http.client
import json
import re
import shutil
import subprocess
import time
import urllib.error
import urllib.request
from datetime import datetime, timezone
from pathlib import Path

OSV_URL = "https://api.osv.dev/v1/querybatch"
OSV_VULN_URL = "https://api.osv.dev/v1/vulns/{vuln_id}"
ADVISORY_MAX_AGE_SECONDS = 7 * 24 * 3600
# OSV /v1/querybatch accepts a bounded batch; the D2 budget requires no
# single outbound payload to carry more than 100 queries.
OSV_MAX_QUERIES_PER_BATCH = 100
# Bound on full-detail fetches per osv_query call. A scan whose advisory
# detail cannot be fetched inside the bound is unqualified (unknown),
# never silently clean. Enforced by a counter shared across the per-batch
# osv_findings calls inside one osv_query call (see osv_query): a
# per-call counter would reset every 100-component batch and let a
# 250-component scan make 750 fetches without error (N3).
MAX_OSV_DETAIL_FETCHES = 500

_MAX_DIST_INFO_DIRS = 500

from .boundaries import (MAX_MANIFEST_BYTES, MAX_SBOM_FILE_BYTES, MAX_SCAN_OUTPUT_BYTES,
                         MAX_WALK_ENTRIES, guarded_read_text, guarded_walk)
from .limits import (MAX_FIELD_CHARS, MAX_MANIFEST_COMPONENTS,
                     MAX_SBOM_COMPONENTS, DocumentLimitError, cap_list,
                     safe_json_loads, truncate_field, validate_sbom_document)
from .osv_http import _RejectOsvRedirects, open_osv_response as _open_osv_response
from .redact import redact_text

_SEVERITY_BANDS = [(9.0, "critical"), (7.0, "high"), (4.0, "medium"), (0.1, "low")]


def _band(score: float) -> str:
    for threshold, name in _SEVERITY_BANDS:
        if score >= threshold:
            return name
    return "unknown"


# L9 (Phase 6 verdict §4) — CVSS 3.x base-score tables (FIRST
# specification, section 2 "Base Metrics"). Real OSV /v1/vulns records
# carry the score as a VECTOR STRING ("CVSS:3.1/AV:N/AC:H/..."), not a
# number; the old code did float(vector) -> ValueError -> "unknown" for
# every advisory even though the detail fetch worked.
_CVSS3_AV = {"N": 0.85, "A": 0.62, "L": 0.55, "P": 0.2}
_CVSS3_AC = {"L": 0.77, "H": 0.44}
_CVSS3_PR_U = {"N": 0.85, "L": 0.62, "H": 0.27}
_CVSS3_PR_C = {"N": 0.85, "L": 0.68, "H": 0.5}
_CVSS3_UI = {"N": 0.85, "R": 0.62}
_CVSS3_CIA = {"N": 0.0, "L": 0.22, "H": 0.56}


def _cvss3_roundup(value: float) -> float:
    """CVSS Roundup: smallest 1-decimal number >= value (spec §2)."""
    import math

    scaled = math.ceil(value * 100000)
    if scaled % 10000 == 0:
        return scaled / 100000
    return (math.floor(scaled / 10000) + 1) / 10


def _cvss3_base_score(vector: str) -> float | None:
    """Base score (0.0-10.0) for a CVSS:3.0/3.1 vector, else None.

    Returns None for anything unparseable (wrong prefix, unknown metric
    value, missing metric) — the caller falls through to the next
    severity signal instead of inventing a score.
    """
    import math

    try:
        parts = str(vector).strip().split("/")
        if len(parts) != 9 or parts[0] not in ("CVSS:3.0", "CVSS:3.1"):
            return None
        metrics = {}
        for part in parts[1:]:
            key, _, value = part.partition(":")
            metrics[key] = value
        scope = metrics["S"]
        av, ac, ui = _CVSS3_AV[metrics["AV"]], _CVSS3_AC[metrics["AC"]], _CVSS3_UI[metrics["UI"]]
        pr = (_CVSS3_PR_C if scope == "C" else _CVSS3_PR_U)[metrics["PR"]]
        c, i, a = _CVSS3_CIA[metrics["C"]], _CVSS3_CIA[metrics["I"]], _CVSS3_CIA[metrics["A"]]
    except (KeyError, AttributeError, TypeError, ValueError):
        return None
    iss = 1 - ((1 - c) * (1 - i) * (1 - a))
    if scope == "U":
        impact = 6.42 * iss
        if impact <= 0:
            return 0.0
        exploit = 8.22 * av * ac * pr * ui
        return _cvss3_roundup(min(impact + exploit, 10))
    impact = 7.52 * (iss - 0.029) - 3.25 * math.pow(iss * 0.9731 - 0.02, 13)
    if impact <= 0:
        return 0.0
    exploit = 8.22 * av * ac * pr * ui
    return _cvss3_roundup(min(1.08 * (impact + exploit), 10))


def _purl(ecosystem: str, name: str, version: str) -> str:
    kind = {"PyPI": "pypi", "npm": "npm", "Go": "golang", "Maven": "maven", "RubyGems": "gem"}.get(ecosystem, "generic")
    return f"pkg:{kind}/{name}@{version}" if version else f"pkg:{kind}/{name}"


def _component(name, version, ecosystem, digest=None):
    name = truncate_field(name, MAX_FIELD_CHARS).strip() if name is not None else ""
    version = truncate_field(version, MAX_FIELD_CHARS).strip() if version is not None else ""
    if not name:
        return None
    return {"name": name, "version": version, "ecosystem": ecosystem,
            "purl": _purl(ecosystem, name, version), "digest": digest}


def parse_sbom_document_detailed(document):
    """Return (components, error, notes).

    The central D2 component cap (500) applies to both CycloneDX
    ``components`` and SPDX ``packages``: a 10 MB SBOM file can hold tens
    of thousands of tiny components, and the parser must bound what it
    returns. Excess components are dropped and the drop is reported in
    ``notes`` — callers that present coverage (the sbom_import adapter)
    surface the note as a gap, so a truncated import is never reported
    as complete coverage. Field values are truncated to the central
    field-length budget. Shape violations (depth / node count) are
    reported as ``error``, not raised.
    """
    if not isinstance(document, dict):
        return [], "SBOM document must be a JSON object", []
    try:
        notes = validate_sbom_document(document)
    except DocumentLimitError as exc:
        return [], str(exc), []
    components = []
    if document.get("bomFormat") == "CycloneDX":
        raw_items = document.get("components") or []
        items, dropped = cap_list(raw_items if isinstance(raw_items, list) else [],
                                  MAX_SBOM_COMPONENTS)
        for item in items:
            if not isinstance(item, dict):
                continue
            purl = truncate_field(item.get("purl") or "", MAX_FIELD_CHARS)
            ecosystem = "PyPI" if purl.startswith("pkg:pypi/") else "npm" if purl.startswith("pkg:npm/") else "generic"
            digest = None
            for entry in item.get("hashes") or []:
                if isinstance(entry, dict) and entry.get("alg") == "SHA-256":
                    digest = truncate_field(entry.get("content"), MAX_FIELD_CHARS)
            component = _component(truncate_field(item.get("name"), MAX_FIELD_CHARS),
                                   truncate_field(item.get("version"), MAX_FIELD_CHARS),
                                   ecosystem, digest)
            if component:
                component["purl"] = purl or component["purl"]
                components.append(component)
        if dropped:
            notes.append(f"components truncated at the {MAX_SBOM_COMPONENTS} limit; "
                         f"{dropped} components omitted")
        return components, None, notes
    if document.get("spdxVersion") or document.get("SPDXID"):
        raw_items = document.get("packages") or []
        items, dropped = cap_list(raw_items if isinstance(raw_items, list) else [],
                                  MAX_SBOM_COMPONENTS)
        for item in items:
            if not isinstance(item, dict):
                continue
            name = truncate_field(item.get("name") or "", MAX_FIELD_CHARS).strip()
            version = ""
            match = re.search(r"-(\d[\w.+-]*)$", truncate_field(item.get("versionInfo") or "", MAX_FIELD_CHARS))
            version = match.group(1) if match else truncate_field(item.get("versionInfo") or "", MAX_FIELD_CHARS)
            component = _component(name, version, "generic")
            if component:
                components.append(component)
        if dropped:
            notes.append(f"packages truncated at the {MAX_SBOM_COMPONENTS} limit; "
                         f"{dropped} packages omitted")
        return components, None, notes
    return [], "Unsupported SBOM format: expected CycloneDX or SPDX JSON", []


def parse_sbom_document(document):
    """Return (components, error). Accepts CycloneDX and SPDX JSON documents.

    Thin wrapper over parse_sbom_document_detailed: the gate contract is
    (components, error) with error None on a capped parse, so truncation
    notes are available only via the detailed variant (and, for imports,
    as a gap on the discovery result).
    """
    components, error, _notes = parse_sbom_document_detailed(document)
    return components, error


def _parse_requirements(path: Path, components: dict, settings=None, factory=None):
    for line in guarded_read_text(path, limit=MAX_MANIFEST_BYTES,
                                  settings=settings, factory=factory).splitlines():
        if len(components) >= MAX_MANIFEST_COMPONENTS:
            break
        line = line.strip()
        if not line or line.startswith(("#", "-", " ")):
            continue
        match = re.match(r"^([A-Za-z0-9_.\-]+)\s*(?:\[[^\]]*\])?\s*(?:==|~=|>=|<=|>|<|!=)\s*([^\s;,]+)", line)
        if match:
            component = _component(match.group(1), match.group(2), "PyPI")
            if component:
                components[component["purl"]] = component


def _parse_package_json(path: Path, components: dict, settings=None, factory=None):
    try:
        document = safe_json_loads(guarded_read_text(path, limit=MAX_MANIFEST_BYTES,
                                                     settings=settings, factory=factory),
                                   what="package.json")
    except (OSError, ValueError):
        return
    for section in ("dependencies", "devDependencies"):
        for name, version in (document.get(section) or {}).items():
            if len(components) >= MAX_MANIFEST_COMPONENTS:
                return
            clean = re.sub(r"^[\^~>=<\s]+", "", str(version)).split()[0] if version else ""
            component = _component(name, clean, "npm")
            if component:
                components[component["purl"]] = component
    lock = path.parent / "package-lock.json"
    if lock.is_file():
        try:
            locked = safe_json_loads(guarded_read_text(lock, limit=MAX_MANIFEST_BYTES,
                                                       settings=settings, factory=factory),
                                     what="package-lock.json")
        except (OSError, ValueError):
            locked = {}
        for name, info in (locked.get("packages") or {}).items():
            if len(components) >= MAX_MANIFEST_COMPONENTS:
                return
            if not name or name == "" or not isinstance(info, dict) or not info.get("version"):
                continue
            short = name.split("node_modules/")[-1]
            component = _component(short, info["version"], "npm")
            if component:
                components[component["purl"]] = component


def _parse_pyproject(path: Path, components: dict, settings=None, factory=None):
    try:
        import tomllib
    except ImportError:
        return
    try:
        document = tomllib.loads(guarded_read_text(path, limit=MAX_MANIFEST_BYTES,
                                                   settings=settings, factory=factory))
    except (OSError, ValueError):
        return
    dependencies = (document.get("project") or {}).get("dependencies") or []
    for entry in dependencies:
        if len(components) >= MAX_MANIFEST_COMPONENTS:
            break
        match = re.match(r"^([A-Za-z0-9_.\-]+)\s*(?:\[[^\]]*\])?\s*(?:==|~=|>=|<=|>|<|!=)?\s*([^\s;,]*)", str(entry))
        if match:
            component = _component(match.group(1), match.group(2), "PyPI")
            if component:
                components[component["purl"]] = component


def _parse_dist_info(root: Path, components: dict, settings=None, factory=None):
    seen = 0
    for metadata, _reason in guarded_walk(root, settings, factory, limit=MAX_WALK_ENTRIES):
        # N7: the same manifest component cap the other three parsers
        # enforce — without it a directory scan could yield 5,000
        # manifest components plus up to 500 dist-info components.
        if len(components) >= MAX_MANIFEST_COMPONENTS:
            break
        if len(metadata.parts) < 2 or metadata.parent.suffix != ".dist-info" or metadata.name != "METADATA":
            continue
        if seen >= _MAX_DIST_INFO_DIRS:
            break
        seen += 1
        name, version = None, None
        try:
            for line in guarded_read_text(metadata, limit=MAX_MANIFEST_BYTES,
                                          settings=settings, factory=factory).splitlines():
                if line.startswith("Name:"):
                    name = line.split(":", 1)[1].strip()
                elif line.startswith("Version:"):
                    version = line.split(":", 1)[1].strip()
                if name and version:
                    break
        except OSError:
            continue
        component = _component(name, version, "PyPI")
        if component:
            components[component["purl"]] = component


def generate_sbom(target: str, settings=None, factory=None):
    """Build a CycloneDX 1.6 SBOM for a directory or an SBOM file.

    Returns (sbom, components). Raises ValueError when nothing parseable exists.
    Every file read goes through the filesystem layer (boundaries.py).
    """
    path = Path(target)
    if not path.is_absolute():
        raise ValueError("SBOM target must be an absolute path")
    if path.is_file():
        try:
            document = safe_json_loads(guarded_read_text(path, limit=MAX_SBOM_FILE_BYTES,
                                                         settings=settings, factory=factory),
                                       what="SBOM file")
        except ValueError as exc:
            raise ValueError(f"SBOM file could not be parsed: {exc}") from exc
        except OSError as exc:
            raise ValueError(f"SBOM file could not be parsed: {exc}") from exc
        components, error = parse_sbom_document(document)
        if error:
            raise ValueError(error)
        sbom = document if document.get("bomFormat") == "CycloneDX" else _cyclonedx(components, str(path))
        return sbom, components
    if not path.is_dir():
        raise ValueError("SBOM target must be an existing absolute file or directory")
    components = {}
    for name, parser in (("requirements.txt", _parse_requirements), ("package.json", _parse_package_json),
                         ("pyproject.toml", _parse_pyproject)):
        candidate = path / name
        if candidate.is_file():
            parser(candidate, components, settings, factory)
    _parse_dist_info(path, components, settings, factory)
    if not components:
        raise ValueError("No parseable dependency manifests were found under the target directory")
    ordered = sorted(components.values(), key=lambda c: (c["ecosystem"], c["name"].lower()))
    return _cyclonedx(ordered, str(path)), ordered


def _cyclonedx(components, target):
    stamp = datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")
    return {"bomFormat": "CycloneDX", "specVersion": "1.6", "version": 1,
            "metadata": {"timestamp": stamp,
                         "tools": [{"vendor": "CloudSentinel-X", "name": "collection-sbom", "version": "1.0.0"}],
                         "component": {"type": "application", "name": Path(target).name or target,
                                       "bom-ref": "root"}},
            "components": [{"type": "library", "name": c["name"], "version": c["version"],
                            "purl": c["purl"], "bom-ref": c["purl"],
                            **({"hashes": [{"alg": "SHA-256", "content": c["digest"]}]} if c.get("digest") else {})}
                           for c in components]}


def sbom_sha256(sbom: dict) -> str:
    return hashlib.sha256(json.dumps(sbom, sort_keys=True, separators=(",", ":")).encode()).hexdigest()


def detect_scanner():
    """Return (tool, version) for the first installed scanner, else (None, None)."""
    for tool in ("grype", "trivy", "pip-audit", "syft"):
        binary = shutil.which(tool)
        if binary is None:
            continue
        try:
            completed = subprocess.run([binary, "--version"], capture_output=True, text=True, timeout=15)
            version = (completed.stdout or completed.stderr or "").strip().splitlines()
            return tool, version[0][:120] if version else None
        except (OSError, subprocess.TimeoutExpired):
            return tool, None
    return None, None


def _fixed_version(vulnerability: dict):
    fixed = vulnerability.get("fixed") or []
    if isinstance(fixed, list) and fixed:
        return str(fixed[0])
    for affected in vulnerability.get("affected") or []:
        if not isinstance(affected, dict):
            continue
        ranges = affected.get("ranges") or []
        if not ranges or not isinstance(ranges[0], dict):
            continue
        for event in ranges[0].get("events", []) or []:
            if isinstance(event, dict) and "fixed" in event:
                return str(event["fixed"])
    return None


def _severity_of(vulnerability: dict) -> str:
    """Severity band for one OSV vuln record, best signal first.

    L9 (Phase 6 verdict §4): every OSV finding carried "unknown" because
    real detail records score CVSS as a VECTOR STRING, and float(vector)
    always raised. Resolution order, all from the fetched detail itself:
    1. a numeric score string ("7.5", the old stub shape) -> band it;
    2. a CVSS:3.0/3.1 vector -> computed base score -> band it;
    3. the advisory's own severity word in database_specific.severity
       ("CRITICAL"/"HIGH"/"MODERATE"/"LOW", as GHSA records carry it);
    4. "unknown" — never invented. In particular CVSS_V4 vectors and
       CVSS_V2 vectors are NOT scored here (different formulas; a
       hand-rolled V4 scorer would be unverified arithmetic), so a V4/V2
       record without a database_specific word honestly stays unknown.
    """
    entries = vulnerability.get("severity") or []
    if isinstance(entries, list):
        for entry in entries:
            if not isinstance(entry, dict):
                continue
            score = entry.get("score")
            if score is None:
                continue
            try:
                return _band(float(score))
            except (TypeError, ValueError):
                pass
            if isinstance(score, str):
                base = _cvss3_base_score(score)
                if base is not None:
                    return _band(base)
    specific = vulnerability.get("database_specific") or {}
    if isinstance(specific, dict):
        word = str(specific.get("severity") or "").strip().lower()
        if word in ("critical", "high", "moderate", "medium", "low"):
            return {"moderate": "medium"}.get(word, word)
    return "unknown"


def _osv_vuln_detail(vuln_id: str, detail_fetcher=None):
    """Fetch one full OSV vuln record (GET /v1/vulns/{id}).

    `detail_fetcher`, when given, is a test seam: detail_fetcher(vuln_id)
    returns the full vuln dict. Any failure is a ConnectionError so the
    caller treats the advisory as unverified, never as absent.
    """
    if detail_fetcher is not None:
        try:
            return detail_fetcher(vuln_id)
        except http.client.RemoteDisconnected as exc:
            # V1 (Step 1): RemoteDisconnected IS a builtin ConnectionError
            # subclass, so the `except ConnectionError: raise` below would
            # pass it through raw. It must be converted first — handler
            # order matters, the subclass handler has to come first.
            raise ConnectionError(f"OSV advisory detail fetch failed for {vuln_id}: {exc}") from exc
        except ConnectionError:
            raise
        except Exception as exc:
            raise ConnectionError(f"OSV advisory detail fetch failed for {vuln_id}: {exc}") from exc
    if not isinstance(vuln_id, str) or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._-]{0,127}", vuln_id):
        raise ConnectionError("OSV advisory identifier is invalid")
    request = urllib.request.Request(OSV_VULN_URL.format(vuln_id=vuln_id))
    try:
        with _open_osv_response(request, timeout=15) as handle:
            raw = handle.read(MAX_SCAN_OUTPUT_BYTES + 1)
            if len(raw) > MAX_SCAN_OUTPUT_BYTES:
                raise ConnectionError(
                    f"OSV advisory detail response over the {MAX_SCAN_OUTPUT_BYTES} byte limit")
            detail = safe_json_loads(raw.decode(), what="OSV advisory detail")
            if not isinstance(detail, dict) or detail.get("id") != vuln_id:
                raise ConnectionError("OSV advisory detail identifier does not match the request")
            return detail
    except http.client.RemoteDisconnected as exc:
        # V1 (Step 1): same subclass-first ordering — handle.read() raises
        # this raw on a dropped connection (URLError wrapping happens only
        # inside urlopen() itself), and the `except ConnectionError: raise`
        # below would otherwise re-raise it unconverted.
        raise ConnectionError(f"OSV advisory detail fetch failed for {vuln_id}: {exc}") from exc
    except ConnectionError:
        raise
    except (urllib.error.URLError, TimeoutError, ValueError) as exc:
        raise ConnectionError(f"OSV advisory detail fetch failed for {vuln_id}: {exc}") from exc


def _detail_matches_component(detail: dict, component: dict) -> bool:
    """True when a full vuln record names this component's package.

    Matching is on (ecosystem, name) only: the detail record's `affected`
    ranges decide which versions are vulnerable, and OSV has already
    applied them to the queried version. A record that names no package
    matching the component cannot be attributed to it.
    """
    wanted = (str(component.get("ecosystem") or "").strip().casefold(),
              str(component.get("name") or "").strip().casefold())
    for affected in detail.get("affected") or []:
        if not isinstance(affected, dict):
            continue
        package = affected.get("package")
        if package is None:
            continue
        if not isinstance(package, dict):
            # R2: a non-dict package is a malformed detail record, not a
            # non-match — fail closed like every other malformed OSV
            # response instead of crashing with AttributeError.
            raise ConnectionError(
                "OSV advisory service returned a malformed response: "
                "an affected entry's 'package' is not an object")
        if (str(package.get("ecosystem") or "").strip().casefold(),
                str(package.get("name") or "").strip().casefold()) == wanted:
            return True
    return False


def osv_findings(payload: dict, components, detail_fetcher=None,
                 detail_cache=None, detail_budget=None):
    """Correlate an OSV /v1/querybatch response with the queried components.

    G2 — why this shape: a real querybatch response carries only minimal
    vuln objects ({"id", "modified"} — no "affected", no severity, no
    summary), so matching on vulnerability["affected"][0]["package"]
    dropped every vuln and live scans structurally reported 0 findings.

    Attribution uses whichever evidence the vuln object itself carries:

    * Full vuln objects (they self-describe their package via "affected")
      are attributed by (ecosystem, name), as before. A full object whose
      package matches no queried component is skipped, never attributed
      to another component by position.
    * Minimal vuln objects carry no package at all, so they are attributed
      by query order — OSV documents that results[i] answers queries[i] —
      to the i-th versioned component, and the attribution is then
      VERIFIED against the authoritative full record fetched from
      GET /v1/vulns/{id}: the detail's "affected" must name the attributed
      component, and its severity / fixed version / summary are what the
      finding records. If the detail cannot be fetched, does not match,
      or is malformed, osv_findings raises ConnectionError so the scan is
      reported unknown/unqualified, never completed-clean.

    Why querybatch + detail fetch, rather than one /v1/query call per
    component: the batch keeps discovery to one bounded request per 100
    components (the D2 budget), the existing fetcher seam stays a
    querybatch fetcher, and detail is fetched only for ids OSV actually
    returned, deduplicated across components. A per-component /v1/query
    rewrite would change the fetcher contract and cost a request per
    component even when it has no advisories.

    Raises ConnectionError on any malformed response or unverifiable
    attribution. Findings are deduplicated by (advisory, component,
    version): the same advisory listed twice for one component is one
    finding, while the same advisory affecting two components is one
    finding per component.

    `detail_cache` / `detail_budget` are the per-scan shared state
    osv_query passes in so the MAX_OSV_DETAIL_FETCHES bound and the
    detail cache hold across its per-100-component batches (N3): a
    caller that passes neither gets a fresh cache and budget for this
    one call, which is the same behaviour as before for direct calls.
    """
    if not isinstance(payload, dict):
        raise ConnectionError("OSV advisory service returned a malformed response: expected a JSON object")
    results = payload.get("results")
    if not isinstance(results, list):
        raise ConnectionError("OSV advisory service returned a malformed response: 'results' is not a list")
    by_key = {(str(c.get("ecosystem") or "").strip().casefold(),
               str(c.get("name") or "").strip().casefold()): c for c in components}
    # Only components with a version are queried; results[i] answers the
    # i-th such query, so order attribution must use this same list.
    versioned = [c for c in components if c.get("version")]
    # N2: OSV contractually returns one result per query. A short
    # response is non-conforming, and the missing components would
    # otherwise be silently treated as clean — the only direction that
    # produces a false-clean, so it raises like the more-results case.
    if len(results) != len(versioned):
        raise ConnectionError(
            "OSV advisory service returned a malformed response: "
            f"expected {len(versioned)} results for {len(versioned)} queried components, "
            f"got {len(results)}; advisory attribution is unverifiable")
    findings = []
    seen = set()
    if detail_cache is None:
        detail_cache = {}
    if detail_budget is None:
        detail_budget = [0]
    for index, entry in enumerate(results):
        if not isinstance(entry, dict):
            raise ConnectionError("OSV advisory service returned a malformed response: a result is not an object")
        vulns = entry.get("vulns") or []
        if not isinstance(vulns, list):
            raise ConnectionError("OSV advisory service returned a malformed response: 'vulns' is not a list")
        for vulnerability in vulns:
            if not isinstance(vulnerability, dict) or not isinstance(vulnerability.get("id"), str) \
                    or not vulnerability["id"]:
                raise ConnectionError("OSV advisory service returned a malformed response: a vuln has no id")
            advisory_id = vulnerability["id"]
            affected = vulnerability.get("affected")
            if affected:
                # Full vuln object: attribute by the package it names.
                # Scan every affected entry, not just affected[0] (N4):
                # the detail verifier (_detail_matches_component) checks
                # all entries, and a matching package at affected[1] is
                # a genuine finding for the queried component.
                component = None
                if isinstance(affected, list):
                    for entry in affected:
                        if not isinstance(entry, dict):
                            continue
                        package = entry.get("package")
                        if package is None:
                            continue
                        if not isinstance(package, dict):
                            # R2: a non-dict package is a malformed
                            # response, not a non-match — fail closed
                            # with ConnectionError (scan unknown) instead
                            # of crashing with AttributeError and leaving
                            # the scan row queued.
                            raise ConnectionError(
                                "OSV advisory service returned a malformed response: "
                                "an affected entry's 'package' is not an object")
                        key = (str(package.get("ecosystem") or "").strip().casefold(),
                               str(package.get("name") or "").strip().casefold())
                        if key in by_key:
                            component = by_key[key]
                            break
                if component is None:
                    continue
                record = vulnerability
            else:
                # Minimal vuln object ({id, modified} only): attribute by
                # query order, then verify against the full detail record.
                if index >= len(versioned):
                    raise ConnectionError(
                        "OSV advisory service returned more results than queried components; "
                        "advisory attribution is unverifiable")
                component = versioned[index]
                if advisory_id in detail_cache:
                    record = detail_cache[advisory_id]
                else:
                    detail_budget[0] += 1
                    if detail_budget[0] > MAX_OSV_DETAIL_FETCHES:
                        raise ConnectionError(
                            "OSV advisory detail fetches exceeded the per-scan bound; "
                            "advisory attribution is unverifiable")
                    record = _osv_vuln_detail(advisory_id, detail_fetcher=detail_fetcher)
                    if not isinstance(record, dict) or record.get("id") != advisory_id:
                        raise ConnectionError(
                            f"OSV advisory service returned malformed detail for {advisory_id}")
                    detail_cache[advisory_id] = record
                if not _detail_matches_component(record, component):
                    raise ConnectionError(
                        f"OSV advisory {advisory_id} detail does not name the queried component "
                        f"{component['ecosystem']}/{component['name']}; advisory attribution is unverifiable")
            # T2: the S2 summary/details guard runs BEFORE the dedupe
            # check below. A duplicate advisory whose second copy
            # carries a malformed summary used to be skipped by dedupe
            # before the guard fired, so the malformed copy was silently
            # dropped. Every copy is validated first; a malformed
            # record is a malformed OSV response — fail closed with
            # ConnectionError (scan unknown), never escape with
            # TypeError and fail the whole scan via the generic handler.
            # S2: summary/details must be strings before subscripting.
            summary_text = record.get("summary") or record.get("details") or ""
            if not isinstance(summary_text, str):
                raise ConnectionError(
                    "OSV advisory service returned a malformed response: "
                    "an advisory's 'summary'/'details' is not a string")
            dedupe_key = (advisory_id, component["name"], component["version"])
            if dedupe_key in seen:
                continue
            seen.add(dedupe_key)
            findings.append({"advisory_id": advisory_id,
                             "component_name": component["name"],
                             "component_version": component["version"],
                             "ecosystem": component["ecosystem"],
                             "severity": _severity_of(record),
                             "fixed_version": _fixed_version(record),
                             "summary": redact_text(summary_text[:500])})
    return findings


def osv_query(components, fetcher=None, detail_fetcher=None):
    """Query OSV for the given components; return (findings, fetched_at, stale).

    Queries are sent as one querybatch payload per at most
    OSV_MAX_QUERIES_PER_BATCH versioned components, in component order,
    so query-order attribution in osv_findings stays valid across batches.
    Raises ConnectionError when advisory data cannot be obtained or
    verified; callers must report that as unknown/unqualified, never as
    zero findings. `detail_fetcher` is the osv_findings test seam for
    GET /v1/vulns/{id}; None means live HTTP.
    """
    versioned = [c for c in components if c.get("version")]
    if not versioned:
        return [], time.time(), False
    findings: list[dict] = []
    detail_cache: dict[str, dict] = {}
    # N3: one cache and one fetch budget for the whole osv_query call,
    # shared across the per-100-component batches below. The cache makes
    # the budget count distinct advisory ids (i.e. real detail fetches),
    # not one count per batch the same advisory appears in.
    detail_budget = [0]

    def cached_detail(vuln_id: str):
        if vuln_id not in detail_cache:
            detail_cache[vuln_id] = _osv_vuln_detail(vuln_id, detail_fetcher=detail_fetcher)
        return detail_cache[vuln_id]

    # osv_findings keeps its own detail cache per call; wrap the shared
    # cache so the same advisory id is fetched once per osv_query call
    # even when it affects several components or batches. The cache and
    # the fetch budget below are passed into osv_findings as well, so
    # both hold across batches instead of resetting per batch (N3).
    def shared_detail(vuln_id: str):
        return cached_detail(vuln_id)

    for start in range(0, len(versioned), OSV_MAX_QUERIES_PER_BATCH):
        batch = versioned[start:start + OSV_MAX_QUERIES_PER_BATCH]
        queries = [{"package": {"name": c["name"], "ecosystem": c["ecosystem"]}, "version": c["version"]}
                   for c in batch]
        payload = {"queries": queries}
        if fetcher is not None:
            try:
                response = fetcher(payload)
            except http.client.RemoteDisconnected as exc:
                # V1 (Step 1): subclass-first — see _osv_vuln_detail. A
                # fetcher that surfaces a dropped connection must convert
                # to the documented ConnectionError, not escape raw.
                raise ConnectionError(f"OSV advisory service unreachable: {exc}") from exc
            except ConnectionError:
                raise
            except Exception as exc:
                raise ConnectionError(f"OSV advisory service unreachable: {exc}") from exc
        else:
            request = urllib.request.Request(OSV_URL, data=json.dumps(payload).encode(),
                                             headers={"Content-Type": "application/json"})
            try:
                with _open_osv_response(request, timeout=15) as handle:
                    raw = handle.read(MAX_SCAN_OUTPUT_BYTES + 1)
            # V1 (Step 1): see _osv_vuln_detail — RemoteDisconnected from
            # handle.read() must convert to the documented ConnectionError.
            except (urllib.error.URLError, TimeoutError, http.client.RemoteDisconnected) as exc:
                raise ConnectionError(f"OSV advisory service unreachable: {exc}") from exc
            if len(raw) > MAX_SCAN_OUTPUT_BYTES:
                raise ConnectionError(
                    "OSV advisory service response over the "
                    f"{MAX_SCAN_OUTPUT_BYTES} byte limit")
            try:
                response = safe_json_loads(raw.decode(), what="OSV advisory response")
            except ValueError as exc:
                raise ConnectionError(
                    f"OSV advisory service returned a malformed response: {exc}") from exc
        findings.extend(osv_findings(response, batch, detail_fetcher=shared_detail,
                                     detail_cache=detail_cache, detail_budget=detail_budget))
    return findings, time.time(), False


def osv_probe():
    try:
        request = urllib.request.Request(OSV_URL, data=json.dumps(
            {"queries": [{"package": {"name": "requests", "ecosystem": "PyPI"}}]}).encode(),
            headers={"Content-Type": "application/json"})
        with _open_osv_response(request, timeout=10) as handle:
            handle.read(64)
        return True, "OSV advisory service reachable"
    except Exception as exc:
        return False, f"OSV advisory service unreachable: {type(exc).__name__}"


def external_advisory_is_fresh(timestamp, *, now):
    return timestamp is not None and 0 <= now - timestamp <= ADVISORY_MAX_AGE_SECONDS


def index_finding_components(components):
    """Index exact evidence. Repeated identities are ambiguous and stay unlinked."""
    index = {}
    for component in components:
        identity = (component["name"], component["version"])
        purl = component.get("purl")
        keys = (identity, (purl, component["version"], "purl")) if purl else (identity,)
        for key in keys:
            index[key] = None if key in index else component
    return index


def component_for_finding(component_index, finding):
    key = (finding["component_name"], finding["component_version"])
    purl = finding.get("component_purl")
    if purl is not None and not isinstance(purl, str):
        return None
    return component_index.get((purl, key[1], "purl") if purl else key)


def _grype_findings(document: dict):
    findings = []
    for match in document.get("matches") or []:
        vulnerability = match.get("vulnerability") or {}
        artifact = match.get("artifact") or {}
        fixes = vulnerability.get("fix") or {}
        versions = fixes.get("versions") or []
        severity = str(vulnerability.get("severity") or "unknown").lower()
        findings.append({"advisory_id": vulnerability.get("id", "unknown"),
                         "component_name": artifact.get("name", ""),
                         "component_version": str(artifact.get("version") or ""),
                         "severity": severity if severity in ("critical", "high", "medium", "low", "negligible") else "unknown",
                         "fixed_version": str(versions[0]) if versions else None,
                         "component_purl": artifact.get("purl"),
                         "summary": redact_text(str(vulnerability.get("description") or "")[:500])})
    descriptor = document.get("descriptor")
    database = descriptor.get("db") if isinstance(descriptor, dict) else None
    status = database.get("status") if isinstance(database, dict) else None
    if isinstance(status, dict):
        built = status.get("built") if status.get("valid", True) is True else None
    else:
        built = database.get("built") if isinstance(database, dict) else None
    fetched_at = None
    if isinstance(built, str):
        try:
            parsed = datetime.fromisoformat(built.replace("Z", "+00:00"))
            if parsed.tzinfo is not None:
                fetched_at = parsed.timestamp()
        except (ValueError, OverflowError, OSError):
            pass
    return findings, fetched_at


def _trivy_findings(document: dict):
    findings = []
    for result in document.get("Results") or []:
        for vulnerability in result.get("Vulnerabilities") or []:
            findings.append({"advisory_id": vulnerability.get("VulnerabilityID", "unknown"),
                             "component_name": vulnerability.get("PkgName", ""),
                             "component_version": str(vulnerability.get("InstalledVersion") or ""),
                             "severity": str(vulnerability.get("Severity") or "unknown").lower(),
                             "fixed_version": vulnerability.get("FixedVersion"),
                             "summary": redact_text(str(vulnerability.get("Title") or "")[:500])})
    return findings, None


def run_external_scan(tool, sbom_path: Path, target: str, on_cancel=None, timeout_seconds: int = 300):
    from .adapters import _run

    if tool == "grype":
        command = ["grype", f"sbom:{sbom_path}", "-o", "json"]
        parser = _grype_findings
    elif tool == "trivy":
        command = ["trivy", "sbom", "--format", "json", "--output", "-", str(sbom_path)]
        parser = _trivy_findings
    elif tool == "pip-audit":
        requirements = Path(target) / "requirements.txt"
        if not requirements.is_file():
            raise ValueError("pip-audit needs a requirements.txt under the scan target")
        command = ["pip-audit", "-r", str(requirements), "--format", "json"]
        parser = None
    else:
        raise ValueError(f"Unsupported scanner: {tool}")
    stdout, error, _ = _run(command, timeout=timeout_seconds, on_cancel=on_cancel,
                            max_output_bytes=MAX_SCAN_OUTPUT_BYTES, decode_errors="strict")
    if error == "Command failed: TimeoutExpired":
        raise RuntimeError(f"Scanner {tool} timed out after {timeout_seconds}s and was killed")
    if stdout is None:
        raise RuntimeError(f"Scanner {tool} failed: {error}")
    try:
        document = safe_json_loads(stdout, what=f"Scanner {tool} output")
    except ValueError as exc:
        raise RuntimeError(f"Scanner {tool} returned unparseable output") from exc
    if tool == "pip-audit":
        findings = []
        for dependency in document.get("dependencies") or []:
            for vulnerability in dependency.get("vulns") or []:
                fixes = vulnerability.get("fix_versions") or []
                findings.append({"advisory_id": vulnerability.get("id", "unknown"),
                                 "component_name": dependency.get("name", ""),
                                 "component_version": str(dependency.get("version") or ""),
                                 "severity": "unknown",
                                 "fixed_version": str(fixes[0]) if fixes else None,
                                 "summary": redact_text(str(vulnerability.get("description") or "")[:500])})
        return findings, time.time()
    return parser(document)
