"""Acquire the CSX-SRB public subset, or verify a previously acquired snapshot."""

import argparse
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
import gzip
import hashlib
from io import BytesIO
import json
import re
from pathlib import Path
import ssl
import tarfile
from urllib.parse import urlencode, urlsplit
from urllib.request import HTTPSHandler, HTTPRedirectHandler, Request, build_opener

from backend.app.threat_intel import attack, kev


ADVISORIES = {
    "GHSA-8q59-q68h-6hv4": "CVE-2020-14343",
    "PYSEC-2023-74": "CVE-2023-32681",
}
EPSS_CVES = tuple(ADVISORIES.values()) + ("CVE-2021-44228",)
NIST = "https://services.nvd.nist.gov/rest/json/cves/2.0"
EPSS = "https://api.first.org/data/v1/epss"
ZOO = "https://ndownloader.figshare.com/files/58057744"
ZOO_ARCHIVE_MD5 = "a94831cb81f606055b6734a6a3ea80fa"
ZOO_ARCHIVE_CAP = 5_000_000
ZOO_GML_CAP = 100_000
ZOO_SIZES = {"Noel": (19, 25), "Cernet": (41, 59), "Cogentco": (197, 245)}
SOURCES = {
    "kev": ("cisa-kev", "CC0 1.0", "https://www.cisa.gov/sites/default/files/licenses/kev/license.txt"),
    "epss": ("first-epss", "FIRST EPSS Usage Agreement; credit FIRST EPSS", "https://www.first.org/epss/#Usage-Agreement"),
    "attack": ("mitre-attack", "MITRE ATT&CK Terms of Use; © The MITRE Corporation", "https://attack.mitre.org/resources/legal-and-branding/terms-of-use/"),
    "osv": ("osv", "Selected source databases: CC BY 4.0; credit GitHub Advisory Database and PyPI Advisory Database", "https://google.github.io/osv.dev/data/"),
    "nvd": ("nvd", "US Government work; this product uses the NVD API but is not endorsed or certified by the NVD", "https://www.nist.gov/open/license"),
    "cveorg": ("cve-org", "CVE Program Terms of Use; © The MITRE Corporation", "https://www.cve.org/Legal/TermsOfUse"),
    "zoo": ("internet-topology-zoo", "CC BY 4.0; cite Knight et al., The Internet Topology Zoo, DOI 10.1109/JSAC.2011.111002", "https://doi.org/10.25909/30153949.v1"),
}


def sha256(data):
    return hashlib.sha256(data).hexdigest()


def canonical(data):
    return json.dumps(data, sort_keys=True, separators=(",", ":"), ensure_ascii=False, allow_nan=False).encode()


class HTTPSOnly(HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        original, destination = urlsplit(req.full_url), urlsplit(newurl)
        topology_archive = (
            req.full_url == ZOO
            and destination.netloc == "s3.ap-southeast-2.amazonaws.com"
            and destination.path == "/figshare-data-uofa/58057744/gml.tar.gz"
        )
        if destination.scheme != "https" or (destination.netloc != original.netloc and not topology_archive):
            raise ValueError("Cross-origin or non-HTTPS dataset redirect")
        if original.netloc == "s3.ap-southeast-2.amazonaws.com":
            raise ValueError("A second Topology Zoo archive redirect was refused")
        return super().redirect_request(req, fp, code, msg, headers, newurl)


def fetch(url, cap):
    opener = build_opener(HTTPSHandler(context=ssl.create_default_context()), HTTPSOnly())
    request = Request(url, headers={"User-Agent": "CloudSentinel-X-CSX-SRB/4.0"})
    with opener.open(request, timeout=25) as response:
        if response.status != 200:
            raise ValueError(f"Unexpected HTTP {response.status}")
        data = response.read(cap + 1)
    if not data or len(data) > cap:
        raise ValueError("Dataset response is empty or exceeds its byte cap")
    return data


def specs(epss_date):
    yield "kev", "kev", kev.KEV_URL, kev.MAX_BYTES
    yield "attack", "attack", attack.ATTACK_URL, attack.MAX_BYTES
    epss_query = {"cve": ",".join(EPSS_CVES)}
    if epss_date:
        epss_query["date"] = epss_date
    yield "epss", "epss", f"{EPSS}?{urlencode(epss_query)}", 100_000
    for osv, cve in ADVISORIES.items():
        yield "osv", osv, f"https://api.osv.dev/v1/vulns/{osv}", 500_000
        yield "nvd", cve, f"{NIST}?{urlencode({'cveId': cve})}", 500_000
        yield "cveorg", cve, f"https://cveawg.mitre.org/api/cve/{cve}", 500_000
    for name in ZOO_SIZES:
        yield "zoo", name, ZOO, ZOO_GML_CAP


def read_zoo_archive(raw, pins):
    if len(raw) > ZOO_ARCHIVE_CAP or hashlib.md5(raw, usedforsecurity=False).hexdigest() != ZOO_ARCHIVE_MD5:
        raise ValueError("Topology Zoo archive differs from the published checksum")
    with gzip.GzipFile(fileobj=BytesIO(raw)) as compressed:
        expanded = compressed.read(ZOO_ARCHIVE_CAP + 1)
    if len(expanded) > ZOO_ARCHIVE_CAP:
        raise ValueError("Topology Zoo expanded archive exceeds its byte cap")
    files = {}
    with tarfile.open(fileobj=BytesIO(expanded), mode="r:") as archive:
        for member in archive:
            path = Path(member.name)
            if path.is_absolute() or ".." in path.parts:
                raise ValueError("Topology Zoo archive contains an invalid path")
            if path.suffix != ".gml" or path.stem not in pins:
                continue
            if path.stem in files or not member.isfile() or member.size > ZOO_GML_CAP:
                raise ValueError("Invalid pinned topology archive member")
            with archive.extractfile(member) as stream:
                data = stream.read(ZOO_GML_CAP + 1)
            if sha256(data) != pins[path.stem]:
                raise ValueError("Canonical topology bytes differ from the historical pin")
            files[path.stem] = data
    if set(files) != set(pins):
        raise ValueError("Canonical archive is missing a pinned topology")
    return files


def zoo_structure(key, raw):
    text = raw.decode("utf-8")
    nodes = []
    edges = []
    for kind, block in re.findall(r"(?ms)^  (node|edge) \[\n(.*?)^  \]$", text):
        if kind == "node":
            nodes.append(int(re.search(r"(?m)^    id (\d+)$", block)[1]))
        else:
            source = int(re.search(r"(?m)^    source (\d+)$", block)[1])
            target = int(re.search(r"(?m)^    target (\d+)$", block)[1])
            edges.append([source, target])
    node_ids = set(nodes)
    if (len(nodes), len(edges)) != ZOO_SIZES[key] or len(node_ids) != len(nodes):
        raise ValueError("Topology node or edge count differs from the licensed snapshot")
    if any(source not in node_ids or target not in node_ids for source, target in edges):
        raise ValueError("Topology edge references a missing node")
    return {"nodes": nodes, "edges": edges, "scope": "structural_scale_only"}


def normalize(source, key, raw, zoo_hashes):
    if source == "zoo":
        if sha256(raw) != zoo_hashes[key]:
            raise ValueError("Topology bytes differ from the historical licensed snapshot")
        return "10.25909/30153949.v1", {key: zoo_structure(key, raw)}
    if source == "attack":
        value = attack.parse_bundle(raw)
        return value["bundle_id"], value["techniques"]
    value = json.loads(raw)
    if source == "kev":
        parsed = kev.validate_catalog(value)
        records = parsed["entries"]
        if len(records) != parsed["count"]:
            raise ValueError("Duplicate KEV records")
        return parsed["catalog_version"], records
    if source == "epss":
        rows = value["data"]
        records = {row["cve"]: row for row in rows}
        dates = {row["date"] for row in rows}
        if set(records) != set(EPSS_CVES) or len(rows) != len(records) or len(dates) != 1:
            raise ValueError("EPSS response does not cover the three distinct requested CVEs")
        datetime.strptime(next(iter(dates)), "%Y-%m-%d")
        if not all(0 <= float(row[field]) <= 1 for row in rows for field in ("epss", "percentile")):
            raise ValueError("EPSS result outside probability bounds")
        return next(iter(dates)), records
    if source == "osv":
        if value["id"] != key or ADVISORIES[key] not in value["aliases"]:
            raise ValueError("OSV response identity or expected CVE alias mismatch")
        return value["modified"], {key: value}
    if source == "nvd":
        rows = value["vulnerabilities"]
        if value["totalResults"] != 1 or len(rows) != 1 or rows[0]["cve"]["id"] != key:
            raise ValueError("NVD response must contain exactly the requested CVE")
        record = rows[0]["cve"]
        return record["lastModified"], {key: record}
    metadata = value["cveMetadata"]
    if value["dataType"] != "CVE_RECORD" or metadata["cveId"] != key or metadata["state"] != "PUBLISHED":
        raise ValueError("CVE Program response must be the requested published CVE")
    return metadata["dateUpdated"], {key: value}


def acquire(spec, output, zoo_hashes, epss_date, topology_files=None, topology_error=None):
    source, key, url, cap = spec
    try:
        if source == "zoo":
            if topology_files is None:
                raise ValueError(topology_error or "Canonical Topology Zoo archive unavailable")
            raw = topology_files[key]
        else:
            raw = fetch(url, cap)
        version, records = normalize(source, key, raw, zoo_hashes)
        if source == "epss" and epss_date and version != epss_date:
            raise ValueError("EPSS response date differs from the requested score date")
    except (OSError, ValueError, KeyError, TypeError) as exc:
        return {"source": source, "id": key, "url": url, "state": "unavailable",
                "error": str(exc)}
    suffix = "gml" if source == "zoo" else "json"
    raw_path = Path("raw") / f"{source}-{key}.{suffix}"
    record_path = Path("normalized") / f"{source}-{key}.json"
    normalized = canonical(records)
    (output / raw_path).write_bytes(raw)
    (output / record_path).write_bytes(normalized)
    upstream, license_name, license_url = SOURCES[source]
    return {
        "source": upstream, "adapter": source, "id": key, "url": url, "state": "observed",
        "source_version": version, "fetched_at": datetime.now(timezone.utc).isoformat(),
        "input_class": "real_public_dataset", "license": license_name, "license_url": license_url,
        "raw": {"path": str(raw_path), "sha256": sha256(raw)},
        "normalized": {"path": str(record_path), "sha256": sha256(normalized)},
        "record_sha256": {record: sha256(canonical(value)) for record, value in records.items()},
    }


def verify(output, manifest):
    historical = (output / "historical-manifest.json").read_bytes()
    if sha256(historical) != manifest["historical_manifest_sha256"]:
        raise ValueError("Historical manifest hash differs")
    zoo_hashes = historical_zoo_hashes(historical)
    archive_sha256 = manifest.get("topology_archive_sha256")
    topology_files = None
    if archive_sha256:
        archive = (output / "raw" / "topology-zoo.gml.tar.gz")
        if archive.is_symlink() or archive.stat().st_size > ZOO_ARCHIVE_CAP:
            raise ValueError("Invalid canonical archive path or size")
        raw_archive = archive.read_bytes()
        if sha256(raw_archive) != archive_sha256:
            raise ValueError("Topology Zoo archive SHA-256 differs")
        topology_files = read_zoo_archive(raw_archive, zoo_hashes)
    for artifact in manifest["artifacts"]:
        if artifact["state"] != "observed":
            continue
        bodies = {}
        for name in ("raw", "normalized"):
            item = artifact[name]
            path = output / item["path"]
            if not path.resolve().is_relative_to(output.resolve()) or path.is_symlink():
                raise ValueError(f"Invalid artifact path: {item['path']}")
            body = path.read_bytes()
            if sha256(body) != item["sha256"]:
                raise ValueError(f"Artifact hash differs: {item['path']}")
            bodies[name] = body
        if topology_files is not None and artifact["adapter"] == "zoo":
            if bodies["raw"] != topology_files[artifact["id"]] or artifact["url"] != ZOO:
                raise ValueError("Topology artifact does not match its canonical archive")
        version, records = normalize(artifact["adapter"], artifact["id"], bodies["raw"], zoo_hashes)
        if canonical(records) != bodies["normalized"] or version != artifact["source_version"]:
            raise ValueError(f"Snapshot cannot be reproduced from raw evidence: {artifact['id']}")
        digests = {key: sha256(canonical(value)) for key, value in records.items()}
        if digests != artifact["record_sha256"]:
            raise ValueError(f"Record hashes differ: {artifact['id']}")


def historical_zoo_hashes(history):
    pins = {row["file"]: row["sha256"] for row in json.loads(history)["artifacts"]}
    return {name: pins[f"raw/zoo-{name}.gml"] for name in ZOO_SIZES}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("output", type=Path)
    parser.add_argument("--epss-date", type=lambda value: datetime.strptime(value, "%Y-%m-%d").date().isoformat())
    operation = parser.add_mutually_exclusive_group(required=True)
    operation.add_argument("--history", type=Path, help="Historical dataset manifest")
    operation.add_argument("--verify", action="store_true")
    args = parser.parse_args()
    manifest_path = args.output / "manifest.json"
    if args.verify:
        manifest = json.loads(manifest_path.read_text())
        verify(args.output, manifest)
    else:
        history = args.history.read_bytes()
        zoo_hashes = historical_zoo_hashes(history)
        args.output.mkdir(parents=True)
        (args.output / "raw").mkdir()
        (args.output / "normalized").mkdir()
        (args.output / "historical-manifest.json").write_bytes(history)
        archive_sha256, topology_files, topology_error = None, None, None
        try:
            raw_archive = fetch(ZOO, ZOO_ARCHIVE_CAP)
            topology_files = read_zoo_archive(raw_archive, zoo_hashes)
            archive_sha256 = sha256(raw_archive)
            (args.output / "raw" / "topology-zoo.gml.tar.gz").write_bytes(raw_archive)
        except (OSError, ValueError, tarfile.TarError) as exc:
            topology_error = f"Canonical Topology Zoo archive unavailable ({type(exc).__name__})"
        with ThreadPoolExecutor(max_workers=4) as workers:
            artifacts = list(workers.map(
                lambda spec: acquire(spec, args.output, zoo_hashes, args.epss_date,
                                     topology_files, topology_error),
                specs(args.epss_date),
            ))
        manifest = {"version": 1, "historical_manifest_sha256": sha256(history),
                    "artifact_identity": "independent_current_acquisition", "artifacts": artifacts}
        if archive_sha256:
            manifest["topology_archive_sha256"] = archive_sha256
        manifest_path.write_bytes(canonical(manifest) + b"\n")
        verify(args.output, manifest)
    observed = [a for a in manifest["artifacts"] if a["state"] == "observed"]
    print(f"{sum(len(a['record_sha256']) for a in observed)} records verified; "
          f"{len(observed)}/{len(manifest['artifacts'])} artifacts available")
    for artifact in manifest["artifacts"]:
        if artifact["state"] != "observed":
            print(f"{artifact['source']} {artifact['id']}: {artifact['error']}")
    return 0 if len(observed) == len(manifest["artifacts"]) else 1


if __name__ == "__main__":
    raise SystemExit(main())
