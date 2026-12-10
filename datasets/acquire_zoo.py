"""CSX-SRB Topology Zoo subset — Alpha (dataset worker), 2026-12-07.

Fetches THREE named backbone graphs from the Internet Topology Zoo —
one per scale tier from the published evaluation tiers, for structural
scale tests only:

  small:  Noel.gml     (tier: small, per the cross-scale evaluation)
  medium: Cernet.gml   (tier: medium)
  large:  Cogentco.gml (tier: large)

These are REAL backbone topologies, not generated graphs. They carry
no security semantics: no reachability, no permissions, no recovery.
A benchmark case that uses them measures input scaling only, and must
say so. License: CC BY 4.0 (figshare record); cite Knight et al.,
"The Internet Topology Zoo", IEEE JSAC 29(9):1765-1775, 2011.

Source (L-11): the canonical figshare DOI 10.25909/30153949.v1 — the
article serves no individual GML files, only tar.gz archives, so the
fetcher downloads gml.tar.gz (file id 58057744), verifies its md5
against figshare's computed_md5 BEFORE extracting, extracts the three
named files, and verifies each against the manifest's pins. The DOI
wins: if the extracted files differ from the mirror's bytes, the run
fails and the record is rebuilt from the DOI bytes (never silently
kept from the mirror).

Fallback: if the figshare archive is unreachable from the machine
that runs the fetch (the S3 download host returned 403 from the
sandbox, recorded 2026-12-07), the fetcher resolves the GitHub
mirror's main branch to a commit SHA via the GitHub API, pins the
fetch URLs to that commit, and records mirror_commit + the reason in
the summary — the mirror is then a recorded fallback, not the
preferred source, and the figshare switch is still owed. A wrong
archive (md5 mismatch, missing members, extracted hash/count
mismatch) is an integrity failure, not a reachability failure: it
fails the run (exit 1, nothing written), it does not fall back.

The other three figshare archives (graphml, maps, sources — incl.
the 248 MB sources.tar.gz) are never fetched.

Raw bytes are saved under raw/ with SHA-256 in the summary. A failed
fetch is unknown, never partial.

Usage: python3 acquire_zoo.py   (run from this work dir)
"""

from __future__ import annotations

import hashlib
import io
import json
import re
import sys
import tarfile
from datetime import datetime, timezone
from pathlib import Path

P6_DIR = Path.home() / "workspace/v4-work/p6-threat-intel"
WORK_DIR = Path(__file__).resolve().parent
RAW_DIR = WORK_DIR / "raw"

sys.path.insert(0, str(P6_DIR))

from threat_intel.core import fetch_bytes  # noqa: E402

# --- figshare (canonical source, L-11 preferred path) -------------------
FIGSHARE_FILE_ID = 58057744
FIGSHARE_ARTICLE_ID = 30153949
FIGSHARE_DOWNLOAD_URL = f"https://ndownloader.figshare.com/files/{FIGSHARE_FILE_ID}"
FIGSHARE_ARCHIVE_MD5 = "a94831cb81f606055b6734a6a3ea80fa"
FIGSHARE_ARCHIVE_SIZE = 348605
FIGSHARE_ARTICLE_URL = ("https://figshare.com/articles/dataset/"
                        "Internet_Topology_Zoo_Data_Set/30153949")

# --- GitHub mirror (recorded fallback only) ------------------------------
MIRROR_REPO = "mroughan/InternetTopologyZoo"
MIRROR_API_URL = f"https://api.github.com/repos/{MIRROR_REPO}/commits/main"
MIRROR_BASE_URL = f"https://raw.githubusercontent.com/{MIRROR_REPO}"

NETWORKS = {
    "Noel": "small",
    "Cernet": "medium",
    "Cogentco": "large",
}

# The manifest's pins: the record the extracted / mirror bytes must
# match. (DOI wins on a disagreement — see the module docstring.)
EXPECTED = {
    "Noel": {"sha256": "5e917850c07cdf6674af67f3b4b67cf52a6e6e9a10e0f7c5c952bbdb8ab0ffbd",
             "nodes": 19, "edges": 25},
    "Cernet": {"sha256": "80d08006bf0b05518fc43e9e8070e999d7f5928b86a4e9aa02fe633a2a9a6a4a",
               "nodes": 41, "edges": 59},
    "Cogentco": {"sha256": "7bb74d02a384ecc0eb9702a7d819c83e51c5ea2a3b7b09ed4b8157ee47877e95",
                 "nodes": 197, "edges": 245},
}

_MEMBER_SIZE_CAP = 5 * 1024 * 1024  # per-member cap, matching the fetch cap
_NODE_RE = re.compile(r"^\s*node\s*\[", re.MULTILINE)
_EDGE_RE = re.compile(r"^\s*edge\s*\[", re.MULTILINE)


def _now() -> str:
    return datetime.now(timezone.utc).isoformat()


def _sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _md5(data: bytes) -> str:
    return hashlib.md5(data).hexdigest()


def _count_nodes_edges(text: str) -> tuple[int, int]:
    return len(_NODE_RE.findall(text)), len(_EDGE_RE.findall(text))


def _verify_networks(files: dict[str, bytes], *, source: str) -> dict[str, dict]:
    """Verify each file against the manifest pins + node/edge counts.

    Raises RuntimeError naming the file, the expected hash, and the
    hash that was actually seen. The DOI wins: a mismatch fails the
    run — the record is rebuilt from the DOI bytes by a separate step,
    never silently kept from the mirror.
    """
    verified = {}
    for name, tier in NETWORKS.items():
        raw = files.get(name)
        if raw is None:
            raise RuntimeError(f"{source}: archive/fetch has no {name}.gml")
        expected = EXPECTED[name]
        actual_sha = _sha256(raw)
        if actual_sha != expected["sha256"]:
            raise RuntimeError(
                f"{source}: {name}.gml sha256 mismatch: expected "
                f"{expected['sha256'][:16]}… (manifest pin), got "
                f"{actual_sha[:16]}… — the DOI wins; rebuild the record "
                f"from the DOI bytes, do not keep the mirror's bytes")
        nodes, edges = _count_nodes_edges(raw.decode("utf-8", errors="strict"))
        if (nodes, edges) != (expected["nodes"], expected["edges"]):
            raise RuntimeError(
                f"{source}: {name}.gml count mismatch: expected "
                f"{expected['nodes']} nodes / {expected['edges']} edges, "
                f"got {nodes} / {edges}")
        verified[name] = {
            "file": f"zoo-{name}.gml",
            "tier": tier,
            "nodes": nodes,
            "edges": edges,
            "bytes": len(raw),
            "sha256": actual_sha,
        }
    return verified


def _extract_networks(archive: bytes) -> dict[str, bytes]:
    """Extract the three named GML files from the figshare archive.

    Tar-slip guard: no absolute paths, no `..` members, regular files
    only, 5 MB per-member cap. Only the three named members are read;
    anything else in the archive is ignored.
    """
    wanted = {f"{name}.gml" for name in NETWORKS}
    files: dict[str, bytes] = {}
    try:
        with tarfile.open(fileobj=io.BytesIO(archive), mode="r:gz") as tar:
            for member in tar.getmembers():
                # Members may sit under a directory inside the archive;
                # match on the basename. The slip guard runs before any
                # member is read: absolute paths, `..` components,
                # non-regular files, and oversize members are refused.
                base = Path(member.name).name
                if base not in wanted:
                    continue
                if not member.isfile():
                    raise RuntimeError(f"gml.tar.gz: member {member.name!r} is not a regular file")
                if member.name.startswith("/") or ".." in Path(member.name).parts:
                    raise RuntimeError(f"gml.tar.gz: unsafe member path {member.name!r}")
                if member.size > _MEMBER_SIZE_CAP:
                    raise RuntimeError(
                        f"gml.tar.gz: member {member.name!r} is {member.size} bytes, "
                        f"over the {_MEMBER_SIZE_CAP}-byte per-member cap")
                if Path(base).stem in files:
                    raise RuntimeError(f"gml.tar.gz: duplicate member {member.name!r}")
                member_file = tar.extractfile(member)
                if member_file is None:
                    raise RuntimeError(f"gml.tar.gz: cannot read member {member.name!r}")
                files[Path(base).stem] = member_file.read()
    except tarfile.TarError as exc:
        raise RuntimeError(f"gml.tar.gz: cannot extract: {exc}") from exc
    missing = sorted(set(NETWORKS) - set(files))
    if missing:
        raise RuntimeError(
            f"gml.tar.gz: archive does not contain {', '.join(m + '.gml' for m in missing)}")
    return files


def _fetch_figshare() -> tuple[dict[str, dict], dict, dict[str, bytes]]:
    """Preferred path: download the archive, verify, extract, verify.

    Returns (verified networks, archive block for the summary, files).
    Raises RuntimeError on any failure. A fetch failure (unreachable)
    is the caller's signal to try the mirror fallback; a verification
    failure (md5 / size / extraction / pins) fails the run — it does
    not fall back (a wrong archive is an integrity failure, not a
    reachability failure; L-11 §6 lists md5 among the fallback
    triggers, §2.1 step 2 says it fails the run — this implementation
    follows §2.1, and the choice is flagged for MacBook to rule on).
    """
    try:
        archive = fetch_bytes(FIGSHARE_DOWNLOAD_URL, timeout=30,
                              max_bytes=5 * 1024 * 1024)
    except Exception as exc:  # noqa: BLE001 - unreachable: fallback may apply
        raise RuntimeError(f"figshare archive unreachable: {exc}") from exc
    actual_md5 = _md5(archive)
    if actual_md5 != FIGSHARE_ARCHIVE_MD5:
        raise RuntimeError(
            f"figshare archive md5 mismatch: expected {FIGSHARE_ARCHIVE_MD5}, "
            f"got {actual_md5} — the archive is not the one the DOI points at")
    if len(archive) != FIGSHARE_ARCHIVE_SIZE:
        raise RuntimeError(
            f"figshare archive size mismatch: expected {FIGSHARE_ARCHIVE_SIZE} "
            f"bytes, got {len(archive)}")
    files = _extract_networks(archive)
    verified = _verify_networks(files, source="figshare gml.tar.gz")
    archive_block = {
        "file": "gml.tar.gz",
        "figshare_file_id": FIGSHARE_FILE_ID,
        "download_url": FIGSHARE_DOWNLOAD_URL,
        "size": len(archive),
        "md5": FIGSHARE_ARCHIVE_MD5,
        "article_id": FIGSHARE_ARTICLE_ID,
        "article_url": FIGSHARE_ARTICLE_URL,
    }
    return verified, archive_block, files


def _resolve_mirror_commit() -> str:
    """Resolve the mirror's main branch to a commit SHA (GitHub API)."""
    try:
        data = json.loads(fetch_bytes(MIRROR_API_URL, timeout=30,
                                      max_bytes=5 * 1024 * 1024).decode("utf-8"))
    except Exception as exc:  # noqa: BLE001
        raise RuntimeError(f"mirror commit resolution failed: {exc}") from exc
    sha = data.get("sha") if isinstance(data, dict) else None
    if not isinstance(sha, str) or len(sha) != 40:
        raise RuntimeError(f"mirror commit resolution returned no commit sha: {str(data)[:200]}")
    return sha


def _fetch_mirror(commit: str) -> tuple[dict[str, dict], dict[str, bytes]]:
    """Fallback path: fetch the three files from commit-pinned URLs."""
    files: dict[str, bytes] = {}
    for name in NETWORKS:
        url = f"{MIRROR_BASE_URL}/{commit}/gml/{name}.gml"
        try:
            files[name] = fetch_bytes(url, timeout=30, max_bytes=5 * 1024 * 1024)
        except Exception as exc:  # noqa: BLE001
            raise RuntimeError(f"mirror fetch of {name}.gml failed: {exc}") from exc
    return _verify_networks(files, source=f"mirror commit {commit[:7]}"), files


def main() -> int:
    RAW_DIR.mkdir(parents=True, exist_ok=True)
    archive_block = None
    fallback = None
    try:
        networks, archive_block, files = _fetch_figshare()
        for name in networks:
            networks[name]["url"] = FIGSHARE_DOWNLOAD_URL
            networks[name]["extracted_from"] = "gml.tar.gz"
        print("acquire_zoo: figshare archive gml.tar.gz OK — "
              f"md5 {FIGSHARE_ARCHIVE_MD5[:16]}…")
    except RuntimeError as exc:
        message = str(exc)
        if message.startswith("figshare archive unreachable:"):
            print(f"acquire_zoo: {message} — falling back to the "
                  f"commit-pinned mirror", file=sys.stderr)
            try:
                commit = _resolve_mirror_commit()
            except RuntimeError as exc2:
                print(f"acquire_zoo: FAILED: {exc2}", file=sys.stderr)
                return 1
            try:
                networks, files = _fetch_mirror(commit)
            except RuntimeError as exc2:
                print(f"acquire_zoo: FAILED: {exc2}", file=sys.stderr)
                return 1
            for name in networks:
                networks[name]["url"] = (
                    f"{MIRROR_BASE_URL}/{commit}/gml/{name}.gml")
            fallback = {
                "mirror_commit": commit,
                "mirror_commit_short": commit[:7],
                "mirror_commit_url": (
                    f"https://github.com/{MIRROR_REPO}/commit/{commit}"),
                "figshare_unreachable": message,
                "figshare_unreachable_at": _now(),
            }
            print(f"acquire_zoo: mirror fallback — commit {commit[:7]}")
        else:
            # Verification failure (md5 / extraction / pins): fail the
            # run, nothing written. The DOI wins; the record is rebuilt
            # from the DOI bytes by a separate step.
            print(f"acquire_zoo: FAILED: {message}", file=sys.stderr)
            return 1
    for name, net in networks.items():
        (RAW_DIR / f"zoo-{name}.gml").write_bytes(files[name])
        print(f"acquire_zoo: {name} OK — {net['nodes']} nodes, {net['edges']} edges, "
              f"{net['bytes']} bytes, sha256 {net['sha256'][:16]}…")
    summary = {
        "source": "Internet Topology Zoo",
        "fetched_at": _now(),
        "dataset_doi": "10.25909/30153949.v1",
        "dataset_url": "https://topology-zoo.org/",
        "mirror": f"https://github.com/{MIRROR_REPO}",
        "license": "CC BY 4.0",
        "license_url": "https://creativecommons.org/licenses/by/4.0/",
        "attribution": "Cite Knight, Nguyen, Falkner, Bowden & Roughan, 'The Internet Topology Zoo', IEEE Journal on Selected Areas in Communications 29(9):1765-1775, 2011 (doi:10.1109/JSAC.2011.111002).",
        "note": "Real backbone topologies for structural scale tests ONLY. No security semantics: no reachability, no permissions, no recovery. A case using them measures input scaling and must say so.",
        "networks": networks,
    }
    if archive_block is not None:
        summary["archive"] = archive_block
    if fallback is not None:
        # The figshare switch is still owed: the mirror is a recorded
        # fallback, not the preferred source.
        summary.update(fallback)
    (RAW_DIR / "zoo-summary.json").write_text(
        json.dumps(summary, indent=2) + "\n", encoding="utf-8")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
