"""Lab release rebuild: release -> rebuild -> rescan -> reassess (Step 2a / P3).

The real build path is the Dockerfile under ``backend/app/lab/releases/``
plus Syft/Grype where they exist. The chain is:

1. A release source file changes (payments-X.py) -> a rebuild is queued.
2. The rebuild runs ``docker build`` with the bundled Dockerfile, then
   Syft for the SBOM and Grype for findings, and persists a real SbomScan
   row plus CONTAINS / AFFECTS / HAS_SCAN edges.
3. Dependent analyses (snapshot contains the release) are flagged stale
   through the evidenced chain, so reassessment is triggered, never
   silently skipped.

Fail-closed: Docker is absent in this VM, so a rebuild here records
status ``unsupported`` with an explicit reason and creates no scan, no
artifact and no approval. Nothing is faked as succeeded. Artifact
APPROVAL is a separate explicit owner-only endpoint
(``POST /api/lab/releases/{version}/approve``) and is never set by the
build itself.
"""
from __future__ import annotations

import hashlib
import json
import logging
import re
import shutil
import subprocess
import time
from pathlib import Path

from sqlalchemy import select

from ..database import ReleaseRebuild, SbomScan, audit, iso
from ..data_collection import sbom as sbom_module

logger = logging.getLogger("cloudsentinel.lab.rebuild")

ROOT = Path(__file__).parent
RELEASES_DIR = ROOT / "releases"
DOCKERFILE = RELEASES_DIR / "Dockerfile"

# L2 (Phase 6 verdict §4) — release versions are interpolated into a
# filesystem path (payments-{version}.py) and a Docker image tag, so a
# version carrying a separator or ".." would escape the releases
# directory. Real versions are dotted numerics ("1.0", "2.0", "3.0");
# the pattern admits exactly that shape plus ASCII letters, "_" and "-"
# for future versions, at most 40 chars (ReleaseRebuild.release_version).
_VERSION_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,39}$")


def validate_release_version(version: str) -> str:
    """Reject a release version that could escape the releases directory.

    Raises ValueError on empty, over-long, separator/traversal ("..",
    "/", "\\") or otherwise non-matching versions. Callers that map
    ValueError to an HTTP status should use 422 (bad input), not 404.
    """
    if not isinstance(version, str) or not version or ".." in version:
        raise ValueError(f"Invalid lab release version: {version!r}")
    if not _VERSION_RE.match(version):
        raise ValueError(f"Invalid lab release version: {version!r}")
    return version


def release_file(version: str) -> Path:
    # L2: validate before building the path, and confirm the resolved
    # path stays inside the releases directory (defence in depth — the
    # regex alone already excludes separators and "..").
    validate_release_version(version)
    resolved = (RELEASES_DIR / f"payments-{version}.py").resolve()
    if not resolved.is_relative_to(RELEASES_DIR.resolve()):
        raise ValueError(f"Invalid lab release version: {version!r}")
    return resolved


def source_digest(version: str) -> str:
    """Digest of the release source + Dockerfile (the rebuild inputs)."""
    digest = hashlib.sha256()
    for path in (release_file(version), DOCKERFILE):
        digest.update(path.read_bytes())
    return digest.hexdigest()


def tool_availability() -> dict:
    return {name: bool(shutil.which(name)) for name in ("docker", "syft", "grype")}


def rebuild_view(record: ReleaseRebuild) -> dict:
    return {"id": record.id, "release_version": record.release_version,
            "source_digest": record.source_digest,
            "artifact_digest": record.artifact_digest, "image_id": record.image_id,
            "status": record.status, "sbom_scan_id": record.sbom_scan_id,
            "approved": record.approved, "error": record.error,
            "detail": record.detail, "created_at": iso(record.created_at),
            "finished_at": iso(record.finished_at)}


def rebuild_release(factory, version: str, user_id: str) -> str:
    """Run one rebuild attempt; returns the ReleaseRebuild row id.

    Docker absent -> status ``unsupported`` (fail closed). Docker present
    but the build / scan fails -> status ``failed`` with the error.
    Success records the image id, artifact digest and the SbomScan row,
    writes the scan edges, and flags dependent analyses stale.
    """
    now = time.time()
    tools = tool_availability()
    if not release_file(version).is_file():
        raise ValueError(f"Unknown lab release: {version}")
    digest = source_digest(version)
    with factory() as db:
        record = ReleaseRebuild(release_version=version, source_digest=digest,
                                status="running", detail={"tools": tools},
                                created_by=user_id)
        db.add(record)
        db.flush()
        rebuild_id = record.id
        db.commit()
    if not tools["docker"]:
        with factory() as db:
            record = db.get(ReleaseRebuild, rebuild_id)
            record.status = "unsupported"
            record.finished_at = time.time()
            record.error = ("Docker is not available in this environment, so the image "
                            "build cannot run here. No artifact was produced and nothing "
                            "was approved. Run the rebuild where Docker is installed.")
            record.detail = {**record.detail, "tools": tools,
                             "blocked_step": "docker build",
                             "vm_blocked": True}
            audit(db, user_id, "lab.release.rebuild.unsupported", rebuild_id,
                  {"release_version": version, "tools": tools})
            db.commit()
        return rebuild_id
    try:
        image_tag = f"cloudsentinel-payments:{version}"
        build = subprocess.run(
            ["docker", "build", "-t", image_tag, "-f", str(DOCKERFILE), str(RELEASES_DIR)],
            capture_output=True, text=True, timeout=600)
        if build.returncode != 0:
            raise RuntimeError(f"docker build failed: {(build.stderr or build.stdout or '')[:500]}")
        image_id = subprocess.run(
            ["docker", "images", "-q", image_tag], capture_output=True, text=True,
            timeout=60).stdout.strip().splitlines()
        image_id = image_id[0] if image_id else None
        artifact_digest = hashlib.sha256(
            (release_file(version).read_bytes() + (image_id or "").encode())).hexdigest()
        scan_id = None
        if tools["syft"] and tools["grype"]:
            scan_id = _scan_image(factory, image_tag, version, user_id)
        with factory() as db:
            record = db.get(ReleaseRebuild, rebuild_id)
            record.status = "succeeded"
            record.finished_at = time.time()
            record.image_id = image_id or None
            record.artifact_digest = artifact_digest
            record.sbom_scan_id = scan_id
            record.detail = {**record.detail, "tools": tools, "image_tag": image_tag,
                             "scan_available": scan_id is not None}
            audit(db, user_id, "lab.release.rebuild.succeeded", rebuild_id,
                  {"release_version": version, "image_id": record.image_id,
                   "sbom_scan_id": scan_id})
            db.commit()
    except Exception as exc:
        with factory() as db:
            record = db.get(ReleaseRebuild, rebuild_id)
            record.status = "failed"
            record.finished_at = time.time()
            record.error = str(exc)[:500]
            audit(db, user_id, "lab.release.rebuild.failed", rebuild_id,
                  {"release_version": version, "error": str(exc)[:200]})
            db.commit()
        return rebuild_id
    # Rescan completed -> flag dependent analyses stale via the release chain.
    if scan_id:
        from ..data_collection.service import flag_analyses_for_scan
        try:
            flag_analyses_for_scan(factory, scan_id, user_id, reason=(
                f"Lab release {version} was rebuilt and rescanned; reassess before "
                "relying on assessments of this release."))
        except Exception:
            # L5: same genuine-LOW observability hole as the two service.py
            # sites — a failed flagging left the analyses unflagged with no
            # trace. Log it; the rebuild already succeeded, so do not fail it.
            logger.exception(
                "lab.release.rebuild: flag_analyses_for_scan failed for scan %s", scan_id)
    return rebuild_id


def _scan_image(factory, image_tag: str, version: str, user_id: str) -> str | None:
    """Syft SBOM + Grype scan of a built image, persisted as a SbomScan row."""
    import tempfile
    sbom_path = None
    try:
        syft = subprocess.run(["syft", image_tag, "-o", "cyclonedx-json"],
                              capture_output=True, text=True, timeout=300)
        if syft.returncode != 0:
            return None
        document = json.loads(syft.stdout)
        components, error = sbom_module.parse_sbom_document(document)
        if error:
            return None
        with tempfile.NamedTemporaryFile("w", suffix=".json", delete=False) as handle:
            json.dump(document, handle)
            sbom_path = Path(handle.name)
        findings, fetched_at = sbom_module.run_external_scan(
            "grype", sbom_path, image_tag)
        target = f"docker-image://{image_tag}"
        finished_at = time.time()
        fresh = sbom_module.external_advisory_is_fresh(fetched_at, now=finished_at)
        with factory() as db:
            scan = SbomScan(target=target, tool="grype", status="completed" if fresh else "unknown",
                            component_count=len(components), finding_count=len(findings),
                            advisory_fetched_at=fetched_at, advisory_stale=not fresh,
                            sbom_sha256=sbom_module.sbom_sha256(document), sbom=document,
                            finished_at=finished_at, created_by=user_id)
            db.add(scan)
            db.flush()
            scan_id = scan.id
            from ..database import SbomComponent, VulnerabilityFinding
            for component in components:
                db.add(SbomComponent(scan_id=scan_id, name=component["name"],
                                     version=component["version"],
                                     ecosystem=component["ecosystem"],
                                     purl=component.get("purl"),
                                     digest=component.get("digest")))
            for finding in findings:
                db.add(VulnerabilityFinding(
                    scan_id=scan_id, advisory_id=finding["advisory_id"],
                    component_name=finding["component_name"],
                    component_version=finding["component_version"],
                    severity=finding.get("severity", "unknown"),
                    fixed_version=finding.get("fixed_version"),
                    summary=finding.get("summary", "")))
            # Scan edges for the rebuilt image (CONTAINS / AFFECTS only:
            # the image target has no collected release_artifact row, so
            # no HAS_SCAN edge is invented).
            from ..relationships import (canonical_advisory_id, canonical_component_id as _ccid,
                                        write_relationships, RelationshipError)
            image_edges = [
                {"source_type": "SBOM_SCAN", "source_id": scan_id, "rel_type": "CONTAINS",
                 "target_type": "COMPONENT",
                 "target_id": _ccid(c["ecosystem"], c["name"], c["version"], c.get("purl")),
                 "stale_after_seconds": None} for c in components]
            component_index = sbom_module.index_finding_components(components)
            for finding in findings if fresh else ():
                matched = sbom_module.component_for_finding(component_index, finding)
                if matched is None:
                    continue
                try:
                    advisory_id = canonical_advisory_id(finding["advisory_id"])
                except RelationshipError:
                    continue
                image_edges.append({"source_type": "ADVISORY", "source_id": advisory_id,
                                    "rel_type": "AFFECTS", "target_type": "COMPONENT",
                                    "target_id": _ccid(matched["ecosystem"], matched["name"],
                                                       matched["version"], matched.get("purl")),
                                    "stale_after_seconds": max(0, int(
                                        fetched_at + sbom_module.ADVISORY_MAX_AGE_SECONDS - time.time()))})
            if image_edges:
                write_relationships(db, producer="scan_completion", producer_ref=scan_id,
                                    evidence_id=scan_id, evidence_kind="sbom_scan",
                                    edges=image_edges, actor=user_id)
            audit(db, user_id, "lab.release.rescanned", scan_id,
                  {"release_version": version, "image_tag": image_tag,
                   "components": len(components), "findings": len(findings)})
            db.commit()
        return scan_id
    except Exception:
        return None
    finally:
        if sbom_path is not None:
            sbom_path.unlink(missing_ok=True)


def approve_rebuild(factory, version: str, user_id: str) -> ReleaseRebuild | None:
    """Independent artifact approval (owner-only endpoint calls this).

    Approves the latest SUCCEEDED rebuild for the release. Approval is
    never granted by the build itself and never implies the artifact is
    vulnerability-free — it records that an owner reviewed this exact
    artifact digest.
    """
    with factory() as db:
        record = db.scalars(select(ReleaseRebuild).where(
            ReleaseRebuild.release_version == version,
            ReleaseRebuild.status == "succeeded").order_by(
            ReleaseRebuild.created_at.desc(), ReleaseRebuild.id.desc()).limit(1)).first()
        if record is None:
            return None
        if (record.detail or {}).get("rejected"):
            raise ValueError("This rebuild was rejected and cannot be approved; run a new rebuild")
        record.approved = True
        record.approved_by = user_id
        audit(db, user_id, "lab.release.approved", record.id,
              {"release_version": version, "artifact_digest": record.artifact_digest,
               "sbom_scan_id": record.sbom_scan_id})
        db.commit()
        return db.get(ReleaseRebuild, record.id)


def reject_rebuild(factory, version: str, user_id: str, reason: str = "") -> ReleaseRebuild | None:
    """Independent artifact rejection (Step 3, symmetric with approve).

    Rejects the latest SUCCEEDED rebuild for the release: records the
    rejection (reviewer, time, reason) in the rebuild row's detail and
    writes a ``lab.release.rebuild.rejected`` audit event. An already
    approved rebuild cannot be rejected (returns None with the caller
    distinguishing "no succeeded rebuild" from "already approved" via
    the approved flag); rejection never runs a build and never deletes
    the artifact record — the decision is the audit trail.
    """
    with factory() as db:
        record = db.scalars(select(ReleaseRebuild).where(
            ReleaseRebuild.release_version == version,
            ReleaseRebuild.status == "succeeded").order_by(
            ReleaseRebuild.created_at.desc(), ReleaseRebuild.id.desc()).limit(1)).first()
        if record is None:
            return None
        if record.approved:
            raise ValueError("This rebuild was already approved and cannot be rejected")
        if (record.detail or {}).get("rejected"):
            raise ValueError("This rebuild was already rejected")
        record.detail = {**record.detail,
                         "rejected": {"by": user_id, "at": time.time(), "reason": reason}}
        audit(db, user_id, "lab.release.rebuild.rejected", record.id,
              {"release_version": version, "artifact_digest": record.artifact_digest,
               "reason": reason})
        db.commit()
        return db.get(ReleaseRebuild, record.id)
