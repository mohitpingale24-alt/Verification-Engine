"""List exports (final-gaps worker C, item 6).

``GET /api/exports/{kind}?format=json|csv`` for kinds:
vulnerabilities, incidents, jobs, resources, releases, audit-logs.

This covers the lists the audit (§6 area 12) found missing — JSON
only, no exports for jobs/incidents/vulnerabilities/audit lists.
The existing independent verification / replay export endpoints
(analysis, evidence-review, certificate, lab-run, policy recheck)
are NOT touched: different routes, different formats, unchanged.

Safety rules:
  * ``require_user`` on every kind; audit-logs is owner-only
    (it can name actors and targets across the workspace).
  * Every field passes through the existing redaction, and rows are
    built from an explicit allowlist of columns — no DSN, token,
    target, password or secret column is ever selected. (The
    ``SbomScan.target`` column is deliberately NOT an export kind.)
  * Size limit: at most 5,000 rows and 10 MB per export; beyond
    either the export is refused with 413 and nothing is streamed.
  * CSV formula-injection protection: any cell whose first
    non-space character is ``=``, ``+``, ``-``, ``@``, tab or CR is
    prefixed with a single quote, and the csv module quotes cells
    properly (commas, quotes, newlines).
"""
from __future__ import annotations

import csv
import io
import time
from datetime import datetime, timezone

from fastapi import Depends, HTTPException, Query
from fastapi.responses import Response
from sqlalchemy import func, select

from . import auth
from .data_collection.redact import redact_obj
from .data_collection.service import collected_resource_view
from .database import (Audit, CollectedResource, Incident, Job,
                       ReleaseRebuild, VulnerabilityFinding, Workspace,
                       audit, iso)

MAX_EXPORT_ROWS = 5000
MAX_EXPORT_BYTES = 10 * 1024 * 1024

_CSV_DANGEROUS_FIRST = frozenset(("=", "+", "-", "@", "\t", "\r"))


def _csv_cell(value) -> str:
    """One CSV cell, neutralised against formula injection.

    A leading ``= + - @`` (or tab / CR, which a spreadsheet may
    strip to expose the formula character) is defused by prefixing
    a single quote; the quote is part of the cell text, not an
    escape, so the value can never execute as a formula. Quoting
    of commas/quotes/newlines is left to the csv writer.
    """
    text = "" if value is None else str(value)
    stripped = text.lstrip(" \t\r\n")
    if stripped and stripped[0] in _CSV_DANGEROUS_FIRST:
        return "'" + text
    return text


def _rows(db, kind: str) -> list[dict]:
    """Allowlisted, redacted rows for one export kind."""
    if kind == "vulnerabilities":
        records = db.scalars(select(VulnerabilityFinding).order_by(
            VulnerabilityFinding.created_at.desc(),
            VulnerabilityFinding.id.desc())).all()
        return [redact_obj({
            "id": r.id, "scan_id": r.scan_id, "advisory_id": r.advisory_id,
            "component_name": r.component_name,
            "component_version": r.component_version,
            "severity": r.severity, "fixed_version": r.fixed_version,
            "summary": r.summary, "created_at": iso(r.created_at)})
            for r in records]
    if kind == "incidents":
        records = db.scalars(select(Incident).order_by(
            Incident.created_at.desc(), Incident.id.desc())).all()
        return [redact_obj({
            "id": r.id, "kind": r.kind, "severity": r.severity,
            "status": r.status, "title": r.title, "message": r.message,
            "source_id": r.source_id, "resource_id": r.resource_id,
            "finding_id": r.finding_id,
            "created_at": iso(r.created_at),
            "resolved_at": iso(r.resolved_at)})
            for r in records]
    if kind == "jobs":
        records = db.scalars(select(Job).order_by(
            Job.created_at.desc(), Job.id.desc())).all()
        return [redact_obj({
            "id": r.id, "kind": r.kind, "status": r.status,
            "progress": r.progress, "message": r.message,
            "created_at": iso(r.created_at),
            "started_at": iso(r.started_at),
            "finished_at": iso(r.finished_at),
            "result_id": r.result_id, "error": r.error,
            "cancel_requested": r.cancel_requested})
            for r in records]
    if kind == "resources":
        records = db.scalars(select(CollectedResource).order_by(
            CollectedResource.created_at.desc(),
            CollectedResource.id.desc())).all()
        # The existing view is the established safe shape (no config,
        # no secret-bearing fields); redact it as a second layer.
        return [redact_obj(collected_resource_view(record))
                for record in records]
    if kind == "releases":
        records = db.scalars(select(ReleaseRebuild).order_by(
            ReleaseRebuild.created_at.desc(),
            ReleaseRebuild.id.desc())).all()
        return [redact_obj({
            "id": r.id, "release_version": r.release_version,
            "source_digest": r.source_digest,
            "artifact_digest": r.artifact_digest, "image_id": r.image_id,
            "status": r.status, "sbom_scan_id": r.sbom_scan_id,
            "approved": r.approved, "error": r.error,
            "created_at": iso(r.created_at),
            "finished_at": iso(r.finished_at)})
            for r in records]
    if kind == "audit-logs":
        records = db.scalars(select(Audit).order_by(
            Audit.created_at.desc(), Audit.id.desc())).all()
        return [redact_obj({
            "id": r.id, "actor_id": r.actor_id, "action": r.action,
            "target_id": r.target_id, "details": r.details,
            "created_at": iso(r.created_at)})
            for r in records]
    raise HTTPException(404, "Unknown export kind")


_COUNT_MODELS = {
    "vulnerabilities": VulnerabilityFinding,
    "incidents": Incident,
    "jobs": Job,
    "resources": CollectedResource,
    "releases": ReleaseRebuild,
    "audit-logs": Audit,
}


def _filename(kind: str, fmt: str) -> str:
    stamp = datetime.now(timezone.utc).strftime("%Y%m%d")
    return f"cloudsentinel-{kind}-{stamp}.{fmt}"


def register_export_routes(app, factory) -> None:
    @app.get("/api/exports/{kind}")
    def export_list(kind: str,
                    format: str = Query("json", pattern="^(json|csv)$"),
                    user=Depends(auth.require_user)):
        if kind not in _COUNT_MODELS:
            raise HTTPException(404, "Unknown export kind")
        with factory() as db:
            if kind == "audit-logs":
                # Owner-only: the audit trail names actors and targets
                # across the whole workspace.
                workspace = db.get(Workspace, "primary")
                if not workspace or workspace.admin_id != user.id:
                    raise HTTPException(
                        403, "Only the workspace owner can export audit logs")
            count = db.scalar(select(func.count()).select_from(
                _COUNT_MODELS[kind])) or 0
            if count > MAX_EXPORT_ROWS:
                raise HTTPException(
                    413, f"Export refused: {count} rows exceeds the "
                         f"{MAX_EXPORT_ROWS}-row export limit; narrow the "
                         "workspace data first")
            rows = _rows(db, kind)
            if kind == "audit-logs":
                audit(db, user.id, "audit.exported", None,
                      {"kind": kind, "format": format, "rows": len(rows)})
                db.commit()
        if format == "csv":
            payload = _to_csv(rows)
        else:
            payload = _to_json(kind, rows)
        if len(payload) > MAX_EXPORT_BYTES:
            raise HTTPException(
                413, "Export refused: the export exceeds the 10 MB limit")
        media = "text/csv" if format == "csv" else "application/json"
        return Response(content=payload, media_type=media, headers={
            "Content-Disposition":
                f'attachment; filename="{_filename(kind, format)}"'})


def _to_json(kind: str, rows: list[dict]) -> bytes:
    import json
    return json.dumps({"kind": kind, "count": len(rows),
                       "exported_at": iso(time.time()),
                       "items": rows}, default=str).encode()


def _to_csv(rows: list[dict]) -> bytes:
    buffer = io.StringIO(newline="")
    writer = csv.writer(buffer, quoting=csv.QUOTE_MINIMAL)
    if not rows:
        writer.writerow(["(no rows)"])
        return buffer.getvalue().encode()
    columns = list(rows[0].keys())
    writer.writerow(columns)
    for row in rows:
        writer.writerow([_csv_cell(_csv_value(row.get(column)))
                         for column in columns])
    return buffer.getvalue().encode()


def _csv_value(value):
    if value is None:
        return ""
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, (dict, list)):
        import json
        return json.dumps(value, default=str)
    return value
