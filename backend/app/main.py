from __future__ import annotations

from contextlib import asynccontextmanager
from copy import deepcopy
from datetime import datetime, timezone
import base64
import math
import hashlib
import hmac
import json
import logging
import time
from threading import BoundedSemaphore
from pathlib import Path
from typing import Any, Literal

from fastapi import Body, Depends, FastAPI, HTTPException, Query, Request, Response
from fastapi.exceptions import RequestValidationError
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse, JSONResponse
from fastapi.staticfiles import StaticFiles
from sqlalchemy import and_, or_, func, select, text, update, delete
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm.exc import StaleDataError

from . import __version__
from . import auth
from .formal_verification import router as formal_verification_router
from . import gaps_recovery
from .threat_intel import routes as threat_intel_routes
from .config import Settings
from .database import CollectionRun, LabRun, Analysis, Audit, ContainmentPolicy, DomainRelationship, EvidenceReview, EvidenceSource, EvidenceSubmission, EvidenceMonitor, EvidenceMonitorRun, HardeningRecommendation, Incident, Inventory, Job, LoginSession, RecoveryContract, RecoverySelection, ReleaseRebuild, User, Workspace, audit, iso, make_database, migrate_database
from .database import CollectedResource, CollectionRoot, CollectionRun, DataSource, LiveEnvironment, SbomScan, SbomComponent, TelemetryEvent, VulnerabilityFinding, VulnerabilityFindingReview
from .database import P8RequalificationRun, P9LabRun, PgDestination, PgDestinationAudit, Proposal
from .schemas import OperationalLabJob, LocalLabJob, TeamMemberCreate, ChangePassword, ResetMemberPassword, Analyze, RecoverabilityJob, PolicyRecheck, CertificateVerification, ContractBody, EvidenceReviewRequest, EvidenceSourceCreate, EvidenceSubmissionRequest, EvidenceMonitorCreate, EvidenceMonitorPolicy, Harden, ImportInventory, Login, Scan, Setup, PolicySynthesisProposal, PolicySynthesisPreview
from .schemas import DefensiveCounterfactual, ExposureCutSets, DataSourceCreate, DataSourceUpdate, SbomScanCreate, PgDestinationCreate
from .schemas import CollectionRootCreate, ContainmentPolicyCreate, IncidentCreate, IncidentStatusUpdate, IncidentEvidenceAttach, IncidentRecoveryDecision, VulnerabilityReview, VulnerabilityIncidentCreate, RecoverySelectionCreate, RecoverySelectionApprove, ReleaseReject
from .data_collection import live_env as live_environment
from .data_collection.service import (collection_run_view, collected_resource_view, data_source_view,
                                      sbom_scan_view, telemetry_view)
from .data_collection.service import (_mark_flagged_analyses_stale,
                                      requalify_osv_scans)
from .relationships import (WORKSPACE_ID, RelationshipError, canonical_advisory_id,
                            canonical_component_id, canonical_resource_id,
                            edge_freshness, edge_view, impact_for, supersede_edges,
                            write_relationships)
from .secrets import seal
from .worker import Worker
from . import gaps_exports, gaps_notify, gaps_search
from .job_admission import reserve_job_admission

logger = logging.getLogger("cloudsentinel.api")

# L1 (Phase 6 verdict §4) — incident status machine, enforced by both
# /api/incidents/{id}/status and /api/incidents/{id}/resolve. The machine
# is the Step 3 lifecycle as documented in the change-status docstring and
# exercised by test_incident_status_lifecycle (open -> investigating ->
# contained -> resolved, with resolved -> open as the documented reopen):
#   open -> investigating
#   investigating -> contained | resolved
#   contained -> resolved
#   resolved -> open (reopen; clears resolved_at)
# Every other transition is rejected with 409. In particular open ->
# resolved is illegal (an incident may not be resolved before any
# investigation), and resolved is terminal except via reopen. Stepping
# back (investigating -> open, contained -> investigating) is likewise
# illegal: the audit trail is linear, and the only way back is reopening
# a resolved incident. The /status dropdown in Incidents.tsx still offers
# all four statuses; an illegal choice surfaces as the 409 error.
ALLOWED_INCIDENT_TRANSITIONS = {
    "open": {"investigating"},
    "investigating": {"contained", "resolved"},
    "contained": {"resolved"},
    "resolved": {"open"},
}


def collection_page(db, model, view, limit: int, cursor: str | None, *, conditions=(), cursor_scope=None):
    """Stable creation-order keyset pages; deletions do not shift later pages.

    Cursors are scoped to a collection and carry no authority. All endpoints
    still authenticate independently. This is not an atomic database snapshot.
    """
    scope = cursor_scope or model.__tablename__
    query = select(model).where(*conditions)
    if cursor:
        try:
            table, created_at, identity = json.loads(base64.urlsafe_b64decode(cursor.encode()))
            if (table != scope or type(created_at) not in (int, float)
                    or not math.isfinite(created_at) or not isinstance(identity, str)
                    or not identity or len(identity) > 36):
                raise ValueError()
        except (ValueError, TypeError, UnicodeError):
            raise HTTPException(422, "Invalid collection cursor") from None
        query = query.where(or_(model.created_at < created_at,
                               and_(model.created_at == created_at, model.id < identity)))
    records = db.scalars(query.order_by(model.created_at.desc(), model.id.desc()).limit(limit + 1)).all()
    more = len(records) > limit
    records = records[:limit]
    next_cursor = None
    if more:
        last = records[-1]
        next_cursor = base64.urlsafe_b64encode(json.dumps(
            [scope, last.created_at, last.id], separators=(",", ":")).encode()).decode()
    return {"items": [view(record) for record in records], "next_cursor": next_cursor,
            "has_more": more, "limit": limit}


def search_scope(model, q, status=None):
    # Bind continuation to the normalized search and status. SQL metacharacters
    # remain literal user text, never wildcard operators or executable SQL.
    return model.__tablename__ + ':' + hashlib.sha256(json.dumps([q, status], separators=(',', ':')).encode()).hexdigest() if q or status else model.__tablename__


def search_condition(q, *columns):
    return or_(*(column.icontains(q, autoescape=True) for column in columns))


def inventory_view(record: Inventory, detail=False):
    result = {"id": record.id, "name": record.name, "account_id": record.account_id,
              "regions": record.regions, "source": record.source, "created_at": iso(record.created_at),
              "resource_count": record.resource_count, "gap_count": record.gap_count}
    if detail:
        result["payload"] = record.payload
    return result


def contract_view(record: RecoveryContract):
    return {**record.body, "id": record.id, "version": record.version,
            "created_at": iso(record.created_at), "updated_at": iso(record.updated_at)}


def job_view(record: Job):
    return {**({"analysis_id": record.evidence_analysis_id} if record.kind == "evidence_review" else {}),"id": record.id, "kind": record.kind, "status": record.status, "progress": record.progress,
            "message": record.message, "created_at": iso(record.created_at), "started_at": iso(record.started_at),
            "finished_at": iso(record.finished_at), "result_id": record.result_id, "error": record.error,
            "cancel_requested": record.cancel_requested,
            # Final-gaps retry (migration 0018): getattr so the view works
            # even if gaps_retry was not imported in this process.
            "retried_from_job_id": getattr(record, "retried_from_job_id", None),
            "retry_count": getattr(record, "retry_count", 0),
            "retry_depth": getattr(record, "retry_depth", 0)}


def proposal_view(record: Proposal):
    return {"id": record.id, "job_id": record.job_id, "inventory_id": record.inventory_id,
            "contract_ids": record.contract_ids, "graph_fingerprint": record.graph_fingerprint,
            "engine_commit": record.engine_commit, "mapping_fingerprint": record.mapping_fingerprint,
            "status": record.status, "cut_ids": record.cut_ids,
            "findings_closed": record.findings_closed, "advisories_closed": record.advisories_closed,
            "cost_total": record.cost_total, "cost_is_lower_bound": record.cost_is_lower_bound,
            "verification": record.verification, "verdicts": record.verdicts,
            "stale_reason": record.stale_reason, "rejection_reason": record.rejection_reason,
            "supersedes_id": record.supersedes_id, "superseded_by_id": record.superseded_by_id,
            "created_by": record.created_by, "created_at": iso(record.created_at)}


def _attach_analysis_list_results(db, items):
    """Slim list projection for the Hardening / Containment columns (B3).

    The list view must not touch the deferred ``Analysis.result`` column:
    ``test_summary_projection`` pins the list path to a single statement and
    no deferred loads, and the stored result blobs are kilobytes each. So the
    scalars the list columns read are extracted with one ``json_extract``
    query over the page's ids and nested under ``result`` exactly as the
    frontend reads them (``hardeningStatus`` reads ``result.hardening.status``;
    ``certStatus`` reads ``result.strategy.timed_model.strategy_certificate``
    ``verification.status``, falling back to ``status``). Rows with no stored
    hardening status and no certificate keep no ``result`` key, as before.
    """
    ids = [item["id"] for item in items]
    if not ids:
        return
    rows = db.execute(
        select(Analysis.id,
               Analysis.result["hardening"]["status"].label("hardening_status"),
               Analysis.result["strategy"]["timed_model"]["strategy_certificate"]["status"].label("certificate_status"),
               Analysis.result["strategy"]["timed_model"]["strategy_certificate"]["verification"]["status"].label("certificate_verification_status"))
        .where(Analysis.id.in_(ids))).all()
    by_id = {item["id"]: item for item in items}
    for row in rows:
        projection = {}
        if isinstance(row.hardening_status, str):
            projection["hardening"] = {"status": row.hardening_status}
        slim_cert = {}
        if isinstance(row.certificate_status, str):
            slim_cert["status"] = row.certificate_status
        if isinstance(row.certificate_verification_status, str):
            slim_cert["verification"] = {"status": row.certificate_verification_status}
        if slim_cert:
            projection["strategy"] = {"timed_model": {"strategy_certificate": slim_cert}}
        if projection:
            by_id[row.id]["result"] = projection


def analysis_view(record: Analysis, detail=False):
    result = {"id": record.id, "contract_id": record.contract_id, "snapshot_id": record.snapshot_id,
              "contract_version": record.contract_version, "status": record.status,
              "created_at": iso(record.created_at), "summary": record.summary}
    if detail:
        result.update(result=record.result, bounds=record.bounds, contract_snapshot=record.contract_snapshot)
    return result


def evidence_review_time():
    """One server clock reading pins a review; clients cannot supply the time."""
    return datetime.now(timezone.utc)


def evidence_review_view(record: EvidenceReview):
    return {"id": record.id, "analysis_id": record.analysis_id,
            "comparison_snapshot_id": record.comparison_snapshot_id,
            "contract_version": record.contract_version, "checked_at": iso(record.created_at),
            "status": record.status, "report": record.report}


def evidence_source_view(record: EvidenceSource):
    return {"id": record.id, "name": record.name, "account_id": record.account_id,
            "regions": record.regions, "latest_sequence": record.latest_sequence,
            "created_at": iso(record.created_at)}


def evidence_submission_view(record: EvidenceSubmission):
    return {"id": record.id, "source_id": record.source_id, "sequence": record.sequence,
            "inventory_id": record.inventory_id, "idempotency_key": record.idempotency_key,
            "payload_sha256": record.payload_sha256, "created_at": iso(record.created_at)}


def evidence_monitor_view(record: EvidenceMonitor):
    return {"id": record.id, "analysis_id": record.analysis_id, "source_id": record.source_id,
            "interval_seconds": record.interval_seconds,
            "max_snapshot_age_seconds": record.max_snapshot_age_seconds,
            "enabled": record.enabled, "revision": record.revision,
            "next_due_at": iso(record.next_due_at), "active_job_id": record.active_job_id,
            "last_error": record.last_error,
            "created_at": iso(record.created_at), "updated_at": iso(record.updated_at)}


def evidence_monitor_run_view(db, record: EvidenceMonitorRun):
    job = db.get(Job, record.job_id)
    review = db.get(EvidenceReview, record.review_id) if record.review_id else None
    return {"id": record.id, "monitor_id": record.monitor_id, "job_id": record.job_id,
            "submission_id": record.submission_id, "review_id": record.review_id,
            "status": job.status if job else record.status,
            "monitor_revision": record.monitor_revision, "policy": record.policy,
            "created_at": iso(record.created_at), "finished_at": iso(record.finished_at),
            "job": job_view(job) if job else None, "review_status": review.status if review else None}


def validate_contract_references(db, body: ContractBody):
    snapshot = db.get(Inventory, body.snapshot_id)
    if not snapshot:
        raise HTTPException(404, "The selected inventory no longer exists")
    resources = {r["id"]: r for r in snapshot.payload["resources"]}
    principals = {p["arn"] for p in snapshot.payload.get("principals", [])}
    if body.workload_id not in resources or resources[body.workload_id]["type"] not in ("ec2_instance", "ebs_volume"):
        raise HTTPException(422, "Select an EC2 instance or EBS volume from this inventory")
    if any(x not in resources or resources[x]["type"] != "recovery_point" for x in body.backup_ids):
        raise HTTPException(422, "Select recovery points from this inventory")
    if any(x not in resources or resources[x]["type"] != "kms_key" for x in body.required_key_ids):
        raise HTTPException(422, "Select encryption keys from this inventory")
    for arn in (body.compromised_principal_arn, body.recovery_principal_arn, body.independent_recovery_principal_arn,
                body.destination.restore_role_arn):
        if arn and arn not in principals:
            raise HTTPException(422, "Select principals from this inventory; collect missing recovery accounts first")
    if body.compromised_principal_arn == body.recovery_principal_arn:
        # Shared authority is a legitimate case; the engine must examine its consequences.
        pass
    return snapshot


def _contract_edges(db, record: RecoveryContract, body: ContractBody, snapshot: Inventory):
    """Step 2a (P1) — producer contract_creation: PROTECTS contract ->
    workload, BACKS_UP workload -> each backup, RECOVERS_VIA contract ->
    recovery principals. Endpoints are canonicalized by the writer from
    the stored snapshot resource ids; the known set is the snapshot's
    own resources, so resolution is exact equality, never a search."""
    from .relationships import canonical_resource_id as _canon
    known = {_canon(r) for r in snapshot.payload.get("resources", [])}
    by_id = {r["id"]: r for r in snapshot.payload.get("resources", [])}
    edges = [{"source_type": "CONTRACT", "source_id": record.id,
              "source_version": record.version, "rel_type": "PROTECTS",
              "target_type": "RESOURCE", "target_id": body.workload_id,
              "target_kind": by_id[body.workload_id]["type"]},
             *[{"source_type": "RESOURCE", "source_id": body.workload_id,
                "source_kind": by_id[body.workload_id]["type"],
                "source_version": record.version, "rel_type": "BACKS_UP",
                "target_type": "RESOURCE", "target_id": backup,
                "target_kind": by_id[backup]["type"]}
               for backup in body.backup_ids]]
    for arn in (body.recovery_principal_arn, body.independent_recovery_principal_arn):
        if arn:
            edges.append({"source_type": "CONTRACT", "source_id": record.id,
                          "source_version": record.version, "rel_type": "RECOVERS_VIA",
                          "target_type": "PRINCIPAL", "target_id": arn})
    write_relationships(db, producer="contract_creation", producer_ref=record.id,
                        evidence_id=record.id, evidence_kind="contract",
                        edges=edges, known_resource_ids=known, actor=record.created_by)


def _supersede_contract_edges(db, contract_id: str, source_version: int | None, reason: str) -> int:
    """Supersede a contract's edges (by evidence id, all versions when
    source_version is None). Rows survive as history."""
    count = 0
    query = select(DomainRelationship).where(
        DomainRelationship.evidence_id == contract_id,
        DomainRelationship.evidence_kind == "contract",
        DomainRelationship.status == "active")
    if source_version is not None:
        query = query.where(DomainRelationship.source_version == source_version)
    for edge in db.scalars(query).all():
        edge.status = "superseded"
        edge.updated_at = time.time()
        edge.invalidation_reason = reason
        count += 1
    return count


def create_app(settings: Settings | None = None, *, worker_enabled: bool | None = None) -> FastAPI:
    settings = settings or Settings.from_environment()
    engine, factory = make_database(settings.database_url)

    @asynccontextmanager
    async def lifespan(app):
        if settings.auto_create_schema:
            migrate_database(settings.database_url)
        # Task R02: a process that died mid-restore leaves "running"
        # executions behind; reconcile them before anything runs.
        gaps_recovery.reconcile_interrupted_executions(factory)
        app.state.worker = Worker(factory, settings)
        if settings.embedded_worker if worker_enabled is None else worker_enabled:
            app.state.worker.start()
        live_environment.resume_live_environment(factory, settings)
        yield
        live_environment.stop_all_runners(settings)
        app.state.worker.stop()
        engine.dispose()

    app = FastAPI(title="CloudSentinel-X", version=__version__, lifespan=lifespan,
                  docs_url="/api/docs", openapi_url="/api/openapi.json")
    app.state.settings, app.state.engine, app.state.session_factory = settings, engine, factory
    # Final-gaps worker A: recovery execution routes (Evaluate / Approve /
    # Restore / Cancel / Validate / Export) live in gaps_recovery.py.
    app.include_router(gaps_recovery.router)
    # P6 threat-intel wiring (migration 0024): read route + refresh trigger.
    app.include_router(threat_intel_routes.router)
    app.include_router(formal_verification_router)
    app.add_middleware(CORSMiddleware, allow_origins=list(settings.allowed_origins), allow_credentials=True,
                       allow_methods=["GET", "POST", "PUT", "DELETE"],
                       allow_headers=["Content-Type", "X-CSRF-Token", "If-Match"])

    @app.middleware("http")
    async def security(request: Request, call_next):
        if request.method in ("POST", "PUT", "PATCH"):
            if request.headers.get("content-length", "").isdigit() and int(request.headers["content-length"]) > 25 * 1024 * 1024:
                return JSONResponse({"detail": "Request is too large (25 MB maximum)"}, status_code=413)
            chunks, size = [], 0
            async for chunk in request.stream():
                size += len(chunk)
                if size > 25 * 1024 * 1024:
                    return JSONResponse({"detail": "Request is too large (25 MB maximum)"}, status_code=413)
                chunks.append(chunk)
            # Starlette's cached request forwards this bounded body to the route.
            request._body = b"".join(chunks)
        response = await call_next(request)
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["Referrer-Policy"] = "same-origin"
        response.headers["X-Frame-Options"] = "DENY"
        response.headers["Content-Security-Policy"] = "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; font-src 'self'; connect-src 'self'; frame-ancestors 'none'; base-uri 'self'; form-action 'self'"
        if request.url.path.startswith("/api/"):
            response.headers["Cache-Control"] = "no-store"
        return response

    @app.exception_handler(RequestValidationError)
    async def validation_error(_, exc):
        # Do not echo passwords or request contents in validation diagnostics.
        return JSONResponse({"detail": [{"loc": e["loc"], "msg": e["msg"], "type": e["type"]}
                                       for e in exc.errors()]}, status_code=422)

    @app.get("/api/health")
    def health():
        try:
            with engine.connect() as connection:
                connection.execute(text("SELECT 1"))
        except Exception:
            return JSONResponse({"status": "unavailable", "version": __version__}, status_code=503)
        from .aws_cost_guard import policy_status
        return {"status": "ok", "version": __version__,
                "mode": "free_aws_metadata" if settings.cloud_access_enabled else "free_local",
                "cloud_access_enabled": settings.cloud_access_enabled,
                "cloud_cost_policy": policy_status()}

    @app.get("/api/auth/session")
    def session(request: Request):
        with factory() as db:
            setup_required = db.get(Workspace, "primary") is None
        try:
            user = auth.current_user(request)
            return {"authenticated": True, "setup_required": setup_required,
                    "user": {"id": user.id, "email": user.email, "name": user.name, "role": user.role},
                    "csrf_token": auth.csrf(request.cookies[auth.COOKIE], settings.secret)}
        except HTTPException:
            return {"authenticated": False, "setup_required": setup_required}

    @app.post("/api/auth/setup", status_code=201)
    def setup(body: Setup, request: Request, response: Response):
        auth.check_origin(request)
        auth.rate_limit(request)
        with factory() as db:
            if db.get(Workspace, "primary"):
                raise HTTPException(409, "Workspace already configured; sign in")
            user = User(email=body.email, name=body.name, password_hash=auth.password_hash(body.password))
            db.add(user)
            try:
                db.flush()
                db.add(Workspace(id="primary", admin_id=user.id))
                audit(db, user.id, "workspace.created", user.id)
                result = auth.create_session(request, response, db, user)
                db.commit()
                return result
            except IntegrityError:
                db.rollback()
                raise HTTPException(409, "Workspace already configured; sign in")

    @app.post("/api/auth/login")
    def login(body: Login, request: Request, response: Response):
        auth.check_origin(request)
        auth.rate_limit(request)
        with factory() as db:
            user = db.scalar(select(User).where(User.email == body.email))
            if not user or not auth.password_matches(body.password, user.password_hash):
                raise HTTPException(401, "Email or password is incorrect")
            unchanged = db.execute(update(User).where(User.id == user.id,
                User.password_hash == user.password_hash).values(password_hash=user.password_hash))
            if unchanged.rowcount != 1:
                raise HTTPException(401, "Account credentials changed; sign in again")
            result = auth.create_session(request, response, db, user)
            audit(db, user.id, "session.started")
            db.commit()
            return result

    @app.post("/api/auth/password", status_code=204)
    def change_password(body: ChangePassword, request: Request, response: Response,
                        user=Depends(auth.require_user)):
        auth.rate_limit(request)
        if not auth.password_matches(body.current_password, user.password_hash):
            raise HTTPException(403, "Current password is incorrect")
        if body.current_password == body.new_password:
            raise HTTPException(422, "Choose a different password")
        replacement = auth.password_hash(body.new_password)
        with factory() as db:
            changed = db.execute(update(User).where(User.id == user.id,
                User.password_hash == user.password_hash).values(password_hash=replacement))
            if changed.rowcount != 1:
                raise HTTPException(409, "Account changed; sign in again")
            db.execute(delete(LoginSession).where(LoginSession.user_id == user.id))
            audit(db, user.id, "account.password.changed", user.id)
            db.commit()
        response.delete_cookie(auth.COOKIE, path="/")

    @app.post("/api/team/{record_id}/password", status_code=204)
    def reset_member_password(record_id: str, body: ResetMemberPassword,
                              request: Request, user=Depends(auth.require_owner)):
        auth.rate_limit(request)
        replacement = auth.password_hash(body.new_password)
        with factory() as db:
            if db.get(Workspace, "primary").admin_id == record_id:
                raise HTTPException(409, "Use your own password-change form for the owner account")
            member = db.get(User, record_id)
            if not member:
                raise HTTPException(404, "Team member not found")
            previous = member.password_hash
            changed = db.execute(update(User).where(User.id == record_id,
                User.password_hash == previous).values(password_hash=replacement))
            if changed.rowcount != 1:
                raise HTTPException(409, "Account changed; refresh before trying again")
            db.execute(delete(LoginSession).where(LoginSession.user_id == record_id))
            audit(db, user.id, "team.member.password.reset", record_id,
                  {"access_restored": previous == auth.REVOKED_PASSWORD})
            db.commit()

    @app.get("/api/capabilities")
    def capabilities(user=Depends(auth.require_user)):
        from .capabilities import catalog
        return catalog()

    @app.get("/api/team")
    def team(limit: int = Query(200, ge=1, le=500), cursor: str | None = Query(None, max_length=1024),
             user=Depends(auth.require_owner)):
        with factory() as db:
            owner_id = db.get(Workspace, "primary").admin_id
            return collection_page(db, User, lambda member: {
                "id": member.id, "name": member.name, "email": member.email,
                "role": "owner" if member.id == owner_id else member.role,
                "access": "revoked" if member.password_hash == auth.REVOKED_PASSWORD else "active",
                "created_at": iso(member.created_at)}, limit, cursor)

    @app.get("/api/team/access")
    def team_access(user=Depends(auth.require_user)):
        with factory() as db:
            workspace = db.get(Workspace, "primary")
            return {"can_manage_team": bool(workspace and workspace.admin_id == user.id)}

    @app.post("/api/team", status_code=201)
    def add_member(body: TeamMemberCreate, user=Depends(auth.require_owner)):
        with factory() as db:
            member = User(name=body.name, email=body.email, role=body.role, password_hash=auth.password_hash(body.password))
            db.add(member)
            try:
                db.flush()
                audit(db, user.id, "team.member.created", member.id)
                db.commit()
            except IntegrityError:
                db.rollback()
                raise HTTPException(409, "An account with that email already exists")
            return {"id": member.id, "name": member.name, "email": member.email,
                    "role": member.role, "access": "active", "created_at": iso(member.created_at)}

    @app.post("/api/team/{record_id}/revoke", status_code=204)
    def revoke_member(record_id: str, user=Depends(auth.require_owner)):
        with factory() as db:
            if db.get(Workspace, "primary").admin_id == record_id:
                raise HTTPException(409, "The workspace owner's access cannot be revoked")
            member = db.get(User, record_id)
            if not member:
                raise HTTPException(404, "Team member not found")
            # Keep historical attribution and foreign keys. The sentinel also
            # rejects a session created by a concurrent, already-started login.
            member.password_hash = auth.REVOKED_PASSWORD
            db.execute(delete(LoginSession).where(LoginSession.user_id == record_id))
            audit(db, user.id, "team.member.revoked", record_id)
            db.commit()

    @app.post("/api/auth/logout", status_code=204)
    def logout(request: Request, response: Response, user=Depends(auth.require_user)):
        with factory() as db:
            record = db.get(LoginSession, auth.token_hash(request.cookies[auth.COOKIE]))
            if record:
                db.delete(record)
            audit(db, user.id, "session.ended")
            db.commit()
        response.delete_cookie(auth.COOKIE, path="/")

    @app.get("/api/aws/profiles")
    def profiles(user=Depends(auth.require_user)):
        from .aws_cost_guard import policy_status
        if not settings.cloud_access_enabled:
            return {"profiles": [], "default_region": None, "cloud_access_enabled": False,
                    "cloud_cost_policy": policy_status()}
        from .aws_collector import list_profiles
        return {**list_profiles(), "cloud_access_enabled": True, "cloud_cost_policy": policy_status()}

    @app.get("/api/overview")
    def overview(user=Depends(auth.require_user)):
        with factory() as db:
            snapshots = db.scalars(select(Inventory).order_by(Inventory.created_at.desc()).limit(5)).all()
            runs = db.scalars(select(Analysis).order_by(Analysis.created_at.desc()).limit(5)).all()
            jobs = db.scalars(select(Job).order_by(Job.created_at.desc()).limit(6)).all()
            active = db.scalar(select(func.count()).select_from(Job).where(Job.status.in_(["queued", "running"])))
            return {"counts": {"inventories": db.scalar(select(func.count()).select_from(Inventory)),
                               "resources": db.scalar(select(func.coalesce(func.sum(Inventory.resource_count), 0))),
                               "contracts": db.scalar(select(func.count()).select_from(RecoveryContract)),
                               "analyses": db.scalar(select(func.count()).select_from(Analysis)),
                               "active_jobs": active, "findings": db.scalar(select(func.coalesce(func.sum(Analysis.finding_count), 0))),
                               "data_sources": db.scalar(select(func.count()).select_from(DataSource)),
                               "telemetry_events": db.scalar(select(func.count()).select_from(TelemetryEvent)),
                               "sbom_findings": db.scalar(select(func.count()).select_from(VulnerabilityFinding)),
                               "live_transactions": db.scalar(select(func.coalesce(func.sum(LiveEnvironment.transaction_count), 0)))},
                    "latest_snapshots": [inventory_view(x) for x in snapshots[:5]],
                    "latest_runs": [analysis_view(x) for x in runs[:5]],
                    "latest_jobs": [job_view(x) for x in jobs],
                    "coverage_summary": runs[0].coverage if runs else []}

    @app.get("/api/inventories")
    def inventories(limit: int = Query(200, ge=1, le=500), cursor: str | None = Query(None, max_length=1024),
                    q: str = Query('', max_length=200), user=Depends(auth.require_user)):
        q = q.strip()
        with factory() as db:
            conditions = [search_condition(q, Inventory.name, Inventory.id, Inventory.account_id)] if q else []
            return collection_page(db, Inventory, inventory_view, limit, cursor, conditions=conditions,
                                   cursor_scope=search_scope(Inventory, q))

    @app.post("/api/inventories/validate")
    def validate_inventory(body: Any = Body(default=None), user=Depends(auth.require_user)):
        from .import_validation import validate_import
        return validate_import(body)

    @app.post("/api/inventories/import", status_code=201)
    def import_inventory(body: ImportInventory, request: Request, user=Depends(auth.require_user)):
        # Role matrix §5.1: an imported snapshot is evidence that
        # contracts and analyses depend on — owner-only, symmetric with
        # owner-only inventory delete below.
        auth.require_role(request, "owner")
        payload = body.payload.model_dump(mode="json")
        payload["source"] = "import"
        with factory() as db:
            record = Inventory(name=body.name, account_id=payload["account_id"], regions=payload["regions"],
                               source="import", payload=payload, resource_count=len(payload["resources"]),
                               gap_count=len(payload["gaps"]), created_by=user.id)
            db.add(record)
            db.flush()
            audit(db, user.id, "inventory.imported", record.id, {"resource_count": len(payload["resources"])})
            db.commit()
            return inventory_view(record, True)

    @app.get("/api/inventories/{record_id}")
    def inventory(record_id: str, summary: bool = False, user=Depends(auth.require_user)):
        from .data_collection.redact import redact_obj
        from .inventory_projection import shared_inventory_payload

        with factory() as db:
            record = db.get(Inventory, record_id)
            if not record:
                raise HTTPException(404, "Inventory not found")
            workspace = db.get(Workspace, "primary")
            configuration = not summary and bool(workspace) and workspace.admin_id == user.id
            result = redact_obj(inventory_view(record))
            result["payload_view"] = "configuration" if configuration else "summary"
            payload = record.payload or {}
            result["payload"] = redact_obj(payload) if configuration else shared_inventory_payload(payload)
            return result

    @app.get("/api/inventories/{record_id}/configuration")
    def inventory_configuration(record_id: str, user=Depends(auth.require_owner)):
        return inventory(record_id, summary=False, user=user)

    @app.delete("/api/inventories/{record_id}", status_code=204)
    def delete_inventory(record_id: str, request: Request, user=Depends(auth.require_user)):
        with factory() as db:
            record = db.get(Inventory, record_id)
            if not record:
                raise HTTPException(404, "Inventory not found")
            # NF2 same-class: deleting a snapshot is evidence deletion
            # (its derived edges go with it) — owner-only, like DELETE
            # /api/data-sources/{id}. Gate after the 404, before mutation.
            auth.require_owner(request)
            if db.scalar(select(RecoveryContract.id).where(RecoveryContract.snapshot_id == record_id).limit(1)) or \
                    db.scalar(select(Analysis.id).where(Analysis.snapshot_id == record_id).limit(1)) or \
                    db.scalar(select(EvidenceReview.id).where(EvidenceReview.comparison_snapshot_id == record_id).limit(1)) or \
                    db.scalar(select(EvidenceSubmission.id).where(EvidenceSubmission.inventory_id == record_id).limit(1)) or \
                    db.scalar(select(Proposal.id).where(Proposal.inventory_id == record_id).limit(1)) or \
                    any(j.params.get("snapshot_id") == record_id for j in db.scalars(select(Job).where(Job.status.in_(["queued", "running"])) )):
                raise HTTPException(409, "Inventory is referenced by a contract, assessment, evidence review, proposal, or active job")
            # DELETE-inventory 500 (round-2 Step 6): every sync-produced
            # inventory has a collection run pointing at it, and
            # collection_runs.inventory_id is NO ACTION — deleting the
            # row raised sqlite3.IntegrityError (500) before any edge
            # cleanup. Guarding the run with 409 was rejected: it would
            # make every sync-produced inventory undeletable forever.
            # The column is already nullable, so detach the runs instead
            # (run history is preserved; it just no longer points at a
            # deleted snapshot), and retire the inventory's derived
            # edges the same way remove_data_source does — superseded,
            # never deleted, with the reason recorded — so no active
            # edge can name the deleted inventory afterwards.
            detached = 0
            for run in db.scalars(select(CollectionRun).where(
                    CollectionRun.inventory_id == record_id)).all():
                run.inventory_id = None
                detached += 1
            retired = 0
            for edge in db.scalars(select(DomainRelationship).where(
                    DomainRelationship.status == "active")).all():
                if (edge.evidence_id == record_id and edge.evidence_kind == "inventory") or \
                        (edge.source_type == "INVENTORY" and edge.source_id == record_id) or \
                        (edge.target_type == "INVENTORY" and edge.target_id == record_id):
                    edge.status = "superseded"
                    edge.updated_at = time.time()
                    edge.invalidation_reason = "inventory_deleted"
                    retired += 1
            # Task 6: delete the row with a rowcount-checked Core delete,
            # AFTER the detach/retire above (the run FK still points at
            # the row until detached, so the delete must come last).
            # Two concurrent DELETEs both loaded the row via db.get, and
            # the ORM delete silently accepted a 0-row DELETE (SAWarning)
            # so both returned 204 with two inventory.deleted audit rows.
            # The loser now gets 404 here — before the audit row, and its
            # detach/retire changes roll back uncommitted. (delete is
            # already imported.)
            deleted = db.execute(delete(Inventory).where(
                Inventory.id == record_id)).rowcount
            if deleted == 0:
                raise HTTPException(404, "Inventory not found")
            audit(db, user.id, "inventory.deleted", record_id,
                  {"runs_detached": detached, "edges_superseded": retired})
            db.commit()

    @app.get("/api/evidence-sources")
    def evidence_sources(limit: int = Query(200, ge=1, le=500),
                         cursor: str | None = Query(None, max_length=1024), user=Depends(auth.require_user)):
        with factory() as db:
            return collection_page(db, EvidenceSource, evidence_source_view, limit, cursor)

    @app.post("/api/evidence-sources", status_code=201)
    def create_evidence_source(body: EvidenceSourceCreate, request: Request, user=Depends(auth.require_user)):
        # Evidence-source creation is owner-only (same Task 4D.4
        # pattern as the monitor endpoints): a collaborator could
        # otherwise create an evidence source. Denials are recorded
        # once by the shared auditing in auth.require_owner.
        auth.require_owner(request)
        with factory() as db:
            record = EvidenceSource(**body.model_dump(), created_by=user.id)
            db.add(record)
            db.flush()
            audit(db, user.id, "evidence.source.created", record.id)
            db.commit()
            return evidence_source_view(record)

    @app.get("/api/evidence-sources/{record_id}/submissions")
    def evidence_submissions(record_id: str, limit: int = Query(200, ge=1, le=500),
                             cursor: str | None = Query(None, max_length=1024), user=Depends(auth.require_user)):
        with factory() as db:
            if not db.get(EvidenceSource, record_id):
                raise HTTPException(404, "Evidence source not found")
            return collection_page(db, EvidenceSubmission, evidence_submission_view, limit, cursor,
                                   conditions=(EvidenceSubmission.source_id == record_id,),
                                   cursor_scope="evidence_submissions:" + record_id)

    @app.post("/api/evidence-sources/{record_id}/submissions", status_code=201)
    def submit_evidence(record_id: str, body: EvidenceSubmissionRequest, request: Request,
                        user=Depends(auth.require_user)):
        from .evidence_monitoring import MonitoringError, submit_source_inventory
        with factory() as db:
            # Task 4D.4 pattern (NF5 order): the 404 comes first, then
            # the gate, then the business call. A collaborator could
            # otherwise submit an inventory — a recorded declaration.
            # The source check here mirrors the one inside
            # submit_source_inventory; the endpoint's check runs first
            # so a missing source is still 404 for a collaborator.
            if not db.get(EvidenceSource, record_id):
                raise HTTPException(404, "Evidence source not found")
            auth.require_owner(request)
            try:
                submission, replayed = submit_source_inventory(
                    db, record_id, body.inventory_id, body.idempotency_key, user.id)
                db.commit()
            except MonitoringError as exc:
                db.rollback()
                raise HTTPException(exc.status_code, str(exc)) from None
            except IntegrityError:
                db.rollback()
                raise HTTPException(409, "Evidence source changed. Retry with the same submission key.") from None
            return {**evidence_submission_view(submission), "replayed": replayed}

    @app.get("/api/data-sources")
    def data_sources(limit: int = Query(200, ge=1, le=500),
                     cursor: str | None = Query(None, max_length=1024), user=Depends(auth.require_user)):
        with factory() as db:
            return collection_page(db, DataSource, data_source_view, limit, cursor)

    @app.post("/api/data-sources", status_code=201)
    def create_data_source(body: DataSourceCreate, request: Request, user=Depends(auth.require_user)):
        # Task 4B: creating a data source of any kind is owner-only.
        # The gate was postgres-only; a collaborator could create
        # local/git/sqlite/container/log sources. Denials are recorded
        # once by the shared auditing in auth.require_owner (Task 4A).
        auth.require_owner(request)
        from .data_collection.service import create_data_source
        try:
            with factory() as db:
                record = create_data_source(factory, body, user.id, settings.secret, settings=settings)
                return data_source_view(record)
        except ValueError as exc:
            raise HTTPException(422, str(exc)) from None

    @app.get("/api/data-sources/{record_id}")
    def data_source(record_id: str, user=Depends(auth.require_user)):
        with factory() as db:
            record = db.get(DataSource, record_id)
            if not record:
                raise HTTPException(404, "Data source not found")
            return data_source_view(record)

    @app.put("/api/data-sources/{record_id}")
    def update_data_source(record_id: str, body: DataSourceUpdate, request: Request,
                           user=Depends(auth.require_user)):
        with factory() as db:
            record = db.get(DataSource, record_id)
            if not record:
                raise HTTPException(404, "Data source not found")
            # B4 fix (Task 4B extension): the owner gate was postgres-only,
            # and PUT had no kind check at all — a collaborator could
            # disable (or rename / reschedule) the owner's postgres source.
            # Task 4B extends the gate to every kind: a collaborator must
            # not rename, reschedule or enable/disable any source. Denials
            # are recorded once by the shared auditing in
            # auth.require_owner (Task 4A).
            auth.require_owner(request)
            if body.name is not None:
                record.name = body.name
            if body.schedule_seconds is not None:
                record.schedule_seconds = body.schedule_seconds
                record.next_due_at = (time.time() + body.schedule_seconds) if body.schedule_seconds else None
            if body.enabled is not None:
                # Migration 0014: re-enabling a postgres source whose
                # destination is no longer allowlisted is refused — the
                # source stays paused until its destination is approved.
                if body.enabled and record.kind == "postgres_db":
                    from .data_collection import destinations
                    ok, reason = destinations.check_postgres_source(
                        factory, record, settings.secret, user.id)
                    if not ok:
                        raise HTTPException(422, reason or
                                            "PostgreSQL destination is not in the approved "
                                            "destination allowlist") from None
                record.enabled = body.enabled
            record.updated_at = time.time()
            audit(db, user.id, "data_source.updated", record_id)
            db.commit()
            return data_source_view(record)

    @app.delete("/api/data-sources/{record_id}", status_code=204)
    def delete_data_source(record_id: str, user=Depends(auth.require_owner)):
        from .data_collection.service import SourceRemovalConflict, remove_data_source
        try:
            removed = remove_data_source(factory, record_id, user.id)
        except SourceRemovalConflict as exc:
            raise HTTPException(409, str(exc)) from None
        if removed is None:
            raise HTTPException(404, "Data source not found")

    # --- PostgreSQL destination allowlist (migration 0014) -----------------
    # POLICY CHANGE (2026-12-01, user decision Option 2): the r4
    # public-only policy is REPLACED by this allowlist for postgres
    # destinations. A postgres DSN is authorized only when every
    # effective (host, port) matches an active entry here exactly — a
    # public destination with no entry is rejected like a private one.
    # Approval and revocation are owner-only (the owner gate is
    # postgres-only by the standing open decision; reviewers are
    # read-only everywhere and collaborators cannot approve). Reads
    # are open to any signed-in user; the per-destination audit trail
    # is owner-only.
    @app.post("/api/pg-destinations", status_code=201)
    def approve_pg_destination(body: PgDestinationCreate, user=Depends(auth.require_owner)):
        from .data_collection import destinations
        with factory() as db:
            try:
                record = destinations.approve_destination(
                    db, body.host, body.port, user.id, label=body.label, notes=body.notes,
                    secret=settings.secret)
            except ValueError as exc:
                message = str(exc)
                if "already approved" in message:
                    raise HTTPException(409, message) from None
                # R3-L1 (Task I02): a rejected approval writes a denial
                # row, like every other allowlist rejection. The helper
                # takes a DSN, so the host+port are rendered as one; it
                # stores counts only, never the host or a credential, and
                # a garbage host parses to no attribution instead of
                # failing. The duplicate (409) above is not a denial —
                # the destination is already approved — so it writes
                # nothing. The helper commits in its own session, so the
                # row survives this request's rollback.
                destinations.record_destination_denial(
                    factory, f"postgresql://{body.host}:{body.port}/",
                    user.id, message)
                raise HTTPException(422, message) from None
            db.commit()
            return destinations._destination_view(record)

    @app.get("/api/pg-destinations")
    def list_pg_destinations(user=Depends(auth.require_user)):
        from .data_collection import destinations
        with factory() as db:
            records = db.scalars(select(PgDestination).order_by(
                PgDestination.created_at.desc(), PgDestination.id.desc())).all()
            return {"items": [destinations._destination_view(record) for record in records]}

    @app.get("/api/pg-destinations/{destination_id}")
    def get_pg_destination(destination_id: str, user=Depends(auth.require_user)):
        from .data_collection import destinations
        with factory() as db:
            record = db.get(PgDestination, destination_id)
            if not record:
                raise HTTPException(404, "PostgreSQL destination not found")
            return destinations._destination_view(record)

    @app.post("/api/pg-destinations/{destination_id}/revoke")
    def revoke_pg_destination(destination_id: str, user=Depends(auth.require_owner)):
        from .data_collection import destinations
        with factory() as db:
            record = db.get(PgDestination, destination_id)
            if not record:
                raise HTTPException(404, "PostgreSQL destination not found")
            try:
                destinations.revoke_destination(db, record, user.id,
                                              secret=settings.secret)
            except ValueError as exc:
                raise HTTPException(409, str(exc)) from None
            # Final-gaps (worker C): a revocation is a real event with
            # its audit row above ("pg_destination.revoked", written by
            # revoke_destination) — notify alongside it, once per
            # destination.
            gaps_notify.notify(
                db, kind="destination_revoked",
                title=f"PostgreSQL destination revoked: {record.host}:{record.port}",
                body=("A PostgreSQL destination was revoked. Sources using "
                      "it are refused until it is approved again."),
                link="#/settings", record_id=record.id,
                dedupe_key=f"destination_revoked:{record.id}", user_id=user.id)
            db.commit()
            return destinations._destination_view(record)

    @app.get("/api/pg-destinations/{destination_id}/audit")
    def pg_destination_audit(destination_id: str, user=Depends(auth.require_owner)):
        from .data_collection import destinations
        with factory() as db:
            if not db.get(PgDestination, destination_id):
                raise HTTPException(404, "PostgreSQL destination not found")
            records = db.scalars(select(PgDestinationAudit).where(
                PgDestinationAudit.destination_id == destination_id).order_by(
                PgDestinationAudit.created_at.desc(),
                PgDestinationAudit.id.desc())).all()
            return {"items": [destinations._audit_view(record) for record in records]}

    @app.get("/api/collection-roots")
    def collection_roots(user=Depends(auth.require_user)):
        from .data_collection.boundaries import default_roots
        with factory() as db:
            items = [{"id": record.id, "path": record.path, "created_by": record.created_by,
                      "created_at": iso(record.created_at)}
                     for record in db.scalars(select(CollectionRoot).order_by(
                         CollectionRoot.created_at, CollectionRoot.id)).all()]
        return {"items": items, "defaults": default_roots(settings)}

    @app.post("/api/collection-roots", status_code=201)
    def create_collection_root(body: CollectionRootCreate, user=Depends(auth.require_owner)):
        from .data_collection.boundaries import validate_collection_root
        try:
            resolved = validate_collection_root(body.path, settings, factory)
        except ValueError as exc:
            raise HTTPException(422, str(exc)) from None
        with factory() as db:
            existing = db.scalar(select(CollectionRoot).where(CollectionRoot.path == str(resolved)))
            if existing is not None:
                return {"id": existing.id, "path": existing.path, "created_by": existing.created_by,
                        "created_at": iso(existing.created_at)}
            record = CollectionRoot(path=str(resolved), created_by=user.id)
            db.add(record)
            db.flush()
            audit(db, user.id, "collection_root.created", record.id, {"path": str(resolved)})
            db.commit()
            return {"id": record.id, "path": record.path, "created_by": record.created_by,
                    "created_at": iso(record.created_at)}

    @app.delete("/api/collection-roots/{record_id}", status_code=204)
    def delete_collection_root(record_id: str, user=Depends(auth.require_owner)):
        with factory() as db:
            record = db.get(CollectionRoot, record_id)
            if not record:
                raise HTTPException(404, "Collection root not found")
            db.delete(record)
            audit(db, user.id, "collection_root.deleted", record_id, {"path": record.path})
            db.commit()

    @app.post("/api/data-sources/{record_id}/test")
    def test_data_source(record_id: str, request: Request, user=Depends(auth.require_user)):
        from .data_collection.service import test_connection
        with factory() as db:
            record = db.get(DataSource, record_id)
            if not record:
                raise HTTPException(404, "Data source not found")
            # Task 4B: testing a connection of any kind is owner-only
            # (was postgres-only) — the gate sits before test_connection
            # runs, so a denied attempt never reaches the collector.
            # Denials are recorded once by the shared auditing in
            # auth.require_owner (Task 4A).
            auth.require_owner(request)
        return test_connection(factory, record_id, settings.secret, settings=settings,
                               user_id=user.id)

    @app.post("/api/data-sources/{record_id}/sync", status_code=202)
    def sync_data_source(record_id: str, request: Request, user=Depends(auth.require_user)):
        with factory() as db:
            record = db.get(DataSource, record_id)
            if not record:
                raise HTTPException(404, "Data source not found")
            # Task 4B: syncing any source is owner-only (was postgres-only).
            # The gate sits before the allowlist and enabled checks, so a
            # denied sync never reaches the collector and never reports a
            # 409 for a source the requester must not touch. Denials are
            # recorded once by the shared auditing in auth.require_owner.
            auth.require_owner(request)
            if record.kind == "postgres_db":
                # Migration 0014: refuse to queue a sync whose
                # destination is no longer allowlisted (revoked after
                # creation). run_collection re-checks at execution time.
                from .data_collection import destinations
                ok, reason = destinations.check_postgres_source(
                    factory, record, settings.secret, user.id)
                if not ok:
                    raise HTTPException(422, reason or
                                        "PostgreSQL destination is not in the approved "
                                        "destination allowlist") from None
            if not record.enabled:
                raise HTTPException(409, "Data source is paused; enable it before synchronizing")
            existing = next((job for job in db.scalars(select(Job).where(
                Job.kind == "collection", Job.status.in_(["queued", "running"]))).all()
                if (job.params or {}).get("source_id") == record_id), None)
            if existing is not None:
                return JSONResponse(content=job_view(existing), status_code=200)
            reserve_job_admission(db)
            # Re-check the duplicate condition now that we hold the admission
            # lock. The first check above ran before the lock, so a concurrent
            # sync could have committed while this request waited for it;
            # without this re-check both requests would create a job (F07B:
            # two simultaneous syncs both returned 202 with two distinct
            # jobs). The lock serializes writers, so a live duplicate
            # committed by the first request is visible to this re-check.
            # Same fix shape as the F01 retry race (gaps_retry.py).
            existing = next((job for job in db.scalars(select(Job).where(
                Job.kind == "collection", Job.status.in_(["queued", "running"]))).all()
                if (job.params or {}).get("source_id") == record_id), None)
            if existing is not None:
                view = job_view(existing)
                db.rollback()
                return JSONResponse(content=view, status_code=200)
            return save_job(db, user, "collection", {"source_id": record_id})

    @app.get("/api/data-sources/{record_id}/runs")
    def data_source_runs(record_id: str, limit: int = Query(200, ge=1, le=500),
                         cursor: str | None = Query(None, max_length=1024), user=Depends(auth.require_user)):
        with factory() as db:
            if not db.get(DataSource, record_id):
                raise HTTPException(404, "Data source not found")
            return collection_page(db, CollectionRun, collection_run_view, limit, cursor,
                                   conditions=(CollectionRun.source_id == record_id,),
                                   cursor_scope="collection_runs:" + record_id)

    @app.get("/api/data-sources/{record_id}/resources")
    def data_source_resources(record_id: str, limit: int = Query(200, ge=1, le=500),
                              cursor: str | None = Query(None, max_length=1024),
                              kind: str = Query("", max_length=40),
                              change: str = Query("", max_length=20), user=Depends(auth.require_user)):
        with factory() as db:
            if not db.get(DataSource, record_id):
                raise HTTPException(404, "Data source not found")
            conditions = [CollectedResource.source_id == record_id]
            if kind:
                conditions.append(CollectedResource.kind == kind)
            if change:
                conditions.append(CollectedResource.last_change == change)
            scope = "collected_resources:" + record_id + ":" + kind + ":" + change
            return collection_page(db, CollectedResource, collected_resource_view, limit, cursor,
                                   conditions=tuple(conditions), cursor_scope=scope)

    @app.get("/api/telemetry")
    def telemetry(limit: int = Query(200, ge=1, le=500),
                  cursor: str | None = Query(None, max_length=1024),
                  kind: str = Query("", max_length=32),
                  resource_id: str = Query("", max_length=2048),
                  source_id: str = Query("", max_length=36), user=Depends(auth.require_user)):
        with factory() as db:
            conditions = []
            if kind:
                conditions.append(TelemetryEvent.kind == kind)
            if resource_id:
                conditions.append(TelemetryEvent.resource_id == resource_id)
            if source_id:
                conditions.append(TelemetryEvent.source_id == source_id)
            scope = "telemetry_events:" + kind + ":" + resource_id + ":" + source_id
            return collection_page(db, TelemetryEvent, telemetry_view, limit, cursor,
                                   conditions=tuple(conditions), cursor_scope=scope)

    @app.post("/api/admin/telemetry-redaction-repair")
    def telemetry_redaction_repair(user=Depends(auth.require_owner)):
        from .data_collection.redact import redact_obj, redact_text
        scanned = repaired = 0
        batch_size = 100
        offset = 0
        with factory() as db:
            while True:
                batch = db.scalars(select(TelemetryEvent).order_by(
                    TelemetryEvent.id).offset(offset).limit(batch_size)).all()
                if not batch:
                    break
                for event in batch:
                    scanned += 1
                    new_message = redact_text(event.message or "")
                    new_details = redact_obj(event.details or {})
                    if new_message != event.message or new_details != event.details:
                        event.message = new_message
                        event.details = new_details
                        repaired += 1
                offset += len(batch)
                db.flush()
            audit(db, user.id, "telemetry.redaction_repair", None,
                  {"scanned": scanned, "repaired": repaired})
            db.commit()
        return {"scanned": scanned, "repaired": repaired}

    @app.get("/api/sbom-scans")
    def sbom_scans(limit: int = Query(200, ge=1, le=500),
                   cursor: str | None = Query(None, max_length=1024),
                   source_id: str = Query("", max_length=36), user=Depends(auth.require_user)):
        with factory() as db:
            conditions = []
            if source_id:
                conditions.append(SbomScan.source_id == source_id)
            return collection_page(db, SbomScan, lambda r: sbom_scan_view(r), limit, cursor,
                                   conditions=tuple(conditions), cursor_scope="sbom_scans:" + source_id)

    @app.post("/api/sbom-scans", status_code=201)
    def create_sbom_scan(body: SbomScanCreate, request: Request, user=Depends(auth.require_user)):
        from .data_collection.boundaries import validate_filesystem_path
        from .data_collection.redact import redact_text
        # NF5: resolve the source and apply the postgres owner gate
        # BEFORE path validation — as rescan/rederive/flag-stale already
        # do (gate before unseal/mutation). Validating the path first
        # let a collaborator distinguish a missing source (404) from an
        # existing postgres source (403) and used the endpoint as a
        # path-validation oracle. Order now: 404 (missing source) ->
        # 403 (postgres source, collaborator) -> 422 (bad path).
        if body.source_id:
            with factory() as db:
                source = db.get(DataSource, body.source_id)
                if not source:
                    raise HTTPException(404, "Data source not found")
        # Task 4C: creating a scan of any kind is owner-only (was
        # postgres-linked only) — a collaborator must not attach a scan
        # (and queue a job) to any source, or create an unlinked scan.
        # Gate after the source 404, before path validation, preserving
        # the NF5 404 -> 403 -> 422 order. Denials are recorded once by
        # the shared auditing in auth.require_owner (Task 4A).
        auth.require_owner(request)
        try:
            validate_filesystem_path(body.target, settings=settings, factory=factory)
        except ValueError as exc:
            raise HTTPException(422, str(exc)) from None
        with factory() as db:
            # R1 (Step 1): follow the data-source precedent (F5) — if the
            # target carries a detectable secret, store only the redacted
            # display copy in `target` and seal the real path in
            # `target_sealed` (unsealed at run time by scan_target()).
            # Secret-free targets are stored raw exactly as before, so
            # generate_sbom() keeps working on real directories.
            redacted_target = redact_text(body.target)
            sealed_target = seal(body.target, settings.secret) if redacted_target != body.target else None
            record = SbomScan(source_id=body.source_id, target=redacted_target, tool="pending",
                              status="queued", created_by=user.id, target_sealed=sealed_target)
            db.add(record)
            db.flush()
            audit(db, user.id, "sbom_scan.created", record.id, {"target": redact_text(body.target)})
            db.commit()
            scan_id = record.id
        with factory() as db:
            job = save_job(db, user, "sbom_scan", {"scan_id": scan_id, "offline": body.offline})
        with factory() as db:
            return sbom_scan_view(db.get(SbomScan, scan_id))

    @app.get("/api/sbom-scans/{record_id}")
    def sbom_scan(record_id: str, user=Depends(auth.require_user)):
        with factory() as db:
            record = db.get(SbomScan, record_id)
            if not record:
                raise HTTPException(404, "SBOM scan not found")
            findings = [{"advisory_id": f.advisory_id, "component_name": f.component_name,
                         "component_version": f.component_version, "severity": f.severity,
                         "fixed_version": f.fixed_version, "summary": f.summary}
                        for f in db.scalars(select(VulnerabilityFinding).where(
                            VulnerabilityFinding.scan_id == record_id))]
            return sbom_scan_view(record, findings)

    def component_view(db, record: SbomComponent):
        """A scanned component with its scan, finding count and stale flag.

        Stale is derived, never stored on the row: the component is stale
        when an AFFECTS edge targeting its canonical id was invalidated
        (flag-stale action) and no active edge has re-verified it since.
        """
        scan = db.get(SbomScan, record.scan_id)
        finding_count = db.scalar(select(func.count()).select_from(VulnerabilityFinding).where(
            VulnerabilityFinding.scan_id == record.scan_id,
            VulnerabilityFinding.component_name == record.name,
            VulnerabilityFinding.component_version == record.version)) or 0
        try:
            canonical = canonical_component_id(record.ecosystem, record.name,
                                               record.version, record.purl)
        except RelationshipError:
            canonical = None
        stale = False
        if canonical is not None:
            stale = db.scalar(select(func.count()).select_from(DomainRelationship).where(
                DomainRelationship.target_type == "COMPONENT",
                DomainRelationship.target_id == canonical,
                DomainRelationship.rel_type == "AFFECTS",
                DomainRelationship.status == "invalidated")) > 0
        return {"id": record.id, "scan_id": record.scan_id,
                "scan_target": scan.target if scan else None,
                "scan_status": scan.status if scan else None,
                "name": record.name, "version": record.version,
                "ecosystem": record.ecosystem, "purl": record.purl,
                "digest": record.digest, "canonical_id": canonical,
                "finding_count": finding_count, "stale": stale,
                "created_at": iso(record.created_at)}

    @app.get("/api/components")
    def components(limit: int = Query(200, ge=1, le=500),
                   cursor: str | None = Query(None, max_length=1024),
                   q: str = Query("", max_length=200),
                   scan_id: str | None = Query(None, max_length=36),
                   ecosystem: str | None = Query(None, max_length=40),
                   stale: bool | None = Query(None),
                   user=Depends(auth.require_user)):
        """Dependencies as real records (Step 3): SBOM components from
        real scans, with purl-canonical ids from the relationship model.
        """
        with factory() as db:
            conditions = []
            if scan_id:
                conditions.append(SbomComponent.scan_id == scan_id)
            if ecosystem:
                conditions.append(SbomComponent.ecosystem == ecosystem)
            if q:
                conditions.append(search_condition(
                    q, SbomComponent.name, SbomComponent.version,
                    SbomComponent.ecosystem, SbomComponent.purl))
            scope = search_scope(SbomComponent, q) + (f":{scan_id}" if scan_id else "")
            if stale is None:
                return collection_page(db, SbomComponent,
                                       lambda r: component_view(db, r), limit, cursor,
                                       conditions=tuple(conditions), cursor_scope=scope)
            # Stale is derived from edge state, so it cannot be a SQL
            # predicate: walk raw pages until one yields matches, and
            # return exactly that page's matches with its own cursor —
            # never a short page with a wrong "more" flag, never a skipped
            # row. A raw page holds at most `limit` rows, so its matches
            # always fit this page.
            raw_cursor, has_more = cursor, True
            while has_more:
                page = collection_page(db, SbomComponent,
                                       lambda r: component_view(db, r), limit, raw_cursor,
                                       conditions=tuple(conditions), cursor_scope=scope)
                matched = [item for item in page["items"] if item["stale"] is stale]
                if matched:
                    return {"items": matched, "next_cursor": page["next_cursor"],
                            "has_more": page["has_more"], "limit": limit}
                raw_cursor, has_more = page["next_cursor"], page["has_more"]
            return {"items": [], "next_cursor": None, "has_more": False, "limit": limit}

    @app.post("/api/sbom-scans/{record_id}/rescan", status_code=201)
    def rescan_sbom_scan(record_id: str, request: Request, user=Depends(auth.require_user)):
        """Queue a fresh scan of the same target (Vulnerabilities page).

        The new scan row reuses the original target — unsealed server-side
        for secret-bearing targets — and source, so the operator never
        retypes (or sees) a sealed path. The original scan row is kept as
        history; the new run supersedes its edges on completion.
        """
        from .data_collection.boundaries import validate_filesystem_path
        from .data_collection.redact import redact_text
        from .data_collection.service import scan_target
        from .secrets import seal as seal_value
        with factory() as db:
            original = db.get(SbomScan, record_id)
            if not original:
                raise HTTPException(404, "SBOM scan not found")
            # Task 4C: rescanning any scan is owner-only (was
            # postgres-linked only). Gate before the target is unsealed,
            # so a denied rescan never sees a sealed path. Denials are
            # recorded once by the shared auditing in auth.require_owner.
            auth.require_owner(request)
            target = scan_target(original, settings.secret)
            source_id = original.source_id
        try:
            validate_filesystem_path(target, settings=settings, factory=factory)
        except ValueError as exc:
            raise HTTPException(422, str(exc)) from None
        with factory() as db:
            redacted_target = redact_text(target)
            sealed_target = seal_value(target, settings.secret) if redacted_target != target else None
            record = SbomScan(source_id=source_id, target=redacted_target, tool="pending",
                              status="queued", created_by=user.id, target_sealed=sealed_target)
            db.add(record)
            db.flush()
            audit(db, user.id, "sbom_scan.rescan", record.id,
                  {"original_scan_id": record_id, "target": redact_text(target)})
            db.commit()
            scan_id = record.id
        with factory() as db:
            save_job(db, user, "sbom_scan", {"scan_id": scan_id, "offline": False})
        with factory() as db:
            return sbom_scan_view(db.get(SbomScan, scan_id))

    @app.post("/api/sbom-scans/{record_id}/rederive")
    def rederive_scan(record_id: str, request: Request, user=Depends(auth.require_user)):
        """Re-derive a scan's components and dependency edges from its
        stored SBOM document (Dependencies page).

        No external scanner runs: the stored SBOM is re-parsed, the
        component rows are rewritten, and CONTAINS / AFFECTS edges are
        re-derived — edges for components that left the SBOM are
        superseded, edges still derivable are re-verified active. A scan
        with no stored SBOM document cannot be re-derived (409).
        """
        from .data_collection import sbom as sbom_module
        with factory() as db:
            record = db.get(SbomScan, record_id)
            if not record:
                raise HTTPException(404, "SBOM scan not found")
            # Task 4C: re-deriving any scan is owner-only (was
            # postgres-linked only) — re-deriving rewrites the scan's
            # components and edges. Gate before any mutation. Denials are
            # recorded once by the shared auditing in auth.require_owner.
            auth.require_owner(request)
            document = record.sbom
            if not isinstance(document, dict):
                raise HTTPException(409, "This scan has no stored SBOM document to re-derive from")
            components, error = sbom_module.parse_sbom_document(document)
            if error:
                raise HTTPException(422, f"The stored SBOM could not be parsed: {error}")
            # An SBOM re-derive has neither new external advisory evidence
            # nor the exact package identity returned by the scanner.
            external = record.tool in ("grype", "trivy", "pip-audit")
            findings = () if external else db.scalars(select(VulnerabilityFinding).where(
                VulnerabilityFinding.scan_id == record_id)).all()
            db.execute(SbomComponent.__table__.delete().where(
                SbomComponent.scan_id == record_id))
            for component in components:
                db.add(SbomComponent(scan_id=record_id, name=component["name"],
                                     version=component["version"],
                                     ecosystem=component["ecosystem"],
                                     purl=component.get("purl"),
                                     digest=component.get("digest")))
            db.flush()
            edges = []
            by_name_version = {(c["name"], c["version"]): c for c in components}
            for component in components:
                edges.append({"source_type": "SBOM_SCAN", "source_id": record_id,
                              "rel_type": "CONTAINS", "target_type": "COMPONENT",
                              "target_id": canonical_component_id(
                                  component["ecosystem"], component["name"],
                                  component["version"], component.get("purl")),
                              "stale_after_seconds": None})
            skipped = []
            for finding in findings:
                matched = by_name_version.get(
                    (finding.component_name, finding.component_version))
                if matched is None:
                    skipped.append(finding.advisory_id)
                    continue
                try:
                    advisory_id = canonical_advisory_id(finding.advisory_id)
                except RelationshipError:
                    skipped.append(finding.advisory_id)
                    continue
                edges.append({"source_type": "ADVISORY", "source_id": advisory_id,
                              "rel_type": "AFFECTS", "target_type": "COMPONENT",
                              "target_id": canonical_component_id(
                                  matched["ecosystem"], matched["name"],
                                  matched["version"], matched.get("purl")),
                              "detail": {"fixed_version": finding.fixed_version}
                              if finding.fixed_version else {}})
            # Supersede only the edges this re-derivation no longer
            # produces; write_relationships upserts the rest back active.
            wanted = {(e["source_id"], e["rel_type"], e["target_id"]) for e in edges}
            derived_types = ("CONTAINS",) if external else ("CONTAINS", "AFFECTS")
            for edge in db.scalars(select(DomainRelationship).where(
                    DomainRelationship.evidence_id == record_id,
                    DomainRelationship.rel_type.in_(derived_types),
                    DomainRelationship.status == "active")).all():
                if (edge.source_id, edge.rel_type, edge.target_id) not in wanted:
                    edge.status = "superseded"
                    edge.updated_at = time.time()
                    edge.invalidation_reason = "rederived"
            if edges:
                write_relationships(db, producer="scan_completion", producer_ref=record_id,
                                    evidence_id=record_id, evidence_kind="sbom_scan",
                                    edges=edges, actor=user.id)
            record.component_count = len(components)
            audit(db, user.id, "sbom_scan.rederived", record_id,
                  {"components": len(components), "edges": len(edges),
                   "skipped_advisories": sorted(set(skipped))})
            db.commit()
            return {"scan_id": record_id, "components": len(components),
                    "edges": len(edges), "skipped_advisories": sorted(set(skipped))}

    @app.post("/api/sbom-scans/{record_id}/components/{component_id}/flag-stale")
    def flag_component_stale(record_id: str, component_id: str, request: Request,
                             user=Depends(auth.require_user)):
        """Flag one component stale (Dependencies page).

        Invalidates the component's AFFECTS edges through the existing
        invalidation path and flags dependent assessments stale via the
        scan's evidenced chain, so reassessment is triggered, never
        silently skipped. The component row and its scan are kept.
        """
        from .data_collection.service import flag_analyses_for_scan
        with factory() as db:
            scan = db.get(SbomScan, record_id)
            if not scan:
                raise HTTPException(404, "SBOM scan not found")
            component = db.get(SbomComponent, component_id)
            if not component or component.scan_id != record_id:
                raise HTTPException(404, "Component not found in this scan")
            # Task 4C: flagging any scan's component stale is owner-only
            # (was postgres-linked only) — flagging invalidates AFFECTS
            # edges and flags dependent analyses. Gate before any
            # mutation. Denials are recorded once by the shared auditing
            # in auth.require_owner (Task 4A).
            auth.require_owner(request)
            try:
                canonical = canonical_component_id(
                    component.ecosystem, component.name, component.version,
                    component.purl)
            except RelationshipError as exc:
                raise HTTPException(422, str(exc)) from None
            invalidated = 0
            # L3: scope to THIS scan's edges only (evidence_id == this
            # scan). The old query matched every active AFFECTS edge for
            # the component across all scans, so flagging one scan's
            # component invalidated other scans' edges for the same
            # component too. AFFECTS rows are keyed (advisory, component)
            # and shared across scans, so the scan that last verified a
            # row owns it via evidence_id; edges another scan owns are
            # untouched by this flag.
            for edge in db.scalars(select(DomainRelationship).where(
                    DomainRelationship.workspace_id == WORKSPACE_ID,
                    DomainRelationship.evidence_id == record_id,
                    DomainRelationship.target_type == "COMPONENT",
                    DomainRelationship.target_id == canonical,
                    DomainRelationship.rel_type == "AFFECTS",
                    DomainRelationship.status == "active")).all():
                edge.status = "invalidated"
                edge.invalidated_at = time.time()
                edge.invalidated_by = user.id
                edge.invalidation_reason = "component_flagged_stale"
                edge.updated_at = time.time()
                invalidated += 1
            db.commit()
        flagged = flag_analyses_for_scan(
            factory, record_id, user.id,
            reason=(f"Component {component.name} {component.version} was flagged "
                    f"stale; reassess before relying on assessments of this release."))
        with factory() as db:
            audit(db, user.id, "component.flagged_stale", component_id,
                  {"scan_id": record_id, "canonical_id": canonical,
                   "invalidated_edges": invalidated, "flagged_analyses": flagged})
            db.commit()
        return {"component_id": component_id, "canonical_id": canonical,
                "invalidated_edges": invalidated, "flagged_analyses": flagged}

    def vulnerability_view(db, record: VulnerabilityFinding):
        scan = db.get(SbomScan, record.scan_id)
        review = db.scalars(select(VulnerabilityFindingReview).where(
            VulnerabilityFindingReview.finding_id == record.id)).first()
        incident_ids = [row[0] for row in db.execute(select(Incident.id).where(
            Incident.finding_id == record.id)).all()]
        return {"id": record.id, "scan_id": record.scan_id,
                "scan_target": scan.target if scan else None,
                "scan_status": scan.status if scan else None,
                "advisory_id": record.advisory_id,
                "component_name": record.component_name,
                "component_version": record.component_version,
                "severity": record.severity, "fixed_version": record.fixed_version,
                "summary": record.summary, "created_at": iso(record.created_at),
                "reviewed_by": review.reviewed_by if review else None,
                "reviewed_at": iso(review.created_at) if review else None,
                "review_note": review.note if review else None,
                "incident_ids": incident_ids}

    @app.get("/api/vulnerabilities")
    def vulnerabilities(limit: int = Query(200, ge=1, le=500),
                        cursor: str | None = Query(None, max_length=1024),
                        q: str = Query("", max_length=200),
                        severity: str | None = Query(None, max_length=20),
                        scan_id: str | None = Query(None, max_length=36),
                        reviewed: bool | None = Query(None),
                        user=Depends(auth.require_user)):
        """Vulnerability findings from real VulnerabilityFinding rows
        (Step 3), with their scan, persisted review state and linked
        incidents. Findings are never invented: a row exists only when a
        scan recorded it.
        """
        with factory() as db:
            conditions = []
            if severity:
                conditions.append(func.lower(VulnerabilityFinding.severity) == severity.strip().lower())
            if scan_id:
                conditions.append(VulnerabilityFinding.scan_id == scan_id)
            if q:
                conditions.append(search_condition(
                    q, VulnerabilityFinding.advisory_id,
                    VulnerabilityFinding.component_name,
                    VulnerabilityFinding.component_version))
            if reviewed is True:
                conditions.append(VulnerabilityFinding.id.in_(
                    select(VulnerabilityFindingReview.finding_id)))
            elif reviewed is False:
                conditions.append(~VulnerabilityFinding.id.in_(
                    select(VulnerabilityFindingReview.finding_id)))
            return collection_page(db, VulnerabilityFinding,
                                   lambda r: vulnerability_view(db, r), limit, cursor,
                                   conditions=tuple(conditions),
                                   cursor_scope=search_scope(VulnerabilityFinding, q))

    @app.post("/api/vulnerabilities/{finding_id}/review")
    def review_vulnerability(finding_id: str, body: VulnerabilityReview,
                             user=Depends(auth.require_user)):
        """Mark an advisory reviewed (Vulnerabilities page). One review
        per finding; re-reviewing replaces the note and reviewer. The
        review is persisted with an audit event — a finding with no row
        is unreviewed, never assumed reviewed.
        """
        with factory() as db:
            finding = db.get(VulnerabilityFinding, finding_id)
            if not finding:
                raise HTTPException(404, "Vulnerability finding not found")
            review = db.scalars(select(VulnerabilityFindingReview).where(
                VulnerabilityFindingReview.finding_id == finding_id)).first()
            if review is None:
                review = VulnerabilityFindingReview(
                    finding_id=finding_id, reviewed_by=user.id,
                    note=body.note or None)
                db.add(review)
            else:
                review.reviewed_by = user.id
                review.note = body.note or None
                review.created_at = time.time()
            db.flush()
            audit(db, user.id, "vulnerability.reviewed", finding_id,
                  {"advisory_id": finding.advisory_id,
                   "component": f"{finding.component_name} {finding.component_version}"})
            db.commit()
            return vulnerability_view(db, finding)

    @app.post("/api/vulnerabilities/{finding_id}/incidents", status_code=201)
    def link_finding_to_incident(finding_id: str, body: VulnerabilityIncidentCreate,
                                 user=Depends(auth.require_user)):
        """Link a finding to an incident (Vulnerabilities page): creates
        the incident through the real Incident model, with finding_id set
        and the advisory/component/scan recorded in details.
        """
        from .data_collection.redact import redact_text
        with factory() as db:
            finding = db.get(VulnerabilityFinding, finding_id)
            if not finding:
                raise HTTPException(404, "Vulnerability finding not found")
            title = redact_text(body.title or (f"Vulnerability {finding.advisory_id} in "
                                   f"{finding.component_name} {finding.component_version}"))
            record = Incident(kind="vulnerability", severity=body.severity,
                              title=title, message=redact_text(body.message),
                              finding_id=finding.id, created_by=user.id,
                              details={"advisory_id": finding.advisory_id,
                                       "component_name": finding.component_name,
                                       "component_version": finding.component_version,
                                       "scan_id": finding.scan_id})
            db.add(record)
            db.flush()
            audit(db, user.id, "incident.reported", record.id,
                  {"kind": "vulnerability", "severity": body.severity,
                   "finding_id": finding.id})
            db.commit()
            return incident_view(record)

    @app.get("/api/live-environment")
    def live_environment_status(user=Depends(auth.require_user)):
        return live_environment.live_env_view(live_environment.get_live_env(factory))

    @app.post("/api/live-environment/start")
    def start_live_environment(user=Depends(auth.require_owner)):
        return live_environment.start_live_environment(factory, settings, user.id)

    @app.post("/api/live-environment/stop")
    def stop_live_environment(user=Depends(auth.require_owner)):
        return live_environment.stop_live_environment(factory, settings, user.id)

    @app.get("/api/analyses/{record_id}/evidence-monitors")
    def evidence_monitors(record_id: str, limit: int = Query(200, ge=1, le=500),
                          cursor: str | None = Query(None, max_length=1024), user=Depends(auth.require_user)):
        with factory() as db:
            if not db.get(Analysis, record_id):
                raise HTTPException(404, "Analysis not found")
            return collection_page(db, EvidenceMonitor, evidence_monitor_view, limit, cursor,
                                   conditions=(EvidenceMonitor.analysis_id == record_id,),
                                   cursor_scope="evidence_monitors:" + record_id)

    @app.post("/api/analyses/{record_id}/evidence-monitors", status_code=201)
    def create_evidence_monitor(record_id: str, body: EvidenceMonitorCreate, request: Request,
                                user=Depends(auth.require_user)):
        from .evidence_monitoring import MonitoringError, validate_monitor_binding
        with factory() as db:
            # Task 4D.4: monitor creation is owner-only. The 404s come
            # first (NF5 order), then the gate, then the business
            # preconditions in validate_monitor_binding (409s). Denials
            # are recorded by the shared Task 4A auditing in require_owner.
            if not db.get(Analysis, record_id):
                raise HTTPException(404, "Analysis not found")
            if not db.get(EvidenceSource, body.source_id):
                raise HTTPException(404, "Evidence source not found")
            auth.require_owner(request)
            try:
                _, source = validate_monitor_binding(db, record_id, body.source_id)
            except MonitoringError as exc:
                raise HTTPException(exc.status_code, str(exc)) from None
            now = evidence_review_time().timestamp()
            record = EvidenceMonitor(analysis_id=record_id, **body.model_dump(), created_by=user.id,
                                     created_at=now, updated_at=now, next_due_at=now)
            db.add(record)
            db.flush()
            write_relationships(db, producer="monitor_creation", producer_ref=record.id,
                                evidence_id=record.id, evidence_kind="evidence_monitor",
                                edges=[{"source_type": "EVIDENCE_MONITOR", "source_id": record.id,
                                        "rel_type": "MONITORS", "target_type": "ANALYSIS",
                                        "target_id": record_id},
                                       {"source_type": "EVIDENCE_MONITOR", "source_id": record.id,
                                        "rel_type": "MONITORS", "target_type": "EVIDENCE_SOURCE",
                                        "target_id": source.id}],
                                actor=user.id)
            audit(db, user.id, "evidence.monitor.created", record.id,
                  {"analysis_id": record_id, "source_id": source.id, "enabled": record.enabled})
            db.commit()
            return evidence_monitor_view(record)

    @app.put("/api/evidence-monitors/{record_id}")
    def update_evidence_monitor(record_id: str, body: EvidenceMonitorPolicy, request: Request,
                                user=Depends(auth.require_user)):
        with factory() as db:
            record = db.get(EvidenceMonitor, record_id)
            if not record:
                raise HTTPException(404, "Evidence monitor not found")
            # Task 4D.4: monitor modification is owner-only — including
            # `enabled`, which is the activation/suspension control.
            # The gate runs after the 404 and before the If-Match checks,
            # so every unauthorized request is 403 and changes nothing.
            # Denials are recorded by the shared Task 4A auditing.
            auth.require_owner(request)
            expected = request.headers.get("if-match")
            if expected is None:
                raise HTTPException(428, "If-Match must contain the monitor revision; refresh before saving")
            if (len(expected) > 20 or not expected.strip('"')
                    or any(character not in "0123456789" for character in expected.strip('"'))):
                raise HTTPException(400, "If-Match must contain a numeric monitor revision")
            revision = int(expected.strip('"'))
            if revision < 1 or revision >= 9223372036854775807:
                raise HTTPException(400, "If-Match monitor revision is outside the supported range")
            now = evidence_review_time().timestamp()
            changed = db.execute(update(EvidenceMonitor).where(
                EvidenceMonitor.id == record_id, EvidenceMonitor.revision == revision).values(
                    **body.model_dump(), revision=revision + 1, updated_at=now, next_due_at=now, last_error=None))
            if changed.rowcount != 1:
                db.rollback()
                raise HTTPException(409, "This monitor changed. Refresh before saving your edits.")
            audit(db, user.id, "evidence.monitor.updated", record_id,
                  {"revision": revision + 1, "enabled": body.enabled})
            db.commit()
            db.refresh(record)
            return evidence_monitor_view(record)

    @app.get("/api/evidence-monitors/{record_id}/runs")
    def evidence_monitor_runs(record_id: str, limit: int = Query(200, ge=1, le=500),
                              cursor: str | None = Query(None, max_length=1024), user=Depends(auth.require_user)):
        with factory() as db:
            if not db.get(EvidenceMonitor, record_id):
                raise HTTPException(404, "Evidence monitor not found")
            return collection_page(db, EvidenceMonitorRun, lambda row: evidence_monitor_run_view(db, row),
                                   limit, cursor, conditions=(EvidenceMonitorRun.monitor_id == record_id,),
                                   cursor_scope="evidence_monitor_runs:" + record_id)

    @app.get("/api/contracts")
    def contracts(limit: int = Query(200, ge=1, le=500), cursor: str | None = Query(None, max_length=1024),
                    q: str = Query('', max_length=200), user=Depends(auth.require_user)):
        q = q.strip()
        with factory() as db:
            conditions = [search_condition(q, RecoveryContract.name, RecoveryContract.id, RecoveryContract.body['workload_id'].as_string())] if q else []
            return collection_page(db, RecoveryContract, contract_view, limit, cursor, conditions=conditions,
                                   cursor_scope=search_scope(RecoveryContract, q))

    @app.post("/api/contracts", status_code=201)
    def create_contract(body: ContractBody, user=Depends(auth.require_owner)):
        # NF2: creating the object the 2.0 verifier checks is
        # owner-only — see update_contract.
        with factory() as db:
            snapshot = validate_contract_references(db, body)
            record = RecoveryContract(name=body.name, snapshot_id=body.snapshot_id,
                                      body=body.model_dump(mode="json"), created_by=user.id)
            db.add(record)
            db.flush()
            _contract_edges(db, record, body, snapshot)
            audit(db, user.id, "contract.created", record.id)
            db.commit()
            return contract_view(record)

    @app.get("/api/contracts/{record_id}")
    def contract(record_id: str, user=Depends(auth.require_user)):
        with factory() as db:
            record = db.get(RecoveryContract, record_id)
            if not record:
                raise HTTPException(404, "Recovery contract not found")
            return contract_view(record)

    @app.put("/api/contracts/{record_id}")
    def update_contract(record_id: str, body: ContractBody, request: Request, user=Depends(auth.require_user)):
        with factory() as db:
            record = db.get(RecoveryContract, record_id)
            if not record:
                raise HTTPException(404, "Recovery contract not found")
            # NF2: the contract is the object the 2.0 verifier checks —
            # a collaborator must not rewrite it (e.g. re-pointing it
            # at a weaker snapshot or loosening rpo_minutes, which
            # would make a fresh analysis verify a weakened contract).
            # Gate after the 404, before any validation or mutation.
            # A denial is recorded once by the shared auditing in
            # auth.require_owner (Task 4A) — no route-level wrap here,
            # so the denial can never be recorded twice.
            auth.require_owner(request)
            expected = request.headers.get("if-match")
            if expected is None:
                raise HTTPException(400, "If-Match header is required")
            if expected is not None:
                if not expected.strip('"').isdigit():
                    raise HTTPException(400, "If-Match must contain the contract version")
                if int(expected.strip('"')) != record.version:
                    raise HTTPException(409, "This contract changed. Reload it before saving your edits.")
            validate_contract_references(db, body)
            old_version = record.version
            record.name, record.snapshot_id, record.body = body.name, body.snapshot_id, body.model_dump(mode="json")
            record.version += 1
            record.updated_at = time.time()
            # Step 2a (P1): old-version edges -> superseded, new-version
            # edges written in the same transaction; analyses of the old
            # version are flagged stale (contract version mismatch).
            _supersede_contract_edges(db, record.id, old_version, "contract_version_superseded")
            snapshot = db.get(Inventory, body.snapshot_id)
            _contract_edges(db, record, body, snapshot)
            _mark_flagged_analyses_stale(db, [record.id], f"contract-update:{record.id}",
                                         user.id, reason=(
                "The recovery contract was updated to a new version after "
                "this assessment; reassess before relying on this result."))
            audit(db, user.id, "contract.updated", record.id, {"version": record.version})
            try:
                db.commit()
            except StaleDataError:
                db.rollback()
                raise HTTPException(409, "This contract changed. Reload it before saving your edits.")
            return contract_view(record)

    @app.delete("/api/contracts/{record_id}", status_code=204)
    def delete_contract(record_id: str, request: Request, user=Depends(auth.require_user)):
        with factory() as db:
            record = db.get(RecoveryContract, record_id)
            if not record:
                raise HTTPException(404, "Recovery contract not found")
            # NF2: same gate as PUT — see update_contract. A denial is
            # recorded once by the shared auditing in auth.require_owner
            # (Task 4A).
            auth.require_owner(request)
            if db.scalar(select(Analysis.id).where(Analysis.contract_id == record_id).limit(1)) or \
                    any(j.params.get("contract_id") == record_id for j in db.scalars(select(Job).where(Job.status.in_(["queued", "running"])) )):
                raise HTTPException(409, "Contract is referenced by an analysis or active job")
            _supersede_contract_edges(db, record_id, None, "contract_deleted")
            db.delete(record)
            audit(db, user.id, "contract.deleted", record_id)
            db.commit()

    def save_job(db, user, kind, params):
        reserve_job_admission(db)
        if kind == "p9_lab_run" and db.scalar(select(Job.id).where(
            Job.kind == kind, Job.status.in_(("queued", "running")),
        ).limit(1)):
            raise HTTPException(409, "An operational lab run is already active")
        queued = db.scalar(select(func.count()).select_from(Job).where(Job.status.in_(["queued", "running"])))
        if queued >= 50:
            raise HTTPException(429, "Job queue is full; wait for active jobs to complete")
        job = Job(kind=kind, params=params, created_by=user.id)
        db.add(job)
        db.flush()
        audit(db, user.id, f"job.{kind}.queued", job.id)
        db.commit()
        return job_view(job)

    @app.post("/api/jobs/local-lab", status_code=202)
    def local_lab(body: LocalLabJob, user=Depends(auth.require_user)):
        if body.adapter == "postgres" and not settings.local_postgres_lab:
            raise HTTPException(409, "Local PostgreSQL exercises are disabled")
        with factory() as db:
            from .lab.software import manifest_digest
            digest_value = manifest_digest()
            approvals = db.scalars(select(Audit).where(Audit.action == "lab.manifest.approved"))
            approved = any(row.details.get("sha256") == digest_value for row in approvals)
            return save_job(db, user, "local_lab", {**body.model_dump(), "approved_manifest": digest_value if approved else None})

    @app.post("/api/lab/manifest/approve")
    def approve_lab_manifest(body: dict, user=Depends(auth.require_owner)):
        from .lab.software import manifest_digest
        digest_value = manifest_digest()
        if body != {"sha256": digest_value}:
            raise HTTPException(409, "Refresh and review the packaged manifest revision")
        with factory() as db:
            audit(db, user.id, "lab.manifest.approved", "payments-v1", {"sha256": digest_value})
            db.commit()
        return {"sha256": digest_value}

    @app.get("/api/lab/releases")
    def lab_releases(user=Depends(auth.require_user)):
        from .lab.software import release_inventory, manifest_digest
        return {**release_inventory(), "manifest_sha256": manifest_digest(),
                "local_postgres_lab": settings.local_postgres_lab}

    @app.get("/api/lab/runs")
    def lab_runs(limit: int = Query(50, ge=1, le=200), cursor: str | None = Query(None, max_length=1024),
                 user=Depends(auth.require_user)):
        with factory() as db:
            return collection_page(db, LabRun, lambda r: {"id": r.id, "status": r.status,
                "created_at": iso(r.created_at)}, limit, cursor)

    @app.get("/api/lab/runs/{record_id}")
    def lab_run(record_id: str, user=Depends(auth.require_user)):
        with factory() as db:
            record = db.get(LabRun, record_id)
            if not record:
                raise HTTPException(404, "Lab run not found")
            return {"id": record.id, "status": record.status, "created_at": iso(record.created_at), "result": record.result}

    @app.get("/api/lab/runs/{record_id}/export")
    def lab_export(record_id: str, user=Depends(auth.require_user)):
        from .lab.checker import verify_bundle
        with factory() as db:
            record = db.get(LabRun, record_id)
            if not record:
                raise HTTPException(404, "Lab run not found")
            bundle = {**record.result, "independent_check": verify_bundle(record.result)}
            return JSONResponse(bundle, headers={"Content-Disposition": 'attachment; filename="local-lab-evidence.json"'})

    @app.post("/api/jobs/operational-lab", status_code=202)
    def operational_lab(body: OperationalLabJob, user=Depends(auth.require_owner)):
        from .operational_lab import queue_lab_run_params

        if body.adapter == "postgres" and not settings.local_postgres_lab:
            raise HTTPException(409, "Local PostgreSQL exercises are disabled")
        with factory() as db:
            return save_job(db, user, "p9_lab_run",
                            queue_lab_run_params(postgres=body.adapter == "postgres"))

    @app.get("/api/operational-lab/runs")
    def operational_lab_runs(limit: int = Query(25, ge=1, le=100),
                             cursor: str | None = Query(None, max_length=1024),
                             user=Depends(auth.require_owner)):
        with factory() as db:
            return collection_page(
                db, P9LabRun, lambda run: {
                    "id": run.id, "verdict": run.verdict, "created_at": iso(run.created_at),
                    "rows_lost": run.rows_lost, "export_id": run.export_id,
                }, limit, cursor, conditions=(P9LabRun.actor == user.id,),
                cursor_scope="operational-lab:" + user.id,
            )

    @app.get("/api/operational-lab/runs/{run_id}")
    def operational_lab_run(run_id: str, user=Depends(auth.require_owner)):
        with factory() as db:
            run = db.get(P9LabRun, run_id)
            if not run or run.actor != user.id:
                raise HTTPException(404, "Operational lab run not found")
            return {key: getattr(run, key) for key in (
                "id", "job_id", "verdict", "steps", "manifest", "rows_lost",
                "measured_recovery_seconds", "created_at", "finished_at", "export_id",
            )}

    @app.get("/api/operational-lab/runs/{run_id}/export")
    def operational_lab_export(run_id: str, user=Depends(auth.require_owner)):
        with factory() as db:
            run = db.get(P9LabRun, run_id)
            if not run or run.actor != user.id or run.export_id is None:
                raise HTTPException(404, "Operational lab evidence not found")
            return Response(run.export_content, media_type="application/zip", headers={
                "Content-Disposition": 'attachment; filename="operational-lab-evidence.zip"',
            })

    @app.post("/api/lab/verify")
    def lab_verify(body: dict = Body(...), user=Depends(auth.require_user)):
        from .lab.checker import verify_bundle
        return verify_bundle(body)

    @app.post("/api/jobs/scan", status_code=202)
    def scan(body: Scan, request: Request, user=Depends(auth.require_user)):
        # Role matrix §11.1: queuing a live AWS scan is owner-only (a
        # credentialed cloud call with assumed roles / external IDs).
        auth.require_role(request, "owner")
        if not settings.cloud_access_enabled:
            raise HTTPException(403, "Free local mode blocks live AWS calls. Import an existing inventory to analyze it locally.")
        params = body.model_dump(exclude={"external_id"})
        from .aws_cost_guard import policy_status
        params["cloud_cost_policy"] = policy_status()
        if body.external_id:
            if not body.role_arn:
                raise HTTPException(422, "An external ID requires an assumed role")
            params["external_id_sealed"] = seal(body.external_id, settings.secret)
        with factory() as db:
            return save_job(db, user, "scan", params)

    @app.post("/api/jobs/analyze", status_code=202)
    def analyze(body: Analyze, user=Depends(auth.require_user)):
        with factory() as db:
            contract = db.get(RecoveryContract, body.contract_id)
            if not contract:
                raise HTTPException(404, "Recovery contract not found")
            return save_job(db, user, "analysis", {"contract_id": contract.id, "contract_version": contract.version,
                                                  "snapshot_id": contract.snapshot_id, "contract": contract.body,
                                                  "bounds": body.bounds.model_dump(exclude_none=True)})

    @app.post("/api/jobs/recoverability", status_code=202)
    def recoverability(body: RecoverabilityJob, user=Depends(auth.require_user)):
        with factory() as db:
            contract = db.get(RecoveryContract, body.contract_id)
            if not contract:
                raise HTTPException(404, "Recovery contract not found")
            return save_job(db, user, "recoverability", {"contract_id": contract.id, "contract_version": contract.version,
                                                         "snapshot_id": contract.snapshot_id, "contract": contract.body,
                                                         "bounds": body.bounds.model_dump(exclude_none=True),
                                                         "harden": body.harden})

    @app.post("/api/v4/policy-synthesis/proposals", status_code=202)
    def propose_policy_synthesis(body: PolicySynthesisProposal, user=Depends(auth.require_user)):
        # P5 (design §11.1): the synthesis runs as a job, not as a
        # synchronous call — the engine runs can take up to
        # timeout_seconds. Gate matches the recoverability-job route.
        # There is no apply endpoint: a proposal is a draft, never
        # an installed policy.
        with factory() as db:
            inventory = db.get(Inventory, body.inventory_id)
            if not inventory:
                raise HTTPException(404, "Inventory not found")
            for contract_id in body.contract_ids:
                contract = db.get(RecoveryContract, contract_id)
                if not contract:
                    raise HTTPException(404, f"Recovery contract not found: {contract_id}")
                if contract.snapshot_id != inventory.id:
                    raise HTTPException(422, f"Recovery contract {contract_id} is not on this inventory")
            return save_job(db, user, "policy_synthesis", {
                "inventory_id": inventory.id, "contract_ids": list(body.contract_ids),
                "bounds": body.bounds.model_dump(exclude_none=True)})

    @app.get("/api/v4/policy-synthesis/proposals/{record_id}")
    def poll_policy_synthesis(record_id: str, user=Depends(auth.require_user)):
        with factory() as db:
            record = db.get(Job, record_id)
            if not record or record.kind != "policy_synthesis" or record.created_by != user.id:
                raise HTTPException(404, "Policy synthesis proposal not found")
            view = job_view(record)
            view["result"] = (record.params or {}).get("result")
            # The proposal id rides alongside the result once the Job
            # completes (design §2.6); None while it is still running
            # or the run produced no proposal. The lookup follows the
            # poll's own gate — the result already carries the
            # proposal's content — while the row itself is readable
            # only through the owner-scoped endpoints below.
            view["proposal_id"] = db.scalar(
                select(Proposal.id).where(Proposal.job_id == record_id))
            return view

    @app.get("/api/v4/policy-synthesis/proposals")
    def list_policy_synthesis_proposals(
            inventory_id: str | None = Query(None, max_length=36),
            contract_id: str | None = Query(None, max_length=36),
            status: str | None = Query(None, max_length=20),
            limit: int = Query(200, ge=1, le=500), cursor: str | None = Query(None, max_length=1024),
            user=Depends(auth.require_user)):
        # P5 proposals table (migration 0028, Addendum 366 D4): an
        # operator lists their own proposals. The list is the table's
        # reason to exist — the Job poll is per-job, this is per
        # proposal, with inventory / contract / status filters. The
        # list/search UI lands later; this endpoint is the API for it.
        conditions = [Proposal.created_by == user.id]
        if inventory_id:
            conditions.append(Proposal.inventory_id == inventory_id)
        if status:
            conditions.append(Proposal.status == status)
        with factory() as db:
            if contract_id:
                # contract_ids is a JSON list; membership is stated
                # explicitly per dialect. SQLAlchemy's JSON .contains()
                # renders a LIKE substring match on both dialects —
                # wrong (contract-1 would match contract-10) — so it
                # is not used. The Postgres branch is the JSONB
                # element operator; the SQLite branch is json_each.
                if db.get_bind().dialect.name == "postgresql":
                    from sqlalchemy import cast
                    from sqlalchemy.dialects.postgresql import JSONB
                    conditions.append(cast(Proposal.contract_ids, JSONB).has_key(contract_id))
                else:
                    conditions.append(text(
                        "EXISTS (SELECT 1 FROM json_each(proposals.contract_ids) "
                        "WHERE value = :contract_id)").bindparams(contract_id=contract_id))
            scope = "proposals:" + hashlib.sha256(json.dumps(
                [inventory_id, contract_id, status], separators=(",", ":")).encode()).hexdigest()
            return collection_page(db, Proposal, proposal_view, limit, cursor,
                                   conditions=conditions, cursor_scope=scope)

    @app.get("/api/v4/policy-synthesis/proposals/by-id/{proposal_id}")
    def get_policy_synthesis_proposal(proposal_id: str, user=Depends(auth.require_user)):
        # One proposal row by its own id. The path segment is separate
        # from the Job poll (GET .../proposals/{record_id}) on purpose:
        # a Job id must never resolve as a proposal id, and a proposal
        # id must never resolve as a Job id (design §2.6). A proposal
        # belonging to another user reads as not found.
        from .proposal_evidence import proposal_unknown_reasons, proposal_validity
        from .security_graph import begin_projection_read

        with factory() as db:
            begin_projection_read(db)
            record = db.get(Proposal, proposal_id)
            if not record or record.created_by != user.id:
                raise HTTPException(404, "Policy synthesis proposal not found")
            response = {**proposal_view(record),
                        "validity": proposal_validity(db, record, now=time.time()),
                        "unknown_reasons": proposal_unknown_reasons(db, record)}
            # D2 (Hold 35): genuine originating tie evidence, when the
            # originating job's result carries it. Historical proposals
            # whose job result predates tie information get no key —
            # nothing is fabricated or reconstructed from current
            # graph state.
            job = db.get(Job, record.job_id) if record.job_id else None
            result = ((job.params or {}).get("result") or {}) if job is not None else {}
            if "tie_information" in result:
                response["tie_information"] = result["tie_information"]
            return response

    @app.post("/api/v4/policy-synthesis/preview")
    def preview_policy_synthesis(body: PolicySynthesisPreview, user=Depends(auth.require_user)):
        # P5 what-if preview (§7.1, §11.1): synchronous, Z3 only, with
        # a small deadline. Every candidate is labelled
        # ``not re-verified`` — Stage 2 has not run, so no candidate
        # here is verified.
        from .policy_synthesis import PREVIEW_DEADLINE_SECONDS, MODELED_STATEMENT
        from .verification_deadline import VerificationLimit, run_policy_preview

        deadline = min(body.deadline_seconds or PREVIEW_DEADLINE_SECONDS,
                       PREVIEW_DEADLINE_SECONDS)
        try:
            error, result = run_policy_preview(body.model_dump(), timeout_seconds=deadline)
        except VerificationLimit as exc:
            return {"status": "unknown", "reason": str(exc), "method": "fallback_estimate",
                    "statement": MODELED_STATEMENT, "alternatives": [], "conflict": None,
                    "fallback": None, "closest": None, "coverage": {}}
        if error is not None:
            raise HTTPException(422, error)
        return result

    @app.post("/api/jobs/harden", status_code=202)
    def harden(body: Harden, user=Depends(auth.require_user)):
        with factory() as db:
            analysis = db.get(Analysis, body.analysis_id)
            if not analysis:
                raise HTTPException(404, "Analysis not found")
            return save_job(db, user, "hardening", {"contract_id": analysis.contract_id, "contract_version": analysis.contract_version,
                                                   "snapshot_id": analysis.snapshot_id, "contract": analysis.contract_snapshot,
                                                   "bounds": {key: value for key, value in analysis.bounds.items() if key != "strategy_certificate"}, "controls": body.controls, "weights": body.weights,
                                                   "base_analysis_id": analysis.id})

    @app.get("/api/jobs")
    def jobs(limit: int = Query(200, ge=1, le=500), cursor: str | None = Query(None, max_length=1024),
                    q: str = Query('', max_length=200), status: str | None = Query(None, max_length=40), user=Depends(auth.require_user)):
        q = q.strip()
        with factory() as db:
            conditions = [search_condition(q, Job.id, Job.kind, Job.status, Job.message)] if q else []
            if status: conditions.append(Job.status == status)
            return collection_page(db, Job, job_view, limit, cursor, conditions=conditions,
                                   cursor_scope=search_scope(Job, q, status))

    @app.get("/api/jobs/{record_id}")
    def job(record_id: str, user=Depends(auth.require_user)):
        with factory() as db:
            record = db.get(Job, record_id)
            if not record:
                raise HTTPException(404, "Job not found")
            return job_view(record)

    @app.post("/api/jobs/{record_id}/cancel")
    def cancel(record_id: str, request: Request, user=Depends(auth.require_user)):
        with factory() as db:
            record = db.get(Job, record_id)
            if not record:
                raise HTTPException(404, "Job not found")
            # NF2 same-class: cancelling anyone's job (including a
            # requalification) is owner-or-creator only. A collaborator
            # may cancel a job they queued themselves; cancelling
            # another user's job needs the owner gate, after the 404.
            # Denied attempts are recorded in the sanitized audit log:
            # a separate session, because the request session rolls
            # back when the 403 propagates and would lose the row.
            if record.created_by != user.id:
                # A denial is recorded once by the shared auditing in
                # auth.require_owner (Task 4A).
                auth.require_owner(request)
            if record.status not in ("queued", "running"):
                raise HTTPException(409, "Only queued or running jobs can be cancelled")
            values = {"cancel_requested": True}
            was_queued = record.status == "queued"
            if was_queued:
                values.update(status="cancelled", finished_at=time.time(), message="Cancelled")
            else:
                values["message"] = "Cancellation requested"
            # Final-acceptance Item 3 (cancel race): a repeat cancel of a
            # RUNNING job must not write a second audit row (R02 precedent:
            # repeat execution-cancel is idempotent with no second audit
            # row). The conditional UPDATE requires cancel_requested to
            # still be False, so exactly one concurrent cancel flips the
            # flag; a repeat (flag already True) is idempotent success
            # with no second row. A queued job's status flips to
            # "cancelled" on the first cancel, so its second cancel
            # already 409s on the status guard below.
            if was_queued:
                changed = db.execute(update(Job).where(Job.id == record_id, Job.status == record.status).values(**values))
            else:
                changed = db.execute(update(Job).where(Job.id == record_id, Job.status == record.status,
                                                       Job.cancel_requested.is_(False)).values(**values))
            if changed.rowcount != 1:
                # Distinguish a repeat cancel (still running, flag already
                # True — idempotent success, no second audit row) from a
                # genuine status change (terminal — 409). Roll back FIRST:
                # the bulk UPDATE above synchronizes its values onto the
                # loaded object even when it matched 0 rows in the DB, so
                # re-reading before the rollback would see the stale
                # in-memory state (running + flag set) and wrongly report
                # a repeat for a job that already finished. After the
                # rollback the object is expired and re-reads from the DB.
                db.rollback()
                fresh = db.get(Job, record_id)
                if (not was_queued and fresh is not None and fresh.status == "running"
                        and fresh.cancel_requested):
                    return job_view(fresh)
                raise HTTPException(409, "Job status changed; refresh before cancelling")
            if was_queued:
                # A queued job has no worker run to terminate its rows, so
                # cancelling only the job would leave a collection run or
                # scan row non-terminal. Terminate those rows too, in this
                # same session, so the job cancel and the row cancel commit
                # atomically. (A separate session deadlocks here: the
                # uncommitted job update holds SQLite's write lock.)
                from .database import finish_collection_job
                finish_collection_job(db, record, "cancelled")
                if record.kind == "sbom_scan" and (record.params or {}).get("scan_id"):
                    audit(db, user.id, "sbom_scan.cancelled", (record.params or {}).get("scan_id"), {})
            if record.status == "cancelled":
                from .evidence_monitoring import complete_monitor_run
                complete_monitor_run(db, record, status="cancelled")
            audit(db, user.id, "job.cancel.requested", record.id)
            db.commit()
            db.refresh(record)
            return job_view(record)

    # gaps-retry (worker B): authorized retry for supported job kinds
    # only — see backend/app/gaps_retry.py. Registered here, in the
    # jobs route region; the router carries its own endpoint.
    from .gaps_retry import router as gaps_retry_router
    app.include_router(gaps_retry_router)

    @app.get("/api/analyses")
    def analyses(limit: int = Query(200, ge=1, le=500), cursor: str | None = Query(None, max_length=1024),
                    q: str = Query('', max_length=200), status: str | None = Query(None, max_length=40),
                    stale: bool = Query(False), user=Depends(auth.require_user)):
        q = q.strip()
        with factory() as db:
            conditions = [search_condition(q, Analysis.id, Analysis.status, Analysis.contract_id, Analysis.snapshot_id)] if q else []
            if q: conditions = [or_(conditions[0], Analysis.contract_id.in_(select(RecoveryContract.id).where(search_condition(q, RecoveryContract.name))))]
            if status: conditions.append(Analysis.status == status)
            # Step 2a (P2): ?stale=true lists only analyses flagged for
            # reassessment (summary.reassessment_needed).
            if stale:
                conditions.append(Analysis.summary["reassessment_needed"].as_boolean().is_(True))
            page = collection_page(db, Analysis, analysis_view, limit, cursor, conditions=conditions,
                                   cursor_scope=search_scope(Analysis, q, status) + (":stale" if stale else ""))
            _attach_analysis_list_results(db, page["items"])
            return page

    @app.get("/api/analyses/{record_id}")
    def analysis(record_id: str, user=Depends(auth.require_user)):
        with factory() as db:
            record = db.get(Analysis, record_id)
            if not record:
                raise HTTPException(404, "Analysis not found")
            return analysis_view(record, True)

    # ---- Step 2a: relationships, impact, twin, eligibility, requalification,
    # reassessment, and real records for JSON-only domains. ----

    def relationship_view(record: DomainRelationship):
        return edge_view(record, direction="stored")

    @app.get("/api/relationships")
    def relationships(limit: int = Query(200, ge=1, le=500),
                      cursor: str | None = Query(None, max_length=1024),
                      source_type: str | None = Query(None, max_length=32),
                      source_id: str | None = Query(None, max_length=2048),
                      target_type: str | None = Query(None, max_length=32),
                      target_id: str | None = Query(None, max_length=2048),
                      rel_type: str | None = Query(None, max_length=32),
                      status: str | None = Query(None, max_length=16),
                      user=Depends(auth.require_user)):
        with factory() as db:
            conditions = [DomainRelationship.workspace_id == WORKSPACE_ID]
            if source_type: conditions.append(DomainRelationship.source_type == source_type)
            if source_id: conditions.append(DomainRelationship.source_id == source_id)
            if target_type: conditions.append(DomainRelationship.target_type == target_type)
            if target_id: conditions.append(DomainRelationship.target_id == target_id)
            if rel_type: conditions.append(DomainRelationship.rel_type == rel_type)
            if status: conditions.append(DomainRelationship.status == status)
            return collection_page(db, DomainRelationship, relationship_view, limit, cursor,
                                   conditions=conditions)

    @app.get("/api/relationships/{edge_id}")
    def relationship(edge_id: str, user=Depends(auth.require_user)):
        with factory() as db:
            record = db.get(DomainRelationship, edge_id)
            if not record or record.workspace_id != WORKSPACE_ID:
                raise HTTPException(404, "Relationship not found")
            return relationship_view(record)

    @app.get("/api/impact")
    def impact(entity_type: str = Query(..., max_length=32),
               entity_id: str = Query(..., max_length=2048),
               kind: str | None = Query(None, max_length=40),
               include_stale: bool = Query(False),
               depth: int = Query(1), user=Depends(auth.require_user)):
        # Single-hop only, by design: any other depth is a 422.
        if depth != 1:
            raise HTTPException(422, "Impact queries are single-hop only; depth must be 1")
        with factory() as db:
            try:
                return impact_for(db, entity_type, entity_id, include_stale=include_stale, kind=kind)
            except RelationshipError as exc:
                raise HTTPException(422, str(exc)) from None

    def stored_security_graph(record_id):
        from .security_graph import begin_projection_read, inventory_security_graph

        with factory() as db:
            begin_projection_read(db)
            inventory = db.get(Inventory, record_id)
            if inventory is None:
                raise HTTPException(404, "Inventory not found")
            return inventory_security_graph(db, inventory, now=time.time())

    @app.get("/api/v4/inventories/{record_id}/security-graph")
    def inventory_graph(record_id: str, user=Depends(auth.require_user)):
        from .security_graph import MAX_RESPONSE_BYTES, GraphLimitError

        try:
            graph = stored_security_graph(record_id)
        except GraphLimitError as exc:
            raise HTTPException(422, str(exc)) from None
        response = JSONResponse(graph)
        if len(response.body) > MAX_RESPONSE_BYTES:
            raise HTTPException(422, "Security graph exceeds the response size limit")
        return response

    @app.get("/api/v4/inventories/{record_id}/exposure-chains")
    def exposure_chains(record_id: str, user=Depends(auth.require_user)):
        from .exposure import ExposureError, ExposureLimitError, correlate_exposure
        from .security_graph import MAX_RESPONSE_BYTES, GraphLimitError

        try:
            graph = stored_security_graph(record_id)
            result = correlate_exposure(graph)
        except (GraphLimitError, ExposureLimitError):
            return {"status": "unknown", "reason": "Exposure evidence exceeds an analysis limit"}
        except ExposureError as exc:
            raise HTTPException(422, str(exc)) from None
        response = JSONResponse({
            "status": "complete", "coverage": graph["coverage"],
            "findings": [{key: finding[key] for key in (
                "id", "level", "affected_resource", "vulnerability", "evidence",
                "freshness", "release_attribution", "provenance",
            )} for finding in result["findings"]],
        })
        if len(response.body) > MAX_RESPONSE_BYTES:
            return {"status": "unknown", "reason": "Exposure result exceeds the response size limit"}
        return response

    exposure_analysis_slots = BoundedSemaphore(2)

    @app.post("/api/v4/inventories/{record_id}/cut-sets")
    def exposure_cut_sets(record_id: str, body: ExposureCutSets,
                          user=Depends(auth.require_owner)):
        from .cut_sets import cut_sets
        from .exposure import ExposureError, ExposureLimitError
        from .security_graph import MAX_RESPONSE_BYTES, GraphLimitError

        if not exposure_analysis_slots.acquire(blocking=False):
            raise HTTPException(429, "Exposure analysis capacity reached")
        deadline = time.monotonic() + 4
        try:
            graph = stored_security_graph(record_id)
            result = cut_sets(graph, advisory_id=body.advisory_id,
                              max_set_size=body.max_set_size, max_sets=100,
                              max_evaluations=100, deadline=deadline, fast_direct=True)
        except (GraphLimitError, ExposureLimitError) as exc:
            return {"status": "unknown", "reason": str(exc)}
        except ExposureError as exc:
            raise HTTPException(422, str(exc)) from None
        finally:
            exposure_analysis_slots.release()
        response = JSONResponse({"status": "complete", **result})
        if len(response.body) > MAX_RESPONSE_BYTES:
            return {"status": "unknown", "reason": "Cut sets exceed the response size limit"}
        return response

    @app.post("/api/v4/inventories/{record_id}/counterfactual")
    def exposure_counterfactual(record_id: str, body: DefensiveCounterfactual,
                                advisory_id: str = Query(..., min_length=1, max_length=128),
                                user=Depends(auth.require_owner)):
        from .counterfactuals import counterfactual
        from .exposure import ExposureError, ExposureLimitError
        from .security_graph import MAX_RESPONSE_BYTES, GraphLimitError

        if not exposure_analysis_slots.acquire(blocking=False):
            raise HTTPException(429, "Exposure analysis capacity reached")
        deadline = time.monotonic() + 10
        try:
            graph = stored_security_graph(record_id)
            result = counterfactual(graph, remove_edge_ids=body.remove_edge_ids, add_edges=[],
                                    advisory_id=advisory_id, deadline=deadline)
        except (GraphLimitError, ExposureLimitError) as exc:
            return {"status": "unknown", "reason": str(exc)}
        except ExposureError as exc:
            raise HTTPException(422, str(exc)) from None
        finally:
            exposure_analysis_slots.release()
        response = JSONResponse({"status": "complete", **result})
        if len(response.body) > MAX_RESPONSE_BYTES:
            return {"status": "unknown", "reason": "Counterfactual exceeds the response size limit"}
        return response

    @app.post("/api/v4/inventories/{record_id}/defensive-counterfactual")
    def defensive_counterfactual(record_id: str, body: DefensiveCounterfactual,
                                 user=Depends(auth.require_owner)):
        from .counterfactuals import counterfactual
        from .exposure import ExposureError
        from .security_graph import MAX_RESPONSE_BYTES, GraphLimitError, begin_projection_read, inventory_security_graph

        if not exposure_analysis_slots.acquire(blocking=False):
            raise HTTPException(429, "Exposure analysis capacity reached")
        deadline = time.monotonic() + 10
        try:
            with factory() as db:
                begin_projection_read(db)
                inventory = db.get(Inventory, record_id)
                if inventory is None:
                    raise HTTPException(404, "Inventory not found")
                try:
                    graph = inventory_security_graph(db, inventory, now=time.time())
                    result = counterfactual(graph, remove_edge_ids=body.remove_edge_ids, add_edges=[],
                                            deadline=deadline)
                except (GraphLimitError, ExposureError) as exc:
                    raise HTTPException(422, str(exc)) from None
        finally:
            exposure_analysis_slots.release()
        response = JSONResponse(result)
        if len(response.body) > MAX_RESPONSE_BYTES:
            raise HTTPException(422, "Counterfactual exceeds the response size limit")
        return response

    @app.get("/api/v4/security-graph")
    def workspace_graph(
        status: Literal["active", "superseded", "invalidated", "all"] = "active",
        evidence_kind: Literal["collection_run", "sbom_scan", "inventory", "contract", "analysis",
                               "evidence_review", "advisory_cache", "evidence_monitor"] | None = None,
        user=Depends(auth.require_user),
    ):
        from .security_graph import MAX_RESPONSE_BYTES, GraphLimitError, begin_projection_read
        from .workspace_graph import workspace_security_graph

        with factory() as db:
            begin_projection_read(db)
            try:
                result = workspace_security_graph(db, now=time.time(), status=status,
                                                  evidence_kind=evidence_kind)
            except GraphLimitError as exc:
                raise HTTPException(422, str(exc)) from None
        response = JSONResponse(result)
        if len(response.body) > MAX_RESPONSE_BYTES:
            raise HTTPException(422, "Security graph exceeds the response size limit")
        return response

    @app.get("/api/v4/graph/{entity_type}/{entity_id:path}")
    def entity_graph(entity_type: str, entity_id: str, kind: str | None = Query(None, max_length=40),
                     depth: int = Query(1, ge=1, le=1), user=Depends(auth.require_user)):
        from .security_graph import MAX_ID_LENGTH, MAX_RESPONSE_BYTES, GraphLimitError, begin_projection_read
        from .workspace_graph import entity_security_graph

        if not entity_id or len(entity_id) > MAX_ID_LENGTH:
            raise HTTPException(422, "Security graph entity identifier exceeds its limit")
        with factory() as db:
            begin_projection_read(db)
            try:
                result = entity_security_graph(db, entity_type, entity_id, kind=kind, now=time.time())
            except (GraphLimitError, RelationshipError) as exc:
                raise HTTPException(422, str(exc)) from None
        response = JSONResponse(result)
        if len(response.body) > MAX_RESPONSE_BYTES:
            raise HTTPException(422, "Security graph exceeds the response size limit")
        return response

    @app.get("/api/v4/requalification/history/{result_id}")
    def requalification_history(result_id: str, limit: int = Query(50, ge=1, le=100),
                                after: str | None = Query(None, max_length=36),
                                user=Depends(auth.require_user)):
        run = P8RequalificationRun
        columns = (run.id, run.trigger, run.result_kind, run.state_before, run.state_after,
                   run.re_run_inputs_sha256, run.verdict_changed, run.job_id,
                   run.duration_ms, run.created_at, run.finished_at,
                   run.re_run_output["verdict"].as_string().label("verdict"))
        query = select(*columns).where(run.result_id == result_id)
        with factory() as db:
            if after is not None:
                anchor = db.scalar(select(run.created_at).where(
                    run.id == after, run.result_id == result_id))
                if anchor is None:
                    raise HTTPException(422, "Invalid requalification history cursor")
                query = query.where(or_(run.created_at > anchor,
                                        and_(run.created_at == anchor, run.id > after)))
            rows = db.execute(query.order_by(run.created_at, run.id)
                              .limit(limit + 1)).mappings().all()
        return {"result_id": result_id, "history": [dict(row) for row in rows[:limit]],
                "truncated": len(rows) > limit,
                "next_cursor": rows[limit - 1]["id"] if len(rows) > limit else None}

    @app.get("/api/v4/requalification/runs")
    def requalification_runs(trigger: str | None = Query(None, max_length=20),
                            state: str | None = Query(None, max_length=20),
                            limit: int = Query(50, ge=1, le=100),
                            user=Depends(auth.require_user)):
        run = P8RequalificationRun
        query = select(run.id, run.trigger, run.result_id, run.result_kind, run.state_before,
                       run.state_after, run.verdict_changed, run.job_id, run.created_at)
        if trigger:
            query = query.where(run.trigger == trigger)
        if state:
            query = query.where(run.state_after == state)
        with factory() as db:
            rows = db.execute(query.order_by(run.created_at.desc(), run.id.desc())
                              .limit(limit + 1)).mappings().all()
        return {"runs": [dict(row) for row in rows[:limit]], "truncated": len(rows) > limit}

    @app.get("/api/inventories/{record_id}/twin")
    def inventory_twin(record_id: str, user=Depends(auth.require_user)):
        """Digital Twin data from stored relationships (Step 2a follow-up).

        Nodes come from the saved snapshot payload; edges are the stored
        domain_relationships evidenced by this inventory (promotion
        edges), with computed freshness. A discovery run's relationships
        are visible here as soon as the run promotes — the Twin no longer
        reads only the payload's relationship list.
        """
        from .data_collection.redact import redact_obj
        from .inventory_projection import shared_inventory_payload

        with factory() as db:
            record = db.get(Inventory, record_id)
            if not record:
                raise HTTPException(404, "Inventory not found")
            payload = shared_inventory_payload(record.payload or {})
            resources = payload.get("resources") or []
            nodes = [{"id": r.get("id"), "label": r.get("name") or r.get("id"),
                      "kind": r.get("type"),
                      "detail": f"{r.get('account_id')} · {r.get('region') or 'Global'}"}
                     for r in resources if isinstance(r, dict)]
            nodes.extend({"id": p.get("arn"), "label": p.get("name"),
                          "kind": "principal", "detail": p.get("account_id")}
                         for p in (payload.get("principals") or []) if isinstance(p, dict))
            stored = db.scalars(select(DomainRelationship).where(
                DomainRelationship.evidence_id == record_id,
                DomainRelationship.evidence_kind == "inventory")).all()
            edges = []
            for edge in stored:
                view = redact_obj(edge_view(edge, direction="stored"))
                edges.append({**view, "kind": view["rel_type"].lower()})
            return {"inventory_id": record_id, "nodes": nodes, "edges": edges,
                    "stored_relationship_count": len(edges),
                    "stale_count": sum(1 for e in edges if e["freshness"] == "stale"),
                    "unknown": [] if edges else [
                        {"missing_link": "inventory -> resources",
                         "reason": "No stored relationships are evidenced by this inventory yet.",
                         "would_need": "A discovery or import run that promotes this inventory"}]}

    @app.get("/api/contracts/{record_id}/eligibility")
    def contract_eligibility(record_id: str, user=Depends(auth.require_user)):
        """Recovery eligibility from stored contract edges (Step 2a follow-up).

        Reads the contract's PROTECTS / BACKS_UP / RECOVERS_VIA edges and
        checks each endpoint is still present in the contract snapshot
        (exact canonical-id equality). A leg whose endpoint left the
        snapshot is reported missing, never assumed.
        """
        with factory() as db:
            record = db.get(RecoveryContract, record_id)
            if not record:
                raise HTTPException(404, "Recovery contract not found")
            snapshot = db.get(Inventory, record.snapshot_id)
            present = set()
            if snapshot is not None:
                present = {canonical_resource_id(r) for r in
                           (snapshot.payload or {}).get("resources", [])}
            edges = db.scalars(select(DomainRelationship).where(
                DomainRelationship.evidence_id == record_id,
                DomainRelationship.evidence_kind == "contract",
                DomainRelationship.status == "active")).all()
            workload, backups, principals, missing = None, [], [], []
            links = []
            for edge in edges:
                view = edge_view(edge, direction="stored")
                links.append(view)
                if edge.rel_type == "PROTECTS":
                    workload = edge.target_id
                    if edge.target_id not in present:
                        missing.append({"leg": "workload", "id": edge.target_id,
                                        "reason": "Workload is no longer in the contract snapshot"})
                elif edge.rel_type == "BACKS_UP":
                    backups.append(edge.target_id)
                    if edge.target_id not in present:
                        missing.append({"leg": "backup", "id": edge.target_id,
                                        "reason": "Backup is no longer in the contract snapshot"})
                elif edge.rel_type == "RECOVERS_VIA":
                    principals.append(edge.target_id)
            decision = ("eligible" if workload and backups and principals and not missing
                        else "inconclusive" if workload or backups or principals else "no_eligible_path")
            return {"contract_id": record_id, "contract_version": record.version,
                    "workload": workload, "backups": backups,
                    "recovery_principals": principals, "links": links,
                    "missing": missing, "decision": decision}

    @app.post("/api/admin/sbom-scans/requalify", status_code=202)
    def requalify_scans(user=Depends(auth.require_owner)):
        """Authorized requalification workflow (Step 2a / P2): queues a
        requalification job; the worker runs requalify_osv_scans, which
        resets defective OSV scans and invalidates their edges."""
        with factory() as db:
            return save_job(db, user, "requalification", {})

    @app.post("/api/analyses/{record_id}/reassess", status_code=202)
    def reassess_analysis(record_id: str, request: Request,
                          user=Depends(auth.require_user)):
        """Reassess action (Step 2a / P2): queues a fresh analysis job
        for the flagged analysis's contract. The new analysis row is
        what clears the stale flag — history is never rewritten."""
        with factory() as db:
            analysis = db.get(Analysis, record_id)
            if not analysis:
                raise HTTPException(404, "Analysis not found")
            contract = db.get(RecoveryContract, analysis.contract_id)
            if not contract:
                raise HTTPException(404, "Recovery contract not found")
            # Task 4D.2: manual reassessment is an owner-only action —
            # it queues a fresh analysis job. The gate sits after the
            # existence checks (NF5 404 -> 403 -> 422 order, Tasks
            # 4B/4C/4D.1 pattern) and before save_job, so a denied
            # request creates no job and never reaches job admission.
            # Denials are audited once by the shared Task 4A mechanism
            # in auth.require_owner. The service-layer automatic
            # reassessment path (queue_reassessment) does not go through
            # this route and is unaffected.
            auth.require_owner(request)
            return save_job(db, user, "analysis", {
                "contract_id": contract.id, "contract_version": contract.version,
                "snapshot_id": contract.snapshot_id, "contract": contract.body,
                "bounds": analysis.bounds, "reassessment_of": analysis.id})

    @app.get("/api/workloads")
    def workloads(limit: int = Query(200, ge=1, le=500),
                  cursor: str | None = Query(None, max_length=1024),
                  user=Depends(auth.require_user)):
        """Workloads as real records (Step 2a / P2): collected resources
        of workload kinds, with the contracts protecting each one (via
        PROTECTS edges).

        L7: imported inventories never create CollectedResource rows, so
        the old implementation (CollectedResource only) returned 0 rows
        for them. Workloads are now ALSO surfaced from imported
        inventories' payloads — the same inventory-iteration pattern
        /api/identities already uses — with provenance marked
        ("provenance": "imported_inventory", plus inventory_id). Nothing
        is fabricated: only resources the inventory actually contains,
        of workload kinds, are listed; a resource already represented by
        a CollectedResource row (same canonical id) is listed once, from
        the collected row. Contract ids resolve through the same PROTECTS
        edges contract creation writes (target_id is the canonical id).
        Cursor pagination is not carried across the merged list (like
        /api/identities, this returns the merged first page); `cursor`
        is accepted for compatibility and ignored.
        """
        from .relationships import canonical_resource_id as _canon

        def _contract_ids(db, canonical):
            return [e.source_id for e in db.scalars(select(DomainRelationship).where(
                DomainRelationship.rel_type == "PROTECTS",
                DomainRelationship.target_type == "RESOURCE",
                DomainRelationship.target_id == canonical,
                DomainRelationship.status == "active")).all()]

        with factory() as db:
            def workload_view(resource: CollectedResource):
                canonical = _canon(resource.kind, resource.external_id)
                return {**collected_resource_view(resource),
                        "canonical_id": canonical,
                        "contract_ids": _contract_ids(db, canonical),
                        "provenance": "collected_resource"}

            collected = db.scalars(select(CollectedResource).where(
                CollectedResource.kind.in_(("ec2_instance", "ebs_volume"))).order_by(
                CollectedResource.created_at.desc(),
                CollectedResource.id.desc()).limit(500)).all()
            items = [workload_view(resource) for resource in collected]
            seen = {item["canonical_id"] for item in items}
            # Imported inventories, newest first (same cap as /identities).
            for inventory in db.scalars(select(Inventory).order_by(
                    Inventory.created_at.desc(), Inventory.id.desc()).limit(200)).all():
                for resource in (inventory.payload or {}).get("resources", []):
                    if resource.get("type") not in ("ec2_instance", "ebs_volume"):
                        continue
                    try:
                        canonical = _canon(resource)
                    except RelationshipError:
                        continue
                    if canonical in seen:
                        continue
                    seen.add(canonical)
                    properties = resource.get("properties") or {}
                    items.append({
                        "id": resource.get("id"), "source_id": None,
                        "kind": resource.get("type"),
                        "external_id": resource.get("id"),
                        "name": resource.get("name") or resource.get("id"),
                        "content_sha256": None,
                        "first_seen_at": iso(inventory.created_at),
                        "last_seen_at": iso(inventory.created_at),
                        "last_change": None, "details": properties,
                        "canonical_id": canonical,
                        "contract_ids": _contract_ids(db, canonical),
                        "provenance": "imported_inventory",
                        "inventory_id": inventory.id})
            more = len(items) > limit
            items = items[:limit]
            return {"items": items, "next_cursor": None,
                    "has_more": more, "limit": limit}

    @app.get("/api/identities")
    def identities(limit: int = Query(200, ge=1, le=500),
                   cursor: str | None = Query(None, max_length=1024),
                   user=Depends(auth.require_user)):
        """Recovery identities as real records (Step 2a / P2): principals
        from saved inventories, with the contracts that recover via each
        one (via RECOVERS_VIA edges)."""
        with factory() as db:
            seen = {}
            for inventory in db.scalars(select(Inventory).order_by(
                    Inventory.created_at.desc(), Inventory.id.desc()).limit(200)).all():
                for principal in (inventory.payload or {}).get("principals", []):
                    arn = principal.get("arn")
                    if arn and arn not in seen:
                        seen[arn] = {"arn": arn, "name": principal.get("name"),
                                     "account_id": principal.get("account_id"),
                                     "inventory_id": inventory.id}
            items = []
            for arn, item in seen.items():
                contract_ids = [e.source_id for e in db.scalars(select(DomainRelationship).where(
                    DomainRelationship.rel_type == "RECOVERS_VIA",
                    DomainRelationship.target_type == "PRINCIPAL",
                    DomainRelationship.target_id == arn,
                    DomainRelationship.status == "active")).all()]
                items.append({**item, "contract_ids": contract_ids})
            return {"items": items[:limit], "next_cursor": None,
                    "has_more": len(items) > limit, "limit": limit}

    def incident_view(record: Incident):
        return {"id": record.id, "source_id": record.source_id, "kind": record.kind,
                "severity": record.severity, "status": record.status,
                "title": record.title, "message": record.message,
                "resource_id": record.resource_id, "finding_id": record.finding_id,
                "details": record.details,
                "created_at": iso(record.created_at), "resolved_at": iso(record.resolved_at)}

    @app.get("/api/incidents")
    def incidents(limit: int = Query(200, ge=1, le=500),
                  cursor: str | None = Query(None, max_length=1024),
                  q: str = Query("", max_length=200),
                  status: str | None = Query(None, max_length=20),
                  user=Depends(auth.require_user)):
        with factory() as db:
            conditions = []
            if status:
                conditions.append(Incident.status == status)
            if q:
                conditions.append(search_condition(q, Incident.title, Incident.kind, Incident.id))
            return collection_page(db, Incident, incident_view, limit, cursor,
                                   conditions=conditions,
                                   cursor_scope=search_scope(Incident, q, status))

    @app.post("/api/incidents", status_code=201)
    def create_incident(body: IncidentCreate, user=Depends(auth.require_user)):
        from .data_collection.redact import redact_obj, redact_text
        with factory() as db:
            if body.source_id and not db.get(DataSource, body.source_id):
                raise HTTPException(404, "Data source not found")
            record = Incident(source_id=body.source_id, kind=body.kind,
                              severity=body.severity, title=redact_text(body.title),
                              message=redact_text(body.message), resource_id=body.resource_id,
                              details=redact_obj(body.details), created_by=user.id)
            db.add(record)
            db.flush()
            audit(db, user.id, "incident.reported", record.id,
                  {"kind": body.kind, "severity": body.severity})
            db.commit()
            return incident_view(record)

    @app.post("/api/incidents/{record_id}/resolve")
    def resolve_incident(record_id: str, request: Request, user=Depends(auth.require_user)):
        with factory() as db:
            record = db.get(Incident, record_id)
            if not record:
                raise HTTPException(404, "Incident not found")
            # NF2: driving an incident to resolved is a triage decision
            # on the owner's incident — owner-only, like the status
            # machine endpoint below. Gate after the 404, before the
            # machine check, so a collaborator learns nothing new.
            # A denial is recorded once by the shared auditing in
            # auth.require_owner (Task 4A).
            auth.require_owner(request)
            if record.status == "resolved":
                raise HTTPException(409, "Incident is already resolved")
            # L1: /resolve is the same machine as /status — resolving an
            # open incident (no investigation yet) is an illegal skip.
            if "resolved" not in ALLOWED_INCIDENT_TRANSITIONS.get(record.status, set()):
                raise HTTPException(
                    409, f"Incident cannot move from {record.status} to resolved; "
                         f"allowed next states: {sorted(ALLOWED_INCIDENT_TRANSITIONS.get(record.status, set())) or ['none']}")
            record.status = "resolved"
            record.resolved_at = time.time()
            audit(db, user.id, "incident.resolved", record.id, {})
            db.commit()
            return incident_view(record)

    @app.post("/api/incidents/{record_id}/status")
    def change_incident_status(record_id: str, body: IncidentStatusUpdate, request: Request,
                               user=Depends(auth.require_user)):
        """Investigation lifecycle (Step 3): open -> investigating ->
        contained -> resolved, with resolved -> open as the reopen. The
        status change is persisted with an audit event; resolved_at is set
        on resolution and cleared when an incident is reopened. Transitions
        outside ALLOWED_INCIDENT_TRANSITIONS are rejected with 409.
        """
        with factory() as db:
            record = db.get(Incident, record_id)
            if not record:
                raise HTTPException(404, "Incident not found")
            # NF2: same gate as /resolve — see resolve_incident.
            # A denial is recorded once by the shared auditing in
            # auth.require_owner (Task 4A).
            auth.require_owner(request)
            if record.status == body.status:
                raise HTTPException(409, f"Incident is already {body.status}")
            # L1: enforce the status machine (Phase 6 verdict §4) — the
            # endpoint previously accepted any status from any status.
            if body.status not in ALLOWED_INCIDENT_TRANSITIONS.get(record.status, set()):
                raise HTTPException(
                    409, f"Incident cannot move from {record.status} to {body.status}; "
                         f"allowed next states: {sorted(ALLOWED_INCIDENT_TRANSITIONS.get(record.status, set())) or ['none']}")
            previous = record.status
            record.status = body.status
            record.resolved_at = time.time() if body.status == "resolved" else None
            audit(db, user.id, "incident.status_changed", record.id,
                  {"from": previous, "to": body.status})
            db.commit()
            return incident_view(record)

    @app.post("/api/incidents/{record_id}/evidence")
    def attach_incident_evidence(record_id: str, body: IncidentEvidenceAttach, request: Request,
                                 user=Depends(auth.require_user)):
        """Attach an evidence record to an incident (Step 3): a telemetry
        event, SBOM scan, analysis, inventory or data source that already
        exists — the reference is verified, never a free-text claim — or a
        plain note. Links are appended to details.evidence_links; the
        incident row itself is never rewritten.
        """
        with factory() as db:
            record = db.get(Incident, record_id)
            if not record:
                raise HTTPException(404, "Incident not found")
            # Role matrix §12.4: attaching evidence mutates the
            # incident's details — owner-only. Gate after the 404.
            auth.require_owner(request)
            reference = body.reference.strip()
            if body.kind == "note":
                if not body.note.strip() and not reference:
                    raise HTTPException(422, "A note needs text or a reference")
            else:
                if not reference:
                    raise HTTPException(422, "An evidence reference is required")
                models = {"telemetry": TelemetryEvent, "sbom_scan": SbomScan,
                          "analysis": Analysis, "inventory": Inventory,
                          "data_source": DataSource}
                if db.get(models[body.kind], reference) is None:
                    raise HTTPException(404, f"No {body.kind} record with that id")
            links = list((record.details or {}).get("evidence_links") or [])
            links.append({"kind": body.kind, "reference": reference or None,
                          "note": body.note or None, "attached_by": user.id,
                          "attached_at": time.time()})
            record.details = {**(record.details or {}), "evidence_links": links}
            audit(db, user.id, "incident.evidence_attached", record.id,
                  {"kind": body.kind, "reference": reference or None})
            db.commit()
            return incident_view(record)

    @app.post("/api/incidents/{record_id}/recovery-decision")
    def record_incident_recovery_decision(record_id: str,
                                          body: IncidentRecoveryDecision, request: Request,
                                          user=Depends(auth.require_user)):
        """Record a recovery decision on an incident (Step 3): the chosen
        recovery alternative must be a selection the operator already made
        on the Recovery Selection page — an incident cannot invent or
        approve an alternative. The decision (alternative, source,
        rationale, decider, time) is persisted in details with an audit
        event; approval stays a separate action on the selection itself.
        """
        with factory() as db:
            record = db.get(Incident, record_id)
            if not record:
                raise HTTPException(404, "Incident not found")
            # NF2: recording the recovery decision is a triage decision
            # on the owner's incident — owner-only. (Approval itself
            # stays the separate owner-only selection-approve endpoint.)
            auth.require_owner(request)
            selection = db.scalars(select(RecoverySelection).where(
                RecoverySelection.alternative_id == body.alternative_id,
                RecoverySelection.source == body.source)).first()
            if selection is None:
                raise HTTPException(404, "No recorded recovery selection for that alternative")
            decision = {"alternative_id": body.alternative_id, "source": body.source,
                        "selection_id": selection.id,
                        "selection_status": selection.status,
                        "rationale": body.rationale, "decided_by": user.id,
                        "decided_at": time.time()}
            record.details = {**(record.details or {}), "recovery_decision": decision}
            audit(db, user.id, "incident.recovery_decision", record.id,
                  {"alternative_id": body.alternative_id, "source": body.source,
                   "selection_id": selection.id})
            db.commit()
            return incident_view(record)

    def containment_policy_view(record: ContainmentPolicy):
        return {"id": record.id, "contract_id": record.contract_id,
                "name": record.name, "operations": record.operations,
                "status": record.status, "created_at": iso(record.created_at)}

    @app.get("/api/containment-policies")
    def containment_policies(limit: int = Query(200, ge=1, le=500),
                             cursor: str | None = Query(None, max_length=1024),
                             contract_id: str | None = Query(None, max_length=36),
                             user=Depends(auth.require_user)):
        with factory() as db:
            conditions = []
            if contract_id:
                conditions.append(ContainmentPolicy.contract_id == contract_id)
            return collection_page(db, ContainmentPolicy, containment_policy_view,
                                   limit, cursor, conditions=conditions)

    @app.post("/api/containment-policies", status_code=201)
    def create_containment_policy(body: ContainmentPolicyCreate, user=Depends(auth.require_owner)):
        # NF2 same-class: containment policies are operator-created
        # security-policy records bound to a contract — owner-only.
        with factory() as db:
            if not db.get(RecoveryContract, body.contract_id):
                raise HTTPException(404, "Recovery contract not found")
            record = ContainmentPolicy(contract_id=body.contract_id, name=body.name,
                                       operations=list(body.operations), created_by=user.id)
            db.add(record)
            db.flush()
            audit(db, user.id, "containment_policy.created", record.id,
                  {"contract_id": body.contract_id})
            db.commit()
            return containment_policy_view(record)

    @app.get("/api/hardening-recommendations")
    def hardening_recommendations(limit: int = Query(200, ge=1, le=500),
                                  cursor: str | None = Query(None, max_length=1024),
                                  analysis_id: str | None = Query(None, max_length=36),
                                  user=Depends(auth.require_user)):
        with factory() as db:
            conditions = []
            if analysis_id:
                conditions.append(HardeningRecommendation.analysis_id == analysis_id)
            return collection_page(db, HardeningRecommendation,
                                   lambda r: {"id": r.id, "analysis_id": r.analysis_id,
                                              "control_id": r.control_id, "cost": r.cost,
                                              "status": r.status, "detail": r.detail,
                                              "created_at": iso(r.created_at)},
                                   limit, cursor, conditions=conditions)

    def recovery_selection_view(record: RecoverySelection):
        return {"id": record.id, "source": record.source,
                "analysis_id": record.analysis_id, "lab_run_id": record.lab_run_id,
                "contract_id": record.contract_id,
                "alternative_id": record.alternative_id, "status": record.status,
                "rationale": record.rationale, "created_by": record.created_by,
                "created_at": iso(record.created_at),
                "approved_by": record.approved_by,
                "approved_at": iso(record.approved_at), "detail": record.detail}

    def _analysis_alternatives(result: dict) -> list[dict]:
        """Recovery alternatives an analysis actually recorded, in both
        result shapes: 1.x recovery_plans and 2.0 plans."""
        plans = result.get("recovery_plans") or result.get("plans") or []
        return [p for p in plans if isinstance(p, dict) and p.get("backup_id")]

    def _lab_alternatives(result: dict) -> list[dict]:
        """Lab software-selection pairs an exercise actually recorded."""
        pairs = []
        for run in (result.get("report") or {}).get("runs") or []:
            selection = (run or {}).get("software_selection") or {}
            for pair in selection.get("pairs") or []:
                if isinstance(pair, dict) and pair.get("release") and pair.get("point"):
                    pairs.append(pair)
        return pairs

    @app.get("/api/recovery-selections")
    def recovery_selections(limit: int = Query(200, ge=1, le=500),
                            cursor: str | None = Query(None, max_length=1024),
                            status: str | None = Query(None, max_length=20),
                            source: str | None = Query(None, max_length=20),
                            contract_id: str | None = Query(None, max_length=36),
                            analysis_id: str | None = Query(None, max_length=36),
                            lab_run_id: str | None = Query(None, max_length=36),
                            user=Depends(auth.require_user)):
        """Operator-chosen recovery alternatives (Step 3). Selections are
        explicit operator decisions, never solver output: the solver's
        recommendation is visible on the source analysis / lab run, the
        selection row is what the operator picked.
        """
        with factory() as db:
            conditions = []
            if status:
                conditions.append(RecoverySelection.status == status)
            if source:
                conditions.append(RecoverySelection.source == source)
            if contract_id:
                conditions.append(RecoverySelection.contract_id == contract_id)
            if analysis_id:
                conditions.append(RecoverySelection.analysis_id == analysis_id)
            if lab_run_id:
                conditions.append(RecoverySelection.lab_run_id == lab_run_id)
            return collection_page(db, RecoverySelection, recovery_selection_view,
                                   limit, cursor, conditions=conditions)

    @app.post("/api/recovery-selections", status_code=201)
    def create_recovery_selection(body: RecoverySelectionCreate, request: Request,
                                  user=Depends(auth.require_user)):
        """Select a recovery alternative (Recovery Selection page).

        The alternative must exist on its source: an analysis's recorded
        recovery plan (``alternative_id`` is the plan's backup id) or a
        lab run's recorded software-selection pair (``alternative_id`` is
        ``release@point``). Selecting records the operator's choice with
        status ``selected`` — it never approves anything.
        """
        with factory() as db:
            if bool(body.analysis_id) == bool(body.lab_run_id):
                raise HTTPException(422, "Select from exactly one source: an analysis or a lab run")
            detail: dict = {}
            contract_id = body.contract_id
            if body.source == "analysis":
                if not body.analysis_id:
                    raise HTTPException(422, "An analysis selection needs analysis_id")
                analysis = db.get(Analysis, body.analysis_id)
                if not analysis:
                    raise HTTPException(404, "Analysis not found")
                plans = _analysis_alternatives(analysis.result or {})
                plan = next((p for p in plans if p.get("backup_id") == body.alternative_id), None)
                if plan is None:
                    raise HTTPException(404, "No recovery plan with that backup id in this analysis")
                contract_id = contract_id or analysis.contract_id
                if contract_id != analysis.contract_id:
                    raise HTTPException(422, "contract_id does not match the analysis contract")
                detail = {"backup_id": plan.get("backup_id"),
                          "feasible": plan.get("feasible"),
                          "unmet": plan.get("unmet")}
            else:
                if not body.lab_run_id:
                    raise HTTPException(422, "A lab selection needs lab_run_id")
                run = db.get(LabRun, body.lab_run_id)
                if not run:
                    raise HTTPException(404, "Lab run not found")
                if contract_id:
                    raise HTTPException(422, "Lab selections have no contract")
                try:
                    release, point = body.alternative_id.split("@", 1)
                except ValueError:
                    raise HTTPException(422, "A lab alternative is 'release@point'") from None
                pair = next((p for p in _lab_alternatives(run.result or {})
                             if p.get("release") == release and p.get("point") == point), None)
                if pair is None:
                    raise HTTPException(404, "No selection pair with that release and point in this lab run")
                detail = {"release": pair.get("release"), "point": pair.get("point"),
                          "decision": pair.get("decision"),
                          "requirements": pair.get("requirements")}
            if contract_id and not db.get(RecoveryContract, contract_id):
                raise HTTPException(404, "Recovery contract not found")
            # Task 4D.1: recording the operator's choice is a recovery
            # decision — owner-only. The gate sits after the existence
            # checks (NF5 404 -> 403 -> 422 order, Tasks 4B/4C pattern)
            # and before any row is written, so a denied request cannot
            # create a selection. Denials are audited once by the shared
            # Task 4A mechanism in auth.require_owner.
            auth.require_owner(request)
            record = RecoverySelection(
                source=body.source, analysis_id=body.analysis_id,
                lab_run_id=body.lab_run_id, contract_id=contract_id,
                alternative_id=body.alternative_id, status="selected",
                rationale=body.rationale or None, created_by=user.id, detail=detail)
            db.add(record)
            db.flush()
            audit(db, user.id, "recovery_selection.created", record.id,
                  {"source": body.source, "alternative_id": body.alternative_id,
                   "contract_id": contract_id})
            db.commit()
            return recovery_selection_view(record)

    @app.post("/api/recovery-selections/{selection_id}/approve")
    def approve_recovery_selection(selection_id: str,
                                   body: RecoverySelectionApprove | None = None,
                                   user=Depends(auth.require_owner)):
        """Approve a selected alternative (Recovery Selection page).

        Owner-only and independent from the solver's recommendation: the
        solver never approves, and selection never approves — only this
        explicit action does, with an audit event.

        Task A2B: the owner may explicitly cover ONE archive fallback
        with the approval, via ``fallback_alternative_id`` (a
        ``release@point`` lab pair). The restore then uses that pair
        as a fallback only when the approved alternative fails; any
        other fallback stays blocked unless a separate approved
        selection names it. The fallback is recorded in the
        selection's detail and in the audit event.
        """
        with factory() as db:
            record = db.get(RecoverySelection, selection_id)
            if not record:
                raise HTTPException(404, "Recovery selection not found")
            if record.status == "approved":
                raise HTTPException(409, "This selection is already approved")
            fallback_id = body.fallback_alternative_id if body is not None else None
            if fallback_id:
                try:
                    release, point = fallback_id.split("@", 1)
                except ValueError:
                    raise HTTPException(422, "A fallback alternative is 'release@point'") from None
                if not release or not point:
                    raise HTTPException(422, "A fallback alternative is 'release@point'")
                if record.source == "lab":
                    if not record.lab_run_id:
                        raise HTTPException(422, "A lab selection needs lab_run_id")
                    run = db.get(LabRun, record.lab_run_id)
                    if not run:
                        raise HTTPException(404, "Lab run not found")
                    pair = next((p for p in _lab_alternatives(run.result or {})
                                 if p.get("release") == release and p.get("point") == point), None)
                    if pair is None:
                        raise HTTPException(404, "No selection pair with that release and point in this lab run")
                else:
                    if point not in ("backup", "archive"):
                        raise HTTPException(422, "A fallback point is 'backup' or 'archive'")
                    try:
                        pins = json.loads((Path(__file__).parent / "lab" / "trust"
                                           / "payments-v1.json").read_text())
                    except (OSError, ValueError):
                        pins = {}
                    if release not in pins:
                        raise HTTPException(422, "No lab release with that id in the packaged trust pins")
            record.status = "approved"
            record.approved_by = user.id
            record.approved_at = time.time()
            if fallback_id:
                record.detail = {**(record.detail or {}),
                                 "approved_fallback_alternative_id": fallback_id}
            # Task R01: record what this approval blesses, so the
            # restore gate can refuse a selection whose evidence,
            # assessment, contract or policy changed since. The
            # fingerprint is re-recorded on every (re-)approval.
            record.detail = {**(record.detail or {}),
                             "approval_fingerprint":
                                 gaps_recovery.compute_approval_fingerprint(db, record)}
            audit(db, user.id, "recovery_selection.approved", record.id,
                  {"source": record.source, "alternative_id": record.alternative_id,
                   **({"fallback_alternative_id": fallback_id} if fallback_id else {})})
            db.commit()
            return recovery_selection_view(record)

    @app.get("/api/lab/releases/{version}/rebuilds")
    def release_rebuilds(version: str, limit: int = Query(200, ge=1, le=500),
                         cursor: str | None = Query(None, max_length=1024),
                         user=Depends(auth.require_user)):
        from .lab.rebuild import rebuild_view
        with factory() as db:
            return collection_page(db, ReleaseRebuild, rebuild_view, limit, cursor,
                                   conditions=(ReleaseRebuild.release_version == version,),
                                   cursor_scope="release_rebuilds:" + version)

    @app.post("/api/lab/releases/{version}/rebuild", status_code=202)
    def rebuild_release_endpoint(version: str, request: Request, user=Depends(auth.require_user)):
        from .lab.rebuild import release_file
        try:
            release_path = release_file(version)
            version_error = None
        except ValueError as exc:
            # Task 4D.3: hold the 422 so the NF5 order 404 -> 403 -> 422
            # holds — a non-owner is denied before bad input is reported.
            release_path = None
            version_error = exc
        if release_path is not None and not release_path.is_file():
            raise HTTPException(404, "Lab release not found")
        # Task 4D.3: rebuild initiation is owner-only. The gate sits
        # before save_job, so a denied request queues no job, creates no
        # ReleaseRebuild row, and starts no Docker/scanner/network process.
        # Denials are recorded by the shared Task 4A auditing in require_owner.
        auth.require_owner(request)
        if version_error is not None:
            # L2: a traversal / malformed version is bad input (422), not a
            # missing release (404) and never a 500.
            raise HTTPException(422, str(version_error)) from None
        with factory() as db:
            return save_job(db, user, "release_rebuild", {"release_version": version})

    @app.post("/api/lab/releases/{version}/approve")
    def approve_release_endpoint(version: str, user=Depends(auth.require_owner)):
        """Independent artifact approval (Step 2a / P3). Owner-only, and
        separate from the build: it approves the latest SUCCEEDED
        rebuild for the release, and never runs a build itself."""
        from .lab.rebuild import approve_rebuild
        try:
            record = approve_rebuild(factory, version, user.id)
        except ValueError as exc:
            raise HTTPException(409, str(exc)) from None
        if record is None:
            raise HTTPException(409, "No succeeded rebuild exists for this release to approve")
        from .lab.rebuild import rebuild_view
        return rebuild_view(record)

    @app.post("/api/lab/releases/{version}/reject")
    def reject_release_endpoint(version: str, body: ReleaseReject,
                                user=Depends(auth.require_owner)):
        """Independent artifact rejection (Step 3, symmetric with
        approve). Owner-only: rejects the latest SUCCEEDED rebuild,
        recording reviewer, time and reason in the rebuild row plus an
        audit event. 409 when no succeeded rebuild exists, or when the
        rebuild was already approved.
        """
        from .lab.rebuild import rebuild_view, reject_rebuild
        try:
            record = reject_rebuild(factory, version, user.id, body.reason)
        except ValueError as exc:
            raise HTTPException(409, str(exc)) from None
        if record is None:
            raise HTTPException(409, "No succeeded rebuild exists for this release to reject")
        return rebuild_view(record)

    @app.get("/api/analyses/{record_id}/export")
    def export(record_id: str, user=Depends(auth.require_user)):
        with factory() as db:
            record = db.get(Analysis, record_id)
            if not record:
                raise HTTPException(404, "Analysis not found")
            content = analysis_view(record, True)
            content["report_sha256"] = hashlib.sha256(json.dumps(content, sort_keys=True).encode()).hexdigest()
            return JSONResponse(content, headers={"Content-Disposition": f'attachment; filename="cloudsentinel-{record.id}.json"'})

    @app.get("/api/analyses/{record_id}/evidence-reviews")
    def evidence_reviews(record_id: str, limit: int = Query(200, ge=1, le=500),
                         cursor: str | None = Query(None, max_length=1024), user=Depends(auth.require_user)):
        with factory() as db:
            if not db.get(Analysis, record_id):
                raise HTTPException(404, "Analysis not found")
            return collection_page(db, EvidenceReview, evidence_review_view, limit, cursor,
                                   conditions=(EvidenceReview.analysis_id == record_id,),
                                   cursor_scope="evidence_reviews:" + record_id)

    @app.post("/api/analyses/{record_id}/evidence-reviews", status_code=201)
    def review_evidence(record_id: str, body: EvidenceReviewRequest, request: Request, user=Depends(auth.require_user)):
        # Freeze each saved subject before replay. A later contract edit cannot
        # silently change this review, and no client can choose its clock.
        with factory() as db:
            analysis = db.get(Analysis, record_id)
            if not analysis:
                raise HTTPException(404, "Analysis not found")
            # Role matrix §15.3: creating an evidence review attests a
            # frozen comparison — owner-only. Gate after the 404.
            auth.require_owner(request)
            original = db.get(Inventory, analysis.snapshot_id)
            comparison = db.get(Inventory, body.comparison_snapshot_id)
            contract = db.get(RecoveryContract, analysis.contract_id)
            if not comparison:
                raise HTTPException(404, "Comparison inventory not found")
            if not original or not contract:
                raise HTTPException(409, "The saved assessment inputs are unavailable")
            envelope = analysis.result.get("strategy", {}).get("timed_model", {}).get("strategy_certificate", {})
            if envelope.get("status") != "available" or not isinstance(envelope.get("certificate"), dict):
                raise HTTPException(409, "Run an assessment with a complete strategy certificate before reviewing its evidence")
            facts = deepcopy({"certificate": envelope["certificate"], "original_snapshot": original.payload,
                              "frozen_contract": analysis.contract_snapshot, "bounds": analysis.bounds,
                              "comparison_snapshot": comparison.payload, "current_contract": contract.body})
            saved_version, current_version = analysis.contract_version, contract.version
            anchors = {"analysis_id": analysis.id, "baseline_snapshot_id": original.id,
                       "comparison_snapshot_id": comparison.id, "comparison_inventory_name": comparison.name,
                       "contract_id": contract.id, "frozen_contract_version": saved_version,
                       "current_contract_version": current_version}
            checked_at = evidence_review_time()
        from .evidence_reviews import qualify_evidence
        report = qualify_evidence(**facts, saved_contract_version=saved_version,
                                  current_contract_version=current_version, checked_at=checked_at,
                                  max_snapshot_age_seconds=body.max_snapshot_age_seconds)
        report["anchors"] = anchors
        report["comparison_contract_snapshot"] = facts["current_contract"]
        review = EvidenceReview(analysis_id=record_id, comparison_snapshot_id=body.comparison_snapshot_id,
                                contract_version=current_version, created_at=checked_at.timestamp(),
                                status=report["status"], report=report, created_by=user.id)
        with factory() as db:
            db.add(review)
            try:
                db.flush()
                # Step 2a (P1) — producer evidence_review_creation:
                # EVIDENCES comparison inventory -> review.
                write_relationships(db, producer="evidence_review_creation",
                                    producer_ref=review.id, evidence_id=review.id,
                                    evidence_kind="evidence_review",
                                    edges=[{"source_type": "INVENTORY",
                                            "source_id": body.comparison_snapshot_id,
                                            "rel_type": "EVIDENCES",
                                            "target_type": "EVIDENCE_REVIEW",
                                            "target_id": review.id}],
                                    actor=user.id)
                audit(db, user.id, "analysis.evidence.reviewed", review.id,
                      {"analysis_id": record_id, "comparison_snapshot_id": body.comparison_snapshot_id,
                       "contract_version": current_version, "status": report["status"],
                       "max_snapshot_age_seconds": body.max_snapshot_age_seconds})
                db.commit()
            except IntegrityError:
                db.rollback()
                raise HTTPException(409, "A referenced input changed while reviewing. Reload the assessment and try again.")
            return evidence_review_view(review)

    @app.get("/api/analyses/{record_id}/evidence-reviews/{review_id}/export")
    def export_evidence_review(record_id: str, review_id: str, user=Depends(auth.require_user)):
        with factory() as db:
            review = db.get(EvidenceReview, review_id)
            if not review or review.analysis_id != record_id:
                raise HTTPException(404, "Evidence review not found for this assessment")
            analysis = db.get(Analysis, record_id)
            original = db.get(Inventory, analysis.snapshot_id) if analysis else None
            comparison = db.get(Inventory, review.comparison_snapshot_id)
            if not analysis or not original or not comparison:
                raise HTTPException(409, "The saved review inputs are unavailable")
            content = evidence_review_view(review)
            report = review.report
            content["expected_inputs"] = {
                "certificate": analysis.result["strategy"]["timed_model"]["strategy_certificate"]["certificate"],
                "original_snapshot": original.payload, "frozen_contract": analysis.contract_snapshot,
                "bounds": analysis.bounds, "comparison_snapshot": comparison.payload,
                "current_contract": report["comparison_contract_snapshot"],
                "saved_contract_version": analysis.contract_version,
                "current_contract_version": review.contract_version,
                "checked_at": report["checked_at"],
                "max_snapshot_age_seconds": report["max_snapshot_age_seconds"],
            }
            content["report_sha256"] = hashlib.sha256(json.dumps(content, sort_keys=True).encode()).hexdigest()
            return JSONResponse(content, headers={
                "Content-Disposition": f'attachment; filename="cloudsentinel-evidence-review-{review.id}.json"'})

    @app.get("/api/analyses/{record_id}/certificate")
    def certificate(record_id: str, user=Depends(auth.require_user)):
        with factory() as db:
            record = db.get(Analysis, record_id)
            if not record:
                raise HTTPException(404, "Analysis not found")
            envelope = record.result.get("strategy", {}).get("timed_model", {}).get("strategy_certificate")
            if not envelope or envelope.get("status") != "available":
                raise HTTPException(409, "This assessment has no complete strategy certificate")
            return JSONResponse(envelope["certificate"], headers={
                "Content-Disposition": f'attachment; filename="cloudsentinel-strategy-{record.id}.json"'})

    @app.get("/api/analyses/{record_id}/certificate/bundle")
    def certificate_bundle(record_id: str, user=Depends(auth.require_user)):
        with factory() as db:
            record = db.get(Analysis, record_id)
            if not record:
                raise HTTPException(404, "Analysis not found")
            envelope = record.result.get("strategy", {}).get("timed_model", {}).get("strategy_certificate", {})
            if envelope.get("status") != "available":
                raise HTTPException(409, "This assessment has no complete strategy certificate")
            inventory = db.get(Inventory, record.snapshot_id)
            if not inventory:
                raise HTTPException(409, "The assessment inventory is unavailable")
            bundle = {"schema_version": 1, "analysis_id": record.id, "certificate": envelope["certificate"],
                      "expected_inputs": {"snapshot": inventory.payload, "contract": record.contract_snapshot,
                                          "bounds": record.bounds}}
            return JSONResponse(bundle, headers={
                "Content-Disposition": f'attachment; filename="cloudsentinel-verification-{record.id}.json"'})

    @app.post("/api/analyses/{record_id}/certificate/verify")
    def verify_certificate(record_id: str, body: CertificateVerification, user=Depends(auth.require_user)):
        # Inputs are pinned by the saved assessment. Uploaded hashes and an
        # uploaded verifier status cannot replace these independently held facts.
        with factory() as db:
            record = db.get(Analysis, record_id)
            if not record:
                raise HTTPException(404, "Analysis not found")
            inventory = db.get(Inventory, record.snapshot_id)
            if not inventory:
                raise HTTPException(409, "The assessment inventory is unavailable")
            snapshot, contract, bounds = inventory.payload, record.contract_snapshot, record.bounds
            supplied = body.certificate
            if supplied is None:
                envelope = record.result.get("strategy", {}).get("timed_model", {}).get("strategy_certificate", {})
                supplied = envelope.get("certificate")
            if supplied is None:
                raise HTTPException(409, "Provide a certificate or select an assessment with a complete saved certificate")
        from backend.validation.certificates import verify_strategy_certificate
        verification = verify_strategy_certificate(supplied, snapshot, contract, bounds,
                                                   timeout_seconds=2.0, max_states=20000)
        with factory() as db:
            audit(db, user.id, "analysis.certificate.checked", record_id,
                  {"status": verification["status"], "certificate_sha256": verification.get("certificate_sha256")})
            db.commit()
        return verification

    @app.post("/api/analyses/{record_id}/certificate/recheck")
    def recheck_policy(record_id: str, body: PolicyRecheck, user=Depends(auth.require_user)):
        with factory() as db:
            record = db.get(Analysis, record_id)
            if not record:
                raise HTTPException(404, "Analysis not found")
            inventory = db.get(Inventory, record.snapshot_id)
            envelope = record.result.get("strategy", {}).get("timed_model", {}).get("strategy_certificate", {})
            if not inventory or envelope.get("status") != "available":
                raise HTTPException(409, "A complete saved policy and its original inventory are required")
            original = deepcopy({"snapshot": inventory.payload, "contract": record.contract_snapshot, "bounds": record.bounds})
            certificate = deepcopy(envelope.get("certificate"))
        from backend.validation.requalification import ModelRequalificationSession
        session = ModelRequalificationSession(certificate, **original,
            dependency_mode=body.dependency_mode, timeout_seconds=2.0, max_states=20000)
        result = session.requalify(body.snapshot, body.contract, body.bounds)
        result.update(analysis_id=record_id, baseline_verification=session.baseline_result,
                      input_anchor="saved_original_and_user_supplied_hypothetical_update")
        if result.get("status") == "verified" and result.get("candidate_certificate"):
            result["verification_bundle"] = {
                "schema_version": 1, "analysis_id": record_id,
                "certificate": deepcopy(result["candidate_certificate"]),
                "expected_inputs": deepcopy({"snapshot": body.snapshot, "contract": body.contract, "bounds": body.bounds})}
        with factory() as db:
            audit(db, user.id, "analysis.policy.rechecked", record_id,
                  {"status": result["status"], "dependency_mode": body.dependency_mode,
                   "execution_authorized": False})
            db.commit()
        return result

    @app.get("/api/audit")
    def audits(limit: int = Query(100, ge=1, le=500), cursor: str | None = Query(None, max_length=1024),
               q: str = Query('', max_length=200), user=Depends(auth.require_user)):
        q = q.strip()
        with factory() as db:
            return collection_page(db, Audit, lambda r: {
                "id": r.id, "actor_id": r.actor_id, "action": r.action, "target_id": r.target_id,
                "details": r.details, "created_at": iso(r.created_at)}, limit, cursor,
                conditions=([search_condition(q, Audit.action, Audit.target_id, Audit.id)] if q else []),
                cursor_scope=search_scope(Audit, q))

    # Final-gaps (worker C): notification centre, global search and
    # list exports. Registered here — before the frontend catch-all
    # below, which would otherwise shadow /api/* paths with a 404.
    gaps_notify.register_notification_routes(app, factory)
    gaps_search.register_search_routes(app, factory)
    gaps_exports.register_export_routes(app, factory)

    dist = settings.frontend_dist
    if dist and (dist / "assets").is_dir():
        app.mount("/assets", StaticFiles(directory=dist / "assets"), name="assets")

    @app.get("/{path:path}", include_in_schema=False)
    def frontend(path: str):
        if path.startswith("api/") or path == "api":
            raise HTTPException(404, "API endpoint not found")
        if not dist or not (dist / "index.html").is_file():
            return JSONResponse({"name": "CloudSentinel-X", "status": "API ready", "dashboard": "Build frontend to serve the dashboard"})
        target = (dist / path).resolve()
        if target.is_relative_to(dist.resolve()) and target.is_file():
            return FileResponse(target)
        return FileResponse(dist / "index.html")

    return app


app = create_app()
