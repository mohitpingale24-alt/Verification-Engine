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
from pathlib import Path
from typing import Any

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
from .config import Settings
from .database import Analysis, Audit, EvidenceReview, EvidenceSource, EvidenceSubmission, EvidenceMonitor, EvidenceMonitorRun, Inventory, Job, LoginSession, RecoveryContract, User, Workspace, audit, iso, make_database, migrate_database
from .schemas import TeamMemberCreate, ChangePassword, ResetMemberPassword, Analyze, PolicyRecheck, CertificateVerification, ContractBody, EvidenceReviewRequest, EvidenceSourceCreate, EvidenceSubmissionRequest, EvidenceMonitorCreate, EvidenceMonitorPolicy, Harden, ImportInventory, Login, Scan, Setup
from .secrets import seal
from .worker import Worker
from .job_admission import reserve_job_admission

logger = logging.getLogger("cloudsentinel.api")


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
            "cancel_requested": record.cancel_requested}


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


def create_app(settings: Settings | None = None, *, worker_enabled: bool | None = None) -> FastAPI:
    settings = settings or Settings.from_environment()
    engine, factory = make_database(settings.database_url)

    @asynccontextmanager
    async def lifespan(app):
        if settings.auto_create_schema:
            migrate_database(settings.database_url)
        app.state.worker = Worker(factory, settings)
        if settings.embedded_worker if worker_enabled is None else worker_enabled:
            app.state.worker.start()
        yield
        app.state.worker.stop()
        engine.dispose()

    app = FastAPI(title="CloudSentinel-X", version=__version__, lifespan=lifespan,
                  docs_url="/api/docs", openapi_url="/api/openapi.json")
    app.state.settings, app.state.engine, app.state.session_factory = settings, engine, factory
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
                               "active_jobs": active, "findings": db.scalar(select(func.coalesce(func.sum(Analysis.finding_count), 0)))},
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
    def import_inventory(body: ImportInventory, user=Depends(auth.require_user)):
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
    def inventory(record_id: str, user=Depends(auth.require_user)):
        with factory() as db:
            record = db.get(Inventory, record_id)
            if not record:
                raise HTTPException(404, "Inventory not found")
            return inventory_view(record, True)

    @app.delete("/api/inventories/{record_id}", status_code=204)
    def delete_inventory(record_id: str, user=Depends(auth.require_user)):
        with factory() as db:
            record = db.get(Inventory, record_id)
            if not record:
                raise HTTPException(404, "Inventory not found")
            if db.scalar(select(RecoveryContract.id).where(RecoveryContract.snapshot_id == record_id).limit(1)) or \
                    db.scalar(select(Analysis.id).where(Analysis.snapshot_id == record_id).limit(1)) or \
                    db.scalar(select(EvidenceReview.id).where(EvidenceReview.comparison_snapshot_id == record_id).limit(1)) or \
                    db.scalar(select(EvidenceSubmission.id).where(EvidenceSubmission.inventory_id == record_id).limit(1)) or \
                    any(j.params.get("snapshot_id") == record_id for j in db.scalars(select(Job).where(Job.status.in_(["queued", "running"])) )):
                raise HTTPException(409, "Inventory is referenced by a contract, assessment, evidence review, or active job")
            db.delete(record)
            audit(db, user.id, "inventory.deleted", record_id)
            db.commit()

    @app.get("/api/evidence-sources")
    def evidence_sources(limit: int = Query(200, ge=1, le=500),
                         cursor: str | None = Query(None, max_length=1024), user=Depends(auth.require_user)):
        with factory() as db:
            return collection_page(db, EvidenceSource, evidence_source_view, limit, cursor)

    @app.post("/api/evidence-sources", status_code=201)
    def create_evidence_source(body: EvidenceSourceCreate, user=Depends(auth.require_user)):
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
    def submit_evidence(record_id: str, body: EvidenceSubmissionRequest, user=Depends(auth.require_user)):
        from .evidence_monitoring import MonitoringError, submit_source_inventory
        with factory() as db:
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
    def create_evidence_monitor(record_id: str, body: EvidenceMonitorCreate, user=Depends(auth.require_user)):
        from .evidence_monitoring import MonitoringError, validate_monitor_binding
        with factory() as db:
            try:
                _, source = validate_monitor_binding(db, record_id, body.source_id)
            except MonitoringError as exc:
                raise HTTPException(exc.status_code, str(exc)) from None
            now = evidence_review_time().timestamp()
            record = EvidenceMonitor(analysis_id=record_id, **body.model_dump(), created_by=user.id,
                                     created_at=now, updated_at=now, next_due_at=now)
            db.add(record)
            db.flush()
            audit(db, user.id, "evidence.monitor.created", record.id,
                  {"analysis_id": record_id, "source_id": source.id, "enabled": record.enabled})
            db.commit()
            return evidence_monitor_view(record)

    @app.put("/api/evidence-monitors/{record_id}")
    def update_evidence_monitor(record_id: str, body: EvidenceMonitorPolicy, request: Request,
                                user=Depends(auth.require_user)):
        expected = request.headers.get("if-match")
        if expected is None:
            raise HTTPException(428, "If-Match must contain the monitor revision; refresh before saving")
        if (len(expected) > 20 or not expected.strip('"')
                or any(character not in "0123456789" for character in expected.strip('"'))):
            raise HTTPException(400, "If-Match must contain a numeric monitor revision")
        revision = int(expected.strip('"'))
        if revision < 1 or revision >= 9223372036854775807:
            raise HTTPException(400, "If-Match monitor revision is outside the supported range")
        with factory() as db:
            record = db.get(EvidenceMonitor, record_id)
            if not record:
                raise HTTPException(404, "Evidence monitor not found")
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
    def create_contract(body: ContractBody, user=Depends(auth.require_user)):
        with factory() as db:
            validate_contract_references(db, body)
            record = RecoveryContract(name=body.name, snapshot_id=body.snapshot_id,
                                      body=body.model_dump(mode="json"), created_by=user.id)
            db.add(record)
            db.flush()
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
            expected = request.headers.get("if-match")
            if expected is not None:
                if not expected.strip('"').isdigit():
                    raise HTTPException(400, "If-Match must contain the contract version")
                if int(expected.strip('"')) != record.version:
                    raise HTTPException(409, "This contract changed. Reload it before saving your edits.")
            validate_contract_references(db, body)
            record.name, record.snapshot_id, record.body = body.name, body.snapshot_id, body.model_dump(mode="json")
            record.version += 1
            record.updated_at = time.time()
            audit(db, user.id, "contract.updated", record.id, {"version": record.version})
            try:
                db.commit()
            except StaleDataError:
                db.rollback()
                raise HTTPException(409, "This contract changed. Reload it before saving your edits.")
            return contract_view(record)

    @app.delete("/api/contracts/{record_id}", status_code=204)
    def delete_contract(record_id: str, user=Depends(auth.require_user)):
        with factory() as db:
            record = db.get(RecoveryContract, record_id)
            if not record:
                raise HTTPException(404, "Recovery contract not found")
            if db.scalar(select(Analysis.id).where(Analysis.contract_id == record_id).limit(1)) or \
                    any(j.params.get("contract_id") == record_id for j in db.scalars(select(Job).where(Job.status.in_(["queued", "running"])) )):
                raise HTTPException(409, "Contract is referenced by an analysis or active job")
            db.delete(record)
            audit(db, user.id, "contract.deleted", record_id)
            db.commit()

    def save_job(db, user, kind, params):
        reserve_job_admission(db)
        queued = db.scalar(select(func.count()).select_from(Job).where(Job.status.in_(["queued", "running"])))
        if queued >= 50:
            raise HTTPException(429, "Job queue is full; wait for active jobs to complete")
        job = Job(kind=kind, params=params, created_by=user.id)
        db.add(job)
        db.flush()
        audit(db, user.id, f"job.{kind}.queued", job.id)
        db.commit()
        return job_view(job)

    @app.post("/api/jobs/scan", status_code=202)
    def scan(body: Scan, user=Depends(auth.require_user)):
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
    def cancel(record_id: str, user=Depends(auth.require_user)):
        with factory() as db:
            record = db.get(Job, record_id)
            if not record:
                raise HTTPException(404, "Job not found")
            if record.status not in ("queued", "running"):
                raise HTTPException(409, "Only queued or running jobs can be cancelled")
            values = {"cancel_requested": True}
            if record.status == "queued":
                values.update(status="cancelled", finished_at=time.time(), message="Cancelled")
            else:
                values["message"] = "Cancellation requested"
            changed = db.execute(update(Job).where(Job.id == record_id, Job.status == record.status).values(**values))
            if changed.rowcount != 1:
                db.rollback()
                raise HTTPException(409, "Job status changed; refresh before cancelling")
            if record.status == "cancelled":
                from .evidence_monitoring import complete_monitor_run
                complete_monitor_run(db, record, status="cancelled")
            audit(db, user.id, "job.cancel.requested", record.id)
            db.commit()
            db.refresh(record)
            return job_view(record)

    @app.get("/api/analyses")
    def analyses(limit: int = Query(200, ge=1, le=500), cursor: str | None = Query(None, max_length=1024),
                    q: str = Query('', max_length=200), status: str | None = Query(None, max_length=40), user=Depends(auth.require_user)):
        q = q.strip()
        with factory() as db:
            conditions = [search_condition(q, Analysis.id, Analysis.status, Analysis.contract_id, Analysis.snapshot_id)] if q else []
            if q: conditions = [or_(conditions[0], Analysis.contract_id.in_(select(RecoveryContract.id).where(search_condition(q, RecoveryContract.name))))]
            if status: conditions.append(Analysis.status == status)
            return collection_page(db, Analysis, analysis_view, limit, cursor, conditions=conditions,
                                   cursor_scope=search_scope(Analysis, q, status))

    @app.get("/api/analyses/{record_id}")
    def analysis(record_id: str, user=Depends(auth.require_user)):
        with factory() as db:
            record = db.get(Analysis, record_id)
            if not record:
                raise HTTPException(404, "Analysis not found")
            return analysis_view(record, True)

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
    def review_evidence(record_id: str, body: EvidenceReviewRequest, user=Depends(auth.require_user)):
        # Freeze each saved subject before replay. A later contract edit cannot
        # silently change this review, and no client can choose its clock.
        with factory() as db:
            analysis = db.get(Analysis, record_id)
            if not analysis:
                raise HTTPException(404, "Analysis not found")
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
