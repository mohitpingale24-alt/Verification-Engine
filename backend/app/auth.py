from __future__ import annotations

import hashlib
import hmac
import logging
import secrets
import time
from collections import defaultdict, deque
from threading import Lock

from fastapi import HTTPException, Request, Response
from sqlalchemy import select

from .database import LoginSession, User, Workspace, audit

logger = logging.getLogger(__name__)

COOKIE = "csx_session"
REVOKED_PASSWORD = "!access-revoked"
_attempts = defaultdict(deque)
_lock = Lock()


def password_hash(password: str) -> str:
    salt = secrets.token_bytes(16)
    digest = hashlib.scrypt(password.encode(), salt=salt, n=131072, r=8, p=1,
                            maxmem=268435456, dklen=64)
    return f"scrypt${salt.hex()}${digest.hex()}"


def password_matches(password: str, stored: str) -> bool:
    try:
        scheme, salt, digest = stored.split("$")
        if scheme != "scrypt":
            return False
        calculated = hashlib.scrypt(password.encode(), salt=bytes.fromhex(salt), n=131072, r=8, p=1,
                                     maxmem=268435456, dklen=64)
        return hmac.compare_digest(calculated.hex(), digest)
    except (ValueError, TypeError):
        return False


def token_hash(token: str) -> str:
    return hashlib.sha256(token.encode()).hexdigest()


def csrf(token: str, secret: str) -> str:
    return hmac.new(secret.encode(), ("csrf:" + token).encode(), hashlib.sha256).hexdigest()


def check_origin(request: Request):
    origin = request.headers.get("origin")
    if origin and origin not in request.app.state.settings.allowed_origins:
        raise HTTPException(403, "This origin is not allowed")


def rate_limit(request: Request):
    key = request.client.host if request.client else "unknown"
    now = time.time()
    with _lock:
        bucket = _attempts[key]
        while bucket and bucket[0] < now - 60:
            bucket.popleft()
        if len(bucket) >= 10:
            raise HTTPException(429, "Too many attempts; try again in one minute")
        bucket.append(now)
        if len(_attempts) > 10000:
            for old in list(_attempts)[:5000]:
                if old != key:
                    del _attempts[old]


def create_session(request: Request, response: Response, db, user: User) -> dict:
    token = secrets.token_urlsafe(48)
    settings = request.app.state.settings
    db.add(LoginSession(token_hash=token_hash(token), user_id=user.id, expires_at=time.time() + settings.session_seconds))
    response.set_cookie(COOKIE, token, max_age=settings.session_seconds, httponly=True,
                        secure=settings.secure_cookies, samesite="strict", path="/")
    return {"authenticated": True, "setup_required": False,
            "user": {"id": user.id, "email": user.email, "name": user.name, "role": user.role},
            "csrf_token": csrf(token, settings.secret)}


def current_user(request: Request, *, mutation: bool = False):
    token = request.cookies.get(COOKIE, "")
    if not token or len(token) > 256:
        raise HTTPException(401, "Sign in to continue")
    if mutation:
        check_origin(request)
        supplied = request.headers.get("x-csrf-token", "")
        if not hmac.compare_digest(supplied, csrf(token, request.app.state.settings.secret)):
            raise HTTPException(403, "Session verification failed; refresh and try again")
    with request.app.state.session_factory() as db:
        session = db.get(LoginSession, token_hash(token))
        if not session or session.expires_at <= time.time():
            raise HTTPException(401, "Your session expired; sign in again")
        user = db.get(User, session.user_id)
        if not user or user.password_hash == REVOKED_PASSWORD:
            raise HTTPException(401, "Sign in to continue")
        return user


def require_user(request: Request):
    mutation = request.method in ("POST", "PUT", "PATCH", "DELETE")
    user = current_user(request, mutation=mutation)
    if mutation and user.role == "reviewer" and request.url.path not in (
            "/api/auth/logout", "/api/auth/password"):
        _audit_denial(request, user)
        raise HTTPException(403, "Reviewer access is read-only")
    return user


def require_owner(request: Request):
    user = require_user(request)
    with request.app.state.session_factory() as db:
        workspace = db.get(Workspace, "primary")
        is_owner = bool(workspace) and workspace.admin_id == user.id
    # The workspace session is closed before auditing, so the denial
    # row's own session never contends with it.
    if not is_owner:
        _audit_denial(request, user)
        raise HTTPException(403, "Only the workspace owner can perform this action")
    return user


def require_role(request: Request, *roles: str):
    """Allow only the named effective roles on this request.

    The effective role is "owner" when the user is the workspace admin
    (``Workspace.admin_id``), otherwise the stored ``User.role``
    (``collaborator`` or ``reviewer`` — see the role-permission matrix,
    ``acceptance/ROLE_PERMISSION_MATRIX.md``). There is no stored
    "read-only" role: reviewer is the read-only role, and ``require_user``
    already rejects reviewer mutations before this check runs. Raises 403
    with the same message as ``require_owner`` for an owner-only call.
    Denials are audited once by the shared Task 4A mechanism.
    """
    user = require_user(request)
    with request.app.state.session_factory() as db:
        workspace = db.get(Workspace, "primary")
        effective = "owner" if workspace and workspace.admin_id == user.id else user.role
    if effective not in roles:
        _audit_denial(request, user)
        if roles == ("owner",):
            raise HTTPException(403, "Only the workspace owner can perform this action")
        raise HTTPException(403, "Your role does not permit this action")
    return user


# --- Shared authorization-denial auditing (Task 4A) -------------------------
# Tasks 1-3 found the same defect three times: require_user /
# require_owner raised 403 without recording anything, so each route
# wrapped the gate in its own try/except to write an authz.denied row.
# That scattered the mechanism across five routes and left every other
# owner-gated route (contract creation, recovery decisions, team and
# data-source management, ...) unaudited. The single mechanism lives
# here now; the route-level wraps are gone, so a denial is recorded
# exactly once no matter which route or dependency raised it.

# Short labels for the routes whose denial rows are pinned by the
# Tasks 1-3 tests (same action/target/details those tests assert).
# Every other route is labelled by method + path template from the
# matched route (placeholders, never concrete ids), so no credentials,
# request bodies, tokens or cross-workspace information can leak into
# the log. 401s are NOT audited here: authentication failure has no
# actor to record. CSRF/origin 403s raised before the user is loaded
# are likewise not audited.
_AUTHZ_ROUTE_LABELS = {
    ("PUT", "/api/contracts/{record_id}"): "contract.update",
    ("DELETE", "/api/contracts/{record_id}"): "contract.delete",
    ("POST", "/api/incidents/{record_id}/resolve"): "incident.resolve",
    ("POST", "/api/incidents/{record_id}/status"): "incident.status",
    ("POST", "/api/jobs/{record_id}/cancel"): "job.cancel",
    ("POST", "/api/contracts"): "contract.create",
    ("POST", "/api/incidents/{record_id}/recovery-decision"): "incident.recovery_decision",
}


def _sanitize_path(path: str) -> str:
    """Fallback route label: concrete UUID segments become {id}."""
    return "/".join("{id}" if len(seg) == 36 and seg.count("-") == 4 else seg
                    for seg in path.split("/"))


def _route_label(request: Request) -> str:
    route = request.scope.get("route")
    template = getattr(route, "path", None) or _sanitize_path(request.url.path)
    return _AUTHZ_ROUTE_LABELS.get((request.method, template),
                                   f"{request.method} {template}")


def _audit_denial(request: Request, user: User) -> None:
    """Write one sanitized authz.denied row in its own session.

    The row must survive the request transaction's rollback, so it is
    written and committed in a separate session. An audit failure must
    never change the authorization decision: any error is logged and
    swallowed, and the caller still raises the 403.
    """
    try:
        target = request.path_params.get("record_id")
        with request.app.state.session_factory() as db:
            audit(db, user.id, "authz.denied", target,
                  {"route": _route_label(request), "role": user.role})
            db.commit()
    except Exception:
        logger.exception("authz denial audit failed; denial still enforced")
