from __future__ import annotations

import hashlib
import hmac
import secrets
import time
from collections import defaultdict, deque
from threading import Lock

from fastapi import HTTPException, Request, Response
from sqlalchemy import select

from .database import LoginSession, User, Workspace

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
        raise HTTPException(403, "Reviewer access is read-only")
    return user


def require_owner(request: Request):
    user = require_user(request)
    with request.app.state.session_factory() as db:
        workspace = db.get(Workspace, "primary")
        if not workspace or workspace.admin_id != user.id:
            raise HTTPException(403, "Only the workspace owner can manage team access")
    return user
