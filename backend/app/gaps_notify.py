"""Persistent, event-backed notifications (final-gaps worker C, item 4).

A notification is never invented: every row is written by ``notify()``
(or one of the small helpers below) at the exact code site that
produces the underlying event, in the same session/transaction as
that event's audit row. There is no seeder and no synthetic alert.

Kinds (one per real event class):
  job_failed            a worker job reached the failed terminal state
  reassessment_completed / reassessment_failed
                        a reassessment job finished / failed
  recovery_failed       a lab run executed and its restore failed
                        (outcome "recovery_failed", not a job crash)
  scan_completed        an SBOM scan finished (findings persisted)
  vulnerability_new     a finding for an (advisory, component, version)
                        never notified before
  analysis_invalidated  an assessment was flagged stale for a scan
  collector_stale       evidence monitoring detected stale/missing
                        evidence and blocked a monitor run
  live_env_unhealthy    a live-environment tick failed, or the
                        environment stopped on its storage cap
  destination_revoked   an owner revoked a PostgreSQL destination

Dedupe: ``dedupe_key`` identifies one (kind, record, reason) event.
A second ``notify()`` with the same key is a no-op and returns
False, so a repeated tick, a re-scan, or a re-run can never storm
the centre. Callers put the event's natural window in the key
(e.g. the calendar day for a recurring tick failure, the advisory
identity for a vulnerability that persists across re-scans).

``notify()`` never raises: a notification must never turn a real
event (job completion, scan persistence) into a failure, so a
database error is logged and the event's own transaction proceeds.
"""
from __future__ import annotations

import logging
import time
from datetime import datetime, timezone

from fastapi import Depends, HTTPException, Query
from sqlalchemy import (Boolean, Float, ForeignKey, Index, String, Text,
                        UniqueConstraint, select)
from sqlalchemy.orm import Mapped, mapped_column

from . import auth
from .data_collection.redact import redact_text
from .database import Base, LiveEnvironment, audit, iso, uid

logger = logging.getLogger("cloudsentinel.gaps_notify")

NOTIFICATION_KINDS = frozenset((
    "job_failed",
    "reassessment_completed",
    "reassessment_failed",
    "recovery_failed",
    "scan_completed",
    "vulnerability_new",
    "analysis_invalidated",
    "collector_stale",
    "live_env_unhealthy",
    "destination_revoked",
))

_MAX_TITLE = 200
_MAX_BODY = 1000


class Notification(Base):
    """One persistent notification for one real event.

    ``user_id`` is the actor the event belongs to when one exists
    (the job owner, the revoking owner); NULL means workspace-wide
    (e.g. a live-environment tick failure). The centre is shared:
    every authenticated user sees the same workspace notifications.
    ``link`` is a frontend hash route (``#/incidents/<id>``) that
    navigates to the affected record. ``dedupe_key`` is the
    (kind, record, reason) identity — see the module docstring.
    """
    __tablename__ = "notifications"
    __table_args__ = (
        # Single-column indexes come from mapped_column(index=True)
        # above; only the composite keyset index is declared here
        # (declaring both creates a duplicate-index error).
        Index("ix_notifications_created_id", "created_at", "id"),
        UniqueConstraint("dedupe_key", name="uq_notifications_dedupe_key"),
    )
    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=uid)
    user_id: Mapped[str | None] = mapped_column(
        String(36), ForeignKey("users.id"), nullable=True, index=True)
    kind: Mapped[str] = mapped_column(String(40), index=True)
    title: Mapped[str] = mapped_column(String(200))
    body: Mapped[str] = mapped_column(Text, default="")
    link: Mapped[str] = mapped_column(String(1024), default="")
    record_id: Mapped[str | None] = mapped_column(String(36), nullable=True, index=True)
    dedupe_key: Mapped[str] = mapped_column(String(160), index=True)
    is_read: Mapped[bool] = mapped_column(Boolean, default=False, index=True)
    created_at: Mapped[float] = mapped_column(Float, default=time.time, index=True)


def notification_view(record: Notification) -> dict:
    return {"id": record.id, "kind": record.kind, "title": record.title,
            "body": record.body, "link": record.link,
            "record_id": record.record_id, "is_read": record.is_read,
            "created_at": iso(record.created_at)}


def notify(db, *, kind: str, title: str, body: str = "", link: str = "",
           record_id: str | None = None, dedupe_key: str,
           user_id: str | None = None) -> bool:
    """Write one notification for a real event, deduped by ``dedupe_key``.

    The caller owns the transaction (commit at the event site); this
    never commits and never raises. Returns True when a new row was
    added, False when the event was already notified or the write
    failed. Title/body pass through the existing redaction so
    secret-bearing text can never leak into the centre. The write
    runs inside a SAVEPOINT, so a notification failure rolls back
    only the notification — never the event and audit row it belongs
    to. ``dedupe_key`` is unique, so a concurrent duplicate fails
    inside that savepoint and is reported as already-notified.
    """
    if kind not in NOTIFICATION_KINDS:
        logger.error("Refusing notification with unknown kind %r", kind)
        return False
    if not dedupe_key or len(dedupe_key) > 160:
        logger.error("Refusing notification with invalid dedupe_key %r", dedupe_key)
        return False
    try:
        existing = db.scalar(select(Notification.id).where(
            Notification.dedupe_key == dedupe_key).limit(1))
        if existing is not None:
            return False
        with db.begin_nested():
            db.add(Notification(
                kind=kind,
                title=redact_text(str(title))[:_MAX_TITLE],
                body=redact_text(str(body or ""))[:_MAX_BODY],
                link=str(link or "")[:1024],
                record_id=record_id,
                dedupe_key=dedupe_key,
                user_id=user_id))
            db.flush()
        return True
    except Exception:
        logger.exception("Notification write failed for kind %s", kind)
        return False


def notify_lab_outcome(db, job_id: str, user_id: str | None, kind: str,
                       result: dict | None) -> bool:
    """Notify when a completed lab run's restore actually failed.

    No worker-A execution-failure hook exists in this tree (verified
    by grep over backend/app: no notify/recovery_failed hook), so the
    lab path is used: a ``local_lab`` job whose bundle contains a run
    with outcome ``recovery_failed``. A job that crashed is covered
    by ``job_failed`` instead; a recovered run notifies nothing.
    """
    if kind != "local_lab" or not isinstance(result, dict):
        return False
    runs = (result.get("report") or {}).get("runs") or []
    failed = [run for run in runs
              if isinstance(run, dict) and run.get("outcome") == "recovery_failed"]
    if not failed:
        return False
    scenario = (result.get("report") or {}).get("scenario") or "recovery"
    return notify(db, kind="recovery_failed",
                  title="Recovery failed in the resilience lab",
                  body=(f"The {scenario} exercise ran but its restore did not "
                        f"recover ({len(failed)} of {len(runs)} run(s) failed). "
                        "Review the lab run before relying on this recovery path."),
                  link="#/lab", record_id=job_id,
                  dedupe_key=f"recovery_failed:{job_id}", user_id=user_id)


def record_live_env_tick_failure(factory, exc: BaseException) -> None:
    """Audit + notify a live-environment tick failure, deduped daily.

    The tick loop is a daemon thread with no other observer; a
    persistently failing tick used to be a log line only. This runs
    in its own session so a dead tick can still record itself, and
    never raises back into the loop.
    """
    day = datetime.now(timezone.utc).date().isoformat()
    try:
        with factory() as db:
            env = db.scalar(select(LiveEnvironment).order_by(
                LiveEnvironment.created_at.desc()).limit(1))
            actor = env.created_by if env is not None else None
            audit(db, actor, "live_environment.tick_failed",
                  env.id if env is not None else None,
                  {"error": type(exc).__name__})
            notify(db, kind="live_env_unhealthy",
                   title="Live environment tick failed",
                   body=("The reference payments environment stopped producing "
                         f"ticks ({type(exc).__name__}). Check the environment "
                         "health before relying on live data."),
                   link="#/data-sources",
                   record_id=env.id if env is not None else None,
                   dedupe_key=f"live_env_tick_failed:{day}",
                   user_id=actor)
            db.commit()
    except Exception:
        logger.exception("Live-environment tick-failure record failed")


def register_notification_routes(app, factory) -> None:
    @app.get("/api/notifications")
    def list_notifications(limit: int = Query(50, ge=1, le=200),
                           cursor: str | None = Query(None, max_length=1024),
                           unread_only: bool = Query(False),
                           kind: str | None = Query(None, max_length=40),
                           user=Depends(auth.require_user)):
        from .main import collection_page
        if kind is not None and kind not in NOTIFICATION_KINDS:
            raise HTTPException(422, "Unknown notification kind")
        conditions = []
        if unread_only:
            conditions.append(Notification.is_read.is_(False))
        if kind is not None:
            conditions.append(Notification.kind == kind)
        with factory() as db:
            return collection_page(db, Notification, notification_view,
                                   limit, cursor, conditions=tuple(conditions))

    @app.post("/api/notifications/{record_id}/read")
    def read_notification(record_id: str, user=Depends(auth.require_user)):
        with factory() as db:
            record = db.get(Notification, record_id)
            if not record:
                raise HTTPException(404, "Notification not found")
            record.is_read = True
            db.commit()
            return notification_view(record)

    @app.post("/api/notifications/read-all")
    def read_all_notifications(user=Depends(auth.require_user)):
        with factory() as db:
            unread = db.scalars(select(Notification).where(
                Notification.is_read.is_(False))).all()
            for record in unread:
                record.is_read = True
            db.commit()
            return {"marked_read": len(unread)}
