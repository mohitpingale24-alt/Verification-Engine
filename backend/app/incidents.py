"""Telemetry-backed investigations and their auditable status transitions."""
import time
from typing import Literal

from fastapi import APIRouter, Depends, HTTPException, Query
from pydantic import BaseModel
from sqlalchemy import CheckConstraint, Float, ForeignKey, Index, String, select, update
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Mapped, mapped_column

from . import auth
from .database import Base, TelemetryEvent, audit, iso, uid
from .data_collection.service import telemetry_view


class Incident(Base):
    __tablename__ = "incidents"
    __table_args__ = (CheckConstraint("status IN ('open','resolved')", name="ck_incident_status"),
                      Index("ix_incidents_created_id", "created_at", "id"))
    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=uid)
    event_id: Mapped[str] = mapped_column(ForeignKey("telemetry_events.id"), unique=True)
    status: Mapped[str] = mapped_column(String(16), default="open")
    created_by: Mapped[str] = mapped_column(ForeignKey("users.id"))
    created_at: Mapped[float] = mapped_column(Float, default=time.time)


class Transition(BaseModel):
    status: Literal["open", "resolved"]


def incident_router(factory, collection_page):
    router = APIRouter()

    def view(db, record):
        return {"id": record.id, "status": record.status, "created_at": iso(record.created_at),
                "created_by": record.created_by, "event": telemetry_view(db.get(TelemetryEvent, record.event_id))}

    @router.get("/api/incidents")
    def incidents(limit: int = Query(50, ge=1, le=200), cursor: str | None = Query(None, max_length=1024),
                  user=Depends(auth.require_user)):
        with factory() as db:
            return collection_page(db, Incident, lambda r: view(db, r), limit, cursor)

    @router.post("/api/telemetry/{event_id}/incident")
    def investigate(event_id: str, user=Depends(auth.require_user)):
        with factory() as db:
            if db.get(TelemetryEvent, event_id) is None:
                raise HTTPException(404, "Telemetry event not found")
            lookup = select(Incident).where(Incident.event_id == event_id)
            record = db.scalar(lookup)
            if record is None:
                record = Incident(event_id=event_id, created_by=user.id)
                db.add(record)
                try:
                    db.flush()
                    audit(db, user.id, "incident.opened", record.id, {"event_id": event_id})
                    db.commit()
                except IntegrityError:
                    db.rollback()
                    record = db.scalar(lookup)
                    if record is None:
                        raise
            return view(db, record)

    @router.patch("/api/incidents/{incident_id}")
    def transition(incident_id: str, body: Transition, user=Depends(auth.require_user)):
        with factory() as db:
            changed = db.execute(update(Incident).where(Incident.id == incident_id,
                                Incident.status != body.status).values(status=body.status)).rowcount
            record = db.get(Incident, incident_id)
            if record is None:
                raise HTTPException(404, "Incident not found")
            if changed:
                audit(db, user.id, "incident." + body.status, incident_id, {"event_id": record.event_id})
            db.commit()
            return view(db, record)

    return router
