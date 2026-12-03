"""PostgreSQL destination allowlist (migration 0014).

POLICY CHANGE (2026-12-01, user decision Option 2): the r4 fail-closed
public-only policy is REPLACED by this allowlist for postgres
destinations. A postgres DSN is authorized only when every effective
(host, port) matches an active ``pg_destinations`` row exactly — no
wildcards, no unrestricted private-network access. Approval is
owner-or-admin only (the owner gate is postgres-only by the standing
open decision; a reviewer/collaborator cannot approve — the API routes
enforce that, this module enforces nothing about roles and must only
be called from owner-gated paths).

Host/port/kind are authorization data, stored in plaintext by design.
No DSN or password is ever stored here, and no audit row or API
response ever carries one: audit ``detail`` holds counts and kinds
only. A stored DSN stays sealed via the existing Fernet pattern
(``service.config_sealed``); this module only ever unseals it in
memory to validate it.
"""
from __future__ import annotations

import time

from sqlalchemy import select

from ..database import PgDestination, PgDestinationAudit, audit as main_audit
from ..secrets import unseal
from . import adapters


def _now() -> float:
    return time.time()


def load_allowlist_entries(factory) -> list[dict]:
    """Active (non-revoked) allowlist entries as plain mappings."""
    with factory() as db:
        rows = db.scalars(select(PgDestination).where(
            PgDestination.revoked_at.is_(None)).order_by(
            PgDestination.created_at, PgDestination.id)).all()
        return [{"id": row.id, "host": row.host, "port": row.port,
                 "kind": row.kind,
                 "resolved_addresses": list(row.resolved_addresses or [])}
                for row in rows]


def _destination_view(record: PgDestination) -> dict:
    from ..database import iso
    return {"id": record.id, "host": record.host, "port": record.port,
            "kind": record.kind,
            "resolved_addresses": list(record.resolved_addresses or []),
            "resolved_address_count": len(record.resolved_addresses or []),
            "label": record.label, "approved_by": record.approved_by,
            "approved_at": iso(record.approved_at),
            "revoked_at": iso(record.revoked_at),
            "revoked_by": record.revoked_by, "notes": record.notes,
            "created_at": iso(record.created_at)}


def _audit_view(record: PgDestinationAudit) -> dict:
    from ..database import iso
    return {"id": record.id, "destination_id": record.destination_id,
            "actor": record.actor, "action": record.action,
            "detail": record.detail, "created_at": iso(record.created_at)}


def _record_audit(db, destination_id, actor, action, detail):
    """Write one allowlist audit row (detail: counts/kinds only)."""
    db.add(PgDestinationAudit(destination_id=destination_id, actor=actor,
                              action=action, detail=dict(detail or {})))


def _active_allowlist_entries(db) -> list[dict]:
    """Active (non-revoked) allowlist entries from an open session.

    Session-scoped twin of ``load_allowlist_entries``: approve/revoke
    run inside one transaction, so the sync below must read the entries
    as they stand in that same session (newly approved row flushed,
    newly revoked row already stamped) rather than through a fresh
    session that could not see the uncommitted change.
    """
    rows = db.scalars(select(PgDestination).where(
        PgDestination.revoked_at.is_(None)).order_by(
        PgDestination.created_at, PgDestination.id)).all()
    return [{"id": row.id, "host": row.host, "port": row.port,
             "kind": row.kind,
             "resolved_addresses": list(row.resolved_addresses or [])}
            for row in rows]


def _sync_destination_revoked_flags(db, secret: str) -> dict:
    """Recompute ``destination_revoked`` on every postgres source
    against the CURRENT active allowlist in this session, using the
    same ``validate_postgres_destination`` matching
    ``check_postgres_source`` uses — no re-implemented string
    comparison, no second matching rule to drift.

    Called from approve/revoke so the displayed flag flips with the
    allowlist change itself, not on the next test/sync attempt (the
    flag was previously only flipped by ``check_postgres_source``,
    so a bare revoke left the UI showing the source as authorized
    until someone attempted a test/sync). No audit rows are written
    here: the approve/revoke audit row already records the change,
    and a flag flip is its display consequence, not a denial.
    Returns {"flagged": n, "cleared": n}. An unseal failure leaves
    the flag as-is, exactly like ``check_postgres_source``.
    """
    from ..database import DataSource
    entries = _active_allowlist_entries(db)
    flagged = cleared = 0
    for source in db.scalars(select(DataSource).where(
            DataSource.kind == "postgres_db")).all():
        dsn = ""
        if source.config_sealed:
            try:
                dsn = unseal(source.config_sealed, secret)
            except RuntimeError:
                continue
        elif isinstance(source.config, dict):
            dsn = ""
        try:
            adapters.validate_postgres_destination(dsn, entries)
        except ValueError:
            if not source.destination_revoked:
                source.destination_revoked = True
                flagged += 1
        else:
            if source.destination_revoked:
                source.destination_revoked = False
                cleared += 1
    return {"flagged": flagged, "cleared": cleared}


def approve_destination(db, host: str, port: int, actor_id: str,
                        label: str | None = None, notes: str | None = None,
                        resolver=None, secret: str | None = None) -> PgDestination:
    """Approve one destination. Resolves the host now: its kind is
    derived from the resolved addresses (all loopback -> localhost,
    all private/link-local -> private, all public -> public; mixed
    sets are rejected) and the address set is snapshotted for
    connect-time rebinding checks. An already-active entry for the
    same host+port is a duplicate (409 at the API layer). Re-approval
    also clears ``destination_revoked`` on matching postgres sources
    in the same transaction (see ``_sync_destination_revoked_flags``).
    ``secret`` must be the app secret (the routes pass
    ``settings.secret``); without it the flag sync is skipped."""
    host = (host or "").strip()
    if not host:
        raise ValueError("A host is required for a PostgreSQL destination")
    if len(host) > 253:
        raise ValueError("PostgreSQL destination host is too long")
    port = int(port)
    if port < 1 or port > 65535:
        raise ValueError("PostgreSQL destination port is out of range")
    resolve = resolver or adapters._pg_resolver
    addresses = resolve(host)
    kind = adapters._pg_kind_of(addresses)
    existing = db.scalar(select(PgDestination).where(
        PgDestination.host == host, PgDestination.port == port,
        PgDestination.revoked_at.is_(None)))
    if existing is not None:
        raise ValueError(f"PostgreSQL destination {host}:{port} is already approved")
    record = PgDestination(host=host, port=port, kind=kind,
                           resolved_addresses=sorted(set(addresses)),
                           label=label, approved_by=actor_id,
                           approved_at=_now(), notes=notes)
    db.add(record)
    db.flush()
    _record_audit(db, record.id, actor_id, "approve",
                  {"host": host, "port": port, "kind": kind,
                   "address_count": len(record.resolved_addresses)})
    main_audit(db, actor_id, "pg_destination.approved", record.id,
               {"host": host, "port": port, "kind": kind,
                "address_count": len(record.resolved_addresses)})
    if secret is not None:
        _sync_destination_revoked_flags(db, secret)
    return record


def revoke_destination(db, record: PgDestination, actor_id: str,
                       secret: str | None = None) -> PgDestination:
    """Revoke an active entry. Revocation is immediate: every later
    create/test/sync/connect re-validates against the active set, so a
    source pointing at this destination refuses from this moment on.
    The row is kept (never deleted) so denials can still attribute to
    it and the audit trail survives. The ``destination_revoked`` flag
    on matching postgres sources flips in the same transaction (see
    ``_sync_destination_revoked_flags``), so the displayed state is
    revoked at once instead of waiting for a failed test/sync attempt.
    ``secret`` must be the app secret (the routes pass
    ``settings.secret``); without it the flag sync is skipped."""
    if record.revoked_at is not None:
        raise ValueError("PostgreSQL destination is already revoked")
    record.revoked_at = _now()
    record.revoked_by = actor_id
    _record_audit(db, record.id, actor_id, "revoke",
                  {"host": record.host, "port": record.port, "kind": record.kind})
    main_audit(db, actor_id, "pg_destination.revoked", record.id,
               {"host": record.host, "port": record.port, "kind": record.kind})
    if secret is not None:
        _sync_destination_revoked_flags(db, secret)
    return record


def _dsn_host_port(dsn: str) -> tuple[list[str], int | None]:
    """Host candidates + port from a DSN, for denial attribution only.

    Best-effort and credential-free: only host/port values are read,
    never user/password/dbname. Returns ([], None) when unparseable.
    """
    try:
        adapters.validate_postgres_dsn(dsn)
        hosts = adapters._postgres_host_candidates(dsn)
        parts = adapters._pg_effective_parts(dsn)
        port = parts[0]["port"] if parts else None
        return hosts, port
    except ValueError:
        return [], None


def record_destination_denial(factory, dsn: str, actor_id: str | None,
                              reason: str) -> None:
    """Write a denial audit row (+ main audit event) for a rejected DSN.

    Attribution: a revoked entry matching the DSN host/port is linked
    when one exists, so a post-revocation denial names the revoked
    destination; otherwise destination_id is NULL. The reason is
    stored only as its kind — the full message may name a host, never
    a credential.
    """
    hosts, port = _dsn_host_port(dsn)
    with factory() as db:
        destination_id = None
        if hosts and port is not None:
            for row in db.scalars(select(PgDestination).where(
                    PgDestination.port == port)).all():
                if row.host.lower() in [h.lower() for h in hosts] or row.host in hosts:
                    destination_id = row.id
                    break
        _record_audit(db, destination_id, actor_id, "deny",
                      {"host_count": len(hosts), "port": port,
                       "destination_id_known": destination_id is not None})
        main_audit(db, actor_id, "pg_destination.denied", destination_id,
                   {"host_count": len(hosts), "port": port})
        db.commit()


def record_destination_use(factory, dsn: str, actor_id: str | None) -> None:
    """Write a use audit row per matched destination after a successful
    test/sync/connect. Silent when the DSN no longer authorizes (the
    caller already refused it); never raises into the success path."""
    try:
        entries = load_allowlist_entries(factory)
        effective = adapters.validate_postgres_destination(dsn, entries)
    except ValueError:
        return
    with factory() as db:
        for part in effective:
            _record_audit(db, part.get("destination_id"), actor_id, "use",
                          {"host": part["host"], "port": part["port"],
                           "kind": part["kind"]})
        db.commit()


def validate_source_dsn(factory, dsn: str, resolver=None) -> list[dict]:
    """Authorize a DSN against the active allowlist (raises ValueError)."""
    entries = load_allowlist_entries(factory)
    return adapters.validate_postgres_destination(dsn, entries, resolver=resolver)


def check_postgres_source(factory, source, secret: str, actor_id: str | None,
                          resolver=None) -> tuple[bool, str | None]:
    """Re-validate a stored postgres source's DSN against the allowlist.

    Returns (True, None) when authorized, (False, reason) otherwise.
    Side effects, both deliberate: a failure writes a denial audit row
    and sets the source's ``destination_revoked`` flag (visible in the
    data-source view); a success clears the flag when it was set. The
    DSN is unsealed in memory only, never logged or stored. The flag
    is also flipped at approve/revoke time by
    ``_sync_destination_revoked_flags``, so this is the re-check path,
    not the only path that moves the flag.
    """
    from ..database import DataSource
    with factory() as db:
        stored = db.get(DataSource, source.id)
        if stored is None:
            return False, "Data source not found"
        dsn = ""
        if stored.config_sealed:
            try:
                dsn = unseal(stored.config_sealed, secret)
            except RuntimeError:
                return False, "Encrypted connection context cannot be read"
        elif isinstance(stored.config, dict):
            dsn = ""
    try:
        validate_source_dsn(factory, dsn, resolver=resolver)
    except ValueError as exc:
        record_destination_denial(factory, dsn, actor_id, str(exc))
        with factory() as db:
            stored = db.get(DataSource, source.id)
            if stored is not None and not stored.destination_revoked:
                stored.destination_revoked = True
                db.commit()
        return False, str(exc)
    with factory() as db:
        stored = db.get(DataSource, source.id)
        if stored is not None and stored.destination_revoked:
            stored.destination_revoked = False
            db.commit()
    return True, None
