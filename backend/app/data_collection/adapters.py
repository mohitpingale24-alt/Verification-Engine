"""Read-only collection adapters. Every adapter returns a discovery result and
never writes to the target, never executes target code, and never invents rows."""
from __future__ import annotations

import hashlib
import json
import os
import re
import shutil
import sqlite3
import subprocess
import sys
import time
from pathlib import Path
from urllib.parse import parse_qsl, urlparse

from .boundaries import (MAX_ARTIFACT_HASH_BYTES, MAX_FILE_HASH_BYTES, MAX_FILES,
                         MAX_JSON_IMPORT_BYTES, MAX_LOG_LINES, MAX_RESOURCES,
                         guarded_iterdir, guarded_read_bytes, guarded_read_lines,
                         guarded_read_text, guarded_sha256, guarded_sqlite_uri,
                         guarded_walk, validate_filesystem_path, walk_skip_reason)
from .limits import (MAX_CLOUD_GAPS, MAX_CLOUD_PRINCIPALS,
                     MAX_CLOUD_RELATIONSHIPS, MAX_POSTGRES_ROLES,
                     MAX_POSTGRES_TABLES, MAX_SQLITE_TABLES,
                     MAX_SUBPROCESS_OUTPUT_BYTES, MAX_TELEMETRY_EVENTS_PER_RUN,
                     DocumentLimitError, safe_json_loads,
                     validate_cloud_document)
from .redact import PemLineRedactor, redact_obj, redact_text

# Budgets live in boundaries.py (Layer 4); re-exported here so callers and
# tests keep one import path.
_SKIP_DIRS = {".git", "node_modules", "__pycache__", ".venv", "venv", "dist", ".tox", ".mypy_cache"}
_MANIFESTS = {"requirements.txt", "package.json", "pyproject.toml", "go.mod", "Gemfile", "pom.xml"}
_PATH_KINDS = {"local_directory", "git_repo", "sqlite_db", "app_logs", "release_artifacts",
               "backup_repo", "sbom_import", "cloud_import"}


def _check_cancel(on_cancel):
    if on_cancel is not None and on_cancel():
        from ..worker import Cancelled
        raise Cancelled()


def _result(status, detail, resources=None, gaps=None, telemetry=None, latency_ms=0):
    return {"status": status, "detail": redact_text(str(detail)), "resources": resources or [], "gaps": gaps or [],
            "telemetry": telemetry or [], "latency_ms": int(latency_ms)}


def _resource(kind, external_id, name, details=None, relationships=None):
    return {"kind": kind, "external_id": str(external_id), "name": redact_text(str(name))[:500],
            "details": redact_obj(details or {}),
            "relationships": relationships or []}


def _gap(service, operation, message, resource_id=None):
    return {"service": service, "operation": operation, "message": redact_text(str(message))[:500],
            "region": None, "resource_id": resource_id}


def _telemetry(kind, message, resource_id=None, details=None):
    return {"kind": kind, "resource_id": resource_id, "message": redact_text(str(message))[:500],
            "details": redact_obj(details or {})}


def _run(command, timeout=20, env=None, *, on_cancel=None,
         max_output_bytes=MAX_SUBPROCESS_OUTPUT_BYTES, decode_errors="replace"):
    """Drain both subprocess pipes under independent byte limits and a deadline."""
    import selectors

    _check_cancel(on_cancel)
    started = time.monotonic()
    deadline = started + timeout
    try:
        process = subprocess.Popen(command, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                                   env={**os.environ, **env} if env is not None else None)
    except OSError as exc:
        return None, f"Command failed: {type(exc).__name__}", int((time.monotonic() - started) * 1000)
    buffers = {"stdout": bytearray(), "stderr": bytearray()}
    error = None
    try:
        with selectors.DefaultSelector() as selector:
            selector.register(process.stdout, selectors.EVENT_READ, "stdout")
            selector.register(process.stderr, selectors.EVENT_READ, "stderr")
            while selector.get_map() or process.poll() is None:
                _check_cancel(on_cancel)
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    error = "Command failed: TimeoutExpired"
                    break
                interval = min(remaining, 0.2) if on_cancel is not None else remaining
                if not selector.get_map():
                    try:
                        process.wait(timeout=interval)
                    except subprocess.TimeoutExpired:
                        continue
                    continue
                for key, _ in selector.select(interval):
                    buffer = buffers[key.data]
                    try:
                        chunk = os.read(key.fd, min(65536, max_output_bytes + 1 - len(buffer)))
                    except OSError:
                        error = "Command output could not be read"
                        break
                    if not chunk:
                        selector.unregister(key.fd)
                        continue
                    buffer.extend(chunk)
                    if len(buffer) > max_output_bytes:
                        error = f"Command output over the {max_output_bytes} byte output limit"
                        break
                if error:
                    break
    finally:
        if process.poll() is None:
            try:
                process.kill()
            except ProcessLookupError:
                pass
        process.wait()
        process.stdout.close()
        process.stderr.close()
    _check_cancel(on_cancel)
    latency = int((time.monotonic() - started) * 1000)
    if error:
        return None, error, latency
    try:
        stdout = buffers["stdout"].decode("utf-8", errors=decode_errors)
        stderr = buffers["stderr"].decode("utf-8", errors=decode_errors)
    except UnicodeDecodeError:
        return None, "Command returned invalid UTF-8", latency
    if process.returncode != 0:
        return None, redact_text((stderr or stdout or "command failed").strip()[:500]), latency
    return stdout, "", latency


def _sha256_file(path: Path, settings=None, factory=None):
    return guarded_sha256(path, limit=MAX_FILE_HASH_BYTES, settings=settings, factory=factory)


def _content_hash(details: dict) -> str:
    canonical = json.dumps(details, sort_keys=True, default=str, separators=(",", ":"))
    return hashlib.sha256(canonical.encode()).hexdigest()


# Keywords that must never appear in a DSN: they change what the connection
# does (extra server options, alternate services, client certificates, or
# authentication modes). host/hostaddr/target_session_attrs are forbidden only
# as URL query parameters, where they would override the URL host; in
# keyword/value DSNs they are the normal way to name the host.
_ALWAYS_FORBIDDEN_DSN_KEYWORDS = ("options", "service", "servicefile", "sslcert", "sslkey", "sslrootcert",
                                  "sslcrl", "gssencmode", "krbsrvname")
_URL_ONLY_FORBIDDEN_DSN_KEYWORDS = ("host", "hostaddr", "target_session_attrs")


def _postgres_dsn_forbidden_keyword(dsn: str) -> str | None:
    """First forbidden libpq conninfo keyword present in a DSN, else None."""
    for keyword in _ALWAYS_FORBIDDEN_DSN_KEYWORDS:
        if re.search(r"(?:^|[?&;\s])" + keyword + r"\s*=", dsn, re.IGNORECASE):
            return keyword
    if "://" in dsn:
        query = dsn.split("?", 1)[1] if "?" in dsn else ""
        for keyword in _URL_ONLY_FORBIDDEN_DSN_KEYWORDS:
            if re.search(r"(?:^|&)" + keyword + r"\s*=", query, re.IGNORECASE):
                return keyword
    if re.search(r"sslmode\s*=\s*disable\b", dsn, re.IGNORECASE):
        return "sslmode=disable"
    return None


def validate_postgres_dsn(dsn: str) -> None:
    """Reject DSNs carrying libpq keywords that change connection behaviour."""
    if not dsn or not dsn.strip():
        raise ValueError("PostgreSQL connection string is required")
    keyword = _postgres_dsn_forbidden_keyword(dsn)
    if keyword:
        raise ValueError(f"PostgreSQL connection string must not use the '{keyword}' option")


def _split_conninfo_keywords(dsn: str) -> list[tuple[str, str]]:
    """Parse a libpq keyword/value connection string into (key, value) pairs.

    libpq rules, as implemented here: whitespace separates pairs; the key
    is the text before the first '=' (whitespace around '=' is allowed);
    a value is either unquoted (up to the next whitespace, backslash
    escapes the next character) or single-quoted ('' is a literal quote,
    backslash escapes the next character). Double quotes are NOT special
    in conninfo strings — they are literal characters in the value, which
    is why a double-quoted host fails DNS resolution like libpq would.
    Every occurrence is returned in order, so callers can detect
    duplicates that libpq would silently resolve last-wins.
    """
    pairs = []
    i, end = 0, len(dsn)
    while True:
        while i < end and dsn[i].isspace():
            i += 1
        if i >= end:
            break
        key_start = i
        while i < end and not dsn[i].isspace() and dsn[i] != "=":
            i += 1
        key = dsn[key_start:i]
        while i < end and dsn[i].isspace():
            i += 1
        if i >= end or dsn[i] != "=":
            raise ValueError("PostgreSQL connection string could not be parsed: "
                             f"expected '=' after keyword '{key}'")
        i += 1
        while i < end and dsn[i].isspace():
            i += 1
        value_chars = []
        if i < end and dsn[i] == "'":
            i += 1
            closed = False
            while i < end:
                char = dsn[i]
                if char == "\\" and i + 1 < end:
                    value_chars.append(dsn[i + 1])
                    i += 2
                elif char == "'":
                    if i + 1 < end and dsn[i + 1] == "'":
                        value_chars.append("'")
                        i += 2
                    else:
                        closed = True
                        i += 1
                        break
                else:
                    value_chars.append(char)
                    i += 1
            if not closed:
                raise ValueError("PostgreSQL connection string could not be parsed: "
                                 "unterminated quoted value")
        else:
            while i < end and not dsn[i].isspace():
                if dsn[i] == "\\" and i + 1 < end:
                    value_chars.append(dsn[i + 1])
                    i += 2
                else:
                    value_chars.append(dsn[i])
                    i += 1
        pairs.append((key.lower(), "".join(value_chars)))
    return pairs


def _postgres_host_candidates(dsn: str) -> list[str]:
    """Every host/hostaddr value a DSN names, in order, before libpq
    collapses duplicates or lets hostaddr override host.

    URL DSNs contribute the URL hostname plus any ?host=/?hostaddr=
    query values (query overrides are themselves ambiguous and are
    rejected by the caller when a URL hostname is also present).
    Keyword/value DSNs contribute every host=/hostaddr= occurrence;
    duplicates are rejected by the caller. Comma-separated multi-host
    lists are split so each element is validated on its own.
    """
    stripped = dsn.strip()
    if re.match(r"(?i)^[a-z][a-z0-9+.\-]*://", stripped):
        parsed = urlparse(stripped)
        candidates = [parsed.hostname] if parsed.hostname else []
        query_pairs = parse_qsl(parsed.query, keep_blank_values=True)
        overrides = [(key.lower(), value) for key, value in query_pairs
                     if key.lower() in ("host", "hostaddr")]
        if overrides and parsed.hostname:
            raise ValueError("PostgreSQL connection string must not override the host "
                             "in the URL query; the effective destination is ambiguous "
                             "and is treated as non-public")
        candidates.extend(value for _key, value in overrides)
        if len(overrides) > 1:
            raise ValueError("PostgreSQL connection string has duplicate host/hostaddr "
                             "query parameters; the effective destination is ambiguous "
                             "and is treated as non-public")
        return [element.strip() for value in candidates for element in value.split(",")]
    pairs = _split_conninfo_keywords(stripped)
    host_values = [value for key, value in pairs if key == "host"]
    hostaddr_values = [value for key, value in pairs if key == "hostaddr"]
    if len(host_values) > 1:
        raise ValueError("PostgreSQL connection string has duplicate 'host' keywords; "
                         "libpq lets the last one win, so the effective destination is "
                         "ambiguous and is treated as non-public")
    if len(hostaddr_values) > 1:
        raise ValueError("PostgreSQL connection string has duplicate 'hostaddr' keywords; "
                         "libpq lets the last one win, so the effective destination is "
                         "ambiguous and is treated as non-public")
    return [element.strip() for value in host_values + hostaddr_values
            for element in value.split(",")]


def _validate_postgres_host_candidate(host: str) -> None:
    """Reject one candidate host unless every address it resolves to is public."""
    import ipaddress
    import socket
    if not host:
        raise ValueError("PostgreSQL host resolves to a non-public address: no host in connection string")
    try:
        address = ipaddress.ip_address(host)
    except ValueError:
        address = None
    if address is not None:
        if (address.is_loopback or address.is_private or address.is_link_local
                or address.is_reserved or address.is_multicast or address.is_unspecified):
            raise ValueError(f"PostgreSQL host {host} resolves only to non-public addresses; "
                             "internal destinations are not allowed")
        return
    try:
        infos = socket.getaddrinfo(host, None)
    except (socket.gaierror, UnicodeError) as exc:
        raise ValueError(f"PostgreSQL host could not be resolved: {host}") from exc
    addresses = {info[4][0] for info in infos}
    if not addresses:
        raise ValueError(f"PostgreSQL host could not be resolved: {host}")
    for raw in addresses:
        try:
            resolved = ipaddress.ip_address(raw)
        except ValueError:
            raise ValueError(f"PostgreSQL host {host} resolves to a non-public address; "
                             "internal destinations are not allowed") from None
        if (resolved.is_loopback or resolved.is_private or resolved.is_link_local
                or resolved.is_reserved or resolved.is_multicast or resolved.is_unspecified):
            raise ValueError(f"PostgreSQL host {host} resolves to non-public address {raw}; "
                             "internal destinations are not allowed")


def validate_postgres_host(dsn: str) -> None:
    """Resolve the DSN host and reject loopback/private/internal addresses.

    The destination policy is public addresses only. It is enforced at
    source creation and on every connection, so a non-public destination
    can neither be stored nor reached, and a DNS change cannot bypass
    the policy. Every host/hostaddr value the DSN names is validated —
    libpq is last-duplicate-wins and hostaddr overrides host, so
    checking only the first host= would let a later private host
    through; duplicate host=/hostaddr= keywords are rejected outright,
    as are URL-query host overrides. Every resolved address of every
    candidate host must be public; any private/reserved address fails
    the whole DSN closed.
    """
    candidates = _postgres_host_candidates(dsn)
    if not candidates or all(not candidate for candidate in candidates):
        raise ValueError("PostgreSQL host resolves to a non-public address: no host in connection string")
    for candidate in candidates:
        _validate_postgres_host_candidate(candidate)


# ---------------------------------------------------------------------------
# PostgreSQL destination allowlist (migration 0014).
#
# POLICY CHANGE (2026-12-01, user decision Option 2): the r4 public-only
# policy above is REPLACED by explicit allowlist authorization for
# postgres destinations. ``validate_postgres_host`` survives only as the
# fallback for direct adapter calls made without an allowlist; every
# application path (create/test/sync/connect) goes through
# ``validate_postgres_destination`` with the allowlist loaded from the
# database, so a public destination with no allowlist entry is rejected
# exactly like a private one. No wildcards, no unrestricted
# private-network access: each effective (host, port) must match an
# active allowlist entry exactly.
#
# Effective destination (what libpq will actually connect to): the last
# host= wins, hostaddr overrides host, and a comma-separated multi-host
# list names every host — all of them must be authorized, or the DSN is
# rejected. DNS is resolved at validation AND re-resolved at connect
# time; a resolution that moves outside the address set recorded when
# the entry was approved is rejected (DNS-rebinding protection).
#
# TLS: a remote (non-loopback) destination requires sslmode=require or
# stronger. Loopback is the one exception, documented precisely: a
# loopback connection is not exposed to the network, so sslmode is not
# required there; the psql fallback still sets PGSSLMODE=prefer (the
# libpq default) so TLS is used when the server offers it, and the
# psycopg path passes the DSN through unchanged, which carries the
# same libpq default. sslmode=disable is forbidden everywhere by
# validate_postgres_dsn.
# ---------------------------------------------------------------------------

_TLS_STRONG = ("require", "verify-ca", "verify-full")
# Every PG* variable libpq consults. The psycopg path scrubs these from
# the process environment around connect; the psql fallback builds a
# fresh environment containing none of them except the validated ones.
_PG_ENV_VARS = ("PGHOST", "PGHOSTADDR", "PGPORT", "PGDATABASE", "PGUSER",
                "PGPASSWORD", "PGSERVICE", "PGSERVICEFILE", "PGOPTIONS",
                "PGSSLMODE", "PGSSLCERT", "PGSSLKEY", "PGSSLROOTCERT",
                "PGSSLCRL", "PGCONNECT_TIMEOUT", "PGAPPNAME",
                "PGTARGETSESSIONATTRS", "PGLOADBALANCEHOSTS",
                "PGCHANNELBINDING", "PGREQUIREPEER", "PGKRBSRVNAME",
                "PGGSSENCMODE", "PGSSLCOMPRESSION", "PGSSLSNI",
                "PGSSLMINPROTOCOLVERSION", "PGSSLMAXPROTOCOLVERSION",
                "PGPASSFILE")


def _pg_resolver(host: str) -> list[str]:
    """Resolve one host to its addresses (IP literals need no DNS)."""
    import ipaddress
    import socket
    try:
        return [str(ipaddress.ip_address(host))]
    except ValueError:
        pass
    try:
        infos = socket.getaddrinfo(host, None, proto=socket.IPPROTO_TCP)
    except (socket.gaierror, UnicodeError) as exc:
        raise ValueError(f"PostgreSQL host could not be resolved: {host}") from exc
    addresses = sorted({info[4][0] for info in infos})
    if not addresses:
        raise ValueError(f"PostgreSQL host could not be resolved: {host}")
    return addresses


def _pg_kind_of(addresses) -> str:
    """Allowlist kind of a resolved address set; mixed sets are rejected."""
    import ipaddress
    kinds = set()
    for raw in addresses:
        address = ipaddress.ip_address(raw)
        if address.is_loopback:
            kinds.add("localhost")
        elif address.is_private or address.is_link_local:
            kinds.add("private")
        elif (address.is_reserved or address.is_multicast or address.is_unspecified):
            raise ValueError(f"PostgreSQL host resolves to an unusable address: {raw}")
        else:
            kinds.add("public")
    if len(kinds) != 1:
        raise ValueError("PostgreSQL host resolves to addresses of more than one kind; "
                         "approve each destination separately")
    return kinds.pop()


def _pg_effective_parts(dsn: str) -> list[dict]:
    """The effective (host, port, sslmode) libpq will actually use.

    ``_postgres_host_candidates`` has already rejected duplicate host=/
    hostaddr= keywords and URL-query host overrides, so what remains is
    unambiguous: hostaddr (if present) overrides host; a comma list is
    split into one part per host; the port is a single value or a
    comma list of the same length as the host list; sslmode is the last
    value libpq would see (default "prefer").
    """
    from urllib.parse import unquote
    stripped = dsn.strip()
    if re.match(r"(?i)^[a-z][a-z0-9+.\-]*://", stripped):
        parsed = urlparse(stripped)
        query = dict(parse_qsl(parsed.query, keep_blank_values=True))
        hosts = [parsed.hostname] if parsed.hostname else []
        port_value = query.get("port", parsed.port)
        sslmode = query.get("sslmode", "prefer")
    else:
        pairs = _split_conninfo_keywords(stripped)
        host_values = [v for k, v in pairs if k == "host"]
        hostaddr_values = [v for k, v in pairs if k == "hostaddr"]
        hosts = []
        for value in (hostaddr_values or host_values):
            hosts.extend(element.strip() for element in value.split(","))
        port_values = [v for k, v in pairs if k == "port"]
        if len(port_values) > 1:
            raise ValueError("PostgreSQL connection string has duplicate 'port' keywords; "
                             "libpq lets the last one win, so the effective destination is "
                             "ambiguous")
        port_value = port_values[0] if port_values else None
        sslmodes = [v for k, v in pairs if k == "sslmode"]
        sslmode = sslmodes[-1] if sslmodes else "prefer"
    if not hosts or all(not host for host in hosts):
        raise ValueError("PostgreSQL host resolves to a non-public address: no host in connection string")
    if port_value is None or str(port_value) == "":
        ports = [5432] * len(hosts)
    else:
        raw_ports = [element.strip() for element in str(port_value).split(",")]
        if len(raw_ports) not in (1, len(hosts)):
            raise ValueError("PostgreSQL connection string has a port list whose length "
                             "does not match its host list; the effective destination is ambiguous")
        try:
            parsed_ports = [int(element) for element in raw_ports]
        except ValueError as exc:
            raise ValueError("PostgreSQL connection string has an invalid port") from exc
        if any(port < 1 or port > 65535 for port in parsed_ports):
            raise ValueError("PostgreSQL connection string has an out-of-range port")
        ports = parsed_ports if len(parsed_ports) == len(hosts) else parsed_ports * len(hosts)
    return [{"host": host, "port": port, "sslmode": str(sslmode).lower()}
            for host, port in zip(hosts, ports)]


def validate_postgres_destination(dsn: str, allowlist, resolver=None) -> list[dict]:
    """Authorize a DSN against the allowlist; return its effective destinations.

    ``allowlist`` is an iterable of mappings with ``host``, ``port``,
    ``kind`` and ``resolved_addresses`` (the active rows, as loaded by
    ``destinations.load_allowlist_entries``). Every effective (host,
    port) must match an entry exactly: same port, the entry names the
    host or one of its resolved addresses, every currently resolved
    address was among the addresses recorded at approval time, and the
    resolved kind equals the entry kind. A remote destination also
    requires sslmode=require or stronger. Raises ValueError on the
    first failure; the message names the host and port but never the
    DSN or any credential.
    """
    validate_postgres_dsn(dsn)
    _postgres_host_candidates(dsn)
    resolve = resolver or _pg_resolver
    effective = []
    for part in _pg_effective_parts(dsn):
        host, port = part["host"], part["port"]
        addresses = resolve(host)
        kind = _pg_kind_of(addresses)
        matched = None
        for entry in allowlist or []:
            entry_host = str(entry.get("host") or "")
            if int(entry.get("port") or 0) != port:
                continue
            if entry.get("kind") != kind:
                continue
            recorded = [str(a) for a in (entry.get("resolved_addresses") or [])]
            names_host = (entry_host.lower() == host.lower()
                          or entry_host in addresses
                          or host in recorded)
            if not names_host:
                continue
            if recorded and not set(addresses) <= set(recorded):
                continue
            matched = entry
            break
        if matched is None:
            detail = (f"PostgreSQL destination {host}:{port} is not in the approved "
                      "destination allowlist")
            if kind != "public":
                detail += ("; non-public destinations require an explicit "
                           "allowlist entry")
            raise ValueError(detail)
        if kind != "localhost" and part["sslmode"] not in _TLS_STRONG:
            raise ValueError(f"PostgreSQL destination {host}:{port} is remote; "
                             "TLS is required (sslmode=require or stronger)")
        effective.append({"host": host, "port": port, "addresses": addresses,
                          "kind": kind, "sslmode": part["sslmode"],
                          "destination_id": matched.get("id")})
    return effective


def _postgres_clean_env(dsn: str, loopback: bool) -> dict:
    """The validated PG* values for the psql child environment.

    Only values derived from the validated DSN are present. The caller
    (``_postgres_query``) additionally scrubs every PG* variable from
    the parent process environment around the spawn, because ``_run``
    merges the given env over the parent: without the scrub a parent
    PGHOST/PGPORT/PGSERVICE/PGSERVICEFILE/PGOPTIONS/PGSSLMODE would
    survive and could redirect the fallback connection to an
    unvalidated destination. A loopback destination with no sslmode in
    the DSN gets PGSSLMODE=prefer (the libpq default — TLS when the
    server offers it); a remote destination without sslmode=require or
    stronger never reaches here (validate_postgres_destination rejects
    it first).
    """
    env = _postgres_env(dsn)
    if "PGSSLMODE" not in env:
        env["PGSSLMODE"] = "prefer" if loopback else "require"
    return env


def discover(kind: str, config: dict, probe: bool = False, settings=None, factory=None, on_cancel=None) -> dict:
    started = time.monotonic()
    handler = {"local_directory": _local_directory, "git_repo": _git_repo, "sqlite_db": _sqlite_db,
               "postgres_db": _postgres_db, "container_env": _container_env, "app_logs": _app_logs,
               "release_artifacts": _release_artifacts, "backup_repo": _backup_repo,
               "sbom_import": _sbom_import, "cloud_import": _cloud_import,
               "vuln_intel": _vuln_intel, "mac_listeners": _mac_listeners,
               "mac_process_identity": _mac_process_identity, "mac_docker_network": _mac_docker_network,
               "mac_interfaces": _mac_interfaces,
               "mac_local_directory": _mac_local_directory,
               "mac_service_identity": _mac_service_identity}.get(kind)
    if handler is None:
        return _result("unsupported", f"Unsupported data source kind: {kind}")
    path = config.get("path") if isinstance(config, dict) else None
    if kind in _PATH_KINDS and path:
        if settings is None and factory is None:
            raise ValueError("Collection requires approved-root settings; refusing to discover without them")
        try:
            validate_filesystem_path(path, settings=settings, factory=factory)
        except ValueError as exc:
            return _result("failed", str(exc), latency_ms=(time.monotonic() - started) * 1000)
    try:
        result = handler(config, probe, settings=settings, factory=factory, on_cancel=on_cancel)
        if isinstance(result.get("inventory_payload"), dict):
            payload = redact_obj(result["inventory_payload"])
            kept = {r["id"] for r in payload.get("resources", [])[:MAX_RESOURCES]}
            payload["resources"] = payload.get("resources", [])[:MAX_RESOURCES]
            # Central relationship / principal / gap caps (limits.py):
            # the per-adapter imports truncate too, but discover() is the
            # one path every adapter routes through, so the caps hold even
            # for an adapter that forgets them. Truncation is reported as
            # a gap, never silently claimed as complete coverage.
            notes = []
            for key, limit in (("relationships", MAX_CLOUD_RELATIONSHIPS),
                               ("principals", MAX_CLOUD_PRINCIPALS),
                               ("gaps", MAX_CLOUD_GAPS)):
                items = payload.get(key)
                if isinstance(items, list) and len(items) > limit:
                    payload[key] = items[:limit]
                    notes.append(f"{key} truncated at the {limit} limit; "
                                 f"{len(items) - limit} entries omitted")
            payload["relationships"] = [rel for rel in payload.get("relationships", [])
                                        if rel.get("source") in kept and rel.get("target") in kept]
            result["inventory_payload"] = payload
            for note in notes:
                result.setdefault("gaps", []).append(
                    _gap("discover", "truncate", note))
                # The persisted inventory carries the same record: the
                # payload's own gaps are what an inventory reader sees.
                payload.setdefault("gaps", []).append(
                    {"service": "discover", "operation": "truncate",
                     "message": note, "region": None, "resource_id": None})
    except Exception as exc:
        from ..worker import Cancelled
        if isinstance(exc, Cancelled):
            raise
        return _result("failed", f"{type(exc).__name__}: {redact_text(str(exc))[:400]}",
                       latency_ms=(time.monotonic() - started) * 1000)
    result["latency_ms"] = int((time.monotonic() - started) * 1000)
    result["resources"] = result["resources"][:MAX_RESOURCES]
    result["telemetry"] = result.get("telemetry", [])[:MAX_TELEMETRY_EVENTS_PER_RUN]
    return result


def _local_directory(config, probe, settings=None, factory=None, on_cancel=None):
    root = Path(config.get("path") or "")
    if not root.is_absolute():
        return _result("failed", "Local directory path must be absolute")
    if not root.is_dir():
        return _result("failed", f"Directory not found: {root}")
    resources = [_resource("local_directory", str(root), root.name or str(root),
                           {"path": str(root), "file_count": 0})]
    files = []
    gaps = []
    limit = 50 if probe else MAX_FILES
    try:
        walked = guarded_walk(root, settings, factory, limit=limit, skip_dirs=_SKIP_DIRS,
                              on_cancel=on_cancel)
    except ValueError as exc:
        return _result("failed", str(exc))
    for path, reason in walked:
        _check_cancel(on_cancel)
        if reason:
            gaps.append(_gap("local_directory", "walk", reason, str(path)))
            continue
        files.append(path)
    files.sort()
    for path in files:
        _check_cancel(on_cancel)
        try:
            stat = path.stat()
            details = {"path": str(path), "size_bytes": stat.st_size,
                       "modified_at": stat.st_mtime, "manifest": path.name in _MANIFESTS}
            if stat.st_size <= MAX_FILE_HASH_BYTES:
                details["sha256"] = _sha256_file(path, settings, factory)
            resources.append(_resource("local_file", str(path), path.name, details,
                                       [{"target_kind": "local_directory", "target_external_id": str(root),
                                         "kind": "contains"}]))
        except (OSError, ValueError):
            continue
    resources[0]["details"]["file_count"] = len(files)
    if len(files) >= limit:
        gaps.append(_gap("local_directory", "walk", "Discovery truncated at the file limit; some files were not collected", str(root)))
    return _result("ok", f"Discovered {len(resources)} items under {root}", resources, gaps,
                   [_telemetry("log", f"Local directory scan completed: {len(files)} files", str(root),
                               {"file_count": len(files)})])


def _git_repo(config, probe, settings=None, factory=None, on_cancel=None):
    _check_cancel(on_cancel)
    root = Path(config.get("path") or "")
    if not root.is_absolute() or not root.is_dir():
        return _result("failed", "Git repository path must be an existing absolute directory")
    out, error, _ = _run(["git", "-C", str(root), "rev-parse", "--is-inside-work-tree"])
    if out is None or out.strip() != "true":
        return _result("failed", error or "Not a Git repository")
    head, _, _ = _run(["git", "-C", str(root), "rev-parse", "HEAD"])
    branch, _, _ = _run(["git", "-C", str(root), "branch", "--show-current"])
    status_out, _, _ = _run(["git", "--no-optional-locks", "-C", str(root), "status", "--porcelain=v1"])
    remote_out, _, _ = _run(["git", "-C", str(root), "remote", "-v"])
    remotes = {}
    for line in (remote_out or "").splitlines():
        parts = line.split()
        if len(parts) >= 2:
            remotes[parts[0]] = redact_text(parts[1])
    changed = [line for line in (status_out or "").splitlines() if line.strip()]
    log_out, _, _ = _run(["git", "-C", str(root), "log", "-20", "--format=%H|%an|%ad|%s", "--date=iso-strict"])
    commits = []
    for line in (log_out or "").splitlines():
        parts = line.split("|", 3)
        if len(parts) == 4:
            commits.append({"sha": parts[0], "author": parts[1], "date": parts[2], "subject": parts[3][:200]})
    resource = _resource("git_repository", str(root), root.name or str(root),
                         {"head": (head or "").strip(), "branch": (branch or "").strip(),
                          "remotes": remotes, "clean": not changed, "changed_files": len(changed),
                          "recent_commits": len(commits)})
    telemetry = [_telemetry("log", f"Commit {c['sha'][:12]} by {c['author']}: {c['subject']}", str(root),
                             {"sha": c["sha"], "author": c["author"], "date": c["date"]}) for c in commits[:5]]
    return _result("ok", f"Repository at {branch.strip() or 'detached HEAD'} with {len(commits)} recent commits",
                   [resource], [], telemetry)


def _sqlite_db(config, probe, settings=None, factory=None, on_cancel=None):
    _check_cancel(on_cancel)
    path = Path(config.get("path") or "")
    if not path.is_absolute() or not path.is_file():
        return _result("failed", "SQLite database path must be an existing absolute file")
    try:
        uri = guarded_sqlite_uri(path, settings, factory)
    except ValueError as exc:
        return _result("failed", str(exc))
    try:
        db = sqlite3.connect(uri, uri=True, timeout=5)
    except sqlite3.Error as exc:
        return _result("failed", f"SQLite connection failed: {exc}")
    try:
        integrity = db.execute("PRAGMA integrity_check").fetchone()
        tables = db.execute(
            "SELECT name, sql FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%' "
            f"ORDER BY name LIMIT {MAX_SQLITE_TABLES + 1}").fetchall()
        page_count = db.execute("PRAGMA page_count").fetchone()[0]
    except sqlite3.Error as exc:
        return _result("failed", f"SQLite inspection failed: {exc}")
    finally:
        db.close()
    resources = [_resource("sqlite_database", str(path), path.name,
                           {"path": str(path), "integrity": (integrity[0] if integrity else "unknown"),
                            "page_count": page_count,
                            "table_count": min(len(tables), MAX_SQLITE_TABLES)})]
    gaps = []
    if len(tables) > MAX_SQLITE_TABLES:
        gaps.append(_gap("sqlite_database", "truncate",
                         f"Table list truncated at the {MAX_SQLITE_TABLES} limit; "
                         f"{len(tables) - MAX_SQLITE_TABLES} tables omitted", str(path)))
        tables = tables[:MAX_SQLITE_TABLES]
    if not integrity or integrity[0] != "ok":
        gaps.append(_gap("sqlite_database", "integrity_check", f"Integrity check did not return ok: {integrity}", str(path)))
    for name, sql in tables:
        _check_cancel(on_cancel)
        row_count = None
        try:
            db = sqlite3.connect(uri, uri=True, timeout=5)
            try:
                columns = [row[1] for row in db.execute(f"PRAGMA table_info({_quote_ident(name)})")]
                row_count = db.execute(f"SELECT COUNT(*) FROM {_quote_ident(name)}").fetchone()[0]
            finally:
                db.close()
        except sqlite3.Error:
            columns = []
        resources.append(_resource("sqlite_table", f"{path}::{name}", name,
                                   {"table": name, "columns": columns[:1000], "row_count": row_count,
                                    "schema_sha256": hashlib.sha256((sql or "").encode()).hexdigest()},
                                   [{"target_kind": "sqlite_database", "target_external_id": str(path),
                                     "kind": "contains"}]))
    telemetry = [_telemetry("db_observation", f"SQLite integrity check: {integrity[0] if integrity else 'unknown'}",
                            str(path), {"integrity": integrity[0] if integrity else "unknown",
                                      "table_count": len(tables)})]
    return _result("ok", f"SQLite database with {len(tables)} tables, integrity {integrity[0] if integrity else 'unknown'}",
                   resources, gaps, telemetry)


def _quote_ident(name: str) -> str:
    return '"' + name.replace('"', '""') + '"'


def _postgres_db(config, probe, settings=None, factory=None, on_cancel=None):
    _check_cancel(on_cancel)
    dsn = config.get("dsn") or ""
    if not dsn:
        return _result("failed", "PostgreSQL connection string is required")
    # Allowlist enforcement at discovery time: when a session factory is
    # available (every service path supplies one), the DSN is authorized
    # against the stored allowlist before any connection is attempted.
    # Direct adapter calls without a factory keep the legacy r4
    # public-only check inside _postgres_query.
    allowlist = None
    if factory is not None:
        from .destinations import load_allowlist_entries
        allowlist = load_allowlist_entries(factory)
    parsed = urlparse(dsn)
    host = parsed.hostname or "localhost"
    dbname = parsed.path.lstrip("/") or "postgres"
    rows, error = _postgres_query(dsn, [
        ("SELECT 1", ()),
        ("SELECT current_database()", ()),
        ("SELECT table_schema, table_name FROM information_schema.tables WHERE table_schema NOT IN ('pg_catalog', 'information_schema') AND table_type = 'BASE TABLE' ORDER BY 1, 2 "
         f"LIMIT {MAX_POSTGRES_TABLES + 1}", ()),
        ("SELECT relname, reltuples::bigint FROM pg_class WHERE relkind = 'r' AND relnamespace NOT IN (SELECT oid FROM pg_namespace WHERE nspname IN ('pg_catalog', 'information_schema')) ORDER BY 1 "
         f"LIMIT {MAX_POSTGRES_TABLES + 1}", ()),
        ("SELECT rolname, rolcanlogin, rolsuper FROM pg_roles ORDER BY 1 "
         f"LIMIT {MAX_POSTGRES_ROLES + 1}", ()),
    ], allowlist=allowlist)
    if rows is None:
        return _result("failed", error or "PostgreSQL connection failed")
    _ping, tables, estimates, roles = rows[1], rows[2], rows[3], rows[4]
    gaps = []
    for label, fetched, limit in (("tables", tables, MAX_POSTGRES_TABLES),
                                  ("role list", roles, MAX_POSTGRES_ROLES)):
        if len(fetched) > limit:
            gaps.append(_gap("postgres_db", "truncate",
                             f"{label} truncated at the {limit} limit; "
                             f"{len(fetched) - limit} entries omitted", f"{host}/{dbname}"))
    tables, roles = tables[:MAX_POSTGRES_TABLES], roles[:MAX_POSTGRES_ROLES]
    estimates_map = {name: count for name, count in estimates[:MAX_POSTGRES_TABLES]}
    details = {"host": host, "database": (tables and _ping[0][0]) or dbname, "table_count": len(tables),
               "roles": [row[0] for row in roles]}
    resources = [_resource("postgres_database", f"{host}/{dbname}", dbname, details)]
    for schema, table in tables:
        external = f"{host}/{dbname}.{schema}.{table}"
        resources.append(_resource("postgres_table", external, f"{schema}.{table}",
                                   {"schema": schema, "table": table,
                                    "estimated_row_count": estimates_map.get(table),
                                    "row_count_estimated": True},
                                   [{"target_kind": "postgres_database",
                                     "target_external_id": f"{host}/{dbname}", "kind": "contains"}]))
    gaps.append(_gap("postgres_db", "role_grants", "Role permission grants were listed by name only and were not normalized to IAM principals", f"{host}/{dbname}"))
    telemetry = [_telemetry("db_observation", f"PostgreSQL schema discovery: {len(tables)} tables in {dbname}",
                            f"{host}/{dbname}", {"table_count": len(tables), "role_count": len(roles)})]
    return _result("ok", f"PostgreSQL database {dbname} with {len(tables)} tables", resources, gaps, telemetry)


# libpq connection parameters that have PG* environment equivalents and
# are not forbidden by validate_postgres_dsn. The psql fallback maps the
# DSN through these instead of passing the DSN itself in argv (N6): a
# full DSN on the command line exposes its password to any local user
# via /proc/<pid>/cmdline, while process environment is owner-readable
# only. Parameters with no PG* equivalent are not forwarded by the
# fallback (the psycopg path still receives the full DSN); the pinned
# unlisted parameters (sslmode, application_name, connect_timeout) are
# all covered here. hostaddr and target_session_attrs are forwarded too
# (R1): libpq lets hostaddr override host, so dropping it would make
# the fallback connect to a different server than the operator
# specified; URL-query host/hostaddr/target_session_attrs are rejected
# outright by validate_postgres_dsn before _postgres_env runs, so those
# drops are unreachable and need no handling here. load_balance_hosts
# is forwarded too (O1): it only reorders selection among already
# validated-public hosts, and the validator allows it in both keyword
# and URL-query form (it is in neither forbidden list), so the fallback
# preserves it in both forms exactly as the operator specified.
_PG_ENV_PARAMS = {"sslmode": "PGSSLMODE", "application_name": "PGAPPNAME",
                  "connect_timeout": "PGCONNECT_TIMEOUT", "hostaddr": "PGHOSTADDR",
                  "target_session_attrs": "PGTARGETSESSIONATTRS",
                  "load_balance_hosts": "PGLOADBALANCEHOSTS"}


def _postgres_env(dsn: str) -> dict:
    """Split a validated Postgres DSN into PG* environment variables.

    Only connection parameters are carried over; nothing secret reaches
    argv. Parameters absent from the DSN are omitted so libpq defaults
    apply exactly as they would for the DSN itself. Raises ValueError
    on a DSN that cannot be split.
    """
    from urllib.parse import unquote

    if "://" in dsn:
        parsed = urlparse(dsn)
        values = {"host": parsed.hostname, "port": parsed.port,
                  "dbname": parsed.path.lstrip("/") or None,
                  "user": unquote(parsed.username) if parsed.username else None,
                  "password": unquote(parsed.password) if parsed.password else None}
        extra = dict(parse_qsl(parsed.query, keep_blank_values=True))
    else:
        pairs = dict(_split_conninfo_keywords(dsn))
        values = {key: pairs.get(key) for key in ("host", "port", "dbname", "user", "password")}
        extra = pairs
    env: dict[str, str] = {}
    for key, env_name in (("host", "PGHOST"), ("port", "PGPORT"),
                          ("dbname", "PGDATABASE"), ("user", "PGUSER"),
                          ("password", "PGPASSWORD")):
        value = values.get(key)
        if value is not None and str(value) != "":
            env[env_name] = str(value)
    for key, env_name in _PG_ENV_PARAMS.items():
        value = extra.get(key)
        if value is not None and str(value) != "":
            env[env_name] = str(value)
    return env


def _postgres_query(dsn, queries, allowlist=None, resolver=None):
    """Run read-only queries against a Postgres DSN.

    ``allowlist`` (a list of active allowlist entry mappings, or None):
    when given, the DSN is authorized against it — the allowlist
    REPLACES the r4 public-only policy, DNS is re-resolved here at
    connect time, and remote destinations require TLS. When None, the
    legacy r4 public-only check (``validate_postgres_host``) applies;
    that path exists for direct adapter callers and the D9 gate tests,
    never for application traffic (service/main always pass an
    allowlist via _postgres_db). Both connect paths are hardened
    against environment bypass: the psycopg path scrubs every PG*
    variable from the process environment around connect (a parent
    PGSERVICE/PGHOST/PGOPTIONS must not redirect the connection), and
    the psql fallback runs with a freshly built environment
    (``_postgres_clean_env``) containing only validated values.
    """
    try:
        validate_postgres_dsn(dsn)
        if allowlist is not None:
            effective = validate_postgres_destination(dsn, allowlist, resolver=resolver)
            loopback = all(part["kind"] == "localhost" for part in effective)
        else:
            validate_postgres_host(dsn)
            loopback = False
    except ValueError as exc:
        return None, str(exc)
    try:
        import psycopg
    except ImportError:
        psycopg = None
    if psycopg is not None:
        # Scrub PG* environment variables around the connect: libpq
        # consults them for any parameter the DSN does not set, and a
        # PGSERVICE value would load a service file that can override
        # host/port/dbname. The DSN itself is the only authority; the
        # scrubbed values are restored in the finally block.
        import os
        saved = {name: os.environ.pop(name) for name in _PG_ENV_VARS
                 if name in os.environ}
        try:
            connection = psycopg.connect(dsn, connect_timeout=10, autocommit=True)
        except Exception as exc:
            return None, redact_text(f"PostgreSQL connection failed: {exc}")[:500]
        finally:
            os.environ.update(saved)
        try:
            with connection.cursor() as cursor:
                cursor.execute("BEGIN READ ONLY")
                out = []
                for sql, params in queries:
                    cursor.execute(sql, params)
                    out.append(cursor.fetchall())
                cursor.execute("ROLLBACK")
            return out, ""
        except Exception as exc:
            return None, redact_text(f"PostgreSQL query failed: {exc}")[:500]
        finally:
            connection.close()
    psql = shutil.which("psql")
    if psql is None:
        return None, "PostgreSQL is unsupported here: neither the psycopg driver nor the psql command is available"
    try:
        env = _postgres_clean_env(dsn, loopback)
    except ValueError as exc:
        return None, str(exc)
    # Scrub PG* variables from the parent environment around the spawn:
    # _run merges the given env over os.environ, so without this a
    # parent PGHOST/PGSERVICE/PGOPTIONS would survive and libpq would
    # honour it over the validated values. Restored afterwards.
    import os
    saved = {name: os.environ.pop(name) for name in _PG_ENV_VARS
             if name in os.environ}
    out_rows = []
    try:
        for sql, _params in queries:
            # N6: the DSN (password included) must never appear in argv —
            # /proc/<pid>/cmdline is world-readable. Credentials travel via
            # the child environment (PGPASSWORD etc.) instead, and psql
            # takes its database from PGDATABASE.
            out, error, _ = _run([psql, "-At", "-F", "\t", "-v", "ON_ERROR_STOP=1", "-c", sql],
                                 timeout=20, env=env)
            if out is None:
                return None, error
            rows = []
            for line in out.splitlines():
                rows.append(tuple(line.split("\t")))
            out_rows.append(rows)
    finally:
        os.environ.update(saved)
    if not out_rows or not out_rows[0] or out_rows[0][0][0].strip() != "1":
        return None, "PostgreSQL probe did not return the expected result"
    return out_rows, ""


def _mac_docker_network(config, probe, settings=None, factory=None, on_cancel=None):
    from .mac_docker_network import DockerNetworkError, inspect_internal_network

    if sys.platform != "darwin":
        return _result("unsupported", "Mac Docker network collection requires macOS")
    try:
        network, endpoints = inspect_internal_network(config.get("docker_network_id"), on_cancel=on_cancel)
    except DockerNetworkError as exc:
        return _result("failed", str(exc))
    network_id = network["id"]
    resources = [_resource("docker_network", network_id, network["name"],
                           {"driver": "bridge", "internal": True, "scope": "local_docker_desktop",
                            "evidence_source": "docker_network_inspect"})]
    for endpoint in endpoints:
        resources.append(_resource(
            "docker_endpoint", f"{network_id}/{endpoint['container_id']}", endpoint["name"],
            {"network_id": network_id, "container_id": endpoint["container_id"],
             "ipv4": endpoint["ipv4"], "ipv6": endpoint["ipv6"],
             "evidence_source": "docker_network_inspect"},
            [{"kind": "contains", "target_kind": "docker_network", "target_external_id": network_id}],
        ))
    return _result("ok", "Observed one internal Docker network and its recorded attachments", resources)


def _mac_local_directory(config, probe, settings=None, factory=None, on_cancel=None):
    from .mac_local_directory import DirectoryEvidenceError, parse_local_directory

    if sys.platform != "darwin":
        return _result("unsupported", "Mac local directory collection requires macOS")
    directory = ["/usr/bin/dscl", "-plist", "/Local/Default", "-readall"]
    users_text, _, _ = _run(directory + ["/Users", "RecordName", "UniqueID", "PrimaryGroupID"],
                            timeout=5, on_cancel=on_cancel, decode_errors="strict")
    groups_text, _, _ = _run(directory + ["/Groups", "RecordName", "PrimaryGroupID", "GroupMembership"],
                             timeout=5, on_cancel=on_cancel, decode_errors="strict")
    if users_text is None or groups_text is None:
        return _result("failed", "Could not read local user and group records")
    try:
        users, groups, unresolved = parse_local_directory(users_text, groups_text)
    except DirectoryEvidenceError as exc:
        return _result("failed", str(exc))
    group_ids = {group["gid"] for group in groups}
    resources = [
        _resource("local_group", f"mac-local/{group['gid']}", group["name"],
                  {"gid": group["gid"], "directory": "mac_local"})
        for group in groups
    ]
    for user in users:
        memberships = sorted(({user["primary_gid"]} | set(user["listed_group_ids"])) & group_ids)
        resources.append(_resource(
            "local_user", f"mac-local/{user['uid']}", user["name"],
            {"uid": user["uid"], "primary_gid": user["primary_gid"],
             "listed_group_ids": user["listed_group_ids"], "directory": "mac_local"},
            [{"kind": "contains", "target_kind": "local_group", "target_external_id": f"mac-local/{gid}"}
             for gid in memberships],
        ))
    gaps = [_gap("mac_local_directory", "membership", f"{unresolved} directory memberships could not be resolved")
            ] if unresolved else []
    return _result("ok", "Observed local directory accounts and direct memberships", resources, gaps)


# Global wall-clock budget for the whole launchctl N+1 loop in
# _mac_service_identity. The per-call timeout=5 bounds one `launchctl
# print` call, but MAX_SERVICES (512) labels x 5 s is ~43 min with no
# bound on the loop itself. A healthy run is a few hundred prints at
# tens of ms each (seconds), so 60 s is ~10x headroom; when it trips
# the collection fails closed. The check runs before each per-label
# call, so the worst case is the deadline plus one in-flight 5 s call.
MAC_SERVICE_IDENTITY_DEADLINE_SECONDS = 60


def _mac_service_identity(config, probe, settings=None, factory=None, on_cancel=None):
    from .mac_service_identity import ServiceIdentityError, parse_service_list, parse_service_record

    if sys.platform != "darwin":
        return _result("unsupported", "Mac service identity collection requires macOS")
    # Enumeration is one `launchctl print system` call. `launchctl list`
    # reads the caller's own domain, not the system domain, so it cannot
    # enumerate system daemons; reading the system domain needs no root
    # (man launchctl), and the domain dump carries a `services = {`
    # block, one job per line. Per-job records come from
    # `launchctl print system/<label>`, which likewise needs no sudo.
    # N+1 calls, each bounded by timeout=5; the loop itself is bounded
    # by MAC_SERVICE_IDENTITY_DEADLINE_SECONDS below, so a large or
    # stalled service set fails the collection closed instead of running
    # up to MAX_SERVICES x 5 s (~43 min) with the heartbeat renewing
    # the lease.
    output, _, _ = _run(["/bin/launchctl", "print", "system"], timeout=5, on_cancel=on_cancel)
    if output is None:
        return _result("failed", "Could not read local launchd service records")
    try:
        labels = parse_service_list(output)
    except ServiceIdentityError as exc:
        return _result("failed", str(exc))
    resources = []
    deadline = time.monotonic() + MAC_SERVICE_IDENTITY_DEADLINE_SECONDS
    for label in labels:
        if time.monotonic() >= deadline:
            return _result("failed", "Launchd service collection exceeded its global deadline "
                                     f"({MAC_SERVICE_IDENTITY_DEADLINE_SECONDS}s)")
        record_output, _, _ = _run(
            ["/bin/launchctl", "print", f"system/{label}"], timeout=5, on_cancel=on_cancel)
        if record_output is None:
            return _result("failed", f"Could not read launchd service record for {label}")
        try:
            record = parse_service_record(record_output)
        except ServiceIdentityError as exc:
            return _result("failed", str(exc))
        if record["label"] != label:
            return _result("failed", "Launchd service record does not match its label")
        # No relationships: there is no user resource in this inventory
        # to point at; the account is recorded as username/group
        # properties on the service itself.
        resources.append(_resource("service", f"mac-collector/{label}", label,
                                   {**record, "scope": "local_configuration",
                                    "evidence_source": "system_launchctl"}))
    return _result("ok", "Observed launchd service records in the system domain", resources)


def _mac_interfaces(config, probe, settings=None, factory=None, on_cancel=None):
    from .mac_interfaces import InterfaceEvidenceError, parse_interfaces

    if sys.platform != "darwin":
        return _result("unsupported", "Mac network interfaces require macOS")
    output, _, _ = _run(["/sbin/ifconfig", "-a"], timeout=5, on_cancel=on_cancel)
    if output is None:
        return _result("failed", "Could not read local network interface metadata")
    try:
        records = parse_interfaces(output)
    except InterfaceEvidenceError as exc:
        return _result("failed", str(exc))
    resources = [_resource("network_interface", f"mac-collector/{record['name']}",
                           record["name"], {**record, "scope": "local_configuration",
                                            "evidence_source": "system_ifconfig"})
                 for record in records]
    return _result("ok", "Observed local network interface configuration", resources)


def _mac_process_identity(config, probe, settings=None, factory=None, on_cancel=None):
    if sys.platform != "darwin":
        return _result("unsupported", "Mac process identity collection requires macOS")
    _check_cancel(on_cancel)
    resource = _resource("local_process_identity", "mac-collector/credentials", "Mac collector identity", {
        "real_uid": os.getuid(),
        "effective_uid": os.geteuid(),
        "real_gid": os.getgid(),
        "effective_gid": os.getegid(),
        "scope": "collection_process",
        "evidence_source": "posix_process_credentials",
    })
    return _result("ok", "Observed real and effective collector user and group IDs", [resource])


def _mac_listeners(config, probe, settings=None, factory=None, on_cancel=None):
    from .mac_listeners import ListenerCollectionError, collect_mac_listeners

    if sys.platform != "darwin":
        return _result("unsupported", "Mac application listeners require macOS")
    try:
        observation = collect_mac_listeners([os.getpid()], on_cancel=on_cancel)
    except ListenerCollectionError as exc:
        return _result("failed", str(exc))
    if not observation["listeners"]:
        return _result("failed", "Could not establish listener evidence for the collection process")
    resources = []
    for listener in observation["listeners"]:
        address = listener["address"]
        port = listener["port"]
        endpoint = f"[{address}]:{port}" if ":" in address else f"{address}:{port}"
        resources.append(_resource(
            "service", f"mac-collector/tcp/{endpoint}", f"TCP listener {endpoint}",
            {"address": address, "port": port, "protocol": "tcp",
             "binding": listener["binding"], "scope": "collection_process",
             "evidence_source": observation["source"]},
        ))
    return _result("ok", "Observed TCP listeners in the collection process", resources)


def _container_env(config, probe, settings=None, factory=None, on_cancel=None):
    _check_cancel(on_cancel)
    docker = shutil.which("docker")
    if docker is None:
        return _result("unsupported", "Container discovery is unsupported here: the docker command is not available")
    out, error, _ = _run([docker, "ps", "--format", "{{json .}}"], timeout=20)
    if out is None:
        return _result("failed", error or "Docker daemon did not respond")
    resources, gaps = [], []
    for line in out.splitlines():
        try:
            item = json.loads(line)
        except json.JSONDecodeError:
            continue
        resources.append(_resource("container", item.get("ID", ""), item.get("Names", item.get("ID", "")),
                                   {"image": item.get("Image"), "status": item.get("Status"),
                                    "ports": item.get("Ports"), "command": item.get("Command")}))
    images_out, images_error, _ = _run([docker, "images", "--format", "{{json .}}"], timeout=20)
    if images_out is None:
        gaps.append(_gap("container_env", "images", images_error or "Docker images could not be listed"))
    else:
        for line in images_out.splitlines():
            try:
                item = json.loads(line)
            except json.JSONDecodeError:
                continue
            digest = item.get("Digest") or item.get("ID")
            resources.append(_resource("container_image", digest or item.get("Repository", ""),
                                       f"{item.get('Repository')}:{item.get('Tag')}",
                                       {"repository": item.get("Repository"), "tag": item.get("Tag"),
                                        "size": item.get("Size"), "digest": digest}))
    return _result("ok", f"Container environment: {len(resources)} containers and images", resources, gaps,
                   [_telemetry("health", f"Docker discovery: {len(resources)} containers and images", None,
                               {"container_count": len(resources)})])


_LOG_LEVEL = re.compile(r"\b(ERROR|WARN(?:ING)?|INFO|DEBUG|CRITICAL)\b")
_AUTH_WORDS = re.compile(r"(?i)\b(login|logout|auth(?:entication|orization)?|session|token|password|sign.?in)\b")


def _app_logs(config, probe, settings=None, factory=None, on_cancel=None):
    root = Path(config.get("path") or "")
    if not root.is_absolute() or not (root.is_file() or root.is_dir()):
        return _result("failed", "Application log path must be an existing absolute file or directory")
    try:
        if root.is_file():
            files = [validate_filesystem_path(str(root), settings=settings, factory=factory)]
        else:
            files = [p for p in guarded_iterdir(root, settings, factory)
                     if p.suffix in (".log", ".jsonl", ".txt")]
    except ValueError as exc:
        return _result("failed", str(exc))
    if not files:
        return _result("ok", "No log files found under the given path", [], [_gap("app_logs", "discovery", "No .log, .jsonl or .txt files were found", str(root))])
    resources, telemetry, gaps = [], [], []
    root_resolved = root.resolve()
    for path in files[:5]:
        _check_cancel(on_cancel)
        reason = walk_skip_reason(root_resolved, path)
        if reason:
            gaps.append(_gap("app_logs", "read", reason, str(path)))
            continue
        try:
            lines = guarded_read_lines(path, max_lines=MAX_LOG_LINES, settings=settings, factory=factory)
            stat = path.stat()
        except (OSError, ValueError) as exc:
            gaps.append(_gap("app_logs", "read", f"Could not read log file: {exc}", str(path)))
            continue
        levels = {"ERROR": 0, "WARN": 0, "INFO": 0, "DEBUG": 0, "CRITICAL": 0}
        auth_events = 0
        # F4: one stateful PEM redactor per file. A PEM block split across
        # log lines must be redacted as a unit: a BEGIN header redacts
        # only itself under stateless per-line redaction, leaving body
        # and END lines verbatim in telemetry. The redactor carries the
        # inside-a-block state across lines; it is called once per line
        # (even lines that produce no telemetry) so the state always
        # tracks the file, and the one safe line feeds both the message
        # and the details copy.
        redactor = PemLineRedactor()
        for line in lines:
            safe_line = redactor.redact(line)
            match = _LOG_LEVEL.search(line)
            if match:
                level = match.group(1)
                levels["CRITICAL" if level == "CRITICAL" else "WARN" if level.startswith("WARN") else level] += 1
            if _AUTH_WORDS.search(line):
                auth_events += 1
                if len(telemetry) < 50:
                    telemetry.append(_telemetry("auth", safe_line[:400], str(path),
                                                {"line": safe_line[:200]}))
            elif match and match.group(1) in ("ERROR", "CRITICAL") and len(telemetry) < 50:
                telemetry.append(_telemetry("log", safe_line[:400], str(path), {"level": match.group(1)}))
        resources.append(_resource("log_file", str(path), path.name,
                                   {"path": str(path), "size_bytes": stat.st_size, "line_count": len(lines),
                                    "levels": levels, "auth_event_count": auth_events,
                                    "sha256": _sha256_file(path, settings, factory) if stat.st_size <= MAX_FILE_HASH_BYTES else None}))
    telemetry.insert(0, _telemetry("log", f"Log scan completed: {len(resources)} files", str(root),
                                {"file_count": len(resources)}))
    return _result("ok", f"Scanned {len(resources)} log files", resources, gaps, telemetry)


def _release_artifacts(config, probe, settings=None, factory=None, on_cancel=None):
    root = Path(config.get("path") or "")
    if not root.is_absolute() or not root.is_dir():
        return _result("failed", "Release artifact path must be an existing absolute directory")
    root_resolved = root.resolve()
    resources, gaps = [], []
    try:
        listed = guarded_iterdir(root, settings, factory)
    except ValueError as exc:
        return _result("failed", str(exc))
    for path in listed[:MAX_FILES]:
        _check_cancel(on_cancel)
        reason = walk_skip_reason(root_resolved, path)
        if reason:
            gaps.append(_gap("release_artifacts", "discovery", reason, str(path)))
            continue
        stat = path.stat()
        details = {"path": str(path), "size_bytes": stat.st_size, "modified_at": stat.st_mtime,
                   "extension": path.suffix}
        if stat.st_size <= MAX_ARTIFACT_HASH_BYTES:
            details["sha256"] = _sha256_file(path, settings, factory)
        resources.append(_resource("release_artifact", str(path), path.name, details))
    return _result("ok", f"Found {len(resources)} release artifacts", resources, gaps,
                   [_telemetry("log", f"Release artifact scan: {len(resources)} files", str(root),
                               {"artifact_count": len(resources)})])


def _backup_repo(config, probe, settings=None, factory=None, on_cancel=None):
    root = Path(config.get("path") or "")
    if not root.is_absolute() or not root.is_dir():
        return _result("failed", "Backup repository path must be an existing absolute directory")
    root_resolved = root.resolve()
    resources, gaps = [], []
    try:
        listed = guarded_iterdir(root, settings, factory)
    except ValueError as exc:
        return _result("failed", str(exc))
    for path in listed[:MAX_FILES]:
        _check_cancel(on_cancel)
        reason = walk_skip_reason(root_resolved, path)
        if reason:
            gaps.append(_gap("backup_repo", "verify", reason, str(path)))
            continue
        stat = path.stat()
        details = {"path": str(path), "size_bytes": stat.st_size, "modified_at": stat.st_mtime}
        verified, method = False, "none"
        try:
            header = guarded_read_bytes(path, limit=16, settings=settings, factory=factory)
            if header.startswith(b"SQLite format 3"):
                db = sqlite3.connect(guarded_sqlite_uri(path, settings, factory), uri=True, timeout=5)
                try:
                    result = db.execute("PRAGMA integrity_check").fetchone()
                    verified = bool(result and result[0] == "ok")
                    method = "sqlite integrity_check"
                finally:
                    db.close()
            elif header.startswith(b"PGDMP") or b"PostgreSQL database dump" in header:
                verified, method = True, "pg_dump header"
            else:
                head = guarded_read_bytes(path, limit=4096, settings=settings, factory=factory)
                verified = b"PostgreSQL database dump" in head
                method = "pg_dump header" if verified else "none"
        except (OSError, sqlite3.Error, ValueError) as exc:
            gaps.append(_gap("backup_repo", "verify", f"Backup could not be verified: {exc}", str(path)))
        details["verified"] = verified
        details["verification_method"] = method
        if stat.st_size <= MAX_ARTIFACT_HASH_BYTES:
            details["sha256"] = _sha256_file(path, settings, factory)
        resources.append(_resource("backup_file", str(path), path.name, details))
    return _result("ok", f"Found {len(resources)} backup files", resources, gaps,
                   [_telemetry("integrity", f"Backup verification: {sum(1 for r in resources if r['details'].get('verified'))} of {len(resources)} verified",
                               str(root), {"verified": sum(1 for r in resources if r["details"].get("verified")),
                                         "total": len(resources)})])


def _sbom_import(config, probe, settings=None, factory=None, on_cancel=None):
    _check_cancel(on_cancel)
    path = Path(config.get("path") or "")
    if not path.is_absolute() or not path.is_file():
        return _result("failed", "SBOM path must be an existing absolute file")
    try:
        document = safe_json_loads(guarded_read_text(path, limit=MAX_JSON_IMPORT_BYTES,
                                                     settings=settings, factory=factory),
                                   what="SBOM file")
    except ValueError as exc:
        return _result("failed", f"SBOM file could not be parsed: {exc}")
    except OSError as exc:
        return _result("failed", f"SBOM file could not be parsed: {exc}")
    from .sbom import parse_sbom_document_detailed
    components, error, notes = parse_sbom_document_detailed(document)
    if error:
        return _result("failed", error)
    resources = [_resource("sbom_component", c.get("purl") or f"{c['name']}@{c['version']}", c["name"],
                           {"version": c["version"], "ecosystem": c["ecosystem"], "purl": c.get("purl"),
                            "digest": c.get("digest")}) for c in components]
    gaps = [_gap("sbom_import", "truncate", note, str(path)) for note in notes]
    detail = f"Imported SBOM with {len(components)} components"
    if notes:
        detail += f" ({'; '.join(notes)})"
    return _result("ok", detail, resources, gaps,
                   [_telemetry("log", f"SBOM import: {len(components)} components from {path.name}", str(path),
                               {"component_count": len(components)})])


def _cloud_import(config, probe, settings=None, factory=None, on_cancel=None):
    _check_cancel(on_cancel)
    path = Path(config.get("path") or "")
    if not path.is_absolute() or not path.is_file():
        return _result("failed", "Cloud inventory path must be an existing absolute file")
    try:
        document = safe_json_loads(guarded_read_text(path, limit=MAX_JSON_IMPORT_BYTES,
                                                     settings=settings, factory=factory),
                                   what="Inventory file")
    except ValueError as exc:
        return _result("failed", f"Inventory file could not be parsed: {exc}")
    except OSError as exc:
        return _result("failed", f"Inventory file could not be parsed: {exc}")
    # Central document limits (limits.py): shape violations reject the
    # import outright; count overflows truncate with notes, before
    # pydantic ever sees the unbounded lists.
    try:
        document, limit_notes = validate_cloud_document(document)
    except DocumentLimitError as exc:
        return _result("failed", str(exc))
    from backend.app.schemas import InventoryPayload
    try:
        payload = InventoryPayload.model_validate(document).model_dump(mode="json")
    except Exception as exc:
        return _result("failed", f"Inventory payload did not validate: {redact_text(str(exc))[:400]}")
    payload = redact_obj(payload)
    kept = {r["id"] for r in payload["resources"][:MAX_RESOURCES]}
    payload["resources"] = payload["resources"][:MAX_RESOURCES]
    payload["relationships"] = [rel for rel in payload.get("relationships", [])
                                if rel.get("source") in kept and rel.get("target") in kept]
    resources = [_resource(r["type"], r["id"], r["name"], {"account_id": r["account_id"], "region": r["region"],
                                                           "properties": r.get("properties", {}),
                                                           "tags": r.get("tags", {})})
                 for r in payload["resources"]]
    # D2: relationship wiring used to scan the whole resource list for
    # every relationship (quadratic fan-out: 5,000 resources x 20,000
    # relationships). Index once, then wire in linear time.
    by_id = {resource["external_id"]: resource for resource in resources}
    for rel in payload.get("relationships", []):
        source = by_id.get(rel["source"])
        target = by_id.get(rel["target"])
        if source is not None and target is not None:
            source["relationships"].append({"target_kind": target["kind"],
                                           "target_external_id": target["external_id"],
                                           "kind": rel["kind"]})
    gaps = [_gap(g["service"], g["operation"], g["message"], g.get("resource_id")) for g in payload.get("gaps", [])]
    gaps.extend(_gap("cloud_import", "truncate", note, str(path)) for note in limit_notes)
    # The persisted inventory carries the same record: payload gaps are
    # what an inventory reader sees, result gaps are what the run sees.
    payload.setdefault("gaps", []).extend(
        {"service": "cloud_import", "operation": "truncate", "message": note,
         "region": None, "resource_id": None} for note in limit_notes)
    result = _result("ok", f"Imported cloud inventory with {len(resources)} resources", resources, gaps,
                     [_telemetry("log", f"Cloud inventory import: {len(resources)} resources", str(path),
                                 {"resource_count": len(resources)})])
    result["inventory_payload"] = payload
    return result


def _vuln_intel(config, probe, settings=None, factory=None, on_cancel=None):
    _check_cancel(on_cancel)
    from .sbom import osv_probe
    reachable, detail = osv_probe()
    if reachable:
        return _result("ok", detail, [], [_gap("vuln_intel", "coverage",
                                               "Advisory coverage depends on SBOM scans; refresh advisories by running a scan")])
    return _result("failed", detail, [], [_gap("vuln_intel", "advisory_source", detail)])
