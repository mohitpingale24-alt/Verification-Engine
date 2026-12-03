"""Approved filesystem roots for data collection.

A collection path is allowed only when it resolves inside an approved root
(the repository root, the application data directory, or an owner-added
collection root) and is not itself a denied location. Credential directories,
credential filenames and the home .config directory are denied wherever they
appear. System prefixes (/etc, /private, /System, /proc, /sys, /dev) are
denied for paths outside the approved roots; the approved-root check runs
first so a data directory that the OS itself places under /private (macOS
temporary directories resolve there) still works as an approved root.

This module is the SINGLE filesystem enforcement point for data collection:
every adapter and SBOM read goes through the guarded_* helpers below, which
re-resolve the path at access time (symlinks resolved, escapes denied) and
enforce the resource budgets. No adapter opens, lists or reads a filesystem
path except through these helpers.
"""
from __future__ import annotations

import hashlib
from pathlib import Path

from sqlalchemy import select

# --- Centralized resource budgets (Layer 4). One place so a new adapter
# cannot silently skip a cap. ---
# NOTE (D2): the document-shape caps (component / relationship counts,
# nesting depth, field lengths, subprocess output) live in limits.py,
# which imports the byte budgets below. limits.py is the single import
# point for new code; these names stay here for backwards compatibility.
MAX_RESOURCES = 5000
MAX_FILES = 500
MAX_LOG_LINES = 2000
MAX_WALK_ENTRIES = 10000
MAX_JSON_IMPORT_BYTES = 10 * 1024 * 1024
MAX_SBOM_FILE_BYTES = 10 * 1024 * 1024
MAX_MANIFEST_BYTES = 1_000_000
MAX_FILE_HASH_BYTES = 8 * 1024 * 1024
MAX_ARTIFACT_HASH_BYTES = 64 * 1024 * 1024
MAX_SCAN_OUTPUT_BYTES = 10 * 1024 * 1024
MAX_ADVISORY_CACHE_ROWS = 5000
MAX_LOG_FILE_BYTES = 8 * 1024 * 1024
MAX_ITERDIR_ENTRIES = 5000

_DENIED_PREFIXES = ("/etc", "/private", "/System", "/proc", "/sys", "/dev")
_DENIED_COMPONENTS = {".ssh", ".aws", ".gnupg", ".kube", ".docker"}
_CREDENTIAL_NAMES = ("session.key", ".netrc")
_CREDENTIAL_PREFIXES = (".env", "credentials", "id_rsa", "id_ed25519")
_CREDENTIAL_SUFFIXES = (".pem", ".key", ".p12", ".pfx")


def repo_root() -> Path:
    return Path(__file__).resolve().parents[3]


def is_credential_filename(name: str) -> bool:
    lowered = name.lower()
    if lowered in _CREDENTIAL_NAMES:
        return True
    if any(lowered.startswith(prefix) for prefix in _CREDENTIAL_PREFIXES):
        return True
    return any(lowered.endswith(suffix) for suffix in _CREDENTIAL_SUFFIXES)


def _home_config() -> Path:
    return Path.home() / ".config"


def sensitive_reason(resolved: Path) -> str | None:
    """Why a resolved path is a denied sensitive location, ignoring prefixes."""
    for part in resolved.parts:
        if part in _DENIED_COMPONENTS:
            return f"Path passes through denied directory {part}"
        if is_credential_filename(part):
            return f"Path includes credential file {part}"
    home_config = _home_config()
    if resolved == home_config or resolved.is_relative_to(home_config):
        return "Path is inside the home .config directory"
    return None


def denied_reason(resolved: Path) -> str | None:
    """Why a resolved path is denied, including the system prefixes."""
    for prefix in _DENIED_PREFIXES:
        if resolved == Path(prefix) or resolved.is_relative_to(prefix):
            return f"Path is inside denied system location {prefix}"
    return sensitive_reason(resolved)


def default_roots(settings=None) -> list[dict]:
    roots = [{"path": str(repo_root()), "label": "Repository"}]
    if settings is not None:
        data_dir = str(Path(settings.data_dir).resolve())
        if not any(item["path"] == data_dir for item in roots):
            roots.append({"path": data_dir, "label": "Application data"})
    return roots


def approved_root_paths(factory=None, settings=None) -> list[Path]:
    paths = [Path(item["path"]) for item in default_roots(settings)]
    if factory is not None:
        from ..database import CollectionRoot
        with factory() as db:
            for row in db.scalars(select(CollectionRoot)).all():
                paths.append(Path(row.path))
    return paths


def _resolve(path_str: str) -> Path:
    try:
        return Path(path_str).resolve()
    except OSError as exc:
        raise ValueError(f"Path could not be resolved: {exc}") from exc


def validate_filesystem_path(path_str: str, settings=None, factory=None) -> Path:
    """Return the resolved path or raise ValueError with a clear reason."""
    if not path_str or not Path(path_str).is_absolute():
        raise ValueError("Path must be absolute")
    resolved = _resolve(path_str)
    reason = sensitive_reason(resolved)
    if reason:
        raise ValueError(reason)
    roots = approved_root_paths(factory, settings)
    if any(resolved == root or resolved.is_relative_to(root) for root in roots):
        return resolved
    for prefix in _DENIED_PREFIXES:
        if resolved == Path(prefix) or resolved.is_relative_to(prefix):
            raise ValueError(f"Path is inside denied system location {prefix}")
    raise ValueError("Path is outside the approved collection roots")


def validate_collection_root(path_str: str, settings=None, factory=None) -> Path:
    """Validate a path proposed as a new approved root. Unlike source paths,
    a root must exist, be a directory, and pass the full denied check: a root
    under a denied prefix can never be approved."""
    if not path_str or not Path(path_str).is_absolute():
        raise ValueError("Path must be absolute")
    resolved = _resolve(path_str)
    reason = denied_reason(resolved)
    if reason:
        raise ValueError(reason)
    if not resolved.is_dir():
        raise ValueError("Collection root must be an existing directory")
    return resolved


# --- Guarded filesystem access (Layer 2). Every read re-resolves the path
# at access time and re-checks the approved roots, so a symlink swapped in
# after the initial validation cannot escape the root. Both settings and
# factory absent fails closed: the layer cannot prove the root is approved.
def _require_context(settings, factory):
    if settings is None and factory is None:
        raise ValueError("Collection requires approved-root settings; refusing to access without them")


def walk_skip_reason(root_resolved: Path, path: Path) -> str | None:
    """Why a walked file must never be read: a credential filename, or a
    symlink whose target escapes the collection root."""
    try:
        resolved = path.resolve()
    except OSError:
        return None
    if is_credential_filename(resolved.name):
        return "credential file skipped"
    if resolved != root_resolved and not resolved.is_relative_to(root_resolved):
        return "File resolves outside the collection root (symlink escape); skipped"
    return None


def guarded_read_bytes(path, *, limit: int, settings=None, factory=None) -> bytes:
    """Read a file only after the layer re-validates its resolved path and
    size; raises ValueError when the path is denied or over the byte cap."""
    _require_context(settings, factory)
    resolved = validate_filesystem_path(str(path), settings=settings, factory=factory)
    try:
        size = resolved.stat().st_size
    except OSError as exc:
        raise ValueError(f"File could not be read: {exc}") from exc
    if size > limit:
        raise ValueError(f"File is {size} bytes, over the {limit} byte limit")
    return resolved.read_bytes()


def guarded_read_text(path, *, limit: int, settings=None, factory=None) -> str:
    return guarded_read_bytes(path, limit=limit, settings=settings, factory=factory).decode(
        "utf-8", errors="replace")


def guarded_read_lines(path, *, max_lines: int, settings=None, factory=None) -> list[str]:
    """Read at most max_lines lines of a file through the layer."""
    _require_context(settings, factory)
    resolved = validate_filesystem_path(str(path), settings=settings, factory=factory)
    try:
        size = resolved.stat().st_size
    except OSError as exc:
        raise ValueError(f"File could not be read: {exc}") from exc
    if size > MAX_LOG_FILE_BYTES:
        raise ValueError(f"Log file is {size} bytes, over the {MAX_LOG_FILE_BYTES} byte limit")
    lines = []
    with resolved.open("r", encoding="utf-8", errors="replace") as handle:
        for line in handle:
            lines.append(line.rstrip("\n"))
            if len(lines) >= max_lines:
                break
    return lines


def guarded_iterdir(root, settings=None, factory=None, *, limit: int = MAX_ITERDIR_ENTRIES) -> list[Path]:
    """List the direct file children of a layer-validated directory.

    Capped at ``limit`` entries (default 5,000): the old implementation
    materialised and sorted every entry, so a directory with hundreds of
    thousands of files was an unbounded memory read before any caller
    sliced it. Only the first ``limit`` entries (directory order) are
    collected, then sorted; callers that need fewer slice further
    (release_artifacts / backup_repo take 500, app_logs takes 5).
    """
    _require_context(settings, factory)
    resolved = validate_filesystem_path(str(root), settings=settings, factory=factory)
    if not resolved.is_dir():
        raise ValueError("Path must be an existing directory")
    found = []
    for path in resolved.iterdir():
        if len(found) >= limit:
            break
        if path.is_file():
            found.append(path)
    return sorted(found)


def guarded_walk(root, settings=None, factory=None, *, limit: int = MAX_FILES,
                 max_entries: int = MAX_WALK_ENTRIES, skip_dirs=frozenset(), on_cancel=None) -> list:
    """Walk a layer-validated directory, yielding (path, skip_reason) for each
    file. Dot-directories and skip_dirs are pruned; credential files and
    symlink escapes are reported, never read. on_cancel is polled per entry
    and raises Cancelled promptly."""
    _require_context(settings, factory)
    resolved_root = validate_filesystem_path(str(root), settings=settings, factory=factory)
    if not resolved_root.is_dir():
        raise ValueError("Path must be an existing directory")
    root_resolved = resolved_root.resolve()
    found = []
    visited = 0
    for path in root_resolved.rglob("*"):
        if on_cancel is not None and on_cancel():
            from ..worker import Cancelled
            raise Cancelled()
        visited += 1
        if visited > max_entries or len(found) >= limit:
            break
        try:
            rel = path.relative_to(root_resolved)
        except ValueError:
            continue
        if any(part in skip_dirs or part.startswith(".") for part in rel.parts[:-1]):
            continue
        if path.is_dir():
            continue
        found.append((path, walk_skip_reason(root_resolved, path)))
    return found


def guarded_sha256(path, *, limit: int, settings=None, factory=None) -> str:
    """Hash a file through the layer; files over the cap are not hashed."""
    _require_context(settings, factory)
    resolved = validate_filesystem_path(str(path), settings=settings, factory=factory)
    try:
        size = resolved.stat().st_size
    except OSError as exc:
        raise ValueError(f"File could not be read: {exc}") from exc
    if size > limit:
        raise ValueError(f"File is {size} bytes, over the {limit} byte limit")
    digest = hashlib.sha256()
    with resolved.open("rb") as handle:
        for chunk in iter(lambda: handle.read(65536), b""):
            digest.update(chunk)
    return digest.hexdigest()


def guarded_sqlite_uri(path, settings=None, factory=None) -> str:
    """Read-only SQLite URI for a layer-validated database file."""
    _require_context(settings, factory)
    resolved = validate_filesystem_path(str(path), settings=settings, factory=factory)
    if not resolved.is_file():
        raise ValueError("SQLite database path must be an existing absolute file")
    return resolved.as_uri() + "?mode=ro"
