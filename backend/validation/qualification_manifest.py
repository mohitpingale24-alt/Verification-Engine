"""Per-result manifests (P4 design section A.2, extended for the R2
extended pin).

A manifest binds one record to the engine fingerprint it was
computed from and to the sha256 of every file it depends on. The
checker recomputes both and reports ``current`` only when
everything matches; any change is ``stale``, a missing file is
``missing``. A manifest never certifies its own record — it only
says whether the record still describes the files on disk.

Derived from the P5-candidate manifest (``base/manifest.py``: the
candidate file is unlanded VM work, not a Mac file — whether it has
landed is unverified, so this file is delivered whole, not as a
patch). Changes vs the candidate: the app pin (``app_fingerprint``,
the candidate's P5 pin) is kept as an optional field for
compatibility, and an ``extended_fingerprint`` field is added for
the R2 extended pin (§A.1 non-engine files), verified the same way.
The app pin is now integrated into ``refinement_scope`` as a
PROPOSED pin (``APP_SEMANTICS`` + ``APP_PROPOSED_FINGERPRINT``),
so ``check_manifest`` verifies it too when the backend dir holds
``app/policy_synthesis.py``: ``current`` when the entry's recorded
app pin matches the computed one, ``stale`` when it differs or the
module cannot be read, ``not_recorded`` when the entry records no
app pin, ``unchecked`` when no backend dir is supplied.
"""

import hashlib
import json
from pathlib import Path


def hash_file(path: Path) -> str:
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def manifest_entry(record: str, engine_commit, engine_fingerprint: str,
                   dependencies: dict, app_fingerprint: str | None = None,
                   extended_fingerprint: str | None = None,
                   note: str | None = None) -> dict:
    """One manifest entry. ``dependencies`` maps a path (relative to
    the manifest's base dir) to its sha256. ``engine_commit`` may be
    None where no commit hash exists (dev-v4 is not a git checkout);
    the fingerprint, not the commit, is what the checker verifies."""
    entry = {
        "record": record,
        "engine_commit": engine_commit,
        "engine_fingerprint": engine_fingerprint,
        "app_fingerprint": app_fingerprint,
        "extended_fingerprint": extended_fingerprint,
        "dependencies": dict(dependencies),
        "state": "current",
    }
    if note is not None:
        entry["note"] = note
    return entry


def check_manifest(entry: dict, base_dir: Path, engine_dir: Path | None = None,
                   backend_dir: Path | None = None) -> dict:
    """Recompute every dependency hash and, where the dirs are
    supplied, the engine and extended fingerprints. ``state`` is
    ``current`` only when every checked item matches; a missing file,
    a changed hash, or a moved fingerprint makes the record ``stale``
    (``missing`` when a dependency file is absent).

    ``backend_dir`` is the backend dir the extended pin is computed
    over (``app/`` + ``validation/``); the engine pin is checked from
    ``engine_dir``. When the entry carries an ``app_fingerprint``
    (the P5 app pin, proposed), it is verified against
    ``app_refinement_fingerprint(backend_dir)`` the same way: a
    backend dir without ``app/policy_synthesis.py`` cannot recompute
    it, so a recorded app pin is ``stale`` there and an unrecorded
    one is ``not_recorded``. ``not_recorded`` never makes the record
    stale on its own — the record simply claims no app pin.
    """
    from .refinement_scope import (
        app_refinement_fingerprint,
        extended_refinement_fingerprint,
        refinement_fingerprint,
    )

    base_dir = Path(base_dir).resolve()
    per_dependency: dict[str, str] = {}
    for relpath, expected in (entry.get("dependencies") or {}).items():
        path = (base_dir / relpath).resolve()
        if not path.is_relative_to(base_dir) or not path.is_file():
            per_dependency[relpath] = "missing"
        elif hash_file(path) != expected:
            per_dependency[relpath] = "stale"
        else:
            per_dependency[relpath] = "current"
    engine_state = "unchecked"
    if engine_dir is not None:
        try:
            actual = refinement_fingerprint(Path(engine_dir))
        except (OSError, SyntaxError, ValueError, UnicodeError):
            actual = None
        engine_state = "current" if actual == entry.get("engine_fingerprint") else "stale"
    extended_state = "unchecked"
    if backend_dir is not None:
        try:
            actual = extended_refinement_fingerprint(Path(backend_dir))
        except (OSError, SyntaxError, ValueError, UnicodeError):
            actual = None
        extended_state = "current" if actual == entry.get("extended_fingerprint") else "stale"
    app_state = "unchecked"
    if backend_dir is not None:
        if entry.get("app_fingerprint") is None:
            app_state = "not_recorded"
        else:
            try:
                actual = app_refinement_fingerprint(Path(backend_dir))
            except (OSError, SyntaxError, ValueError, UnicodeError):
                actual = None
            app_state = "current" if actual == entry.get("app_fingerprint") else "stale"
    if "missing" in per_dependency.values():
        state = "missing"
    elif ("stale" in per_dependency.values() or engine_state == "stale"
          or extended_state == "stale" or app_state == "stale"):
        state = "stale"
    else:
        state = "current"
    return {
        "record": entry.get("record"),
        "state": state,
        "dependencies": per_dependency,
        "engine_fingerprint": engine_state,
        "extended_fingerprint": extended_state,
        "app_fingerprint": app_state,
    }


def write_manifest(path: Path, entry: dict) -> None:
    Path(path).write_text(json.dumps(entry, indent=2, sort_keys=True) + "\n", encoding="utf-8")


def read_manifest(path: Path) -> dict:
    return json.loads(Path(path).read_text(encoding="utf-8"))
