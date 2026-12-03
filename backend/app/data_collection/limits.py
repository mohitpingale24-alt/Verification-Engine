"""Central ingestion resource limits (D2).

Every adapter routes through here (via ``adapters.discover``,
``sbom.parse_sbom_document`` and ``service.run_collection``) so no adapter
enforces a budget on its own. Byte limits for files already live in
``boundaries.py`` and are re-exported here; this module adds the
*document-shape* limits that only make sense once a document is parsed:
component / dependency / relationship counts, nesting depth, node counts
and individual field lengths.

Policy on exceeding a limit — two cases, deliberately different:

* **Count caps** (components, resources, relationships, principals,
  gaps): the document is *truncated* to the cap and the truncation is
  reported, never silently claimed as complete coverage. The truncation
  is surfaced as a gap on the discovery result (``adapters``) and as a
  note from the ``*_detailed`` parse helpers. Count caps are truncations
  because the gate tests pin them that way (a 600-component SBOM parses
  to 500 components with no error; a 6,000-resource cloud import
  succeeds with 5,000 resources).
* **Shape violations** (nesting depth, total node count, a single field
  over the field-length budget): the document is *rejected* outright
  (``DocumentLimitError``). A deeply nested or node-heavy document cannot
  be truncated into an honest partial result, so it fails instead of
  being half-ingested. Field *values* inside an otherwise valid
  component are truncated to ``MAX_FIELD_CHARS`` (a name is not the
  document), which is the only per-field truncation.
"""
from __future__ import annotations

import json

from .boundaries import (MAX_ADVISORY_CACHE_ROWS, MAX_FILE_HASH_BYTES,
                         MAX_ITERDIR_ENTRIES, MAX_JSON_IMPORT_BYTES,
                         MAX_LOG_FILE_BYTES, MAX_LOG_LINES, MAX_MANIFEST_BYTES,
                         MAX_RESOURCES, MAX_SBOM_FILE_BYTES,
                         MAX_SCAN_OUTPUT_BYTES, MAX_WALK_ENTRIES)

__all__ = [
    "DocumentLimitError", "MAX_ADVISORY_CACHE_ROWS", "MAX_FILE_HASH_BYTES",
    "MAX_JSON_IMPORT_BYTES", "MAX_LOG_FILE_BYTES", "MAX_LOG_LINES",
    "MAX_MANIFEST_BYTES", "MAX_RESOURCES", "MAX_SBOM_FILE_BYTES",
    "MAX_SCAN_OUTPUT_BYTES", "MAX_WALK_ENTRIES",
    "MAX_SBOM_COMPONENTS", "MAX_SBOM_DEPENDENCIES", "MAX_DOCUMENT_DEPTH",
    "MAX_DOCUMENT_NODES", "MAX_FIELD_CHARS", "MAX_DOCUMENT_STRING_CHARS",
    "MAX_CLOUD_RELATIONSHIPS", "MAX_CLOUD_PRINCIPALS", "MAX_CLOUD_GAPS",
    "MAX_MANIFEST_COMPONENTS", "MAX_TELEMETRY_EVENTS_PER_RUN",
    "MAX_SUBPROCESS_OUTPUT_BYTES", "MAX_SQLITE_TABLES",
    "MAX_POSTGRES_TABLES", "MAX_POSTGRES_ROLES", "MAX_ITERDIR_ENTRIES",
    "measure_document", "check_document_shape", "cap_list",
    "truncate_field", "validate_sbom_document", "validate_cloud_document",
    "safe_json_loads",
]

# --- Count caps (truncate + report) -------------------------------------
MAX_SBOM_COMPONENTS = 500
MAX_SBOM_DEPENDENCIES = 5000
# Manifest-parsed components (requirements.txt / package.json / pyproject /
# package-lock): a higher cap than imported SBOMs. The gate suite pins a
# 600-component manifest scan (OSV batching test), so the SBOM-import cap
# of 500 cannot apply here; 5,000 still bounds a 1 MB manifest file.
MAX_MANIFEST_COMPONENTS = 5000
MAX_CLOUD_RELATIONSHIPS = 20000
MAX_CLOUD_PRINCIPALS = 5000
MAX_CLOUD_GAPS = 20000
MAX_TELEMETRY_EVENTS_PER_RUN = 500

# --- Shape limits (reject) ------------------------------------------------
MAX_DOCUMENT_DEPTH = 32
MAX_DOCUMENT_NODES = 200_000
MAX_DOCUMENT_STRING_CHARS = 1_000_000
MAX_FIELD_CHARS = 1024

# --- Other central budgets -------------------------------------------------
MAX_SUBPROCESS_OUTPUT_BYTES = 1 * 1024 * 1024
MAX_SQLITE_TABLES = 1000
MAX_POSTGRES_TABLES = 5000
MAX_POSTGRES_ROLES = 5000
MAX_ITERDIR_ENTRIES = 5000


class DocumentLimitError(ValueError):
    """A parsed document violates a shape limit and must be rejected."""


def measure_document(document):
    """Iteratively measure (depth, node count, longest string) of a parsed
    JSON-like document. Iterative on purpose: a hostile document can nest
    thousands deep, and a recursive walk would blow the stack before any
    limit could be enforced."""
    max_depth = 0
    nodes = 0
    longest = 0
    stack = [(document, 1)]
    while stack:
        value, depth = stack.pop()
        nodes += 1
        if nodes > MAX_DOCUMENT_NODES:
            return max_depth, nodes, longest
        if depth > max_depth:
            max_depth = depth
        if isinstance(value, str):
            if len(value) > longest:
                longest = len(value)
        elif isinstance(value, dict):
            for key, item in value.items():
                if isinstance(key, str) and len(key) > longest:
                    longest = len(key)
                stack.append((item, depth + 1))
        elif isinstance(value, (list, tuple)):
            for item in value:
                stack.append((item, depth + 1))
    return max_depth, nodes, longest


def check_document_shape(document, *, what: str = "document") -> None:
    """Reject documents that are too deep, too node-heavy, or carry a
    single absurdly long string. Raises DocumentLimitError."""
    depth, nodes, longest = measure_document(document)
    if depth > MAX_DOCUMENT_DEPTH:
        raise DocumentLimitError(
            f"{what} exceeds the nesting-depth limit of {MAX_DOCUMENT_DEPTH} "
            f"(depth {depth}); document rejected")
    if nodes > MAX_DOCUMENT_NODES:
        raise DocumentLimitError(
            f"{what} exceeds the node limit of {MAX_DOCUMENT_NODES} "
            f"(nodes {nodes}); document rejected")
    if longest > MAX_DOCUMENT_STRING_CHARS:
        raise DocumentLimitError(
            f"{what} contains a field over the {MAX_DOCUMENT_STRING_CHARS} "
            f"character field limit; document rejected")


def cap_list(items, limit: int):
    """Return (kept, dropped_count) for a list under a count cap."""
    if len(items) <= limit:
        return items, 0
    return items[:limit], len(items) - limit


def truncate_field(value, limit: int = MAX_FIELD_CHARS) -> str:
    """Truncate one string field to the field-length budget."""
    text = "" if value is None else str(value)
    return text if len(text) <= limit else text[:limit]


def validate_sbom_document(document):
    """Central shape check for a parsed SBOM document.

    Raises DocumentLimitError on shape violations. Returns a list of
    truncation notes (empty when nothing was capped); the component /
    dependency lists themselves are capped by the caller via
    ``cap_list`` so the note and the cap stay in one place.
    """
    if not isinstance(document, dict):
        raise DocumentLimitError("SBOM document must be a JSON object")
    check_document_shape(document, what="SBOM document")
    notes = []
    for key, limit in (("components", MAX_SBOM_COMPONENTS),
                       ("packages", MAX_SBOM_COMPONENTS),
                       ("dependencies", MAX_SBOM_DEPENDENCIES)):
        items = document.get(key)
        if isinstance(items, list) and len(items) > limit:
            notes.append(f"{key} truncated at the {limit} limit; "
                         f"{len(items) - limit} entries omitted")
    return notes


def validate_cloud_document(document):
    """Central shape + count check for a parsed cloud-inventory document.

    Raises DocumentLimitError on shape violations (depth / nodes /
    over-long field). Truncates resources, relationships, principals and
    gaps to their caps *in place on a shallow copy* and returns
    ``(document, notes)``. Truncation happens here, before
    ``InventoryPayload`` validation, so pydantic never sees the unbounded
    lists (its own caps are far looser: 100,000 resources, 500,000
    relationships).
    """
    if not isinstance(document, dict):
        raise DocumentLimitError("Inventory document must be a JSON object")
    check_document_shape(document, what="Inventory document")
    document = dict(document)
    notes = []
    for key, limit in (("resources", MAX_RESOURCES),
                       ("relationships", MAX_CLOUD_RELATIONSHIPS),
                       ("principals", MAX_CLOUD_PRINCIPALS),
                       ("gaps", MAX_CLOUD_GAPS)):
        items = document.get(key)
        if isinstance(items, list) and len(items) > limit:
            document[key] = items[:limit]
            notes.append(f"{key} truncated at the {limit} limit; "
                         f"{len(items) - limit} entries omitted")
    return document, notes


def safe_json_loads(text: str, *, what: str = "document"):
    """json.loads with hostile-input failures mapped to ValueError.

    ``json.loads`` on a deeply nested document raises RecursionError,
    which callers did not catch; a truncated document raises
    JSONDecodeError. Both become a plain ValueError so discovery reports
    an honest failure instead of crashing the worker.
    """
    try:
        return json.loads(text)
    except RecursionError as exc:
        raise ValueError(
            f"{what} could not be parsed: nesting is too deep "
            f"(over the {MAX_DOCUMENT_DEPTH} depth limit)") from exc
    except json.JSONDecodeError as exc:
        raise ValueError(f"{what} could not be parsed: {exc}") from exc
