"""Dependency-scoped change detection (P8 design §2).

Pure functions over plain snapshots -- no database, no app import.
A snapshot is {group: {record_id: record}} where a record carries
at least "sha256" (the content hash) and may carry "order" (its
position in the source listing, for ordering-noise detection) and
"collected_at" (for timestamp-only re-collection detection).

detect_changes(before, after) returns the change set: one entry
per added / removed / changed dependency, each carrying the family
(S1--S6), the change kind, and the before/after hashes. Entries
whose dependency id matches a manifest dependency id are exactly
what the reverse index (requalification.py) consumes.

Noise (design §2.3) is reported separately and never invalidates:
pure reordering of a group's records, and timestamp-only
re-collection. A missing baseline (before is None) is unboundable
-- the caller must fail closed to a full re-run, never guess.

Dependency ids use the manifests scheme (edge:/finding:/
inventory:/contract:/file:/scan:/advisory:) extended with
principal:<arn> (M1 needs recovery manifests to name the
principal they cite), ti:<source>:<key> (M4), and engine:<what>
(T1/T4/T7). The extension is mechanical: the reverse index matches
ids, whatever their kind.
"""

# group -> (signal family, dependency-id kind)
GROUPS = {
    "principals": ("S1", "principal"),
    "resources": ("S2", "resource"),
    "relationships": ("S2", "edge"),
    "edges": ("S5", "edge"),
    "scans": ("S3", "scan"),
    "findings": ("S3", "finding"),
    "advisories": ("S3", "advisory"),
    "ti_rows": ("S4", "ti"),
    "runs": ("S5", "record"),
    "files": ("S6", "file"),
    "engine": ("S6", "engine"),
    "inventories": ("S5", "inventory"),
    "contracts": ("S5", "contract"),
}


def _dep_id(kind, record_id):
    return f"{kind}:{record_id}"


def detect_changes(before, after, *, families=None):
    """Compare two snapshots. Returns {"changes": [...], "noise":
    [...], "unboundable": bool}. Each change is {"dependency_id",
    "family", "change": "added"|"removed"|"changed",
    "before_sha256", "after_sha256"}. Each noise entry is {"kind":
    "ordering_changed"|"freshness_event", "group", "record_id"?}.
    """
    if before is None or after is None:
        return {"changes": [], "noise": [], "unboundable": True}
    families = set(families) if families else None
    changes, noise = [], []
    for group, (family, kind) in sorted(GROUPS.items()):
        if families is not None and family not in families:
            continue
        before_group = before.get(group, {})
        after_group = after.get(group, {})
        # Ordering noise: same (id, sha) multiset, different order.
        before_pairs = sorted((rid, rec.get("sha256")) for rid, rec in before_group.items())
        after_pairs = sorted((rid, rec.get("sha256")) for rid, rec in after_group.items())
        before_order = [rid for rid in before_group]
        after_order = [rid for rid in after_group]
        if before_pairs == after_pairs and before_order != after_order:
            noise.append({"kind": "ordering_changed", "group": group})
        for record_id in sorted(set(before_group) | set(after_group)):
            before_rec = before_group.get(record_id)
            after_rec = after_group.get(record_id)
            if before_rec is None:
                changes.append({
                    "dependency_id": _dep_id(kind, record_id),
                    "family": family, "change": "added",
                    "before_sha256": None,
                    "after_sha256": after_rec.get("sha256"),
                })
            elif after_rec is None:
                changes.append({
                    "dependency_id": _dep_id(kind, record_id),
                    "family": family, "change": "removed",
                    "before_sha256": before_rec.get("sha256"),
                    "after_sha256": None,
                })
            elif before_rec.get("sha256") != after_rec.get("sha256"):
                changes.append({
                    "dependency_id": _dep_id(kind, record_id),
                    "family": family, "change": "changed",
                    "before_sha256": before_rec.get("sha256"),
                    "after_sha256": after_rec.get("sha256"),
                })
            elif before_rec.get("collected_at") != after_rec.get("collected_at"):
                # Same content, only the collection timestamp moved:
                # a freshness event, not an invalidation (§2.3).
                noise.append({"kind": "freshness_event", "group": group,
                              "record_id": record_id})
    changes.sort(key=lambda c: c["dependency_id"])
    return {"changes": changes, "noise": noise, "unboundable": False}
