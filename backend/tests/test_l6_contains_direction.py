"""L6 (Phase 6 verdict §4) — Twin CONTAINS edges are parent -> child.

Local adapters attach a "contains" entry to the CHILD (a file names its
directory, a table its database), and _build_inventory_payload used to
copy that entry verbatim, so the stored edge (and the Twin, which
renders the payload relationships) read file -> directory — inverted
vs RELATIONSHIP_MODEL_DESIGN.md §4.2 ("directory -> file") and vs the
writer tests, which already pin directory -> file. The fix flips
"contains" in _build_inventory_payload, the one place adapter entries
become payload relationships (and, via promotion, stored edges). Other
kinds are untouched: the engine reads them child -> dependency
(related(backup, "encrypted_by") -> keys). Imported inventories keep
their DECLARED direction (cloud import is pass-through by design);
only local discovery invents the direction, so only it is fixed.
"""
from sqlalchemy import select

from backend.app.database import DomainRelationship, Inventory
from backend.tests.gate_helpers import (
    drain, make_source, sign_in, sync_and_drain, workspace,
)


def test_l6_local_discovery_contains_is_directory_to_file(workspace, tmp_path):
    client, app, settings, tmp_path = workspace
    sign_in(client)
    root = tmp_path / "proj"
    (root / "src").mkdir(parents=True)
    (root / "src" / "app.py").write_text("print('hello')\n")
    (root / "README.md").write_text("# proj\n")
    source = make_source(client, "local_directory", "Proj", path=str(root))
    run = sync_and_drain(client, app, source["id"])
    assert run["status"] == "succeeded", run

    with app.state.session_factory() as db:
        inventory = db.get(Inventory, run["inventory_id"])
        relationships = (inventory.payload or {}).get("relationships", [])
        directory_id = f"local://local_directory/{root}"
        file_id = f"local://local_file/{root / 'src' / 'app.py'}"
        contains = [r for r in relationships if r["kind"] == "contains"]
        assert contains, relationships
        # Payload (what the Twin renders): parent -> child.
        assert all(r["source"] == directory_id and r["target"] == file_id
                   for r in contains if r["target"] == file_id), contains
        assert not any(r["source"] == file_id for r in contains)
        # Stored edges (what the impact query reads): same direction.
        edges = db.scalars(select(DomainRelationship).where(
            DomainRelationship.rel_type == "CONTAINS",
            DomainRelationship.status == "active")).all()
        assert edges, "no stored CONTAINS edges"
        assert all(e.source_id == directory_id for e in edges), [
            (e.source_id, e.target_id) for e in edges]
        assert all(e.target_id.startswith("local://local_file/")
                   for e in edges)
        # No inverted edge survives anywhere.
        assert not any(e.source_id.startswith("local://local_file/")
                       for e in edges)
