"""Assemble the disposable P10 evaluation tree.

The CSX-SRB runner and the two reference drivers need a checkout
root with backend/validation/recovery_properties.py,
backend/app/exposure.py, and both validate_* modules as package
modules. No single VM tree has all of them: the P9 lab work tree
has the checker + exposure but no validate modules; the 42-case
validator lives in the Mac-backend copy; the 33-case validator
lives standalone in p4-extend. So this script assembles a
disposable tree by COPYING the needed files from their verified
sources — it never modifies a source tree — and writes a
provenance manifest (source path + SHA-256 for every file, plus
the one adaptation, imports-only, to the 33-case validator).

The tree is disposable: rebuild it from this script and the
manifest is the proof it was built from the stated sources.
Usage: python3 assemble_eval_tree.py <work-dir> [mac-checkout-dir]
Writes <work-dir>/eval-tree/ and <work-dir>/eval-tree/provenance.json.
With no second argument the tree is assembled from the VM work trees
(the P9 build, P3, P4-extend and P8 impl trees) — the first-run
method. With a mac-checkout-dir (a pull of the current Mac checkout,
e.g. mac-checkout-20261208) the Mac-derived files come from that
directory instead, the two adaptations are applied only if the
Mac copies still need them (the Mac's 33-case validator is already
package-style and its P8 soundness test already stamps schema 7),
and backend/app/relationships.py + backend/app/database.py are
added, because the Mac's counterfactuals.py imports .relationships,
which imports .database (37 files, the MacBook Addendum 364 method).
The CSX-SRB runner, doc and reference come from the landed
csx-srb-landing package in VM mode. In Mac mode the runner comes
from the Mac checkout instead: the Mac's runner was re-based
(Hold 15, B3/B4) and now imports scripts.csx_srb_manifest, so
the tree takes the runner AND the manifest module from the Mac
checkout (the landed package's runner is the pre-rebase one).
The doc and the reference still come from the landed package.
The manifest module imports stdlib only, and _frozen_tree fails
closed in a scratch tree (no .git, no migrations/, no
refinement_scope.py) — commit "uncommitted-tree", migration
head None, fingerprints None — so the runner runs in the tree
and the D0 comparison (counts and structure, never bytes)
ignores the manifest_id pointer the new runner adds.
"""
import hashlib
import json
import os
import shutil
import sys

WORK_TREE = "/home/hatch/workspace/v4-work/p9-operational-lab/work"
MAC_BACKEND = "/home/hatch/workspace/v4-work/p4-extend/r2-obligations-mac/mac-backend"
P4_EXTEND = "/home/hatch/workspace/v4-work/p4-extend"
CSX_SRB = "/home/hatch/workspace/v4-work/csx-srb-landing"
P3_EXPOSURE = "/home/hatch/workspace/v4-work/p3-exposure/backend/app"

# (destination relative to eval-tree, source absolute path)
COPIES = [
    ("backend/__init__.py", WORK_TREE + "/backend/__init__.py"),
    ("backend/app/__init__.py", WORK_TREE + "/backend/app/__init__.py"),
    # exposure.py comes from the P3 work tree, NOT the P9 work tree:
    # the P3 functions (cut_sets / blast_radius / counterfactuals) were
    # verified against the P3 correlator (Addenda 327/329/331/335/339),
    # and they import ASSUMPTIONS_ENVELOPE from it — the P9 work
    # tree's older exposure.py lacks that name (and the slice-3
    # wording fix), so mixing the two breaks the import. The
    # correlator + P3 functions are a matched set.
    ("backend/app/exposure.py", P3_EXPOSURE + "/exposure.py"),
    ("backend/validation/__init__.py", WORK_TREE + "/backend/validation/__init__.py"),
    ("backend/validation/recovery_properties.py",
     WORK_TREE + "/backend/validation/recovery_properties.py"),
    ("backend/validation/external_recovery_model.py",
     WORK_TREE + "/backend/validation/external_recovery_model.py"),
    ("backend/validation/validate_recovery_properties.py",
     MAC_BACKEND + "/validation/validate_recovery_properties.py"),
    ("backend/validation/extended_recovery_models.py",
     P4_EXTEND + "/extended_recovery_models.py"),
    ("scripts/benchmark_csx_srb.py", CSX_SRB + "/scripts/benchmark_csx_srb.py"),
    ("scripts/CSX-SRB.md", CSX_SRB + "/CSX-SRB.md"),
    ("reference-benchmark.json", CSX_SRB + "/reference-benchmark.json"),
]

# The 33-case validator is adapted imports-only: its p4-extend copy
# imports top-level modules via a sys.path hack
# (../resume-243bd37/next-increments/formal). As a package module in
# this tree those become package imports. Logic, output shape and pin
# computation are unchanged.
ADAPT_33 = [
    ("sys.path.insert(0, os.path.join(os.path.dirname(__file__),\n"
     "                                \"..\", \"resume-243bd37\", \"next-increments\", \"formal\"))\n\n",
     ""),
    ("from extended_recovery_models import ALL_CASES",
     "from backend.validation.extended_recovery_models import ALL_CASES"),
    ("from recovery_properties import (\n    bounded_failure_check, check_recovery_properties,\n"
     "    replay_failure, replay_liveness_counterexample,\n)",
     "from backend.validation.recovery_properties import (\n"
     "    bounded_failure_check, check_recovery_properties,\n"
     "    replay_failure, replay_liveness_counterexample,\n)"),
    ("import recovery_properties",
     "from backend.validation import recovery_properties"),
]


def sha256_file(path):
    digest = hashlib.sha256()
    with open(path, "rb") as handle:
        for chunk in iter(lambda: handle.read(1 << 20), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _remap(src, remap):
    # Replace a VM source-root prefix with the Mac-checkout equivalent.
    # remap is ordered longest-prefix first so MAC_BACKEND (which sits
    # under P4_EXTEND) is matched before P4_EXTEND itself.
    for old, new in remap:
        if src == old or src.startswith(old + "/"):
            return new + src[len(old):]
    return src


def main():
    work_dir = sys.argv[1]
    mac_checkout = sys.argv[2] if len(sys.argv) > 2 else None
    tree = os.path.join(work_dir, "eval-tree")
    if os.path.exists(tree):
        shutil.rmtree(tree)
    provenance = {"assembled_by": "harness/assemble_eval_tree.py",
                  "files": [], "adaptations": [],
                  "mode": "mac-checkout" if mac_checkout else "vm-sources"}
    if mac_checkout:
        provenance["mac_checkout"] = os.path.abspath(mac_checkout)
    # Source roots: the VM work trees by default; the Mac-checkout pull
    # when a second argument is given. The CSX-SRB package is the landed
    # one in both modes (its runner hash is verified by the plan).
    if mac_checkout:
        wt = mac_checkout
        p4 = os.path.join(mac_checkout, "backend/validation")
        p3 = os.path.join(mac_checkout, "backend/app")
        p8_impl = mac_checkout
        remap = [(MAC_BACKEND, os.path.join(mac_checkout, "backend")),
                 (P4_EXTEND, os.path.join(mac_checkout, "backend/validation")),
                 (P3_EXPOSURE, os.path.join(mac_checkout, "backend/app")),
                 (WORK_TREE, mac_checkout)]
        copies = [(d, _remap(s, remap)) for d, s in COPIES]
        # The Mac's runner is the re-based one (Hold 15, B3/B4): it
        # imports scripts.csx_srb_manifest, so the tree takes the
        # runner AND the manifest module from the Mac checkout (the
        # landed package's runner is the pre-rebase one). The doc
        # and the reference still come from the landed package.
        copies = [(d, os.path.join(mac_checkout,
                                   "scripts/benchmark_csx_srb.py"))
                  if d == "scripts/benchmark_csx_srb.py" else (d, s)
                  for d, s in copies]
        copies.append(("scripts/csx_srb_manifest.py",
                       os.path.join(mac_checkout,
                                    "scripts/csx_srb_manifest.py")))
        # The Mac's counterfactuals.py imports .relationships, which
        # imports .database — both are pure imports in the tree.
        copies.append(("backend/app/relationships.py",
                       os.path.join(mac_checkout, "backend/app/relationships.py")))
        copies.append(("backend/app/database.py",
                       os.path.join(mac_checkout, "backend/app/database.py")))
    else:
        wt = WORK_TREE
        p4 = P4_EXTEND
        p3 = P3_EXPOSURE
        p8_impl = "/home/hatch/workspace/v4-work/p8-monitoring/impl"
        copies = COPIES
    for dest_rel, src in copies:
        dest = os.path.join(tree, dest_rel)
        os.makedirs(os.path.dirname(dest), exist_ok=True)
        shutil.copyfile(src, dest)
        provenance["files"].append({
            "destination": dest_rel,
            "source": src,
            "sha256": sha256_file(dest),
        })
    # 33-case validator: adapted imports-only when the source still has
    # the sys.path hack (the VM p4-extend copy); copied as-is when the
    # source is already package-style (the Mac checkout copy).
    src = os.path.join(p4, "validate_extended_recovery_models.py")
    text = open(src).read()
    if all(old in text for old, _ in ADAPT_33):
        for old, new in ADAPT_33:
            text = text.replace(old, new, 1)
        adaptation = ("imports-only: top-level imports + sys.path hack "
                      "replaced with backend.validation package imports; "
                      "logic, output shape and pin computation unchanged")
        provenance["adaptations"].append(
            "validate_extended_recovery_models.py: imports-only adaptation "
            "(see the file entry). No other file is adapted.")
    elif ("from backend.validation.extended_recovery_models import ALL_CASES"
          in text):
        adaptation = ("already package-style in the Mac checkout; "
                      "no adaptation applied")
    else:
        raise AssertionError(
            "validate_extended_recovery_models.py is neither the "
            "sys.path-hack form nor the package-style form")
    dest = os.path.join(tree, "backend/validation/validate_extended_recovery_models.py")
    with open(dest, "w") as handle:
        handle.write(text)
    provenance["files"].append({
        "destination": "backend/validation/validate_extended_recovery_models.py",
        "source": src,
        "sha256": sha256_file(dest),
        "adaptation": adaptation,
    })
    # The engine package (for the D5/D9 killing-set timing): copied whole
    # — recoverability.py imports its siblings (.analysis, .hardening,
    # .inventory, .policy). Provenance per file.
    engine_src = os.path.join(wt, "backend/app/engine")
    engine_dest = os.path.join(tree, "backend/app/engine")
    shutil.copytree(engine_src, engine_dest,
                    ignore=shutil.ignore_patterns("__pycache__"))
    for name in sorted(os.listdir(engine_dest)):
        path = os.path.join(engine_dest, name)
        if os.path.isfile(path) and name.endswith(".py"):
            provenance["files"].append({
                "destination": "backend/app/engine/" + name,
                "source": os.path.join(engine_src, name),
                "sha256": sha256_file(path),
            })
    # The P3 functions (for D4/D8): exposure.py is already in the tree
    # (from the P3 work tree — see the COPIES note); cut_sets.py,
    # blast_radius.py and counterfactuals.py come from the same tree.
    p3_src = p3
    for name in ("cut_sets.py", "blast_radius.py", "counterfactuals.py"):
        dest = os.path.join(tree, "backend/app", name)
        shutil.copyfile(os.path.join(p3_src, name), dest)
        provenance["files"].append({
            "destination": "backend/app/" + name,
            "source": os.path.join(p3_src, name),
            "sha256": sha256_file(dest),
        })
    # The engine's demo fixtures (for the D5 killing-set timing): the
    # three demo inventories + the test file whose load()/make_contract()
    # helpers build snapshot + contract the way the app's own test does.
    # The D5 driver imports the helpers; it does not hand-author inputs.
    for name in ("demo-inventory.json", "demo-inventory-safe.json",
                 "demo-inventory-shared-role.json"):
        dest = os.path.join(tree, name)
        shutil.copyfile(os.path.join(wt, name), dest)
        provenance["files"].append({
            "destination": name,
            "source": os.path.join(WORK_TREE, name),
            "sha256": sha256_file(dest),
        })
    tests_dest = os.path.join(tree, "backend/tests")
    os.makedirs(tests_dest, exist_ok=True)
    dest = os.path.join(tests_dest, "test_recoverability.py")
    shutil.copyfile(os.path.join(wt, "backend/tests/test_recoverability.py"), dest)
    provenance["files"].append({
        "destination": "backend/tests/test_recoverability.py",
        "source": os.path.join(WORK_TREE, "backend/tests/test_recoverability.py"),
        "sha256": sha256_file(dest),
    })
    # The P8 modules + soundness test (for the D11 §8.3 experiment):
    # the impl tree is a partial tree (no exposure.py, no validation
    # package), so the experiment runs in this eval tree, which has
    # them. The test's _graph is schema 6 in the impl tree; the current
    # correlator is schema 7, so the graph version is adapted 6 -> 7
    # (one literal, recorded here) — the experiment's logic is unchanged.
    for dest_rel, src in [
            ("backend/app/change_detection.py",
             p8_impl + "/backend/app/change_detection.py"),
            ("backend/app/requalification.py",
             p8_impl + "/backend/app/requalification.py"),
            ("backend/validation/manifests.py",
             p8_impl + "/backend/validation/manifests.py")]:
        dest = os.path.join(tree, dest_rel)
        shutil.copyfile(src, dest)
        provenance["files"].append({
            "destination": dest_rel, "source": src,
            "sha256": sha256_file(dest),
        })
    src = os.path.join(p8_impl, "backend/tests/test_p8_soundness.py")
    text = open(src).read()
    if '"schema_version": 6' in text:
        text = text.replace('"schema_version": 6', '"schema_version": 7', 1)
        adaptation = ("one literal: the test graph's schema_version 6 -> 7 "
                      "(the current correlator is schema 7); the "
                      "experiment's logic is unchanged")
        provenance["adaptations"].append(
            "test_p8_soundness.py: schema_version 6 -> 7 in _graph (see the "
            "file entry).")
    elif '"schema_version": 7' in text:
        adaptation = ("already schema_version 7 in the Mac checkout; "
                      "no adaptation applied")
    else:
        raise AssertionError(
            "test_p8_soundness.py has neither schema_version 6 nor 7")
    dest = os.path.join(tree, "backend/tests/test_p8_soundness.py")
    with open(dest, "w") as handle:
        handle.write(text)
    provenance["files"].append({
        "destination": "backend/tests/test_p8_soundness.py",
        "source": src, "sha256": sha256_file(dest),
        "adaptation": adaptation,
    })
    with open(os.path.join(tree, "provenance.json"), "w") as handle:
        handle.write(json.dumps(provenance, indent=2, sort_keys=True) + "\n")
    print("eval tree: %s (%d files)" % (tree, len(provenance["files"])))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
